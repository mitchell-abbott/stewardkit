package skills

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// SyncMetadataOptions configures SyncRepoSpecialistsMetadata.
type SyncMetadataOptions struct {
	RepoRoot string
	HomeDir  string
	DryRun   bool

	// Optional hermetic test/caller overrides.
	Env               map[string]string
	Platform          string
	StewardKitVersion string
	Now               func() time.Time
}

// SyncMetadataResult reports the deterministic outcome of syncing repo-stored
// tailored specialist frontmatter metadata against the live repository fingerprint.
type SyncMetadataResult struct {
	OK             bool              `json:"ok"`
	RepoRoot       string            `json:"repo"`
	DryRun         bool              `json:"dry_run"`
	Fingerprint    TailorFingerprint `json:"fingerprint"`
	UpdatedFiles   []string          `json:"updated_files"`
	UnchangedFiles []string          `json:"unchanged_files"`
	FloorBumps     []string          `json:"floor_bumps"`
	Warnings       []string          `json:"warnings"`
}

// RedactedCopy returns a deep-copied SyncMetadataResult with guaranteed non-nil
// slices and mandatory defense-in-depth secret redaction applied to RepoRoot,
// UpdatedFiles, UnchangedFiles, FloorBumps, Warnings, and Fingerprint.
func (r *SyncMetadataResult) RedactedCopy() SyncMetadataResult {
	if r == nil {
		return SyncMetadataResult{
			UpdatedFiles:   []string{},
			UnchangedFiles: []string{},
			FloorBumps:     []string{},
			Warnings:       []string{},
		}
	}

	return SyncMetadataResult{
		OK:             r.OK,
		RepoRoot:       prescreens.RedactSecretsInText(r.RepoRoot),
		DryRun:         r.DryRun,
		Fingerprint:    r.Fingerprint.RedactedCopy(),
		UpdatedFiles:   prescreens.RedactStringSlice(r.UpdatedFiles),
		UnchangedFiles: prescreens.RedactStringSlice(r.UnchangedFiles),
		FloorBumps:     prescreens.RedactStringSlice(r.FloorBumps),
		Warnings:       prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON delegates to RedactedCopy with SetEscapeHTML(false) so direct
// json.Marshal callers get non-nil slices and full secret redaction parity.
func (r SyncMetadataResult) MarshalJSON() ([]byte, error) {
	type syncMetadataResultAlias SyncMetadataResult
	return prescreens.MarshalJSONNoEscape(syncMetadataResultAlias(r.RedactedCopy()))
}

// syncWriteFileAtomicInRoot is an internal seam so unit tests can deterministically
// simulate mid-transaction write failures and verify full byte-snapshot rollback.
var syncWriteFileAtomicInRoot = fsutil.WriteFileAtomicInRoot

type syncPlanItem struct {
	domain     string
	relPath    string
	oldBytes   []byte
	newBytes   []byte
	changed    bool
	floorBumps []string
}

type rawTextLine struct {
	text  string
	eol   string
	start int
	end   int
}

func scanRawLine(s string, pos int) rawTextLine {
	n := len(s)
	i := pos
	for i < n {
		if s[i] == '\r' {
			if i+1 < n && s[i+1] == '\n' {
				return rawTextLine{text: s[pos:i], eol: "\r\n", start: pos, end: i + 2}
			}
			return rawTextLine{text: s[pos:i], eol: "\r", start: pos, end: i + 1}
		}
		if s[i] == '\n' {
			return rawTextLine{text: s[pos:i], eol: "\n", start: pos, end: i + 1}
		}
		i++
	}
	return rawTextLine{text: s[pos:n], eol: "", start: pos, end: n}
}

type splitFrontmatterRaw struct {
	bom       string
	openLine  rawTextLine
	fmLines   []rawTextLine
	closeLine rawTextLine
	body      string
}

func splitRawFrontmatterStrict(relPath, content string) (*splitFrontmatterRaw, error) {
	safeRel := prescreens.RedactSecretsInText(relPath)
	bom := ""
	rest := content
	if strings.HasPrefix(rest, "\ufeff") {
		bom = "\ufeff"
		rest = rest[len("\ufeff"):]
	}
	if rest == "" {
		return nil, newSkillsError("specialist %q is empty (missing YAML frontmatter)", safeRel)
	}

	openLine := scanRawLine(rest, 0)
	if strings.TrimRight(openLine.text, " \t") != "---" || openLine.eol == "" {
		return nil, newSkillsError("specialist %q is missing opening YAML frontmatter delimiter '---'", safeRel)
	}

	var fmLines []rawTextLine
	var closeLine rawTextLine
	foundClose := false
	pos := openLine.end
	for pos < len(rest) {
		ln := scanRawLine(rest, pos)
		pos = ln.end
		if strings.TrimRight(ln.text, " \t") == "---" {
			closeLine = ln
			foundClose = true
			break
		}
		fmLines = append(fmLines, ln)
	}
	if !foundClose {
		return nil, newSkillsError("specialist %q has unclosed YAML frontmatter (missing closing '---')", safeRel)
	}

	body := rest[closeLine.end:]
	return &splitFrontmatterRaw{
		bom:       bom,
		openLine:  openLine,
		fmLines:   fmLines,
		closeLine: closeLine,
		body:      body,
	}, nil
}

// planFrontmatterMetadataSync surgically updates stewardkit_version,
// stack_manifest_hash, and rules_hash, inserts missing recommended_model_tier
// and recommended_effort lines from the domain's canonical blueprint, and safely
// auto-bumps any valid existing tier/effort value that is strictly below the
// domain's minimum floor up to DomainMinFloor(domain) (still failing closed on
// malformed, multiline, empty, or unknown/vendor values), while strictly
// preserving valid repo-customized values meeting or exceeding the floor,
// generated_at, all other frontmatter keys/comments, original line endings
// (LF/CRLF), and the Markdown body verbatim.
func planFrontmatterMetadataSync(relPath, rawContent string, live TailorFingerprint) (string, bool, []string, error) {
	safeRel := prescreens.RedactSecretsInText(relPath)
	split, err := splitRawFrontmatterStrict(relPath, rawContent)
	if err != nil {
		return "", false, nil, err
	}

	// Resolve domain upfront before scanning lines so files with BOTH
	// recommended_model_tier and recommended_effort already present are checked
	// uniformly against DomainMinFloor(domainVal).
	var domainVal string
	if parsedOld := ParseFrontmatter(rawContent); parsedOld != nil {
		domainVal = strings.TrimSpace(parsedOld["domain"])
	}
	minTier, minEffort := DomainMinFloor(domainVal)

	targets := map[string]string{
		"stewardkit_version":  live.StewardKitVersion,
		"stack_manifest_hash": live.StackManifestHash,
		"rules_hash":          live.RulesHash,
	}
	counts := map[string]int{
		"stewardkit_version":     0,
		"stack_manifest_hash":    0,
		"rules_hash":             0,
		"recommended_model_tier": 0,
		"recommended_effort":     0,
	}

	rebuiltFM := make([]rawTextLine, len(split.fmLines))
	var (
		prevKey      string
		oldGenAtLine string
		genAtCount   int
		domainIdx    = -1
		tierIdx      = -1
		changed      bool
		floorBumps   []string
	)

	for idx, ln := range split.fmLines {
		lineNo := idx + 2
		raw := ln.text
		if strings.ContainsAny(raw, "\u0085\u2028\u2029") {
			return "", false, nil, newSkillsError("specialist %q frontmatter line %d contains forbidden Unicode line-break character", safeRel, lineNo)
		}
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			rebuiltFM[idx] = ln
			continue
		}
		if isIndented {
			if _, isTarget := targets[prevKey]; isTarget || prevKey == "generated_at" || prevKey == "recommended_model_tier" || prevKey == "recommended_effort" {
				return "", false, nil, newSkillsError(
					"specialist %q frontmatter key %q must not use multiline continuation (line %d)",
					safeRel,
					prescreens.RedactSecretsInText(sanitizeFact(prevKey)),
					lineNo,
				)
			}
			rebuiltFM[idx] = ln
			continue
		}
		if strings.TrimRight(raw, " \t") == "..." {
			return "", false, nil, newSkillsError("specialist %q frontmatter line %d contains forbidden YAML document-end marker '...'", safeRel, lineNo)
		}

		colonIdx := strings.IndexByte(raw, ':')
		if colonIdx <= 0 {
			return "", false, nil, newSkillsError("specialist %q has malformed frontmatter mapping on line %d", safeRel, lineNo)
		}
		if colonIdx+1 < len(raw) && raw[colonIdx+1] != ' ' && raw[colonIdx+1] != '\t' {
			return "", false, nil, newSkillsError("specialist %q frontmatter line %d must have space or EOL after ':'", safeRel, lineNo)
		}

		rawKey := strings.TrimRight(raw[:colonIdx], " \t")
		lowerKey := strings.ToLower(rawKey)
		prevKey = lowerKey

		if lowerKey == "generated_at" {
			genAtCount++
			if genAtCount > 1 {
				return "", false, nil, newSkillsError("specialist %q has duplicate frontmatter key %q (line %d)", safeRel, "generated_at", lineNo)
			}
			oldGenAtLine = raw
			rebuiltFM[idx] = ln
			continue
		}

		if lowerKey == "domain" {
			domainIdx = idx
			rebuiltFM[idx] = ln
			continue
		}

		if lowerKey == "recommended_model_tier" || lowerKey == "recommended_effort" {
			if rawKey != lowerKey {
				return "", false, nil, newSkillsError(
					"specialist %q frontmatter key %q must use canonical lowercase %q (line %d)",
					safeRel,
					prescreens.RedactSecretsInText(sanitizeFact(rawKey)),
					prescreens.RedactSecretsInText(lowerKey),
					lineNo,
				)
			}
			counts[lowerKey]++
			if counts[lowerKey] > 1 {
				return "", false, nil, newSkillsError("specialist %q has duplicate frontmatter key %q (line %d)", safeRel, prescreens.RedactSecretsInText(lowerKey), lineNo)
			}
			if lowerKey == "recommended_model_tier" {
				tierIdx = idx
			}

			rawVal := strings.TrimSpace(raw[colonIdx+1:])
			if lowerKey == "recommended_model_tier" {
				if !config.IsValidModelTier(rawVal) {
					return "", false, nil, newSkillsError(
						"specialist %q frontmatter %q must be a canonical lowercase single-line enum (%s), got %q (line %d)",
						safeRel,
						prescreens.RedactSecretsInText(lowerKey),
						strings.Join(config.ValidModelTiers, ", "),
						prescreens.RedactSecretsInText(sanitizeFact(rawVal)),
						lineNo,
					)
				}
				if !config.ModelTierMeetsFloor(rawVal, minTier) {
					rebuiltFM[idx] = rawTextLine{
						text: lowerKey + ": " + minTier,
						eol:  ln.eol,
					}
					changed = true
					floorBumps = append(floorBumps, fmt.Sprintf(
						"%s: %s auto-bumped from %s to domain %q minimum floor %s",
						safeRel,
						lowerKey,
						rawVal,
						prescreens.RedactSecretsInText(sanitizeFact(domainVal)),
						minTier,
					))
					continue
				}
			} else {
				if !config.IsValidEffortLevel(rawVal) {
					return "", false, nil, newSkillsError(
						"specialist %q frontmatter %q must be a canonical lowercase single-line enum (%s), got %q (line %d)",
						safeRel,
						prescreens.RedactSecretsInText(lowerKey),
						strings.Join(config.ValidEffortLevels, ", "),
						prescreens.RedactSecretsInText(sanitizeFact(rawVal)),
						lineNo,
					)
				}
				if !config.EffortMeetsFloor(rawVal, minEffort) {
					rebuiltFM[idx] = rawTextLine{
						text: lowerKey + ": " + minEffort,
						eol:  ln.eol,
					}
					changed = true
					floorBumps = append(floorBumps, fmt.Sprintf(
						"%s: %s auto-bumped from %s to domain %q minimum floor %s",
						safeRel,
						lowerKey,
						rawVal,
						prescreens.RedactSecretsInText(sanitizeFact(domainVal)),
						minEffort,
					))
					continue
				}
			}

			// Preserve existing valid repo-customized tier/effort values meeting or exceeding the floor.
			rebuiltFM[idx] = ln
			continue
		}

		targetVal, isTarget := targets[lowerKey]
		if !isTarget {
			rebuiltFM[idx] = ln
			continue
		}
		if rawKey != lowerKey {
			return "", false, nil, newSkillsError(
				"specialist %q frontmatter key %q must use canonical lowercase %q (line %d)",
				safeRel,
				prescreens.RedactSecretsInText(sanitizeFact(rawKey)),
				prescreens.RedactSecretsInText(lowerKey),
				lineNo,
			)
		}

		counts[lowerKey]++
		if counts[lowerKey] > 1 {
			return "", false, nil, newSkillsError("specialist %q has duplicate frontmatter key %q (line %d)", safeRel, prescreens.RedactSecretsInText(lowerKey), lineNo)
		}

		newLineText := lowerKey + ": " + quoteYAMLString(targetVal)
		if newLineText != raw {
			changed = true
		}
		rebuiltFM[idx] = rawTextLine{
			text: newLineText,
			eol:  ln.eol,
		}
	}

	for _, reqKey := range []string{"stewardkit_version", "stack_manifest_hash", "rules_hash"} {
		switch counts[reqKey] {
		case 0:
			return "", false, nil, newSkillsError("specialist %q is missing required frontmatter key %q", safeRel, prescreens.RedactSecretsInText(reqKey))
		case 1:
			// ok
		default:
			return "", false, nil, newSkillsError("specialist %q has duplicate frontmatter key %q (%d occurrences)", safeRel, prescreens.RedactSecretsInText(reqKey), counts[reqKey])
		}
	}

	// Backfill missing recommended_model_tier / recommended_effort from canonical
	// blueprint defaults without overwriting existing valid repo-customized values.
	if counts["recommended_model_tier"] == 0 || counts["recommended_effort"] == 0 {
		defTier, defEffort := DefaultModelRecommendation(domainVal)
		eol := split.openLine.eol
		if eol == "" {
			eol = "\n"
		}
		var insertLines []rawTextLine
		if counts["recommended_model_tier"] == 0 {
			insertLines = append(insertLines, rawTextLine{
				text: "recommended_model_tier: " + defTier,
				eol:  eol,
			})
		}
		if counts["recommended_effort"] == 0 {
			insertLines = append(insertLines, rawTextLine{
				text: "recommended_effort: " + defEffort,
				eol:  eol,
			})
		}
		if len(insertLines) > 0 {
			insertAfter := len(rebuiltFM) - 1
			switch {
			case counts["recommended_model_tier"] == 1 && counts["recommended_effort"] == 0 && tierIdx >= 0:
				insertAfter = tierIdx
			case domainIdx >= 0:
				insertAfter = domainIdx
			}
			withInserted := make([]rawTextLine, 0, len(rebuiltFM)+len(insertLines))
			withInserted = append(withInserted, rebuiltFM[:insertAfter+1]...)
			withInserted = append(withInserted, insertLines...)
			withInserted = append(withInserted, rebuiltFM[insertAfter+1:]...)
			rebuiltFM = withInserted
			changed = true
		}
	}

	var b strings.Builder
	b.Grow(len(rawContent) + 64)
	b.WriteString(split.bom)
	b.WriteString(split.openLine.text)
	b.WriteString(split.openLine.eol)
	for _, ln := range rebuiltFM {
		b.WriteString(ln.text)
		b.WriteString(ln.eol)
	}
	b.WriteString(split.closeLine.text)
	b.WriteString(split.closeLine.eol)
	b.WriteString(split.body)
	newContent := b.String()

	// Hard internal assertions: Markdown body and generated_at MUST remain identical byte-for-byte.
	newSplit, reErr := splitRawFrontmatterStrict(relPath, newContent)
	if reErr != nil {
		return "", false, nil, wrapSkillsError(reErr, "internal invariant failure re-splitting synced frontmatter for %q: %v", safeRel, prescreens.RedactSecretsInText(reErr.Error()))
	}
	if newSplit.body != split.body {
		return "", false, nil, newSkillsError("internal invariant failure: Markdown body changed while syncing frontmatter for %q", safeRel)
	}
	newGenAtLine := ""
	for _, ln := range newSplit.fmLines {
		if strings.HasPrefix(ln.text, " ") || strings.HasPrefix(ln.text, "\t") {
			continue
		}
		if colonIdx := strings.IndexByte(ln.text, ':'); colonIdx > 0 {
			if strings.EqualFold(strings.TrimRight(ln.text[:colonIdx], " \t"), "generated_at") {
				newGenAtLine = ln.text
				break
			}
		}
	}
	if newGenAtLine != oldGenAtLine {
		return "", false, nil, newSkillsError("internal invariant failure: frontmatter 'generated_at' changed while syncing %q", safeRel)
	}
	oldFM := ParseFrontmatter(rawContent)
	newFM := ParseFrontmatter(newContent)
	if oldFM != nil && newFM != nil && oldFM["generated_at"] != newFM["generated_at"] {
		return "", false, nil, newSkillsError("internal invariant failure: parsed 'generated_at' value changed while syncing %q", safeRel)
	}
	if changed != (newContent != rawContent) {
		return "", false, nil, newSkillsError("internal invariant failure: change detection mismatch for %q", safeRel)
	}

	return newContent, changed, floorBumps, nil
}

// SyncRepoSpecialistsMetadata deterministically updates stewardkit_version,
// stack_manifest_hash, and rules_hash across all Project Mode repo-stored
// tailored specialists (`<specialists.repo_dir>/<domain>/SKILL.md`), strictly
// preserving generated_at, all other frontmatter keys/comments, original line
// endings, and Markdown body prose verbatim. Writes atomically with full
// byte-snapshot rollback if any write or post-write Gate A-E validation fails.
func SyncRepoSpecialistsMetadata(ctx context.Context, opts SyncMetadataOptions) (*SyncMetadataResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	trimmedRoot := strings.TrimSpace(opts.RepoRoot)
	if trimmedRoot == "" || strings.ContainsRune(trimmedRoot, 0) {
		return nil, newSkillsError("repository root must be a non-empty valid path")
	}
	expandedRepo, err := config.ExpandUser(trimmedRoot)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to expand repository root %q: %s", prescreens.RedactSecretsInText(opts.RepoRoot), prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve repository directory %q: %s", prescreens.RedactSecretsInText(opts.RepoRoot), prescreens.RedactSecretsInText(err.Error()))
	}
	repoInfo, statErr := os.Stat(resolvedRepo)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, newSkillsError("repository directory does not exist: %q", prescreens.RedactSecretsInText(opts.RepoRoot))
		}
		return nil, wrapSkillsError(statErr, "unable to inspect repository directory %q: %s", prescreens.RedactSecretsInText(opts.RepoRoot), prescreens.RedactSecretsInText(statErr.Error()))
	}
	if !repoInfo.IsDir() {
		return nil, newSkillsError("repository path is not a directory: %q", prescreens.RedactSecretsInText(resolvedRepo))
	}

	cfg, err := config.Load(ctx, resolvedRepo, config.LoadOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if cfg.Mode != config.ModeProject {
		return nil, newSkillsError("skills sync-metadata requires Project Mode (.stewardkit.toml)")
	}
	storage := strings.ToLower(strings.TrimSpace(cfg.Specialists.Storage))
	if storage != string(TailoredStorageRepo) {
		return nil, newSkillsError(
			"skills sync-metadata requires [stewardkit.specialists].storage = \"repo\" (current storage: %q)",
			prescreens.RedactSecretsInText(sanitizeFact(cfg.Specialists.Storage)),
		)
	}

	cleanedRepoDir, err := validateRepoSpecialistsRelDir(cfg.Specialists.RepoDir)
	if err != nil {
		return nil, err
	}
	if _, err := fsutil.EnsureContained(resolvedRepo, cleanedRepoDir); err != nil {
		return nil, wrapSkillsError(err, "specialists.repo_dir containment check failed: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	pkt, err := InspectRepoContext(ctx, resolvedRepo, cfg, TailorContextOptions{
		StewardKitVersion: opts.StewardKitVersion,
	})
	if err != nil {
		return nil, err
	}

	warnings := make([]string, 0, len(pkt.Warnings)+1)
	warnings = append(warnings, pkt.Warnings...)

	res := &SyncMetadataResult{
		OK:             true,
		RepoRoot:       resolvedRepo,
		DryRun:         opts.DryRun,
		Fingerprint:    pkt.Fingerprint,
		UpdatedFiles:   []string{},
		UnchangedFiles: []string{},
		FloorBumps:     []string{},
		Warnings:       warnings,
	}

	repoDirSegs := splitCleanRelSegments(cleanedRepoDir)
	if len(repoDirSegs) == 0 {
		return nil, newSkillsError("invalid specialists.repo_dir %q", prescreens.RedactSecretsInText(cleanedRepoDir))
	}

	specRoot, _, err := openVerifiedSegmentsInRoot(resolvedRepo, repoDirSegs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"repo specialists directory %q does not exist; nothing to sync",
				prescreens.RedactSecretsInText(cleanedRepoDir),
			))
			return res, nil
		}
		return nil, wrapSkillsError(err, "unable to open verified repo specialists directory %q: %s", prescreens.RedactSecretsInText(cleanedRepoDir), prescreens.RedactSecretsInText(err.Error()))
	}
	specRootClosed := false
	closeSpecRoot := func() {
		if !specRootClosed && specRoot != nil {
			_ = specRoot.Close()
			specRootClosed = true
		}
	}
	defer closeSpecRoot()

	// Pin specRoot listing via Stat(".") + Open(".") + Stat() + os.SameFile, bounded to 512 entries.
	specStat, err := specRoot.Stat(".")
	if err != nil {
		return nil, wrapSkillsError(err, "unable to stat repo specialists directory %q: %s", prescreens.RedactSecretsInText(cleanedRepoDir), prescreens.RedactSecretsInText(err.Error()))
	}
	dirFile, err := specRoot.Open(".")
	if err != nil {
		return nil, wrapSkillsError(err, "unable to open repo specialists directory %q: %s", prescreens.RedactSecretsInText(cleanedRepoDir), prescreens.RedactSecretsInText(err.Error()))
	}
	dirStat, statDirErr := dirFile.Stat()
	if statDirErr != nil {
		_ = dirFile.Close()
		return nil, wrapSkillsError(statDirErr, "unable to stat repo specialists directory %q: %s", prescreens.RedactSecretsInText(cleanedRepoDir), prescreens.RedactSecretsInText(statDirErr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(dirStat) || !dirStat.IsDir() || !os.SameFile(specStat, dirStat) {
		_ = dirFile.Close()
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "repo specialists directory %q resolved through symlink or changed during open", prescreens.RedactSecretsInText(cleanedRepoDir))
	}
	entries, readErr := dirFile.ReadDir(maxStoreDirEntries + 1)
	_ = dirFile.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, wrapSkillsError(readErr, "unable to list repo specialists directory %q: %s", prescreens.RedactSecretsInText(cleanedRepoDir), prescreens.RedactSecretsInText(readErr.Error()))
	}
	if len(entries) > maxStoreDirEntries {
		return nil, newSkillsError(
			"repo specialists directory %q exceeds maximum %d entries",
			prescreens.RedactSecretsInText(cleanedRepoDir),
			maxStoreDirEntries,
		)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	// Discover, read, and plan all surgical frontmatter edits in memory BEFORE writing anything.
	// Descend each domain via a per-iteration pinned os.Root handle closed immediately on return.
	allPlanned := make([]syncPlanItem, 0, len(entries))
	toWrite := make([]syncPlanItem, 0, len(entries))

	planEntry := func(entry os.DirEntry) (syncPlanItem, error) {
		name := entry.Name()
		relDomain := path.Join(cleanedRepoDir, name)
		dInfo, dErr := specRoot.Lstat(name)
		if dErr != nil {
			return syncPlanItem{}, wrapSkillsError(dErr, "unable to inspect specialist entry %q: %s", prescreens.RedactSecretsInText(relDomain), prescreens.RedactSecretsInText(dErr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(dInfo) {
			return syncPlanItem{}, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction entry %q in repo specialists directory", prescreens.RedactSecretsInText(relDomain))
		}
		if !dInfo.IsDir() {
			return syncPlanItem{}, newSkillsError("refusing non-directory entry %q in repo specialists directory", prescreens.RedactSecretsInText(relDomain))
		}
		slug, slugErr := ValidateDomainSlug(name)
		if slugErr != nil {
			return syncPlanItem{}, wrapSkillsError(slugErr, "invalid specialist domain directory %q: %s", prescreens.RedactSecretsInText(relDomain), prescreens.RedactSecretsInText(slugErr.Error()))
		}
		if slug != name {
			return syncPlanItem{}, newSkillsError(
				"invalid specialist domain directory %q: directory name must match canonical slug %q without surrounding whitespace",
				prescreens.RedactSecretsInText(relDomain),
				prescreens.RedactSecretsInText(slug),
			)
		}

		domRoot, domErr := specRoot.OpenRoot(name)
		if domErr != nil {
			return syncPlanItem{}, wrapSkillsError(domErr, "unable to open specialist directory %q: %s", prescreens.RedactSecretsInText(relDomain), prescreens.RedactSecretsInText(domErr.Error()))
		}
		defer domRoot.Close()

		domStat, domStatErr := domRoot.Stat(".")
		if domStatErr != nil {
			return syncPlanItem{}, wrapSkillsError(domStatErr, "unable to stat specialist directory %q: %s", prescreens.RedactSecretsInText(relDomain), prescreens.RedactSecretsInText(domStatErr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(domStat) || !domStat.IsDir() || !os.SameFile(dInfo, domStat) {
			return syncPlanItem{}, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "specialist directory %q resolved through symlink or changed during open", prescreens.RedactSecretsInText(relDomain))
		}

		relSkill := path.Join(cleanedRepoDir, slug, "SKILL.md")
		fInfo, fErr := domRoot.Lstat("SKILL.md")
		if fErr != nil {
			if errors.Is(fErr, os.ErrNotExist) {
				return syncPlanItem{}, newSkillsError("missing SKILL.md in specialist directory %q", prescreens.RedactSecretsInText(relDomain))
			}
			return syncPlanItem{}, wrapSkillsError(fErr, "unable to inspect specialist file %q: %s", prescreens.RedactSecretsInText(relSkill), prescreens.RedactSecretsInText(fErr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(fInfo) {
			return syncPlanItem{}, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction specialist file %q", prescreens.RedactSecretsInText(relSkill))
		}
		if !fInfo.Mode().IsRegular() {
			return syncPlanItem{}, wrapSkillsError(fsutil.ErrNotRegularFile, "refusing non-regular specialist file %q", prescreens.RedactSecretsInText(relSkill))
		}
		if fInfo.Size() > MaxSkillReadBytes {
			return syncPlanItem{}, wrapSkillsError(
				&fsutil.FileTooLargeError{Path: relSkill, MaxBytes: MaxSkillReadBytes},
				"specialist file %q exceeds maximum size (%d bytes)",
				prescreens.RedactSecretsInText(relSkill),
				MaxSkillReadBytes,
			)
		}

		rawText, readSkillErr := fsutil.ReadRegularUTF8InOpenRoot(domRoot, "SKILL.md", relSkill, MaxSkillReadBytes)
		if readSkillErr != nil {
			return syncPlanItem{}, wrapSkillsError(readSkillErr, "unable to read specialist file %q: %s", prescreens.RedactSecretsInText(relSkill), prescreens.RedactSecretsInText(readSkillErr.Error()))
		}

		updatedText, changed, floorBumps, planErr := planFrontmatterMetadataSync(relSkill, rawText, pkt.Fingerprint)
		if planErr != nil {
			return syncPlanItem{}, planErr
		}

		return syncPlanItem{
			domain:     slug,
			relPath:    relSkill,
			oldBytes:   []byte(rawText),
			newBytes:   []byte(updatedText),
			changed:    changed,
			floorBumps: floorBumps,
		}, nil
	}

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item, pErr := planEntry(entry)
		if pErr != nil {
			return nil, pErr
		}
		allPlanned = append(allPlanned, item)
		if len(item.floorBumps) > 0 {
			res.FloorBumps = append(res.FloorBumps, item.floorBumps...)
			res.Warnings = append(res.Warnings, item.floorBumps...)
		}
		if item.changed {
			res.UpdatedFiles = append(res.UpdatedFiles, item.relPath)
			toWrite = append(toWrite, item)
		} else {
			res.UnchangedFiles = append(res.UnchangedFiles, item.relPath)
		}
	}

	// Close specRoot before returning or performing atomic writes (Windows-safe).
	closeSpecRoot()

	// Validate EVERY planned specialist's resulting content (both changed and unchanged,
	// including under --dry-run) against live pkt BEFORE early return or disk writes.
	for _, item := range allPlanned {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plannedContent := string(item.oldBytes)
		if item.changed {
			plannedContent = string(item.newBytes)
		}
		valRes, valErr := ValidateTailoredSkillContent(ctx, item.relPath, plannedContent, ValidateTailoredOptions{
			Domain:  item.domain,
			Config:  cfg,
			Context: pkt,
			Now:     opts.Now,
		})
		if valErr != nil {
			return nil, wrapSkillsError(
				valErr,
				"validation error for specialist %q: %s",
				prescreens.RedactSecretsInText(item.relPath),
				prescreens.RedactSecretsInText(valErr.Error()),
			)
		}
		if !valRes.OK {
			return nil, formatPreWriteSyncValidationError(item.relPath, valRes)
		}
		switch valRes.Freshness {
		case FreshnessStaleVersion, FreshnessStaleFingerprint, FreshnessInvalid:
			return nil, newSkillsError(
				"validation reported unexpected freshness %q for %q",
				prescreens.RedactSecretsInText(string(valRes.Freshness)),
				prescreens.RedactSecretsInText(item.relPath),
			)
		case FreshnessStaleTTL:
			if opts.DryRun || !item.changed {
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"specialist %q exceeds ttl_days (generated_at preserved during metadata-only sync)",
					prescreens.RedactSecretsInText(item.relPath),
				))
			}
		}
	}

	if opts.DryRun || len(toWrite) == 0 {
		return res, nil
	}

	written := make([]syncPlanItem, 0, len(toWrite))
	rollback := func(cause error) error {
		var rbErrs []string
		for i := len(written) - 1; i >= 0; i-- {
			w := written[i]
			if rbErr := syncWriteFileAtomicInRoot(resolvedRepo, w.relPath, w.oldBytes, 0); rbErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("%q: %s", prescreens.RedactSecretsInText(w.relPath), prescreens.RedactSecretsInText(rbErr.Error())))
			}
		}
		if len(rbErrs) > 0 {
			return wrapSkillsError(
				cause,
				"%s (rollback errors: %s)",
				prescreens.RedactSecretsInText(cause.Error()),
				strings.Join(rbErrs, "; "),
			)
		}
		return cause
	}

	for _, item := range toWrite {
		if err := ctx.Err(); err != nil {
			return nil, rollback(err)
		}
		if wErr := syncWriteFileAtomicInRoot(resolvedRepo, item.relPath, item.newBytes, 0); wErr != nil {
			return nil, rollback(wrapSkillsError(
				wErr,
				"failed to write synced specialist %q: %s",
				prescreens.RedactSecretsInText(item.relPath),
				prescreens.RedactSecretsInText(wErr.Error()),
			))
		}
		written = append(written, item)
	}

	// Post-write verification: read back every written file inside fresh pinned
	// segment-verified os.Root handles and run full Gate A-E validation against
	// live pkt; roll back ALL writes on any failure.
	verifySpecRoot, _, vErr := openVerifiedSegmentsInRoot(resolvedRepo, repoDirSegs)
	if vErr != nil {
		return nil, rollback(wrapSkillsError(
			vErr,
			"post-write verification failed to open verified repo specialists directory %q: %s",
			prescreens.RedactSecretsInText(cleanedRepoDir),
			prescreens.RedactSecretsInText(vErr.Error()),
		))
	}

	verifyItem := func(item syncPlanItem) error {
		relDomain := path.Join(cleanedRepoDir, item.domain)
		dInfo, dErr := verifySpecRoot.Lstat(item.domain)
		if dErr != nil {
			return wrapSkillsError(
				dErr,
				"post-write verification failed to inspect specialist directory %q: %s",
				prescreens.RedactSecretsInText(relDomain),
				prescreens.RedactSecretsInText(dErr.Error()),
			)
		}
		if fsutil.IsInfoSymlinkOrJunction(dInfo) || !dInfo.IsDir() {
			return wrapSkillsError(
				fsutil.ErrSymlinkOrJunction,
				"post-write verification refused symlink or non-directory %q",
				prescreens.RedactSecretsInText(relDomain),
			)
		}
		domRoot, domErr := verifySpecRoot.OpenRoot(item.domain)
		if domErr != nil {
			return wrapSkillsError(
				domErr,
				"post-write verification failed to open specialist directory %q: %s",
				prescreens.RedactSecretsInText(relDomain),
				prescreens.RedactSecretsInText(domErr.Error()),
			)
		}
		defer domRoot.Close()

		domStat, domStatErr := domRoot.Stat(".")
		if domStatErr != nil {
			return wrapSkillsError(
				domStatErr,
				"post-write verification failed to stat specialist directory %q: %s",
				prescreens.RedactSecretsInText(relDomain),
				prescreens.RedactSecretsInText(domStatErr.Error()),
			)
		}
		if fsutil.IsInfoSymlinkOrJunction(domStat) || !domStat.IsDir() || !os.SameFile(dInfo, domStat) {
			return wrapSkillsError(
				fsutil.ErrSymlinkOrJunction,
				"post-write verification detected symlink swap on %q",
				prescreens.RedactSecretsInText(relDomain),
			)
		}

		fInfo, fErr := domRoot.Lstat("SKILL.md")
		if fErr != nil {
			return wrapSkillsError(
				fErr,
				"post-write verification failed to inspect %q: %s",
				prescreens.RedactSecretsInText(item.relPath),
				prescreens.RedactSecretsInText(fErr.Error()),
			)
		}
		if fsutil.IsInfoSymlinkOrJunction(fInfo) {
			return wrapSkillsError(
				fsutil.ErrSymlinkOrJunction,
				"post-write verification refused symlink or junction %q",
				prescreens.RedactSecretsInText(item.relPath),
			)
		}
		if !fInfo.Mode().IsRegular() {
			return wrapSkillsError(
				fsutil.ErrNotRegularFile,
				"post-write verification refused non-regular %q",
				prescreens.RedactSecretsInText(item.relPath),
			)
		}

		readBack, rbErr := fsutil.ReadRegularUTF8InOpenRoot(domRoot, "SKILL.md", item.relPath, MaxSkillReadBytes)
		if rbErr != nil {
			return wrapSkillsError(
				rbErr,
				"post-write verification failed to read %q: %s",
				prescreens.RedactSecretsInText(item.relPath),
				prescreens.RedactSecretsInText(rbErr.Error()),
			)
		}
		valRes, valErr := ValidateTailoredSkillContent(ctx, item.relPath, readBack, ValidateTailoredOptions{
			Domain:  item.domain,
			Config:  cfg,
			Context: pkt,
			Now:     opts.Now,
		})
		if valErr != nil {
			return wrapSkillsError(
				valErr,
				"post-write validation error for %q: %s",
				prescreens.RedactSecretsInText(item.relPath),
				prescreens.RedactSecretsInText(valErr.Error()),
			)
		}
		if !valRes.OK {
			return formatSyncValidationError(item.relPath, valRes)
		}
		switch valRes.Freshness {
		case FreshnessStaleVersion, FreshnessStaleFingerprint, FreshnessInvalid:
			return newSkillsError(
				"post-write validation reported unexpected freshness %q for %q",
				prescreens.RedactSecretsInText(string(valRes.Freshness)),
				prescreens.RedactSecretsInText(item.relPath),
			)
		case FreshnessStaleTTL:
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"specialist %q exceeds ttl_days (generated_at preserved during metadata-only sync)",
				prescreens.RedactSecretsInText(item.relPath),
			))
		}
		return nil
	}

	var verifyErr error
	for _, item := range written {
		if err := verifyItem(item); err != nil {
			verifyErr = err
			break
		}
	}
	_ = verifySpecRoot.Close()

	if verifyErr != nil {
		return nil, rollback(verifyErr)
	}

	return res, nil
}

func formatPreWriteSyncValidationError(relPath string, res *TailoredValidationResult) error {
	safeRel := prescreens.RedactSecretsInText(relPath)
	if res == nil || len(res.Errors) == 0 {
		return newSkillsError("validation failed for synced specialist %q", safeRel)
	}
	limit := len(res.Errors)
	if limit > 3 {
		limit = 3
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		e := res.Errors[i]
		parts = append(parts, fmt.Sprintf("[%s] %s", e.Code, prescreens.RedactSecretsInText(e.Message)))
	}
	suffix := ""
	if len(res.Errors) > limit {
		suffix = fmt.Sprintf(" (+%d more)", len(res.Errors)-limit)
	}
	return newSkillsError(
		"validation failed for synced specialist %q: %s%s",
		safeRel,
		strings.Join(parts, "; "),
		suffix,
	)
}

func formatSyncValidationError(relPath string, res *TailoredValidationResult) error {
	safeRel := prescreens.RedactSecretsInText(relPath)
	if res == nil || len(res.Errors) == 0 {
		return newSkillsError("post-write validation failed for synced specialist %q", safeRel)
	}
	limit := len(res.Errors)
	if limit > 3 {
		limit = 3
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		e := res.Errors[i]
		parts = append(parts, fmt.Sprintf("[%s] %s", e.Code, prescreens.RedactSecretsInText(e.Message)))
	}
	suffix := ""
	if len(res.Errors) > limit {
		suffix = fmt.Sprintf(" (+%d more)", len(res.Errors)-limit)
	}
	return newSkillsError(
		"post-write validation failed for synced specialist %q (rolled back): %s%s",
		safeRel,
		strings.Join(parts, "; "),
		suffix,
	)
}
