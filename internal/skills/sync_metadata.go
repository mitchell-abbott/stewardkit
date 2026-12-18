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
	Warnings       []string          `json:"warnings"`
}

// syncWriteFileAtomicInRoot is an internal seam so unit tests can deterministically
// simulate mid-transaction write failures and verify full byte-snapshot rollback.
var syncWriteFileAtomicInRoot = fsutil.WriteFileAtomicInRoot

type syncPlanItem struct {
	domain   string
	relPath  string
	oldBytes []byte
	newBytes []byte
	changed  bool
}

type rawTextLine struct {
	text  string
	eol   string
	start int
	end   int
}

func redactSyncText(s string) string {
	return prescreens.RedactSecretsInText(s)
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
	safeRel := redactSyncText(relPath)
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

// planFrontmatterMetadataSync surgically updates ONLY stewardkit_version,
// stack_manifest_hash, and rules_hash inside YAML frontmatter while strictly
// preserving generated_at, all other frontmatter keys/comments, original line
// endings (LF/CRLF), and the Markdown body verbatim.
func planFrontmatterMetadataSync(relPath, rawContent string, live TailorFingerprint) (string, bool, error) {
	safeRel := redactSyncText(relPath)
	split, err := splitRawFrontmatterStrict(relPath, rawContent)
	if err != nil {
		return "", false, err
	}

	targets := map[string]string{
		"stewardkit_version":  live.StewardKitVersion,
		"stack_manifest_hash": live.StackManifestHash,
		"rules_hash":          live.RulesHash,
	}
	counts := map[string]int{
		"stewardkit_version":  0,
		"stack_manifest_hash": 0,
		"rules_hash":          0,
	}

	rebuiltFM := make([]rawTextLine, len(split.fmLines))
	var (
		prevKey      string
		oldGenAtLine string
		genAtCount   int
		changed      bool
	)

	for idx, ln := range split.fmLines {
		lineNo := idx + 2
		raw := ln.text
		if strings.ContainsAny(raw, "\u0085\u2028\u2029") {
			return "", false, newSkillsError("specialist %q frontmatter line %d contains forbidden Unicode line-break character", safeRel, lineNo)
		}
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			rebuiltFM[idx] = ln
			continue
		}
		if isIndented {
			if _, isTarget := targets[prevKey]; isTarget || prevKey == "generated_at" {
				return "", false, newSkillsError(
					"specialist %q frontmatter key %q must not use multiline continuation (line %d)",
					safeRel,
					redactSyncText(sanitizeFact(prevKey)),
					lineNo,
				)
			}
			rebuiltFM[idx] = ln
			continue
		}
		if strings.TrimRight(raw, " \t") == "..." {
			return "", false, newSkillsError("specialist %q frontmatter line %d contains forbidden YAML document-end marker '...'", safeRel, lineNo)
		}

		colonIdx := strings.IndexByte(raw, ':')
		if colonIdx <= 0 {
			return "", false, newSkillsError("specialist %q has malformed frontmatter mapping on line %d", safeRel, lineNo)
		}
		if colonIdx+1 < len(raw) && raw[colonIdx+1] != ' ' && raw[colonIdx+1] != '\t' {
			return "", false, newSkillsError("specialist %q frontmatter line %d must have space or EOL after ':'", safeRel, lineNo)
		}

		rawKey := strings.TrimRight(raw[:colonIdx], " \t")
		lowerKey := strings.ToLower(rawKey)
		prevKey = lowerKey

		if lowerKey == "generated_at" {
			genAtCount++
			if genAtCount > 1 {
				return "", false, newSkillsError("specialist %q has duplicate frontmatter key %q (line %d)", safeRel, "generated_at", lineNo)
			}
			oldGenAtLine = raw
			rebuiltFM[idx] = ln
			continue
		}

		targetVal, isTarget := targets[lowerKey]
		if !isTarget {
			rebuiltFM[idx] = ln
			continue
		}
		if rawKey != lowerKey {
			return "", false, newSkillsError(
				"specialist %q frontmatter key %q must use canonical lowercase %q (line %d)",
				safeRel,
				redactSyncText(sanitizeFact(rawKey)),
				lowerKey,
				lineNo,
			)
		}

		counts[lowerKey]++
		if counts[lowerKey] > 1 {
			return "", false, newSkillsError("specialist %q has duplicate frontmatter key %q (line %d)", safeRel, lowerKey, lineNo)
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
			return "", false, newSkillsError("specialist %q is missing required frontmatter key %q", safeRel, reqKey)
		case 1:
			// ok
		default:
			return "", false, newSkillsError("specialist %q has duplicate frontmatter key %q (%d occurrences)", safeRel, reqKey, counts[reqKey])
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
		return "", false, wrapSkillsError(reErr, "internal invariant failure re-splitting synced frontmatter for %q: %v", safeRel, redactSyncText(reErr.Error()))
	}
	if newSplit.body != split.body {
		return "", false, newSkillsError("internal invariant failure: Markdown body changed while syncing frontmatter for %q", safeRel)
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
		return "", false, newSkillsError("internal invariant failure: frontmatter 'generated_at' changed while syncing %q", safeRel)
	}
	oldFM := ParseFrontmatter(rawContent)
	newFM := ParseFrontmatter(newContent)
	if oldFM != nil && newFM != nil && oldFM["generated_at"] != newFM["generated_at"] {
		return "", false, newSkillsError("internal invariant failure: parsed 'generated_at' value changed while syncing %q", safeRel)
	}
	if changed != (newContent != rawContent) {
		return "", false, newSkillsError("internal invariant failure: change detection mismatch for %q", safeRel)
	}

	return newContent, changed, nil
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
		return nil, wrapSkillsError(err, "unable to expand repository root %q: %s", redactSyncText(opts.RepoRoot), redactSyncText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve repository directory %q: %s", redactSyncText(opts.RepoRoot), redactSyncText(err.Error()))
	}
	repoInfo, statErr := os.Stat(resolvedRepo)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, newSkillsError("repository directory does not exist: %q", redactSyncText(opts.RepoRoot))
		}
		return nil, wrapSkillsError(statErr, "unable to inspect repository directory %q: %s", redactSyncText(opts.RepoRoot), redactSyncText(statErr.Error()))
	}
	if !repoInfo.IsDir() {
		return nil, newSkillsError("repository path is not a directory: %q", redactSyncText(resolvedRepo))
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
			redactSyncText(sanitizeFact(cfg.Specialists.Storage)),
		)
	}

	repoDir := cfg.Specialists.RepoDir
	if strings.TrimSpace(repoDir) == "" {
		repoDir = config.DefaultSpecialistsRepoDir
	}
	specCheck := config.DefaultSpecialistsConfig()
	specCheck.RepoDir = repoDir
	if err := specCheck.Validate(); err != nil {
		return nil, wrapSkillsError(err, "invalid specialists.repo_dir: %s", redactSyncText(err.Error()))
	}
	cleanedRepoDir := specCheck.RepoDir
	if _, err := fsutil.EnsureContained(resolvedRepo, cleanedRepoDir); err != nil {
		return nil, wrapSkillsError(err, "specialists.repo_dir containment check failed: %s", redactSyncText(err.Error()))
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
		Warnings:       warnings,
	}

	rootHandle, err := openVerifiedDirRoot(resolvedRepo)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to open verified repository root %q: %s", redactSyncText(resolvedRepo), redactSyncText(err.Error()))
	}
	rootClosed := false
	closeRoot := func() {
		if !rootClosed && rootHandle != nil {
			_ = rootHandle.Close()
			rootClosed = true
		}
	}
	defer closeRoot()

	// Verify every ancestor segment of cleanedRepoDir strictly inside rootHandle.
	rawSegs := strings.Split(cleanedRepoDir, "/")
	curSegs := make([]string, 0, len(rawSegs))
	var leafDirLstat os.FileInfo
	for _, seg := range rawSegs {
		if seg == "" || seg == "." {
			continue
		}
		curSegs = append(curSegs, seg)
		relPrefix := strings.Join(curSegs, "/")
		info, lerr := rootHandle.Lstat(relPrefix)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				closeRoot()
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"repo specialists directory %q does not exist; nothing to sync",
					redactSyncText(cleanedRepoDir),
				))
				return res, nil
			}
			return nil, wrapSkillsError(lerr, "unable to inspect specialists directory segment %q: %s", redactSyncText(relPrefix), redactSyncText(lerr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory in repo specialists path %q", redactSyncText(relPrefix))
		}
		if !info.IsDir() {
			return nil, newSkillsError("repo specialists path component %q is not a directory", redactSyncText(relPrefix))
		}
		leafDirLstat = info
	}
	if leafDirLstat == nil {
		return nil, newSkillsError("invalid specialists.repo_dir %q", redactSyncText(cleanedRepoDir))
	}

	// Open cleanedRepoDir inside rootHandle, confirm SameFile, and bound ReadDir to 512 entries.
	dirFile, err := rootHandle.Open(cleanedRepoDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			closeRoot()
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"repo specialists directory %q does not exist; nothing to sync",
				redactSyncText(cleanedRepoDir),
			))
			return res, nil
		}
		return nil, wrapSkillsError(err, "unable to open repo specialists directory %q: %s", redactSyncText(cleanedRepoDir), redactSyncText(err.Error()))
	}
	dirStat, statDirErr := dirFile.Stat()
	if statDirErr != nil {
		_ = dirFile.Close()
		return nil, wrapSkillsError(statDirErr, "unable to stat repo specialists directory %q: %s", redactSyncText(cleanedRepoDir), redactSyncText(statDirErr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(dirStat) || !dirStat.IsDir() || !os.SameFile(leafDirLstat, dirStat) {
		_ = dirFile.Close()
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "repo specialists directory %q resolved through symlink or changed during open", redactSyncText(cleanedRepoDir))
	}
	entries, readErr := dirFile.ReadDir(maxStoreDirEntries + 1)
	_ = dirFile.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, wrapSkillsError(readErr, "unable to list repo specialists directory %q: %s", redactSyncText(cleanedRepoDir), redactSyncText(readErr.Error()))
	}
	if len(entries) > maxStoreDirEntries {
		return nil, newSkillsError(
			"repo specialists directory %q exceeds maximum %d entries",
			redactSyncText(cleanedRepoDir),
			maxStoreDirEntries,
		)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	// Discover, read, and plan all surgical frontmatter edits in memory BEFORE writing anything.
	toWrite := make([]syncPlanItem, 0, len(entries))

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		relDomain := path.Join(cleanedRepoDir, name)
		dInfo, dErr := rootHandle.Lstat(relDomain)
		if dErr != nil {
			return nil, wrapSkillsError(dErr, "unable to inspect specialist entry %q: %s", redactSyncText(relDomain), redactSyncText(dErr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(dInfo) {
			return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction entry %q in repo specialists directory", redactSyncText(relDomain))
		}
		if !dInfo.IsDir() {
			return nil, newSkillsError("refusing non-directory entry %q in repo specialists directory", redactSyncText(relDomain))
		}
		slug, slugErr := ValidateDomainSlug(name)
		if slugErr != nil {
			return nil, wrapSkillsError(slugErr, "invalid specialist domain directory %q: %s", redactSyncText(relDomain), redactSyncText(slugErr.Error()))
		}

		relSkill := path.Join(cleanedRepoDir, slug, "SKILL.md")
		fInfo, fErr := rootHandle.Lstat(relSkill)
		if fErr != nil {
			if errors.Is(fErr, os.ErrNotExist) {
				return nil, newSkillsError("missing SKILL.md in specialist directory %q", redactSyncText(relDomain))
			}
			return nil, wrapSkillsError(fErr, "unable to inspect specialist file %q: %s", redactSyncText(relSkill), redactSyncText(fErr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(fInfo) {
			return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction specialist file %q", redactSyncText(relSkill))
		}
		if !fInfo.Mode().IsRegular() {
			return nil, wrapSkillsError(fsutil.ErrNotRegularFile, "refusing non-regular specialist file %q", redactSyncText(relSkill))
		}
		if fInfo.Size() > MaxSkillReadBytes {
			return nil, wrapSkillsError(
				&fsutil.FileTooLargeError{Path: relSkill, MaxBytes: MaxSkillReadBytes},
				"specialist file %q exceeds maximum size (%d bytes)",
				redactSyncText(relSkill),
				MaxSkillReadBytes,
			)
		}

		rawText, readSkillErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relSkill, relSkill, MaxSkillReadBytes)
		if readSkillErr != nil {
			return nil, wrapSkillsError(readSkillErr, "unable to read specialist file %q: %s", redactSyncText(relSkill), redactSyncText(readSkillErr.Error()))
		}

		updatedText, changed, planErr := planFrontmatterMetadataSync(relSkill, rawText, pkt.Fingerprint)
		if planErr != nil {
			return nil, planErr
		}

		item := syncPlanItem{
			domain:   slug,
			relPath:  relSkill,
			oldBytes: []byte(rawText),
			newBytes: []byte(updatedText),
			changed:  changed,
		}
		if changed {
			res.UpdatedFiles = append(res.UpdatedFiles, relSkill)
			toWrite = append(toWrite, item)
		} else {
			res.UnchangedFiles = append(res.UnchangedFiles, relSkill)
		}
	}

	// Close rootHandle before returning or performing atomic writes (Windows-safe).
	closeRoot()

	if opts.DryRun || len(toWrite) == 0 {
		return res, nil
	}

	written := make([]syncPlanItem, 0, len(toWrite))
	rollback := func(cause error) error {
		var rbErrs []string
		for i := len(written) - 1; i >= 0; i-- {
			w := written[i]
			if rbErr := syncWriteFileAtomicInRoot(resolvedRepo, w.relPath, w.oldBytes, 0); rbErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("%q: %s", redactSyncText(w.relPath), redactSyncText(rbErr.Error())))
			}
		}
		if len(rbErrs) > 0 {
			return wrapSkillsError(
				cause,
				"%s (rollback errors: %s)",
				redactSyncText(cause.Error()),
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
				redactSyncText(item.relPath),
				redactSyncText(wErr.Error()),
			))
		}
		written = append(written, item)
	}

	// Post-write verification: read back every written file inside a fresh verified os.Root
	// and run full Gate A-E validation against live pkt; roll back ALL writes on any failure.
	verifyRoot, vErr := openVerifiedDirRoot(resolvedRepo)
	if vErr != nil {
		return nil, rollback(wrapSkillsError(
			vErr,
			"post-write verification failed to open repository root %q: %s",
			redactSyncText(resolvedRepo),
			redactSyncText(vErr.Error()),
		))
	}
	var verifyErr error
	for _, item := range written {
		readBack, rbErr := fsutil.ReadRegularUTF8InOpenRoot(verifyRoot, item.relPath, item.relPath, MaxSkillReadBytes)
		if rbErr != nil {
			verifyErr = wrapSkillsError(
				rbErr,
				"post-write verification failed to read %q: %s",
				redactSyncText(item.relPath),
				redactSyncText(rbErr.Error()),
			)
			break
		}
		valRes, valErr := ValidateTailoredSkillContent(ctx, item.relPath, readBack, ValidateTailoredOptions{
			Domain:  item.domain,
			Config:  cfg,
			Context: pkt,
			Now:     opts.Now,
		})
		if valErr != nil {
			verifyErr = wrapSkillsError(
				valErr,
				"post-write validation error for %q: %s",
				redactSyncText(item.relPath),
				redactSyncText(valErr.Error()),
			)
			break
		}
		if !valRes.OK {
			verifyErr = formatSyncValidationError(item.relPath, valRes)
			break
		}
		switch valRes.Freshness {
		case FreshnessStaleVersion, FreshnessStaleFingerprint, FreshnessInvalid:
			verifyErr = newSkillsError(
				"post-write validation reported unexpected freshness %q for %q",
				string(valRes.Freshness),
				redactSyncText(item.relPath),
			)
		case FreshnessStaleTTL:
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"specialist %q exceeds ttl_days (generated_at preserved during metadata-only sync)",
				redactSyncText(item.relPath),
			))
		}
		if verifyErr != nil {
			break
		}
	}
	_ = verifyRoot.Close()

	if verifyErr != nil {
		return nil, rollback(verifyErr)
	}

	return res, nil
}

func formatSyncValidationError(relPath string, res *TailoredValidationResult) error {
	safeRel := redactSyncText(relPath)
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
		parts = append(parts, fmt.Sprintf("[%s] %s", e.Code, redactSyncText(e.Message)))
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
