package sweepreceipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	specLockFileName       = "spec.lock"
	maxBranchLen           = 255
	maxBranchSlugLen       = 32
	maxSpecStoreDirEntries = 2048
)

// SpecBranchKey validates branch fail-closed against empty, >255 bytes,
// NUL/control characters, leading '-', and gitutil.ValidateGitRef semantics,
// returning a deterministic filesystem-safe key `<safe-slug>-<sha256(branch)[:12]>`
// immune to '/', '..', Unicode, and case-insensitive collisions.
func SpecBranchKey(branch string) (string, error) {
	if branch == "" {
		return "", newReceiptError("branch name must not be empty")
	}
	if len(branch) > maxBranchLen {
		return "", newReceiptError("branch name exceeds maximum length of %d bytes", maxBranchLen)
	}
	if strings.HasPrefix(branch, "-") {
		return "", newReceiptError("invalid branch name %q: must not start with '-'", sanitizeSpecInline(branch))
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "@{") || strings.Contains(branch, "//") ||
		strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") || strings.ContainsAny(branch, " \t\\") {
		return "", newReceiptError("invalid branch name %q: contains forbidden git branch sequence", sanitizeSpecInline(branch))
	}
	for i := 0; i < len(branch); i++ {
		b := branch[i]
		if b < 0x20 || b == 0x7f {
			return "", newReceiptError("invalid branch name %q: contains control character", sanitizeSpecInline(branch))
		}
	}
	if err := gitutil.ValidateGitRef(branch); err != nil {
		return "", wrapReceiptError(err, "invalid branch name %q: %s", sanitizeSpecInline(branch), prescreens.RedactSecretsInText(err.Error()))
	}

	var slug strings.Builder
	slug.Grow(maxBranchSlugLen)
	prevDash := false
	for i := 0; i < len(branch) && slug.Len() < maxBranchSlugLen; i++ {
		c := branch[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			slug.WriteByte(c)
			prevDash = false
		} else if slug.Len() > 0 && !prevDash {
			slug.WriteByte('-')
			prevDash = true
		}
	}
	cleanSlug := strings.Trim(slug.String(), "-")
	if cleanSlug == "" {
		cleanSlug = "branch"
	}

	sum := sha256.Sum256([]byte(branch))
	hashHex := hex.EncodeToString(sum[:])[:12]
	return cleanSlug + "-" + hashHex, nil
}

// ResolveSpecStoreDir computes the external, zero-footprint Architect Spec
// directory for repoRoot (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/specs`
// on POSIX, `%LOCALAPPDATA%\stewardkit\repos\<repo-id>\specs` on Windows),
// strictly respecting resolveOpts.HomeDir without creating directories on disk.
func ResolveSpecStoreDir(repoRoot string, resolveOpts config.ResolveOptions) (string, error) {
	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return "", err
	}
	return specStoreDir(loc), nil
}

func specStoreDir(loc storeLocation) string {
	return fsutil.JoinPreservingRawSegments(filepath.Dir(loc.storeDir), []string{"specs"})
}

func specStoreSegments(loc storeLocation) []string {
	return []string{"stewardkit", "repos", loc.repoID, "specs"}
}

func openSpecsStore(loc storeLocation) (specsRoot *os.Root, specsAbs string, exists bool, err error) {
	root, abs, openErr := fsutil.OpenVerifiedSegmentsInRoot(loc.stateBase, specStoreSegments(loc))
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, specStoreDir(loc), false, nil
		}
		return nil, specStoreDir(loc), false, wrapReceiptError(
			openErr,
			"unable to open architect spec store: %s",
			prescreens.RedactSecretsInText(openErr.Error()),
		)
	}
	return root, abs, true, nil
}

func ensureSpecsStore(loc storeLocation) (specsRoot *os.Root, specsAbs string, resolvedBase string, err error) {
	resolvedBase, err = fsutil.ValidateDirPathNoSymlinkLeaf(loc.stateBase)
	if err != nil {
		return nil, "", "", wrapReceiptError(
			err,
			"invalid architect spec state directory %q: %s",
			prescreens.RedactSecretsInText(loc.stateBase),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	specsRoot, specsAbs, err = fsutil.EnsureVerifiedSegmentsInRoot(
		resolvedBase,
		specStoreSegments(loc),
		receiptStoreDirPerm,
	)
	if err != nil {
		return nil, "", "", wrapReceiptError(
			err,
			"unable to prepare architect spec store: %s",
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	return specsRoot, specsAbs, resolvedBase, nil
}

func readSpecMetadataInOpenRoot(specsRoot *os.Root, fileName, fullPath string) (*ArchitectSpecMetadata, bool, error) {
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(specsRoot, fileName, fullPath, maxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, wrapReceiptError(
			readErr,
			"unable to read architect spec metadata %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}
	var meta ArchitectSpecMetadata
	if jerr := json.Unmarshal([]byte(rawText), &meta); jerr != nil {
		return nil, false, wrapReceiptError(
			jerr,
			"corrupt architect spec metadata JSON at %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if meta.SchemaVersion != ArchitectSpecSchemaVersion {
		return nil, false, newReceiptError(
			"unsupported architect spec metadata schema_version %d at %s",
			meta.SchemaVersion,
			prescreens.RedactSecretsInText(fullPath),
		)
	}
	if meta.OwnerCheckinReasons == nil {
		meta.OwnerCheckinReasons = []string{}
	}
	if meta.ProposedPaths == nil {
		meta.ProposedPaths = []string{}
	}
	if meta.Revisions == nil {
		meta.Revisions = []SpecRevisionEntry{}
	}
	return &meta, true, nil
}

func shouldEnforceArchitectProvenance(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Profile), "strict") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Specialists.ModelRouting), "inherit") {
		return false
	}
	archHandoff := strings.ToLower(strings.TrimSpace(cfg.Specialists.ArchitectHandoff))
	if archHandoff == "" {
		archHandoff = config.DefaultSpecialistsArchitectHandoff
	}
	return archHandoff != "off"
}

func modelMaxTierForEntry(model, harness string, tierMap map[string]config.HarnessTierMap) (mapped bool, maxTier string) {
	want := strings.TrimSpace(model)
	if want == "" || len(tierMap) == 0 {
		return false, ""
	}
	var (
		inTier            bool
		tierMaxTier       string
		inArchitectDomain bool
	)
	checkHarnessMap := func(hm config.HarnessTierMap) {
		for _, tier := range config.ValidModelTiers {
			for _, candidate := range hm.TierModels(tier) {
				if strings.EqualFold(strings.TrimSpace(candidate), want) {
					inTier = true
					if tierMaxTier == "" || config.ModelTierRank(tier) > config.ModelTierRank(tierMaxTier) {
						tierMaxTier = tier
					}
				}
			}
		}
		for _, candidate := range hm.Domains["architect"] {
			if strings.EqualFold(strings.TrimSpace(candidate), want) {
				inArchitectDomain = true
			}
		}
	}
	normHarness := strings.ToLower(strings.TrimSpace(harness))
	if normHarness != "" {
		hm, ok := tierMap[normHarness]
		if !ok || hm.IsEmpty() {
			return false, ""
		}
		checkHarnessMap(hm)
	} else {
		for _, hm := range tierMap {
			if hm.IsEmpty() {
				continue
			}
			checkHarnessMap(hm)
		}
	}
	// When a model appears in any tier key (even alongside .domains.architect),
	// conservatively return the highest tier-key rank so .domains.architect
	// cannot bypass a below-floor TierModels mapping.
	if inTier {
		return true, tierMaxTier
	}
	if inArchitectDomain {
		archMinTier, _ := skills.DomainMinFloor("architect")
		return true, archMinTier
	}
	return false, ""
}

func verifyArchitectSpawnProvenance(
	ctx context.Context,
	repoRoot string,
	loc storeLocation,
	cfg *config.Config,
	existing *ArchitectSpecMetadata,
	opts SaveSpecOptions,
) ([]string, error) {
	if !shouldEnforceArchitectProvenance(cfg) {
		return nil, nil
	}
	entries, spawnLogExists, err := loadObservedSpawnsFromStoreWithPresence(loc)
	if err != nil {
		return nil, err
	}
	minTier, minEffort := skills.DomainMinFloor("architect")

	hooksActive := true
	if opts.SubagentSpawnHooksActive != nil {
		hooksActive = *opts.SubagentSpawnHooksActive
	}
	if !hooksActive && !spawnLogExists {
		if strings.TrimSpace(sanitizeSpecInline(opts.AgentID)) == "" {
			if existing != nil {
				return nil, newReceiptError(
					"architect spec v%d requires --agent-id <id> and --reason <why> when spawn_log.json is unavailable (no subagent-spawn StewardKit hook installed)",
					existing.Revision+1,
				)
			}
			return nil, newReceiptError(
				"architect spec v1 requires --agent-id <id> when spawn_log.json is unavailable (no subagent-spawn StewardKit hook installed)",
			)
		}
		if existing != nil && strings.TrimSpace(sanitizeSpecInline(opts.Reason)) == "" {
			return nil, newReceiptError(
				"architect spec v%d requires --reason <why> when spawn_log.json is unavailable (no subagent-spawn StewardKit hook installed)",
				existing.Revision+1,
			)
		}
		return []string{
			"strict architect provenance: spawn_log.json unavailable (no subagent-spawn StewardKit hook installed); verified --agent-id only",
		}, nil
	}

	var existingUpdatedAt time.Time
	if existing != nil {
		ts, ok := parseObservedSpawnTimestamp(existing.UpdatedAt)
		if !ok {
			return nil, newReceiptError(
				"architect spec provenance check failed: existing updated_at %q is not a valid RFC3339 timestamp; re-run architect (>= %s/%s) and verify spec metadata",
				sanitizeSpecInline(existing.UpdatedAt),
				minTier,
				minEffort,
			)
		}
		existingUpdatedAt = ts
	}

	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		if strings.ToLower(strings.TrimSpace(entry.Domain)) != "architect" {
			continue
		}
		entryTS, ok := parseObservedSpawnTimestamp(entry.Timestamp)
		if !ok {
			continue
		}
		if existing != nil && !entryTS.After(existingUpdatedAt) {
			continue
		}
		model := strings.ToLower(strings.TrimSpace(entry.Model))
		resolvedTier := strings.ToLower(strings.TrimSpace(entry.ResolvedTier))
		resolvedEffort := strings.ToLower(strings.TrimSpace(entry.ResolvedEffort))

		if resolvedTier != "" && !config.ModelTierMeetsFloor(resolvedTier, minTier) {
			continue
		}
		if resolvedEffort != "" && !config.EffortMeetsFloor(resolvedEffort, minEffort) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(entry.Source), "inherit_exempt") || (entry.ModelCapable != nil && !*entry.ModelCapable) {
			return nil, nil
		}
		if model == "" || model == "inherit" {
			if resolvedTier != "" {
				return nil, nil
			}
			continue
		}
		if resolvedTier == "" {
			if mapped, maxTier := modelMaxTierForEntry(model, entry.Harness, cfg.Specialists.TierMap); mapped && maxTier != "" && !config.ModelTierMeetsFloor(maxTier, minTier) {
				continue
			}
		}
		return nil, nil
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if opts.DryRun {
		valid, peekErr := peekAllowOnceValid(ctx, loc, AllowActionArchitectSpec, nowFn)
		if peekErr != nil {
			return nil, peekErr
		}
		if valid {
			return []string{"strict architect provenance: allow-once override matched (dry-run; token not consumed)"}, nil
		}
	} else {
		allowRes, allowErr := ConsumeAllowOnce(ctx, repoRoot, AllowActionArchitectSpec, AllowOnceOptions{
			HomeDir:  opts.ResolveOpts.HomeDir,
			Config:   cfg,
			Env:      opts.ResolveOpts.Env,
			Platform: opts.ResolveOpts.Platform,
			Now:      opts.Now,
		})
		if allowErr != nil {
			return nil, allowErr
		}
		if allowRes != nil && allowRes.Consumed {
			return []string{"strict architect provenance: overridden via single-use allow-once token (architect-spec)"}, nil
		}
	}

	if existing != nil {
		return nil, newReceiptError(
			"architect spec v%d requires a fresh observed architect spawn (>= %s/%s) newer than %s before running 'stewardkit spec save'; invoke the architect specialist and retry",
			existing.Revision+1,
			minTier,
			minEffort,
			sanitizeSpecInline(existing.UpdatedAt),
		)
	}
	return nil, newReceiptError(
		"architect spec v1 requires a qualifying observed architect spawn (>= %s/%s) in spawn_log.json before running 'stewardkit spec save'; invoke the architect specialist and retry",
		minTier,
		minEffort,
	)
}

// SaveBranchSpec validates rawMarkdown and atomically persists `<key>.md` and
// `<key>.json` (0600) in the external zero-footprint per-branch spec store
// under `spec.lock`, incrementing monotonic revisions and capping revision
// history at MaxSpecRevisionEntries (32). Fails closed on config.ModeExcluded.
func SaveBranchSpec(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	branch string,
	rawMarkdown string,
	opts SaveSpecOptions,
) (*SaveSpecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return nil, newReceiptError("cannot save architect spec in excluded repository")
	}
	mode := config.ModeGlobal
	if cfg != nil && cfg.Mode != "" {
		mode = cfg.Mode
	}

	branchKey, err := SpecBranchKey(branch)
	if err != nil {
		return nil, err
	}

	reason := strings.TrimSpace(opts.Reason)
	if utf8.RuneCountInString(reason) > maxSpecReasonRunes {
		return nil, newReceiptError("architect spec revision reason exceeds maximum length of %d characters", maxSpecReasonRunes)
	}

	valRes, err := ValidateArchitectSpec(repoRoot, cfg, rawMarkdown, ValidateSpecOptions{
		ModelTier: opts.ModelTier,
		Effort:    opts.Effort,
	})
	if err != nil {
		return nil, err
	}
	if !valRes.OK {
		return nil, newReceiptError("architect spec validation failed: %s", strings.Join(valRes.Errors, "; "))
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, mode, opts.ResolveOpts)
	if err != nil {
		return nil, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	mdFileName := branchKey + ".md"
	metaFileName := branchKey + ".json"

	redactedMarkdown := prescreens.RedactSecretsInText(rawMarkdown)
	mdSum := sha256.Sum256([]byte(redactedMarkdown))
	specSHA := hex.EncodeToString(mdSum[:])

	agentID := truncateUTF8Runes(sanitizeSpecInline(strings.TrimSpace(opts.AgentID)), maxStampFieldRunes)

	buildMetadata := func(existing *ArchitectSpecMetadata, now time.Time) *ArchitectSpecMetadata {
		nowStr := now.UTC().Format(time.RFC3339Nano)
		revision := 1
		createdAt := nowStr
		var revisions []SpecRevisionEntry
		if existing != nil {
			if existing.Revision > 0 {
				revision = existing.Revision + 1
			}
			if strings.TrimSpace(existing.CreatedAt) != "" {
				createdAt = existing.CreatedAt
			}
			revisions = append(revisions, existing.Revisions...)
		}
		revisions = append(revisions, SpecRevisionEntry{
			Revision:      revision,
			UpdatedAt:     nowStr,
			Reason:        sanitizeSpecInline(reason),
			SpecSHA256:    specSHA,
			AuthorAgentID: agentID,
		})
		if len(revisions) > MaxSpecRevisionEntries {
			revisions = revisions[len(revisions)-MaxSpecRevisionEntries:]
		}
		return &ArchitectSpecMetadata{
			SchemaVersion:        ArchitectSpecSchemaVersion,
			Branch:               branch,
			Revision:             revision,
			CreatedAt:            createdAt,
			UpdatedAt:            nowStr,
			SpecSHA256:           specSHA,
			AuthorModelTier:      strings.ToLower(strings.TrimSpace(opts.ModelTier)),
			AuthorEffort:         strings.ToLower(strings.TrimSpace(opts.Effort)),
			AuthorAgentID:        agentID,
			OwnerCheckinRequired: valRes.OwnerCheckinRequired,
			OwnerCheckinReasons:  valRes.OwnerCheckinReasons,
			ProposedPaths:        valRes.ProposedPaths,
			HasOpenDecisions:     valRes.HasOpenDecisions,
			Revisions:            revisions,
		}
	}

	if opts.DryRun {
		var existing *ArchitectSpecMetadata
		specsRoot, specsAbs, exists, openErr := openSpecsStore(loc)
		if openErr != nil {
			return nil, openErr
		}
		if exists {
			defer specsRoot.Close()
			ex, found, readErr := readSpecMetadataInOpenRoot(specsRoot, metaFileName, filepath.Join(specsAbs, metaFileName))
			if readErr != nil {
				return nil, readErr
			}
			if found {
				existing = ex
			}
		}
		provWarnings, provErr := verifyArchitectSpawnProvenance(ctx, repoRoot, loc, cfg, existing, opts)
		if provErr != nil {
			return nil, provErr
		}
		warnings := append([]string(nil), valRes.Warnings...)
		warnings = append(warnings, provWarnings...)
		meta := buildMetadata(existing, nowFn())
		return &SaveSpecResult{
			OK:                   true,
			Mode:                 mode,
			DryRun:               true,
			Branch:               branch,
			BranchKey:            branchKey,
			SpecPath:             filepath.Join(specsAbs, mdFileName),
			MetaPath:             filepath.Join(specsAbs, metaFileName),
			Revision:             meta.Revision,
			OwnerCheckinRequired: meta.OwnerCheckinRequired,
			OwnerCheckinReasons:  meta.OwnerCheckinReasons,
			ProposedPaths:        meta.ProposedPaths,
			HasOpenDecisions:     meta.HasOpenDecisions,
			Warnings:             warnings,
			Metadata:             meta,
		}, nil
	}

	specsRoot, specsAbs, resolvedBase, err := ensureSpecsStore(loc)
	if err != nil {
		return nil, err
	}
	defer specsRoot.Close()

	unlock, err := acquireStoreLockWithOptions(
		ctx,
		specsRoot,
		specsAbs,
		specLockFileName,
		"architect spec lock",
		nowFn,
		allowOnceLockTimeout,
		func(err error) bool { return isTransientWindowsLockErr(runtime.GOOS, err) },
	)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var existing *ArchitectSpecMetadata
	ex, found, readErr := readSpecMetadataInOpenRoot(specsRoot, metaFileName, filepath.Join(specsAbs, metaFileName))
	if readErr != nil {
		return nil, readErr
	}
	if found {
		existing = ex
	}
	provWarnings, provErr := verifyArchitectSpawnProvenance(ctx, repoRoot, loc, cfg, existing, opts)
	if provErr != nil {
		return nil, provErr
	}
	warnings := append([]string(nil), valRes.Warnings...)
	warnings = append(warnings, provWarnings...)

	meta := buildMetadata(existing, nowFn())

	metaPayload, merr := prescreens.MarshalJSONNoEscape(meta)
	if merr != nil {
		return nil, wrapReceiptError(merr, "unable to encode architect spec metadata JSON: %s", prescreens.RedactSecretsInText(merr.Error()))
	}
	if len(metaPayload) == 0 || metaPayload[len(metaPayload)-1] != '\n' {
		metaPayload = append(metaPayload, '\n')
	}
	if int64(len(metaPayload)) > maxReceiptBytes {
		return nil, newReceiptError("architect spec metadata JSON exceeds maximum size of %d bytes", maxReceiptBytes)
	}

	mdRelPath := path.Join("stewardkit", "repos", loc.repoID, "specs", mdFileName)
	metaRelPath := path.Join("stewardkit", "repos", loc.repoID, "specs", metaFileName)

	if werr := fsutil.WriteFileAtomicInRoot(resolvedBase, mdRelPath, []byte(redactedMarkdown), receiptStoreFilePerm); werr != nil {
		return nil, wrapReceiptError(werr, "unable to persist architect spec markdown: %s", prescreens.RedactSecretsInText(werr.Error()))
	}
	if werr := fsutil.WriteFileAtomicInRoot(resolvedBase, metaRelPath, metaPayload, receiptStoreFilePerm); werr != nil {
		return nil, wrapReceiptError(werr, "unable to persist architect spec metadata: %s", prescreens.RedactSecretsInText(werr.Error()))
	}

	return &SaveSpecResult{
		OK:                   true,
		Mode:                 mode,
		DryRun:               false,
		Branch:               branch,
		BranchKey:            branchKey,
		SpecPath:             filepath.Join(specsAbs, mdFileName),
		MetaPath:             filepath.Join(specsAbs, metaFileName),
		Revision:             meta.Revision,
		OwnerCheckinRequired: meta.OwnerCheckinRequired,
		OwnerCheckinReasons:  meta.OwnerCheckinReasons,
		ProposedPaths:        meta.ProposedPaths,
		HasOpenDecisions:     meta.HasOpenDecisions,
		Warnings:             warnings,
		Metadata:             meta,
	}, nil
}

// LoadBranchSpec loads the active branch's external Architect Spec metadata and
// Markdown body via os.Root with symlink/junction and <= 64 KiB enforcement.
// Returns Exists=false with zero disk I/O when mode == config.ModeExcluded.
func LoadBranchSpec(
	repoRoot string,
	mode string,
	branch string,
	resolveOpts config.ResolveOptions,
) (*ShowSpecResult, error) {
	if mode == config.ModeExcluded {
		return &ShowSpecResult{
			OK:     true,
			Mode:   mode,
			Exists: false,
			Branch: branch,
		}, nil
	}

	branchKey, err := SpecBranchKey(branch)
	if err != nil {
		return nil, err
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	mdFileName := branchKey + ".md"
	metaFileName := branchKey + ".json"

	specsRoot, specsAbs, exists, err := openSpecsStore(loc)
	if err != nil {
		return nil, err
	}
	specPath := filepath.Join(specsAbs, mdFileName)
	metaPath := filepath.Join(specsAbs, metaFileName)
	if !exists {
		return &ShowSpecResult{
			OK:        true,
			Mode:      mode,
			Exists:    false,
			Branch:    branch,
			BranchKey: branchKey,
			SpecPath:  specPath,
			MetaPath:  metaPath,
		}, nil
	}
	defer specsRoot.Close()

	meta, metaFound, err := readSpecMetadataInOpenRoot(specsRoot, metaFileName, metaPath)
	if err != nil {
		return nil, err
	}
	if !metaFound {
		return &ShowSpecResult{
			OK:        true,
			Mode:      mode,
			Exists:    false,
			Branch:    branch,
			BranchKey: branchKey,
			SpecPath:  specPath,
			MetaPath:  metaPath,
		}, nil
	}

	mdText, readErr := fsutil.ReadRegularUTF8InOpenRoot(specsRoot, mdFileName, specPath, MaxArchitectSpecBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, newReceiptError(
				"architect spec integrity error: metadata exists at %s but markdown spec %s is missing",
				prescreens.RedactSecretsInText(metaPath),
				prescreens.RedactSecretsInText(specPath),
			)
		}
		return nil, wrapReceiptError(
			readErr,
			"unable to read architect spec %s: %s",
			prescreens.RedactSecretsInText(specPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}
	if strings.IndexByte(mdText, 0) >= 0 {
		return nil, newReceiptError("architect spec %s contains NUL byte", prescreens.RedactSecretsInText(specPath))
	}
	mdSum := sha256.Sum256([]byte(mdText))
	actualSHA := hex.EncodeToString(mdSum[:])
	if meta.SpecSHA256 != actualSHA {
		return nil, newReceiptError(
			"architect spec integrity mismatch at %s: metadata spec_sha256 does not match markdown content",
			prescreens.RedactSecretsInText(specPath),
		)
	}
	if meta.Branch != sanitizeSpecInline(branch) {
		return nil, newReceiptError(
			"architect spec branch mismatch at %s: metadata branch %q does not match requested branch %q",
			prescreens.RedactSecretsInText(metaPath),
			prescreens.RedactSecretsInText(meta.Branch),
			prescreens.RedactSecretsInText(branch),
		)
	}

	return &ShowSpecResult{
		OK:        true,
		Mode:      mode,
		Exists:    true,
		Branch:    branch,
		BranchKey: branchKey,
		SpecPath:  specPath,
		MetaPath:  metaPath,
		Metadata:  meta,
		Content:   mdText,
	}, nil
}

// HasBranchSpec performs a fast (<1ms) os.Root Lstat check for both
// `<key>.json` and `<key>.md` regular files in the external per-branch spec
// store. Returns false, nil with zero disk I/O when mode == config.ModeExcluded.
func HasBranchSpec(
	repoRoot string,
	mode string,
	branch string,
	resolveOpts config.ResolveOptions,
) (bool, error) {
	if mode == config.ModeExcluded {
		return false, nil
	}

	branchKey, err := SpecBranchKey(branch)
	if err != nil {
		return false, err
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, mode, resolveOpts)
	if err != nil {
		return false, err
	}

	specsRoot, specsAbs, exists, err := openSpecsStore(loc)
	if err != nil || !exists {
		return false, err
	}
	defer specsRoot.Close()

	metaName := branchKey + ".json"
	mdName := branchKey + ".md"
	metaPath := filepath.Join(specsAbs, metaName)
	mdPath := filepath.Join(specsAbs, mdName)

	metaInfo, metaErr := specsRoot.Lstat(metaName)
	metaExists := false
	if metaErr != nil {
		if !errors.Is(metaErr, os.ErrNotExist) {
			return false, wrapReceiptError(metaErr, "unable to inspect architect spec metadata %s: %s", prescreens.RedactSecretsInText(metaPath), prescreens.RedactSecretsInText(metaErr.Error()))
		}
	} else {
		if fsutil.IsInfoSymlinkOrJunction(metaInfo) || !metaInfo.Mode().IsRegular() {
			return false, newReceiptError("refusing non-regular or symlinked architect spec metadata at %s", prescreens.RedactSecretsInText(metaPath))
		}
		metaExists = true
	}

	mdInfo, mdErr := specsRoot.Lstat(mdName)
	mdExists := false
	if mdErr != nil {
		if !errors.Is(mdErr, os.ErrNotExist) {
			return false, wrapReceiptError(mdErr, "unable to inspect architect spec %s: %s", prescreens.RedactSecretsInText(mdPath), prescreens.RedactSecretsInText(mdErr.Error()))
		}
	} else {
		if fsutil.IsInfoSymlinkOrJunction(mdInfo) || !mdInfo.Mode().IsRegular() {
			return false, newReceiptError("refusing non-regular or symlinked architect spec at %s", prescreens.RedactSecretsInText(mdPath))
		}
		mdExists = true
	}

	if metaExists && !mdExists {
		return false, newReceiptError(
			"architect spec integrity error: metadata exists at %s but markdown spec %s is missing",
			prescreens.RedactSecretsInText(metaPath),
			prescreens.RedactSecretsInText(mdPath),
		)
	}
	return metaExists && mdExists, nil
}

// ClearBranchSpec removes external Architect Spec files for branch (or all
// `.md`/`.json` spec files in the repo's specs store when clearAll == true)
// via removeRegularFileInOpenRoot. Idempotent when already absent; respects
// dryRun; fails closed on config.ModeExcluded.
func ClearBranchSpec(
	ctx context.Context,
	repoRoot string,
	mode string,
	branch string,
	clearAll bool,
	dryRun bool,
	resolveOpts config.ResolveOptions,
) (*ClearSpecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if mode == config.ModeExcluded {
		return nil, newReceiptError("cannot clear architect spec in excluded repository")
	}

	var branchKey string
	if !clearAll {
		var err error
		branchKey, err = SpecBranchKey(branch)
		if err != nil {
			return nil, err
		}
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	specsRoot, specsAbs, exists, err := openSpecsStore(loc)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &ClearSpecResult{
			OK:           true,
			Mode:         mode,
			DryRun:       dryRun,
			ClearAll:     clearAll,
			Branch:       branch,
			RemovedCount: 0,
			RemovedPaths: []string{},
		}, nil
	}
	defer specsRoot.Close()

	if !dryRun {
		unlock, lockErr := acquireStoreLockWithOptions(
			ctx,
			specsRoot,
			specsAbs,
			specLockFileName,
			"architect spec lock",
			time.Now,
			allowOnceLockTimeout,
			func(err error) bool { return isTransientWindowsLockErr(runtime.GOOS, err) },
		)
		if lockErr != nil {
			return nil, lockErr
		}
		defer unlock()
	}

	var targets []string
	if clearAll {
		dirFile, openErr := specsRoot.Open(".")
		if openErr != nil {
			return nil, wrapReceiptError(openErr, "unable to list architect spec store: %s", prescreens.RedactSecretsInText(openErr.Error()))
		}
		entries, readErr := dirFile.ReadDir(maxSpecStoreDirEntries + 1)
		_ = dirFile.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, wrapReceiptError(readErr, "unable to read architect spec store: %s", prescreens.RedactSecretsInText(readErr.Error()))
		}
		if len(entries) > maxSpecStoreDirEntries {
			return nil, newReceiptError(
				"architect spec store %s exceeds maximum entry limit of %d",
				prescreens.RedactSecretsInText(specsAbs),
				maxSpecStoreDirEntries,
			)
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == specLockFileName {
				continue
			}
			if strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".json") {
				targets = append(targets, name)
			}
		}
		sort.Strings(targets)
	} else {
		targets = []string{branchKey + ".json", branchKey + ".md"}
	}

	removedPaths := make([]string, 0, len(targets))
	for _, name := range targets {
		fullPath := filepath.Join(specsAbs, name)
		if dryRun {
			info, statErr := specsRoot.Lstat(name)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					continue
				}
				return nil, wrapReceiptError(statErr, "unable to inspect architect spec %s: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(statErr.Error()))
			}
			if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
				return nil, newReceiptError("refusing to remove non-regular or symlinked architect spec at %s", prescreens.RedactSecretsInText(fullPath))
			}
			removedPaths = append(removedPaths, fullPath)
			continue
		}
		removed, rmErr := removeRegularFileInOpenRoot(specsRoot, name, fullPath, "architect spec")
		if rmErr != nil {
			return nil, rmErr
		}
		if removed {
			removedPaths = append(removedPaths, fullPath)
		}
	}

	return &ClearSpecResult{
		OK:           true,
		Mode:         mode,
		DryRun:       dryRun,
		ClearAll:     clearAll,
		Branch:       branch,
		RemovedCount: len(removedPaths),
		RemovedPaths: removedPaths,
	}, nil
}
