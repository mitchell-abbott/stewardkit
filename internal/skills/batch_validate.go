package skills

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// BatchValidationOptions configures ValidateTailoredStoreBatch for --all-repo
// and --all-cache batch validation of tailored specialist skills.
type BatchValidationOptions struct {
	// RepoRoot is the target repository directory (defaults to "." when empty).
	RepoRoot string
	// Storage selects the store to validate: TailoredStorageRepo or TailoredStorageCache.
	Storage TailoredStorageKind
	// StrictFingerprint escalates stale version, fingerprint, or TTL warnings to errors.
	StrictFingerprint bool
	// CacheDirOverride optionally overrides the external tailored specialist cache base directory.
	CacheDirOverride string
	// HomeDir, Env, and Platform optionally override host environment resolution.
	HomeDir  string
	Env      map[string]string
	Platform string
	// StewardKitVersion optionally overrides version.Version when inspecting RepoRoot (for tests).
	StewardKitVersion string
	// Now optionally overrides time.Now for deterministic TTL checks.
	Now func() time.Time
}

// BatchValidationEntry captures the validation outcome for a single specialist
// directory (or invalid store entry) discovered during batch validation.
type BatchValidationEntry struct {
	Domain        string            `json:"domain"`
	Path          string            `json:"path"`
	OK            bool              `json:"ok"`
	Meta          TailoredSkillMeta `json:"meta"`
	Freshness     TailoredFreshness `json:"freshness,omitempty"`
	SectionsFound []string          `json:"sections_found"`
	Errors        []ValidationIssue `json:"errors"`
	Warnings      []ValidationIssue `json:"warnings"`
}

// RedactedCopy returns a deep copy of BatchValidationEntry with guaranteed
// non-nil slices and defense-in-depth secret redaction applied across all
// string fields.
func (e BatchValidationEntry) RedactedCopy() BatchValidationEntry {
	return BatchValidationEntry{
		Domain:        prescreens.RedactSecretsInText(e.Domain),
		Path:          prescreens.RedactSecretsInText(e.Path),
		OK:            e.OK,
		Meta:          e.Meta.RedactedCopy(),
		Freshness:     TailoredFreshness(prescreens.RedactSecretsInText(string(e.Freshness))),
		SectionsFound: prescreens.RedactStringSlice(e.SectionsFound),
		Errors:        redactValidationIssues(e.Errors),
		Warnings:      redactValidationIssues(e.Warnings),
	}
}

// MarshalJSON serializes BatchValidationEntry with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (e BatchValidationEntry) MarshalJSON() ([]byte, error) {
	type batchValidationEntryAlias BatchValidationEntry
	return prescreens.MarshalJSONNoEscape(batchValidationEntryAlias(e.RedactedCopy()))
}

// BatchValidationReport summarizes root-confined batch validation across all
// tailored specialists in either repo storage (--all-repo) or external cache
// (--all-cache).
type BatchValidationReport struct {
	OK           bool                   `json:"ok"`
	Mode         string                 `json:"mode"`
	Storage      TailoredStorageKind    `json:"storage"`
	TargetDir    string                 `json:"target_dir"`
	CheckedCount int                    `json:"checked_count"`
	PassedCount  int                    `json:"passed_count"`
	FailedCount  int                    `json:"failed_count"`
	Results      []BatchValidationEntry `json:"results"`
	Warnings     []string               `json:"warnings"`
}

// RedactedCopy returns a deep copy of BatchValidationReport with guaranteed
// non-nil slices and defense-in-depth secret redaction applied.
func (r *BatchValidationReport) RedactedCopy() BatchValidationReport {
	if r == nil {
		return BatchValidationReport{
			Results:  []BatchValidationEntry{},
			Warnings: []string{},
		}
	}
	outResults := make([]BatchValidationEntry, len(r.Results))
	for i, entry := range r.Results {
		outResults[i] = entry.RedactedCopy()
	}
	return BatchValidationReport{
		OK:           r.OK,
		Mode:         prescreens.RedactSecretsInText(r.Mode),
		Storage:      TailoredStorageKind(prescreens.RedactSecretsInText(string(r.Storage))),
		TargetDir:    prescreens.RedactSecretsInText(r.TargetDir),
		CheckedCount: r.CheckedCount,
		PassedCount:  r.PassedCount,
		FailedCount:  r.FailedCount,
		Results:      outResults,
		Warnings:     prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON serializes BatchValidationReport with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r BatchValidationReport) MarshalJSON() ([]byte, error) {
	type batchValidationReportAlias BatchValidationReport
	return prescreens.MarshalJSONNoEscape(batchValidationReportAlias(r.RedactedCopy()))
}

func makeFailedBatchEntry(domain, entryPath, code, msg string) BatchValidationEntry {
	return BatchValidationEntry{
		Domain:        prescreens.RedactSecretsInText(domain),
		Path:          prescreens.RedactSecretsInText(entryPath),
		OK:            false,
		Freshness:     FreshnessInvalid,
		SectionsFound: []string{},
		Errors: []ValidationIssue{
			{
				Code:    code,
				Message: prescreens.RedactSecretsInText(msg),
			},
		},
		Warnings: []ValidationIssue{},
	}
}

// ValidateTailoredStoreBatch performs root-confined os.Root batch validation
// (Gates A-E plus live freshness/metadata checks) across every specialist entry
// in either Project Mode repo storage (TailoredStorageRepo) or external cache
// storage (TailoredStorageCache). Fails closed on ModeExcluded, symlink or
// junction escapes, unexpected non-directory entries, invalid domain slugs, and
// missing or invalid SKILL.md files.
func ValidateTailoredStoreBatch(
	ctx context.Context,
	opts BatchValidationOptions,
) (*BatchValidationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Storage != TailoredStorageRepo && opts.Storage != TailoredStorageCache {
		return nil, newSkillsError(
			"invalid batch validation storage %q (expected 'repo' or 'cache')",
			prescreens.RedactSecretsInText(string(opts.Storage)),
		)
	}

	rawRepo := strings.TrimSpace(opts.RepoRoot)
	if rawRepo == "" {
		rawRepo = "."
	}
	repoRoot, err := config.FindRepoRoot(rawRepo)
	if err != nil {
		return nil, err
	}
	repoInfo, statErr := os.Stat(repoRoot)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, newSkillsError("repository directory does not exist: %s", prescreens.RedactSecretsInText(rawRepo))
		}
		return nil, wrapSkillsError(statErr, "unable to inspect repository directory %s: %v", prescreens.RedactSecretsInText(rawRepo), statErr)
	}
	if !repoInfo.IsDir() {
		return nil, newSkillsError("repository path is not a directory: %s", prescreens.RedactSecretsInText(repoRoot))
	}

	cfg, err := config.Load(ctx, repoRoot, config.LoadOptions{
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
	if opts.Storage == TailoredStorageRepo && cfg.Mode != config.ModeProject {
		return nil, newSkillsError(
			"--all-repo requires Project Mode (%s); use --all-cache in Global Mode",
			config.ConfigFilename,
		)
	}

	storeOpts := TailorStoreOptions{
		RepoRoot:         repoRoot,
		Config:           cfg,
		CacheDirOverride: opts.CacheDirOverride,
		StorageOverride:  string(opts.Storage),
		HomeDir:          opts.HomeDir,
		Env:              opts.Env,
		Platform:         opts.Platform,
		Now:              opts.Now,
	}

	var (
		rootHandle *os.Root
		targetDir  string
		openErr    error
	)
	if opts.Storage == TailoredStorageRepo {
		rootHandle, targetDir, openErr = openVerifiedRepoStoreRoot(repoRoot, cfg)
		if openErr != nil && targetDir == "" {
			if resolvedDir, rerr := ResolveRepoSpecialistsDir(repoRoot, cfg); rerr == nil {
				targetDir = resolvedDir
			} else if strings.TrimSpace(cfg.Specialists.RepoDir) != "" {
				targetDir = filepath.Join(repoRoot, filepath.FromSlash(cfg.Specialists.RepoDir))
			}
		}
	} else {
		rootHandle, targetDir, openErr = openVerifiedCacheStoreRoot(storeOpts)
		if openErr != nil && targetDir == "" {
			if resolvedDir, _, rerr := ResolveTailoredStoreDir(storeOpts); rerr == nil {
				targetDir = resolvedDir
			}
		}
	}

	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return &BatchValidationReport{
				OK:           true,
				Mode:         cfg.Mode,
				Storage:      opts.Storage,
				TargetDir:    prescreens.RedactSecretsInText(targetDir),
				CheckedCount: 0,
				PassedCount:  0,
				FailedCount:  0,
				Results:      []BatchValidationEntry{},
				Warnings:     []string{},
			}, nil
		}
		if isStoreContainmentOrSymlinkErr(openErr) {
			entry := makeFailedBatchEntry("(store)", targetDir, "store_security_violation", openErr.Error())
			return &BatchValidationReport{
				OK:           false,
				Mode:         cfg.Mode,
				Storage:      opts.Storage,
				TargetDir:    prescreens.RedactSecretsInText(targetDir),
				CheckedCount: 1,
				PassedCount:  0,
				FailedCount:  1,
				Results:      []BatchValidationEntry{entry},
				Warnings:     []string{},
			}, nil
		}
		return nil, wrapSkillsError(openErr, "unable to open %s specialist store: %v", opts.Storage, openErr)
	}
	defer rootHandle.Close()

	dirFile, err := rootHandle.Open(".")
	if err != nil {
		return nil, wrapSkillsError(err, "unable to list specialist store %s: %v", prescreens.RedactSecretsInText(targetDir), err)
	}
	entries, readErr := dirFile.ReadDir(maxStoreDirEntries + 1)
	_ = dirFile.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, wrapSkillsError(readErr, "unable to list specialist store %s: %v", prescreens.RedactSecretsInText(targetDir), readErr)
	}

	if len(entries) > maxStoreDirEntries {
		entry := makeFailedBatchEntry(
			"(store)",
			targetDir,
			"store_entry_limit_exceeded",
			fmt.Sprintf(
				"specialist store %s exceeds maximum entry limit (%d)",
				prescreens.RedactSecretsInText(targetDir),
				maxStoreDirEntries,
			),
		)
		return &BatchValidationReport{
			OK:           false,
			Mode:         cfg.Mode,
			Storage:      opts.Storage,
			TargetDir:    prescreens.RedactSecretsInText(targetDir),
			CheckedCount: 1,
			PassedCount:  0,
			FailedCount:  1,
			Results:      []BatchValidationEntry{entry},
			Warnings:     []string{},
		}, nil
	}

	warnings := make([]string, 0)

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	if len(entries) == 0 {
		return &BatchValidationReport{
			OK:           true,
			Mode:         cfg.Mode,
			Storage:      opts.Storage,
			TargetDir:    prescreens.RedactSecretsInText(targetDir),
			CheckedCount: 0,
			PassedCount:  0,
			FailedCount:  0,
			Results:      []BatchValidationEntry{},
			Warnings:     warnings,
		}, nil
	}

	// Build live repository context ONCE and reuse across all specialist entries.
	pkt, err := InspectRepoContext(ctx, repoRoot, cfg, TailorContextOptions{
		StewardKitVersion: opts.StewardKitVersion,
	})
	if err != nil {
		return nil, err
	}

	results := make([]BatchValidationEntry, 0, len(entries))
	passed := 0
	failed := 0
	for _, dirEnt := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, entryErr := validateBatchStoreEntry(ctx, rootHandle, targetDir, dirEnt.Name(), cfg, pkt, opts)
		if entryErr != nil {
			return nil, entryErr
		}
		results = append(results, entry)
		if entry.OK {
			passed++
		} else {
			failed++
		}
	}

	return &BatchValidationReport{
		OK:           failed == 0,
		Mode:         cfg.Mode,
		Storage:      opts.Storage,
		TargetDir:    prescreens.RedactSecretsInText(targetDir),
		CheckedCount: len(results),
		PassedCount:  passed,
		FailedCount:  failed,
		Results:      results,
		Warnings:     warnings,
	}, nil
}

func validateBatchStoreEntry(
	ctx context.Context,
	rootHandle *os.Root,
	targetDir string,
	name string,
	cfg *config.Config,
	pkt *RepoContextPacket,
	opts BatchValidationOptions,
) (BatchValidationEntry, error) {
	entryPath := filepath.Join(targetDir, name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return makeFailedBatchEntry(name, entryPath, "invalid_entry_name", "invalid specialist directory entry name"), nil
	}

	entLinfo, entErr := rootHandle.Lstat(name)
	if entErr != nil {
		return makeFailedBatchEntry(name, entryPath, "store_read_error", fmt.Sprintf("unable to inspect specialist entry: %v", entErr)), nil
	}
	if fsutil.IsInfoSymlinkOrJunction(entLinfo) {
		return makeFailedBatchEntry(name, entryPath, "symlink_rejected", "refusing symlink or junction entry in specialist store"), nil
	}
	if !entLinfo.IsDir() {
		return makeFailedBatchEntry(name, entryPath, "non_directory_entry", "unexpected non-directory entry in specialist store"), nil
	}

	slug, slugErr := ValidateDomainSlug(name)
	if slugErr != nil || slug != name {
		msg := "directory name must match canonical domain slug exactly (no leading/trailing whitespace)"
		if slugErr != nil {
			msg = slugErr.Error()
		}
		return makeFailedBatchEntry(name, entryPath, "invalid_domain_slug", msg), nil
	}

	skillPath := filepath.Join(entryPath, "SKILL.md")
	domRoot, domErr := rootHandle.OpenRoot(name)
	if domErr != nil {
		return makeFailedBatchEntry(slug, skillPath, "store_read_error", fmt.Sprintf("unable to open specialist directory: %v", domErr)), nil
	}
	defer domRoot.Close()

	domStat, domStatErr := domRoot.Stat(".")
	if domStatErr != nil || !os.SameFile(entLinfo, domStat) {
		return makeFailedBatchEntry(slug, skillPath, "symlink_rejected", "specialist directory changed concurrently or failed containment check"), nil
	}

	fileInfo, fileErr := domRoot.Lstat("SKILL.md")
	if fileErr != nil {
		if errors.Is(fileErr, os.ErrNotExist) {
			return makeFailedBatchEntry(slug, skillPath, "missing_skill_md", "specialist directory is missing SKILL.md"), nil
		}
		return makeFailedBatchEntry(slug, skillPath, "store_read_error", fmt.Sprintf("unable to inspect SKILL.md: %v", fileErr)), nil
	}
	if fsutil.IsInfoSymlinkOrJunction(fileInfo) {
		return makeFailedBatchEntry(slug, skillPath, "symlink_rejected", "refusing symlink or junction SKILL.md"), nil
	}
	if !fileInfo.Mode().IsRegular() {
		return makeFailedBatchEntry(slug, skillPath, "non_regular_file", "refusing non-regular SKILL.md"), nil
	}
	if fileInfo.Size() > MaxSkillReadBytes {
		return makeFailedBatchEntry(slug, skillPath, "file_too_large", fmt.Sprintf("SKILL.md exceeds maximum size of %d bytes", MaxSkillReadBytes)), nil
	}

	content, readErr := fsutil.ReadRegularUTF8InOpenRoot(domRoot, "SKILL.md", skillPath, MaxSkillReadBytes)
	if readErr != nil {
		return makeFailedBatchEntry(slug, skillPath, "store_read_error", fmt.Sprintf("unable to read SKILL.md: %v", readErr)), nil
	}

	valRes, valErr := ValidateTailoredSkillContent(ctx, skillPath, content, ValidateTailoredOptions{
		Domain:            slug,
		Config:            cfg,
		Context:           pkt,
		StrictFingerprint: opts.StrictFingerprint,
		Now:               opts.Now,
	})
	if valErr != nil {
		if ctx.Err() != nil {
			return BatchValidationEntry{}, ctx.Err()
		}
		return makeFailedBatchEntry(slug, skillPath, "validation_error", valErr.Error()), nil
	}

	redacted := valRes.RedactedCopy()
	domainOut := redacted.Domain
	if domainOut == "" {
		domainOut = slug
	}
	return BatchValidationEntry{
		Domain:        domainOut,
		Path:          redacted.Path,
		OK:            redacted.OK,
		Meta:          redacted.Meta,
		Freshness:     redacted.Freshness,
		SectionsFound: redacted.SectionsFound,
		Errors:        redacted.Errors,
		Warnings:      redacted.Warnings,
	}, nil
}
