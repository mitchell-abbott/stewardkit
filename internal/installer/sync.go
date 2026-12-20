package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
)

// SyncOptions controls SyncRepo behavior.
type SyncOptions struct {
	Check              bool
	DryRun             bool
	Config             *config.Config
	BackfillHarnesses  bool
	BackfillConfig     bool
	StrictCanonical    bool
	SkipCanonicalRules bool
}

// UninstallRepoOptions controls UninstallRepo behavior.
type UninstallRepoOptions struct {
	RemoveConfig bool
	DryRun       bool
}

var (
	emptyFMOnlyRE = regexp.MustCompile(`\A---\r?\n---[ \t]*(?:\r?\n|\z)`)
	fmOnlyRE      = regexp.MustCompile(`(?s)\A---\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\z)`)
)

func isFrontmatterOnly(text string) bool {
	if loc := emptyFMOnlyRE.FindStringIndex(text); loc != nil {
		return strings.TrimSpace(text[loc[1]:]) == ""
	}
	if loc := fmOnlyRE.FindStringIndex(text); loc != nil {
		return strings.TrimSpace(text[loc[1]:]) == ""
	}
	return false
}

// ReplaceTOMLHarnessesWithAll surgically replaces `[stewardkit].harnesses` in TOML text
// with `"all"`, preserving comments, layout, and LF/CRLF line endings, and verifying via
// TOML round-trip that only `stewardkit.harnesses` changed semantically.
func ReplaceTOMLHarnessesWithAll(text string) (string, error) {
	return config.ReplaceTOMLHarnessesWithAll(text)
}

type backfillPlan struct {
	status       string
	detail       string
	updatedBytes []byte
	loadedCfg    *config.Config
}

func planHarnessesBackfillText(rawText string, loadedCfg *config.Config) (*backfillPlan, error) {
	var data map[string]any
	if err := toml.Unmarshal([]byte(rawText), &data); err != nil {
		return nil, &config.ConfigError{Msg: fmt.Sprintf("invalid TOML: %v", err), Err: err}
	}

	var rawHarnesses any
	if wk, ok := data["stewardkit"].(map[string]any); ok {
		rawHarnesses = wk["harnesses"]
	}

	if rawHarnesses == nil {
		return &backfillPlan{
			status:    "unchanged",
			detail:    `harnesses omitted (defaults to "all")`,
			loadedCfg: loadedCfg,
		}, nil
	}
	if s, ok := rawHarnesses.(string); ok && strings.EqualFold(strings.TrimSpace(s), config.HarnessesAll) {
		return &backfillPlan{
			status:    "unchanged",
			detail:    `harnesses already set to "all"`,
			loadedCfg: loadedCfg,
		}, nil
	}
	if list, ok := rawHarnesses.([]any); ok && len(list) > 0 {
		allAreAll := true
		for _, item := range list {
			s, ok := item.(string)
			if !ok || !strings.EqualFold(strings.TrimSpace(s), config.HarnessesAll) {
				allAreAll = false
				break
			}
		}
		if allAreAll {
			return &backfillPlan{
				status:    "unchanged",
				detail:    `harnesses already set to "all"`,
				loadedCfg: loadedCfg,
			}, nil
		}
	}

	if config.IsLegacyDefaultHarnesses(rawHarnesses) {
		updated, err := ReplaceTOMLHarnessesWithAll(rawText)
		if err != nil {
			return nil, err
		}
		return &backfillPlan{
			status:       "updated",
			detail:       `migrated explicit default harnesses list to "all"`,
			updatedBytes: []byte(updated),
			loadedCfg:    loadedCfg,
		}, nil
	}

	return &backfillPlan{
		status:    "skipped",
		detail:    `custom harnesses subset preserved; set harnesses = "all" in .stewardkit.toml to opt in`,
		loadedCfg: loadedCfg,
	}, nil
}

func readProjectConfigForBackfill(root string) (string, *config.Config, error) {
	cfgPath, err := fsutil.EnsureContained(root, config.ConfigFilename)
	if err != nil {
		return "", nil, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	rawText, err := fsutil.ReadRegularUTF8InRoot(root, config.ConfigFilename, config.MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, &config.ConfigError{Msg: fmt.Sprintf("config file not found: %s", cfgPath)}
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return "", nil, &config.ConfigError{Msg: fmt.Sprintf("config path is not a regular file: %s", cfgPath)}
		}
		return "", nil, &config.ConfigError{Msg: err.Error(), Err: err}
	}

	loadedCfg, err := config.ParseProjectConfigTOML(rawText, cfgPath)
	if err != nil {
		return "", nil, err
	}
	return rawText, loadedCfg, nil
}

func planHarnessesBackfill(root string) (*backfillPlan, error) {
	rawText, loadedCfg, err := readProjectConfigForBackfill(root)
	if err != nil {
		return nil, err
	}
	return planHarnessesBackfillText(rawText, loadedCfg)
}

// BackfillHarnessesConfig migrates a legacy default `harnesses` list in
// `.stewardkit.toml` to `"all"`, returning `(status, detail)` where status is
// `"updated"`, `"unchanged"`, or `"skipped"`.
func BackfillHarnessesConfig(ctx context.Context, repoRoot string, dryRun bool) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return "", "", err
	}
	plan, err := planHarnessesBackfill(root)
	if err != nil {
		return "", "", err
	}
	if !dryRun && len(plan.updatedBytes) > 0 {
		if err := fsutil.WriteFileAtomicInRoot(root, config.ConfigFilename, plan.updatedBytes, 0); err != nil {
			return "", "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return plan.status, plan.detail, nil
}

// SyncRepo idempotently syncs managed workflow blocks across all configured
// repository harness targets.
func SyncRepo(ctx context.Context, repoRoot string, opts SyncOptions) (*SyncReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.BackfillHarnesses && opts.Check {
		return nil, fmt.Errorf("cannot combine --check with --backfill-harnesses")
	}
	if opts.BackfillConfig && opts.Check {
		return nil, fmt.Errorf("cannot combine --check with --backfill-config")
	}
	if opts.BackfillHarnesses && opts.Config != nil {
		return nil, fmt.Errorf("cannot combine explicit cfg with backfill_harnesses=True")
	}
	if opts.BackfillConfig && opts.Config != nil {
		return nil, fmt.Errorf("cannot combine explicit cfg with backfill_config=True")
	}

	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	var (
		bfStatus     *string
		bfDetail     string
		cfgBFStatus  *string
		cfgBFDetail  string
		cfgBFChanges []string
		bfBytes      []byte
		cfg          *config.Config
	)

	if opts.BackfillHarnesses || opts.BackfillConfig {
		rawText, loadedCfg, err := readProjectConfigForBackfill(root)
		if err != nil {
			return nil, err
		}
		currentText := rawText
		modified := false
		cfg = loadedCfg

		if opts.BackfillHarnesses {
			plan, err := planHarnessesBackfillText(currentText, cfg)
			if err != nil {
				return nil, err
			}
			bfStatus = strPtr(plan.status)
			bfDetail = plan.detail
			if plan.status == "updated" {
				currentText = string(plan.updatedBytes)
				modified = true
				cfg.Harnesses = slices.Clone(config.ValidHarnesses)
			}
		}

		if opts.BackfillConfig {
			cfgRes, err := config.BackfillProjectConfigTOML(currentText, config.ConfigFilename)
			if err != nil {
				return nil, err
			}
			cfgBFStatus = strPtr(cfgRes.Action)
			cfgBFDetail = cfgRes.Detail
			cfgBFChanges = slices.Clone(cfgRes.Changes)
			if cfgRes.Config != nil {
				cfg = cfgRes.Config
			}
			if cfgRes.Action == "updated" {
				currentText = cfgRes.Content
				modified = true
			}
		}

		if modified {
			bfBytes = []byte(currentText)
		}
	} else if opts.Config != nil {
		cfg = opts.Config
	} else {
		cfgCandidate := filepath.Join(root, config.ConfigFilename)
		if _, lerr := os.Lstat(cfgCandidate); errors.Is(lerr, os.ErrNotExist) {
			return nil, &config.ConfigError{Msg: fmt.Sprintf("config file not found: %s", cfgCandidate)}
		}
		loaded, err := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if err != nil {
			return nil, err
		}
		cfg = loaded
	}

	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return nil, &config.ConfigError{Msg: "directory is excluded by user config (projectless.exclude_paths)"}
	}

	report := &SyncReport{
		RepoRoot:                root,
		Results:                 []FileSyncResult{},
		Errors:                  []string{},
		Scaffolded:              []string{},
		HarnessesBackfill:       bfStatus,
		HarnessesBackfillDetail: bfDetail,
		ConfigBackfill:          cfgBFStatus,
		ConfigBackfillDetail:    cfgBFDetail,
		ConfigBackfillChanges:   cfgBFChanges,
	}

	targets := harnesses.RepoManagedTargets(cfg)

	rootExists, err := dirExists(root)
	if err != nil {
		return nil, err
	}

	type preRead struct {
		existed bool
		content string
	}
	preExisting := make(map[string]preRead, len(targets))
	if rootExists {
		if err := func() error {
			rootHandle, err := os.OpenRoot(root)
			if err != nil {
				return &config.ConfigError{
					Msg: fmt.Sprintf("unable to open repository root %s: %v", root, err),
					Err: err,
				}
			}
			defer rootHandle.Close()

			for _, target := range targets {
				absCheck, err := fsutil.EnsureContained(root, target.RelPath)
				if err != nil {
					return &config.ConfigError{Msg: err.Error(), Err: err}
				}
				if err := validateExistingAncestorDirs(rootHandle, target.RelPath); err != nil {
					return err
				}
				info, lerr := os.Lstat(absCheck)
				if lerr == nil {
					if !info.Mode().IsRegular() {
						return &config.ConfigError{
							Msg: fmt.Sprintf("managed target path is not a regular file: %s", target.RelPath),
						}
					}
					text, rerr := fsutil.ReadRegularUTF8InRoot(root, target.RelPath, MaxManagedFileBytes)
					if rerr != nil {
						return &config.ConfigError{Msg: rerr.Error(), Err: rerr}
					}
					preExisting[target.RelPath] = preRead{existed: true, content: text}
				} else if errors.Is(lerr, os.ErrNotExist) {
					preExisting[target.RelPath] = preRead{existed: false}
				} else {
					return &config.ConfigError{Msg: lerr.Error(), Err: lerr}
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	if !opts.DryRun && len(bfBytes) > 0 {
		if err := fsutil.WriteFileAtomicInRoot(root, config.ConfigFilename, bfBytes, 0); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}

	for _, target := range targets {
		pre := preExisting[target.RelPath]
		desired, err := templates.RenderTargetContent(target, pre.content, cfg)
		if err != nil {
			var markerErr *markers.MarkerError
			if errors.As(err, &markerErr) {
				report.Errors = append(report.Errors, markerErr.Error())
				byteLen := 0
				if pre.existed {
					byteLen = len(pre.content)
				}
				report.Results = append(report.Results, FileSyncResult{
					RelPath:   target.RelPath,
					Status:    "error",
					BytesSize: byteLen,
					MaxBytes:  target.MaxBytes,
				})
				continue
			}
			return nil, err
		}

		byteLen := len(desired)
		if target.MaxBytes > 0 && byteLen > target.MaxBytes {
			report.Errors = append(report.Errors, fmt.Sprintf(
				"%s: %s bytes exceeds max rule size of %s bytes",
				target.RelPath,
				FormatIntWithCommas(byteLen),
				FormatIntWithCommas(target.MaxBytes),
			))
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "error",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		if pre.existed && pre.content == desired {
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "unchanged",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		if opts.Check {
			report.Results = append(report.Results, FileSyncResult{
				RelPath:   target.RelPath,
				Status:    "drift",
				BytesSize: byteLen,
				MaxBytes:  target.MaxBytes,
			})
			continue
		}

		status := "created"
		if pre.existed {
			status = "updated"
		}
		if !opts.DryRun {
			if !rootExists {
				if err := os.MkdirAll(root, 0o755); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
				rootExists = true
			}
			if err := fsutil.WriteFileAtomicInRoot(root, target.RelPath, []byte(desired), 0); err != nil {
				return nil, &config.ConfigError{Msg: err.Error(), Err: err}
			}
		}
		report.Results = append(report.Results, FileSyncResult{
			RelPath:   target.RelPath,
			Status:    status,
			BytesSize: byteLen,
			MaxBytes:  target.MaxBytes,
		})
	}

	if !opts.SkipCanonicalRules && rootExists && cfg != nil && cfg.Mode == config.ModeProject && len(report.Errors) == 0 {
		canonRes, cerr := CheckCanonicalRules(ctx, root, CanonicalRulesOptions{
			StrictCanonical: opts.StrictCanonical,
			Config:          cfg,
		})
		if cerr != nil {
			var markerErr *markers.MarkerError
			if errors.As(cerr, &markerErr) {
				report.Errors = append(report.Errors, markerErr.Error())
			} else {
				return nil, cerr
			}
		} else {
			report.CanonicalRules = canonRes
		}
	}

	return report, nil
}

// CheckSyncDrift checks whether managed instruction files in repoRoot are out of
// sync with cfg (in Project Mode) and returns `(driftedRelPaths, warningMessages)`
// matching `stewardkit config` v0.9.0 parity.
func CheckSyncDrift(ctx context.Context, repoRoot string, cfg *config.Config) ([]string, []string) {
	if cfg == nil || cfg.Mode != config.ModeProject {
		return nil, nil
	}
	report, err := SyncRepo(ctx, repoRoot, SyncOptions{
		Check:              true,
		Config:             cfg,
		SkipCanonicalRules: true,
	})
	if err != nil {
		return nil, []string{
			fmt.Sprintf("unable to check managed instruction sync (%v) — run `stewardkit sync --check`", err),
		}
	}

	var drifted []string
	for _, res := range report.Results {
		if res.Status == "drift" {
			drifted = append(drifted, res.RelPath)
		}
	}
	var syncWarnings []string
	if len(drifted) > 0 {
		syncWarnings = append(syncWarnings, fmt.Sprintf(
			"managed instruction file(s) out of sync (%s) — run `stewardkit sync`",
			strings.Join(drifted, ", "),
		))
	}
	for _, e := range report.Errors {
		syncWarnings = append(syncWarnings, fmt.Sprintf("managed instruction sync error: %s", e))
	}
	return drifted, syncWarnings
}

// UninstallRepo removes stewardkit managed blocks from repository harness files
// (and optionally `.stewardkit.toml`), preserving unmanaged user content and
// refusing symlinks/junctions.
func UninstallRepo(ctx context.Context, repoRoot string, opts UninstallRepoOptions) ([]SyncAction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	exists, err := dirExists(root)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, &config.ConfigError{Msg: fmt.Sprintf("repository directory does not exist: %s", root)}
	}

	var cfg *config.Config
	cfgCandidate := filepath.Join(root, config.ConfigFilename)
	if _, lerr := os.Lstat(cfgCandidate); lerr == nil {
		loaded, err := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if err != nil {
			return nil, err
		}
		cfg = loaded
	} else {
		def, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			return nil, err
		}
		cfg = def
	}

	targets := harnesses.RepoManagedTargets(cfg)

	for _, target := range targets {
		if _, err := fsutil.EnsureContained(root, target.RelPath); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	if opts.RemoveConfig {
		if _, err := fsutil.EnsureContained(root, config.ConfigFilename); err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}

	type plannedOp struct {
		action  SyncAction
		op      string // "skip", "delete", "write"
		absPath string
		relPath string
		data    []byte
	}

	planned := make([]plannedOp, 0, len(targets)+1)

	for _, target := range targets {
		absPath, err := fsutil.EnsureContained(root, target.RelPath)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(absPath)
		if errors.Is(lerr, os.ErrNotExist) {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: target.RelPath, Action: "skip", ByteSize: 0},
				op:     "skip",
			})
			continue
		}
		if lerr != nil {
			return nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
		if !info.Mode().IsRegular() {
			return nil, &config.ConfigError{Msg: fmt.Sprintf("managed target path is not a regular file: %s", absPath)}
		}

		existing, err := fsutil.ReadRegularUTF8InRoot(root, target.RelPath, MaxManagedFileBytes)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		remaining, removed, err := markers.RemoveManagedBlock(existing, target.RelPath)
		if err != nil {
			return nil, err
		}
		if !removed {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: target.RelPath, Action: "skip", ByteSize: len(existing)},
				op:     "skip",
			})
			continue
		}

		if target.Kind == harnesses.TargetKindCopilotInstructions && remaining != "" && isFrontmatterOnly(remaining) {
			remaining = ""
		}

		if remaining == "" {
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: target.RelPath, Action: "removed", ByteSize: 0},
				op:      "delete",
				absPath: absPath,
				relPath: target.RelPath,
			})
		} else {
			data := []byte(remaining)
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: target.RelPath, Action: "updated", ByteSize: len(data)},
				op:      "write",
				absPath: absPath,
				relPath: target.RelPath,
				data:    data,
			})
		}
	}

	if opts.RemoveConfig {
		cfgAbs, err := fsutil.EnsureContained(root, config.ConfigFilename)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(cfgAbs)
		if lerr == nil {
			if !info.Mode().IsRegular() {
				return nil, &config.ConfigError{Msg: fmt.Sprintf("config path is not a regular file: %s", cfgAbs)}
			}
			planned = append(planned, plannedOp{
				action:  SyncAction{RelPath: config.ConfigFilename, Action: "removed", ByteSize: 0},
				op:      "delete",
				absPath: cfgAbs,
				relPath: config.ConfigFilename,
			})
		} else if errors.Is(lerr, os.ErrNotExist) {
			planned = append(planned, plannedOp{
				action: SyncAction{RelPath: config.ConfigFilename, Action: "skip", ByteSize: 0},
				op:     "skip",
			})
		} else {
			return nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
	}

	if !opts.DryRun {
		rootHandle, err := os.OpenRoot(root)
		if err != nil {
			return nil, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		defer rootHandle.Close()
		for _, item := range planned {
			switch item.op {
			case "delete":
				if err := rootHandle.Remove(item.relPath); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
			case "write":
				if err := fsutil.WriteFileAtomicInRoot(root, item.relPath, item.data, 0); err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
			}
		}
	}

	actions := make([]SyncAction, len(planned))
	for i, item := range planned {
		actions[i] = item.action
	}
	return actions, nil
}
