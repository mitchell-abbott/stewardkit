package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
)

// InitOptions configures InitRepo with full parity across every `stewardkit init` flag.
// Pointer fields distinguish omitted (nil -> default/profile value) from explicit
// empty/false/zero overrides.
type InitOptions struct {
	Harnesses                    []string // nil -> all supported harnesses
	AntigravityFile              *string
	JunieLegacyGuidelines        bool
	CopilotApplyTo               *string
	RecommendedSpecialistCatalog *string
	Profile                      *string
	OrchestrationMode            *string
	RequireSpecialistSkills      *bool
	DeliveryMode                 *string
	RequireTestsDocParity        *bool
	RealCasesOnly                *bool
	SecurityAudit                *bool // nil -> true
	PerformanceAudit             *bool // nil -> true
	VerifierAudit                *bool // nil -> profile default ("off" in light, "auto" in standard/strict)
	ReleaseAudit                 *bool // nil -> profile default ("off" in light, "auto" in standard/strict)
	NoArchitectHandoff           bool  // true -> sets specialists.architect_handoff = "off"
	DefaultBranch                *string
	MergeStrategy                *string
	PushPolicy                   *string
	MinFreeDiskGB                *float64
	DiskCheckPath                *string
	Timezone                     *string
	ClockFormat                  *string
	NitsDir                      *string
	TestRoots                    []string
	ScaffoldDocs                 bool
	DryRun                       bool
	Force                        bool
	Full                         bool
	UpdateGitignore              bool
	UpdateGitattributes          bool
	Team                         bool
	DocsIntent                   *string
	DocsHowItWorks               *string
	DocsTests                    *string
	DocsFindings                 *string
	ScaffoldCI                   bool
}

func validateExistingAncestorDirs(rootHandle *os.Root, relPath string) error {
	err := fsutil.ValidateExistingAncestorsInOpenRoot(rootHandle, relPath)
	if err == nil {
		return nil
	}
	safeRel := prescreens.RedactSecretsInText(relPath)
	safeErr := prescreens.RedactSecretsInText(err.Error())
	switch {
	case errors.Is(err, fsutil.ErrSymlinkOrJunction):
		return &config.ConfigError{
			Msg: fmt.Sprintf("parent path for %s is a symlink or junction: %s", safeRel, safeErr),
			Err: fsutil.ErrSymlinkOrJunction,
		}
	case errors.Is(err, fsutil.ErrNotDirectory):
		return &config.ConfigError{
			Msg: fmt.Sprintf("parent path for %s exists and is not a directory: %s", safeRel, safeErr),
			Err: fsutil.ErrNotDirectory,
		}
	default:
		return &config.ConfigError{
			Msg: fmt.Sprintf("unable to inspect parent path for %s: %s", safeRel, safeErr),
			Err: err,
		}
	}
}

func resolveScaffoldTarget(root string, rootExists bool, relDoc string) (string, error) {
	if rootExists {
		absDoc, err := fsutil.EnsureContained(root, relDoc)
		if err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(absDoc)
		if lerr == nil && info.IsDir() {
			return relDoc + "/README.md", nil
		}
		if !strings.HasSuffix(strings.ToLower(relDoc), ".md") {
			if lerr == nil && info.Mode().IsRegular() {
				return "", &config.ConfigError{
					Msg: fmt.Sprintf("configured directory doc path exists as a regular file: %s", relDoc),
				}
			}
			return relDoc + "/README.md", nil
		}
	} else if !strings.HasSuffix(strings.ToLower(relDoc), ".md") {
		return relDoc + "/README.md", nil
	}
	return relDoc, nil
}

type initScaffoldEntry struct {
	relPath string
	content string
}

func optOrDefault[T any](ptr *T, fallback T) T {
	if ptr != nil {
		return *ptr
	}
	return fallback
}

func buildInitDocsConfig(opts InitOptions, base *config.Config) (config.DocsConfig, string, error) {
	defDocs := config.DefaultDocsConfig()
	defaultIntent := defDocs.Intent
	defaultHowItWorks := defDocs.HowItWorks
	defaultTests := defDocs.Tests
	defaultFindings := defDocs.Findings
	defaultDeliveryMode := base.Git.DeliveryMode
	if opts.Team {
		defaultIntent = "docs/decisions"
		defaultHowItWorks = "docs/architecture"
		defaultTests = "docs/tests"
		defaultFindings = ""
		defaultDeliveryMode = "pull-request"
	}

	docsCfg := config.DocsConfig{
		Intent:      optOrDefault(opts.DocsIntent, defaultIntent),
		HowItWorks:  optOrDefault(opts.DocsHowItWorks, defaultHowItWorks),
		Tests:       optOrDefault(opts.DocsTests, defaultTests),
		Findings:    optOrDefault(opts.DocsFindings, defaultFindings),
		NitsDir:     optOrDefault(opts.NitsDir, defDocs.NitsDir),
		Timezone:    optOrDefault(opts.Timezone, "local"),
		ClockFormat: optOrDefault(opts.ClockFormat, "12h"),
	}

	// Validate docsCfg early so normalized values drive exempt_review_files / protected_files
	// identically to Python's DocsConfig.__post_init__.
	if err := docsCfg.Validate(); err != nil {
		return config.DocsConfig{}, "", err
	}
	return docsCfg, defaultDeliveryMode, nil
}

func buildInitConfig(opts InitOptions) (*config.Config, error) {
	profile := optOrDefault(opts.Profile, "standard")
	base, err := config.DefaultConfigForProfile(profile)
	if err != nil {
		return nil, err
	}

	docsCfg, defaultDeliveryMode, err := buildInitDocsConfig(opts, base)
	if err != nil {
		return nil, err
	}

	exemptFiles := make([]string, 0, 2)
	if docsCfg.Findings != "" {
		exemptFiles = append(exemptFiles, docsCfg.Findings)
	}
	if docsCfg.NitsDir != "" {
		exemptFiles = append(exemptFiles, docsCfg.NitsDir)
	}

	normalizedHarnesses, err := NormalizeHarnesses(opts.Harnesses)
	if err != nil {
		return nil, err
	}

	testRoots := []string{"tests"}
	if len(opts.TestRoots) > 0 {
		testRoots = slices.Clone(opts.TestRoots)
	}

	secAudit := optOrDefault(opts.SecurityAudit, true)
	secMode := config.DefaultAuditMode
	if !secAudit {
		secMode = "off"
	}
	perfAudit := optOrDefault(opts.PerformanceAudit, true)
	perfMode := config.DefaultAuditMode
	if !perfAudit {
		perfMode = "off"
	}
	verMode := base.Bar.VerifierAuditMode
	if opts.VerifierAudit != nil && !*opts.VerifierAudit {
		verMode = "off"
	}
	relMode := base.Bar.ReleaseAuditMode
	if opts.ReleaseAudit != nil && !*opts.ReleaseAudit {
		relMode = "off"
	}
	specCfg := config.DefaultSpecialistsConfigForProfile(base.Profile)
	if opts.NoArchitectHandoff {
		specCfg.ArchitectHandoff = "off"
	}

	cfg := &config.Config{
		SchemaVersion:                config.CurrentSchemaVersion,
		Profile:                      base.Profile,
		OrchestrationMode:            optOrDefault(opts.OrchestrationMode, base.OrchestrationMode),
		RequireSpecialistSkills:      optOrDefault(opts.RequireSpecialistSkills, base.RequireSpecialistSkills),
		Harnesses:                    normalizedHarnesses,
		AntigravityFile:              optOrDefault(opts.AntigravityFile, "AGENTS.md"),
		JunieLegacyGuidelines:        opts.JunieLegacyGuidelines,
		CopilotApplyTo:               optOrDefault(opts.CopilotApplyTo, "**"),
		SkillsMode:                   "global",
		RecommendedSpecialistCatalog: optOrDefault(opts.RecommendedSpecialistCatalog, config.DefaultSpecialistCatalog),
		Git: config.GitConfig{
			DefaultBranch:      optOrDefault(opts.DefaultBranch, "main"),
			DeliveryMode:       optOrDefault(opts.DeliveryMode, defaultDeliveryMode),
			MergeStrategy:      optOrDefault(opts.MergeStrategy, "no-ff"),
			PushPolicy:         optOrDefault(opts.PushPolicy, config.DefaultGitPushPolicy),
			BlockedStagedGlobs: slices.Clone(config.DefaultBlockedStagedGlobs),
		},
		Hygiene: config.HygieneConfig{
			MinFreeDiskGB:             optOrDefault(opts.MinFreeDiskGB, 5.0),
			DiskCheckPath:             optOrDefault(opts.DiskCheckPath, ""),
			MaxFollowupsBeforeCheckin: base.Hygiene.MaxFollowupsBeforeCheckin,
			AllowOvernightLoops:       base.Hygiene.AllowOvernightLoops,
		},
		Bar: config.BarConfig{
			RealCasesOnly:         optOrDefault(opts.RealCasesOnly, base.Bar.RealCasesOnly),
			NoTestFiguresInDocs:   base.Bar.NoTestFiguresInDocs,
			RequireTestsDocParity: optOrDefault(opts.RequireTestsDocParity, base.Bar.RequireTestsDocParity),
			SecurityAudit:         secAudit,
			SecurityAuditMode:     secMode,
			SecurityAuditPaths:    []string{},
			PerformanceAudit:      perfAudit,
			PerformanceAuditMode:  perfMode,
			PerformanceAuditPaths: []string{},
			VerifierAuditMode:     verMode,
			VerifierAuditPaths:    []string{},
			ReleaseAuditMode:      relMode,
			ReleaseAuditPaths:     []string{},
			ProtectedFiles:        []string{docsCfg.Intent},
			ExemptReviewFiles:     exemptFiles,
		},
		Docs:           docsCfg,
		Tests:          config.TestsConfig{Roots: testRoots, CheckDocReaders: true, IgnoreGlobs: []string{}, Command: []string{}},
		Specialists:    specCfg,
		Simplify:       config.DefaultSimplifyConfig(base.Profile),
		LocalOverrides: []string{},
		ConfigWarnings: []string{},
		Mode:           config.ModeProject,
		Projectless:    config.DefaultProjectlessConfig(),
		UserOverrides:  []string{},
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func planInitScaffolds(root string, rootExists bool, cfg *config.Config, opts InitOptions) ([]initScaffoldEntry, error) {
	if !opts.ScaffoldDocs {
		return nil, nil
	}
	var scaffolds []initScaffoldEntry

	intentTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.Intent)
	if err != nil {
		return nil, err
	}
	scaffolds = append(scaffolds, initScaffoldEntry{relPath: intentTarget, content: templates.RenderIntentScaffold()})

	howTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.HowItWorks)
	if err != nil {
		return nil, err
	}
	scaffolds = append(scaffolds, initScaffoldEntry{relPath: howTarget, content: templates.RenderHowItWorksScaffold()})

	if cfg.Bar.RequireTestsDocParity {
		testsTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.Tests)
		if err != nil {
			return nil, err
		}
		scaffolds = append(scaffolds, initScaffoldEntry{relPath: testsTarget, content: templates.RenderTestsScaffold(cfg)})
	}
	if cfg.Profile != "light" {
		if cfg.Docs.Findings != "" {
			findingsTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.Findings)
			if err != nil {
				return nil, err
			}
			var findingsContent string
			if findingsTarget != cfg.Docs.Findings {
				findingsContent = templates.RenderFindingsDirReadme(cfg)
			} else {
				findingsContent = templates.RenderFindingsScaffold(cfg)
			}
			scaffolds = append(scaffolds, initScaffoldEntry{relPath: findingsTarget, content: findingsContent})
		}
		if cfg.Docs.NitsDir != "" {
			scaffolds = append(scaffolds, initScaffoldEntry{
				relPath: cfg.Docs.NitsDir + "/README.md",
				content: templates.ScaffoldNitsReadme(cfg),
			})
		}
	}
	return scaffolds, nil
}

func prevalidateRegularUTF8File(root, relPath string) error {
	absPath, err := fsutil.EnsureContained(root, relPath)
	if err != nil {
		return &config.ConfigError{Msg: err.Error(), Err: err}
	}
	info, lerr := os.Lstat(absPath)
	if lerr != nil {
		return nil
	}
	if !info.Mode().IsRegular() {
		return &config.ConfigError{Msg: fmt.Sprintf("%s must be a regular file: %s", relPath, absPath)}
	}
	if _, rerr := fsutil.ReadRegularUTF8InRoot(root, relPath, MaxManagedFileBytes); rerr != nil {
		return &config.ConfigError{Msg: rerr.Error(), Err: rerr}
	}
	return nil
}

func prevalidateInitTargets(
	ctx context.Context,
	root string,
	rootExists bool,
	cfg *config.Config,
	opts InitOptions,
	scaffolds []initScaffoldEntry,
) error {
	if opts.ScaffoldCI {
		if _, err := scaffoldci.ValidateWorkflowBranch(cfg.Git.DefaultBranch); err != nil {
			return err
		}
	}
	if opts.UpdateGitattributes && cfg.Docs.NitsDir != "" {
		if _, err := FormatGitattributesPattern(cfg.Docs.NitsDir + "/*.md"); err != nil {
			return err
		}
	}
	if !rootExists {
		return nil
	}

	cfgFile, err := fsutil.EnsureContained(root, config.ConfigFilename)
	if err != nil {
		return &config.ConfigError{Msg: err.Error(), Err: err}
	}
	if _, lerr := os.Lstat(cfgFile); lerr == nil && !opts.Force {
		return &config.ConfigError{
			Msg: fmt.Sprintf(
				"%s already exists in %s; edit it and run `stewardkit sync`, or pass `--force` to overwrite.",
				config.ConfigFilename,
				root,
			),
		}
	}
	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		return &config.ConfigError{
			Msg: fmt.Sprintf(
				"unable to open repository root %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(err.Error()),
			),
			Err: err,
		}
	}
	defer rootHandle.Close()

	for _, sc := range scaffolds {
		if _, err := fsutil.EnsureContained(root, sc.relPath); err != nil {
			return &config.ConfigError{Msg: err.Error(), Err: err}
		}
		if err := validateExistingAncestorDirs(rootHandle, sc.relPath); err != nil {
			return err
		}
	}
	if opts.ScaffoldCI {
		if _, err := scaffoldci.ScaffoldCI(ctx, root, scaffoldci.Options{
			WithCheckBar: false,
			Force:        opts.Force,
			DryRun:       true,
			Config:       cfg,
		}); err != nil {
			return err
		}
	}
	for _, target := range harnesses.RepoManagedTargets(cfg) {
		targetAbs, err := fsutil.EnsureContained(root, target.RelPath)
		if err != nil {
			return &config.ConfigError{Msg: err.Error(), Err: err}
		}
		if err := validateExistingAncestorDirs(rootHandle, target.RelPath); err != nil {
			return err
		}
		if info, lerr := os.Lstat(targetAbs); lerr == nil && !info.Mode().IsRegular() {
			return &config.ConfigError{
				Msg: fmt.Sprintf("managed target path is not a regular file: %s", target.RelPath),
			}
		}
	}
	if opts.UpdateGitignore {
		if err := prevalidateRegularUTF8File(root, ".gitignore"); err != nil {
			return err
		}
	}
	if opts.UpdateGitattributes && cfg.Docs.NitsDir != "" {
		if err := prevalidateRegularUTF8File(root, ".gitattributes"); err != nil {
			return err
		}
	}
	return nil
}

func writeInitConfig(root string, rootExists *bool, cfg *config.Config, opts InitOptions) error {
	if opts.DryRun {
		return nil
	}
	if !*rootExists {
		if err := os.MkdirAll(root, 0o755); err != nil {
			return &config.ConfigError{Msg: err.Error(), Err: err}
		}
		*rootExists = true
	}
	_, err := config.WriteConfig(root, cfg, opts.Full)
	return err
}

func applyInitScaffolds(
	ctx context.Context,
	root string,
	rootExists bool,
	cfg *config.Config,
	opts InitOptions,
	scaffolds []initScaffoldEntry,
) ([]string, error) {
	scaffolded := make([]string, 0, len(scaffolds)+1)
	if opts.ScaffoldDocs {
		for _, sc := range scaffolds {
			docExists := false
			if rootExists {
				absDoc, err := fsutil.EnsureContained(root, sc.relPath)
				if err != nil {
					return nil, &config.ConfigError{Msg: err.Error(), Err: err}
				}
				if _, lerr := os.Lstat(absDoc); lerr == nil {
					docExists = true
				} else if !errors.Is(lerr, os.ErrNotExist) {
					return nil, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
				}
			}
			if !docExists {
				if !opts.DryRun {
					if err := fsutil.WriteFileAtomicInRoot(root, sc.relPath, []byte(sc.content), 0o644); err != nil {
						return nil, &config.ConfigError{Msg: err.Error(), Err: err}
					}
				}
				scaffolded = append(scaffolded, sc.relPath)
			}
		}
	}

	if opts.ScaffoldCI {
		ciReport, err := scaffoldci.ScaffoldCI(ctx, root, scaffoldci.Options{
			WithCheckBar: false,
			Force:        opts.Force,
			DryRun:       opts.DryRun,
			Config:       cfg,
		})
		if err != nil {
			return nil, err
		}
		for _, action := range ciReport.Actions {
			if action.Status == "created" || action.Status == "updated" {
				scaffolded = append(scaffolded, action.RelPath)
			}
		}
	}
	return scaffolded, nil
}

func applyInitGitFiles(root string, cfg *config.Config, opts InitOptions) (gitignoreStatus, gitattributesStatus *string, err error) {
	if opts.UpdateGitignore {
		st, gerr := UpdateGitignoreFile(root, opts.DryRun)
		if gerr != nil {
			return nil, nil, gerr
		}
		gitignoreStatus = strPtr(st)
	}
	if opts.UpdateGitattributes {
		st, gerr := UpdateGitattributesFile(root, cfg.Docs.NitsDir, opts.DryRun)
		if gerr != nil {
			return nil, nil, gerr
		}
		gitattributesStatus = strPtr(st)
	}
	return gitignoreStatus, gitattributesStatus, nil
}

// InitRepo initializes `.stewardkit.toml`, optional starter docs, optional hardened
// GitHub Actions CI workflows, optional `.gitignore` / `.gitattributes` entries, and
// managed harness rule files inside repoRoot.
func InitRepo(ctx context.Context, repoRoot string, opts InitOptions) (*SyncReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg, err := buildInitConfig(opts)
	if err != nil {
		return nil, err
	}

	rootExists, err := dirExists(root)
	if err != nil {
		return nil, err
	}

	scaffolds, err := planInitScaffolds(root, rootExists, cfg, opts)
	if err != nil {
		return nil, err
	}

	// Pre-validate everything fail-closed BEFORE writing any file.
	if err := prevalidateInitTargets(ctx, root, rootExists, cfg, opts, scaffolds); err != nil {
		return nil, err
	}

	if err := writeInitConfig(root, &rootExists, cfg, opts); err != nil {
		return nil, err
	}

	scaffolded, err := applyInitScaffolds(ctx, root, rootExists, cfg, opts, scaffolds)
	if err != nil {
		return nil, err
	}

	gitignoreStatus, gitattributesStatus, err := applyInitGitFiles(root, cfg, opts)
	if err != nil {
		return nil, err
	}

	report, err := SyncRepo(ctx, root, SyncOptions{
		Check:  false,
		DryRun: opts.DryRun,
		Config: cfg,
	})
	if err != nil {
		return nil, err
	}
	report.Scaffolded = scaffolded
	report.GitignoreStatus = gitignoreStatus
	report.GitattributesStatus = gitattributesStatus
	return report, nil
}
