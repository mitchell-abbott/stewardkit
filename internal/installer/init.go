package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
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
	clean := path.Clean(strings.ReplaceAll(relPath, `\`, "/"))
	if clean == "" || clean == "." || clean == "/" {
		return nil
	}
	parts := strings.Split(clean, "/")
	if len(parts) <= 1 {
		return nil
	}
	cur := ""
	for _, seg := range parts[:len(parts)-1] {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := rootHandle.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return &config.ConfigError{
				Msg: fmt.Sprintf("unable to inspect parent path %s for %s: %v", cur, relPath, err),
				Err: err,
			}
		}
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return &config.ConfigError{
				Msg: fmt.Sprintf("parent path %s for %s is a symlink or junction", cur, relPath),
				Err: fsutil.ErrSymlinkOrJunction,
			}
		}
		if !info.IsDir() {
			return &config.ConfigError{
				Msg: fmt.Sprintf("parent path %s for %s exists and is not a directory", cur, relPath),
			}
		}
	}
	return nil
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

	profile := "standard"
	if opts.Profile != nil {
		profile = *opts.Profile
	}
	base, err := config.DefaultConfigForProfile(profile)
	if err != nil {
		return nil, err
	}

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
		Intent:      defaultIntent,
		HowItWorks:  defaultHowItWorks,
		Tests:       defaultTests,
		Findings:    defaultFindings,
		NitsDir:     defDocs.NitsDir,
		Timezone:    "local",
		ClockFormat: "12h",
	}
	if opts.DocsIntent != nil {
		docsCfg.Intent = *opts.DocsIntent
	}
	if opts.DocsHowItWorks != nil {
		docsCfg.HowItWorks = *opts.DocsHowItWorks
	}
	if opts.DocsTests != nil {
		docsCfg.Tests = *opts.DocsTests
	}
	if opts.DocsFindings != nil {
		docsCfg.Findings = *opts.DocsFindings
	}
	if opts.NitsDir != nil {
		docsCfg.NitsDir = *opts.NitsDir
	}
	if opts.Timezone != nil {
		docsCfg.Timezone = *opts.Timezone
	}
	if opts.ClockFormat != nil {
		docsCfg.ClockFormat = *opts.ClockFormat
	}

	// Validate docsCfg early so normalized values drive exempt_review_files / protected_files
	// identically to Python's DocsConfig.__post_init__.
	if err := docsCfg.Validate(); err != nil {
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

	orchMode := base.OrchestrationMode
	if opts.OrchestrationMode != nil {
		orchMode = *opts.OrchestrationMode
	}
	reqSpec := base.RequireSpecialistSkills
	if opts.RequireSpecialistSkills != nil {
		reqSpec = *opts.RequireSpecialistSkills
	}
	agFile := "AGENTS.md"
	if opts.AntigravityFile != nil {
		agFile = *opts.AntigravityFile
	}
	copilotApplyTo := "**"
	if opts.CopilotApplyTo != nil {
		copilotApplyTo = *opts.CopilotApplyTo
	}
	catalog := config.DefaultSpecialistCatalog
	if opts.RecommendedSpecialistCatalog != nil {
		catalog = *opts.RecommendedSpecialistCatalog
	}
	defaultBranch := "main"
	if opts.DefaultBranch != nil {
		defaultBranch = *opts.DefaultBranch
	}
	deliveryMode := defaultDeliveryMode
	if opts.DeliveryMode != nil {
		deliveryMode = *opts.DeliveryMode
	}
	mergeStrategy := "no-ff"
	if opts.MergeStrategy != nil {
		mergeStrategy = *opts.MergeStrategy
	}
	pushPolicy := config.DefaultGitPushPolicy
	if opts.PushPolicy != nil {
		pushPolicy = *opts.PushPolicy
	}
	minFreeDiskGB := 5.0
	if opts.MinFreeDiskGB != nil {
		minFreeDiskGB = *opts.MinFreeDiskGB
	}
	diskCheckPath := ""
	if opts.DiskCheckPath != nil {
		diskCheckPath = *opts.DiskCheckPath
	}
	realCasesOnly := base.Bar.RealCasesOnly
	if opts.RealCasesOnly != nil {
		realCasesOnly = *opts.RealCasesOnly
	}
	reqTestsParity := base.Bar.RequireTestsDocParity
	if opts.RequireTestsDocParity != nil {
		reqTestsParity = *opts.RequireTestsDocParity
	}
	securityAudit := true
	if opts.SecurityAudit != nil {
		securityAudit = *opts.SecurityAudit
	}
	performanceAudit := true
	if opts.PerformanceAudit != nil {
		performanceAudit = *opts.PerformanceAudit
	}
	testRoots := []string{"tests"}
	if len(opts.TestRoots) > 0 {
		testRoots = slices.Clone(opts.TestRoots)
	}

	cfg := &config.Config{
		SchemaVersion:                config.CurrentSchemaVersion,
		Profile:                      base.Profile,
		OrchestrationMode:            orchMode,
		RequireSpecialistSkills:      reqSpec,
		Harnesses:                    normalizedHarnesses,
		AntigravityFile:              agFile,
		JunieLegacyGuidelines:        opts.JunieLegacyGuidelines,
		CopilotApplyTo:               copilotApplyTo,
		SkillsMode:                   "global",
		RecommendedSpecialistCatalog: catalog,
		Git: config.GitConfig{
			DefaultBranch:      defaultBranch,
			DeliveryMode:       deliveryMode,
			MergeStrategy:      mergeStrategy,
			PushPolicy:         pushPolicy,
			BlockedStagedGlobs: slices.Clone(config.DefaultBlockedStagedGlobs),
		},
		Hygiene: config.HygieneConfig{
			MinFreeDiskGB:             minFreeDiskGB,
			DiskCheckPath:             diskCheckPath,
			MaxFollowupsBeforeCheckin: base.Hygiene.MaxFollowupsBeforeCheckin,
			AllowOvernightLoops:       base.Hygiene.AllowOvernightLoops,
		},
		Bar: config.BarConfig{
			RealCasesOnly:         realCasesOnly,
			NoTestFiguresInDocs:   base.Bar.NoTestFiguresInDocs,
			RequireTestsDocParity: reqTestsParity,
			SecurityAudit:         securityAudit,
			PerformanceAudit:      performanceAudit,
			ProtectedFiles:        []string{docsCfg.Intent},
			ExemptReviewFiles:     exemptFiles,
		},
		Docs:           docsCfg,
		Tests:          config.TestsConfig{Roots: testRoots, CheckDocReaders: true, IgnoreGlobs: []string{}, Command: []string{}},
		Specialists:    config.DefaultSpecialistsConfig(),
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

	rootExists, err := dirExists(root)
	if err != nil {
		return nil, err
	}

	type scaffoldEntry struct {
		relPath string
		content string
	}
	var scaffolds []scaffoldEntry
	if opts.ScaffoldDocs {
		intentTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.Intent)
		if err != nil {
			return nil, err
		}
		scaffolds = append(scaffolds, scaffoldEntry{relPath: intentTarget, content: templates.RenderIntentScaffold()})

		howTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.HowItWorks)
		if err != nil {
			return nil, err
		}
		scaffolds = append(scaffolds, scaffoldEntry{relPath: howTarget, content: templates.RenderHowItWorksScaffold()})

		if cfg.Bar.RequireTestsDocParity {
			testsTarget, err := resolveScaffoldTarget(root, rootExists, cfg.Docs.Tests)
			if err != nil {
				return nil, err
			}
			scaffolds = append(scaffolds, scaffoldEntry{relPath: testsTarget, content: templates.RenderTestsScaffold(cfg)})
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
				scaffolds = append(scaffolds, scaffoldEntry{relPath: findingsTarget, content: findingsContent})
			}
			if cfg.Docs.NitsDir != "" {
				scaffolds = append(scaffolds, scaffoldEntry{
					relPath: cfg.Docs.NitsDir + "/README.md",
					content: templates.ScaffoldNitsReadme(cfg),
				})
			}
		}
	}

	if opts.ScaffoldCI {
		if _, err := scaffoldci.ValidateWorkflowBranch(cfg.Git.DefaultBranch); err != nil {
			return nil, err
		}
	}

	// Pre-validate everything fail-closed BEFORE writing any file.
	if opts.UpdateGitattributes && cfg.Docs.NitsDir != "" {
		if _, err := FormatGitattributesPattern(cfg.Docs.NitsDir + "/*.md"); err != nil {
			return nil, err
		}
	}

	if rootExists {
		if err := func() error {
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
					Msg: fmt.Sprintf("unable to open repository root %s: %v", root, err),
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
					WithSyncNits: false,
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
				giAbs, err := fsutil.EnsureContained(root, ".gitignore")
				if err != nil {
					return &config.ConfigError{Msg: err.Error(), Err: err}
				}
				if info, lerr := os.Lstat(giAbs); lerr == nil {
					if !info.Mode().IsRegular() {
						return &config.ConfigError{Msg: fmt.Sprintf(".gitignore must be a regular file: %s", giAbs)}
					}
					if _, rerr := fsutil.ReadRegularUTF8InRoot(root, ".gitignore", MaxManagedFileBytes); rerr != nil {
						return &config.ConfigError{Msg: rerr.Error(), Err: rerr}
					}
				}
			}
			if opts.UpdateGitattributes && cfg.Docs.NitsDir != "" {
				gaAbs, err := fsutil.EnsureContained(root, ".gitattributes")
				if err != nil {
					return &config.ConfigError{Msg: err.Error(), Err: err}
				}
				if info, lerr := os.Lstat(gaAbs); lerr == nil {
					if !info.Mode().IsRegular() {
						return &config.ConfigError{Msg: fmt.Sprintf(".gitattributes must be a regular file: %s", gaAbs)}
					}
					if _, rerr := fsutil.ReadRegularUTF8InRoot(root, ".gitattributes", MaxManagedFileBytes); rerr != nil {
						return &config.ConfigError{Msg: rerr.Error(), Err: rerr}
					}
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	if !opts.DryRun {
		if !rootExists {
			if err := os.MkdirAll(root, 0o755); err != nil {
				return nil, &config.ConfigError{Msg: err.Error(), Err: err}
			}
			rootExists = true
		}
		if _, err := config.WriteConfig(root, cfg, opts.Full); err != nil {
			return nil, err
		}
	}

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
			WithSyncNits: false,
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

	var gitignoreStatus *string
	if opts.UpdateGitignore {
		st, err := UpdateGitignoreFile(root, opts.DryRun)
		if err != nil {
			return nil, err
		}
		gitignoreStatus = strPtr(st)
	}

	var gitattributesStatus *string
	if opts.UpdateGitattributes {
		st, err := UpdateGitattributesFile(root, cfg.Docs.NitsDir, opts.DryRun)
		if err != nil {
			return nil, err
		}
		gitattributesStatus = strPtr(st)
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
