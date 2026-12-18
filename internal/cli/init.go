package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/detect"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
)

type initJSONPayload struct {
	OK                  bool             `json:"ok"`
	Repo                string           `json:"repo"`
	Profile             string           `json:"profile"`
	Config              string           `json:"config"`
	DryRun              bool             `json:"dry_run"`
	Scaffolded          []string         `json:"scaffolded"`
	GitignoreStatus     *string          `json:"gitignore_status"`
	GitattributesStatus *string          `json:"gitattributes_status"`
	Actions             []syncActionJSON `json:"actions"`
	Errors              []string         `json:"errors"`
}

func findDetectConflicts(flags *pflag.FlagSet) []string {
	type check struct {
		label string
		names []string
	}
	checks := []check{
		{"--harnesses", []string{"harnesses"}},
		{"--antigravity-file", []string{"antigravity-file"}},
		{"--junie-legacy-guidelines", []string{"junie-legacy-guidelines"}},
		{"--copilot-apply-to", []string{"copilot-apply-to"}},
		{"--profile", []string{"profile"}},
		{"--team", []string{"team"}},
		{"--orchestration-mode", []string{"orchestration-mode"}},
		{"--require-specialist-skills", []string{"require-specialist-skills", "no-require-specialist-skills"}},
		{"--delivery-mode", []string{"delivery-mode"}},
		{"--require-tests-doc-parity", []string{"require-tests-doc-parity", "no-require-tests-doc-parity"}},
		{"--recommended-specialist-catalog", []string{"recommended-specialist-catalog"}},
		{"--real-cases-only", []string{"real-cases-only"}},
		{"--no-security-audit", []string{"no-security-audit"}},
		{"--no-performance-audit", []string{"no-performance-audit"}},
		{"--default-branch", []string{"default-branch"}},
		{"--merge-strategy", []string{"merge-strategy"}},
		{"--push-policy", []string{"push-policy"}},
		{"--min-free-disk-gb", []string{"min-free-disk-gb"}},
		{"--disk-check-path", []string{"disk-check-path"}},
		{"--timezone", []string{"timezone"}},
		{"--clock-format", []string{"clock-format"}},
		{"--nits-dir", []string{"nits-dir"}},
		{"--docs-intent", []string{"docs-intent"}},
		{"--docs-how-it-works", []string{"docs-how-it-works"}},
		{"--docs-tests", []string{"docs-tests"}},
		{"--docs-findings", []string{"docs-findings"}},
		{"--test-roots", []string{"test-roots"}},
		{"--scaffold-docs", []string{"scaffold-docs"}},
		{"--scaffold-ci", []string{"scaffold-ci"}},
		{"--force", []string{"force"}},
		{"--full", []string{"full"}},
		{"--update-gitignore", []string{"update-gitignore"}},
		{"--update-gitattributes", []string{"update-gitattributes"}},
		{"--dry-run", []string{"dry-run"}},
	}
	var conflicts []string
	for _, c := range checks {
		for _, name := range c.names {
			if flags.Changed(name) {
				conflicts = append(conflicts, c.label)
				break
			}
		}
	}
	return conflicts
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func (a *App) newInitCommand() *cobra.Command {
	var (
		harnessesFlag         []string
		antigravityFile       string
		junieLegacyGuidelines bool
		copilotApplyTo        string
		profile               string
		team                  bool
		orchestrationMode     string
		requireSpecialists    bool
		noRequireSpecialists  bool
		deliveryMode          string
		requireTestsParity    bool
		noRequireTestsParity  bool
		recommendedCatalog    string
		realCasesOnly         bool
		noSecurityAudit       bool
		noPerformanceAudit    bool
		defaultBranch         string
		mergeStrategy         string
		pushPolicy            string
		minFreeDiskGB         float64
		diskCheckPath         string
		timezone              string
		clockFormat           string
		nitsDir               string
		docsIntent            string
		docsHowItWorks        string
		docsTests             string
		docsFindings          string
		testRootsFlag         []string
		scaffoldDocs          bool
		scaffoldCI            bool
		force                 bool
		full                  bool
		updateGitignore       bool
		updateGitattributes   bool
		dryRun                bool
		detectOnly            bool
		homeFlag              string
		asJSON                bool
	)

	cmd := &cobra.Command{
		Use:   "init [repo]",
		Short: "Initialize .stewardkit.toml and managed harness rule files in a repository.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := cmd.Flags()
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			expandedRepo, err := config.ExpandUser(repoArg)
			if err != nil {
				return a.emitError("init", err, asJSON)
			}
			repo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
			if err != nil {
				return a.emitError("init", err, asJSON)
			}

			if detectOnly {
				if conflicts := findDetectConflicts(flags); len(conflicts) > 0 {
					return a.emitError(
						"init",
						fmt.Errorf("cannot combine --detect with mutating flag(s): %s", strings.Join(conflicts, ", ")),
						asJSON,
					)
				}
				homeDir, err := resolveHomeFlag(homeFlag)
				if err != nil {
					return a.emitError("init", err, asJSON)
				}
				det, err := detect.DetectRepoOnboarding(cmd.Context(), repo, detect.Options{
					HomeDir: homeDir,
				})
				if err != nil {
					return a.emitError("init", err, asJSON)
				}
				if asJSON {
					if err := emitJSON(a.Stdout, det.ToJSONPayload()); err != nil {
						return a.emitError("init", err, false)
					}
					return nil
				}

				gitDetail := "not a git repo"
				if det.IsGitRepo {
					gitDetail = fmt.Sprintf(
						"branch=%s, commits=%d, authors=%d, team=%s",
						det.DefaultBranch,
						det.CommitCount,
						det.AuthorCount,
						yesNo(det.TeamDetected),
					)
				}

				rulesDetail := "(none)"
				if len(det.ExistingRuleFiles) > 0 {
					parts := make([]string, len(det.ExistingRuleFiles))
					for i, rf := range det.ExistingRuleFiles {
						star := ""
						if rf.HasManagedMarkers {
							star = "*"
						}
						parts[i] = fmt.Sprintf("%s (%dB%s)", rf.Path, rf.Bytes, star)
					}
					rulesDetail = strings.Join(parts, ", ")
				}

				var presentDocs []string
				for _, docKey := range []string{"intent", "how_it_works", "tests", "findings", "nits_dir"} {
					if det.ExistingDocs[docKey] {
						presentDocs = append(presentDocs, docKey)
					}
				}
				docsDetail := "(none)"
				if len(presentDocs) > 0 {
					docsDetail = strings.Join(presentDocs, ", ")
				}

				harnessesDetail := "(none)"
				if len(det.InstalledHarnesses) > 0 {
					harnessesDetail = strings.Join(det.InstalledHarnesses, ", ")
				}
				langsDetail := "(none)"
				if len(det.DetectedLanguages) > 0 {
					langsDetail = strings.Join(det.DetectedLanguages, ", ")
				}
				rootsDetail := "(none)"
				if len(det.DetectedTestRoots) > 0 {
					rootsDetail = strings.Join(det.DetectedTestRoots, ", ")
				}

				rows := [][3]string{
					{"INFO", "repo", det.RepoRoot},
					{"INFO", "git", gitDetail},
					{
						"INFO",
						"config",
						fmt.Sprintf(
							"stewardkit=%s, local=%s, gitignore_local=%s",
							yesNo(det.HasStewardkitConfig),
							yesNo(det.HasLocalConfig),
							yesNo(det.GitignoreHasLocalConfig),
						),
					},
					{"INFO", "rules", rulesDetail},
					{"INFO", "docs", fmt.Sprintf("readme=%s, existing=%s", yesNo(det.HasReadme), docsDetail)},
					{"INFO", "harnesses", fmt.Sprintf("%s (specialist_skills=%d)", harnessesDetail, det.SpecialistSkillCount)},
					{"INFO", "tests", fmt.Sprintf("files=%d, roots=%s, languages=%s", det.DetectedTestFiles, rootsDetail, langsDetail)},
				}
				if len(det.DetectedCompanionFormats) > 0 {
					rows = append(rows, [3]string{
						"INFO",
						"companion",
						"Companion formats: " + strings.Join(det.DetectedCompanionFormats, ", "),
					})
				}
				rows = append(rows, [3]string{"INFO", "recommended", det.RecommendedCommand})
				if len(det.UnsupportedTestFiles) > 0 {
					rows = append(rows, [3]string{
						"WARN",
						"unsupported_tests",
						fmt.Sprintf("%d unsupported test file(s)", len(det.UnsupportedTestFiles)),
					})
				}
				if det.ScanTruncated {
					rows = append(rows, [3]string{
						"WARN",
						"scan",
						"test discovery scan reached walk cap (5000 files / 2000 dirs / 10000 entries)",
					})
				}
				printTable(a.Stdout, rows)
				return nil
			}

			if flags.Changed("home") {
				return a.emitError("init", fmt.Errorf("--home requires --detect"), asJSON)
			}
			if flags.Changed("require-specialist-skills") && flags.Changed("no-require-specialist-skills") {
				return a.emitError("init", fmt.Errorf("cannot combine --require-specialist-skills with --no-require-specialist-skills"), asJSON)
			}
			if flags.Changed("require-tests-doc-parity") && flags.Changed("no-require-tests-doc-parity") {
				return a.emitError("init", fmt.Errorf("cannot combine --require-tests-doc-parity with --no-require-tests-doc-parity"), asJSON)
			}

			opts := installer.InitOptions{
				JunieLegacyGuidelines: junieLegacyGuidelines,
				ScaffoldDocs:          scaffoldDocs,
				DryRun:                dryRun,
				Force:                 force,
				Full:                  full,
				UpdateGitignore:       updateGitignore,
				UpdateGitattributes:   updateGitattributes,
				Team:                  team,
				ScaffoldCI:            scaffoldCI,
			}

			effectiveProfile := "standard"
			if flags.Changed("profile") {
				p := profile
				opts.Profile = &p
				effectiveProfile = p
			}
			if flags.Changed("harnesses") {
				opts.Harnesses = flattenCSV(harnessesFlag)
			}
			if flags.Changed("antigravity-file") {
				v := antigravityFile
				opts.AntigravityFile = &v
			}
			if flags.Changed("copilot-apply-to") {
				v := copilotApplyTo
				opts.CopilotApplyTo = &v
			}
			if flags.Changed("orchestration-mode") {
				v := orchestrationMode
				opts.OrchestrationMode = &v
			}
			if flags.Changed("require-specialist-skills") {
				v := requireSpecialists
				opts.RequireSpecialistSkills = &v
			} else if flags.Changed("no-require-specialist-skills") {
				v := !noRequireSpecialists
				opts.RequireSpecialistSkills = &v
			}
			if flags.Changed("delivery-mode") {
				v := deliveryMode
				opts.DeliveryMode = &v
			}
			if flags.Changed("require-tests-doc-parity") {
				v := requireTestsParity
				opts.RequireTestsDocParity = &v
			} else if flags.Changed("no-require-tests-doc-parity") {
				v := !noRequireTestsParity
				opts.RequireTestsDocParity = &v
			}
			if flags.Changed("recommended-specialist-catalog") {
				v := recommendedCatalog
				opts.RecommendedSpecialistCatalog = &v
			}
			if flags.Changed("real-cases-only") {
				v := realCasesOnly
				opts.RealCasesOnly = &v
			}
			if flags.Changed("no-security-audit") {
				v := !noSecurityAudit
				opts.SecurityAudit = &v
			}
			if flags.Changed("no-performance-audit") {
				v := !noPerformanceAudit
				opts.PerformanceAudit = &v
			}
			if flags.Changed("default-branch") {
				v := defaultBranch
				opts.DefaultBranch = &v
			}
			if flags.Changed("merge-strategy") {
				v := mergeStrategy
				opts.MergeStrategy = &v
			}
			if flags.Changed("push-policy") {
				v := pushPolicy
				opts.PushPolicy = &v
			}
			if flags.Changed("min-free-disk-gb") {
				v := minFreeDiskGB
				opts.MinFreeDiskGB = &v
			}
			if flags.Changed("disk-check-path") {
				v := diskCheckPath
				opts.DiskCheckPath = &v
			}
			if flags.Changed("timezone") {
				v := timezone
				opts.Timezone = &v
			}
			if flags.Changed("clock-format") {
				v := clockFormat
				opts.ClockFormat = &v
			}
			if flags.Changed("nits-dir") {
				v := nitsDir
				opts.NitsDir = &v
			}
			if flags.Changed("docs-intent") {
				v := docsIntent
				opts.DocsIntent = &v
			}
			if flags.Changed("docs-how-it-works") {
				v := docsHowItWorks
				opts.DocsHowItWorks = &v
			}
			if flags.Changed("docs-tests") {
				v := docsTests
				opts.DocsTests = &v
			}
			if flags.Changed("docs-findings") {
				v := docsFindings
				opts.DocsFindings = &v
			}
			if flags.Changed("test-roots") {
				opts.TestRoots = flattenCSV(testRootsFlag)
			}

			report, err := installer.InitRepo(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("init", err, asJSON)
			}

			if asJSON {
				actions := make([]syncActionJSON, len(report.Results))
				for i, res := range report.Results {
					actions[i] = syncActionJSON{
						Path:     res.RelPath,
						Action:   res.Status,
						ByteSize: res.BytesSize,
					}
				}
				scaffolded := report.Scaffolded
				if scaffolded == nil {
					scaffolded = []string{}
				}
				errs := report.Errors
				if errs == nil {
					errs = []string{}
				}
				payload := initJSONPayload{
					OK:                  report.OK(),
					Repo:                repo,
					Profile:             effectiveProfile,
					Config:              filepath.Join(repo, config.ConfigFilename),
					DryRun:              dryRun,
					Scaffolded:          scaffolded,
					GitignoreStatus:     report.GitignoreStatus,
					GitattributesStatus: report.GitattributesStatus,
					Actions:             actions,
					Errors:              errs,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("init", err, false)
				}
				if !report.OK() {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			prefix := ""
			if dryRun {
				prefix = "[dry-run] "
			}
			rows := [][3]string{
				{"PASS", config.ConfigFilename, prefix + "configured"},
			}
			for _, doc := range report.Scaffolded {
				rows = append(rows, [3]string{"PASS", doc, prefix + "scaffolded"})
			}
			if report.GitignoreStatus != nil {
				rows = append(rows, [3]string{
					"PASS",
					".gitignore",
					fmt.Sprintf("%s%s (%s)", prefix, *report.GitignoreStatus, config.LocalConfigFilename),
				})
			}
			if report.GitattributesStatus != nil {
				gaDetail := "merge=union"
				switch *report.GitattributesStatus {
				case "skipped":
					gaDetail = "nits_dir disabled"
				case "unchanged":
					gaDetail = "merge rule present"
				}
				rows = append(rows, [3]string{
					"PASS",
					".gitattributes",
					fmt.Sprintf("%s%s (%s)", prefix, *report.GitattributesStatus, gaDetail),
				})
			}
			for _, res := range report.Results {
				status := "PASS"
				if res.Status == "error" {
					status = "FAIL"
				}
				rows = append(rows, [3]string{
					status,
					res.RelPath,
					fmt.Sprintf("%s%s (%d bytes)", prefix, res.Status, res.BytesSize),
				})
			}
			for _, errMsg := range report.Errors {
				rows = append(rows, [3]string{"FAIL", "error", errMsg})
			}
			printTable(a.Stdout, rows)
			if !report.OK() {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&harnessesFlag, "harnesses", nil, fmt.Sprintf("Enabled harnesses ('all' or any of: %s).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().StringVar(&antigravityFile, "antigravity-file", "AGENTS.md", "Antigravity repo rule file (default: AGENTS.md).")
	cmd.Flags().BoolVar(&junieLegacyGuidelines, "junie-legacy-guidelines", false, "Also manage legacy .junie/guidelines.md.")
	cmd.Flags().StringVar(&copilotApplyTo, "copilot-apply-to", "**", "applyTo glob for .github/instructions/stewardkit.instructions.md (default: **).")
	cmd.Flags().StringVar(&profile, "profile", "standard", "Workflow profile preset (light, standard, strict; default: standard).")
	cmd.Flags().BoolVar(&team, "team", false, `Use conflict-free multi-developer doc defaults (directory docs under docs/decisions, docs/architecture, docs/tests; PR-based findings = ""; pull-request delivery).`)
	cmd.Flags().StringVar(&orchestrationMode, "orchestration-mode", "", "Orchestration mode override (auto, subagents, single-agent; default: from profile).")
	cmd.Flags().BoolVar(&requireSpecialists, "require-specialist-skills", false, "Require user-level specialist skills for subagent delegation and doctor.")
	cmd.Flags().BoolVar(&noRequireSpecialists, "no-require-specialist-skills", false, "Disable requiring user-level specialist skills for subagent delegation and doctor.")
	cmd.Flags().StringVar(&deliveryMode, "delivery-mode", "", "Git delivery mode override (pull-request, direct-merge; default: from profile).")
	cmd.Flags().BoolVar(&requireTestsParity, "require-tests-doc-parity", false, "Enable 1:1 tests doc parity enforcement.")
	cmd.Flags().BoolVar(&noRequireTestsParity, "no-require-tests-doc-parity", false, "Disable 1:1 tests doc parity enforcement.")
	cmd.Flags().StringVar(&recommendedCatalog, "recommended-specialist-catalog", config.DefaultSpecialistCatalog, "Optional recommended specialist skills catalog URL (empty string disables).")
	cmd.Flags().BoolVar(&realCasesOnly, "real-cases-only", false, "Enable the Real Cases Only gate in .stewardkit.toml (bar.real_cases_only).")
	cmd.Flags().BoolVar(&noSecurityAudit, "no-security-audit", false, "Disable automatic security audit triggers in .stewardkit.toml (bar.security_audit = false).")
	cmd.Flags().BoolVar(&noPerformanceAudit, "no-performance-audit", false, "Disable automatic performance audit triggers and perf_prescreen in .stewardkit.toml (bar.performance_audit = false).")
	cmd.Flags().StringVar(&defaultBranch, "default-branch", "main", "Default repository branch name (default: main).")
	cmd.Flags().StringVar(&mergeStrategy, "merge-strategy", "no-ff", "Preferred merge strategy after a clean sweep (default: no-ff).")
	cmd.Flags().StringVar(&pushPolicy, "push-policy", config.DefaultGitPushPolicy, "Git push timing policy (on-delivery, every-commit; default: on-delivery).")
	cmd.Flags().Float64Var(&minFreeDiskGB, "min-free-disk-gb", 5.0, "Minimum free disk space in GB (0 disables check; default: 5.0).")
	cmd.Flags().StringVar(&diskCheckPath, "disk-check-path", "", "Optional explicit filesystem path to check for free disk space.")
	cmd.Flags().StringVar(&timezone, "timezone", "local", "Timezone for user-facing docs/reports ('local' or IANA name; default: local).")
	cmd.Flags().StringVar(&clockFormat, "clock-format", "12h", "Clock format for user-facing timestamps (default: 12h).")
	cmd.Flags().StringVar(&nitsDir, "nits-dir", "docs/nits", "Relative directory for categorized out-of-bar nits (empty string disables; default: docs/nits).")
	cmd.Flags().StringVar(&docsIntent, "docs-intent", "", "Relative path to intent doc file or directory (default: docs/intent.md, or docs/decisions with --team).")
	cmd.Flags().StringVar(&docsHowItWorks, "docs-how-it-works", "", "Relative path to architecture/decisions doc file or directory (default: docs/how-it-works.md, or docs/architecture with --team).")
	cmd.Flags().StringVar(&docsTests, "docs-tests", "", "Relative path to tests parity doc file or directory (default: docs/tests.md, or docs/tests with --team).")
	cmd.Flags().StringVar(&docsFindings, "docs-findings", "", `Relative path to findings log file or per-branch directory, or "" to disable (default: docs/findings.md, or "" with --team).`)
	cmd.Flags().StringArrayVar(&testRootsFlag, "test-roots", nil, "Relative directories containing tests (default: tests).")
	cmd.Flags().BoolVar(&scaffoldDocs, "scaffold-docs", false, "Create missing starter workflow docs.")
	cmd.Flags().BoolVar(&scaffoldCI, "scaffold-ci", false, "Also generate hardened, SHA-pinned .github/workflows/stewardkit-ci.yml for this repository.")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing .stewardkit.toml instead of failing closed.")
	cmd.Flags().BoolVar(&full, "full", false, "Emit all profile-governed keys explicitly in .stewardkit.toml.")
	cmd.Flags().BoolVar(&updateGitignore, "update-gitignore", false, "Idempotently append .stewardkit.local.toml to .gitignore.")
	cmd.Flags().BoolVar(&updateGitattributes, "update-gitattributes", false, "Idempotently add '<nits_dir>/*.md merge=union' to .gitattributes (skipped when nits_dir is disabled).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().BoolVar(&detectOnly, "detect", false, "Inspect an existing repository read-only and print recommended init flags (writes nothing).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory (used with --detect).")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output init results as JSON.")
	return cmd
}
