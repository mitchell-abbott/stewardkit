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
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type initJSONPayload struct {
	OK                  bool                 `json:"ok"`
	Repo                string               `json:"repo"`
	Profile             string               `json:"profile"`
	Config              string               `json:"config"`
	DryRun              bool                 `json:"dry_run"`
	Scaffolded          []string             `json:"scaffolded"`
	GitignoreStatus     *string              `json:"gitignore_status"`
	GitattributesStatus *string              `json:"gitattributes_status"`
	Actions             []syncActionJSON     `json:"actions"`
	HookActions         []initHookActionJSON `json:"hook_actions"`
	Warnings            []string             `json:"warnings"`
	Errors              []string             `json:"errors"`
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
		{"--no-verifier-audit", []string{"no-verifier-audit"}},
		{"--no-release-audit", []string{"no-release-audit"}},
		{"--no-architect-handoff", []string{"no-architect-handoff"}},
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
		{"--no-hooks", []string{"no-hooks"}},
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
		noVerifierAudit       bool
		noReleaseAudit        bool
		noArchitectHandoff    bool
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
		noHooks               bool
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
			expandedRepo, err := config.ExpandUser(resolveRepoArg(args))
			if err != nil {
				return a.emitError("init", err, asJSON)
			}
			repo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
			if err != nil {
				return a.emitError("init", err, asJSON)
			}

			if detectOnly {
				if flags.Changed("no-architect-handoff") {
					return a.emitUsageError(
						"init",
						fmt.Errorf("cannot combine --detect with --no-architect-handoff"),
						asJSON,
					)
				}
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
				redacted := det.RedactedCopy()
				if asJSON {
					return a.emitCommandJSON("init", redacted.ToJSONPayload())
				}

				gitDetail := "not a git repo"
				if redacted.IsGitRepo {
					gitDetail = fmt.Sprintf(
						"branch=%s, commits=%d, authors=%d, team=%s",
						redacted.DefaultBranch,
						redacted.CommitCount,
						redacted.AuthorCount,
						yesNo(redacted.TeamDetected),
					)
				}

				rulesDetail := "(none)"
				if len(redacted.ExistingRuleFiles) > 0 {
					parts := make([]string, len(redacted.ExistingRuleFiles))
					for i, rf := range redacted.ExistingRuleFiles {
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
					if redacted.ExistingDocs[docKey] {
						presentDocs = append(presentDocs, docKey)
					}
				}
				docsDetail := "(none)"
				if len(presentDocs) > 0 {
					docsDetail = strings.Join(presentDocs, ", ")
				}

				harnessesDetail := "(none)"
				if len(redacted.InstalledHarnesses) > 0 {
					harnessesDetail = strings.Join(redacted.InstalledHarnesses, ", ")
				}
				langsDetail := "(none)"
				if len(redacted.DetectedLanguages) > 0 {
					langsDetail = strings.Join(redacted.DetectedLanguages, ", ")
				}
				rootsDetail := "(none)"
				if len(redacted.DetectedTestRoots) > 0 {
					rootsDetail = strings.Join(redacted.DetectedTestRoots, ", ")
				}

				rows := [][3]string{
					{"INFO", "repo", redacted.RepoRoot},
					{"INFO", "git", gitDetail},
					{
						"INFO",
						"config",
						fmt.Sprintf(
							"stewardkit=%s, local=%s, gitignore_local=%s",
							yesNo(redacted.HasStewardkitConfig),
							yesNo(redacted.HasLocalConfig),
							yesNo(redacted.GitignoreHasLocalConfig),
						),
					},
					{"INFO", "rules", rulesDetail},
					{"INFO", "docs", fmt.Sprintf("readme=%s, existing=%s", yesNo(redacted.HasReadme), docsDetail)},
					{"INFO", "harnesses", fmt.Sprintf("%s (specialist_skills=%d)", harnessesDetail, redacted.SpecialistSkillCount)},
					{"INFO", "tests", fmt.Sprintf("files=%d, roots=%s, languages=%s", redacted.DetectedTestFiles, rootsDetail, langsDetail)},
				}
				if len(redacted.DetectedCompanionFormats) > 0 {
					rows = append(rows, [3]string{
						"INFO",
						"companion",
						"Companion formats: " + strings.Join(redacted.DetectedCompanionFormats, ", "),
					})
				}
				rows = append(rows, [3]string{"INFO", "recommended", redacted.RecommendedCommand})
				if len(redacted.UnsupportedTestFiles) > 0 {
					rows = append(rows, [3]string{
						"WARN",
						"unsupported_tests",
						fmt.Sprintf("%d unsupported test file(s)", len(redacted.UnsupportedTestFiles)),
					})
				}
				if redacted.ScanTruncated {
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
				NoArchitectHandoff:    noArchitectHandoff,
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
			applyChangedFlag(flags, "antigravity-file", antigravityFile, &opts.AntigravityFile)
			applyChangedFlag(flags, "copilot-apply-to", copilotApplyTo, &opts.CopilotApplyTo)
			applyChangedFlag(flags, "orchestration-mode", orchestrationMode, &opts.OrchestrationMode)
			applyChangedBoolPair(flags, "require-specialist-skills", requireSpecialists, "no-require-specialist-skills", noRequireSpecialists, &opts.RequireSpecialistSkills)
			applyChangedFlag(flags, "delivery-mode", deliveryMode, &opts.DeliveryMode)
			applyChangedBoolPair(flags, "require-tests-doc-parity", requireTestsParity, "no-require-tests-doc-parity", noRequireTestsParity, &opts.RequireTestsDocParity)
			applyChangedFlag(flags, "recommended-specialist-catalog", recommendedCatalog, &opts.RecommendedSpecialistCatalog)
			applyChangedFlag(flags, "real-cases-only", realCasesOnly, &opts.RealCasesOnly)
			applyChangedInvertedBool(flags, "no-security-audit", noSecurityAudit, &opts.SecurityAudit)
			applyChangedInvertedBool(flags, "no-performance-audit", noPerformanceAudit, &opts.PerformanceAudit)
			applyChangedInvertedBool(flags, "no-verifier-audit", noVerifierAudit, &opts.VerifierAudit)
			applyChangedInvertedBool(flags, "no-release-audit", noReleaseAudit, &opts.ReleaseAudit)
			applyChangedFlag(flags, "default-branch", defaultBranch, &opts.DefaultBranch)
			applyChangedFlag(flags, "merge-strategy", mergeStrategy, &opts.MergeStrategy)
			applyChangedFlag(flags, "push-policy", pushPolicy, &opts.PushPolicy)
			applyChangedFlag(flags, "min-free-disk-gb", minFreeDiskGB, &opts.MinFreeDiskGB)
			applyChangedFlag(flags, "disk-check-path", diskCheckPath, &opts.DiskCheckPath)
			applyChangedFlag(flags, "timezone", timezone, &opts.Timezone)
			applyChangedFlag(flags, "clock-format", clockFormat, &opts.ClockFormat)
			applyChangedFlag(flags, "nits-dir", nitsDir, &opts.NitsDir)
			applyChangedFlag(flags, "docs-intent", docsIntent, &opts.DocsIntent)
			applyChangedFlag(flags, "docs-how-it-works", docsHowItWorks, &opts.DocsHowItWorks)
			applyChangedFlag(flags, "docs-tests", docsTests, &opts.DocsTests)
			applyChangedFlag(flags, "docs-findings", docsFindings, &opts.DocsFindings)
			if flags.Changed("test-roots") {
				opts.TestRoots = flattenCSV(testRootsFlag)
			}

			report, err := installer.InitRepo(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("init", err, asJSON)
			}

			hookActions := []initHookActionJSON{}
			var hookWarnings []string
			if report.OK() && !noHooks {
				var hookErrs []string
				hookActions, hookWarnings, hookErrs = installInitRepoHooks(
					cmd.Context(),
					repo,
					opts.Harnesses,
					flags.Changed("harnesses"),
					dryRun,
				)
				if len(hookErrs) > 0 {
					report.Errors = append(report.Errors, hookErrs...)
				}
			}

			if asJSON {
				payload := initJSONPayload{
					OK:                  report.OK(),
					Repo:                prescreens.RedactSecretsInText(repo),
					Profile:             prescreens.RedactSecretsInText(effectiveProfile),
					Config:              prescreens.RedactSecretsInText(filepath.Join(repo, config.ConfigFilename)),
					DryRun:              dryRun,
					Scaffolded:          prescreens.RedactStringSlice(report.Scaffolded),
					GitignoreStatus:     prescreens.RedactStringPtr(report.GitignoreStatus),
					GitattributesStatus: prescreens.RedactStringPtr(report.GitattributesStatus),
					Actions:             toSyncActionJSON(report.Results),
					HookActions:         hookActions,
					Warnings:            prescreens.RedactStringSlice(hookWarnings),
					Errors:              prescreens.RedactStringSlice(report.Errors),
				}
				return a.emitCommandJSONStatus("init", payload, report.OK())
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
			rows = appendSyncResultRows(rows, prefix, report, false)
			for _, ha := range hookActions {
				status := "PASS"
				if ha.Action == "skip" || ha.Action == "skipped" {
					status = "INFO"
				}
				label := "hooks:" + sanitizeTableCell(ha.Target)
				if ha.Scope == "harness" {
					label = "hooks:" + sanitizeTableCell(ha.Harness)
				}
				var detail string
				if ha.Scope == "harness" && ha.Target != "" && ha.Target != ha.Harness {
					detail = fmt.Sprintf("%s%s (%s: %s)", prefix, sanitizeTableCell(ha.Action), sanitizeTerminalPath(ha.Target), sanitizeTableCell(ha.Detail))
				} else {
					detail = fmt.Sprintf("%s%s (%s)", prefix, sanitizeTableCell(ha.Action), sanitizeTableCell(ha.Detail))
				}
				rows = append(rows, [3]string{status, label, detail})
			}
			for _, warn := range hookWarnings {
				rows = append(rows, [3]string{"WARN", "hooks", sanitizeTableCell(warn)})
			}
			printTable(a.Stdout, rows)
			return statusExitError(report.OK())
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
	cmd.Flags().BoolVar(&noVerifierAudit, "no-verifier-audit", false, "Disable automatic verifier audit triggers in .stewardkit.toml (bar.verifier_audit_mode = \"off\").")
	cmd.Flags().BoolVar(&noReleaseAudit, "no-release-audit", false, "Disable automatic release-manager audit triggers in .stewardkit.toml (bar.release_audit_mode = \"off\").")
	cmd.Flags().BoolVar(&noArchitectHandoff, "no-architect-handoff", false, "Disable Architect-First Spec Handoff in .stewardkit.toml (specialists.architect_handoff = \"off\").")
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
	cmd.Flags().BoolVar(&noHooks, "no-hooks", false, "Skip installing native Git hooks and repo-level harness lifecycle hooks.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().BoolVar(&detectOnly, "detect", false, "Inspect an existing repository read-only and print recommended init flags (writes nothing).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory (used with --detect).")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output init results as JSON.")
	return cmd
}
