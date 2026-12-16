package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
)

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func (a *App) newSweepPrepCommand() *cobra.Command {
	var (
		baseFlag       string
		baseline       bool
		preCommit      bool
		simplifyMode   bool
		scopePaths     []string
		maxBytesFlag   int
		prevSHAFlag    string
		allowProtected bool
		grepPatterns   []string
		noAutoRefs     bool
		noSkills       bool
		noPrescreens   bool
		runTests       bool
		testCmdFlag    string
		testTimeout    int
		outFlag        string
		skipChecks     bool
		homeFlag       string
		cacheDirFlag   string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "sweep-prep [repo]",
		Short: "Run pre-sweep checks and generate a frozen review handoff bundle.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := cmd.Flags()
			if flags.Changed("max-bytes") && !baseline {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "--max-bytes requires --baseline"}, asJSON)
			}
			if len(scopePaths) > 0 && !simplifyMode {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "--scope requires --simplify"}, asJSON)
			}
			if simplifyMode && preCommit {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --simplify with --pre-commit"}, asJSON)
			}
			if baseline && len(scopePaths) > 0 {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --baseline with --scope"}, asJSON)
			}
			if len(scopePaths) > 0 && flags.Changed("prev-sha") {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --scope with --prev-sha"}, asJSON)
			}
			if preCommit && baseline {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --pre-commit with --baseline"}, asJSON)
			}
			if preCommit && flags.Changed("prev-sha") {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --pre-commit with --prev-sha"}, asJSON)
			}
			if baseline && flags.Changed("prev-sha") {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --baseline with --prev-sha"}, asJSON)
			}
			if baseline && len(grepPatterns) > 0 {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --baseline with --grep"}, asJSON)
			}
			if baseline && noAutoRefs {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --baseline with --no-auto-refs"}, asJSON)
			}
			if baseline && noPrescreens {
				return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "cannot combine --baseline with --no-prescreens"}, asJSON)
			}

			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}
			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("sweep-prep", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("sweep-prep", err, asJSON)
			}

			var outPath *string
			if flags.Changed("out") {
				if strings.TrimSpace(outFlag) == "" {
					return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "output path must be non-empty"}, asJSON)
				}
				outPath = sweepprep.String(outFlag)
			}

			var basePtr *string
			if flags.Changed("base") {
				basePtr = sweepprep.String(baseFlag)
			}
			var testCmdPtr *string
			if flags.Changed("test-cmd") {
				testCmdPtr = sweepprep.String(testCmdFlag)
			}

			if baseline {
				effectiveMaxBytes := 100_000
				if flags.Changed("max-bytes") {
					effectiveMaxBytes = maxBytesFlag
				}
				bReport, err := sweepprep.PrepareBaselineSweep(cmd.Context(), repo, sweepprep.BaselineOptions{
					BaseRef:        basePtr,
					MaxBytes:       sweepprep.Int(effectiveMaxBytes),
					OutPath:        outPath,
					SkipChecks:     skipChecks,
					AllowProtected: allowProtected,
					IncludeSkills:  sweepprep.Bool(!noSkills),
					RunTests:       runTests,
					TestCmd:        testCmdPtr,
					TestTimeout:      sweepprep.Int(testTimeout),
					HomeDir:          homeDir,
					CacheDirOverride: strings.TrimSpace(cacheDirFlag),
					Simplify:         simplifyMode,
					ScopePaths:       scopePaths,
				})
				if err != nil {
					return a.emitError("sweep-prep", err, asJSON)
				}

				if asJSON {
					if err := emitJSON(a.Stdout, bReport.ToJSONPayload()); err != nil {
						return a.emitError("sweep-prep", err, false)
					}
					if !bReport.OK {
						return &exitError{code: 1, reported: true}
					}
					return nil
				}

				bRows := make([][3]string, 0, len(bReport.Checks)+len(bReport.Chunks)+8)
				for _, c := range bReport.Checks {
					bRows = append(bRows, [3]string{c.Status, c.Name, prescreens.RedactSecretsInText(c.Detail)})
				}
				bRows = append(bRows,
					[3]string{"INFO", "branch", fmt.Sprintf("%s (%s mode, baseline)", bReport.Branch, bReport.Mode)},
					[3]string{"INFO", "head", shortSHA(bReport.HeadSHA)},
					[3]string{
						"INFO",
						"tracked",
						fmt.Sprintf("%d tracked, %d excluded, %d bytes", bReport.TotalTrackedFiles, bReport.ExcludedFilesCount, bReport.TotalBytes),
					},
				)
				oversizedCnt := 0
				for _, ch := range bReport.Chunks {
					if ch.Oversized {
						oversizedCnt++
					}
				}
				chunkSummary := fmt.Sprintf("%d chunk(s) (max %d bytes)", len(bReport.Chunks), bReport.MaxBytes)
				if oversizedCnt > 0 {
					chunkSummary += fmt.Sprintf("; %d oversized", oversizedCnt)
				}
				bRows = append(bRows, [3]string{"INFO", "chunks", chunkSummary})
				if bReport.SimplifyMode && bReport.SimplifyReport != nil {
					sr := bReport.SimplifyReport
					bRows = append(bRows, [3]string{
						"INFO",
						"simplify",
						fmt.Sprintf(
							"scope=%s, owner_checkin=%t, clones=%d, hotspots=%d, unused=%d, redundancy=%d",
							prescreens.RedactSecretsInText(bReport.SimplifyScope),
							bReport.OwnerCheckinRequired,
							len(sr.CloneClusters),
							len(sr.ComplexityHotspots),
							len(sr.UnusedHelperCandidates),
							len(sr.RedundancyPatterns),
						),
					})
				}

				if !bReport.SecurityAuditEnabled {
					bRows = append(bRows, [3]string{"INFO", "security", "disabled (bar.security_audit = false)"})
				} else if bReport.SecurityAuditRequired {
					var secChunks []string
					for _, ch := range bReport.Chunks {
						if ch.SecurityAuditRequired {
							secChunks = append(secChunks, strconv.Itoa(ch.Index))
						}
					}
					bRows = append(bRows, [3]string{"WARN", "security", fmt.Sprintf("audit required for chunk(s): %s", strings.Join(secChunks, ", "))})
				} else {
					bRows = append(bRows, [3]string{"INFO", "security", "no security-sensitive surfaces detected"})
				}

				if !bReport.PerformanceAuditEnabled {
					bRows = append(bRows, [3]string{"INFO", "performance", "disabled (bar.performance_audit = false)"})
				} else if bReport.PerformanceAuditRequired {
					var perfChunks []string
					for _, ch := range bReport.Chunks {
						if ch.PerformanceAuditRequired {
							perfChunks = append(perfChunks, strconv.Itoa(ch.Index))
						}
					}
					bRows = append(bRows, [3]string{"WARN", "performance", fmt.Sprintf("audit required for chunk(s): %s", strings.Join(perfChunks, ", "))})
				} else {
					bRows = append(bRows, [3]string{"INFO", "performance", "no performance-sensitive surfaces detected"})
				}

				for _, ch := range bReport.Chunks {
					chDetail := fmt.Sprintf("%s: %d file(s), %d bytes", prescreens.RedactSecretsInText(ch.Subsystem), len(ch.Files), ch.TotalBytes)
					if ch.Oversized {
						chDetail += " [oversized]"
					}
					if ch.SecurityAuditRequired {
						chDetail += " [security]"
					}
					if ch.PerformanceAuditRequired {
						chDetail += " [performance]"
					}
					bRows = append(bRows, [3]string{"INFO", fmt.Sprintf("chunk_%d", ch.Index), chDetail})
				}

				bBundleDetail := "not written (pass --out <file>)"
				if bReport.BundlePath != nil {
					bBundleDetail = *bReport.BundlePath
				}
				bRows = append(bRows, [3]string{"INFO", "bundle", bBundleDetail})
				printTable(a.Stdout, bRows)
				if !bReport.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			var prevSHAPtr *string
			if flags.Changed("prev-sha") {
				prevSHAPtr = sweepprep.String(prevSHAFlag)
			}

			report, err := sweepprep.PrepareSweep(cmd.Context(), repo, sweepprep.SweepOptions{
				BaseRef:           basePtr,
				OutPath:           outPath,
				SkipChecks:        skipChecks,
				HomeDir:           homeDir,
				PrevSHA:           prevSHAPtr,
				AllowProtected:    allowProtected,
				GrepPatterns:      grepPatterns,
				AutoRefs:          sweepprep.Bool(!noAutoRefs),
				IncludeSkills:     sweepprep.Bool(!noSkills),
				IncludePrescreens: sweepprep.Bool(!noPrescreens),
				RunTests:          runTests,
				TestCmd:           testCmdPtr,
				TestTimeout:       sweepprep.Int(testTimeout),
				PreCommit:         preCommit,
				Simplify:          simplifyMode,
				ScopePaths:        scopePaths,
				CacheDirOverride:  strings.TrimSpace(cacheDirFlag),
			})
			if err != nil {
				return a.emitError("sweep-prep", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, report.ToJSONPayload()); err != nil {
					return a.emitError("sweep-prep", err, false)
				}
				if !report.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			rows := make([][3]string, 0, len(report.Checks)+12)
			for _, c := range report.Checks {
				rows = append(rows, [3]string{c.Status, c.Name, prescreens.RedactSecretsInText(c.Detail)})
			}

			changesDetail := fmt.Sprintf(
				"%d reviewable, %d exempt, %d bytes",
				len(report.ReviewableFiles),
				len(report.ExemptFiles),
				report.DiffBytes,
			)
			if report.ZeroChangeExit {
				changesDetail += " (zero-change exit)"
			}
			bundleDetail := "not written (pass --out <file>)"
			if report.BundlePath != nil {
				bundleDetail = *report.BundlePath
			}

			branchDetail := fmt.Sprintf("%s (%s mode)", report.Branch, report.Mode)
			if report.PreCommit {
				branchDetail = fmt.Sprintf("%s (%s mode, pre-commit)", report.Branch, report.Mode)
			} else if report.SimplifyMode {
				branchDetail = fmt.Sprintf("%s (%s mode, simplify/%s)", report.Branch, report.Mode, prescreens.RedactSecretsInText(report.SimplifyScope))
			}
			baseSHALabel := shortSHA(report.BaseSHA)
			if baseSHALabel == "" {
				if report.HeadSHA != "" {
					baseSHALabel = "unresolved"
				} else {
					baseSHALabel = "unborn"
				}
			}
			headSHALabel := shortSHA(report.HeadSHA)
			if headSHALabel == "" {
				headSHALabel = "unborn"
			}

			rows = append(rows,
				[3]string{"INFO", "branch", branchDetail},
				[3]string{"INFO", "base", fmt.Sprintf("%s (%s)", report.BaseRef, baseSHALabel)},
				[3]string{"INFO", "head", headSHALabel},
			)
			if report.PrevSHA != nil {
				rows = append(rows, [3]string{
					"INFO",
					"prev_sha",
					fmt.Sprintf("%s (%d incremental bytes)", shortSHA(*report.PrevSHA), report.IncrementalDiffBytes),
				})
			}
			rows = append(rows, [3]string{"INFO", "changes", changesDetail})
			if report.SimplifyMode && report.SimplifyReport != nil {
				sr := report.SimplifyReport
				rows = append(rows, [3]string{
					"INFO",
					"simplify",
					fmt.Sprintf(
						"scope=%s, owner_checkin=%t, clones=%d, hotspots=%d, unused=%d, redundancy=%d",
						prescreens.RedactSecretsInText(report.SimplifyScope),
						report.OwnerCheckinRequired,
						len(sr.CloneClusters),
						len(sr.ComplexityHotspots),
						len(sr.UnusedHelperCandidates),
						len(sr.RedundancyPatterns),
					),
				})
			}
			if report.PreCommit && report.PriorFindings != nil {
				pf := report.PriorFindings
				pfDetail := fmt.Sprintf(
					"open=%d closed=%d followup=%d dropped=%d",
					pf.OpenCount,
					pf.ClosedCount,
					pf.OpenFollowupCount,
					pf.DroppedCount,
				)
				if pf.StorageMode != "" {
					pfDetail += fmt.Sprintf(" (%s)", pf.StorageMode)
				}
				rows = append(rows, [3]string{"INFO", "prior_findings", pfDetail})
			}

			if !report.SecurityAuditEnabled {
				rows = append(rows, [3]string{"INFO", "security", "disabled (bar.security_audit = false)"})
			} else if report.SecurityAuditRequired {
				seen := make(map[string]bool)
				var cats []string
				for _, t := range report.SecurityTriggers {
					if !seen[t.Category] {
						seen[t.Category] = true
						cats = append(cats, t.Category)
					}
				}
				rows = append(rows, [3]string{
					"WARN",
					"security",
					fmt.Sprintf("audit required (%d trigger(s): %s)", len(report.SecurityTriggers), strings.Join(cats, ", ")),
				})
			} else {
				rows = append(rows, [3]string{"INFO", "security", "no security-sensitive surfaces detected"})
			}

			if !report.PerformanceAuditEnabled {
				rows = append(rows, [3]string{"INFO", "performance", "disabled (bar.performance_audit = false)"})
			} else if report.PerformanceAuditRequired {
				seen := make(map[string]bool)
				var cats []string
				for _, t := range report.PerformanceTriggers {
					if !seen[t.Category] {
						seen[t.Category] = true
						cats = append(cats, t.Category)
					}
				}
				rows = append(rows, [3]string{
					"WARN",
					"performance",
					fmt.Sprintf("audit required (%d trigger(s): %s)", len(report.PerformanceTriggers), strings.Join(cats, ", ")),
				})
			} else {
				rows = append(rows, [3]string{"INFO", "performance", "no performance-sensitive surfaces detected"})
			}

			if len(report.InteractionRefs) > 0 {
				rows = append(rows, [3]string{
					"INFO",
					"refs",
					fmt.Sprintf("%d reference query(ies) bundled", len(report.InteractionRefs)),
				})
			}

			if report.SpecialistRouting != nil {
				sr := report.SpecialistRouting
				totalDomains := len(sr.Domains)
				matchedDomains := 0
				var invalidRepoDomains []string
				for _, d := range sr.Domains {
					if d.Matched {
						matchedDomains++
					}
					if d.TailorReason == "invalid_repo_skill" {
						invalidRepoDomains = append(invalidRepoDomains, d.Domain)
					}
				}
				if sr.OrchestrationMode == "single-agent" {
					detail := fmt.Sprintf(
						"%d/%d domain(s) matched (advisory in single-agent mode; specialist skills not required)",
						matchedDomains,
						totalDomains,
					)
					if len(sr.TailorRequiredDomains) > 0 {
						detail += fmt.Sprintf("; tailor_required: %d", len(sr.TailorRequiredDomains))
					} else if len(sr.UnmatchedDomains) > 0 {
						detail += fmt.Sprintf("; unmatched: %s", strings.Join(sr.UnmatchedDomains, ", "))
					}
					rows = append(rows, [3]string{"INFO", "specialists", sanitizeTerminalText(detail)})
				} else if len(sr.TailorRequiredDomains) > 0 || len(sr.UnmatchedDomains) > 0 || sr.PauseRequired {
					var detail string
					if len(sr.TailorRequiredDomains) > 0 {
						var items []string
						for _, tr := range sr.TailorRequiredDomains {
							items = append(items, fmt.Sprintf("%s (%s)", tr.Domain, tr.Reason))
						}
						detail = fmt.Sprintf(
							"%d/%d domain(s) matched; tailor_required (%s): %s",
							matchedDomains,
							totalDomains,
							sr.TailorMissing,
							strings.Join(items, ", "),
						)
					} else {
						detail = fmt.Sprintf(
							"%d/%d domain(s) matched; unmatched: %s",
							matchedDomains,
							totalDomains,
							strings.Join(sr.UnmatchedDomains, ", "),
						)
					}
					if sr.PauseRequired {
						switch {
						case len(invalidRepoDomains) > 0:
							detail += fmt.Sprintf(" (pause required: invalid repo-stored specialist(s): %s)", strings.Join(invalidRepoDomains, ", "))
						case sr.TailorMissing == "prompt":
							detail += " (pause required: specialists.tailor_missing = prompt)"
						case sr.OrchestrationMode == "auto":
							detail += " (pause required when delegating: require_specialist_skills = true; not required under Phased Single-Agent Fallback)"
						default:
							detail += " (pause required: require_specialist_skills = true)"
						}
					}
					rows = append(rows, [3]string{"WARN", "specialists", sanitizeTerminalText(detail)})
				} else {
					rows = append(rows, [3]string{"INFO", "specialists", fmt.Sprintf("%d/%d domain(s) matched", matchedDomains, totalDomains)})
				}
			}

			rows = append(rows, [3]string{"INFO", "bundle", bundleDetail})
			printTable(a.Stdout, rows)
			if !report.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&baseline, "baseline", false, "Partition tracked non-exempt files into deterministic subsystem chunks for a baseline whole-repo sweep.")
	cmd.Flags().BoolVar(&preCommit, "pre-commit", false, "Bundle uncommitted working-tree and staged changes (plus prior findings regression checklist) for Round 2+ pre-commit fix-verification triage.")
	cmd.Flags().BoolVar(&simplifyMode, "simplify", false, "Run Tier 2 deterministic simplification & deduplication analysis and route refactoring/triage specialists.")
	cmd.Flags().StringArrayVar(&scopePaths, "scope", nil, "Repository-relative file or directory path to analyze for simplification (requires --simplify; repeatable; cannot combine with --baseline).")
	cmd.Flags().IntVar(&maxBytesFlag, "max-bytes", 0, "Maximum byte budget per baseline chunk (requires --baseline; default: 100000).")
	cmd.Flags().StringVar(&prevSHAFlag, "prev-sha", "", "Previous checkpoint commit ref to compute an incremental fix diff (<prev-sha>..HEAD).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.")
	cmd.Flags().StringArrayVar(&grepPatterns, "grep", nil, "Bundle fixed-string repo-wide git grep results for this pattern (repeatable).")
	cmd.Flags().BoolVar(&noAutoRefs, "no-auto-refs", false, "Disable automatic changed-symbol reference lookups in the handoff bundle.")
	cmd.Flags().BoolVar(&noSkills, "no-skills", false, "Skip embedded specialist skill routing in the handoff bundle.")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).")
	cmd.Flags().BoolVar(&runTests, "run-tests", false, "Opt-in execution of configured [stewardkit.tests].command (or --test-cmd) and capture output.")
	cmd.Flags().StringVar(&testCmdFlag, "test-cmd", "", "Explicit test command to run when --run-tests is set (overrides [stewardkit.tests].command).")
	cmd.Flags().IntVar(&testTimeout, "test-timeout", 300, "Timeout in seconds for --run-tests execution (default: 300).")
	cmd.Flags().StringVar(&outFlag, "out", "", "Write the frozen review handoff bundle Markdown to this file path.")
	cmd.Flags().BoolVar(&skipChecks, "skip-checks", false, "Skip standard pre-sweep checks (disk space, repo sync, tests parity, git hygiene, Bar gates, working tree, branch target).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored-specialist cache root directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output sweep-prep summary as JSON.")
	return cmd
}
