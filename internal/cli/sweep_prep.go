package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
)

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func simplifySummaryRow(scope string, ownerCheckin bool, sr *simplify.SimplifyReport) [3]string {
	return [3]string{
		"INFO",
		"simplify",
		fmt.Sprintf(
			"scope=%s, owner_checkin=%t, clones=%d, hotspots=%d, unused=%d, redundancy=%d",
			prescreens.RedactSecretsInText(scope),
			ownerCheckin,
			len(sr.CloneClusters),
			len(sr.ComplexityHotspots),
			len(sr.UnusedHelperCandidates),
			len(sr.RedundancyPatterns),
		),
	}
}

func auditStatusRow(name, configKey string, enabled, required bool, requiredDetail func() string) [3]string {
	if !enabled {
		return [3]string{"INFO", name, fmt.Sprintf("disabled (%s = false)", configKey)}
	}
	if required {
		return [3]string{"WARN", name, requiredDetail()}
	}
	return [3]string{"INFO", name, fmt.Sprintf("no %s-sensitive surfaces detected", name)}
}

func baselineAuditStatusRow(name, configKey string, enabled, required bool, chunks []sweepprep.BaselineChunk, match func(sweepprep.BaselineChunk) bool) [3]string {
	return auditStatusRow(name, configKey, enabled, required, func() string {
		var indices []string
		for _, ch := range chunks {
			if match(ch) {
				indices = append(indices, strconv.Itoa(ch.Index))
			}
		}
		return fmt.Sprintf("audit required for chunk(s): %s", strings.Join(indices, ", "))
	})
}

func triggerAuditStatusRow[T any](name, configKey string, enabled, required bool, triggers []T, category func(T) string) [3]string {
	return auditStatusRow(name, configKey, enabled, required, func() string {
		seen := make(map[string]bool)
		var cats []string
		for _, t := range triggers {
			cat := category(t)
			if !seen[cat] {
				seen[cat] = true
				cats = append(cats, cat)
			}
		}
		return fmt.Sprintf("audit required (%d trigger(s): %s)", len(triggers), strings.Join(cats, ", "))
	})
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
					return a.emitCommandJSONStatus("sweep-prep", bReport.ToJSONPayload(), bReport.OK)
				}

				bRows := redactedCheckRows(bReport.Checks, len(bReport.Chunks)+8)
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
					bRows = append(bRows, simplifySummaryRow(bReport.SimplifyScope, bReport.OwnerCheckinRequired, bReport.SimplifyReport))
				}

				bRows = append(bRows,
					baselineAuditStatusRow(
						"security",
						"bar.security_audit",
						bReport.SecurityAuditEnabled,
						bReport.SecurityAuditRequired,
						bReport.Chunks,
						func(ch sweepprep.BaselineChunk) bool { return ch.SecurityAuditRequired },
					),
					baselineAuditStatusRow(
						"performance",
						"bar.performance_audit",
						bReport.PerformanceAuditEnabled,
						bReport.PerformanceAuditRequired,
						bReport.Chunks,
						func(ch sweepprep.BaselineChunk) bool { return ch.PerformanceAuditRequired },
					),
				)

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
				return statusExitError(bReport.OK)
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
				return a.emitCommandJSONStatus("sweep-prep", report.ToJSONPayload(), report.OK)
			}

			rows := redactedCheckRows(report.Checks, 12)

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
				rows = append(rows, simplifySummaryRow(report.SimplifyScope, report.OwnerCheckinRequired, report.SimplifyReport))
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

			rows = append(rows,
				triggerAuditStatusRow(
					"security",
					"bar.security_audit",
					report.SecurityAuditEnabled,
					report.SecurityAuditRequired,
					report.SecurityTriggers,
					func(t skills.SecurityTrigger) string { return t.Category },
				),
				triggerAuditStatusRow(
					"performance",
					"bar.performance_audit",
					report.PerformanceAuditEnabled,
					report.PerformanceAuditRequired,
					report.PerformanceTriggers,
					func(t skills.PerformanceTrigger) string { return t.Category },
				),
			)

			if !report.PreCommit {
				switch {
				case !report.SimplifyEnabled && !report.SimplifyRequired:
					rows = append(rows, [3]string{"INFO", "simplification", "disabled (simplify.auto_sweep = false)"})
				case report.SimplifyRequired:
					safeTriggers := make([]string, 0, len(report.SimplifyTriggers))
					for _, trig := range report.SimplifyTriggers {
						if cleaned := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(trig)); cleaned != "" {
							safeTriggers = append(safeTriggers, cleaned)
						}
					}
					trigText := "diff candidates detected"
					if len(safeTriggers) > 0 {
						trigText = strings.Join(safeTriggers, ", ")
					}
					rows = append(rows, [3]string{
						"WARN",
						"simplification",
						fmt.Sprintf("REQUIRED (%s)", trigText),
					})
				default:
					rows = append(rows, [3]string{"INFO", "simplification", "not required (0 diff candidates)"})
				}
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
			return statusExitError(report.OK)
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
