package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

// ExitCodePauseRequired is returned by `skills match --from-diff` and
// `sweep-prep` when specialist routing requires an owner pause (for example,
// `invalid_repo_skill`, `tailor_missing = "prompt"`, or `tailor_missing = "off"`
// with `require_specialist_skills = true`) while `orchestration_mode != "single-agent"`.
const ExitCodePauseRequired = 3

func hasNonSpecialistFreshFailures(list []checks.CheckResult) bool {
	for _, c := range list {
		if c.Status == checks.StatusFail && c.Name != "repo_specialists_fresh" {
			return true
		}
	}
	return false
}

func sweepPrepExitError(ok bool, list []checks.CheckResult, orchMode string, routings ...*skills.DiffSkillRouting) error {
	effectiveOrch := strings.ToLower(strings.TrimSpace(orchMode))
	pauseRequired := false
	for _, sr := range routings {
		if sr == nil {
			continue
		}
		if effectiveOrch == "" {
			effectiveOrch = strings.ToLower(strings.TrimSpace(sr.OrchestrationMode))
		}
		if sr.PauseRequired {
			pauseRequired = true
			break
		}
	}
	if pauseRequired && effectiveOrch != "single-agent" && (ok || !hasNonSpecialistFreshFailures(list)) {
		return &exitError{code: ExitCodePauseRequired, reported: true}
	}
	return statusExitError(ok)
}

func baselineRoutings(bReport *sweepprep.BaselineSweepReport) []*skills.DiffSkillRouting {
	if bReport == nil {
		return nil
	}
	out := make([]*skills.DiffSkillRouting, 0, 1+len(bReport.Chunks))
	if bReport.SpecialistRouting != nil {
		out = append(out, bReport.SpecialistRouting)
	}
	for i := range bReport.Chunks {
		if bReport.Chunks[i].SpecialistRouting != nil {
			out = append(out, bReport.Chunks[i].SpecialistRouting)
		}
	}
	return out
}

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

func auditStatusRow(name, disabledDetail, cleanDetail string, enabled, required bool, requiredDetail func() string) [3]string {
	if !enabled {
		return [3]string{"INFO", name, disabledDetail}
	}
	if required {
		return [3]string{"WARN", name, requiredDetail()}
	}
	return [3]string{"INFO", name, cleanDetail}
}

func auditStatusPairRows(
	secEnabled, secRequired bool,
	secDetail func() string,
	perfEnabled, perfRequired bool,
	perfDetail func() string,
) [][3]string {
	return [][3]string{
		auditStatusRow("security", `disabled (bar.security_audit_mode = "off" / bar.security_audit = false)`, "no security-sensitive surfaces detected", secEnabled, secRequired, secDetail),
		auditStatusRow("performance", `disabled (bar.performance_audit_mode = "off" / bar.performance_audit = false)`, "no performance-sensitive surfaces detected", perfEnabled, perfRequired, perfDetail),
	}
}

func baselineAuditStatusRows(bReport *sweepprep.BaselineSweepReport) [][3]string {
	var secChunks, perfChunks []string
	for _, ch := range bReport.Chunks {
		idx := strconv.Itoa(ch.Index)
		if ch.SecurityAuditRequired {
			secChunks = append(secChunks, idx)
		}
		if ch.PerformanceAuditRequired {
			perfChunks = append(perfChunks, idx)
		}
	}
	return auditStatusPairRows(
		bReport.SecurityAuditEnabled,
		bReport.SecurityAuditRequired,
		func() string { return fmt.Sprintf("audit required for chunk(s): %s", strings.Join(secChunks, ", ")) },
		bReport.PerformanceAuditEnabled,
		bReport.PerformanceAuditRequired,
		func() string { return fmt.Sprintf("audit required for chunk(s): %s", strings.Join(perfChunks, ", ")) },
	)
}

func triggerAuditDetail[T any](triggers []T, category func(T) string) func() string {
	return func() string {
		if len(triggers) == 0 {
			return "audit required"
		}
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
	}
}

func sweepAuditStatusRows(report *sweepprep.SweepPrepReport) [][3]string {
	return append(
		auditStatusPairRows(
			report.SecurityAuditEnabled,
			report.SecurityAuditRequired,
			triggerAuditDetail(report.SecurityTriggers, func(t skills.SecurityTrigger) string { return t.Category }),
			report.PerformanceAuditEnabled,
			report.PerformanceAuditRequired,
			triggerAuditDetail(report.PerformanceTriggers, func(t skills.PerformanceTrigger) string { return t.Category }),
		),
		auditStatusRow(
			"verifier",
			`disabled (bar.verifier_audit_mode = "off")`,
			"no CLI/UI/E2E verification surfaces detected",
			report.VerifierAuditEnabled,
			report.VerifierAuditRequired,
			triggerAuditDetail(report.VerifierTriggers, func(t skills.VerifierTrigger) string { return t.Category }),
		),
		auditStatusRow(
			"release",
			`disabled (bar.release_audit_mode = "off")`,
			"no release/packaging surfaces detected",
			report.ReleaseAuditEnabled,
			report.ReleaseAuditRequired,
			triggerAuditDetail(report.ReleaseTriggers, func(t skills.ReleaseTrigger) string { return t.Category }),
		),
	)
}

func validateSweepPrepFlagConflicts(
	flags *pflag.FlagSet,
	freezeFlag, unfreezeFlag, preCommit, baseline, simplifyMode, noAutoRefs, noPrescreens, forceVerifierAudit, forceReleaseAudit, noArchSpec bool,
	scopePaths, grepPatterns []string,
) error {
	hasScope := len(scopePaths) > 0
	hasPrevSHA := flags.Changed("prev-sha")
	hasArchSpec := flags.Changed("arch-spec")
	rules := []struct {
		conflict bool
		msg      string
	}{
		{freezeFlag && unfreezeFlag, "cannot combine --freeze with --unfreeze"},
		{freezeFlag && preCommit, "cannot combine --freeze with --pre-commit"},
		{freezeFlag && baseline, "cannot combine --freeze with --baseline"},
		{freezeFlag && hasScope, "cannot combine --freeze with --scope"},
		{unfreezeFlag && preCommit, "cannot combine --unfreeze with --pre-commit"},
		{unfreezeFlag && baseline, "cannot combine --unfreeze with --baseline"},
		{unfreezeFlag && simplifyMode, "cannot combine --unfreeze with --simplify"},
		{unfreezeFlag && hasScope, "cannot combine --unfreeze with --scope"},
		{unfreezeFlag && flags.Changed("out"), "cannot combine --unfreeze with --out"},
		{unfreezeFlag && hasPrevSHA, "cannot combine --unfreeze with --prev-sha"},
		{flags.Changed("max-bytes") && !baseline, "--max-bytes requires --baseline"},
		{hasScope && !simplifyMode, "--scope requires --simplify"},
		{simplifyMode && preCommit, "cannot combine --simplify with --pre-commit"},
		{baseline && hasScope, "cannot combine --baseline with --scope"},
		{hasScope && hasPrevSHA, "cannot combine --scope with --prev-sha"},
		{preCommit && baseline, "cannot combine --pre-commit with --baseline"},
		{preCommit && hasPrevSHA, "cannot combine --pre-commit with --prev-sha"},
		{baseline && hasPrevSHA, "cannot combine --baseline with --prev-sha"},
		{baseline && len(grepPatterns) > 0, "cannot combine --baseline with --grep"},
		{baseline && noAutoRefs, "cannot combine --baseline with --no-auto-refs"},
		{baseline && noPrescreens, "cannot combine --baseline with --no-prescreens"},
		{baseline && forceVerifierAudit, "cannot combine --baseline with --force-verifier-audit"},
		{baseline && forceReleaseAudit, "cannot combine --baseline with --force-release-audit"},
		{hasArchSpec && baseline, "cannot combine --arch-spec with --baseline"},
		{hasArchSpec && unfreezeFlag, "cannot combine --arch-spec with --unfreeze"},
		{hasArchSpec && hasScope, "cannot combine --arch-spec with --scope"},
		{noArchSpec && baseline, "cannot combine --no-arch-spec with --baseline"},
		{noArchSpec && unfreezeFlag, "cannot combine --no-arch-spec with --unfreeze"},
		{noArchSpec && hasScope, "cannot combine --no-arch-spec with --scope"},
	}
	for _, r := range rules {
		if r.conflict {
			return &sweepprep.SweepPrepError{Msg: r.msg}
		}
	}
	return nil
}

func (a *App) newSweepPrepCommand() *cobra.Command {
	var (
		baseFlag              string
		baseline              bool
		preCommit             bool
		simplifyMode          bool
		scopePaths            []string
		maxBytesFlag          int
		prevSHAFlag           string
		allowProtected        bool
		allowDirty            bool
		ackNonConvergence     bool
		grepPatterns          []string
		noAutoRefs            bool
		noSkills              bool
		noPrescreens          bool
		runTests              bool
		testCmdFlag           string
		testTimeout           int
		outFlag               string
		skipChecks            bool
		freezeFlag            bool
		unfreezeFlag          bool
		forceSecurityAudit    bool
		forcePerformanceAudit bool
		forceVerifierAudit    bool
		forceReleaseAudit     bool
		sameSpotConflict      bool
		archSpecFlag          string
		noArchSpec            bool
		harnessFlags          []string
		cacheDirFlag          string
		common                homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "sweep-prep [repo]",
		Short: "Run pre-sweep checks and generate a frozen review handoff bundle.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := cmd.Flags()
			if flags.Changed("arch-spec") && noArchSpec {
				return a.emitUsageError("sweep-prep", fmt.Errorf("cannot combine --arch-spec with --no-arch-spec"), common.asJSON)
			}
			if flags.Changed("arch-spec") && strings.TrimSpace(archSpecFlag) == "" {
				return a.emitUsageError("sweep-prep", fmt.Errorf("--arch-spec must be non-empty"), common.asJSON)
			}
			if err := validateSweepPrepFlagConflicts(
				flags,
				freezeFlag, unfreezeFlag, preCommit, baseline, simplifyMode, noAutoRefs, noPrescreens, forceVerifierAudit, forceReleaseAudit, noArchSpec,
				scopePaths, grepPatterns,
			); err != nil {
				return a.emitError("sweep-prep", err, common.asJSON)
			}

			homeDir, repo, err := resolveHomeAndRepo(args, common.home)
			if err != nil {
				return a.emitError("sweep-prep", err, common.asJSON)
			}

			if unfreezeFlag {
				res, err := sweepreceipt.ReleaseFreeze(cmd.Context(), repo, sweepreceipt.FreezeOptions{
					HomeDir: homeDir,
				})
				if err != nil {
					return a.emitError("sweep-prep", err, common.asJSON)
				}
				if common.asJSON {
					return a.emitCommandJSONStatus("sweep-prep", res, res.OK)
				}
				redacted := res.RedactedCopy()
				detail := redacted.Action
				if redacted.FreezePath != "" {
					detail = fmt.Sprintf("%s (%s)", redacted.Action, sanitizeTerminalPath(redacted.FreezePath))
				}
				printTable(a.Stdout, [][3]string{
					{"PASS", "freeze", detail},
				})
				return statusExitError(redacted.OK)
			}

			var outPath *string
			if flags.Changed("out") {
				if strings.TrimSpace(outFlag) == "" {
					return a.emitError("sweep-prep", &sweepprep.SweepPrepError{Msg: "output path must be non-empty"}, common.asJSON)
				}
				outPath = sweepprep.String(outFlag)
			}

			var basePtr, testCmdPtr *string
			applyChangedFlag(flags, "base", baseFlag, &basePtr)
			applyChangedFlag(flags, "test-cmd", testCmdFlag, &testCmdPtr)

			selectedHarnesses, err := resolveOptionalHarnessesWithEnv(flags, harnessFlags)
			if err != nil {
				return a.emitError("sweep-prep", err, common.asJSON)
			}

			if baseline {
				effectiveMaxBytes := 100_000
				if flags.Changed("max-bytes") {
					effectiveMaxBytes = maxBytesFlag
				}
				bReport, err := sweepprep.PrepareBaselineSweep(cmd.Context(), repo, sweepprep.BaselineOptions{
					BaseRef:               basePtr,
					MaxBytes:              sweepprep.Int(effectiveMaxBytes),
					OutPath:               outPath,
					SkipChecks:            skipChecks,
					AllowProtected:        allowProtected,
					AckNonConvergence:     ackNonConvergence,
					IncludeSkills:         sweepprep.Bool(!noSkills),
					RunTests:              runTests,
					TestCmd:               testCmdPtr,
					TestTimeout:           sweepprep.Int(testTimeout),
					HomeDir:               homeDir,
					CacheDirOverride:      strings.TrimSpace(cacheDirFlag),
					Simplify:              simplifyMode,
					ScopePaths:            scopePaths,
					ForceSecurityAudit:    forceSecurityAudit,
					ForcePerformanceAudit: forcePerformanceAudit,
					Harnesses:             selectedHarnesses,
				})
				if err != nil {
					return a.emitError("sweep-prep", err, common.asJSON)
				}

				bExitErr := sweepPrepExitError(bReport.OK, bReport.Checks, bReport.OrchestrationMode, baselineRoutings(bReport)...)
				if common.asJSON {
					if err := a.emitCommandJSON("sweep-prep", bReport.ToJSONPayload()); err != nil {
						return err
					}
					return bExitErr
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

				bRows = append(bRows, baselineAuditStatusRows(bReport)...)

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
				return bExitErr
			}

			var prevSHAPtr *string
			applyChangedFlag(flags, "prev-sha", prevSHAFlag, &prevSHAPtr)

			report, err := sweepprep.PrepareSweep(cmd.Context(), repo, sweepprep.SweepOptions{
				BaseRef:               basePtr,
				OutPath:               outPath,
				SkipChecks:            skipChecks,
				HomeDir:               homeDir,
				PrevSHA:               prevSHAPtr,
				AllowProtected:        allowProtected,
				AllowDirty:            allowDirty,
				AckNonConvergence:     ackNonConvergence,
				GrepPatterns:          grepPatterns,
				AutoRefs:              sweepprep.Bool(!noAutoRefs),
				IncludeSkills:         sweepprep.Bool(!noSkills),
				IncludePrescreens:     sweepprep.Bool(!noPrescreens),
				RunTests:              runTests,
				TestCmd:               testCmdPtr,
				TestTimeout:           sweepprep.Int(testTimeout),
				PreCommit:             preCommit,
				Simplify:              simplifyMode,
				ScopePaths:            scopePaths,
				Freeze:                freezeFlag,
				ForceSecurityAudit:    forceSecurityAudit,
				ForcePerformanceAudit: forcePerformanceAudit,
				ForceVerifierAudit:    forceVerifierAudit,
				ForceReleaseAudit:     forceReleaseAudit,
				SameSpotConflict:      sameSpotConflict,
				ArchSpecPath:          strings.TrimSpace(archSpecFlag),
				NoArchSpec:            noArchSpec,
				Harnesses:             selectedHarnesses,
				CacheDirOverride:      strings.TrimSpace(cacheDirFlag),
			})
			if err != nil {
				return a.emitError("sweep-prep", err, common.asJSON)
			}

			exitErr := sweepPrepExitError(report.OK, report.Checks, report.OrchestrationMode, report.SpecialistRouting)
			if common.asJSON {
				if err := a.emitCommandJSON("sweep-prep", report.ToJSONPayload()); err != nil {
					return err
				}
				return exitErr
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

			rows = append(rows, sweepAuditStatusRows(report)...)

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
				if len(report.RequiredReviewPasses) > 0 {
					rows = append(rows, [3]string{"INFO", "required_passes", strings.Join(report.RequiredReviewPasses, ", ")})
				}
				if report.NonExemptTreeHash != "" {
					rows = append(rows, [3]string{"INFO", "tree_hash", shortSHA(report.NonExemptTreeHash)})
				}
				if report.DiffSHA256 != "" {
					rows = append(rows, [3]string{"INFO", "diff_sha256", shortSHA(report.DiffSHA256)})
				}
				if report.FreezeActive {
					freezeDetail := "active"
					if report.FreezePath != "" {
						freezeDetail = fmt.Sprintf("active (%s)", sanitizeTerminalPath(prescreens.RedactSecretsInText(report.FreezePath)))
					}
					rows = append(rows, [3]string{"INFO", "freeze", freezeDetail})
				}
			}

			if len(report.InteractionRefs) > 0 {
				rows = append(rows, [3]string{
					"INFO",
					"refs",
					fmt.Sprintf("%d reference query(ies) bundled", len(report.InteractionRefs)),
				})
			}

			if report.ArchitectSpec != nil && report.ArchitectSpec.Present {
				as := report.ArchitectSpec.RedactedCopy()
				asDetail := fmt.Sprintf("source=%s", as.Source)
				if as.Revision > 0 {
					asDetail += fmt.Sprintf(", v%d", as.Revision)
				}
				if as.SpecSHA256 != "" {
					asDetail += fmt.Sprintf(" (%s)", shortSHA(as.SpecSHA256))
				}
				if as.Truncated {
					asDetail += " [truncated]"
				}
				rows = append(rows, [3]string{"INFO", "architect_spec", asDetail})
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
			return exitErr
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&baseline, "baseline", false, "Partition tracked non-exempt files into deterministic subsystem chunks for a baseline whole-repo sweep.")
	cmd.Flags().BoolVar(&preCommit, "pre-commit", false, "Bundle uncommitted working-tree and staged changes (plus prior findings regression checklist) for Round 2+ pre-commit fix-verification triage.")
	cmd.Flags().BoolVar(&simplifyMode, "simplify", false, "Run Tier 2 deterministic simplification & deduplication analysis and route refactoring/triage specialists.")
	cmd.Flags().StringArrayVar(&scopePaths, "scope", nil, "Repository-relative file or directory path to analyze for simplification (requires --simplify; repeatable; cannot combine with --baseline).")
	cmd.Flags().IntVar(&maxBytesFlag, "max-bytes", 0, "Maximum byte budget per baseline chunk (requires --baseline; default: 100000).")
	cmd.Flags().StringVar(&prevSHAFlag, "prev-sha", "", "Previous checkpoint commit ref to compute an incremental fix diff (<prev-sha>..HEAD).")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files, bar.blocked_new_globs, and bar.ratchet_no_growth_globs violations from FAIL to WARN after explicit owner approval.")
	cmd.Flags().BoolVar(&allowDirty, "allow-dirty", false, "Downgrade dirty working_tree from FAIL to WARN for preview bundles (never bypasses --freeze).")
	cmd.Flags().BoolVar(&ackNonConvergence, "ack-non-convergence", false, "Acknowledge 2+ consecutive same-file review rounds after an owner design check-in (downgrades non_convergence FAIL to WARN).")
	cmd.Flags().StringArrayVar(&grepPatterns, "grep", nil, "Bundle fixed-string repo-wide git grep results for this pattern (repeatable).")
	cmd.Flags().BoolVar(&noAutoRefs, "no-auto-refs", false, "Disable automatic changed-symbol reference lookups in the handoff bundle.")
	cmd.Flags().BoolVar(&noSkills, "no-skills", false, "Skip embedded specialist skill routing in the handoff bundle.")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).")
	cmd.Flags().BoolVar(&runTests, "run-tests", false, "Opt-in execution of configured [stewardkit.tests].command (or --test-cmd) and capture output.")
	cmd.Flags().StringVar(&testCmdFlag, "test-cmd", "", "Explicit test command to run when --run-tests is set (overrides [stewardkit.tests].command).")
	cmd.Flags().IntVar(&testTimeout, "test-timeout", 300, "Timeout in seconds for --run-tests execution (default: 300).")
	cmd.Flags().StringVar(&outFlag, "out", "", "Write the frozen review handoff bundle Markdown to this file path.")
	cmd.Flags().BoolVar(&skipChecks, "skip-checks", false, "Skip standard pre-sweep checks (disk space, repo sync, tests parity, git hygiene, Bar gates, working tree, branch target).")
	cmd.Flags().BoolVar(&freezeFlag, "freeze", false, "Acquire the external sweep freeze lockfile while reviews run (requires a clean working tree).")
	cmd.Flags().BoolVar(&unfreezeFlag, "unfreeze", false, "Release the external sweep freeze lockfile for the repository.")
	cmd.Flags().BoolVar(&forceSecurityAudit, "force-security-audit", false, "Force the security audit pass regardless of detected surfaces or bar.security_audit_mode.")
	cmd.Flags().BoolVar(&forcePerformanceAudit, "force-performance-audit", false, "Force the performance audit pass regardless of detected surfaces or bar.performance_audit_mode.")
	cmd.Flags().BoolVar(&forceVerifierAudit, "force-verifier-audit", false, "Force the verifier pass regardless of detected surfaces or bar.verifier_audit_mode.")
	cmd.Flags().BoolVar(&forceReleaseAudit, "force-release-audit", false, "Force the release-manager pass regardless of detected surfaces or bar.release_audit_mode.")
	cmd.Flags().BoolVar(&sameSpotConflict, "same-spot-conflict", false, "Signal that multiple review passes or findings conflict on the same code spot, escalating coordinator model tier.")
	cmd.Flags().StringVar(&archSpecFlag, "arch-spec", "", "Explicit Architect Spec Markdown path to attach to the review bundle (mutually exclusive with --no-arch-spec).")
	cmd.Flags().BoolVar(&noArchSpec, "no-arch-spec", false, "Skip attaching the active branch's Architect Spec to the review bundle (mutually exclusive with --arch-spec).")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter rendered tier_map and installed-skill discovery to specific harness ID(s) (%s; repeatable or comma-separated; falls back to STEWARDKIT_HARNESS).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored-specialist cache root directory.")
	common.bind(cmd.Flags(), "Output sweep-prep summary as JSON.")
	return cmd
}
