package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func resolveOptionalRepoFlagOrArg(cmd *cobra.Command, args []string, repoFlag string) (string, error) {
	if cmd.Flags().Changed("repo") && len(args) > 0 {
		return "", fmt.Errorf("cannot specify both positional repo path and --repo")
	}
	if len(args) == 1 {
		return args[0], nil
	}
	return repoFlag, nil
}

func (a *App) resolveOptionalRepoAndHome(
	cmd *cobra.Command,
	args []string,
	repoFlag string,
	common homeJSONFlags,
	cmdName string,
) (homeDir, repo string, err error) {
	repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
	if err != nil {
		return "", "", err
	}
	homeDir, repo, err = resolveHomeAndRepoFromArg(repoArg, common.home)
	if err != nil {
		return "", "", a.emitError(cmdName, err, common.asJSON)
	}
	return homeDir, repo, nil
}

func formatReceiptPassList(passes []string) string {
	if len(passes) == 0 {
		return "none"
	}
	return strings.Join(passes, ", ")
}

func (a *App) newSweepStampCommand() *cobra.Command {
	var (
		repoFlag             string
		baseFlag             string
		passFlag             string
		agentIDFlag          string
		loadedSkillFlag      string
		modelTierFlag        string
		effortFlag           string
		fallbackReasonFlag   string
		findingsFlag         int
		severityTallyFlag    string
		preCommitFlag        bool
		siblingsCheckedFlag  int
		siblingScopeNoteFlag string
		common               homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "sweep-stamp [repo]",
		Short: "Stamp a completed review, audit, triage, or fix-verify pass onto the external sweep receipt.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "sweep-stamp")
			if err != nil {
				return err
			}

			var siblingsChecked *int
			if cmd.Flags().Changed("siblings-checked") || siblingsCheckedFlag >= 0 {
				v := siblingsCheckedFlag
				siblingsChecked = &v
			}

			res, err := sweepreceipt.StampPass(cmd.Context(), repo, sweepreceipt.StampOptions{
				BaseRef:          baseFlag,
				Pass:             passFlag,
				AgentID:          agentIDFlag,
				LoadedSkill:      loadedSkillFlag,
				ModelTier:        modelTierFlag,
				Effort:           effortFlag,
				FallbackReason:   fallbackReasonFlag,
				Findings:         findingsFlag,
				SeverityTally:    severityTallyFlag,
				PreCommit:        preCommitFlag,
				SiblingsChecked:  siblingsChecked,
				SiblingScopeNote: siblingScopeNoteFlag,
				HomeDir:          homeDir,
			})
			if err != nil {
				return a.emitError("sweep-stamp", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("sweep-stamp", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := [][3]string{
				{
					"PASS",
					"sweep_stamp",
					fmt.Sprintf("pass=%s stamped for tree %s (head %s)", redacted.Pass, shortSHA(redacted.NonExemptTreeHash), shortSHA(redacted.HeadSHA)),
				},
				{"INFO", "receipt", sanitizeTerminalPath(redacted.ReceiptPath)},
				{"INFO", "completed", formatReceiptPassList(redacted.CompletedPasses)},
				{"INFO", "missing", formatReceiptPassList(redacted.MissingPasses)},
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: configured git.default_branch).")
	cmd.Flags().StringVar(&passFlag, "pass", "", "Review or verification pass to stamp (required: code-review, security-audit, performance-audit, refactoring, verifier, release-manager, triage, fix-verify).")
	cmd.Flags().StringVar(&agentIDFlag, "agent-id", "", "Identifier of the agent or hat that executed this pass.")
	cmd.Flags().StringVar(&loadedSkillFlag, "loaded-skill", "", "Specialist skill cited during this pass (required non-steward-* strictly when require_specialist_skills = true and orchestration_mode != single-agent).")
	cmd.Flags().StringVar(&modelTierFlag, "model-tier", "", "Model capability tier used for this pass (lightweight, standard, flagship, frontier, fallback; required in strict or standard with tier_map).")
	cmd.Flags().StringVar(&effortFlag, "effort", "", "Reasoning effort level used for this pass (low, medium, high, xhigh, fallback; required in strict or standard with tier_map).")
	cmd.Flags().StringVar(&fallbackReasonFlag, "fallback-reason", "", "Reason for using --model-tier fallback or --effort fallback (required under strict profile with configured tier_map when min floor > lightweight/low).")
	cmd.Flags().IntVar(&findingsFlag, "findings", 0, "Number of kept findings recorded by this pass (must be 0 to clear delivery).")
	cmd.Flags().StringVar(&severityTallyFlag, "severity-tally", "", "C/H/M/L severity tally (e.g. 0/0/0/0; required for security-audit and performance-audit in standard/strict).")
	cmd.Flags().BoolVar(&preCommitFlag, "pre-commit", false, "Mark this pass as a Round 2+ pre-commit fix-verification stamp.")
	cmd.Flags().IntVar(&siblingsCheckedFlag, "siblings-checked", -1, "Number of sibling sinks/callers verified across the touched package/surface during fix-verify (required >= 1 in strict profile, or 0 with --sibling-scope-note).")
	cmd.Flags().StringVar(&siblingScopeNoteFlag, "sibling-scope-note", "", "Concise justification required in strict profile when --siblings-checked 0 confirms no sibling sites exist.")
	common.bind(cmd.Flags(), "Output sweep-stamp results as JSON.")
	_ = cmd.MarkFlagRequired("pass")
	return cmd
}

func (a *App) newSweepVerifyCommand() *cobra.Command {
	var (
		repoFlag string
		baseFlag string
		headFlag string
		common   homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "sweep-verify [repo]",
		Short: "Verify that the external sweep receipt satisfies all required review passes, profile-scaled model/skill/tally gates, and Hard Ban #3.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "sweep-verify")
			if err != nil {
				return err
			}

			res, err := sweepreceipt.VerifyReceipt(cmd.Context(), repo, sweepreceipt.VerifyOptions{
				BaseRef: baseFlag,
				HeadRef: headFlag,
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("sweep-verify", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("sweep-verify", res, res.OK)
			}

			redacted := res.RedactedCopy()
			status := "FAIL"
			detail := fmt.Sprintf(
				"verification failed (%d missing, %d failed, %d issue(s))",
				len(redacted.MissingPasses),
				len(redacted.FailedPasses),
				len(redacted.Issues),
			)
			if redacted.OK {
				status = "PASS"
				switch {
				case redacted.Mode == config.ModeExcluded:
					detail = "excluded by user config (projectless.exclude_paths)"
				case redacted.ZeroChangeExit:
					detail = "zero-change exit (no non-exempt files changed)"
				default:
					detail = fmt.Sprintf(
						"verified %d required pass(es) (%s) for tree %s",
						len(redacted.CompletedPasses),
						formatReceiptPassList(redacted.CompletedPasses),
						shortSHA(redacted.NonExemptTreeHash),
					)
				}
			}

			rows := make([][3]string, 0, 5+len(redacted.Issues))
			rows = append(rows, [3]string{status, "sweep_verify", detail})
			if redacted.NonExemptTreeHash != "" {
				rows = append(rows, [3]string{"INFO", "tree_hash", redacted.NonExemptTreeHash})
			}
			if len(redacted.RequiredReviewPasses) > 0 {
				rows = append(rows, [3]string{"INFO", "required", formatReceiptPassList(redacted.RequiredReviewPasses)})
			}
			if len(redacted.CompletedPasses) > 0 {
				rows = append(rows, [3]string{"INFO", "completed", formatReceiptPassList(redacted.CompletedPasses)})
			}
			if len(redacted.MissingPasses) > 0 {
				rows = append(rows, [3]string{"FAIL", "missing", formatReceiptPassList(redacted.MissingPasses)})
			}
			if len(redacted.FailedPasses) > 0 {
				rows = append(rows, [3]string{"FAIL", "failed", formatReceiptPassList(redacted.FailedPasses)})
			}
			for _, issue := range redacted.Issues {
				rows = append(rows, [3]string{"FAIL", "issue", issue})
			}
			for _, warning := range redacted.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", warning})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: configured git.default_branch).")
	cmd.Flags().StringVar(&headFlag, "head", "", "Git commit SHA or ref to verify instead of HEAD.")
	common.bind(cmd.Flags(), "Output sweep-verify results as JSON.")
	return cmd
}
