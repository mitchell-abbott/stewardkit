package cli

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/delivery"
)

func (a *App) newCheckDeliveryCommand() *cobra.Command {
	var (
		baseFlag        string
		skipCI          bool
		skipSweepVerify bool
		allowProtected  bool
		common          homeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"check-delivery [repo]",
		"Run deterministic pre-delivery gates (working tree, branch, hygiene, Bar, disk, PR CI checks).",
		"check-delivery",
		&common,
		func(cmd *cobra.Command, homeDir, repo string) error {
			opts := delivery.DeliveryOptions{
				SkipCI:          skipCI,
				SkipSweepVerify: skipSweepVerify,
				AllowProtected:  allowProtected,
				HomeDir:         homeDir,
			}
			applyChangedFlag(cmd.Flags(), "base", baseFlag, &opts.BaseRef)

			report, err := delivery.CheckDelivery(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("check-delivery", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("check-delivery", report, report.OK)
			}

			rows := redactedCheckRows(report.Checks, 2)
			rows = append(rows,
				[3]string{"INFO", "branch", fmt.Sprintf("%s (%s mode)", report.Branch, report.Mode)},
				[3]string{"INFO", "delivery", fmt.Sprintf("mode=%s, strategy=%s, push=%s, base=%s", report.DeliveryMode, report.MergeStrategy, report.PushPolicy, report.BaseRef)},
			)
			printTable(a.Stdout, rows)
			return statusExitError(report.OK)
		},
	)

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to validate against (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&skipCI, "skip-ci", false, "Skip querying GitHub PR CI/status checks via `gh pr view`.")
	cmd.Flags().BoolVar(&skipSweepVerify, "skip-sweep-verify", false, "Skip verifying the external sweep receipt for required review passes.")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files, bar.blocked_new_globs, and bar.ratchet_no_growth_globs violations from FAIL to WARN after explicit owner approval.")
	common.bind(cmd.Flags(), "Output check-delivery results as JSON.")
	return cmd
}

func (a *App) newCleanupCommand() *cobra.Command {
	var (
		scratchFlag string
		common      dryRunHomeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"cleanup [repo]",
		"Safely remove allowlisted ephemeral pytest/stewardkit temp artifacts without following symlinks.",
		"cleanup",
		&common.homeJSONFlags,
		func(cmd *cobra.Command, homeDir, repo string) error {
			opts := delivery.CleanupOptions{
				DryRun:  common.dryRun,
				HomeDir: homeDir,
			}
			applyChangedFlag(cmd.Flags(), "scratch", scratchFlag, &opts.ScratchDir)

			report, err := delivery.RunCleanup(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("cleanup", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("cleanup", report, report.OK)
			}

			rows := make([][3]string, 0, len(report.Items)+1)
			for _, item := range report.Items {
				status := "PASS"
				if item.Action == "skipped" {
					status = "SKIP"
				}
				detail := fmt.Sprintf("%s (%s)", item.Action, item.Kind)
				if item.Detail != "" {
					detail += ": " + item.Detail
				}
				rows = append(rows, [3]string{
					status,
					fmt.Sprintf("%s:%s", item.Scope, filepath.Base(item.Path)),
					fmt.Sprintf("%s \u2014 %s", item.Path, detail),
				})
			}

			prefix := ""
			if report.DryRun {
				prefix = "[dry-run] "
			}
			if len(rows) == 0 {
				rows = append(rows, [3]string{"INFO", "cleanup", prefix + "no matching ephemeral artifacts found"})
			} else {
				rows = append(rows, [3]string{
					"INFO",
					"summary",
					fmt.Sprintf("%smatched=%d, removed=%d, skipped=%d", prefix, len(report.Items), report.RemovedCount, report.SkippedCount),
				})
			}
			printTable(a.Stdout, rows)
			return statusExitError(report.OK)
		},
	)

	cmd.Flags().StringVar(&scratchFlag, "scratch", "", "Optional external scratch directory to clean allowlisted pytest/stewardkit artifacts from.")
	common.bind(cmd.Flags(), "Preview matched artifacts without deleting anything.", "Output cleanup results as JSON.")
	return cmd
}
