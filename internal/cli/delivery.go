package cli

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/delivery"
)

func (a *App) newCheckDeliveryCommand() *cobra.Command {
	var (
		baseFlag       string
		skipCI         bool
		allowProtected bool
		noPrescreens   bool
		homeFlag       string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "check-delivery [repo]",
		Short: "Run deterministic pre-delivery gates (working tree, branch, hygiene, Bar, disk, PR CI checks).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("check-delivery", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("check-delivery", err, asJSON)
			}

			opts := delivery.DeliveryOptions{
				SkipCI:         skipCI,
				AllowProtected: allowProtected,
				NoPrescreens:   noPrescreens,
				HomeDir:        homeDir,
			}
			if cmd.Flags().Changed("base") {
				opts.BaseRef = delivery.String(baseFlag)
			}

			report, err := delivery.CheckDelivery(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("check-delivery", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, report.ToJSONPayload()); err != nil {
					return a.emitError("check-delivery", err, false)
				}
				if !report.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			rows := make([][3]string, 0, len(report.Checks)+2)
			for _, c := range report.Checks {
				rows = append(rows, [3]string{c.Status, c.Name, c.Detail})
			}
			rows = append(rows,
				[3]string{"INFO", "branch", fmt.Sprintf("%s (%s mode)", report.Branch, report.Mode)},
				[3]string{"INFO", "delivery", fmt.Sprintf("mode=%s, strategy=%s, base=%s", report.DeliveryMode, report.MergeStrategy, report.BaseRef)},
			)
			printTable(a.Stdout, rows)
			if !report.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to validate against (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&skipCI, "skip-ci", false, "Skip querying GitHub PR CI/status checks via `gh pr view`.")
	cmd.Flags().BoolVar(&allowProtected, "allow-protected", false, "Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.")
	cmd.Flags().BoolVar(&noPrescreens, "no-prescreens", false, "Skip static pre-screens (secret_scan, python_compat, perf_prescreen).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output check-delivery results as JSON.")
	return cmd
}

func (a *App) newCleanupCommand() *cobra.Command {
	var (
		scratchFlag string
		dryRun      bool
		homeFlag    string
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:   "cleanup [repo]",
		Short: "Safely remove allowlisted ephemeral pytest/stewardkit temp artifacts without following symlinks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("cleanup", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("cleanup", err, asJSON)
			}

			opts := delivery.CleanupOptions{
				DryRun:  dryRun,
				HomeDir: homeDir,
			}
			if cmd.Flags().Changed("scratch") {
				opts.ScratchDir = delivery.String(scratchFlag)
			}

			report, err := delivery.RunCleanup(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("cleanup", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, report.ToJSONPayload()); err != nil {
					return a.emitError("cleanup", err, false)
				}
				if !report.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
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
			if !report.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&scratchFlag, "scratch", "", "Optional external scratch directory to clean allowlisted pytest/stewardkit artifacts from.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview matched artifacts without deleting anything.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output cleanup results as JSON.")
	return cmd
}
