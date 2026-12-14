package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
)

func (a *App) newScaffoldCICommand() *cobra.Command {
	var (
		withCheckBar bool
		withSyncNits bool
		baseBranch   string
		force        bool
		dryRun       bool
		asJSON       bool
	)

	cmd := &cobra.Command{
		Use:   "scaffold-ci [repo]",
		Short: "Generate hardened, SHA-pinned GitHub Actions CI workflows for a Project Mode repo.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("scaffold-ci", err, asJSON)
			}

			opts := scaffoldci.Options{
				WithCheckBar: withCheckBar,
				WithSyncNits: withSyncNits,
				Force:        force,
				DryRun:       dryRun,
			}
			if cmd.Flags().Changed("base-branch") {
				b := baseBranch
				opts.BaseBranch = &b
			}

			report, err := scaffoldci.ScaffoldCI(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("scaffold-ci", err, asJSON)
			}

			if asJSON {
				if err := emitJSON(a.Stdout, report); err != nil {
					return a.emitError("scaffold-ci", err, false)
				}
				if !report.OK {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			prefix := ""
			if report.DryRun {
				prefix = "[dry-run] "
			}
			rows := make([][3]string, 0, len(report.Actions))
			for _, action := range report.Actions {
				rowStatus := "PASS"
				if action.Status == "skipped" {
					rowStatus = "SKIP"
				}
				detailText := sanitizeTerminalText(action.Detail)
				detail := fmt.Sprintf("%s%s (%d bytes", prefix, action.Status, action.ByteSize)
				if detailText != "" {
					detail += "; " + detailText
				}
				detail += ")"
				rows = append(rows, [3]string{rowStatus, action.RelPath, detail})
			}
			printTable(a.Stdout, rows)
			if !report.OK {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&withCheckBar, "with-check-bar", false, "Include automated `stewardkit check-bar` step (sets checkout fetch-depth: 0).")
	cmd.Flags().BoolVar(&withSyncNits, "with-sync-nits", false, "Also generate .github/workflows/stewardkit-sync-nits.yml for one-way nits-to-Issues sync.")
	cmd.Flags().StringVar(&baseBranch, "base-branch", "", "Base branch for workflow triggers and guards (default: configured git.default_branch).")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing workflow files when rendered content differs.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output scaffold-ci results as JSON.")
	return cmd
}
