package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
)

func scaffoldCIActionRowStatus(status string) string {
	switch status {
	case "drifted", "missing":
		return "FAIL"
	case "skipped":
		return "SKIP"
	default:
		return "PASS"
	}
}

func (a *App) newScaffoldCICommand() *cobra.Command {
	var (
		withCheckBar   bool
		withSyncNits   bool
		baseBranch     string
		pinVersionFlag string
		checkFlag      bool
		force          bool
		common         dryRunJSONFlags
	)

	cmd := a.newRepoCommand(
		"scaffold-ci [repo]",
		"Generate hardened, SHA-pinned GitHub Actions CI workflows for a Project Mode repo.",
		"scaffold-ci",
		&common.asJSON,
		func(cmd *cobra.Command, repo string) error {
			opts := scaffoldci.Options{
				WithCheckBar: withCheckBar,
				WithSyncNits: withSyncNits,
				PinVersion:   pinVersionFlag,
				Check:        checkFlag,
				Force:        force,
				DryRun:       common.dryRun,
			}
			applyChangedFlag(cmd.Flags(), "base-branch", baseBranch, &opts.BaseBranch)

			report, err := scaffoldci.ScaffoldCI(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("scaffold-ci", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			if common.asJSON {
				return a.emitCommandJSONStatus("scaffold-ci", redacted, redacted.OK)
			}

			prefix := ""
			if redacted.DryRun {
				prefix = "[dry-run] "
			}
			rows := make([][3]string, 0, len(redacted.Actions)+1)
			for _, action := range redacted.Actions {
				rowStatus := scaffoldCIActionRowStatus(action.Status)
				detailText := sanitizeTerminalText(action.Detail)
				detail := fmt.Sprintf("%s%s (%d bytes", prefix, action.Status, action.ByteSize)
				if detailText != "" {
					detail += "; " + detailText
				}
				detail += ")"
				rows = append(rows, [3]string{rowStatus, action.RelPath, detail})
			}
			if redacted.PinnedVersion != "" {
				rows = append(rows, [3]string{"INFO", "pin_version", redacted.PinnedVersion})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	)

	cmd.Flags().BoolVar(&withCheckBar, "with-check-bar", false, "Include automated `stewardkit check-bar` step (sets checkout fetch-depth: 0).")
	cmd.Flags().BoolVar(&withSyncNits, "with-sync-nits", false, "Also generate .github/workflows/stewardkit-sync-nits.yml for one-way nits-to-Issues sync.")
	cmd.Flags().StringVar(&baseBranch, "base-branch", "", "Base branch for workflow triggers and guards (default: configured git.default_branch).")
	cmd.Flags().StringVar(&pinVersionFlag, "pin-version", "", "Pin scaffolded workflow downloads to an explicit release tag (vX.Y.Z) or 'current' instead of floating latest.")
	cmd.Flags().BoolVar(&checkFlag, "check", false, "Read-only check verifying committed .github/workflows/stewardkit-*.yml match .stewardkit.toml.")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing workflow files when rendered content differs.")
	common.bind(cmd.Flags(), "", "Output scaffold-ci results as JSON.")
	return cmd
}
