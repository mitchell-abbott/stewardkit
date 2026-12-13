package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
)

type uninstallActionJSON struct {
	Path     string `json:"path"`
	Action   string `json:"action"`
	ByteSize int    `json:"byte_size"`
}

type uninstallRepoJSONPayload struct {
	OK           bool                  `json:"ok"`
	Repo         string                `json:"repo"`
	DryRun       bool                  `json:"dry_run"`
	RemoveConfig bool                  `json:"remove_config"`
	Actions      []uninstallActionJSON `json:"actions"`
}

func (a *App) newUninstallRepoCommand() *cobra.Command {
	var (
		removeConfig bool
		dryRun       bool
		asJSON       bool
	)

	cmd := &cobra.Command{
		Use:   "uninstall-repo [repo]",
		Short: "Remove stewardkit managed blocks from repo harness files (and optionally .stewardkit.toml).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("uninstall-repo", err, asJSON)
			}

			actions, err := installer.UninstallRepo(cmd.Context(), repo, installer.UninstallRepoOptions{
				RemoveConfig: removeConfig,
				DryRun:       dryRun,
			})
			if err != nil {
				return a.emitError("uninstall-repo", err, asJSON)
			}

			if asJSON {
				jsonActions := make([]uninstallActionJSON, len(actions))
				for i, act := range actions {
					jsonActions[i] = uninstallActionJSON{
						Path:     act.RelPath,
						Action:   act.Action,
						ByteSize: act.ByteSize,
					}
				}
				payload := uninstallRepoJSONPayload{
					OK:           true,
					Repo:         repo,
					DryRun:       dryRun,
					RemoveConfig: removeConfig,
					Actions:      jsonActions,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("uninstall-repo", err, false)
				}
				return nil
			}

			prefix := ""
			if dryRun {
				prefix = "[dry-run] "
			}
			rows := make([][3]string, len(actions))
			for i, act := range actions {
				rows[i] = [3]string{
					"PASS",
					act.RelPath,
					fmt.Sprintf("%s%s (%d bytes)", prefix, act.Action, act.ByteSize),
				}
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().BoolVar(&removeConfig, "remove-config", false, "Also delete .stewardkit.toml from the repository root.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output uninstall-repo actions as JSON.")
	return cmd
}
