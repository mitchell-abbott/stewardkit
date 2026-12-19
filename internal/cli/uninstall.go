package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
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
		common       dryRunJSONFlags
	)

	cmd := a.newRepoCommand(
		"uninstall-repo [repo]",
		"Remove stewardkit managed blocks from repo harness files (and optionally .stewardkit.toml).",
		"uninstall-repo",
		&common.asJSON,
		func(cmd *cobra.Command, repo string) error {
			actions, err := installer.UninstallRepo(cmd.Context(), repo, installer.UninstallRepoOptions{
				RemoveConfig: removeConfig,
				DryRun:       common.dryRun,
			})
			if err != nil {
				return a.emitError("uninstall-repo", err, common.asJSON)
			}

			if common.asJSON {
				jsonActions := make([]uninstallActionJSON, len(actions))
				for i, act := range actions {
					jsonActions[i] = uninstallActionJSON{
						Path:     prescreens.RedactSecretsInText(act.RelPath),
						Action:   prescreens.RedactSecretsInText(act.Action),
						ByteSize: act.ByteSize,
					}
				}
				return a.emitCommandJSON("uninstall-repo", uninstallRepoJSONPayload{
					OK:           true,
					Repo:         prescreens.RedactSecretsInText(repo),
					DryRun:       common.dryRun,
					RemoveConfig: removeConfig,
					Actions:      jsonActions,
				})
			}

			prefix := ""
			if common.dryRun {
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
	)

	cmd.Flags().BoolVar(&removeConfig, "remove-config", false, "Also delete .stewardkit.toml from the repository root.")
	common.bind(cmd.Flags(), "", "Output uninstall-repo actions as JSON.")
	return cmd
}
