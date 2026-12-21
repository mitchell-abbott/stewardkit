package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type installGlobalJSONPayload struct {
	OK        bool                      `json:"ok"`
	Mode      string                    `json:"mode"`
	DryRun    bool                      `json:"dry_run"`
	Uninstall bool                      `json:"uninstall"`
	Actions   []installer.InstallAction `json:"actions"`
}

func (a *App) newInstallGlobalCommand() *cobra.Command {
	var (
		kitRoot         string
		homeFlag        string
		harnessesFlag   []string
		installAll      bool
		mode            string
		withGlobalRules bool
		noHooks         bool
		uninstall       bool
		dryRun          bool
		asJSON          bool
	)

	cmd := &cobra.Command{
		Use:   "install-global",
		Short: "Install or uninstall stewardkit globally across coding harnesses.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			flags := cmd.Flags()
			if installAll && flags.Changed("harnesses") {
				return a.emitError("install-global", fmt.Errorf("cannot combine --all with --harnesses"), asJSON)
			}
			if mode != "auto" && mode != "symlink" && mode != "copy" {
				return a.emitError("install-global", fmt.Errorf("mode must be 'auto', 'symlink', or 'copy' (got %q)", prescreens.RedactSecretsInText(mode)), asJSON)
			}

			var harnessesList []string
			if flags.Changed("harnesses") {
				harnessesList = flattenCSV(harnessesFlag)
			}

			actions, err := installer.InstallGlobal(cmd.Context(), installer.InstallGlobalOptions{
				KitRoot:         kitRoot,
				HomeDir:         homeFlag,
				Harnesses:       harnessesList,
				Mode:            mode,
				WithGlobalRules: withGlobalRules,
				Uninstall:       uninstall,
				DryRun:          dryRun,
				InstallAll:      installAll,
			})
			if err != nil {
				return a.emitError("install-global", err, asJSON)
			}

			if !uninstall && !noHooks {
				hookActions, herr := installGlobalUserHooks(cmd.Context(), actions, homeFlag, dryRun)
				if herr != nil {
					return a.emitError("install-global", herr, asJSON)
				}
				actions = append(actions, hookActions...)
			}

			if asJSON {
				if actions == nil {
					actions = []installer.InstallAction{}
				}
				return a.emitCommandJSON("install-global", installGlobalJSONPayload{
					OK:        true,
					Mode:      prescreens.RedactSecretsInText(mode),
					DryRun:    dryRun,
					Uninstall: uninstall,
					Actions:   actions,
				})
			}

			prefix := ""
			if dryRun {
				prefix = "[dry-run] "
			}
			rows := make([][3]string, len(actions))
			for i, act := range actions {
				status := "PASS"
				if strings.HasSuffix(act.Action, ":skip") || act.Action == "skip" {
					status = "INFO"
				}
				rows[i] = [3]string{
					status,
					fmt.Sprintf("%s:%s", sanitizeTableCell(act.Harness), sanitizeTableCell(act.Action)),
					fmt.Sprintf("%s%s (%s)", prefix, sanitizeTerminalPath(act.Target), sanitizeTableCell(act.Detail)),
				}
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&kitRoot, "kit-root", "", "Path to stewardkit repo root.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory (useful for testing).")
	cmd.Flags().StringArrayVar(&harnessesFlag, "harnesses", nil, fmt.Sprintf("Target harnesses (%s).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().BoolVar(&installAll, "all", false, "Install across all supported harnesses instead of only auto-detected ones.")
	cmd.Flags().StringVar(&mode, "mode", "auto", "Install mode (default: auto — copy from embedded assets or on Windows; symlink with copy fallback on macOS/Linux when --kit-root or STEWARDKIT_ROOT is set).")
	cmd.Flags().BoolVar(&withGlobalRules, "with-global-rules", false, "Also upsert managed workflow rules into global harness rules files.")
	cmd.Flags().BoolVar(&noHooks, "no-hooks", false, "Skip installing user-level harness lifecycle hooks for detected/selected hook-capable harnesses.")
	cmd.Flags().BoolVar(&uninstall, "uninstall", false, "Remove stewardkit's global plugin and workflow skills and strip managed workflow blocks from global harness rules files without touching other skills.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print actions without writing.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output install-global actions as JSON.")
	return cmd
}
