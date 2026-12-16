package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
)

type syncActionJSON struct {
	Path     string `json:"path"`
	Action   string `json:"action"`
	ByteSize int    `json:"byte_size"`
}

type syncJSONPayload struct {
	OK                      bool             `json:"ok"`
	Repo                    string           `json:"repo"`
	Check                   bool             `json:"check"`
	DryRun                  bool             `json:"dry_run"`
	Actions                 []syncActionJSON `json:"actions"`
	Errors                  []string         `json:"errors"`
	HarnessesBackfill       *string          `json:"harnesses_backfill,omitempty"`
	HarnessesBackfillDetail *string          `json:"harnesses_backfill_detail,omitempty"`
	ConfigBackfill          *string          `json:"config_backfill,omitempty"`
	ConfigBackfillDetail    *string          `json:"config_backfill_detail,omitempty"`
	ConfigBackfillChanges   *[]string        `json:"config_backfill_changes,omitempty"`
}

func (a *App) newSyncCommand() *cobra.Command {
	var (
		check             bool
		backfillHarnesses bool
		backfillConfig    bool
		dryRun            bool
		asJSON            bool
	)

	cmd := &cobra.Command{
		Use:   "sync [repo]",
		Short: "Idempotently update managed workflow blocks across configured harness files.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("sync", err, asJSON)
			}

			report, err := installer.SyncRepo(cmd.Context(), repo, installer.SyncOptions{
				Check:             check,
				DryRun:            dryRun,
				BackfillHarnesses: backfillHarnesses,
				BackfillConfig:    backfillConfig,
			})
			if err != nil {
				return a.emitError("sync", err, asJSON)
			}

			if asJSON {
				actions := make([]syncActionJSON, len(report.Results))
				for i, res := range report.Results {
					actions[i] = syncActionJSON{
						Path:     res.RelPath,
						Action:   res.Status,
						ByteSize: res.BytesSize,
					}
				}
				errs := report.Errors
				if errs == nil {
					errs = []string{}
				}
				payload := syncJSONPayload{
					OK:      report.OK(),
					Repo:    repo,
					Check:   check,
					DryRun:  dryRun,
					Actions: actions,
					Errors:  errs,
				}
				if report.HarnessesBackfill != nil {
					payload.HarnessesBackfill = report.HarnessesBackfill
					detail := report.HarnessesBackfillDetail
					payload.HarnessesBackfillDetail = &detail
				}
				if report.ConfigBackfill != nil {
					payload.ConfigBackfill = report.ConfigBackfill
					detail := report.ConfigBackfillDetail
					payload.ConfigBackfillDetail = &detail
					changes := report.ConfigBackfillChanges
					if changes == nil {
						changes = []string{}
					}
					payload.ConfigBackfillChanges = &changes
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("sync", err, false)
				}
				if !report.OK() {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			prefix := ""
			if dryRun {
				prefix = "[dry-run] "
			}
			rows := make([][3]string, 0, len(report.Results)+len(report.Errors)+2)
			if report.HarnessesBackfill != nil {
				rows = append(rows, [3]string{
					"PASS",
					config.ConfigFilename,
					fmt.Sprintf("%s%s (%s)", prefix, *report.HarnessesBackfill, report.HarnessesBackfillDetail),
				})
			}
			if report.ConfigBackfill != nil {
				rows = append(rows, [3]string{
					"PASS",
					config.ConfigFilename,
					fmt.Sprintf("%s%s (%s)", prefix, *report.ConfigBackfill, report.ConfigBackfillDetail),
				})
			}
			for _, res := range report.Results {
				status := "PASS"
				if res.Status == "drift" || res.Status == "error" {
					status = "FAIL"
				}
				rows = append(rows, [3]string{
					status,
					res.RelPath,
					fmt.Sprintf("%s%s (%d bytes)", prefix, res.Status, res.BytesSize),
				})
			}
			for _, errMsg := range report.Errors {
				rows = append(rows, [3]string{"FAIL", "error", errMsg})
			}
			printTable(a.Stdout, rows)
			if !report.OK() {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&check, "check", false, "Report drift without writing and exit 1 if out of sync.")
	cmd.Flags().BoolVar(
		&backfillHarnesses,
		"backfill-harnesses",
		false,
		`Migrate a legacy default harnesses list in .stewardkit.toml to "all" before syncing (preserves custom subsets).`,
	)
	cmd.Flags().BoolVar(
		&backfillConfig,
		"backfill-config",
		false,
		`Surgically backfill missing [stewardkit.specialists] and [stewardkit.simplify] defaults and clear legacy recommended_specialist_catalog in .stewardkit.toml before syncing.`,
	)
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output sync results as JSON.")
	return cmd
}
