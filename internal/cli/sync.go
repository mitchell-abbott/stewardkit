package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type syncActionJSON struct {
	Path     string `json:"path"`
	Action   string `json:"action"`
	ByteSize int    `json:"byte_size"`
}

type syncJSONPayload struct {
	OK                      bool                            `json:"ok"`
	Repo                    string                          `json:"repo"`
	Check                   bool                            `json:"check"`
	DryRun                  bool                            `json:"dry_run"`
	Actions                 []syncActionJSON                `json:"actions"`
	Errors                  []string                        `json:"errors"`
	HarnessesBackfill       *string                         `json:"harnesses_backfill,omitempty"`
	HarnessesBackfillDetail *string                         `json:"harnesses_backfill_detail,omitempty"`
	ConfigBackfill          *string                         `json:"config_backfill,omitempty"`
	ConfigBackfillDetail    *string                         `json:"config_backfill_detail,omitempty"`
	ConfigBackfillChanges   *[]string                       `json:"config_backfill_changes,omitempty"`
	CanonicalRules          *installer.CanonicalRulesResult `json:"canonical_rules,omitempty"`
}

func toSyncActionJSON(results []installer.FileSyncResult) []syncActionJSON {
	actions := make([]syncActionJSON, len(results))
	for i, res := range results {
		actions[i] = syncActionJSON{
			Path:     prescreens.RedactSecretsInText(res.RelPath),
			Action:   prescreens.RedactSecretsInText(res.Status),
			ByteSize: res.BytesSize,
		}
	}
	return actions
}

func appendSyncResultRows(rows [][3]string, prefix string, report *installer.SyncReport, failOnDrift bool) [][3]string {
	for _, res := range report.Results {
		status := "PASS"
		if res.Status == "error" || (failOnDrift && res.Status == "drift") {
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
	return rows
}

func (a *App) newSyncCommand() *cobra.Command {
	var (
		check             bool
		backfillHarnesses bool
		backfillConfig    bool
		strictCanonical   bool
		common            dryRunJSONFlags
	)

	cmd := a.newRepoCommand(
		"sync [repo]",
		"Idempotently update managed workflow blocks across configured harness files.",
		"sync",
		&common.asJSON,
		func(cmd *cobra.Command, repo string) error {
			report, err := installer.SyncRepo(cmd.Context(), repo, installer.SyncOptions{
				Check:             check,
				DryRun:            common.dryRun,
				BackfillHarnesses: backfillHarnesses,
				BackfillConfig:    backfillConfig,
				StrictCanonical:   strictCanonical,
			})
			if err != nil {
				return a.emitError("sync", err, common.asJSON)
			}

			if common.asJSON {
				payload := syncJSONPayload{
					OK:      report.OK(),
					Repo:    prescreens.RedactSecretsInText(repo),
					Check:   check,
					DryRun:  common.dryRun,
					Actions: toSyncActionJSON(report.Results),
					Errors:  prescreens.RedactStringSlice(report.Errors),
				}
				if report.HarnessesBackfill != nil {
					payload.HarnessesBackfill = prescreens.RedactStringPtr(report.HarnessesBackfill)
					detail := prescreens.RedactSecretsInText(report.HarnessesBackfillDetail)
					payload.HarnessesBackfillDetail = &detail
				}
				if report.ConfigBackfill != nil {
					payload.ConfigBackfill = prescreens.RedactStringPtr(report.ConfigBackfill)
					detail := prescreens.RedactSecretsInText(report.ConfigBackfillDetail)
					payload.ConfigBackfillDetail = &detail
					changes := prescreens.RedactStringSlice(report.ConfigBackfillChanges)
					payload.ConfigBackfillChanges = &changes
				}
				if report.CanonicalRules != nil {
					cr := report.CanonicalRules.RedactedCopy()
					payload.CanonicalRules = &cr
				}
				return a.emitCommandJSONStatus("sync", payload, report.OK())
			}

			prefix := ""
			if common.dryRun {
				prefix = "[dry-run] "
			}
			extraCap := 3
			if report.CanonicalRules != nil {
				extraCap += len(report.CanonicalRules.Violations)
			}
			rows := make([][3]string, 0, len(report.Results)+len(report.Errors)+extraCap)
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
			rows = appendSyncResultRows(rows, prefix, report, true)
			if report.CanonicalRules != nil {
				cr := report.CanonicalRules.RedactedCopy()
				rows = append(rows, [3]string{cr.Status, "canonical_rules", cr.Detail})
				for _, v := range cr.Violations {
					rows = append(rows, [3]string{cr.Status, v.Path, v.Detail})
				}
			}
			printTable(a.Stdout, rows)
			return statusExitError(report.OK())
		},
	)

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
		`Surgically backfill missing [stewardkit.bar] audit defaults, [stewardkit.specialists], and [stewardkit.simplify] defaults and clear legacy recommended_specialist_catalog in .stewardkit.toml before syncing.`,
	)
	cmd.Flags().BoolVar(
		&strictCanonical,
		"strict-canonical",
		false,
		"Promote secondary harness rule duplication or oversized unmanaged prose from WARN to FAIL.",
	)
	common.bind(cmd.Flags(), "", "Output sync results as JSON.")
	return cmd
}
