package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type doctorCLIJSONPayload struct {
	OK     bool                 `json:"ok"`
	Repo   string               `json:"repo"`
	Checks []checks.CheckResult `json:"checks"`
}

func (a *App) newDoctorCommand() *cobra.Command {
	var (
		kitRootFlag             string
		cacheDirFlag            string
		minFreeDiskGB           float64
		allowMissingSpecialists bool
		common                  homeJSONFlags
	)

	cmd := a.newRepoHomeCommand(
		"doctor [repo]",
		"Run environment, kit manifest, global install, repo sync, git, and test checks.",
		"doctor",
		&common,
		func(cmd *cobra.Command, homeDir, repo string) error {
			kitRoot, err := resolvePathFlag(kitRootFlag)
			if err != nil {
				return a.emitError("doctor", err, common.asJSON)
			}

			opts := doctor.DoctorOptions{
				HomeDir:                 homeDir,
				KitRoot:                 kitRoot,
				AllowMissingSpecialists: allowMissingSpecialists,
				CacheDirOverride:        strings.TrimSpace(cacheDirFlag),
			}
			applyChangedFlag(cmd.Flags(), "min-free-disk-gb", minFreeDiskGB, &opts.MinFreeGB)

			report, err := doctor.RunDoctor(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("doctor", err, common.asJSON)
			}

			redacted := report.RedactedCopy()
			results := redacted.Checks
			ok := redacted.OK && !doctor.HasFailures(results)

			if common.asJSON {
				return a.emitCommandJSONStatus("doctor", doctorCLIJSONPayload{
					OK:     ok,
					Repo:   prescreens.RedactSecretsInText(repo),
					Checks: results,
				}, ok)
			}

			printTable(a.Stdout, redactedCheckRows(results, 0))
			return statusExitError(ok)
		},
	)

	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "min-free-gb" {
			return pflag.NormalizedName("min-free-disk-gb")
		}
		return pflag.NormalizedName(name)
	})

	cmd.Flags().StringVar(&kitRootFlag, "kit-root", "", "Optional explicit stewardkit root directory.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored-specialist cache root directory.")
	cmd.Flags().Float64Var(&minFreeDiskGB, "min-free-disk-gb", 0, "Override configured hygiene.min_free_disk_gb threshold (0 disables; alias: --min-free-gb).")
	cmd.Flags().BoolVar(
		&allowMissingSpecialists,
		"allow-missing-specialists",
		false,
		"Downgrade missing user-level specialist skills from FAIL to WARN when require_specialist_skills = true (useful for headless CI runners).",
	)
	common.bind(cmd.Flags(), "Output doctor diagnostics as JSON.")
	return cmd
}
