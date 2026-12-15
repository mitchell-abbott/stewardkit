package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
)

type doctorCLIJSONPayload struct {
	OK     bool                 `json:"ok"`
	Repo   string               `json:"repo"`
	Checks []checks.CheckResult `json:"checks"`
}

func (a *App) newDoctorCommand() *cobra.Command {
	var (
		kitRootFlag             string
		homeFlag                string
		cacheDirFlag            string
		minFreeDiskGB           float64
		allowMissingSpecialists bool
		asJSON                  bool
	)

	cmd := &cobra.Command{
		Use:   "doctor [repo]",
		Short: "Run environment, kit manifest, global install, repo sync, git, and test checks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("doctor", err, asJSON)
			}
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("doctor", err, asJSON)
			}
			kitRoot, err := resolvePathFlag(kitRootFlag)
			if err != nil {
				return a.emitError("doctor", err, asJSON)
			}

			opts := doctor.DoctorOptions{
				HomeDir:                 homeDir,
				KitRoot:                 kitRoot,
				AllowMissingSpecialists: allowMissingSpecialists,
				CacheDirOverride:        strings.TrimSpace(cacheDirFlag),
			}
			if cmd.Flags().Changed("min-free-disk-gb") {
				v := minFreeDiskGB
				opts.MinFreeGB = &v
			}

			report, err := doctor.RunDoctor(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("doctor", err, asJSON)
			}

			results := report.Checks
			if results == nil {
				results = []checks.CheckResult{}
			}
			ok := !doctor.HasFailures(results)

			if asJSON {
				payload := doctorCLIJSONPayload{
					OK:     ok,
					Repo:   repo,
					Checks: results,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("doctor", err, false)
				}
				if !ok {
					return &exitError{code: 1, reported: true}
				}
				return nil
			}

			rows := make([][3]string, len(results))
			for i, r := range results {
				rows[i] = [3]string{r.Status, r.Name, r.Detail}
			}
			printTable(a.Stdout, rows)
			if !ok {
				return &exitError{code: 1, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "min-free-gb" {
			return pflag.NormalizedName("min-free-disk-gb")
		}
		return pflag.NormalizedName(name)
	})

	cmd.Flags().StringVar(&kitRootFlag, "kit-root", "", "Optional explicit stewardkit root directory.")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().StringVar(&cacheDirFlag, "cache-dir", "", "Override tailored-specialist cache root directory.")
	cmd.Flags().Float64Var(&minFreeDiskGB, "min-free-disk-gb", 0, "Override configured hygiene.min_free_disk_gb threshold (0 disables; alias: --min-free-gb).")
	cmd.Flags().BoolVar(
		&allowMissingSpecialists,
		"allow-missing-specialists",
		false,
		"Downgrade missing user-level specialist skills from FAIL to WARN when require_specialist_skills = true (useful for headless CI runners).",
	)
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output doctor diagnostics as JSON.")
	return cmd
}
