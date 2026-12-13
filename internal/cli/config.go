package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/timeutil"
)

type configProjectlessPayload struct {
	StateMode        string   `json:"state_mode"`
	ExcludePaths     []string `json:"exclude_paths"`
	ExternalStateDir *string  `json:"external_state_dir"`
}

type configJSONPayload struct {
	Mode                  string                   `json:"mode"`
	GitRepo               bool                     `json:"git_repo"`
	InferredDefaultBranch string                   `json:"inferred_default_branch"`
	UserConfig            *string                  `json:"user_config"`
	Projectless           configProjectlessPayload `json:"projectless"`
	Profile               string                   `json:"profile"`
	ResolvedTimezone      string                   `json:"resolved_timezone"`
	UserOverrides         []string                 `json:"user_overrides"`
	LocalOverrides        []string                 `json:"local_overrides"`
	SyncDrift             []string                 `json:"sync_drift"`
	Warnings              []string                 `json:"warnings"`
	Config                config.ConfigDict        `json:"config"`
	Sources               map[string]string        `json:"sources"`
}

func (a *App) newConfigCommand() *cobra.Command {
	var (
		homeFlag string
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "config [repo]",
		Short: "Show effective resolved configuration, mode, timezone, overrides, and provenance.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg := "."
			if len(args) == 1 {
				repoArg = args[0]
			}

			var homeDir string
			if homeFlag != "" {
				expanded, err := config.ExpandUser(homeFlag)
				if err != nil {
					return a.emitError("config", err, asJSON)
				}
				resolvedHome, err := fsutil.ResolvePathStrictCycles(expanded)
				if err != nil {
					return a.emitError("config", err, asJSON)
				}
				homeDir = resolvedHome
			}

			repo, err := config.FindRepoRoot(repoArg)
			if err != nil {
				return a.emitError("config", err, asJSON)
			}

			ctx := cmd.Context()
			resolved, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("config", err, asJSON)
			}
			cfg := resolved.Config
			sources := resolved.Sources

			resolvedTZ, err := timeutil.ResolveTimezone(cfg.Docs.Timezone)
			if err != nil {
				return a.emitError("config", err, asJSON)
			}

			isGitRepo, inferredDefaultBranch := config.DetectGitContext(ctx, repo)

			var extState *string
			if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "external" {
				dir, err := config.ExternalStateDir(repo, config.ResolveOptions{HomeDir: homeDir})
				if err != nil {
					return a.emitError("config", err, asJSON)
				}
				extState = &dir
			}

			syncDrift := []string{}
			var syncWarnings []string
			if a.SyncDriftChecker != nil && cfg.Mode == config.ModeProject {
				d, w := a.SyncDriftChecker(repo, cfg)
				if d != nil {
					syncDrift = d
				}
				syncWarnings = w
			}
			backfillWarnings := config.CollectHarnessesBackfillWarning(repo, cfg)

			warnings := make([]string, 0, len(cfg.ConfigWarnings)+len(syncWarnings)+len(backfillWarnings))
			warnings = append(warnings, cfg.ConfigWarnings...)
			warnings = append(warnings, syncWarnings...)
			warnings = append(warnings, backfillWarnings...)

			cfgDict := cfg.ToDict()

			if asJSON {
				var userCfgPtr *string
				if cfg.UserConfigPath != "" {
					uc := cfg.UserConfigPath
					userCfgPtr = &uc
				}
				excludePaths := cfg.Projectless.ExcludePaths
				if excludePaths == nil {
					excludePaths = []string{}
				}
				userOverrides := cfg.UserOverrides
				if userOverrides == nil {
					userOverrides = []string{}
				}
				localOverrides := cfg.LocalOverrides
				if localOverrides == nil {
					localOverrides = []string{}
				}

				payload := configJSONPayload{
					Mode:                  cfg.Mode,
					GitRepo:               isGitRepo,
					InferredDefaultBranch: inferredDefaultBranch,
					UserConfig:            userCfgPtr,
					Projectless: configProjectlessPayload{
						StateMode:        cfg.Projectless.StateMode,
						ExcludePaths:     excludePaths,
						ExternalStateDir: extState,
					},
					Profile:          cfg.Profile,
					ResolvedTimezone: resolvedTZ,
					UserOverrides:    userOverrides,
					LocalOverrides:   localOverrides,
					SyncDrift:        syncDrift,
					Warnings:         warnings,
					Config:           cfgDict,
					Sources:          sources,
				}
				if err := emitJSON(a.Stdout, payload); err != nil {
					return a.emitError("config", err, false)
				}
				return nil
			}

			userCfgDisplay := "(none)"
			userCfgSource := "none"
			if cfg.UserConfigPath != "" {
				userCfgDisplay = cfg.UserConfigPath
				userCfgSource = "user"
			}

			rows := [][3]string{
				{"KEY", "VALUE", "SOURCE"},
				{"mode", cfg.Mode, "detected"},
				{"git_repo", formatConfigValue(isGitRepo), "detected"},
				{"inferred_default_branch", inferredDefaultBranch, "detected"},
				{"user_config", userCfgDisplay, userCfgSource},
				{"projectless.state_mode", cfg.Projectless.StateMode, sourceOrDefault(sources, "projectless.state_mode")},
				{"projectless.exclude_paths", formatConfigValue(cfg.Projectless.ExcludePaths), sourceOrDefault(sources, "projectless.exclude_paths")},
			}
			if extState != nil {
				rows = append(rows, [3]string{"projectless.external_state_dir", *extState, "computed"})
			}
			for _, item := range cfgDict.FlatItems() {
				rows = append(rows, [3]string{
					item.Key,
					formatConfigValue(item.Value),
					sourceOrDefault(sources, item.Key),
				})
			}
			rows = append(rows, [3]string{"resolved_timezone", resolvedTZ, "computed"})

			userOvVal, userOvSrc := "(none)", "none"
			if len(cfg.UserOverrides) > 0 {
				userOvVal = strings.Join(cfg.UserOverrides, ", ")
				userOvSrc = "user"
			}
			rows = append(rows, [3]string{"user_overrides", userOvVal, userOvSrc})

			localOvVal, localOvSrc := "(none)", "none"
			if len(cfg.LocalOverrides) > 0 {
				localOvVal = strings.Join(cfg.LocalOverrides, ", ")
				localOvSrc = "local"
			}
			rows = append(rows, [3]string{"local_overrides", localOvVal, localOvSrc})

			if len(warnings) > 0 {
				rows = append(rows, [3]string{"warnings", strings.Join(warnings, "; "), "warning"})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output resolved configuration and provenance as JSON.")
	return cmd
}

func sourceOrDefault(sources map[string]string, key string) string {
	if s, ok := sources[key]; ok {
		return s
	}
	return "default"
}
