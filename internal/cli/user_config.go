package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func (a *App) newUserConfigCommand() *cobra.Command {
	return newParentCommand(
		"user-config",
		"Initialize, locate, inspect, configure tier maps, or backfill user-level stewardkit defaults.",
		a.newUserConfigInitCommand(),
		a.newUserConfigPathCommand(),
		a.newUserConfigShowCommand(),
		a.newUserConfigBackfillCommand(),
		a.newUserConfigSetTierCommand(),
	)
}

// resolveHomeFlag resolves an explicit --home directory while preserving
// Stage 1/4 fail-closed protection against lexical ".." collapse over dangling
// symlinks or nonexistent ancestors (and symlink cycles).
func resolveHomeFlag(homeFlag string) (string, error) {
	if homeFlag == "" {
		return "", nil
	}
	expanded, err := config.ExpandUser(homeFlag)
	if err != nil {
		return "", err
	}
	return fsutil.ResolveDirStrictCycles(expanded)
}

// resolvePathFlag resolves an arbitrary path flag (such as --kit-root) via
// ExpandUser + ResolvePathStrictCycles so regular files and broken symlinks
// reach downstream validation (e.g., doctor's kit_manifests FAIL check) while
// symlink cycles still fail closed.
func resolvePathFlag(pathFlag string) (string, error) {
	if pathFlag == "" {
		return "", nil
	}
	expanded, err := config.ExpandUser(pathFlag)
	if err != nil {
		return "", err
	}
	return fsutil.ResolvePathStrictCycles(expanded)
}

func resolveUserConfigTarget(target string) (string, error) {
	resolvedParent, err := fsutil.ResolveDirStrictCycles(fsutil.RawParentDir(target))
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(target)), nil
}

func (a *App) newUserConfigSubcommand(
	use, short, jsonUsage string,
	common *homeJSONFlags,
	run func(cmd *cobra.Command, homeDir string) error,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}
			return run(cmd, homeDir)
		},
	}
	common.bind(cmd.Flags(), jsonUsage)
	return cmd
}

func (a *App) newUserConfigInitCommand() *cobra.Command {
	var (
		profile                 string
		orchestrationMode       string
		requireSpecialists      bool
		noRequireSpecialists    bool
		recommendedCatalog      string
		deliveryMode            string
		pushPolicy              string
		timezone                string
		clockFormat             string
		minFreeDiskGB           float64
		tailorMissing           string
		modelRouting            string
		coordinatorModelRouting string
		architectHandoff        string
		stateMode               string
		excludePaths            []string
		force                   bool
		common                  homeJSONFlags
	)

	cmd := a.newUserConfigSubcommand(
		"init",
		"Create user-level config.toml with personal and Global Mode defaults.",
		"Output result as JSON.",
		&common,
		func(cmd *cobra.Command, homeDir string) error {
			flags := cmd.Flags()
			if flags.Changed("require-specialist-skills") && flags.Changed("no-require-specialist-skills") {
				return a.emitError("user-config", fmt.Errorf("cannot combine --require-specialist-skills with --no-require-specialist-skills"), common.asJSON)
			}

			target, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}

			existed := false
			if resolvedTarget, rerr := resolveUserConfigTarget(target); rerr == nil {
				if isLink, lerr := fsutil.IsSymlinkOrJunction(resolvedTarget); lerr == nil && !isLink {
					if _, serr := os.Lstat(resolvedTarget); serr == nil {
						existed = true
					}
				}
			}

			opts := config.DefaultUserConfigInitOptions()
			opts.Profile = profile
			opts.Timezone = timezone
			opts.ClockFormat = clockFormat
			opts.MinFreeDiskGB = minFreeDiskGB
			opts.HasMinFreeDiskGB = true
			opts.StateMode = stateMode
			opts.ExcludePaths = excludePaths
			opts.Force = force

			applyChangedFlag(flags, "orchestration-mode", orchestrationMode, &opts.OrchestrationMode)
			applyChangedBoolPair(flags, "require-specialist-skills", requireSpecialists, "no-require-specialist-skills", noRequireSpecialists, &opts.RequireSpecialistSkills)
			applyChangedFlag(flags, "delivery-mode", deliveryMode, &opts.DeliveryMode)
			applyChangedFlag(flags, "push-policy", pushPolicy, &opts.PushPolicy)
			applyChangedFlag(flags, "recommended-specialist-catalog", recommendedCatalog, &opts.RecommendedSpecialistCatalog)
			applyChangedFlag(flags, "tailor-missing", tailorMissing, &opts.SpecialistsTailorMissing)
			applyChangedFlag(flags, "model-routing", modelRouting, &opts.SpecialistsModelRouting)
			applyChangedFlag(flags, "coordinator-model-routing", coordinatorModelRouting, &opts.SpecialistsCoordinatorModelRouting)
			applyChangedFlag(flags, "architect-handoff", architectHandoff, &opts.SpecialistsArchitectHandoff)

			written, err := config.WriteUserConfig(target, opts)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}

			action := "created"
			if existed {
				action = "overwritten"
			}
			if common.asJSON {
				return a.emitCommandJSON("user-config", map[string]any{
					"ok":     true,
					"path":   prescreens.RedactSecretsInText(written),
					"action": action,
				})
			}
			printTable(a.Stdout, [][3]string{
				{"PASS", "user-config", fmt.Sprintf("%s %s", action, written)},
			})
			return nil
		},
	)

	cmd.Flags().StringVar(&profile, "profile", "standard", "Default Global Mode profile (light, standard, strict; default: standard).")
	cmd.Flags().StringVar(&orchestrationMode, "orchestration-mode", "", "Preferred orchestration mode (auto, subagents, single-agent).")
	cmd.Flags().BoolVar(&requireSpecialists, "require-specialist-skills", false, "Require user-level specialist skills for Global Mode subagent delegation and doctor.")
	cmd.Flags().BoolVar(&noRequireSpecialists, "no-require-specialist-skills", false, "Disable requiring user-level specialist skills for Global Mode.")
	cmd.Flags().StringVar(&deliveryMode, "delivery-mode", "", "Default Global Mode git delivery mode (pull-request, direct-merge).")
	cmd.Flags().StringVar(&pushPolicy, "push-policy", config.DefaultGitPushPolicy, "Preferred git push timing policy (on-delivery, every-commit; default: on-delivery).")
	cmd.Flags().StringVar(&recommendedCatalog, "recommended-specialist-catalog", config.DefaultSpecialistCatalog, "Optional recommended specialist skills catalog URL (empty string disables).")
	cmd.Flags().StringVar(&timezone, "timezone", "local", "Preferred timezone ('local' or IANA name; default: local).")
	cmd.Flags().StringVar(&clockFormat, "clock-format", "12h", "Preferred clock format (default: 12h).")
	cmd.Flags().Float64Var(&minFreeDiskGB, "min-free-disk-gb", 5.0, "Minimum free disk space in GB (0 disables check; default: 5.0).")
	cmd.Flags().StringVar(&tailorMissing, "tailor-missing", config.DefaultSpecialistsTailorMissing, "Default Global Mode behavior when a domain specialist is missing (auto, prompt, off; default: auto).")
	cmd.Flags().StringVar(&modelRouting, "model-routing", config.DefaultSpecialistsModelRouting, "Preferred specialist model routing mode (recommended, inherit; default: recommended).")
	cmd.Flags().StringVar(&coordinatorModelRouting, "coordinator-model-routing", config.DefaultSpecialistsCoordinatorModelRouting, "Preferred coordinator self-routing mode (advisory, auto, off; default: advisory).")
	cmd.Flags().StringVar(&architectHandoff, "architect-handoff", "", "Default Global Mode Architect-First Spec Handoff mode (auto, always, off; default: profile default).")
	cmd.Flags().StringVar(&stateMode, "state-mode", "chat", "Global Mode state storage mode (chat or external; default: chat).")
	cmd.Flags().StringArrayVar(&excludePaths, "exclude-path", nil, "Directory path to exclude from Global Mode (repeatable).")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing user config file instead of failing closed.")
	return cmd
}

func (a *App) newUserConfigPathCommand() *cobra.Command {
	var common homeJSONFlags
	return a.newUserConfigSubcommand(
		"path",
		"Print the resolved path to the user-level config.toml file.",
		"Output path as JSON.",
		&common,
		func(_ *cobra.Command, homeDir string) error {
			target, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}
			exists := false
			if resolvedTarget, rerr := resolveUserConfigTarget(target); rerr == nil {
				if _, lerr := os.Lstat(resolvedTarget); lerr == nil {
					exists = true
				}
			}

			if common.asJSON {
				return a.emitCommandJSON("user-config", map[string]any{
					"ok":     true,
					"path":   prescreens.RedactSecretsInText(target),
					"exists": exists,
				})
			}
			fmt.Fprintln(a.Stdout, prescreens.RedactSecretsInText(sanitizeTerminalPath(prescreens.RedactSecretsInText(target))))
			return nil
		},
	)
}

func (a *App) newUserConfigShowCommand() *cobra.Command {
	var common homeJSONFlags
	return a.newUserConfigSubcommand(
		"show",
		"Display the validated user-level config.toml settings.",
		"Output config as JSON.",
		&common,
		func(_ *cobra.Command, homeDir string) error {
			opts := config.ResolveOptions{HomeDir: homeDir}
			target, err := config.UserConfigPath(opts)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}
			data, diagWarnings, err := config.LoadUserConfigWithWarnings(opts)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}

			warnings := prescreens.RedactStringSlice(diagWarnings)
			if data == nil {
				if common.asJSON {
					return a.emitCommandJSON("user-config", map[string]any{
						"ok":       true,
						"path":     prescreens.RedactSecretsInText(target),
						"exists":   false,
						"config":   nil,
						"warnings": warnings,
					})
				}
				rows := [][3]string{
					{"PASS", "user-config", fmt.Sprintf("no user config at %s (run `stewardkit user-config init`)", target)},
				}
				for _, w := range warnings {
					rows = append(rows, [3]string{"WARN", "warning", sanitizeTerminalText(w)})
				}
				printTable(a.Stdout, rows)
				return nil
			}

			if common.asJSON {
				return a.emitCommandJSON("user-config", map[string]any{
					"ok":       true,
					"path":     prescreens.RedactSecretsInText(data.Path),
					"exists":   true,
					"config":   data.RedactedToMap(),
					"warnings": warnings,
				})
			}

			rows := [][3]string{
				{"KEY", "VALUE", "SOURCE"},
				{"path", data.Path, "user"},
			}
			for _, item := range data.FlatItems() {
				rows = append(rows, [3]string{item.Key, formatConfigValue(item.Value), "user"})
			}
			if len(warnings) > 0 {
				rows = append(rows, [3]string{"warnings", strings.Join(warnings, "; "), "warning"})
			}
			printTable(a.Stdout, rows)
			return nil
		},
	)
}

func (a *App) newUserConfigBackfillCommand() *cobra.Command {
	var (
		dryRun bool
		common homeJSONFlags
	)
	cmd := a.newUserConfigSubcommand(
		"backfill",
		"Surgically backfill missing [stewardkit.bar] audit defaults, [stewardkit.git].push_policy, [stewardkit.specialists], and [stewardkit.simplify] defaults and legacy catalog in user config.toml.",
		"Output result as JSON.",
		&common,
		func(_ *cobra.Command, homeDir string) error {
			res, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: homeDir}, dryRun)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("user-config", map[string]any{
					"ok":      true,
					"action":  res.Action,
					"path":    prescreens.RedactSecretsInText(res.Path),
					"changes": prescreens.RedactStringSlice(res.Changes),
					"dry_run": res.DryRun,
				})
			}

			prefix := ""
			if res.DryRun {
				prefix = "[dry-run] "
			}
			detail := fmt.Sprintf("%s%s %s", prefix, res.Action, sanitizeTerminalPath(prescreens.RedactSecretsInText(res.Path)))
			if res.Detail != "" {
				detail = fmt.Sprintf("%s (%s)", detail, sanitizeTerminalText(prescreens.RedactSecretsInText(res.Detail)))
			}
			printTable(a.Stdout, [][3]string{
				{"PASS", "user-config", detail},
			})
			return nil
		},
	)
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview planned changes without writing.")
	return cmd
}

func (a *App) newUserConfigSetTierCommand() *cobra.Command {
	var (
		harness string
		tier    string
		domain  string
		models  []string
		remove  bool
		dryRun  bool
		common  homeJSONFlags
	)
	cmd := a.newUserConfigSubcommand(
		"set-tier",
		"Surgically set or remove a personal [stewardkit.specialists.tier_map.<harness>] tier or domain override in user config.toml.",
		"Output result as JSON.",
		&common,
		func(_ *cobra.Command, homeDir string) error {
			res, err := config.SetUserConfigTierMap(
				config.ResolveOptions{HomeDir: homeDir},
				config.SetTierMapOptions{
					Harness: harness,
					Tier:    tier,
					Domain:  domain,
					Models:  models,
					Remove:  remove,
					DryRun:  dryRun,
				},
			)
			if err != nil {
				return a.emitError("user-config", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSON("user-config", map[string]any{
					"ok":      true,
					"action":  res.Action,
					"path":    prescreens.RedactSecretsInText(res.Path),
					"harness": prescreens.RedactSecretsInText(res.Harness),
					"target":  prescreens.RedactSecretsInText(res.Target),
					"models":  prescreens.RedactStringSlice(nonNilStrings(res.Models)),
					"dry_run": res.DryRun,
				})
			}

			prefix := ""
			if res.DryRun {
				prefix = "[dry-run] "
			}
			detail := fmt.Sprintf("%s%s %s", prefix, res.Action, sanitizeTerminalPath(prescreens.RedactSecretsInText(res.Path)))
			if res.Detail != "" {
				detail = fmt.Sprintf("%s (%s)", detail, sanitizeTerminalText(prescreens.RedactSecretsInText(res.Detail)))
			}
			printTable(a.Stdout, [][3]string{
				{"PASS", "user-config", detail},
			})
			return nil
		},
	)
	cmd.Flags().StringVar(&harness, "harness", "", fmt.Sprintf("Canonical harness ID (%s).", strings.Join(config.ValidHarnesses, ", ")))
	cmd.Flags().StringVar(&tier, "tier", "", fmt.Sprintf("Canonical model tier (%s); mutually exclusive with --domain.", strings.Join(config.ValidModelTiers, ", ")))
	cmd.Flags().StringVar(&domain, "domain", "", "Specialist domain slug for per-domain override; mutually exclusive with --tier.")
	cmd.Flags().StringArrayVar(&models, "model", nil, "Ordered model identifier(s) for failover (repeatable; mutually exclusive with --remove).")
	cmd.Flags().BoolVar(&remove, "remove", false, "Remove the target tier or domain entry idempotently (mutually exclusive with --model).")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview planned changes without writing.")
	return cmd
}
