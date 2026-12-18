package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func (a *App) newUserConfigCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user-config",
		Short: "Initialize, locate, inspect, or backfill user-level stewardkit defaults.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return fmt.Errorf("missing subcommand for user-config (available: init, path, show, backfill)")
		},
	}

	cmd.AddCommand(
		a.newUserConfigInitCommand(),
		a.newUserConfigPathCommand(),
		a.newUserConfigShowCommand(),
		a.newUserConfigBackfillCommand(),
	)
	return cmd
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

func (a *App) newUserConfigInitCommand() *cobra.Command {
	var (
		profile              string
		orchestrationMode    string
		requireSpecialists   bool
		noRequireSpecialists bool
		recommendedCatalog   string
		deliveryMode         string
		pushPolicy           string
		timezone             string
		clockFormat          string
		minFreeDiskGB        float64
		tailorMissing        string
		stateMode            string
		excludePaths         []string
		homeFlag             string
		force                bool
		asJSON               bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create user-level config.toml with personal and Global Mode defaults.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			flags := cmd.Flags()
			if flags.Changed("require-specialist-skills") && flags.Changed("no-require-specialist-skills") {
				return a.emitError("user-config", fmt.Errorf("cannot combine --require-specialist-skills with --no-require-specialist-skills"), asJSON)
			}

			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			target, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("user-config", err, asJSON)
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

			if flags.Changed("orchestration-mode") {
				om := orchestrationMode
				opts.OrchestrationMode = &om
			}
			if flags.Changed("require-specialist-skills") {
				v := requireSpecialists
				opts.RequireSpecialistSkills = &v
			} else if flags.Changed("no-require-specialist-skills") {
				v := !noRequireSpecialists
				opts.RequireSpecialistSkills = &v
			}
			if flags.Changed("delivery-mode") {
				dm := deliveryMode
				opts.DeliveryMode = &dm
			}
			if flags.Changed("push-policy") {
				pp := pushPolicy
				opts.PushPolicy = &pp
			}
			if flags.Changed("recommended-specialist-catalog") {
				cat := recommendedCatalog
				opts.RecommendedSpecialistCatalog = &cat
			}
			if flags.Changed("tailor-missing") {
				tm := tailorMissing
				opts.SpecialistsTailorMissing = &tm
			}

			written, err := config.WriteUserConfig(target, opts)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}

			action := "created"
			if existed {
				action = "overwritten"
			}
			if asJSON {
				if err := emitJSON(a.Stdout, map[string]any{
					"ok":     true,
					"path":   written,
					"action": action,
				}); err != nil {
					return a.emitError("user-config", err, false)
				}
				return nil
			}
			printTable(a.Stdout, [][3]string{
				{"PASS", "user-config", fmt.Sprintf("%s %s", action, written)},
			})
			return nil
		},
	}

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
	cmd.Flags().StringVar(&stateMode, "state-mode", "chat", "Global Mode state storage mode (chat or external; default: chat).")
	cmd.Flags().StringArrayVar(&excludePaths, "exclude-path", nil, "Directory path to exclude from Global Mode (repeatable).")
	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing user config file instead of failing closed.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")
	return cmd
}

func (a *App) newUserConfigPathCommand() *cobra.Command {
	var (
		homeFlag string
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "path",
		Short: "Print the resolved path to the user-level config.toml file.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			target, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			exists := false
			if resolvedTarget, rerr := resolveUserConfigTarget(target); rerr == nil {
				if _, lerr := os.Lstat(resolvedTarget); lerr == nil {
					exists = true
				}
			}

			if asJSON {
				if err := emitJSON(a.Stdout, map[string]any{
					"ok":     true,
					"path":   target,
					"exists": exists,
				}); err != nil {
					return a.emitError("user-config", err, false)
				}
				return nil
			}
			fmt.Fprintln(a.Stdout, sanitizeTerminalPath(target))
			return nil
		},
	}

	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output path as JSON.")
	return cmd
}

func (a *App) newUserConfigShowCommand() *cobra.Command {
	var (
		homeFlag string
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Display the validated user-level config.toml settings.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			opts := config.ResolveOptions{HomeDir: homeDir}
			target, err := config.UserConfigPath(opts)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			data, err := config.LoadUserConfig(opts)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}

			if data == nil {
				if asJSON {
					if err := emitJSON(a.Stdout, map[string]any{
						"ok":       true,
						"path":     target,
						"exists":   false,
						"config":   nil,
						"warnings": []string{},
					}); err != nil {
						return a.emitError("user-config", err, false)
					}
					return nil
				}
				printTable(a.Stdout, [][3]string{
					{"PASS", "user-config", fmt.Sprintf("no user config at %s (run `stewardkit user-config init`)", target)},
				})
				return nil
			}

			warnings := data.Warnings
			if warnings == nil {
				warnings = []string{}
			}
			if asJSON {
				if err := emitJSON(a.Stdout, map[string]any{
					"ok":       true,
					"path":     data.Path,
					"exists":   true,
					"config":   data.ToMap(),
					"warnings": warnings,
				}); err != nil {
					return a.emitError("user-config", err, false)
				}
				return nil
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
	}

	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output config as JSON.")
	return cmd
}

func (a *App) newUserConfigBackfillCommand() *cobra.Command {
	var (
		homeFlag string
		dryRun   bool
		asJSON   bool
	)

	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Surgically backfill missing [stewardkit.git].push_policy, [stewardkit.specialists], and [stewardkit.simplify] defaults and legacy catalog in user config.toml.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			homeDir, err := resolveHomeFlag(homeFlag)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}
			res, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: homeDir}, dryRun)
			if err != nil {
				return a.emitError("user-config", err, asJSON)
			}

			changes := res.Changes
			if changes == nil {
				changes = []string{}
			}
			if asJSON {
				if err := emitJSON(a.Stdout, map[string]any{
					"ok":      true,
					"action":  res.Action,
					"path":    res.Path,
					"changes": changes,
					"dry_run": res.DryRun,
				}); err != nil {
					return a.emitError("user-config", err, false)
				}
				return nil
			}

			prefix := ""
			if res.DryRun {
				prefix = "[dry-run] "
			}
			detail := fmt.Sprintf("%s%s %s", prefix, res.Action, sanitizeTerminalPath(res.Path))
			if res.Detail != "" {
				detail = fmt.Sprintf("%s (%s)", detail, res.Detail)
			}
			printTable(a.Stdout, [][3]string{
				{"PASS", "user-config", detail},
			})
			return nil
		},
	}

	cmd.Flags().StringVar(&homeFlag, "home", "", "Override user home directory.")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview planned changes without writing.")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output result as JSON.")
	return cmd
}
