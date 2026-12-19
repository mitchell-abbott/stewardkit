package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const maxGuardStdinBytes int64 = 1 << 20 // 1 MiB

func formatHookStringList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func (a *App) newHooksCommand() *cobra.Command {
	return newParentCommand(
		"hooks",
		"Manage and run StewardKit native Git hooks, runtime tool guards, compaction reminders, and harness hooks.",
		a.newHooksInstallCommand(),
		a.newHooksUninstallCommand(),
		a.newHooksStatusCommand(),
		a.newHooksRunCommand(),
		a.newHooksGuardCommand(),
		a.newHooksCompactReminderCommand(),
		a.newHooksHarnessCommand(),
		a.newHooksAllowOnceCommand(),
	)
}

func (a *App) newHooksInstallCommand() *cobra.Command {
	var (
		repoFlag  string
		hooksFlag []string
		forceFlag bool
		common    homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "install [repo]",
		Short: "Install StewardKit-managed Git hooks (pre-commit, pre-push, commit-msg).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks install")
			if err != nil {
				return err
			}

			res, err := hooks.InstallGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				Hooks:   flattenCSV(hooksFlag),
				Force:   forceFlag,
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks install", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks install", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := make([][3]string, 0, 4+len(redacted.Warnings))
			rows = append(rows,
				[3]string{"PASS", "hooks_install", fmt.Sprintf("installed: %s", formatHookStringList(redacted.Installed))},
				[3]string{"INFO", "hooks_dir", sanitizeTerminalPath(redacted.HooksDir)},
			)
			if len(redacted.Skipped) > 0 {
				rows = append(rows, [3]string{"INFO", "skipped", formatHookStringList(redacted.Skipped)})
			}
			for _, w := range redacted.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", w})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringArrayVar(&hooksFlag, "hooks", nil, "Comma-separated or repeated subset of Git hooks to install (pre-commit, pre-push, commit-msg).")
	cmd.Flags().BoolVar(&forceFlag, "force", false, "Overwrite existing custom non-StewardKit Git hooks.")
	common.bind(cmd.Flags(), "Output hooks install results as JSON.")
	return cmd
}

func (a *App) newHooksUninstallCommand() *cobra.Command {
	var (
		repoFlag  string
		hooksFlag []string
		common    homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "uninstall [repo]",
		Short: "Remove StewardKit-managed Git hooks while preserving custom user hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks uninstall")
			if err != nil {
				return err
			}

			res, err := hooks.UninstallGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				Hooks:   flattenCSV(hooksFlag),
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks uninstall", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks uninstall", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := make([][3]string, 0, 4+len(redacted.Warnings))
			rows = append(rows,
				[3]string{"PASS", "hooks_uninstall", fmt.Sprintf("uninstalled: %s", formatHookStringList(redacted.Uninstalled))},
				[3]string{"INFO", "hooks_dir", sanitizeTerminalPath(redacted.HooksDir)},
			)
			if len(redacted.Skipped) > 0 {
				rows = append(rows, [3]string{"INFO", "skipped", formatHookStringList(redacted.Skipped)})
			}
			for _, w := range redacted.Warnings {
				rows = append(rows, [3]string{"WARN", "warning", w})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringArrayVar(&hooksFlag, "hooks", nil, "Comma-separated or repeated subset of Git hooks to uninstall (pre-commit, pre-push, commit-msg).")
	common.bind(cmd.Flags(), "Output hooks uninstall results as JSON.")
	return cmd
}

func (a *App) newHooksStatusCommand() *cobra.Command {
	var (
		repoFlag string
		common   homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "status [repo]",
		Short: "Inspect installation status of StewardKit-managed Git hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks status")
			if err != nil {
				return err
			}

			res, err := hooks.StatusGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks status", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks status", res, res.OK)
			}

			redacted := res.RedactedCopy()
			if redacted.Mode == config.ModeExcluded {
				printTable(a.Stdout, [][3]string{
					{"INFO", "hooks_status", "excluded by user config (projectless.exclude_paths)"},
				})
				return statusExitError(redacted.OK)
			}

			rows := make([][3]string, 0, 1+len(redacted.Entries))
			rows = append(rows, [3]string{"INFO", "hooks_dir", sanitizeTerminalPath(redacted.HooksDir)})
			for _, entry := range redacted.Entries {
				status := "INFO"
				switch entry.Status {
				case hooks.HookStatusInstalled:
					status = "PASS"
				case hooks.HookStatusCustomExisting:
					status = "WARN"
				}
				rows = append(rows, [3]string{
					status,
					entry.Name,
					fmt.Sprintf("%s (%s)", entry.Status, sanitizeTerminalPath(entry.Path)),
				})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	common.bind(cmd.Flags(), "Output hooks status results as JSON.")
	return cmd
}

func (a *App) newHooksRunCommand() *cobra.Command {
	var (
		repoFlag string
		baseFlag string
		common   homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "run <pre-commit|pre-push|commit-msg> [hook-args...]",
		Short: "Execute a StewardKit Git hook gate (pre-commit, pre-push, or commit-msg).",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := resolveHomeAndRepoFromArg(repoFlag, common.home)
			if err != nil {
				return a.emitError("hooks run", err, common.asJSON)
			}

			hookName := args[0]
			hookArgs := args[1:]
			res, err := hooks.RunGitHook(cmd.Context(), repo, hookName, hookArgs, a.stdinReader(), hooks.GitHookOptions{
				BaseRef: baseFlag,
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks run", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks run", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := redactedCheckRows(redacted.Checks, 1)
			status := "PASS"
			if !redacted.OK {
				status = "FAIL"
			}
			rows = append(rows, [3]string{
				status,
				"hooks_run",
				fmt.Sprintf("%s: %s", redacted.Hook, redacted.Summary),
			})
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: configured git.default_branch).")
	common.bind(cmd.Flags(), "Output hooks run results as JSON.")
	return cmd
}

type hookStdinMeta struct {
	Cwd           string `json:"cwd"`
	HookEventName string `json:"hook_event_name"`
}

func extractHookStdinMeta(raw []byte) hookStdinMeta {
	if len(bytes.TrimSpace(raw)) == 0 {
		return hookStdinMeta{}
	}
	var probe hookStdinMeta
	if err := json.Unmarshal(raw, &probe); err != nil {
		return hookStdinMeta{}
	}
	probe.Cwd = strings.TrimSpace(probe.Cwd)
	probe.HookEventName = strings.TrimSpace(probe.HookEventName)
	return probe
}

func isTerminalReader(r io.Reader) bool {
	if f, ok := r.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			return true
		}
	}
	return false
}

// resolveGlobalGitRootPureFS normalizes an already-resolved directory from
// config.FindRepoRoot without spawning subprocesses: if .stewardkit.toml exists
// at foundDir (Project Mode), returns foundDir immediately; otherwise (Global
// Mode) walks upward to the enclosing .git root (directory or worktree/submodule
// file), falling back to foundDir if none is found or foundDir is not an
// existing directory (preserving fail-closed typo-path handling).
func resolveGlobalGitRootPureFS(foundDir string) string {
	trimmed := strings.TrimSpace(foundDir)
	if trimmed == "" {
		return foundDir
	}
	fi, err := os.Stat(trimmed)
	if err != nil || !fi.IsDir() {
		return trimmed
	}
	if _, statErr := os.Lstat(filepath.Join(trimmed, config.ConfigFilename)); statErr == nil {
		return trimmed
	}
	cur := trimmed
	for {
		if _, statErr := os.Lstat(filepath.Join(cur, ".git")); statErr == nil {
			return cur
		}
		if fsutil.IsFilesystemRoot(cur) {
			return trimmed
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return trimmed
		}
		cur = parent
	}
}

// resolveGuardRepoRoot resolves the effective repository root for pure-Go hook
// commands without spawning subprocesses: Project Mode (.stewardkit.toml) wins
// via config.FindRepoRoot, otherwise Global Mode walks upward to the enclosing
// .git root (directory or worktree/submodule file), falling back to startDir.
func resolveGuardRepoRoot(startDir string) string {
	trimmed := strings.TrimSpace(startDir)
	if trimmed == "" {
		return ""
	}
	found, err := config.FindRepoRoot(trimmed)
	if err != nil {
		return trimmed
	}
	return resolveGlobalGitRootPureFS(found)
}

func (a *App) newHooksGuardCommand() *cobra.Command {
	var (
		repoFlag        string
		eventFlag       string
		assumeSubagents bool
		common          homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "guard [repo]",
		Short: "Evaluate a runtime PreToolUse or PostToolUse hook payload from stdin.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
			if err != nil {
				return err
			}
			cleanEvent := strings.TrimSpace(eventFlag)
			if cleanEvent != "" && cleanEvent != hooks.GuardEventPreToolUse && cleanEvent != hooks.GuardEventPostToolUse {
				return a.emitError(
					"hooks guard",
					fmt.Errorf("invalid --event %q (expected %s or %s)", prescreens.RedactSecretsInText(eventFlag), hooks.GuardEventPreToolUse, hooks.GuardEventPostToolUse),
					common.asJSON,
				)
			}

			explicitRepo := len(args) == 1 || cmd.Flags().Changed("repo")
			var homeDir, repo string
			if explicitRepo {
				homeDir, repo, err = resolveHomeAndRepoFromArg(repoArg, common.home)
				if err != nil {
					return a.emitError("hooks guard", err, common.asJSON)
				}
				repo = resolveGlobalGitRootPureFS(repo)
			} else {
				homeDir, err = resolveHomeFlag(common.home)
				if err != nil {
					return a.emitError("hooks guard", err, common.asJSON)
				}
			}

			rawStdin, err := io.ReadAll(io.LimitReader(a.stdinReader(), maxGuardStdinBytes+1))
			if err != nil {
				return a.emitError("hooks guard", fmt.Errorf("unable to read guard hook stdin: %w", err), common.asJSON)
			}
			if int64(len(rawStdin)) > maxGuardStdinBytes {
				return a.emitError("hooks guard", fmt.Errorf("guard hook stdin exceeds %d byte limit", maxGuardStdinBytes), common.asJSON)
			}

			if !explicitRepo {
				if meta := extractHookStdinMeta(rawStdin); meta.Cwd != "" {
					repo = resolveGuardRepoRoot(meta.Cwd)
				} else {
					repo = resolveGuardRepoRoot(".")
				}
			}

			res, err := hooks.EvaluateGuard(cmd.Context(), repo, rawStdin, hooks.GuardOptions{
				Event:           cleanEvent,
				AssumeSubagents: assumeSubagents,
				HomeDir:         homeDir,
			})
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			if err := a.emitCommandJSON("hooks guard", res); err != nil {
				return err
			}
			if res.Decision == hooks.GuardDecisionDeny {
				if !common.asJSON {
					redacted := res.RedactedCopy()
					fmt.Fprintf(
						a.Stderr,
						"DENY  %s  %s\n",
						sanitizeTableCell(redacted.Rule),
						sanitizeTableCell(redacted.Reason),
					)
				}
				return &exitError{code: 2, reported: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", "", "Target repository directory (defaults to stdin cwd or current directory).")
	cmd.Flags().StringVar(&eventFlag, "event", "", "Hook event name (PreToolUse or PostToolUse).")
	cmd.Flags().BoolVar(&assumeSubagents, "assume-subagents", false, "Treat orchestration_mode = \"auto\" as having subagents active.")
	common.bind(cmd.Flags(), "Output guard decision strictly as JSON without stderr summary lines.")
	return cmd
}

func (a *App) newHooksCompactReminderCommand() *cobra.Command {
	var (
		repoFlag  string
		eventFlag string
		baseFlag  string
		common    homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "compact-reminder [repo]",
		Short: "Build a concise Hard Ban #4 workflow reminder for PreCompact or SessionStart hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			effectiveRepo := repoFlag
			cleanEvent := strings.TrimSpace(eventFlag)
			if len(args) == 0 && !cmd.Flags().Changed("repo") {
				if r := a.stdinReader(); !isTerminalReader(r) {
					rawStdin, readErr := io.ReadAll(io.LimitReader(r, maxGuardStdinBytes+1))
					if readErr != nil {
						return a.emitError("hooks compact-reminder", fmt.Errorf("unable to read compact-reminder stdin: %w", readErr), common.asJSON)
					}
					if int64(len(rawStdin)) > maxGuardStdinBytes {
						return a.emitError("hooks compact-reminder", fmt.Errorf("compact-reminder stdin exceeds %d byte limit", maxGuardStdinBytes), common.asJSON)
					}
					meta := extractHookStdinMeta(rawStdin)
					if meta.Cwd != "" {
						effectiveRepo = meta.Cwd
					}
					if !cmd.Flags().Changed("event") && (meta.HookEventName == hooks.GuardEventPreCompact || meta.HookEventName == hooks.GuardEventSessionStart) {
						cleanEvent = meta.HookEventName
					}
				}
			}
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, effectiveRepo, common, "hooks compact-reminder")
			if err != nil {
				return err
			}
			repo = resolveGlobalGitRootPureFS(repo)
			if cleanEvent != "" && cleanEvent != hooks.GuardEventPreCompact && cleanEvent != hooks.GuardEventSessionStart {
				return a.emitError(
					"hooks compact-reminder",
					fmt.Errorf("invalid --event %q (expected %s or %s)", prescreens.RedactSecretsInText(eventFlag), hooks.GuardEventPreCompact, hooks.GuardEventSessionStart),
					common.asJSON,
				)
			}

			res, err := hooks.BuildCompactReminder(cmd.Context(), repo, hooks.CompactReminderOptions{
				Event:   cleanEvent,
				BaseRef: baseFlag,
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks compact-reminder", res, res.OK)
			}

			redacted := res.RedactedCopy()
			if redacted.ReminderMarkdown != "" {
				fmt.Fprintln(a.Stdout, prescreens.RedactSecretsInText(sanitizeMultilineTerminalText(prescreens.RedactSecretsInText(redacted.ReminderMarkdown))))
			}
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&eventFlag, "event", "", "Hook event name (PreCompact or SessionStart).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to check sweep receipt against (default: configured git.default_branch).")
	common.bind(cmd.Flags(), "Output compact-reminder payload as JSON (including hookSpecificOutput, additionalContext, and reminder_markdown).")
	return cmd
}

func (a *App) newHooksHarnessCommand() *cobra.Command {
	return newParentCommand(
		"harness",
		"Install or check coding harness hook configurations (e.g. Claude Code settings.json).",
		a.newHooksHarnessInstallCommand(),
		a.newHooksHarnessCheckCommand(),
	)
}

func resolveHarnessCommandRepo(cmd *cobra.Command, args []string, repoFlag string, userFlag bool) (string, error) {
	repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
	if err != nil {
		return "", err
	}
	explicitRepo := len(args) == 1 || cmd.Flags().Changed("repo")
	if !userFlag || explicitRepo {
		return config.FindRepoRoot(repoArg)
	}
	if found, ferr := config.FindRepoRoot("."); ferr == nil {
		return found, nil
	}
	return "", nil
}

func (a *App) newHooksHarnessInstallCommand() *cobra.Command {
	var (
		repoFlag    string
		harnessFlag string
		userFlag    bool
		common      homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "install [repo]",
		Short: "Merge StewardKit runtime and compaction hooks into a harness settings file.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("repo") && len(args) > 0 {
				return fmt.Errorf("cannot specify both positional repo path and --repo")
			}
			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("hooks harness install", err, common.asJSON)
			}
			repo, err := resolveHarnessCommandRepo(cmd, args, repoFlag, userFlag)
			if err != nil {
				return a.emitError("hooks harness install", err, common.asJSON)
			}

			res, err := hooks.InstallHarnessHooks(cmd.Context(), repo, hooks.HarnessHookOptions{
				Harness:   harnessFlag,
				UserLevel: userFlag,
				HomeDir:   homeDir,
			})
			if err != nil {
				return a.emitError("hooks harness install", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks harness install", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := [][3]string{
				{"PASS", "hooks_harness_install", fmt.Sprintf("%s (%s)", redacted.Harness, redacted.Action)},
				{"INFO", "settings", sanitizeTerminalPath(redacted.SettingsPath)},
				{"INFO", "events", formatHookStringList(redacted.Events)},
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&harnessFlag, "harness", "claude", "Target coding harness (default: claude).")
	cmd.Flags().BoolVar(&userFlag, "user", false, "Install into user-level harness settings (~/.claude/settings.json) instead of repo-level.")
	common.bind(cmd.Flags(), "Output hooks harness install results as JSON.")
	return cmd
}

func (a *App) newHooksHarnessCheckCommand() *cobra.Command {
	var (
		repoFlag    string
		harnessFlag string
		userFlag    bool
		common      homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "check [repo]",
		Short: "Verify that StewardKit runtime and compaction hooks are configured and up-to-date.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("repo") && len(args) > 0 {
				return fmt.Errorf("cannot specify both positional repo path and --repo")
			}
			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("hooks harness check", err, common.asJSON)
			}
			repo, err := resolveHarnessCommandRepo(cmd, args, repoFlag, userFlag)
			if err != nil {
				return a.emitError("hooks harness check", err, common.asJSON)
			}

			res, err := hooks.CheckHarnessHooks(cmd.Context(), repo, hooks.HarnessHookOptions{
				Harness:   harnessFlag,
				UserLevel: userFlag,
				HomeDir:   homeDir,
			})
			if err != nil {
				return a.emitError("hooks harness check", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks harness check", res, res.OK)
			}

			redacted := res.RedactedCopy()
			status := "PASS"
			if !redacted.OK {
				status = "FAIL"
			}
			rows := make([][3]string, 0, 3+len(redacted.Issues))
			rows = append(rows, [3]string{status, "hooks_harness_check", fmt.Sprintf("%s (%s)", redacted.Harness, redacted.Action)})
			if redacted.SettingsPath != "" {
				rows = append(rows, [3]string{"INFO", "settings", sanitizeTerminalPath(redacted.SettingsPath)})
			}
			if len(redacted.Events) > 0 {
				rows = append(rows, [3]string{"INFO", "events", formatHookStringList(redacted.Events)})
			}
			for _, issue := range redacted.Issues {
				rows = append(rows, [3]string{"FAIL", "issue", issue})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&harnessFlag, "harness", "claude", "Target coding harness (default: claude).")
	cmd.Flags().BoolVar(&userFlag, "user", false, "Check user-level harness settings (~/.claude/settings.json) instead of repo-level.")
	common.bind(cmd.Flags(), "Output hooks harness check results as JSON.")
	return cmd
}

func (a *App) newHooksAllowOnceCommand() *cobra.Command {
	var (
		repoFlag   string
		actionFlag string
		reasonFlag string
		ttlFlag    time.Duration
		common     homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "allow-once [repo]",
		Short: "Grant a single-use, time-bounded escape-hatch token for an explicit owner-approved exception.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks allow-once")
			if err != nil {
				return err
			}
			repo = resolveGlobalGitRootPureFS(repo)

			res, err := sweepreceipt.GrantAllowOnce(cmd.Context(), repo, sweepreceipt.AllowOnceOptions{
				Action:  actionFlag,
				Reason:  reasonFlag,
				TTL:     ttlFlag,
				HomeDir: homeDir,
			})
			if err != nil {
				return a.emitError("hooks allow-once", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks allow-once", res, res.OK)
			}

			redacted := res.RedactedCopy()
			actionLabel := actionFlag
			expiresAt := ""
			if redacted.Token != nil {
				actionLabel = redacted.Token.Action
				expiresAt = redacted.Token.ExpiresAt
			}
			rows := make([][3]string, 0, 3)
			rows = append(rows, [3]string{"PASS", "hooks_allow_once", fmt.Sprintf("granted single-use token for action=%s", actionLabel)})
			if redacted.TokenPath != "" {
				rows = append(rows, [3]string{"INFO", "token_path", sanitizeTerminalPath(redacted.TokenPath)})
			}
			if expiresAt != "" {
				rows = append(rows, [3]string{"INFO", "expires_at", expiresAt})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&actionFlag, "action", sweepreceipt.AllowActionAll, "Single-use exception action (lead-edit, git-mutate, protected-file, all).")
	cmd.Flags().StringVar(&reasonFlag, "reason", "", "Required human-readable reason for the owner-approved exception.")
	cmd.Flags().DurationVar(&ttlFlag, "ttl", sweepreceipt.DefaultAllowOnceTTL, "Token time-to-live (default: 10m, max: 60m).")
	common.bind(cmd.Flags(), "Output hooks allow-once results as JSON.")
	return cmd
}
