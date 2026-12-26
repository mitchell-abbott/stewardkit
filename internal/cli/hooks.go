package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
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
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: STEWARDKIT_BASE_REF or configured git.default_branch).")
	common.bind(cmd.Flags(), "Output hooks run results as JSON.")
	return cmd
}

type hookStdinMeta struct {
	Cwd                 string         `json:"cwd"`
	ToolInfo            map[string]any `json:"tool_info"`
	HookEventName       string         `json:"hook_event_name"`
	CamelHookEventName  string         `json:"hookEventName"`
	Event               string         `json:"event"`
	HookName            string         `json:"hookName"`
	AgentActionName     string         `json:"agent_action_name"`
	SessionID           string         `json:"session_id"`
	CamelSessionID      string         `json:"sessionId"`
	ConversationID      string         `json:"conversation_id"`
	CamelConversationID string         `json:"conversationId"`
	TrajectoryID        string         `json:"trajectory_id"`
	CamelTrajectoryID   string         `json:"trajectoryId"`
	AgentType           string         `json:"agent_type"`
	CamelAgentType      string         `json:"agentType"`
	WorkspacePaths      []string       `json:"workspacePaths"`
	SnakeWorkspacePaths []string       `json:"workspace_paths"`
	WorkspaceRoots      []string       `json:"workspace_roots"`
	CamelWorkspaceRoots []string       `json:"workspaceRoots"`
}

func firstNonEmptyTrimmed(lists ...[]string) string {
	for _, list := range lists {
		for _, item := range list {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func normalizeCompactStdinEvent(raw string) string {
	switch strings.TrimSpace(raw) {
	case hooks.GuardEventPreCompact, "preCompact", "PreCompress":
		return hooks.GuardEventPreCompact
	case hooks.GuardEventSessionStart, "sessionStart", "on_session_start":
		return hooks.GuardEventSessionStart
	default:
		return strings.TrimSpace(raw)
	}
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
	if probe.Cwd == "" && probe.ToolInfo != nil {
		if rawCwd, ok := probe.ToolInfo["cwd"].(string); ok {
			probe.Cwd = strings.TrimSpace(rawCwd)
		}
	}
	if probe.Cwd == "" {
		probe.Cwd = firstNonEmptyTrimmed(
			probe.WorkspacePaths,
			probe.SnakeWorkspacePaths,
			probe.WorkspaceRoots,
			probe.CamelWorkspaceRoots,
		)
	}
	if ev := firstNonEmptyTrimmedString(
		probe.HookEventName,
		probe.CamelHookEventName,
		probe.Event,
		probe.HookName,
		probe.AgentActionName,
	); ev != "" {
		probe.HookEventName = normalizeCompactStdinEvent(ev)
	}
	if sid := firstNonEmptyTrimmedString(
		probe.SessionID,
		probe.CamelSessionID,
		probe.TrajectoryID,
		probe.CamelTrajectoryID,
	); sid != "" {
		probe.SessionID = sid
	}
	if cid := firstNonEmptyTrimmedString(
		probe.ConversationID,
		probe.CamelConversationID,
		probe.SessionID,
	); cid != "" {
		probe.ConversationID = cid
	}
	if at := firstNonEmptyTrimmedString(
		probe.AgentType,
		probe.CamelAgentType,
	); at != "" {
		probe.AgentType = at
	}
	return probe
}

func firstNonEmptyTrimmedString(cands ...string) string {
	for _, cand := range cands {
		if trimmed := strings.TrimSpace(cand); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func isTerminalReader(r io.Reader) bool {
	if f, ok := r.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			return true
		}
	}
	return false
}

func (a *App) newHooksGuardCommand() *cobra.Command {
	var (
		repoFlag        string
		eventFlag       string
		formatFlag      string
		assumeSubagents bool
		common          homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "guard [repo]",
		Short: "Evaluate a runtime PreToolUse, PostToolUse, or Stop hook payload from stdin.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
			if err != nil {
				return err
			}
			cleanEvent := strings.TrimSpace(eventFlag)
			if cleanEvent != "" &&
				cleanEvent != hooks.GuardEventPreToolUse &&
				cleanEvent != hooks.GuardEventPostToolUse &&
				cleanEvent != hooks.GuardEventStop {
				return a.emitError(
					"hooks guard",
					fmt.Errorf("invalid --event %q (expected %s, %s, or %s)", prescreens.RedactSecretsInText(eventFlag), hooks.GuardEventPreToolUse, hooks.GuardEventPostToolUse, hooks.GuardEventStop),
					common.asJSON,
				)
			}
			normFormat, err := hooks.NormalizeHookFormat(formatFlag)
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			homeDir, err := resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			rawStdin, err := io.ReadAll(io.LimitReader(a.stdinReader(), maxGuardStdinBytes+1))
			if err != nil {
				return a.emitError("hooks guard", fmt.Errorf("unable to read guard hook stdin: %w", err), common.asJSON)
			}
			if int64(len(rawStdin)) > maxGuardStdinBytes {
				return a.emitError("hooks guard", fmt.Errorf("guard hook stdin exceeds %d byte limit", maxGuardStdinBytes), common.asJSON)
			}

			explicitRepo := len(args) == 1 || cmd.Flags().Changed("repo")
			repo := repoArg
			fallbackRepoDir := ""
			if !explicitRepo {
				repo = ""
				fallbackRepoDir = "."
			}

			res, err := hooks.EvaluateGuard(cmd.Context(), repo, rawStdin, hooks.GuardOptions{
				Event:           cleanEvent,
				Format:          normFormat,
				AssumeSubagents: assumeSubagents,
				HomeDir:         homeDir,
				FallbackRepoDir: fallbackRepoDir,
			})
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			if res.EffectiveFormat == "" || res.EffectiveFormat == hooks.HookFormatClaude {
				if err := a.emitCommandJSON("hooks guard", res); err != nil {
					return err
				}
				if res.Decision == hooks.GuardDecisionDeny {
					if !common.asJSON {
						red := res.RedactedCopy()
						fmt.Fprintf(a.Stderr, "DENY  %s  %s\n", sanitizeTableCell(red.Rule), sanitizeTableCell(red.Reason))
					}
					return &exitError{code: 2, reported: true}
				}
				if res.Event == hooks.GuardEventStop && res.Decision == hooks.GuardDecisionContinue {
					if !common.asJSON {
						red := res.RedactedCopy()
						fmt.Fprintf(a.Stderr, "CONTINUE  %s  %s\n", sanitizeTableCell(red.Rule), sanitizeTableCell(red.Reason))
					}
					return &exitError{code: 2, reported: true}
				}
				return nil
			}

			wire, stderrSummary, exitCode, ferr := hooks.FormatGuardOutput(*res, res.EffectiveFormat)
			if ferr != nil {
				return a.emitError("hooks guard", ferr, common.asJSON)
			}
			_, _ = a.Stdout.Write(wire)
			_, _ = a.Stdout.Write([]byte("\n"))
			if stderrSummary != "" && !common.asJSON {
				fmt.Fprintln(a.Stderr, sanitizeTableCell(stderrSummary))
			}
			if exitCode != 0 {
				return &exitError{code: exitCode, reported: true}
			}
			return nil
		},
	}

	supportedFormats := strings.Join(hooks.SupportedHookFormats(), ", ")
	cmd.Flags().StringVar(&repoFlag, "repo", "", "Target repository directory (defaults to stdin cwd or current directory).")
	cmd.Flags().StringVar(&eventFlag, "event", "", "Hook event name (PreToolUse, PostToolUse, or Stop).")
	cmd.Flags().StringVar(&formatFlag, "format", "", fmt.Sprintf("Hook wire format (%s; default: auto-detect from stdin).", supportedFormats))
	cmd.Flags().BoolVar(&assumeSubagents, "assume-subagents", false, "Treat orchestration_mode = \"auto\" as having subagents active.")
	common.bind(cmd.Flags(), "Output guard decision strictly as JSON without stderr summary lines.")
	return cmd
}

func (a *App) newHooksCompactReminderCommand() *cobra.Command {
	var (
		repoFlag     string
		eventFlag    string
		baseFlag     string
		formatFlag   string
		harnessFlags []string
		common       homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "compact-reminder [repo]",
		Short: "Build a concise Hard Ban #4 workflow reminder for PreCompact or SessionStart hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			normFormat, err := hooks.NormalizeHookFormat(formatFlag)
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}

			selectedHarnesses, err := resolveOptionalHarnessesWithEnv(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}

			effectiveRepo := repoFlag
			cleanEvent := strings.TrimSpace(eventFlag)
			var rawStdin []byte
			var meta hookStdinMeta
			if r := a.stdinReader(); !isTerminalReader(r) {
				var readErr error
				rawStdin, readErr = io.ReadAll(io.LimitReader(r, maxGuardStdinBytes+1))
				if readErr != nil {
					return a.emitError("hooks compact-reminder", fmt.Errorf("unable to read compact-reminder stdin: %w", readErr), common.asJSON)
				}
				if int64(len(rawStdin)) > maxGuardStdinBytes {
					return a.emitError("hooks compact-reminder", fmt.Errorf("compact-reminder stdin exceeds %d byte limit", maxGuardStdinBytes), common.asJSON)
				}
				meta = extractHookStdinMeta(rawStdin)
				if len(args) == 0 && !cmd.Flags().Changed("repo") && meta.Cwd != "" {
					effectiveRepo = meta.Cwd
				}
				if !cmd.Flags().Changed("event") && (meta.HookEventName == hooks.GuardEventPreCompact || meta.HookEventName == hooks.GuardEventSessionStart) {
					cleanEvent = meta.HookEventName
				}
			}
			effectiveFormat, err := hooks.DetectHookPayloadFormat(rawStdin, normFormat)
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}
			compactFormat := normFormat
			if compactFormat == "" && len(bytes.TrimSpace(rawStdin)) > 0 {
				compactFormat = effectiveFormat
			}
			if len(selectedHarnesses) == 0 {
				fallbackHarness := ""
				switch {
				case normFormat != "":
					fallbackHarness = normFormat
				case compactFormat != "" && compactFormat != hooks.HookFormatClaude:
					fallbackHarness = compactFormat
				}
				if fallbackHarness != "" && slices.Contains(config.ValidHarnesses, fallbackHarness) {
					selectedHarnesses = []string{fallbackHarness}
				}
			}

			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, effectiveRepo, common, "hooks compact-reminder")
			if err != nil {
				return err
			}
			if cleanEvent != "" && cleanEvent != hooks.GuardEventPreCompact && cleanEvent != hooks.GuardEventSessionStart {
				return a.emitError(
					"hooks compact-reminder",
					fmt.Errorf("invalid --event %q (expected %s or %s)", prescreens.RedactSecretsInText(eventFlag), hooks.GuardEventPreCompact, hooks.GuardEventSessionStart),
					common.asJSON,
				)
			}

			res, err := hooks.BuildCompactReminder(cmd.Context(), repo, hooks.CompactReminderOptions{
				Event:          cleanEvent,
				BaseRef:        baseFlag,
				HomeDir:        homeDir,
				Harnesses:      selectedHarnesses,
				Format:         compactFormat,
				SessionID:      meta.SessionID,
				ConversationID: meta.ConversationID,
				AgentType:      meta.AgentType,
			})
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}

			if normFormat != "" || effectiveFormat != hooks.HookFormatClaude {
				wire, ferr := hooks.FormatCompactReminderOutput(*res, effectiveFormat)
				if ferr != nil {
					return a.emitError("hooks compact-reminder", ferr, common.asJSON)
				}
				_, _ = a.Stdout.Write(wire)
				_, _ = a.Stdout.Write([]byte("\n"))
				return nil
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

	supportedFormats := strings.Join(hooks.SupportedHookFormats(), ", ")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&eventFlag, "event", "", "Hook event name (PreCompact or SessionStart).")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to check sweep receipt against (default: configured git.default_branch).")
	cmd.Flags().StringVar(&formatFlag, "format", "", fmt.Sprintf("Hook wire format (%s; default: auto-detect from stdin).", supportedFormats))
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter rendered tier_map entries to specific harness ID(s) (%s; repeatable or comma-separated; falls back to STEWARDKIT_HARNESS, explicit --format, or unambiguous auto-detected non-Claude stdin format).", strings.Join(config.ValidHarnesses, ", ")))
	common.bind(cmd.Flags(), "Output compact-reminder payload as JSON (including hookSpecificOutput, additionalContext, and reminder_markdown).")
	return cmd
}

func (a *App) newHooksHarnessCommand() *cobra.Command {
	return newParentCommand(
		"harness",
		fmt.Sprintf("List, install, or check coding harness hook configurations (%d supported harnesses).", len(hooks.SupportedHookHarnesses())),
		a.newHooksHarnessListCommand(),
		a.newHooksHarnessInstallCommand(),
		a.newHooksHarnessCheckCommand(),
	)
}

func (a *App) newHooksHarnessListCommand() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all canonical coding harnesses and their lifecycle hook support.",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			res := hooks.ListHarnessHooks()
			if asJSON {
				return a.emitCommandJSONStatus("hooks harness list", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := make([][3]string, 0, len(redacted.Harnesses)+1)
			for _, capEntry := range redacted.Harnesses {
				if capEntry.Status == hooks.HarnessHookSupported {
					detail := fmt.Sprintf(
						"supported | format=%s | events=%s",
						capEntry.WireFormat,
						formatHookStringList(capEntry.Events),
					)
					if capEntry.RepoPathRel != "" {
						detail += " | repo=" + sanitizeTerminalPath(capEntry.RepoPathRel)
					}
					if capEntry.UserPathRel != "" {
						detail += " | user=" + sanitizeTerminalPath(capEntry.UserPathRel)
					}
					rows = append(rows, [3]string{"PASS", capEntry.ID, detail})
				} else {
					rows = append(rows, [3]string{
						"INFO",
						capEntry.ID,
						fmt.Sprintf("not_applicable | %s", capEntry.Rationale),
					})
				}
			}
			rows = append(rows, [3]string{
				"INFO",
				"summary",
				fmt.Sprintf("%d total (%d supported, %d not_applicable)", redacted.Total, redacted.SupportedCount, redacted.NotApplicableCount),
			})
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "Output harness hook capability matrix as JSON.")
	return cmd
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

type harnessHookFlags struct {
	repo     string
	harness  string
	user     bool
	settings string
	common   homeJSONFlags
}

func (f *harnessHookFlags) bind(flags *pflag.FlagSet, userDesc, jsonDesc string) {
	supportedHarnesses := strings.Join(hooks.SupportedHookHarnesses(), ", ")
	flags.StringVar(&f.repo, "repo", ".", "Target repository directory (default: .).")
	flags.StringVar(&f.harness, "harness", "claude", fmt.Sprintf("Target coding harness (%s; default: claude).", supportedHarnesses))
	flags.BoolVar(&f.user, "user", false, userDesc)
	flags.StringVar(&f.settings, "settings", "", "Optional override path to the harness hook settings file or directory.")
	f.common.bind(flags, jsonDesc)
}

func (a *App) resolveHarnessHookOptions(cmd *cobra.Command, args []string, f harnessHookFlags, cmdName string) (string, hooks.HarnessHookOptions, error) {
	if cmd.Flags().Changed("repo") && len(args) > 0 {
		return "", hooks.HarnessHookOptions{}, fmt.Errorf("cannot specify both positional repo path and --repo")
	}
	homeDir, err := resolveHomeFlag(f.common.home)
	if err != nil {
		return "", hooks.HarnessHookOptions{}, a.emitError(cmdName, err, f.common.asJSON)
	}
	repo, err := resolveHarnessCommandRepo(cmd, args, f.repo, f.user)
	if err != nil {
		return "", hooks.HarnessHookOptions{}, a.emitError(cmdName, err, f.common.asJSON)
	}
	opts := hooks.HarnessHookOptions{
		Harness:      f.harness,
		UserLevel:    f.user,
		SettingsPath: f.settings,
		HomeDir:      homeDir,
	}
	return repo, opts, nil
}

func (a *App) newHooksHarnessInstallCommand() *cobra.Command {
	var flags harnessHookFlags

	cmd := &cobra.Command{
		Use:   "install [repo]",
		Short: "Merge StewardKit runtime and compaction hooks into a harness settings file.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repo, opts, err := a.resolveHarnessHookOptions(cmd, args, flags, "hooks harness install")
			if err != nil {
				return err
			}

			res, err := hooks.InstallHarnessHooks(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("hooks harness install", err, flags.common.asJSON)
			}

			if flags.common.asJSON {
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

	flags.bind(
		cmd.Flags(),
		"Install into user-level harness settings instead of repo-level (when supported by the target harness).",
		"Output hooks harness install results as JSON.",
	)
	return cmd
}

func (a *App) newHooksHarnessCheckCommand() *cobra.Command {
	var flags harnessHookFlags

	cmd := &cobra.Command{
		Use:   "check [repo]",
		Short: "Verify that StewardKit runtime and compaction hooks are configured and up-to-date.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repo, opts, err := a.resolveHarnessHookOptions(cmd, args, flags, "hooks harness check")
			if err != nil {
				return err
			}

			res, err := hooks.CheckHarnessHooks(cmd.Context(), repo, opts)
			if err != nil {
				return a.emitError("hooks harness check", err, flags.common.asJSON)
			}

			if flags.common.asJSON {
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

	flags.bind(
		cmd.Flags(),
		"Check user-level harness settings instead of repo-level (when supported by the target harness).",
		"Output hooks harness check results as JSON.",
	)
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
			rows := make([][3]string, 0, 5)
			rows = append(rows, [3]string{"PASS", "hooks_allow_once", fmt.Sprintf("granted single-use token for action=%s", actionLabel)})
			displayRepo := repo
			if absRepo, aerr := filepath.Abs(repo); aerr == nil && absRepo != "" {
				displayRepo = absRepo
			}
			rows = append(rows, [3]string{"INFO", "repo", sanitizeTerminalPath(prescreens.RedactSecretsInText(displayRepo))})
			hasProjectConfig := false
			if projectRoot, rerr := config.FindRepoRoot(displayRepo); rerr == nil && projectRoot != "" {
				if _, serr := os.Stat(filepath.Join(projectRoot, config.ConfigFilename)); serr == nil {
					hasProjectConfig = true
				}
			}
			if !hasProjectConfig && gitutil.FindGitRootPureFS(displayRepo) == "" {
				rows = append(rows, [3]string{"WARN", "repo_target", "target directory is not a git repo or StewardKit project; pass --repo <path> if you meant a specific repository"})
			}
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
	cmd.Flags().StringVar(&actionFlag, "action", sweepreceipt.AllowActionAll, "Single-use exception action (lead-edit, git-mutate, protected-file, model-inherit, architect-spec, all).")
	cmd.Flags().StringVar(&reasonFlag, "reason", "", "Required human-readable reason for the owner-approved exception.")
	cmd.Flags().DurationVar(&ttlFlag, "ttl", sweepreceipt.DefaultAllowOnceTTL, "Token time-to-live (default: 10m, max: 60m).")
	common.bind(cmd.Flags(), "Output hooks allow-once results as JSON.")
	return cmd
}
