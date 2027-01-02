package cli

import (
	"bytes"
	"context"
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

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/gitutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/hooks"
	"github.com/mitchell-abbott/maldrek/v3/internal/hygiene"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
	"github.com/mitchell-abbott/maldrek/v3/internal/sweepreceipt"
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
		"Manage and run Maldrek native Git hooks, runtime tool guards, compaction reminders, and harness hooks.",
		a.newHooksInstallCommand(),
		a.newHooksUninstallCommand(),
		a.newHooksStatusCommand(),
		a.newHooksRunCommand(),
		a.newHooksGuardCommand(),
		a.newHooksCompactReminderCommand(),
		a.newHooksPersistTaskCommand(),
		a.newHooksCheckCompactionCommand(),
		a.newHooksHarnessCommand(),
		a.newHooksAllowOnceCommand(),
	)
}

func (a *App) newHooksInstallCommand() *cobra.Command {
	var (
		repoFlag  string
		hooksFlag []string
		forceFlag bool
		binFlag   string
		common    homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "install [repo]",
		Short: "Install Maldrek-managed Git hooks (pre-commit, pre-push, commit-msg).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks install")
			if err != nil {
				return err
			}

			res, err := hooks.InstallGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				Hooks:   flattenCSV(hooksFlag),
				Force:   forceFlag,
				BinPath: binFlag,
				HomeDir: homeDir,
				Env:     a.envMap(),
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
			if redacted.BinPath != "" {
				rows = append(rows, [3]string{"INFO", "bin_path", sanitizeTerminalPath(redacted.BinPath)})
			}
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
	cmd.Flags().BoolVar(&forceFlag, "force", false, "Overwrite existing custom non-Maldrek Git hooks.")
	cmd.Flags().StringVar(&binFlag, "bin", "", "Optional local Maldrek binary path for Git hook shims (falls back to maldrek on PATH when absent).")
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
		Short: "Remove Maldrek-managed Git hooks while preserving custom user hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks uninstall")
			if err != nil {
				return err
			}

			res, err := hooks.UninstallGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				Hooks:   flattenCSV(hooksFlag),
				HomeDir: homeDir,
				Env:     a.envMap(),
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
		Short: "Inspect installation status of Maldrek-managed Git hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks status")
			if err != nil {
				return err
			}

			res, err := hooks.StatusGitHooks(cmd.Context(), repo, hooks.GitHookOptions{
				HomeDir: homeDir,
				Env:     a.envMap(),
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
		Short: "Execute a Maldrek Git hook gate (pre-commit, pre-push, or commit-msg).",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveHomeAndRepoFromArg(repoFlag, common.home)
			if err != nil {
				return a.emitError("hooks run", err, common.asJSON)
			}

			hookName := args[0]
			hookArgs := args[1:]
			res, err := hooks.RunGitHook(cmd.Context(), repo, hookName, hookArgs, a.stdinReader(), hooks.GitHookOptions{
				BaseRef: baseFlag,
				HomeDir: homeDir,
				Env:     a.envMap(),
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
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref to diff against (default: MALDREK_BASE_REF or configured git.default_branch).")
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
	TranscriptPath      string         `json:"transcriptPath"`
	SnakeTranscriptPath string         `json:"transcript_path"`
	TrajectoryID        string         `json:"trajectory_id"`
	CamelTrajectoryID   string         `json:"trajectoryId"`
	AgentType           string         `json:"agent_type"`
	CamelAgentType      string         `json:"agentType"`
	LastUserInput       string         `json:"last_user_input"`
	CamelLastUserInput  string         `json:"lastUserInput"`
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
	case hooks.GuardEventPreCompact, "preCompact", "experimental.session.compacting", "session_before_compact":
		return hooks.GuardEventPreCompact
	case hooks.GuardEventSessionStart, "sessionStart", "on_session_start", "session.start", "session_start":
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
	if tp := firstNonEmptyTrimmedString(
		probe.TranscriptPath,
		probe.SnakeTranscriptPath,
	); tp != "" {
		probe.TranscriptPath = tp
	}
	if at := firstNonEmptyTrimmedString(
		probe.AgentType,
		probe.CamelAgentType,
	); at != "" {
		probe.AgentType = at
	}
	if lui := firstNonEmptyTrimmedString(
		probe.LastUserInput,
		probe.CamelLastUserInput,
	); lui != "" {
		probe.LastUserInput = lui
	}
	return probe
}

func (a *App) syncCoordinatorLedgerBestEffort(ctx context.Context, repo, homeDir string, hints hooks.CoordinatorSnapshotHints) {
	if strings.TrimSpace(repo) == "" {
		return
	}
	if hints.HomeDir == "" {
		hints.HomeDir = homeDir
	}
	if hints.Env == nil {
		hints.Env = a.envMap()
	}
	_, _ = hooks.SyncCoordinatorLedgerSnapshot(ctx, repo, hints)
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

func (a *App) readBoundedHookStdin(label string, skipIfTTY bool) ([]byte, error) {
	r := a.stdinReader()
	if skipIfTTY && isTerminalReader(r) {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxGuardStdinBytes+1))
	if err != nil {
		return nil, fmt.Errorf("unable to read %s stdin: %w", label, err)
	}
	if int64(len(raw)) > maxGuardStdinBytes {
		return nil, fmt.Errorf("%s stdin exceeds %d byte limit", label, maxGuardStdinBytes)
	}
	return raw, nil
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
				cleanEvent != hooks.GuardEventStop &&
				cleanEvent != "subagentStop" &&
				cleanEvent != "subagent_stop" {
				return a.emitError(
					"hooks guard",
					fmt.Errorf("invalid --event %q (expected %s, %s, %s, subagentStop, or subagent_stop)", prescreens.RedactSecretsInText(eventFlag), hooks.GuardEventPreToolUse, hooks.GuardEventPostToolUse, hooks.GuardEventStop),
					common.asJSON,
				)
			}
			normFormat, err := hooks.NormalizeHookFormat(formatFlag)
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			homeDir, err := a.resolveHomeFlag(common.home)
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			rawStdin, err := a.readBoundedHookStdin("guard hook", false)
			if err != nil {
				return a.emitError("hooks guard", err, common.asJSON)
			}

			trimmedRepo := strings.TrimSpace(repoArg)
			repo := trimmedRepo
			fallbackRepoDir := ""
			if trimmedRepo == "" {
				fallbackRepoDir = "."
			} else {
				expandedRepo, eerr := config.ExpandUserWithEnv(trimmedRepo, a.envMap(), "")
				if eerr != nil {
					return a.emitError("hooks guard", eerr, common.asJSON)
				}
				repo = expandedRepo
			}

			res, err := hooks.EvaluateGuard(cmd.Context(), repo, rawStdin, hooks.GuardOptions{
				Event:           cleanEvent,
				Format:          normFormat,
				AssumeSubagents: assumeSubagents,
				HomeDir:         homeDir,
				Env:             a.envMap(),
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
	cmd.Flags().StringVar(&eventFlag, "event", "", "Hook event name (PreToolUse, PostToolUse, Stop, subagentStop, or subagent_stop).")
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

			selectedHarnesses, err := a.resolveOptionalHarnessesWithEnv(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}

			effectiveRepo := repoFlag
			cleanEvent := strings.TrimSpace(eventFlag)
			var meta hookStdinMeta
			rawStdin, err := a.readBoundedHookStdin("compact-reminder", true)
			if err != nil {
				return a.emitError("hooks compact-reminder", err, common.asJSON)
			}
			if len(rawStdin) > 0 {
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

			updateNoticeChecker := a.CompactUpdateNoticeChecker
			if updateNoticeChecker == nil {
				updateNoticeChecker = compactUpdateNotice
			}
			res, err := hooks.BuildCompactReminder(cmd.Context(), repo, hooks.CompactReminderOptions{
				Event:               cleanEvent,
				BaseRef:             baseFlag,
				HomeDir:             homeDir,
				Env:                 a.envMap(),
				Harnesses:           selectedHarnesses,
				Format:              compactFormat,
				SessionID:           meta.SessionID,
				ConversationID:      meta.ConversationID,
				TranscriptPath:      meta.TranscriptPath,
				AgentType:           meta.AgentType,
				LastUserInput:       meta.LastUserInput,
				UpdateNoticeChecker: updateNoticeChecker,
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
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter rendered tier_map entries to specific harness ID(s) (%s; repeatable or comma-separated; falls back to MALDREK_HARNESS, explicit --format, or unambiguous auto-detected non-Claude stdin format).", strings.Join(config.ValidHarnesses, ", ")))
	common.bind(cmd.Flags(), "Output compact-reminder payload as JSON (including hookSpecificOutput, additionalContext, and reminder_markdown).")
	return cmd
}

func compactUpdateNotice(cfg *config.Config, opts hooks.CompactReminderOptions) *hooks.CompactUpdateNotice {
	res := hygiene.InspectCachedUpdate(hygiene.UpdateCheckOptions{
		Config:   cfg,
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if !res.UpdateAvailable {
		return nil
	}
	return &hooks.CompactUpdateNotice{
		CurrentVersion: res.CurrentVersion,
		LatestVersion:  res.LatestVersion,
		ReleaseURL:     res.ReleaseURL,
		InstallMethod:  res.InstallMethod,
		UpgradeCommand: res.UpgradeCommand,
	}
}

func (a *App) newHooksPersistTaskCommand() *cobra.Command {
	var (
		repoFlag       string
		roleFlag       string
		branchFlag     string
		convIDFlag     string
		goalFlag       string
		phaseFlag      string
		decisions      []string
		constraints    []string
		lanes          []string
		milestones     []string
		notes          []string
		replaceFlag    bool
		clearFlag      bool
		domainFlag     string
		skillFlag      string
		workerRoleFlag string
		modelFlag      string
		promptFlag     string
		formatFlag     string
		common         homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "persist-task [repo]",
		Short: "Persist, update, or clear an external Coordinator or Subagent compaction task ledger.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			homeDir, repo, err := a.resolveOptionalRepoAndHome(cmd, args, repoFlag, common, "hooks persist-task")
			if err != nil {
				return err
			}

			normFormat, err := hooks.NormalizeHookFormat(formatFlag)
			if err != nil {
				return a.emitError("hooks persist-task", err, common.asJSON)
			}

			if clearFlag {
				hasMutating := cmd.Flags().Changed("goal") ||
					cmd.Flags().Changed("decision") ||
					cmd.Flags().Changed("constraint") ||
					cmd.Flags().Changed("lane") ||
					cmd.Flags().Changed("milestone") ||
					cmd.Flags().Changed("note") ||
					cmd.Flags().Changed("prompt")
				if hasMutating {
					return a.emitError(
						"hooks persist-task",
						fmt.Errorf("--clear cannot be combined with --goal, --decision, --constraint, --lane, --milestone, --note, or --prompt"),
						common.asJSON,
					)
				}
			}

			rawStdin, err := a.readBoundedHookStdin("persist-task", true)
			if err != nil {
				return a.emitError("hooks persist-task", err, common.asJSON)
			}

			role := strings.ToLower(strings.TrimSpace(roleFlag))
			hasCoordFlags := clearFlag ||
				cmd.Flags().Changed("goal") ||
				cmd.Flags().Changed("phase") ||
				cmd.Flags().Changed("decision") ||
				cmd.Flags().Changed("constraint") ||
				cmd.Flags().Changed("lane") ||
				cmd.Flags().Changed("milestone") ||
				cmd.Flags().Changed("note")
			if role == "" && !hasCoordFlags && len(bytes.TrimSpace(rawStdin)) > 0 {
				role = hooks.CompactionRoleSubagent
			}

			res, err := hooks.PersistCompactionTask(cmd.Context(), repo, hooks.PersistTaskOptions{
				Role:                role,
				Branch:              branchFlag,
				ConversationID:      convIDFlag,
				Goal:                goalFlag,
				Phase:               phaseFlag,
				LockedDecisions:     decisions,
				NegativeConstraints: constraints,
				ActiveLanes:         lanes,
				Milestones:          milestones,
				Notes:               notes,
				Replace:             replaceFlag,
				Clear:               clearFlag,
				Domain:              domainFlag,
				SpecialistSkill:     skillFlag,
				WorkerRoleLabel:     workerRoleFlag,
				Model:               modelFlag,
				Prompt:              promptFlag,
				RawStdin:            rawStdin,
				Format:              normFormat,
				HomeDir:             homeDir,
				Env:                 a.envMap(),
			})
			if err != nil {
				return a.emitError("hooks persist-task", err, common.asJSON)
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks persist-task", res, res.OK)
			}

			redacted := res.RedactedCopy()
			if redacted.Skipped {
				printTable(a.Stdout, [][3]string{
					{"INFO", "persist_task", fmt.Sprintf("skipped (%s)", redacted.SkipReason)},
				})
				return statusExitError(redacted.OK)
			}
			rows := make([][3]string, 0, 4)
			rows = append(rows, [3]string{"PASS", "persist_task", fmt.Sprintf("%s %s ledger (%s)", redacted.Action, redacted.Role, redacted.LedgerID)})
			if redacted.Branch != "" {
				rows = append(rows, [3]string{"INFO", "branch", redacted.Branch})
			}
			if redacted.LedgerPath != "" {
				rows = append(rows, [3]string{"INFO", "ledger_path", sanitizeTerminalPath(redacted.LedgerPath)})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	supportedFormats := strings.Join(hooks.SupportedHookFormats(), ", ")
	cmd.Flags().StringVar(&repoFlag, "repo", ".", "Target repository directory (default: .).")
	cmd.Flags().StringVar(&roleFlag, "role", "", "Ledger role (coordinator or subagent; defaults to coordinator, or subagent when --prompt or subagent stdin is supplied).")
	cmd.Flags().StringVar(&branchFlag, "branch", "", "Target git branch for Coordinator ledger keying (default: current branch).")
	cmd.Flags().StringVar(&convIDFlag, "conversation-id", "", "Optional conversation identifier recorded on the ledger.")
	cmd.Flags().StringVar(&goalFlag, "goal", "", "High-level branch/task goal (Coordinator ledger).")
	cmd.Flags().StringVar(&phaseFlag, "phase", "", "Active workflow phase label (Coordinator ledger).")
	cmd.Flags().StringArrayVar(&decisions, "decision", nil, "Repeatable locked owner decision (merged deduplicated unless --replace).")
	cmd.Flags().StringArrayVar(&constraints, "constraint", nil, "Repeatable negative constraint / do-not-do rule (merged deduplicated unless --replace).")
	cmd.Flags().StringArrayVar(&lanes, "lane", nil, "Repeatable active worker lane summary (merged deduplicated unless --replace).")
	cmd.Flags().StringArrayVar(&milestones, "milestone", nil, "Repeatable completed or pending milestone entry (merged deduplicated unless --replace).")
	cmd.Flags().StringArrayVar(&notes, "note", nil, "Repeatable supplemental note (merged deduplicated unless --replace).")
	cmd.Flags().BoolVar(&replaceFlag, "replace", false, "Replace provided slice fields instead of merging/appending deduplicated entries.")
	cmd.Flags().BoolVar(&clearFlag, "clear", false, "Remove the active Coordinator ledger for the branch.")
	cmd.Flags().StringVar(&domainFlag, "domain", "", "Specialist domain slug (standalone subagent ledger mode).")
	cmd.Flags().StringVar(&skillFlag, "skill", "", "Specialist SKILL.md path (standalone subagent ledger mode).")
	cmd.Flags().StringVar(&workerRoleFlag, "worker-role", "", "Human-readable worker role label (standalone subagent ledger mode).")
	cmd.Flags().StringVar(&modelFlag, "model", "", "Model identifier (standalone subagent ledger mode).")
	cmd.Flags().StringVar(&promptFlag, "prompt", "", "Assigned subagent task prompt (hashed and redacted; triggers subagent role).")
	cmd.Flags().StringVar(&formatFlag, "format", "", fmt.Sprintf("Optional hook stdin wire format (%s; default: auto-detect).", supportedFormats))
	common.bind(cmd.Flags(), "Output persist-task results as JSON.")
	return cmd
}

func (a *App) newHooksCheckCompactionCommand() *cobra.Command {
	var (
		repoFlag       string
		formatFlag     string
		transcriptFlag string
		convIDFlag     string
		baseFlag       string
		harnessFlags   []string
		common         homeJSONFlags
	)

	cmd := &cobra.Command{
		Use:   "check-compaction [repo]",
		Short: "Detect post-compaction state and emit strict protojson injectSteps for Antigravity PreInvocation hooks.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
			if err != nil {
				return err
			}

			normFormat, err := hooks.NormalizeHookFormat(formatFlag)
			if err != nil {
				return a.emitError("hooks check-compaction", err, common.asJSON)
			}

			selectedHarnesses, err := a.resolveOptionalHarnessesWithEnv(cmd.Flags(), harnessFlags)
			if err != nil {
				return a.emitError("hooks check-compaction", err, common.asJSON)
			}

			homeDir, err := a.resolveHomeFlag(common.home)
			if err != nil {
				if normFormat == hooks.HookFormatAntigravity {
					_, _ = a.Stdout.Write([]byte("{}\n"))
					return nil
				}
				return a.emitError("hooks check-compaction", err, common.asJSON)
			}

			rawStdin, err := a.readBoundedHookStdin("check-compaction", true)
			if err != nil {
				if normFormat == hooks.HookFormatAntigravity {
					_, _ = a.Stdout.Write([]byte("{}\n"))
					return nil
				}
				return a.emitError("hooks check-compaction", err, common.asJSON)
			}

			wireMode := normFormat == hooks.HookFormatAntigravity || (normFormat == "" && !common.asJSON)

			trimmedRepo := strings.TrimSpace(repoArg)
			repo := trimmedRepo
			fallbackRepoDir := ""
			if trimmedRepo == "" {
				fallbackRepoDir = "."
			} else {
				expandedRepo, eerr := config.ExpandUserWithEnv(trimmedRepo, a.envMap(), "")
				if eerr != nil {
					if wireMode {
						_, _ = a.Stdout.Write([]byte("{}\n"))
						return nil
					}
					return a.emitError("hooks check-compaction", eerr, common.asJSON)
				}
				repo = expandedRepo
			}

			res, err := hooks.CheckCompaction(cmd.Context(), repo, rawStdin, hooks.CompactionCheckOptions{
				Format:          normFormat,
				TranscriptPath:  transcriptFlag,
				ConversationID:  convIDFlag,
				BaseRef:         baseFlag,
				Harnesses:       selectedHarnesses,
				HomeDir:         homeDir,
				Env:             a.envMap(),
				FallbackRepoDir: fallbackRepoDir,
			})
			if err != nil {
				if wireMode {
					_, _ = a.Stdout.Write([]byte("{}\n"))
					return nil
				}
				return a.emitError("hooks check-compaction", err, common.asJSON)
			}

			if normFormat == hooks.HookFormatAntigravity || (!common.asJSON && res.EffectiveFormat == hooks.HookFormatAntigravity) {
				wire, ferr := hooks.FormatAntigravityPreInvocationOutput(res)
				if ferr != nil {
					_, _ = a.Stdout.Write([]byte("{}\n"))
					return nil
				}
				_, _ = a.Stdout.Write(wire)
				_, _ = a.Stdout.Write([]byte("\n"))
				return nil
			}

			if common.asJSON {
				return a.emitCommandJSONStatus("hooks check-compaction", res, res.OK)
			}

			redacted := res.RedactedCopy()
			rows := [][3]string{
				{"INFO", "compacted", fmt.Sprintf("%v", redacted.Compacted)},
			}
			if redacted.Skipped {
				rows = append(rows, [3]string{"INFO", "skipped", redacted.SkipReason})
			}
			if redacted.AlreadyInjected {
				rows = append(rows, [3]string{"INFO", "already_injected", "true"})
			}
			if redacted.DetectionSignal != "" {
				rows = append(rows, [3]string{"INFO", "signal", redacted.DetectionSignal})
			}
			if redacted.Role != "" {
				rows = append(rows, [3]string{"INFO", "role", redacted.Role})
			}
			printTable(a.Stdout, rows)
			return statusExitError(redacted.OK)
		},
	}

	supportedFormats := strings.Join(hooks.SupportedHookFormats(), ", ")
	cmd.Flags().StringVar(&repoFlag, "repo", "", "Target repository directory (defaults to stdin cwd or current directory).")
	cmd.Flags().StringVar(&formatFlag, "format", "", fmt.Sprintf("Hook wire format (%s; --format antigravity emits strict protojson and exits 0).", supportedFormats))
	cmd.Flags().StringVar(&transcriptFlag, "transcript", "", "Explicit transcript JSONL path override for compaction detection and passive correlation.")
	cmd.Flags().StringVar(&convIDFlag, "conversation-id", "", "Explicit conversation ID override for idempotency cursor keying.")
	cmd.Flags().StringVar(&baseFlag, "base", "", "Base git ref passed to BuildCompactReminder for Coordinator re-anchors.")
	cmd.Flags().StringArrayVar(&harnessFlags, "harness", nil, fmt.Sprintf("Filter rendered tier_map entries to specific harness ID(s) (%s; repeatable or comma-separated).", strings.Join(config.ValidHarnesses, ", ")))
	common.bind(cmd.Flags(), "Output diagnostic check-compaction results as JSON.")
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

func resolveHarnessCommandRepo(cmd *cobra.Command, args []string, repoFlag string, userFlag bool, env map[string]string) (string, error) {
	repoArg, err := resolveOptionalRepoFlagOrArg(cmd, args, repoFlag)
	if err != nil {
		return "", err
	}
	explicitRepo := len(args) == 1 || cmd.Flags().Changed("repo")
	if !userFlag || explicitRepo {
		expandedRepo, eerr := config.ExpandUserWithEnv(repoArg, env, "")
		if eerr != nil {
			return "", eerr
		}
		return config.FindRepoRootWithEnv(expandedRepo, env, "")
	}
	if found, ferr := config.FindRepoRootWithEnv(".", env, ""); ferr == nil {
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
	homeDir, err := a.resolveHomeFlag(f.common.home)
	if err != nil {
		return "", hooks.HarnessHookOptions{}, a.emitError(cmdName, err, f.common.asJSON)
	}
	repo, err := resolveHarnessCommandRepo(cmd, args, f.repo, f.user, a.envMap())
	if err != nil {
		return "", hooks.HarnessHookOptions{}, a.emitError(cmdName, err, f.common.asJSON)
	}
	opts := hooks.HarnessHookOptions{
		Harness:      f.harness,
		UserLevel:    f.user,
		SettingsPath: f.settings,
		HomeDir:      homeDir,
		Env:          a.envMap(),
	}
	return repo, opts, nil
}

func (a *App) newHooksHarnessInstallCommand() *cobra.Command {
	var flags harnessHookFlags

	cmd := &cobra.Command{
		Use:   "install [repo]",
		Short: "Merge Maldrek runtime and compaction hooks into a harness settings file.",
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
		Short: "Verify that Maldrek runtime and compaction hooks are configured and up-to-date.",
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
				Env:     a.envMap(),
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
			rows := make([][3]string, 0, 6)
			if redacted.BranchScoped {
				if redacted.Token != nil {
					rows = append(rows, [3]string{"PASS", "hooks_allow_once", fmt.Sprintf("granted single-use token (action=%s) and persistent branch-scoped protected-file approval on %s", actionLabel, redacted.Branch)})
				} else {
					rows = append(rows, [3]string{"PASS", "hooks_allow_once", fmt.Sprintf("granted persistent branch-scoped protected-file approval on %s (reusable until cleaned by 'maldrek clean')", redacted.Branch)})
				}
			} else {
				rows = append(rows, [3]string{"PASS", "hooks_allow_once", fmt.Sprintf("granted single-use token for action=%s", actionLabel)})
			}
			displayRepo := repo
			if absRepo, aerr := filepath.Abs(repo); aerr == nil && absRepo != "" {
				displayRepo = absRepo
			}
			rows = append(rows, [3]string{"INFO", "repo", sanitizeTerminalPath(prescreens.RedactSecretsInText(displayRepo))})
			hasProjectConfig := false
			if projectRoot, rerr := config.FindRepoRootWithEnv(displayRepo, a.envMap(), ""); rerr == nil && projectRoot != "" {
				if _, serr := os.Stat(filepath.Join(projectRoot, config.ConfigFilename)); serr == nil {
					hasProjectConfig = true
				} else if _, lerr := os.Stat(filepath.Join(projectRoot, config.LegacyConfigFilename)); lerr == nil {
					hasProjectConfig = true
				}
			}
			if !hasProjectConfig && gitutil.FindGitRootPureFS(displayRepo) == "" {
				rows = append(rows, [3]string{"WARN", "repo_target", "target directory is not a git repo or Maldrek project; pass --repo <path> if you meant a specific repository"})
			}
			if redacted.BranchApprovalPath != "" {
				rows = append(rows, [3]string{"INFO", "branch_approval_path", sanitizeTerminalPath(redacted.BranchApprovalPath)})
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
	cmd.Flags().StringVar(&actionFlag, "action", sweepreceipt.AllowActionAll, "Single-use exception action (lead-edit, git-mutate, protected-file, model-inherit, architect-spec, workflow-override, all).")
	cmd.Flags().StringVar(&reasonFlag, "reason", "", "Required human-readable reason for the owner-approved exception.")
	cmd.Flags().DurationVar(&ttlFlag, "ttl", sweepreceipt.DefaultAllowOnceTTL, "Token time-to-live (default: 10m, max: 60m).")
	common.bind(cmd.Flags(), "Output hooks allow-once results as JSON.")
	return cmd
}
