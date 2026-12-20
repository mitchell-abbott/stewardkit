package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	stewardkitHookCmdPrefix       = "stewardkit hooks "
	clineManagedHookSentinel      = "# stewardkit:managed-hook"
	antigravityStewardkitHookName = "stewardkit-guard"
	antigravityPreToolUseMatcher  = "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|run_command|invoke_subagent|swarm"
	antigravityPreToolUseCommand  = "stewardkit hooks guard --event PreToolUse --format antigravity"
	antigravitySessionStartCmd    = "stewardkit hooks compact-reminder --event SessionStart --format antigravity"
	antigravityStopCommand        = "stewardkit hooks guard --event Stop --format antigravity"
)

type claudeCanonicalEventSpec struct {
	event   string
	matcher string
	command string
	timeout int
}

type flatCanonicalEventSpec struct {
	event      string
	command    string
	cmdField   string
	timeout    int
	timeoutKey string
	hookType   string
	powershell bool
	showOutput bool
}

type flatHarnessProfile struct {
	topVersion int
	events     []flatCanonicalEventSpec
}

type hermesCanonicalEventSpec struct {
	event      string
	command    string
	failClosed bool
	timeout    int
}

var canonicalClaudeEvents = []claudeCanonicalEventSpec{
	{
		event:   GuardEventPreToolUse,
		matcher: "Write|Edit|MultiEdit|NotebookEdit|Bash|Agent|Task|invoke_subagent",
		command: "stewardkit hooks guard --event PreToolUse --format claude",
		timeout: 10,
	},
	{
		event:   GuardEventPostToolUse,
		matcher: "Write|Edit|MultiEdit|NotebookEdit|Agent|Task|invoke_subagent",
		command: "stewardkit hooks guard --event PostToolUse --format claude",
		timeout: 15,
	},
	{
		event:   GuardEventPreCompact,
		matcher: "",
		command: "stewardkit hooks compact-reminder --event PreCompact --json",
		timeout: 10,
	},
	{
		event:   GuardEventSessionStart,
		matcher: "compact",
		command: "stewardkit hooks compact-reminder --event SessionStart --json",
		timeout: 10,
	},
}

var groupedJSONHarnessSpecs = map[string][]claudeCanonicalEventSpec{
	"claude": canonicalClaudeEvents,
	"codex": {
		{
			event:   GuardEventPreToolUse,
			matcher: "Write|Edit|MultiEdit|NotebookEdit|Bash|Agent|Task|invoke_subagent|shell|apply_patch|spawn_agent",
			command: "stewardkit hooks guard --event PreToolUse --format codex",
			timeout: 10,
		},
		{
			event:   GuardEventPostToolUse,
			matcher: "Write|Edit|MultiEdit|NotebookEdit|Agent|Task|invoke_subagent|apply_patch|spawn_agent",
			command: "stewardkit hooks guard --event PostToolUse --format codex",
			timeout: 15,
		},
		{
			event:   GuardEventSessionStart,
			matcher: "",
			command: "stewardkit hooks compact-reminder --event SessionStart --format codex",
			timeout: 10,
		},
		{
			event:   GuardEventStop,
			matcher: "",
			command: "stewardkit hooks guard --event Stop --format codex",
			timeout: 10,
		},
	},
	"junie": {
		{
			event:   GuardEventPreToolUse,
			matcher: "Write|Edit|Bash|execute|create_file|update_file|edit_file|Agent|Task",
			command: "stewardkit hooks guard --event PreToolUse --format junie",
			timeout: 10,
		},
		{
			event:   GuardEventPostToolUse,
			matcher: "Write|Edit|create_file|update_file|edit_file|Agent|Task",
			command: "stewardkit hooks guard --event PostToolUse --format junie",
			timeout: 15,
		},
		{
			event:   GuardEventStop,
			matcher: "",
			command: "stewardkit hooks guard --event Stop --format junie",
			timeout: 10,
		},
	},
	"qwen": {
		{
			event:   GuardEventPreToolUse,
			matcher: "write_file|edit_file|replace|run_shell_command|Bash|Agent|Task",
			command: "stewardkit hooks guard --event PreToolUse --format qwen",
			timeout: 10,
		},
		{
			event:   GuardEventPostToolUse,
			matcher: "write_file|edit_file|replace|Agent|Task",
			command: "stewardkit hooks guard --event PostToolUse --format qwen",
			timeout: 15,
		},
		{
			event:   GuardEventPreCompact,
			matcher: "",
			command: "stewardkit hooks compact-reminder --event PreCompact --format qwen",
			timeout: 10,
		},
		{
			event:   GuardEventSessionStart,
			matcher: "",
			command: "stewardkit hooks compact-reminder --event SessionStart --format qwen",
			timeout: 10,
		},
		{
			event:   GuardEventStop,
			matcher: "",
			command: "stewardkit hooks guard --event Stop --format qwen",
			timeout: 10,
		},
	},
	"gemini": {
		{
			event:   "BeforeTool",
			matcher: "write_file|replace|run_shell_command|edit_file",
			command: "stewardkit hooks guard --event PreToolUse --format gemini",
			timeout: 10000,
		},
		{
			event:   "AfterTool",
			matcher: "write_file|replace|edit_file",
			command: "stewardkit hooks guard --event PostToolUse --format gemini",
			timeout: 15000,
		},
		{
			event:   "PreCompress",
			matcher: "",
			command: "stewardkit hooks compact-reminder --event PreCompact --format gemini",
			timeout: 10000,
		},
		{
			event:   GuardEventSessionStart,
			matcher: "",
			command: "stewardkit hooks compact-reminder --event SessionStart --format gemini",
			timeout: 10000,
		},
	},
	"kiro": {
		{
			event:   GuardEventPreToolUse,
			matcher: "fs_write|execute_bash|Write|Edit|Bash|subagent",
			command: "stewardkit hooks guard --event PreToolUse --format kiro",
			timeout: 10,
		},
		{
			event:   GuardEventPostToolUse,
			matcher: "fs_write|Write|Edit|subagent",
			command: "stewardkit hooks guard --event PostToolUse --format kiro",
			timeout: 15,
		},
	},
	"factory": {
		{
			event:   GuardEventPreToolUse,
			matcher: "Write|Edit|MultiEdit|Create|Execute|Bash|Task|Agent",
			command: "stewardkit hooks guard --event PreToolUse --format factory",
			timeout: 10,
		},
		{
			event:   GuardEventPostToolUse,
			matcher: "Write|Edit|MultiEdit|Create|Task|Agent",
			command: "stewardkit hooks guard --event PostToolUse --format factory",
			timeout: 15,
		},
		{
			event:   GuardEventPreCompact,
			matcher: "",
			command: "stewardkit hooks compact-reminder --event PreCompact --format factory",
			timeout: 10,
		},
		{
			event:   GuardEventSessionStart,
			matcher: "compact",
			command: "stewardkit hooks compact-reminder --event SessionStart --format factory",
			timeout: 10,
		},
		{
			event:   GuardEventStop,
			matcher: "",
			command: "stewardkit hooks guard --event Stop --format factory",
			timeout: 10,
		},
	},
}

var flatJSONHarnessProfiles = map[string]flatHarnessProfile{
	"cursor": {
		topVersion: 1,
		events: []flatCanonicalEventSpec{
			{event: "beforeShellExecution", command: "stewardkit hooks guard --event PreToolUse --format cursor", cmdField: "command"},
			{event: "beforeMCPExecution", command: "stewardkit hooks guard --event PreToolUse --format cursor", cmdField: "command"},
			{event: "afterFileEdit", command: "stewardkit hooks guard --event PostToolUse --format cursor", cmdField: "command"},
			{event: "stop", command: "stewardkit hooks guard --event Stop --format cursor", cmdField: "command"},
		},
	},
	"windsurf": {
		events: []flatCanonicalEventSpec{
			{event: "pre_run_command", command: "stewardkit hooks guard --event PreToolUse --format windsurf", cmdField: "command", showOutput: true},
			{event: "pre_write_code", command: "stewardkit hooks guard --event PreToolUse --format windsurf", cmdField: "command", showOutput: true},
			{event: "post_write_code", command: "stewardkit hooks guard --event PostToolUse --format windsurf", cmdField: "command", showOutput: true},
			{event: "pre_mcp_tool_use", command: "stewardkit hooks guard --event PreToolUse --format windsurf", cmdField: "command", showOutput: true},
			{event: "post_cascade_response", command: "stewardkit hooks guard --event Stop --format windsurf", cmdField: "command", showOutput: true},
		},
	},
	"copilot": {
		topVersion: 1,
		events: []flatCanonicalEventSpec{
			{event: "preToolUse", command: "stewardkit hooks guard --event PreToolUse --format copilot", cmdField: "bash", hookType: "command", powershell: true, timeout: 10, timeoutKey: "timeoutSec"},
			{event: "postToolUse", command: "stewardkit hooks guard --event PostToolUse --format copilot", cmdField: "bash", hookType: "command", powershell: true, timeout: 15, timeoutKey: "timeoutSec"},
			{event: "sessionStart", command: "stewardkit hooks compact-reminder --event SessionStart --format copilot", cmdField: "bash", hookType: "command", powershell: true, timeout: 10, timeoutKey: "timeoutSec"},
			{event: "agentStop", command: "stewardkit hooks guard --event Stop --format copilot", cmdField: "bash", hookType: "command", powershell: true, timeout: 10, timeoutKey: "timeoutSec"},
			{event: "subagentStop", command: "stewardkit hooks guard --event Stop --format copilot", cmdField: "bash", hookType: "command", powershell: true, timeout: 10, timeoutKey: "timeoutSec"},
		},
	},
}

var canonicalHermesEvents = []hermesCanonicalEventSpec{
	{
		event:      "pre_tool_call",
		command:    "stewardkit hooks guard --event PreToolUse --format hermes",
		failClosed: true,
		timeout:    10,
	},
	{
		event:      "post_tool_call",
		command:    "stewardkit hooks guard --event PostToolUse --format hermes",
		failClosed: false,
		timeout:    15,
	},
	{
		event:      "on_session_start",
		command:    "stewardkit hooks compact-reminder --event SessionStart --format hermes",
		failClosed: false,
		timeout:    10,
	},
	{
		event:      "subagent_stop",
		command:    "stewardkit hooks guard --event Stop --format hermes",
		failClosed: false,
		timeout:    10,
	},
}

var canonicalClineEvents = []string{
	GuardEventPreToolUse,
	GuardEventPostToolUse,
}

func buildCanonicalEventEntry(spec claudeCanonicalEventSpec) map[string]any {
	return map[string]any{
		"matcher": spec.matcher,
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": spec.command,
				"timeout": spec.timeout,
			},
		},
	}
}

func buildFlatEventEntry(spec flatCanonicalEventSpec) map[string]any {
	entry := make(map[string]any, 4)
	if spec.hookType != "" {
		entry["type"] = spec.hookType
	}
	field := spec.cmdField
	if field == "" {
		field = "command"
	}
	entry[field] = spec.command
	if spec.powershell {
		entry["powershell"] = spec.command
	}
	if spec.timeout > 0 && spec.timeoutKey != "" {
		entry[spec.timeoutKey] = spec.timeout
	}
	if spec.showOutput {
		entry["show_output"] = true
	}
	return entry
}

// CanonicalClaudeHooksConfig returns a fresh copy of StewardKit's canonical
// Claude Code `"hooks"` map matching `hooks/hooks.json` 1:1 across PreToolUse,
// PostToolUse, PreCompact, and SessionStart.
func CanonicalClaudeHooksConfig() map[string]any {
	hooksMap := make(map[string]any, len(canonicalClaudeEvents))
	for _, spec := range canonicalClaudeEvents {
		hooksMap[spec.event] = []any{buildCanonicalEventEntry(spec)}
	}
	return hooksMap
}

func canonicalAntigravityGuardEntry() map[string]any {
	return map[string]any{
		GuardEventPreToolUse: []any{
			map[string]any{
				"matcher": antigravityPreToolUseMatcher,
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": antigravityPreToolUseCommand,
						"timeout": 10,
					},
				},
			},
		},
		GuardEventSessionStart: []any{
			map[string]any{
				"type":    "command",
				"command": antigravitySessionStartCmd,
				"timeout": 10,
			},
		},
		GuardEventStop: []any{
			map[string]any{
				"type":    "command",
				"command": antigravityStopCommand,
				"timeout": 10,
			},
		},
	}
}

// CanonicalAntigravityHooksConfig returns a fresh copy of StewardKit's canonical
// Antigravity root `hooks.json` object matching `hooks.json` 1:1 across
// PreToolUse (grouped), SessionStart (flat), and Stop (flat).
func CanonicalAntigravityHooksConfig() map[string]any {
	return map[string]any{
		antigravityStewardkitHookName: canonicalAntigravityGuardEntry(),
	}
}

func validateHarnessCapability(raw string) (HarnessHookCapability, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		h = "claude"
	}
	capEntry, ok := LookupHarnessHookCapability(h)
	if !ok {
		return HarnessHookCapability{}, newHooksError(
			"unsupported harness %q for harness hooks (supported: %s)",
			prescreens.RedactSecretsInText(raw),
			strings.Join(SupportedHookHarnesses(), ", "),
		)
	}
	if capEntry.Status != HarnessHookSupported {
		return HarnessHookCapability{}, newHooksError(
			"harness %q (%s) does not support declarative StewardKit lifecycle hooks (%s): %s",
			prescreens.RedactSecretsInText(capEntry.ID),
			capEntry.DisplayName,
			capEntry.Status,
			capEntry.Rationale,
		)
	}
	return capEntry, nil
}

type resolvedHarnessTarget struct {
	baseDir  string
	segments []string
	fileName string // empty for directory targets (e.g. Cline scripts)
	dirPerm  os.FileMode
	filePerm os.FileMode
}

func (t resolvedHarnessTarget) relFilePath() string {
	parts := make([]string, 0, len(t.segments)+1)
	parts = append(parts, t.segments...)
	if t.fileName != "" {
		parts = append(parts, t.fileName)
	}
	return filepath.Join(parts...)
}

func (t resolvedHarnessTarget) expectedPath() string {
	parts := make([]string, 0, len(t.segments)+2)
	parts = append(parts, t.baseDir)
	parts = append(parts, t.segments...)
	if t.fileName != "" {
		parts = append(parts, t.fileName)
	}
	return filepath.Join(parts...)
}

func splitExistingRootAndSegments(rawDir string) (baseDir string, segments []string, err error) {
	if strings.ContainsRune(rawDir, 0) {
		return "", nil, newHooksError("invalid path containing NUL byte")
	}
	expanded, err := config.ExpandUser(rawDir)
	if err != nil {
		return "", nil, wrapHooksError(err, "unable to expand directory %q: %s", prescreens.RedactSecretsInText(rawDir), prescreens.RedactSecretsInText(err.Error()))
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(expanded); err != nil {
		return "", nil, wrapHooksError(err, "invalid directory path %q: %s", prescreens.RedactSecretsInText(rawDir), prescreens.RedactSecretsInText(err.Error()))
	}
	absDir, err := filepath.Abs(expanded)
	if err != nil {
		return "", nil, wrapHooksError(err, "unable to resolve directory %q: %s", prescreens.RedactSecretsInText(rawDir), prescreens.RedactSecretsInText(err.Error()))
	}

	var tail []string
	cur := filepath.Clean(absDir)
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if fsutil.IsInfoSymlinkOrJunction(info) || !info.IsDir() {
				return "", nil, newHooksError("path %q is a symlink or non-directory", prescreens.RedactSecretsInText(cur))
			}
			validated, verr := fsutil.ValidateDirPathNoSymlinkLeaf(cur)
			if verr != nil {
				return "", nil, wrapHooksError(verr, "invalid directory %q: %s", prescreens.RedactSecretsInText(cur), prescreens.RedactSecretsInText(verr.Error()))
			}
			slices.Reverse(tail)
			return validated, tail, nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", nil, wrapHooksError(lerr, "unable to stat %q: %s", prescreens.RedactSecretsInText(cur), prescreens.RedactSecretsInText(lerr.Error()))
		}
		parent := fsutil.RawParentDirOS(cur)
		if parent == "" || parent == cur {
			return "", nil, newHooksError("no existing ancestor directory found for %q", prescreens.RedactSecretsInText(rawDir))
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func resolveHarnessSettingsBase(repoRoot string, opts HarnessHookOptions) (baseDir string, dirPerm, filePerm os.FileMode, err error) {
	if opts.UserLevel {
		rawHome := strings.TrimSpace(opts.HomeDir)
		if rawHome == "" {
			var herr error
			rawHome, herr = os.UserHomeDir()
			if herr != nil {
				return "", 0, 0, wrapHooksError(herr, "unable to determine user home directory: %s", prescreens.RedactSecretsInText(herr.Error()))
			}
		}
		expandedHome, err := config.ExpandUser(rawHome)
		if err != nil {
			return "", 0, 0, wrapHooksError(err, "unable to expand home directory: %s", prescreens.RedactSecretsInText(err.Error()))
		}
		resolvedHome, err := fsutil.ValidateDirPathNoSymlinkLeaf(expandedHome)
		if err != nil {
			return "", 0, 0, wrapHooksError(err, "invalid home directory %q: %s", prescreens.RedactSecretsInText(rawHome), prescreens.RedactSecretsInText(err.Error()))
		}
		return resolvedHome, 0o700, 0o600, nil
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", 0, 0, wrapHooksError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ValidateDirPathNoSymlinkLeaf(expandedRepo)
	if err != nil {
		return "", 0, 0, wrapHooksError(err, "invalid repository root %q: %s", prescreens.RedactSecretsInText(repoRoot), prescreens.RedactSecretsInText(err.Error()))
	}
	return resolvedRepo, 0o755, 0o644, nil
}

func resolveHermesHomeOverride(homeResolved string, opts HarnessHookOptions) string {
	var raw string
	ambient := opts.Env == nil
	if opts.Env != nil {
		raw = strings.TrimSpace(opts.Env["HERMES_HOME"])
	} else {
		raw = strings.TrimSpace(os.Getenv("HERMES_HOME"))
	}
	if raw == "" || strings.ContainsRune(raw, 0) {
		return ""
	}
	isAbs := filepath.IsAbs(raw)
	if isWinPlatform(opts.Platform) {
		isAbs = fsutil.IsTrulyAbsoluteEnvPath(raw)
	}
	if !isAbs {
		return ""
	}
	if ambient && strings.TrimSpace(opts.HomeDir) != "" {
		// Mirror harnesses.ResolveSpecPaths custom-home containment rule so
		// sandboxed --home calls never escape into the host user's HERMES_HOME.
		if realHome, herr := os.UserHomeDir(); herr == nil && realHome != "" {
			if resolvedReal, rerr := fsutil.ResolveDirStrictCycles(realHome); rerr == nil {
				sameHome := filepath.Clean(resolvedReal) == filepath.Clean(homeResolved)
				if runtime.GOOS == "windows" {
					sameHome = strings.EqualFold(filepath.Clean(resolvedReal), filepath.Clean(homeResolved))
				}
				if !sameHome {
					resolvedCand, cerr := fsutil.ResolveDirStrictCycles(raw)
					if cerr != nil || !fsutil.IsWithinRoot(homeResolved, resolvedCand) {
						return ""
					}
				}
			}
		}
	}
	return raw
}

func resolveHarnessTarget(capEntry HarnessHookCapability, repoRoot string, opts HarnessHookOptions) (resolvedHarnessTarget, error) {
	customPath := strings.TrimSpace(opts.SettingsPath)
	if customPath != "" {
		if strings.ContainsRune(customPath, 0) {
			return resolvedHarnessTarget{}, newHooksError("invalid custom settings path containing NUL byte")
		}
		expanded, err := config.ExpandUser(customPath)
		if err != nil {
			return resolvedHarnessTarget{}, wrapHooksError(err, "unable to expand settings path %q: %s", prescreens.RedactSecretsInText(customPath), prescreens.RedactSecretsInText(err.Error()))
		}
		if err := fsutil.CheckSymlinksBeforeDotDot(expanded); err != nil {
			return resolvedHarnessTarget{}, wrapHooksError(err, "invalid settings path %q: %s", prescreens.RedactSecretsInText(customPath), prescreens.RedactSecretsInText(err.Error()))
		}
		if !filepath.IsAbs(expanded) && strings.TrimSpace(repoRoot) != "" {
			expanded = filepath.Join(repoRoot, expanded)
		}
		dirPerm, filePerm := os.FileMode(0o755), os.FileMode(0o644)
		if opts.UserLevel {
			dirPerm, filePerm = 0o700, 0o600
		}
		if capEntry.ConfigKind == "script" {
			baseDir, segments, err := splitExistingRootAndSegments(expanded)
			if err != nil {
				return resolvedHarnessTarget{}, err
			}
			return resolvedHarnessTarget{
				baseDir:  baseDir,
				segments: segments,
				dirPerm:  dirPerm,
				filePerm: dirPerm,
			}, nil
		}
		fileName := filepath.Base(expanded)
		if fileName == "" || fileName == "." || fileName == ".." {
			return resolvedHarnessTarget{}, newHooksError("invalid settings file path %q", prescreens.RedactSecretsInText(customPath))
		}
		parentDir := fsutil.RawParentDirOS(expanded)
		baseDir, segments, err := splitExistingRootAndSegments(parentDir)
		if err != nil {
			return resolvedHarnessTarget{}, err
		}
		return resolvedHarnessTarget{
			baseDir:  baseDir,
			segments: segments,
			fileName: fileName,
			dirPerm:  dirPerm,
			filePerm: filePerm,
		}, nil
	}

	if capEntry.ID == "copilot" && opts.UserLevel {
		return resolvedHarnessTarget{}, newHooksError(
			"GitHub Copilot hooks are repository-scoped under .github/hooks/*.json (no user-level settings path; omit --user or pass --file for a custom path)",
		)
	}

	baseDir, dirPerm, filePerm, err := resolveHarnessSettingsBase(repoRoot, opts)
	if err != nil {
		return resolvedHarnessTarget{}, err
	}

	if capEntry.ID == "hermes" && opts.UserLevel {
		if hermesHome := resolveHermesHomeOverride(baseDir, opts); hermesHome != "" {
			hBase, hSegs, herr := splitExistingRootAndSegments(hermesHome)
			if herr != nil {
				return resolvedHarnessTarget{}, herr
			}
			return resolvedHarnessTarget{
				baseDir:  hBase,
				segments: hSegs,
				fileName: "config.yaml",
				dirPerm:  dirPerm,
				filePerm: filePerm,
			}, nil
		}
	}

	rel := capEntry.RepoPathRel
	if opts.UserLevel {
		rel = capEntry.UserPathRel
	}
	if rel == "" {
		return resolvedHarnessTarget{}, newHooksError(
			"harness %q does not define a default settings path for user=%v (pass --file for a custom path)",
			prescreens.RedactSecretsInText(capEntry.ID),
			opts.UserLevel,
		)
	}
	parts := strings.Split(rel, "/")
	if capEntry.ConfigKind == "script" {
		return resolvedHarnessTarget{
			baseDir:  baseDir,
			segments: parts,
			dirPerm:  dirPerm,
			filePerm: dirPerm,
		}, nil
	}
	return resolvedHarnessTarget{
		baseDir:  baseDir,
		segments: parts[:len(parts)-1],
		fileName: parts[len(parts)-1],
		dirPerm:  dirPerm,
		filePerm: filePerm,
	}, nil
}

func readExistingHarnessRaw(
	target resolvedHarnessTarget,
	dirLabel, fileLabel string,
) (raw string, settingsPath string, exists bool, err error) {
	expectedPath := target.expectedPath()

	var dirRoot *os.Root
	var dirAbs string
	if len(target.segments) == 0 {
		dirRoot, err = fsutil.OpenVerifiedDirRoot(target.baseDir)
		dirAbs = target.baseDir
	} else {
		dirRoot, dirAbs, err = fsutil.OpenVerifiedSegmentsInRoot(target.baseDir, target.segments)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", expectedPath, false, nil
		}
		return "", expectedPath, false, wrapHooksError(
			err,
			"unable to open %s inside %q: %s",
			dirLabel,
			prescreens.RedactSecretsInText(target.baseDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	defer dirRoot.Close()

	fullPath := filepath.Join(dirAbs, target.fileName)
	content, readErr := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, target.fileName, fullPath, MaxHookSettingsBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return "", fullPath, false, nil
		}
		return "", fullPath, false, wrapHooksError(
			readErr,
			"unable to read %s %q: %s",
			fileLabel,
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}
	return content, fullPath, true, nil
}

func readExistingHarnessJSON(
	target resolvedHarnessTarget,
	dirLabel, fileLabel string,
) (doc map[string]any, settingsPath string, exists bool, err error) {
	raw, fullPath, exists, err := readExistingHarnessRaw(target, dirLabel, fileLabel)
	if err != nil || !exists {
		return nil, fullPath, exists, err
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, fullPath, true, nil
	}
	var parsed map[string]any
	if jerr := json.Unmarshal([]byte(trimmed), &parsed); jerr != nil {
		return nil, fullPath, true, wrapHooksError(
			jerr,
			"invalid JSON in %s %q: %s",
			fileLabel,
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if parsed == nil {
		return nil, fullPath, true, newHooksError("%s %q must be a JSON object", fileLabel, prescreens.RedactSecretsInText(fullPath))
	}
	return parsed, fullPath, true, nil
}

func writeHarnessTargetAtomic(target resolvedHarnessTarget, data []byte, dirLabel, fileLabel string) (string, error) {
	var dirAbs string
	if len(target.segments) == 0 {
		dirRoot, err := fsutil.OpenVerifiedDirRoot(target.baseDir)
		if err != nil {
			return "", wrapHooksError(
				err,
				"unable to open %s inside %q: %s",
				dirLabel,
				prescreens.RedactSecretsInText(target.baseDir),
				prescreens.RedactSecretsInText(err.Error()),
			)
		}
		_ = dirRoot.Close()
		dirAbs = target.baseDir
	} else {
		dirRoot, abs, err := fsutil.EnsureVerifiedSegmentsInRoot(target.baseDir, target.segments, target.dirPerm)
		if err != nil {
			return "", wrapHooksError(
				err,
				"unable to prepare %s inside %q: %s",
				dirLabel,
				prescreens.RedactSecretsInText(target.baseDir),
				prescreens.RedactSecretsInText(err.Error()),
			)
		}
		_ = dirRoot.Close()
		dirAbs = abs
	}

	fullPath := filepath.Join(dirAbs, target.fileName)
	if werr := fsutil.WriteFileAtomicInRoot(target.baseDir, target.relFilePath(), data, target.filePerm); werr != nil {
		return "", wrapHooksError(
			werr,
			"unable to write %s %q: %s",
			fileLabel,
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(werr.Error()),
		)
	}
	return fullPath, nil
}

func isStewardKitHookCommand(cmd string) bool {
	return strings.HasPrefix(strings.TrimSpace(cmd), stewardkitHookCmdPrefix)
}

func stripStewardKitEntriesFromEventList(existing []any) []any {
	out := make([]any, 0, len(existing)+1)
	for _, rawEntry := range existing {
		entryMap, ok := rawEntry.(map[string]any)
		if !ok {
			out = append(out, rawEntry)
			continue
		}
		hooksSlice, hasHooks := entryMap["hooks"].([]any)
		if !hasHooks {
			out = append(out, rawEntry)
			continue
		}
		keptHooks := make([]any, 0, len(hooksSlice))
		hadStewardKit := false
		for _, rawHook := range hooksSlice {
			hookMap, ok := rawHook.(map[string]any)
			if !ok {
				keptHooks = append(keptHooks, rawHook)
				continue
			}
			if cmdStr, ok := hookMap["command"].(string); ok && isStewardKitHookCommand(cmdStr) {
				hadStewardKit = true
				continue
			}
			keptHooks = append(keptHooks, rawHook)
		}
		if hadStewardKit {
			if len(keptHooks) == 0 {
				continue
			}
			cloned := make(map[string]any, len(entryMap))
			for k, v := range entryMap {
				cloned[k] = v
			}
			cloned["hooks"] = keptHooks
			out = append(out, cloned)
			continue
		}
		out = append(out, rawEntry)
	}
	return out
}

func stripStewardKitEntriesFromFlatEventList(existing []any, cmdField string) []any {
	out := make([]any, 0, len(existing)+1)
	for _, rawEntry := range existing {
		entryMap, ok := rawEntry.(map[string]any)
		if !ok {
			out = append(out, rawEntry)
			continue
		}
		if cmdField != "" {
			if cmdStr, ok := entryMap[cmdField].(string); ok && isStewardKitHookCommand(cmdStr) {
				continue
			}
		}
		if cmdStr, ok := entryMap["command"].(string); ok && isStewardKitHookCommand(cmdStr) {
			continue
		}
		out = append(out, rawEntry)
	}
	return out
}

func eventHasCanonicalSpec(existing []any, spec claudeCanonicalEventSpec) bool {
	for _, rawEntry := range existing {
		entryMap, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		matcher, _ := entryMap["matcher"].(string)
		if matcher != spec.matcher {
			continue
		}
		hooksSlice, ok := entryMap["hooks"].([]any)
		if !ok {
			continue
		}
		for _, rawHook := range hooksSlice {
			hookMap, ok := rawHook.(map[string]any)
			if !ok {
				continue
			}
			hookType, _ := hookMap["type"].(string)
			cmdStr, _ := hookMap["command"].(string)
			if hookType == "command" && strings.TrimSpace(cmdStr) == spec.command {
				return true
			}
		}
	}
	return false
}

func flatEventHasSpec(existing []any, spec flatCanonicalEventSpec) bool {
	field := spec.cmdField
	if field == "" {
		field = "command"
	}
	for _, rawEntry := range existing {
		m, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		if spec.hookType != "" {
			hookType, _ := m["type"].(string)
			if hookType != spec.hookType {
				continue
			}
		}
		cmdStr, _ := m[field].(string)
		if strings.TrimSpace(cmdStr) != spec.command {
			continue
		}
		if spec.powershell {
			psStr, _ := m["powershell"].(string)
			if strings.TrimSpace(psStr) != spec.command {
				continue
			}
		}
		return true
	}
	return false
}

func evaluateGroupedHooksDrift(settings map[string]any, specs []claudeCanonicalEventSpec, displayName string) (presentEvents []string, issues []string) {
	presentEvents = []string{}
	issues = []string{}
	rawHooks, ok := settings["hooks"]
	if !ok || rawHooks == nil {
		for _, spec := range specs {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
		}
		return presentEvents, issues
	}
	hooksMap, ok := rawHooks.(map[string]any)
	if !ok {
		return presentEvents, []string{fmt.Sprintf(`"hooks" field in %s settings must be a JSON object`, displayName)}
	}
	for _, spec := range specs {
		rawList, exists := hooksMap[spec.event]
		if !exists {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
			continue
		}
		list, ok := rawList.([]any)
		if !ok {
			issues = append(issues, fmt.Sprintf("hook entry for event %s is not a JSON array", spec.event))
			continue
		}
		if eventHasCanonicalSpec(list, spec) {
			presentEvents = append(presentEvents, spec.event)
		} else {
			issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s)", spec.event, spec.command))
		}
	}
	return presentEvents, issues
}

func evaluateFlatHooksDrift(settings map[string]any, profile flatHarnessProfile, displayName string) (presentEvents []string, issues []string) {
	presentEvents = []string{}
	issues = []string{}
	rawHooks, ok := settings["hooks"]
	if !ok || rawHooks == nil {
		for _, spec := range profile.events {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
		}
		return presentEvents, issues
	}
	hooksMap, ok := rawHooks.(map[string]any)
	if !ok {
		return presentEvents, []string{fmt.Sprintf(`"hooks" field in %s hooks config must be a JSON object`, displayName)}
	}
	for _, spec := range profile.events {
		rawList, exists := hooksMap[spec.event]
		if !exists {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
			continue
		}
		list, ok := rawList.([]any)
		if !ok {
			issues = append(issues, fmt.Sprintf("hook entry for event %s is not a JSON array", spec.event))
			continue
		}
		if flatEventHasSpec(list, spec) {
			presentEvents = append(presentEvents, spec.event)
		} else {
			issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s)", spec.event, spec.command))
		}
	}
	return presentEvents, issues
}

func marshalPrettyJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func installGroupedJSONHarnessHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
	specs []claudeCanonicalEventSpec,
) (*HarnessHookResult, error) {
	dirLabel := capEntry.DisplayName + " hooks directory"
	fileLabel := capEntry.DisplayName + " settings"
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, dirLabel, fileLabel)
	if err != nil {
		return nil, err
	}

	eventNames := make([]string, 0, len(specs))
	for _, spec := range specs {
		eventNames = append(eventNames, spec.event)
	}

	if exists {
		present, issues := evaluateGroupedHooksDrift(existing, specs, capEntry.DisplayName)
		if len(issues) == 0 && len(present) == len(specs) {
			return &HarnessHookResult{
				OK:           true,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: settingsPath,
				Action:       HarnessActionUpToDate,
				Events:       slices.Clone(eventNames),
				Issues:       []string{},
			}, nil
		}
	}

	settings := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		settings[k] = v
	}

	var hooksMap map[string]any
	if rawHooks, ok := settings["hooks"]; ok && rawHooks != nil {
		hm, ok := rawHooks.(map[string]any)
		if !ok {
			return nil, newHooksError(`existing "hooks" key in %q is not a JSON object`, prescreens.RedactSecretsInText(settingsPath))
		}
		hooksMap = make(map[string]any, len(hm)+len(specs))
		for k, v := range hm {
			hooksMap[k] = v
		}
	} else {
		hooksMap = make(map[string]any, len(specs))
	}

	for _, spec := range specs {
		var currentList []any
		if rawList, ok := hooksMap[spec.event]; ok && rawList != nil {
			lst, ok := rawList.([]any)
			if !ok {
				return nil, newHooksError(
					"existing hooks.%s in %q is not a JSON array",
					spec.event,
					prescreens.RedactSecretsInText(settingsPath),
				)
			}
			currentList = lst
		}
		cleaned := stripStewardKitEntriesFromEventList(currentList)
		cleaned = append(cleaned, buildCanonicalEventEntry(spec))
		hooksMap[spec.event] = cleaned
	}
	settings["hooks"] = hooksMap

	encoded, err := marshalPrettyJSONNoEscape(settings)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode %s settings JSON: %s", capEntry.DisplayName, prescreens.RedactSecretsInText(err.Error()))
	}

	fullPath, err := writeHarnessTargetAtomic(target, encoded, dirLabel, fileLabel)
	if err != nil {
		return nil, err
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: fullPath,
		Action:       HarnessActionInstalled,
		Events:       eventNames,
		Issues:       []string{},
	}, nil
}

func checkGroupedJSONHarnessHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
	specs []claudeCanonicalEventSpec,
) (*HarnessHookResult, error) {
	dirLabel := capEntry.DisplayName + " hooks directory"
	fileLabel := capEntry.DisplayName + " settings"
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, dirLabel, fileLabel)
	if err != nil {
		if exists {
			return &HarnessHookResult{
				OK:           false,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: settingsPath,
				Action:       HarnessActionDrifted,
				Events:       []string{},
				Issues:       []string{prescreens.RedactSecretsInText(err.Error())},
			}, nil
		}
		return nil, err
	}
	if !exists {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("%s settings file not found: %s", capEntry.DisplayName, prescreens.RedactSecretsInText(settingsPath))},
		}, nil
	}

	presentEvents, issues := evaluateGroupedHooksDrift(existing, specs, capEntry.DisplayName)
	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	return &HarnessHookResult{
		OK:           false,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: settingsPath,
		Action:       HarnessActionDrifted,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}

func installFlatJSONHarnessHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
	profile flatHarnessProfile,
) (*HarnessHookResult, error) {
	dirLabel := capEntry.DisplayName + " hooks directory"
	fileLabel := capEntry.DisplayName + " hooks config"
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, dirLabel, fileLabel)
	if err != nil {
		return nil, err
	}

	eventNames := make([]string, 0, len(profile.events))
	for _, spec := range profile.events {
		eventNames = append(eventNames, spec.event)
	}

	if exists {
		present, issues := evaluateFlatHooksDrift(existing, profile, capEntry.DisplayName)
		if len(issues) == 0 && len(present) == len(profile.events) {
			return &HarnessHookResult{
				OK:           true,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: settingsPath,
				Action:       HarnessActionUpToDate,
				Events:       slices.Clone(eventNames),
				Issues:       []string{},
			}, nil
		}
	}

	doc := make(map[string]any, len(existing)+2)
	for k, v := range existing {
		doc[k] = v
	}
	if profile.topVersion > 0 {
		if _, hasVer := doc["version"]; !hasVer {
			doc["version"] = profile.topVersion
		}
	}

	var hooksMap map[string]any
	if rawHooks, ok := doc["hooks"]; ok && rawHooks != nil {
		hm, ok := rawHooks.(map[string]any)
		if !ok {
			return nil, newHooksError(`existing "hooks" key in %q is not a JSON object`, prescreens.RedactSecretsInText(settingsPath))
		}
		hooksMap = make(map[string]any, len(hm)+len(profile.events))
		for k, v := range hm {
			hooksMap[k] = v
		}
	} else {
		hooksMap = make(map[string]any, len(profile.events))
	}

	for _, spec := range profile.events {
		var currentList []any
		if rawList, ok := hooksMap[spec.event]; ok && rawList != nil {
			lst, ok := rawList.([]any)
			if !ok {
				return nil, newHooksError(
					"existing hooks.%s in %q is not a JSON array",
					spec.event,
					prescreens.RedactSecretsInText(settingsPath),
				)
			}
			currentList = lst
		}
		cleaned := stripStewardKitEntriesFromFlatEventList(currentList, spec.cmdField)
		cleaned = append(cleaned, buildFlatEventEntry(spec))
		hooksMap[spec.event] = cleaned
	}
	doc["hooks"] = hooksMap

	encoded, err := marshalPrettyJSONNoEscape(doc)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode %s hooks JSON: %s", capEntry.DisplayName, prescreens.RedactSecretsInText(err.Error()))
	}

	fullPath, err := writeHarnessTargetAtomic(target, encoded, dirLabel, fileLabel)
	if err != nil {
		return nil, err
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: fullPath,
		Action:       HarnessActionInstalled,
		Events:       eventNames,
		Issues:       []string{},
	}, nil
}

func checkFlatJSONHarnessHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
	profile flatHarnessProfile,
) (*HarnessHookResult, error) {
	dirLabel := capEntry.DisplayName + " hooks directory"
	fileLabel := capEntry.DisplayName + " hooks config"
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, dirLabel, fileLabel)
	if err != nil {
		if exists {
			return &HarnessHookResult{
				OK:           false,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: settingsPath,
				Action:       HarnessActionDrifted,
				Events:       []string{},
				Issues:       []string{prescreens.RedactSecretsInText(err.Error())},
			}, nil
		}
		return nil, err
	}
	if !exists {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("%s hooks file not found: %s", capEntry.DisplayName, prescreens.RedactSecretsInText(settingsPath))},
		}, nil
	}

	presentEvents, issues := evaluateFlatHooksDrift(existing, profile, capEntry.DisplayName)
	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	return &HarnessHookResult{
		OK:           false,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: settingsPath,
		Action:       HarnessActionDrifted,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}

// InstallHarnessHooks merges StewardKit's canonical lifecycle hook entries into
// the selected coding harness configuration (13 supported harnesses across JSON,
// YAML, and executable wrapper scripts) while preserving all existing user
// settings, comments, and non-StewardKit hook entries verbatim. Rejects
// not_applicable harnesses and config.ModeExcluded fail-closed.
func InstallHarnessHooks(
	ctx context.Context,
	repoRoot string,
	opts HarnessHookOptions,
) (*HarnessHookResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	providedCfg := opts.Config
	if providedCfg == nil && strings.TrimSpace(repoRoot) == "" {
		providedCfg = defaultGlobalConfig()
	}
	ctx, cfg, err := prepareMutatingHookConfig(ctx, repoRoot, providedCfg, resolveOpts, true)
	if err != nil {
		return nil, err
	}

	capEntry, err := validateHarnessCapability(opts.Harness)
	if err != nil {
		return nil, err
	}

	target, err := resolveHarnessTarget(capEntry, repoRoot, opts)
	if err != nil {
		return nil, err
	}

	switch {
	case capEntry.ID == "antigravity":
		return installAntigravityHooks(cfg.Mode, target)
	case capEntry.ID == "hermes":
		return installHermesYAMLHooks(capEntry, cfg.Mode, target)
	case capEntry.ID == "cline":
		return installClineScriptHooks(capEntry, cfg.Mode, target)
	case groupedJSONHarnessSpecs[capEntry.ID] != nil:
		return installGroupedJSONHarnessHooks(capEntry, cfg.Mode, target, groupedJSONHarnessSpecs[capEntry.ID])
	default:
		if profile, ok := flatJSONHarnessProfiles[capEntry.ID]; ok {
			return installFlatJSONHarnessHooks(capEntry, cfg.Mode, target, profile)
		}
		return nil, newHooksError("no installer registered for harness %q", prescreens.RedactSecretsInText(capEntry.ID))
	}
}

// CheckHarnessHooks verifies that all required StewardKit lifecycle hook entries
// for the selected coding harness are present, valid, and up-to-date. Rejects
// not_applicable harnesses fail-closed and honors config.ModeExcluded cleanly.
func CheckHarnessHooks(
	ctx context.Context,
	repoRoot string,
	opts HarnessHookOptions,
) (*HarnessHookResult, error) {
	capEntry, err := validateHarnessCapability(opts.Harness)
	if err != nil {
		return nil, err
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	providedCfg := opts.Config
	if providedCfg == nil && strings.TrimSpace(repoRoot) == "" {
		providedCfg = defaultGlobalConfig()
	}
	ctx, cfg, excluded, err := prepareHookConfig(ctx, repoRoot, providedCfg, resolveOpts, true)
	if err != nil {
		return nil, err
	}
	if excluded {
		return &HarnessHookResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Harness: capEntry.ID,
			Action:  HarnessActionExcluded,
			Events:  []string{},
			Issues:  []string{},
		}, nil
	}

	target, err := resolveHarnessTarget(capEntry, repoRoot, opts)
	if err != nil {
		return nil, err
	}

	switch {
	case capEntry.ID == "antigravity":
		return checkAntigravityHooks(cfg.Mode, target)
	case capEntry.ID == "hermes":
		return checkHermesYAMLHooks(capEntry, cfg.Mode, target)
	case capEntry.ID == "cline":
		return checkClineScriptHooks(capEntry, cfg.Mode, target)
	case groupedJSONHarnessSpecs[capEntry.ID] != nil:
		return checkGroupedJSONHarnessHooks(capEntry, cfg.Mode, target, groupedJSONHarnessSpecs[capEntry.ID])
	default:
		if profile, ok := flatJSONHarnessProfiles[capEntry.ID]; ok {
			return checkFlatJSONHarnessHooks(capEntry, cfg.Mode, target, profile)
		}
		return nil, newHooksError("no checker registered for harness %q", prescreens.RedactSecretsInText(capEntry.ID))
	}
}

// --- Antigravity JSON Engine ---

func flatEventHasCommand(list []any, wantCmd string) bool {
	for _, rawEntry := range list {
		m, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		hookType, _ := m["type"].(string)
		cmdStr, _ := m["command"].(string)
		if hookType == "command" && strings.TrimSpace(cmdStr) == wantCmd {
			return true
		}
	}
	return false
}

func evaluateAntigravityHooksDrift(doc map[string]any) (presentEvents []string, issues []string) {
	presentEvents = []string{}
	issues = []string{}
	rawEntry, exists := doc[antigravityStewardkitHookName]
	if !exists || rawEntry == nil {
		return presentEvents, []string{
			fmt.Sprintf("missing %q hook group in Antigravity hooks.json", prescreens.RedactSecretsInText(antigravityStewardkitHookName)),
		}
	}
	guardMap, ok := rawEntry.(map[string]any)
	if !ok {
		return presentEvents, []string{
			fmt.Sprintf("%q entry in Antigravity hooks.json must be a JSON object", prescreens.RedactSecretsInText(antigravityStewardkitHookName)),
		}
	}

	preSpec := claudeCanonicalEventSpec{
		event:   GuardEventPreToolUse,
		matcher: antigravityPreToolUseMatcher,
		command: antigravityPreToolUseCommand,
		timeout: 10,
	}
	if preList, ok := guardMap[GuardEventPreToolUse].([]any); ok && eventHasCanonicalSpec(preList, preSpec) {
		presentEvents = append(presentEvents, GuardEventPreToolUse)
	} else {
		issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s)", GuardEventPreToolUse, antigravityPreToolUseCommand))
	}

	flatChecks := []struct {
		event string
		cmd   string
	}{
		{GuardEventSessionStart, antigravitySessionStartCmd},
		{GuardEventStop, antigravityStopCommand},
	}
	for _, fc := range flatChecks {
		if list, ok := guardMap[fc.event].([]any); ok && flatEventHasCommand(list, fc.cmd) {
			presentEvents = append(presentEvents, fc.event)
		} else {
			issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s)", fc.event, fc.cmd))
		}
	}
	return presentEvents, issues
}

func installAntigravityHooks(mode string, target resolvedHarnessTarget) (*HarnessHookResult, error) {
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, "Antigravity hooks directory", "Antigravity hooks")
	if err != nil {
		return nil, err
	}

	allEvents := []string{GuardEventPreToolUse, GuardEventSessionStart, GuardEventStop}
	if exists {
		present, issues := evaluateAntigravityHooksDrift(existing)
		if len(issues) == 0 && len(present) == len(allEvents) {
			return &HarnessHookResult{
				OK:           true,
				Mode:         mode,
				Harness:      "antigravity",
				SettingsPath: settingsPath,
				Action:       HarnessActionUpToDate,
				Events:       allEvents,
				Issues:       []string{},
			}, nil
		}
	}

	merged := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		merged[k] = v
	}
	merged[antigravityStewardkitHookName] = canonicalAntigravityGuardEntry()

	encoded, err := marshalPrettyJSONNoEscape(merged)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode Antigravity hooks JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	fullPath, err := writeHarnessTargetAtomic(target, encoded, "Antigravity hooks directory", "Antigravity hooks")
	if err != nil {
		return nil, err
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         mode,
		Harness:      "antigravity",
		SettingsPath: fullPath,
		Action:       HarnessActionInstalled,
		Events:       allEvents,
		Issues:       []string{},
	}, nil
}

func checkAntigravityHooks(mode string, target resolvedHarnessTarget) (*HarnessHookResult, error) {
	existing, settingsPath, exists, err := readExistingHarnessJSON(target, "Antigravity hooks directory", "Antigravity hooks")
	if err != nil {
		if exists {
			return &HarnessHookResult{
				OK:           false,
				Mode:         mode,
				Harness:      "antigravity",
				SettingsPath: settingsPath,
				Action:       HarnessActionDrifted,
				Events:       []string{},
				Issues:       []string{prescreens.RedactSecretsInText(err.Error())},
			}, nil
		}
		return nil, err
	}
	if !exists {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      "antigravity",
			SettingsPath: settingsPath,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("Antigravity hooks file not found: %s", prescreens.RedactSecretsInText(settingsPath))},
		}, nil
	}

	presentEvents, issues := evaluateAntigravityHooksDrift(existing)
	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         mode,
			Harness:      "antigravity",
			SettingsPath: settingsPath,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	return &HarnessHookResult{
		OK:           false,
		Mode:         mode,
		Harness:      "antigravity",
		SettingsPath: settingsPath,
		Action:       HarnessActionDrifted,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}

// --- Hermes YAML Engine (go.yaml.in/yaml/v4 surgical yaml.Node merge) ---

func findYAMLMapValue(m *yaml.Node, key string) (*yaml.Node, int) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, -1
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return m.Content[i+1], i + 1
		}
	}
	return nil, -1
}

func parseHermesYAMLDoc(raw, fullPath string) (*yaml.Node, *yaml.Node, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		rootMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{rootMap}}
		return doc, rootMap, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, nil, wrapHooksError(
			err,
			"invalid YAML in Hermes config %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		rootMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, HeadComment: doc.HeadComment, Content: []*yaml.Node{rootMap}}
		return &doc, rootMap, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
		return &doc, root, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil, newHooksError("Hermes config %q must be a YAML mapping", prescreens.RedactSecretsInText(fullPath))
	}
	return &doc, root, nil
}

func yamlItemCommand(item *yaml.Node) (string, bool) {
	if item == nil || item.Kind != yaml.MappingNode {
		return "", false
	}
	cmdNode, _ := findYAMLMapValue(item, "command")
	if cmdNode == nil || cmdNode.Kind != yaml.ScalarNode {
		return "", false
	}
	return strings.TrimSpace(cmdNode.Value), true
}

func hermesSeqHasSpec(seq *yaml.Node, spec hermesCanonicalEventSpec) bool {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range seq.Content {
		cmd, ok := yamlItemCommand(item)
		if !ok || cmd != spec.command {
			continue
		}
		if spec.failClosed {
			fcNode, _ := findYAMLMapValue(item, "fail_closed")
			if fcNode == nil || fcNode.Kind != yaml.ScalarNode || !strings.EqualFold(strings.TrimSpace(fcNode.Value), "true") {
				continue
			}
		}
		return true
	}
	return false
}

func evaluateHermesYAMLDrift(root *yaml.Node) (presentEvents []string, issues []string) {
	presentEvents = []string{}
	issues = []string{}
	hooksNode, _ := findYAMLMapValue(root, "hooks")
	if hooksNode == nil || (hooksNode.Kind == yaml.ScalarNode && hooksNode.Tag == "!!null") {
		for _, spec := range canonicalHermesEvents {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
		}
		return presentEvents, issues
	}
	if hooksNode.Kind != yaml.MappingNode {
		return presentEvents, []string{`"hooks" field in Hermes config must be a YAML mapping`}
	}
	for _, spec := range canonicalHermesEvents {
		evNode, _ := findYAMLMapValue(hooksNode, spec.event)
		if evNode == nil {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
			continue
		}
		if evNode.Kind != yaml.SequenceNode {
			issues = append(issues, fmt.Sprintf("hook entry for event %s is not a YAML sequence", spec.event))
			continue
		}
		if hermesSeqHasSpec(evNode, spec) {
			presentEvents = append(presentEvents, spec.event)
		} else {
			if spec.failClosed {
				issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s with fail_closed: true)", spec.event, spec.command))
			} else {
				issues = append(issues, fmt.Sprintf("event %s is missing canonical StewardKit command (%s)", spec.event, spec.command))
			}
		}
	}
	return presentEvents, issues
}

func buildHermesYAMLHookNode(spec hermesCanonicalEventSpec) *yaml.Node {
	content := []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "command"},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: spec.command},
	}
	if spec.failClosed {
		content = append(content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fail_closed"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"},
		)
	}
	if spec.timeout > 0 {
		content = append(content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "timeout"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprintf("%d", spec.timeout)},
		)
	}
	return &yaml.Node{
		Kind:    yaml.MappingNode,
		Tag:     "!!map",
		Content: content,
	}
}

func encodeYAMLNode(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func installHermesYAMLHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
) (*HarnessHookResult, error) {
	raw, settingsPath, exists, err := readExistingHarnessRaw(target, "Hermes config directory", "Hermes config")
	if err != nil {
		return nil, err
	}

	doc, root, err := parseHermesYAMLDoc(raw, settingsPath)
	if err != nil {
		return nil, err
	}

	eventNames := make([]string, 0, len(canonicalHermesEvents))
	for _, spec := range canonicalHermesEvents {
		eventNames = append(eventNames, spec.event)
	}

	if exists {
		present, issues := evaluateHermesYAMLDrift(root)
		if len(issues) == 0 && len(present) == len(canonicalHermesEvents) {
			return &HarnessHookResult{
				OK:           true,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: settingsPath,
				Action:       HarnessActionUpToDate,
				Events:       eventNames,
				Issues:       []string{},
			}, nil
		}
	}

	hooksNode, hooksIdx := findYAMLMapValue(root, "hooks")
	if hooksNode == nil {
		hooksNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "hooks"},
			hooksNode,
		)
	} else if hooksNode.Kind == yaml.ScalarNode && hooksNode.Tag == "!!null" {
		hooksNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content[hooksIdx] = hooksNode
	} else if hooksNode.Kind != yaml.MappingNode {
		return nil, newHooksError(`existing "hooks" key in %q is not a YAML mapping`, prescreens.RedactSecretsInText(settingsPath))
	}

	for _, spec := range canonicalHermesEvents {
		evNode, evIdx := findYAMLMapValue(hooksNode, spec.event)
		if evNode == nil {
			evNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			hooksNode.Content = append(hooksNode.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: spec.event},
				evNode,
			)
		} else if evNode.Kind == yaml.ScalarNode && evNode.Tag == "!!null" {
			evNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			hooksNode.Content[evIdx] = evNode
		} else if evNode.Kind != yaml.SequenceNode {
			return nil, newHooksError(
				"existing hooks.%s in %q is not a YAML sequence",
				spec.event,
				prescreens.RedactSecretsInText(settingsPath),
			)
		}

		kept := make([]*yaml.Node, 0, len(evNode.Content)+1)
		for _, item := range evNode.Content {
			if cmd, ok := yamlItemCommand(item); ok && isStewardKitHookCommand(cmd) {
				continue
			}
			kept = append(kept, item)
		}
		kept = append(kept, buildHermesYAMLHookNode(spec))
		evNode.Content = kept
	}

	encoded, err := encodeYAMLNode(doc)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode Hermes config YAML: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	fullPath, err := writeHarnessTargetAtomic(target, encoded, "Hermes config directory", "Hermes config")
	if err != nil {
		return nil, err
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: fullPath,
		Action:       HarnessActionInstalled,
		Events:       eventNames,
		Issues:       []string{},
	}, nil
}

func checkHermesYAMLHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
) (*HarnessHookResult, error) {
	raw, settingsPath, exists, err := readExistingHarnessRaw(target, "Hermes config directory", "Hermes config")
	if err != nil {
		return nil, err
	}
	if !exists {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("Hermes config file not found: %s", prescreens.RedactSecretsInText(settingsPath))},
		}, nil
	}

	_, root, parseErr := parseHermesYAMLDoc(raw, settingsPath)
	if parseErr != nil {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionDrifted,
			Events:       []string{},
			Issues:       []string{prescreens.RedactSecretsInText(parseErr.Error())},
		}, nil
	}

	presentEvents, issues := evaluateHermesYAMLDrift(root)
	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: settingsPath,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	return &HarnessHookResult{
		OK:           false,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: settingsPath,
		Action:       HarnessActionDrifted,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}

// --- Cline Executable Wrapper Script Engine ---

func clineCanonicalScript(event string) string {
	return fmt.Sprintf("#!/usr/bin/env bash\n%s\nexec stewardkit hooks guard --event %s --format cline\n", clineManagedHookSentinel, event)
}

func hasExactLine(content, want string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func openClineHooksDir(target resolvedHarnessTarget) (*os.Root, string, bool, error) {
	expectedDir := target.expectedPath()
	var dirRoot *os.Root
	var dirAbs string
	var err error
	if len(target.segments) == 0 {
		dirRoot, err = fsutil.OpenVerifiedDirRoot(target.baseDir)
		dirAbs = target.baseDir
	} else {
		dirRoot, dirAbs, err = fsutil.OpenVerifiedSegmentsInRoot(target.baseDir, target.segments)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, expectedDir, false, nil
		}
		return nil, expectedDir, false, wrapHooksError(
			err,
			"unable to open Cline hooks directory inside %q: %s",
			prescreens.RedactSecretsInText(target.baseDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	return dirRoot, dirAbs, true, nil
}

func installClineScriptHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
) (*HarnessHookResult, error) {
	scriptPerm := target.dirPerm
	if scriptPerm == 0 {
		scriptPerm = 0o755
	}

	// Pre-validate all existing scripts BEFORE mutating any file so we never
	// partially clobber or leave a half-installed directory.
	dirRoot, dirAbs, dirExists, err := openClineHooksDir(target)
	if err != nil {
		return nil, err
	}
	allUpToDate := dirExists
	if dirExists {
		defer dirRoot.Close()
		for _, ev := range canonicalClineEvents {
			scriptPath := filepath.Join(dirAbs, ev)
			info, lerr := dirRoot.Lstat(ev)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					allUpToDate = false
					continue
				}
				return nil, wrapHooksError(lerr, "unable to inspect Cline hook script %q: %s", prescreens.RedactSecretsInText(scriptPath), prescreens.RedactSecretsInText(lerr.Error()))
			}
			if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
				return nil, newHooksError("Cline hook script %q is a symlink or non-regular file", prescreens.RedactSecretsInText(scriptPath))
			}
			existing, rerr := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, ev, scriptPath, MaxHookSettingsBytes)
			if rerr != nil {
				return nil, wrapHooksError(rerr, "unable to read Cline hook script %q: %s", prescreens.RedactSecretsInText(scriptPath), prescreens.RedactSecretsInText(rerr.Error()))
			}
			if !hasExactLine(existing, clineManagedHookSentinel) {
				return nil, newHooksError(
					"refusing to overwrite unmanaged Cline hook script %q (missing %q sentinel)",
					prescreens.RedactSecretsInText(scriptPath),
					prescreens.RedactSecretsInText(clineManagedHookSentinel),
				)
			}
			want := clineCanonicalScript(ev)
			if existing != want || (runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0) {
				allUpToDate = false
			}
		}
		if allUpToDate {
			return &HarnessHookResult{
				OK:           true,
				Mode:         mode,
				Harness:      capEntry.ID,
				SettingsPath: dirAbs,
				Action:       HarnessActionUpToDate,
				Events:       slices.Clone(canonicalClineEvents),
				Issues:       []string{},
			}, nil
		}
	}

	var ensuredAbs string
	if len(target.segments) == 0 {
		r, oerr := fsutil.OpenVerifiedDirRoot(target.baseDir)
		if oerr != nil {
			return nil, wrapHooksError(oerr, "unable to open Cline hooks directory %q: %s", prescreens.RedactSecretsInText(target.baseDir), prescreens.RedactSecretsInText(oerr.Error()))
		}
		_ = r.Close()
		ensuredAbs = target.baseDir
	} else {
		r, abs, eerr := fsutil.EnsureVerifiedSegmentsInRoot(target.baseDir, target.segments, target.dirPerm)
		if eerr != nil {
			return nil, wrapHooksError(eerr, "unable to prepare Cline hooks directory inside %q: %s", prescreens.RedactSecretsInText(target.baseDir), prescreens.RedactSecretsInText(eerr.Error()))
		}
		_ = r.Close()
		ensuredAbs = abs
	}

	for _, ev := range canonicalClineEvents {
		scriptRel := filepath.Join(append(slices.Clone(target.segments), ev)...)
		scriptPath := filepath.Join(ensuredAbs, ev)
		if werr := fsutil.WriteFileAtomicInRoot(target.baseDir, scriptRel, []byte(clineCanonicalScript(ev)), scriptPerm); werr != nil {
			return nil, wrapHooksError(werr, "unable to write Cline hook script %q: %s", prescreens.RedactSecretsInText(scriptPath), prescreens.RedactSecretsInText(werr.Error()))
		}
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: ensuredAbs,
		Action:       HarnessActionInstalled,
		Events:       slices.Clone(canonicalClineEvents),
		Issues:       []string{},
	}, nil
}

func checkClineScriptHooks(
	capEntry HarnessHookCapability,
	mode string,
	target resolvedHarnessTarget,
) (*HarnessHookResult, error) {
	dirRoot, dirAbs, dirExists, err := openClineHooksDir(target)
	if err != nil {
		return nil, err
	}
	if !dirExists {
		return &HarnessHookResult{
			OK:           false,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: dirAbs,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("Cline hooks directory not found: %s", prescreens.RedactSecretsInText(dirAbs))},
		}, nil
	}
	defer dirRoot.Close()

	presentEvents := []string{}
	issues := []string{}
	missingCount := 0
	for _, ev := range canonicalClineEvents {
		scriptPath := filepath.Join(dirAbs, ev)
		info, lerr := dirRoot.Lstat(ev)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				missingCount++
				issues = append(issues, fmt.Sprintf("missing Cline hook script for event %s (%s)", ev, prescreens.RedactSecretsInText(scriptPath)))
				continue
			}
			return nil, wrapHooksError(lerr, "unable to inspect Cline hook script %q: %s", prescreens.RedactSecretsInText(scriptPath), prescreens.RedactSecretsInText(lerr.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
			return nil, newHooksError("Cline hook script %q is a symlink or non-regular file", prescreens.RedactSecretsInText(scriptPath))
		}
		content, rerr := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, ev, scriptPath, MaxHookSettingsBytes)
		if rerr != nil {
			return nil, wrapHooksError(rerr, "unable to read Cline hook script %q: %s", prescreens.RedactSecretsInText(scriptPath), prescreens.RedactSecretsInText(rerr.Error()))
		}
		wantCmd := fmt.Sprintf("exec stewardkit hooks guard --event %s --format cline", ev)
		evOK := true
		if !hasExactLine(content, clineManagedHookSentinel) {
			issues = append(issues, fmt.Sprintf("Cline hook script %s is missing managed sentinel (%s)", ev, clineManagedHookSentinel))
			evOK = false
		}
		if !hasExactLine(content, wantCmd) {
			issues = append(issues, fmt.Sprintf("Cline hook script %s is missing canonical StewardKit command (%s)", ev, wantCmd))
			evOK = false
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
			issues = append(issues, fmt.Sprintf("Cline hook script %s is not executable (%s)", ev, prescreens.RedactSecretsInText(scriptPath)))
			evOK = false
		}
		if evOK {
			presentEvents = append(presentEvents, ev)
		}
	}

	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         mode,
			Harness:      capEntry.ID,
			SettingsPath: dirAbs,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	action := HarnessActionDrifted
	if missingCount == len(canonicalClineEvents) {
		action = HarnessActionMissing
	}
	return &HarnessHookResult{
		OK:           false,
		Mode:         mode,
		Harness:      capEntry.ID,
		SettingsPath: dirAbs,
		Action:       action,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}
