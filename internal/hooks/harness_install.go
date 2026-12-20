package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	stewardkitHookCmdPrefix       = "stewardkit hooks "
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

var canonicalClaudeEvents = []claudeCanonicalEventSpec{
	{
		event:   GuardEventPreToolUse,
		matcher: "Write|Edit|MultiEdit|NotebookEdit|Bash|Agent|Task|invoke_subagent",
		command: "stewardkit hooks guard --event PreToolUse",
		timeout: 10,
	},
	{
		event:   GuardEventPostToolUse,
		matcher: "Write|Edit|MultiEdit|NotebookEdit|Agent|Task|invoke_subagent",
		command: "stewardkit hooks guard --event PostToolUse",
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

func validateHarnessName(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "claude", nil
	}
	if h != "claude" && h != "antigravity" {
		return "", newHooksError("unsupported harness %q for harness hooks (supported: claude, antigravity)", prescreens.RedactSecretsInText(raw))
	}
	return h, nil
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

func readExistingClaudeSettings(baseDir string) (settings map[string]any, settingsPath string, exists bool, err error) {
	expectedPath := filepath.Join(baseDir, ".claude", "settings.json")
	claudeRoot, claudeAbs, openErr := fsutil.OpenVerifiedSegmentsInRoot(baseDir, []string{".claude"})
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, expectedPath, false, nil
		}
		return nil, expectedPath, false, wrapHooksError(
			openErr,
			"unable to open .claude directory inside %q: %s",
			prescreens.RedactSecretsInText(baseDir),
			prescreens.RedactSecretsInText(openErr.Error()),
		)
	}
	defer claudeRoot.Close()

	fullPath := filepath.Join(claudeAbs, "settings.json")
	raw, readErr := fsutil.ReadRegularUTF8InOpenRoot(claudeRoot, "settings.json", fullPath, maxSettingsFileBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fullPath, false, nil
		}
		return nil, fullPath, false, wrapHooksError(
			readErr,
			"unable to read Claude settings %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, fullPath, true, nil
	}
	var parsed map[string]any
	if jerr := json.Unmarshal([]byte(trimmed), &parsed); jerr != nil {
		return nil, fullPath, true, wrapHooksError(
			jerr,
			"invalid JSON in Claude settings %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if parsed == nil {
		return nil, fullPath, true, newHooksError("Claude settings %q must be a JSON object", prescreens.RedactSecretsInText(fullPath))
	}
	return parsed, fullPath, true, nil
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

func evaluateClaudeHooksDrift(settings map[string]any) (presentEvents []string, issues []string) {
	presentEvents = []string{}
	issues = []string{}
	rawHooks, ok := settings["hooks"]
	if !ok || rawHooks == nil {
		for _, spec := range canonicalClaudeEvents {
			issues = append(issues, fmt.Sprintf("missing StewardKit hook for event %s", spec.event))
		}
		return presentEvents, issues
	}
	hooksMap, ok := rawHooks.(map[string]any)
	if !ok {
		return presentEvents, []string{`"hooks" field in Claude settings must be a JSON object`}
	}
	for _, spec := range canonicalClaudeEvents {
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

// InstallHarnessHooks merges StewardKit's canonical Claude Code hook entries
// into `<repoRoot>/.claude/settings.json` (or `<home>/.claude/settings.json`
// when opts.UserLevel is true) while preserving all existing user settings and
// non-StewardKit hook entries verbatim. Rejects config.ModeExcluded fail-closed.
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

	harness, err := validateHarnessName(opts.Harness)
	if err != nil {
		return nil, err
	}

	baseDir, dirPerm, filePerm, err := resolveHarnessSettingsBase(repoRoot, opts)
	if err != nil {
		return nil, err
	}

	if harness == "antigravity" {
		return installAntigravityHooks(cfg.Mode, baseDir, dirPerm, filePerm, opts.UserLevel)
	}

	existing, settingsPath, exists, err := readExistingClaudeSettings(baseDir)
	if err != nil {
		return nil, err
	}

	eventNames := make([]string, 0, len(canonicalClaudeEvents))
	for _, spec := range canonicalClaudeEvents {
		eventNames = append(eventNames, spec.event)
	}

	if exists {
		present, issues := evaluateClaudeHooksDrift(existing)
		if len(issues) == 0 && len(present) == len(canonicalClaudeEvents) {
			return &HarnessHookResult{
				OK:           true,
				Mode:         cfg.Mode,
				Harness:      harness,
				SettingsPath: settingsPath,
				Action:       HarnessActionUpToDate,
				Events:       slices.Clone(eventNames),
				Issues:       []string{},
			}, nil
		}
	}

	settings := make(map[string]any)
	for k, v := range existing {
		settings[k] = v
	}

	var hooksMap map[string]any
	if rawHooks, ok := settings["hooks"]; ok && rawHooks != nil {
		hm, ok := rawHooks.(map[string]any)
		if !ok {
			return nil, newHooksError(`existing "hooks" key in %q is not a JSON object`, prescreens.RedactSecretsInText(settingsPath))
		}
		hooksMap = make(map[string]any, len(hm)+len(canonicalClaudeEvents))
		for k, v := range hm {
			hooksMap[k] = v
		}
	} else {
		hooksMap = make(map[string]any, len(canonicalClaudeEvents))
	}

	for _, spec := range canonicalClaudeEvents {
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

	claudeRoot, claudeAbs, err := fsutil.EnsureVerifiedSegmentsInRoot(baseDir, []string{".claude"}, dirPerm)
	if err != nil {
		return nil, wrapHooksError(
			err,
			"unable to prepare .claude directory inside %q: %s",
			prescreens.RedactSecretsInText(baseDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	_ = claudeRoot.Close()

	encoded, err := marshalPrettyJSONNoEscape(settings)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode Claude settings JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	if werr := fsutil.WriteFileAtomicInRoot(baseDir, ".claude/settings.json", encoded, filePerm); werr != nil {
		return nil, wrapHooksError(
			werr,
			"unable to write Claude settings %q: %s",
			prescreens.RedactSecretsInText(filepath.Join(claudeAbs, "settings.json")),
			prescreens.RedactSecretsInText(werr.Error()),
		)
	}

	return &HarnessHookResult{
		OK:           true,
		Mode:         cfg.Mode,
		Harness:      harness,
		SettingsPath: filepath.Join(claudeAbs, "settings.json"),
		Action:       HarnessActionInstalled,
		Events:       eventNames,
		Issues:       []string{},
	}, nil
}

// CheckHarnessHooks verifies that all four required StewardKit Claude Code
// hook events (PreToolUse, PostToolUse, PreCompact, SessionStart) are present
// and up-to-date in `.claude/settings.json`. Honors config.ModeExcluded cleanly.
func CheckHarnessHooks(
	ctx context.Context,
	repoRoot string,
	opts HarnessHookOptions,
) (*HarnessHookResult, error) {
	harness, err := validateHarnessName(opts.Harness)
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
			Harness: harness,
			Action:  HarnessActionExcluded,
			Events:  []string{},
			Issues:  []string{},
		}, nil
	}

	baseDir, _, _, err := resolveHarnessSettingsBase(repoRoot, opts)
	if err != nil {
		return nil, err
	}

	if harness == "antigravity" {
		return checkAntigravityHooks(cfg.Mode, baseDir, opts.UserLevel)
	}

	existing, settingsPath, exists, err := readExistingClaudeSettings(baseDir)
	if err != nil {
		if exists {
			return &HarnessHookResult{
				OK:           false,
				Mode:         cfg.Mode,
				Harness:      harness,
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
			Mode:         cfg.Mode,
			Harness:      harness,
			SettingsPath: settingsPath,
			Action:       HarnessActionMissing,
			Events:       []string{},
			Issues:       []string{fmt.Sprintf("Claude Code settings file not found: %s", prescreens.RedactSecretsInText(settingsPath))},
		}, nil
	}

	presentEvents, issues := evaluateClaudeHooksDrift(existing)
	if len(issues) == 0 {
		return &HarnessHookResult{
			OK:           true,
			Mode:         cfg.Mode,
			Harness:      harness,
			SettingsPath: settingsPath,
			Action:       HarnessActionUpToDate,
			Events:       presentEvents,
			Issues:       []string{},
		}, nil
	}

	return &HarnessHookResult{
		OK:           false,
		Mode:         cfg.Mode,
		Harness:      harness,
		SettingsPath: settingsPath,
		Action:       HarnessActionDrifted,
		Events:       presentEvents,
		Issues:       issues,
	}, nil
}

func antigravityHooksTargetSegments(userLevel bool) ([]string, string) {
	if userLevel {
		return []string{".gemini", "config"}, ".gemini/config/hooks.json"
	}
	return []string{".agents"}, ".agents/hooks.json"
}

func readExistingAntigravityHooks(baseDir string, userLevel bool) (hooksDoc map[string]any, settingsPath string, exists bool, err error) {
	segments, relFile := antigravityHooksTargetSegments(userLevel)
	expectedPath := filepath.Join(baseDir, filepath.FromSlash(relFile))
	dirRoot, dirAbs, openErr := fsutil.OpenVerifiedSegmentsInRoot(baseDir, segments)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, expectedPath, false, nil
		}
		return nil, expectedPath, false, wrapHooksError(
			openErr,
			"unable to open Antigravity hooks directory inside %q: %s",
			prescreens.RedactSecretsInText(baseDir),
			prescreens.RedactSecretsInText(openErr.Error()),
		)
	}
	defer dirRoot.Close()

	fullPath := filepath.Join(dirAbs, "hooks.json")
	raw, readErr := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, "hooks.json", fullPath, maxSettingsFileBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fullPath, false, nil
		}
		return nil, fullPath, false, wrapHooksError(
			readErr,
			"unable to read Antigravity hooks %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, fullPath, true, nil
	}
	var parsed map[string]any
	if jerr := json.Unmarshal([]byte(trimmed), &parsed); jerr != nil {
		return nil, fullPath, true, wrapHooksError(
			jerr,
			"invalid JSON in Antigravity hooks %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if parsed == nil {
		return nil, fullPath, true, newHooksError("Antigravity hooks %q must be a JSON object", prescreens.RedactSecretsInText(fullPath))
	}
	return parsed, fullPath, true, nil
}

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

func installAntigravityHooks(mode, baseDir string, dirPerm, filePerm os.FileMode, userLevel bool) (*HarnessHookResult, error) {
	existing, settingsPath, exists, err := readExistingAntigravityHooks(baseDir, userLevel)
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

	segments, relFile := antigravityHooksTargetSegments(userLevel)
	dirRoot, dirAbs, err := fsutil.EnsureVerifiedSegmentsInRoot(baseDir, segments, dirPerm)
	if err != nil {
		return nil, wrapHooksError(
			err,
			"unable to prepare Antigravity hooks directory inside %q: %s",
			prescreens.RedactSecretsInText(baseDir),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	_ = dirRoot.Close()

	encoded, err := marshalPrettyJSONNoEscape(merged)
	if err != nil {
		return nil, wrapHooksError(err, "unable to encode Antigravity hooks JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	fullPath := filepath.Join(dirAbs, "hooks.json")
	if werr := fsutil.WriteFileAtomicInRoot(baseDir, relFile, encoded, filePerm); werr != nil {
		return nil, wrapHooksError(
			werr,
			"unable to write Antigravity hooks %q: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(werr.Error()),
		)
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

func checkAntigravityHooks(mode, baseDir string, userLevel bool) (*HarnessHookResult, error) {
	existing, settingsPath, exists, err := readExistingAntigravityHooks(baseDir, userLevel)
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
