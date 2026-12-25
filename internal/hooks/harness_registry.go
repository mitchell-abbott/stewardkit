package hooks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// HarnessHookStatus indicates whether a canonical coding harness supports
// declarative lifecycle hooks managed by StewardKit.
type HarnessHookStatus string

const (
	// HarnessHookSupported indicates the harness has a native declarative hook
	// surface managed by `stewardkit hooks harness {install,check}`.
	HarnessHookSupported HarnessHookStatus = "supported"

	// HarnessHookNotApplicable indicates the harness has no standalone
	// declarative shell-command hook configuration file.
	HarnessHookNotApplicable HarnessHookStatus = "not_applicable"
)

// HarnessHookCapability declares the lifecycle-hook capability metadata for a
// single canonical coding harness from internal/harnesses.
type HarnessHookCapability struct {
	ID          string            `json:"id"`
	DisplayName string            `json:"display_name"`
	Status      HarnessHookStatus `json:"status"`
	WireFormat  string            `json:"wire_format,omitempty"`
	ConfigKind  string            `json:"config_kind,omitempty"`
	RepoPathRel string            `json:"repo_path_rel,omitempty"`
	UserPathRel string            `json:"user_path_rel,omitempty"`
	Events      []string          `json:"events"`
	Rationale   string            `json:"rationale,omitempty"`
}

// RedactedCopy returns a deep, non-mutating copy of HarnessHookCapability with
// a guaranteed non-nil Events slice and defense-in-depth secret redaction.
func (c *HarnessHookCapability) RedactedCopy() HarnessHookCapability {
	if c == nil {
		return HarnessHookCapability{
			Events: []string{},
		}
	}
	return HarnessHookCapability{
		ID:          prescreens.RedactSecretsInText(c.ID),
		DisplayName: prescreens.RedactSecretsInText(c.DisplayName),
		Status:      HarnessHookStatus(prescreens.RedactSecretsInText(string(c.Status))),
		WireFormat:  prescreens.RedactSecretsInText(c.WireFormat),
		ConfigKind:  prescreens.RedactSecretsInText(c.ConfigKind),
		RepoPathRel: prescreens.RedactSecretsInText(c.RepoPathRel),
		UserPathRel: prescreens.RedactSecretsInText(c.UserPathRel),
		Events:      prescreens.RedactStringSlice(c.Events),
		Rationale:   prescreens.RedactSecretsInText(c.Rationale),
	}
}

// MarshalJSON serializes HarnessHookCapability with SetEscapeHTML(false),
// guaranteed non-nil arrays, and defense-in-depth secret redaction.
func (c HarnessHookCapability) MarshalJSON() ([]byte, error) {
	type harnessHookCapabilityAlias HarnessHookCapability
	return prescreens.MarshalJSONNoEscape(harnessHookCapabilityAlias(c.RedactedCopy()))
}

// HarnessHookListResult is returned by ListHarnessHooks.
type HarnessHookListResult struct {
	OK                 bool                    `json:"ok"`
	Total              int                     `json:"total"`
	SupportedCount     int                     `json:"supported_count"`
	NotApplicableCount int                     `json:"not_applicable_count"`
	Harnesses          []HarnessHookCapability `json:"harnesses"`
}

// RedactedCopy returns a deep, non-mutating copy of HarnessHookListResult with
// a guaranteed non-nil Harnesses slice and defense-in-depth secret redaction.
func (r *HarnessHookListResult) RedactedCopy() HarnessHookListResult {
	if r == nil {
		return HarnessHookListResult{
			Harnesses: []HarnessHookCapability{},
		}
	}
	items := make([]HarnessHookCapability, len(r.Harnesses))
	for i := range r.Harnesses {
		items[i] = r.Harnesses[i].RedactedCopy()
	}
	return HarnessHookListResult{
		OK:                 r.OK,
		Total:              r.Total,
		SupportedCount:     r.SupportedCount,
		NotApplicableCount: r.NotApplicableCount,
		Harnesses:          items,
	}
}

// MarshalJSON serializes HarnessHookListResult with SetEscapeHTML(false),
// guaranteed non-nil arrays, and defense-in-depth secret redaction.
func (r HarnessHookListResult) MarshalJSON() ([]byte, error) {
	type harnessHookListResultAlias HarnessHookListResult
	return prescreens.MarshalJSONNoEscape(harnessHookListResultAlias(r.RedactedCopy()))
}

var harnessHookCapabilitiesByID = map[string]HarnessHookCapability{
	"antigravity": {
		ID:          "antigravity",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatAntigravity,
		ConfigKind:  "json",
		RepoPathRel: ".agents/hooks.json",
		UserPathRel: ".gemini/config/hooks.json",
		Events:      []string{"PreToolUse", "SessionStart", "Stop"},
	},
	"claude": {
		ID:          "claude",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatClaude,
		ConfigKind:  "json",
		RepoPathRel: ".claude/settings.json",
		UserPathRel: ".claude/settings.json",
		Events:      []string{"PreToolUse", "PostToolUse", "PreCompact", "SessionStart"},
	},
	"codex": {
		ID:          "codex",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatCodex,
		ConfigKind:  "json",
		RepoPathRel: ".codex/hooks.json",
		UserPathRel: ".codex/hooks.json",
		Events:      []string{"PreToolUse", "PostToolUse", "SessionStart", "Stop"},
	},
	"copilot": {
		ID:          "copilot",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatCopilot,
		ConfigKind:  "json",
		RepoPathRel: ".github/hooks/stewardkit.json",
		UserPathRel: "",
		Events:      []string{"preToolUse", "postToolUse", "sessionStart", "agentStop", "subagentStop"},
	},
	"junie": {
		ID:          "junie",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatJunie,
		ConfigKind:  "json",
		RepoPathRel: ".junie/config.json",
		UserPathRel: ".junie/config.json",
		Events:      []string{"PreToolUse", "PostToolUse", "Stop"},
	},
	"opencode": {
		ID:        "opencode",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "TypeScript/JS plugin API only (.opencode/plugin/*.ts); no declarative shell-command hook config.",
	},
	"pi": {
		ID:        "pi",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "TypeScript extension API only (.pi/extensions/*.ts / ~/.pi/agent/extensions/); no declarative shell-command hook config.",
	},
	"qwen": {
		ID:          "qwen",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatQwen,
		ConfigKind:  "json",
		RepoPathRel: ".qwen/settings.json",
		UserPathRel: ".qwen/settings.json",
		Events:      []string{"PreToolUse", "PostToolUse", "PreCompact", "SessionStart", "Stop"},
	},
	"deepseek": {
		ID:        "deepseek",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "Requires @deepseek-ai/dsh-hooks-claude-code compatibility bridge (install --harness claude) or native Cordis TS plugins.",
	},
	"goose": {
		ID:        "goose",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "Hooks live inside extension manifests (hooks/hooks.json), not a standalone repo/user settings file.",
	},
	"hermes": {
		ID:          "hermes",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatHermes,
		ConfigKind:  "yaml",
		RepoPathRel: ".hermes/config.yaml",
		UserPathRel: ".hermes/config.yaml",
		Events:      []string{"pre_tool_call", "post_tool_call", "on_session_start", "subagent_stop"},
	},
	"cursor": {
		ID:          "cursor",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatCursor,
		ConfigKind:  "json",
		RepoPathRel: ".cursor/hooks.json",
		UserPathRel: ".cursor/hooks.json",
		Events:      []string{"beforeShellExecution", "beforeMCPExecution", "afterFileEdit", "stop"},
	},
	"windsurf": {
		ID:          "windsurf",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatWindsurf,
		ConfigKind:  "json",
		RepoPathRel: ".windsurf/hooks.json",
		UserPathRel: ".codeium/windsurf/hooks.json",
		Events:      []string{"pre_run_command", "pre_write_code", "post_write_code", "pre_mcp_tool_use", "post_cascade_response"},
	},
	"gemini": {
		ID:          "gemini",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatGemini,
		ConfigKind:  "json",
		RepoPathRel: ".gemini/settings.json",
		UserPathRel: ".gemini/settings.json",
		Events:      []string{"BeforeTool", "AfterTool", "PreCompress", "SessionStart"},
	},
	"cline": {
		ID:          "cline",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatCline,
		ConfigKind:  "script",
		RepoPathRel: ".clinerules/hooks",
		UserPathRel: "Documents/Cline/Hooks",
		Events:      []string{"PreToolUse", "PostToolUse"},
	},
	"roo": {
		ID:        "roo",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "No native upstream PreToolUse/PostToolUse lifecycle hook system yet (static auto-approval and denied commands only).",
	},
	"amp": {
		ID:        "amp",
		Status:    HarnessHookNotApplicable,
		Events:    []string{},
		Rationale: "Static amp.permissions glob rules and TypeScript plugins (.amp/plugins/*.ts); no declarative shell-command hook config.",
	},
	"kiro": {
		ID:          "kiro",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatKiro,
		ConfigKind:  "json",
		RepoPathRel: ".kiro/hooks/stewardkit.json",
		UserPathRel: ".kiro/hooks/stewardkit.json",
		Events:      []string{"PreToolUse", "PostToolUse"},
	},
	"factory": {
		ID:          "factory",
		Status:      HarnessHookSupported,
		WireFormat:  HookFormatFactory,
		ConfigKind:  "json",
		RepoPathRel: ".factory/settings.json",
		UserPathRel: ".factory/settings.json",
		Events:      []string{"PreToolUse", "PostToolUse", "PreCompact", "SessionStart", "Stop"},
	},
}

var (
	canonicalHarnessHookRegistry []HarnessHookCapability
	canonicalHarnessHookIndex    map[string]HarnessHookCapability
	supportedHookHarnessIDs      []string
	supportedHookFormatNames     []string
	supportedHookFormatSet       map[string]bool
)

func init() {
	specs := harnesses.AllSpecs()
	canonicalHarnessHookRegistry = make([]HarnessHookCapability, 0, len(specs))
	canonicalHarnessHookIndex = make(map[string]HarnessHookCapability, len(specs))
	supportedHookHarnessIDs = make([]string, 0, len(specs))
	supportedHookFormatNames = make([]string, 0, len(specs))
	supportedHookFormatSet = make(map[string]bool, len(specs))

	for _, spec := range specs {
		capEntry, ok := harnessHookCapabilitiesByID[spec.ID]
		if !ok {
			panic(fmt.Sprintf("internal/hooks: missing hook capability entry for canonical harness %q", prescreens.RedactSecretsInText(spec.ID)))
		}
		capEntry.ID = spec.ID
		capEntry.DisplayName = spec.DisplayName
		if capEntry.Events == nil {
			capEntry.Events = []string{}
		}
		canonicalHarnessHookRegistry = append(canonicalHarnessHookRegistry, capEntry)
		canonicalHarnessHookIndex[spec.ID] = capEntry
		if capEntry.Status == HarnessHookSupported {
			supportedHookHarnessIDs = append(supportedHookHarnessIDs, spec.ID)
			if capEntry.WireFormat != "" && !supportedHookFormatSet[capEntry.WireFormat] {
				supportedHookFormatSet[capEntry.WireFormat] = true
				supportedHookFormatNames = append(supportedHookFormatNames, capEntry.WireFormat)
			}
		}
	}
}

func cloneHarnessHookCapability(c HarnessHookCapability) HarnessHookCapability {
	if c.Events == nil {
		c.Events = []string{}
	} else {
		c.Events = slices.Clone(c.Events)
	}
	return c
}

// HarnessHookRegistry returns defensive copies of all 19 canonical harness
// hook capability entries in exact harnesses.CanonicalIDs() order.
func HarnessHookRegistry() []HarnessHookCapability {
	out := make([]HarnessHookCapability, len(canonicalHarnessHookRegistry))
	for i, entry := range canonicalHarnessHookRegistry {
		out[i] = cloneHarnessHookCapability(entry)
	}
	return out
}

// LookupHarnessHookCapability returns a defensive copy of the hook capability
// entry for the given harness ID (case-insensitive, trimmed).
func LookupHarnessHookCapability(id string) (HarnessHookCapability, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	entry, ok := canonicalHarnessHookIndex[norm]
	if !ok {
		return HarnessHookCapability{}, false
	}
	return cloneHarnessHookCapability(entry), true
}

// ListHarnessHooks returns a structured summary of all 19 canonical harnesses
// and their lifecycle hook capabilities.
func ListHarnessHooks() HarnessHookListResult {
	entries := HarnessHookRegistry()
	supported := 0
	notApplicable := 0
	for _, e := range entries {
		if e.Status == HarnessHookSupported {
			supported++
		} else {
			notApplicable++
		}
	}
	return HarnessHookListResult{
		OK:                 true,
		Total:              len(entries),
		SupportedCount:     supported,
		NotApplicableCount: notApplicable,
		Harnesses:          entries,
	}
}

// SupportedHookHarnesses returns a defensive copy of the 13 supported
// hook-capable harness IDs in canonical order.
func SupportedHookHarnesses() []string {
	return slices.Clone(supportedHookHarnessIDs)
}

// SupportedHookFormats returns a defensive copy of the 13 supported guard and
// compact-reminder wire format names in canonical order.
func SupportedHookFormats() []string {
	return slices.Clone(supportedHookFormatNames)
}

var subagentSpawnPreToolEventPriority = []string{
	"PreToolUse",
	"BeforeTool",
	"preToolUse",
	"pre_tool_call",
}

// SubagentSpawnPreToolEvent returns the canonical pre-tool hook event name used
// to observe subagent/swarm spawns for capEntry, derived strictly from the
// 19-harness HarnessHookRegistry(). Returns "" for non-subagent-spawn harnesses
// (cursor, windsurf) and not_applicable harnesses.
func SubagentSpawnPreToolEvent(capEntry HarnessHookCapability) string {
	if capEntry.Status != HarnessHookSupported || len(capEntry.Events) == 0 {
		return ""
	}
	for _, want := range subagentSpawnPreToolEventPriority {
		if slices.Contains(capEntry.Events, want) {
			return want
		}
	}
	return ""
}
