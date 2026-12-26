package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const stopActiveFreezeReason = "Active StewardKit sweep freeze lockfile is still set; release it with 'stewardkit sweep-prep --unfreeze' once read-only reviews finish."

// Unexported strict protojson wire structs for Antigravity lifecycle hooks.
// Kept unexported so unknown keys can never leak onto strict protojson stdout.
type antigravityPreToolUseOutput struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type antigravityStopOutput struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type antigravitySystemMessagePayload struct {
	SystemMessage string `json:"systemMessage"`
}

type antigravityInjectStep struct {
	SystemMessage *antigravitySystemMessagePayload `json:"systemMessage,omitempty"`
}

type antigravitySessionStartOutput struct {
	InjectSteps []antigravityInjectStep `json:"injectSteps,omitempty"`
}

type antigravityToolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type antigravityStdinPayload struct {
	HookEventName      string               `json:"hookEventName"`
	ToolCall           *antigravityToolCall `json:"toolCall"`
	Cwd                string               `json:"cwd"`
	WorkspacePaths     []string             `json:"workspacePaths"`
	ConversationID     string               `json:"conversationId"`
	TerminationReason  string               `json:"terminationReason"`
	ContinuationActive bool                 `json:"continuationActive"`
	FullyIdle          *bool                `json:"fullyIdle"`
	SnakeEvent         string               `json:"hook_event_name"`
	SnakeTool          string               `json:"tool_name"`
	SnakeInput         map[string]any       `json:"tool_input"`
	ToolResponse       any                  `json:"tool_response"`
	AgentType          string               `json:"agent_type"`
	SessionID          string               `json:"session_id"`
}

type cursorStdinPayload struct {
	HookEventName      string         `json:"hook_event_name"`
	Event              string         `json:"event"`
	Command            string         `json:"command"`
	FilePath           string         `json:"file_path"`
	Edits              []any          `json:"edits"`
	ToolName           string         `json:"tool_name"`
	ToolInput          map[string]any `json:"tool_input"`
	ToolResponse       any            `json:"tool_response"`
	Cwd                string         `json:"cwd"`
	WorkspaceRoots     []string       `json:"workspace_roots"`
	ConversationID     string         `json:"conversation_id"`
	SessionID          string         `json:"session_id"`
	AgentType          string         `json:"agent_type"`
	ContinuationActive bool           `json:"continuation_active"`
	StopHookActive     bool           `json:"stop_hook_active"`
}

type windsurfStdinPayload struct {
	AgentActionName    string         `json:"agent_action_name"`
	HookEventName      string         `json:"hook_event_name"`
	TrajectoryID       string         `json:"trajectory_id"`
	ExecutionID        string         `json:"execution_id"`
	Cwd                string         `json:"cwd"`
	WorkspacePaths     []string       `json:"workspace_paths"`
	ToolInfo           map[string]any `json:"tool_info"`
	ToolName           string         `json:"tool_name"`
	ToolInput          map[string]any `json:"tool_input"`
	ToolResponse       any            `json:"tool_response"`
	AgentType          string         `json:"agent_type"`
	ContinuationActive bool           `json:"continuation_active"`
	StopHookActive     bool           `json:"stop_hook_active"`
}

type copilotStdinPayload struct {
	HookEventName      string          `json:"hookEventName"`
	SnakeEvent         string          `json:"hook_event_name"`
	Event              string          `json:"event"`
	ToolName           string          `json:"toolName"`
	SnakeTool          string          `json:"tool_name"`
	ToolArgs           json.RawMessage `json:"toolArgs"`
	SnakeInput         map[string]any  `json:"tool_input"`
	ToolResult         any             `json:"toolResult"`
	ToolResponse       any             `json:"tool_response"`
	Cwd                string          `json:"cwd"`
	SessionID          string          `json:"sessionId"`
	SnakeSessionID     string          `json:"session_id"`
	AgentType          string          `json:"agentType"`
	SnakeAgentType     string          `json:"agent_type"`
	ContinuationActive bool            `json:"continuation_active"`
	StopHookActive     bool            `json:"stop_hook_active"`
}

type clineToolEnvelope struct {
	ToolName   string          `json:"toolName"`
	Name       string          `json:"name"`
	Parameters json.RawMessage `json:"parameters"`
	Args       json.RawMessage `json:"args"`
	Arguments  json.RawMessage `json:"arguments"`
	Input      json.RawMessage `json:"input"`
	Result     any             `json:"result"`
	Response   any             `json:"response"`
}

type clineStdinPayload struct {
	HookName           string             `json:"hookName"`
	HookEventName      string             `json:"hook_event_name"`
	ClineVersion       string             `json:"clineVersion"`
	TaskID             string             `json:"taskId"`
	Cwd                string             `json:"cwd"`
	WorkspaceRoots     []string           `json:"workspaceRoots"`
	PreToolUse         *clineToolEnvelope `json:"preToolUse"`
	PostToolUse        *clineToolEnvelope `json:"postToolUse"`
	ToolCall           *clineToolEnvelope `json:"tool_call"`
	ToolName           string             `json:"tool_name"`
	ToolInput          map[string]any     `json:"tool_input"`
	ToolResponse       any                `json:"tool_response"`
	AgentType          string             `json:"agent_type"`
	ContinuationActive bool               `json:"continuation_active"`
}

type hermesStdinPayload struct {
	Event              string          `json:"event"`
	HookEventName      string          `json:"hook_event_name"`
	ToolName           string          `json:"tool_name"`
	Tool               string          `json:"tool"`
	Name               string          `json:"name"`
	ToolInput          json.RawMessage `json:"tool_input"`
	ToolArgs           json.RawMessage `json:"tool_args"`
	Args               json.RawMessage `json:"args"`
	Arguments          json.RawMessage `json:"arguments"`
	ToolResponse       any             `json:"tool_response"`
	ToolOutput         any             `json:"tool_output"`
	Result             any             `json:"result"`
	Cwd                string          `json:"cwd"`
	SessionID          string          `json:"session_id"`
	AgentType          string          `json:"agent_type"`
	ContinuationActive bool            `json:"continuation_active"`
	StopHookActive     bool            `json:"stop_hook_active"`
}

var (
	claudeSnakeKeys = []string{
		"tool_name",
		"tool_input",
		"hook_event_name",
		"session_id",
		"tool_response",
		"agent_type",
	}

	antigravityCamelKeys = []string{
		"toolCall",
		"hookEventName",
		"workspacePaths",
		"terminationReason",
		"continuationActive",
		"fullyIdle",
	}

	antigravityToolCallKeys = []string{
		"toolCall",
	}

	antigravityStopKeys = []string{
		"fullyIdle",
		"terminationReason",
		"continuationActive",
	}

	windsurfEnvelopeKeys = []string{
		"agent_action_name",
		"tool_info",
	}

	clineEnvelopeKeys = []string{
		"preToolUse",
		"postToolUse",
		"clineVersion",
		"tool_call",
	}

	copilotEnvelopeKeys = []string{
		"toolName",
		"toolArgs",
	}
)

// NormalizeHookFormat validates an explicit --format value ("" or any of the
// 13 supported harness wire formats).
func NormalizeHookFormat(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return "", nil
	}
	if supportedHookFormatSet[norm] {
		return norm, nil
	}
	return "", newHooksError(
		"invalid --format %q (supported: %s)",
		prescreens.RedactSecretsInText(raw),
		strings.Join(SupportedHookFormats(), ", "),
	)
}

func isSubagentStopEvent(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	return strings.EqualFold(trimmed, "subagentStop") || strings.EqualFold(trimmed, "subagent_stop")
}

func normalizeGuardEventName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if isSubagentStopEvent(trimmed) {
		return GuardEventStop
	}
	switch trimmed {
	case "", GuardEventPreToolUse, GuardEventPostToolUse, GuardEventPreCompact, GuardEventSessionStart, GuardEventStop:
		return trimmed
	case "preToolUse", "BeforeTool", "beforeShellExecution", "beforeMCPExecution",
		"pre_run_command", "pre_write_code", "pre_mcp_tool_use", "pre_tool_call":
		return GuardEventPreToolUse
	case "postToolUse", "AfterTool", "afterFileEdit", "post_write_code", "post_tool_call":
		return GuardEventPostToolUse
	case "preCompact", "PreCompress":
		return GuardEventPreCompact
	case "sessionStart", "on_session_start":
		return GuardEventSessionStart
	case "stop", "agentStop", "subagentStop", "subagent_stop", "post_cascade_response":
		return GuardEventStop
	default:
		return trimmed
	}
}

func hasAnyJSONKey(rawObj map[string]json.RawMessage, keys []string) bool {
	for rawKey := range rawObj {
		for _, k := range keys {
			if strings.EqualFold(rawKey, k) {
				return true
			}
		}
	}
	return false
}

func readJSONStringField(rawObj map[string]json.RawMessage, key string) string {
	for rawKey, rawVal := range rawObj {
		if strings.EqualFold(rawKey, key) {
			var s string
			if err := json.Unmarshal(rawVal, &s); err == nil {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func detectFormatFromTopLevel(rawObj map[string]json.RawMessage) string {
	hasClaude := hasAnyJSONKey(rawObj, claudeSnakeKeys)

	if !hasClaude {
		if hasAnyJSONKey(rawObj, windsurfEnvelopeKeys) {
			return HookFormatWindsurf
		}
		if hasAnyJSONKey(rawObj, clineEnvelopeKeys) {
			return HookFormatCline
		}
		if hasAnyJSONKey(rawObj, copilotEnvelopeKeys) {
			return HookFormatCopilot
		}
	}

	// Check unambiguous harness-specific event names before falling back to generic Claude.
	switch readJSONStringField(rawObj, "hook_event_name") {
	case "beforeShellExecution", "beforeMCPExecution", "afterFileEdit", "stop":
		return HookFormatCursor
	case "BeforeTool", "AfterTool", "PreCompress":
		return HookFormatGemini
	case "pre_tool_call", "post_tool_call", "on_session_start", "subagent_stop":
		return HookFormatHermes
	case "pre_run_command", "pre_write_code", "post_write_code", "pre_mcp_tool_use", "post_cascade_response":
		return HookFormatWindsurf
	}
	if !hasAnyJSONKey(rawObj, antigravityCamelKeys) {
		switch readJSONStringField(rawObj, "event") {
		case "pre_tool_call", "post_tool_call", "on_session_start", "subagent_stop":
			return HookFormatHermes
		}
	}

	if hasClaude {
		return HookFormatClaude
	}
	if isCopilotCamelEventName(readJSONStringField(rawObj, "hookEventName")) ||
		isCopilotCamelEventName(readJSONStringField(rawObj, "event")) {
		return HookFormatCopilot
	}
	if !hasAnyJSONKey(rawObj, antigravityCamelKeys) && hasAnyJSONKey(rawObj, []string{"command"}) && hasAnyJSONKey(rawObj, []string{"workspace_roots", "cwd"}) {
		return HookFormatCursor
	}
	if hasAnyJSONKey(rawObj, antigravityCamelKeys) {
		return HookFormatAntigravity
	}
	return HookFormatClaude
}

func isCopilotCamelEventName(ev string) bool {
	switch ev {
	case "preToolUse", "postToolUse", "sessionStart", "agentStop", "subagentStop":
		return true
	default:
		return false
	}
}

// DetectHookPayloadFormat resolves the effective wire format from an explicit
// --format flag or by probing top-level JSON keys on stdin. When no explicit
// format is given, any Claude Code snake_case key always wins over Antigravity
// camelCase keys (returning HookFormatClaude) so mixed payloads cannot downgrade
// Claude enforcement.
func DetectHookPayloadFormat(rawStdin []byte, explicitFormat string) (string, error) {
	norm, err := NormalizeHookFormat(explicitFormat)
	if err != nil {
		return "", err
	}
	if norm != "" {
		return norm, nil
	}
	trimmed := bytes.TrimSpace(rawStdin)
	if len(trimmed) == 0 {
		return HookFormatClaude, nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil {
		return HookFormatClaude, nil
	}
	return detectFormatFromTopLevel(rawObj), nil
}

func checkAmbiguousGuardEnvelope(rawObj map[string]json.RawMessage, format string) error {
	hasClaude := hasAnyJSONKey(rawObj, claudeSnakeKeys)
	if hasAnyJSONKey(rawObj, antigravityToolCallKeys) && (format != HookFormatAntigravity || hasClaude) {
		return newHooksError("ambiguous guard payload: Antigravity toolCall cannot be mixed with non-Antigravity format or Claude snake_case fields")
	}
	if hasAnyJSONKey(rawObj, antigravityStopKeys) && (format != HookFormatAntigravity || hasClaude) {
		return newHooksError("ambiguous guard payload: Antigravity Stop fields cannot be mixed with non-Antigravity format or Claude snake_case fields")
	}
	return nil
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type rawJSONField struct {
	raw   json.RawMessage
	label string
}

func decodeJSONStringObject(inner, label string) (map[string]any, error) {
	innerTrim := strings.TrimSpace(inner)
	if innerTrim == "" {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(innerTrim), &obj); err != nil {
		return nil, wrapHooksError(err, "invalid %s encoded JSON object: %s", label, prescreens.RedactSecretsInText(err.Error()))
	}
	return obj, nil
}

// decodeObjectOrJSONString decodes a JSON field that may be either a JSON object
// (`{"command":"..."}`) or a JSON-encoded string containing an object
// (`"{\"command\":\"...\"}"`), as sent by Copilot `toolArgs` or Cline/Hermes.
func decodeObjectOrJSONString(raw json.RawMessage, label string) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		var inner string
		if err := json.Unmarshal(trimmed, &inner); err != nil {
			return nil, wrapHooksError(err, "invalid %s JSON string: %s", label, prescreens.RedactSecretsInText(err.Error()))
		}
		return decodeJSONStringObject(inner, label)
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, wrapHooksError(err, "invalid %s JSON object: %s", label, prescreens.RedactSecretsInText(err.Error()))
	}
	return obj, nil
}

func decodeFirstObjectOrJSONString(fields ...rawJSONField) (map[string]any, error) {
	for _, f := range fields {
		if len(bytes.TrimSpace(f.raw)) == 0 {
			continue
		}
		decoded, err := decodeObjectOrJSONString(f.raw, f.label)
		if err != nil {
			return nil, err
		}
		if decoded != nil {
			return decoded, nil
		}
	}
	return nil, nil
}

func decodeWindsurfMCPToolArgs(rawArgs any) (map[string]any, error) {
	switch v := rawArgs.(type) {
	case map[string]any:
		return v, nil
	case string:
		return decodeJSONStringObject(v, "windsurf mcp_tool_arguments")
	default:
		return nil, newHooksError("invalid windsurf mcp_tool_arguments: expected JSON object or JSON-encoded object string")
	}
}

func parseCursorStdinPayload(trimmed []byte) (GuardInput, error) {
	var cur cursorStdinPayload
	if err := json.Unmarshal(trimmed, &cur); err != nil {
		return GuardInput{}, wrapHooksError(err, "invalid cursor hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	rawEvent := firstNonEmptyString(cur.HookEventName, cur.Event)
	normEvent := normalizeGuardEventName(rawEvent)

	toolName := strings.TrimSpace(cur.ToolName)
	toolInput := cur.ToolInput
	if toolInput == nil {
		toolInput = make(map[string]any)
	}
	if strings.TrimSpace(cur.Command) != "" {
		if toolName == "" {
			toolName = "beforeShellExecution"
		}
		if _, exists := toolInput["command"]; !exists {
			toolInput["command"] = cur.Command
		}
	}
	if strings.TrimSpace(cur.FilePath) != "" {
		if toolName == "" {
			toolName = "edit_file"
		}
		if _, exists := toolInput["file_path"]; !exists {
			toolInput["file_path"] = cur.FilePath
		}
	}
	if len(cur.Edits) > 0 {
		if _, exists := toolInput["edits"]; !exists {
			toolInput["edits"] = cur.Edits
		}
	}
	if len(toolInput) == 0 {
		toolInput = nil
	}
	cwd := strings.TrimSpace(cur.Cwd)
	if cwd == "" {
		cwd = firstNonEmptyString(cur.WorkspaceRoots...)
	}
	return GuardInput{
		HookEventName:      normEvent,
		ToolName:           toolName,
		ToolInput:          toolInput,
		ToolResponse:       cur.ToolResponse,
		AgentType:          strings.TrimSpace(cur.AgentType),
		SessionID:          strings.TrimSpace(cur.SessionID),
		ConversationID:     firstNonEmptyString(cur.ConversationID, cur.SessionID),
		ContinuationActive: cur.ContinuationActive || cur.StopHookActive,
		Cwd:                cwd,
		isSubagentStop:     isSubagentStopEvent(rawEvent),
	}, nil
}

func applyWindsurfMCPToolInfo(toolInfo map[string]any, toolName string, toolInput map[string]any) (string, map[string]any, error) {
	if mcpName, ok := toolInfo["mcp_tool_name"].(string); ok && strings.TrimSpace(mcpName) != "" {
		toolName = strings.TrimSpace(mcpName)
	}
	rawArgs, exists := toolInfo["mcp_tool_arguments"]
	if !exists || rawArgs == nil {
		return toolName, toolInput, nil
	}
	decoded, err := decodeWindsurfMCPToolArgs(rawArgs)
	if err != nil {
		return "", nil, err
	}
	if decoded != nil {
		toolInput = decoded
	}
	return toolName, toolInput, nil
}

func parseWindsurfStdinPayload(trimmed []byte) (GuardInput, error) {
	var ws windsurfStdinPayload
	if err := json.Unmarshal(trimmed, &ws); err != nil {
		return GuardInput{}, wrapHooksError(err, "invalid windsurf hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	action := firstNonEmptyString(ws.AgentActionName, ws.HookEventName)
	normEvent := normalizeGuardEventName(action)

	toolName := strings.TrimSpace(ws.ToolName)
	toolInput := ws.ToolInput
	if ws.ToolInfo != nil {
		if toolInput == nil {
			toolInput = ws.ToolInfo
		}
		if strings.EqualFold(action, "pre_mcp_tool_use") {
			var err error
			toolName, toolInput, err = applyWindsurfMCPToolInfo(ws.ToolInfo, toolName, toolInput)
			if err != nil {
				return GuardInput{}, err
			}
		}
	}
	if toolName == "" {
		switch action {
		case "pre_run_command", "pre_write_code", "post_write_code", "pre_mcp_tool_use":
			toolName = action
		}
	}
	cwd := strings.TrimSpace(ws.Cwd)
	if cwd == "" && ws.ToolInfo != nil {
		if infoCwd, ok := ws.ToolInfo["cwd"].(string); ok {
			cwd = strings.TrimSpace(infoCwd)
		}
	}
	if cwd == "" {
		cwd = firstNonEmptyString(ws.WorkspacePaths...)
	}
	return GuardInput{
		HookEventName:      normEvent,
		ToolName:           toolName,
		ToolInput:          toolInput,
		ToolResponse:       ws.ToolResponse,
		AgentType:          strings.TrimSpace(ws.AgentType),
		SessionID:          strings.TrimSpace(ws.TrajectoryID),
		ConversationID:     firstNonEmptyString(ws.TrajectoryID, ws.ExecutionID),
		ContinuationActive: ws.ContinuationActive || ws.StopHookActive,
		Cwd:                cwd,
		isSubagentStop:     isSubagentStopEvent(action),
	}, nil
}

func parseCopilotStdinPayload(trimmed []byte) (GuardInput, error) {
	var cp copilotStdinPayload
	if err := json.Unmarshal(trimmed, &cp); err != nil {
		return GuardInput{}, wrapHooksError(err, "invalid copilot hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	rawEvent := firstNonEmptyString(cp.HookEventName, cp.SnakeEvent, cp.Event)
	normEvent := normalizeGuardEventName(rawEvent)
	toolName := firstNonEmptyString(cp.ToolName, cp.SnakeTool)
	toolInput := cp.SnakeInput
	if decoded, err := decodeFirstObjectOrJSONString(rawJSONField{cp.ToolArgs, "copilot toolArgs"}); err != nil {
		return GuardInput{}, err
	} else if decoded != nil {
		toolInput = decoded
	}
	toolResp := cp.ToolResponse
	if toolResp == nil {
		toolResp = cp.ToolResult
	}
	return GuardInput{
		HookEventName:      normEvent,
		ToolName:           toolName,
		ToolInput:          toolInput,
		ToolResponse:       toolResp,
		AgentType:          firstNonEmptyString(cp.AgentType, cp.SnakeAgentType),
		SessionID:          firstNonEmptyString(cp.SessionID, cp.SnakeSessionID),
		ConversationID:     firstNonEmptyString(cp.SessionID, cp.SnakeSessionID),
		ContinuationActive: cp.ContinuationActive || cp.StopHookActive,
		Cwd:                strings.TrimSpace(cp.Cwd),
		isSubagentStop:     isSubagentStopEvent(rawEvent),
	}, nil
}

func parseClineStdinPayload(trimmed []byte) (GuardInput, error) {
	var cl clineStdinPayload
	if err := json.Unmarshal(trimmed, &cl); err != nil {
		return GuardInput{}, wrapHooksError(err, "invalid cline hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	rawEvent := firstNonEmptyString(cl.HookName, cl.HookEventName)
	var env *clineToolEnvelope
	switch {
	case cl.PreToolUse != nil:
		env = cl.PreToolUse
		if rawEvent == "" {
			rawEvent = GuardEventPreToolUse
		}
	case cl.PostToolUse != nil:
		env = cl.PostToolUse
		if rawEvent == "" {
			rawEvent = GuardEventPostToolUse
		}
	case cl.ToolCall != nil:
		env = cl.ToolCall
	}

	toolName := strings.TrimSpace(cl.ToolName)
	toolInput := cl.ToolInput
	toolResp := cl.ToolResponse
	if env != nil {
		if n := firstNonEmptyString(env.ToolName, env.Name); n != "" {
			toolName = n
		}
		decoded, err := decodeFirstObjectOrJSONString(
			rawJSONField{env.Parameters, "cline parameters"},
			rawJSONField{env.Args, "cline args"},
			rawJSONField{env.Arguments, "cline arguments"},
			rawJSONField{env.Input, "cline input"},
		)
		if err != nil {
			return GuardInput{}, err
		}
		if decoded != nil {
			toolInput = decoded
		}
		if toolResp == nil {
			if env.Result != nil {
				toolResp = env.Result
			} else if env.Response != nil {
				toolResp = env.Response
			}
		}
	}
	cwd := strings.TrimSpace(cl.Cwd)
	if cwd == "" {
		cwd = firstNonEmptyString(cl.WorkspaceRoots...)
	}
	return GuardInput{
		HookEventName:      normalizeGuardEventName(rawEvent),
		ToolName:           toolName,
		ToolInput:          toolInput,
		ToolResponse:       toolResp,
		AgentType:          strings.TrimSpace(cl.AgentType),
		SessionID:          strings.TrimSpace(cl.TaskID),
		ConversationID:     strings.TrimSpace(cl.TaskID),
		ContinuationActive: cl.ContinuationActive,
		Cwd:                cwd,
		isSubagentStop:     isSubagentStopEvent(rawEvent),
	}, nil
}

func parseHermesStdinPayload(trimmed []byte) (GuardInput, error) {
	var hm hermesStdinPayload
	if err := json.Unmarshal(trimmed, &hm); err != nil {
		return GuardInput{}, wrapHooksError(err, "invalid hermes hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	rawEvent := firstNonEmptyString(hm.Event, hm.HookEventName)
	toolName := firstNonEmptyString(hm.ToolName, hm.Tool, hm.Name)

	toolInput, err := decodeFirstObjectOrJSONString(
		rawJSONField{hm.ToolInput, "hermes tool_input"},
		rawJSONField{hm.ToolArgs, "hermes tool_args"},
		rawJSONField{hm.Args, "hermes args"},
		rawJSONField{hm.Arguments, "hermes arguments"},
	)
	if err != nil {
		return GuardInput{}, err
	}
	toolResp := hm.ToolResponse
	if toolResp == nil {
		if hm.ToolOutput != nil {
			toolResp = hm.ToolOutput
		} else {
			toolResp = hm.Result
		}
	}
	return GuardInput{
		HookEventName:      normalizeGuardEventName(rawEvent),
		ToolName:           toolName,
		ToolInput:          toolInput,
		ToolResponse:       toolResp,
		AgentType:          strings.TrimSpace(hm.AgentType),
		SessionID:          strings.TrimSpace(hm.SessionID),
		ConversationID:     strings.TrimSpace(hm.SessionID),
		ContinuationActive: hm.ContinuationActive || hm.StopHookActive,
		Cwd:                strings.TrimSpace(hm.Cwd),
		isSubagentStop:     isSubagentStopEvent(rawEvent),
	}, nil
}

func parseGuardStdinPayload(rawStdin []byte, explicitFormat string) (GuardInput, string, error) {
	norm, err := NormalizeHookFormat(explicitFormat)
	if err != nil {
		return GuardInput{}, "", err
	}
	trimmed := bytes.TrimSpace(rawStdin)
	if len(trimmed) == 0 {
		format := norm
		if format == "" {
			format = HookFormatClaude
		}
		return GuardInput{antigravityFormat: format == HookFormatAntigravity}, format, nil
	}

	var rawObj map[string]json.RawMessage
	if jerr := json.Unmarshal(trimmed, &rawObj); jerr != nil {
		return GuardInput{}, "", wrapHooksError(jerr, "invalid guard hook stdin JSON: %s", prescreens.RedactSecretsInText(jerr.Error()))
	}
	format := norm
	if format == "" {
		format = detectFormatFromTopLevel(rawObj)
	}
	if aerr := checkAmbiguousGuardEnvelope(rawObj, format); aerr != nil {
		return GuardInput{}, "", aerr
	}

	switch format {
	case HookFormatAntigravity:
		var agy antigravityStdinPayload
		if jerr := json.Unmarshal(trimmed, &agy); jerr != nil {
			return GuardInput{}, "", wrapHooksError(jerr, "invalid guard hook stdin JSON: %s", prescreens.RedactSecretsInText(jerr.Error()))
		}
		cwd := strings.TrimSpace(agy.Cwd)
		if cwd == "" {
			cwd = firstNonEmptyString(agy.WorkspacePaths...)
		}
		toolName := strings.TrimSpace(agy.SnakeTool)
		toolInput := agy.SnakeInput
		if agy.ToolCall != nil {
			if name := strings.TrimSpace(agy.ToolCall.Name); name != "" {
				toolName = name
			}
			if agy.ToolCall.Args != nil {
				toolInput = agy.ToolCall.Args
			}
		}
		rawEvent := firstNonEmptyString(agy.HookEventName, agy.SnakeEvent)
		return GuardInput{
			HookEventName:      normalizeGuardEventName(rawEvent),
			ToolName:           toolName,
			ToolInput:          toolInput,
			ToolResponse:       agy.ToolResponse,
			AgentType:          strings.TrimSpace(agy.AgentType),
			SessionID:          strings.TrimSpace(agy.SessionID),
			ConversationID:     firstNonEmptyString(agy.ConversationID, agy.SessionID),
			TerminationReason:  strings.TrimSpace(agy.TerminationReason),
			ContinuationActive: agy.ContinuationActive,
			FullyIdle:          agy.FullyIdle,
			Cwd:                cwd,
			antigravityFormat:  true,
			isSubagentStop:     isSubagentStopEvent(rawEvent),
		}, HookFormatAntigravity, nil

	case HookFormatCursor:
		in, perr := parseCursorStdinPayload(trimmed)
		return in, HookFormatCursor, perr

	case HookFormatWindsurf:
		in, perr := parseWindsurfStdinPayload(trimmed)
		return in, HookFormatWindsurf, perr

	case HookFormatCopilot:
		in, perr := parseCopilotStdinPayload(trimmed)
		return in, HookFormatCopilot, perr

	case HookFormatCline:
		in, perr := parseClineStdinPayload(trimmed)
		return in, HookFormatCline, perr

	case HookFormatHermes:
		in, perr := parseHermesStdinPayload(trimmed)
		return in, HookFormatHermes, perr

	default:
		// Claude-compatible formats: claude, codex, junie, qwen, gemini, kiro, factory.
		type claudeCompatStdin struct {
			GuardInput
			StopHookActive bool           `json:"stop_hook_active,omitempty"`
			CamelToolName  string         `json:"toolName,omitempty"`
			CamelToolInput map[string]any `json:"toolInput,omitempty"`
		}
		var compat claudeCompatStdin
		if jerr := json.Unmarshal(trimmed, &compat); jerr != nil {
			return GuardInput{}, "", wrapHooksError(jerr, "invalid guard hook stdin JSON: %s", prescreens.RedactSecretsInText(jerr.Error()))
		}
		input := compat.GuardInput
		input.isSubagentStop = isSubagentStopEvent(input.HookEventName)
		input.HookEventName = normalizeGuardEventName(input.HookEventName)
		if strings.TrimSpace(input.ToolName) == "" && strings.TrimSpace(compat.CamelToolName) != "" {
			input.ToolName = strings.TrimSpace(compat.CamelToolName)
		}
		if input.ToolInput == nil && compat.CamelToolInput != nil {
			input.ToolInput = compat.CamelToolInput
		}
		if compat.StopHookActive {
			input.ContinuationActive = true
		}
		return input, format, nil
	}
}

// NormalizeHarnessPayload translates any supported harness stdin hook payload
// (across all 13 hook-capable wire formats) into StewardKit's canonical
// GuardInput JSON representation with defense-in-depth secret redaction.
func NormalizeHarnessPayload(raw []byte, format string) ([]byte, error) {
	input, _, err := parseGuardStdinPayload(raw, format)
	if err != nil {
		return nil, err
	}
	return input.MarshalJSON()
}

func evaluateStopHook(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	effectiveFormat string,
	nonGitGlobal bool,
) (*GuardDecision, error) {
	allow := &GuardDecision{
		OK:              true,
		Mode:            cfg.Mode,
		Event:           GuardEventStop,
		Decision:        GuardDecisionAllow,
		EffectiveFormat: effectiveFormat,
	}
	if cfg.Mode == config.ModeExcluded || nonGitGlobal || resolvedRoot == "" {
		return allow, nil
	}
	if input.ContinuationActive {
		return allow, nil
	}
	if effectiveFormat == HookFormatAntigravity {
		if input.FullyIdle == nil || !*input.FullyIdle {
			return allow, nil
		}
		if strings.TrimSpace(input.TerminationReason) != "NO_TOOL_CALL" {
			return allow, nil
		}
	} else if input.FullyIdle != nil && !*input.FullyIdle {
		return allow, nil
	}

	// Yielding the coordinator turn to the user automatically clears any pending
	// coordinator pause-and-verify latch so the next turn is never deadlocked.
	// Only lead Stop events (never subagentStop/subagent_stop, non-empty AgentType,
	// non-lead Antigravity conversationId, or mismatched SessionID) may clear it.
	canClearLatch := !input.isSubagentStop && !isSubagentStopEvent(opts.Event) && strings.TrimSpace(input.AgentType) == ""
	if canClearLatch && effectiveFormat == HookFormatAntigravity && isAntigravityNonLeadWorker(opts.Env, input.ConversationID, false) {
		canClearLatch = false
	}
	if canClearLatch {
		resolveOpts := config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		}
		inputSessionID := firstNonEmptyString(input.SessionID, input.ConversationID)
		now := time.Now().UTC()
		if opts.Now != nil {
			now = opts.Now().UTC()
		}
		pending, active, rerr := sweepreceipt.ReadCoordinatorAckPending(resolvedRoot, cfg.Mode, now, resolveOpts)
		if rerr != nil || !active {
			canClearLatch = false
		} else if pending != nil {
			if pendingSID := strings.TrimSpace(pending.SessionID); pendingSID != "" && pendingSID != inputSessionID {
				canClearLatch = false
			}
			pendingFmt := strings.ToLower(strings.TrimSpace(pending.Format))
			normEffFmt := strings.ToLower(strings.TrimSpace(effectiveFormat))
			if pendingFmt != "" && normEffFmt != "" && pendingFmt != normEffFmt {
				canClearLatch = false
			}
		}
		if canClearLatch {
			_ = sweepreceipt.ClearCoordinatorAckPending(resolvedRoot, cfg.Mode, resolveOpts)
		}
	}

	freezeRes, freezeErr := sweepreceipt.ReadFreezeState(ctx, resolvedRoot, sweepreceipt.FreezeOptions{
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
		Now:      opts.Now,
	})
	if freezeErr != nil {
		return nil, wrapHooksError(freezeErr, "unable to verify sweep freeze state: %s", prescreens.RedactSecretsInText(freezeErr.Error()))
	}
	if freezeRes != nil && freezeRes.Active {
		return &GuardDecision{
			OK:              true,
			Mode:            cfg.Mode,
			Event:           GuardEventStop,
			Decision:        GuardDecisionContinue,
			Rule:            "active_freeze",
			Reason:          stopActiveFreezeReason,
			EffectiveFormat: effectiveFormat,
		}, nil
	}
	return allow, nil
}

// FormatAntigravityGuardOutput serializes a GuardDecision into strict Antigravity
// protojson (`{}`, `{"decision":"deny","reason":"..."}`, or `{"decision":"continue","reason":"..."}`).
func FormatAntigravityGuardOutput(dec *GuardDecision) ([]byte, error) {
	if dec == nil {
		return []byte("{}"), nil
	}
	red := dec.RedactedCopy()
	if red.Event == GuardEventStop {
		if red.Decision == GuardDecisionContinue {
			return prescreens.MarshalJSONNoEscape(antigravityStopOutput{
				Decision: GuardDecisionContinue,
				Reason:   red.Reason,
			})
		}
		return []byte("{}"), nil
	}
	if red.Decision == GuardDecisionDeny {
		return prescreens.MarshalJSONNoEscape(antigravityPreToolUseOutput{
			Decision: GuardDecisionDeny,
			Reason:   red.Reason,
		})
	}
	return []byte("{}"), nil
}

// FormatAntigravityCompactOutput serializes a CompactReminderResult into strict
// Antigravity SessionStart protojson (`{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}` or `{}`).
func FormatAntigravityCompactOutput(res *CompactReminderResult) ([]byte, error) {
	if res == nil || res.Mode == config.ModeExcluded {
		return []byte("{}"), nil
	}
	red := res.RedactedCopy()
	msg := strings.TrimSpace(red.ReminderMarkdown)
	if msg == "" {
		return []byte("{}"), nil
	}
	return prescreens.MarshalJSONNoEscape(antigravitySessionStartOutput{
		InjectSteps: []antigravityInjectStep{
			{
				SystemMessage: &antigravitySystemMessagePayload{
					SystemMessage: msg,
				},
			},
		},
	})
}

func marshalGuardWire(payload map[string]any, stderr string, exitCode int) ([]byte, string, int, error) {
	wire, err := prescreens.MarshalJSONNoEscape(payload)
	return wire, stderr, exitCode, err
}

func formatCopilotGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Event == GuardEventStop {
		if red.Decision == GuardDecisionContinue {
			return marshalGuardWire(map[string]any{
				"decision": "block",
				"reason":   red.Reason,
			}, "", 0)
		}
		return []byte("{}"), "", 0, nil
	}
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"permissionDecision":       GuardDecisionDeny,
			"permissionDecisionReason": red.Reason,
		}, "", 0)
	}
	if red.Event == GuardEventPostToolUse {
		if red.AdditionalContext != "" {
			return marshalGuardWire(map[string]any{
				"additionalContext": red.AdditionalContext,
			}, "", 0)
		}
		return []byte("{}"), "", 0, nil
	}
	payload := map[string]any{
		"permissionDecision": GuardDecisionAllow,
	}
	if red.AdditionalContext != "" {
		payload["additionalContext"] = red.AdditionalContext
	}
	return marshalGuardWire(payload, "", 0)
}

func formatCursorGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Event == GuardEventStop {
		if red.Decision == GuardDecisionContinue {
			return marshalGuardWire(map[string]any{
				"followup_message": red.Reason,
			}, "", 0)
		}
		return []byte("{}"), "", 0, nil
	}
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"permission":    GuardDecisionDeny,
			"user_message":  red.Reason,
			"agent_message": red.Reason,
		}, "", 0)
	}
	if red.Event == GuardEventPostToolUse {
		if red.AdditionalContext != "" {
			return marshalGuardWire(map[string]any{
				"additional_context": red.AdditionalContext,
			}, "", 0)
		}
		return []byte("{}"), "", 0, nil
	}
	return marshalGuardWire(map[string]any{
		"permission": GuardDecisionAllow,
	}, "", 0)
}

func formatWindsurfGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Event == GuardEventStop {
		if red.Decision == GuardDecisionContinue {
			return marshalGuardWire(map[string]any{
				"decision": GuardDecisionContinue,
				"reason":   red.Reason,
			}, red.Reason, 2)
		}
		return []byte("{}"), "", 0, nil
	}
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"decision": GuardDecisionDeny,
			"reason":   red.Reason,
		}, red.Reason, 2)
	}
	if red.AdditionalContext != "" {
		return marshalGuardWire(map[string]any{
			"additionalContext": red.AdditionalContext,
		}, "", 0)
	}
	return []byte("{}"), "", 0, nil
}

func formatGeminiGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"decision":      GuardDecisionDeny,
			"reason":        red.Reason,
			"systemMessage": red.Reason,
		}, "", 0)
	}
	payload := map[string]any{
		"decision": GuardDecisionAllow,
	}
	if red.AdditionalContext != "" {
		evName := "AfterTool"
		if red.Event == GuardEventPreToolUse {
			evName = "BeforeTool"
		}
		payload["hookSpecificOutput"] = map[string]any{
			"hookEventName":     evName,
			"additionalContext": red.AdditionalContext,
		}
	}
	return marshalGuardWire(payload, "", 0)
}

func formatClineGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"cancel":       true,
			"errorMessage": red.Reason,
		}, "", 0)
	}
	payload := map[string]any{
		"cancel": false,
	}
	if red.AdditionalContext != "" {
		payload["contextModification"] = red.AdditionalContext
	}
	return marshalGuardWire(payload, "", 0)
}

func formatHermesGuardOutput(red GuardDecision) ([]byte, string, int, error) {
	if red.Event == GuardEventStop {
		if red.Decision == GuardDecisionContinue {
			return marshalGuardWire(map[string]any{
				"decision": GuardDecisionContinue,
				"reason":   red.Reason,
			}, red.Reason, 2)
		}
		return marshalGuardWire(map[string]any{
			"decision": GuardDecisionAllow,
		}, "", 0)
	}
	if red.Decision == GuardDecisionDeny {
		return marshalGuardWire(map[string]any{
			"decision": GuardDecisionDeny,
			"rule":     red.Rule,
			"reason":   red.Reason,
		}, red.Reason, 2)
	}
	payload := map[string]any{
		"decision": GuardDecisionAllow,
	}
	if red.AdditionalContext != "" {
		payload["additional_context"] = red.AdditionalContext
	}
	return marshalGuardWire(payload, "", 0)
}

// FormatGuardOutput serializes a GuardDecision into the target harness wire
// protocol across all 13 hook-capable formats, returning stdout JSON bytes,
// optional stderr summary text, process exit code, and any formatting error.
func FormatGuardOutput(dec GuardDecision, format string) (stdout []byte, stderr string, exitCode int, err error) {
	norm, err := NormalizeHookFormat(format)
	if err != nil {
		return nil, "", 1, err
	}
	if norm == "" {
		norm = strings.ToLower(strings.TrimSpace(dec.EffectiveFormat))
		if norm == "" {
			norm = HookFormatClaude
		}
	}
	red := dec.RedactedCopy()

	switch norm {
	case HookFormatAntigravity:
		wire, ferr := FormatAntigravityGuardOutput(&red)
		return wire, "", 0, ferr
	case HookFormatCopilot:
		return formatCopilotGuardOutput(red)
	case HookFormatCursor:
		return formatCursorGuardOutput(red)
	case HookFormatWindsurf:
		return formatWindsurfGuardOutput(red)
	case HookFormatGemini:
		return formatGeminiGuardOutput(red)
	case HookFormatCline:
		return formatClineGuardOutput(red)
	case HookFormatHermes:
		return formatHermesGuardOutput(red)
	default:
		// Claude-compatible formats: claude, codex, junie, qwen, kiro, factory.
		wire, ferr := red.MarshalJSON()
		if ferr != nil {
			return nil, "", 1, ferr
		}
		if red.Decision == GuardDecisionDeny {
			return wire, fmt.Sprintf("DENY  %s  %s", red.Rule, red.Reason), 2, nil
		}
		if red.Event == GuardEventStop && red.Decision == GuardDecisionContinue {
			return wire, fmt.Sprintf("CONTINUE  %s  %s", red.Rule, red.Reason), 2, nil
		}
		return wire, "", 0, nil
	}
}
