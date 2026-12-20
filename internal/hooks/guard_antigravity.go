package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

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
)

// NormalizeHookFormat validates an explicit --format value ("", "claude", or "antigravity").
func NormalizeHookFormat(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", HookFormatClaude, HookFormatAntigravity:
		return norm, nil
	default:
		return "", newHooksError(
			"invalid --format %q (expected %s or %s)",
			prescreens.RedactSecretsInText(raw),
			HookFormatClaude,
			HookFormatAntigravity,
		)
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

func detectFormatFromTopLevel(rawObj map[string]json.RawMessage) string {
	if hasAnyJSONKey(rawObj, claudeSnakeKeys) {
		return HookFormatClaude
	}
	if hasAnyJSONKey(rawObj, antigravityCamelKeys) {
		return HookFormatAntigravity
	}
	return HookFormatClaude
}

// DetectHookPayloadFormat resolves the effective wire format ("claude" or "antigravity")
// from an explicit --format flag or by probing top-level JSON keys on stdin.
// When no explicit format is given, any Claude Code snake_case key always wins
// (returning HookFormatClaude) so mixed payloads cannot downgrade Claude enforcement.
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
	if hasAnyJSONKey(rawObj, antigravityToolCallKeys) && (format == HookFormatClaude || hasClaude) {
		return newHooksError("ambiguous guard payload: Antigravity toolCall cannot be mixed with Claude format or Claude snake_case fields")
	}
	if hasAnyJSONKey(rawObj, antigravityStopKeys) && (format == HookFormatClaude || hasClaude) {
		return newHooksError("ambiguous guard payload: Antigravity Stop fields cannot be mixed with Claude format or Claude snake_case fields")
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
	if format != HookFormatAntigravity {
		var input GuardInput
		if jerr := json.Unmarshal(trimmed, &input); jerr != nil {
			return GuardInput{}, "", wrapHooksError(jerr, "invalid guard hook stdin JSON: %s", prescreens.RedactSecretsInText(jerr.Error()))
		}
		return input, HookFormatClaude, nil
	}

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

	return GuardInput{
		HookEventName:      firstNonEmptyString(agy.HookEventName, agy.SnakeEvent),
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
	}, HookFormatAntigravity, nil
}

func evaluateStopHook(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	effectiveFormat string,
) (*GuardDecision, error) {
	allow := &GuardDecision{
		OK:              true,
		Mode:            cfg.Mode,
		Event:           GuardEventStop,
		Decision:        GuardDecisionAllow,
		EffectiveFormat: effectiveFormat,
	}
	if cfg.Mode == config.ModeExcluded || resolvedRoot == "" {
		return allow, nil
	}
	if input.ContinuationActive {
		return allow, nil
	}
	if input.FullyIdle == nil || !*input.FullyIdle {
		return allow, nil
	}
	if strings.TrimSpace(input.TerminationReason) != "NO_TOOL_CALL" {
		return allow, nil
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
