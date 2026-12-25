// Package hooks implements StewardKit's native Git hooks manager and runners
// (SYS-02: pre-commit, pre-push, commit-msg), sub-10ms runtime tool guard and
// post-compaction workflow reminder (SYS-03), and Claude Code harness hook
// configuration installer.
package hooks

import (
	"fmt"
	"slices"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	// ManagedHookMarker identifies StewardKit-managed Git hook shims.
	ManagedHookMarker = "# stewardkit-managed-hook:"

	// Canonical HookStatusEntry.Status values.
	HookStatusInstalled      = "installed"
	HookStatusCustomExisting = "custom_existing"
	HookStatusMissing        = "missing"

	// Canonical GuardDecision.Decision values.
	GuardDecisionAllow    = "allow"
	GuardDecisionDeny     = "deny"
	GuardDecisionContinue = "continue"

	// Canonical Guard event names.
	GuardEventPreToolUse   = "PreToolUse"
	GuardEventPostToolUse  = "PostToolUse"
	GuardEventPreCompact   = "PreCompact"
	GuardEventSessionStart = "SessionStart"
	GuardEventStop         = "Stop"

	// Canonical Guard/Compact wire formats across all 13 hook-capable harnesses.
	HookFormatAntigravity = "antigravity"
	HookFormatClaude      = "claude"
	HookFormatCodex       = "codex"
	HookFormatCopilot     = "copilot"
	HookFormatJunie       = "junie"
	HookFormatQwen        = "qwen"
	HookFormatHermes      = "hermes"
	HookFormatCursor      = "cursor"
	HookFormatWindsurf    = "windsurf"
	HookFormatGemini      = "gemini"
	HookFormatCline       = "cline"
	HookFormatKiro        = "kiro"
	HookFormatFactory     = "factory"

	// Canonical HarnessHookResult.Action values.
	HarnessActionInstalled = "installed"
	HarnessActionUpToDate  = "up_to_date"
	HarnessActionDrifted   = "drifted"
	HarnessActionMissing   = "missing"
	HarnessActionExcluded  = "excluded"

	// Canonical CompactReminderResult.ReceiptStatus values.
	ReceiptStatusVerified   = "verified"
	ReceiptStatusZeroChange = "zero_change"
	ReceiptStatusPending    = "pending"
	ReceiptStatusMissing    = "missing"

	// Bounded I/O caps.
	MaxHookSettingsBytes int64 = 1 << 20   // 1 MiB
	maxHookFileBytes     int64 = 64 << 10  // 64 KiB
	maxCommitMsgBytes    int64 = 256 << 10 // 256 KiB
	maxPrePushStdinBytes int64 = 1 << 20   // 1 MiB
	maxSettingsFileBytes int64 = MaxHookSettingsBytes
)

// ManagedGitHooks lists the canonical Git hooks managed by StewardKit.
var ManagedGitHooks = []string{"pre-commit", "pre-push", "commit-msg"}

// HooksError represents a validation, policy, containment, or I/O failure in internal/hooks.
type HooksError struct {
	Msg string
	Err error
}

func (e *HooksError) Error() string {
	return e.Msg
}

func (e *HooksError) Unwrap() error {
	return e.Err
}

func newHooksError(format string, args ...any) error {
	return &HooksError{Msg: fmt.Sprintf(format, args...)}
}

func wrapHooksError(err error, format string, args ...any) error {
	return &HooksError{Msg: fmt.Sprintf(format, args...), Err: err}
}

func isManagedGitHook(name string) bool {
	return slices.Contains(ManagedGitHooks, name)
}

func redactAnyValue(v any) any {
	switch val := v.(type) {
	case string:
		return prescreens.RedactSecretsInText(val)
	case []string:
		return prescreens.RedactStringSlice(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactAnyValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[prescreens.RedactSecretsInText(k)] = redactAnyValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			out[prescreens.RedactSecretsInText(k)] = prescreens.RedactSecretsInText(item)
		}
		return out
	default:
		return v
	}
}

// GitHookOptions configures InstallGitHooks, UninstallGitHooks, StatusGitHooks, and RunGitHook.
type GitHookOptions struct {
	Hooks    []string          `json:"hooks,omitempty"`
	Force    bool              `json:"force,omitempty"`
	BaseRef  string            `json:"base_ref,omitempty"`
	HomeDir  string            `json:"home_dir,omitempty"`
	Config   *config.Config    `json:"-"`
	Env      map[string]string `json:"-"`
	Platform string            `json:"-"`
}

// RedactedCopy returns a deep, non-mutating copy of GitHookOptions with
// non-nil slices and defense-in-depth secret redaction.
func (o *GitHookOptions) RedactedCopy() GitHookOptions {
	if o == nil {
		return GitHookOptions{Hooks: []string{}}
	}
	return GitHookOptions{
		Hooks:    prescreens.RedactStringSlice(o.Hooks),
		Force:    o.Force,
		BaseRef:  prescreens.RedactSecretsInText(o.BaseRef),
		HomeDir:  prescreens.RedactSecretsInText(o.HomeDir),
		Config:   o.Config,
		Env:      o.Env,
		Platform: o.Platform,
	}
}

// MarshalJSON serializes GitHookOptions with SetEscapeHTML(false) and secret redaction.
func (o GitHookOptions) MarshalJSON() ([]byte, error) {
	type gitHookOptionsAlias GitHookOptions
	return prescreens.MarshalJSONNoEscape(gitHookOptionsAlias(o.RedactedCopy()))
}

// HookInstallResult is returned by InstallGitHooks and UninstallGitHooks.
type HookInstallResult struct {
	OK          bool     `json:"ok"`
	Mode        string   `json:"mode"`
	HooksDir    string   `json:"hooks_dir"`
	Installed   []string `json:"installed"`
	Skipped     []string `json:"skipped"`
	Uninstalled []string `json:"uninstalled"`
	Warnings    []string `json:"warnings"`
}

// RedactedCopy returns a deep, non-mutating copy of HookInstallResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *HookInstallResult) RedactedCopy() HookInstallResult {
	if r == nil {
		return HookInstallResult{
			Installed:   []string{},
			Skipped:     []string{},
			Uninstalled: []string{},
			Warnings:    []string{},
		}
	}
	return HookInstallResult{
		OK:          r.OK,
		Mode:        prescreens.RedactSecretsInText(r.Mode),
		HooksDir:    prescreens.RedactSecretsInText(r.HooksDir),
		Installed:   prescreens.RedactStringSlice(r.Installed),
		Skipped:     prescreens.RedactStringSlice(r.Skipped),
		Uninstalled: prescreens.RedactStringSlice(r.Uninstalled),
		Warnings:    prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON serializes HookInstallResult with SetEscapeHTML(false), non-nil
// arrays, and defense-in-depth secret redaction.
func (r HookInstallResult) MarshalJSON() ([]byte, error) {
	type hookInstallResultAlias HookInstallResult
	return prescreens.MarshalJSONNoEscape(hookInstallResultAlias(r.RedactedCopy()))
}

// HookStatusEntry describes the installation status of a single managed Git hook.
type HookStatusEntry struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Path   string `json:"path"`
}

// RedactedCopy returns a copy of HookStatusEntry with defense-in-depth secret redaction.
func (e *HookStatusEntry) RedactedCopy() HookStatusEntry {
	if e == nil {
		return HookStatusEntry{}
	}
	return HookStatusEntry{
		Name:   prescreens.RedactSecretsInText(e.Name),
		Status: prescreens.RedactSecretsInText(e.Status),
		Path:   prescreens.RedactSecretsInText(e.Path),
	}
}

// MarshalJSON serializes HookStatusEntry with SetEscapeHTML(false) and secret redaction.
func (e HookStatusEntry) MarshalJSON() ([]byte, error) {
	type hookStatusEntryAlias HookStatusEntry
	return prescreens.MarshalJSONNoEscape(hookStatusEntryAlias(e.RedactedCopy()))
}

func redactHookStatusEntries(src []HookStatusEntry) []HookStatusEntry {
	out := make([]HookStatusEntry, len(src))
	for i := range src {
		out[i] = src[i].RedactedCopy()
	}
	return out
}

// HookStatusResult is returned by StatusGitHooks.
type HookStatusResult struct {
	OK       bool              `json:"ok"`
	Mode     string            `json:"mode"`
	HooksDir string            `json:"hooks_dir"`
	Entries  []HookStatusEntry `json:"entries"`
}

// RedactedCopy returns a deep, non-mutating copy of HookStatusResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *HookStatusResult) RedactedCopy() HookStatusResult {
	if r == nil {
		return HookStatusResult{
			Entries: []HookStatusEntry{},
		}
	}
	return HookStatusResult{
		OK:       r.OK,
		Mode:     prescreens.RedactSecretsInText(r.Mode),
		HooksDir: prescreens.RedactSecretsInText(r.HooksDir),
		Entries:  redactHookStatusEntries(r.Entries),
	}
}

// MarshalJSON serializes HookStatusResult with SetEscapeHTML(false), non-nil
// arrays, and defense-in-depth secret redaction.
func (r HookStatusResult) MarshalJSON() ([]byte, error) {
	type hookStatusResultAlias HookStatusResult
	return prescreens.MarshalJSONNoEscape(hookStatusResultAlias(r.RedactedCopy()))
}

// HookRunResult is returned by RunGitHook.
type HookRunResult struct {
	OK      bool                 `json:"ok"`
	Mode    string               `json:"mode"`
	Hook    string               `json:"hook"`
	Blocked bool                 `json:"blocked"`
	Checks  []checks.CheckResult `json:"checks"`
	Summary string               `json:"summary"`
}

// RedactedCopy returns a deep, non-mutating copy of HookRunResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *HookRunResult) RedactedCopy() HookRunResult {
	if r == nil {
		return HookRunResult{
			Checks: []checks.CheckResult{},
		}
	}
	return HookRunResult{
		OK:      r.OK,
		Mode:    prescreens.RedactSecretsInText(r.Mode),
		Hook:    prescreens.RedactSecretsInText(r.Hook),
		Blocked: r.Blocked,
		Checks:  prescreens.RedactCheckResults(r.Checks),
		Summary: prescreens.RedactSecretsInText(r.Summary),
	}
}

// MarshalJSON serializes HookRunResult with SetEscapeHTML(false), non-nil
// arrays, and defense-in-depth secret redaction.
func (r HookRunResult) MarshalJSON() ([]byte, error) {
	type hookRunResultAlias HookRunResult
	return prescreens.MarshalJSONNoEscape(hookRunResultAlias(r.RedactedCopy()))
}

// GuardOptions configures EvaluateGuard.
type GuardOptions struct {
	Event           string `json:"event,omitempty"`
	Format          string `json:"format,omitempty"`
	AssumeSubagents bool   `json:"assume_subagents,omitempty"`
	HomeDir         string `json:"home_dir,omitempty"`
	// FallbackRepoDir is used only when both explicit repoRoot and parsed stdin
	// input.Cwd are empty, allowing CLI callers to default to "." without
	// shadowing harness-provided working directories.
	FallbackRepoDir string            `json:"-"`
	Config          *config.Config    `json:"-"`
	Env             map[string]string `json:"-"`
	Platform        string            `json:"-"`
	Now             func() time.Time  `json:"-"`
}

// RedactedCopy returns a copy of GuardOptions with defense-in-depth secret redaction.
func (o *GuardOptions) RedactedCopy() GuardOptions {
	if o == nil {
		return GuardOptions{}
	}
	return GuardOptions{
		Event:           prescreens.RedactSecretsInText(o.Event),
		Format:          prescreens.RedactSecretsInText(o.Format),
		AssumeSubagents: o.AssumeSubagents,
		HomeDir:         prescreens.RedactSecretsInText(o.HomeDir),
		FallbackRepoDir: prescreens.RedactSecretsInText(o.FallbackRepoDir),
		Config:          o.Config,
		Env:             o.Env,
		Platform:        o.Platform,
		Now:             o.Now,
	}
}

// MarshalJSON serializes GuardOptions with SetEscapeHTML(false) and secret redaction.
func (o GuardOptions) MarshalJSON() ([]byte, error) {
	type guardOptionsAlias GuardOptions
	return prescreens.MarshalJSONNoEscape(guardOptionsAlias(o.RedactedCopy()))
}

// GuardInput is the JSON hook payload passed on stdin by coding harnesses such as Claude Code and Antigravity.
type GuardInput struct {
	HookEventName      string         `json:"hook_event_name,omitempty"`
	ToolName           string         `json:"tool_name,omitempty"`
	ToolInput          map[string]any `json:"tool_input,omitempty"`
	ToolResponse       any            `json:"tool_response,omitempty"`
	AgentType          string         `json:"agent_type,omitempty"`
	SessionID          string         `json:"session_id,omitempty"`
	ConversationID     string         `json:"conversation_id,omitempty"`
	TerminationReason  string         `json:"termination_reason,omitempty"`
	ContinuationActive bool           `json:"continuation_active,omitempty"`
	FullyIdle          *bool          `json:"fully_idle,omitempty"`
	Cwd                string         `json:"cwd,omitempty"`
	antigravityFormat  bool
	isSubagentStop     bool
}

// RedactedCopy returns a deep, non-mutating copy of GuardInput with defense-in-depth
// secret redaction across all string fields, nested ToolInput entries, and ToolResponse.
func (g *GuardInput) RedactedCopy() GuardInput {
	if g == nil {
		return GuardInput{}
	}
	var toolInputOut map[string]any
	if g.ToolInput != nil {
		if m, ok := redactAnyValue(g.ToolInput).(map[string]any); ok {
			toolInputOut = m
		}
	}
	var fullyIdleCopy *bool
	if g.FullyIdle != nil {
		v := *g.FullyIdle
		fullyIdleCopy = &v
	}
	return GuardInput{
		HookEventName:      prescreens.RedactSecretsInText(g.HookEventName),
		ToolName:           prescreens.RedactSecretsInText(g.ToolName),
		ToolInput:          toolInputOut,
		ToolResponse:       redactAnyValue(g.ToolResponse),
		AgentType:          prescreens.RedactSecretsInText(g.AgentType),
		SessionID:          prescreens.RedactSecretsInText(g.SessionID),
		ConversationID:     prescreens.RedactSecretsInText(g.ConversationID),
		TerminationReason:  prescreens.RedactSecretsInText(g.TerminationReason),
		ContinuationActive: g.ContinuationActive,
		FullyIdle:          fullyIdleCopy,
		Cwd:                prescreens.RedactSecretsInText(g.Cwd),
		antigravityFormat:  g.antigravityFormat,
		isSubagentStop:     g.isSubagentStop,
	}
}

// MarshalJSON serializes GuardInput with SetEscapeHTML(false) and secret redaction.
func (g GuardInput) MarshalJSON() ([]byte, error) {
	type guardInputAlias GuardInput
	return prescreens.MarshalJSONNoEscape(guardInputAlias(g.RedactedCopy()))
}

// ClaudeHookSpecificOutput matches Claude Code's structured hookSpecificOutput payload.
type ClaudeHookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	AdditionalContext        string `json:"additionalContext,omitempty"`
}

// RedactedCopy returns a copy of ClaudeHookSpecificOutput with defense-in-depth secret redaction.
func (c *ClaudeHookSpecificOutput) RedactedCopy() ClaudeHookSpecificOutput {
	if c == nil {
		return ClaudeHookSpecificOutput{}
	}
	return ClaudeHookSpecificOutput{
		HookEventName:            prescreens.RedactSecretsInText(c.HookEventName),
		PermissionDecision:       prescreens.RedactSecretsInText(c.PermissionDecision),
		PermissionDecisionReason: prescreens.RedactSecretsInText(c.PermissionDecisionReason),
		AdditionalContext:        prescreens.RedactSecretsInText(c.AdditionalContext),
	}
}

// MarshalJSON serializes ClaudeHookSpecificOutput with SetEscapeHTML(false) and secret redaction.
func (c ClaudeHookSpecificOutput) MarshalJSON() ([]byte, error) {
	type claudeHookSpecificOutputAlias ClaudeHookSpecificOutput
	return prescreens.MarshalJSONNoEscape(claudeHookSpecificOutputAlias(c.RedactedCopy()))
}

// GuardDecision is returned by EvaluateGuard.
type GuardDecision struct {
	OK                 bool                      `json:"ok"`
	Mode               string                    `json:"mode"`
	Event              string                    `json:"event"`
	Decision           string                    `json:"decision"`
	Reason             string                    `json:"reason,omitempty"`
	Rule               string                    `json:"rule,omitempty"`
	AdditionalContext  string                    `json:"additionalContext,omitempty"`
	AllowOnceConsumed  bool                      `json:"allow_once_consumed,omitempty"`
	HookSpecificOutput *ClaudeHookSpecificOutput `json:"hookSpecificOutput,omitempty"`
	EffectiveFormat    string                    `json:"-"`
}

// RedactedCopy returns a deep, non-mutating copy of GuardDecision with
// defense-in-depth secret redaction across all string fields.
func (d *GuardDecision) RedactedCopy() GuardDecision {
	if d == nil {
		return GuardDecision{}
	}
	var hookOut *ClaudeHookSpecificOutput
	if d.HookSpecificOutput != nil {
		cp := d.HookSpecificOutput.RedactedCopy()
		hookOut = &cp
	}
	return GuardDecision{
		OK:                 d.OK,
		Mode:               prescreens.RedactSecretsInText(d.Mode),
		Event:              prescreens.RedactSecretsInText(d.Event),
		Decision:           prescreens.RedactSecretsInText(d.Decision),
		Reason:             prescreens.RedactSecretsInText(d.Reason),
		Rule:               prescreens.RedactSecretsInText(d.Rule),
		AdditionalContext:  prescreens.RedactSecretsInText(d.AdditionalContext),
		AllowOnceConsumed:  d.AllowOnceConsumed,
		HookSpecificOutput: hookOut,
		EffectiveFormat:    d.EffectiveFormat,
	}
}

// MarshalJSON serializes GuardDecision with SetEscapeHTML(false) and secret redaction.
func (d GuardDecision) MarshalJSON() ([]byte, error) {
	type guardDecisionAlias GuardDecision
	return prescreens.MarshalJSONNoEscape(guardDecisionAlias(d.RedactedCopy()))
}

// CompactReminderOptions configures BuildCompactReminder.
type CompactReminderOptions struct {
	Event          string            `json:"event,omitempty"`
	BaseRef        string            `json:"base_ref,omitempty"`
	HomeDir        string            `json:"home_dir,omitempty"`
	Harnesses      []string          `json:"harnesses,omitempty"`
	Format         string            `json:"format,omitempty"`
	SessionID      string            `json:"session_id,omitempty"`
	ConversationID string            `json:"conversation_id,omitempty"`
	AgentType      string            `json:"agent_type,omitempty"`
	Config         *config.Config    `json:"-"`
	Env            map[string]string `json:"-"`
	Platform       string            `json:"-"`
}

// RedactedCopy returns a copy of CompactReminderOptions with defense-in-depth secret redaction.
func (o *CompactReminderOptions) RedactedCopy() CompactReminderOptions {
	if o == nil {
		return CompactReminderOptions{Harnesses: []string{}}
	}
	return CompactReminderOptions{
		Event:          prescreens.RedactSecretsInText(o.Event),
		BaseRef:        prescreens.RedactSecretsInText(o.BaseRef),
		HomeDir:        prescreens.RedactSecretsInText(o.HomeDir),
		Harnesses:      prescreens.RedactStringSlice(o.Harnesses),
		Format:         prescreens.RedactSecretsInText(o.Format),
		SessionID:      prescreens.RedactSecretsInText(o.SessionID),
		ConversationID: prescreens.RedactSecretsInText(o.ConversationID),
		AgentType:      prescreens.RedactSecretsInText(o.AgentType),
		Config:         o.Config,
		Env:            o.Env,
		Platform:       o.Platform,
	}
}

// MarshalJSON serializes CompactReminderOptions with SetEscapeHTML(false) and secret redaction.
func (o CompactReminderOptions) MarshalJSON() ([]byte, error) {
	type compactReminderOptionsAlias CompactReminderOptions
	return prescreens.MarshalJSONNoEscape(compactReminderOptionsAlias(o.RedactedCopy()))
}

// CompactArchitectSpec summarizes the active branch's external Architect Spec
// for post-compaction / session-start re-injection.
type CompactArchitectSpec struct {
	Present              bool   `json:"present"`
	Path                 string `json:"path,omitempty"`
	Revision             int    `json:"revision,omitempty"`
	UpdatedAt            string `json:"updated_at,omitempty"`
	OwnerCheckinRequired bool   `json:"owner_checkin_required,omitempty"`
}

// RedactedCopy returns a non-mutating copy of CompactArchitectSpec with
// defense-in-depth secret redaction and inline control-char sanitization.
func (s *CompactArchitectSpec) RedactedCopy() CompactArchitectSpec {
	if s == nil {
		return CompactArchitectSpec{}
	}
	return CompactArchitectSpec{
		Present:              s.Present,
		Path:                 mdutil.SanitizeInlineControlChars(prescreens.RedactSecretsInText(s.Path)),
		Revision:             s.Revision,
		UpdatedAt:            mdutil.SanitizeInlineControlChars(prescreens.RedactSecretsInText(s.UpdatedAt)),
		OwnerCheckinRequired: s.OwnerCheckinRequired,
	}
}

// MarshalJSON serializes CompactArchitectSpec with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (s CompactArchitectSpec) MarshalJSON() ([]byte, error) {
	type compactArchitectSpecAlias CompactArchitectSpec
	return prescreens.MarshalJSONNoEscape(compactArchitectSpecAlias(s.RedactedCopy()))
}

// CompactReminderResult is returned by BuildCompactReminder.
type CompactReminderResult struct {
	OK                        bool                              `json:"ok"`
	Mode                      string                            `json:"mode"`
	Event                     string                            `json:"event"`
	Profile                   string                            `json:"profile"`
	OrchestrationMode         string                            `json:"orchestration_mode"`
	PushPolicy                string                            `json:"push_policy"`
	DeliveryMode              string                            `json:"delivery_mode"`
	ModelRouting              string                            `json:"model_routing,omitempty"`
	CoordinatorModelRouting   string                            `json:"coordinator_model_routing,omitempty"`
	CoordinatorSkillPath      string                            `json:"coordinator_skill_path,omitempty"`
	CoordinatorRecommendation *skills.CoordinatorRecommendation `json:"coordinator_recommendation,omitempty"`
	TierMap                   map[string]config.HarnessTierMap  `json:"tier_map,omitempty"`
	ArchitectHandoff          string                            `json:"architect_handoff,omitempty"`
	ArchitectSpec             *CompactArchitectSpec             `json:"architect_spec,omitempty"`
	Branch                    string                            `json:"branch"`
	HeadSHA                   string                            `json:"head_sha"`
	FreezeActive              bool                              `json:"freeze_active"`
	ReceiptStatus             string                            `json:"receipt_status"`
	OpenFindingsCount         int                               `json:"open_findings_count"`
	RequiredReads             []string                          `json:"required_reads"`
	ReminderMarkdown          string                            `json:"reminder_markdown"`
	AdditionalContext         string                            `json:"additionalContext"`
	HookSpecificOutput        *ClaudeHookSpecificOutput         `json:"hookSpecificOutput,omitempty"`
}

// RedactedCopy returns a deep, non-mutating copy of CompactReminderResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *CompactReminderResult) RedactedCopy() CompactReminderResult {
	if r == nil {
		return CompactReminderResult{
			RequiredReads: []string{},
		}
	}
	var hookOut *ClaudeHookSpecificOutput
	if r.HookSpecificOutput != nil {
		cp := r.HookSpecificOutput.RedactedCopy()
		hookOut = &cp
	}
	var coordRecOut *skills.CoordinatorRecommendation
	if r.CoordinatorRecommendation != nil {
		cp := r.CoordinatorRecommendation.RedactedCopy()
		coordRecOut = &cp
	}
	var archSpecOut *CompactArchitectSpec
	if r.ArchitectSpec != nil {
		cp := r.ArchitectSpec.RedactedCopy()
		archSpecOut = &cp
	}
	return CompactReminderResult{
		OK:                        r.OK,
		Mode:                      prescreens.RedactSecretsInText(r.Mode),
		Event:                     prescreens.RedactSecretsInText(r.Event),
		Profile:                   prescreens.RedactSecretsInText(r.Profile),
		OrchestrationMode:         prescreens.RedactSecretsInText(r.OrchestrationMode),
		PushPolicy:                prescreens.RedactSecretsInText(r.PushPolicy),
		DeliveryMode:              prescreens.RedactSecretsInText(r.DeliveryMode),
		ModelRouting:              prescreens.RedactSecretsInText(r.ModelRouting),
		CoordinatorModelRouting:   prescreens.RedactSecretsInText(r.CoordinatorModelRouting),
		CoordinatorSkillPath:      prescreens.RedactSecretsInText(r.CoordinatorSkillPath),
		CoordinatorRecommendation: coordRecOut,
		TierMap:                   config.RedactedTierMap(r.TierMap),
		ArchitectHandoff:          mdutil.SanitizeInlineControlChars(prescreens.RedactSecretsInText(r.ArchitectHandoff)),
		ArchitectSpec:             archSpecOut,
		Branch:                    prescreens.RedactSecretsInText(r.Branch),
		HeadSHA:                   prescreens.RedactSecretsInText(r.HeadSHA),
		FreezeActive:              r.FreezeActive,
		ReceiptStatus:             prescreens.RedactSecretsInText(r.ReceiptStatus),
		OpenFindingsCount:         r.OpenFindingsCount,
		RequiredReads:             prescreens.RedactStringSlice(r.RequiredReads),
		ReminderMarkdown:          prescreens.RedactSecretsInText(r.ReminderMarkdown),
		AdditionalContext:         prescreens.RedactSecretsInText(r.AdditionalContext),
		HookSpecificOutput:        hookOut,
	}
}

// MarshalJSON serializes CompactReminderResult with SetEscapeHTML(false),
// non-nil arrays, and defense-in-depth secret redaction.
func (r CompactReminderResult) MarshalJSON() ([]byte, error) {
	type compactReminderResultAlias CompactReminderResult
	return prescreens.MarshalJSONNoEscape(compactReminderResultAlias(r.RedactedCopy()))
}

// CompactReminderOutput is an alias for CompactReminderResult used by
// cross-harness wire-format renderers.
type CompactReminderOutput = CompactReminderResult

// HarnessHookOptions configures InstallHarnessHooks and CheckHarnessHooks.
type HarnessHookOptions struct {
	Harness      string            `json:"harness,omitempty"`
	UserLevel    bool              `json:"user_level,omitempty"`
	DryRun       bool              `json:"dry_run,omitempty"`
	SettingsPath string            `json:"settings_path,omitempty"`
	HomeDir      string            `json:"home_dir,omitempty"`
	Config       *config.Config    `json:"-"`
	Env          map[string]string `json:"-"`
	Platform     string            `json:"-"`
}

// RedactedCopy returns a copy of HarnessHookOptions with defense-in-depth secret redaction.
func (o *HarnessHookOptions) RedactedCopy() HarnessHookOptions {
	if o == nil {
		return HarnessHookOptions{}
	}
	return HarnessHookOptions{
		Harness:      prescreens.RedactSecretsInText(o.Harness),
		UserLevel:    o.UserLevel,
		DryRun:       o.DryRun,
		SettingsPath: prescreens.RedactSecretsInText(o.SettingsPath),
		HomeDir:      prescreens.RedactSecretsInText(o.HomeDir),
		Config:       o.Config,
		Env:          o.Env,
		Platform:     o.Platform,
	}
}

// MarshalJSON serializes HarnessHookOptions with SetEscapeHTML(false) and secret redaction.
func (o HarnessHookOptions) MarshalJSON() ([]byte, error) {
	type harnessHookOptionsAlias HarnessHookOptions
	return prescreens.MarshalJSONNoEscape(harnessHookOptionsAlias(o.RedactedCopy()))
}

// HarnessHookResult is returned by InstallHarnessHooks and CheckHarnessHooks.
type HarnessHookResult struct {
	OK           bool     `json:"ok"`
	Mode         string   `json:"mode"`
	Harness      string   `json:"harness"`
	SettingsPath string   `json:"settings_path"`
	Action       string   `json:"action"`
	Events       []string `json:"events"`
	Issues       []string `json:"issues"`
}

// RedactedCopy returns a deep, non-mutating copy of HarnessHookResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *HarnessHookResult) RedactedCopy() HarnessHookResult {
	if r == nil {
		return HarnessHookResult{
			Events: []string{},
			Issues: []string{},
		}
	}
	return HarnessHookResult{
		OK:           r.OK,
		Mode:         prescreens.RedactSecretsInText(r.Mode),
		Harness:      prescreens.RedactSecretsInText(r.Harness),
		SettingsPath: prescreens.RedactSecretsInText(r.SettingsPath),
		Action:       prescreens.RedactSecretsInText(r.Action),
		Events:       prescreens.RedactStringSlice(r.Events),
		Issues:       prescreens.RedactStringSlice(r.Issues),
	}
}

// MarshalJSON serializes HarnessHookResult with SetEscapeHTML(false),
// non-nil arrays, and defense-in-depth secret redaction.
func (r HarnessHookResult) MarshalJSON() ([]byte, error) {
	type harnessHookResultAlias HarnessHookResult
	return prescreens.MarshalJSONNoEscape(harnessHookResultAlias(r.RedactedCopy()))
}
