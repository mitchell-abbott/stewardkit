// Package hooks implements StewardKit's native Git hooks manager and runners
// (SYS-02: pre-commit, pre-push, commit-msg), sub-10ms runtime tool guard and
// post-compaction workflow reminder (SYS-03), and Claude Code harness hook
// configuration installer.
package hooks

import (
	"fmt"
	"slices"
	"time"

	"github.com/mitchell-abbott/maldrek/v3/internal/checks"
	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
)

const (
	// ManagedHookMarker identifies Maldrek-managed Git hook shims.
	ManagedHookMarker = "# maldrek-managed-hook:"

	// Canonical HookStatusEntry.Status values.
	HookStatusInstalled      = "installed"
	HookStatusLegacy         = "legacy"
	HookStatusCustomExisting = "custom_existing"
	HookStatusMissing        = "missing"

	// Canonical GuardDecision.Decision values.
	GuardDecisionAllow    = "allow"
	GuardDecisionDeny     = "deny"
	GuardDecisionContinue = "continue"

	// Canonical Guard event names.
	GuardEventPreToolUse    = "PreToolUse"
	GuardEventPostToolUse   = "PostToolUse"
	GuardEventPreInvocation = "PreInvocation"
	GuardEventPreCompact    = "PreCompact"
	GuardEventSessionStart  = "SessionStart"
	GuardEventStop          = "Stop"

	// EnvDisableCompactionHook disables compaction ledger persistence and
	// PreInvocation compaction re-anchoring when set to "1".
	EnvDisableCompactionHook = "MALDREK_DISABLE_COMPACTION_HOOK"

	// Compaction persistence schema versions, roles, and bounded I/O caps.
	CompactionLedgerSchemaVersion             = 1
	CompactionCursorSchemaVersion             = 1
	CompactionRoleSubagent                    = "subagent"
	CompactionRoleCoordinator                 = "coordinator"
	MaxCompactionLedgerBytes            int64 = 64 << 10  // 64 KiB
	MaxCompactionTailBytes              int64 = 256 << 10 // 256 KiB
	MaxCompactionHeadBytes              int64 = 256 << 10 // 256 KiB
	MaxCompactionTailLines                    = 128
	MaxCompactionHeadLines                    = 16
	MaxCompactionInlineSubagentBytes          = 4096
	MaxCompactionInlineCoordinatorBytes       = 4096
	MaxCompactionStoreEntries                 = 128
	MaxCompactionSubagentEntries              = 64
	MaxCompactionFollowupEntries              = 64
	MaxCompactionPromptExcerptBytes           = 8 << 10 // 8 KiB
	MaxCompactionOriginalRequestBytes         = 1024
	MaxCompactionObservedLanes                = 24
	MaxCompactionWorkflowTasks                = 32
	MaxCompactionTierMapSummaryEntries        = 24
	MaxCompactionUserDirectiveBytes           = 512
	MaxCompactionUserDirectives               = 16
	MaxCompactionAdhocMessageBytes            = 300
	MaxCompactionAdhocMessages                = 16
	MaxCompactionFollowupMessageBytes         = 1024
	MaxCompactionFollowupMessages             = 16
	CompactionPromptPrefixBytes               = 256
	CompactionMinPrefixMatchBytes             = 32
	CompactionTokenDropMinPrevTokens          = 100000
	CompactionTokenDropMaxRatio               = 0.50
	CompactionDefaultTTL                      = 7 * 24 * time.Hour
	CompactionCoordinatorTTL                  = 30 * 24 * time.Hour

	// Canonical Guard/Compact wire formats across all 15 hook-capable harnesses.
	HookFormatAntigravity = "antigravity"
	HookFormatClaude      = "claude"
	HookFormatCodex       = "codex"
	HookFormatCopilot     = "copilot"
	HookFormatJunie       = "junie"
	HookFormatOpenCode    = "opencode"
	HookFormatPi          = "pi"
	HookFormatQwen        = "qwen"
	HookFormatHermes      = "hermes"
	HookFormatCursor      = "cursor"
	HookFormatDevin       = "devin"
	HookFormatCline       = "cline"
	HookFormatAmp         = "amp"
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

// ManagedGitHooks lists the canonical Git hooks managed by Maldrek.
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

const maxHookBinPathBytes = 4096

// GitHookOptions configures InstallGitHooks, UninstallGitHooks, StatusGitHooks, and RunGitHook.
type GitHookOptions struct {
	Hooks    []string          `json:"hooks,omitempty"`
	Force    bool              `json:"force,omitempty"`
	BaseRef  string            `json:"base_ref,omitempty"`
	BinPath  string            `json:"bin_path,omitempty"`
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
		BinPath:  prescreens.RedactSecretsInText(o.BinPath),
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
	BinPath     string   `json:"bin_path,omitempty"`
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
		BinPath:     prescreens.RedactSecretsInText(r.BinPath),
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
	ToolCallID         string         `json:"tool_call_id,omitempty"`
	ToolInput          map[string]any `json:"tool_input,omitempty"`
	ToolResponse       any            `json:"tool_response,omitempty"`
	AgentType          string         `json:"agent_type,omitempty"`
	SessionID          string         `json:"session_id,omitempty"`
	ConversationID     string         `json:"conversation_id,omitempty"`
	TranscriptPath     string         `json:"transcript_path,omitempty"`
	TerminationReason  string         `json:"termination_reason,omitempty"`
	ContinuationActive bool           `json:"continuation_active,omitempty"`
	FullyIdle          *bool          `json:"fully_idle,omitempty"`
	InvocationNum      *int           `json:"invocation_num,omitempty"`
	LastUserInput      string         `json:"last_user_input,omitempty"`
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
	var invocationNumCopy *int
	if g.InvocationNum != nil {
		v := *g.InvocationNum
		invocationNumCopy = &v
	}
	return GuardInput{
		HookEventName:      prescreens.RedactSecretsInText(g.HookEventName),
		ToolName:           prescreens.RedactSecretsInText(g.ToolName),
		ToolCallID:         prescreens.RedactSecretsInText(g.ToolCallID),
		ToolInput:          toolInputOut,
		ToolResponse:       redactAnyValue(g.ToolResponse),
		AgentType:          prescreens.RedactSecretsInText(g.AgentType),
		SessionID:          prescreens.RedactSecretsInText(g.SessionID),
		ConversationID:     prescreens.RedactSecretsInText(g.ConversationID),
		TranscriptPath:     prescreens.RedactSecretsInText(g.TranscriptPath),
		TerminationReason:  prescreens.RedactSecretsInText(g.TerminationReason),
		ContinuationActive: g.ContinuationActive,
		FullyIdle:          fullyIdleCopy,
		InvocationNum:      invocationNumCopy,
		LastUserInput:      prescreens.RedactSecretsInText(g.LastUserInput),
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
	redEvent := prescreens.RedactSecretsInText(d.Event)
	redDecision := prescreens.RedactSecretsInText(d.Decision)
	redReason := prescreens.RedactSecretsInText(d.Reason)
	redAddCtx := prescreens.RedactSecretsInText(d.AdditionalContext)
	if redDecision == GuardDecisionAllow && redAddCtx != "" {
		if hookOut != nil {
			hookOut.AdditionalContext = redAddCtx
		} else if redEvent == GuardEventPreToolUse || redEvent == GuardEventPostToolUse {
			hookOut = &ClaudeHookSpecificOutput{
				HookEventName:            redEvent,
				PermissionDecision:       GuardDecisionAllow,
				PermissionDecisionReason: redReason,
				AdditionalContext:        redAddCtx,
			}
		}
	}
	return GuardDecision{
		OK:                 d.OK,
		Mode:               prescreens.RedactSecretsInText(d.Mode),
		Event:              redEvent,
		Decision:           redDecision,
		Reason:             redReason,
		Rule:               prescreens.RedactSecretsInText(d.Rule),
		AdditionalContext:  redAddCtx,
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

// CompactUpdateNotice summarizes a cached newer stable Maldrek release for
// single-line SessionStart reminders.
type CompactUpdateNotice struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	ReleaseURL     string `json:"release_url,omitempty"`
	InstallMethod  string `json:"install_method,omitempty"`
	UpgradeCommand string `json:"upgrade_command,omitempty"`
}

// RedactedCopy returns a non-mutating copy of CompactUpdateNotice with
// defense-in-depth secret redaction and inline control-char sanitization.
func (n *CompactUpdateNotice) RedactedCopy() CompactUpdateNotice {
	if n == nil {
		return CompactUpdateNotice{}
	}
	return CompactUpdateNotice{
		CurrentVersion: sanitizeCompactSpecInline(n.CurrentVersion),
		LatestVersion:  sanitizeCompactSpecInline(n.LatestVersion),
		ReleaseURL:     sanitizeCompactSpecInline(n.ReleaseURL),
		InstallMethod:  sanitizeCompactSpecInline(n.InstallMethod),
		UpgradeCommand: sanitizeCompactSpecInline(n.UpgradeCommand),
	}
}

// MarshalJSON serializes CompactUpdateNotice with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (n CompactUpdateNotice) MarshalJSON() ([]byte, error) {
	type compactUpdateNoticeAlias CompactUpdateNotice
	return prescreens.MarshalJSONNoEscape(compactUpdateNoticeAlias(n.RedactedCopy()))
}

// UpdateNoticeFunc optionally returns a cached update availability notice for
// SessionStart reminders (injected from internal/cli to avoid a
// hooks -> hygiene -> hooks import cycle).
type UpdateNoticeFunc func(cfg *config.Config, opts CompactReminderOptions) *CompactUpdateNotice

// CompactReminderOptions configures BuildCompactReminder.
type CompactReminderOptions struct {
	Event               string            `json:"event,omitempty"`
	BaseRef             string            `json:"base_ref,omitempty"`
	HomeDir             string            `json:"home_dir,omitempty"`
	Harnesses           []string          `json:"harnesses,omitempty"`
	Format              string            `json:"format,omitempty"`
	SessionID           string            `json:"session_id,omitempty"`
	ConversationID      string            `json:"conversation_id,omitempty"`
	TranscriptPath      string            `json:"transcript_path,omitempty"`
	AgentType           string            `json:"agent_type,omitempty"`
	LastUserInput       string            `json:"last_user_input,omitempty"`
	Config              *config.Config    `json:"-"`
	Env                 map[string]string `json:"-"`
	Platform            string            `json:"-"`
	UpdateNoticeChecker UpdateNoticeFunc  `json:"-"`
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
		TranscriptPath: prescreens.RedactSecretsInText(o.TranscriptPath),
		AgentType:      prescreens.RedactSecretsInText(o.AgentType),
		LastUserInput:  prescreens.RedactSecretsInText(o.LastUserInput),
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
		Path:                 sanitizeCompactSpecInline(s.Path),
		Revision:             s.Revision,
		UpdatedAt:            sanitizeCompactSpecInline(s.UpdatedAt),
		OwnerCheckinRequired: s.OwnerCheckinRequired,
	}
}

// MarshalJSON serializes CompactArchitectSpec with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (s CompactArchitectSpec) MarshalJSON() ([]byte, error) {
	type compactArchitectSpecAlias CompactArchitectSpec
	return prescreens.MarshalJSONNoEscape(compactArchitectSpecAlias(s.RedactedCopy()))
}

// CompactWorkflowState summarizes the active branch's external workflow state
// machine for post-compaction / session-start re-injection (Defense #4).
type CompactWorkflowState struct {
	Phase            string   `json:"phase"`
	CommitStatus     string   `json:"commit_status"`
	PlanMode         string   `json:"plan_mode"`
	PlanConfirmed    bool     `json:"plan_confirmed"`
	LockedTasks      []string `json:"locked_tasks"`
	NextRequiredStep string   `json:"next_required_step"`
}

// RedactedCopy returns a deep, non-mutating copy of CompactWorkflowState with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (w *CompactWorkflowState) RedactedCopy() CompactWorkflowState {
	if w == nil {
		return CompactWorkflowState{
			LockedTasks: []string{},
		}
	}
	return CompactWorkflowState{
		Phase:            sanitizeCompactSpecInline(w.Phase),
		CommitStatus:     sanitizeCompactSpecInline(w.CommitStatus),
		PlanMode:         sanitizeCompactSpecInline(w.PlanMode),
		PlanConfirmed:    w.PlanConfirmed,
		LockedTasks:      prescreens.RedactStringSlice(w.LockedTasks),
		NextRequiredStep: sanitizeCompactSpecInline(w.NextRequiredStep),
	}
}

// MarshalJSON serializes CompactWorkflowState with SetEscapeHTML(false),
// non-nil arrays, and defense-in-depth secret redaction.
func (w CompactWorkflowState) MarshalJSON() ([]byte, error) {
	type compactWorkflowStateAlias CompactWorkflowState
	return prescreens.MarshalJSONNoEscape(compactWorkflowStateAlias(w.RedactedCopy()))
}

// CompactAuditSummary summarizes an active iterative blind-audit session on
// the current branch for post-compaction / session-start re-injection.
type CompactAuditSummary struct {
	Rubric              string `json:"rubric"`
	RubricKey           string `json:"rubric_key"`
	Round               int    `json:"round"`
	Converged           bool   `json:"converged"`
	PendingLanes        int    `json:"pending_lanes"`
	CarriedForwardLanes int    `json:"carried_forward_lanes"`
	CleanLanes          int    `json:"clean_lanes"`
	FindingsLanes       int    `json:"findings_lanes"`
	TotalLanes          int    `json:"total_lanes"`
	SessionPath         string `json:"session_path,omitempty"`
}

// RedactedCopy returns a non-mutating copy of CompactAuditSummary with
// defense-in-depth secret redaction and inline control-char sanitization.
func (a CompactAuditSummary) RedactedCopy() CompactAuditSummary {
	return CompactAuditSummary{
		Rubric:              sanitizeCompactSpecInline(a.Rubric),
		RubricKey:           sanitizeCompactSpecInline(a.RubricKey),
		Round:               a.Round,
		Converged:           a.Converged,
		PendingLanes:        a.PendingLanes,
		CarriedForwardLanes: a.CarriedForwardLanes,
		CleanLanes:          a.CleanLanes,
		FindingsLanes:       a.FindingsLanes,
		TotalLanes:          a.TotalLanes,
		SessionPath:         sanitizeCompactSpecInline(a.SessionPath),
	}
}

// MarshalJSON serializes CompactAuditSummary with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (a CompactAuditSummary) MarshalJSON() ([]byte, error) {
	type compactAuditSummaryAlias CompactAuditSummary
	return prescreens.MarshalJSONNoEscape(compactAuditSummaryAlias(a.RedactedCopy()))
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
	Workflow                  *CompactWorkflowState             `json:"workflow,omitempty"`
	ActiveAudits              []CompactAuditSummary             `json:"active_audits,omitempty"`
	CompactionLedger          *CompactLedgerSummary             `json:"compaction_ledger,omitempty"`
	UpdateNotice              *CompactUpdateNotice              `json:"update_notice,omitempty"`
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
	var wfOut *CompactWorkflowState
	if r.Workflow != nil {
		cp := r.Workflow.RedactedCopy()
		wfOut = &cp
	}
	var auditsOut []CompactAuditSummary
	if len(r.ActiveAudits) > 0 {
		auditsOut = make([]CompactAuditSummary, len(r.ActiveAudits))
		for i, a := range r.ActiveAudits {
			auditsOut[i] = a.RedactedCopy()
		}
	}
	var ledgerOut *CompactLedgerSummary
	if r.CompactionLedger != nil {
		cp := r.CompactionLedger.RedactedCopy()
		ledgerOut = &cp
	}
	var updateNoticeOut *CompactUpdateNotice
	if r.UpdateNotice != nil {
		cp := r.UpdateNotice.RedactedCopy()
		updateNoticeOut = &cp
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
		ArchitectHandoff:          sanitizeCompactSpecInline(r.ArchitectHandoff),
		ArchitectSpec:             archSpecOut,
		Workflow:                  wfOut,
		ActiveAudits:              auditsOut,
		CompactionLedger:          ledgerOut,
		UpdateNotice:              updateNoticeOut,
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

// CompactLedgerSummary summarizes the active Coordinator or Subagent compaction
// ledger surfaced during compact-reminder or PreInvocation re-anchoring.
type CompactLedgerSummary struct {
	Present      bool   `json:"present"`
	Role         string `json:"role,omitempty"`
	LedgerID     string `json:"ledger_id,omitempty"`
	LedgerPath   string `json:"ledger_path,omitempty"`
	Domain       string `json:"domain,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
	InlineAnchor string `json:"inline_anchor,omitempty"`
}

// RedactedCopy returns a non-mutating copy of CompactLedgerSummary with
// defense-in-depth secret redaction.
func (s *CompactLedgerSummary) RedactedCopy() CompactLedgerSummary {
	if s == nil {
		return CompactLedgerSummary{}
	}
	return CompactLedgerSummary{
		Present:      s.Present,
		Role:         sanitizeCompactSpecInline(s.Role),
		LedgerID:     sanitizeCompactSpecInline(s.LedgerID),
		LedgerPath:   sanitizeCompactSpecInline(s.LedgerPath),
		Domain:       sanitizeCompactSpecInline(s.Domain),
		UpdatedAt:    sanitizeCompactSpecInline(s.UpdatedAt),
		InlineAnchor: prescreens.RedactSecretsInText(s.InlineAnchor),
	}
}

// MarshalJSON serializes CompactLedgerSummary with SetEscapeHTML(false) and secret redaction.
func (s CompactLedgerSummary) MarshalJSON() ([]byte, error) {
	type compactLedgerSummaryAlias CompactLedgerSummary
	return prescreens.MarshalJSONNoEscape(compactLedgerSummaryAlias(s.RedactedCopy()))
}

// SubagentLedgerRecord persists a passively captured subagent task ledger in
// worktree-unified external per-repo state.
type SubagentLedgerRecord struct {
	SchemaVersion        int    `json:"schema_version"`
	LedgerID             string `json:"ledger_id"`
	Role                 string `json:"role"`
	Harness              string `json:"harness,omitempty"`
	ToolName             string `json:"tool_name,omitempty"`
	ToolCallID           string `json:"tool_call_id,omitempty"`
	ParentConversationID string `json:"parent_conversation_id,omitempty"`
	Branch               string `json:"branch,omitempty"`
	Domain               string `json:"domain,omitempty"`
	SpecialistSkill      string `json:"specialist_skill,omitempty"`
	WorkerRoleLabel      string `json:"worker_role_label,omitempty"`
	Model                string `json:"model,omitempty"`
	PromptSHA256         string `json:"prompt_sha256"`
	PromptPrefixSHA256   string `json:"prompt_prefix_sha256"`
	PromptPrefixLen      int    `json:"prompt_prefix_len"`
	PromptExcerpt        string `json:"prompt_excerpt"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

// RedactedCopy returns a non-mutating copy of SubagentLedgerRecord with secret redaction.
func (r *SubagentLedgerRecord) RedactedCopy() SubagentLedgerRecord {
	if r == nil {
		return SubagentLedgerRecord{Role: CompactionRoleSubagent}
	}
	return SubagentLedgerRecord{
		SchemaVersion:        r.SchemaVersion,
		LedgerID:             sanitizeCompactSpecInline(r.LedgerID),
		Role:                 sanitizeCompactSpecInline(r.Role),
		Harness:              sanitizeCompactSpecInline(r.Harness),
		ToolName:             sanitizeCompactSpecInline(r.ToolName),
		ToolCallID:           sanitizeCompactSpecInline(r.ToolCallID),
		ParentConversationID: sanitizeCompactSpecInline(r.ParentConversationID),
		Branch:               sanitizeCompactSpecInline(r.Branch),
		Domain:               sanitizeCompactSpecInline(r.Domain),
		SpecialistSkill:      sanitizeCompactSpecInline(r.SpecialistSkill),
		WorkerRoleLabel:      sanitizeCompactSpecInline(r.WorkerRoleLabel),
		Model:                sanitizeCompactSpecInline(r.Model),
		PromptSHA256:         sanitizeCompactSpecInline(r.PromptSHA256),
		PromptPrefixSHA256:   sanitizeCompactSpecInline(r.PromptPrefixSHA256),
		PromptPrefixLen:      r.PromptPrefixLen,
		PromptExcerpt:        prescreens.RedactSecretsInText(r.PromptExcerpt),
		CreatedAt:            sanitizeCompactSpecInline(r.CreatedAt),
		UpdatedAt:            sanitizeCompactSpecInline(r.UpdatedAt),
	}
}

// MarshalJSON serializes SubagentLedgerRecord with SetEscapeHTML(false) and secret redaction.
func (r SubagentLedgerRecord) MarshalJSON() ([]byte, error) {
	type subagentLedgerRecordAlias SubagentLedgerRecord
	return prescreens.MarshalJSONNoEscape(subagentLedgerRecordAlias(r.RedactedCopy()))
}

// CoordinatorLedgerRecord persists an explicit and auto-hydrated Coordinator
// task ledger in worktree-unified external per-repo state.
type CoordinatorLedgerRecord struct {
	SchemaVersion       int      `json:"schema_version"`
	LedgerID            string   `json:"ledger_id"`
	Role                string   `json:"role"`
	Branch              string   `json:"branch,omitempty"`
	BaseRef             string   `json:"base_ref,omitempty"`
	ConversationID      string   `json:"conversation_id,omitempty"`
	Goal                string   `json:"goal,omitempty"`
	OriginalRequest     string   `json:"original_request,omitempty"`
	LastUserInputSHA256 string   `json:"last_user_input_sha256,omitempty"`
	Phase               string   `json:"phase,omitempty"`
	Round               int      `json:"round,omitempty"`
	PlanMode            string   `json:"plan_mode,omitempty"`
	CommitStatus        string   `json:"commit_status,omitempty"`
	NextRequiredStep    string   `json:"next_required_step,omitempty"`
	WorkflowTasks       []string `json:"workflow_tasks"`
	SpecRevision        int      `json:"spec_revision,omitempty"`
	SpecSHA256          string   `json:"spec_sha256,omitempty"`
	SpecPath            string   `json:"spec_path,omitempty"`
	FreezeActive        bool     `json:"freeze_active"`
	ReceiptStatus       string   `json:"receipt_status,omitempty"`
	RequiredPasses      []string `json:"required_passes"`
	CompletedPasses     []string `json:"completed_passes"`
	MissingPasses       []string `json:"missing_passes"`
	OpenFindingsCount   int      `json:"open_findings_count"`
	TierMapSummary      []string `json:"tier_map_summary"`
	ObservedLanes       []string `json:"observed_lanes"`
	UserDirectives      []string `json:"user_directives"`
	AdhocMessages       []string `json:"adhoc_messages"`
	LockedDecisions     []string `json:"locked_decisions"`
	NegativeConstraints []string `json:"negative_constraints"`
	ActiveLanes         []string `json:"active_lanes"`
	Milestones          []string `json:"milestones"`
	Notes               []string `json:"notes"`
	CreatedAt           string   `json:"created_at"`
	UpdatedAt           string   `json:"updated_at"`
}

// RedactedCopy returns a deep, non-mutating copy of CoordinatorLedgerRecord with
// guaranteed non-nil slices and secret redaction.
func (r *CoordinatorLedgerRecord) RedactedCopy() CoordinatorLedgerRecord {
	if r == nil {
		return CoordinatorLedgerRecord{
			Role:                CompactionRoleCoordinator,
			WorkflowTasks:       []string{},
			RequiredPasses:      []string{},
			CompletedPasses:     []string{},
			MissingPasses:       []string{},
			TierMapSummary:      []string{},
			ObservedLanes:       []string{},
			UserDirectives:      []string{},
			AdhocMessages:       []string{},
			LockedDecisions:     []string{},
			NegativeConstraints: []string{},
			ActiveLanes:         []string{},
			Milestones:          []string{},
			Notes:               []string{},
		}
	}
	return CoordinatorLedgerRecord{
		SchemaVersion:       r.SchemaVersion,
		LedgerID:            sanitizeCompactSpecInline(r.LedgerID),
		Role:                sanitizeCompactSpecInline(r.Role),
		Branch:              sanitizeCompactSpecInline(r.Branch),
		BaseRef:             sanitizeCompactSpecInline(r.BaseRef),
		ConversationID:      sanitizeCompactSpecInline(r.ConversationID),
		Goal:                prescreens.RedactSecretsInText(r.Goal),
		OriginalRequest:     prescreens.RedactSecretsInText(r.OriginalRequest),
		LastUserInputSHA256: sanitizeCompactSpecInline(r.LastUserInputSHA256),
		Phase:               sanitizeCompactSpecInline(r.Phase),
		Round:               r.Round,
		PlanMode:            sanitizeCompactSpecInline(r.PlanMode),
		CommitStatus:        sanitizeCompactSpecInline(r.CommitStatus),
		NextRequiredStep:    sanitizeCompactSpecInline(r.NextRequiredStep),
		WorkflowTasks:       prescreens.RedactStringSlice(r.WorkflowTasks),
		SpecRevision:        r.SpecRevision,
		SpecSHA256:          sanitizeCompactSpecInline(r.SpecSHA256),
		SpecPath:            sanitizeCompactSpecInline(r.SpecPath),
		FreezeActive:        r.FreezeActive,
		ReceiptStatus:       sanitizeCompactSpecInline(r.ReceiptStatus),
		RequiredPasses:      prescreens.RedactStringSlice(r.RequiredPasses),
		CompletedPasses:     prescreens.RedactStringSlice(r.CompletedPasses),
		MissingPasses:       prescreens.RedactStringSlice(r.MissingPasses),
		OpenFindingsCount:   r.OpenFindingsCount,
		TierMapSummary:      prescreens.RedactStringSlice(r.TierMapSummary),
		ObservedLanes:       prescreens.RedactStringSlice(r.ObservedLanes),
		UserDirectives:      prescreens.RedactStringSlice(r.UserDirectives),
		AdhocMessages:       prescreens.RedactStringSlice(r.AdhocMessages),
		LockedDecisions:     prescreens.RedactStringSlice(r.LockedDecisions),
		NegativeConstraints: prescreens.RedactStringSlice(r.NegativeConstraints),
		ActiveLanes:         prescreens.RedactStringSlice(r.ActiveLanes),
		Milestones:          prescreens.RedactStringSlice(r.Milestones),
		Notes:               prescreens.RedactStringSlice(r.Notes),
		CreatedAt:           sanitizeCompactSpecInline(r.CreatedAt),
		UpdatedAt:           sanitizeCompactSpecInline(r.UpdatedAt),
	}
}

// MarshalJSON serializes CoordinatorLedgerRecord with SetEscapeHTML(false),
// non-nil arrays, and secret redaction.
func (r CoordinatorLedgerRecord) MarshalJSON() ([]byte, error) {
	type coordinatorLedgerRecordAlias CoordinatorLedgerRecord
	return prescreens.MarshalJSONNoEscape(coordinatorLedgerRecordAlias(r.RedactedCopy()))
}

// SubagentFollowupEntry records a single ad-hoc follow-up directive sent from
// the Coordinator to a running subagent via send_message / SendMessage.
type SubagentFollowupEntry struct {
	Timestamp            string `json:"timestamp"`
	SenderConversationID string `json:"sender_conversation_id,omitempty"`
	MessageExcerpt       string `json:"message_excerpt"`
}

// RedactedCopy returns a non-mutating copy of SubagentFollowupEntry with secret redaction.
func (e *SubagentFollowupEntry) RedactedCopy() SubagentFollowupEntry {
	if e == nil {
		return SubagentFollowupEntry{}
	}
	return SubagentFollowupEntry{
		Timestamp:            sanitizeCompactSpecInline(e.Timestamp),
		SenderConversationID: sanitizeCompactSpecInline(e.SenderConversationID),
		MessageExcerpt:       prescreens.RedactSecretsInText(e.MessageExcerpt),
	}
}

// MarshalJSON serializes SubagentFollowupEntry with SetEscapeHTML(false) and secret redaction.
func (e SubagentFollowupEntry) MarshalJSON() ([]byte, error) {
	type subagentFollowupEntryAlias SubagentFollowupEntry
	return prescreens.MarshalJSONNoEscape(subagentFollowupEntryAlias(e.RedactedCopy()))
}

// SubagentFollowupRecord persists recent ad-hoc follow-up directives addressed
// to a specific recipient subagent conversation ID.
type SubagentFollowupRecord struct {
	SchemaVersion           int                     `json:"schema_version"`
	LedgerID                string                  `json:"ledger_id"`
	RecipientConversationID string                  `json:"recipient_conversation_id"`
	Branch                  string                  `json:"branch,omitempty"`
	Entries                 []SubagentFollowupEntry `json:"entries"`
	CreatedAt               string                  `json:"created_at"`
	UpdatedAt               string                  `json:"updated_at"`
}

// RedactedCopy returns a deep, non-mutating copy of SubagentFollowupRecord with
// guaranteed non-nil Entries slice and secret redaction.
func (r *SubagentFollowupRecord) RedactedCopy() SubagentFollowupRecord {
	if r == nil {
		return SubagentFollowupRecord{
			Entries: []SubagentFollowupEntry{},
		}
	}
	entries := make([]SubagentFollowupEntry, len(r.Entries))
	for i := range r.Entries {
		entries[i] = r.Entries[i].RedactedCopy()
	}
	return SubagentFollowupRecord{
		SchemaVersion:           r.SchemaVersion,
		LedgerID:                sanitizeCompactSpecInline(r.LedgerID),
		RecipientConversationID: sanitizeCompactSpecInline(r.RecipientConversationID),
		Branch:                  sanitizeCompactSpecInline(r.Branch),
		Entries:                 entries,
		CreatedAt:               sanitizeCompactSpecInline(r.CreatedAt),
		UpdatedAt:               sanitizeCompactSpecInline(r.UpdatedAt),
	}
}

// MarshalJSON serializes SubagentFollowupRecord with SetEscapeHTML(false),
// non-nil arrays, and secret redaction.
func (r SubagentFollowupRecord) MarshalJSON() ([]byte, error) {
	type subagentFollowupRecordAlias SubagentFollowupRecord
	return prescreens.MarshalJSONNoEscape(subagentFollowupRecordAlias(r.RedactedCopy()))
}

// CoordinatorSnapshotHints supplies optional caller-verified live state hints
// for pure-FS passive synchronization of the active Coordinator ledger.
type CoordinatorSnapshotHints struct {
	Branch                string
	BaseRef               string
	ConversationID        string
	RefreshConversationID bool
	LastUserInput         string
	RecordUserDirective   bool
	NonExemptTreeHash     string
	FreezeActive          *bool
	ReceiptStatus         string
	RequiredPasses        []string
	CompletedPasses       []string
	MissingPasses         []string
	OpenFindingsCount     *int
	AppendedLanes         []string
	AppendedAdhocMessages []string
	Harnesses             []string
	HomeDir               string
	Config                *config.Config
	Env                   map[string]string
	Platform              string
	Now                   func() time.Time
}

// CompactionCursor tracks the last injected compaction step and correlated
// ledger for a single conversation ID to guarantee idempotent re-anchoring.
type CompactionCursor struct {
	SchemaVersion      int    `json:"schema_version"`
	ConversationID     string `json:"conversation_id"`
	LastCheckpointStep int    `json:"last_checkpoint_step"`
	LastTokenDropStep  int    `json:"last_token_drop_step"`
	LastInjectedAt     string `json:"last_injected_at,omitempty"`
	CorrelatedRole     string `json:"correlated_role,omitempty"`
	CorrelatedLedgerID string `json:"correlated_ledger_id,omitempty"`
	UpdatedAt          string `json:"updated_at"`
}

// RedactedCopy returns a non-mutating copy of CompactionCursor with secret redaction.
func (c *CompactionCursor) RedactedCopy() CompactionCursor {
	if c == nil {
		return CompactionCursor{}
	}
	return CompactionCursor{
		SchemaVersion:      c.SchemaVersion,
		ConversationID:     sanitizeCompactSpecInline(c.ConversationID),
		LastCheckpointStep: c.LastCheckpointStep,
		LastTokenDropStep:  c.LastTokenDropStep,
		LastInjectedAt:     sanitizeCompactSpecInline(c.LastInjectedAt),
		CorrelatedRole:     sanitizeCompactSpecInline(c.CorrelatedRole),
		CorrelatedLedgerID: sanitizeCompactSpecInline(c.CorrelatedLedgerID),
		UpdatedAt:          sanitizeCompactSpecInline(c.UpdatedAt),
	}
}

// MarshalJSON serializes CompactionCursor with SetEscapeHTML(false) and secret redaction.
func (c CompactionCursor) MarshalJSON() ([]byte, error) {
	type compactionCursorAlias CompactionCursor
	return prescreens.MarshalJSONNoEscape(compactionCursorAlias(c.RedactedCopy()))
}

// PersistTaskOptions configures PersistCompactionTask.
type PersistTaskOptions struct {
	Role                string
	Branch              string
	ConversationID      string
	Goal                string
	Phase               string
	LockedDecisions     []string
	NegativeConstraints []string
	ActiveLanes         []string
	Milestones          []string
	Notes               []string
	Replace             bool
	Clear               bool
	Harness             string
	ToolName            string
	ToolCallID          string
	Domain              string
	SpecialistSkill     string
	WorkerRoleLabel     string
	Model               string
	Prompt              string
	RawStdin            []byte
	Format              string
	HomeDir             string
	Config              *config.Config
	Env                 map[string]string
	Platform            string
	Now                 func() time.Time
}

// PersistTaskResult is returned by PersistCompactionTask.
type PersistTaskResult struct {
	OK           bool   `json:"ok"`
	Mode         string `json:"mode"`
	Skipped      bool   `json:"skipped,omitempty"`
	SkipReason   string `json:"skip_reason,omitempty"`
	Action       string `json:"action"`
	Role         string `json:"role,omitempty"`
	LedgerID     string `json:"ledger_id,omitempty"`
	LedgerPath   string `json:"ledger_path,omitempty"`
	MetadataPath string `json:"metadata_path,omitempty"`
	Branch       string `json:"branch,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

// RedactedCopy returns a non-mutating copy of PersistTaskResult with secret redaction.
func (r *PersistTaskResult) RedactedCopy() PersistTaskResult {
	if r == nil {
		return PersistTaskResult{}
	}
	return PersistTaskResult{
		OK:           r.OK,
		Mode:         sanitizeCompactSpecInline(r.Mode),
		Skipped:      r.Skipped,
		SkipReason:   sanitizeCompactSpecInline(r.SkipReason),
		Action:       sanitizeCompactSpecInline(r.Action),
		Role:         sanitizeCompactSpecInline(r.Role),
		LedgerID:     sanitizeCompactSpecInline(r.LedgerID),
		LedgerPath:   sanitizeCompactSpecInline(r.LedgerPath),
		MetadataPath: sanitizeCompactSpecInline(r.MetadataPath),
		Branch:       sanitizeCompactSpecInline(r.Branch),
		UpdatedAt:    sanitizeCompactSpecInline(r.UpdatedAt),
	}
}

// MarshalJSON serializes PersistTaskResult with SetEscapeHTML(false) and secret redaction.
func (r PersistTaskResult) MarshalJSON() ([]byte, error) {
	type persistTaskResultAlias PersistTaskResult
	return prescreens.MarshalJSONNoEscape(persistTaskResultAlias(r.RedactedCopy()))
}

// CompactionCheckOptions configures CheckCompaction.
type CompactionCheckOptions struct {
	Format          string
	TranscriptPath  string
	ConversationID  string
	BaseRef         string
	InvocationNum   *int
	LastUserInput   string
	Harnesses       []string
	HomeDir         string
	FallbackRepoDir string
	Config          *config.Config
	Env             map[string]string
	Platform        string
	Now             func() time.Time
}

// CompactionCheckResult is returned by CheckCompaction.
type CompactionCheckResult struct {
	OK                bool                  `json:"ok"`
	Mode              string                `json:"mode"`
	Compacted         bool                  `json:"compacted"`
	AlreadyInjected   bool                  `json:"already_injected,omitempty"`
	Skipped           bool                  `json:"skipped,omitempty"`
	SkipReason        string                `json:"skip_reason,omitempty"`
	DetectionSignal   string                `json:"detection_signal,omitempty"`
	DetectedStepIndex int                   `json:"detected_step_index,omitempty"`
	PrevTotalTokens   int                   `json:"prev_total_tokens,omitempty"`
	CurrTotalTokens   int                   `json:"curr_total_tokens,omitempty"`
	Role              string                `json:"role,omitempty"`
	Ledger            *CompactLedgerSummary `json:"ledger,omitempty"`
	EffectiveFormat   string                `json:"effective_format,omitempty"`
	InjectedMarkdown  string                `json:"injected_markdown,omitempty"`
}

// RedactedCopy returns a deep, non-mutating copy of CompactionCheckResult with secret redaction.
func (r *CompactionCheckResult) RedactedCopy() CompactionCheckResult {
	if r == nil {
		return CompactionCheckResult{}
	}
	var ledgerOut *CompactLedgerSummary
	if r.Ledger != nil {
		cp := r.Ledger.RedactedCopy()
		ledgerOut = &cp
	}
	return CompactionCheckResult{
		OK:                r.OK,
		Mode:              sanitizeCompactSpecInline(r.Mode),
		Compacted:         r.Compacted,
		AlreadyInjected:   r.AlreadyInjected,
		Skipped:           r.Skipped,
		SkipReason:        sanitizeCompactSpecInline(r.SkipReason),
		DetectionSignal:   sanitizeCompactSpecInline(r.DetectionSignal),
		DetectedStepIndex: r.DetectedStepIndex,
		PrevTotalTokens:   r.PrevTotalTokens,
		CurrTotalTokens:   r.CurrTotalTokens,
		Role:              sanitizeCompactSpecInline(r.Role),
		Ledger:            ledgerOut,
		EffectiveFormat:   sanitizeCompactSpecInline(r.EffectiveFormat),
		InjectedMarkdown:  prescreens.RedactSecretsInText(r.InjectedMarkdown),
	}
}

// MarshalJSON serializes CompactionCheckResult with SetEscapeHTML(false) and secret redaction.
func (r CompactionCheckResult) MarshalJSON() ([]byte, error) {
	type compactionCheckResultAlias CompactionCheckResult
	return prescreens.MarshalJSONNoEscape(compactionCheckResultAlias(r.RedactedCopy()))
}
