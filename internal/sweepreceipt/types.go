// Package sweepreceipt implements StewardKit's external, zero-footprint sweep
// receipt engine keyed by the SHA-256 hash of non-exempt changed files in a
// branch diff, enforcing required review passes and Hard Ban #3 (distinct
// independent triager) before delivery.
package sweepreceipt

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	// CurrentSchemaVersion is the current on-disk SweepReceipt JSON schema version.
	CurrentSchemaVersion = 1

	// Canonical review and verification pass names.
	PassCodeReview       = "code-review"
	PassSecurityAudit    = "security-audit"
	PassPerformanceAudit = "performance-audit"
	PassRefactoring      = "refactoring"
	PassVerifier         = "verifier"
	PassReleaseManager   = "release-manager"
	PassTriage           = "triage"
	PassFixVerify        = "fix-verify"

	// maxReceiptBytes caps receipt JSON reads and writes (256 KiB).
	maxReceiptBytes int64 = 256 << 10

	// maxSiblingScopeNoteRunes bounds --sibling-scope-note length.
	maxSiblingScopeNoteRunes = 512

	// maxStampFieldRunes bounds free-form stamp metadata fields (AgentID,
	// LoadedSkill, FallbackReason), matching maxSiblingScopeNoteRunes.
	maxStampFieldRunes = 512

	// maxTelemetryFieldRunes bounds telemetry/latch string fields persisted in
	// spawn_log.json and coordinator_ack_pending.json on UTF-8 rune boundaries.
	maxTelemetryFieldRunes = 512

	// maxReasonRunes bounds free-form CLI reason fields persisted in
	// active_freeze.json and allow_once.json.
	maxReasonRunes = 2048

	// emptySHA256Hex is the canonical SHA-256 hex digest of an empty byte slice.
	emptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// spawnLogFileName is the external, zero-footprint observed spawn telemetry log
	// stored inside the sweeps state directory (`<= maxObservedSpawns` entries).
	spawnLogFileName     = "spawn_log.json"
	spawnLogLockFileName = "spawn_log.lock"
	maxObservedSpawns    = 64

	// coordinatorAckFileName is the external, zero-footprint pause-and-verify latch
	// written by `hooks compact-reminder` and cleared on `Stop` or after TTL expiry.
	coordinatorAckFileName   = "coordinator_ack_pending.json"
	DefaultCoordinatorAckTTL = 2 * time.Minute
)

var (
	// Compiled once at package init (linear-time RE2, zero runtime regex compilation).
	sha256HexRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	oidHexRE        = regexp.MustCompile(`^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$`)
	severityTallyRE = regexp.MustCompile(`^[0-9]+/[0-9]+/[0-9]+/[0-9]+$`)

	validPasses = map[string]bool{
		PassCodeReview:       true,
		PassSecurityAudit:    true,
		PassPerformanceAudit: true,
		PassRefactoring:      true,
		PassVerifier:         true,
		PassReleaseManager:   true,
		PassTriage:           true,
		PassFixVerify:        true,
	}

	canonicalPassOrder = []string{
		PassCodeReview,
		PassSecurityAudit,
		PassPerformanceAudit,
		PassRefactoring,
		PassVerifier,
		PassReleaseManager,
		PassTriage,
		PassFixVerify,
	}

	reviewerPasses = []string{
		PassCodeReview,
		PassSecurityAudit,
		PassPerformanceAudit,
		PassRefactoring,
		PassVerifier,
		PassReleaseManager,
	}
)

// ReceiptError represents a validation, policy, or persistence failure in sweepreceipt.
type ReceiptError struct {
	Msg string
	Err error
}

func (e *ReceiptError) Error() string {
	return e.Msg
}

func (e *ReceiptError) Unwrap() error {
	return e.Err
}

func newReceiptError(format string, args ...any) error {
	return &ReceiptError{Msg: fmt.Sprintf(format, args...)}
}

func wrapReceiptError(err error, format string, args ...any) error {
	return &ReceiptError{Msg: fmt.Sprintf(format, args...), Err: err}
}

// PassStamp records a single completed review, audit, triage, or fix-verify pass.
type PassStamp struct {
	Pass             string `json:"pass"`
	AgentID          string `json:"agent_id"`
	LoadedSkill      string `json:"loaded_skill"`
	ModelTier        string `json:"model_tier,omitempty"`
	Effort           string `json:"effort,omitempty"`
	FallbackReason   string `json:"fallback_reason,omitempty"`
	Findings         int    `json:"findings"`
	SeverityTally    string `json:"severity_tally,omitempty"`
	PreCommit        bool   `json:"pre_commit,omitempty"`
	StagedTreeHash   string `json:"staged_tree_hash,omitempty"`
	SiblingsChecked  *int   `json:"siblings_checked,omitempty"`
	SiblingScopeNote string `json:"sibling_scope_note,omitempty"`
	StampedAt        string `json:"stamped_at"`
}

// RedactedCopy returns a non-mutating copy of PassStamp with defense-in-depth
// secret redaction applied to every string field.
func (s *PassStamp) RedactedCopy() PassStamp {
	if s == nil {
		return PassStamp{}
	}
	var siblingsChecked *int
	if s.SiblingsChecked != nil {
		v := *s.SiblingsChecked
		siblingsChecked = &v
	}
	return PassStamp{
		Pass:             prescreens.RedactSecretsInText(s.Pass),
		AgentID:          prescreens.RedactSecretsInText(s.AgentID),
		LoadedSkill:      prescreens.RedactSecretsInText(s.LoadedSkill),
		ModelTier:        prescreens.RedactSecretsInText(s.ModelTier),
		Effort:           prescreens.RedactSecretsInText(s.Effort),
		FallbackReason:   prescreens.RedactSecretsInText(s.FallbackReason),
		Findings:         s.Findings,
		SeverityTally:    prescreens.RedactSecretsInText(s.SeverityTally),
		PreCommit:        s.PreCommit,
		StagedTreeHash:   prescreens.RedactSecretsInText(s.StagedTreeHash),
		SiblingsChecked:  siblingsChecked,
		SiblingScopeNote: prescreens.RedactSecretsInText(s.SiblingScopeNote),
		StampedAt:        prescreens.RedactSecretsInText(s.StampedAt),
	}
}

type passStampAlias PassStamp

// MarshalJSON serializes PassStamp using SetEscapeHTML(false) and defense-in-depth
// secret redaction.
func (s PassStamp) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(passStampAlias(s.RedactedCopy()))
}

func redactPassStamps(src []PassStamp) []PassStamp {
	out := make([]PassStamp, len(src))
	for i := range src {
		out[i] = src[i].RedactedCopy()
	}
	return out
}

// SweepReceipt is the persisted JSON receipt tying required review passes and
// completed pass stamps to a specific NonExemptTreeHash.
type SweepReceipt struct {
	SchemaVersion        int         `json:"schema_version"`
	RepoID               string      `json:"repo_id"`
	BaseRef              string      `json:"base_ref"`
	HeadSHA              string      `json:"head_sha"`
	NonExemptTreeHash    string      `json:"non_exempt_tree_hash"`
	Profile              string      `json:"profile"`
	OrchestrationMode    string      `json:"orchestration_mode"`
	RequiredReviewPasses []string    `json:"required_review_passes"`
	Stamps               []PassStamp `json:"stamps"`
	CreatedAt            string      `json:"created_at,omitempty"`
	UpdatedAt            string      `json:"updated_at"`
}

// RedactedCopy returns a deep, non-mutating copy of SweepReceipt with guaranteed
// non-nil slices and defense-in-depth secret redaction across all string fields.
func (r *SweepReceipt) RedactedCopy() SweepReceipt {
	if r == nil {
		return SweepReceipt{
			RequiredReviewPasses: []string{},
			Stamps:               []PassStamp{},
		}
	}
	return SweepReceipt{
		SchemaVersion:        r.SchemaVersion,
		RepoID:               prescreens.RedactSecretsInText(r.RepoID),
		BaseRef:              prescreens.RedactSecretsInText(r.BaseRef),
		HeadSHA:              prescreens.RedactSecretsInText(r.HeadSHA),
		NonExemptTreeHash:    prescreens.RedactSecretsInText(r.NonExemptTreeHash),
		Profile:              prescreens.RedactSecretsInText(r.Profile),
		OrchestrationMode:    prescreens.RedactSecretsInText(r.OrchestrationMode),
		RequiredReviewPasses: prescreens.RedactStringSlice(r.RequiredReviewPasses),
		Stamps:               redactPassStamps(r.Stamps),
		CreatedAt:            prescreens.RedactSecretsInText(r.CreatedAt),
		UpdatedAt:            prescreens.RedactSecretsInText(r.UpdatedAt),
	}
}

// MarshalJSON serializes SweepReceipt using SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and single-pass defense-in-depth secret redaction.
func (r SweepReceipt) MarshalJSON() ([]byte, error) {
	rc := r.RedactedCopy()
	stamps := make([]passStampAlias, len(rc.Stamps))
	for i := range rc.Stamps {
		stamps[i] = passStampAlias(rc.Stamps[i])
	}
	wire := struct {
		SchemaVersion        int              `json:"schema_version"`
		RepoID               string           `json:"repo_id"`
		BaseRef              string           `json:"base_ref"`
		HeadSHA              string           `json:"head_sha"`
		NonExemptTreeHash    string           `json:"non_exempt_tree_hash"`
		Profile              string           `json:"profile"`
		OrchestrationMode    string           `json:"orchestration_mode"`
		RequiredReviewPasses []string         `json:"required_review_passes"`
		Stamps               []passStampAlias `json:"stamps"`
		CreatedAt            string           `json:"created_at,omitempty"`
		UpdatedAt            string           `json:"updated_at"`
	}{
		SchemaVersion:        rc.SchemaVersion,
		RepoID:               rc.RepoID,
		BaseRef:              rc.BaseRef,
		HeadSHA:              rc.HeadSHA,
		NonExemptTreeHash:    rc.NonExemptTreeHash,
		Profile:              rc.Profile,
		OrchestrationMode:    rc.OrchestrationMode,
		RequiredReviewPasses: rc.RequiredReviewPasses,
		Stamps:               stamps,
		CreatedAt:            rc.CreatedAt,
		UpdatedAt:            rc.UpdatedAt,
	}
	return prescreens.MarshalJSONNoEscape(wire)
}

// StampOptions configures StampPass.
type StampOptions struct {
	BaseRef          string            `json:"base_ref"`
	Pass             string            `json:"pass"`
	AgentID          string            `json:"agent_id"`
	LoadedSkill      string            `json:"loaded_skill"`
	ModelTier        string            `json:"model_tier,omitempty"`
	Effort           string            `json:"effort,omitempty"`
	FallbackReason   string            `json:"fallback_reason,omitempty"`
	Findings         int               `json:"findings"`
	SeverityTally    string            `json:"severity_tally,omitempty"`
	PreCommit        bool              `json:"pre_commit,omitempty"`
	SiblingsChecked  *int              `json:"siblings_checked,omitempty"`
	SiblingScopeNote string            `json:"sibling_scope_note,omitempty"`
	HomeDir          string            `json:"home_dir,omitempty"`
	Config           *config.Config    `json:"-"`
	Env              map[string]string `json:"-"`
	Platform         string            `json:"-"`
}

// RedactedCopy returns a non-mutating copy of StampOptions with defense-in-depth
// secret redaction applied to all serialized string fields.
func (o *StampOptions) RedactedCopy() StampOptions {
	if o == nil {
		return StampOptions{}
	}
	var siblingsChecked *int
	if o.SiblingsChecked != nil {
		v := *o.SiblingsChecked
		siblingsChecked = &v
	}
	return StampOptions{
		BaseRef:          prescreens.RedactSecretsInText(o.BaseRef),
		Pass:             prescreens.RedactSecretsInText(o.Pass),
		AgentID:          prescreens.RedactSecretsInText(o.AgentID),
		LoadedSkill:      prescreens.RedactSecretsInText(o.LoadedSkill),
		ModelTier:        prescreens.RedactSecretsInText(o.ModelTier),
		Effort:           prescreens.RedactSecretsInText(o.Effort),
		FallbackReason:   prescreens.RedactSecretsInText(o.FallbackReason),
		Findings:         o.Findings,
		SeverityTally:    prescreens.RedactSecretsInText(o.SeverityTally),
		PreCommit:        o.PreCommit,
		SiblingsChecked:  siblingsChecked,
		SiblingScopeNote: prescreens.RedactSecretsInText(o.SiblingScopeNote),
		HomeDir:          prescreens.RedactSecretsInText(o.HomeDir),
		Config:           o.Config,
		Env:              o.Env,
		Platform:         o.Platform,
	}
}

// MarshalJSON serializes StampOptions using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (o StampOptions) MarshalJSON() ([]byte, error) {
	type stampOptionsAlias StampOptions
	return prescreens.MarshalJSONNoEscape(stampOptionsAlias(o.RedactedCopy()))
}

// StampResult is the structured result returned by StampPass.
type StampResult struct {
	OK                   bool     `json:"ok"`
	Mode                 string   `json:"mode"`
	Pass                 string   `json:"pass"`
	HeadSHA              string   `json:"head_sha"`
	NonExemptTreeHash    string   `json:"non_exempt_tree_hash"`
	ReceiptPath          string   `json:"receipt_path"`
	RequiredReviewPasses []string `json:"required_review_passes"`
	CompletedPasses      []string `json:"completed_passes"`
	MissingPasses        []string `json:"missing_passes"`
}

// RedactedCopy returns a deep, non-mutating copy of StampResult with guaranteed
// non-nil slices and defense-in-depth secret redaction across all string fields.
func (r *StampResult) RedactedCopy() StampResult {
	if r == nil {
		return StampResult{
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
		}
	}
	return StampResult{
		OK:                   r.OK,
		Mode:                 prescreens.RedactSecretsInText(r.Mode),
		Pass:                 prescreens.RedactSecretsInText(r.Pass),
		HeadSHA:              prescreens.RedactSecretsInText(r.HeadSHA),
		NonExemptTreeHash:    prescreens.RedactSecretsInText(r.NonExemptTreeHash),
		ReceiptPath:          prescreens.RedactSecretsInText(r.ReceiptPath),
		RequiredReviewPasses: prescreens.RedactStringSlice(r.RequiredReviewPasses),
		CompletedPasses:      prescreens.RedactStringSlice(r.CompletedPasses),
		MissingPasses:        prescreens.RedactStringSlice(r.MissingPasses),
	}
}

// MarshalJSON serializes StampResult using SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (r StampResult) MarshalJSON() ([]byte, error) {
	type stampResultAlias StampResult
	return prescreens.MarshalJSONNoEscape(stampResultAlias(r.RedactedCopy()))
}

// PreResolvedGit carries already-validated git metadata from callers such as
// sweepprep and delivery so hash computation and receipt verification skip
// redundant git rev-parse, merge-base, and core.ignorecase subprocesses.
type PreResolvedGit struct {
	GitToplevel     string
	RepoSubpath     string
	BaseRef         string
	DiffBase        string
	HeadSHA         string
	CaseInsensitive bool
}

// VerifyOptions configures VerifyReceipt and VerifyPreCommitFixVerify.
type VerifyOptions struct {
	BaseRef        string            `json:"base_ref"`
	HeadRef        string            `json:"head_ref,omitempty"`
	HomeDir        string            `json:"home_dir,omitempty"`
	Config         *config.Config    `json:"-"`
	Env            map[string]string `json:"-"`
	Platform       string            `json:"-"`
	PreResolvedGit *PreResolvedGit   `json:"-"`
}

// RedactedCopy returns a non-mutating copy of VerifyOptions with defense-in-depth
// secret redaction applied to all serialized string fields.
func (o *VerifyOptions) RedactedCopy() VerifyOptions {
	if o == nil {
		return VerifyOptions{}
	}
	return VerifyOptions{
		BaseRef:        prescreens.RedactSecretsInText(o.BaseRef),
		HeadRef:        prescreens.RedactSecretsInText(o.HeadRef),
		HomeDir:        prescreens.RedactSecretsInText(o.HomeDir),
		Config:         o.Config,
		Env:            o.Env,
		Platform:       o.Platform,
		PreResolvedGit: o.PreResolvedGit,
	}
}

// MarshalJSON serializes VerifyOptions using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (o VerifyOptions) MarshalJSON() ([]byte, error) {
	type verifyOptionsAlias VerifyOptions
	return prescreens.MarshalJSONNoEscape(verifyOptionsAlias(o.RedactedCopy()))
}

// VerifyResult is the structured result returned by VerifyReceipt.
type VerifyResult struct {
	OK                   bool     `json:"ok"`
	Mode                 string   `json:"mode"`
	BaseRef              string   `json:"base_ref"`
	HeadSHA              string   `json:"head_sha"`
	NonExemptTreeHash    string   `json:"non_exempt_tree_hash"`
	ZeroChangeExit       bool     `json:"zero_change_exit"`
	ReceiptPath          string   `json:"receipt_path"`
	RequiredReviewPasses []string `json:"required_review_passes"`
	CompletedPasses      []string `json:"completed_passes"`
	MissingPasses        []string `json:"missing_passes"`
	FailedPasses         []string `json:"failed_passes"`
	Issues               []string `json:"issues"`
	Warnings             []string `json:"warnings"`
}

// RedactedCopy returns a deep, non-mutating copy of VerifyResult with guaranteed
// non-nil slices and defense-in-depth secret redaction across all string fields.
func (r *VerifyResult) RedactedCopy() VerifyResult {
	if r == nil {
		return VerifyResult{
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
			FailedPasses:         []string{},
			Issues:               []string{},
			Warnings:             []string{},
		}
	}
	return VerifyResult{
		OK:                   r.OK,
		Mode:                 prescreens.RedactSecretsInText(r.Mode),
		BaseRef:              prescreens.RedactSecretsInText(r.BaseRef),
		HeadSHA:              prescreens.RedactSecretsInText(r.HeadSHA),
		NonExemptTreeHash:    prescreens.RedactSecretsInText(r.NonExemptTreeHash),
		ZeroChangeExit:       r.ZeroChangeExit,
		ReceiptPath:          prescreens.RedactSecretsInText(r.ReceiptPath),
		RequiredReviewPasses: prescreens.RedactStringSlice(r.RequiredReviewPasses),
		CompletedPasses:      prescreens.RedactStringSlice(r.CompletedPasses),
		MissingPasses:        prescreens.RedactStringSlice(r.MissingPasses),
		FailedPasses:         prescreens.RedactStringSlice(r.FailedPasses),
		Issues:               prescreens.RedactStringSlice(r.Issues),
		Warnings:             prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON serializes VerifyResult using SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (r VerifyResult) MarshalJSON() ([]byte, error) {
	type verifyResultAlias VerifyResult
	return prescreens.MarshalJSONNoEscape(verifyResultAlias(r.RedactedCopy()))
}

// ComputeRequiredReviewPasses returns the deterministic ordered slice of review
// and triage passes required for a sweep bundle. Returns a non-nil empty slice
// when zeroChangeExit is true. Never includes coordinator, supporting roles, or
// DomainKindSDLC domains.
func ComputeRequiredReviewPasses(zeroChangeExit, securityReq, perfReq, simplifyReq, verifierReq, releaseReq bool, profile string) []string {
	if zeroChangeExit {
		return []string{}
	}
	passes := []string{PassCodeReview}
	if securityReq {
		passes = append(passes, PassSecurityAudit)
	}
	if perfReq {
		passes = append(passes, PassPerformanceAudit)
	}
	if simplifyReq {
		passes = append(passes, PassRefactoring)
	}
	if verifierReq {
		passes = append(passes, PassVerifier)
	}
	if releaseReq {
		passes = append(passes, PassReleaseManager)
	}
	if strings.ToLower(strings.TrimSpace(profile)) != "light" {
		passes = append(passes, PassTriage)
	}
	return passes
}

// ObservedSpawnEntry records a single permitted subagent or swarm worker spawn
// observed by `stewardkit hooks guard`, persisted in external `spawn_log.json`
// for cross-verification inside StampPass and VerifyReceipt.
type ObservedSpawnEntry struct {
	Timestamp      string `json:"timestamp"`
	TreeHash       string `json:"tree_hash,omitempty"`
	Domain         string `json:"domain"`
	LoadedSkill    string `json:"loaded_skill,omitempty"`
	Model          string `json:"model,omitempty"`
	ResolvedTier   string `json:"resolved_tier,omitempty"`
	ResolvedEffort string `json:"resolved_effort,omitempty"`
	Harness        string `json:"harness,omitempty"`
	ModelCapable   *bool  `json:"model_capable,omitempty"`
	Source         string `json:"source,omitempty"`
}

// RedactedCopy returns a non-mutating copy of ObservedSpawnEntry with
// defense-in-depth secret redaction applied to every string field.
func (e *ObservedSpawnEntry) RedactedCopy() ObservedSpawnEntry {
	if e == nil {
		return ObservedSpawnEntry{}
	}
	var modelCapable *bool
	if e.ModelCapable != nil {
		v := *e.ModelCapable
		modelCapable = &v
	}
	return ObservedSpawnEntry{
		Timestamp:      prescreens.RedactSecretsInText(e.Timestamp),
		TreeHash:       prescreens.RedactSecretsInText(e.TreeHash),
		Domain:         prescreens.RedactSecretsInText(e.Domain),
		LoadedSkill:    prescreens.RedactSecretsInText(e.LoadedSkill),
		Model:          prescreens.RedactSecretsInText(e.Model),
		ResolvedTier:   prescreens.RedactSecretsInText(e.ResolvedTier),
		ResolvedEffort: prescreens.RedactSecretsInText(e.ResolvedEffort),
		Harness:        prescreens.RedactSecretsInText(e.Harness),
		ModelCapable:   modelCapable,
		Source:         prescreens.RedactSecretsInText(e.Source),
	}
}

type observedSpawnEntryAlias ObservedSpawnEntry

// MarshalJSON serializes ObservedSpawnEntry using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (e ObservedSpawnEntry) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(observedSpawnEntryAlias(e.RedactedCopy()))
}

type observedSpawnLog struct {
	SchemaVersion int                  `json:"schema_version"`
	Entries       []ObservedSpawnEntry `json:"entries"`
}

func (l *observedSpawnLog) RedactedCopy() observedSpawnLog {
	if l == nil {
		return observedSpawnLog{
			SchemaVersion: CurrentSchemaVersion,
			Entries:       []ObservedSpawnEntry{},
		}
	}
	entries := make([]ObservedSpawnEntry, len(l.Entries))
	for i := range l.Entries {
		entries[i] = l.Entries[i].RedactedCopy()
	}
	return observedSpawnLog{
		SchemaVersion: l.SchemaVersion,
		Entries:       entries,
	}
}

func (l observedSpawnLog) MarshalJSON() ([]byte, error) {
	rc := l.RedactedCopy()
	entries := make([]observedSpawnEntryAlias, len(rc.Entries))
	for i := range rc.Entries {
		entries[i] = observedSpawnEntryAlias(rc.Entries[i])
	}
	wire := struct {
		SchemaVersion int                       `json:"schema_version"`
		Entries       []observedSpawnEntryAlias `json:"entries"`
	}{
		SchemaVersion: rc.SchemaVersion,
		Entries:       entries,
	}
	return prescreens.MarshalJSONNoEscape(wire)
}

// CoordinatorAckPending is the persisted external pause-and-verify latch stored
// at `<storeDir>/coordinator_ack_pending.json` while awaiting user verification
// after Turn 0, compaction, or coordinator phase escalation.
type CoordinatorAckPending struct {
	SchemaVersion int    `json:"schema_version"`
	SessionID     string `json:"session_id,omitempty"`
	Format        string `json:"format,omitempty"`
	Event         string `json:"event"`
	Phase         string `json:"phase"`
	Tier          string `json:"tier"`
	Effort        string `json:"effort"`
	Reason        string `json:"reason"`
	CreatedAt     string `json:"created_at"`
}

// RedactedCopy returns a non-mutating copy of CoordinatorAckPending with
// defense-in-depth secret redaction applied to every string field.
func (p *CoordinatorAckPending) RedactedCopy() CoordinatorAckPending {
	if p == nil {
		return CoordinatorAckPending{}
	}
	return CoordinatorAckPending{
		SchemaVersion: p.SchemaVersion,
		SessionID:     prescreens.RedactSecretsInText(p.SessionID),
		Format:        prescreens.RedactSecretsInText(p.Format),
		Event:         prescreens.RedactSecretsInText(p.Event),
		Phase:         prescreens.RedactSecretsInText(p.Phase),
		Tier:          prescreens.RedactSecretsInText(p.Tier),
		Effort:        prescreens.RedactSecretsInText(p.Effort),
		Reason:        prescreens.RedactSecretsInText(p.Reason),
		CreatedAt:     prescreens.RedactSecretsInText(p.CreatedAt),
	}
}

// MarshalJSON serializes CoordinatorAckPending using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (p CoordinatorAckPending) MarshalJSON() ([]byte, error) {
	type coordinatorAckPendingAlias CoordinatorAckPending
	return prescreens.MarshalJSONNoEscape(coordinatorAckPendingAlias(p.RedactedCopy()))
}
