// Package delivery implements StewardKit's deterministic pre-delivery gate
// verification (`stewardkit check-delivery`) and TOCTOU-hardened ephemeral
// artifact cleanup (`stewardkit cleanup`) with 1:1 parity to StewardKit v0.9.0.
package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	// GhTimeout bounds `gh pr view` subprocess execution when ctx has no deadline.
	GhTimeout = 15 * time.Second

	// ghWaitDelay bounds how long exec.Cmd waits for child-inherited pipes after exit.
	ghWaitDelay = 2 * time.Second

	// ghMaxOutputBytes caps stdout and stderr buffered from `gh pr view` (4 MiB each).
	ghMaxOutputBytes int64 = 4 * 1024 * 1024
)

var (
	ghPRViewCmd = []string{
		"gh",
		"pr",
		"view",
		"--json",
		"number,state,isDraft,baseRefName,headRefOid,mergeStateStatus,statusCheckRollup,url",
	}

	oidHexRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

	errGhOutputTooLarge = errors.New("gh command output exceeds maximum allowed size")

	ciFailStates = map[string]bool{
		"FAILURE":         true,
		"ERROR":           true,
		"CANCELLED":       true,
		"TIMED_OUT":       true,
		"ACTION_REQUIRED": true,
		"STARTUP_FAILURE": true,
		"STALE":           true,
	}

	ciPendingStates = map[string]bool{
		"PENDING":     true,
		"QUEUED":      true,
		"IN_PROGRESS": true,
		"EXPECTED":    true,
		"WAITING":     true,
		"REQUESTED":   true,
	}

	ciPassStates = map[string]bool{
		"SUCCESS": true,
		"NEUTRAL": true,
		"SKIPPED": true,
	}
)

// DeliveryError is returned when CheckDelivery or RunCleanup cannot safely execute.
type DeliveryError struct {
	Msg string
	Err error
}

func (e *DeliveryError) Error() string {
	return e.Msg
}

func (e *DeliveryError) Unwrap() error {
	return e.Err
}

// GhResult captures the exit status and output of running a `gh` subprocess.
type GhResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// GhRunner executes a `gh` command in cwd and returns its result.
// Returning (nil, nil) or an error wrapping os.ErrNotExist / exec.ErrNotFound
// indicates that `gh` is not installed. Returning context.DeadlineExceeded
// indicates a subprocess timeout.
type GhRunner func(ctx context.Context, cmd []string, cwd string) (*GhResult, error)

// String returns a pointer to s for optional string fields in DeliveryOptions
// and CleanupOptions.
func String(s string) *string {
	return &s
}

// DeliveryOptions configures CheckDelivery execution.
type DeliveryOptions struct {
	// BaseRef optionally overrides cfg.Git.DefaultBranch as the target base ref.
	// Nil uses cfg.Git.DefaultBranch; non-nil validates the explicit value.
	BaseRef *string

	// SkipCI skips querying GitHub PR CI/status checks via `gh pr view`.
	SkipCI bool

	// SkipSweepVerify skips verifying the external sweep receipt for required review passes.
	SkipSweepVerify bool

	// AllowProtected downgrades modified bar.protected_files from FAIL to WARN.
	AllowProtected bool

	// NoPrescreens skips static pre-screens (secret_scan, python_compat, perf_prescreen, dedup_prescreen).
	NoPrescreens bool

	// HomeDir optionally overrides the user home directory for config resolution.
	HomeDir string

	// Env optionally overrides environment variables for config resolution.
	Env map[string]string

	// Platform optionally overrides platform detection for config resolution.
	Platform string

	// DiskUsageFn optionally injects a disk-usage provider for deterministic testing.
	DiskUsageFn doctor.DiskUsageFunc

	// GhRunner optionally injects a `gh` command runner for deterministic testing.
	GhRunner GhRunner
}

// DeliveryCheckReport is the structured preflight report returned by CheckDelivery.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type DeliveryCheckReport struct {
	OK                bool                          `json:"ok"`
	Mode              string                        `json:"mode"`
	RepoRoot          string                        `json:"repo"`
	GitToplevel       string                        `json:"git_toplevel"`
	Branch            string                        `json:"branch"`
	BaseRef           string                        `json:"base_ref"`
	DeliveryMode      string                        `json:"delivery_mode"`
	MergeStrategy     string                        `json:"merge_strategy"`
	PushPolicy        string                        `json:"push_policy"`
	Dirty             bool                          `json:"dirty"`
	DirtyFiles        []string                      `json:"dirty_files"`
	PRNumber          *int                          `json:"pr_number"`
	PRState           *string                       `json:"pr_state"`
	PRBaseRef         *string                       `json:"pr_base_ref"`
	PRHeadRefOid      *string                       `json:"pr_head_ref_oid"`
	PRMergeState      *string                       `json:"pr_merge_state"`
	Checks            []checks.CheckResult          `json:"checks"`
	PrescreenFindings []prescreens.PrescreenFinding `json:"prescreen_findings"`
}

// DeliveryJSONPayload is the canonical JSON payload emitted by `stewardkit check-delivery --json`.
type DeliveryJSONPayload struct {
	OK                bool                          `json:"ok"`
	Mode              string                        `json:"mode"`
	Repo              string                        `json:"repo"`
	GitToplevel       string                        `json:"git_toplevel"`
	Branch            string                        `json:"branch"`
	BaseRef           string                        `json:"base_ref"`
	DeliveryMode      string                        `json:"delivery_mode"`
	MergeStrategy     string                        `json:"merge_strategy"`
	PushPolicy        string                        `json:"push_policy"`
	Dirty             bool                          `json:"dirty"`
	DirtyFiles        []string                      `json:"dirty_files"`
	PRNumber          *int                          `json:"pr_number"`
	PRState           *string                       `json:"pr_state"`
	PRBaseRef         *string                       `json:"pr_base_ref"`
	PRHeadRefOid      *string                       `json:"pr_head_ref_oid"`
	PRMergeState      *string                       `json:"pr_merge_state"`
	Checks            []checks.CheckResult          `json:"checks"`
	PrescreenFindings []prescreens.PrescreenFinding `json:"prescreen_findings"`
}

type deliveryJSONPayloadAlias DeliveryJSONPayload

func (p DeliveryJSONPayload) redactedCopy() DeliveryJSONPayload {
	return DeliveryJSONPayload{
		OK:                p.OK,
		Mode:              prescreens.RedactSecretsInText(p.Mode),
		Repo:              prescreens.RedactSecretsInText(p.Repo),
		GitToplevel:       prescreens.RedactSecretsInText(p.GitToplevel),
		Branch:            prescreens.RedactSecretsInText(p.Branch),
		BaseRef:           prescreens.RedactSecretsInText(p.BaseRef),
		DeliveryMode:      prescreens.RedactSecretsInText(p.DeliveryMode),
		MergeStrategy:     prescreens.RedactSecretsInText(p.MergeStrategy),
		PushPolicy:        prescreens.RedactSecretsInText(p.PushPolicy),
		Dirty:             p.Dirty,
		DirtyFiles:        prescreens.RedactStringSlice(p.DirtyFiles),
		PRNumber:          cloneIntPtr(p.PRNumber),
		PRState:           prescreens.RedactStringPtr(p.PRState),
		PRBaseRef:         prescreens.RedactStringPtr(p.PRBaseRef),
		PRHeadRefOid:      prescreens.RedactStringPtr(p.PRHeadRefOid),
		PRMergeState:      prescreens.RedactStringPtr(p.PRMergeState),
		Checks:            prescreens.RedactCheckResults(p.Checks),
		PrescreenFindings: prescreens.RedactPrescreenFindings(p.PrescreenFindings),
	}
}

// MarshalJSON guarantees non-nil slice serialization, defense-in-depth secret
// redaction, and SetEscapeHTML(false) for direct json.Marshal callers.
func (p DeliveryJSONPayload) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(deliveryJSONPayloadAlias(p.redactedCopy()))
}

// ToJSONPayload converts DeliveryCheckReport into its canonical JSON payload with
// guaranteed non-nil slices and defense-in-depth secret redaction across checks,
// dirty files, and prescreen findings.
func (r *DeliveryCheckReport) ToJSONPayload() DeliveryJSONPayload {
	if r == nil {
		return DeliveryJSONPayload{}.redactedCopy()
	}
	return DeliveryJSONPayload{
		OK:                r.OK,
		Mode:              r.Mode,
		Repo:              r.RepoRoot,
		GitToplevel:       r.GitToplevel,
		Branch:            r.Branch,
		BaseRef:           r.BaseRef,
		DeliveryMode:      r.DeliveryMode,
		MergeStrategy:     r.MergeStrategy,
		PushPolicy:        r.PushPolicy,
		Dirty:             r.Dirty,
		DirtyFiles:        r.DirtyFiles,
		PRNumber:          r.PRNumber,
		PRState:           r.PRState,
		PRBaseRef:         r.PRBaseRef,
		PRHeadRefOid:      r.PRHeadRefOid,
		PRMergeState:      r.PRMergeState,
		Checks:            r.Checks,
		PrescreenFindings: r.PrescreenFindings,
	}.redactedCopy()
}

// MarshalJSON delegates to ToJSONPayload with SetEscapeHTML(false) via an alias
// type so direct json.Marshal callers get guaranteed non-nil slices and single-pass
// secret redaction without double-redacting.
func (r DeliveryCheckReport) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(deliveryJSONPayloadAlias(r.ToJSONPayload()))
}

// ToDict returns a JSON-compatible map matching Python `check-delivery --json` 1:1.
func (r *DeliveryCheckReport) ToDict() map[string]any {
	p := r.ToJSONPayload()

	checksOut := make([]map[string]any, 0, len(p.Checks))
	for _, c := range p.Checks {
		checksOut = append(checksOut, map[string]any{
			"name":   c.Name,
			"status": c.Status,
			"detail": c.Detail,
		})
	}

	psOut := make([]map[string]any, 0, len(p.PrescreenFindings))
	for _, pf := range p.PrescreenFindings {
		psOut = append(psOut, pf.ToDict())
	}

	var prNumberVal, prStateVal, prBaseVal, prHeadOIDVal, prMergeVal any
	if p.PRNumber != nil {
		prNumberVal = *p.PRNumber
	}
	if p.PRState != nil {
		prStateVal = *p.PRState
	}
	if p.PRBaseRef != nil {
		prBaseVal = *p.PRBaseRef
	}
	if p.PRHeadRefOid != nil {
		prHeadOIDVal = *p.PRHeadRefOid
	}
	if p.PRMergeState != nil {
		prMergeVal = *p.PRMergeState
	}

	return map[string]any{
		"ok":                 p.OK,
		"mode":               p.Mode,
		"repo":               p.Repo,
		"git_toplevel":       p.GitToplevel,
		"branch":             p.Branch,
		"base_ref":           p.BaseRef,
		"delivery_mode":      p.DeliveryMode,
		"merge_strategy":     p.MergeStrategy,
		"push_policy":        p.PushPolicy,
		"dirty":              p.Dirty,
		"dirty_files":        p.DirtyFiles,
		"pr_number":          prNumberVal,
		"pr_state":           prStateVal,
		"pr_base_ref":        prBaseVal,
		"pr_head_ref_oid":    prHeadOIDVal,
		"pr_merge_state":     prMergeVal,
		"checks":             checksOut,
		"prescreen_findings": psOut,
	}
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func shortOID(oid string) string {
	s := strings.TrimSpace(oid)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func compactErrorText(raw string, maxLen int) string {
	sanitized := prescreens.SanitizeSubprocessErrorText(raw)
	collapsed := strings.Join(strings.Fields(sanitized), " ")
	runes := []rune(collapsed)
	if len(runes) <= maxLen {
		return collapsed
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	trimmed := strings.TrimRightFunc(string(runes[:maxLen-3]), unicode.IsSpace)
	return trimmed + "..."
}

func isWindowsPlatformMode(platformName string) bool {
	if platformName == "" {
		return runtime.GOOS == "windows"
	}
	return strings.EqualFold(platformName, "windows") || strings.EqualFold(platformName, "nt")
}

func lookupPathEnv(env map[string]string) (string, bool) {
	if env == nil {
		return os.LookupEnv("PATH")
	}
	v, ok := env["PATH"]
	return v, ok
}

// ResolveGhExecutable safely resolves the `gh` executable from PATH, skipping
// empty/CWD/relative entries, refusing repo-local binaries or symlinks
// targeting cwd or the current working directory, and verifying access(X_OK)
// on POSIX. Returns "" if no safe `gh` binary is found.
func ResolveGhExecutable(cwd, platformName string, env map[string]string) string {
	return ResolveGhExecutableWithBlocked(cwd, nil, platformName, env)
}

// ResolveGhExecutableWithBlocked safely resolves the `gh` executable from PATH
// while also refusing binaries or symlink targets under extraBlockedDirs
// (such as a monorepo's git toplevel) and verifying access(X_OK) on POSIX.
// Returns "" if no safe `gh` binary is found.
func ResolveGhExecutableWithBlocked(cwd string, extraBlockedDirs []string, platformName string, env map[string]string) string {
	resolved := fsutil.ResolveSafeExecutable("gh", cwd, extraBlockedDirs, platformName, env)
	if resolved == "" || runtime.GOOS == "windows" || isWindowsPlatformMode(platformName) {
		return resolved
	}
	if isExecutableByCurrentUser(resolved) {
		return resolved
	}
	// Fallback when an earlier PATH entry has any-user execute mode bits (0o111)
	// but fails access(X_OK) for the current user: probe each PATH entry through
	// fsutil.ResolveSafeExecutable to preserve all symlink/containment invariants.
	rawPath, ok := lookupPathEnv(env)
	if !ok || rawPath == "" {
		return ""
	}
	sep := string(os.PathListSeparator)
	for _, entry := range strings.Split(rawPath, sep) {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		cand := fsutil.ResolveSafeExecutable("gh", cwd, extraBlockedDirs, platformName, map[string]string{"PATH": entry})
		if cand != "" && isExecutableByCurrentUser(cand) {
			return cand
		}
	}
	return ""
}

func runGhWithBlocked(ctx context.Context, cmdArgs []string, cwd string, extraBlockedDirs []string) (*GhResult, error) {
	if len(extraBlockedDirs) == 0 {
		extraBlockedDirs = fsutil.GitExtraBlockedDirs(cwd)
	}
	ghExe := ResolveGhExecutableWithBlocked(cwd, extraBlockedDirs, "", nil)
	if ghExe == "" {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, GhTimeout)
		defer timeoutCancel()
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var execArgs []string
	if len(cmdArgs) > 1 {
		execArgs = cmdArgs[1:]
	}
	cmd := exec.CommandContext(runCtx, ghExe, execArgs...)
	cmd.Dir = cwd
	cmd.WaitDelay = ghWaitDelay
	fsutil.ConfigureProcessGroup(cmd)

	stdout := gitutil.NewLimitedBuffer(ghMaxOutputBytes, errGhOutputTooLarge, cancelRun)
	stderr := gitutil.NewLimitedBuffer(ghMaxOutputBytes, errGhOutputTooLarge, cancelRun)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := gitutil.RunCommandWithProcessTree(runCtx, cmd)
	if stdout.Exceeded() {
		return nil, fmt.Errorf("gh stdout exceeded %d bytes: %w", ghMaxOutputBytes, errGhOutputTooLarge)
	}
	if stderr.Exceeded() {
		return nil, fmt.Errorf("gh stderr exceeded %d bytes: %w", ghMaxOutputBytes, errGhOutputTooLarge)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &GhResult{
				ExitCode: exitErr.ExitCode(),
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
			}, nil
		}
		return nil, err
	}

	return &GhResult{
		ExitCode: 0,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

// DefaultGhRunner resolves `gh` safely via ResolveGhExecutable and executes it
// with direct argument passing (never invoking a shell), GhTimeout when ctx has
// no deadline, WaitDelay, and bounded stdout/stderr buffers.
func DefaultGhRunner(ctx context.Context, cmdArgs []string, cwd string) (*GhResult, error) {
	return runGhWithBlocked(ctx, cmdArgs, cwd, nil)
}

func defaultGhRunnerWithBlocked(extraBlockedDirs []string) GhRunner {
	return func(ctx context.Context, cmdArgs []string, cwd string) (*GhResult, error) {
		return runGhWithBlocked(ctx, cmdArgs, cwd, extraBlockedDirs)
	}
}

func jsonAnyToString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if !t {
			return ""
		}
		return "True"
	case json.Number:
		s := t.String()
		if s == "0" || s == "0.0" {
			return ""
		}
		return s
	default:
		return fmt.Sprint(t)
	}
}

func firstNonEmptyJSONString(fallback string, vals ...any) string {
	for _, v := range vals {
		if s := strings.TrimSpace(jsonAnyToString(v)); s != "" {
			return s
		}
	}
	return fallback
}

type rollupDedupKey struct {
	isStatusContext bool
	workflow        string
	name            string
}

type rollupCandidate struct {
	item             map[string]any
	isStatusContext  bool
	isPending        bool
	severityRank     int
	hasPrimaryTime   bool
	primaryTime      time.Time
	hasCompletedTime bool
	completedTime    time.Time
}

func parseRollupTime(raw any) (time.Time, bool) {
	s := strings.TrimSpace(jsonAnyToString(raw))
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return time.Time{}, false
	}
	return t, true
}

func rollupSeverityRank(isStatusContext bool, item map[string]any) (severityRank int, isPending bool) {
	if isStatusContext {
		stateVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["state"])))
		switch {
		case ciFailStates[stateVal]:
			return 2, false
		case ciPendingStates[stateVal] || stateVal == "":
			return 1, true
		case ciPassStates[stateVal]:
			return 0, false
		default:
			return 2, false
		}
	}
	statusVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["status"])))
	conclusionVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["conclusion"])))
	switch {
	case ciFailStates[conclusionVal]:
		return 2, false
	case statusVal != "COMPLETED":
		return 1, true
	case ciPassStates[conclusionVal]:
		return 0, false
	case ciPendingStates[conclusionVal] || conclusionVal == "":
		return 1, true
	default:
		return 2, false
	}
}

func buildRollupCandidate(item map[string]any) (rollupCandidate, rollupDedupKey, bool) {
	typename := strings.TrimSpace(jsonAnyToString(item["__typename"]))
	_, hasState := item["state"]
	_, hasStatus := item["status"]
	_, hasConclusion := item["conclusion"]
	isStatusContext := typename == "StatusContext" || (hasState && !hasStatus && !hasConclusion)

	severityRank, isPending := rollupSeverityRank(isStatusContext, item)
	primaryTime, hasPrimary := parseRollupTime(item["startedAt"])
	if !hasPrimary {
		primaryTime, hasPrimary = parseRollupTime(item["createdAt"])
	}
	completedTime, hasCompleted := parseRollupTime(item["completedAt"])
	if !hasPrimary && hasCompleted && !isPending {
		primaryTime = completedTime
		hasPrimary = true
	}

	var key rollupDedupKey
	var dedupable bool
	if isStatusContext {
		if ctxKey := firstNonEmptyJSONString("", item["context"], item["name"]); ctxKey != "" {
			key = rollupDedupKey{isStatusContext: true, name: ctxKey}
			dedupable = true
		}
	} else if checkName := strings.TrimSpace(jsonAnyToString(item["name"])); checkName != "" {
		key = rollupDedupKey{
			isStatusContext: false,
			workflow:        strings.TrimSpace(jsonAnyToString(item["workflowName"])),
			name:            checkName,
		}
		dedupable = true
	}
	return rollupCandidate{
		item:             item,
		isStatusContext:  isStatusContext,
		isPending:        isPending,
		severityRank:     severityRank,
		hasPrimaryTime:   hasPrimary,
		primaryTime:      primaryTime,
		hasCompletedTime: hasCompleted,
		completedTime:    completedTime,
	}, key, dedupable
}

func rollupCandidateIsNewer(cand, cur rollupCandidate) bool {
	if cand.isPending && !cand.hasPrimaryTime && !cur.isPending {
		return true
	}
	if cur.isPending && !cur.hasPrimaryTime && !cand.isPending {
		return false
	}
	if cand.hasPrimaryTime && cur.hasPrimaryTime {
		if !cand.primaryTime.Equal(cur.primaryTime) {
			return cand.primaryTime.After(cur.primaryTime)
		}
		if cand.hasCompletedTime && cur.hasCompletedTime && !cand.completedTime.Equal(cur.completedTime) {
			return cand.completedTime.After(cur.completedTime)
		}
		return cand.severityRank > cur.severityRank
	}
	return cand.severityRank > cur.severityRank
}

func classifySingleRollupCandidate(cand rollupCandidate, passed, pending, failing *[]string) {
	item := cand.item
	if cand.isStatusContext {
		name := firstNonEmptyJSONString("(unnamed status)", item["context"], item["name"])
		stateVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["state"])))
		switch {
		case ciFailStates[stateVal]:
			*failing = append(*failing, name)
		case ciPendingStates[stateVal] || stateVal == "":
			*pending = append(*pending, name)
		case ciPassStates[stateVal]:
			*passed = append(*passed, name)
		default:
			*failing = append(*failing, fmt.Sprintf("%s (%s)", name, stateVal))
		}
		return
	}
	name := firstNonEmptyJSONString("(unnamed check)", item["name"], item["workflowName"])
	statusVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["status"])))
	conclusionVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["conclusion"])))
	switch {
	case ciFailStates[conclusionVal]:
		*failing = append(*failing, name)
	case statusVal != "COMPLETED":
		*pending = append(*pending, name)
	case ciPassStates[conclusionVal]:
		*passed = append(*passed, name)
	case ciPendingStates[conclusionVal] || conclusionVal == "":
		*pending = append(*pending, name)
	default:
		*failing = append(*failing, fmt.Sprintf("%s (%s)", name, conclusionVal))
	}
}

func classifyStatusRollup(rollup []any) (passed, pending, failing []string) {
	type orderedSlot struct {
		malformed bool
		cand      rollupCandidate
	}
	slots := make([]orderedSlot, 0, len(rollup))
	keyToSlot := make(map[rollupDedupKey]int, len(rollup))

	for _, rawItem := range rollup {
		item, ok := rawItem.(map[string]any)
		if !ok {
			slots = append(slots, orderedSlot{malformed: true})
			continue
		}
		cand, key, dedupable := buildRollupCandidate(item)
		if !dedupable {
			slots = append(slots, orderedSlot{cand: cand})
			continue
		}
		if slotIdx, exists := keyToSlot[key]; exists {
			if rollupCandidateIsNewer(cand, slots[slotIdx].cand) {
				slots[slotIdx].cand = cand
			}
			continue
		}
		keyToSlot[key] = len(slots)
		slots = append(slots, orderedSlot{cand: cand})
	}

	for _, slot := range slots {
		if slot.malformed {
			failing = append(failing, "(malformed status entry)")
			continue
		}
		classifySingleRollupCandidate(slot.cand, &passed, &pending, &failing)
	}
	return passed, pending, failing
}

func parseJSONExactInt(raw any) *int {
	switch v := raw.(type) {
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			return nil
		}
		n, err := v.Int64()
		if err != nil {
			return nil
		}
		res := int(n)
		return &res
	case int:
		res := v
		return &res
	case int64:
		res := int(v)
		return &res
	default:
		return nil
	}
}

func parseJSONNonEmptyString(raw any) *string {
	s, ok := raw.(string)
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func checkDeliveryRemoteSync(
	ctx context.Context,
	gitToplevel string,
	branch string,
	headSHA string,
	deliveryMode string,
	skipCI bool,
) checks.CheckResult {
	if deliveryMode != "pull-request" {
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("not applicable (delivery_mode = %s)", deliveryMode),
		}
	}
	if skipCI {
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusPass,
			Detail: "skipped via --skip-ci",
		}
	}
	if branch == "" || branch == "HEAD" {
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusFail,
			Detail: "detached HEAD \u2014 checkout and push a feature branch before delivery",
		}
	}
	if err := gitutil.ValidateGitRef(branch); err != nil {
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("invalid branch ref for remote sync: %s", compactErrorText(err.Error(), 120)),
		}
	}

	_, originErr := gitutil.RunGit(ctx, gitToplevel, "remote", "get-url", "origin")
	if originErr == nil {
		remoteRef := "refs/remotes/origin/" + branch + "^{commit}"
		remRes, remErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", remoteRef)
		remoteSHA := strings.TrimSpace(remRes.Stdout)
		if remErr != nil || remoteSHA == "" {
			return checks.CheckResult{
				Name:   "remote_sync",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"branch '%s' is not pushed to origin (origin/%s not found) \u2014 push local commits before delivery",
					branch, branch,
				),
			}
		}
		if !strings.EqualFold(remoteSHA, headSHA) {
			return checks.CheckResult{
				Name:   "remote_sync",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"local HEAD (%s) does not match origin/%s (%s) \u2014 push local commits or sync with remote before delivery",
					shortOID(headSHA), branch, shortOID(remoteSHA),
				),
			}
		}
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("local HEAD matches origin/%s (%s)", branch, shortOID(headSHA)),
		}
	}

	upRes, upErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "@{upstream}^{commit}")
	upSHA := strings.TrimSpace(upRes.Stdout)
	if upErr == nil && upSHA != "" {
		if !strings.EqualFold(upSHA, headSHA) {
			return checks.CheckResult{
				Name:   "remote_sync",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"local HEAD (%s) does not match upstream (%s) \u2014 push local commits or sync with remote before delivery",
					shortOID(headSHA), shortOID(upSHA),
				),
			}
		}
		return checks.CheckResult{
			Name:   "remote_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("local HEAD matches upstream (%s)", shortOID(headSHA)),
		}
	}

	return checks.CheckResult{
		Name:   "remote_sync",
		Status: checks.StatusWarn,
		Detail: "no origin or upstream remote configured \u2014 unable to verify remote branch sync",
	}
}

func checkPRCIChecks(
	ctx context.Context,
	root string,
	gitToplevel string,
	branch string,
	localHeadSHA string,
	effectiveBase string,
	normalizedBase string,
	caseInsensitive bool,
	deliveryMode string,
	skipCI bool,
	ghRunner GhRunner,
) (res checks.CheckResult, prNumber *int, prState, prBaseRef, prHeadRefOid, prMergeState *string) {
	if skipCI {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusPass,
			Detail: "skipped via --skip-ci",
		}, nil, nil, nil, nil, nil
	}
	if deliveryMode != "pull-request" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("not applicable (delivery_mode = %s)", deliveryMode),
		}, nil, nil, nil, nil, nil
	}

	runner := ghRunner
	if runner == nil {
		var extraBlocked []string
		if gitToplevel != "" {
			extraBlocked = []string{gitToplevel}
		}
		runner = defaultGhRunnerWithBlocked(extraBlocked)
	}

	cmdCopy := make([]string, len(ghPRViewCmd))
	copy(cmdCopy, ghPRViewCmd)
	proc, err := runner(ctx, cmdCopy, root)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("gh pr view timed out after %ds \u2014 verify PR CI/status checks or pass --skip-ci", int(GhTimeout.Seconds())),
			}, nil, nil, nil, nil, nil
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: "gh CLI not installed \u2014 install gh or pass --skip-ci",
			}, nil, nil, nil, nil, nil
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to run gh pr view: %s", compactErrorText(err.Error(), 160)),
		}, nil, nil, nil, nil, nil
	}
	if proc == nil {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: "gh CLI not installed \u2014 install gh or pass --skip-ci",
		}, nil, nil, nil, nil, nil
	}

	resolvedBase := normalizedBase
	if resolvedBase == "" {
		norm, normErr := gitutil.NormalizeBaseBranchName(ctx, root, effectiveBase)
		if normErr != nil || norm == "" {
			detail := "empty normalized base branch"
			if normErr != nil {
				detail = compactErrorText(normErr.Error(), 160)
			}
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("invalid base ref %q: %s", prescreens.RedactSecretsInText(effectiveBase), detail),
			}, nil, nil, nil, nil, nil
		}
		resolvedBase = norm
	}

	if proc.ExitCode != 0 {
		combined := strings.TrimSpace(proc.Stderr + "\n" + proc.Stdout)
		if combined == "" || strings.Contains(strings.ToLower(combined), "no pull requests found") {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("no open PR found for branch '%s' \u2014 open PR targeting '%s' before merging", branch, resolvedBase),
			}, nil, nil, nil, nil, nil
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("gh pr view failed (exit %d): %s", proc.ExitCode, compactErrorText(combined, 160)),
		}, nil, nil, nil, nil, nil
	}

	if strings.TrimSpace(proc.Stdout) == "" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("no open PR found for branch '%s' \u2014 open PR targeting '%s' before merging", branch, resolvedBase),
		}, nil, nil, nil, nil, nil
	}

	dec := json.NewDecoder(strings.NewReader(proc.Stdout))
	dec.UseNumber()
	var decoded any
	if jerr := dec.Decode(&decoded); jerr != nil {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("gh pr view returned invalid JSON (%s) \u2014 verify CI checks or pass --skip-ci", compactErrorText(jerr.Error(), 160)),
		}, nil, nil, nil, nil, nil
	}
	payload, ok := decoded.(map[string]any)
	if !ok {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: "gh pr view returned unexpected JSON payload \u2014 verify CI checks or pass --skip-ci",
		}, nil, nil, nil, nil, nil
	}

	prNumber = parseJSONExactInt(payload["number"])
	prState = parseJSONNonEmptyString(payload["state"])
	prBaseRef = parseJSONNonEmptyString(payload["baseRefName"])
	prHeadRefOid = parseJSONNonEmptyString(payload["headRefOid"])
	prMergeState = parseJSONNonEmptyString(payload["mergeStateStatus"])

	if prNumber == nil || *prNumber <= 0 {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: "gh pr view returned malformed or non-positive PR number",
		}, nil, prState, prBaseRef, prHeadRefOid, prMergeState
	}

	prLabel := fmt.Sprintf("PR #%d", *prNumber)

	if prState == nil || *prState == "" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s returned missing/empty state payload", prLabel),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if strings.ToUpper(*prState) != "OPEN" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s is %s (not OPEN) \u2014 open a fresh PR targeting '%s' before merging", prLabel, *prState, resolvedBase),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}

	mergeStateUpper := ""
	if prMergeState != nil {
		mergeStateUpper = strings.ToUpper(*prMergeState)
	}
	if isDraft, isBool := payload["isDraft"].(bool); (isBool && isDraft) || mergeStateUpper == "DRAFT" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s is a draft \u2014 mark ready for review before merging", prLabel),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}

	if prHeadRefOid == nil || *prHeadRefOid == "" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s returned missing/empty headRefOid payload", prLabel),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if !strings.EqualFold(*prHeadRefOid, localHeadSHA) {
		safePROID := compactErrorText(shortOID(*prHeadRefOid), 64)
		safeHeadOID := shortOID(localHeadSHA)
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%s headRefOid (%s) does not match local HEAD (%s) \u2014 push local commits and wait for CI on the latest commit",
				prLabel, safePROID, safeHeadOID,
			),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}

	rawRollup, hasRollup := payload["statusCheckRollup"]
	var rollupList []any
	if hasRollup && rawRollup != nil {
		rl, isList := rawRollup.([]any)
		if !isList {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("%s returned malformed statusCheckRollup payload", prLabel),
			}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
		}
		rollupList = rl
	}

	passed, pending, failing := classifyStatusRollup(rollupList)
	if len(failing) > 0 {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s has %d failing check(s): %s", prLabel, len(failing), strings.Join(failing, ", ")),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if len(pending) > 0 {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%s has %d pending check(s): %s \u2014 wait for required checks to pass before merging",
				prLabel, len(pending), strings.Join(pending, ", "),
			),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if mergeStateUpper == "DIRTY" || mergeStateUpper == "UNSTABLE" || mergeStateUpper == "BLOCKED" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s mergeStateStatus is %s", prLabel, *prMergeState),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if len(passed) == 0 {
		if mergeStateUpper == "UNKNOWN" || mergeStateUpper == "BEHIND" {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("%s has no CI/status checks reported and mergeStateStatus is %s", prLabel, *prMergeState),
			}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s has no CI/status checks reported yet \u2014 wait for required checks or pass --skip-ci", prLabel),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if prBaseRef == nil || *prBaseRef == "" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s returned missing/empty baseRefName payload", prLabel),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	if !branchNamesEqual(*prBaseRef, resolvedBase, caseInsensitive) {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%s targets base branch '%s' instead of '%s' (%d check(s) passed)",
				prLabel, *prBaseRef, resolvedBase, len(passed),
			),
		}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
	}
	return checks.CheckResult{
		Name:   "ci_checks",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%s checks green (%d passed)", prLabel, len(passed)),
	}, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState
}

func validateDeliveryGitRef(ref, label string) (string, error) {
	validRef, err := checkbar.ValidateLabeledGitRef(ref, label)
	if err != nil {
		return "", &DeliveryError{Msg: err.Error(), Err: err}
	}
	return validRef, nil
}

func parsePorcelainZ(raw, repoSubpath string, caseInsensitive bool) []string {
	dirty := []string{}
	if raw == "" {
		return dirty
	}
	tokens := strings.Split(raw, "\x00")
	seen := make(map[string]bool)
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		pathStr := entry[3:]
		rel, _ := prescreens.ToRepoRel(pathStr, repoSubpath, caseInsensitive)
		if rel != "" && !seen[rel] {
			seen[rel] = true
			dirty = append(dirty, rel)
		}
		if strings.ContainsAny(xy, "RC") && idx < total {
			idx++
		}
	}
	return dirty
}

type diffNameStatusEntry struct {
	isRenameOrCopy bool
	oldGit         string
	gitPath        string
}

func parseDiffNameStatusZ(raw string) []diffNameStatusEntry {
	if raw == "" {
		return nil
	}
	var entries []diffNameStatusEntry
	skills.ForEachDiffNameStatusZEntry(raw, func(_, pathA, pathB string, isRenameOrCopy bool) {
		if isRenameOrCopy {
			entries = append(entries, diffNameStatusEntry{
				isRenameOrCopy: true,
				oldGit:         pathA,
				gitPath:        pathB,
			})
			return
		}
		entries = append(entries, diffNameStatusEntry{
			gitPath: pathA,
		})
	})
	return entries
}

func changedPathsFromDiffEntries(entries []diffNameStatusEntry, repoSubpath string, caseInsensitive bool) []string {
	var out []string
	for _, ent := range entries {
		if ent.isRenameOrCopy {
			for _, candidate := range [2]string{ent.oldGit, ent.gitPath} {
				rel, inside := prescreens.ToRepoRel(candidate, repoSubpath, caseInsensitive)
				if inside && rel != "" && rel != "." {
					out = append(out, rel)
				}
			}
		} else {
			rel, inside := prescreens.ToRepoRel(ent.gitPath, repoSubpath, caseInsensitive)
			if inside && rel != "" && rel != "." {
				out = append(out, rel)
			}
		}
	}
	return out
}

func parsePorcelainChangedPathsZ(raw, repoSubpath string, caseInsensitive bool) []string {
	tokens := strings.Split(raw, "\x00")
	var out []string
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		if xy == "!!" {
			continue
		}
		destGit := entry[3:]
		destRel, destInside := prescreens.ToRepoRel(destGit, repoSubpath, caseInsensitive)
		if destInside && destRel != "" && destRel != "." {
			out = append(out, destRel)
		}
		if strings.ContainsAny(xy, "RC") && idx < total {
			srcGit := tokens[idx]
			idx++
			srcRel, srcInside := prescreens.ToRepoRel(srcGit, repoSubpath, caseInsensitive)
			if srcInside && srcRel != "" && srcRel != "." {
				out = append(out, srcRel)
			}
		}
	}
	return out
}

func isPathProtected(relPath string, protectedPatterns []string, caseInsensitive bool) bool {
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	if caseInsensitive {
		normSegs := strings.Split(norm, "/")
		for _, prot := range protectedPatterns {
			protSegs := strings.Split(prot, "/")
			if len(normSegs) < len(protSegs) {
				continue
			}
			matched := true
			for i := range protSegs {
				if !strings.EqualFold(normSegs[i], protSegs[i]) {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}
	for _, prot := range protectedPatterns {
		if norm == prot || strings.HasPrefix(norm, prot+"/") {
			return true
		}
	}
	return false
}

func partitionDiffEntries(entries []diffNameStatusEntry, repoSubpath string, exemptPatterns []string, caseInsensitive bool) (reviewableRel, exemptGit []string) {
	seenRel := make(map[string]bool)
	reviewableGit := make(map[string]bool)
	var exemptGitCandidates []string

	for _, ent := range entries {
		if ent.isRenameOrCopy {
			oldRel, oldInside := prescreens.ToRepoRel(ent.oldGit, repoSubpath, caseInsensitive)
			newRel, newInside := prescreens.ToRepoRel(ent.gitPath, repoSubpath, caseInsensitive)
			exempt := oldInside && newInside &&
				prescreens.IsPathExempt(oldRel, exemptPatterns) &&
				prescreens.IsPathExempt(newRel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, ent.oldGit, ent.gitPath)
			} else {
				reviewableGit[ent.oldGit] = true
				reviewableGit[ent.gitPath] = true
				if newInside && newRel != "" && newRel != "." && !seenRel[newRel] {
					seenRel[newRel] = true
					reviewableRel = append(reviewableRel, newRel)
				}
			}
		} else {
			rel, inside := prescreens.ToRepoRel(ent.gitPath, repoSubpath, caseInsensitive)
			exempt := inside && prescreens.IsPathExempt(rel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, ent.gitPath)
			} else {
				reviewableGit[ent.gitPath] = true
				if inside && rel != "" && rel != "." && !seenRel[rel] {
					seenRel[rel] = true
					reviewableRel = append(reviewableRel, rel)
				}
			}
		}
	}

	seenEx := make(map[string]bool)
	for _, p := range exemptGitCandidates {
		if !reviewableGit[p] && !seenEx[p] {
			seenEx[p] = true
			exemptGit = append(exemptGit, p)
		}
	}
	return reviewableRel, exemptGit
}

func checkDeliveryProtectedFiles(
	ctx context.Context,
	cfg *config.Config,
	gitCtx *deliveryGitContext,
	allowProtected bool,
) (checks.CheckResult, error) {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no bar.protected_files)",
		}, nil
	}
	protectedPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}, nil
	}

	changedPaths := make(map[string]bool)

	// 1. Committed diff merge-base..HEAD (shared with runDeliveryPrescreens)
	diffEntries, diffErr := gitCtx.loadDiffEntries(ctx, fmt.Sprintf("unable to inspect git diff against %s", checkbar.PythonReprString(gitCtx.effectiveBase)))
	if diffErr != nil {
		return checks.CheckResult{}, diffErr
	}
	for _, rel := range changedPathsFromDiffEntries(diffEntries, gitCtx.repoSubpath, gitCtx.caseInsensitive) {
		changedPaths[rel] = true
	}

	// 2. Staged index and working tree (including all untracked files inside dirs).
	// Skip when the working tree status check already proved there are zero dirty/untracked paths.
	if gitCtx.hasWorktreeChanges {
		wtPaths, wtErr := gitCtx.loadWorktreeChangedPaths(ctx)
		if wtErr != nil {
			return checks.CheckResult{}, wtErr
		}
		for _, rel := range wtPaths {
			changedPaths[rel] = true
		}
	}

	var violations []string
	for rel := range changedPaths {
		if isPathProtected(rel, protectedPatterns, gitCtx.caseInsensitive) {
			violations = append(violations, rel)
		}
	}
	sort.Strings(violations)

	if len(violations) > 0 {
		sample := strings.Join(violations, ", ")
		if allowProtected {
			return checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("protected file(s) modified (allowed via --allow-protected): %s", sample),
			}, nil
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"protected file(s) modified without approval: %s \u2014 obtain owner approval or pass --allow-protected",
				sample,
			),
		}, nil
	}

	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusPass,
		Detail: "no protected files modified",
	}, nil
}

func appendCheckBarGateResult(checkList []checks.CheckResult, res checks.CheckResult, err error) ([]checks.CheckResult, error) {
	if err != nil {
		var cbErr *checkbar.CheckBarError
		if errors.As(err, &cbErr) {
			return nil, &DeliveryError{Msg: cbErr.Error(), Err: cbErr}
		}
		return nil, &DeliveryError{Msg: err.Error(), Err: err}
	}
	return append(checkList, res), nil
}

func runDeliveryPrescreens(
	ctx context.Context,
	cfg *config.Config,
	gitCtx *deliveryGitContext,
	exemptPatterns []string,
) ([]checks.CheckResult, []prescreens.PrescreenFinding, error) {
	diffRange := gitCtx.diffBase + ".." + gitCtx.headSHA
	diffEntries, nsErr := gitCtx.loadDiffEntries(ctx, "unable to list git diff paths for prescreens")
	if nsErr != nil {
		return nil, nil, nsErr
	}
	reviewableRel, exemptGit := partitionDiffEntries(diffEntries, gitCtx.repoSubpath, exemptPatterns, gitCtx.caseInsensitive)

	diffText := ""
	if len(reviewableRel) > 0 {
		diffArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
			diffRange,
			"--",
			gitCtx.scope,
		}
		for _, p := range exemptGit {
			diffArgs = append(diffArgs, ":(exclude,literal)"+p)
		}
		diffRes, diffErr := gitutil.RunGit(ctx, gitCtx.gitToplevel, diffArgs...)
		if diffErr != nil {
			return nil, nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to generate git diff for prescreens: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
				Err: diffErr,
			}
		}
		diffText = diffRes.Stdout
	}

	psReport := prescreens.RunStaticPrescreens(gitCtx.root, prescreens.Options{
		DiffText:               diffText,
		ChangedPaths:           reviewableRel,
		RepoSubpath:            gitCtx.repoSubpath,
		CaseInsensitiveSubpath: gitCtx.caseInsensitive,
		ExemptPatterns:         exemptPatterns,
		EnablePerfPrescreen:    prescreens.Bool(cfg.Bar.EffectivePerformanceAuditEnabled()),
		EnableDedupPrescreen:   prescreens.Bool(cfg.Simplify.DedupPrescreen),
		DedupMinLines:          cfg.Simplify.MinLines,
		DedupTestMinLines:      cfg.Simplify.TestMinLines,
		DedupMinTokens:         cfg.Simplify.MinTokens,
		DedupIgnoreGlobs:       cfg.Simplify.IgnoreGlobs,
	})
	return psReport.Checks, psReport.Findings, nil
}

func resolveExistingDeliveryDir(expandedPath, displayPath, kind, statErrVerb string) (string, error) {
	resolved, err := checkbar.ResolveExistingDir(expandedPath, displayPath, kind, statErrVerb)
	if err != nil {
		return "", &DeliveryError{Msg: err.Error(), Err: err}
	}
	return resolved, nil
}

func resolveDeliveryRepoRoot(repoRoot string) (string, error) {
	root, err := checkbar.ResolveRepoRoot(repoRoot)
	if err != nil {
		return "", &DeliveryError{Msg: err.Error(), Err: err}
	}
	return root, nil
}

func resolveDeliveryHomeDir(homeDir string) (string, error) {
	resolvedHome, err := config.ResolveOptionalHomeDir(homeDir)
	if err != nil {
		return "", &DeliveryError{Msg: err.Error(), Err: err}
	}
	return resolvedHome, nil
}

type deliveryGitContext struct {
	root               string
	gitToplevel        string
	repoSubpath        string
	effectiveBase      string
	baseSHA            string
	headSHA            string
	diffBase           string
	hasMergeBase       bool
	branch             string
	caseInsensitive    bool
	scope              string
	dirtyFiles         []string
	dirty              bool
	hasWorktreeChanges bool

	diffEntries           []diffNameStatusEntry
	diffEntriesLoaded     bool
	worktreeChangedPaths  []string
	worktreeChangedLoaded bool
}

func resolveDeliveryGitContext(
	ctx context.Context,
	root string,
	cfg *config.Config,
	baseRefOverride *string,
) (*deliveryGitContext, error) {
	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil || strings.TrimSpace(topRes.Stdout) == "" {
		return nil, &DeliveryError{Msg: "not a git repository", Err: topErr}
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	gitToplevel, err := fsutil.ResolvePathStrictCycles(toplevelStr)
	if err != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to resolve git toplevel %s: %v", toplevelStr, err),
			Err: err,
		}
	}

	relSub, relErr := filepath.Rel(gitToplevel, root)
	if relErr != nil || relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) || filepath.IsAbs(relSub) {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("repository path %s is outside git worktree %s", root, gitToplevel),
			Err: relErr,
		}
	}
	repoSubpath := ""
	if relSub != "." {
		repoSubpath = filepath.ToSlash(relSub)
	}

	rawBase := cfg.Git.DefaultBranch
	if baseRefOverride != nil {
		rawBase = *baseRefOverride
	}
	effectiveBase, err := validateDeliveryGitRef(rawBase, "base ref")
	if err != nil {
		return nil, err
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || headSHA == "" {
		return nil, &DeliveryError{Msg: "repository has no commits yet (unborn HEAD)", Err: headErr}
	}
	if !oidHexRE.MatchString(headSHA) {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unexpected HEAD commit OID: %s", checkbar.PythonReprString(headSHA)),
		}
	}

	baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
	baseSHA := strings.TrimSpace(baseRes.Stdout)
	if baseErr != nil || baseSHA == "" {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", checkbar.PythonReprString(effectiveBase)),
			Err: baseErr,
		}
	}
	if !oidHexRE.MatchString(baseSHA) {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf(
				"unexpected base commit OID for %s: %s",
				checkbar.PythonReprString(effectiveBase),
				checkbar.PythonReprString(baseSHA),
			),
		}
	}

	mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA)
	diffBase := baseSHA
	hasMergeBase := false
	if mbErr == nil {
		if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
			diffBase = mbSHA
			hasMergeBase = true
		}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}
	if branch != "" && branch != "HEAD" {
		if berr := gitutil.ValidateGitRef(branch); berr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("invalid current branch name %q: %s", prescreens.RedactSecretsInText(branch), compactErrorText(berr.Error(), 160)),
				Err: berr,
			}
		}
	}

	caseInsensitive := checkbar.IsGitIgnorecase(ctx, gitToplevel)

	scope := "."
	if repoSubpath != "" {
		if caseInsensitive {
			scope = ":(icase,literal)" + repoSubpath
		} else {
			scope = ":(literal)" + repoSubpath
		}
	}

	statusOut, statusErr := checkbar.RunPorcelainStatusZ(ctx, gitToplevel, scope, "normal")
	if statusErr != nil {
		return nil, &DeliveryError{Msg: statusErr.Error(), Err: statusErr}
	}
	dirtyFiles := parsePorcelainZ(statusOut, repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0

	return &deliveryGitContext{
		root:               root,
		gitToplevel:        gitToplevel,
		repoSubpath:        repoSubpath,
		effectiveBase:      effectiveBase,
		baseSHA:            baseSHA,
		headSHA:            headSHA,
		diffBase:           diffBase,
		hasMergeBase:       hasMergeBase,
		branch:             branch,
		caseInsensitive:    caseInsensitive,
		scope:              scope,
		dirtyFiles:         dirtyFiles,
		dirty:              dirty,
		hasWorktreeChanges: dirty || statusOut != "",
	}, nil
}

func (g *deliveryGitContext) loadDiffEntries(ctx context.Context, errPrefix string) ([]diffNameStatusEntry, error) {
	if g.diffEntriesLoaded {
		return g.diffEntries, nil
	}
	nsRes, nsErr := gitutil.RunGit(
		ctx,
		g.gitToplevel,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		g.diffBase+".."+g.headSHA,
		"--",
		g.scope,
	)
	if nsErr != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("%s: %s", errPrefix, prescreens.FormatGitErrDetail(nsErr, nsRes.Stderr)),
			Err: nsErr,
		}
	}
	g.diffEntries = parseDiffNameStatusZ(nsRes.Stdout)
	g.diffEntriesLoaded = true
	return g.diffEntries, nil
}

func (g *deliveryGitContext) loadWorktreeChangedPaths(ctx context.Context) ([]string, error) {
	if !g.hasWorktreeChanges {
		return nil, nil
	}
	if g.worktreeChangedLoaded {
		return g.worktreeChangedPaths, nil
	}
	wtOut, wtErr := checkbar.RunPorcelainStatusZ(ctx, g.gitToplevel, g.scope, "all")
	if wtErr != nil {
		return nil, &DeliveryError{Msg: wtErr.Error(), Err: wtErr}
	}
	g.worktreeChangedPaths = parsePorcelainChangedPathsZ(wtOut, g.repoSubpath, g.caseInsensitive)
	if g.worktreeChangedPaths == nil {
		g.worktreeChangedPaths = []string{}
	}
	g.worktreeChangedLoaded = true
	return g.worktreeChangedPaths, nil
}

func (g *deliveryGitContext) buildResolvedGitInput(ctx context.Context, cfg *config.Config) (checkbar.ResolvedGitInput, error) {
	committedChangedPaths := []string{}
	var wtPaths []string
	needResolvedPaths := cfg.Mode == config.ModeGlobal ||
		(cfg.Mode == config.ModeProject &&
			(cfg.Bar.NoTestFiguresInDocs ||
				cfg.Bar.RealCasesOnly ||
				(cfg.Specialists.Storage == "repo" && strings.TrimSpace(cfg.Specialists.RepoDir) != "") ||
				strings.TrimSpace(cfg.Docs.Intent) != ""))
	if needResolvedPaths {
		resolvedDiffEntries, resolvedDiffErr := g.loadDiffEntries(
			ctx,
			fmt.Sprintf("unable to inspect git diff against %s", checkbar.PythonReprString(g.effectiveBase)),
		)
		if resolvedDiffErr != nil {
			return checkbar.ResolvedGitInput{}, resolvedDiffErr
		}
		if paths := changedPathsFromDiffEntries(resolvedDiffEntries, g.repoSubpath, g.caseInsensitive); len(paths) > 0 {
			committedChangedPaths = paths
		}
		if g.hasWorktreeChanges {
			var wtErr error
			wtPaths, wtErr = g.loadWorktreeChangedPaths(ctx)
			if wtErr != nil {
				return checkbar.ResolvedGitInput{}, wtErr
			}
		}
	}
	out := checkbar.ResolvedGitInput{
		GitToplevel:           g.gitToplevel,
		RepoSubpath:           g.repoSubpath,
		EffectiveBase:         g.effectiveBase,
		DiffBase:              g.diffBase,
		HeadSHA:               g.headSHA,
		CaseInsensitive:       g.caseInsensitive,
		CommittedChangedPaths: committedChangedPaths,
		HasWorktreeChanges:    g.hasWorktreeChanges,
		WorktreeChangedPaths:  wtPaths,
	}
	return out, nil
}

func checkDeliveryWorkingTree(dirty bool, dirtyFiles []string) checks.CheckResult {
	if !dirty {
		return checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusPass,
			Detail: "working tree is clean",
		}
	}
	return checks.CheckResult{
		Name:   "working_tree",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("%d uncommitted/untracked path(s) \u2014 commit or clean before delivery", len(dirtyFiles)),
	}
}

func checkDeliveryEphemeralArtifacts(root string) checks.CheckResult {
	r, err := os.OpenRoot(root)
	if err != nil {
		return checks.CheckResult{
			Name:   "ephemeral_artifacts",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect repository root for ephemeral artifacts: %s", compactErrorText(err.Error(), 240)),
		}
	}
	defer r.Close()

	dir, err := r.Open(".")
	if err != nil {
		return checks.CheckResult{
			Name:   "ephemeral_artifacts",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to list repository root for ephemeral artifacts: %s", compactErrorText(err.Error(), 240)),
		}
	}
	defer dir.Close()

	entries, err := dir.ReadDir(-1)
	if err != nil {
		return checks.CheckResult{
			Name:   "ephemeral_artifacts",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to read repository root for ephemeral artifacts: %s", compactErrorText(err.Error(), 240)),
		}
	}

	var leftover []string
	for _, ent := range entries {
		if matchesRepoCleanupName(ent.Name()) {
			leftover = append(leftover, ent.Name())
		}
	}
	if len(leftover) == 0 {
		return checks.CheckResult{
			Name:   "ephemeral_artifacts",
			Status: checks.StatusPass,
			Detail: "no leftover ephemeral artifacts in repo root",
		}
	}
	sort.Strings(leftover)
	return checks.CheckResult{
		Name:   "ephemeral_artifacts",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf(
			"leftover ephemeral artifact(s) in repo root: %s \u2014 run 'stewardkit cleanup'",
			strings.Join(prescreens.RedactStringSlice(leftover), ", "),
		),
	}
}

func checkDeliveryAheadOfBase(ctx context.Context, gitCtx *deliveryGitContext) checks.CheckResult {
	if gitCtx == nil || gitCtx.baseSHA == "" || gitCtx.headSHA == "" {
		return checks.CheckResult{
			Name:   "ahead_of_base",
			Status: checks.StatusPass,
			Detail: "skipped (no resolved base commit)",
		}
	}
	if strings.EqualFold(gitCtx.headSHA, gitCtx.baseSHA) ||
		(gitCtx.hasMergeBase && strings.EqualFold(gitCtx.diffBase, gitCtx.headSHA)) {
		return checks.CheckResult{
			Name:   "ahead_of_base",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("branch has 0 commits ahead of '%s'; commit changes before delivering", gitCtx.effectiveBase),
		}
	}
	if !gitCtx.hasMergeBase {
		res, err := gitutil.RunGit(ctx, gitCtx.gitToplevel, "rev-list", "--count", gitCtx.baseSHA+".."+gitCtx.headSHA)
		if err != nil {
			return checks.CheckResult{
				Name:   "ahead_of_base",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to count commits ahead of '%s': %s", gitCtx.effectiveBase, gitutil.FormatGitErrDetail(err, res.Stderr)),
			}
		}
		count, parseErr := strconv.Atoi(strings.TrimSpace(res.Stdout))
		if parseErr != nil {
			return checks.CheckResult{
				Name:   "ahead_of_base",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to parse commits ahead of '%s': %s", gitCtx.effectiveBase, compactErrorText(parseErr.Error(), 120)),
			}
		}
		if count == 0 {
			return checks.CheckResult{
				Name:   "ahead_of_base",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("branch has 0 commits ahead of '%s'; commit changes before delivering", gitCtx.effectiveBase),
			}
		}
	}
	return checks.CheckResult{
		Name:   "ahead_of_base",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("branch has commits ahead of '%s'", gitCtx.effectiveBase),
	}
}

func checkDeliveryFFOnlyPossible(ctx context.Context, cfg *config.Config, gitCtx *deliveryGitContext) checks.CheckResult {
	if cfg.Git.DeliveryMode != "direct-merge" || cfg.Git.MergeStrategy != "ff-only" {
		return checks.CheckResult{
			Name:   "ff_only_possible",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("not applicable (delivery_mode = %s, merge_strategy = %s)", cfg.Git.DeliveryMode, cfg.Git.MergeStrategy),
		}
	}
	if gitCtx == nil || gitCtx.baseSHA == "" || gitCtx.headSHA == "" {
		return checks.CheckResult{
			Name:   "ff_only_possible",
			Status: checks.StatusPass,
			Detail: "skipped (no resolved base commit)",
		}
	}
	isAncestor := false
	if gitCtx.hasMergeBase {
		isAncestor = strings.EqualFold(gitCtx.diffBase, gitCtx.baseSHA)
	} else if strings.EqualFold(gitCtx.headSHA, gitCtx.baseSHA) {
		isAncestor = true
	} else {
		_, err := gitutil.RunGit(ctx, gitCtx.gitToplevel, "merge-base", "--is-ancestor", gitCtx.baseSHA, gitCtx.headSHA)
		isAncestor = err == nil
	}
	if !isAncestor {
		return checks.CheckResult{
			Name:   "ff_only_possible",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("fast-forward merge into '%s' is not possible; rebase onto '%s' first", gitCtx.effectiveBase, gitCtx.effectiveBase),
		}
	}
	return checks.CheckResult{
		Name:   "ff_only_possible",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("fast-forward merge into '%s' is possible", gitCtx.effectiveBase),
	}
}

func checkDeliveryBranchTarget(
	ctx context.Context,
	gitToplevel string,
	branch string,
	effectiveBase string,
	defaultBranch string,
	caseInsensitive bool,
) (checks.CheckResult, string) {
	normalizedBase, normErr := normalizeValidatedBranchRef(ctx, gitToplevel, effectiveBase, "base ref")
	if normErr != nil {
		return checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: normErr.Error(),
		}, ""
	}
	normalizedDefault := defaultBranch
	if defaultBranch != "" {
		if normDef, defErr := normalizeValidatedBranchRef(ctx, gitToplevel, defaultBranch, "default branch"); defErr == nil {
			normalizedDefault = normDef
		}
	}
	switch {
	case branch == "HEAD":
		return checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: "detached HEAD \u2014 checkout a feature branch before delivery",
		}, normalizedBase
	case branchNamesEqual(branch, normalizedBase, caseInsensitive) ||
		branchNamesEqual(branch, normalizedDefault, caseInsensitive) ||
		branchNamesEqual(branch, defaultBranch, caseInsensitive):
		return checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("currently on base/default branch '%s' \u2014 deliver from a feature branch", branch),
		}, normalizedBase
	default:
		return checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("feature branch '%s' targeting '%s'", branch, effectiveBase),
		}, normalizedBase
	}
}

func checkDeliveryFindingsHygiene(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCtx *deliveryGitContext,
	loadOpts config.LoadOptions,
) checks.CheckResult {
	rep, err := findings.CheckFindingsHygiene(ctx, root, findings.HygieneOptions{
		BaseRef:          gitCtx.effectiveBase,
		DiffBase:         gitCtx.diffBase,
		Branch:           gitCtx.branch,
		RequireCompleted: true,
		RequireZeroOpen:  true,
		HomeDir:          loadOpts.HomeDir,
		Config:           cfg,
		Env:              loadOpts.Env,
		Platform:         loadOpts.Platform,
	})
	if err != nil {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to check findings hygiene: %s", compactErrorText(err.Error(), 240)),
		}
	}
	return rep.Check
}

func runDeliveryBarAndDocGates(
	ctx context.Context,
	root string,
	cfg *config.Config,
	loadOpts config.LoadOptions,
	gitCtx *deliveryGitContext,
	allowProtected bool,
	checkList []checks.CheckResult,
) ([]checks.CheckResult, error) {
	// repo_sync, tests_parity / doc_readers, protected_files, no_test_figures_in_docs,
	// specialist_generated_at, repo_specialists_fresh, intent_propagation,
	// global_zero_footprint, unconfirmed_intent, real_cases_only, findings_hygiene
	syncDocChecks, serr := checkbar.RunRepoSyncAndDocChecks(ctx, root, cfg, loadOpts)
	if serr != nil {
		return nil, serr
	}
	checkList = append(checkList, syncDocChecks...)

	protCheck, protErr := checkDeliveryProtectedFiles(ctx, cfg, gitCtx, allowProtected)
	if protErr != nil {
		return nil, protErr
	}
	checkList = append(checkList, protCheck)

	resolvedGitIn, gitInErr := gitCtx.buildResolvedGitInput(ctx, cfg)
	if gitInErr != nil {
		return nil, gitInErr
	}

	checkList = append(checkList, checkbar.CheckNoTestFiguresGateWithResolvedGit(ctx, root, cfg, resolvedGitIn))

	var gateErr error
	specGenCheck, specGenErr := checkbar.CheckSpecialistGeneratedAtWithResolvedGit(ctx, root, cfg, resolvedGitIn)
	if checkList, gateErr = appendCheckBarGateResult(checkList, specGenCheck, specGenErr); gateErr != nil {
		return nil, gateErr
	}

	specFreshCheck, specFreshErr := checkbar.CheckRepoSpecialistsFreshGate(ctx, root, cfg)
	if checkList, gateErr = appendCheckBarGateResult(checkList, specFreshCheck, specFreshErr); gateErr != nil {
		return nil, gateErr
	}

	intentPropCheck, intentPropErr := checkbar.CheckIntentPropagationWithResolvedGit(ctx, root, cfg, resolvedGitIn)
	if checkList, gateErr = appendCheckBarGateResult(checkList, intentPropCheck, intentPropErr); gateErr != nil {
		return nil, gateErr
	}

	checkList = append(checkList, checkbar.CheckGlobalZeroFootprintWithResolvedGit(ctx, root, cfg, resolvedGitIn))
	checkList = append(checkList, checkbar.CheckUnconfirmedIntent(root, cfg, true))
	checkList = append(checkList, checkbar.CheckRealCasesOnlyWithResolvedGit(ctx, root, cfg, resolvedGitIn))
	checkList = append(checkList, checkDeliveryFindingsHygiene(ctx, root, cfg, gitCtx, loadOpts))

	return checkList, nil
}

func checkDeliverySweepReceipt(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCtx *deliveryGitContext,
	resolvedHome string,
	env map[string]string,
	platform string,
	skipSweepVerify bool,
) checks.CheckResult {
	if skipSweepVerify {
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusPass,
			Detail: "skipped via --skip-sweep-verify",
		}
	}
	verifyOpts := sweepreceipt.VerifyOptions{
		HomeDir:  resolvedHome,
		Config:   cfg,
		Env:      env,
		Platform: platform,
	}
	if gitCtx != nil {
		verifyOpts.BaseRef = gitCtx.effectiveBase
		verifyOpts.PreResolvedGit = &sweepreceipt.PreResolvedGit{
			GitToplevel:     gitCtx.gitToplevel,
			RepoSubpath:     gitCtx.repoSubpath,
			BaseRef:         gitCtx.effectiveBase,
			DiffBase:        gitCtx.diffBase,
			HeadSHA:         gitCtx.headSHA,
			CaseInsensitive: gitCtx.caseInsensitive,
		}
	}
	res, err := sweepreceipt.VerifyReceipt(ctx, root, verifyOpts)
	if err != nil {
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to verify sweep receipt: %s", compactErrorText(err.Error(), 240)),
		}
	}
	if res.OK {
		if res.ZeroChangeExit {
			return checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusPass,
				Detail: "zero-change exit (no non-exempt files changed)",
			}
		}
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf(
				"verified %d required pass(es) (%s) for tree %s",
				len(res.CompletedPasses),
				strings.Join(prescreens.RedactStringSlice(res.CompletedPasses), ", "),
				shortOID(res.NonExemptTreeHash),
			),
		}
	}

	var summary []string
	if len(res.MissingPasses) > 0 {
		summary = append(summary, "missing pass(es): "+strings.Join(prescreens.RedactStringSlice(res.MissingPasses), ", "))
	}
	if len(res.FailedPasses) > 0 {
		summary = append(summary, "failed pass(es): "+strings.Join(prescreens.RedactStringSlice(res.FailedPasses), ", "))
	}
	redactedIssues := prescreens.RedactStringSlice(res.Issues)
	var detail string
	switch {
	case len(summary) > 0 && len(redactedIssues) > 0:
		detail = strings.Join(summary, "; ") + " \u2014 " + strings.Join(redactedIssues, "; ")
	case len(redactedIssues) > 0:
		detail = strings.Join(redactedIssues, "; ")
	case len(summary) > 0:
		detail = strings.Join(summary, "; ")
	default:
		detail = "sweep receipt verification failed"
	}
	return checks.CheckResult{
		Name:   "sweep_receipt",
		Status: checks.StatusFail,
		Detail: prescreens.RedactSecretsInText(detail),
	}
}

// CheckDelivery runs deterministic Step 6 pre-delivery gates for repoRoot in
// exact canonical order across Project Mode, Global Mode, and Excluded Mode.
func CheckDelivery(ctx context.Context, repoRoot string, opts DeliveryOptions) (*DeliveryCheckReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root, err := resolveDeliveryRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	resolvedHome, err := resolveDeliveryHomeDir(opts.HomeDir)
	if err != nil {
		return nil, err
	}

	loadOpts := config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	resolvedCfg, err := config.ResolveWithSources(ctx, root, loadOpts)
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, &DeliveryError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	gitCtx, err := resolveDeliveryGitContext(ctx, root, cfg, opts.BaseRef)
	if err != nil {
		return nil, err
	}

	checkList := make([]checks.CheckResult, 0, 25)

	// 1. working_tree (FAIL if dirty)
	checkList = append(checkList, checkDeliveryWorkingTree(gitCtx.dirty, gitCtx.dirtyFiles))

	// 2. ephemeral_artifacts (FAIL if allowlisted ephemeral artifacts remain in repo root)
	checkList = append(checkList, checkDeliveryEphemeralArtifacts(root))

	// 3. branch_target (FAIL if on base/default branch or detached HEAD)
	branchCheck, normalizedBase := checkDeliveryBranchTarget(
		ctx,
		gitCtx.gitToplevel,
		gitCtx.branch,
		gitCtx.effectiveBase,
		cfg.Git.DefaultBranch,
		gitCtx.caseInsensitive,
	)
	checkList = append(checkList, branchCheck)

	// 4. ahead_of_base (FAIL if branch has 0 commits ahead of base)
	checkList = append(checkList, checkDeliveryAheadOfBase(ctx, gitCtx))

	// 5. ff_only_possible (FAIL if direct-merge + ff-only cannot fast-forward)
	checkList = append(checkList, checkDeliveryFFOnlyPossible(ctx, cfg, gitCtx))

	// 3. git_hygiene
	checkList = append(checkList, doctor.CheckGitHygiene(ctx, root, cfg))

	// 4. repo_sync, tests_parity / doc_readers, protected_files, no_test_figures_in_docs,
	//    specialist_generated_at, repo_specialists_fresh, intent_propagation
	checkList, err = runDeliveryBarAndDocGates(ctx, root, cfg, loadOpts, gitCtx, opts.AllowProtected, checkList)
	if err != nil {
		return nil, err
	}

	prescreenFindings := []prescreens.PrescreenFinding{}
	if !opts.NoPrescreens {
		exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
		psChecks, psFindings, psErr := runDeliveryPrescreens(ctx, cfg, gitCtx, exemptPatterns)
		if psErr != nil {
			return nil, psErr
		}
		checkList = append(checkList, psChecks...)
		if psFindings != nil {
			prescreenFindings = psFindings
		}
	}

	// 5. disk_space
	checkList = append(checkList, doctor.CheckDiskSpaceWithOptions(root, cfg, nil, opts.DiskUsageFn))

	// 6. remote_sync
	checkList = append(checkList, checkDeliveryRemoteSync(
		ctx,
		gitCtx.gitToplevel,
		gitCtx.branch,
		gitCtx.headSHA,
		cfg.Git.DeliveryMode,
		opts.SkipCI,
	))

	// 7. ci_checks
	ciCheck, prNumber, prState, prBaseRef, prHeadRefOid, prMergeState := checkPRCIChecks(
		ctx,
		root,
		gitCtx.gitToplevel,
		gitCtx.branch,
		gitCtx.headSHA,
		gitCtx.effectiveBase,
		normalizedBase,
		gitCtx.caseInsensitive,
		cfg.Git.DeliveryMode,
		opts.SkipCI,
		opts.GhRunner,
	)
	checkList = append(checkList, ciCheck)

	// 8. sweep_receipt (fail-closed verification of required review passes and Hard Ban #3)
	checkList = append(checkList, checkDeliverySweepReceipt(
		ctx,
		root,
		cfg,
		gitCtx,
		resolvedHome,
		opts.Env,
		opts.Platform,
		opts.SkipSweepVerify,
	))

	return &DeliveryCheckReport{
		OK:                !checks.HasFailures(checkList),
		Mode:              cfg.Mode,
		RepoRoot:          root,
		GitToplevel:       gitCtx.gitToplevel,
		Branch:            gitCtx.branch,
		BaseRef:           gitCtx.effectiveBase,
		DeliveryMode:      cfg.Git.DeliveryMode,
		MergeStrategy:     cfg.Git.MergeStrategy,
		PushPolicy:        cfg.Git.PushPolicy,
		Dirty:             gitCtx.dirty,
		DirtyFiles:        gitCtx.dirtyFiles,
		PRNumber:          prNumber,
		PRState:           prState,
		PRBaseRef:         prBaseRef,
		PRHeadRefOid:      prHeadRefOid,
		PRMergeState:      prMergeState,
		Checks:            checkList,
		PrescreenFindings: prescreenFindings,
	}, nil
}
