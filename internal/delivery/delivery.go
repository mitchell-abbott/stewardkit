// Package delivery implements StewardKit's deterministic pre-delivery gate
// verification (`stewardkit check-delivery`) and TOCTOU-hardened ephemeral
// artifact cleanup (`stewardkit cleanup`) with 1:1 parity to StewardKit v0.9.0.
package delivery

import (
	"bytes"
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
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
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
		"number,state,isDraft,baseRefName,mergeStateStatus,statusCheckRollup",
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
	PRMergeState      *string                       `json:"pr_merge_state"`
	Checks            []checks.CheckResult          `json:"checks"`
	PrescreenFindings []prescreens.PrescreenFinding `json:"prescreen_findings"`
}

// ToJSONPayload converts DeliveryCheckReport into its canonical JSON payload with
// guaranteed non-nil slices and defense-in-depth secret redaction across checks,
// dirty files, and prescreen findings.
func (r *DeliveryCheckReport) ToJSONPayload() DeliveryJSONPayload {
	if r == nil {
		return DeliveryJSONPayload{
			DirtyFiles:        []string{},
			Checks:            []checks.CheckResult{},
			PrescreenFindings: []prescreens.PrescreenFinding{},
		}
	}
	dirtyFiles := make([]string, len(r.DirtyFiles))
	for i, f := range r.DirtyFiles {
		dirtyFiles[i] = prescreens.RedactSecretsInText(f)
	}

	outChecks := make([]checks.CheckResult, len(r.Checks))
	for i, c := range r.Checks {
		c.Detail = prescreens.RedactSecretsInText(c.Detail)
		outChecks[i] = c
	}

	findings := make([]prescreens.PrescreenFinding, len(r.PrescreenFindings))
	for i, pf := range r.PrescreenFindings {
		pf.Line = cloneIntPtr(pf.Line)
		pf.Path = prescreens.RedactSecretsInText(pf.Path)
		pf.Summary = prescreens.RedactSecretsInText(pf.Summary)
		pf.Snippet = prescreens.RedactSecretsInText(pf.Snippet)
		findings[i] = pf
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
		DirtyFiles:        dirtyFiles,
		PRNumber:          cloneIntPtr(r.PRNumber),
		PRState:           cloneStringPtr(r.PRState),
		PRBaseRef:         cloneStringPtr(r.PRBaseRef),
		PRMergeState:      cloneStringPtr(r.PRMergeState),
		Checks:            outChecks,
		PrescreenFindings: findings,
	}
}

// MarshalJSON delegates to ToJSONPayload with SetEscapeHTML(false) so direct
// json.Marshal callers get guaranteed non-nil slices and full secret redaction parity.
func (r DeliveryCheckReport) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r.ToJSONPayload()); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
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

	var prNumberVal, prStateVal, prBaseVal, prMergeVal any
	if p.PRNumber != nil {
		prNumberVal = *p.PRNumber
	}
	if p.PRState != nil {
		prStateVal = *p.PRState
	}
	if p.PRBaseRef != nil {
		prBaseVal = *p.PRBaseRef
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

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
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

type limitedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	onExceed func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.exceeded {
		b.mu.Unlock()
		return 0, errGhOutputTooLarge
	}
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.exceeded = true
		onExceed := b.onExceed
		b.mu.Unlock()
		if onExceed != nil {
			onExceed()
		}
		return 0, errGhOutputTooLarge
	}
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	return n, err
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *limitedBuffer) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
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

	stdout := &limitedBuffer{limit: ghMaxOutputBytes, onExceed: cancelRun}
	stderr := &limitedBuffer{limit: ghMaxOutputBytes, onExceed: cancelRun}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Start()
	if err == nil {
		pt, _ := fsutil.AttachProcessTree(cmd)
		if pt != nil {
			defer pt.Close()
			stopKill := context.AfterFunc(runCtx, pt.Kill)
			err = cmd.Wait()
			stopKill()
		} else {
			err = cmd.Wait()
		}
	}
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

func classifyStatusRollup(rollup []any) (passed, pending, failing []string) {
	for _, rawItem := range rollup {
		item, ok := rawItem.(map[string]any)
		if !ok {
			failing = append(failing, "(malformed status entry)")
			continue
		}
		typename := strings.TrimSpace(jsonAnyToString(item["__typename"]))
		_, hasState := item["state"]
		_, hasStatus := item["status"]
		_, hasConclusion := item["conclusion"]
		isStatusContext := typename == "StatusContext" || (hasState && !hasStatus && !hasConclusion)

		if isStatusContext {
			name := firstNonEmptyJSONString("(unnamed status)", item["context"], item["name"])
			stateVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["state"])))
			switch {
			case ciFailStates[stateVal]:
				failing = append(failing, name)
			case ciPendingStates[stateVal] || stateVal == "":
				pending = append(pending, name)
			case ciPassStates[stateVal]:
				passed = append(passed, name)
			default:
				failing = append(failing, fmt.Sprintf("%s (%s)", name, stateVal))
			}
		} else {
			name := firstNonEmptyJSONString("(unnamed check)", item["name"], item["workflowName"])
			statusVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["status"])))
			conclusionVal := strings.ToUpper(strings.TrimSpace(jsonAnyToString(item["conclusion"])))
			switch {
			case ciFailStates[conclusionVal]:
				failing = append(failing, name)
			case statusVal != "COMPLETED":
				pending = append(pending, name)
			case ciPassStates[conclusionVal]:
				passed = append(passed, name)
			case ciPendingStates[conclusionVal] || conclusionVal == "":
				pending = append(pending, name)
			default:
				failing = append(failing, fmt.Sprintf("%s (%s)", name, conclusionVal))
			}
		}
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

func checkPRCIChecks(
	ctx context.Context,
	root string,
	gitToplevel string,
	branch string,
	effectiveBase string,
	normalizedBase string,
	deliveryMode string,
	skipCI bool,
	ghRunner GhRunner,
) (res checks.CheckResult, prNumber *int, prState, prBaseRef, prMergeState *string) {
	if skipCI {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusPass,
			Detail: "skipped via --skip-ci",
		}, nil, nil, nil, nil
	}
	if deliveryMode != "pull-request" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("not applicable (delivery_mode = %s)", deliveryMode),
		}, nil, nil, nil, nil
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
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("gh pr view timed out after %ds \u2014 verify PR CI/status checks manually", int(GhTimeout.Seconds())),
			}, nil, nil, nil, nil
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusWarn,
				Detail: "gh CLI not installed \u2014 verify PR CI/status checks manually",
			}, nil, nil, nil, nil
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("unable to run gh pr view: %s", compactErrorText(err.Error(), 160)),
		}, nil, nil, nil, nil
	}
	if proc == nil {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: "gh CLI not installed \u2014 verify PR CI/status checks manually",
		}, nil, nil, nil, nil
	}

	resolvedBase := normalizedBase
	if resolvedBase == "" {
		if norm, normErr := gitutil.NormalizeBaseBranchName(ctx, root, effectiveBase); normErr == nil && norm != "" {
			resolvedBase = norm
		} else {
			resolvedBase = strings.TrimPrefix(effectiveBase, "refs/heads/")
		}
	}

	if proc.ExitCode != 0 {
		combined := strings.TrimSpace(proc.Stderr + "\n" + proc.Stdout)
		if combined == "" || strings.Contains(strings.ToLower(combined), "no pull requests found") {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("no open PR found for branch '%s' \u2014 open PR targeting '%s' before merging", branch, resolvedBase),
			}, nil, nil, nil, nil
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("gh pr view failed (exit %d): %s", proc.ExitCode, compactErrorText(combined, 160)),
		}, nil, nil, nil, nil
	}

	if strings.TrimSpace(proc.Stdout) == "" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("no open PR found for branch '%s' \u2014 open PR targeting '%s' before merging", branch, resolvedBase),
		}, nil, nil, nil, nil
	}

	dec := json.NewDecoder(strings.NewReader(proc.Stdout))
	dec.UseNumber()
	var decoded any
	if jerr := dec.Decode(&decoded); jerr != nil {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("gh pr view returned invalid JSON (%s) \u2014 verify CI checks manually", compactErrorText(jerr.Error(), 160)),
		}, nil, nil, nil, nil
	}
	payload, ok := decoded.(map[string]any)
	if !ok {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: "gh pr view returned unexpected JSON payload \u2014 verify CI checks manually",
		}, nil, nil, nil, nil
	}

	prNumber = parseJSONExactInt(payload["number"])
	prState = parseJSONNonEmptyString(payload["state"])
	prBaseRef = parseJSONNonEmptyString(payload["baseRefName"])
	prMergeState = parseJSONNonEmptyString(payload["mergeStateStatus"])

	prLabel := "PR"
	if prNumber != nil {
		prLabel = fmt.Sprintf("PR #%d", *prNumber)
	}

	if prState != nil && strings.ToUpper(*prState) != "OPEN" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s is %s (not OPEN) \u2014 open a fresh PR targeting '%s' before merging", prLabel, *prState, resolvedBase),
		}, prNumber, prState, prBaseRef, prMergeState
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
		}, prNumber, prState, prBaseRef, prMergeState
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
			}, prNumber, prState, prBaseRef, prMergeState
		}
		rollupList = rl
	}

	passed, pending, failing := classifyStatusRollup(rollupList)
	if len(failing) > 0 {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s has %d failing check(s): %s", prLabel, len(failing), strings.Join(failing, ", ")),
		}, prNumber, prState, prBaseRef, prMergeState
	}
	if len(pending) > 0 {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%s has %d pending check(s): %s \u2014 wait for required checks to pass before merging",
				prLabel, len(pending), strings.Join(pending, ", "),
			),
		}, prNumber, prState, prBaseRef, prMergeState
	}
	if mergeStateUpper == "DIRTY" || mergeStateUpper == "UNSTABLE" || mergeStateUpper == "BLOCKED" {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%s mergeStateStatus is %s", prLabel, *prMergeState),
		}, prNumber, prState, prBaseRef, prMergeState
	}
	if len(passed) == 0 {
		if mergeStateUpper == "UNKNOWN" || mergeStateUpper == "BEHIND" {
			return checks.CheckResult{
				Name:   "ci_checks",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("%s has no CI/status checks reported and mergeStateStatus is %s", prLabel, *prMergeState),
			}, prNumber, prState, prBaseRef, prMergeState
		}
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%s has no CI/status checks reported yet \u2014 wait for checks or verify manually", prLabel),
		}, prNumber, prState, prBaseRef, prMergeState
	}
	if prBaseRef != nil && *prBaseRef != "" && *prBaseRef != resolvedBase {
		return checks.CheckResult{
			Name:   "ci_checks",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf(
				"%s targets base branch '%s' instead of '%s' (%d check(s) passed)",
				prLabel, *prBaseRef, resolvedBase, len(passed),
			),
		}, prNumber, prState, prBaseRef, prMergeState
	}
	return checks.CheckResult{
		Name:   "ci_checks",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%s checks green (%d passed)", prLabel, len(passed)),
	}, prNumber, prState, prBaseRef, prMergeState
}

func validateDeliveryGitRef(ref, label string) (string, error) {
	if err := gitutil.ValidateGitRef(ref); err != nil {
		if ref == "" {
			return "", &DeliveryError{Msg: fmt.Sprintf("%s must be a non-empty git ref", label), Err: err}
		}
		if strings.HasPrefix(ref, "-") {
			return "", &DeliveryError{
				Msg: fmt.Sprintf("invalid %s %s: must not start with '-'", label, checkbar.PythonReprString(ref)),
				Err: err,
			}
		}
		return "", &DeliveryError{
			Msg: fmt.Sprintf("invalid %s %s: must not contain whitespace or control characters", label, checkbar.PythonReprString(ref)),
			Err: err,
		}
	}
	return ref, nil
}

func isGitIgnorecase(ctx context.Context, gitToplevel string) bool {
	res, err := gitutil.RunGit(ctx, gitToplevel, "config", "--bool", "--get", "core.ignorecase")
	if err != nil {
		return runtime.GOOS == "windows"
	}
	switch strings.ToLower(strings.TrimSpace(res.Stdout)) {
	case "true":
		return true
	case "false":
		return false
	default:
		return runtime.GOOS == "windows"
	}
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
	tokens := strings.Split(raw, "\x00")
	var entries []diffNameStatusEntry
	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			entries = append(entries, diffNameStatusEntry{
				isRenameOrCopy: true,
				oldGit:         tokens[idx],
				gitPath:        tokens[idx+1],
			})
			idx += 2
		} else {
			if idx >= total {
				break
			}
			entries = append(entries, diffNameStatusEntry{
				gitPath: tokens[idx],
			})
			idx++
		}
	}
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
	cfg *config.Config,
	repoSubpath string,
	effectiveBase string,
	hasWorktreeChanges bool,
	loadDiffEntries func(errPrefix string) ([]diffNameStatusEntry, error),
	loadWorktreeChangedPaths func() ([]string, error),
	caseInsensitive bool,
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
	diffEntries, diffErr := loadDiffEntries(fmt.Sprintf("unable to inspect git diff against %s", checkbar.PythonReprString(effectiveBase)))
	if diffErr != nil {
		return checks.CheckResult{}, diffErr
	}
	for _, rel := range changedPathsFromDiffEntries(diffEntries, repoSubpath, caseInsensitive) {
		changedPaths[rel] = true
	}

	// 2. Staged index and working tree (including all untracked files inside dirs).
	// Skip when the working tree status check already proved there are zero dirty/untracked paths.
	if hasWorktreeChanges {
		wtPaths, wtErr := loadWorktreeChangedPaths()
		if wtErr != nil {
			return checks.CheckResult{}, wtErr
		}
		for _, rel := range wtPaths {
			changedPaths[rel] = true
		}
	}

	var violations []string
	for rel := range changedPaths {
		if isPathProtected(rel, protectedPatterns, caseInsensitive) {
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

func joinPreservingRaw(base, rel string) string {
	sep := string(os.PathSeparator)
	var parts []string
	start := 0
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' || rel[i] == '\\' {
			if i > start {
				parts = append(parts, rel[start:i])
			}
			start = i + 1
		}
	}
	if start < len(rel) {
		parts = append(parts, rel[start:])
	}
	if len(parts) == 0 {
		return base
	}
	tail := strings.Join(parts, sep)
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

func checkDeliveryNoTestFigures(root string, cfg *config.Config) checks.CheckResult {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no docs.tests)",
		}
	}
	if !cfg.Bar.NoTestFiguresInDocs {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "disabled by config (bar.no_test_figures_in_docs = false)",
		}
	}

	docsTests := cfg.Docs.Tests
	expandedDoc, err := config.ExpandUser(docsTests)
	if err != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}
	docTarget := expandedDoc
	if !fsutil.IsAnchoredPath(docsTests) && !fsutil.IsAnchoredPath(expandedDoc) {
		docTarget = joinPreservingRaw(root, expandedDoc)
	}

	contained, cerr := fsutil.EnsureContained(root, docTarget)
	if cerr != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: cerr.Error(),
		}
	}

	info, statErr := os.Lstat(contained)
	if statErr != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
		if !cfg.Bar.RequireTestsDocParity {
			return checks.CheckResult{
				Name:   "no_test_figures_in_docs",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("skipped (%s not present; bar.require_tests_doc_parity = false)", docsTests),
			}
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%s not found", docsTests),
		}
	}

	violations, parseErrors := checkbar.ScanTestsDocForFigures(root, docsTests, cfg.Bar.RealCasesOnly)
	if len(violations) > 0 || len(parseErrors) > 0 {
		var parts []string
		if len(violations) > 0 {
			first := violations[0]
			parts = append(parts, fmt.Sprintf(
				"%d concrete test figure(s) in %s (e.g., %s:%d %s: %s)",
				len(violations), docsTests, first.File, first.Line, first.Reason, checkbar.PythonReprString(first.Match),
			))
		}
		if len(parseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("%d parse error(s)", len(parseErrors)))
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, "; "),
		}
	}

	return checks.CheckResult{
		Name:   "no_test_figures_in_docs",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 concrete test figures in %s", docsTests),
	}
}

func runDeliveryPrescreens(
	ctx context.Context,
	root string,
	gitToplevel string,
	scope string,
	repoSubpath string,
	diffBase string,
	headSHA string,
	loadDiffEntries func(errPrefix string) ([]diffNameStatusEntry, error),
	exemptPatterns []string,
	caseInsensitive bool,
	includePerfPrescreen bool,
	simplifyCfg config.SimplifyConfig,
) ([]checks.CheckResult, []prescreens.PrescreenFinding, error) {
	diffRange := diffBase + ".." + headSHA
	diffEntries, nsErr := loadDiffEntries("unable to list git diff paths for prescreens")
	if nsErr != nil {
		return nil, nil, nsErr
	}
	reviewableRel, exemptGit := partitionDiffEntries(diffEntries, repoSubpath, exemptPatterns, caseInsensitive)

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
			scope,
		}
		for _, p := range exemptGit {
			diffArgs = append(diffArgs, ":(exclude,literal)"+p)
		}
		diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
		if diffErr != nil {
			return nil, nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to generate git diff for prescreens: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
				Err: diffErr,
			}
		}
		diffText = diffRes.Stdout
	}

	psReport := prescreens.RunStaticPrescreens(root, prescreens.Options{
		DiffText:               diffText,
		ChangedPaths:           reviewableRel,
		RepoSubpath:            repoSubpath,
		CaseInsensitiveSubpath: caseInsensitive,
		ExemptPatterns:         exemptPatterns,
		EnablePerfPrescreen:    prescreens.Bool(includePerfPrescreen),
		EnableDedupPrescreen:   prescreens.Bool(simplifyCfg.DedupPrescreen),
		DedupMinLines:          simplifyCfg.MinLines,
		DedupTestMinLines:      simplifyCfg.TestMinLines,
		DedupMinTokens:         simplifyCfg.MinTokens,
		DedupIgnoreGlobs:       simplifyCfg.IgnoreGlobs,
	})
	return psReport.Checks, psReport.Findings, nil
}

// CheckDelivery runs deterministic Step 6 pre-delivery gates for repoRoot in
// exact canonical order across Project Mode, Global Mode, and Excluded Mode.
func CheckDelivery(ctx context.Context, repoRoot string, opts DeliveryOptions) (*DeliveryCheckReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	rootInfo, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: statErr,
			}
		}
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, statErr),
			Err: statErr,
		}
	}
	if !rootInfo.IsDir() {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("repository path is not a directory: %s", root),
		}
	}

	var resolvedHome string
	if opts.HomeDir != "" {
		expandedHome, herr := config.ExpandUser(opts.HomeDir)
		if herr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
				Err: herr,
			}
		}
		resolvedHome, herr = fsutil.ResolvePathStrictCycles(expandedHome)
		if herr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
				Err: herr,
			}
		}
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
	if opts.BaseRef != nil {
		rawBase = *opts.BaseRef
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
	if mbErr == nil {
		if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
			diffBase = mbSHA
		}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}

	caseInsensitive := isGitIgnorecase(ctx, gitToplevel)

	scope := "."
	if repoSubpath != "" {
		if caseInsensitive {
			scope = ":(icase,literal)" + repoSubpath
		} else {
			scope = ":(literal)" + repoSubpath
		}
	}

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--untracked-files=normal",
		"--",
		scope,
	)
	if statusErr != nil {
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr)),
			Err: statusErr,
		}
	}
	dirtyFiles := parsePorcelainZ(statusRes.Stdout, repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0
	hasWorktreeChanges := dirty || statusRes.Stdout != ""

	var (
		diffEntries       []diffNameStatusEntry
		diffEntriesLoaded bool
	)
	loadDiffEntries := func(errPrefix string) ([]diffNameStatusEntry, error) {
		if diffEntriesLoaded {
			return diffEntries, nil
		}
		nsRes, nsErr := gitutil.RunGit(
			ctx,
			gitToplevel,
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--name-status",
			"-z",
			diffBase+".."+headSHA,
			"--",
			scope,
		)
		if nsErr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("%s: %s", errPrefix, prescreens.FormatGitErrDetail(nsErr, nsRes.Stderr)),
				Err: nsErr,
			}
		}
		diffEntries = parseDiffNameStatusZ(nsRes.Stdout)
		diffEntriesLoaded = true
		return diffEntries, nil
	}

	var (
		worktreeChangedPaths  []string
		worktreeChangedLoaded bool
	)
	loadWorktreeChangedPaths := func() ([]string, error) {
		if !hasWorktreeChanges {
			return nil, nil
		}
		if worktreeChangedLoaded {
			return worktreeChangedPaths, nil
		}
		wtRes, wtErr := gitutil.RunGit(
			ctx,
			gitToplevel,
			"-c", "core.quotepath=false",
			"status",
			"--porcelain",
			"-z",
			"--untracked-files=all",
			"--",
			scope,
		)
		if wtErr != nil {
			return nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(wtErr, wtRes.Stderr)),
				Err: wtErr,
			}
		}
		worktreeChangedPaths = parsePorcelainChangedPathsZ(wtRes.Stdout, repoSubpath, caseInsensitive)
		if worktreeChangedPaths == nil {
			worktreeChangedPaths = []string{}
		}
		worktreeChangedLoaded = true
		return worktreeChangedPaths, nil
	}

	checkList := make([]checks.CheckResult, 0, 16)

	// 1. working_tree (FAIL if dirty)
	if !dirty {
		checkList = append(checkList, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusPass,
			Detail: "working tree is clean",
		})
	} else {
		checkList = append(checkList, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("%d uncommitted/untracked path(s) \u2014 commit or clean before delivery", len(dirtyFiles)),
		})
	}

	// 2. branch_target (FAIL if on base/default branch or detached HEAD)
	normalizedBase, normErr := gitutil.NormalizeBaseBranchName(ctx, gitToplevel, effectiveBase)
	if normErr != nil || normalizedBase == "" {
		normalizedBase = strings.TrimPrefix(effectiveBase, "refs/heads/")
	}
	switch {
	case branch == "HEAD":
		checkList = append(checkList, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: "detached HEAD \u2014 checkout a feature branch before delivery",
		})
	case branch == normalizedBase || branch == cfg.Git.DefaultBranch:
		checkList = append(checkList, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("currently on base/default branch '%s' \u2014 deliver from a feature branch", branch),
		})
	default:
		checkList = append(checkList, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("feature branch '%s' targeting '%s'", branch, effectiveBase),
		})
	}

	// 3. git_hygiene
	checkList = append(checkList, doctor.CheckGitHygiene(ctx, root, cfg))

	// 4. repo_sync, tests_parity / doc_readers, protected_files, no_test_figures_in_docs,
	//    specialist_generated_at, repo_specialists_fresh, intent_propagation
	if cfg.Mode == config.ModeProject {
		sharedCfg, serr := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
			HomeDir:      resolvedHome,
			Env:          opts.Env,
			Platform:     opts.Platform,
		})
		if serr != nil {
			return nil, serr
		}
		checkList = append(checkList, doctor.CheckRepoSync(ctx, root, sharedCfg))
		if cfg.Bar.RequireTestsDocParity {
			checkList = append(checkList, doctor.CheckTestsParity(ctx, root, cfg))
		} else {
			checkList = append(checkList, doctor.CheckDocReaders(ctx, root, cfg))
		}
	} else {
		checkList = append(checkList, checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode \u2014 no %s)", config.ConfigFilename),
		})
		checkList = append(checkList, doctor.CheckDocReaders(ctx, root, cfg))
	}

	protCheck, protErr := checkDeliveryProtectedFiles(
		cfg,
		repoSubpath,
		effectiveBase,
		hasWorktreeChanges,
		loadDiffEntries,
		loadWorktreeChangedPaths,
		caseInsensitive,
		opts.AllowProtected,
	)
	if protErr != nil {
		return nil, protErr
	}
	checkList = append(checkList, protCheck)

	checkList = append(checkList, checkDeliveryNoTestFigures(root, cfg))

	var committedChangedPaths []string
	var wtPaths []string
	needResolvedPaths := cfg.Mode == config.ModeProject &&
		((cfg.Specialists.Storage == "repo" && strings.TrimSpace(cfg.Specialists.RepoDir) != "") ||
			strings.TrimSpace(cfg.Docs.Intent) != "")
	if needResolvedPaths {
		resolvedDiffEntries, resolvedDiffErr := loadDiffEntries(fmt.Sprintf("unable to inspect git diff against %s", checkbar.PythonReprString(effectiveBase)))
		if resolvedDiffErr != nil {
			return nil, resolvedDiffErr
		}
		committedChangedPaths = changedPathsFromDiffEntries(resolvedDiffEntries, repoSubpath, caseInsensitive)
		if hasWorktreeChanges {
			var wtErr error
			wtPaths, wtErr = loadWorktreeChangedPaths()
			if wtErr != nil {
				return nil, wtErr
			}
		}
	}
	resolvedGitIn := checkbar.ResolvedGitInput{
		GitToplevel:           gitToplevel,
		RepoSubpath:           repoSubpath,
		EffectiveBase:         effectiveBase,
		DiffBase:              diffBase,
		HeadSHA:               headSHA,
		CaseInsensitive:       caseInsensitive,
		CommittedChangedPaths: committedChangedPaths,
		HasWorktreeChanges:    hasWorktreeChanges,
		WorktreeChangedPaths:  wtPaths,
	}
	specGenCheck, specGenErr := checkbar.CheckSpecialistGeneratedAtWithResolvedGit(ctx, root, cfg, resolvedGitIn)
	if specGenErr != nil {
		var cbErr *checkbar.CheckBarError
		if errors.As(specGenErr, &cbErr) {
			return nil, &DeliveryError{Msg: cbErr.Error(), Err: cbErr}
		}
		return nil, &DeliveryError{Msg: specGenErr.Error(), Err: specGenErr}
	}
	checkList = append(checkList, specGenCheck)

	specFreshCheck, specFreshErr := checkbar.CheckRepoSpecialistsFreshGate(ctx, root, cfg)
	if specFreshErr != nil {
		var cbErr *checkbar.CheckBarError
		if errors.As(specFreshErr, &cbErr) {
			return nil, &DeliveryError{Msg: cbErr.Error(), Err: cbErr}
		}
		return nil, &DeliveryError{Msg: specFreshErr.Error(), Err: specFreshErr}
	}
	checkList = append(checkList, specFreshCheck)

	intentPropCheck, intentPropErr := checkbar.CheckIntentPropagationWithResolvedGit(ctx, root, cfg, resolvedGitIn)
	if intentPropErr != nil {
		var cbErr *checkbar.CheckBarError
		if errors.As(intentPropErr, &cbErr) {
			return nil, &DeliveryError{Msg: cbErr.Error(), Err: cbErr}
		}
		return nil, &DeliveryError{Msg: intentPropErr.Error(), Err: intentPropErr}
	}
	checkList = append(checkList, intentPropCheck)

	prescreenFindings := []prescreens.PrescreenFinding{}
	if !opts.NoPrescreens {
		exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
		psChecks, psFindings, psErr := runDeliveryPrescreens(
			ctx,
			root,
			gitToplevel,
			scope,
			repoSubpath,
			diffBase,
			headSHA,
			loadDiffEntries,
			exemptPatterns,
			caseInsensitive,
			cfg.Bar.PerformanceAudit,
			cfg.Simplify,
		)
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

	// 6. ci_checks
	ciCheck, prNumber, prState, prBaseRef, prMergeState := checkPRCIChecks(
		ctx,
		root,
		gitToplevel,
		branch,
		effectiveBase,
		normalizedBase,
		cfg.Git.DeliveryMode,
		opts.SkipCI,
		opts.GhRunner,
	)
	checkList = append(checkList, ciCheck)

	return &DeliveryCheckReport{
		OK:                !checks.HasFailures(checkList),
		Mode:              cfg.Mode,
		RepoRoot:          root,
		GitToplevel:       gitToplevel,
		Branch:            branch,
		BaseRef:           effectiveBase,
		DeliveryMode:      cfg.Git.DeliveryMode,
		MergeStrategy:     cfg.Git.MergeStrategy,
		PushPolicy:        cfg.Git.PushPolicy,
		Dirty:             dirty,
		DirtyFiles:        dirtyFiles,
		PRNumber:          prNumber,
		PRState:           prState,
		PRBaseRef:         prBaseRef,
		PRMergeState:      prMergeState,
		Checks:            checkList,
		PrescreenFindings: prescreenFindings,
	}, nil
}
