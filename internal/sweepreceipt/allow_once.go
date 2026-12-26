package sweepreceipt

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	allowOnceFileName      = "allow_once.json"
	allowOnceLockFileName  = "allow_once.lock"
	allowOnceLockTimeout   = 10 * time.Second
	allowOnceLockStaleAge  = 15 * time.Second
	allowOnceLockSleepBase = 2 * time.Millisecond
	allowOnceLockSleepMax  = 25 * time.Millisecond
	allowOnceUnlockRetries = 5

	// Windows Win32 error codes observed during NTFS STATUS_DELETE_PENDING and
	// transient lock-file handle teardown races.
	winErrAccessDenied     syscall.Errno = 5  // ERROR_ACCESS_DENIED
	winErrSharingViolation syscall.Errno = 32 // ERROR_SHARING_VIOLATION
	winErrLockViolation    syscall.Errno = 33 // ERROR_LOCK_VIOLATION

	// Valid single-use escape-hatch action identifiers.
	AllowActionLeadEdit      = "lead-edit"
	AllowActionGitMutate     = "git-mutate"
	AllowActionProtectedFile = "protected-file"
	AllowActionModelInherit  = "model-inherit"
	AllowActionArchitectSpec = "architect-spec"
	AllowActionAll           = "all"

	// Default and maximum TTL bounds for single-use escape-hatch tokens.
	DefaultAllowOnceTTL = 10 * time.Minute
	MaxAllowOnceTTL     = 60 * time.Minute

	// allowOnceDuplicateHookGrace is the short grace window during which an
	// identical PreToolUse call (exact same CallFingerprint and matching action)
	// may re-pass after the first hook marks allow_once.json consumed, handling
	// harnesses where both user-level and repo-level hooks fire for one call.
	allowOnceDuplicateHookGrace = 5 * time.Second
)

var (
	// ValidAllowActions lists all supported single-use escape-hatch actions in canonical order.
	ValidAllowActions = []string{
		AllowActionLeadEdit,
		AllowActionGitMutate,
		AllowActionProtectedFile,
		AllowActionModelInherit,
		AllowActionArchitectSpec,
		AllowActionAll,
	}

	validAllowActionSet = map[string]bool{
		AllowActionLeadEdit:      true,
		AllowActionGitMutate:     true,
		AllowActionProtectedFile: true,
		AllowActionModelInherit:  true,
		AllowActionArchitectSpec: true,
		AllowActionAll:           true,
	}
)

// AllowOnceToken is the persisted external single-use, time-bounded escape-hatch
// token stored at `<storeDir>/allow_once.json`.
type AllowOnceToken struct {
	SchemaVersion    int    `json:"schema_version"`
	Action           string `json:"action"`
	Reason           string `json:"reason"`
	CreatedAt        string `json:"created_at"`
	ExpiresAt        string `json:"expires_at"`
	ConsumedAt       string `json:"consumed_at,omitempty"`
	ConsumedCallHash string `json:"consumed_call_hash,omitempty"`
	ConsumedAction   string `json:"consumed_action,omitempty"`
}

// RedactedCopy returns a non-mutating copy of AllowOnceToken with
// defense-in-depth secret redaction applied to every string field.
func (t *AllowOnceToken) RedactedCopy() AllowOnceToken {
	if t == nil {
		return AllowOnceToken{}
	}
	return AllowOnceToken{
		SchemaVersion:    t.SchemaVersion,
		Action:           prescreens.RedactSecretsInText(t.Action),
		Reason:           prescreens.RedactSecretsInText(t.Reason),
		CreatedAt:        prescreens.RedactSecretsInText(t.CreatedAt),
		ExpiresAt:        prescreens.RedactSecretsInText(t.ExpiresAt),
		ConsumedAt:       prescreens.RedactSecretsInText(t.ConsumedAt),
		ConsumedCallHash: prescreens.RedactSecretsInText(t.ConsumedCallHash),
		ConsumedAction:   prescreens.RedactSecretsInText(t.ConsumedAction),
	}
}

type allowOnceTokenAlias AllowOnceToken

// MarshalJSON serializes AllowOnceToken using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (t AllowOnceToken) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(allowOnceTokenAlias(t.RedactedCopy()))
}

// AllowOnceOptions configures GrantAllowOnce and ConsumeAllowOnce.
type AllowOnceOptions struct {
	Action          string            `json:"action,omitempty"`
	Reason          string            `json:"reason,omitempty"`
	TTL             time.Duration     `json:"ttl,omitempty"`
	HomeDir         string            `json:"home_dir,omitempty"`
	CallFingerprint string            `json:"call_fingerprint,omitempty"`
	Config          *config.Config    `json:"-"`
	Env             map[string]string `json:"-"`
	Platform        string            `json:"-"`
	Now             func() time.Time  `json:"-"`
}

// RedactedCopy returns a non-mutating copy of AllowOnceOptions with
// defense-in-depth secret redaction applied to all serialized string fields.
func (o *AllowOnceOptions) RedactedCopy() AllowOnceOptions {
	if o == nil {
		return AllowOnceOptions{}
	}
	return AllowOnceOptions{
		Action:          prescreens.RedactSecretsInText(o.Action),
		Reason:          prescreens.RedactSecretsInText(o.Reason),
		TTL:             o.TTL,
		HomeDir:         prescreens.RedactSecretsInText(o.HomeDir),
		CallFingerprint: prescreens.RedactSecretsInText(o.CallFingerprint),
		Config:          o.Config,
		Env:             o.Env,
		Platform:        o.Platform,
		Now:             o.Now,
	}
}

// MarshalJSON serializes AllowOnceOptions using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (o AllowOnceOptions) MarshalJSON() ([]byte, error) {
	type allowOnceOptionsAlias AllowOnceOptions
	return prescreens.MarshalJSONNoEscape(allowOnceOptionsAlias(o.RedactedCopy()))
}

// AllowOnceResult is the structured result returned by GrantAllowOnce and
// ConsumeAllowOnce.
type AllowOnceResult struct {
	OK        bool            `json:"ok"`
	Mode      string          `json:"mode"`
	Granted   bool            `json:"granted"`
	Consumed  bool            `json:"consumed"`
	TokenPath string          `json:"token_path,omitempty"`
	Token     *AllowOnceToken `json:"token,omitempty"`
}

// RedactedCopy returns a deep, non-mutating copy of AllowOnceResult with
// defense-in-depth secret redaction across all string fields.
func (r *AllowOnceResult) RedactedCopy() AllowOnceResult {
	if r == nil {
		return AllowOnceResult{}
	}
	var tokenOut *AllowOnceToken
	if r.Token != nil {
		tk := r.Token.RedactedCopy()
		tokenOut = &tk
	}
	return AllowOnceResult{
		OK:        r.OK,
		Mode:      prescreens.RedactSecretsInText(r.Mode),
		Granted:   r.Granted,
		Consumed:  r.Consumed,
		TokenPath: prescreens.RedactSecretsInText(r.TokenPath),
		Token:     tokenOut,
	}
}

// MarshalJSON serializes AllowOnceResult using SetEscapeHTML(false) and
// single-pass defense-in-depth secret redaction.
func (r AllowOnceResult) MarshalJSON() ([]byte, error) {
	rc := r.RedactedCopy()
	var token *allowOnceTokenAlias
	if rc.Token != nil {
		tk := allowOnceTokenAlias(*rc.Token)
		token = &tk
	}
	wire := struct {
		OK        bool                 `json:"ok"`
		Mode      string               `json:"mode"`
		Granted   bool                 `json:"granted"`
		Consumed  bool                 `json:"consumed"`
		TokenPath string               `json:"token_path,omitempty"`
		Token     *allowOnceTokenAlias `json:"token,omitempty"`
	}{
		OK:        rc.OK,
		Mode:      rc.Mode,
		Granted:   rc.Granted,
		Consumed:  rc.Consumed,
		TokenPath: rc.TokenPath,
		Token:     token,
	}
	return prescreens.MarshalJSONNoEscape(wire)
}

// GrantAllowOnce creates and atomically persists a single-use, time-bounded
// escape-hatch token (`allow_once.json`, 0600) in the external sweep store.
// Rejects config.ModeExcluded fail-closed and requires a non-empty Reason,
// valid Action, and valid TTL (0 defaults to 10m; must be > 0 and <= 60m).
func GrantAllowOnce(ctx context.Context, repoRoot string, opts AllowOnceOptions) (*AllowOnceResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	_, cfg, err := prepareMutatingReceiptConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}

	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		return nil, newReceiptError("allow-once reason must be non-empty")
	}
	if utf8.RuneCountInString(reason) > maxReasonRunes {
		return nil, newReceiptError("allow-once reason exceeds maximum length of %d characters", maxReasonRunes)
	}

	action := strings.TrimSpace(opts.Action)
	if action == "" {
		action = AllowActionAll
	}
	if !validAllowActionSet[action] {
		return nil, newReceiptError(
			"invalid allow-once action %q (expected one of %s)",
			prescreens.RedactSecretsInText(opts.Action),
			strings.Join(ValidAllowActions, ", "),
		)
	}

	ttl := opts.TTL
	if ttl == 0 {
		ttl = DefaultAllowOnceTTL
	}
	if ttl <= 0 || ttl > MaxAllowOnceTTL {
		return nil, newReceiptError("allow-once ttl must be > 0 and <= %s (got %s)", MaxAllowOnceTTL, ttl)
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	sweepsRoot, sweepsAbs, err := ensureSweepsStore(loc)
	if err != nil {
		return nil, err
	}
	defer sweepsRoot.Close()

	unlock, err := acquireAllowOnceLock(ctx, sweepsRoot, sweepsAbs, nowFn)
	if err != nil {
		return nil, err
	}
	defer unlock()

	now := nowFn().UTC()
	tok := &AllowOnceToken{
		SchemaVersion: CurrentSchemaVersion,
		Action:        action,
		Reason:        reason,
		CreatedAt:     now.Format(time.RFC3339),
		ExpiresAt:     now.Add(ttl).Format(time.RFC3339),
	}

	tokenPath, err := writeJSONToStore(loc, allowOnceFileName, "allow-once token", tok)
	if err != nil {
		return nil, err
	}
	return &AllowOnceResult{
		OK:        true,
		Mode:      cfg.Mode,
		Granted:   true,
		Consumed:  false,
		TokenPath: tokenPath,
		Token:     tok,
	}, nil
}

// ConsumeAllowOnce checks and atomically consumes a single-use escape-hatch
// token (`allow_once.json`) inside the verified os.Root external sweep store
// if present, unexpired, and matching action (or AllowActionAll). Removes
// expired stale tokens automatically. Honors config.ModeExcluded without I/O.
func ConsumeAllowOnce(ctx context.Context, repoRoot string, action string, opts AllowOnceOptions) (*AllowOnceResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	_, cfg, excluded, err := prepareReceiptConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}
	if excluded {
		return &AllowOnceResult{
			OK:       true,
			Mode:     config.ModeExcluded,
			Consumed: false,
		}, nil
	}

	cleanAction := strings.TrimSpace(action)
	if !validAllowActionSet[cleanAction] {
		return nil, newReceiptError(
			"invalid allow-once action %q (expected one of %s)",
			prescreens.RedactSecretsInText(action),
			strings.Join(ValidAllowActions, ", "),
		)
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	sweepsRoot, sweepsAbs, exists, err := openSweepsStore(loc)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &AllowOnceResult{
			OK:        true,
			Mode:      cfg.Mode,
			Consumed:  false,
			TokenPath: filepath.Join(sweepsAbs, allowOnceFileName),
		}, nil
	}
	defer sweepsRoot.Close()

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	unlock, err := acquireAllowOnceLock(ctx, sweepsRoot, sweepsAbs, nowFn)
	if err != nil {
		return nil, err
	}
	defer unlock()

	fullPath := filepath.Join(sweepsAbs, allowOnceFileName)
	tok, expiresAt, found, err := readAndValidateAllowOnceToken(sweepsRoot, fullPath)
	if err != nil {
		return nil, err
	}
	if !found {
		return &AllowOnceResult{
			OK:        true,
			Mode:      cfg.Mode,
			Consumed:  false,
			TokenPath: fullPath,
		}, nil
	}

	now := nowFn().UTC()
	if !now.Before(expiresAt) {
		if _, rmErr := removeRegularFileInOpenRoot(sweepsRoot, allowOnceFileName, fullPath, "expired allow-once token"); rmErr != nil {
			return nil, rmErr
		}
		return &AllowOnceResult{
			OK:        true,
			Mode:      cfg.Mode,
			Consumed:  false,
			TokenPath: fullPath,
		}, nil
	}

	cleanFP := strings.TrimSpace(opts.CallFingerprint)
	consumedHash := strings.TrimSpace(tok.ConsumedCallHash)
	if consumedHash != "" || strings.TrimSpace(tok.ConsumedAt) != "" || strings.TrimSpace(tok.ConsumedAction) != "" {
		return consumeAlreadyMarkedAllowOnce(sweepsRoot, fullPath, cfg.Mode, cleanAction, cleanFP, consumedHash, now, tok)
	}
	return consumeFreshAllowOnce(loc, sweepsRoot, fullPath, cfg.Mode, cleanAction, cleanFP, now, tok)
}

func ensureSweepsStore(loc storeLocation) (*os.Root, string, error) {
	resolvedBase, err := fsutil.ValidateDirPathNoSymlinkLeaf(loc.stateBase)
	if err != nil {
		return nil, "", wrapReceiptError(
			err,
			"invalid receipt state directory %q: %s",
			prescreens.RedactSecretsInText(loc.stateBase),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	sweepsRoot, sweepsAbs, err := fsutil.EnsureVerifiedSegmentsInRoot(
		resolvedBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
		receiptStoreDirPerm,
	)
	if err != nil {
		return nil, "", wrapReceiptError(
			err,
			"unable to prepare sweep receipt store: %s",
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	return sweepsRoot, sweepsAbs, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isTransientWindowsLockErr(goos string, err error) bool {
	if err == nil || goos != "windows" {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == winErrAccessDenied || errno == winErrSharingViolation || errno == winErrLockViolation
	}
	return false
}

func waitForAllowOnceLockRetry(ctx context.Context, deadline time.Time, sleep *time.Duration) (retry bool, err error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false, nil
	}
	d := *sleep
	if d > remaining {
		d = remaining
	}
	if serr := sleepWithContext(ctx, d); serr != nil {
		return false, serr
	}
	next := *sleep + allowOnceLockSleepBase
	if next > allowOnceLockSleepMax {
		next = allowOnceLockSleepMax
	}
	*sleep = next
	return true, nil
}

func releaseStoreLock(sweepsRoot *os.Root, lockFileName, lockFullPath, label string, isTransientErr func(error) bool) {
	sleep := allowOnceLockSleepBase
	for attempt := 0; ; attempt++ {
		_, rmErr := removeRegularFileInOpenRoot(sweepsRoot, lockFileName, lockFullPath, label)
		if rmErr == nil || attempt >= allowOnceUnlockRetries || isTransientErr == nil || !isTransientErr(rmErr) {
			return
		}
		_ = sleepWithContext(context.Background(), sleep)
		sleep += allowOnceLockSleepBase
		if sleep > allowOnceLockSleepMax {
			sleep = allowOnceLockSleepMax
		}
	}
}

func releaseAllowOnceLock(sweepsRoot *os.Root, lockFullPath string, isTransientErr func(error) bool) {
	releaseStoreLock(sweepsRoot, allowOnceLockFileName, lockFullPath, "allow-once lock", isTransientErr)
}

func acquireStoreLock(
	ctx context.Context,
	loc storeLocation,
	lockFileName, label string,
	nowFn func() time.Time,
) (func(), error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	sweepsRoot, sweepsAbs, err := ensureSweepsStore(loc)
	if err != nil {
		return nil, err
	}
	rawUnlock, err := acquireStoreLockWithOptions(
		ctx,
		sweepsRoot,
		sweepsAbs,
		lockFileName,
		label,
		nowFn,
		allowOnceLockTimeout,
		func(err error) bool { return isTransientWindowsLockErr(runtime.GOOS, err) },
	)
	if err != nil {
		_ = sweepsRoot.Close()
		return nil, err
	}
	return func() {
		rawUnlock()
		_ = sweepsRoot.Close()
	}, nil
}

func acquireAllowOnceLock(
	ctx context.Context,
	sweepsRoot *os.Root,
	sweepsAbs string,
	nowFn func() time.Time,
) (func(), error) {
	return acquireStoreLockWithOptions(
		ctx,
		sweepsRoot,
		sweepsAbs,
		allowOnceLockFileName,
		"allow-once lock",
		nowFn,
		allowOnceLockTimeout,
		func(err error) bool { return isTransientWindowsLockErr(runtime.GOOS, err) },
	)
}

func retryTransientAllowOnceLockErr(
	ctx context.Context,
	err error,
	deadline time.Time,
	sleep *time.Duration,
	isTransientErr func(error) bool,
) (bool, error) {
	if !isTransientErr(err) {
		return false, nil
	}
	return waitForAllowOnceLockRetry(ctx, deadline, sleep)
}

func retryOrWrapStoreLockErr(
	ctx context.Context,
	lockFullPath, label, op string,
	opErr error,
	deadline time.Time,
	sleep *time.Duration,
	isTransientErr func(error) bool,
) (bool, error) {
	retry, serr := retryTransientAllowOnceLockErr(ctx, opErr, deadline, sleep, isTransientErr)
	if serr != nil {
		return false, serr
	}
	if retry {
		return true, nil
	}
	return false, wrapReceiptError(
		opErr,
		"unable to %s %s %s: %s",
		op,
		label,
		prescreens.RedactSecretsInText(lockFullPath),
		prescreens.RedactSecretsInText(opErr.Error()),
	)
}

func handleStoreLockOpenErr(
	ctx context.Context,
	sweepsRoot *os.Root,
	lockFileName, lockFullPath, label string,
	openErr error,
	deadline time.Time,
	sleep *time.Duration,
	isTransientErr func(error) bool,
) (bool, error) {
	if info, lerr := sweepsRoot.Lstat(lockFileName); lerr == nil && (fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular()) {
		return false, newReceiptError(
			"refusing non-regular or symlinked %s at %s",
			label,
			prescreens.RedactSecretsInText(lockFullPath),
		)
	}
	return retryOrWrapStoreLockErr(ctx, lockFullPath, label, "acquire", openErr, deadline, sleep, isTransientErr)
}

func handleContendedStoreLock(
	ctx context.Context,
	sweepsRoot *os.Root,
	lockFileName, lockFullPath, label string,
	nowFn func() time.Time,
	deadline time.Time,
	sleep *time.Duration,
	reapedStale *bool,
	isTransientErr func(error) bool,
) (bool, error) {
	info, lerr := sweepsRoot.Lstat(lockFileName)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return true, nil
		}
		return retryOrWrapStoreLockErr(ctx, lockFullPath, label, "inspect", lerr, deadline, sleep, isTransientErr)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return false, newReceiptError(
			"refusing non-regular or symlinked %s at %s",
			label,
			prescreens.RedactSecretsInText(lockFullPath),
		)
	}
	if !*reapedStale && nowFn().Sub(info.ModTime()) > allowOnceLockStaleAge {
		*reapedStale = true
		_, rmErr := removeRegularFileInOpenRoot(sweepsRoot, lockFileName, lockFullPath, "stale "+label)
		if rmErr == nil {
			return true, nil
		}
		retry, serr := retryTransientAllowOnceLockErr(ctx, rmErr, deadline, sleep, isTransientErr)
		if serr != nil {
			return false, serr
		}
		if retry {
			*reapedStale = false
			return true, nil
		}
		return false, rmErr
	}
	return waitForAllowOnceLockRetry(ctx, deadline, sleep)
}

func acquireStoreLockWithOptions(
	ctx context.Context,
	sweepsRoot *os.Root,
	sweepsAbs, lockFileName, label string,
	nowFn func() time.Time,
	timeout time.Duration,
	isTransientErr func(error) bool,
) (func(), error) {
	if isTransientErr == nil {
		isTransientErr = func(error) bool { return false }
	}
	lockFullPath := filepath.Join(sweepsAbs, lockFileName)
	deadline := time.Now().Add(timeout)
	sleep := allowOnceLockSleepBase
	reapedStale := false

	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		f, err := sweepsRoot.OpenFile(lockFileName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, receiptStoreFilePerm)
		if err == nil {
			// Close handle immediately so Windows never hits ERROR_SHARING_VIOLATION on unlock.
			_ = f.Close()
			return func() {
				releaseStoreLock(sweepsRoot, lockFileName, lockFullPath, label, isTransientErr)
			}, nil
		}

		var (
			retry   bool
			stepErr error
		)
		if !errors.Is(err, os.ErrExist) {
			retry, stepErr = handleStoreLockOpenErr(ctx, sweepsRoot, lockFileName, lockFullPath, label, err, deadline, &sleep, isTransientErr)
		} else {
			retry, stepErr = handleContendedStoreLock(ctx, sweepsRoot, lockFileName, lockFullPath, label, nowFn, deadline, &sleep, &reapedStale, isTransientErr)
		}
		if stepErr != nil {
			return nil, stepErr
		}
		if !retry {
			return nil, newReceiptError(
				"timed out waiting for %s %s",
				label,
				prescreens.RedactSecretsInText(lockFullPath),
			)
		}
	}
}

func acquireAllowOnceLockWithOptions(
	ctx context.Context,
	sweepsRoot *os.Root,
	sweepsAbs string,
	nowFn func() time.Time,
	timeout time.Duration,
	isTransientErr func(error) bool,
) (func(), error) {
	return acquireStoreLockWithOptions(
		ctx,
		sweepsRoot,
		sweepsAbs,
		allowOnceLockFileName,
		"allow-once lock",
		nowFn,
		timeout,
		isTransientErr,
	)
}

func readAndValidateAllowOnceToken(sweepsRoot *os.Root, fullPath string) (*AllowOnceToken, time.Time, bool, error) {
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(sweepsRoot, allowOnceFileName, fullPath, maxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, time.Time{}, false, nil
		}
		return nil, time.Time{}, false, wrapReceiptError(
			readErr,
			"unable to read allow-once token %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}

	var tok AllowOnceToken
	if jerr := json.Unmarshal([]byte(rawText), &tok); jerr != nil {
		return nil, time.Time{}, false, wrapReceiptError(
			jerr,
			"corrupt allow-once token JSON at %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if tok.SchemaVersion != CurrentSchemaVersion {
		return nil, time.Time{}, false, newReceiptError(
			"unsupported allow-once token schema_version %d at %s",
			tok.SchemaVersion,
			prescreens.RedactSecretsInText(fullPath),
		)
	}
	if !validAllowActionSet[tok.Action] {
		return nil, time.Time{}, false, newReceiptError(
			"corrupt allow-once token action %q at %s",
			prescreens.RedactSecretsInText(tok.Action),
			prescreens.RedactSecretsInText(fullPath),
		)
	}

	expiresAt, perr := time.Parse(time.RFC3339, strings.TrimSpace(tok.ExpiresAt))
	if perr != nil {
		return nil, time.Time{}, false, wrapReceiptError(
			perr,
			"corrupt allow-once token expires_at %q at %s",
			prescreens.RedactSecretsInText(tok.ExpiresAt),
			prescreens.RedactSecretsInText(fullPath),
		)
	}
	return &tok, expiresAt, true, nil
}

func parseAllowOnceConsumedAt(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

func consumeAlreadyMarkedAllowOnce(
	sweepsRoot *os.Root,
	fullPath, mode, cleanAction, cleanFP, consumedHash string,
	now time.Time,
	tok *AllowOnceToken,
) (*AllowOnceResult, error) {
	consumedAt, ok := parseAllowOnceConsumedAt(tok.ConsumedAt)
	consumedAction := strings.TrimSpace(tok.ConsumedAction)
	actionMatch := (tok.Action == AllowActionAll || tok.Action == cleanAction) &&
		consumedAction != "" && consumedAction == cleanAction
	withinGrace := ok && !now.Before(consumedAt) && now.Sub(consumedAt) <= allowOnceDuplicateHookGrace
	fpMatch := cleanFP != "" && consumedHash != "" && cleanFP == consumedHash
	if actionMatch && withinGrace && fpMatch {
		return &AllowOnceResult{
			OK:        true,
			Mode:      mode,
			Consumed:  true,
			TokenPath: fullPath,
			Token:     tok,
		}, nil
	}
	if _, rmErr := removeRegularFileInOpenRoot(sweepsRoot, allowOnceFileName, fullPath, "consumed allow-once token"); rmErr != nil {
		return nil, rmErr
	}
	return &AllowOnceResult{
		OK:        true,
		Mode:      mode,
		Consumed:  false,
		TokenPath: fullPath,
	}, nil
}

func consumeFreshAllowOnce(
	loc storeLocation,
	sweepsRoot *os.Root,
	fullPath, mode, cleanAction, cleanFP string,
	now time.Time,
	tok *AllowOnceToken,
) (*AllowOnceResult, error) {
	if tok.Action != AllowActionAll && tok.Action != cleanAction {
		return &AllowOnceResult{
			OK:        true,
			Mode:      mode,
			Consumed:  false,
			TokenPath: fullPath,
		}, nil
	}
	if cleanFP == "" {
		removed, rmErr := removeRegularFileInOpenRoot(sweepsRoot, allowOnceFileName, fullPath, "allow-once token")
		if rmErr != nil {
			return nil, rmErr
		}
		if !removed {
			return &AllowOnceResult{
				OK:        true,
				Mode:      mode,
				Consumed:  false,
				TokenPath: fullPath,
			}, nil
		}
		return &AllowOnceResult{
			OK:        true,
			Mode:      mode,
			Consumed:  true,
			TokenPath: fullPath,
			Token:     tok,
		}, nil
	}
	tok.ConsumedAt = now.Format(time.RFC3339Nano)
	tok.ConsumedCallHash = cleanFP
	tok.ConsumedAction = cleanAction
	if _, werr := writeJSONToStore(loc, allowOnceFileName, "allow-once token", tok); werr != nil {
		return nil, werr
	}
	return &AllowOnceResult{
		OK:        true,
		Mode:      mode,
		Consumed:  true,
		TokenPath: fullPath,
		Token:     tok,
	}, nil
}

// peekAllowOnceValid performs a read-only check for an unexpired, unconsumed
// allow-once token matching action (or AllowActionAll) without mutating or
// consuming the token on disk.
func peekAllowOnceValid(ctx context.Context, loc storeLocation, action string, nowFn func() time.Time) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	cleanAction := strings.TrimSpace(action)
	if !validAllowActionSet[cleanAction] {
		return false, newReceiptError(
			"invalid allow-once action %q (expected one of %s)",
			prescreens.RedactSecretsInText(action),
			strings.Join(ValidAllowActions, ", "),
		)
	}
	sweepsRoot, sweepsAbs, exists, err := openSweepsStore(loc)
	if err != nil || !exists {
		return false, err
	}
	defer sweepsRoot.Close()

	fullPath := filepath.Join(sweepsAbs, allowOnceFileName)
	tok, expiresAt, found, err := readAndValidateAllowOnceToken(sweepsRoot, fullPath)
	if err != nil || !found {
		return false, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if !nowFn().UTC().Before(expiresAt) {
		return false, nil
	}
	if strings.TrimSpace(tok.ConsumedCallHash) != "" || strings.TrimSpace(tok.ConsumedAt) != "" || strings.TrimSpace(tok.ConsumedAction) != "" {
		return false, nil
	}
	return tok.Action == AllowActionAll || tok.Action == cleanAction, nil
}
