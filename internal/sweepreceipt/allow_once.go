package sweepreceipt

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	allowOnceFileName = "allow_once.json"

	// Valid single-use escape-hatch action identifiers.
	AllowActionLeadEdit      = "lead-edit"
	AllowActionGitMutate     = "git-mutate"
	AllowActionProtectedFile = "protected-file"
	AllowActionAll           = "all"

	// Default and maximum TTL bounds for single-use escape-hatch tokens.
	DefaultAllowOnceTTL = 10 * time.Minute
	MaxAllowOnceTTL     = 60 * time.Minute
)

var (
	// ValidAllowActions lists all supported single-use escape-hatch actions in canonical order.
	ValidAllowActions = []string{
		AllowActionLeadEdit,
		AllowActionGitMutate,
		AllowActionProtectedFile,
		AllowActionAll,
	}

	validAllowActionSet = map[string]bool{
		AllowActionLeadEdit:      true,
		AllowActionGitMutate:     true,
		AllowActionProtectedFile: true,
		AllowActionAll:           true,
	}
)

// AllowOnceToken is the persisted external single-use, time-bounded escape-hatch
// token stored at `<storeDir>/allow_once.json`.
type AllowOnceToken struct {
	SchemaVersion int    `json:"schema_version"`
	Action        string `json:"action"`
	Reason        string `json:"reason"`
	CreatedAt     string `json:"created_at"`
	ExpiresAt     string `json:"expires_at"`
}

// RedactedCopy returns a non-mutating copy of AllowOnceToken with
// defense-in-depth secret redaction applied to every string field.
func (t *AllowOnceToken) RedactedCopy() AllowOnceToken {
	if t == nil {
		return AllowOnceToken{}
	}
	return AllowOnceToken{
		SchemaVersion: t.SchemaVersion,
		Action:        prescreens.RedactSecretsInText(t.Action),
		Reason:        prescreens.RedactSecretsInText(t.Reason),
		CreatedAt:     prescreens.RedactSecretsInText(t.CreatedAt),
		ExpiresAt:     prescreens.RedactSecretsInText(t.ExpiresAt),
	}
}

// MarshalJSON serializes AllowOnceToken using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (t AllowOnceToken) MarshalJSON() ([]byte, error) {
	type allowOnceTokenAlias AllowOnceToken
	return prescreens.MarshalJSONNoEscape(allowOnceTokenAlias(t.RedactedCopy()))
}

// AllowOnceOptions configures GrantAllowOnce and ConsumeAllowOnce.
type AllowOnceOptions struct {
	Action   string            `json:"action,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	TTL      time.Duration     `json:"ttl,omitempty"`
	HomeDir  string            `json:"home_dir,omitempty"`
	Config   *config.Config    `json:"-"`
	Env      map[string]string `json:"-"`
	Platform string            `json:"-"`
	Now      func() time.Time  `json:"-"`
}

// RedactedCopy returns a non-mutating copy of AllowOnceOptions with
// defense-in-depth secret redaction applied to all serialized string fields.
func (o *AllowOnceOptions) RedactedCopy() AllowOnceOptions {
	if o == nil {
		return AllowOnceOptions{}
	}
	return AllowOnceOptions{
		Action:   prescreens.RedactSecretsInText(o.Action),
		Reason:   prescreens.RedactSecretsInText(o.Reason),
		TTL:      o.TTL,
		HomeDir:  prescreens.RedactSecretsInText(o.HomeDir),
		Config:   o.Config,
		Env:      o.Env,
		Platform: o.Platform,
		Now:      o.Now,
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
// defense-in-depth secret redaction.
func (r AllowOnceResult) MarshalJSON() ([]byte, error) {
	type allowOnceResultAlias AllowOnceResult
	return prescreens.MarshalJSONNoEscape(allowOnceResultAlias(r.RedactedCopy()))
}

// GrantAllowOnce creates and atomically persists a single-use, time-bounded
// escape-hatch token (`allow_once.json`, 0600) in the external sweep store.
// Rejects config.ModeExcluded fail-closed and requires a non-empty Reason,
// valid Action, and valid TTL (0 defaults to 10m; must be > 0 and <= 60m).
func GrantAllowOnce(ctx context.Context, repoRoot string, opts AllowOnceOptions) (*AllowOnceResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	cfg, err := loadEffectiveConfig(ctx, repoRoot, opts.Config, resolveOpts)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}

	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		return nil, newReceiptError("allow-once reason must be non-empty")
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

	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return nil, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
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
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &AllowOnceResult{
			OK:       true,
			Mode:     config.ModeExcluded,
			Consumed: false,
		}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	cfg, err := loadEffectiveConfig(ctx, repoRoot, opts.Config, resolveOpts)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeExcluded {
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

	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return nil, err
	}
	expectedPath := filepath.Join(loc.storeDir, allowOnceFileName)

	sweepsRoot, sweepsAbs, err := fsutil.OpenVerifiedSegmentsInRoot(
		loc.stateBase,
		[]string{"stewardkit", "repos", loc.repoID, "sweeps"},
	)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &AllowOnceResult{
				OK:        true,
				Mode:      cfg.Mode,
				Consumed:  false,
				TokenPath: expectedPath,
			}, nil
		}
		return nil, wrapReceiptError(
			err,
			"unable to open sweep receipt store: %s",
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	defer sweepsRoot.Close()

	fullPath := filepath.Join(sweepsAbs, allowOnceFileName)
	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(sweepsRoot, allowOnceFileName, fullPath, maxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return &AllowOnceResult{
				OK:        true,
				Mode:      cfg.Mode,
				Consumed:  false,
				TokenPath: fullPath,
			}, nil
		}
		return nil, wrapReceiptError(
			readErr,
			"unable to read allow-once token %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(readErr.Error()),
		)
	}

	var tok AllowOnceToken
	if jerr := json.Unmarshal([]byte(rawText), &tok); jerr != nil {
		return nil, wrapReceiptError(
			jerr,
			"corrupt allow-once token JSON at %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if tok.SchemaVersion != CurrentSchemaVersion {
		return nil, newReceiptError(
			"unsupported allow-once token schema_version %d at %s",
			tok.SchemaVersion,
			prescreens.RedactSecretsInText(fullPath),
		)
	}
	if !validAllowActionSet[tok.Action] {
		return nil, newReceiptError(
			"corrupt allow-once token action %q at %s",
			prescreens.RedactSecretsInText(tok.Action),
			prescreens.RedactSecretsInText(fullPath),
		)
	}

	expiresAt, perr := time.Parse(time.RFC3339, strings.TrimSpace(tok.ExpiresAt))
	if perr != nil {
		return nil, wrapReceiptError(
			perr,
			"corrupt allow-once token expires_at %q at %s",
			prescreens.RedactSecretsInText(tok.ExpiresAt),
			prescreens.RedactSecretsInText(fullPath),
		)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if !nowFn().UTC().Before(expiresAt) {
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

	if tok.Action != AllowActionAll && tok.Action != cleanAction {
		return &AllowOnceResult{
			OK:        true,
			Mode:      cfg.Mode,
			Consumed:  false,
			TokenPath: fullPath,
		}, nil
	}

	removed, rmErr := removeRegularFileInOpenRoot(sweepsRoot, allowOnceFileName, fullPath, "allow-once token")
	if rmErr != nil {
		return nil, rmErr
	}
	if !removed {
		return &AllowOnceResult{
			OK:        true,
			Mode:      cfg.Mode,
			Consumed:  false,
			TokenPath: fullPath,
		}, nil
	}

	return &AllowOnceResult{
		OK:        true,
		Mode:      cfg.Mode,
		Consumed:  true,
		TokenPath: fullPath,
		Token:     &tok,
	}, nil
}
