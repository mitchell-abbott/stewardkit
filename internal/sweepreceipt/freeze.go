package sweepreceipt

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	freezeFileName = "active_freeze.json"

	// Canonical FreezeResult.Action values.
	FreezeActionAcquired        = "acquired"
	FreezeActionReleased        = "released"
	FreezeActionAlreadyUnfrozen = "already_unfrozen"
	FreezeActionStatus          = "status"
	FreezeActionExcluded        = "excluded"
)

// FreezeState is the persisted external lockfile payload written while a
// repository's frozen review sweep is active.
type FreezeState struct {
	SchemaVersion     int    `json:"schema_version"`
	RepoRoot          string `json:"repo_root"`
	Branch            string `json:"branch"`
	HeadSHA           string `json:"head_sha"`
	NonExemptTreeHash string `json:"non_exempt_tree_hash"`
	FrozenAt          string `json:"frozen_at"`
	Reason            string `json:"reason,omitempty"`
}

// RedactedCopy returns a non-mutating copy of FreezeState with defense-in-depth
// secret redaction applied to every string field.
func (s *FreezeState) RedactedCopy() FreezeState {
	if s == nil {
		return FreezeState{}
	}
	return FreezeState{
		SchemaVersion:     s.SchemaVersion,
		RepoRoot:          prescreens.RedactSecretsInText(s.RepoRoot),
		Branch:            prescreens.RedactSecretsInText(s.Branch),
		HeadSHA:           prescreens.RedactSecretsInText(s.HeadSHA),
		NonExemptTreeHash: prescreens.RedactSecretsInText(s.NonExemptTreeHash),
		FrozenAt:          prescreens.RedactSecretsInText(s.FrozenAt),
		Reason:            prescreens.RedactSecretsInText(s.Reason),
	}
}

type freezeStateAlias FreezeState

// MarshalJSON serializes FreezeState using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (s FreezeState) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(freezeStateAlias(s.RedactedCopy()))
}

// FreezeOptions configures AcquireFreeze, ReleaseFreeze, and ReadFreezeState.
type FreezeOptions struct {
	BaseRef           string            `json:"base_ref,omitempty"`
	Branch            string            `json:"branch,omitempty"`
	HeadSHA           string            `json:"head_sha,omitempty"`
	NonExemptTreeHash string            `json:"non_exempt_tree_hash,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	HomeDir           string            `json:"home_dir,omitempty"`
	Config            *config.Config    `json:"-"`
	Env               map[string]string `json:"-"`
	Platform          string            `json:"-"`
	Now               func() time.Time  `json:"-"`
}

// RedactedCopy returns a non-mutating copy of FreezeOptions with defense-in-depth
// secret redaction applied to all serialized string fields.
func (o *FreezeOptions) RedactedCopy() FreezeOptions {
	if o == nil {
		return FreezeOptions{}
	}
	return FreezeOptions{
		BaseRef:           prescreens.RedactSecretsInText(o.BaseRef),
		Branch:            prescreens.RedactSecretsInText(o.Branch),
		HeadSHA:           prescreens.RedactSecretsInText(o.HeadSHA),
		NonExemptTreeHash: prescreens.RedactSecretsInText(o.NonExemptTreeHash),
		Reason:            prescreens.RedactSecretsInText(o.Reason),
		HomeDir:           prescreens.RedactSecretsInText(o.HomeDir),
		Config:            o.Config,
		Env:               o.Env,
		Platform:          o.Platform,
		Now:               o.Now,
	}
}

// MarshalJSON serializes FreezeOptions using SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (o FreezeOptions) MarshalJSON() ([]byte, error) {
	type freezeOptionsAlias FreezeOptions
	return prescreens.MarshalJSONNoEscape(freezeOptionsAlias(o.RedactedCopy()))
}

// FreezeResult is the structured result returned by AcquireFreeze,
// ReleaseFreeze, and ReadFreezeState.
type FreezeResult struct {
	OK         bool         `json:"ok"`
	Mode       string       `json:"mode"`
	Active     bool         `json:"active"`
	Action     string       `json:"action"`
	FreezePath string       `json:"freeze_path,omitempty"`
	State      *FreezeState `json:"state,omitempty"`
}

// RedactedCopy returns a deep, non-mutating copy of FreezeResult with
// defense-in-depth secret redaction across all string fields.
func (r *FreezeResult) RedactedCopy() FreezeResult {
	if r == nil {
		return FreezeResult{}
	}
	var stateOut *FreezeState
	if r.State != nil {
		st := r.State.RedactedCopy()
		stateOut = &st
	}
	return FreezeResult{
		OK:         r.OK,
		Mode:       prescreens.RedactSecretsInText(r.Mode),
		Active:     r.Active,
		Action:     prescreens.RedactSecretsInText(r.Action),
		FreezePath: prescreens.RedactSecretsInText(r.FreezePath),
		State:      stateOut,
	}
}

// MarshalJSON serializes FreezeResult using SetEscapeHTML(false) and
// single-pass defense-in-depth secret redaction.
func (r FreezeResult) MarshalJSON() ([]byte, error) {
	rc := r.RedactedCopy()
	var state *freezeStateAlias
	if rc.State != nil {
		st := freezeStateAlias(*rc.State)
		state = &st
	}
	wire := struct {
		OK         bool              `json:"ok"`
		Mode       string            `json:"mode"`
		Active     bool              `json:"active"`
		Action     string            `json:"action"`
		FreezePath string            `json:"freeze_path,omitempty"`
		State      *freezeStateAlias `json:"state,omitempty"`
	}{
		OK:         rc.OK,
		Mode:       rc.Mode,
		Active:     rc.Active,
		Action:     rc.Action,
		FreezePath: rc.FreezePath,
		State:      state,
	}
	return prescreens.MarshalJSONNoEscape(wire)
}

// AcquireFreeze computes live branch/HEAD/non_exempt_tree_hash state (or uses
// validated caller-supplied pre-resolved HeadSHA, NonExemptTreeHash, and Branch
// with zero git subprocesses) and atomically writes the external freeze lockfile
// (`active_freeze.json`) inside the zero-footprint external sweep store.
// Rejects config.ModeExcluded fail-closed.
func AcquireFreeze(ctx context.Context, repoRoot string, opts FreezeOptions) (*FreezeResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, err := prepareMutatingReceiptConfig(ctx, repoRoot, opts.Config, resolveOpts, opts.HeadSHA != "" || opts.NonExemptTreeHash != "")
	if err != nil {
		return nil, err
	}

	reason := strings.TrimSpace(opts.Reason)
	if utf8.RuneCountInString(reason) > maxReasonRunes {
		return nil, newReceiptError("freeze reason exceeds maximum length of %d characters", maxReasonRunes)
	}

	loc, storeRepo, err := resolveStoreLocationForMode(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	var (
		resolvedHead string
		treeHash     string
		branch       string
	)
	if opts.HeadSHA != "" || opts.NonExemptTreeHash != "" {
		resolvedHead = strings.TrimSpace(opts.HeadSHA)
		if !oidHexRE.MatchString(resolvedHead) {
			return nil, newReceiptError("invalid pre-resolved head_sha OID %q", prescreens.RedactSecretsInText(resolvedHead))
		}
		treeHash = strings.TrimSpace(opts.NonExemptTreeHash)
		if err := validateTreeHash(treeHash); err != nil {
			return nil, err
		}
		branch = strings.TrimSpace(opts.Branch)
		if branch != "" {
			if err := gitutil.ValidateGitRef(branch); err != nil {
				return nil, wrapReceiptError(err, "invalid pre-resolved branch: %s", prescreens.RedactSecretsInText(err.Error()))
			}
		}
	} else {
		_, resolvedHead, treeHash, _, err = computeLiveGitHash(ctx, storeRepo, opts.BaseRef, "", cfg)
		if err != nil {
			return nil, err
		}
		branch, err = gitutil.CurrentBranch(ctx, storeRepo)
		if err != nil {
			return nil, wrapReceiptError(err, "unable to determine current branch: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	state := &FreezeState{
		SchemaVersion:     CurrentSchemaVersion,
		RepoRoot:          storeRepo,
		Branch:            branch,
		HeadSHA:           resolvedHead,
		NonExemptTreeHash: treeHash,
		FrozenAt:          nowFn().UTC().Format(time.RFC3339),
		Reason:            reason,
	}

	freezePath, err := writeJSONToStore(loc, freezeFileName, "sweep freeze lockfile", state)
	if err != nil {
		return nil, err
	}
	return &FreezeResult{
		OK:         true,
		Mode:       cfg.Mode,
		Active:     true,
		Action:     FreezeActionAcquired,
		FreezePath: freezePath,
		State:      state,
	}, nil
}

// ReleaseFreeze removes the external freeze lockfile (`active_freeze.json`)
// inside the verified os.Root external sweep store. Rejects config.ModeExcluded
// fail-closed.
func ReleaseFreeze(ctx context.Context, repoRoot string, opts FreezeOptions) (*FreezeResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	_, cfg, err := prepareMutatingReceiptConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	freezePath, removed, err := removeRegularFileFromStore(loc, freezeFileName, "sweep freeze lockfile")
	if err != nil {
		return nil, err
	}
	action := FreezeActionAlreadyUnfrozen
	if removed {
		action = FreezeActionReleased
	}
	return &FreezeResult{
		OK:         true,
		Mode:       cfg.Mode,
		Active:     false,
		Action:     action,
		FreezePath: freezePath,
	}, nil
}

// ReadFreezeState reads and validates the external freeze lockfile
// (`active_freeze.json`) if present. Honors config.ModeExcluded zero-footprint
// exclusion by returning Action="excluded", Active=false without disk I/O.
func ReadFreezeState(ctx context.Context, repoRoot string, opts FreezeOptions) (*FreezeResult, error) {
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
		return &FreezeResult{
			OK:     true,
			Mode:   config.ModeExcluded,
			Active: false,
			Action: FreezeActionExcluded,
		}, nil
	}

	loc, _, err := resolveStoreLocationForMode(repoRoot, cfg.Mode, resolveOpts)
	if err != nil {
		return nil, err
	}

	rawText, fullPath, found, err := readFileFromStore(loc, freezeFileName, "sweep freeze lockfile")
	if err != nil {
		return nil, err
	}
	if !found {
		return &FreezeResult{
			OK:         true,
			Mode:       cfg.Mode,
			Active:     false,
			Action:     FreezeActionStatus,
			FreezePath: fullPath,
		}, nil
	}

	var st FreezeState
	if jerr := json.Unmarshal([]byte(rawText), &st); jerr != nil {
		return nil, wrapReceiptError(
			jerr,
			"corrupt sweep freeze lockfile JSON at %s: %s",
			prescreens.RedactSecretsInText(fullPath),
			prescreens.RedactSecretsInText(jerr.Error()),
		)
	}
	if st.SchemaVersion != CurrentSchemaVersion {
		return nil, newReceiptError(
			"unsupported sweep freeze lockfile schema_version %d at %s",
			st.SchemaVersion,
			prescreens.RedactSecretsInText(fullPath),
		)
	}
	if st.NonExemptTreeHash != "" {
		if err := validateTreeHash(st.NonExemptTreeHash); err != nil {
			return nil, err
		}
	}

	return &FreezeResult{
		OK:         true,
		Mode:       cfg.Mode,
		Active:     true,
		Action:     FreezeActionStatus,
		FreezePath: fullPath,
		State:      &st,
	}, nil
}
