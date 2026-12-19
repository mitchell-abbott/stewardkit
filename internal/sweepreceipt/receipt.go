package sweepreceipt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func normalizeRequiredPasses(passes []string, zeroChangeExit bool) ([]string, error) {
	if zeroChangeExit {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(passes))
	out := make([]string, 0, len(passes))
	for _, raw := range passes {
		p := strings.TrimSpace(raw)
		if !validPasses[p] {
			return nil, newReceiptError(
				"invalid review pass %q (expected one of %s)",
				prescreens.RedactSecretsInText(raw),
				strings.Join(canonicalPassOrder, ", "),
			)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func parseSeverityTally(raw string) (c, h, m, l int, ok bool) {
	if !severityTallyRE.MatchString(raw) {
		return 0, 0, 0, 0, false
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 4 {
		return 0, 0, 0, 0, false
	}
	vals := make([]int, 4)
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return 0, 0, 0, 0, false
		}
		vals[i] = n
	}
	return vals[0], vals[1], vals[2], vals[3], true
}

func hasNonZeroSeverityTally(raw string) (badFormat bool, nonZero bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, false
	}
	c, h, m, l, ok := parseSeverityTally(trimmed)
	if !ok {
		return true, false
	}
	return false, (c != 0 || h != 0 || m != 0 || l != 0)
}

func stampIsClean(s PassStamp) bool {
	if s.Findings != 0 {
		return false
	}
	badFmt, nonZero := hasNonZeroSeverityTally(s.SeverityTally)
	return !badFmt && !nonZero
}

func loadEffectiveConfig(ctx context.Context, repoRoot string, provided *config.Config, resolveOpts config.ResolveOptions) (*config.Config, error) {
	if provided != nil {
		return provided, nil
	}
	cfg, err := config.Load(ctx, repoRoot, config.LoadOptions{
		HomeDir:  resolveOpts.HomeDir,
		Env:      resolveOpts.Env,
		Platform: resolveOpts.Platform,
	})
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// RecordPendingReceipt writes or updates `<storeDir>/<treeHash>.json` atomically
// inside the external sweep receipt store, preserving any existing valid stamps
// when a receipt for the exact same NonExemptTreeHash already exists.
func RecordPendingReceipt(
	repoRoot, baseRef, headSHA, treeHash string,
	zeroChangeExit bool,
	requiredPasses []string,
	cfg *config.Config,
	resolveOpts config.ResolveOptions,
) (string, error) {
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := validateTreeHash(treeHash); err != nil {
		return "", err
	}
	baseRef = strings.TrimSpace(baseRef)
	if baseRef != "" {
		if err := gitutil.ValidateGitRef(baseRef); err != nil {
			return "", wrapReceiptError(err, "invalid base_ref: %v", err)
		}
	}
	headSHA = strings.TrimSpace(headSHA)
	if headSHA != "" {
		if err := gitutil.ValidateGitRef(headSHA); err != nil {
			return "", wrapReceiptError(err, "invalid head_sha: %v", err)
		}
	}
	cleanRequired, err := normalizeRequiredPasses(requiredPasses, zeroChangeExit)
	if err != nil {
		return "", err
	}

	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return "", err
	}

	existing, _, found, err := readReceiptFromStore(loc, treeHash)
	if err != nil {
		return "", err
	}

	profile := ""
	orchMode := ""
	if cfg != nil {
		profile = cfg.Profile
		orchMode = cfg.OrchestrationMode
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	var rec *SweepReceipt
	if found && existing != nil && existing.NonExemptTreeHash == treeHash {
		rec = existing
		rec.RepoID = loc.repoID
		if baseRef != "" {
			rec.BaseRef = baseRef
		}
		if headSHA != "" {
			rec.HeadSHA = headSHA
		}
		if profile != "" {
			rec.Profile = profile
		}
		if orchMode != "" {
			rec.OrchestrationMode = orchMode
		}
		rec.RequiredReviewPasses = cleanRequired
		if rec.Stamps == nil {
			rec.Stamps = []PassStamp{}
		}
		rec.UpdatedAt = nowStr
	} else {
		rec = &SweepReceipt{
			SchemaVersion:        CurrentSchemaVersion,
			RepoID:               loc.repoID,
			BaseRef:              baseRef,
			HeadSHA:              headSHA,
			NonExemptTreeHash:    treeHash,
			Profile:              profile,
			OrchestrationMode:    orchMode,
			RequiredReviewPasses: cleanRequired,
			Stamps:               []PassStamp{},
			UpdatedAt:            nowStr,
		}
	}

	return writeReceiptToStore(loc, treeHash, rec)
}

// StampPass records or updates a review, audit, triage, or fix-verify pass
// stamp against the live non-exempt diff hash for repoRoot.
func StampPass(ctx context.Context, repoRoot string, opts StampOptions) (*StampResult, error) {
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

	pass := strings.TrimSpace(opts.Pass)
	if !validPasses[pass] {
		return nil, newReceiptError(
			"invalid pass %q (must be one of %s)",
			prescreens.RedactSecretsInText(opts.Pass),
			strings.Join(canonicalPassOrder, ", "),
		)
	}
	if opts.Findings < 0 {
		return nil, newReceiptError("findings count must be >= 0 (got %d)", opts.Findings)
	}
	tally := strings.TrimSpace(opts.SeverityTally)
	if tally != "" {
		if _, _, _, _, ok := parseSeverityTally(tally); !ok {
			return nil, newReceiptError(
				"invalid severity_tally %q (expected C/H/M/L non-negative integers like 0/0/0/0)",
				prescreens.RedactSecretsInText(tally),
			)
		}
	}

	resolvedBase, resolvedHead, treeHash, _, err := computeLiveGitHash(ctx, repoRoot, opts.BaseRef, "", cfg)
	if err != nil {
		return nil, err
	}

	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return nil, err
	}

	rec, _, found, err := readReceiptFromStore(loc, treeHash)
	if err != nil {
		return nil, err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	if !found {
		if opts.PreCommit && pass == PassFixVerify {
			rec = &SweepReceipt{
				SchemaVersion:        CurrentSchemaVersion,
				RepoID:               loc.repoID,
				BaseRef:              resolvedBase,
				HeadSHA:              resolvedHead,
				NonExemptTreeHash:    treeHash,
				Profile:              cfg.Profile,
				OrchestrationMode:    cfg.OrchestrationMode,
				RequiredReviewPasses: []string{},
				Stamps:               []PassStamp{},
				UpdatedAt:            nowStr,
			}
		} else {
			return nil, newReceiptError(
				"no pending sweep receipt found for current non-exempt diff (%s); run 'stewardkit sweep-prep' first",
				treeHash[:12],
			)
		}
	}

	newStamp := PassStamp{
		Pass:          pass,
		AgentID:       strings.TrimSpace(opts.AgentID),
		LoadedSkill:   strings.TrimSpace(opts.LoadedSkill),
		Findings:      opts.Findings,
		SeverityTally: tally,
		PreCommit:     opts.PreCommit,
		StampedAt:     nowStr,
	}

	replaced := false
	for i := range rec.Stamps {
		if rec.Stamps[i].Pass == pass {
			rec.Stamps[i] = newStamp
			replaced = true
			break
		}
	}
	if !replaced {
		rec.Stamps = append(rec.Stamps, newStamp)
	}
	rec.HeadSHA = resolvedHead
	if rec.BaseRef == "" {
		rec.BaseRef = resolvedBase
	}
	rec.UpdatedAt = nowStr

	receiptPath, err := writeReceiptToStore(loc, treeHash, rec)
	if err != nil {
		return nil, err
	}

	stampsByPass := make(map[string]PassStamp, len(rec.Stamps))
	for _, s := range rec.Stamps {
		stampsByPass[s.Pass] = s
	}

	completed := make([]string, 0, len(rec.RequiredReviewPasses)+1)
	missing := make([]string, 0, len(rec.RequiredReviewPasses))
	reqSet := make(map[string]bool, len(rec.RequiredReviewPasses))
	for _, reqPass := range rec.RequiredReviewPasses {
		reqSet[reqPass] = true
		if st, ok := stampsByPass[reqPass]; ok && stampIsClean(st) {
			completed = append(completed, reqPass)
		} else {
			missing = append(missing, reqPass)
		}
	}
	if !reqSet[pass] && stampIsClean(newStamp) {
		completed = append(completed, pass)
	}

	return &StampResult{
		OK:                   true,
		Mode:                 cfg.Mode,
		Pass:                 pass,
		HeadSHA:              resolvedHead,
		NonExemptTreeHash:    treeHash,
		ReceiptPath:          receiptPath,
		RequiredReviewPasses: slices.Clone(rec.RequiredReviewPasses),
		CompletedPasses:      completed,
		MissingPasses:        missing,
	}, nil
}

// VerifyReceipt validates that the live non-exempt diff hash for repoRoot has
// a valid external sweep receipt with every required review pass stamped clean
// (0 findings, zero non-zero severity counts) and Hard Ban #3 satisfied.
func VerifyReceipt(ctx context.Context, repoRoot string, opts VerifyOptions) (*VerifyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &VerifyResult{
			OK:                   true,
			Mode:                 config.ModeExcluded,
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
			FailedPasses:         []string{},
			Issues:               []string{},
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
		return &VerifyResult{
			OK:                   true,
			Mode:                 config.ModeExcluded,
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
			FailedPasses:         []string{},
			Issues:               []string{},
		}, nil
	}

	var (
		resolvedBase   string
		resolvedHead   string
		treeHash       string
		zeroChangeExit bool
	)
	if opts.PreResolvedGit != nil {
		resolvedBase, resolvedHead, treeHash, zeroChangeExit, err = computePreResolvedGitHash(ctx, opts.PreResolvedGit, opts.BaseRef, cfg)
	} else {
		resolvedBase, resolvedHead, treeHash, zeroChangeExit, err = computeLiveGitHash(ctx, repoRoot, opts.BaseRef, opts.HeadRef, cfg)
	}
	if err != nil {
		if errors.Is(err, gitutil.ErrNotGitRepo) && cfg.Mode == config.ModeGlobal {
			return &VerifyResult{
				OK:                   true,
				Mode:                 config.ModeGlobal,
				ZeroChangeExit:       true,
				RequiredReviewPasses: []string{},
				CompletedPasses:      []string{},
				MissingPasses:        []string{},
				FailedPasses:         []string{},
				Issues:               []string{},
			}, nil
		}
		return nil, err
	}

	if zeroChangeExit {
		return &VerifyResult{
			OK:                   true,
			Mode:                 cfg.Mode,
			BaseRef:              resolvedBase,
			HeadSHA:              resolvedHead,
			NonExemptTreeHash:    treeHash,
			ZeroChangeExit:       true,
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
			FailedPasses:         []string{},
			Issues:               []string{},
		}, nil
	}

	loc, err := resolveStoreLocation(repoRoot, resolveOpts)
	if err != nil {
		return nil, err
	}

	rec, receiptPath, found, err := readReceiptFromStore(loc, treeHash)
	if err != nil {
		return nil, err
	}
	if !found {
		return &VerifyResult{
			OK:                   false,
			Mode:                 cfg.Mode,
			BaseRef:              resolvedBase,
			HeadSHA:              resolvedHead,
			NonExemptTreeHash:    treeHash,
			ZeroChangeExit:       false,
			ReceiptPath:          receiptPath,
			RequiredReviewPasses: []string{},
			CompletedPasses:      []string{},
			MissingPasses:        []string{},
			FailedPasses:         []string{},
			Issues: []string{
				fmt.Sprintf(
					"no sweep receipt found for current non-exempt diff (%s); run 'stewardkit sweep-prep' and stamp all required review passes via 'stewardkit sweep-stamp'",
					treeHash[:12],
				),
			},
		}, nil
	}

	issues := []string{}
	required := slices.Clone(rec.RequiredReviewPasses)
	if len(required) == 0 {
		issues = append(issues, "sweep receipt has no required review passes; run 'stewardkit sweep-prep' and stamp all required passes via 'stewardkit sweep-stamp'")
	} else {
		if !slices.Contains(required, PassCodeReview) {
			issues = append(issues, "sweep receipt is missing required 'code-review' pass; re-run 'stewardkit sweep-prep'")
		}
		if strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" && !slices.Contains(required, PassTriage) {
			issues = append(issues, "sweep receipt is missing required 'triage' pass for non-light profile; re-run 'stewardkit sweep-prep'")
		}
	}

	stampsByPass := make(map[string]PassStamp, len(rec.Stamps))
	for _, st := range rec.Stamps {
		if !validPasses[st.Pass] {
			issues = append(issues, fmt.Sprintf("sweep receipt contains unknown pass stamp %q", prescreens.RedactSecretsInText(st.Pass)))
			continue
		}
		stampsByPass[st.Pass] = st
	}

	missingSet := make(map[string]bool)
	failedSet := make(map[string]bool)

	for _, reqPass := range required {
		if !validPasses[reqPass] {
			failedSet[reqPass] = true
			issues = append(issues, fmt.Sprintf("sweep receipt lists unknown required pass %q", prescreens.RedactSecretsInText(reqPass)))
			continue
		}
		st, ok := stampsByPass[reqPass]
		if !ok {
			missingSet[reqPass] = true
			issues = append(issues, fmt.Sprintf("missing required pass %q; complete it and run 'stewardkit sweep-stamp --pass %s'", prescreens.RedactSecretsInText(reqPass), reqPass))
			continue
		}
		if st.Findings != 0 {
			failedSet[reqPass] = true
			issues = append(issues, fmt.Sprintf("required pass %s recorded %d finding(s); fix findings and re-stamp cleanly", reqPass, st.Findings))
		}
		badFmt, nonZero := hasNonZeroSeverityTally(st.SeverityTally)
		if badFmt {
			failedSet[reqPass] = true
			issues = append(issues, fmt.Sprintf("required pass %s has invalid severity_tally %q (expected 0/0/0/0)", reqPass, prescreens.RedactSecretsInText(st.SeverityTally)))
		} else if nonZero {
			failedSet[reqPass] = true
			issues = append(issues, fmt.Sprintf("required pass %s has non-zero severity_tally %q (must be 0/0/0/0)", reqPass, prescreens.RedactSecretsInText(st.SeverityTally)))
		}
	}

	// Hard Ban #3: distinct independent triager required when subagents may be
	// active (orchestration_mode != "single-agent") and profile != "light".
	enforceHardBan3 := strings.ToLower(strings.TrimSpace(cfg.OrchestrationMode)) != "single-agent" &&
		strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" &&
		slices.Contains(required, PassTriage)
	if enforceHardBan3 {
		triageStamp, hasTriage := stampsByPass[PassTriage]
		triageAgent := ""
		if hasTriage {
			triageAgent = strings.TrimSpace(triageStamp.AgentID)
			if triageAgent == "" {
				failedSet[PassTriage] = true
				issues = append(issues, fmt.Sprintf("Hard Ban #3 violation: triage pass requires a non-empty agent_id under orchestration_mode=%s", cfg.OrchestrationMode))
			}
		}
		for _, revPass := range reviewerPasses {
			revStamp, hasRev := stampsByPass[revPass]
			if !hasRev {
				continue
			}
			revAgent := strings.TrimSpace(revStamp.AgentID)
			if revAgent == "" {
				failedSet[revPass] = true
				issues = append(issues, fmt.Sprintf(
					"Hard Ban #3 violation: %s pass requires a non-empty agent_id under orchestration_mode=%s",
					revPass,
					cfg.OrchestrationMode,
				))
				continue
			}
			if hasTriage && triageAgent != "" && revAgent == triageAgent {
				failedSet[PassTriage] = true
				issues = append(issues, fmt.Sprintf(
					"Hard Ban #3 violation: triage agent_id %q must differ from %s reviewer agent_id under orchestration_mode=%s",
					prescreens.RedactSecretsInText(triageAgent),
					revPass,
					cfg.OrchestrationMode,
				))
			}
		}
	}

	completed := make([]string, 0, len(required))
	missing := make([]string, 0, len(missingSet))
	failed := make([]string, 0, len(failedSet))
	for _, reqPass := range required {
		switch {
		case missingSet[reqPass]:
			missing = append(missing, reqPass)
		case failedSet[reqPass]:
			failed = append(failed, reqPass)
		default:
			completed = append(completed, reqPass)
		}
	}

	return &VerifyResult{
		OK:                   len(issues) == 0 && len(missing) == 0 && len(failed) == 0,
		Mode:                 cfg.Mode,
		BaseRef:              resolvedBase,
		HeadSHA:              resolvedHead,
		NonExemptTreeHash:    treeHash,
		ZeroChangeExit:       false,
		ReceiptPath:          receiptPath,
		RequiredReviewPasses: required,
		CompletedPasses:      completed,
		MissingPasses:        missing,
		FailedPasses:         failed,
		Issues:               issues,
	}, nil
}
