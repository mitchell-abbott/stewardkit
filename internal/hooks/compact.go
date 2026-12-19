package hooks

import (
	"context"
	"fmt"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func resolveRequiredSkillReads(resolvedRepo string) []string {
	candidates := []struct {
		rel  string
		name string
	}{
		{rel: "skills/steward-orchestrate/SKILL.md", name: "steward-orchestrate"},
		{rel: "skills/steward-sweep/SKILL.md", name: "steward-sweep"},
	}
	out := make([]string, 0, len(candidates))
	rootHandle, err := fsutil.OpenVerifiedDirRoot(resolvedRepo)
	if err != nil {
		for _, c := range candidates {
			out = append(out, c.name)
		}
		return out
	}
	defer rootHandle.Close()

	for _, c := range candidates {
		info, lerr := rootHandle.Lstat(c.rel)
		if lerr == nil && !fsutil.IsInfoSymlinkOrJunction(info) && info.Mode().IsRegular() {
			out = append(out, c.rel)
		} else {
			out = append(out, c.name)
		}
	}
	return out
}

func formatCompactReminderMarkdown(res *CompactReminderResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## StewardKit Workflow Reminder (%s)\n\n", res.Event)
	fmt.Fprintf(&b, "- **Mode:** `%s` | **Profile:** `%s` | **Orchestration:** `%s`\n", res.Mode, res.Profile, res.OrchestrationMode)
	fmt.Fprintf(&b, "- **Push Policy:** `%s` | **Delivery Mode:** `%s`\n", res.PushPolicy, res.DeliveryMode)
	if res.Branch != "" || res.HeadSHA != "" {
		branch := res.Branch
		if branch == "" {
			branch = "(detached)"
		}
		sha := res.HeadSHA
		if sha == "" {
			sha = "(unborn)"
		}
		fmt.Fprintf(&b, "- **Git State:** branch `%s` @ `%s`\n", branch, sha)
	}
	freezeLabel := "inactive"
	if res.FreezeActive {
		freezeLabel = "ACTIVE (repo edits & git mutations blocked — run `stewardkit sweep-prep --unfreeze` after sweep completes)"
	}
	fmt.Fprintf(&b, "- **Sweep State:** freeze=%s | receipt=`%s` | open_findings=%d\n\n", freezeLabel, res.ReceiptStatus, res.OpenFindingsCount)

	b.WriteString("### Hard Bans (Always Active — Even After Context Compaction)\n")
	b.WriteString("1. **Lead never edits or mutates git when subagents are active** (`subagents`, or `auto` with subagents): delegate repo edits and git/PR commands to matched specialists.\n")
	b.WriteString("2. **No un-swept post-sweep pushes:** NEVER push any post-sweep code or test edit without a fresh re-sweep (`stewardkit sweep-prep` + clean review passes + `stewardkit sweep-stamp`).\n")
	b.WriteString("3. **Mandatory independent triage & fix verification:** ALWAYS run independent triage (distinct triager agent/hat; skipped in `light`) and Round 2+ pre-commit fix-verification triage.\n")
	b.WriteString("4. **Post-compaction re-read:** Re-read `steward-orchestrate` and `steward-sweep` before continuing work or starting a new branch.\n\n")

	if len(res.RequiredReads) > 0 {
		b.WriteString("### Mandatory Re-Reads\n")
		for _, r := range res.RequiredReads {
			fmt.Fprintf(&b, "- `%s`\n", r)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// BuildCompactReminder assembles a concise post-compaction / session-start
// workflow reminder (Hard Ban #4) containing live repository policy, git state,
// sweep freeze/receipt status, open findings count, and mandatory re-read paths.
// Honors config.ModeExcluded cleanly without disk I/O.
func BuildCompactReminder(
	ctx context.Context,
	repoRoot string,
	opts CompactReminderOptions,
) (*CompactReminderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	event := strings.TrimSpace(opts.Event)
	if event == "" {
		event = GuardEventPreCompact
	}

	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &CompactReminderResult{
			OK:            true,
			Mode:          config.ModeExcluded,
			Event:         event,
			RequiredReads: []string{},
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
		return &CompactReminderResult{
			OK:            true,
			Mode:          config.ModeExcluded,
			Event:         event,
			RequiredReads: []string{},
		}, nil
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, wrapHooksError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return nil, wrapHooksError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	branch := ""
	headSHA := ""
	if gitTop, gerr := gitutil.RepoRoot(ctx, resolvedRepo); gerr == nil {
		branch = currentBranchOrUnborn(ctx, gitTop)
		if fullSHA, serr := gitutil.HeadSHA(ctx, gitTop); serr == nil {
			if len(fullSHA) > 12 {
				headSHA = fullSHA[:12]
			} else {
				headSHA = fullSHA
			}
		}
	}

	freezeActive := false
	if fRes, ferr := sweepreceipt.ReadFreezeState(ctx, resolvedRepo, sweepreceipt.FreezeOptions{
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); ferr == nil && fRes != nil {
		freezeActive = fRes.Active
	}

	receiptStatus := ReceiptStatusMissing
	if vRes, verr := sweepreceipt.VerifyReceipt(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
		BaseRef:  opts.BaseRef,
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); verr == nil && vRes != nil {
		switch {
		case vRes.ZeroChangeExit:
			receiptStatus = ReceiptStatusZeroChange
		case vRes.OK:
			receiptStatus = ReceiptStatusVerified
		case len(vRes.RequiredReviewPasses) > 0 || len(vRes.CompletedPasses) > 0 || len(vRes.MissingPasses) > 0 || len(vRes.FailedPasses) > 0:
			receiptStatus = ReceiptStatusPending
		default:
			receiptStatus = ReceiptStatusMissing
		}
	}

	openFindingsCount := 0
	if strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" {
		if (cfg.Mode == config.ModeProject && cfg.Docs.Findings != "") ||
			(cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "external") {
			if listRes, lerr := findings.ListFindings(ctx, resolvedRepo, findings.ListOptions{
				StatusFilter: "open",
				HomeDir:      opts.HomeDir,
			}); lerr == nil && listRes != nil {
				openFindingsCount = listRes.OpenCount
			}
		}
	}

	requiredReads := resolveRequiredSkillReads(resolvedRepo)

	res := &CompactReminderResult{
		OK:                true,
		Mode:              cfg.Mode,
		Event:             event,
		Profile:           cfg.Profile,
		OrchestrationMode: cfg.OrchestrationMode,
		PushPolicy:        cfg.Git.PushPolicy,
		DeliveryMode:      cfg.Git.DeliveryMode,
		Branch:            branch,
		HeadSHA:           headSHA,
		FreezeActive:      freezeActive,
		ReceiptStatus:     receiptStatus,
		OpenFindingsCount: openFindingsCount,
		RequiredReads:     requiredReads,
	}
	md := formatCompactReminderMarkdown(res)
	res.ReminderMarkdown = md
	res.AdditionalContext = md
	return res, nil
}
