package hooks

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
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

// formatMDInlineCode wraps s in a CommonMark §6.1 inline code span using a
// dynamic backtick fence (longest consecutive run of '`' + 1) and single-space
// padding when s starts or ends with a backtick or ASCII space so untrusted
// values (such as git branch names containing backticks) can never break out
// of the code span.
func formatMDInlineCode(s string) string {
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if len(s) > 0 && (s[0] == '`' || s[len(s)-1] == '`' || s[0] == ' ' || s[len(s)-1] == ' ') {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

func formatCompactReminderMarkdown(res *CompactReminderResult) string {
	var b strings.Builder
	safeEvent := skills.SanitizeTerminalText(res.Event)
	safeMode := skills.SanitizeTerminalText(res.Mode)
	safeProfile := skills.SanitizeTerminalText(res.Profile)
	safeOrch := skills.SanitizeTerminalText(res.OrchestrationMode)
	safePush := skills.SanitizeTerminalText(res.PushPolicy)
	safeDelivery := skills.SanitizeTerminalText(res.DeliveryMode)
	safeReceipt := skills.SanitizeTerminalText(res.ReceiptStatus)

	fmt.Fprintf(&b, "## StewardKit Workflow Reminder (%s)\n\n", safeEvent)
	fmt.Fprintf(
		&b,
		"- **Mode:** %s | **Profile:** %s | **Orchestration:** %s\n",
		formatMDInlineCode(safeMode),
		formatMDInlineCode(safeProfile),
		formatMDInlineCode(safeOrch),
	)
	fmt.Fprintf(
		&b,
		"- **Push Policy:** %s | **Delivery Mode:** %s\n",
		formatMDInlineCode(safePush),
		formatMDInlineCode(safeDelivery),
	)
	if res.Branch != "" || res.HeadSHA != "" {
		branch := skills.SanitizeTerminalText(res.Branch)
		if branch == "" {
			branch = "(detached)"
		}
		sha := skills.SanitizeTerminalText(res.HeadSHA)
		if sha == "" {
			sha = "(unborn)"
		}
		fmt.Fprintf(&b, "- **Git State:** branch %s @ %s\n", formatMDInlineCode(branch), formatMDInlineCode(sha))
	}
	freezeLabel := "inactive"
	if res.FreezeActive {
		freezeLabel = "ACTIVE (repo edits & git mutations blocked — run `stewardkit sweep-prep --unfreeze` after sweep completes)"
	}
	fmt.Fprintf(&b, "- **Sweep State:** freeze=%s | receipt=%s | open_findings=%d\n\n", freezeLabel, formatMDInlineCode(safeReceipt), res.OpenFindingsCount)

	b.WriteString("### Hard Bans (Always Active — Even After Context Compaction)\n")
	b.WriteString("1. **Lead never edits or mutates git when subagents are active** (`subagents`, or `auto` with subagents): delegate repo edits and git/PR commands to matched specialists.\n")
	b.WriteString("2. **No un-swept post-sweep pushes:** NEVER push any post-sweep code or test edit without a fresh re-sweep (`stewardkit sweep-prep` + clean review passes + `stewardkit sweep-stamp`).\n")
	b.WriteString("3. **Mandatory independent triage & fix verification:** ALWAYS run independent triage (distinct triager agent/hat; skipped in `light`) and Round 2+ pre-commit fix-verification triage.\n")
	b.WriteString("4. **Post-compaction re-read:** Re-read `steward-orchestrate` and `steward-sweep` before continuing work or starting a new branch.\n\n")

	if len(res.RequiredReads) > 0 {
		b.WriteString("### Mandatory Re-Reads\n")
		for _, r := range res.RequiredReads {
			safeRead := skills.SanitizeTerminalText(r)
			if safeRead == "" {
				continue
			}
			fmt.Fprintf(&b, "- %s\n", formatMDInlineCode(safeRead))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func resolveCompactCommitRef(ctx context.Context, gitToplevel, ref string) string {
	if res, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err == nil {
		sha := strings.TrimSpace(res.Stdout)
		if oidHexRE.MatchString(sha) {
			return sha
		}
	}
	if ctx.Err() != nil {
		return ""
	}
	if !strings.Contains(ref, "/") {
		remoteRef := "refs/remotes/origin/" + ref
		if gitutil.ValidateGitRef(remoteRef) == nil {
			if rRes, rErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", remoteRef+"^{commit}"); rErr == nil {
				sha := strings.TrimSpace(rRes.Stdout)
				if oidHexRE.MatchString(sha) {
					return sha
				}
			}
		}
	}
	return ""
}

func buildCompactPreResolvedGit(
	ctx context.Context,
	resolvedRepo, gitTop, fullSHA, explicitBase string,
	cfg *config.Config,
) *sweepreceipt.PreResolvedGit {
	if gitTop == "" || fullSHA == "" || !oidHexRE.MatchString(fullSHA) {
		return nil
	}
	effectiveBase := strings.TrimSpace(explicitBase)
	if effectiveBase == "" && cfg != nil {
		effectiveBase = strings.TrimSpace(cfg.Git.DefaultBranch)
	}
	if effectiveBase == "" {
		inferred, err := gitutil.InferDefaultBranch(ctx, gitTop)
		if err != nil {
			return nil
		}
		effectiveBase = inferred
	}
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return nil
	}

	baseSHA := resolveCompactCommitRef(ctx, gitTop, effectiveBase)
	if baseSHA == "" {
		return nil
	}

	diffBase := baseSHA
	if mbRes, mbErr := gitutil.RunGit(ctx, gitTop, "merge-base", baseSHA, fullSHA); mbErr == nil {
		if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
			diffBase = mbSHA
		}
	} else if ctx.Err() != nil {
		return nil
	}

	resolvedTop, topErr := fsutil.ResolveDirStrictCycles(gitTop)
	if topErr != nil {
		resolvedTop = filepath.Clean(gitTop)
	}
	repoSubpath := ""
	if rel, relErr := filepath.Rel(resolvedTop, resolvedRepo); relErr == nil && rel != "" && rel != "." &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		repoSubpath = filepath.ToSlash(rel)
	}

	return &sweepreceipt.PreResolvedGit{
		GitToplevel:     gitTop,
		RepoSubpath:     repoSubpath,
		BaseRef:         effectiveBase,
		DiffBase:        diffBase,
		HeadSHA:         fullSHA,
		CaseInsensitive: checkbar.IsGitIgnorecase(ctx, gitTop),
	}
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
	event := skills.SanitizeTerminalText(opts.Event)
	if event == "" {
		event = GuardEventPreCompact
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, excluded, err := prepareHookConfig(ctx, repoRoot, opts.Config, resolveOpts, false)
	if err != nil {
		return nil, err
	}
	if excluded {
		return &CompactReminderResult{
			OK:            true,
			Mode:          config.ModeExcluded,
			Event:         event,
			RequiredReads: []string{},
		}, nil
	}

	resolvedRepo, err := resolveHookRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	gitTop := ""
	branch := ""
	fullSHA := ""
	headSHA := ""
	if top, gerr := gitutil.RepoRoot(ctx, resolvedRepo); gerr == nil {
		gitTop = top
		branch = currentBranchOrUnborn(ctx, gitTop)
		if sha, serr := gitutil.HeadSHA(ctx, gitTop); serr == nil {
			fullSHA = sha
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
	if preGit := buildCompactPreResolvedGit(ctx, resolvedRepo, gitTop, fullSHA, opts.BaseRef, cfg); preGit != nil {
		if vRes, verr := sweepreceipt.VerifyReceipt(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
			BaseRef:        preGit.BaseRef,
			HomeDir:        opts.HomeDir,
			Config:         cfg,
			Env:            opts.Env,
			Platform:       opts.Platform,
			PreResolvedGit: preGit,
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
	}

	openFindingsCount := 0
	if strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" {
		if (cfg.Mode == config.ModeProject && cfg.Docs.Findings != "") ||
			(cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "external") {
			listOpts := findings.ListOptions{
				StatusFilter: "open",
				HomeDir:      opts.HomeDir,
			}
			if branch != "" {
				b := branch
				listOpts.Branch = &b
			}
			if listRes, lerr := findings.ListFindings(ctx, resolvedRepo, listOpts); lerr == nil && listRes != nil {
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
	if md != "" {
		res.HookSpecificOutput = &ClaudeHookSpecificOutput{
			HookEventName:     event,
			AdditionalContext: md,
		}
	}
	return res, nil
}
