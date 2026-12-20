package hooks

import (
	"context"
	"fmt"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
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
	b.WriteString("4. **Post-compaction re-read:** Re-read `steward-orchestrate` and `steward-sweep` before continuing work or starting a new branch.\n")
	b.WriteString("5. **Mandatory specialist binding on ALL delegated subagents:** Every delegated subagent — including built-in read-only `research`/`Explore`/`Plan` subagents — MUST bind a matched specialist `SKILL.md` (via `stewardkit skills match` pre-diff) and cite `Loaded skill: <name> (<path>) [tailored]`.\n\n")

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

	baseSHA, err := gitutil.ResolveCommitRef(ctx, gitTop, effectiveBase)
	if err != nil {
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

	_, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, resolvedRepo)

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

	effectiveRepoRoot := repoRoot
	if opts.Config == nil && strings.TrimSpace(repoRoot) != "" {
		if found, ferr := config.FindRepoRoot(repoRoot); ferr == nil && found != "" {
			effectiveRepoRoot = found
		}
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, excluded, err := prepareHookConfig(ctx, effectiveRepoRoot, opts.Config, resolveOpts, false)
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

	resolvedRepo, err := resolveHookRepoRoot(effectiveRepoRoot)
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

	resolvedTop, _ := gitutil.ResolveRepoSubpath(gitTop, resolvedRepo)
	storeRepo := resolvedRepo
	if cfg.Mode == config.ModeGlobal && resolvedTop != "" {
		storeRepo = resolvedTop
	}

	freezeActive := false
	if fRes, ferr := sweepreceipt.ReadFreezeState(ctx, storeRepo, sweepreceipt.FreezeOptions{
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); ferr == nil && fRes != nil {
		freezeActive = fRes.Active
	}

	receiptStatus := ReceiptStatusMissing
	if preGit := buildCompactPreResolvedGit(ctx, storeRepo, gitTop, fullSHA, opts.BaseRef, cfg); preGit != nil {
		if vRes, verr := sweepreceipt.VerifyReceipt(ctx, storeRepo, sweepreceipt.VerifyOptions{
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
			if listRes, lerr := findings.ListFindings(ctx, storeRepo, listOpts); lerr == nil && listRes != nil {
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

// FormatCompactReminderOutput serializes a CompactReminderOutput into the target
// harness wire protocol across all 13 hook-capable formats with secret redaction
// and SetEscapeHTML(false).
func FormatCompactReminderOutput(out CompactReminderOutput, format string) ([]byte, error) {
	norm, err := NormalizeHookFormat(format)
	if err != nil {
		return nil, err
	}
	if norm == "" {
		norm = HookFormatClaude
	}
	red := out.RedactedCopy()
	msg := strings.TrimSpace(red.ReminderMarkdown)

	switch norm {
	case HookFormatAntigravity:
		return FormatAntigravityCompactOutput(&red)

	case HookFormatGemini:
		if red.Mode == config.ModeExcluded || msg == "" {
			return []byte("{}"), nil
		}
		ev := red.Event
		if ev == GuardEventPreCompact {
			ev = "PreCompress"
		} else if ev == "" {
			ev = GuardEventSessionStart
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"systemMessage": msg,
			"hookSpecificOutput": map[string]any{
				"hookEventName":     ev,
				"additionalContext": msg,
			},
		})

	case HookFormatCopilot:
		if red.Mode == config.ModeExcluded || msg == "" {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additionalContext": msg,
		})

	case HookFormatHermes:
		if red.Mode == config.ModeExcluded || msg == "" {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additional_context": msg,
			"system_message":     msg,
		})

	case HookFormatCursor:
		if red.Mode == config.ModeExcluded || msg == "" {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additional_context": msg,
		})

	case HookFormatWindsurf:
		if red.Mode == config.ModeExcluded || msg == "" {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additionalContext": msg,
		})

	case HookFormatCline:
		if red.Mode == config.ModeExcluded || msg == "" {
			return prescreens.MarshalJSONNoEscape(map[string]any{
				"cancel": false,
			})
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"cancel":              false,
			"contextModification": msg,
		})

	default:
		// Claude-compatible formats: claude, codex, junie, qwen, kiro, factory.
		return red.MarshalJSON()
	}
}
