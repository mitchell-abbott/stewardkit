package hooks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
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

func collectCompactUserConfigWarnings(cfg *config.Config, opts CompactReminderOptions) []string {
	var out []string
	hasUserConfigDiag := false
	if cfg != nil {
		for _, w := range cfg.ConfigWarnings {
			lower := strings.ToLower(w)
			if strings.Contains(lower, "user_config_masked") || strings.Contains(lower, "user_config_inaccessible") {
				if !slices.Contains(out, w) {
					out = append(out, w)
				}
				hasUserConfigDiag = true
			}
		}
	}
	hasLoadedUserConfig := cfg != nil && strings.TrimSpace(cfg.UserConfigPath) != ""
	if !hasLoadedUserConfig && !hasUserConfigDiag {
		if w := config.DetectMaskedUserConfigWarning(config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		}); w != "" && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

var leadStopEventNames = map[string]bool{
	"Stop":                  true,
	"stop":                  true,
	"agentStop":             true,
	"post_cascade_response": true,
}

// IsLeadStopCapableFormat reports whether the harness wire format has a
// lead-level Stop lifecycle event in HarnessHookRegistry() (explicitly excluding
// subagent-only stop events such as subagentStop / subagent_stop).
func IsLeadStopCapableFormat(format string) bool {
	norm := strings.ToLower(strings.TrimSpace(format))
	if norm == "" {
		return false
	}
	for _, capEntry := range HarnessHookRegistry() {
		if capEntry.Status != HarnessHookSupported {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(capEntry.WireFormat), norm) {
			continue
		}
		for _, ev := range capEntry.Events {
			if leadStopEventNames[ev] {
				return true
			}
		}
	}
	return false
}

// syncCoordinatorAckLatch persists the external coordinator pause-and-verify
// latch (sweepreceipt.WriteCoordinatorAckPending) whenever pause-and-verify is
// required under the active profile on SessionStart or PreCompact for a lead
// session on a Stop-capable harness under coordinator_model_routing = "advisory".
func syncCoordinatorAckLatch(
	_ context.Context,
	storeRepo string,
	hasGitRepo bool,
	cfg *config.Config,
	opts CompactReminderOptions,
	event string,
	coordRec skills.CoordinatorRecommendation,
) {
	if cfg == nil || cfg.Mode == config.ModeExcluded || !hasGitRepo || strings.TrimSpace(storeRepo) == "" {
		return
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Specialists.CoordinatorModelRouting), "advisory") {
		return
	}
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if !IsLeadStopCapableFormat(format) {
		return
	}
	if strings.TrimSpace(opts.AgentType) != "" {
		return
	}
	if format == HookFormatAntigravity && isAntigravityNonLeadWorker(opts.Env, opts.ConversationID, false) {
		return
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.Profile))
	switch profile {
	case "light":
		return
	case "standard":
		if !strings.EqualFold(strings.TrimSpace(coordRec.Phase), "escalated") {
			return
		}
	default:
		// strict (and any non-light/non-standard profile): always require pause-and-verify on Turn 0 / compaction / escalation.
	}
	sessionID := strings.TrimSpace(opts.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(opts.ConversationID)
	}
	_ = sweepreceipt.WriteCoordinatorAckPending(
		storeRepo,
		cfg.Mode,
		sweepreceipt.CoordinatorAckPending{
			SessionID: sessionID,
			Format:    format,
			Event:     event,
			Phase:     coordRec.Phase,
			Tier:      coordRec.Tier,
			Effort:    coordRec.Effort,
			Reason:    coordRec.Reason,
		},
		config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		},
	)
}

func formatCompactReminderMarkdown(res *CompactReminderResult, userConfigWarnings []string) string {
	return formatCompactReminderMarkdownWithSpecWarning(res, userConfigWarnings, "", nil)
}

func formatCompactReminderMarkdownWithSpecWarning(res *CompactReminderResult, userConfigWarnings []string, archSpecWarning string, coordBinding *skills.DomainSkillMatch) string {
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
		mdutil.FormatInlineCode(safeMode),
		mdutil.FormatInlineCode(safeProfile),
		mdutil.FormatInlineCode(safeOrch),
	)
	fmt.Fprintf(
		&b,
		"- **Push Policy:** %s | **Delivery Mode:** %s\n",
		mdutil.FormatInlineCode(safePush),
		mdutil.FormatInlineCode(safeDelivery),
	)
	if res.Branch != "" || res.HeadSHA != "" {
		branch := skills.SanitizeTerminalText(res.Branch)
		if branch == "" || branch == "HEAD" {
			branch = "(detached)"
		}
		sha := skills.SanitizeTerminalText(res.HeadSHA)
		if sha == "" {
			sha = "(unborn)"
		}
		fmt.Fprintf(&b, "- **Git State:** branch %s @ %s\n", mdutil.FormatInlineCode(branch), mdutil.FormatInlineCode(sha))
	}
	freezeLabel := "inactive"
	if res.FreezeActive {
		freezeLabel = "ACTIVE (repo edits & git mutations blocked — run `stewardkit sweep-prep --unfreeze` after sweep completes)"
	}
	fmt.Fprintf(&b, "- **Sweep State:** freeze=%s | receipt=%s | open_findings=%d\n", freezeLabel, mdutil.FormatInlineCode(safeReceipt), res.OpenFindingsCount)

	safeArchHandoff := sanitizeCompactSpecInline(res.ArchitectHandoff)
	if res.ArchitectSpec != nil && res.ArchitectSpec.Present {
		safeSpecPath := sanitizeCompactSpecInline(res.ArchitectSpec.Path)
		safeUpdatedAt := sanitizeCompactSpecInline(res.ArchitectSpec.UpdatedAt)
		revLabel := fmt.Sprintf("v%d", res.ArchitectSpec.Revision)
		var metaParts []string
		metaParts = append(metaParts, mdutil.FormatInlineCode(revLabel))
		if safeUpdatedAt != "" {
			metaParts = append(metaParts, "updated "+mdutil.FormatInlineCode(safeUpdatedAt))
		}
		metaParts = append(metaParts, fmt.Sprintf("owner_checkin_required=%t", res.ArchitectSpec.OwnerCheckinRequired))
		if safeArchHandoff != "" {
			fmt.Fprintf(
				&b,
				"- **Architect Handoff:** %s | **Architect Spec:** %s (%s)\n",
				mdutil.FormatInlineCode(safeArchHandoff),
				mdutil.FormatInlineCode(safeSpecPath),
				strings.Join(metaParts, ", "),
			)
		} else {
			fmt.Fprintf(
				&b,
				"- **Architect Spec:** %s (%s)\n",
				mdutil.FormatInlineCode(safeSpecPath),
				strings.Join(metaParts, ", "),
			)
		}
	} else if safeArchHandoff != "" {
		if res.ArchitectSpec != nil && !strings.EqualFold(safeArchHandoff, "off") {
			fmt.Fprintf(
				&b,
				"- **Architect Handoff:** %s | **Architect Spec:** none (run `stewardkit spec save --file <scratchpad>` for multi-file/feature work)\n",
				mdutil.FormatInlineCode(safeArchHandoff),
			)
		} else {
			fmt.Fprintf(&b, "- **Architect Handoff:** %s\n", mdutil.FormatInlineCode(safeArchHandoff))
		}
	}
	if safeSpecWarn := sanitizeCompactSpecInline(archSpecWarning); safeSpecWarn != "" {
		fmt.Fprintf(&b, "- **WARNING (Architect Spec):** %s\n", safeSpecWarn)
	}
	b.WriteString("\n")

	b.WriteString("### Hard Bans (Always Active — Even After Context Compaction)\n")
	b.WriteString("1. **Lead never edits or mutates git when subagents are active** (`subagents`, or `auto` with subagents): delegate repo edits and git/PR commands to matched specialists.\n")
	b.WriteString("2. **No un-swept post-sweep pushes:** NEVER push any post-sweep code or test edit without a fresh re-sweep (`stewardkit sweep-prep` + clean review passes + `stewardkit sweep-stamp`).\n")
	b.WriteString("3. **Mandatory independent triage & fix verification:** ALWAYS run independent triage (distinct triager agent/hat; skipped in `light`) and Round 2+ pre-commit fix-verification triage.\n")
	b.WriteString("4. **Turn-0, new-branch, & post-compaction re-read:** Re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` (repo or external cache, re-citing `Loaded skill: ...`) on session start (Turn 0, including existing branches), before starting a new branch, and after context compaction.\n")
	b.WriteString("5. **Whole-class sibling sweep:** Never patch or report a single hunk site of a multi-site failure class; require a package/surface-wide Sibling-Class Coverage Table in fix briefs and fail closed in pre-commit fix-verify (`--siblings-checked <N>`).\n\n")
	b.WriteString("### Standing Guardrails\n")
	b.WriteString("- **Specialist binding (`require_specialist_skills = true`):** When enforced, every delegated subagent — including built-in read-only `research`/`Explore`/`Plan` subagents — MUST bind a matched specialist `SKILL.md` (via `stewardkit skills match` pre-diff) and cite `Loaded skill: <name> (<path>) [tailored]`.\n\n")

	if len(userConfigWarnings) > 0 || res.ModelRouting != "" || res.CoordinatorModelRouting != "" || res.CoordinatorRecommendation != nil || len(res.TierMap) > 0 {
		b.WriteString("### Model Routing & Coordinator State\n")
		for _, w := range userConfigWarnings {
			safeWarn := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(w))
			if safeWarn == "" {
				continue
			}
			fmt.Fprintf(&b, "- **WARNING (User Config):** %s\n", safeWarn)
		}
		safeMR := skills.SanitizeTerminalText(res.ModelRouting)
		if safeMR == "" {
			safeMR = config.DefaultSpecialistsModelRouting
		}
		safeCMR := skills.SanitizeTerminalText(res.CoordinatorModelRouting)
		if safeCMR == "" {
			safeCMR = config.DefaultSpecialistsCoordinatorModelRouting
		}
		fmt.Fprintf(&b, "- **Routing Policy:** model_routing=%s | coordinator_model_routing=%s\n", mdutil.FormatInlineCode(safeMR), mdutil.FormatInlineCode(safeCMR))
		if res.CoordinatorSkillPath != "" {
			safePath := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(res.CoordinatorSkillPath))
			citeHint := fmt.Sprintf("Loaded skill: coordinator (%s)", safePath)
			switch {
			case coordBinding != nil && coordBinding.TailoredSkill != nil:
				safeName := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(coordBinding.TailoredSkill.Name))
				citeHint = fmt.Sprintf("Loaded skill: %s (%s) [tailored]", safeName, safePath)
			case coordBinding != nil && len(coordBinding.Matches) > 0:
				safeName := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(coordBinding.Matches[0].Skill.Name))
				citeHint = fmt.Sprintf("Loaded skill: %s (%s)", safeName, safePath)
			case res.CoordinatorRecommendation != nil && res.CoordinatorRecommendation.Binding != nil:
				bind := res.CoordinatorRecommendation.Binding
				if bind.TailoredSkill != nil {
					safeName := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(bind.TailoredSkill.Name))
					citeHint = fmt.Sprintf("Loaded skill: %s (%s) [tailored]", safeName, safePath)
				} else if len(bind.Matches) > 0 {
					safeName := skills.SanitizeTerminalText(prescreens.RedactSecretsInText(bind.Matches[0].Name))
					citeHint = fmt.Sprintf("Loaded skill: %s (%s)", safeName, safePath)
				}
			}
			fmt.Fprintf(&b, "- **Coordinator Skill:** %s — re-cite %s\n", mdutil.FormatInlineCode(safePath), mdutil.FormatInlineCode(citeHint))
		}
		if res.CoordinatorRecommendation != nil && !strings.EqualFold(strings.TrimSpace(safeCMR), "off") {
			rec := res.CoordinatorRecommendation.RedactedCopy()
			fmt.Fprintf(
				&b,
				"- **Coordinator Recommendation:** phase=%s | tier=%s | effort=%s | reason=%s\n",
				mdutil.FormatInlineCode(skills.SanitizeTerminalText(rec.Phase)),
				mdutil.FormatInlineCode(skills.SanitizeTerminalText(rec.Tier)),
				mdutil.FormatInlineCode(skills.SanitizeTerminalText(rec.Effort)),
				skills.SanitizeTerminalText(rec.Reason),
			)
			if len(rec.TierMapModels) > 0 {
				hKeys := make([]string, 0, len(rec.TierMapModels))
				for k := range rec.TierMapModels {
					hKeys = append(hKeys, k)
				}
				sort.Strings(hKeys)
				var modelSegs []string
				for _, hk := range hKeys {
					models := rec.TierMapModels[hk]
					if len(models) == 0 {
						continue
					}
					mParts := make([]string, len(models))
					for i, m := range models {
						mParts[i] = mdutil.FormatInlineCode(skills.SanitizeTerminalText(m))
					}
					modelSegs = append(modelSegs, fmt.Sprintf("%s=%s", mdutil.FormatInlineCode(skills.SanitizeTerminalText(hk)), strings.Join(mParts, "->")))
				}
				if len(modelSegs) > 0 {
					fmt.Fprintf(&b, "- **Coordinator Tier Map Models:** %s\n", strings.Join(modelSegs, "; "))
				}
			}
		}
		switch strings.ToLower(strings.TrimSpace(safeCMR)) {
		case "off":
			// Omit Coordinator Action completely when coordinator_model_routing = "off".
		case "auto":
			switch strings.ToLower(strings.TrimSpace(res.Profile)) {
			case "light":
				b.WriteString("- **Coordinator Action:** State a concise 1-line model/effort note only (never pause).\n")
			case "standard":
				b.WriteString("- **Coordinator Action:** Switch your active model/effort losslessly where natively supported by the harness (stating the reason) on phase escalation; when native lossless self-switching is unavailable, degrade to pausing and verifying with the user on phase escalation and stating a concise 1-line model/effort note on routine Turn 0.\n")
			default:
				b.WriteString("- **Coordinator Action:** Switch your active model/effort losslessly where natively supported by the harness (stating the reason) whenever your active model/effort does not match on Turn 0 or phase escalation; when native lossless self-switching is unavailable, degrade to pausing and verifying with the user (stating current vs. suggested tier/effort, configured `tier_map` models if set, and why).\n")
			}
		default: // "advisory"
			switch strings.ToLower(strings.TrimSpace(res.Profile)) {
			case "light":
				b.WriteString("- **Coordinator Action:** State a concise 1-line model/effort note only (never pause).\n")
			case "standard":
				b.WriteString("- **Coordinator Action:** Pause and verify with the user (stating current vs. suggested tier/effort, configured `tier_map` models if set, and why) on phase escalation; state a concise 1-line model/effort note on routine Turn 0.\n")
			default:
				b.WriteString("- **Coordinator Action:** Pause and verify with the user (stating current vs. suggested tier/effort, configured `tier_map` models if set, and why) before proceeding whenever your active model/effort does not match on Turn 0 or phase escalation.\n")
			}
		}
		if len(res.TierMap) == 0 && len(userConfigWarnings) == 0 {
			b.WriteString("- **Optional Tier Map Hint:** No personal `specialists.tier_map` configured; run `stewardkit user-config set-tier --harness <id> --tier <tier> --model <model>` (run `stewardkit user-config init` in your terminal first if absent) to map concrete harness models (or rely on blueprint default tiers).\n")
		}
		if res.CoordinatorSkillPath == "" &&
			!strings.EqualFold(strings.TrimSpace(res.Profile), "light") &&
			!strings.EqualFold(strings.TrimSpace(res.OrchestrationMode), "single-agent") {
			b.WriteString("- **Optional Coordinator Skill Hint:** No active `coordinator` `SKILL.md` found; run `stewardkit skills tailor-brief --domain coordinator` to tailor one.\n")
		}
		if len(res.TierMap) > 0 {
			for _, h := range harnesses.CanonicalIDs() {
				hm, ok := res.TierMap[h]
				if !ok || hm.IsEmpty() {
					continue
				}
				var segs []string
				for _, t := range config.ValidModelTiers {
					models := hm.TierModels(t)
					if len(models) == 0 {
						continue
					}
					mParts := make([]string, len(models))
					for i, m := range models {
						mParts[i] = mdutil.FormatInlineCode(skills.SanitizeTerminalText(prescreens.RedactSecretsInText(m)))
					}
					segs = append(segs, fmt.Sprintf("%s=%s", t, strings.Join(mParts, "->")))
				}
				if len(hm.Domains) > 0 {
					domKeys := make([]string, 0, len(hm.Domains))
					for k := range hm.Domains {
						domKeys = append(domKeys, k)
					}
					sort.Strings(domKeys)
					for _, dk := range domKeys {
						models := hm.Domains[dk]
						if len(models) == 0 {
							continue
						}
						mParts := make([]string, len(models))
						for i, m := range models {
							mParts[i] = mdutil.FormatInlineCode(skills.SanitizeTerminalText(prescreens.RedactSecretsInText(m)))
						}
						segs = append(segs, fmt.Sprintf("domain:%s=%s", skills.SanitizeTerminalText(prescreens.RedactSecretsInText(dk)), strings.Join(mParts, "->")))
					}
				}
				if len(segs) > 0 {
					fmt.Fprintf(&b, "- **Tier Map (%s):** %s\n", mdutil.FormatInlineCode(h), strings.Join(segs, "; "))
				}
			}
		}
		b.WriteString("- **Zero-Memory Delegation & Chat Reporting:** Always read worker `Model Tier`, `Effort`, and `SKILL.md` paths from the latest `sweep-prep` or `skills match` output rather than memory; when `coordinator_model_routing != \"off\"`, state a concise 1-line coordinator model/effort self-recommendation before starting tasks/phase shifts (pausing and verifying when `Coordinator Action` above requires it), and report each launched subagent/`/swarm` worker's domain and model/effort/tier (or `inherit`/`fallback`) in chat.\n\n")
	}

	if len(res.RequiredReads) > 0 {
		b.WriteString("### Mandatory Re-Reads\n")
		for _, r := range res.RequiredReads {
			safeRead := skills.SanitizeTerminalText(r)
			if safeRead == "" {
				continue
			}
			fmt.Fprintf(&b, "- %s\n", mdutil.FormatInlineCode(safeRead))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func sanitizeCompactSpecInline(s string) string {
	return mdutil.SanitizeInlineControlChars(
		prescreens.RedactSecretsInText(
			skills.SanitizeTerminalText(
				prescreens.RedactSecretsInText(s),
			),
		),
	)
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

func compactReceiptHasKeptSecurityFindings(rec *sweepreceipt.SweepReceipt) bool {
	if rec == nil {
		return false
	}
	for _, st := range rec.Stamps {
		if st.Pass != sweepreceipt.PassSecurityAudit {
			continue
		}
		if st.Findings != 0 {
			return true
		}
		tally := strings.TrimSpace(st.SeverityTally)
		if tally != "" && tally != "0/0/0/0" {
			return true
		}
	}
	return false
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

	filterHarnesses, herr := skills.ResolveHarnessFilter(opts.Harnesses, len(opts.Harnesses) > 0, opts.Env)
	if herr != nil {
		return nil, wrapHooksError(herr, "invalid harness filter: %s", prescreens.RedactSecretsInText(herr.Error()))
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
	if cfg.Mode == config.ModeGlobal && gitTop == "" {
		return &CompactReminderResult{
			OK:            true,
			Mode:          config.ModeGlobal,
			Event:         event,
			RequiredReads: []string{},
		}, nil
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
	securitySensitive := cfg.Bar.EffectiveSecurityAuditMode() == "always"
	keptSecurityFindings := false
	if preGit := buildCompactPreResolvedGit(ctx, storeRepo, gitTop, fullSHA, opts.BaseRef, cfg); preGit != nil {
		if vRes, verr := sweepreceipt.VerifyReceipt(ctx, storeRepo, sweepreceipt.VerifyOptions{
			BaseRef:        preGit.BaseRef,
			HomeDir:        opts.HomeDir,
			Config:         cfg,
			Env:            opts.Env,
			Platform:       opts.Platform,
			PreResolvedGit: preGit,
		}); verr == nil && vRes != nil {
			if slices.Contains(vRes.RequiredReviewPasses, sweepreceipt.PassSecurityAudit) {
				securitySensitive = true
			}
			if slices.Contains(vRes.FailedPasses, sweepreceipt.PassSecurityAudit) {
				keptSecurityFindings = true
			}
			if !keptSecurityFindings && strings.TrimSpace(vRes.NonExemptTreeHash) != "" && (len(vRes.CompletedPasses) > 0 || len(vRes.FailedPasses) > 0) {
				if rec, found, rerr := sweepreceipt.ReadReceipt(storeRepo, cfg.Mode, vRes.NonExemptTreeHash, resolveOpts); rerr == nil && found && compactReceiptHasKeptSecurityFindings(rec) {
					keptSecurityFindings = true
				}
			}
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
	if strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" && findings.HasActiveLedger(cfg) {
		listOpts := findings.ListOptions{
			StatusFilter: "all",
			HomeDir:      opts.HomeDir,
			Env:          opts.Env,
			Platform:     opts.Platform,
		}
		if branch != "" && branch != "HEAD" {
			b := branch
			listOpts.Branch = &b
		}
		if listRes, lerr := findings.ListFindings(ctx, storeRepo, listOpts); lerr == nil && listRes != nil {
			openFindingsCount = listRes.OpenCount
			if !keptSecurityFindings && findings.HasOpenSecurityFinding(listRes.Items) {
				keptSecurityFindings = true
			}
		}
	}

	requiredReads := resolveRequiredSkillReads(resolvedRepo)

	modelRouting := cfg.Specialists.ModelRouting
	if strings.TrimSpace(modelRouting) == "" {
		modelRouting = config.DefaultSpecialistsModelRouting
	}
	coordRouting := cfg.Specialists.CoordinatorModelRouting
	if strings.TrimSpace(coordRouting) == "" {
		coordRouting = config.DefaultSpecialistsCoordinatorModelRouting
	}
	filteredTierMap := skills.FilterTierMapForHarnesses(cfg.Specialists.TierMap, filterHarnesses)

	coordBinding := skills.ResolveCoordinatorBindingReadOnly(ctx, resolvedRepo, cfg, resolveOpts, filterHarnesses)
	coordSkillPath := ""
	if coordBinding != nil {
		if coordBinding.TailoredSkill != nil {
			coordSkillPath = coordBinding.TailoredSkill.Path
		} else if len(coordBinding.Matches) > 0 {
			coordSkillPath = coordBinding.Matches[0].Skill.Path
		}
		if coordSkillPath != "" && !slices.Contains(requiredReads, coordSkillPath) {
			requiredReads = append(requiredReads, coordSkillPath)
		}
	}
	var coordRecPtr *skills.CoordinatorRecommendation
	if !strings.EqualFold(strings.TrimSpace(coordRouting), "off") {
		coordRec := skills.ComputeCoordinatorRecommendation(coordBinding, skills.CoordinatorEscalationSignals{
			FreezeActive:          freezeActive,
			OpenFindings:          openFindingsCount,
			SecurityAuditRequired: securitySensitive,
			StrictProfile:         strings.EqualFold(strings.TrimSpace(cfg.Profile), "strict"),
			KeptSecurityFindings:  keptSecurityFindings,
		}, filteredTierMap, filterHarnesses)
		coordRecPtr = &coordRec
		syncCoordinatorAckLatch(ctx, storeRepo, gitTop != "", cfg, opts, event, coordRec)
	}
	userConfigWarnings := collectCompactUserConfigWarnings(cfg, opts)

	archHandoff := strings.TrimSpace(cfg.Specialists.ArchitectHandoff)
	if archHandoff == "" {
		archHandoff = config.ProfileDefaultsFor(cfg.Profile).SpecialistsArchitectHandoff
	}
	var archSpec *CompactArchitectSpec
	archSpecWarning := ""
	if gitTop != "" && strings.TrimSpace(branch) != "" && branch != "HEAD" {
		archSpec = &CompactArchitectSpec{Present: false}
		specRes, serr := sweepreceipt.LoadBranchSpec(storeRepo, cfg.Mode, branch, resolveOpts)
		if serr != nil {
			safeBranch := sanitizeCompactSpecInline(branch)
			safeErr := sanitizeCompactSpecInline(serr.Error())
			archSpecWarning = fmt.Sprintf("unable to load external Architect Spec for branch %q (%s)", safeBranch, safeErr)
		} else if specRes != nil && specRes.Exists {
			archSpec.Present = true
			archSpec.Path = specRes.SpecPath
			if specRes.Metadata != nil {
				archSpec.Revision = specRes.Metadata.Revision
				archSpec.UpdatedAt = specRes.Metadata.UpdatedAt
				archSpec.OwnerCheckinRequired = specRes.Metadata.OwnerCheckinRequired
			}
		}
	}

	res := &CompactReminderResult{
		OK:                        true,
		Mode:                      cfg.Mode,
		Event:                     event,
		Profile:                   cfg.Profile,
		OrchestrationMode:         cfg.OrchestrationMode,
		PushPolicy:                cfg.Git.PushPolicy,
		DeliveryMode:              cfg.Git.DeliveryMode,
		ModelRouting:              modelRouting,
		CoordinatorModelRouting:   coordRouting,
		CoordinatorSkillPath:      coordSkillPath,
		CoordinatorRecommendation: coordRecPtr,
		TierMap:                   filteredTierMap,
		ArchitectHandoff:          archHandoff,
		ArchitectSpec:             archSpec,
		Branch:                    branch,
		HeadSHA:                   headSHA,
		FreezeActive:              freezeActive,
		ReceiptStatus:             receiptStatus,
		OpenFindingsCount:         openFindingsCount,
		RequiredReads:             requiredReads,
	}
	md := formatCompactReminderMarkdownWithSpecWarning(res, userConfigWarnings, archSpecWarning, coordBinding)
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
	emptyOrExcluded := red.Mode == config.ModeExcluded || msg == ""

	switch norm {
	case HookFormatAntigravity:
		return FormatAntigravityCompactOutput(&red)

	case HookFormatGemini:
		if emptyOrExcluded {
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

	case HookFormatCopilot, HookFormatWindsurf:
		if emptyOrExcluded {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additionalContext": msg,
		})

	case HookFormatHermes:
		if emptyOrExcluded {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additional_context": msg,
			"system_message":     msg,
		})

	case HookFormatCursor:
		if emptyOrExcluded {
			return []byte("{}"), nil
		}
		return prescreens.MarshalJSONNoEscape(map[string]any{
			"additional_context": msg,
		})

	case HookFormatCline:
		if emptyOrExcluded {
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
