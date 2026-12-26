package sweepprep

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	disabledSecurityAuditMD    = "disabled (`bar.security_audit_mode = \"off\"` / `bar.security_audit = false`)"
	disabledPerformanceAuditMD = "disabled (`bar.performance_audit_mode = \"off\"` / `bar.performance_audit = false`)"
	disabledVerifierAuditMD    = "disabled (`bar.verifier_audit_mode = \"off\"`)"
	disabledReleaseAuditMD     = "disabled (`bar.release_audit_mode = \"off\"`)"

	wholeClassSiblingEnumerationMandateLine = "- **Whole-Class Sibling Enumeration Mandate:** For any class-level finding, every reviewer (`code-review`, `security-audit`, `performance-audit`, `refactoring`, `verifier`) MUST inspect and list all affected sibling sinks/callers in the same package/surface rather than reporting a single hunk instance."
)

// renderInlineCode renders value as a safe CommonMark §6.1 inline code span.
func renderInlineCode(value string) string {
	return mdutil.FormatInlineCode(mdutil.SanitizeInlineControlChars(value))
}

func formatChangedFileBullet(cf ChangedFile) string {
	statusCode := renderInlineCode(cf.Status)
	safePath := prescreens.RedactSecretsInText(cf.Path)
	if cf.OldPath != nil {
		return fmt.Sprintf("- %s %s -> %s", statusCode, renderInlineCode(prescreens.RedactSecretsInText(*cf.OldPath)), renderInlineCode(safePath))
	}
	return fmt.Sprintf("- %s %s", statusCode, renderInlineCode(safePath))
}

func renderInlineCodeList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = renderInlineCode(prescreens.SanitizeSubprocessErrorText(item))
	}
	return strings.Join(parts, ", ")
}

func renderLiveRepoContextLines(pkt *skills.RepoContextPacket) []string {
	if pkt == nil {
		return nil
	}
	var out []string
	if len(pkt.Languages) > 0 {
		out = append(out, fmt.Sprintf("- **Languages:** %s", renderInlineCodeList(pkt.Languages)))
	}
	if len(pkt.Runtimes) > 0 {
		out = append(out, fmt.Sprintf("- **Runtimes:** %s", renderInlineCodeList(pkt.Runtimes)))
	}
	if len(pkt.Policy.TestCommand) > 0 {
		out = append(out, fmt.Sprintf("- **Test Command:** %s", renderInlineCode(prescreens.SanitizeSubprocessErrorText(strings.Join(pkt.Policy.TestCommand, " ")))))
	}
	policyLine := fmt.Sprintf(
		"- **Repo Policy:** mode=%s, profile=%s, orchestration_mode=%s, default_branch=%s",
		renderInlineCode(pkt.Policy.Mode),
		renderInlineCode(pkt.Policy.Profile),
		renderInlineCode(pkt.Policy.OrchestrationMode),
		renderInlineCode(pkt.Policy.DefaultBranch),
	)
	if pkt.Policy.PushPolicy != "" {
		policyLine += fmt.Sprintf(", push_policy=%s", renderInlineCode(pkt.Policy.PushPolicy))
	}
	if pkt.Policy.IntentFile != "" {
		policyLine += fmt.Sprintf(", intent=%s", renderInlineCode(prescreens.SanitizeSubprocessErrorText(pkt.Policy.IntentFile)))
	}
	out = append(out, policyLine)
	if len(pkt.Policy.ProtectedFiles) > 0 {
		out = append(out, fmt.Sprintf("- **Protected Files:** %s", renderInlineCodeList(pkt.Policy.ProtectedFiles)))
	}
	out = append(out, fmt.Sprintf(
		"- **Fingerprint:** stewardkit_version=%s, stack_manifest_hash=%s, rules_hash=%s",
		renderInlineCode(pkt.Fingerprint.StewardKitVersion),
		renderInlineCode(pkt.Fingerprint.StackManifestHash),
		renderInlineCode(pkt.Fingerprint.RulesHash),
	))
	if len(pkt.Manifests) > 0 {
		out = append(out, "", "**Detected Manifests:**", "")
		for _, m := range pkt.Manifests {
			entry := fmt.Sprintf("- %s (%s)", renderInlineCode(prescreens.SanitizeSubprocessErrorText(m.Path)), renderInlineCode(prescreens.SanitizeSubprocessErrorText(m.Ecosystem)))
			if m.Runtime != "" {
				entry += " — runtime: " + renderInlineCode(prescreens.SanitizeSubprocessErrorText(m.Runtime))
			}
			if len(m.KeyDeps) > 0 {
				shown := m.KeyDeps
				more := ""
				if len(shown) > 8 {
					more = fmt.Sprintf(" (+%d more)", len(shown)-8)
					shown = shown[:8]
				}
				entry += " — deps: " + renderInlineCodeList(shown) + more
			}
			out = append(out, entry)
		}
	}
	return out
}

func renderSimplifyFocusLine(profile, orchMode string) string {
	if orchMode == "" {
		orchMode = "auto"
	}
	isSingle := orchMode == "single-agent"
	isLight := profile == "light"
	switch {
	case isSingle && isLight:
		return "- **Simplification Focus:** Review diff-scoped candidates using a dedicated single-agent Simplification Reviewer hat (no subagent delegation; independent triage is skipped by `light` profile policy; Lossless Invariants, Rule-of-Three, zero-caller verification)."
	case isSingle:
		return "- **Simplification Focus:** Review diff-scoped candidates using a dedicated single-agent Simplification Reviewer hat and a separate Triage hat (no subagent delegation; Lossless Invariants, Rule-of-Three, zero-caller verification)."
	case isLight && orchMode == "auto":
		return "- **Simplification Focus:** Review diff-scoped candidates with the `refactoring` specialist (or a dedicated single-agent Simplification Reviewer hat if subagents are unavailable; independent triage is skipped by `light` profile policy; Lossless Invariants, Rule-of-Three, zero-caller verification)."
	case isLight:
		return "- **Simplification Focus:** Review diff-scoped candidates with the `refactoring` specialist (independent triage is skipped by `light` profile policy; Lossless Invariants, Rule-of-Three, zero-caller verification)."
	case orchMode == "auto":
		return "- **Simplification Focus:** Review diff-scoped candidates with the `refactoring` specialist and independent `triage` (or dedicated single-agent Simplification Reviewer and separate Triage hats if subagents are unavailable; Lossless Invariants, Rule-of-Three, zero-caller verification)."
	default:
		return "- **Simplification Focus:** Review diff-scoped candidates with the `refactoring` specialist and independent `triage` (Lossless Invariants, Rule-of-Three, zero-caller verification)."
	}
}

func renderSimplifyTriggerGuidance(profile, orchMode string) string {
	if orchMode == "" {
		orchMode = "auto"
	}
	isSingle := orchMode == "single-agent"
	isLight := profile == "light"
	const prefix = "Diff-scoped simplification candidates were automatically detected (`simplify.auto_sweep = true`). "
	const suffix = " to enforce Lossless Invariants, Rule-of-Three discipline, and zero-caller verification — and fix valid diff-scoped clones, complexity hotspots, unused private helpers, and trivial redundancies in the fix round rather than dropping warnings."
	switch {
	case isSingle && isLight:
		return prefix + "Switch to a dedicated single-agent Simplification Reviewer hat (no subagent delegation; independent triage is skipped by `light` profile policy)" + suffix
	case isSingle:
		return prefix + "Switch to a dedicated single-agent Simplification Reviewer hat followed by a separate Triage hat (no subagent delegation)" + suffix
	case isLight && orchMode == "auto":
		return prefix + "Bind the `refactoring` specialist (or use a dedicated single-agent Simplification Reviewer hat if subagents are unavailable; independent triage is skipped by `light` profile policy)" + suffix
	case isLight:
		return prefix + "Bind the `refactoring` specialist (independent triage is skipped by `light` profile policy)" + suffix
	case orchMode == "auto":
		return prefix + "Bind the `refactoring` specialist alongside independent `triage` (or switch to dedicated single-agent Simplification Reviewer and separate Triage hats if subagents are unavailable)" + suffix
	default:
		return prefix + "Bind the `refactoring` specialist alongside independent `triage`" + suffix
	}
}

func renderLightProfileSimplifyAdvisory(orchMode string) string {
	if orchMode == "single-agent" {
		return "_Light profile (`profile = light`): independent triage is skipped by policy; use a dedicated single-agent Simplification Reviewer hat (subagent specialist binding is inactive under `orchestration_mode = single-agent`)._"
	}
	return "_Light profile (`profile = light`): independent triage is skipped by policy; refactoring specialist binding remains available._"
}

func renderPerTaskOverlayLines(mode, profile, orchMode, branch, baseRef, headSHA string, sr *skills.DiffSkillRouting, secRequired, perfRequired, simplifyRequired, verifierRequired, releaseRequired bool) []string {
	if sr == nil {
		return nil
	}
	rangeLabel := headSHA
	if baseRef != "" && headSHA != "" {
		rangeLabel = baseRef + ".." + headSHA
	} else if baseRef != "" {
		rangeLabel = baseRef
	}
	out := []string{
		fmt.Sprintf("- **Active Context:** branch=%s, mode=%s, range=%s", renderInlineCode(branch), renderInlineCode(mode), renderInlineCode(rangeLabel)),
		fmt.Sprintf("- **Audit Triggers:** security_audit=%t, performance_audit=%t, simplification=%t, verifier_audit=%t, release_audit=%t", secRequired, perfRequired, simplifyRequired, verifierRequired, releaseRequired),
	}
	if simplifyRequired {
		out = append(out, renderSimplifyFocusLine(profile, orchMode))
	}
	out = append(out, wholeClassSiblingEnumerationMandateLine)
	out = append(out, "- **Binding Citation Format:** Cite installed specialists as `Loaded skill: <name> (<path>)` and repo/cache tailored specialists as `Loaded skill: <name> (<path>) [tailored]`.")
	if len(sr.Domains) > 0 {
		domParts := make([]string, 0, len(sr.Domains))
		for _, d := range sr.Domains {
			domParts = append(domParts, fmt.Sprintf("%s (%d file(s))", renderInlineCode(d.Domain), len(d.Files)))
		}
		out = append(out, fmt.Sprintf("- **Inferred Domains:** %s", strings.Join(domParts, ", ")))
	}
	return out
}

func resolvePassStampTierEffort(pass string, sr *skills.DiffSkillRouting) (tier, effort string) {
	lookupDomain := pass
	if pass == sweepreceipt.PassFixVerify {
		lookupDomain = sweepreceipt.PassTriage
	}
	if sr != nil {
		for _, dom := range sr.Domains {
			if dom.Domain == lookupDomain {
				if config.IsValidModelTier(dom.RecommendedModelTier) {
					tier = dom.RecommendedModelTier
				}
				if config.IsValidEffortLevel(dom.RecommendedEffort) {
					effort = dom.RecommendedEffort
				}
				break
			}
		}
	}
	defTier, defEffort := skills.DefaultModelRecommendation(lookupDomain)
	if tier == "" {
		tier = defTier
	}
	if effort == "" {
		effort = defEffort
	}
	return tier, effort
}

func renderCompactTierMapLines(tierMap map[string]config.HarnessTierMap) []string {
	if len(tierMap) == 0 {
		return nil
	}
	var harnessIDs []string
	for _, h := range harnesses.CanonicalIDs() {
		if hm, ok := tierMap[h]; ok && !hm.IsEmpty() {
			harnessIDs = append(harnessIDs, h)
		}
	}
	if len(harnessIDs) == 0 {
		return nil
	}
	out := []string{
		"| Harness | lightweight | standard | flagship | frontier | Domain Overrides |",
		"| --- | --- | --- | --- | --- | --- |",
	}
	formatModels := func(models []string) string {
		if len(models) == 0 {
			return "-"
		}
		parts := make([]string, len(models))
		for i, m := range models {
			parts[i] = renderInlineCode(prescreens.RedactSecretsInText(m))
		}
		return mdutil.EscapeTableCell(strings.Join(parts, " -> "))
	}
	for _, h := range harnessIDs {
		hm := tierMap[h]
		domCell := "-"
		if len(hm.Domains) > 0 {
			domKeys := make([]string, 0, len(hm.Domains))
			for k := range hm.Domains {
				domKeys = append(domKeys, k)
			}
			sort.Strings(domKeys)
			domParts := make([]string, 0, len(domKeys))
			for _, dk := range domKeys {
				models := hm.Domains[dk]
				if len(models) == 0 {
					continue
				}
				mParts := make([]string, len(models))
				for i, m := range models {
					mParts[i] = renderInlineCode(prescreens.RedactSecretsInText(m))
				}
				domParts = append(domParts, fmt.Sprintf("%s=%s", renderInlineCode(prescreens.RedactSecretsInText(dk)), strings.Join(mParts, " -> ")))
			}
			if len(domParts) > 0 {
				domCell = mdutil.EscapeTableCell(strings.Join(domParts, "; "))
			}
		}
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s | %s | %s | %s |",
			mdutil.EscapeTableCell(renderInlineCode(h)),
			formatModels(hm.Lightweight),
			formatModels(hm.Standard),
			formatModels(hm.Flagship),
			formatModels(hm.Frontier),
			domCell,
		))
	}
	return out
}

func formatInlineTierMapModelsMD(tierMapModels map[string][]string) string {
	if len(tierMapModels) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tierMapModels))
	for _, h := range harnesses.CanonicalIDs() {
		models, ok := tierMapModels[h]
		if !ok || len(models) == 0 {
			continue
		}
		mParts := make([]string, len(models))
		for i, m := range models {
			mParts[i] = renderInlineCode(prescreens.RedactSecretsInText(m))
		}
		parts = append(parts, fmt.Sprintf("%s: %s", renderInlineCode(h), strings.Join(mParts, " -> ")))
	}
	return strings.Join(parts, "; ")
}

func coordinatorActionGuidanceMD(profile, phase, coordModelRouting string) string {
	normProfile := strings.ToLower(strings.TrimSpace(profile))
	if normProfile == "" {
		normProfile = "standard"
	}
	switch strings.ToLower(strings.TrimSpace(coordModelRouting)) {
	case "off":
		return ""
	case "auto":
		switch normProfile {
		case "light":
			return "State a concise 1-line model/effort note only (advisory only; never pause under `light` profile)."
		case "strict":
			return "Switch your active model/effort losslessly where natively supported by the harness (stating the reason) whenever your active model/effort does not match the recommended tier/effort above on Turn 0 or phase escalation; when native lossless self-switching is unavailable, degrade to **pausing and verifying with the user** (stating current vs. recommended tier/effort and reason) before proceeding."
		default:
			if strings.EqualFold(strings.TrimSpace(phase), "escalated") {
				return "Phase escalated — switch your active model/effort losslessly where natively supported by the harness (stating the reason) when your active model/effort does not match the recommended tier/effort above; when native lossless self-switching is unavailable, degrade to **pausing and verifying with the user** (stating current vs. recommended tier/effort and reason) before proceeding."
			}
			return "Switch your active model/effort losslessly where natively supported by the harness (stating the reason) when helpful; when native lossless self-switching is unavailable, degrade to stating a concise 1-line self-recommendation on routine Turn 0 (and pausing and verifying with the user on phase escalation)."
		}
	default:
		switch normProfile {
		case "strict":
			return "If your active model/effort does not match the recommended tier/effort above, **pause and verify with the user** (stating current vs. recommended tier/effort and reason) before proceeding on both Turn 0 and phase escalation."
		case "light":
			return "State a concise 1-line self-recommendation noting current vs. recommended tier/effort (advisory only; never pause under `light` profile)."
		default:
			if strings.EqualFold(strings.TrimSpace(phase), "escalated") {
				return "Phase escalated — if your active model/effort does not match the recommended tier/effort above, **pause and verify with the user** (stating current vs. recommended tier/effort and reason) before proceeding."
			}
			return "State a concise 1-line self-recommendation noting current vs. recommended tier/effort on routine Turn 0 (pause and verify with the user on phase escalation)."
		}
	}
}

func renderCoordinatorRecommendationLines(sr *skills.DiffSkillRouting, profile string, suppressTierMapHint ...bool) []string {
	if sr == nil || sr.CoordinatorRecommendation == nil || strings.EqualFold(strings.TrimSpace(sr.CoordinatorModelRouting), "off") {
		return nil
	}
	suppressHint := len(suppressTierMapHint) > 0 && suppressTierMapHint[0]
	rec := sr.CoordinatorRecommendation.RedactedCopy()
	out := []string{
		fmt.Sprintf("- **Phase:** %s | **Recommended Tier / Effort:** %s / %s", renderInlineCode(rec.Phase), renderInlineCode(rec.Tier), renderInlineCode(rec.Effort)),
		fmt.Sprintf("- **Reason:** %s", mdutil.SanitizeInlineControlChars(rec.Reason)),
	}
	if rec.Binding != nil {
		b := rec.Binding
		switch {
		case b.Matched && b.TailoredSkill != nil:
			safeName := prescreens.SanitizeSubprocessErrorText(b.TailoredSkill.Name)
			safePath := prescreens.SanitizeSubprocessErrorText(b.TailoredSkill.Path)
			citeSpan := fmt.Sprintf("Loaded skill: %s (%s) [tailored]", safeName, safePath)
			out = append(out, fmt.Sprintf(
				"- **Coordinator Skill:** %s (%s [tailored]) — cite %s",
				renderInlineCode(safeName),
				renderInlineCode(b.TailoredSkill.Storage),
				renderInlineCode(citeSpan),
			))
		case b.Matched && len(b.Matches) > 0:
			top := b.Matches[0]
			safeName := prescreens.SanitizeSubprocessErrorText(top.Name)
			safePath := prescreens.SanitizeSubprocessErrorText(top.Path)
			citeSpan := fmt.Sprintf("Loaded skill: %s (%s)", safeName, safePath)
			out = append(out, fmt.Sprintf(
				"- **Coordinator Skill:** %s (`installed`) — cite %s",
				renderInlineCode(safeName),
				renderInlineCode(citeSpan),
			))
		case b.Source == "tailor_required":
			out = append(out, fmt.Sprintf("- **Coordinator Skill:** _tailor required_ (%s)", renderInlineCode(b.TailorReason)))
		}
	}
	if modelsText := formatInlineTierMapModelsMD(rec.TierMapModels); modelsText != "" {
		out = append(out, fmt.Sprintf("- **Configured Coordinator Models (`tier_map`):** %s", modelsText))
	}
	if actionGuidance := coordinatorActionGuidanceMD(profile, rec.Phase, sr.CoordinatorModelRouting); actionGuidance != "" {
		out = append(out, fmt.Sprintf("- **Coordinator Action:** %s", actionGuidance))
	}
	if !suppressHint && len(rec.TierMapModels) == 0 && len(sr.TierMap) == 0 {
		out = append(out, "- **Optional Model Mapping:** `specialists.tier_map` is not configured (optional); map abstract tiers to your preferred harness models anytime via `stewardkit user-config set-tier --harness <id> --tier <tier> --model <model>`.")
	}
	if rec.Binding == nil || (!rec.Binding.Matched && rec.Binding.Source != "tailor_required") {
		out = append(out, "- **Optional Coordinator Skill:** No repo/cache `coordinator` skill bound yet; tailor one anytime via `stewardkit skills tailor-brief --domain coordinator`.")
	}
	return out
}

func renderSpecialistBindingsLines(sr *skills.DiffSkillRouting) []string {
	var out []string
	if sr.OrchestrationMode == "single-agent" {
		out = append(out,
			"_Advisory only (`orchestration_mode = single-agent`): subagent delegation "+
				"is inactive; specialist binding and pause checks are not required._",
			"",
		)
	}
	if len(sr.Domains) > 0 {
		out = append(out,
			"| Domain | Matched Specialist | Source | Path | Score / Freshness | Model Tier | Effort | Min Floor | Resolved Models |",
			"| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
		)
		for _, dom := range sr.Domains {
			var specCell, sourceCell, pathCell, scoreCell string
			switch {
			case dom.Matched && dom.TailoredSkill != nil:
				ts := dom.TailoredSkill
				specCell = mdutil.EscapeTableCell(renderInlineCode(prescreens.SanitizeSubprocessErrorText(ts.Name)))
				sourceCell = fmt.Sprintf("%s [tailored]", mdutil.EscapeTableCell(renderInlineCode(ts.Storage)))
				pathCell = mdutil.EscapeTableCell(renderInlineCode(prescreens.SanitizeSubprocessErrorText(ts.Path)))
				fresh := ts.Freshness
				if fresh == "" {
					fresh = "fresh"
				}
				scoreCell = mdutil.EscapeTableCell(renderInlineCode(fresh))
			case dom.Matched && len(dom.Matches) > 0:
				top := dom.Matches[0]
				specCell = mdutil.EscapeTableCell(renderInlineCode(prescreens.SanitizeSubprocessErrorText(top.Skill.Name)))
				sourceCell = "`installed`"
				pathCell = mdutil.EscapeTableCell(renderInlineCode(prescreens.SanitizeSubprocessErrorText(top.Skill.Path)))
				scoreCell = fmt.Sprintf("%.2f", top.Score)
			case dom.Source == "blueprint":
				specCell = "_embedded blueprint_"
				sourceCell = "`blueprint`"
				pathCell = "_embedded_"
				scoreCell = "-"
			case dom.Source == "tailor_required":
				specCell = "_tailor required_"
				sourceCell = fmt.Sprintf("`tailor_required` (%s)", mdutil.EscapeTableCell(renderInlineCode(dom.TailorReason)))
				pathCell = "_pending_"
				scoreCell = "-"
			default:
				specCell = "_unmatched_"
				if dom.TailorReason != "" {
					sourceCell = fmt.Sprintf("_unmatched_ (%s)", mdutil.EscapeTableCell(renderInlineCode(dom.TailorReason)))
				} else {
					sourceCell = "_unmatched_"
				}
				pathCell = "_none_"
				scoreCell = "-"
			}
			tierVal, effortVal := dom.RecommendedModelTier, dom.RecommendedEffort
			if tierVal == "" || effortVal == "" {
				defTier, defEffort := skills.DefaultModelRecommendation(dom.Domain)
				if tierVal == "" {
					tierVal = defTier
				}
				if effortVal == "" {
					effortVal = defEffort
				}
			}
			tierCell := mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(tierVal)))
			effortCell := mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(effortVal)))
			minTier, minEffort := skills.DomainMinFloor(dom.Domain)
			minFloorCell := mdutil.EscapeTableCell(renderInlineCode(minTier + "/" + minEffort))
			resolvedModelsCell := "-"
			if modelsText := formatInlineTierMapModelsMD(dom.TierMapModels); modelsText != "" {
				resolvedModelsCell = mdutil.EscapeTableCell(modelsText)
			}
			out = append(out, fmt.Sprintf(
				"| %s | %s | %s | %s | %s | %s | %s | %s | %s |",
				mdutil.EscapeTableCell(renderInlineCode(dom.Domain)),
				specCell,
				sourceCell,
				pathCell,
				scoreCell,
				tierCell,
				effortCell,
				minFloorCell,
				resolvedModelsCell,
			))
		}
		if len(sr.UnmatchedDomains) > 0 {
			unmatchedParts := make([]string, len(sr.UnmatchedDomains))
			for i, d := range sr.UnmatchedDomains {
				unmatchedParts[i] = renderInlineCode(d)
			}
			unmatchedCSV := strings.Join(unmatchedParts, ", ")
			var (
				invalidRepoParts []string
				otherPromptParts []string
			)
			for _, dom := range sr.Domains {
				if dom.TailorReason == "invalid_repo_skill" {
					invalidRepoParts = append(invalidRepoParts, renderInlineCode(dom.Domain))
				} else if !dom.Matched {
					otherPromptParts = append(otherPromptParts, renderInlineCode(dom.Domain))
				}
			}
			out = append(out, "")
			if sr.PauseRequired && sr.OrchestrationMode != "single-agent" {
				var pauseMsg string
				switch {
				case len(invalidRepoParts) > 0:
					pauseMsg = fmt.Sprintf(
						"- **Pause Required:** fail-closed `invalid_repo_skill` detected for domain(s): %s (owner review required).",
						strings.Join(invalidRepoParts, ", "),
					)
					if sr.TailorMissing == "prompt" && len(otherPromptParts) > 0 {
						pauseMsg += fmt.Sprintf(
							" Additional domain(s) awaiting approval under `specialists.tailor_missing = prompt`: %s.",
							strings.Join(otherPromptParts, ", "),
						)
					}
				case sr.TailorMissing == "prompt":
					pauseMsg = fmt.Sprintf(
						"- **Pause Required:** `specialists.tailor_missing = prompt` — obtain owner approval "+
							"before authoring/binding tailored specialist(s) for: %s.",
						unmatchedCSV,
					)
				default:
					if sr.OrchestrationMode == "auto" {
						pauseMsg = fmt.Sprintf(
							"- **Pause Required (when delegating):** `require_specialist_skills = true` "+
								"with unmatched domain(s): %s "+
								"(not required under Phased Single-Agent Fallback if harness lacks subagents).",
							unmatchedCSV,
						)
					} else {
						pauseMsg = fmt.Sprintf(
							"- **Pause Required:** `require_specialist_skills = true` with "+
								"unmatched domain(s): %s.",
							unmatchedCSV,
						)
					}
				}
				if sr.RecommendedSpecialistCatalog != "" {
					pauseMsg += " Recommended catalog: " + renderInlineCode(prescreens.SanitizeSubprocessErrorText(sr.RecommendedSpecialistCatalog))
				}
				out = append(out, pauseMsg)
			} else {
				out = append(out, fmt.Sprintf("- **Unmatched Domains:** %s", unmatchedCSV))
			}
		}
	} else {
		out = append(out, "_No reviewable domains inferred._")
	}
	return out
}

func renderTailoredSpecialistActionsLines(sr *skills.DiffSkillRouting) []string {
	if sr == nil || len(sr.TailorRequiredDomains) == 0 {
		return nil
	}
	var out []string
	if sr.TailorMissing == "prompt" {
		out = append(out,
			"_Policy note (`tailor_missing = prompt`): pause for owner approval before authoring and binding the tailored specialists below._",
			"",
		)
	}
	hasRepoTarget := false
	for _, tr := range sr.TailorRequiredDomains {
		if tr.Storage == string(skills.TailoredStorageRepo) {
			hasRepoTarget = true
			break
		}
	}
	if hasRepoTarget {
		out = append(out,
			"_Read-only sweep safety (`storage = repo`): do not silently mutate committed team specialists during a frozen review sweep; refresh and commit repo-stored specialists intentionally via PR._",
			"",
		)
	}
	for _, tr := range sr.TailorRequiredDomains {
		out = append(out,
			fmt.Sprintf("- **Domain:** %s — reason=%s, storage=%s", renderInlineCode(tr.Domain), renderInlineCode(tr.Reason), renderInlineCode(tr.Storage)),
		)
		if tr.TargetPath != "" {
			out = append(out, fmt.Sprintf("  - **Target Path:** %s", renderInlineCode(prescreens.SanitizeSubprocessErrorText(tr.TargetPath))))
		}
		if tr.ExistingPath != "" {
			out = append(out, fmt.Sprintf("  - **Existing Path:** %s", renderInlineCode(prescreens.SanitizeSubprocessErrorText(tr.ExistingPath))))
		}
		if tr.WeakMatchName != "" {
			out = append(out, fmt.Sprintf("  - **Weak Installed Match:** %s (score `%.2f` < min_match_score `%.2f`)", renderInlineCode(prescreens.SanitizeSubprocessErrorText(tr.WeakMatchName)), tr.WeakMatchScore, sr.MinMatchScore))
		}
		if len(tr.ValidationErrors) > 0 {
			out = append(out, fmt.Sprintf("  - **Validation Errors:** %s", renderInlineCodeList(tr.ValidationErrors)))
		}
		out = append(out, fmt.Sprintf("  - **1. Generate Brief:** %s", renderInlineCode(prescreens.SanitizeSubprocessErrorText(tr.BriefCommand))))
		validateTarget := "<target-SKILL.md>"
		if tr.TargetPath != "" {
			validateTarget = skills.ShellQuotePOSIXArg(prescreens.SanitizeSubprocessErrorText(tr.TargetPath))
		}
		out = append(out, fmt.Sprintf("  - **2. Validate Authored SKILL.md:** %s", renderInlineCode(fmt.Sprintf("stewardkit skills validate --domain %s -- %s", tr.Domain, validateTarget))))
	}
	return out
}

func formatChunkSpecialistsSummary(routing *skills.DiffSkillRouting) string {
	if routing == nil {
		return "_skipped_"
	}
	var matchedNames []string
	seen := make(map[string]bool)
	for _, dom := range routing.Domains {
		if dom.Matched && dom.TailoredSkill != nil {
			name := dom.TailoredSkill.Name
			if !seen[name] {
				seen[name] = true
				matchedNames = append(matchedNames, renderInlineCode(prescreens.SanitizeSubprocessErrorText(name))+" [tailored]")
			}
		} else if dom.Matched && len(dom.Matches) > 0 {
			name := dom.Matches[0].Skill.Name
			if !seen[name] {
				seen[name] = true
				matchedNames = append(matchedNames, renderInlineCode(prescreens.SanitizeSubprocessErrorText(name)))
			}
		}
	}
	if len(matchedNames) > 0 {
		return strings.Join(matchedNames, ", ")
	}
	if len(routing.TailorRequiredDomains) > 0 {
		return "_tailor required_"
	}
	if len(routing.UnmatchedDomains) > 0 {
		return "_unmatched_"
	}
	return "_none_"
}

func toPerfTriggerInputs(triggers []skills.PerformanceTrigger) []perfspecs.TriggerInput {
	if len(triggers) == 0 {
		return nil
	}
	inputs := make([]perfspecs.TriggerInput, len(triggers))
	for i, t := range triggers {
		inputs[i] = perfspecs.TriggerInput{
			Category: t.Category,
			Path:     t.Path,
			Reasons:  t.Reasons,
		}
	}
	return inputs
}

func toSecTriggerInputs(triggers []skills.SecurityTrigger) []perfspecs.TriggerInput {
	if len(triggers) == 0 {
		return nil
	}
	inputs := make([]perfspecs.TriggerInput, len(triggers))
	for i, t := range triggers {
		inputs[i] = perfspecs.TriggerInput{
			Category: t.Category,
			Path:     t.Path,
			Reasons:  t.Reasons,
		}
	}
	return inputs
}

func toVerifierTriggerInputs(triggers []skills.VerifierTrigger) []perfspecs.TriggerInput {
	if len(triggers) == 0 {
		return nil
	}
	inputs := make([]perfspecs.TriggerInput, len(triggers))
	for i, t := range triggers {
		inputs[i] = perfspecs.TriggerInput{
			Category: t.Category,
			Path:     t.Path,
			Reasons:  t.Reasons,
		}
	}
	return inputs
}

func toReleaseTriggerInputs(triggers []skills.ReleaseTrigger) []perfspecs.TriggerInput {
	if len(triggers) == 0 {
		return nil
	}
	inputs := make([]perfspecs.TriggerInput, len(triggers))
	for i, t := range triggers {
		inputs[i] = perfspecs.TriggerInput{
			Category: t.Category,
			Path:     t.Path,
			Reasons:  t.Reasons,
		}
	}
	return inputs
}

func defaultOrchMode(mode string) string {
	if mode == "" {
		return "auto"
	}
	return mode
}

func formatWorkingTreeLabel(dirty bool, dirtyFiles []string) string {
	if dirty {
		return fmt.Sprintf("dirty (%d paths)", len(dirtyFiles))
	}
	return "clean"
}

func formatMergeBaseLine(mergeBase *string) string {
	if mergeBase != nil && *mergeBase != "" {
		return fmt.Sprintf("- **Merge-Base:** %s", renderInlineCode(*mergeBase))
	}
	return "- **Merge-Base:** `none`"
}

func yesNoLabel(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func auditRequiredLabel(enabled, required bool, disabledText string) string {
	if !enabled {
		return disabledText
	}
	return yesNoLabel(required)
}

func renderChecksSection(chks []checks.CheckResult, skipChecks bool) []string {
	if skipChecks && len(chks) == 0 {
		return []string{"_Checks skipped via `--skip-checks`._"}
	}
	var out []string
	if skipChecks {
		out = append(out, "_Standard pre-sweep checks skipped via `--skip-checks`._", "")
	}
	out = append(out, "| Status | Check | Detail |", "| --- | --- | --- |")
	for _, chk := range chks {
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s |",
			mdutil.EscapeTableCell(chk.Status),
			mdutil.EscapeTableCell(renderInlineCode(chk.Name)),
			mdutil.EscapeTableCell(prescreens.RedactSecretsInText(chk.Detail)),
		))
	}
	return out
}

func renderAuditTriggerTable(triggers []perfspecs.TriggerInput) []string {
	out := make([]string, 0, len(triggers)+2)
	out = append(out, "| Category | Path | Reasons |", "| --- | --- | --- |")
	for _, trig := range triggers {
		reasonsText := prescreens.RedactSecretsInText(strings.Join(trig.Reasons, "; "))
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s |",
			mdutil.EscapeTableCell(renderInlineCode(trig.Category)),
			mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(trig.Path))),
			mdutil.EscapeTableCell(reasonsText),
		))
	}
	return out
}

func renderPerfFocusAreas(triggers []skills.PerformanceTrigger) []string {
	focusDomains := perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(triggers))
	if len(focusDomains) == 0 {
		return nil
	}
	out := make([]string, 0, len(focusDomains)+3)
	out = append(out, "", "**Audit Focus Areas:**", "")
	for _, fd := range focusDomains {
		out = append(out, fmt.Sprintf("- **%s:** %s", fd[1], fd[2]))
	}
	return out
}

func renderSecurityAuditSection(enabled, required bool, triggers []skills.SecurityTrigger) []string {
	out := []string{"", "## Security Audit Trigger", ""}
	if !enabled {
		return append(out, "**Security Audit Required:** "+disabledSecurityAuditMD)
	}
	if !required || len(triggers) == 0 {
		return append(out, "**Security Audit Required:** no (no security-sensitive surfaces detected)")
	}
	out = append(out, fmt.Sprintf("**Security Audit Required:** yes (%d trigger(s) detected)", len(triggers)), "")
	return append(out, renderAuditTriggerTable(toSecTriggerInputs(triggers))...)
}

func renderPerformanceAuditSection(enabled, required bool, triggers []skills.PerformanceTrigger) []string {
	out := []string{"", "## Performance Audit Trigger", ""}
	if !enabled {
		return append(out, "**Performance Audit Required:** "+disabledPerformanceAuditMD)
	}
	if !required || len(triggers) == 0 {
		return append(out, "**Performance Audit Required:** no (no performance-sensitive surfaces detected)")
	}
	out = append(out, fmt.Sprintf("**Performance Audit Required:** yes (%d trigger(s) detected)", len(triggers)))
	out = append(out, renderPerfFocusAreas(triggers)...)
	out = append(out, "")
	return append(out, renderAuditTriggerTable(toPerfTriggerInputs(triggers))...)
}

func renderVerifierAuditSection(enabled, required bool, triggers []skills.VerifierTrigger) []string {
	out := []string{"", "## Verifier Audit Trigger", ""}
	if !enabled {
		return append(out, "**Verifier Audit Required:** "+disabledVerifierAuditMD)
	}
	if !required || len(triggers) == 0 {
		return append(out, "**Verifier Audit Required:** no (no CLI/UI/E2E verification surfaces detected)")
	}
	out = append(out, fmt.Sprintf("**Verifier Audit Required:** yes (%d trigger(s) detected)", len(triggers)), "")
	return append(out, renderAuditTriggerTable(toVerifierTriggerInputs(triggers))...)
}

func renderReleaseAuditSection(enabled, required bool, triggers []skills.ReleaseTrigger) []string {
	out := []string{"", "## Release Audit Trigger", ""}
	if !enabled {
		return append(out, "**Release Audit Required:** "+disabledReleaseAuditMD)
	}
	if !required || len(triggers) == 0 {
		return append(out, "**Release Audit Required:** no (no release/packaging surfaces detected)")
	}
	out = append(out, fmt.Sprintf("**Release Audit Required:** yes (%d trigger(s) detected)", len(triggers)), "")
	return append(out, renderAuditTriggerTable(toReleaseTriggerInputs(triggers))...)
}

func renderPrescreensSection(chks []checks.CheckResult, findings []prescreens.PrescreenFinding) []string {
	prescreensRan := len(findings) > 0
	if !prescreensRan {
		for _, c := range chks {
			if c.Name == "secret_scan" || c.Name == "python_compat" || c.Name == "perf_prescreen" || c.Name == "dedup_prescreen" {
				prescreensRan = true
				break
			}
		}
	}
	if !prescreensRan {
		return nil
	}
	out := []string{"", "## Static Pre-Screens", ""}
	if len(findings) == 0 {
		return append(out, "_No static pre-screen findings._")
	}
	out = append(out,
		"| Severity | Category | Rule | Location | Summary | Snippet |",
		"| --- | --- | --- | --- | --- | --- |",
	)
	for _, pf := range findings {
		loc := pf.Path
		if pf.Line != nil {
			loc = fmt.Sprintf("%s:%d", pf.Path, *pf.Line)
		}
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s | %s | %s | %s |",
			mdutil.EscapeTableCell(pf.Severity),
			mdutil.EscapeTableCell(renderInlineCode(pf.Category)),
			mdutil.EscapeTableCell(renderInlineCode(pf.RuleID)),
			mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(loc))),
			mdutil.EscapeTableCell(prescreens.RedactSecretsInText(pf.Summary)),
			mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(pf.Snippet))),
		))
	}
	return out
}

func renderArchitectSpecSection(spec *ArchitectSpecSummary) []string {
	if spec == nil || !spec.Present {
		return nil
	}
	safe := spec.RedactedCopy()
	inlineContent, extraTrunc := truncateUTF8Bytes(safe.Content, maxArchitectSpecInlineBytes)
	truncated := safe.Truncated || extraTrunc

	sourceLabel := strings.TrimSpace(safe.Source)
	if sourceLabel == "" {
		sourceLabel = "branch-store"
	}

	out := []string{
		"",
		"## Architect Spec Contract",
		"",
		fmt.Sprintf("- **Source:** %s", renderInlineCode(sourceLabel)),
	}
	if safe.Revision > 0 {
		out = append(out, fmt.Sprintf("- **Revision:** %s", renderInlineCode(fmt.Sprintf("v%d", safe.Revision))))
	}
	if strings.TrimSpace(safe.UpdatedAt) != "" {
		out = append(out, fmt.Sprintf("- **Updated At:** %s", renderInlineCode(safe.UpdatedAt)))
	}
	if strings.TrimSpace(safe.SpecSHA256) != "" {
		out = append(out, fmt.Sprintf("- **Spec SHA-256:** %s", renderInlineCode(safe.SpecSHA256)))
	}
	if strings.TrimSpace(safe.Path) != "" {
		out = append(out, fmt.Sprintf("- **Spec Path:** %s", renderInlineCode(safe.Path)))
	}
	out = append(out, fmt.Sprintf("- **Owner Check-In Required:** %s", yesNoLabel(safe.OwnerCheckinRequired)))
	if len(safe.OwnerCheckinReasons) > 0 {
		out = append(out, fmt.Sprintf("- **Owner Check-In Reasons:** %s", renderInlineCodeList(safe.OwnerCheckinReasons)))
	}
	if len(safe.Revisions) > 0 {
		out = append(out, "- **Revision History:**")
		for _, rev := range safe.Revisions {
			shaShort := rev.SpecSHA256
			if len(shaShort) > 12 {
				shaShort = shaShort[:12]
			}
			entry := fmt.Sprintf("  - %s (%s)", renderInlineCode(fmt.Sprintf("v%d", rev.Revision)), renderInlineCode(rev.UpdatedAt))
			if strings.TrimSpace(rev.Reason) != "" {
				entry += " — " + mdutil.SanitizeInlineControlChars(rev.Reason)
			}
			if shaShort != "" {
				entry += " (" + renderInlineCode(shaShort) + ")"
			}
			out = append(out, entry)
		}
	}
	out = append(out,
		"- **Drift Verification Instruction:** Reviewers (`code-review`, `verifier`, and `triage`) MUST verify implementation against BOTH `docs.intent` and this `## Architect Spec Contract`. Flag any silent architectural, interface, schema, config, or trust-boundary drift as a Bar finding (or require an explicit `v2` spec revision via `stewardkit spec save --file <scratchpad> --reason \"<why>\"`).",
		"",
	)
	if strings.TrimSpace(inlineContent) != "" {
		out = append(out, mdutil.RenderFencedBlock(inlineContent, "markdown"))
	} else {
		out = append(out, "_No inline Architect Spec content._")
	}
	if truncated {
		if strings.TrimSpace(safe.Path) != "" {
			out = append(out, "", fmt.Sprintf("_Architect Spec inline content truncated to 16 KiB (%d bytes); read the complete specification at %s._", maxArchitectSpecInlineBytes, renderInlineCode(safe.Path)))
		} else {
			out = append(out, "", fmt.Sprintf("_Architect Spec inline content truncated to 16 KiB (%d bytes)._", maxArchitectSpecInlineBytes))
		}
	}
	return out
}

func renderChangedFilesSection(reviewable, exempt []ChangedFile) []string {
	out := []string{"", "## Changed Files", "", fmt.Sprintf("### Reviewable Files (%d)", len(reviewable)), ""}
	if len(reviewable) > 0 {
		for _, cf := range reviewable {
			out = append(out, formatChangedFileBullet(cf))
		}
	} else {
		out = append(out, "_None._")
	}
	out = append(out, "", fmt.Sprintf("### Exempt Files (%d)", len(exempt)), "")
	if len(exempt) > 0 {
		for _, cf := range exempt {
			out = append(out, formatChangedFileBullet(cf))
		}
	} else {
		out = append(out, "_None._")
	}
	return out
}

func renderInteractionRefsSection(refs []InteractionRef) []string {
	if len(refs) == 0 {
		return nil
	}
	out := []string{"", "## Interaction Surface & Repo-Wide References", ""}
	for _, ref := range refs {
		truncNote := ""
		if ref.TimedOut {
			truncNote = " _(timed out)_"
		} else if ref.Truncated {
			truncNote = " _(truncated)_"
		}
		out = append(out,
			fmt.Sprintf("### %s (%s)%s", renderInlineCode(prescreens.RedactSecretsInText(ref.Query)), mdutil.SanitizeInlineControlChars(ref.Source), truncNote),
			"",
		)
		if len(ref.Matches) > 0 {
			refBody := prescreens.RedactSecretsInText(strings.Join(ref.Matches, "\n"))
			out = append(out, mdutil.RenderFencedBlock(refBody, "text"))
		} else if ref.TimedOut {
			out = append(out, "_Matches omitted due to grep query timeout._")
		} else if ref.Truncated {
			out = append(out, "_Matches omitted due to 32 KiB reference cap._")
		} else {
			out = append(out, "_No matches._")
		}
		out = append(out, "")
	}
	return out
}

func hasUserConfigVisibilityWarning(warnings []string) bool {
	for _, w := range warnings {
		low := strings.ToLower(w)
		if strings.Contains(low, "user_config_masked") || strings.Contains(low, "user_config_inaccessible") {
			return true
		}
	}
	return false
}

func filterUserConfigWarnings(warnings []string) []string {
	if len(warnings) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, w := range warnings {
		if seen[w] {
			continue
		}
		low := strings.ToLower(w)
		if strings.Contains(low, "user_config_masked") || strings.Contains(low, "user_config_inaccessible") {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

func renderUserConfigWarningsLines(warnings []string) []string {
	matched := filterUserConfigWarnings(warnings)
	if len(matched) == 0 {
		return nil
	}
	out := make([]string, 0, len(matched))
	for _, w := range matched {
		out = append(out, fmt.Sprintf(
			"> **Warning (User Config):** %s",
			mdutil.SanitizeInlineControlChars(prescreens.RedactSecretsInText(w)),
		))
	}
	return out
}

func appendCoordinatorAndTierMapBlock(
	lines []string,
	headingPrefix string,
	routing *skills.DiffSkillRouting,
	profile string,
	configWarnings ...[]string,
) []string {
	var allWarnings []string
	for _, ws := range configWarnings {
		allWarnings = append(allWarnings, ws...)
	}
	userCfgWarningLines := renderUserConfigWarningsLines(allWarnings)
	if routing == nil {
		if len(userCfgWarningLines) > 0 {
			lines = append(lines, "", headingPrefix+" User Config Warnings", "")
			lines = append(lines, userCfgWarningLines...)
		}
		return lines
	}
	if coordLines := renderCoordinatorRecommendationLines(routing, profile, hasUserConfigVisibilityWarning(allWarnings)); len(coordLines) > 0 {
		lines = append(lines, "", headingPrefix+" Coordinator Binding & Self-Recommendation", "")
		if len(userCfgWarningLines) > 0 {
			lines = append(lines, userCfgWarningLines...)
			lines = append(lines, "")
			userCfgWarningLines = nil
		}
		lines = append(lines, coordLines...)
	}
	if tierMapLines := renderCompactTierMapLines(routing.TierMap); len(tierMapLines) > 0 {
		lines = append(lines, "", headingPrefix+"# Configured Harness Model Tier Map", "")
		if len(userCfgWarningLines) > 0 {
			lines = append(lines, userCfgWarningLines...)
			lines = append(lines, "")
			userCfgWarningLines = nil
		}
		lines = append(lines, tierMapLines...)
	} else if len(userCfgWarningLines) > 0 {
		lines = append(lines, "", headingPrefix+"# Configured Harness Model Tier Map", "")
		lines = append(lines, userCfgWarningLines...)
	}
	return lines
}

func appendSpecialistBindingsBlock(
	lines []string,
	headingPrefix, title string,
	routing *skills.DiffSkillRouting,
	advisoryLines []string,
	profile string,
	includeCoordinatorAndTierMap bool,
	configWarnings ...[]string,
) []string {
	if routing == nil {
		if includeCoordinatorAndTierMap {
			lines = appendCoordinatorAndTierMapBlock(lines, headingPrefix, nil, profile, configWarnings...)
		}
		return lines
	}
	if includeCoordinatorAndTierMap {
		lines = appendCoordinatorAndTierMapBlock(lines, headingPrefix, routing, profile, configWarnings...)
	}
	lines = append(lines, "", headingPrefix+" "+title, "")
	lines = append(lines, advisoryLines...)
	lines = append(lines, renderSpecialistBindingsLines(routing)...)
	if len(routing.TailorRequiredDomains) > 0 {
		lines = append(lines, "", headingPrefix+" Tailored Specialist Actions", "")
		lines = append(lines, renderTailoredSpecialistActionsLines(routing)...)
	}
	return lines
}

// HandoffRenderInput holds all inputs for RenderHandoffBundle.
type HandoffRenderInput struct {
	Mode                     string
	Profile                  string
	Branch                   string
	BaseRef                  string
	BaseSHA                  string
	HeadSHA                  string
	MergeBase                *string
	NonExemptTreeHash        string
	DiffSHA256               string
	FreezeActive             bool
	FreezePath               string
	RequiredReviewPasses     []string
	PendingReceiptRecorded   bool
	PendingReceiptError      string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	SkipChecks               bool
	ReviewableFiles          []ChangedFile
	ExemptFiles              []ChangedFile
	DiffStat                 string
	DiffText                 string
	ZeroChangeExit           bool
	PrevSHA                  *string
	IncrementalDiffStat      string
	IncrementalDiffText      string
	SecurityAuditEnabled     bool
	SecurityAuditRequired    bool
	SecurityTriggers         []skills.SecurityTrigger
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	PerformanceTriggers      []skills.PerformanceTrigger
	VerifierAuditEnabled     bool
	VerifierAuditRequired    bool
	VerifierTriggers         []skills.VerifierTrigger
	ReleaseAuditEnabled      bool
	ReleaseAuditRequired     bool
	ReleaseTriggers          []skills.ReleaseTrigger
	InteractionRefs          []InteractionRef
	SpecialistRouting        *skills.DiffSkillRouting
	LiveRepoContext          *skills.RepoContextPacket
	TestResult               *TestRunResult
	PrescreenFindings        []prescreens.PrescreenFinding
	OrchestrationMode        string
	SimplifyEnabled          bool
	SimplifyRequired         bool
	SimplifyTriggers         []string
	SimplifyMode             bool
	SimplifyScope            string
	OwnerCheckinRequired     bool
	SimplifyReport           *simplify.SimplifyReport
	ArchitectSpec            *ArchitectSpecSummary
	ConfigWarnings           []string
}

func renderRequiredReviewPassesLines(in HandoffRenderInput) []string {
	lines := []string{
		"",
		"## Required Review Passes",
		"",
	}
	hashLabel := "unavailable"
	if strings.TrimSpace(in.NonExemptTreeHash) != "" {
		hashLabel = in.NonExemptTreeHash
	}
	lines = append(lines,
		fmt.Sprintf("- **Non-Exempt Tree Hash (`non_exempt_tree_hash`):** %s", renderInlineCode(prescreens.RedactSecretsInText(hashLabel))),
	)
	if strings.TrimSpace(in.DiffSHA256) != "" {
		lines = append(lines,
			fmt.Sprintf("- **Diff SHA-256:** %s", renderInlineCode(prescreens.RedactSecretsInText(strings.TrimSpace(in.DiffSHA256)))),
		)
	}
	if in.FreezeActive {
		freezeDetail := "active"
		if strings.TrimSpace(in.FreezePath) != "" {
			freezeDetail = fmt.Sprintf("active (%s)", renderInlineCode(prescreens.RedactSecretsInText(strings.TrimSpace(in.FreezePath))))
		}
		lines = append(lines, fmt.Sprintf("- **Sweep Freeze Lockfile:** %s", freezeDetail))
	}
	if strings.TrimSpace(in.PendingReceiptError) != "" {
		safeErr := prescreens.RedactSecretsInText(strings.TrimSpace(in.PendingReceiptError))
		lines = append(lines, fmt.Sprintf(
			"- **Pending Receipt Status:** WARNING — failed to record pending sweep receipt (%s); resolve the store error and re-run `stewardkit sweep-prep` before stamping passes.",
			renderInlineCode(safeErr),
		))
	} else if in.Dirty {
		lines = append(lines, "- **Pending Receipt Status:** not recorded while working tree is dirty — checkpoint-commit and re-run `stewardkit sweep-prep` before stamping passes.")
	} else if in.PendingReceiptRecorded {
		lines = append(lines, "- **Pending Receipt Status:** recorded in external sweep receipt store.")
	} else if strings.TrimSpace(in.NonExemptTreeHash) != "" {
		lines = append(lines, "- **Pending Receipt Status:** not recorded — re-run `stewardkit sweep-prep` before stamping passes.")
	}

	passes := in.RequiredReviewPasses
	if len(passes) == 0 && !in.ZeroChangeExit {
		passes = sweepreceipt.ComputeRequiredReviewPasses(
			false,
			in.SecurityAuditRequired,
			in.PerformanceAuditRequired,
			in.SimplifyRequired,
			in.VerifierAuditRequired,
			in.ReleaseAuditRequired,
			in.Profile,
		)
	}

	baseArg := ""
	if strings.TrimSpace(in.BaseRef) != "" {
		baseArg = " --base " + skills.ShellQuotePOSIXArg(prescreens.RedactSecretsInText(in.BaseRef))
	}
	verifyCmd := fmt.Sprintf("stewardkit sweep-verify%s --json", baseArg)

	if in.ZeroChangeExit || len(passes) == 0 {
		lines = append(lines,
			"",
			fmt.Sprintf("_No review passes required (`zero_change_exit = true`). Verify with %s._", renderInlineCode(verifyCmd)),
		)
		return lines
	}

	lines = append(lines,
		"",
		"All required passes below carry equal standing and MUST complete cleanly (0 findings, `0/0/0/0` tally for audits) and be stamped before `stewardkit sweep-verify` / `git push`:",
		"",
		"| Order | Pass | Stamp Command |",
		"| --- | --- | --- |",
	)
	for i, pass := range passes {
		safePass := prescreens.RedactSecretsInText(pass)
		recTier, recEffort := resolvePassStampTierEffort(pass, in.SpecialistRouting)
		tierEffortArgs := fmt.Sprintf(" --model-tier %s --effort %s", recTier, recEffort)
		var stampCmd string
		switch pass {
		case sweepreceipt.PassSecurityAudit, sweepreceipt.PassPerformanceAudit:
			stampCmd = fmt.Sprintf("stewardkit sweep-stamp --pass %s%s --agent-id <agent-id> --loaded-skill <skill>%s --findings 0 --severity-tally 0/0/0/0", safePass, baseArg, tierEffortArgs)
		case sweepreceipt.PassTriage:
			stampCmd = fmt.Sprintf("stewardkit sweep-stamp --pass %s%s --agent-id <distinct-triager-id> --loaded-skill <skill>%s --findings 0", safePass, baseArg, tierEffortArgs)
		default:
			stampCmd = fmt.Sprintf("stewardkit sweep-stamp --pass %s%s --agent-id <agent-id> --loaded-skill <skill>%s --findings 0", safePass, baseArg, tierEffortArgs)
		}
		lines = append(lines, fmt.Sprintf(
			"| %d | %s | %s |",
			i+1,
			mdutil.EscapeTableCell(renderInlineCode(safePass)),
			mdutil.EscapeTableCell(renderInlineCode(stampCmd)),
		))
	}
	lines = append(lines,
		"",
		wholeClassSiblingEnumerationMandateLine,
		fmt.Sprintf("- **Verify All Required Passes:** %s", renderInlineCode(verifyCmd)),
	)
	return lines
}

// RenderHandoffBundle renders the self-contained Frozen Review Handoff Bundle Markdown document,
// unconditionally redacting matched secrets across diffs, grep hits, prescreen snippets, and test output.
func RenderHandoffBundle(in HandoffRenderInput) string {
	return renderHandoffBundle(in, false)
}

func renderHandoffHeader(in HandoffRenderInput, orchMode string, safeSimplifyTriggers []string) []string {
	lines := []string{
		"# Frozen Review Handoff Bundle",
		"",
		"> Do not attempt to read .git/; the complete frozen diff is provided below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **Base:** %s at %s", renderInlineCode(in.BaseRef), renderInlineCode(in.BaseSHA)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(in.HeadSHA)),
		formatMergeBaseLine(in.MergeBase),
	}
	if in.PrevSHA != nil {
		lines = append(lines, fmt.Sprintf("- **Previous Checkpoint:** %s", renderInlineCode(*in.PrevSHA)))
	}
	scopeLabel := in.SimplifyScope
	if scopeLabel == "" {
		scopeLabel = simplify.ScopeDiff
	}
	if in.SimplifyMode {
		lines = append(lines,
			"- **Simplify Mode:** yes",
			fmt.Sprintf("- **Simplify Scope:** %s", renderInlineCode(prescreens.RedactSecretsInText(scopeLabel))),
			fmt.Sprintf("- **Owner Plan Check-In Required:** %s", yesNoLabel(in.OwnerCheckinRequired)),
		)
	}
	var simplifySummaryLine string
	switch {
	case !in.SimplifyEnabled && !in.SimplifyRequired && !in.SimplifyMode:
		simplifySummaryLine = "- **Simplification:** disabled (`simplify.auto_sweep = false`)"
	case in.SimplifyRequired:
		trigText := "diff candidates detected"
		if len(safeSimplifyTriggers) > 0 {
			trigText = strings.Join(safeSimplifyTriggers, ", ")
		}
		simplifySummaryLine = fmt.Sprintf("- **Simplification:** **REQUIRED** (triggers: %s)", trigText)
	default:
		simplifySummaryLine = "- **Simplification:** not required (0 diff candidates)"
	}
	lines = append(lines,
		fmt.Sprintf("- **Working Tree:** %s", formatWorkingTreeLabel(in.Dirty, in.DirtyFiles)),
		fmt.Sprintf("- **Zero-Change Exit:** %s", yesNoLabel(in.ZeroChangeExit)),
		simplifySummaryLine,
	)
	if in.SimplifyMode && in.OwnerCheckinRequired {
		lines = append(lines, "")
		lines = append(lines, renderOwnerCheckinNotice(scopeLabel)...)
	}
	return append(lines, renderRequiredReviewPassesLines(in)...)
}

func renderHandoffDiffBlocks(in HandoffRenderInput, safeDiffStat, safeDiffText, safeIncStat, safeIncrementalDiffText string) []string {
	lines := []string{"", "## Diff Stat", ""}
	if safeDiffStat != "" {
		lines = append(lines, mdutil.RenderFencedBlock(safeDiffStat, "text"))
	} else {
		lines = append(lines, "_No non-exempt changes._")
	}
	if in.PrevSHA != nil {
		lines = append(lines, "", "## Incremental Fix Diff", "", fmt.Sprintf("- **Range:** %s..%s", renderInlineCode(*in.PrevSHA), renderInlineCode(in.HeadSHA)), "")
		if safeIncStat != "" {
			lines = append(lines, mdutil.RenderFencedBlock(safeIncStat, "text"), "")
		}
		if safeIncrementalDiffText != "" {
			lines = append(lines, mdutil.RenderFencedBlock(safeIncrementalDiffText, "diff"))
		} else {
			lines = append(lines, "_No non-exempt changes since previous checkpoint._")
		}
	}
	lines = append(lines, renderInteractionRefsSection(in.InteractionRefs)...)
	lines = append(lines, "", "## Full Frozen Diff", "")
	if in.ZeroChangeExit || safeDiffText == "" {
		return append(lines, "_No non-exempt changes (zero-change exit)._")
	}
	return append(lines, mdutil.RenderFencedBlock(safeDiffText, "diff"))
}

func renderHandoffBundle(in HandoffRenderInput, alreadyRedacted bool) string {
	orchMode := defaultOrchMode(in.OrchestrationMode)
	safeDiffStat, safeDiffText := in.DiffStat, in.DiffText
	safeIncStat, safeIncrementalDiffText := in.IncrementalDiffStat, in.IncrementalDiffText
	if !alreadyRedacted {
		safeDiffStat = prescreens.RedactSecretsInText(in.DiffStat)
		safeDiffText = prescreens.RedactSecretsInText(in.DiffText)
		safeIncStat = prescreens.RedactSecretsInText(in.IncrementalDiffStat)
		safeIncrementalDiffText = prescreens.RedactSecretsInText(in.IncrementalDiffText)
	}

	safeSimplifyTriggers := make([]string, len(in.SimplifyTriggers))
	for i, trig := range in.SimplifyTriggers {
		safeSimplifyTriggers[i] = mdutil.SanitizeInlineControlChars(prescreens.RedactSecretsInText(trig))
	}

	lines := renderHandoffHeader(in, orchMode, safeSimplifyTriggers)
	lines = append(lines, "", "## Pre-Sweep Verification", "")
	lines = append(lines, renderChecksSection(in.Checks, in.SkipChecks)...)
	lines = append(lines, renderSecurityAuditSection(in.SecurityAuditEnabled, in.SecurityAuditRequired, in.SecurityTriggers)...)
	lines = append(lines, renderPerformanceAuditSection(in.PerformanceAuditEnabled, in.PerformanceAuditRequired, in.PerformanceTriggers)...)
	lines = append(lines, renderVerifierAuditSection(in.VerifierAuditEnabled, in.VerifierAuditRequired, in.VerifierTriggers)...)
	lines = append(lines, renderReleaseAuditSection(in.ReleaseAuditEnabled, in.ReleaseAuditRequired, in.ReleaseTriggers)...)

	if in.SimplifyRequired && !in.SimplifyMode {
		trigSummary := "diff candidates detected"
		if len(safeSimplifyTriggers) > 0 {
			trigSummary = strings.Join(safeSimplifyTriggers, ", ")
		}
		lines = append(lines, "", "## Simplification Trigger", "", fmt.Sprintf("**Simplification Required:** yes (%s)", trigSummary), "", renderSimplifyTriggerGuidance(in.Profile, orchMode))
		if len(safeSimplifyTriggers) > 0 {
			lines = append(lines, "")
			for _, trig := range safeSimplifyTriggers {
				lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(trig)))
			}
		}
	}

	lines = append(lines, renderPrescreensSection(in.Checks, in.PrescreenFindings)...)
	if in.SimplifyMode || in.SimplifyRequired {
		lines = append(lines, "", "## Simplification & Deduplication Candidates", "")
		lines = append(lines, renderSimplifyCandidatesSection(in.SimplifyReport)...)
	}
	if in.LiveRepoContext != nil {
		lines = append(lines, "", "## Live Repo-Context Packet", "")
		lines = append(lines, renderLiveRepoContextLines(in.LiveRepoContext)...)
	}
	if in.SpecialistRouting != nil {
		lines = append(lines, "", "## Per-Task Focus Overlay", "")
		lines = append(lines, renderPerTaskOverlayLines(in.Mode, in.Profile, orchMode, in.Branch, in.BaseRef, in.HeadSHA, in.SpecialistRouting, in.SecurityAuditRequired, in.PerformanceAuditRequired, in.SimplifyRequired, in.VerifierAuditRequired, in.ReleaseAuditRequired)...)
		var advisory []string
		if (in.SimplifyMode || in.SimplifyRequired) && in.Profile == "light" {
			advisory = []string{renderLightProfileSimplifyAdvisory(orchMode), ""}
		}
		lines = appendSpecialistBindingsBlock(lines, "##", "Recommended Specialist Bindings", in.SpecialistRouting, advisory, in.Profile, true, in.ConfigWarnings)
	} else if len(filterUserConfigWarnings(in.ConfigWarnings)) > 0 {
		lines = appendCoordinatorAndTierMapBlock(lines, "##", nil, in.Profile, in.ConfigWarnings)
	}
	if in.TestResult != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestResult)...)
	}
	lines = append(lines, renderArchitectSpecSection(in.ArchitectSpec)...)

	lines = append(lines, renderChangedFilesSection(in.ReviewableFiles, in.ExemptFiles)...)
	lines = append(lines, renderHandoffDiffBlocks(in, safeDiffStat, safeDiffText, safeIncStat, safeIncrementalDiffText)...)
	if in.SimplifyMode || in.SimplifyRequired {
		lines = append(lines, "", "## Lossless Simplification Guardrails", "")
		lines = append(lines, renderLosslessGuardrailsSection(in.OwnerCheckinRequired)...)
	}

	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func renderTestRunSection(tr *TestRunResult) []string {
	var statusLabel, exitLabel string
	switch {
	case tr.TimedOut:
		statusLabel = "TIMED OUT"
		exitLabel = "timeout"
	case tr.Passed:
		statusLabel = "PASS"
		if tr.ExitCode != nil {
			exitLabel = strconv.Itoa(*tr.ExitCode)
		} else {
			exitLabel = "None"
		}
	default:
		statusLabel = "FAIL"
		if tr.ExitCode != nil {
			exitLabel = strconv.Itoa(*tr.ExitCode)
		} else {
			exitLabel = "None"
		}
	}
	cmdStr := prescreens.SanitizeSubprocessErrorText(strings.Join(tr.Command, " "))
	lines := []string{
		fmt.Sprintf("- **Command:** %s", renderInlineCode(cmdStr)),
		fmt.Sprintf("- **Status:** %s (exit `%s`, %.2fs)", renderInlineCode(statusLabel), exitLabel, tr.DurationSec),
	}
	if tr.Truncated {
		lines = append(lines, "- **Output:** _truncated to last 16 KiB_")
	}
	lines = append(lines, "")
	if tr.OutputExcerpt != "" {
		safeExcerpt := prescreens.SanitizeSubprocessErrorText(tr.OutputExcerpt)
		lines = append(lines, mdutil.RenderFencedBlock(safeExcerpt, "text"))
	} else {
		lines = append(lines, "_No command output._")
	}
	return lines
}

// BaselineRenderInput holds all inputs for RenderBaselineBundle.
type BaselineRenderInput struct {
	Mode                     string
	Profile                  string
	Branch                   string
	HeadSHA                  string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	SkipChecks               bool
	TotalTrackedFiles        int
	ExcludedFilesCount       int
	TotalBytes               int
	MaxBytes                 int
	Chunks                   []BaselineChunk
	SecurityAuditRequired    bool
	TestRun                  *TestRunResult
	SecurityAuditEnabled     bool
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	OrchestrationMode        string
	LiveRepoContext          *skills.RepoContextPacket
	SimplifyMode             bool
	SimplifyScope            string
	OwnerCheckinRequired     bool
	SimplifyReport           *simplify.SimplifyReport
	SpecialistRouting        *skills.DiffSkillRouting
	ConfigWarnings           []string
}

func renderBaselineChunkPlan(in BaselineRenderInput) []string {
	lines := []string{"", "## Chunk Dispatch Plan", ""}
	if len(in.Chunks) == 0 {
		return append(lines, "_No non-exempt tracked files to review._")
	}
	lines = append(lines,
		"| Chunk | Subsystem | Files | Bytes | Oversized | Security Audit | Performance Audit | Specialists |",
		"| --- | --- | --- | --- | --- | --- | --- | --- |",
	)
	for _, chunk := range in.Chunks {
		lines = append(lines, fmt.Sprintf(
			"| %d | %s | %d | %d | %s | %s | %s | %s |",
			chunk.Index,
			mdutil.EscapeTableCell(renderInlineCode(prescreens.RedactSecretsInText(chunk.Subsystem))),
			len(chunk.Files),
			chunk.TotalBytes,
			yesNoLabel(chunk.Oversized),
			auditRequiredLabel(in.SecurityAuditEnabled, chunk.SecurityAuditRequired, "disabled"),
			auditRequiredLabel(in.PerformanceAuditEnabled, chunk.PerformanceAuditRequired, "disabled"),
			mdutil.EscapeTableCell(formatChunkSpecialistsSummary(chunk.SpecialistRouting)),
		))
	}
	for _, chunk := range in.Chunks {
		safeSub := prescreens.RedactSecretsInText(chunk.Subsystem)
		lines = append(lines,
			"",
			fmt.Sprintf("### Chunk %d: %s", chunk.Index, renderInlineCode(safeSub)),
			"",
			fmt.Sprintf("- **Subsystem:** %s", renderInlineCode(safeSub)),
			fmt.Sprintf("- **Files:** %d", len(chunk.Files)),
			fmt.Sprintf("- **Total Bytes:** %d", chunk.TotalBytes),
			fmt.Sprintf("- **Oversized:** %s", yesNoLabel(chunk.Oversized)),
			fmt.Sprintf("- **Security Audit Required:** %s", auditRequiredLabel(in.SecurityAuditEnabled, chunk.SecurityAuditRequired, disabledSecurityAuditMD)),
			fmt.Sprintf("- **Performance Audit Required:** %s", auditRequiredLabel(in.PerformanceAuditEnabled, chunk.PerformanceAuditRequired, disabledPerformanceAuditMD)),
		)
		if len(chunk.SecurityTriggers) > 0 {
			lines = append(lines, "", "#### Security Triggers", "")
			lines = append(lines, renderAuditTriggerTable(toSecTriggerInputs(chunk.SecurityTriggers))...)
		}
		if len(chunk.PerformanceTriggers) > 0 {
			lines = append(lines, "", "#### Performance Triggers", "")
			lines = append(lines, renderAuditTriggerTable(toPerfTriggerInputs(chunk.PerformanceTriggers))...)
		}
		lines = appendSpecialistBindingsBlock(lines, "####", "Recommended Specialist Bindings", chunk.SpecialistRouting, nil, in.Profile, false)
		lines = append(lines, "", "#### Assigned Files", "")
		for _, relPath := range chunk.Files {
			lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(prescreens.RedactSecretsInText(relPath))))
		}
	}
	return lines
}

func renderBaselineAuditSummary(in BaselineRenderInput) []string {
	lines := []string{"", "## Security Audit Trigger", ""}
	if !in.SecurityAuditEnabled {
		lines = append(lines, "**Security Audit Required:** "+disabledSecurityAuditMD)
	} else if in.SecurityAuditRequired {
		var secChunks []string
		secTriggerCount := 0
		for _, ch := range in.Chunks {
			if ch.SecurityAuditRequired {
				secChunks = append(secChunks, strconv.Itoa(ch.Index))
			}
			secTriggerCount += len(ch.SecurityTriggers)
		}
		lines = append(lines, fmt.Sprintf("**Security Audit Required:** yes (%d trigger(s) across chunk(s): %s)", secTriggerCount, strings.Join(secChunks, ", ")))
	} else {
		lines = append(lines, "**Security Audit Required:** no (no security-sensitive surfaces detected)")
	}

	lines = append(lines, "", "## Performance Audit Trigger", "")
	if !in.PerformanceAuditEnabled {
		lines = append(lines, "**Performance Audit Required:** "+disabledPerformanceAuditMD)
	} else if in.PerformanceAuditRequired {
		var perfChunks []string
		var allPerfTriggers []skills.PerformanceTrigger
		for _, ch := range in.Chunks {
			if ch.PerformanceAuditRequired {
				perfChunks = append(perfChunks, strconv.Itoa(ch.Index))
			}
			allPerfTriggers = append(allPerfTriggers, ch.PerformanceTriggers...)
		}
		lines = append(lines, fmt.Sprintf("**Performance Audit Required:** yes (%d trigger(s) across chunk(s): %s)", len(allPerfTriggers), strings.Join(perfChunks, ", ")))
		lines = append(lines, renderPerfFocusAreas(allPerfTriggers)...)
	} else {
		lines = append(lines, "**Performance Audit Required:** no (no performance-sensitive surfaces detected)")
	}
	return lines
}

func selectBaselineTopCoordinatorRouting(in BaselineRenderInput) *skills.DiffSkillRouting {
	if in.SecurityAuditRequired {
		for _, ch := range in.Chunks {
			if ch.SecurityAuditRequired && ch.SpecialistRouting != nil &&
				(ch.SpecialistRouting.CoordinatorRecommendation != nil || len(ch.SpecialistRouting.TierMap) > 0) {
				return ch.SpecialistRouting
			}
		}
	}
	for _, ch := range in.Chunks {
		if ch.SpecialistRouting != nil &&
			(ch.SpecialistRouting.CoordinatorRecommendation != nil || len(ch.SpecialistRouting.TierMap) > 0) {
			return ch.SpecialistRouting
		}
	}
	if in.SpecialistRouting != nil &&
		(in.SpecialistRouting.CoordinatorRecommendation != nil || len(in.SpecialistRouting.TierMap) > 0) {
		return in.SpecialistRouting
	}
	return nil
}

// RenderBaselineBundle renders the self-contained Baseline Whole-Repo Sweep Bundle Markdown document.
func RenderBaselineBundle(in BaselineRenderInput) string {
	orchMode := defaultOrchMode(in.OrchestrationMode)
	lines := []string{
		"# Baseline Whole-Repo Sweep Bundle",
		"",
		"> Do not attempt to read .git/; review only the assigned chunk files listed below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(in.HeadSHA)),
		fmt.Sprintf("- **Working Tree:** %s", formatWorkingTreeLabel(in.Dirty, in.DirtyFiles)),
		fmt.Sprintf("- **Tracked Files:** %d", in.TotalTrackedFiles),
		fmt.Sprintf("- **Excluded Files:** %d", in.ExcludedFilesCount),
		fmt.Sprintf("- **Total Included Bytes:** %d", in.TotalBytes),
		fmt.Sprintf("- **Max Bytes Per Chunk:** %d", in.MaxBytes),
		fmt.Sprintf("- **Chunks:** %d", len(in.Chunks)),
		fmt.Sprintf("- **Security Audit Required:** %s", auditRequiredLabel(in.SecurityAuditEnabled, in.SecurityAuditRequired, disabledSecurityAuditMD)),
		fmt.Sprintf("- **Performance Audit Required:** %s", auditRequiredLabel(in.PerformanceAuditEnabled, in.PerformanceAuditRequired, disabledPerformanceAuditMD)),
	}
	if in.SimplifyMode {
		scopeLabel := in.SimplifyScope
		if scopeLabel == "" {
			scopeLabel = simplify.ScopeBaseline
		}
		lines = append(lines,
			"- **Simplify Mode:** yes",
			fmt.Sprintf("- **Simplify Scope:** %s", renderInlineCode(prescreens.RedactSecretsInText(scopeLabel))),
			fmt.Sprintf("- **Owner Plan Check-In Required:** %s", yesNoLabel(in.OwnerCheckinRequired)),
		)
		if in.OwnerCheckinRequired {
			lines = append(lines, "")
			lines = append(lines, renderOwnerCheckinNotice(scopeLabel)...)
		}
	}
	lines = append(lines, "", "## Pre-Sweep Verification", "")
	lines = append(lines, renderChecksSection(in.Checks, in.SkipChecks)...)
	lines = append(lines, renderBaselineAuditSummary(in)...)

	if topRouting := selectBaselineTopCoordinatorRouting(in); topRouting != nil {
		lines = appendCoordinatorAndTierMapBlock(lines, "##", topRouting, in.Profile, in.ConfigWarnings)
	} else if len(filterUserConfigWarnings(in.ConfigWarnings)) > 0 {
		lines = appendCoordinatorAndTierMapBlock(lines, "##", nil, in.Profile, in.ConfigWarnings)
	}

	if in.SimplifyMode {
		lines = append(lines, "", "## Simplification & Deduplication Candidates", "")
		lines = append(lines, renderSimplifyCandidatesSection(in.SimplifyReport)...)
		var advisory []string
		if in.Profile == "light" {
			advisory = []string{renderLightProfileSimplifyAdvisory(orchMode), ""}
		}
		lines = appendSpecialistBindingsBlock(lines, "##", "Simplification Specialist Bindings", in.SpecialistRouting, advisory, in.Profile, false)
		lines = append(lines, "", "## Lossless Simplification Guardrails", "")
		lines = append(lines, renderLosslessGuardrailsSection(in.OwnerCheckinRequired)...)
	}
	if in.LiveRepoContext != nil {
		lines = append(lines, "", "## Live Repo-Context Packet", "")
		lines = append(lines, renderLiveRepoContextLines(in.LiveRepoContext)...)
	}
	if in.TestRun != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestRun)...)
	}

	lines = append(lines, renderBaselineChunkPlan(in)...)
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

// PreCommitRenderInput holds all inputs for RenderPreCommitBundle.
type PreCommitRenderInput struct {
	Mode                     string
	Profile                  string
	Branch                   string
	BaseRef                  string
	BaseSHA                  string
	HeadSHA                  string
	MergeBase                *string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	SkipChecks               bool
	ReviewableFiles          []ChangedFile
	ExemptFiles              []ChangedFile
	BlockedFiles             []string
	DiffStat                 string
	DiffText                 string
	ZeroChangeExit           bool
	SecurityAuditEnabled     bool
	SecurityAuditRequired    bool
	SecurityTriggers         []skills.SecurityTrigger
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	PerformanceTriggers      []skills.PerformanceTrigger
	VerifierAuditEnabled     bool
	VerifierAuditRequired    bool
	VerifierTriggers         []skills.VerifierTrigger
	ReleaseAuditEnabled      bool
	ReleaseAuditRequired     bool
	ReleaseTriggers          []skills.ReleaseTrigger
	InteractionRefs          []InteractionRef
	SpecialistRouting        *skills.DiffSkillRouting
	LiveRepoContext          *skills.RepoContextPacket
	TestResult               *TestRunResult
	PrescreenFindings        []prescreens.PrescreenFinding
	OrchestrationMode        string
	PriorFindings            *PreCommitPriorFindings
	PriorFindingsError       string
	SiblingSurface           []SiblingSurfaceDir
	ContractDriftPaths       []string
	ArchitectSpec            *ArchitectSpecSummary
	ConfigWarnings           []string
}

func renderPriorFindingsSection(pf *PreCommitPriorFindings, errNote string, alreadyRedacted bool) []string {
	var out []string
	if errNote != "" {
		safeErr := prescreens.SanitizeSubprocessErrorText(errNote)
		out = append(out, fmt.Sprintf("> **Warning:** Unable to read active findings ledger: %s", mdutil.SanitizeInlineControlChars(safeErr)))
		return out
	}
	if pf == nil {
		out = append(out, "_Prior findings summary unavailable._")
		return out
	}

	storageLabel := pf.StorageMode
	if storageLabel == "" {
		storageLabel = "none"
	}
	out = append(out, fmt.Sprintf("- **Storage Mode:** %s", renderInlineCode(storageLabel)))
	if pf.File != "" {
		out = append(out, fmt.Sprintf("- **Ledger File:** %s", renderInlineCode(pf.File)))
	}
	out = append(out, fmt.Sprintf(
		"- **Counts:** %d open | %d follow-up | %d closed | %d dropped",
		pf.OpenCount,
		pf.OpenFollowupCount,
		pf.ClosedCount,
		pf.DroppedCount,
	))

	if pf.FollowupCheckinRequired {
		out = append(out, fmt.Sprintf(
			"- **Follow-Up Check-In Required:** %d open follow-up(s) exceed `hygiene.max_followups_before_checkin` — pause and check in with owner.",
			pf.OpenFollowupCount,
		))
	}
	if len(pf.MissingDropReasons) > 0 {
		idParts := make([]string, len(pf.MissingDropReasons))
		for i, id := range pf.MissingDropReasons {
			if !alreadyRedacted {
				id = prescreens.RedactSecretsInText(id)
			}
			idParts[i] = renderInlineCode(id)
		}
		out = append(out, fmt.Sprintf(
			"- **Missing Drop Reasons:** Dropped finding(s) missing required drop reason: %s",
			strings.Join(idParts, ", "),
		))
	}

	out = append(out, "")
	if len(pf.Items) == 0 {
		if !pf.Exists {
			out = append(out, fmt.Sprintf("_No prior findings ledger present (storage mode: %s)._", renderInlineCode(storageLabel)))
		} else {
			out = append(out, "_No prior active findings recorded in ledger._")
		}
		return out
	}

	out = append(out,
		"Verify uncommitted fixes close open items and introduce zero regressions against previously closed/open/follow-up findings:",
		"",
		"| ID | Category | Triage | Status | Summary |",
		"| --- | --- | --- | --- | --- |",
	)
	for _, rawItem := range pf.Items {
		item := rawItem
		if !alreadyRedacted {
			item = redactFindingItem(rawItem)
		}
		triageCell := item.Triage
		if triageCell == "" {
			triageCell = "-"
		} else {
			triageCell = renderInlineCode(triageCell)
		}
		out = append(out, fmt.Sprintf(
			"| %s | %s | %s | %s | %s |",
			mdutil.EscapeTableCell(renderInlineCode(item.ID)),
			mdutil.EscapeTableCell(renderInlineCode(item.Category)),
			mdutil.EscapeTableCell(triageCell),
			mdutil.EscapeTableCell(renderInlineCode(item.Status)),
			mdutil.EscapeTableCell(item.Summary),
		))
	}
	return out
}

// RenderPreCommitBundle renders the self-contained Pre-Commit Fix-Verification
// Handoff Bundle Markdown document (`stewardkit sweep-prep --pre-commit`),
// unconditionally redacting matched secrets across diffs, stats, grep hits,
// prescreen snippets, prior findings summaries, and test output.
func RenderPreCommitBundle(in PreCommitRenderInput) string {
	return renderPreCommitBundle(in, false)
}

func renderPreCommitHeader(in PreCommitRenderInput, orchMode string) []string {
	baseSHALabel := in.BaseSHA
	if baseSHALabel == "" {
		if in.HeadSHA != "" {
			baseSHALabel = "(unresolved)"
		} else {
			baseSHALabel = "(unborn)"
		}
	}
	headSHALabel := in.HeadSHA
	if headSHALabel == "" {
		headSHALabel = "(unborn)"
	}

	lines := []string{
		"# Pre-Commit Fix-Verification Handoff Bundle",
		"",
		"> Do not attempt to read .git/; the complete uncommitted pre-commit diff and prior findings checklist are provided below.",
		"",
		fmt.Sprintf("- **Mode:** %s", renderInlineCode(in.Mode)),
	}
	if in.Profile != "" {
		lines = append(lines, fmt.Sprintf("- **Profile:** %s", renderInlineCode(in.Profile)))
	}
	return append(lines,
		fmt.Sprintf("- **Orchestration Mode:** %s", renderInlineCode(orchMode)),
		"- **Pre-Commit Mode:** yes",
		fmt.Sprintf("- **Branch:** %s", renderInlineCode(in.Branch)),
		fmt.Sprintf("- **Base:** %s at %s", renderInlineCode(in.BaseRef), renderInlineCode(baseSHALabel)),
		fmt.Sprintf("- **HEAD:** %s", renderInlineCode(headSHALabel)),
		formatMergeBaseLine(in.MergeBase),
		fmt.Sprintf("- **Working Tree:** %s", formatWorkingTreeLabel(in.Dirty, in.DirtyFiles)),
		fmt.Sprintf("- **Zero-Change Exit:** %s", yesNoLabel(in.ZeroChangeExit)),
	)
}

func renderPreCommitSiblingGateSection(in PreCommitRenderInput) []string {
	baseArg := ""
	if strings.TrimSpace(in.BaseRef) != "" {
		baseArg = " --base " + skills.ShellQuotePOSIXArg(prescreens.RedactSecretsInText(in.BaseRef))
	}
	fixTier, fixEffort := resolvePassStampTierEffort(sweepreceipt.PassFixVerify, in.SpecialistRouting)
	fixStampCmd := fmt.Sprintf(
		"stewardkit sweep-stamp --pre-commit --pass fix-verify%s --agent-id <distinct-triager-id> --loaded-skill <skill> --model-tier %s --effort %s --siblings-checked <N> --findings 0",
		baseArg,
		fixTier,
		fixEffort,
	)

	lines := []string{
		"",
		"## Mandatory Sibling-Class Verification Gate",
		"",
		"- **Fail-Closed Pre-Commit Rejection Rule:** Pre-Commit Fix-Verification Triage MUST verify a `Sibling-Class Coverage Table` covering every sibling sink/caller in the touched package/surface and return **`FAIL`** if the fix patched only 1 site of a multi-site class.",
		fmt.Sprintf("- **Required Stamp Command:** %s (if `--siblings-checked 0`, also pass `--sibling-scope-note \"<reason>\"`).", renderInlineCode(fixStampCmd)),
	}

	if len(in.SiblingSurface) > 0 {
		lines = append(lines, "", "### Touched Directories & Sibling Files", "")
		for _, entry := range in.SiblingSurface {
			safeDir := prescreens.RedactSecretsInText(entry.Directory)
			lines = append(lines, fmt.Sprintf("- **Directory %s** (touched: %s):", renderInlineCode(safeDir), renderInlineCodeList(entry.TouchedFiles)))
			if len(entry.SiblingFiles) == 0 {
				lines = append(lines, "  - _No other tracked regular sibling files in this directory._")
				continue
			}
			for _, sib := range entry.SiblingFiles {
				lines = append(lines, fmt.Sprintf("  - %s", renderInlineCode(prescreens.RedactSecretsInText(sib))))
			}
			if entry.Truncated {
				lines = append(lines, "  - _(sibling list truncated to bounded cap)_")
			}
		}
	}

	lines = append(lines,
		"",
		"## Pre-Commit Fix-Verification Stamp",
		"",
		fmt.Sprintf("- **Stamp Command:** %s", renderInlineCode(fixStampCmd)),
	)
	return lines
}

func renderPreCommitSpecContractDriftSection(in PreCommitRenderInput) []string {
	driftPaths := in.ContractDriftPaths
	if driftPaths == nil {
		driftPaths = collectSpecContractDriftPaths(in.ReviewableFiles, nil, false)
	}
	if len(driftPaths) == 0 {
		return nil
	}
	return []string{
		"",
		"## Spec & Skill-Contract Drift Alert",
		"",
		fmt.Sprintf("- **Contract-Sensitive Files Touched:** %s", renderInlineCodeList(driftPaths)),
		"- **Fail-Closed Pre-Commit Rejection Rule:** Pre-Commit Fix-Verification Triage MUST return **`FAIL`** if any documented CLI/API contract, guardrail, or workflow rule was restricted, blocked, or downgraded without explicit owner approval. Never resolve a sweep finding by disabling or downgrading a documented user flow without owner sign-off.",
	}
}

func renderPreCommitBundle(in PreCommitRenderInput, alreadyRedacted bool) string {
	orchMode := defaultOrchMode(in.OrchestrationMode)
	safeDiffStat, safeDiffText := in.DiffStat, in.DiffText
	if !alreadyRedacted {
		safeDiffStat = prescreens.RedactSecretsInText(in.DiffStat)
		safeDiffText = prescreens.RedactSecretsInText(in.DiffText)
	}

	lines := renderPreCommitHeader(in, orchMode)
	lines = append(lines, "", "## Pre-Sweep Verification", "")
	lines = append(lines, renderChecksSection(in.Checks, in.SkipChecks)...)
	lines = append(lines, "", "## Prior Findings Regression Checklist", "")
	lines = append(lines, renderPriorFindingsSection(in.PriorFindings, in.PriorFindingsError, alreadyRedacted)...)
	lines = append(lines, renderSecurityAuditSection(in.SecurityAuditEnabled, in.SecurityAuditRequired, in.SecurityTriggers)...)
	lines = append(lines, renderPerformanceAuditSection(in.PerformanceAuditEnabled, in.PerformanceAuditRequired, in.PerformanceTriggers)...)
	lines = append(lines, renderVerifierAuditSection(in.VerifierAuditEnabled, in.VerifierAuditRequired, in.VerifierTriggers)...)
	lines = append(lines, renderReleaseAuditSection(in.ReleaseAuditEnabled, in.ReleaseAuditRequired, in.ReleaseTriggers)...)
	lines = append(lines, renderPrescreensSection(in.Checks, in.PrescreenFindings)...)

	if !in.ZeroChangeExit {
		lines = append(lines, renderPreCommitSiblingGateSection(in)...)
		lines = append(lines, renderPreCommitSpecContractDriftSection(in)...)
	}

	if in.LiveRepoContext != nil {
		lines = append(lines, "", "## Live Repo-Context Packet", "")
		lines = append(lines, renderLiveRepoContextLines(in.LiveRepoContext)...)
	}
	if in.SpecialistRouting != nil {
		lines = append(lines, "", "## Per-Task Focus Overlay", "")
		lines = append(lines, renderPerTaskOverlayLines(in.Mode, in.Profile, orchMode, in.Branch, in.BaseRef, in.HeadSHA, in.SpecialistRouting, in.SecurityAuditRequired, in.PerformanceAuditRequired, false, in.VerifierAuditRequired, in.ReleaseAuditRequired)...)
		var advisory []string
		if in.Profile == "light" {
			advisory = []string{"_Light profile (`profile = light`): independent triage is skipped by policy; specialist bindings below remain available for review._", ""}
		} else if orchMode == "single-agent" {
			advisory = []string{"- **Single-Agent Triage Hat:** `orchestration_mode = single-agent` — perform pre-commit fix-verification triage sequentially against the Prior Findings Regression Checklist without subagent delegation.", ""}
		}
		lines = appendSpecialistBindingsBlock(lines, "##", "Recommended Specialist Bindings", in.SpecialistRouting, advisory, in.Profile, true, in.ConfigWarnings)
	} else if len(filterUserConfigWarnings(in.ConfigWarnings)) > 0 {
		lines = appendCoordinatorAndTierMapBlock(lines, "##", nil, in.Profile, in.ConfigWarnings)
	}
	if in.TestResult != nil {
		lines = append(lines, "", "## Verification & Test Run", "")
		lines = append(lines, renderTestRunSection(in.TestResult)...)
	}
	lines = append(lines, renderArchitectSpecSection(in.ArchitectSpec)...)

	lines = append(lines, renderChangedFilesSection(in.ReviewableFiles, in.ExemptFiles)...)
	if len(in.BlockedFiles) > 0 {
		lines = append(lines, "", fmt.Sprintf("### Blocked Files Excluded (%d)", len(in.BlockedFiles)), "", "_Files matching `git.blocked_staged_globs` are omitted from the diff to prevent secret leakage._", "")
		for _, p := range in.BlockedFiles {
			lines = append(lines, fmt.Sprintf("- %s", renderInlineCode(prescreens.RedactSecretsInText(p))))
		}
	}

	lines = append(lines, "", "## Uncommitted Pre-Commit Diff", "")
	if in.ZeroChangeExit || (safeDiffStat == "" && safeDiffText == "") {
		lines = append(lines, "_No non-exempt uncommitted changes (zero-change exit)._")
	} else {
		if safeDiffStat != "" {
			lines = append(lines, "### Diff Stat", "", mdutil.RenderFencedBlock(safeDiffStat, "text"), "")
		}
		if safeDiffText != "" {
			lines = append(lines, "### Diff", "", mdutil.RenderFencedBlock(safeDiffText, "diff"))
		} else {
			lines = append(lines, "_No non-exempt diff content._")
		}
	}

	lines = append(lines, renderInteractionRefsSection(in.InteractionRefs)...)
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}
