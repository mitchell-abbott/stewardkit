package skills

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// CoordinatorEscalationSignals captures deterministic complexity signals that
// trigger coordinator +1 tier escalation (min flagship / high, cap frontier / high).
type CoordinatorEscalationSignals struct {
	IsPlanning            bool
	HighStakesWorkflow    bool
	SameSpotConflict      bool
	Round                 int
	PrevSHA               string
	OpenFindings          int
	FreezeActive          bool
	SecurityAuditRequired bool
	StrictProfile         bool
	KeptSecurityFindings  bool
	IsBaseline            bool
}

// CoordinatorRecommendation captures the deterministic phase-aware coordinator
// model/effort recommendation, bound skill metadata, and configured tier_map models.
type CoordinatorRecommendation struct {
	Tier          string                `json:"tier"`
	Effort        string                `json:"effort"`
	Phase         string                `json:"phase"` // "routine" | "escalated"
	Reason        string                `json:"reason"`
	Binding       *DomainSkillMatchJSON `json:"binding,omitempty"`
	TierMapModels map[string][]string   `json:"tier_map_models,omitempty"`
}

// RedactedCopy returns a deep copy of CoordinatorRecommendation with
// defense-in-depth secret redaction applied.
func (c CoordinatorRecommendation) RedactedCopy() CoordinatorRecommendation {
	var binding *DomainSkillMatchJSON
	if c.Binding != nil {
		cp := c.Binding.RedactedCopy()
		binding = &cp
	}
	return CoordinatorRecommendation{
		Tier:          prescreens.RedactSecretsInText(c.Tier),
		Effort:        prescreens.RedactSecretsInText(c.Effort),
		Phase:         prescreens.RedactSecretsInText(c.Phase),
		Reason:        prescreens.RedactSecretsInText(c.Reason),
		Binding:       binding,
		TierMapModels: redactTierMapModels(c.TierMapModels),
	}
}

// MarshalJSON serializes CoordinatorRecommendation with SetEscapeHTML(false)
// and defense-in-depth secret redaction.
func (c CoordinatorRecommendation) MarshalJSON() ([]byte, error) {
	type coordinatorRecAlias CoordinatorRecommendation
	return prescreens.MarshalJSONNoEscape(coordinatorRecAlias(c.RedactedCopy()))
}

func redactTierMapModels(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[prescreens.RedactSecretsInText(k)] = prescreens.RedactStringSlice(v)
	}
	return out
}

// ParseStrictHarnessFilter parses repeatable/comma-separated harness filter
// values, failing closed on empty/blank tokens or unknown harness IDs against
// internal/harnesses. Returns canonical deduplicated harness IDs.
func ParseStrictHarnessFilter(rawValues []string) ([]string, error) {
	if len(rawValues) == 0 {
		return nil, newSkillsError("at least one harness must be specified")
	}
	parts := make([]string, 0, len(rawValues))
	for _, item := range rawValues {
		for _, part := range strings.Split(item, ",") {
			cleaned := strings.TrimSpace(part)
			if cleaned == "" {
				return nil, newSkillsError("harness ID must be non-empty")
			}
			parts = append(parts, cleaned)
		}
	}
	return normalizeSelectedHarnesses(parts)
}

// ResolveHarnessFilter resolves an optional harness filter from explicit CLI
// flags (when explicitSet is true) or the STEWARDKIT_HARNESS environment
// variable. Unset/empty STEWARDKIT_HARNESS returns (nil, nil) meaning all
// configured non-empty harnesses are included; explicit blank/unknown tokens
// or non-empty invalid STEWARDKIT_HARNESS values (e.g. ",,,", "unknown") fail
// closed against internal/harnesses.
func ResolveHarnessFilter(explicit []string, explicitSet bool, env map[string]string) ([]string, error) {
	if explicitSet || len(explicit) > 0 {
		return ParseStrictHarnessFilter(explicit)
	}
	var envVal string
	if env != nil {
		envVal = env["STEWARDKIT_HARNESS"]
	} else {
		envVal = os.Getenv("STEWARDKIT_HARNESS")
	}
	if envVal == "" {
		return nil, nil
	}
	return ParseStrictHarnessFilter([]string{envVal})
}

func buildValidatedCoordinatorMatch(
	meta TailoredSkillMeta,
	displayPath string,
	storage TailoredStorageKind,
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) *DomainSkillMatch {
	cleanMeta := sanitizeTailoredMeta(meta)
	name := strings.TrimSpace(cleanMeta.Name)
	if name == "" {
		name = "stewardkit-tailored-coordinator"
	}
	dm := DomainSkillMatch{
		Domain:  "coordinator",
		Query:   DomainQuery("coordinator"),
		Files:   []string{},
		Matched: true,
		Matches: []SkillMatch{},
		Source:  string(storage),
		TailoredSkill: &TailoredSkillBinding{
			Name:                 name,
			Domain:               "coordinator",
			Path:                 displayPath,
			Storage:              string(storage),
			Freshness:            string(FreshnessFresh),
			RecommendedModelTier: strings.ToLower(strings.TrimSpace(cleanMeta.RecommendedModelTier)),
			RecommendedEffort:    strings.ToLower(strings.TrimSpace(cleanMeta.RecommendedEffort)),
		},
	}
	enrichDomainMatchMetadata(&dm, tierMap, filterHarnesses)
	return &dm
}

// ResolveCoordinatorBindingReadOnly resolves an existing `coordinator` skill
// binding via read-only 4-tier lookup (repo in Project Mode > installed > cache)
// without mutating files or running git commands. Returns nil if no existing
// coordinator skill is bound or if a Project Mode repo coordinator fails
// validation/security confinement (failing closed without fallback to Tier 2/3).
func ResolveCoordinatorBindingReadOnly(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	resolveOpts config.ResolveOptions,
	filterHarnesses []string,
	nowFn ...func() time.Time,
) *DomainSkillMatch {
	if cfg == nil || cfg.Mode == config.ModeExcluded {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var clockFn func() time.Time
	if len(nowFn) > 0 {
		clockFn = nowFn[0]
	}
	tierMap := cfg.Specialists.TierMap

	// Tier 1: Project Mode repo specialist (never reads repo storage in Global Mode).
	if cfg.Mode == config.ModeProject && strings.TrimSpace(repoRoot) != "" {
		relDir, rerr := validateRepoSpecialistsRelDir(cfg.Specialists.RepoDir)
		if rerr != nil {
			// Invalid specialists.repo_dir in Project Mode: fail closed immediately.
			return nil
		}
		repoOpts := TailorStoreOptions{
			RepoRoot:        repoRoot,
			Config:          cfg,
			StorageOverride: string(TailoredStorageRepo),
			HomeDir:         resolveOpts.HomeDir,
			Env:             resolveOpts.Env,
			Platform:        resolveOpts.Platform,
		}
		rootHandle, storeDir, _, oerr := openVerifiedActiveStoreRoot(repoOpts)
		if oerr != nil {
			if !errors.Is(oerr, os.ErrNotExist) {
				// Fail closed on symlink/junction/containment/store error: never fall through to Tier 2/3.
				return nil
			}
		} else {
			rec, exists := validateTailoredSkillInOpenRoot(ctx, rootHandle, storeDir, "coordinator", TailoredStorageRepo, repoOpts, nil)
			_ = rootHandle.Close()
			if exists {
				if rec == nil || !rec.Valid {
					// Fail closed on any Gate A-E failure or non-ErrNotExist error: never fall through to Tier 2/3.
					return nil
				}
				return buildValidatedCoordinatorMatch(rec.Meta, relDir+"/coordinator/SKILL.md", TailoredStorageRepo, tierMap, filterHarnesses)
			}
		}
	}

	// Tier 2: Installed global skill matching coordinator.
	if inv, err := discoverSkillsWithConfig(ctx, DiscoverOptions{
		RepoRoot:       repoRoot,
		Harnesses:      filterHarnesses,
		HomeDir:        resolveOpts.HomeDir,
		IncludeManaged: false,
		Env:            resolveOpts.Env,
		Platform:       resolveOpts.Platform,
	}, cfg); err == nil && inv != nil {
		minScore := cfg.Specialists.MinMatchScore
		if matches, merr := MatchSkills(DomainQuery("coordinator"), inv, 1); merr == nil && len(matches) > 0 && (cfg.Specialists.TailorMissing == "off" || matches[0].Score >= minScore) {
			dm := DomainSkillMatch{
				Domain:  "coordinator",
				Query:   DomainQuery("coordinator"),
				Files:   []string{},
				Matched: true,
				Matches: matches,
				Source:  "installed",
			}
			enrichDomainMatchMetadata(&dm, tierMap, filterHarnesses)
			return &dm
		}
	}

	// Tier 3: External per-repo cache specialist (validated Gates A-E + not TTL-expired).
	if strings.TrimSpace(repoRoot) != "" {
		cacheOpts := TailorStoreOptions{
			RepoRoot:        repoRoot,
			Config:          cfg,
			StorageOverride: string(TailoredStorageCache),
			HomeDir:         resolveOpts.HomeDir,
			Env:             resolveOpts.Env,
			Platform:        resolveOpts.Platform,
			Now:             clockFn,
		}
		if rootHandle, storeDir, _, oerr := openVerifiedActiveStoreRoot(cacheOpts); oerr == nil {
			rec, exists := validateTailoredSkillInOpenRoot(ctx, rootHandle, storeDir, "coordinator", TailoredStorageCache, cacheOpts, nil)
			_ = rootHandle.Close()
			if exists && rec != nil && rec.Valid {
				ttlDays := effectiveTTLDays(cfg)
				if ttlDays > 0 {
					genTime, perr := time.Parse(time.RFC3339Nano, rec.Meta.GeneratedAt)
					if perr != nil || ExceedsAgeDays(resolveClock(cacheOpts.Now), genTime, ttlDays) {
						return nil
					}
				}
				return buildValidatedCoordinatorMatch(rec.Meta, rec.Path, TailoredStorageCache, tierMap, filterHarnesses)
			}
		}
	}

	return nil
}

// FilterTierMapForHarnesses filters tierMap to the requested canonical harness
// IDs (when filterHarnesses is non-empty), or returns a cloned copy of all
// non-empty configured harnesses when filterHarnesses is empty.
func FilterTierMapForHarnesses(
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) map[string]config.HarnessTierMap {
	if len(tierMap) == 0 {
		return nil
	}
	if len(filterHarnesses) == 0 {
		return config.CloneTierMap(tierMap)
	}
	allowed := make(map[string]bool, len(filterHarnesses))
	for _, h := range filterHarnesses {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm != "" {
			allowed[norm] = true
		}
	}
	out := make(map[string]config.HarnessTierMap, len(allowed))
	for h, hm := range tierMap {
		if allowed[h] && !hm.IsEmpty() {
			out[h] = hm.Clone()
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ResolveDomainTierMapModels resolves configured per-harness model failover
// lists for (domain, tier) across all configured harnesses (optionally filtered
// by filterHarnesses) using deterministic precedence: domains.<domain> > <tier>.
func ResolveDomainTierMapModels(
	domain string,
	tier string,
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) map[string][]string {
	return ResolveDomainTierMapModelsForEffort(domain, tier, "", tierMap, filterHarnesses)
}

// ResolveDomainTierMapModelsForEffort resolves configured per-harness model
// failover lists for (domain, tier, effort) across all configured harnesses
// (optionally filtered by filterHarnesses), prioritizing entries matching
// effort via HarnessTierMap.ResolveModelsForEffort while preserving remaining
// failover order.
func ResolveDomainTierMapModelsForEffort(
	domain string,
	tier string,
	effort string,
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) map[string][]string {
	if len(tierMap) == 0 {
		return nil
	}
	var allowed map[string]bool
	if len(filterHarnesses) > 0 {
		allowed = make(map[string]bool, len(filterHarnesses))
		for _, h := range filterHarnesses {
			if norm := strings.ToLower(strings.TrimSpace(h)); norm != "" {
				allowed[norm] = true
			}
		}
		if len(allowed) == 0 {
			return nil
		}
	}
	out := make(map[string][]string, len(tierMap))
	for _, h := range harnesses.CanonicalIDs() {
		if allowed != nil && !allowed[h] {
			continue
		}
		hm, ok := tierMap[h]
		if !ok || hm.IsEmpty() {
			continue
		}
		if models, _ := hm.ResolveModelsForEffort(domain, tier, effort); len(models) > 0 {
			out[h] = models
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func enrichDomainMatchMetadata(
	dm *DomainSkillMatch,
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) {
	if dm == nil {
		return
	}
	bp := BlueprintForDomain(dm.Domain)
	dm.Role = bp.Role
	dm.WriteAuthority = bp.WriteAuthority

	tier := bp.RecommendedModelTier
	effort := bp.RecommendedEffort
	src := "blueprint"

	if dm.TailoredSkill != nil {
		if config.ModelTierMeetsFloor(dm.TailoredSkill.RecommendedModelTier, bp.MinModelTier) {
			tier = dm.TailoredSkill.RecommendedModelTier
			src = "skill"
		}
		if config.EffortMeetsFloor(dm.TailoredSkill.RecommendedEffort, bp.MinEffort) {
			effort = dm.TailoredSkill.RecommendedEffort
			src = "skill"
		}
	} else if dm.Source == "installed" && len(dm.Matches) > 0 {
		top := dm.Matches[0].Skill
		if config.ModelTierMeetsFloor(top.RecommendedModelTier, bp.MinModelTier) {
			tier = top.RecommendedModelTier
			src = "skill"
		}
		if config.EffortMeetsFloor(top.RecommendedEffort, bp.MinEffort) {
			effort = top.RecommendedEffort
			src = "skill"
		}
	}

	dm.RecommendedModelTier = tier
	dm.RecommendedEffort = effort
	dm.RecommendationSource = src
	dm.TierMapModels = ResolveDomainTierMapModelsForEffort(dm.Domain, tier, effort, tierMap, filterHarnesses)
}

// ComputeCoordinatorRecommendation deterministically computes the coordinator's
// phase-aware tier/effort recommendation (+1 tier above baseline, minimum
// flagship / high, capped at frontier / high on escalated complexity signals).
func ComputeCoordinatorRecommendation(
	binding *DomainSkillMatch,
	signals CoordinatorEscalationSignals,
	tierMap map[string]config.HarnessTierMap,
	filterHarnesses []string,
) CoordinatorRecommendation {
	baseTier, baseEffort := DefaultModelRecommendation("coordinator")
	minTier, minEffort := DomainMinFloor("coordinator")
	if binding != nil {
		if config.ModelTierMeetsFloor(binding.RecommendedModelTier, minTier) {
			baseTier = binding.RecommendedModelTier
		}
		if config.EffortMeetsFloor(binding.RecommendedEffort, minEffort) {
			baseEffort = binding.RecommendedEffort
		}
	}

	var reasons []string
	if signals.IsPlanning {
		reasons = append(reasons, "initial architecture/plan design")
	}
	if signals.HighStakesWorkflow {
		reasons = append(reasons, "high-stakes compliance/incident/security/audit workflow")
	}
	if signals.SameSpotConflict {
		reasons = append(reasons, "same-spot conflict resolution")
	}
	if signals.Round >= 3 || (signals.PrevSHA != "" && signals.OpenFindings > 0) {
		reasons = append(reasons, "Round 3+ or --prev-sha with open findings")
	} else if signals.OpenFindings > 0 {
		reasons = append(reasons, "open findings active")
	}
	if signals.FreezeActive {
		reasons = append(reasons, "active sweep freeze")
	}
	if (signals.SecurityAuditRequired && signals.StrictProfile) || signals.KeptSecurityFindings {
		reasons = append(reasons, "security-sensitive scope under strict profile or kept security findings")
	}
	if signals.IsBaseline {
		reasons = append(reasons, "multi-chunk --baseline sweep")
	}

	phase := "routine"
	tier := baseTier
	effort := baseEffort
	reason := "routine orchestration"
	if len(reasons) > 0 {
		phase = "escalated"
		tier = config.EscalateModelTier(baseTier)
		effort = config.EscalateEffort(baseEffort)
		reason = strings.Join(reasons, "; ")
	}

	var bindingJSON *DomainSkillMatchJSON
	if binding != nil {
		bj := domainSkillMatchToJSON(*binding)
		bindingJSON = &bj
	}

	return CoordinatorRecommendation{
		Tier:          tier,
		Effort:        effort,
		Phase:         phase,
		Reason:        reason,
		Binding:       bindingJSON,
		TierMapModels: ResolveDomainTierMapModelsForEffort("coordinator", tier, effort, tierMap, filterHarnesses),
	}
}

// resolveSpecialistAuthorBootstrap resolves `specialist-author` via Tiers 1-3
// if present, and when absent bootstraps directly from the embedded blueprint
// (`flagship / high`) WITHOUT adding it to `tailor_required_domains`.
func (s *domainRoutingSession) resolveSpecialistAuthorBootstrap() (DomainSkillMatch, bool, error) {
	dom := InferredDomain{
		Domain: "specialist-author",
		Query:  DomainQuery("specialist-author"),
		Files:  []string{},
	}
	// Tier 1: repo
	if s.checkRepoTier {
		rec, exists, err := s.lookupStoreDomain(s.repoStoreOpts, string(TailoredStorageRepo), dom.Domain)
		if err != nil {
			return DomainSkillMatch{}, false, err
		}
		if exists && rec != nil {
			if rec.Valid && rec.Freshness == FreshnessFresh {
				return matchedTailoredDomain(dom, TailoredStorageRepo, rec), false, nil
			}
			if !rec.Valid {
				return DomainSkillMatch{
					Domain:       dom.Domain,
					Query:        dom.Query,
					Files:        []string{},
					Matched:      false,
					Matches:      []SkillMatch{},
					Source:       "tailor_required",
					TailorReason: "invalid_repo_skill",
				}, true, nil
			}
		}
	}
	// Tier 2: installed strong match
	ranked, err := s.lookupQuery(dom.Query)
	if err != nil {
		return DomainSkillMatch{}, false, err
	}
	if len(ranked) > 0 && (s.policy.tailorMissing == "off" || ranked[0].Score >= s.policy.minMatchScore) {
		return DomainSkillMatch{
			Domain:  dom.Domain,
			Query:   dom.Query,
			Files:   []string{},
			Matched: true,
			Matches: slices.Clone(ranked),
			Source:  "installed",
		}, false, nil
	}
	// Tier 3: cache
	if s.checkCacheTier {
		rec, exists, err := s.lookupStoreDomain(s.cacheStoreOpts, string(TailoredStorageCache), dom.Domain)
		if err != nil {
			return DomainSkillMatch{}, false, err
		}
		if exists && rec != nil && rec.Valid && rec.Freshness == FreshnessFresh {
			return matchedTailoredDomain(dom, TailoredStorageCache, rec), false, nil
		}
	}
	// Embedded blueprint bootstrap (zero recursion into tailor_required_domains).
	return DomainSkillMatch{
		Domain:  dom.Domain,
		Query:   dom.Query,
		Files:   []string{},
		Matched: true,
		Matches: []SkillMatch{},
		Source:  "blueprint",
	}, false, nil
}

// probeExistingDomainReadOnly checks Tiers 1-3 for an existing valid/fresh
// skill binding without creating tailor_required entries or pausing. Fails
// closed if a Tier 1 repo skill exists and is invalid or triggers a store
// security error, never falling through to Tier 2/3.
func (s *domainRoutingSession) probeExistingDomainReadOnly(domain string) (DomainSkillMatch, bool) {
	dom := InferredDomain{
		Domain: domain,
		Query:  DomainQuery(domain),
		Files:  []string{},
	}
	if s.checkRepoTier {
		rec, exists, err := s.lookupStoreDomain(s.repoStoreOpts, string(TailoredStorageRepo), domain)
		if err != nil {
			return DomainSkillMatch{}, false
		}
		if exists {
			if rec != nil && rec.Valid && rec.Freshness == FreshnessFresh {
				return matchedTailoredDomain(dom, TailoredStorageRepo, rec), true
			}
			if rec == nil || !rec.Valid {
				// Fail closed: never fall through past an invalid/poisoned repo skill.
				return DomainSkillMatch{}, false
			}
		}
	}
	if ranked, err := s.lookupQuery(dom.Query); err == nil && len(ranked) > 0 && (s.policy.tailorMissing == "off" || ranked[0].Score >= s.policy.minMatchScore) {
		return DomainSkillMatch{
			Domain:  domain,
			Query:   dom.Query,
			Files:   []string{},
			Matched: true,
			Matches: slices.Clone(ranked),
			Source:  "installed",
		}, true
	}
	if s.checkCacheTier {
		if rec, exists, err := s.lookupStoreDomain(s.cacheStoreOpts, string(TailoredStorageCache), domain); err == nil && exists && rec != nil && rec.Valid && rec.Freshness == FreshnessFresh {
			return matchedTailoredDomain(dom, TailoredStorageCache, rec), true
		}
	}
	return DomainSkillMatch{}, false
}

// SwarmPresetPhase describes one ordered execution phase within a `/swarm` SDLC preset.
type SwarmPresetPhase struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// RedactedCopy returns a deep copy of SwarmPresetPhase with guaranteed non-nil Domains.
func (p SwarmPresetPhase) RedactedCopy() SwarmPresetPhase {
	return SwarmPresetPhase{
		Name:    prescreens.RedactSecretsInText(p.Name),
		Domains: prescreens.RedactStringSlice(p.Domains),
	}
}

// SwarmPreset defines a canonical named `/swarm` SDLC playbook preset.
type SwarmPreset struct {
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Mutating         bool               `json:"mutating"`
	DetectRepoStacks bool               `json:"detect_repo_stacks"`
	Phases           []SwarmPresetPhase `json:"phases"`
	Domains          []string           `json:"domains"`
	ExecutionNotes   []string           `json:"execution_notes"`
	SingleAgentNotes string             `json:"single_agent_notes,omitempty"`
}

// RedactedCopy returns a deep copy of SwarmPreset with guaranteed non-nil slices.
func (p SwarmPreset) RedactedCopy() SwarmPreset {
	phases := make([]SwarmPresetPhase, len(p.Phases))
	for i, ph := range p.Phases {
		phases[i] = ph.RedactedCopy()
	}
	return SwarmPreset{
		Name:             prescreens.RedactSecretsInText(p.Name),
		Description:      prescreens.RedactSecretsInText(p.Description),
		Mutating:         p.Mutating,
		DetectRepoStacks: p.DetectRepoStacks,
		Phases:           phases,
		Domains:          prescreens.RedactStringSlice(p.Domains),
		ExecutionNotes:   prescreens.RedactStringSlice(p.ExecutionNotes),
		SingleAgentNotes: prescreens.RedactSecretsInText(p.SingleAgentNotes),
	}
}

// MarshalJSON serializes SwarmPreset with SetEscapeHTML(false), non-nil slices,
// and defense-in-depth secret redaction.
func (p SwarmPreset) MarshalJSON() ([]byte, error) {
	type swarmPresetAlias SwarmPreset
	return prescreens.MarshalJSONNoEscape(swarmPresetAlias(p.RedactedCopy()))
}

var canonicalSwarmPresets = []SwarmPreset{
	{
		Name:             "discovery",
		Description:      "Pre-code product discovery, domain invariant modeling, UX journeys, codebase exploration, and architecture design.",
		Mutating:         false,
		DetectRepoStacks: false,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Discovery & Architecture",
				Domains: []string{"coordinator", "product-owner", "business-analyst", "ux-designer", "researcher", "architect"},
			},
		},
		Domains: []string{"coordinator", "product-owner", "business-analyst", "ux-designer", "researcher", "architect"},
		ExecutionNotes: []string{
			"All discovery roles operate read-only (`write_authority = scratchpad-propose`); propose `docs/intent.md` updates for explicit owner approval before coding.",
		},
		SingleAgentNotes: "Switch sequentially through discovery hats (`product-owner` -> `business-analyst` -> `ux-designer` -> `researcher` -> `architect`) without fabricating parallel worker delegation.",
	},
	{
		Name:             "design-to-build",
		Description:      "End-to-end UX/architecture design through accessible implementation, testing, and runtime acceptance verification (compose with `--domain <stack>`).",
		Mutating:         true,
		DetectRepoStacks: false,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Product, UX & Architecture",
				Domains: []string{"coordinator", "product-owner", "ux-designer", "architect"},
			},
			{
				Name:    "Phase 2: Build, Accessibility & Verification",
				Domains: []string{"accessibility", "testing", "verifier"},
			},
		},
		Domains: []string{"coordinator", "product-owner", "ux-designer", "architect", "accessibility", "testing", "verifier"},
		ExecutionNotes: []string{
			"Compose with `--domain <stack>` (e.g., `frontend`, `systems-cli`, `backend`) for target implementation stacks.",
			"Auto-appends `git-workflow` when delegating (`orchestration_mode != \"single-agent\"`) and runs a frozen `steward-sweep` before delivery.",
		},
		SingleAgentNotes: "Omit `git-workflow` delegation under `single-agent`; execute design, implementation, testing, and isolated clean-diff verification sequentially.",
	},
	{
		Name:             "launch-readiness",
		Description:      "Pre-launch verification, release/packaging audit, compliance review, GTM/docs alignment, runbooks, and KPI instrumentation.",
		Mutating:         true,
		DetectRepoStacks: false,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Release Verification & Compliance",
				Domains: []string{"coordinator", "release-manager", "verifier", "compliance-privacy"},
			},
			{
				Name:    "Phase 2: Launch Docs, Runbooks & Analytics",
				Domains: []string{"devrel-gtm", "support-ops", "documentation", "data-analyst"},
			},
		},
		Domains: []string{"coordinator", "release-manager", "verifier", "devrel-gtm", "support-ops", "compliance-privacy", "documentation", "data-analyst"},
		ExecutionNotes: []string{
			"`devrel-gtm`, `support-ops`, and `documentation` operate under `write_authority = docs-only` on a feature branch (honoring `bar.protected_files` and `bar.no_test_figures_in_docs`).",
			"Auto-appends `git-workflow` when delegating (`orchestration_mode != \"single-agent\"`).",
		},
		SingleAgentNotes: "Omit `git-workflow` delegation under `single-agent`; run launch-readiness checks and doc updates sequentially with isolated clean-diff review.",
	},
	{
		Name:             "compliance-review",
		Description:      "Read-only regulatory, privacy, OSS license, security threat-model, and business-invariant audit with independent triage.",
		Mutating:         false,
		DetectRepoStacks: false,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Compliance, Security & Invariant Audit",
				Domains: []string{"coordinator", "compliance-privacy", "security-audit", "business-analyst", "triage"},
			},
		},
		Domains: []string{"coordinator", "compliance-privacy", "security-audit", "business-analyst", "triage"},
		ExecutionNotes: []string{
			"Strictly read-only audit crew (`write_authority = scratchpad-propose`); `triage` independently verifies all findings before remediation.",
		},
		SingleAgentNotes: "Execute compliance, security, business-rule, and independent Triage hat passes sequentially without mutating repository files.",
	},
	{
		Name:             "incident-response",
		Description:      "Root-cause debugging, telemetry diagnosis, runbook/rollback synthesis, runtime verification, and independent triage.",
		Mutating:         false,
		DetectRepoStacks: false,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Diagnosis & Containment",
				Domains: []string{"coordinator", "debugger", "observability", "support-ops"},
			},
			{
				Name:    "Phase 2: Proof-by-Run Verification & Triage",
				Domains: []string{"verifier", "triage"},
			},
		},
		Domains: []string{"coordinator", "debugger", "observability", "support-ops", "verifier", "triage"},
		ExecutionNotes: []string{
			"Pair `debugger` with the 3-question `reflect` root-cause checkpoint before applying multi-round fixes; `verifier` confirms fixes via reproducible command proof.",
		},
		SingleAgentNotes: "Walk sequentially through diagnosis, telemetry inspection, runbook/rollback verification, and independent triage without fabricating delegation.",
	},
	{
		Name:             "arena",
		Description:      "Opt-in multi-approach or multi-model bakeoff comparing competing implementations on objective proof before landing only the winner.",
		Mutating:         true,
		DetectRepoStacks: true,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Competing Designs & Prototypes",
				Domains: []string{"coordinator", "architect"},
			},
			{
				Name:    "Phase 2: Objective Proof, Selection & Delivery",
				Domains: []string{"verifier", "triage"},
			},
		},
		Domains: []string{"coordinator", "architect", "verifier", "triage"},
		ExecutionNotes: []string{
			"Strictly opt-in (never auto-triggered on routine PRs). Spawn 2 competing implementers on separate `workspace: \"share\"` working copies (optionally pinned to different vendors/models from `tier_map` or 2 competing designs from `architect`).",
			"`verifier` and `triage` evaluate both candidates strictly on objective proof (passing tests, invariants, diff clarity).",
			"`git-workflow` (`workspace: \"inherit\"`) lands ONLY the winning candidate onto the feature branch, `kill`s both `share` workers (discarding the loser cleanly), and runs a full frozen `steward-sweep` before delivery.",
		},
		SingleAgentNotes: "Degrades cleanly to sequential A/B design/prototype comparison under `single-agent`: evaluate Option A and Option B sequentially on objective proof without fabricating parallel workers, omit `git-workflow` delegation, and run an isolated clean-diff review before delivery.",
	},
	{
		Name:             "full-sdlc",
		Description:      "Complete 5-phase end-to-end SDLC crew from discovery and governance through stack-detected build, frozen sweep, and launch ops.",
		Mutating:         true,
		DetectRepoStacks: true,
		Phases: []SwarmPresetPhase{
			{
				Name:    "Phase 1: Discovery",
				Domains: []string{"coordinator", "product-owner", "business-analyst", "ux-designer", "researcher", "project-manager"},
			},
			{
				Name:    "Phase 2: Architecture & Governance",
				Domains: []string{"architect", "api-design", "compliance-privacy"},
			},
			{
				Name:    "Phase 3: Build",
				Domains: []string{"testing"},
			},
			{
				Name:    "Phase 4: Frozen Sweep",
				Domains: []string{"code-review", "security-audit", "performance-audit", "refactoring", "verifier", "triage"},
			},
			{
				Name:    "Phase 5: Launch & Ops",
				Domains: []string{"release-manager", "devrel-gtm", "support-ops", "data-analyst", "observability"},
			},
		},
		Domains: []string{
			"coordinator",
			"product-owner", "business-analyst", "ux-designer", "researcher", "project-manager",
			"architect", "api-design", "compliance-privacy",
			"testing",
			"code-review", "security-audit", "performance-audit", "refactoring", "verifier", "triage",
			"release-manager", "devrel-gtm", "support-ops", "data-analyst", "observability",
		},
		ExecutionNotes: []string{
			"Resolves repository stack domains cycle-free via filesystem inspection (`InspectRepoContext`) so pre-code and non-git directories work cleanly; compose with explicit `--domain <stack>` as needed.",
			"Auto-appends `git-workflow` when delegating (`orchestration_mode != \"single-agent\"`).",
		},
		SingleAgentNotes: "Omit `git-workflow` delegation under `single-agent`; execute all 5 phases sequentially using hat-switching and isolated clean-diff review without fabricating delegation.",
	},
}

// CanonicalSwarmPresetNames returns the 7 canonical `/swarm` preset names in order.
func CanonicalSwarmPresetNames() []string {
	names := make([]string, len(canonicalSwarmPresets))
	for i, p := range canonicalSwarmPresets {
		names[i] = p.Name
	}
	return names
}

// CanonicalSwarmPresets returns deep clones of all 7 canonical `/swarm` SDLC presets.
func CanonicalSwarmPresets() []SwarmPreset {
	out := make([]SwarmPreset, len(canonicalSwarmPresets))
	for i, p := range canonicalSwarmPresets {
		out[i] = p.RedactedCopy()
	}
	return out
}

// SwarmPresetByName looks up one of the 7 canonical `/swarm` SDLC presets by name.
func SwarmPresetByName(name string) (SwarmPreset, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	for _, p := range canonicalSwarmPresets {
		if p.Name == norm {
			return p.RedactedCopy(), true
		}
	}
	return SwarmPreset{}, false
}

// normalizeManifestLanguageForPerfSpecs maps non-canonical manifest language
// labels emitted by tailor_context.go onto canonical perfspecs.LanguagePerfSpecs keys.
func normalizeManifestLanguageForPerfSpecs(lang string) string {
	switch strings.TrimSpace(lang) {
	case "JavaScript", "TypeScript":
		return "JS/TS/TSX"
	case "C++", "C":
		return "C/C++"
	default:
		return strings.TrimSpace(lang)
	}
}

// InferStackDomainsFromRepoContext derives canonical stack domains purely from
// InspectRepoContext's filesystem-detected languages and manifests without
// importing internal/detect (zero import cycle, works in brand-new/non-git repos).
func InferStackDomainsFromRepoContext(pkt *RepoContextPacket) []string {
	if pkt == nil {
		return []string{}
	}
	seen := make(map[string]bool)
	var out []string
	add := func(dom string) {
		if dom == "" || dom == "testing" || dom == "documentation" || IsSDLCOnlyDomain(dom) || seen[dom] {
			return
		}
		bp := BlueprintForDomain(dom)
		if bp.Kind != DomainKindStack {
			return
		}
		seen[dom] = true
		out = append(out, dom)
	}
	for _, lang := range pkt.Languages {
		normLang := normalizeManifestLanguageForPerfSpecs(lang)
		if spec, ok := perfspecs.LanguagePerfSpecs[normLang]; ok {
			add(spec.SkillsDomain)
			continue
		}
		switch normLang {
		case "GDScript":
			add("game-dev")
		case "F#":
			add("backend")
		}
	}
	for _, m := range pkt.Manifests {
		for _, dom := range classifyPathDomains(m.Path) {
			add(dom)
		}
		normManifestPath := filepath.ToSlash(strings.TrimSpace(m.Path))
		baseName := strings.ToLower(path.Base(normManifestPath))
		// Inspect JS/TS manifest key deps (root or monorepo) for frontend/desktop signals.
		if baseName == "package.json" {
			for _, dep := range m.KeyDeps {
				low := strings.ToLower(dep)
				switch {
				case strings.Contains(low, "react") || strings.Contains(low, "vue") ||
					strings.Contains(low, "svelte") || strings.Contains(low, "next") ||
					strings.Contains(low, "vite") || strings.Contains(low, "angular") ||
					strings.Contains(low, "astro") || strings.Contains(low, "tailwind"):
					add("frontend")
				case strings.Contains(low, "electron") || strings.Contains(low, "tauri"):
					add("desktop")
				}
			}
		}
		// Inspect Python manifest key deps for ai-ml and data-engineering signals.
		if baseName == "pyproject.toml" || baseName == "requirements.txt" ||
			strings.EqualFold(m.Ecosystem, "python") || slices.Contains(m.Languages, "Python") {
			for _, dep := range m.KeyDeps {
				pkg := normalizePythonDepName(dep)
				if pythonAIMLDeps[pkg] {
					add("ai-ml")
				}
				if pythonDataEngDeps[pkg] || strings.HasPrefix(pkg, "dbt-") || strings.HasPrefix(pkg, "apache-airflow") {
					add("data-engineering")
				}
			}
		}
	}
	if len(out) == 0 {
		return []string{}
	}
	return out
}

var (
	pythonAIMLDeps = map[string]bool{
		"torch":                 true,
		"pytorch":               true,
		"tensorflow":            true,
		"keras":                 true,
		"jax":                   true,
		"flax":                  true,
		"transformers":          true,
		"diffusers":             true,
		"accelerate":            true,
		"peft":                  true,
		"vllm":                  true,
		"langchain":             true,
		"llamaindex":            true,
		"llama-index":           true,
		"openai":                true,
		"anthropic":             true,
		"scikit-learn":          true,
		"sklearn":               true,
		"xgboost":               true,
		"lightgbm":              true,
		"catboost":              true,
		"scipy":                 true,
		"numpy":                 true,
		"onnx":                  true,
		"onnxruntime":           true,
		"mlflow":                true,
		"wandb":                 true,
		"optuna":                true,
		"spacy":                 true,
		"nltk":                  true,
		"sentence-transformers": true,
	}
	pythonDataEngDeps = map[string]bool{
		"pandas":             true,
		"polars":             true,
		"pyarrow":            true,
		"duckdb":             true,
		"dbt":                true,
		"dbt-core":           true,
		"airflow":            true,
		"apache-airflow":     true,
		"dagster":            true,
		"prefect":            true,
		"pyspark":            true,
		"dask":               true,
		"ray":                true,
		"great-expectations": true,
		"sqlmesh":            true,
		"kafka-python":       true,
		"confluent-kafka":    true,
		"flink":              true,
		"pyflink":            true,
	}
)

func normalizePythonDepName(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(low, " \t>=<!~[;(@"); idx >= 0 {
		low = low[:idx]
	}
	return strings.ReplaceAll(strings.TrimSpace(low), "_", "-")
}

// BlueprintStatusEntry reports one canonical blueprint along with its live
// 5-state repository resolution status (`repo` | `installed` | `cache` | `invalid` | `blueprint_only`).
type BlueprintStatusEntry struct {
	Domain               string     `json:"domain"`
	Title                string     `json:"title"`
	Kind                 DomainKind `json:"kind"`
	Role                 string     `json:"role"`
	WriteAuthority       string     `json:"write_authority"`
	Mission              string     `json:"mission"`
	RecommendedModelTier string     `json:"recommended_model_tier"`
	RecommendedEffort    string     `json:"recommended_effort"`
	RecommendationSource string     `json:"recommendation_source,omitempty"`
	MinModelTier         string     `json:"min_model_tier"`
	MinEffort            string     `json:"min_effort"`
	Status               string     `json:"status"` // "repo" | "installed" | "cache" | "invalid" | "blueprint_only"
	BoundPath            string     `json:"bound_path,omitempty"`
	StatusReason         string     `json:"status_reason,omitempty"`
}

// RedactedCopy returns a copy of BlueprintStatusEntry with secret redaction applied.
func (e BlueprintStatusEntry) RedactedCopy() BlueprintStatusEntry {
	return BlueprintStatusEntry{
		Domain:               prescreens.RedactSecretsInText(e.Domain),
		Title:                prescreens.RedactSecretsInText(e.Title),
		Kind:                 DomainKind(prescreens.RedactSecretsInText(string(e.Kind))),
		Role:                 prescreens.RedactSecretsInText(e.Role),
		WriteAuthority:       prescreens.RedactSecretsInText(e.WriteAuthority),
		Mission:              prescreens.RedactSecretsInText(e.Mission),
		RecommendedModelTier: prescreens.RedactSecretsInText(e.RecommendedModelTier),
		RecommendedEffort:    prescreens.RedactSecretsInText(e.RecommendedEffort),
		RecommendationSource: prescreens.RedactSecretsInText(e.RecommendationSource),
		MinModelTier:         prescreens.RedactSecretsInText(e.MinModelTier),
		MinEffort:            prescreens.RedactSecretsInText(e.MinEffort),
		Status:               prescreens.RedactSecretsInText(e.Status),
		BoundPath:            prescreens.RedactSecretsInText(e.BoundPath),
		StatusReason:         prescreens.RedactSecretsInText(e.StatusReason),
	}
}

// MarshalJSON serializes BlueprintStatusEntry with SetEscapeHTML(false) and redaction.
func (e BlueprintStatusEntry) MarshalJSON() ([]byte, error) {
	type bpEntryAlias BlueprintStatusEntry
	return prescreens.MarshalJSONNoEscape(bpEntryAlias(e.RedactedCopy()))
}

// BlueprintsListResult is the structured result returned by ListBlueprints.
type BlueprintsListResult struct {
	OK         bool                   `json:"ok"`
	Mode       string                 `json:"mode"`
	KindFilter string                 `json:"kind_filter,omitempty"`
	Count      int                    `json:"count"`
	Blueprints []BlueprintStatusEntry `json:"blueprints"`
	Warnings   []string               `json:"warnings"`
}

// RedactedCopy returns a deep copy of BlueprintsListResult with guaranteed non-nil slices.
func (r BlueprintsListResult) RedactedCopy() BlueprintsListResult {
	entries := make([]BlueprintStatusEntry, len(r.Blueprints))
	for i, e := range r.Blueprints {
		entries[i] = e.RedactedCopy()
	}
	return BlueprintsListResult{
		OK:         r.OK,
		Mode:       prescreens.RedactSecretsInText(r.Mode),
		KindFilter: prescreens.RedactSecretsInText(r.KindFilter),
		Count:      len(entries),
		Blueprints: entries,
		Warnings:   prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON serializes BlueprintsListResult with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth redaction.
func (r BlueprintsListResult) MarshalJSON() ([]byte, error) {
	type bpListAlias BlueprintsListResult
	return prescreens.MarshalJSONNoEscape(bpListAlias(r.RedactedCopy()))
}

// ListBlueprintsOptions configures ListBlueprints.
type ListBlueprintsOptions struct {
	RepoRoot         string
	Kind             string // "", "role", "stack", "sdlc"
	CacheDirOverride string
	HomeDir          string
	Harnesses        []string
	Env              map[string]string
	Platform         string
	Now              *time.Time
}

// ListBlueprints lists all 38 canonical blueprints (optionally filtered by kind
// `role`|`stack`|`sdlc`) along with live 5-state repository resolution status
// (`repo` | `installed` | `cache` | `invalid` | `blueprint_only`).
// Fails closed on unknown kind, nonexistent repository directory, and ModeExcluded.
// In Global Mode, strictly never reads `.stewardkit/specialists/`.
func ListBlueprints(ctx context.Context, opts ListBlueprintsOptions) (BlueprintsListResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	kindFilter := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kindFilter != "" &&
		kindFilter != string(DomainKindRole) &&
		kindFilter != string(DomainKindStack) &&
		kindFilter != string(DomainKindSDLC) {
		return BlueprintsListResult{}, newSkillsError(
			"invalid blueprint kind %q: must be one of role, stack, sdlc",
			prescreens.RedactSecretsInText(opts.Kind),
		)
	}

	rawRepo := strings.TrimSpace(opts.RepoRoot)
	if rawRepo == "" {
		rawRepo = "."
	}
	expandedRepo, err := config.ExpandUser(rawRepo)
	if err != nil {
		return BlueprintsListResult{}, wrapSkillsError(err, "unable to resolve repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(err.Error()))
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return BlueprintsListResult{}, wrapSkillsError(err, "unable to resolve repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(err.Error()))
	}
	info, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return BlueprintsListResult{}, newSkillsError("repository directory does not exist: %s", prescreens.RedactSecretsInText(rawRepo))
		}
		return BlueprintsListResult{}, wrapSkillsError(statErr, "unable to inspect repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(statErr.Error()))
	}
	if !info.IsDir() {
		return BlueprintsListResult{}, newSkillsError("repository path is not a directory: %s", prescreens.RedactSecretsInText(root))
	}

	resolvedHome := ""
	if opts.HomeDir != "" {
		expandedHome, hErr := config.ExpandUser(opts.HomeDir)
		if hErr != nil {
			return BlueprintsListResult{}, wrapSkillsError(hErr, "unable to resolve home directory %s: %s", prescreens.RedactSecretsInText(opts.HomeDir), prescreens.RedactSecretsInText(hErr.Error()))
		}
		resolvedHome, hErr = fsutil.ResolvePathStrictCycles(expandedHome)
		if hErr != nil {
			return BlueprintsListResult{}, wrapSkillsError(hErr, "unable to resolve home directory %s: %s", prescreens.RedactSecretsInText(opts.HomeDir), prescreens.RedactSecretsInText(hErr.Error()))
		}
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return BlueprintsListResult{}, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return BlueprintsListResult{}, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	inventory, err := discoverSkillsWithConfig(ctx, DiscoverOptions{
		RepoRoot:       root,
		Harnesses:      opts.Harnesses,
		HomeDir:        resolvedHome,
		IncludeManaged: false,
		Env:            opts.Env,
		Platform:       opts.Platform,
	}, cfg)
	if err != nil {
		return BlueprintsListResult{}, err
	}

	pkt, err := InspectRepoContext(ctx, root, cfg, TailorContextOptions{})
	if err != nil {
		return BlueprintsListResult{}, err
	}

	matchOpts := MatchFromPathsOptions{
		Limit:            1,
		RepoRoot:         root,
		Config:           cfg,
		ContextPacket:    pkt,
		CacheDirOverride: opts.CacheDirOverride,
		Now:              opts.Now,
		HomeDir:          resolvedHome,
		Env:              opts.Env,
		Platform:         opts.Platform,
	}
	policy := resolveDomainRoutingPolicy(inventory, matchOpts)
	session := newDomainRoutingSession(inventory, matchOpts, policy, pkt, len(CanonicalDomains))
	defer session.close()

	entries := make([]BlueprintStatusEntry, 0, len(CanonicalDomains))
	for _, dom := range CanonicalDomains {
		bp := BlueprintForDomain(dom)
		if kindFilter != "" && string(bp.Kind) != kindFilter {
			continue
		}
		info, sErr := session.inspectBlueprintStatus(dom)
		if sErr != nil {
			return BlueprintsListResult{}, sErr
		}
		recTier := bp.RecommendedModelTier
		recEffort := bp.RecommendedEffort
		recSrc := "blueprint"
		if info.status == "repo" || info.status == "installed" || info.status == "cache" {
			if config.ModelTierMeetsFloor(info.boundTier, bp.MinModelTier) {
				recTier = info.boundTier
				recSrc = "skill"
			}
			if config.EffortMeetsFloor(info.boundEffort, bp.MinEffort) {
				recEffort = info.boundEffort
				recSrc = "skill"
			}
		}
		entries = append(entries, BlueprintStatusEntry{
			Domain:               bp.Domain,
			Title:                bp.Title,
			Kind:                 bp.Kind,
			Role:                 bp.Role,
			WriteAuthority:       bp.WriteAuthority,
			Mission:              bp.Mission,
			RecommendedModelTier: recTier,
			RecommendedEffort:    recEffort,
			RecommendationSource: recSrc,
			MinModelTier:         bp.MinModelTier,
			MinEffort:            bp.MinEffort,
			Status:               info.status,
			BoundPath:            info.boundPath,
			StatusReason:         info.reason,
		})
	}

	warnings := mergeUniqueWarnings(inventory.Warnings, pkt.Warnings)

	return BlueprintsListResult{
		OK:         true,
		Mode:       cfg.Mode,
		KindFilter: kindFilter,
		Count:      len(entries),
		Blueprints: entries,
		Warnings:   warnings,
	}, nil
}

func mergeUniqueWarnings(groups ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, w := range group {
			if w == "" || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

type blueprintStatusInfo struct {
	status      string
	boundPath   string
	reason      string
	boundTier   string
	boundEffort string
}

func (s *domainRoutingSession) inspectBlueprintStatus(domain string) (blueprintStatusInfo, error) {
	staleReason := ""
	stalePath := ""

	// Tier 1: Project Mode repo specialist (never checked in Global Mode).
	if s.checkRepoTier {
		rec, exists, verr := s.lookupStoreDomain(s.repoStoreOpts, string(TailoredStorageRepo), domain)
		if verr != nil {
			return blueprintStatusInfo{}, verr
		}
		if exists && rec != nil {
			if !rec.Valid {
				return blueprintStatusInfo{status: "invalid", boundPath: rec.Path, reason: "invalid_repo_skill"}, nil
			}
			if rec.Freshness == FreshnessFresh {
				return blueprintStatusInfo{
					status:      "repo",
					boundPath:   rec.Path,
					boundTier:   rec.Meta.RecommendedModelTier,
					boundEffort: rec.Meta.RecommendedEffort,
				}, nil
			}
			staleReason = string(rec.Freshness)
			stalePath = rec.Path
			if s.policy.effectiveStorage == string(TailoredStorageRepo) {
				return blueprintStatusInfo{status: "blueprint_only", boundPath: stalePath, reason: staleReason}, nil
			}
		}
	}

	// Tier 2: Strong installed global specialist.
	ranked, qErr := s.lookupQuery(DomainQuery(domain))
	if qErr != nil {
		return blueprintStatusInfo{}, qErr
	}
	if len(ranked) > 0 && (s.policy.tailorMissing == "off" || ranked[0].Score >= s.policy.minMatchScore) {
		return blueprintStatusInfo{
			status:      "installed",
			boundPath:   ranked[0].Skill.Path,
			boundTier:   ranked[0].Skill.RecommendedModelTier,
			boundEffort: ranked[0].Skill.RecommendedEffort,
		}, nil
	}

	// Tier 3: External per-repo cache specialist.
	if s.checkCacheTier {
		rec, exists, cerr := s.lookupStoreDomain(s.cacheStoreOpts, string(TailoredStorageCache), domain)
		if cerr != nil {
			return blueprintStatusInfo{}, cerr
		}
		if exists && rec != nil {
			if !rec.Valid {
				return blueprintStatusInfo{status: "invalid", boundPath: rec.Path, reason: "invalid_cache"}, nil
			}
			if rec.Freshness == FreshnessFresh {
				return blueprintStatusInfo{
					status:      "cache",
					boundPath:   rec.Path,
					boundTier:   rec.Meta.RecommendedModelTier,
					boundEffort: rec.Meta.RecommendedEffort,
				}, nil
			}
			if staleReason == "" {
				staleReason = string(rec.Freshness)
				stalePath = rec.Path
			}
		}
	}

	return blueprintStatusInfo{status: "blueprint_only", boundPath: stalePath, reason: staleReason}, nil
}

// PresetOrDomainsMatchOptions configures MatchSkillsForPresetOrDomains.
type PresetOrDomainsMatchOptions struct {
	Preset               string
	Domains              []string
	DetectedStackDomains []string
	Harnesses            []string
	HomeDir              string
	Limit                *int
	Env                  map[string]string
	Platform             string
	CacheDirOverride     string
	Now                  *time.Time
	Config               *config.Config
}

// PresetMatchResult is the structured result returned by MatchSkillsForPresetOrDomains.
type PresetMatchResult struct {
	OK                           bool                             `json:"ok"`
	Mode                         string                           `json:"mode"` // "preset" | "domains"
	Preset                       string                           `json:"preset,omitempty"`
	PresetDescription            string                           `json:"preset_description,omitempty"`
	Mutating                     bool                             `json:"mutating,omitempty"`
	Phases                       []SwarmPresetPhase               `json:"phases"`
	ExecutionNotes               []string                         `json:"execution_notes"`
	SingleAgentNotes             string                           `json:"single_agent_notes,omitempty"`
	DetectedStackDomains         []string                         `json:"detected_stack_domains"`
	Limit                        int                              `json:"limit"`
	HarnessesScanned             []string                         `json:"harnesses_scanned"`
	Warnings                     []string                         `json:"warnings"`
	CoordinatorRecommendation    *CoordinatorRecommendation       `json:"coordinator_recommendation,omitempty"`
	CoordinatorModelRouting      string                           `json:"coordinator_model_routing,omitempty"`
	Domains                      []DomainSkillMatchJSON           `json:"domains"`
	UnmatchedDomains             []string                         `json:"unmatched_domains"`
	RequireSpecialistSkills      bool                             `json:"require_specialist_skills"`
	RecommendedSpecialistCatalog string                           `json:"recommended_specialist_catalog"`
	PauseRequired                bool                             `json:"pause_required"`
	OrchestrationMode            string                           `json:"orchestration_mode"`
	TailorMissing                string                           `json:"tailor_missing"`
	Storage                      string                           `json:"storage"`
	MinMatchScore                float64                          `json:"min_match_score"`
	TailorRequiredDomains        []TailorRequiredDomain           `json:"tailor_required_domains"`
	TierMap                      map[string]config.HarnessTierMap `json:"tier_map,omitempty"`
}

// RedactedCopy returns a deep copy of PresetMatchResult with guaranteed non-nil slices.
func (r PresetMatchResult) RedactedCopy() PresetMatchResult {
	phases := make([]SwarmPresetPhase, len(r.Phases))
	for i, ph := range r.Phases {
		phases[i] = ph.RedactedCopy()
	}
	domains := make([]DomainSkillMatchJSON, len(r.Domains))
	for i, d := range r.Domains {
		domains[i] = d.RedactedCopy()
	}
	tailorReq := make([]TailorRequiredDomain, len(r.TailorRequiredDomains))
	for i, tr := range r.TailorRequiredDomains {
		tailorReq[i] = tr.RedactedCopy()
	}
	var coord *CoordinatorRecommendation
	if r.CoordinatorRecommendation != nil {
		cp := r.CoordinatorRecommendation.RedactedCopy()
		coord = &cp
	}
	return PresetMatchResult{
		OK:                           r.OK,
		Mode:                         prescreens.RedactSecretsInText(r.Mode),
		Preset:                       prescreens.RedactSecretsInText(r.Preset),
		PresetDescription:            prescreens.RedactSecretsInText(r.PresetDescription),
		Mutating:                     r.Mutating,
		Phases:                       phases,
		ExecutionNotes:               prescreens.RedactStringSlice(r.ExecutionNotes),
		SingleAgentNotes:             prescreens.RedactSecretsInText(r.SingleAgentNotes),
		DetectedStackDomains:         prescreens.RedactStringSlice(r.DetectedStackDomains),
		Limit:                        r.Limit,
		HarnessesScanned:             prescreens.RedactStringSlice(r.HarnessesScanned),
		Warnings:                     prescreens.RedactStringSlice(r.Warnings),
		CoordinatorRecommendation:    coord,
		CoordinatorModelRouting:      prescreens.RedactSecretsInText(r.CoordinatorModelRouting),
		Domains:                      domains,
		UnmatchedDomains:             prescreens.RedactStringSlice(r.UnmatchedDomains),
		RequireSpecialistSkills:      r.RequireSpecialistSkills,
		RecommendedSpecialistCatalog: prescreens.RedactSecretsInText(r.RecommendedSpecialistCatalog),
		PauseRequired:                r.PauseRequired,
		OrchestrationMode:            prescreens.RedactSecretsInText(r.OrchestrationMode),
		TailorMissing:                prescreens.RedactSecretsInText(r.TailorMissing),
		Storage:                      prescreens.RedactSecretsInText(r.Storage),
		MinMatchScore:                r.MinMatchScore,
		TailorRequiredDomains:        tailorReq,
		TierMap:                      config.RedactedTierMap(r.TierMap),
	}
}

// MarshalJSON serializes PresetMatchResult with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (r PresetMatchResult) MarshalJSON() ([]byte, error) {
	type presetMatchAlias PresetMatchResult
	return prescreens.MarshalJSONNoEscape(presetMatchAlias(r.RedactedCopy()))
}

// NormalizeRequestedDomains validates, deduplicates (preserving order), and
// bounds explicit `--domain` slugs (rejecting empty/blank tokens and > 38 items).
func NormalizeRequestedDomains(rawDomains []string) ([]string, error) {
	if len(rawDomains) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(rawDomains))
	seen := make(map[string]bool, len(rawDomains))
	for _, raw := range rawDomains {
		if strings.TrimSpace(raw) == "" {
			return nil, newSkillsError("domain slug must be non-empty")
		}
		slug, err := ValidateDomainSlug(raw)
		if err != nil {
			return nil, err
		}
		if !seen[slug] {
			seen[slug] = true
			out = append(out, slug)
		}
		if len(out) > len(CanonicalDomains) {
			return nil, newSkillsError("too many --domain values: maximum is %d distinct domains", len(CanonicalDomains))
		}
	}
	return out, nil
}

// MatchSkillsForPresetOrDomains resolves an explicit multi-discipline `/swarm`
// crew from `--preset` and/or repeatable `--domain` flags in one deterministic
// call. Works cleanly in brand-new, pre-code, and non-git directories via
// cycle-free filesystem inspection (`InspectRepoContext`), auto-appends
// `git-workflow` on mutating presets when `orchestration_mode != "single-agent"`,
// omits `git-workflow` and keeps `pause_required = false` under `single-agent`,
// and fails closed on unknown presets, invalid slugs, nonexistent dirs, and ModeExcluded.
func MatchSkillsForPresetOrDomains(
	ctx context.Context,
	repoRoot string,
	opts PresetOrDomainsMatchOptions,
) (PresetMatchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	limit := DefaultDiffMatchLimit
	if opts.Limit != nil {
		limit = *opts.Limit
	}
	if limit < 1 {
		return PresetMatchResult{}, newSkillsError("limit must be >= 1")
	}

	presetName := strings.ToLower(strings.TrimSpace(opts.Preset))
	var (
		preset    SwarmPreset
		hasPreset bool
	)
	if presetName != "" {
		p, ok := SwarmPresetByName(presetName)
		if !ok {
			return PresetMatchResult{}, newSkillsError(
				"unknown preset %q; allowed values: %s",
				prescreens.RedactSecretsInText(opts.Preset),
				strings.Join(CanonicalSwarmPresetNames(), ", "),
			)
		}
		preset = p
		hasPreset = true
	}

	explicitDomains, err := NormalizeRequestedDomains(opts.Domains)
	if err != nil {
		return PresetMatchResult{}, err
	}
	if !hasPreset && len(explicitDomains) == 0 {
		return PresetMatchResult{}, newSkillsError("at least one of --preset or --domain must be specified")
	}

	rawRepo := strings.TrimSpace(repoRoot)
	if rawRepo == "" {
		rawRepo = "."
	}
	expandedRepo, err := config.ExpandUser(rawRepo)
	if err != nil {
		return PresetMatchResult{}, wrapSkillsError(err, "unable to resolve repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(err.Error()))
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return PresetMatchResult{}, wrapSkillsError(err, "unable to resolve repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(err.Error()))
	}
	info, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return PresetMatchResult{}, newSkillsError("repository directory does not exist: %s", prescreens.RedactSecretsInText(rawRepo))
		}
		return PresetMatchResult{}, wrapSkillsError(statErr, "unable to inspect repository directory %s: %s", prescreens.RedactSecretsInText(rawRepo), prescreens.RedactSecretsInText(statErr.Error()))
	}
	if !info.IsDir() {
		return PresetMatchResult{}, newSkillsError("repository path is not a directory: %s", prescreens.RedactSecretsInText(root))
	}

	resolvedHome := ""
	if opts.HomeDir != "" {
		expandedHome, hErr := config.ExpandUser(opts.HomeDir)
		if hErr != nil {
			return PresetMatchResult{}, wrapSkillsError(hErr, "unable to resolve home directory %s: %s", prescreens.RedactSecretsInText(opts.HomeDir), prescreens.RedactSecretsInText(hErr.Error()))
		}
		resolvedHome, hErr = fsutil.ResolvePathStrictCycles(expandedHome)
		if hErr != nil {
			return PresetMatchResult{}, wrapSkillsError(hErr, "unable to resolve home directory %s: %s", prescreens.RedactSecretsInText(opts.HomeDir), prescreens.RedactSecretsInText(hErr.Error()))
		}
	}

	cfg := opts.Config
	if cfg == nil {
		resolvedCfg, rerr := config.ResolveWithSources(ctx, root, config.LoadOptions{
			HomeDir:  resolvedHome,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if rerr != nil {
			return PresetMatchResult{}, rerr
		}
		cfg = resolvedCfg.Config
	}
	if cfg.Mode == config.ModeExcluded {
		return PresetMatchResult{}, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	inventory, err := discoverSkillsWithConfig(ctx, DiscoverOptions{
		RepoRoot:       root,
		Harnesses:      opts.Harnesses,
		HomeDir:        resolvedHome,
		IncludeManaged: false,
		Env:            opts.Env,
		Platform:       opts.Platform,
	}, cfg)
	if err != nil {
		return PresetMatchResult{}, err
	}

	pkt, err := InspectRepoContext(ctx, root, cfg, TailorContextOptions{})
	if err != nil {
		return PresetMatchResult{}, err
	}

	// Build ordered crew & phases.
	detectedStacks := []string{}
	if hasPreset && preset.DetectRepoStacks {
		seenStack := make(map[string]bool)
		addStack := func(s string) {
			slug, serr := ValidateDomainSlug(s)
			if serr != nil || seenStack[slug] {
				return
			}
			seenStack[slug] = true
			detectedStacks = append(detectedStacks, slug)
		}
		for _, d := range opts.DetectedStackDomains {
			addStack(d)
		}
		for _, d := range InferStackDomainsFromRepoContext(pkt) {
			addStack(d)
		}
		sort.Strings(detectedStacks)
	}

	var (
		crewDomains []string
		phases      []SwarmPresetPhase
	)
	seenCrew := make(map[string]bool)
	addCrew := func(d string) {
		if d != "" && !seenCrew[d] {
			seenCrew[d] = true
			crewDomains = append(crewDomains, d)
		}
	}

	if hasPreset {
		phases = make([]SwarmPresetPhase, len(preset.Phases))
		for i, ph := range preset.Phases {
			phases[i] = SwarmPresetPhase{
				Name:    ph.Name,
				Domains: slices.Clone(ph.Domains),
			}
		}
		// Inject detected stack domains into the target phase without duplicating across phases.
		stackTargetIdx := -1
		switch preset.Name {
		case "full-sdlc":
			stackTargetIdx = 2
		case "arena":
			stackTargetIdx = 0
		}
		if stackTargetIdx >= 0 && stackTargetIdx < len(phases) {
			for _, sd := range detectedStacks {
				if !domainInAnyPhase(phases, sd) {
					phases[stackTargetIdx].Domains = append(phases[stackTargetIdx].Domains, sd)
				}
			}
		}
		// Append any explicit --domain overrides to the appropriate preset phase without duplicating across phases.
		for _, d := range explicitDomains {
			targetIdx := len(phases) - 1
			switch preset.Name {
			case "full-sdlc":
				targetIdx = 2
			case "arena", "discovery", "compliance-review", "incident-response":
				targetIdx = 0
			case "design-to-build":
				targetIdx = 1
			case "launch-readiness":
				targetIdx = len(phases) - 1
			}
			if targetIdx >= 0 && targetIdx < len(phases) && !domainInAnyPhase(phases, d) {
				phases[targetIdx].Domains = append(phases[targetIdx].Domains, d)
			}
		}
		// Orchestration-mode parity for mutating presets: auto-append git-workflow
		// when delegating (`orchestration_mode != "single-agent"`), omit under `single-agent`.
		if preset.Mutating && cfg.OrchestrationMode != "single-agent" {
			if len(phases) > 0 && !domainInAnyPhase(phases, "git-workflow") {
				phases[len(phases)-1].Domains = append(phases[len(phases)-1].Domains, "git-workflow")
			}
		}
		for _, ph := range phases {
			for _, d := range ph.Domains {
				addCrew(d)
			}
		}
		for _, d := range explicitDomains {
			addCrew(d)
		}
	} else {
		// Explicit --domain mode: include coordinator upfront when delegating in non-light profile.
		if cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light" {
			addCrew("coordinator")
		}
		for _, d := range explicitDomains {
			addCrew(d)
		}
		phases = []SwarmPresetPhase{
			{
				Name:    "Requested Domains",
				Domains: slices.Clone(crewDomains),
			},
		}
	}

	// Ensure implicit preset coordinator is omitted under light/single-agent
	// (unless explicitly requested via --domain coordinator) so it never enters
	// tailor_required_domains, bootstraps specialist-author, or triggers a pause,
	// while MatchSkillsForDomains still resolves CoordinatorRecommendation read-only.
	omitImplicitCoordinator := (cfg.Profile == "light" || cfg.OrchestrationMode == "single-agent") && !slices.Contains(explicitDomains, "coordinator")
	if omitImplicitCoordinator {
		for i := range phases {
			filtered := make([]string, 0, len(phases[i].Domains))
			for _, d := range phases[i].Domains {
				if d == "coordinator" {
					continue
				}
				filtered = append(filtered, d)
			}
			phases[i].Domains = filtered
		}
	}
	inferred := make([]InferredDomain, 0, len(crewDomains))
	for _, dom := range crewDomains {
		if dom == "coordinator" && omitImplicitCoordinator {
			continue
		}
		inferred = append(inferred, InferredDomain{
			Domain: dom,
			Query:  DomainQuery(dom),
			Files:  []string{},
		})
	}

	isPlanningPreset := hasPreset && (preset.Name == "discovery" || preset.Name == "design-to-build" || preset.Name == "full-sdlc" || preset.Name == "arena")
	isHighStakesPreset := hasPreset && (preset.Name == "compliance-review" || preset.Name == "incident-response")
	hasExplicitArchitect := slices.Contains(explicitDomains, "architect")
	hasExplicitSecurity := slices.Contains(explicitDomains, "security-audit")
	hasExplicitAuditor := slices.Contains(explicitDomains, "auditor")
	routing, err := MatchSkillsForDomains(inferred, inventory, MatchFromPathsOptions{
		IncludeCoordinator: cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		CoordinatorSignals: CoordinatorEscalationSignals{
			IsPlanning:         isPlanningPreset || hasExplicitArchitect,
			HighStakesWorkflow: isHighStakesPreset || hasExplicitSecurity || hasExplicitAuditor,
			StrictProfile:      cfg.Profile == "strict",
		},
		Harnesses:        opts.Harnesses,
		Limit:            limit,
		RepoRoot:         root,
		Config:           cfg,
		ContextPacket:    pkt,
		CacheDirOverride: opts.CacheDirOverride,
		Now:              opts.Now,
		HomeDir:          resolvedHome,
		Env:              opts.Env,
		Platform:         opts.Platform,
	})
	if err != nil {
		return PresetMatchResult{}, err
	}

	rj := routing.ToRoutingJSON()
	warnings := mergeUniqueWarnings(inventory.Warnings, pkt.Warnings)

	modeLabel := "domains"
	execNotes := []string{}
	singleAgentNotes := ""
	if hasPreset {
		modeLabel = "preset"
		execNotes = slices.Clone(preset.ExecutionNotes)
		if cfg.OrchestrationMode == "single-agent" {
			singleAgentNotes = preset.SingleAgentNotes
		}
	}

	return PresetMatchResult{
		OK:                           true,
		Mode:                         modeLabel,
		Preset:                       preset.Name,
		PresetDescription:            preset.Description,
		Mutating:                     preset.Mutating,
		Phases:                       phases,
		ExecutionNotes:               execNotes,
		SingleAgentNotes:             singleAgentNotes,
		DetectedStackDomains:         detectedStacks,
		Limit:                        limit,
		HarnessesScanned:             nonNilStrings(inventory.HarnessesScanned),
		Warnings:                     redactRoutingStrings(warnings),
		CoordinatorRecommendation:    rj.CoordinatorRecommendation,
		CoordinatorModelRouting:      strings.TrimSpace(cfg.Specialists.CoordinatorModelRouting),
		Domains:                      rj.Domains,
		UnmatchedDomains:             rj.UnmatchedDomains,
		RequireSpecialistSkills:      rj.RequireSpecialistSkills,
		RecommendedSpecialistCatalog: rj.RecommendedSpecialistCatalog,
		PauseRequired:                rj.PauseRequired,
		OrchestrationMode:            rj.OrchestrationMode,
		TailorMissing:                rj.TailorMissing,
		Storage:                      rj.Storage,
		MinMatchScore:                rj.MinMatchScore,
		TailorRequiredDomains:        rj.TailorRequiredDomains,
		TierMap:                      rj.TierMap,
	}, nil
}

func domainInAnyPhase(phases []SwarmPresetPhase, domain string) bool {
	for _, ph := range phases {
		if slices.Contains(ph.Domains, domain) {
			return true
		}
	}
	return false
}
