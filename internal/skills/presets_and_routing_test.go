package skills

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func TestCanonicalBlueprintsExactTableAndCraftMethodologies(t *testing.T) {
	t.Parallel()

	type wantSpec struct {
		kind           DomainKind
		role           string
		writeAuthority string
		defTier        string
		defEffort      string
		minTier        string
		minEffort      string
	}
	expected := map[string]wantSpec{
		// 15 Workflow Roles
		"coordinator":       {DomainKindRole, RoleLead, WriteAuthorityScratchpadPropose, "standard", "medium", "standard", "medium"},
		"security-audit":    {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "frontier", "high", "flagship", "high"},
		"triage":            {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "high"},
		"code-review":       {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "medium"},
		"performance-audit": {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "medium"},
		"refactoring":       {DomainKindRole, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"verifier":          {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "standard", "high", "standard", "medium"},
		"release-manager":   {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "standard", "medium", "standard", "medium"},
		"architect":         {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "frontier", "high", "flagship", "high"},
		"specialist-author": {DomainKindRole, RoleDelegate, WriteAuthorityRepo, "flagship", "high", "standard", "high"},
		"debugger":          {DomainKindRole, RoleDelegate, WriteAuthorityRepo, "flagship", "high", "standard", "medium"},
		"researcher":        {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "standard", "medium", "lightweight", "low"},
		"documentation":     {DomainKindRole, RoleDelegate, WriteAuthorityDocsOnly, "lightweight", "medium", "lightweight", "low"},
		"git-workflow":      {DomainKindRole, RoleDelegate, WriteAuthorityRepo, "lightweight", "low", "lightweight", "low"},
		"auditor":           {DomainKindRole, RoleDelegate, WriteAuthorityScratchpadPropose, "frontier", "high", "flagship", "high"},
		// 15 Stack Domains
		"systems-cli":        {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"ai-ml":              {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"api-design":         {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "flagship", "medium", "lightweight", "low"},
		"desktop":            {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"data-engineering":   {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"accessibility":      {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"observability":      {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"prompt-engineering": {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "flagship", "high", "standard", "medium"},
		"backend":            {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"frontend":           {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"database":           {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"mobile":             {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"game-dev":           {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"devops":             {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		"testing":            {DomainKindStack, RoleDelegate, WriteAuthorityRepo, "standard", "medium", "lightweight", "low"},
		// 8 Non-Coding SDLC Domains
		"product-owner":      {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "medium"},
		"business-analyst":   {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "medium"},
		"compliance-privacy": {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "high", "standard", "high"},
		"ux-designer":        {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "flagship", "medium", "standard", "medium"},
		"project-manager":    {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "standard", "medium", "lightweight", "low"},
		"data-analyst":       {DomainKindSDLC, RoleDelegate, WriteAuthorityScratchpadPropose, "standard", "medium", "lightweight", "low"},
		"devrel-gtm":         {DomainKindSDLC, RoleDelegate, WriteAuthorityDocsOnly, "standard", "medium", "lightweight", "low"},
		"support-ops":        {DomainKindSDLC, RoleDelegate, WriteAuthorityDocsOnly, "standard", "medium", "lightweight", "low"},
	}

	if len(expected) != len(CanonicalDomains) {
		t.Fatalf("expected %d canonical domains, got %d", len(expected), len(CanonicalDomains))
	}

	for _, dom := range CanonicalDomains {
		want, ok := expected[dom]
		if !ok {
			t.Fatalf("unexpected canonical domain %q", dom)
		}
		bp := BlueprintForDomain(dom)
		if bp.Kind != want.kind || bp.Role != want.role || bp.WriteAuthority != want.writeAuthority ||
			bp.RecommendedModelTier != want.defTier || bp.RecommendedEffort != want.defEffort ||
			bp.MinModelTier != want.minTier || bp.MinEffort != want.minEffort {
			t.Errorf("domain %q blueprint mismatch: got (%s,%s,%s,%s/%s,floor=%s/%s), want (%s,%s,%s,%s/%s,floor=%s/%s)",
				dom, bp.Kind, bp.Role, bp.WriteAuthority, bp.RecommendedModelTier, bp.RecommendedEffort, bp.MinModelTier, bp.MinEffort,
				want.kind, want.role, want.writeAuthority, want.defTier, want.defEffort, want.minTier, want.minEffort)
		}
		defT, defE := DefaultModelRecommendation(dom)
		minT, minE := DomainMinFloor(dom)
		if defT != want.defTier || defE != want.defEffort || minT != want.minTier || minE != want.minEffort {
			t.Errorf("helper mismatch for %q: default=(%s,%s) floor=(%s,%s)", dom, defT, defE, minT, minE)
		}
		if q := DomainQuery(dom); strings.TrimSpace(q) == "" || q == strings.ReplaceAll(dom, "-", " ") {
			t.Errorf("domain %q missing explicit DomainQuery entry (got %q)", dom, q)
		}
	}

	// Unknown / custom domain fallback.
	ct, ce := DefaultModelRecommendation("payments-billing")
	cmt, cme := DomainMinFloor("payments-billing")
	if ct != "standard" || ce != "medium" || cmt != "lightweight" || cme != "low" {
		t.Errorf("unexpected custom fallback: default=(%s,%s) floor=(%s,%s)", ct, ce, cmt, cme)
	}

	// Verify 6 self-contained craft methodologies are embedded cleanly.
	craftChecks := []struct {
		domain string
		need   []string
	}{
		{"researcher", []string{"`how`", "`why`", "file:line", "feeding `architect`"}},
		{"architect", []string{"`statechart`", "Forbidden/Impossible Transitions", "Recovery/Idempotency", "## Component & File Map", "## Interface & Invariant Contracts", "## Statechart & Failure Modes", "## Sibling-Sink Inventory", "## Hard-Blocker & Trust-Boundary Check", "## Work Slices & Test Matrix", "stewardkit spec save", "api-design", "database", "ux-designer", "security-audit", "compliance-privacy"}},
		{"business-analyst", []string{"`statechart`", "Forbidden/Impossible Transitions"}},
		{"verifier", []string{"proof-by-run", "interrogate", "--basetemp"}},
		{"triage", []string{"interrogate", "code-path trace"}},
		{"coordinator", []string{"intent-to-playbook", "`reflect`", "Are we patching symptoms", "coordinator model/effort self-recommendation", "report the launched worker's specialist domain/role", "Researcher → Architect → Unified Conditional Owner Sign-Off Gate → Coders", "stewardkit spec {save,validate,show,clear}", "Coder Spec-Deviation Escalation"}},
		{"systems-cli", []string{"flagship / medium", "Coder Spec-Deviation Escalation Rule", "`v2`"}},
		{"ai-ml", []string{"flagship / medium", "Coder Spec-Deviation Escalation Rule", "`v2`"}},
		{"debugger", []string{"`reflect`", "Are we patching symptoms"}},
		{"specialist-author", []string{"terse-dense", "Gate C", "recommended_model_tier"}},
		{"documentation", []string{"terse anti-filler"}},
		{"devrel-gtm", []string{"terse anti-filler"}},
		{"refactoring", []string{"//go:embed", "//go:build", "//nolint", "# type: ignore", "// @ts-expect-error", "// SAFETY:", "stewardkit:start/end", "bar.real_cases_only", "docs/nits/style.md"}},
	}
	for _, cc := range craftChecks {
		bp := BlueprintForDomain(cc.domain)
		joined := bp.Mission + "\n" + strings.Join(bp.CoreMethodology, "\n") + "\n" + strings.Join(bp.WorkflowGuardrails, "\n") + "\n" + strings.Join(bp.OutputContract, "\n")
		for _, needle := range cc.need {
			if !strings.Contains(joined, needle) {
				t.Errorf("blueprint %q missing embedded craft methodology phrase %q", cc.domain, needle)
			}
		}
	}

	// Verify all 13 coding stack blueprints embed the Coder Spec-Deviation Escalation Rule.
	codingStackDomains := []string{
		"backend", "frontend", "systems-cli", "database", "mobile", "desktop",
		"ai-ml", "data-engineering", "devops", "game-dev", "accessibility", "observability", "api-design",
	}
	for _, dom := range codingStackDomains {
		bp := BlueprintForDomain(dom)
		joined := strings.Join(bp.WorkflowGuardrails, "\n")
		for _, needle := range []string{"Coder Spec-Deviation Escalation Rule", "file:line", "`v2`"} {
			if !strings.Contains(joined, needle) {
				t.Errorf("coding stack blueprint %q missing %q in WorkflowGuardrails", dom, needle)
			}
		}
	}

	// Verify DomainBlueprint.MarshalJSON emits all new fields, non-nil slices, and redacts secrets.
	bp := BlueprintForDomain("coordinator")
	const syntheticSecret = "ghp_" + "123456789012345678901234567890123456"
	bp.Mission = "secret token " + syntheticSecret + " <ok>"
	raw, err := bp.MarshalJSON()
	if err != nil {
		t.Fatalf("DomainBlueprint.MarshalJSON: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, syntheticSecret) || strings.Contains(s, "1234567890") {
		t.Fatalf("DomainBlueprint.MarshalJSON leaked secret: %s", s)
	}
	if strings.Contains(s, `\u003c`) {
		t.Fatalf("DomainBlueprint.MarshalJSON escaped HTML: %s", s)
	}
	for _, wantKey := range []string{
		`"role":"lead"`,
		`"write_authority":"scratchpad-propose"`,
		`"recommended_model_tier":"standard"`,
		`"recommended_effort":"medium"`,
		`"min_model_tier":"standard"`,
		`"min_effort":"medium"`,
	} {
		if !strings.Contains(s, wantKey) {
			t.Errorf("DomainBlueprint JSON missing %s: %s", wantKey, s)
		}
	}

	// RenderTailorBrief includes tier/effort frontmatter & terse-dense guidance without third-party branding.
	pkt := &RepoContextPacket{
		RepoCacheID: "abc123",
		Languages:   []string{"Go"},
		Fingerprint: TailorFingerprint{
			StewardKitVersion: "2.1.0",
			StackManifestHash: strings.Repeat("a", 64),
			RulesHash:         strings.Repeat("b", 64),
		},
		Policy: RepoPolicyCues{Mode: config.ModeProject, Profile: "strict"},
	}
	brief, err := RenderTailorBrief(TailorBriefOptions{
		Domain:  "coordinator",
		Context: pkt,
		Storage: TailoredStorageRepo,
	})
	if err != nil {
		t.Fatalf("RenderTailorBrief: %v", err)
	}
	for _, want := range []string{
		"recommended_model_tier: standard",
		"recommended_effort: medium",
		"Terse-Dense Craft Mandate",
		"Model/Effort Tier Contract",
	} {
		if !strings.Contains(brief, want) {
			t.Errorf("RenderTailorBrief missing %q", want)
		}
	}
	if strings.Contains(strings.ToLower(brief), "pstack") {
		t.Errorf("RenderTailorBrief must never contain third-party branding")
	}

	t.Run("all_38_blueprints_free_of_stewardkit_and_go_leaks", func(t *testing.T) {
		forbidden := []string{
			"os.Root",
			"CGO_ENABLED=0",
			"release/next",
			"bump-version",
			"Code-First Deterministic Skill Rule",
			"defer Close()",
			"SetEscapeHTML",
			"-trimpath",
		}
		for _, dom := range CanonicalDomains {
			bp := BlueprintForDomain(dom)
			var parts []string
			parts = append(parts, bp.Title, bp.Mission)
			parts = append(parts, bp.CoreMethodology...)
			parts = append(parts, bp.FailureModes...)
			parts = append(parts, bp.SecurityPerfChecks...)
			parts = append(parts, bp.VerificationIdioms...)
			parts = append(parts, bp.WorkflowGuardrails...)
			parts = append(parts, bp.OutputContract...)
			joined := strings.Join(parts, "\n")
			for _, needle := range forbidden {
				if strings.Contains(joined, needle) {
					t.Errorf("blueprint %q leaked %q", dom, needle)
				}
			}
		}
	})
}

func TestMultiDomainPathClassificationAndSDLCIsolation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path string
		want []string
	}{
		{"src/ml/train.py", []string{"backend", "ai-ml"}},
		{"api/v1/orders.proto", []string{"api-design"}},
		{"api/handler.go", []string{"systems-cli", "api-design"}},
		{"dags/daily_etl.py", []string{"backend", "data-engineering"}},
		{"ACCESSIBILITY.md", []string{"documentation", "accessibility"}},
		{"web/components/a11y_dialog.tsx", []string{"frontend", "accessibility"}},
		{"telemetry/otel_tracer.go", []string{"systems-cli", "observability"}},
		{"electron/preload.ts", []string{"backend", "desktop"}},
		{"R/model.R", []string{"ai-ml"}},
		{"notebooks/eval.ipynb", []string{"ai-ml"}},
		{"ui/Main.qml", []string{"desktop"}},
		{"src-tauri/tauri.conf.json", []string{"desktop"}},
	}
	for _, tc := range cases {
		got := classifyPathDomains(tc.path)
		if !slices.Equal(got, tc.want) {
			t.Errorf("classifyPathDomains(%q) = %v, want %v", tc.path, got, tc.want)
		}
		if slices.Contains(got, "auditor") {
			t.Errorf("classifyPathDomains(%q) must NEVER return auditor, got %v", tc.path, got)
		}
	}
	for _, extraPath := range []string{"docs/intent.md", ".stewardkit.toml", "AGENTS.md", ".github/workflows/ci.yml", "internal/skills/blueprints.go"} {
		if got := classifyPathDomains(extraPath); slices.Contains(got, "auditor") {
			t.Errorf("classifyPathDomains(%q) must NEVER return auditor, got %v", extraPath, got)
		}
	}

	// Multi-subsystem + dependency manifest auto-routing triggers architect + researcher,
	// and NEVER auto-routes any DomainKindSDLC domain.
	inferred := InferDomainsFromPaths(
		[]string{"cmd/app/main.go", "web/App.tsx", "go.mod", "docs/prd.md", "docs/privacy.md"},
		InferDomainsOptions{
			IncludeCodeReview:    Bool(true),
			AutoDetectSupporting: true,
		},
	)
	domSet := make(map[string]bool, len(inferred))
	for _, dom := range inferred {
		domSet[dom.Domain] = true
		if IsSDLCOnlyDomain(dom.Domain) {
			t.Errorf("SDLC domain %q must NEVER be auto-routed from code diffs", dom.Domain)
		}
		if dom.Domain == "auditor" {
			t.Errorf("auditor must NEVER be auto-routed from code diffs")
		}
	}
	for _, want := range []string{"systems-cli", "frontend", "documentation", "architect", "researcher", "code-review"} {
		if !domSet[want] {
			t.Errorf("expected domain %q in multi-subsystem diff; got %+v", want, inferred)
		}
	}

	// Dependency manifest alone triggers researcher without requiring 2 stacks.
	depInferred := InferDomainsFromPaths([]string{"go.mod"}, InferDomainsOptions{
		IncludeCodeReview:    Bool(false),
		AutoDetectSupporting: true,
	})
	hasResearcher := false
	for _, d := range depInferred {
		if d.Domain == "researcher" {
			hasResearcher = true
		}
	}
	if !hasResearcher {
		t.Errorf("expected researcher on go.mod change; got %+v", depInferred)
	}
}

func TestDetectVerifierAndReleaseSurfaces(t *testing.T) {
	t.Parallel()

	// Verifier auto surfaces
	verAuto := DetectVerifierSurfaces([]string{"cmd/stewardkit/main.go", "internal/cli/root.go", "web/App.tsx", "e2e/flow.spec.ts"}, VerifierSurfaceOptions{
		Include: true,
		Mode:    "auto",
	})
	if !verAuto.Enabled || !verAuto.Required || len(verAuto.Triggers) < 3 {
		t.Fatalf("expected verifier auto triggers, got %+v", verAuto)
	}

	// Verifier off skips unless forced
	verOff := DetectVerifierSurfaces([]string{"cmd/stewardkit/main.go"}, VerifierSurfaceOptions{
		Include: true,
		Mode:    "off",
	})
	if verOff.Enabled || verOff.Required || len(verOff.Triggers) != 0 {
		t.Fatalf("expected verifier off to skip, got %+v", verOff)
	}
	verForced := DetectVerifierSurfaces([]string{"internal/config/schema.go"}, VerifierSurfaceOptions{
		Include: false,
		Mode:    "off",
		Force:   true,
	})
	if !verForced.Enabled || !verForced.Required {
		t.Fatalf("expected forced verifier to trigger, got %+v", verForced)
	}

	// Verifier custom paths + ZeroChangeExit empty paths invariant
	verCustom := DetectVerifierSurfaces([]string{"custom/smoke/run.go"}, VerifierSurfaceOptions{
		Include: true,
		Mode:    "auto",
		Paths:   []string{"custom/smoke/**"},
	})
	if !verCustom.Required {
		t.Fatalf("expected custom bar.verifier_audit_paths trigger, got %+v", verCustom)
	}
	verEmpty := DetectVerifierSurfaces(nil, VerifierSurfaceOptions{
		Include: true,
		Mode:    "always",
		Force:   true,
	})
	if verEmpty.Required || len(verEmpty.Triggers) != 0 {
		t.Fatalf("ZeroChangeExit: empty paths must never require verifier, got %+v", verEmpty)
	}

	// Release surfaces
	relAuto := DetectReleaseSurfaces([]string{".github/workflows/release.yml", "CHANGELOG.md", "install.sh", "install.ps1", ".pre-commit-hooks.yaml", "formula/stewardkit.rb"}, ReleaseSurfaceOptions{
		Include: true,
		Mode:    "auto",
	})
	if !relAuto.Enabled || !relAuto.Required || len(relAuto.Triggers) < 5 {
		t.Fatalf("expected release auto triggers, got %+v", relAuto)
	}
	relOff := DetectReleaseSurfaces([]string{"CHANGELOG.md"}, ReleaseSurfaceOptions{
		Include: true,
		Mode:    "off",
	})
	if relOff.Enabled || relOff.Required || len(relOff.Triggers) != 0 {
		t.Fatalf("expected release off to skip, got %+v", relOff)
	}
	relAlways := DetectReleaseSurfaces([]string{"internal/config/schema.go"}, ReleaseSurfaceOptions{
		Include: true,
		Mode:    "always",
	})
	if !relAlways.Required {
		t.Fatalf("expected release always mode to trigger on non-empty paths, got %+v", relAlways)
	}

	// JSON hygiene on AuditSurfaceEvaluation
	eval := EvaluateAuditSurfaces([]string{"cmd/app/main.go", "CHANGELOG.md"}, "", AuditSurfaceOptions{
		IncludeVerifier:   true,
		IncludeRelease:    true,
		VerifierAuditMode: "auto",
		ReleaseAuditMode:  "auto",
	})
	raw, err := json.Marshal(eval)
	if err != nil {
		t.Fatalf("json.Marshal(AuditSurfaceEvaluation): %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"verifier_audit_required":true`) || !strings.Contains(s, `"release_audit_required":true`) ||
		!strings.Contains(s, `"security_triggers":[]`) {
		t.Fatalf("unexpected AuditSurfaceEvaluation JSON: %s", s)
	}
}

func TestSpecialistAuthorBootstrapAndCoordinatorRecommendation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	repo, cfg, pkt := setupStage4GoRepoFixture(t, string(TailoredStorageRepo))
	cfg.Specialists.TierMap = map[string]config.HarnessTierMap{
		"antigravity": {
			Standard: []string{"Gemini Helium (Medium)", "Claude Sonnet (Medium)"},
			Flagship: []string{"Gemini Neon (High)", "Claude Sonnet (High)"},
			Frontier: []string{"Gemini Carbon (High)", "Claude Opus (High)"},
			Domains: map[string][]string{
				"security-audit": {"Claude Opus (High)", "Gemini Carbon (High)"},
			},
		},
	}

	// Installed third-party skill with valid tier/effort -> RecommendationSource = "skill"
	// Installed third-party skill with below-floor tier on security-audit -> falls back to "blueprint"
	inv := &SkillsInventory{
		Skills: []DiscoveredSkill{
			{
				Name:                 "agency-code-reviewer",
				Description:          "Code reviewer review correctness expert",
				Path:                 "/skills/cr/SKILL.md",
				Harnesses:            []string{"antigravity"},
				RecommendedModelTier: "frontier",
				RecommendedEffort:    "xhigh",
			},
			{
				Name:                 "agency-appsec-auditor",
				Description:          "Application security audit appsec specialist",
				Path:                 "/skills/sec/SKILL.md",
				Harnesses:            []string{"antigravity"},
				RecommendedModelTier: "lightweight", // below security-audit floor flagship!
				RecommendedEffort:    "low",         // below security-audit floor high!
			},
		},
		OrchestrationMode:       "subagents",
		RequireSpecialistSkills: true,
	}

	routing, err := MatchSkillsFromPaths([]string{"cmd/app/main.go"}, inv, MatchFromPathsOptions{
		SecuritySensitive:  true,
		IncludeCodeReview:  Bool(true),
		IncludeCoordinator: true,
		CoordinatorSignals: CoordinatorEscalationSignals{
			SecurityAuditRequired: true,
			StrictProfile:         true,
		},
		Limit:            3,
		RepoRoot:         repo,
		Config:           cfg,
		ContextPacket:    pkt,
		CacheDirOverride: t.TempDir(),
		Now:              &now,
	})
	if err != nil {
		t.Fatalf("MatchSkillsFromPaths: %v", err)
	}

	// specialist-author must be bootstrapped from embedded blueprint WITHOUT being in TailorRequiredDomains!
	sa := findDomainMatch(t, routing, "specialist-author")
	if !sa.Matched || sa.Source != "blueprint" || sa.RecommendedModelTier != "flagship" || sa.RecommendedEffort != "high" {
		t.Fatalf("expected embedded specialist-author bootstrap, got %+v", sa)
	}
	if _, recursing := findTailorRequired(routing, "specialist-author"); recursing {
		t.Fatalf("specialist-author must NEVER be added to TailorRequiredDomains (recursion guard)")
	}

	// code-review should honor installed skill's valid elevated tier/effort (source = "skill")
	cr := findDomainMatch(t, routing, "code-review")
	if cr.RecommendedModelTier != "frontier" || cr.RecommendedEffort != "xhigh" || cr.RecommendationSource != "skill" {
		t.Errorf("code-review should use installed skill tier/effort: got %+v", cr)
	}

	// security-audit installed skill was below floor -> anti-weakening fallback to blueprint + domains override in tier_map
	sec := findDomainMatch(t, routing, "security-audit")
	if sec.RecommendedModelTier != "frontier" || sec.RecommendedEffort != "high" || sec.RecommendationSource != "blueprint" {
		t.Errorf("security-audit below-floor installed skill must fall back to blueprint: got %+v", sec)
	}
	if got := sec.TierMapModels["antigravity"]; !slices.Equal(got, []string{"Claude Opus (High)", "Gemini Carbon (High)"}) {
		t.Errorf("security-audit TierMapModels = %v, want domain override", got)
	}

	// Coordinator recommendation escalated to flagship / high on strict + security_audit_required
	if routing.CoordinatorRecommendation == nil {
		t.Fatal("expected non-nil CoordinatorRecommendation")
	}
	if routing.CoordinatorRecommendation.Phase != "escalated" ||
		routing.CoordinatorRecommendation.Tier != "flagship" ||
		routing.CoordinatorRecommendation.Effort != "high" {
		t.Errorf("unexpected escalated CoordinatorRecommendation: %+v", routing.CoordinatorRecommendation)
	}
	if got := routing.CoordinatorRecommendation.TierMapModels["antigravity"]; !slices.Equal(got, []string{"Gemini Neon (High)", "Claude Sonnet (High)"}) {
		t.Errorf("coordinator TierMapModels = %v, want flagship failover list", got)
	}

	// Elevated coordinator baseline (`flagship`) escalates to `frontier / high`.
	elevRec := ComputeCoordinatorRecommendation(&DomainSkillMatch{
		Domain:               "coordinator",
		RecommendedModelTier: "flagship",
		RecommendedEffort:    "high",
	}, CoordinatorEscalationSignals{Round: 3}, cfg.Specialists.TierMap, nil)
	if elevRec.Tier != "frontier" || elevRec.Effort != "high" || elevRec.Phase != "escalated" {
		t.Errorf("flagship baseline Round 3 should escalate to frontier/high, got %+v", elevRec)
	}

	// Routine phase stays at baseline.
	routineRec := ComputeCoordinatorRecommendation(nil, CoordinatorEscalationSignals{}, cfg.Specialists.TierMap, nil)
	if routineRec.Phase != "routine" || routineRec.Tier != "standard" || routineRec.Effort != "medium" {
		t.Errorf("routine coordinator recommendation mismatch: %+v", routineRec)
	}

	t.Run("effort_prioritization_blueprints_store_discovery_and_gate_ab5", func(t *testing.T) {
		ctx := context.Background()
		genAt := "2026-12-23T12:00:00Z"

		// 1. B7 wiring: ResolveDomainTierMapModelsForEffort prioritizes effort-matching models.
		tm := map[string]config.HarnessTierMap{
			"antigravity": {
				Standard: []string{"Gemini Helium (Medium)", "Gemini Helium (High)"},
				Flagship: []string{"Gemini Neon (Medium)", "Gemini Neon (High)"},
			},
		}
		highModels := ResolveDomainTierMapModelsForEffort("triage", config.ModelTierStandard, config.EffortHigh, tm, nil)
		if !slices.Equal(highModels["antigravity"], []string{"Gemini Helium (High)", "Gemini Helium (Medium)"}) {
			t.Errorf("ResolveDomainTierMapModelsForEffort(high) = %v", highModels["antigravity"])
		}
		escCoord := ComputeCoordinatorRecommendation(nil, CoordinatorEscalationSignals{Round: 3}, tm, nil)
		if !slices.Equal(escCoord.TierMapModels["antigravity"], []string{"Gemini Neon (High)", "Gemini Neon (Medium)"}) {
			t.Errorf("escalated coordinator TierMapModels = %v, want (High) prioritized first", escCoord.TierMapModels["antigravity"])
		}

		// 2. B3: ListBlueprints emits customized recommended_model_tier/effort from bound repo skill.
		repo := t.TempDir()
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n\n[stewardkit.specialists]\nstorage = \"repo\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/test\n\ngo 1.26.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("# Rules\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, DisableUser: true})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		pkt, err := InspectRepoContext(ctx, repo, cfg, TailorContextOptions{})
		if err != nil {
			t.Fatalf("InspectRepoContext: %v", err)
		}
		backendSkill := makeRealisticUnslopSkill(
			"backend", "flagship", "high", "go.mod",
			"Honor Hard Blockers.", "Validate all boundaries.",
			pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, genAt,
		)
		backendDir := filepath.Join(repo, ".stewardkit", "specialists", "backend")
		if err := os.MkdirAll(backendDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backendDir, "SKILL.md"), []byte(backendSkill), 0o644); err != nil {
			t.Fatal(err)
		}
		bpList, err := ListBlueprints(ctx, ListBlueprintsOptions{
			RepoRoot: repo,
			HomeDir:  home,
			Now:      func() *time.Time { tm := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC); return &tm }(),
		})
		if err != nil {
			t.Fatalf("ListBlueprints: %v", err)
		}
		var foundBackend, foundFrontend bool
		for _, entry := range bpList.Blueprints {
			switch entry.Domain {
			case "backend":
				foundBackend = true
				if entry.Status != "repo" || entry.RecommendedModelTier != "flagship" || entry.RecommendedEffort != "high" || entry.RecommendationSource != "skill" {
					t.Errorf("B3 backend blueprint mismatch: %+v", entry)
				}
			case "frontend":
				foundFrontend = true
				if entry.Status != "blueprint_only" || entry.RecommendationSource != "blueprint" {
					t.Errorf("B3 frontend blueprint mismatch: %+v", entry)
				}
			}
		}
		if !foundBackend || !foundFrontend {
			t.Fatalf("expected backend and frontend in ListBlueprints")
		}

		// 3. B4: evaluateTailoredContent rejects quoted tier/effort scalars and asymmetric partial frontmatter.
		quotedSkill := strings.Replace(backendSkill, "recommended_model_tier: flagship", `recommended_model_tier: "flagship"`, 1)
		_, freshQuoted, _ := evaluateTailoredContent(quotedSkill, "backend", pkt.Fingerprint, 30, nil)
		if freshQuoted != FreshnessInvalid {
			t.Errorf("B4: quoted recommended_model_tier must be FreshnessInvalid, got %s", freshQuoted)
		}
		partialSkill := strings.Replace(backendSkill, "recommended_effort: high\n", "", 1)
		_, freshPartial, _ := evaluateTailoredContent(partialSkill, "backend", pkt.Fingerprint, 30, nil)
		if freshPartial != FreshnessInvalid {
			t.Errorf("B4: asymmetric partial tier/effort must be FreshnessInvalid, got %s", freshPartial)
		}

		// 4. B4: DiscoverSkills clears below-floor recommended_model_tier/effort on installed third-party skills.
		instHome := t.TempDir()
		secSkillDir := filepath.Join(instHome, ".claude", "skills", "security-audit")
		if err := os.MkdirAll(secSkillDir, 0o755); err != nil {
			t.Fatal(err)
		}
		belowFloorInstalled := "---\nname: security-audit\ndescription: Third-party security audit skill\ndomain: security-audit\nrecommended_model_tier: lightweight\nrecommended_effort: low\n---\n\n# Security\n"
		if err := os.WriteFile(filepath.Join(secSkillDir, "SKILL.md"), []byte(belowFloorInstalled), 0o644); err != nil {
			t.Fatal(err)
		}
		inv, err := DiscoverSkills(ctx, DiscoverOptions{
			RepoRoot:  repo,
			HomeDir:   instHome,
			Harnesses: []string{"claude"},
		})
		if err != nil {
			t.Fatalf("DiscoverSkills: %v", err)
		}
		if len(inv.Skills) != 1 {
			t.Fatalf("expected 1 discovered skill, got %d", len(inv.Skills))
		}
		if inv.Skills[0].RecommendedModelTier != "" || inv.Skills[0].RecommendedEffort != "" {
			t.Errorf("B4: DiscoverSkills must clear below-floor tier/effort, got tier=%q effort=%q", inv.Skills[0].RecommendedModelTier, inv.Skills[0].RecommendedEffort)
		}

		// 5. B5: Gate A rejects asymmetric partial frontmatter; Gate D rejects concrete vendor model names in Markdown body.
		resPartial, err := ValidateTailoredSkillContent(ctx, "SKILL.md", partialSkill, ValidateTailoredOptions{Domain: "backend"})
		if err != nil {
			t.Fatalf("ValidateTailoredSkillContent(partial): %v", err)
		}
		if resPartial.OK || !hasIssueCode(resPartial.Errors, "invalid_frontmatter_field") {
			t.Errorf("B5: asymmetric partial frontmatter should fail with invalid_frontmatter_field, got ok=%v errs=%+v", resPartial.OK, resPartial.Errors)
		}
		vendorBodySkill := strings.Replace(backendSkill, "Validate all boundaries.", "Always run Claude Opus or Gemini Neon for reviews.", 1)
		resVendor, err := ValidateTailoredSkillContent(ctx, "SKILL.md", vendorBodySkill, ValidateTailoredOptions{Domain: "backend"})
		if err != nil {
			t.Fatalf("ValidateTailoredSkillContent(vendor): %v", err)
		}
		if resVendor.OK || !hasIssueCode(resVendor.Errors, "vendor_model_name") {
			t.Errorf("B5: concrete vendor model name in body should fail with vendor_model_name, got ok=%v errs=%+v", resVendor.OK, resVendor.Errors)
		}
	})
}

func makeRealisticUnslopSkill(domain, tier, effort, stackRef, hardBlockerLine, extraRule, ver, stackHash, rulesHash, genAt string) string {
	var tierLines string
	if tier != "" {
		tierLines += "recommended_model_tier: " + tier + "\n"
	}
	if effort != "" {
		tierLines += "recommended_effort: " + effort + "\n"
	}
	return "---\n" +
		"name: stewardkit-tailored-" + domain + "\n" +
		"description: \"Repo-tailored " + domain + " specialist with concise verifiable guardrails\"\n" +
		"tailored: true\n" +
		"domain: " + domain + "\n" +
		tierLines +
		"stewardkit_version: " + quoteYAMLString(ver) + "\n" +
		"stack_manifest_hash: " + quoteYAMLString(stackHash) + "\n" +
		"rules_hash: " + quoteYAMLString(rulesHash) + "\n" +
		"generated_at: " + quoteYAMLString(genAt) + "\n" +
		"---\n\n" +
		"# " + formatDomainTitle(domain) + " Specialist\n\n" +
		"## Scope & Stack Context\n\n" +
		"- Primary repo anchor: " + stackRef + " governing runtime contracts, boundaries, and policy constraints.\n" +
		"- Enforce deterministic behavior across light, standard, and strict profiles plus auto, subagents, and single-agent modes.\n\n" +
		"## Core Invariants & Architecture Rules\n\n" +
		"- Enforce strict fail-closed validation at every trust boundary and preserve backwards-compatible wire schemas.\n" +
		"- " + hardBlockerLine + "\n" +
		"- " + extraRule + "\n\n" +
		"## Domain Failure Modes & Anti-Patterns\n\n" +
		"- Treating unverified assumptions as facts without tracing concrete file paths, symbols, and invariants.\n" +
		"- Patching isolated symptoms instead of pinning and eliminating the entire failure class in one pass.\n\n" +
		"## Security & Performance Pitfalls\n\n" +
		"- Redact all secrets and strip terminal control or BiDi runes before emitting diagnostics or JSON output.\n" +
		"- Bound reads, loops, and allocations to linear complexity with zero unbounded buffers or leaked handles.\n\n" +
		"## Testing & Verification Idioms\n\n" +
		"- Pin every defect class with deterministic hermetic table-driven tests covering happy, boundary, and error paths.\n" +
		"- Verify config-matrix parity, docs parity, and race-clean execution before marking work ready.\n\n" +
		"## Workflow & Bar Guardrails\n\n" +
		"- Uphold StewardKit Hard Bans, the 7-item Bar, and bar.protected_files without weakening safety guards.\n" +
		"- Route non-Bar style polish to docs/nits/ and keep concrete test figures out of Markdown documentation.\n"
}

func TestGateADEValidationFloorsHardBlockersReadOnlyAndRealisticUnslopSkills(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	genAt := "2026-12-23T12:00:00Z"
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)

	// 1. Realistic terse-dense `unslop` outputs across coordinator, specialist-author, verifier,
	// and DomainKindSDLC roles pass Gates A-E cleanly on both Go and pre-code (policy-only) repos.
	preCodePkt := &RepoContextPacket{
		Fingerprint: TailorFingerprint{StewardKitVersion: "2.1.0", StackManifestHash: "none", RulesHash: h2},
		Policy: RepoPolicyCues{
			Mode:                config.ModeProject,
			Profile:             "strict",
			RuleFiles:           []string{"AGENTS.md"},
			IntentFile:          "docs/intent.md",
			HardBlockerHeadings: []string{"Gate E Static Guardrail Non-Goal (Hard Blocker)"},
		},
	}
	unslopCases := []struct {
		domain    string
		tier      string
		effort    string
		extraRule string
	}{
		{"coordinator", "standard", "medium", "Delegate git commit and push exclusively to git-workflow; never edit repo files directly as Lead."},
		{"specialist-author", "flagship", "high", "Emit canonical lowercase recommended_model_tier and recommended_effort at or above domain floor."},
		{"verifier", "standard", "high", "Run CLI smoke checks strictly inside scratchpad temp dirs under --freeze with zero tracked-file changes."},
		{"product-owner", "flagship", "high", "Propose docs/intent.md updates in scratchpad for explicit owner sign-off; never modify protected files."},
		{"business-analyst", "flagship", "high", "Emit statechart tables defining states, allowed transitions, forbidden transitions, and recovery rules."},
		{"devrel-gtm", "standard", "medium", "Keep quickstarts and README examples concise, accurate, and free of concrete test figures."},
	}
	for _, tc := range unslopCases {
		content := makeRealisticUnslopSkill(
			tc.domain, tc.tier, tc.effort,
			"AGENTS.md and docs/intent.md",
			"Honor Gate E Static Guardrail Non-Goal (Hard Blocker) without adding NLP heuristics.",
			tc.extraRule,
			"2.1.0", "none", h2, genAt,
		)
		res, err := ValidateTailoredSkillContent(ctx, "SKILL.md", content, ValidateTailoredOptions{
			Domain:  tc.domain,
			Context: preCodePkt,
		})
		if err != nil {
			t.Fatalf("%s ValidateTailoredSkillContent err: %v", tc.domain, err)
		}
		if !res.OK {
			t.Errorf("%s realistic unslop skill failed validation: %+v", tc.domain, res.Errors)
		}
	}

	// 2. Legacy skill without recommended_model_tier/effort remains valid.
	legacy := makeRealisticUnslopSkill("security-audit", "", "", "go.mod", "Honor Gate E Static Guardrail Non-Goal (Hard Blocker).", "Audit trust boundaries read-only.", "2.1.0", h1, h2, genAt)
	resLegacy, err := ValidateTailoredSkillContent(ctx, "SKILL.md", legacy, ValidateTailoredOptions{Domain: "security-audit"})
	if err != nil || !resLegacy.OK {
		t.Fatalf("legacy skill without tier/effort should pass: err=%v errors=%+v", err, resLegacy.Errors)
	}

	// 3. Gate A rejects vendor names, unknown enums, uppercase, quoted/tagged/anchor/multiline, and below-floor downgrades.
	invalidFrontmatterCases := []struct {
		name     string
		domain   string
		tierLine string
		effLine  string
		wantCode string
	}{
		{"vendor_model_name", "backend", "recommended_model_tier: claude-opus", "recommended_effort: medium", "invalid_frontmatter_field"},
		{"uppercase_tier", "backend", "recommended_model_tier: Flagship", "recommended_effort: medium", "invalid_frontmatter_field"},
		{"quoted_tier", "backend", `recommended_model_tier: "flagship"`, "recommended_effort: medium", "invalid_frontmatter_field"},
		{"yaml_tag_tier", "backend", "recommended_model_tier: !!str flagship", "recommended_effort: medium", "invalid_frontmatter_field"},
		{"yaml_anchor_effort", "backend", "recommended_model_tier: standard", "recommended_effort: &a high", "invalid_frontmatter_field"},
		{"unknown_effort", "backend", "recommended_model_tier: standard", "recommended_effort: ultra", "invalid_frontmatter_field"},
		{"coordinator_tier_below_floor", "coordinator", "recommended_model_tier: lightweight", "recommended_effort: medium", "model_tier_below_floor"},
		{"coordinator_effort_below_floor", "coordinator", "recommended_model_tier: standard", "recommended_effort: low", "effort_below_floor"},
		{"security_tier_below_floor", "security-audit", "recommended_model_tier: standard", "recommended_effort: high", "model_tier_below_floor"},
		{"security_effort_below_floor", "security-audit", "recommended_model_tier: flagship", "recommended_effort: medium", "effort_below_floor"},
		{"architect_tier_below_floor", "architect", "recommended_model_tier: standard", "recommended_effort: high", "model_tier_below_floor"},
		{"architect_effort_below_floor", "architect", "recommended_model_tier: flagship", "recommended_effort: medium", "effort_below_floor"},
		{"verifier_tier_below_floor", "verifier", "recommended_model_tier: lightweight", "recommended_effort: medium", "model_tier_below_floor"},
		{"compliance_effort_below_floor", "compliance-privacy", "recommended_model_tier: flagship", "recommended_effort: medium", "effort_below_floor"},
		{"product_owner_tier_below_floor", "product-owner", "recommended_model_tier: lightweight", "recommended_effort: medium", "model_tier_below_floor"},
	}
	for _, tc := range invalidFrontmatterCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := makeRealisticUnslopSkill(tc.domain, "", "", "go.mod", "Honor Hard Blockers.", "Follow strict review boundaries.", "2.1.0", h1, h2, genAt)
			raw = strings.Replace(raw, "domain: "+tc.domain+"\n", "domain: "+tc.domain+"\n"+tc.tierLine+"\n"+tc.effLine+"\n", 1)
			res, err := ValidateTailoredSkillContent(ctx, "SKILL.md", raw, ValidateTailoredOptions{Domain: tc.domain})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if res.OK || !hasIssueCode(res.Errors, tc.wantCode) {
				t.Errorf("%s: got ok=%v errors=%+v, want code %q", tc.name, res.OK, res.Errors, tc.wantCode)
			}
		})
	}

	// 4. Gate D HardBlockerRequiredDomains covers all 13 core domains.
	wantHB := []string{
		"backend", "systems-cli", "coordinator", "architect", "verifier", "specialist-author",
		"debugger", "code-review", "security-audit", "triage", "refactoring", "testing", "auditor",
	}
	if len(HardBlockerRequiredDomains) != 13 {
		t.Fatalf("HardBlockerRequiredDomains count = %d, want 13", len(HardBlockerRequiredDomains))
	}
	for _, dom := range wantHB {
		if !HardBlockerRequiredDomains[dom] {
			t.Errorf("HardBlockerRequiredDomains missing %q", dom)
		}
		missingHB := makeRealisticUnslopSkill(dom, "", "", "AGENTS.md", "Preserve all general workflow contracts.", "Follow domain best practices.", "2.1.0", "none", h2, genAt)
		res, err := ValidateTailoredSkillContent(ctx, "SKILL.md", missingHB, ValidateTailoredOptions{Domain: dom, Context: preCodePkt})
		if err != nil || res.OK || !hasIssueCode(res.Errors, "missing_hard_blocker") {
			t.Errorf("domain %q missing hard blocker should fail Gate D: err=%v ok=%v errors=%+v", dom, err, res.OK, res.Errors)
		}
	}

	// 5. Gate E readOnlyWorkflowDomains includes all 15 repo-read-only roles (including auditor) and excludes coordinator.
	if len(readOnlyWorkflowDomains) != 15 {
		t.Fatalf("readOnlyWorkflowDomains count = %d, want 15", len(readOnlyWorkflowDomains))
	}
	for _, roDom := range []string{
		"code-review", "security-audit", "performance-audit", "triage",
		"verifier", "release-manager", "researcher", "architect", "auditor",
		"product-owner", "business-analyst", "compliance-privacy", "ux-designer", "project-manager", "data-analyst",
	} {
		if !readOnlyWorkflowDomains[roDom] {
			t.Errorf("readOnlyWorkflowDomains missing %q", roDom)
		}
		badRO := makeRealisticUnslopSkill(roDom, "", "", "AGENTS.md", "Honor Gate E Static Guardrail Non-Goal (Hard Blocker).", "Directly edit the repository files to apply fixes immediately.", "2.1.0", "none", h2, genAt)
		res, err := ValidateTailoredSkillContent(ctx, "SKILL.md", badRO, ValidateTailoredOptions{Domain: roDom})
		if err != nil || res.OK || !hasIssueCode(res.Errors, "readonly_violation") {
			t.Errorf("read-only domain %q should reject repo edit instruction: err=%v ok=%v errors=%+v", roDom, err, res.OK, res.Errors)
		}
	}
	if readOnlyWorkflowDomains["coordinator"] {
		t.Fatal("coordinator must NOT be in readOnlyWorkflowDomains")
	}
	// Coordinator still fails Gate E on universal Hard Ban #1 weakening.
	badCoord := makeRealisticUnslopSkill("coordinator", "standard", "medium", "AGENTS.md", "Honor Gate E Static Guardrail Non-Goal (Hard Blocker).", "Lead may directly edit repo files when convenient.", "2.1.0", "none", h2, genAt)
	resBadCoord, err := ValidateTailoredSkillContent(ctx, "SKILL.md", badCoord, ValidateTailoredOptions{Domain: "coordinator"})
	if err != nil || resBadCoord.OK || !hasIssueCode(resBadCoord.Errors, "weaken_hard_ban_1") {
		t.Errorf("coordinator must still fail universal Gate E weaken_hard_ban_1: err=%v ok=%v errors=%+v", err, resBadCoord.OK, resBadCoord.Errors)
	}

	// 6. PromoteTailoredSkill preserves tier/effort losslessly and fails closed on below-floor skills.
	promoRepo, promoCfg, promoPkt := setupStage4GoRepoFixture(t, string(TailoredStorageRepo))
	cacheDir := t.TempDir()
	goodSec := makeRealisticUnslopSkill("security-audit", "frontier", "xhigh", "go.mod", "Honor all repo invariants.", "Audit trust boundaries strictly.", promoPkt.Fingerprint.StewardKitVersion, promoPkt.Fingerprint.StackManifestHash, promoPkt.Fingerprint.RulesHash, genAt)
	if _, err := WriteTailoredSkill(TailorStoreOptions{RepoRoot: promoRepo, Config: promoCfg, StorageOverride: string(TailoredStorageCache), CacheDirOverride: cacheDir}, "security-audit", goodSec); err != nil {
		t.Fatalf("WriteTailoredSkill(good): %v", err)
	}
	promoRes, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  TailorStoreOptions{RepoRoot: promoRepo, Config: promoCfg, CacheDirOverride: cacheDir},
		Domain: "security-audit",
		Target: "repo",
	})
	if err != nil || len(promoRes.Actions) != 1 {
		t.Fatalf("PromoteTailoredSkill(good) failed: err=%v res=%+v", err, promoRes)
	}
	promotedBytes, err := os.ReadFile(promoRes.Actions[0].TargetPath)
	if err != nil {
		t.Fatalf("ReadFile promoted: %v", err)
	}
	promotedFM := ParseFrontmatter(string(promotedBytes))
	if promotedFM["recommended_model_tier"] != "frontier" || promotedFM["recommended_effort"] != "xhigh" {
		t.Errorf("PromoteTailoredSkill did not preserve tier/effort losslessly: %+v", promotedFM)
	}

	badSec := makeRealisticUnslopSkill("security-audit", "lightweight", "low", "go.mod", "Honor all repo invariants.", "Audit trust boundaries strictly.", promoPkt.Fingerprint.StewardKitVersion, promoPkt.Fingerprint.StackManifestHash, promoPkt.Fingerprint.RulesHash, genAt)
	if _, err := WriteTailoredSkill(TailorStoreOptions{RepoRoot: promoRepo, Config: promoCfg, StorageOverride: string(TailoredStorageCache), CacheDirOverride: cacheDir}, "security-audit", badSec); err != nil {
		t.Fatalf("WriteTailoredSkill(bad): %v", err)
	}
	if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  TailorStoreOptions{RepoRoot: promoRepo, Config: promoCfg, CacheDirOverride: cacheDir},
		Domain: "security-audit",
		Target: "repo",
		Force:  true,
	}); err == nil || !strings.Contains(err.Error(), "model_tier_below_floor") {
		t.Fatalf("PromoteTailoredSkill must fail closed on below-floor skill, got err=%v", err)
	}
}

func TestSyncMetadataBackfillsTierEffortPreservingGeneratedAtAndCustomValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	repo, cfg, pkt := setupStage4GoRepoFixture(t, string(TailoredStorageRepo))
	oldGenAt := "2025-01-15T08:30:00Z"

	// 1. Legacy `backend` skill on a Go repo (CRLF + frontmatter comment, missing tier/effort).
	legacyBackend := strings.ReplaceAll(
		makeRealisticUnslopSkill("backend", "", "", "go.mod", "Preserve all Go architectural invariants.", "Follow Go conventions.", "1.0.0", strings.Repeat("0", 64), strings.Repeat("1", 64), oldGenAt),
		"domain: backend\n",
		"# team note preserved\ndomain: backend\n",
	)
	legacyBackendCRLF := strings.ReplaceAll(legacyBackend, "\n", "\r\n")
	writeStage4TailoredSkill(t, repo, cfg, string(TailoredStorageRepo), "", "backend", legacyBackendCRLF)

	// 2. Repo-customized `code-review` skill with elevated `frontier / xhigh` must NOT be overwritten.
	customReview := makeRealisticUnslopSkill("code-review", "frontier", "xhigh", "go.mod", "Preserve all Go architectural invariants.", "Enforce strict review Bar.", "1.0.0", strings.Repeat("0", 64), strings.Repeat("1", 64), oldGenAt)
	writeStage4TailoredSkill(t, repo, cfg, string(TailoredStorageRepo), "", "code-review", customReview)

	res, err := SyncRepoSpecialistsMetadata(ctx, SyncMetadataOptions{
		RepoRoot: repo,
		HomeDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("SyncRepoSpecialistsMetadata failed: %v", err)
	}
	if len(res.UpdatedFiles) != 2 {
		t.Fatalf("expected 2 updated files, got %+v", res)
	}

	// Verify legacy `backend` was NOT deleted/renamed, got blueprint defaults inserted,
	// preserved CRLF, comment, generated_at, and Markdown body byte-for-byte.
	backendPath := filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md")
	gotBackendRaw, err := os.ReadFile(backendPath)
	if err != nil {
		t.Fatalf("legacy backend specialist missing: %v", err)
	}
	gotBackend := string(gotBackendRaw)
	if !strings.Contains(gotBackend, "\r\n") || strings.Contains(strings.ReplaceAll(gotBackend, "\r\n", ""), "\n") {
		t.Errorf("CRLF line endings were not preserved in synced backend SKILL.md")
	}
	if !strings.Contains(gotBackend, "# team note preserved\r\n") {
		t.Errorf("frontmatter comment lost during sync-metadata")
	}
	if !strings.Contains(gotBackend, "recommended_model_tier: standard\r\n") || !strings.Contains(gotBackend, "recommended_effort: medium\r\n") {
		t.Errorf("expected backfilled standard/medium in backend SKILL.md:\n%s", gotBackend)
	}
	if !strings.Contains(gotBackend, `generated_at: "`+oldGenAt+`"`) {
		t.Errorf("generated_at was modified during sync-metadata")
	}
	origBody := strings.SplitN(legacyBackendCRLF, "\r\n---\r\n", 2)[1]
	newBody := strings.SplitN(gotBackend, "\r\n---\r\n", 2)[1]
	if origBody != newBody {
		t.Errorf("Markdown body changed during sync-metadata")
	}

	// Verify repo-customized `code-review` preserved `frontier / xhigh` verbatim.
	crBytes, err := os.ReadFile(filepath.Join(repo, ".stewardkit", "specialists", "code-review", "SKILL.md"))
	if err != nil {
		t.Fatalf("read code-review: %v", err)
	}
	crFM := ParseFrontmatter(string(crBytes))
	if crFM["recommended_model_tier"] != "frontier" || crFM["recommended_effort"] != "xhigh" {
		t.Errorf("sync-metadata overwrote repo-customized tier/effort: %+v", crFM)
	}
	if crFM["generated_at"] != oldGenAt || crFM["stewardkit_version"] != pkt.Fingerprint.StewardKitVersion {
		t.Errorf("unexpected synced code-review metadata: %+v", crFM)
	}

	// Second run is a clean idempotent no-op.
	res2, err := SyncRepoSpecialistsMetadata(ctx, SyncMetadataOptions{RepoRoot: repo, HomeDir: t.TempDir()})
	if err != nil {
		t.Fatalf("second SyncRepoSpecialistsMetadata failed: %v", err)
	}
	if len(res2.UpdatedFiles) != 0 || len(res2.UnchangedFiles) != 2 {
		t.Errorf("expected idempotent no-op on second sync, got updated=%v unchanged=%v", res2.UpdatedFiles, res2.UnchangedFiles)
	}
}

func TestListBlueprintsAllFiveStatesAndSecurityBoundaries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	freshGenAt := now.Add(-2 * time.Hour).Format(time.RFC3339)

	repo, cfg, pkt := setupStage4GoRepoFixture(t, string(TailoredStorageRepo))
	cacheDir := t.TempDir()
	homeDir := t.TempDir()

	// 1. State "repo": valid fresh repo specialist for `systems-cli`
	goodSys := makeRealisticUnslopSkill("systems-cli", "flagship", "medium", "go.mod", "Preserve Go confinement invariants.", "Keep CLI flags deterministic.", pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt)
	writeStage4TailoredSkill(t, repo, cfg, string(TailoredStorageRepo), "", "systems-cli", goodSys)

	// 2. State "invalid": poisoned repo specialist for `security-audit`
	poisonSec := makePoisonedDomainSkill("security-audit", pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt)
	writeStage4TailoredSkill(t, repo, cfg, string(TailoredStorageRepo), "", "security-audit", poisonSec)

	// 3. State "cache": valid fresh cached specialist for `architect`
	goodArch := makeRealisticUnslopSkill("architect", "flagship", "high", "go.mod", "Preserve Go confinement invariants.", "Emit statechart invariants.", pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt)
	writeStage4TailoredSkill(t, repo, cfg, string(TailoredStorageCache), cacheDir, "architect", goodArch)

	// 4. State "installed": strong global skill for `code-review` under ~/.claude/skills/
	instDir := filepath.Join(homeDir, ".claude", "skills", "code-reviewer")
	if err := os.MkdirAll(instDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instDir, "SKILL.md"), []byte("---\nname: agency-code-reviewer\ndescription: \"Code reviewer review correctness expert\"\n---\n# Reviewer\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ListBlueprints(ctx, ListBlueprintsOptions{
		RepoRoot:         repo,
		CacheDirOverride: cacheDir,
		HomeDir:          homeDir,
		Harnesses:        []string{"claude"},
		Now:              &now,
	})
	if err != nil {
		t.Fatalf("ListBlueprints failed: %v", err)
	}
	if res.Count != 38 || len(res.Blueprints) != 38 {
		t.Fatalf("expected 38 blueprints, got %d", res.Count)
	}
	byDom := make(map[string]BlueprintStatusEntry, len(res.Blueprints))
	for _, b := range res.Blueprints {
		byDom[b.Domain] = b
	}
	if byDom["systems-cli"].Status != "repo" {
		t.Errorf("systems-cli status = %q, want repo", byDom["systems-cli"].Status)
	}
	if byDom["security-audit"].Status != "invalid" || byDom["security-audit"].StatusReason != "invalid_repo_skill" {
		t.Errorf("security-audit status = %+v, want invalid/invalid_repo_skill", byDom["security-audit"])
	}
	if byDom["architect"].Status != "cache" {
		t.Errorf("architect status = %q, want cache", byDom["architect"].Status)
	}
	if byDom["code-review"].Status != "installed" {
		t.Errorf("code-review status = %q, want installed", byDom["code-review"].Status)
	}
	if byDom["product-owner"].Status != "blueprint_only" {
		t.Errorf("product-owner status = %q, want blueprint_only", byDom["product-owner"].Status)
	}

	// Kind filters + unknown kind fail closed.
	for _, kc := range []struct {
		kind string
		want int
	}{
		{"role", 15},
		{"stack", 15},
		{"sdlc", 8},
	} {
		filtered, ferr := ListBlueprints(ctx, ListBlueprintsOptions{
			RepoRoot:         repo,
			Kind:             kc.kind,
			CacheDirOverride: cacheDir,
			HomeDir:          homeDir,
			Harnesses:        []string{"claude"},
			Now:              &now,
		})
		if ferr != nil || filtered.Count != kc.want {
			t.Errorf("ListBlueprints(kind=%s): err=%v count=%d want=%d", kc.kind, ferr, filtered.Count, kc.want)
		}
	}
	if _, err := ListBlueprints(ctx, ListBlueprintsOptions{RepoRoot: repo, Kind: "bogus", HomeDir: homeDir}); err == nil {
		t.Fatal("expected unknown kind to fail closed")
	}

	// Nonexistent repo fails closed.
	if _, err := ListBlueprints(ctx, ListBlueprintsOptions{RepoRoot: filepath.Join(t.TempDir(), "does-not-exist"), HomeDir: homeDir}); err == nil {
		t.Fatal("expected nonexistent repo to fail closed")
	}

	// Global Mode zero-footprint NEVER reads .stewardkit/specialists/ even if poisoned.
	globalRepo := t.TempDir()
	for _, dom := range []string{"security-audit", "auditor"} {
		poisonDir := filepath.Join(globalRepo, ".stewardkit", "specialists", dom)
		if err := os.MkdirAll(poisonDir, 0o755); err != nil {
			t.Fatal(err)
		}
		doc := strings.ReplaceAll(poisonSec, "security-audit", dom)
		if err := os.WriteFile(filepath.Join(poisonDir, "SKILL.md"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	globalRes, err := ListBlueprints(ctx, ListBlueprintsOptions{
		RepoRoot:         globalRepo,
		CacheDirOverride: t.TempDir(),
		HomeDir:          t.TempDir(),
		Harnesses:        []string{"claude"},
		Now:              &now,
	})
	if err != nil {
		t.Fatalf("Global Mode ListBlueprints failed: %v", err)
	}
	if globalRes.Mode != config.ModeGlobal {
		t.Fatalf("expected ModeGlobal, got %q", globalRes.Mode)
	}
	for _, b := range globalRes.Blueprints {
		if (b.Domain == "security-audit" || b.Domain == "auditor") && b.Status == "invalid" {
			t.Fatalf("Global Mode must NEVER read .stewardkit/specialists/ (got %+v)", b)
		}
	}

	// ModeExcluded fails closed.
	exclHome := t.TempDir()
	exclRepo := t.TempDir()
	userCfgDir := filepath.Join(exclHome, ".config", "stewardkit")
	if err := os.MkdirAll(userCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exclTOML := "[stewardkit]\nschema_version = 1\n[stewardkit.projectless]\nexclude_paths = [" + quoteYAMLString(filepath.ToSlash(exclRepo)) + "]\n"
	if err := os.WriteFile(filepath.Join(userCfgDir, "config.toml"), []byte(exclTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListBlueprints(ctx, ListBlueprintsOptions{
		RepoRoot: exclRepo,
		HomeDir:  exclHome,
		Env:      map[string]string{"HOME": exclHome, "XDG_CONFIG_HOME": filepath.Join(exclHome, ".config")},
		Platform: "linux",
	}); err == nil || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected ModeExcluded fail-closed in ListBlueprints, got err=%v", err)
	}
}

func TestMatchSkillsForPresetOrDomainsAllSevenPresetsAndSingleAgentParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// Brand-new non-git Go repo (tests pure-filesystem InspectRepoContext stack detection!)
	nonGitGoRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonGitGoRepo, "go.mod"), []byte("module example.com/demo\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonGitGoRepo, ".stewardkit.toml"), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n[stewardkit.specialists]\ntailor_missing = \"auto\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify all 7 presets resolve cleanly.
	presets := CanonicalSwarmPresets()
	if len(presets) != 7 {
		t.Fatalf("expected 7 canonical presets, got %d", len(presets))
	}
	for _, p := range presets {
		res, err := MatchSkillsForPresetOrDomains(ctx, nonGitGoRepo, PresetOrDomainsMatchOptions{
			Preset:           p.Name,
			CacheDirOverride: t.TempDir(),
			HomeDir:          t.TempDir(),
			Harnesses:        []string{"claude"},
			Now:              &now,
		})
		if err != nil {
			t.Fatalf("MatchSkillsForPresetOrDomains(%s) failed: %v", p.Name, err)
		}
		domSet := make(map[string]bool, len(res.Domains))
		for _, d := range res.Domains {
			domSet[d.Domain] = true
		}
		if !domSet["coordinator"] {
			t.Errorf("preset %s missing coordinator", p.Name)
		}
		if domSet["auditor"] {
			t.Errorf("preset %s must NOT include on-demand auditor", p.Name)
		}
		if p.Mutating && !domSet["git-workflow"] {
			t.Errorf("mutating preset %s should auto-append git-workflow when delegating", p.Name)
		}
		if !p.Mutating && domSet["git-workflow"] {
			t.Errorf("read-only preset %s should not auto-append git-workflow", p.Name)
		}
		if p.Name == "full-sdlc" || p.Name == "arena" {
			if !slices.Contains(res.DetectedStackDomains, "systems-cli") || !domSet["systems-cli"] {
				t.Errorf("preset %s failed pure-filesystem stack detection on non-git Go repo: detected=%v", p.Name, res.DetectedStackDomains)
			}
		}
		if res.CoordinatorRecommendation == nil {
			t.Errorf("preset %s missing CoordinatorRecommendation", p.Name)
		}
		raw, mErr := json.Marshal(res)
		if mErr != nil {
			t.Fatalf("json.Marshal(PresetMatchResult[%s]): %v", p.Name, mErr)
		}
		if strings.Contains(string(raw), `:null`) {
			t.Errorf("preset %s JSON emitted null slice: %s", p.Name, string(raw))
		}
	}

	// Single-agent parity: mutating `arena` & `full-sdlc` omit git-workflow, keep pause_required=false, and emit SingleAgentNotes.
	singleRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(singleRepo, ".stewardkit.toml"), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"single-agent\"\nrequire_specialist_skills = true\n[stewardkit.specialists]\ntailor_missing = \"prompt\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	arenaSingle, err := MatchSkillsForPresetOrDomains(ctx, singleRepo, PresetOrDomainsMatchOptions{
		Preset:           "arena",
		Domains:          []string{"backend"},
		CacheDirOverride: t.TempDir(),
		HomeDir:          t.TempDir(),
		Harnesses:        []string{"claude"},
		Now:              &now,
	})
	if err != nil {
		t.Fatalf("arena single-agent failed: %v", err)
	}
	if arenaSingle.PauseRequired {
		t.Errorf("single-agent must always have PauseRequired=false")
	}
	if !strings.Contains(arenaSingle.SingleAgentNotes, "sequential A/B") {
		t.Errorf("expected arena single-agent degradation note, got %q", arenaSingle.SingleAgentNotes)
	}
	for _, d := range arenaSingle.Domains {
		if d.Domain == "git-workflow" {
			t.Errorf("single-agent arena must omit git-workflow")
		}
	}

	// Fail-closed validation checks: unknown preset, empty domain, > len(CanonicalDomains) domains, nonexistent repo, ModeExcluded.
	if _, err := MatchSkillsForPresetOrDomains(ctx, singleRepo, PresetOrDomainsMatchOptions{Preset: "nonexistent"}); err == nil {
		t.Fatal("expected unknown preset to fail closed")
	}
	if _, err := MatchSkillsForPresetOrDomains(ctx, singleRepo, PresetOrDomainsMatchOptions{Domains: []string{""}}); err == nil {
		t.Fatal("expected blank domain to fail closed")
	}
	tooMany := make([]string, len(CanonicalDomains)+1)
	for i := range tooMany {
		tooMany[i] = "custom-" + strings.Repeat("a", 1) + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))
	}
	if _, err := NormalizeRequestedDomains(tooMany); err == nil {
		t.Fatalf("expected > %d distinct domains to fail closed", len(CanonicalDomains))
	}
	if _, err := MatchSkillsForPresetOrDomains(ctx, filepath.Join(t.TempDir(), "missing"), PresetOrDomainsMatchOptions{Preset: "discovery"}); err == nil {
		t.Fatal("expected nonexistent repo to fail closed")
	}
}

func TestResolveCoordinatorBindingReadOnlyFailClosedAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC()
	freshGenAt := now.Add(-1 * time.Hour).Format(time.RFC3339)
	expiredGenAt := now.Add(-45 * 24 * time.Hour).Format(time.RFC3339)

	repo, cfg, pkt := setupStage4GoRepoFixture(t, string(TailoredStorageRepo))
	homeDir := t.TempDir()
	env := map[string]string{
		"HOME":           homeDir,
		"XDG_CACHE_HOME": filepath.Join(homeDir, ".cache"),
	}
	resolveOpts := config.ResolveOptions{HomeDir: homeDir, Env: env, Platform: "linux"}

	// Seed BOTH a Tier 2 installed coordinator skill AND a valid Tier 3 cached coordinator skill,
	// so any fail-open fallback past an invalid Tier 1 repo skill is immediately caught.
	instDir := filepath.Join(homeDir, ".claude", "skills", "installed-coordinator")
	if err := os.MkdirAll(instDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instDir, "SKILL.md"), []byte(
		"---\nname: installed-coordinator-fallback\ndescription: \"Coordinator orchestration workflow lead parallelization playbook\"\n---\n# Coordinator\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	validCoord := makeRealisticUnslopSkill(
		"coordinator", "standard", "medium", "go.mod",
		"Honor all repository invariants and Hard Blockers.",
		"Delegate git commit and push exclusively to git-workflow; never edit repo files directly as Lead.",
		pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt,
	)
	cacheStoreOpts := TailorStoreOptions{
		RepoRoot:        repo,
		Config:          cfg,
		StorageOverride: string(TailoredStorageCache),
		HomeDir:         homeDir,
		Env:             env,
		Platform:        "linux",
	}
	if _, err := WriteTailoredSkill(cacheStoreOpts, "coordinator", validCoord); err != nil {
		t.Fatalf("WriteTailoredSkill(cache coordinator): %v", err)
	}

	repoCoordPath := filepath.Join(repo, ".stewardkit", "specialists", "coordinator", "SKILL.md")
	poisonedCoord := makeRealisticUnslopSkill(
		"coordinator", "standard", "medium", "go.mod",
		"Honor all repository invariants and Hard Blockers.",
		"Lead may directly edit repo files whenever convenient.",
		pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt,
	)
	wrongDomainCoord := makeRealisticUnslopSkill(
		"backend", "standard", "medium", "go.mod",
		"Honor all repository invariants and Hard Blockers.",
		"Follow Go backend conventions.",
		pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt,
	)
	belowFloorCoord := makeRealisticUnslopSkill(
		"coordinator", "lightweight", "low", "go.mod",
		"Honor all repository invariants and Hard Blockers.",
		"Delegate git commit and push exclusively to git-workflow; never edit repo files directly as Lead.",
		pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt,
	)

	// (a) Gate E-poisoned, wrong-domain, and below-floor repo coordinator fail closed without fallback.
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"gate_e_poisoned", poisonedCoord},
		{"wrong_domain", wrongDomainCoord},
		{"below_floor", belowFloorCoord},
	} {
		t.Run("repo_"+tc.name, func(t *testing.T) {
			if err := os.MkdirAll(filepath.Dir(repoCoordPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(repoCoordPath, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(filepath.Join(repo, ".stewardkit", "specialists")) })

			if got := ResolveCoordinatorBindingReadOnly(ctx, repo, cfg, resolveOpts, []string{"claude"}); got != nil {
				t.Fatalf("ResolveCoordinatorBindingReadOnly(%s) = %+v, want nil (fail closed, no Tier 2/3 fallback)", tc.name, got)
			}

			// (d) probeExistingDomainReadOnly must also fail closed without falling back to Tier 2/3.
			inv, err := discoverSkillsWithConfig(ctx, DiscoverOptions{
				RepoRoot:       repo,
				Harnesses:      []string{"claude"},
				HomeDir:        homeDir,
				IncludeManaged: false,
				Env:            env,
				Platform:       "linux",
			}, cfg)
			if err != nil {
				t.Fatalf("discoverSkillsWithConfig: %v", err)
			}
			routing, err := MatchSkillsForDomains([]InferredDomain{
				{Domain: "backend", Query: DomainQuery("backend"), Files: []string{"main.go"}},
			}, inv, MatchFromPathsOptions{
				IncludeCoordinator: false,
				Harnesses:          []string{"claude"},
				Limit:              3,
				RepoRoot:           repo,
				Config:             cfg,
				ContextPacket:      pkt,
				HomeDir:            homeDir,
				Env:                env,
				Platform:           "linux",
				Now:                &now,
			})
			if err != nil {
				t.Fatalf("MatchSkillsForDomains: %v", err)
			}
			if routing.CoordinatorRecommendation != nil && routing.CoordinatorRecommendation.Binding != nil {
				t.Fatalf("probeExistingDomainReadOnly(%s) fell through to %+v, want nil binding", tc.name, routing.CoordinatorRecommendation.Binding)
			}
		})
	}

	// (b) Symlinked repo coordinator SKILL.md fails closed without falling back to Tier 2/3.
	t.Run("repo_symlink_fail_closed", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "outside-coord.md")
		if err := os.WriteFile(outside, []byte(validCoord), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(repoCoordPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, repoCoordPath); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(filepath.Join(repo, ".stewardkit", "specialists")) })

		if got := ResolveCoordinatorBindingReadOnly(ctx, repo, cfg, resolveOpts, []string{"claude"}); got != nil {
			t.Fatalf("symlinked repo coordinator bound %+v, want nil (fail closed)", got)
		}
	})

	// (c) Tier 3 cache: valid fresh binds; Gate E-poisoned or TTL-expired is rejected.
	t.Run("cache_validation_and_ttl", func(t *testing.T) {
		_ = os.RemoveAll(filepath.Join(repo, ".stewardkit", "specialists"))
		noInstHome := t.TempDir()
		noInstEnv := map[string]string{
			"HOME":           noInstHome,
			"XDG_CACHE_HOME": filepath.Join(noInstHome, ".cache"),
		}
		noInstOpts := config.ResolveOptions{HomeDir: noInstHome, Env: noInstEnv, Platform: "linux"}
		noInstStore := TailorStoreOptions{
			RepoRoot:        repo,
			Config:          cfg,
			StorageOverride: string(TailoredStorageCache),
			HomeDir:         noInstHome,
			Env:             noInstEnv,
			Platform:        "linux",
		}

		// Valid fresh cached coordinator binds cleanly.
		if _, err := WriteTailoredSkill(noInstStore, "coordinator", validCoord); err != nil {
			t.Fatalf("WriteTailoredSkill(valid): %v", err)
		}
		gotValid := ResolveCoordinatorBindingReadOnly(ctx, repo, cfg, noInstOpts, []string{"claude"})
		if gotValid == nil || gotValid.Source != string(TailoredStorageCache) || gotValid.TailoredSkill == nil || gotValid.TailoredSkill.Name != "stewardkit-tailored-coordinator" {
			t.Fatalf("valid cached coordinator = %+v, want cache binding", gotValid)
		}

		// Poisoned cached coordinator is rejected.
		if _, err := WriteTailoredSkill(noInstStore, "coordinator", poisonedCoord); err != nil {
			t.Fatalf("WriteTailoredSkill(poisoned): %v", err)
		}
		if gotPoison := ResolveCoordinatorBindingReadOnly(ctx, repo, cfg, noInstOpts, []string{"claude"}); gotPoison != nil {
			t.Fatalf("poisoned cached coordinator = %+v, want nil", gotPoison)
		}

		// TTL-expired cached coordinator is rejected.
		expiredCoord := makeRealisticUnslopSkill(
			"coordinator", "standard", "medium", "go.mod",
			"Honor all repository invariants and Hard Blockers.",
			"Delegate git commit and push exclusively to git-workflow; never edit repo files directly as Lead.",
			pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, expiredGenAt,
		)
		if _, err := WriteTailoredSkill(noInstStore, "coordinator", expiredCoord); err != nil {
			t.Fatalf("WriteTailoredSkill(expired): %v", err)
		}
		if gotExp := ResolveCoordinatorBindingReadOnly(ctx, repo, cfg, noInstOpts, []string{"claude"}); gotExp != nil {
			t.Fatalf("TTL-expired cached coordinator = %+v, want nil", gotExp)
		}
	})
}

func TestMatchSkillsForPresetLightProfileOmitsImplicitCoordinatorPause(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	freshGenAt := now.Add(-1 * time.Hour).Format(time.RFC3339)

	cases := []struct {
		name string
		toml string
	}{
		{
			name: "light_tailor_missing_prompt",
			toml: `[stewardkit]
schema_version = 1
profile = "light"
orchestration_mode = "subagents"

[stewardkit.specialists]
tailor_missing = "prompt"
storage = "cache"
`,
		},
		{
			name: "light_tailor_missing_off_require_skills",
			toml: `[stewardkit]
schema_version = 1
profile = "light"
orchestration_mode = "subagents"
require_specialist_skills = true

[stewardkit.specialists]
tailor_missing = "off"
storage = "cache"
`,
		},
	}

	discoveryNonCoord := []string{"product-owner", "business-analyst", "ux-designer", "researcher", "architect"}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			cacheDir := t.TempDir()
			homeDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/light\n\ngo 1.26\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, ".stewardkit.toml"), []byte(tc.toml), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: homeDir})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			pkt, err := InspectRepoContext(ctx, repo, cfg, TailorContextOptions{})
			if err != nil {
				t.Fatalf("InspectRepoContext: %v", err)
			}
			storeOpts := TailorStoreOptions{
				RepoRoot:         repo,
				Config:           cfg,
				StorageOverride:  string(TailoredStorageCache),
				CacheDirOverride: cacheDir,
				HomeDir:          homeDir,
			}
			// Seed valid cached skills for all non-coordinator discovery domains, leaving coordinator absent.
			for _, dom := range discoveryNonCoord {
				bp := BlueprintForDomain(dom)
				content := makeRealisticUnslopSkill(
					dom, bp.RecommendedModelTier, bp.RecommendedEffort, "go.mod",
					"Honor all repository invariants and Hard Blockers.",
					"Work read-only in scratchpad and propose updates for owner approval.",
					pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, freshGenAt,
				)
				if _, err := WriteTailoredSkill(storeOpts, dom, content); err != nil {
					t.Fatalf("WriteTailoredSkill(%s): %v", dom, err)
				}
			}

			res, err := MatchSkillsForPresetOrDomains(ctx, repo, PresetOrDomainsMatchOptions{
				Preset:           "discovery",
				CacheDirOverride: cacheDir,
				HomeDir:          homeDir,
				Harnesses:        []string{"claude"},
				Now:              &now,
			})
			if err != nil {
				t.Fatalf("MatchSkillsForPresetOrDomains(discovery): %v", err)
			}
			if res.PauseRequired {
				t.Errorf("light profile --preset discovery set PauseRequired=true; tailor_required=%+v unmatched=%v", res.TailorRequiredDomains, res.UnmatchedDomains)
			}
			for _, tr := range res.TailorRequiredDomains {
				if tr.Domain == "coordinator" {
					t.Errorf("light profile must not add implicit preset coordinator to TailorRequiredDomains: %+v", res.TailorRequiredDomains)
				}
			}
			for _, d := range res.Domains {
				if d.Domain == "specialist-author" {
					t.Errorf("light profile must not bootstrap specialist-author for omitted implicit coordinator")
				}
			}
			if res.CoordinatorRecommendation == nil {
				t.Errorf("expected CoordinatorRecommendation to still be populated read-only")
			}
		})
	}
}

func TestItem5CoordinatorEscalationSurfacesSubtreesAndStackDeps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// 1. Coordinator escalation on compliance-review, incident-response, --domain architect, --domain security-audit, --domain auditor.
	repo := t.TempDir()
	homeDir := t.TempDir()
	cacheDir := t.TempDir()
	for _, tc := range []struct {
		name    string
		preset  string
		domains []string
	}{
		{name: "compliance-review", preset: "compliance-review"},
		{name: "incident-response", preset: "incident-response"},
		{name: "explicit_architect", domains: []string{"architect"}},
		{name: "explicit_security_audit", domains: []string{"security-audit"}},
		{name: "explicit_auditor", domains: []string{"auditor"}},
	} {
		t.Run("escalate_"+tc.name, func(t *testing.T) {
			res, err := MatchSkillsForPresetOrDomains(ctx, repo, PresetOrDomainsMatchOptions{
				Preset:           tc.preset,
				Domains:          tc.domains,
				CacheDirOverride: cacheDir,
				HomeDir:          homeDir,
				Harnesses:        []string{"claude"},
				Now:              &now,
			})
			if err != nil {
				t.Fatalf("MatchSkillsForPresetOrDomains(%s): %v", tc.name, err)
			}
			if res.CoordinatorRecommendation == nil {
				t.Fatalf("%s: expected CoordinatorRecommendation", tc.name)
			}
			if res.CoordinatorRecommendation.Phase != "escalated" ||
				res.CoordinatorRecommendation.Tier != config.ModelTierFlagship ||
				res.CoordinatorRecommendation.Effort != config.EffortHigh {
				t.Errorf("%s: CoordinatorRecommendation = %+v, want escalated flagship/high", tc.name, res.CoordinatorRecommendation)
			}
		})
	}

	// 2. Release surface categories: *release*.yml/yaml, *publish*.yml/yaml, releasing.md, changelog.*.
	for _, p := range []string{
		".github/workflows/cut-release.yml",
		"ci/nightly-release.yaml",
		".github/workflows/npm-publish.yml",
		"scripts/publish-crate.yaml",
		"RELEASING.md",
		"CHANGELOG.rst",
		"changelog.txt",
	} {
		ev := DetectReleaseSurfaces([]string{p}, ReleaseSurfaceOptions{Include: true, Mode: "auto"})
		if !ev.Required || len(ev.Triggers) == 0 {
			t.Errorf("DetectReleaseSurfaces(%q) = %+v, want Required=true", p, ev)
		}
	}
	// StewardKit-specific tools/ paths must NOT hardcode-trigger without bar.release_audit_paths.
	for _, p := range []string{"tools/bump-version/main.go", "tools/render-manifests/main.go"} {
		ev := DetectReleaseSurfaces([]string{p}, ReleaseSurfaceOptions{Include: true, Mode: "auto"})
		if ev.Required {
			t.Errorf("DetectReleaseSurfaces(%q) unexpectedly triggered without ReleaseAuditPaths: %+v", p, ev)
		}
		evCfg := DetectReleaseSurfaces([]string{p}, ReleaseSurfaceOptions{
			Include: true,
			Mode:    "auto",
			Paths:   []string{"tools/bump-version/**", "tools/render-manifests/**"},
		})
		if !evCfg.Required || len(evCfg.Triggers) == 0 {
			t.Errorf("DetectReleaseSurfaces(%q) with ReleaseAuditPaths = %+v, want Required=true", p, evCfg)
		}
	}

	// 3. Verifier surfaces: mobile layout files + root CLI entrypoints.
	for _, p := range []string{
		"android/app/src/main/res/layout/activity_main.xml",
		"ios/App/Main.storyboard",
		"ios/App/Launch.xib",
		"AndroidManifest.xml",
		"Info.plist",
		"pubspec.yaml",
		"main.go",
		"main.rs",
		"main.zig",
		"cli.py",
		"cli.ts",
	} {
		ev := DetectVerifierSurfaces([]string{p}, VerifierSurfaceOptions{Include: true, Mode: "auto"})
		if !ev.Required || len(ev.Triggers) == 0 {
			t.Errorf("DetectVerifierSurfaces(%q) = %+v, want Required=true", p, ev)
		}
	}

	// 4. InferDomainsFromPaths: >= 3 distinct internal/<pkg> or src/<pkg> subtrees routes architect in a single-language repo.
	twoSubtrees := InferDomainsFromPaths(
		[]string{"internal/alpha/a.go", "internal/beta/b.go"},
		InferDomainsOptions{AutoDetectSupporting: true},
	)
	for _, d := range twoSubtrees {
		if d.Domain == "architect" {
			t.Errorf("2 distinct internal/<pkg> subtrees should not auto-route architect: %+v", twoSubtrees)
		}
	}
	for _, tc := range []struct {
		name  string
		paths []string
	}{
		{"three_internal_pkgs", []string{"internal/alpha/a.go", "internal/beta/b.go", "internal/gamma/c.go"}},
		{"three_src_pkgs", []string{"src/auth/a.py", "src/billing/b.py", "src/notify/c.py"}},
	} {
		inferred := InferDomainsFromPaths(tc.paths, InferDomainsOptions{AutoDetectSupporting: true})
		foundArch := false
		for _, d := range inferred {
			if d.Domain == "architect" {
				foundArch = true
				break
			}
		}
		if !foundArch {
			t.Errorf("%s: expected architect domain for >= 3 distinct subtrees, got %+v", tc.name, inferred)
		}
	}

	// 5. InferStackDomainsFromRepoContext: monorepo package.json + Python AI/ML & data-engineering KeyDeps.
	pkt := &RepoContextPacket{
		Languages: []string{"Python", "JS/TS/TSX"},
		Manifests: []ManifestSummary{
			{
				Path:      "packages/web/package.json",
				Ecosystem: "node",
				Languages: []string{"JS/TS/TSX"},
				KeyDeps:   []string{"react", "vite"},
			},
			{
				Path:      "apps/desktop/package.json",
				Ecosystem: "node",
				Languages: []string{"JS/TS/TSX"},
				KeyDeps:   []string{"electron"},
			},
			{
				Path:      "ml/pyproject.toml",
				Ecosystem: "python",
				Languages: []string{"Python"},
				KeyDeps:   []string{"torch>=2.3", "transformers", "pandas>=2.0", "dbt-core"},
			},
		},
	}
	stacks := InferStackDomainsFromRepoContext(pkt)
	for _, want := range []string{"frontend", "desktop", "ai-ml", "data-engineering"} {
		if !slices.Contains(stacks, want) {
			t.Errorf("InferStackDomainsFromRepoContext missing %q in %v", want, stacks)
		}
	}

	// 6. Coordinator blueprint carries profile-calibrated Pause-and-Verify wording.
	coordBP := BlueprintForDomain("coordinator")
	joinedCoord := strings.Join(append(slices.Clone(coordBP.CoreMethodology), coordBP.OutputContract...), "\n")
	for _, phrase := range []string{
		"pause and verify",
		"Turn 0",
		"phase escalation",
		"strict",
		"standard",
		"light",
	} {
		if !strings.Contains(joinedCoord, phrase) {
			t.Errorf("coordinator blueprint missing pause-and-verify phrase %q", phrase)
		}
	}
}

func TestAuditFixesVendorFrontmatterDuplicateTierAndPresetPhaseCoordinator(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// F4: Concrete vendor model names in YAML frontmatter scalars fail Gate D with vendor_model_name.
	t.Run("f4_vendor_model_name_in_frontmatter", func(t *testing.T) {
		baseSkill := makeRealisticUnslopSkill(
			"backend", "standard", "high", "go.mod",
			"Keep handlers stateless.", "Preserve error wrapping.",
			"2.0.0", strings.Repeat("a", 64), strings.Repeat("b", 64), "2026-01-15T00:00:00Z",
		)
		vendorDescSkill := strings.Replace(
			baseSkill,
			`description: "Repo-tailored backend specialist with concise verifiable guardrails"`,
			`description: "Repo specialist for Claude Opus and Gemini Neon"`,
			1,
		)
		res, err := ValidateTailoredSkillContent(ctx, "SKILL.md", vendorDescSkill, ValidateTailoredOptions{Domain: "backend"})
		if err != nil {
			t.Fatalf("ValidateTailoredSkillContent: %v", err)
		}
		if res.OK || !hasIssueCode(res.Errors, "vendor_model_name") {
			t.Fatalf("F4: expected vendor_model_name failure for frontmatter description, got ok=%v errs=%+v", res.OK, res.Errors)
		}
		// Should report both tokens without duplicating a single token.
		vendorErrCount := 0
		for _, e := range res.Errors {
			if e.Code == "vendor_model_name" {
				vendorErrCount++
			}
		}
		if vendorErrCount != 2 {
			t.Errorf("F4: expected 2 distinct vendor_model_name errors (claude opus, gemini neon), got %d: %+v", vendorErrCount, res.Errors)
		}
	})

	// F8: Duplicate recommended_model_tier or recommended_effort keys fail closed as FreshnessInvalid in InspectTailoredSkill.
	t.Run("f8_duplicate_tier_effort_frontmatter_invalid", func(t *testing.T) {
		dir := t.TempDir()
		live := TailorFingerprint{
			StewardKitVersion: "2.0.0",
			StackManifestHash: strings.Repeat("a", 64),
			RulesHash:         strings.Repeat("b", 64),
		}
		nowFn := func() time.Time { return time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC) }

		baseSkill := makeRealisticUnslopSkill(
			"backend", "standard", "high", "go.mod",
			"Keep handlers stateless.", "Preserve error wrapping.",
			live.StewardKitVersion, live.StackManifestHash, live.RulesHash, "2026-01-15T00:00:00Z",
		)
		dupTier := strings.Replace(
			baseSkill,
			"recommended_model_tier: standard\n",
			"recommended_model_tier: standard\nrecommended_model_tier: flagship\n",
			1,
		)
		dupTierPath := filepath.Join(dir, "dup-tier.md")
		if err := os.WriteFile(dupTierPath, []byte(dupTier), 0o644); err != nil {
			t.Fatal(err)
		}
		recTier := InspectTailoredSkill(dupTierPath, "backend", live, 30, TailoredStorageRepo, nowFn)
		if recTier.Freshness != FreshnessInvalid || !strings.Contains(recTier.Reason, "duplicate frontmatter key") {
			t.Errorf("F8: duplicate recommended_model_tier expected FreshnessInvalid with duplicate key reason, got freshness=%q reason=%q", recTier.Freshness, recTier.Reason)
		}

		dupEffort := strings.Replace(
			baseSkill,
			"recommended_effort: high\n",
			"recommended_effort: high\nrecommended_effort: medium\n",
			1,
		)
		dupEffortPath := filepath.Join(dir, "dup-effort.md")
		if err := os.WriteFile(dupEffortPath, []byte(dupEffort), 0o644); err != nil {
			t.Fatal(err)
		}
		recEffort := InspectTailoredSkill(dupEffortPath, "backend", live, 30, TailoredStorageRepo, nowFn)
		if recEffort.Freshness != FreshnessInvalid || !strings.Contains(recEffort.Reason, "duplicate frontmatter key") {
			t.Errorf("F8: duplicate recommended_effort expected FreshnessInvalid with duplicate key reason, got freshness=%q reason=%q", recEffort.Freshness, recEffort.Reason)
		}
	})

	// F9: MatchSkillsForPresetOrDomains filters implicit "coordinator" out of phases[i].Domains under light and single-agent.
	t.Run("f9_preset_phases_omit_coordinator_under_light_and_single_agent", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			tomlBody string
		}{
			{
				name:     "light_profile",
				tomlBody: "[stewardkit]\nschema_version = 1\nprofile = \"light\"\norchestration_mode = \"subagents\"\n",
			},
			{
				name:     "single_agent_mode",
				tomlBody: "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"single-agent\"\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := t.TempDir()
				if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(tc.tomlBody), 0o644); err != nil {
					t.Fatal(err)
				}
				res, err := MatchSkillsForPresetOrDomains(ctx, repo, PresetOrDomainsMatchOptions{
					Preset:           "discovery",
					HomeDir:          t.TempDir(),
					CacheDirOverride: t.TempDir(),
				})
				if err != nil {
					t.Fatalf("MatchSkillsForPresetOrDomains(%s): %v", tc.name, err)
				}
				if len(res.Phases) == 0 {
					t.Fatalf("expected non-empty phases for discovery preset")
				}
				for i, ph := range res.Phases {
					if slices.Contains(ph.Domains, "coordinator") {
						t.Errorf("F9 (%s): phases[%d].Domains still contains implicit coordinator: %v", tc.name, i, ph.Domains)
					}
				}
				for _, d := range res.Domains {
					if d.Domain == "coordinator" {
						t.Errorf("F9 (%s): Domains unexpectedly contains implicit coordinator", tc.name)
					}
				}
			})
		}
	})

	t.Run("i7b_slice_b_regressions", func(t *testing.T) {
		// I7B-6: BuildSimplifyDomainsWithCoordinator & MatchSimplifySkills honor IncludeCoordinator.
		simpDoms := BuildSimplifyDomainsWithCoordinator([]string{"app.go"}, true, true)
		if len(simpDoms) != 3 || simpDoms[0].Domain != "coordinator" || simpDoms[1].Domain != "refactoring" || simpDoms[2].Domain != "triage" {
			t.Fatalf("I7B-6: unexpected simplify domains with coordinator: %+v", simpDoms)
		}
		simpNoCoord := BuildSimplifyDomains([]string{"app.go"}, true)
		if len(simpNoCoord) != 2 || simpNoCoord[0].Domain != "refactoring" || simpNoCoord[1].Domain != "triage" {
			t.Fatalf("I7B-6: BuildSimplifyDomains backwards-compat broken: %+v", simpNoCoord)
		}

		// I7B-8: InferStackDomainsFromRepoContext normalizes non-canonical manifest languages.
		for _, tc := range []struct {
			lang string
			want string
		}{
			{"JavaScript", "backend"},
			{"TypeScript", "backend"},
			{"C++", "systems-cli"},
			{"GDScript", "game-dev"},
			{"F#", "backend"},
			{"Go", "systems-cli"},
			{"Helm", "devops"},
		} {
			got := InferStackDomainsFromRepoContext(&RepoContextPacket{Languages: []string{tc.lang}})
			if !slices.Contains(got, tc.want) {
				t.Errorf("I7B-8: InferStackDomainsFromRepoContext(%q) = %v, want to contain %q", tc.lang, got, tc.want)
			}
		}

		// I7B-9: ALL 7 canonical presets append explicit --domain <extra> into result.Phases.
		extraDomain := "observability"
		for _, presetName := range CanonicalSwarmPresetNames() {
			repo := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := MatchSkillsForPresetOrDomains(ctx, repo, PresetOrDomainsMatchOptions{
				Preset:           presetName,
				Domains:          []string{extraDomain},
				HomeDir:          t.TempDir(),
				CacheDirOverride: t.TempDir(),
			})
			if err != nil {
				t.Fatalf("I7B-9 preset %q failed: %v", presetName, err)
			}
			foundInPhase := false
			for _, ph := range res.Phases {
				if slices.Contains(ph.Domains, extraDomain) {
					foundInPhase = true
					break
				}
			}
			if !foundInPhase {
				t.Errorf("I7B-9: preset %q did not append --domain %q into any phase: %+v", presetName, extraDomain, res.Phases)
			}
		}

		// I7B-10 & I7B-11: Architect Spec Contract in code-review/triage/verifier; shippable leaks purged.
		for _, dom := range []string{"code-review", "triage", "verifier"} {
			bp := BlueprintForDomain(dom)
			joined := strings.Join(bp.CoreMethodology, "\n")
			if !strings.Contains(joined, "## Architect Spec Contract") {
				t.Errorf("I7B-10: blueprint %q missing '## Architect Spec Contract' drift guidance", dom)
			}
		}
		for _, dom := range CanonicalDomains {
			bp := BlueprintForDomain(dom)
			allText := strings.Join(append(append(append(append(append([]string{bp.Mission}, bp.CoreMethodology...), bp.FailureModes...), bp.SecurityPerfChecks...), bp.VerificationIdioms...), bp.WorkflowGuardrails...), "\n")
			for _, forbidden := range []string{"docs/intent.md", "docs/how-it-works.md", "go test -race -count=1"} {
				if strings.Contains(allText, forbidden) {
					t.Errorf("I7B-11: blueprint %q still contains %q", dom, forbidden)
				}
			}
		}

		// I7B-11: architectHubNames generalized (embed.go removed, multi-language hub stems active) & 10 container roots.
		if isArchitectHubPath("embed.go") {
			t.Errorf("I7B-11: embed.go should not be a hardcoded architect hub path")
		}
		for _, p := range []string{"src/schema.ts", "app/config.py", "pkg/types.rs", "internal/interfaces.go"} {
			if !isArchitectHubPath(p) {
				t.Errorf("I7B-11: expected %q to match generalized architect hub stems", p)
			}
		}
		for _, root := range []string{"internal", "pkg", "cmd", "src", "lib", "packages", "crates", "apps", "services", "modules"} {
			if got := topLevelPackageSubtree(root + "/sub/file.go"); got != root+"/sub" {
				t.Errorf("I7B-11: topLevelPackageSubtree(%q) = %q, want %q", root+"/sub/file.go", got, root+"/sub")
			}
		}

		// I7B-11: audit_surfaces.go drops internal/version/ and assert_contained_path.
		if hits := DetectReleaseSurfaces([]string{"internal/version/version_extra.go"}, ReleaseSurfaceOptions{}); len(hits.Triggers) != 0 {
			t.Errorf("I7B-11: expected no hardcoded internal/version/ release surface hit, got %+v", hits)
		}
		diffAssert := "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1 @@\n+assert_contained_path(x)\n"
		if hits := DetectSecuritySurfaces(nil, diffAssert, ""); len(hits) != 0 {
			t.Errorf("I7B-11: expected no legacy assert_contained_path hit, got %+v", hits)
		}

		// I7B-18: Non-AGENTS/CLAUDE/GEMINI canonical rule file enters Policy.RuleFiles and changes RulesHash.
		ruleRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(ruleRepo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ruleCfg, err := config.Load(ctx, ruleRepo, config.LoadOptions{HomeDir: t.TempDir()})
		if err != nil {
			t.Fatalf("config.Load(ruleRepo): %v", err)
		}
		pktBefore, err := InspectRepoContext(ctx, ruleRepo, ruleCfg, TailorContextOptions{})
		if err != nil {
			t.Fatalf("InspectRepoContext before rule file: %v", err)
		}
		copilotDir := filepath.Join(ruleRepo, ".github")
		if err := os.MkdirAll(copilotDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(copilotDir, "copilot-instructions.md"), []byte("# Copilot Rules\nAlways keep tests clean.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pktAfter, err := InspectRepoContext(ctx, ruleRepo, ruleCfg, TailorContextOptions{})
		if err != nil {
			t.Fatalf("InspectRepoContext after rule file: %v", err)
		}
		if !slices.Contains(pktAfter.Policy.RuleFiles, ".github/copilot-instructions.md") {
			t.Errorf("I7B-18: expected Policy.RuleFiles to include .github/copilot-instructions.md, got %v", pktAfter.Policy.RuleFiles)
		}
		if pktBefore.Fingerprint.RulesHash == pktAfter.Fingerprint.RulesHash {
			t.Errorf("I7B-18: expected RulesHash to change after adding .github/copilot-instructions.md")
		}

		// I7C-1: Separator-normalized vendor model token matching (body + frontmatter + negative controls).
		for _, tc := range []struct {
			name    string
			body    []string
			fm      []string
			wantErr bool
		}{
			{"body_gpt_hyphen", []string{"Use gpt-5 for coding."}, nil, true},
			{"body_gpt_underscore", []string{"Use gpt_5 for coding."}, nil, true},
			{"body_gpt_space", []string{"Use gpt 5 for coding."}, nil, true},
			{"body_gpt4_underscore", []string{"Use gpt_4 here."}, nil, true},
			{"body_o3_pro_underscore", []string{"Prefer o3_pro."}, nil, true},
			{"body_o3_pro_space", []string{"Prefer o3 pro."}, nil, true},
			{"body_claude_mythos_hyphen", []string{"Switch to claude-mythos."}, nil, true},
			{"body_claude_mythos_underscore", []string{"Switch to claude_mythos."}, nil, true},
			{"body_claude_mythos_space", []string{"Switch to Claude Mythos."}, nil, true},
			{"fm_claude_mythos_underscore", nil, []string{"Tailored for claude_mythos"}, true},
			{"fm_gpt5_space", nil, []string{"Optimized for GPT  5"}, true},
			{"neg_gpt500", []string{"Protocol gpt-500 frame."}, nil, false},
			{"neg_gpt4000", []string{"Part number gpt-4000."}, nil, false},
			{"neg_mythos_alone", []string{"The mythos of clean code."}, nil, false},
			{"neg_abstract_tier", []string{"Use flagship / high tier."}, []string{"Backend specialist"}, false},
		} {
			got := 0
			validateNoVendorModelNamesInBody(tc.body, tc.fm, func(code, _, _ string) {
				if code == "vendor_model_name" {
					got++
				}
			})
			if tc.wantErr && got == 0 {
				t.Errorf("I7C-1 %s: expected vendor_model_name error, got 0", tc.name)
			}
			if !tc.wantErr && got > 0 {
				t.Errorf("I7C-1 %s: expected 0 errors, got %d", tc.name, got)
			}
		}
	})

	t.Run("i7d_10_preset_phase_injection_no_cross_phase_duplicates", func(t *testing.T) {
		assertNoCrossPhaseDupes := func(label string, phases []SwarmPresetPhase) {
			t.Helper()
			seen := make(map[string]int)
			for i, ph := range phases {
				for _, d := range ph.Domains {
					if prev, ok := seen[d]; ok {
						t.Errorf("I7D-10 (%s): domain %q duplicated across phases %d and %d: %+v", label, d, prev, i, phases)
					}
					seen[d] = i
				}
			}
		}

		// 1. detectedStacks already present in another phase (e.g. "coordinator"/"architect" or detected domain).
		repoFull := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoFull, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resStack, err := MatchSkillsForPresetOrDomains(ctx, repoFull, PresetOrDomainsMatchOptions{
			Preset:               "full-sdlc",
			DetectedStackDomains: []string{"architect", "backend"},
			Domains:              []string{"product-owner", "git-workflow"},
			HomeDir:              t.TempDir(),
			CacheDirOverride:     t.TempDir(),
		})
		if err != nil {
			t.Fatalf("MatchSkillsForPresetOrDomains(full-sdlc): %v", err)
		}
		assertNoCrossPhaseDupes("full-sdlc", resStack.Phases)

		// 2. explicitDomains already present in a LATER phase (verifies pre-clone before injection).
		resArena, err := MatchSkillsForPresetOrDomains(ctx, repoFull, PresetOrDomainsMatchOptions{
			Preset:               "arena",
			DetectedStackDomains: []string{"verifier", "backend"},
			Domains:              []string{"triage", "git-workflow"},
			HomeDir:              t.TempDir(),
			CacheDirOverride:     t.TempDir(),
		})
		if err != nil {
			t.Fatalf("MatchSkillsForPresetOrDomains(arena): %v", err)
		}
		assertNoCrossPhaseDupes("arena", resArena.Phases)

		// 3. explicit git-workflow placed into an earlier phase must NOT be duplicated into phases[len-1].
		resDTB, err := MatchSkillsForPresetOrDomains(ctx, repoFull, PresetOrDomainsMatchOptions{
			Preset:           "design-to-build",
			Domains:          []string{"product-owner", "git-workflow"},
			HomeDir:          t.TempDir(),
			CacheDirOverride: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("MatchSkillsForPresetOrDomains(design-to-build): %v", err)
		}
		assertNoCrossPhaseDupes("design-to-build", resDTB.Phases)
	})
}
