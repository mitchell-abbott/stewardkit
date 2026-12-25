package config_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func TestModelTiersEffortsAndDomainSlugSyntax(t *testing.T) {
	t.Parallel()

	// Ordered tiers & ranks
	if !slices.Equal(config.ValidModelTiers, []string{"lightweight", "standard", "flagship", "frontier"}) {
		t.Fatalf("ValidModelTiers = %v", config.ValidModelTiers)
	}
	if !slices.Equal(config.ValidEffortLevels, []string{"low", "medium", "high", "xhigh"}) {
		t.Fatalf("ValidEffortLevels = %v", config.ValidEffortLevels)
	}
	if config.ModelTierFallback != "fallback" || config.EffortFallback != "fallback" {
		t.Fatalf("fallback sentinels = (%q, %q)", config.ModelTierFallback, config.EffortFallback)
	}

	for i, tier := range config.ValidModelTiers {
		if got := config.ModelTierRank(tier); got != i+1 {
			t.Errorf("ModelTierRank(%q) = %d, want %d", tier, got, i+1)
		}
		if !config.IsValidModelTier(tier) {
			t.Errorf("IsValidModelTier(%q) = false, want true", tier)
		}
	}
	for _, bad := range []string{"", "fallback", "Flagship", "STANDARD", "ultra", " standard "} {
		if config.ModelTierRank(bad) != 0 || config.IsValidModelTier(bad) {
			t.Errorf("expected invalid model tier %q to fail", bad)
		}
	}

	for i, eff := range config.ValidEffortLevels {
		if got := config.EffortLevelRank(eff); got != i+1 {
			t.Errorf("EffortLevelRank(%q) = %d, want %d", eff, got, i+1)
		}
		if !config.IsValidEffortLevel(eff) {
			t.Errorf("IsValidEffortLevel(%q) = false, want true", eff)
		}
	}
	for _, bad := range []string{"", "fallback", "High", "max", " low "} {
		if config.EffortLevelRank(bad) != 0 || config.IsValidEffortLevel(bad) {
			t.Errorf("expected invalid effort %q to fail", bad)
		}
	}

	// Floor checks
	if !config.ModelTierMeetsFloor(config.ModelTierFrontier, config.ModelTierFlagship) ||
		!config.ModelTierMeetsFloor(config.ModelTierFlagship, config.ModelTierFlagship) ||
		config.ModelTierMeetsFloor(config.ModelTierStandard, config.ModelTierFlagship) ||
		config.ModelTierMeetsFloor("fallback", config.ModelTierStandard) ||
		config.ModelTierMeetsFloor(config.ModelTierFrontier, "unknown") {
		t.Errorf("ModelTierMeetsFloor contract mismatch")
	}
	if !config.EffortMeetsFloor(config.EffortXHigh, config.EffortHigh) ||
		!config.EffortMeetsFloor(config.EffortHigh, config.EffortHigh) ||
		config.EffortMeetsFloor(config.EffortMedium, config.EffortHigh) ||
		config.EffortMeetsFloor("fallback", config.EffortLow) ||
		config.EffortMeetsFloor(config.EffortXHigh, "unknown") {
		t.Errorf("EffortMeetsFloor contract mismatch")
	}

	// Escalation (+1 tier above baseline, min flagship, capped at frontier)
	escCases := map[string]string{
		config.ModelTierLightweight: config.ModelTierFlagship,
		config.ModelTierStandard:    config.ModelTierFlagship,
		config.ModelTierFlagship:    config.ModelTierFrontier,
		config.ModelTierFrontier:    config.ModelTierFrontier,
		"":                          config.ModelTierFlagship,
		"unknown":                   config.ModelTierFlagship,
	}
	for in, want := range escCases {
		if got := config.EscalateModelTier(in); got != want {
			t.Errorf("EscalateModelTier(%q) = %q, want %q", in, got, want)
		}
	}
	if config.EscalateEffort(config.EffortLow) != config.EffortHigh ||
		config.EscalateEffort(config.EffortMedium) != config.EffortHigh ||
		config.EscalateEffort(config.EffortHigh) != config.EffortHigh ||
		config.EscalateEffort(config.EffortXHigh) != config.EffortXHigh {
		t.Errorf("EscalateEffort contract mismatch")
	}

	// Domain slug syntax validation
	validSlugs := []string{"a", "backend", "security-audit", "systems-cli", "ai-ml", "go1-26", strings.Repeat("a", 64)}
	for _, s := range validSlugs {
		got, err := config.ValidateDomainSlugSyntax(s)
		if err != nil || got != s {
			t.Errorf("ValidateDomainSlugSyntax(%q) = (%q, %v), want (%q, nil)", s, got, err, s)
		}
	}
	invalidSlugs := []string{
		"", "   ", "-leading", "trailing-", "double--hyphen", "Upper", "under_score",
		"path/sep", "dot.name", "con", "nul", "prn", "aux", "com1", "lpt9",
		"steward-sweep", "steward-init", strings.Repeat("a", 65), "bad\x00slug",
	}
	for _, s := range invalidSlugs {
		if got, err := config.ValidateDomainSlugSyntax(s); err == nil {
			t.Errorf("ValidateDomainSlugSyntax(%q) succeeded with %q, want error", s, got)
		}
	}
}

func TestConfigSchemaKeyCountsAndAllowlists(t *testing.T) {
	t.Parallel()

	// Count leaf JSON keys in ConfigDict + ProjectlessConfig matching tools/check-docs-parity.
	var countStructKeys func(rt reflect.Type, prefix string) []string
	countStructKeys = func(rt reflect.Type, prefix string) []string {
		var out []string
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "" || tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			full := name
			if prefix != "" {
				full = prefix + "." + name
			}
			if f.Type.Kind() == reflect.Struct {
				out = append(out, countStructKeys(f.Type, full)...)
			} else {
				out = append(out, full)
			}
		}
		return out
	}

	dictKeys := countStructKeys(reflect.TypeOf(config.ConfigDict{}), "")
	projKeys := countStructKeys(reflect.TypeOf(config.ProjectlessConfig{}), "projectless")
	// ConfigDict has 62 shared keys + 2 personal/local-only keys (specialists.tier_map, hygiene.allow_agent_allow_once) = 64 keys.
	if len(dictKeys) != 64 {
		t.Errorf("ConfigDict key count = %d, want 64 (62 shared + specialists.tier_map + hygiene.allow_agent_allow_once): %v", len(dictKeys), dictKeys)
	}
	if !slices.Contains(dictKeys, "specialists.tier_map") ||
		!slices.Contains(dictKeys, "hygiene.allow_agent_allow_once") ||
		!slices.Contains(dictKeys, "specialists.model_routing") ||
		!slices.Contains(dictKeys, "specialists.coordinator_model_routing") ||
		!slices.Contains(dictKeys, "specialists.architect_handoff") ||
		!slices.Contains(dictKeys, "bar.verifier_audit_mode") ||
		!slices.Contains(dictKeys, "bar.verifier_audit_paths") ||
		!slices.Contains(dictKeys, "bar.release_audit_mode") ||
		!slices.Contains(dictKeys, "bar.release_audit_paths") {
		t.Errorf("ConfigDict missing expected keys: %v", dictKeys)
	}
	if len(projKeys) != 2 {
		t.Errorf("ProjectlessConfig key count = %d, want 2", len(projKeys))
	}

	// Verify 12 local allowlisted keys.
	localKeys := len(config.LocalAllowedStewardkitKeys) +
		len(config.LocalAllowedGitKeys) +
		len(config.LocalAllowedDocsKeys) +
		len(config.LocalAllowedHygieneKeys) +
		len(config.LocalAllowedSpecialistsKeys)
	if localKeys != 12 {
		t.Errorf("Local allowlist key count = %d, want 12", localKeys)
	}
	if !config.LocalAllowedTables["specialists"] {
		t.Errorf("LocalAllowedTables missing specialists")
	}
	if config.LocalAllowedSpecialistsKeys["architect_handoff"] {
		t.Errorf("LocalAllowedSpecialistsKeys must NOT include architect_handoff (locked to shared config)")
	}
	if !config.LocalAllowedHygieneKeys["allow_agent_allow_once"] {
		t.Errorf("LocalAllowedHygieneKeys missing allow_agent_allow_once")
	}

	// Verify 41 user-level leaf keys.
	userTableNames := map[string]bool{
		"git": true, "hygiene": true, "bar": true, "docs": true,
		"specialists": true, "simplify": true, "projectless": true,
	}
	userTopScalar := 0
	for k := range config.UserAllowedStewardkitKeys {
		if !userTableNames[k] {
			userTopScalar++
		}
	}
	userLeafCount := userTopScalar +
		len(config.UserAllowedGitKeys) +
		len(config.UserAllowedHygieneKeys) +
		len(config.UserAllowedBarKeys) +
		len(config.UserAllowedDocsKeys) +
		len(config.UserAllowedSpecialistsKeys) +
		len(config.UserAllowedSimplifyKeys) +
		len(config.UserAllowedProjectlessKeys)
	if userLeafCount != 41 {
		t.Errorf("User allowed leaf key count = %d, want 41", userLeafCount)
	}
}

func TestTierMapPrecedenceValidationBoundsAndRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. HarnessTierMap.ResolveModels precedence: domains > tier > none
	hm := config.HarnessTierMap{
		Lightweight: []string{"Gemini Hydrogen (Low)"},
		Flagship:    []string{"Gemini Neon (High)", "Claude Sonnet (High)"},
		Domains: map[string][]string{
			"security-audit": {"Claude Opus (High)", "Gemini Carbon (High)"},
		},
	}
	gotModels, gotSrc := hm.ResolveModels("security-audit", config.ModelTierFlagship)
	if gotSrc != "domain" || !slices.Equal(gotModels, []string{"Claude Opus (High)", "Gemini Carbon (High)"}) {
		t.Errorf("ResolveModels(security-audit, flagship) = (%v, %q)", gotModels, gotSrc)
	}
	gotModels, gotSrc = hm.ResolveModels("backend", config.ModelTierFlagship)
	if gotSrc != "tier" || !slices.Equal(gotModels, []string{"Gemini Neon (High)", "Claude Sonnet (High)"}) {
		t.Errorf("ResolveModels(backend, flagship) = (%v, %q)", gotModels, gotSrc)
	}
	gotModels, gotSrc = hm.ResolveModels("backend", config.ModelTierStandard)
	if gotSrc != "" || len(gotModels) != 0 {
		t.Errorf("ResolveModels(backend, standard) = (%v, %q), want empty", gotModels, gotSrc)
	}

	// 2. Shared .stewardkit.toml MUST fail closed on tier_map (both schema_version = 1 and schema_version = 99).
	for _, sv := range []int{1, 99} {
		repo := t.TempDir()
		tomlBody := fmt.Sprintf("[stewardkit]\nschema_version = %d\nprofile = \"strict\"\n\n[stewardkit.specialists.tier_map.antigravity]\nflagship = \"Gemini Neon (High)\"\n", sv)
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(tomlBody), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "tier_map") || !strings.Contains(err.Error(), "personal/local-only") {
			t.Errorf("schema_version=%d shared tier_map expected personal/local-only *ConfigError, got: %v", sv, err)
		}
	}

	// 3. Per-key merge precedence: profile/default -> user -> shared -> local (tier_map user -> local per-harness/tier/domain).
	home := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	userTOML := `
[stewardkit]
schema_version = 1
profile = "standard"

[stewardkit.specialists]
tailor_missing = "off"
model_routing = "inherit"
coordinator_model_routing = "auto"

[stewardkit.specialists.tier_map.antigravity]
lightweight = "Gemini Hydrogen (Low)"
standard = ["Gemini Helium (Medium)", "Claude Sonnet (Medium)", "Gemini Helium (Medium)"]
flagship = "Gemini Neon (High)"

[stewardkit.specialists.tier_map.antigravity.domains]
security-audit = ["Claude Opus (High)", "Gemini Carbon (High)"]
triage = "Claude Opus (High)"

[stewardkit.specialists.tier_map.claude]
flagship = "opus"
`
	if err := os.WriteFile(ucPath, []byte(userTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	sharedTOML := `
[stewardkit]
schema_version = 1
profile = "strict"

[stewardkit.specialists]
coordinator_model_routing = "off"
`
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(sharedTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	localTOML := `
[stewardkit.specialists]
model_routing = "recommended"

[stewardkit.specialists.tier_map.antigravity]
standard = ["Claude Sonnet (Medium)"]

[stewardkit.specialists.tier_map.antigravity.domains]
security-audit = ["Gemini Carbon (High)"]
`
	if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ResolveWithSources(project+user+local): %v", err)
	}
	spec := res.Config.Specialists
	// Locked specialists.tailor_missing from user MUST NOT leak into Project Mode.
	if spec.TailorMissing != config.DefaultSpecialistsTailorMissing || res.Sources["specialists.tailor_missing"] != "default" {
		t.Errorf("user tailor_missing leaked into Project Mode: %q (%q)", spec.TailorMissing, res.Sources["specialists.tailor_missing"])
	}
	// model_routing overridden by local; coordinator_model_routing set by shared (over user).
	if spec.ModelRouting != "recommended" || res.Sources["specialists.model_routing"] != "local" {
		t.Errorf("model_routing = %q (%q), want recommended (local)", spec.ModelRouting, res.Sources["specialists.model_routing"])
	}
	if spec.CoordinatorModelRouting != "off" || res.Sources["specialists.coordinator_model_routing"] != "shared" {
		t.Errorf("coordinator_model_routing = %q (%q), want off (shared)", spec.CoordinatorModelRouting, res.Sources["specialists.coordinator_model_routing"])
	}
	if res.Sources["specialists.tier_map"] != "local" {
		t.Errorf("tier_map source = %q, want local", res.Sources["specialists.tier_map"])
	}
	ag := spec.TierMap["antigravity"]
	if !slices.Equal(ag.Lightweight, []string{"Gemini Hydrogen (Low)"}) ||
		!slices.Equal(ag.Standard, []string{"Claude Sonnet (Medium)"}) ||
		!slices.Equal(ag.Flagship, []string{"Gemini Neon (High)"}) ||
		!slices.Equal(ag.Domains["security-audit"], []string{"Gemini Carbon (High)"}) ||
		!slices.Equal(ag.Domains["triage"], []string{"Claude Opus (High)"}) {
		t.Errorf("antigravity merged tier_map mismatch: %+v", ag)
	}
	if !slices.Equal(spec.TierMap["claude"].Flagship, []string{"opus"}) {
		t.Errorf("claude tier_map lost during merge: %+v", spec.TierMap["claude"])
	}

	// Without local file, Project Mode inherits user model_routing & tier_map cleanly (deduplicated).
	resNoLocal, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home, DisableLocal: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(no local): %v", err)
	}
	if resNoLocal.Config.Specialists.ModelRouting != "inherit" || resNoLocal.Sources["specialists.model_routing"] != "user" {
		t.Errorf("user model_routing fallback mismatch: %q (%q)", resNoLocal.Config.Specialists.ModelRouting, resNoLocal.Sources["specialists.model_routing"])
	}
	if resNoLocal.Sources["specialists.tier_map"] != "user" ||
		!slices.Equal(resNoLocal.Config.Specialists.TierMap["antigravity"].Standard, []string{"Gemini Helium (Medium)", "Claude Sonnet (Medium)"}) {
		t.Errorf("user tier_map fallback/dedupe mismatch: %+v (%q)", resNoLocal.Config.Specialists.TierMap, resNoLocal.Sources["specialists.tier_map"])
	}

	// 4. All 6 locked specialists keys remain locked out of .stewardkit.local.toml.
	for _, lockedLine := range []string{
		`tailor_missing = "off"`,
		`storage = "repo"`,
		`repo_dir = ".custom"`,
		`min_match_score = 1.0`,
		`ttl_days = 10`,
		`installed_stale_days = 10`,
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, config.LocalConfigFilename), []byte("[stewardkit.specialists]\n"+lockedLine+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(ctx, d, config.LoadOptions{DisableUser: true}); err == nil || !strings.Contains(err.Error(), "locked to shared") {
			t.Errorf("local %s: expected locked error, got %v", lockedLine, err)
		}
	}

	// 5. Bounds, control chars, BiDi, invalid harness/subkey/domain, empty lists all fail closed.
	nineModels := make([]string, 9)
	for i := range nineModels {
		nineModels[i] = fmt.Sprintf(`"m%d"`, i)
	}
	var tooManyDomains strings.Builder
	tooManyDomains.WriteString("[stewardkit.specialists.tier_map.antigravity.domains]\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&tooManyDomains, "dom-%02d = \"m\"\n", i)
	}
	badUserCases := []struct {
		name string
		body string
	}{
		{"invalid_model_routing", "[stewardkit.specialists]\nmodel_routing = \"auto\"\n"},
		{"empty_model_routing", "[stewardkit.specialists]\nmodel_routing = \"\"\n"},
		{"invalid_coord_routing", "[stewardkit.specialists]\ncoordinator_model_routing = \"always\"\n"},
		{"empty_coord_routing", "[stewardkit.specialists]\ncoordinator_model_routing = \"\"\n"},
		{"unknown_harness", "[stewardkit.specialists.tier_map.notaharness]\nflagship = \"m\"\n"},
		{"unknown_tier_subkey", "[stewardkit.specialists.tier_map.antigravity]\nultra = \"m\"\n"},
		{"empty_list", "[stewardkit.specialists.tier_map.antigravity]\nflagship = []\n"},
		{"empty_string", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"   \"\n"},
		{"too_many_models", "[stewardkit.specialists.tier_map.antigravity]\nflagship = [" + strings.Join(nineModels, ", ") + "]\n"},
		{"model_too_long", fmt.Sprintf("[stewardkit.specialists.tier_map.antigravity]\nflagship = %q\n", strings.Repeat("a", 129))},
		{"model_newline", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"line1\\nline2\"\n"},
		{"model_tab", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"a\\tb\"\n"},
		{"model_nul", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"a\\u0000b\"\n"},
		{"model_bidi_rlo", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"safe\\u202eevil\"\n"},
		{"model_bidi_lri", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"safe\\u2066evil\"\n"},
		{"model_line_sep", "[stewardkit.specialists.tier_map.antigravity]\nflagship = \"safe\\u2028evil\"\n"},
		{"invalid_domain_upper", "[stewardkit.specialists.tier_map.antigravity.domains]\nBackend = \"m\"\n"},
		{"invalid_domain_double_hyphen", "[stewardkit.specialists.tier_map.antigravity.domains]\n\"a--b\" = \"m\"\n"},
		{"invalid_domain_reserved_steward", "[stewardkit.specialists.tier_map.antigravity.domains]\nsteward-sweep = \"m\"\n"},
		{"invalid_domain_windows_con", "[stewardkit.specialists.tier_map.antigravity.domains]\ncon = \"m\"\n"},
		{"invalid_domain_spaces", "[stewardkit.specialists.tier_map.antigravity.domains]\n\" backend \" = \"m\"\n"},
		{"too_many_domains", tooManyDomains.String()},
	}
	for _, tc := range badUserCases {
		t.Run("bad_"+tc.name, func(t *testing.T) {
			h := t.TempDir()
			p, err := config.UserConfigPath(config.ResolveOptions{HomeDir: h})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("[stewardkit]\nschema_version = 1\n\n"+tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: h})
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Errorf("%s: expected *ConfigError, got %v", tc.name, err)
			}
		})
	}

	// 6. Secret redaction in ConfigDict.MarshalJSON and UserConfig.RedactedToMap.
	const secret = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	secDict := config.ConfigDict{
		Specialists: config.SpecialistsConfig{
			ModelRouting:            "recommended",
			CoordinatorModelRouting: "advisory",
			TierMap: map[string]config.HarnessTierMap{
				"antigravity": {
					Flagship: []string{"model-" + secret},
					Domains:  map[string][]string{"security-audit": {"dom-" + secret}},
				},
			},
		},
	}
	rawJSON, err := json.Marshal(secDict)
	if err != nil {
		t.Fatalf("json.Marshal(ConfigDict): %v", err)
	}
	if strings.Contains(string(rawJSON), secret) {
		t.Errorf("ConfigDict.MarshalJSON leaked secret in tier_map: %s", string(rawJSON))
	}
	secUC := &config.UserConfig{
		WK: map[string]any{},
		Specialists: map[string]any{
			"tier_map": secDict.Specialists.TierMap,
		},
	}
	ucJSON, err := json.Marshal(secUC.RedactedToMap())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ucJSON), secret) {
		t.Errorf("UserConfig.RedactedToMap leaked secret in tier_map: %s", string(ucJSON))
	}
}

func TestBarVerifierAndReleaseAuditConfigDefaultsPrecedenceAndSerialization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Profile-aware defaults: light = "off", standard/strict = "auto".
	for _, tc := range []struct {
		profile  string
		wantMode string
		wantEn   bool
	}{
		{"light", "off", false},
		{"standard", "auto", true},
		{"strict", "auto", true},
	} {
		cfg, err := config.DefaultConfigForProfile(tc.profile)
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(%q): %v", tc.profile, err)
		}
		if cfg.Bar.VerifierAuditMode != tc.wantMode || cfg.Bar.ReleaseAuditMode != tc.wantMode ||
			cfg.Bar.EffectiveVerifierAuditEnabled() != tc.wantEn || cfg.Bar.EffectiveReleaseAuditEnabled() != tc.wantEn ||
			cfg.Bar.VerifierAuditPaths == nil || cfg.Bar.ReleaseAuditPaths == nil {
			t.Errorf("profile %q unexpected verifier/release defaults: %+v", tc.profile, cfg.Bar)
		}
		dumped, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(%q): %v", tc.profile, err)
		}
		if !strings.Contains(dumped, fmt.Sprintf("verifier_audit_mode = %q", tc.wantMode)) ||
			!strings.Contains(dumped, fmt.Sprintf("release_audit_mode = %q", tc.wantMode)) ||
			strings.Contains(dumped, "tier_map") ||
			strings.Contains(dumped, "model_routing =") ||
			strings.Contains(dumped, "coordinator_model_routing =") {
			t.Errorf("DumpConfig(%q) unexpected output:\n%s", tc.profile, dumped)
		}
	}

	// 2. Non-default model_routing/coordinator_model_routing are emitted in DumpConfig, tier_map never is.
	cfgNonDef, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}
	cfgNonDef.Specialists.ModelRouting = "inherit"
	cfgNonDef.Specialists.CoordinatorModelRouting = "auto"
	cfgNonDef.Specialists.TierMap = map[string]config.HarnessTierMap{
		"antigravity": {Flagship: []string{"Gemini Neon (High)"}},
	}
	dumpedNonDef, err := config.DumpConfig(cfgNonDef, false)
	if err != nil {
		t.Fatalf("DumpConfig(non-default routing): %v", err)
	}
	if !strings.Contains(dumpedNonDef, `model_routing = "inherit"`) ||
		!strings.Contains(dumpedNonDef, `coordinator_model_routing = "auto"`) ||
		strings.Contains(dumpedNonDef, "tier_map") {
		t.Errorf("DumpConfig(non-default routing) unexpected:\n%s", dumpedNonDef)
	}

	// 3. Locked out of .stewardkit.local.toml, allowed in user config for Global Mode only.
	home := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	ucBody := "[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.bar]\nverifier_audit_mode = \"off\"\nverifier_audit_paths = [\"cmd/**\"]\nrelease_audit_mode = \"always\"\nrelease_audit_paths = [\"CHANGELOG.md\"]\n"
	if err := os.WriteFile(ucPath, []byte(ucBody), 0o644); err != nil {
		t.Fatal(err)
	}
	gRes, err := config.ResolveWithSources(ctx, t.TempDir(), config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Global load: %v", err)
	}
	if gRes.Config.Bar.VerifierAuditMode != "off" || gRes.Config.Bar.ReleaseAuditMode != "always" ||
		!slices.Equal(gRes.Config.Bar.VerifierAuditPaths, []string{"cmd/**"}) ||
		!slices.Equal(gRes.Config.Bar.ReleaseAuditPaths, []string{"CHANGELOG.md"}) ||
		gRes.Sources["bar.verifier_audit_mode"] != "user" || gRes.Sources["bar.release_audit_mode"] != "user" {
		t.Errorf("Global bar verifier/release mismatch: %+v sources=%+v", gRes.Config.Bar, gRes.Sources)
	}

	pRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(pRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pRes, err := config.ResolveWithSources(ctx, pRepo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Project load: %v", err)
	}
	if pRes.Config.Bar.VerifierAuditMode != "auto" || pRes.Config.Bar.ReleaseAuditMode != "auto" ||
		len(pRes.Config.Bar.VerifierAuditPaths) != 0 || len(pRes.Config.Bar.ReleaseAuditPaths) != 0 ||
		pRes.Sources["bar.verifier_audit_mode"] != "profile" || pRes.Sources["bar.release_audit_mode"] != "profile" {
		t.Errorf("user bar verifier/release leaked into Project Mode: %+v sources=%+v", pRes.Config.Bar, pRes.Sources)
	}

	// Local override must fail closed on [stewardkit.bar].
	if err := os.WriteFile(filepath.Join(pRepo, config.LocalConfigFilename), []byte("[stewardkit.bar]\nverifier_audit_mode = \"off\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(ctx, pRepo, config.LoadOptions{HomeDir: home}); err == nil || !strings.Contains(err.Error(), "locked to shared") {
		t.Errorf("expected [stewardkit.bar] in local config to fail closed, got: %v", err)
	}
}

func TestBackfillUserConfigNestedTierMapSubtableLayouts(t *testing.T) {
	t.Parallel()

	// Layout (a): [stewardkit.specialists] followed by [stewardkit.specialists.tier_map.<harness>]
	// Inserts missing specialists keys inside [stewardkit.specialists] ABOVE the tier_map subtable.
	t.Run("layout_a_specialists_header_above_tier_map_subtable", func(t *testing.T) {
		in := strings.Join([]string{
			"# User defaults",
			"[stewardkit]",
			"schema_version = 1",
			`profile = "light"`,
			"",
			"[stewardkit.git]",
			`push_policy = "on-delivery"`,
			"",
			"[stewardkit.bar]",
			`security_audit_mode = "auto"`,
			`security_audit_paths = []`,
			`performance_audit_mode = "auto"`,
			`performance_audit_paths = []`,
			"",
			"[stewardkit.specialists]",
			"# Keep personal specialist defaults",
			`tailor_missing = "auto"`,
			"min_match_score = 5.0",
			"ttl_days = 30",
			"installed_stale_days = 90",
			"",
			"[stewardkit.specialists.tier_map.antigravity]",
			`flagship = ["Gemini Neon (High)", "Claude Sonnet (High)"]`,
			"",
			"[stewardkit.specialists.tier_map.antigravity.domains]",
			`security-audit = "Claude Opus (High)"`,
			"",
			"[stewardkit.simplify]",
			"auto_sweep = false",
			"dedup_prescreen = false",
			"min_lines = 8",
			"test_min_lines = 15",
			"min_tokens = 50",
			"ignore_globs = []",
		}, "\r\n") + "\r\n"

		res, err := config.BackfillUserConfigTOML(in, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(layout a): %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("layout a action = %q, want updated", res.Action)
		}
		wantSpecInsert := "installed_stale_days = 90\r\n" +
			"model_routing = \"recommended\"\r\n" +
			"coordinator_model_routing = \"advisory\"\r\n" +
			"architect_handoff = \"off\"\r\n\r\n" +
			"[stewardkit.specialists.tier_map.antigravity]\r\n"
		if !strings.Contains(res.Content, wantSpecInsert) {
			t.Errorf("layout a did not insert above tier_map subtable cleanly:\n%q", res.Content)
		}
		// Light profile backfills verifier_audit_mode & release_audit_mode as "off".
		if !strings.Contains(res.Content, "verifier_audit_mode = \"off\"\r\nverifier_audit_paths = []\r\nrelease_audit_mode = \"off\"\r\nrelease_audit_paths = []\r\n") {
			t.Errorf("layout a did not backfill light profile verifier/release modes as off:\n%q", res.Content)
		}
		res2, err := config.BackfillUserConfigTOML(res.Content, config.UserConfigFilename)
		if err != nil || res2.Action != "unchanged" || res2.Content != res.Content {
			t.Errorf("layout a second run not idempotent: res=%+v err=%v", res2, err)
		}
	})

	// Layout (b): [stewardkit.specialists.tier_map.<harness>] with NO explicit [stewardkit.specialists] header above it.
	t.Run("layout_b_tier_map_subtable_without_specialists_header", func(t *testing.T) {
		in := strings.Join([]string{
			"# User config with only tier_map subtable",
			"[stewardkit]",
			"schema_version = 1",
			`profile = "standard"`,
			"",
			"[stewardkit.git]",
			`push_policy = "on-delivery"`,
			"",
			"[stewardkit.bar]",
			`security_audit_mode = "auto"`,
			`security_audit_paths = []`,
			`performance_audit_mode = "auto"`,
			`performance_audit_paths = []`,
			`verifier_audit_mode = "auto"`,
			`verifier_audit_paths = []`,
			`release_audit_mode = "auto"`,
			`release_audit_paths = []`,
			"",
			"[stewardkit.specialists.tier_map.antigravity]",
			`flagship = "Gemini Neon (High)"`,
			"",
			"[stewardkit.specialists.tier_map.antigravity.domains]",
			`security-audit = ["Claude Opus (High)", "Gemini Carbon (High)"]`,
			"",
			"[stewardkit.simplify]",
			"auto_sweep = true",
			"dedup_prescreen = true",
			"min_lines = 8",
			"test_min_lines = 15",
			"min_tokens = 50",
			"ignore_globs = []",
		}, "\n") + "\n"

		res, err := config.BackfillUserConfigTOML(in, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(layout b): %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("layout b action = %q, want updated", res.Action)
		}
		if !strings.Contains(res.Content, "[stewardkit.specialists]\n") ||
			!strings.Contains(res.Content, `model_routing = "recommended"`) ||
			!strings.Contains(res.Content, `coordinator_model_routing = "advisory"`) ||
			!strings.Contains(res.Content, "[stewardkit.specialists.tier_map.antigravity]\n") {
			t.Errorf("layout b unexpected output:\n%s", res.Content)
		}
		// Verify LoadUserConfig parses the backfilled file with tier_map intact.
		h := t.TempDir()
		p, err := config.UserConfigPath(config.ResolveOptions{HomeDir: h})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(res.Content), 0o644); err != nil {
			t.Fatal(err)
		}
		uc, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: h})
		if err != nil {
			t.Fatalf("LoadUserConfig(layout b backfilled): %v", err)
		}
		tm, _ := uc.Specialists["tier_map"].(map[string]config.HarnessTierMap)
		if !slices.Equal(tm["antigravity"].Flagship, []string{"Gemini Neon (High)"}) ||
			!slices.Equal(tm["antigravity"].Domains["security-audit"], []string{"Claude Opus (High)", "Gemini Carbon (High)"}) {
			t.Errorf("layout b mangled tier_map: %+v", tm)
		}
		res2, err := config.BackfillUserConfigTOML(res.Content, config.UserConfigFilename)
		if err != nil || res2.Action != "unchanged" || res2.Content != res.Content {
			t.Errorf("layout b second run not idempotent: res=%+v err=%v", res2, err)
		}
	})

	// Project backfill MUST NOT backfill model_routing or coordinator_model_routing into shared .stewardkit.toml.
	t.Run("project_backfill_omits_model_routing_and_backfills_verifier_release", func(t *testing.T) {
		in := "[stewardkit]\nschema_version = 1\nprofile = \"light\"\n"
		res, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML: %v", err)
		}
		if strings.Contains(res.Content, "model_routing") || strings.Contains(res.Content, "coordinator_model_routing") || strings.Contains(res.Content, "tier_map") {
			t.Errorf("BackfillProjectConfigTOML must not emit model_routing/coordinator_model_routing/tier_map:\n%s", res.Content)
		}
		if !strings.Contains(res.Content, "verifier_audit_mode = \"off\"") || !strings.Contains(res.Content, "release_audit_mode = \"off\"") {
			t.Errorf("BackfillProjectConfigTOML(light) expected verifier/release modes off:\n%s", res.Content)
		}
	})
}

func TestSetUserConfigTierMapTOMLAndDiskEdgeCases(t *testing.T) {
	t.Parallel()

	baseTOML := "# Keep header comment\r\n" +
		"[stewardkit]\r\nschema_version = 1\r\nprofile = \"standard\"\r\n\r\n" +
		"[stewardkit.specialists]\r\nmodel_routing = \"recommended\"\r\n"

	// 1. Append new tier table (single string), then update in-place to multi-model failover list.
	res1, err := config.SetUserConfigTierMapTOML(baseTOML, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Tier:    "flagship",
		Models:  []string{"Gemini Neon (High)"},
	})
	if err != nil {
		t.Fatalf("set initial tier: %v", err)
	}
	if res1.Action != "updated" || !strings.Contains(res1.Content, "[stewardkit.specialists.tier_map.antigravity]\r\nflagship = \"Gemini Neon (High)\"\r\n") {
		t.Fatalf("set initial tier unexpected: action=%q\n%q", res1.Action, res1.Content)
	}

	// Idempotent set returns unchanged.
	res1Same, err := config.SetUserConfigTierMapTOML(res1.Content, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Tier:    "flagship",
		Models:  []string{"Gemini Neon (High)"},
	})
	if err != nil || res1Same.Action != "unchanged" || res1Same.Content != res1.Content {
		t.Fatalf("idempotent set mismatch: res=%+v err=%v", res1Same, err)
	}

	// Update in place with inline comment preserved.
	withComment := strings.Replace(res1.Content, `flagship = "Gemini Neon (High)"`, `flagship = "Gemini Neon (High)" # keep inline`, 1)
	res2, err := config.SetUserConfigTierMapTOML(withComment, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Tier:    "flagship",
		Models:  []string{"Gemini Neon (High)", "Claude Sonnet, High"},
	})
	if err != nil {
		t.Fatalf("update tier in place: %v", err)
	}
	if !strings.Contains(res2.Content, `flagship = ["Gemini Neon (High)", "Claude Sonnet, High"] # keep inline`+"\r\n") {
		t.Errorf("inline comment or CRLF not preserved:\n%q", res2.Content)
	}

	// Add domain override, then remove tier and domain, verifying empty subtable pruning.
	res3, err := config.SetUserConfigTierMapTOML(res2.Content, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Domain:  "security-audit",
		Models:  []string{"Claude Opus (High)", "Gemini Carbon (High)"},
	})
	if err != nil {
		t.Fatalf("set domain: %v", err)
	}
	if !strings.Contains(res3.Content, "[stewardkit.specialists.tier_map.antigravity.domains]\r\nsecurity-audit = [\"Claude Opus (High)\", \"Gemini Carbon (High)\"]\r\n") {
		t.Errorf("set domain unexpected:\n%q", res3.Content)
	}

	// Remove domain -> prunes empty .domains table while keeping [stewardkit.specialists.tier_map.antigravity].
	res4, err := config.SetUserConfigTierMapTOML(res3.Content, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Domain:  "security-audit",
		Remove:  true,
	})
	if err != nil {
		t.Fatalf("remove domain: %v", err)
	}
	if res4.Action != "removed" ||
		strings.Contains(res4.Content, ".domains]") ||
		!strings.Contains(res4.Content, "[stewardkit.specialists.tier_map.antigravity]") {
		t.Errorf("remove domain pruning unexpected: action=%q\n%q", res4.Action, res4.Content)
	}

	// Second remove of already absent domain is idempotent unchanged.
	res4Again, err := config.SetUserConfigTierMapTOML(res4.Content, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Domain:  "security-audit",
		Remove:  true,
	})
	if err != nil || res4Again.Action != "unchanged" || res4Again.Content != res4.Content {
		t.Errorf("idempotent remove mismatch: res=%+v err=%v", res4Again, err)
	}

	// Remove last tier key -> prunes empty [stewardkit.specialists.tier_map.antigravity] header too.
	res5, err := config.SetUserConfigTierMapTOML(res4.Content, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "antigravity",
		Tier:    "flagship",
		Remove:  true,
	})
	if err != nil {
		t.Fatalf("remove tier: %v", err)
	}
	if res5.Action != "removed" || strings.Contains(res5.Content, "tier_map.antigravity") || !strings.Contains(res5.Content, "# Keep header comment\r\n") {
		t.Errorf("remove last tier pruning unexpected: action=%q\n%q", res5.Action, res5.Content)
	}

	// Multiline array replacement works cleanly.
	multilineTOML := "[stewardkit]\nschema_version = 1\n\n[stewardkit.specialists.tier_map.claude]\nfrontier = [\n  \"fable\",\n  \"opus\",\n]\n"
	resMulti, err := config.SetUserConfigTierMapTOML(multilineTOML, config.UserConfigFilename, config.SetTierMapOptions{
		Harness: "claude",
		Tier:    "frontier",
		Models:  []string{"opus"},
	})
	if err != nil || !strings.Contains(resMulti.Content, `frontier = "opus"`) {
		t.Errorf("multiline replacement failed: res=%+v err=%v", resMulti, err)
	}

	// Inline tables fail closed.
	inlineCases := []string{
		"[stewardkit]\nspecialists = { tier_map = { antigravity = { flagship = \"m\" } } }\n",
		"[stewardkit.specialists]\ntier_map = { antigravity = { flagship = \"m\" } }\n",
		"[stewardkit.specialists.tier_map]\nantigravity = { flagship = \"m\" }\n",
		"[stewardkit.specialists.tier_map.antigravity]\ndomains = { backend = \"m\" }\n",
	}
	for i, tc := range inlineCases {
		_, err := config.SetUserConfigTierMapTOML(tc, config.UserConfigFilename, config.SetTierMapOptions{
			Harness: "antigravity",
			Domain:  "backend",
			Models:  []string{"x"},
		})
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "inline") {
			t.Errorf("inline case %d expected inline *ConfigError, got: %v", i, err)
		}
	}

	// Disk operations: missing config fails closed, dry-run does not mutate, symlink fails closed.
	missingHome := t.TempDir()
	_, err = config.SetUserConfigTierMap(config.ResolveOptions{HomeDir: missingHome}, config.SetTierMapOptions{
		Harness: "claude",
		Tier:    "flagship",
		Models:  []string{"opus"},
	})
	if err == nil || !strings.Contains(err.Error(), "stewardkit user-config init") {
		t.Errorf("missing config expected actionable init error, got: %v", err)
	}

	home := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.WriteUserConfig(ucPath, config.DefaultUserConfigInitOptions()); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(ucPath)
	if err != nil {
		t.Fatal(err)
	}
	dryRes, err := config.SetUserConfigTierMap(config.ResolveOptions{HomeDir: home}, config.SetTierMapOptions{
		Harness: "claude",
		Tier:    "flagship",
		Models:  []string{"opus"},
		DryRun:  true,
	})
	if err != nil || dryRes.Action != "would-update" {
		t.Fatalf("dry-run set failed: res=%+v err=%v", dryRes, err)
	}
	afterDryBytes, _ := os.ReadFile(ucPath)
	if string(afterDryBytes) != string(origBytes) {
		t.Errorf("dry-run mutated file on disk")
	}

	if runtime.GOOS != "windows" {
		symHome := t.TempDir()
		symUC, err := config.UserConfigPath(config.ResolveOptions{HomeDir: symHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(symUC), 0o755); err != nil {
			t.Fatal(err)
		}
		targetFile := filepath.Join(symHome, "real.toml")
		if err := os.WriteFile(targetFile, origBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetFile, symUC); err != nil {
			t.Fatal(err)
		}
		if _, err := config.SetUserConfigTierMap(config.ResolveOptions{HomeDir: symHome}, config.SetTierMapOptions{
			Harness: "claude",
			Tier:    "flagship",
			Models:  []string{"opus"},
		}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlinked user config expected fail-closed error, got: %v", err)
		}
	}
}

func TestHygieneAllowAgentAllowOncePolicyAndPrecedence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Profile defaults: light=true, standard=false, strict=false.
	for _, tc := range []struct {
		profile string
		want    bool
	}{
		{"light", true},
		{"standard", false},
		{"strict", false},
	} {
		cfg, err := config.DefaultConfigForProfile(tc.profile)
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(%s): %v", tc.profile, err)
		}
		if cfg.Hygiene.AllowAgentAllowOnce != tc.want {
			t.Errorf("profile=%s Hygiene.AllowAgentAllowOnce = %v, want %v", tc.profile, cfg.Hygiene.AllowAgentAllowOnce, tc.want)
		}
		// Never serialized in shared .stewardkit.toml even when full=true.
		dumped, err := config.DumpConfig(cfg, true)
		if err != nil {
			t.Fatalf("DumpConfig(%s): %v", tc.profile, err)
		}
		if strings.Contains(dumped, "allow_agent_allow_once") {
			t.Errorf("DumpConfig(%s, full=true) must never serialize personal/local-only allow_agent_allow_once", tc.profile)
		}
	}

	// 2. Shared .stewardkit.toml rejects hygiene.allow_agent_allow_once fail-closed (both schema_version 1 and 99).
	for _, sv := range []int{1, 99} {
		repo := t.TempDir()
		tomlBody := fmt.Sprintf("[stewardkit]\nschema_version = %d\nprofile = \"strict\"\n\n[stewardkit.hygiene]\nallow_agent_allow_once = true\n", sv)
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(tomlBody), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "allow_agent_allow_once") || !strings.Contains(err.Error(), "personal/local-only") {
			t.Errorf("schema_version=%d shared allow_agent_allow_once expected personal/local-only *ConfigError, got: %v", sv, err)
		}
	}

	// 3. Precedence in Project Mode: profile default (strict=false) -> user config (true) -> local config (false).
	home := t.TempDir()
	env := map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	allowTrue := true
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.AllowAgentAllowOnce = &allowTrue
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}

	projRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(projRepo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resProjUser, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux"})
	if err != nil {
		t.Fatalf("ResolveWithSources(proj+user): %v", err)
	}
	if !resProjUser.Config.Hygiene.AllowAgentAllowOnce || resProjUser.Sources["hygiene.allow_agent_allow_once"] != "user" {
		t.Errorf("Project Mode + user config: got (%v, src=%q), want (true, user)", resProjUser.Config.Hygiene.AllowAgentAllowOnce, resProjUser.Sources["hygiene.allow_agent_allow_once"])
	}

	// Local override beats user config.
	if err := os.WriteFile(filepath.Join(projRepo, config.LocalConfigFilename), []byte("[stewardkit.hygiene]\nallow_agent_allow_once = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resProjLocal, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux"})
	if err != nil {
		t.Fatalf("ResolveWithSources(proj+local): %v", err)
	}
	if resProjLocal.Config.Hygiene.AllowAgentAllowOnce || resProjLocal.Sources["hygiene.allow_agent_allow_once"] != "local" {
		t.Errorf("Project Mode + local config: got (%v, src=%q), want (false, local)", resProjLocal.Config.Hygiene.AllowAgentAllowOnce, resProjLocal.Sources["hygiene.allow_agent_allow_once"])
	}

	// 4. Precedence in Global Mode: user config (true) -> local config (false).
	globalRepo := t.TempDir()
	resGlobUser, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux", SkipGitContext: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(global+user): %v", err)
	}
	if !resGlobUser.Config.Hygiene.AllowAgentAllowOnce || resGlobUser.Sources["hygiene.allow_agent_allow_once"] != "user" {
		t.Errorf("Global Mode + user config: got (%v, src=%q), want (true, user)", resGlobUser.Config.Hygiene.AllowAgentAllowOnce, resGlobUser.Sources["hygiene.allow_agent_allow_once"])
	}
	if err := os.WriteFile(filepath.Join(globalRepo, config.LocalConfigFilename), []byte("[stewardkit.hygiene]\nallow_agent_allow_once = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resGlobLocal, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux", SkipGitContext: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(global+local): %v", err)
	}
	if resGlobLocal.Config.Hygiene.AllowAgentAllowOnce || resGlobLocal.Sources["hygiene.allow_agent_allow_once"] != "local" {
		t.Errorf("Global Mode + local config: got (%v, src=%q), want (false, local)", resGlobLocal.Config.Hygiene.AllowAgentAllowOnce, resGlobLocal.Sources["hygiene.allow_agent_allow_once"])
	}

	t.Run("extract_model_effort_and_resolve_models_for_effort", func(t *testing.T) {
		cases := []struct {
			model string
			want  string
		}{
			{"Gemini Helium (Low)", config.EffortLow},
			{"Gemini Helium (Medium)", config.EffortMedium},
			{"Gemini Neon (High)", config.EffortHigh},
			{"Gemini Neon (XHigh)", config.EffortXHigh},
			{"gemini neon (xhigh)", config.EffortXHigh},
			{"gpt-5.4-high", config.EffortHigh},
			{"gpt-5.4-xhigh", config.EffortXHigh},
			{"claude-sonnet_medium", config.EffortMedium},
			{"model:low", config.EffortLow},
			{"model high", config.EffortHigh},
			{"Claude Opus", ""},
			{"high", ""},
			{"", ""},
			{"Gemini Neon (Ultra)", ""},
		}
		for _, tc := range cases {
			if got := config.ExtractModelEffort(tc.model); got != tc.want {
				t.Errorf("ExtractModelEffort(%q) = %q, want %q", tc.model, got, tc.want)
			}
		}

		hm := config.HarnessTierMap{
			Standard: []string{"Gemini Helium (Medium)", "Gemini Helium (High)", "Claude Sonnet"},
			Domains: map[string][]string{
				"security-audit": {"Gemini Neon (High)", "Gemini Neon (XHigh)"},
			},
		}

		gotHigh, src := hm.ResolveModelsForEffort("backend", config.ModelTierStandard, config.EffortHigh)
		if src != "tier" || !slices.Equal(gotHigh, []string{"Gemini Helium (High)", "Gemini Helium (Medium)", "Claude Sonnet"}) {
			t.Errorf("ResolveModelsForEffort(backend, standard, high) = (%v, %q)", gotHigh, src)
		}
		gotMed, src := hm.ResolveModelsForEffort("backend", config.ModelTierStandard, config.EffortMedium)
		if src != "tier" || !slices.Equal(gotMed, []string{"Gemini Helium (Medium)", "Gemini Helium (High)", "Claude Sonnet"}) {
			t.Errorf("ResolveModelsForEffort(backend, standard, medium) = (%v, %q)", gotMed, src)
		}
		gotNone, src := hm.ResolveModelsForEffort("backend", config.ModelTierStandard, config.EffortXHigh)
		if src != "tier" || !slices.Equal(gotNone, []string{"Gemini Helium (Medium)", "Gemini Helium (High)", "Claude Sonnet"}) {
			t.Errorf("ResolveModelsForEffort(backend, standard, xhigh) = (%v, %q)", gotNone, src)
		}
		gotDom, src := hm.ResolveModelsForEffort("security-audit", config.ModelTierFlagship, config.EffortXHigh)
		if src != "domain" || !slices.Equal(gotDom, []string{"Gemini Neon (XHigh)", "Gemini Neon (High)"}) {
			t.Errorf("ResolveModelsForEffort(security-audit, flagship, xhigh) = (%v, %q)", gotDom, src)
		}
	})

	t.Run("config_to_dict_redacts_tier_map_and_warns_on_masked_user_config", func(t *testing.T) {
		// B8: Config.ToDict() redacts secret-like strings in specialists.tier_map without mutating receiver.
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		secretModel := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
		cfg.Specialists.TierMap = map[string]config.HarnessTierMap{
			"claude": {
				Flagship: []string{secretModel},
			},
		}
		dict := cfg.ToDict()
		if got := dict.Specialists.TierMap["claude"].Flagship[0]; strings.Contains(got, secretModel) {
			t.Errorf("Config.ToDict() leaked unredacted secret in specialists.tier_map: %q", got)
		}
		if cfg.Specialists.TierMap["claude"].Flagship[0] != secretModel {
			t.Errorf("Config.ToDict() must not mutate receiver TierMap")
		}

		// C3: XDG_CONFIG_HOME pointing to a temp dir outside HomeDir with no config.toml emits user_config_masked warning.
		home := t.TempDir()
		maskedXDG := filepath.Join(t.TempDir(), "masked-xdg")
		if err := os.MkdirAll(maskedXDG, 0o755); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resProj, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{
			HomeDir:  home,
			Env:      map[string]string{"HOME": home, "XDG_CONFIG_HOME": maskedXDG},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ResolveWithSources(masked): %v", err)
		}
		foundMasked := false
		for _, w := range resProj.Config.ConfigWarnings {
			if strings.Contains(w, "user_config_masked:") {
				foundMasked = true
				if strings.Contains(w, home) {
					t.Errorf("F10: user_config_masked warning must not echo raw HOME path %q: %q", home, w)
				}
				if !strings.Contains(w, "while HOME is set") {
					t.Errorf("F10: expected concise 'while HOME is set' in user_config_masked warning: %q", w)
				}
				break
			}
		}
		if !foundMasked {
			t.Errorf("expected user_config_masked warning in Project Mode, got warnings=%v", resProj.Config.ConfigWarnings)
		}

		// Hermetic setup where XDG_CONFIG_HOME is inside HomeDir must NOT warn.
		resClean, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{
			HomeDir:  home,
			Env:      map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ResolveWithSources(clean): %v", err)
		}
		for _, w := range resClean.Config.ConfigWarnings {
			if strings.Contains(w, "user_config_masked:") {
				t.Errorf("unexpected user_config_masked warning when XDG_CONFIG_HOME is inside HomeDir: %q", w)
			}
		}

		// F6: Secret token in masked or permission-denied user config paths never leaks raw into ConfigWarnings or errors.
		secretInPath := "ghp_" + "9876543210abcdefghijklmnopqrstuvwxyz"
		secretMaskedXDG := filepath.Join(t.TempDir(), secretInPath, "xdg")
		if err := os.MkdirAll(secretMaskedXDG, 0o755); err != nil {
			t.Fatal(err)
		}
		resSecretMasked, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{
			HomeDir:  home,
			Env:      map[string]string{"HOME": home, "XDG_CONFIG_HOME": secretMaskedXDG},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ResolveWithSources(secretMaskedXDG): %v", err)
		}
		for _, w := range resSecretMasked.Config.ConfigWarnings {
			if strings.Contains(w, secretInPath) {
				t.Errorf("ConfigWarnings leaked raw secret token from masked path: %q", w)
			}
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			lockedParent := filepath.Join(t.TempDir(), secretInPath)
			lockedXDG := filepath.Join(lockedParent, "xdg")
			if err := os.MkdirAll(lockedXDG, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lockedParent, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(lockedParent, 0o700) })

			resLocked, lerr := config.ResolveWithSources(ctx, repo, config.LoadOptions{
				HomeDir:  home,
				Env:      map[string]string{"HOME": home, "XDG_CONFIG_HOME": lockedXDG},
				Platform: "linux",
			})
			if lerr != nil && strings.Contains(lerr.Error(), secretInPath) {
				t.Errorf("ResolveWithSources(permission-denied) error leaked raw secret token: %q", lerr.Error())
			}
			if resLocked != nil && resLocked.Config != nil {
				for _, w := range resLocked.Config.ConfigWarnings {
					if strings.Contains(w, secretInPath) || strings.Contains(w, lockedParent) {
						t.Errorf("ResolveWithSources(permission-denied) ConfigWarnings leaked raw path or secret token: %q", w)
					}
				}
			}
		}
	})
}

func TestSpecialistsArchitectHandoffDefaultsPrecedenceSerializationAndBackfill(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Profile-aware defaults across light, standard, strict, plus unknown-profile fallback.
	for _, tc := range []struct {
		profile string
		want    string
	}{
		{"light", "off"},
		{"standard", "auto"},
		{"strict", "auto"},
	} {
		t.Run("profile_default_"+tc.profile, func(t *testing.T) {
			specDef := config.DefaultSpecialistsConfigForProfile(tc.profile)
			if specDef.ArchitectHandoff != tc.want {
				t.Fatalf("DefaultSpecialistsConfigForProfile(%q).ArchitectHandoff = %q, want %q", tc.profile, specDef.ArchitectHandoff, tc.want)
			}
			cfg, err := config.DefaultConfigForProfile(tc.profile)
			if err != nil {
				t.Fatalf("DefaultConfigForProfile(%q): %v", tc.profile, err)
			}
			if cfg.Specialists.ArchitectHandoff != tc.want {
				t.Fatalf("DefaultConfigForProfile(%q).Specialists.ArchitectHandoff = %q, want %q", tc.profile, cfg.Specialists.ArchitectHandoff, tc.want)
			}
			// FlatItems, ToDict, RedactedCopy, and MarshalJSON include specialists.architect_handoff.
			dict := cfg.ToDict()
			if dict.Specialists.ArchitectHandoff != tc.want {
				t.Errorf("ToDict().Specialists.ArchitectHandoff = %q, want %q", dict.Specialists.ArchitectHandoff, tc.want)
			}
			redactedDict := dict.RedactedCopy()
			if redactedDict.Specialists.ArchitectHandoff != tc.want {
				t.Errorf("ToDict().RedactedCopy().Specialists.ArchitectHandoff = %q, want %q", redactedDict.Specialists.ArchitectHandoff, tc.want)
			}
			rawJSON, err := json.Marshal(dict)
			if err != nil {
				t.Fatalf("json.Marshal(ToDict()): %v", err)
			}
			wantJSONField := fmt.Sprintf(`"architect_handoff":%q`, tc.want)
			if !strings.Contains(string(rawJSON), wantJSONField) {
				t.Errorf("json.Marshal(ToDict()) missing %s: %s", wantJSONField, string(rawJSON))
			}
			foundFlat := false
			for _, item := range dict.FlatItems() {
				if item.Key == "specialists.architect_handoff" {
					foundFlat = true
					if item.Value != tc.want {
						t.Errorf("FlatItems specialists.architect_handoff = %v, want %q", item.Value, tc.want)
					}
				}
			}
			if !foundFlat {
				t.Errorf("FlatItems missing specialists.architect_handoff")
			}
			// Minimal & full DumpConfig always emit architect_handoff.
			for _, full := range []bool{false, true} {
				dumped, err := config.DumpConfig(cfg, full)
				if err != nil {
					t.Fatalf("DumpConfig(full=%v): %v", full, err)
				}
				wantLine := fmt.Sprintf("architect_handoff = %q", tc.want)
				if !strings.Contains(dumped, wantLine) {
					t.Errorf("DumpConfig(%q, full=%v) missing %s:\n%s", tc.profile, full, wantLine, dumped)
				}
			}
		})
	}
	if got := config.DefaultSpecialistsConfigForProfile("unknown").ArchitectHandoff; got != "auto" {
		t.Errorf("DefaultSpecialistsConfigForProfile(unknown).ArchitectHandoff = %q, want auto", got)
	}
	if got := config.DefaultSpecialistsConfig().ArchitectHandoff; got != "auto" {
		t.Errorf("DefaultSpecialistsConfig().ArchitectHandoff = %q, want auto", got)
	}

	// 2. SpecialistsConfig Clone, Equal, RedactedCopy, Validate.
	t.Run("methods_and_validation", func(t *testing.T) {
		a := config.DefaultSpecialistsConfigForProfile("standard")
		b := a.Clone()
		if !a.Equal(b) {
			t.Fatalf("Clone() not Equal to original")
		}
		b.ArchitectHandoff = "always"
		if a.Equal(b) {
			t.Fatalf("Equal() ignored ArchitectHandoff difference")
		}
		if err := b.Validate(); err != nil {
			t.Fatalf("Validate(always) failed: %v", err)
		}
		for _, mode := range config.ValidArchitectHandoffModes {
			cfgMode, err := config.DefaultConfigForProfile("standard")
			if err != nil {
				t.Fatalf("DefaultConfigForProfile(standard): %v", err)
			}
			cfgMode.Specialists.ArchitectHandoff = mode
			d := cfgMode.ToDict()
			if got := d.Specialists.ArchitectHandoff; got != mode {
				t.Errorf("ToDict().Specialists.ArchitectHandoff = %q, want %q", got, mode)
			}
			if got := d.RedactedCopy().Specialists.ArchitectHandoff; got != mode {
				t.Errorf("ToDict().RedactedCopy().Specialists.ArchitectHandoff = %q, want %q", got, mode)
			}
		}
		secretSpec := a.Clone()
		secretSpec.ArchitectHandoff = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
		if got := secretSpec.RedactedCopy().ArchitectHandoff; strings.Contains(got, "1234567890") {
			t.Errorf("RedactedCopy() did not redact ArchitectHandoff: %q", got)
		}
		if err := secretSpec.Validate(); err == nil {
			t.Errorf("Validate(invalid ArchitectHandoff) expected error, got nil")
		} else if strings.Contains(err.Error(), "1234567890") {
			t.Errorf("Validate error leaked secret: %q", err.Error())
		}
	})

	// 3. .stewardkit.local.toml MUST fail closed with ConfigError.
	t.Run("local_override_rejected_fail_closed", func(t *testing.T) {
		repo := t.TempDir()
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte("[stewardkit.specialists]\narchitect_handoff = \"off\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected *ConfigError for local specialists.architect_handoff, got %v", err)
		}
		if !strings.Contains(err.Error(), "specialists.architect_handoff") || !strings.Contains(err.Error(), "locked") {
			t.Errorf("unexpected local-lock error message: %q", err.Error())
		}
	})

	// 4. Global-only user config precedence: applies in Global Mode, NEVER weakens Project Mode.
	t.Run("user_config_global_only_precedence", func(t *testing.T) {
		home := t.TempDir()
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.Profile = "strict"
		offVal := "off"
		ucOpts.SpecialistsArchitectHandoff = &offVal
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatalf("WriteUserConfig: %v", err)
		}

		// Global Mode honors user config's architect_handoff = "off" and records attribution.
		globalRepo := t.TempDir()
		gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveWithSources(global): %v", err)
		}
		if gRes.Config.Specialists.ArchitectHandoff != "off" {
			t.Errorf("Global Mode ArchitectHandoff = %q, want off", gRes.Config.Specialists.ArchitectHandoff)
		}
		if gRes.Sources["specialists.architect_handoff"] != "user" {
			t.Errorf("Global Mode source = %q, want user", gRes.Sources["specialists.architect_handoff"])
		}
		if !slices.Contains(gRes.Config.UserOverrides, "specialists.architect_handoff") {
			t.Errorf("Global Mode UserOverrides missing specialists.architect_handoff: %v", gRes.Config.UserOverrides)
		}

		// Project Mode (strict, architect_handoff omitted) ignores user's "off" and keeps profile default "auto".
		projRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(projRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pRes, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveWithSources(project): %v", err)
		}
		if pRes.Config.Specialists.ArchitectHandoff != "auto" {
			t.Errorf("Project Mode ArchitectHandoff = %q, want auto (user config must not weaken Project Mode)", pRes.Config.Specialists.ArchitectHandoff)
		}
		if pRes.Sources["specialists.architect_handoff"] != "profile" {
			t.Errorf("Project Mode source = %q, want profile", pRes.Sources["specialists.architect_handoff"])
		}
		if slices.Contains(pRes.Config.UserOverrides, "specialists.architect_handoff") {
			t.Errorf("Project Mode UserOverrides leaked specialists.architect_handoff: %v", pRes.Config.UserOverrides)
		}

		// Project Mode explicit shared value sets source = "shared".
		if err := os.WriteFile(filepath.Join(projRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n\n[stewardkit.specialists]\narchitect_handoff = \"always\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pExplicit, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveWithSources(project explicit): %v", err)
		}
		if pExplicit.Config.Specialists.ArchitectHandoff != "always" || pExplicit.Sources["specialists.architect_handoff"] != "shared" {
			t.Errorf("Project Mode explicit = (%q, %q), want (always, shared)", pExplicit.Config.Specialists.ArchitectHandoff, pExplicit.Sources["specialists.architect_handoff"])
		}
	})

	// 5. DumpUserConfig profile-aware default emission + zero backfill warnings on fresh user-config init.
	t.Run("dump_user_config_profile_defaults_and_zero_backfill", func(t *testing.T) {
		for _, tc := range []struct {
			profile string
			want    string
		}{
			{"light", "off"},
			{"standard", "auto"},
			{"strict", "auto"},
		} {
			opts := config.DefaultUserConfigInitOptions()
			opts.Profile = tc.profile
			dumped, err := config.DumpUserConfig(opts)
			if err != nil {
				t.Fatalf("DumpUserConfig(%s): %v", tc.profile, err)
			}
			wantLine := fmt.Sprintf("architect_handoff = %q", tc.want)
			if !strings.Contains(dumped, wantLine) {
				t.Errorf("DumpUserConfig(%s) missing %s:\n%s", tc.profile, wantLine, dumped)
			}
			bf, err := config.BackfillUserConfigTOML(dumped, config.UserConfigFilename)
			if err != nil {
				t.Fatalf("BackfillUserConfigTOML(%s): %v", tc.profile, err)
			}
			if bf.Action != "unchanged" || len(bf.Changes) != 0 {
				t.Errorf("fresh DumpUserConfig(%s) triggered backfill: action=%q changes=%v", tc.profile, bf.Action, bf.Changes)
			}
		}

		// Invalid SpecialistsArchitectHandoff fails closed.
		badOpts := config.DefaultUserConfigInitOptions()
		badVal := "AUTO"
		badOpts.SpecialistsArchitectHandoff = &badVal
		if _, err := config.DumpUserConfig(badOpts); err == nil {
			t.Errorf("DumpUserConfig(invalid architect_handoff) expected error, got nil")
		}
	})

	// 6. Profile-aware surgical backfill for BOTH project and user configs (preserving comments, CRLF, and tier_map subtables).
	t.Run("profile_aware_surgical_backfill", func(t *testing.T) {
		for _, tc := range []struct {
			profile string
			want    string
			eol     string
		}{
			{"light", "off", "\r\n"},
			{"standard", "auto", "\n"},
			{"strict", "auto", "\r\n"},
		} {
			eol := tc.eol
			projIn := strings.Join([]string{
				"# Project header",
				"[stewardkit]",
				"schema_version = 1",
				`profile = "` + tc.profile + `"`,
				"",
				"[stewardkit.bar]",
				`security_audit_mode = "auto"`,
				`security_audit_paths = []`,
				`performance_audit_mode = "auto"`,
				`performance_audit_paths = []`,
				`verifier_audit_mode = "auto"`,
				`verifier_audit_paths = []`,
				`release_audit_mode = "auto"`,
				`release_audit_paths = []`,
				"",
				"[stewardkit.specialists]",
				"# Preserve comment",
				`tailor_missing = "auto"`,
				`storage = "cache"`,
				`repo_dir = ".stewardkit/specialists"`,
				"min_match_score = 5.0",
				"ttl_days = 30",
				"installed_stale_days = 90",
				"",
				"[stewardkit.simplify]",
				"auto_sweep = true",
				"dedup_prescreen = true",
				"min_lines = 8",
				"test_min_lines = 15",
				"min_tokens = 50",
				"ignore_globs = []",
			}, eol) + eol

			pRes, err := config.BackfillProjectConfigTOML(projIn, config.ConfigFilename)
			if err != nil {
				t.Fatalf("BackfillProjectConfigTOML(%s): %v", tc.profile, err)
			}
			wantChange := fmt.Sprintf("added specialists.architect_handoff = %q", tc.want)
			if pRes.Action != "updated" || !slices.Equal(pRes.Changes, []string{wantChange}) {
				t.Fatalf("project backfill(%s): action=%q changes=%v, want [%q]", tc.profile, pRes.Action, pRes.Changes, wantChange)
			}
			wantBlock := "# Preserve comment" + eol +
				`tailor_missing = "auto"` + eol +
				`storage = "cache"` + eol +
				`repo_dir = ".stewardkit/specialists"` + eol +
				"min_match_score = 5.0" + eol +
				"ttl_days = 30" + eol +
				"installed_stale_days = 90" + eol +
				fmt.Sprintf("architect_handoff = %q", tc.want) + eol
			if !strings.Contains(pRes.Content, wantBlock) {
				t.Errorf("project backfill(%s) unexpected layout:\n%q", tc.profile, pRes.Content)
			}
			if pRes.Config == nil || pRes.Config.Specialists.ArchitectHandoff != tc.want {
				t.Errorf("project backfill(%s) validated ArchitectHandoff = %v, want %q", tc.profile, pRes.Config, tc.want)
			}

			userIn := strings.Join([]string{
				"# User header",
				"[stewardkit]",
				"schema_version = 1",
				`profile = "` + tc.profile + `"`,
				"",
				"[stewardkit.git]",
				`push_policy = "on-delivery"`,
				"",
				"[stewardkit.bar]",
				`security_audit_mode = "auto"`,
				`security_audit_paths = []`,
				`performance_audit_mode = "auto"`,
				`performance_audit_paths = []`,
				`verifier_audit_mode = "auto"`,
				`verifier_audit_paths = []`,
				`release_audit_mode = "auto"`,
				`release_audit_paths = []`,
				"",
				"[stewardkit.specialists]",
				"# Keep user specialists comment",
				`tailor_missing = "auto"`,
				"min_match_score = 5.0",
				"ttl_days = 30",
				"installed_stale_days = 90",
				`model_routing = "recommended"`,
				`coordinator_model_routing = "advisory"`,
				"",
				"[stewardkit.specialists.tier_map.antigravity]",
				`flagship = "Gemini Neon (High)"`,
				"",
				"[stewardkit.simplify]",
				"auto_sweep = true",
				"dedup_prescreen = true",
				"min_lines = 8",
				"test_min_lines = 15",
				"min_tokens = 50",
				"ignore_globs = []",
			}, eol) + eol

			uRes, err := config.BackfillUserConfigTOML(userIn, config.UserConfigFilename)
			if err != nil {
				t.Fatalf("BackfillUserConfigTOML(%s): %v", tc.profile, err)
			}
			if uRes.Action != "updated" || !slices.Equal(uRes.Changes, []string{wantChange}) {
				t.Fatalf("user backfill(%s): action=%q changes=%v, want [%q]", tc.profile, uRes.Action, uRes.Changes, wantChange)
			}
			wantUserInsert := `coordinator_model_routing = "advisory"` + eol +
				fmt.Sprintf("architect_handoff = %q", tc.want) + eol + eol +
				"[stewardkit.specialists.tier_map.antigravity]" + eol
			if !strings.Contains(uRes.Content, wantUserInsert) {
				t.Errorf("user backfill(%s) did not preserve tier_map subtable placement:\n%q", tc.profile, uRes.Content)
			}
		}
	})
}
