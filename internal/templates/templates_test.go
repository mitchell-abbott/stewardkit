package templates_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
)

const (
	// Exact byte counts and SHA-256 digests of synced CLAUDE.md/GEMINI.md
	// and .github/instructions/stewardkit.instructions.md.
	expectedRulesFileBytes   = 3463
	expectedRulesFileSHA256  = "89108ce21052b1c2d72f9f8b07389f42ed5a325557ea8a2f34915237d1c112a9"
	expectedCopilotFileBytes = 3610
	expectedCopilotSHA256    = "520596d49a9f9a715b31fc81beb6ff57a0ab5731b509b5960f3e7f5b047c922d"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestRenderedRulesBlockByteExactParityAndConfigPointers(t *testing.T) {
	t.Parallel()

	baseCfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	baseBlock := templates.RenderRulesBlock(baseCfg)

	wrapped, err := markers.UpsertManagedBlock("", baseBlock, "CLAUDE.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) >= 3500 {
		t.Errorf("wrapped rules block is %d bytes, expected < 3500", len(wrapped))
	}
	if len(baseBlock) >= harnesses.AntigravityMaxRuleBytes {
		t.Errorf("rules block is %d bytes, expected < %d", len(baseBlock), harnesses.AntigravityMaxRuleBytes)
	}
	if len(wrapped) != expectedRulesFileBytes {
		t.Errorf("wrapped rules block len = %d bytes, want exact parity %d bytes", len(wrapped), expectedRulesFileBytes)
	}
	if gotHash := sha256Hex(wrapped); gotHash != expectedRulesFileSHA256 {
		t.Errorf("wrapped rules block SHA-256 = %s, want %s", gotHash, expectedRulesFileSHA256)
	}

	// Copilot instructions default rendering must match expected byte-exact parity.
	copilotTarget := harnesses.RepoTarget{
		RelPath:   ".github/instructions/stewardkit.instructions.md",
		Kind:      harnesses.TargetKindCopilotInstructions,
		Harnesses: []string{"copilot"},
	}
	copilotRendered, err := templates.RenderTargetContent(copilotTarget, "", baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(copilotRendered) != expectedCopilotFileBytes {
		t.Errorf("copilot instructions len = %d bytes, want %d bytes", len(copilotRendered), expectedCopilotFileBytes)
	}
	if gotHash := sha256Hex(copilotRendered); gotHash != expectedCopilotSHA256 {
		t.Errorf("copilot instructions SHA-256 = %s, want %s", gotHash, expectedCopilotSHA256)
	}

	// Required hard-ban and generic config key pointers.
	for _, needle := range []string{
		"**Hard Bans (all turns, Turn 0 & post-compaction):**",
		"lead NEVER edits repo files",
		"NEVER push any post-sweep code/test edit without a fresh re-sweep",
		"ALWAYS run independent triage",
		"pre-commit fix-verification triage",
		"Re-read `steward-orchestrate` + `steward-sweep` + active `coordinator` `SKILL.md` (repo/cache; re-cite `Loaded skill:`) + fresh `model_routing`/`tier_map` on Turn 0 (incl. existing branches), new branch, & compaction.",
		"profile",
		"orchestration_mode",
		"require_specialist_skills",
		config.LocalConfigFilename,
		"skills_mode",
		"specialists.min_match_score",
		"specialists.tailor_missing",
		"specialists.storage",
		"specialists.model_routing",
		"coordinator_model_routing",
		"tier_map",
		"specialists.architect_handoff",
		"stewardkit spec",
		"coordinator pause-and-verify (Strict: Turn 0+escalation, Standard: escalation, Light: 1-line note)",
		"report launched worker model/effort in chat",
		"skills tailor-brief",
		"skills validate",
		"invalid_repo_skill",
		"recommended_specialist_catalog",
		"git.default_branch",
		"git.delivery_mode",
		"git.merge_strategy",
		"git.blocked_staged_globs",
		"hygiene.min_free_disk_gb",
		"hygiene.disk_check_path",
		"hygiene.max_followups_before_checkin",
		"hygiene.allow_overnight_loops",
		"bar.real_cases_only",
		"bar.no_test_figures_in_docs",
		"bar.require_tests_doc_parity",
		"bar.verifier_audit_mode",
		"bar.release_audit_mode",
		"bar.protected_files",
		"bar.exempt_review_files",
		"verifier",
		"release-manager",
		"docs.intent",
		"docs.how_it_works",
		"docs.tests",
		"docs.findings",
		"docs.nits_dir",
		"docs.timezone",
		"docs.clock_format",
		"tests.roots",
		"tests.check_doc_readers",
		"tests.ignore_globs",
		"steward-simplify",
		"simplify.auto_sweep",
		"5. Whole-class sweep:",
		"enumerate all sibling sinks",
		"--siblings-checked",
		"fail-closed on partial fix",
	} {
		if !strings.Contains(baseBlock, needle) {
			t.Errorf("rules block missing expected pointer/clause %q", needle)
		}
	}

	// No concrete default literals are baked into the rules block.
	for _, forbidden := range []string{
		"5 GB",
		config.LegacyDefaultSpecialistCatalog,
		"`main`",
		"`no-ff`",
		"`standard`",
		"`light`",
		"`strict`",
		"`auto`",
		"`subagents`",
		"single-agent",
		"pull-request",
		"direct-merge",
		"docs/intent.md",
		"docs/how-it-works.md",
		"docs/tests.md",
		"docs/findings.md",
		"docs/nits",
		"`12h`",
		".env.*",
		"pstack",
		"Gemini",
		"Claude",
		"Opus",
		"GPT-5",
	} {
		if strings.Contains(baseBlock, forbidden) {
			t.Errorf("rules block unexpectedly contains baked literal %q", forbidden)
		}
	}

	// Custom config and nil config produce identical config-pointer rules.
	customCfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}
	customCfg.Git.DefaultBranch = "trunk"
	customCfg.Docs.Timezone = "America/Chicago"
	customCfg.Docs.ClockFormat = "24h"
	if templates.RenderRulesBlock(customCfg) != baseBlock {
		t.Error("custom config produced different rules block")
	}
	if templates.RenderRulesBlock(nil) != baseBlock {
		t.Error("nil config produced different rules block")
	}
}

func TestCopilotFrontmatterSyncAndRenderTargetContent(t *testing.T) {
	t.Parallel()

	target := harnesses.RepoTarget{
		RelPath:   ".github/instructions/stewardkit.instructions.md",
		Kind:      harnesses.TargetKindCopilotInstructions,
		Harnesses: []string{"copilot"},
	}

	// 1. Missing frontmatter with CRLF content injects valid CRLF frontmatter idempotently.
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	cfg.CopilotApplyTo = "src/**"
	first, err := templates.RenderTargetContent(target, "# Existing Custom Notes\r\nKeep CRLF.\r\n", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first, "---\r\napplyTo: \"src/**\"\r\n") {
		t.Errorf("missing CRLF frontmatter prefix: %q", first[:min(80, len(first))])
	}
	if !strings.Contains(first, "# Existing Custom Notes\r\nKeep CRLF.\r\n") {
		t.Error("existing custom notes lost")
	}
	if strings.Contains(strings.ReplaceAll(first, "\r\n", ""), "\n") {
		t.Error("expected pure CRLF output")
	}
	second, err := templates.RenderTargetContent(target, first, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Error("RenderTargetContent is not idempotent for CRLF copilot instructions")
	}

	// 2. Empty `---\r\n---\r\n` frontmatter gets `applyTo:` injected cleanly.
	cfgApp := *cfg
	cfgApp.CopilotApplyTo = "app/**"
	emptyFM, err := templates.RenderTargetContent(target, "---\r\n---\r\n\r\n# Empty FM Notes\r\n", &cfgApp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(emptyFM, "---\r\napplyTo: \"app/**\"\r\n---\r\n\r\n# Empty FM Notes\r\n") {
		t.Errorf("empty CRLF frontmatter = %q", emptyFM[:min(100, len(emptyFM))])
	}
	if strings.Contains(strings.ReplaceAll(emptyFM, "\r\n", ""), "\n") {
		t.Error("expected pure CRLF for empty frontmatter")
	}

	// 3. Trailing horizontal whitespace on closing `---` is preserved for both non-empty and empty frontmatter.
	wsDoc := "---\napplyTo: \"old/**\"\ndescription: \"Custom\"\n---   \n\n# Body\n"
	syncedWS, err := templates.RenderTargetContent(target, wsDoc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(syncedWS, "---\napplyTo: \"src/**\"\ndescription: \"Custom\"\n---   \n\n# Body\n") {
		t.Errorf("trailing ws frontmatter = %q", syncedWS[:min(100, len(syncedWS))])
	}
	if strings.Count(syncedWS, "---") != 2 {
		t.Errorf("expected exactly 2 frontmatter fences, got %d", strings.Count(syncedWS, "---"))
	}

	emptyWS := "---\n---\t \n\n# Empty Body\n"
	syncedEmptyWS, err := templates.RenderTargetContent(target, emptyWS, &cfgApp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(syncedEmptyWS, "---\napplyTo: \"app/**\"\n---\t \n\n# Empty Body\n") {
		t.Errorf("empty trailing ws frontmatter = %q", syncedEmptyWS[:min(100, len(syncedEmptyWS))])
	}

	// 4. Existing frontmatter without applyTo inserts applyTo before existing keys.
	noApplyTo := "---\ndescription: \"Keep me\"\n---\n\n# Notes\n"
	syncedNoApply := templates.SyncCopilotFrontmatter(noApplyTo, "lib/**")
	if want := "---\napplyTo: \"lib/**\"\ndescription: \"Keep me\"\n---\n\n# Notes\n"; syncedNoApply != want {
		t.Errorf("insert applyTo = %q, want %q", syncedNoApply, want)
	}

	// 5. Special characters ($, <, >, &, quotes, unicode) are JSON-escaped cleanly without $ expansion.
	specialApply := `src/$1/<a&b>/"q"/🚀`
	syncedSpecial := templates.SyncCopilotFrontmatter("---\napplyTo: \"old\"\n---\n", specialApply)
	wantEscaped := `"src/$1/<a&b>/\"q\"/\ud83d\ude80"`
	if !strings.Contains(syncedSpecial, "applyTo: "+wantEscaped+"\n") {
		t.Errorf("special applyTo escaping:\ngot:  %q\nwant: %q", syncedSpecial, "applyTo: "+wantEscaped)
	}

	// 6. Malformed markers return *markers.MarkerError.
	rulesTarget := harnesses.RepoTarget{RelPath: "AGENTS.md", Kind: harnesses.TargetKindRules}
	var me *markers.MarkerError
	if _, err := templates.RenderTargetContent(rulesTarget, markers.StartMarker+"\nunclosed\n", cfg); !errors.As(err, &me) {
		t.Errorf("malformed markers error = %v, want *markers.MarkerError", err)
	}
}

func TestAllStarterDocScaffolds(t *testing.T) {
	t.Parallel()

	baseCfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	customCfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}
	customCfg.Git.DefaultBranch = "trunk"
	customCfg.Docs.Timezone = "America/Chicago"
	customCfg.Docs.ClockFormat = "24h"
	customCfg.Docs.Findings = "docs/log.md"
	customCfg.Docs.NitsDir = "docs/polish"

	intent := templates.RenderIntentScaffold()
	if len(intent) != 366 || sha256Hex(intent) != "255c55407ededc537bdc4ec1357fdd25c196e1cb445fda886342aa31e06d17cd" {
		t.Errorf("intent scaffold drifted from v0.9.0: len=%d sha256=%s", len(intent), sha256Hex(intent))
	}

	howItWorks := templates.RenderHowItWorksScaffold()
	if len(howItWorks) != 366 || sha256Hex(howItWorks) != "c6e3de8c9c02be5ce10ea150474879c798228eb04d9cda7d28f2425039b1dac2" {
		t.Errorf("how-it-works scaffold drifted from v0.9.0: len=%d sha256=%s", len(howItWorks), sha256Hex(howItWorks))
	}

	testsDoc := templates.RenderTestsScaffold(customCfg)
	if testsDoc != templates.RenderTestsScaffold(baseCfg) || testsDoc != templates.RenderTestsScaffold(nil) {
		t.Error("RenderTestsScaffold should be invariant across configs")
	}
	if len(testsDoc) != 528 || sha256Hex(testsDoc) != "284b5389f4e6aaa3afcac44af48f3985b65f4e38de895b72e1d4590bafce6fe4" {
		t.Errorf("tests scaffold drifted from expected parity: len=%d sha256=%s", len(testsDoc), sha256Hex(testsDoc))
	}

	findingsDoc := templates.RenderFindingsScaffold(customCfg)
	if findingsDoc != templates.RenderFindingsScaffold(baseCfg) || findingsDoc != templates.RenderFindingsScaffold(nil) {
		t.Error("RenderFindingsScaffold should be invariant across configs")
	}
	if len(findingsDoc) != 625 || sha256Hex(findingsDoc) != "e2612df2dedc5e05b55e95d51198e5bbfc90757c25ac11b7a630a9fc0d2450b4" {
		t.Errorf("findings scaffold drifted from v0.9.0: len=%d sha256=%s", len(findingsDoc), sha256Hex(findingsDoc))
	}

	findingsDir := templates.RenderFindingsDirReadme(customCfg)
	if findingsDir != templates.RenderFindingsDirReadme(baseCfg) {
		t.Error("RenderFindingsDirReadme should be invariant across configs")
	}
	if len(findingsDir) != 1172 || sha256Hex(findingsDir) != "d211c0e6f7b4ae11c4250b6f176f84464c2985e39d4973a3e8dc586b22f726b4" {
		t.Errorf("findings dir readme drifted from v0.9.0: len=%d sha256=%s", len(findingsDir), sha256Hex(findingsDir))
	}
	for _, baked := range []string{"trunk", "America/Chicago", "24h", "docs/findings.md", "`main`"} {
		if strings.Contains(findingsDir, baked) {
			t.Errorf("findings dir readme unexpectedly contains baked value %q", baked)
		}
	}

	nitsReadme := templates.ScaffoldNitsReadme(customCfg)
	if nitsReadme != templates.ScaffoldNitsReadme(baseCfg) {
		t.Error("ScaffoldNitsReadme should be invariant across configs")
	}
	if len(nitsReadme) != 1328 || sha256Hex(nitsReadme) != "14b587fd66059252908714018ceb2867f01aa7fb48fcfa6a377d4cbb67ba7914" {
		t.Errorf("nits readme drifted: len=%d sha256=%s", len(nitsReadme), sha256Hex(nitsReadme))
	}
	if strings.Contains(nitsReadme, "sync-github") {
		t.Error("nits readme must not mention removed nits sync-github command")
	}
}
