package cli_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func TestUserConfigSetTierAndInitRoutingCLI(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	// 1. set-tier fails closed before user-config init.
	code, out, _ := runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--tier", "flagship",
		"--model", "Gemini Neon (High)",
		"--home", home,
		"--json",
	)
	if code != 1 || !strings.Contains(out, `"ok": false`) || !strings.Contains(out, "user-config init") {
		t.Fatalf("set-tier before init: code=%d out=%s", code, out)
	}

	// 2. user-config init supports --model-routing and --coordinator-model-routing.
	code, out, errOut := runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--profile", "standard",
		"--model-routing", "inherit",
		"--coordinator-model-routing", "auto",
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init failed (%d): out=%s err=%s", code, out, errOut)
	}

	// Invalid values fail closed.
	code, out, _ = runCLI(t, nil, "user-config", "init", "--home", t.TempDir(), "--model-routing", "bad", "--json")
	if code != 1 || !strings.Contains(out, `"ok": false`) {
		t.Fatalf("invalid --model-routing: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, nil, "user-config", "init", "--home", t.TempDir(), "--coordinator-model-routing", "bad", "--json")
	if code != 1 || !strings.Contains(out, `"ok": false`) {
		t.Fatalf("invalid --coordinator-model-routing: code=%d out=%s", code, out)
	}

	// 3. set-tier uses StringArrayVar (commas inside --model are preserved verbatim, never split).
	code, out, errOut = runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--tier", "flagship",
		"--model", "Gemini Neon (High)",
		"--model", "Claude Sonnet, High",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("set-tier flagship failed (%d): out=%s err=%s", code, out, errOut)
	}
	var stResp struct {
		OK      bool     `json:"ok"`
		Action  string   `json:"action"`
		Harness string   `json:"harness"`
		Target  string   `json:"target"`
		Models  []string `json:"models"`
		DryRun  bool     `json:"dry_run"`
	}
	if err := json.Unmarshal([]byte(out), &stResp); err != nil {
		t.Fatalf("unmarshal set-tier json: %v\n%s", err, out)
	}
	if !stResp.OK || stResp.Action != "updated" || stResp.Harness != "antigravity" ||
		stResp.Target != "tier_map.antigravity.flagship" ||
		!slices.Equal(stResp.Models, []string{"Gemini Neon (High)", "Claude Sonnet, High"}) {
		t.Errorf("unexpected set-tier response: %+v", stResp)
	}

	// 4. set-tier --domain sets per-domain override; --dry-run previews without writing.
	code, out, errOut = runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--domain", "security-audit",
		"--model", "Claude Opus (High)",
		"--dry-run",
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"action": "would-update"`) || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("set-tier --dry-run unexpected: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--domain", "security-audit",
		"--model", "Claude Opus (High)",
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"action": "updated"`) {
		t.Fatalf("set-tier domain failed (%d): out=%s err=%s", code, out, errOut)
	}

	// 5. Mutual exclusion errors fail closed with exit 1 and JSON error envelope.
	badCombos := [][]string{
		{"user-config", "set-tier", "--harness", "antigravity", "--tier", "flagship", "--domain", "backend", "--model", "m", "--home", home, "--json"},
		{"user-config", "set-tier", "--harness", "antigravity", "--model", "m", "--home", home, "--json"},
		{"user-config", "set-tier", "--harness", "antigravity", "--tier", "flagship", "--model", "m", "--remove", "--home", home, "--json"},
		{"user-config", "set-tier", "--harness", "antigravity", "--tier", "flagship", "--home", home, "--json"},
	}
	for _, args := range badCombos {
		code, out, _ = runCLI(t, nil, args...)
		if code != 1 || !strings.Contains(out, `"ok": false`) {
			t.Errorf("args %v expected fail-closed code=1 ok=false, got code=%d out=%s", args, code, out)
		}
	}

	// 6. user-config show --json & human surface model_routing, coordinator_model_routing, tier_map, and bar verifier/release.
	code, showJSON, errOut := runCLI(t, nil, "user-config", "show", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config show --json failed (%d): out=%s err=%s", code, showJSON, errOut)
	}
	var showPayload struct {
		OK     bool `json:"ok"`
		Exists bool `json:"exists"`
		Config struct {
			Bar struct {
				VerifierAuditMode string `json:"verifier_audit_mode"`
				ReleaseAuditMode  string `json:"release_audit_mode"`
			} `json:"bar"`
			Specialists struct {
				ModelRouting            string                           `json:"model_routing"`
				CoordinatorModelRouting string                           `json:"coordinator_model_routing"`
				TierMap                 map[string]config.HarnessTierMap `json:"tier_map"`
			} `json:"specialists"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(showJSON), &showPayload); err != nil {
		t.Fatalf("unmarshal user-config show: %v\n%s", err, showJSON)
	}
	if !showPayload.OK || !showPayload.Exists ||
		showPayload.Config.Bar.VerifierAuditMode != "auto" ||
		showPayload.Config.Bar.ReleaseAuditMode != "auto" ||
		showPayload.Config.Specialists.ModelRouting != "inherit" ||
		showPayload.Config.Specialists.CoordinatorModelRouting != "auto" ||
		!slices.Equal(showPayload.Config.Specialists.TierMap["antigravity"].Flagship, []string{"Gemini Neon (High)", "Claude Sonnet, High"}) ||
		!slices.Equal(showPayload.Config.Specialists.TierMap["antigravity"].Domains["security-audit"], []string{"Claude Opus (High)"}) {
		t.Errorf("user-config show --json payload mismatch: %+v", showPayload)
	}

	code, showHuman, errOut := runCLI(t, nil, "user-config", "show", "--home", home)
	if code != 0 ||
		!strings.Contains(showHuman, "specialists.model_routing") ||
		!strings.Contains(showHuman, "specialists.coordinator_model_routing") ||
		!strings.Contains(showHuman, "specialists.tier_map") ||
		!strings.Contains(showHuman, "bar.verifier_audit_mode") ||
		!strings.Contains(showHuman, "bar.release_audit_mode") {
		t.Errorf("user-config show human missing new keys: code=%d err=%s\n%s", code, errOut, showHuman)
	}

	// 7. Idempotent --remove emits non-nil models: [] and prunes cleanly.
	code, out, errOut = runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--domain", "security-audit",
		"--remove",
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"action": "removed"`) || !strings.Contains(out, `"models": []`) {
		t.Fatalf("set-tier --remove unexpected: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "antigravity",
		"--domain", "security-audit",
		"--remove",
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"action": "unchanged"`) || !strings.Contains(out, `"models": []`) {
		t.Fatalf("second set-tier --remove expected unchanged: code=%d out=%s err=%s", code, out, errOut)
	}
}

func TestInitNoVerifierAndNoReleaseAuditAndConfigJSON(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	home := t.TempDir()

	// 1. --detect conflicts with --no-verifier-audit and --no-release-audit.
	for _, flag := range []string{"--no-verifier-audit", "--no-release-audit"} {
		code, out, _ := runCLI(t, nil, "init", "--detect", flag, "--json", repo)
		if code != 1 || !strings.Contains(out, flag) {
			t.Errorf("init --detect %s expected conflict error, got code=%d out=%s", flag, code, out)
		}
	}

	// 2. init --no-verifier-audit --no-release-audit writes mode="off" into .stewardkit.toml.
	code, out, errOut := runCLI(t, nil,
		"init",
		"--profile", "strict",
		"--harnesses", "codex",
		"--no-hooks",
		"--no-verifier-audit",
		"--no-release-audit",
		"--json",
		repo,
	)
	if code != 0 {
		t.Fatalf("init failed (%d): out=%s err=%s", code, out, errOut)
	}

	// Layer personal tier_map from user config + local override to verify `stewardkit config --json` attribution.
	code, _, errOut = runCLI(t, nil, "user-config", "init", "--home", home, "--model-routing", "inherit", "--json")
	if code != 0 {
		t.Fatalf("user-config init: %s", errOut)
	}
	code, _, errOut = runCLI(t, nil, "user-config", "set-tier", "--harness", "claude", "--tier", "flagship", "--model", "opus", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config set-tier: %s", errOut)
	}
	localTOML := "[stewardkit.specialists]\ncoordinator_model_routing = \"auto\"\n"
	if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	code, cfgJSON, errOut := runCLI(t, nil, "config", "--home", home, "--json", repo)
	if code != 0 {
		t.Fatalf("config --json failed (%d): out=%s err=%s", code, cfgJSON, errOut)
	}
	var payload struct {
		Config  config.ConfigDict `json:"config"`
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal([]byte(cfgJSON), &payload); err != nil {
		t.Fatalf("unmarshal config --json: %v\n%s", err, cfgJSON)
	}
	if payload.Config.Bar.VerifierAuditMode != "off" || payload.Sources["bar.verifier_audit_mode"] != "shared" ||
		payload.Config.Bar.ReleaseAuditMode != "off" || payload.Sources["bar.release_audit_mode"] != "shared" ||
		payload.Config.Specialists.ModelRouting != "inherit" || payload.Sources["specialists.model_routing"] != "user" ||
		payload.Config.Specialists.CoordinatorModelRouting != "auto" || payload.Sources["specialists.coordinator_model_routing"] != "local" ||
		!slices.Equal(payload.Config.Specialists.TierMap["claude"].Flagship, []string{"opus"}) || payload.Sources["specialists.tier_map"] != "user" {
		t.Errorf("config --json attribution mismatch:\nconfig=%+v\nsources=%+v", payload.Config, payload.Sources)
	}

	// Human table output renders all new keys deterministically.
	code, cfgHuman, errOut := runCLI(t, nil, "config", "--home", home, repo)
	if code != 0 ||
		!strings.Contains(cfgHuman, "bar.verifier_audit_mode") ||
		!strings.Contains(cfgHuman, "bar.release_audit_mode") ||
		!strings.Contains(cfgHuman, "specialists.model_routing") ||
		!strings.Contains(cfgHuman, "specialists.coordinator_model_routing") ||
		!strings.Contains(cfgHuman, "specialists.tier_map") {
		t.Errorf("config human table missing new keys: code=%d err=%s\n%s", code, errOut, cfgHuman)
	}
}

func TestSkillsBlueprintsPresetMatchSweepStampAndCompactReminderCLI(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	home := t.TempDir()
	cacheDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/cli3\n\ngo 1.24.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, nil, "init", "--profile", "standard", "--harnesses", "claude", "--no-hooks", "--json", repo)
	if code != 0 {
		t.Fatalf("init failed (%d): out=%s err=%s", code, out, errOut)
	}

	// Configure personal tier_map in user config.
	code, _, errOut = runCLI(t, nil, "user-config", "init", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config init: %s", errOut)
	}
	code, _, errOut = runCLI(t, nil, "user-config", "set-tier", "--harness", "claude", "--tier", "flagship", "--model", "opus", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config set-tier claude: %s", errOut)
	}
	code, _, errOut = runCLI(t, nil, "user-config", "set-tier", "--harness", "antigravity", "--tier", "flagship", "--model", "Gemini Neon (High)", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config set-tier antigravity: %s", errOut)
	}

	// 1. skills blueprints --json returns all 38 canonical blueprints.
	code, bpJSON, errOut := runCLI(t, nil, "skills", "blueprints", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills blueprints --json failed (%d): out=%s err=%s", code, bpJSON, errOut)
	}
	var bpResp struct {
		OK         bool `json:"ok"`
		Count      int  `json:"count"`
		Blueprints []struct {
			Domain               string `json:"domain"`
			Kind                 string `json:"kind"`
			Role                 string `json:"role"`
			WriteAuthority       string `json:"write_authority"`
			RecommendedModelTier string `json:"recommended_model_tier"`
			RecommendedEffort    string `json:"recommended_effort"`
			MinModelTier         string `json:"min_model_tier"`
			MinEffort            string `json:"min_effort"`
			Status               string `json:"status"`
		} `json:"blueprints"`
	}
	if err := json.Unmarshal([]byte(bpJSON), &bpResp); err != nil {
		t.Fatalf("unmarshal skills blueprints: %v\n%s", err, bpJSON)
	}
	if !bpResp.OK || bpResp.Count != 38 || len(bpResp.Blueprints) != 38 {
		t.Errorf("skills blueprints count = %d (len=%d), want 38", bpResp.Count, len(bpResp.Blueprints))
	}

	// --kind role returns exact 15 role domains including auditor with tier/authority contract.
	code, roleJSON, _ := runCLI(t, nil, "skills", "blueprints", "--repo", repo, "--kind", "role", "--cache-dir", cacheDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills blueprints --kind role failed (%d): %s", code, roleJSON)
	}
	var roleResp struct {
		OK         bool `json:"ok"`
		Count      int  `json:"count"`
		Blueprints []struct {
			Domain               string `json:"domain"`
			Kind                 string `json:"kind"`
			Role                 string `json:"role"`
			WriteAuthority       string `json:"write_authority"`
			RecommendedModelTier string `json:"recommended_model_tier"`
			RecommendedEffort    string `json:"recommended_effort"`
			MinModelTier         string `json:"min_model_tier"`
			MinEffort            string `json:"min_effort"`
		} `json:"blueprints"`
	}
	if err := json.Unmarshal([]byte(roleJSON), &roleResp); err != nil {
		t.Fatalf("unmarshal skills blueprints --kind role: %v\n%s", err, roleJSON)
	}
	if !roleResp.OK || roleResp.Count != 15 || len(roleResp.Blueprints) != 15 {
		t.Errorf("skills blueprints --kind role count = %d (len=%d), want 15", roleResp.Count, len(roleResp.Blueprints))
	}
	foundAuditor := false
	for _, b := range roleResp.Blueprints {
		if b.Domain == "auditor" {
			foundAuditor = true
			if b.Kind != "role" || b.Role != "delegate" || b.WriteAuthority != "scratchpad-propose" ||
				b.RecommendedModelTier != "frontier" || b.RecommendedEffort != "high" ||
				b.MinModelTier != "flagship" || b.MinEffort != "high" {
				t.Errorf("auditor blueprint metadata mismatch: %+v", b)
			}
		}
	}
	if !foundAuditor {
		t.Errorf("skills blueprints --kind role missing auditor: %s", roleJSON)
	}

	// Explicit --domain auditor escalates coordinator recommendation and reports frontier/high baseline.
	code, audMatchJSON, audMatchErr := runCLI(t, nil,
		"skills", "match",
		"--domain", "auditor",
		"--harness", "antigravity",
		"--repo", repo,
		"--cache-dir", cacheDir,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("skills match --domain auditor failed (%d): out=%s err=%s", code, audMatchJSON, audMatchErr)
	}
	var audMatch struct {
		OK                        bool `json:"ok"`
		CoordinatorRecommendation struct {
			Phase  string `json:"phase"`
			Tier   string `json:"tier"`
			Effort string `json:"effort"`
		} `json:"coordinator_recommendation"`
		Domains []struct {
			Domain               string `json:"domain"`
			Role                 string `json:"role"`
			WriteAuthority       string `json:"write_authority"`
			RecommendedModelTier string `json:"recommended_model_tier"`
			RecommendedEffort    string `json:"recommended_effort"`
		} `json:"domains"`
	}
	if err := json.Unmarshal([]byte(audMatchJSON), &audMatch); err != nil {
		t.Fatalf("unmarshal skills match --domain auditor: %v\n%s", err, audMatchJSON)
	}
	if !audMatch.OK || audMatch.CoordinatorRecommendation.Phase != "escalated" ||
		audMatch.CoordinatorRecommendation.Tier != "flagship" || audMatch.CoordinatorRecommendation.Effort != "high" {
		t.Errorf("skills match --domain auditor coordinator_recommendation = %+v, want escalated flagship/high", audMatch.CoordinatorRecommendation)
	}
	foundAudMatch := false
	for _, d := range audMatch.Domains {
		if d.Domain == "auditor" {
			foundAudMatch = true
			if d.Role != "delegate" || d.WriteAuthority != "scratchpad-propose" ||
				d.RecommendedModelTier != "frontier" || d.RecommendedEffort != "high" {
				t.Errorf("skills match --domain auditor tier metadata mismatch: %+v", d)
			}
		}
	}
	if !foundAudMatch {
		t.Errorf("skills match --domain auditor missing auditor domain: %s", audMatchJSON)
	}

	// --kind sdlc returns exact 8 SDLC domains.
	code, sdlcJSON, _ := runCLI(t, nil, "skills", "blueprints", "--repo", repo, "--kind", "sdlc", "--home", home, "--json")
	if code != 0 || !strings.Contains(sdlcJSON, `"count": 8`) {
		t.Errorf("skills blueprints --kind sdlc: code=%d out=%s", code, sdlcJSON)
	}

	// --presets returns exact 7 presets including arena.
	code, presetsJSON, _ := runCLI(t, nil, "skills", "blueprints", "--repo", repo, "--presets", "--home", home, "--json")
	if code != 0 || !strings.Contains(presetsJSON, `"count": 7`) || !strings.Contains(presetsJSON, `"name": "arena"`) {
		t.Errorf("skills blueprints --presets: code=%d out=%s", code, presetsJSON)
	}

	// Fail closed on --kind + --presets, unknown --kind, nonexistent --repo.
	for _, badArgs := range [][]string{
		{"skills", "blueprints", "--repo", repo, "--kind", "role", "--presets", "--json"},
		{"skills", "blueprints", "--repo", repo, "--kind", "bogus", "--json"},
		{"skills", "blueprints", "--repo", filepath.Join(repo, "missing"), "--json"},
	} {
		c, o, _ := runCLI(t, nil, badArgs...)
		if c != 1 || !strings.Contains(o, `"ok": false`) {
			t.Errorf("bad args %v expected exit 1 ok=false, got code=%d out=%s", badArgs, c, o)
		}
	}

	// 2. skills match --preset arena --domain frontend --harness claude --json
	code, arenaJSON, errOut := runCLI(t, nil,
		"skills", "match",
		"--preset", "arena",
		"--domain", "frontend",
		"--harness", "claude",
		"--repo", repo,
		"--cache-dir", cacheDir,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("skills match --preset arena failed (%d): out=%s err=%s", code, arenaJSON, errOut)
	}
	if !strings.Contains(arenaJSON, `"preset": "arena"`) ||
		!strings.Contains(arenaJSON, `"domain": "frontend"`) ||
		!strings.Contains(arenaJSON, `"domain": "git-workflow"`) ||
		!strings.Contains(arenaJSON, `"claude"`) ||
		strings.Contains(arenaJSON, `"antigravity"`) {
		t.Errorf("unexpected arena preset match JSON:\n%s", arenaJSON)
	}

	// Fail closed on invalid combinations and blank --domain / --harness tokens.
	for _, badMatch := range [][]string{
		{"skills", "match", "--preset", "arena", "--from-diff", "--repo", repo, "--json"},
		{"skills", "match", "--preset", "arena", "--base", "main", "--repo", repo, "--json"},
		{"skills", "match", "--preset", "arena", "--repo", repo, "--json", "positional-query"},
		{"skills", "match", "--domain", ",,,", "--repo", repo, "--json"},
		{"skills", "match", "--domain", "backend", "--harness", ",,,", "--repo", repo, "--json"},
		{"skills", "match", "--preset", "unknown-preset", "--repo", repo, "--json"},
	} {
		c, o, _ := runCLI(t, nil, badMatch...)
		if c != 1 || !strings.Contains(o, `"ok": false`) {
			t.Errorf("bad match args %v expected exit 1 ok=false, got code=%d out=%s", badMatch, c, o)
		}
	}

	// 3. hooks compact-reminder --harness claude --json filters tier_map cleanly and fails closed on unknown harness.
	code, crJSON, errOut := runCLI(t, nil,
		"hooks", "compact-reminder",
		"--repo", repo,
		"--harness", "claude",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("hooks compact-reminder failed (%d): out=%s err=%s", code, crJSON, errOut)
	}
	if !strings.Contains(crJSON, `"model_routing": "recommended"`) ||
		!strings.Contains(crJSON, `"claude"`) ||
		strings.Contains(crJSON, `"antigravity"`) {
		t.Errorf("unexpected compact-reminder JSON:\n%s", crJSON)
	}
	code, crBad, _ := runCLI(t, nil, "hooks", "compact-reminder", "--repo", repo, "--harness", "bogus", "--home", home, "--json")
	if code != 1 || !strings.Contains(crBad, `"ok": false`) {
		t.Errorf("hooks compact-reminder --harness bogus expected fail-closed, got code=%d out=%s", code, crBad)
	}

	// 4. Orchestration-mode parity on mutating preset (`arena`): single-agent omits git-workflow,
	//    sets pause_required=false, and includes single_agent_notes.
	saRepo := t.TempDir()
	code, _, errOut = runCLI(t, nil, "init", "--profile", "strict", "--harnesses", "claude", "--no-hooks", "--json", saRepo)
	if code != 0 {
		t.Fatalf("init saRepo: %s", errOut)
	}
	if err := os.WriteFile(filepath.Join(saRepo, config.LocalConfigFilename), []byte("[stewardkit]\norchestration_mode = \"single-agent\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, saArenaJSON, errOut := runCLI(t, nil,
		"skills", "match",
		"--preset", "arena",
		"--repo", saRepo,
		"--cache-dir", cacheDir,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("single-agent arena match failed (%d): out=%s err=%s", code, saArenaJSON, errOut)
	}
	if !strings.Contains(saArenaJSON, `"pause_required": false`) ||
		strings.Contains(saArenaJSON, `"domain": "git-workflow"`) ||
		!strings.Contains(saArenaJSON, `"single_agent_notes"`) {
		t.Errorf("single-agent arena mismatch:\n%s", saArenaJSON)
	}
}

func TestSweepPrepBaselineRejectsForceVerifierAndForceReleaseAudit(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	cases := []struct {
		flag    string
		wantErr string
	}{
		{"--force-verifier-audit", "cannot combine --baseline with --force-verifier-audit"},
		{"--force-release-audit", "cannot combine --baseline with --force-release-audit"},
	}
	for _, tc := range cases {
		code, out, errOut := runCLI(t, nil, "sweep-prep", "--baseline", tc.flag, "--json", repo)
		if code != 1 || !strings.Contains(out, `"ok": false`) || !strings.Contains(out, tc.wantErr) {
			t.Errorf("sweep-prep --baseline %s --json: code=%d out=%s err=%s, want exit 1 with %q", tc.flag, code, out, errOut, tc.wantErr)
		}
		codeH, outH, errH := runCLI(t, nil, "sweep-prep", "--baseline", tc.flag, repo)
		combined := outH + errH
		if codeH != 1 || !strings.Contains(combined, tc.wantErr) {
			t.Errorf("sweep-prep --baseline %s human: code=%d out=%s err=%s, want exit 1 with %q", tc.flag, codeH, outH, errH, tc.wantErr)
		}
	}
}

func TestUserConfigSetTierRedactsSecretsInHumanAndJSONOutput(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	code, _, errOut := runCLI(t, nil, "user-config", "init", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config init: %s", errOut)
	}

	syntheticSecret := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

	// Human output must redact the secret completely.
	codeH, outH, errH := runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "claude",
		"--tier", "flagship",
		"--model", "model-"+syntheticSecret,
		"--home", home,
	)
	if codeH != 0 {
		t.Fatalf("user-config set-tier human failed (%d): out=%s err=%s", codeH, outH, errH)
	}
	if strings.Contains(outH, syntheticSecret) || strings.Contains(outH, "AbCdEfGhIj") || strings.Contains(errH, syntheticSecret) {
		t.Errorf("user-config set-tier human output leaked secret:\nout=%s\nerr=%s", outH, errH)
	}
	if !strings.Contains(outH, "REDACTED") {
		t.Errorf("user-config set-tier human output missing REDACTED marker:\n%s", outH)
	}

	// JSON output must also redact the secret completely.
	codeJ, outJ, errJ := runCLI(t, nil,
		"user-config", "set-tier",
		"--harness", "claude",
		"--tier", "standard",
		"--model", "model-"+syntheticSecret,
		"--home", home,
		"--json",
	)
	if codeJ != 0 {
		t.Fatalf("user-config set-tier json failed (%d): out=%s err=%s", codeJ, outJ, errJ)
	}
	if strings.Contains(outJ, syntheticSecret) || strings.Contains(outJ, "AbCdEfGhIj") || strings.Contains(errJ, syntheticSecret) {
		t.Errorf("user-config set-tier json output leaked secret:\nout=%s\nerr=%s", outJ, errJ)
	}
	if !strings.Contains(outJ, "REDACTED") {
		t.Errorf("user-config set-tier json output missing REDACTED marker:\n%s", outJ)
	}
}

func TestCompactReminderFormatFallbackInlineTierMapSimplifyAndFallbackReasonCLI(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	home := t.TempDir()
	cacheDir := t.TempDir()

	// Initialize a strict-profile git repo with two harnesses in user tier_map.
	writeFixtureFile(t, repo, "go.mod", "module example.com/cli-hardening\n\ngo 1.24.0\n")
	writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
	writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\nharnesses = [\"claude\", \"antigravity\"]\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n\n[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n")
	if c, o, e := runCLI(t, nil, "sync", repo, "--json"); c != 0 {
		t.Fatalf("sync fixture repo failed (%d): %s %s", c, o, e)
	}
	writeFixtureFile(t, repo, "pkg/calc/base.go", "package calc\n\nfunc Base(x int) int { return x + 1 }\n")
	initGitFixture(t, repo, "main")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "init")

	// Configure user tier_map with both claude and antigravity.
	code, _, errOut := runCLI(t, nil, "user-config", "init", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config init: %s", errOut)
	}
	for _, args := range [][]string{
		{"user-config", "set-tier", "--harness", "claude", "--tier", "flagship", "--model", "c-flagship", "--home", home, "--json"},
		{"user-config", "set-tier", "--harness", "claude", "--tier", "standard", "--model", "c-standard", "--home", home, "--json"},
		{"user-config", "set-tier", "--harness", "antigravity", "--tier", "flagship", "--model", "ag-flagship", "--home", home, "--json"},
	} {
		if c, o, e := runCLI(t, nil, args...); c != 0 {
			t.Fatalf("set-tier %v failed (%d): %s %s", args, c, o, e)
		}
	}

	// 1. compact-reminder --format claude (without --harness) filters tier_map to claude only.
	code, crOut, crErr := runCLI(t, nil,
		"hooks", "compact-reminder",
		"--repo", repo,
		"--format", "claude",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("compact-reminder --format claude failed (%d): out=%s err=%s", code, crOut, crErr)
	}
	if !strings.Contains(crOut, "c-flagship") || strings.Contains(crOut, "ag-flagship") {
		t.Errorf("expected --format claude to filter tier_map to claude only:\n%s", crOut)
	}

	// 2. skills match --preset arena human stdout surfaces inline tier_map models, min floor, and Coordinator Action.
	code, humanPreset, errOut := runCLI(t, nil,
		"skills", "match",
		"--preset", "arena",
		"--harness", "claude",
		"--repo", repo,
		"--cache-dir", cacheDir,
		"--home", home,
	)
	if code != 0 && code != cli.ExitCodePauseRequired {
		t.Fatalf("skills match --preset arena human failed (%d): out=%s err=%s", code, humanPreset, errOut)
	}
	for _, want := range []string{
		"Coordinator Action:",
		"pause and verify",
		"models: claude=c-flagship",
		"min ",
	} {
		if !strings.Contains(humanPreset, want) {
			t.Errorf("skills match human stdout missing %q:\n%s", want, humanPreset)
		}
	}

	// 3. skills match --from-diff wires SimplifySensitive when diff introduces a simplification candidate.
	runGitFixture(t, repo, "checkout", "-b", "feat/simplify-diff")
	// Add a trivially redundant / unused private helper so simplify.Analyze detects candidates.
	writeFixtureFile(t, repo, "pkg/calc/extra.go", "package calc\n\nfunc unusedHelper(a int) int {\n\tif a > 0 {\n\t\treturn trueVal(a)\n\t}\n\treturn 0\n}\n\nfunc trueVal(a int) int {\n\treturn a + 1\n}\n")
	runGitFixture(t, repo, "add", "pkg/calc/extra.go")
	runGitFixture(t, repo, "commit", "-m", "feat: add extra helper")

	code, diffJSON, diffErr := runCLI(t, nil,
		"skills", "match",
		"--from-diff",
		"--base", "main",
		"--harness", "claude",
		"--repo", repo,
		"--cache-dir", cacheDir,
		"--home", home,
		"--json",
	)
	if code != 0 && code != cli.ExitCodePauseRequired {
		t.Fatalf("skills match --from-diff failed (%d): out=%s err=%s", code, diffJSON, diffErr)
	}
	if !strings.Contains(diffJSON, `"domain": "refactoring"`) {
		t.Errorf("expected skills match --from-diff to wire SimplifySensitive and include refactoring domain:\n%s", diffJSON)
	}
	// R4-F5: augmentDiffRoutingWithSimplify must not emit duplicate domains (e.g. duplicate specialist-author).
	var diffPayload struct {
		Domains []struct {
			Domain string `json:"domain"`
		} `json:"domains"`
		TailorRequiredDomains []struct {
			Domain string `json:"domain"`
		} `json:"tailor_required_domains"`
	}
	if err := json.Unmarshal([]byte(diffJSON), &diffPayload); err != nil {
		t.Fatalf("unmarshal skills match --from-diff json: %v\n%s", err, diffJSON)
	}
	seenDiffDom := make(map[string]bool, len(diffPayload.Domains))
	for _, d := range diffPayload.Domains {
		if seenDiffDom[d.Domain] {
			t.Errorf("R4-F5: duplicate domain %q in skills match --from-diff output:\n%s", d.Domain, diffJSON)
		}
		seenDiffDom[d.Domain] = true
	}
	seenTailorDom := make(map[string]bool, len(diffPayload.TailorRequiredDomains))
	for _, td := range diffPayload.TailorRequiredDomains {
		if seenTailorDom[td.Domain] {
			t.Errorf("R4-F5: duplicate tailor_required_domain %q in skills match --from-diff output:\n%s", td.Domain, diffJSON)
		}
		seenTailorDom[td.Domain] = true
	}

	// R4-F11: optional tier_map hint in skills match human output uses valid flag syntax when tier_map is absent.
	emptyHome := t.TempDir()
	code, hintOut, hintErr := runCLI(t, nil, "skills", "match", "--preset", "arena", "--harness", "claude", "--repo", repo, "--cache-dir", cacheDir, "--home", emptyHome)
	if code != 0 && code != cli.ExitCodePauseRequired {
		t.Fatalf("skills match --preset arena without tier_map failed (%d): out=%s err=%s", code, hintOut, hintErr)
	}
	if !strings.Contains(hintOut, "stewardkit user-config set-tier --harness <id> --tier <tier> --model <model>") {
		t.Errorf("R4-F11: expected valid set-tier flag syntax in skills match hint:\n%s", hintOut)
	}

	// 4. sweep-stamp --fallback-reason under strict profile with configured tier_map.
	code, spOut, spErr := runCLI(t, nil, "sweep-prep", repo, "--home", home, "--no-skills", "--json")
	if code != 0 {
		t.Fatalf("sweep-prep failed (%d): out=%s err=%s", code, spOut, spErr)
	}
	// Without --fallback-reason -> fails closed under strict + tier_map.
	code, badStampOut, _ := runCLI(t, nil,
		"sweep-stamp", "--repo", repo, "--home", home,
		"--pass", "code-review",
		"--agent-id", "reviewer-1",
		"--loaded-skill", "tailored-code-review",
		"--model-tier", "fallback",
		"--effort", "high",
		"--findings", "0",
		"--json",
	)
	if code != 1 || !strings.Contains(badStampOut, "--fallback-reason") {
		t.Errorf("expected --model-tier fallback without --fallback-reason to fail closed, got code=%d out=%s", code, badStampOut)
	}
	// With --fallback-reason -> succeeds and persists fallback_reason in the receipt file.
	code, okStampOut, okStampErr := runCLI(t, nil,
		"sweep-stamp", "--repo", repo, "--home", home,
		"--pass", "code-review",
		"--agent-id", "reviewer-1",
		"--loaded-skill", "tailored-code-review",
		"--model-tier", "fallback",
		"--effort", "high",
		"--fallback-reason", "flagship quota exhausted",
		"--findings", "0",
		"--json",
	)
	if code != 0 || !strings.Contains(okStampOut, `"ok": true`) {
		t.Fatalf("expected --model-tier fallback with --fallback-reason to pass, got code=%d out=%s err=%s", code, okStampOut, okStampErr)
	}
	var stampPayload struct {
		ReceiptPath string `json:"receipt_path"`
	}
	if err := json.Unmarshal([]byte(okStampOut), &stampPayload); err != nil {
		t.Fatalf("unmarshal sweep-stamp JSON: %v", err)
	}
	receiptBytes, err := os.ReadFile(stampPayload.ReceiptPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", stampPayload.ReceiptPath, err)
	}
	if !strings.Contains(string(receiptBytes), `"fallback_reason":"flagship quota exhausted"`) {
		t.Errorf("expected receipt JSON to persist fallback_reason, got:\n%s", string(receiptBytes))
	}

	t.Run("config_redacts_tier_map_and_skills_match_escalation_flags", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()

		// Seed a git repo with a changed Go file.
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.email", "test@example.com")
		runGit("config", "user.name", "Test User")
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", ".")
		runGit("commit", "-m", "initial")

		// B8: Put a secret-shaped token in local .stewardkit.local.toml specialists.tier_map and verify both text and JSON `stewardkit config` redact it.
		secretToken := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
		localTOML := "[stewardkit.specialists.tier_map.claude]\nflagship = [\"" + secretToken + "\"]\n"
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
			t.Fatal(err)
		}
		code, cfgText, cfgErr := runCLI(t, nil, "config", repo, "--home", home)
		if code != 0 {
			t.Fatalf("config text failed (%d): out=%s err=%s", code, cfgText, cfgErr)
		}
		if strings.Contains(cfgText, secretToken) {
			t.Errorf("B8: stewardkit config text leaked unredacted secret in specialists.tier_map:\n%s", cfgText)
		}
		code, cfgJSON, cfgErr := runCLI(t, nil, "config", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("config --json failed (%d): out=%s err=%s", code, cfgJSON, cfgErr)
		}
		if strings.Contains(cfgJSON, secretToken) {
			t.Errorf("B8: stewardkit config --json leaked unredacted secret in specialists.tier_map:\n%s", cfgJSON)
		}

		// B9: Mutate app.go and run `skills match --from-diff` with escalation flags.
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Hello() string { return \"hi\" }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cacheDir := t.TempDir()
		code, matchJSON, matchErr := runCLI(t, nil,
			"skills", "match", "--from-diff",
			"--repo", repo,
			"--home", home,
			"--cache-dir", cacheDir,
			"--prev-sha", "abc1234",
			"--round", "3",
			"--same-spot-conflict",
			"--kept-security-findings",
			"--json",
		)
		if code != 0 && code != cli.ExitCodePauseRequired {
			t.Fatalf("skills match --from-diff failed (%d): out=%s err=%s", code, matchJSON, matchErr)
		}
		var payload struct {
			CoordinatorRecommendation *struct {
				Phase  string `json:"phase"`
				Tier   string `json:"tier"`
				Effort string `json:"effort"`
				Reason string `json:"reason"`
			} `json:"coordinator_recommendation"`
			Domains []struct {
				Domain string `json:"domain"`
			} `json:"domains"`
		}
		if err := json.Unmarshal([]byte(matchJSON), &payload); err != nil {
			t.Fatalf("unmarshal skills match json: %v\n%s", err, matchJSON)
		}
		if payload.CoordinatorRecommendation == nil || payload.CoordinatorRecommendation.Phase != "escalated" {
			t.Fatalf("B9: expected escalated coordinator_recommendation, got %+v", payload.CoordinatorRecommendation)
		}
		for _, wantSub := range []string{"same-spot conflict", "Round 3+", "security"} {
			if !strings.Contains(payload.CoordinatorRecommendation.Reason, wantSub) {
				t.Errorf("B9: coordinator reason %q missing %q", payload.CoordinatorRecommendation.Reason, wantSub)
			}
		}
		hasDebugger := false
		for _, d := range payload.Domains {
			if d.Domain == "debugger" {
				hasDebugger = true
				break
			}
		}
		if !hasDebugger {
			t.Errorf("B9: expected debugger domain auto-routed with --prev-sha/--round 3, got %+v", payload.Domains)
		}

		// Escalation flags without --from-diff or with negative --round must fail closed.
		code, _, _ = runCLI(t, nil, "skills", "match", "backend", "--repo", repo, "--home", home, "--round", "2", "--json")
		if code == 0 {
			t.Errorf("B9: expected --round without --from-diff to fail closed")
		}
		code, _, _ = runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home, "--round", "-1", "--json")
		if code == 0 {
			t.Errorf("B9: expected --round -1 to fail closed")
		}
	})
}

func TestSkillsMatchCoordinatorModelRoutingModesAndFindingsEscalationCLI(t *testing.T) {
	// F1: coordinator_model_routing = "advisory" | "auto" | "off" on skills match --preset and --from-diff.
	t.Run("f1_coordinator_model_routing_modes", func(t *testing.T) {
		for _, tc := range []struct {
			mode           string
			wantActionSub  string
			omitActionLine bool
		}{
			{mode: "advisory", wantActionSub: "pause and verify"},
			{mode: "auto", wantActionSub: "switch model/effort losslessly where natively supported"},
			{mode: "off", omitActionLine: true},
		} {
			t.Run(tc.mode, func(t *testing.T) {
				repo := t.TempDir()
				home := t.TempDir()
				cacheDir := t.TempDir()

				writeFixtureFile(t, repo, "go.mod", "module example.com/coordmode\n\ngo 1.24.0\n")
				writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
				writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\nharnesses = [\"claude\"]\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n\n[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n\n[stewardkit.specialists]\ncoordinator_model_routing = \""+tc.mode+"\"\n")
				writeFixtureFile(t, repo, "app.go", "package app\n")
				initGitFixture(t, repo, "main")
				runGitFixture(t, repo, "add", "-A")
				runGitFixture(t, repo, "commit", "-m", "init")
				runGitFixture(t, repo, "checkout", "-b", "feat/coord-mode")
				writeFixtureFile(t, repo, "app.go", "package app\nfunc Hi() string { return \"hi\" }\n")
				runGitFixture(t, repo, "add", "app.go")
				runGitFixture(t, repo, "commit", "-m", "feat: hi")

				// 1. --preset human + JSON
				code, presetHuman, presetErr := runCLI(t, nil, "skills", "match", "--preset", "arena", "--repo", repo, "--cache-dir", cacheDir, "--home", home)
				if code != 0 && code != cli.ExitCodePauseRequired {
					t.Fatalf("preset human (%s) failed (%d): out=%s err=%s", tc.mode, code, presetHuman, presetErr)
				}
				if tc.omitActionLine {
					if strings.Contains(presetHuman, "ACTION") || strings.Contains(presetHuman, "Coordinator Action:") {
						t.Errorf("F1 (%s) preset human should omit ACTION coordinator row:\n%s", tc.mode, presetHuman)
					}
				} else if !strings.Contains(presetHuman, tc.wantActionSub) {
					t.Errorf("F1 (%s) preset human missing %q:\n%s", tc.mode, tc.wantActionSub, presetHuman)
				}

				code, presetJSON, presetJErr := runCLI(t, nil, "skills", "match", "--preset", "arena", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json")
				if code != 0 && code != cli.ExitCodePauseRequired {
					t.Fatalf("preset json (%s) failed (%d): out=%s err=%s", tc.mode, code, presetJSON, presetJErr)
				}
				if !strings.Contains(presetJSON, `"coordinator_model_routing": "`+tc.mode+`"`) {
					t.Errorf("F1 (%s) preset JSON missing coordinator_model_routing:\n%s", tc.mode, presetJSON)
				}

				// 2. --from-diff human + JSON
				code, diffHuman, diffErr := runCLI(t, nil, "skills", "match", "--from-diff", "--base", "main", "--repo", repo, "--cache-dir", cacheDir, "--home", home)
				if code != 0 && code != cli.ExitCodePauseRequired {
					t.Fatalf("from-diff human (%s) failed (%d): out=%s err=%s", tc.mode, code, diffHuman, diffErr)
				}
				if tc.omitActionLine {
					if strings.Contains(diffHuman, "ACTION") || strings.Contains(diffHuman, "Coordinator Action:") {
						t.Errorf("F1 (%s) from-diff human should omit ACTION coordinator row:\n%s", tc.mode, diffHuman)
					}
				} else if !strings.Contains(diffHuman, tc.wantActionSub) {
					t.Errorf("F1 (%s) from-diff human missing %q:\n%s", tc.mode, tc.wantActionSub, diffHuman)
				}

				code, diffJSON, diffJErr := runCLI(t, nil, "skills", "match", "--from-diff", "--base", "main", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json")
				if code != 0 && code != cli.ExitCodePauseRequired {
					t.Fatalf("from-diff json (%s) failed (%d): out=%s err=%s", tc.mode, code, diffJSON, diffJErr)
				}
				if !strings.Contains(diffJSON, `"coordinator_model_routing": "`+tc.mode+`"`) {
					t.Errorf("F1 (%s) from-diff JSON missing coordinator_model_routing:\n%s", tc.mode, diffJSON)
				}
			})
		}
	})

	// F5: skills match --from-diff --prev-sha <sha> queries docs/findings.md and escalates under standard profile.
	t.Run("f5_from_diff_queries_open_findings_for_escalation", func(t *testing.T) {
		repo := t.TempDir()
		home := t.TempDir()
		cacheDir := t.TempDir()

		writeFixtureFile(t, repo, "go.mod", "module example.com/f5demo\n\ngo 1.24.0\n")
		writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
		writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\nharnesses = [\"claude\"]\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n\n[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n")
		writeFixtureFile(t, repo, "app.go", "package app\n")
		initGitFixture(t, repo, "main")
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "init")

		runGitFixture(t, repo, "checkout", "-b", "feat/f5-findings")
		writeFixtureFile(t, repo, "app.go", "package app\nfunc Run() int { return 1 }\n")
		runGitFixture(t, repo, "add", "app.go")
		runGitFixture(t, repo, "commit", "-m", "feat: run")

		// Seed docs/findings.md with an open finding in the canonical ledger table format.
		findingsMD := "# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `F-1` | Keep | Bar #1 | Open | Off-by-one in app.go |\n"
		writeFixtureFile(t, repo, "docs/findings.md", findingsMD)

		code, matchJSON, matchErr := runCLI(t, nil,
			"skills", "match",
			"--from-diff",
			"--base", "main",
			"--prev-sha", "abc1234",
			"--repo", repo,
			"--cache-dir", cacheDir,
			"--home", home,
			"--json",
		)
		if code != 0 && code != cli.ExitCodePauseRequired {
			t.Fatalf("F5 skills match --from-diff failed (%d): out=%s err=%s", code, matchJSON, matchErr)
		}
		var payload struct {
			CoordinatorRecommendation *struct {
				Phase  string `json:"phase"`
				Tier   string `json:"tier"`
				Effort string `json:"effort"`
				Reason string `json:"reason"`
			} `json:"coordinator_recommendation"`
		}
		if err := json.Unmarshal([]byte(matchJSON), &payload); err != nil {
			t.Fatalf("F5 unmarshal JSON: %v\n%s", err, matchJSON)
		}
		if payload.CoordinatorRecommendation == nil || payload.CoordinatorRecommendation.Phase != "escalated" {
			t.Fatalf("F5: expected escalated coordinator_recommendation from open findings in docs/findings.md, got %+v", payload.CoordinatorRecommendation)
		}

		// Also verify security finding in docs/findings.md sets KeptSecurityFindings automatically even without --prev-sha.
		secFindingsMD := "# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `SEC-1` | Keep | Bar #3 (High) | Open | Missing root confinement |\n"
		writeFixtureFile(t, repo, "docs/findings.md", secFindingsMD)

		code, secJSON, secErr := runCLI(t, nil,
			"skills", "match",
			"--from-diff",
			"--base", "main",
			"--repo", repo,
			"--cache-dir", cacheDir,
			"--home", home,
			"--json",
		)
		if code != 0 && code != cli.ExitCodePauseRequired {
			t.Fatalf("F5 security skills match --from-diff failed (%d): out=%s err=%s", code, secJSON, secErr)
		}
		var secPayload struct {
			CoordinatorRecommendation *struct {
				Phase  string `json:"phase"`
				Reason string `json:"reason"`
			} `json:"coordinator_recommendation"`
		}
		if err := json.Unmarshal([]byte(secJSON), &secPayload); err != nil {
			t.Fatalf("F5 security unmarshal JSON: %v\n%s", err, secJSON)
		}
		if secPayload.CoordinatorRecommendation == nil || secPayload.CoordinatorRecommendation.Phase != "escalated" || !strings.Contains(secPayload.CoordinatorRecommendation.Reason, "security") {
			t.Fatalf("F5: expected security-escalated coordinator_recommendation from open security finding, got %+v", secPayload.CoordinatorRecommendation)
		}
	})

	// CR-2: skills match --from-diff skips findings lookup when ModeExcluded, docs.findings = "", or Global state_mode = "chat".
	t.Run("cr2_from_diff_skips_findings_on_excluded_and_disabled_ledger", func(t *testing.T) {
		t.Run("mode_excluded_fails_closed_without_probing_findings", func(t *testing.T) {
			repo := t.TempDir()
			home := t.TempDir()
			cacheDir := t.TempDir()

			// Intentionally NOT a git repo and has a symlink/corrupt docs/findings.md;
			// ModeExcluded must fail closed cleanly before spawning git or reading findings.
			writeFixtureFile(t, repo, "docs/findings.md", "# Findings\n| `SEC-1` | Keep | Bar #3 | Open | Secret |\n")
			ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("UserConfigPath: %v", err)
			}
			if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
				t.Fatal(err)
			}
			userTOML := "[stewardkit.projectless]\nexclude_paths = [" + mustJSONString(t, repo) + "]\n"
			if err := os.WriteFile(ucPath, []byte(userTOML), 0o600); err != nil {
				t.Fatal(err)
			}

			code, out, _ := runCLI(t, nil,
				"skills", "match",
				"--from-diff",
				"--base", "main",
				"--repo", repo,
				"--cache-dir", cacheDir,
				"--home", home,
				"--json",
			)
			if code != 1 || !strings.Contains(out, `"ok": false`) || !strings.Contains(strings.ToLower(out), "excluded") {
				t.Fatalf("expected fail-closed excluded error, got code=%d out=%s", code, out)
			}
		})

		t.Run("project_empty_docs_findings_skips_ledger", func(t *testing.T) {
			repo := t.TempDir()
			home := t.TempDir()
			cacheDir := t.TempDir()

			writeFixtureFile(t, repo, "go.mod", "module example.com/cr2proj\n\ngo 1.24.0\n")
			writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
			writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\nharnesses = [\"claude\"]\n\n[stewardkit.docs]\nfindings = \"\"\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n\n[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n")
			writeFixtureFile(t, repo, "app.go", "package app\n")
			initGitFixture(t, repo, "main")
			runGitFixture(t, repo, "add", "-A")
			runGitFixture(t, repo, "commit", "-m", "init")

			runGitFixture(t, repo, "checkout", "-b", "feat/cr2-empty-findings")
			writeFixtureFile(t, repo, "app.go", "package app\nfunc Run() int { return 1 }\n")
			runGitFixture(t, repo, "add", "app.go")
			runGitFixture(t, repo, "commit", "-m", "feat: run")

			// Seed docs/findings.md with an open security finding; because docs.findings = "", it must be ignored.
			secFindingsMD := "# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n" +
				"| ID | Triage | Bar | Status | Summary |\n" +
				"| --- | --- | --- | --- | --- |\n" +
				"| `SEC-1` | Keep | Bar #3 (High) | Open | Missing root confinement |\n"
			writeFixtureFile(t, repo, "docs/findings.md", secFindingsMD)

			code, matchJSON, matchErr := runCLI(t, nil,
				"skills", "match",
				"--from-diff",
				"--base", "main",
				"--prev-sha", "abc1234",
				"--repo", repo,
				"--cache-dir", cacheDir,
				"--home", home,
				"--json",
			)
			if code != 0 && code != cli.ExitCodePauseRequired {
				t.Fatalf("CR-2 empty docs.findings skills match failed (%d): out=%s err=%s", code, matchJSON, matchErr)
			}
			var payload struct {
				CoordinatorRecommendation *struct {
					Phase  string `json:"phase"`
					Reason string `json:"reason"`
				} `json:"coordinator_recommendation"`
			}
			if err := json.Unmarshal([]byte(matchJSON), &payload); err != nil {
				t.Fatalf("CR-2 unmarshal JSON: %v\n%s", err, matchJSON)
			}
			if payload.CoordinatorRecommendation == nil || payload.CoordinatorRecommendation.Phase == "escalated" {
				t.Fatalf("CR-2: expected non-escalated coordinator_recommendation when docs.findings=\"\", got %+v", payload.CoordinatorRecommendation)
			}
		})

		t.Run("global_chat_state_mode_skips_ledger", func(t *testing.T) {
			repo := t.TempDir()
			home := t.TempDir()
			cacheDir := t.TempDir()

			writeFixtureFile(t, repo, "go.mod", "module example.com/cr2global\n\ngo 1.24.0\n")
			writeFixtureFile(t, repo, "app.go", "package app\n")
			initGitFixture(t, repo, "main")
			runGitFixture(t, repo, "add", "-A")
			runGitFixture(t, repo, "commit", "-m", "init")

			runGitFixture(t, repo, "checkout", "-b", "feat/cr2-global-chat")
			writeFixtureFile(t, repo, "app.go", "package app\nfunc Run() int { return 1 }\n")
			runGitFixture(t, repo, "add", "app.go")
			runGitFixture(t, repo, "commit", "-m", "feat: run")

			// Seed a repo-local docs/findings.md; Global Mode with state_mode = "chat" must not read it.
			secFindingsMD := "# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n" +
				"| ID | Triage | Bar | Status | Summary |\n" +
				"| --- | --- | --- | --- | --- |\n" +
				"| `SEC-1` | Keep | Bar #3 (High) | Open | Missing root confinement |\n"
			writeFixtureFile(t, repo, "docs/findings.md", secFindingsMD)

			code, matchJSON, matchErr := runCLI(t, nil,
				"skills", "match",
				"--from-diff",
				"--base", "main",
				"--prev-sha", "abc1234",
				"--repo", repo,
				"--cache-dir", cacheDir,
				"--home", home,
				"--json",
			)
			if code != 0 && code != cli.ExitCodePauseRequired {
				t.Fatalf("CR-2 global chat skills match failed (%d): out=%s err=%s", code, matchJSON, matchErr)
			}
			var payload struct {
				CoordinatorRecommendation *struct {
					Phase  string `json:"phase"`
					Reason string `json:"reason"`
				} `json:"coordinator_recommendation"`
			}
			if err := json.Unmarshal([]byte(matchJSON), &payload); err != nil {
				t.Fatalf("CR-2 global unmarshal JSON: %v\n%s", err, matchJSON)
			}
			if payload.CoordinatorRecommendation == nil || payload.CoordinatorRecommendation.Phase == "escalated" {
				t.Fatalf("CR-2: expected non-escalated coordinator_recommendation in Global state_mode=chat, got %+v", payload.CoordinatorRecommendation)
			}
		})
	})

	// I7-2: user_config_masked warning propagates across CLI surfaces and suppresses tier_map unconfigured hints.
	t.Run("i7_2_user_config_masked_propagates_and_suppresses_tier_map_hints", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("XDG_CONFIG_HOME temp-dir masking is POSIX-only")
		}
		home := t.TempDir()
		xdgTmp, err := os.MkdirTemp("", "stewardkit-cli-xdg-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(xdgTmp) })
		t.Setenv("XDG_CONFIG_HOME", xdgTmp)
		t.Setenv("HOME", home)

		repo := t.TempDir()
		cacheDir := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/i72demo\n\ngo 1.26.0\n")
		writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
		writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\nharnesses = [\"claude\"]\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n\n[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n")
		writeFixtureFile(t, repo, "app.go", "package app\n")
		initGitFixture(t, repo, "main")
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "init")
		runGitFixture(t, repo, "checkout", "-b", "feat/i7-2-masked")
		writeFixtureFile(t, repo, "app.go", "package app\nfunc Run() int { return 42 }\n")
		runGitFixture(t, repo, "add", "app.go")
		runGitFixture(t, repo, "commit", "-m", "feat: run")

		// 1. user-config show (JSON + table)
		code, out, errOut := runCLI(t, nil, "user-config", "show", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("user-config show --json failed (%d): out=%s err=%s", code, out, errOut)
		}
		if !strings.Contains(out, "user_config_masked") {
			t.Fatalf("user-config show --json missing user_config_masked:\n%s", out)
		}
		code, out, errOut = runCLI(t, nil, "user-config", "show", "--home", home)
		if code != 0 || !strings.Contains(out, "user_config_masked") {
			t.Fatalf("user-config show table missing user_config_masked (%d): out=%s err=%s", code, out, errOut)
		}

		// 2. doctor (valid shared config with localMissing && !userConfigLoaded)
		code, out, errOut = runCLI(t, nil, "doctor", repo, "--home", home, "--allow-missing-specialists", "--json")
		if !strings.Contains(out, "user_config_masked") {
			t.Fatalf("doctor (valid config) missing user_config_masked (%d): out=%s err=%s", code, out, errOut)
		}

		// 3. skills list / blueprints / blueprints --presets / match --from-diff / match --preset
		for _, args := range [][]string{
			{"skills", "list", repo, "--home", home, "--json"},
			{"skills", "blueprints", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json"},
			{"skills", "blueprints", "--presets", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json"},
			{"skills", "blueprints", "--presets", "--repo", repo, "--cache-dir", cacheDir, "--home", home},
		} {
			code, out, errOut = runCLI(t, nil, args...)
			if code != 0 {
				t.Fatalf("%v failed (%d): out=%s err=%s", args, code, out, errOut)
			}
			if strings.Count(out, "user_config_masked") != 1 {
				t.Fatalf("%v expected exactly 1 user_config_masked occurrence, got:\n%s", args, out)
			}
		}

		for _, args := range [][]string{
			{"skills", "match", "--from-diff", "--base", "main", "--repo", repo, "--cache-dir", cacheDir, "--home", home},
			{"skills", "match", "--preset", "arena", "--repo", repo, "--cache-dir", cacheDir, "--home", home},
		} {
			code, out, errOut = runCLI(t, nil, args...)
			if code != 0 && code != cli.ExitCodePauseRequired {
				t.Fatalf("%v failed (%d): out=%s err=%s", args, code, out, errOut)
			}
			if !strings.Contains(out, "user_config_masked") {
				t.Fatalf("%v missing user_config_masked:\n%s", args, out)
			}
			if strings.Contains(out, "optional: configure personal model mappings") {
				t.Fatalf("%v should suppress tier_map unconfigured hint when user_config_masked is present:\n%s", args, out)
			}
		}

		// 4. sweep-prep suppresses "specialists.tier_map is not configured" hint
		outMD := filepath.Join(t.TempDir(), "sweep.md")
		code, out, errOut = runCLI(t, nil, "sweep-prep", repo, "--base", "main", "--home", home, "--skip-checks", "--out", outMD, "--json")
		if code != 0 && code != cli.ExitCodePauseRequired {
			t.Fatalf("sweep-prep failed (%d): out=%s err=%s", code, out, errOut)
		}
		bundleBytes, err := os.ReadFile(outMD)
		if err != nil {
			t.Fatalf("read sweep bundle: %v", err)
		}
		bundle := string(bundleBytes)
		if !strings.Contains(bundle, "user_config_masked") {
			t.Fatalf("sweep-prep bundle missing user_config_masked:\n%s", bundle)
		}
		if strings.Contains(bundle, "specialists.tier_map` is not configured") {
			t.Fatalf("sweep-prep bundle should suppress tier_map unconfigured hint when user_config_masked is present")
		}

		// 5. doctor (broken shared config fallback)
		writeFixtureFile(t, repo, ".stewardkit.toml", "[stewardkit\nbroken = true\n")
		code, out, errOut = runCLI(t, nil, "doctor", repo, "--home", home, "--allow-missing-specialists", "--json")
		if !strings.Contains(out, "user_config_masked") {
			t.Fatalf("doctor (broken config fallback) missing user_config_masked (%d): out=%s err=%s", code, out, errOut)
		}
	})
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q): %v", s, err)
	}
	return string(b)
}
