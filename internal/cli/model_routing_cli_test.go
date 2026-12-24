package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	// 1. skills blueprints --json returns all 37 canonical blueprints.
	code, bpJSON, errOut := runCLI(t, nil, "skills", "blueprints", "--repo", repo, "--cache-dir", cacheDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills blueprints --json failed (%d): out=%s err=%s", code, bpJSON, errOut)
	}
	var bpResp struct {
		OK         bool `json:"ok"`
		Count      int  `json:"count"`
		Blueprints []struct {
			Domain string `json:"domain"`
			Kind   string `json:"kind"`
			Status string `json:"status"`
		} `json:"blueprints"`
	}
	if err := json.Unmarshal([]byte(bpJSON), &bpResp); err != nil {
		t.Fatalf("unmarshal skills blueprints: %v\n%s", err, bpJSON)
	}
	if !bpResp.OK || bpResp.Count != 37 || len(bpResp.Blueprints) != 37 {
		t.Errorf("skills blueprints count = %d (len=%d), want 37", bpResp.Count, len(bpResp.Blueprints))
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
