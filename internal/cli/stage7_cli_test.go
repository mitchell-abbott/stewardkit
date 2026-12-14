package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func TestStage7SubcommandsAndHelp(t *testing.T) {
	t.Parallel()

	// Missing subcommand errors must include the new `list` subcommand.
	code, _, errOut := runCLI(t, nil, "findings")
	if code != 2 || !strings.Contains(errOut, "available: record, drop, complete, archive, list") {
		t.Errorf("findings without subcommand: code=%d stderr=%q", code, errOut)
	}

	code, _, errOut = runCLI(t, nil, "nits")
	if code != 2 || !strings.Contains(errOut, "available: add, archive, sync-github, list") {
		t.Errorf("nits without subcommand: code=%d stderr=%q", code, errOut)
	}

	for _, args := range [][]string{
		{"findings", "list", "--help"},
		{"nits", "list", "--help"},
	} {
		code, out, errOut := runCLI(t, nil, args...)
		if code != 0 || strings.TrimSpace(out) == "" {
			t.Errorf("%v failed: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
}

func TestStage7FindingsListProjectCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)

	// 1. Project single-file mode: open, closed, dropped (valid + missing reason), follow-ups exceeding threshold.
	repo := filepath.Join(makeTempDirResolved(t), "findings_single_repo")
	setupProjectGitRepo(t, repo)

	// Lower max_followups_before_checkin = 1 so 2 open follow-ups trigger followup_checkin_required.
	cfgPath := filepath.Join(repo, config.ConfigFilename)
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	cfgLines := strings.Split(string(cfgBytes), "\n")
	replaced := false
	for i, line := range cfgLines {
		if strings.HasPrefix(strings.TrimSpace(line), "max_followups_before_checkin") {
			cfgLines[i] = "max_followups_before_checkin = 1"
			replaced = true
		}
	}
	if !replaced {
		for i, line := range cfgLines {
			if strings.TrimSpace(line) == "[stewardkit.hygiene]" {
				cfgLines[i] = line + "\nmax_followups_before_checkin = 1"
				replaced = true
				break
			}
		}
	}
	if !replaced {
		cfgLines = append(cfgLines, "", "[stewardkit.hygiene]", "max_followups_before_checkin = 1")
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Join(cfgLines, "\n")), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ledgerContent := strings.Join([]string{
		"# Findings",
		"",
		"## Current Branch",
		"",
		"| Branch | Status |",
		"| --- | --- |",
		"| `feat/stage5-parity` | In Progress |",
		"",
		"## Active Branch: `feat/stage5-parity`",
		"",
		"| ID | Triage | Bar | Status | Summary |",
		"| --- | --- | --- | --- | --- |",
		"| F-OPEN | Keep | Bug | Open | Null pointer on \x1b[31mempty\x1b[0m input |",
		"| F-CLOSED | Keep | Safety | Closed | Fixed symlink escape |",
		"| F-DROP-OK | Dropped | Style | Dropped | Reason: out of bar style nit |",
		"| F-DROP-BAD | Dropped | Style | Dropped | Dropped: |",
		"| F-FU-1 | Follow-up | Bug | Open | Deferred follow-up one |",
		"| F-FU-2 | Keep | Bug | Follow-up | Deferred follow-up two |",
		"",
	}, "\n")
	writeFixtureFile(t, repo, "docs/findings.md", ledgerContent)

	// JSON output: all items + exact 17-key schema.
	code, out, errOut := runCLI(t, nil, "findings", "list", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("findings list --json failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	wantKeys := []string{
		"ok", "mode", "state_mode", "storage_mode", "file", "branch", "exists",
		"status_filter", "total_count", "open_count", "closed_count", "dropped_count",
		"open_followup_count", "max_followups_before_checkin", "followup_checkin_required",
		"missing_drop_reasons", "items",
	}
	for _, k := range wantKeys {
		if _, exists := payload[k]; !exists {
			t.Errorf("findings list --json missing key %q (payload=%v)", k, payload)
		}
	}
	if payload["ok"] != true || payload["mode"] != "project" || payload["storage_mode"] != "single_file" || payload["exists"] != true {
		t.Errorf("unexpected metadata: %v", payload)
	}
	if payload["total_count"] != float64(6) ||
		payload["open_count"] != float64(1) ||
		payload["closed_count"] != float64(1) ||
		payload["dropped_count"] != float64(2) ||
		payload["open_followup_count"] != float64(2) ||
		payload["max_followups_before_checkin"] != float64(1) ||
		payload["followup_checkin_required"] != true {
		t.Errorf("unexpected counts/gates: %v", payload)
	}
	missingReasons, ok := payload["missing_drop_reasons"].([]any)
	if !ok || len(missingReasons) != 1 || missingReasons[0] != "F-DROP-BAD" {
		t.Errorf("missing_drop_reasons = %v, want [F-DROP-BAD]", payload["missing_drop_reasons"])
	}
	items, ok := payload["items"].([]any)
	if !ok || len(items) != 6 {
		t.Errorf("items len = %d, want 6", len(items))
	}

	// Status filter verification (counts remain across all rows; items filtered).
	filterWant := map[string]int{
		"open":     1,
		"closed":   1,
		"dropped":  2,
		"followup": 2,
	}
	for filter, wantLen := range filterWant {
		code, fOut, fErr := runCLI(t, nil, "findings", "list", repo, "--status", filter, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("findings list --status %s failed: code=%d out=%s err=%s", filter, code, fOut, fErr)
		}
		var fp map[string]any
		if err := json.Unmarshal([]byte(fOut), &fp); err != nil {
			t.Fatalf("invalid JSON for filter %s: %v", filter, err)
		}
		if fp["status_filter"] != filter || fp["total_count"] != float64(6) {
			t.Errorf("filter %s metadata mismatch: %v", filter, fp)
		}
		gotItems := fp["items"].([]any)
		if len(gotItems) != wantLen {
			t.Errorf("filter %s returned %d items, want %d", filter, len(gotItems), wantLen)
		}
	}

	// Human output: summary, WARN rows, item rows, and ANSI sanitization.
	code, humanOut, errOut := runCLI(t, nil, "findings", "list", repo, "--home", home)
	if code != 0 {
		t.Fatalf("findings list human failed: code=%d out=%s err=%s", code, humanOut, errOut)
	}
	for _, wantSubstr := range []string{
		"findings_list",
		"total=6 open=1 closed=1 dropped=2 followup=2",
		"WARN",
		"followup_checkin",
		"missing_drop_reasons",
		"F-DROP-BAD",
		"F-OPEN",
		"Null pointer on empty input",
	} {
		if !strings.Contains(humanOut, wantSubstr) {
			t.Errorf("human output missing %q:\n%s", wantSubstr, humanOut)
		}
	}
	if strings.Contains(humanOut, "\x1b[") {
		t.Errorf("human output leaked raw ANSI escape sequence:\n%q", humanOut)
	}

	// 2. Project per-branch directory mode (`docs.findings = "docs/findings"`).
	dirRepo := filepath.Join(makeTempDirResolved(t), "findings_dir_repo")
	setupProjectGitRepo(t, dirRepo)
	dirCfgPath := filepath.Join(dirRepo, config.ConfigFilename)
	dirCfgBytes, err := os.ReadFile(dirCfgPath)
	if err != nil {
		t.Fatalf("read dir config: %v", err)
	}
	dirCfgText := strings.Replace(string(dirCfgBytes), `findings = "docs/findings.md"`, `findings = "docs/findings"`, 1)
	if err := os.WriteFile(dirCfgPath, []byte(dirCfgText), 0o644); err != nil {
		t.Fatalf("write dir config: %v", err)
	}

	code, recOut, recErr := runCLI(t, nil,
		"findings", "record", dirRepo,
		"--branch", "feat/dir-branch",
		"--id", "D-1",
		"--status", "Open",
		"--summary", "Dir-mode finding",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("dir-mode findings record failed: code=%d out=%s err=%s", code, recOut, recErr)
	}

	code, dirOut, dirErr := runCLI(t, nil,
		"findings", "list", dirRepo,
		"--branch", "feat/dir-branch",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("dir-mode findings list failed: code=%d out=%s err=%s", code, dirOut, dirErr)
	}
	var dirPayload map[string]any
	if err := json.Unmarshal([]byte(dirOut), &dirPayload); err != nil {
		t.Fatalf("invalid dir-mode JSON: %v", err)
	}
	if dirPayload["storage_mode"] != "per_branch_dir" ||
		dirPayload["file"] != "docs/findings/feat-dir-branch.md" ||
		dirPayload["exists"] != true ||
		dirPayload["open_count"] != float64(1) {
		t.Errorf("unexpected dir-mode payload: %v", dirPayload)
	}

	// Nonexistent branch file in per-branch dir mode returns exists=false cleanly.
	code, missOut, missErr := runCLI(t, nil,
		"findings", "list", dirRepo,
		"--branch", "feat/no-file-yet",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("dir-mode missing branch list failed: code=%d out=%s err=%s", code, missOut, missErr)
	}
	var missPayload map[string]any
	if err := json.Unmarshal([]byte(missOut), &missPayload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if missPayload["exists"] != false || missPayload["total_count"] != float64(0) {
		t.Errorf("expected exists=false total_count=0, got %v", missPayload)
	}

	// 3. Project disabled findings ledger (`docs.findings = ""`).
	disabledRepo := filepath.Join(makeTempDirResolved(t), "findings_disabled_repo")
	setupProjectGitRepo(t, disabledRepo)
	disCfgPath := filepath.Join(disabledRepo, config.ConfigFilename)
	disCfgBytes, err := os.ReadFile(disCfgPath)
	if err != nil {
		t.Fatalf("read disabled config: %v", err)
	}
	disCfgText := strings.Replace(string(disCfgBytes), `findings = "docs/findings.md"`, `findings = ""`, 1)
	if err := os.WriteFile(disCfgPath, []byte(disCfgText), 0o644); err != nil {
		t.Fatalf("write disabled config: %v", err)
	}

	code, disHuman, disErr := runCLI(t, nil, "findings", "list", disabledRepo, "--home", home)
	if code != 0 || !strings.Contains(disHuman, "findings ledger disabled") {
		t.Errorf("disabled ledger human failed: code=%d out=%q err=%q", code, disHuman, disErr)
	}
}

func TestStage7FindingsListGlobalExcludedAndErrorsCLI(t *testing.T) {
	t.Parallel()

	// 1. Global chat mode (no user config -> default state_mode = "chat").
	chatHome := makeTempDirResolved(t)
	globalDir := makeTempDirResolved(t)

	code, chatJSON, errOut := runCLI(t, nil, "findings", "list", globalDir, "--home", chatHome, "--json")
	if code != 0 {
		t.Fatalf("global chat findings list --json failed: code=%d out=%s err=%s", code, chatJSON, errOut)
	}
	var chatPayload map[string]any
	if err := json.Unmarshal([]byte(chatJSON), &chatPayload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if chatPayload["ok"] != true ||
		chatPayload["mode"] != "global" ||
		chatPayload["state_mode"] != "chat" ||
		chatPayload["storage_mode"] != "chat" ||
		chatPayload["exists"] != false {
		t.Errorf("unexpected global chat payload: %v", chatPayload)
	}

	code, chatHuman, errOut := runCLI(t, nil, "findings", "list", globalDir, "--home", chatHome)
	if code != 0 || !strings.Contains(chatHuman, "global chat mode") {
		t.Errorf("global chat human failed: code=%d out=%q err=%q", code, chatHuman, errOut)
	}

	// 2. Global external mode + Excluded mode.
	extHome := makeTempDirResolved(t)
	excludedDir := filepath.Join(makeTempDirResolved(t), "excluded_proj")
	if err := os.MkdirAll(excludedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	code, initOut, initErr := runCLI(t, nil,
		"user-config", "init",
		"--home", extHome,
		"--state-mode", "external",
		"--exclude-path", excludedDir,
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init failed: code=%d out=%s err=%s", code, initOut, initErr)
	}

	// Before any external finding is recorded: exists=false.
	code, preExtJSON, errOut := runCLI(t, nil, "findings", "list", globalDir, "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("global external pre-record list failed: code=%d out=%s err=%s", code, preExtJSON, errOut)
	}
	var preExt map[string]any
	if err := json.Unmarshal([]byte(preExtJSON), &preExt); err != nil {
		t.Fatal(err)
	}
	if preExt["mode"] != "global" || preExt["state_mode"] != "external" || preExt["exists"] != false {
		t.Errorf("unexpected pre-record external payload: %v", preExt)
	}

	// Record into external ledger and list back.
	code, recOut, recErr := runCLI(t, nil,
		"findings", "record", globalDir,
		"--branch", "feat/ext",
		"--id", "EXT-1",
		"--status", "Open",
		"--summary", "External ledger finding",
		"--home", extHome,
		"--json",
	)
	if code != 0 {
		t.Fatalf("global external record failed: code=%d out=%s err=%s", code, recOut, recErr)
	}

	code, extJSON, errOut := runCLI(t, nil, "findings", "list", globalDir, "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("global external list --json failed: code=%d out=%s err=%s", code, extJSON, errOut)
	}
	var extPayload map[string]any
	if err := json.Unmarshal([]byte(extJSON), &extPayload); err != nil {
		t.Fatal(err)
	}
	if extPayload["mode"] != "global" ||
		extPayload["state_mode"] != "external" ||
		extPayload["exists"] != true ||
		extPayload["open_count"] != float64(1) {
		t.Errorf("unexpected external payload: %v", extPayload)
	}

	code, extHuman, errOut := runCLI(t, nil, "findings", "list", globalDir, "--home", extHome)
	if code != 0 || !strings.Contains(extHuman, "EXT-1") || !strings.Contains(extHuman, "External ledger finding") {
		t.Errorf("global external human failed: code=%d out=%q err=%q", code, extHuman, errOut)
	}

	// Excluded mode.
	code, exclJSON, errOut := runCLI(t, nil, "findings", "list", excludedDir, "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("excluded findings list --json failed: code=%d out=%s err=%s", code, exclJSON, errOut)
	}
	var exclPayload map[string]any
	if err := json.Unmarshal([]byte(exclJSON), &exclPayload); err != nil {
		t.Fatal(err)
	}
	if exclPayload["ok"] != true ||
		exclPayload["mode"] != "excluded" ||
		exclPayload["state_mode"] != "excluded" ||
		exclPayload["storage_mode"] != "excluded" ||
		exclPayload["exists"] != false {
		t.Errorf("unexpected excluded payload: %v", exclPayload)
	}
	code, exclHuman, errOut := runCLI(t, nil, "findings", "list", excludedDir, "--home", extHome)
	if code != 0 || !strings.Contains(exclHuman, "excluded mode") {
		t.Errorf("excluded human failed: code=%d out=%q err=%q", code, exclHuman, errOut)
	}

	// 3. Invalid filters, unknown flags, and nonexistent repo path.
	code, badStatusJSON, _ := runCLI(t, nil, "findings", "list", globalDir, "--status", "bogus", "--home", chatHome, "--json")
	if code != 1 || !strings.Contains(badStatusJSON, `"ok": false`) {
		t.Errorf("invalid --status --json expected exit 1 JSON error, got code=%d out=%q", code, badStatusJSON)
	}
	code, _, badStatusHumanErr := runCLI(t, nil, "findings", "list", globalDir, "--status", "bogus", "--home", chatHome)
	if code != 1 || !strings.Contains(badStatusHumanErr, "FAIL") {
		t.Errorf("invalid --status human expected exit 1 FAIL, got code=%d err=%q", code, badStatusHumanErr)
	}
	code, _, _ = runCLI(t, nil, "findings", "list", globalDir, "--unknown-flag")
	if code != 2 {
		t.Errorf("unknown flag expected exit 2, got code=%d", code)
	}
	missingRepo := filepath.Join(globalDir, "does-not-exist")
	code, missRepoJSON, _ := runCLI(t, nil, "findings", "list", missingRepo, "--home", chatHome, "--json")
	if code != 1 || !strings.Contains(missRepoJSON, `"ok": false`) {
		t.Errorf("missing repo expected exit 1 JSON error, got code=%d out=%q", code, missRepoJSON)
	}
}

func TestStage7NitsListProjectArchiveAndFiltersCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	repo := filepath.Join(makeTempDirResolved(t), "nits_list_repo")
	setupProjectGitRepo(t, repo)

	// Add nits across dx and coverage via CLI, and write style.md fixture with an ANSI sequence
	// to verify nits list sanitizes hand-edited markdown tables cleanly.
	addCases := [][]string{
		{"nits", "add", repo, "--category", "dx", "--location", "README.md:10", "--note", "Clarify setup step", "--status", "Open", "--home", home, "--json"},
		{"nits", "add", repo, "--category", "coverage", "--location", "tests/test_app.py:1", "--note", "Already covered", "--status", "Closed", "--home", home, "--json"},
	}
	for _, args := range addCases {
		code, out, errOut := runCLI(t, nil, args...)
		if code != 0 {
			t.Fatalf("nits add %v failed: code=%d out=%s err=%s", args, code, out, errOut)
		}
	}
	writeFixtureFile(t, repo, "docs/nits/style.md", strings.Join([]string{
		"# Style Nits",
		"",
		"| Status | Issue | Location | Note |",
		"| --- | --- | --- | --- |",
		"| Open | #42 | `src/app.py:1` | Use \x1b[31mexplicit\x1b[0m return type |",
		"| Resolved | — | `src/app.py:2` | Archived style nit |",
		"",
	}, "\n"))

	// Archive the resolved/closed nits into docs/nits/archive/.
	code, archOut, archErr := runCLI(t, nil, "nits", "archive", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("nits archive failed: code=%d out=%s err=%s", code, archOut, archErr)
	}

	// Default nits list --json (excludes archive) + verify all 14 JSON keys.
	code, out, errOut := runCLI(t, nil, "nits", "list", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("nits list --json failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	wantKeys := []string{
		"ok", "mode", "state_mode", "nits_dir", "exists", "status_filter",
		"category_filter", "include_archive", "total_count", "open_count",
		"resolved_count", "archived_count", "by_category", "items",
	}
	for _, k := range wantKeys {
		if _, exists := payload[k]; !exists {
			t.Errorf("nits list --json missing key %q (payload=%v)", k, payload)
		}
	}
	if payload["ok"] != true ||
		payload["mode"] != "project" ||
		payload["nits_dir"] != "docs/nits" ||
		payload["exists"] != true ||
		payload["include_archive"] != false ||
		payload["total_count"] != float64(2) ||
		payload["open_count"] != float64(2) ||
		payload["resolved_count"] != float64(0) ||
		payload["archived_count"] != float64(0) {
		t.Errorf("unexpected default nits list payload: %v", payload)
	}

	// Include archive: JSON + human output (sorted category breakdown + RESOLVED(ARCH) + ANSI stripped).
	code, incJSON, errOut := runCLI(t, nil, "nits", "list", repo, "--include-archive", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("nits list --include-archive --json failed: code=%d out=%s err=%s", code, incJSON, errOut)
	}
	var incPayload map[string]any
	if err := json.Unmarshal([]byte(incJSON), &incPayload); err != nil {
		t.Fatal(err)
	}
	if incPayload["include_archive"] != true ||
		incPayload["total_count"] != float64(4) ||
		incPayload["open_count"] != float64(2) ||
		incPayload["resolved_count"] != float64(2) ||
		incPayload["archived_count"] != float64(2) {
		t.Errorf("unexpected --include-archive payload: %v", incPayload)
	}

	code, incHuman, errOut := runCLI(t, nil, "nits", "list", repo, "--include-archive", "--home", home)
	if code != 0 {
		t.Fatalf("nits list --include-archive human failed: code=%d out=%s err=%s", code, incHuman, errOut)
	}
	for _, wantSubstr := range []string{
		"nits_list",
		"total=4 open=2 resolved=2 archived=2",
		"include_archive=true",
		"RESOLVED(ARCH)",
		"issue=#42",
		"Use explicit return type",
	} {
		if !strings.Contains(incHuman, wantSubstr) {
			t.Errorf("human output missing %q:\n%s", wantSubstr, incHuman)
		}
	}
	if strings.Contains(incHuman, "\x1b[") {
		t.Errorf("human output leaked raw ANSI escape sequence:\n%q", incHuman)
	}
	// Verify per-category breakdown rows are sorted alphabetically: coverage < dx < style.
	idxCov := strings.Index(incHuman, "CAT")
	idxCatCov := strings.Index(incHuman, "coverage")
	idxCatDX := strings.Index(incHuman, "dx")
	idxCatStyle := strings.Index(incHuman, "style")
	if idxCov < 0 || idxCatCov < 0 || idxCatDX < 0 || idxCatStyle < 0 || !(idxCatCov < idxCatDX && idxCatDX < idxCatStyle) {
		t.Errorf("expected sorted category breakdown (coverage, dx, style), got:\n%s", incHuman)
	}

	// Filter by --status resolved + --category style + --include-archive.
	code, filtJSON, errOut := runCLI(t, nil,
		"nits", "list", repo,
		"--status", "resolved",
		"--category", "style",
		"--include-archive",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("filtered nits list failed: code=%d out=%s err=%s", code, filtJSON, errOut)
	}
	var filtPayload map[string]any
	if err := json.Unmarshal([]byte(filtJSON), &filtPayload); err != nil {
		t.Fatal(err)
	}
	if filtPayload["status_filter"] != "resolved" ||
		filtPayload["category_filter"] != "style" ||
		filtPayload["total_count"] != float64(2) ||
		filtPayload["resolved_count"] != float64(1) {
		t.Errorf("unexpected filtered payload: %v", filtPayload)
	}
	filtItems := filtPayload["items"].([]any)
	if len(filtItems) != 1 {
		t.Errorf("filtered items len = %d, want 1", len(filtItems))
	}

	// Explicit --nits-dir override (nonexistent directory returns exists=false cleanly).
	code, customDirJSON, errOut := runCLI(t, nil,
		"nits", "list", repo,
		"--nits-dir", "docs/other-nits",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("custom --nits-dir failed: code=%d out=%s err=%s", code, customDirJSON, errOut)
	}
	var customPayload map[string]any
	if err := json.Unmarshal([]byte(customDirJSON), &customPayload); err != nil {
		t.Fatal(err)
	}
	if customPayload["nits_dir"] != "docs/other-nits" || customPayload["exists"] != false || customPayload["total_count"] != float64(0) {
		t.Errorf("unexpected custom --nits-dir payload: %v", customPayload)
	}
}

func TestStage7NitsListGlobalExcludedAndErrorsCLI(t *testing.T) {
	t.Parallel()

	// 1. Global chat mode.
	chatHome := makeTempDirResolved(t)
	globalDir := makeTempDirResolved(t)

	code, chatJSON, errOut := runCLI(t, nil, "nits", "list", globalDir, "--home", chatHome, "--json")
	if code != 0 {
		t.Fatalf("global chat nits list --json failed: code=%d out=%s err=%s", code, chatJSON, errOut)
	}
	var chatPayload map[string]any
	if err := json.Unmarshal([]byte(chatJSON), &chatPayload); err != nil {
		t.Fatal(err)
	}
	if chatPayload["ok"] != true ||
		chatPayload["mode"] != "global" ||
		chatPayload["state_mode"] != "chat" ||
		chatPayload["exists"] != false {
		t.Errorf("unexpected global chat nits payload: %v", chatPayload)
	}
	code, chatHuman, errOut := runCLI(t, nil, "nits", "list", globalDir, "--home", chatHome)
	if code != 0 || !strings.Contains(chatHuman, "global chat mode") {
		t.Errorf("global chat nits human failed: code=%d out=%q err=%q", code, chatHuman, errOut)
	}

	// 2. Global external mode + Excluded mode.
	extHome := makeTempDirResolved(t)
	excludedDir := filepath.Join(makeTempDirResolved(t), "excluded_nits_proj")
	if err := os.MkdirAll(excludedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	code, initOut, initErr := runCLI(t, nil,
		"user-config", "init",
		"--home", extHome,
		"--state-mode", "external",
		"--exclude-path", excludedDir,
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init failed: code=%d out=%s err=%s", code, initOut, initErr)
	}

	// Before adding any nits: exists=false.
	code, preExtJSON, errOut := runCLI(t, nil, "nits", "list", globalDir, "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("global external pre-add nits list failed: code=%d out=%s err=%s", code, preExtJSON, errOut)
	}
	var preExt map[string]any
	if err := json.Unmarshal([]byte(preExtJSON), &preExt); err != nil {
		t.Fatal(err)
	}
	if preExt["mode"] != "global" || preExt["state_mode"] != "external" || preExt["exists"] != false {
		t.Errorf("unexpected pre-add external payload: %v", preExt)
	}

	// Add an open nit and a resolved nit in external mode, then archive and list.
	for _, args := range [][]string{
		{"nits", "add", globalDir, "--category", "dx", "--location", "main.go:1", "--note", "External open nit", "--status", "Open", "--home", extHome, "--json"},
		{"nits", "add", globalDir, "--category", "dx", "--location", "main.go:2", "--note", "External resolved nit", "--status", "Resolved", "--home", extHome, "--json"},
		{"nits", "archive", globalDir, "--home", extHome, "--json"},
	} {
		code, out, errOut := runCLI(t, nil, args...)
		if code != 0 {
			t.Fatalf("external setup %v failed: code=%d out=%s err=%s", args, code, out, errOut)
		}
	}

	code, extJSON, errOut := runCLI(t, nil, "nits", "list", globalDir, "--include-archive", "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("global external nits list --json failed: code=%d out=%s err=%s", code, extJSON, errOut)
	}
	var extPayload map[string]any
	if err := json.Unmarshal([]byte(extJSON), &extPayload); err != nil {
		t.Fatal(err)
	}
	if extPayload["mode"] != "global" ||
		extPayload["state_mode"] != "external" ||
		extPayload["exists"] != true ||
		extPayload["open_count"] != float64(1) ||
		extPayload["resolved_count"] != float64(1) ||
		extPayload["archived_count"] != float64(1) {
		t.Errorf("unexpected external nits payload: %v", extPayload)
	}
	code, extHuman, errOut := runCLI(t, nil, "nits", "list", globalDir, "--include-archive", "--home", extHome)
	if code != 0 || !strings.Contains(extHuman, "External open nit") || !strings.Contains(extHuman, "RESOLVED(ARCH)") {
		t.Errorf("global external nits human failed: code=%d out=%q err=%q", code, extHuman, errOut)
	}

	// Excluded mode.
	code, exclJSON, errOut := runCLI(t, nil, "nits", "list", excludedDir, "--home", extHome, "--json")
	if code != 0 {
		t.Fatalf("excluded nits list --json failed: code=%d out=%s err=%s", code, exclJSON, errOut)
	}
	var exclPayload map[string]any
	if err := json.Unmarshal([]byte(exclJSON), &exclPayload); err != nil {
		t.Fatal(err)
	}
	if exclPayload["ok"] != true ||
		exclPayload["mode"] != "excluded" ||
		exclPayload["state_mode"] != "excluded" ||
		exclPayload["exists"] != false {
		t.Errorf("unexpected excluded nits payload: %v", exclPayload)
	}
	code, exclHuman, errOut := runCLI(t, nil, "nits", "list", excludedDir, "--home", extHome)
	if code != 0 || !strings.Contains(exclHuman, "excluded mode") {
		t.Errorf("excluded nits human failed: code=%d out=%q err=%q", code, exclHuman, errOut)
	}

	// 3. Invalid filters, reserved/invalid categories, path traversal --nits-dir, unknown flag, nonexistent repo.
	errorCases := [][]string{
		{"nits", "list", globalDir, "--status", "bogus", "--home", chatHome, "--json"},
		{"nits", "list", globalDir, "--category", "readme", "--home", chatHome, "--json"},
		{"nits", "list", globalDir, "--category", "../escape", "--home", chatHome, "--json"},
		{"nits", "list", globalDir, "--nits-dir", "../escape", "--home", chatHome, "--json"},
		{"nits", "list", filepath.Join(globalDir, "does-not-exist"), "--home", chatHome, "--json"},
	}
	for _, args := range errorCases {
		code, errJSON, _ := runCLI(t, nil, args...)
		if code != 1 || !strings.Contains(errJSON, `"ok": false`) {
			t.Errorf("%v expected exit 1 JSON error, got code=%d out=%q", args, code, errJSON)
		}
	}

	code, _, errHuman := runCLI(t, nil, "nits", "list", globalDir, "--status", "bogus", "--home", chatHome)
	if code != 1 || !strings.Contains(errHuman, "FAIL") {
		t.Errorf("invalid --status human expected exit 1 FAIL, got code=%d err=%q", code, errHuman)
	}

	code, _, _ = runCLI(t, nil, "nits", "list", globalDir, "--unknown-flag")
	if code != 2 {
		t.Errorf("unknown flag expected exit 2, got code=%d", code)
	}
}

func TestStage7SweepPrepPreCommitCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)

	// 0. Help output documents --pre-commit flag.
	code, helpOut, helpErr := runCLI(t, nil, "sweep-prep", "--help")
	if code != 0 || !strings.Contains(helpOut, "--pre-commit") {
		t.Fatalf("sweep-prep --help missing --pre-commit: code=%d out=%q err=%q", code, helpOut, helpErr)
	}

	// 1. Dirty project repo with prior findings in docs/findings.md.
	repo := filepath.Join(makeTempDirResolved(t), "precommit_dirty_repo")
	setupProjectGitRepo(t, repo)

	findingsDoc := strings.Join([]string{
		"# Findings",
		"",
		"## Active Branch: `feat/stage5-parity`",
		"",
		"| ID | Triage | Bar | Status | Summary |",
		"| --- | --- | --- | --- | --- |",
		"| F-OPEN | Keep | Bug | Open | Fix edge case in add() |",
		"| F-CLOSED | Keep | Safety | Closed | Hardened path check |",
		"| F-FU-1 | Follow-up | Bug | Open | Track secondary refactor |",
		"| F-DROP | Dropped | Style | Dropped | Reason: out-of-bar style preference |",
		"",
	}, "\n")
	writeFixtureFile(t, repo, "docs/findings.md", findingsDoc)
	runGitFixture(t, repo, "add", "docs/findings.md")
	runGitFixture(t, repo, "commit", "-m", "record round 1 findings")

	// Make uncommitted fix to src/app.py (dirty working tree).
	writeFixtureFile(t, repo, "src/app.py", "def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n")

	bundleOut := filepath.Join(makeTempDirResolved(t), "precommit-bundle.md")
	code, jsonOut, errOut := runCLI(t, nil,
		"sweep-prep", repo,
		"--pre-commit",
		"--out", bundleOut,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("sweep-prep --pre-commit --json failed: code=%d out=%s err=%s", code, jsonOut, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, jsonOut)
	}
	if payload["ok"] != true ||
		payload["pre_commit"] != true ||
		payload["dirty"] != true ||
		payload["zero_change_exit"] != false {
		t.Errorf("unexpected pre-commit payload: %v", payload)
	}
	pf, ok := payload["prior_findings"].(map[string]any)
	if !ok {
		t.Fatalf("prior_findings missing or wrong type: %T (%v)", payload["prior_findings"], payload["prior_findings"])
	}
	if pf["exists"] != true ||
		pf["storage_mode"] != "single_file" ||
		pf["open_count"] != float64(1) ||
		pf["closed_count"] != float64(1) ||
		pf["open_followup_count"] != float64(1) ||
		pf["dropped_count"] != float64(1) {
		t.Errorf("unexpected prior_findings summary: %v", pf)
	}
	pfItems, ok := pf["items"].([]any)
	if !ok || len(pfItems) != 4 {
		t.Errorf("prior_findings.items len = %d, want 4", len(pfItems))
	}

	bundleBytes, err := os.ReadFile(bundleOut)
	if err != nil {
		t.Fatalf("read written bundle %q: %v", bundleOut, err)
	}
	bundleText := string(bundleBytes)
	for _, wantSubstr := range []string{
		"# Pre-Commit Fix-Verification Handoff Bundle",
		"Do not attempt to read .git/",
		"## Prior Findings Regression Checklist",
		"`F-OPEN`",
		"`F-CLOSED`",
		"## Uncommitted Pre-Commit Diff",
		"int(a) + int(b)",
	} {
		if !strings.Contains(bundleText, wantSubstr) {
			t.Errorf("pre-commit bundle missing %q", wantSubstr)
		}
	}

	// 2. Human output surfaces pre-commit mode and prior_findings INFO summary row.
	code, humanOut, errOut := runCLI(t, nil, "sweep-prep", repo, "--pre-commit", "--home", home)
	if code != 0 {
		t.Fatalf("sweep-prep --pre-commit human failed: code=%d out=%s err=%s", code, humanOut, errOut)
	}
	for _, wantSubstr := range []string{
		"pre-commit",
		"INFO",
		"prior_findings",
		"open=1 closed=1 followup=1 dropped=1",
	} {
		if !strings.Contains(humanOut, wantSubstr) {
			t.Errorf("pre-commit human output missing %q:\n%s", wantSubstr, humanOut)
		}
	}

	// 3. Clean working tree sets zero_change_exit=true cleanly.
	cleanRepo := filepath.Join(makeTempDirResolved(t), "precommit_clean_repo")
	setupProjectGitRepo(t, cleanRepo)
	code, cleanJSON, errOut := runCLI(t, nil, "sweep-prep", cleanRepo, "--pre-commit", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("clean tree sweep-prep --pre-commit --json failed: code=%d out=%s err=%s", code, cleanJSON, errOut)
	}
	var cleanPayload map[string]any
	if err := json.Unmarshal([]byte(cleanJSON), &cleanPayload); err != nil {
		t.Fatalf("invalid clean JSON: %v\n%s", err, cleanJSON)
	}
	if cleanPayload["ok"] != true ||
		cleanPayload["pre_commit"] != true ||
		cleanPayload["dirty"] != false ||
		cleanPayload["zero_change_exit"] != true {
		t.Errorf("unexpected clean pre-commit payload: %v", cleanPayload)
	}

	// 4. Incompatible flag combinations fail closed with exit 1 JSON error.
	flagErrorCases := []struct {
		args       []string
		wantSubstr string
	}{
		{
			args:       []string{"sweep-prep", repo, "--pre-commit", "--baseline", "--home", home, "--json"},
			wantSubstr: "cannot combine --pre-commit with --baseline",
		},
		{
			args:       []string{"sweep-prep", repo, "--pre-commit", "--prev-sha", "HEAD", "--home", home, "--json"},
			wantSubstr: "cannot combine --pre-commit with --prev-sha",
		},
		{
			args:       []string{"sweep-prep", repo, "--pre-commit", "--max-bytes", "50000", "--home", home, "--json"},
			wantSubstr: "--max-bytes requires --baseline",
		},
	}
	for _, tc := range flagErrorCases {
		code, errJSON, _ := runCLI(t, nil, tc.args...)
		if code != 1 || !strings.Contains(errJSON, `"ok": false`) || !strings.Contains(errJSON, tc.wantSubstr) {
			t.Errorf("%v expected exit 1 JSON containing %q, got code=%d out=%q", tc.args, tc.wantSubstr, code, errJSON)
		}
	}

	// 5. Excluded mode fails closed cleanly.
	exclHome := makeTempDirResolved(t)
	exclRepo := filepath.Join(makeTempDirResolved(t), "precommit_excluded_repo")
	initGitFixture(t, exclRepo, "main")
	writeFixtureFile(t, exclRepo, "app.py", "x = 1\n")
	runGitFixture(t, exclRepo, "add", ".")
	runGitFixture(t, exclRepo, "commit", "-m", "init")
	writeFixtureFile(t, exclRepo, "app.py", "x = 2\n")

	code, initOut, initErr := runCLI(t, nil,
		"user-config", "init",
		"--home", exclHome,
		"--exclude-path", exclRepo,
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init for excluded test failed: code=%d out=%s err=%s", code, initOut, initErr)
	}

	code, exclJSON, _ := runCLI(t, nil, "sweep-prep", exclRepo, "--pre-commit", "--home", exclHome, "--json")
	if code != 1 || !strings.Contains(exclJSON, `"ok": false`) || !strings.Contains(strings.ToLower(exclJSON), "excluded") {
		t.Errorf("excluded mode sweep-prep --pre-commit expected exit 1 excluded JSON error, got code=%d out=%q", code, exclJSON)
	}

	// 6. Unresolved configured default base ref with non-empty HEAD labels base as "unresolved" (not "unborn").
	unresHome := makeTempDirResolved(t)
	unresRepo := filepath.Join(makeTempDirResolved(t), "precommit_unresolved_base_repo")
	initGitFixture(t, unresRepo, "develop")
	writeFixtureFile(t, unresRepo, ".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n\n[stewardkit.git]\ndefault_branch = \"nonexistent-base\"\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n")
	writeFixtureFile(t, unresRepo, "app.go", "package app\n\nfunc V() int { return 1 }\n")
	runGitFixture(t, unresRepo, "add", ".")
	runGitFixture(t, unresRepo, "commit", "-m", "init develop")
	writeFixtureFile(t, unresRepo, "app.go", "package app\n\nfunc V() int { return 2 }\n")

	code, unresHuman, unresErr := runCLI(t, nil, "sweep-prep", unresRepo, "--pre-commit", "--skip-checks", "--home", unresHome)
	if code != 0 {
		t.Fatalf("sweep-prep --pre-commit with unresolved base failed: code=%d out=%s err=%s", code, unresHuman, unresErr)
	}
	if !strings.Contains(unresHuman, "nonexistent-base (unresolved)") {
		t.Errorf("expected human output to label missing base ref with non-empty HEAD as unresolved, got:\n%s", unresHuman)
	}
	if strings.Contains(unresHuman, "nonexistent-base (unborn)") {
		t.Errorf("did not expect (unborn) label when HEAD is non-empty:\n%s", unresHuman)
	}
}

func TestStage7SweepPrepHumanCheckDetailAndQuerySecretRedaction(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	repo := filepath.Join(makeTempDirResolved(t), "precommit_redact_cli_repo")
	setupProjectGitRepo(t, repo)

	grepSecret := "ghp_" + strings.Repeat("H1u2M3a4N5", 4)
	dropIDSecret := "ghp_" + strings.Repeat("D6r7O8p9I0", 4)

	findingsDoc := strings.Join([]string{
		"# Findings",
		"",
		"## Dropped Findings",
		"",
		"| ID | Triage | Bar | Status | Summary |",
		"| --- | --- | --- | --- | --- |",
		"| `" + dropIDSecret + "` | Dropped | Bug | Dropped | - |",
		"",
	}, "\n")
	writeFixtureFile(t, repo, "docs/findings.md", findingsDoc)
	runGitFixture(t, repo, "add", "docs/findings.md")
	runGitFixture(t, repo, "commit", "-m", "record dropped finding with secret id")
	writeFixtureFile(t, repo, "src/app.py", "def add(a: int, b: int) -> int:\n    return a + b + 1\n")

	bundleOut := filepath.Join(makeTempDirResolved(t), "redacted-bundle.md")
	code, humanOut, errOut := runCLI(t, nil,
		"sweep-prep", repo,
		"--pre-commit",
		"--grep", grepSecret,
		"--out", bundleOut,
		"--home", home,
	)
	if code != 0 {
		t.Fatalf("sweep-prep --pre-commit human failed: code=%d out=%s err=%s", code, humanOut, errOut)
	}
	code, jsonOut, errOut := runCLI(t, nil,
		"sweep-prep", repo,
		"--pre-commit",
		"--grep", grepSecret,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("sweep-prep --pre-commit --json failed: code=%d out=%s err=%s", code, jsonOut, errOut)
	}
	bundleBytes, err := os.ReadFile(bundleOut)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}

	outputs := map[string]string{
		"human":  humanOut,
		"json":   jsonOut,
		"bundle": string(bundleBytes),
	}
	for label, body := range outputs {
		for _, frag := range []string{grepSecret, "H1u2M3a4N5", dropIDSecret, "D6r7O8p9I0"} {
			if strings.Contains(body, frag) {
				t.Errorf("secret fragment %q leaked in %s output:\n%s", frag, label, body)
			}
		}
	}
	if !strings.Contains(humanOut, "ghp_***REDACTED***") {
		t.Errorf("expected redacted drop ID in human check detail:\n%s", humanOut)
	}
}
