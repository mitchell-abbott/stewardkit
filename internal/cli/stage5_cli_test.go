package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func evalPath(t *testing.T, p string) string {
	t.Helper()
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	return p
}

func makeTempDirResolved(t *testing.T) string {
	t.Helper()
	return evalPath(t, t.TempDir())
}

func setupSkillsHome(t *testing.T, home string) {
	t.Helper()
	writeFixtureFile(t, home, ".claude/skills/agency-backend-architect/SKILL.md",
		"---\nname: agency-backend-architect\ndescription: Senior backend architect for Go and Python APIs, SQL databases, and server design.\n---\n# Backend Architect\n",
	)
	writeFixtureFile(t, home, ".claude/skills/agency-code-reviewer/SKILL.md",
		"---\nname: agency-code-reviewer\ndescription: Expert code reviewer for correctness, maintainability, security, and performance reviews.\n---\n# Code Reviewer\n",
	)
	writeFixtureFile(t, home, ".claude/skills/agency-security-engineer/SKILL.md",
		"---\nname: agency-security-engineer\ndescription: Application security specialist for authentication, authorization, crypto, secrets, and threat modeling.\n---\n# Security Engineer\n",
	)
	writeFixtureFile(t, home, ".claude/skills/steward-init/SKILL.md",
		"---\nname: steward-init\ndescription: Managed StewardKit onboarding workflow skill.\n---\n# Steward Init\n",
	)
}

func setupProjectGitRepo(t *testing.T, dir string) {
	t.Helper()
	initGitFixture(t, dir, "main")
	writeFixtureFile(t, dir, "src/app.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
	writeFixtureFile(t, dir, "tests/test_app.py", "def test_add():\n    assert 1 + 1 == 2\n")
	writeFixtureFile(t, dir, "docs/intent.md", "# Intent\n\nBuild a clean app.\n")
	writeFixtureFile(t, dir, "docs/how-it-works.md", "# How It Works\n\nSimple math.\n")
	writeFixtureFile(t, dir, "docs/tests.md", "# Tests\n\n### tests/test_app.py\n\n- `test_add`: Verifies addition works.\n")
	writeFixtureFile(t, dir, "docs/findings.md", "# Findings\n")
	writeFixtureFile(t, dir, "docs/nits/README.md", "# Nits\n")

	code, out, errOut := runCLI(t, nil,
		"init", dir,
		"--profile", "standard",
		"--harnesses", "claude",
		"--default-branch", "main",
		"--delivery-mode", "direct-merge",
		"--timezone", "UTC",
		"--clock-format", "24h",
		"--min-free-disk-gb", "0",
		"--no-hooks",
		"--json",
	)
	if code != 0 {
		t.Fatalf("init fixture failed (code=%d): out=%s err=%s", code, out, errOut)
	}

	runGitFixture(t, dir, "add", ".")
	runGitFixture(t, dir, "commit", "-m", "initial commit")
	runGitFixture(t, dir, "checkout", "-b", "feat/stage5-parity")
}

func TestStage5All16SubcommandsRegistered(t *testing.T) {
	t.Parallel()
	app := cli.NewApp(&strings.Builder{}, &strings.Builder{})
	root := app.NewRootCommand()

	want := []string{
		"install-global",
		"init",
		"config",
		"user-config",
		"scaffold-ci",
		"sync",
		"uninstall-repo",
		"check-tests",
		"check-bar",
		"nits",
		"findings",
		"doctor",
		"sweep-prep",
		"sweep-stamp",
		"sweep-verify",
		"skills",
		"hooks",
	}
	registered := make(map[string]bool)
	for _, cmd := range root.Commands() {
		registered[cmd.Name()] = true
	}
	for _, name := range want {
		if !registered[name] {
			t.Errorf("missing subcommand %q in NewRootCommand()", name)
		}
	}
	for _, removed := range []string{"deliver", "check-delivery", "branch", "checkpoint", "cleanup", "simplify-proof"} {
		if registered[removed] {
			t.Errorf("removed subcommand %q must not be registered in NewRootCommand()", removed)
		}
	}

	// Missing subcommands on parent groups exit with code 2.
	for _, parent := range []string{"skills", "nits", "findings"} {
		code, _, errOut := runCLI(t, nil, parent)
		if code != 2 {
			t.Errorf("%s without subcommand: exit=%d, want 2 (stderr=%q)", parent, code, errOut)
		}
	}

	// Help smoke checks for all 8 new commands + subcommands.
	helpCases := [][]string{
		{"uninstall-repo", "--help"},
		{"skills", "list", "--help"},
		{"skills", "match", "--help"},
		{"nits", "add", "--help"},
		{"nits", "resolve", "--help"},
		{"nits", "lint", "--help"},
		{"nits", "archive", "--help"},
		{"findings", "record", "--help"},
		{"findings", "drop", "--help"},
		{"findings", "complete", "--help"},
		{"findings", "archive", "--help"},
		{"doctor", "--help"},
		{"sweep-prep", "--help"},
		{"sweep-stamp", "--help"},
		{"sweep-verify", "--help"},
	}
	for _, args := range helpCases {
		code, out, errOut := runCLI(t, nil, args...)
		if code != 0 || strings.TrimSpace(out) == "" {
			t.Errorf("%v failed: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}

	// Missing required flags exit with code 2.
	requiredFlagCases := [][]string{
		{"nits", "add"},
		{"nits", "resolve"},
		{"findings", "record"},
		{"findings", "drop"},
		{"findings", "complete"},
		{"sweep-stamp"},
	}
	for _, args := range requiredFlagCases {
		code, _, _ := runCLI(t, nil, args...)
		if code != 2 {
			t.Errorf("%v missing required flags: exit=%d, want 2", args, code)
		}
	}
}

func TestStage5UninstallRepoCLI(t *testing.T) {
	t.Parallel()
	repo := makeTempDirResolved(t)

	code, out, errOut := runCLI(t, nil, "init", repo, "--harnesses", "claude", "--json")
	if code != 0 {
		t.Fatalf("init failed: %d %s %s", code, out, errOut)
	}

	// Dry run leaves files intact.
	code, dryJSON, errOut := runCLI(t, nil, "uninstall-repo", repo, "--remove-config", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("uninstall-repo --dry-run --json failed: %d %s %s", code, dryJSON, errOut)
	}
	var dryPayload map[string]any
	if err := json.Unmarshal([]byte(dryJSON), &dryPayload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, dryJSON)
	}
	if dryPayload["ok"] != true || dryPayload["dry_run"] != true || dryPayload["remove_config"] != true {
		t.Errorf("unexpected dry-run payload: %v", dryPayload)
	}
	if _, err := os.Stat(filepath.Join(repo, config.ConfigFilename)); err != nil {
		t.Errorf("dry-run unexpectedly deleted config: %v", err)
	}

	// Human dry-run output.
	code, dryHuman, _ := runCLI(t, nil, "uninstall-repo", repo, "--dry-run")
	if code != 0 || !strings.Contains(dryHuman, "[dry-run]") || !strings.Contains(dryHuman, "CLAUDE.md") {
		t.Errorf("unexpected human dry-run output: code=%d out=%q", code, dryHuman)
	}

	// Real uninstall with --remove-config.
	code, realJSON, errOut := runCLI(t, nil, "uninstall-repo", repo, "--remove-config", "--json")
	if code != 0 {
		t.Fatalf("uninstall-repo --remove-config --json failed: %d %s %s", code, realJSON, errOut)
	}
	if _, err := os.Stat(filepath.Join(repo, config.ConfigFilename)); !os.IsNotExist(err) {
		t.Errorf("expected .stewardkit.toml to be removed, stat err=%v", err)
	}

	// Nonexistent directory fails closed with JSON error envelope.
	missing := filepath.Join(repo, "does-not-exist")
	code, errJSON, _ := runCLI(t, nil, "uninstall-repo", missing, "--json")
	if code != 1 || !strings.Contains(errJSON, `"ok": false`) {
		t.Errorf("missing path expected exit 1 JSON error, got code=%d out=%q", code, errJSON)
	}
}

func TestStage5SkillsCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	emptyHome := makeTempDirResolved(t)
	setupSkillsHome(t, home)

	repo := filepath.Join(makeTempDirResolved(t), "skills_repo")
	setupProjectGitRepo(t, repo)
	writeFixtureFile(t, repo, "src/auth.py", "def verify_token(tok: str) -> bool:\n    return bool(tok)\n")

	// skills list --json (excludes managed by default)
	code, out, errOut := runCLI(t, nil, "skills", "list", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills list --json failed: %d %s %s", code, out, errOut)
	}
	var listPayload map[string]any
	if err := json.Unmarshal([]byte(out), &listPayload); err != nil {
		t.Fatal(err)
	}
	if listPayload["ok"] != true || listPayload["count"] != float64(3) {
		t.Errorf("skills list count = %v, want 3 (out=%s)", listPayload["count"], out)
	}

	// skills list --include-managed --json
	code, out, _ = runCLI(t, nil, "skills", "list", repo, "--home", home, "--include-managed", "--json")
	if code != 0 {
		t.Fatalf("skills list --include-managed failed: %d %s", code, out)
	}
	if err := json.Unmarshal([]byte(out), &listPayload); err != nil {
		t.Fatal(err)
	}
	if listPayload["count"] != float64(4) {
		t.Errorf("skills list --include-managed count = %v, want 4", listPayload["count"])
	}

	// skills list human (populated and empty)
	code, humanList, _ := runCLI(t, nil, "skills", "list", repo, "--home", home)
	if code != 0 || !strings.Contains(humanList, "agency-backend-architect") || !strings.Contains(humanList, "3 skill(s)") {
		t.Errorf("unexpected skills list human: code=%d out=%q", code, humanList)
	}
	code, emptyHuman, _ := runCLI(t, nil, "skills", "list", repo, "--home", emptyHome)
	if code != 0 || !strings.Contains(emptyHuman, "no specialist skills found") {
		t.Errorf("unexpected empty skills list human: code=%d out=%q", code, emptyHuman)
	}

	// skills match query (JSON + human + unmatched)
	code, matchJSON, errOut := runCLI(t, nil, "skills", "match", "backend", "api", "sql", "--repo", repo, "--home", home, "--limit", "2", "--json")
	if code != 0 {
		t.Fatalf("skills match --json failed: %d %s %s", code, matchJSON, errOut)
	}
	var matchPayload map[string]any
	if err := json.Unmarshal([]byte(matchJSON), &matchPayload); err != nil {
		t.Fatal(err)
	}
	if matchPayload["ok"] != true || matchPayload["matched"] != true || matchPayload["limit"] != float64(2) {
		t.Errorf("unexpected skills match payload: %v", matchPayload)
	}

	code, matchHuman, _ := runCLI(t, nil, "skills", "match", "backend api", "--repo", repo, "--home", home)
	if code != 0 || !strings.Contains(matchHuman, "#1 (") || !strings.Contains(matchHuman, "agency-backend-architect") {
		t.Errorf("unexpected skills match human: code=%d out=%q", code, matchHuman)
	}

	code, unmatchHuman, _ := runCLI(t, nil, "skills", "match", "zzzz-no-such-domain", "--repo", repo, "--home", home)
	if code != 0 || !strings.Contains(unmatchHuman, "no matching specialist skills found") {
		t.Errorf("unexpected unmatched skills human: code=%d out=%q", code, unmatchHuman)
	}

	// skills match --from-diff (JSON + human)
	code, diffJSON, errOut := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills match --from-diff --json failed: %d %s %s", code, diffJSON, errOut)
	}
	var diffPayload map[string]any
	if err := json.Unmarshal([]byte(diffJSON), &diffPayload); err != nil {
		t.Fatal(err)
	}
	if diffPayload["ok"] != true || diffPayload["mode"] != "from-diff" {
		t.Errorf("unexpected from-diff payload: %v", diffPayload)
	}
	code, diffHuman, _ := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home)
	if code != 0 || !strings.Contains(diffHuman, "MATCH") {
		t.Errorf("unexpected from-diff human: code=%d out=%q", code, diffHuman)
	}

	// Validation error cases
	errCases := [][]string{
		{"skills", "match", "--json"},
		{"skills", "match", "   ", "--json"},
		{"skills", "match", "--from-diff", "extra", "--json"},
		{"skills", "match", "backend", "--base", "main", "--json"},
		{"skills", "match", "backend", "--limit", "0", "--json"},
	}
	for _, args := range errCases {
		code, errJSON, _ := runCLI(t, nil, args...)
		if code != 1 || !strings.Contains(errJSON, `"ok": false`) {
			t.Errorf("%v expected exit 1 JSON error, got code=%d out=%q", args, code, errJSON)
		}
	}
}

func TestStage5NitsAndFindingsCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	repo := filepath.Join(makeTempDirResolved(t), "nits_findings_repo")
	setupProjectGitRepo(t, repo)

	// nits add --dry-run
	code, out, errOut := runCLI(t, nil,
		"nits", "add", repo,
		"--category", "style",
		"--location", "src/app.py:1",
		"--note", "Prefer explicit docstring",
		"--dry-run",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("nits add --dry-run failed: %d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(repo, "docs/nits/style.md")); !os.IsNotExist(err) {
		t.Errorf("dry-run should not have created docs/nits/style.md")
	}

	// nits add --no-new-nits fails closed
	code, out, _ = runCLI(t, nil,
		"nits", "add", repo,
		"--category", "style",
		"--location", "src/app.py:1",
		"--note", "Blocked nit",
		"--no-new-nits",
		"--home", home,
		"--json",
	)
	if code != 1 || !strings.Contains(out, `"ok": false`) {
		t.Errorf("--no-new-nits expected exit 1 JSON error, got code=%d out=%q", code, out)
	}

	// nits add real Open + Resolved rows
	code, out, errOut = runCLI(t, nil,
		"nits", "add", repo,
		"--category", "style",
		"--location", "src/app.py:1",
		"--note", "Keep open nit",
		"--status", "Open",
		"--home", home,
	)
	if code != 0 || !strings.Contains(out, "PASS") || !strings.Contains(out, "created") {
		t.Fatalf("nits add open human failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, nil,
		"nits", "add", repo,
		"--category", "style",
		"--location", "src/app.py:2",
		"--note", "Done nit",
		"--status", "Resolved",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("nits add resolved failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// nits archive --dry-run and real
	code, archDry, _ := runCLI(t, nil, "nits", "archive", repo, "--dry-run", "--home", home, "--json")
	if code != 0 || !strings.Contains(archDry, `"archived_count": 1`) || !strings.Contains(archDry, `"open_remaining": 1`) {
		t.Errorf("unexpected nits archive dry-run: code=%d out=%q", code, archDry)
	}
	code, archHuman, errOut := runCLI(t, nil, "nits", "archive", repo, "--home", home)
	if code != 0 || !strings.Contains(archHuman, "PASS") || !strings.Contains(archHuman, "archive/style.md") {
		t.Errorf("unexpected nits archive human: code=%d out=%q err=%q", code, archHuman, errOut)
	}

	// findings record -> drop -> complete -> archive
	code, recJSON, errOut := runCLI(t, nil,
		"findings", "record", repo,
		"--id", "F-1",
		"--status", "Fixed",
		"--summary", "Fixed integer overflow edge case",
		"--triage", "Keep",
		"--bar", "Bug",
		"--branch-status", "In Progress",
		"--step", "Round 1 Fixes",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("findings record failed: code=%d out=%q err=%q", code, recJSON, errOut)
	}
	var recPayload map[string]any
	if err := json.Unmarshal([]byte(recJSON), &recPayload); err != nil {
		t.Fatal(err)
	}
	if recPayload["ok"] != true || recPayload["action"] != "record" || recPayload["finding_id"] != "F-1" {
		t.Errorf("unexpected findings record payload: %v", recPayload)
	}

	code, dropHuman, errOut := runCLI(t, nil,
		"findings", "drop", repo,
		"--id", "F-2",
		"--reason", "Out of Bar stylistic preference",
		"--summary", "Style nit",
		"--home", home,
	)
	if code != 0 || !strings.Contains(dropHuman, "PASS") {
		t.Fatalf("findings drop human failed: code=%d out=%q err=%q", code, dropHuman, errOut)
	}

	code, compJSON, errOut := runCLI(t, nil,
		"findings", "complete", repo,
		"--summary", "All findings cleared cleanly",
		"--merge-commit", "abcdef12",
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(compJSON, `"action": "complete"`) {
		t.Fatalf("findings complete failed: code=%d out=%q err=%q", code, compJSON, errOut)
	}

	// --delete rejected in single-file mode
	code, delErr, _ := runCLI(t, nil, "findings", "archive", repo, "--delete", "--home", home, "--json")
	if code != 1 || !strings.Contains(delErr, `"ok": false`) {
		t.Errorf("findings archive --delete in single-file mode expected exit 1, got code=%d out=%q", code, delErr)
	}

	// Real findings archive
	code, archFindJSON, errOut := runCLI(t, nil, "findings", "archive", repo, "--home", home, "--json")
	if code != 0 || !strings.Contains(archFindJSON, `"archived_count": 1`) {
		t.Fatalf("findings archive failed: code=%d out=%q err=%q", code, archFindJSON, errOut)
	}

	// Global chat mode outputs rendered markdown cleanly without writing files
	globalDir := makeTempDirResolved(t)
	code, chatOut, errOut := runCLI(t, nil,
		"findings", "record", globalDir,
		"--id", "G-1",
		"--status", "Open",
		"--summary", "Chat mode finding",
		"--branch", "feat/chat",
		"--home", home,
	)
	if code != 0 || !strings.Contains(chatOut, "INFO") || !strings.Contains(chatOut, "G-1") {
		t.Errorf("global chat findings record failed: code=%d out=%q err=%q", code, chatOut, errOut)
	}
	code, chatNitOut, errOut := runCLI(t, nil,
		"nits", "add", globalDir,
		"--category", "dx",
		"--location", "README.md",
		"--note", "Chat mode nit",
		"--home", home,
	)
	if code != 0 || !strings.Contains(chatNitOut, "global chat mode") {
		t.Errorf("global chat nits add failed: code=%d out=%q err=%q", code, chatNitOut, errOut)
	}

	t.Run("wave4b_nits_resolve_lint_dedup_category_unlinked", func(t *testing.T) {
		wRepo := filepath.Join(makeTempDirResolved(t), "wave4b_nits_repo")
		setupProjectGitRepo(t, wRepo)

		// 1. Add open nit, verify dedup without --allow-duplicate, and force duplicate with --allow-duplicate.
		code, add1JSON, errOut := runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "style",
			"--location", "src/app.py:10",
			"--note", "Prefer explicit return type",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits add #1 failed (%d): %s %s", code, add1JSON, errOut)
		}
		var add1Resp map[string]any
		if err := json.Unmarshal([]byte(add1JSON), &add1Resp); err != nil {
			t.Fatal(err)
		}
		if add1Resp["deduplicated"] != false {
			t.Errorf("first add should not be deduplicated: %+v", add1Resp)
		}

		code, dedupJSON, errOut := runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "style",
			"--location", "src/app.py:10",
			"--note", "Prefer explicit return type",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits add dedup failed (%d): %s %s", code, dedupJSON, errOut)
		}
		var dedupResp map[string]any
		if err := json.Unmarshal([]byte(dedupJSON), &dedupResp); err != nil {
			t.Fatal(err)
		}
		if dedupResp["deduplicated"] != true || dedupResp["existing_id"] == "" {
			t.Errorf("expected deduplicated=true and non-empty existing_id, got %+v", dedupResp)
		}
		existingID := dedupResp["existing_id"].(string)

		// Human dedup output smoke check.
		code, dedupHuman, errOut := runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "style",
			"--location", "src/app.py:10",
			"--note", "Prefer explicit return type",
			"--home", home,
		)
		if code != 0 || !strings.Contains(dedupHuman, "deduplicated") || !strings.Contains(dedupHuman, existingID) {
			t.Errorf("unexpected dedup human output: code=%d out=%q err=%q", code, dedupHuman, errOut)
		}

		// Add a linked open nit in docs category, plus an unlinked open nit in dx category.
		code, _, errOut = runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "dx",
			"--location", "README.md:5",
			"--note", "Linked nit",
			"--issue", "#99",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits add linked failed (%d): %s", code, errOut)
		}
		code, _, errOut = runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "dx",
			"--location", "README.md:12",
			"--note", "Already done nit",
			"--status", "Resolved",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits add resolved dx failed (%d): %s", code, errOut)
		}

		// 2. nits list --unlinked returns ONLY the unlinked open nit (not the #99 linked nit or Resolved nit).
		code, unlinkedJSON, errOut := runCLI(t, nil, "nits", "list", wRepo, "--unlinked", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("nits list --unlinked failed (%d): %s %s", code, unlinkedJSON, errOut)
		}
		var listResp map[string]any
		if err := json.Unmarshal([]byte(unlinkedJSON), &listResp); err != nil {
			t.Fatal(err)
		}
		items := listResp["items"].([]any)
		if listResp["unlinked_only"] != true || len(items) != 1 {
			t.Errorf("nits list --unlinked: unlinked_only=%v len(items)=%d, want true and 1 (%s)", listResp["unlinked_only"], len(items), unlinkedJSON)
		}
		code, unlinkedHuman, _ := runCLI(t, nil, "nits", "list", wRepo, "--unlinked", "--home", home)
		if code != 0 || !strings.Contains(unlinkedHuman, "unlinked=true") {
			t.Errorf("nits list --unlinked human output missing unlinked=true: code=%d out=%q", code, unlinkedHuman)
		}

		// 3. --allow-duplicate creates a second open row with the same fingerprint -> nits lint warns in default, fails in --strict.
		code, dupJSON, errOut := runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "style",
			"--location", "src/app.py:10",
			"--note", "Prefer explicit return type",
			"--allow-duplicate",
			"--home", home,
			"--json",
		)
		if code != 0 || !strings.Contains(dupJSON, `"deduplicated": false`) {
			t.Fatalf("nits add --allow-duplicate failed: code=%d out=%q err=%q", code, dupJSON, errOut)
		}

		code, lintWarnJSON, errOut := runCLI(t, nil, "nits", "lint", wRepo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("nits lint default should exit 0 on advisory warning: code=%d out=%s err=%s", code, lintWarnJSON, errOut)
		}
		var lintWarn map[string]any
		if err := json.Unmarshal([]byte(lintWarnJSON), &lintWarn); err != nil {
			t.Fatal(err)
		}
		if lintWarn["ok"] != true {
			t.Errorf("nits lint default ok=%v, want true", lintWarn["ok"])
		}

		code, lintStrictJSON, _ := runCLI(t, nil, "nits", "lint", wRepo, "--strict", "--home", home, "--json")
		if code != 1 {
			t.Fatalf("nits lint --strict should exit 1 on duplicate open fingerprint: code=%d out=%s", code, lintStrictJSON)
		}
		var lintStrict map[string]any
		if err := json.Unmarshal([]byte(lintStrictJSON), &lintStrict); err != nil {
			t.Fatal(err)
		}
		if lintStrict["ok"] != false {
			t.Errorf("nits lint --strict ok=%v, want false", lintStrict["ok"])
		}
		code, lintStrictHuman, _ := runCLI(t, nil, "nits", "lint", wRepo, "--strict", "--home", home)
		if code != 1 || !strings.Contains(lintStrictHuman, "FAIL") || !strings.Contains(lintStrictHuman, "duplicate_open_fingerprint") {
			t.Errorf("nits lint --strict human output unexpected: code=%d out=%q", code, lintStrictHuman)
		}

		// Ensure both duplicate rows in the temp style nit table share the exact same
		// logged timestamp even if the wall clock crossed a minute boundary
		// between step 1 and step 3, so both rows deterministically hash to existingID.
		var dupResp struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal([]byte(dupJSON), &dupResp); err != nil || dupResp.File == "" {
			t.Fatalf("parse nits add --allow-duplicate output for file path: %v (%s)", err, dupJSON)
		}
		styleNitFile := dupResp.File
		if !filepath.IsAbs(styleNitFile) {
			styleNitFile = filepath.Join(wRepo, styleNitFile)
		}
		styleBytes, readErr := os.ReadFile(styleNitFile)
		if readErr != nil {
			t.Fatalf("read temp style nit file: %v", readErr)
		}
		styleLines := strings.Split(string(styleBytes), "\n")
		firstRowIdx := -1
		for idx, ln := range styleLines {
			if strings.Contains(ln, "src/app.py:10") {
				if firstRowIdx < 0 {
					firstRowIdx = idx
				} else {
					styleLines[idx] = styleLines[firstRowIdx]
					break
				}
			}
		}
		if err := os.WriteFile(styleNitFile, []byte(strings.Join(styleLines, "\n")), 0o644); err != nil {
			t.Fatalf("write normalized temp style nit file: %v", err)
		}

		// 4. nits resolve fails closed on ambiguous duplicated ID, and succeeds on a unique nit ID.
		code, ambigJSON, _ := runCLI(t, nil, "nits", "resolve", existingID, wRepo, "--home", home, "--json")
		if code != 1 || !strings.Contains(ambigJSON, "ambiguous") {
			t.Errorf("nits resolve on duplicated ID expected exit 1 ambiguous error, got code=%d out=%q", code, ambigJSON)
		}

		// Add a unique open nit in style, find its ID via nits list, and resolve it (auto-searching categories).
		code, _, errOut = runCLI(t, nil,
			"nits", "add", wRepo,
			"--category", "style",
			"--location", "src/app.py:25",
			"--note", "Unique nit to resolve",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits add unique style nit failed (%d): %s", code, errOut)
		}
		code, styleListJSON, errOut := runCLI(t, nil, "nits", "list", wRepo, "--category", "style", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("nits list style failed (%d): %s %s", code, styleListJSON, errOut)
		}
		var styleList struct {
			Items []struct {
				ID       string `json:"id"`
				Location string `json:"location"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(styleListJSON), &styleList); err != nil {
			t.Fatal(err)
		}
		var uniqueID string
		for _, it := range styleList.Items {
			if it.Location == "src/app.py:25" {
				uniqueID = it.ID
				break
			}
		}
		if uniqueID == "" {
			t.Fatalf("could not find unique nit ID in style list: %s", styleListJSON)
		}

		code, resJSON, errOut := runCLI(t, nil,
			"nits", "resolve", uniqueID, wRepo,
			"--status", "Closed",
			"--issue", "#77",
			"--note", "Cleaned up in PR",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("nits resolve failed (%d): %s %s", code, resJSON, errOut)
		}
		var resPayload map[string]any
		if err := json.Unmarshal([]byte(resJSON), &resPayload); err != nil {
			t.Fatal(err)
		}
		if resPayload["ok"] != true || resPayload["status"] != "Closed" || resPayload["issue"] != "#77" || resPayload["category"] != "style" {
			t.Errorf("unexpected nits resolve payload: %+v", resPayload)
		}
		// Operational error on missing ID -> exit 1; usage error on missing positional arg -> exit 2.
		code, missOut, _ := runCLI(t, nil, "nits", "resolve", "NIT-DOES-NOT-EXIST", wRepo, "--home", home, "--json")
		if code != 1 || !strings.Contains(missOut, `"ok": false`) {
			t.Errorf("nits resolve missing ID: code=%d out=%q, want exit 1", code, missOut)
		}
		code, _, _ = runCLI(t, nil, "nits", "resolve")
		if code != 2 {
			t.Errorf("nits resolve with 0 args: code=%d, want exit 2", code)
		}

		// 5. nits archive --category style archives ONLY style (leaving dx's Resolved row active).
		code, archCatJSON, errOut := runCLI(t, nil, "nits", "archive", wRepo, "--category", "style", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("nits archive --category style failed (%d): %s %s", code, archCatJSON, errOut)
		}
		var archCat map[string]any
		if err := json.Unmarshal([]byte(archCatJSON), &archCat); err != nil {
			t.Fatal(err)
		}
		if archCat["archived_count"] != float64(1) {
			t.Errorf("nits archive --category style archived_count=%v, want 1 (%s)", archCat["archived_count"], archCatJSON)
		}
		if _, err := os.Stat(filepath.Join(wRepo, "docs/nits/archive/dx.md")); !os.IsNotExist(err) {
			t.Errorf("nits archive --category style must not archive dx.md")
		}
	})

	t.Run("findings_complete_clear_active_defaults_and_flags", func(t *testing.T) {
		seedCompleteRepo := func(t *testing.T, name string) string {
			t.Helper()
			r := filepath.Join(makeTempDirResolved(t), name)
			setupProjectGitRepo(t, r)
			for _, args := range [][]string{
				{"findings", "record", r, "--id", "FC-1", "--status", "Fixed", "--summary", "Fixed null check", "--triage", "Keep", "--bar", "Bug", "--home", home, "--json"},
				{"findings", "record", r, "--id", "FC-2", "--status", "Open Follow-Up", "--summary", "Follow-up test cleanup", "--triage", "Keep", "--bar", "Bug", "--home", home, "--json"},
				{"findings", "drop", r, "--id", "FC-3", "--reason", "Out of Bar preference", "--summary", "Style nit", "--home", home, "--json"},
			} {
				c, o, e := runCLI(t, nil, args...)
				if c != 0 {
					t.Fatalf("seed %v failed (%d): out=%s err=%s", args, c, o, e)
				}
			}
			return r
		}

		// 1. Default findings complete clears Fixed + Open Follow-Up and preserves Dropped.
		rDefault := seedCompleteRepo(t, "fc_default")
		c, o, e := runCLI(t, nil, "findings", "complete", rDefault, "--summary", "Default clear", "--home", home, "--json")
		if c != 0 {
			t.Fatalf("findings complete default failed (%d): out=%s err=%s", c, o, e)
		}
		if !strings.Contains(o, "cleared 2 active row(s)") {
			t.Errorf("findings complete default expected cleared 2 active row(s), got %s", o)
		}
		c, listOut, e := runCLI(t, nil, "findings", "list", rDefault, "--home", home, "--json")
		if c != 0 {
			t.Fatalf("findings list default failed (%d): out=%s err=%s", c, listOut, e)
		}
		var listPayload struct {
			ClosedCount       int `json:"closed_count"`
			OpenFollowupCount int `json:"open_followup_count"`
			DroppedCount      int `json:"dropped_count"`
		}
		if err := json.Unmarshal([]byte(listOut), &listPayload); err != nil {
			t.Fatalf("unmarshal findings list: %v", err)
		}
		if listPayload.ClosedCount != 0 || listPayload.OpenFollowupCount != 0 || listPayload.DroppedCount != 1 {
			t.Errorf("default findings complete active counts = %+v, want closed=0 followup=0 dropped=1", listPayload)
		}

		// 2. --keep-active preserves Fixed + Open Follow-Up + Dropped.
		rKeep := seedCompleteRepo(t, "fc_keep")
		c, o, e = runCLI(t, nil, "findings", "complete", rKeep, "--summary", "Keep active", "--keep-active", "--home", home, "--json")
		if c != 0 {
			t.Fatalf("findings complete --keep-active failed (%d): out=%s err=%s", c, o, e)
		}
		c, listOut, _ = runCLI(t, nil, "findings", "list", rKeep, "--home", home, "--json")
		if err := json.Unmarshal([]byte(listOut), &listPayload); err != nil {
			t.Fatalf("unmarshal findings list (--keep-active): %v", err)
		}
		if listPayload.ClosedCount != 1 || listPayload.OpenFollowupCount != 1 || listPayload.DroppedCount != 1 {
			t.Errorf("--keep-active counts = %+v, want closed=1 followup=1 dropped=1", listPayload)
		}

		// 3. --clear-active=false preserves Fixed + Open Follow-Up + Dropped.
		rFalse := seedCompleteRepo(t, "fc_clear_false")
		c, o, e = runCLI(t, nil, "findings", "complete", rFalse, "--summary", "Clear false", "--clear-active=false", "--home", home, "--json")
		if c != 0 {
			t.Fatalf("findings complete --clear-active=false failed (%d): out=%s err=%s", c, o, e)
		}
		c, listOut, _ = runCLI(t, nil, "findings", "list", rFalse, "--home", home, "--json")
		if err := json.Unmarshal([]byte(listOut), &listPayload); err != nil {
			t.Fatalf("unmarshal findings list (--clear-active=false): %v", err)
		}
		if listPayload.ClosedCount != 1 || listPayload.OpenFollowupCount != 1 || listPayload.DroppedCount != 1 {
			t.Errorf("--clear-active=false counts = %+v, want closed=1 followup=1 dropped=1", listPayload)
		}

		// 4. --clear-active=true clears Fixed + Open Follow-Up and preserves Dropped.
		rTrue := seedCompleteRepo(t, "fc_clear_true")
		c, o, e = runCLI(t, nil, "findings", "complete", rTrue, "--summary", "Clear true", "--clear-active=true", "--home", home, "--json")
		if c != 0 || !strings.Contains(o, "cleared 2 active row(s)") {
			t.Fatalf("findings complete --clear-active=true failed (%d): out=%s err=%s", c, o, e)
		}
		c, listOut, _ = runCLI(t, nil, "findings", "list", rTrue, "--home", home, "--json")
		if err := json.Unmarshal([]byte(listOut), &listPayload); err != nil {
			t.Fatalf("unmarshal findings list (--clear-active=true): %v", err)
		}
		if listPayload.ClosedCount != 0 || listPayload.OpenFollowupCount != 0 || listPayload.DroppedCount != 1 {
			t.Errorf("--clear-active=true counts = %+v, want closed=0 followup=0 dropped=1", listPayload)
		}

		// 5. Combining --clear-active with --keep-active fails closed (exit 1).
		for _, conflictArgs := range [][]string{
			{"findings", "complete", rKeep, "--summary", "Conflict", "--clear-active", "--keep-active", "--home", home, "--json"},
			{"findings", "complete", rKeep, "--summary", "Conflict", "--clear-active=false", "--keep-active", "--home", home, "--json"},
		} {
			c, o, _ := runCLI(t, nil, conflictArgs...)
			if c != 1 || !strings.Contains(o, `"ok": false`) || !strings.Contains(o, "cannot combine --clear-active with --keep-active") {
				t.Errorf("%v expected exit 1 conflict JSON error, got code=%d out=%q", conflictArgs, c, o)
			}
		}
		c, _, errOut := runCLI(t, nil, "findings", "complete", rKeep, "--summary", "Conflict human", "--clear-active", "--keep-active", "--home", home)
		if c != 1 || !strings.Contains(errOut, "cannot combine --clear-active with --keep-active") {
			t.Errorf("human conflict expected exit 1, got code=%d stderr=%q", c, errOut)
		}
	})
}

func TestStage5DoctorSweepPrepDeliveryCleanupCLI(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	setupSkillsHome(t, home)
	repo := filepath.Join(makeTempDirResolved(t), "workflow_repo")
	setupProjectGitRepo(t, repo)

	// Make a committed reviewable change on the feature branch.
	writeFixtureFile(t, repo, "src/app.py", "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n")
	runGitFixture(t, repo, "add", "src/app.py")
	runGitFixture(t, repo, "commit", "-m", "add mul")

	// 1. doctor with --min-free-gb alias + exact 3-key JSON schema
	code, docJSON, errOut := runCLI(t, nil, "doctor", repo, "--home", home, "--min-free-gb", "0", "--allow-missing-specialists", "--json")
	if code != 0 && code != 1 {
		t.Fatalf("doctor unexpected exit=%d out=%s err=%s", code, docJSON, errOut)
	}
	var docPayload map[string]any
	if err := json.Unmarshal([]byte(docJSON), &docPayload); err != nil {
		t.Fatalf("doctor invalid JSON: %v\n%s", err, docJSON)
	}
	if len(docPayload) != 3 {
		t.Errorf("doctor --json must have exactly 3 top-level keys (ok, repo, checks), got %d: %v", len(docPayload), docPayload)
	}
	for _, k := range []string{"ok", "repo", "checks"} {
		if _, exists := docPayload[k]; !exists {
			t.Errorf("doctor --json missing key %q", k)
		}
	}

	// 2. sweep-prep diff mode + --out bundle + human + JSON
	bundleOut := filepath.Join(makeTempDirResolved(t), "handoff.md")
	code, spJSON, errOut := runCLI(t, nil,
		"sweep-prep", repo,
		"--base", "main",
		"--grep", "def mul",
		"--out", bundleOut,
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("sweep-prep --json failed: code=%d out=%s err=%s", code, spJSON, errOut)
	}
	if _, err := os.Stat(bundleOut); err != nil {
		t.Errorf("expected sweep-prep bundle written to %s: %v", bundleOut, err)
	}
	code, spHuman, _ := runCLI(t, nil, "sweep-prep", repo, "--base", "main", "--home", home)
	if code != 0 || !strings.Contains(spHuman, "branch") || !strings.Contains(spHuman, "changes") {
		t.Errorf("unexpected sweep-prep human: code=%d out=%q", code, spHuman)
	}

	// 3. sweep-prep --baseline + --max-bytes
	baseOut := filepath.Join(makeTempDirResolved(t), "baseline.md")
	code, bJSON, errOut := runCLI(t, nil,
		"sweep-prep", repo,
		"--baseline",
		"--max-bytes", "50000",
		"--out", baseOut,
		"--home", home,
		"--json",
	)
	if code != 0 || !strings.Contains(bJSON, `"baseline": true`) {
		t.Fatalf("sweep-prep --baseline --json failed: code=%d out=%s err=%s", code, bJSON, errOut)
	}
	code, bHuman, _ := runCLI(t, nil, "sweep-prep", repo, "--baseline", "--home", home)
	if code != 0 || !strings.Contains(bHuman, "baseline") || !strings.Contains(bHuman, "chunk_1") {
		t.Errorf("unexpected sweep-prep --baseline human: code=%d out=%q", code, bHuman)
	}

	// sweep-prep flag conflict errors
	conflictCases := [][]string{
		{"sweep-prep", repo, "--max-bytes", "1000", "--json"},
		{"sweep-prep", repo, "--baseline", "--prev-sha", "HEAD", "--json"},
		{"sweep-prep", repo, "--baseline", "--grep", "foo", "--json"},
		{"sweep-prep", repo, "--baseline", "--no-auto-refs", "--json"},
		{"sweep-prep", repo, "--baseline", "--no-prescreens", "--json"},
		{"sweep-prep", repo, "--out", "   ", "--json"},
	}
	for _, args := range conflictCases {
		code, errJSON, _ := runCLI(t, nil, args...)
		if code != 1 || !strings.Contains(errJSON, `"ok": false`) {
			t.Errorf("%v expected exit 1 JSON error, got code=%d out=%q", args, code, errJSON)
		}
	}
}

func TestStage5DoctorModesAndRuntimeCheck(t *testing.T) {
	t.Parallel()
	repoRoot := findRepoRoot(t)
	docHome := makeTempDirResolved(t)
	setupSkillsHome(t, docHome)

	code, out, errOut := runCLI(t, nil, "install-global", "--kit-root", repoRoot, "--home", docHome, "--harnesses", "claude", "--json")
	if code != 0 {
		t.Fatalf("install-global for doctor test failed: %d %s %s", code, out, errOut)
	}

	assertDoctorMode := func(label, targetRepo, homeDir string, wantCode int) map[string]any {
		t.Helper()
		code, out, errOut := runCLI(t, nil, "doctor", targetRepo, "--kit-root", repoRoot, "--home", homeDir, "--min-free-disk-gb", "0", "--json")
		if code != wantCode {
			t.Fatalf("[%s] exit=%d, want %d (out=%s err=%s)", label, code, wantCode, out, errOut)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("[%s] invalid JSON: %v\n%s", label, err, out)
		}
		if len(payload) != 3 {
			t.Errorf("[%s] expected 3 top-level keys (ok, repo, checks), got %d: %v", label, len(payload), payload)
		}
		checksRaw, ok := payload["checks"].([]any)
		if !ok || len(checksRaw) == 0 {
			t.Fatalf("[%s] expected non-empty checks array, got %v", label, payload["checks"])
		}
		foundRuntime := false
		for _, item := range checksRaw {
			m, _ := item.(map[string]any)
			if m["name"] == "runtime" && m["status"] == "PASS" {
				foundRuntime = true
			}
			if m["name"] == "python_version" {
				t.Errorf("[%s] unexpected obsolete python_version check in Go binary doctor output", label)
			}
		}
		if !foundRuntime {
			t.Errorf("[%s] missing PASS runtime check in %s", label, out)
		}
		return payload
	}

	// Project Mode
	projRepo := filepath.Join(makeTempDirResolved(t), "doc_proj")
	setupProjectGitRepo(t, projRepo)
	projPayload := assertDoctorMode("doctor project", projRepo, docHome, 0)
	if projPayload["ok"] != true {
		t.Errorf("doctor project ok = %v, want true", projPayload["ok"])
	}

	// Global Mode
	globalDir := makeTempDirResolved(t)
	globalPayload := assertDoctorMode("doctor global", globalDir, docHome, 0)
	if globalPayload["ok"] != true {
		t.Errorf("doctor global ok = %v, want true", globalPayload["ok"])
	}

	// Excluded Mode
	exclHome := makeTempDirResolved(t)
	exclDir := filepath.Join(makeTempDirResolved(t), "doc_excl")
	if err := os.MkdirAll(exclDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, nil, "user-config", "init", "--home", exclHome, "--exclude-path", exclDir, "--json")
	if code != 0 {
		t.Fatalf("user-config init for excluded doctor failed: %d %s %s", code, out, errOut)
	}
	exclPayload := assertDoctorMode("doctor excluded", exclDir, exclHome, 0)
	if exclPayload["ok"] != true {
		t.Errorf("doctor excluded ok = %v, want true", exclPayload["ok"])
	}
}

func TestStage5DoctorKitRootValidationAndCycles(t *testing.T) {
	t.Parallel()
	home := makeTempDirResolved(t)
	setupSkillsHome(t, home)
	repo := filepath.Join(makeTempDirResolved(t), "doctor_kit_repo")
	setupProjectGitRepo(t, repo)

	tmp := makeTempDirResolved(t)

	assertKitManifestsFail := func(t *testing.T, label, kitRoot string) {
		t.Helper()
		code, out, errOut := runCLI(
			t,
			nil,
			"doctor", repo,
			"--kit-root", kitRoot,
			"--home", home,
			"--min-free-gb", "0",
			"--allow-missing-specialists",
			"--json",
		)
		if code != 1 {
			t.Fatalf("%s: expected exit code 1, got %d (out=%s err=%s)", label, code, out, errOut)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("%s: invalid JSON output: %v\n%s", label, err, out)
		}
		if _, hasErr := payload["error"]; hasErr {
			t.Fatalf("%s: expected structured doctor report (not fatal error envelope), got %s", label, out)
		}
		if payload["ok"] != false {
			t.Errorf("%s: expected ok=false, got %v", label, payload["ok"])
		}
		checksRaw, ok := payload["checks"].([]any)
		if !ok || len(checksRaw) == 0 {
			t.Fatalf("%s: expected non-empty checks array, got %v", label, payload["checks"])
		}
		foundFail := false
		for _, item := range checksRaw {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if m["name"] == "kit_manifests" && m["status"] == "FAIL" {
				foundFail = true
				break
			}
		}
		if !foundFail {
			t.Errorf("%s: expected kit_manifests FAIL inside checks, got %s", label, out)
		}
	}

	// 1. Regular file passed to --kit-root emits kit_manifests FAIL inside checks.
	regularFile := filepath.Join(tmp, "not_a_dir.txt")
	if err := os.WriteFile(regularFile, []byte("plain file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertKitManifestsFail(t, "regular-file --kit-root", regularFile)

	if runtime.GOOS != "windows" {
		// 2. Broken symlink passed to --kit-root emits kit_manifests FAIL inside checks.
		brokenLink := filepath.Join(tmp, "broken_kit_link")
		if err := os.Symlink(filepath.Join(tmp, "missing_kit_target"), brokenLink); err != nil {
			t.Fatal(err)
		}
		assertKitManifestsFail(t, "broken-symlink --kit-root", brokenLink)

		// 3. Symlink loop passed to --kit-root still fails closed with fatal error envelope.
		loopA := filepath.Join(tmp, "kit_loop_a")
		loopB := filepath.Join(tmp, "kit_loop_b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		code, loopOut, errOut := runCLI(
			t,
			nil,
			"doctor", repo,
			"--kit-root", loopA,
			"--home", home,
			"--min-free-gb", "0",
			"--json",
		)
		if code != 1 {
			t.Fatalf("symlink-loop --kit-root: expected exit 1, got %d (out=%s err=%s)", code, loopOut, errOut)
		}
		var loopPayload map[string]any
		if err := json.Unmarshal([]byte(loopOut), &loopPayload); err != nil {
			t.Fatalf("symlink-loop --kit-root: invalid JSON: %v\n%s", err, loopOut)
		}
		if loopPayload["ok"] != false || loopPayload["error"] == nil {
			t.Errorf("symlink-loop --kit-root: expected fatal ok=false error envelope, got %s", loopOut)
		}
		if _, hasChecks := loopPayload["checks"]; hasChecks {
			t.Errorf("symlink-loop --kit-root: should abort before checks, got %s", loopOut)
		}
	}
}

func TestDoctorAndCheckTestsCLIRedactSecrets(t *testing.T) {
	t.Parallel()
	tok := "ghp_" + strings.Repeat("C1iR3d4ct", 4) + "99"

	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	setupSkillsHome(t, home)

	// Embed a high-confidence secret token in the repo directory name, a test filename/function name,
	// a doc-reader reference, and a missing tests doc section so both `doctor` and `check-tests`
	// exercise JSON and human output redaction end-to-end.
	repo := filepath.Join(tmp, "repo_"+tok)
	setupProjectGitRepo(t, repo)

	secretTestRel := "tests/test_" + tok + ".py"
	writeFixtureFile(t, repo, secretTestRel,
		"from pathlib import Path\n"+
			"def test_secret_"+tok+"():\n"+
			"    _ = Path(\"docs/README_"+tok+".md\").read_text()\n",
	)
	writeFixtureFile(t, repo, "docs/tests.md",
		"# Tests\n\n### tests/test_app.py\n\n- `test_add`: basic.\n\n### tests/extra_"+tok+".py\n\n- `test_extra_"+tok+"`: stale.\n",
	)

	// 1. doctor --json: must preserve exact 3-key {ok, repo, checks} contract AND redact secret.
	code, docJSON, errOut := runCLI(
		t, nil,
		"doctor", repo,
		"--home", home,
		"--min-free-gb", "0",
		"--allow-missing-specialists",
		"--json",
	)
	if code != 0 && code != 1 {
		t.Fatalf("doctor --json unexpected exit=%d out=%s err=%s", code, docJSON, errOut)
	}
	if strings.Contains(docJSON, tok) || strings.Contains(errOut, tok) {
		t.Fatalf("doctor --json leaked secret token:\nout=%s\nerr=%s", docJSON, errOut)
	}
	if !strings.Contains(docJSON, "REDACTED") {
		t.Fatalf("doctor --json expected redaction marker in output:\nout=%s", docJSON)
	}
	var docPayload map[string]any
	if err := json.Unmarshal([]byte(docJSON), &docPayload); err != nil {
		t.Fatalf("doctor --json invalid JSON: %v\n%s", err, docJSON)
	}
	if len(docPayload) != 3 {
		t.Fatalf("doctor --json must preserve exact 3-key contract {ok, repo, checks}, got %d: %v", len(docPayload), docPayload)
	}
	for _, k := range []string{"ok", "repo", "checks"} {
		if _, ok := docPayload[k]; !ok {
			t.Fatalf("doctor --json missing key %q", k)
		}
	}

	// 2. doctor human table output: must redact secret from check details.
	_, docHuman, docHumanErr := runCLI(
		t, nil,
		"doctor", repo,
		"--home", home,
		"--min-free-gb", "0",
		"--allow-missing-specialists",
	)
	if strings.Contains(docHuman, tok) || strings.Contains(docHumanErr, tok) {
		t.Fatalf("doctor human output leaked secret token:\nout=%s\nerr=%s", docHuman, docHumanErr)
	}

	// 3. check-tests --json & human table output: must redact secret across repo, missing, extra, doc_readers.
	code, ctJSON, ctErr := runCLI(t, nil, "check-tests", repo, "--json")
	if code != 1 {
		t.Fatalf("check-tests --json expected exit 1 on parity/doc-reader failures, got %d (out=%s err=%s)", code, ctJSON, ctErr)
	}
	if strings.Contains(ctJSON, tok) || strings.Contains(ctErr, tok) {
		t.Fatalf("check-tests --json leaked secret token:\nout=%s\nerr=%s", ctJSON, ctErr)
	}
	if !strings.Contains(ctJSON, "REDACTED") {
		t.Fatalf("check-tests --json expected redaction marker:\nout=%s", ctJSON)
	}
	_, ctHuman, ctHumanErr := runCLI(t, nil, "check-tests", repo)
	if strings.Contains(ctHuman, tok) || strings.Contains(ctHumanErr, tok) {
		t.Fatalf("check-tests human output leaked secret token:\nout=%s\nerr=%s", ctHuman, ctHumanErr)
	}
	if !strings.Contains(ctHuman, "REDACTED") {
		t.Fatalf("check-tests human output expected redaction marker:\nout=%s", ctHuman)
	}

	// 4. check-tests --scaffold (--json and human): must redact secret in scaffold_markdown and missing_by_file.
	_, scJSON, scErr := runCLI(t, nil, "check-tests", repo, "--scaffold", "--json")
	if strings.Contains(scJSON, tok) || strings.Contains(scErr, tok) {
		t.Fatalf("check-tests --scaffold --json leaked secret token:\nout=%s\nerr=%s", scJSON, scErr)
	}
	if !strings.Contains(scJSON, "REDACTED") {
		t.Fatalf("check-tests --scaffold --json expected redaction marker:\nout=%s", scJSON)
	}
	_, scHuman, scHumanErr := runCLI(t, nil, "check-tests", repo, "--scaffold")
	if strings.Contains(scHuman, tok) || strings.Contains(scHumanErr, tok) {
		t.Fatalf("check-tests --scaffold human output leaked secret token:\nout=%s\nerr=%s", scHuman, scHumanErr)
	}
	if !strings.Contains(scHuman, "REDACTED") {
		t.Fatalf("check-tests --scaffold human output expected redaction marker:\nout=%s", scHuman)
	}

	// 5. check-tests --doc-readers-only (--json and human): must redact secret.
	code, drJSON, drErr := runCLI(t, nil, "check-tests", repo, "--doc-readers-only", "--json")
	if code != 1 {
		t.Fatalf("check-tests --doc-readers-only --json expected exit 1, got %d (out=%s err=%s)", code, drJSON, drErr)
	}
	if strings.Contains(drJSON, tok) || strings.Contains(drErr, tok) {
		t.Fatalf("check-tests --doc-readers-only --json leaked secret token:\nout=%s\nerr=%s", drJSON, drErr)
	}
	if !strings.Contains(drJSON, "REDACTED") {
		t.Fatalf("check-tests --doc-readers-only --json expected redaction marker:\nout=%s", drJSON)
	}
	_, drHuman, drHumanErr := runCLI(t, nil, "check-tests", repo, "--doc-readers-only")
	if strings.Contains(drHuman, tok) || strings.Contains(drHumanErr, tok) {
		t.Fatalf("check-tests --doc-readers-only human output leaked secret token:\nout=%s\nerr=%s", drHuman, drHumanErr)
	}
	if !strings.Contains(drHuman, "REDACTED") {
		t.Fatalf("check-tests --doc-readers-only human output expected redaction marker:\nout=%s", drHuman)
	}
}

func TestInitDetectAndScaffoldCICLIRedactSecrets(t *testing.T) {
	t.Parallel()
	tok := "ghp_" + strings.Repeat("D3t3ctC1i", 4) + "77"
	secretBranch := "main-" + tok

	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	setupSkillsHome(t, home)

	// Embed a realistic secret token in the repo directory path, origin/HEAD default branch,
	// and a discovered test root directory so `init --detect`, `init`, and `scaffold-ci`
	// exercise JSON and human output redaction end-to-end.
	repo := filepath.Join(tmp, "repo_"+tok)
	initGitFixture(t, repo, secretBranch)
	writeFixtureFile(t, repo, "tests_"+tok+"/test_app.py", "def test_ok():\n    assert True\n")
	runGitFixture(t, repo, "add", ".")
	runGitFixture(t, repo, "commit", "-m", "initial commit")
	runGitFixture(t, repo, "update-ref", "refs/remotes/origin/"+secretBranch, "HEAD")
	runGitFixture(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/"+secretBranch)

	// 1. `stewardkit init --detect --json`: must redact token across repo, branch, test roots, and recommended command.
	code, detJSON, detErr := runCLI(t, nil, "init", "--detect", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("init --detect --json failed (code=%d): out=%s err=%s", code, detJSON, detErr)
	}
	if strings.Contains(detJSON, tok) || strings.Contains(detErr, tok) {
		t.Fatalf("init --detect --json leaked secret token:\nout=%s\nerr=%s", detJSON, detErr)
	}
	if !strings.Contains(detJSON, "REDACTED") {
		t.Fatalf("init --detect --json expected redaction marker:\nout=%s", detJSON)
	}
	var detPayload map[string]any
	if err := json.Unmarshal([]byte(detJSON), &detPayload); err != nil {
		t.Fatalf("init --detect --json invalid JSON: %v\n%s", err, detJSON)
	}
	if detPayload["ok"] != true || detPayload["detect"] != true {
		t.Fatalf("init --detect --json unexpected envelope flags: %+v", detPayload)
	}
	for _, field := range []string{"repo", "default_branch", "recommended_default_branch", "recommended_command"} {
		val, ok := detPayload[field].(string)
		if !ok || !strings.Contains(val, "REDACTED") {
			t.Errorf("init --detect --json field %q expected redacted string, got %#v", field, detPayload[field])
		}
	}

	// 2. `stewardkit init --detect` human table: must redact token across repo, git branch, test roots, and recommended command.
	code, detHuman, detHumanErr := runCLI(t, nil, "init", "--detect", repo, "--home", home)
	if code != 0 {
		t.Fatalf("init --detect human failed (code=%d): out=%s err=%s", code, detHuman, detHumanErr)
	}
	if strings.Contains(detHuman, tok) || strings.Contains(detHumanErr, tok) {
		t.Fatalf("init --detect human output leaked secret token:\nout=%s\nerr=%s", detHuman, detHumanErr)
	}
	if !strings.Contains(detHuman, "REDACTED") {
		t.Fatalf("init --detect human output expected redaction marker:\nout=%s", detHuman)
	}

	// 3. `stewardkit init --json`: initializes Project Mode with secret branch/repo path while redacting JSON output.
	code, initJSON, initErr := runCLI(
		t, nil,
		"init", repo,
		"--profile", "standard",
		"--harnesses", "claude",
		"--default-branch", secretBranch,
		"--json",
	)
	if code != 0 {
		t.Fatalf("init --json failed (code=%d): out=%s err=%s", code, initJSON, initErr)
	}
	if strings.Contains(initJSON, tok) || strings.Contains(initErr, tok) {
		t.Fatalf("init --json leaked secret token:\nout=%s\nerr=%s", initJSON, initErr)
	}
	if !strings.Contains(initJSON, "REDACTED") {
		t.Fatalf("init --json expected redaction marker:\nout=%s", initJSON)
	}
	var initPayload map[string]any
	if err := json.Unmarshal([]byte(initJSON), &initPayload); err != nil {
		t.Fatalf("init --json invalid JSON: %v\n%s", err, initJSON)
	}
	for _, field := range []string{"repo", "config"} {
		val, ok := initPayload[field].(string)
		if !ok || !strings.Contains(val, "REDACTED") {
			t.Errorf("init --json field %q expected redacted string, got %#v", field, initPayload[field])
		}
	}

	// 4. `stewardkit scaffold-ci --json` (dry-run and real write): must redact token in repo and base_branch.
	code, ciDryJSON, ciDryErr := runCLI(t, nil, "scaffold-ci", repo, "--base-branch", secretBranch, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("scaffold-ci --dry-run --json failed (code=%d): out=%s err=%s", code, ciDryJSON, ciDryErr)
	}
	if strings.Contains(ciDryJSON, tok) || strings.Contains(ciDryErr, tok) {
		t.Fatalf("scaffold-ci --dry-run --json leaked secret token:\nout=%s\nerr=%s", ciDryJSON, ciDryErr)
	}
	if !strings.Contains(ciDryJSON, "REDACTED") {
		t.Fatalf("scaffold-ci --dry-run --json expected redaction marker:\nout=%s", ciDryJSON)
	}
	var ciPayload map[string]any
	if err := json.Unmarshal([]byte(ciDryJSON), &ciPayload); err != nil {
		t.Fatalf("scaffold-ci --dry-run --json invalid JSON: %v\n%s", err, ciDryJSON)
	}
	if ciPayload["ok"] != true {
		t.Fatalf("scaffold-ci --dry-run --json expected ok=true, got %+v", ciPayload)
	}
	for _, field := range []string{"repo", "base_branch"} {
		val, ok := ciPayload[field].(string)
		if !ok || !strings.Contains(val, "REDACTED") {
			t.Errorf("scaffold-ci --dry-run --json field %q expected redacted string, got %#v", field, ciPayload[field])
		}
	}

	// 5. `stewardkit scaffold-ci` human table: must never leak secret token.
	code, ciHuman, ciHumanErr := runCLI(t, nil, "scaffold-ci", repo, "--base-branch", secretBranch, "--dry-run")
	if code != 0 {
		t.Fatalf("scaffold-ci --dry-run human failed (code=%d): out=%s err=%s", code, ciHuman, ciHumanErr)
	}
	if strings.Contains(ciHuman, tok) || strings.Contains(ciHumanErr, tok) {
		t.Fatalf("scaffold-ci --dry-run human output leaked secret token:\nout=%s\nerr=%s", ciHuman, ciHumanErr)
	}

	// 6. `stewardkit scaffold-ci` error path (invalid base-branch embedding token): both JSON and human error details must redact.
	badBranch := "bad branch " + tok
	code, ciErrJSON, ciErrStderr := runCLI(t, nil, "scaffold-ci", repo, "--base-branch", badBranch, "--json")
	if code == 0 {
		t.Fatalf("scaffold-ci invalid --base-branch expected non-zero exit")
	}
	if strings.Contains(ciErrJSON, tok) || strings.Contains(ciErrStderr, tok) {
		t.Fatalf("scaffold-ci error --json leaked secret token:\nout=%s\nerr=%s", ciErrJSON, ciErrStderr)
	}
	code, ciErrHumanOut, ciErrHumanErr := runCLI(t, nil, "scaffold-ci", repo, "--base-branch", badBranch)
	if code == 0 {
		t.Fatalf("scaffold-ci invalid --base-branch human expected non-zero exit")
	}
	if strings.Contains(ciErrHumanOut, tok) || strings.Contains(ciErrHumanErr, tok) {
		t.Fatalf("scaffold-ci error human leaked secret token:\nout=%s\nerr=%s", ciErrHumanOut, ciErrHumanErr)
	}

	// 7. `stewardkit config` & `stewardkit user-config show` (JSON + human): must redact secrets
	// embedded in git.default_branch, hygiene.disk_check_path, projectless.exclude_paths, and
	// recommended_specialist_catalog.
	cfgHome := filepath.Join(tmp, "cfg_home")
	exclPath := filepath.Join(tmp, "excluded_"+tok)
	diskPath := filepath.Join(tmp, "disk_"+tok)
	repoCatalog := "https://catalog.internal/" + tok
	userCatalog := "https://user-catalog.internal/" + tok

	code, ucInitJSON, ucInitErr := runCLI(
		t, nil,
		"user-config", "init",
		"--home", cfgHome,
		"--exclude-path", exclPath,
		"--recommended-specialist-catalog", userCatalog,
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init --json failed (code=%d): out=%s err=%s", code, ucInitJSON, ucInitErr)
	}
	if strings.Contains(ucInitJSON, tok) || strings.Contains(ucInitErr, tok) {
		t.Fatalf("user-config init --json leaked secret token:\nout=%s\nerr=%s", ucInitJSON, ucInitErr)
	}

	// Populate hygiene.disk_check_path in the user config file too so user-config show covers it.
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: cfgHome})
	if err != nil {
		t.Fatalf("UserConfigPath failed: %v", err)
	}
	rawUC, err := os.ReadFile(ucPath)
	if err != nil {
		t.Fatalf("read user config failed: %v", err)
	}
	updatedUC := strings.Replace(
		string(rawUC),
		"[stewardkit.hygiene]\n",
		"[stewardkit.hygiene]\ndisk_check_path = \""+filepath.ToSlash(diskPath)+"\"\n",
		1,
	)
	if updatedUC == string(rawUC) {
		t.Fatalf("expected [stewardkit.hygiene] header in user config:\n%s", string(rawUC))
	}
	if err := os.WriteFile(ucPath, []byte(updatedUC), 0o600); err != nil {
		t.Fatalf("update user config failed: %v", err)
	}

	// Re-init repo with secret disk_check_path and recommended_specialist_catalog.
	code, reInitJSON, reInitErr := runCLI(
		t, nil,
		"init", repo,
		"--force",
		"--profile", "standard",
		"--harnesses", "claude",
		"--default-branch", secretBranch,
		"--disk-check-path", diskPath,
		"--recommended-specialist-catalog", repoCatalog,
		"--json",
	)
	if code != 0 {
		t.Fatalf("init --force --json failed (code=%d): out=%s err=%s", code, reInitJSON, reInitErr)
	}
	if strings.Contains(reInitJSON, tok) || strings.Contains(reInitErr, tok) {
		t.Fatalf("init --force --json leaked secret token:\nout=%s\nerr=%s", reInitJSON, reInitErr)
	}

	code, cfgJSON, cfgErr := runCLI(t, nil, "config", repo, "--home", cfgHome, "--json")
	if code != 0 {
		t.Fatalf("config --json failed (code=%d): out=%s err=%s", code, cfgJSON, cfgErr)
	}
	if strings.Contains(cfgJSON, tok) || strings.Contains(cfgErr, tok) {
		t.Fatalf("config --json leaked secret token:\nout=%s\nerr=%s", cfgJSON, cfgErr)
	}
	var cfgPayload struct {
		Projectless struct {
			ExcludePaths []string `json:"exclude_paths"`
		} `json:"projectless"`
		Config struct {
			RecommendedSpecialistCatalog string `json:"recommended_specialist_catalog"`
			Git                          struct {
				DefaultBranch string `json:"default_branch"`
			} `json:"git"`
			Hygiene struct {
				DiskCheckPath string `json:"disk_check_path"`
			} `json:"hygiene"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(cfgJSON), &cfgPayload); err != nil {
		t.Fatalf("config --json invalid JSON: %v\n%s", err, cfgJSON)
	}
	if !strings.Contains(cfgPayload.Config.Git.DefaultBranch, "REDACTED") {
		t.Errorf("config --json git.default_branch expected redacted value, got %q", cfgPayload.Config.Git.DefaultBranch)
	}
	if !strings.Contains(cfgPayload.Config.Hygiene.DiskCheckPath, "REDACTED") {
		t.Errorf("config --json hygiene.disk_check_path expected redacted value, got %q", cfgPayload.Config.Hygiene.DiskCheckPath)
	}
	if !strings.Contains(cfgPayload.Config.RecommendedSpecialistCatalog, "REDACTED") {
		t.Errorf("config --json recommended_specialist_catalog expected redacted value, got %q", cfgPayload.Config.RecommendedSpecialistCatalog)
	}
	if len(cfgPayload.Projectless.ExcludePaths) == 0 || !strings.Contains(cfgPayload.Projectless.ExcludePaths[0], "REDACTED") {
		t.Errorf("config --json projectless.exclude_paths expected redacted value, got %#v", cfgPayload.Projectless.ExcludePaths)
	}

	code, cfgHuman, cfgHumanErr := runCLI(t, nil, "config", repo, "--home", cfgHome)
	if code != 0 {
		t.Fatalf("config human failed (code=%d): out=%s err=%s", code, cfgHuman, cfgHumanErr)
	}
	if strings.Contains(cfgHuman, tok) || strings.Contains(cfgHumanErr, tok) {
		t.Fatalf("config human leaked secret token:\nout=%s\nerr=%s", cfgHuman, cfgHumanErr)
	}
	if !strings.Contains(cfgHuman, "REDACTED") {
		t.Fatalf("config human expected redaction marker:\nout=%s", cfgHuman)
	}

	code, ucShowJSON, ucShowErr := runCLI(t, nil, "user-config", "show", "--home", cfgHome, "--json")
	if code != 0 {
		t.Fatalf("user-config show --json failed (code=%d): out=%s err=%s", code, ucShowJSON, ucShowErr)
	}
	if strings.Contains(ucShowJSON, tok) || strings.Contains(ucShowErr, tok) {
		t.Fatalf("user-config show --json leaked secret token:\nout=%s\nerr=%s", ucShowJSON, ucShowErr)
	}
	var ucShowPayload struct {
		OK     bool `json:"ok"`
		Config struct {
			RecommendedSpecialistCatalog string `json:"recommended_specialist_catalog"`
			Hygiene                      struct {
				DiskCheckPath string `json:"disk_check_path"`
			} `json:"hygiene"`
			Projectless struct {
				ExcludePaths []string `json:"exclude_paths"`
			} `json:"projectless"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(ucShowJSON), &ucShowPayload); err != nil {
		t.Fatalf("user-config show --json invalid JSON: %v\n%s", err, ucShowJSON)
	}
	if !ucShowPayload.OK {
		t.Errorf("user-config show --json expected ok=true, got false")
	}
	if !strings.Contains(ucShowPayload.Config.RecommendedSpecialistCatalog, "REDACTED") {
		t.Errorf("user-config show --json recommended_specialist_catalog expected redacted value, got %q", ucShowPayload.Config.RecommendedSpecialistCatalog)
	}
	if !strings.Contains(ucShowPayload.Config.Hygiene.DiskCheckPath, "REDACTED") {
		t.Errorf("user-config show --json hygiene.disk_check_path expected redacted value, got %q", ucShowPayload.Config.Hygiene.DiskCheckPath)
	}
	if len(ucShowPayload.Config.Projectless.ExcludePaths) == 0 || !strings.Contains(ucShowPayload.Config.Projectless.ExcludePaths[0], "REDACTED") {
		t.Errorf("user-config show --json projectless.exclude_paths expected redacted value, got %#v", ucShowPayload.Config.Projectless.ExcludePaths)
	}

	code, ucShowHuman, ucShowHumanErr := runCLI(t, nil, "user-config", "show", "--home", cfgHome)
	if code != 0 {
		t.Fatalf("user-config show human failed (code=%d): out=%s err=%s", code, ucShowHuman, ucShowHumanErr)
	}
	if strings.Contains(ucShowHuman, tok) || strings.Contains(ucShowHumanErr, tok) {
		t.Fatalf("user-config show human leaked secret token:\nout=%s\nerr=%s", ucShowHuman, ucShowHumanErr)
	}
	if !strings.Contains(ucShowHuman, "REDACTED") {
		t.Fatalf("user-config show human expected redaction marker:\nout=%s", ucShowHuman)
	}
}

func TestSweepStampAndVerifyCLI(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "sweep-cli-home-sentinel")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	repo := filepath.Join(tmp, "receipt_cli_repo")
	setupProjectGitRepo(t, repo)

	// Add a base helper on main and a near-identical clone on the feature branch so
	// sweep-prep requires refactoring alongside code-review and triage.
	basePy := `def normalize_entries(records, min_score, max_score):
    accepted = []
    for entry in records:
        if entry >= min_score and entry <= max_score:
            accepted.append(entry * 2)
    if len(accepted) > 10:
        accepted = accepted[:10]
    total = sum(accepted)
    return total, accepted
`
	runGitFixture(t, repo, "checkout", "main")
	writeFixtureFile(t, repo, "src/base_calc.py", basePy)
	runGitFixture(t, repo, "add", ".")
	runGitFixture(t, repo, "commit", "-m", "add base_calc on main")
	runGitFixture(t, repo, "checkout", "-b", "feat/cli-receipt-flow")

	clonePy := `def filter_scores(items, low_bound, high_bound):
    kept = []
    for score in items:
        if score >= low_bound and score <= high_bound:
            kept.append(score * 2)
    if len(kept) > 10:
        kept = kept[:10]
    amount = sum(kept)
    return amount, kept
`
	writeFixtureFile(t, repo, "src/clone_calc.py", clonePy)
	runGitFixture(t, repo, "add", ".")
	runGitFixture(t, repo, "commit", "-m", "add clone triggering refactoring pass")

	// 1. sweep-prep records pending receipt with required_review_passes including refactoring.
	code, spOut, spErr := runCLI(t, nil, "sweep-prep", repo, "--home", home, "--no-skills", "--json")
	if code != 0 {
		t.Fatalf("sweep-prep --json failed (code=%d): out=%s err=%s", code, spOut, spErr)
	}
	var spPayload struct {
		OK                   bool     `json:"ok"`
		NonExemptTreeHash    string   `json:"non_exempt_tree_hash"`
		RequiredReviewPasses []string `json:"required_review_passes"`
	}
	if err := json.Unmarshal([]byte(spOut), &spPayload); err != nil {
		t.Fatalf("sweep-prep invalid JSON: %v\n%s", err, spOut)
	}
	if !spPayload.OK || len(spPayload.NonExemptTreeHash) != 64 {
		t.Fatalf("unexpected sweep-prep receipt fields: %+v", spPayload)
	}
	joinedPasses := strings.Join(spPayload.RequiredReviewPasses, ",")
	for _, wantPass := range []string{"code-review", "refactoring", "triage"} {
		if !strings.Contains(joinedPasses, wantPass) {
			t.Fatalf("sweep-prep required_review_passes=%v missing %q", spPayload.RequiredReviewPasses, wantPass)
		}
	}

	// 2. sweep-verify before stamping exits 1 with missing passes.
	code, svPreOut, _ := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home, "--json")
	if code != 1 || !strings.Contains(svPreOut, `"refactoring"`) {
		t.Fatalf("sweep-verify pre-stamp expected exit 1 missing refactoring, got code=%d out=%s", code, svPreOut)
	}

	// 3. Stamp code-review + triage (omitting refactoring) -> sweep-verify FAILS naming refactoring.
	code, st1Out, st1Err := runCLI(t, nil,
		"sweep-stamp", "--repo", repo, "--home", home,
		"--pass", "code-review", "--agent-id", "rev-cli-1", "--loaded-skill", "code-reviewer", "--findings", "0", "--json",
	)
	if code != 0 || !strings.Contains(st1Out, `"ok": true`) {
		t.Fatalf("sweep-stamp code-review failed: code=%d out=%s err=%s", code, st1Out, st1Err)
	}
	code, st2Out, st2Err := runCLI(t, nil,
		"sweep-stamp", "--repo", repo, "--home", home,
		"--pass", "triage", "--agent-id", "tri-cli-1", "--loaded-skill", "triage-specialist", "--findings", "0",
	)
	if code != 0 || !strings.Contains(st2Out, "PASS") || !strings.Contains(st2Out, "refactoring") {
		t.Fatalf("sweep-stamp triage human failed: code=%d out=%s err=%s", code, st2Out, st2Err)
	}

	code, svMissRefOut, _ := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home, "--json")
	if code != 1 || !strings.Contains(svMissRefOut, `"missing_passes": [`) || !strings.Contains(svMissRefOut, `"refactoring"`) {
		t.Fatalf("sweep-verify missing refactoring expected exit 1, got code=%d out=%s", code, svMissRefOut)
	}

	// 4. Stamp refactoring cleanly -> sweep-verify (JSON + human) PASSES!
	code, st3Out, st3Err := runCLI(t, nil,
		"sweep-stamp", "--repo", repo, "--home", home,
		"--pass", "refactoring", "--agent-id", "ref-cli-1", "--loaded-skill", "refactoring-specialist", "--findings", "0", "--json",
	)
	if code != 0 || !strings.Contains(st3Out, `"missing_passes": []`) {
		t.Fatalf("sweep-stamp refactoring failed: code=%d out=%s err=%s", code, st3Out, st3Err)
	}
	code, svPassJSON, svPassErr := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home, "--json")
	if code != 0 || !strings.Contains(svPassJSON, `"ok": true`) {
		t.Fatalf("sweep-verify PASS --json failed: code=%d out=%s err=%s", code, svPassJSON, svPassErr)
	}
	code, svPassHuman, _ := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home)
	if code != 0 || !strings.Contains(svPassHuman, "PASS") {
		t.Fatalf("sweep-verify PASS human failed: code=%d out=%s", code, svPassHuman)
	}

	// 5. Exempt-only docs/findings.md commit -> sweep-verify STILL PASSES!
	code, compExemptOut, compExemptErr := runCLI(t, nil,
		"findings", "complete", repo,
		"--summary", "All passes clean (exempt ledger update)",
		"--home", home,
		"--json",
	)
	if code != 0 {
		t.Fatalf("findings complete exempt update failed: code=%d out=%s err=%s", code, compExemptOut, compExemptErr)
	}
	runGitFixture(t, repo, "add", "docs/findings.md")
	runGitFixture(t, repo, "commit", "-m", "update exempt findings ledger")
	code, svExemptOut, _ := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home, "--json")
	if code != 0 || !strings.Contains(svExemptOut, `"ok": true`) {
		t.Fatalf("sweep-verify after exempt commit expected PASS, got code=%d out=%s", code, svExemptOut)
	}

	// 6. 1-line post-sweep non-exempt code edit -> sweep-verify FAILS immediately!
	writeFixtureFile(t, repo, "src/app.py", "def add(a: int, b: int) -> int:\n    return a + b + 1\n")
	runGitFixture(t, repo, "add", "src/app.py")
	runGitFixture(t, repo, "commit", "-m", "1-line post-sweep code edit")
	code, svStaleOut, _ := runCLI(t, nil, "sweep-verify", "--repo", repo, "--home", home, "--json")
	if code != 1 || !strings.Contains(svStaleOut, "no sweep receipt found") {
		t.Fatalf("sweep-verify after 1-line edit expected FAIL, got code=%d out=%s", code, svStaleOut)
	}

	// 7. Usage and operational error exit codes.
	if code, _, _ := runCLI(t, nil, "sweep-stamp", "--repo", repo); code != 2 {
		t.Errorf("sweep-stamp missing --pass expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(t, nil, "sweep-stamp", "--repo", repo, repo, "--pass", "code-review"); code != 2 {
		t.Errorf("sweep-stamp both --repo and positional repo expected exit 2, got %d", code)
	}
	code, badPassJSON, _ := runCLI(t, nil, "sweep-stamp", "--repo", repo, "--home", home, "--pass", "invalid-pass", "--json")
	if code != 1 || !strings.Contains(badPassJSON, `"ok": false`) {
		t.Errorf("sweep-stamp invalid pass expected exit 1 JSON error, got code=%d out=%s", code, badPassJSON)
	}
}
