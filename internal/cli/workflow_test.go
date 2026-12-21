package cli_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

func workflowCurrentBranch(t *testing.T, repo string) string {
	t.Helper()
	res, err := gitutil.RunGit(context.Background(), repo, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		t.Fatalf("git rev-parse --abbrev-ref HEAD: %v (%s)", err, res.Stderr)
	}
	return strings.TrimSpace(res.Stdout)
}

func setupWave5AProjectRepo(t *testing.T, extraTOML string) (repo, home string) {
	t.Helper()
	home = t.TempDir()
	repo = t.TempDir()

	initGitFixture(t, repo, "main")

	cfgTOML := `[stewardkit]
profile = "light"
harnesses = ["claude"]

[stewardkit.git]
default_branch = "main"
delivery_mode = "direct-merge"
merge_strategy = "squash"
push_policy = "on-delivery"
` + extraTOML

	if err := os.WriteFile(filepath.Join(repo, ".stewardkit.toml"), []byte(cfgTOML), 0o644); err != nil {
		t.Fatalf("write .stewardkit.toml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}

	runCLIJSONOK(t, "sync fixture", "sync", repo, "--json")

	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "initial commit")
	return repo, home
}

func decodeSingleJSONObject(t *testing.T, label, raw string) map[string]any {
	t.Helper()
	var payload map[string]any
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(raw)))
	if err := dec.Decode(&payload); err != nil {
		t.Fatalf("[%s] invalid JSON: %v\nraw=%s", label, err, raw)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		t.Fatalf("[%s] unexpected trailing JSON token\nraw=%s", label, raw)
	}
	return payload
}

func TestWave5AWorkflowCLICommands(t *testing.T) {
	t.Parallel()

	t.Run("BranchStartJSONHumanDryRunAndErrors", func(t *testing.T) {
		t.Parallel()
		repo, home := setupWave5AProjectRepo(t, "")

		// Dry-run JSON: previews without mutating branch.
		dryPayload := runCLIJSONOK(t, "branch start dry-run json",
			"branch", "start", "feat/demo", repo, "--dry-run", "--home", home, "--json",
		)
		if dryPayload["action"] != "would-create" {
			t.Errorf("dry-run action = %v, want would-create", dryPayload["action"])
		}
		if dryPayload["dry_run"] != true {
			t.Errorf("dry-run dry_run = %v, want true", dryPayload["dry_run"])
		}
		if dryPayload["branch"] != "feat/demo" {
			t.Errorf("dry-run branch = %v, want feat/demo", dryPayload["branch"])
		}
		if dryPayload["base_ref"] != "main" {
			t.Errorf("dry-run base_ref = %v, want main", dryPayload["base_ref"])
		}
		if cur := workflowCurrentBranch(t, repo); cur != "main" {
			t.Fatalf("branch after dry-run = %q, want main", cur)
		}

		// Dry-run human table.
		code, humanDry, errOut := runCLI(t, nil,
			"branch", "start", "feat/demo", repo, "--dry-run", "--home", home,
		)
		if code != 0 {
			t.Fatalf("branch start dry-run human failed (code=%d): stdout=%s stderr=%s", code, humanDry, errOut)
		}
		if !strings.Contains(humanDry, "[dry-run]") || !strings.Contains(humanDry, "would-create") || !strings.Contains(humanDry, "feat/demo") {
			t.Errorf("unexpected dry-run human output:\n%s", humanDry)
		}

		// Live create JSON with explicit --base.
		livePayload := runCLIJSONOK(t, "branch start live json",
			"branch", "start", "feat/demo", repo, "--base", "main", "--home", home, "--json",
		)
		if livePayload["action"] != "created" {
			t.Errorf("live action = %v, want created", livePayload["action"])
		}
		if sha, _ := livePayload["head_sha"].(string); len(sha) < 40 {
			t.Errorf("head_sha = %q, want 40-hex SHA", sha)
		}
		if cur := workflowCurrentBranch(t, repo); cur != "feat/demo" {
			t.Fatalf("branch after live start = %q, want feat/demo", cur)
		}

		// Live create human table (second feature branch).
		code, humanLive, errOut := runCLI(t, nil,
			"branch", "start", "feat/second", repo, "--home", home,
		)
		if code != 0 {
			t.Fatalf("branch start live human failed (code=%d): stdout=%s stderr=%s", code, humanLive, errOut)
		}
		if !strings.Contains(humanLive, "action=created") || !strings.Contains(humanLive, "feat/second") {
			t.Errorf("unexpected live human output:\n%s", humanLive)
		}

		// Blocked report (cannot create default branch name).
		code, blockedOut, _ := runCLI(t, nil,
			"branch", "start", "main", repo, "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("blocked branch start exit = %d, want 1", code)
		}
		blockedPayload := decodeSingleJSONObject(t, "branch start blocked", blockedOut)
		if blockedPayload["ok"] != false || blockedPayload["action"] != "blocked" {
			t.Errorf("blocked payload = %+v, want ok=false action=blocked", blockedPayload)
		}

		// Operational error envelope under --json (missing repo).
		missingRepo := filepath.Join(t.TempDir(), "does-not-exist")
		code, opOut, _ := runCLI(t, nil, "branch", "start", "feat/x", missingRepo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("missing repo exit = %d, want 1", code)
		}
		opPayload := decodeSingleJSONObject(t, "branch start op error", opOut)
		if opPayload["ok"] != false {
			t.Errorf("op error ok = %v, want false", opPayload["ok"])
		}
		if errMsg, _ := opPayload["error"].(string); strings.TrimSpace(errMsg) == "" {
			t.Errorf("op error missing non-empty error string: %+v", opPayload)
		}

		// Usage errors (exit 2): missing subcommand, missing <name>, unknown flag.
		for _, badArgs := range [][]string{
			{"branch"},
			{"branch", "start"},
			{"branch", "start", "--no-such-flag"},
		} {
			code, _, _ := runCLI(t, nil, badArgs...)
			if code != 2 {
				t.Errorf("%v returned exit %d, want 2", badArgs, code)
			}
		}
	})

	t.Run("CheckpointFlagsDryRunCommitProtectedAndErrors", func(t *testing.T) {
		t.Parallel()
		extraTOML := `
[stewardkit.bar]
protected_files = ["protected.txt"]
`
		repo, home := setupWave5AProjectRepo(t, extraTOML)
		if err := os.WriteFile(filepath.Join(repo, "protected.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repo, "add", "protected.txt")
		runGitFixture(t, repo, "commit", "-m", "add protected")

		runCLIJSONOK(t, "start cp branch", "branch", "start", "feat/cp", repo, "--home", home, "--json")

		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("alpha\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("beta\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Dry-run JSON with -m and repeatable --paths.
		dryPayload := runCLIJSONOK(t, "checkpoint dry-run json",
			"checkpoint", repo, "-m", "add a and b", "--paths", "a.txt", "--paths", "b.txt", "--dry-run", "--home", home, "--json",
		)
		if dryPayload["action"] != "would-commit" || dryPayload["dry_run"] != true {
			t.Errorf("checkpoint dry-run payload = %+v", dryPayload)
		}
		if staged, _ := dryPayload["staged_files"].([]any); len(staged) != 2 || staged[0] != "a.txt" || staged[1] != "b.txt" {
			t.Errorf("checkpoint dry-run staged_files = %+v, want [a.txt b.txt]", dryPayload["staged_files"])
		}

		// Dry-run human table.
		code, humanDry, errOut := runCLI(t, nil,
			"checkpoint", repo, "-m", "add a", "--paths", "a.txt", "--dry-run", "--home", home,
		)
		if code != 0 {
			t.Fatalf("checkpoint dry-run human failed (code=%d): %s %s", code, humanDry, errOut)
		}
		if !strings.Contains(humanDry, "[dry-run]") || !strings.Contains(humanDry, "would-commit") {
			t.Errorf("unexpected checkpoint dry-run human:\n%s", humanDry)
		}

		// Live commit with repeatable --paths.
		livePayload := runCLIJSONOK(t, "checkpoint live json",
			"checkpoint", repo, "-m", "add a and b", "--paths", "a.txt", "--paths", "b.txt", "--wip", "--home", home, "--json",
		)
		if livePayload["action"] != "committed" {
			t.Errorf("live checkpoint action = %v, want committed", livePayload["action"])
		}
		if sha, _ := livePayload["commit_sha"].(string); len(sha) < 40 {
			t.Errorf("commit_sha = %q, want 40-hex SHA", sha)
		}

		// Protected file blocked without --allow-protected, succeeds with --allow-protected.
		if err := os.WriteFile(filepath.Join(repo, "protected.txt"), []byte("v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, blockedOut, _ := runCLI(t, nil,
			"checkpoint", repo, "-m", "update protected", "--paths", "protected.txt", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("protected checkpoint without flag exit = %d, want 1", code)
		}
		blockedPayload := decodeSingleJSONObject(t, "checkpoint protected blocked", blockedOut)
		if blockedPayload["ok"] != false || blockedPayload["action"] != "blocked" {
			t.Errorf("blocked protected payload = %+v", blockedPayload)
		}

		code, humanOK, errOut := runCLI(t, nil,
			"checkpoint", repo, "-m", "update protected approved", "--paths", "protected.txt", "--allow-protected", "--home", home,
		)
		if code != 0 {
			t.Fatalf("protected checkpoint with --allow-protected failed (code=%d): %s %s", code, humanOK, errOut)
		}
		if !strings.Contains(humanOK, "action=committed") {
			t.Errorf("unexpected checkpoint human output:\n%s", humanOK)
		}

		// Operational error under --json (missing repo) and usage error (unknown flag).
		missingRepo := filepath.Join(t.TempDir(), "does-not-exist")
		code, opOut, _ := runCLI(t, nil, "checkpoint", missingRepo, "-m", "msg", "--home", home, "--json")
		if code != 1 {
			t.Fatalf("checkpoint missing repo exit = %d, want 1", code)
		}
		opPayload := decodeSingleJSONObject(t, "checkpoint op error", opOut)
		if opPayload["ok"] != false || strings.TrimSpace(opPayload["error"].(string)) == "" {
			t.Errorf("unexpected op error payload: %+v", opPayload)
		}
		if code, _, _ := runCLI(t, nil, "checkpoint", "--unknown-flag"); code != 2 {
			t.Errorf("checkpoint unknown flag exit = %d, want 2", code)
		}
	})

	t.Run("DeliverDirectMergeEndToEndAndFlagValidation", func(t *testing.T) {
		t.Parallel()
		repo, home := setupWave5AProjectRepo(t, "")

		// 1. branch start
		runCLIJSONOK(t, "e2e branch start", "branch", "start", "feat/ship", repo, "--home", home, "--json")

		// 2. edit & checkpoint
		if err := os.WriteFile(filepath.Join(repo, "ship.txt"), []byte("ready\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runCLIJSONOK(t, "e2e checkpoint",
			"checkpoint", repo, "-m", "feat: add ship.txt", "--paths", "ship.txt", "--home", home, "--json",
		)

		// 3. sweep-prep --freeze + sweep-stamp (required by check-delivery sweep_receipt)
		runCLIJSONOK(t, "e2e sweep-prep",
			"sweep-prep", repo, "--base", "main", "--freeze", "--home", home, "--json",
		)
		runCLIJSONOK(t, "e2e sweep-stamp",
			"sweep-stamp", "--repo", repo, "--base", "main", "--pass", "code-review", "--findings", "0", "--home", home, "--json",
		)

		// 4. deliver --dry-run (JSON)
		dryPayload := runCLIJSONOK(t, "e2e deliver dry-run json",
			"deliver", repo, "--base", "main", "--title", "feat: ship ready", "--skip-cleanup", "--dry-run", "--home", home, "--json",
		)
		if dryPayload["action"] != "would-direct-merge" || dryPayload["dry_run"] != true {
			t.Errorf("deliver dry-run payload = %+v", dryPayload)
		}
		if planned, _ := dryPayload["planned_steps"].([]any); len(planned) == 0 {
			t.Errorf("expected non-empty planned_steps in dry-run, got %+v", dryPayload["planned_steps"])
		}

		// 4. deliver --dry-run (human table)
		code, humanDry, errOut := runCLI(t, nil,
			"deliver", repo, "--base", "main", "--title", "feat: ship ready", "--dry-run", "--home", home,
		)
		if code != 0 {
			t.Fatalf("deliver dry-run human failed (code=%d): %s %s", code, humanDry, errOut)
		}
		if !strings.Contains(humanDry, "[dry-run]") || !strings.Contains(humanDry, "would-direct-merge") || !strings.Contains(humanDry, "plan") {
			t.Errorf("unexpected deliver dry-run human:\n%s", humanDry)
		}

		// 5. deliver live (JSON)
		livePayload := runCLIJSONOK(t, "e2e deliver live json",
			"deliver", repo, "--base", "main", "--title", "feat: ship ready", "--skip-cleanup", "--home", home, "--json",
		)
		if livePayload["action"] != "direct-merged" {
			t.Errorf("deliver live action = %v, want direct-merged", livePayload["action"])
		}
		if livePayload["cleaned_up"] != false {
			t.Errorf("cleaned_up = %v, want false with --skip-cleanup", livePayload["cleaned_up"])
		}
		if executed, _ := livePayload["executed_steps"].([]any); len(executed) == 0 {
			t.Errorf("expected non-empty executed_steps, got %+v", livePayload["executed_steps"])
		}
		if cur := workflowCurrentBranch(t, repo); cur != "main" {
			t.Errorf("HEAD branch after direct-merge = %q, want main", cur)
		}
		if _, err := os.Stat(filepath.Join(repo, "ship.txt")); err != nil {
			t.Errorf("expected ship.txt on main after direct-merge: %v", err)
		}

		// Input validation wiring for --label, --body-file, --draft, --merge, --allow-protected.
		code, badLabelOut, _ := runCLI(t, nil,
			"deliver", repo, "--draft", "--label", "good", "--label", "-bad", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("bad --label exit = %d, want 1", code)
		}
		badLabelPayload := decodeSingleJSONObject(t, "deliver bad label", badLabelOut)
		if badLabelPayload["ok"] != false || !strings.Contains(badLabelPayload["error"].(string), "must not start with '-'") {
			t.Errorf("unexpected bad label payload: %+v", badLabelPayload)
		}

		missingBody := filepath.Join(t.TempDir(), "missing-body.md")
		code, badBodyOut, _ := runCLI(t, nil,
			"deliver", repo, "--body-file", missingBody, "--merge", "--allow-protected", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("missing --body-file exit = %d, want 1", code)
		}
		badBodyPayload := decodeSingleJSONObject(t, "deliver bad body-file", badBodyOut)
		if badBodyPayload["ok"] != false || strings.TrimSpace(badBodyPayload["error"].(string)) == "" {
			t.Errorf("unexpected bad body-file payload: %+v", badBodyPayload)
		}

		if code, _, _ := runCLI(t, nil, "deliver", "--unknown-flag"); code != 2 {
			t.Errorf("deliver unknown flag exit = %d, want 2", code)
		}
	})

	t.Run("ExcludedModeFailsClosedAcrossAllThreeCommands", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		repo := t.TempDir()
		initGitFixture(t, repo, "main")
		if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "init excluded")

		resolvedRepo, err := filepath.EvalSymlinks(repo)
		if err != nil {
			resolvedRepo = repo
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
			t.Fatal(err)
		}
		ucBody := "[stewardkit.projectless]\nexclude_paths = [" + `"` + filepath.ToSlash(resolvedRepo) + `"` + "]\n"
		if err := os.WriteFile(ucPath, []byte(ucBody), 0o600); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name string
			args []string
		}{
			{"branch start", []string{"branch", "start", "feat/excl", repo, "--home", home, "--json"}},
			{"checkpoint", []string{"checkpoint", repo, "-m", "msg", "--home", home, "--json"}},
			{"deliver", []string{"deliver", repo, "--home", home, "--json"}},
		}
		for _, tc := range cases {
			code, out, _ := runCLI(t, nil, tc.args...)
			if code != 1 {
				t.Errorf("%s in excluded mode returned exit %d, want 1 (out=%s)", tc.name, code, out)
				continue
			}
			payload := decodeSingleJSONObject(t, "excluded "+tc.name, out)
			if payload["ok"] != false {
				t.Errorf("%s excluded ok = %v, want false", tc.name, payload["ok"])
			}
			if errMsg, _ := payload["error"].(string); !strings.Contains(strings.ToLower(errMsg), "excluded") {
				t.Errorf("%s excluded error = %q, want mention of excluded", tc.name, errMsg)
			}
		}
	})

	t.Run("GlobalModeZeroRepoFootprint", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		repo := t.TempDir()
		initGitFixture(t, repo, "main")
		if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "init global")

		bsPayload := runCLIJSONOK(t, "global branch start",
			"branch", "start", "feat/global", repo, "--home", home, "--json",
		)
		if bsPayload["mode"] != "global" || bsPayload["action"] != "created" {
			t.Errorf("global branch start payload = %+v", bsPayload)
		}

		if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cpPayload := runCLIJSONOK(t, "global checkpoint",
			"checkpoint", repo, "-m", "update app", "--paths", "app.txt", "--home", home, "--json",
		)
		if cpPayload["mode"] != "global" || cpPayload["action"] != "committed" {
			t.Errorf("global checkpoint payload = %+v", cpPayload)
		}

		// Deliver dry-run in Global Mode (without origin, reports clean error or blocked) must leave zero footprint.
		_, _, _ = runCLI(t, nil, "deliver", repo, "--dry-run", "--home", home, "--json")

		forbidden := []string{
			".stewardkit.toml",
			".stewardkit",
			"AGENTS.md",
			"GEMINI.md",
			"CLAUDE.md",
			filepath.Join("docs", "findings.md"),
			filepath.Join("docs", "nits"),
		}
		for _, rel := range forbidden {
			if _, err := os.Lstat(filepath.Join(repo, rel)); !os.IsNotExist(err) {
				t.Errorf("Global Mode created forbidden repo path %q (err=%v)", rel, err)
			}
		}
	})
}
