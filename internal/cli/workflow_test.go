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

	t.Run("SweepPrepAckNonConvergenceCLI", func(t *testing.T) {
		t.Parallel()
		repo, home := setupWave5AProjectRepo(t, "")
		stdCfg := strings.Join([]string{
			`[stewardkit]`,
			`profile = "standard"`,
			`harnesses = ["claude"]`,
			``,
			`[stewardkit.git]`,
			`default_branch = "main"`,
			`delivery_mode = "direct-merge"`,
			``,
			`[stewardkit.hygiene]`,
			`min_free_disk_gb = 0`,
			``,
			`[stewardkit.docs]`,
			`findings = "docs/findings.md"`,
			``,
		}, "\n")
		if err := os.WriteFile(filepath.Join(repo, ".stewardkit.toml"), []byte(stdCfg), 0o644); err != nil {
			t.Fatal(err)
		}
		runCLIJSONOK(t, "sync standard repo", "sync", repo, "--json")
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "switch to standard profile")

		runGitFixture(t, repo, "checkout", "-b", "feat/nonconv-cli")
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n\nfunc V() int { return 2 }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		findingsBody := strings.Join([]string{
			"# Findings",
			"",
			"## Active Branch Findings",
			"| ID | Triage | Bar | Status | Summary |",
			"| --- | --- | --- | --- | --- |",
			"| `R1-1` | Keep | Bug | Closed | First fix in `app.go:3` |",
			"| `R2-1` | Keep | Bug | Open | Second round hit in `app.go:3` |",
			"",
		}, "\n")
		if err := os.WriteFile(filepath.Join(repo, "docs", "findings.md"), []byte(findingsBody), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repo, "add", "-A")
		runGitFixture(t, repo, "commit", "-m", "two rounds on app.go")

		// Without --ack-non-convergence: exit 1, ok=false, freeze_active=false, non_convergence=FAIL.
		codeFail, outFail, errFail := runCLI(t, nil,
			"sweep-prep", repo, "--base", "main", "--freeze", "--no-skills", "--home", home, "--json",
		)
		if codeFail != 1 {
			t.Fatalf("sweep-prep without --ack-non-convergence exit = %d, want 1 (out=%s err=%s)", codeFail, outFail, errFail)
		}
		failPayload := decodeSingleJSONObject(t, "sweep-prep nonconv fail", outFail)
		if failPayload["ok"] != false || failPayload["freeze_active"] != false {
			t.Errorf("sweep-prep fail payload ok=%v freeze_active=%v, want false/false", failPayload["ok"], failPayload["freeze_active"])
		}

		// With --ack-non-convergence: exit 0, ok=true, freeze_active=true.
		ackPayload := runCLIJSONOK(t, "sweep-prep --ack-non-convergence",
			"sweep-prep", repo, "--base", "main", "--freeze", "--ack-non-convergence", "--no-skills", "--home", home, "--json",
		)
		if ackPayload["freeze_active"] != true {
			t.Errorf("sweep-prep --ack-non-convergence freeze_active = %v, want true", ackPayload["freeze_active"])
		}
		runCLIJSONOK(t, "sweep-prep --unfreeze",
			"sweep-prep", repo, "--unfreeze", "--home", home, "--json",
		)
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

func TestWave5BWorkflowCLICommands(t *testing.T) {
	t.Parallel()

	t.Run("CheckTestsScaffoldWritePruneDryRunAndGuards", func(t *testing.T) {
		t.Parallel()
		extraTOML := `
[stewardkit.tests]
roots = ["tests"]
`
		repo, home := setupWave5AProjectRepo(t, extraTOML)
		if err := os.MkdirAll(filepath.Join(repo, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "tests", "alpha_test.go"), []byte("package demo\nimport \"testing\"\nfunc TestAlpha(t *testing.T) {}\nfunc TestBeta(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		initialDoc := "# Tests\n\n### tests/alpha_test.go\n\n- `TestAlpha`: existing alpha test.\n- `TestStaleExtra`: stale removed test.\n"
		testsDocPath := filepath.Join(repo, "docs", "tests.md")
		if err := os.WriteFile(testsDocPath, []byte(initialDoc), 0o644); err != nil {
			t.Fatal(err)
		}

		// 1a. --scaffold --write --dry-run (WITHOUT --prune-extra) exits 1 with ok=false because stale extra remains unpruned.
		code, unprunedOut, _ := runCLI(t, nil,
			"check-tests", repo, "--scaffold", "--write", "--dry-run", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("dry-run with unpruned extra exit = %d, want 1 (out=%s)", code, unprunedOut)
		}
		unprunedPayload := decodeSingleJSONObject(t, "dry-run unpruned extra", unprunedOut)
		if unprunedPayload["ok"] != false {
			t.Errorf("dry-run unpruned extra ok = %v, want false", unprunedPayload["ok"])
		}

		// 1b. --scaffold --write --prune-extra --dry-run --json exits 0 with ok=true without modifying docs/tests.md.
		dryPayload := runCLIJSONOK(t, "check-tests scaffold write dry-run",
			"check-tests", repo, "--scaffold", "--write", "--prune-extra", "--dry-run", "--home", home, "--json",
		)
		swDry, _ := dryPayload["scaffold_write"].(map[string]any)
		if swDry == nil || swDry["dry_run"] != true || swDry["applied"] != false || swDry["added_count"] != float64(1) || swDry["pruned_count"] != float64(1) {
			t.Fatalf("dry-run scaffold_write = %+v", swDry)
		}
		if gotBytes, err := os.ReadFile(testsDocPath); err != nil || string(gotBytes) != initialDoc {
			t.Fatalf("dry-run modified docs/tests.md: err=%v content=%q", err, string(gotBytes))
		}

		// 2. Live --scaffold --write --prune-extra --json splices missing & prunes extra -> ok: true.
		livePayload := runCLIJSONOK(t, "check-tests scaffold write live",
			"check-tests", repo, "--scaffold", "--write", "--prune-extra", "--home", home, "--json",
		)
		swLive, _ := livePayload["scaffold_write"].(map[string]any)
		if swLive == nil || swLive["applied"] != true || swLive["added_count"] != float64(1) || swLive["pruned_count"] != float64(1) {
			t.Fatalf("live scaffold_write = %+v", swLive)
		}
		if missing, _ := livePayload["missing"].([]any); len(missing) != 0 {
			t.Errorf("missing after live write = %+v, want []", missing)
		}
		if extra, _ := livePayload["extra"].([]any); len(extra) != 0 {
			t.Errorf("extra after live write+prune = %+v, want []", extra)
		}

		// 3. Human output on already-synced repo with --scaffold --write succeeds cleanly.
		code, humanOut, errOut := runCLI(t, nil,
			"check-tests", repo, "--scaffold", "--write", "--home", home,
		)
		if code != 0 {
			t.Fatalf("human --scaffold --write failed (code=%d): %s %s", code, humanOut, errOut)
		}
		if !strings.Contains(humanOut, "scaffold_write") || !strings.Contains(humanOut, "tests_parity") {
			t.Errorf("unexpected human scaffold_write output:\n%s", humanOut)
		}

		// 4. Invalid flag combinations fail closed.
		for _, badArgs := range [][]string{
			{"check-tests", repo, "--write", "--json"},
			{"check-tests", repo, "--prune-extra", "--json"},
			{"check-tests", repo, "--dry-run", "--json"},
		} {
			code, out, _ := runCLI(t, nil, badArgs...)
			if code != 1 {
				t.Errorf("%v exit = %d, want 1", badArgs, code)
				continue
			}
			p := decodeSingleJSONObject(t, "bad flag combo", out)
			if p["ok"] != false || strings.TrimSpace(p["error"].(string)) == "" {
				t.Errorf("%v unexpected error envelope: %+v", badArgs, p)
			}
		}

		// 5. Global Mode refuses --scaffold --write (zero footprint).
		globalRepo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(globalRepo, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(globalRepo, "tests", "g_test.go"), []byte("package g\nimport \"testing\"\nfunc TestG(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, gOut, _ := runCLI(t, nil, "check-tests", globalRepo, "--scaffold", "--write", "--home", home, "--json")
		if code != 1 {
			t.Fatalf("global --scaffold --write exit = %d, want 1 (out=%s)", code, gOut)
		}
		gPayload := decodeSingleJSONObject(t, "global scaffold write", gOut)
		if gPayload["ok"] != false || !strings.Contains(gPayload["error"].(string), "Project Mode") {
			t.Errorf("unexpected global --scaffold --write error: %+v", gPayload)
		}
		if _, err := os.Lstat(filepath.Join(globalRepo, "docs")); !os.IsNotExist(err) {
			t.Errorf("global --scaffold --write unexpectedly created docs/: %v", err)
		}

		// 6. Protected target (--tests-doc docs/intent.md) fails closed via bar.protected_files.
		protRepo, protHome := setupWave5AProjectRepo(t, "\n[stewardkit.tests]\nroots = [\"tests\"]\n\n[stewardkit.bar]\nprotected_files = [\"docs/intent.md\"]\n")
		if err := os.MkdirAll(filepath.Join(protRepo, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(protRepo, "tests", "p_test.go"), []byte("package p\nimport \"testing\"\nfunc TestP(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(protRepo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(protRepo, "docs", "intent.md"), []byte("# Intent\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, protOut, _ := runCLI(t, nil, "check-tests", protRepo, "--scaffold", "--write", "--tests-doc", "docs/intent.md", "--home", protHome, "--json")
		if code != 1 {
			t.Fatalf("protected --scaffold --write exit = %d, want 1 (out=%s)", code, protOut)
		}
		protPayload := decodeSingleJSONObject(t, "protected scaffold write", protOut)
		if protPayload["ok"] != false || !strings.Contains(strings.ToLower(protPayload["error"].(string)), "protected") {
			t.Errorf("unexpected protected error: %+v", protPayload)
		}

		// 7. Day-1 missing docs/tests.md with --scaffold --write --dry-run --json exits 0 with ok=true and creates zero files.
		day1Repo, day1Home := setupWave5AProjectRepo(t, "\n[stewardkit.tests]\nroots = [\"tests\"]\n")
		if err := os.MkdirAll(filepath.Join(day1Repo, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(day1Repo, "tests", "d1_test.go"), []byte("package d1\nimport \"testing\"\nfunc TestDayOne(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		day1Payload := runCLIJSONOK(t, "day1 dry-run",
			"check-tests", day1Repo, "--scaffold", "--write", "--dry-run", "--home", day1Home, "--json",
		)
		if swD1, _ := day1Payload["scaffold_write"].(map[string]any); swD1 == nil || swD1["dry_run"] != true || swD1["added_count"] != float64(1) {
			t.Errorf("day1 dry-run scaffold_write = %+v", swD1)
		}
		if _, err := os.Lstat(filepath.Join(day1Repo, "docs", "tests.md")); !os.IsNotExist(err) {
			t.Errorf("day1 dry-run unexpectedly created docs/tests.md: %v", err)
		}

		// 8. Excluded repo fails closed upfront on ModeExcluded before touching repo files.
		exclHome := t.TempDir()
		exclRepo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(exclRepo, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(exclRepo, "tests", "e_test.go"), []byte("package e\nimport \"testing\"\nfunc TestE(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resolvedExcl, err := filepath.EvalSymlinks(exclRepo)
		if err != nil {
			resolvedExcl = exclRepo
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ucPath, []byte("[stewardkit.projectless]\nexclude_paths = [\""+filepath.ToSlash(resolvedExcl)+"\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, exclOut, _ := runCLI(t, nil, "check-tests", exclRepo, "--scaffold", "--write", "--home", exclHome, "--json")
		if code != 1 {
			t.Fatalf("excluded --scaffold --write exit = %d, want 1 (out=%s)", code, exclOut)
		}
		exclPayload := decodeSingleJSONObject(t, "excluded scaffold write", exclOut)
		if exclPayload["ok"] != false || !strings.Contains(strings.ToLower(exclPayload["error"].(string)), "excluded") {
			t.Errorf("unexpected excluded --scaffold --write error: %+v", exclPayload)
		}
		if _, err := os.Lstat(filepath.Join(exclRepo, "docs")); !os.IsNotExist(err) {
			t.Errorf("excluded --scaffold --write unexpectedly created docs/: %v", err)
		}
	})

	t.Run("ScaffoldCIPinVersionAndCheckDrift", func(t *testing.T) {
		t.Parallel()
		repo, _ := setupWave5AProjectRepo(t, "")

		// 1. Scaffold with --pin-version current --json.
		createPayload := runCLIJSONOK(t, "scaffold-ci pin current",
			"scaffold-ci", repo, "--pin-version", "current", "--json",
		)
		pinned, _ := createPayload["pinned_version"].(string)
		if !strings.HasPrefix(pinned, "v") {
			t.Fatalf("pinned_version = %q, want vX.Y.Z", pinned)
		}

		// 2. Read-only --check --pin-version current passes (both JSON & human).
		checkPayload := runCLIJSONOK(t, "scaffold-ci check pass",
			"scaffold-ci", repo, "--check", "--pin-version", "current", "--json",
		)
		if checkPayload["check"] != true {
			t.Errorf("check payload check = %v, want true", checkPayload["check"])
		}
		code, humanPass, errOut := runCLI(t, nil, "scaffold-ci", repo, "--check", "--pin-version", "current")
		if code != 0 || !strings.Contains(humanPass, "pin_version") || !strings.Contains(humanPass, "up_to_date") {
			t.Errorf("human check pass failed (code=%d): stdout=%s stderr=%s", code, humanPass, errOut)
		}

		// 3. Mutate generated workflow -> --check fails with exit 1 and status drifted.
		wfPath := filepath.Join(repo, ".github", "workflows", "stewardkit-ci.yml")
		rawWF, err := os.ReadFile(wfPath)
		if err != nil {
			t.Fatalf("read scaffolded workflow: %v", err)
		}
		if err := os.WriteFile(wfPath, append(rawWF, []byte("\n# drifted\n")...), 0o644); err != nil {
			t.Fatal(err)
		}

		code, driftOut, _ := runCLI(t, nil, "scaffold-ci", repo, "--check", "--pin-version", "current", "--json")
		if code != 1 {
			t.Fatalf("scaffold-ci --check on drifted workflow exit = %d, want 1 (out=%s)", code, driftOut)
		}
		driftPayload := decodeSingleJSONObject(t, "scaffold-ci drift", driftOut)
		if driftPayload["ok"] != false {
			t.Errorf("drift payload ok = %v, want false", driftPayload["ok"])
		}
		if drifted, _ := driftPayload["drifted"].([]any); len(drifted) == 0 {
			t.Errorf("expected non-empty drifted list, got %+v", driftPayload["drifted"])
		}

		code, humanDrift, _ := runCLI(t, nil, "scaffold-ci", repo, "--check", "--pin-version", "current")
		if code != 1 || !strings.Contains(humanDrift, "FAIL") || !strings.Contains(humanDrift, "drifted") {
			t.Errorf("human drift output (code=%d):\n%s", code, humanDrift)
		}
	})

	t.Run("SimplifyProofEndToEndMutualExclusionAndExcludedMode", func(t *testing.T) {
		t.Parallel()
		repo, home := setupWave5AProjectRepo(t, "")

		// 1. Save green baseline.
		savePayload := runCLIJSONOK(t, "simplify-proof save baseline",
			"simplify-proof", repo, "--save-baseline-tests", "--test-cmd", "go version", "--home", home, "--json",
		)
		if savePayload["action"] != "save-baseline-tests" || savePayload["exists"] != true || savePayload["verified"] != false {
			t.Errorf("save-baseline payload = %+v", savePayload)
		}

		// 2. Status before post verification returns exit 1 (ok=false, exists=true, verified=false).
		code, midOut, _ := runCLI(t, nil, "simplify-proof", repo, "--status", "--home", home, "--json")
		if code != 1 {
			t.Fatalf("mid status exit = %d, want 1", code)
		}
		midPayload := decodeSingleJSONObject(t, "simplify-proof mid status", midOut)
		if midPayload["ok"] != false || midPayload["exists"] != true || midPayload["verified"] != false {
			t.Errorf("mid status payload = %+v", midPayload)
		}

		// 3. Verify post-tests with exact matching command -> ok=true, verified=true.
		verifyPayload := runCLIJSONOK(t, "simplify-proof verify post",
			"simplify-proof", repo, "--verify-post-tests", "--test-cmd", "go version", "--home", home, "--json",
		)
		if verifyPayload["verified"] != true {
			t.Errorf("verify-post verified = %v, want true", verifyPayload["verified"])
		}

		// 4. Status after post verification -> exit 0 (JSON and human).
		okStatus := runCLIJSONOK(t, "simplify-proof ok status",
			"simplify-proof", repo, "--status", "--home", home, "--json",
		)
		if okStatus["verified"] != true {
			t.Errorf("ok status verified = %v, want true", okStatus["verified"])
		}
		code, humanStatus, errOut := runCLI(t, nil, "simplify-proof", repo, "--home", home)
		if code != 0 || !strings.Contains(humanStatus, "verified=true") || !strings.Contains(humanStatus, "proof_path") {
			t.Errorf("human status (code=%d): stdout=%s stderr=%s", code, humanStatus, errOut)
		}

		// 5. Clear removes proof cleanly.
		clearPayload := runCLIJSONOK(t, "simplify-proof clear",
			"simplify-proof", repo, "--clear", "--home", home, "--json",
		)
		if clearPayload["exists"] != false {
			t.Errorf("clear exists = %v, want false", clearPayload["exists"])
		}

		// 6. Mutually exclusive action flags fail closed.
		code, mutexOut, _ := runCLI(t, nil,
			"simplify-proof", repo, "--save-baseline-tests", "--verify-post-tests", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("mutually exclusive flags exit = %d, want 1", code)
		}
		mutexPayload := decodeSingleJSONObject(t, "simplify-proof mutex", mutexOut)
		if mutexPayload["ok"] != false || !strings.Contains(mutexPayload["error"].(string), "at most one") {
			t.Errorf("unexpected mutex payload: %+v", mutexPayload)
		}

		// 6b. Explicit --timeout 0 fails closed with (1-3600) validation error.
		code, zeroOut, _ := runCLI(t, nil,
			"simplify-proof", repo, "--status", "--timeout", "0", "--home", home, "--json",
		)
		if code != 1 {
			t.Fatalf("simplify-proof --timeout 0 exit = %d, want 1", code)
		}
		zeroPayload := decodeSingleJSONObject(t, "simplify-proof timeout 0", zeroOut)
		if zeroPayload["ok"] != false || !strings.Contains(zeroPayload["error"].(string), "between 1 and 3600") {
			t.Errorf("unexpected --timeout 0 payload: %+v", zeroPayload)
		}

		// 7. Excluded mode fails closed.
		exclHome := t.TempDir()
		exclRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(exclRepo, "x.txt"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resolvedExcl, err := filepath.EvalSymlinks(exclRepo)
		if err != nil {
			resolvedExcl = exclRepo
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ucPath, []byte("[stewardkit.projectless]\nexclude_paths = [\""+filepath.ToSlash(resolvedExcl)+"\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, exclOut, _ := runCLI(t, nil, "simplify-proof", exclRepo, "--status", "--home", exclHome, "--json")
		if code != 1 {
			t.Fatalf("excluded simplify-proof exit = %d, want 1", code)
		}
		exclPayload := decodeSingleJSONObject(t, "simplify-proof excluded", exclOut)
		if exclPayload["ok"] != false || !strings.Contains(strings.ToLower(exclPayload["error"].(string)), "excluded") {
			t.Errorf("unexpected excluded payload: %+v", exclPayload)
		}
	})
}
