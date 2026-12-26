package cli_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func seedArchitectSpawn(t *testing.T, repo, mode, home string) {
	t.Helper()
	err := sweepreceipt.RecordObservedSpawn(repo, mode, sweepreceipt.ObservedSpawnEntry{
		Domain:         "architect",
		LoadedSkill:    "architect",
		Model:          "opus",
		ResolvedTier:   "flagship",
		ResolvedEffort: "high",
	}, config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("RecordObservedSpawn(architect): %v", err)
	}
}

func runGitOutput(t *testing.T, cwd string, args ...string) string {
	t.Helper()
	res, err := gitutil.RunGit(context.Background(), cwd, args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v (stderr=%s)", args, cwd, err, res.Stderr)
	}
	return res.Stdout
}

const testValidArchitectSpec = `## Component & File Map
- Edit ` + "`src/app.go`" + `
- New internal/ packages: None

## Interface & Invariant Contracts
- ` + "`Run()`" + ` returns nil on clean execution.

## Statechart & Failure Modes
- Stateless — N/A; invalid input returns an error.

## Sibling-Sink Inventory
- ` + "`src/app.go`" + ` is the sole entrypoint.

## Hard-Blocker & Trust-Boundary Check
- All Hard Blockers pass.
- Open Decisions / Unvetted Dependencies: None

## Work Slices & Test Matrix
- Slice 1: update ` + "`src/app.go`" + ` and run ` + "`go test ./...`" + `.
`

const testCheckinArchitectSpec = `## Component & File Map
- Edit ` + "`docs/intent.md`" + `
- New internal/ packages: None

## Interface & Invariant Contracts
- Update intent document.

## Statechart & Failure Modes
- Stateless — N/A.

## Sibling-Sink Inventory
- ` + "`docs/intent.md`" + ` only.

## Hard-Blocker & Trust-Boundary Check
- Protected file requires owner approval.
- Open Decisions / Unvetted Dependencies: Confirm wording with owner.

## Work Slices & Test Matrix
- Slice 1: update ` + "`docs/intent.md`" + `.
`

func setupSpecGitRepo(t *testing.T, dir, branch string, initProject bool) {
	t.Helper()
	writeFixtureFile(t, dir, "src/app.go", "package main\nfunc main() {}\n")
	if initProject {
		code, out, errOut := runCLI(t, nil, "init", dir, "--profile", "strict", "--harnesses", "claude", "--no-hooks", "--no-require-tests-doc-parity", "--min-free-disk-gb", "0")
		if code != 0 {
			t.Fatalf("init failed (%d): out=%s err=%s", code, out, errOut)
		}
	}
	initGitFixture(t, dir, "main")
	runGitFixture(t, dir, "add", "-A")
	runGitFixture(t, dir, "commit", "-m", "initial")
	if branch != "" && branch != "main" {
		runGitFixture(t, dir, "checkout", "-b", branch)
		writeFixtureFile(t, dir, "src/app.go", "package main\nfunc main() { println(\"ok\") }\n")
		runGitFixture(t, dir, "add", "-A")
		runGitFixture(t, dir, "commit", "-m", "feature change")
	}
}

func TestSpecCLILifecycleProjectAndGlobalZeroFootprint(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	specPath := filepath.Join(tmp, "spec_v1.md")
	if err := os.WriteFile(specPath, []byte(testValidArchitectSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	specV2Path := filepath.Join(tmp, "spec_v2.md")
	if err := os.WriteFile(specV2Path, []byte(testCheckinArchitectSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		initProject bool
		wantMode    string
	}{
		{"project_mode", true, config.ModeProject},
		{"global_mode", false, config.ModeGlobal},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := filepath.Join(tmp, tc.name)
			setupSpecGitRepo(t, repo, "feat/spec-lifecycle", tc.initProject)

			// 1. show when absent -> exit 0, exists=false
			code, out, errOut := runCLI(t, nil, "spec", "show", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec show (absent) exit=%d: out=%s err=%s", code, out, errOut)
			}
			var showAbsent map[string]any
			if err := json.Unmarshal([]byte(out), &showAbsent); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}
			if showAbsent["ok"] != true || showAbsent["exists"] != false {
				t.Errorf("expected ok=true exists=false, got %v", showAbsent)
			}

			// Human show when absent -> exit 0
			code, out, errOut = runCLI(t, nil, "spec", "show", repo, "--home", home)
			if code != 0 || !strings.Contains(out, "no saved architect spec") {
				t.Errorf("human spec show (absent) exit=%d out=%q err=%q", code, out, errOut)
			}

			// 2. save --dry-run -> exit 0, does not write
			if tc.initProject {
				seedArchitectSpawn(t, repo, tc.wantMode, home)
			}
			code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--dry-run", "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec save --dry-run exit=%d: out=%s err=%s", code, out, errOut)
			}
			var drySave map[string]any
			if err := json.Unmarshal([]byte(out), &drySave); err != nil {
				t.Fatalf("invalid dry-run JSON: %v", err)
			}
			if drySave["dry_run"] != true || drySave["revision"] != float64(1) {
				t.Errorf("unexpected dry-run save payload: %v", drySave)
			}

			// Confirm still absent after dry-run
			code, out, _ = runCLI(t, nil, "spec", "show", repo, "--home", home, "--json")
			if code != 0 || !strings.Contains(out, `"exists": false`) {
				t.Errorf("expected spec absent after dry-run: code=%d out=%s", code, out)
			}

			// 3. save v1 -> exit 0, zero repo footprint
			code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--model-tier", "flagship", "--effort", "high", "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec save v1 exit=%d: out=%s err=%s", code, out, errOut)
			}
			var saveV1 map[string]any
			if err := json.Unmarshal([]byte(out), &saveV1); err != nil {
				t.Fatalf("invalid save v1 JSON: %v", err)
			}
			if saveV1["ok"] != true || saveV1["mode"] != tc.wantMode || saveV1["revision"] != float64(1) || saveV1["owner_checkin_required"] != false {
				t.Errorf("unexpected save v1 payload: %v", saveV1)
			}
			if st := strings.TrimSpace(runGitOutput(t, repo, "status", "--porcelain")); st != "" {
				t.Errorf("spec save must have zero repo footprint, git status=%q", st)
			}

			// 4. save v2 with --reason and protected file / open decision -> owner_checkin_required=true
			if tc.initProject {
				seedArchitectSpawn(t, repo, tc.wantMode, home)
			}
			code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specV2Path, "--reason", "added intent update", "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec save v2 exit=%d: out=%s err=%s", code, out, errOut)
			}
			var saveV2 map[string]any
			if err := json.Unmarshal([]byte(out), &saveV2); err != nil {
				t.Fatalf("invalid save v2 JSON: %v", err)
			}
			if saveV2["revision"] != float64(2) || saveV2["owner_checkin_required"] != true {
				t.Errorf("expected revision=2 owner_checkin_required=true, got %v", saveV2)
			}

			// 5. validate active saved spec -> exit 0
			code, out, errOut = runCLI(t, nil, "spec", "validate", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec validate active exit=%d: out=%s err=%s", code, out, errOut)
			}
			var valSaved map[string]any
			if err := json.Unmarshal([]byte(out), &valSaved); err != nil {
				t.Fatalf("invalid validate JSON: %v", err)
			}
			if valSaved["ok"] != true || valSaved["owner_checkin_required"] != true {
				t.Errorf("unexpected validate payload: %v", valSaved)
			}

			// 6. show --meta-only -> omits content
			code, out, errOut = runCLI(t, nil, "spec", "show", repo, "--meta-only", "--home", home, "--json")
			if code != 0 {
				t.Fatalf("spec show --meta-only exit=%d: out=%s err=%s", code, out, errOut)
			}
			var showMeta map[string]any
			if err := json.Unmarshal([]byte(out), &showMeta); err != nil {
				t.Fatalf("invalid show --meta-only JSON: %v", err)
			}
			if showMeta["exists"] != true {
				t.Errorf("expected exists=true: %v", showMeta)
			}
			if _, hasContent := showMeta["content"]; hasContent {
				t.Errorf("expected --meta-only to omit content, got %v", showMeta["content"])
			}

			// Human show -> displays revision history & body
			code, out, errOut = runCLI(t, nil, "spec", "show", repo, "--home", home)
			if code != 0 || !strings.Contains(out, "v2") || !strings.Contains(out, "added intent update") || !strings.Contains(out, "## Component & File Map") {
				t.Errorf("human spec show missing expected details: code=%d out=%q err=%q", code, out, errOut)
			}

			// 7. clear --dry-run then clear -> idempotent
			code, out, errOut = runCLI(t, nil, "spec", "clear", repo, "--dry-run", "--home", home, "--json")
			if code != 0 || !strings.Contains(out, `"removed_count": 2`) {
				t.Errorf("spec clear --dry-run unexpected: code=%d out=%s err=%s", code, out, errOut)
			}
			code, out, errOut = runCLI(t, nil, "spec", "clear", repo, "--home", home, "--json")
			if code != 0 || !strings.Contains(out, `"removed_count": 2`) {
				t.Errorf("spec clear unexpected: code=%d out=%s err=%s", code, out, errOut)
			}
			// Idempotent second clear
			code, out, errOut = runCLI(t, nil, "spec", "clear", repo, "--home", home, "--json")
			if code != 0 || !strings.Contains(out, `"removed_count": 0`) {
				t.Errorf("spec clear (idempotent) unexpected: code=%d out=%s err=%s", code, out, errOut)
			}
		})
	}
}

func TestSpecCLIEdgeCasesAndExitCodes(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	specPath := filepath.Join(tmp, "valid.md")
	if err := os.WriteFile(specPath, []byte(testValidArchitectSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidSpecPath := filepath.Join(tmp, "invalid.md")
	if err := os.WriteFile(invalidSpecPath, []byte("## Component & File Map\n- Only one section\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("usage_errors_exit_2", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "usage_repo")
		setupSpecGitRepo(t, repo, "feat/usage", true)

		// Missing --file on save -> exit 2
		code, _, errOut := runCLI(t, nil, "spec", "save", repo, "--home", home)
		if code != 2 || !strings.Contains(errOut, "--file") {
			t.Errorf("spec save missing --file: code=%d err=%q", code, errOut)
		}
		// Empty --file on save with --json -> exit 2 + JSON envelope
		code, out, _ := runCLI(t, nil, "spec", "save", repo, "--file", "   ", "--home", home, "--json")
		if code != 2 || !strings.Contains(out, `"ok": false`) {
			t.Errorf("spec save empty --file --json: code=%d out=%q", code, out)
		}
		// clear --branch + --all -> exit 2
		code, out, _ = runCLI(t, nil, "spec", "clear", repo, "--branch", "feat/usage", "--all", "--home", home, "--json")
		if code != 2 || !strings.Contains(out, `"ok": false`) {
			t.Errorf("spec clear --branch --all: code=%d out=%q", code, out)
		}
	})

	t.Run("validate_invalid_file_exit_1", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "val_invalid_repo")
		setupSpecGitRepo(t, repo, "feat/val", true)

		code, out, _ := runCLI(t, nil, "spec", "validate", repo, "--file", invalidSpecPath, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("spec validate invalid file exit=%d, want 1 (out=%s)", code, out)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if payload["ok"] != false {
			t.Errorf("expected ok=false, got %v", payload)
		}
		errs, _ := payload["errors"].([]any)
		if len(errs) == 0 {
			t.Errorf("expected non-empty errors, got %v", payload)
		}
	})

	t.Run("detached_head_requires_branch_flag", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "detached_repo")
		setupSpecGitRepo(t, repo, "feat/det", true)
		headSHA := strings.TrimSpace(runGitOutput(t, repo, "rev-parse", "HEAD"))
		runGitFixture(t, repo, "checkout", "--detach", headSHA)

		// Without --branch -> fails closed with actionable error
		code, out, _ := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, "--branch") {
			t.Errorf("detached HEAD save without --branch: code=%d out=%s", code, out)
		}
		code, out, _ = runCLI(t, nil, "spec", "show", repo, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, "--branch") {
			t.Errorf("detached HEAD show without --branch: code=%d out=%s", code, out)
		}
		// With explicit --branch -> succeeds
		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--branch", "feat/detached-explicit", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("detached HEAD save with --branch failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runCLI(t, nil, "spec", "show", repo, "--branch", "feat/detached-explicit", "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"exists": true`) {
			t.Errorf("detached HEAD show with --branch failed (%d): out=%s err=%s", code, out, errOut)
		}
		// clear --all works even on detached HEAD without --branch
		code, out, errOut = runCLI(t, nil, "spec", "clear", repo, "--all", "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"removed_count": 2`) {
			t.Errorf("detached HEAD clear --all failed (%d): out=%s err=%s", code, out, errOut)
		}
	})

	t.Run("non_git_requires_branch_flag", func(t *testing.T) {
		t.Parallel()
		nonGit := filepath.Join(tmp, "non_git_dir")
		if err := os.MkdirAll(nonGit, 0o755); err != nil {
			t.Fatal(err)
		}

		// Without --branch -> fails closed with actionable error
		code, out, _ := runCLI(t, nil, "spec", "save", nonGit, "--file", specPath, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, "--branch") {
			t.Errorf("non-git save without --branch: code=%d out=%s", code, out)
		}
		// validate --file works without --branch even in non-git dir
		code, out, errOut := runCLI(t, nil, "spec", "validate", nonGit, "--file", specPath, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("non-git validate --file failed (%d): out=%s err=%s", code, out, errOut)
		}
		// save + show + clear with --branch succeed in non-git dir
		code, out, errOut = runCLI(t, nil, "spec", "save", nonGit, "--file", specPath, "--branch", "scratch/non-git", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("non-git save with --branch failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runCLI(t, nil, "spec", "clear", nonGit, "--branch", "scratch/non-git", "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"removed_count": 2`) {
			t.Errorf("non-git clear with --branch failed (%d): out=%s err=%s", code, out, errOut)
		}
	})

	t.Run("mode_excluded_fails_closed", func(t *testing.T) {
		t.Parallel()
		exclHome := filepath.Join(tmp, "excl_home")
		exclRepo := filepath.Join(tmp, "excl_repo")
		if err := os.MkdirAll(exclRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCLI(t, nil, "user-config", "init", "--home", exclHome, "--exclude-path", exclRepo)
		if code != 0 {
			t.Fatalf("user-config init failed (%d): out=%s err=%s", code, out, errOut)
		}

		for _, args := range [][]string{
			{"spec", "save", exclRepo, "--file", specPath, "--branch", "main", "--home", exclHome, "--json"},
			{"spec", "validate", exclRepo, "--file", specPath, "--home", exclHome, "--json"},
			{"spec", "show", exclRepo, "--branch", "main", "--home", exclHome, "--json"},
			{"spec", "clear", exclRepo, "--branch", "main", "--home", exclHome, "--json"},
		} {
			code, out, _ := runCLI(t, nil, args...)
			if code != 1 || !strings.Contains(strings.ToLower(out), "excluded") {
				t.Errorf("ModeExcluded %v: expected exit 1 + excluded, got code=%d out=%s", args, code, out)
			}
		}
	})
}

func TestSpecRelatedCLIFlagsWiring(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("init_no_architect_handoff_and_detect_mutex", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "init_arch_repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		// Conflicts with --detect flow uniformly through findDetectConflicts -> exit 1
		code, out, _ := runCLI(t, nil, "init", repo, "--detect", "--no-architect-handoff", "--json")
		if code != 1 || !strings.Contains(out, "--no-architect-handoff") {
			t.Errorf("init --detect --no-architect-handoff: code=%d out=%s", code, out)
		}
		// Multi-flag conflict reports both conflicting flags together -> exit 1
		code, out, _ = runCLI(t, nil, "init", repo, "--detect", "--no-architect-handoff", "--no-hooks", "--json")
		if code != 1 || !strings.Contains(out, "--no-architect-handoff") || !strings.Contains(out, "--no-hooks") {
			t.Errorf("init --detect --no-architect-handoff --no-hooks: code=%d out=%s", code, out)
		}
		// Actual init sets architect_handoff = "off"
		code, out, errOut := runCLI(t, nil, "init", repo, "--profile", "strict", "--harnesses", "claude", "--no-hooks", "--no-architect-handoff")
		if code != 0 {
			t.Fatalf("init --no-architect-handoff failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, cfgOut, cfgErr := runCLI(t, nil, "config", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("config --json failed (%d): out=%s err=%s", code, cfgOut, cfgErr)
		}
		if !strings.Contains(cfgOut, `"architect_handoff": "off"`) {
			t.Errorf("expected architect_handoff=off in config --json, got:\n%s", cfgOut)
		}
	})

	t.Run("user_config_init_architect_handoff", func(t *testing.T) {
		t.Parallel()
		ucHome := filepath.Join(tmp, "uc_arch_home")
		gRepo := filepath.Join(tmp, "uc_global_repo")
		if err := os.MkdirAll(gRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCLI(t, nil, "user-config", "init", "--home", ucHome, "--architect-handoff", "always", "--json")
		if code != 0 {
			t.Fatalf("user-config init --architect-handoff always failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, cfgOut, cfgErr := runCLI(t, nil, "config", gRepo, "--home", ucHome, "--json")
		if code != 0 {
			t.Fatalf("config --json failed (%d): out=%s err=%s", code, cfgOut, cfgErr)
		}
		if !strings.Contains(cfgOut, `"architect_handoff": "always"`) || !strings.Contains(cfgOut, `"specialists.architect_handoff": "user"`) {
			t.Errorf("expected architect_handoff=always from user layer, got:\n%s", cfgOut)
		}
	})

	t.Run("sweep_prep_arch_spec_flags_and_mutex", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "sp_arch_repo")
		setupSpecGitRepo(t, repo, "feat/sp-arch", true)
		specPath := filepath.Join(tmp, "sp_spec.md")
		if err := os.WriteFile(specPath, []byte(testValidArchitectSpec), 0o600); err != nil {
			t.Fatal(err)
		}

		// Mutex --arch-spec + --no-arch-spec -> exit 2
		code, out, _ := runCLI(t, nil, "sweep-prep", repo, "--arch-spec", specPath, "--no-arch-spec", "--skip-checks", "--home", home, "--json")
		if code != 2 || !strings.Contains(out, "--arch-spec") {
			t.Errorf("sweep-prep --arch-spec --no-arch-spec: code=%d out=%s", code, out)
		}

		// --arch-spec attaches explicit spec
		bundlePath := filepath.Join(tmp, "sp_bundle.md")
		code, out, errOut := runCLI(t, nil, "sweep-prep", repo, "--arch-spec", specPath, "--skip-checks", "--no-skills", "--out", bundlePath, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("sweep-prep --arch-spec failed (%d): out=%s err=%s", code, out, errOut)
		}
		if !strings.Contains(out, `"source": "flag"`) {
			t.Errorf("expected architect_spec source=flag in sweep-prep --json, got:\n%s", out)
		}
		bundleBytes, err := os.ReadFile(bundlePath)
		if err != nil {
			t.Fatalf("read bundle: %v", err)
		}
		if !strings.Contains(string(bundleBytes), "## Architect Spec Contract") {
			t.Errorf("expected ## Architect Spec Contract in bundle")
		}

		// Save branch spec, then verify --no-arch-spec omits it
		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runCLI(t, nil, "sweep-prep", repo, "--no-arch-spec", "--skip-checks", "--no-skills", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("sweep-prep --no-arch-spec failed (%d): out=%s err=%s", code, out, errOut)
		}
		if strings.Contains(out, `"architect_spec"`) {
			t.Errorf("expected --no-arch-spec to omit architect_spec, got:\n%s", out)
		}
	})
}

func TestSpecCLIRound2Regressions(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	specPath := filepath.Join(tmp, "valid_r2.md")
	if err := os.WriteFile(specPath, []byte(testValidArchitectSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("T5_2_spec_show_two_pass_redacts_ansi_bidi_split_secret", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "t5_repo")
		setupSpecGitRepo(t, repo, "feat/t5-redact", true)
		seedArchitectSpawn(t, repo, config.ModeProject, home)

		code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--model-tier", "flagship", "--effort", "high", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save failed (%d): out=%s err=%s", code, out, errOut)
		}
		var saved struct {
			SpecPath string `json:"spec_path"`
			MetaPath string `json:"meta_path"`
		}
		if err := json.Unmarshal([]byte(out), &saved); err != nil {
			t.Fatalf("unmarshal save output: %v", err)
		}

		// Dynamically construct a high-entropy ANSI/BiDi-split synthetic token (never a literal token in source).
		tokPrefix := "gh" + "p_"
		tokBody := "9xK2mP7qR4vT" + "8wZ1cB5nL3fH" + "6jD0sY2eU9aW"
		fullToken := tokPrefix + tokBody
		splitToken := tokPrefix[:2] + "\x1b[31m" + tokPrefix[2:] + "\u202e" + tokBody

		injected := testValidArchitectSpec + "\nNote: " + splitToken + "\n"
		if err := os.WriteFile(saved.SpecPath, []byte(injected), 0o600); err != nil {
			t.Fatalf("write injected spec: %v", err)
		}
		// Keep metadata spec_sha256 consistent with the injected body so LoadBranchSpec integrity passes.
		rawMeta, err := os.ReadFile(saved.MetaPath)
		if err != nil {
			t.Fatalf("read meta sidecar: %v", err)
		}
		var metaObj map[string]any
		if err := json.Unmarshal(rawMeta, &metaObj); err != nil {
			t.Fatalf("unmarshal meta sidecar: %v", err)
		}
		sum := sha256.Sum256([]byte(injected))
		metaObj["spec_sha256"] = hex.EncodeToString(sum[:])
		updatedMeta, err := json.MarshalIndent(metaObj, "", "  ")
		if err != nil {
			t.Fatalf("marshal updated meta: %v", err)
		}
		if err := os.WriteFile(saved.MetaPath, updatedMeta, 0o600); err != nil {
			t.Fatalf("write updated meta: %v", err)
		}

		code, showOut, showErr := runCLI(t, nil, "spec", "show", repo, "--home", home)
		if code != 0 {
			t.Fatalf("spec show failed (%d): out=%s err=%s", code, showOut, showErr)
		}
		if strings.Contains(showOut, fullToken) {
			t.Errorf("spec show leaked reassembled secret after ANSI/BiDi stripping:\n%s", showOut)
		}
		if !strings.Contains(showOut, "REDACTED") {
			t.Errorf("expected redacted marker in spec show output:\n%s", showOut)
		}
	})

	t.Run("T6_spec_validate_propagates_persisted_tier_and_effort", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "t6_repo")
		setupSpecGitRepo(t, repo, "feat/t6-tier", true)
		seedArchitectSpawn(t, repo, config.ModeProject, home)

		// Save with valid architect floor tier/effort -> spec validate emits 0 warnings.
		code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--model-tier", "flagship", "--effort", "high", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save failed (%d): out=%s err=%s", code, out, errOut)
		}
		var saved struct {
			MetaPath string `json:"meta_path"`
		}
		if err := json.Unmarshal([]byte(out), &saved); err != nil {
			t.Fatalf("unmarshal save output: %v", err)
		}

		code, valOut, valErr := runCLI(t, nil, "spec", "validate", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec validate valid saved spec failed (%d): out=%s err=%s", code, valOut, valErr)
		}
		var valRes struct {
			OK       bool     `json:"ok"`
			Errors   []string `json:"errors"`
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(valOut), &valRes); err != nil {
			t.Fatalf("unmarshal validate output: %v", err)
		}
		if !valRes.OK || len(valRes.Errors) != 0 || len(valRes.Warnings) != 0 {
			t.Errorf("expected ok=true, 0 errors, 0 warnings for valid saved tier/effort, got %+v", valRes)
		}

		// Tamper sidecar JSON to below-floor tier/effort -> spec validate fails closed (exit 1).
		rawMeta, err := os.ReadFile(saved.MetaPath)
		if err != nil {
			t.Fatalf("read meta sidecar: %v", err)
		}
		var metaObj map[string]any
		if err := json.Unmarshal(rawMeta, &metaObj); err != nil {
			t.Fatalf("unmarshal meta sidecar: %v", err)
		}
		metaObj["author_model_tier"] = "standard"
		metaObj["author_effort"] = "low"
		tamperedBytes, err := json.MarshalIndent(metaObj, "", "  ")
		if err != nil {
			t.Fatalf("marshal tampered meta: %v", err)
		}
		if err := os.WriteFile(saved.MetaPath, tamperedBytes, 0o600); err != nil {
			t.Fatalf("write tampered meta: %v", err)
		}

		code, valOut, _ = runCLI(t, nil, "spec", "validate", repo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("expected exit 1 on tampered below-floor sidecar, got %d (out=%s)", code, valOut)
		}
		if err := json.Unmarshal([]byte(valOut), &valRes); err != nil {
			t.Fatalf("unmarshal tampered validate output: %v", err)
		}
		if valRes.OK || len(valRes.Errors) == 0 {
			t.Errorf("expected ok=false with floor errors on tampered sidecar, got %+v", valRes)
		}
	})

	t.Run("v3_spec_save_agent_id_and_show_redaction", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "v3_agent_id_repo")
		setupSpecGitRepo(t, repo, "feat/v3-agent-id", true)
		seedArchitectSpawn(t, repo, config.ModeProject, home)

		code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--agent-id", "arch-123", "--model-tier", "flagship", "--effort", "high", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save --agent-id failed (%d): out=%s err=%s", code, out, errOut)
		}
		// JSON show exposes author_agent_id.
		code, showJSON, showErr := runCLI(t, nil, "spec", "show", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec show --json failed (%d): out=%s err=%s", code, showJSON, showErr)
		}
		var showObj struct {
			Metadata struct {
				AuthorAgentID string `json:"author_agent_id"`
				Revisions     []struct {
					AuthorAgentID string `json:"author_agent_id"`
				} `json:"revisions"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(showJSON), &showObj); err != nil {
			t.Fatalf("unmarshal spec show JSON: %v", err)
		}
		if showObj.Metadata.AuthorAgentID != "arch-123" || len(showObj.Metadata.Revisions) != 1 || showObj.Metadata.Revisions[0].AuthorAgentID != "arch-123" {
			t.Errorf("expected author_agent_id=arch-123 in metadata and revisions, got %+v", showObj.Metadata)
		}
		// Human show renders author_agent_id row and revision annotation.
		code, showHuman, showHumanErr := runCLI(t, nil, "spec", "show", repo, "--home", home)
		if code != 0 {
			t.Fatalf("spec show human failed (%d): out=%s err=%s", code, showHuman, showHumanErr)
		}
		if !strings.Contains(showHuman, "author_agent_id") || !strings.Contains(showHuman, "arch-123") {
			t.Errorf("expected human spec show to render author_agent_id=arch-123:\n%s", showHuman)
		}

		// Secret passed via --agent-id is redacted before persistence and display.
		secretTok := "gh" + "p_" + "9xK2mP7qR4vT8wZ1cB5nL3fH6jD0sY2eU9aW"
		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--agent-id", "arch-"+secretTok, "--reason", "redact test", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save secret --agent-id failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, showSecret, showSecretErr := runCLI(t, nil, "spec", "show", repo, "--home", home)
		if code != 0 {
			t.Fatalf("spec show after secret agent-id failed (%d): out=%s err=%s", code, showSecret, showSecretErr)
		}
		if strings.Contains(showSecret, secretTok) {
			t.Errorf("spec show leaked raw secret from --agent-id:\n%s", showSecret)
		}
		if !strings.Contains(showSecret, "REDACTED") {
			t.Errorf("expected REDACTED marker for secret --agent-id:\n%s", showSecret)
		}
	})

	t.Run("v3_strict_provenance_v1_and_fresh_v2", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "v3_provenance_repo")
		setupSpecGitRepo(t, repo, "feat/v3-prov", true)

		// 1. v1 fails closed without observed architect spawn in spawn_log.json.
		code, out, _ := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--home", home, "--json")
		if code != 1 || !strings.Contains(strings.ToLower(out), "spawn_log") {
			t.Errorf("expected v1 without architect spawn to fail closed, got code=%d out=%s", code, out)
		}

		// 2. Seed qualifying architect spawn -> v1 succeeds.
		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected v1 with architect spawn to succeed (%d): out=%s err=%s", code, out, errOut)
		}

		// 3. v2 fails closed when reusing stale v1 architect spawn.
		code, out, _ = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--reason", "stale spawn", "--home", home, "--json")
		if code != 1 || !strings.Contains(strings.ToLower(out), "fresh observed architect spawn") {
			t.Errorf("expected v2 with stale architect spawn to fail closed, got code=%d out=%s", code, out)
		}

		// 4. Fresh architect spawn -> v2 succeeds.
		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, out, errOut = runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--reason", "fresh spawn", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected v2 with fresh architect spawn to succeed (%d): out=%s err=%s", code, out, errOut)
		}
		if !strings.Contains(out, `"revision": 2`) {
			t.Errorf("expected revision 2 in output:\n%s", out)
		}
	})

	t.Run("v3_hooks_allow_once_architect_spec_round_trip", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "v3_allow_once_repo")
		setupSpecGitRepo(t, repo, "feat/v3-allow", true)

		code, out, errOut := runCLI(t, nil, "hooks", "allow-once", "--repo", repo, "--action", "architect-spec", "--reason", "owner approved trivial patch", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks allow-once --action architect-spec failed (%d): out=%s err=%s", code, out, errOut)
		}
		var res struct {
			OK    bool `json:"ok"`
			Token struct {
				Action string `json:"action"`
				Reason string `json:"reason"`
			} `json:"token"`
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("unmarshal allow-once JSON: %v", err)
		}
		if !res.OK || res.Token.Action != sweepreceipt.AllowActionArchitectSpec || res.Token.Reason != "owner approved trivial patch" {
			t.Errorf("unexpected allow-once payload: %+v", res)
		}
	})

	t.Run("I7_5_option_c_hookless_and_allow_once_dry_run", func(t *testing.T) {
		t.Parallel()
		// Hookless mode (isolated home with zero installed hooks, no spawn_log.json).
		hlHome := filepath.Join(tmp, "i7_5_hl_home")
		if err := os.MkdirAll(hlHome, 0o700); err != nil {
			t.Fatal(err)
		}
		hlRepo := filepath.Join(tmp, "i7_5_hl_repo")
		setupSpecGitRepo(t, hlRepo, "feat/i7-5-hl", true)

		// v1 without --agent-id fails closed.
		code, out, _ := runCLI(t, nil, "spec", "save", hlRepo, "--file", specPath, "--home", hlHome, "--json")
		if code != 1 || !strings.Contains(out, "--agent-id") || !strings.Contains(strings.ToLower(out), "spawn_log.json") {
			t.Fatalf("hookless v1 without --agent-id expected exit 1 mentioning --agent-id and spawn_log.json, got code=%d out=%s", code, out)
		}
		// v1 with --agent-id succeeds with warning.
		code, out, errOut := runCLI(t, nil, "spec", "save", hlRepo, "--file", specPath, "--agent-id", "arch-hookless-1", "--home", hlHome, "--json")
		if code != 0 || !strings.Contains(out, "verified --agent-id only") {
			t.Fatalf("hookless v1 with --agent-id expected exit 0 with warning, got code=%d out=%s err=%s", code, out, errOut)
		}
		// v2 without --reason fails closed.
		code, out, _ = runCLI(t, nil, "spec", "save", hlRepo, "--file", specPath, "--agent-id", "arch-hookless-2", "--home", hlHome, "--json")
		if code != 1 || !strings.Contains(out, "--reason") {
			t.Fatalf("hookless v2 without --reason expected exit 1 mentioning --reason, got code=%d out=%s", code, out)
		}
		// v2 with --agent-id + --reason succeeds with warning.
		code, out, errOut = runCLI(t, nil, "spec", "save", hlRepo, "--file", specPath, "--agent-id", "arch-hookless-2", "--reason", "updated contract", "--home", hlHome, "--json")
		if code != 0 || !strings.Contains(out, `"revision": 2`) || !strings.Contains(out, "verified --agent-id only") {
			t.Fatalf("hookless v2 with --agent-id and --reason expected exit 0, got code=%d out=%s err=%s", code, out, errOut)
		}

		// Active-hook mode: repo .claude/settings.json has stewardkit hooks guard -> enforces spawn_log.json.
		actHome := filepath.Join(tmp, "i7_5_act_home")
		if err := os.MkdirAll(actHome, 0o700); err != nil {
			t.Fatal(err)
		}
		actRepo := filepath.Join(tmp, "i7_5_act_repo")
		setupSpecGitRepo(t, actRepo, "feat/i7-5-act", true)
		writeFixtureFile(t, actRepo, ".claude/settings.json", `{"hooks":{"PreToolUse":[{"matcher":"Agent","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format claude"}]}]}}`)

		// Fails closed without spawn_log.json or allow-once.
		code, out, _ = runCLI(t, nil, "spec", "save", actRepo, "--file", specPath, "--agent-id", "arch-1", "--home", actHome, "--json")
		if code != 1 || !strings.Contains(strings.ToLower(out), "spawn_log.json") {
			t.Fatalf("active-hook v1 without spawn log expected exit 1, got code=%d out=%s", code, out)
		}
		// Grant allow-once --action architect-spec.
		code, out, errOut = runCLI(t, nil, "hooks", "allow-once", "--repo", actRepo, "--action", "architect-spec", "--reason", "approved override", "--home", actHome, "--json")
		if code != 0 {
			t.Fatalf("hooks allow-once failed (%d): out=%s err=%s", code, out, errOut)
		}
		// --dry-run succeeds WITHOUT consuming the token.
		code, out, errOut = runCLI(t, nil, "spec", "save", actRepo, "--file", specPath, "--dry-run", "--home", actHome, "--json")
		if code != 0 || !strings.Contains(out, "dry-run; token not consumed") {
			t.Fatalf("active-hook --dry-run with allow-once expected exit 0 without consumption, got code=%d out=%s err=%s", code, out, errOut)
		}
		// Live save consumes the token and succeeds.
		code, out, errOut = runCLI(t, nil, "spec", "save", actRepo, "--file", specPath, "--home", actHome, "--json")
		if code != 0 || !strings.Contains(out, "single-use allow-once token") {
			t.Fatalf("active-hook live save with allow-once expected exit 0 consuming token, got code=%d out=%s err=%s", code, out, errOut)
		}
		// Next save fails closed because token was consumed.
		code, out, _ = runCLI(t, nil, "spec", "save", actRepo, "--file", specPath, "--reason", "no token", "--home", actHome, "--json")
		if code != 1 {
			t.Fatalf("expected subsequent save after token consumption to fail closed, got code=%d out=%s", code, out)
		}
	})

	t.Run("i7b_16_validate_file_branch_mutual_exclusion_and_show_author_model", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "i7b_16_repo")
		setupSpecGitRepo(t, repo, "feat/i7b-16", true)

		code, out, _ := runCLI(t, nil, "spec", "validate", repo, "--file", specPath, "--branch", "feat/i7b-16", "--home", home, "--json")
		if code != 2 || !strings.Contains(strings.ToLower(out), "mutually exclusive") {
			t.Fatalf("expected exit 2 mutually exclusive error, got code=%d out=%s", code, out)
		}

		seedArchitectSpawn(t, repo, config.ModeProject, home)
		code, saveOut, saveErr := runCLI(t, nil, "spec", "save", repo, "--file", specPath, "--model-tier", "flagship", "--effort", "high", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save failed (%d): out=%s err=%s", code, saveOut, saveErr)
		}
		code, showOut, showErr := runCLI(t, nil, "spec", "show", repo, "--home", home)
		if code != 0 {
			t.Fatalf("spec show failed (%d): out=%s err=%s", code, showOut, showErr)
		}
		if !strings.Contains(showOut, "author_model") || !strings.Contains(showOut, "flagship/high") {
			t.Errorf("expected human spec show to render author_model=flagship/high:\n%s", showOut)
		}

		// I7B-4: human user-config show prints specialists.architect_handoff when configured.
		ucHome := t.TempDir()
		if code, initOut, initErr := runCLI(t, nil, "user-config", "init", "--home", ucHome, "--architect-handoff", "always", "--json"); code != 0 {
			t.Fatalf("user-config init failed (%d): out=%s err=%s", code, initOut, initErr)
		}
		code, ucShowOut, ucShowErr := runCLI(t, nil, "user-config", "show", "--home", ucHome)
		if code != 0 {
			t.Fatalf("user-config show failed (%d): out=%s err=%s", code, ucShowOut, ucShowErr)
		}
		if !strings.Contains(ucShowOut, "specialists.architect_handoff") || !strings.Contains(ucShowOut, "always") {
			t.Errorf("expected human user-config show to print specialists.architect_handoff=always:\n%s", ucShowOut)
		}
	})

	t.Run("i7c_4_global_mode_subdir_and_excluded_subdir", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		setupSpecGitRepo(t, repo, "feat/global-subdir", false)
		subDir := filepath.Join(repo, "services", "api")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}

		specPath := filepath.Join(t.TempDir(), "spec.md")
		if err := os.WriteFile(specPath, []byte(testValidArchitectSpec), 0o644); err != nil {
			t.Fatal(err)
		}

		// Save from nested subdir, then show/validate/clear from repo root (must resolve same git root!).
		code, saveOut, saveErr := runCLI(t, nil, "spec", "save", subDir, "--file", specPath, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("spec save from global subdir failed (%d): out=%s err=%s", code, saveOut, saveErr)
		}
		code, showOut, showErr := runCLI(t, nil, "spec", "show", repo, "--home", home, "--json")
		if code != 0 || !strings.Contains(showOut, `"exists": true`) {
			t.Fatalf("spec show from repo root did not find subdir-saved spec (%d): out=%s err=%s", code, showOut, showErr)
		}
		code, valOut, valErr := runCLI(t, nil, "spec", "validate", subDir, "--branch", "feat/global-subdir", "--home", home, "--json")
		if code != 0 || !strings.Contains(valOut, `"ok": true`) {
			t.Fatalf("spec validate from global subdir failed (%d): out=%s err=%s", code, valOut, valErr)
		}
		code, clrOut, clrErr := runCLI(t, nil, "spec", "clear", subDir, "--home", home, "--json")
		if code != 0 || !strings.Contains(clrOut, `"removed_count": 2`) {
			t.Fatalf("spec clear from global subdir failed (%d): out=%s err=%s", code, clrOut, clrErr)
		}

		// Excluded subdir inside a Global Mode git repo MUST fail closed (exit 1) before FindGitRootPureFS.
		exclSub := filepath.Join(repo, "excluded-sub")
		if err := os.MkdirAll(exclSub, 0o755); err != nil {
			t.Fatal(err)
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.ExcludePaths = []string{exclSub}
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatal(err)
		}
		code, exclOut, exclErr := runCLI(t, nil, "spec", "show", exclSub, "--home", home, "--json")
		if code != 1 || !strings.Contains(exclOut+exclErr, "excluded") {
			t.Fatalf("expected excluded subdir to fail closed (exit 1), got (%d): out=%s err=%s", code, exclOut, exclErr)
		}
	})

	t.Run("i7d_3_sweep_prep_arch_spec_conflicts_exit_1", func(t *testing.T) {
		t.Parallel()
		repo := filepath.Join(tmp, "i7d_3_conflicts_repo")
		setupSpecGitRepo(t, repo, "feat/i7d-3", true)
		cases := []struct {
			name string
			args []string
			want string
		}{
			{"arch_spec_baseline", []string{"--arch-spec", specPath, "--baseline"}, "cannot combine --arch-spec with --baseline"},
			{"arch_spec_unfreeze", []string{"--arch-spec", specPath, "--unfreeze"}, "cannot combine --arch-spec with --unfreeze"},
			{"arch_spec_scope", []string{"--arch-spec", specPath, "--simplify", "--scope", "src/app.go"}, "cannot combine --arch-spec with --scope"},
			{"no_arch_spec_baseline", []string{"--no-arch-spec", "--baseline"}, "cannot combine --no-arch-spec with --baseline"},
			{"no_arch_spec_unfreeze", []string{"--no-arch-spec", "--unfreeze"}, "cannot combine --no-arch-spec with --unfreeze"},
			{"no_arch_spec_scope", []string{"--no-arch-spec", "--simplify", "--scope", "src/app.go"}, "cannot combine --no-arch-spec with --scope"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmdArgs := append([]string{"sweep-prep", repo}, tc.args...)
				cmdArgs = append(cmdArgs, "--home", home, "--json")
				code, out, errOut := runCLI(t, nil, cmdArgs...)
				if code != 1 || !strings.Contains(out+errOut, tc.want) {
					t.Fatalf("sweep-prep %v expected exit 1 containing %q, got code=%d out=%s err=%s", tc.args, tc.want, code, out, errOut)
				}
			})
		}
	})
}
