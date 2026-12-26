package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func testEnv(homeDir string) map[string]string {
	return map[string]string{
		"HOME":            homeDir,
		"USERPROFILE":     homeDir,
		"XDG_CONFIG_HOME": filepath.Join(homeDir, ".config"),
		"XDG_STATE_HOME":  filepath.Join(homeDir, ".local", "state"),
		"XDG_CACHE_HOME":  filepath.Join(homeDir, ".cache"),
		"LOCALAPPDATA":    filepath.Join(homeDir, "AppData", "Local"),
		"APPDATA":         filepath.Join(homeDir, "AppData", "Roaming"),
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	res, err := gitutil.RunGit(context.Background(), dir, args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v (stderr=%s)", args, dir, err, res.Stderr)
	}
	return strings.TrimSpace(res.Stdout)
}

func writeTestFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func initTestGitRepo(t *testing.T, projectTOML string) (repoDir, homeDir string, env map[string]string) {
	t.Helper()
	repoDir = t.TempDir()
	homeDir = t.TempDir()
	env = testEnv(homeDir)

	runTestGit(t, repoDir, "init", "-b", "main")
	runTestGit(t, repoDir, "config", "user.name", "StewardKit Test")
	runTestGit(t, repoDir, "config", "user.email", "test@example.com")
	runTestGit(t, repoDir, "config", "commit.gpgsign", "false")

	if projectTOML != "" {
		writeTestFile(t, filepath.Join(repoDir, ".stewardkit.toml"), projectTOML, 0o644)
	}
	writeTestFile(t, filepath.Join(repoDir, "README.md"), "# Demo\n", 0o644)
	writeTestFile(t, filepath.Join(repoDir, "docs", "intent.md"), "# Intent\n", 0o644)
	writeTestFile(t, filepath.Join(repoDir, "app.go"), "package main\n\nfunc main() {}\n", 0o644)

	runTestGit(t, repoDir, "add", ".")
	runTestGit(t, repoDir, "commit", "-m", "initial commit")
	return repoDir, homeDir, env
}

const minimalProjectTOML = `[stewardkit]
schema_version = 1
profile = "standard"
orchestration_mode = "subagents"
harnesses = ["claude"]

[stewardkit.git]
default_branch = "main"
delivery_mode = "pull-request"
push_policy = "on-delivery"

[stewardkit.bar]
require_tests_doc_parity = false
no_test_figures_in_docs = true
protected_files = ["docs/intent.md"]
exempt_review_files = ["docs/findings.md", "docs/nits/**"]

[stewardkit.tests]
check_doc_readers = false
`

func excludedConfig() *config.Config {
	cfg := defaultGlobalConfig()
	cfg.Mode = config.ModeExcluded
	return cfg
}

func TestGitHooksInstallStatusAndUninstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("InstallStatusNoClobberForceAndUninstall", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GitHookOptions{HomeDir: home, Env: env}

		// Initial status: all 3 missing.
		st0, err := StatusGitHooks(ctx, repo, opts)
		if err != nil {
			t.Fatalf("StatusGitHooks initial: %v", err)
		}
		if len(st0.Entries) != 3 {
			t.Fatalf("expected 3 hook status entries, got %d", len(st0.Entries))
		}
		for _, e := range st0.Entries {
			if e.Status != HookStatusMissing {
				t.Errorf("initial hook %s status = %q, want %q", e.Name, e.Status, HookStatusMissing)
			}
		}

		// Install all managed hooks.
		inst, err := InstallGitHooks(ctx, repo, opts)
		if err != nil {
			t.Fatalf("InstallGitHooks: %v", err)
		}
		if !inst.OK || len(inst.Installed) != 3 {
			t.Fatalf("InstallGitHooks result = %+v, want OK with 3 installed", inst)
		}
		for _, h := range ManagedGitHooks {
			p := filepath.Join(inst.HooksDir, h)
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				t.Fatalf("read installed hook %s: %v", h, rerr)
			}
			if !strings.Contains(string(raw), ManagedHookMarker) || !strings.Contains(string(raw), "exec stewardkit hooks run "+h+" -- \"$@\"") {
				t.Errorf("hook %s unexpected content: %q", h, string(raw))
			}
			if runtime.GOOS != "windows" {
				info, serr := os.Stat(p)
				if serr != nil || info.Mode().Perm()&0o111 == 0 {
					t.Errorf("hook %s not executable (mode=%v, err=%v)", h, info.Mode(), serr)
				}
			}
		}

		// Status now reports all installed.
		st1, err := StatusGitHooks(ctx, repo, opts)
		if err != nil {
			t.Fatalf("StatusGitHooks after install: %v", err)
		}
		for _, e := range st1.Entries {
			if e.Status != HookStatusInstalled {
				t.Errorf("hook %s status = %q, want %q", e.Name, e.Status, HookStatusInstalled)
			}
		}

		// Replace pre-commit with a custom hook and verify no-clobber without --force.
		customContent := "#!/bin/sh\necho custom-user-hook\n"
		writeTestFile(t, filepath.Join(inst.HooksDir, "pre-commit"), customContent, 0o755)

		stCustom, err := StatusGitHooks(ctx, repo, opts)
		if err != nil {
			t.Fatalf("StatusGitHooks with custom hook: %v", err)
		}
		if stCustom.Entries[0].Status != HookStatusCustomExisting {
			t.Errorf("pre-commit status = %q, want %q", stCustom.Entries[0].Status, HookStatusCustomExisting)
		}

		if _, err := InstallGitHooks(ctx, repo, opts); err == nil {
			t.Fatal("expected InstallGitHooks without Force to fail on custom pre-commit hook")
		} else {
			var he *HooksError
			if !errors.As(err, &he) || !strings.Contains(err.Error(), "--force") {
				t.Errorf("expected HooksError mentioning --force, got: %v", err)
			}
		}

		// Uninstall removes ONLY StewardKit-managed hooks, preserving custom pre-commit.
		uninst, err := UninstallGitHooks(ctx, repo, opts)
		if err != nil {
			t.Fatalf("UninstallGitHooks: %v", err)
		}
		if len(uninst.Uninstalled) != 2 || len(uninst.Skipped) != 1 || uninst.Skipped[0] != "pre-commit" {
			t.Fatalf("UninstallGitHooks = %+v, want 2 uninstalled + pre-commit skipped", uninst)
		}
		if raw, rerr := os.ReadFile(filepath.Join(inst.HooksDir, "pre-commit")); rerr != nil || string(raw) != customContent {
			t.Fatalf("custom pre-commit hook was altered or deleted: err=%v raw=%q", rerr, string(raw))
		}

		// Force install overwrites custom hook cleanly.
		forceOpts := opts
		forceOpts.Force = true
		forceInst, err := InstallGitHooks(ctx, repo, forceOpts)
		if err != nil {
			t.Fatalf("InstallGitHooks --force: %v", err)
		}
		if len(forceInst.Installed) != 3 || len(forceInst.Warnings) != 1 {
			t.Fatalf("InstallGitHooks --force = %+v, want 3 installed + 1 warning", forceInst)
		}
	})

	t.Run("CustomCoreHooksPathAndExcludedModeAndSymlinkRejection", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, repo, "config", "core.hooksPath", ".githooks")

		inst, err := InstallGitHooks(ctx, repo, GitHookOptions{HomeDir: home, Env: env, Hooks: []string{"pre-commit"}})
		if err != nil {
			t.Fatalf("InstallGitHooks with core.hooksPath: %v", err)
		}
		if filepath.Base(inst.HooksDir) != ".githooks" || len(inst.Installed) != 1 || inst.Installed[0] != "pre-commit" {
			t.Fatalf("unexpected core.hooksPath install result: %+v", inst)
		}

		// Excluded mode: Install & Uninstall fail closed; Status returns clean excluded.
		exclOpts := GitHookOptions{Config: excludedConfig(), HomeDir: home, Env: env}
		if _, err := InstallGitHooks(ctx, repo, exclOpts); err == nil {
			t.Error("expected InstallGitHooks to fail closed on ModeExcluded")
		}
		if _, err := UninstallGitHooks(ctx, repo, exclOpts); err == nil {
			t.Error("expected UninstallGitHooks to fail closed on ModeExcluded")
		}
		stExcl, err := StatusGitHooks(ctx, repo, exclOpts)
		if err != nil || !stExcl.OK || stExcl.Mode != config.ModeExcluded || len(stExcl.Entries) != 0 {
			t.Fatalf("StatusGitHooks ModeExcluded = (%+v, %v), want clean excluded", stExcl, err)
		}

		// Symlinked hooks directory rejected fail-closed on Unix.
		if runtime.GOOS != "windows" {
			outsideDir := t.TempDir()
			linkHooks := filepath.Join(repo, "symhooks")
			if err := os.Symlink(outsideDir, linkHooks); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			runTestGit(t, repo, "config", "core.hooksPath", "symhooks")
			if _, err := InstallGitHooks(ctx, repo, GitHookOptions{HomeDir: home, Env: env}); err == nil {
				t.Fatal("expected InstallGitHooks to reject symlinked core.hooksPath")
			}
		}
	})
}

func TestGitHooksRunPreCommitPrePushAndCommitMsg(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("PreCommitChecks", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		// Sync repo so CLAUDE.md exists and is in sync.
		if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo: %v", err)
		}
		runTestGit(t, repo, "add", ".")
		runTestGit(t, repo, "commit", "-m", "sync managed files")

		// 1. Direct commit on default branch blocked; STEWARDKIT_ALLOW_DEFAULT_BRANCH=1 allows it.
		writeTestFile(t, filepath.Join(repo, "ok.go"), "package main\nfunc ok() {}\n", 0o644)
		runTestGit(t, repo, "add", "ok.go")
		resMain, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("RunGitHook pre-commit on main: %v", err)
		}
		if !resMain.Blocked || resMain.OK {
			t.Fatalf("expected pre-commit on main to be blocked, got %+v", resMain)
		}
		envAllowMain := testEnv(home)
		envAllowMain["STEWARDKIT_ALLOW_DEFAULT_BRANCH"] = "1"
		resMainAllowed, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envAllowMain})
		if err != nil {
			t.Fatalf("RunGitHook pre-commit on main with override: %v", err)
		}
		if resMainAllowed.Blocked || !resMainAllowed.OK {
			t.Fatalf("expected pre-commit on main with STEWARDKIT_ALLOW_DEFAULT_BRANCH=1 to pass, got %+v", resMainAllowed)
		}

		// Switch to feature branch for remaining pre-commit checks.
		runTestGit(t, repo, "checkout", "-b", "feat/hook-checks")

		// 2. Blocked staged glob (.env) blocked.
		writeTestFile(t, filepath.Join(repo, ".env"), "FOO=bar\n", 0o644)
		runTestGit(t, repo, "add", "-f", ".env")
		resGlob, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resGlob.Blocked {
			t.Fatalf("expected blocked_staged_globs to fail for .env, got (%+v, %v)", resGlob, err)
		}
		runTestGit(t, repo, "reset", "HEAD", "--", ".env")
		_ = os.Remove(filepath.Join(repo, ".env"))

		// 3. Protected file (docs/intent.md) blocked without STEWARDKIT_ALLOW_PROTECTED=1.
		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent updated\n", 0o644)
		runTestGit(t, repo, "add", "docs/intent.md")
		resProt, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resProt.Blocked {
			t.Fatalf("expected protected_files to fail for docs/intent.md, got (%+v, %v)", resProt, err)
		}
		envAllowProt := testEnv(home)
		envAllowProt["STEWARDKIT_ALLOW_PROTECTED"] = "1"
		resProtAllowed, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envAllowProt})
		if err != nil {
			t.Fatalf("pre-commit with STEWARDKIT_ALLOW_PROTECTED=1 error: %v", err)
		}
		for _, c := range resProtAllowed.Checks {
			if c.Name == "protected_files" && c.Status != checks.StatusPass {
				t.Errorf("protected_files should pass with STEWARDKIT_ALLOW_PROTECTED=1, got %+v", c)
			}
		}
		runTestGit(t, repo, "reset", "HEAD", "--", "docs/intent.md")
		runTestGit(t, repo, "checkout", "--", "docs/intent.md")

		// 4. Staged secret blocked.
		fakeSecret := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		writeTestFile(t, filepath.Join(repo, "leak.txt"), "token = "+fakeSecret+"\n", 0o644)
		runTestGit(t, repo, "add", "leak.txt")
		resSec, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resSec.Blocked {
			t.Fatalf("expected secret_scan to block staged secret, got (%+v, %v)", resSec, err)
		}
		if strings.Contains(resSec.Summary, fakeSecret) {
			t.Error("secret leaked in HookRunResult.Summary")
		}
		runTestGit(t, repo, "reset", "HEAD", "--", "leak.txt")
		_ = os.Remove(filepath.Join(repo, "leak.txt"))

		// 5. Sync drift on managed harness file blocked.
		writeTestFile(t, filepath.Join(repo, "CLAUDE.md"), "<!-- stewardkit:start -->\ndrifted content\n<!-- stewardkit:end -->\n", 0o644)
		runTestGit(t, repo, "add", "CLAUDE.md")
		resDrift, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resDrift.Blocked {
			t.Fatalf("expected repo_sync to block drifted CLAUDE.md, got (%+v, %v)", resDrift, err)
		}
		foundDriftFail := false
		for _, c := range resDrift.Checks {
			if c.Name == "repo_sync" && c.Status == checks.StatusFail {
				foundDriftFail = true
			}
		}
		if !foundDriftFail {
			t.Errorf("expected repo_sync FAIL check, got %+v", resDrift.Checks)
		}
	})

	t.Run("PrePushForceDefaultReceiptExemptAndEveryCommit", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		baseSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// Create a diverging commit on another branch to simulate force-push.
		runTestGit(t, repo, "checkout", "-b", "other-branch")
		writeTestFile(t, filepath.Join(repo, "other.go"), "package main\nfunc other() {}\n", 0o644)
		runTestGit(t, repo, "add", "other.go")
		runTestGit(t, repo, "commit", "-m", "other commit")
		otherSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		runTestGit(t, repo, "checkout", "-b", "feat/push-test", "main")
		writeTestFile(t, filepath.Join(repo, "feat.go"), "package main\nfunc feat() {}\n", 0o644)
		runTestGit(t, repo, "add", "feat.go")
		runTestGit(t, repo, "commit", "-m", "feat commit")
		featSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// 1. Force-push blocked (otherSHA is not an ancestor of featSHA).
		forceStdin := strings.NewReader("refs/heads/feat/push-test " + featSHA + " refs/heads/feat/push-test " + otherSHA + "\n")
		resForce, err := RunGitHook(ctx, repo, "pre-push", nil, forceStdin, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resForce.Blocked {
			t.Fatalf("expected pre-push force-push to be blocked, got (%+v, %v)", resForce, err)
		}

		// 2. Direct push to default branch blocked under delivery_mode=pull-request.
		mainStdin := strings.NewReader("refs/heads/feat/push-test " + featSHA + " refs/heads/main " + baseSHA + "\n")
		resMainPush, err := RunGitHook(ctx, repo, "pre-push", nil, mainStdin, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMainPush.Blocked {
			t.Fatalf("expected direct push to main to be blocked, got (%+v, %v)", resMainPush, err)
		}

		// 3. Un-swept feature branch push blocked under on-delivery.
		zeroOID := strings.Repeat("0", 40)
		featStdin := "refs/heads/feat/push-test " + featSHA + " refs/heads/feat/push-test " + zeroOID + "\n"
		resUnswept, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(featStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resUnswept.Blocked {
			t.Fatalf("expected un-swept push to be blocked under on-delivery, got (%+v, %v)", resUnswept, err)
		}

		// 4. Stamped sweep receipt passes pre-push!
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", featSHA, cfg)
		if err != nil || zeroExit {
			t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
		}
		resolveOpts := config.ResolveOptions{HomeDir: home, Env: env}
		if _, err := sweepreceipt.RecordPendingReceipt(repo, "main", featSHA, treeHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, cfg, resolveOpts); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "reviewer-1", LoadedSkill: "backend", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg, Env: env,
		}); err != nil {
			t.Fatalf("StampPass code-review: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "triager-2", LoadedSkill: "triage", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg, Env: env,
		}); err != nil {
			t.Fatalf("StampPass triage: %v", err)
		}
		resStamped, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(featStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resStamped.Blocked || !resStamped.OK {
			t.Fatalf("expected stamped pre-push to pass, got (%+v, %v)", resStamped, err)
		}

		// 5. Exempt-only commit passes without a sweep receipt (zero_change_exit).
		runTestGit(t, repo, "checkout", "-b", "feat/exempt-only", "main")
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n", 0o644)
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "update findings")
		exemptSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		exemptStdin := "refs/heads/feat/exempt-only " + exemptSHA + " refs/heads/feat/exempt-only " + zeroOID + "\n"
		resExempt, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(exemptStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resExempt.Blocked || !resExempt.OK {
			t.Fatalf("expected exempt-only push to pass, got (%+v, %v)", resExempt, err)
		}

		// 6. push_policy = every-commit passes even without a sweep receipt.
		runTestGit(t, repo, "checkout", "feat/push-test")
		writeTestFile(t, filepath.Join(repo, "feat2.go"), "package main\nfunc feat2() {}\n", 0o644)
		runTestGit(t, repo, "add", "feat2.go")
		runTestGit(t, repo, "commit", "-m", "second feat commit")
		feat2SHA := runTestGit(t, repo, "rev-parse", "HEAD")
		everyCfg := *cfg
		everyCfg.Git.PushPolicy = "every-commit"
		feat2Stdin := "refs/heads/feat/push-test " + feat2SHA + " refs/heads/feat/push-test " + zeroOID + "\n"
		resEvery, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(feat2Stdin), GitHookOptions{HomeDir: home, Env: env, Config: &everyCfg})
		if err != nil || resEvery.Blocked || !resEvery.OK {
			t.Fatalf("expected every-commit pre-push to pass, got (%+v, %v)", resEvery, err)
		}
	})

	t.Run("PrePushFindingsHygieneGate", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		zeroOID := strings.Repeat("0", 40)
		now := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)

		runTestGit(t, repo, "checkout", "-b", "feat/hygiene-push", "main")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package main\nfunc app() {}\n", 0o644)
		runTestGit(t, repo, "add", "app.go")
		runTestGit(t, repo, "commit", "-m", "add app")

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		stampCurrent := func() string {
			t.Helper()
			sha := runTestGit(t, repo, "rev-parse", "HEAD")
			treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", sha, cfg)
			if err != nil || zeroExit {
				t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
			}
			resolveOpts := config.ResolveOptions{HomeDir: home, Env: env}
			if _, err := sweepreceipt.RecordPendingReceipt(repo, "main", sha, treeHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, cfg, resolveOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1", LoadedSkill: "backend", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg, Env: env,
			}); err != nil {
				t.Fatalf("StampPass code-review: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "tri-2", LoadedSkill: "triage", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg, Env: env,
			}); err != nil {
				t.Fatalf("StampPass triage: %v", err)
			}
			return sha
		}
		findHookCheck := func(list []checks.CheckResult, name string) (checks.CheckResult, bool) {
			for _, c := range list {
				if c.Name == name {
					return c, true
				}
			}
			return checks.CheckResult{}, false
		}
		commitFindings := func(doc string) string {
			t.Helper()
			writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), doc, 0o644)
			runTestGit(t, repo, "add", "docs/findings.md")
			runTestGit(t, repo, "commit", "-m", "update findings")
			return runTestGit(t, repo, "rev-parse", "HEAD")
		}

		// Stamp the non-exempt code change once (subsequent exempt docs/findings.md edits keep the same non_exempt_tree_hash!).
		_ = stampCurrent()

		// 1. on-delivery: missing completion stamp -> FAIL findings_hygiene.
		sha1 := commitFindings("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/hygiene-push` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `D-1` | Dropped | — | Dropped | Intentional design |\n")
		resMissingComp, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+sha1+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMissingComp.Blocked {
			t.Fatalf("expected missing completion stamp to block pre-push, got (%+v, %v)", resMissingComp, err)
		}
		fhChk, ok := findHookCheck(resMissingComp.Checks, "findings_hygiene")
		if !ok || fhChk.Status != checks.StatusFail || !strings.Contains(fhChk.Detail, "missing completion stamp") {
			t.Errorf("expected findings_hygiene FAIL for missing completion stamp, got (%+v, %v)", fhChk, ok)
		}

		// 2. on-delivery: open finding -> FAIL findings_hygiene.
		sha2 := commitFindings("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/hygiene-push` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `F-OPEN-1` | Keep | Bug | Open | Unresolved bug |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/hygiene-push` | Dec 22, 2026 | Done |\n")
		resOpen, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+sha2+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resOpen.Blocked {
			t.Fatalf("expected open finding to block pre-push, got (%+v, %v)", resOpen, err)
		}
		if c, ok := findHookCheck(resOpen.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "1 open finding(s)") {
			t.Errorf("expected findings_hygiene FAIL for open finding, got (%+v, %v)", c, ok)
		}

		// 3. on-delivery: uncleared Fixed row -> FAIL findings_hygiene.
		sha3 := commitFindings("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/hygiene-push` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `F-FIX-1` | Keep | Bug | Fixed | Fixed bug |\n" +
			"| `D-1` | Dropped | — | Dropped | Out of bar |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/hygiene-push` | Dec 22, 2026 | Done |\n")
		resFixed, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+sha3+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resFixed.Blocked {
			t.Fatalf("expected uncleared Fixed row to block pre-push, got (%+v, %v)", resFixed, err)
		}
		if c, ok := findHookCheck(resFixed.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "uncleared active finding row(s)") {
			t.Errorf("expected findings_hygiene FAIL for uncleared Fixed row, got (%+v, %v)", c, ok)
		}

		// 4. every-commit: already-completed branch with uncleared Fixed row STILL fails via check_bar!
		everyCfg := *cfg
		everyCfg.Git.PushPolicy = "every-commit"
		resEveryComp, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+sha3+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env, Config: &everyCfg})
		if err != nil || !resEveryComp.Blocked {
			t.Fatalf("expected every-commit push on already-completed branch with uncleared Fixed row to block via check_bar, got (%+v, %v)", resEveryComp, err)
		}
		if c, ok := findHookCheck(resEveryComp.Checks, "check_bar"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "uncleared active finding row(s)") {
			t.Errorf("expected check_bar FAIL for already-completed uncleared Fixed row under every-commit, got (%+v, %v)", c, ok)
		}

		// 5. every-commit: in-progress Fixed row (not yet completed) -> PASS!
		shaInProg := commitFindings("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/hygiene-push` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `F-FIX-1` | Keep | Bug | Fixed | Fixed bug |\n" +
			"| `D-1` | Dropped | — | Dropped | Out of bar |\n")
		resEveryInProg, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+shaInProg+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env, Config: &everyCfg})
		if err != nil || resEveryInProg.Blocked || !resEveryInProg.OK {
			t.Fatalf("expected every-commit in-progress Fixed row to PASS, got (%+v, %v)", resEveryInProg, err)
		}

		// 6. on-delivery: uncleared Open Follow-Up row -> FAIL findings_hygiene.
		shaFU := commitFindings("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/hygiene-push` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `F-FU-1` | Keep | Bug | Open Follow-Up | Follow up later |\n" +
			"| `D-1` | Dropped | — | Dropped | Out of bar |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/hygiene-push` | Dec 22, 2026 | Done |\n")
		resFU, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+shaFU+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resFU.Blocked {
			t.Fatalf("expected uncleared Open Follow-Up row to block pre-push, got (%+v, %v)", resFU, err)
		}
		if c, ok := findHookCheck(resFU.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "followup=1") {
			t.Errorf("expected findings_hygiene FAIL mentioning followup=1, got (%+v, %v)", c, ok)
		}

		// 7. on-delivery: cleared active rows + Dropped preserved + completion stamp -> PASS!
		if _, err := findings.CompleteBranch(ctx, repo, findings.CompleteOptions{
			Summary:     "Completed cleanly",
			ClearActive: true,
			HomeDir:     home,
			Now:         &now,
		}); err != nil {
			t.Fatalf("findings.CompleteBranch: %v", err)
		}
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "clear active findings and complete branch")
		shaClean := runTestGit(t, repo, "rev-parse", "HEAD")
		resClean, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+shaClean+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resClean.Blocked || !resClean.OK {
			t.Fatalf("expected cleared+Dropped+completed pre-push to PASS, got (%+v, %v)", resClean, err)
		}
		if c, ok := findHookCheck(resClean.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusPass {
			t.Errorf("expected findings_hygiene PASS, got (%+v, %v)", c, ok)
		}

		// 8. light profile: skipped cleanly -> PASS even with open/uncleared ledger.
		lightCfg := *cfg
		lightCfg.Profile = "light"
		resLight, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/hygiene-push "+sha2+" refs/heads/feat/hygiene-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env, Config: &lightCfg})
		if err != nil || resLight.Blocked || !resLight.OK {
			t.Fatalf("expected light profile pre-push to PASS, got (%+v, %v)", resLight, err)
		}
		if c, ok := findHookCheck(resLight.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusPass {
			t.Errorf("expected findings_hygiene PASS in light profile, got (%+v, %v)", c, ok)
		}

		// 9. per_branch_dir: completed branch with Fixed + Open Follow-Up rows -> PASS!
		pbTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "auto"

[stewardkit.git]
default_branch = "main"
delivery_mode = "pull-request"
push_policy = "on-delivery"

[stewardkit.docs]
findings = "docs/findings"

[stewardkit.bar]
require_tests_doc_parity = false
protected_files = ["docs/intent.md"]
exempt_review_files = ["docs/findings/**", "docs/nits/**"]

[stewardkit.tests]
roots = ["tests"]
check_doc_readers = false
`
		pbRepo, pbHome, pbEnv := initTestGitRepo(t, pbTOML)
		runTestGit(t, pbRepo, "checkout", "-b", "feat/pb-push", "main")
		writeTestFile(t, filepath.Join(pbRepo, "pb.go"), "package main\nfunc pb() {}\n", 0o644)
		writeTestFile(t, filepath.Join(pbRepo, "docs", "findings", "feat-pb-push.md"),
			"# Sweep Log: `feat/pb-push`\n\n| Branch | Status |\n| --- | --- |\n| `feat/pb-push` | Completed |\n\n"+
				"## Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n"+
				"| `PB-1` | Fixed | Fixed bug |\n| `PB-2` | Open Follow-Up | Later |\n", 0o644)
		runTestGit(t, pbRepo, "add", ".")
		runTestGit(t, pbRepo, "commit", "-m", "pb commit")
		pbSHA := runTestGit(t, pbRepo, "rev-parse", "HEAD")
		pbCfg, err := config.Load(ctx, pbRepo, config.LoadOptions{HomeDir: pbHome, Env: pbEnv})
		if err != nil {
			t.Fatalf("pb config.Load: %v", err)
		}
		pbHash, pbZero, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, pbRepo, "main", pbSHA, pbCfg)
		if err != nil || pbZero {
			t.Fatalf("pb ComputeNonExemptTreeHash = (%q, %v, %v)", pbHash, pbZero, err)
		}
		pbResolve := config.ResolveOptions{HomeDir: pbHome, Env: pbEnv}
		if _, err := sweepreceipt.RecordPendingReceipt(pbRepo, "main", pbSHA, pbHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, pbCfg, pbResolve); err != nil {
			t.Fatalf("pb RecordPendingReceipt: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, pbRepo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1", LoadedSkill: "backend", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: pbHome, Config: pbCfg, Env: pbEnv,
		}); err != nil {
			t.Fatalf("pb StampPass code-review: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, pbRepo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "tri-2", LoadedSkill: "triage", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: pbHome, Config: pbCfg, Env: pbEnv,
		}); err != nil {
			t.Fatalf("pb StampPass triage: %v", err)
		}
		resPB, err := RunGitHook(ctx, pbRepo, "pre-push", nil, strings.NewReader("refs/heads/feat/pb-push "+pbSHA+" refs/heads/feat/pb-push "+zeroOID+"\n"), GitHookOptions{HomeDir: pbHome, Env: pbEnv})
		if err != nil || resPB.Blocked || !resPB.OK {
			t.Fatalf("expected per_branch_dir pre-push to PASS with Fixed/Follow-Up rows, got (%+v, %v)", resPB, err)
		}
		if c, ok := findHookCheck(resPB.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusPass {
			t.Errorf("expected per_branch_dir findings_hygiene PASS, got (%+v, %v)", c, ok)
		}

		// 10. exempt-only zero_change_exit push -> PASS even with uncompleted findings file!
		runTestGit(t, repo, "checkout", "-b", "chore/exempt-findings-only", "main")
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `chore/exempt-findings-only` | In progress |\n", 0o644)
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "exempt-only findings chore")
		exemptSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		resExempt, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/chore/exempt-findings-only "+exemptSHA+" refs/heads/chore/exempt-findings-only "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resExempt.Blocked || !resExempt.OK {
			t.Fatalf("expected exempt-only zero_change_exit push to PASS, got (%+v, %v)", resExempt, err)
		}
		if c, ok := findHookCheck(resExempt.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusPass {
			t.Errorf("expected exempt-only findings_hygiene PASS, got (%+v, %v)", c, ok)
		}
	})

	t.Run("PrePushR2HardeningDetachedMultiBranchCommitTreeAndPushPolicy", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		zeroOID := strings.Repeat("0", 40)

		// Seed a committed Dropped row on main so exempt-only drop deletion can be tested.
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n"+
				"| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n"+
				"| `D-MAIN-KEEP` | Dropped | — | Dropped | Intentional baseline |\n", 0o644)
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "seed dropped finding on main")

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		stampSHA := func(targetRepo, targetHome string, targetEnv map[string]string, targetCfg *config.Config, sha string) {
			t.Helper()
			treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, targetRepo, "main", sha, targetCfg)
			if err != nil || zeroExit {
				t.Fatalf("ComputeNonExemptTreeHash(%s) = (%q, %v, %v)", sha, treeHash, zeroExit, err)
			}
			resolveOpts := config.ResolveOptions{HomeDir: targetHome, Env: targetEnv}
			if _, err := sweepreceipt.RecordPendingReceipt(targetRepo, "main", sha, treeHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, targetCfg, resolveOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, targetRepo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1", LoadedSkill: "backend", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: targetHome, Config: targetCfg, Env: targetEnv,
			}); err != nil {
				t.Fatalf("StampPass code-review: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, targetRepo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "tri-2", LoadedSkill: "triage", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: targetHome, Config: targetCfg, Env: targetEnv,
			}); err != nil {
				t.Fatalf("StampPass triage: %v", err)
			}
		}
		findHookCheck := func(list []checks.CheckResult, name string) (checks.CheckResult, bool) {
			for _, c := range list {
				if c.Name == name {
					return c, true
				}
			}
			return checks.CheckResult{}, false
		}

		// Branch A: feat/done (clean, completed, Dropped preserved, stamped).
		runTestGit(t, repo, "checkout", "-b", "feat/done", "main")
		writeTestFile(t, filepath.Join(repo, "done.go"), "package main\nfunc done() {}\n", 0o644)
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/done` | Completed |\n\n"+
				"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n"+
				"| `D-MAIN-KEEP` | Dropped | — | Dropped | Intentional baseline |\n\n"+
				"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/done` | Dec 22, 2026 | Clean |\n", 0o644)
		runTestGit(t, repo, "add", ".")
		runTestGit(t, repo, "commit", "-m", "feat done")
		doneSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		stampSHA(repo, home, env, cfg, doneSHA)

		// Branch B: feat/uncompleted (stamped code change, but Open/uncompleted findings.md).
		runTestGit(t, repo, "checkout", "-b", "feat/uncompleted", "main")
		writeTestFile(t, filepath.Join(repo, "uncomp.go"), "package main\nfunc uncomp() {}\n", 0o644)
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/uncompleted` | In progress |\n\n"+
				"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n"+
				"| `R1-OPEN` | Keep | Bug | Open | Unresolved bug |\n"+
				"| `D-MAIN-KEEP` | Dropped | — | Dropped | Intentional baseline |\n", 0o644)
		runTestGit(t, repo, "add", ".")
		runTestGit(t, repo, "commit", "-m", "feat uncompleted")
		uncompSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		stampSHA(repo, home, env, cfg, uncompSHA)

		// Branch C: chore/exempt-clean (exempt-only change, uncompleted, preserves D-MAIN-KEEP).
		runTestGit(t, repo, "checkout", "-b", "chore/exempt-clean", "main")
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `chore/exempt-clean` | In progress |\n\n"+
				"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n"+
				"| `D-MAIN-KEEP` | Dropped | — | Dropped | Intentional baseline |\n", 0o644)
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "exempt clean")
		exemptCleanSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// Branch D: chore/exempt-del-drop (exempt-only change that DELETES committed D-MAIN-KEEP).
		runTestGit(t, repo, "checkout", "-b", "chore/exempt-del-drop", "main")
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `chore/exempt-del-drop` | In progress |\n\n"+
				"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| — | — | — | — | None |\n", 0o644)
		runTestGit(t, repo, "add", "docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "exempt delete dropped row")
		exemptDelDropSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// 1. Detached HEAD push (`HEAD:refs/heads/feat/uncompleted` and empty stdin detached HEAD) fails findings_hygiene.
		runTestGit(t, repo, "checkout", "--detach", uncompSHA)
		resDetachRef, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("HEAD "+uncompSHA+" refs/heads/feat/uncompleted "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resDetachRef.Blocked {
			t.Fatalf("expected detached HEAD push to feat/uncompleted to block, got (%+v, %v)", resDetachRef, err)
		}
		if c, ok := findHookCheck(resDetachRef.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "missing completion stamp") {
			t.Errorf("expected findings_hygiene FAIL on detached push to feat/uncompleted, got (%+v, %v)", c, ok)
		}

		runTestGit(t, repo, "checkout", "--detach", doneSHA)
		resDetachEmpty, err := RunGitHook(ctx, repo, "pre-push", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resDetachEmpty.Blocked {
			t.Fatalf("expected detached HEAD empty-stdin push to block, got (%+v, %v)", resDetachEmpty, err)
		}
		if c, ok := findHookCheck(resDetachEmpty.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "detached HEAD") {
			t.Errorf("expected findings_hygiene FAIL mentioning detached HEAD, got (%+v, %v)", c, ok)
		}

		// 2. Cross-branch & multi-branch push while checked out on feat/done:
		//    pushing feat/done + feat/uncompleted MUST fail on feat/uncompleted!
		runTestGit(t, repo, "checkout", "feat/done")
		multiFailStdin := "refs/heads/feat/done " + doneSHA + " refs/heads/feat/done " + zeroOID + "\n" +
			"refs/heads/feat/uncompleted " + uncompSHA + " refs/heads/feat/uncompleted " + zeroOID + "\n"
		resMultiFail, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(multiFailStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMultiFail.Blocked {
			t.Fatalf("expected multi-branch push with uncompleted branch to block, got (%+v, %v)", resMultiFail, err)
		}
		if c, ok := findHookCheck(resMultiFail.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "refs/heads/feat/uncompleted") {
			t.Errorf("expected findings_hygiene FAIL naming refs/heads/feat/uncompleted, got (%+v, %v)", c, ok)
		}

		// 3. Mixed zero_change_exit push: chore/exempt-clean + feat/done -> PASS; chore/exempt-clean + feat/uncompleted -> FAIL.
		mixedPassStdin := "refs/heads/chore/exempt-clean " + exemptCleanSHA + " refs/heads/chore/exempt-clean " + zeroOID + "\n" +
			"refs/heads/feat/done " + doneSHA + " refs/heads/feat/done " + zeroOID + "\n"
		resMixedPass, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(mixedPassStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resMixedPass.Blocked || !resMixedPass.OK {
			t.Fatalf("expected mixed exempt-clean + feat/done push to PASS, got (%+v, %v)", resMixedPass, err)
		}
		mixedFailStdin := "refs/heads/chore/exempt-clean " + exemptCleanSHA + " refs/heads/chore/exempt-clean " + zeroOID + "\n" +
			"refs/heads/feat/uncompleted " + uncompSHA + " refs/heads/feat/uncompleted " + zeroOID + "\n"
		resMixedFail, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(mixedFailStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMixedFail.Blocked {
			t.Fatalf("expected mixed exempt-clean + feat/uncompleted push to block, got (%+v, %v)", resMixedFail, err)
		}

		// 4. Uncommitted clean/completed working-tree docs/findings.md CANNOT mask committed Open/uncompleted ledger at u.LocalSHA.
		runTestGit(t, repo, "checkout", "feat/uncompleted")
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"),
			"# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/uncompleted` | Completed |\n\n"+
				"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n"+
				"| `D-MAIN-KEEP` | Dropped | — | Dropped | Intentional baseline |\n\n"+
				"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/uncompleted` | Dec 22, 2026 | Masked in WT |\n", 0o644)
		resMask, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/uncompleted "+uncompSHA+" refs/heads/feat/uncompleted "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMask.Blocked {
			t.Fatalf("uncommitted working-tree docs/findings.md must not mask committed Open/uncompleted ledger, got (%+v, %v)", resMask, err)
		}
		if c, ok := findHookCheck(resMask.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "1 open finding(s)") {
			t.Errorf("expected findings_hygiene FAIL from committed tree, got (%+v, %v)", c, ok)
		}
		runTestGit(t, repo, "checkout", "--", "docs/findings.md")

		// 5. Committed 120000 symlink at docs/findings.md in u.LocalSHA fails closed.
		runTestGit(t, repo, "checkout", "-b", "feat/sym-push", "main")
		writeTestFile(t, filepath.Join(repo, "sym.go"), "package main\nfunc sym() {}\n", 0o644)
		runTestGit(t, repo, "add", "sym.go")
		symTarget := filepath.Join(t.TempDir(), "sym_target.txt")
		writeTestFile(t, symTarget, "/etc/passwd", 0o644)
		symOID := runTestGit(t, repo, "hash-object", "-w", symTarget)
		runTestGit(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+symOID+",docs/findings.md")
		runTestGit(t, repo, "commit", "-m", "commit symlink findings")
		symPushSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		stampSHA(repo, home, env, cfg, symPushSHA)
		runTestGit(t, repo, "checkout", "-f", "feat/done")
		resSym, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/sym-push "+symPushSHA+" refs/heads/feat/sym-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resSym.Blocked {
			t.Fatalf("expected committed 120000 symlink at docs/findings.md to block pre-push, got (%+v, %v)", resSym, err)
		}
		if c, ok := findHookCheck(resSym.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "symlink") {
			t.Errorf("expected findings_hygiene FAIL mentioning symlink, got (%+v, %v)", c, ok)
		}

		// 6. Unknown/malformed push_policy fails closed (does NOT skip findings_hygiene).
		badPolicyCfg := *cfg
		badPolicyCfg.Git.PushPolicy = "unknown-policy"
		resBadPol, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/uncompleted "+uncompSHA+" refs/heads/feat/uncompleted "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env, Config: &badPolicyCfg})
		if err != nil || !resBadPol.Blocked {
			t.Fatalf("expected unknown push_policy to fail closed on uncompleted branch, got (%+v, %v)", resBadPol, err)
		}
		if c, ok := findHookCheck(resBadPol.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail {
			t.Errorf("expected findings_hygiene FAIL under unknown push_policy, got (%+v, %v)", c, ok)
		}

		// 7. Exempt-only push that deleted a committed Dropped row still fails closed!
		resExemptDel, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/chore/exempt-del-drop "+exemptDelDropSHA+" refs/heads/chore/exempt-del-drop "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resExemptDel.Blocked {
			t.Fatalf("expected exempt-only push deleting committed Dropped row to block, got (%+v, %v)", resExemptDel, err)
		}
		if c, ok := findHookCheck(resExemptDel.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "D-MAIN-KEEP") {
			t.Errorf("expected findings_hygiene FAIL for deleted committed Dropped row on exempt push, got (%+v, %v)", c, ok)
		}

		// 8. Multi-branch push in per_branch_dir mode (feat/pb-done + feat/pb-uncomp).
		pbTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "auto"

[stewardkit.git]
default_branch = "main"
delivery_mode = "pull-request"
push_policy = "on-delivery"

[stewardkit.docs]
findings = "docs/findings"

[stewardkit.bar]
require_tests_doc_parity = false
protected_files = ["docs/intent.md"]
exempt_review_files = ["docs/findings/**", "docs/nits/**"]

[stewardkit.tests]
roots = ["tests"]
check_doc_readers = false
`
		pbRepo, pbHome, pbEnv := initTestGitRepo(t, pbTOML)
		pbCfg, err := config.Load(ctx, pbRepo, config.LoadOptions{HomeDir: pbHome, Env: pbEnv})
		if err != nil {
			t.Fatalf("pb config.Load: %v", err)
		}
		runTestGit(t, pbRepo, "checkout", "-b", "feat/pb-done", "main")
		writeTestFile(t, filepath.Join(pbRepo, "pbdone.go"), "package main\nfunc pbdone() {}\n", 0o644)
		writeTestFile(t, filepath.Join(pbRepo, "docs", "findings", "feat-pb-done.md"),
			"# Sweep Log: `feat/pb-done`\n\n| Branch | Status |\n| --- | --- |\n| `feat/pb-done` | Completed |\n\n"+
				"## Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `PB-1` | Fixed | Fixed |\n", 0o644)
		runTestGit(t, pbRepo, "add", ".")
		runTestGit(t, pbRepo, "commit", "-m", "pb done")
		pbDoneSHA := runTestGit(t, pbRepo, "rev-parse", "HEAD")
		stampSHA(pbRepo, pbHome, pbEnv, pbCfg, pbDoneSHA)

		runTestGit(t, pbRepo, "checkout", "-b", "feat/pb-uncomp", "main")
		writeTestFile(t, filepath.Join(pbRepo, "pbuncomp.go"), "package main\nfunc pbuncomp() {}\n", 0o644)
		writeTestFile(t, filepath.Join(pbRepo, "docs", "findings", "feat-pb-uncomp.md"),
			"# Sweep Log: `feat/pb-uncomp`\n\n| Branch | Status |\n| --- | --- |\n| `feat/pb-uncomp` | In progress |\n\n"+
				"## Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `PB-OPEN` | Open | Open |\n", 0o644)
		runTestGit(t, pbRepo, "add", ".")
		runTestGit(t, pbRepo, "commit", "-m", "pb uncomp")
		pbUncompSHA := runTestGit(t, pbRepo, "rev-parse", "HEAD")
		stampSHA(pbRepo, pbHome, pbEnv, pbCfg, pbUncompSHA)

		runTestGit(t, pbRepo, "checkout", "feat/pb-done")
		pbMultiStdin := "refs/heads/feat/pb-done " + pbDoneSHA + " refs/heads/feat/pb-done " + zeroOID + "\n" +
			"refs/heads/feat/pb-uncomp " + pbUncompSHA + " refs/heads/feat/pb-uncomp " + zeroOID + "\n"
		resPBMulti, err := RunGitHook(ctx, pbRepo, "pre-push", nil, strings.NewReader(pbMultiStdin), GitHookOptions{HomeDir: pbHome, Env: pbEnv})
		if err != nil || !resPBMulti.Blocked {
			t.Fatalf("expected per_branch_dir multi-branch push with uncompleted branch to block, got (%+v, %v)", resPBMulti, err)
		}
		if c, ok := findHookCheck(resPBMulti.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "refs/heads/feat/pb-uncomp") {
			t.Errorf("expected per_branch_dir findings_hygiene FAIL naming refs/heads/feat/pb-uncomp, got (%+v, %v)", c, ok)
		}
	})

	t.Run("CommitMsgChecksAndExcludedMode", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, repo, "checkout", "-b", "feat/msg-check")
		writeTestFile(t, filepath.Join(repo, "work.go"), "package main\nfunc work() {}\n", 0o644)
		runTestGit(t, repo, "add", "work.go")
		runTestGit(t, repo, "commit", "-m", "add work")

		msgFile := filepath.Join(repo, ".git", "COMMIT_EDITMSG")

		// Clean commit message passes.
		writeTestFile(t, msgFile, "feat: clean commit message\n\n# comment line with /"+"Users"+"/ignored\n", 0o644)
		resClean, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resClean.Blocked || !resClean.OK {
			t.Fatalf("expected clean commit-msg to pass, got (%+v, %v)", resClean, err)
		}

		// Conflict marker blocked.
		writeTestFile(t, msgFile, "fix: oops\n<<<<<<< HEAD\n", 0o644)
		resConflict, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resConflict.Blocked {
			t.Fatalf("expected conflict markers in commit-msg to block, got (%+v, %v)", resConflict, err)
		}

		// Machine-specific path blocked.
		writeTestFile(t, msgFile, "docs: see /"+"Users"+"/alice/repo/file.go\n", 0o644)
		resMachine, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMachine.Blocked {
			t.Fatalf("expected machine path in commit-msg to block, got (%+v, %v)", resMachine, err)
		}

		// STEWARDKIT_REQUIRE_FIX_VERIFY=1 requires a --pre-commit fix-verify stamp.
		writeTestFile(t, msgFile, "fix: round 2 class fix\n", 0o644)
		envFix := testEnv(home)
		envFix["STEWARDKIT_REQUIRE_FIX_VERIFY"] = "1"
		resMissingFix, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || !resMissingFix.Blocked {
			t.Fatalf("expected STEWARDKIT_REQUIRE_FIX_VERIFY=1 without stamp to block, got (%+v, %v)", resMissingFix, err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassFixVerify, AgentID: "triager-1", LoadedSkill: "triage", Findings: 0, PreCommit: true, HomeDir: home, Env: envFix,
		}); err != nil {
			t.Fatalf("StampPass fix-verify: %v", err)
		}
		resStampedFix, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || resStampedFix.Blocked || !resStampedFix.OK {
			t.Fatalf("expected STEWARDKIT_REQUIRE_FIX_VERIFY=1 with stamp to pass, got (%+v, %v)", resStampedFix, err)
		}

		// ModeExcluded returns clean silent pass.
		resExcl, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{Config: excludedConfig(), HomeDir: home, Env: env})
		if err != nil || !resExcl.OK || resExcl.Blocked || resExcl.Mode != config.ModeExcluded {
			t.Fatalf("expected ModeExcluded silent pass, got (%+v, %v)", resExcl, err)
		}
	})

	t.Run("PrePushIgnorecaseCommitTreeAndSubpath", func(t *testing.T) {
		t.Parallel()
		zeroOID := strings.Repeat("0", 40)

		gitEnvOut := func(dir string, extraEnv []string, stdin string, args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(append(os.Environ(), "GIT_TERMINAL_PROMPT=0",
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			), extraEnv...)
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		hashBlob := func(dir, content string) string {
			t.Helper()
			return gitEnvOut(dir, nil, content, "-c", "core.autocrlf=false", "hash-object", "--no-filters", "-w", "--stdin")
		}
		commitSyntheticTree := func(dir, parentSHA, msg string, entries [][3]string) string {
			t.Helper()
			idxFile := filepath.Join(t.TempDir(), "synthetic.index")
			env := []string{"GIT_INDEX_FILE=" + idxFile}
			for _, ent := range entries {
				gitEnvOut(dir, env, "", "-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", ent[0]+","+ent[1]+","+ent[2])
			}
			treeOID := gitEnvOut(dir, env, "", "write-tree")
			commitArgs := []string{"commit-tree", treeOID, "-m", msg}
			if parentSHA != "" {
				commitArgs = append(commitArgs, "-p", parentSHA)
			}
			return gitEnvOut(dir, nil, "", commitArgs...)
		}
		stampSHA := func(gitDir, targetRepo, targetHome string, targetEnv map[string]string, targetCfg *config.Config, sha string) {
			t.Helper()
			gitEnvOut(gitDir, nil, "", "update-ref", "--no-deref", "HEAD", sha)
			defer gitEnvOut(gitDir, nil, "", "symbolic-ref", "HEAD", "refs/heads/main")
			treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, targetRepo, "main", sha, targetCfg)
			if err != nil || zeroExit {
				t.Fatalf("ComputeNonExemptTreeHash(%s) = (%q, %v, %v)", sha, treeHash, zeroExit, err)
			}
			resolveOpts := config.ResolveOptions{HomeDir: targetHome, Env: targetEnv}
			if _, err := sweepreceipt.RecordPendingReceipt(targetRepo, "main", sha, treeHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, targetCfg, resolveOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, targetRepo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1", LoadedSkill: "backend", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: targetHome, Config: targetCfg, Env: targetEnv,
			}); err != nil {
				t.Fatalf("StampPass code-review: %v", err)
			}
			if _, err := sweepreceipt.StampPass(ctx, targetRepo, sweepreceipt.StampOptions{
				BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "tri-2", LoadedSkill: "triage", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0", HomeDir: targetHome, Config: targetCfg, Env: targetEnv,
			}); err != nil {
				t.Fatalf("StampPass triage: %v", err)
			}
		}
		findHookCheck := func(list []checks.CheckResult, name string) (checks.CheckResult, bool) {
			for _, c := range list {
				if c.Name == name {
					return c, true
				}
			}
			return checks.CheckResult{}, false
		}

		openDoc := "# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/ic-push` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `IC-OPEN-1` | Keep | Bug | Open | Unresolved open bug |\n"
		cleanDoc := "# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/ic-push` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| — | — | — | — | None |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/ic-push` | Dec 22, 2026 | Clean |\n"

		// 1. Root repo under core.ignorecase=true: Docs/findings.md, docs/Findings.md, and colliding symlink all block pre-push.
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, repo, "config", "core.ignorecase", "true")
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		mainSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		tomlOID := hashBlob(repo, minimalProjectTOML)
		codeOID := hashBlob(repo, "package main\nfunc ic() {}\n")
		openOID := hashBlob(repo, openDoc)
		cleanOID := hashBlob(repo, cleanDoc)
		symOID := hashBlob(repo, "/etc/passwd")

		for _, ledgerPath := range []string{"Docs/findings.md", "docs/Findings.md"} {
			sha := commitSyntheticTree(repo, mainSHA, "ic open "+ledgerPath, [][3]string{
				{"100644", tomlOID, ".stewardkit.toml"},
				{"100644", codeOID, "ic.go"},
				{"100644", openOID, ledgerPath},
			})
			stampSHA(repo, repo, home, env, cfg, sha)
			res, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/ic-push "+sha+" refs/heads/feat/ic-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
			if err != nil || !res.Blocked {
				t.Fatalf("pre-push with %s expected block, got (%+v, %v)", ledgerPath, res, err)
			}
			if c, ok := findHookCheck(res.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "1 open finding(s)") {
				t.Errorf("pre-push with %s expected findings_hygiene FAIL with 1 open finding(s), got (%+v, %v)", ledgerPath, c, ok)
			}
		}

		// Colliding clean docs/findings.md + 120000 docs/Findings.md symlink blocks pre-push via sticky symlink taint.
		symCollideSHA := commitSyntheticTree(repo, mainSHA, "ic colliding symlink", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", codeOID, "ic.go"},
			{"100644", cleanOID, "docs/findings.md"},
			{"120000", symOID, "docs/Findings.md"},
		})
		stampSHA(repo, repo, home, env, cfg, symCollideSHA)
		resSym, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader("refs/heads/feat/ic-push "+symCollideSHA+" refs/heads/feat/ic-push "+zeroOID+"\n"), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resSym.Blocked {
			t.Fatalf("pre-push with colliding symlink expected block, got (%+v, %v)", resSym, err)
		}
		if c, ok := findHookCheck(resSym.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "symlink") {
			t.Errorf("pre-push with colliding symlink expected findings_hygiene FAIL mentioning symlink, got (%+v, %v)", c, ok)
		}

		// 2. Monorepo subpath (SubDir/docs/findings.md invoked from subdir) blocks pre-push under core.ignorecase=true.
		monoTop := t.TempDir()
		monoHome := t.TempDir()
		monoEnv := testEnv(monoHome)
		monoSub := filepath.Join(monoTop, "subdir")
		writeTestFile(t, filepath.Join(monoSub, ".stewardkit.toml"), minimalProjectTOML, 0o644)
		writeTestFile(t, filepath.Join(monoSub, "base.go"), "package main\nfunc base() {}\n", 0o644)
		runTestGit(t, monoTop, "init", "-b", "main")
		runTestGit(t, monoTop, "config", "user.email", "test@example.com")
		runTestGit(t, monoTop, "config", "user.name", "Test User")
		runTestGit(t, monoTop, "config", "core.ignorecase", "true")
		runTestGit(t, monoTop, "add", ".")
		runTestGit(t, monoTop, "commit", "-m", "initial monorepo")
		monoMainSHA := runTestGit(t, monoTop, "rev-parse", "HEAD")

		monoCfg, err := config.Load(ctx, monoSub, config.LoadOptions{HomeDir: monoHome, Env: monoEnv})
		if err != nil {
			t.Fatalf("mono config.Load: %v", err)
		}
		monoTomlOID := hashBlob(monoTop, minimalProjectTOML)
		monoBaseOID := hashBlob(monoTop, "package main\nfunc base() {}\n")
		monoCodeOID := hashBlob(monoTop, "package main\nfunc sub() {}\n")
		monoOpenOID := hashBlob(monoTop, openDoc)
		monoPushSHA := commitSyntheticTree(monoTop, monoMainSHA, "monorepo mixed-case SubDir open findings", [][3]string{
			{"100644", monoTomlOID, "SubDir/.stewardkit.toml"},
			{"100644", monoBaseOID, "SubDir/base.go"},
			{"100644", monoCodeOID, "SubDir/sub.go"},
			{"100644", monoOpenOID, "SubDir/docs/findings.md"},
		})
		stampSHA(monoTop, monoSub, monoHome, monoEnv, monoCfg, monoPushSHA)
		resMono, err := RunGitHook(ctx, monoSub, "pre-push", nil, strings.NewReader("refs/heads/feat/ic-push "+monoPushSHA+" refs/heads/feat/ic-push "+zeroOID+"\n"), GitHookOptions{HomeDir: monoHome, Env: monoEnv})
		if err != nil || !resMono.Blocked {
			t.Fatalf("monorepo pre-push with SubDir/docs/findings.md expected block, got (%+v, %v)", resMono, err)
		}
		if c, ok := findHookCheck(resMono.Checks, "findings_hygiene"); !ok || c.Status != checks.StatusFail || !strings.Contains(c.Detail, "1 open finding(s)") {
			t.Errorf("monorepo pre-push expected findings_hygiene FAIL with 1 open finding(s), got (%+v, %v)", c, ok)
		}
	})
}

func TestHooksGuardPreAndPostToolUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("marshal test payload: %v", err)
		}
		return b
	}

	t.Run("HardBan1LeadEditsGitPRAndAllowOnce", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		outsideFile := filepath.Join(t.TempDir(), "scratch.md")
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		opts := GuardOptions{HomeDir: home, Env: env, Now: func() time.Time { return now }}

		// Lead file edit inside repo denied.
		leadEdit := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Edit",
			ToolInput:     map[string]any{"file_path": filepath.Join(repo, "app.go")},
		})
		dec, err := EvaluateGuard(ctx, repo, leadEdit, opts)
		if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("Lead edit inside repo = (%+v, %v), want deny/hard_ban_1_lead_edit", dec, err)
		}
		if !strings.Contains(dec.Reason, "stewardkit hooks allow-once") {
			t.Errorf("Lead edit deny reason should reference 'stewardkit hooks allow-once', got %q", dec.Reason)
		}
		if dec.HookSpecificOutput == nil || dec.HookSpecificOutput.PermissionDecision != GuardDecisionDeny {
			t.Errorf("missing Claude hookSpecificOutput deny payload: %+v", dec.HookSpecificOutput)
		}

		// Lead file edit OUTSIDE repo (e.g. scratchpad) allowed!
		outsideEdit := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Write",
			ToolInput:     map[string]any{"file_path": outsideFile},
		})
		decOut, err := EvaluateGuard(ctx, repo, outsideEdit, opts)
		if err != nil || decOut.Decision != GuardDecisionAllow {
			t.Fatalf("Lead edit outside repo = (%+v, %v), want allow", decOut, err)
		}

		// Subagent edit inside repo allowed!
		subagentEdit := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Edit",
			AgentType:     "backend-specialist",
			ToolInput:     map[string]any{"file_path": filepath.Join(repo, "app.go")},
		})
		decSub, err := EvaluateGuard(ctx, repo, subagentEdit, opts)
		if err != nil || decSub.Decision != GuardDecisionAllow {
			t.Fatalf("Subagent edit = (%+v, %v), want allow", decSub, err)
		}

		// single-agent mode allows Lead edits!
		singleCfg, _ := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		singleCfg.OrchestrationMode = "single-agent"
		singleOpts := opts
		singleOpts.Config = singleCfg
		decSingle, err := EvaluateGuard(ctx, repo, leadEdit, singleOpts)
		if err != nil || decSingle.Decision != GuardDecisionAllow {
			t.Fatalf("single-agent edit = (%+v, %v), want allow", decSingle, err)
		}

		// allow-once single-use consume & exhaustion + expiry.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action: sweepreceipt.AllowActionLeadEdit, Reason: "owner approved quick fix", TTL: 5 * time.Minute, HomeDir: home, Env: env, Now: opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		decOnce, err := EvaluateGuard(ctx, repo, leadEdit, opts)
		if err != nil || decOnce.Decision != GuardDecisionAllow || !decOnce.AllowOnceConsumed {
			t.Fatalf("first allow-once consume = (%+v, %v), want allow+consumed", decOnce, err)
		}
		leadEditSecond := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Edit",
			ToolInput:     map[string]any{"file_path": filepath.Join(repo, "app2.go")},
		})
		decTwice, err := EvaluateGuard(ctx, repo, leadEditSecond, opts)
		if err != nil || decTwice.Decision != GuardDecisionDeny || decTwice.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("second distinct attempt after single-use consume = (%+v, %v), want deny", decTwice, err)
		}

		// Expired allow-once token does not allow.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action: sweepreceipt.AllowActionLeadEdit, Reason: "short window", TTL: 1 * time.Minute, HomeDir: home, Env: env, Now: opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce expired test: %v", err)
		}
		expiredOpts := opts
		expiredOpts.Now = func() time.Time { return now.Add(2 * time.Minute) }
		decExp, err := EvaluateGuard(ctx, repo, leadEdit, expiredOpts)
		if err != nil || decExp.Decision != GuardDecisionDeny {
			t.Fatalf("expired allow-once = (%+v, %v), want deny", decExp, err)
		}

		// Mutating git & gh pr denied for Lead; read-only allowed.
		for _, mutCmd := range []string{
			"git commit -m 'test'",
			"git switch -c feat/x",
			"git branch -D old",
			"gh pr create --title test",
			"gh pr merge 42",
		} {
			payload := mustJSON(t, GuardInput{ToolName: "Bash", ToolInput: map[string]any{"command": mutCmd}})
			d, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || d.Decision != GuardDecisionDeny || d.Rule != "hard_ban_1_lead_git" {
				t.Errorf("command %q = (%+v, %v), want deny/hard_ban_1_lead_git", mutCmd, d, err)
			}
		}
		for _, roCmd := range []string{
			"git status",
			"git diff main..HEAD",
			"git branch --list",
			"gh pr view 42",
			"gh pr checks 42",
			"go test ./...",
		} {
			payload := mustJSON(t, GuardInput{ToolName: "Bash", ToolInput: map[string]any{"command": roCmd}})
			d, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || d.Decision != GuardDecisionAllow {
				t.Errorf("read-only command %q = (%+v, %v), want allow", roCmd, d, err)
			}
		}
	})

	t.Run("ForcePushBlockedGlobsActiveFreezeProtectedAndExcluded", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// Force-push denied for ALL sessions (even subagents).
		for _, fpCmd := range []string{
			"git push --force origin feat",
			"git -C . push -f origin feat",
			"git push --force-with-lease origin feat",
			"git push origin +HEAD:main",
		} {
			payload := mustJSON(t, GuardInput{ToolName: "Bash", AgentType: "git-workflow", ToolInput: map[string]any{"command": fpCmd}})
			d, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || d.Decision != GuardDecisionDeny || d.Rule != "force_push" {
				t.Errorf("force push %q = (%+v, %v), want deny/force_push", fpCmd, d, err)
			}
		}

		// git add on blocked_staged_globs denied for ALL sessions.
		addEnv := mustJSON(t, GuardInput{ToolName: "Bash", AgentType: "git-workflow", ToolInput: map[string]any{"command": "git add .env"}})
		dGlob, err := EvaluateGuard(ctx, repo, addEnv, opts)
		if err != nil || dGlob.Decision != GuardDecisionDeny || dGlob.Rule != "blocked_staged_globs" {
			t.Fatalf("git add .env = (%+v, %v), want deny/blocked_staged_globs", dGlob, err)
		}

		// Protected file edit denied even for subagents.
		protEdit := mustJSON(t, GuardInput{ToolName: "Edit", AgentType: "technical-writer", ToolInput: map[string]any{"file_path": filepath.Join(repo, "docs", "intent.md")}})
		dProt, err := EvaluateGuard(ctx, repo, protEdit, opts)
		if err != nil || dProt.Decision != GuardDecisionDeny || dProt.Rule != "protected_files" {
			t.Fatalf("protected file edit = (%+v, %v), want deny/protected_files", dProt, err)
		}

		// Active freeze blocks ALL repo writes (including docs/findings.md) until unfrozen.
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "sweep active", HomeDir: home, Env: env}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		findingsEdit := mustJSON(t, GuardInput{ToolName: "Edit", AgentType: "technical-writer", ToolInput: map[string]any{"file_path": filepath.Join(repo, "docs", "findings.md")}})
		dFreeze, err := EvaluateGuard(ctx, repo, findingsEdit, opts)
		if err != nil || dFreeze.Decision != GuardDecisionDeny || dFreeze.Rule != "active_freeze" {
			t.Fatalf("edit during freeze = (%+v, %v), want deny/active_freeze", dFreeze, err)
		}
		if _, err := sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env}); err != nil {
			t.Fatalf("ReleaseFreeze: %v", err)
		}
		dUnfrozen, err := EvaluateGuard(ctx, repo, findingsEdit, opts)
		if err != nil || dUnfrozen.Decision != GuardDecisionAllow {
			t.Fatalf("edit after unfreeze = (%+v, %v), want allow", dUnfrozen, err)
		}

		// ModeExcluded silently allows.
		exclOpts := opts
		exclOpts.Config = excludedConfig()
		dExcl, err := EvaluateGuard(ctx, repo, protEdit, exclOpts)
		if err != nil || dExcl.Decision != GuardDecisionAllow || dExcl.Mode != config.ModeExcluded {
			t.Fatalf("ModeExcluded guard = (%+v, %v), want silent allow", dExcl, err)
		}
	})

	t.Run("PostToolUseInstantDeterministicFeedback", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: home, Env: env}

		// 1. docs/tests.md with test figures emits warning in AdditionalContext.
		writeTestFile(t, filepath.Join(repo, "docs", "tests.md"), "# Tests\n\n### app_test.go\n- `TestCalc` — asserts total equals $125.50 for 42 records.\n", 0o644)
		testsEdit := mustJSON(t, GuardInput{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(repo, "docs", "tests.md")}})
		dFig, err := EvaluateGuard(ctx, repo, testsEdit, opts)
		if err != nil || dFig.Decision != GuardDecisionAllow || !strings.Contains(dFig.AdditionalContext, "no_test_figures_in_docs") {
			t.Fatalf("PostToolUse docs/tests.md = (%+v, %v), want allow + figure warning", dFig, err)
		}

		// 2. Invalid specialist SKILL.md emits validation warning.
		badSkill := filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md")
		writeTestFile(t, badSkill, "---\nname: stub\n---\n# Stub\nTODO\n", 0o644)
		skillEdit := mustJSON(t, GuardInput{ToolName: "Write", ToolInput: map[string]any{"file_path": badSkill}})
		dSkill, err := EvaluateGuard(ctx, repo, skillEdit, opts)
		if err != nil || dSkill.Decision != GuardDecisionAllow || !strings.Contains(dSkill.AdditionalContext, "Specialist validation") {
			t.Fatalf("PostToolUse invalid specialist = (%+v, %v), want allow + specialist warning", dSkill, err)
		}

		// 3. .stewardkit.toml sync drift emits warning.
		cfgEdit := mustJSON(t, GuardInput{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(repo, ".stewardkit.toml")}})
		dDrift, err := EvaluateGuard(ctx, repo, cfgEdit, opts)
		if err != nil || dDrift.Decision != GuardDecisionAllow || !strings.Contains(dDrift.AdditionalContext, "sync") {
			t.Fatalf("PostToolUse .stewardkit.toml drift = (%+v, %v), want allow + sync warning", dDrift, err)
		}
	})
}

func TestHooksCompactReminderAndHarnessInstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("CompactReminderProjectGlobalExcludedAndLiveState", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, repo, "checkout", "-b", "feat/compact-state")
		writeTestFile(t, filepath.Join(repo, "feat.go"), "package main\nfunc c() {}\n", 0o644)
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\n## Current Branch\n\n| Branch | Status |\n|---|---|\n| `feat/compact-state` | In progress |\n\n## Active Findings\n\n| ID | Triage | Bar | Status | Summary |\n|---|---|---|---|---|\n| F-1 | Keep | Bug | Open | Example open finding |\n", 0o644)
		runTestGit(t, repo, "add", ".")
		runTestGit(t, repo, "commit", "-m", "feat + open finding")

		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "reviewing", HomeDir: home, Env: env}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}

		rem, err := BuildCompactReminder(ctx, repo, CompactReminderOptions{Event: GuardEventSessionStart, BaseRef: "main", HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("BuildCompactReminder: %v", err)
		}
		if !rem.OK || rem.Mode != config.ModeProject || rem.Branch != "feat/compact-state" || !rem.FreezeActive || rem.ReceiptStatus != ReceiptStatusMissing || rem.OpenFindingsCount != 1 {
			t.Fatalf("BuildCompactReminder live state = %+v", rem)
		}
		if len(rem.RequiredReads) != 2 || !strings.Contains(rem.ReminderMarkdown, "Hard Bans") || rem.AdditionalContext != rem.ReminderMarkdown {
			t.Errorf("unexpected reminder markdown/reads: %+v", rem)
		}

		// Global Mode (repo without .stewardkit.toml).
		globalRepo, globalHome, globalEnv := initTestGitRepo(t, "")
		remGlobal, err := BuildCompactReminder(ctx, globalRepo, CompactReminderOptions{HomeDir: globalHome, Env: globalEnv})
		if err != nil || !remGlobal.OK || remGlobal.Mode != config.ModeGlobal {
			t.Fatalf("BuildCompactReminder global = (%+v, %v)", remGlobal, err)
		}

		// Excluded Mode returns clean empty result.
		remExcl, err := BuildCompactReminder(ctx, repo, CompactReminderOptions{Config: excludedConfig(), HomeDir: home, Env: env})
		if err != nil || !remExcl.OK || remExcl.Mode != config.ModeExcluded || remExcl.ReminderMarkdown != "" || len(remExcl.RequiredReads) != 0 {
			t.Fatalf("BuildCompactReminder excluded = (%+v, %v)", remExcl, err)
		}
	})

	t.Run("HarnessInstallMergeIdempotencyCheckUserLevelExcludedAndSymlink", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)

		// Pre-populate .claude/settings.json with user settings and custom hook.
		existingSettings := `{
  "permissions": { "allow": ["Read"] },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "echo user-pre-hook" }]
      }
    ]
  }
}
`
		writeTestFile(t, filepath.Join(repo, ".claude", "settings.json"), existingSettings, 0o644)

		// Check before install reports drifted.
		chk0, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{HomeDir: home, Env: env})
		if err != nil || chk0.OK || chk0.Action != HarnessActionDrifted || len(chk0.Issues) != 4 {
			t.Fatalf("CheckHarnessHooks before install = (%+v, %v), want drifted with 4 issues", chk0, err)
		}

		// Install merges without clobbering user settings or user hook.
		inst1, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{HomeDir: home, Env: env})
		if err != nil || !inst1.OK || inst1.Action != HarnessActionInstalled || len(inst1.Events) != 4 {
			t.Fatalf("InstallHarnessHooks = (%+v, %v)", inst1, err)
		}
		raw, err := os.ReadFile(inst1.SettingsPath)
		if err != nil {
			t.Fatalf("read merged settings: %v", err)
		}
		rawStr := string(raw)
		if !strings.Contains(rawStr, `"permissions"`) || !strings.Contains(rawStr, "echo user-pre-hook") ||
			!strings.Contains(rawStr, "stewardkit hooks guard --event PreToolUse --format claude") ||
			!strings.Contains(rawStr, "stewardkit hooks guard --event PostToolUse --format claude") ||
			!strings.Contains(rawStr, "Write|Edit|MultiEdit|NotebookEdit|Bash|Agent|Task|invoke_subagent|SendMessage|send_message") ||
			!strings.Contains(rawStr, "Write|Edit|MultiEdit|NotebookEdit|Agent|Task|invoke_subagent") {
			t.Errorf("merged settings missing user or StewardKit entries:\n%s", rawStr)
		}

		// Second install is idempotent (up_to_date).
		inst2, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{HomeDir: home, Env: env})
		if err != nil || !inst2.OK || inst2.Action != HarnessActionUpToDate {
			t.Fatalf("second InstallHarnessHooks = (%+v, %v), want up_to_date", inst2, err)
		}

		// Check now passes cleanly.
		chk1, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{HomeDir: home, Env: env})
		if err != nil || !chk1.OK || chk1.Action != HarnessActionUpToDate || len(chk1.Events) != 4 {
			t.Fatalf("CheckHarnessHooks after install = (%+v, %v), want up_to_date", chk1, err)
		}

		// User-level install writes to <home>/.claude/settings.json with 0600 on Unix.
		userInst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{UserLevel: true, HomeDir: home, Env: env})
		resolvedHome := home
		if evalHome, eerr := filepath.EvalSymlinks(home); eerr == nil {
			resolvedHome = evalHome
		}
		if err != nil || !userInst.OK || !strings.HasPrefix(userInst.SettingsPath, resolvedHome) {
			t.Fatalf("user-level InstallHarnessHooks = (%+v, %v), want path under %s", userInst, err, resolvedHome)
		}
		if runtime.GOOS != "windows" {
			info, serr := os.Stat(userInst.SettingsPath)
			if serr != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("user-level settings mode = %o, want 0600 (err=%v)", info.Mode().Perm(), serr)
			}
		}

		// Unsupported harness rejected.
		if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "unknown-harness", HomeDir: home, Env: env}); err == nil {
			t.Error("expected error for unsupported harness")
		}

		// PRE130C-SEC-1 defense-in-depth: --settings targeting .git control directories is rejected directly.
		for _, badSettings := range []string{
			".git/hooks/pre-push",
			".git./hooks/pre-push",
			"GIT~1/config",
			"~/.git/hooks/pre-push",
			filepath.Join(repo, ".git", "hooks", "pre-push"),
		} {
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:      "claude",
				SettingsPath: badSettings,
				HomeDir:      home,
				Env:          env,
			}); err == nil {
				t.Errorf("InstallHarnessHooks(--settings %q) succeeded, want .git rejection error", badSettings)
			}
		}
		if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:      "claude",
			UserLevel:    true,
			SettingsPath: "hooks/pre-push",
			HomeDir:      filepath.Join(repo, ".git"),
			Env:          env,
		}); err == nil {
			t.Error("InstallHarnessHooks(--user --home <repo>/.git --settings hooks/pre-push) succeeded, want .git rejection error")
		}

		// ModeExcluded rejected on install, returns excluded on check.
		exclOpts := HarnessHookOptions{Config: excludedConfig(), HomeDir: home, Env: env}
		if _, err := InstallHarnessHooks(ctx, repo, exclOpts); err == nil {
			t.Error("expected InstallHarnessHooks to fail closed on ModeExcluded")
		}
		chkExcl, err := CheckHarnessHooks(ctx, repo, exclOpts)
		if err != nil || !chkExcl.OK || chkExcl.Action != HarnessActionExcluded {
			t.Fatalf("CheckHarnessHooks ModeExcluded = (%+v, %v), want excluded", chkExcl, err)
		}

		// Symlinked .claude directory rejected fail-closed on Unix.
		if runtime.GOOS != "windows" {
			symRepo, symHome, symEnv := initTestGitRepo(t, minimalProjectTOML)
			if err := os.Symlink(t.TempDir(), filepath.Join(symRepo, ".claude")); err != nil {
				t.Fatalf("symlink .claude: %v", err)
			}
			if _, err := InstallHarnessHooks(ctx, symRepo, HarnessHookOptions{HomeDir: symHome, Env: symEnv}); err == nil {
				t.Fatal("expected InstallHarnessHooks to reject symlinked .claude directory")
			}
		}
	})

	t.Run("PRE130C_R1_4_UniformDotGitTargetRefusal", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		dotGitDir := filepath.Join(repo, ".git")

		assertNoFile := func(rel string) {
			t.Helper()
			if _, err := os.Stat(filepath.Join(dotGitDir, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unexpected artifact inside .git/%s (stat err=%v)", rel, err)
			}
		}

		// 1. --user --home <repo>/.git (no --settings) refused for both JSON (claude) and script (cline) harnesses.
		for _, h := range []string{"claude", "cline"} {
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   h,
				UserLevel: true,
				HomeDir:   dotGitDir,
				Env:       env,
			}); err == nil || !strings.Contains(err.Error(), ".git") {
				t.Errorf("InstallHarnessHooks(--user --home .git, harness=%s) err = %v, want .git refusal", h, err)
			}
			if _, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   h,
				UserLevel: true,
				HomeDir:   dotGitDir,
				Env:       env,
			}); err == nil || !strings.Contains(err.Error(), ".git") {
				t.Errorf("CheckHarnessHooks(--user --home .git, harness=%s) err = %v, want .git refusal", h, err)
			}
		}
		assertNoFile(".claude/settings.json")
		assertNoFile("Documents/Cline/Hooks/PreToolUse")
		assertNoFile(".cline/hooks/PreToolUse")

		// 2. --user --harness hermes with HERMES_HOME=<repo>/.git refused.
		hermesEnv := make(map[string]string, len(env)+1)
		for k, v := range env {
			hermesEnv[k] = v
		}
		hermesEnv["HERMES_HOME"] = dotGitDir
		if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   home,
			Env:       hermesEnv,
		}); err == nil || !strings.Contains(err.Error(), ".git") {
			t.Errorf("InstallHarnessHooks(hermes HERMES_HOME=.git) err = %v, want .git refusal", err)
		}
		if _, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   home,
			Env:       hermesEnv,
		}); err == nil || !strings.Contains(err.Error(), ".git") {
			t.Errorf("CheckHarnessHooks(hermes HERMES_HOME=.git) err = %v, want .git refusal", err)
		}
		assertNoFile("config.yaml")

		// 3. repoRoot = <repo>/.git refused.
		if _, err := InstallHarnessHooks(ctx, dotGitDir, HarnessHookOptions{
			Harness: "claude",
			HomeDir: home,
			Env:     env,
		}); err == nil || !strings.Contains(err.Error(), ".git") {
			t.Errorf("InstallHarnessHooks(repoRoot=.git) err = %v, want .git refusal", err)
		}
		assertNoFile(".claude/settings.json")

		// 4. --user with symlinked ~/.claude -> <repo>/.git refused on Unix.
		if runtime.GOOS != "windows" {
			symHome := t.TempDir()
			if err := os.Symlink(dotGitDir, filepath.Join(symHome, ".claude")); err != nil {
				t.Fatalf("symlink ~/.claude -> .git: %v", err)
			}
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   "claude",
				UserLevel: true,
				HomeDir:   symHome,
				Env:       env,
			}); err == nil || !strings.Contains(err.Error(), ".git") {
				t.Errorf("InstallHarnessHooks(--user symlinked ~/.claude -> .git) err = %v, want .git refusal", err)
			}
			if _, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   "claude",
				UserLevel: true,
				HomeDir:   symHome,
				Env:       env,
			}); err == nil || !strings.Contains(err.Error(), ".git") {
				t.Errorf("CheckHarnessHooks(--user symlinked ~/.claude -> .git) err = %v, want .git refusal", err)
			}
			assertNoFile("settings.json")
		}
	})

	t.Run("all_eight_tool_matcher_harnesses_pretooluse_send_message", func(t *testing.T) {
		hasMatcherToken := func(matcher, want string) bool {
			for _, tok := range strings.Split(matcher, "|") {
				if tok == want {
					return true
				}
			}
			return false
		}

		// Antigravity PreToolUse must include send_message.
		if !hasMatcherToken(antigravityPreToolUseMatcher, "send_message") {
			t.Errorf("antigravity PreToolUse matcher missing send_message: %q", antigravityPreToolUseMatcher)
		}
		if hasMatcherToken(antigravityPreToolUseMatcher, "SendMessage") {
			t.Errorf("antigravity PreToolUse matcher unexpectedly includes SendMessage: %q", antigravityPreToolUseMatcher)
		}

		// All 7 non-Antigravity tool-matcher harnesses must include both SendMessage
		// and send_message in PreToolUse/BeforeTool and exclude both from PostToolUse/AfterTool.
		sevenHarnesses := []string{"claude", "codex", "junie", "qwen", "gemini", "kiro", "factory"}
		for _, h := range sevenHarnesses {
			specs, ok := groupedJSONHarnessSpecs[h]
			if !ok {
				t.Fatalf("missing groupedJSONHarnessSpecs entry for %q", h)
			}
			foundPre := false
			for _, spec := range specs {
				switch spec.event {
				case GuardEventPreToolUse, "BeforeTool":
					foundPre = true
					if !hasMatcherToken(spec.matcher, "SendMessage") || !hasMatcherToken(spec.matcher, "send_message") {
						t.Errorf("%s %s matcher missing SendMessage/send_message: %q", h, spec.event, spec.matcher)
					}
				case GuardEventPostToolUse, "AfterTool":
					if hasMatcherToken(spec.matcher, "SendMessage") || hasMatcherToken(spec.matcher, "send_message") {
						t.Errorf("%s %s matcher must NOT include SendMessage/send_message: %q", h, spec.event, spec.matcher)
					}
				}
			}
			if !foundPre {
				t.Errorf("%s missing PreToolUse/BeforeTool spec", h)
			}
		}
	})

	t.Run("I7_5_HasInstalledSubagentSpawnHook_all_19_harnesses", func(t *testing.T) {
		t.Parallel()
		all := HarnessHookRegistry()
		if len(all) != 19 {
			t.Fatalf("expected 19 canonical harnesses, got %d", len(all))
		}

		subagentCapable := map[string]bool{
			"antigravity": true,
			"claude":      true,
			"codex":       true,
			"copilot":     true,
			"junie":       true,
			"qwen":        true,
			"hermes":      true,
			"gemini":      true,
			"cline":       true,
			"kiro":        true,
			"factory":     true,
		}
		nonSubagent := map[string]bool{
			"cursor":   true,
			"windsurf": true,
		}

		capableCount := 0
		for _, capEntry := range all {
			ev := SubagentSpawnPreToolEvent(capEntry)
			switch {
			case subagentCapable[capEntry.ID]:
				capableCount++
				if ev == "" {
					t.Errorf("harness %q expected non-empty SubagentSpawnPreToolEvent", capEntry.ID)
				}
			case nonSubagent[capEntry.ID]:
				if ev != "" {
					t.Errorf("non-subagent harness %q expected empty SubagentSpawnPreToolEvent, got %q", capEntry.ID, ev)
				}
			default:
				if capEntry.Status != HarnessHookNotApplicable || ev != "" {
					t.Errorf("not_applicable harness %q expected empty event, got status=%s ev=%q", capEntry.ID, capEntry.Status, ev)
				}
			}
		}
		if capableCount != 11 {
			t.Fatalf("expected 11 subagent-capable harnesses, got %d", capableCount)
		}

		// Clean repo + home returns false with zero writes.
		emptyRepo := t.TempDir()
		emptyHome := t.TempDir()
		emptyEnv := testEnv(emptyHome)
		if HasInstalledSubagentSpawnHook(emptyRepo, emptyHome, emptyEnv, "") {
			t.Fatalf("expected false when no hooks installed")
		}
		if entries, err := os.ReadDir(emptyRepo); err != nil || len(entries) != 0 {
			t.Fatalf("HasInstalledSubagentSpawnHook mutated emptyRepo: entries=%v err=%v", entries, err)
		}
		if entries, err := os.ReadDir(emptyHome); err != nil || len(entries) != 0 {
			t.Fatalf("HasInstalledSubagentSpawnHook mutated emptyHome: entries=%v err=%v", entries, err)
		}

		// Every subagent-capable harness returns true when installed in repo scope
		// (and user scope when UserPathRel != "").
		ctx := context.Background()
		for _, capEntry := range all {
			if !subagentCapable[capEntry.ID] {
				continue
			}
			repoDir := t.TempDir()
			homeDir := t.TempDir()
			env := testEnv(homeDir)
			cfg := defaultGlobalConfig()
			if _, err := InstallHarnessHooks(ctx, repoDir, HarnessHookOptions{
				Harness: capEntry.ID,
				HomeDir: homeDir,
				Env:     env,
				Config:  cfg,
			}); err != nil {
				t.Fatalf("InstallHarnessHooks(repo, %s): %v", capEntry.ID, err)
			}
			if !HasInstalledSubagentSpawnHook(repoDir, homeDir, env, "") {
				t.Errorf("expected HasInstalledSubagentSpawnHook=true for repo-installed %q", capEntry.ID)
			}
			if capEntry.UserPathRel != "" {
				uRepo := t.TempDir()
				uHome := t.TempDir()
				uEnv := testEnv(uHome)
				if _, err := InstallHarnessHooks(ctx, uRepo, HarnessHookOptions{
					Harness:   capEntry.ID,
					UserLevel: true,
					HomeDir:   uHome,
					Env:       uEnv,
					Config:    cfg,
				}); err != nil {
					t.Fatalf("InstallHarnessHooks(user, %s): %v", capEntry.ID, err)
				}
				if !HasInstalledSubagentSpawnHook(uRepo, uHome, uEnv, "") {
					t.Errorf("expected HasInstalledSubagentSpawnHook=true for user-installed %q", capEntry.ID)
				}
			}
		}

		// Non-subagent harnesses (cursor, windsurf) stay false even when installed.
		for id := range nonSubagent {
			repoDir := t.TempDir()
			homeDir := t.TempDir()
			env := testEnv(homeDir)
			if _, err := InstallHarnessHooks(ctx, repoDir, HarnessHookOptions{
				Harness: id,
				HomeDir: homeDir,
				Env:     env,
				Config:  defaultGlobalConfig(),
			}); err != nil {
				t.Fatalf("InstallHarnessHooks(%s): %v", id, err)
			}
			if HasInstalledSubagentSpawnHook(repoDir, homeDir, env, "") {
				t.Errorf("expected HasInstalledSubagentSpawnHook=false for non-subagent harness %q", id)
			}
		}

		// I7B-2: bundled Antigravity plugin hooks.json probe (read-only) + grouped JSON matcher check.
		agRepo := t.TempDir()
		agHome := t.TempDir()
		agEnv := testEnv(agHome)
		agSpec, ok := harnesses.Lookup("antigravity")
		if !ok {
			t.Fatal("missing antigravity harness spec")
		}
		agPaths, err := harnesses.ResolveSpecPaths(agSpec, config.ResolveOptions{HomeDir: agHome, Env: agEnv})
		if err != nil {
			t.Fatalf("ResolveSpecPaths(antigravity): %v", err)
		}
		agPluginHooks := filepath.Join(agPaths.GlobalDir, "hooks.json")
		writeTestFile(t, agPluginHooks, `{"stewardkit-guard":{"PreToolUse":[{"matcher":"Write|Edit|Bash","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format antigravity"}]}]}}`, 0o644)
		if HasInstalledSubagentSpawnHook(agRepo, agHome, agEnv, "") {
			t.Errorf("expected HasInstalledSubagentSpawnHook=false for Write|Edit|Bash-only grouped matcher")
		}
		writeTestFile(t, agPluginHooks, `{"stewardkit-guard":{"PreToolUse":[{"matcher":"invoke_subagent|Bash","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format antigravity"}]}]}}`, 0o644)
		if !HasInstalledSubagentSpawnHook(agRepo, agHome, agEnv, "") {
			t.Errorf("expected HasInstalledSubagentSpawnHook=true for bundled antigravity plugin hooks.json matching invoke_subagent")
		}
		// Claude Write|Edit|Bash-only grouped matcher must return false; wildcard/absent returns true.
		clRepo := t.TempDir()
		clHome := t.TempDir()
		clEnv := testEnv(clHome)
		writeTestFile(t, filepath.Join(clRepo, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"Write|Edit|Bash","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format claude"}]}]}}`, 0o644)
		if HasInstalledSubagentSpawnHook(clRepo, clHome, clEnv, "") {
			t.Errorf("expected HasInstalledSubagentSpawnHook=false for claude Write|Edit|Bash-only matcher")
		}
		writeTestFile(t, filepath.Join(clRepo, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format claude"}]}]}}`, 0o644)
		if !HasInstalledSubagentSpawnHook(clRepo, clHome, clEnv, "") {
			t.Errorf("expected HasInstalledSubagentSpawnHook=true for claude '*' matcher")
		}

		// R4 I7B-2: symlinked Antigravity plugin dir returns true; leaf-symlink hooks.json returns false.
		if runtime.GOOS != "windows" {
			symRealDir := t.TempDir()
			realHooksJSON := filepath.Join(symRealDir, "hooks.json")
			writeTestFile(t, realHooksJSON, `{"stewardkit-guard":{"PreToolUse":[{"matcher":"invoke_subagent","hooks":[{"type":"command","command":"stewardkit hooks guard --event PreToolUse --format antigravity"}]}]}}`, 0o644)

			agSymHome := t.TempDir()
			agSymEnv := testEnv(agSymHome)
			agSymPaths, err := harnesses.ResolveSpecPaths(agSpec, config.ResolveOptions{HomeDir: agSymHome, Env: agSymEnv})
			if err != nil {
				t.Fatalf("ResolveSpecPaths(agSym): %v", err)
			}
			if err := os.MkdirAll(filepath.Dir(agSymPaths.GlobalDir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(symRealDir, agSymPaths.GlobalDir); err != nil {
				t.Fatal(err)
			}
			if !HasInstalledSubagentSpawnHook(t.TempDir(), agSymHome, agSymEnv, "") {
				t.Errorf("expected HasInstalledSubagentSpawnHook=true for symlinked antigravity plugin dir")
			}

			agLeafHome := t.TempDir()
			agLeafEnv := testEnv(agLeafHome)
			agLeafPaths, err := harnesses.ResolveSpecPaths(agSpec, config.ResolveOptions{HomeDir: agLeafHome, Env: agLeafEnv})
			if err != nil {
				t.Fatalf("ResolveSpecPaths(agLeaf): %v", err)
			}
			if err := os.MkdirAll(agLeafPaths.GlobalDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realHooksJSON, filepath.Join(agLeafPaths.GlobalDir, "hooks.json")); err != nil {
				t.Fatal(err)
			}
			if HasInstalledSubagentSpawnHook(t.TempDir(), agLeafHome, agLeafEnv, "") {
				t.Errorf("expected HasInstalledSubagentSpawnHook=false for leaf-symlink antigravity hooks.json")
			}
		}
	})
}

func TestHooksJSONMarshalingRedactionAndNoEscape(t *testing.T) {
	t.Parallel()
	const htmlPayload = "<script>&>"
	secretToken := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

	cases := []struct {
		name string
		zero any
	}{
		{"GitHookOptions", GitHookOptions{}},
		{"HookInstallResult", HookInstallResult{}},
		{"HookStatusEntry", HookStatusEntry{}},
		{"HookStatusResult", HookStatusResult{}},
		{"HookRunResult", HookRunResult{}},
		{"GuardOptions", GuardOptions{}},
		{"GuardInput", GuardInput{}},
		{"ClaudeHookSpecificOutput", ClaudeHookSpecificOutput{}},
		{"GuardDecision", GuardDecision{}},
		{"CompactReminderOptions", CompactReminderOptions{}},
		{"CompactReminderResult", CompactReminderResult{}},
		{"HarnessHookOptions", HarnessHookOptions{}},
		{"HarnessHookResult", HarnessHookResult{}},
		{"HarnessHookCapability", HarnessHookCapability{}},
		{"HarnessHookListResult", HarnessHookListResult{}},
	}

	var populate func(v reflect.Value, payload string, depth int)
	populate = func(v reflect.Value, payload string, depth int) {
		if depth > 6 || !v.IsValid() || !v.CanSet() {
			return
		}
		switch v.Kind() {
		case reflect.String:
			v.SetString(payload)
		case reflect.Struct:
			t := v.Type()
			for i := 0; i < v.NumField(); i++ {
				sf := t.Field(i)
				if !sf.IsExported() || sf.Tag.Get("json") == "-" {
					continue
				}
				populate(v.Field(i), payload, depth+1)
			}
		case reflect.Pointer:
			if v.Type().Elem().Kind() == reflect.Struct || v.Type().Elem().Kind() == reflect.String {
				p := reflect.New(v.Type().Elem())
				populate(p.Elem(), payload, depth+1)
				v.Set(p)
			}
		case reflect.Slice:
			s := reflect.MakeSlice(v.Type(), 1, 1)
			populate(s.Index(0), payload, depth+1)
			v.Set(s)
		case reflect.Map:
			if v.Type().Key().Kind() == reflect.String {
				m := reflect.MakeMap(v.Type())
				elem := reflect.New(v.Type().Elem()).Elem()
				if elem.Kind() == reflect.Interface {
					m.SetMapIndex(reflect.ValueOf("k_"+payload), reflect.ValueOf(payload))
				} else {
					populate(elem, payload, depth+1)
					m.SetMapIndex(reflect.ValueOf("k_"+payload), elem)
				}
				v.Set(m)
			}
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			marshaler, ok := tc.zero.(json.Marshaler)
			if !ok {
				t.Fatalf("%s must implement json.Marshaler", tc.name)
			}

			// 1. Zero value emits zero `:null` arrays.
			rawZero, err := marshaler.MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON(zero) failed: %v", err)
			}
			if strings.Contains(string(rawZero), ":null") {
				t.Errorf("%s zero value emitted null array/field: %s", tc.name, string(rawZero))
			}

			// 2. HTML-sensitive characters are NOT escaped.
			htmlPtr := reflect.New(reflect.TypeOf(tc.zero))
			populate(htmlPtr.Elem(), htmlPayload, 0)
			rawHTML, err := htmlPtr.Elem().Interface().(json.Marshaler).MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON(html) failed: %v", err)
			}
			for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
				if strings.Contains(string(rawHTML), esc) {
					t.Errorf("%s HTML-escaped output (%s in %s)", tc.name, esc, string(rawHTML))
				}
			}

			// 3. Embedded secrets are always redacted.
			secPtr := reflect.New(reflect.TypeOf(tc.zero))
			populate(secPtr.Elem(), secretToken, 0)
			rawSec, err := secPtr.Elem().Interface().(json.Marshaler).MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON(secret) failed: %v", err)
			}
			secOut := string(rawSec)
			if strings.Contains(secOut, secretToken) {
				t.Errorf("%s leaked raw secret token: %s", tc.name, secOut)
			}
			if !strings.Contains(secOut, "REDACTED") {
				t.Errorf("%s did not redact secret token: %s", tc.name, secOut)
			}
		})
	}
}
