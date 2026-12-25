package hooks

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func findHookCheck(t *testing.T, list []checks.CheckResult, name string) checks.CheckResult {
	t.Helper()
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, list)
	return checks.CheckResult{}
}

func stampCleanFeatureReceipt(
	t *testing.T,
	ctx context.Context,
	repo, home string,
	env map[string]string,
	cfg *config.Config,
	headSHA string,
) {
	t.Helper()
	treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
	if err != nil || zeroExit {
		t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
	}
	resolveOpts := config.ResolveOptions{HomeDir: home, Env: env}
	if _, err := sweepreceipt.RecordPendingReceipt(
		repo, "main", headSHA, treeHash, false,
		[]string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage},
		cfg, resolveOpts,
	); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "reviewer-1",
		LoadedSkill: "backend", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0",
		HomeDir: home, Config: cfg, Env: env,
	}); err != nil {
		t.Fatalf("StampPass code-review: %v", err)
	}
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef: "main", Pass: sweepreceipt.PassTriage, AgentID: "triager-2",
		LoadedSkill: "triage", ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0",
		HomeDir: home, Config: cfg, Env: env,
	}); err != nil {
		t.Fatalf("StampPass triage: %v", err)
	}
}

func TestHooksGitRunHardeningRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("PrePushEmptyStdinPreCommitEnvDeleteOnlyAndDedup", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		baseSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// Empty stdin on default branch blocks direct default-branch push.
		resMainEmpty, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMainEmpty.Blocked {
			t.Fatalf("expected empty-stdin pre-push on main to block, got (%+v, %v)", resMainEmpty, err)
		}
		if c := findHookCheck(t, resMainEmpty.Checks, "default_branch_push"); c.Status != checks.StatusFail {
			t.Errorf("default_branch_push on main empty stdin = %+v, want FAIL", c)
		}

		// Diverging branch for force-push tests.
		runTestGit(t, repo, "checkout", "-b", "other-diverge")
		writeTestFile(t, filepath.Join(repo, "diverge.go"), "package main\nfunc diverge() {}\n", 0o644)
		runTestGit(t, repo, "add", "diverge.go")
		runTestGit(t, repo, "commit", "-m", "diverge commit")
		otherSHA := runTestGit(t, repo, "rev-parse", "HEAD")

		// Feature branch with un-swept code commit.
		runTestGit(t, repo, "checkout", "-b", "feat/push-hardening", "main")
		writeTestFile(t, filepath.Join(repo, "hardening.go"), "package main\nfunc harden() {}\n", 0o644)
		runTestGit(t, repo, "add", "hardening.go")
		runTestGit(t, repo, "commit", "-m", "add hardening")
		featSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		zeroOID := strings.Repeat("0", 40)

		// 1. Empty stdin (both nil and empty reader) fails closed on un-swept HEAD (Hard Ban #2).
		for _, tc := range []struct {
			name  string
			stdin *strings.Reader
		}{
			{name: "nil_stdin", stdin: nil},
			{name: "empty_stdin", stdin: strings.NewReader("")},
		} {
			var r *strings.Reader = tc.stdin
			var res *HookRunResult
			if r == nil {
				res, err = RunGitHook(ctx, repo, "pre-push", nil, nil, GitHookOptions{HomeDir: home, Env: env})
			} else {
				res, err = RunGitHook(ctx, repo, "pre-push", nil, r, GitHookOptions{HomeDir: home, Env: env})
			}
			if err != nil || !res.Blocked {
				t.Fatalf("%s: expected fail-closed block on un-swept HEAD, got (%+v, %v)", tc.name, res, err)
			}
			if c := findHookCheck(t, res.Checks, "sweep_receipt"); c.Status != checks.StatusFail {
				t.Errorf("%s: sweep_receipt = %+v, want FAIL", tc.name, c)
			}
		}

		// 2. PRE_COMMIT_* env vars enforce no_force_push, default_branch_push, and sweep_receipt.
		envForce := testEnv(home)
		envForce["PRE_COMMIT_FROM_REF"] = otherSHA
		envForce["PRE_COMMIT_TO_REF"] = featSHA
		envForce["PRE_COMMIT_REMOTE_BRANCH"] = "refs/heads/feat/push-hardening"
		resPCForce, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{HomeDir: home, Env: envForce})
		if err != nil || !resPCForce.Blocked {
			t.Fatalf("PRE_COMMIT_* force-push expected block, got (%+v, %v)", resPCForce, err)
		}
		if c := findHookCheck(t, resPCForce.Checks, "no_force_push"); c.Status != checks.StatusFail {
			t.Errorf("PRE_COMMIT_* no_force_push = %+v, want FAIL", c)
		}
		if c := findHookCheck(t, resPCForce.Checks, "sweep_receipt"); c.Status != checks.StatusFail {
			t.Errorf("PRE_COMMIT_* un-swept sweep_receipt = %+v, want FAIL", c)
		}

		envDefault := testEnv(home)
		envDefault["PRE_COMMIT_FROM_REF"] = baseSHA
		envDefault["PRE_COMMIT_TO_REF"] = featSHA
		envDefault["PRE_COMMIT_REMOTE_BRANCH"] = "main"
		resPCDefault, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{HomeDir: home, Env: envDefault})
		if err != nil || !resPCDefault.Blocked {
			t.Fatalf("PRE_COMMIT_* default-branch push expected block, got (%+v, %v)", resPCDefault, err)
		}
		if c := findHookCheck(t, resPCDefault.Checks, "default_branch_push"); c.Status != checks.StatusFail {
			t.Errorf("PRE_COMMIT_* default_branch_push = %+v, want FAIL", c)
		}

		// 3. Genuine delete-only and tag-only stdin pass cleanly without a sweep receipt.
		delStdin := "(delete) " + zeroOID + " refs/heads/feat/old " + featSHA + "\n" +
			"refs/tags/v1.0.0 " + featSHA + " refs/tags/v1.0.0 " + zeroOID + "\n"
		resDel, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(delStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resDel.Blocked || !resDel.OK {
			t.Fatalf("expected genuine delete/tag-only stdin to pass, got (%+v, %v)", resDel, err)
		}
		if c := findHookCheck(t, resDel.Checks, "sweep_receipt"); c.Status != checks.StatusPass {
			t.Errorf("delete/tag-only sweep_receipt = %+v, want PASS", c)
		}

		// 4. Multi-ref push with duplicate LocalSHA fails cleanly for both refs when un-swept.
		dupStdin := "refs/heads/feat/push-hardening " + featSHA + " refs/heads/feat/dup-a " + featSHA + "\n" +
			"refs/heads/feat/push-hardening " + featSHA + " refs/heads/feat/dup-b " + zeroOID + "\n"
		resDupUnswept, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(dupStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resDupUnswept.Blocked {
			t.Fatalf("expected un-swept multi-ref push to block, got (%+v, %v)", resDupUnswept, err)
		}
		if c := findHookCheck(t, resDupUnswept.Checks, "no_force_push"); c.Status != checks.StatusPass {
			t.Errorf("no_force_push with LocalSHA==RemoteSHA = %+v, want PASS", c)
		}
		dupSweep := findHookCheck(t, resDupUnswept.Checks, "sweep_receipt")
		if dupSweep.Status != checks.StatusFail || !strings.Contains(dupSweep.Detail, "refs/heads/feat/dup-a") || !strings.Contains(dupSweep.Detail, "refs/heads/feat/dup-b") {
			t.Errorf("expected sweep_receipt failure listing both dup refs, got %+v", dupSweep)
		}

		// 5. Stamp receipt for featSHA; empty stdin, PRE_COMMIT_* (with ref name), and multi-ref dedup push all pass.
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		stampCleanFeatureReceipt(t, ctx, repo, home, env, cfg, featSHA)

		resEmptyStamped, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resEmptyStamped.Blocked || !resEmptyStamped.OK {
			t.Fatalf("expected stamped empty-stdin pre-push to pass, got (%+v, %v)", resEmptyStamped, err)
		}

		envPCValid := testEnv(home)
		envPCValid["PRE_COMMIT_FROM_REF"] = zeroOID
		envPCValid["PRE_COMMIT_TO_REF"] = "HEAD"
		envPCValid["PRE_COMMIT_REMOTE_BRANCH"] = "feat/push-hardening"
		resPCValid, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{HomeDir: home, Env: envPCValid})
		if err != nil || resPCValid.Blocked || !resPCValid.OK {
			t.Fatalf("expected stamped PRE_COMMIT_* pre-push to pass, got (%+v, %v)", resPCValid, err)
		}

		resDupStamped, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(dupStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || resDupStamped.Blocked || !resDupStamped.OK {
			t.Fatalf("expected stamped multi-ref dedup pre-push to pass, got (%+v, %v)", resDupStamped, err)
		}
	})

	t.Run("PRE200_SEC4_PrePushCommittedHeadBlockedNewAndRatchet", func(t *testing.T) {
		t.Parallel()
		const guardrailTOML = `[stewardkit]
profile = "strict"
orchestration_mode = "auto"

[stewardkit.git]
default_branch = "main"
delivery_mode = "pull-request"
push_policy = "on-delivery"

[stewardkit.docs]
intent = "docs/intent.md"
how_it_works = "docs/how-it-works.md"
tests = "docs/tests.md"
findings = ""
nits_dir = ""

[stewardkit.bar]
protected_files = ["docs/intent.md"]
blocked_new_globs = ["legacy/**"]
ratchet_no_growth_globs = ["monolith/**"]
require_tests_doc_parity = false
no_test_figures_in_docs = false

[stewardkit.tests]
check_doc_readers = false
`
		repo, home, env := initTestGitRepo(t, guardrailTOML)
		writeTestFile(t, filepath.Join(repo, "monolith", "big.go"), "line1\nline2\nline3\nline4\n", 0o644)
		runTestGit(t, repo, "add", "monolith/big.go")
		runTestGit(t, repo, "commit", "-m", "seed monolith file")

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		zeroOID := strings.Repeat("0", 40)

		// 1. Committed blocked_new_globs file masked by uncommitted working-tree rm -> pre-push MUST FAIL closed.
		runTestGit(t, repo, "checkout", "-b", "feat/sec4-blocked-new", "main")
		writeTestFile(t, filepath.Join(repo, "legacy", "sneaky.go"), "package legacy\n", 0o644)
		runTestGit(t, repo, "add", "legacy/sneaky.go")
		runTestGit(t, repo, "commit", "-m", "commit blocked new file")
		bnSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		stampCleanFeatureReceipt(t, ctx, repo, home, env, cfg, bnSHA)

		if err := os.Remove(filepath.Join(repo, "legacy", "sneaky.go")); err != nil {
			t.Fatal(err)
		}
		bnStdin := "refs/heads/feat/sec4-blocked-new " + bnSHA + " refs/heads/feat/sec4-blocked-new " + zeroOID + "\n"
		bnRes, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(bnStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !bnRes.Blocked || bnRes.OK {
			t.Fatalf("pre-push with committed blocked_new_globs file removed in worktree expected block, got (%+v, %v)", bnRes, err)
		}
		if c := findHookCheck(t, bnRes.Checks, "check_bar"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "blocked_new_globs") {
			t.Errorf("pre-push blocked_new_globs check_bar = %+v, want FAIL citing blocked_new_globs", c)
		}

		// 2. Committed ratchet_no_growth_globs line growth + binary masked by uncommitted worktree revert/rm -> pre-push MUST FAIL closed.
		runTestGit(t, repo, "checkout", "--", ".")
		runTestGit(t, repo, "checkout", "-b", "feat/sec4-ratchet", "main")
		writeTestFile(t, filepath.Join(repo, "monolith", "big.go"), "line1\nline2\nline3\nline4\nline5\nline6\nline7\n", 0o644)
		writeTestFile(t, filepath.Join(repo, "monolith", "sneaky.bin"), "bin\x00data\xff\xfe", 0o644)
		runTestGit(t, repo, "add", "monolith/big.go", "monolith/sneaky.bin")
		runTestGit(t, repo, "commit", "-m", "commit ratchet growth and binary")
		rSHA := runTestGit(t, repo, "rev-parse", "HEAD")
		stampCleanFeatureReceipt(t, ctx, repo, home, env, cfg, rSHA)

		// Revert big.go below baseline and remove sneaky.bin in uncommitted working tree.
		writeTestFile(t, filepath.Join(repo, "monolith", "big.go"), "line1\nline2\n", 0o644)
		if err := os.Remove(filepath.Join(repo, "monolith", "sneaky.bin")); err != nil {
			t.Fatal(err)
		}
		rStdin := "refs/heads/feat/sec4-ratchet " + rSHA + " refs/heads/feat/sec4-ratchet " + zeroOID + "\n"
		rRes, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(rStdin), GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !rRes.Blocked || rRes.OK {
			t.Fatalf("pre-push with committed ratchet growth+binary masked in worktree expected block, got (%+v, %v)", rRes, err)
		}
		if c := findHookCheck(t, rRes.Checks, "check_bar"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "ratchet_no_growth_globs") {
			t.Errorf("pre-push ratchet_no_growth_globs check_bar = %+v, want FAIL citing ratchet_no_growth_globs", c)
		}
	})

	t.Run("PreCommitSinglePassNoRenamesMoveDetection", func(t *testing.T) {
		t.Parallel()
		codexProjectTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, `harnesses = ["codex"]`, 1)
		repo, home, env := initTestGitRepo(t, codexProjectTOML)

		if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo: %v", err)
		}
		runTestGit(t, repo, "add", ".")
		runTestGit(t, repo, "commit", "-m", "sync AGENTS.md")
		runTestGit(t, repo, "checkout", "-b", "feat/rename-guard")

		// 1. git mv AGENTS.md AGENTS_moved.md must trigger repo_sync FAIL via --no-renames D+A emission.
		runTestGit(t, repo, "mv", "AGENTS.md", "AGENTS_moved.md")
		resMoveAgents, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMoveAgents.Blocked {
			t.Fatalf("expected pre-commit to block git mv AGENTS.md, got (%+v, %v)", resMoveAgents, err)
		}
		if c := findHookCheck(t, resMoveAgents.Checks, "repo_sync"); c.Status != checks.StatusFail {
			t.Errorf("repo_sync after git mv AGENTS.md = %+v, want FAIL", c)
		}
		runTestGit(t, repo, "reset", "--hard", "HEAD")

		// 2. git mv docs/intent.md docs/intent_moved.md must trigger protected_files FAIL.
		runTestGit(t, repo, "mv", "docs/intent.md", "docs/intent_moved.md")
		resMoveProtected, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMoveProtected.Blocked {
			t.Fatalf("expected pre-commit to block git mv docs/intent.md, got (%+v, %v)", resMoveProtected, err)
		}
		if c := findHookCheck(t, resMoveProtected.Checks, "protected_files"); c.Status != checks.StatusFail {
			t.Errorf("protected_files after git mv docs/intent.md = %+v, want FAIL", c)
		}
		runTestGit(t, repo, "reset", "--hard", "HEAD")

		// 3. git mv README.md .env must trigger blocked_staged_globs FAIL (destination is A in --no-renames).
		runTestGit(t, repo, "mv", "README.md", ".env")
		resMoveBlocked, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil || !resMoveBlocked.Blocked {
			t.Fatalf("expected pre-commit to block git mv README.md .env, got (%+v, %v)", resMoveBlocked, err)
		}
		if c := findHookCheck(t, resMoveBlocked.Checks, "blocked_staged_globs"); c.Status != checks.StatusFail {
			t.Errorf("blocked_staged_globs after git mv README.md .env = %+v, want FAIL", c)
		}
	})

	t.Run("CommitMsgFastPathZeroGitAndDelegatedReceiptIntegrity", func(t *testing.T) {
		t.Parallel()

		// 1. Fast path without STEWARDKIT_REQUIRE_FIX_VERIFY=1 performs 0 git spawns:
		// succeeds with PATH="" in a non-git directory (both Project Mode and Global Mode).
		nonGitProject := t.TempDir()
		homeNoGit := t.TempDir()
		writeTestFile(t, filepath.Join(nonGitProject, ".stewardkit.toml"), minimalProjectTOML, 0o644)
		msgNoGit := filepath.Join(nonGitProject, "COMMIT_EDITMSG")
		writeTestFile(t, msgNoGit, "feat: zero git fast path\n", 0o644)

		emptyPathEnv := map[string]string{
			"PATH":            "",
			"HOME":            homeNoGit,
			"USERPROFILE":     homeNoGit,
			"XDG_CONFIG_HOME": filepath.Join(homeNoGit, ".config"),
			"XDG_STATE_HOME":  filepath.Join(homeNoGit, ".local", "state"),
			"XDG_CACHE_HOME":  filepath.Join(homeNoGit, ".cache"),
			"LOCALAPPDATA":    filepath.Join(homeNoGit, "AppData", "Local"),
			"APPDATA":         filepath.Join(homeNoGit, "AppData", "Roaming"),
		}
		resFastProject, err := RunGitHook(ctx, nonGitProject, "commit-msg", []string{msgNoGit}, nil, GitHookOptions{
			HomeDir: homeNoGit,
			Env:     emptyPathEnv,
		})
		if err != nil || resFastProject.Blocked || !resFastProject.OK {
			t.Fatalf("project commit-msg fast path with PATH=\"\" in non-git dir failed: (%+v, %v)", resFastProject, err)
		}

		nonGitGlobal := t.TempDir()
		msgGlobal := filepath.Join(nonGitGlobal, "COMMIT_EDITMSG")
		writeTestFile(t, msgGlobal, "chore: global zero git fast path\n", 0o644)
		resFastGlobal, err := RunGitHook(ctx, nonGitGlobal, "commit-msg", []string{msgGlobal}, nil, GitHookOptions{
			HomeDir: homeNoGit,
			Env:     emptyPathEnv,
		})
		if err != nil || resFastGlobal.Blocked || !resFastGlobal.OK {
			t.Fatalf("global commit-msg fast path with PATH=\"\" in non-git dir failed: (%+v, %v)", resFastGlobal, err)
		}

		// Light profile skips git spawns even when STEWARDKIT_REQUIRE_FIX_VERIFY=1.
		nonGitLight := t.TempDir()
		lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`, 1)
		writeTestFile(t, filepath.Join(nonGitLight, ".stewardkit.toml"), lightTOML, 0o644)
		msgLight := filepath.Join(nonGitLight, "COMMIT_EDITMSG")
		writeTestFile(t, msgLight, "fix: light profile skips fix-verify\n", 0o644)
		lightEnv := make(map[string]string, len(emptyPathEnv)+1)
		for k, v := range emptyPathEnv {
			lightEnv[k] = v
		}
		lightEnv["STEWARDKIT_REQUIRE_FIX_VERIFY"] = "1"
		resFastLight, err := RunGitHook(ctx, nonGitLight, "commit-msg", []string{msgLight}, nil, GitHookOptions{
			HomeDir: homeNoGit,
			Env:     lightEnv,
		})
		if err != nil || resFastLight.Blocked || !resFastLight.OK {
			t.Fatalf("light-profile commit-msg with STEWARDKIT_REQUIRE_FIX_VERIFY=1 failed: (%+v, %v)", resFastLight, err)
		}

		// 2. Delegated receipt integrity under STEWARDKIT_REQUIRE_FIX_VERIFY=1 in a real git repo.
		repo, home, _ := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, repo, "checkout", "-b", "feat/commit-msg-receipt")
		writeTestFile(t, filepath.Join(repo, "fix.go"), "package main\nfunc fix() {}\n", 0o644)
		runTestGit(t, repo, "add", "fix.go")
		runTestGit(t, repo, "commit", "-m", "round 2 fix")

		msgFile := filepath.Join(repo, ".git", "COMMIT_EDITMSG")
		writeTestFile(t, msgFile, "fix: round 2 class fix\n", 0o644)

		envFix := testEnv(home)
		envFix["STEWARDKIT_REQUIRE_FIX_VERIFY"] = "1"

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: envFix})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", "", cfg)
		if err != nil || zeroExit {
			t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
		}
		storeDir, err := sweepreceipt.ResolveReceiptStoreDir(repo, config.ResolveOptions{HomeDir: home, Env: envFix})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir: %v", err)
		}
		receiptPath := filepath.Join(storeDir, treeHash+".json")

		writeTamperedReceipt := func(rec sweepreceipt.SweepReceipt) {
			t.Helper()
			payload, merr := prescreens.MarshalJSONNoEscape(rec)
			if merr != nil {
				t.Fatalf("marshal tampered receipt: %v", merr)
			}
			writeTestFile(t, receiptPath, string(payload)+"\n", 0o600)
		}

		cleanStamp := sweepreceipt.PassStamp{
			Pass:          sweepreceipt.PassFixVerify,
			AgentID:       "triager-1",
			LoadedSkill:   "triage",
			Findings:      0,
			SeverityTally: "0/0/0/0",
			PreCommit:     true,
			StampedAt:     "2026-12-19T23:00:00Z",
		}

		// 2a. Bad schema_version rejected.
		writeTamperedReceipt(sweepreceipt.SweepReceipt{
			SchemaVersion:     999,
			NonExemptTreeHash: treeHash,
			Stamps:            []sweepreceipt.PassStamp{cleanStamp},
		})
		resBadSchema, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || !resBadSchema.Blocked {
			t.Fatalf("expected bad schema_version receipt to block, got (%+v, %v)", resBadSchema, err)
		}
		if c := findHookCheck(t, resBadSchema.Checks, "fix_verify_receipt"); c.Status != checks.StatusFail {
			t.Errorf("bad schema_version fix_verify_receipt = %+v, want FAIL", c)
		}

		// 2b. Mismatched non_exempt_tree_hash rejected.
		writeTamperedReceipt(sweepreceipt.SweepReceipt{
			SchemaVersion:     sweepreceipt.CurrentSchemaVersion,
			NonExemptTreeHash: strings.Repeat("a", 64),
			Stamps:            []sweepreceipt.PassStamp{cleanStamp},
		})
		resBadHash, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || !resBadHash.Blocked {
			t.Fatalf("expected mismatched non_exempt_tree_hash receipt to block, got (%+v, %v)", resBadHash, err)
		}
		if c := findHookCheck(t, resBadHash.Checks, "fix_verify_receipt"); c.Status != checks.StatusFail {
			t.Errorf("mismatched tree hash fix_verify_receipt = %+v, want FAIL", c)
		}

		// 2c. Anonymous agent_id rejected under orchestration_mode=subagents (Hard Ban #3).
		anonStamp := cleanStamp
		anonStamp.AgentID = ""
		writeTamperedReceipt(sweepreceipt.SweepReceipt{
			SchemaVersion:     sweepreceipt.CurrentSchemaVersion,
			NonExemptTreeHash: treeHash,
			Stamps:            []sweepreceipt.PassStamp{anonStamp},
		})
		resAnon, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || !resAnon.Blocked {
			t.Fatalf("expected anonymous agent_id fix-verify stamp to block under subagents, got (%+v, %v)", resAnon, err)
		}
		if c := findHookCheck(t, resAnon.Checks, "fix_verify_receipt"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "Hard Ban #3") {
			t.Errorf("anonymous agent_id fix_verify_receipt = %+v, want Hard Ban #3 FAIL", c)
		}

		// 2d. Last-write-wins: earlier clean stamp overridden by later dirty stamp is rejected.
		dirtyStamp := cleanStamp
		dirtyStamp.Findings = 2
		writeTamperedReceipt(sweepreceipt.SweepReceipt{
			SchemaVersion:     sweepreceipt.CurrentSchemaVersion,
			NonExemptTreeHash: treeHash,
			Stamps:            []sweepreceipt.PassStamp{cleanStamp, dirtyStamp},
		})
		resDirtyLast, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || !resDirtyLast.Blocked {
			t.Fatalf("expected last-write-wins dirty fix-verify stamp to block, got (%+v, %v)", resDirtyLast, err)
		}
		if c := findHookCheck(t, resDirtyLast.Checks, "fix_verify_receipt"); c.Status != checks.StatusFail {
			t.Errorf("last-write-wins dirty fix_verify_receipt = %+v, want FAIL", c)
		}

		// 2e. Genuine clean stamped receipt passes.
		_ = os.Remove(receiptPath)
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassFixVerify, AgentID: "triager-1",
			LoadedSkill: "triage", Findings: 0, SeverityTally: "0/0/0/0",
			PreCommit: true, HomeDir: home, Config: cfg, Env: envFix,
		}); err != nil {
			t.Fatalf("StampPass fix-verify: %v", err)
		}
		resValid, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFix})
		if err != nil || resValid.Blocked || !resValid.OK {
			t.Fatalf("expected clean attributed fix-verify receipt to pass, got (%+v, %v)", resValid, err)
		}
		if c := findHookCheck(t, resValid.Checks, "fix_verify_receipt"); c.Status != checks.StatusPass {
			t.Errorf("valid fix_verify_receipt = %+v, want PASS", c)
		}
	})

	t.Run("PRE130C_R1_5_IgnorecaseDefaultBranchPreCommitAndPrePush", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		runGit := func(args ...string) string {
			t.Helper()
			res, err := gitutil.RunGit(ctx, repo, args...)
			if err != nil {
				t.Fatalf("git %v: %v (stderr: %s)", args, err, res.Stderr)
			}
			return strings.TrimSpace(res.Stdout)
		}

		// Enable core.ignorecase=true and rename default branch main -> MAIN (2-step for case-insensitive FS)
		// while config has default_branch = "main".
		runGit("config", "core.ignorecase", "true")
		runGit("branch", "-m", "main", "main_tmp")
		runGit("branch", "-m", "main_tmp", "MAIN")
		headSHA := runGit("rev-parse", "HEAD")

		// 1. pre-commit on MAIN must block default_branch under core.ignorecase=true.
		if err := os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package app\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", "ok.go")
		pcRes, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: home,
			Env:     env,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-commit on MAIN): %v", err)
		}
		if pcRes.OK || !pcRes.Blocked {
			t.Errorf("pre-commit on MAIN (core.ignorecase=true) = %+v, want blocked", pcRes)
		}
		if c := findHookCheck(t, pcRes.Checks, "default_branch"); c.Status != checks.StatusFail {
			t.Errorf("pre-commit default_branch on MAIN = %+v, want FAIL", c)
		}

		// 2. pre-push targeting refs/heads/MAIN must block default_branch_push under core.ignorecase=true.
		zeroOID := strings.Repeat("0", 40)
		pushMainStdin := strings.NewReader("refs/heads/MAIN " + headSHA + " refs/heads/MAIN " + zeroOID + "\n")
		ppMainRes, err := RunGitHook(ctx, repo, "pre-push", nil, pushMainStdin, GitHookOptions{
			HomeDir: home,
			Env:     env,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-push to MAIN): %v", err)
		}
		if ppMainRes.OK || !ppMainRes.Blocked {
			t.Errorf("pre-push to refs/heads/MAIN (core.ignorecase=true) = %+v, want blocked", ppMainRes)
		}
		if c := findHookCheck(t, ppMainRes.Checks, "default_branch_push"); c.Status != checks.StatusFail {
			t.Errorf("pre-push default_branch_push to MAIN = %+v, want FAIL", c)
		}

		// 3. Switching to a feature branch feat/ok passes default_branch on pre-commit and default_branch_push on pre-push.
		runGit("checkout", "-b", "feat/ok")
		pcFeatRes, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: home,
			Env:     env,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-commit on feat/ok): %v", err)
		}
		if c := findHookCheck(t, pcFeatRes.Checks, "default_branch"); c.Status != checks.StatusPass {
			t.Errorf("pre-commit default_branch on feat/ok = %+v, want PASS", c)
		}

		pushFeatStdin := strings.NewReader("refs/heads/feat/ok " + headSHA + " refs/heads/feat/ok " + zeroOID + "\n")
		ppFeatRes, err := RunGitHook(ctx, repo, "pre-push", nil, pushFeatStdin, GitHookOptions{
			HomeDir: home,
			Env:     env,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-push to feat/ok): %v", err)
		}
		if c := findHookCheck(t, ppFeatRes.Checks, "default_branch_push"); c.Status != checks.StatusPass {
			t.Errorf("pre-push default_branch_push to feat/ok = %+v, want PASS", c)
		}
	})

	t.Run("PRE130C_R2_3_IgnorecaseRefPrefixPrePushGuards", func(t *testing.T) {
		t.Parallel()
		repo, home, baseEnv := initTestGitRepo(t, minimalProjectTOML)
		runGit := func(args ...string) string {
			t.Helper()
			res, err := gitutil.RunGit(ctx, repo, args...)
			if err != nil {
				t.Fatalf("git %v: %v (stderr: %s)", args, err, res.Stderr)
			}
			return strings.TrimSpace(res.Stdout)
		}

		runGit("config", "core.ignorecase", "true")
		runGit("checkout", "-b", "release/next")
		baseSHA := runGit("rev-parse", "HEAD")
		runGit("checkout", "-b", "feat/unswept")
		if err := os.WriteFile(filepath.Join(repo, "unswept.go"), []byte("package app\n\nfunc Unswept() int { return 1 }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", "unswept.go")
		runGit("commit", "-m", "unswept feature commit")
		headSHA := runGit("rev-parse", "HEAD")
		zeroOID := strings.Repeat("0", 40)

		// 1. Pushing refs/HEADS/feat/unswept under core.ignorecase=true MUST fail sweep_receipt (Hard Ban #2).
		unsweptStdin := strings.NewReader("refs/heads/feat/unswept " + headSHA + " refs/HEADS/feat/unswept " + zeroOID + "\n")
		resUnswept, err := RunGitHook(ctx, repo, "pre-push", nil, unsweptStdin, GitHookOptions{
			HomeDir: home,
			Env:     baseEnv,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-push refs/HEADS/feat/unswept): %v", err)
		}
		if resUnswept.OK || !resUnswept.Blocked {
			t.Errorf("pre-push refs/HEADS/feat/unswept = %+v, want blocked", resUnswept)
		}
		if c := findHookCheck(t, resUnswept.Checks, "sweep_receipt"); c.Status != checks.StatusFail {
			t.Errorf("sweep_receipt for refs/HEADS/feat/unswept = %+v, want FAIL", c)
		}

		// 2. Pushing refs/HEADS/release/next when STEWARDKIT_BASE_REF=release/next under core.ignorecase=true
		// MUST trigger self-referential base protection on BOTH sweep_receipt and check_bar.
		envBase := make(map[string]string, len(baseEnv)+1)
		for k, v := range baseEnv {
			envBase[k] = v
		}
		envBase["STEWARDKIT_BASE_REF"] = "release/next"
		selfRefStdin := strings.NewReader("refs/heads/release/next " + baseSHA + " refs/HEADS/release/next " + zeroOID + "\n")
		resSelfRef, err := RunGitHook(ctx, repo, "pre-push", nil, selfRefStdin, GitHookOptions{
			HomeDir: home,
			Env:     envBase,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-push self-ref refs/HEADS/release/next): %v", err)
		}
		if resSelfRef.OK || !resSelfRef.Blocked {
			t.Errorf("pre-push self-ref refs/HEADS/release/next = %+v, want blocked", resSelfRef)
		}
		if c := findHookCheck(t, resSelfRef.Checks, "check_bar"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "cannot match pushed branch ref") {
			t.Errorf("check_bar for self-ref refs/HEADS/release/next = %+v, want FAIL cannot match pushed branch ref", c)
		}
		if c := findHookCheck(t, resSelfRef.Checks, "sweep_receipt"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "cannot match pushed branch ref") {
			t.Errorf("sweep_receipt for self-ref refs/HEADS/release/next = %+v, want FAIL cannot match pushed branch ref", c)
		}

		// Direct check: refs/REMOTES/origin/release/next base ref vs refs/HEADS/release/next push triggers self-ref when caseInsensitive=true.
		if !isSelfReferentialPrePushBase("", "refs/REMOTES/origin/release/next", prePushUpdate{
			LocalRef:  "refs/HEADS/release/next",
			LocalSHA:  baseSHA,
			RemoteRef: "refs/HEADS/release/next",
			RemoteSHA: zeroOID,
		}, true) {
			t.Errorf("isSelfReferentialPrePushBase(refs/REMOTES/origin/release/next vs refs/HEADS/release/next, icase=true) = false, want true")
		}

		// 3. PRE_COMMIT_REMOTE_BRANCH=REFS/HEADS/main under core.ignorecase=true MUST NOT rewrite to
		// refs/heads/REFS/HEADS/main and MUST fail default_branch_push.
		envPCMain := make(map[string]string, len(baseEnv)+2)
		for k, v := range baseEnv {
			envPCMain[k] = v
		}
		envPCMain["PRE_COMMIT_REMOTE_BRANCH"] = "REFS/HEADS/main"
		envPCMain["PRE_COMMIT_TO_REF"] = headSHA
		resPCMain, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(""), GitHookOptions{
			HomeDir: home,
			Env:     envPCMain,
		})
		if err != nil {
			t.Fatalf("RunGitHook(pre-push PRE_COMMIT_REMOTE_BRANCH=REFS/HEADS/main): %v", err)
		}
		if resPCMain.OK || !resPCMain.Blocked {
			t.Errorf("pre-push PRE_COMMIT_REMOTE_BRANCH=REFS/HEADS/main = %+v, want blocked", resPCMain)
		}
		if c := findHookCheck(t, resPCMain.Checks, "default_branch_push"); c.Status != checks.StatusFail {
			t.Errorf("default_branch_push for PRE_COMMIT_REMOTE_BRANCH=REFS/HEADS/main = %+v, want FAIL", c)
		}
	})
}

func stampCleanFeatureReceiptForBase(
	t *testing.T,
	ctx context.Context,
	repo, home string,
	env map[string]string,
	cfg *config.Config,
	baseRef, headSHA string,
) {
	t.Helper()
	treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, baseRef, headSHA, cfg)
	if err != nil || zeroExit {
		t.Fatalf("ComputeNonExemptTreeHash(%s) = (%q, %v, %v)", baseRef, treeHash, zeroExit, err)
	}
	resolveOpts := config.ResolveOptions{HomeDir: home, Env: env}
	if _, err := sweepreceipt.RecordPendingReceipt(
		repo, baseRef, headSHA, treeHash, false,
		[]string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage},
		cfg, resolveOpts,
	); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}
	for _, p := range []struct {
		pass, agent, skill string
	}{
		{sweepreceipt.PassCodeReview, "reviewer-1", "backend"},
		{sweepreceipt.PassTriage, "triager-2", "triage"},
	} {
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: baseRef, Pass: p.pass, AgentID: p.agent,
			LoadedSkill: p.skill, ModelTier: "flagship", Effort: "high", Findings: 0, SeverityTally: "0/0/0/0",
			HomeDir: home, Config: cfg, Env: env,
		}); err != nil {
			t.Fatalf("StampPass %s: %v", p.pass, err)
		}
	}
}

func TestGitHooksRunRollingReleaseBaseRefOverride(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	repo, home, baseEnv := initTestGitRepo(t, minimalProjectTOML)
	cloneEnv := func(extra map[string]string) map[string]string {
		out := make(map[string]string, len(baseEnv)+len(extra))
		for k, v := range baseEnv {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	// Build rolling-release topology:
	// main -> release/next (already merged docs/intent.md) -> feat/wave (non-protected code change).
	runTestGit(t, repo, "checkout", "-b", "release/next", "main")
	writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nMerged rolling release update.\n", 0o644)
	runTestGit(t, repo, "add", "docs/intent.md")
	runTestGit(t, repo, "commit", "-m", "merge wave 3 into release/next")

	runTestGit(t, repo, "checkout", "-b", "feat/wave", "release/next")
	writeTestFile(t, filepath.Join(repo, "wave.go"), "package main\nfunc wave() {}\n", 0o644)
	runTestGit(t, repo, "add", "wave.go")

	// 1. pre-commit uses StagedOnly: true (SYS-02): ignores prior-branch committed docs/intent.md
	// AND unstaged working-tree edits to docs/intent.md when only wave.go is staged.
	writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nUnstaged dirty edit ignored by pre-commit --staged.\n", 0o644)
	resDefaultPre, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: baseEnv})
	if err != nil || resDefaultPre.Blocked || !resDefaultPre.OK {
		t.Fatalf("pre-commit (--staged) with unstaged docs/intent.md expected pass, got (%+v, %v)", resDefaultPre, err)
	}
	if c := findHookCheck(t, resDefaultPre.Checks, "check_bar"); c.Status != checks.StatusPass {
		t.Errorf("pre-commit (--staged) check_bar = %+v, want PASS", c)
	}

	// With STEWARDKIT_BASE_REF=release/next, pre-commit also passes cleanly.
	envRelease := cloneEnv(map[string]string{"STEWARDKIT_BASE_REF": "release/next"})
	resReleasePre, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || resReleasePre.Blocked || !resReleasePre.OK {
		t.Fatalf("pre-commit with STEWARDKIT_BASE_REF=release/next expected pass, got (%+v, %v)", resReleasePre, err)
	}

	// 2. Staging docs/intent.md STILL blocks pre-commit (both protected_files and check_bar).
	writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nUnapproved edit on feat/wave.\n", 0o644)
	runTestGit(t, repo, "add", "docs/intent.md")
	resUnapprovedIntent, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || !resUnapprovedIntent.Blocked {
		t.Fatalf("pre-commit with staged docs/intent.md under STEWARDKIT_BASE_REF=release/next expected block, got (%+v, %v)", resUnapprovedIntent, err)
	}
	if c := findHookCheck(t, resUnapprovedIntent.Checks, "protected_files"); c.Status != checks.StatusFail {
		t.Errorf("protected_files on new staged docs/intent.md = %+v, want FAIL", c)
	}
	if c := findHookCheck(t, resUnapprovedIntent.Checks, "check_bar"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "protected_files") {
		t.Errorf("check_bar on new staged docs/intent.md = %+v, want protected_files FAIL", c)
	}
	runTestGit(t, repo, "checkout", "HEAD", "--", "docs/intent.md")

	// Commit wave.go on feat/wave for pre-push and commit-msg checks.
	runTestGit(t, repo, "commit", "-m", "feat: wave change")
	featSHA := runTestGit(t, repo, "rev-parse", "HEAD")
	zeroOID := strings.Repeat("0", 40)

	// 3. pre-commit on main with STEWARDKIT_BASE_REF=release/next STILL blocks default_branch.
	runTestGit(t, repo, "checkout", "main")
	resMainBlocked, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || !resMainBlocked.Blocked {
		t.Fatalf("pre-commit on main with STEWARDKIT_BASE_REF=release/next expected block, got (%+v, %v)", resMainBlocked, err)
	}
	if c := findHookCheck(t, resMainBlocked.Checks, "default_branch"); c.Status != checks.StatusFail {
		t.Errorf("default_branch on main with STEWARDKIT_BASE_REF=release/next = %+v, want FAIL", c)
	}
	runTestGit(t, repo, "checkout", "feat/wave")

	// 4. pre-push uses StagedOnly: false (full committed diffBase..HEAD):
	// without STEWARDKIT_BASE_REF, pre-push diffs main..HEAD -> fails check_bar (protected_files).
	pushFeatStdin := "refs/heads/feat/wave " + featSHA + " refs/heads/feat/wave " + zeroOID + "\n"
	resPushDefaultBase, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushFeatStdin), GitHookOptions{HomeDir: home, Env: baseEnv})
	if err != nil || !resPushDefaultBase.Blocked {
		t.Fatalf("pre-push without STEWARDKIT_BASE_REF expected block on main..HEAD, got (%+v, %v)", resPushDefaultBase, err)
	}
	if c := findHookCheck(t, resPushDefaultBase.Checks, "check_bar"); c.Status != checks.StatusFail || !strings.Contains(c.Detail, "protected_files") {
		t.Errorf("pre-push without STEWARDKIT_BASE_REF check_bar = %+v, want protected_files FAIL", c)
	}

	// With STEWARDKIT_BASE_REF=release/next, pre-push verifies sweep receipt stamped for --base release/next
	// AND still blocks direct push to refs/heads/main (default_branch_push).
	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: envRelease})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	stampCleanFeatureReceiptForBase(t, ctx, repo, home, envRelease, cfg, "release/next", featSHA)

	resPushOK, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushFeatStdin), GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || resPushOK.Blocked || !resPushOK.OK {
		t.Fatalf("pre-push with STEWARDKIT_BASE_REF=release/next expected pass, got (%+v, %v)", resPushOK, err)
	}
	if c := findHookCheck(t, resPushOK.Checks, "sweep_receipt"); c.Status != checks.StatusPass {
		t.Errorf("pre-push sweep_receipt = %+v, want PASS", c)
	}

	pushMainStdin := "refs/heads/feat/wave " + featSHA + " refs/heads/main " + zeroOID + "\n"
	resPushMain, err := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushMainStdin), GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || !resPushMain.Blocked {
		t.Fatalf("pre-push to refs/heads/main with STEWARDKIT_BASE_REF=release/next expected block, got (%+v, %v)", resPushMain, err)
	}
	if c := findHookCheck(t, resPushMain.Checks, "default_branch_push"); c.Status != checks.StatusFail {
		t.Errorf("default_branch_push with STEWARDKIT_BASE_REF=release/next = %+v, want FAIL", c)
	}

	// Create tag and remote-tracking ref aliases pointing at featSHA for C2/S1 bypass pinning.
	runTestGit(t, repo, "tag", "v-head", featSHA)
	runTestGit(t, repo, "update-ref", "refs/remotes/origin/feat/wave", featSHA)

	// 5. Self-referential branch refs (feat/wave, refs/heads/feat/wave, origin/feat/wave,
	// refs/remotes/origin/feat/wave) fail closed across pre-commit, pre-push, and commit-msg.
	msgFile := filepath.Join(repo, ".git", "COMMIT_EDITMSG")
	writeTestFile(t, msgFile, "fix: round 2 fix on rolling branch\n", 0o644)

	for _, selfRef := range []string{
		"feat/wave",
		"refs/heads/feat/wave",
		"origin/feat/wave",
		"refs/remotes/origin/feat/wave",
	} {
		envSelf := cloneEnv(map[string]string{"STEWARDKIT_BASE_REF": selfRef})
		if res, berr := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envSelf}); berr == nil {
			t.Errorf("pre-commit with self-referential STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", selfRef, res)
		}
		if res, berr := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushFeatStdin), GitHookOptions{HomeDir: home, Env: envSelf}); berr == nil {
			t.Errorf("pre-push with self-referential STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", selfRef, res)
		}
		envSelfFix := cloneEnv(map[string]string{
			"STEWARDKIT_REQUIRE_FIX_VERIFY": "1",
			"STEWARDKIT_BASE_REF":           selfRef,
		})
		if res, berr := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envSelfFix}); berr == nil {
			t.Errorf("commit-msg with self-referential STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", selfRef, res)
		}
	}

	// Cross-branch pre-push (checked out on feat/other, pushing refs/heads/feat/wave while
	// STEWARDKIT_BASE_REF targets feat/wave or origin/feat/wave) fails closed on BOTH sweep_receipt & check_bar.
	runTestGit(t, repo, "checkout", "-b", "feat/other", "release/next")
	for _, pushedSelfRef := range []string{"feat/wave", "origin/feat/wave"} {
		envCrossSelf := cloneEnv(map[string]string{"STEWARDKIT_BASE_REF": pushedSelfRef})
		resCross, cerr := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushFeatStdin), GitHookOptions{HomeDir: home, Env: envCrossSelf})
		if cerr != nil || !resCross.Blocked || resCross.OK {
			t.Fatalf("cross-branch pre-push with STEWARDKIT_BASE_REF=%q expected blocked result, got (%+v, %v)", pushedSelfRef, resCross, cerr)
		}
		if c := findHookCheck(t, resCross.Checks, "sweep_receipt"); c.Status != checks.StatusFail {
			t.Errorf("cross-branch self-ref (%s) sweep_receipt = %+v, want FAIL", pushedSelfRef, c)
		}
		if c := findHookCheck(t, resCross.Checks, "check_bar"); c.Status != checks.StatusFail {
			t.Errorf("cross-branch self-ref (%s) check_bar = %+v, want FAIL", pushedSelfRef, c)
		}
	}
	runTestGit(t, repo, "checkout", "feat/wave")

	// Case-insensitive self-referential match (e.g., macOS APFS / Windows NTFS).
	if !branchNamesEqual("FEAT/WAVE", "feat/wave", true) {
		t.Errorf("branchNamesEqual(FEAT/WAVE, feat/wave, true) = false, want true")
	}
	if !isSelfReferentialPrePushBase("FEAT/WAVE", "origin/FEAT/WAVE", prePushUpdate{
		LocalRef:  "refs/heads/feat/wave",
		RemoteRef: "refs/heads/feat/wave",
	}, true) {
		t.Errorf("isSelfReferentialPrePushBase case-insensitive match = false, want true")
	}
	if _, valErr := validateExplicitBaseBranch(ctx, repo, "feat/wave", true); valErr == nil {
		t.Errorf("validateExplicitBaseBranch(feat/wave, caseInsensitive=true) = nil, want error")
	}

	// 6. commit-msg with STEWARDKIT_REQUIRE_FIX_VERIFY=1 + STEWARDKIT_BASE_REF=release/next verifies fix-verify receipt.
	envFixRelease := cloneEnv(map[string]string{
		"STEWARDKIT_REQUIRE_FIX_VERIFY": "1",
		"STEWARDKIT_BASE_REF":           "release/next",
	})
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef: "release/next", Pass: sweepreceipt.PassFixVerify, AgentID: "triager-1",
		LoadedSkill: "triage", Findings: 0, SeverityTally: "0/0/0/0",
		PreCommit: true, HomeDir: home, Config: cfg, Env: envFixRelease,
	}); err != nil {
		t.Fatalf("StampPass fix-verify (release/next): %v", err)
	}
	resCommitMsg, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envFixRelease})
	if err != nil || resCommitMsg.Blocked || !resCommitMsg.OK {
		t.Fatalf("commit-msg with STEWARDKIT_BASE_REF=release/next expected pass, got (%+v, %v)", resCommitMsg, err)
	}
	if c := findHookCheck(t, resCommitMsg.Checks, "fix_verify_receipt"); c.Status != checks.StatusPass {
		t.Errorf("commit-msg fix_verify_receipt = %+v, want PASS", c)
	}

	// 7. Fail-closed rejections: HEAD/@ revspecs, raw full/short SHAs, tags, invalid refs, and nonexistent refs.
	for _, badRef := range []string{
		"HEAD",
		"@",
		"-bad",
		"HEAD~0",
		"HEAD^0",
		"@~0",
		"@{0}",
		"HEAD^{commit}",
		"refs/heads/feat/wave~0",
		featSHA,
		featSHA[:7],
		"refs/tags/v-head",
		"refs/heads/nonexistent",
	} {
		envBad := cloneEnv(map[string]string{"STEWARDKIT_BASE_REF": badRef})
		if res, berr := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envBad}); berr == nil {
			t.Errorf("pre-commit with STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", badRef, res)
		}
		if res, berr := RunGitHook(ctx, repo, "pre-push", nil, strings.NewReader(pushFeatStdin), GitHookOptions{HomeDir: home, Env: envBad}); berr == nil {
			t.Errorf("pre-push with STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", badRef, res)
		}
		envBadFix := cloneEnv(map[string]string{
			"STEWARDKIT_REQUIRE_FIX_VERIFY": "1",
			"STEWARDKIT_BASE_REF":           badRef,
		})
		if res, berr := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{HomeDir: home, Env: envBadFix}); berr == nil {
			t.Errorf("commit-msg with STEWARDKIT_BASE_REF=%q succeeded (%+v), want error", badRef, res)
		}
	}

	// 8. Brand-new branch directly at release/next (0 commits ahead, baseSHA == headSHA, distinct branch name)
	// MUST still pass pre-commit with STEWARDKIT_BASE_REF=release/next.
	runTestGit(t, repo, "checkout", "-b", "feat/fresh", "release/next")
	writeTestFile(t, filepath.Join(repo, "fresh.go"), "package main\nfunc fresh() {}\n", 0o644)
	runTestGit(t, repo, "add", "fresh.go")
	resFreshPre, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: envRelease})
	if err != nil || resFreshPre.Blocked || !resFreshPre.OK {
		t.Fatalf("brand-new branch at release/next (baseSHA == headSHA) pre-commit expected pass, got (%+v, %v)", resFreshPre, err)
	}
	runTestGit(t, repo, "reset", "--hard", "HEAD")
	runTestGit(t, repo, "checkout", "feat/wave")

	// 9. Explicit opts.BaseRef overrides STEWARDKIT_BASE_REF.
	envWrongBase := cloneEnv(map[string]string{"STEWARDKIT_BASE_REF": "main"})
	resExplicitOverride, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{
		BaseRef: "release/next",
		HomeDir: home,
		Env:     envWrongBase,
	})
	if err != nil || resExplicitOverride.Blocked || !resExplicitOverride.OK {
		t.Fatalf("opts.BaseRef=release/next overriding STEWARDKIT_BASE_REF=main expected pass, got (%+v, %v)", resExplicitOverride, err)
	}

	// 10. commit-msg fast path without STEWARDKIT_REQUIRE_FIX_VERIFY=1 still performs 0 git spawns
	// (succeeds with PATH="" even when STEWARDKIT_BASE_REF is set).
	envNoGitFast := cloneEnv(map[string]string{
		"PATH":                "",
		"STEWARDKIT_BASE_REF": "HEAD",
	})
	resFastZeroGit, err := RunGitHook(ctx, repo, "commit-msg", []string{msgFile}, nil, GitHookOptions{
		HomeDir: home,
		Env:     envNoGitFast,
	})
	if err != nil || resFastZeroGit.Blocked || !resFastZeroGit.OK {
		t.Fatalf("commit-msg fast path with PATH=\"\" expected pass (0 git spawns), got (%+v, %v)", resFastZeroGit, err)
	}

	// 11. Unborn HEAD (brand-new repo initial commit on default branch with staged docs/intent.md):
	// default_branch and protected_files PASS, while blocked_staged_globs remains enforced.
	t.Run("UnbornHeadInitialCommitAllowsDefaultBranchAndProtectedFiles", func(t *testing.T) {
		unbornRepo := t.TempDir()
		unbornHome := t.TempDir()
		unbornEnv := map[string]string{"HOME": unbornHome, "USERPROFILE": unbornHome}

		runTestGit(t, unbornRepo, "init", "-b", "main")
		runTestGit(t, unbornRepo, "config", "user.email", "test@example.com")
		runTestGit(t, unbornRepo, "config", "user.name", "Test User")
		writeTestFile(t, filepath.Join(unbornRepo, ".stewardkit.toml"), minimalProjectTOML, 0o644)
		writeTestFile(t, filepath.Join(unbornRepo, "docs", "intent.md"), "# Intent\nInitial repo intent.\n", 0o644)
		if _, err := installer.SyncRepo(ctx, unbornRepo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo(unbornRepo): %v", err)
		}
		runTestGit(t, unbornRepo, "add", ".stewardkit.toml", "docs/intent.md", "CLAUDE.md")

		resUnborn, err := RunGitHook(ctx, unbornRepo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: unbornHome,
			Env:     unbornEnv,
		})
		if err != nil || resUnborn.Blocked || !resUnborn.OK {
			t.Fatalf("unborn HEAD pre-commit expected pass, got (%+v, %v)", resUnborn, err)
		}
		if c := findHookCheck(t, resUnborn.Checks, "default_branch"); c.Status != checks.StatusPass || !strings.Contains(c.Detail, "unborn HEAD") {
			t.Errorf("unborn HEAD default_branch = %+v, want PASS (unborn HEAD)", c)
		}
		if c := findHookCheck(t, resUnborn.Checks, "protected_files"); c.Status != checks.StatusPass || !strings.Contains(c.Detail, "unborn HEAD") {
			t.Errorf("unborn HEAD protected_files = %+v, want PASS (unborn HEAD)", c)
		}

		// Staging a blocked file (.env) on unborn HEAD must STILL fail blocked_staged_globs.
		writeTestFile(t, filepath.Join(unbornRepo, ".env"), "SECRET=1\n", 0o600)
		runTestGit(t, unbornRepo, "add", "-f", ".env")
		resBlocked, err := RunGitHook(ctx, unbornRepo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: unbornHome,
			Env:     unbornEnv,
		})
		if err != nil || !resBlocked.Blocked || resBlocked.OK {
			t.Fatalf("unborn HEAD pre-commit with staged .env expected block, got (%+v, %v)", resBlocked, err)
		}
		if c := findHookCheck(t, resBlocked.Checks, "blocked_staged_globs"); c.Status != checks.StatusFail {
			t.Errorf("unborn HEAD blocked_staged_globs = %+v, want FAIL", c)
		}

		// (b) Existing repo with 1 commit + `git checkout --orphan bypass` + staged docs/intent.md:
		// MUST FAIL both protected_files and check_bar (never misclassified as initial repo commit!).
		orphanRepo, orphanHome, orphanEnv := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, orphanRepo, "checkout", "--orphan", "bypass")
		writeTestFile(t, filepath.Join(orphanRepo, "docs", "intent.md"), "# Tampered Intent\n", 0o644)
		runTestGit(t, orphanRepo, "add", "docs/intent.md")
		resOrphanProt, err := RunGitHook(ctx, orphanRepo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: orphanHome,
			Env:     orphanEnv,
		})
		if err != nil || !resOrphanProt.Blocked || resOrphanProt.OK {
			t.Fatalf("orphan branch in existing repo expected block, got (%+v, %v)", resOrphanProt, err)
		}
		if c := findHookCheck(t, resOrphanProt.Checks, "protected_files"); c.Status != checks.StatusFail {
			t.Errorf("orphan branch protected_files = %+v, want FAIL", c)
		}
		if c := findHookCheck(t, resOrphanProt.Checks, "check_bar"); c.Status != checks.StatusFail {
			t.Errorf("orphan branch check_bar = %+v, want FAIL", c)
		}

		// (c) Existing repo with 1 commit + `git branch -m main old && git checkout --orphan main`:
		// MUST FAIL default_branch (and check_bar).
		orphanMainRepo, orphanMainHome, orphanMainEnv := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, orphanMainRepo, "branch", "-m", "main", "old")
		runTestGit(t, orphanMainRepo, "checkout", "--orphan", "main")
		writeTestFile(t, filepath.Join(orphanMainRepo, "app.go"), "package main\nfunc x() {}\n", 0o644)
		runTestGit(t, orphanMainRepo, "add", "app.go")
		resOrphanMain, err := RunGitHook(ctx, orphanMainRepo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: orphanMainHome,
			Env:     orphanMainEnv,
		})
		if err != nil || !resOrphanMain.Blocked || resOrphanMain.OK {
			t.Fatalf("orphan main branch in existing repo expected block, got (%+v, %v)", resOrphanMain, err)
		}
		if c := findHookCheck(t, resOrphanMain.Checks, "default_branch"); c.Status != checks.StatusFail {
			t.Errorf("orphan main branch default_branch = %+v, want FAIL", c)
		}
		if c := findHookCheck(t, resOrphanMain.Checks, "check_bar"); c.Status != checks.StatusFail {
			t.Errorf("orphan main branch check_bar = %+v, want FAIL", c)
		}

		// (d) Canceled context fails closed immediately.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if resCancel, cerr := RunGitHook(canceledCtx, orphanRepo, "pre-commit", nil, nil, GitHookOptions{
			HomeDir: orphanHome,
			Env:     orphanEnv,
		}); cerr == nil {
			t.Errorf("canceled context RunGitHook expected error, got (%+v, nil)", resCancel)
		}
	})

	t.Run("PRE130B_SEC4_UTF8SubpathAndSecretScanAndSEC5CommitMsgSymlinkDotDot", func(t *testing.T) {
		// PRE130B-SEC-4a: toRepoRelativePaths handles UTF-8 case-fold byte-length shifts (K U+212A, İ U+0130)
		// without panicking or mis-slicing.
		kelvinSub := "\u212a" // 3 bytes, folds to 'k' (1 byte)
		gotKelvin := toRepoRelativePaths([]string{"k/docs/intent.md", "other/a.go"}, kelvinSub, true)
		if len(gotKelvin) != 1 || gotKelvin[0] != "docs/intent.md" {
			t.Errorf("toRepoRelativePaths(K, caseInsensitive=true) = %v, want [docs/intent.md]", gotKelvin)
		}
		gotKelvinRev := toRepoRelativePaths([]string{"\u212a/docs/intent.md"}, "k", true)
		if len(gotKelvinRev) != 1 || gotKelvinRev[0] != "docs/intent.md" {
			t.Errorf("toRepoRelativePaths(k vs K, caseInsensitive=true) = %v, want [docs/intent.md]", gotKelvinRev)
		}
		dottedISub := "\u0130" // 2 bytes, strings.ToLower produces 3 bytes ('i' + U+0307)
		gotDottedI := toRepoRelativePaths([]string{"\u0130/app.go", "i/app.go"}, dottedISub, true)
		if len(gotDottedI) != 1 || gotDottedI[0] != "app.go" {
			t.Errorf("toRepoRelativePaths(İ, caseInsensitive=true) = %v, want [app.go]", gotDottedI)
		}
		gotASCII := toRepoRelativePaths([]string{"Services/API/app.go", "services/api"}, "services/api", true)
		if len(gotASCII) != 1 || gotASCII[0] != "app.go" {
			t.Errorf("toRepoRelativePaths(Services/API, caseInsensitive=true) = %v, want [app.go]", gotASCII)
		}

		// PRE130B-SEC-4b & PRE130C-SEC-1 sibling: checkPreCommitSecretScan scans the entire staged diff
		// (normalizing in-subpath paths to repo-relative when matched, and still catching out-of-subpath
		// staged secrets in sibling monorepo directories so they are never committed silently).
		monoRepo, _, _ := initTestGitRepo(t, minimalProjectTOML)
		runTestGit(t, monoRepo, "checkout", "-b", "feat/sec4-ci-mono")
		runTestGit(t, monoRepo, "config", "core.ignorecase", "true")
		synthTok := "ghp_" + strings.Repeat("aB1cD2eF3gH4", 3)
		writeTestFile(t, filepath.Join(monoRepo, "SERVICES", "API", "secret.go"), "package api\nconst t = \""+synthTok+"\"\n", 0o644)
		runTestGit(t, monoRepo, "add", "SERVICES/API/secret.go")
		resCI := checkPreCommitSecretScan(ctx, monoRepo, "services/api", true)
		if resCI.Status != checks.StatusFail || !strings.Contains(resCI.Detail, "secret.go:2 (github_token)") {
			t.Errorf("checkPreCommitSecretScan(caseInsensitive=true) = %+v, want FAIL normalizing to secret.go:2 (github_token)", resCI)
		}
		resCS := checkPreCommitSecretScan(ctx, monoRepo, "services/api", false)
		if resCS.Status != checks.StatusFail || !strings.Contains(resCS.Detail, "SERVICES/API/secret.go:2 (github_token)") {
			t.Errorf("checkPreCommitSecretScan(caseInsensitive=false) = %+v, want FAIL keeping git-top path SERVICES/API/secret.go:2", resCS)
		}
		runTestGit(t, monoRepo, "reset", "HEAD", "--", "SERVICES/API/secret.go")
		writeTestFile(t, filepath.Join(monoRepo, "other-service", "leak.go"), "package other\nconst k = \""+synthTok+"\"\n", 0o644)
		runTestGit(t, monoRepo, "add", "other-service/leak.go")
		resSibling := checkPreCommitSecretScan(ctx, monoRepo, "services/api", true)
		if resSibling.Status != checks.StatusFail || !strings.Contains(resSibling.Detail, "other-service/leak.go:2 (github_token)") {
			t.Errorf("checkPreCommitSecretScan(out-of-subpath sibling) = %+v, want FAIL citing other-service/leak.go:2", resSibling)
		}

		// PRE130B-SEC-5: readCommitMsgFileSafe rejects symlink/../ collapse, trailing separators, dot leaves, and NUL bytes.
		msgRepo := t.TempDir()
		realMsgDir := filepath.Join(msgRepo, "realdir")
		if err := os.MkdirAll(realMsgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(msgRepo, "COMMIT_EDITMSG"), "feat: safe commit message\n", 0o644)
		gotMsg, err := readCommitMsgFileSafe(msgRepo, "COMMIT_EDITMSG")
		if err != nil || !strings.Contains(gotMsg, "safe commit message") {
			t.Fatalf("readCommitMsgFileSafe(valid) = (%q, %v), want valid message", gotMsg, err)
		}
		for _, bad := range []string{
			"COMMIT_EDITMSG/",
			`COMMIT_EDITMSG\`,
			"realdir/.",
			"realdir/..",
			"COMMIT_EDITMSG\x00extra",
		} {
			if _, err := readCommitMsgFileSafe(msgRepo, bad); err == nil {
				t.Errorf("readCommitMsgFileSafe(%q) succeeded, want error", bad)
			}
		}
		if runtime.GOOS != "windows" {
			outsideTarget := t.TempDir()
			writeTestFile(t, filepath.Join(outsideTarget, "COMMIT_EDITMSG"), "feat: escaped\n", 0o644)
			symDir := filepath.Join(msgRepo, "symlink_dir")
			if err := os.Symlink(outsideTarget, symDir); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
			if _, err := readCommitMsgFileSafe(msgRepo, "symlink_dir/../COMMIT_EDITMSG"); err == nil {
				t.Errorf("readCommitMsgFileSafe(symlink_dir/../COMMIT_EDITMSG) succeeded, want symlink-before-dotdot error")
			}
		}
	})
}

func TestPreCommitAutoFixVerifyReceiptProfiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	seedFindingsReceipt := func(t *testing.T, repo, home string, env map[string]string, cfg *config.Config, headSHA string) {
		t.Helper()
		treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil || zeroExit {
			t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
		}
		if _, err := sweepreceipt.RecordPendingReceipt(
			repo, "main", headSHA, treeHash, false,
			[]string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage},
			cfg, config.ResolveOptions{HomeDir: home, Env: env},
		); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef: "main", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1",
			LoadedSkill: "backend", ModelTier: "flagship", Effort: "high",
			Findings: 1, SeverityTally: "0/0/1/0", HomeDir: home, Config: cfg, Env: env,
		}); err != nil {
			t.Fatalf("StampPass code-review (findings=1): %v", err)
		}
	}

	for _, profile := range []string{"light", "standard", "strict"} {
		t.Run(profile, func(t *testing.T) {
			toml := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "`+profile+`"`, 1)
			repo, home, env := initTestGitRepo(t, toml)
			cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			runTestGit(t, repo, "checkout", "-b", "feat/auto-fv-"+profile, "main")
			writeTestFile(t, filepath.Join(repo, "app.go"), "package main\nfunc f() int { return 1 }\n", 0o644)
			runTestGit(t, repo, "add", "app.go")
			runTestGit(t, repo, "commit", "-m", "initial feature commit")
			headSHA := runTestGit(t, repo, "rev-parse", "HEAD")

			// R4-F9: before any receipt exists for HEAD, pre-commit skips fix_verify_receipt cleanly.
			writeTestFile(t, filepath.Join(repo, "app.go"), "package main\nfunc f() int { return 2 }\n", 0o644)
			runTestGit(t, repo, "add", "app.go")
			resNoRec, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
			if err != nil {
				t.Fatalf("RunGitHook(pre-commit without receipt): %v", err)
			}
			for _, c := range resNoRec.Checks {
				if c.Name == "fix_verify_receipt" {
					t.Errorf("expected no fix_verify_receipt when HEAD has no receipt, got %+v", c)
				}
			}

			seedFindingsReceipt(t, repo, home, env, cfg, headSHA)

			res, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
			if err != nil {
				t.Fatalf("RunGitHook(pre-commit): %v", err)
			}

			switch profile {
			case "light":
				for _, c := range res.Checks {
					if c.Name == "fix_verify_receipt" {
						t.Errorf("light profile should skip fix_verify_receipt, got %+v", c)
					}
				}
			case "standard":
				fv := findHookCheck(t, res.Checks, "fix_verify_receipt")
				if fv.Status != checks.StatusWarn {
					t.Errorf("standard default fix_verify_receipt = %+v, want WARN", fv)
				}
				if res.Blocked {
					t.Errorf("standard advisory WARN should not block pre-commit: %+v", res)
				}
				reqEnv := make(map[string]string, len(env)+1)
				for k, v := range env {
					reqEnv[k] = v
				}
				reqEnv["STEWARDKIT_REQUIRE_FIX_VERIFY"] = "1"
				resReq, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: reqEnv})
				if err != nil || !resReq.Blocked {
					t.Fatalf("standard + STEWARDKIT_REQUIRE_FIX_VERIFY=1 = (%+v, %v), want blocked", resReq, err)
				}
				if fvReq := findHookCheck(t, resReq.Checks, "fix_verify_receipt"); fvReq.Status != checks.StatusFail {
					t.Errorf("standard + STEWARDKIT_REQUIRE_FIX_VERIFY=1 fix_verify_receipt = %+v, want FAIL", fvReq)
				}
			case "strict":
				fv := findHookCheck(t, res.Checks, "fix_verify_receipt")
				if fv.Status != checks.StatusFail || !res.Blocked {
					t.Fatalf("strict auto fix_verify_receipt = (%+v, blocked=%v), want FAIL+blocked", fv, res.Blocked)
				}
				// Explicit owner skip override passes.
				skipEnv := make(map[string]string, len(env)+1)
				for k, v := range env {
					skipEnv[k] = v
				}
				skipEnv["STEWARDKIT_SKIP_FIX_VERIFY"] = "1"
				resSkip, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: skipEnv})
				if err != nil || resSkip.Blocked {
					t.Fatalf("strict + STEWARDKIT_SKIP_FIX_VERIFY=1 = (%+v, %v), want unblocked", resSkip, err)
				}
				// Stamping clean --pre-commit --pass fix-verify with distinct triager passes.
				fvSibs := 1
				if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
					BaseRef: "main", Pass: sweepreceipt.PassFixVerify, PreCommit: true,
					AgentID: "triager-2", LoadedSkill: "triage", ModelTier: "flagship", Effort: "high",
					Findings: 0, SeverityTally: "0/0/0/0", SiblingsChecked: &fvSibs, HomeDir: home, Config: cfg, Env: env,
				}); err != nil {
					t.Fatalf("StampPass fix-verify: %v", err)
				}
				resClean, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
				if err != nil || resClean.Blocked {
					t.Fatalf("strict after fix-verify stamp = (%+v, %v), want unblocked", resClean, err)
				}
				if fvPass := findHookCheck(t, resClean.Checks, "fix_verify_receipt"); fvPass.Status != checks.StatusPass {
					t.Errorf("strict after fix-verify stamp = %+v, want PASS", fvPass)
				}
			}
		})
	}
}

func TestRunGitHook_PreCommitFixVerifyFailClosedSEC1(t *testing.T) {
	ctx := context.Background()

	setupRepo := func(t *testing.T, profile string) (repo, home string, env map[string]string, cfg *config.Config, headSHA, treeHash, receiptPath string) {
		t.Helper()
		toml := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "`+profile+`"`, 1)
		repo, home, env = initTestGitRepo(t, toml)
		var err error
		cfg, err = config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		runTestGit(t, repo, "checkout", "-b", "feat/sec1-"+profile, "main")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package main\nfunc f() int { return 1 }\n", 0o644)
		runTestGit(t, repo, "add", "app.go")
		runTestGit(t, repo, "commit", "-m", "initial feature commit")
		headSHA = runTestGit(t, repo, "rev-parse", "HEAD")

		var zeroExit bool
		treeHash, zeroExit, err = sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil || zeroExit {
			t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroExit, err)
		}
		receiptPath, err = sweepreceipt.RecordPendingReceipt(
			repo, "main", headSHA, treeHash, false,
			[]string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage},
			cfg, config.ResolveOptions{HomeDir: home, Env: env},
		)
		if err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}

		// Stage a Round 2 edit so pre-commit evaluates fix_verify_receipt.
		writeTestFile(t, filepath.Join(repo, "app.go"), "package main\nfunc f() int { return 2 }\n", 0o644)
		runTestGit(t, repo, "add", "app.go")
		return repo, home, env, cfg, headSHA, treeHash, receiptPath
	}

	// Negative control: benign absent Round 1 receipt continues to skip fix_verify_receipt cleanly.
	t.Run("benign_absent_round1_receipt_skips_cleanly", func(t *testing.T) {
		repo, home, env, _, _, _, receiptPath := setupRepo(t, "strict")
		if err := os.Remove(receiptPath); err != nil {
			t.Fatalf("remove receipt: %v", err)
		}
		res, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("RunGitHook: %v", err)
		}
		for _, c := range res.Checks {
			if c.Name == "fix_verify_receipt" {
				t.Fatalf("expected no fix_verify_receipt when Round 1 receipt is absent, got %+v", c)
			}
		}
	})

	cases := []struct {
		name       string
		wantDetail string
		tamper     func(t *testing.T, receiptPath, treeHash string)
	}{
		{
			name:       "corrupt_json_receipt",
			wantDetail: "corrupt sweep receipt json",
			tamper: func(t *testing.T, receiptPath, _ string) {
				t.Helper()
				writeTestFile(t, receiptPath, "{corrupt json", 0o600)
			},
		},
		{
			name:       "wrong_schema_version",
			wantDetail: "schema_version 999",
			tamper: func(t *testing.T, receiptPath, treeHash string) {
				t.Helper()
				writeTestFile(t, receiptPath, `{"schema_version":999,"non_exempt_tree_hash":"`+treeHash+`","stamps":[]}`, 0o600)
			},
		},
		{
			name:       "mismatched_non_exempt_tree_hash",
			wantDetail: "tree hash mismatch",
			tamper: func(t *testing.T, receiptPath, _ string) {
				t.Helper()
				writeTestFile(t, receiptPath, `{"schema_version":`+strconv.Itoa(sweepreceipt.CurrentSchemaVersion)+`,"non_exempt_tree_hash":"0000000000000000000000000000000000000000000000000000000000000000","stamps":[]}`, 0o600)
			},
		},
		{
			name:       "oversize_receipt_over_256kib",
			wantDetail: "exceeds maximum allowed size",
			tamper: func(t *testing.T, receiptPath, treeHash string) {
				t.Helper()
				pad := strings.Repeat("a", 260*1024)
				writeTestFile(t, receiptPath, `{"schema_version":`+strconv.Itoa(sweepreceipt.CurrentSchemaVersion)+`,"non_exempt_tree_hash":"`+treeHash+`","base_ref":"`+pad+`","stamps":[]}`, 0o600)
			},
		},
		{
			name:       "symlinked_receipt_file",
			wantDetail: "symlink",
			tamper: func(t *testing.T, receiptPath, _ string) {
				t.Helper()
				target := filepath.Join(t.TempDir(), "outside.json")
				writeTestFile(t, target, `{"schema_version":`+strconv.Itoa(sweepreceipt.CurrentSchemaVersion)+`,"stamps":[]}`, 0o600)
				if err := os.Remove(receiptPath); err != nil {
					t.Fatalf("remove receipt: %v", err)
				}
				if err := os.Symlink(target, receiptPath); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			},
		},
		{
			name:       "corrupt_spawn_log_json",
			wantDetail: "corrupt observed spawn log json",
			tamper: func(t *testing.T, receiptPath, _ string) {
				t.Helper()
				spawnLogPath := filepath.Join(filepath.Dir(receiptPath), "spawn_log.json")
				writeTestFile(t, spawnLogPath, "{not valid json", 0o600)
			},
		},
		{
			name:       "tampered_negative_findings",
			wantDetail: "missing a --pre-commit fix-verify stamp",
			tamper: func(t *testing.T, receiptPath, treeHash string) {
				t.Helper()
				raw := `{"schema_version":` + strconv.Itoa(sweepreceipt.CurrentSchemaVersion) + `,"non_exempt_tree_hash":"` + treeHash + `","required_review_passes":["code-review"],"stamps":[{"pass":"code-review","agent_id":"rev-1","loaded_skill":"backend","findings":-1,"severity_tally":"0/0/0/0"}]}`
				writeTestFile(t, receiptPath, raw, 0o600)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. strict -> StatusFail + Blocked (and STEWARDKIT_SKIP_FIX_VERIFY=1 still honors owner skip).
			repo, home, env, _, _, treeHash, receiptPath := setupRepo(t, "strict")
			tc.tamper(t, receiptPath, treeHash)

			resStrict, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: env})
			if err != nil {
				t.Fatalf("strict RunGitHook: %v", err)
			}
			fvStrict := findHookCheck(t, resStrict.Checks, "fix_verify_receipt")
			if fvStrict.Status != checks.StatusFail || !resStrict.Blocked {
				t.Fatalf("strict %s: fix_verify_receipt = (%+v, blocked=%v), want FAIL+blocked", tc.name, fvStrict, resStrict.Blocked)
			}
			if !strings.Contains(strings.ToLower(fvStrict.Detail), tc.wantDetail) {
				t.Fatalf("strict %s: detail = %q, want substring %q", tc.name, fvStrict.Detail, tc.wantDetail)
			}

			skipEnv := make(map[string]string, len(env)+1)
			for k, v := range env {
				skipEnv[k] = v
			}
			skipEnv["STEWARDKIT_SKIP_FIX_VERIFY"] = "1"
			resSkip, err := RunGitHook(ctx, repo, "pre-commit", nil, nil, GitHookOptions{HomeDir: home, Env: skipEnv})
			if err != nil {
				t.Fatalf("strict skip RunGitHook: %v", err)
			}
			if fvSkip := findHookCheck(t, resSkip.Checks, "fix_verify_receipt"); fvSkip.Status != checks.StatusPass {
				t.Fatalf("strict %s + STEWARDKIT_SKIP_FIX_VERIFY=1: fix_verify_receipt = %+v, want PASS", tc.name, fvSkip)
			}

			// 2. standard -> StatusWarn + !Blocked; standard + STEWARDKIT_REQUIRE_FIX_VERIFY=1 -> StatusFail + Blocked.
			repoStd, homeStd, envStd, _, _, treeHashStd, receiptPathStd := setupRepo(t, "standard")
			tc.tamper(t, receiptPathStd, treeHashStd)

			resStd, err := RunGitHook(ctx, repoStd, "pre-commit", nil, nil, GitHookOptions{HomeDir: homeStd, Env: envStd})
			if err != nil {
				t.Fatalf("standard RunGitHook: %v", err)
			}
			fvStd := findHookCheck(t, resStd.Checks, "fix_verify_receipt")
			if fvStd.Status != checks.StatusWarn || resStd.Blocked {
				t.Fatalf("standard %s: fix_verify_receipt = (%+v, blocked=%v), want WARN+!blocked", tc.name, fvStd, resStd.Blocked)
			}
			if !strings.Contains(strings.ToLower(fvStd.Detail), tc.wantDetail) {
				t.Fatalf("standard %s: detail = %q, want substring %q", tc.name, fvStd.Detail, tc.wantDetail)
			}

			reqEnv := make(map[string]string, len(envStd)+1)
			for k, v := range envStd {
				reqEnv[k] = v
			}
			reqEnv["STEWARDKIT_REQUIRE_FIX_VERIFY"] = "1"
			resReq, err := RunGitHook(ctx, repoStd, "pre-commit", nil, nil, GitHookOptions{HomeDir: homeStd, Env: reqEnv})
			if err != nil {
				t.Fatalf("standard require RunGitHook: %v", err)
			}
			fvReq := findHookCheck(t, resReq.Checks, "fix_verify_receipt")
			if fvReq.Status != checks.StatusFail || !resReq.Blocked {
				t.Fatalf("standard+require %s: fix_verify_receipt = (%+v, blocked=%v), want FAIL+blocked", tc.name, fvReq, resReq.Blocked)
			}
			if !strings.Contains(strings.ToLower(fvReq.Detail), tc.wantDetail) {
				t.Fatalf("standard+require %s: detail = %q, want substring %q", tc.name, fvReq.Detail, tc.wantDetail)
			}
		})
	}
}
