package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func runCLIWithStdin(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := cli.NewApp(&stdout, &stderr)
	app.Stdin = strings.NewReader(stdin)
	code := app.Execute(args)
	return code, stdout.String(), stderr.String()
}

func makeHooksProjectTOML(profile, orchMode, pushPolicy string) string {
	return fmt.Sprintf(`[stewardkit]
schema_version = 1
profile = %q
orchestration_mode = %q
harnesses = ["claude"]

[stewardkit.git]
default_branch = "main"
delivery_mode = "pull-request"
push_policy = %q

[stewardkit.bar]
require_tests_doc_parity = false
no_test_figures_in_docs = true
protected_files = ["docs/intent.md"]
exempt_review_files = ["docs/findings.md", "docs/nits/**"]

[stewardkit.tests]
check_doc_readers = false

[stewardkit.hygiene]
min_free_disk_gb = 0.0
`, profile, orchMode, pushPolicy)
}

func initHooksCLIRepo(t *testing.T, tomlContent string) (repo, home string) {
	t.Helper()
	tmp := makeTempDirResolved(t)
	home = filepath.Join(tmp, "hooks-cli-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	repo = filepath.Join(tmp, "hooks-cli-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if tomlContent != "" {
		writeFixtureFile(t, repo, ".stewardkit.toml", tomlContent)
		code, out, errOut := runCLI(t, nil, "sync", repo, "--json")
		if code != 0 {
			t.Fatalf("sync fixture repo failed (code=%d): out=%s err=%s", code, out, errOut)
		}
	}
	writeFixtureFile(t, repo, "README.md", "# Demo Repo\n")
	writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
	writeFixtureFile(t, repo, "docs/tests.md", "# Tests\n")
	writeFixtureFile(t, repo, "src/app.go", "package main\n\nfunc main() {}\n")
	initGitFixture(t, repo, "main")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "initial commit")
	return repo, home
}

func gitHeadSHAFixture(t *testing.T, repo string) string {
	t.Helper()
	sha, err := gitutil.HeadSHA(context.Background(), repo)
	if err != nil {
		t.Fatalf("HeadSHA(%s): %v", repo, err)
	}
	return sha
}

func writeExcludedUserConfig(t *testing.T, home, excludedDir string) {
	t.Helper()
	code, out, errOut := runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--exclude-path", excludedDir,
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init failed (code=%d): out=%s err=%s", code, out, errOut)
	}
}

func TestHooksGitInstallStatusRunAndUninstallCLI(t *testing.T) {
	t.Parallel()

	t.Run("InstallStatusNoClobberForceAndUninstall", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("standard", "subagents", "on-delivery"))

		// 1. Initial status reports all 3 hooks missing (JSON & human).
		code, out, errOut := runCLI(t, nil, "hooks", "status", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks status --json failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var st0 hooks.HookStatusResult
		if err := json.Unmarshal([]byte(out), &st0); err != nil {
			t.Fatalf("hooks status invalid JSON: %v\n%s", err, out)
		}
		if !st0.OK || len(st0.Entries) != 3 {
			t.Fatalf("unexpected initial status: %+v", st0)
		}
		for _, entry := range st0.Entries {
			if entry.Status != hooks.HookStatusMissing {
				t.Errorf("hook %s status = %q, want %q", entry.Name, entry.Status, hooks.HookStatusMissing)
			}
		}

		// 2. Plant a custom commit-msg hook, install subset (pre-commit,pre-push) without force.
		customHookPath := filepath.Join(repo, ".git", "hooks", "commit-msg")
		if err := os.MkdirAll(filepath.Dir(customHookPath), 0o755); err != nil {
			t.Fatal(err)
		}
		const customScript = "#!/bin/sh\necho custom-user-hook\n"
		if err := os.WriteFile(customHookPath, []byte(customScript), 0o755); err != nil {
			t.Fatal(err)
		}

		code, out, errOut = runCLI(t, nil, "hooks", "install", "--repo", repo, "--hooks", "pre-commit,pre-push", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks install subset failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var instSub hooks.HookInstallResult
		if err := json.Unmarshal([]byte(out), &instSub); err != nil {
			t.Fatalf("hooks install subset invalid JSON: %v\n%s", err, out)
		}
		if !instSub.OK || len(instSub.Installed) != 2 {
			t.Fatalf("expected 2 installed hooks, got %+v", instSub)
		}

		// 3. Full install without --force refuses to clobber custom commit-msg hook.
		code, out, _ = runCLI(t, nil, "hooks", "install", repo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("expected hooks install without --force to fail with exit 1, got %d (out=%s)", code, out)
		}
		if !strings.Contains(out, `"ok": false`) || !strings.Contains(out, "--force") {
			t.Errorf("expected JSON error mentioning --force, got: %s", out)
		}

		// 4. Human status reflects installed + custom_existing.
		code, humanOut, errOut := runCLI(t, nil, "hooks", "status", repo, "--home", home)
		if code != 0 {
			t.Fatalf("hooks status human failed (code=%d): %s", code, errOut)
		}
		if !strings.Contains(humanOut, "pre-commit") || !strings.Contains(humanOut, "custom_existing") {
			t.Errorf("unexpected human status output:\n%s", humanOut)
		}

		// 5. Uninstall removes managed hooks while preserving custom commit-msg hook.
		code, out, errOut = runCLI(t, nil, "hooks", "uninstall", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks uninstall failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var uninst hooks.HookInstallResult
		if err := json.Unmarshal([]byte(out), &uninst); err != nil {
			t.Fatalf("hooks uninstall invalid JSON: %v\n%s", err, out)
		}
		if !uninst.OK || len(uninst.Uninstalled) != 2 || len(uninst.Skipped) != 1 || uninst.Skipped[0] != "commit-msg" {
			t.Fatalf("unexpected uninstall result: %+v", uninst)
		}
		rawCustom, err := os.ReadFile(customHookPath)
		if err != nil || string(rawCustom) != customScript {
			t.Fatalf("custom commit-msg hook was altered or deleted: err=%v content=%q", err, string(rawCustom))
		}

		// 6. Full install with --force overwrites custom hook cleanly (human output).
		code, humanInst, errOut := runCLI(t, nil, "hooks", "install", repo, "--force", "--home", home)
		if code != 0 {
			t.Fatalf("hooks install --force human failed (code=%d): out=%s err=%s", code, humanInst, errOut)
		}
		if !strings.Contains(humanInst, "hooks_install") || !strings.Contains(humanInst, "WARN") {
			t.Errorf("expected PASS + WARN in human --force install output:\n%s", humanInst)
		}
	})

	t.Run("RunPreCommitCommitMsgAndPrePushPolicies", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("standard", "subagents", "on-delivery"))
		runGitFixture(t, repo, "checkout", "-b", "feat/hooks-run-cli")
		writeFixtureFile(t, repo, "src/app.go", "package main\n\nfunc main() { println(\"ok\") }\n")
		runGitFixture(t, repo, "add", "src/app.go")

		// 1. Clean pre-commit passes (JSON + human).
		code, out, errOut := runCLI(t, nil, "hooks", "run", "pre-commit", "--repo", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("clean hooks run pre-commit failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var preOK hooks.HookRunResult
		if err := json.Unmarshal([]byte(out), &preOK); err != nil {
			t.Fatalf("hooks run pre-commit invalid JSON: %v\n%s", err, out)
		}
		if !preOK.OK || preOK.Blocked || preOK.Hook != "pre-commit" {
			t.Fatalf("unexpected clean pre-commit result: %+v", preOK)
		}

		// 2. Staging a blocked glob (.env) fails pre-commit with exit 1.
		writeFixtureFile(t, repo, ".env", "API_KEY=demo\n")
		runGitFixture(t, repo, "add", "-f", ".env")
		code, out, _ = runCLI(t, nil, "hooks", "run", "pre-commit", "--repo", repo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("blocked pre-commit expected exit 1, got %d (out=%s)", code, out)
		}
		var preBlocked hooks.HookRunResult
		if err := json.Unmarshal([]byte(out), &preBlocked); err != nil {
			t.Fatalf("blocked pre-commit invalid JSON: %v\n%s", err, out)
		}
		if preBlocked.OK || !preBlocked.Blocked {
			t.Fatalf("expected OK=false Blocked=true, got %+v", preBlocked)
		}
		runGitFixture(t, repo, "reset", "HEAD", "--", ".env")
		_ = os.Remove(filepath.Join(repo, ".env"))

		// 3. commit-msg passes clean message and blocks machine-specific user path.
		msgFile := filepath.Join(repo, ".git", "COMMIT_EDITMSG")
		if err := os.WriteFile(msgFile, []byte("feat: wire hooks CLI subcommands\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, errOut = runCLI(t, nil, "hooks", "run", "commit-msg", msgFile, "--repo", repo, "--home", home)
		if code != 0 {
			t.Fatalf("clean commit-msg failed (code=%d): %s", code, errOut)
		}
		leakedMsg := "chore: note from /" + "Users/alice/private/scratch.txt\n"
		if err := os.WriteFile(msgFile, []byte(leakedMsg), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runCLI(t, nil, "hooks", "run", "commit-msg", msgFile, "--repo", repo, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, `"blocked": true`) {
			t.Fatalf("expected commit-msg with machine path to exit 1 + blocked:true, got code=%d out=%s", code, out)
		}

		// Commit the feature change so pre-push can evaluate it.
		runGitFixture(t, repo, "commit", "-m", "feat: update app")
		headSHA := gitHeadSHAFixture(t, repo)
		zeroOID := strings.Repeat("0", 40)
		pushStdin := fmt.Sprintf("refs/heads/feat/hooks-run-cli %s refs/heads/feat/hooks-run-cli %s\n", headSHA, zeroOID)

		// 4. pre-push under on-delivery blocks un-swept feature push (Hard Ban #2).
		code, out, _ = runCLIWithStdin(t, pushStdin, "hooks", "run", "pre-push", "origin", "https://example.invalid/repo.git", "--repo", repo, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, `"blocked": true`) {
			t.Fatalf("expected un-swept on-delivery pre-push to block (exit 1), got code=%d out=%s", code, out)
		}

		// 4b. PRE130-SEC-1: `--` separator prevents flag-like remote names (--help, --home=...)
		// from hijacking Cobra flag parsing in `hooks run pre-push -- "$@"`!
		exclHome := t.TempDir()
		writeExcludedUserConfig(t, exclHome, repo)
		for _, remoteArg := range []string{"--help", "--home=" + exclHome} {
			// Un-swept push still blocked by sweep_receipt.
			code, out, _ = runCLIWithStdin(t, pushStdin, "hooks", "run", "pre-push", "--repo", repo, "--home", home, "--json", "--", remoteArg, "https://example.invalid/repo.git")
			if code != 1 || !strings.Contains(out, `"sweep_receipt"`) || !strings.Contains(out, `"blocked": true`) {
				t.Fatalf("pre-push with remote %q expected sweep_receipt block (exit 1), got code=%d out=%s", remoteArg, code, out)
			}
			// Default-branch push still blocked by default_branch_push.
			mainPush := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, zeroOID)
			code, out, _ = runCLIWithStdin(t, mainPush, "hooks", "run", "pre-push", "--repo", repo, "--home", home, "--json", "--", remoteArg, "https://example.invalid/repo.git")
			if code != 1 || !strings.Contains(out, `"default_branch_push"`) || !strings.Contains(out, `"blocked": true`) {
				t.Fatalf("pre-push default branch with remote %q expected default_branch_push block, got code=%d out=%s", remoteArg, code, out)
			}
			// Non-fast-forward force push still blocked by no_force_push (use base commit OID as remote).
			baseRes, baseErr := gitutil.RunGit(context.Background(), repo, "rev-parse", "main")
			if baseErr != nil || baseRes.ExitCode != 0 {
				t.Fatalf("rev-parse main failed: %v %s", baseErr, baseRes.Stderr)
			}
			baseSHA := strings.TrimSpace(baseRes.Stdout)
			forcePush := fmt.Sprintf("refs/heads/feat/hooks-run-cli %s refs/heads/feat/hooks-run-cli %s\n", baseSHA, headSHA)
			code, out, _ = runCLIWithStdin(t, forcePush, "hooks", "run", "pre-push", "--repo", repo, "--home", home, "--json", "--", remoteArg, "https://example.invalid/repo.git")
			if code != 1 || !strings.Contains(out, `"no_force_push"`) || !strings.Contains(out, `"blocked": true`) {
				t.Fatalf("pre-push force push with remote %q expected no_force_push block, got code=%d out=%s", remoteArg, code, out)
			}
		}

		// 5. After sweep-prep + stamping required passes, pre-push passes!
		code, spOut, spErr := runCLI(t, nil, "sweep-prep", repo, "--home", home, "--no-skills", "--json")
		if code != 0 {
			t.Fatalf("sweep-prep failed (code=%d): out=%s err=%s", code, spOut, spErr)
		}
		var spPayload struct {
			RequiredReviewPasses []string `json:"required_review_passes"`
		}
		if err := json.Unmarshal([]byte(spOut), &spPayload); err != nil {
			t.Fatalf("sweep-prep invalid JSON: %v", err)
		}
		for i, passName := range spPayload.RequiredReviewPasses {
			code, stOut, stErr := runCLI(t, nil,
				"sweep-stamp", "--repo", repo, "--home", home,
				"--pass", passName,
				"--agent-id", fmt.Sprintf("agent-%d-%s", i, passName),
				"--findings", "0",
				"--json",
			)
			if code != 0 {
				t.Fatalf("sweep-stamp %s failed (code=%d): out=%s err=%s", passName, code, stOut, stErr)
			}
		}
		code, out, errOut = runCLIWithStdin(t, pushStdin, "hooks", "run", "pre-push", "origin", "https://example.invalid/repo.git", "--repo", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("verified on-delivery pre-push failed (code=%d): out=%s err=%s", code, out, errOut)
		}

		// 6. Switch to push_policy = every-commit on a new un-swept commit: pre-push passes!
		writeFixtureFile(t, repo, ".stewardkit.toml", makeHooksProjectTOML("standard", "subagents", "every-commit"))
		runGitFixture(t, repo, "add", ".stewardkit.toml")
		runGitFixture(t, repo, "commit", "-m", "chore: switch push_policy to every-commit")
		newHead := gitHeadSHAFixture(t, repo)
		pushStdin2 := fmt.Sprintf("refs/heads/feat/hooks-run-cli %s refs/heads/feat/hooks-run-cli %s\n", newHead, headSHA)
		code, out, errOut = runCLIWithStdin(t, pushStdin2, "hooks", "run", "pre-push", "origin", "https://example.invalid/repo.git", "--repo", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("every-commit pre-push failed (code=%d): out=%s err=%s", code, out, errOut)
		}
	})

	t.Run("ModeExcludedBehavior", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, "")
		writeExcludedUserConfig(t, home, repo)

		// status and run are silent zero-footprint no-ops returning mode=excluded, ok=true.
		code, out, errOut := runCLI(t, nil, "hooks", "status", repo, "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"mode": "excluded"`) {
			t.Fatalf("excluded hooks status failed: code=%d out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runCLI(t, nil, "hooks", "run", "pre-commit", "--repo", repo, "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"mode": "excluded"`) {
			t.Fatalf("excluded hooks run failed: code=%d out=%s err=%s", code, out, errOut)
		}

		// install and uninstall fail closed under ModeExcluded without touching disk.
		code, out, _ = runCLI(t, nil, "hooks", "install", repo, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, `"ok": false`) {
			t.Fatalf("expected excluded hooks install to fail closed (exit 1), got code=%d out=%s", code, out)
		}
		code, out, _ = runCLI(t, nil, "hooks", "uninstall", repo, "--home", home, "--json")
		if code != 1 || !strings.Contains(out, `"ok": false`) {
			t.Fatalf("expected excluded hooks uninstall to fail closed (exit 1), got code=%d out=%s", code, out)
		}
	})
}

func TestHooksGuardCompactReminderHarnessAndAllowOnceCLI(t *testing.T) {
	t.Parallel()

	t.Run("GuardPreAndPostToolUseAllowOnceFreezeAndVerifyHead", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("strict", "subagents", "on-delivery"))
		runGitFixture(t, repo, "checkout", "-b", "feat/guard-cli-test")
		writeFixtureFile(t, repo, "src/app.go", "package main\n\nfunc main() { println(\"guard\") }\n")
		runGitFixture(t, repo, "add", "src/app.go")
		runGitFixture(t, repo, "commit", "-m", "feat: guard test change")
		headSHA := gitHeadSHAFixture(t, repo)

		// 1. PreToolUse Lead edit under subagents is denied with exit 2 and Claude hookSpecificOutput.
		leadEditPayload := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "src", "app.go"), repo)
		code, out, errOut := runCLIWithStdin(t, leadEditPayload, "hooks", "guard", "--event", "PreToolUse", "--home", home)
		if code != 2 {
			t.Fatalf("expected Lead edit under subagents to exit 2, got %d (out=%s err=%s)", code, out, errOut)
		}
		if !strings.Contains(errOut, "DENY") || !strings.Contains(errOut, "hard_ban_1_lead_edit") {
			t.Errorf("expected concise DENY summary on stderr, got: %q", errOut)
		}
		var denyDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(out), &denyDec); err != nil {
			t.Fatalf("guard deny invalid JSON: %v\n%s", err, out)
		}
		if denyDec.Decision != hooks.GuardDecisionDeny || denyDec.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("unexpected guard deny decision: %+v", denyDec)
		}
		if denyDec.HookSpecificOutput == nil || denyDec.HookSpecificOutput.PermissionDecision != hooks.GuardDecisionDeny {
			t.Fatalf("expected Claude hookSpecificOutput permissionDecision=deny, got %+v", denyDec.HookSpecificOutput)
		}

		// 2. Subagent edit (non-empty agent_type) is allowed with exit 0.
		subagentPayload := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Edit","agent_type":"backend","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "src", "app.go"), repo)
		code, out, errOut = runCLIWithStdin(t, subagentPayload, "hooks", "guard", "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected subagent edit to exit 0, got %d (out=%s err=%s)", code, out, errOut)
		}
		var allowDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(out), &allowDec); err != nil {
			t.Fatalf("guard allow invalid JSON: %v\n%s", err, out)
		}
		if !allowDec.OK || allowDec.Decision != hooks.GuardDecisionAllow {
			t.Fatalf("unexpected subagent allow decision: %+v", allowDec)
		}

		// 3. Grant single-use allow-once token -> first Lead edit passes (allow_once_consumed=true), second denies again.
		code, aoOut, aoErr := runCLI(t, nil,
			"hooks", "allow-once", repo,
			"--action", "lead-edit",
			"--reason", "owner-approved 1-line hotfix",
			"--ttl", "5m",
			"--home", home,
			"--json",
		)
		if code != 0 {
			t.Fatalf("hooks allow-once failed (code=%d): out=%s err=%s", code, aoOut, aoErr)
		}
		if !strings.Contains(aoOut, `"granted": true`) || !strings.Contains(aoOut, `"lead-edit"`) {
			t.Errorf("unexpected allow-once output: %s", aoOut)
		}

		code, out, errOut = runCLIWithStdin(t, leadEditPayload, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected allow-once Lead edit to exit 0, got %d (out=%s err=%s)", code, out, errOut)
		}
		var consumedDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(out), &consumedDec); err != nil {
			t.Fatalf("consumed guard invalid JSON: %v\n%s", err, out)
		}
		if !consumedDec.AllowOnceConsumed || consumedDec.Decision != hooks.GuardDecisionAllow {
			t.Fatalf("expected allow_once_consumed=true, got %+v", consumedDec)
		}

		// Second distinct Lead edit must deny again because token was single-use.
		leadEditPayload2 := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "src", "app2.go"), repo)
		code, out, _ = runCLIWithStdin(t, leadEditPayload2, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json")
		if code != 2 || !strings.Contains(out, `"hard_ban_1_lead_edit"`) {
			t.Fatalf("expected second Lead edit to deny with exit 2, got code=%d out=%s", code, out)
		}

		// 4. sweep-prep --freeze emits diff_sha256 + freeze_active=true, and guard blocks even subagents!
		code, spOut, spErr := runCLI(t, nil, "sweep-prep", repo, "--freeze", "--no-skills", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("sweep-prep --freeze failed (code=%d): out=%s err=%s", code, spOut, spErr)
		}
		var spPayload struct {
			OK                   bool     `json:"ok"`
			DiffSHA256           string   `json:"diff_sha256"`
			FreezeActive         bool     `json:"freeze_active"`
			RequiredReviewPasses []string `json:"required_review_passes"`
		}
		if err := json.Unmarshal([]byte(spOut), &spPayload); err != nil {
			t.Fatalf("sweep-prep --freeze invalid JSON: %v\n%s", err, spOut)
		}
		if !spPayload.OK || !spPayload.FreezeActive || len(spPayload.DiffSHA256) != 64 {
			t.Fatalf("expected OK=true, FreezeActive=true, 64-hex diff_sha256; got %+v", spPayload)
		}

		code, out, _ = runCLIWithStdin(t, subagentPayload, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json")
		if code != 2 || !strings.Contains(out, `"active_freeze"`) {
			t.Fatalf("expected active_freeze to block subagent edit (exit 2), got code=%d out=%s", code, out)
		}

		// 5. compact-reminder shows freeze_active=true while frozen, then false after --unfreeze.
		code, crOut, crErr := runCLI(t, nil, "hooks", "compact-reminder", repo, "--event", "PreCompact", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks compact-reminder --json failed (code=%d): out=%s err=%s", code, crOut, crErr)
		}
		var cr hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crOut), &cr); err != nil {
			t.Fatalf("compact-reminder invalid JSON: %v\n%s", err, crOut)
		}
		if !cr.OK || !cr.FreezeActive || cr.Event != hooks.GuardEventPreCompact || cr.AdditionalContext == "" || cr.ReminderMarkdown == "" {
			t.Fatalf("unexpected compact-reminder payload: %+v", cr)
		}

		// Human compact-reminder prints ReminderMarkdown.
		code, crHuman, crHumanErr := runCLI(t, nil, "hooks", "compact-reminder", repo, "--event", "SessionStart", "--home", home)
		if code != 0 || !strings.Contains(crHuman, "StewardKit Workflow Reminder (SessionStart)") {
			t.Fatalf("human compact-reminder failed: code=%d out=%s err=%s", code, crHuman, crHumanErr)
		}

		// R4-F4: explicit --format claude --harness claude (without --json) emits valid Claude JSON with hookSpecificOutput.additionalContext.
		for _, ev := range []string{"PreCompact", "SessionStart"} {
			t.Run("format_claude_json_"+ev, func(t *testing.T) {
				code, out, errOut := runCLI(t, nil, "hooks", "compact-reminder", repo, "--event", ev, "--format", "claude", "--harness", "claude", "--home", home)
				if code != 0 {
					t.Fatalf("compact-reminder --event %s --format claude failed (%d): out=%s err=%s", ev, code, out, errOut)
				}
				var wire map[string]any
				if err := json.Unmarshal([]byte(out), &wire); err != nil {
					t.Fatalf("compact-reminder --event %s --format claude emitted non-JSON: %v\n%s", ev, err, out)
				}
				hso, ok := wire["hookSpecificOutput"].(map[string]any)
				if !ok {
					t.Fatalf("compact-reminder --event %s --format claude missing hookSpecificOutput: %+v", ev, wire)
				}
				ac, _ := hso["additionalContext"].(string)
				if !strings.Contains(ac, "StewardKit Workflow Reminder ("+ev+")") {
					t.Fatalf("compact-reminder --event %s --format claude unexpected additionalContext: %q", ev, ac)
				}
			})
		}

		// UX: hooks allow-once --help includes model-inherit, human output shows INFO repo, and non-git target shows WARN repo_target.
		t.Run("allow_once_help_repo_info_and_non_git_warn", func(t *testing.T) {
			code, helpOut, helpErr := runCLI(t, nil, "hooks", "allow-once", "--help")
			if code != 0 || !strings.Contains(helpOut, "model-inherit") {
				t.Fatalf("hooks allow-once --help missing model-inherit (code=%d): out=%s err=%s", code, helpOut, helpErr)
			}
			code, repoOut, repoErr := runCLI(t, nil, "hooks", "allow-once", "--repo", repo, "--action", "model-inherit", "--reason", "owner approved", "--home", home)
			if code != 0 {
				t.Fatalf("hooks allow-once on git repo failed (code=%d): out=%s err=%s", code, repoOut, repoErr)
			}
			if !strings.Contains(repoOut, "INFO") || !strings.Contains(repoOut, "repo") || !strings.Contains(repoOut, repo) {
				t.Errorf("expected INFO repo line with target path in human output:\n%s", repoOut)
			}
			if strings.Contains(repoOut, "repo_target") {
				t.Errorf("did not expect WARN repo_target on git/project repo:\n%s", repoOut)
			}
			nonGitDir := t.TempDir()
			code, ngOut, ngErr := runCLI(t, nil, "hooks", "allow-once", "--repo", nonGitDir, "--action", "all", "--reason", "non-git check", "--home", home)
			if code != 0 {
				t.Fatalf("hooks allow-once on non-git dir failed (code=%d): out=%s err=%s", code, ngOut, ngErr)
			}
			if !strings.Contains(ngOut, "WARN") || !strings.Contains(ngOut, "repo_target") || !strings.Contains(ngOut, "--repo <path>") {
				t.Errorf("expected WARN repo_target on non-git dir:\n%s", ngOut)
			}
		})

		// 6. sweep-prep --unfreeze releases freeze so subagent edits are allowed again.
		code, ufOut, ufErr := runCLI(t, nil, "sweep-prep", repo, "--unfreeze", "--home", home, "--json")
		if code != 0 || !strings.Contains(ufOut, `"active": false`) {
			t.Fatalf("sweep-prep --unfreeze failed: code=%d out=%s err=%s", code, ufOut, ufErr)
		}
		code, _, errOut = runCLIWithStdin(t, subagentPayload, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected subagent edit to succeed after --unfreeze, got code=%d err=%s", code, errOut)
		}

		// 7. Stamp required passes and verify via sweep-verify --head <sha>.
		for i, passName := range spPayload.RequiredReviewPasses {
			args := []string{
				"sweep-stamp", "--repo", repo, "--home", home,
				"--pass", passName,
				"--agent-id", fmt.Sprintf("agent-%d-%s", i, passName),
				"--loaded-skill", "tailored-" + passName,
				"--model-tier", "flagship",
				"--effort", "high",
				"--findings", "0",
				"--json",
			}
			if passName == "security-audit" || passName == "performance-audit" {
				args = append(args, "--severity-tally", "0/0/0/0")
			}
			code, stOut, stErr := runCLI(t, nil, args...)
			if code != 0 {
				t.Fatalf("sweep-stamp %s failed (code=%d): out=%s err=%s", passName, code, stOut, stErr)
			}
		}
		code, svOut, svErr := runCLI(t, nil, "sweep-verify", "--repo", repo, "--head", headSHA, "--home", home, "--json")
		if code != 0 || !strings.Contains(svOut, `"ok": true`) {
			t.Fatalf("sweep-verify --head failed: code=%d out=%s err=%s", code, svOut, svErr)
		}

		// 8. PostToolUse advisory check on docs/tests.md with test figures emits additionalContext with exit 0.
		writeFixtureFile(t, repo, "docs/tests.md", "# Tests\n\n### app_test.go\n- `TestCalc` — asserts total equals $125.50 for 42 records.\n")
		postPayload := fmt.Sprintf(`{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "docs", "tests.md"), repo)
		code, postOut, postErr := runCLIWithStdin(t, postPayload, "hooks", "guard", repo, "--event", "PostToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("PostToolUse guard failed (code=%d): out=%s err=%s", code, postOut, postErr)
		}
		var postDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(postOut), &postDec); err != nil {
			t.Fatalf("PostToolUse invalid JSON: %v\n%s", err, postOut)
		}
		if !postDec.OK || !strings.Contains(postDec.AdditionalContext, "no_test_figures_in_docs") {
			t.Errorf("expected PostToolUse additionalContext warning for test figure, got %+v", postDec)
		}
	})

	t.Run("HarnessInstallAndCheckRepoAndUserScopes", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("standard", "auto", "on-delivery"))

		// Preserve custom settings in .claude/settings.json.
		writeFixtureFile(t, repo, ".claude/settings.json", `{"theme":"dark","customFlag":true}`+"\n")

		// Check before install -> exit 1 (drifted).
		code, out, _ := runCLI(t, nil, "hooks", "harness", "check", repo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("expected hooks harness check before install to exit 1, got %d (out=%s)", code, out)
		}
		var preCheck hooks.HarnessHookResult
		if err := json.Unmarshal([]byte(out), &preCheck); err != nil {
			t.Fatalf("harness check invalid JSON: %v\n%s", err, out)
		}
		if preCheck.OK || preCheck.Action != hooks.HarnessActionDrifted || len(preCheck.Issues) == 0 {
			t.Fatalf("unexpected pre-install harness check: %+v", preCheck)
		}

		// Install into repo .claude/settings.json (JSON).
		code, out, errOut := runCLI(t, nil, "hooks", "harness", "install", repo, "--harness", "claude", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("hooks harness install failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var instRes hooks.HarnessHookResult
		if err := json.Unmarshal([]byte(out), &instRes); err != nil {
			t.Fatalf("harness install invalid JSON: %v\n%s", err, out)
		}
		if !instRes.OK || instRes.Action != hooks.HarnessActionInstalled || len(instRes.Events) != 4 {
			t.Fatalf("unexpected harness install result: %+v", instRes)
		}

		// Verify existing custom keys were preserved verbatim.
		rawSettings, err := os.ReadFile(filepath.Join(repo, ".claude", "settings.json"))
		if err != nil {
			t.Fatalf("read .claude/settings.json: %v", err)
		}
		if !strings.Contains(string(rawSettings), `"theme": "dark"`) || !strings.Contains(string(rawSettings), `"customFlag": true`) {
			t.Errorf("existing Claude settings keys were not preserved:\n%s", string(rawSettings))
		}

		// Check after install -> exit 0 (up_to_date), both JSON and human.
		code, out, errOut = runCLI(t, nil, "hooks", "harness", "check", repo, "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"action": "up_to_date"`) {
			t.Fatalf("expected harness check up_to_date exit 0, got code=%d out=%s err=%s", code, out, errOut)
		}
		code, humanOut, errOut := runCLI(t, nil, "hooks", "harness", "check", repo, "--home", home)
		if code != 0 || !strings.Contains(humanOut, "PASS") || !strings.Contains(humanOut, "up_to_date") {
			t.Fatalf("human harness check failed: code=%d out=%s err=%s", code, humanOut, errOut)
		}

		// User-level install and check writes strictly into isolated --home/.claude/settings.json.
		code, out, errOut = runCLI(t, nil, "hooks", "harness", "install", repo, "--user", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("user-level harness install failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runCLI(t, nil, "hooks", "harness", "check", repo, "--user", "--home", home, "--json")
		if code != 0 || !strings.Contains(out, `"action": "up_to_date"`) {
			t.Fatalf("user-level harness check failed: code=%d out=%s err=%s", code, out, errOut)
		}
		if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); err != nil {
			t.Fatalf("expected user-level settings at %s: %v", filepath.Join(home, ".claude", "settings.json"), err)
		}
	})

	t.Run("CompactReminderPipedStdinCwdAndHookSpecificOutput", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("strict", "subagents", "on-delivery"))
		sub := filepath.Join(repo, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}

		// Piped stdin provides cwd (<repo>/sub) and hook_event_name (SessionStart)
		// without any [repo], --repo, or --event flags.
		stdinPayload := fmt.Sprintf(`{"cwd":%q,"hook_event_name":"SessionStart"}`, sub)
		code, out, errOut := runCLIWithStdin(t, stdinPayload, "hooks", "compact-reminder", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("compact-reminder piped stdin failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var cr hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(out), &cr); err != nil {
			t.Fatalf("compact-reminder piped stdin invalid JSON: %v\n%s", err, out)
		}
		if !cr.OK || cr.Mode != config.ModeProject || cr.Profile != "strict" || cr.OrchestrationMode != "subagents" {
			t.Fatalf("expected resolved Project Mode repo policy from stdin cwd, got %+v", cr)
		}
		if cr.Event != hooks.GuardEventSessionStart {
			t.Fatalf("expected event %q from stdin hook_event_name, got %q", hooks.GuardEventSessionStart, cr.Event)
		}
		if cr.HookSpecificOutput == nil ||
			cr.HookSpecificOutput.HookEventName != hooks.GuardEventSessionStart ||
			cr.HookSpecificOutput.AdditionalContext == "" ||
			cr.HookSpecificOutput.AdditionalContext != cr.AdditionalContext ||
			!strings.Contains(cr.HookSpecificOutput.AdditionalContext, "StewardKit Workflow Reminder (SessionStart)") {
			t.Fatalf("expected Claude hookSpecificOutput for SessionStart, got %+v", cr.HookSpecificOutput)
		}

		// Explicit --event flag must take precedence over stdin hook_event_name.
		code, out, errOut = runCLIWithStdin(t, stdinPayload, "hooks", "compact-reminder", "--event", "PreCompact", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("compact-reminder explicit --event override failed (code=%d): out=%s err=%s", code, out, errOut)
		}
		var crOverride hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(out), &crOverride); err != nil {
			t.Fatalf("compact-reminder override invalid JSON: %v\n%s", err, out)
		}
		if crOverride.Event != hooks.GuardEventPreCompact ||
			crOverride.HookSpecificOutput == nil ||
			crOverride.HookSpecificOutput.HookEventName != hooks.GuardEventPreCompact {
			t.Fatalf("expected explicit --event PreCompact to override stdin hook_event_name, got %+v", crOverride)
		}
	})

	t.Run("GuardGlobalModeSubdirActiveFreeze", func(t *testing.T) {
		t.Parallel()
		globalRepo, home := initHooksCLIRepo(t, "")
		runGitFixture(t, globalRepo, "checkout", "-b", "feat/global-freeze-subdir")
		sub := filepath.Join(globalRepo, "sub")
		writeFixtureFile(t, globalRepo, "sub/note.go", "package sub\n")
		runGitFixture(t, globalRepo, "add", "sub/note.go")
		runGitFixture(t, globalRepo, "commit", "-m", "feat: add sub dir")

		// Acquire freeze lock on the Global Mode repository root.
		code, spOut, spErr := runCLI(t, nil, "sweep-prep", globalRepo, "--freeze", "--no-skills", "--home", home, "--json")
		if code != 0 || !strings.Contains(spOut, `"freeze_active": true`) {
			t.Fatalf("sweep-prep --freeze on Global Mode repo failed (code=%d): out=%s err=%s", code, spOut, spErr)
		}

		// Guard invoked from <globalRepo>/sub without [repo]/--repo must walk up to
		// the enclosing .git root, detect active_freeze.json, and deny both relative
		// writes inside sub and writes targeting the parent repo directory.
		cases := []struct {
			name     string
			filePath string
		}{
			{name: "relative_in_subdir", filePath: "note.go"},
			{name: "parent_repo_file", filePath: filepath.Join(globalRepo, "src", "app.go")},
		}
		for _, tc := range cases {
			payload := fmt.Sprintf(
				`{"hook_event_name":"PreToolUse","tool_name":"Write","agent_type":"backend","tool_input":{"file_path":%q},"cwd":%q}`,
				tc.filePath,
				sub,
			)
			code, out, errOut := runCLIWithStdin(t, payload, "hooks", "guard", "--event", "PreToolUse", "--home", home, "--json")
			if code != 2 {
				t.Fatalf("%s: expected active_freeze deny (exit 2) from Global Mode subdir, got code=%d out=%s err=%s", tc.name, code, out, errOut)
			}
			var dec hooks.GuardDecision
			if err := json.Unmarshal([]byte(out), &dec); err != nil {
				t.Fatalf("%s: invalid guard JSON: %v\n%s", tc.name, err, out)
			}
			if dec.Decision != hooks.GuardDecisionDeny || dec.Rule != "active_freeze" || dec.Mode != config.ModeGlobal {
				t.Fatalf("%s: expected Global Mode active_freeze deny, got %+v", tc.name, dec)
			}
		}

		// compact-reminder piped from Global Mode subdir must also resolve the .git root
		// and report freeze_active=true.
		crStdin := fmt.Sprintf(`{"cwd":%q,"hook_event_name":"SessionStart"}`, sub)
		code, crOut, crErr := runCLIWithStdin(t, crStdin, "hooks", "compact-reminder", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("Global Mode subdir compact-reminder failed (code=%d): out=%s err=%s", code, crOut, crErr)
		}
		var cr hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crOut), &cr); err != nil {
			t.Fatalf("Global Mode subdir compact-reminder invalid JSON: %v\n%s", err, crOut)
		}
		if !cr.OK || cr.Mode != config.ModeGlobal || !cr.FreezeActive || cr.Event != hooks.GuardEventSessionStart || cr.HookSpecificOutput == nil {
			t.Fatalf("expected Global Mode frozen SessionStart reminder, got %+v", cr)
		}
	})

	t.Run("GlobalModeSubdirCompactReminderExplicitAndAllowOnceParity", func(t *testing.T) {
		t.Parallel()
		globalRepo, home := initHooksCLIRepo(t, "")
		runGitFixture(t, globalRepo, "checkout", "-b", "feat/global-subdir-parity")
		sub := filepath.Join(globalRepo, "sub")
		writeFixtureFile(t, globalRepo, "sub/note.go", "package sub\n")
		runGitFixture(t, globalRepo, "add", "sub/note.go")
		runGitFixture(t, globalRepo, "commit", "-m", "feat: add subdir for global parity")

		// Configure user-level orchestration_mode = "subagents" for Global Mode.
		code, ucOut, ucErr := runCLI(t, nil,
			"user-config", "init",
			"--home", home,
			"--orchestration-mode", "subagents",
			"--json",
		)
		if code != 0 {
			t.Fatalf("user-config init failed (code=%d): out=%s err=%s", code, ucOut, ucErr)
		}

		// 1. Freeze at <globalRepo>, then verify non-piped explicit `hooks compact-reminder <globalRepo>/sub --json`
		// reports freeze_active=true (matching piped stdin).
		code, spOut, spErr := runCLI(t, nil, "sweep-prep", globalRepo, "--freeze", "--no-skills", "--home", home, "--json")
		if code != 0 || !strings.Contains(spOut, `"freeze_active": true`) {
			t.Fatalf("sweep-prep --freeze on Global Mode repo failed (code=%d): out=%s err=%s", code, spOut, spErr)
		}

		code, crOut, crErr := runCLI(t, nil, "hooks", "compact-reminder", sub, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("explicit subdir compact-reminder failed (code=%d): out=%s err=%s", code, crOut, crErr)
		}
		var cr hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crOut), &cr); err != nil {
			t.Fatalf("explicit subdir compact-reminder invalid JSON: %v\n%s", err, crOut)
		}
		if !cr.OK || cr.Mode != config.ModeGlobal || !cr.FreezeActive {
			t.Fatalf("expected Global Mode freeze_active=true from explicit subdir compact-reminder, got %+v", cr)
		}

		// Also verify explicit --repo <globalRepo>/sub matches positional <globalRepo>/sub.
		code, crFlagOut, crFlagErr := runCLI(t, nil, "hooks", "compact-reminder", "--repo", sub, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("--repo subdir compact-reminder failed (code=%d): out=%s err=%s", code, crFlagOut, crFlagErr)
		}
		var crFlag hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crFlagOut), &crFlag); err != nil {
			t.Fatalf("--repo subdir compact-reminder invalid JSON: %v\n%s", err, crFlagOut)
		}
		if !crFlag.OK || crFlag.Mode != config.ModeGlobal || !crFlag.FreezeActive {
			t.Fatalf("expected Global Mode freeze_active=true from --repo subdir compact-reminder, got %+v", crFlag)
		}

		// Release freeze before testing allow-once consumption for Lead edits.
		code, ufOut, ufErr := runCLI(t, nil, "sweep-prep", globalRepo, "--unfreeze", "--home", home, "--json")
		if code != 0 || !strings.Contains(ufOut, `"active": false`) {
			t.Fatalf("sweep-prep --unfreeze failed (code=%d): out=%s err=%s", code, ufOut, ufErr)
		}

		// 2. Before allow-once, Lead edit from cwd=<globalRepo>/sub is denied under subagents.
		leadEditPayload := fmt.Sprintf(
			`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`,
			filepath.Join(sub, "note.go"),
			sub,
		)
		code, denyOut, denyErr := runCLIWithStdin(t, leadEditPayload, "hooks", "guard", "--event", "PreToolUse", "--home", home, "--json")
		if code != 2 || !strings.Contains(denyOut, `"hard_ban_1_lead_edit"`) {
			t.Fatalf("expected initial Global Mode Lead edit to deny (exit 2), got code=%d out=%s err=%s", code, denyOut, denyErr)
		}

		// Grant allow-once from <globalRepo>/sub; it must write allow_once.json into <globalRepo>'s
		// external store bucket so hooks guard invoked with cwd=<globalRepo>/sub consumes it.
		code, aoOut, aoErr := runCLI(t, nil,
			"hooks", "allow-once", sub,
			"--action", "lead-edit",
			"--reason", "approved",
			"--home", home,
			"--json",
		)
		if code != 0 || !strings.Contains(aoOut, `"granted": true`) {
			t.Fatalf("hooks allow-once from Global Mode subdir failed (code=%d): out=%s err=%s", code, aoOut, aoErr)
		}

		code, allowOut, allowErr := runCLIWithStdin(t, leadEditPayload, "hooks", "guard", "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("expected hooks guard with cwd=<globalRepo>/sub to consume allow-once token (exit 0), got code=%d out=%s err=%s", code, allowOut, allowErr)
		}
		var allowDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(allowOut), &allowDec); err != nil {
			t.Fatalf("guard allow-once invalid JSON: %v\n%s", err, allowOut)
		}
		if !allowDec.OK || allowDec.Decision != hooks.GuardDecisionAllow || !allowDec.AllowOnceConsumed || allowDec.Mode != config.ModeGlobal {
			t.Fatalf("expected Global Mode allow_once_consumed=true, got %+v", allowDec)
		}

		// Second distinct Lead edit denies again because the token was single-use, and explicit guard [repo]=sub agrees.
		leadEditPayload2 := fmt.Sprintf(
			`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`,
			filepath.Join(sub, "app2.go"),
			sub,
		)
		code, denyAgainOut, _ := runCLIWithStdin(t, leadEditPayload2, "hooks", "guard", sub, "--event", "PreToolUse", "--home", home, "--json")
		if code != 2 || !strings.Contains(denyAgainOut, `"hard_ban_1_lead_edit"`) {
			t.Fatalf("expected second Lead edit after single-use consumption to deny (exit 2), got code=%d out=%s", code, denyAgainOut)
		}

		// Zero-footprint invariant: .stewardkit.toml must not exist in Global Mode repo.
		if _, err := os.Stat(filepath.Join(globalRepo, ".stewardkit.toml")); !os.IsNotExist(err) {
			t.Errorf("Global Mode subdir workflow unexpectedly created .stewardkit.toml")
		}
	})

	t.Run("GlobalModeExcludedSubdirAndExplicitSubdirRelativeProtectedTarget", func(t *testing.T) {
		t.Parallel()

		// 1. projectless.exclude_paths = ["<globalRepo>/excluded_sub"] inside a Global Mode git repo.
		globalRepo, home := initHooksCLIRepo(t, "")
		runGitFixture(t, globalRepo, "checkout", "-b", "feat/global-excluded-sub")
		sub := filepath.Join(globalRepo, "sub")
		excludedSub := filepath.Join(globalRepo, "excluded_sub")
		writeFixtureFile(t, globalRepo, "sub/note.go", "package sub\n")
		writeFixtureFile(t, globalRepo, "excluded_sub/ignored.go", "package excluded\n")
		runGitFixture(t, globalRepo, "add", "sub/note.go", "excluded_sub/ignored.go")
		runGitFixture(t, globalRepo, "commit", "-m", "feat: add sub and excluded_sub")

		// Exclude only <globalRepo>/excluded_sub (with subagents enabled for non-excluded dirs).
		code, ucOut, ucErr := runCLI(t, nil,
			"user-config", "init",
			"--home", home,
			"--orchestration-mode", "subagents",
			"--exclude-path", excludedSub,
			"--json",
		)
		if code != 0 {
			t.Fatalf("user-config init failed (code=%d): out=%s err=%s", code, ucOut, ucErr)
		}

		// Acquire an active freeze on <globalRepo> so any premature .git walk from excluded_sub
		// would falsely trigger active_freeze deny / freeze_active=true.
		code, spOut, spErr := runCLI(t, nil, "sweep-prep", globalRepo, "--freeze", "--no-skills", "--home", home, "--json")
		if code != 0 || !strings.Contains(spOut, `"freeze_active": true`) {
			t.Fatalf("sweep-prep --freeze on Global Mode repo failed (code=%d): out=%s err=%s", code, spOut, spErr)
		}

		// 1a. hooks guard --event PreToolUse with piped cwd=<globalRepo>/excluded_sub -> exit 0, mode="excluded" (NOT denied).
		exclPipedPayload := fmt.Sprintf(
			`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`,
			filepath.Join(excludedSub, "ignored.go"),
			excludedSub,
		)
		code, gPipedOut, gPipedErr := runCLIWithStdin(t, exclPipedPayload, "hooks", "guard", "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("excluded_sub piped hooks guard expected exit 0, got code=%d out=%s err=%s", code, gPipedOut, gPipedErr)
		}
		var gPipedDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(gPipedOut), &gPipedDec); err != nil {
			t.Fatalf("excluded_sub piped guard invalid JSON: %v\n%s", err, gPipedOut)
		}
		if !gPipedDec.OK || gPipedDec.Mode != config.ModeExcluded || gPipedDec.Decision != hooks.GuardDecisionAllow {
			t.Fatalf("expected excluded_sub piped guard to allow with mode=excluded, got %+v", gPipedDec)
		}

		// 1b. hooks guard <globalRepo>/excluded_sub --event PreToolUse (explicit positional repo) -> exit 0, mode="excluded".
		exclNoCwdPayload := `{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"ignored.go"}}`
		code, gExpOut, gExpErr := runCLIWithStdin(t, exclNoCwdPayload, "hooks", "guard", excludedSub, "--event", "PreToolUse", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("excluded_sub explicit hooks guard expected exit 0, got code=%d out=%s err=%s", code, gExpOut, gExpErr)
		}
		var gExpDec hooks.GuardDecision
		if err := json.Unmarshal([]byte(gExpOut), &gExpDec); err != nil {
			t.Fatalf("excluded_sub explicit guard invalid JSON: %v\n%s", err, gExpOut)
		}
		if !gExpDec.OK || gExpDec.Mode != config.ModeExcluded || gExpDec.Decision != hooks.GuardDecisionAllow {
			t.Fatalf("expected excluded_sub explicit guard to allow with mode=excluded, got %+v", gExpDec)
		}

		// 1c. hooks compact-reminder (piped cwd AND explicit positional arg) -> mode="excluded", freeze_active=false.
		crPipedStdin := fmt.Sprintf(`{"cwd":%q,"hook_event_name":"SessionStart"}`, excludedSub)
		code, crPipedOut, crPipedErr := runCLIWithStdin(t, crPipedStdin, "hooks", "compact-reminder", "--home", home, "--json")
		if code != 0 {
			t.Fatalf("excluded_sub piped compact-reminder failed (code=%d): out=%s err=%s", code, crPipedOut, crPipedErr)
		}
		var crPiped hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crPipedOut), &crPiped); err != nil {
			t.Fatalf("excluded_sub piped compact-reminder invalid JSON: %v\n%s", err, crPipedOut)
		}
		if !crPiped.OK || crPiped.Mode != config.ModeExcluded || crPiped.FreezeActive {
			t.Fatalf("expected excluded_sub piped compact-reminder mode=excluded freeze_active=false, got %+v", crPiped)
		}

		code, crExpOut, crExpErr := runCLI(t, nil, "hooks", "compact-reminder", excludedSub, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("excluded_sub explicit compact-reminder failed (code=%d): out=%s err=%s", code, crExpOut, crExpErr)
		}
		var crExp hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crExpOut), &crExp); err != nil {
			t.Fatalf("excluded_sub explicit compact-reminder invalid JSON: %v\n%s", err, crExpOut)
		}
		if !crExp.OK || crExp.Mode != config.ModeExcluded || crExp.FreezeActive {
			t.Fatalf("expected excluded_sub explicit compact-reminder mode=excluded freeze_active=false, got %+v", crExp)
		}

		// 1d. hooks allow-once <globalRepo>/excluded_sub fails closed on ModeExcluded and MUST NOT write <globalRepo>'s allow_once.json.
		code, aoExclOut, _ := runCLI(t, nil,
			"hooks", "allow-once", excludedSub,
			"--action", "lead-edit",
			"--reason", "test",
			"--home", home,
			"--json",
		)
		if code != 1 || !strings.Contains(aoExclOut, `"ok": false`) {
			t.Fatalf("expected excluded_sub hooks allow-once to fail closed (exit 1), got code=%d out=%s", code, aoExclOut)
		}
		extDir, err := config.ExternalStateDir(globalRepo, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ExternalStateDir(globalRepo): %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(extDir, "sweeps", "allow_once.json")); !os.IsNotExist(statErr) {
			t.Fatalf("excluded_sub allow-once unexpectedly created <globalRepo>/allow_once.json (statErr=%v)", statErr)
		}

		// 1e. sweep-prep --unfreeze <globalRepo>/sub (non-excluded Global subdir) releases <globalRepo>'s active freeze cleanly.
		code, ufOut, ufErr := runCLI(t, nil, "sweep-prep", "--unfreeze", sub, "--home", home, "--json")
		if code != 0 || !strings.Contains(ufOut, `"active": false`) || !strings.Contains(ufOut, `"action": "released"`) {
			t.Fatalf("sweep-prep --unfreeze <globalRepo>/sub failed: code=%d out=%s err=%s", code, ufOut, ufErr)
		}

		// Confirm <globalRepo> is now unfrozen via compact-reminder.
		code, crAfterOut, crAfterErr := runCLI(t, nil, "hooks", "compact-reminder", globalRepo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("post-unfreeze compact-reminder failed (code=%d): out=%s err=%s", code, crAfterOut, crAfterErr)
		}
		var crAfter hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crAfterOut), &crAfter); err != nil {
			t.Fatalf("post-unfreeze compact-reminder invalid JSON: %v\n%s", err, crAfterOut)
		}
		if crAfter.FreezeActive {
			t.Fatalf("expected <globalRepo> freeze_active=false after subdir --unfreeze, got %+v", crAfter)
		}

		// 2. Explicit `hooks guard <projRepo>/sub --event PreToolUse` with no `cwd` in stdin
		// resolves relative "secret.txt" against <projRepo>/sub/secret.txt (matching protected_files = ["sub/secret.txt"]).
		projTOML := strings.Replace(
			makeHooksProjectTOML("strict", "single-agent", "on-delivery"),
			`protected_files = ["docs/intent.md"]`,
			`protected_files = ["sub/secret.txt"]`,
			1,
		)
		projRepo, projHome := initHooksCLIRepo(t, projTOML)
		projSub := filepath.Join(projRepo, "sub")
		writeFixtureFile(t, projRepo, "sub/secret.txt", "classified\n")
		writeFixtureFile(t, projRepo, "secret.txt", "not protected at root\n")

		relEditPayload := `{"tool_name":"Edit","tool_input":{"file_path":"secret.txt"}}`
		code, subDenyOut, subDenyErr := runCLIWithStdin(t, relEditPayload, "hooks", "guard", projSub, "--event", "PreToolUse", "--home", projHome, "--json")
		if code != 2 {
			t.Fatalf("expected explicit <projRepo>/sub guard to deny relative secret.txt as sub/secret.txt (exit 2), got code=%d out=%s err=%s", code, subDenyOut, subDenyErr)
		}
		var subDeny hooks.GuardDecision
		if err := json.Unmarshal([]byte(subDenyOut), &subDeny); err != nil {
			t.Fatalf("explicit <projRepo>/sub guard invalid JSON: %v\n%s", err, subDenyOut)
		}
		if subDeny.Decision != hooks.GuardDecisionDeny || subDeny.Rule != "protected_files" {
			t.Fatalf("expected protected_files deny for sub/secret.txt, got %+v", subDeny)
		}

		// Sanity check: invoking at <projRepo> root with the same relative "secret.txt" resolves to root secret.txt (allowed).
		code, rootAllowOut, rootAllowErr := runCLIWithStdin(t, relEditPayload, "hooks", "guard", projRepo, "--event", "PreToolUse", "--home", projHome, "--json")
		if code != 0 {
			t.Fatalf("expected <projRepo> root guard to allow root secret.txt (exit 0), got code=%d out=%s err=%s", code, rootAllowOut, rootAllowErr)
		}
	})
}

func TestHooksConfigMatrixAndOrchestrationModeContract(t *testing.T) {
	t.Parallel()

	t.Run("OrchestrationModesAndProfiles", func(t *testing.T) {
		t.Parallel()
		type matrixCase struct {
			name             string
			profile          string
			orchMode         string
			assumeSubagents  bool
			wantLeadEditCode int
		}
		cases := []matrixCase{
			{"light_subagents", "light", "subagents", false, 2},
			{"standard_subagents", "standard", "subagents", false, 2},
			{"strict_subagents", "strict", "subagents", false, 2},
			{"standard_auto_no_flag", "standard", "auto", false, 0},
			{"standard_auto_assume_subagents", "standard", "auto", true, 2},
			{"light_single_agent", "light", "single-agent", true, 0},
			{"strict_single_agent", "strict", "single-agent", true, 0},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				repo, home := initHooksCLIRepo(t, makeHooksProjectTOML(tc.profile, tc.orchMode, "on-delivery"))

				// 1. Lead edit respects orchestration_mode & --assume-subagents across all profiles.
				editStdin := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "src", "app.go"), repo)
				args := []string{"hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json"}
				if tc.assumeSubagents {
					args = append(args, "--assume-subagents")
				}
				code, out, errOut := runCLIWithStdin(t, editStdin, args...)
				if code != tc.wantLeadEditCode {
					t.Fatalf("%s: guard exit = %d, want %d (out=%s err=%s)", tc.name, code, tc.wantLeadEditCode, out, errOut)
				}

				// 2. Force-push is ALWAYS denied across every profile and orchestration_mode.
				forceStdin := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin feat/x"},"cwd":%q}`, repo)
				code, out, _ = runCLIWithStdin(t, forceStdin, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json")
				if code != 2 || !strings.Contains(out, `"force_push"`) {
					t.Fatalf("%s: expected force-push denied (exit 2), got code=%d out=%s", tc.name, code, out)
				}

				// 3. compact-reminder echoes exact effective profile and orchestration_mode.
				code, crOut, crErr := runCLI(t, nil, "hooks", "compact-reminder", repo, "--home", home, "--json")
				if code != 0 {
					t.Fatalf("%s: compact-reminder failed (code=%d): out=%s err=%s", tc.name, code, crOut, crErr)
				}
				var cr hooks.CompactReminderResult
				if err := json.Unmarshal([]byte(crOut), &cr); err != nil {
					t.Fatalf("%s: compact-reminder invalid JSON: %v", tc.name, err)
				}
				if cr.Profile != tc.profile || cr.OrchestrationMode != tc.orchMode {
					t.Errorf("%s: compact-reminder got profile=%q orch=%q, want %q / %q", tc.name, cr.Profile, cr.OrchestrationMode, tc.profile, tc.orchMode)
				}
			})
		}
	})

	t.Run("LocalOverridesAndGlobalAndExcludedModes", func(t *testing.T) {
		t.Parallel()

		// 1. .stewardkit.local.toml overrides orchestration_mode (subagents -> single-agent)
		// and git.push_policy (on-delivery -> every-commit).
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("strict", "subagents", "on-delivery"))
		runGitFixture(t, repo, "checkout", "-b", "feat/local-override")
		writeFixtureFile(t, repo, "src/app.go", "package main\n\nfunc main() { println(\"local\") }\n")
		runGitFixture(t, repo, "add", "src/app.go")
		runGitFixture(t, repo, "commit", "-m", "feat: local override test")
		headSHA := gitHeadSHAFixture(t, repo)

		editStdin := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":%q},"cwd":%q}`, filepath.Join(repo, "src", "app.go"), repo)
		pushStdin := fmt.Sprintf("refs/heads/feat/local-override %s refs/heads/feat/local-override %s\n", headSHA, strings.Repeat("0", 40))

		// Before local override: Lead edit denied (exit 2) and un-swept pre-push blocked (exit 1).
		if code, out, _ := runCLIWithStdin(t, editStdin, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json"); code != 2 {
			t.Fatalf("expected Lead edit denied before local override, got code=%d out=%s", code, out)
		}
		if code, out, _ := runCLIWithStdin(t, pushStdin, "hooks", "run", "pre-push", "origin", "https://example.invalid/repo.git", "--repo", repo, "--home", home, "--json"); code != 1 {
			t.Fatalf("expected un-swept pre-push blocked before local override, got code=%d out=%s", code, out)
		}

		// Write gitignored .stewardkit.local.toml overriding the allowlisted keys.
		writeFixtureFile(t, repo, ".stewardkit.local.toml", "[stewardkit]\norchestration_mode = \"single-agent\"\n\n[stewardkit.git]\npush_policy = \"every-commit\"\n")

		// After local override: Lead edit allowed (exit 0), pre-push allowed (exit 0), compact-reminder reflects overrides.
		if code, out, errOut := runCLIWithStdin(t, editStdin, "hooks", "guard", repo, "--event", "PreToolUse", "--home", home, "--json"); code != 0 {
			t.Fatalf("expected Lead edit allowed after local single-agent override, got code=%d out=%s err=%s", code, out, errOut)
		}
		if code, out, errOut := runCLIWithStdin(t, pushStdin, "hooks", "run", "pre-push", "origin", "https://example.invalid/repo.git", "--repo", repo, "--home", home, "--json"); code != 0 {
			t.Fatalf("expected pre-push allowed after local every-commit override, got code=%d out=%s err=%s", code, out, errOut)
		}
		code, crOut, crErr := runCLI(t, nil, "hooks", "compact-reminder", repo, "--home", home, "--json")
		if code != 0 {
			t.Fatalf("compact-reminder after local override failed: code=%d out=%s err=%s", code, crOut, crErr)
		}
		var crLocal hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crOut), &crLocal); err != nil {
			t.Fatalf("compact-reminder local invalid JSON: %v", err)
		}
		if crLocal.OrchestrationMode != "single-agent" || crLocal.PushPolicy != "every-commit" {
			t.Errorf("expected local overrides reflected in compact-reminder, got orch=%q push_policy=%q", crLocal.OrchestrationMode, crLocal.PushPolicy)
		}

		// 2. ModeGlobal (no .stewardkit.toml): zero-footprint guard + compact-reminder.
		globalRepo, globalHome := initHooksCLIRepo(t, "")
		code, crGlobalOut, crGlobalErr := runCLI(t, nil, "hooks", "compact-reminder", globalRepo, "--home", globalHome, "--json")
		if code != 0 {
			t.Fatalf("ModeGlobal compact-reminder failed: code=%d out=%s err=%s", code, crGlobalOut, crGlobalErr)
		}
		var crGlobal hooks.CompactReminderResult
		if err := json.Unmarshal([]byte(crGlobalOut), &crGlobal); err != nil {
			t.Fatalf("ModeGlobal compact-reminder invalid JSON: %v", err)
		}
		if crGlobal.Mode != config.ModeGlobal {
			t.Errorf("expected ModeGlobal, got %q", crGlobal.Mode)
		}
		// Ensure zero-footprint: .stewardkit.toml was NOT created in ModeGlobal.
		if _, err := os.Stat(filepath.Join(globalRepo, ".stewardkit.toml")); !os.IsNotExist(err) {
			t.Errorf("ModeGlobal created .stewardkit.toml unexpectedly")
		}

		// 3. ModeExcluded: guard allows silently, compact-reminder returns empty reminder, harness check returns excluded, allow-once fails closed.
		exclRepo, exclHome := initHooksCLIRepo(t, "")
		writeExcludedUserConfig(t, exclHome, exclRepo)

		forceStdin := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin feat/x"},"cwd":%q}`, exclRepo)
		code, gExclOut, gExclErr := runCLIWithStdin(t, forceStdin, "hooks", "guard", exclRepo, "--event", "PreToolUse", "--home", exclHome, "--json")
		if code != 0 || !strings.Contains(gExclOut, `"mode": "excluded"`) {
			t.Fatalf("ModeExcluded guard failed: code=%d out=%s err=%s", code, gExclOut, gExclErr)
		}
		code, crExclOut, crExclErr := runCLI(t, nil, "hooks", "compact-reminder", exclRepo, "--home", exclHome, "--json")
		if code != 0 || !strings.Contains(crExclOut, `"mode": "excluded"`) {
			t.Fatalf("ModeExcluded compact-reminder failed: code=%d out=%s err=%s", code, crExclOut, crExclErr)
		}
		code, hcExclOut, hcExclErr := runCLI(t, nil, "hooks", "harness", "check", exclRepo, "--home", exclHome, "--json")
		if code != 0 || !strings.Contains(hcExclOut, `"action": "excluded"`) {
			t.Fatalf("ModeExcluded harness check failed: code=%d out=%s err=%s", code, hcExclOut, hcExclErr)
		}
		code, aoExclOut, _ := runCLI(t, nil, "hooks", "allow-once", exclRepo, "--reason", "excluded test", "--home", exclHome, "--json")
		if code != 1 || !strings.Contains(aoExclOut, `"ok": false`) {
			t.Fatalf("ModeExcluded allow-once should fail closed (exit 1), got code=%d out=%s", code, aoExclOut)
		}
	})

	t.Run("AntigravityProtojsonWireFormatAndExitZero", func(t *testing.T) {
		t.Parallel()
		repo, home := initHooksCLIRepo(t, makeHooksProjectTOML("strict", "subagents", "on-delivery"))
		writeFixtureFile(t, repo, ".stewardkit/specialists/backend/SKILL.md", makeCLITailoredSkillDoc("backend", "1.0.0", strings.Repeat("a", 64), strings.Repeat("b", 64), "2026-01-01T00:00:00Z"))

		// 1. PreToolUse deny in Antigravity format MUST exit 0 with strict {"decision":"deny","reason":"..."} and empty stderr.
		unboundJSON := fmt.Sprintf(
			`{"hookEventName":"PreToolUse","workspacePaths":[%q],"toolCall":{"name":"invoke_subagent","args":{"TypeName":"research","Prompt":"Inspect files."}}}`,
			repo,
		)
		code, out, errOut := runCLIWithStdin(t, unboundJSON, "hooks", "guard", "--event", "PreToolUse", "--format", "antigravity", "--home", home)
		if code != 0 || errOut != "" {
			t.Fatalf("Antigravity guard deny expected exit 0 & empty stderr, got code=%d out=%q err=%q", code, out, errOut)
		}
		var denyWire map[string]any
		if err := json.Unmarshal([]byte(out), &denyWire); err != nil {
			t.Fatalf("Antigravity guard deny invalid JSON: %v\n%s", err, out)
		}
		if denyWire["decision"] != "deny" || len(denyWire) != 2 {
			t.Fatalf("Antigravity guard deny expected strictly {decision,reason}, got %v", denyWire)
		}

		// 2. PreToolUse allow in Antigravity format exits 0 with {}.
		boundJSON := fmt.Sprintf(
			`{"hookEventName":"PreToolUse","workspacePaths":[%q],"toolCall":{"name":"invoke_subagent","args":{"TypeName":"research","Model":"pro","Prompt":"Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: backend."}}}`,
			repo,
		)
		code, out, errOut = runCLIWithStdin(t, boundJSON, "hooks", "guard", "--event", "PreToolUse", "--format", "antigravity", "--home", home)
		if code != 0 || strings.TrimSpace(out) != "{}" || errOut != "" {
			t.Fatalf("Antigravity guard allow expected exit 0 & {}, got code=%d out=%q err=%q", code, out, errOut)
		}

		// 3. compact-reminder --event SessionStart --format antigravity exits 0 with strict injectSteps protojson.
		sessionJSON := fmt.Sprintf(`{"hookEventName":"SessionStart","workspacePaths":[%q]}`, repo)
		code, out, errOut = runCLIWithStdin(t, sessionJSON, "hooks", "compact-reminder", "--event", "SessionStart", "--format", "antigravity", "--home", home)
		if code != 0 || errOut != "" {
			t.Fatalf("Antigravity compact-reminder failed: code=%d out=%q err=%q", code, out, errOut)
		}
		var ssWire map[string]any
		if err := json.Unmarshal([]byte(out), &ssWire); err != nil {
			t.Fatalf("Antigravity compact-reminder invalid JSON: %v\n%s", err, out)
		}
		if len(ssWire) != 1 || ssWire["injectSteps"] == nil {
			t.Fatalf("Antigravity compact-reminder expected strictly {injectSteps:[...]}, got %v", ssWire)
		}

		// 4. Invalid --format value fails with exit 1.
		code, badFmtOut, _ := runCLI(t, nil, "hooks", "guard", repo, "--format", "bogus", "--home", home, "--json")
		if code != 1 || !strings.Contains(badFmtOut, `"ok": false`) {
			t.Fatalf("invalid --format expected exit 1 JSON error, got code=%d out=%q", code, badFmtOut)
		}

		// 5. hooks harness install|check --harness antigravity via CLI.
		code, instOut, instErr := runCLI(t, nil, "hooks", "harness", "install", repo, "--harness", "antigravity", "--home", home, "--json")
		if code != 0 || !strings.Contains(instOut, `"action": "installed"`) {
			t.Fatalf("hooks harness install --harness antigravity failed: code=%d out=%s err=%s", code, instOut, instErr)
		}
		code, chkOut, chkErr := runCLI(t, nil, "hooks", "harness", "check", repo, "--harness", "antigravity", "--home", home, "--json")
		if code != 0 || !strings.Contains(chkOut, `"action": "up_to_date"`) {
			t.Fatalf("hooks harness check --harness antigravity failed: code=%d out=%s err=%s", code, chkOut, chkErr)
		}
		// 6. compact-reminder forwards stdin session_id/agent_type & format to C2 latch (Stop-capable lead only).
		t.Run("compact_reminder_stdin_session_and_agent_type_forwarding", func(t *testing.T) {
			c2Repo, c2Home := initHooksCLIRepo(t, makeHooksProjectTOML("strict", "subagents", "on-delivery"))
			// Subagent SessionStart on Stop-capable harness must NOT arm latch.
			subStdin := fmt.Sprintf(`{"hook_event_name":"SessionStart","session_id":"cli-sess-1","agent_type":"code-review","cwd":%q}`, c2Repo)
			if c, o, e := runCLIWithStdin(t, subStdin, "hooks", "compact-reminder", "--format", "cursor", "--home", c2Home); c != 0 {
				t.Fatalf("cursor subagent compact-reminder failed (%d): out=%s err=%s", c, o, e)
			}
			if _, active, err := sweepreceipt.ReadCoordinatorAckPending(c2Repo, config.ModeProject, time.Now().UTC(), config.ResolveOptions{HomeDir: c2Home}); err != nil || active {
				t.Fatalf("subagent CLI compact-reminder must not arm latch, got active=%v err=%v", active, err)
			}
			// Lead SessionStart on Stop-capable harness arms latch with forwarded session_id.
			leadStdin := fmt.Sprintf(`{"hook_event_name":"SessionStart","session_id":"cli-sess-1","cwd":%q}`, c2Repo)
			if c, o, e := runCLIWithStdin(t, leadStdin, "hooks", "compact-reminder", "--format", "cursor", "--home", c2Home); c != 0 {
				t.Fatalf("cursor lead compact-reminder failed (%d): out=%s err=%s", c, o, e)
			}
			pending, active, err := sweepreceipt.ReadCoordinatorAckPending(c2Repo, config.ModeProject, time.Now().UTC(), config.ResolveOptions{HomeDir: c2Home})
			if err != nil || !active || pending == nil || pending.SessionID != "cli-sess-1" {
				t.Fatalf("expected active latch with SessionID=cli-sess-1, got pending=%+v active=%v err=%v", pending, active, err)
			}
		})
	})
}
