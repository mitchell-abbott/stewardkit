package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func initWorkflowProjectRepo(t *testing.T, deliveryMode, mergeStrategy, pushPolicy string, withOrigin bool) (repo, home, bareOrigin string) {
	t.Helper()
	ctx := context.Background()
	repo = t.TempDir()
	home = t.TempDir()

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatalf("DefaultConfigForProfile: %v", err)
	}
	cfg.Harnesses = []string{"claude"}
	cfg.Bar.RequireTestsDocParity = false
	cfg.Bar.RealCasesOnly = false
	cfg.Bar.SecurityAudit = false
	cfg.Bar.SecurityAuditMode = "off"
	cfg.Bar.PerformanceAudit = false
	cfg.Bar.PerformanceAuditMode = "off"
	cfg.Simplify.AutoSweep = false
	cfg.Simplify.DedupPrescreen = false
	cfg.Git.DeliveryMode = deliveryMode
	cfg.Git.MergeStrategy = mergeStrategy
	cfg.Git.PushPolicy = pushPolicy

	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nWorkflow test repo.\n")
	writeTestFile(t, filepath.Join(repo, "docs", "how-it-works.md"), "# How It Works\n\nTest.\n")
	writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\n## Current Branch\n\n| Branch | Status |\n|---|---|\n\n## Active Findings\n\n| ID | Triage | Bar | Status | Summary |\n|---|---|---|---|---|\n")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"hello\" }\n")
	if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
		t.Fatalf("SyncRepo: %v", err)
	}
	initGitTestRepo(t, repo, "main")

	if withOrigin {
		bareOrigin = t.TempDir()
		runGitTest(t, bareOrigin, "init", "--bare")
		runGitTest(t, repo, "remote", "add", "origin", bareOrigin)
		runGitTest(t, repo, "push", "-u", "origin", "main")
	}
	return repo, home, bareOrigin
}

func findWorkflowCheck(t *testing.T, list []checks.CheckResult, name string) checks.CheckResult {
	t.Helper()
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, list)
	return checks.CheckResult{}
}

func stampCompleteSweepForBranch(t *testing.T, repo, home, branch, baseRef string) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if _, err := findings.CompleteBranch(ctx, repo, findings.CompleteOptions{
		Branch:  String(branch),
		Summary: "Sweep clean.",
		HomeDir: home,
	}); err != nil {
		t.Fatalf("findings.CompleteBranch: %v", err)
	}
	runGitTest(t, repo, "add", "docs/findings.md")
	runGitTest(t, repo, "commit", "-m", "docs: complete findings for "+branch)

	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")
	treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, baseRef, headSHA, cfg)
	if err != nil || zeroExit {
		t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zeroExit, err)
	}
	required := []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}
	if _, err := sweepreceipt.RecordPendingReceipt(repo, baseRef, headSHA, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}
	for _, pass := range required {
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			BaseRef:       baseRef,
			Pass:          pass,
			AgentID:       "reviewer-" + pass,
			LoadedSkill:   "stewardkit-tailored-backend",
			Findings:      0,
			SeverityTally: "0/0/0/0",
			HomeDir:       home,
			Config:        cfg,
		}); err != nil {
			t.Fatalf("StampPass(%s): %v", pass, err)
		}
	}
}

func TestClassifyStatusRollupDeduplicatesLatestRun(t *testing.T) {
	t.Parallel()

	t.Run("cancelled_superseded_by_newer_success_both_orders", func(t *testing.T) {
		t.Parallel()
		olderCancelled := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "go-test",
			"status":       "COMPLETED",
			"conclusion":   "CANCELLED",
			"startedAt":    "2026-12-20T01:00:00Z",
			"completedAt":  "2026-12-20T01:00:30Z",
		}
		newerSuccess := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "go-test",
			"status":       "COMPLETED",
			"conclusion":   "SUCCESS",
			"startedAt":    "2026-12-20T01:01:00Z",
			"completedAt":  "2026-12-20T01:02:00Z",
		}

		for _, tc := range []struct {
			name   string
			rollup []any
		}{
			{"older_first", []any{olderCancelled, newerSuccess}},
			{"newer_first", []any{newerSuccess, olderCancelled}},
		} {
			passed, pending, failing := classifyStatusRollup(tc.rollup)
			if len(passed) != 1 || passed[0] != "go-test" || len(pending) != 0 || len(failing) != 0 {
				t.Errorf("%s: got passed=%v pending=%v failing=%v, want passed=[go-test] only", tc.name, passed, pending, failing)
			}
		}
	})

	t.Run("newer_failure_and_pending_beat_older_success", func(t *testing.T) {
		t.Parallel()
		oldOK := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "lint",
			"status":       "COMPLETED",
			"conclusion":   "SUCCESS",
			"startedAt":    "2026-12-20T01:00:00Z",
		}
		newFail := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "lint",
			"status":       "COMPLETED",
			"conclusion":   "FAILURE",
			"startedAt":    "2026-12-20T01:05:00Z",
		}
		passed, pending, failing := classifyStatusRollup([]any{newFail, oldOK})
		if len(failing) != 1 || failing[0] != "lint" || len(passed) != 0 || len(pending) != 0 {
			t.Fatalf("newer failure: got passed=%v pending=%v failing=%v", passed, pending, failing)
		}

		newPending := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "lint",
			"status":       "IN_PROGRESS",
			"conclusion":   "",
			"startedAt":    "2026-12-20T01:06:00Z",
		}
		passed, pending, failing = classifyStatusRollup([]any{oldOK, newPending})
		if len(pending) != 1 || pending[0] != "lint" || len(passed) != 0 || len(failing) != 0 {
			t.Fatalf("newer pending: got passed=%v pending=%v failing=%v", passed, pending, failing)
		}
	})

	t.Run("newly_queued_without_timestamp_beats_older_completed_fail_closed", func(t *testing.T) {
		t.Parallel()
		completedOK := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "build",
			"status":       "COMPLETED",
			"conclusion":   "SUCCESS",
			"startedAt":    "2026-12-20T01:00:00Z",
		}
		queuedNoTime := map[string]any{
			"__typename":   "CheckRun",
			"workflowName": "CI",
			"name":         "build",
			"status":       "QUEUED",
			"conclusion":   "",
		}
		for _, rollup := range [][]any{{completedOK, queuedNoTime}, {queuedNoTime, completedOK}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if len(pending) != 1 || pending[0] != "build" || len(passed) != 0 || len(failing) != 0 {
				t.Errorf("queued without startedAt must win fail-closed: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}
	})

	t.Run("status_context_dedup_and_malformed_never_deduplicated", func(t *testing.T) {
		t.Parallel()
		rollup := []any{
			"malformed-1",
			map[string]any{"__typename": "StatusContext", "context": "sec/audit", "state": "FAILURE", "createdAt": "2026-12-20T01:00:00Z"},
			map[string]any{"__typename": "StatusContext", "context": "sec/audit", "state": "SUCCESS", "createdAt": "2026-12-20T01:02:00Z"},
			42,
		}
		passed, pending, failing := classifyStatusRollup(rollup)
		if !slices.Equal(passed, []string{"sec/audit"}) || len(pending) != 0 || len(failing) != 2 {
			t.Fatalf("StatusContext + malformed: passed=%v pending=%v failing=%v", passed, pending, failing)
		}
	})
}

func TestStartBranchWorkflow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("dry_run_and_happy_path_with_json_invariants", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)

		dryRep, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/test-branch",
			DryRun:      true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || !dryRep.OK || dryRep.Action != "would-create" || !dryRep.DryRun || dryRep.BaseSHA == "" || dryRep.HeadSHA != "" {
			t.Fatalf("StartBranch(dry-run) = (%+v, %v), want OK/would-create", dryRep, err)
		}
		if cur := runGitTest(t, repo, "rev-parse", "--abbrev-ref", "HEAD"); cur != "main" {
			t.Fatalf("dry-run mutated current branch to %q", cur)
		}

		rep, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/test-branch",
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || !rep.OK || rep.Action != "created" || rep.HeadSHA != rep.BaseSHA {
			t.Fatalf("StartBranch(create) = (%+v, %v), want OK/created", rep, err)
		}
		if cur := runGitTest(t, repo, "rev-parse", "--abbrev-ref", "HEAD"); cur != "feat/test-branch" {
			t.Fatalf("expected active branch feat/test-branch, got %q", cur)
		}

		// Verify JSON MarshalJSON emits non-nil slices and no HTML escaping.
		rawJSON, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("Marshal(BranchStartReport): %v", err)
		}
		if strings.Contains(string(rawJSON), `"checks":null`) || strings.Contains(string(rawJSON), `\u003c`) {
			t.Errorf("unexpected JSON output: %s", string(rawJSON))
		}

		// Existing branch is blocked cleanly.
		dupRep, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/test-branch",
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || dupRep.OK || dupRep.Action != "blocked" {
			t.Fatalf("StartBranch(duplicate) = (%+v, %v), want blocked", dupRep, err)
		}
		if c := findWorkflowCheck(t, dupRep.Checks, "branch_name"); c.Status != checks.StatusFail {
			t.Errorf("duplicate branch_name check = %+v, want FAIL", c)
		}
	})

	t.Run("blocked_on_reserved_invalid_dirty_and_sync_drift", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)

		for _, badName := range []string{"main", "master", "release/next", "HEAD", "-evil", "refs/heads/x", "origin/foo", "bad space"} {
			rep, err := StartBranch(ctx, repo, BranchStartOptions{
				Name:        badName,
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
			})
			if err != nil || rep.OK || rep.Action != "blocked" {
				t.Errorf("StartBranch(%q) = (%+v, %v), want blocked", badName, rep, err)
			}
		}

		// Dirty tree blocks creation.
		writeTestFile(t, filepath.Join(repo, "dirty.txt"), "uncommitted\n")
		dirtyRep, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/dirty-test",
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || dirtyRep.OK || findWorkflowCheck(t, dirtyRep.Checks, "working_tree").Status != checks.StatusFail {
			t.Fatalf("dirty tree expected working_tree FAIL, got (%+v, %v)", dirtyRep, err)
		}
		_ = os.Remove(filepath.Join(repo, "dirty.txt"))

		// Managed file sync drift blocks creation in Project Mode.
		writeTestFile(t, filepath.Join(repo, "CLAUDE.md"), "# Drifted unmanaged content\n")
		runGitTest(t, repo, "add", "CLAUDE.md")
		runGitTest(t, repo, "commit", "-m", "drift managed file")
		driftRep, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/drift-test",
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || driftRep.OK || findWorkflowCheck(t, driftRep.Checks, "repo_sync").Status != checks.StatusFail {
			t.Fatalf("sync drift expected repo_sync FAIL, got (%+v, %v)", driftRep, err)
		}
	})

	t.Run("global_mode_success_and_excluded_fail_closed", func(t *testing.T) {
		t.Parallel()
		gRepo := t.TempDir()
		gHome := t.TempDir()
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n")
		initGitTestRepo(t, gRepo, "main")

		rep, err := StartBranch(ctx, gRepo, BranchStartOptions{
			Name:        "feat/global-ok",
			HomeDir:     gHome,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || !rep.OK || rep.Mode != config.ModeGlobal || rep.Action != "created" {
			t.Fatalf("Global StartBranch = (%+v, %v), want OK/global/created", rep, err)
		}

		exclHome := writeExcludedUserHome(t, t.TempDir(), gRepo)
		if _, err := StartBranch(ctx, gRepo, BranchStartOptions{
			Name:        "feat/should-fail",
			HomeDir:     exclHome,
			DiskUsageFn: ampleDisk,
		}); err == nil {
			t.Fatal("ModeExcluded StartBranch expected fail-closed error, got nil")
		}
	})
}

func TestRunCheckpointWorkflow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("staged_and_paths_dry_run_and_on_delivery_no_push", func(t *testing.T) {
		t.Parallel()
		repo, home, bareOrigin := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", true)
		runGitTest(t, repo, "checkout", "-b", "feat/cp-on-delivery")

		// Refuses committing with empty staged changes.
		emptyRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: empty", HomeDir: home})
		if err != nil || emptyRep.OK || findWorkflowCheck(t, emptyRep.Checks, "staged_changes").Status != checks.StatusFail {
			t.Fatalf("empty checkpoint expected staged_changes FAIL, got (%+v, %v)", emptyRep, err)
		}

		// Dry-run with --paths does not stage or commit.
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"v2\" }\n")
		dryRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "feat: update app",
			Paths:   []string{"app.go"},
			DryRun:  true,
			HomeDir: home,
		})
		if err != nil || !dryRep.OK || dryRep.Action != "would-commit" || dryRep.Pushed || !slices.Equal(dryRep.StagedFiles, []string{"app.go"}) {
			t.Fatalf("checkpoint dry-run = (%+v, %v), want OK/would-commit", dryRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("dry-run unexpectedly mutated index: %q", staged)
		}

		// Live commit under on-delivery commits locally and NEVER pushes.
		liveRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "feat: update app",
			Paths:   []string{"app.go"},
			HomeDir: home,
		})
		if err != nil || !liveRep.OK || liveRep.Action != "committed" || liveRep.CommitSHA == "" || liveRep.Pushed {
			t.Fatalf("checkpoint live = (%+v, %v), want OK/committed/Pushed=false", liveRep, err)
		}
		if remoteRefs := runGitTest(t, bareOrigin, "branch", "--list", "feat/cp-on-delivery"); remoteRefs != "" {
			t.Fatalf("on-delivery checkpoint unexpectedly pushed branch: %q", remoteRefs)
		}
	})

	t.Run("every_commit_pushes_branch_and_wip_branch", func(t *testing.T) {
		t.Parallel()
		repo, home, bareOrigin := initWorkflowProjectRepo(t, "pull-request", "squash", "every-commit", true)
		runGitTest(t, repo, "checkout", "-b", "feat/cp-push")

		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"wip\" }\n")
		wipRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "wip: checkpoint",
			Paths:   []string{"app.go"},
			WIP:     true,
			HomeDir: home,
		})
		if err != nil || !wipRep.OK || !wipRep.Pushed || wipRep.PushTarget != "wip/feat/cp-push" {
			t.Fatalf("every-commit --wip = (%+v, %v), want pushed wip/feat/cp-push", wipRep, err)
		}
		if remoteWIP := runGitTest(t, bareOrigin, "branch", "--list", "wip/feat/cp-push"); !strings.Contains(remoteWIP, "wip/feat/cp-push") {
			t.Fatalf("expected wip/feat/cp-push on bare origin, got %q", remoteWIP)
		}

		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"ready\" }\n")
		runGitTest(t, repo, "add", "app.go")
		regRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "feat: ready commit",
			HomeDir: home,
		})
		if err != nil || !regRep.OK || !regRep.Pushed || regRep.PushTarget != "feat/cp-push" {
			t.Fatalf("every-commit regular = (%+v, %v), want pushed feat/cp-push", regRep, err)
		}
		if remoteBr := runGitTest(t, bareOrigin, "branch", "--list", "feat/cp-push"); !strings.Contains(remoteBr, "feat/cp-push") {
			t.Fatalf("expected feat/cp-push on bare origin, got %q", remoteBr)
		}
	})

	t.Run("safety_gates_block_before_staging_and_allow_protected_succeeds", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)

		// Default branch refused.
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"main-edit\" }\n")
		mainRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "chore: on main",
			Paths:   []string{"app.go"},
			HomeDir: home,
		})
		if err != nil || mainRep.OK || findWorkflowCheck(t, mainRep.Checks, "branch_target").Status != checks.StatusFail {
			t.Fatalf("default branch checkpoint expected branch_target FAIL, got (%+v, %v)", mainRep, err)
		}

		runGitTest(t, repo, "checkout", "-b", "feat/cp-safety")

		// Blocked glob (.env) refused BEFORE staging index.
		writeTestFile(t, filepath.Join(repo, ".env"), "API_KEY=123\n")
		envRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "chore: add env",
			Paths:   []string{".env"},
			HomeDir: home,
		})
		if err != nil || envRep.OK || findWorkflowCheck(t, envRep.Checks, "blocked_staged_globs").Status != checks.StatusFail {
			t.Fatalf(".env checkpoint expected blocked_staged_globs FAIL, got (%+v, %v)", envRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("blocked .env unexpectedly staged into index: %q", staged)
		}
		_ = os.Remove(filepath.Join(repo, ".env"))

		// Secret in untracked --paths file refused BEFORE staging index.
		secretTok := "ghp" + "_" + strings.Repeat("aB3d", 9)
		writeTestFile(t, filepath.Join(repo, "leak.go"), "package app\n\nconst tok = \""+secretTok+"\"\n")
		secRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "feat: leaky file",
			Paths:   []string{"leak.go"},
			HomeDir: home,
		})
		if err != nil || secRep.OK || findWorkflowCheck(t, secRep.Checks, "secret_scan").Status != checks.StatusFail || len(secRep.PrescreenFindings) == 0 {
			t.Fatalf("secret checkpoint expected secret_scan FAIL, got (%+v, %v)", secRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("secret file unexpectedly staged into index: %q", staged)
		}
		_ = os.Remove(filepath.Join(repo, "leak.go"))

		// Merge-conflict marker in commit message refused.
		conflictRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "fix: resolve\n<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> other",
			Paths:   []string{"app.go"},
			HomeDir: home,
		})
		if err != nil || conflictRep.OK || findWorkflowCheck(t, conflictRep.Checks, "commit_message").Status != checks.StatusFail {
			t.Fatalf("conflict marker message expected commit_message FAIL, got (%+v, %v)", conflictRep, err)
		}

		// Protected file refused by default (index untouched), allowed with AllowProtected=true.
		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nUpdated intent.\n")
		protBlock, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message: "docs: update intent",
			Paths:   []string{"docs/intent.md"},
			HomeDir: home,
		})
		if err != nil || protBlock.OK || findWorkflowCheck(t, protBlock.Checks, "protected_files").Status != checks.StatusFail {
			t.Fatalf("protected file expected FAIL, got (%+v, %v)", protBlock, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("blocked protected file unexpectedly staged: %q", staged)
		}
		protAllow, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message:        "docs: owner-approved intent update",
			Paths:          []string{"docs/intent.md"},
			AllowProtected: true,
			HomeDir:        home,
		})
		if err != nil || !protAllow.OK || protAllow.Action != "committed" || findWorkflowCheck(t, protAllow.Checks, "protected_files").Status != checks.StatusWarn {
			t.Fatalf("AllowProtected checkpoint = (%+v, %v), want OK/committed with WARN", protAllow, err)
		}

		// ModeExcluded (global repo matching projectless.exclude_paths) fails closed.
		exclRepo := t.TempDir()
		writeTestFile(t, filepath.Join(exclRepo, "README.md"), "# Excl\n")
		initGitTestRepo(t, exclRepo, "main")
		exclHome := writeExcludedUserHome(t, t.TempDir(), exclRepo)
		if _, err := RunCheckpoint(ctx, exclRepo, CheckpointOptions{Message: "chore: excl", HomeDir: exclHome}); err == nil {
			t.Fatal("ModeExcluded RunCheckpoint expected fail-closed error, got nil")
		}
	})
}

func TestRunDeliverWorkflow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("pull_request_create_update_dry_run_merge_and_guards", func(t *testing.T) {
		t.Parallel()
		repo, home, bareOrigin := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", true)
		runGitTest(t, repo, "checkout", "-b", "feat/pr-flow")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"pr\" }\n")
		runGitTest(t, repo, "add", "app.go")
		runGitTest(t, repo, "commit", "-m", "feat: pr change")

		// Seed a remote & local wip/feat/pr-flow branch to verify cleanup during deliver.
		runGitTest(t, repo, "push", "origin", "HEAD:refs/heads/wip/feat/pr-flow")
		runGitTest(t, repo, "branch", "wip/feat/pr-flow")

		// Missing sweep receipt blocks delivery cleanly before any push/gh call.
		var calledGh [][]string
		ghSpy := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			calledGh = append(calledGh, slices.Clone(cmd))
			return &GhResult{ExitCode: 1, Stderr: "no pull requests found"}, nil
		}
		unsweptRep, err := RunDeliver(ctx, repo, DeliverOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    ghSpy,
		})
		if err != nil || unsweptRep.OK || unsweptRep.Action != "blocked" || len(calledGh) != 0 {
			t.Fatalf("unswept deliver = (%+v, %v, gh=%v), want blocked with 0 gh calls", unsweptRep, err, calledGh)
		}

		// Stamp complete findings + verified sweep receipt.
		stampCompleteSweepForBranch(t, repo, home, "feat/pr-flow", "main")
		headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

		// Option-like label & symlinked --body-file fail closed upfront.
		if _, err := RunDeliver(ctx, repo, DeliverOptions{Labels: []string{"--admin"}, HomeDir: home, DiskUsageFn: ampleDisk, GhRunner: ghSpy}); err == nil {
			t.Fatal("option-like label expected fail-closed error")
		}
		if runtime.GOOS != "windows" {
			outside := t.TempDir()
			targetBody := filepath.Join(outside, "body.md")
			writeTestFile(t, targetBody, "body")
			symBody := filepath.Join(t.TempDir(), "link-body.md")
			if err := os.Symlink(targetBody, symBody); err != nil {
				t.Fatal(err)
			}
			if _, err := RunDeliver(ctx, repo, DeliverOptions{BodyFile: symBody, HomeDir: home, DiskUsageFn: ampleDisk, GhRunner: ghSpy}); err == nil {
				t.Fatal("symlinked --body-file expected fail-closed error")
			}
		}

		// Dry-run plans push + gh pr create + wip deletion + cleanup without mutating.
		dryRep, err := RunDeliver(ctx, repo, DeliverOptions{
			Title:       "feat: pr flow",
			Labels:      []string{"enhancement"},
			Draft:       true,
			DryRun:      true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    ghSpy,
		})
		if err != nil || !dryRep.OK || dryRep.Action != "would-create-pr" || dryRep.Pushed || len(dryRep.ExecutedSteps) != 0 {
			t.Fatalf("deliver PR dry-run = (%+v, %v), want OK/would-create-pr", dryRep, err)
		}

		// Live create PR pushes branch, invokes gh pr create, deletes wip/feat/pr-flow, runs cleanup.
		var createdCmd []string
		createRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
				return &GhResult{ExitCode: 1, Stderr: "no pull requests found"}, nil
			}
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "create" {
				createdCmd = slices.Clone(cmd)
				return &GhResult{ExitCode: 0, Stdout: "https://github.com/org/repo/pull/42\n"}, nil
			}
			return &GhResult{ExitCode: 1, Stderr: "unexpected gh command"}, nil
		}
		createRep, err := RunDeliver(ctx, repo, DeliverOptions{
			Title:       "feat: pr flow",
			Labels:      []string{"enhancement"},
			Draft:       true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    createRunner,
		})
		if err != nil || !createRep.OK || createRep.Action != "pr-created" || !createRep.Pushed || createRep.PRNumber == nil || *createRep.PRNumber != 42 || !createRep.CleanedUp {
			t.Fatalf("deliver PR create = (%+v, %v), want OK/pr-created/#42", createRep, err)
		}
		if !slices.Contains(createdCmd, "--draft") || !slices.Contains(createdCmd, "--label") {
			t.Errorf("gh pr create missing flags: %v", createdCmd)
		}
		if remWIP := runGitTest(t, bareOrigin, "branch", "--list", "wip/feat/pr-flow"); remWIP != "" {
			t.Errorf("expected remote wip/feat/pr-flow deleted, got %q", remWIP)
		}
		if locWIP := runGitTest(t, repo, "branch", "--list", "wip/feat/pr-flow"); locWIP != "" {
			t.Errorf("expected local wip/feat/pr-flow deleted, got %q", locWIP)
		}

		// Merge refused when CI is failing or pending.
		pendingRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
				payload, _ := json.Marshal(map[string]any{
					"number": 42, "state": "OPEN", "isDraft": false, "baseRefName": "main",
					"headRefOid": headSHA, "mergeStateStatus": "CLEAN", "url": "https://github.com/org/repo/pull/42",
					"statusCheckRollup": []any{
						map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "test", "status": "IN_PROGRESS", "conclusion": ""},
					},
				})
				return &GhResult{ExitCode: 0, Stdout: string(payload)}, nil
			}
			t.Errorf("gh pr merge must NOT run when CI is pending: %v", cmd)
			return &GhResult{ExitCode: 1}, nil
		}
		pendingMergeRep, err := RunDeliver(ctx, repo, DeliverOptions{
			Merge:       true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    pendingRunner,
		})
		if err != nil || pendingMergeRep.OK || pendingMergeRep.Action != "blocked" {
			t.Fatalf("merge with pending CI = (%+v, %v), want blocked", pendingMergeRep, err)
		}

		// Merge succeeds when CI is green (including superseded cancelled run!).
		var mergedCmd []string
		greenRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
				payload, _ := json.Marshal(map[string]any{
					"number": 42, "state": "OPEN", "isDraft": false, "baseRefName": "main",
					"headRefOid": headSHA, "mergeStateStatus": "CLEAN", "url": "https://github.com/org/repo/pull/42",
					"statusCheckRollup": []any{
						map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "test", "status": "COMPLETED", "conclusion": "CANCELLED", "startedAt": "2026-12-20T01:00:00Z"},
						map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS", "startedAt": "2026-12-20T01:01:00Z"},
					},
				})
				return &GhResult{ExitCode: 0, Stdout: string(payload)}, nil
			}
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "merge" {
				mergedCmd = slices.Clone(cmd)
				return &GhResult{ExitCode: 0}, nil
			}
			return &GhResult{ExitCode: 1, Stderr: "unexpected gh command"}, nil
		}
		mergeRep, err := RunDeliver(ctx, repo, DeliverOptions{
			Merge:       true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    greenRunner,
		})
		if err != nil || !mergeRep.OK || mergeRep.Action != "pr-merged" || !mergeRep.CleanedUp {
			t.Fatalf("deliver PR merge = (%+v, %v), want OK/pr-merged", mergeRep, err)
		}
		if !slices.Equal(mergedCmd, []string{"gh", "pr", "merge", "42", "--squash", "--delete-branch"}) {
			t.Errorf("gh pr merge cmd = %v, want squash + --delete-branch (no --admin)", mergedCmd)
		}

		// ModeExcluded (global repo matching projectless.exclude_paths) fails closed.
		exclRepo := t.TempDir()
		writeTestFile(t, filepath.Join(exclRepo, "README.md"), "# Excl\n")
		initGitTestRepo(t, exclRepo, "main")
		exclHome := writeExcludedUserHome(t, t.TempDir(), exclRepo)
		if _, err := RunDeliver(ctx, exclRepo, DeliverOptions{HomeDir: exclHome, DiskUsageFn: ampleDisk, GhRunner: greenRunner}); err == nil {
			t.Fatal("ModeExcluded RunDeliver expected fail-closed error, got nil")
		}
	})

	t.Run("pull_request_ff_only_merge_refused", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "ff-only", "on-delivery", true)
		runGitTest(t, repo, "checkout", "-b", "feat/pr-ff")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"ff\" }\n")
		runGitTest(t, repo, "add", "app.go")
		runGitTest(t, repo, "commit", "-m", "feat: ff")
		stampCompleteSweepForBranch(t, repo, home, "feat/pr-ff", "main")
		runGitTest(t, repo, "push", "-u", "origin", "feat/pr-ff")
		headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

		greenRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			payload, _ := json.Marshal(map[string]any{
				"number": 7, "state": "OPEN", "isDraft": false, "baseRefName": "main",
				"headRefOid": headSHA, "mergeStateStatus": "CLEAN", "url": "https://github.com/org/repo/pull/7",
				"statusCheckRollup": []any{
					map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"},
				},
			})
			return &GhResult{ExitCode: 0, Stdout: string(payload)}, nil
		}
		_, err := RunDeliver(ctx, repo, DeliverOptions{
			Merge:       true,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    greenRunner,
		})
		var delErr *DeliveryError
		if !errors.As(err, &delErr) || !strings.Contains(err.Error(), "ff-only") {
			t.Fatalf("PR merge with ff-only expected DeliveryError mentioning ff-only, got %v", err)
		}
	})

	t.Run("direct_merge_across_squash_no_ff_and_ff_only", func(t *testing.T) {
		t.Parallel()
		for _, strategy := range []string{"squash", "no-ff", "ff-only"} {
			strategy := strategy
			t.Run(strategy, func(t *testing.T) {
				t.Parallel()
				repo, home, bareOrigin := initWorkflowProjectRepo(t, "direct-merge", strategy, "on-delivery", true)
				branch := "feat/dm-" + strategy
				runGitTest(t, repo, "checkout", "-b", branch)
				writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \""+strategy+"\" }\n")
				runGitTest(t, repo, "add", "app.go")
				runGitTest(t, repo, "commit", "-m", "feat: "+strategy)
				stampCompleteSweepForBranch(t, repo, home, branch, "main")

				// Dry-run does not mutate branch.
				dryRep, err := RunDeliver(ctx, repo, DeliverOptions{
					DryRun:      true,
					HomeDir:     home,
					DiskUsageFn: ampleDisk,
				})
				if err != nil || !dryRep.OK || dryRep.Action != "would-direct-merge" || len(dryRep.PlannedSteps) == 0 {
					t.Fatalf("direct-merge (%s) dry-run = (%+v, %v), want would-direct-merge", strategy, dryRep, err)
				}
				if cur := runGitTest(t, repo, "rev-parse", "--abbrev-ref", "HEAD"); cur != branch {
					t.Fatalf("dry-run mutated active branch to %q", cur)
				}

				// Live direct-merge merges into main, deletes feature branch, pushes main to origin.
				rep, err := RunDeliver(ctx, repo, DeliverOptions{
					HomeDir:     home,
					DiskUsageFn: ampleDisk,
				})
				if err != nil || !rep.OK || rep.Action != "direct-merged" || !rep.Pushed || !rep.CleanedUp {
					t.Fatalf("direct-merge (%s) = (%+v, %v), want OK/direct-merged/pushed", strategy, rep, err)
				}
				if cur := runGitTest(t, repo, "rev-parse", "--abbrev-ref", "HEAD"); cur != "main" {
					t.Fatalf("expected active branch main after direct-merge, got %q", cur)
				}
				if rem := runGitTest(t, repo, "branch", "--list", branch); rem != "" {
					t.Errorf("expected local branch %s deleted, got %q", branch, rem)
				}
				localMain := runGitTest(t, repo, "rev-parse", "main")
				remoteMain := runGitTest(t, bareOrigin, "rev-parse", "refs/heads/main")
				if localMain != remoteMain {
					t.Errorf("origin main (%s) != local main (%s)", remoteMain, localMain)
				}
			})
		}
	})
}
