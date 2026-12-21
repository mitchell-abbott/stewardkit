package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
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

	t.Run("zero_timestamp_completed_only_ties_and_untimestamped_fail_closed", func(t *testing.T) {
		t.Parallel()
		// 1. Go zero timestamp "0001-01-01T00:00:00Z" QUEUED beats older SUCCESS in both orders.
		completedOK := map[string]any{
			"__typename": "CheckRun", "workflowName": "CI", "name": "zero-ts",
			"status": "COMPLETED", "conclusion": "SUCCESS", "startedAt": "2026-12-20T01:00:00Z",
		}
		zeroQueued := map[string]any{
			"__typename": "CheckRun", "workflowName": "CI", "name": "zero-ts",
			"status": "QUEUED", "conclusion": "", "startedAt": "0001-01-01T00:00:00Z",
		}
		for _, rollup := range [][]any{{completedOK, zeroQueued}, {zeroQueued, completedOK}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(pending, []string{"zero-ts"}) || len(passed) != 0 || len(failing) != 0 {
				t.Errorf("zero-ts QUEUED must win: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}

		// 2. Queued-then-cancelled with completedAt only beaten by newer SUCCESS in both orders.
		cancelledOnlyCompleted := map[string]any{
			"__typename": "CheckRun", "workflowName": "CI", "name": "cancel-only",
			"status": "COMPLETED", "conclusion": "CANCELLED", "completedAt": "2026-12-20T01:00:30Z",
		}
		newerOK := map[string]any{
			"__typename": "CheckRun", "workflowName": "CI", "name": "cancel-only",
			"status": "COMPLETED", "conclusion": "SUCCESS", "startedAt": "2026-12-20T01:01:00Z",
		}
		for _, rollup := range [][]any{{cancelledOnlyCompleted, newerOK}, {newerOK, cancelledOnlyCompleted}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(passed, []string{"cancel-only"}) || len(pending) != 0 || len(failing) != 0 {
				t.Errorf("completedAt-only cancelled must be superseded by newer SUCCESS: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}

		// 3. Equal-timestamp PENDING and FAILURE beat SUCCESS in both orders.
		ts := "2026-12-20T01:05:00Z"
		tieOK := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "tie", "status": "COMPLETED", "conclusion": "SUCCESS", "startedAt": ts}
		tieFail := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "tie", "status": "COMPLETED", "conclusion": "FAILURE", "startedAt": ts}
		tiePend := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "tie", "status": "IN_PROGRESS", "conclusion": "", "startedAt": ts}
		for _, rollup := range [][]any{{tieOK, tieFail}, {tieFail, tieOK}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(failing, []string{"tie"}) || len(passed) != 0 || len(pending) != 0 {
				t.Errorf("equal-timestamp FAILURE must beat SUCCESS: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}
		for _, rollup := range [][]any{{tieOK, tiePend}, {tiePend, tieOK}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(pending, []string{"tie"}) || len(passed) != 0 || len(failing) != 0 {
				t.Errorf("equal-timestamp PENDING must beat SUCCESS: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}

		// 4. Untimestamped SUCCESS must NOT overwrite FAILURE or PENDING in either order.
		noTSOK := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "nots", "status": "COMPLETED", "conclusion": "SUCCESS"}
		tsFail := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "nots", "status": "COMPLETED", "conclusion": "FAILURE", "startedAt": ts}
		tsPend := map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "nots", "status": "IN_PROGRESS", "conclusion": "", "startedAt": ts}
		for _, rollup := range [][]any{{tsFail, noTSOK}, {noTSOK, tsFail}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(failing, []string{"nots"}) || len(passed) != 0 || len(pending) != 0 {
				t.Errorf("untimestamped SUCCESS must not overwrite FAILURE: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
		}
		for _, rollup := range [][]any{{tsPend, noTSOK}, {noTSOK, tsPend}} {
			passed, pending, failing := classifyStatusRollup(rollup)
			if !slices.Equal(pending, []string{"nots"}) || len(passed) != 0 || len(failing) != 0 {
				t.Errorf("untimestamped SUCCESS must not overwrite PENDING: passed=%v pending=%v failing=%v", passed, pending, failing)
			}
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

	t.Run("reflog_syntax_crafted_base_ref_and_case_insensitive_reserved", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)

		// @{-1} and @ rejected in both dry-run and live mode.
		for _, bad := range []string{"@{-1}", "@", "feat/@{0}"} {
			for _, dry := range []bool{true, false} {
				rep, err := StartBranch(ctx, repo, BranchStartOptions{
					Name:        bad,
					DryRun:      dry,
					HomeDir:     home,
					DiskUsageFn: ampleDisk,
				})
				if err != nil || rep.OK || rep.Action != "blocked" || findWorkflowCheck(t, rep.Checks, "branch_name").Status != checks.StatusFail {
					t.Errorf("StartBranch(%q, dry=%v) = (%+v, %v), want blocked branch_name FAIL", bad, dry, rep, err)
				}
			}
		}

		// Crafted base ref refs/heads/--detach fails closed.
		craftedBase := "refs/heads/--detach"
		if _, err := StartBranch(ctx, repo, BranchStartOptions{
			Name:        "feat/from-bad-base",
			BaseRef:     &craftedBase,
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
		}); err == nil {
			t.Fatal("StartBranch with base refs/heads/--detach expected fail-closed error")
		}

		// Case-insensitive reserved names rejected when core.ignorecase=true.
		runGitTest(t, repo, "config", "core.ignorecase", "true")
		for _, ciReserved := range []string{"MAIN", "Release/Next"} {
			rep, err := StartBranch(ctx, repo, BranchStartOptions{
				Name:        ciReserved,
				DryRun:      true,
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
			})
			if err != nil || rep.OK || findWorkflowCheck(t, rep.Checks, "branch_name").Status != checks.StatusFail {
				t.Errorf("StartBranch(%q, ignorecase=true) = (%+v, %v), want branch_name FAIL", ciReserved, rep, err)
			}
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

	t.Run("r2_hardening_dir_paths_magic_renames_rm_monorepo_msg_and_untracked_caps", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)
		runGitTest(t, repo, "checkout", "-b", "feat/cp-r2")

		// 1. Directory --paths . and subdir block .env, .stewardkit.local.toml, docs/intent.md WITHOUT staging.
		writeTestFile(t, filepath.Join(repo, ".env"), "SECRET=1\n")
		dirEnvRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: dir dot", Paths: []string{"."}, HomeDir: home})
		if err != nil || dirEnvRep.OK || findWorkflowCheck(t, dirEnvRep.Checks, "blocked_staged_globs").Status != checks.StatusFail {
			t.Fatalf("--paths . with .env expected blocked_staged_globs FAIL, got (%+v, %v)", dirEnvRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("--paths . with .env unexpectedly staged: %q", staged)
		}
		_ = os.Remove(filepath.Join(repo, ".env"))

		writeTestFile(t, filepath.Join(repo, "sub", ".stewardkit.local.toml"), "[stewardkit]\n")
		subRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: subdir", Paths: []string{"sub"}, HomeDir: home})
		if err != nil || subRep.OK || findWorkflowCheck(t, subRep.Checks, "blocked_staged_globs").Status != checks.StatusFail {
			t.Fatalf("--paths sub with local toml expected FAIL, got (%+v, %v)", subRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("--paths sub unexpectedly staged: %q", staged)
		}
		_ = os.RemoveAll(filepath.Join(repo, "sub"))

		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nDir edit.\n")
		docsDirRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "docs: dir", Paths: []string{"docs"}, HomeDir: home})
		if err != nil || docsDirRep.OK || findWorkflowCheck(t, docsDirRep.Checks, "protected_files").Status != checks.StatusFail {
			t.Fatalf("--paths docs with intent.md expected protected_files FAIL, got (%+v, %v)", docsDirRep, err)
		}
		runGitTest(t, repo, "checkout", "--", "docs/intent.md")

		// 2. Wildcard / pathspec magic is literalized and never stages .env.
		writeTestFile(t, filepath.Join(repo, ".env"), "KEY=val\n")
		for _, magic := range []string{"*", ":(glob)**"} {
			mRep, mErr := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: magic", Paths: []string{magic}, HomeDir: home})
			if mErr == nil && mRep.OK {
				t.Errorf("--paths %q unexpectedly succeeded: %+v", magic, mRep)
			}
			if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
				t.Fatalf("--paths %q unexpectedly staged: %q", magic, staged)
			}
		}
		_ = os.Remove(filepath.Join(repo, ".env"))

		// 3. git mv docs/intent.md docs/moved.md caught by protected_files.
		runGitTest(t, repo, "mv", "docs/intent.md", "docs/moved.md")
		mvRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "docs: move intent", HomeDir: home})
		if err != nil || mvRep.OK || findWorkflowCheck(t, mvRep.Checks, "protected_files").Status != checks.StatusFail {
			t.Fatalf("git mv docs/intent.md expected protected_files FAIL, got (%+v, %v)", mvRep, err)
		}
		runGitTest(t, repo, "reset", "--hard", "HEAD")

		// 4. git rm .env is allowed (deleting a previously tracked blocked file).
		writeTestFile(t, filepath.Join(repo, ".env"), "OLD=1\n")
		runGitTest(t, repo, "add", "-f", ".env")
		runGitTest(t, repo, "commit", "-m", "seed tracked env")
		runGitTest(t, repo, "rm", ".env")
		rmRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: remove tracked env", HomeDir: home})
		if err != nil || !rmRep.OK || findWorkflowCheck(t, rmRep.Checks, "blocked_staged_globs").Status != checks.StatusPass {
			t.Fatalf("git rm .env expected OK, got (%+v, %v)", rmRep, err)
		}

		// 5. Commit message rejects machine paths, scratchpad paths, and ======= extra.
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"msg\" }\n")
		for _, badMsg := range []string{
			"fix: check /Users/alice/foo",
			"fix: check /home/alice/foo",
			`fix: check C:\Users\alice\foo`,
			`fix: see .gemini\antigravity\brain\x`,
			"fix: conflict\n======= extra",
		} {
			msgRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: badMsg, Paths: []string{"app.go"}, HomeDir: home})
			if err != nil || msgRep.OK || findWorkflowCheck(t, msgRep.Checks, "commit_message").Status != checks.StatusFail {
				t.Errorf("bad commit message %q expected commit_message FAIL, got (%+v, %v)", badMsg, msgRep, err)
			}
		}

		// 6. Binary non-UTF-8 untracked file skips secret scan cleanly without false failure.
		binPath := filepath.Join(repo, "blob.bin")
		if err := os.WriteFile(binPath, []byte{0xff, 0xfe, 0x00, 0x01}, 0o644); err != nil {
			t.Fatal(err)
		}
		binRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: binary asset", Paths: []string{"blob.bin"}, DryRun: true, HomeDir: home})
		if err != nil || !binRep.OK || findWorkflowCheck(t, binRep.Checks, "secret_scan").Status != checks.StatusPass {
			t.Fatalf("binary untracked file expected secret_scan PASS, got (%+v, %v)", binRep, err)
		}
		_ = os.Remove(binPath)

		// 7. Oversized (> 4 MiB) untracked file fails closed BEFORE git add.
		bigPath := filepath.Join(repo, "huge.txt")
		if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), int(maxCheckpointUntrackedFileBytes)+16), 0o644); err != nil {
			t.Fatal(err)
		}
		bigRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: huge", Paths: []string{"huge.txt"}, HomeDir: home})
		if err != nil || bigRep.OK || findWorkflowCheck(t, bigRep.Checks, "secret_scan").Status != checks.StatusFail {
			t.Fatalf("oversized untracked file expected secret_scan FAIL, got (%+v, %v)", bigRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("oversized untracked file unexpectedly staged: %q", staged)
		}
		_ = os.Remove(bigPath)

		// 8. Cumulative untracked file-count cap (> 200 files) fails closed BEFORE git add.
		manyDir := filepath.Join(repo, "many")
		if err := os.MkdirAll(manyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range maxCheckpointUntrackedFiles + 1 {
			writeTestFile(t, filepath.Join(manyDir, fmt.Sprintf("f%03d.txt", i)), "ok\n")
		}
		manyRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{Message: "chore: many", Paths: []string{"many"}, HomeDir: home})
		if err != nil || manyRep.OK || findWorkflowCheck(t, manyRep.Checks, "secret_scan").Status != checks.StatusFail {
			t.Fatalf("untracked file-count cap expected secret_scan FAIL, got (%+v, %v)", manyRep, err)
		}
		if staged := runGitTest(t, repo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("untracked file-count cap unexpectedly staged: %q", staged)
		}
		_ = os.RemoveAll(manyDir)
		runGitTest(t, repo, "checkout", "--", "app.go")

		// 9. Global mode --paths . blocks .stewardkit.toml and docs/findings.md without staging.
		gRepo := t.TempDir()
		gHome := t.TempDir()
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n")
		initGitTestRepo(t, gRepo, "main")
		runGitTest(t, gRepo, "checkout", "-b", "feat/global-cp")
		writeTestFile(t, filepath.Join(gRepo, "docs", "findings.md"), "# Findings\n")
		gRep, err := RunCheckpoint(ctx, gRepo, CheckpointOptions{Message: "chore: global dot", Paths: []string{"."}, HomeDir: gHome})
		if err != nil || gRep.OK || findWorkflowCheck(t, gRep.Checks, "global_zero_footprint").Status != checks.StatusFail {
			t.Fatalf("global --paths . with docs/findings.md expected FAIL, got (%+v, %v)", gRep, err)
		}
		if staged := runGitTest(t, gRepo, "diff", "--cached", "--name-only"); staged != "" {
			t.Fatalf("global --paths . unexpectedly staged: %q", staged)
		}

		// 10. Monorepo out-of-subpath staged .env blocked when running checkpoint in subproject.
		mono := t.TempDir()
		subPkg := filepath.Join(mono, "packages", "svc")
		cfg, _ := config.DefaultConfigForProfile("standard")
		cfg.Harnesses = []string{"claude"}
		if _, err := config.WriteConfig(subPkg, cfg, false); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(subPkg, "svc.go"), "package svc\n")
		initGitTestRepo(t, mono, "main")
		runGitTest(t, mono, "checkout", "-b", "feat/mono")
		writeTestFile(t, filepath.Join(mono, ".env"), "ROOT_SECRET=1\n")
		runGitTest(t, mono, "add", ".env")
		monoRep, err := RunCheckpoint(ctx, subPkg, CheckpointOptions{Message: "feat: mono", HomeDir: home})
		if err != nil || monoRep.OK || findWorkflowCheck(t, monoRep.Checks, "blocked_staged_globs").Status != checks.StatusFail {
			t.Fatalf("monorepo out-of-subpath staged .env expected FAIL, got (%+v, %v)", monoRep, err)
		}

		// 11. git.default_branch = "refs/heads/main" blocks checkpoint on main.
		refRepo, refHome, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)
		refCfg, err := config.Load(ctx, refRepo, config.LoadOptions{HomeDir: refHome})
		if err != nil {
			t.Fatal(err)
		}
		refCfg.Git.DefaultBranch = "refs/heads/main"
		if _, err := config.WriteConfig(refRepo, refCfg, true); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(refRepo, "app.go"), "package app\n\nfunc Hello() string { return \"refmain\" }\n")
		refMainRep, err := RunCheckpoint(ctx, refRepo, CheckpointOptions{Message: "chore: ref main", Paths: []string{"app.go"}, HomeDir: refHome})
		if err != nil || refMainRep.OK || findWorkflowCheck(t, refMainRep.Checks, "branch_target").Status != checks.StatusFail {
			t.Fatalf("refs/heads/main default_branch expected branch_target FAIL on main, got (%+v, %v)", refMainRep, err)
		}

		// 12. Leading-'-' branch name rejected fail-closed.
		runGitTest(t, refRepo, "update-ref", "refs/heads/-evil", "HEAD")
		runGitTest(t, refRepo, "symbolic-ref", "HEAD", "refs/heads/-evil")
		if _, err := RunCheckpoint(ctx, refRepo, CheckpointOptions{Message: "chore: evil branch", HomeDir: refHome}); err == nil {
			t.Fatal("leading-'-' branch name expected fail-closed error")
		}

		// 13. RunGitWithEnv keeps GIT_TERMINAL_PROMPT=0 immutable and deduplicates case-insensitively.
		envRes, err := gitutil.RunGitWithEnv(
			ctx, repo,
			[]string{"GIT_TERMINAL_PROMPT=1", "STEWARDKIT_TEST_KEY=first", "stewardkit_test_key=second"},
			"-c", "alias.showenv=!printf '%s|%s' \"$GIT_TERMINAL_PROMPT\" \"$stewardkit_test_key\"",
			"showenv",
		)
		if runtime.GOOS != "windows" && err == nil {
			if got := strings.TrimSpace(envRes.Stdout); got != "0|second" {
				t.Errorf("RunGitWithEnv env = %q, want 0|second", got)
			}
		}
	})

	t.Run("PRE130C_SEC2_IgnorecaseAndOutOfSubpathStagedSecretScan", func(t *testing.T) {
		t.Parallel()
		fakeToken := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		secretSrc := "package api\n\nconst token = \"" + fakeToken + "\"\n"
		cleanMain := "package api\n\nfunc Health() string { return \"ok\" }\n"

		// Part A: Monorepo with core.ignorecase=true and case-mismatched subpath
		// (Git tracks Services/Api/... while .stewardkit.toml root is services/api).
		mono := filepath.Join(t.TempDir(), "mono-icase")
		home := t.TempDir()
		trackedSub := filepath.Join(mono, "Services", "Api")
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Harnesses = []string{"claude"}
		cfg.Bar.RequireTestsDocParity = false
		if err := os.MkdirAll(trackedSub, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteConfig(trackedSub, cfg, false); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(trackedSub, "main.go"), cleanMain)
		initGitTestRepo(t, mono, "main")
		runGitTest(t, mono, "config", "core.ignorecase", "true")
		runGitTest(t, mono, "checkout", "-b", "feat/icase-checkpoint")
		headBefore := strings.TrimSpace(runGitTest(t, mono, "rev-parse", "HEAD"))

		subDir := filepath.Join(mono, "services", "api")
		if _, statErr := os.Stat(subDir); statErr == nil {
			if err := os.Rename(filepath.Join(mono, "Services"), filepath.Join(mono, "Services_tmp")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "Services_tmp"), filepath.Join(mono, "services")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "services", "Api"), filepath.Join(mono, "services", "Api_tmp")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "services", "Api_tmp"), subDir); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := config.WriteConfig(subDir, cfg, false); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(subDir, "main.go"), cleanMain)
			// Exclude only the mirrored lowercase config/main.go so untracked files under Services/Api remain visible.
			writeTestFile(t, filepath.Join(mono, ".git", "info", "exclude"), "/services/api/.stewardkit.toml\n/services/api/main.go\n")
		}

		// (a) Staged secret in Services/Api/main.go.
		writeTestFile(t, filepath.Join(trackedSub, "main.go"), secretSrc)
		runGitTest(t, mono, "add", "-f", "Services/Api/main.go")
		repStaged, err := RunCheckpoint(ctx, subDir, CheckpointOptions{Message: "feat: staged leak", HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckpoint(icase staged): %v", err)
		}
		if repStaged.OK || repStaged.Action != "blocked" || findWorkflowCheck(t, repStaged.Checks, "secret_scan").Status != checks.StatusFail {
			t.Errorf("icase staged secret = %+v, want blocked + secret_scan FAIL", repStaged)
		}
		if len(repStaged.PrescreenFindings) == 0 || repStaged.PrescreenFindings[0].Path != "main.go" {
			t.Errorf("icase staged secret finding path = %+v, want normalized main.go", repStaged.PrescreenFindings)
		}
		if gotHead := strings.TrimSpace(runGitTest(t, mono, "rev-parse", "HEAD")); gotHead != headBefore {
			t.Errorf("icase staged secret unexpectedly committed: HEAD=%s want %s", gotHead, headBefore)
		}

		// (b) Working-tree --paths secret in Services/Api/main.go.
		runGitTest(t, mono, "reset", "HEAD", "--", "Services/Api/main.go")
		repWT, err := RunCheckpoint(ctx, subDir, CheckpointOptions{
			Message: "feat: wt leak",
			Paths:   []string{"main.go"},
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("RunCheckpoint(icase wt --paths): %v", err)
		}
		if repWT.OK || repWT.Action != "blocked" || findWorkflowCheck(t, repWT.Checks, "secret_scan").Status != checks.StatusFail {
			t.Errorf("icase wt --paths secret = %+v, want blocked + secret_scan FAIL", repWT)
		}
		if gotHead := strings.TrimSpace(runGitTest(t, mono, "rev-parse", "HEAD")); gotHead != headBefore {
			t.Errorf("icase wt secret unexpectedly committed: HEAD=%s want %s", gotHead, headBefore)
		}

		// (c) Untracked secret in Services/Api/untracked_leak.go.
		writeTestFile(t, filepath.Join(trackedSub, "main.go"), cleanMain)
		writeTestFile(t, filepath.Join(trackedSub, "untracked_leak.go"), secretSrc)
		repUntracked, err := RunCheckpoint(ctx, subDir, CheckpointOptions{
			Message: "feat: untracked leak",
			Paths:   []string{"."},
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("RunCheckpoint(icase untracked): %v", err)
		}
		if repUntracked.OK || repUntracked.Action != "blocked" || findWorkflowCheck(t, repUntracked.Checks, "secret_scan").Status != checks.StatusFail {
			t.Errorf("icase untracked secret = %+v, want blocked + secret_scan FAIL", repUntracked)
		}
		if gotHead := strings.TrimSpace(runGitTest(t, mono, "rev-parse", "HEAD")); gotHead != headBefore {
			t.Errorf("icase untracked secret unexpectedly committed: HEAD=%s want %s", gotHead, headBefore)
		}

		// Part B: Case-sensitive monorepo with out-of-subpath staged secret in sibling other-service/leak.go.
		csMono := filepath.Join(t.TempDir(), "mono-cs")
		csHome := t.TempDir()
		csSub := filepath.Join(csMono, "services", "api")
		if err := os.MkdirAll(csSub, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteConfig(csSub, cfg, false); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(csSub, "ok.go"), cleanMain)
		initGitTestRepo(t, csMono, "main")
		runGitTest(t, csMono, "config", "core.ignorecase", "false")
		runGitTest(t, csMono, "checkout", "-b", "feat/cs-sibling-leak")
		csHeadBefore := strings.TrimSpace(runGitTest(t, csMono, "rev-parse", "HEAD"))

		writeTestFile(t, filepath.Join(csSub, "ok.go"), "package api\n\nfunc Health() string { return \"v2\" }\n")
		writeTestFile(t, filepath.Join(csMono, "other-service", "leak.go"), secretSrc)
		runGitTest(t, csMono, "add", "services/api/ok.go", "other-service/leak.go")

		csRep, err := RunCheckpoint(ctx, csSub, CheckpointOptions{Message: "feat: sibling leak", HomeDir: csHome})
		if err != nil {
			t.Fatalf("RunCheckpoint(out-of-subpath staged secret): %v", err)
		}
		if csRep.OK || csRep.Action != "blocked" || findWorkflowCheck(t, csRep.Checks, "secret_scan").Status != checks.StatusFail {
			t.Errorf("out-of-subpath staged secret = %+v, want blocked + secret_scan FAIL", csRep)
		}
		if len(csRep.PrescreenFindings) == 0 || csRep.PrescreenFindings[0].Path != "other-service/leak.go" {
			t.Errorf("out-of-subpath finding = %+v, want other-service/leak.go", csRep.PrescreenFindings)
		}
		if gotHead := strings.TrimSpace(runGitTest(t, csMono, "rev-parse", "HEAD")); gotHead != csHeadBefore {
			t.Errorf("out-of-subpath staged secret unexpectedly committed: HEAD=%s want %s", gotHead, csHeadBefore)
		}
	})

	t.Run("PRE130C_SEC3_SyntheticDiffCQuotingHeaderInjection", func(t *testing.T) {
		t.Parallel()
		fakeToken := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		secretSrc := "package leak\n\nconst key = \"" + fakeToken + "\"\n"

		// Cross-OS unit test: verify C-quoting + prescreens.ScanDiffSecretsWithOptions round-trip
		// on ALL OSes (including Windows) for tabs, embedded newlines/fake binary headers, and quotes/controls.
		trickyPaths := []string{
			"\tsecret.go",
			"src/x\nGIT binary patch\ny.go",
			"src/x\nBinary files a/x and b/x differ\ny.go",
			"src/a\"b\\c\x01.go",
		}
		for _, p := range trickyPaths {
			diff := formatSyntheticAddedDiff(p, secretSrc)
			findings := prescreens.ScanDiffSecretsWithOptions(diff, "", nil, false)
			if len(findings) != 1 || findings[0].Path != p {
				t.Errorf("formatSyntheticAddedDiff(%q) findings = %+v, want 1 finding with exact path %q", p, findings, p)
			}
		}

		// End-to-end RunCheckpoint on non-Windows with real untracked control-character filenames.
		if runtime.GOOS == "windows" {
			return
		}
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", false)
		runGitTest(t, repo, "checkout", "-b", "feat/sec3-cquote")
		headBefore := strings.TrimSpace(runGitTest(t, repo, "rev-parse", "HEAD"))

		tabPath := filepath.Join(repo, "\tsecret.go")
		nlPath := filepath.Join(repo, "src", "x\nGIT binary patch\ny.go")
		writeTestFile(t, tabPath, secretSrc)
		writeTestFile(t, nlPath, secretSrc)

		for _, dryRun := range []bool{true, false} {
			rep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
				Message: "feat: sneaky filenames",
				Paths:   []string{"."},
				DryRun:  dryRun,
				HomeDir: home,
			})
			if err != nil {
				t.Fatalf("RunCheckpoint(dryRun=%v, control-char filenames): %v", dryRun, err)
			}
			if rep.OK || rep.Action != "blocked" || findWorkflowCheck(t, rep.Checks, "secret_scan").Status != checks.StatusFail {
				t.Errorf("RunCheckpoint(dryRun=%v) = %+v, want blocked + secret_scan FAIL", dryRun, rep)
			}
			if gotHead := strings.TrimSpace(runGitTest(t, repo, "rev-parse", "HEAD")); gotHead != headBefore {
				t.Errorf("RunCheckpoint(dryRun=%v) committed despite secret: HEAD=%s want %s", dryRun, gotHead, headBefore)
			}
			// Neither untracked file may have been staged (pre-stage secret_scan must block before git add).
			stOut := runGitTest(t, repo, "-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall")
			if !strings.Contains(stOut, "?? \tsecret.go\x00") || !strings.Contains(stOut, "?? src/x\nGIT binary patch\ny.go\x00") {
				t.Errorf("RunCheckpoint(dryRun=%v) unexpectedly staged untracked secret files; status=%q", dryRun, stOut)
			}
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
				if strategy == "no-ff" {
					if !slices.Contains(rep.PlannedSteps, "git merge --no-ff --no-edit "+branch) ||
						!slices.Contains(rep.ExecutedSteps, "git merge --no-ff --no-edit "+branch) {
						t.Errorf("no-ff direct-merge must pass --no-edit; planned=%v executed=%v", rep.PlannedSteps, rep.ExecutedSteps)
					}
				}
			})
		}
	})

	t.Run("r2_hardening_pr_edit_labels_body_toctou_and_malformed_refs", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "on-delivery", true)
		runGitTest(t, repo, "checkout", "-b", "feat/deliver-r2")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n\nfunc Hello() string { return \"r2\" }\n")
		runGitTest(t, repo, "add", "app.go")
		runGitTest(t, repo, "commit", "-m", "feat: r2")
		stampCompleteSweepForBranch(t, repo, home, "feat/deliver-r2", "main")
		runGitTest(t, repo, "push", "-u", "origin", "feat/deliver-r2")
		headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

		// 1. Labels with spaces accepted; control chars/tabs/newlines/leading-dash rejected.
		for _, badLbl := range []string{"--admin", "a\nb", "a\tb"} {
			if _, err := RunDeliver(ctx, repo, DeliverOptions{Labels: []string{badLbl}, HomeDir: home, DiskUsageFn: ampleDisk}); err == nil {
				t.Errorf("bad label %q expected fail-closed error", badLbl)
			}
		}

		// 2. Relative symlink/../body.txt rejected before dotdot collapse.
		if runtime.GOOS != "windows" {
			outside := t.TempDir()
			writeTestFile(t, filepath.Join(repo, "body-safe.txt"), "safe\n")
			symDir := filepath.Join(repo, "symdir")
			if err := os.Symlink(outside, symDir); err != nil {
				t.Fatal(err)
			}
			if _, err := RunDeliver(ctx, repo, DeliverOptions{
				BodyFile:    "symdir/../body-safe.txt",
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
			}); err == nil {
				t.Fatal("relative symlink/../body-safe.txt expected fail-closed error")
			}
			_ = os.Remove(symDir)
			_ = os.Remove(filepath.Join(repo, "body-safe.txt"))
		}

		// 3. Crafted base ref refs/heads/--detach fails closed.
		badBase := "refs/heads/--detach"
		if rep, err := RunDeliver(ctx, repo, DeliverOptions{BaseRef: &badBase, HomeDir: home, DiskUsageFn: ampleDisk}); err == nil && rep.OK {
			t.Fatalf("refs/heads/--detach expected fail-closed error or blocked report, got (%+v, %v)", rep, err)
		}

		// 4. Non-positive PR numbers (0 and -1) fail closed in both ci_checks and inspectExistingOpenPR.
		for _, badNum := range []int{0, -1} {
			badNumRunner := func(_ context.Context, _ []string, _ string) (*GhResult, error) {
				payload, _ := json.Marshal(map[string]any{
					"number": badNum, "state": "OPEN", "isDraft": false, "baseRefName": "main",
					"headRefOid": headSHA, "mergeStateStatus": "CLEAN", "url": "https://github.com/org/repo/pull/1",
					"statusCheckRollup": []any{
						map[string]any{"__typename": "CheckRun", "workflowName": "CI", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"},
					},
				})
				return &GhResult{ExitCode: 0, Stdout: string(payload)}, nil
			}
			mergeBadRep, mergeBadErr := RunDeliver(ctx, repo, DeliverOptions{Merge: true, HomeDir: home, DiskUsageFn: ampleDisk, GhRunner: badNumRunner})
			if mergeBadErr == nil && mergeBadRep.OK {
				t.Errorf("PR number %d on merge must fail closed, got (%+v, %v)", badNum, mergeBadRep, mergeBadErr)
			}
			if _, updateBadErr := RunDeliver(ctx, repo, DeliverOptions{HomeDir: home, DiskUsageFn: ampleDisk, GhRunner: badNumRunner}); updateBadErr == nil {
				t.Errorf("PR number %d on update must return error", badNum)
			}
		}

		// PRE130-SEC-13: open PR omitting or emptying baseRefName MUST fail closed on deliver update.
		for _, emptyBaseCase := range []struct {
			name    string
			payload map[string]any
		}{
			{
				name: "omitted",
				payload: map[string]any{
					"number": 99, "state": "OPEN", "headRefOid": headSHA,
					"url": "https://github.com/org/repo/pull/99",
				},
			},
			{
				name: "empty",
				payload: map[string]any{
					"number": 99, "state": "OPEN", "baseRefName": "   ", "headRefOid": headSHA,
					"url": "https://github.com/org/repo/pull/99",
				},
			},
		} {
			missingBaseRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
				if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
					raw, _ := json.Marshal(emptyBaseCase.payload)
					return &GhResult{ExitCode: 0, Stdout: string(raw)}, nil
				}
				return &GhResult{ExitCode: 1, Stderr: "unexpected gh command"}, nil
			}
			_, emptyBaseErr := RunDeliver(ctx, repo, DeliverOptions{HomeDir: home, DiskUsageFn: ampleDisk, GhRunner: missingBaseRunner})
			if emptyBaseErr == nil || !strings.Contains(emptyBaseErr.Error(), "baseRefName") {
				t.Errorf("open PR with %s baseRefName err = %v, want error mentioning baseRefName", emptyBaseCase.name, emptyBaseErr)
			}
		}

		// 5. Updating an existing open PR invokes gh pr edit with --title, --body-file (TOCTOU-isolated temp snapshot), and --add-label "good first issue".
		bodyPath := filepath.Join(t.TempDir(), "pr-body.txt")
		writeTestFile(t, bodyPath, "ORIGINAL_VALIDATED_BODY\n")
		var editCmd []string
		var passedBodyPath string
		var observedBody string
		editRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
				// Simulate TOCTOU overwrite of original body file AFTER validation, BEFORE gh runs!
				writeTestFile(t, bodyPath, "SWAPPED_EVIL_BODY\n")
				payload, _ := json.Marshal(map[string]any{
					"number": 99, "state": "OPEN", "baseRefName": "main",
					"headRefOid": headSHA, "url": "https://github.com/org/repo/pull/99",
				})
				return &GhResult{ExitCode: 0, Stdout: string(payload)}, nil
			}
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "edit" {
				editCmd = slices.Clone(cmd)
				for i := 0; i < len(cmd)-1; i++ {
					if cmd[i] == "--body-file" {
						passedBodyPath = cmd[i+1]
						raw, rerr := os.ReadFile(passedBodyPath)
						if rerr != nil {
							return nil, rerr
						}
						observedBody = string(raw)
					}
				}
				return &GhResult{ExitCode: 0}, nil
			}
			return &GhResult{ExitCode: 1, Stderr: "unexpected gh command"}, nil
		}
		editRep, err := RunDeliver(ctx, repo, DeliverOptions{
			Title:       "feat: updated title",
			BodyFile:    bodyPath,
			Labels:      []string{"good first issue"},
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    editRunner,
		})
		if err != nil || !editRep.OK || editRep.Action != "pr-updated" {
			t.Fatalf("deliver PR update with edit = (%+v, %v), want OK/pr-updated", editRep, err)
		}
		if !slices.Contains(editRep.PlannedSteps, "gh pr edit #99") || !slices.Contains(editRep.ExecutedSteps, "gh pr edit #99") {
			t.Errorf("expected gh pr edit #99 in planned/executed steps; planned=%v executed=%v", editRep.PlannedSteps, editRep.ExecutedSteps)
		}
		if !slices.Contains(editCmd, "--title") || !slices.Contains(editCmd, "--add-label") || !slices.Contains(editCmd, "good first issue") {
			t.Errorf("gh pr edit missing expected args: %v", editCmd)
		}
		if passedBodyPath == "" || passedBodyPath == bodyPath {
			t.Errorf("expected isolated temp body path distinct from %q, got %q", bodyPath, passedBodyPath)
		}
		if observedBody != "ORIGINAL_VALIDATED_BODY\n" {
			t.Errorf("gh pr edit observed body = %q, want ORIGINAL_VALIDATED_BODY\\n (TOCTOU swap must not leak)", observedBody)
		}
		if _, statErr := os.Stat(passedBodyPath); !os.IsNotExist(statErr) {
			t.Errorf("temporary PR body file %q was not cleaned up (statErr=%v)", passedBodyPath, statErr)
		}
	})

	t.Run("r2_hook_env_helpers_and_end_to_end_git_hooks_propagation", func(t *testing.T) {
		t.Parallel()
		// 1. Direct unit assertions on deliverPRPushEnv and deliverDirectMergeHookEnv.
		if got := deliverPRPushEnv("release/next", "main", true, true); !slices.Equal(got, []string{"STEWARDKIT_ALLOW_PROTECTED=1", "STEWARDKIT_BASE_REF=release/next"}) {
			t.Errorf("deliverPRPushEnv(explicit, allowProtected=true) = %v", got)
		}
		if got := deliverPRPushEnv("release/next", "main", false, false); !slices.Equal(got, []string{"STEWARDKIT_ALLOW_PROTECTED=0", "STEWARDKIT_BASE_REF=release/next"}) {
			t.Errorf("deliverPRPushEnv(non-default, allowProtected=false) = %v", got)
		}
		if got := deliverPRPushEnv("main", "main", false, false); !slices.Equal(got, []string{"STEWARDKIT_ALLOW_PROTECTED=0", "STEWARDKIT_BASE_REF="}) {
			t.Errorf("deliverPRPushEnv(default, allowProtected=false) = %v", got)
		}
		if got := deliverDirectMergeHookEnv(true); !slices.Equal(got, []string{"STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", "STEWARDKIT_BASE_REF=", "STEWARDKIT_ALLOW_PROTECTED=1"}) {
			t.Errorf("deliverDirectMergeHookEnv(true) = %v", got)
		}
		if got := deliverDirectMergeHookEnv(false); !slices.Equal(got, []string{"STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", "STEWARDKIT_BASE_REF=", "STEWARDKIT_ALLOW_PROTECTED=0"}) {
			t.Errorf("deliverDirectMergeHookEnv(false) = %v", got)
		}

		// 2. End-to-end POSIX Git core.hooksPath env-capture for checkpoint + deliver PR push & WIP delete.
		if runtime.GOOS == "windows" {
			return
		}
		repo, home, _ := initWorkflowProjectRepo(t, "pull-request", "squash", "every-commit", true)
		runGitTest(t, repo, "branch", "release/next")
		runGitTest(t, repo, "push", "-u", "origin", "release/next")
		runGitTest(t, repo, "checkout", "-b", "feat/hook-env", "release/next")

		hooksDir := t.TempDir()
		logPath := filepath.Join(t.TempDir(), "hook-env.log")
		preCommit := fmt.Sprintf("#!/bin/sh\nprintf 'pre-commit|PROTECTED=%%s|BASE=%%s\\n' \"${STEWARDKIT_ALLOW_PROTECTED-UNSET}\" \"${STEWARDKIT_BASE_REF-UNSET}\" >> '%s'\n", logPath)
		prePush := fmt.Sprintf("#!/bin/sh\nprintf 'pre-push|PROTECTED=%%s|BASE=%%s\\n' \"${STEWARDKIT_ALLOW_PROTECTED-UNSET}\" \"${STEWARDKIT_BASE_REF-UNSET}\" >> '%s'\n", logPath)
		if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte(preCommit), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hooksDir, "pre-push"), []byte(prePush), 0o755); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "config", "core.hooksPath", hooksDir)

		// Checkpoint under every-commit with AllowProtected=true propagates STEWARDKIT_ALLOW_PROTECTED=1 to both pre-commit and pre-push.
		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\nHook env test.\n")
		writeTestFile(t, filepath.Join(repo, "docs", "how-it-works.md"), "# How It Works\n\nHook env test.\n")
		cpRep, err := RunCheckpoint(ctx, repo, CheckpointOptions{
			Message:        "docs: owner-approved intent hook test",
			Paths:          []string{"docs/intent.md", "docs/how-it-works.md"},
			AllowProtected: true,
			HomeDir:        home,
		})
		if err != nil || !cpRep.OK || !cpRep.Pushed {
			t.Fatalf("checkpoint with core.hooksPath = (%+v, %v), want OK/pushed", cpRep, err)
		}
		cpLogBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read checkpoint hook log: %v", err)
		}
		cpLog := string(cpLogBytes)
		if !strings.Contains(cpLog, "pre-commit|PROTECTED=1|") || !strings.Contains(cpLog, "pre-push|PROTECTED=1|") {
			t.Errorf("checkpoint hook log missing expected env propagation:\n%s", cpLog)
		}

		// Deliver PR push + remote WIP delete with explicit --base release/next and --allow-protected propagates both vars to BOTH pre-push calls.
		runGitTest(t, repo, "push", "origin", "HEAD:refs/heads/wip/feat/hook-env")
		stampCompleteSweepForBranch(t, repo, home, "feat/hook-env", "release/next")
		_ = os.Remove(logPath)

		baseNext := "release/next"
		prCreateRunner := func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "view" {
				return &GhResult{ExitCode: 1, Stderr: "no pull requests found"}, nil
			}
			if len(cmd) >= 3 && cmd[1] == "pr" && cmd[2] == "create" {
				return &GhResult{ExitCode: 0, Stdout: "https://github.com/org/repo/pull/101\n"}, nil
			}
			return &GhResult{ExitCode: 1, Stderr: "unexpected gh command"}, nil
		}
		delRep, err := RunDeliver(ctx, repo, DeliverOptions{
			BaseRef:        &baseNext,
			Title:          "feat: hook env deliver",
			AllowProtected: true,
			HomeDir:        home,
			DiskUsageFn:    ampleDisk,
			GhRunner:       prCreateRunner,
		})
		if err != nil || !delRep.OK || !delRep.Pushed {
			t.Fatalf("deliver with core.hooksPath = (%+v, %v), want OK/pushed", delRep, err)
		}
		delLogBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read deliver hook log: %v", err)
		}
		delLog := string(delLogBytes)
		if gotCount := strings.Count(delLog, "pre-push|PROTECTED=1|BASE=release/next"); gotCount != 2 {
			t.Errorf("deliver hook log expected 2 pre-push calls with PROTECTED=1 & BASE=release/next (branch push + WIP delete), got %d:\n%s", gotCount, delLog)
		}
	})
}
