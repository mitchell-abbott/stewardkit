package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func ampleDisk(_ string) (float64, error) {
	return 80.0, nil
}

func boolPtr(b bool) *bool {
	return &b
}

func floatPtr(f float64) *float64 {
	return &f
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", cmdArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func initGitTestRepo(t *testing.T, repo, defaultBranch string) {
	t.Helper()
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	cmd := exec.Command("git", "init", "-b", defaultBranch, repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, string(out))
	}
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test User")
	runGitTest(t, repo, "config", "commit.gpgsign", "false")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "initial")
}

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir parent of %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func writeExecutableGhPair(t *testing.T, dir, shContent, cmdContent string) (shPath, cmdPath, resolvedSh, resolvedCmd string) {
	t.Helper()
	shPath = filepath.Join(dir, "gh")
	cmdPath = filepath.Join(dir, "gh.cmd")
	writeTestFile(t, shPath, shContent)
	writeTestFile(t, cmdPath, cmdContent)
	if runtime.GOOS != "windows" {
		for _, p := range []string{shPath, cmdPath} {
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatalf("chmod %s: %v", p, err)
			}
		}
	}
	var err error
	resolvedSh, err = fsutil.ResolvePathStrictCycles(shPath)
	if err != nil {
		t.Fatalf("resolve %s: %v", shPath, err)
	}
	resolvedCmd, err = fsutil.ResolvePathStrictCycles(cmdPath)
	if err != nil {
		t.Fatalf("resolve %s: %v", cmdPath, err)
	}
	return shPath, cmdPath, resolvedSh, resolvedCmd
}

func writeExcludedUserHome(t *testing.T, homeDir string, excludePaths ...string) string {
	t.Helper()
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatalf("mkdir exclHome: %v", err)
	}
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
	if err != nil {
		t.Fatalf("UserConfigPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatalf("mkdir ucPath parent: %v", err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.ExcludePaths = excludePaths
	ucOpts.Force = true
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}
	return homeDir
}

func setupDeliveryRepo(t *testing.T, deliveryMode, featureBranch string) (home, repo string) {
	t.Helper()
	tmp := t.TempDir()
	home = filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	repo = filepath.Join(tmp, "repo")
	if _, err := installer.InitRepo(context.Background(), repo, installer.InitOptions{
		DefaultBranch:         String("main"),
		DeliveryMode:          String(deliveryMode),
		RequireTestsDocParity: boolPtr(false),
		MinFreeDiskGB:         floatPtr(0.0),
	}); err != nil {
		t.Fatalf("InitRepo failed: %v", err)
	}
	writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 1\n")
	writeTestFile(t, filepath.Join(repo, "tests", "test_app.py"), "def test_run():\n    assert True\n")
	initGitTestRepo(t, repo, "main")

	if featureBranch != "main" {
		runGitTest(t, repo, "checkout", "-b", featureBranch)
		writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 2\n")
		runGitTest(t, repo, "add", "-A")
		runGitTest(t, repo, "commit", "-m", "feature commit")
	}
	return home, repo
}

func checksByName(list []checks.CheckResult) map[string]checks.CheckResult {
	out := make(map[string]checks.CheckResult, len(list))
	for _, c := range list {
		out[c.Name] = c
	}
	return out
}

func staticGhRunner(exitCode int, stdout, stderr string) GhRunner {
	return func(_ context.Context, _ []string, _ string) (*GhResult, error) {
		return &GhResult{
			ExitCode: exitCode,
			Stdout:   stdout,
			Stderr:   stderr,
		}, nil
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func TestCheckDelivery_GatesAndCIChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "pull-request", "feat/ship")
	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	// 1. Clean feature branch + green CheckRun & StatusContext -> PASS + exact check order & JSON schema
	greenPayload := mustJSON(t, map[string]any{
		"number":           42,
		"state":            "OPEN",
		"isDraft":          false,
		"baseRefName":      "main",
		"headRefOid":       headSHA,
		"mergeStateStatus": "CLEAN",
		"statusCheckRollup": []map[string]any{
			{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
			{"__typename": "StatusContext", "context": "ci/lint", "state": "SUCCESS"},
		},
	})
	t.Run("green_and_json_schema", func(t *testing.T) {
		t.Parallel()
		repGreen, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
			GhRunner:        staticGhRunner(0, greenPayload, ""),
		})
		if err != nil {
			t.Fatalf("CheckDelivery green failed: %v", err)
		}
		if !repGreen.OK {
			t.Fatalf("expected OK=true, got false; checks=%+v", repGreen.Checks)
		}
		if repGreen.PRNumber == nil || *repGreen.PRNumber != 42 {
			t.Fatalf("expected PRNumber=42, got %v", repGreen.PRNumber)
		}
		if repGreen.PRState == nil || *repGreen.PRState != "OPEN" {
			t.Fatalf("expected PRState=OPEN, got %v", repGreen.PRState)
		}
		if repGreen.PRBaseRef == nil || *repGreen.PRBaseRef != "main" {
			t.Fatalf("expected PRBaseRef=main, got %v", repGreen.PRBaseRef)
		}
		if repGreen.PRMergeState == nil || *repGreen.PRMergeState != "CLEAN" {
			t.Fatalf("expected PRMergeState=CLEAN, got %v", repGreen.PRMergeState)
		}

		gotNames := make([]string, 0, len(repGreen.Checks))
		for _, c := range repGreen.Checks {
			gotNames = append(gotNames, c.Name)
		}
		wantOrder := []string{
			"working_tree",
			"ephemeral_artifacts",
			"branch_target",
			"ahead_of_base",
			"ff_only_possible",
			"git_hygiene",
			"repo_sync",
			"tests_parity",
			"protected_files",
			"no_test_figures_in_docs",
			"specialist_generated_at",
			"repo_specialists_fresh",
			"intent_propagation",
			"global_zero_footprint",
			"unconfirmed_intent",
			"real_cases_only",
			"findings_hygiene",
			"secret_scan",
			"python_compat",
			"perf_prescreen",
			"dedup_prescreen",
			"disk_space",
			"remote_sync",
			"ci_checks",
			"sweep_receipt",
		}
		if !slices.Equal(gotNames, wantOrder) {
			t.Fatalf("check order mismatch:\ngot:  %v\nwant: %v", gotNames, wantOrder)
		}
		byName := checksByName(repGreen.Checks)
		if byName["ci_checks"].Status != checks.StatusPass || !strings.Contains(byName["ci_checks"].Detail, "2 passed") {
			t.Fatalf("unexpected ci_checks: %+v", byName["ci_checks"])
		}

		// Verify canonical JSON payload keys and non-nil empty arrays
		rawJSON, err := json.Marshal(repGreen.ToJSONPayload())
		if err != nil {
			t.Fatalf("marshal ToJSONPayload: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(rawJSON, &decoded); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		for _, key := range []string{
			"ok", "mode", "repo", "git_toplevel", "branch", "base_ref",
			"delivery_mode", "merge_strategy", "push_policy", "dirty", "dirty_files",
			"pr_number", "pr_state", "pr_base_ref", "pr_head_ref_oid", "pr_merge_state",
			"checks", "prescreen_findings",
		} {
			if _, exists := decoded[key]; !exists {
				t.Errorf("JSON payload missing key %q", key)
			}
		}
		if decoded["push_policy"] != config.DefaultGitPushPolicy {
			t.Errorf("JSON payload push_policy = %v, want %q", decoded["push_policy"], config.DefaultGitPushPolicy)
		}
		if repGreen.ToDict()["push_policy"] != config.DefaultGitPushPolicy {
			t.Errorf("ToDict push_policy = %v, want %q", repGreen.ToDict()["push_policy"], config.DefaultGitPushPolicy)
		}
		if arr, ok := decoded["dirty_files"].([]any); !ok || len(arr) != 0 {
			t.Errorf("expected dirty_files=[], got %#v", decoded["dirty_files"])
		}
		if arr, ok := decoded["prescreen_findings"].([]any); !ok || len(arr) != 0 {
			t.Errorf("expected prescreen_findings=[], got %#v", decoded["prescreen_findings"])
		}
	})

	// 2. Failing & 3. Pending CheckRun & StatusContext -> FAIL
	for _, tc := range []struct {
		label            string
		mergeStateStatus string
		rollup           []map[string]any
		wantSubstrs      []string
	}{
		{
			label:            "failing",
			mergeStateStatus: "UNSTABLE",
			rollup: []map[string]any{
				{"__typename": "CheckRun", "name": "unit-tests", "status": "COMPLETED", "conclusion": "FAILURE"},
				{"__typename": "StatusContext", "context": "security/scan", "state": "ERROR"},
			},
			wantSubstrs: []string{"unit-tests", "security/scan"},
		},
		{
			label:            "pending",
			mergeStateStatus: "BLOCKED",
			rollup: []map[string]any{
				{"__typename": "CheckRun", "name": "build-linux", "status": "IN_PROGRESS", "conclusion": nil},
				{"__typename": "StatusContext", "context": "deploy/preview", "state": "PENDING"},
			},
			wantSubstrs: []string{"build-linux", "deploy/preview"},
		},
	} {
		t.Run("ci_"+tc.label, func(t *testing.T) {
			t.Parallel()
			payload := mustJSON(t, map[string]any{
				"number":            42,
				"state":             "OPEN",
				"baseRefName":       "main",
				"headRefOid":        headSHA,
				"mergeStateStatus":  tc.mergeStateStatus,
				"statusCheckRollup": tc.rollup,
			})
			repCase, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    staticGhRunner(0, payload, ""),
			})
			if err != nil {
				t.Fatalf("CheckDelivery %s CI err: %v", tc.label, err)
			}
			if repCase.OK {
				t.Fatalf("expected OK=false on %s CI", tc.label)
			}
			ciCheck := checksByName(repCase.Checks)["ci_checks"]
			if ciCheck.Status != checks.StatusFail {
				t.Fatalf("unexpected %s ci_checks: %+v", tc.label, ciCheck)
			}
			for _, want := range tc.wantSubstrs {
				if !strings.Contains(ciCheck.Detail, want) {
					t.Fatalf("unexpected %s ci_checks: %+v", tc.label, ciCheck)
				}
			}
		})
	}

	// 4. CLOSED & MERGED PRs -> FAIL
	for _, st := range []string{"CLOSED", "MERGED"} {
		t.Run("pr_state_"+st, func(t *testing.T) {
			t.Parallel()
			payload := mustJSON(t, map[string]any{
				"number":           42,
				"state":            st,
				"isDraft":          false,
				"baseRefName":      "main",
				"headRefOid":       headSHA,
				"mergeStateStatus": "CLEAN",
				"statusCheckRollup": []map[string]any{
					{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
				},
			})
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    staticGhRunner(0, payload, ""),
			})
			if err != nil {
				t.Fatalf("state=%s err: %v", st, err)
			}
			if rep.OK {
				t.Fatalf("expected OK=false for state=%s", st)
			}
			ci := checksByName(rep.Checks)["ci_checks"]
			if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "not OPEN") {
				t.Fatalf("state=%s unexpected ci_checks: %+v", st, ci)
			}
		})
	}

	// 5. Draft PRs (isDraft=true or mergeStateStatus=DRAFT) -> FAIL
	for i, draftCase := range []map[string]any{
		{
			"number": 42, "state": "OPEN", "isDraft": true, "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": "CLEAN",
			"statusCheckRollup": []map[string]any{{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"}},
		},
		{
			"number": 42, "state": "OPEN", "isDraft": false, "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": "DRAFT",
			"statusCheckRollup": []map[string]any{{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"}},
		},
	} {
		t.Run("draft_"+strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    staticGhRunner(0, mustJSON(t, draftCase), ""),
			})
			if err != nil {
				t.Fatalf("draft err: %v", err)
			}
			if rep.OK {
				t.Fatalf("expected OK=false for draft PR")
			}
			ci := checksByName(rep.Checks)["ci_checks"]
			if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "draft") {
				t.Fatalf("unexpected draft ci_checks: %+v", ci)
			}
		})
	}

	// 6. Bad mergeStateStatus (DIRTY, UNSTABLE, BLOCKED) -> FAIL even with passing check
	for _, badState := range []string{"DIRTY", "UNSTABLE", "BLOCKED"} {
		t.Run("merge_state_"+badState, func(t *testing.T) {
			t.Parallel()
			payload := mustJSON(t, map[string]any{
				"number": 42, "state": "OPEN", "isDraft": false, "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": badState,
				"statusCheckRollup": []map[string]any{{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"}},
			})
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    staticGhRunner(0, payload, ""),
			})
			if err != nil {
				t.Fatalf("mergeState=%s err: %v", badState, err)
			}
			if rep.OK {
				t.Fatalf("expected OK=false for mergeStateStatus=%s", badState)
			}
			ci := checksByName(rep.Checks)["ci_checks"]
			if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, badState) {
				t.Fatalf("unexpected mergeState=%s ci_checks: %+v", badState, ci)
			}
		})
	}

	// 7. Malformed statusCheckRollup (non-list and non-object entry) -> FAIL
	t.Run("malformed_non_list_rollup", func(t *testing.T) {
		t.Parallel()
		malformedNonList := mustJSON(t, map[string]any{
			"number": 42, "state": "OPEN", "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": "CLEAN",
			"statusCheckRollup": map[string]any{"not": "a list"},
		})
		repML, err := CheckDelivery(ctx, repo, DeliveryOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    staticGhRunner(0, malformedNonList, ""),
		})
		if err != nil || repML.OK || checksByName(repML.Checks)["ci_checks"].Status != checks.StatusFail {
			t.Fatalf("expected FAIL on non-list statusCheckRollup; err=%v rep=%+v", err, repML)
		}
	})

	t.Run("malformed_entry_rollup", func(t *testing.T) {
		t.Parallel()
		malformedEntry := mustJSON(t, map[string]any{
			"number": 42, "state": "OPEN", "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": "CLEAN",
			"statusCheckRollup": []any{"not-a-dict"},
		})
		repME, err := CheckDelivery(ctx, repo, DeliveryOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    staticGhRunner(0, malformedEntry, ""),
		})
		if err != nil || repME.OK {
			t.Fatalf("expected FAIL on malformed rollup entry; err=%v", err)
		}
		if !strings.Contains(checksByName(repME.Checks)["ci_checks"].Detail, "(malformed status entry)") {
			t.Fatalf("unexpected malformed entry detail: %+v", checksByName(repME.Checks)["ci_checks"])
		}
	})

	// 8. Empty rollup: CLEAN, UNKNOWN, and BEHIND all FAIL closed (OK=false) under pull-request without --skip-ci
	t.Run("empty_clean_rollup", func(t *testing.T) {
		t.Parallel()
		emptyClean := mustJSON(t, map[string]any{
			"number": 42, "state": "OPEN", "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": "CLEAN",
			"statusCheckRollup": []any{},
		})
		repEC, err := CheckDelivery(ctx, repo, DeliveryOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    staticGhRunner(0, emptyClean, ""),
		})
		if err != nil || repEC.OK || checksByName(repEC.Checks)["ci_checks"].Status != checks.StatusFail {
			t.Fatalf("expected FAIL+!OK on empty CLEAN rollup; err=%v ok=%v ci=%+v", err, repEC.OK, checksByName(repEC.Checks)["ci_checks"])
		}
	})

	for _, badEmpty := range []string{"UNKNOWN", "BEHIND"} {
		t.Run("empty_"+badEmpty+"_rollup", func(t *testing.T) {
			t.Parallel()
			payload := mustJSON(t, map[string]any{
				"number": 42, "state": "OPEN", "baseRefName": "main", "headRefOid": headSHA, "mergeStateStatus": badEmpty,
				"statusCheckRollup": []any{},
			})
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    staticGhRunner(0, payload, ""),
			})
			if err != nil || rep.OK || checksByName(rep.Checks)["ci_checks"].Status != checks.StatusFail {
				t.Fatalf("expected FAIL on empty %s rollup; err=%v ci=%+v", badEmpty, err, checksByName(rep.Checks)["ci_checks"])
			}
		})
	}

	// 9. Base branch mismatch -> FAIL closed (OK=false)
	t.Run("base_branch_mismatch", func(t *testing.T) {
		t.Parallel()
		mismatchPayload := mustJSON(t, map[string]any{
			"number": 42, "state": "OPEN", "baseRefName": "release/next", "headRefOid": headSHA, "mergeStateStatus": "CLEAN",
			"statusCheckRollup": []map[string]any{{"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"}},
		})
		repMis, err := CheckDelivery(ctx, repo, DeliveryOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			GhRunner:    staticGhRunner(0, mismatchPayload, ""),
		})
		if err != nil || repMis.OK {
			t.Fatalf("expected OK=false on base mismatch; err=%v ok=%v", err, repMis.OK)
		}
		ciMis := checksByName(repMis.Checks)["ci_checks"]
		if ciMis.Status != checks.StatusFail || !strings.Contains(ciMis.Detail, "release/next") {
			t.Fatalf("unexpected base mismatch ci_checks: %+v", ciMis)
		}
	})

	// 10. Missing gh, exec.ErrNotFound, no open PR, invalid JSON, timeout -> FAIL closed (OK=false)
	failClosedCases := []struct {
		name   string
		runner GhRunner
		substr string
	}{
		{
			name:   "nil result (missing gh)",
			runner: func(_ context.Context, _ []string, _ string) (*GhResult, error) { return nil, nil },
			substr: "gh CLI not installed",
		},
		{
			name:   "exec.ErrNotFound",
			runner: func(_ context.Context, _ []string, _ string) (*GhResult, error) { return nil, exec.ErrNotFound },
			substr: "gh CLI not installed",
		},
		{
			name:   "no open PR",
			runner: staticGhRunner(1, "", "no pull requests found for branch"),
			substr: "no open PR found",
		},
		{
			name:   "empty stdout exit 0",
			runner: staticGhRunner(0, "   ", ""),
			substr: "no open PR found",
		},
		{
			name:   "gh non-zero other error",
			runner: staticGhRunner(1, "", "HTTP 401: Bad credentials"),
			substr: "gh pr view failed (exit 1)",
		},
		{
			name:   "invalid JSON",
			runner: staticGhRunner(0, "{not valid json", ""),
			substr: "invalid JSON",
		},
		{
			name:   "non-object JSON",
			runner: staticGhRunner(0, "[1, 2, 3]", ""),
			substr: "unexpected JSON payload",
		},
		{
			name:   "timeout",
			runner: func(_ context.Context, _ []string, _ string) (*GhResult, error) { return nil, context.DeadlineExceeded },
			substr: "timed out after 15s",
		},
	}
	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    tc.runner,
			})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if rep.OK {
				t.Fatalf("expected OK=false for %s", tc.name)
			}
			ci := checksByName(rep.Checks)["ci_checks"]
			if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, tc.substr) {
				t.Fatalf("expected FAIL containing %q, got %+v", tc.substr, ci)
			}
		})
	}

	// 11. --skip-ci -> PASS without calling ghRunner
	t.Run("skip_ci_no_gh_call", func(t *testing.T) {
		t.Parallel()
		called := false
		shouldNotRun := func(_ context.Context, _ []string, _ string) (*GhResult, error) {
			called = true
			return &GhResult{ExitCode: 0, Stdout: greenPayload}, nil
		}
		repSkip, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
			GhRunner:        shouldNotRun,
		})
		if err != nil || !repSkip.OK || called {
			t.Fatalf("expected skip-ci PASS without calling gh; err=%v ok=%v called=%v", err, repSkip.OK, called)
		}
		if !strings.Contains(checksByName(repSkip.Checks)["ci_checks"].Detail, "skipped via --skip-ci") {
			t.Fatalf("unexpected skip-ci detail: %+v", checksByName(repSkip.Checks)["ci_checks"])
		}
	})

	// 12-16. Mutating working tree, staged blocked glob, branch target, direct-merge, and bad base refs
	// run in an isolated repo so the read-only subtests above never observe mutations.
	t.Run("working_tree_branch_direct_merge_and_bad_base", func(t *testing.T) {
		t.Parallel()
		mHome, mRepo := setupDeliveryRepo(t, "pull-request", "feat/ship")
		called := false
		shouldNotRun := func(_ context.Context, _ []string, _ string) (*GhResult, error) {
			called = true
			return &GhResult{ExitCode: 0, Stdout: greenPayload}, nil
		}

		// 12. Dirty working tree -> FAIL working_tree
		untracked := filepath.Join(mRepo, "untracked.tmp")
		writeTestFile(t, untracked, "dirty\n")
		repDirty, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
			SkipCI:      true,
			HomeDir:     mHome,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || repDirty.OK || !repDirty.Dirty || len(repDirty.DirtyFiles) != 1 {
			t.Fatalf("expected dirty failure; err=%v rep=%+v", err, repDirty)
		}
		if checksByName(repDirty.Checks)["working_tree"].Status != checks.StatusFail {
			t.Fatalf("expected working_tree FAIL, got %+v", checksByName(repDirty.Checks)["working_tree"])
		}
		_ = os.Remove(untracked)

		// 13. Blocked staged glob (.env) -> FAIL git_hygiene
		envFile := filepath.Join(mRepo, ".env")
		writeTestFile(t, envFile, "SECRET=1\n")
		runGitTest(t, mRepo, "add", ".env")
		repBlocked, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
			SkipCI:      true,
			HomeDir:     mHome,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || repBlocked.OK || checksByName(repBlocked.Checks)["git_hygiene"].Status != checks.StatusFail {
			t.Fatalf("expected git_hygiene FAIL for staged .env; err=%v ci=%+v", err, checksByName(repBlocked.Checks)["git_hygiene"])
		}
		runGitTest(t, mRepo, "reset", "HEAD", "--", ".env")
		_ = os.Remove(envFile)

		// 14. Default branch and detached HEAD -> FAIL branch_target
		runGitTest(t, mRepo, "checkout", "main")
		repMain, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
			SkipCI:      true,
			HomeDir:     mHome,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || repMain.OK || checksByName(repMain.Checks)["branch_target"].Status != checks.StatusFail {
			t.Fatalf("expected branch_target FAIL on main; err=%v", err)
		}

		headSHA := runGitTest(t, mRepo, "rev-parse", "HEAD")
		runGitTest(t, mRepo, "checkout", "--detach", headSHA)
		repDetached, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
			SkipCI:      true,
			HomeDir:     mHome,
			DiskUsageFn: ampleDisk,
		})
		if err != nil || repDetached.OK {
			t.Fatalf("expected FAIL on detached HEAD; err=%v", err)
		}
		bt := checksByName(repDetached.Checks)["branch_target"]
		if bt.Status != checks.StatusFail || !strings.Contains(bt.Detail, "detached HEAD") {
			t.Fatalf("unexpected detached branch_target: %+v", bt)
		}
		runGitTest(t, mRepo, "checkout", "feat/ship")

		// 15. direct-merge skips CI check cleanly without invoking gh
		cfg, err := config.Load(ctx, mRepo, config.LoadOptions{HomeDir: mHome})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Git.DeliveryMode = "direct-merge"
		if _, err := config.WriteConfig(mRepo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig: %v", err)
		}
		runGitTest(t, mRepo, "add", "-A")
		runGitTest(t, mRepo, "commit", "-m", "switch to direct-merge")

		repDirect, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
			SkipSweepVerify: true,
			HomeDir:         mHome,
			DiskUsageFn:     ampleDisk,
			GhRunner:        shouldNotRun,
		})
		if err != nil || !repDirect.OK || called {
			t.Fatalf("expected direct-merge PASS without gh; err=%v ok=%v called=%v", err, repDirect.OK, called)
		}
		if !strings.Contains(checksByName(repDirect.Checks)["ci_checks"].Detail, "direct-merge") {
			t.Fatalf("unexpected direct-merge ci_checks: %+v", checksByName(repDirect.Checks)["ci_checks"])
		}

		// 16. Invalid base refs -> DeliveryError
		for _, badBase := range []string{"", "--evil", "bad ref", "does-not-exist-ref"} {
			_, err := CheckDelivery(ctx, mRepo, DeliveryOptions{
				BaseRef:     String(badBase),
				SkipCI:      true,
				HomeDir:     mHome,
				DiskUsageFn: ampleDisk,
			})
			var dErr *DeliveryError
			if !errors.As(err, &dErr) {
				t.Fatalf("expected DeliveryError for bad base %q, got %T (%v)", badBase, err, err)
			}
		}
	})
}

func TestCheckDelivery_ModesProtectedSecretsAndPrescreens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("global_excluded_and_non_git", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatalf("mkdir home: %v", err)
		}

		// 1. Global Mode works cleanly
		gRepo := filepath.Join(tmp, "global_repo")
		writeTestFile(t, filepath.Join(gRepo, "app.py"), "x = 1\n")
		initGitTestRepo(t, gRepo, "main")
		runGitTest(t, gRepo, "checkout", "-b", "feat/global")
		writeTestFile(t, filepath.Join(gRepo, "app.py"), "x = 2\n")
		runGitTest(t, gRepo, "add", "-A")
		runGitTest(t, gRepo, "commit", "-m", "global change")

		repGlobal, err := CheckDelivery(ctx, gRepo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil || !repGlobal.OK || repGlobal.Mode != config.ModeGlobal {
			t.Fatalf("expected global mode PASS; err=%v rep=%+v", err, repGlobal)
		}
		gByName := checksByName(repGlobal.Checks)
		if !strings.Contains(gByName["repo_sync"].Detail, "global mode") {
			t.Errorf("expected global mode repo_sync skip, got %+v", gByName["repo_sync"])
		}
		if !strings.Contains(gByName["protected_files"].Detail, "global mode") {
			t.Errorf("expected global mode protected_files skip, got %+v", gByName["protected_files"])
		}
		if !strings.Contains(gByName["no_test_figures_in_docs"].Detail, "global mode") {
			t.Errorf("expected global mode no_test_figures_in_docs skip, got %+v", gByName["no_test_figures_in_docs"])
		}

		// 2. Excluded Mode -> DeliveryError
		exclHome := writeExcludedUserHome(t, filepath.Join(tmp, "excl_home"), gRepo)
		_, err = CheckDelivery(ctx, gRepo, DeliveryOptions{SkipCI: true, HomeDir: exclHome})
		var dErr *DeliveryError
		if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "excluded") {
			t.Fatalf("expected excluded DeliveryError, got %v", err)
		}

		// 3. Non-git directory -> DeliveryError
		nonGit := filepath.Join(tmp, "not_git")
		if err := os.MkdirAll(nonGit, 0o755); err != nil {
			t.Fatalf("mkdir nonGit: %v", err)
		}
		_, err = CheckDelivery(ctx, nonGit, DeliveryOptions{SkipCI: true, HomeDir: home})
		if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "not a git repository") {
			t.Fatalf("expected not a git repository DeliveryError, got %v", err)
		}
	})

	// 4. Protected files, secret scan failure + redaction, NoPrescreens, disk space failure
	t.Run("protected_secrets_and_prescreens", func(t *testing.T) {
		t.Parallel()
		home2, repo2 := setupDeliveryRepo(t, "direct-merge", "feat/bar-checks")
		cfg2, err := config.Load(ctx, repo2, config.LoadOptions{HomeDir: home2})
		if err != nil {
			t.Fatalf("config.Load repo2: %v", err)
		}
		cfg2.Bar.ProtectedFiles = []string{"src/app.py"}
		cfg2.Hygiene.MinFreeDiskGB = 10.0
		if _, err := config.WriteConfig(repo2, cfg2, false); err != nil {
			t.Fatalf("WriteConfig repo2: %v", err)
		}
		// Construct a synthetic secret token at runtime so no literal token exists in test source.
		fakeToken := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)
		writeTestFile(t, filepath.Join(repo2, "src", "leak.py"), "TOKEN = \""+fakeToken+"\"\n")
		runGitTest(t, repo2, "add", "-A")
		runGitTest(t, repo2, "commit", "-m", "add protected change and synthetic token")

		// Without AllowProtected, with low disk, with prescreens -> protected_files, secret_scan, disk_space FAIL
		repFailAll, err := CheckDelivery(ctx, repo2, DeliveryOptions{
			SkipCI:  true,
			HomeDir: home2,
			DiskUsageFn: func(_ string) (float64, error) {
				return 1.5, nil
			},
		})
		if err != nil {
			t.Fatalf("CheckDelivery repo2 err: %v", err)
		}
		if repFailAll.OK {
			t.Fatalf("expected OK=false")
		}
		bn := checksByName(repFailAll.Checks)
		if bn["protected_files"].Status != checks.StatusFail {
			t.Errorf("expected protected_files FAIL, got %+v", bn["protected_files"])
		}
		if bn["secret_scan"].Status != checks.StatusFail {
			t.Errorf("expected secret_scan FAIL, got %+v", bn["secret_scan"])
		}
		if bn["disk_space"].Status != checks.StatusFail {
			t.Errorf("expected disk_space FAIL, got %+v", bn["disk_space"])
		}
		if len(repFailAll.PrescreenFindings) == 0 {
			t.Errorf("expected non-empty PrescreenFindings")
		}
		// Verify ToJSONPayload & ToDict NEVER echo the raw secret token
		payloadBytes, err := json.Marshal(repFailAll.ToJSONPayload())
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		if strings.Contains(string(payloadBytes), fakeToken) {
			t.Fatalf("ToJSONPayload leaked raw secret token!")
		}
		dictBytes, err := json.Marshal(repFailAll.ToDict())
		if err != nil {
			t.Fatalf("marshal ToDict: %v", err)
		}
		if strings.Contains(string(dictBytes), fakeToken) {
			t.Fatalf("ToDict leaked raw secret token!")
		}

		// With AllowProtected + NoPrescreens + ampleDisk -> PASS (protected_files WARN, no prescreen checks)
		repAllowed, err := CheckDelivery(ctx, repo2, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			AllowProtected:  true,
			NoPrescreens:    true,
			HomeDir:         home2,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery AllowProtected err: %v", err)
		}
		if !repAllowed.OK {
			t.Fatalf("expected OK=true with AllowProtected+NoPrescreens; checks=%+v", repAllowed.Checks)
		}
		bn2 := checksByName(repAllowed.Checks)
		if bn2["protected_files"].Status != checks.StatusWarn {
			t.Errorf("expected protected_files WARN, got %+v", bn2["protected_files"])
		}
		if _, exists := bn2["secret_scan"]; exists {
			t.Errorf("expected secret_scan omitted when NoPrescreens=true")
		}
	})

	t.Run("specialist_generated_at_gate", func(t *testing.T) {
		t.Parallel()
		specHome, specRepo := setupDeliveryRepo(t, "pull-request", "main")
		cfg, err := config.Load(ctx, specRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Specialists.Storage = "repo"
		cfg.Specialists.RepoDir = ".stewardkit/specialists"
		if _, err := config.WriteConfig(specRepo, cfg, false); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(specRepo, "go.mod"), "module example.com/deliveryspec\n\ngo 1.24.0\n")
		pkt, err := skills.InspectRepoContext(ctx, specRepo, cfg, skills.TailorContextOptions{})
		if err != nil {
			t.Fatal(err)
		}
		fp := pkt.Fingerprint
		baseGenAt := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
		updatedGenAt := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)

		writeTestFile(t, filepath.Join(specRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, fp.StackManifestHash, fp.RulesHash, baseGenAt, false))
		runGitTest(t, specRepo, "add", ".")
		runGitTest(t, specRepo, "commit", "-m", "enable repo storage and add specialist")

		runGitTest(t, specRepo, "checkout", "-b", "feat/spec-delivery")
		// Violating frontmatter-only generated_at bump -> CheckDelivery FAILS even with AllowProtected=true
		writeTestFile(t, filepath.Join(specRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, fp.StackManifestHash, fp.RulesHash, updatedGenAt, false))
		runGitTest(t, specRepo, "add", ".stewardkit/specialists/backend/SKILL.md")
		runGitTest(t, specRepo, "commit", "-m", "bump generated_at without body change")
		assertDeliveryCheckStatus(t, ctx, specRepo, specHome, true, false, "specialist_generated_at", checks.StatusFail, "violating bump")

		// Compliant body edit + valid RFC3339 generated_at -> CheckDelivery PASSES
		writeTestFile(t, filepath.Join(specRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, fp.StackManifestHash, fp.RulesHash, updatedGenAt, true))
		runGitTest(t, specRepo, "add", ".stewardkit/specialists/backend/SKILL.md")
		runGitTest(t, specRepo, "commit", "-m", "update body along with generated_at")
		assertDeliveryCheckStatus(t, ctx, specRepo, specHome, false, true, "specialist_generated_at", checks.StatusPass, "compliant body edit")

		// Clean tree with 0 specialist changes (hits 0-extra-git-spawn fast path) -> PASS
		runGitTest(t, specRepo, "checkout", "-b", "feat/clean-no-spec", "main")
		writeTestFile(t, filepath.Join(specRepo, "notes.txt"), "non-specialist change\n")
		runGitTest(t, specRepo, "add", "notes.txt")
		runGitTest(t, specRepo, "commit", "-m", "non-specialist commit")
		assertDeliveryCheckStatus(t, ctx, specRepo, specHome, false, true, "specialist_generated_at", checks.StatusPass, "clean non-specialist commit")

		// Dirty uncommitted violating specialist edit -> specialist_generated_at FAILS via HasWorktreeChanges
		writeTestFile(t, filepath.Join(specRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, fp.StackManifestHash, fp.RulesHash, updatedGenAt, false))
		bnDirty := assertDeliveryCheckStatus(t, ctx, specRepo, specHome, false, false, "specialist_generated_at", checks.StatusFail, "dirty specialist violation")
		if bnDirty["working_tree"].Status != checks.StatusFail {
			t.Fatalf("expected working_tree FAIL on dirty specialist violation, got wt=%+v", bnDirty["working_tree"])
		}

		// Monorepo subdirectory CheckDelivery via CheckSpecialistGeneratedAtWithResolvedGit
		monoBase := t.TempDir()
		monoHome := filepath.Join(monoBase, "home")
		if err := os.MkdirAll(monoHome, 0o755); err != nil {
			t.Fatal(err)
		}
		monoTop := filepath.Join(monoBase, "mono")
		if err := os.MkdirAll(monoTop, 0o755); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, monoTop, "init", "-b", "main")
		runGitTest(t, monoTop, "config", "user.email", "test@example.com")
		runGitTest(t, monoTop, "config", "user.name", "Test User")
		monoSub := filepath.Join(monoTop, "packages", "svc")
		monoCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		monoCfg.Git.DefaultBranch = "main"
		monoCfg.Git.DeliveryMode = "pull-request"
		monoCfg.Bar.RequireTestsDocParity = false
		monoCfg.Bar.NoTestFiguresInDocs = false
		monoCfg.Tests.CheckDocReaders = false
		monoCfg.Specialists.Storage = "repo"
		monoCfg.Specialists.RepoDir = ".stewardkit/specialists"
		if _, err := config.WriteConfig(monoSub, monoCfg, false); err != nil {
			t.Fatal(err)
		}
		if _, err := installer.SyncRepo(ctx, monoSub, installer.SyncOptions{}); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(monoSub, "go.mod"), "module example.com/monosvc\n\ngo 1.24.0\n")
		monoPkt, err := skills.InspectRepoContext(ctx, monoSub, monoCfg, skills.TailorContextOptions{})
		if err != nil {
			t.Fatal(err)
		}
		monoFP := monoPkt.Fingerprint
		writeTestFile(t, filepath.Join(monoSub, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(monoFP.StewardKitVersion, monoFP.StackManifestHash, monoFP.RulesHash, baseGenAt, false))
		runGitTest(t, monoTop, "add", ".")
		runGitTest(t, monoTop, "commit", "-m", "initial mono delivery specialist")
		runGitTest(t, monoTop, "checkout", "-b", "feat/mono-delivery-spec")
		writeTestFile(t, filepath.Join(monoSub, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(monoFP.StewardKitVersion, monoFP.StackManifestHash, monoFP.RulesHash, updatedGenAt, false))
		runGitTest(t, monoTop, "add", ".")
		runGitTest(t, monoTop, "commit", "-m", "violating mono bump")
		assertDeliveryCheckStatus(t, ctx, monoSub, monoHome, false, false, "specialist_generated_at", checks.StatusFail, "monorepo violating bump")

		writeTestFile(t, filepath.Join(monoSub, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(monoFP.StewardKitVersion, monoFP.StackManifestHash, monoFP.RulesHash, updatedGenAt, true))
		runGitTest(t, monoTop, "add", ".")
		runGitTest(t, monoTop, "commit", "-m", "compliant mono body edit")
		assertDeliveryCheckStatus(t, ctx, monoSub, monoHome, false, true, "specialist_generated_at", checks.StatusPass, "monorepo compliant edit")
	})

	t.Run("repo_specialists_fresh_and_intent_propagation_gates", func(t *testing.T) {
		t.Parallel()
		dHome, dRepo := setupDeliveryRepo(t, "pull-request", "main")
		cfg, err := config.Load(ctx, dRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Specialists.Storage = "repo"
		cfg.Specialists.RepoDir = ".stewardkit/specialists"
		cfg.Docs.Intent = "docs/intent.md"
		cfg.Docs.HowItWorks = "docs/how-it-works.md"
		if _, err := config.WriteConfig(dRepo, cfg, false); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(dRepo, "go.mod"), "module example.com/deliveryfresh\n\ngo 1.24.0\n")
		writeTestFile(t, filepath.Join(dRepo, "README.md"), "# Delivery Repo\nInitial.\n")
		writeTestFile(t, filepath.Join(dRepo, "docs/how-it-works.md"), "# How It Works\nInitial.\n")
		pkt, err := skills.InspectRepoContext(ctx, dRepo, cfg, skills.TailorContextOptions{})
		if err != nil {
			t.Fatal(err)
		}
		fp := pkt.Fingerprint
		staleTTLGenAt := time.Now().UTC().Add(-(45 * 24 * time.Hour)).Format(time.RFC3339)

		// Commit stale_ttl (>30d) valid specialist on main -> PASS (no time bomb!)
		writeTestFile(t, filepath.Join(dRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, fp.StackManifestHash, fp.RulesHash, staleTTLGenAt, false))
		runGitTest(t, dRepo, "add", ".")
		runGitTest(t, dRepo, "commit", "-m", "add valid stale_ttl specialist and docs")

		// 1. Clean branch with stale_ttl specialist and untouched intent -> PASS
		runGitTest(t, dRepo, "checkout", "-b", "feat/delivery-fresh")
		writeTestFile(t, filepath.Join(dRepo, "app.go"), "package main\nfunc main() {}\n")
		runGitTest(t, dRepo, "add", "app.go")
		runGitTest(t, dRepo, "commit", "-m", "add app")
		bnTTL := assertDeliveryCheckStatus(t, ctx, dRepo, dHome, false, true, "repo_specialists_fresh", checks.StatusPass, "stale_ttl")
		if bnTTL["intent_propagation"].Status != checks.StatusPass {
			t.Fatalf("expected PASS on stale_ttl untouched intent, got intent=%+v", bnTTL["intent_propagation"])
		}

		// 2. Stale fingerprint -> FAIL even with AllowProtected=true (mentions sync-metadata)
		writeTestFile(t, filepath.Join(dRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(fp.StewardKitVersion, strings.Repeat("e", 64), fp.RulesHash, staleTTLGenAt, false))
		runGitTest(t, dRepo, "add", ".stewardkit/specialists/backend/SKILL.md")
		runGitTest(t, dRepo, "commit", "-m", "stale specialist hash")
		bnStale := assertDeliveryCheckStatus(t, ctx, dRepo, dHome, true, false, "repo_specialists_fresh", checks.StatusFail, "stale_fingerprint")
		if !strings.Contains(bnStale["repo_specialists_fresh"].Detail, "stewardkit skills sync-metadata") {
			t.Fatalf("expected delivery FAIL detail mentioning sync-metadata, got check=%+v", bnStale["repo_specialists_fresh"])
		}

		// 3. Edit docs/intent.md (and sync specialist rules_hash for the updated intent); test intent_propagation FAIL -> WARN -> PASS on clean delivery trees
		writeTestFile(t, filepath.Join(dRepo, "docs/intent.md"), "# Intent\nUpdated intent alone.\n")
		pktUpdated, err := skills.InspectRepoContext(ctx, dRepo, cfg, skills.TailorContextOptions{})
		if err != nil {
			t.Fatalf("re-inspect repo context after docs/intent.md edit: %v", err)
		}
		writeTestFile(t, filepath.Join(dRepo, ".stewardkit/specialists/backend/SKILL.md"),
			renderValidDeliverySkill(pktUpdated.Fingerprint.StewardKitVersion, pktUpdated.Fingerprint.StackManifestHash, pktUpdated.Fingerprint.RulesHash, staleTTLGenAt, false))
		runGitTest(t, dRepo, "add", ".stewardkit/specialists/backend/SKILL.md", "docs/intent.md")
		runGitTest(t, dRepo, "commit", "-m", "edit intent alone")
		assertDeliveryCheckStatus(t, ctx, dRepo, dHome, true, false, "intent_propagation", checks.StatusFail, "intent alone")

		// Update README.md only -> WARN (non-blocking: OK=true when AllowProtected=true)
		writeTestFile(t, filepath.Join(dRepo, "README.md"), "# Delivery Repo\nUpdated readme.\n")
		runGitTest(t, dRepo, "add", "README.md")
		runGitTest(t, dRepo, "commit", "-m", "propagate to README only")
		assertDeliveryCheckStatus(t, ctx, dRepo, dHome, true, true, "intent_propagation", checks.StatusWarn, "intent+README")

		// Update docs/how-it-works.md -> PASS
		writeTestFile(t, filepath.Join(dRepo, "docs/how-it-works.md"), "# How It Works\nUpdated architecture.\n")
		runGitTest(t, dRepo, "add", "docs/how-it-works.md")
		runGitTest(t, dRepo, "commit", "-m", "propagate to how-it-works")
		assertDeliveryCheckStatus(t, ctx, dRepo, dHome, true, true, "intent_propagation", checks.StatusPass, "intent+both")
	})
}

func renderValidDeliverySkill(ver, stackHash, rulesHash, genAt string, edited bool) string {
	extra := ""
	if edited {
		extra = " Updated backend guidance."
	}
	return "---\n" +
		"name: stewardkit-tailored-backend\n" +
		"description: \"Repo-tailored backend specialist grounded in Go 1.24 (go.mod) and StewardKit Hard Bans\"\n" +
		"tailored: true\n" +
		"domain: backend\n" +
		"stewardkit_version: \"" + ver + "\"\n" +
		"stack_manifest_hash: \"" + stackHash + "\"\n" +
		"rules_hash: \"" + rulesHash + "\"\n" +
		"generated_at: \"" + genAt + "\"\n" +
		"---\n\n" +
		"## Scope & Stack Context\n\n" +
		"- Ground all backend work in Go 1.24 (`go.mod`), `AGENTS.md`, and repository intent.\n" +
		"- Verify changes with `go test -race ./...` and `go vet ./...` while keeping `CGO_ENABLED=0` static portability." + extra + "\n\n" +
		"## Core Invariants & Architecture Rules\n\n" +
		"- Enforce fail-closed validation, deterministic sorted outputs, and narrow package boundaries across all backend paths.\n" +
		"- Propagate `context.Context` cancellation and explicit timeouts through every subprocess and I/O operation.\n\n" +
		"## Domain Failure Modes & Anti-Patterns\n\n" +
		"- Operate strictly read-only during reviews: never edit repository files, never run git commit or push, and never read `.git/` directly.\n" +
		"- Avoid partial fixes that leave sibling defect instances unaddressed; eliminate the full failure class in one round.\n\n" +
		"## Security & Performance Pitfalls\n\n" +
		"- Enforce secret redaction on logs and error text; never embed real credentials (use placeholders like `API_TOKEN=${API_TOKEN}`).\n" +
		"- Prevent ReDoS with linear-time RE2 patterns, bound all file reads, and reject symlinks, NTFS junctions, and FIFOs.\n\n" +
		"## Testing & Verification Idioms\n\n" +
		"- Write hermetic table-driven regression tests covering boundary conditions, `-race`, and negative security paths.\n" +
		"- Run `go vet ./...`, `go test -race ./...`, and `stewardkit check-tests` to confirm 1:1 `docs/tests.md` parity.\n\n" +
		"## Workflow & Bar Guardrails\n\n" +
		"- NEVER bypass Hard Bans, never skip independent triage, never force-push, and never weaken safety guards.\n" +
		"- Never edit `bar.protected_files` without explicit owner approval, and never merge PRs before required CI passes.\n"
}

func assertDeliveryCheckStatus(
	t *testing.T,
	ctx context.Context,
	repo, home string,
	allowProtected bool,
	wantOK bool,
	checkName string,
	wantStatus string,
	label string,
) map[string]checks.CheckResult {
	t.Helper()
	rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		AllowProtected:  allowProtected,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery %s: %v", label, err)
	}
	bn := checksByName(rep.Checks)
	if rep.OK != wantOK || bn[checkName].Status != wantStatus {
		t.Fatalf("CheckDelivery %s: got ok=%v (want %v) %s=%+v (want %s) all=%+v",
			label, rep.OK, wantOK, checkName, bn[checkName], wantStatus, rep.Checks)
	}
	return bn
}

func TestResolveGhExecutable_Security(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	fakeCwdBin := filepath.Join(tmp, "fake_repo_cwd")
	safeBin := filepath.Join(tmp, "safe_bin")
	if err := os.MkdirAll(fakeCwdBin, 0o755); err != nil {
		t.Fatalf("mkdir fakeCwdBin: %v", err)
	}
	if err := os.MkdirAll(safeBin, 0o755); err != nil {
		t.Fatalf("mkdir safeBin: %v", err)
	}

	localGh, localGhCmd, _, _ := writeExecutableGhPair(t, fakeCwdBin, "#!/bin/sh\nexit 0\n", "@echo off\r\nexit /b 0\r\n")
	_, _, resolvedSafeGh, resolvedSafeGhCmd := writeExecutableGhPair(t, safeBin, "#!/bin/sh\nexit 0\n", "@echo off\r\nexit /b 0\r\n")

	// 1. PATH containing ONLY fakeCwdBin -> "" (blocks repo-local binaries)
	if got := ResolveGhExecutable(fakeCwdBin, "", map[string]string{"PATH": fakeCwdBin}); got != "" {
		t.Fatalf("expected empty for repo-local PATH, got %q", got)
	}
	if got := ResolveGhExecutable(fakeCwdBin, "posix", map[string]string{"PATH": fakeCwdBin}); got != "" {
		t.Fatalf("expected empty for repo-local POSIX PATH, got %q", got)
	}
	if got := ResolveGhExecutable(fakeCwdBin, "nt", map[string]string{"PATH": fakeCwdBin}); got != "" {
		t.Fatalf("expected empty for repo-local NT PATH, got %q", got)
	}

	// 2. Shadowing (POSIX): fakeCwdBin before safeBin -> finds safeGh
	sep := string(os.PathListSeparator)
	if runtime.GOOS != "windows" {
		got := ResolveGhExecutable(fakeCwdBin, "posix", map[string]string{
			"PATH": strings.Join([]string{fakeCwdBin, safeBin}, sep),
		})
		if got != resolvedSafeGh {
			t.Fatalf("POSIX shadowing: got %q, want %q", got, resolvedSafeGh)
		}
	}

	// 3. Shadowing (NT): skips "", ".", '"."', fakeCwdBin -> finds safeGhCmd
	gotNT := ResolveGhExecutable(fakeCwdBin, "nt", map[string]string{
		"PATH": strings.Join([]string{"", ".", `"."`, fakeCwdBin, safeBin}, sep),
	})
	if gotNT != resolvedSafeGhCmd {
		t.Fatalf("NT shadowing: got %q, want %q", gotNT, resolvedSafeGhCmd)
	}
	if got := ResolveGhExecutable(fakeCwdBin, "nt", map[string]string{
		"PATH": strings.Join([]string{".", `"."`, ""}, sep),
	}); got != "" {
		t.Fatalf("expected empty for dot-only NT PATH, got %q", got)
	}

	// 4. Symlink inside link_bin targeting repo-local binary -> skipped
	linkBin := filepath.Join(tmp, "link_bin")
	if err := os.MkdirAll(linkBin, 0o755); err != nil {
		t.Fatalf("mkdir linkBin: %v", err)
	}
	err1 := os.Symlink(localGh, filepath.Join(linkBin, "gh"))
	err2 := os.Symlink(localGhCmd, filepath.Join(linkBin, "gh.cmd"))
	if err1 == nil && err2 == nil {
		expectedSafe := resolvedSafeGh
		if runtime.GOOS == "windows" {
			expectedSafe = resolvedSafeGhCmd
		}
		if got := ResolveGhExecutable(fakeCwdBin, "", map[string]string{"PATH": linkBin}); got != "" {
			t.Fatalf("expected symlink-to-repo gh refused, got %q", got)
		}
		if got := ResolveGhExecutable(fakeCwdBin, "", map[string]string{
			"PATH": strings.Join([]string{linkBin, safeBin}, sep),
		}); got != expectedSafe {
			t.Fatalf("symlink fallthrough: got %q, want %q", got, expectedSafe)
		}
		if got := ResolveGhExecutable(fakeCwdBin, "nt", map[string]string{"PATH": linkBin}); got != "" {
			t.Fatalf("expected NT symlink-to-repo gh.cmd refused, got %q", got)
		}
		if got := ResolveGhExecutable(fakeCwdBin, "nt", map[string]string{
			"PATH": strings.Join([]string{linkBin, safeBin}, sep),
		}); got != resolvedSafeGhCmd {
			t.Fatalf("NT symlink fallthrough: got %q, want %q", got, resolvedSafeGhCmd)
		}
	}

	// 5. POSIX effective-user access(X_OK): non-owner-executable (0o011 / 0o001) binary is skipped
	//    even though mode&0o111 != 0, and resolution falls through to the next executable PATH entry.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		t.Run("POSIXAccessXOKRejectsUnexecutableModeAndFallsThrough", func(t *testing.T) {
			noOwnerExecDir := filepath.Join(tmp, "no_owner_exec_bin")
			if err := os.MkdirAll(noOwnerExecDir, 0o755); err != nil {
				t.Fatalf("mkdir noOwnerExecDir: %v", err)
			}
			badGh := filepath.Join(noOwnerExecDir, "gh")
			writeTestFile(t, badGh, "#!/bin/sh\nexit 0\n")
			if err := os.Chmod(badGh, 0o011); err != nil {
				t.Fatalf("chmod badGh: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(badGh, 0o600) })

			if got := ResolveGhExecutable(fakeCwdBin, "posix", map[string]string{"PATH": noOwnerExecDir}); got != "" {
				t.Fatalf("expected non-X_OK gh (0o011) rejected on POSIX, got %q", got)
			}
			if got := ResolveGhExecutable(fakeCwdBin, "posix", map[string]string{
				"PATH": strings.Join([]string{noOwnerExecDir, safeBin}, sep),
			}); got != resolvedSafeGh {
				t.Fatalf("expected POSIX X_OK fallthrough to safeGh %q, got %q", resolvedSafeGh, got)
			}
		})
	}
}

func TestRunCleanup_AllowlistDryRunAndSymlinkSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	scratch := filepath.Join(tmp, "scratch")
	for _, d := range []string{home, repo, scratch} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Protected non-allowlisted user files in repo and scratch (MUST NEVER be deleted)
	writeTestFile(t, filepath.Join(repo, "src", "main.py"), "print('keep')\n")
	writeTestFile(t, filepath.Join(repo, "docs", "notes.md"), "# Keep\n")
	writeTestFile(t, filepath.Join(scratch, "important_user_file.txt"), "do not touch\n")

	// Allowlisted ephemeral artifacts inside repo (including deeply nested dirs)
	pytestCache := filepath.Join(repo, ".pytest_cache")
	writeTestFile(t, filepath.Join(pytestCache, "v", "cache", "lastfailed"), "{}")
	writeTestFile(t, filepath.Join(pytestCache, "v", "cache", "deep", "leaf.txt"), "leaf\n")
	tmpPytestDir := filepath.Join(repo, "tmp_pytest_run1")
	writeTestFile(t, filepath.Join(tmpPytestDir, "log.txt"), "temp\n")
	skTmpFile := filepath.Join(repo, ".stewardkit-tmp-123")
	writeTestFile(t, skTmpFile, "temp\n")

	// Allowlisted ephemeral artifacts inside scratch
	writeTestFile(t, filepath.Join(scratch, "pytest_run1", "out.txt"), "x\n")
	writeTestFile(t, filepath.Join(scratch, "handoff_pr3.md"), "# bundle\n")
	writeTestFile(t, filepath.Join(scratch, "sk_xdg_dir", "cfg"), "y\n")
	if err := os.MkdirAll(filepath.Join(scratch, "xdg_temp"), 0o755); err != nil {
		t.Fatalf("mkdir xdg_temp: %v", err)
	}
	writeTestFile(t, filepath.Join(scratch, "pr3_body.md"), "# PR body\n")

	// External target that MUST survive all symlink fixtures completely intact
	outsideTarget := filepath.Join(tmp, "outside_precious")
	preciousFile := filepath.Join(outsideTarget, "precious.txt")
	writeTestFile(t, preciousFile, "MUST SURVIVE\n")

	symlinksOK := true
	if err := os.Symlink(outsideTarget, filepath.Join(repo, "pytest-of-symlink")); err != nil {
		symlinksOK = false
	}
	if symlinksOK {
		if err := os.Symlink(outsideTarget, filepath.Join(scratch, "sk_symlink_escape")); err != nil {
			symlinksOK = false
		}
	}
	if symlinksOK {
		if err := os.Symlink(outsideTarget, filepath.Join(tmpPytestDir, "nested_link")); err != nil {
			symlinksOK = false
		}
	}

	// 1. Dry-run: matches allowlist, deletes NOTHING
	dryReport, err := RunCleanup(ctx, repo, CleanupOptions{
		ScratchDir: String(scratch),
		DryRun:     true,
		HomeDir:    home,
	})
	if err != nil {
		t.Fatalf("RunCleanup dry-run failed: %v", err)
	}
	if !dryReport.OK || !dryReport.DryRun || dryReport.RemovedCount != 0 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	if _, err := os.Stat(pytestCache); err != nil {
		t.Fatalf("dry-run deleted .pytest_cache")
	}
	if _, err := os.Stat(filepath.Join(scratch, "handoff_pr3.md")); err != nil {
		t.Fatalf("dry-run deleted handoff_pr3.md")
	}
	wouldRemove := make(map[string]bool)
	skipped := make(map[string]bool)
	for _, it := range dryReport.Items {
		switch it.Action {
		case "would_remove":
			wouldRemove[filepath.Base(it.Path)] = true
		case "skipped":
			skipped[filepath.Base(it.Path)] = true
		}
	}
	for _, expected := range []string{".pytest_cache", "tmp_pytest_run1", ".stewardkit-tmp-123", "handoff_pr3.md", "pr3_body.md"} {
		if !wouldRemove[expected] {
			t.Errorf("dry-run missing would_remove for %s", expected)
		}
	}
	if symlinksOK {
		if !skipped["pytest-of-symlink"] || !skipped["sk_symlink_escape"] {
			t.Errorf("dry-run did not skip top-level symlinks; skipped=%v", skipped)
		}
		if dryReport.SkippedCount != 2 {
			t.Errorf("expected SkippedCount=2, got %d", dryReport.SkippedCount)
		}
	}

	// 2. Live cleanup
	liveReport, err := RunCleanup(ctx, repo, CleanupOptions{
		ScratchDir: String(scratch),
		DryRun:     false,
		HomeDir:    home,
	})
	if err != nil {
		t.Fatalf("RunCleanup live failed: %v", err)
	}
	if !liveReport.OK || liveReport.DryRun || liveReport.RemovedCount != 8 {
		t.Fatalf("expected RemovedCount=8; got %+v", liveReport)
	}

	// Verify JSON payload structure
	rawJSON, err := json.Marshal(liveReport.ToJSONPayload())
	if err != nil {
		t.Fatalf("marshal cleanup payload: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal cleanup payload: %v", err)
	}
	for _, k := range []string{"ok", "repo", "scratch_dir", "dry_run", "removed_count", "skipped_count", "items"} {
		if _, ok := decoded[k]; !ok {
			t.Errorf("cleanup JSON missing key %q", k)
		}
	}

	// All 8 allowlisted artifacts are gone
	for _, gone := range []string{
		pytestCache,
		tmpPytestDir,
		skTmpFile,
		filepath.Join(scratch, "pytest_run1"),
		filepath.Join(scratch, "handoff_pr3.md"),
		filepath.Join(scratch, "sk_xdg_dir"),
		filepath.Join(scratch, "xdg_temp"),
		filepath.Join(scratch, "pr3_body.md"),
	} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be removed, stat err=%v", gone, err)
		}
	}

	// Non-allowlisted files MUST remain untouched
	for _, keep := range []string{
		filepath.Join(repo, "src", "main.py"),
		filepath.Join(repo, "docs", "notes.md"),
		filepath.Join(scratch, "important_user_file.txt"),
	} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("non-allowlisted file %s was damaged: %v", keep, err)
		}
	}

	// Top-level symlinks were refused (still exist) and outsideTarget is 100% intact!
	if symlinksOK {
		if isLink, _ := fsutil.IsSymlinkOrJunction(filepath.Join(repo, "pytest-of-symlink")); !isLink {
			t.Errorf("top-level repo symlink should have been refused and left untouched")
		}
		if isLink, _ := fsutil.IsSymlinkOrJunction(filepath.Join(scratch, "sk_symlink_escape")); !isLink {
			t.Errorf("top-level scratch symlink should have been refused and left untouched")
		}
		data, err := os.ReadFile(preciousFile)
		if err != nil || string(data) != "MUST SURVIVE\n" {
			t.Fatalf("external symlink target was harmed! err=%v data=%q", err, string(data))
		}
	}

	// 3. Dangerous scratch roots MUST be refused
	rootAnchor := filepath.VolumeName(tmp) + string(os.PathSeparator)
	dangerousRoots := []string{repo, tmp, home, rootAnchor, os.TempDir()}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat("/tmp"); err == nil && info.IsDir() {
			if resolvedTmp, err := fsutil.ResolvePathStrictCycles("/tmp"); err == nil {
				dangerousRoots = append(dangerousRoots, resolvedTmp)
			}
		}
	}
	for _, dangerous := range dangerousRoots {
		_, err := RunCleanup(ctx, repo, CleanupOptions{
			ScratchDir: String(dangerous),
			HomeDir:    home,
		})
		var dErr *DeliveryError
		if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "unsafe scratch root") {
			t.Fatalf("expected unsafe scratch root DeliveryError for %q, got %v", dangerous, err)
		}
	}

	// Ancestor of home MUST be refused even when repo is outside that ancestor
	usersDir := filepath.Join(tmp, "users_parent")
	nestedHome := filepath.Join(usersDir, "alice")
	externalRepo := filepath.Join(tmp, "external_repo")
	if err := os.MkdirAll(nestedHome, 0o755); err != nil {
		t.Fatalf("mkdir nestedHome: %v", err)
	}
	if err := os.MkdirAll(externalRepo, 0o755); err != nil {
		t.Fatalf("mkdir externalRepo: %v", err)
	}
	_, err = RunCleanup(ctx, externalRepo, CleanupOptions{
		ScratchDir: String(usersDir),
		HomeDir:    nestedHome,
	})
	var dErr *DeliveryError
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "unsafe scratch root") {
		t.Fatalf("expected unsafe scratch root for ancestor of home, got %v", err)
	}

	// PRE130-SEC-11: with HomeDir set, BOTH `--scratch ~` (expanded to HomeDir)
	// and `--scratch <ambient-real-$HOME>` MUST be refused as unsafe scratch roots.
	sentinelInHome := filepath.Join(nestedHome, "coverage.out")
	writeTestFile(t, sentinelInHome, "keep-home-artifact\n")
	_, err = RunCleanup(ctx, externalRepo, CleanupOptions{
		ScratchDir: String("~"),
		HomeDir:    nestedHome,
	})
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "unsafe scratch root") {
		t.Fatalf("expected unsafe scratch root for --scratch ~ with HomeDir, got %v", err)
	}
	if _, statErr := os.Lstat(sentinelInHome); statErr != nil {
		t.Fatalf("expected file inside HomeDir to remain untouched after refused --scratch ~: %v", statErr)
	}
	if realHome, herr := os.UserHomeDir(); herr == nil && realHome != "" {
		_, err = RunCleanup(ctx, externalRepo, CleanupOptions{
			ScratchDir: String(realHome),
			HomeDir:    nestedHome,
		})
		if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "unsafe scratch root") {
			t.Fatalf("expected unsafe scratch root for real ambient $HOME %q even with --home override, got %v", realHome, err)
		}
	}

	// 4. Parent traversal '..' in --scratch MUST be refused before symlink/resolve checks
	if err := os.MkdirAll(filepath.Join(scratch, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir scratch/sub: %v", err)
	}
	_, err = RunCleanup(ctx, repo, CleanupOptions{
		ScratchDir: String(scratch + string(os.PathSeparator) + "sub" + string(os.PathSeparator) + ".."),
		HomeDir:    home,
	})
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "parent traversal") {
		t.Fatalf("expected parent traversal DeliveryError, got %v", err)
	}

	// 5. Symlink scratch directory (including trailing `/` and `/.` forms, PRE130-SEC-10) MUST be refused
	if symlinksOK {
		symlinkScratch := filepath.Join(tmp, "scratch_link")
		if err := os.Symlink(scratch, symlinkScratch); err != nil {
			t.Fatalf("symlink scratch: %v", err)
		}
		sentinelScratchFile := filepath.Join(scratch, "coverage.out")
		writeTestFile(t, sentinelScratchFile, "must-not-delete-via-symlink\n")
		for _, linkForm := range []string{
			symlinkScratch,
			symlinkScratch + "/",
			symlinkScratch + "/.",
			symlinkScratch + "/.//",
		} {
			_, err = RunCleanup(ctx, repo, CleanupOptions{
				ScratchDir: String(linkForm),
				HomeDir:    home,
			})
			if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "symlink or junction scratch") {
				t.Fatalf("expected symlink scratch DeliveryError for %q, got %v", linkForm, err)
			}
		}
		if _, statErr := os.Lstat(sentinelScratchFile); statErr != nil {
			t.Fatalf("expected file inside scratch target to remain untouched after refused symlink forms: %v", statErr)
		}
		_, err = RunCleanup(ctx, repo, CleanupOptions{
			ScratchDir: String(symlinkScratch + string(os.PathSeparator) + "sub" + string(os.PathSeparator) + ".."),
			HomeDir:    home,
		})
		if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "parent traversal") {
			t.Fatalf("expected parent traversal DeliveryError before symlink check, got %v", err)
		}
	}

	// 6. Empty scratch path and Excluded Mode MUST be refused
	_, err = RunCleanup(ctx, repo, CleanupOptions{
		ScratchDir: String("   "),
		HomeDir:    home,
	})
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("expected non-empty scratch DeliveryError, got %v", err)
	}

	exclHome := writeExcludedUserHome(t, filepath.Join(tmp, "cleanup_excl_home"), repo)
	_, err = RunCleanup(ctx, repo, CleanupOptions{HomeDir: exclHome})
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected excluded DeliveryError on cleanup, got %v", err)
	}

	// 7. Cleanup without ScratchDir serializes scratch_dir as null
	noScratchRep, err := RunCleanup(ctx, externalRepo, CleanupOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("RunCleanup without scratch failed: %v", err)
	}
	if noScratchRep.ScratchDir != nil || len(noScratchRep.Items) != 0 {
		t.Fatalf("expected empty report with nil ScratchDir, got %+v", noScratchRep)
	}
	b, err := json.Marshal(noScratchRep.ToJSONPayload())
	if err != nil {
		t.Fatalf("marshal no-scratch payload: %v", err)
	}
	if !strings.Contains(string(b), `"scratch_dir":null`) || !strings.Contains(string(b), `"items":[]`) {
		t.Fatalf("unexpected no-scratch JSON: %s", string(b))
	}

	// 8. Expanded Wave 5B repo & scratch cleanup allowlists remove new patterns
	//    while leaving non-matching files completely untouched.
	t.Run("expanded_repo_and_scratch_allowlists", func(t *testing.T) {
		t.Parallel()
		subTmp := t.TempDir()
		subHome := filepath.Join(subTmp, "home")
		subRepo := filepath.Join(subTmp, "repo")
		subScratch := filepath.Join(subTmp, "scratch")
		for _, d := range []string{subHome, subRepo, subScratch} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}

		repoCleanTargets := []string{"coverage.out", "cover.out", ".stewardkit-handoff-abc.md"}
		for _, f := range repoCleanTargets {
			writeTestFile(t, filepath.Join(subRepo, f), "ephemeral\n")
		}
		repoKeep := []string{"README.md", "sweep.go", "brief.txt"}
		for _, f := range repoKeep {
			writeTestFile(t, filepath.Join(subRepo, f), "keep\n")
		}

		scratchCleanTargets := []string{
			"sweep_r1.md",
			"precommit_r2.md",
			"brief_go.md",
			"triage_r1.md",
			"pr-body-42.md",
			"coverage.out",
			"cover.out",
			".stewardkit-handoff-xyz.md",
		}
		for _, f := range scratchCleanTargets {
			writeTestFile(t, filepath.Join(subScratch, f), "ephemeral\n")
		}
		scratchKeep := []string{"README.md", "sweep.go", "brief.txt", "triage_notes.txt", "pr-body.txt"}
		for _, f := range scratchKeep {
			writeTestFile(t, filepath.Join(subScratch, f), "keep\n")
		}

		rep, err := RunCleanup(ctx, subRepo, CleanupOptions{
			ScratchDir: String(subScratch),
			HomeDir:    subHome,
		})
		if err != nil {
			t.Fatalf("RunCleanup(expanded): %v", err)
		}
		wantRemoved := len(repoCleanTargets) + len(scratchCleanTargets)
		if !rep.OK || rep.RemovedCount != wantRemoved {
			t.Fatalf("RunCleanup(expanded) RemovedCount=%d, want %d (rep=%+v)", rep.RemovedCount, wantRemoved, rep)
		}
		for _, f := range repoCleanTargets {
			if _, err := os.Stat(filepath.Join(subRepo, f)); !os.IsNotExist(err) {
				t.Errorf("repo target %s should have been removed", f)
			}
		}
		for _, f := range repoKeep {
			if _, err := os.Stat(filepath.Join(subRepo, f)); err != nil {
				t.Errorf("repo non-matching file %s should be untouched: %v", f, err)
			}
		}
		for _, f := range scratchCleanTargets {
			if _, err := os.Stat(filepath.Join(subScratch, f)); !os.IsNotExist(err) {
				t.Errorf("scratch target %s should have been removed", f)
			}
		}
		for _, f := range scratchKeep {
			if _, err := os.Stat(filepath.Join(subScratch, f)); err != nil {
				t.Errorf("scratch non-matching file %s should be untouched: %v", f, err)
			}
		}
	})
}

func TestCheckDelivery_SubdirectoryFiguresParityAndUnbornHead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}

	// 1. Unborn HEAD -> DeliveryError
	unbornRepo := filepath.Join(tmp, "unborn")
	if err := os.MkdirAll(unbornRepo, 0o755); err != nil {
		t.Fatalf("mkdir unborn: %v", err)
	}
	cmd := exec.Command("git", "init", "-b", "main", unbornRepo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init unborn: %v\n%s", err, string(out))
	}
	_, err := CheckDelivery(ctx, unbornRepo, DeliveryOptions{SkipCI: true, HomeDir: home})
	var dErr *DeliveryError
	if !errors.As(err, &dErr) || !strings.Contains(err.Error(), "unborn HEAD") {
		t.Fatalf("expected unborn HEAD DeliveryError, got %v", err)
	}

	// 2. no_test_figures_in_docs + require_tests_doc_parity
	home2, repo2 := setupDeliveryRepo(t, "direct-merge", "feat/figures-and-parity")
	cfg2, err := config.Load(ctx, repo2, config.LoadOptions{HomeDir: home2})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg2.Bar.RequireTestsDocParity = true
	cfg2.Bar.NoTestFiguresInDocs = true
	if _, err := config.WriteConfig(repo2, cfg2, false); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	writeTestFile(t, filepath.Join(repo2, "docs", "tests.md"),
		"# Tests\n\n### tests/test_app.py\n\n- `test_run`: verifies payout of $123.45 succeeds.\n")
	runGitTest(t, repo2, "add", "-A")
	runGitTest(t, repo2, "commit", "-m", "add tests.md with leaked figure")

	repFig, err := CheckDelivery(ctx, repo2, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home2,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery figures err: %v", err)
	}
	if repFig.OK {
		t.Fatalf("expected OK=false due to concrete figure in docs/tests.md")
	}
	bn := checksByName(repFig.Checks)
	if bn["tests_parity"].Status != checks.StatusPass {
		t.Errorf("expected tests_parity PASS, got %+v", bn["tests_parity"])
	}
	if bn["no_test_figures_in_docs"].Status != checks.StatusFail {
		t.Errorf("expected no_test_figures_in_docs FAIL, got %+v", bn["no_test_figures_in_docs"])
	}

	// Fix figure -> PASS
	writeTestFile(t, filepath.Join(repo2, "docs", "tests.md"),
		"# Tests\n\n### tests/test_app.py\n\n- `test_run`: verifies application run behavior.\n")
	runGitTest(t, repo2, "add", "-A")
	runGitTest(t, repo2, "commit", "-m", "remove concrete figure from tests.md")

	repClean, err := CheckDelivery(ctx, repo2, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		HomeDir:         home2,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil || !repClean.OK {
		t.Fatalf("expected clean PASS after removing figure; err=%v checks=%+v", err, repClean.Checks)
	}

	// 3. Monorepo subdirectory scoping (repo_subpath != "")
	mono := filepath.Join(tmp, "monorepo")
	pkgA := filepath.Join(mono, "packages", "pkg-a")
	pkgB := filepath.Join(mono, "packages", "pkg-b")
	writeTestFile(t, filepath.Join(pkgA, "app.py"), "x = 1\n")
	writeTestFile(t, filepath.Join(pkgB, "other.py"), "y = 1\n")
	initGitTestRepo(t, mono, "main")
	runGitTest(t, mono, "checkout", "-b", "feat/pkg-a")
	writeTestFile(t, filepath.Join(pkgA, "app.py"), "x = 2\n")
	runGitTest(t, mono, "add", "-A")
	runGitTest(t, mono, "commit", "-m", "update pkg-a")

	// Dirty file in sibling pkg-b MUST NOT fail working_tree for pkg-a
	writeTestFile(t, filepath.Join(pkgB, "scratch.tmp"), "dirty sibling\n")
	repSub, err := CheckDelivery(ctx, pkgA, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil || !repSub.OK {
		t.Fatalf("expected clean delivery in pkg-a despite dirty pkg-b; err=%v checks=%+v", err, repSub.Checks)
	}
	if repSub.Dirty {
		t.Errorf("expected Dirty=false for pkg-a, got dirty_files=%v", repSub.DirtyFiles)
	}

	// Dirty file inside pkg-a MUST be detected as pkg-a-relative path
	writeTestFile(t, filepath.Join(pkgA, "local.tmp"), "dirty\n")
	repSubDirty, err := CheckDelivery(ctx, pkgA, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil || repSubDirty.OK || !repSubDirty.Dirty || !slices.Equal(repSubDirty.DirtyFiles, []string{"local.tmp"}) {
		t.Fatalf("expected DirtyFiles=[local.tmp]; err=%v rep=%+v", err, repSubDirty)
	}
}

func TestResolveGhExecutableWithBlocked_MonorepoSubdirAndCheckDelivery(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}

	mono := filepath.Join(tmp, "monorepo")
	pkgA := filepath.Join(mono, "packages", "pkg-a")
	decoyBin := filepath.Join(mono, "bin")
	safeBin := filepath.Join(tmp, "safe_bin")
	for _, d := range []string{pkgA, decoyBin, safeBin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	markerFile := filepath.Join(tmp, "decoy_gh_executed.marker")
	decoyGh, decoyGhCmd, _, _ := writeExecutableGhPair(
		t,
		decoyBin,
		"#!/bin/sh\necho executed > \""+markerFile+"\"\necho '{\"number\":999,\"state\":\"OPEN\",\"isDraft\":false,\"baseRefName\":\"main\",\"mergeStateStatus\":\"CLEAN\",\"statusCheckRollup\":[{\"__typename\":\"CheckRun\",\"name\":\"fake\",\"status\":\"COMPLETED\",\"conclusion\":\"SUCCESS\"}]}'\n",
		"@echo off\r\necho executed > \""+markerFile+"\"\r\nexit /b 0\r\n",
	)
	_, _, resolvedSafeGh, resolvedSafeGhCmd := writeExecutableGhPair(t, safeBin, "#!/bin/sh\nexit 0\n", "@echo off\r\nexit /b 0\r\n")

	sep := string(os.PathListSeparator)

	// 1. Direct ResolveGhExecutableWithBlocked blocks <gitToplevel>/bin/gh when cwd is a monorepo subdir
	if got := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "posix", map[string]string{"PATH": decoyBin}); got != "" {
		t.Fatalf("expected monorepo decoy gh blocked on POSIX, got %q", got)
	}
	if got := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "nt", map[string]string{"PATH": decoyBin}); got != "" {
		t.Fatalf("expected monorepo decoy gh.cmd blocked on NT, got %q", got)
	}
	if runtime.GOOS != "windows" {
		got := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "posix", map[string]string{
			"PATH": strings.Join([]string{decoyBin, safeBin}, sep),
		})
		if got != resolvedSafeGh {
			t.Fatalf("POSIX monorepo fallthrough: got %q, want %q", got, resolvedSafeGh)
		}
	}
	gotNT := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "nt", map[string]string{
		"PATH": strings.Join([]string{decoyBin, safeBin}, sep),
	})
	if gotNT != resolvedSafeGhCmd {
		t.Fatalf("NT monorepo fallthrough: got %q, want %q", gotNT, resolvedSafeGhCmd)
	}

	// Symlink outside monorepo pointing into <gitToplevel>/bin/gh must also be blocked
	linkBin := filepath.Join(tmp, "link_bin")
	if err := os.MkdirAll(linkBin, 0o755); err != nil {
		t.Fatalf("mkdir linkBin: %v", err)
	}
	if err1, err2 := os.Symlink(decoyGh, filepath.Join(linkBin, "gh")), os.Symlink(decoyGhCmd, filepath.Join(linkBin, "gh.cmd")); err1 == nil && err2 == nil {
		if got := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "posix", map[string]string{"PATH": linkBin}); got != "" {
			t.Fatalf("expected symlink to monorepo decoy gh blocked, got %q", got)
		}
		if got := ResolveGhExecutableWithBlocked(pkgA, []string{mono}, "nt", map[string]string{"PATH": linkBin}); got != "" {
			t.Fatalf("expected symlink to monorepo decoy gh.cmd blocked, got %q", got)
		}
	}

	// 2. End-to-end CheckDelivery in monorepo subdir blocks <gitToplevel>/bin/gh
	if _, err := installer.InitRepo(ctx, pkgA, installer.InitOptions{
		DefaultBranch:         String("main"),
		DeliveryMode:          String("pull-request"),
		RequireTestsDocParity: boolPtr(false),
		MinFreeDiskGB:         floatPtr(0.0),
	}); err != nil {
		t.Fatalf("InitRepo pkgA failed: %v", err)
	}
	writeTestFile(t, filepath.Join(pkgA, "src", "app.py"), "x = 1\n")
	writeTestFile(t, filepath.Join(pkgA, "tests", "test_app.py"), "def test_x():\n    assert True\n")
	initGitTestRepo(t, mono, "main")
	runGitTest(t, mono, "checkout", "-b", "feat/mono-gh-block")
	writeTestFile(t, filepath.Join(pkgA, "src", "app.py"), "x = 2\n")
	runGitTest(t, mono, "add", "-A")
	runGitTest(t, mono, "commit", "-m", "update pkg-a")

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("LookPath git: %v", err)
	}
	gitOnlyBin := filepath.Join(tmp, "git_only_bin")
	if err := os.MkdirAll(gitOnlyBin, 0o755); err != nil {
		t.Fatalf("mkdir gitOnlyBin: %v", err)
	}
	isolatedGitBin := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realGit, filepath.Join(gitOnlyBin, "git")); err == nil {
			isolatedGitBin = true
		}
	}
	if isolatedGitBin {
		t.Setenv("PATH", strings.Join([]string{decoyBin, gitOnlyBin}, sep))
	} else {
		t.Setenv("PATH", strings.Join([]string{decoyBin, os.Getenv("PATH")}, sep))
	}

	rep, err := CheckDelivery(ctx, pkgA, DeliveryOptions{
		SkipCI:      false,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    nil, // Exercise real DefaultGhRunner + gitToplevel blocking
	})
	if err != nil {
		t.Fatalf("CheckDelivery in monorepo subdir failed: %v", err)
	}
	if _, statErr := os.Stat(markerFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("decoy <gitToplevel>/bin/gh was executed! marker stat err=%v", statErr)
	}
	if isolatedGitBin {
		ci := checksByName(rep.Checks)["ci_checks"]
		if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "gh CLI not installed") {
			t.Fatalf("expected ci_checks FAIL 'gh CLI not installed' when only decoy gh is on PATH, got %+v", ci)
		}
	}

	// 3. Direct Go caller of DefaultGhRunner from monorepo subdir blocks <gitToplevel>/bin/gh
	//    via pure-filesystem .git ancestor walk (without spawning git).
	t.Run("DefaultGhRunnerDirectMonorepoWalkBlocksDecoy", func(t *testing.T) {
		t.Setenv("PATH", decoyBin)
		res, err := DefaultGhRunner(ctx, []string{"gh", "pr", "view"}, pkgA)
		if err != nil {
			t.Fatalf("DefaultGhRunner direct monorepo err: %v", err)
		}
		if res != nil {
			t.Fatalf("expected nil GhResult when only monorepo decoy gh is on PATH, got %+v", res)
		}
		if _, statErr := os.Stat(markerFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("direct DefaultGhRunner executed decoy <gitToplevel>/bin/gh! marker stat err=%v", statErr)
		}
	})

	// 4. Unix process-group isolation kills grandchild processes spawned by `gh` on timeout.
	if runtime.GOOS != "windows" {
		t.Run("DefaultGhRunnerKillsGrandchildProcessGroupOnTimeout", func(t *testing.T) {
			sleepExe, lookErr := exec.LookPath("sleep")
			if lookErr != nil {
				t.Skipf("sleep not found on PATH: %v", lookErr)
			}
			pgBin := filepath.Join(tmp, "pg_bin")
			pgWork := filepath.Join(tmp, "pg_work")
			for _, d := range []string{pgBin, pgWork} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", d, err)
				}
			}
			pidFile := filepath.Join(tmp, "grandchild.pid")
			hangGh := filepath.Join(pgBin, "gh")
			script := "#!/bin/sh\n\"" + sleepExe + "\" 30 &\necho $! > \"" + pidFile + "\"\nwait\n"
			writeTestFile(t, hangGh, script)
			if err := os.Chmod(hangGh, 0o755); err != nil {
				t.Fatalf("chmod hangGh: %v", err)
			}
			t.Setenv("PATH", pgBin)

			timeoutCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			_, err := DefaultGhRunner(timeoutCtx, []string{"gh", "pr", "view"}, pgWork)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected context.DeadlineExceeded, got %v", err)
			}

			pidBytes, rerr := os.ReadFile(pidFile)
			if rerr != nil {
				t.Fatalf("read grandchild pidFile: %v", rerr)
			}
			gpid, perr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
			if perr != nil || gpid <= 0 {
				t.Fatalf("invalid grandchild pid %q: %v", string(pidBytes), perr)
			}
			t.Cleanup(func() {
				if proc, ferr := os.FindProcess(gpid); ferr == nil {
					_ = proc.Signal(syscall.SIGKILL)
				}
			})

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				proc, ferr := os.FindProcess(gpid)
				if ferr != nil || proc.Signal(syscall.Signal(0)) != nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatalf("grandchild process %d survived process-group kill on timeout", gpid)
		})
	}
}

func assertDeliveryRedactedCIWarn(
	t *testing.T,
	ctx context.Context,
	repo, home, label string,
	runner GhRunner,
	secrets []string,
	wantMarker string,
) *DeliveryCheckReport {
	t.Helper()
	rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    runner,
	})
	if err != nil {
		t.Fatalf("CheckDelivery %s err: %v", label, err)
	}
	ci := checksByName(rep.Checks)["ci_checks"]
	if ci.Status != checks.StatusFail {
		t.Fatalf("expected FAIL ci_checks on %s, got %+v", label, ci)
	}
	for _, secret := range secrets {
		if strings.Contains(ci.Detail, secret) {
			t.Fatalf("ci_checks.Detail leaked %s secret %q: %q", label, secret, ci.Detail)
		}
	}
	if !strings.Contains(ci.Detail, wantMarker) {
		t.Fatalf("expected %q in ci_checks.Detail on %s, got %q", wantMarker, label, ci.Detail)
	}
	return rep
}

func TestCheckDelivery_RedactsSecretsAndURLUserinfoInErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "pull-request", "feat/redact-gh-err")

	// Construct synthetic tokens at runtime so no literal token exists in test source.
	classicPAT := "ghp_" + strings.Repeat("Z9y8X7w6V5", 4)
	fineGrainedPAT := "github_pat_" + strings.Repeat("Ab12Cd34Ef", 3)
	urlSecret := "s3cr3tPass!"
	shortPass := "pw12"
	soloTok := "tokSolo99"

	// 1. Failing mock `gh` stderr containing PATs and URL userinfo -> redacted in ci_checks.Detail, ToJSONPayload, ToDict
	rawStderr := "fatal: HTTP 401 with token " + classicPAT +
		" and https://alice:" + urlSecret + "@github.com/org/repo.git"
	repStderr := assertDeliveryRedactedCIWarn(
		t, ctx, repo, home, "failing gh stderr",
		staticGhRunner(1, "", rawStderr),
		[]string{classicPAT, urlSecret},
		"***REDACTED***",
	)
	payloadBytes, err := json.Marshal(repStderr.ToJSONPayload())
	if err != nil {
		t.Fatalf("marshal ToJSONPayload: %v", err)
	}
	if strings.Contains(string(payloadBytes), classicPAT) || strings.Contains(string(payloadBytes), urlSecret) {
		t.Fatalf("ToJSONPayload leaked secret from gh stderr: %s", string(payloadBytes))
	}

	// 2. GhRunner returning a Go error containing a PAT and short URL userinfo -> redacted in ci_checks.Detail
	assertDeliveryRedactedCIWarn(
		t, ctx, repo, home, "gh runner err",
		func(_ context.Context, _ []string, _ string) (*GhResult, error) {
			return nil, errors.New("dial failed for https://user:" + shortPass + "@github.com/org/repo token=" + fineGrainedPAT)
		},
		[]string{shortPass, fineGrainedPAT},
		"https://***REDACTED***@github.com",
	)

	// 3. Token straddling the 160-char truncation boundary must be redacted BEFORE truncation
	straddleInput := strings.Repeat("a", 145) + " " + classicPAT + " tail"
	compacted := compactErrorText(straddleInput, 160)
	if strings.Contains(compacted, classicPAT[:12]) {
		t.Fatalf("compactErrorText leaked partial token prefix across truncation boundary: %q", compacted)
	}

	// 4. prescreens.FormatGitErrDetail redacts PATs and URL userinfo (including short password,
	//    user-only token, email-style username, and '@'-in-password URLs).
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"
	gitMsg := prescreens.FormatGitErrDetail(
		errors.New("exit status 128"),
		"fatal: could not read from https://user:"+shortPass+"@github.com/o/r.git "+
			"or https://"+soloTok+"@internal.git/repo.git with "+classicPAT,
	)
	for _, secret := range []string{shortPass, soloTok, classicPAT} {
		if strings.Contains(gitMsg, secret) {
			t.Fatalf("prescreens.FormatGitErrDetail leaked secret %q: %q", secret, gitMsg)
		}
	}
	if !strings.Contains(gitMsg, "https://***REDACTED***@github.com/o/r.git") ||
		!strings.Contains(gitMsg, "https://***REDACTED***@internal.git/repo.git") {
		t.Fatalf("expected URL userinfo stripped in prescreens.FormatGitErrDetail, got %q", gitMsg)
	}

	// 5. Email-style username and '@'-in-password URLs are redacted in both gh errors and FormatGitErrDetail
	repAt, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner: staticGhRunner(1, "",
			"fatal: auth failed for https://alice@corp.com:"+emailPass+"@github.com/org/repo.git "+
				"and https://user:"+atPass+"@github.com/org/repo.git"),
	})
	if err != nil {
		t.Fatalf("CheckDelivery @-userinfo err: %v", err)
	}
	ciAt := checksByName(repAt.Checks)["ci_checks"]
	for _, secret := range []string{"alice@corp.com", emailPass, atPass, "user:p@"} {
		if strings.Contains(ciAt.Detail, secret) {
			t.Fatalf("ci_checks.Detail leaked @-userinfo secret %q: %q", secret, ciAt.Detail)
		}
	}
	if strings.Count(ciAt.Detail, "https://***REDACTED***@github.com/org/repo.git") != 2 {
		t.Fatalf("expected both @-userinfo URLs redacted in ci_checks.Detail, got %q", ciAt.Detail)
	}

	gitAtMsg := prescreens.FormatGitErrDetail(
		errors.New("exit status 128"),
		"fatal: unable to access https://alice@corp.com:"+emailPass+"@github.com/org/repo.git "+
			"or https://user:"+atPass+"@github.com/org/repo.git",
	)
	for _, secret := range []string{"alice@corp.com", emailPass, atPass, "user:p@"} {
		if strings.Contains(gitAtMsg, secret) {
			t.Fatalf("prescreens.FormatGitErrDetail leaked @-userinfo secret %q: %q", secret, gitAtMsg)
		}
	}
	if strings.Count(gitAtMsg, "https://***REDACTED***@github.com/org/repo.git") != 2 {
		t.Fatalf("expected both @-userinfo URLs redacted in prescreens.FormatGitErrDetail, got %q", gitAtMsg)
	}

	// 6. PRE120-SEC-1 sibling parity (Nit 2 + MarshalJSON): ToJSONPayload(), ToDict(), and
	//    direct json.Marshal(report) redact secrets in DirtyFiles and PrescreenFindings[].Path.
	t.Run("PRE120_SEC_1_dirty_files_and_prescreen_paths_redacted_across_serializers", func(t *testing.T) {
		pathPAT := "ghp_" + strings.Repeat("N9m8K7j6H5", 4)
		lineNo := 4
		rep := DeliveryCheckReport{
			OK:            false,
			Mode:          config.ModeProject,
			RepoRoot:      "/tmp/repo",
			GitToplevel:   "/tmp/repo",
			Branch:        "feat/x",
			BaseRef:       "main",
			DeliveryMode:  "pull-request",
			MergeStrategy: "squash",
			Dirty:         true,
			DirtyFiles:    []string{"secrets/" + pathPAT + ".env", "docs/notes <raw>.md"},
			Checks: []checks.CheckResult{
				{Name: "clean_tree", Status: checks.StatusFail, Detail: "dirty " + pathPAT},
			},
			PrescreenFindings: []prescreens.PrescreenFinding{
				{
					Category: prescreens.CategorySecret,
					RuleID:   "github_token",
					Severity: prescreens.SeverityFail,
					Path:     "config/token_" + pathPAT + ".toml",
					Line:     &lineNo,
					Summary:  "secret " + pathPAT,
					Snippet:  "key=" + pathPAT,
				},
			},
		}

		payload := rep.ToJSONPayload()
		if strings.Contains(payload.DirtyFiles[0], pathPAT) || !strings.Contains(payload.DirtyFiles[0], "***REDACTED***") {
			t.Errorf("ToJSONPayload DirtyFiles not redacted: %+v", payload.DirtyFiles)
		}
		if strings.Contains(payload.PrescreenFindings[0].Path, pathPAT) || !strings.Contains(payload.PrescreenFindings[0].Path, "***REDACTED***") {
			t.Errorf("ToJSONPayload PrescreenFindings[0].Path not redacted: %+v", payload.PrescreenFindings[0].Path)
		}

		for name, raw := range map[string]any{
			"to_json_payload": payload,
			"to_dict":         rep.ToDict(),
			"value_marshal":   rep,
			"pointer_marshal": &rep,
		} {
			b, merr := json.Marshal(raw)
			if merr != nil {
				t.Fatalf("%s json.Marshal failed: %v", name, merr)
			}
			s := string(b)
			if strings.Contains(s, pathPAT) {
				t.Errorf("%s leaked pathPAT: %s", name, s)
			}
		}
		directBytes, merr := rep.MarshalJSON()
		if merr != nil {
			t.Fatalf("rep.MarshalJSON() failed: %v", merr)
		}
		if strings.Contains(string(directBytes), `\u003c`) {
			t.Errorf("DeliveryCheckReport.MarshalJSON unexpectedly HTML-escaped output: %s", string(directBytes))
		}

		// Zero-value DeliveryCheckReport emits non-nil [] slices on direct json.Marshal.
		zeroBytes, merr := json.Marshal(DeliveryCheckReport{})
		if merr != nil {
			t.Fatalf("json.Marshal(zero DeliveryCheckReport): %v", merr)
		}
		var zeroMap map[string]any
		if merr := json.Unmarshal(zeroBytes, &zeroMap); merr != nil {
			t.Fatalf("unmarshal zero DeliveryCheckReport: %v", merr)
		}
		for _, k := range []string{"dirty_files", "checks", "prescreen_findings"} {
			if _, isSlice := zeroMap[k].([]any); !isSlice {
				t.Errorf("zero DeliveryCheckReport key %q serialized as %T, want []", k, zeroMap[k])
			}
		}
	})
}

func TestCheckDelivery_UntrackedProtectedFilesAndSharedDiff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "direct-merge", "feat/untracked-protected")

	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Bar.ProtectedFiles = []string{"protected_dir/secret.txt", "src/protected.py"}
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "configure protected_files")

	// 1. Clean working tree, no protected files modified -> PASS (clean-tree fast path skips extra status)
	repClean, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil || !repClean.OK {
		t.Fatalf("expected clean PASS; err=%v checks=%+v", err, repClean.Checks)
	}
	if checksByName(repClean.Checks)["protected_files"].Status != checks.StatusPass {
		t.Fatalf("expected protected_files PASS, got %+v", checksByName(repClean.Checks)["protected_files"])
	}

	// 2. Untracked protected file nested inside brand-new untracked dir:
	//    - working_tree uses --untracked-files=normal (reports "protected_dir/")
	//    - protected_files expands untracked dirs and catches "protected_dir/secret.txt"
	untrackedProt := filepath.Join(repo, "protected_dir", "secret.txt")
	writeTestFile(t, untrackedProt, "sensitive\n")
	repDirtyProt, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery untracked protected err: %v", err)
	}
	if repDirtyProt.OK || !repDirtyProt.Dirty {
		t.Fatalf("expected OK=false and Dirty=true, got %+v", repDirtyProt)
	}
	if !slices.Equal(repDirtyProt.DirtyFiles, []string{"protected_dir/"}) {
		t.Fatalf("expected --untracked-files=normal dirty_files=[protected_dir/], got %v", repDirtyProt.DirtyFiles)
	}
	bn := checksByName(repDirtyProt.Checks)
	if bn["protected_files"].Status != checks.StatusFail || !strings.Contains(bn["protected_files"].Detail, "protected_dir/secret.txt") {
		t.Fatalf("expected protected_files FAIL mentioning protected_dir/secret.txt, got %+v", bn["protected_files"])
	}
	_ = os.RemoveAll(filepath.Join(repo, "protected_dir"))

	// 3. Shared diff feeds both protected_files and prescreens cleanly on a clean tree
	fakeToken := "ghp_" + strings.Repeat("K1l2M3n4P5", 4)
	writeTestFile(t, filepath.Join(repo, "src", "protected.py"), "TOKEN = \""+fakeToken+"\"\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "commit protected file with synthetic token")

	repShared, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery shared diff err: %v", err)
	}
	if repShared.OK {
		t.Fatalf("expected OK=false for committed protected file + secret")
	}
	bnShared := checksByName(repShared.Checks)
	if bnShared["protected_files"].Status != checks.StatusFail || !strings.Contains(bnShared["protected_files"].Detail, "src/protected.py") {
		t.Fatalf("expected protected_files FAIL for src/protected.py, got %+v", bnShared["protected_files"])
	}
	if bnShared["secret_scan"].Status != checks.StatusFail {
		t.Fatalf("expected secret_scan FAIL from shared diff, got %+v", bnShared["secret_scan"])
	}
}

func TestCheckDeliveryDedupPrescreenAdvisoryNonBlocking(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "direct-merge", "main")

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
	writeTestFile(t, filepath.Join(repo, "src", "base_calc.py"), basePy)
	runGitTest(t, repo, "add", "src/base_calc.py")
	runGitTest(t, repo, "commit", "-m", "add base_calc on main")

	runGitTest(t, repo, "checkout", "-b", "feat/dedup-delivery")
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
	writeTestFile(t, filepath.Join(repo, "src", "clone_calc.py"), clonePy)
	runGitTest(t, repo, "add", "src/clone_calc.py")
	runGitTest(t, repo, "commit", "-m", "add cloned python helper")

	// 1. dedup_prescreen emits WARN while CheckDelivery remains strictly OK=true (non-blocking).
	rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(dedup) failed: %v", err)
	}
	if !rep.OK {
		t.Fatalf("advisory dedup_prescreen WARN must NEVER block delivery: checks=%+v", rep.Checks)
	}
	bn := checksByName(rep.Checks)
	if bn["dedup_prescreen"].Status != checks.StatusWarn {
		t.Errorf("expected dedup_prescreen WARN, got %+v", bn["dedup_prescreen"])
	}
	foundDedup := false
	for _, f := range rep.PrescreenFindings {
		if f.Category == prescreens.CategoryDedup && f.Path == "src/clone_calc.py" {
			foundDedup = true
			break
		}
	}
	if !foundDedup {
		t.Errorf("expected dedup finding for src/clone_calc.py, got %+v", rep.PrescreenFindings)
	}

	// 2. NoPrescreens=true omits dedup_prescreen cleanly.
	noPsRep, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		NoPrescreens:    true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(--no-prescreens) failed: %v", err)
	}
	if !noPsRep.OK {
		t.Fatalf("expected OK=true with NoPrescreens=true: checks=%+v", noPsRep.Checks)
	}
	if _, exists := checksByName(noPsRep.Checks)["dedup_prescreen"]; exists {
		t.Errorf("dedup_prescreen must be omitted when NoPrescreens=true")
	}

	// 3. ToJSONPayload and ToDict redact secrets in Checks[].Detail and PrescreenFindings[].Summary.
	t.Run("to_json_payload_and_dict_redact_secret_in_detail_and_summary", func(t *testing.T) {
		tok := "ghp_" + strings.Repeat("D3lIv5eC", 4) + "WXYZ"
		line := 9
		synthetic := &DeliveryCheckReport{
			OK:   true,
			Mode: "project",
			Checks: []checks.CheckResult{{
				Name:   "dedup_prescreen",
				Status: checks.StatusWarn,
				Detail: "1 advisory duplication warning(s) (e.g., src/peer_" + tok + ".py:9 [dedup_type1_exact])",
			}},
			PrescreenFindings: []prescreens.PrescreenFinding{{
				Category: prescreens.CategoryDedup,
				RuleID:   prescreens.DedupRuleType1Exact,
				Severity: prescreens.SeverityWarn,
				Path:     "src/clone.py",
				Line:     &line,
				Summary:  "Type-1 exact duplicate also at src/peer_" + tok + ".py:9-20",
				Snippet:  `tok = "` + tok + `"`,
			}},
		}
		payload := synthetic.ToJSONPayload()
		if strings.Contains(payload.Checks[0].Detail, tok) {
			t.Fatalf("ToJSONPayload leaked secret in check detail: %q", payload.Checks[0].Detail)
		}
		if strings.Contains(payload.PrescreenFindings[0].Summary, tok) {
			t.Fatalf("ToJSONPayload leaked secret in finding summary: %q", payload.PrescreenFindings[0].Summary)
		}
		dict := synthetic.ToDict()
		dictChecks := dict["checks"].([]map[string]any)
		if det, _ := dictChecks[0]["detail"].(string); strings.Contains(det, tok) {
			t.Fatalf("ToDict leaked secret in check detail: %q", det)
		}
	})
}

func TestCheckDelivery_RemoteSyncAndHeadRefOidFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "pull-request", "feat/remote-sync")

	// Set up a bare origin remote and push main (but NOT feat/remote-sync yet).
	originBare := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(originBare, 0o755); err != nil {
		t.Fatalf("mkdir origin: %v", err)
	}
	runGitTest(t, originBare, "init", "--bare")
	runGitTest(t, repo, "remote", "add", "origin", originBare)
	runGitTest(t, repo, "push", "-u", "origin", "main")

	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	// Verify ghPRViewCmd requests headRefOid and url.
	var capturedCmd []string
	capturingGreenRunner := func(oid, baseRef string) GhRunner {
		payload := mustJSON(t, map[string]any{
			"number":           77,
			"state":            "OPEN",
			"isDraft":          false,
			"baseRefName":      baseRef,
			"headRefOid":       oid,
			"mergeStateStatus": "CLEAN",
			"url":              "https://github.com/acme/demo/pull/77",
			"statusCheckRollup": []map[string]any{
				{"__typename": "CheckRun", "name": "ci/test", "status": "COMPLETED", "conclusion": "SUCCESS"},
			},
		})
		return func(_ context.Context, cmd []string, _ string) (*GhResult, error) {
			capturedCmd = append([]string(nil), cmd...)
			return &GhResult{ExitCode: 0, Stdout: payload}, nil
		}
	}

	// 1. Branch never pushed to origin -> remote_sync FAIL (OK=false).
	repUnpushedBranch, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    capturingGreenRunner(headSHA, "main"),
	})
	if err != nil {
		t.Fatalf("CheckDelivery unpushed branch err: %v", err)
	}
	if repUnpushedBranch.OK {
		t.Fatalf("expected OK=false when branch is not pushed to origin; checks=%+v", repUnpushedBranch.Checks)
	}
	rs1 := checksByName(repUnpushedBranch.Checks)["remote_sync"]
	if rs1.Status != checks.StatusFail || !strings.Contains(rs1.Detail, "not pushed to origin") {
		t.Fatalf("expected remote_sync FAIL for unpushed branch, got %+v", rs1)
	}
	if len(capturedCmd) < 5 || !strings.Contains(capturedCmd[4], "headRefOid") || !strings.Contains(capturedCmd[4], "url") {
		t.Fatalf("expected ghPRViewCmd --json to include headRefOid and url, got %v", capturedCmd)
	}

	// 2. Push feat/remote-sync so origin/feat/remote-sync == HEAD AND headRefOid == HEAD -> PASS.
	runGitTest(t, repo, "push", "-u", "origin", "feat/remote-sync")
	repSynced, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipSweepVerify: true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
		GhRunner:        capturingGreenRunner(headSHA, "main"),
	})
	if err != nil {
		t.Fatalf("CheckDelivery synced err: %v", err)
	}
	if !repSynced.OK {
		t.Fatalf("expected OK=true when synced and headRefOid matches; checks=%+v", repSynced.Checks)
	}
	if repSynced.PRHeadRefOid == nil || *repSynced.PRHeadRefOid != headSHA {
		t.Fatalf("expected PRHeadRefOid=%q, got %v", headSHA, repSynced.PRHeadRefOid)
	}
	if rs := checksByName(repSynced.Checks)["remote_sync"]; rs.Status != checks.StatusPass {
		t.Fatalf("expected remote_sync PASS, got %+v", rs)
	}
	if ci := checksByName(repSynced.Checks)["ci_checks"]; ci.Status != checks.StatusPass {
		t.Fatalf("expected ci_checks PASS, got %+v", ci)
	}

	// 3. Stale PR headRefOid (PR still points to old SHA even when origin/branch matches HEAD) -> ci_checks FAIL.
	staleOID := strings.Repeat("a", 40)
	if staleOID == headSHA {
		staleOID = strings.Repeat("b", 40)
	}
	repStaleOID, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    capturingGreenRunner(staleOID, "main"),
	})
	if err != nil {
		t.Fatalf("CheckDelivery stale headRefOid err: %v", err)
	}
	if repStaleOID.OK {
		t.Fatalf("expected OK=false on stale headRefOid; checks=%+v", repStaleOID.Checks)
	}
	if ci := checksByName(repStaleOID.Checks)["ci_checks"]; ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "headRefOid") {
		t.Fatalf("expected ci_checks FAIL mentioning headRefOid, got %+v", ci)
	}

	// 4. Wrong baseRefName -> ci_checks FAIL.
	repWrongBase, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    capturingGreenRunner(headSHA, "release/next"),
	})
	if err != nil || repWrongBase.OK {
		t.Fatalf("expected OK=false on wrong baseRefName; err=%v ok=%v", err, repWrongBase.OK)
	}
	if ci := checksByName(repWrongBase.Checks)["ci_checks"]; ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "release/next") {
		t.Fatalf("expected ci_checks FAIL for base branch mismatch, got %+v", ci)
	}

	// 5. Make an unpushed local commit (HEAD != origin/feat/remote-sync) -> remote_sync FAIL.
	writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 3\n")
	runGitTest(t, repo, "add", "src/app.py")
	runGitTest(t, repo, "commit", "-m", "unpushed local commit")
	newHeadSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	repUnpushedCommit, err := CheckDelivery(ctx, repo, DeliveryOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		GhRunner:    capturingGreenRunner(newHeadSHA, "main"),
	})
	if err != nil {
		t.Fatalf("CheckDelivery unpushed commit err: %v", err)
	}
	if repUnpushedCommit.OK {
		t.Fatalf("expected OK=false with unpushed local commit; checks=%+v", repUnpushedCommit.Checks)
	}
	if rs := checksByName(repUnpushedCommit.Checks)["remote_sync"]; rs.Status != checks.StatusFail || !strings.Contains(rs.Detail, "does not match origin/feat/remote-sync") {
		t.Fatalf("expected remote_sync FAIL for unpushed commit, got %+v", rs)
	}

	// 6. --skip-ci opt-out skips BOTH remote_sync and ci_checks cleanly -> PASS.
	repSkipCI, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:          true,
		SkipSweepVerify: true,
		HomeDir:         home,
		DiskUsageFn:     ampleDisk,
		GhRunner: func(_ context.Context, _ []string, _ string) (*GhResult, error) {
			return nil, errors.New("gh must not be called with --skip-ci")
		},
	})
	if err != nil || !repSkipCI.OK {
		t.Fatalf("expected OK=true with --skip-ci opt-out; err=%v checks=%+v", err, repSkipCI.Checks)
	}
	if rs := checksByName(repSkipCI.Checks)["remote_sync"]; rs.Status != checks.StatusPass || !strings.Contains(rs.Detail, "skipped via --skip-ci") {
		t.Fatalf("expected remote_sync skipped via --skip-ci, got %+v", rs)
	}
	if ci := checksByName(repSkipCI.Checks)["ci_checks"]; ci.Status != checks.StatusPass || !strings.Contains(ci.Detail, "skipped via --skip-ci") {
		t.Fatalf("expected ci_checks skipped via --skip-ci, got %+v", ci)
	}
}

func TestDeliveryAndCleanupJSONMarshalingNoEscapeAndNonNilSlices(t *testing.T) {
	t.Parallel()
	tok := "ghp_" + strings.Repeat("D3l1v3rY", 4) + "9876"

	// Zero values must serialize slices as [] (never null).
	for _, tc := range []struct {
		name string
		val  any
		keys []string
	}{
		{
			name: "DeliveryCheckReport",
			val:  DeliveryCheckReport{},
			keys: []string{`"dirty_files":[]`, `"checks":[]`, `"prescreen_findings":[]`},
		},
		{
			name: "DeliveryJSONPayload",
			val:  DeliveryJSONPayload{},
			keys: []string{`"dirty_files":[]`, `"checks":[]`, `"prescreen_findings":[]`},
		},
		{
			name: "CleanupReport",
			val:  CleanupReport{},
			keys: []string{`"items":[]`},
		},
		{
			name: "CleanupJSONPayload",
			val:  CleanupJSONPayload{},
			keys: []string{`"items":[]`},
		},
	} {
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", tc.name, err)
		}
		s := string(raw)
		for _, wantKey := range tc.keys {
			if !strings.Contains(s, wantKey) {
				t.Fatalf("%s missing %s: %s", tc.name, wantKey, s)
			}
		}
	}

	// Secret redaction + SetEscapeHTML(false) on CleanupReport & DeliveryJSONPayload.
	scratch := "/tmp/scratch_<dir>&" + tok
	cleanRep := CleanupReport{
		OK:         true,
		RepoRoot:   "/repo/a<b&" + tok,
		ScratchDir: &scratch,
		Items: []CleanupItem{{
			Path:   "/repo/.pytest_cache_<x>&" + tok,
			Scope:  "repo",
			Kind:   "dir",
			Action: "removed",
			Detail: "removed a < b && token=" + tok,
		}},
	}
	rawClean, err := cleanRep.MarshalJSON()
	if err != nil {
		t.Fatalf("cleanRep.MarshalJSON(): %v", err)
	}
	sClean := string(rawClean)
	if strings.Contains(sClean, `\u003c`) || strings.Contains(sClean, `\u003e`) || strings.Contains(sClean, `\u0026`) {
		t.Fatalf("CleanupReport.MarshalJSON HTML-escaped output: %s", sClean)
	}
	if strings.Contains(sClean, tok) {
		t.Fatalf("CleanupReport.MarshalJSON leaked secret: %s", sClean)
	}

	delivPayload := DeliveryJSONPayload{
		Repo:   "/repo/a<b&" + tok,
		Branch: "feat/a<b&" + tok,
		Checks: []checks.CheckResult{{
			Name:   "ci_checks",
			Status: checks.StatusFail,
			Detail: "a < b && token=" + tok,
		}},
	}
	rawDeliv, err := delivPayload.MarshalJSON()
	if err != nil {
		t.Fatalf("delivPayload.MarshalJSON(): %v", err)
	}
	sDeliv := string(rawDeliv)
	if strings.Contains(sDeliv, `\u003c`) || strings.Contains(sDeliv, `\u0026`) || strings.Contains(sDeliv, tok) {
		t.Fatalf("DeliveryJSONPayload.MarshalJSON escaped or leaked secret: %s", sDeliv)
	}
	// Verify non-mutation on caller structs.
	if !strings.Contains(delivPayload.Repo, tok) || !strings.Contains(delivPayload.Checks[0].Detail, tok) {
		t.Fatalf("DeliveryJSONPayload.MarshalJSON mutated caller struct")
	}
	if !strings.Contains(cleanRep.RepoRoot, tok) || !strings.Contains(cleanRep.Items[0].Detail, tok) {
		t.Fatalf("CleanupReport.MarshalJSON mutated caller struct")
	}
}

func TestCheckDeliveryExplicitNullOrEmptyHeadRefOidFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "pull-request", "feat/head-oid-null")

	originBare := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(originBare, 0o755); err != nil {
		t.Fatalf("mkdir origin: %v", err)
	}
	runGitTest(t, originBare, "init", "--bare")
	runGitTest(t, repo, "remote", "add", "origin", originBare)
	runGitTest(t, repo, "push", "-u", "origin", "main")
	runGitTest(t, repo, "push", "-u", "origin", "feat/head-oid-null")

	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	makeRunner := func(payload map[string]any) GhRunner {
		raw := mustJSON(t, payload)
		return func(_ context.Context, _ []string, _ string) (*GhResult, error) {
			return &GhResult{ExitCode: 0, Stdout: raw}, nil
		}
	}

	basePayload := func() map[string]any {
		return map[string]any{
			"number":           88,
			"state":            "OPEN",
			"isDraft":          false,
			"baseRefName":      "main",
			"headRefOid":       headSHA,
			"mergeStateStatus": "CLEAN",
			"statusCheckRollup": []map[string]any{
				{"__typename": "CheckRun", "name": "ci/test", "status": "COMPLETED", "conclusion": "SUCCESS"},
			},
		}
	}

	failCases := []struct {
		name string
		val  any
	}{
		{name: "explicit_null", val: nil},
		{name: "empty_string", val: ""},
		{name: "whitespace_only", val: "   \t  "},
		{name: "non_string_number", val: 12345},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := basePayload()
			p["headRefOid"] = tc.val
			rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				GhRunner:    makeRunner(p),
			})
			if err != nil {
				t.Fatalf("CheckDelivery(%s) unexpected err: %v", tc.name, err)
			}
			if rep.OK {
				t.Fatalf("%s: expected OK=false when headRefOid is malformed/empty, checks=%+v", tc.name, rep.Checks)
			}
			ci := checksByName(rep.Checks)["ci_checks"]
			if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, "headRefOid") {
				t.Fatalf("%s: expected ci_checks FAIL mentioning headRefOid, got %+v", tc.name, ci)
			}
		})
	}

	// PRE130-SEC-13: omitted, null, or empty state / headRefOid / baseRefName MUST all fail closed.
	for _, field := range []string{"headRefOid", "state", "baseRefName"} {
		for _, mode := range []string{"omitted", "null", "empty"} {
			t.Run(field+"_"+mode+"_fails_closed", func(t *testing.T) {
				t.Parallel()
				p := basePayload()
				switch mode {
				case "omitted":
					delete(p, field)
				case "null":
					p[field] = nil
				case "empty":
					p[field] = "   "
				}
				rep, err := CheckDelivery(ctx, repo, DeliveryOptions{
					SkipSweepVerify: true,
					HomeDir:         home,
					DiskUsageFn:     ampleDisk,
					GhRunner:        makeRunner(p),
				})
				if err != nil {
					t.Fatalf("CheckDelivery(%s=%s) unexpected err: %v", field, mode, err)
				}
				if rep.OK {
					t.Fatalf("%s=%s must fail closed (OK=false), checks=%+v", field, mode, rep.Checks)
				}
				ci := checksByName(rep.Checks)["ci_checks"]
				if ci.Status != checks.StatusFail || !strings.Contains(ci.Detail, field) {
					t.Fatalf("%s=%s expected ci_checks FAIL mentioning %s, got %+v", field, mode, field, ci)
				}
			})
		}
	}
}

func TestCheckDeliverySweepReceiptFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home, repo := setupDeliveryRepo(t, "direct-merge", "main")
	runGitTest(t, repo, "checkout", "-b", "feat/sweep-receipt-gate")
	writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 2\n")
	runGitTest(t, repo, "add", "src/app.py")
	runGitTest(t, repo, "commit", "-m", "non-exempt code change")

	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	// 1. Without --skip-sweep-verify and with no receipt -> FAIL sweep_receipt.
	repMissing, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(missing receipt) err: %v", err)
	}
	if repMissing.OK {
		t.Fatalf("expected CheckDelivery to FAIL when receipt is missing; checks=%+v", repMissing.Checks)
	}
	srMissing := checksByName(repMissing.Checks)["sweep_receipt"]
	if srMissing.Status != checks.StatusFail || !strings.Contains(srMissing.Detail, "no sweep receipt found") {
		t.Fatalf("expected sweep_receipt FAIL mentioning missing receipt, got %+v", srMissing)
	}

	// Record a pending receipt requiring code-review, refactoring, and triage.
	treeHash, zeroExit, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
	if err != nil || zeroExit {
		t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zeroExit, err)
	}
	required := []string{
		sweepreceipt.PassCodeReview,
		sweepreceipt.PassRefactoring,
		sweepreceipt.PassTriage,
	}
	if _, err := sweepreceipt.RecordPendingReceipt(repo, "main", headSHA, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}

	// 2. Stamp code-review + triage (distinct agents) but OMIT refactoring -> FAIL naming refactoring.
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef:     "main",
		Pass:        sweepreceipt.PassCodeReview,
		AgentID:     "reviewer-1",
		LoadedSkill: "code-reviewer",
		Findings:    0,
		HomeDir:     home,
	}); err != nil {
		t.Fatalf("StampPass(code-review): %v", err)
	}
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef:     "main",
		Pass:        sweepreceipt.PassTriage,
		AgentID:     "triager-1",
		LoadedSkill: "triage-specialist",
		Findings:    0,
		HomeDir:     home,
	}); err != nil {
		t.Fatalf("StampPass(triage): %v", err)
	}

	repMissingRef, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(missing refactoring) err: %v", err)
	}
	if repMissingRef.OK {
		t.Fatalf("expected CheckDelivery to FAIL when refactoring pass is missing; checks=%+v", repMissingRef.Checks)
	}
	srMissingRef := checksByName(repMissingRef.Checks)["sweep_receipt"]
	if srMissingRef.Status != checks.StatusFail || !strings.Contains(srMissingRef.Detail, sweepreceipt.PassRefactoring) {
		t.Fatalf("expected sweep_receipt FAIL naming refactoring, got %+v", srMissingRef)
	}

	// 3. Stamp refactoring cleanly -> CheckDelivery PASSES!
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef:     "main",
		Pass:        sweepreceipt.PassRefactoring,
		AgentID:     "refactor-1",
		LoadedSkill: "refactoring-specialist",
		Findings:    0,
		HomeDir:     home,
	}); err != nil {
		t.Fatalf("StampPass(refactoring): %v", err)
	}
	repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(all stamped) err: %v", err)
	}
	if !repPass.OK {
		t.Fatalf("expected CheckDelivery PASS once all required passes stamped; checks=%+v", repPass.Checks)
	}
	if sr := checksByName(repPass.Checks)["sweep_receipt"]; sr.Status != checks.StatusPass {
		t.Fatalf("expected sweep_receipt PASS, got %+v", sr)
	}

	// 4. Hard Ban #3: re-stamping triage with same agent_id as reviewer -> FAIL!
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef:     "main",
		Pass:        sweepreceipt.PassTriage,
		AgentID:     "reviewer-1",
		LoadedSkill: "triage-specialist",
		Findings:    0,
		HomeDir:     home,
	}); err != nil {
		t.Fatalf("StampPass(triage same agent): %v", err)
	}
	repHB3, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(Hard Ban #3) err: %v", err)
	}
	if repHB3.OK {
		t.Fatalf("expected CheckDelivery FAIL on Hard Ban #3 violation; checks=%+v", repHB3.Checks)
	}
	if sr := checksByName(repHB3.Checks)["sweep_receipt"]; sr.Status != checks.StatusFail || !strings.Contains(sr.Detail, "Hard Ban #3") {
		t.Fatalf("expected sweep_receipt FAIL mentioning Hard Ban #3, got %+v", sr)
	}
	// Restore distinct triager so receipt is valid again.
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		BaseRef:     "main",
		Pass:        sweepreceipt.PassTriage,
		AgentID:     "triager-1",
		LoadedSkill: "triage-specialist",
		Findings:    0,
		HomeDir:     home,
	}); err != nil {
		t.Fatalf("StampPass(restore triage): %v", err)
	}

	// 5. Exempt-only commit (docs/findings.md) MUST NOT invalidate the receipt -> STILL PASSES!
	if _, err := findings.CompleteBranch(ctx, repo, findings.CompleteOptions{
		Summary: "Sweep clean.",
		HomeDir: home,
	}); err != nil {
		t.Fatalf("findings.CompleteBranch: %v", err)
	}
	runGitTest(t, repo, "add", "docs/findings.md")
	runGitTest(t, repo, "commit", "-m", "record sweep ledger in exempt docs/findings.md")

	repExempt, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(after exempt commit) err: %v", err)
	}
	if !repExempt.OK {
		t.Fatalf("expected CheckDelivery STILL PASS after exempt-only docs/findings.md commit; checks=%+v", repExempt.Checks)
	}
	if sr := checksByName(repExempt.Checks)["sweep_receipt"]; sr.Status != checks.StatusPass {
		t.Fatalf("expected sweep_receipt PASS after exempt-only commit, got %+v", sr)
	}

	// 6. 1-line non-exempt code edit commit MUST immediately invalidate the receipt -> FAIL!
	writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 3\n")
	runGitTest(t, repo, "add", "src/app.py")
	runGitTest(t, repo, "commit", "-m", "1-line post-sweep non-exempt edit")

	repStale, err := CheckDelivery(ctx, repo, DeliveryOptions{
		SkipCI:      true,
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("CheckDelivery(after 1-line edit) err: %v", err)
	}
	if repStale.OK {
		t.Fatalf("expected CheckDelivery FAIL immediately after 1-line non-exempt edit; checks=%+v", repStale.Checks)
	}
	if sr := checksByName(repStale.Checks)["sweep_receipt"]; sr.Status != checks.StatusFail || !strings.Contains(sr.Detail, "no sweep receipt found") {
		t.Fatalf("expected sweep_receipt FAIL after 1-line edit, got %+v", sr)
	}
}

func TestCheckDeliveryWave4AAheadFFOnlyAndEphemeralArtifacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("ahead_of_base", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "main")
		// Branch created at exact same commit as main (0 commits ahead) -> FAIL ahead_of_base.
		runGitTest(t, repo, "checkout", "-b", "feat/zero-ahead")
		repZero, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(zero ahead) err: %v", err)
		}
		if repZero.OK {
			t.Fatalf("expected CheckDelivery FAIL with 0 commits ahead; checks=%+v", repZero.Checks)
		}
		aobZero := checksByName(repZero.Checks)["ahead_of_base"]
		if aobZero.Status != checks.StatusFail || !strings.Contains(aobZero.Detail, "0 commits ahead") {
			t.Fatalf("unexpected ahead_of_base for HEAD==base: %+v", aobZero)
		}

		// Advance main so feat/zero-ahead is strictly behind main (still 0 commits ahead) -> FAIL ahead_of_base.
		runGitTest(t, repo, "checkout", "main")
		writeTestFile(t, filepath.Join(repo, "src", "app.py"), "def run() -> int:\n    return 99\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "advance main")
		runGitTest(t, repo, "checkout", "feat/zero-ahead")

		repBehind, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(behind base) err: %v", err)
		}
		if repBehind.OK {
			t.Fatalf("expected CheckDelivery FAIL when behind base; checks=%+v", repBehind.Checks)
		}
		aobBehind := checksByName(repBehind.Checks)["ahead_of_base"]
		if aobBehind.Status != checks.StatusFail || !strings.Contains(aobBehind.Detail, "0 commits ahead") {
			t.Fatalf("unexpected ahead_of_base for HEAD behind base: %+v", aobBehind)
		}

		// Add 1 commit on feature branch -> PASS ahead_of_base.
		writeTestFile(t, filepath.Join(repo, "src", "feature.py"), "VALUE = 1\n")
		runGitTest(t, repo, "add", "src/feature.py")
		runGitTest(t, repo, "commit", "-m", "feature work")

		repAhead, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(1 ahead) err: %v", err)
		}
		aobAhead := checksByName(repAhead.Checks)["ahead_of_base"]
		if aobAhead.Status != checks.StatusPass {
			t.Fatalf("expected ahead_of_base PASS with 1 commit ahead, got %+v", aobAhead)
		}
	})

	t.Run("ff_only_possible", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/ff-check")

		// Configure direct-merge + ff-only on linear (fast-forwardable) feature branch -> PASS.
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Git.DeliveryMode = "direct-merge"
		cfg.Git.MergeStrategy = "ff-only"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(ff-only): %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml")
		runGitTest(t, repo, "commit", "-m", "set ff-only")

		repLinear, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(linear ff-only) err: %v", err)
		}
		if !repLinear.OK {
			t.Fatalf("expected linear ff-only CheckDelivery PASS; checks=%+v", repLinear.Checks)
		}
		ffLinear := checksByName(repLinear.Checks)["ff_only_possible"]
		if ffLinear.Status != checks.StatusPass || !strings.Contains(ffLinear.Detail, "possible") {
			t.Fatalf("unexpected linear ff_only_possible: %+v", ffLinear)
		}

		// Diverge main so fast-forward is impossible -> FAIL ff_only_possible.
		runGitTest(t, repo, "checkout", "main")
		writeTestFile(t, filepath.Join(repo, "src", "main_diverge.py"), "DIVERGED = True\n")
		runGitTest(t, repo, "add", "src/main_diverge.py")
		runGitTest(t, repo, "commit", "-m", "diverge main")
		runGitTest(t, repo, "checkout", "feat/ff-check")

		repDiverged, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(diverged ff-only) err: %v", err)
		}
		if repDiverged.OK {
			t.Fatalf("expected diverged ff-only CheckDelivery FAIL; checks=%+v", repDiverged.Checks)
		}
		ffDiv := checksByName(repDiverged.Checks)["ff_only_possible"]
		if ffDiv.Status != checks.StatusFail || !strings.Contains(ffDiv.Detail, "fast-forward merge") || !strings.Contains(ffDiv.Detail, "rebase") {
			t.Fatalf("unexpected diverged ff_only_possible: %+v", ffDiv)
		}

		// Switch strategy to squash (direct-merge + squash) on diverged base -> PASS ff_only_possible.
		cfg.Git.MergeStrategy = "squash"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(squash): %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml")
		runGitTest(t, repo, "commit", "-m", "switch to squash")

		repSquash, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(diverged squash) err: %v", err)
		}
		if !repSquash.OK {
			t.Fatalf("expected diverged squash CheckDelivery PASS; checks=%+v", repSquash.Checks)
		}
		if ffSq := checksByName(repSquash.Checks)["ff_only_possible"]; ffSq.Status != checks.StatusPass {
			t.Fatalf("expected ff_only_possible PASS for squash, got %+v", ffSq)
		}

		// Switch delivery_mode to pull-request with ff-only on diverged base -> PASS ff_only_possible.
		cfg.Git.DeliveryMode = "pull-request"
		cfg.Git.MergeStrategy = "ff-only"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(pull-request): %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml")
		runGitTest(t, repo, "commit", "-m", "switch to pull-request")

		repPR, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(diverged pull-request) err: %v", err)
		}
		if !repPR.OK {
			t.Fatalf("expected diverged pull-request CheckDelivery PASS; checks=%+v", repPR.Checks)
		}
		if ffPR := checksByName(repPR.Checks)["ff_only_possible"]; ffPR.Status != checks.StatusPass {
			t.Fatalf("expected ff_only_possible PASS for pull-request, got %+v", ffPR)
		}
	})

	t.Run("ephemeral_artifacts", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/ephemeral")

		// Explicitly gitignore allowlisted ephemeral artifacts so working_tree stays clean.
		writeTestFile(t, filepath.Join(repo, ".gitignore"), ".pytest_cache/\n.stewardkit-tmp*\ncoverage.out\n.stewardkit-handoff-*\n")
		runGitTest(t, repo, "add", ".gitignore")
		runGitTest(t, repo, "commit", "-m", "gitignore ephemeral artifacts")

		// Create gitignored leftover artifacts in repo root.
		writeTestFile(t, filepath.Join(repo, ".pytest_cache", "README.md"), "cache\n")
		writeTestFile(t, filepath.Join(repo, ".stewardkit-tmp-foo", "scratch.txt"), "tmp\n")
		writeTestFile(t, filepath.Join(repo, "coverage.out"), "mode: set\n")
		writeTestFile(t, filepath.Join(repo, ".stewardkit-handoff-foo.md"), "# handoff\n")

		repDirtyEph, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(ephemeral artifacts) err: %v", err)
		}
		if repDirtyEph.OK {
			t.Fatalf("expected CheckDelivery FAIL on leftover gitignored ephemeral artifacts; checks=%+v", repDirtyEph.Checks)
		}
		byName := checksByName(repDirtyEph.Checks)
		if byName["working_tree"].Status != checks.StatusPass {
			t.Fatalf("expected working_tree PASS for gitignored artifacts, got %+v", byName["working_tree"])
		}
		eph := byName["ephemeral_artifacts"]
		if eph.Status != checks.StatusFail ||
			!strings.Contains(eph.Detail, ".pytest_cache") ||
			!strings.Contains(eph.Detail, ".stewardkit-tmp-foo") ||
			!strings.Contains(eph.Detail, "coverage.out") ||
			!strings.Contains(eph.Detail, ".stewardkit-handoff-foo.md") ||
			!strings.Contains(eph.Detail, "stewardkit cleanup") {
			t.Fatalf("unexpected ephemeral_artifacts FAIL detail: %+v", eph)
		}

		// Removing them via RunCleanup makes ephemeral_artifacts PASS.
		cleanRep, err := RunCleanup(ctx, repo, CleanupOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCleanup err: %v", err)
		}
		if cleanRep.RemovedCount != 4 {
			t.Fatalf("expected 4 removed artifacts, got %+v", cleanRep)
		}

		repClean, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(after cleanup) err: %v", err)
		}
		if !repClean.OK {
			t.Fatalf("expected CheckDelivery PASS after RunCleanup; checks=%+v", repClean.Checks)
		}
		if ephClean := checksByName(repClean.Checks)["ephemeral_artifacts"]; ephClean.Status != checks.StatusPass {
			t.Fatalf("expected ephemeral_artifacts PASS after cleanup, got %+v", ephClean)
		}
	})

	t.Run("unconfirmed_intent", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/unconfirmed-intent")

		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\n- Goal: ship safely (Inferred \u2014 confirm)\n")
		runGitTest(t, repo, "add", "docs/intent.md")
		runGitTest(t, repo, "commit", "-m", "add inferred intent marker")

		repFail, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			AllowProtected:  true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(unconfirmed intent) err: %v", err)
		}
		if repFail.OK {
			t.Fatalf("expected CheckDelivery FAIL on unconfirmed intent marker; checks=%+v", repFail.Checks)
		}
		uiFail := checksByName(repFail.Checks)["unconfirmed_intent"]
		if uiFail.Status != checks.StatusFail {
			t.Fatalf("expected unconfirmed_intent FAIL at delivery, got %+v", uiFail)
		}

		// Confirm intent by removing marker -> PASS.
		writeTestFile(t, filepath.Join(repo, "docs", "intent.md"), "# Intent\n\n- Goal: ship safely.\n")
		runGitTest(t, repo, "add", "docs/intent.md")
		runGitTest(t, repo, "commit", "-m", "confirm intent")

		repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			AllowProtected:  true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(confirmed intent) err: %v", err)
		}
		if !repPass.OK {
			t.Fatalf("expected CheckDelivery PASS once intent confirmed; checks=%+v", repPass.Checks)
		}
		if uiPass := checksByName(repPass.Checks)["unconfirmed_intent"]; uiPass.Status != checks.StatusPass {
			t.Fatalf("expected unconfirmed_intent PASS, got %+v", uiPass)
		}
	})

	t.Run("global_zero_footprint", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatalf("mkdir home: %v", err)
		}
		repo := filepath.Join(tmp, "global-repo")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package main\n")
		initGitTestRepo(t, repo, "main")

		runGitTest(t, repo, "checkout", "-b", "feat/global-clean")
		writeTestFile(t, filepath.Join(repo, "app.go"), "package main\n\nfunc main() {}\n")
		runGitTest(t, repo, "add", "app.go")
		runGitTest(t, repo, "commit", "-m", "clean global mode change")

		repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(global clean) err: %v", err)
		}
		if !repPass.OK {
			t.Fatalf("expected clean global mode CheckDelivery PASS; checks=%+v", repPass.Checks)
		}
		if gzfPass := checksByName(repPass.Checks)["global_zero_footprint"]; gzfPass.Status != checks.StatusPass {
			t.Fatalf("expected global_zero_footprint PASS, got %+v", gzfPass)
		}

		// Introducing docs/findings.md in Global Mode violates zero-footprint -> FAIL.
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n")
		runGitTest(t, repo, "add", "docs/findings.md")
		runGitTest(t, repo, "commit", "-m", "leak docs/findings.md in global mode")

		repFail, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(global leak) err: %v", err)
		}
		if repFail.OK {
			t.Fatalf("expected CheckDelivery FAIL when docs/findings.md is added in Global Mode; checks=%+v", repFail.Checks)
		}
		gzfFail := checksByName(repFail.Checks)["global_zero_footprint"]
		if gzfFail.Status != checks.StatusFail || !strings.Contains(gzfFail.Detail, "docs/findings.md") {
			t.Fatalf("expected global_zero_footprint FAIL citing docs/findings.md, got %+v", gzfFail)
		}
	})

	t.Run("findings_hygiene", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/findings-hygiene")

		// 1. Open finding -> FAIL findings_hygiene.
		if _, err := findings.RecordFinding(ctx, repo, findings.RecordOptions{
			FindingID: "F-01",
			Status:    "Open",
			Summary:   "Unresolved bug",
			Triage:    "Kept",
			Bar:       "Bug",
			HomeDir:   home,
		}); err != nil {
			t.Fatalf("RecordFinding(open): %v", err)
		}
		runGitTest(t, repo, "add", "docs/findings.md")
		runGitTest(t, repo, "commit", "-m", "record open finding")

		repOpen, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(open finding) err: %v", err)
		}
		if repOpen.OK {
			t.Fatalf("expected CheckDelivery FAIL on open finding; checks=%+v", repOpen.Checks)
		}
		fhOpen := checksByName(repOpen.Checks)["findings_hygiene"]
		if fhOpen.Status != checks.StatusFail || !strings.Contains(fhOpen.Detail, "open finding") {
			t.Fatalf("expected findings_hygiene FAIL mentioning open finding, got %+v", fhOpen)
		}

		// 2. Close finding without completion stamp -> FAIL findings_hygiene (missing completion stamp).
		if _, err := findings.RecordFinding(ctx, repo, findings.RecordOptions{
			FindingID: "F-01",
			Status:    "Fixed",
			Summary:   "Resolved bug",
			Triage:    "Kept",
			Bar:       "Bug",
			HomeDir:   home,
		}); err != nil {
			t.Fatalf("RecordFinding(fixed): %v", err)
		}
		runGitTest(t, repo, "add", "docs/findings.md")
		runGitTest(t, repo, "commit", "-m", "close finding without completion stamp")

		repNoStamp, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(missing completion stamp) err: %v", err)
		}
		if repNoStamp.OK {
			t.Fatalf("expected CheckDelivery FAIL on missing completion stamp; checks=%+v", repNoStamp.Checks)
		}
		fhNoStamp := checksByName(repNoStamp.Checks)["findings_hygiene"]
		if fhNoStamp.Status != checks.StatusFail || !strings.Contains(fhNoStamp.Detail, "missing completion stamp") {
			t.Fatalf("expected findings_hygiene FAIL mentioning missing completion stamp, got %+v", fhNoStamp)
		}

		// 3. Light profile skips findings_hygiene even with missing completion stamp.
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Profile = "light"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(light): %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml")
		runGitTest(t, repo, "commit", "-m", "switch to light profile")

		repLight, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(light profile) err: %v", err)
		}
		fhLight := checksByName(repLight.Checks)["findings_hygiene"]
		if fhLight.Status != checks.StatusPass || !strings.Contains(fhLight.Detail, "light") {
			t.Fatalf("expected findings_hygiene PASS skipped in light profile, got %+v", fhLight)
		}

		// 4. Restore strict profile and stamp completion -> PASS findings_hygiene.
		cfg.Profile = "strict"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(strict): %v", err)
		}
		if _, err := findings.CompleteBranch(ctx, repo, findings.CompleteOptions{
			Summary: "All findings fixed.",
			HomeDir: home,
		}); err != nil {
			t.Fatalf("findings.CompleteBranch: %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml", "docs/findings.md")
		runGitTest(t, repo, "commit", "-m", "complete findings ledger")

		repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(completed findings) err: %v", err)
		}
		if !repPass.OK {
			t.Fatalf("expected CheckDelivery PASS after findings complete; checks=%+v", repPass.Checks)
		}
		if fhPass := checksByName(repPass.Checks)["findings_hygiene"]; fhPass.Status != checks.StatusPass {
			t.Fatalf("expected findings_hygiene PASS, got %+v", fhPass)
		}
	})

	t.Run("no_test_figures_in_docs_diff_markdown", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/md-figures")

		// Add a concrete test figure to a non-exempt Markdown doc while docs/tests.md is absent.
		writeTestFile(t, filepath.Join(repo, "docs", "guide.md"), "# Guide\n\nAll 42 tests passed with 98% coverage.\n")
		runGitTest(t, repo, "add", "docs/guide.md")
		runGitTest(t, repo, "commit", "-m", "add concrete test figures in guide.md")

		repFail, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(diff md figures) err: %v", err)
		}
		if repFail.OK {
			t.Fatalf("expected CheckDelivery FAIL on diff-added concrete test figure in docs/guide.md; checks=%+v", repFail.Checks)
		}
		figFail := checksByName(repFail.Checks)["no_test_figures_in_docs"]
		if figFail.Status != checks.StatusFail || !strings.Contains(figFail.Detail, "docs/guide.md") {
			t.Fatalf("expected no_test_figures_in_docs FAIL citing docs/guide.md, got %+v", figFail)
		}

		// Remove concrete figures -> PASS with preserved skip detail when docs/tests.md is absent.
		writeTestFile(t, filepath.Join(repo, "docs", "guide.md"), "# Guide\n\nRun the full test suite before delivery.\n")
		runGitTest(t, repo, "add", "docs/guide.md")
		runGitTest(t, repo, "commit", "-m", "remove concrete test figures from guide.md")

		repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(clean guide.md) err: %v", err)
		}
		if !repPass.OK {
			t.Fatalf("expected CheckDelivery PASS once concrete figures removed; checks=%+v", repPass.Checks)
		}
		figPass := checksByName(repPass.Checks)["no_test_figures_in_docs"]
		if figPass.Status != checks.StatusPass || !strings.Contains(figPass.Detail, "skipped (docs/tests.md not present; bar.require_tests_doc_parity = false)") {
			t.Fatalf("expected preserved skip message in no_test_figures_in_docs, got %+v", figPass)
		}
	})

	t.Run("real_cases_only", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/real-cases")

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Bar.RealCasesOnly = true
		cfg.Bar.RequireTestsDocParity = false
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(real_cases_only): %v", err)
		}
		// Add an edge-case test entry in docs/tests.md missing provenance (date + source).
		writeTestFile(t, filepath.Join(repo, "docs", "tests.md"), "# Tests\n\n### tests/test_app.py\n\n- `test_edge_case`: handles nil input.\n")
		runGitTest(t, repo, "add", ".stewardkit.toml", "docs/tests.md")
		runGitTest(t, repo, "commit", "-m", "enable real_cases_only without provenance")

		repFail, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(real_cases_only fail) err: %v", err)
		}
		if repFail.OK {
			t.Fatalf("expected CheckDelivery FAIL on real_cases_only provenance violation; checks=%+v", repFail.Checks)
		}
		rcFail := checksByName(repFail.Checks)["real_cases_only"]
		if rcFail.Status != checks.StatusFail || !strings.Contains(rcFail.Detail, "docs/tests.md") {
			t.Fatalf("expected real_cases_only FAIL citing docs/tests.md, got %+v", rcFail)
		}

		// Add real-case date + source provenance citation -> PASS.
		writeTestFile(t, filepath.Join(repo, "docs", "tests.md"), "# Tests\n\n### tests/test_app.py\n\n- `test_edge_case`: handles nil input (real case: 2026-12-19, issue #42).\n")
		runGitTest(t, repo, "add", "docs/tests.md")
		runGitTest(t, repo, "commit", "-m", "add real-case provenance citation")

		repPass, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(real_cases_only pass) err: %v", err)
		}
		if !repPass.OK {
			t.Fatalf("expected CheckDelivery PASS once provenance citation added; checks=%+v", repPass.Checks)
		}
		if rcPass := checksByName(repPass.Checks)["real_cases_only"]; rcPass.Status != checks.StatusPass {
			t.Fatalf("expected real_cases_only PASS, got %+v", rcPass)
		}
	})

	t.Run("C1_P2_performance_audit_mode_off_skips_perf_prescreen", func(t *testing.T) {
		t.Parallel()
		home, repo := setupDeliveryRepo(t, "direct-merge", "feat/perf-mode-delivery")

		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Bar.PerformanceAudit = true
		cfg.Bar.PerformanceAuditMode = "off"
		cfg.Bar.RequireTestsDocParity = false
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(off): %v", err)
		}
		writeTestFile(t, filepath.Join(repo, "src", "hot.py"), "import re\n\ndef slow(items):\n    for x in items:\n        re.compile(x)\n")
		runGitTest(t, repo, "add", ".stewardkit.toml", "src/hot.py")
		runGitTest(t, repo, "commit", "-m", "add loop regex under performance_audit_mode off")

		repOff, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(perf off): %v", err)
		}
		perfOff := checksByName(repOff.Checks)["perf_prescreen"]
		if perfOff.Status != checks.StatusPass || !strings.Contains(strings.ToLower(perfOff.Detail), "skipped") {
			t.Errorf("performance_audit_mode=off expected perf_prescreen PASS skipped, got %+v", perfOff)
		}
		for _, pf := range repOff.PrescreenFindings {
			if pf.Category == "performance" {
				t.Errorf("performance_audit_mode=off expected 0 performance findings, got %+v", pf)
			}
		}

		// Switching to performance_audit_mode = "always" runs perf_prescreen and emits advisory WARN.
		cfg.Bar.PerformanceAuditMode = "always"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("config.WriteConfig(always): %v", err)
		}
		runGitTest(t, repo, "add", ".stewardkit.toml")
		runGitTest(t, repo, "commit", "-m", "switch performance_audit_mode to always")

		repOn, err := CheckDelivery(ctx, repo, DeliveryOptions{
			SkipCI:          true,
			SkipSweepVerify: true,
			HomeDir:         home,
			DiskUsageFn:     ampleDisk,
		})
		if err != nil {
			t.Fatalf("CheckDelivery(perf always): %v", err)
		}
		perfOn := checksByName(repOn.Checks)["perf_prescreen"]
		if perfOn.Status != checks.StatusWarn {
			t.Errorf("performance_audit_mode=always expected perf_prescreen WARN, got %+v", perfOn)
		}
	})
}
