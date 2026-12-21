package sweepprep

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func setupSimplifyProofProjectRepo(t *testing.T, testCmdTOML string) (repo, home string) {
	t.Helper()
	home = t.TempDir()
	repo = t.TempDir()

	cfgTOML := "[stewardkit]\nprofile = \"standard\"\n"
	if testCmdTOML != "" {
		cfgTOML += "\n[stewardkit.tests]\ncommand = " + testCmdTOML + "\n"
	}
	writeFile(t, filepath.Join(repo, ".stewardkit.toml"), cfgTOML)
	writeFile(t, filepath.Join(repo, "app.txt"), "hello\n")
	initGitMainAndBranch(t, repo, "initial commit", "feat/simplify")
	return repo, home
}

func findSimplifyCheck(t *testing.T, list []checks.CheckResult, name string) checks.CheckResult {
	t.Helper()
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, list)
	return checks.CheckResult{}
}

func TestRunSimplifyProof(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("SaveBaselineVerifyPostStatusAndClearRoundTrip", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, `["go", "version"]`)

		// Status before baseline: read-only, creates zero external dirs or repo files.
		st0, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("initial status error: %v", err)
		}
		if st0.OK || st0.Exists || st0.Verified {
			t.Errorf("initial status = %+v, want OK=false Exists=false Verified=false", st0)
		}
		if _, statErr := os.Lstat(filepath.Dir(st0.ProofPath)); !os.IsNotExist(statErr) {
			t.Errorf("read-only status unexpectedly created external dir %q", filepath.Dir(st0.ProofPath))
		}

		// Save green baseline using configured [stewardkit.tests].command.
		baseRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("save-baseline-tests error: %v", err)
		}
		if !baseRep.OK || !baseRep.Exists || baseRep.Verified {
			t.Fatalf("save-baseline-tests report = %+v, want OK=true Exists=true Verified=false", baseRep)
		}
		if baseRep.Record == nil || !baseRep.Record.BaselinePassed || baseRep.Record.PostVerified {
			t.Fatalf("baseline record = %+v, want BaselinePassed=true PostVerified=false", baseRep.Record)
		}
		if !simplifyProofSHA256RE.MatchString(baseRep.Record.CommandSHA256) {
			t.Errorf("CommandSHA256 = %q, want 64-hex SHA-256", baseRep.Record.CommandSHA256)
		}
		if baseRep.Record.BaselineHeadSHA == "" {
			t.Errorf("expected non-empty BaselineHeadSHA in git repo")
		}
		// Proof must live strictly outside repoRoot (zero repo footprint).
		relToRepo, relErr := filepath.Rel(repo, baseRep.ProofPath)
		if relErr == nil && !strings.HasPrefix(relToRepo, "..") {
			t.Errorf("proof path %q unexpectedly inside repo %q", baseRep.ProofPath, repo)
		}
		if statusOut := runGitTest(t, repo, "status", "--porcelain"); statusOut != "" {
			t.Errorf("save-baseline-tests polluted repo worktree: %q", statusOut)
		}

		// Status after baseline but before post verification: OK=false, baseline PASS, post FAIL.
		st1, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("mid status error: %v", err)
		}
		if st1.OK || !st1.Exists || st1.Verified {
			t.Errorf("mid status = %+v, want OK=false Exists=true Verified=false", st1)
		}
		if got := findSimplifyCheck(t, st1.Checks, "baseline_proof").Status; got != checks.StatusPass {
			t.Errorf("mid baseline_proof = %s, want PASS", got)
		}
		if got := findSimplifyCheck(t, st1.Checks, "post_proof").Status; got != checks.StatusFail {
			t.Errorf("mid post_proof = %s, want FAIL", got)
		}

		// Verify post-tests with exact matching command.
		postRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("verify-post-tests error: %v", err)
		}
		if !postRep.OK || !postRep.Exists || !postRep.Verified {
			t.Fatalf("verify-post-tests = %+v, want OK=true Exists=true Verified=true", postRep)
		}
		if postRep.Record == nil || !postRep.Record.PostVerified || postRep.Record.PostVerifiedAt == "" {
			t.Errorf("post record = %+v, want PostVerified=true", postRep.Record)
		}
		if got := findSimplifyCheck(t, postRep.Checks, "command_match").Status; got != checks.StatusPass {
			t.Errorf("command_match = %s, want PASS", got)
		}
		if got := findSimplifyCheck(t, postRep.Checks, "post_tests").Status; got != checks.StatusPass {
			t.Errorf("post_tests = %s, want PASS", got)
		}

		// Status after post verification: OK=true, Verified=true.
		st2, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("verified status error: %v", err)
		}
		if !st2.OK || !st2.Exists || !st2.Verified {
			t.Errorf("verified status = %+v, want OK=true Exists=true Verified=true", st2)
		}

		// Clear removes proof; second clear is idempotent.
		clr1, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionClear,
			HomeDir: home,
		})
		if err != nil || !clr1.OK || clr1.Exists {
			t.Fatalf("clear 1 = (%+v, %v), want OK=true Exists=false", clr1, err)
		}
		if _, statErr := os.Lstat(baseRep.ProofPath); !os.IsNotExist(statErr) {
			t.Errorf("proof file %q still exists after clear", baseRep.ProofPath)
		}
		clr2, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionClear,
			HomeDir: home,
		})
		if err != nil || !clr2.OK || clr2.Exists || !strings.Contains(clr2.Detail, "no simplify proof") {
			t.Errorf("idempotent clear 2 = (%+v, %v)", clr2, err)
		}
	})

	t.Run("SaveBaselineFailingCommandDoesNotPersistProof", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, "")
		failCmd := "go test ./definitely-nonexistent-stewardkit-pkg"
		rep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			TestCmd: &failCmd,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("unexpected error on failing baseline command: %v", err)
		}
		if rep.OK || rep.Exists || rep.Record != nil {
			t.Errorf("failing baseline report = %+v, want OK=false Exists=false Record=nil", rep)
		}
		if rep.TestResult == nil || rep.TestResult.Passed {
			t.Errorf("expected failing TestResult, got %+v", rep.TestResult)
		}
		if _, statErr := os.Lstat(rep.ProofPath); !os.IsNotExist(statErr) {
			t.Errorf("failing baseline must not write proof file %q", rep.ProofPath)
		}
	})

	t.Run("VerifyPostGuardsMissingBaselineCommandMismatchAndFailingPost", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, "")

		// 1. Missing baseline fails closed.
		cmdGoTest := "go test ."
		missRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("missing baseline returned err: %v", err)
		}
		if missRep.OK || missRep.Exists {
			t.Errorf("missing baseline report = %+v, want OK=false Exists=false", missRep)
		}
		if got := findSimplifyCheck(t, missRep.Checks, "baseline_proof").Status; got != checks.StatusFail {
			t.Errorf("missing baseline check = %s, want FAIL", got)
		}

		// 2. Write a minimal Go module with a passing test and save green baseline.
		writeFile(t, filepath.Join(repo, "go.mod"), "module example.com/simplifydemo\n\ngo 1.24\n")
		writeFile(t, filepath.Join(repo, "demo_test.go"), "package demo\nimport \"testing\"\nfunc TestDemo(t *testing.T) {}\n")
		baseRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		})
		if err != nil || !baseRep.OK {
			t.Fatalf("save green go test baseline = (%+v, %v)", baseRep, err)
		}

		// 3. Different/weaker command MUST fail closed on command_match without marking verified.
		weakerCmd := "go version"
		mismatchRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &weakerCmd,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("command mismatch returned err: %v", err)
		}
		if mismatchRep.OK || mismatchRep.Verified {
			t.Errorf("command mismatch report = %+v, want OK=false Verified=false", mismatchRep)
		}
		if got := findSimplifyCheck(t, mismatchRep.Checks, "command_match").Status; got != checks.StatusFail {
			t.Errorf("command_match = %s, want FAIL", got)
		}

		// 4. Break the Go test and run verify-post with the EXACT same command: must fail and stay unverified.
		writeFile(t, filepath.Join(repo, "demo_test.go"), "package demo\nimport \"testing\"\nfunc TestDemo(t *testing.T) { t.Fatal(\"regression\") }\n")
		failPostRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("failing post-test returned err: %v", err)
		}
		if failPostRep.OK || failPostRep.Verified {
			t.Errorf("failing post-test report = %+v, want OK=false Verified=false", failPostRep)
		}
		if got := findSimplifyCheck(t, failPostRep.Checks, "post_tests").Status; got != checks.StatusFail {
			t.Errorf("post_tests = %s, want FAIL", got)
		}
		st, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		})
		if err != nil || st.OK || st.Verified {
			t.Errorf("status after failed post-test = (%+v, %v), want OK=false Verified=false", st, err)
		}
	})

	t.Run("ClearAndStatusRefuseSymlinkedProofFile", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, `["go", "version"]`)
		baseRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			HomeDir: home,
		})
		if err != nil || !baseRep.OK {
			t.Fatalf("save baseline failed: (%+v, %v)", baseRep, err)
		}

		sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
		writeFile(t, sentinel, "keep-me")
		if err := os.Remove(baseRep.ProofPath); err != nil {
			t.Fatalf("remove proof before symlink: %v", err)
		}
		if err := os.Symlink(sentinel, baseRep.ProofPath); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}

		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionClear,
			HomeDir: home,
		}); err == nil {
			t.Errorf("clear unexpectedly succeeded on symlinked proof.json")
		}
		if _, statErr := os.Lstat(sentinel); statErr != nil {
			t.Errorf("sentinel file was unexpectedly touched/removed: %v", statErr)
		}
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		}); err == nil {
			t.Errorf("status unexpectedly succeeded on symlinked proof.json")
		}
	})

	t.Run("GlobalModeZeroFootprintAndExcludedModeFailClosed", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		repo := t.TempDir()
		sub := filepath.Join(repo, "pkg", "sub")
		writeFile(t, filepath.Join(sub, "code.txt"), "v1\n")
		initGitMainAndBranch(t, repo, "init global", "feat/global-simplify")

		cmd := "go version"
		baseRep, err := RunSimplifyProof(ctx, sub, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			TestCmd: &cmd,
			HomeDir: home,
		})
		if err != nil || !baseRep.OK || baseRep.Mode != config.ModeGlobal {
			t.Fatalf("global save-baseline from subdir = (%+v, %v)", baseRep, err)
		}
		// Invoking verify-post from repo root resolves to the same enclosing git root store.
		postRep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmd,
			HomeDir: home,
		})
		if err != nil || !postRep.OK || !postRep.Verified || postRep.ProofPath != baseRep.ProofPath {
			t.Fatalf("global verify-post from root = (%+v, %v), want shared ProofPath=%q", postRep, err, baseRep.ProofPath)
		}
		if statusOut := runGitTest(t, repo, "status", "--porcelain"); statusOut != "" {
			t.Errorf("global mode left files in repo: %q", statusOut)
		}

		// Excluded mode fails closed via SweepPrepError.
		exclHome := t.TempDir()
		exclRepo := t.TempDir()
		writeFile(t, filepath.Join(exclRepo, "x.txt"), "x\n")
		resolvedExcl, err := filepath.EvalSymlinks(exclRepo)
		if err != nil {
			resolvedExcl = exclRepo
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeFile(t, ucPath, "[stewardkit.projectless]\nexclude_paths = [\""+filepath.ToSlash(resolvedExcl)+"\"]\n")

		for _, action := range []string{
			SimplifyProofActionSaveBaseline,
			SimplifyProofActionVerifyPost,
			SimplifyProofActionStatus,
			SimplifyProofActionClear,
		} {
			_, err := RunSimplifyProof(ctx, exclRepo, SimplifyProofOptions{
				Action:  action,
				TestCmd: &cmd,
				HomeDir: exclHome,
			})
			var spErr *SweepPrepError
			if !errors.As(err, &spErr) || !strings.Contains(strings.ToLower(err.Error()), "excluded") {
				t.Errorf("action %q in excluded mode err = %v, want *SweepPrepError mentioning excluded", action, err)
			}
		}
	})

	t.Run("JSONSerializationNonNilSlicesNoHTMLEscapeAndRedaction", func(t *testing.T) {
		t.Parallel()

		// Zero values emit [] (never null).
		rawRecZero, err := (SimplifyProofRecord{}).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal zero SimplifyProofRecord: %v", err)
		}
		if !strings.Contains(string(rawRecZero), `"command":[]`) {
			t.Errorf("zero SimplifyProofRecord missing non-nil command array: %s", rawRecZero)
		}
		rawRepZero, err := (SimplifyProofReport{}).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal zero SimplifyProofReport: %v", err)
		}
		if !strings.Contains(string(rawRepZero), `"checks":[]`) {
			t.Errorf("zero SimplifyProofReport missing non-nil checks array: %s", rawRepZero)
		}

		// HTML chars are unescaped and secrets are redacted.
		fakeToken := "ghp_" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4"
		rec := SimplifyProofRecord{
			SchemaVersion: 1,
			RepoID:        "repo<1>&2",
			Command:       []string{"go", "test", fakeToken},
		}
		rep := SimplifyProofReport{
			OK:     true,
			Mode:   "project",
			Action: SimplifyProofActionStatus,
			Repo:   "/tmp/<repo>&demo",
			Detail: "token=" + fakeToken + " <ok>&yes",
			Record: &rec,
		}
		raw, err := rep.MarshalJSON()
		if err != nil {
			t.Fatalf("marshal populated SimplifyProofReport: %v", err)
		}
		out := string(raw)
		if strings.Contains(out, `\u003c`) || strings.Contains(out, `\u003e`) || strings.Contains(out, `\u0026`) {
			t.Errorf("JSON unexpectedly HTML-escaped output: %s", out)
		}
		if strings.Contains(out, fakeToken) {
			t.Errorf("JSON leaked unredacted secret token: %s", out)
		}
		// Ensure valid JSON round-trip.
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("MarshalJSON emitted invalid JSON: %v\n%s", err, out)
		}
	})

	t.Run("FailedRunsInvalidateStaleProofOnDisk", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, "")
		writeFile(t, filepath.Join(repo, "go.mod"), "module example.com/staleproof\n\ngo 1.24\n")
		writeFile(t, filepath.Join(repo, "ok_test.go"), "package staleproof\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n")
		cmdGoTest := "go test ."

		// 1. Achieve full verified proof (green baseline + green post).
		if rep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		}); err != nil || !rep.OK {
			t.Fatalf("green baseline = (%+v, %v)", rep, err)
		}
		if rep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		}); err != nil || !rep.OK || !rep.Verified {
			t.Fatalf("green post = (%+v, %v)", rep, err)
		}

		// 2. Break test -> failing verify-post-tests MUST invalidate on-disk PostVerified so status returns OK=false, Verified=false.
		writeFile(t, filepath.Join(repo, "ok_test.go"), "package staleproof\nimport \"testing\"\nfunc TestOK(t *testing.T) { t.Fatal(\"broken\") }\n")
		failPost, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		})
		if err != nil || failPost.OK || failPost.Verified {
			t.Fatalf("failing post = (%+v, %v), want OK=false Verified=false", failPost, err)
		}
		stAfterFailPost, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		})
		if err != nil || stAfterFailPost.OK || !stAfterFailPost.Exists || stAfterFailPost.Verified {
			t.Fatalf("status after failing verify-post = (%+v, %v), want OK=false Exists=true Verified=false", stAfterFailPost, err)
		}

		// 3. Re-green, re-verify, then break test and run failing save-baseline-tests -> MUST remove stale proof on disk!
		writeFile(t, filepath.Join(repo, "ok_test.go"), "package staleproof\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n")
		if rep, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionVerifyPost,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		}); err != nil || !rep.OK || !rep.Verified {
			t.Fatalf("re-green post = (%+v, %v)", rep, err)
		}
		writeFile(t, filepath.Join(repo, "ok_test.go"), "package staleproof\nimport \"testing\"\nfunc TestOK(t *testing.T) { t.Fatal(\"broken again\") }\n")
		failBase, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			TestCmd: &cmdGoTest,
			HomeDir: home,
		})
		if err != nil || failBase.OK || failBase.Exists || failBase.Verified || failBase.Record != nil {
			t.Fatalf("failing save-baseline = (%+v, %v), want OK=false Exists=false Verified=false Record=nil", failBase, err)
		}
		stAfterFailBase, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionStatus,
			HomeDir: home,
		})
		if err != nil || stAfterFailBase.OK || stAfterFailBase.Exists || stAfterFailBase.Verified {
			t.Fatalf("status after failing save-baseline = (%+v, %v), want OK=false Exists=false Verified=false", stAfterFailBase, err)
		}
	})

	t.Run("OptionValidationErrors", func(t *testing.T) {
		t.Parallel()
		repo, home := setupSimplifyProofProjectRepo(t, "")
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  "bogus-action",
			HomeDir: home,
		}); err == nil {
			t.Errorf("expected error for invalid action")
		}
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:         SimplifyProofActionStatus,
			TestTimeoutSec: Int(0),
			HomeDir:        home,
		}); err == nil || !strings.Contains(err.Error(), "got 0") {
			t.Errorf("expected error for explicit zero timeout, got %v", err)
		}
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:         SimplifyProofActionStatus,
			TestTimeoutSec: Int(-5),
			HomeDir:        home,
		}); err == nil {
			t.Errorf("expected error for negative timeout")
		}
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:         SimplifyProofActionStatus,
			TestTimeoutSec: Int(3601),
			HomeDir:        home,
		}); err == nil {
			t.Errorf("expected error for >3600 timeout")
		}
		if _, err := RunSimplifyProof(ctx, repo, SimplifyProofOptions{
			Action:  SimplifyProofActionSaveBaseline,
			HomeDir: home,
		}); err == nil {
			t.Errorf("expected error when no test command configured")
		}
	})
}
