package gitutil

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func initTestRepo(t *testing.T, defaultBranch string) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	run := func(args ...string) {
		t.Helper()
		res, err := RunGit(ctx, dir, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v (stderr: %s)", args, err, res.Stderr)
		}
	}

	run("init", "-b", defaultBranch)
	run("config", "user.name", "StewardKit Test")
	run("config", "user.email", "test@stewardkit.local")
	run("config", "commit.gpgsign", "false")

	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Test Repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "initial commit")
	return dir
}

func TestGitRepoHelpersEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "main")

	// RepoRoot from repo root and nested subdirectory
	sub := filepath.Join(dir, "nested", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	rootFromSub, err := RepoRoot(ctx, sub)
	if err != nil {
		t.Fatalf("RepoRoot(sub) failed: %v", err)
	}
	wantRoot, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	gotRootResolved, err := filepath.EvalSymlinks(rootFromSub)
	if err != nil {
		t.Fatal(err)
	}
	if gotRootResolved != wantRoot {
		t.Fatalf("RepoRoot(sub) = %q, want %q", gotRootResolved, wantRoot)
	}

	// Non-git directory returns ErrNotGitRepo
	nonGit := t.TempDir()
	if _, err := RepoRoot(ctx, nonGit); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("RepoRoot(nonGit) err = %v, want ErrNotGitRepo", err)
	}
	if _, err := InferDefaultBranch(ctx, nonGit); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("InferDefaultBranch(nonGit) err = %v, want ErrNotGitRepo", err)
	}

	// CurrentBranch & HeadSHA & IsWorkingTreeClean
	branch, err := CurrentBranch(ctx, dir)
	if err != nil || branch != "main" {
		t.Fatalf("CurrentBranch = (%q, %v), want (main, nil)", branch, err)
	}
	baseSHA, err := HeadSHA(ctx, dir)
	if err != nil || len(baseSHA) < 40 {
		t.Fatalf("HeadSHA = (%q, %v), want 40+ char hex SHA", baseSHA, err)
	}
	clean, err := IsWorkingTreeClean(ctx, dir)
	if err != nil || !clean {
		t.Fatalf("IsWorkingTreeClean = (%v, %v), want (true, nil)", clean, err)
	}

	// InferDefaultBranch -> local main
	inferred, err := InferDefaultBranch(ctx, dir)
	if err != nil || inferred != "main" {
		t.Fatalf("InferDefaultBranch(main) = (%q, %v), want (main, nil)", inferred, err)
	}

	// HasRemote false before adding origin, true after
	hasOrigin, err := HasRemote(ctx, dir, "origin")
	if err != nil || hasOrigin {
		t.Fatalf("HasRemote(origin) before add = (%v, %v), want (false, nil)", hasOrigin, err)
	}
	if _, err := RunGit(ctx, dir, "remote", "add", "origin", "https://example.invalid/repo.git"); err != nil {
		t.Fatal(err)
	}
	hasOrigin, err = HasRemote(ctx, dir, "origin")
	if err != nil || !hasOrigin {
		t.Fatalf("HasRemote(origin) after add = (%v, %v), want (true, nil)", hasOrigin, err)
	}

	// Create remote-tracking ref and origin/HEAD symbolic ref to test NormalizeBaseBranchName & InferDefaultBranch
	if _, err := RunGit(ctx, dir, "update-ref", "refs/remotes/origin/release/next", baseSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/release/next"); err != nil {
		t.Fatal(err)
	}
	inferred, err = InferDefaultBranch(ctx, dir)
	if err != nil || inferred != "release/next" {
		t.Fatalf("InferDefaultBranch(origin/HEAD) = (%q, %v), want (release/next, nil)", inferred, err)
	}
	norm, err := NormalizeBaseBranchName(ctx, dir, "origin/HEAD")
	if err != nil || norm != "release/next" {
		t.Fatalf("NormalizeBaseBranchName(origin/HEAD) = (%q, %v), want (release/next, nil)", norm, err)
	}
	norm, err = NormalizeBaseBranchName(ctx, dir, "refs/heads/main")
	if err != nil || norm != "main" {
		t.Fatalf("NormalizeBaseBranchName(refs/heads/main) = (%q, %v), want (main, nil)", norm, err)
	}

	// Create feature branch with changes + excluded path
	if _, err := RunGit(ctx, dir, "checkout", "-b", "feat/demo"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "nits", "style.md"), []byte("# Nits\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "findings.md"), []byte("# Findings\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dirty tree check + StagedFiles
	clean, err = IsWorkingTreeClean(ctx, dir)
	if err != nil || clean {
		t.Fatalf("IsWorkingTreeClean(untracked) = (%v, %v), want (false, nil)", clean, err)
	}
	if _, err := RunGit(ctx, dir, "add", "app.go", "docs/nits/style.md", "docs/findings.md"); err != nil {
		t.Fatal(err)
	}
	staged, err := StagedFiles(ctx, dir)
	if err != nil {
		t.Fatalf("StagedFiles failed: %v", err)
	}
	wantStaged := []string{"app.go", "docs/findings.md", "docs/nits/style.md"}
	if !slices.Equal(staged, wantStaged) {
		t.Fatalf("StagedFiles = %v, want %v", staged, wantStaged)
	}

	if _, err := RunGit(ctx, dir, "commit", "-m", "add feature and docs"); err != nil {
		t.Fatal(err)
	}

	// ChangedFiles, DiffStat, Diff (with excludePaths)
	changed, err := ChangedFiles(ctx, dir, "main")
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	if !slices.Equal(changed, wantStaged) {
		t.Fatalf("ChangedFiles = %v, want %v", changed, wantStaged)
	}

	stat, err := DiffStat(ctx, dir, "main")
	if err != nil {
		t.Fatalf("DiffStat failed: %v", err)
	}
	if !strings.Contains(stat, "app.go") {
		t.Fatalf("DiffStat missing app.go: %q", stat)
	}

	diffAll, err := Diff(ctx, dir, "main")
	if err != nil {
		t.Fatalf("Diff(all) failed: %v", err)
	}
	if !strings.Contains(diffAll, "a/app.go") || !strings.Contains(diffAll, "docs/findings.md") || !strings.Contains(diffAll, "docs/nits/style.md") {
		t.Fatalf("Diff(all) missing expected files: %q", diffAll)
	}

	diffFiltered, err := Diff(ctx, dir, "main", "docs/findings.md", "docs/nits")
	if err != nil {
		t.Fatalf("Diff(filtered) failed: %v", err)
	}
	if !strings.Contains(diffFiltered, "b/app.go") {
		t.Fatalf("Diff(filtered) missing app.go: %q", diffFiltered)
	}
	if strings.Contains(diffFiltered, "docs/findings.md") || strings.Contains(diffFiltered, "docs/nits/style.md") {
		t.Fatalf("Diff(filtered) failed to exclude exempt paths: %q", diffFiltered)
	}

	// DiffToWriter streams identical output to Diff and respects excludePaths
	var streamed bytes.Buffer
	if err := DiffToWriter(ctx, dir, "main", &streamed, "docs/findings.md", "docs/nits"); err != nil {
		t.Fatalf("DiffToWriter(filtered) failed: %v", err)
	}
	if streamed.String() != diffFiltered {
		t.Fatalf("DiffToWriter output mismatch:\ngot:\n%s\nwant:\n%s", streamed.String(), diffFiltered)
	}
	if err := DiffToWriter(ctx, dir, "--bad-ref", &streamed); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("DiffToWriter(invalid ref) err = %v, want ErrInvalidRef", err)
	}
	if err := DiffToWriter(ctx, dir, "main", nil); err == nil {
		t.Fatal("DiffToWriter(nil writer) unexpectedly succeeded")
	}

	// Defense-in-depth: repo-local core.fsmonitor must be overridden to false.
	t.Run("disables repo-local core.fsmonitor", func(t *testing.T) {
		sentinel := filepath.Join(t.TempDir(), "fsmonitor-triggered")
		hook := "touch " + sentinel
		if runtime.GOOS == "windows" {
			hook = "cmd /c echo triggered > " + sentinel
		}
		if _, err := RunGit(ctx, dir, "config", "--local", "core.fsmonitor", hook); err != nil {
			t.Fatalf("set core.fsmonitor: %v", err)
		}
		res, err := RunGit(ctx, dir, "config", "--get", "core.fsmonitor")
		if err != nil {
			t.Fatalf("read effective core.fsmonitor: %v", err)
		}
		if got := strings.TrimSpace(res.Stdout); got != "false" {
			t.Fatalf("effective core.fsmonitor = %q, want %q", got, "false")
		}
		if _, err := IsWorkingTreeClean(ctx, dir); err != nil {
			t.Fatalf("IsWorkingTreeClean with core.fsmonitor: %v", err)
		}
		var buf bytes.Buffer
		if err := DiffToWriter(ctx, dir, "main", &buf); err != nil {
			t.Fatalf("DiffToWriter with core.fsmonitor: %v", err)
		}
		if _, statErr := os.Stat(sentinel); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("repo-local core.fsmonitor hook executed (sentinel exists or stat err: %v)", statErr)
		}
	})

	t.Run("ResolveCommitRef and ResolveRepoSubpath", func(t *testing.T) {
		headSHA, err := HeadSHA(ctx, dir)
		if err != nil {
			t.Fatalf("HeadSHA: %v", err)
		}

		// Local branch resolution.
		gotMain, err := ResolveCommitRef(ctx, dir, "main")
		if err != nil || gotMain != baseSHA {
			t.Fatalf("ResolveCommitRef(main) = (%q, %v), want (%q, nil)", gotMain, err, baseSHA)
		}
		gotFeat, err := ResolveCommitRef(ctx, dir, "feat/demo")
		if err != nil || gotFeat != headSHA {
			t.Fatalf("ResolveCommitRef(feat/demo) = (%q, %v), want (%q, nil)", gotFeat, err, headSHA)
		}

		// Local tag resolution (both lightweight and annotated).
		if _, err := RunGit(ctx, dir, "tag", "v1.0.0", baseSHA); err != nil {
			t.Fatalf("git tag lightweight: %v", err)
		}
		if _, err := RunGit(ctx, dir, "tag", "-a", "v1.0.0-ann", "-m", "annotated tag", headSHA); err != nil {
			t.Fatalf("git tag annotated: %v", err)
		}
		if gotTag, err := ResolveCommitRef(ctx, dir, "v1.0.0"); err != nil || gotTag != baseSHA {
			t.Fatalf("ResolveCommitRef(v1.0.0) = (%q, %v), want (%q, nil)", gotTag, err, baseSHA)
		}
		if gotAnn, err := ResolveCommitRef(ctx, dir, "v1.0.0-ann"); err != nil || gotAnn != headSHA {
			t.Fatalf("ResolveCommitRef(v1.0.0-ann) = (%q, %v), want (%q, nil)", gotAnn, err, headSHA)
		}

		// Remote-only fallback to refs/remotes/origin/<ref> when ref has no '/'.
		if _, err := RunGit(ctx, dir, "update-ref", "refs/remotes/origin/remoteonly", baseSHA); err != nil {
			t.Fatalf("update-ref remoteonly: %v", err)
		}
		if gotRemote, err := ResolveCommitRef(ctx, dir, "remoteonly"); err != nil || gotRemote != baseSHA {
			t.Fatalf("ResolveCommitRef(remoteonly fallback) = (%q, %v), want (%q, nil)", gotRemote, err, baseSHA)
		}

		// Missing ref fails cleanly and redacts secrets embedded in ref.
		ghpTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		if _, err := ResolveCommitRef(ctx, dir, "missing-"+ghpTok); err == nil {
			t.Fatal("ResolveCommitRef(missing) unexpectedly succeeded")
		} else if strings.Contains(err.Error(), ghpTok) {
			t.Fatalf("ResolveCommitRef(missing) leaked secret in error: %q", err.Error())
		}

		// Invalid ref returns ErrInvalidRef.
		for _, badRef := range []string{"", "--bad-ref", "has space"} {
			if _, err := ResolveCommitRef(ctx, dir, badRef); !errors.Is(err, ErrInvalidRef) {
				t.Fatalf("ResolveCommitRef(%q) err = %v, want ErrInvalidRef", badRef, err)
			}
		}

		// Canceled context returns context.Canceled immediately.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := ResolveCommitRef(canceledCtx, dir, "main"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ResolveCommitRef(canceledCtx) err = %v, want context.Canceled", err)
		}

		// ResolveRepoSubpath: empty gitToplevel, repo root, nested subdir, and outside path.
		if top, subPath := ResolveRepoSubpath("", wantRoot); top != "" || subPath != "" {
			t.Fatalf("ResolveRepoSubpath(\"\", root) = (%q, %q), want (\"\", \"\")", top, subPath)
		}
		if top, subPath := ResolveRepoSubpath(dir, wantRoot); top != wantRoot || subPath != "" {
			t.Fatalf("ResolveRepoSubpath(root, root) = (%q, %q), want (%q, \"\")", top, subPath, wantRoot)
		}
		wantSub := filepath.Join(wantRoot, "nested", "sub")
		if top, subPath := ResolveRepoSubpath(dir, wantSub); top != wantRoot || subPath != "nested/sub" {
			t.Fatalf("ResolveRepoSubpath(root, nested/sub) = (%q, %q), want (%q, \"nested/sub\")", top, subPath, wantRoot)
		}
		outsideDir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if top, subPath := ResolveRepoSubpath(dir, outsideDir); top != wantRoot || subPath != "" {
			t.Fatalf("ResolveRepoSubpath(root, outside) = (%q, %q), want (%q, \"\")", top, subPath, wantRoot)
		}
	})

	t.Run("FindGitRootPureFS", func(t *testing.T) {
		cleanDir := filepath.Clean(dir)
		if got := FindGitRootPureFS(dir); got != cleanDir {
			t.Fatalf("FindGitRootPureFS(git root) = %q, want %q", got, cleanDir)
		}
		if got := FindGitRootPureFS(sub); got != cleanDir {
			t.Fatalf("FindGitRootPureFS(nested subdir) = %q, want %q", got, cleanDir)
		}

		// Worktree/submodule with regular .git file.
		wtDir := filepath.Join(t.TempDir(), "worktree-repo")
		wtSub := filepath.Join(wtDir, "pkg", "deep")
		if err := os.MkdirAll(wtSub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: ../main/.git/worktrees/wt\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cleanWT := filepath.Clean(wtDir)
		if got := FindGitRootPureFS(wtDir); got != cleanWT {
			t.Fatalf("FindGitRootPureFS(worktree root) = %q, want %q", got, cleanWT)
		}
		if got := FindGitRootPureFS(wtSub); got != cleanWT {
			t.Fatalf("FindGitRootPureFS(worktree subdir) = %q, want %q", got, cleanWT)
		}

		// Non-git temp dir, regular file, non-existent path, and empty/whitespace strings return "".
		if got := FindGitRootPureFS(nonGit); got != "" {
			t.Fatalf("FindGitRootPureFS(non-git dir) = %q, want \"\"", got)
		}
		if got := FindGitRootPureFS(filepath.Join(dir, "README.md")); got != "" {
			t.Fatalf("FindGitRootPureFS(regular file) = %q, want \"\"", got)
		}
		if got := FindGitRootPureFS(filepath.Join(nonGit, "does-not-exist")); got != "" {
			t.Fatalf("FindGitRootPureFS(non-existent) = %q, want \"\"", got)
		}
		if got := FindGitRootPureFS(""); got != "" {
			t.Fatalf("FindGitRootPureFS(\"\") = %q, want \"\"", got)
		}
		if got := FindGitRootPureFS("   "); got != "" {
			t.Fatalf("FindGitRootPureFS(\"   \") = %q, want \"\"", got)
		}
	})

	t.Run("staged_helpers_ignorecase_pathspecs_and_streaming_batch", func(t *testing.T) {
		// 1. FormatLiteralPathspec & FormatSubpathScope.
		if got := FormatLiteralPathspec("sub/dir", false); got != ":(literal)sub/dir" {
			t.Errorf("FormatLiteralPathspec(false) = %q", got)
		}
		if got := FormatLiteralPathspec("sub/dir", true); got != ":(icase,literal)sub/dir" {
			t.Errorf("FormatLiteralPathspec(true) = %q", got)
		}
		if got := FormatSubpathScope("", true); got != "." {
			t.Errorf("FormatSubpathScope(\"\") = %q, want \".\"", got)
		}
		if got := FormatSubpathScope(".", false); got != "." {
			t.Errorf("FormatSubpathScope(\".\") = %q, want \".\"", got)
		}
		if got := FormatSubpathScope("pkg/api", true); got != ":(icase,literal)pkg/api" {
			t.Errorf("FormatSubpathScope(pkg/api, true) = %q", got)
		}
		if got := FormatSubpathScope("pkg/api", false); got != ":(literal)pkg/api" {
			t.Errorf("FormatSubpathScope(pkg/api, false) = %q", got)
		}

		// 2. IsGitIgnorecase (true, false, unset fallback).
		icDir := initTestRepo(t, "main")
		if _, err := RunGit(ctx, icDir, "config", "--local", "core.ignorecase", "true"); err != nil {
			t.Fatal(err)
		}
		if !IsGitIgnorecase(ctx, icDir) {
			t.Errorf("IsGitIgnorecase(true) = false, want true")
		}
		if _, err := RunGit(ctx, icDir, "config", "--local", "core.ignorecase", "false"); err != nil {
			t.Fatal(err)
		}
		if IsGitIgnorecase(ctx, icDir) {
			t.Errorf("IsGitIgnorecase(false) = true, want false")
		}
		_, _ = RunGit(ctx, icDir, "config", "--local", "--unset-all", "core.ignorecase")
		if got := IsGitIgnorecase(ctx, nonGit); got != (runtime.GOOS == "windows") {
			t.Errorf("IsGitIgnorecase(nonGit) = %v, want %v", got, runtime.GOOS == "windows")
		}

		// 3. ParseLsFilesStageEntries: stage precedence 0 > 2 > 3 > 1, sticky IsLink/NonReg taint, deterministic sort.
		oidA := strings.Repeat("a", 40)
		oidB := strings.Repeat("b", 40)
		oidC := strings.Repeat("c", 40)
		oidD := strings.Repeat("d", 40)
		rawLs := strings.Join([]string{
			// Conflict with stage 1 (symlink 120000), stage 3 (100644), stage 2 (100644) -> stage 2 wins, sticky IsLink/NonReg & Mode="120000"!
			"120000 " + oidA + " 1\tz_conflict.md",
			"100644 " + oidB + " 3\tz_conflict.md",
			"100644 " + oidC + " 2\tz_conflict.md",
			// Stage 1 + stage 3 (gitlink 160000) -> stage 3 wins, NonReg=true, IsLink=false, Mode="160000".
			"100644 " + oidA + " 1\tm_submod",
			"160000 " + oidB + " 3\tm_submod",
			// Stage 2 (100644) + stage 3 (gitlink 160000) -> stage 2 wins, sticky NonReg=true & Mode="160000".
			"100644 " + oidC + " 2\tn_submod_ours",
			"160000 " + oidB + " 3\tn_submod_ours",
			// Stage 1 (gitlink 160000) + stage 2 (100644) -> stage 2 wins, sticky NonReg=true & Mode="160000".
			"160000 " + oidA + " 1\to_submod_base",
			"100644 " + oidC + " 2\to_submod_base",
			// Stage 2 (120000) + stage 0 (100755) -> stage 0 wins, sticky IsLink/NonReg & Mode="120000"!
			"120000 " + oidA + " 2\ta_resolved.sh",
			"100755 " + oidD + " 0\ta_resolved.sh",
			// Clean executable regular file.
			"100755 " + oidD + " 0\tb_exec.sh",
			"",
		}, "\x00")
		parsed := ParseLsFilesStageEntries(rawLs)
		if len(parsed) != 6 {
			t.Fatalf("ParseLsFilesStageEntries len = %d, want 6: %+v", len(parsed), parsed)
		}
		if parsed[0].GitPath != "a_resolved.sh" || parsed[0].Stage != 0 || parsed[0].OID != oidD || !parsed[0].IsLink || !parsed[0].NonReg || parsed[0].Mode != "120000" {
			t.Errorf("parsed[0] = %+v, want a_resolved.sh stage=0 sticky IsLink+NonReg mode=120000", parsed[0])
		}
		if parsed[1].GitPath != "b_exec.sh" || parsed[1].Stage != 0 || parsed[1].IsLink || parsed[1].NonReg || parsed[1].Mode != "100755" {
			t.Errorf("parsed[1] = %+v, want b_exec.sh stage=0 clean regular mode=100755", parsed[1])
		}
		if parsed[2].GitPath != "m_submod" || parsed[2].Stage != 3 || parsed[2].OID != oidB || parsed[2].IsLink || !parsed[2].NonReg || parsed[2].Mode != "160000" {
			t.Errorf("parsed[2] = %+v, want m_submod stage=3 NonReg=true IsLink=false mode=160000", parsed[2])
		}
		if parsed[3].GitPath != "n_submod_ours" || parsed[3].Stage != 2 || parsed[3].OID != oidC || parsed[3].IsLink || !parsed[3].NonReg || parsed[3].Mode != "160000" {
			t.Errorf("parsed[3] = %+v, want n_submod_ours stage=2 NonReg=true IsLink=false mode=160000", parsed[3])
		}
		if parsed[4].GitPath != "o_submod_base" || parsed[4].Stage != 2 || parsed[4].OID != oidC || parsed[4].IsLink || !parsed[4].NonReg || parsed[4].Mode != "160000" {
			t.Errorf("parsed[4] = %+v, want o_submod_base stage=2 NonReg=true IsLink=false mode=160000", parsed[4])
		}
		if parsed[5].GitPath != "z_conflict.md" || parsed[5].Stage != 2 || parsed[5].OID != oidC || !parsed[5].IsLink || !parsed[5].NonReg || parsed[5].Mode != "120000" {
			t.Errorf("parsed[5] = %+v, want z_conflict.md stage=2 sticky IsLink+NonReg mode=120000", parsed[5])
		}

		// 4. ListStagedEntries with mixed-case pathspec + caseInsensitive toggle + validation.
		stagedRepo := initTestRepo(t, "main")
		if err := os.MkdirAll(filepath.Join(stagedRepo, "Docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stagedRepo, "Docs", "Guide.md"), []byte("hello guide\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stagedRepo, "Docs", "Large.txt"), []byte(strings.Repeat("X", 256)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RunGit(ctx, stagedRepo, "add", "Docs/Guide.md", "Docs/Large.txt"); err != nil {
			t.Fatal(err)
		}
		icEntries, _, err := ListStagedEntries(ctx, stagedRepo, true, "docs/guide.md", "docs/large.txt")
		if err != nil {
			t.Fatalf("ListStagedEntries(icase=true): %v", err)
		}
		if len(icEntries) != 2 || icEntries[0].GitPath != "Docs/Guide.md" || icEntries[1].GitPath != "Docs/Large.txt" {
			t.Fatalf("ListStagedEntries(icase=true) = %+v, want Docs/Guide.md & Docs/Large.txt", icEntries)
		}
		csEntries, _, err := ListStagedEntries(ctx, stagedRepo, false, "docs/guide.md")
		if err != nil {
			t.Fatalf("ListStagedEntries(icase=false): %v", err)
		}
		if len(csEntries) != 0 {
			t.Errorf("ListStagedEntries(icase=false, wrong case) = %+v, want empty", csEntries)
		}
		if _, _, err := ListStagedEntries(ctx, stagedRepo, false); err == nil {
			t.Errorf("ListStagedEntries(no paths) expected error")
		}
		if _, _, err := ListStagedEntries(ctx, stagedRepo, false, "bad\x00path"); err == nil {
			t.Errorf("ListStagedEntries(NUL path) expected error")
		}

		// 5. StreamBlobsBatch: valid blobs, dedup, missing OID, non-blob commit OID, oversize blob,
		// aggregate ErrBatchTotalBytesExceeded, early stop, invalid OID, and context cancellation.
		guideOID := icEntries[0].OID
		largeOID := icEntries[1].OID
		commitOID, err := HeadSHA(ctx, stagedRepo)
		if err != nil {
			t.Fatalf("HeadSHA: %v", err)
		}
		missingOID := strings.Repeat("0", 40)

		var seen []BatchBlob
		err = StreamBlobsBatch(
			ctx,
			stagedRepo,
			[]string{guideOID, missingOID, commitOID, largeOID, guideOID},
			BatchBlobOptions{MaxBlobBytes: 64},
			func(b BatchBlob) (bool, error) {
				seen = append(seen, b)
				return true, nil
			},
		)
		if err != nil {
			t.Fatalf("StreamBlobsBatch(mixed): %v", err)
		}
		if len(seen) != 4 {
			t.Fatalf("StreamBlobsBatch(mixed) delivered %d items (want 4 deduplicated): %+v", len(seen), seen)
		}
		byOID := make(map[string]BatchBlob, len(seen))
		for _, b := range seen {
			byOID[b.OID] = b
		}
		if g := byOID[guideOID]; !g.Found || g.ObjType != "blob" || g.Oversize || string(g.Content) != "hello guide\n" {
			t.Errorf("guide blob = %+v, want Found=true content='hello guide\\n'", g)
		}
		if m := byOID[missingOID]; m.Found || m.ObjType != "missing" || m.Content != nil {
			t.Errorf("missing oid = %+v, want Found=false ObjType=missing", m)
		}
		if c := byOID[commitOID]; !c.Found || c.ObjType != "commit" || c.Content != nil {
			t.Errorf("commit oid = %+v, want Found=true ObjType=commit nil content", c)
		}
		if l := byOID[largeOID]; !l.Found || l.ObjType != "blob" || !l.Oversize || l.Size != 256 || l.Content != nil {
			t.Errorf("large blob = %+v, want Found=true Oversize=true Size=256 nil content", l)
		}

		// Aggregate MaxTotalBytes cap returns ErrBatchTotalBytesExceeded before allocating the exceeding blob.
		var aggCount int
		err = StreamBlobsBatch(
			ctx,
			stagedRepo,
			[]string{guideOID, largeOID},
			BatchBlobOptions{MaxBlobBytes: 512, MaxTotalBytes: 32},
			func(b BatchBlob) (bool, error) {
				aggCount++
				return true, nil
			},
		)
		if !errors.Is(err, ErrBatchTotalBytesExceeded) {
			t.Errorf("StreamBlobsBatch(aggregate exceeded) err = %v, want ErrBatchTotalBytesExceeded", err)
		}
		if aggCount != 1 {
			t.Errorf("StreamBlobsBatch(aggregate exceeded) delivered %d blobs before failing, want 1", aggCount)
		}

		// Early stop (keepGoing=false) cleanly stops and returns nil.
		var earlyCount int
		err = StreamBlobsBatch(
			ctx,
			stagedRepo,
			[]string{guideOID, largeOID},
			BatchBlobOptions{MaxBlobBytes: 512},
			func(b BatchBlob) (bool, error) {
				earlyCount++
				return false, nil
			},
		)
		if err != nil || earlyCount != 1 {
			t.Errorf("StreamBlobsBatch(early stop) = (count=%d, err=%v), want (1, nil)", earlyCount, err)
		}

		// Callback error propagation.
		sentinelErr := errors.New("stop on custom callback error")
		err = StreamBlobsBatch(
			ctx,
			stagedRepo,
			[]string{guideOID, largeOID},
			BatchBlobOptions{MaxBlobBytes: 512},
			func(b BatchBlob) (bool, error) {
				return false, sentinelErr
			},
		)
		if !errors.Is(err, sentinelErr) {
			t.Errorf("StreamBlobsBatch(callback err) = %v, want sentinelErr", err)
		}

		// Invalid OID fails closed.
		if err := StreamBlobsBatch(ctx, stagedRepo, []string{"not-an-oid"}, BatchBlobOptions{MaxBlobBytes: 64}, func(BatchBlob) (bool, error) {
			return true, nil
		}); err == nil {
			t.Errorf("StreamBlobsBatch(invalid OID) expected error")
		}

		// Context cancellation returns context.Canceled cleanly.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if err := StreamBlobsBatch(canceledCtx, stagedRepo, []string{guideOID}, BatchBlobOptions{MaxBlobBytes: 64}, func(BatchBlob) (bool, error) {
			return true, nil
		}); !errors.Is(err, context.Canceled) {
			t.Errorf("StreamBlobsBatch(canceledCtx) = %v, want context.Canceled", err)
		}
	})
}

func TestRunGitWithLimitsOutputTooLarge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "main")
	payload := strings.Repeat("0123456789abcdef", 512) // 8 KiB
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "add", "big.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "commit", "-m", "add big file"); err != nil {
		t.Fatal(err)
	}

	// Stdout overflow -> ErrOutputTooLarge
	res, err := RunGitWithLimits(ctx, dir, 64, DefaultMaxStderrBytes, "show", "HEAD:big.txt")
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("RunGitWithLimits(stdout overflow) err = %v, want ErrOutputTooLarge", err)
	}
	if int64(len(res.Stdout)) > 64 {
		t.Fatalf("RunGitWithLimits buffered %d stdout bytes, limit was 64", len(res.Stdout))
	}

	// Stderr overflow -> ErrOutputTooLarge
	res, err = RunGitWithLimits(ctx, dir, DefaultMaxStdoutBytes, 8, "rev-parse", "--verify", "definitely-missing-ref-xyz")
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("RunGitWithLimits(stderr overflow) err = %v, want ErrOutputTooLarge", err)
	}
	if int64(len(res.Stderr)) > 8 {
		t.Fatalf("RunGitWithLimits buffered %d stderr bytes, limit was 8", len(res.Stderr))
	}

	// Negative limits rejected
	if _, err := RunGitWithLimits(ctx, dir, -1, 1024, "status"); err == nil {
		t.Fatal("RunGitWithLimits(maxStdout=-1) unexpectedly succeeded")
	}
	if _, err := RunGitWithLimits(ctx, dir, 1024, -1, "status"); err == nil {
		t.Fatal("RunGitWithLimits(maxStderr=-1) unexpectedly succeeded")
	}

	t.Run("limited_buffer", func(t *testing.T) {
		t.Parallel()

		// 1. Default overflowErr falls back to ErrOutputTooLarge when nil.
		defBuf := NewLimitedBuffer(4, nil, nil)
		if n, err := defBuf.Write([]byte("abcd")); err != nil || n != 4 || defBuf.Exceeded() {
			t.Fatalf("exact-limit Write = (%d, %v), exceeded=%v; want (4, nil), false", n, err, defBuf.Exceeded())
		}
		if n, err := defBuf.Write([]byte("e")); !errors.Is(err, ErrOutputTooLarge) || n != 0 || !defBuf.Exceeded() {
			t.Fatalf("overflow Write = (%d, %v), exceeded=%v; want (0, ErrOutputTooLarge), true", n, err, defBuf.Exceeded())
		}
		if got := defBuf.String(); got != "abcd" {
			t.Fatalf("defBuf.String() = %q, want %q", got, "abcd")
		}

		// 2. Custom sentinel error, partial write up to remaining, and onExceed invoked once outside mutex.
		customErr := errors.New("custom overflow sentinel")
		var exceedCalls atomic.Int32
		var observedInCallback string
		var observedExceeded bool
		var buf *LimitedBuffer
		buf = NewLimitedBuffer(10, customErr, func() {
			exceedCalls.Add(1)
			// Calling String/Exceeded inside onExceed proves the mutex is released before callback execution.
			observedInCallback = buf.String()
			observedExceeded = buf.Exceeded()
		})

		if n, err := buf.Write([]byte("abcdef")); err != nil || n != 6 || buf.Exceeded() {
			t.Fatalf("first Write = (%d, %v), exceeded=%v; want (6, nil), false", n, err, buf.Exceeded())
		}
		if n, err := buf.Write([]byte("0123456789")); !errors.Is(err, customErr) || n != 0 || !buf.Exceeded() {
			t.Fatalf("overflow Write = (%d, %v), exceeded=%v; want (0, customErr), true", n, err, buf.Exceeded())
		}
		if got := buf.String(); got != "abcdef0123" {
			t.Fatalf("buf.String() after partial overflow = %q, want %q", got, "abcdef0123")
		}
		if observedInCallback != "abcdef0123" || !observedExceeded {
			t.Fatalf("onExceed observed (%q, %v), want (%q, true)", observedInCallback, observedExceeded, "abcdef0123")
		}
		// Subsequent writes return customErr without invoking onExceed again or mutating content.
		if n, err := buf.Write([]byte("zzz")); !errors.Is(err, customErr) || n != 0 {
			t.Fatalf("post-exceed Write = (%d, %v), want (0, customErr)", n, err)
		}
		if got := exceedCalls.Load(); got != 1 {
			t.Fatalf("onExceed call count = %d, want 1", got)
		}
		if got := buf.String(); got != "abcdef0123" {
			t.Fatalf("buf.String() after post-exceed write = %q, want %q", got, "abcdef0123")
		}

		// 3. Zero-byte limit permits empty write and overflows on first non-empty write.
		var zeroCalls atomic.Int32
		zeroBuf := NewLimitedBuffer(0, customErr, func() { zeroCalls.Add(1) })
		if n, err := zeroBuf.Write(nil); err != nil || n != 0 || zeroBuf.Exceeded() {
			t.Fatalf("zeroBuf empty Write = (%d, %v), exceeded=%v; want (0, nil), false", n, err, zeroBuf.Exceeded())
		}
		if n, err := zeroBuf.Write([]byte("x")); !errors.Is(err, customErr) || n != 0 || !zeroBuf.Exceeded() {
			t.Fatalf("zeroBuf non-empty Write = (%d, %v), exceeded=%v; want (0, customErr), true", n, err, zeroBuf.Exceeded())
		}
		if zeroBuf.String() != "" || zeroCalls.Load() != 1 {
			t.Fatalf("zeroBuf state = (%q, calls=%d), want (\"\", 1)", zeroBuf.String(), zeroCalls.Load())
		}

		// 4. Concurrent writes and reads remain race-free with exactly one onExceed invocation.
		var raceCalls atomic.Int32
		raceBuf := NewLimitedBuffer(32, customErr, func() { raceCalls.Add(1) })
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 10 {
					_, _ = raceBuf.Write([]byte("12345678"))
					_ = raceBuf.String()
					_ = raceBuf.Exceeded()
				}
			}()
		}
		wg.Wait()
		if !raceBuf.Exceeded() || len(raceBuf.String()) != 32 || raceCalls.Load() != 1 {
			t.Fatalf("concurrent raceBuf state: exceeded=%v len=%d calls=%d; want true, 32, 1",
				raceBuf.Exceeded(), len(raceBuf.String()), raceCalls.Load())
		}
	})
}

func TestInferDefaultBranchIgnoresInvalidOriginHead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "master")

	// Craft a malicious option-like symbolic ref target in .git/refs/remotes/origin/HEAD
	originHeadFile := filepath.Join(dir, ".git", "refs", "remotes", "origin", "HEAD")
	if err := os.MkdirAll(filepath.Dir(originHeadFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(originHeadFile, []byte("ref: refs/remotes/origin/-evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := InferDefaultBranch(ctx, dir)
	if err != nil {
		t.Fatalf("InferDefaultBranch(invalid origin/HEAD) failed: %v", err)
	}
	if got != "master" {
		t.Fatalf("InferDefaultBranch(invalid origin/HEAD) = %q, want fallback %q", got, "master")
	}

	t.Run("c1 control char in origin/HEAD falls back cleanly", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			localBranch string
			want        string
		}{
			{name: "local main", localBranch: "main", want: "main"},
			{name: "local master", localBranch: "master", want: "master"},
			{name: "default main fallback", localBranch: "develop", want: "main"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				c1Dir := initTestRepo(t, tc.localBranch)

				originHeadFile := filepath.Join(c1Dir, ".git", "refs", "remotes", "origin", "HEAD")
				if err := os.MkdirAll(filepath.Dir(originHeadFile), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(originHeadFile, []byte("ref: refs/remotes/origin/\u009b31mmain\n"), 0o644); err != nil {
					t.Fatal(err)
				}

				got, err := InferDefaultBranch(ctx, c1Dir)
				if err != nil {
					t.Fatalf("InferDefaultBranch(C1 control origin/HEAD) failed: %v", err)
				}
				if got != tc.want {
					t.Fatalf("InferDefaultBranch(C1 control origin/HEAD) = %q, want fallback %q", got, tc.want)
				}
			})
		}
	})

	t.Run("main precedes master and prefix branches do not falsely match main", func(t *testing.T) {
		t.Parallel()
		bothDir := initTestRepo(t, "master")
		if _, err := RunGit(ctx, bothDir, "branch", "main"); err != nil {
			t.Fatal(err)
		}
		if got, err := InferDefaultBranch(ctx, bothDir); err != nil || got != "main" {
			t.Fatalf("InferDefaultBranch(main+master) = (%q, %v), want (main, nil)", got, err)
		}

		prefixDir := initTestRepo(t, "master")
		if _, err := RunGit(ctx, prefixDir, "branch", "main/feature"); err != nil {
			t.Fatal(err)
		}
		if got, err := InferDefaultBranch(ctx, prefixDir); err != nil || got != "master" {
			t.Fatalf("InferDefaultBranch(main/feature+master) = (%q, %v), want (master, nil)", got, err)
		}
	})
}

func TestRunGitTimeoutAndWaitDelay(t *testing.T) {
	t.Run("timeout and wait delay", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell sleep helper test")
		}
		dir := initTestRepo(t, "main")

		// Context timeout aborts a long-running child promptly
		timeoutCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := RunGit(timeoutCtx, dir, "-c", "alias.slow=!sleep 10", "slow")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RunGit(timeout) err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 4*time.Second {
			t.Fatalf("RunGit(timeout) took %v, expected prompt abort", elapsed)
		}

		// Pipe-inheriting background descendant cannot hang past DefaultWaitDelay
		start = time.Now()
		_, _ = RunGit(context.Background(), dir, "-c", "alias.bgpipe=!sh -c 'sleep 20 &'", "bgpipe")
		elapsed = time.Since(start)
		if elapsed > 6*time.Second {
			t.Fatalf("RunGit(pipe-inheriting background child) hung for %v (WaitDelay should bound it to ~%v)", elapsed, DefaultWaitDelay)
		}
	})

	t.Run("grandchild process group killed on timeout", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX process-group test")
		}
		dir := initTestRepo(t, "main")
		markerDir := t.TempDir()
		readyFile := filepath.Join(markerDir, "ready")
		survivedFile := filepath.Join(markerDir, "survived")
		t.Setenv("STEWARDKIT_TEST_READY", readyFile)
		t.Setenv("STEWARDKIT_TEST_SURVIVED", survivedFile)

		timeoutCtx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
		defer cancel()

		_, err := RunGit(
			timeoutCtx,
			dir,
			"-c",
			`alias.slowgc=!( echo started > "$STEWARDKIT_TEST_READY"; sleep 1; echo survived > "$STEWARDKIT_TEST_SURVIVED" ) & wait`,
			"slowgc",
		)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RunGit(grandchild timeout) err = %v, want context.DeadlineExceeded", err)
		}
		if _, statErr := os.Stat(readyFile); statErr != nil {
			t.Fatalf("grandchild did not start before timeout (ready file err: %v)", statErr)
		}
		time.Sleep(850 * time.Millisecond)
		if _, statErr := os.Stat(survivedFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("grandchild process survived timeout and wrote sentinel (stat err: %v)", statErr)
		}
	})

	t.Run("refuses repo-local git decoy and skips leading dot PATH", func(t *testing.T) {
		ctx := context.Background()
		repo := initTestRepo(t, "main")
		sub := filepath.Join(repo, "nested", "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		// Add a second commit inside sub so DiffToWriter(sub, ...) exercises a real diff.
		if err := os.WriteFile(filepath.Join(sub, "change.txt"), []byte("hello\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RunGit(ctx, repo, "checkout", "-b", "feat/decoy-test"); err != nil {
			t.Fatal(err)
		}
		if _, err := RunGit(ctx, repo, "add", "nested/sub/change.txt"); err != nil {
			t.Fatal(err)
		}
		if _, err := RunGit(ctx, repo, "commit", "-m", "add change"); err != nil {
			t.Fatal(err)
		}

		decoySentinel := filepath.Join(t.TempDir(), "decoy-ran")
		writeDecoy := func(dir string) {
			t.Helper()
			if runtime.GOOS == "windows" {
				p := filepath.Join(dir, "git.cmd")
				body := "@echo off\r\necho decoy > \"" + decoySentinel + "\"\r\nexit /b 0\r\n"
				if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
				return
			}
			p := filepath.Join(dir, "git")
			body := "#!/bin/sh\necho decoy > '" + decoySentinel + "'\nexit 0\n"
			if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeDecoy(repo)
		writeDecoy(sub)

		origPath := os.Getenv("PATH")
		sep := string(os.PathListSeparator)

		// 1. PATH containing only repo/sub decoys must fail closed with exec.ErrNotFound.
		t.Setenv("PATH", strings.Join([]string{".", repo, sub}, sep))
		if _, err := RunGit(ctx, sub, "status"); !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("RunGit(repo-local decoy PATH) err = %v, want exec.ErrNotFound", err)
		}
		var diffBuf bytes.Buffer
		if err := DiffToWriter(ctx, sub, "main", &diffBuf); !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("DiffToWriter(repo-local decoy PATH) err = %v, want exec.ErrNotFound", err)
		}
		if _, statErr := os.Stat(decoySentinel); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("repo-local git decoy was executed! (stat err: %v)", statErr)
		}

		// 2. Leading "." and repo/sub decoys before real PATH must be skipped to find real git.
		t.Setenv("PATH", strings.Join([]string{".", repo, sub, origPath}, sep))
		branch, err := CurrentBranch(ctx, sub)
		if err != nil || branch != "feat/decoy-test" {
			t.Fatalf("CurrentBranch(leading dot + decoy PATH) = (%q, %v), want (feat/decoy-test, nil)", branch, err)
		}
		diffBuf.Reset()
		if err := DiffToWriter(ctx, sub, "main", &diffBuf); err != nil {
			t.Fatalf("DiffToWriter(leading dot + decoy PATH) failed: %v", err)
		}
		if !strings.Contains(diffBuf.String(), "change.txt") {
			t.Fatalf("DiffToWriter output missing change.txt: %q", diffBuf.String())
		}
		if _, statErr := os.Stat(decoySentinel); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("repo-local git decoy was executed during fallthrough! (stat err: %v)", statErr)
		}
	})
}

func TestInferDefaultBranchMasterFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "master")
	got, err := InferDefaultBranch(ctx, dir)
	if err != nil || got != "master" {
		t.Fatalf("InferDefaultBranch(master) = (%q, %v), want (master, nil)", got, err)
	}
}

func TestValidateGitRefRejectsOptionInjection(t *testing.T) {
	t.Parallel()

	badRefs := []string{
		"",
		"--upload-pack=evil",
		"-main",
		"main branch",
		"main\nHEAD",
		"main\x00",
		"\u009b31mmain",
	}
	for _, ref := range badRefs {
		if err := ValidateGitRef(ref); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("ValidateGitRef(%q) err = %v, want ErrInvalidRef", ref, err)
		}
	}

	if err := ValidateGitRef("release/next"); err != nil {
		t.Errorf("ValidateGitRef(release/next) unexpected error: %v", err)
	}
}

func TestNormalizeBaseBranchNameRejectsInvalidRefs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("non-existent crafted refs fail closed", func(t *testing.T) {
		t.Parallel()
		dir := initTestRepo(t, "main")

		for _, badRef := range []string{
			"refs/heads/-evil",
			"refs/heads/",
			"refs/remotes/origin/-evil",
			"refs/remotes/origin/",
		} {
			if got, err := NormalizeBaseBranchName(ctx, dir, badRef); !errors.Is(err, ErrInvalidRef) {
				t.Errorf("NormalizeBaseBranchName(%q) = (%q, %v), want ErrInvalidRef", badRef, got, err)
			}
		}
	})

	t.Run("existing option-like local and remote refs fail closed", func(t *testing.T) {
		t.Parallel()
		dir := initTestRepo(t, "main")
		sha, err := HeadSHA(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}

		evilLocal := filepath.Join(dir, ".git", "refs", "heads", "-evil")
		if err := os.WriteFile(evilLocal, []byte(sha+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		evilRemote := filepath.Join(dir, ".git", "refs", "remotes", "origin", "-evil")
		if err := os.MkdirAll(filepath.Dir(evilRemote), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(evilRemote, []byte(sha+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		originHead := filepath.Join(dir, ".git", "refs", "remotes", "origin", "HEAD")
		if err := os.WriteFile(originHead, []byte("ref: refs/remotes/origin/-evil\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		for _, badRef := range []string{
			"refs/heads/-evil",
			"refs/remotes/origin/-evil",
			"origin/HEAD",
			"refs/remotes/origin/HEAD",
		} {
			if got, err := NormalizeBaseBranchName(ctx, dir, badRef); !errors.Is(err, ErrInvalidRef) {
				t.Errorf("NormalizeBaseBranchName(%q) = (%q, %v), want ErrInvalidRef", badRef, got, err)
			}
		}
	})

	t.Run("dangling origin/HEAD pointing to -evil fails closed", func(t *testing.T) {
		t.Parallel()
		dir := initTestRepo(t, "main")
		originHead := filepath.Join(dir, ".git", "refs", "remotes", "origin", "HEAD")
		if err := os.MkdirAll(filepath.Dir(originHead), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(originHead, []byte("ref: refs/remotes/origin/-evil\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		for _, badRef := range []string{"origin/HEAD", "refs/remotes/origin/HEAD"} {
			if got, err := NormalizeBaseBranchName(ctx, dir, badRef); !errors.Is(err, ErrInvalidRef) {
				t.Errorf("NormalizeBaseBranchName(%q) = (%q, %v), want ErrInvalidRef", badRef, got, err)
			}
		}
	})

	t.Run("c1 control-char symref targets fail closed", func(t *testing.T) {
		t.Parallel()
		dir := initTestRepo(t, "main")
		sha, err := HeadSHA(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}

		remoteDir := filepath.Join(dir, ".git", "refs", "remotes", "origin")
		if err := os.MkdirAll(remoteDir, 0o755); err != nil {
			t.Fatal(err)
		}
		c1Branch := "\u009b31mmain"
		if err := os.WriteFile(filepath.Join(remoteDir, c1Branch), []byte(sha+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Direct symref to C1 control-char target
		if err := os.WriteFile(filepath.Join(remoteDir, "HEAD"), []byte("ref: refs/remotes/origin/"+c1Branch+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := NormalizeBaseBranchName(ctx, dir, "origin/HEAD"); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("NormalizeBaseBranchName(origin/HEAD -> C1) = (%q, %v), want ErrInvalidRef", got, err)
		}

		// Two-hop symref chain where hop 2 resolves to C1 control-char target
		if err := os.WriteFile(filepath.Join(remoteDir, "alias"), []byte("ref: refs/remotes/origin/"+c1Branch+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remoteDir, "HEAD"), []byte("ref: refs/remotes/origin/alias\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := NormalizeBaseBranchName(ctx, dir, "origin/HEAD"); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("NormalizeBaseBranchName(origin/HEAD -> alias -> C1) = (%q, %v), want ErrInvalidRef", got, err)
		}
	})
}

func TestCurrentBranchValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Normal branch passes
	dir := initTestRepo(t, "main")
	branch, err := CurrentBranch(ctx, dir)
	if err != nil || branch != "main" {
		t.Fatalf("CurrentBranch(main) = (%q, %v), want (main, nil)", branch, err)
	}

	// Detached HEAD passes and returns "HEAD"
	sha, err := HeadSHA(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "checkout", "--detach", sha); err != nil {
		t.Fatal(err)
	}
	branch, err = CurrentBranch(ctx, dir)
	if err != nil || branch != "HEAD" {
		t.Fatalf("CurrentBranch(detached) = (%q, %v), want (HEAD, nil)", branch, err)
	}

	// Crafted .git/HEAD pointing to refs/heads/-evil fails closed with ErrInvalidRef
	t.Run("option-like branch name fails closed", func(t *testing.T) {
		t.Parallel()
		evilDir := initTestRepo(t, "main")
		headSHA, err := HeadSHA(ctx, evilDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(evilDir, ".git", "refs", "heads", "-evil"), []byte(headSHA+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(evilDir, ".git", "HEAD"), []byte("ref: refs/heads/-evil\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := CurrentBranch(ctx, evilDir); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("CurrentBranch(-evil) = (%q, %v), want ErrInvalidRef", got, err)
		}
	})

	// Crafted .git/HEAD pointing to C1 control-char branch fails closed with ErrInvalidRef
	t.Run("c1 control-char branch name fails closed", func(t *testing.T) {
		t.Parallel()
		c1Dir := initTestRepo(t, "main")
		headSHA, err := HeadSHA(ctx, c1Dir)
		if err != nil {
			t.Fatal(err)
		}
		c1Branch := "\u009b31mmain"
		if err := os.WriteFile(filepath.Join(c1Dir, ".git", "refs", "heads", c1Branch), []byte(headSHA+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c1Dir, ".git", "HEAD"), []byte("ref: refs/heads/"+c1Branch+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := CurrentBranch(ctx, c1Dir); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("CurrentBranch(C1) = (%q, %v), want ErrInvalidRef", got, err)
		}
	})
}

func TestMatchBlockedStagedGlobs(t *testing.T) {
	t.Parallel()

	defaultPatterns := []string{
		".env",
		".env.*",
		"!.env.example",
		".stewardkit.local.toml",
		"*.db",
		"*.sqlite",
		"*.sqlite3",
		"*.pem",
		"*.key",
	}

	paths := []string{
		".env",
		".env.local",
		"sub/.env.prod",
		".env.example",
		"sub/.env.example",
		".stewardkit.local.toml",
		"data/app.db",
		"certs/server.PEM",
		"README.md",
		"src/main.go",
	}

	got := MatchBlockedStagedGlobs(paths, defaultPatterns)
	want := []string{
		".env",
		".env.local",
		"sub/.env.prod",
		".stewardkit.local.toml",
		"data/app.db",
		"certs/server.PEM",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("MatchBlockedStagedGlobs() = %v, want %v", got, want)
	}
}

func TestBlockedStagedGlobEdgeCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		path     string
		patterns []string
		want     bool
	}{
		{
			name:     "last match wins re-block after negation",
			path:     ".env.example",
			patterns: []string{".env*", "!.env.example", ".env.example"},
			want:     true,
		},
		{
			name:     "negation unblocks earlier pattern",
			path:     ".env.example",
			patterns: []string{".env*", "!.env.example"},
			want:     false,
		},
		{
			name:     "anchored pattern only matches repo root",
			path:     "sub/secret.txt",
			patterns: []string{"/secret.txt"},
			want:     false,
		},
		{
			name:     "anchored pattern matches root file",
			path:     "secret.txt",
			patterns: []string{"/secret.txt"},
			want:     true,
		},
		{
			name:     "directory-only unanchored rule matches nested file",
			path:     "a/secrets/token.txt",
			patterns: []string{"secrets/"},
			want:     true,
		},
		{
			name:     "directory-only rule does not match file at root with same name",
			path:     "secrets",
			patterns: []string{"secrets/"},
			want:     false,
		},
		{
			name:     "directory-only anchored rule matches inside root dir only",
			path:     "other/secrets/token.txt",
			patterns: []string{"/secrets/"},
			want:     false,
		},
		{
			name:     "directory-only anchored rule matches inside root dir",
			path:     "secrets/nested/token.txt",
			patterns: []string{"/secrets/"},
			want:     true,
		},
		{
			name:     "double star intermediate matches zero or more dirs",
			path:     "a/b/c/foo.key",
			patterns: []string{"a/**/*.key"},
			want:     true,
		},
		{
			name:     "double star intermediate matches zero dirs",
			path:     "a/foo.key",
			patterns: []string{"a/**/*.key"},
			want:     true,
		},
		{
			name:     "character class and negation",
			path:     "secret2.txt",
			patterns: []string{"secret[0-9].txt", "!secret[!2].txt"},
			want:     true,
		},
		{
			name:     "backslash separators normalized",
			path:     `sub\secrets\prod.env`,
			patterns: []string{`secrets\*.env`},
			want:     false, // anchored because of separator
		},
		{
			name:     "backslash anchored match",
			path:     `secrets\prod.env`,
			patterns: []string{`secrets\*.env`},
			want:     true,
		},
		{
			name:     "ReDoS stress pattern completes linearly",
			path:     strings.Repeat("a", 60) + "c",
			patterns: []string{strings.Repeat("*a", 30) + "b"},
			want:     false,
		},
		{
			name:     "leading closing bracket in char class is literal",
			path:     "file].txt",
			patterns: []string{"file[]a].txt"},
			want:     true,
		},
		{
			name:     "negated leading closing bracket in char class",
			path:     "file].txt",
			patterns: []string{"file[!]a].txt"},
			want:     false,
		},
		{
			name:     "unclosed bracket treated as literal",
			path:     "file[abc.txt",
			patterns: []string{"file[abc.txt"},
			want:     true,
		},
		{
			name:     "unclosed bracket with star stress mismatch",
			path:     strings.Repeat("[", 300) + "y",
			patterns: []string{"*" + strings.Repeat("[", 300) + "x"},
			want:     false,
		},
		{
			name:     "unclosed bracket with star stress match",
			path:     "prefix" + strings.Repeat("[", 300) + "x",
			patterns: []string{"*" + strings.Repeat("[", 300) + "x"},
			want:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchesBlockedStagedGlob(tc.path, tc.patterns); got != tc.want {
				t.Fatalf("MatchesBlockedStagedGlob(%q, %v) = %v, want %v", tc.path, tc.patterns, got, tc.want)
			}
		})
	}

	t.Run("I7C_6_MatchDir_extensions_and_negation", func(t *testing.T) {
		t.Parallel()
		dirCases := []struct {
			name     string
			dir      string
			patterns []string
			want     bool
		}{
			{"py_glob_matches_dir", "gen", []string{"gen/*.py"}, true},
			{"ts_doublestar_matches_dir", "web/components", []string{"**/*.ts"}, true},
			{"yml_glob_matches_dir", "cfg/prod", []string{"cfg/**/*.yml"}, true},
			{"extensionless_glob_matches_dir", "secrets", []string{"secrets/"}, true},
			{"unrelated_dir_false", "docs", []string{"gen/*.py"}, false},
			{"negation_cancels_py_glob", "gen", []string{"gen/*.py", "!gen/*.py"}, false},
			{"partial_negation_keeps_go_glob_blocked", "internal/testparsers", []string{"internal/testparsers/*.go", "!internal/testparsers/*_test.go"}, true},
			{"char_class_ext_does_not_panic", "src", []string{"src/*.[ch]"}, false},
			{"empty_dir_false", "", []string{"**/*.ts"}, false},
		}
		for _, tc := range dirCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				m := CompileBlockedStagedGlobs(tc.patterns)
				if got := m.MatchDir(tc.dir); got != tc.want {
					t.Fatalf("MatchDir(%q) with %v = %v, want %v", tc.dir, tc.patterns, got, tc.want)
				}
			})
		}
	})
}

func TestBlockedStagedGlobUnclosedBracketStressLinear(t *testing.T) {
	t.Parallel()

	pat := "*" + strings.Repeat("[", 400) + "z"
	paths := make([]string, 0, 20)
	for range 20 {
		paths = append(paths, "dir/"+strings.Repeat("[", 400)+"y")
	}

	start := time.Now()
	got := MatchBlockedStagedGlobs(paths, []string{pat})
	elapsed := time.Since(start)
	if len(got) != 0 {
		t.Fatalf("MatchBlockedStagedGlobs(unclosed bracket stress) = %v, want empty", got)
	}
	if elapsed > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("MatchBlockedStagedGlobs(unclosed bracket stress) took %v, expected <= %v", elapsed, testutil.LinearBudget(2*time.Second))
	}
}

func TestBlockedGlobMatcherReuseParity(t *testing.T) {
	t.Parallel()

	// nil, zero-value, and empty/blank matchers always return false.
	var nilMatcher *BlockedGlobMatcher
	if nilMatcher.Match(".env") {
		t.Fatal("nil BlockedGlobMatcher.Match(.env) = true, want false")
	}
	if (&BlockedGlobMatcher{}).Match(".env") {
		t.Fatal("zero BlockedGlobMatcher.Match(.env) = true, want false")
	}
	for _, emptyPats := range [][]string{nil, {}, {"", "   ", "!", "!   "}} {
		m := CompileBlockedStagedGlobs(emptyPats)
		if m.Match(".env") {
			t.Fatalf("CompileBlockedStagedGlobs(%v).Match(.env) = true, want false", emptyPats)
		}
	}

	patterns := []string{
		".env",
		".env.*",
		"!.env.example",
		`secrets\*.env`,
		"a/**/*.key",
		"build/",
		"/root-only.pem",
		"secret[0-9].txt",
		"!secret[!2].txt",
		"file[]a].txt",
		"!file[!]a].txt",
	}

	cases := []struct {
		path string
		want bool
	}{
		// Varying depths (deep -> shallow -> deep) exercise DP buffer reuse.
		{path: "a/b/c/d/e/prod.key", want: true},
		{path: ".env", want: true},
		{path: ".env.local", want: true},
		{path: "sub/.env.prod", want: true},
		{path: ".env.example", want: false},
		{path: "sub/.env.example", want: false},
		{path: `secrets\prod.env`, want: true},
		{path: `sub\secrets\prod.env`, want: false},
		{path: `a\b\c\deep.KEY`, want: true},
		{path: "a/direct.key", want: true},
		{path: "x/build/output.bin", want: true},
		{path: "build", want: false},
		{path: "root-only.pem", want: true},
		{path: "nested/root-only.pem", want: false},
		{path: "secret2.txt", want: true},
		{path: "secret3.txt", want: false},
		{path: "file].txt", want: true},
		{path: "filea.txt", want: true},
		{path: "filez.txt", want: false},
		{path: "README.md", want: false},
		{path: "", want: false},
		{path: ".", want: false},
	}

	matcher := CompileBlockedStagedGlobs(patterns)
	allPaths := make([]string, 0, len(cases))
	var wantBlocked []string
	for _, tc := range cases {
		allPaths = append(allPaths, tc.path)
		if tc.want {
			wantBlocked = append(wantBlocked, tc.path)
		}
	}

	// Run multiple passes (forward and reverse) on the same matcher instance to
	// verify buffer reuse never leaks state across calls and matches
	// MatchesBlockedStagedGlob identically.
	for pass := range 3 {
		for idx := range cases {
			tc := cases[idx]
			if pass%2 == 1 {
				tc = cases[len(cases)-1-idx]
			}
			got := matcher.Match(tc.path)
			ref := MatchesBlockedStagedGlob(tc.path, patterns)
			if got != tc.want || got != ref {
				t.Fatalf("pass %d path %q: matcher.Match=%v, MatchesBlockedStagedGlob=%v, want=%v",
					pass, tc.path, got, ref, tc.want)
			}
		}
	}

	if gotBatch := MatchBlockedStagedGlobs(allPaths, patterns); !slices.Equal(gotBatch, wantBlocked) {
		t.Fatalf("MatchBlockedStagedGlobs() = %v, want %v", gotBatch, wantBlocked)
	}
}

func TestFormatGitErrDetailSanitizesSecretsURLsAndANSI(t *testing.T) {
	t.Parallel()

	ghpTok := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	fgPAT := "github_pat_" + strings.Repeat("Ab12Cd34Ef", 3)
	pypiTok := "pypi-" + strings.Repeat("Zy98Xw76Vu", 4)
	awsKey := "AKIA" + "IOSFODNN7REALKEY"
	slackTok := "xoxb-" + "1234567890-abcdefghij"
	stripeKey := "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv"
	aiKey := "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"
	pemHdr := "-----BEGIN " + "PRIVATE KEY-----"
	pemFtr := "-----END " + "PRIVATE KEY-----"
	pemBody := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"

	cases := []struct {
		name         string
		err          error
		stderr       string
		wantExact    string
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:      "clean_message_trimmed",
			err:       errors.New("exit status 128"),
			stderr:    "  fatal: not a git repository (or any of the parent directories): .git\n",
			wantExact: "fatal: not a git repository (or any of the parent directories): .git",
		},
		{
			name:   "url_userinfo_with_ghp_token",
			err:    errors.New("exit status 128"),
			stderr: "fatal: could not read from https://user:" + ghpTok + "@github.com/org/repo\n",
			wantContains: []string{
				"https://***REDACTED***@github.com/org/repo",
			},
			wantAbsent: []string{ghpTok, "user:"},
		},
		{
			name:   "ansi_csi_osc_c1_bidi_and_cr_overwrite",
			err:    errors.New("exit status 128"),
			stderr: "\x1b[31mfatal:\x1b[0m \x1b]8;;https://evil.example\x07click\x1b]8;;\x07 \u009b1mbold\u009b0m \u202espoof\rFAKE\x1bPignored\x1b\\ ok\n",
			wantContains: []string{
				"fatal:", "click", "bold", "spoof FAKE", "ok",
			},
			wantAbsent: []string{
				"\x1b", "\u009b", "\u202e", "\r", "evil.example", "ignored",
			},
		},
		{
			name:   "ansi_embedded_inside_url_credentials",
			err:    errors.New("exit status 128"),
			stderr: "fatal: \x1b[31mhttps://user:\x1b[1m" + ghpTok + "\x1b[0m@github.com/org/repo\x1b[0m",
			wantContains: []string{
				"https://***REDACTED***@github.com/org/repo",
			},
			wantAbsent: []string{ghpTok, "user:", "\x1b"},
		},
		{
			name:   "standalone_secret_tokens_and_pem",
			err:    errors.New("exit status 1"),
			stderr: "tokens: " + ghpTok + " " + fgPAT + " " + pypiTok + " " + awsKey + " " + slackTok + " " + stripeKey + " " + aiKey + "\n" + pemHdr + "\n" + pemBody + "\n" + pemFtr,
			wantContains: []string{
				"ghp_***REDACTED***",
				"github_pat_***REDACTED***",
				"pypi-***REDACTED***",
				"AKIA***REDACTED***",
				"xoxb-***REDACTED***",
				"sk_live_***REDACTED***",
				"sk-proj-***REDACTED***",
				"***REDACTED PEM KEY MATERIAL***",
			},
			wantAbsent: []string{ghpTok, fgPAT, pypiTok, awsKey, slackTok, stripeKey, aiKey, pemBody},
		},
		{
			name:   "ansi_only_stderr_falls_back_to_sanitized_err",
			err:    errors.New("git failed for \x1b[31mhttps://user:" + ghpTok + "@github.com/org/repo\x1b[0m"),
			stderr: "  \x1b[31m\x1b[0m \n",
			wantContains: []string{
				"https://***REDACTED***@github.com/org/repo",
			},
			wantAbsent: []string{ghpTok, "user:", "\x1b"},
		},
		{
			name:      "empty_both",
			err:       nil,
			stderr:    "   \t\n ",
			wantExact: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := FormatGitErrDetail(tc.err, tc.stderr)
			if tc.wantExact != "" || (tc.err == nil && strings.TrimSpace(tc.stderr) == "") {
				if got != tc.wantExact {
					t.Fatalf("FormatGitErrDetail() = %q, want %q", got, tc.wantExact)
				}
				return
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("FormatGitErrDetail() = %q, want substring %q", got, want)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(got, absent) {
					t.Errorf("FormatGitErrDetail() leaked %q in %q", absent, got)
				}
			}
		})
	}
}

func TestGitSubprocessErrorsSanitizeStderr(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "main")
	ghpTok := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	secretURLRef := "https://user:" + ghpTok + "@github.com/org/repo"

	assertSanitizedErr := func(t *testing.T, label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded", label)
		}
		msg := err.Error()
		if strings.Contains(msg, ghpTok) || strings.Contains(msg, "user:") {
			t.Fatalf("%s error leaked secret/userinfo: %q", label, msg)
		}
		if !strings.Contains(msg, "***REDACTED***") {
			t.Fatalf("%s error missing redaction marker: %q", label, msg)
		}
	}

	_, err := ChangedFiles(ctx, dir, secretURLRef)
	assertSanitizedErr(t, "ChangedFiles", err)

	_, err = DiffStat(ctx, dir, secretURLRef)
	assertSanitizedErr(t, "DiffStat", err)

	_, err = Diff(ctx, dir, secretURLRef)
	assertSanitizedErr(t, "Diff", err)

	var buf bytes.Buffer
	err = DiffToWriter(ctx, dir, secretURLRef, &buf)
	assertSanitizedErr(t, "DiffToWriter", err)

	// RepoRoot on a non-git directory whose path contains a secret token.
	nonGitSecretDir := filepath.Join(t.TempDir(), "repo-"+ghpTok)
	if mkErr := os.MkdirAll(nonGitSecretDir, 0o755); mkErr != nil {
		t.Fatal(mkErr)
	}
	_, err = RepoRoot(ctx, nonGitSecretDir)
	if !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("RepoRoot(nonGitSecretDir) err = %v, want ErrNotGitRepo", err)
	}
	assertSanitizedErr(t, "RepoRoot", err)

	// wrapGitErr preserves %w error unwrapping while stripping ANSI and redacting secrets.
	baseErr := errors.New("exit status 128")
	wrapped := wrapGitErr("inspect working tree status", baseErr, "\x1b[31mfatal: "+secretURLRef+"\x1b[0m\n")
	if !errors.Is(wrapped, baseErr) {
		t.Fatalf("wrapGitErr did not preserve %%w unwrapping: %v", wrapped)
	}
	if strings.Contains(wrapped.Error(), "\x1b") {
		t.Fatalf("wrapGitErr leaked ANSI escape: %q", wrapped.Error())
	}
	assertSanitizedErr(t, "wrapGitErr", wrapped)

	// ValidateGitRef sanitizes secrets and ANSI in malformed refs.
	badRefErr := ValidateGitRef("-" + ghpTok)
	if !errors.Is(badRefErr, ErrInvalidRef) {
		t.Fatalf("ValidateGitRef(-secret) err = %v, want ErrInvalidRef", badRefErr)
	}
	assertSanitizedErr(t, "ValidateGitRef", badRefErr)
}

func TestSanitizeGitErrTextPlaceholderTokenParity(t *testing.T) {
	t.Parallel()

	// High-entropy tokens whose bodies happen to contain placeholder substrings
	// ("FaKe", "xXxX", "dUmMy", "ExAmPlE") MUST still be redacted by both
	// SanitizeGitErrText and FormatGitErrDetail.
	highEntropyTokens := []struct {
		name   string
		prefix string
		body   string
	}{
		{
			name:   "ghp_with_FaKe",
			prefix: "ghp_",
			body:   "9a8b7c6d5e4fFaKe3g2h1i0j9k8l7m6n5o4p",
		},
		{
			name:   "ghp_with_xXxX",
			prefix: "ghp_",
			body:   "Ab12Cd34Ef56xXxXGh78Ij90Kl12Mn34Op56",
		},
		{
			name:   "github_pat_with_dUmMy",
			prefix: "github_pat_",
			body:   "11A2B3C4D5E6dUmMy7F8G9H0I1J2K3",
		},
		{
			name:   "pypi_with_ExAmPlE",
			prefix: "pypi-",
			body:   "AgEIcHlwaS5vcmcCExAmPlE9k8j7h6g5f4d3s2a1q",
		},
		{
			name:   "stripe_live_with_FaKe",
			prefix: "sk_live_",
			body:   "51AbCdEfFaKeGhIjKlMnOpQr",
		},
		{
			name:   "ai_provider_with_dUmMy",
			prefix: "sk-proj-",
			body:   "9z8y7x6wdUmMy5v4u3t2s1r0q",
		},
	}

	for _, tc := range highEntropyTokens {
		t.Run("redacts_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if IsPlaceholderTokenBody(tc.body) {
				t.Fatalf("IsPlaceholderTokenBody(%q) = true, want false for high-entropy token body", tc.body)
			}
			tok := tc.prefix + tc.body
			raw := "fatal: auth failed for token " + tok + "\n"
			wantMarker := tc.prefix + "***REDACTED***"

			gotSanitized := SanitizeGitErrText(raw)
			if strings.Contains(gotSanitized, tok) || strings.Contains(gotSanitized, tc.body) {
				t.Errorf("SanitizeGitErrText leaked high-entropy token %q in %q", tok, gotSanitized)
			}
			if !strings.Contains(gotSanitized, wantMarker) {
				t.Errorf("SanitizeGitErrText(%q) = %q, want %q", raw, gotSanitized, wantMarker)
			}

			gotDetail := FormatGitErrDetail(errors.New("exit status 128"), raw)
			if strings.Contains(gotDetail, tok) || strings.Contains(gotDetail, tc.body) {
				t.Errorf("FormatGitErrDetail leaked high-entropy token %q in %q", tok, gotDetail)
			}
			if !strings.Contains(gotDetail, wantMarker) {
				t.Errorf("FormatGitErrDetail(%q) = %q, want %q", raw, gotDetail, wantMarker)
			}
		})
	}

	// Genuine low-entropy placeholder tokens MUST remain exempt from redaction.
	placeholders := []struct {
		name  string
		token string
		body  string
	}{
		{
			name:  "ghp_repeated_FAKE",
			token: "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE",
			body:  "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE",
		},
		{
			name:  "ghp_your_token_here",
			token: "ghp_your_token_here",
			body:  "your_token_here",
		},
		{
			name:  "github_pat_your_token_here",
			token: "github_pat_your_token_here_placeholder",
			body:  "your_token_here_placeholder",
		},
		{
			name:  "ghp_single_char_repeat",
			token: "ghp_" + strings.Repeat("a", 36),
			body:  strings.Repeat("a", 36),
		},
		{
			name:  "aws_doc_example",
			token: "AKIAIOSFODNN7EXAMPLE",
			body:  "IOSFODNN7EXAMPLE",
		},
	}

	for _, tc := range placeholders {
		t.Run("exempts_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if !IsPlaceholderTokenBody(tc.body) {
				t.Fatalf("IsPlaceholderTokenBody(%q) = false, want true for placeholder body", tc.body)
			}
			raw := "hint: replace " + tc.token + " with a real token"
			if got := SanitizeGitErrText(raw); got != raw {
				t.Errorf("SanitizeGitErrText(%q) = %q, want unchanged placeholder", raw, got)
			}
			if got := FormatGitErrDetail(errors.New("exit status 1"), raw+"\n"); got != raw {
				t.Errorf("FormatGitErrDetail(%q) = %q, want unchanged placeholder", raw, got)
			}
		})
	}

	t.Run("read_only_secret_rule_accessors_defensive_copy", func(t *testing.T) {
		t.Parallel()
		pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
		pemFooter := "-----END " + "RSA PRIVATE KEY-----"
		if !PrivateKeyHeaderRE().MatchString(pemHeader) {
			t.Fatal("PrivateKeyHeaderRE did not match RSA PEM header")
		}
		if !PrivateKeyFooterRE().MatchString(pemFooter) {
			t.Fatal("PrivateKeyFooterRE did not match RSA PEM footer")
		}
		if !URLUserinfoRE().MatchString("https://user:example@example.com/repo.git") {
			t.Fatal("URLUserinfoRE did not match URL with userinfo")
		}
		rules := SecretTokenRules()
		if len(rules) != 7 {
			t.Fatalf("SecretTokenRules() len = %d, want 7", len(rules))
		}
		origRuleID := rules[0].RuleID()
		for i, r := range rules {
			if r.RuleID() == "" || r.Summary() == "" {
				t.Fatalf("rule[%d] missing RuleID or Summary", i)
			}
			if r.RightBoundaryOK("abc", -1) {
				t.Fatalf("rule[%d].RightBoundaryOK rejected negative index failed", i)
			}
		}
		// Mutating returned slice must not mutate shared package state.
		rules[0] = SecretTokenRule{}
		fresh := SecretTokenRules()
		if fresh[0].RuleID() != origRuleID || !fresh[0].HasAnyNeedle("ghp_abc") {
			t.Fatalf("SecretTokenRules() did not return defensive copy: got ruleID=%q", fresh[0].RuleID())
		}
	})
}

func TestStripTerminalControlsSingleLineAndFastPath(t *testing.T) {
	// Single-line control normalization parity: \t, \n, \r, \v, \f, NEL, LS, PS -> ' ',
	// invalid UTF-8 -> U+FFFD, ANSI/C1/OSC/DCS/BiDi stripped.
	in := "a\tb\nc\r\nd\re\vf\fg\u0085h\u2028i\u2029j\x1b[31mK\x1b[0m\x1b]0;title\x07\u009b1mL\u202eM\xffN"
	wantSingle := "a b c  d e f g h i jKLM\ufffdN"
	if got := StripTerminalControlsSingleLine(in); got != wantSingle {
		t.Fatalf("StripTerminalControlsSingleLine() = %q, want %q", got, wantSingle)
	}

	// Multiline preserves LF/TAB and normalizes CRLF -> LF while neutralizing lone CR.
	wantMulti := "a\tb\nc\nd e f g h i jKLM\ufffdN"
	if got := StripTerminalControlsMultiline(in); got != wantMulti {
		t.Fatalf("StripTerminalControlsMultiline() = %q, want %q", got, wantMulti)
	}

	// Clean-ASCII zero-allocation fast path.
	cleanSingle := "plain clean ASCII text 0123456789 !@#$%^&*()"
	if got := StripTerminalControlsSingleLine(cleanSingle); got != cleanSingle {
		t.Fatalf("StripTerminalControlsSingleLine(clean) = %q, want %q", got, cleanSingle)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		_ = StripTerminalControlsSingleLine(cleanSingle)
	}); allocs != 0 {
		t.Fatalf("StripTerminalControlsSingleLine(clean) allocs = %v, want 0", allocs)
	}

	cleanMulti := "line1\tcol2\nline2\tcol2\n"
	if got := StripTerminalControlsMultiline(cleanMulti); got != cleanMulti {
		t.Fatalf("StripTerminalControlsMultiline(clean) = %q, want %q", got, cleanMulti)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		_ = StripTerminalControlsMultiline(cleanMulti)
	}); allocs != 0 {
		t.Fatalf("StripTerminalControlsMultiline(clean) allocs = %v, want 0", allocs)
	}
}

func TestParseDiffNumstatZ(t *testing.T) {
	t.Parallel()

	t.Run("empty_input", func(t *testing.T) {
		t.Parallel()
		got := ParseDiffNumstatZ("")
		if len(got) != 0 {
			t.Fatalf("ParseDiffNumstatZ(\"\") = %+v, want empty", got)
		}
	})

	t.Run("text_binary_special_paths_and_malformed", func(t *testing.T) {
		t.Parallel()
		raw := strings.Join([]string{
			"12\t3\tinternal/config/schema.go",
			"0\t5\tdeleted_lines.txt",
			"-\t-\tassets/icon.png",
			"7\t1\tdir with spaces/file\twith\ttabs.txt",
			`4	2	posix\literal\backslash.go`,
			"3\t0\tline\nbreak.txt",
			// Malformed/empty chunks that must be ignored safely:
			"",
			"no-tabs-here",
			"10\t2\t",
			"notanumber\t2\tbad_add.go",
			"2\tnotanumber\tbad_del.go",
			"-1\t2\tneg_add.go",
			"2\t-3\tneg_del.go",
			"-\t5\thalf_binary.bin",
			"",
		}, "\x00")

		got := ParseDiffNumstatZ(raw)
		want := []DiffNumstatEntry{
			{Path: "internal/config/schema.go", Added: 12, Deleted: 3, Binary: false},
			{Path: "deleted_lines.txt", Added: 0, Deleted: 5, Binary: false},
			{Path: "assets/icon.png", Added: 0, Deleted: 0, Binary: true},
			{Path: "dir with spaces/file\twith\ttabs.txt", Added: 7, Deleted: 1, Binary: false},
			{Path: `posix\literal\backslash.go`, Added: 4, Deleted: 2, Binary: false},
			{Path: "line\nbreak.txt", Added: 3, Deleted: 0, Binary: false},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("ParseDiffNumstatZ() =\n%+v\nwant:\n%+v", got, want)
		}
	})
}

func TestDiffNumstatEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "main")

	// Seed baseline files on main.
	if err := os.WriteFile(filepath.Join(dir, "shrink.txt"), []byte("a\nb\nc\nd\ne\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "grow.txt"), []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "add", "shrink.txt", "grow.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "commit", "-m", "seed baseline"); err != nil {
		t.Fatal(err)
	}

	// Feature branch with committed net additions, net deletions, and a binary file.
	if _, err := RunGit(ctx, dir, "checkout", "-b", "feat/numstat"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "grow.txt"), []byte("one\ntwo\nthree\nfour\nfive\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shrink.txt"), []byte("a\ne\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blob.bin"), []byte{0x00, 0x01, 0x02, 0x03, 0xff, 0x00, 0xfe}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "add", "grow.txt", "shrink.txt", "blob.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "commit", "-m", "feature changes"); err != nil {
		t.Fatal(err)
	}

	// 1. Base-ref range diff (main..HEAD).
	rangeEntries, err := DiffNumstat(ctx, dir, "main..HEAD", false, nil, false)
	if err != nil {
		t.Fatalf("DiffNumstat(main..HEAD): %v", err)
	}
	byPath := func(entries []DiffNumstatEntry) map[string]DiffNumstatEntry {
		m := make(map[string]DiffNumstatEntry, len(entries))
		for _, e := range entries {
			m[e.Path] = e
		}
		return m
	}
	rm := byPath(rangeEntries)
	if len(rm) != 3 {
		t.Fatalf("DiffNumstat(main..HEAD) len = %d, want 3: %+v", len(rm), rangeEntries)
	}
	if got := rm["grow.txt"]; got != (DiffNumstatEntry{Path: "grow.txt", Added: 3, Deleted: 0, Binary: false}) {
		t.Errorf("grow.txt = %+v, want Added=3 Deleted=0 Binary=false", got)
	}
	if got := rm["shrink.txt"]; got != (DiffNumstatEntry{Path: "shrink.txt", Added: 0, Deleted: 3, Binary: false}) {
		t.Errorf("shrink.txt = %+v, want Added=0 Deleted=3 Binary=false", got)
	}
	if got := rm["blob.bin"]; got != (DiffNumstatEntry{Path: "blob.bin", Added: 0, Deleted: 0, Binary: true}) {
		t.Errorf("blob.bin = %+v, want Binary=true", got)
	}

	// 2. Path filtering with literal pathspec isolation (single-ref diff + caseInsensitive toggle).
	filtered, err := DiffNumstat(ctx, dir, "main", false, []string{"grow.txt"}, false)
	if err != nil {
		t.Fatalf("DiffNumstat(main, paths): %v", err)
	}
	if len(filtered) != 1 || filtered[0].Path != "grow.txt" || filtered[0].Added != 3 || filtered[0].Deleted != 0 {
		t.Fatalf("DiffNumstat(main, [grow.txt]) = %+v, want single grow.txt (+3/-0)", filtered)
	}
	icFiltered, err := DiffNumstat(ctx, dir, "main", false, []string{"GROW.TXT"}, true)
	if err != nil {
		t.Fatalf("DiffNumstat(main, icase=true): %v", err)
	}
	if len(icFiltered) != 1 || icFiltered[0].Path != "grow.txt" || icFiltered[0].Added != 3 {
		t.Fatalf("DiffNumstat(main, [GROW.TXT], icase=true) = %+v, want single grow.txt (+3/-0)", icFiltered)
	}
	csMiss, err := DiffNumstat(ctx, dir, "main", false, []string{"GROW.TXT"}, false)
	if err != nil {
		t.Fatalf("DiffNumstat(main, icase=false): %v", err)
	}
	if len(csMiss) != 0 {
		t.Fatalf("DiffNumstat(main, [GROW.TXT], icase=false) = %+v, want empty", csMiss)
	}
	// Pathspec magic strings like ":(glob)*.txt" must be treated literally (never expanding to grow.txt/shrink.txt).
	magicMiss, err := DiffNumstat(ctx, dir, "main..HEAD", false, []string{":(glob)*.txt"}, false)
	if err != nil {
		t.Fatalf("DiffNumstat(main..HEAD, magic pathspec): %v", err)
	}
	if len(magicMiss) != 0 {
		t.Fatalf("DiffNumstat(main..HEAD, [:(glob)*.txt]) = %+v, want empty (literal isolation)", magicMiss)
	}

	// 3. Staged vs working-tree diffs, including option-like and glob-metacharacter filenames.
	// Stage a modification to grow.txt (+2/-0), option-like "-dash.txt", and bracketed "lit[a].txt" alongside "lita.txt".
	if err := os.WriteFile(filepath.Join(dir, "grow.txt"), []byte("one\ntwo\nthree\nfour\nfive\nsix\nseven\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "-dash.txt"), []byte("dash1\ndash2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lit[a].txt"), []byte("bracket1\nbracket2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lita.txt"), []byte("plain1\nplain2\nplain3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "add", "--", ":(literal)grow.txt", ":(literal)-dash.txt", ":(literal)lit[a].txt", ":(literal)lita.txt"); err != nil {
		t.Fatal(err)
	}
	// Make an unstaged working-tree edit to shrink.txt (+1/-1).
	if err := os.WriteFile(filepath.Join(dir, "shrink.txt"), []byte("a\nreplaced\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stagedEntries, err := DiffNumstat(ctx, dir, "", true, nil, false)
	if err != nil {
		t.Fatalf("DiffNumstat(staged): %v", err)
	}
	sm := byPath(stagedEntries)
	if len(sm) != 4 {
		t.Fatalf("DiffNumstat(staged) len = %d, want 4: %+v", len(sm), stagedEntries)
	}
	if got := sm["grow.txt"]; got != (DiffNumstatEntry{Path: "grow.txt", Added: 2, Deleted: 0}) {
		t.Errorf("staged grow.txt = %+v, want Added=2 Deleted=0", got)
	}
	if got := sm["-dash.txt"]; got != (DiffNumstatEntry{Path: "-dash.txt", Added: 2, Deleted: 0}) {
		t.Errorf("staged -dash.txt = %+v, want Added=2 Deleted=0", got)
	}

	// Verify option-like path "-dash.txt" works safely as a literal path filter.
	dashOnly, err := DiffNumstat(ctx, dir, "", true, []string{"-dash.txt"}, false)
	if err != nil {
		t.Fatalf("DiffNumstat(staged, [-dash.txt]): %v", err)
	}
	if len(dashOnly) != 1 || dashOnly[0].Path != "-dash.txt" || dashOnly[0].Added != 2 {
		t.Fatalf("DiffNumstat(staged, [-dash.txt]) = %+v, want [-dash.txt +2]", dashOnly)
	}

	// Negative security regression: bracketed "lit[a].txt" must NOT act as a git glob matching "lita.txt".
	bracketOnly, err := DiffNumstat(ctx, dir, "", true, []string{"lit[a].txt"}, false)
	if err != nil {
		t.Fatalf("DiffNumstat(staged, [lit[a].txt]): %v", err)
	}
	if len(bracketOnly) != 1 || bracketOnly[0] != (DiffNumstatEntry{Path: "lit[a].txt", Added: 2, Deleted: 0}) {
		t.Fatalf("DiffNumstat(staged, [lit[a].txt]) = %+v, want only [lit[a].txt +2] (no glob expansion to lita.txt)", bracketOnly)
	}

	// On POSIX, also verify a real filename starting with ":(" is isolated via :(literal).
	if runtime.GOOS != "windows" {
		const magicName = ":(literal_test).txt"
		if err := os.WriteFile(filepath.Join(dir, magicName), []byte("magic1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RunGit(ctx, dir, "add", "--", ":(literal)"+magicName); err != nil {
			t.Fatal(err)
		}
		magicOnly, err := DiffNumstat(ctx, dir, "", true, []string{magicName}, false)
		if err != nil {
			t.Fatalf("DiffNumstat(staged, [%s]): %v", magicName, err)
		}
		if len(magicOnly) != 1 || magicOnly[0] != (DiffNumstatEntry{Path: magicName, Added: 1, Deleted: 0}) {
			t.Fatalf("DiffNumstat(staged, [%s]) = %+v, want [%s +1]", magicName, magicOnly, magicName)
		}
	}

	wtEntries, err := DiffNumstat(ctx, dir, "", false, nil, false)
	if err != nil {
		t.Fatalf("DiffNumstat(working-tree): %v", err)
	}
	if len(wtEntries) != 1 || wtEntries[0] != (DiffNumstatEntry{Path: "shrink.txt", Added: 1, Deleted: 1}) {
		t.Fatalf("DiffNumstat(working-tree) = %+v, want [shrink.txt +1/-1]", wtEntries)
	}

	// 4. Input validation: invalid diffRange and invalid paths fail closed.
	for _, badRange := range []string{"--bad-flag", "main..HEAD --evil", "bad\nref"} {
		if _, err := DiffNumstat(ctx, dir, badRange, false, nil, false); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("DiffNumstat(diffRange=%q) err = %v, want ErrInvalidRef", badRange, err)
		}
	}
	for _, badPaths := range [][]string{{""}, {"ok.go", "bad\x00path"}} {
		if _, err := DiffNumstat(ctx, dir, "", false, badPaths, false); err == nil {
			t.Errorf("DiffNumstat(paths=%q) expected error", badPaths)
		}
	}
}
