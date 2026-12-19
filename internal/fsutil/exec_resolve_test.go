package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func createExecTestFile(t *testing.T, p, body string, executable bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	mode := os.FileMode(0o644)
	if executable {
		mode = 0o755
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("chmod %s: %v", p, err)
		}
	}
}

func TestResolveSafeExecutable_InvalidBinaryNames(t *testing.T) {
	tmp := t.TempDir()
	safeBin := filepath.Join(tmp, "safe_bin")
	createExecTestFile(t, filepath.Join(safeBin, "git"), "#!/bin/sh\nexit 0\n", true)

	invalid := []string{
		"",
		".",
		"..",
		"bin/git",
		"/usr/bin/git",
		`bin\git`,
		`C:\git.exe`,
		"git\x00",
	}
	for _, name := range invalid {
		if got := ResolveSafeExecutable(name, tmp, nil, "posix", map[string]string{"PATH": safeBin}); got != "" {
			t.Errorf("ResolveSafeExecutable(%q) = %q, want empty", name, got)
		}
		if got := ResolveSafeExecutable(name, tmp, nil, "nt", map[string]string{"PATH": safeBin}); got != "" {
			t.Errorf("ResolveSafeExecutable(%q, nt) = %q, want empty", name, got)
		}
	}
}

func TestResolveSafeExecutable_GhAndGitDecoyAndExtraBlockedDirs(t *testing.T) {
	tmp := t.TempDir()
	cwdRepo := filepath.Join(tmp, "repo")
	cwdSubBin := filepath.Join(cwdRepo, "scripts")
	gitToplevel := filepath.Join(tmp, "git_toplevel")
	gitTopSub := filepath.Join(gitToplevel, "nested_bin")
	safeBin := filepath.Join(tmp, "safe_bin")

	for _, bin := range []string{"gh", "git"} {
		createExecTestFile(t, filepath.Join(cwdRepo, bin), "#!/bin/sh\nexit 1\n", true)
		createExecTestFile(t, filepath.Join(cwdRepo, bin+".cmd"), "@echo off\r\nexit /b 1\r\n", true)
		createExecTestFile(t, filepath.Join(cwdSubBin, bin), "#!/bin/sh\nexit 1\n", true)
		createExecTestFile(t, filepath.Join(gitToplevel, bin), "#!/bin/sh\nexit 1\n", true)
		createExecTestFile(t, filepath.Join(gitToplevel, bin+".exe"), "stub", true)
		createExecTestFile(t, filepath.Join(gitTopSub, bin), "#!/bin/sh\nexit 1\n", true)
		createExecTestFile(t, filepath.Join(safeBin, bin), "#!/bin/sh\nexit 0\n", true)
		createExecTestFile(t, filepath.Join(safeBin, bin+".cmd"), "@echo off\r\nexit /b 0\r\n", true)
	}

	sep := string(os.PathListSeparator)
	for _, bin := range []string{"gh", "git"} {
		resolvedSafePosix, err := ResolvePathStrictCycles(filepath.Join(safeBin, bin))
		if err != nil {
			t.Fatalf("resolve safe %s: %v", bin, err)
		}
		resolvedSafeCmd, err := ResolvePathStrictCycles(filepath.Join(safeBin, bin+".cmd"))
		if err != nil {
			t.Fatalf("resolve safe %s.cmd: %v", bin, err)
		}

		// Repo-local cwd & subdir blocked
		if got := ResolveSafeExecutable(bin, cwdRepo, nil, "posix", map[string]string{"PATH": cwdRepo}); got != "" {
			t.Errorf("%s in cwdRepo should be blocked, got %q", bin, got)
		}
		if got := ResolveSafeExecutable(bin, cwdRepo, nil, "posix", map[string]string{"PATH": cwdSubBin}); got != "" {
			t.Errorf("%s in cwdSubBin should be blocked, got %q", bin, got)
		}
		if got := ResolveSafeExecutable(bin, cwdRepo, nil, "nt", map[string]string{"PATH": cwdRepo}); got != "" {
			t.Errorf("%s (nt) in cwdRepo should be blocked, got %q", bin, got)
		}

		// extraBlockedDirs (gitToplevel + empty string) blocked
		extra := []string{"", gitToplevel}
		if got := ResolveSafeExecutable(bin, cwdRepo, extra, "posix", map[string]string{"PATH": gitToplevel}); got != "" {
			t.Errorf("%s in extraBlockedDirs gitToplevel should be blocked, got %q", bin, got)
		}
		if got := ResolveSafeExecutable(bin, cwdRepo, extra, "posix", map[string]string{"PATH": gitTopSub}); got != "" {
			t.Errorf("%s in extraBlockedDirs subdir should be blocked, got %q", bin, got)
		}
		if got := ResolveSafeExecutable(bin, cwdRepo, extra, "nt", map[string]string{"PATH": gitToplevel}); got != "" {
			t.Errorf("%s (nt) in extraBlockedDirs gitToplevel should be blocked, got %q", bin, got)
		}

		// Shadowing falls through cwdRepo + gitToplevel to safeBin
		if runtime.GOOS != "windows" {
			got := ResolveSafeExecutable(bin, cwdRepo, extra, "posix", map[string]string{
				"PATH": strings.Join([]string{cwdRepo, cwdSubBin, gitToplevel, gitTopSub, safeBin}, sep),
			})
			if got != resolvedSafePosix {
				t.Errorf("%s POSIX fallthrough: got %q, want %q", bin, got, resolvedSafePosix)
			}
		}

		gotNT := ResolveSafeExecutable(bin, cwdRepo, extra, "nt", map[string]string{
			"PATH": strings.Join([]string{cwdRepo, gitToplevel, safeBin}, sep),
		})
		if gotNT != resolvedSafeCmd {
			t.Errorf("%s NT fallthrough: got %q, want %q", bin, gotNT, resolvedSafeCmd)
		}
	}

	t.Run("GitExtraBlockedDirs resolves relative GIT_WORK_TREE and skips filesystem roots", func(t *testing.T) {
		repoRoot := filepath.Join(tmp, "walk_repo")
		subDir := filepath.Join(repoRoot, "a", "b")
		wtRelTarget := filepath.Join(repoRoot, "wt_rel")
		if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(wtRelTarget, 0o755); err != nil {
			t.Fatal(err)
		}

		// Relative GIT_WORK_TREE resolved relative to dir (subDir -> ../../wt_rel).
		t.Setenv("GIT_WORK_TREE", filepath.Join("..", "..", "wt_rel"))
		blocked := GitExtraBlockedDirs(subDir)
		resolvedWT, _ := ResolvePathStrictCycles(wtRelTarget)
		resolvedRepo, _ := ResolvePathStrictCycles(repoRoot)
		foundWT := false
		foundRepo := false
		for _, b := range blocked {
			if IsFilesystemRoot(b) {
				t.Fatalf("GitExtraBlockedDirs returned filesystem root %q", b)
			}
			if b == resolvedWT || b == filepath.Clean(wtRelTarget) {
				foundWT = true
			}
			if b == resolvedRepo || b == filepath.Clean(repoRoot) {
				foundRepo = true
			}
		}
		if !foundRepo {
			t.Errorf("GitExtraBlockedDirs(%q) = %v, missing repo root %q", subDir, blocked, resolvedRepo)
		}
		if !foundWT {
			t.Errorf("GitExtraBlockedDirs(%q) = %v, missing resolved relative GIT_WORK_TREE %q", subDir, blocked, resolvedWT)
		}

		// Filesystem roots are never added even if GIT_WORK_TREE points to "/" or "C:\".
		rootVal := "/"
		if runtime.GOOS == "windows" {
			rootVal = filepath.VolumeName(tmp) + `\`
		}
		t.Setenv("GIT_WORK_TREE", rootVal)
		for _, b := range GitExtraBlockedDirs(subDir) {
			if IsFilesystemRoot(b) {
				t.Errorf("GitExtraBlockedDirs included filesystem root %q when GIT_WORK_TREE=%q", b, rootVal)
			}
		}

		// Verify IsFilesystemRoot on POSIX and Windows root patterns.
		for _, yes := range []string{
			"/", "///", "/.", "/..", "/a/..", "//a/..", "//./.",
			`C:\`, "C:/", `C:\Users\..`,
			`\\server\share`, `\\server\share\`, `\\server\share\dir\..`,
			`\\?\C:\`, `\\?\c:\`, `\\.\C:\`, `\\.\C:/`,
			`\\?\UNC\server\share`, `\\?\UNC\server\share\`,
			`\\?\Unc\server\share`, `\\?\Unc\server\share\`,
			`\\.\UNC\server\share`, `\\.\UNC\server\share\`,
			`\\?\UNC/server/share`, `\\.\UNC/server/share`,
			`\\?\Volume{1234}\`,
		} {
			if !IsFilesystemRoot(yes) {
				t.Errorf("IsFilesystemRoot(%q) = false, want true", yes)
			}
			for _, goos := range []string{"windows", "linux"} {
				if !isFilesystemRootNormalized(yes, goos) {
					t.Errorf("isFilesystemRootNormalized(%q, %q) = false, want true", yes, goos)
				}
			}
		}
		for _, no := range []string{
			"", ".", "/usr", "/usr/bin",
			"C:", "C:foo", `C:\Users`, `\\?\C:`, `\\.\C:`, "//?/C:", "//./C:",
			`\\?\C:foo`, `\\.\C:foo`,
			`\\server`, "//server", `\\?\UNC\server`, `\\.\UNC\server`,
			"//?/UNC/server", "//./UNC/server",
			`\\?\UNC`, `\\?\UNC\`, `\\.\UNC`, `\\.\UNC\`,
			`\\?\UNC\.`, `\\?\UNC\..`, `\\?\UNC\.\`, `\\.\UNC\.`,
			`\\?\UNC\server\\share`, `\\?\UNC\.\pipe\foo`,
			"//?/UNC/", "//./UNC/",
			`\\?\UNC\\server\share`,
			`\\server\\`, `\\server\\share\dir`, "//tmp//repo/sub/dir",
			`\\server\share\dir`, `\\?\UNC\server\share\dir`,
			`\\.\.`, `\\.\pipe`, `\\.\pipe\foo`, `\\.\COM1`, `\\.\PhysicalDrive0`,
			`\\?\Volume{1234}\sub`,
		} {
			if IsFilesystemRoot(no) {
				t.Errorf("IsFilesystemRoot(%q) = true, want false", no)
			}
			for _, goos := range []string{"windows", "linux"} {
				if isFilesystemRootNormalized(no, goos) {
					t.Errorf("isFilesystemRootNormalized(%q, %q) = true, want false", no, goos)
				}
			}
		}
		// Drive-relative backslash roots and forward/mixed-slash UNC/device patterns are
		// roots on Windows, not on POSIX (e.g. "//tmp/repo" and "//?/C:/" are normal POSIX paths).
		wantWinOnlyRoot := runtime.GOOS == "windows"
		for _, winOnlyRoot := range []string{
			`\`, `\\\`, `\.`, `\..`, `/\`,
			"//tmp/repo", "//usr/bin", "//tmp/repo/", "//tmp/repo/..", `/\foo/bar`,
			"//?/C:/", "//./C:/", "//?/UNC/server/share", "//./UNC/server/share",
			`/\?\C:\`, `/\.\C:\`,
		} {
			if got := IsFilesystemRoot(winOnlyRoot); got != wantWinOnlyRoot {
				t.Errorf("IsFilesystemRoot(%q) = %v, want %v (GOOS=%s)", winOnlyRoot, got, wantWinOnlyRoot, runtime.GOOS)
			}
			if !isFilesystemRootNormalized(winOnlyRoot, "windows") {
				t.Errorf("isFilesystemRootNormalized(%q, %q) = false, want true", winOnlyRoot, "windows")
			}
			if isFilesystemRootNormalized(winOnlyRoot, "linux") {
				t.Errorf("isFilesystemRootNormalized(%q, %q) = true, want false", winOnlyRoot, "linux")
			}
		}
	})
}

func TestResolveSafeExecutable_PrefixBoundaryAndCaseSensitivity(t *testing.T) {
	tmp := t.TempDir()
	blockedRepo := filepath.Join(tmp, "repo")
	siblingRepo2 := filepath.Join(tmp, "repo2")
	createExecTestFile(t, filepath.Join(blockedRepo, "git"), "#!/bin/sh\nexit 1\n", true)
	createExecTestFile(t, filepath.Join(siblingRepo2, "git"), "#!/bin/sh\nexit 0\n", true)
	createExecTestFile(t, filepath.Join(siblingRepo2, "git.cmd"), "@echo off\r\nexit /b 0\r\n", true)

	resolvedSibling, err := ResolvePathStrictCycles(filepath.Join(siblingRepo2, "git"))
	if err != nil {
		t.Fatalf("resolve sibling git: %v", err)
	}
	resolvedSiblingCmd, err := ResolvePathStrictCycles(filepath.Join(siblingRepo2, "git.cmd"))
	if err != nil {
		t.Fatalf("resolve sibling git.cmd: %v", err)
	}

	// /repo must NOT falsely block /repo2 on POSIX or NT.
	if runtime.GOOS != "windows" {
		if got := ResolveSafeExecutable("git", blockedRepo, nil, "posix", map[string]string{"PATH": siblingRepo2}); got != resolvedSibling {
			t.Errorf("prefix boundary POSIX: got %q, want %q", got, resolvedSibling)
		}
	}
	if got := ResolveSafeExecutable("git", blockedRepo, nil, "nt", map[string]string{"PATH": siblingRepo2}); got != resolvedSiblingCmd {
		t.Errorf("prefix boundary NT: got %q, want %q", got, resolvedSiblingCmd)
	}

	// Direct unit check on isWithinBlockedDir for case-insensitive Windows/Darwin & boundary safety.
	if !isWithinBlockedDir(`C:\Users\Dev\Repo`, `c:\users\dev\repo\git.exe`, "nt") {
		t.Errorf("expected Windows case-insensitive containment to match")
	}
	if isWithinBlockedDir(`C:\Users\Dev\Repo`, `c:\users\dev\repo2\git.exe`, "nt") {
		t.Errorf("expected Windows /Repo not to block /repo2")
	}
	if !isWithinBlockedDir("/Users/Dev/Repo", "/users/dev/repo/git", "nt") {
		t.Errorf("expected NT-mode case-insensitive POSIX path containment to match")
	}
	if isWithinBlockedDir("/Users/Dev/Repo", "/users/dev/repo2/git", "nt") {
		t.Errorf("expected NT-mode /Repo not to block /repo2")
	}
	// Windows device/extended-length prefixes (\\.\, \\?\, //./, //?/) must not bypass blocked dir containment.
	for _, tc := range []struct {
		blocked string
		target  string
		want    bool
	}{
		{`C:\Users\Dev\Repo`, `\\.\C:\Users\Dev\Repo\git.exe`, true},
		{`C:\Users\Dev\Repo`, `\\.\C:\Users\Dev\Repo2\git.exe`, false},
		{`C:\Users\Dev\Repo`, "//./C:/Users/Dev/Repo/git.exe", true},
		{`C:\Users\Dev\Repo`, "//./C:/Users/Dev/Repo2/git.exe", false},
		{`C:\Users\Dev\Repo`, "//?/C:/Users/Dev/Repo/git.exe", true},
		{`C:\Users\Dev\Repo`, "//?/C:/Users/Dev/Repo2/git.exe", false},
		{`\\Server\Share\Repo`, `\\.\UNC\server\share\repo\git.exe`, true},
		{`\\Server\Share\Repo`, `\\.\UNC\server\share\repo2\git.exe`, false},
		{`\\Server\Share\Repo`, "//./UNC/server/share/repo/git.exe", true},
		{`\\Server\Share\Repo`, "//./UNC/server/share/repo2/git.exe", false},
		{`\\Server\Share\Repo`, "//?/UNC/server/share/repo/git.exe", true},
		{`\\Server\Share\Repo`, "//?/UNC/server/share/repo2/git.exe", false},
	} {
		if got := isWithinBlockedDir(tc.blocked, tc.target, "nt"); got != tc.want {
			t.Errorf("isWithinBlockedDir(%q, %q, nt) = %v, want %v", tc.blocked, tc.target, got, tc.want)
		}
		if got := prepareWinPath(tc.blocked).contains(prepareWinPath(tc.target)); got != tc.want {
			t.Errorf("prepareWinPath(%q).contains(prepareWinPath(%q)) = %v, want %v", tc.blocked, tc.target, got, tc.want)
		}
	}
	if runtime.GOOS == "darwin" {
		if !isWithinBlockedDir("/Users/Dev/Repo", "/users/dev/repo/git", "posix") {
			t.Errorf("expected Darwin case-insensitive containment to match")
		}
		if isWithinBlockedDir("/Users/Dev/Repo", "/users/dev/repo2/git", "posix") {
			t.Errorf("expected Darwin /Repo not to block /repo2")
		}
	}
}

func TestResolveSafeExecutable_SymlinkContainment(t *testing.T) {
	tmp := t.TempDir()
	cwdRepo := filepath.Join(tmp, "cwd_repo")
	gitToplevel := filepath.Join(tmp, "git_top")
	safeBin := filepath.Join(tmp, "safe_bin")
	extLinkBin := filepath.Join(tmp, "ext_link_bin")

	for _, d := range []string{cwdRepo, gitToplevel, safeBin, extLinkBin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cwdDecoy := filepath.Join(cwdRepo, "gh")
	cwdDecoyCmd := filepath.Join(cwdRepo, "gh.cmd")
	topDecoy := filepath.Join(gitToplevel, "git")
	topDecoyCmd := filepath.Join(gitToplevel, "git.cmd")
	safeGh := filepath.Join(safeBin, "gh")
	safeGhCmd := filepath.Join(safeBin, "gh.cmd")
	safeGit := filepath.Join(safeBin, "git")
	safeGitCmd := filepath.Join(safeBin, "git.cmd")

	for _, p := range []string{cwdDecoy, cwdDecoyCmd, topDecoy, topDecoyCmd, safeGh, safeGhCmd, safeGit, safeGitCmd} {
		createExecTestFile(t, p, "#!/bin/sh\nexit 0\n", true)
	}

	// External symlinks pointing into blocked dirs (cwd and extraBlockedDirs).
	if err := os.Symlink(cwdDecoy, filepath.Join(extLinkBin, "gh")); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	if err := os.Symlink(cwdDecoyCmd, filepath.Join(extLinkBin, "gh.cmd")); err != nil {
		t.Fatalf("symlink gh.cmd: %v", err)
	}
	if err := os.Symlink(topDecoy, filepath.Join(extLinkBin, "git")); err != nil {
		t.Fatalf("symlink git: %v", err)
	}
	if err := os.Symlink(topDecoyCmd, filepath.Join(extLinkBin, "git.cmd")); err != nil {
		t.Fatalf("symlink git.cmd: %v", err)
	}

	// Directory symlink outside blocked dirs pointing into gitToplevel.
	dirLinkToTop := filepath.Join(tmp, "dir_link_to_top")
	if err := os.Symlink(gitToplevel, dirLinkToTop); err != nil {
		t.Fatalf("symlink dirLinkToTop: %v", err)
	}

	// Directory symlink INSIDE cwdRepo pointing OUT to safeBin must also be refused.
	repoLinkOut := filepath.Join(cwdRepo, "link_out")
	if err := os.Symlink(safeBin, repoLinkOut); err != nil {
		t.Fatalf("symlink repoLinkOut: %v", err)
	}

	// Symlink alias of gitToplevel passed as extraBlockedDirs must still block gitToplevel.
	topAlias := filepath.Join(tmp, "top_alias")
	if err := os.Symlink(gitToplevel, topAlias); err != nil {
		t.Fatalf("symlink topAlias: %v", err)
	}

	resolvedSafeGh, _ := ResolvePathStrictCycles(safeGh)
	resolvedSafeGhCmd, _ := ResolvePathStrictCycles(safeGhCmd)
	resolvedSafeGit, _ := ResolvePathStrictCycles(safeGit)
	resolvedSafeGitCmd, _ := ResolvePathStrictCycles(safeGitCmd)
	sep := string(os.PathListSeparator)

	// External file symlink -> cwdRepo refused
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "", map[string]string{"PATH": extLinkBin}); got != "" {
		t.Errorf("symlink to cwdRepo gh should be refused, got %q", got)
	}
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "nt", map[string]string{"PATH": extLinkBin}); got != "" {
		t.Errorf("NT symlink to cwdRepo gh.cmd should be refused, got %q", got)
	}

	// External file symlink -> extraBlockedDirs (gitToplevel) refused
	if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "", map[string]string{"PATH": extLinkBin}); got != "" {
		t.Errorf("symlink to gitToplevel git should be refused, got %q", got)
	}
	if got := ResolveSafeExecutable("git", cwdRepo, []string{topAlias}, "nt", map[string]string{"PATH": extLinkBin}); got != "" {
		t.Errorf("NT symlink to aliased gitToplevel git.cmd should be refused, got %q", got)
	}

	// External dir symlink -> gitToplevel refused
	if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "posix", map[string]string{"PATH": dirLinkToTop}); got != "" {
		t.Errorf("dir symlink to gitToplevel should be refused, got %q", got)
	}

	// In-repo dir symlink pointing out to safeBin refused (including trailing slash
	// through a symlink alias of cwdRepo so filepath.Dir(filepath.Clean(cleaned))
	// resolves the true blocked parent directory).
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "posix", map[string]string{"PATH": repoLinkOut}); got != "" {
		t.Errorf("in-repo dir symlink pointing out should be refused, got %q", got)
	}
	cwdAlias := filepath.Join(tmp, "cwd_alias")
	if err := os.Symlink(cwdRepo, cwdAlias); err != nil {
		t.Fatalf("symlink cwdAlias: %v", err)
	}
	aliasedLinkOutTrailing := filepath.Join(cwdAlias, "link_out") + string(os.PathSeparator)
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "posix", map[string]string{"PATH": aliasedLinkOutTrailing}); got != "" {
		t.Errorf("trailing-slash aliased in-repo dir symlink should be refused, got %q", got)
	}
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "nt", map[string]string{"PATH": aliasedLinkOutTrailing}); got != "" {
		t.Errorf("NT trailing-slash aliased in-repo dir symlink should be refused, got %q", got)
	}

	// Fallthrough after blocked symlinks resolves safeBin
	if runtime.GOOS != "windows" {
		if got := ResolveSafeExecutable("gh", cwdRepo, nil, "posix", map[string]string{
			"PATH": strings.Join([]string{extLinkBin, repoLinkOut, safeBin}, sep),
		}); got != resolvedSafeGh {
			t.Errorf("gh symlink fallthrough: got %q, want %q", got, resolvedSafeGh)
		}
		if got := ResolveSafeExecutable("git", cwdRepo, []string{topAlias}, "posix", map[string]string{
			"PATH": strings.Join([]string{extLinkBin, dirLinkToTop, safeBin}, sep),
		}); got != resolvedSafeGit {
			t.Errorf("git symlink fallthrough: got %q, want %q", got, resolvedSafeGit)
		}
	}
	if got := ResolveSafeExecutable("gh", cwdRepo, nil, "nt", map[string]string{
		"PATH": strings.Join([]string{extLinkBin, safeBin}, sep),
	}); got != resolvedSafeGhCmd {
		t.Errorf("NT gh symlink fallthrough: got %q, want %q", got, resolvedSafeGhCmd)
	}
	if got := ResolveSafeExecutable("git", cwdRepo, []string{topAlias}, "nt", map[string]string{
		"PATH": strings.Join([]string{extLinkBin, dirLinkToTop, safeBin}, sep),
	}); got != resolvedSafeGitCmd {
		t.Errorf("NT git symlink fallthrough: got %q, want %q", got, resolvedSafeGitCmd)
	}

	t.Run("lazy dir verification rejects symlinked blocked dir and skips missing or non-matching PATH entries", func(t *testing.T) {
		missingDir := filepath.Join(tmp, "missing_path_dir")
		nonDirFile := filepath.Join(tmp, "regular_file_in_path")
		createExecTestFile(t, nonDirFile, "not a directory", true)

		nonMatchingDir := filepath.Join(tmp, "non_matching_dir")
		createExecTestFile(t, filepath.Join(nonMatchingDir, "other_tool"), "#!/bin/sh\nexit 0\n", true)
		// Subdirectories matching binary names must be ignored (not regular files).
		if err := os.MkdirAll(filepath.Join(nonMatchingDir, "git"), 0o755); err != nil {
			t.Fatalf("mkdir non-regular git dir: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(nonMatchingDir, "git.cmd"), 0o755); err != nil {
			t.Fatalf("mkdir non-regular git.cmd dir: %v", err)
		}

		// Missing, non-dir, non-matching, and symlinked-blocked PATH dirs without a safe fallback must return "".
		blockedOnlyPath := strings.Join([]string{missingDir, nonDirFile, nonMatchingDir, dirLinkToTop}, sep)
		if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "posix", map[string]string{"PATH": blockedOnlyPath}); got != "" {
			t.Errorf("POSIX missing/non-matching/symlinked-blocked PATH should return empty, got %q", got)
		}
		if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "nt", map[string]string{"PATH": blockedOnlyPath}); got != "" {
			t.Errorf("NT missing/non-matching/symlinked-blocked PATH should return empty, got %q", got)
		}

		// With safeBin appended after missing, non-dir, non-matching, and symlinked-blocked dirs, resolution falls through cleanly.
		fallthroughPath := strings.Join([]string{missingDir, nonDirFile, nonMatchingDir, dirLinkToTop, aliasedLinkOutTrailing, safeBin}, sep)
		if runtime.GOOS != "windows" {
			if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "posix", map[string]string{"PATH": fallthroughPath}); got != resolvedSafeGit {
				t.Errorf("POSIX lazy-verify fallthrough: got %q, want %q", got, resolvedSafeGit)
			}
			if got := ResolveSafeExecutable("gh", cwdRepo, []string{gitToplevel}, "posix", map[string]string{"PATH": fallthroughPath}); got != resolvedSafeGh {
				t.Errorf("POSIX lazy-verify gh fallthrough: got %q, want %q", got, resolvedSafeGh)
			}
		}
		if got := ResolveSafeExecutable("git", cwdRepo, []string{gitToplevel}, "nt", map[string]string{"PATH": fallthroughPath}); got != resolvedSafeGitCmd {
			t.Errorf("NT lazy-verify fallthrough: got %q, want %q", got, resolvedSafeGitCmd)
		}
		if got := ResolveSafeExecutable("gh", cwdRepo, []string{gitToplevel}, "nt", map[string]string{"PATH": fallthroughPath}); got != resolvedSafeGhCmd {
			t.Errorf("NT lazy-verify gh fallthrough: got %q, want %q", got, resolvedSafeGhCmd)
		}
	})
}

func TestResolveSafeExecutable_SkipsEmptyDotAndRelativePATH(t *testing.T) {
	tmp := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	// Create a relative subdirectory under tmp and chdir to tmp so relative PATH entries
	// actually resolve to an existing executable if not skipped.
	workDir := filepath.Join(tmp, "workdir")
	relBin := filepath.Join(workDir, "relbin")
	safeBin := filepath.Join(tmp, "safe_bin")
	createExecTestFile(t, filepath.Join(workDir, "git"), "#!/bin/sh\nexit 1\n", true)
	createExecTestFile(t, filepath.Join(relBin, "git"), "#!/bin/sh\nexit 1\n", true)
	createExecTestFile(t, filepath.Join(relBin, "git.cmd"), "@echo off\r\nexit /b 1\r\n", true)
	createExecTestFile(t, filepath.Join(safeBin, "git"), "#!/bin/sh\nexit 0\n", true)
	createExecTestFile(t, filepath.Join(safeBin, "git.cmd"), "@echo off\r\nexit /b 0\r\n", true)

	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	resolvedSafe, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "git"))
	resolvedSafeCmd, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "git.cmd"))
	sep := string(os.PathListSeparator)

	// Only relative / dot / empty entries -> ""
	relOnly := strings.Join([]string{"", ".", "./", `.\`, `"."`, "relbin", "./relbin", "../safe_bin", `"relbin"`}, sep)
	if got := ResolveSafeExecutable("git", "", nil, "posix", map[string]string{"PATH": relOnly}); got != "" {
		t.Errorf("relative-only POSIX PATH should return empty, got %q", got)
	}
	if got := ResolveSafeExecutable("git", "", nil, "nt", map[string]string{"PATH": relOnly}); got != "" {
		t.Errorf("relative-only NT PATH should return empty, got %q", got)
	}

	// Relative entries before safeBin are skipped, resolving safeBin.
	withSafe := strings.Join([]string{"", ".", `"."`, "relbin", "./relbin", "../safe_bin", safeBin}, sep)
	if runtime.GOOS != "windows" {
		if got := ResolveSafeExecutable("git", "", nil, "posix", map[string]string{"PATH": withSafe}); got != resolvedSafe {
			t.Errorf("POSIX skip-relative fallthrough: got %q, want %q", got, resolvedSafe)
		}
	}
	if got := ResolveSafeExecutable("git", "", nil, "nt", map[string]string{"PATH": withSafe}); got != resolvedSafeCmd {
		t.Errorf("NT skip-relative fallthrough: got %q, want %q", got, resolvedSafeCmd)
	}

	// Even with empty cwd, os.Getwd() (workDir) is automatically blocked.
	if got := ResolveSafeExecutable("git", "", nil, "posix", map[string]string{"PATH": workDir}); got != "" {
		t.Errorf("os.Getwd() binary should be blocked even when cwd param is empty, got %q", got)
	}
}

func TestResolveSafeExecutable_WindowsPATHEXTAndPOSIXExecBit(t *testing.T) {
	tmp := t.TempDir()
	safeBin := filepath.Join(tmp, "safe_bin")
	nonExecBin := filepath.Join(tmp, "non_exec_bin")

	createExecTestFile(t, filepath.Join(nonExecBin, "gh"), "#!/bin/sh\nexit 1\n", false)
	createExecTestFile(t, filepath.Join(safeBin, "gh"), "#!/bin/sh\nexit 0\n", true)
	createExecTestFile(t, filepath.Join(safeBin, "gh.exe"), "exe-stub", false)
	createExecTestFile(t, filepath.Join(safeBin, "gh.cmd"), "@echo off\r\n", false)
	createExecTestFile(t, filepath.Join(safeBin, "gh.BAT"), "@echo off\r\n", false)

	resolvedSafeGh, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "gh"))
	resolvedSafeExe, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "gh.exe"))
	resolvedSafeCmd, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "gh.cmd"))
	resolvedSafeBat, _ := ResolvePathStrictCycles(filepath.Join(safeBin, "gh.BAT"))

	// POSIX skips non-executable regular files and falls through to executable file.
	if runtime.GOOS != "windows" {
		sep := string(os.PathListSeparator)
		got := ResolveSafeExecutable("gh", tmp+"/other", nil, "posix", map[string]string{
			"PATH": strings.Join([]string{nonExecBin, safeBin}, sep),
		})
		if got != resolvedSafeGh {
			t.Errorf("POSIX exec bit check: got %q, want %q", got, resolvedSafeGh)
		}
	}

	// Default NT PATHEXT prefers .EXE over .BAT and .CMD.
	if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "nt", map[string]string{
		"Path": safeBin,
	}); got != resolvedSafeExe {
		t.Errorf("NT default PATHEXT: got %q, want %q", got, resolvedSafeExe)
	}

	// Custom NT PATHEXT order (with missing leading dots & case-insensitive key) prefers .CMD.
	if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "nt", map[string]string{
		"Path":    safeBin,
		"pathext": "CMD;EXE",
	}); got != resolvedSafeCmd {
		t.Errorf("NT custom PATHEXT: got %q, want %q", got, resolvedSafeCmd)
	}

	// Custom NT PATHEXT matching uppercase filename (.BAT) with semicolon-delimited PATH.
	gotBat := ResolveSafeExecutable("gh", tmp+"/other", nil, "windows", map[string]string{
		"PATH":    ";" + safeBin + ";",
		"PATHEXT": ".BAT",
	})
	if gotBat == "" {
		t.Errorf("NT uppercase .BAT with semicolon PATH: got empty, want %q", resolvedSafeBat)
	} else {
		gotInfo, gErr := os.Stat(gotBat)
		wantInfo, wErr := os.Stat(resolvedSafeBat)
		if gErr != nil || wErr != nil || !os.SameFile(gotInfo, wantInfo) {
			t.Errorf("NT uppercase .BAT with semicolon PATH: got %q, want same file as %q", gotBat, resolvedSafeBat)
		}
	}

	// Empty PATHEXT falls back to defaults (.COM;.EXE;.BAT;.CMD).
	if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "nt", map[string]string{
		"PATH":    safeBin,
		"PATHEXT": " ; ",
	}); got != resolvedSafeExe {
		t.Errorf("NT empty PATHEXT fallback: got %q, want %q", got, resolvedSafeExe)
	}

	// Explicit extension on binaryName (e.g. "gh.cmd") matches directly on NT.
	if got := ResolveSafeExecutable("gh.cmd", tmp+"/other", nil, "nt", map[string]string{
		"PATH": safeBin,
	}); got != resolvedSafeCmd {
		t.Errorf("NT explicit extension binaryName: got %q, want %q", got, resolvedSafeCmd)
	}

	// Missing or empty PATH returns "".
	if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "posix", map[string]string{}); got != "" {
		t.Errorf("missing PATH should return empty, got %q", got)
	}
	if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "nt", map[string]string{"PATH": ""}); got != "" {
		t.Errorf("empty PATH should return empty, got %q", got)
	}

	// nil env uses os.LookupEnv directly for PATH (and PATHEXT on NT).
	t.Run("nil env uses process environment", func(t *testing.T) {
		t.Setenv("PATH", safeBin)
		t.Setenv("PATHEXT", ".CMD")
		if runtime.GOOS != "windows" {
			if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "posix", nil); got != resolvedSafeGh {
				t.Errorf("nil env POSIX: got %q, want %q", got, resolvedSafeGh)
			}
		}
		if got := ResolveSafeExecutable("gh", tmp+"/other", nil, "nt", nil); got != resolvedSafeCmd {
			t.Errorf("nil env NT: got %q, want %q", got, resolvedSafeCmd)
		}
	})
}
