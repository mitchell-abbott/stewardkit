package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func assertSafeRepoWrite(t *testing.T, label, outPath, repo, content string, wantPOSIXMode os.FileMode) {
	t.Helper()
	written, err := WriteFileSafelyForRepo(outPath, repo, []byte(content))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(%s) failed: %v", label, err)
	}
	got, err := os.ReadFile(written)
	if err != nil || string(got) != content {
		t.Fatalf("unexpected %s content (%v): %q", label, err, string(got))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(written)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != wantPOSIXMode {
			t.Errorf("%s file mode = %o, want %o", label, info.Mode().Perm(), wantPOSIXMode)
		}
	}
}

func TestWriteFileSafelyForRepoPermissionsAndInvalidPaths(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{repo, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. In-repo write creates nested dirs and writes with 0644 on POSIX.
	assertSafeRepoWrite(t, "in-repo", filepath.Join(repo, "nested", "brief.md"), repo, "in-repo content", 0o644)

	// 2. External write creates nested dirs and writes with 0600 on POSIX.
	assertSafeRepoWrite(t, "external", filepath.Join(outside, "sub", "brief.md"), repo, "external content", 0o600)

	// 3. Reject blank, NUL, trailing separator, trailing "." / "..", and existing directory targets.
	invalidPaths := []string{
		"",
		"   ",
		filepath.Join(outside, "bad\x00file.md"),
		filepath.Join(outside, "dir") + "/",
		filepath.Join(outside, "newdir") + "/.",
		filepath.Join(outside, "newdir") + "/..",
		".",
		"..",
		outside, // existing directory
	}
	for _, bad := range invalidPaths {
		if _, err := WriteFileSafelyForRepo(bad, repo, []byte("nope")); err == nil {
			t.Errorf("WriteFileSafelyForRepo(%q) succeeded, want error", bad)
		}
	}

	// 4. Defense-in-depth: refuse writes targeting `.git` control directory via
	// direct path, case variant, cwd inside `.git/hooks`, or outside symlink,
	// while still permitting normal `.gitignore` and `.github/...` paths.
	t.Run("RejectsDotGitControlDirectory", func(t *testing.T) {
		gitHooks := filepath.Join(repo, ".git", "hooks")
		if err := os.MkdirAll(gitHooks, 0o755); err != nil {
			t.Fatal(err)
		}

		// (a) Direct .git/hooks/pre-push and .GIT/hooks/pre-push must fail closed with zero bytes written.
		for _, target := range []string{
			filepath.Join(repo, ".git", "hooks", "pre-push"),
			filepath.Join(repo, ".GIT", "hooks", "pre-push"),
			filepath.Join(repo, ".git", "config"),
		} {
			if _, err := WriteFileSafelyForRepo(target, repo, []byte("#!/bin/sh\necho pwn\n")); !errors.Is(err, ErrInvalidPath) || !strings.Contains(err.Error(), ".git control directory") {
				t.Errorf("WriteFileSafelyForRepo(%q) err = %v, want ErrInvalidPath mentioning .git control directory", target, err)
			}
		}
		if _, statErr := os.Stat(filepath.Join(gitHooks, "pre-push")); !os.IsNotExist(statErr) {
			t.Fatalf(".git/hooks/pre-push should not exist after refused writes, statErr=%v", statErr)
		}

		// (b) Relative "pre-push" when cwd is <repo>/.git/hooks must fail closed.
		origCwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(gitHooks); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chdir(origCwd)
		})
		if _, err := WriteFileSafelyForRepo("pre-push", repo, []byte("#!/bin/sh\necho pwn\n")); !errors.Is(err, ErrInvalidPath) || !strings.Contains(err.Error(), ".git control directory") {
			t.Errorf("WriteFileSafelyForRepo(relative pre-push from .git/hooks) err = %v, want ErrInvalidPath mentioning .git control directory", err)
		}
		if _, statErr := os.Stat(filepath.Join(gitHooks, "pre-push")); !os.IsNotExist(statErr) {
			t.Fatalf("relative .git/hooks/pre-push should not exist, statErr=%v", statErr)
		}
		if err := os.Chdir(origCwd); err != nil {
			t.Fatal(err)
		}

		// (c) Normal non-.git dotfiles/dirs (.gitignore, .github/ci.yml) remain allowed.
		assertSafeRepoWrite(t, "gitignore", filepath.Join(repo, ".gitignore"), repo, "*.tmp\n", 0o644)
		assertSafeRepoWrite(t, "github-ci", filepath.Join(repo, ".github", "ci.yml"), repo, "name: ci\n", 0o644)

		// (c2) Cross-OS Windows NTFS ADS, trailing dot/space, and GIT~N / .GIT~N shortname parity.
		for _, badWin := range []string{
			`C:\repo\.git::$INDEX_ALLOCATION\hooks\pre-push`,
			`C:\repo\.git.\hooks\pre-push`,
			`C:\repo\.git \hooks\pre-push`,
			`C:\repo\GIT~1\hooks\pre-push`,
			`C:\repo\.GIT~1\hooks\pre-push`,
			`C:\repo\GIT~1::$INDEX_ALLOCATION\hooks\pre-push`,
		} {
			if !pathContainsDotGitSegmentForOS(badWin, true) {
				t.Errorf("pathContainsDotGitSegmentForOS(%q, true) = false, want true", badWin)
			}
		}
		for _, okWin := range []string{
			`C:\repo\.gitignore`,
			`C:\repo\.github\ci.yml`,
		} {
			if pathContainsDotGitSegmentForOS(okWin, true) {
				t.Errorf("pathContainsDotGitSegmentForOS(%q, true) = true, want false", okWin)
			}
		}

		// (d) Outside directory symlink pointing into <repo>/.git/hooks must fail closed.
		linkToHooks := filepath.Join(outside, "hooks_link")
		if err := os.Symlink(gitHooks, linkToHooks); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatalf("os.Symlink(%q, %q): %v", gitHooks, linkToHooks, err)
		}
		if _, err := WriteFileSafelyForRepo(filepath.Join(linkToHooks, "pre-push"), repo, []byte("#!/bin/sh\necho pwn\n")); !errors.Is(err, ErrInvalidPath) || !strings.Contains(err.Error(), ".git control directory") {
			t.Errorf("WriteFileSafelyForRepo(symlink->.git/hooks/pre-push) err = %v, want ErrInvalidPath mentioning .git control directory", err)
		}
		if _, statErr := os.Stat(filepath.Join(gitHooks, "pre-push")); !os.IsNotExist(statErr) {
			t.Fatalf("symlink-targeted .git/hooks/pre-push should not exist, statErr=%v", statErr)
		}
	})
}

func TestStripWinExtendedPrefixForwardAndBackslashForms(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`\\?\C:\Users\alice\file.md`, `C:\Users\alice\file.md`},
		{`\\.\C:\Users\alice\file.md`, `C:\Users\alice\file.md`},
		{`//?/C:/Users/alice/file.md`, `C:/Users/alice/file.md`},
		{`//./C:/Users/alice/file.md`, `C:/Users/alice/file.md`},
		{`\\?/C:\Users\alice\file.md`, `C:\Users\alice\file.md`},
		{`//?\C:/Users/alice/file.md`, `C:/Users/alice/file.md`},
		{`\\./C:\Users\alice\file.md`, `C:\Users\alice\file.md`},
		{`//.\C:/Users/alice/file.md`, `C:/Users/alice/file.md`},
		{`\\?\UNC\server\share\dir\file.md`, `\\server\share\dir\file.md`},
		{`//?/UNC/server/share/dir/file.md`, `//server/share/dir/file.md`},
		{`//./unc/server/share/dir/file.md`, `//server/share/dir/file.md`},
		{`/regular/posix/path`, `/regular/posix/path`},
	}
	for _, tc := range cases {
		if got := stripWinExtendedPrefixAlways(tc.in); got != tc.want {
			t.Errorf("stripWinExtendedPrefixAlways(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
