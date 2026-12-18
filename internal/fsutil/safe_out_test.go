package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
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
