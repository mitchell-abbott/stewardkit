package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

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
	inRepoOut := filepath.Join(repo, "nested", "brief.md")
	writtenIn, err := WriteFileSafelyForRepo(inRepoOut, repo, []byte("in-repo content"))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(in-repo) failed: %v", err)
	}
	gotIn, err := os.ReadFile(writtenIn)
	if err != nil || string(gotIn) != "in-repo content" {
		t.Fatalf("unexpected in-repo content (%v): %q", err, string(gotIn))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(writtenIn)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("in-repo file mode = %o, want 0644", info.Mode().Perm())
		}
	}

	// 2. External write creates nested dirs and writes with 0600 on POSIX.
	extOut := filepath.Join(outside, "sub", "brief.md")
	writtenExt, err := WriteFileSafelyForRepo(extOut, repo, []byte("external content"))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(external) failed: %v", err)
	}
	gotExt, err := os.ReadFile(writtenExt)
	if err != nil || string(gotExt) != "external content" {
		t.Fatalf("unexpected external content (%v): %q", err, string(gotExt))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(writtenExt)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("external file mode = %o, want 0600", info.Mode().Perm())
		}
	}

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
