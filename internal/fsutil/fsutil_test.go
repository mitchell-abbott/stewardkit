package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIsSymlinkOrJunction(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	regular := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(regular, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := IsSymlinkOrJunction(regular); err != nil || got {
		t.Fatalf("IsSymlinkOrJunction(regular) = (%v, %v), want (false, nil)", got, err)
	}

	missing := filepath.Join(tmp, "does-not-exist.txt")
	if got, err := IsSymlinkOrJunction(missing); err != nil || got {
		t.Fatalf("IsSymlinkOrJunction(missing) = (%v, %v), want (false, nil)", got, err)
	}

	link := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(regular, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if got, err := IsSymlinkOrJunction(link); err != nil || !got {
		t.Fatalf("IsSymlinkOrJunction(link) = (%v, %v), want (true, nil)", got, err)
	}

	dangling := filepath.Join(tmp, "dangling.txt")
	if err := os.Symlink(filepath.Join(tmp, "nonexistent"), dangling); err != nil {
		t.Fatal(err)
	}
	if got, err := IsSymlinkOrJunction(dangling); err != nil || !got {
		t.Fatalf("IsSymlinkOrJunction(dangling) = (%v, %v), want (true, nil)", got, err)
	}
}

func TestEnsureContained(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	root := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(root, "docs", "intent.md")
	if err := os.WriteFile(insideFile, []byte("# Intent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}

	// Valid relative existing file
	got, err := EnsureContained(root, filepath.Join("docs", "intent.md"))
	if err != nil {
		t.Fatalf("EnsureContained(valid rel) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "intent.md"); got != want {
		t.Fatalf("EnsureContained(valid rel) = %q, want %q", got, want)
	}

	// Valid absolute existing file (even via un-canonicalized root alias on macOS)
	got, err = EnsureContained(root, insideFile)
	if err != nil {
		t.Fatalf("EnsureContained(valid abs) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "intent.md"); got != want {
		t.Fatalf("EnsureContained(valid abs) = %q, want %q", got, want)
	}

	// Valid non-existent nested target (before creation)
	got, err = EnsureContained(root, filepath.Join("docs", "newdir", "findings.md"))
	if err != nil {
		t.Fatalf("EnsureContained(non-existent) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "newdir", "findings.md"); got != want {
		t.Fatalf("EnsureContained(non-existent) = %q, want %q", got, want)
	}

	// Traversal escape via ..
	for _, bad := range []string{
		"../outside/secret.txt",
		"docs/../../outside/secret.txt",
		outsideFile,
	} {
		if _, err := EnsureContained(root, bad); !errors.Is(err, ErrPathEscapesRoot) {
			t.Fatalf("EnsureContained(%q) err = %v, want ErrPathEscapesRoot", bad, err)
		}
	}

	// Symlink file inside root
	linkFile := filepath.Join(root, "docs", "link.md")
	if err := os.Symlink(outsideFile, linkFile); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := EnsureContained(root, filepath.Join("docs", "link.md")); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(linkFile) err = %v, want ErrSymlinkOrJunction", err)
	}

	// Symlink directory inside root, even when followed by ".." back inside root!
	linkDir := filepath.Join(root, "escape_dir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureContained(root, filepath.Join("escape_dir", "secret.txt")); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(escape_dir/secret.txt) err = %v, want ErrSymlinkOrJunction", err)
	}
	if _, err := EnsureContained(root, "escape_dir/../docs/intent.md"); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(escape_dir/../docs/intent.md) err = %v, want ErrSymlinkOrJunction", err)
	}

	// Internal symlink (pointing inside root) must ALSO be rejected
	internalLink := filepath.Join(root, "internal_link.md")
	if err := os.Symlink(insideFile, internalLink); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureContained(root, "internal_link.md"); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(internal_link.md) err = %v, want ErrSymlinkOrJunction", err)
	}
}

func TestResolvePathStrictCycles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolvePathStrictCycles(loopA); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(loopA) err = %v, want ErrSymlinkLoop", err)
	}
	if _, err := ResolvePathStrictCycles(filepath.Join(loopA, "trailing", "file.txt")); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(loopA/trailing/file.txt) err = %v, want ErrSymlinkLoop", err)
	}
}

func TestReadRegularUTF8Bounded(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	// Valid UTF-8 file
	okFile := filepath.Join(tmp, "ok.txt")
	content := "hello stewardkit ✓\n"
	if err := os.WriteFile(okFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegularUTF8Bounded(okFile, int64(len(content)))
	if err != nil {
		t.Fatalf("ReadRegularUTF8Bounded(exact limit) failed: %v", err)
	}
	if got != content {
		t.Fatalf("ReadRegularUTF8Bounded() = %q, want %q", got, content)
	}

	// Exceeds maxBytes -> typed *FileTooLargeError and ErrFileTooLarge
	_, err = ReadRegularUTF8Bounded(okFile, int64(len(content)-1))
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadRegularUTF8Bounded(over limit) err = %v, want ErrFileTooLarge", err)
	}
	var tooLarge *FileTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.MaxBytes != int64(len(content)-1) {
		t.Fatalf("expected *FileTooLargeError with MaxBytes=%d, got %v", len(content)-1, err)
	}

	// Invalid UTF-8 rejected
	badUTF8 := filepath.Join(tmp, "bad.bin")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 0xfd}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularUTF8Bounded(badUTF8, 1024); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("ReadRegularUTF8Bounded(badUTF8) err = %v, want ErrInvalidUTF8", err)
	}

	// Directory rejected as non-regular file
	if _, err := ReadRegularUTF8Bounded(tmp, 1024); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("ReadRegularUTF8Bounded(dir) err = %v, want ErrNotRegularFile", err)
	}

	// Symlink rejected
	link := filepath.Join(tmp, "sym.txt")
	if err := os.Symlink(okFile, link); err == nil {
		if _, err := ReadRegularUTF8Bounded(link, 1024); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("ReadRegularUTF8Bounded(symlink) err = %v, want ErrSymlinkOrJunction", err)
		}
	}

	// Negative maxBytes rejected
	if _, err := ReadRegularUTF8Bounded(okFile, -1); err == nil {
		t.Fatal("ReadRegularUTF8Bounded(maxBytes=-1) unexpectedly succeeded")
	}
}

func TestReadRegularUTF8InRootAndOpenInRoot(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	file := filepath.Join(root, "sub", "note.txt")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("inside root\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadRegularUTF8InRoot(root, "sub/note.txt", 1024)
	if err != nil {
		t.Fatalf("ReadRegularUTF8InRoot failed: %v", err)
	}
	if got != "inside root\n" {
		t.Fatalf("ReadRegularUTF8InRoot = %q, want %q", got, "inside root\n")
	}

	f, err := OpenInRoot(root, "sub/note.txt")
	if err != nil {
		t.Fatalf("OpenInRoot failed: %v", err)
	}
	_ = f.Close()
}

func TestWriteFileAtomic(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	target := filepath.Join(tmp, "nested", "data.txt")

	// Initial atomic creation with explicit permissions
	if err := WriteFileAtomic(target, []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(create) failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "v1\n" {
		t.Fatalf("read after create = (%q, %v), want (%q, nil)", string(got), err, "v1\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode after create = %o, want 0600", info.Mode().Perm())
		}
	}

	// Overwrite with perm=0 preserves existing mode (0600)
	if err := WriteFileAtomic(target, []byte("v2\n"), 0); err != nil {
		t.Fatalf("WriteFileAtomic(preserve mode) failed: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil || string(got) != "v2\n" {
		t.Fatalf("read after update = (%q, %v), want (%q, nil)", string(got), err, "v2\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode after preserve update = %o, want 0600", info.Mode().Perm())
		}
	}

	// Overwrite with explicit non-zero perm updates mode
	if err := WriteFileAtomic(target, []byte("v3\n"), 0o644); err != nil {
		t.Fatalf("WriteFileAtomic(override mode) failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("mode after override = %o, want 0644", info.Mode().Perm())
		}
	}

	// Ensure no leftover temp files exist in parent dir
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}

	// Symlink target rejected
	outside := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(tmp, "sym_target.txt")
	if err := os.Symlink(outside, linkTarget); err == nil {
		if err := WriteFileAtomic(linkTarget, []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("WriteFileAtomic(symlink target) err = %v, want ErrSymlinkOrJunction", err)
		}
		orig, _ := os.ReadFile(outside)
		if string(orig) != "keep" {
			t.Fatalf("outside file was modified through symlink: %q", string(orig))
		}
	}

	// Symlink parent directory rejected
	outsideDir := filepath.Join(tmp, "outside_dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "sym_parent")
	if err := os.Symlink(outsideDir, linkDir); err == nil {
		if err := WriteFileAtomic(filepath.Join(linkDir, "new.txt"), []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("WriteFileAtomic(symlink parent) err = %v, want ErrSymlinkOrJunction", err)
		}
		if err := WriteFileAtomic(filepath.Join(linkDir, "sub", "new.txt"), []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("WriteFileAtomic(nested under symlink parent) err = %v, want ErrSymlinkOrJunction", err)
		}
	}
}

func TestFreeDiskGB(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	gb, err := FreeDiskGB(tmp)
	if err != nil {
		t.Fatalf("FreeDiskGB(%q) failed: %v", tmp, err)
	}
	if gb <= 0 {
		t.Fatalf("FreeDiskGB(%q) = %v, want > 0", tmp, gb)
	}

	if _, err := FreeDiskGB(filepath.Join(tmp, "nonexistent-path")); err == nil {
		t.Fatal("FreeDiskGB(nonexistent) unexpectedly succeeded")
	}
}
