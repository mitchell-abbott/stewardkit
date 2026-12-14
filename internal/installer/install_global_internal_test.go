package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSnapshotDiskSubtreeBounds(t *testing.T) {
	t.Parallel()

	t.Run("rejects excessive directory depth", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		cur := root
		for i := 0; i <= MaxSnapshotDepth+1; i++ {
			cur = filepath.Join(cur, fmt.Sprintf("d%02d", i))
		}
		if err := os.MkdirAll(cur, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cur, "leaf.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		_, err := snapshotDiskSubtree(root, nil)
		if err == nil || !strings.Contains(err.Error(), "maximum directory depth") {
			t.Fatalf("expected maximum directory depth error, got %v", err)
		}
	})

	t.Run("rejects excessive file count", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		for i := 0; i <= MaxSnapshotFiles; i++ {
			p := filepath.Join(root, fmt.Sprintf("f%04d.txt", i))
			if err := os.WriteFile(p, []byte("a"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		_, err := snapshotDiskSubtree(root, nil)
		if err == nil || !strings.Contains(err.Error(), "maximum file count") {
			t.Fatalf("expected maximum file count error, got %v", err)
		}
	})

	t.Run("rejects excessive total bytes", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		// Create files each within MaxManagedFileBytes (4 MiB) whose aggregate exceeds MaxSnapshotTotalBytes (32 MiB).
		chunkCount := int(MaxSnapshotTotalBytes/MaxManagedFileBytes) + 1
		for i := 0; i < chunkCount; i++ {
			p := filepath.Join(root, fmt.Sprintf("chunk%02d.bin", i))
			f, err := os.Create(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(MaxManagedFileBytes); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}

		_, err := snapshotDiskSubtree(root, nil)
		if err == nil || !strings.Contains(err.Error(), "maximum total size") {
			t.Fatalf("expected maximum total size error, got %v", err)
		}
	})
}

func TestTargetMatchesSnapshotStreamingFailFast(t *testing.T) {
	t.Parallel()

	expected := map[string][]byte{
		"SKILL.md":        []byte("# Skill\n"),
		"sub/details.txt": []byte("hello world\n"),
	}

	makeMatchingDir := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := writeSnapshotToDir(dir, expected); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// Exact match (plus ignored .DS_Store) returns true.
	matchDir := makeMatchingDir(t)
	if err := os.WriteFile(filepath.Join(matchDir, ".DS_Store"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !targetMatchesSnapshot(matchDir, expected) {
		t.Fatalf("expected matching directory (with ignored .DS_Store) to match snapshot")
	}

	// Extra oversized file not in expected is rejected without reading/buffering.
	extraOversizedDir := makeMatchingDir(t)
	extraFile, err := os.Create(filepath.Join(extraOversizedDir, "huge-extra.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := extraFile.Truncate(64 << 20); err != nil {
		_ = extraFile.Close()
		t.Fatal(err)
	}
	_ = extraFile.Close()
	if targetMatchesSnapshot(extraOversizedDir, expected) {
		t.Errorf("expected extra oversized file to fail targetMatchesSnapshot")
	}

	// Expected file replaced by oversized sparse file is rejected by size check before reading.
	oversizedExpectedDir := makeMatchingDir(t)
	f, err := os.Create(filepath.Join(oversizedExpectedDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 << 20); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if targetMatchesSnapshot(oversizedExpectedDir, expected) {
		t.Errorf("expected oversized SKILL.md to fail targetMatchesSnapshot")
	}

	// Same-length 1-byte content difference returns false.
	diffContentDir := makeMatchingDir(t)
	if err := os.WriteFile(filepath.Join(diffContentDir, "SKILL.md"), []byte("# SkilL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if targetMatchesSnapshot(diffContentDir, expected) {
		t.Errorf("expected 1-byte content diff to fail targetMatchesSnapshot")
	}

	// Missing expected file returns false.
	missingFileDir := makeMatchingDir(t)
	if err := os.Remove(filepath.Join(missingFileDir, "sub", "details.txt")); err != nil {
		t.Fatal(err)
	}
	if targetMatchesSnapshot(missingFileDir, expected) {
		t.Errorf("expected missing expected file to fail targetMatchesSnapshot")
	}

	// Unexpected subdirectory returns false immediately.
	extraSubdir := makeMatchingDir(t)
	if err := os.MkdirAll(filepath.Join(extraSubdir, "unexpected_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if targetMatchesSnapshot(extraSubdir, expected) {
		t.Errorf("expected unexpected subdirectory to fail targetMatchesSnapshot")
	}

	// Symlink inside target directory returns false.
	if runtime.GOOS != "windows" {
		symDir := makeMatchingDir(t)
		outside := filepath.Join(t.TempDir(), "SKILL.md")
		if err := os.WriteFile(outside, expected["SKILL.md"], 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(symDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(symDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if targetMatchesSnapshot(symDir, expected) {
			t.Errorf("expected symlinked file inside target to fail targetMatchesSnapshot")
		}
	}
}

func TestPathIsRegularOrSymlinkPropagatesErrors(t *testing.T) {
	t.Parallel()

	// Invalid path (contains NUL byte) fails closed rather than returning (false, nil).
	if _, err := pathIsRegularOrSymlink("bad\x00path"); err == nil {
		t.Errorf("expected pathIsRegularOrSymlink to propagate error for NUL path")
	}

	// Non-existent path returns (false, nil).
	ok, err := pathIsRegularOrSymlink(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil || ok {
		t.Errorf("non-existent path = (%v, %v), want (false, nil)", ok, err)
	}

	// Symlink loop in ancestor propagates error fail-closed on POSIX.
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		loopA := filepath.Join(dir, "a")
		loopB := filepath.Join(dir, "b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		if _, err := pathIsRegularOrSymlink(filepath.Join(loopA, "CLAUDE.md")); err == nil {
			t.Errorf("expected pathIsRegularOrSymlink to propagate ELOOP error")
		}
	}
}
