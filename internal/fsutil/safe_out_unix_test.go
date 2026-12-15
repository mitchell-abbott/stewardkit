//go:build !windows

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteFileSafelyForRepoSymlinksLoopsFIFOAndLiteralBackslashUnix(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{repo, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Literal backslash in filename is preserved on POSIX both outside AND inside repo.
	litPath := filepath.Join(outside, `brief\name.md`)
	writtenLit, err := WriteFileSafelyForRepo(litPath, repo, []byte("literal backslash"))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(literal backslash external) failed: %v", err)
	}
	if filepath.Base(writtenLit) != `brief\name.md` {
		t.Fatalf("expected literal backslash basename externally, got %q", filepath.Base(writtenLit))
	}
	if got, err := os.ReadFile(litPath); err != nil || string(got) != "literal backslash" {
		t.Fatalf("expected literal external file %s, err=%v got=%q", litPath, err, string(got))
	}
	if _, statErr := os.Stat(filepath.Join(outside, "brief")); !os.IsNotExist(statErr) {
		t.Fatalf("expected <outside>/brief directory NOT to be created, statErr=%v", statErr)
	}

	inRepoLitPath := filepath.Join(repo, `brief\name.md`)
	writtenInRepoLit, err := WriteFileSafelyForRepo(inRepoLitPath, repo, []byte("in-repo literal backslash"))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(literal backslash in-repo) failed: %v", err)
	}
	if filepath.Base(writtenInRepoLit) != `brief\name.md` {
		t.Fatalf("expected literal backslash basename in-repo, got %q", filepath.Base(writtenInRepoLit))
	}
	if got, err := os.ReadFile(inRepoLitPath); err != nil || string(got) != "in-repo literal backslash" {
		t.Fatalf("expected literal file %s with content, err=%v got=%q", inRepoLitPath, err, string(got))
	}
	if _, statErr := os.Stat(filepath.Join(repo, "brief")); !os.IsNotExist(statErr) {
		t.Fatalf("expected <repo>/brief directory NOT to be created, statErr=%v", statErr)
	}

	// 1b. POSIX backslash-dotdot-repo-symlink payload must NOT traverse into repo/symdir -> victim!
	victimDir := filepath.Join(tmp, "victim")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inRepoVictimLink := filepath.Join(repo, "victimlink")
	if err := os.Symlink(victimDir, inRepoVictimLink); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	trickyOut := filepath.Join(workDir, `out\..\repo\victimlink\pwn.md`)
	writtenTricky, err := WriteFileSafelyForRepo(trickyOut, repo, []byte("literal-only"))
	if err != nil {
		t.Fatalf("WriteFileSafelyForRepo(tricky POSIX backslash) failed: %v", err)
	}
	if filepath.Base(writtenTricky) != `out\..\repo\victimlink\pwn.md` {
		t.Fatalf("expected literal basename in workDir, got %q", writtenTricky)
	}
	if _, statErr := os.Stat(filepath.Join(victimDir, "pwn.md")); !os.IsNotExist(statErr) {
		t.Fatalf("POSIX backslash path traversed into symlink victim dir! statErr=%v", statErr)
	}

	// 2. Symlink leaf target rejected.
	realFile := filepath.Join(outside, "real.md")
	if err := os.WriteFile(realFile, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLeaf := filepath.Join(outside, "sym-leaf.md")
	if err := os.Symlink(realFile, symLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileSafelyForRepo(symLeaf, repo, []byte("overwrite")); err == nil {
		t.Fatal("expected symlink leaf rejection")
	}

	// 3. Symlink directory inside repo rejected.
	inRepoSym := filepath.Join(repo, "symdir")
	if err := os.Symlink(outside, inRepoSym); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileSafelyForRepo(filepath.Join(inRepoSym, "escape.md"), repo, []byte("escape")); err == nil {
		t.Fatal("expected in-repo symlink traversal rejection")
	}

	// 4. Symlink loop rejected.
	loopA := filepath.Join(outside, "loop-a")
	loopB := filepath.Join(outside, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileSafelyForRepo(filepath.Join(loopA, "brief.md"), repo, []byte("loop")); err == nil {
		t.Fatal("expected symlink loop rejection")
	}

	// 5. Dangling intermediate symlink rejected.
	dangling := filepath.Join(outside, "dangling")
	if err := os.Symlink(filepath.Join(outside, "missing"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileSafelyForRepo(filepath.Join(dangling, "brief.md"), repo, []byte("dangling")); err == nil {
		t.Fatal("expected dangling symlink rejection")
	}

	// 6. FIFO (non-regular target) rejected without blocking.
	fifoPath := filepath.Join(outside, "pipe.md")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if _, err := WriteFileSafelyForRepo(fifoPath, repo, []byte("fifo")); err == nil {
		t.Fatal("expected FIFO rejection")
	}
}
