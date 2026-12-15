//go:build !windows

package skills

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestValidateAndPromoteRejectSymlinkFIFOAndDotDotHopUnix(t *testing.T) {
	tmp := t.TempDir()
	fixedNow := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	validDoc := makeRichDomainSkill("backend", "1.1.0", strings.Repeat("a", 64), strings.Repeat("b", 64), fixedNow.Format(time.RFC3339))

	realFile := filepath.Join(tmp, "real-skill.md")
	if err := os.WriteFile(realFile, []byte(validDoc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Symlink leaf must be rejected by both ValidateTailoredSkillFile and PromoteTailoredSkill(SourcePath).
	symFile := filepath.Join(tmp, "link-skill.md")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateTailoredSkillFile(context.Background(), symFile, ValidateTailoredOptions{}); err == nil {
		t.Fatal("expected ValidateTailoredSkillFile to reject symlink target")
	}
	if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:      TailorStoreOptions{RepoRoot: tmp, Config: makeGlobalConfig(30)},
		SourcePath: symFile,
		Target:     "global",
		Harnesses:  []string{"claude"},
		HomeDir:    filepath.Join(tmp, "home"),
		Env:        map[string]string{},
	}); err == nil {
		t.Fatal("expected PromoteTailoredSkill(SourcePath) to reject symlink target")
	}

	// 2. FIFO (named pipe) must fail closed immediately without blocking.
	fifoPath := filepath.Join(tmp, "pipe-skill.md")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if _, err := ValidateTailoredSkillFile(context.Background(), fifoPath, ValidateTailoredOptions{}); err == nil {
		t.Fatal("expected ValidateTailoredSkillFile to reject FIFO without blocking")
	}

	// 3. Dot-dot traversal across a symlink must be rejected.
	subDir := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "link-sub")
	if err := os.Symlink(subDir, linkDir); err != nil {
		t.Fatal(err)
	}
	hopPath := linkDir + "/../real-skill.md"
	if _, err := ValidateTailoredSkillFile(context.Background(), hopPath, ValidateTailoredOptions{}); err == nil {
		t.Fatal("expected ValidateTailoredSkillFile to reject '..' traversal across symlink")
	}

	// 4. R2-1: POSIX literal backslash filenames (e.g. `sym\..\secret.md` and `sym\..`)
	// must NOT be split on '\' into symlink traversal.
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(outsideSecret, []byte(validDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	symToSub := filepath.Join(tmp, "sym")
	if err := os.Symlink(outside, symToSub); err != nil {
		t.Fatal(err)
	}
	// File literally named `sym\..\secret.md` does not exist in tmp -> must fail with not-exist,
	// NOT traverse into outside/secret.md!
	trickySkill := filepath.Join(tmp, `sym\..\secret.md`)
	if _, err := ValidateTailoredSkillFile(context.Background(), trickySkill, ValidateTailoredOptions{}); err == nil {
		t.Fatal("expected non-existent POSIX literal backslash path not to traverse through symlink")
	}
	// If a real regular file literally named `sym\..\secret.md` exists in tmp, it reads cleanly.
	if err := os.WriteFile(trickySkill, []byte(validDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	resLit, err := ValidateTailoredSkillFile(context.Background(), trickySkill, ValidateTailoredOptions{Domain: "backend"})
	if err != nil || !resLit.OK {
		t.Fatalf("expected literal POSIX backslash skill file to validate cleanly: err=%v res=%+v", err, resLit)
	}
	// validateDirPathNoSymlinkLeaf must treat `sym\..` as a literal name under tmp (not traversing sym).
	trickyDir := filepath.Join(tmp, `sym\..`)
	resolvedDir, err := validateDirPathNoSymlinkLeaf(trickyDir, "test dir")
	if err != nil {
		t.Fatalf("validateDirPathNoSymlinkLeaf(%q) unexpected error: %v", trickyDir, err)
	}
	if filepath.Base(resolvedDir) != `sym\..` {
		t.Fatalf("expected literal basename 'sym\\..', got %q", resolvedDir)
	}
}
