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
}
