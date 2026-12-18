//go:build !windows

package skills

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDiscoverSkillsSkipsRealFIFOWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sdir := filepath.Join(home, ".claude", "skills")

	writeSkillFixture(t, sdir, "healthy", "healthy", "Regular file skill", "")

	fifoDir := filepath.Join(sdir, "real-fifo")
	if err := os.MkdirAll(fifoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(fifoDir, "SKILL.md")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}

	inv, err := DiscoverSkills(context.Background(), DiscoverOptions{
		Harnesses: []string{"claude"},
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}
	if len(inv.Skills) != 1 || inv.Skills[0].Name != "healthy" {
		t.Fatalf("expected only healthy skill, got %+v", inv.Skills)
	}
	assertWarningContainsAll(t, inv.Warnings, "non-regular real-fifo", "real-fifo", "non-regular")
}
