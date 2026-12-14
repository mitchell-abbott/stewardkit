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

func TestTailorContextAndStoreRejectRealFIFOWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	cacheBase := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. FIFO manifest in repo must be skipped cleanly without blocking.
	fifoManifest := filepath.Join(repo, "Makefile")
	if err := syscall.Mkfifo(fifoManifest, 0o600); err != nil {
		t.Fatalf("mkfifo manifest failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/fifo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pkt, err := InspectRepoContext(context.Background(), repo, makeGlobalConfig(30), TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext blocked or failed on FIFO: %v", err)
	}
	if len(pkt.Manifests) != 1 || pkt.Manifests[0].Path != "go.mod" {
		t.Fatalf("expected only go.mod manifest, got %+v", pkt.Manifests)
	}
	foundFIFOWarn := false
	for _, w := range pkt.Warnings {
		if strings.Contains(w, "Makefile") && strings.Contains(w, "regular") {
			foundFIFOWarn = true
			break
		}
	}
	if !foundFIFOWarn {
		t.Fatalf("expected non-regular warning for FIFO Makefile, got %v", pkt.Warnings)
	}

	// 2. FIFO SKILL.md in cache store must be marked invalid without blocking.
	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	opts := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeGlobalConfig(30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}
	storeDir, _, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		t.Fatal(err)
	}
	fifoSkillDir := filepath.Join(storeDir, "backend")
	if err := os.MkdirAll(fifoSkillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fifoSkill := filepath.Join(fifoSkillDir, "SKILL.md")
	if err := syscall.Mkfifo(fifoSkill, 0o600); err != nil {
		t.Fatalf("mkfifo SKILL.md failed: %v", err)
	}

	rec := InspectTailoredSkill(fifoSkill, "backend", pkt.Fingerprint, 30, TailoredStorageCache, opts.Now)
	if rec.Freshness != FreshnessInvalid {
		t.Fatalf("expected FIFO SKILL.md to be invalid, got %+v", rec)
	}

	listed, err := ListTailoredSkills(opts, pkt.Fingerprint)
	if err != nil {
		t.Fatalf("ListTailoredSkills failed on FIFO: %v", err)
	}
	if len(listed) != 1 || listed[0].Freshness != FreshnessInvalid {
		t.Fatalf("expected 1 invalid FIFO record from ListTailoredSkills, got %+v", listed)
	}
}
