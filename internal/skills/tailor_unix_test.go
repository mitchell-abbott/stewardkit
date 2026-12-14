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

	t.Run("posix_ignores_windows_drive_xdg_cache_home", func(t *testing.T) {
		got, err := resolveTailorCacheRootWithEnv("", func(k string) string {
			if k == "XDG_CACHE_HOME" {
				return "C:/cache"
			}
			return ""
		})
		if err != nil {
			t.Fatalf("resolveTailorCacheRootWithEnv failed: %v", err)
		}
		if strings.Contains(filepath.ToSlash(got), "C:/cache") {
			t.Fatalf("expected POSIX to ignore non-absolute Windows-drive XDG_CACHE_HOME, got %s", got)
		}
	})

	t.Run("malicious_backtick_csproj_filename_sanitized", func(t *testing.T) {
		mRepo := t.TempDir()
		malName := "Bad`Inject\x1b[31m.csproj"
		if err := os.WriteFile(filepath.Join(mRepo, malName), []byte(`<Project><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>`), 0o644); err != nil {
			t.Fatal(err)
		}
		mPkt, err := InspectRepoContext(context.Background(), mRepo, makeGlobalConfig(30), TailorContextOptions{StewardKitVersion: "1.1.0"})
		if err != nil {
			t.Fatalf("InspectRepoContext failed: %v", err)
		}
		if len(mPkt.Manifests) != 1 {
			t.Fatalf("expected 1 manifest, got %+v", mPkt.Manifests)
		}
		if strings.Contains(mPkt.Manifests[0].Path, "\x1b") {
			t.Fatalf("expected ANSI escape stripped from ManifestSummary.Path, got %q", mPkt.Manifests[0].Path)
		}
		rendered := mPkt.RenderCompactRepoContext()
		if !strings.Contains(rendered, "``Bad`Inject.csproj``") {
			t.Fatalf("expected backtick-safe code span for malicious .csproj filename, got:\n%s", rendered)
		}
	})

	t.Run("posix_literal_backslash_symlink_rejected", func(t *testing.T) {
		bsTmp := t.TempDir()
		realTarget := filepath.Join(bsTmp, "real-dir")
		if err := os.MkdirAll(realTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		// Literal trailing backslash in symlink name on POSIX (`link\`).
		bsLink := filepath.Join(bsTmp, `link\`)
		if err := os.Symlink(realTarget, bsLink); err != nil {
			t.Fatal(err)
		}
		for _, cand := range []string{
			bsLink,
			bsLink + "/",
			bsLink + "/.",
			bsLink + "/..",
		} {
			if got, err := ResolveTailorCacheRoot(cand); err == nil {
				t.Errorf("ResolveTailorCacheRoot(%q) = %q, want literal-backslash symlink rejection", cand, got)
			}
		}
	})
}
