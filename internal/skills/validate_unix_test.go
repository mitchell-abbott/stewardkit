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

func TestValidateTailoredStoreBatchSymlinkRejectionUnix(t *testing.T) {
	outside := t.TempDir()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("symlinked_repo_dir_fails_closed", func(t *testing.T) {
		repo, home, _, _, _ := setupBatchValidationProjectRepo(t, "repo")
		if err := os.MkdirAll(filepath.Join(repo, ".stewardkit"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".stewardkit", "specialists")); err != nil {
			t.Fatal(err)
		}
		rep, err := ValidateTailoredStoreBatch(context.Background(), BatchValidationOptions{
			RepoRoot:          repo,
			Storage:           TailoredStorageRepo,
			HomeDir:           home,
			Env:               map[string]string{},
			StewardKitVersion: "1.2.1",
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("expected structured security failure, got error: %v", err)
		}
		if rep.OK || rep.FailedCount != 1 || !hasIssueCode(rep.Results[0].Errors, "store_security_violation") {
			t.Fatalf("expected store_security_violation on symlinked repo_dir, got %+v", rep)
		}
	})

	t.Run("symlinked_domain_dir_and_skill_file_in_repo_fail_closed", func(t *testing.T) {
		repo, home, _, pkt, _ := setupBatchValidationProjectRepo(t, "repo")
		specDir := filepath.Join(repo, ".stewardkit", "specialists")
		if err := os.MkdirAll(filepath.Join(specDir, "backend"), 0o755); err != nil {
			t.Fatal(err)
		}
		doc := makeRichDomainSkill("backend", "1.2.1", pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, now.Format(time.RFC3339))
		outsideSkill := filepath.Join(outside, "SKILL.md")
		if err := os.WriteFile(outsideSkill, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		// 1. Symlinked SKILL.md inside backend/
		if err := os.Symlink(outsideSkill, filepath.Join(specDir, "backend", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		// 2. Symlinked domain directory security-audit/
		outsideDom := filepath.Join(outside, "dom")
		if err := os.MkdirAll(outsideDom, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDom, filepath.Join(specDir, "security-audit")); err != nil {
			t.Fatal(err)
		}

		rep, err := ValidateTailoredStoreBatch(context.Background(), BatchValidationOptions{
			RepoRoot:          repo,
			Storage:           TailoredStorageRepo,
			HomeDir:           home,
			Env:               map[string]string{},
			StewardKitVersion: "1.2.1",
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("ValidateTailoredStoreBatch: %v", err)
		}
		if rep.OK || rep.CheckedCount != 2 || rep.FailedCount != 2 {
			t.Fatalf("expected 2 symlink failures, got %+v", rep)
		}
		for _, r := range rep.Results {
			if !hasIssueCode(r.Errors, "symlink_rejected") {
				t.Errorf("domain=%s: expected symlink_rejected, got %+v", r.Domain, r)
			}
		}
	})

	t.Run("symlinked_skill_file_in_cache_fails_closed", func(t *testing.T) {
		repo, home, cfg, pkt, _ := setupBatchValidationProjectRepo(t, "cache")
		cacheBase := t.TempDir()
		storeOpts := TailorStoreOptions{
			RepoRoot:         repo,
			Config:           cfg,
			CacheDirOverride: cacheBase,
			StorageOverride:  string(TailoredStorageCache),
			HomeDir:          home,
			Env:              map[string]string{},
		}
		cacheDir, _, err := ResolveTailoredStoreDir(storeOpts)
		if err != nil {
			t.Fatal(err)
		}
		domDir := filepath.Join(cacheDir, "backend")
		if err := os.MkdirAll(domDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outsideSkill := filepath.Join(outside, "cache_skill.md")
		doc := makeRichDomainSkill("backend", "1.2.1", pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, now.Format(time.RFC3339))
		if err := os.WriteFile(outsideSkill, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideSkill, filepath.Join(domDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}

		rep, err := ValidateTailoredStoreBatch(context.Background(), BatchValidationOptions{
			RepoRoot:          repo,
			Storage:           TailoredStorageCache,
			CacheDirOverride:  cacheBase,
			HomeDir:           home,
			Env:               map[string]string{},
			StewardKitVersion: "1.2.1",
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("ValidateTailoredStoreBatch(cache symlink): %v", err)
		}
		if rep.OK || rep.FailedCount != 1 || !hasIssueCode(rep.Results[0].Errors, "symlink_rejected") {
			t.Fatalf("expected symlink_rejected on cached SKILL.md symlink, got %+v", rep)
		}
	})
}
