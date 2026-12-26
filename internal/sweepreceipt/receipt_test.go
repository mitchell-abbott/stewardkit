package sweepreceipt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", cmdArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func initTestRepo(t *testing.T, profile, orchMode string) (repo, home string, cfg *config.Config) {
	t.Helper()
	tmp := t.TempDir()
	repo = filepath.Join(tmp, "repo")
	home = filepath.Join(tmp, "home")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"v1\" }\n")
	writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n")
	writeTestFile(t, filepath.Join(repo, "docs", "nits", "style.md"), "# Style Nits\n")

	cmd := exec.Command("git", "init", "-b", "main", repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test User")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "initial")
	runGit(t, repo, "checkout", "-b", "feat/demo")

	var err error
	cfg, err = config.DefaultConfigForProfile(profile)
	if err != nil {
		t.Fatalf("DefaultConfigForProfile(%s): %v", profile, err)
	}
	cfg.Mode = config.ModeProject
	cfg.OrchestrationMode = orchMode
	cfg.Git.DefaultBranch = "main"
	return repo, home, cfg
}

func TestSweepReceiptHashExemptVsCodeChange(t *testing.T) {
	ctx := context.Background()

	t.Run("exempt_only_branch_is_zero_change_exit", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\n- Round 1\n")
		writeTestFile(t, filepath.Join(repo, "docs", "nits", "style.md"), "# Style Nits\n\n- Nit 1\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "exempt docs only")

		hash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", "HEAD", cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}
		if !zero {
			t.Fatalf("expected zeroChangeExit=true for exempt-only changes, got false (hash=%s)", hash)
		}
		if hash != emptySHA256Hex {
			t.Errorf("hash = %q, want canonical empty SHA-256 %q", hash, emptySHA256Hex)
		}

		res, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt: %v", err)
		}
		if !res.OK || !res.ZeroChangeExit {
			t.Errorf("expected OK=true ZeroChangeExit=true, got %+v", res)
		}
	})

	t.Run("exempt_commit_preserves_hash_and_receipt_while_code_edit_invalidates", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "standard", "auto")

		// Commit 1: non-exempt code change.
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"v2\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "code change v2")

		head1 := runGit(t, repo, "rev-parse", "HEAD")
		hash1, zero1, err := ComputeNonExemptTreeHash(ctx, repo, "main", head1, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash #1: %v", err)
		}
		if zero1 || !sha256HexRE.MatchString(hash1) {
			t.Fatalf("unexpected hash1=%q zero=%v", hash1, zero1)
		}

		required := ComputeRequiredReviewPasses(false, false, false, false, false, false, cfg.Profile)
		if _, err := RecordPendingReceipt(repo, "main", head1, hash1, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef:     "main",
			Pass:        PassCodeReview,
			AgentID:     "reviewer-1",
			LoadedSkill: "stewardkit-tailored-backend",
			Findings:    0,
			HomeDir:     home,
			Config:      cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef:     "main",
			Pass:        PassTriage,
			AgentID:     "triager-1",
			LoadedSkill: "steward-sweep",
			Findings:    0,
			HomeDir:     home,
			Config:      cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}

		// Commit 2: exempt-only updates to docs/findings.md and docs/nits/perf.md.
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\nClean sweep!\n")
		writeTestFile(t, filepath.Join(repo, "docs", "nits", "perf.md"), "# Perf Nits\n\n- Minor note\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "record findings and nits")

		head2 := runGit(t, repo, "rev-parse", "HEAD")
		if head2 == head1 {
			t.Fatal("expected HEAD to advance after exempt commit")
		}
		hash2, zero2, err := ComputeNonExemptTreeHash(ctx, repo, "main", head2, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash #2: %v", err)
		}
		if zero2 || hash2 != hash1 {
			t.Fatalf("exempt-only commit altered tree hash: hash1=%q hash2=%q zero=%v", hash1, hash2, zero2)
		}

		// Existing receipt STILL verifies cleanly after exempt commit.
		resExempt, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt after exempt commit: %v", err)
		}
		if !resExempt.OK {
			t.Fatalf("expected VerifyReceipt OK=true after exempt commit, got %+v", resExempt)
		}

		// Commit 3: 1-line code edit invalidates hash and receipt.
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"v3\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "1-line code edit")

		head3 := runGit(t, repo, "rev-parse", "HEAD")
		hash3, zero3, err := ComputeNonExemptTreeHash(ctx, repo, "main", head3, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash #3: %v", err)
		}
		if zero3 || hash3 == hash1 {
			t.Fatalf("1-line code edit must change tree hash: hash1=%q hash3=%q zero=%v", hash1, hash3, zero3)
		}

		resInvalid, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt after code edit: %v", err)
		}
		if resInvalid.OK {
			t.Fatalf("expected VerifyReceipt OK=false after post-sweep code edit, got %+v", resInvalid)
		}
		joined := strings.Join(resInvalid.Issues, "; ")
		if !strings.Contains(joined, "sweep-prep") || !strings.Contains(joined, "sweep-stamp") {
			t.Errorf("expected missing-receipt issue naming sweep-prep & sweep-stamp, got %q", joined)
		}
	})

	t.Run("posix_literal_backslash_not_falsely_exempted", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX literal backslash filenames are invalid on Windows")
		}
		repo, _, cfg := initTestRepo(t, "standard", "auto")
		writeTestFile(t, filepath.Join(repo, `docs\nits\sneaky.go`), "package sneaky\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "literal backslash file")

		hash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", "HEAD", cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}
		if zero || hash == emptySHA256Hex {
			t.Fatalf("POSIX literal backslash filename was falsely exempted (zero=%v hash=%q)", zero, hash)
		}
	})

	t.Run("chmod_mode_change_invalidates_hash_and_receipt", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "standard", "auto")
		writeTestFile(t, filepath.Join(repo, "scripts", "run.sh"), "#!/bin/sh\necho hi\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "add script")

		head1 := runGit(t, repo, "rev-parse", "HEAD")
		hash1, zero1, err := ComputeNonExemptTreeHash(ctx, repo, "main", head1, cfg)
		if err != nil || zero1 {
			t.Fatalf("ComputeNonExemptTreeHash before chmod: hash=%q zero=%v err=%v", hash1, zero1, err)
		}
		required := ComputeRequiredReviewPasses(false, false, false, false, false, false, cfg.Profile)
		if _, err := RecordPendingReceipt(repo, "main", head1, hash1, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "triage-1", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}
		resBefore, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !resBefore.OK {
			t.Fatalf("VerifyReceipt before chmod: res=%+v err=%v", resBefore, err)
		}

		// Mode-only change (100644 -> 100755) with identical blob OID must invalidate hash and receipt.
		runGit(t, repo, "update-index", "--chmod=+x", "scripts/run.sh")
		runGit(t, repo, "commit", "-m", "make script executable")

		head2 := runGit(t, repo, "rev-parse", "HEAD")
		hash2, zero2, err := ComputeNonExemptTreeHash(ctx, repo, "main", head2, cfg)
		if err != nil || zero2 {
			t.Fatalf("ComputeNonExemptTreeHash after chmod: hash=%q zero=%v err=%v", hash2, zero2, err)
		}
		if hash2 == hash1 {
			t.Fatalf("git chmod +x mode change did not invalidate non_exempt_tree_hash (hash=%q)", hash2)
		}
		resAfter, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt after chmod: %v", err)
		}
		if resAfter.OK {
			t.Fatalf("expected VerifyReceipt FAIL after chmod +x mode change, got %+v", resAfter)
		}
	})

	t.Run("nits_dir_not_exempt_when_omitted_from_exempt_review_files", func(t *testing.T) {
		repo, _, cfg := initTestRepo(t, "standard", "auto")
		cfg.Bar.ExemptReviewFiles = []string{"docs/findings.md"}
		cfg.Docs.NitsDir = "docs/nits"

		writeTestFile(t, filepath.Join(repo, "docs", "nits", "style.md"), "# Style Nits\n\n- Edited nit\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "edit nits without exempting nits_dir")

		hash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", "HEAD", cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}
		if zero || hash == emptySHA256Hex {
			t.Fatalf("expected docs/nits edit to be non-exempt when omitted from bar.exempt_review_files (zero=%v hash=%q)", zero, hash)
		}
	})

	t.Run("parseDiffRawZ_and_canonical_hash_format", func(t *testing.T) {
		sha1Zero := strings.Repeat("0", 40)
		sha1A := "1111111111111111111111111111111111111111"
		sha1B := "2222222222222222222222222222222222222222"
		sha256A := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha256B := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

		raw := strings.Join([]string{
			":000000 100644 " + sha1Zero + " " + sha1A + " A\x00dir/with space.go\x00",
			":100644 100755 " + sha1A + " " + sha1A + " M\x00scripts/run.sh\x00",
			":100644 000000 " + sha1A + " " + sha1Zero + " D\x00deleted/old.go\x00",
			":100644 120000 " + sha1A + " " + sha1B + " T\x00links/sym\x00",
			":160000 160000 " + sha256A + " " + sha256B + " M\x00vendor/submod\x00",
			":000000 100644 " + strings.Repeat("0", 64) + " " + sha256A + " A\x00weird/line\nbreak\\slash.txt\x00",
		}, "")

		got := parseDiffRawZ(raw)
		want := []diffRawEntry{
			{path: "dir/with space.go", status: "A", mode: "100644", oid: sha1A},
			{path: "scripts/run.sh", status: "M", mode: "100755", oid: sha1A},
			{path: "deleted/old.go", status: "D", mode: "", oid: ""},
			{path: "links/sym", status: "T", mode: "120000", oid: sha1B},
			{path: "vendor/submod", status: "M", mode: "160000", oid: sha256B},
			{path: "weird/line\nbreak\\slash.txt", status: "A", mode: "100644", oid: sha256A},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parseDiffRawZ mismatch:\n got=%+v\nwant=%+v", got, want)
		}

		// Verify live ComputeNonExemptTreeHash emits the exact canonical
		// `path\0status\0mode\0oid\n` digest for add + modify + delete.
		repo, _, cfg := initTestRepo(t, "standard", "auto")
		writeTestFile(t, filepath.Join(repo, "src", "added.go"), "package app\n\nvar Added = 1\n")
		if err := os.Remove(filepath.Join(repo, "src", "app.go")); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "-A")
		runGit(t, repo, "commit", "-m", "add and delete")

		addedOID := runGit(t, repo, "rev-parse", "HEAD:src/added.go")
		h := sha256.New()
		_, _ = h.Write([]byte("src/added.go\x00A\x00100644\x00" + addedOID + "\n"))
		_, _ = h.Write([]byte("src/app.go\x00D\x00\x00\n"))
		wantDigest := hex.EncodeToString(h.Sum(nil))

		gotDigest, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", "HEAD", cfg)
		if err != nil || zero {
			t.Fatalf("ComputeNonExemptTreeHash: digest=%q zero=%v err=%v", gotDigest, zero, err)
		}
		if gotDigest != wantDigest {
			t.Errorf("canonical tree hash mismatch:\n got=%s\nwant=%s", gotDigest, wantDigest)
		}
	})

	t.Run("monorepo_ignorecase_subpath_scopes_diff_and_exempts", func(t *testing.T) {
		tmp := t.TempDir()
		mono := filepath.Join(tmp, "mono")
		svcDir := filepath.Join(mono, "Packages", "ServiceA")
		otherDir := filepath.Join(mono, "Packages", "Other")
		writeTestFile(t, filepath.Join(svcDir, "app.go"), "package svca\n\nvar V = 1\n")
		writeTestFile(t, filepath.Join(svcDir, "docs", "findings.md"), "# Findings\n")
		writeTestFile(t, filepath.Join(otherDir, "other.go"), "package other\n\nvar O = 1\n")

		cmd := exec.Command("git", "init", "-b", "main", mono)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, string(out))
		}
		runGit(t, mono, "config", "user.email", "test@example.com")
		runGit(t, mono, "config", "user.name", "Test User")
		runGit(t, mono, "config", "core.ignorecase", "true")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "init mono")
		runGit(t, mono, "checkout", "-b", "feat/svc-a")

		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Mode = config.ModeProject
		cfg.Git.DefaultBranch = "main"

		// Change outside ServiceA only -> zeroChangeExit=true for ServiceA.
		writeTestFile(t, filepath.Join(otherDir, "other.go"), "package other\n\nvar O = 2\n")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "touch sibling package only")

		hOutside, zeroOutside, err := ComputeNonExemptTreeHash(ctx, svcDir, "main", "HEAD", cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash(outside): %v", err)
		}
		if !zeroOutside || hOutside != emptySHA256Hex {
			t.Fatalf("expected zeroChangeExit=true when only sibling package changed, got zero=%v hash=%q", zeroOutside, hOutside)
		}

		// Now change inside ServiceA -> non-zero hash scoped to ServiceA.
		writeTestFile(t, filepath.Join(svcDir, "app.go"), "package svca\n\nvar V = 2\n")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "touch service a")

		h1, zero1, err := ComputeNonExemptTreeHash(ctx, svcDir, "main", "HEAD", cfg)
		if err != nil || zero1 {
			t.Fatalf("ComputeNonExemptTreeHash(svcDir): hash=%q zero=%v err=%v", h1, zero1, err)
		}

		// Another sibling change + exempt doc inside ServiceA must NOT alter ServiceA hash.
		writeTestFile(t, filepath.Join(otherDir, "other.go"), "package other\n\nvar O = 3\n")
		writeTestFile(t, filepath.Join(svcDir, "docs", "findings.md"), "# Findings\n\nUpdated\n")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "sibling + exempt doc")

		h2, zero2, err := ComputeNonExemptTreeHash(ctx, svcDir, "main", "HEAD", cfg)
		if err != nil || zero2 {
			t.Fatalf("ComputeNonExemptTreeHash(svcDir #2): hash=%q zero=%v err=%v", h2, zero2, err)
		}
		if h2 != h1 {
			t.Errorf("sibling/exempt change altered monorepo subpath hash: h1=%q h2=%q", h1, h2)
		}
	})

	t.Run("unrelated_histories_fall_back_to_baseSHA", func(t *testing.T) {
		repo, _, cfg := initTestRepo(t, "standard", "auto")
		runGit(t, repo, "checkout", "--orphan", "feat/orphan")
		runGit(t, repo, "rm", "-rf", ".")
		writeTestFile(t, filepath.Join(repo, "src", "orphan.go"), "package orphan\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "orphan root commit")

		hash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", "HEAD", cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash(unrelated histories): %v", err)
		}
		if zero || !sha256HexRE.MatchString(hash) {
			t.Fatalf("expected valid non-zero hash via baseSHA fallback, got hash=%q zero=%v", hash, zero)
		}
	})

	t.Run("pre_canceled_context_returns_context_canceled", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "standard", "auto")
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, _, err := ComputeNonExemptTreeHash(canceledCtx, repo, "main", "HEAD", cfg); !errors.Is(err, context.Canceled) {
			t.Errorf("ComputeNonExemptTreeHash(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := StampPass(canceledCtx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", HomeDir: home, Config: cfg,
		}); !errors.Is(err, context.Canceled) {
			t.Errorf("StampPass(canceled) err = %v, want context.Canceled", err)
		}
		if _, err := VerifyReceipt(canceledCtx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg,
		}); !errors.Is(err, context.Canceled) {
			t.Errorf("VerifyReceipt(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("pre_resolved_git_matches_full_git_and_fails_closed_on_invalid_input", func(t *testing.T) {
		// 1. Standard repo parity (ComputeNonExemptTreeHashWithGit + VerifyReceipt).
		repo, home, cfg := initTestRepo(t, "standard", "auto")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"pre-resolved\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "code change for pre-resolved parity")

		top := runGit(t, repo, "rev-parse", "--show-toplevel")
		headSHA := runGit(t, repo, "rev-parse", "HEAD")
		baseSHA := runGit(t, repo, "rev-parse", "main")
		diffBase := runGit(t, repo, "merge-base", baseSHA, headSHA)

		fullHash, fullZero, err := ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil || fullZero {
			t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", fullHash, fullZero, err)
		}

		pre := &PreResolvedGit{
			GitToplevel:     top,
			RepoSubpath:     "",
			BaseRef:         "main",
			DiffBase:        diffBase,
			HeadSHA:         headSHA,
			CaseInsensitive: false,
		}
		preHash, preZero, err := ComputeNonExemptTreeHashWithGit(ctx, repo, pre, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHashWithGit: %v", err)
		}
		if preHash != fullHash || preZero != fullZero {
			t.Fatalf("pre-resolved hash mismatch: got (%q, %v), want (%q, %v)", preHash, preZero, fullHash, fullZero)
		}

		// Nil PreResolvedGit delegates cleanly to full-git resolution.
		nilPreHash, nilPreZero, err := ComputeNonExemptTreeHashWithGit(ctx, repo, nil, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHashWithGit(nil): %v", err)
		}
		if nilPreHash != fullHash || nilPreZero != fullZero {
			t.Fatalf("nil pre-resolved hash mismatch: got (%q, %v), want (%q, %v)", nilPreHash, nilPreZero, fullHash, fullZero)
		}

		// Record and stamp required passes, then compare full vs pre-resolved VerifyReceipt.
		required := ComputeRequiredReviewPasses(false, false, false, false, false, false, cfg.Profile)
		if _, err := RecordPendingReceipt(repo, "main", headSHA, fullHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-pre", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "triager-pre", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}

		fullVerify, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(full): %v", err)
		}
		preVerify, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg, PreResolvedGit: pre,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(pre): %v", err)
		}
		if !reflect.DeepEqual(preVerify, fullVerify) {
			t.Fatalf("VerifyReceipt mismatch:\n pre=%+v\nfull=%+v", preVerify, fullVerify)
		}

		// VerifyReceipt falls back to VerifyOptions.BaseRef when pre.BaseRef is empty.
		preEmptyBase := *pre
		preEmptyBase.BaseRef = ""
		preFallbackVerify, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg, PreResolvedGit: &preEmptyBase,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(pre empty BaseRef): %v", err)
		}
		if !reflect.DeepEqual(preFallbackVerify, fullVerify) {
			t.Fatalf("VerifyReceipt fallback mismatch:\n pre=%+v\nfull=%+v", preFallbackVerify, fullVerify)
		}

		// 2. Monorepo subdirectory parity (with core.ignorecase=true).
		monoTmp := t.TempDir()
		mono := filepath.Join(monoTmp, "mono")
		svcDir := filepath.Join(mono, "Packages", "ServiceA")
		otherDir := filepath.Join(mono, "Packages", "Other")
		writeTestFile(t, filepath.Join(svcDir, "app.go"), "package svca\n\nvar V = 1\n")
		writeTestFile(t, filepath.Join(svcDir, "docs", "findings.md"), "# Findings\n")
		writeTestFile(t, filepath.Join(otherDir, "other.go"), "package other\n\nvar O = 1\n")

		initCmd := exec.Command("git", "init", "-b", "main", mono)
		if out, initErr := initCmd.CombinedOutput(); initErr != nil {
			t.Fatalf("git init mono: %v\n%s", initErr, string(out))
		}
		runGit(t, mono, "config", "user.email", "test@example.com")
		runGit(t, mono, "config", "user.name", "Test User")
		runGit(t, mono, "config", "core.ignorecase", "true")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "init mono")
		runGit(t, mono, "checkout", "-b", "feat/svc")

		writeTestFile(t, filepath.Join(svcDir, "app.go"), "package svca\n\nvar V = 2\n")
		writeTestFile(t, filepath.Join(otherDir, "other.go"), "package other\n\nvar O = 2\n")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "update svca and other")

		monoTop := runGit(t, mono, "rev-parse", "--show-toplevel")
		monoHead := runGit(t, mono, "rev-parse", "HEAD")
		monoBase := runGit(t, mono, "rev-parse", "main")
		monoDiffBase := runGit(t, mono, "merge-base", monoBase, monoHead)

		monoFullHash, monoFullZero, err := ComputeNonExemptTreeHash(ctx, svcDir, "main", monoHead, cfg)
		if err != nil || monoFullZero {
			t.Fatalf("ComputeNonExemptTreeHash(mono): hash=%q zero=%v err=%v", monoFullHash, monoFullZero, err)
		}
		monoPre := &PreResolvedGit{
			GitToplevel:     monoTop,
			RepoSubpath:     "Packages/ServiceA",
			BaseRef:         "main",
			DiffBase:        monoDiffBase,
			HeadSHA:         monoHead,
			CaseInsensitive: true,
		}
		monoPreHash, monoPreZero, err := ComputeNonExemptTreeHashWithGit(ctx, svcDir, monoPre, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHashWithGit(mono): %v", err)
		}
		if monoPreHash != monoFullHash || monoPreZero != monoFullZero {
			t.Fatalf("mono pre-resolved hash mismatch: got (%q, %v), want (%q, %v)", monoPreHash, monoPreZero, monoFullHash, monoFullZero)
		}

		// 3. ModeExcluded fails closed without git I/O.
		exclCfg, _ := config.DefaultConfigForProfile("strict")
		exclCfg.Mode = config.ModeExcluded
		if _, _, err := ComputeNonExemptTreeHashWithGit(ctx, repo, pre, exclCfg); err == nil {
			t.Error("ComputeNonExemptTreeHashWithGit must fail closed in ModeExcluded")
		}
		exclVerify, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: exclCfg, PreResolvedGit: pre,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(ModeExcluded+pre) unexpected error: %v", err)
		}
		if !exclVerify.OK || exclVerify.Mode != config.ModeExcluded {
			t.Errorf("VerifyReceipt(ModeExcluded+pre) = %+v, want OK=true Mode=excluded", exclVerify)
		}

		// 4. Invalid PreResolvedGit fails closed with *ReceiptError.
		badCases := []struct {
			name string
			pre  *PreResolvedGit
		}{
			{
				name: "empty_git_toplevel",
				pre:  &PreResolvedGit{GitToplevel: "   ", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "nul_git_toplevel",
				pre:  &PreResolvedGit{GitToplevel: top + "\x00bad", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "option_like_base_ref",
				pre:  &PreResolvedGit{GitToplevel: top, BaseRef: "--upload-pack=evil", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "empty_base_ref",
				pre:  &PreResolvedGit{GitToplevel: top, BaseRef: "", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "invalid_diff_base_oid",
				pre:  &PreResolvedGit{GitToplevel: top, BaseRef: "main", DiffBase: "not-a-valid-oid", HeadSHA: headSHA},
			},
			{
				name: "invalid_head_sha_oid",
				pre:  &PreResolvedGit{GitToplevel: top, BaseRef: "main", DiffBase: diffBase, HeadSHA: "HEAD"},
			},
			{
				name: "traversal_subpath_prefix",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: "../escape", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "traversal_subpath_nested",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: "a/../b", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "traversal_subpath_backslash",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: `..\escape`, BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "absolute_subpath",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: "/etc/passwd", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "nul_subpath",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: "sub\x00dir", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
			{
				name: "drive_prefix_subpath",
				pre:  &PreResolvedGit{GitToplevel: top, RepoSubpath: "C:sub/dir", BaseRef: "main", DiffBase: diffBase, HeadSHA: headSHA},
			},
		}
		for _, bc := range badCases {
			_, _, err := ComputeNonExemptTreeHashWithGit(ctx, repo, bc.pre, cfg)
			var recErr *ReceiptError
			if !errors.As(err, &recErr) {
				t.Errorf("%s: ComputeNonExemptTreeHashWithGit err = %v, want *ReceiptError", bc.name, err)
			}
			_, vErr := VerifyReceipt(ctx, repo, VerifyOptions{
				BaseRef: "", HomeDir: home, Config: cfg, PreResolvedGit: bc.pre,
			})
			var vRecErr *ReceiptError
			if !errors.As(vErr, &vRecErr) {
				t.Errorf("%s: VerifyReceipt err = %v, want *ReceiptError", bc.name, vErr)
			}
		}
	})
}

func TestSweepReceiptVerifyEnforcesAllRequiredPassesIncludingRefactoring(t *testing.T) {
	ctx := context.Background()

	// Verify ComputeRequiredReviewPasses matrix first.
	if got := ComputeRequiredReviewPasses(true, true, true, true, true, true, "strict"); len(got) != 0 || got == nil {
		t.Errorf("zeroChangeExit should return non-nil empty slice, got %#v", got)
	}
	wantFull := []string{PassCodeReview, PassSecurityAudit, PassPerformanceAudit, PassRefactoring, PassVerifier, PassReleaseManager, PassTriage}
	if got := ComputeRequiredReviewPasses(false, true, true, true, true, true, "strict"); !slices.Equal(got, wantFull) {
		t.Errorf("strict full passes = %v, want %v", got, wantFull)
	}
	wantLight := []string{PassCodeReview, PassSecurityAudit}
	if got := ComputeRequiredReviewPasses(false, true, false, false, false, false, "light"); !slices.Equal(got, wantLight) {
		t.Errorf("light passes = %v, want %v", got, wantLight)
	}

	repo, home, cfg := initTestRepo(t, "strict", "subagents")
	writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"changed\" }\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "feature code")

	head := runGit(t, repo, "rev-parse", "HEAD")
	treeHash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
	if err != nil || zero {
		t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zero, err)
	}

	required := ComputeRequiredReviewPasses(false, true, true, true, false, false, cfg.Profile)
	if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}

	// Reject invalid pass and invalid severity_tally in StampPass.
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: "bogus-pass", HomeDir: home, Config: cfg,
	}); err == nil {
		t.Error("expected error for unknown pass")
	}
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassSecurityAudit, SeverityTally: "0/0/bad/0", HomeDir: home, Config: cfg,
	}); err == nil {
		t.Error("expected error for malformed severity_tally")
	}

	// Stamp code-review, performance-audit, triage; omit security-audit and refactoring.
	stamp := func(pass, agent string, findings int, tally string) *StampResult {
		t.Helper()
		res, serr := StampPass(ctx, repo, StampOptions{
			BaseRef:       "main",
			Pass:          pass,
			AgentID:       agent,
			LoadedSkill:   "skill-" + pass,
			ModelTier:     config.ModelTierFlagship,
			Effort:        config.EffortHigh,
			Findings:      findings,
			SeverityTally: tally,
			HomeDir:       home,
			Config:        cfg,
		})
		if serr != nil {
			t.Fatalf("StampPass(%s): %v", pass, serr)
		}
		return res
	}

	stamp(PassCodeReview, "agent-cr", 0, "")
	stamp(PassPerformanceAudit, "agent-perf", 0, "0/0/0/0")
	stamp(PassTriage, "agent-triage", 0, "")

	// Missing security-audit and refactoring -> FAIL closed.
	resMissing, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil {
		t.Fatalf("VerifyReceipt(missing): %v", err)
	}
	if resMissing.OK {
		t.Fatalf("expected VerifyReceipt FAIL when security-audit and refactoring missing, got %+v", resMissing)
	}
	if !slices.Contains(resMissing.MissingPasses, PassSecurityAudit) || !slices.Contains(resMissing.MissingPasses, PassRefactoring) {
		t.Errorf("expected MissingPasses to include security-audit and refactoring, got %v", resMissing.MissingPasses)
	}

	// Stamp security-audit with non-zero severity tally 0/0/1/0 (even with Findings=0) -> FAIL closed.
	stamp(PassSecurityAudit, "agent-sec", 0, "0/0/1/0")
	resBadTally, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil {
		t.Fatalf("VerifyReceipt(bad tally): %v", err)
	}
	if resBadTally.OK || !slices.Contains(resBadTally.FailedPasses, PassSecurityAudit) || !slices.Contains(resBadTally.MissingPasses, PassRefactoring) {
		t.Errorf("expected security-audit in FailedPasses and refactoring in MissingPasses, got %+v", resBadTally)
	}

	// Fix security-audit tally to 0/0/0/0, but stamp refactoring with Findings=2 -> FAIL closed.
	stamp(PassSecurityAudit, "agent-sec", 0, "0/0/0/0")
	stamp(PassRefactoring, "agent-ref", 2, "")
	resRefFindings, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil {
		t.Fatalf("VerifyReceipt(ref findings): %v", err)
	}
	if resRefFindings.OK || !slices.Contains(resRefFindings.FailedPasses, PassRefactoring) {
		t.Errorf("expected refactoring in FailedPasses for findings=2, got %+v", resRefFindings)
	}

	// Re-stamp refactoring clean (Findings=0) and verify re-calling RecordPendingReceipt preserves stamps!
	stampRes := stamp(PassRefactoring, "agent-ref", 0, "")
	if len(stampRes.MissingPasses) != 0 || len(stampRes.CompletedPasses) != 5 {
		t.Errorf("expected 5 completed and 0 missing after final stamp, got completed=%v missing=%v", stampRes.CompletedPasses, stampRes.MissingPasses)
	}

	if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
		t.Fatalf("RecordPendingReceipt (preserve stamps): %v", err)
	}

	resPass, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil {
		t.Fatalf("VerifyReceipt(all clean): %v", err)
	}
	if !resPass.OK || len(resPass.MissingPasses) != 0 || len(resPass.FailedPasses) != 0 || len(resPass.Issues) != 0 {
		t.Fatalf("expected all-clean PASS, got %+v", resPass)
	}
	if !slices.Equal(resPass.CompletedPasses, required) {
		t.Errorf("CompletedPasses = %v, want %v", resPass.CompletedPasses, required)
	}

	// Pre-commit fix-verify creates minimal pending receipt when no receipt exists yet.
	repoPre, homePre, cfgPre := initTestRepo(t, "strict", "subagents")
	writeTestFile(t, filepath.Join(repoPre, "src", "app.go"), "package app\n\nfunc Hello() string { return \"pre\" }\n")
	runGit(t, repoPre, "add", ".")
	runGit(t, repoPre, "commit", "-m", "precommit change")

	preSibs := 1
	preRes, err := StampPass(ctx, repoPre, StampOptions{
		BaseRef:         "main",
		Pass:            PassFixVerify,
		AgentID:         "agent-fix-verify",
		LoadedSkill:     "skill-triage",
		ModelTier:       config.ModelTierFlagship,
		Effort:          config.EffortHigh,
		Findings:        0,
		PreCommit:       true,
		SiblingsChecked: &preSibs,
		HomeDir:         homePre,
		Config:          cfgPre,
	})
	if err != nil {
		t.Fatalf("StampPass(--pre-commit fix-verify): %v", err)
	}
	if !preRes.OK || !slices.Contains(preRes.CompletedPasses, PassFixVerify) {
		t.Errorf("unexpected pre-commit fix-verify result: %+v", preRes)
	}
}

func TestSweepReceiptVerifyEnforcesHardBan3DistinctTriager(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name            string
		profile         string
		orchMode        string
		codeReviewAgent string
		refactorAgent   string
		triageAgent     string
		skipTriageStamp bool
		wantOK          bool
		wantFailedPass  string
	}{
		{
			name:            "subagents_same_agent_fails",
			profile:         "strict",
			orchMode:        "subagents",
			codeReviewAgent: "agent-cr-other",
			refactorAgent:   "agent-shared",
			triageAgent:     "agent-shared",
			wantOK:          false,
			wantFailedPass:  PassTriage,
		},
		{
			name:            "auto_same_agent_fails",
			profile:         "standard",
			orchMode:        "auto",
			codeReviewAgent: "agent-cr-other",
			refactorAgent:   "agent-shared",
			triageAgent:     "agent-shared",
			wantOK:          false,
			wantFailedPass:  PassTriage,
		},
		{
			name:            "subagents_empty_triager_agent_fails",
			profile:         "strict",
			orchMode:        "subagents",
			codeReviewAgent: "agent-cr-other",
			refactorAgent:   "agent-rev",
			triageAgent:     "",
			wantOK:          false,
			wantFailedPass:  PassTriage,
		},
		{
			name:            "subagents_empty_refactoring_reviewer_agent_fails",
			profile:         "strict",
			orchMode:        "subagents",
			codeReviewAgent: "agent-cr",
			refactorAgent:   "",
			triageAgent:     "agent-triager",
			wantOK:          false,
			wantFailedPass:  PassRefactoring,
		},
		{
			name:            "auto_whitespace_code_review_agent_fails",
			profile:         "standard",
			orchMode:        "auto",
			codeReviewAgent: "  \t ",
			refactorAgent:   "agent-ref",
			triageAgent:     "agent-triager",
			wantOK:          false,
			wantFailedPass:  PassCodeReview,
		},
		{
			name:            "subagents_empty_code_review_agent_fails_without_triage_stamp",
			profile:         "strict",
			orchMode:        "subagents",
			codeReviewAgent: "",
			refactorAgent:   "agent-ref",
			skipTriageStamp: true,
			wantOK:          false,
			wantFailedPass:  PassCodeReview,
		},
		{
			name:            "subagents_distinct_triager_passes",
			profile:         "strict",
			orchMode:        "subagents",
			codeReviewAgent: "agent-cr-other",
			refactorAgent:   "agent-rev",
			triageAgent:     "agent-triager",
			wantOK:          true,
		},
		{
			name:            "single_agent_same_agent_passes",
			profile:         "strict",
			orchMode:        "single-agent",
			codeReviewAgent: "solo-agent",
			refactorAgent:   "solo-agent",
			triageAgent:     "solo-agent",
			wantOK:          true,
		},
		{
			name:            "single_agent_empty_reviewer_agent_passes",
			profile:         "strict",
			orchMode:        "single-agent",
			codeReviewAgent: "",
			refactorAgent:   "   ",
			triageAgent:     "",
			wantOK:          true,
		},
		{
			name:            "light_profile_skips_hard_ban_3",
			profile:         "light",
			orchMode:        "subagents",
			codeReviewAgent: "agent-shared",
			refactorAgent:   "agent-shared",
			triageAgent:     "agent-shared",
			wantOK:          true,
		},
		{
			name:            "light_profile_empty_reviewer_agent_passes",
			profile:         "light",
			orchMode:        "subagents",
			codeReviewAgent: "",
			refactorAgent:   "   ",
			triageAgent:     "",
			wantOK:          true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo, home, cfg := initTestRepo(t, tc.profile, tc.orchMode)
			writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \""+tc.name+"\" }\n")
			runGit(t, repo, "add", ".")
			runGit(t, repo, "commit", "-m", "code edit")

			head := runGit(t, repo, "rev-parse", "HEAD")
			treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
			if err != nil {
				t.Fatalf("ComputeNonExemptTreeHash: %v", err)
			}
			required := ComputeRequiredReviewPasses(false, false, false, true, false, false, cfg.Profile)
			if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}

			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: tc.codeReviewAgent, LoadedSkill: "skill-cr", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, HomeDir: home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review): %v", err)
			}
			// Put tc.refactorAgent on refactoring pass to prove Hard Ban #3 checks ALL reviewer passes!
			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassRefactoring, AgentID: tc.refactorAgent, LoadedSkill: "skill-ref", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, HomeDir: home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(refactoring): %v", err)
			}
			if slices.Contains(required, PassTriage) && !tc.skipTriageStamp {
				if _, err := StampPass(ctx, repo, StampOptions{
					BaseRef: "main", Pass: PassTriage, AgentID: tc.triageAgent, LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, HomeDir: home, Config: cfg,
				}); err != nil {
					t.Fatalf("StampPass(triage): %v", err)
				}
			}

			res, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
			if err != nil {
				t.Fatalf("VerifyReceipt: %v", err)
			}
			if res.OK != tc.wantOK {
				t.Fatalf("VerifyReceipt.OK = %v, want %v (result=%+v)", res.OK, tc.wantOK, res)
			}
			if tc.wantFailedPass != "" {
				if !slices.Contains(res.FailedPasses, tc.wantFailedPass) {
					t.Errorf("expected %s in FailedPasses, got %+v", tc.wantFailedPass, res)
				}
				if !strings.Contains(strings.Join(res.Issues, "; "), "Hard Ban #3") {
					t.Errorf("expected Hard Ban #3 issue in %+v", res.Issues)
				}
			}
		})
	}

	t.Run("non_light_profile_missing_triage_in_required_passes_fails_closed", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"no-triage\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "code edit")

		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}
		if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "agent-cr", LoadedSkill: "skill-cr", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}

		res, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt: %v", err)
		}
		if res.OK {
			t.Fatalf("expected VerifyReceipt FAIL when non-light strict receipt omits triage from RequiredReviewPasses, got %+v", res)
		}
		if !strings.Contains(strings.Join(res.Issues, "; "), "triage") {
			t.Errorf("expected triage issue in %+v", res.Issues)
		}
	})
}

func TestSweepReceiptModeExcludedAndJSONHardening(t *testing.T) {
	ctx := context.Background()

	t.Run("mode_excluded_fails_closed_without_disk_or_git_io", func(t *testing.T) {
		nonExistent := filepath.Join(t.TempDir(), "does-not-exist-excluded")
		home := t.TempDir()
		exclCfg, _ := config.DefaultConfigForProfile("strict")
		exclCfg.Mode = config.ModeExcluded

		if _, _, err := ComputeNonExemptTreeHash(ctx, nonExistent, "main", "HEAD", exclCfg); err == nil {
			t.Error("ComputeNonExemptTreeHash must fail closed in ModeExcluded")
		}
		if _, err := RecordPendingReceipt(nonExistent, "main", "deadbeef", emptySHA256Hex, false, []string{PassCodeReview}, exclCfg, config.ResolveOptions{HomeDir: home}); err == nil {
			t.Error("RecordPendingReceipt must fail closed in ModeExcluded")
		}
		if _, err := StampPass(ctx, nonExistent, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, HomeDir: home, Config: exclCfg,
		}); err == nil {
			t.Error("StampPass must fail closed in ModeExcluded")
		}

		res, err := VerifyReceipt(ctx, nonExistent, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  exclCfg,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt(ModeExcluded) unexpected error: %v", err)
		}
		if !res.OK || res.Mode != config.ModeExcluded {
			t.Fatalf("expected OK=true Mode=excluded, got %+v", res)
		}
	})

	t.Run("json_non_nil_arrays_no_html_escape_and_non_mutating_secret_redaction", func(t *testing.T) {
		const htmlPayload = "<script>&>"
		const secretToken = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		if strings.Contains(prescreens.RedactSecretsInText(secretToken), secretToken) {
			t.Fatal("test setup bug: secretToken must be redacted")
		}

		// Nil-pointer RedactedCopy safety.
		var nilStamp *PassStamp
		_ = nilStamp.RedactedCopy()
		var nilReceipt *SweepReceipt
		if rc := nilReceipt.RedactedCopy(); rc.RequiredReviewPasses == nil || rc.Stamps == nil {
			t.Error("nil SweepReceipt.RedactedCopy must return non-nil slices")
		}
		var nilStampOpts *StampOptions
		_ = nilStampOpts.RedactedCopy()
		var nilStampRes *StampResult
		if sr := nilStampRes.RedactedCopy(); sr.RequiredReviewPasses == nil || sr.CompletedPasses == nil || sr.MissingPasses == nil {
			t.Error("nil StampResult.RedactedCopy must return non-nil slices")
		}
		var nilVerifyOpts *VerifyOptions
		_ = nilVerifyOpts.RedactedCopy()
		var nilVerifyRes *VerifyResult
		if vr := nilVerifyRes.RedactedCopy(); vr.RequiredReviewPasses == nil || vr.CompletedPasses == nil || vr.MissingPasses == nil || vr.FailedPasses == nil || vr.Issues == nil {
			t.Error("nil VerifyResult.RedactedCopy must return non-nil slices")
		}

		// Non-mutating verification on SweepReceipt with secret in every field.
		orig := SweepReceipt{
			SchemaVersion:        1,
			RepoID:               "repo-" + secretToken,
			BaseRef:              "main-" + secretToken,
			HeadSHA:              "sha-" + secretToken,
			NonExemptTreeHash:    "hash-" + secretToken,
			Profile:              "strict-" + secretToken,
			OrchestrationMode:    "subagents-" + secretToken,
			RequiredReviewPasses: []string{"code-review-" + secretToken},
			Stamps: []PassStamp{
				{
					Pass:          "code-review-" + secretToken,
					AgentID:       "agent-" + secretToken,
					LoadedSkill:   "skill-" + secretToken,
					SeverityTally: "0/0/0/0-" + secretToken,
					StampedAt:     "2026-01-01T00:00:00Z-" + secretToken,
				},
			},
			UpdatedAt: "2026-01-01T00:00:00Z-" + secretToken,
		}
		redacted := orig.RedactedCopy()
		if !strings.Contains(orig.RepoID, secretToken) || !strings.Contains(orig.Stamps[0].AgentID, secretToken) || !strings.Contains(orig.RequiredReviewPasses[0], secretToken) {
			t.Fatal("RedactedCopy mutated caller's SweepReceipt")
		}
		if strings.Contains(redacted.RepoID, secretToken) || strings.Contains(redacted.Stamps[0].AgentID, secretToken) || strings.Contains(redacted.RequiredReviewPasses[0], secretToken) {
			t.Fatal("RedactedCopy leaked secret token")
		}

		// Blanket reflection checks across all 6 exported structs.
		structs := []any{
			PassStamp{},
			SweepReceipt{},
			StampOptions{},
			StampResult{},
			VerifyOptions{},
			VerifyResult{},
		}
		var populateAll func(v reflect.Value, payload string)
		populateAll = func(v reflect.Value, payload string) {
			switch v.Kind() {
			case reflect.String:
				v.SetString(payload)
			case reflect.Struct:
				tpe := v.Type()
				for i := 0; i < v.NumField(); i++ {
					sf := tpe.Field(i)
					if !sf.IsExported() || sf.Tag.Get("json") == "-" {
						continue
					}
					populateAll(v.Field(i), payload)
				}
			case reflect.Slice:
				s := reflect.MakeSlice(v.Type(), 1, 1)
				populateAll(s.Index(0), payload)
				v.Set(s)
			}
		}

		for _, zeroVal := range structs {
			tpe := reflect.TypeOf(zeroVal)

			// 1. Zero-value JSON must emit [] (never null) for non-pointer slices.
			rawZero, err := json.Marshal(zeroVal)
			if err != nil {
				t.Fatalf("%s: json.Marshal(zero): %v", tpe.Name(), err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(rawZero, &decoded); err != nil {
				t.Fatalf("%s: json.Unmarshal(zero): %v", tpe.Name(), err)
			}
			for i := 0; i < tpe.NumField(); i++ {
				sf := tpe.Field(i)
				if !sf.IsExported() || sf.Type.Kind() != reflect.Slice {
					continue
				}
				tag := sf.Tag.Get("json")
				if tag == "-" || strings.Contains(tag, "omitempty") {
					continue
				}
				jsonKey := strings.Split(tag, ",")[0]
				if val, exists := decoded[jsonKey]; exists && val == nil {
					t.Errorf("%s: zero-value JSON emitted null for slice %q: %s", tpe.Name(), jsonKey, string(rawZero))
				}
			}

			// 2. HTML payload must not be HTML-escaped.
			htmlPtr := reflect.New(tpe)
			populateAll(htmlPtr.Elem(), htmlPayload)
			mHTML, ok := htmlPtr.Elem().Interface().(json.Marshaler)
			if !ok {
				t.Fatalf("%s must implement json.Marshaler", tpe.Name())
			}
			rawHTML, err := mHTML.MarshalJSON()
			if err != nil {
				t.Fatalf("%s: MarshalJSON(html): %v", tpe.Name(), err)
			}
			for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
				if strings.Contains(string(rawHTML), esc) {
					t.Errorf("%s: HTML-escaped %s in %s", tpe.Name(), esc, string(rawHTML))
				}
			}

			// 3. Secret token must never appear raw and must be redacted.
			secPtr := reflect.New(tpe)
			populateAll(secPtr.Elem(), secretToken)
			mSec := secPtr.Elem().Interface().(json.Marshaler)
			rawSec, err := mSec.MarshalJSON()
			if err != nil {
				t.Fatalf("%s: MarshalJSON(secret): %v", tpe.Name(), err)
			}
			secStr := string(rawSec)
			if strings.Contains(secStr, secretToken) {
				t.Errorf("%s: leaked raw secret token: %s", tpe.Name(), secStr)
			}
			if !strings.Contains(secStr, "REDACTED") {
				t.Errorf("%s: expected REDACTED marker in %s", tpe.Name(), secStr)
			}
		}

		// I7C-3: CoordinatorAckPending.Format persists normalized and redacts secrets.
		repoAck, homeAck, _ := initTestRepo(t, "strict", "subagents")
		ackOpts := config.ResolveOptions{HomeDir: homeAck}
		now := time.Now().UTC()
		if err := WriteCoordinatorAckPending(repoAck, config.ModeProject, CoordinatorAckPending{
			Format:    "  AntiGravity  ",
			Event:     "SessionStart",
			Phase:     "routine",
			Tier:      "standard",
			Effort:    "medium",
			Reason:    "turn 0",
			CreatedAt: now.Format(time.RFC3339),
		}, ackOpts); err != nil {
			t.Fatalf("WriteCoordinatorAckPending: %v", err)
		}
		gotAck, active, err := ReadCoordinatorAckPending(repoAck, config.ModeProject, now.Add(time.Second), ackOpts)
		if err != nil || !active || gotAck == nil || gotAck.Format != "antigravity" {
			t.Fatalf("ReadCoordinatorAckPending = (%+v, %v, %v), want format=antigravity", gotAck, active, err)
		}
		redAck := (&CoordinatorAckPending{Format: "fmt-" + secretToken}).RedactedCopy()
		if strings.Contains(redAck.Format, secretToken) || !strings.Contains(redAck.Format, "REDACTED") {
			t.Errorf("CoordinatorAckPending.RedactedCopy failed to redact Format: %q", redAck.Format)
		}
	})

	t.Run("symlink_oversize_and_home_isolation_hardening", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"sec\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "sec test")

		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}

		// Custom --home ignores ambient XDG_STATE_HOME pointing outside --home.
		outsideState := filepath.Join(t.TempDir(), "ambient-outside-state")
		t.Setenv("XDG_STATE_HOME", outsideState)
		storeDir, err := ResolveReceiptStoreDir(repo, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir: %v", err)
		}
		if strings.HasPrefix(storeDir, outsideState) {
			t.Errorf("ResolveReceiptStoreDir escaped --home into ambient XDG_STATE_HOME: %s", storeDir)
		}

		receiptPath, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview}, cfg, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}

		// Oversize receipt (> 256 KiB) fails closed with ErrFileTooLarge.
		oversize := strings.Repeat(" ", int(maxReceiptBytes)+64)
		if err := os.WriteFile(receiptPath, []byte(oversize), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); !errors.Is(err, fsutil.ErrFileTooLarge) {
			t.Errorf("expected ErrFileTooLarge for >256 KiB receipt, got %v", err)
		}

		// Symlinked receipt fails closed with ErrSymlinkOrJunction (POSIX).
		if runtime.GOOS != "windows" {
			target := filepath.Join(t.TempDir(), "real.json")
			writeTestFile(t, target, "{}")
			_ = os.Remove(receiptPath)
			if err := os.Symlink(target, receiptPath); err != nil {
				t.Fatalf("os.Symlink: %v", err)
			}
			if _, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("expected ErrSymlinkOrJunction for symlinked receipt, got %v", err)
			}
		}
	})

	t.Run("store_symlink_and_dotdot_traversal_defenses", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink tests require Unix symlinks")
		}
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"store-sec\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "store sec test")

		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}

		// 1. real/link/.. in XDG_STATE_HOME rejected on BOTH write and read.
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real")
		outsideTarget := filepath.Join(tmp, "outside", "nested")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(realDir, "link")
		if err := os.Symlink(outsideTarget, linkDir); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		dotDotState := linkDir + string(os.PathSeparator) + ".."
		dotDotEnv := map[string]string{"XDG_STATE_HOME": dotDotState}

		if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview}, cfg, config.ResolveOptions{
			HomeDir: home,
			Env:     dotDotEnv,
		}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Errorf("RecordPendingReceipt(real/link/..) err = %v, want ErrSymlinkOrJunction", err)
		}
		if _, err := VerifyReceipt(ctx, repo, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  cfg,
			Env:     dotDotEnv,
		}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Errorf("VerifyReceipt(real/link/..) err = %v, want ErrSymlinkOrJunction", err)
		}

		// 2. Symlinked intermediate store segments (stewardkit, repos, <repoID>, sweeps)
		//    rejected on BOTH write and read.
		loc, err := resolveStoreLocation(repo, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("resolveStoreLocation: %v", err)
		}
		segments := []string{"stewardkit", "repos", loc.repoID, "sweeps"}
		for idx, segName := range segments {
			t.Run("symlink_segment_"+segName, func(t *testing.T) {
				segBase := filepath.Join(t.TempDir(), "state")
				decoyTarget := filepath.Join(t.TempDir(), "decoy")
				if err := os.MkdirAll(decoyTarget, 0o700); err != nil {
					t.Fatal(err)
				}
				parentDir := segBase
				for i := 0; i < idx; i++ {
					parentDir = filepath.Join(parentDir, segments[i])
				}
				if err := os.MkdirAll(parentDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(decoyTarget, filepath.Join(parentDir, segName)); err != nil {
					t.Fatalf("os.Symlink(%s): %v", segName, err)
				}
				segEnv := map[string]string{"XDG_STATE_HOME": segBase}

				if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview}, cfg, config.ResolveOptions{
					HomeDir: home,
					Env:     segEnv,
				}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
					t.Errorf("RecordPendingReceipt(symlink %s) err = %v, want ErrSymlinkOrJunction", segName, err)
				}
				if _, err := VerifyReceipt(ctx, repo, VerifyOptions{
					BaseRef: "main",
					HomeDir: home,
					Config:  cfg,
					Env:     segEnv,
				}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
					t.Errorf("VerifyReceipt(symlink %s) err = %v, want ErrSymlinkOrJunction", segName, err)
				}
			})
		}
	})

	t.Run("global_mode_subdir_alignment_and_isolation_invariants", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		gRepo := filepath.Join(tmp, "global_repo")
		subDir := filepath.Join(gRepo, "pkg", "sub")
		exclSub := filepath.Join(gRepo, "excluded_sub")
		nonGitDir := filepath.Join(tmp, "non_git_global")
		for _, d := range []string{home, subDir, exclSub, nonGitDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		// Configure user config excluding <gRepo>/excluded_sub while leaving <gRepo> and <gRepo>/pkg/sub in Global Mode.
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		exclResolved, err := fsutil.ResolveDirStrictCycles(exclSub)
		if err != nil {
			t.Fatalf("ResolveDirStrictCycles(exclSub): %v", err)
		}
		ucBody := "[stewardkit]\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n\n[stewardkit.projectless]\nexclude_paths = [" +
			jsonStringLiteral(t, exclResolved) + "]\n"
		writeTestFile(t, ucPath, ucBody)

		// Initialize Global Mode git repo (no .stewardkit.toml) with changes at BOTH root and pkg/sub.
		writeTestFile(t, filepath.Join(gRepo, "root.go"), "package root\n\nfunc Root() int { return 1 }\n")
		writeTestFile(t, filepath.Join(subDir, "a.go"), "package sub\n\nfunc A() int { return 1 }\n")
		cmd := exec.Command("git", "init", "-b", "main", gRepo)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, string(out))
		}
		runGit(t, gRepo, "config", "user.email", "test@example.com")
		runGit(t, gRepo, "config", "user.name", "Test User")
		runGit(t, gRepo, "add", ".")
		runGit(t, gRepo, "commit", "-m", "init global repo")
		runGit(t, gRepo, "checkout", "-b", "feat/global-sub")

		writeTestFile(t, filepath.Join(gRepo, "root.go"), "package root\n\nfunc Root() int { return 2 }\n")
		writeTestFile(t, filepath.Join(subDir, "a.go"), "package sub\n\nfunc A() int { return 2 }\n")
		runGit(t, gRepo, "add", ".")
		runGit(t, gRepo, "commit", "-m", "edit root and sub")

		headSHA := runGit(t, gRepo, "rev-parse", "HEAD")
		baseSHA := runGit(t, gRepo, "rev-parse", "main")
		gTop, err := fsutil.ResolveDirStrictCycles(gRepo)
		if err != nil {
			t.Fatalf("ResolveDirStrictCycles(gRepo): %v", err)
		}

		globalCfg, err := config.Load(ctx, subDir, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load(subDir): %v", err)
		}
		if globalCfg.Mode != config.ModeGlobal {
			t.Fatalf("expected Global Mode for subDir, got %q", globalCfg.Mode)
		}

		// 1. Live and pre-resolved hashes match identically across root and pkg/sub in Global Mode.
		hashRoot, zeroRoot, err := ComputeNonExemptTreeHash(ctx, gRepo, "main", headSHA, globalCfg)
		if err != nil || zeroRoot {
			t.Fatalf("ComputeNonExemptTreeHash(root) = (%q, %v, %v)", hashRoot, zeroRoot, err)
		}
		hashSub, zeroSub, err := ComputeNonExemptTreeHash(ctx, subDir, "main", headSHA, globalCfg)
		if err != nil || zeroSub {
			t.Fatalf("ComputeNonExemptTreeHash(sub) = (%q, %v, %v)", hashSub, zeroSub, err)
		}
		if hashSub != hashRoot {
			t.Fatalf("Global Mode subdir hash mismatch: sub=%s root=%s", hashSub, hashRoot)
		}
		preSub := &PreResolvedGit{
			GitToplevel: gTop,
			RepoSubpath: "pkg/sub",
			BaseRef:     "main",
			DiffBase:    baseSHA,
			HeadSHA:     headSHA,
		}
		hashPreSub, zeroPreSub, err := ComputeNonExemptTreeHashWithGit(ctx, subDir, preSub, globalCfg)
		if err != nil || zeroPreSub || hashPreSub != hashRoot {
			t.Fatalf("ComputeNonExemptTreeHashWithGit(sub) = (%q, %v, %v), want %q", hashPreSub, zeroPreSub, err, hashRoot)
		}

		// Invalid PreResolvedGit.RepoSubpath still fails closed with *ReceiptError in Global Mode.
		badPre := &PreResolvedGit{
			GitToplevel: gTop,
			RepoSubpath: "../escape",
			BaseRef:     "main",
			DiffBase:    baseSHA,
			HeadSHA:     headSHA,
		}
		var rErr *ReceiptError
		if _, _, err := ComputeNonExemptTreeHashWithGit(ctx, subDir, badPre, globalCfg); !errors.As(err, &rErr) {
			t.Fatalf("ComputeNonExemptTreeHashWithGit(bad subpath in global) err = %v, want *ReceiptError", err)
		}

		// 2. Cross-root receipt round-trip: record from subDir, stamp from root & subDir,
		//    verify receipt & pre-commit fix-verify from BOTH root and subDir.
		recPathFromSub, err := RecordPendingReceipt(
			subDir, "main", headSHA, hashSub, false,
			[]string{PassCodeReview, PassTriage}, globalCfg, config.ResolveOptions{HomeDir: home},
		)
		if err != nil {
			t.Fatalf("RecordPendingReceipt(subDir): %v", err)
		}
		rootStoreDir, err := ResolveReceiptStoreDir(gTop, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir(gTop): %v", err)
		}
		if filepath.Dir(recPathFromSub) != rootStoreDir {
			t.Fatalf("RecordPendingReceipt(subDir) wrote to %s, want store %s", filepath.Dir(recPathFromSub), rootStoreDir)
		}

		stCode, err := StampPass(ctx, gRepo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "skill-cr", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home,
		})
		if err != nil {
			t.Fatalf("StampPass(code-review from root): %v", err)
		}
		if stCode.ReceiptPath != recPathFromSub {
			t.Fatalf("StampPass(root) receipt path = %s, want %s", stCode.ReceiptPath, recPathFromSub)
		}
		stTri, err := StampPass(ctx, subDir, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home,
		})
		if err != nil {
			t.Fatalf("StampPass(triage from subDir): %v", err)
		}
		if stTri.ReceiptPath != recPathFromSub {
			t.Fatalf("StampPass(subDir) receipt path = %s, want %s", stTri.ReceiptPath, recPathFromSub)
		}
		fixSibs := 2
		if _, err := StampPass(ctx, subDir, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, AgentID: "fix-1", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, PreCommit: true, SiblingsChecked: &fixSibs, HomeDir: home,
		}); err != nil {
			t.Fatalf("StampPass(fix-verify from subDir): %v", err)
		}

		for _, tc := range []struct {
			name string
			dir  string
			pre  *PreResolvedGit
		}{
			{name: "root_live", dir: gRepo},
			{name: "sub_live", dir: subDir},
			{name: "sub_preresolved", dir: subDir, pre: preSub},
		} {
			ver, err := VerifyReceipt(ctx, tc.dir, VerifyOptions{
				BaseRef: "main", HomeDir: home, PreResolvedGit: tc.pre,
			})
			if err != nil {
				t.Fatalf("VerifyReceipt(%s): %v", tc.name, err)
			}
			if !ver.OK || ver.NonExemptTreeHash != hashRoot || ver.ReceiptPath != recPathFromSub {
				t.Fatalf("VerifyReceipt(%s) = %+v, want OK=true hash=%s path=%s", tc.name, ver, hashRoot, recPathFromSub)
			}
			okFix, detailFix, err := VerifyPreCommitFixVerify(ctx, tc.dir, VerifyOptions{
				BaseRef: "main", HomeDir: home, PreResolvedGit: tc.pre,
			})
			if err != nil || !okFix {
				t.Fatalf("VerifyPreCommitFixVerify(%s) = (%v, %q, %v), want (true, ..., nil)", tc.name, okFix, detailFix, err)
			}
		}

		// Global Mode non-git dir still returns graceful OK=true ZeroChangeExit=true.
		nonGitVer, err := VerifyReceipt(ctx, nonGitDir, VerifyOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("VerifyReceipt(global non-git): %v", err)
		}
		if !nonGitVer.OK || !nonGitVer.ZeroChangeExit || nonGitVer.Mode != config.ModeGlobal {
			t.Fatalf("VerifyReceipt(global non-git) = %+v, want OK=true ZeroChangeExit=true Mode=global", nonGitVer)
		}

		// 3. ModeExcluded subdir inside Global Mode git repo stays excluded fail-closed (never walks up).
		if _, err := StampPass(ctx, exclSub, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", HomeDir: home,
		}); err == nil {
			t.Fatal("StampPass(excluded_sub) must fail closed as ModeExcluded")
		}
		exclVer, err := VerifyReceipt(ctx, exclSub, VerifyOptions{BaseRef: "main", HomeDir: home})
		if err != nil {
			t.Fatalf("VerifyReceipt(excluded_sub): %v", err)
		}
		if !exclVer.OK || exclVer.Mode != config.ModeExcluded || exclVer.ReceiptPath != "" {
			t.Fatalf("VerifyReceipt(excluded_sub) = %+v, want OK=true Mode=excluded empty path", exclVer)
		}
		exclFixOK, exclFixDetail, err := VerifyPreCommitFixVerify(ctx, exclSub, VerifyOptions{BaseRef: "main", HomeDir: home})
		if err != nil || exclFixOK || !strings.Contains(exclFixDetail, "excluded") {
			t.Fatalf("VerifyPreCommitFixVerify(excluded_sub) = (%v, %q, %v), want excluded", exclFixOK, exclFixDetail, err)
		}

		// 4. Project Mode monorepo sub-project isolation remains intact.
		mono := filepath.Join(tmp, "mono")
		svcA := filepath.Join(mono, "Packages", "ServiceA")
		writeTestFile(t, filepath.Join(mono, "root_only.go"), "package mono\n\nfunc R() int { return 1 }\n")
		writeTestFile(t, filepath.Join(svcA, ".stewardkit.toml"), "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"single-agent\"\n")
		writeTestFile(t, filepath.Join(svcA, "svc.go"), "package svca\n\nfunc S() int { return 1 }\n")
		cmdMono := exec.Command("git", "init", "-b", "main", mono)
		if out, err := cmdMono.CombinedOutput(); err != nil {
			t.Fatalf("git init mono: %v\n%s", err, string(out))
		}
		runGit(t, mono, "config", "user.email", "test@example.com")
		runGit(t, mono, "config", "user.name", "Test User")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "init mono")
		runGit(t, mono, "checkout", "-b", "feat/svca")
		writeTestFile(t, filepath.Join(mono, "root_only.go"), "package mono\n\nfunc R() int { return 2 }\n")
		writeTestFile(t, filepath.Join(svcA, "svc.go"), "package svca\n\nfunc S() int { return 2 }\n")
		runGit(t, mono, "add", ".")
		runGit(t, mono, "commit", "-m", "change root and svca")

		svcCfg, err := config.Load(ctx, svcA, config.LoadOptions{HomeDir: home})
		if err != nil || svcCfg.Mode != config.ModeProject {
			t.Fatalf("config.Load(svcA) = (%+v, %v), want ModeProject", svcCfg, err)
		}
		svcHead := runGit(t, mono, "rev-parse", "HEAD")
		svcHash, _, err := ComputeNonExemptTreeHash(ctx, svcA, "main", svcHead, svcCfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash(svcA): %v", err)
		}
		monoRootHash, _, err := ComputeNonExemptTreeHash(ctx, mono, "main", svcHead, globalCfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash(mono): %v", err)
		}
		if svcHash == monoRootHash {
			t.Fatalf("Project Mode sub-project hash must stay isolated from root changes (both=%s)", svcHash)
		}

		svcRecPath, err := RecordPendingReceipt(svcA, "main", svcHead, svcHash, false, []string{PassCodeReview, PassTriage}, svcCfg, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("RecordPendingReceipt(svcA): %v", err)
		}
		svcStoreDir, err := ResolveReceiptStoreDir(svcA, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir(svcA): %v", err)
		}
		monoStoreDir, err := ResolveReceiptStoreDir(mono, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir(mono): %v", err)
		}
		if filepath.Dir(svcRecPath) != svcStoreDir || svcStoreDir == monoStoreDir {
			t.Fatalf("Project Mode sub-project store escaped isolation: recDir=%s svcStore=%s monoStore=%s", filepath.Dir(svcRecPath), svcStoreDir, monoStoreDir)
		}
		for _, pass := range []string{PassCodeReview, PassTriage} {
			if _, err := StampPass(ctx, svcA, StampOptions{BaseRef: "main", Pass: pass, ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home}); err != nil {
				t.Fatalf("StampPass(svcA, %s): %v", pass, err)
			}
		}
		// Subsequent edit outside ServiceA must NOT invalidate ServiceA's receipt!
		writeTestFile(t, filepath.Join(mono, "root_only.go"), "package mono\n\nfunc R() int { return 3 }\n")
		runGit(t, mono, "add", "root_only.go")
		runGit(t, mono, "commit", "-m", "edit root only outside ServiceA")
		svcVer, err := VerifyReceipt(ctx, svcA, VerifyOptions{BaseRef: "main", HomeDir: home})
		if err != nil {
			t.Fatalf("VerifyReceipt(svcA after root-only edit): %v", err)
		}
		if !svcVer.OK || svcVer.NonExemptTreeHash != svcHash {
			t.Fatalf("Project Mode ServiceA receipt unexpectedly invalidated by root-only edit: %+v", svcVer)
		}
	})

	t.Run("PRE130_SEC7_MonotonicRequiredPassesAndAlwaysAuditVerify", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Sec7() int { return 1 }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "sec7 change")
		headSHA := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}

		// First sweep-prep records security-audit + code-review + triage.
		if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt(first): %v", err)
		}
		// Second sweep-prep for the SAME treeHash omitting security-audit MUST NOT downgrade it;
		// adding performance-audit unions cleanly in canonical pass order.
		if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassPerformanceAudit, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt(second): %v", err)
		}
		verUnion, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt(union): %v", err)
		}
		wantUnion := []string{PassCodeReview, PassSecurityAudit, PassPerformanceAudit, PassTriage}
		if !slices.Equal(verUnion.RequiredReviewPasses, wantUnion) {
			t.Errorf("RequiredReviewPasses after monotonic union = %v, want %v", verUnion.RequiredReviewPasses, wantUnion)
		}

		// Defense-in-depth VerifyReceipt: bar.security_audit_mode="always" / performance_audit_mode="always"
		// fail closed if the receipt is missing those passes even when code-review + triage are stamped clean.
		repoAlways, homeAlways, cfgAlways := initTestRepo(t, "strict", "single-agent")
		writeTestFile(t, filepath.Join(repoAlways, "src", "always.go"), "package app\n\nfunc Always() int { return 2 }\n")
		runGit(t, repoAlways, "add", ".")
		runGit(t, repoAlways, "commit", "-m", "always change")
		headAlways := runGit(t, repoAlways, "rev-parse", "HEAD")
		hashAlways, _, err := ComputeNonExemptTreeHash(ctx, repoAlways, "main", headAlways, cfgAlways)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash(always): %v", err)
		}
		if _, err := RecordPendingReceipt(repoAlways, "main", headAlways, hashAlways, false, []string{PassCodeReview, PassTriage}, cfgAlways, config.ResolveOptions{HomeDir: homeAlways}); err != nil {
			t.Fatalf("RecordPendingReceipt(always): %v", err)
		}
		for _, p := range []string{PassCodeReview, PassTriage} {
			if _, err := StampPass(ctx, repoAlways, StampOptions{BaseRef: "main", Pass: p, ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: homeAlways, Config: cfgAlways}); err != nil {
				t.Fatalf("StampPass(%s): %v", p, err)
			}
		}

		secAlwaysCfg := *cfgAlways
		secAlwaysCfg.Bar.SecurityAuditMode = "always"
		verSecAlways, err := VerifyReceipt(ctx, repoAlways, VerifyOptions{BaseRef: "main", HomeDir: homeAlways, Config: &secAlwaysCfg})
		if err != nil || verSecAlways.OK || !strings.Contains(strings.Join(verSecAlways.Issues, "; "), PassSecurityAudit) {
			t.Errorf("VerifyReceipt(security_audit_mode=always missing pass) = (%+v, %v), want OK=false mentioning security-audit", verSecAlways, err)
		}

		perfAlwaysCfg := *cfgAlways
		perfAlwaysCfg.Bar.PerformanceAuditMode = "always"
		verPerfAlways, err := VerifyReceipt(ctx, repoAlways, VerifyOptions{BaseRef: "main", HomeDir: homeAlways, Config: &perfAlwaysCfg})
		if err != nil || verPerfAlways.OK || !strings.Contains(strings.Join(verPerfAlways.Issues, "; "), PassPerformanceAudit) {
			t.Errorf("VerifyReceipt(performance_audit_mode=always missing pass) = (%+v, %v), want OK=false mentioning performance-audit", verPerfAlways, err)
		}
	})

	t.Run("PRE130_SEC8_PreCommitFixVerifyBoundToStagedDiff", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "fix.go"), "package app\n\nfunc Fix() int { return 1 }\n")
		runGit(t, repo, "add", "src/fix.go")

		// Stamp fix-verify --pre-commit against the staged diff.
		stagedSibs := 1
		stampRes, err := StampPass(ctx, repo, StampOptions{
			BaseRef:         "main",
			Pass:            PassFixVerify,
			AgentID:         "triager-1",
			LoadedSkill:     "skill-triage",
			ModelTier:       config.ModelTierFlagship,
			Effort:          config.EffortHigh,
			Findings:        0,
			PreCommit:       true,
			SiblingsChecked: &stagedSibs,
			HomeDir:         home,
			Config:          cfg,
		})
		if err != nil {
			t.Fatalf("StampPass(pre-commit fix-verify): %v", err)
		}

		// Matching staged diff passes verification.
		ok, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !ok {
			t.Fatalf("VerifyPreCommitFixVerify(matching staged) = (%v, %q, %v), want true", ok, detail, err)
		}

		// Staging ONLY an exempt file (docs/findings.md) preserves the non-exempt staged hash -> still PASSES.
		writeTestFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\nExempt update.\n")
		runGit(t, repo, "add", "docs/findings.md")
		ok, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !ok {
			t.Fatalf("VerifyPreCommitFixVerify(exempt-only staged edit) = (%v, %q, %v), want true", ok, detail, err)
		}

		// PRE130-R1-3: tampered on-disk receipt with empty, short (<12), or secret-like non-hex
		// staged_tree_hash MUST fail closed without panicking or echoing secrets.
		origRaw, err := os.ReadFile(stampRes.ReceiptPath)
		if err != nil {
			t.Fatalf("read receipt %s: %v", stampRes.ReceiptPath, err)
		}
		var baseRec SweepReceipt
		if err := json.Unmarshal(origRaw, &baseRec); err != nil {
			t.Fatalf("unmarshal receipt: %v", err)
		}
		secretLikeHash := "ghp_" + "12345678901234567890"
		for _, badHash := range []string{"", "abc", secretLikeHash} {
			tampered := baseRec
			tampered.Stamps = append([]PassStamp(nil), baseRec.Stamps...)
			for i := range tampered.Stamps {
				if tampered.Stamps[i].Pass == PassFixVerify {
					tampered.Stamps[i].StagedTreeHash = badHash
				}
			}
			tamperedJSON, mErr := json.MarshalIndent(tampered, "", "  ")
			if mErr != nil {
				t.Fatalf("marshal tampered receipt (%q): %v", badHash, mErr)
			}
			if wErr := os.WriteFile(stampRes.ReceiptPath, tamperedJSON, 0o600); wErr != nil {
				t.Fatalf("write tampered receipt (%q): %v", badHash, wErr)
			}
			okBad, detailBad, errBad := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
			if errBad != nil || okBad || !strings.Contains(detailBad, "missing or has an invalid staged_tree_hash") {
				t.Errorf("VerifyPreCommitFixVerify(bad staged_tree_hash=%q) = (%v, %q, %v), want (false, invalid staged_tree_hash..., nil)", badHash, okBad, detailBad, errBad)
			}
			if strings.Contains(detailBad, secretLikeHash) || strings.Contains(detailBad, "ghp_") {
				t.Errorf("VerifyPreCommitFixVerify leaked non-hex secret-like staged_tree_hash in detail: %q", detailBad)
			}
		}
		if wErr := os.WriteFile(stampRes.ReceiptPath, origRaw, 0o600); wErr != nil {
			t.Fatalf("restore receipt: %v", wErr)
		}

		// Modifying and re-staging a non-exempt file invalidates the staged hash -> MUST FAIL CLOSED!
		writeTestFile(t, filepath.Join(repo, "src", "fix.go"), "package app\n\nfunc Fix() int { return 999 }\n")
		runGit(t, repo, "add", "src/fix.go")
		ok, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || ok || !strings.Contains(detail, "staged changes") {
			t.Fatalf("VerifyPreCommitFixVerify(tampered staged diff) = (%v, %q, %v), want (false, staged changes..., nil)", ok, detail, err)
		}

		// Unborn HEAD repo: ComputeStagedNonExemptTreeHash compares against git empty tree OID cleanly.
		unbornRepo := t.TempDir()
		runGit(t, unbornRepo, "init", "-b", "main")
		runGit(t, unbornRepo, "config", "user.email", "test@example.com")
		runGit(t, unbornRepo, "config", "user.name", "Test")
		writeTestFile(t, filepath.Join(unbornRepo, "hello.go"), "package main\n")
		runGit(t, unbornRepo, "add", "hello.go")
		unbornHash, unbornZero, err := ComputeStagedNonExemptTreeHash(ctx, unbornRepo, cfg)
		if err != nil || unbornZero || unbornHash == emptySHA256Hex || len(unbornHash) != 64 {
			t.Errorf("ComputeStagedNonExemptTreeHash(unborn HEAD) = (%q, %v, %v), want 64-hex non-empty hash", unbornHash, unbornZero, err)
		}
	})

	t.Run("AllowOnceDuplicateHookGraceWindow", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		baseNow := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
		curNow := baseNow
		nowFn := func() time.Time { return curNow }

		grantToken := func(action string, ttl time.Duration) string {
			t.Helper()
			gr, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
				Action:  action,
				Reason:  "duplicate-hook grace regression",
				TTL:     ttl,
				HomeDir: home,
				Config:  cfg,
				Now:     nowFn,
			})
			if err != nil || gr == nil || !gr.Granted || gr.TokenPath == "" {
				t.Fatalf("GrantAllowOnce(%s): res=%+v err=%v", action, gr, err)
			}
			return gr.TokenPath
		}

		// (a) Empty CallFingerprint preserves legacy immediate single-use deletion.
		tokPath := grantToken(AllowActionProtectedFile, 5*time.Minute)
		res1, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn,
		})
		if err != nil || res1 == nil || !res1.Consumed {
			t.Fatalf("(a) empty-fp first consume = (%+v, %v), want consumed", res1, err)
		}
		if _, statErr := os.Stat(tokPath); !os.IsNotExist(statErr) {
			t.Fatalf("(a) empty-fp should delete allow_once.json immediately, statErr=%v", statErr)
		}
		res2, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn,
		})
		if err != nil || res2 == nil || res2.Consumed {
			t.Fatalf("(a) empty-fp second consume = (%+v, %v), want not consumed", res2, err)
		}

		// (b) Non-empty CallFingerprint allows exact-same duplicate consume within 5s
		// AND fresh unconsumed action mismatch remains non-destructive.
		curNow = baseNow
		tokPath = grantToken(AllowActionProtectedFile, 5*time.Minute)
		mismatchFresh, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: "fp-same-call",
		})
		if err != nil || mismatchFresh == nil || mismatchFresh.Consumed {
			t.Fatalf("(b) fresh action mismatch = (%+v, %v), want not consumed", mismatchFresh, err)
		}
		dup1, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: "fp-same-call",
		})
		if err != nil || dup1 == nil || !dup1.Consumed || dup1.Token == nil || dup1.Token.ConsumedCallHash != "fp-same-call" || dup1.Token.ConsumedAction != AllowActionProtectedFile {
			t.Fatalf("(b) first fp consume = (%+v, %v), want consumed with ConsumedCallHash and ConsumedAction", dup1, err)
		}
		curNow = baseNow.Add(5 * time.Millisecond)
		dup2, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: "fp-same-call",
		})
		if err != nil || dup2 == nil || !dup2.Consumed {
			t.Fatalf("(b) duplicate fp consume (+5ms) = (%+v, %v), want consumed", dup2, err)
		}
		curNow = baseNow.Add(allowOnceDuplicateHookGrace)
		dupBoundary, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: "fp-same-call",
		})
		if err != nil || dupBoundary == nil || !dupBoundary.Consumed {
			t.Fatalf("(b) duplicate fp consume (exact 5s boundary) = (%+v, %v), want consumed", dupBoundary, err)
		}

		// (c)-(f-ttl) Table-driven deny-and-purge cases covering fingerprint mismatch,
		// >5s grace expiry, action mismatch (including AllowActionAll cross-action replay),
		// clock skew, and expired TTL.
		denyCases := []struct {
			name         string
			grantAction  string
			firstAction  string
			secondAction string
			firstFP      string
			secondFP     string
			ttl          time.Duration
			firstOffset  time.Duration
			secondOffset time.Duration
		}{
			{
				name:         "(c) different_fp_within_5s",
				grantAction:  AllowActionProtectedFile,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionProtectedFile,
				firstFP:      "fp-call-1",
				secondFP:     "fp-call-2",
				ttl:          5 * time.Minute,
				secondOffset: 10 * time.Millisecond,
			},
			{
				name:         "(d) same_fp_after_5s_grace",
				grantAction:  AllowActionProtectedFile,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionProtectedFile,
				firstFP:      "fp-stale-call",
				secondFP:     "fp-stale-call",
				ttl:          5 * time.Minute,
				secondOffset: allowOnceDuplicateHookGrace + time.Millisecond,
			},
			{
				name:         "(e) wrong_action_on_consumed_token",
				grantAction:  AllowActionProtectedFile,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionLeadEdit,
				firstFP:      "fp-action-call",
				secondFP:     "fp-action-call",
				ttl:          5 * time.Minute,
				secondOffset: 5 * time.Millisecond,
			},
			{
				name:         "(e-all) all_token_cross_action_same_fp",
				grantAction:  AllowActionAll,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionLeadEdit,
				firstFP:      "fp-all-shared",
				secondFP:     "fp-all-shared",
				ttl:          5 * time.Minute,
				secondOffset: 5 * time.Millisecond,
			},
			{
				name:         "(f) clock_skew_now_before_consumed_at",
				grantAction:  AllowActionProtectedFile,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionProtectedFile,
				firstFP:      "fp-skew",
				secondFP:     "fp-skew",
				ttl:          3 * time.Second,
				secondOffset: -time.Millisecond,
			},
			{
				name:         "(f-ttl) expired_ttl_within_5s_grace",
				grantAction:  AllowActionProtectedFile,
				firstAction:  AllowActionProtectedFile,
				secondAction: AllowActionProtectedFile,
				firstFP:      "fp-ttl",
				secondFP:     "fp-ttl",
				ttl:          3 * time.Second,
				firstOffset:  2 * time.Second,
				secondOffset: 3 * time.Second,
			},
		}
		for _, tc := range denyCases {
			curNow = baseNow
			tokPath = grantToken(tc.grantAction, tc.ttl)
			curNow = baseNow.Add(tc.firstOffset)
			if res, err := ConsumeAllowOnce(ctx, repo, tc.firstAction, AllowOnceOptions{
				HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: tc.firstFP,
			}); err != nil || res == nil || !res.Consumed {
				t.Fatalf("%s initial consume = (%+v, %v), want consumed", tc.name, res, err)
			}
			curNow = baseNow.Add(tc.secondOffset)
			res, err := ConsumeAllowOnce(ctx, repo, tc.secondAction, AllowOnceOptions{
				HomeDir: home, Config: cfg, Now: nowFn, CallFingerprint: tc.secondFP,
			})
			if err != nil || res == nil || res.Consumed {
				t.Fatalf("%s second consume = (%+v, %v), want not consumed", tc.name, res, err)
			}
			if _, statErr := os.Stat(tokPath); !os.IsNotExist(statErr) {
				t.Fatalf("%s must remove allow_once.json immediately, statErr=%v", tc.name, statErr)
			}
		}
	})

	t.Run("AllowOnceConcurrentDistinctCallersSingleWinner", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		gr, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionAll,
			Reason:  "concurrent distinct callers race check",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil || gr == nil || !gr.Granted || gr.TokenPath == "" {
			t.Fatalf("GrantAllowOnce: res=%+v err=%v", gr, err)
		}

		const workers = 8
		start := make(chan struct{})
		results := make([]*AllowOnceResult, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx], errs[idx] = ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
					HomeDir:         home,
					Config:          cfg,
					CallFingerprint: fmt.Sprintf("fp-distinct-%d", idx),
				})
			}(i)
		}
		close(start)
		wg.Wait()

		winners := 0
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d returned unexpected error: %v", i, errs[i])
			}
			if results[i] != nil && results[i].Consumed {
				winners++
			}
		}
		if winners != 1 {
			t.Fatalf("concurrent distinct callers winners = %d, want strictly 1", winners)
		}
		if _, statErr := os.Stat(gr.TokenPath); !os.IsNotExist(statErr) {
			t.Fatalf("allow_once.json should be purged after distinct-caller race, statErr=%v", statErr)
		}
		lockPath := filepath.Join(filepath.Dir(gr.TokenPath), allowOnceLockFileName)
		if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
			t.Fatalf("allow_once.lock should be removed after unlock, statErr=%v", statErr)
		}
	})

	t.Run("AllowOnceConcurrentIdenticalDuplicateHooksAllPass", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		gr, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionProtectedFile,
			Reason:  "concurrent duplicate hooks race check",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil || gr == nil || !gr.Granted || gr.TokenPath == "" {
			t.Fatalf("GrantAllowOnce: res=%+v err=%v", gr, err)
		}

		const workers = 6
		start := make(chan struct{})
		results := make([]*AllowOnceResult, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx], errs[idx] = ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
					HomeDir:         home,
					Config:          cfg,
					CallFingerprint: "fp-identical-hook-call",
				})
			}(i)
		}
		close(start)
		wg.Wait()

		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d returned unexpected error: %v", i, errs[i])
			}
			if results[i] == nil || !results[i].Consumed {
				t.Fatalf("worker %d result = %+v, want Consumed=true", i, results[i])
			}
		}
		lockPath := filepath.Join(filepath.Dir(gr.TokenPath), allowOnceLockFileName)
		if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
			t.Fatalf("allow_once.lock should be removed after unlock, statErr=%v", statErr)
		}
	})

	t.Run("AllowOnceStaleLockRecovery", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		curNow := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return curNow }

		gr, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionProtectedFile,
			Reason:  "stale lock recovery regression",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil || gr == nil || !gr.Granted || gr.TokenPath == "" {
			t.Fatalf("GrantAllowOnce: res=%+v err=%v", gr, err)
		}

		lockPath := filepath.Join(filepath.Dir(gr.TokenPath), allowOnceLockFileName)
		if err := os.WriteFile(lockPath, []byte("stale\n"), 0o600); err != nil {
			t.Fatalf("seed stale lock: %v", err)
		}
		staleTime := curNow.Add(-(allowOnceLockStaleAge + 5*time.Second))
		if err := os.Chtimes(lockPath, staleTime, staleTime); err != nil {
			t.Fatalf("os.Chtimes stale lock: %v", err)
		}

		res, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
			HomeDir:         home,
			Config:          cfg,
			Now:             nowFn,
			CallFingerprint: "fp-after-stale-lock",
		})
		if err != nil || res == nil || !res.Consumed {
			t.Fatalf("ConsumeAllowOnce after stale lock = (%+v, %v), want Consumed=true", res, err)
		}
		if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
			t.Fatalf("allow_once.lock should be removed after stale recovery and unlock, statErr=%v", statErr)
		}
	})

	t.Run("AllowOnceLockRejectsDirectoryAndSymlink", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		gr, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionProtectedFile,
			Reason:  "seed sweeps dir for lock rejection check",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil || gr == nil || !gr.Granted || gr.TokenPath == "" {
			t.Fatalf("GrantAllowOnce seed: res=%+v err=%v", gr, err)
		}
		lockPath := filepath.Join(filepath.Dir(gr.TokenPath), allowOnceLockFileName)

		assertLockRejected := func(kind string) {
			t.Helper()
			if _, gErr := GrantAllowOnce(ctx, repo, AllowOnceOptions{
				Action:  AllowActionProtectedFile,
				Reason:  "must fail closed on " + kind + " lock",
				TTL:     5 * time.Minute,
				HomeDir: home,
				Config:  cfg,
			}); gErr == nil || !strings.Contains(gErr.Error(), "non-regular or symlinked allow-once lock") {
				t.Errorf("GrantAllowOnce with %s lock err = %v, want non-regular or symlinked allow-once lock refusal", kind, gErr)
			}
			if _, cErr := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{
				HomeDir:         home,
				Config:          cfg,
				CallFingerprint: "fp-" + kind + "-lock",
			}); cErr == nil || !strings.Contains(cErr.Error(), "non-regular or symlinked allow-once lock") {
				t.Errorf("ConsumeAllowOnce with %s lock err = %v, want non-regular or symlinked allow-once lock refusal", kind, cErr)
			}
		}

		// 1. Directory at allow_once.lock must fail closed on both Grant and Consume.
		if err := os.Mkdir(lockPath, 0o700); err != nil {
			t.Fatalf("mkdir allow_once.lock: %v", err)
		}
		assertLockRejected("directory")
		if err := os.Remove(lockPath); err != nil {
			t.Fatalf("remove dir allow_once.lock: %v", err)
		}

		// 2. Symlink at allow_once.lock must fail closed on both Grant and Consume without touching target.
		decoy := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(decoy, []byte("keep\n"), 0o600); err != nil {
			t.Fatalf("write decoy: %v", err)
		}
		if err := os.Symlink(decoy, lockPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatalf("os.Symlink allow_once.lock: %v", err)
		}
		assertLockRejected("symlink")
		if raw, rErr := os.ReadFile(decoy); rErr != nil || string(raw) != "keep\n" {
			t.Errorf("decoy symlink target unexpectedly altered: raw=%q err=%v", string(raw), rErr)
		}
	})

	t.Run("IsTransientWindowsLockErrClassification", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			goos string
			err  error
			want bool
		}{
			{name: "windows_err_permission", goos: "windows", err: os.ErrPermission, want: true},
			{name: "windows_wrapped_err_permission", goos: "windows", err: fmt.Errorf("openat allow_once.lock: %w", os.ErrPermission), want: true},
			{name: "windows_receipt_wrapped_permission", goos: "windows", err: wrapReceiptError(os.ErrPermission, "wrapped permission"), want: true},
			{name: "windows_errno_5_access_denied", goos: "windows", err: syscall.Errno(5), want: true},
			{name: "windows_wrapped_errno_5", goos: "windows", err: &os.PathError{Op: "openat", Path: allowOnceLockFileName, Err: syscall.Errno(5)}, want: true},
			{name: "windows_errno_32_sharing_violation", goos: "windows", err: syscall.Errno(32), want: true},
			{name: "windows_errno_33_lock_violation", goos: "windows", err: syscall.Errno(33), want: true},
			{name: "windows_err_exist", goos: "windows", err: os.ErrExist, want: false},
			{name: "windows_err_not_exist", goos: "windows", err: os.ErrNotExist, want: false},
			{name: "windows_errno_2_file_not_found", goos: "windows", err: syscall.Errno(2), want: false},
			{name: "windows_generic_error", goos: "windows", err: errors.New("unexpected io error"), want: false},
			{name: "windows_nil", goos: "windows", err: nil, want: false},
			{name: "linux_err_permission", goos: "linux", err: os.ErrPermission, want: false},
			{name: "linux_wrapped_err_permission", goos: "linux", err: fmt.Errorf("wrap: %w", os.ErrPermission), want: false},
			{name: "linux_errno_5", goos: "linux", err: syscall.Errno(5), want: false},
			{name: "linux_errno_32", goos: "linux", err: syscall.Errno(32), want: false},
			{name: "linux_errno_33", goos: "linux", err: syscall.Errno(33), want: false},
			{name: "darwin_err_permission", goos: "darwin", err: os.ErrPermission, want: false},
			{name: "darwin_errno_5", goos: "darwin", err: syscall.Errno(5), want: false},
			{name: "darwin_errno_32", goos: "darwin", err: syscall.Errno(32), want: false},
			{name: "darwin_errno_33", goos: "darwin", err: syscall.Errno(33), want: false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := isTransientWindowsLockErr(tc.goos, tc.err); got != tc.want {
					t.Errorf("isTransientWindowsLockErr(%q, %v) = %v, want %v", tc.goos, tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("AllowOnceLockTransientRetrySemantics", func(t *testing.T) {
		t.Parallel()
		const shortTimeout = 80 * time.Millisecond
		sweepsDir := filepath.Join(t.TempDir(), "sweeps")
		if err := os.MkdirAll(sweepsDir, 0o700); err != nil {
			t.Fatalf("mkdir sweeps: %v", err)
		}
		sweepsRoot, err := os.OpenRoot(sweepsDir)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer sweepsRoot.Close()
		lockPath := filepath.Join(sweepsDir, allowOnceLockFileName)

		// 1. Directory and symlink at allow_once.lock STILL fail closed immediately
		// even when isTransientErr returns true.
		if err := os.Mkdir(lockPath, 0o700); err != nil {
			t.Fatalf("mkdir lock dir: %v", err)
		}
		var dirTransientCalls atomic.Int32
		if _, err := acquireAllowOnceLockWithOptions(ctx, sweepsRoot, sweepsDir, time.Now, shortTimeout, func(error) bool {
			dirTransientCalls.Add(1)
			return true
		}); err == nil || !strings.Contains(err.Error(), "refusing non-regular or symlinked allow-once lock") {
			t.Errorf("directory lock err = %v, want non-regular or symlinked allow-once lock refusal", err)
		}
		if dirTransientCalls.Load() != 0 {
			t.Errorf("directory lock unexpectedly consulted isTransientErr %d time(s)", dirTransientCalls.Load())
		}
		if err := os.Remove(lockPath); err != nil {
			t.Fatalf("remove lock dir: %v", err)
		}

		if runtime.GOOS != "windows" {
			decoy := filepath.Join(t.TempDir(), "decoy.txt")
			if err := os.WriteFile(decoy, []byte("intact\n"), 0o600); err != nil {
				t.Fatalf("write decoy: %v", err)
			}
			if err := os.Symlink(decoy, lockPath); err != nil {
				t.Fatalf("os.Symlink lock: %v", err)
			}
			var symTransientCalls atomic.Int32
			if _, err := acquireAllowOnceLockWithOptions(ctx, sweepsRoot, sweepsDir, time.Now, shortTimeout, func(error) bool {
				symTransientCalls.Add(1)
				return true
			}); err == nil || !strings.Contains(err.Error(), "refusing non-regular or symlinked allow-once lock") {
				t.Errorf("symlink lock err = %v, want non-regular or symlinked allow-once lock refusal", err)
			}
			if symTransientCalls.Load() != 0 {
				t.Errorf("symlink lock unexpectedly consulted isTransientErr %d time(s)", symTransientCalls.Load())
			}
			if raw, rErr := os.ReadFile(decoy); rErr != nil || string(raw) != "intact\n" {
				t.Errorf("decoy symlink target altered: raw=%q err=%v", string(raw), rErr)
			}
			if err := os.Remove(lockPath); err != nil {
				t.Fatalf("remove lock symlink: %v", err)
			}
		}

		// 2 & 3. Real permission errors on a read-only sweeps dir (non-root POSIX).
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			defer func() { _ = os.Chmod(sweepsDir, 0o700) }()

			// 2a. Persistent permission error with isTransientErr=true retries until
			// deadline expires and fails closed wrapping the original os.ErrPermission.
			if err := os.Chmod(sweepsDir, 0o500); err != nil {
				t.Fatalf("chmod 0500: %v", err)
			}
			var persistCalls atomic.Int32
			startPersist := time.Now()
			_, persistErr := acquireAllowOnceLockWithOptions(ctx, sweepsRoot, sweepsDir, time.Now, shortTimeout, func(e error) bool {
				persistCalls.Add(1)
				return errors.Is(e, os.ErrPermission)
			})
			persistElapsed := time.Since(startPersist)
			if persistErr == nil || !strings.Contains(persistErr.Error(), "unable to acquire allow-once lock") || !errors.Is(persistErr, os.ErrPermission) {
				t.Errorf("persistent permission err = %v, want wrapped os.ErrPermission with 'unable to acquire allow-once lock'", persistErr)
			}
			if persistCalls.Load() < 2 {
				t.Errorf("persistent permission retry calls = %d, want >= 2", persistCalls.Load())
			}
			if persistElapsed < shortTimeout/2 {
				t.Errorf("persistent permission elapsed = %s, want >= %s", persistElapsed, shortTimeout/2)
			}

			// 2b. Transient permission error that clears before deadline succeeds cleanly.
			var recoverCalls atomic.Int32
			unlock, recoverErr := acquireAllowOnceLockWithOptions(ctx, sweepsRoot, sweepsDir, time.Now, 250*time.Millisecond, func(e error) bool {
				if recoverCalls.Add(1) == 2 {
					_ = os.Chmod(sweepsDir, 0o700)
				}
				return errors.Is(e, os.ErrPermission)
			})
			if recoverErr != nil {
				t.Fatalf("transient permission recovery err = %v, want nil", recoverErr)
			}
			if recoverCalls.Load() != 2 {
				t.Errorf("transient permission recovery calls = %d, want 2", recoverCalls.Load())
			}
			unlock()
			if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
				t.Fatalf("lock file should be removed after unlock, statErr=%v", statErr)
			}

			// 2c. Unlock retry helper retries transient permission errors and removes lock once cleared.
			if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
				t.Fatalf("seed lock for unlock retry: %v", err)
			}
			if err := os.Chmod(sweepsDir, 0o500); err != nil {
				t.Fatalf("chmod 0500 for unlock retry: %v", err)
			}
			var unlockCalls atomic.Int32
			releaseAllowOnceLock(sweepsRoot, lockPath, func(e error) bool {
				if unlockCalls.Add(1) == 2 {
					_ = os.Chmod(sweepsDir, 0o700)
				}
				return errors.Is(e, os.ErrPermission)
			})
			if unlockCalls.Load() != 2 {
				t.Errorf("releaseAllowOnceLock transient calls = %d, want 2", unlockCalls.Load())
			}
			if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
				t.Fatalf("releaseAllowOnceLock did not remove lock after transient recovery, statErr=%v", statErr)
			}

			// 3. When isTransientErr returns false, fails immediately without waiting for timeout.
			if err := os.Chmod(sweepsDir, 0o500); err != nil {
				t.Fatalf("chmod 0500 for non-transient check: %v", err)
			}
			var noRetryCalls atomic.Int32
			startFast := time.Now()
			_, fastErr := acquireAllowOnceLockWithOptions(ctx, sweepsRoot, sweepsDir, time.Now, 2*time.Second, func(error) bool {
				noRetryCalls.Add(1)
				return false
			})
			fastElapsed := time.Since(startFast)
			if fastErr == nil || !strings.Contains(fastErr.Error(), "unable to acquire allow-once lock") || !errors.Is(fastErr, os.ErrPermission) {
				t.Errorf("non-transient permission err = %v, want wrapped os.ErrPermission with 'unable to acquire allow-once lock'", fastErr)
			}
			if noRetryCalls.Load() != 1 {
				t.Errorf("non-transient calls = %d, want 1", noRetryCalls.Load())
			}
			if fastElapsed >= 500*time.Millisecond {
				t.Errorf("non-transient failure took %s, expected immediate fail without sleeping until timeout", fastElapsed)
			}
			if err := os.Chmod(sweepsDir, 0o700); err != nil {
				t.Fatalf("restore chmod 0700: %v", err)
			}
		}
	})
}

func jsonStringLiteral(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q): %v", s, err)
	}
	return string(b)
}

func TestSweepReceiptVerifierReleaseAndModelFloorEnforcement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. ComputeRequiredReviewPasses includes verifier and release-manager conditionally,
	//    returns [] on zeroChangeExit, omits triage in light, and never includes coordinator/SDLC.
	if got := ComputeRequiredReviewPasses(true, true, true, true, true, true, "strict"); len(got) != 0 {
		t.Fatalf("zeroChangeExit = %v, want []", got)
	}
	wantAll := []string{PassCodeReview, PassSecurityAudit, PassPerformanceAudit, PassRefactoring, PassVerifier, PassReleaseManager, PassTriage}
	if got := ComputeRequiredReviewPasses(false, true, true, true, true, true, "strict"); !slices.Equal(got, wantAll) {
		t.Fatalf("strict all = %v, want %v", got, wantAll)
	}
	wantLight := []string{PassCodeReview, PassVerifier, PassReleaseManager}
	if got := ComputeRequiredReviewPasses(false, false, false, false, true, true, "light"); !slices.Equal(got, wantLight) {
		t.Fatalf("light verifier+release = %v, want %v", got, wantLight)
	}

	repo, home, cfg := initTestRepo(t, "strict", "subagents")
	writeTestFile(t, filepath.Join(repo, "cmd", "app", "main.go"), "package main\nfunc main() {}\n")
	writeTestFile(t, filepath.Join(repo, "CHANGELOG.md"), "## Unreleased\n- feat\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "add cli and changelog")

	head := runGit(t, repo, "rev-parse", "HEAD")
	treeHash, zero, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
	if err != nil || zero {
		t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zero, err)
	}

	required := ComputeRequiredReviewPasses(false, true, false, false, true, true, cfg.Profile)
	if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}

	// Reject invalid model_tier / effort in StampPass.
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassVerifier, AgentID: "ver-1", ModelTier: "bogus", HomeDir: home, Config: cfg,
	}); err == nil {
		t.Error("expected error for invalid model_tier")
	}
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassVerifier, AgentID: "ver-1", Effort: "bogus", HomeDir: home, Config: cfg,
	}); err == nil {
		t.Error("expected error for invalid effort")
	}

	// StampPass rejects explicit below-floor security-audit immediately (B1).
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "skill-sec", ModelTier: config.ModelTierLightweight, Effort: config.EffortLow, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
	}); err == nil || !strings.Contains(err.Error(), "security-audit stamped model_tier") || !strings.Contains(err.Error(), "security-audit stamped effort") {
		t.Fatalf("StampPass(security-audit below floor) err = %v, want immediate below-floor rejection", err)
	}

	// Stamp code-review, verifier (fallback -> advisory),
	// release-manager (fallback -> advisory when tier_map is unconfigured), and triage (reusing verifier agent_id -> Hard Ban #3 violation).
	for _, st := range []StampOptions{
		{BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "skill-cr", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg},
		{BaseRef: "main", Pass: PassVerifier, AgentID: "ver-1", LoadedSkill: "skill-ver", ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, HomeDir: home, Config: cfg},
		{BaseRef: "main", Pass: PassReleaseManager, AgentID: "rel-1", LoadedSkill: "skill-rel", ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, HomeDir: home, Config: cfg},
		{BaseRef: "main", Pass: PassTriage, AgentID: "ver-1", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg},
	} {
		if _, err := StampPass(ctx, repo, st); err != nil {
			t.Fatalf("StampPass(%s): %v", st.Pass, err)
		}
	}

	// Inject a tampered below-floor security-audit stamp directly on disk to verify VerifyReceipt defense-in-depth.
	loc, _, err := resolveStoreLocationForMode(repo, cfg.Mode, config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("resolveStoreLocationForMode: %v", err)
	}
	diskRec, _, found, err := readReceiptFromStore(loc, treeHash)
	if err != nil || !found {
		t.Fatalf("readReceiptFromStore: found=%v err=%v", found, err)
	}
	diskRec.Stamps = append(diskRec.Stamps, PassStamp{
		Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "skill-sec",
		ModelTier: config.ModelTierLightweight, Effort: config.EffortLow,
		SeverityTally: "0/0/0/0", StampedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if _, err := writeReceiptToStore(loc, treeHash, diskRec); err != nil {
		t.Fatalf("writeReceiptToStore(tampered): %v", err)
	}

	vFail, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil {
		t.Fatalf("VerifyReceipt(fail): %v", err)
	}
	if vFail.OK {
		t.Fatalf("expected VerifyReceipt to fail closed on below-floor security-audit and Hard Ban #3 verifier collision")
	}
	joinedIssues := strings.Join(vFail.Issues, "\n")
	if !strings.Contains(joinedIssues, "security-audit stamped model_tier") ||
		!strings.Contains(joinedIssues, "security-audit stamped effort") ||
		!strings.Contains(joinedIssues, "must differ from verifier reviewer agent_id") {
		t.Errorf("unexpected issues: %v", vFail.Issues)
	}
	joinedWarnings := strings.Join(vFail.Warnings, "\n")
	if !strings.Contains(joinedWarnings, "verifier") || !strings.Contains(joinedWarnings, "release-manager") {
		t.Errorf("expected advisory warnings for fallback verifier & release-manager, got %v", vFail.Warnings)
	}

	// Fix security-audit floor and give triage a distinct agent_id -> VerifyReceipt passes with advisory warnings for fallback passes.
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "skill-sec", ModelTier: config.ModelTierFrontier, Effort: config.EffortHigh, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
	}); err != nil {
		t.Fatalf("StampPass(sec-fixed): %v", err)
	}
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassTriage, AgentID: "tri-distinct", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg,
	}); err != nil {
		t.Fatalf("StampPass(triage-distinct): %v", err)
	}
	vPass, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil || !vPass.OK || len(vPass.Warnings) < 2 {
		t.Fatalf("VerifyReceipt(fixed) = (%+v, %v), want OK=true with advisory warnings", vPass, err)
	}

	// Hard Ban #3 also rejects triage reusing release-manager's agent_id.
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassTriage, AgentID: "rel-1", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg,
	}); err != nil {
		t.Fatalf("StampPass(triage-rel-collide): %v", err)
	}
	vRelCollide, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
	if err != nil || vRelCollide.OK || !strings.Contains(strings.Join(vRelCollide.Issues, "\n"), "release-manager") {
		t.Fatalf("expected Hard Ban #3 failure against release-manager, got (%+v, %v)", vRelCollide, err)
	}

	// VerifyPreCommitFixVerify enforces triage floor (standard / high) on fix-verify, fails closed below floor,
	// allows fallback when tier_map is unconfigured with advisory, and passes cleanly at flagship/high.
	writeTestFile(t, filepath.Join(repo, "cmd", "app", "main.go"), "package main\nfunc main() { println(1) }\n")
	runGit(t, repo, "add", "cmd/app/main.go")

	floorSibs := 1
	// B1: StampPass rejects explicit below-floor fix-verify immediately.
	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-fix", LoadedSkill: "skill-triage", ModelTier: config.ModelTierLightweight, Effort: config.EffortLow, SiblingsChecked: &floorSibs, HomeDir: home, Config: cfg,
	}); err == nil || !strings.Contains(err.Error(), "below minimum floor") {
		t.Fatalf("StampPass(fix-verify below floor) err = %v, want below minimum floor", err)
	}

	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-fix", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, SiblingsChecked: &floorSibs, HomeDir: home, Config: cfg,
	}); err != nil {
		t.Fatalf("StampPass(fix-verify fallback): %v", err)
	}
	if ok, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); err != nil || !ok || !strings.Contains(detail, "advisory") {
		t.Fatalf("VerifyPreCommitFixVerify(fallback) = (%v, %q, %v), want true + advisory", ok, detail, err)
	}

	// Tamper disk stamp to below-floor to verify VerifyPreCommitFixVerify defense-in-depth.
	_, _, fixTreeHash, _, err := computeLiveGitHash(ctx, repo, "main", "", cfg)
	if err != nil {
		t.Fatalf("computeLiveGitHash(fix-verify): %v", err)
	}
	fixRec, _, foundFix, err := readReceiptFromStore(loc, fixTreeHash)
	if err != nil || !foundFix {
		t.Fatalf("readReceiptFromStore(fix-verify): found=%v err=%v", foundFix, err)
	}
	for i := range fixRec.Stamps {
		if fixRec.Stamps[i].Pass == PassFixVerify {
			fixRec.Stamps[i].ModelTier = config.ModelTierLightweight
			fixRec.Stamps[i].Effort = config.EffortLow
		}
	}
	if _, err := writeReceiptToStore(loc, fixTreeHash, fixRec); err != nil {
		t.Fatalf("writeReceiptToStore(tampered fix-verify): %v", err)
	}
	if ok, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); err != nil || ok || !strings.Contains(detail, "below minimum floor") {
		t.Fatalf("VerifyPreCommitFixVerify(below floor) = (%v, %q, %v), want false + below minimum floor", ok, detail, err)
	}

	if _, err := StampPass(ctx, repo, StampOptions{
		BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-fix", LoadedSkill: "skill-triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &floorSibs, HomeDir: home, Config: cfg,
	}); err != nil {
		t.Fatalf("StampPass(fix-verify clean): %v", err)
	}
	if ok, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); err != nil || !ok || strings.Contains(detail, "advisory") {
		t.Fatalf("VerifyPreCommitFixVerify(clean) = (%v, %q, %v), want true without advisory", ok, detail, err)
	}
}

func TestAllowActionModelInheritAndFallbackReasonRedaction(t *testing.T) {
	ctx := context.Background()
	repo, home, cfg := initTestRepo(t, "strict", "subagents")

	if !slices.Contains(ValidAllowActions, AllowActionModelInherit) {
		t.Fatalf("ValidAllowActions missing %q: %v", AllowActionModelInherit, ValidAllowActions)
	}
	grantRes, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
		Action:  AllowActionModelInherit,
		Reason:  "owner approved temporary single-model run",
		HomeDir: home,
		Config:  cfg,
	})
	if err != nil || !grantRes.Granted || grantRes.Token == nil || grantRes.Token.Action != AllowActionModelInherit {
		t.Fatalf("GrantAllowOnce(model-inherit) = (%+v, %v), want Granted=true", grantRes, err)
	}
	// Non-matching action does NOT consume model-inherit token.
	otherRes, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg})
	if err != nil || otherRes.Consumed {
		t.Fatalf("ConsumeAllowOnce(lead-edit) = (%+v, %v), want Consumed=false", otherRes, err)
	}
	// Matching action consumes model-inherit token once.
	consRes, err := ConsumeAllowOnce(ctx, repo, AllowActionModelInherit, AllowOnceOptions{HomeDir: home, Config: cfg})
	if err != nil || !consRes.Consumed {
		t.Fatalf("ConsumeAllowOnce(model-inherit) = (%+v, %v), want Consumed=true", consRes, err)
	}

	// FallbackReason redacts secret-like strings on RedactedCopy and MarshalJSON.
	secretToken := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	st := PassStamp{
		Pass:           PassCodeReview,
		FallbackReason: "quota exhausted for token " + secretToken,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("json.Marshal(PassStamp): %v", err)
	}
	if strings.Contains(string(raw), "ghp_"+"1234567890abcdef") {
		t.Errorf("PassStamp.MarshalJSON leaked secret in fallback_reason: %s", string(raw))
	}
}

func TestSweepReceiptProfileScaledEnforcementAndFixVerifyHardBan3(t *testing.T) {
	ctx := context.Background()

	configuredTierMap := map[string]config.HarnessTierMap{
		"antigravity": {
			Standard: []string{"Model-Standard"},
			Flagship: []string{"Model-Flagship"},
		},
	}

	// 1. light profile: omitted model_tier/effort/loaded_skill/severity_tally & fallback are advisory only,
	// while explicit below-floor concrete tier still fails closed in VerifyReceipt.
	t.Run("light_profile_advisory_except_explicit_below_floor", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "light", "auto")
		cfg.Specialists.TierMap = configuredTierMap
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\nfunc L() int { return 1 }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "light change")
		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview, PassSecurityAudit}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatal(err)
		}
		// Omitted flags and fallback without reason are permitted in light.
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, HomeDir: home, Config: cfg}); err != nil {
			t.Fatalf("light StampPass(code-review omitted): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassSecurityAudit, ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, HomeDir: home, Config: cfg}); err != nil {
			t.Fatalf("light StampPass(security-audit fallback+omitted tally): %v", err)
		}
		ver, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !ver.OK {
			t.Fatalf("light VerifyReceipt = (%+v, %v), want OK=true", ver, err)
		}
		// Explicit below-floor tier fails closed immediately at StampPass even in light.
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassSecurityAudit, ModelTier: config.ModelTierLightweight, Effort: config.EffortLow, HomeDir: home, Config: cfg}); err == nil || !strings.Contains(err.Error(), "below minimum floor") {
			t.Fatalf("light StampPass(below floor) err = %v, want below minimum floor", err)
		}
	})

	// 2. standard profile: severity_tally required on security/perf; model_tier/effort required ONLY when tier_map is configured;
	// loaded_skill required ONLY when require_specialist_skills=true and delegating.
	t.Run("standard_profile_tier_map_and_loaded_skill_scaling", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "standard", "auto")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\nfunc S() int { return 1 }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "standard change")
		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview, PassSecurityAudit, PassPerformanceAudit, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatal(err)
		}
		// Missing severity_tally on security-audit / performance-audit fails closed in StampPass.
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", HomeDir: home, Config: cfg}); err == nil {
			t.Error("standard StampPass(security-audit without severity_tally) expected error")
		}
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassPerformanceAudit, AgentID: "perf-1", HomeDir: home, Config: cfg}); err == nil {
			t.Error("standard StampPass(performance-audit without severity_tally) expected error")
		}
		// Without tier_map, omitted model_tier/effort and loaded_skill (require_specialist_skills=false) succeed.
		for _, st := range []StampOptions{
			{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", HomeDir: home, Config: cfg},
			{BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg},
			{BaseRef: "main", Pass: PassPerformanceAudit, AgentID: "perf-1", SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg},
			{BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", HomeDir: home, Config: cfg},
		} {
			if _, err := StampPass(ctx, repo, st); err != nil {
				t.Fatalf("standard(no tier_map) StampPass(%s): %v", st.Pass, err)
			}
		}
		if ver, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg}); err != nil || !ver.OK {
			t.Fatalf("standard(no tier_map) VerifyReceipt = (%+v, %v), want OK=true", ver, err)
		}

		// With tier_map configured, omitted model_tier/effort fails closed while fallback stays advisory in standard.
		cfgTM := *cfg
		cfgTM.Specialists.TierMap = configuredTierMap
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", HomeDir: home, Config: &cfgTM}); err == nil {
			t.Error("standard(with tier_map) expected error when model_tier/effort omitted")
		}
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", ModelTier: config.ModelTierFallback, Effort: config.EffortMedium, HomeDir: home, Config: &cfgTM}); err != nil {
			t.Fatalf("standard(with tier_map) fallback without fallback_reason should be advisory, got err: %v", err)
		}
		for _, st := range []StampOptions{
			{BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", SeverityTally: "0/0/0/0", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: &cfgTM},
			{BaseRef: "main", Pass: PassPerformanceAudit, AgentID: "perf-1", SeverityTally: "0/0/0/0", ModelTier: config.ModelTierFlagship, Effort: config.EffortMedium, HomeDir: home, Config: &cfgTM},
			{BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: &cfgTM},
		} {
			if _, err := StampPass(ctx, repo, st); err != nil {
				t.Fatalf("standard(with tier_map) StampPass(%s): %v", st.Pass, err)
			}
		}
		if ver, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: &cfgTM}); err != nil || !ver.OK || len(ver.Warnings) == 0 {
			t.Fatalf("standard(with tier_map) fallback VerifyReceipt = (%+v, %v), want OK=true with advisory warning", ver, err)
		}

		// With require_specialist_skills=true, empty or bundled steward-* loaded_skill fails closed.
		cfgReq := *cfg
		cfgReq.RequireSpecialistSkills = true
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", HomeDir: home, Config: &cfgReq}); err == nil {
			t.Error("standard(require_specialist_skills=true) expected error for empty loaded_skill")
		}
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", LoadedSkill: "steward-sweep", HomeDir: home, Config: &cfgReq}); err == nil {
			t.Error("standard(require_specialist_skills=true) expected error for bundled steward-sweep loaded_skill")
		}
		if _, err := StampPass(ctx, repo, StampOptions{BaseRef: "main", Pass: PassCodeReview, AgentID: "cr-1", LoadedSkill: "stewardkit-tailored-code-review", HomeDir: home, Config: &cfgReq}); err != nil {
			t.Fatalf("standard(require_specialist_skills=true) tailored loaded_skill should pass: %v", err)
		}
	})

	// 3. strict profile: model_tier/effort required even without tier_map; fallback requires fallback_reason when tier_map set;
	// bundled steward-* loaded_skill rejected; VerifyPreCommitFixVerify enforces Hard Ban #3 distinct triager across reviewerPasses.
	t.Run("strict_profile_and_fix_verify_hard_ban_3_distinct_triager", func(t *testing.T) {
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		cfg.Specialists.TierMap = configuredTierMap
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\nfunc X() int { return 1 }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "strict change")
		head := runGit(t, repo, "rev-parse", "HEAD")
		treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatal(err)
		}

		// Reject bundled steward-* loaded_skill in strict.
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-cr", LoadedSkill: "skills/steward-sweep/SKILL.md",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg,
		}); err == nil {
			t.Error("strict StampPass expected rejection of bundled skills/steward-sweep/SKILL.md")
		}
		// Reject fallback without fallback_reason when tier_map is configured.
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-cr", LoadedSkill: "stewardkit-tailored-code-review",
			ModelTier: config.ModelTierFallback, Effort: config.EffortHigh, HomeDir: home, Config: cfg,
		}); err == nil {
			t.Error("strict(with tier_map) expected rejection of model_tier=fallback without fallback_reason")
		}
		// Stamp two reviewer passes: code-review (rev-cr) and security-audit (rev-sec).
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-cr", LoadedSkill: "stewardkit-tailored-code-review",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassSecurityAudit, AgentID: "rev-sec", LoadedSkill: "stewardkit-tailored-security-audit",
			ModelTier: config.ModelTierFrontier, Effort: config.EffortHigh, SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(security-audit): %v", err)
		}

		// Stage a fix and stamp pre-commit fix-verify with rev-sec (collides with security-audit reviewer) -> FAIL closed!
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\nfunc X() int { return 2 }\n")
		runGit(t, repo, "add", "src/app.go")
		hb3Sibs := 1
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "rev-sec", LoadedSkill: "stewardkit-tailored-triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &hb3Sibs, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(fix-verify colliding): %v", err)
		}
		ok, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || ok || !strings.Contains(detail, "Hard Ban #3") || !strings.Contains(detail, PassSecurityAudit) {
			t.Fatalf("VerifyPreCommitFixVerify(colliding with security-audit) = (%v, %q, %v), want false + Hard Ban #3 security-audit", ok, detail, err)
		}

		// Re-stamp with distinct triager agent_id -> PASS!
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-distinct", LoadedSkill: "stewardkit-tailored-triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &hb3Sibs, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(fix-verify distinct): %v", err)
		}
		ok, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !ok {
			t.Fatalf("VerifyPreCommitFixVerify(distinct) = (%v, %q, %v), want true", ok, detail, err)
		}
	})

	t.Run("sibling_attestation_and_redaction", func(t *testing.T) {
		intPtr := func(v int) *int { return &v }

		// Validation errors on StampPass: negative value, non-fix-verify pass, multiline/oversized/control note.
		repoErr, homeErr, cfgErr := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repoErr, "src", "a.go"), "package src\nfunc A() int { return 1 }\n")
		runGit(t, repoErr, "add", "src/a.go")
		runGit(t, repoErr, "commit", "-m", "add a")
		if _, err := StampPass(ctx, repoErr, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-1", LoadedSkill: "triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(-1), HomeDir: homeErr, Config: cfgErr,
		}); err == nil || !strings.Contains(err.Error(), "--siblings-checked must be >= 0") {
			t.Fatalf("expected negative siblings-checked error, got %v", err)
		}
		if _, err := StampPass(ctx, repoErr, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "code-review",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(1), HomeDir: homeErr, Config: cfgErr,
		}); err == nil || !strings.Contains(err.Error(), "only valid for --pass fix-verify") {
			t.Fatalf("expected non-fix-verify siblings-checked error, got %v", err)
		}
		if _, err := StampPass(ctx, repoErr, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-1", LoadedSkill: "triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(0), SiblingScopeNote: "line1\nline2", HomeDir: homeErr, Config: cfgErr,
		}); err == nil || !strings.Contains(err.Error(), "single line") {
			t.Fatalf("expected multiline sibling-scope-note error, got %v", err)
		}
		if _, err := StampPass(ctx, repoErr, StampOptions{
			BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-1", LoadedSkill: "triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(0), SiblingScopeNote: strings.Repeat("x", maxSiblingScopeNoteRunes+1), HomeDir: homeErr, Config: cfgErr,
		}); err == nil || !strings.Contains(err.Error(), "maximum length") {
			t.Fatalf("expected max length sibling-scope-note error, got %v", err)
		}

		// RedactedCopy deep-copies SiblingsChecked and redacts secrets in SiblingScopeNote.
		origCount := 2
		fakeTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		origStamp := PassStamp{
			Pass:             PassFixVerify,
			SiblingsChecked:  &origCount,
			SiblingScopeNote: "checked token " + fakeTok + " in note",
		}
		red := origStamp.RedactedCopy()
		if red.SiblingsChecked == nil || *red.SiblingsChecked != 2 || red.SiblingsChecked == origStamp.SiblingsChecked {
			t.Fatalf("RedactedCopy did not deep-copy SiblingsChecked: orig=%p copy=%p", origStamp.SiblingsChecked, red.SiblingsChecked)
		}
		if strings.Contains(red.SiblingScopeNote, fakeTok) {
			t.Fatalf("RedactedCopy failed to redact secret in SiblingScopeNote: %q", red.SiblingScopeNote)
		}

		// Profile-scaled enforcement across strict, standard, light.
		for _, prof := range []string{"strict", "standard", "light"} {
			t.Run(prof, func(t *testing.T) {
				repoP, homeP, cfgP := initTestRepo(t, prof, "subagents")
				writeTestFile(t, filepath.Join(repoP, "src", "p.go"), "package src\nfunc P() int { return 1 }\n")
				runGit(t, repoP, "add", "src/p.go")
				runGit(t, repoP, "commit", "-m", "initial change")
				writeTestFile(t, filepath.Join(repoP, "src", "p.go"), "package src\nfunc P() int { return 2 }\n")
				runGit(t, repoP, "add", "src/p.go")

				// 1. Omitted SiblingsChecked
				if _, err := StampPass(ctx, repoP, StampOptions{
					BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-p", LoadedSkill: "triage",
					ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, HomeDir: homeP, Config: cfgP,
				}); err != nil {
					t.Fatalf("[%s] StampPass(omitted): %v", prof, err)
				}
				ok, detail, err := VerifyPreCommitFixVerify(ctx, repoP, VerifyOptions{BaseRef: "main", HomeDir: homeP, Config: cfgP})
				if err != nil {
					t.Fatalf("[%s] VerifyPreCommitFixVerify(omitted): %v", prof, err)
				}
				switch prof {
				case "strict":
					if ok || !strings.Contains(detail, "--siblings-checked") {
						t.Errorf("[strict] omitted = (%v, %q), want false + --siblings-checked", ok, detail)
					}
				case "standard":
					if !ok || !strings.Contains(detail, "advisory") || !strings.Contains(detail, "--siblings-checked") {
						t.Errorf("[standard] omitted = (%v, %q), want true + advisory", ok, detail)
					}
				case "light":
					if !ok || strings.Contains(detail, "--siblings-checked") {
						t.Errorf("[light] omitted = (%v, %q), want clean true", ok, detail)
					}
				}

				// 2. SiblingsChecked = 0 without note
				if _, err := StampPass(ctx, repoP, StampOptions{
					BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-p", LoadedSkill: "triage",
					ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(0), HomeDir: homeP, Config: cfgP,
				}); err != nil {
					t.Fatalf("[%s] StampPass(zero no note): %v", prof, err)
				}
				ok, detail, err = VerifyPreCommitFixVerify(ctx, repoP, VerifyOptions{BaseRef: "main", HomeDir: homeP, Config: cfgP})
				if err != nil {
					t.Fatalf("[%s] VerifyPreCommitFixVerify(zero no note): %v", prof, err)
				}
				switch prof {
				case "strict":
					if ok || !strings.Contains(detail, "--sibling-scope-note") {
						t.Errorf("[strict] zero no note = (%v, %q), want false + --sibling-scope-note", ok, detail)
					}
				case "standard":
					if !ok || !strings.Contains(detail, "advisory") || !strings.Contains(detail, "--sibling-scope-note") {
						t.Errorf("[standard] zero no note = (%v, %q), want true + advisory", ok, detail)
					}
				case "light":
					if !ok || strings.Contains(detail, "--sibling-scope-note") {
						t.Errorf("[light] zero no note = (%v, %q), want clean true", ok, detail)
					}
				}

				// 3. SiblingsChecked = 0 with note -> PASS cleanly across all profiles
				if _, err := StampPass(ctx, repoP, StampOptions{
					BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-p", LoadedSkill: "triage",
					ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(0), SiblingScopeNote: "single-site leaf package with no sibling sinks", HomeDir: homeP, Config: cfgP,
				}); err != nil {
					t.Fatalf("[%s] StampPass(zero with note): %v", prof, err)
				}
				ok, detail, err = VerifyPreCommitFixVerify(ctx, repoP, VerifyOptions{BaseRef: "main", HomeDir: homeP, Config: cfgP})
				if err != nil || !ok || strings.Contains(detail, "advisory") {
					t.Errorf("[%s] zero with note = (%v, %q, %v), want clean true", prof, ok, detail, err)
				}

				// 4. SiblingsChecked >= 1 -> PASS cleanly across all profiles
				if _, err := StampPass(ctx, repoP, StampOptions{
					BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-p", LoadedSkill: "triage",
					ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: intPtr(3), HomeDir: homeP, Config: cfgP,
				}); err != nil {
					t.Fatalf("[%s] StampPass(3): %v", prof, err)
				}
				ok, detail, err = VerifyPreCommitFixVerify(ctx, repoP, VerifyOptions{BaseRef: "main", HomeDir: homeP, Config: cfgP})
				if err != nil || !ok || strings.Contains(detail, "advisory") {
					t.Errorf("[%s] siblings=3 = (%v, %q, %v), want clean true", prof, ok, detail, err)
				}

				// 5. Negative SiblingsChecked fails closed across ALL profiles (including light/standard/strict).
				negIssue, negWarn := evaluateStampSiblingAttestation(PassStamp{
					Pass:            PassFixVerify,
					PreCommit:       true,
					SiblingsChecked: intPtr(-1),
				}, cfgP)
				if negIssue == "" || !strings.Contains(negIssue, "invalid siblings_checked -1") || negWarn != "" {
					t.Errorf("[%s] negative siblings_checked = (issue=%q, warn=%q), want fail-closed issue and empty warn", prof, negIssue, negWarn)
				}
			})
		}
	})

	t.Run("B1_immediate_floor_and_B6_effort_fallback", func(t *testing.T) {
		ctx := context.Background()

		// B1: StampPass rejects explicit below-floor --model-tier and --effort across ALL profiles,
		// including mapping PassFixVerify to triage's standard/high floor.
		for _, prof := range []string{"strict", "standard", "light"} {
			t.Run("B1_immediate_floor_"+prof, func(t *testing.T) {
				repo, home, cfg := initTestRepo(t, prof, "subagents")
				writeTestFile(t, filepath.Join(repo, "src", "sec.go"), "package src\nfunc Sec() int { return 1 }\n")
				runGit(t, repo, "add", "src/sec.go")
				runGit(t, repo, "commit", "-m", "add sec")

				_, headSHA, treeHash, _, err := computeLiveGitHash(ctx, repo, "main", "", cfg)
				if err != nil {
					t.Fatalf("computeLiveGitHash: %v", err)
				}
				if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
					t.Fatalf("RecordPendingReceipt: %v", err)
				}

				// security-audit floor is flagship/high -> lightweight tier fails closed immediately at StampPass.
				if _, err := StampPass(ctx, repo, StampOptions{
					BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "sec-skill",
					ModelTier: config.ModelTierLightweight, Effort: config.EffortHigh,
					SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
				}); err == nil || !strings.Contains(err.Error(), "below minimum floor") {
					t.Errorf("[%s] StampPass(security-audit lightweight) err = %v, want below minimum floor", prof, err)
				}

				// fix-verify maps to triage floor (standard/high) -> medium effort fails closed immediately at StampPass.
				writeTestFile(t, filepath.Join(repo, "src", "sec.go"), "package src\nfunc Sec() int { return 2 }\n")
				runGit(t, repo, "add", "src/sec.go")
				oneSibling := 1
				if _, err := StampPass(ctx, repo, StampOptions{
					BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-1", LoadedSkill: "triage-skill",
					ModelTier: config.ModelTierStandard, Effort: config.EffortMedium,
					SiblingsChecked: &oneSibling, HomeDir: home, Config: cfg,
				}); err == nil || !strings.Contains(err.Error(), "below minimum floor") {
					t.Errorf("[%s] StampPass(fix-verify medium effort) err = %v, want below minimum floor", prof, err)
				}
			})
		}

		// B6: --effort fallback requires --fallback-reason under strict + configured tier_map when minEffort != low.
		t.Run("B6_effort_fallback_symmetry", func(t *testing.T) {
			repo, home, cfg := initTestRepo(t, "strict", "subagents")
			cfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {Flagship: []string{"Gemini Neon (High)"}},
			}
			writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package src\nfunc App() int { return 1 }\n")
			runGit(t, repo, "add", "src/app.go")
			runGit(t, repo, "commit", "-m", "add app")

			_, headSHA, treeHash, _, err := computeLiveGitHash(ctx, repo, "main", "", cfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash: %v", err)
			}
			if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassTriage}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}

			// Without --fallback-reason: StampPass fails closed on effort=fallback.
			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", LoadedSkill: "triage-skill",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortFallback,
				HomeDir: home, Config: cfg,
			}); err == nil || !strings.Contains(err.Error(), "effort=fallback without --fallback-reason") {
				t.Errorf("StampPass(effort=fallback no reason) err = %v, want effort=fallback without --fallback-reason", err)
			}

			// With --fallback-reason: StampPass and VerifyReceipt pass cleanly with advisory warning.
			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "code-review-skill",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review): %v", err)
			}
			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", LoadedSkill: "triage-skill",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortFallback,
				FallbackReason: "quota ceiling reached",
				HomeDir:        home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(triage effort=fallback with reason): %v", err)
			}
			vres, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
			if err != nil || !vres.OK {
				t.Fatalf("VerifyReceipt(effort=fallback with reason) = (%+v, %v), want OK", vres, err)
			}
			if !slices.ContainsFunc(vres.Warnings, func(w string) bool { return strings.Contains(w, "effort=fallback") }) {
				t.Errorf("expected effort=fallback advisory warning, got %v", vres.Warnings)
			}

			// Direct tamper check: evaluateStampModelFloor rejects effort=fallback without reason.
			issues, _ := evaluateStampModelFloor(PassFixVerify, PassStamp{
				Pass:      PassFixVerify,
				ModelTier: config.ModelTierFlagship,
				Effort:    config.EffortFallback,
			}, cfg)
			if len(issues) == 0 || !strings.Contains(issues[0], "effort=fallback without --fallback-reason") {
				t.Errorf("evaluateStampModelFloor(fix-verify effort=fallback) = %v, want fail-closed issue", issues)
			}
		})
	})

	t.Run("C5_observed_spawn_log_and_cross_verification", func(t *testing.T) {
		ctx := context.Background()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		resolveOpts := config.ResolveOptions{HomeDir: home}

		writeTestFile(t, filepath.Join(repo, "src", "auth.go"), "package src\nfunc Auth() bool { return true }\n")
		runGit(t, repo, "add", "src/auth.go")
		runGit(t, repo, "commit", "-m", "add auth")

		_, headSHA, treeHash, _, err := computeLiveGitHash(ctx, repo, "main", "", cfg)
		if err != nil {
			t.Fatalf("computeLiveGitHash: %v", err)
		}
		if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, cfg, resolveOpts); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}

		// 1. Bounded ring buffer <= 64 entries.
		for i := 0; i < 70; i++ {
			if err := RecordObservedSpawn(repo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       "0000000000000000000000000000000000000000000000000000000000000001",
				Domain:         "backend",
				Model:          fmt.Sprintf("Gemini Helium (%d)", i),
				ResolvedTier:   config.ModelTierStandard,
				ResolvedEffort: config.EffortMedium,
			}, resolveOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(%d): %v", i, err)
			}
		}
		entries, err := LoadObservedSpawns(repo, config.ModeProject, resolveOpts)
		if err != nil {
			t.Fatalf("LoadObservedSpawns: %v", err)
		}
		if len(entries) != maxObservedSpawns {
			t.Fatalf("LoadObservedSpawns len = %d, want %d", len(entries), maxObservedSpawns)
		}
		if entries[len(entries)-1].Model != "Gemini Helium (69)" {
			t.Errorf("newest entry model = %q, want Gemini Helium (69)", entries[len(entries)-1].Model)
		}

		// 2. Record observed spawn for security-audit on current treeHash: Gemini Neon (XHigh) -> frontier/xhigh.
		if err := RecordObservedSpawn(repo, config.ModeProject, ObservedSpawnEntry{
			TreeHash:       treeHash,
			Domain:         PassSecurityAudit,
			LoadedSkill:    "stewardkit-tailored-security-audit",
			Model:          "Gemini Neon (XHigh)",
			ResolvedTier:   config.ModelTierFrontier,
			ResolvedEffort: config.EffortXHigh,
		}, resolveOpts); err != nil {
			t.Fatalf("RecordObservedSpawn(security-audit): %v", err)
		}

		// Stamping --effort high when observed spawn was xhigh MUST fail closed in StampPass.
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "security-audit",
			ModelTier: config.ModelTierFrontier, Effort: config.EffortHigh,
			SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
		}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") || !strings.Contains(err.Error(), "Gemini Neon (XHigh)") {
			t.Errorf("StampPass(contradicting effort) err = %v, want contradiction diagnostic naming Gemini Neon (XHigh)", err)
		}

		// Stamping matching frontier/xhigh succeeds!
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-1", LoadedSkill: "security-audit",
			ModelTier: config.ModelTierFrontier, Effort: config.EffortXHigh,
			SeverityTally: "0/0/0/0", HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(matching security-audit): %v", err)
		}

		// Other passes with no observed spawn entry continue working with normal floor validation.
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "code-review",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
			HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", LoadedSkill: "triage",
			ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
			HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}

		vres, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !vres.OK {
			t.Fatalf("VerifyReceipt(matching spawns) = (%+v, %v), want OK", vres, err)
		}

		// If a later contradicting spawn is recorded for code-review (lightweight/low), VerifyReceipt fails closed!
		if err := RecordObservedSpawn(repo, config.ModeProject, ObservedSpawnEntry{
			TreeHash:       treeHash,
			Domain:         PassCodeReview,
			Model:          "Gemini Helium (Low)",
			ResolvedTier:   config.ModelTierLightweight,
			ResolvedEffort: config.EffortLow,
		}, resolveOpts); err != nil {
			t.Fatalf("RecordObservedSpawn(code-review contradiction): %v", err)
		}
		vres, err = VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt(contradiction): %v", err)
		}
		if vres.OK || !slices.Contains(vres.FailedPasses, PassCodeReview) {
			t.Fatalf("VerifyReceipt(contradiction) = %+v, want OK=false and code-review in FailedPasses", vres)
		}

		t.Run("shared_model_across_adjacent_tiers_accepts_either_configured_tier", func(t *testing.T) {
			sRepo, sHome, sCfg := initTestRepo(t, "strict", "subagents")
			sCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Lightweight: []string{"Gemini Helium (Low)", "Gemini Helium (Medium)"},
					Standard:    []string{"Gemini Helium (Medium)", "Gemini Helium (High)"},
					Flagship:    []string{"Gemini Neon (Medium)", "Gemini Neon (High)"},
					Frontier:    []string{"Gemini Neon (High)", "Gemini Neon (XHigh)"},
				},
			}
			sResolveOpts := config.ResolveOptions{HomeDir: sHome}

			writeTestFile(t, filepath.Join(sRepo, "src", "shared.go"), "package src\nfunc Shared() int { return 1 }\n")
			runGit(t, sRepo, "add", "src/shared.go")
			runGit(t, sRepo, "commit", "-m", "add shared")

			_, sHeadSHA, sTreeHash, _, err := computeLiveGitHash(ctx, sRepo, "main", "", sCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash: %v", err)
			}
			if _, err := RecordPendingReceipt(sRepo, "main", sHeadSHA, sTreeHash, false, []string{PassCodeReview, PassTriage}, sCfg, sResolveOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}

			// Observe "Gemini Neon (High)" resolved to max tier "frontier" / effort "high" for triage/fix-verify.
			if err := RecordObservedSpawn(sRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       sTreeHash,
				Domain:         PassTriage,
				LoadedSkill:    "stewardkit-tailored-triage",
				Model:          "Gemini Neon (High)",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortHigh,
			}, sResolveOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(shared model): %v", err)
			}

			// 1. Stamping --model-tier flagship --effort high PASSES (model is explicitly configured in flagship).
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-shared", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(triage flagship/high with shared model): %v", err)
			}
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-shared", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review): %v", err)
			}
			if vres, err := VerifyReceipt(ctx, sRepo, VerifyOptions{BaseRef: "main", HomeDir: sHome, Config: sCfg}); err != nil || !vres.OK {
				t.Fatalf("VerifyReceipt(triage flagship/high with shared model) = (%+v, %v), want OK", vres, err)
			}

			// 2. Stamping --model-tier frontier --effort high PASSES (matches ResolvedTier directly).
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-shared", LoadedSkill: "triage",
				ModelTier: config.ModelTierFrontier, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(triage frontier/high with shared model): %v", err)
			}

			// 3. Stamping --model-tier standard --effort high FAILS CLOSED ("Gemini Neon (High)" is NOT in standard).
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-shared", LoadedSkill: "triage",
				ModelTier: config.ModelTierStandard, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") || !strings.Contains(err.Error(), "Gemini Neon (High)") {
				t.Errorf("StampPass(triage standard/high with shared model) err = %v, want contradiction diagnostic", err)
			}

			// 4. Stamping --model-tier flagship --effort xhigh FAILS CLOSED (effort cross-check stays strictly exact).
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-shared", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortXHigh,
				HomeDir: sHome, Config: sCfg,
			}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") || !strings.Contains(err.Error(), "resolved effort") {
				t.Errorf("StampPass(triage flagship/xhigh with shared model) err = %v, want effort contradiction diagnostic", err)
			}

			// 5. Also verify pre-commit fix-verify stamps & verifies cleanly with flagship/high on the same shared model.
			writeTestFile(t, filepath.Join(sRepo, "src", "shared.go"), "package src\nfunc Shared() int { return 2 }\n")
			runGit(t, sRepo, "add", "src/shared.go")
			if err := RecordObservedSpawn(sRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       "",
				Domain:         PassTriage,
				LoadedSkill:    "stewardkit-tailored-triage",
				Model:          "Gemini Neon (High)",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortHigh,
			}, sResolveOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(fix-verify shared model): %v", err)
			}
			oneSib := 1
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-shared", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &oneSib,
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(fix-verify flagship/high with shared model): %v", err)
			}
			if ok, detail, err := VerifyPreCommitFixVerify(ctx, sRepo, VerifyOptions{BaseRef: "main", HomeDir: sHome, Config: sCfg}); err != nil || !ok {
				t.Fatalf("VerifyPreCommitFixVerify(flagship/high with shared model) = (%v, %q, %v), want true", ok, detail, err)
			}
		})

		t.Run("concurrent_record_observed_spawn_lock_zero_lost_entries", func(t *testing.T) {
			cRepo, cHome, _ := initTestRepo(t, "strict", "subagents")
			cResolveOpts := config.ResolveOptions{HomeDir: cHome}
			const workers = 16
			var wg sync.WaitGroup
			errs := make(chan error, workers)
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					errs <- RecordObservedSpawn(cRepo, config.ModeProject, ObservedSpawnEntry{
						Domain:         "code-review",
						Model:          fmt.Sprintf("Concurrent-Model-%02d", idx),
						ResolvedTier:   config.ModelTierFlagship,
						ResolvedEffort: config.EffortHigh,
					}, cResolveOpts)
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("concurrent RecordObservedSpawn failed: %v", err)
				}
			}
			gotEntries, err := LoadObservedSpawns(cRepo, config.ModeProject, cResolveOpts)
			if err != nil {
				t.Fatalf("LoadObservedSpawns: %v", err)
			}
			if len(gotEntries) != workers {
				t.Fatalf("concurrent LoadObservedSpawns len = %d, want %d (lost entries)", len(gotEntries), workers)
			}
			seen := make(map[string]bool, workers)
			for _, e := range gotEntries {
				seen[e.Model] = true
			}
			for i := 0; i < workers; i++ {
				want := fmt.Sprintf("Concurrent-Model-%02d", i)
				if !seen[want] {
					t.Errorf("missing concurrent spawn entry %q", want)
				}
			}
		})

		t.Run("mode_excluded_and_global_subdir_normalization", func(t *testing.T) {
			exRepo, exHome, _ := initTestRepo(t, "strict", "subagents")
			exOpts := config.ResolveOptions{HomeDir: exHome}
			now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

			// ModeExcluded: mutating APIs fail closed, read APIs return empty/inactive with zero disk I/O.
			if err := RecordObservedSpawn(exRepo, config.ModeExcluded, ObservedSpawnEntry{Domain: PassCodeReview}, exOpts); err == nil {
				t.Errorf("RecordObservedSpawn(ModeExcluded) = nil, want fail-closed error")
			}
			if entries, err := LoadObservedSpawns(exRepo, config.ModeExcluded, exOpts); err != nil || entries == nil || len(entries) != 0 {
				t.Errorf("LoadObservedSpawns(ModeExcluded) = (%#v, %v), want ([]ObservedSpawnEntry{}, nil)", entries, err)
			}
			if err := WriteCoordinatorAckPending(exRepo, config.ModeExcluded, CoordinatorAckPending{Event: "SessionStart"}, exOpts); err == nil {
				t.Errorf("WriteCoordinatorAckPending(ModeExcluded) = nil, want fail-closed error")
			}
			if got, active, err := ReadCoordinatorAckPending(exRepo, config.ModeExcluded, now, exOpts); err != nil || active || got != nil {
				t.Errorf("ReadCoordinatorAckPending(ModeExcluded) = (%+v, %v, %v), want (nil, false, nil)", got, active, err)
			}
			if err := ClearCoordinatorAckPending(exRepo, config.ModeExcluded, exOpts); err == nil {
				t.Errorf("ClearCoordinatorAckPending(ModeExcluded) = nil, want fail-closed error")
			}
			storeDir, err := ResolveReceiptStoreDir(exRepo, exOpts)
			if err != nil {
				t.Fatalf("ResolveReceiptStoreDir: %v", err)
			}
			if _, statErr := os.Stat(storeDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("ModeExcluded unexpectedly created store dir %s (statErr=%v)", storeDir, statErr)
			}

			// Global Mode from nested subdir normalizes cleanly to .git root.
			subDir := filepath.Join(exRepo, "nested", "pkg")
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if err := RecordObservedSpawn(subDir, config.ModeGlobal, ObservedSpawnEntry{
				Domain:         PassCodeReview,
				Model:          "Gemini Neon (High)",
				ResolvedTier:   config.ModelTierFlagship,
				ResolvedEffort: config.EffortHigh,
			}, exOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(ModeGlobal subdir): %v", err)
			}
			rootEntries, err := LoadObservedSpawns(exRepo, config.ModeGlobal, exOpts)
			if err != nil || len(rootEntries) != 1 || rootEntries[0].Model != "Gemini Neon (High)" {
				t.Fatalf("LoadObservedSpawns(ModeGlobal root) = (%+v, %v), want 1 entry written from subdir", rootEntries, err)
			}
			if err := WriteCoordinatorAckPending(subDir, config.ModeGlobal, CoordinatorAckPending{
				SessionID: "sess-global-1",
				Event:     "PreCompact",
				Phase:     "escalated",
				Tier:      config.ModelTierFlagship,
				Effort:    config.EffortHigh,
				Reason:    "Global subdir test",
				CreatedAt: now.Format(time.RFC3339),
			}, exOpts); err != nil {
				t.Fatalf("WriteCoordinatorAckPending(ModeGlobal subdir): %v", err)
			}
			ackGot, ackActive, err := ReadCoordinatorAckPending(exRepo, config.ModeGlobal, now.Add(30*time.Second), exOpts)
			if err != nil || !ackActive || ackGot == nil || ackGot.SessionID != "sess-global-1" {
				t.Fatalf("ReadCoordinatorAckPending(ModeGlobal root) = (%+v, %v, %v), want active sess-global-1", ackGot, ackActive, err)
			}
			if err := ClearCoordinatorAckPending(subDir, config.ModeGlobal, exOpts); err != nil {
				t.Fatalf("ClearCoordinatorAckPending(ModeGlobal subdir): %v", err)
			}
			ackGot, ackActive, err = ReadCoordinatorAckPending(exRepo, config.ModeGlobal, now.Add(30*time.Second), exOpts)
			if err != nil || ackActive || ackGot != nil {
				t.Fatalf("ReadCoordinatorAckPending(ModeGlobal after clear) = (%+v, %v, %v), want cleared", ackGot, ackActive, err)
			}
		})

		t.Run("spawn_log_scoping_config_matrix_and_domains_override", func(t *testing.T) {
			// 1. single-agent and model_routing="inherit" skip observed-spawn cross-verification.
			for _, tc := range []struct {
				name         string
				orchMode     string
				modelRouting string
			}{
				{"single_agent", "single-agent", "recommended"},
				{"model_routing_inherit", "subagents", "inherit"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					mRepo, mHome, mCfg := initTestRepo(t, "strict", tc.orchMode)
					mCfg.Specialists.ModelRouting = tc.modelRouting
					mOpts := config.ResolveOptions{HomeDir: mHome}

					writeTestFile(t, filepath.Join(mRepo, "src", "mode.go"), "package src\nfunc Mode() int { return 1 }\n")
					runGit(t, mRepo, "add", "src/mode.go")
					runGit(t, mRepo, "commit", "-m", "add mode")

					_, mHeadSHA, mTreeHash, _, err := computeLiveGitHash(ctx, mRepo, "main", "", mCfg)
					if err != nil {
						t.Fatalf("computeLiveGitHash: %v", err)
					}
					if _, err := RecordPendingReceipt(mRepo, "main", mHeadSHA, mTreeHash, false, []string{PassCodeReview, PassTriage}, mCfg, mOpts); err != nil {
						t.Fatalf("RecordPendingReceipt: %v", err)
					}
					// Record contradicting lightweight/low observed spawn.
					if err := RecordObservedSpawn(mRepo, config.ModeProject, ObservedSpawnEntry{
						TreeHash:       mTreeHash,
						Domain:         PassCodeReview,
						Model:          "Gemini Helium (Low)",
						ResolvedTier:   config.ModelTierLightweight,
						ResolvedEffort: config.EffortLow,
					}, mOpts); err != nil {
						t.Fatalf("RecordObservedSpawn: %v", err)
					}
					if _, err := StampPass(ctx, mRepo, StampOptions{
						BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-m", LoadedSkill: "code-review",
						ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
						HomeDir: mHome, Config: mCfg,
					}); err != nil {
						t.Fatalf("StampPass(code-review) under %s failed unexpectedly: %v", tc.name, err)
					}
					if _, err := StampPass(ctx, mRepo, StampOptions{
						BaseRef: "main", Pass: PassTriage, AgentID: "tri-m", LoadedSkill: "triage",
						ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
						HomeDir: mHome, Config: mCfg,
					}); err != nil {
						t.Fatalf("StampPass(triage) under %s failed unexpectedly: %v", tc.name, err)
					}
					if vres, err := VerifyReceipt(ctx, mRepo, VerifyOptions{BaseRef: "main", HomeDir: mHome, Config: mCfg}); err != nil || !vres.OK {
						t.Fatalf("VerifyReceipt under %s = (%+v, %v), want OK", tc.name, vres, err)
					}
				})
			}

			// 2. Explicit tier mappings block .domains.<pass> wildcard mismatches; domain-only overrides still accept floor-meeting tiers.
			dRepo, dHome, dCfg := initTestRepo(t, "strict", "subagents")
			dCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Frontier: []string{"Custom-Domain-Model"},
					Domains: map[string][]string{
						PassSecurityAudit: {"Custom-Domain-Model"},
						PassTriage:        {"Custom-Triage-Model"},
					},
				},
			}
			dOpts := config.ResolveOptions{HomeDir: dHome}
			writeTestFile(t, filepath.Join(dRepo, "src", "dom.go"), "package src\nfunc Dom() int { return 1 }\n")
			runGit(t, dRepo, "add", "src/dom.go")
			runGit(t, dRepo, "commit", "-m", "add dom")
			_, dHeadSHA, dTreeHash, _, err := computeLiveGitHash(ctx, dRepo, "main", "", dCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash: %v", err)
			}
			if _, err := RecordPendingReceipt(dRepo, "main", dHeadSHA, dTreeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, dCfg, dOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			if err := RecordObservedSpawn(dRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       dTreeHash,
				Domain:         PassSecurityAudit,
				Model:          "Custom-Domain-Model",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortXHigh,
			}, dOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(domain override): %v", err)
			}
			// Custom-Domain-Model is explicitly mapped in Frontier: stamping flagship MUST be rejected
			// (.Domains cannot bypass an explicit tier-map contradiction), while frontier MUST succeed.
			if _, err := StampPass(ctx, dRepo, StampOptions{
				BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-d", LoadedSkill: "security-audit",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortXHigh, SeverityTally: "0/0/0/0",
				HomeDir: dHome, Config: dCfg,
			}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") {
				t.Fatalf("StampPass(security-audit mismatched flagship) err = %v, want contradiction error", err)
			}
			if _, err := StampPass(ctx, dRepo, StampOptions{
				BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-d", LoadedSkill: "security-audit",
				ModelTier: config.ModelTierFrontier, Effort: config.EffortXHigh, SeverityTally: "0/0/0/0",
				HomeDir: dHome, Config: dCfg,
			}); err != nil {
				t.Fatalf("StampPass(security-audit matching frontier): %v", err)
			}
			// Custom-Triage-Model is ONLY in Domains[PassTriage] (unmapped in any tier key): floor-meeting flagship succeeds.
			if err := RecordObservedSpawn(dRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       dTreeHash,
				Domain:         PassTriage,
				Model:          "Custom-Triage-Model",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortHigh,
			}, dOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(domain-only triage): %v", err)
			}
			if _, err := StampPass(ctx, dRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-d", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: dHome, Config: dCfg,
			}); err != nil {
				t.Fatalf("StampPass(triage domain-only override): %v", err)
			}

			// 3. Stale cross-branch TreeHash="" entry (older than rec.CreatedAt) must NOT shadow current receipt.
			staleTS := time.Now().UTC().Add(-20 * time.Minute).Format(time.RFC3339)
			if err := RecordObservedSpawn(dRepo, config.ModeProject, ObservedSpawnEntry{
				Timestamp:      staleTS,
				TreeHash:       "",
				Domain:         PassCodeReview,
				Model:          "Gemini Helium (Low)",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, dOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(stale cross-branch): %v", err)
			}
			if _, err := StampPass(ctx, dRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-d", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: dHome, Config: dCfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review) was shadowed by stale TreeHash='' entry: %v", err)
			}

			// 4. triage / fix-verify isolation: Round 1 frozen triage (TreeHash == dTreeHash) must NOT
			// cross-contaminate Round 2 pre-commit fix-verify, and Round 2 frozen triage prefers exact TreeHash.
			if err := RecordObservedSpawn(dRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       dTreeHash,
				Domain:         PassTriage,
				Model:          "Gemini Helium (Low)",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, dOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(frozen triage): %v", err)
			}
			writeTestFile(t, filepath.Join(dRepo, "src", "dom.go"), "package src\nfunc Dom() int { return 2 }\n")
			runGit(t, dRepo, "add", "src/dom.go")
			if err := RecordObservedSpawn(dRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       "",
				Domain:         PassTriage,
				Model:          "Custom-Triage-Model",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortHigh,
			}, dOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(pre-commit fix-verify): %v", err)
			}
			oneSib := 1
			if _, err := StampPass(ctx, dRepo, StampOptions{
				BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-d", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &oneSib,
				HomeDir: dHome, Config: dCfg,
			}); err != nil {
				t.Fatalf("StampPass(fix-verify) was contaminated by frozen triage entry: %v", err)
			}
			if ok, detail, err := VerifyPreCommitFixVerify(ctx, dRepo, VerifyOptions{BaseRef: "main", HomeDir: dHome, Config: dCfg}); err != nil || !ok {
				t.Fatalf("VerifyPreCommitFixVerify(isolated) = (%v, %q, %v), want true", ok, detail, err)
			}
		})

		t.Run("below_floor_allow_once_fallback_stamp_and_mixed_spoof", func(t *testing.T) {
			// (a) strict + tier_map + recorded below-floor spawn (e.g. allow-once):
			// - concrete spoof fails closed with non-impossible remediation hint
			// - fallback without --fallback-reason fails closed in evaluateStampModelFloor
			// - mixed fallback + spoofed concrete effort/tier fails closed
			// - fallback + --fallback-reason succeeds in StampPass, VerifyReceipt, and VerifyPreCommitFixVerify
			sRepo, sHome, sCfg := initTestRepo(t, "strict", "subagents")
			sCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Lightweight: []string{"Gemini Helium (Low)"},
					Standard:    []string{"Gemini Helium (High)"},
					Flagship:    []string{"Gemini Neon (High)"},
				},
			}
			sOpts := config.ResolveOptions{HomeDir: sHome}
			writeTestFile(t, filepath.Join(sRepo, "src", "fallback.go"), "package src\nfunc Fallback() int { return 1 }\n")
			runGit(t, sRepo, "add", "src/fallback.go")
			runGit(t, sRepo, "commit", "-m", "add fallback")

			_, sHeadSHA, sTreeHash, _, err := computeLiveGitHash(ctx, sRepo, "main", "", sCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash: %v", err)
			}
			if _, err := RecordPendingReceipt(sRepo, "main", sHeadSHA, sTreeHash, false, []string{PassCodeReview, PassTriage}, sCfg, sOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			if err := RecordObservedSpawn(sRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       sTreeHash,
				Domain:         PassCodeReview,
				LoadedSkill:    "code-review",
				Model:          "Gemini Helium (Low)",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, sOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor code-review): %v", err)
			}

			// Concrete spoof (flagship/high over observed lightweight/low) fails closed with non-impossible hint.
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-bf", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback --effort fallback --fallback-reason") ||
				strings.Contains(err.Error(), "re-stamp with --model-tier lightweight") ||
				strings.Contains(err.Error(), "re-stamp with --effort low") {
				t.Errorf("StampPass(concrete spoof over below-floor) err = %v, want contradiction with non-impossible remediation hint", err)
			}

			// Fallback without --fallback-reason fails closed in evaluateStampModelFloor under strict + tier_map.
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-bf", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback,
				HomeDir: sHome, Config: sCfg,
			}); err == nil || !strings.Contains(err.Error(), "without --fallback-reason") {
				t.Errorf("StampPass(fallback without reason under strict+tier_map) err = %v, want missing --fallback-reason error", err)
			}

			// (c) Mixed fallback tier + spoofed concrete effort STILL FAILS CLOSED.
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-bf", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFallback, Effort: config.EffortHigh, FallbackReason: "quota",
				HomeDir: sHome, Config: sCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "resolved effort") ||
				!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback") {
				t.Errorf("StampPass(fallback tier + spoofed concrete effort) err = %v, want effort contradiction", err)
			}

			// (c) Mixed spoofed concrete tier + fallback effort STILL FAILS CLOSED.
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-bf", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortFallback, FallbackReason: "quota",
				HomeDir: sHome, Config: sCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "resolved tier") ||
				!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback") {
				t.Errorf("StampPass(spoofed concrete tier + fallback effort) err = %v, want tier contradiction", err)
			}

			// Explicit fallback with --fallback-reason SUCCEEDS in StampPass and VerifyReceipt.
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-bf", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: "quota",
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review fallback with reason): %v", err)
			}
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-bf", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(triage): %v", err)
			}
			if vres, err := VerifyReceipt(ctx, sRepo, VerifyOptions{BaseRef: "main", HomeDir: sHome, Config: sCfg}); err != nil || !vres.OK {
				t.Fatalf("VerifyReceipt(strict fallback with reason) = (%+v, %v), want OK", vres, err)
			}

			// Pre-commit fix-verify with below-floor observed spawn also SUCCEEDS with fallback + --fallback-reason.
			writeTestFile(t, filepath.Join(sRepo, "src", "fallback.go"), "package src\nfunc Fallback() int { return 2 }\n")
			runGit(t, sRepo, "add", "src/fallback.go")
			if err := RecordObservedSpawn(sRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       "",
				Domain:         PassTriage,
				LoadedSkill:    "triage",
				Model:          "Gemini Helium (Low)",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, sOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor fix-verify): %v", err)
			}
			oneSib := 1
			if _, err := StampPass(ctx, sRepo, StampOptions{
				BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-bf", LoadedSkill: "triage",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: "quota",
				SiblingsChecked: &oneSib, HomeDir: sHome, Config: sCfg,
			}); err != nil {
				t.Fatalf("StampPass(fix-verify fallback with reason): %v", err)
			}
			if ok, detail, err := VerifyPreCommitFixVerify(ctx, sRepo, VerifyOptions{BaseRef: "main", HomeDir: sHome, Config: sCfg}); err != nil || !ok {
				t.Fatalf("VerifyPreCommitFixVerify(strict fallback with reason) = (%v, %q, %v), want true", ok, detail, err)
			}

			// (b) light profile + tier_map + recorded below-floor spawn: fallback SUCCEEDS without --fallback-reason.
			lRepo, lHome, lCfg := initTestRepo(t, "light", "subagents")
			lCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Lightweight: []string{"Gemini Helium (Low)"},
					Flagship:    []string{"Gemini Neon (High)"},
				},
			}
			lOpts := config.ResolveOptions{HomeDir: lHome}
			writeTestFile(t, filepath.Join(lRepo, "src", "light.go"), "package src\nfunc Light() int { return 1 }\n")
			runGit(t, lRepo, "add", "src/light.go")
			runGit(t, lRepo, "commit", "-m", "add light")

			_, lHeadSHA, lTreeHash, _, err := computeLiveGitHash(ctx, lRepo, "main", "", lCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash(light): %v", err)
			}
			if _, err := RecordPendingReceipt(lRepo, "main", lHeadSHA, lTreeHash, false, []string{PassCodeReview}, lCfg, lOpts); err != nil {
				t.Fatalf("RecordPendingReceipt(light): %v", err)
			}
			if err := RecordObservedSpawn(lRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       lTreeHash,
				Domain:         PassCodeReview,
				LoadedSkill:    "code-review",
				Model:          "Gemini Helium (Low)",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, lOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(light below-floor): %v", err)
			}
			if _, err := StampPass(ctx, lRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-light", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback,
				HomeDir: lHome, Config: lCfg,
			}); err != nil {
				t.Fatalf("StampPass(light fallback without reason): %v", err)
			}
			if vres, err := VerifyReceipt(ctx, lRepo, VerifyOptions{BaseRef: "main", HomeDir: lHome, Config: lCfg}); err != nil || !vres.OK {
				t.Fatalf("VerifyReceipt(light fallback without reason) = (%+v, %v), want OK", vres, err)
			}
		})

		t.Run("R3_SEC_1_below_floor_and_upward_tier_spoof_fail_closed", func(t *testing.T) {
			// 1. Below-floor .domains.security-audit & .domains.code-review (obsTier < minTier):
			// concrete spoof (flagship/frontier) and mixed spoof (flagship + fallback effort)
			// fail closed in StampPass, VerifyReceipt, and VerifyPreCommitFixVerify with the
			// non-impossible remediation hint, while fallback/fallback + --fallback-reason succeeds.
			bfRepo, bfHome, bfCfg := initTestRepo(t, "strict", "subagents")
			bfCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Lightweight: []string{"Low-Domain-Model"},
					Standard:    []string{"Std-Domain-Model"},
					Flagship:    []string{"Gemini Neon (High)"},
					Frontier:    []string{"Gemini Neon (XHigh)"},
					Domains: map[string][]string{
						PassSecurityAudit: {"Std-Domain-Model"},
						PassCodeReview:    {"Low-Domain-Model"},
						PassTriage:        {"Low-Domain-Model"},
					},
				},
			}
			bfOpts := config.ResolveOptions{HomeDir: bfHome}
			writeTestFile(t, filepath.Join(bfRepo, "src", "secspoof.go"), "package src\nfunc SecSpoof() int { return 1 }\n")
			runGit(t, bfRepo, "add", "src/secspoof.go")
			runGit(t, bfRepo, "commit", "-m", "add secspoof")

			_, bfHeadSHA, bfTreeHash, _, err := computeLiveGitHash(ctx, bfRepo, "main", "", bfCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash: %v", err)
			}
			if _, err := RecordPendingReceipt(bfRepo, "main", bfHeadSHA, bfTreeHash, false, []string{PassCodeReview, PassSecurityAudit, PassTriage}, bfCfg, bfOpts); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}
			// Record below-floor .domains.security-audit (standard < flagship) and .domains.code-review (lightweight < standard).
			if err := RecordObservedSpawn(bfRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       bfTreeHash,
				Domain:         PassSecurityAudit,
				Model:          "Std-Domain-Model",
				ResolvedTier:   config.ModelTierStandard,
				ResolvedEffort: config.EffortHigh,
			}, bfOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor .domains.security-audit): %v", err)
			}
			if err := RecordObservedSpawn(bfRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       bfTreeHash,
				Domain:         PassCodeReview,
				Model:          "Low-Domain-Model",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortLow,
			}, bfOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor .domains.code-review): %v", err)
			}

			// Concrete spoof (flagship & frontier) on below-floor .domains.security-audit fails closed in StampPass.
			for _, spoofTier := range []string{config.ModelTierFlagship, config.ModelTierFrontier} {
				if _, err := StampPass(ctx, bfRepo, StampOptions{
					BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-sp", LoadedSkill: "security-audit",
					ModelTier: spoofTier, Effort: config.EffortHigh, SeverityTally: "0/0/0/0",
					HomeDir: bfHome, Config: bfCfg,
				}); err == nil ||
					!strings.Contains(err.Error(), "contradicts observed spawn model") ||
					!strings.Contains(err.Error(), "re-run pass at >= flagship/high or stamp --model-tier fallback --effort fallback --fallback-reason") {
					t.Errorf("StampPass(security-audit concrete spoof %s over below-floor .domains) err = %v, want fail-closed with non-impossible hint", spoofTier, err)
				}
			}

			// Mixed spoof (flagship tier + fallback effort) on below-floor .domains.code-review fails closed in StampPass.
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-sp", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortFallback, FallbackReason: "quota",
				HomeDir: bfHome, Config: bfCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback --effort fallback --fallback-reason") {
				t.Errorf("StampPass(code-review mixed spoof over below-floor .domains) err = %v, want fail-closed with non-impossible hint", err)
			}

			// VerifyReceipt fails closed if a below-floor .domains spawn arrives after concrete stamps were already recorded.
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassSecurityAudit, AgentID: "sec-sp", LoadedSkill: "security-audit",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: "quota", SeverityTally: "0/0/0/0",
				HomeDir: bfHome, Config: bfCfg,
			}); err != nil {
				t.Fatalf("StampPass(security-audit fallback+reason): %v", err)
			}
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-sp", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: "quota",
				HomeDir: bfHome, Config: bfCfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review fallback+reason): %v", err)
			}
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassTriage, AgentID: "tri-sp", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: bfHome, Config: bfCfg,
			}); err != nil {
				t.Fatalf("StampPass(triage concrete before spawn): %v", err)
			}
			// Sanity: fallback/fallback + --fallback-reason passes VerifyReceipt cleanly.
			if vres, err := VerifyReceipt(ctx, bfRepo, VerifyOptions{BaseRef: "main", HomeDir: bfHome, Config: bfCfg}); err != nil || !vres.OK {
				t.Fatalf("VerifyReceipt(fallback+reason on below-floor .domains) = (%+v, %v), want OK", vres, err)
			}
			// Now record a below-floor .domains.triage spawn contradicting the concrete flagship triage stamp -> VerifyReceipt fails closed.
			if err := RecordObservedSpawn(bfRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       bfTreeHash,
				Domain:         PassTriage,
				Model:          "Low-Domain-Model",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortHigh,
			}, bfOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor .domains.triage): %v", err)
			}
			if vres, err := VerifyReceipt(ctx, bfRepo, VerifyOptions{BaseRef: "main", HomeDir: bfHome, Config: bfCfg}); err != nil || vres.OK || !slices.Contains(vres.FailedPasses, PassTriage) {
				t.Fatalf("VerifyReceipt(concrete triage vs below-floor .domains.triage) = (%+v, %v), want OK=false with triage in FailedPasses", vres, err)
			}

			// VerifyPreCommitFixVerify also fails closed on below-floor .domains.triage concrete spoof,
			// and succeeds with fallback/fallback + --fallback-reason.
			writeTestFile(t, filepath.Join(bfRepo, "src", "secspoof.go"), "package src\nfunc SecSpoof() int { return 2 }\n")
			runGit(t, bfRepo, "add", "src/secspoof.go")
			oneSib := 1
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-sp", LoadedSkill: "triage",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, SiblingsChecked: &oneSib,
				HomeDir: bfHome, Config: bfCfg,
			}); err != nil {
				t.Fatalf("StampPass(fix-verify before below-floor spawn): %v", err)
			}
			if err := RecordObservedSpawn(bfRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       "",
				Domain:         PassTriage,
				Model:          "Low-Domain-Model",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortHigh,
			}, bfOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(below-floor .domains fix-verify): %v", err)
			}
			if ok, detail, err := VerifyPreCommitFixVerify(ctx, bfRepo, VerifyOptions{BaseRef: "main", HomeDir: bfHome, Config: bfCfg}); err != nil || ok ||
				!strings.Contains(detail, "re-run pass at >= standard/high or stamp --model-tier fallback --effort fallback --fallback-reason") {
				t.Errorf("VerifyPreCommitFixVerify(concrete spoof vs below-floor .domains) = (%v, %q, %v), want false + non-impossible hint", ok, detail, err)
			}
			if _, err := StampPass(ctx, bfRepo, StampOptions{
				BaseRef: "main", Pass: PassFixVerify, PreCommit: true, AgentID: "tri-sp", LoadedSkill: "triage",
				ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: "quota", SiblingsChecked: &oneSib,
				HomeDir: bfHome, Config: bfCfg,
			}); err != nil {
				t.Fatalf("StampPass(fix-verify fallback+reason): %v", err)
			}
			if ok, detail, err := VerifyPreCommitFixVerify(ctx, bfRepo, VerifyOptions{BaseRef: "main", HomeDir: bfHome, Config: bfCfg}); err != nil || !ok {
				t.Fatalf("VerifyPreCommitFixVerify(fallback+reason on below-floor .domains) = (%v, %q, %v), want true", ok, detail, err)
			}

			// 2. At-floor .domains.code-review (obsTier = standard) upward concrete spoof (--model-tier frontier)
			// fails closed with "re-stamp with --model-tier standard".
			upRepo, upHome, upCfg := initTestRepo(t, "strict", "subagents")
			upCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Standard: []string{"Std-CR-Model"},
					Frontier: []string{"Gemini Neon (XHigh)"},
					Domains: map[string][]string{
						PassCodeReview: {"Std-CR-Model"},
					},
				},
			}
			upOpts := config.ResolveOptions{HomeDir: upHome}
			writeTestFile(t, filepath.Join(upRepo, "src", "upward.go"), "package src\nfunc Upward() int { return 1 }\n")
			runGit(t, upRepo, "add", "src/upward.go")
			runGit(t, upRepo, "commit", "-m", "add upward")
			_, upHeadSHA, upTreeHash, _, err := computeLiveGitHash(ctx, upRepo, "main", "", upCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash(upward): %v", err)
			}
			if _, err := RecordPendingReceipt(upRepo, "main", upHeadSHA, upTreeHash, false, []string{PassCodeReview}, upCfg, upOpts); err != nil {
				t.Fatalf("RecordPendingReceipt(upward): %v", err)
			}
			if err := RecordObservedSpawn(upRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       upTreeHash,
				Domain:         PassCodeReview,
				Model:          "Std-CR-Model",
				ResolvedTier:   config.ModelTierStandard,
				ResolvedEffort: config.EffortHigh,
			}, upOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(at-floor .domains.code-review): %v", err)
			}
			if _, err := StampPass(ctx, upRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-up", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFrontier, Effort: config.EffortHigh,
				HomeDir: upHome, Config: upCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "re-stamp with --model-tier standard") {
				t.Errorf("StampPass(at-floor .domains.code-review upward spoof frontier) err = %v, want contradiction with re-stamp with --model-tier standard", err)
			}

			// 3. Multi-harness shared model (antigravity.lightweight, claude.flagship, obsTier = lightweight)
			// concrete spoof (flagship) fails closed.
			mhRepo, mhHome, mhCfg := initTestRepo(t, "strict", "subagents")
			mhCfg.Specialists.TierMap = map[string]config.HarnessTierMap{
				"antigravity": {
					Lightweight: []string{"Shared-Cross-Harness"},
				},
				"claude": {
					Flagship: []string{"Shared-Cross-Harness"},
				},
			}
			mhOpts := config.ResolveOptions{HomeDir: mhHome}
			writeTestFile(t, filepath.Join(mhRepo, "src", "mh.go"), "package src\nfunc MH() int { return 1 }\n")
			runGit(t, mhRepo, "add", "src/mh.go")
			runGit(t, mhRepo, "commit", "-m", "add mh")
			_, mhHeadSHA, mhTreeHash, _, err := computeLiveGitHash(ctx, mhRepo, "main", "", mhCfg)
			if err != nil {
				t.Fatalf("computeLiveGitHash(multi-harness): %v", err)
			}
			if _, err := RecordPendingReceipt(mhRepo, "main", mhHeadSHA, mhTreeHash, false, []string{PassCodeReview}, mhCfg, mhOpts); err != nil {
				t.Fatalf("RecordPendingReceipt(multi-harness): %v", err)
			}
			if err := RecordObservedSpawn(mhRepo, config.ModeProject, ObservedSpawnEntry{
				TreeHash:       mhTreeHash,
				Domain:         PassCodeReview,
				Model:          "Shared-Cross-Harness",
				ResolvedTier:   config.ModelTierLightweight,
				ResolvedEffort: config.EffortHigh,
			}, mhOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(multi-harness shared): %v", err)
			}
			if _, err := StampPass(ctx, mhRepo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-mh", LoadedSkill: "code-review",
				ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh,
				HomeDir: mhHome, Config: mhCfg,
			}); err == nil ||
				!strings.Contains(err.Error(), "contradicts observed spawn model") ||
				!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback --effort fallback --fallback-reason") {
				t.Errorf("StampPass(multi-harness shared model flagship spoof) err = %v, want fail-closed contradiction", err)
			}
		})
	})

	t.Run("C2_coordinator_ack_pending_lifecycle", func(t *testing.T) {
		repo, home, _ := initTestRepo(t, "strict", "subagents")
		resolveOpts := config.ResolveOptions{HomeDir: home}
		baseTime := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

		// Absent initially.
		got, active, err := ReadCoordinatorAckPending(repo, config.ModeProject, baseTime, resolveOpts)
		if err != nil || active || got != nil {
			t.Fatalf("ReadCoordinatorAckPending(initial) = (%+v, %v, %v), want (nil, false, nil)", got, active, err)
		}

		// Write latch with SessionID (including secret redaction check).
		secretTok := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
		if err := WriteCoordinatorAckPending(repo, config.ModeProject, CoordinatorAckPending{
			SessionID: "sess-" + secretTok,
			Event:     "PreCompact",
			Phase:     "escalated",
			Tier:      config.ModelTierFlagship,
			Effort:    config.EffortHigh,
			Reason:    "Round 2+ escalation",
			CreatedAt: baseTime.Format(time.RFC3339),
		}, resolveOpts); err != nil {
			t.Fatalf("WriteCoordinatorAckPending: %v", err)
		}

		// Active within 2-minute TTL and secret in SessionID is redacted.
		got, active, err = ReadCoordinatorAckPending(repo, config.ModeProject, baseTime.Add(90*time.Second), resolveOpts)
		if err != nil || !active || got == nil {
			t.Fatalf("ReadCoordinatorAckPending(within TTL) = (%+v, %v, %v), want active", got, active, err)
		}
		if got.Event != "PreCompact" || got.Phase != "escalated" || got.Tier != config.ModelTierFlagship || got.Effort != config.EffortHigh {
			t.Errorf("unexpected CoordinatorAckPending: %+v", got)
		}
		if strings.Contains(got.SessionID, secretTok) {
			t.Errorf("CoordinatorAckPending.SessionID leaked raw secret: %q", got.SessionID)
		}

		// Auto-ignored after 2-minute TTL.
		got, active, err = ReadCoordinatorAckPending(repo, config.ModeProject, baseTime.Add(DefaultCoordinatorAckTTL+time.Second), resolveOpts)
		if err != nil || active || got != nil {
			t.Fatalf("ReadCoordinatorAckPending(expired) = (%+v, %v, %v), want (nil, false, nil)", got, active, err)
		}

		// Clear removes cleanly and is idempotent.
		if err := ClearCoordinatorAckPending(repo, config.ModeProject, resolveOpts); err != nil {
			t.Fatalf("ClearCoordinatorAckPending(first): %v", err)
		}
		if err := ClearCoordinatorAckPending(repo, config.ModeProject, resolveOpts); err != nil {
			t.Fatalf("ClearCoordinatorAckPending(idempotent): %v", err)
		}
		got, active, err = ReadCoordinatorAckPending(repo, config.ModeProject, baseTime.Add(10*time.Second), resolveOpts)
		if err != nil || active || got != nil {
			t.Fatalf("ReadCoordinatorAckPending(after clear) = (%+v, %v, %v), want (nil, false, nil)", got, active, err)
		}
	})

	t.Run("SEC2_store_write_size_cap_and_sibling_bounds", func(t *testing.T) {
		// 1. Root-sink invariant: writeJSONToStore rejects > maxReceiptBytes without writing to disk.
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		resolveOpts := config.ResolveOptions{HomeDir: home}
		loc, _, err := resolveStoreLocationForMode(repo, config.ModeProject, resolveOpts)
		if err != nil {
			t.Fatalf("resolveStoreLocationForMode: %v", err)
		}
		oversizeFile := "oversize_test.json"
		oversizePayload := map[string]string{
			"blob": strings.Repeat("a", int(maxReceiptBytes)+1024),
		}
		var recErr *ReceiptError
		if _, err := writeJSONToStore(loc, oversizeFile, "oversize test payload", oversizePayload); !errors.As(err, &recErr) ||
			!strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("writeJSONToStore(>maxReceiptBytes) err = %v, want *ReceiptError exceeding max size", err)
		}
		if _, statErr := os.Stat(filepath.Join(loc.storeDir, oversizeFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("writeJSONToStore(>maxReceiptBytes) unexpectedly wrote file on disk: statErr=%v", statErr)
		}

		// 1b. Root-sink invariant: writeRawJSONToStore rejects > maxReceiptBytes fail-closed without writing to disk.
		oversizeRawFile := "oversize_raw_test.json"
		oversizeRaw := bytes.Repeat([]byte("a"), int(maxReceiptBytes)+1)
		if _, err := writeRawJSONToStore(loc, oversizeRawFile, "oversize raw payload", oversizeRaw); !errors.As(err, &recErr) ||
			!strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("writeRawJSONToStore(>maxReceiptBytes) err = %v, want *ReceiptError exceeding max size", err)
		}
		if _, statErr := os.Stat(filepath.Join(loc.storeDir, oversizeRawFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("writeRawJSONToStore(>maxReceiptBytes) unexpectedly wrote file on disk: statErr=%v", statErr)
		}

		// 1c. PERF-1 O(N) single-pass front-trimming & byte-identical wire parity:
		// Seed 50 front-small + 13 rear-large entries in spawn_log.json (<= maxReceiptBytes),
		// then append 1 large incoming entry with HTML chars and a secret token.
		t.Run("PERF1_single_pass_spawn_log_trimming_and_wire_parity", func(t *testing.T) {
			perfRepo, perfHome, _ := initTestRepo(t, "strict", "subagents")
			perfResolve := config.ResolveOptions{HomeDir: perfHome}
			perfLoc, _, err := resolveStoreLocationForMode(perfRepo, config.ModeProject, perfResolve)
			if err != nil {
				t.Fatalf("resolveStoreLocationForMode: %v", err)
			}

			// Verify empty-entries [] fallback on observedSpawnLog.MarshalJSON.
			emptyRaw, err := (observedSpawnLog{SchemaVersion: CurrentSchemaVersion, Entries: nil}).MarshalJSON()
			if err != nil {
				t.Fatalf("observedSpawnLog(nil).MarshalJSON: %v", err)
			}
			wantEmpty := fmt.Sprintf(`{"schema_version":%d,"entries":[]}`, CurrentSchemaVersion)
			if string(emptyRaw) != wantEmpty {
				t.Fatalf("observedSpawnLog(nil).MarshalJSON() = %s, want %s", string(emptyRaw), wantEmpty)
			}

			// 6 fields * 512 * \u0001 + 60 * \u0001 in Timestamp ~= 19.0 KiB per large entry:
			// 50 small (~8.5 KiB) + 13 rear-large (~246.6 KiB) = ~255.1 KiB <= 256 KiB.
			// Appending 1 more ~19.0 KiB entry pushes total to ~274.1 KiB > 256 KiB,
			// forcing front-trimming across all 50 small entries and into the rear-large entries.
			secretTok := "ghp_" + "1234567890abcdef1234567890abcdef1234"
			largeField := strings.Repeat("\x01", maxTelemetryFieldRunes)
			tsPad := strings.Repeat("\x01", 60)
			seedEntries := make([]ObservedSpawnEntry, 0, maxObservedSpawns-1)
			for i := range 50 {
				seedEntries = append(seedEntries, ObservedSpawnEntry{
					Timestamp:      fmt.Sprintf("2026-12-25T00:00:%02dZ", i),
					Domain:         PassCodeReview,
					LoadedSkill:    fmt.Sprintf("small-%02d", i),
					Model:          "Gemini Helium (Medium)",
					ResolvedTier:   config.ModelTierStandard,
					ResolvedEffort: config.EffortMedium,
				})
			}
			for i := range 13 {
				modelVal := largeField
				if i == 12 {
					// Include an unredacted secret and HTML chars in an existing on-disk entry
					// to verify single-pass redaction + SetEscapeHTML(false) on loaded entries.
					modelVal = "existing <tag>&" + secretTok + strings.Repeat("\x01", maxTelemetryFieldRunes-60)
				}
				seedEntries = append(seedEntries, ObservedSpawnEntry{
					Timestamp:      fmt.Sprintf("2026-12-25T01:00:%02dZ", i) + tsPad,
					TreeHash:       largeField,
					Domain:         largeField,
					LoadedSkill:    largeField,
					Model:          modelVal,
					ResolvedTier:   largeField,
					ResolvedEffort: largeField,
				})
			}
			// Persist seed directly using writeRawJSONToStore with raw JSON so the existing
			// entry's unredacted secret is actually on disk before RecordObservedSpawn runs.
			seedJSON, err := prescreens.MarshalJSONNoEscape(struct {
				SchemaVersion int                       `json:"schema_version"`
				Entries       []observedSpawnEntryAlias `json:"entries"`
			}{
				SchemaVersion: CurrentSchemaVersion,
				Entries: func() []observedSpawnEntryAlias {
					out := make([]observedSpawnEntryAlias, len(seedEntries))
					for i := range seedEntries {
						out[i] = observedSpawnEntryAlias(seedEntries[i])
					}
					return out
				}(),
			})
			if err != nil {
				t.Fatalf("marshal seed spawn_log: %v", err)
			}
			if int64(len(seedJSON)+1) > maxReceiptBytes {
				t.Fatalf("seed spawn_log size %d exceeds maxReceiptBytes %d", len(seedJSON)+1, maxReceiptBytes)
			}
			if _, err := writeRawJSONToStore(perfLoc, spawnLogFileName, "seed observed spawn log", seedJSON); err != nil {
				t.Fatalf("writeRawJSONToStore(seed): %v", err)
			}

			incoming := ObservedSpawnEntry{
				Timestamp:      "2026-12-25T02:00:00Z" + tsPad,
				TreeHash:       largeField,
				Domain:         largeField,
				LoadedSkill:    "newest<skill>&" + secretTok + strings.Repeat("\x01", maxTelemetryFieldRunes-60),
				Model:          "newest<model>&ok" + strings.Repeat("\x01", maxTelemetryFieldRunes-20),
				ResolvedTier:   largeField,
				ResolvedEffort: largeField,
			}
			if err := RecordObservedSpawn(perfRepo, config.ModeProject, incoming, perfResolve); err != nil {
				t.Fatalf("RecordObservedSpawn(mixed 50+13+1): %v", err)
			}

			diskPath := filepath.Join(perfLoc.storeDir, spawnLogFileName)
			diskBytes, err := os.ReadFile(diskPath)
			if err != nil {
				t.Fatalf("ReadFile(spawn_log.json): %v", err)
			}
			if int64(len(diskBytes)) > maxReceiptBytes {
				t.Fatalf("spawn_log.json size = %d, want <= %d", len(diskBytes), maxReceiptBytes)
			}
			if !utf8.Valid(diskBytes) {
				t.Fatalf("spawn_log.json is not valid UTF-8")
			}
			if bytes.Contains(diskBytes, []byte(secretTok)) {
				t.Fatalf("spawn_log.json leaked raw secret token")
			}
			if bytes.Contains(diskBytes, []byte(`\u003c`)) || bytes.Contains(diskBytes, []byte(`\u003e`)) || bytes.Contains(diskBytes, []byte(`\u0026`)) {
				t.Fatalf("spawn_log.json HTML-escaped <, >, or &")
			}
			if !bytes.Contains(diskBytes, []byte("newest<model>&ok")) || !bytes.Contains(diskBytes, []byte("existing <tag>&")) {
				t.Fatalf("spawn_log.json did not preserve unescaped HTML characters on existing/newest entries")
			}

			loaded, err := LoadObservedSpawns(perfRepo, config.ModeProject, perfResolve)
			if err != nil {
				t.Fatalf("LoadObservedSpawns: %v", err)
			}
			if len(loaded) == 0 || len(loaded) >= 14 {
				t.Fatalf("expected all 50 small + >=1 rear-large entries trimmed (0 < len < 14), got %d", len(loaded))
			}
			newest := loaded[len(loaded)-1]
			if !strings.HasPrefix(newest.Timestamp, "2026-12-25T02:00:00Z") || !strings.HasPrefix(newest.Model, "newest<model>&ok") {
				t.Fatalf("newest entry not preserved: %+v", newest)
			}

			// Byte-identical parity with observedSpawnLog.MarshalJSON() + '\n'.
			wantBytes, err := (observedSpawnLog{
				SchemaVersion: CurrentSchemaVersion,
				Entries:       loaded,
			}).MarshalJSON()
			if err != nil {
				t.Fatalf("observedSpawnLog.MarshalJSON: %v", err)
			}
			wantBytes = append(wantBytes, '\n')
			if !bytes.Equal(diskBytes, wantBytes) {
				t.Fatalf("spawn_log.json bytes differ from observedSpawnLog.MarshalJSON() + '\\n' (got %d bytes, want %d bytes)", len(diskBytes), len(wantBytes))
			}
		})

		// 2. RecordObservedSpawn: >256 KiB Model + 64 large multi-byte UTF-8 entries keep
		// spawn_log.json <= maxReceiptBytes and readable by LoadObservedSpawns/StampPass/VerifyReceipt.
		writeTestFile(t, filepath.Join(repo, "src", "sec2.go"), "package src\nfunc Sec2() int { return 1 }\n")
		runGit(t, repo, "add", "src/sec2.go")
		runGit(t, repo, "commit", "-m", "add sec2")
		_, headSHA, treeHash, _, err := computeLiveGitHash(ctx, repo, "main", "", cfg)
		if err != nil {
			t.Fatalf("computeLiveGitHash(sec2): %v", err)
		}
		if _, err := RecordPendingReceipt(repo, "main", headSHA, treeHash, false, []string{PassCodeReview, PassTriage}, cfg, resolveOpts); err != nil {
			t.Fatalf("RecordPendingReceipt(sec2): %v", err)
		}

		hugeModel := strings.Repeat("🚀", int(maxReceiptBytes)/2)
		if err := RecordObservedSpawn(repo, config.ModeProject, ObservedSpawnEntry{
			TreeHash:       treeHash,
			Domain:         PassCodeReview,
			LoadedSkill:    strings.Repeat("é", 1000),
			Model:          hugeModel,
			ResolvedTier:   config.ModelTierStandard,
			ResolvedEffort: config.EffortMedium,
		}, resolveOpts); err != nil {
			t.Fatalf("RecordObservedSpawn(hugeModel): %v", err)
		}

		// Write 64 large entries with JSON-escaped control chars (\u0001 -> 6 bytes per rune,
		// 512 runes * 6 bytes * 4 fields > 12 KiB/entry, so 64 entries > 768 KiB > 256 KiB)
		// to verify front-trimming keeps spawn_log.json <= maxReceiptBytes.
		denseChunk := strings.Repeat("\x01", 600)
		for i := range maxObservedSpawns {
			entry := ObservedSpawnEntry{
				TreeHash:       treeHash,
				Domain:         PassCodeReview,
				LoadedSkill:    denseChunk,
				Model:          denseChunk,
				ResolvedTier:   config.ModelTierStandard,
				ResolvedEffort: config.EffortMedium,
			}
			if i == maxObservedSpawns-1 {
				entry = ObservedSpawnEntry{
					TreeHash:       treeHash,
					Domain:         PassCodeReview,
					LoadedSkill:    "code-review",
					Model:          "Gemini Helium (Medium)",
					ResolvedTier:   config.ModelTierStandard,
					ResolvedEffort: config.EffortMedium,
				}
			}
			if err := RecordObservedSpawn(repo, config.ModeProject, entry, resolveOpts); err != nil {
				t.Fatalf("RecordObservedSpawn(large #%d): %v", i, err)
			}
		}

		spawnLogPath := filepath.Join(loc.storeDir, spawnLogFileName)
		fi, err := os.Stat(spawnLogPath)
		if err != nil {
			t.Fatalf("Stat(spawn_log.json): %v", err)
		}
		if fi.Size() > maxReceiptBytes {
			t.Fatalf("spawn_log.json size = %d, want <= %d", fi.Size(), maxReceiptBytes)
		}
		loadedSpawns, err := LoadObservedSpawns(repo, config.ModeProject, resolveOpts)
		if err != nil {
			t.Fatalf("LoadObservedSpawns: %v", err)
		}
		if len(loadedSpawns) == 0 || len(loadedSpawns) >= maxObservedSpawns {
			t.Fatalf("expected front-trimmed spawn_log.json with 0 < len < %d, got %d", maxObservedSpawns, len(loadedSpawns))
		}
		lastSpawn := loadedSpawns[len(loadedSpawns)-1]
		if lastSpawn.Model != "Gemini Helium (Medium)" || !utf8.ValidString(loadedSpawns[0].Model) {
			t.Fatalf("unexpected spawn entries after trimming: first=%+v last=%+v", loadedSpawns[0], lastSpawn)
		}

		// StampPass + VerifyReceipt succeed cleanly against the bounded spawn_log.json.
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-sec2", LoadedSkill: "code-review",
			ModelTier: config.ModelTierStandard, Effort: config.EffortMedium,
			HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review after oversized spawn log): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "triage-sec2", LoadedSkill: "triage",
			ModelTier: config.ModelTierStandard, Effort: config.EffortHigh,
			HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage after oversized spawn log): %v", err)
		}
		vres, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !vres.OK {
			t.Fatalf("VerifyReceipt(after oversized spawn log) = (%+v, %v), want OK", vres, err)
		}

		// 3. WriteCoordinatorAckPending: >256 KiB SessionID & Reason stay <= maxReceiptBytes,
		// readable by ReadCoordinatorAckPending, and clearable by ClearCoordinatorAckPending.
		baseTime := time.Date(2026, 12, 24, 18, 30, 0, 0, time.UTC)
		hugeUTF8 := strings.Repeat("🔒", int(maxReceiptBytes)/2)
		if err := WriteCoordinatorAckPending(repo, config.ModeProject, CoordinatorAckPending{
			SessionID: hugeUTF8,
			Event:     "PreCompact",
			Phase:     "escalated",
			Tier:      config.ModelTierFlagship,
			Effort:    config.EffortHigh,
			Reason:    hugeUTF8,
			CreatedAt: baseTime.Format(time.RFC3339),
		}, resolveOpts); err != nil {
			t.Fatalf("WriteCoordinatorAckPending(>256 KiB): %v", err)
		}
		ackPath := filepath.Join(loc.storeDir, coordinatorAckFileName)
		ackInfo, err := os.Stat(ackPath)
		if err != nil {
			t.Fatalf("Stat(coordinator_ack_pending.json): %v", err)
		}
		if ackInfo.Size() > maxReceiptBytes {
			t.Fatalf("coordinator_ack_pending.json size = %d, want <= %d", ackInfo.Size(), maxReceiptBytes)
		}
		ackGot, active, err := ReadCoordinatorAckPending(repo, config.ModeProject, baseTime.Add(10*time.Second), resolveOpts)
		if err != nil || !active || ackGot == nil {
			t.Fatalf("ReadCoordinatorAckPending(>256 KiB) = (%+v, %v, %v), want active", ackGot, active, err)
		}
		if utf8.RuneCountInString(ackGot.SessionID) != maxTelemetryFieldRunes || !utf8.ValidString(ackGot.SessionID) {
			t.Errorf("SessionID rune count = %d (valid=%v), want %d", utf8.RuneCountInString(ackGot.SessionID), utf8.ValidString(ackGot.SessionID), maxTelemetryFieldRunes)
		}
		if utf8.RuneCountInString(ackGot.Reason) != maxTelemetryFieldRunes || !utf8.ValidString(ackGot.Reason) {
			t.Errorf("Reason rune count = %d (valid=%v), want %d", utf8.RuneCountInString(ackGot.Reason), utf8.ValidString(ackGot.Reason), maxTelemetryFieldRunes)
		}
		if err := ClearCoordinatorAckPending(repo, config.ModeProject, resolveOpts); err != nil {
			t.Fatalf("ClearCoordinatorAckPending: %v", err)
		}

		// 4. StampPass: oversized AgentID, LoadedSkill, and FallbackReason (>512 runes) fail closed.
		tooLongStampField := strings.Repeat("x", maxStampFieldRunes+1)
		for _, tc := range []struct {
			name string
			opts StampOptions
			want string
		}{
			{
				name: "oversized_agent_id",
				opts: StampOptions{
					BaseRef: "main", Pass: PassCodeReview, AgentID: tooLongStampField, LoadedSkill: "code-review",
					ModelTier: config.ModelTierStandard, Effort: config.EffortMedium, HomeDir: home, Config: cfg,
				},
				want: "--agent-id exceeds maximum length",
			},
			{
				name: "oversized_loaded_skill",
				opts: StampOptions{
					BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: tooLongStampField,
					ModelTier: config.ModelTierStandard, Effort: config.EffortMedium, HomeDir: home, Config: cfg,
				},
				want: "--loaded-skill exceeds maximum length",
			},
			{
				name: "oversized_fallback_reason",
				opts: StampOptions{
					BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", LoadedSkill: "code-review",
					ModelTier: config.ModelTierFallback, Effort: config.EffortFallback, FallbackReason: tooLongStampField,
					HomeDir: home, Config: cfg,
				},
				want: "--fallback-reason exceeds maximum length",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var rerr *ReceiptError
				if _, err := StampPass(ctx, repo, tc.opts); !errors.As(err, &rerr) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("StampPass(%s) err = %v, want *ReceiptError containing %q", tc.name, err, tc.want)
				}
			})
		}
	})

	t.Run("I7B_3_observed_model_matches_active_harness_and_no_domains_wildcard", func(t *testing.T) {
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		cfg.Specialists.TierMap = map[string]config.HarnessTierMap{
			"antigravity": {
				Standard: []string{"DualModel"},
				Flagship: []string{"Neon"},
				Domains: map[string][]string{
					PassCodeReview: {"DualModel", "DomainOnlyCR"},
				},
			},
			"claude": {
				Standard: []string{"SharedModel"},
				Flagship: []string{"Opus"},
			},
		}

		// (a) Active-harness scoping: antigravity's Neon matches antigravity, NOT claude.
		if !observedModelMatchesConfiguredTier("Neon", "antigravity", config.ModelTierFrontier, config.ModelTierFlagship, PassCodeReview, cfg) {
			t.Errorf("expected Neon to match flagship on antigravity")
		}
		if observedModelMatchesConfiguredTier("Neon", "claude", config.ModelTierFrontier, config.ModelTierFlagship, PassCodeReview, cfg) {
			t.Errorf("expected Neon NOT to match flagship on claude")
		}

		// (b) Explicit tier mapping blocks .Domains wildcard bypass for a different stampTier.
		if observedModelMatchesConfiguredTier("DualModel", "antigravity", config.ModelTierFrontier, config.ModelTierFlagship, PassCodeReview, cfg) {
			t.Errorf("expected DualModel (explicitly mapped to Standard) NOT to wildcard-match Flagship via .Domains")
		}
		if !observedModelMatchesConfiguredTier("SharedModel", "claude", config.ModelTierFlagship, config.ModelTierStandard, PassCodeReview, cfg) {
			t.Errorf("expected SharedModel to match its explicit Standard tier on claude")
		}

		// (c) Domain-only model (absent from all TierModels keys) matches via .Domains when tierMeetsFloor.
		if !observedModelMatchesConfiguredTier("DomainOnlyCR", "antigravity", config.ModelTierFrontier, config.ModelTierFlagship, PassCodeReview, cfg) {
			t.Errorf("expected DomainOnlyCR to match Flagship via .Domains when unmapped in TierModels")
		}

		// (d) Legacy Harness == "" fallback scans all harnesses deterministically.
		if !observedModelMatchesConfiguredTier("Opus", "", config.ModelTierFrontier, config.ModelTierFlagship, PassCodeReview, cfg) {
			t.Errorf("expected legacy empty harness to match Opus on claude")
		}

		// (e) evaluateObservedSpawnMatch forwards obs.Harness cleanly.
		now := time.Now().UTC()
		entries := []ObservedSpawnEntry{
			{
				Timestamp:      now.Format(time.RFC3339Nano),
				TreeHash:       "abc",
				Domain:         PassCodeReview,
				Model:          "Neon",
				ResolvedTier:   config.ModelTierFrontier,
				ResolvedEffort: config.EffortHigh,
				Harness:        "claude",
			},
		}
		issues := evaluateObservedSpawnMatch(PassCodeReview, PassStamp{
			Pass:      PassCodeReview,
			ModelTier: config.ModelTierFlagship,
			Effort:    config.EffortHigh,
		}, "abc", now.Add(-time.Second), entries, cfg)
		if len(issues) != 1 || !strings.Contains(issues[0], "contradicts observed spawn model") {
			t.Errorf("expected cross-harness mismatch issue from evaluateObservedSpawnMatch, got %v", issues)
		}
	})

	t.Run("record_observed_spawns_batch_and_empty_noop", func(t *testing.T) {
		repo, home, _ := initTestRepo(t, "strict", "subagents")
		resolveOpts := config.ResolveOptions{HomeDir: home}

		// Empty slice is a zero-I/O no-op.
		if err := RecordObservedSpawns(repo, config.ModeProject, nil, resolveOpts); err != nil {
			t.Fatalf("RecordObservedSpawns(empty): %v", err)
		}
		if entries, err := LoadObservedSpawns(repo, config.ModeProject, resolveOpts); err != nil || len(entries) != 0 {
			t.Fatalf("expected 0 entries after empty batch, got %v err=%v", entries, err)
		}

		// ModeExcluded fails closed even for empty slice.
		if err := RecordObservedSpawns(repo, config.ModeExcluded, nil, resolveOpts); err == nil {
			t.Fatalf("expected ModeExcluded error")
		}

		// Batch append persists all normalized entries under one lock/write.
		capable := false
		batch := []ObservedSpawnEntry{
			{Domain: "Backend", Model: "Model-A", ResolvedTier: "STANDARD", ResolvedEffort: "HIGH", Harness: "Claude"},
			{Domain: "Security-Audit", Model: "Model-B", ResolvedTier: "FRONTIER", ResolvedEffort: "XHIGH", Harness: "Antigravity"},
			{Domain: "Architect", Model: "inherit", ModelCapable: &capable, Source: "INHERIT_EXEMPT", Harness: "Cline"},
		}
		if err := RecordObservedSpawns(repo, config.ModeProject, batch, resolveOpts); err != nil {
			t.Fatalf("RecordObservedSpawns(batch): %v", err)
		}
		got, err := LoadObservedSpawns(repo, config.ModeProject, resolveOpts)
		if err != nil {
			t.Fatalf("LoadObservedSpawns: %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("len(got) = %d, want 3", len(got))
		}
		if got[0].Domain != "backend" || got[0].Harness != "claude" || got[0].ResolvedTier != "standard" {
			t.Errorf("unexpected entry[0]: %+v", got[0])
		}
		if got[1].Domain != "security-audit" || got[1].Harness != "antigravity" {
			t.Errorf("unexpected entry[1]: %+v", got[1])
		}
		if got[2].Domain != "architect" || got[2].Source != "inherit_exempt" || got[2].ModelCapable == nil || *got[2].ModelCapable {
			t.Errorf("unexpected entry[2]: %+v", got[2])
		}
	})

	t.Run("I7C_2_requires_loaded_skill_strictly_tracks_require_specialist_skills", func(t *testing.T) {
		ctx := context.Background()
		cases := []struct {
			name        string
			profile     string
			mode        string
			requireBind bool
			wantErr     bool
		}{
			{"strict_false_allows_empty", "strict", config.ModeProject, false, false},
			{"light_true_requires_skill", "light", config.ModeProject, true, true},
			{"global_true_requires_skill", "standard", config.ModeGlobal, true, true},
			{"global_false_allows_empty", "strict", config.ModeGlobal, false, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, home, cfg := initTestRepo(t, tc.profile, "auto")
				cfg.Mode = tc.mode
				cfg.RequireSpecialistSkills = tc.requireBind
				writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\nfunc V() int { return 1 }\n")
				runGit(t, repo, "add", ".")
				runGit(t, repo, "commit", "-m", "change")
				head := runGit(t, repo, "rev-parse", "HEAD")
				treeHash, _, err := ComputeNonExemptTreeHash(ctx, repo, "main", head, cfg)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, []string{PassCodeReview}, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
					t.Fatal(err)
				}
				_, err = StampPass(ctx, repo, StampOptions{
					BaseRef:   "main",
					Pass:      PassCodeReview,
					AgentID:   "rev-1",
					ModelTier: config.ModelTierFlagship,
					Effort:    config.EffortHigh,
					HomeDir:   home,
					Config:    cfg,
				})
				if tc.wantErr {
					if err == nil || !strings.Contains(err.Error(), "require_specialist_skills=true") {
						t.Fatalf("expected require_specialist_skills=true error, got %v", err)
					}
				} else if err != nil {
					t.Fatalf("expected empty --loaded-skill to succeed when require_specialist_skills=false, got %v", err)
				}
			})
		}
	})
}
