package sweepreceipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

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

		required := ComputeRequiredReviewPasses(false, false, false, false, cfg.Profile)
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
		required := ComputeRequiredReviewPasses(false, false, false, false, cfg.Profile)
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
		required := ComputeRequiredReviewPasses(false, false, false, false, cfg.Profile)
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
	if got := ComputeRequiredReviewPasses(true, true, true, true, "strict"); len(got) != 0 || got == nil {
		t.Errorf("zeroChangeExit should return non-nil empty slice, got %#v", got)
	}
	wantFull := []string{PassCodeReview, PassSecurityAudit, PassPerformanceAudit, PassRefactoring, PassTriage}
	if got := ComputeRequiredReviewPasses(false, true, true, true, "strict"); !slices.Equal(got, wantFull) {
		t.Errorf("strict full passes = %v, want %v", got, wantFull)
	}
	wantLight := []string{PassCodeReview, PassSecurityAudit}
	if got := ComputeRequiredReviewPasses(false, true, false, false, "light"); !slices.Equal(got, wantLight) {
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

	required := ComputeRequiredReviewPasses(false, true, true, true, cfg.Profile)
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

	preRes, err := StampPass(ctx, repoPre, StampOptions{
		BaseRef:   "main",
		Pass:      PassFixVerify,
		AgentID:   "agent-fix-verify",
		Findings:  0,
		PreCommit: true,
		HomeDir:   homePre,
		Config:    cfgPre,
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
			required := ComputeRequiredReviewPasses(false, false, false, true, cfg.Profile)
			if _, err := RecordPendingReceipt(repo, "main", head, treeHash, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
				t.Fatalf("RecordPendingReceipt: %v", err)
			}

			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassCodeReview, AgentID: tc.codeReviewAgent, Findings: 0, HomeDir: home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(code-review): %v", err)
			}
			// Put tc.refactorAgent on refactoring pass to prove Hard Ban #3 checks ALL reviewer passes!
			if _, err := StampPass(ctx, repo, StampOptions{
				BaseRef: "main", Pass: PassRefactoring, AgentID: tc.refactorAgent, Findings: 0, HomeDir: home, Config: cfg,
			}); err != nil {
				t.Fatalf("StampPass(refactoring): %v", err)
			}
			if slices.Contains(required, PassTriage) && !tc.skipTriageStamp {
				if _, err := StampPass(ctx, repo, StampOptions{
					BaseRef: "main", Pass: PassTriage, AgentID: tc.triageAgent, Findings: 0, HomeDir: home, Config: cfg,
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
			BaseRef: "main", Pass: PassCodeReview, AgentID: "agent-cr", Findings: 0, HomeDir: home, Config: cfg,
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
}
