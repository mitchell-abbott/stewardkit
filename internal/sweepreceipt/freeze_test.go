package sweepreceipt

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func TestSweepReceiptFreezeAndAllowOnceLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("freeze_acquire_read_release_lifecycle", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"frozen\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "code change before freeze")
		headSHA := runGit(t, repo, "rev-parse", "HEAD")

		fixedNow := time.Date(2026, 12, 19, 22, 30, 0, 0, time.UTC)
		opts := FreezeOptions{
			BaseRef: "main",
			Reason:  "frozen review round 1",
			HomeDir: home,
			Config:  cfg,
			Now:     func() time.Time { return fixedNow },
		}

		// Missing freeze state -> Active=false, Action="status".
		before, err := ReadFreezeState(ctx, repo, opts)
		if err != nil {
			t.Fatalf("ReadFreezeState(missing): %v", err)
		}
		if !before.OK || before.Active || before.Action != FreezeActionStatus || before.State != nil {
			t.Fatalf("unexpected ReadFreezeState(missing): %+v", before)
		}

		// Releasing before acquire -> already_unfrozen.
		relBefore, err := ReleaseFreeze(ctx, repo, opts)
		if err != nil {
			t.Fatalf("ReleaseFreeze(missing): %v", err)
		}
		if !relBefore.OK || relBefore.Active || relBefore.Action != FreezeActionAlreadyUnfrozen {
			t.Fatalf("unexpected ReleaseFreeze(missing): %+v", relBefore)
		}

		// Acquire freeze lockfile.
		acq, err := AcquireFreeze(ctx, repo, opts)
		if err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		if !acq.OK || !acq.Active || acq.Action != FreezeActionAcquired || acq.State == nil {
			t.Fatalf("unexpected AcquireFreeze result: %+v", acq)
		}
		if acq.State.SchemaVersion != CurrentSchemaVersion {
			t.Errorf("SchemaVersion = %d, want %d", acq.State.SchemaVersion, CurrentSchemaVersion)
		}
		if acq.State.Branch != "feat/demo" {
			t.Errorf("Branch = %q, want %q", acq.State.Branch, "feat/demo")
		}
		if acq.State.HeadSHA != headSHA {
			t.Errorf("HeadSHA = %q, want %q", acq.State.HeadSHA, headSHA)
		}
		if !sha256HexRE.MatchString(acq.State.NonExemptTreeHash) {
			t.Errorf("NonExemptTreeHash = %q, want 64 lowercase hex", acq.State.NonExemptTreeHash)
		}
		if acq.State.FrozenAt != "2026-12-19T22:30:00Z" {
			t.Errorf("FrozenAt = %q, want %q", acq.State.FrozenAt, "2026-12-19T22:30:00Z")
		}
		if acq.State.Reason != "frozen review round 1" {
			t.Errorf("Reason = %q, want %q", acq.State.Reason, "frozen review round 1")
		}
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(acq.FreezePath)
			if statErr != nil {
				t.Fatalf("stat freeze file: %v", statErr)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("freeze file perm = %04o, want 0600", perm)
			}
		}

		// Read back active freeze state.
		rd, err := ReadFreezeState(ctx, repo, opts)
		if err != nil {
			t.Fatalf("ReadFreezeState(active): %v", err)
		}
		if !rd.OK || !rd.Active || rd.Action != FreezeActionStatus || rd.State == nil {
			t.Fatalf("unexpected ReadFreezeState(active): %+v", rd)
		}
		if *rd.State != *acq.State {
			t.Errorf("ReadFreezeState state mismatch:\n got=%+v\nwant=%+v", *rd.State, *acq.State)
		}

		// Release freeze lockfile.
		rel, err := ReleaseFreeze(ctx, repo, opts)
		if err != nil {
			t.Fatalf("ReleaseFreeze(active): %v", err)
		}
		if !rel.OK || rel.Active || rel.Action != FreezeActionReleased {
			t.Fatalf("unexpected ReleaseFreeze(active): %+v", rel)
		}
		if _, statErr := os.Stat(acq.FreezePath); !os.IsNotExist(statErr) {
			t.Fatalf("expected active_freeze.json removed, statErr=%v", statErr)
		}

		// Second release is idempotent (already_unfrozen).
		relAgain, err := ReleaseFreeze(ctx, repo, opts)
		if err != nil {
			t.Fatalf("ReleaseFreeze(again): %v", err)
		}
		if !relAgain.OK || relAgain.Active || relAgain.Action != FreezeActionAlreadyUnfrozen {
			t.Fatalf("unexpected ReleaseFreeze(again): %+v", relAgain)
		}

		// Unsupported schema_version fails closed.
		if err := os.WriteFile(acq.FreezePath, []byte(`{"schema_version":99,"repo_root":"x"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadFreezeState(ctx, repo, opts); err == nil {
			t.Errorf("expected error for unsupported freeze schema_version")
		}
	})

	t.Run("mode_excluded_enforcement", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		cfg.Mode = config.ModeExcluded

		freezeOpts := FreezeOptions{BaseRef: "main", Reason: "test", HomeDir: home, Config: cfg}
		var recErr *ReceiptError
		if _, err := AcquireFreeze(ctx, repo, freezeOpts); !errors.As(err, &recErr) {
			t.Errorf("AcquireFreeze(ModeExcluded) err = %v, want *ReceiptError", err)
		}
		if _, err := ReleaseFreeze(ctx, repo, freezeOpts); !errors.As(err, &recErr) {
			t.Errorf("ReleaseFreeze(ModeExcluded) err = %v, want *ReceiptError", err)
		}
		rd, err := ReadFreezeState(ctx, repo, freezeOpts)
		if err != nil {
			t.Fatalf("ReadFreezeState(ModeExcluded) unexpected err: %v", err)
		}
		if !rd.OK || rd.Mode != config.ModeExcluded || rd.Active || rd.Action != FreezeActionExcluded {
			t.Errorf("ReadFreezeState(ModeExcluded) = %+v, want OK=true Mode=excluded Active=false Action=excluded", rd)
		}

		allowOpts := AllowOnceOptions{Action: AllowActionLeadEdit, Reason: "emergency", HomeDir: home, Config: cfg}
		if _, err := GrantAllowOnce(ctx, repo, allowOpts); !errors.As(err, &recErr) {
			t.Errorf("GrantAllowOnce(ModeExcluded) err = %v, want *ReceiptError", err)
		}
		cons, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, allowOpts)
		if err != nil {
			t.Fatalf("ConsumeAllowOnce(ModeExcluded) unexpected err: %v", err)
		}
		if !cons.OK || cons.Mode != config.ModeExcluded || cons.Consumed {
			t.Errorf("ConsumeAllowOnce(ModeExcluded) = %+v, want OK=true Mode=excluded Consumed=false", cons)
		}
	})

	t.Run("symlink_rejection", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"sym\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "commit for symlink test")

		storeDir, err := ResolveReceiptStoreDir(repo, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir: %v", err)
		}
		if err := os.MkdirAll(storeDir, 0o700); err != nil {
			t.Fatal(err)
		}

		outside := filepath.Join(t.TempDir(), "victim.json")
		if err := os.WriteFile(outside, []byte(`{"schema_version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}

		freezeLink := filepath.Join(storeDir, freezeFileName)
		if err := os.Symlink(outside, freezeLink); err != nil {
			t.Fatal(err)
		}
		freezeOpts := FreezeOptions{BaseRef: "main", HomeDir: home, Config: cfg}
		if _, err := ReadFreezeState(ctx, repo, freezeOpts); err == nil {
			t.Errorf("ReadFreezeState must reject symlinked active_freeze.json")
		}
		if _, err := ReleaseFreeze(ctx, repo, freezeOpts); err == nil {
			t.Errorf("ReleaseFreeze must reject symlinked active_freeze.json")
		}
		if _, err := os.Stat(outside); err != nil {
			t.Errorf("victim file outside store must remain untouched: %v", err)
		}
		_ = os.Remove(freezeLink)

		allowLink := filepath.Join(storeDir, allowOnceFileName)
		if err := os.Symlink(outside, allowLink); err != nil {
			t.Fatal(err)
		}
		allowOpts := AllowOnceOptions{HomeDir: home, Config: cfg}
		if _, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, allowOpts); err == nil {
			t.Errorf("ConsumeAllowOnce must reject symlinked allow_once.json")
		}
		_ = os.Remove(allowLink)

		// Symlinked sweeps directory rejected across all operations.
		_ = os.Remove(storeDir)
		decoyDir := t.TempDir()
		if err := os.Symlink(decoyDir, storeDir); err != nil {
			t.Fatal(err)
		}
		if _, err := AcquireFreeze(ctx, repo, freezeOpts); err == nil {
			t.Errorf("AcquireFreeze must reject symlinked sweeps directory")
		}
		if _, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action: AllowActionLeadEdit, Reason: "test", HomeDir: home, Config: cfg,
		}); err == nil {
			t.Errorf("GrantAllowOnce must reject symlinked sweeps directory")
		}
	})

	t.Run("allow_once_validation_single_use_mismatch_and_ttl", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		now := time.Date(2026, 12, 19, 23, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return now }

		// Validation failures.
		badGrantCases := []AllowOnceOptions{
			{Action: AllowActionLeadEdit, Reason: "   ", HomeDir: home, Config: cfg, Now: nowFn},
			{Action: "bogus-action", Reason: "valid reason", HomeDir: home, Config: cfg, Now: nowFn},
			{Action: AllowActionLeadEdit, Reason: "valid reason", TTL: -1 * time.Minute, HomeDir: home, Config: cfg, Now: nowFn},
			{Action: AllowActionLeadEdit, Reason: "valid reason", TTL: 61 * time.Minute, HomeDir: home, Config: cfg, Now: nowFn},
		}
		for i, bad := range badGrantCases {
			var recErr *ReceiptError
			if _, err := GrantAllowOnce(ctx, repo, bad); !errors.As(err, &recErr) {
				t.Errorf("badGrantCases[%d]: err = %v, want *ReceiptError", i, err)
			}
		}

		// Consume when missing -> OK=true, Consumed=false.
		miss, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !miss.OK || miss.Consumed {
			t.Fatalf("ConsumeAllowOnce(missing) = %+v, err=%v", miss, err)
		}

		// Invalid action on consume fails closed.
		var recErr *ReceiptError
		if _, err := ConsumeAllowOnce(ctx, repo, "invalid", AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn}); !errors.As(err, &recErr) {
			t.Errorf("ConsumeAllowOnce(invalid action) err = %v, want *ReceiptError", err)
		}

		// Grant scoped to lead-edit with explicit 5m TTL.
		granted, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionLeadEdit,
			Reason:  "owner approved hotfix",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("GrantAllowOnce(lead-edit): %v", err)
		}
		if !granted.OK || !granted.Granted || granted.Consumed || granted.Token == nil {
			t.Fatalf("unexpected GrantAllowOnce result: %+v", granted)
		}
		if granted.Token.Action != AllowActionLeadEdit || granted.Token.ExpiresAt != "2026-12-19T23:05:00Z" {
			t.Errorf("unexpected token fields: %+v", granted.Token)
		}

		// Action mismatch must NOT consume or delete the token.
		mismatch, err := ConsumeAllowOnce(ctx, repo, AllowActionGitMutate, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !mismatch.OK || mismatch.Consumed {
			t.Fatalf("ConsumeAllowOnce(mismatch) = %+v, err=%v", mismatch, err)
		}
		if _, statErr := os.Stat(granted.TokenPath); statErr != nil {
			t.Fatalf("mismatch must leave allow_once.json intact: %v", statErr)
		}

		// Matching action consumes token once and removes file.
		consumed, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil {
			t.Fatalf("ConsumeAllowOnce(match): %v", err)
		}
		if !consumed.OK || !consumed.Consumed || consumed.Token == nil || consumed.Token.Reason != "owner approved hotfix" {
			t.Fatalf("unexpected ConsumeAllowOnce(match): %+v", consumed)
		}
		if _, statErr := os.Stat(granted.TokenPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected allow_once.json removed after consume, statErr=%v", statErr)
		}

		// Second consume returns Consumed=false (strict single-use).
		second, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !second.OK || second.Consumed {
			t.Fatalf("ConsumeAllowOnce(second) = %+v, err=%v", second, err)
		}

		// Default Action ("all") and default TTL (10m) match any valid action.
		allGranted, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Reason:  "owner approved protected file update",
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("GrantAllowOnce(default all): %v", err)
		}
		if allGranted.Token.Action != AllowActionAll || allGranted.Token.ExpiresAt != "2026-12-19T23:10:00Z" {
			t.Errorf("default grant token = %+v, want action=all expires_at=23:10:00Z", allGranted.Token)
		}
		consAll, err := ConsumeAllowOnce(ctx, repo, AllowActionProtectedFile, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !consAll.OK || !consAll.Consumed {
			t.Fatalf("ConsumeAllowOnce(all -> protected-file) = %+v, err=%v", consAll, err)
		}

		// Expired token is cleaned up and returns Consumed=false.
		expGranted, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionAll,
			Reason:  "short lived",
			TTL:     2 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("GrantAllowOnce(expiry): %v", err)
		}
		expiredNow := func() time.Time { return now.Add(2 * time.Minute) }
		expRes, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg, Now: expiredNow})
		if err != nil || !expRes.OK || expRes.Consumed {
			t.Fatalf("ConsumeAllowOnce(expired) = %+v, err=%v", expRes, err)
		}
		if _, statErr := os.Stat(expGranted.TokenPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected expired allow_once.json deleted, statErr=%v", statErr)
		}
	})

	t.Run("verify_receipt_with_head_ref", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "standard", "auto")

		// Commit 1: stamp all required passes cleanly.
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"c1\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "commit 1")
		commit1SHA := runGit(t, repo, "rev-parse", "HEAD")

		hash1, zero1, err := ComputeNonExemptTreeHash(ctx, repo, "main", commit1SHA, cfg)
		if err != nil || zero1 {
			t.Fatalf("ComputeNonExemptTreeHash(commit1): hash=%q zero=%v err=%v", hash1, zero1, err)
		}
		required := ComputeRequiredReviewPasses(false, false, false, false, cfg.Profile)
		if _, err := RecordPendingReceipt(repo, "main", commit1SHA, hash1, false, required, cfg, config.ResolveOptions{HomeDir: home}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassCodeReview, AgentID: "rev-1", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef: "main", Pass: PassTriage, AgentID: "tri-1", Findings: 0, HomeDir: home, Config: cfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}

		// Commit 2: un-swept code change advances HEAD.
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"c2\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "commit 2 unswept")
		commit2SHA := runGit(t, repo, "rev-parse", "HEAD")

		// Default HEAD (commit2) fails; explicit HeadRef=commit1SHA passes!
		resHead, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt(HEAD): %v", err)
		}
		if resHead.OK || resHead.HeadSHA != commit2SHA {
			t.Fatalf("expected HEAD verify FAIL at commit2=%s, got %+v", commit2SHA, resHead)
		}

		resOlder, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HeadRef: commit1SHA, HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("VerifyReceipt(commit1SHA): %v", err)
		}
		if !resOlder.OK || resOlder.HeadSHA != commit1SHA || resOlder.NonExemptTreeHash != hash1 {
			t.Fatalf("expected commit1SHA verify PASS, got %+v", resOlder)
		}

		// Option-like HeadRef fails closed with *ReceiptError.
		var recErr *ReceiptError
		if _, err := VerifyReceipt(ctx, repo, VerifyOptions{BaseRef: "main", HeadRef: "--upload-pack=evil", HomeDir: home, Config: cfg}); !errors.As(err, &recErr) {
			t.Errorf("VerifyReceipt(option HeadRef) err = %v, want *ReceiptError", err)
		}
	})

	t.Run("secret_redaction_and_marshal_json_no_escape", func(t *testing.T) {
		t.Parallel()
		const secret = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		const html = "<script>&>"
		mixed := secret + " " + html

		marshalers := []struct {
			name string
			m    json.Marshaler
		}{
			{"FreezeState", FreezeState{SchemaVersion: 1, RepoRoot: mixed, Branch: mixed, HeadSHA: mixed, NonExemptTreeHash: mixed, FrozenAt: mixed, Reason: mixed}},
			{"FreezeOptions", FreezeOptions{BaseRef: mixed, Reason: mixed, HomeDir: mixed}},
			{"FreezeResult", FreezeResult{OK: true, Mode: mixed, Active: true, Action: mixed, FreezePath: mixed, State: &FreezeState{SchemaVersion: 1, Reason: mixed}}},
			{"AllowOnceToken", AllowOnceToken{SchemaVersion: 1, Action: mixed, Reason: mixed, CreatedAt: mixed, ExpiresAt: mixed}},
			{"AllowOnceOptions", AllowOnceOptions{Action: mixed, Reason: mixed, TTL: 5 * time.Minute, HomeDir: mixed}},
			{"AllowOnceResult", AllowOnceResult{OK: true, Mode: mixed, Granted: true, TokenPath: mixed, Token: &AllowOnceToken{SchemaVersion: 1, Reason: mixed}}},
			{"VerifyOptions", VerifyOptions{BaseRef: mixed, HeadRef: mixed, HomeDir: mixed}},
		}

		for _, tc := range marshalers {
			raw, err := tc.m.MarshalJSON()
			if err != nil {
				t.Errorf("%s.MarshalJSON(): %v", tc.name, err)
				continue
			}
			if !json.Valid(raw) {
				t.Errorf("%s.MarshalJSON() invalid JSON: %s", tc.name, string(raw))
				continue
			}
			s := string(raw)
			if strings.Contains(s, secret) {
				t.Errorf("%s.MarshalJSON() leaked raw secret: %s", tc.name, s)
			}
			if !strings.Contains(s, "REDACTED") {
				t.Errorf("%s.MarshalJSON() missing REDACTED marker: %s", tc.name, s)
			}
			for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
				if strings.Contains(s, esc) {
					t.Errorf("%s.MarshalJSON() HTML-escaped output (%s): %s", tc.name, esc, s)
				}
			}
			if !strings.Contains(s, html) {
				t.Errorf("%s.MarshalJSON() did not preserve unescaped %q: %s", tc.name, html, s)
			}
		}
	})
}
