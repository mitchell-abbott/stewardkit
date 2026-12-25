package sweepreceipt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

		// AllowActionArchitectSpec is a valid single-use action distinct from lead-edit.
		archGranted, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionArchitectSpec,
			Reason:  "owner approved spec bypass",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil || !archGranted.OK || archGranted.Token.Action != AllowActionArchitectSpec {
			t.Fatalf("GrantAllowOnce(architect-spec) = %+v, err=%v", archGranted, err)
		}
		archMismatch, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !archMismatch.OK || archMismatch.Consumed {
			t.Fatalf("ConsumeAllowOnce(lead-edit against architect-spec) = %+v, err=%v", archMismatch, err)
		}
		archConsumed, err := ConsumeAllowOnce(ctx, repo, AllowActionArchitectSpec, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !archConsumed.OK || !archConsumed.Consumed {
			t.Fatalf("ConsumeAllowOnce(architect-spec) = %+v, err=%v", archConsumed, err)
		}
		archSecond, err := ConsumeAllowOnce(ctx, repo, AllowActionArchitectSpec, AllowOnceOptions{HomeDir: home, Config: cfg, Now: nowFn})
		if err != nil || !archSecond.OK || archSecond.Consumed {
			t.Fatalf("ConsumeAllowOnce(architect-spec second) = %+v, err=%v", archSecond, err)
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
		required := ComputeRequiredReviewPasses(false, false, false, false, false, false, cfg.Profile)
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
			{"FreezeOptions", FreezeOptions{BaseRef: mixed, Branch: mixed, HeadSHA: mixed, NonExemptTreeHash: mixed, Reason: mixed, HomeDir: mixed}},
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

	t.Run("pre_resolved_freeze_options_parity_and_validation", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc Hello() string { return \"preresolved\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "commit for pre-resolved freeze")
		headSHA := runGit(t, repo, "rev-parse", "HEAD")

		treeHash, zeroChange, err := ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil || zeroChange {
			t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zeroChange, err)
		}

		fixedNow := time.Date(2026, 12, 19, 23, 15, 0, 0, time.UTC)
		nowFn := func() time.Time { return fixedNow }

		// 1. Live vs pre-resolved parity.
		liveRes, err := AcquireFreeze(ctx, repo, FreezeOptions{
			BaseRef: "main",
			Reason:  "parity check",
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("AcquireFreeze(live): %v", err)
		}
		liveState := *liveRes.State
		if _, err := ReleaseFreeze(ctx, repo, FreezeOptions{HomeDir: home, Config: cfg}); err != nil {
			t.Fatalf("ReleaseFreeze: %v", err)
		}

		preRes, err := AcquireFreeze(ctx, repo, FreezeOptions{
			BaseRef:           "main",
			Branch:            "feat/demo",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Reason:            "parity check",
			HomeDir:           home,
			Config:            cfg,
			Now:               nowFn,
		})
		if err != nil {
			t.Fatalf("AcquireFreeze(pre-resolved): %v", err)
		}
		if preRes.State == nil || *preRes.State != liveState {
			t.Fatalf("pre-resolved FreezeState mismatch:\n got=%+v\nwant=%+v", preRes.State, liveState)
		}
		if _, err := ReleaseFreeze(ctx, repo, FreezeOptions{HomeDir: home, Config: cfg}); err != nil {
			t.Fatalf("ReleaseFreeze(after pre-resolved): %v", err)
		}

		// 2. Zero git subprocesses proof: non-git directory succeeds with valid pre-resolved fields.
		nonGitDir := t.TempDir()
		nonGitRes, err := AcquireFreeze(ctx, nonGitDir, FreezeOptions{
			Branch:            "feat/no-git",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Reason:            "zero-git-spawn proof",
			HomeDir:           home,
			Config:            cfg,
			Now:               nowFn,
		})
		if err != nil {
			t.Fatalf("AcquireFreeze(non-git with pre-resolved fields) should spawn 0 git subprocesses, got err: %v", err)
		}
		if !nonGitRes.Active || nonGitRes.State == nil || nonGitRes.State.Branch != "feat/no-git" || nonGitRes.State.HeadSHA != headSHA || nonGitRes.State.NonExemptTreeHash != treeHash {
			t.Fatalf("unexpected non-git pre-resolved FreezeResult: %+v", nonGitRes)
		}

		// 3. Fail-closed validation when either HeadSHA or NonExemptTreeHash is set.
		badCases := []struct {
			name string
			opts FreezeOptions
		}{
			{
				name: "head_sha_without_tree_hash",
				opts: FreezeOptions{HeadSHA: headSHA, Branch: "feat/demo", HomeDir: home, Config: cfg},
			},
			{
				name: "tree_hash_without_head_sha",
				opts: FreezeOptions{NonExemptTreeHash: treeHash, Branch: "feat/demo", HomeDir: home, Config: cfg},
			},
			{
				name: "invalid_head_sha",
				opts: FreezeOptions{HeadSHA: "--upload-pack=evil", NonExemptTreeHash: treeHash, Branch: "feat/demo", HomeDir: home, Config: cfg},
			},
			{
				name: "invalid_tree_hash",
				opts: FreezeOptions{HeadSHA: headSHA, NonExemptTreeHash: "not-a-sha256", Branch: "feat/demo", HomeDir: home, Config: cfg},
			},
			{
				name: "uppercase_tree_hash_rejected",
				opts: FreezeOptions{HeadSHA: headSHA, NonExemptTreeHash: strings.ToUpper(treeHash), Branch: "feat/demo", HomeDir: home, Config: cfg},
			},
			{
				name: "option_like_branch_rejected",
				opts: FreezeOptions{HeadSHA: headSHA, NonExemptTreeHash: treeHash, Branch: "--evil", HomeDir: home, Config: cfg},
			},
			{
				name: "branch_with_newline_rejected",
				opts: FreezeOptions{HeadSHA: headSHA, NonExemptTreeHash: treeHash, Branch: "feat/bad\nbranch", HomeDir: home, Config: cfg},
			},
		}
		for _, tc := range badCases {
			var recErr *ReceiptError
			if _, err := AcquireFreeze(ctx, repo, tc.opts); !errors.As(err, &recErr) {
				t.Errorf("%s: AcquireFreeze err = %v, want *ReceiptError", tc.name, err)
			}
		}
		afterBad, err := ReadFreezeState(ctx, repo, FreezeOptions{HomeDir: home, Config: cfg})
		if err != nil {
			t.Fatalf("ReadFreezeState(after invalid cases): %v", err)
		}
		if afterBad.Active {
			t.Fatalf("expected no active_freeze.json created by rejected pre-resolved cases: %+v", afterBad)
		}
	})

	t.Run("verify_pre_commit_fix_verify", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")

		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nfunc FixVerify() string { return \"v1\" }\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "commit for fix-verify tests")
		headSHA := runGit(t, repo, "rev-parse", "HEAD")
		baseSHA := runGit(t, repo, "rev-parse", "main")

		treeHash, zeroChange, err := ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
		if err != nil || zeroChange {
			t.Fatalf("ComputeNonExemptTreeHash: hash=%q zero=%v err=%v", treeHash, zeroChange, err)
		}
		storeDir, err := ResolveReceiptStoreDir(repo, config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveReceiptStoreDir: %v", err)
		}
		receiptPath := filepath.Join(storeDir, treeHash+".json")

		// 1. Missing receipt -> (false, clear detail, nil).
		verified, detail, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg,
		})
		if err != nil || verified || detail == "" {
			t.Fatalf("VerifyPreCommitFixVerify(missing receipt) = (%v, %q, %v), want (false, non-empty, nil)", verified, detail, err)
		}

		// 2. Valid --pre-commit fix-verify stamp -> (true, detail, nil).
		validSibs := 1
		if _, err := StampPass(ctx, repo, StampOptions{
			BaseRef:         "main",
			Pass:            PassFixVerify,
			AgentID:         "triager-1",
			LoadedSkill:     "triage",
			ModelTier:       config.ModelTierFlagship,
			Effort:          config.EffortHigh,
			Findings:        0,
			SeverityTally:   "0/0/0/0",
			PreCommit:       true,
			SiblingsChecked: &validSibs,
			HomeDir:         home,
			Config:          cfg,
		}); err != nil {
			t.Fatalf("StampPass(valid pre-commit fix-verify): %v", err)
		}
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{
			BaseRef: "main", HomeDir: home, Config: cfg,
		})
		if err != nil || !verified || !strings.Contains(detail, "verified pre-commit fix-verify stamp") {
			t.Fatalf("VerifyPreCommitFixVerify(valid) = (%v, %q, %v), want (true, verified..., nil)", verified, detail, err)
		}

		// 2b. PreResolvedGit path matches live path.
		verifiedPre, detailPre, err := VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Config:  cfg,
			PreResolvedGit: &PreResolvedGit{
				GitToplevel: repo,
				BaseRef:     "main",
				DiffBase:    baseSHA,
				HeadSHA:     headSHA,
			},
		})
		if err != nil || !verifiedPre || detailPre != detail {
			t.Fatalf("VerifyPreCommitFixVerify(PreResolvedGit) = (%v, %q, %v), want (true, %q, nil)", verifiedPre, detailPre, err, detail)
		}

		// 3. Receipt missing fix-verify stamp (only code-review) -> (false, detail, nil).
		writeRawReceipt := func(rec SweepReceipt) {
			t.Helper()
			raw, merr := rec.MarshalJSON()
			if merr != nil {
				t.Fatalf("MarshalJSON: %v", merr)
			}
			if werr := os.WriteFile(receiptPath, raw, 0o600); werr != nil {
				t.Fatalf("WriteFile(%s): %v", receiptPath, werr)
			}
		}

		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassCodeReview, AgentID: "rev-1", Findings: 0},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || verified || !strings.Contains(detail, "missing") {
			t.Fatalf("VerifyPreCommitFixVerify(missing stamp) = (%v, %q, %v), want (false, missing..., nil)", verified, detail, err)
		}

		// 4. Non-pre-commit fix-verify stamp rejected.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 0, PreCommit: false},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || verified || detail == "" {
			t.Fatalf("VerifyPreCommitFixVerify(PreCommit=false) = (%v, %q, %v), want (false, non-empty, nil)", verified, detail, err)
		}

		// 5. Wrong schema_version -> fails closed with *ReceiptError.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     99,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 0, PreCommit: true},
			},
		})
		var recErr *ReceiptError
		verified, _, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if verified || !errors.As(err, &recErr) {
			t.Fatalf("VerifyPreCommitFixVerify(bad schema_version) = (%v, err=%v), want (false, *ReceiptError)", verified, err)
		}

		// 6. Mismatched non_exempt_tree_hash -> fails closed with *ReceiptError.
		otherHash := strings.Repeat("a", 64)
		if otherHash == treeHash {
			otherHash = strings.Repeat("b", 64)
		}
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: otherHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 0, PreCommit: true},
			},
		})
		verified, _, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if verified || !errors.As(err, &recErr) {
			t.Fatalf("VerifyPreCommitFixVerify(mismatched tree hash) = (%v, err=%v), want (false, *ReceiptError)", verified, err)
		}

		// 7. Last-write-wins: older clean + newer dirty (findings > 0) -> rejected.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 0, PreCommit: true},
				{Pass: PassFixVerify, AgentID: "triager-2", Findings: 2, PreCommit: true},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || verified || !strings.Contains(detail, "2 finding") {
			t.Fatalf("VerifyPreCommitFixVerify(older clean + newer dirty) = (%v, %q, %v), want (false, findings..., nil)", verified, detail, err)
		}

		// 7b. Last-write-wins: older clean + newer non-zero severity_tally -> rejected.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 0, SeverityTally: "0/0/0/0", PreCommit: true},
				{Pass: PassFixVerify, AgentID: "triager-2", Findings: 0, SeverityTally: "0/1/0/0", PreCommit: true},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || verified || !strings.Contains(detail, "severity_tally") {
			t.Fatalf("VerifyPreCommitFixVerify(newer non-zero severity_tally) = (%v, %q, %v), want (false, severity_tally..., nil)", verified, detail, err)
		}

		// 7c. Last-write-wins: older dirty + newer clean -> accepted.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "triager-1", Findings: 3, PreCommit: true, StagedTreeHash: emptySHA256Hex},
				{Pass: PassFixVerify, AgentID: "triager-2", LoadedSkill: "triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, SeverityTally: "0/0/0/0", PreCommit: true, StagedTreeHash: emptySHA256Hex, SiblingsChecked: &validSibs},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || !verified {
			t.Fatalf("VerifyPreCommitFixVerify(older dirty + newer clean) = (%v, %q, %v), want (true, ..., nil)", verified, detail, err)
		}

		// 8. Empty agent_id rejected under subagents (Hard Ban #3), allowed under single-agent.
		writeRawReceipt(SweepReceipt{
			SchemaVersion:     CurrentSchemaVersion,
			BaseRef:           "main",
			HeadSHA:           headSHA,
			NonExemptTreeHash: treeHash,
			Stamps: []PassStamp{
				{Pass: PassFixVerify, AgentID: "   ", LoadedSkill: "triage", ModelTier: config.ModelTierFlagship, Effort: config.EffortHigh, Findings: 0, PreCommit: true, StagedTreeHash: emptySHA256Hex, SiblingsChecked: &validSibs},
			},
		})
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: cfg})
		if err != nil || verified || !strings.Contains(detail, "agent_id") {
			t.Fatalf("VerifyPreCommitFixVerify(empty agent_id under subagents) = (%v, %q, %v), want (false, agent_id..., nil)", verified, detail, err)
		}

		singleCfg := *cfg
		singleCfg.OrchestrationMode = "single-agent"
		verified, detail, err = VerifyPreCommitFixVerify(ctx, repo, VerifyOptions{BaseRef: "main", HomeDir: home, Config: &singleCfg})
		if err != nil || !verified {
			t.Fatalf("VerifyPreCommitFixVerify(empty agent_id under single-agent) = (%v, %q, %v), want (true, ..., nil)", verified, detail, err)
		}

		// 9. ModeExcluded -> (false, excluded detail, nil) with zero I/O.
		exclCfg := *cfg
		exclCfg.Mode = config.ModeExcluded
		verified, detail, err = VerifyPreCommitFixVerify(ctx, t.TempDir(), VerifyOptions{HomeDir: home, Config: &exclCfg})
		if err != nil || verified || !strings.Contains(detail, "excluded") {
			t.Fatalf("VerifyPreCommitFixVerify(ModeExcluded) = (%v, %q, %v), want (false, excluded..., nil)", verified, detail, err)
		}
	})

	t.Run("global_mode_subdir_store_normalization_and_excluded_sub_isolation", func(t *testing.T) {
		t.Parallel()
		repo, home, _ := initTestRepo(t, "strict", "subagents")
		sub := filepath.Join(repo, "nested", "sub")
		excludedSub := filepath.Join(repo, "excluded_sub")
		writeTestFile(t, filepath.Join(sub, "mod.go"), "package sub\n\nfunc Val() int { return 1 }\n")
		writeTestFile(t, filepath.Join(excludedSub, "skip.go"), "package skip\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "add global mode subdirs")

		resolvedRepo, err := filepath.EvalSymlinks(repo)
		if err != nil {
			t.Fatalf("EvalSymlinks(repo): %v", err)
		}
		resolvedExcludedSub, err := filepath.EvalSymlinks(excludedSub)
		if err != nil {
			t.Fatalf("EvalSymlinks(excludedSub): %v", err)
		}

		// Configure user-level projectless.exclude_paths = [resolvedExcludedSub].
		userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		userCfgBody := fmt.Sprintf("[stewardkit]\nschema_version = 1\n\n[stewardkit.projectless]\nexclude_paths = [%q]\n", resolvedExcludedSub)
		writeTestFile(t, userCfgPath, userCfgBody)

		fixedNow := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return fixedNow }

		// 1a. AcquireFreeze from <globalRepo>/nested/sub -> ReadFreezeState & ReleaseFreeze at <globalRepo>.
		acqFromSub, err := AcquireFreeze(ctx, sub, FreezeOptions{
			BaseRef: "main",
			Reason:  "global subdir freeze",
			HomeDir: home,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("AcquireFreeze(sub): %v", err)
		}
		if !acqFromSub.OK || !acqFromSub.Active || acqFromSub.Mode != config.ModeGlobal || acqFromSub.State == nil {
			t.Fatalf("unexpected AcquireFreeze(sub): %+v", acqFromSub)
		}
		if acqFromSub.State.RepoRoot != resolvedRepo {
			t.Errorf("AcquireFreeze(sub) State.RepoRoot = %q, want %q", acqFromSub.State.RepoRoot, resolvedRepo)
		}

		rdAtRoot, err := ReadFreezeState(ctx, repo, FreezeOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ReadFreezeState(repo): %v", err)
		}
		if !rdAtRoot.OK || !rdAtRoot.Active || rdAtRoot.FreezePath != acqFromSub.FreezePath {
			t.Fatalf("ReadFreezeState(repo) did not match sub freeze: got=%+v wantPath=%q", rdAtRoot, acqFromSub.FreezePath)
		}

		relAtRoot, err := ReleaseFreeze(ctx, repo, FreezeOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ReleaseFreeze(repo): %v", err)
		}
		if !relAtRoot.OK || relAtRoot.Active || relAtRoot.Action != FreezeActionReleased || relAtRoot.FreezePath != acqFromSub.FreezePath {
			t.Fatalf("ReleaseFreeze(repo) unexpected: %+v", relAtRoot)
		}

		// 1b. AcquireFreeze at <globalRepo> -> readable and releasable from <globalRepo>/nested/sub.
		acqAtRoot, err := AcquireFreeze(ctx, repo, FreezeOptions{
			BaseRef: "main",
			Reason:  "global root freeze",
			HomeDir: home,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("AcquireFreeze(repo): %v", err)
		}
		rdFromSub, err := ReadFreezeState(ctx, sub, FreezeOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ReadFreezeState(sub): %v", err)
		}
		if !rdFromSub.OK || !rdFromSub.Active || rdFromSub.FreezePath != acqAtRoot.FreezePath {
			t.Fatalf("ReadFreezeState(sub) did not match root freeze: got=%+v wantPath=%q", rdFromSub, acqAtRoot.FreezePath)
		}

		// 2. GrantAllowOnce from <globalRepo>/nested/sub -> ConsumeAllowOnce at <globalRepo> (and vice versa).
		grantedSub, err := GrantAllowOnce(ctx, sub, AllowOnceOptions{
			Action:  AllowActionLeadEdit,
			Reason:  "global subdir allow-once",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Now:     nowFn,
		})
		if err != nil {
			t.Fatalf("GrantAllowOnce(sub): %v", err)
		}
		if !grantedSub.OK || !grantedSub.Granted || grantedSub.Mode != config.ModeGlobal {
			t.Fatalf("unexpected GrantAllowOnce(sub): %+v", grantedSub)
		}

		// 3. Excluded subdir inside Global Mode git repo MUST respect ModeExcluded and NEVER touch <globalRepo>'s store!
		var recErr *ReceiptError
		if _, err := AcquireFreeze(ctx, excludedSub, FreezeOptions{BaseRef: "main", Reason: "nope", HomeDir: home, Now: nowFn}); !errors.As(err, &recErr) {
			t.Errorf("AcquireFreeze(excluded_sub) err = %v, want *ReceiptError", err)
		}
		if _, err := ReleaseFreeze(ctx, excludedSub, FreezeOptions{HomeDir: home}); !errors.As(err, &recErr) {
			t.Errorf("ReleaseFreeze(excluded_sub) err = %v, want *ReceiptError", err)
		}
		rdExcl, err := ReadFreezeState(ctx, excludedSub, FreezeOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ReadFreezeState(excluded_sub) unexpected err: %v", err)
		}
		if !rdExcl.OK || rdExcl.Mode != config.ModeExcluded || rdExcl.Active || rdExcl.Action != FreezeActionExcluded {
			t.Errorf("ReadFreezeState(excluded_sub) = %+v, want Mode=excluded Active=false Action=excluded", rdExcl)
		}
		if _, err := GrantAllowOnce(ctx, excludedSub, AllowOnceOptions{Action: AllowActionLeadEdit, Reason: "nope", HomeDir: home, Now: nowFn}); !errors.As(err, &recErr) {
			t.Errorf("GrantAllowOnce(excluded_sub) err = %v, want *ReceiptError", err)
		}
		consExcl, err := ConsumeAllowOnce(ctx, excludedSub, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Now: nowFn})
		if err != nil {
			t.Fatalf("ConsumeAllowOnce(excluded_sub) unexpected err: %v", err)
		}
		if !consExcl.OK || consExcl.Mode != config.ModeExcluded || consExcl.Consumed {
			t.Errorf("ConsumeAllowOnce(excluded_sub) = %+v, want Mode=excluded Consumed=false", consExcl)
		}

		// Confirm <globalRepo>'s active freeze and allow-once token remained completely untouched!
		rdStillFrozen, err := ReadFreezeState(ctx, repo, FreezeOptions{HomeDir: home})
		if err != nil || !rdStillFrozen.Active {
			t.Fatalf("expected <globalRepo> freeze to remain active after excluded_sub operations: res=%+v err=%v", rdStillFrozen, err)
		}
		consAtRoot, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{HomeDir: home, Now: nowFn})
		if err != nil || !consAtRoot.OK || !consAtRoot.Consumed || consAtRoot.TokenPath != grantedSub.TokenPath {
			t.Fatalf("ConsumeAllowOnce(repo) did not match sub grant after excluded_sub operations: res=%+v err=%v", consAtRoot, err)
		}

		// Release root freeze from <globalRepo>/nested/sub.
		relFromSub, err := ReleaseFreeze(ctx, sub, FreezeOptions{HomeDir: home})
		if err != nil || !relFromSub.OK || relFromSub.Active || relFromSub.Action != FreezeActionReleased || relFromSub.FreezePath != acqAtRoot.FreezePath {
			t.Fatalf("ReleaseFreeze(sub) unexpected: res=%+v err=%v", relFromSub, err)
		}
	})

	t.Run("acquire_freeze_and_hash_redact_secret_in_missing_repo_path", func(t *testing.T) {
		t.Parallel()
		_, home, cfg := initTestRepo(t, "strict", "subagents")
		const synthToken = "ghp_" + "1234567890abcdef1234567890abcdef1234"
		missingSecretPath := filepath.Join(t.TempDir(), "missing-"+synthToken)

		_, err := AcquireFreeze(ctx, missingSecretPath, FreezeOptions{
			BaseRef: "main",
			Reason:  "redaction check",
			HomeDir: home,
			Config:  cfg,
		})
		if err == nil {
			t.Fatalf("AcquireFreeze(missingSecretPath) unexpectedly succeeded")
		}
		if strings.Contains(err.Error(), synthToken) {
			t.Errorf("AcquireFreeze leaked raw secret token in error: %q", err.Error())
		}

		_, _, hashErr := ComputeNonExemptTreeHash(ctx, missingSecretPath, "main", "HEAD", cfg)
		if hashErr == nil {
			t.Fatalf("ComputeNonExemptTreeHash(missingSecretPath) unexpectedly succeeded")
		}
		if strings.Contains(hashErr.Error(), synthToken) {
			t.Errorf("ComputeNonExemptTreeHash leaked raw secret token in error: %q", hashErr.Error())
		}
	})

	t.Run("SEC2_freeze_and_allow_once_reason_bounds", func(t *testing.T) {
		t.Parallel()
		repo, home, cfg := initTestRepo(t, "strict", "subagents")
		fixedNow := time.Date(2026, 12, 24, 19, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return fixedNow }

		tooLongReason := strings.Repeat("r", maxReasonRunes+1)
		var recErr *ReceiptError

		// Oversized AcquireFreeze Reason (>2048 runes) fails closed cleanly.
		if _, err := AcquireFreeze(ctx, repo, FreezeOptions{
			BaseRef: "main",
			Reason:  tooLongReason,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		}); !errors.As(err, &recErr) || !strings.Contains(err.Error(), "freeze reason exceeds maximum length") {
			t.Fatalf("AcquireFreeze(>maxReasonRunes) err = %v, want *ReceiptError exceeding max length", err)
		}
		rdFreeze, err := ReadFreezeState(ctx, repo, FreezeOptions{HomeDir: home, Config: cfg})
		if err != nil || rdFreeze.Active {
			t.Fatalf("ReadFreezeState after rejected AcquireFreeze = (%+v, %v), want inactive", rdFreeze, err)
		}

		// Oversized GrantAllowOnce Reason (>2048 runes) fails closed cleanly.
		if _, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionLeadEdit,
			Reason:  tooLongReason,
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		}); !errors.As(err, &recErr) || !strings.Contains(err.Error(), "allow-once reason exceeds maximum length") {
			t.Fatalf("GrantAllowOnce(>maxReasonRunes) err = %v, want *ReceiptError exceeding max length", err)
		}

		// Max-allowed GrantAllowOnce (2048-rune multi-byte UTF-8 Reason) succeeds and
		// remains consumable via ConsumeAllowOnce with CallFingerprint persistence.
		maxAllowedReason := strings.Repeat("🔑", maxReasonRunes)
		granted, err := GrantAllowOnce(ctx, repo, AllowOnceOptions{
			Action:  AllowActionLeadEdit,
			Reason:  maxAllowedReason,
			TTL:     5 * time.Minute,
			HomeDir: home,
			Config:  cfg,
			Now:     nowFn,
		})
		if err != nil || !granted.OK || !granted.Granted {
			t.Fatalf("GrantAllowOnce(maxReasonRunes) = (%+v, %v), want OK+Granted", granted, err)
		}
		fp := "call-fp-sec2-max-reason"
		consumed, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{
			CallFingerprint: fp,
			HomeDir:         home,
			Config:          cfg,
			Now:             func() time.Time { return fixedNow.Add(time.Second) },
		})
		if err != nil || !consumed.OK || !consumed.Consumed {
			t.Fatalf("ConsumeAllowOnce(maxReasonRunes) = (%+v, %v), want OK+Consumed", consumed, err)
		}
		fi, err := os.Stat(consumed.TokenPath)
		if err != nil {
			t.Fatalf("Stat(allow_once.json): %v", err)
		}
		if fi.Size() > maxReceiptBytes {
			t.Fatalf("consumed allow_once.json size = %d, want <= %d", fi.Size(), maxReceiptBytes)
		}
		// Duplicate-hook grace re-consume also reads cleanly.
		consumedDup, err := ConsumeAllowOnce(ctx, repo, AllowActionLeadEdit, AllowOnceOptions{
			CallFingerprint: fp,
			HomeDir:         home,
			Config:          cfg,
			Now:             func() time.Time { return fixedNow.Add(2 * time.Second) },
		})
		if err != nil || !consumedDup.OK || !consumedDup.Consumed {
			t.Fatalf("ConsumeAllowOnce(duplicate grace) = (%+v, %v), want OK+Consumed", consumedDup, err)
		}
	})
}
