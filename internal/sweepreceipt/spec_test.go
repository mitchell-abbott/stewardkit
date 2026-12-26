package sweepreceipt

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func validArchitectSpecMarkdown(componentBody, hardBlockerBody string) string {
	if componentBody == "" {
		componentBody = "- Edit `internal/mdutil/mdutil.go` and `./internal/sweepreceipt/spec.go:42`\n- `New internal/ packages:` None\n"
	}
	if hardBlockerBody == "" {
		hardBlockerBody = "- Gate E: PASS\n- No hand-rolled grammar parsers: PASS\n- **Open Decisions / Unvetted Dependencies:** None\n"
	}
	return strings.Join([]string{
		"# Architect Spec: Feature X",
		"",
		"## Component & File Map",
		componentBody,
		"## Interface & Invariant Contracts",
		"- Export `ValidateArchitectSpec` with deterministic validation.",
		"",
		"## Statechart & Failure Modes",
		"- Stateless — N/A; fail closed on invalid UTF-8 or oversize input.",
		"",
		"## Sibling-Sink Inventory",
		"- `internal/sweepreceipt/spec.go`, `internal/sweepreceipt/spec_store.go`.",
		"",
		"## Hard-Blocker & Trust-Boundary Check",
		hardBlockerBody,
		"## Work Slices & Test Matrix",
		"- Slice 1B: `go test -race -count=1 ./internal/mdutil ./internal/sweepreceipt`.",
		"",
	}, "\n")
}

func makeSpecTestRepo(t *testing.T) (repoRoot string, homeDir string, resolveOpts config.ResolveOptions) {
	t.Helper()
	repoRoot = t.TempDir()
	homeDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, "internal", "mdutil"), 0o755); err != nil {
		t.Fatalf("mkdir internal/mdutil: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoRoot, "internal", "sweepreceipt"), 0o755); err != nil {
		t.Fatalf("mkdir internal/sweepreceipt: %v", err)
	}
	resolveOpts = config.ResolveOptions{
		HomeDir: homeDir,
		Env: map[string]string{
			"XDG_STATE_HOME": filepath.Join(homeDir, ".local", "state"),
			"LOCALAPPDATA":   filepath.Join(homeDir, "AppData", "Local"),
		},
	}
	return repoRoot, homeDir, resolveOpts
}

func seedArchitectSpawn(t *testing.T, repoRoot, mode string, resolveOpts config.ResolveOptions, ts time.Time, model, tier, effort string) {
	t.Helper()
	if model == "" {
		model = "test-architect-model"
	}
	if err := RecordObservedSpawn(repoRoot, mode, ObservedSpawnEntry{
		Timestamp:      ts.UTC().Format(time.RFC3339Nano),
		Domain:         "architect",
		LoadedSkill:    ".stewardkit/specialists/architect/SKILL.md",
		Model:          model,
		ResolvedTier:   tier,
		ResolvedEffort: effort,
	}, resolveOpts); err != nil {
		t.Fatalf("RecordObservedSpawn(architect): %v", err)
	}
}

func TestReadSpecFileBoundedSecurity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	t.Run("valid_file", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(dir, "valid.md")
		want := validArchitectSpecMarkdown("", "")
		if err := os.WriteFile(p, []byte(want), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		got, err := ReadSpecFileBounded(p)
		if err != nil {
			t.Fatalf("ReadSpecFileBounded: %v", err)
		}
		if got != want {
			t.Fatalf("content mismatch")
		}
	})

	t.Run("rejects_oversize_over_64kib", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(dir, "oversize.md")
		if err := os.WriteFile(p, []byte(strings.Repeat("a", int(MaxArchitectSpecBytes)+1)), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadSpecFileBounded(p); err == nil {
			t.Fatalf("expected error for >64 KiB file")
		}
	})

	t.Run("rejects_nul_byte", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(dir, "nul.md")
		if err := os.WriteFile(p, []byte("hello\x00world"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadSpecFileBounded(p); err == nil || !strings.Contains(err.Error(), "NUL") {
			t.Fatalf("expected NUL error, got %v", err)
		}
	})

	t.Run("rejects_invalid_utf8", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(dir, "badutf8.md")
		if err := os.WriteFile(p, []byte{0xff, 0xfe, 0xfd}, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadSpecFileBounded(p); err == nil {
			t.Fatalf("expected error for invalid UTF-8")
		}
	})

	t.Run("rejects_directory", func(t *testing.T) {
		t.Parallel()
		sub := filepath.Join(dir, "subdir")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if _, err := ReadSpecFileBounded(sub); err == nil {
			t.Fatalf("expected error for directory")
		}
	})

	t.Run("rejects_symlink", func(t *testing.T) {
		t.Parallel()
		target := filepath.Join(dir, "target.md")
		if err := os.WriteFile(target, []byte("ok"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		link := filepath.Join(dir, "link.md")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := ReadSpecFileBounded(link); err == nil {
			t.Fatalf("expected error for symlink")
		}
	})

	t.Run("rejects_fifo_nonblocking", func(t *testing.T) {
		t.Parallel()
		fifo := filepath.Join(dir, "spec.fifo")
		if !makeSpecTestFIFO(t, fifo) {
			t.Skip("FIFO test is POSIX-only")
		}
		if _, err := ReadSpecFileBounded(fifo); err == nil {
			t.Fatalf("expected error for FIFO")
		}
	})

	t.Run("redacts_secrets_in_error_messages", func(t *testing.T) {
		t.Parallel()
		secretToken := "ghp_" + strings.Repeat("A1b2C3d4", 5)
		badPath := filepath.Join(dir, "missing-"+secretToken+".md")
		_, err := ReadSpecFileBounded(badPath)
		if err == nil {
			t.Fatalf("expected error for missing file")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("error leaked secret token: %s", err.Error())
		}
	})
}

func TestValidateArchitectSpec(t *testing.T) {
	t.Parallel()

	repoRoot, _, _ := makeSpecTestRepo(t)
	cfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatalf("DefaultConfigForProfile: %v", err)
	}
	cfg.Bar.ProtectedFiles = []string{"docs/intent.md"}
	cfg.Bar.BlockedNewGlobs = []string{"internal/*lex*/**", "!**/*_test.go"}
	cfg.Bar.RatchetNoGrowthGlobs = []string{"internal/hooks/guard.go"}

	minTier, minEffort := skills.DomainMinFloor("architect")

	t.Run("valid_spec_passes_with_normalized_paths", func(t *testing.T) {
		t.Parallel()
		md := validArchitectSpecMarkdown(
			strings.Join([]string{
				"- Edit `./internal/mdutil/mdutil.go:10-20` and `internal/sweepreceipt/spec.go#L42`",
				"- Update `README.md` and `Makefile`, ignore `ValidateArchitectSpec` and `config.Config` and `go test ./...`",
				"```go",
				"// Fenced code span `docs/intent.md` must be ignored!",
				"```",
				"- **New internal/ packages:** None",
			}, "\n"),
			"",
		)
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{
			ModelTier: minTier,
			Effort:    minEffort,
		})
		if err != nil {
			t.Fatalf("ValidateArchitectSpec error: %v", err)
		}
		if !res.OK {
			t.Fatalf("expected OK=true, got errors=%v", res.Errors)
		}
		if res.OwnerCheckinRequired {
			t.Fatalf("expected OwnerCheckinRequired=false, got reasons=%v", res.OwnerCheckinReasons)
		}
		wantPaths := []string{"Makefile", "README.md", "internal/mdutil/mdutil.go", "internal/sweepreceipt/spec.go"}
		if !reflect.DeepEqual(res.ProposedPaths, wantPaths) {
			t.Errorf("ProposedPaths = %#v, want %#v", res.ProposedPaths, wantPaths)
		}
		if len(res.Warnings) != 0 {
			t.Errorf("expected 0 warnings when floor met, got %v", res.Warnings)
		}
	})

	t.Run("rejects_empty_oversize_nul_invalid_utf8", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{name: "empty", raw: "   \n\t  "},
			{name: "oversize", raw: strings.Repeat("x", int(MaxArchitectSpecBytes)+1)},
			{name: "nul", raw: validArchitectSpecMarkdown("", "") + "\x00"},
			{name: "invalid_utf8", raw: validArchitectSpecMarkdown("", "") + string([]byte{0xff, 0xfe})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := ValidateArchitectSpec(repoRoot, cfg, tc.raw, ValidateSpecOptions{})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if res.OK || len(res.Errors) == 0 {
					t.Fatalf("expected validation failure for %s", tc.name)
				}
			})
		}
	})

	t.Run("rejects_missing_out_of_order_duplicate_and_comment_only_sections", func(t *testing.T) {
		t.Parallel()

		// Missing section
		missing := strings.Replace(validArchitectSpecMarkdown("", ""), "## Sibling-Sink Inventory\n", "", 1)
		res, err := ValidateArchitectSpec(repoRoot, cfg, missing, ValidateSpecOptions{})
		if err != nil || res.OK {
			t.Fatalf("expected missing section failure, got ok=%v err=%v", res.OK, err)
		}

		// Out of order
		outOfOrder := strings.Join([]string{
			"## Interface & Invariant Contracts", "ok",
			"## Component & File Map", "ok",
			"## Statechart & Failure Modes", "ok",
			"## Sibling-Sink Inventory", "ok",
			"## Hard-Blocker & Trust-Boundary Check", "ok",
			"## Work Slices & Test Matrix", "ok",
		}, "\n")
		res, err = ValidateArchitectSpec(repoRoot, cfg, outOfOrder, ValidateSpecOptions{})
		if err != nil || res.OK {
			t.Fatalf("expected out-of-order failure, got ok=%v err=%v", res.OK, err)
		}

		// Duplicate canonical section
		dup := validArchitectSpecMarkdown("", "") + "\n## Work Slices & Test Matrix\nDuplicate\n"
		res, err = ValidateArchitectSpec(repoRoot, cfg, dup, ValidateSpecOptions{})
		if err != nil || res.OK {
			t.Fatalf("expected duplicate section failure, got ok=%v err=%v", res.OK, err)
		}

		// Comment-only body
		commentOnly := strings.Join([]string{
			"## Component & File Map", "<!-- placeholder comment -->",
			"## Interface & Invariant Contracts", "ok",
			"## Statechart & Failure Modes", "ok",
			"## Sibling-Sink Inventory", "ok",
			"## Hard-Blocker & Trust-Boundary Check", "ok",
			"## Work Slices & Test Matrix", "ok",
		}, "\n")
		res, err = ValidateArchitectSpec(repoRoot, cfg, commentOnly, ValidateSpecOptions{})
		if err != nil || res.OK {
			t.Fatalf("expected empty/comment-only section failure, got ok=%v err=%v", res.OK, err)
		}
	})

	t.Run("rejects_embedded_secrets_and_redacts_errors", func(t *testing.T) {
		t.Parallel()
		secret := "ghp_" + strings.Repeat("Z9y8X7w6", 5)
		md := validArchitectSpecMarkdown("- Token: "+secret+"\n", "")
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.OK {
			t.Fatalf("expected failure on embedded secret")
		}
		for _, e := range res.Errors {
			if strings.Contains(e, secret) {
				t.Fatalf("validation error leaked secret: %s", e)
			}
		}
	})

	t.Run("rejects_traversal_and_absolute_paths", func(t *testing.T) {
		t.Parallel()
		md := validArchitectSpecMarkdown(
			"- Bad `../escape.go`, `internal/../secret.go`, `/etc/passwd`, `C:\\Windows\\win.ini`\n",
			"",
		)
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.OK || len(res.Errors) < 4 {
			t.Fatalf("expected 4 path errors, got ok=%v errors=%v", res.OK, res.Errors)
		}
	})

	t.Run("triggers_owner_checkin_on_protected_blocked_ratchet_newpkg_and_open_decisions", func(t *testing.T) {
		t.Parallel()
		md := validArchitectSpecMarkdown(
			strings.Join([]string{
				"- `docs/intent.md`",
				"- `internal/mylexer/lex.go`",
				"- `internal/mylexer/lex_test.go`",
				"- `internal/hooks/guard.go`",
				"- `internal/brandnewpkg/engine.go`",
				"- **New internal/ packages:** `internal/brandnewpkg`",
			}, "\n"),
			"- **Open Decisions / Unvetted Dependencies:** Consider adding github.com/example/dep\n",
		)
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{
			ModelTier: minTier,
			Effort:    minEffort,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !res.OK {
			t.Fatalf("expected OK=true, got errors=%v", res.Errors)
		}
		if !res.OwnerCheckinRequired || !res.HasOpenDecisions {
			t.Fatalf("expected owner checkin & open decisions, got req=%v open=%v reasons=%v",
				res.OwnerCheckinRequired, res.HasOpenDecisions, res.OwnerCheckinReasons)
		}
		joined := strings.Join(res.OwnerCheckinReasons, "\n")
		for _, wantSubstr := range []string{
			"bar.protected_files",
			"bar.blocked_new_globs",
			"bar.ratchet_no_growth_globs",
			`proposed new package/subsystem directory "internal/brandnewpkg"`,
			"spec declares new packages/subsystems",
			"open decisions or unvetted dependencies",
		} {
			if !strings.Contains(joined, wantSubstr) {
				t.Errorf("missing expected owner_checkin_reason %q in:\n%s", wantSubstr, joined)
			}
		}
		// Negated blocked_new_globs (`!**/*_test.go`) must NOT match lex_test.go.
		if strings.Contains(joined, "lex_test.go") {
			t.Errorf("negated blocked_new_globs should not match lex_test.go: %s", joined)
		}
	})

	t.Run("model_tier_and_effort_floor_validation", func(t *testing.T) {
		t.Parallel()
		md := validArchitectSpecMarkdown("", "")

		// Omitted & fallback emit advisory warnings, still OK=true.
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: "", Effort: "fallback"})
		if err != nil || !res.OK || len(res.Warnings) != 2 {
			t.Fatalf("expected OK=true with 2 warnings, got ok=%v warns=%v err=%v", res.OK, res.Warnings, err)
		}

		// Invalid enums fail closed.
		res, err = ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: "gpt-99", Effort: "turbo"})
		if err != nil || res.OK || len(res.Errors) != 2 {
			t.Fatalf("expected 2 invalid enum errors, got ok=%v errs=%v err=%v", res.OK, res.Errors, err)
		}

		// Concrete below-floor values fail closed dynamically against DomainMinFloor("architect").
		res, err = ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: config.ModelTierLightweight, Effort: config.EffortLow})
		if err != nil || res.OK || len(res.Errors) != 2 {
			t.Fatalf("expected 2 below-floor errors, got ok=%v errs=%v err=%v", res.OK, res.Errors, err)
		}
	})

	t.Run("rejects_mode_excluded_fail_closed", func(t *testing.T) {
		t.Parallel()
		exclCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		exclCfg.Mode = config.ModeExcluded
		if _, err := ValidateArchitectSpec(repoRoot, exclCfg, validArchitectSpecMarkdown("", ""), ValidateSpecOptions{}); err == nil {
			t.Fatalf("expected ValidateArchitectSpec to fail closed on ModeExcluded")
		}
	})

	t.Run("redacts_secrets_in_diagnostic_reasons_and_errors", func(t *testing.T) {
		t.Parallel()
		secret := "ghp_" + strings.Repeat("K1m2N3p4", 5)
		md := validArchitectSpecMarkdown(
			"- Proposed `internal/brandnew_"+secret+"/pkg.go`\n",
			"",
		)
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{
			ModelTier: "bad-" + secret,
			Effort:    "bad-" + secret,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.OK {
			t.Fatalf("expected validation failure")
		}
		for _, msg := range append(append([]string{}, res.Errors...), res.OwnerCheckinReasons...) {
			if strings.Contains(msg, secret) {
				t.Fatalf("diagnostic leaked secret: %s", msg)
			}
		}
	})

	t.Run("looks_like_repo_relative_path_filters_false_positives", func(t *testing.T) {
		t.Parallel()
		falsePositives := []string{
			"1.4", "1.6", "1.32", "2.1.0", ".123",
			"frontier/high", "flagship/high", "standard/medium", "lightweight/low",
			"spec.lock", "spawn_log.lock", "allow_once.lock",
		}
		for _, tok := range falsePositives {
			if looksLikeRepoRelativePath(tok) {
				t.Errorf("looksLikeRepoRelativePath(%q) = true, want false", tok)
			}
		}
		genuinePaths := []string{
			"docs/intent.md", "go.mod", ".stewardkit.toml",
			"internal/foo/bar.go", "Makefile", "hooks.json",
		}
		for _, tok := range genuinePaths {
			if !looksLikeRepoRelativePath(tok) {
				t.Errorf("looksLikeRepoRelativePath(%q) = false, want true", tok)
			}
		}
	})
}

func TestSpecBranchKey(t *testing.T) {
	t.Parallel()

	t.Run("rejects_invalid_branches", func(t *testing.T) {
		t.Parallel()
		bad := []string{
			"",
			"-leading-dash",
			"has\x00nul",
			"has\nnewline",
			"feat/../escape",
			"feat..bar",
			strings.Repeat("a", 256),
		}
		for _, b := range bad {
			if k, err := SpecBranchKey(b); err == nil {
				t.Errorf("SpecBranchKey(%q) unexpectedly succeeded: %q", b, k)
			}
		}
	})

	t.Run("deterministic_collision_resistant_and_bounded", func(t *testing.T) {
		t.Parallel()
		k1, err := SpecBranchKey("feat/Architect-Spec")
		if err != nil {
			t.Fatalf("SpecBranchKey: %v", err)
		}
		k2, err := SpecBranchKey("feat/architect-spec")
		if err != nil {
			t.Fatalf("SpecBranchKey: %v", err)
		}
		if k1 == k2 {
			t.Fatalf("case-different branches collided: %q == %q", k1, k2)
		}
		if len(k1) > 32+1+12 {
			t.Errorf("key too long: %q", k1)
		}

		longBranch := "feat/" + strings.Repeat("very-long-segment-", 10)
		kl, err := SpecBranchKey(longBranch)
		if err != nil {
			t.Fatalf("long branch: %v", err)
		}
		if len(kl) > 32+1+12 {
			t.Errorf("long key exceeded bound: %q (len=%d)", kl, len(kl))
		}

		// Non-ASCII branch falls back to "branch-<hash>"
		ku, err := SpecBranchKey("日本語")
		if err != nil {
			t.Fatalf("unicode branch: %v", err)
		}
		if !strings.HasPrefix(ku, "branch-") {
			t.Errorf("expected 'branch-' fallback prefix, got %q", ku)
		}
	})
}

func TestSpecStoreSaveLoadHasClearAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("save_revisions_cap_at_32_load_has_clear_and_zero_repo_footprint", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		branch := "feat/architect-first-spec-handoff"
		ctx := context.Background()

		// Absent initially
		has, err := HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || has {
			t.Fatalf("expected absent initially, got has=%v err=%v", has, err)
		}
		loaded, err := LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || loaded.Exists {
			t.Fatalf("expected Exists=false, got exists=%v err=%v", loaded.Exists, err)
		}

		// Dry-run does not persist
		md := validArchitectSpecMarkdown("", "")
		minTier, minEffort := skills.DomainMinFloor("architect")
		baseTime := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, baseTime, "architect-model", minTier, minEffort)
		dryRes, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			Reason:      "preview",
			ModelTier:   minTier,
			Effort:      minEffort,
			DryRun:      true,
			ResolveOpts: resolveOpts,
		})
		if err != nil || !dryRes.DryRun || dryRes.Revision != 1 {
			t.Fatalf("dry-run save failed: res=%+v err=%v", dryRes, err)
		}
		has, err = HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || has {
			t.Fatalf("dry-run unexpectedly persisted spec")
		}

		// Save 35 revisions to verify monotonic revision counter + 32-entry cap.
		var lastSave *SaveSpecResult
		for i := 1; i <= 35; i++ {
			revMD := validArchitectSpecMarkdown(
				fmt.Sprintf("- Edit `internal/mdutil/mdutil.go` (rev %d)\n- New internal/ packages: None\n", i),
				"",
			)
			revTime := baseTime.Add(time.Duration(i) * time.Minute)
			if i > 1 {
				seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, revTime.Add(-time.Second), "architect-model", minTier, minEffort)
			}
			lastSave, err = SaveBranchSpec(ctx, repoRoot, cfg, branch, revMD, SaveSpecOptions{
				Reason:      fmt.Sprintf("revision %d", i),
				ModelTier:   minTier,
				Effort:      minEffort,
				ResolveOpts: resolveOpts,
				Now:         func() time.Time { return revTime },
			})
			if err != nil {
				t.Fatalf("save rev %d failed: %v", i, err)
			}
			if lastSave.Revision != i {
				t.Fatalf("rev %d got Revision=%d", i, lastSave.Revision)
			}
		}

		// Verify HasBranchSpec and LoadBranchSpec
		has, err = HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || !has {
			t.Fatalf("expected HasBranchSpec=true, got %v err=%v", has, err)
		}
		loaded, err = LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || !loaded.Exists || loaded.Metadata == nil {
			t.Fatalf("LoadBranchSpec failed: %+v err=%v", loaded, err)
		}
		if loaded.Metadata.Revision != 35 {
			t.Errorf("Revision = %d, want 35", loaded.Metadata.Revision)
		}
		if len(loaded.Metadata.Revisions) != MaxSpecRevisionEntries {
			t.Fatalf("len(Revisions) = %d, want %d", len(loaded.Metadata.Revisions), MaxSpecRevisionEntries)
		}
		if loaded.Metadata.Revisions[0].Revision != 4 || loaded.Metadata.Revisions[MaxSpecRevisionEntries-1].Revision != 35 {
			t.Errorf("revision window = [%d..%d], want [4..35]",
				loaded.Metadata.Revisions[0].Revision, loaded.Metadata.Revisions[MaxSpecRevisionEntries-1].Revision)
		}

		// Verify zero repo footprint (only the 2 internal/ dirs we created exist in repoRoot).
		entries, err := os.ReadDir(repoRoot)
		if err != nil {
			t.Fatalf("ReadDir repoRoot: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "internal" {
			t.Errorf("unexpected files created in repoRoot: %v", entries)
		}

		// Verify permissions on POSIX (0700 dir, 0600 files).
		if runtime.GOOS != "windows" {
			storeDir, err := ResolveSpecStoreDir(repoRoot, resolveOpts)
			if err != nil {
				t.Fatalf("ResolveSpecStoreDir: %v", err)
			}
			if info, err := os.Stat(storeDir); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("store dir perm = %v (err=%v), want 0700", info.Mode().Perm(), err)
			}
			if info, err := os.Stat(lastSave.SpecPath); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("spec file perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
			}
		}

		// Save second branch, test single clear, idempotent clear, and --all clear.
		branch2 := "feat/second-branch"
		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, branch2, md, SaveSpecOptions{
			ModelTier:   minTier,
			Effort:      minEffort,
			ResolveOpts: resolveOpts,
		}); err != nil {
			t.Fatalf("save branch2: %v", err)
		}

		// Dry-run clear does not remove files.
		dryClear, err := ClearBranchSpec(ctx, repoRoot, cfg.Mode, branch, false, true, resolveOpts)
		if err != nil || dryClear.RemovedCount != 2 {
			t.Fatalf("dry-run clear = %+v err=%v", dryClear, err)
		}
		if has, _ := HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); !has {
			t.Fatalf("dry-run clear removed files")
		}

		// Real clear removes branch1 only.
		cleared, err := ClearBranchSpec(ctx, repoRoot, cfg.Mode, branch, false, false, resolveOpts)
		if err != nil || cleared.RemovedCount != 2 {
			t.Fatalf("clear branch1 = %+v err=%v", cleared, err)
		}
		// Idempotent re-clear
		clearedAgain, err := ClearBranchSpec(ctx, repoRoot, cfg.Mode, branch, false, false, resolveOpts)
		if err != nil || clearedAgain.RemovedCount != 0 {
			t.Fatalf("idempotent clear = %+v err=%v", clearedAgain, err)
		}
		if has, _ := HasBranchSpec(repoRoot, cfg.Mode, branch2, resolveOpts); !has {
			t.Fatalf("branch2 should still exist after clearing branch1")
		}

		// Clear --all removes remaining branch2.
		clearedAll, err := ClearBranchSpec(ctx, repoRoot, cfg.Mode, "", true, false, resolveOpts)
		if err != nil || clearedAll.RemovedCount != 2 {
			t.Fatalf("clear --all = %+v err=%v", clearedAll, err)
		}
		if has, _ := HasBranchSpec(repoRoot, cfg.Mode, branch2, resolveOpts); has {
			t.Fatalf("branch2 should be gone after clear --all")
		}
	})

	t.Run("mode_excluded_fails_closed_on_writes_and_zero_io_on_reads", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeExcluded
		ctx := context.Background()

		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, "feat/x", validArchitectSpecMarkdown("", ""), SaveSpecOptions{
			ResolveOpts: resolveOpts,
		}); err == nil {
			t.Fatalf("expected SaveBranchSpec to fail closed on ModeExcluded")
		}
		if _, err := ClearBranchSpec(ctx, repoRoot, config.ModeExcluded, "feat/x", false, false, resolveOpts); err == nil {
			t.Fatalf("expected ClearBranchSpec to fail closed on ModeExcluded")
		}

		// Pass a nonexistent repoRoot to prove zero disk I/O on read-only ops.
		missingRepo := filepath.Join(t.TempDir(), "does-not-exist")
		has, err := HasBranchSpec(missingRepo, config.ModeExcluded, "feat/x", resolveOpts)
		if err != nil || has {
			t.Fatalf("HasBranchSpec on ModeExcluded = (%v, %v), want (false, nil)", has, err)
		}
		loaded, err := LoadBranchSpec(missingRepo, config.ModeExcluded, "feat/x", resolveOpts)
		if err != nil || loaded.Exists {
			t.Fatalf("LoadBranchSpec on ModeExcluded = (%+v, %v), want Exists=false", loaded, err)
		}
	})

	t.Run("global_mode_chat_and_external_zero_repo_footprint", func(t *testing.T) {
		t.Parallel()
		for _, stateMode := range []string{"chat", "external"} {
			t.Run(stateMode, func(t *testing.T) {
				t.Parallel()
				repoRoot, _, resolveOpts := makeSpecTestRepo(t)
				cfg, err := config.DefaultConfigForProfile("standard")
				if err != nil {
					t.Fatalf("DefaultConfigForProfile: %v", err)
				}
				cfg.Mode = config.ModeGlobal
				cfg.Projectless.StateMode = stateMode
				minTier, minEffort := skills.DomainMinFloor("architect")

				res, err := SaveBranchSpec(context.Background(), repoRoot, cfg, "feat/global-"+stateMode, validArchitectSpecMarkdown("", ""), SaveSpecOptions{
					ModelTier:   minTier,
					Effort:      minEffort,
					ResolveOpts: resolveOpts,
				})
				if err != nil || !res.OK {
					t.Fatalf("Global Mode (%s) SaveBranchSpec failed: %+v err=%v", stateMode, res, err)
				}
				entries, err := os.ReadDir(repoRoot)
				if err != nil {
					t.Fatalf("ReadDir: %v", err)
				}
				if len(entries) != 1 || entries[0].Name() != "internal" {
					t.Errorf("Global Mode (%s) wrote files into repoRoot: %v", stateMode, entries)
				}
			})
		}
	})

	t.Run("concurrent_saves_preserve_monotonic_revisions", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		branch := "feat/concurrent"
		md := validArchitectSpecMarkdown("", "")
		minTier, minEffort := skills.DomainMinFloor("architect")
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, time.Now().UTC().Add(time.Hour), "architect-model", minTier, minEffort)

		const workers = 6
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := range workers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				_, err := SaveBranchSpec(context.Background(), repoRoot, cfg, branch, md, SaveSpecOptions{
					Reason:      fmt.Sprintf("worker-%d", id),
					ModelTier:   minTier,
					Effort:      minEffort,
					ResolveOpts: resolveOpts,
				})
				if err != nil {
					errs <- err
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent save failed: %v", err)
		}

		loaded, err := LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts)
		if err != nil || !loaded.Exists || loaded.Metadata == nil {
			t.Fatalf("LoadBranchSpec after concurrent saves: %+v err=%v", loaded, err)
		}
		if loaded.Metadata.Revision != workers {
			t.Errorf("Revision = %d, want %d", loaded.Metadata.Revision, workers)
		}
	})

	t.Run("json_marshaling_non_nil_slices_and_redaction", func(t *testing.T) {
		t.Parallel()
		secret := "ghp_" + strings.Repeat("Q1w2E3r4", 5)

		valRes := SpecValidationResult{
			OK:       false,
			Errors:   []string{"bad <tag> " + secret},
			Warnings: nil,
		}
		rawVal, err := prescreens.MarshalJSONNoEscape(valRes)
		if err != nil {
			t.Fatalf("marshal SpecValidationResult: %v", err)
		}
		s := string(rawVal)
		if strings.Contains(s, secret) {
			t.Errorf("SpecValidationResult JSON leaked secret: %s", s)
		}
		if strings.Contains(s, `\u003c`) {
			t.Errorf("SpecValidationResult JSON HTML-escaped '<': %s", s)
		}
		if strings.Contains(s, ":null") {
			t.Errorf("SpecValidationResult JSON emitted null slice: %s", s)
		}

		// Also verify standard json.Marshal invokes MarshalJSON (redaction + non-nil slices).
		stdRaw, err := json.Marshal(valRes)
		if err != nil {
			t.Fatalf("json.Marshal SpecValidationResult: %v", err)
		}
		if strings.Contains(string(stdRaw), secret) || strings.Contains(string(stdRaw), ":null") {
			t.Errorf("json.Marshal(SpecValidationResult) leaked secret or null: %s", string(stdRaw))
		}

		clearRes := ClearSpecResult{OK: true, Mode: config.ModeProject}
		rawClear, err := json.Marshal(clearRes)
		if err != nil {
			t.Fatalf("marshal ClearSpecResult: %v", err)
		}
		if strings.Contains(string(rawClear), ":null") {
			t.Errorf("ClearSpecResult JSON emitted null slice: %s", string(rawClear))
		}
	})

	t.Run("verify_architect_spawn_provenance_and_agent_id", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		branch := "feat/provenance"
		md := validArchitectSpecMarkdown("", "")
		ctx := context.Background()
		t0 := time.Date(2026, 12, 25, 12, 0, 0, 100_000_000, time.UTC)

		// 1. strict fails v1 (and --dry-run) without observed architect spawn.
		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			DryRun:      true,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return t0 },
		}); err == nil || !strings.Contains(err.Error(), "spawn_log.json") {
			t.Fatalf("expected v1 dry-run failure without architect spawn, got %v", err)
		}
		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return t0 },
		}); err == nil || !strings.Contains(err.Error(), "spawn_log.json") {
			t.Fatalf("expected v1 save failure without architect spawn, got %v", err)
		}

		// 2. Below-floor or inherit spawn does not qualify.
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, t0, "inherit", "", "")
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, t0.Add(time.Millisecond), "fast-model", config.ModelTierStandard, config.EffortMedium)
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, t0.Add(2*time.Millisecond), "flagship-model", config.ModelTierFlagship, config.EffortMedium)
		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return t0.Add(3 * time.Millisecond) },
		}); err == nil {
			t.Fatalf("expected failure with only inherit / below-floor architect spawns")
		}

		// 3. Active-harness tier_map scoping & Option-B unmapped concrete model acceptance.
		cfgWithTierMap := *cfg
		cfgWithTierMap.Specialists.TierMap = map[string]config.HarnessTierMap{
			"antigravity": {
				Standard: []string{"FastModel"},
				Flagship: []string{"Neon"},
			},
		}
		// Mapped below-floor model on matching harness is rejected.
		if err := RecordObservedSpawn(repoRoot, cfg.Mode, ObservedSpawnEntry{
			Timestamp:      t0.Add(4 * time.Millisecond).Format(time.RFC3339Nano),
			Domain:         "architect",
			LoadedSkill:    "architect",
			Model:          "FastModel",
			ResolvedEffort: config.EffortHigh,
			Harness:        "antigravity",
		}, resolveOpts); err != nil {
			t.Fatalf("seed mapped below-floor spawn: %v", err)
		}
		if _, err := SaveBranchSpec(ctx, repoRoot, &cfgWithTierMap, branch, md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return t0.Add(5 * time.Millisecond) },
		}); err == nil {
			t.Fatalf("expected failure when active harness tier_map maps model below flagship floor")
		}
		// Same model name on a different unmapped harness (cross-harness) or an unmapped concrete model (Option B) qualifies.
		if err := RecordObservedSpawn(repoRoot, cfg.Mode, ObservedSpawnEntry{
			Timestamp:      t0.Add(6 * time.Millisecond).Format(time.RFC3339Nano),
			Domain:         "architect",
			LoadedSkill:    "architect",
			Model:          "FastModel",
			ResolvedEffort: config.EffortHigh,
			Harness:        "claude",
		}, resolveOpts); err != nil {
			t.Fatalf("seed cross-harness spawn: %v", err)
		}
		if _, err := SaveBranchSpec(ctx, repoRoot, &cfgWithTierMap, branch, md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			DryRun:      true,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return t0.Add(7 * time.Millisecond) },
		}); err != nil {
			t.Fatalf("expected cross-harness unmapped model to qualify under Option B, got %v", err)
		}

		// 4. Qualifying flagship/high spawn allows v1 save and persists redacted AuthorAgentID.
		secret := "ghp_" + strings.Repeat("S3cr3t99", 5)
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, t0.Add(10*time.Millisecond), "Neon-High", config.ModelTierFlagship, config.EffortHigh)
		v1Time := t0.Add(20 * time.Millisecond)
		v1, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			Reason:      "initial v1",
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			AgentID:     "arch-" + secret,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return v1Time },
		})
		if err != nil {
			t.Fatalf("expected v1 save to pass with flagship/high spawn, got %v", err)
		}
		if v1.Metadata == nil || v1.Metadata.AuthorAgentID == "" || strings.Contains(v1.Metadata.AuthorAgentID, secret) {
			t.Fatalf("expected redacted AuthorAgentID, got %+v", v1.Metadata)
		}
		if len(v1.Metadata.Revisions) != 1 || v1.Metadata.Revisions[0].AuthorAgentID != v1.Metadata.AuthorAgentID {
			t.Fatalf("expected revision AuthorAgentID to match metadata, got %+v", v1.Metadata.Revisions)
		}
		if _, err := time.Parse(time.RFC3339Nano, v1.Metadata.UpdatedAt); err != nil {
			t.Fatalf("expected RFC3339Nano UpdatedAt, got %q: %v", v1.Metadata.UpdatedAt, err)
		}

		// 5. v2 fails when reusing stale v1 spawn (same-second sub-second ordering!).
		v2FailTime := t0.Add(30 * time.Millisecond)
		if _, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			Reason:      "stale v2",
			ModelTier:   config.ModelTierFrontier,
			Effort:      config.EffortHigh,
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return v2FailTime },
		}); err == nil || !strings.Contains(err.Error(), "v2 requires a fresh observed architect spawn") {
			t.Fatalf("expected stale v2 failure, got %v", err)
		}

		// 6. v2 passes after fresh frontier/high spawn with sub-second Timestamp > existing.UpdatedAt.
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, v1Time.Add(5*time.Millisecond), "Neon-Frontier", config.ModelTierFrontier, config.EffortHigh)
		v2, err := SaveBranchSpec(ctx, repoRoot, cfg, branch, md, SaveSpecOptions{
			Reason:      "fresh v2",
			ModelTier:   config.ModelTierFrontier,
			Effort:      config.EffortHigh,
			AgentID:     "arch-v2-id",
			ResolveOpts: resolveOpts,
			Now:         func() time.Time { return v1Time.Add(10 * time.Millisecond) },
		})
		if err != nil || v2.Revision != 2 || v2.Metadata.AuthorAgentID != "arch-v2-id" {
			t.Fatalf("expected fresh v2 save to succeed, got res=%+v err=%v", v2, err)
		}

		// 7. Skips cleanly on light, standard, single-agent, inherit, and off.
		skipCases := []struct {
			name   string
			mutate func(*config.Config)
		}{
			{"light", func(c *config.Config) { c.Profile = "light" }},
			{"standard", func(c *config.Config) { c.Profile = "standard" }},
			{"single-agent", func(c *config.Config) { c.OrchestrationMode = "single-agent" }},
			{"inherit", func(c *config.Config) { c.Specialists.ModelRouting = "inherit" }},
			{"off", func(c *config.Config) { c.Specialists.ArchitectHandoff = "off" }},
		}
		for _, tc := range skipCases {
			t.Run(tc.name, func(t *testing.T) {
				scfg, _ := config.DefaultConfigForProfile("strict")
				scfg.Mode = config.ModeProject
				tc.mutate(scfg)
				rRoot, _, rOpts := makeSpecTestRepo(t)
				if _, err := SaveBranchSpec(ctx, rRoot, scfg, "feat/skip-"+tc.name, md, SaveSpecOptions{
					ModelTier:   config.ModelTierFlagship,
					Effort:      config.EffortHigh,
					ResolveOpts: rOpts,
				}); err != nil {
					t.Fatalf("expected skip for %s without spawn, got %v", tc.name, err)
				}
			})
		}
	})
}

func TestArchitectSpecRound2Regressions(t *testing.T) {
	t.Parallel()

	t.Run("T2_global_mode_subdir_normalizes_to_git_root_project_mode_does_not", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		if err := os.Mkdir(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
			t.Fatalf("mkdir .git: %v", err)
		}
		subDir := filepath.Join(repoRoot, "cmd", "app")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir subDir: %v", err)
		}
		md := validArchitectSpecMarkdown("- Edit `internal/mdutil/mdutil.go`\n- New internal/ packages: None\n", "")
		minTier, minEffort := skills.DomainMinFloor("architect")

		// Global Mode: normalizes subDir -> repoRoot, sees existing internal/mdutil.
		globalCfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		globalCfg.Mode = config.ModeGlobal
		resGlobal, err := ValidateArchitectSpec(subDir, globalCfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !resGlobal.OK {
			t.Fatalf("Global Mode ValidateArchitectSpec failed: res=%+v err=%v", resGlobal, err)
		}
		if resGlobal.OwnerCheckinRequired {
			t.Errorf("Global Mode falsely flagged existing internal/mdutil as new: %v", resGlobal.OwnerCheckinReasons)
		}

		// Project Mode: NEVER walks above subDir, so internal/mdutil is not under subDir.
		// Create an empty internal/ container in subDir so container-existence gating allows flagging internal/mdutil.
		if err := os.MkdirAll(filepath.Join(subDir, "internal"), 0o755); err != nil {
			t.Fatalf("mkdir subDir/internal: %v", err)
		}
		projCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		projCfg.Mode = config.ModeProject
		resProj, err := ValidateArchitectSpec(subDir, projCfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !resProj.OK {
			t.Fatalf("Project Mode ValidateArchitectSpec failed: res=%+v err=%v", resProj, err)
		}
		if !resProj.OwnerCheckinRequired {
			t.Errorf("Project Mode should not walk above subDir to repoRoot")
		}
	})

	t.Run("T3b_load_branch_spec_fails_closed_on_sha_or_branch_mismatch", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		branch := "feat/integrity-check"
		minTier, minEffort := skills.DomainMinFloor("architect")
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, time.Now().UTC().Add(-time.Second), "architect-model", minTier, minEffort)

		saved, err := SaveBranchSpec(context.Background(), repoRoot, cfg, branch, validArchitectSpecMarkdown("", ""), SaveSpecOptions{
			ModelTier:   minTier,
			Effort:      minEffort,
			ResolveOpts: resolveOpts,
		})
		if err != nil {
			t.Fatalf("SaveBranchSpec: %v", err)
		}

		// 1. Tamper markdown content -> SHA mismatch must fail closed.
		if err := os.WriteFile(saved.SpecPath, []byte(validArchitectSpecMarkdown("- Tampered\n", "")), 0o600); err != nil {
			t.Fatalf("tamper md: %v", err)
		}
		if _, err := LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); err == nil || !strings.Contains(err.Error(), "integrity mismatch") {
			t.Fatalf("expected integrity mismatch error, got %v", err)
		}

		// Re-save clean, then tamper metadata branch field -> branch mismatch must fail closed.
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, time.Now().UTC().Add(time.Minute), "architect-model", minTier, minEffort)
		saved, err = SaveBranchSpec(context.Background(), repoRoot, cfg, branch, validArchitectSpecMarkdown("", ""), SaveSpecOptions{
			ModelTier:   minTier,
			Effort:      minEffort,
			ResolveOpts: resolveOpts,
		})
		if err != nil {
			t.Fatalf("re-save: %v", err)
		}
		rawMeta, err := os.ReadFile(saved.MetaPath)
		if err != nil {
			t.Fatalf("read meta: %v", err)
		}
		tamperedMeta := strings.Replace(string(rawMeta), `"branch":"`+branch+`"`, `"branch":"feat/other-branch"`, 1)
		if err := os.WriteFile(saved.MetaPath, []byte(tamperedMeta), 0o600); err != nil {
			t.Fatalf("write tampered meta: %v", err)
		}
		if _, err := LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); err == nil || !strings.Contains(err.Error(), "branch mismatch") {
			t.Fatalf("expected branch mismatch error, got %v", err)
		}
	})

	t.Run("T4_protected_dir_prefix_case_insensitive_bare_dirs_and_fail_closed_root", func(t *testing.T) {
		t.Parallel()
		// Direct unit test for canonical literal + dir-prefix matcher (both case-sensitive and case-insensitive).
		ciMatcher := newSpecProtectedPathMatcher([]string{"docs/decisions", "docs/intent.md"}, true)
		if !ciMatcher.matches("DOCS/DECISIONS/adr-01.md") || !ciMatcher.matches("docs/decisions") || !ciMatcher.matches("Docs/Intent.MD") {
			t.Errorf("case-insensitive protected matcher missed expected matches")
		}
		if ciMatcher.matches("docs/decisions-extra/adr.md") {
			t.Errorf("protected matcher falsely matched sibling prefix docs/decisions-extra")
		}
		csMatcher := newSpecProtectedPathMatcher([]string{"docs/decisions"}, false)
		if !csMatcher.matches("docs/decisions/adr-01.md") || csMatcher.matches("DOCS/decisions/adr-01.md") {
			t.Errorf("case-sensitive protected matcher behaved unexpectedly")
		}

		repoRoot, _, _ := makeSpecTestRepo(t)
		// Create a non-directory file and a symlink inside internal/ to test fail-closed detection.
		if err := os.WriteFile(filepath.Join(repoRoot, "internal", "filepkg"), []byte("not a dir"), 0o600); err != nil {
			t.Fatalf("write filepkg: %v", err)
		}
		if err := os.Symlink(filepath.Join(repoRoot, "internal", "mdutil"), filepath.Join(repoRoot, "internal", "linkpkg")); err != nil && runtime.GOOS != "windows" {
			t.Fatalf("symlink linkpkg: %v", err)
		}

		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Bar.ProtectedFiles = []string{"docs/decisions", "secretdir"}
		cfg.Bar.BlockedNewGlobs = []string{"internal/*lex*/**"}
		minTier, minEffort := skills.DomainMinFloor("architect")

		md := validArchitectSpecMarkdown(
			strings.Join([]string{
				"- `docs/decisions/adr-001.md`",
				"- `secretdir/`",
				"- `internal/newpkg/`",
				"- `internal/mylexer/`",
				"- `internal/filepkg/x.go`",
				"- `internal/linkpkg/x.go`",
				"- New internal/ packages: None",
			}, "\n"),
			"",
		)
		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !res.OK {
			t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, err)
		}
		joined := strings.Join(res.OwnerCheckinReasons, "\n")
		for _, want := range []string{
			`proposed path "docs/decisions/adr-001.md" matches bar.protected_files`,
			`proposed path "secretdir" matches bar.protected_files`,
			`proposed path "internal/mylexer" matches bar.blocked_new_globs`,
			`proposed new package/subsystem directory "internal/newpkg"`,
			`proposed package/subsystem path "internal/filepkg" is a symlink or non-directory`,
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected reason %q in:\n%s", want, joined)
			}
		}
		if runtime.GOOS != "windows" && !strings.Contains(joined, `proposed package/subsystem path "internal/linkpkg" is a symlink or non-directory`) {
			t.Errorf("missing symlink fail-closed reason in:\n%s", joined)
		}

		// Nonexistent repoRoot must fail closed with owner_checkin_required when internal/ paths are proposed.
		missingRoot := filepath.Join(t.TempDir(), "nonexistent-root")
		resMissing, err := ValidateArchitectSpec(missingRoot, cfg, validArchitectSpecMarkdown("- `internal/mdutil/mdutil.go`\n", ""), ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !resMissing.OK {
			t.Fatalf("ValidateArchitectSpec(missingRoot) failed: res=%+v err=%v", resMissing, err)
		}
		if !resMissing.OwnerCheckinRequired {
			t.Errorf("expected fail-closed owner_checkin_required on unreadable/missing repoRoot")
		}
	})

	t.Run("T5_1_split_secret_with_ansi_and_bidi_fails_validation", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		// Construct synthetic token dynamically with ANSI escape and BiDi override inserted mid-token.
		prefix := "gh" + "p_"
		partA := strings.Repeat("Ab12", 4)
		partB := strings.Repeat("Cd34", 5)
		ansiSplit := prefix + "\x1b[31m" + partA + "\u202e" + partB
		md := validArchitectSpecMarkdown("- Note: "+ansiSplit+"\n", "")

		res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.OK {
			t.Fatalf("expected ANSI/BiDi-split secret to fail validation")
		}
		for _, e := range res.Errors {
			if strings.Contains(e, partA) || strings.Contains(e, partB) {
				t.Fatalf("error leaked secret fragment: %s", e)
			}
		}
	})

	t.Run("T7_setext_h2_rejected_and_comment_fence_safe_label_extraction", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		minTier, minEffort := skills.DomainMinFloor("architect")

		// Setext H2 (`---`) must be rejected.
		setextMD := strings.Join([]string{
			"Component & File Map",
			"---",
			"- `internal/mdutil/mdutil.go`",
			"## Interface & Invariant Contracts", "ok",
			"## Statechart & Failure Modes", "ok",
			"## Sibling-Sink Inventory", "ok",
			"## Hard-Blocker & Trust-Boundary Check", "- Open Decisions / Unvetted Dependencies: None",
			"## Work Slices & Test Matrix", "ok",
		}, "\n")
		resSetext, err := ValidateArchitectSpec(repoRoot, cfg, setextMD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || resSetext.OK {
			t.Fatalf("expected Setext H2 to be rejected, got ok=%v errs=%v err=%v", resSetext.OK, resSetext.Errors, err)
		}

		// HTML-commented `None` and fenced `None` before a real open decision must still detect the real open decision.
		evasionMD := validArchitectSpecMarkdown(
			strings.Join([]string{
				"<!-- New internal/ packages: None -->",
				"```markdown",
				"- New internal/ packages: None",
				"```",
				"- New internal/ packages: None",
				"- New internal/ packages: `internal/sneaky`",
			}, "\n"),
			strings.Join([]string{
				"<!-- Open Decisions / Unvetted Dependencies: None -->",
				"```markdown",
				"- Open Decisions / Unvetted Dependencies: None",
				"```",
				"- Open Decisions / Unvetted Dependencies: None",
				"- Open Decisions / Unvetted Dependencies: Need owner sign-off on dep X",
			}, "\n"),
		)
		resEvasion, err := ValidateArchitectSpec(repoRoot, cfg, evasionMD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !resEvasion.OK {
			t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", resEvasion, err)
		}
		if !resEvasion.HasOpenDecisions || !resEvasion.OwnerCheckinRequired {
			t.Fatalf("expected HasOpenDecisions=true and OwnerCheckinRequired=true, got open=%v req=%v reasons=%v",
				resEvasion.HasOpenDecisions, resEvasion.OwnerCheckinRequired, resEvasion.OwnerCheckinReasons)
		}
		joined := strings.Join(resEvasion.OwnerCheckinReasons, "\n")
		if !strings.Contains(joined, "internal/sneaky") {
			t.Errorf("expected second non-None New internal/ packages declaration to trigger, got:\n%s", joined)
		}
	})

	t.Run("T8_clear_all_fails_closed_above_max_dir_entries", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject

		storeDir, err := ResolveSpecStoreDir(repoRoot, resolveOpts)
		if err != nil {
			t.Fatalf("ResolveSpecStoreDir: %v", err)
		}
		if err := os.MkdirAll(storeDir, 0o700); err != nil {
			t.Fatalf("mkdir storeDir: %v", err)
		}
		for i := 0; i <= maxSpecStoreDirEntries; i++ {
			p := filepath.Join(storeDir, fmt.Sprintf("f-%04d.txt", i))
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatalf("write dummy entry %d: %v", i, err)
			}
		}

		if _, err := ClearBranchSpec(context.Background(), repoRoot, cfg.Mode, "", true, false, resolveOpts); err == nil || !strings.Contains(err.Error(), "exceeds maximum entry limit") {
			t.Fatalf("expected bounded ReadDir failure, got %v", err)
		}
	})

	t.Run("T2_3_linear_labeled_extraction_and_per_bullet_non_none", func(t *testing.T) {
		t.Parallel()
		// 1. Per-bullet !isNoneValue: leading `- none.` must NOT mask following real sub-bullet;
		//    same-indent sibling bullet must NOT be swallowed.
		body := strings.Join([]string{
			"  - Open Decisions / Unvetted Dependencies:",
			"    - none.",
			"    - Adopt dep X after owner review",
			"  - Same-indent sibling bullet",
		}, "\n")
		val, ok := extractLabeledSectionValue(body, "open decisions / unvetted dependencies")
		if !ok || !strings.Contains(val, "Adopt dep X") || strings.Contains(val, "Same-indent sibling") {
			t.Fatalf("extractLabeledSectionValue = (%q, %v), want 'Adopt dep X' without sibling", val, ok)
		}

		// Same-indent sibling after empty label with no indented children must NOT be swallowed.
		bodySiblingOnly := strings.Join([]string{
			"  - Open Decisions / Unvetted Dependencies:",
			"  - Unrelated sibling bullet",
		}, "\n")
		valSib, okSib := extractLabeledSectionValue(bodySiblingOnly, "open decisions / unvetted dependencies")
		if !okSib || valSib != "" {
			t.Fatalf("expected empty value (not swallowing same-indent sibling), got (%q, %v)", valSib, okSib)
		}

		// 2. ~64 KiB stress input stays strictly linear O(N).
		var stress strings.Builder
		stress.WriteString("- Open Decisions / Unvetted Dependencies:\n")
		for i := 0; i < 1500; i++ {
			stress.WriteString("  - Open Decisions / Unvetted Dependencies:\n")
		}
		start := time.Now()
		_, _ = extractLabeledSectionValue(stress.String(), "open decisions / unvetted dependencies")
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("extractLabeledSectionValue took %v on ~64 KiB repeated labels (expected linear O(N))", elapsed)
		}
	})

	t.Run("T2_5_two_pass_sanitization_redacts_ansi_bidi_split_secrets", func(t *testing.T) {
		t.Parallel()
		prefix := "gh" + "p_"
		partA := strings.Repeat("Xy12", 4)
		partB := strings.Repeat("Zw34", 5)
		splitSecret := prefix + "\x1b[31m" + partA + "\u202e" + partB

		sanitizedInline := sanitizeSpecInline("token=" + splitSecret)
		if strings.Contains(sanitizedInline, partA) || strings.Contains(sanitizedInline, partB) {
			t.Fatalf("sanitizeSpecInline leaked split secret: %q", sanitizedInline)
		}

		show := ShowSpecResult{
			OK:      true,
			Mode:    config.ModeProject,
			Exists:  true,
			Branch:  "feat/x",
			Content: "line1\nsecret=" + splitSecret + "\nline3",
		}
		rc := show.RedactedCopy()
		if strings.Contains(rc.Content, partA) || strings.Contains(rc.Content, partB) {
			t.Fatalf("ShowSpecResult.RedactedCopy().Content leaked split secret: %q", rc.Content)
		}
		if !strings.Contains(rc.Content, "line1\n") || !strings.Contains(rc.Content, "\nline3") {
			t.Fatalf("ShowSpecResult.RedactedCopy().Content did not preserve multiline structure: %q", rc.Content)
		}
	})

	t.Run("T2_6_goldmark_html_comment_code_preservation_and_heading_strictness", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		minTier, minEffort := skills.DomainMinFloor("architect")

		// Vector A: inline code span `<!-- stewardkit:start` and fenced code block with `<!--` count as non-empty
		// and do NOT swallow subsequent lines.
		codeCommentMD := validArchitectSpecMarkdown(
			"- Marker `<!-- stewardkit:start` in `internal/mdutil/mdutil.go`\n- New internal/ packages: None\n",
			"```html\n<!-- example marker -->\n```\n- **Open Decisions / Unvetted Dependencies:** Need dep approval\n",
		)
		resCode, err := ValidateArchitectSpec(repoRoot, cfg, codeCommentMD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || !resCode.OK {
			t.Fatalf("expected inline/fenced comment markers to pass: res=%+v err=%v", resCode, err)
		}
		if !resCode.HasOpenDecisions {
			t.Fatalf("expected Open Decisions after fenced HTML comment to be detected")
		}

		// Vector B1: non-canonical top-level H2 rejected.
		nonCanonMD := validArchitectSpecMarkdown("", "") + "\n## Extra Non-Canonical Section\nhello\n"
		resNonCanon, err := ValidateArchitectSpec(repoRoot, cfg, nonCanonMD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || resNonCanon.OK {
			t.Fatalf("expected non-canonical top-level H2 to fail validation, got ok=%v errs=%v", resNonCanon.OK, resNonCanon.Errors)
		}

		// Vector B2: mid-body top-level H1 after canonical H2 rejected.
		midH1MD := validArchitectSpecMarkdown("", "") + "\n# Mid-Body Heading\nhello\n"
		resMidH1, err := ValidateArchitectSpec(repoRoot, cfg, midH1MD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || resMidH1.OK {
			t.Fatalf("expected mid-body top-level H1 to fail validation, got ok=%v errs=%v", resMidH1.OK, resMidH1.Errors)
		}

		// Vector B3: Setext H1 rejected.
		setextH1MD := "Architect Spec\n==============\n\n" + strings.TrimPrefix(validArchitectSpecMarkdown("", ""), "# Architect Spec: Feature X\n\n")
		resSetextH1, err := ValidateArchitectSpec(repoRoot, cfg, setextH1MD, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
		if err != nil || resSetextH1.OK {
			t.Fatalf("expected Setext H1 to fail validation, got ok=%v errs=%v", resSetextH1.OK, resSetextH1.Errors)
		}
	})

	t.Run("T2_7_load_and_has_branch_spec_fail_closed_on_missing_md_or_symlink", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		branch := "feat/fail-closed-missing-md"
		minTier, minEffort := skills.DomainMinFloor("architect")
		seedArchitectSpawn(t, repoRoot, cfg.Mode, resolveOpts, time.Now().UTC(), "architect-model", minTier, minEffort)

		saved, err := SaveBranchSpec(context.Background(), repoRoot, cfg, branch, validArchitectSpecMarkdown("", ""), SaveSpecOptions{
			ModelTier:   minTier,
			Effort:      minEffort,
			ResolveOpts: resolveOpts,
		})
		if err != nil {
			t.Fatalf("SaveBranchSpec: %v", err)
		}

		// Remove .md while .json remains -> both LoadBranchSpec and HasBranchSpec MUST fail closed.
		if err := os.Remove(saved.SpecPath); err != nil {
			t.Fatalf("remove md: %v", err)
		}
		if _, err := LoadBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); err == nil || !strings.Contains(err.Error(), "integrity error") {
			t.Fatalf("LoadBranchSpec should fail closed when .md missing, got %v", err)
		}
		if _, err := HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); err == nil || !strings.Contains(err.Error(), "integrity error") {
			t.Fatalf("HasBranchSpec should fail closed when .md missing, got %v", err)
		}

		// Replace .md with a symlink -> HasBranchSpec MUST fail closed with error (not false, nil).
		if runtime.GOOS != "windows" {
			target := filepath.Join(t.TempDir(), "other.md")
			if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
				t.Fatalf("write target: %v", err)
			}
			if err := os.Symlink(target, saved.SpecPath); err != nil {
				t.Fatalf("symlink md: %v", err)
			}
			if _, err := HasBranchSpec(repoRoot, cfg.Mode, branch, resolveOpts); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("HasBranchSpec should fail closed on symlinked .md, got %v", err)
			}
		}
	})

	t.Run("T2_8_case_insensitive_internal_package_detection", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		entries := []proposedPathEntry{
			{path: "Internal/BrandNew/a.go", isDir: false},
			{path: "internal/brandnew/b.go", isDir: false},
		}

		// Case-insensitive (macOS/Windows): matches both and deduplicates to 1 reason.
		ciReasons := detectNewPackagesOrSubsystemsForOS(repoRoot, cfg, entries, true)
		if len(ciReasons) != 1 || !strings.Contains(strings.ToLower(ciReasons[0]), "internal/brandnew") {
			t.Fatalf("case-insensitive detectNewPackagesOrSubsystemsForOS = %v, want 1 deduplicated reason", ciReasons)
		}

		// Case-sensitive (Linux): only matches exact `internal/brandnew/b.go`.
		csReasons := detectNewPackagesOrSubsystemsForOS(repoRoot, cfg, entries, false)
		if len(csReasons) != 1 || !strings.Contains(csReasons[0], `"internal/brandnew"`) {
			t.Fatalf("case-sensitive detectNewPackagesOrSubsystemsForOS = %v, want 1 exact-case reason", csReasons)
		}

		// Non-Go container roots: trigger only when container dir exists in repo.
		if err := os.MkdirAll(filepath.Join(repoRoot, "src", "existingmod"), 0o755); err != nil {
			t.Fatalf("mkdir src/existingmod: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(repoRoot, "packages"), 0o755); err != nil {
			t.Fatalf("mkdir packages: %v", err)
		}
		nonGoEntries := []proposedPathEntry{
			{path: "src/existingmod/index.ts", isDir: false}, // existing subdir -> no trigger
			{path: "src/newmod/index.ts", isDir: false},      // existing container, new subdir -> trigger
			{path: "packages/newpkg/mod.js", isDir: false},   // existing container, new subdir -> trigger
			{path: "crates/absent/lib.rs", isDir: false},     // absent container -> no trigger
		}
		nonGoReasons := detectNewPackagesOrSubsystemsForOS(repoRoot, cfg, nonGoEntries, false)
		if len(nonGoReasons) != 2 {
			t.Fatalf("non-Go container reasons = %v, want 2 (src/newmod, packages/newpkg)", nonGoReasons)
		}
		nonGoJoined := strings.Join(nonGoReasons, "\n")
		for _, want := range []string{`"packages/newpkg"`, `"src/newmod"`} {
			if !strings.Contains(nonGoJoined, want) {
				t.Errorf("missing %s in nonGoReasons: %s", want, nonGoJoined)
			}
		}
		for _, forbid := range []string{"existingmod", "crates/absent"} {
			if strings.Contains(nonGoJoined, forbid) {
				t.Errorf("unexpected %s in nonGoReasons: %s", forbid, nonGoJoined)
			}
		}

		// Generic label aliases in ValidateArchitectSpec.
		for _, alias := range []string{"New packages / subsystems", "New packages"} {
			aliasMD := validArchitectSpecMarkdown("- **"+alias+":** `src/newmod`\n", "")
			aliasRes, err := ValidateArchitectSpec(repoRoot, cfg, aliasMD, ValidateSpecOptions{})
			if err != nil || !aliasRes.OK {
				t.Fatalf("alias %q validation failed: ok=%v errs=%v err=%v", alias, aliasRes.OK, aliasRes.Errors, err)
			}
			if !aliasRes.OwnerCheckinRequired || !strings.Contains(strings.Join(aliasRes.OwnerCheckinReasons, "\n"), "spec declares new packages/subsystems") {
				t.Errorf("alias %q did not trigger owner check-in: %+v", alias, aliasRes.OwnerCheckinReasons)
			}
		}
	})

	t.Run("R7_2_container_lstat_fail_closed_symlink_file_dedup_and_absent", func(t *testing.T) {
		t.Parallel()
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		minTier, minEffort := skills.DomainMinFloor("architect")

		// (a) Symlinked container root triggers owner_checkin_required with single deduplicated reason.
		t.Run("symlink_container_root", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("symlink creation requires elevated privileges on Windows")
			}
			repoRoot, _, _ := makeSpecTestRepo(t)
			targetDir := t.TempDir()
			if err := os.Symlink(targetDir, filepath.Join(repoRoot, "src")); err != nil {
				t.Fatalf("symlink src: %v", err)
			}
			md := validArchitectSpecMarkdown("- `src/alpha/a.ts`\n- `src/beta/b.ts`\n", "")
			res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
			if err != nil || !res.OK {
				t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, err)
			}
			if !res.OwnerCheckinRequired {
				t.Fatalf("expected owner_checkin_required=true for symlinked container root")
			}
			want := `proposed package/subsystem container path "src" is a symlink or non-directory`
			if len(res.OwnerCheckinReasons) != 1 || res.OwnerCheckinReasons[0] != want {
				t.Errorf("OwnerCheckinReasons = %v, want single [%q]", res.OwnerCheckinReasons, want)
			}
		})

		// (b) & (c) Non-directory regular file at container root with multiple proposed paths emits ONE deduplicated reason.
		t.Run("regular_file_container_root_deduplicated", func(t *testing.T) {
			repoRoot, _, _ := makeSpecTestRepo(t)
			if err := os.WriteFile(filepath.Join(repoRoot, "src"), []byte("not a dir"), 0o600); err != nil {
				t.Fatalf("write src file: %v", err)
			}
			md := validArchitectSpecMarkdown("- `src/alpha/a.ts`\n- `src/beta/b.ts`\n", "")
			res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
			if err != nil || !res.OK {
				t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, err)
			}
			if !res.OwnerCheckinRequired {
				t.Fatalf("expected owner_checkin_required=true for non-directory container root")
			}
			want := `proposed package/subsystem container path "src" is a symlink or non-directory`
			if len(res.OwnerCheckinReasons) != 1 || res.OwnerCheckinReasons[0] != want {
				t.Errorf("OwnerCheckinReasons = %v, want single [%q]", res.OwnerCheckinReasons, want)
			}
		})

		// (d) Genuinely absent container root still returns owner_checkin_required=false.
		t.Run("absent_container_root_allowed", func(t *testing.T) {
			repoRoot, _, _ := makeSpecTestRepo(t)
			md := validArchitectSpecMarkdown("- `crates/newcrate/lib.rs`\n", "")
			res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
			if err != nil || !res.OK {
				t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, err)
			}
			if res.OwnerCheckinRequired || len(res.OwnerCheckinReasons) != 0 {
				t.Errorf("expected owner_checkin_required=false for absent container root, got %v", res.OwnerCheckinReasons)
			}
		})
	})

	t.Run("T2_9_clear_all_on_empty_existing_specs_dir_succeeds_without_eof", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, resolveOpts := makeSpecTestRepo(t)
		storeDir, err := ResolveSpecStoreDir(repoRoot, resolveOpts)
		if err != nil {
			t.Fatalf("ResolveSpecStoreDir: %v", err)
		}
		if err := os.MkdirAll(storeDir, 0o700); err != nil {
			t.Fatalf("mkdir storeDir: %v", err)
		}

		resDry, err := ClearBranchSpec(context.Background(), repoRoot, config.ModeProject, "", true, true, resolveOpts)
		if err != nil || !resDry.OK || resDry.RemovedCount != 0 {
			t.Fatalf("ClearBranchSpec(clearAll, dryRun) on empty specs dir = %+v err=%v", resDry, err)
		}
		resReal, err := ClearBranchSpec(context.Background(), repoRoot, config.ModeProject, "", true, false, resolveOpts)
		if err != nil || !resReal.OK || resReal.RemovedCount != 0 {
			t.Fatalf("ClearBranchSpec(clearAll) on empty specs dir = %+v err=%v", resReal, err)
		}
	})

	t.Run("I7_5_non_model_capable_allow_once_and_hookless_option_c", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		md := validArchitectSpecMarkdown("", "")
		t0 := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)

		// (a) Non-model-capable spawn (ModelCapable=false / Source=inherit_exempt) qualifies.
		repoCap, _, optsCap := makeSpecTestRepo(t)
		notCapable := false
		if err := RecordObservedSpawn(repoCap, cfg.Mode, ObservedSpawnEntry{
			Timestamp:    t0.Format(time.RFC3339Nano),
			Domain:       "architect",
			LoadedSkill:  "architect",
			Model:        "inherit",
			ModelCapable: &notCapable,
			Source:       "inherit_exempt",
			Harness:      "cline",
		}, optsCap); err != nil {
			t.Fatalf("RecordObservedSpawn(inherit_exempt): %v", err)
		}
		if _, err := SaveBranchSpec(ctx, repoCap, cfg, "feat/i7-5-exempt", md, SaveSpecOptions{
			ModelTier:   config.ModelTierFlagship,
			Effort:      config.EffortHigh,
			ResolveOpts: optsCap,
			Now:         func() time.Time { return t0.Add(time.Second) },
		}); err != nil {
			t.Fatalf("expected inherit_exempt spawn to qualify, got %v", err)
		}

		// (b) allow-once --action architect-spec: --dry-run does not consume; live save consumes.
		repoAO, _, optsAO := makeSpecTestRepo(t)
		hooksTrue := true
		if _, err := GrantAllowOnce(ctx, repoAO, AllowOnceOptions{
			Action:   AllowActionArchitectSpec,
			Reason:   "owner override",
			HomeDir:  optsAO.HomeDir,
			Env:      optsAO.Env,
			Platform: optsAO.Platform,
			Config:   cfg,
			Now:      func() time.Time { return t0 },
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		dryAO, err := SaveBranchSpec(ctx, repoAO, cfg, "feat/i7-5-ao", md, SaveSpecOptions{
			DryRun:                   true,
			SubagentSpawnHooksActive: &hooksTrue,
			ResolveOpts:              optsAO,
			Now:                      func() time.Time { return t0.Add(time.Second) },
		})
		if err != nil || !strings.Contains(strings.Join(dryAO.Warnings, "\n"), "dry-run; token not consumed") {
			t.Fatalf("expected dry-run allow-once pass without consumption, got res=%+v err=%v", dryAO, err)
		}
		liveAO, err := SaveBranchSpec(ctx, repoAO, cfg, "feat/i7-5-ao", md, SaveSpecOptions{
			SubagentSpawnHooksActive: &hooksTrue,
			ResolveOpts:              optsAO,
			Now:                      func() time.Time { return t0.Add(2 * time.Second) },
		})
		if err != nil || !strings.Contains(strings.Join(liveAO.Warnings, "\n"), "single-use allow-once token") {
			t.Fatalf("expected live allow-once save to succeed and consume token, got res=%+v err=%v", liveAO, err)
		}
		if _, err := SaveBranchSpec(ctx, repoAO, cfg, "feat/i7-5-ao", md, SaveSpecOptions{
			SubagentSpawnHooksActive: &hooksTrue,
			ResolveOpts:              optsAO,
			Now:                      func() time.Time { return t0.Add(3 * time.Second) },
		}); err == nil {
			t.Fatalf("expected second save after token consumption to fail closed")
		}

		// (c) Option C hookless mode: v1 requires --agent-id; v2 requires --agent-id and --reason.
		repoHL, _, optsHL := makeSpecTestRepo(t)
		hooksFalse := false
		if _, err := SaveBranchSpec(ctx, repoHL, cfg, "feat/i7-5-hl", md, SaveSpecOptions{
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              optsHL,
			Now:                      func() time.Time { return t0 },
		}); err == nil || !strings.Contains(err.Error(), "--agent-id") || !strings.Contains(err.Error(), "spawn_log.json") {
			t.Fatalf("hookless v1 without --agent-id should fail, got %v", err)
		}
		hlV1, err := SaveBranchSpec(ctx, repoHL, cfg, "feat/i7-5-hl", md, SaveSpecOptions{
			AgentID:                  "arch-hl-1",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              optsHL,
			Now:                      func() time.Time { return t0.Add(time.Second) },
		})
		if err != nil || !strings.Contains(strings.Join(hlV1.Warnings, "\n"), "verified --agent-id only") {
			t.Fatalf("hookless v1 with --agent-id should pass with warning, got res=%+v err=%v", hlV1, err)
		}
		if _, err := SaveBranchSpec(ctx, repoHL, cfg, "feat/i7-5-hl", md, SaveSpecOptions{
			AgentID:                  "arch-hl-2",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              optsHL,
			Now:                      func() time.Time { return t0.Add(2 * time.Second) },
		}); err == nil || !strings.Contains(err.Error(), "--reason") {
			t.Fatalf("hookless v2 without --reason should fail, got %v", err)
		}
		hlV2, err := SaveBranchSpec(ctx, repoHL, cfg, "feat/i7-5-hl", md, SaveSpecOptions{
			AgentID:                  "arch-hl-2",
			Reason:                   "refined contract",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              optsHL,
			Now:                      func() time.Time { return t0.Add(3 * time.Second) },
		})
		if err != nil || hlV2.Revision != 2 || !strings.Contains(strings.Join(hlV2.Warnings, "\n"), "verified --agent-id only") {
			t.Fatalf("hookless v2 with --agent-id and --reason should pass with warning, got res=%+v err=%v", hlV2, err)
		}
	})

	t.Run("T3_modelMaxTierForEntry_deterministic_tier_precedence", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		md := validArchitectSpecMarkdown("", "")
		t0 := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

		cases := []struct {
			name        string
			tierMap     map[string]config.HarnessTierMap
			model       string
			harness     string
			wantMapped  bool
			wantMaxTier string
			wantAccept  bool
			iterations  int
		}{
			{
				name: "a_single_harness_standard_and_domain_architect_rejected",
				tierMap: map[string]config.HarnessTierMap{
					"antigravity": {
						Standard: []string{"DualModel"},
						Domains:  map[string][]string{"architect": {"DualModel"}},
					},
				},
				model:       "DualModel",
				harness:     "antigravity",
				wantMapped:  true,
				wantMaxTier: config.ModelTierStandard,
				wantAccept:  false,
				iterations:  1,
			},
			{
				name: "b_single_harness_domain_architect_only_accepted",
				tierMap: map[string]config.HarnessTierMap{
					"antigravity": {
						Domains: map[string][]string{"architect": {"DomainOnlyArch"}},
					},
				},
				model:       "DomainOnlyArch",
				harness:     "antigravity",
				wantMapped:  true,
				wantMaxTier: config.ModelTierFlagship,
				wantAccept:  true,
				iterations:  1,
			},
			{
				name: "c_legacy_empty_harness_standard_vs_domain_architect_deterministic_reject",
				tierMap: map[string]config.HarnessTierMap{
					"claude":      {Standard: []string{"SharedModel"}},
					"antigravity": {Domains: map[string][]string{"architect": {"SharedModel"}}},
				},
				model:       "SharedModel",
				harness:     "",
				wantMapped:  true,
				wantMaxTier: config.ModelTierStandard,
				wantAccept:  false,
				iterations:  32,
			},
			{
				name: "d_legacy_empty_harness_standard_vs_flagship_accepted",
				tierMap: map[string]config.HarnessTierMap{
					"claude":      {Standard: []string{"SharedModel"}},
					"antigravity": {Flagship: []string{"SharedModel"}},
				},
				model:       "SharedModel",
				harness:     "",
				wantMapped:  true,
				wantMaxTier: config.ModelTierFlagship,
				wantAccept:  true,
				iterations:  1,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				caseCfg := *cfg
				caseCfg.Specialists.TierMap = tc.tierMap
				repo, _, opts := makeSpecTestRepo(t)
				if err := RecordObservedSpawn(repo, cfg.Mode, ObservedSpawnEntry{
					Timestamp:      t0.Format(time.RFC3339Nano),
					Domain:         "architect",
					LoadedSkill:    "architect",
					Model:          tc.model,
					ResolvedEffort: config.EffortHigh,
					Harness:        tc.harness,
				}, opts); err != nil {
					t.Fatalf("seed spawn: %v", err)
				}
				for i := range tc.iterations {
					if mapped, maxTier := modelMaxTierForEntry(tc.model, tc.harness, tc.tierMap); mapped != tc.wantMapped || maxTier != tc.wantMaxTier {
						t.Fatalf("iter %d: modelMaxTierForEntry = (%v, %q), want (%v, %q)", i, mapped, maxTier, tc.wantMapped, tc.wantMaxTier)
					}
					_, err := SaveBranchSpec(ctx, repo, &caseCfg, "feat/t3-"+tc.name, md, SaveSpecOptions{
						ModelTier:   config.ModelTierFlagship,
						Effort:      config.EffortHigh,
						DryRun:      true,
						ResolveOpts: opts,
						Now:         func() time.Time { return t0.Add(time.Second) },
					})
					if tc.wantAccept && err != nil {
						t.Fatalf("iter %d: expected acceptance, got %v", i, err)
					}
					if !tc.wantAccept && err == nil {
						t.Fatalf("iter %d: expected rejection", i)
					}
				}
			})
		}
	})

	t.Run("I7B_hookless_rejects_ansi_only_agent_id_and_reason", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Mode = config.ModeProject
		md := validArchitectSpecMarkdown("", "")
		repo, _, opts := makeSpecTestRepo(t)
		hooksFalse := false
		t0 := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)

		if _, err := SaveBranchSpec(ctx, repo, cfg, "feat/i7b-ansi", md, SaveSpecOptions{
			AgentID:                  "\x1b[31m\x1b[0m\u202e",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              opts,
			Now:                      func() time.Time { return t0 },
		}); err == nil || !strings.Contains(err.Error(), "--agent-id") {
			t.Fatalf("expected ANSI-only --agent-id to fail closed, got %v", err)
		}

		if _, err := SaveBranchSpec(ctx, repo, cfg, "feat/i7b-ansi", md, SaveSpecOptions{
			AgentID:                  "arch-valid-1",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              opts,
			Now:                      func() time.Time { return t0.Add(time.Second) },
		}); err != nil {
			t.Fatalf("expected v1 save with valid --agent-id to succeed, got %v", err)
		}

		if _, err := SaveBranchSpec(ctx, repo, cfg, "feat/i7b-ansi", md, SaveSpecOptions{
			AgentID:                  "arch-valid-2",
			Reason:                   "\x1b[32m\x1b[0m\r\n",
			SubagentSpawnHooksActive: &hooksFalse,
			ResolveOpts:              opts,
			Now:                      func() time.Time { return t0.Add(2 * time.Second) },
		}); err == nil || !strings.Contains(err.Error(), "--reason") {
			t.Fatalf("expected ANSI-only --reason on v2 to fail closed, got %v", err)
		}
	})

	t.Run("I7C_6_spec_validate_directory_globs_extensions_and_negation", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		minTier, minEffort := skills.DomainMinFloor("architect")

		cases := []struct {
			name        string
			dirPath     string
			blockedNew  []string
			wantCheckin bool
		}{
			{"py_dir_glob_triggers_checkin", "gen/", []string{"gen/*.py"}, true},
			{"ts_dir_glob_triggers_checkin", "web/components/", []string{"**/*.ts"}, true},
			{"yml_dir_glob_triggers_checkin", "cfg/prod/", []string{"cfg/**/*.yml"}, true},
			{"negated_py_dir_glob_allows", "gen/", []string{"gen/*.py", "!gen/*.py"}, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg, err := config.DefaultConfigForProfile("strict")
				if err != nil {
					t.Fatalf("DefaultConfigForProfile: %v", err)
				}
				cfg.Bar.BlockedNewGlobs = tc.blockedNew
				md := validArchitectSpecMarkdown("- Edit `"+tc.dirPath+"`\n- New packages / subsystems: None\n", "")
				res, err := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
				if err != nil || !res.OK {
					t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, err)
				}
				if res.OwnerCheckinRequired != tc.wantCheckin {
					t.Errorf("OwnerCheckinRequired = %v (reasons=%v), want %v", res.OwnerCheckinRequired, res.OwnerCheckinReasons, tc.wantCheckin)
				}
			})
		}
	})

	t.Run("I7F_4_non_bullet_col0_label_with_col0_bullets", func(t *testing.T) {
		t.Parallel()
		repoRoot, _, _ := makeSpecTestRepo(t)
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		minTier, minEffort := skills.DomainMinFloor("architect")

		// 1. Open Decisions / Unvetted Dependencies: col-0 non-bullet + col-0 bullets (-, *, +), with & without blank line.
		for _, tc := range []struct {
			name        string
			hbExtra     string
			wantOpen    bool
			wantCheckin bool
		}{
			{
				name:        "open_decisions_col0_dash_no_blank",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n- Adopt unvetted dep X\n\n- Trailing unrelated bullet\n",
				wantOpen:    true,
				wantCheckin: true,
			},
			{
				name:        "open_decisions_col0_star_with_blank",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n\n* Confirm API retention policy\n",
				wantOpen:    true,
				wantCheckin: true,
			},
			{
				name:        "open_decisions_col0_plus_with_leading_none",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n\n+ None\n+ Adopt dep Y\n",
				wantOpen:    true,
				wantCheckin: true,
			},
			{
				name:        "open_decisions_col0_blank_then_none",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n\n- None\n",
				wantOpen:    false,
				wantCheckin: false,
			},
			{
				name:        "open_decisions_blank_then_code_fence_stops",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n\n```\n- Fake decision inside code fence\n```\n",
				wantOpen:    false,
				wantCheckin: false,
			},
			{
				name:        "open_decisions_blank_then_non_bullet_paragraph_stops",
				hbExtra:     "**Open Decisions / Unvetted Dependencies:**\n\n  Indented paragraph is not a bullet\n",
				wantOpen:    false,
				wantCheckin: false,
			},
			{
				name:        "open_decisions_blank_then_subsequent_label_preserved",
				hbExtra:     "**New packages / subsystems:**\n\n**Open Decisions / Unvetted Dependencies:**\n- Need owner sign-off\n",
				wantOpen:    true,
				wantCheckin: true,
			},
			{
				name:        "bullet_label_sibling_isolation_preserved_T2_3",
				hbExtra:     "  - Open Decisions / Unvetted Dependencies:\n  - Sibling unrelated item\n",
				wantOpen:    false,
				wantCheckin: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				md := "## Component & File Map\n- Edit `internal/mdutil/mdutil.go`\n- New packages / subsystems: None\n\n" +
					"## Interface & Invariant Contracts\n- Stable.\n\n" +
					"## Statechart & Failure Modes\n- Stateless — N/A.\n\n" +
					"## Sibling-Sink Inventory\n- Single file.\n\n" +
					"## Hard-Blocker & Trust-Boundary Check\n- All Hard Blockers pass.\n" +
					tc.hbExtra + "\n" +
					"## Work Slices & Test Matrix\n- Run `go test ./...`.\n"
				res, verr := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
				if verr != nil || !res.OK {
					t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, verr)
				}
				if res.HasOpenDecisions != tc.wantOpen {
					t.Errorf("HasOpenDecisions = %v, want %v (reasons=%v)", res.HasOpenDecisions, tc.wantOpen, res.OwnerCheckinReasons)
				}
				if res.OwnerCheckinRequired != tc.wantCheckin {
					t.Errorf("OwnerCheckinRequired = %v, want %v (reasons=%v)", res.OwnerCheckinRequired, tc.wantCheckin, res.OwnerCheckinReasons)
				}
			})
		}

		// 2. New packages / subsystems: col-0 non-bullet label + col-0 bullet (without and with blank line) vs. - None.
		for _, tc := range []struct {
			name        string
			compExtra   string
			wantCheckin bool
		}{
			{
				name:        "new_packages_col0_no_blank",
				compExtra:   "**New packages / subsystems:**\n- `internal/newpkg`\n",
				wantCheckin: true,
			},
			{
				name:        "new_packages_col0_with_blank",
				compExtra:   "**New packages / subsystems:**\n\n- `pkg/billing`\n",
				wantCheckin: true,
			},
			{
				name:        "new_packages_col0_with_blank_none",
				compExtra:   "**New packages / subsystems:**\n\n- None\n",
				wantCheckin: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				md := validArchitectSpecMarkdown("- Edit `internal/mdutil/mdutil.go`\n"+tc.compExtra, "")
				res, verr := ValidateArchitectSpec(repoRoot, cfg, md, ValidateSpecOptions{ModelTier: minTier, Effort: minEffort})
				if verr != nil || !res.OK {
					t.Fatalf("ValidateArchitectSpec failed: res=%+v err=%v", res, verr)
				}
				if res.OwnerCheckinRequired != tc.wantCheckin {
					t.Errorf("OwnerCheckinRequired = %v, want %v (reasons=%v)", res.OwnerCheckinRequired, tc.wantCheckin, res.OwnerCheckinReasons)
				}
			})
		}

		// 3. Linear O(N) stress near 64 KiB cap.
		var sb strings.Builder
		sb.WriteString("## Hard-Blocker & Trust-Boundary Check\n")
		for range 500 {
			sb.WriteString("**Open Decisions / Unvetted Dependencies:**\n\n")
		}
		sb.WriteString("- Final item\n")
		start := time.Now()
		got, found := extractLabeledSectionValue(sb.String(), "open decisions / unvetted dependencies")
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("extractLabeledSectionValue stress took %v (> 2s)", elapsed)
		}
		if !found || got != "Final item" {
			t.Fatalf("stress extractLabeledSectionValue = (%q, %v), want (\"Final item\", true)", got, found)
		}
	})
}
