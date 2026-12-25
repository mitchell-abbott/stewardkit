package skills

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func makeSyncTestRepo(t *testing.T, storage string) (string, string) {
	t.Helper()
	home := t.TempDir()
	repo := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tomlBody := "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n" +
		"\n[stewardkit.specialists]\nstorage = \"" + storage + "\"\nrepo_dir = \".stewardkit/specialists\"\n"
	mustWrite(".stewardkit.toml", tomlBody)
	mustWrite("go.mod", "module example.com/sync-test\n\ngo 1.24.0\n\nrequire github.com/spf13/cobra v1.9.1\n")
	mustWrite("AGENTS.md", "# Repo Rules\nAlways preserve generated_at during metadata-only syncs.\n")
	mustWrite("docs/intent.md", "# Owner Intent\nSingle static Go CLI.\n")
	return repo, home
}

func makeSyncTestSkillDoc(domain, ver, stackHash, rulesHash, genAt, eol, extraBody string) string {
	lines := []string{
		"---",
		"# Preserve this frontmatter comment verbatim",
		"name: stewardkit-tailored-" + domain,
		"description: \"Repo-tailored " + domain + " specialist grounded in Go 1.24 (go.mod) and StewardKit invariants\"",
		"tailored: true",
		"domain: " + domain,
		"stewardkit_version: \"" + ver + "\"",
		"stack_manifest_hash: \"" + stackHash + "\"",
		"rules_hash: \"" + rulesHash + "\"",
		"generated_at: \"" + genAt + "\"",
		"---",
		"",
		"## Scope & Stack Context",
		"",
		"- Ground all " + domain + " tasks in Go 1.24 (`go.mod`), `AGENTS.md`, and `docs/intent.md`.",
		"- Prose intentionally mentions rules_hash: \"deadbeef\" and stewardkit_version: \"0.0.1\" and stack_manifest_hash: \"0000\" which must never be rewritten.",
		"",
		"---",
		"",
		"## Core Invariants & Architecture Rules",
		"",
		"- Enforce fail-closed validation, explicit error wrapping, narrow interfaces, and deterministic sorted outputs.",
		"- Propagate `context.Context` timeouts through all I/O and subprocess boundaries without leaking resources.",
		"",
		"## Domain Failure Modes & Anti-Patterns",
		"",
		"- Avoid swallowing errors, partial mutations on failure, or uncontained relative paths across operating systems.",
		"- Fix the entire defect class in one round rather than patching a single symptom site.",
		"",
		"## Security & Performance Pitfalls",
		"",
		"- Enforce Go 1.24 `os.Root` containment, symlink/junction rejection, bounded reads, and linear-time RE2 patterns.",
		"- Redact secrets before logging or writing artifacts; never embed real credentials.",
		"",
		"## Testing & Verification Idioms",
		"",
		"- Add deterministic table-driven regression tests covering happy, boundary, and negative security cases.",
		"- Run `go vet ./...` and `go test -race ./...` to verify race-free behavior.",
		"",
		"## Workflow & Bar Guardrails",
		"",
		"- NEVER bypass Hard Bans, do not skip independent triage, and never push post-sweep edits without a fresh re-sweep.",
		"- Route non-Bar polish items to `docs/nits/<category>.md` and never edit `bar.protected_files` without explicit owner approval.",
	}
	if extraBody != "" {
		lines = append(lines, extraBody)
	}
	return strings.Join(lines, eol) + eol
}

func writeSyncTestSkill(t *testing.T, repo, domain, content string) string {
	t.Helper()
	skillPath := filepath.Join(repo, ".stewardkit", "specialists", domain, "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return skillPath
}

func setupSyncTestRepoWithSkill(t *testing.T, domain, ver, stackHash, rulesHash, genAt, eol, extraBody string) (repo, home, skillPath, doc string) {
	t.Helper()
	repo, home = makeSyncTestRepo(t, "repo")
	doc = makeSyncTestSkillDoc(domain, ver, stackHash, rulesHash, genAt, eol, extraBody)
	skillPath = writeSyncTestSkill(t, repo, domain, doc)
	return repo, home, skillPath, doc
}

func TestSyncRepoSpecialistsMetadata(t *testing.T) {
	t.Run("updates_stale_hashes_preserves_generated_at_comments_body_and_is_idempotent", func(t *testing.T) {
		fixedGenAt := "2026-01-15T12:34:56Z"
		fixedNow := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, skillPath, staleDoc := setupSyncTestRepoWithSkill(
			t, "backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), fixedGenAt, "\n", "",
		)

		// Dry-run plans update without mutating file on disk.
		dryRes, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			DryRun:            true,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err != nil {
			t.Fatalf("dry-run sync failed: %v", err)
		}
		if !dryRes.OK || !dryRes.DryRun {
			t.Fatalf("unexpected dry-run flags: %+v", dryRes)
		}
		if !slices.Equal(dryRes.UpdatedFiles, []string{".stewardkit/specialists/backend/SKILL.md"}) || len(dryRes.UnchangedFiles) != 0 {
			t.Fatalf("unexpected dry-run plan: updated=%v unchanged=%v", dryRes.UpdatedFiles, dryRes.UnchangedFiles)
		}
		afterDry, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterDry) != staleDoc {
			t.Fatalf("dry-run mutated file on disk")
		}

		// Live run updates ONLY the 3 fingerprint keys while preserving generated_at, comments, and Markdown body verbatim.
		liveRes, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			DryRun:            false,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err != nil {
			t.Fatalf("live sync failed: %v", err)
		}
		if !liveRes.OK || liveRes.DryRun {
			t.Fatalf("unexpected live flags: %+v", liveRes)
		}
		if !slices.Equal(liveRes.UpdatedFiles, []string{".stewardkit/specialists/backend/SKILL.md"}) {
			t.Fatalf("updated_files = %v", liveRes.UpdatedFiles)
		}
		afterLiveBytes, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatal(err)
		}
		afterLive := string(afterLiveBytes)

		oldSplit, err := splitRawFrontmatterStrict("backend", staleDoc)
		if err != nil {
			t.Fatal(err)
		}
		newSplit, err := splitRawFrontmatterStrict("backend", afterLive)
		if err != nil {
			t.Fatal(err)
		}
		if newSplit.body != oldSplit.body {
			t.Fatalf("Markdown body changed during metadata-only sync!\nold:\n%s\nnew:\n%s", oldSplit.body, newSplit.body)
		}
		if !strings.Contains(afterLive, "# Preserve this frontmatter comment verbatim\n") {
			t.Errorf("frontmatter comment was lost:\n%s", afterLive)
		}
		if !strings.Contains(afterLive, "generated_at: \""+fixedGenAt+"\"\n") {
			t.Errorf("generated_at was altered:\n%s", afterLive)
		}
		if !strings.Contains(afterLive, "stewardkit_version: \"1.2.3\"\n") {
			t.Errorf("stewardkit_version not updated:\n%s", afterLive)
		}
		if !strings.Contains(afterLive, "stack_manifest_hash: \""+liveRes.Fingerprint.StackManifestHash+"\"\n") {
			t.Errorf("stack_manifest_hash not updated:\n%s", afterLive)
		}
		if !strings.Contains(afterLive, "rules_hash: \""+liveRes.Fingerprint.RulesHash+"\"\n") {
			t.Errorf("rules_hash not updated:\n%s", afterLive)
		}
		if !strings.Contains(afterLive, `Prose intentionally mentions rules_hash: "deadbeef" and stewardkit_version: "0.0.1"`) {
			t.Errorf("body prose mentioning frontmatter keys was corrupted")
		}

		// Second run is strictly idempotent -> unchanged_files.
		secondRes, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err != nil {
			t.Fatalf("second sync failed: %v", err)
		}
		if len(secondRes.UpdatedFiles) != 0 || !slices.Equal(secondRes.UnchangedFiles, []string{".stewardkit/specialists/backend/SKILL.md"}) {
			t.Fatalf("expected idempotent unchanged result, got updated=%v unchanged=%v", secondRes.UpdatedFiles, secondRes.UnchangedFiles)
		}
		afterSecondBytes, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterSecondBytes, afterLiveBytes) {
			t.Fatalf("second run modified file bytes")
		}
	})

	t.Run("preserves_crlf_line_endings_and_stale_ttl_generated_at", func(t *testing.T) {
		// Intentionally older than 90d TTL to confirm generated_at is preserved and sync succeeds with warning.
		oldGenAt := "2020-01-01T00:00:00Z"
		fixedNow := func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, skillPath, _ := setupSyncTestRepoWithSkill(
			t, "backend", "0.8.0", strings.Repeat("a", 64), strings.Repeat("b", 64), oldGenAt, "\r\n", "",
		)

		res, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err != nil {
			t.Fatalf("CRLF + stale TTL sync failed: %v", err)
		}
		if len(res.UpdatedFiles) != 1 {
			t.Fatalf("expected 1 updated file, got %v", res.UpdatedFiles)
		}
		gotBytes, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		// Every LF in the file must be preceded by CR (strict CRLF preservation).
		withoutCRLF := strings.ReplaceAll(got, "\r\n", "")
		if strings.Contains(withoutCRLF, "\n") {
			t.Fatalf("CRLF file had bare LF introduced after sync")
		}
		if !strings.Contains(got, "generated_at: \""+oldGenAt+"\"\r\n") {
			t.Fatalf("generated_at not preserved with CRLF")
		}
		foundTTLWarn := false
		for _, w := range res.Warnings {
			if strings.Contains(w, "ttl_days") {
				foundTTLWarn = true
				break
			}
		}
		if !foundTTLWarn {
			t.Errorf("expected advisory ttl_days warning when generated_at is older than TTL, got warnings=%v", res.Warnings)
		}
	})

	t.Run("missing_repo_dir_returns_ok_with_warning", func(t *testing.T) {
		repo, home := makeSyncTestRepo(t, "repo")
		res, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot: repo,
			HomeDir:  home,
		})
		if err != nil {
			t.Fatalf("missing repo_dir should succeed with advisory warning, got err: %v", err)
		}
		if !res.OK || len(res.UpdatedFiles) != 0 || len(res.UnchangedFiles) != 0 || len(res.Warnings) == 0 {
			t.Fatalf("unexpected result for missing repo_dir: %+v", res)
		}
	})

	t.Run("transactional_rollback_on_mid_write_failure", func(t *testing.T) {
		fixedGenAt := "2026-01-15T12:34:56Z"
		fixedNow := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, pathA, docA := setupSyncTestRepoWithSkill(t, "backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), fixedGenAt, "\n", "")
		docB := makeSyncTestSkillDoc("frontend", "0.9.0", strings.Repeat("3", 64), strings.Repeat("4", 64), fixedGenAt, "\n", "")
		pathB := writeSyncTestSkill(t, repo, "frontend", docB)

		origWriter := syncWriteFileAtomicInRoot
		t.Cleanup(func() { syncWriteFileAtomicInRoot = origWriter })

		writeCalls := 0
		syncWriteFileAtomicInRoot = func(root, relPath string, data []byte, perm os.FileMode) error {
			writeCalls++
			if writeCalls == 2 {
				return errors.New("simulated disk write failure on second specialist")
			}
			return fsutil.WriteFileAtomicInRoot(root, relPath, data, perm)
		}

		_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err == nil || !strings.Contains(err.Error(), "simulated disk write failure") {
			t.Fatalf("expected simulated write failure, got %v", err)
		}

		// Both files must match their exact pre-sync bytes after rollback.
		gotA, err := os.ReadFile(pathA)
		if err != nil {
			t.Fatal(err)
		}
		gotB, err := os.ReadFile(pathB)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotA) != docA {
			t.Fatalf("backend SKILL.md was NOT rolled back to original bytes")
		}
		if string(gotB) != docB {
			t.Fatalf("frontend SKILL.md was unexpectedly modified")
		}
	})

	t.Run("transactional_rollback_on_post_write_validation_failure", func(t *testing.T) {
		fixedGenAt := "2026-01-15T12:34:56Z"
		fixedNow := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, pathA, validStale := setupSyncTestRepoWithSkill(t, "backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), fixedGenAt, "\n", "")
		// Second specialist has valid frontmatter keys so planning succeeds, but contains a TODO stub that fails Gate C post-write validation!
		invalidStale := makeSyncTestSkillDoc("frontend", "0.9.0", strings.Repeat("3", 64), strings.Repeat("4", 64), fixedGenAt, "\n", "- TODO: fill in real rules later")
		pathB := writeSyncTestSkill(t, repo, "frontend", invalidStale)

		_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err == nil || !strings.Contains(err.Error(), "validation failed") {
			t.Fatalf("expected validation failure with rollback, got %v", err)
		}
		gotA, _ := os.ReadFile(pathA)
		gotB, _ := os.ReadFile(pathB)
		if string(gotA) != validStale || string(gotB) != invalidStale {
			t.Fatalf("expected full rollback of all specialists when post-write validation fails")
		}
	})

	t.Run("fail_closed_on_excluded_global_and_cache_storage", func(t *testing.T) {
		// 1. ModeExcluded
		exclHome := t.TempDir()
		exclDir := t.TempDir()
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		if err != nil {
			t.Fatal(err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.ExcludePaths = []string{exclDir}
		ucOpts.Force = true
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot: exclDir,
			HomeDir:  exclHome,
		}); err == nil || !strings.Contains(err.Error(), "projectless.exclude_paths") {
			t.Errorf("expected ModeExcluded error, got %v", err)
		}

		// 2. Global Mode (no .stewardkit.toml)
		globalRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(globalRepo, "go.mod"), []byte("module example.com/g\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot: globalRepo,
			HomeDir:  t.TempDir(),
		}); err == nil || !strings.Contains(err.Error(), "Project Mode") {
			t.Errorf("expected Project Mode error in Global Mode, got %v", err)
		}

		// 3. Project Mode with storage = "cache"
		cacheRepo, cacheHome := makeSyncTestRepo(t, "cache")
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot: cacheRepo,
			HomeDir:  cacheHome,
		}); err == nil || !strings.Contains(err.Error(), `storage = "repo"`) {
			t.Errorf("expected storage = \"repo\" error, got %v", err)
		}
	})

	t.Run("fail_closed_on_symlinks_non_dirs_bad_slugs_and_missing_skill", func(t *testing.T) {
		// Non-directory entry inside specialists dir
		repo1, home1 := makeSyncTestRepo(t, "repo")
		specDir1 := filepath.Join(repo1, ".stewardkit", "specialists")
		if err := os.MkdirAll(specDir1, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(specDir1, "stray.txt"), []byte("nope"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo1, HomeDir: home1}); err == nil || !strings.Contains(err.Error(), "non-directory") {
			t.Errorf("expected non-directory error, got %v", err)
		}

		// Invalid domain slug directory
		repo2, home2 := makeSyncTestRepo(t, "repo")
		if err := os.MkdirAll(filepath.Join(repo2, ".stewardkit", "specialists", "Bad_Slug"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo2, HomeDir: home2}); err == nil || !strings.Contains(err.Error(), "invalid specialist domain") {
			t.Errorf("expected invalid domain slug error, got %v", err)
		}

		// Missing SKILL.md inside valid domain dir
		repo3, home3 := makeSyncTestRepo(t, "repo")
		if err := os.MkdirAll(filepath.Join(repo3, ".stewardkit", "specialists", "backend"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo3, HomeDir: home3}); err == nil || !strings.Contains(err.Error(), "missing SKILL.md") {
			t.Errorf("expected missing SKILL.md error, got %v", err)
		}

		// Non-regular SKILL.md (directory named SKILL.md)
		repo4, home4 := makeSyncTestRepo(t, "repo")
		if err := os.MkdirAll(filepath.Join(repo4, ".stewardkit", "specialists", "backend", "SKILL.md"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo4, HomeDir: home4}); err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Errorf("expected non-regular SKILL.md error, got %v", err)
		}

		if runtime.GOOS != "windows" {
			// Symlinked repo_dir
			repo5, home5 := makeSyncTestRepo(t, "repo")
			outside := t.TempDir()
			if err := os.MkdirAll(filepath.Join(repo5, ".stewardkit"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(repo5, ".stewardkit", "specialists")); err != nil {
				t.Fatal(err)
			}
			if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo5, HomeDir: home5}); err == nil || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("expected symlink rejection on repo_dir, got %v", err)
			}

			// Symlinked domain directory
			repo6, home6 := makeSyncTestRepo(t, "repo")
			if err := os.MkdirAll(filepath.Join(repo6, ".stewardkit", "specialists"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(repo6, ".stewardkit", "specialists", "backend")); err != nil {
				t.Fatal(err)
			}
			if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo6, HomeDir: home6}); err == nil || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("expected symlink rejection on domain dir, got %v", err)
			}

			// Symlinked SKILL.md
			repo7, home7 := makeSyncTestRepo(t, "repo")
			if err := os.MkdirAll(filepath.Join(repo7, ".stewardkit", "specialists", "backend"), 0o755); err != nil {
				t.Fatal(err)
			}
			outsideFile := filepath.Join(outside, "SKILL.md")
			if err := os.WriteFile(outsideFile, []byte("irrelevant"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideFile, filepath.Join(repo7, ".stewardkit", "specialists", "backend", "SKILL.md")); err != nil {
				t.Fatal(err)
			}
			if _, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{RepoRoot: repo7, HomeDir: home7}); err == nil || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("expected symlink rejection on SKILL.md, got %v", err)
			}
		}
	})

	t.Run("fail_closed_on_missing_or_duplicate_frontmatter_keys", func(t *testing.T) {
		cases := []struct {
			name    string
			content string
			wantErr string
		}{
			{
				name:    "missing_rules_hash",
				content: "---\nname: stewardkit-tailored-backend\nstewardkit_version: \"1.0.0\"\nstack_manifest_hash: \"aaa\"\ngenerated_at: \"2026-01-01T00:00:00Z\"\n---\nbody\n",
				wantErr: "missing required frontmatter key \"rules_hash\"",
			},
			{
				name:    "duplicate_stewardkit_version",
				content: "---\nname: stewardkit-tailored-backend\nstewardkit_version: \"1.0.0\"\nstewardkit_version: \"1.1.0\"\nstack_manifest_hash: \"aaa\"\nrules_hash: \"bbb\"\ngenerated_at: \"2026-01-01T00:00:00Z\"\n---\nbody\n",
				wantErr: "duplicate frontmatter key \"stewardkit_version\"",
			},
			{
				name:    "unclosed_frontmatter",
				content: "---\nname: stewardkit-tailored-backend\nstewardkit_version: \"1.0.0\"\n",
				wantErr: "unclosed YAML frontmatter",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, home := makeSyncTestRepo(t, "repo")
				p := filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md")
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
				_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
					RepoRoot: repo,
					HomeDir:  home,
				})
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("r1_1_rejects_whitespace_padded_domain_dir_alongside_real_domain", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX trailing-space directory name test")
		}
		repo, home := makeSyncTestRepo(t, "repo")
		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "SKILL.md")
		if err := os.WriteFile(outsideFile, []byte("outside secret"), 0o644); err != nil {
			t.Fatal(err)
		}

		realSkill := filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(realSkill), 0o755); err != nil {
			t.Fatal(err)
		}
		origDoc := makeSyncTestSkillDoc("backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), "2026-01-15T12:34:56Z", "\n", "")
		if err := os.WriteFile(realSkill, []byte(origDoc), 0o644); err != nil {
			t.Fatal(err)
		}

		paddedDir := filepath.Join(repo, ".stewardkit", "specialists", " backend ")
		if err := os.MkdirAll(paddedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(paddedDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}

		_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
		})
		if err == nil || !strings.Contains(err.Error(), "invalid specialist domain directory") {
			t.Fatalf("expected whitespace-padded domain directory rejection, got err=%v", err)
		}
		gotReal, readErr := os.ReadFile(realSkill)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(gotReal) != origDoc {
			t.Fatalf("real backend SKILL.md must not be mutated when invalid sibling entry is rejected")
		}
	})

	t.Run("r1_2_redacts_secrets_in_result_copy_and_marshal_json", func(t *testing.T) {
		ghTok := "ghp_" + strings.Repeat("Q7w8", 10)
		urlPass := strings.Repeat("Z9x8", 3)
		urlCred := "https://alice:" + urlPass + "@git.acme-internal.org/repo.git"

		// Nil receiver returns non-nil slices so JSON emits [] rather than null.
		var nilRes *SyncMetadataResult
		nilCopy := nilRes.RedactedCopy()
		if nilCopy.UpdatedFiles == nil || nilCopy.UnchangedFiles == nil || nilCopy.Warnings == nil {
			t.Fatalf("expected non-nil slices from nil RedactedCopy, got %+v", nilCopy)
		}

		// Direct MarshalJSON redacts all secret-bearing fields and preserves HTML chars (SetEscapeHTML(false)).
		rawRes := &SyncMetadataResult{
			OK:       true,
			RepoRoot: "/tmp/" + ghTok + "/repo",
			DryRun:   true,
			Fingerprint: TailorFingerprint{
				StewardKitVersion: "1.2.3-" + ghTok,
				StackManifestHash: strings.Repeat("a", 64),
				RulesHash:         strings.Repeat("b", 64),
			},
			UpdatedFiles:   []string{".stewardkit/" + ghTok + "/backend/SKILL.md"},
			UnchangedFiles: []string{".stewardkit/" + urlCred + "/frontend/SKILL.md"},
			Warnings:       []string{"remote " + urlCred + " & <tag> token " + ghTok},
		}
		directBytes, err := rawRes.MarshalJSON()
		if err != nil {
			t.Fatalf("MarshalJSON() failed: %v", err)
		}
		if !strings.Contains(string(directBytes), "& <tag>") {
			t.Errorf("MarshalJSON() should disable HTML escaping: %s", string(directBytes))
		}
		marshaledPtr, err := json.Marshal(rawRes)
		if err != nil {
			t.Fatalf("json.Marshal(ptr) failed: %v", err)
		}
		marshaledVal, err := json.Marshal(*rawRes)
		if err != nil {
			t.Fatalf("json.Marshal(val) failed: %v", err)
		}
		for label, blob := range map[string]string{
			"direct": string(directBytes),
			"ptr":    string(marshaledPtr),
			"val":    string(marshaledVal),
		} {
			if strings.Contains(blob, ghTok) {
				t.Errorf("MarshalJSON(%s) leaked raw token: %s", label, blob)
			}
			if strings.Contains(blob, urlPass) {
				t.Errorf("MarshalJSON(%s) leaked raw URL password: %s", label, blob)
			}
		}

		// End-to-end SyncRepoSpecialistsMetadata with synthetic token in specialists.repo_dir.
		repo, home := makeSyncTestRepo(t, "repo")
		secretRepoDir := ".stewardkit/" + ghTok + "/specialists"
		tomlBody := "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n" +
			"\n[stewardkit.specialists]\nstorage = \"repo\"\nrepo_dir = \"" + secretRepoDir + "\"\n"
		if err := os.WriteFile(filepath.Join(repo, ".stewardkit.toml"), []byte(tomlBody), 0o644); err != nil {
			t.Fatal(err)
		}
		skillPath := filepath.Join(repo, filepath.FromSlash(secretRepoDir), "backend", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
			t.Fatal(err)
		}
		staleDoc := makeSyncTestSkillDoc("backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), "2020-01-01T00:00:00Z", "\n", "")
		if err := os.WriteFile(skillPath, []byte(staleDoc), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("SyncRepoSpecialistsMetadata with secret repo_dir failed: %v", err)
		}
		blobBytes, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal(res) failed: %v", err)
		}
		if strings.Contains(string(blobBytes), ghTok) {
			t.Fatalf("SyncMetadataResult.MarshalJSON leaked raw token from specialists.repo_dir: %s", string(blobBytes))
		}
	})

	t.Run("r1_3_rejects_intermediate_ancestor_symlink_in_multi_segment_repo_dir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink intermediate ancestor test")
		}
		repo, home := makeSyncTestRepo(t, "repo")
		tomlBody := "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n" +
			"\n[stewardkit.specialists]\nstorage = \"repo\"\nrepo_dir = \"team/specialists\"\n"
		if err := os.WriteFile(filepath.Join(repo, ".stewardkit.toml"), []byte(tomlBody), 0o644); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		outsideSkill := filepath.Join(outside, "specialists", "backend", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(outsideSkill), 0o755); err != nil {
			t.Fatal(err)
		}
		staleDoc := makeSyncTestSkillDoc("backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), "2026-01-15T12:34:56Z", "\n", "")
		if err := os.WriteFile(outsideSkill, []byte(staleDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, "team")); err != nil {
			t.Fatal(err)
		}

		_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
		})
		if err == nil || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction for symlinked intermediate segment 'team', got err=%v", err)
		}
	})

	t.Run("transactional_rollback_on_missing_hard_blocker_in_core_specialist", func(t *testing.T) {
		fixedGenAt := "2026-01-15T12:34:56Z"
		fixedNow := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, backendPath, origBackend := setupSyncTestRepoWithSkill(
			t, "backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), fixedGenAt, "\n", "",
		)
		origGitWorkflow := makeSyncTestSkillDoc(
			"git-workflow", "0.9.0", strings.Repeat("3", 64), strings.Repeat("4", 64), fixedGenAt, "\n", "",
		)
		gitWorkflowPath := writeSyncTestSkill(t, repo, "git-workflow", origGitWorkflow)

		// Add a new (Hard Blocker) heading to AGENTS.md that backend's body does not yet mirror.
		newAgentsMD := "# Repo Rules\n\n## No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker)\nUse vetted AST parsers.\n"
		if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte(newAgentsMD), 0o644); err != nil {
			t.Fatal(err)
		}

		_, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err == nil {
			t.Fatalf("expected SyncRepoSpecialistsMetadata to fail when core specialist omits AGENTS.md Hard Blocker")
		}
		for _, wantSub := range []string{
			"validation failed",
			"missing_hard_blocker",
			"No Hand-Rolled Grammar Parsers & hooks guard Threat-Model Boundary",
			"skills sync-metadata cannot clear body drift",
		} {
			if !strings.Contains(err.Error(), wantSub) {
				t.Errorf("error missing %q: %v", wantSub, err)
			}
		}

		// Both specialists must be rolled back byte-for-byte (rules_hash must remain untouched).
		gotBackend, readErr := os.ReadFile(backendPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		gotGitWorkflow, readErr := os.ReadFile(gitWorkflowPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(gotBackend) != origBackend {
			t.Fatalf("backend SKILL.md was NOT rolled back byte-for-byte after missing_hard_blocker failure")
		}
		if string(gotGitWorkflow) != origGitWorkflow {
			t.Fatalf("git-workflow SKILL.md was NOT rolled back byte-for-byte after missing_hard_blocker failure")
		}

		// Once backend mirrors the Hard Blocker in its Markdown body, sync-metadata succeeds cleanly.
		updatedBackend := makeSyncTestSkillDoc(
			"backend",
			"0.9.0",
			strings.Repeat("1", 64),
			strings.Repeat("2", 64),
			"2026-01-20T00:00:00Z",
			"\n",
			"- **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary**: use vetted AST parsers.",
		)
		writeSyncTestSkill(t, repo, "backend", updatedBackend)

		res, err := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if err != nil {
			t.Fatalf("expected SyncRepoSpecialistsMetadata to succeed after mirroring Hard Blocker, got: %v", err)
		}
		if !res.OK || len(res.UpdatedFiles) != 2 {
			t.Fatalf("unexpected sync result after mirroring Hard Blocker: %+v", res)
		}
	})

	t.Run("dry_run_and_unchanged_specialist_fail_closed_on_missing_hard_blocker", func(t *testing.T) {
		fixedGenAt := "2026-01-15T12:34:56Z"
		fixedNow := func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
		repo, home, backendPath, origBackend := setupSyncTestRepoWithSkill(
			t, "backend", "0.9.0", strings.Repeat("1", 64), strings.Repeat("2", 64), fixedGenAt, "\n", "",
		)

		// Add a (Hard Blocker) heading to AGENTS.md that backend's body omits.
		newAgentsMD := "# Repo Rules\n\n## No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker)\nUse vetted AST parsers.\n"
		if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte(newAgentsMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// (a) --dry-run MUST fail closed on missing_hard_blocker without modifying files.
		_, dryErr := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			DryRun:            true,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if dryErr == nil || !strings.Contains(dryErr.Error(), "missing_hard_blocker") {
			t.Fatalf("expected --dry-run to fail closed with missing_hard_blocker, got %v", dryErr)
		}
		gotDry, readErr := os.ReadFile(backendPath)
		if readErr != nil || string(gotDry) != origBackend {
			t.Fatalf("--dry-run unexpectedly modified backend SKILL.md (readErr=%v)", readErr)
		}

		// (b) An UNCHANGED specialist (all frontmatter hashes already match live pkt) with body drift
		// MUST still fail closed rather than returning early with len(toWrite) == 0.
		cfg, err := config.Load(context.Background(), repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		pkt, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{StewardKitVersion: "1.2.3"})
		if err != nil {
			t.Fatalf("InspectRepoContext: %v", err)
		}
		unchangedDrifted := makeSyncTestSkillDoc(
			"backend",
			pkt.Fingerprint.StewardKitVersion,
			pkt.Fingerprint.StackManifestHash,
			pkt.Fingerprint.RulesHash,
			fixedGenAt,
			"\n",
			"",
		)
		writeSyncTestSkill(t, repo, "backend", unchangedDrifted)

		_, unchangedErr := SyncRepoSpecialistsMetadata(context.Background(), SyncMetadataOptions{
			RepoRoot:          repo,
			HomeDir:           home,
			StewardKitVersion: "1.2.3",
			Now:               fixedNow,
		})
		if unchangedErr == nil || !strings.Contains(unchangedErr.Error(), "missing_hard_blocker") {
			t.Fatalf("expected unchanged specialist with body drift to fail closed with missing_hard_blocker, got %v", unchangedErr)
		}
	})
}
