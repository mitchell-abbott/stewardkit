package installer_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
)

func strP(s string) *string     { return &s }
func boolP(b bool) *bool        { return &b }
func floatP(f float64) *float64 { return &f }

func requireSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink requires elevated privileges or Developer Mode on Windows: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q) failed: %v", target, link, err)
	}
}

func makeFakeKit(t *testing.T, root string) string {
	t.Helper()
	kit := filepath.Join(root, "fake-kit")
	if err := os.MkdirAll(filepath.Join(kit, ".claude-plugin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kit, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, "plugin.json"), []byte(`{"name":"stewardkit","description":"Test kit"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, ".claude-plugin", "plugin.json"), []byte(`{"name":"stewardkit","skills":"./skills"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, ".claude-plugin", "marketplace.json"), []byte(`{"name":"stewardkit"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, "rules", "AGENTS.md"), []byte("# Global Rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, skill := range installer.ManagedSkillNames {
		sdir := filepath.Join(kit, "skills", skill)
		if err := os.MkdirAll(sdir, 0o755); err != nil {
			t.Fatal(err)
		}
		content := "---\nname: " + skill + "\ndescription: Skill " + skill + "\n---\n\n# " + skill + "\n"
		if err := os.WriteFile(filepath.Join(sdir, "SKILL.md"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Ignored junk that copy mode must never include
	if err := os.MkdirAll(filepath.Join(kit, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pycache := filepath.Join(kit, "skills", installer.ManagedSkillNames[0], "__pycache__")
	if err := os.MkdirAll(pycache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pycache, "a.pyc"), []byte{0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	return kit
}

func TestSyncRepoLifecycleCheckDriftBackfillCapAndSymlinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Sync creates managed targets, second sync is unchanged, check detects drift.
	repo := t.TempDir()
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses = []string{"antigravity", "claude", "copilot"}
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatal(err)
	}

	// Dry-run writes nothing
	dryRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run sync failed: %v", err)
	}
	if !dryRep.OK() || len(dryRep.Results) != 4 {
		t.Fatalf("unexpected dry-run report: ok=%v results=%v", dryRep.OK(), dryRep.Results)
	}
	if _, err := os.Stat(filepath.Join(repo, "AGENTS.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not have created AGENTS.md")
	}

	// Check detects drift before sync
	chk1, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true})
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if chk1.OK() || !chk1.HasDrift() {
		t.Fatalf("expected drift before initial sync")
	}
	for _, r := range chk1.Results {
		if r.Status != "drift" {
			t.Errorf("expected drift for %s, got %s", r.RelPath, r.Status)
		}
	}

	// Real sync creates all 4 files
	rep1, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{})
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if !rep1.OK() {
		t.Fatalf("sync errors: %v", rep1.Errors)
	}
	for _, r := range rep1.Results {
		if r.Status != "created" {
			t.Errorf("expected created for %s, got %s", r.RelPath, r.Status)
		}
	}

	// Second sync is idempotent
	rep2, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{})
	if err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	for _, r := range rep2.Results {
		if r.Status != "unchanged" {
			t.Errorf("expected unchanged for %s, got %s", r.RelPath, r.Status)
		}
	}

	// CheckSyncDrift reports clean when synced
	drifted, warns := installer.CheckSyncDrift(ctx, repo, cfg)
	if len(drifted) != 0 || len(warns) != 0 {
		t.Errorf("expected clean CheckSyncDrift, got drifted=%v warns=%v", drifted, warns)
	}

	// Modify AGENTS.md managed block -> CheckSyncDrift reports drift + warning
	agentsPath := filepath.Join(repo, "AGENTS.md")
	if err := os.WriteFile(agentsPath, []byte("# Custom Header\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	drifted, warns = installer.CheckSyncDrift(ctx, repo, cfg)
	if len(drifted) != 1 || drifted[0] != "AGENTS.md" {
		t.Errorf("CheckSyncDrift drifted = %v, want [AGENTS.md]", drifted)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "AGENTS.md") {
		t.Errorf("CheckSyncDrift warnings = %v", warns)
	}

	// Global mode CheckSyncDrift is a no-op
	globalCfg := *cfg
	globalCfg.Mode = config.ModeGlobal
	gd, gw := installer.CheckSyncDrift(ctx, repo, &globalCfg)
	if len(gd) != 0 || len(gw) != 0 {
		t.Errorf("expected empty CheckSyncDrift in Global Mode, got %v %v", gd, gw)
	}

	// 2. Antigravity 24,000-byte cap enforcement
	oversized := strings.Repeat("a", harnesses.AntigravityMaxRuleBytes) + "\n"
	if err := os.WriteFile(agentsPath, []byte(oversized), 0o644); err != nil {
		t.Fatal(err)
	}
	capRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true})
	if err != nil {
		t.Fatalf("cap check returned unexpected error: %v", err)
	}
	if capRep.OK() || len(capRep.Errors) == 0 {
		t.Fatalf("expected Antigravity 24KB size cap error, got ok=%v errors=%v", capRep.OK(), capRep.Errors)
	}
	if !strings.Contains(capRep.Errors[0], "exceeds max rule size of 24,000 bytes") {
		t.Errorf("unexpected cap error message: %q", capRep.Errors[0])
	}

	// 3. Backfill harnesses: legacy 5-harness list -> "all", preserving comments and CRLF
	bfRepo := t.TempDir()
	legacyTOML := "# Keep this comment\r\n[stewardkit]\r\nprofile = \"standard\"\r\nharnesses = [\"antigravity\", \"claude\", \"codex\", \"copilot\", \"junie\"] # inline\r\n"
	if err := os.WriteFile(filepath.Join(bfRepo, config.ConfigFilename), []byte(legacyTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	// Reject --check + --backfill-harnesses
	if _, err := installer.SyncRepo(ctx, bfRepo, installer.SyncOptions{Check: true, BackfillHarnesses: true}); err == nil {
		t.Errorf("expected error when combining --check and --backfill-harnesses")
	}

	bfRep, err := installer.SyncRepo(ctx, bfRepo, installer.SyncOptions{BackfillHarnesses: true})
	if err != nil {
		t.Fatalf("backfill sync failed: %v", err)
	}
	if bfRep.HarnessesBackfill == nil || *bfRep.HarnessesBackfill != "updated" {
		t.Fatalf("HarnessesBackfill = %v, want updated", bfRep.HarnessesBackfill)
	}
	rewritten, err := os.ReadFile(filepath.Join(bfRepo, config.ConfigFilename))
	if err != nil {
		t.Fatal(err)
	}
	rewrittenStr := string(rewritten)
	if !strings.Contains(rewrittenStr, `harnesses = "all" # inline`) || !strings.Contains(rewrittenStr, "# Keep this comment\r\n") {
		t.Errorf("backfill did not preserve comments/CRLF:\n%q", rewrittenStr)
	}

	// Second backfill reports unchanged
	bfRep2, err := installer.SyncRepo(ctx, bfRepo, installer.SyncOptions{BackfillHarnesses: true})
	if err != nil {
		t.Fatalf("second backfill failed: %v", err)
	}
	if bfRep2.HarnessesBackfill == nil || *bfRep2.HarnessesBackfill != "unchanged" {
		t.Errorf("second HarnessesBackfill = %v, want unchanged", bfRep2.HarnessesBackfill)
	}

	// Custom subset is preserved (skipped)
	customRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(customRepo, config.ConfigFilename), []byte("[stewardkit]\nharnesses = [\"claude\", \"codex\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	customRep, err := installer.SyncRepo(ctx, customRepo, installer.SyncOptions{BackfillHarnesses: true})
	if err != nil {
		t.Fatalf("custom backfill failed: %v", err)
	}
	if customRep.HarnessesBackfill == nil || *customRep.HarnessesBackfill != "skipped" {
		t.Errorf("custom HarnessesBackfill = %v, want skipped", customRep.HarnessesBackfill)
	}

	// 4. Symlink rejection in SyncRepo
	symRepo := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outsideFile, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symRepo, config.ConfigFilename), []byte("[stewardkit]\nharnesses = [\"claude\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	requireSymlink(t, outsideFile, filepath.Join(symRepo, "CLAUDE.md"))
	if _, err := installer.SyncRepo(ctx, symRepo, installer.SyncOptions{}); err == nil {
		t.Errorf("expected SyncRepo to reject symlinked CLAUDE.md")
	}

	// 5. UninstallRepo preserves user text and deletes empty/frontmatter-only files
	unRepo := t.TempDir()
	if _, err := installer.InitRepo(ctx, unRepo, installer.InitOptions{
		Harnesses: []string{"claude", "copilot"},
	}); err != nil {
		t.Fatal(err)
	}
	// Prepend user text to CLAUDE.md
	claudePath := filepath.Join(unRepo, "CLAUDE.md")
	origClaude, _ := os.ReadFile(claudePath)
	if err := os.WriteFile(claudePath, append([]byte("# User Notes\n\n"), origClaude...), 0o644); err != nil {
		t.Fatal(err)
	}
	unActions, err := installer.UninstallRepo(ctx, unRepo, installer.UninstallRepoOptions{RemoveConfig: true})
	if err != nil {
		t.Fatalf("UninstallRepo failed: %v", err)
	}
	if len(unActions) == 0 {
		t.Fatal("expected uninstall actions")
	}
	remainingClaude, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(remainingClaude) != "# User Notes\n" {
		t.Errorf("remaining CLAUDE.md = %q, want %q", string(remainingClaude), "# User Notes\n")
	}
	if _, err := os.Stat(filepath.Join(unRepo, ".github", "instructions", "stewardkit.instructions.md")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("frontmatter-only Copilot instructions should have been deleted")
	}
	if _, err := os.Stat(filepath.Join(unRepo, config.ConfigFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf(".stewardkit.toml should have been removed with RemoveConfig=true")
	}

	// 6. Regular-file parent collision (.github) fails closed in SyncRepo (--check, normal, --backfill-harnesses)
	t.Run("SyncRepo fails closed on regular-file parent with zero partial writes", func(t *testing.T) {
		t.Parallel()
		legacyCfg := "[stewardkit]\nprofile = \"standard\"\nharnesses = [\"antigravity\", \"claude\", \"codex\", \"copilot\", \"junie\"]\n"

		cases := []struct {
			name string
			opts installer.SyncOptions
		}{
			{name: "sync", opts: installer.SyncOptions{}},
			{name: "check", opts: installer.SyncOptions{Check: true}},
			{name: "backfill-harnesses", opts: installer.SyncOptions{BackfillHarnesses: true}},
		}
		for _, tc := range cases {
			badRepo := t.TempDir()
			cfgPath := filepath.Join(badRepo, config.ConfigFilename)
			if err := os.WriteFile(cfgPath, []byte(legacyCfg), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(badRepo, ".github"), []byte("regular file\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			_, err := installer.SyncRepo(ctx, badRepo, tc.opts)
			if err == nil {
				t.Fatalf("%s: expected *config.ConfigError, got nil", tc.name)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("%s: expected *config.ConfigError, got %T: %v", tc.name, err, err)
			}
			gotCfg, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if string(gotCfg) != legacyCfg {
				t.Errorf("%s: .stewardkit.toml was modified despite pre-validation failure:\n%q", tc.name, string(gotCfg))
			}
			for _, unwanted := range []string{"AGENTS.md", "CLAUDE.md"} {
				if _, statErr := os.Lstat(filepath.Join(badRepo, unwanted)); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("%s: partial file %q was created (stat err: %v)", tc.name, unwanted, statErr)
				}
			}
		}
	})
}

func TestInitRepoProfilesTeamAuditsCIAndPerBranchFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Light profile with --scaffold-docs skips findings & nits README
	lightRepo := t.TempDir()
	lightRep, err := installer.InitRepo(ctx, lightRepo, installer.InitOptions{
		Profile:      strP("light"),
		ScaffoldDocs: true,
	})
	if err != nil {
		t.Fatalf("light init failed: %v", err)
	}
	if !lightRep.OK() {
		t.Fatalf("light init errors: %v", lightRep.Errors)
	}
	if len(lightRep.Scaffolded) != 2 {
		t.Errorf("light scaffolded = %v, want 2 (intent + how-it-works)", lightRep.Scaffolded)
	}

	// 2. Strict profile with --scaffold-docs scaffolds tests, findings, nits README
	strictRepo := t.TempDir()
	strictRep, err := installer.InitRepo(ctx, strictRepo, installer.InitOptions{
		Profile:          strP("strict"),
		ScaffoldDocs:     true,
		SecurityAudit:    boolP(false),
		PerformanceAudit: boolP(false),
		Full:             true,
	})
	if err != nil {
		t.Fatalf("strict init failed: %v", err)
	}
	if len(strictRep.Scaffolded) != 5 {
		t.Errorf("strict scaffolded = %v, want 5", strictRep.Scaffolded)
	}
	strictCfg, err := config.Load(ctx, strictRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatal(err)
	}
	if strictCfg.Bar.SecurityAudit || strictCfg.Bar.PerformanceAudit {
		t.Errorf("expected security_audit=false and performance_audit=false")
	}

	// Re-init without --force fails closed
	if _, err := installer.InitRepo(ctx, strictRepo, installer.InitOptions{}); err == nil {
		t.Errorf("expected second init without --force to fail")
	}

	// 3. --team + --scaffold-docs + --update-gitignore + --update-gitattributes + --scaffold-ci
	teamRepo := t.TempDir()
	teamRep, err := installer.InitRepo(ctx, teamRepo, installer.InitOptions{
		Profile:             strP("standard"),
		Team:                true,
		ScaffoldDocs:        true,
		ScaffoldCI:          true,
		UpdateGitignore:     true,
		UpdateGitattributes: true,
	})
	if err != nil {
		t.Fatalf("team init failed: %v", err)
	}
	if !teamRep.OK() {
		t.Fatalf("team init errors: %v", teamRep.Errors)
	}
	if teamRep.GitignoreStatus == nil || *teamRep.GitignoreStatus != "created" {
		t.Errorf("gitignore_status = %v, want created", teamRep.GitignoreStatus)
	}
	if teamRep.GitattributesStatus == nil || *teamRep.GitattributesStatus != "created" {
		t.Errorf("gitattributes_status = %v, want created", teamRep.GitattributesStatus)
	}
	for _, rel := range []string{
		"docs/decisions/README.md",
		"docs/architecture/README.md",
		"docs/nits/README.md",
		".github/workflows/stewardkit-ci.yml",
		".gitignore",
		".gitattributes",
	} {
		if _, err := os.Stat(filepath.Join(teamRepo, filepath.FromSlash(rel))); err != nil {
			t.Errorf("expected %s to exist: %v", rel, err)
		}
	}

	// 4. Per-branch docs.findings directory scaffolds docs/findings/README.md
	branchRepo := t.TempDir()
	branchRep, err := installer.InitRepo(ctx, branchRepo, installer.InitOptions{
		Profile:      strP("standard"),
		DocsFindings: strP("docs/findings"),
		ScaffoldDocs: true,
	})
	if err != nil {
		t.Fatalf("per-branch findings init failed: %v", err)
	}
	readmePath := filepath.Join(branchRepo, "docs", "findings", "README.md")
	readmeData, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("expected per-branch findings README at %s: %v (scaffolded=%v)", readmePath, err, branchRep.Scaffolded)
	}
	if !strings.Contains(string(readmeData), "Per-Branch Findings & Sweep Logs") {
		t.Errorf("unexpected findings dir README content:\n%s", string(readmeData))
	}

	t.Run("non-directory ancestor paths fail closed before writing any files", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name         string
			setup        func(t *testing.T, repo string)
			scaffoldDocs bool
		}{
			{
				name: "docs is a regular file",
				setup: func(t *testing.T, repo string) {
					t.Helper()
					if err := os.WriteFile(filepath.Join(repo, "docs"), []byte("not a dir\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				scaffoldDocs: true,
			},
			{
				name: "docs/nits is a regular file",
				setup: func(t *testing.T, repo string) {
					t.Helper()
					if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(repo, "docs", "nits"), []byte("not a dir\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				scaffoldDocs: true,
			},
			{
				name: ".github is a regular file",
				setup: func(t *testing.T, repo string) {
					t.Helper()
					if err := os.WriteFile(filepath.Join(repo, ".github"), []byte("not a dir\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
				scaffoldDocs: false,
			},
		}

		for _, tc := range cases {
			for _, dryRun := range []bool{true, false} {
				repo := t.TempDir()
				tc.setup(t, repo)

				_, err := installer.InitRepo(ctx, repo, installer.InitOptions{
					Profile:      strP("standard"),
					ScaffoldDocs: tc.scaffoldDocs,
					DryRun:       dryRun,
				})
				if err == nil {
					t.Fatalf("%s (dryRun=%v): expected *config.ConfigError, got nil", tc.name, dryRun)
				}
				var cfgErr *config.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Fatalf("%s (dryRun=%v): expected *config.ConfigError, got %T: %v", tc.name, dryRun, err, err)
				}
				// Verify zero partial files were written (no .stewardkit.toml, no AGENTS.md).
				for _, unwanted := range []string{config.ConfigFilename, "AGENTS.md", "CLAUDE.md"} {
					if _, statErr := os.Lstat(filepath.Join(repo, unwanted)); !errors.Is(statErr, os.ErrNotExist) {
						t.Errorf("%s (dryRun=%v): partial file %q was created (stat err: %v)", tc.name, dryRun, unwanted, statErr)
					}
				}
			}
		}
	})
}

func TestInstallGlobalEmbeddedSymlinkDryRunDotfilesAndLeafSymlinkRejection(t *testing.T) {
	ctx := context.Background()

	// 1. Copy from embedded KitAssets (no KitRoot, no STEWARDKIT_ROOT)
	t.Setenv("STEWARDKIT_ROOT", "")
	homeEmb := t.TempDir()
	actions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   homeEmb,
		Harnesses: []string{"antigravity", "claude", "copilot"},
		Mode:      "copy",
		Env:       map[string]string{},
	})
	if err != nil {
		t.Fatalf("embedded install-global copy failed: %v", err)
	}
	if len(installer.ManagedSkillNames) != 5 {
		t.Fatalf("expected 5 ManagedSkillNames, got %d: %v", len(installer.ManagedSkillNames), installer.ManagedSkillNames)
	}
	if len(actions) != 1+2*len(installer.ManagedSkillNames) { // 1 plugin + 5 claude skills + 5 copilot skills
		t.Fatalf("expected %d actions, got %d: %+v", 1+2*len(installer.ManagedSkillNames), len(actions), actions)
	}
	for _, a := range actions {
		if a.Action != "copy" {
			t.Errorf("expected action=copy, got %+v", a)
		}
	}
	// Verify plugin.json, .claude-plugin/plugin.json, rules/AGENTS.md, assets/logo.svg, hooks.json, hooks/hooks.json, skills exist, and marketplace.json is NOT copied
	pluginDir := filepath.Join(homeEmb, ".gemini", "config", "plugins", "stewardkit")
	for _, rel := range []string{"plugin.json", ".claude-plugin/plugin.json", "rules/AGENTS.md", "assets/logo.svg", "hooks.json", "hooks/hooks.json", "skills/steward-init/SKILL.md", "skills/steward-simplify/SKILL.md"} {
		if _, err := os.Stat(filepath.Join(pluginDir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("expected embedded asset %s to be copied: %v", rel, err)
		}
	}
	for _, skillDir := range []string{
		filepath.Join(homeEmb, ".claude", "skills", "steward-simplify", "SKILL.md"),
		filepath.Join(homeEmb, ".copilot", "skills", "steward-simplify", "SKILL.md"),
	} {
		if _, err := os.Stat(skillDir); err != nil {
			t.Errorf("expected steward-simplify copied to %s: %v", skillDir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(pluginDir, ".claude-plugin", "marketplace.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("marketplace.json should NOT be copied into Antigravity plugin dir")
	}
	// Verify second embedded copy run is idempotent ("unchanged")
	actions2, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   homeEmb,
		Harnesses: []string{"antigravity", "claude", "copilot"},
		Mode:      "copy",
		Env:       map[string]string{},
	})
	if err != nil {
		t.Fatalf("second embedded copy failed: %v", err)
	}
	for _, a := range actions2 {
		if a.Action != "unchanged" {
			t.Errorf("expected unchanged on second run, got %+v", a)
		}
	}

	// 2. Dry-run makes zero filesystem mutations
	dryHome := t.TempDir()
	dryActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:    dryHome,
		InstallAll: true,
		Mode:       "copy",
		DryRun:     true,
		Env:        map[string]string{},
	})
	if err != nil {
		t.Fatalf("dry-run install-global failed: %v", err)
	}
	if len(dryActions) == 0 {
		t.Fatal("expected non-empty dry-run actions")
	}
	entries, err := os.ReadDir(dryHome)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("dry-run created unexpected entries in home: %v", entries)
	}

	// 3. --mode symlink without on-disk kit root fails cleanly (never silently falls back to copy)
	outsideCWD := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(outsideCWD); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	symNoKitHome := t.TempDir()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   symNoKitHome,
		Harnesses: []string{"claude"},
		Mode:      "symlink",
		Env:       map[string]string{},
	}); err == nil {
		t.Errorf("expected --mode symlink without on-disk kit root to fail cleanly")
	}

	// 4. --mode symlink with explicit fake kit root installs symlinks and preserves config.json
	kit := makeFakeKit(t, t.TempDir())
	symHome := t.TempDir()
	cfgJSON := filepath.Join(symHome, ".gemini", "config", "config.json")
	if err := os.MkdirAll(filepath.Dir(cfgJSON), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgJSON, []byte(`{"theme":"dark"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		symActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			KitRoot:    kit,
			HomeDir:    symHome,
			InstallAll: true,
			Mode:       "symlink",
			Env:        map[string]string{},
		})
		if err != nil {
			t.Fatalf("symlink install-global failed: %v", err)
		}
		for _, a := range symActions {
			if a.Action != "symlink" {
				t.Errorf("expected symlink action, got %+v", a)
			}
		}
		gotCfg, _ := os.ReadFile(cfgJSON)
		if string(gotCfg) != `{"theme":"dark"}`+"\n" {
			t.Errorf("config.json was modified: %q", string(gotCfg))
		}
	}

	// 5. Dotfiles-symlinked parent directory works cleanly, while leaf symlink on global rules is rejected
	dotHome := t.TempDir()
	dotfilesClaude := filepath.Join(t.TempDir(), "dotfiles-claude")
	if err := os.MkdirAll(dotfilesClaude, 0o755); err != nil {
		t.Fatal(err)
	}
	requireSymlink(t, dotfilesClaude, filepath.Join(dotHome, ".claude"))

	// Copy skills into dotfiles-symlinked ~/.claude works cleanly
	dotActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   dotHome,
		Harnesses: []string{"claude"},
		Mode:      "copy",
		Env:       map[string]string{},
	})
	if err != nil {
		t.Fatalf("install-global into dotfiles-symlinked ~/.claude failed: %v", err)
	}
	if len(dotActions) != len(installer.ManagedSkillNames) {
		t.Fatalf("expected %d skill copy actions, got %d", len(installer.ManagedSkillNames), len(dotActions))
	}
	for _, skill := range []string{"steward-init", "steward-simplify"} {
		if _, err := os.Stat(filepath.Join(dotfilesClaude, "skills", skill, "SKILL.md")); err != nil {
			t.Errorf("expected skill %s copied into dotfiles target: %v", skill, err)
		}
	}

	// Leaf symlink at ~/.claude/CLAUDE.md MUST be rejected by --with-global-rules (both real and dry-run)
	secretTarget := filepath.Join(t.TempDir(), "secret.md")
	if err := os.WriteFile(secretTarget, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	requireSymlink(t, secretTarget, filepath.Join(dotfilesClaude, "CLAUDE.md"))
	for _, dry := range []bool{true, false} {
		_, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			HomeDir:         dotHome,
			Harnesses:       []string{"claude"},
			Mode:            "copy",
			WithGlobalRules: true,
			DryRun:          dry,
			Env:             map[string]string{},
		})
		if err == nil || !strings.Contains(err.Error(), "refusing to modify symlinked global rules file") {
			t.Errorf("dry=%v: expected leaf symlink rejection error, got %v", dry, err)
		}
	}
	// Uninstall skips symlinked global rules file without touching secretTarget
	unActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   dotHome,
		Harnesses: []string{"claude"},
		Uninstall: true,
		Env:       map[string]string{},
	})
	if err != nil {
		t.Fatalf("uninstall with symlinked CLAUDE.md failed: %v", err)
	}
	foundSkip := false
	for _, a := range unActions {
		if strings.HasSuffix(a.Target, "CLAUDE.md") && a.Action == "skip" && strings.Contains(a.Detail, "symlinked") {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Errorf("expected skip action for symlinked CLAUDE.md, got %+v", unActions)
	}
	secretData, _ := os.ReadFile(secretTarget)
	if string(secretData) != "secret\n" {
		t.Errorf("secret target was altered!")
	}

	// 6. Broken/cyclic symlink ancestor fails closed
	brokenHome := t.TempDir()
	requireSymlink(t, filepath.Join(brokenHome, "nonexistent-target"), filepath.Join(brokenHome, ".claude"))
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   brokenHome,
		Harnesses: []string{"claude"},
		Mode:      "copy",
		Env:       map[string]string{},
	}); err == nil {
		t.Errorf("expected broken symlink ancestor to fail closed")
	}

	// 7. HERMES_HOME override & ~/.gemini disambiguation
	hermesHome := t.TempDir()
	customHermes := filepath.Join(hermesHome, "custom-hermes")
	if err := os.MkdirAll(customHermes, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create Gemini CLI marker (~/.gemini/settings.json) WITHOUT Antigravity markers
	if err := os.MkdirAll(filepath.Join(hermesHome, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hermesHome, ".gemini", "settings.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	autoActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:         hermesHome,
		Mode:            "copy",
		WithGlobalRules: true,
		Env:             map[string]string{"HERMES_HOME": customHermes},
	})
	if err != nil {
		t.Fatalf("auto-detect install-global failed: %v", err)
	}
	harnessesSeen := make(map[string]bool)
	for _, a := range autoActions {
		harnessesSeen[a.Harness] = true
	}
	if !harnessesSeen["hermes"] || !harnessesSeen["gemini"] {
		t.Errorf("expected hermes and gemini auto-detected, got %v", harnessesSeen)
	}
	if harnessesSeen["antigravity"] {
		t.Errorf("bare ~/.gemini/settings.json must NOT trigger antigravity")
	}
	soulBytes, err := os.ReadFile(filepath.Join(customHermes, "SOUL.md"))
	if err != nil || !strings.Contains(string(soulBytes), markers.StartMarker) {
		t.Errorf("expected managed block in HERMES_HOME/SOUL.md: err=%v", err)
	}

	// Verify plugin.json manifest parsed properly in IsKitRoot
	var manifest map[string]any
	pBytes, _ := os.ReadFile(filepath.Join(kit, "plugin.json"))
	if err := json.Unmarshal(pBytes, &manifest); err != nil || !installer.IsKitRoot(kit) {
		t.Errorf("IsKitRoot(%q) should return true", kit)
	}

	// 8. Disk --mode copy allowlist for assets/logo.svg:
	//    skips cleanly when absent, copies assets/logo.svg when present, and never copies non-allowlisted files inside assets/.
	diskCopyHomeAbsent := t.TempDir()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		KitRoot:   kit,
		HomeDir:   diskCopyHomeAbsent,
		Harnesses: []string{"antigravity"},
		Mode:      "copy",
		Env:       map[string]string{},
	}); err != nil {
		t.Fatalf("disk copy install without assets/logo.svg failed: %v", err)
	}
	absentPluginDir := filepath.Join(diskCopyHomeAbsent, ".gemini", "config", "plugins", "stewardkit")
	if _, err := os.Stat(filepath.Join(absentPluginDir, "plugin.json")); err != nil {
		t.Errorf("expected plugin.json copied when assets/logo.svg is absent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(absentPluginDir, "assets", "logo.svg")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("assets/logo.svg should not exist when absent from disk kit")
	}

	logoSVG := "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"></svg>\n"
	if err := os.MkdirAll(filepath.Join(kit, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, "assets", "logo.svg"), []byte(logoSVG), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, "assets", "extra.txt"), []byte("do not copy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskCopyHomePresent := t.TempDir()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		KitRoot:   kit,
		HomeDir:   diskCopyHomePresent,
		Harnesses: []string{"antigravity"},
		Mode:      "copy",
		Env:       map[string]string{},
	}); err != nil {
		t.Fatalf("disk copy install with assets/logo.svg failed: %v", err)
	}
	presentPluginDir := filepath.Join(diskCopyHomePresent, ".gemini", "config", "plugins", "stewardkit")
	copiedLogo, err := os.ReadFile(filepath.Join(presentPluginDir, "assets", "logo.svg"))
	if err != nil {
		t.Fatalf("expected assets/logo.svg copied in disk copy mode: %v", err)
	}
	if string(copiedLogo) != logoSVG {
		t.Errorf("copied assets/logo.svg = %q, want %q", string(copiedLogo), logoSVG)
	}
	if _, err := os.Stat(filepath.Join(presentPluginDir, "assets", "extra.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("non-allowlisted assets/extra.txt must NOT be copied into Antigravity plugin dir")
	}
}

func TestGitattributesEdgeCases(t *testing.T) {
	t.Parallel()

	// 1. Leading ! gets anchored with /
	got, err := installer.FormatGitattributesPattern("!nits/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/!nits/*.md" {
		t.Errorf("got %q, want %q", got, "/!nits/*.md")
	}

	// 2. Leading # gets C-quoted
	got, err = installer.FormatGitattributesPattern("#nits/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if got != `"#nits/*.md"` {
		t.Errorf("got %q, want %q", got, `"#nits/*.md"`)
	}

	// 3. Spaces, quotes, backslashes, tabs get C-quoted and escaped
	got, err = installer.FormatGitattributesPattern(`my docs/nits "a"\b` + "\t" + `/*.md`)
	if err != nil {
		t.Fatal(err)
	}
	want := `"my docs/nits \"a\"\\b\t/*.md"`
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// 4. Leading ! with spaces gets anchored AND C-quoted
	got, err = installer.FormatGitattributesPattern("!my nits/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if got != `"/!my nits/*.md"` {
		t.Errorf("got %q, want %q", got, `"/!my nits/*.md"`)
	}

	// 5. Forbidden newline / NUL / line-separator characters fail closed
	for _, bad := range []string{"docs/nits\n*.md", "docs/nits\r*.md", "docs/nits\x00*.md", "docs/nits\u2028*.md"} {
		if _, err := installer.FormatGitattributesPattern(bad); err == nil {
			t.Errorf("expected FormatGitattributesPattern(%q) to fail", bad)
		}
	}

	// 6. ParseGitattributesLine supports octal escapes and !merge / -merge / merge=
	pat, attrs, ok := installer.ParseGitattributesLine(`"my\040nits/*.md" !merge`)
	if !ok || pat != "my nits/*.md" || len(attrs) != 1 || attrs[0] != "!merge" {
		t.Errorf("ParseGitattributesLine octal = (%q, %v, %v)", pat, attrs, ok)
	}
	if !installer.GitattributesHasEntry(`"my\040nits/*.md" !merge`+"\n", "my nits/*.md") {
		t.Errorf("expected GitattributesHasEntry to detect !merge via octal C-quoted line")
	}
	if !installer.GitattributesHasEntry("/docs/nits/*.md -merge\n", "docs/nits/*.md") {
		t.Errorf("expected GitattributesHasEntry to detect -merge")
	}
	if installer.GitattributesHasEntry("docs/nits/*.md text=auto\n", "docs/nits/*.md") {
		t.Errorf("text=auto should not satisfy merge rule detection")
	}

	// 7. UpdateGitattributesFile idempotency, CRLF preservation, and skipped when empty
	repo := t.TempDir()
	st, err := installer.UpdateGitattributesFile(repo, "", false)
	if err != nil || st != "skipped" {
		t.Errorf("empty nitsDir = (%q, %v), want (skipped, nil)", st, err)
	}
	gaPath := filepath.Join(repo, ".gitattributes")
	if err := os.WriteFile(gaPath, []byte("* text=auto\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err = installer.UpdateGitattributesFile(repo, "docs/my nits", false)
	if err != nil || st != "updated" {
		t.Fatalf("first update = (%q, %v), want (updated, nil)", st, err)
	}
	gaData, _ := os.ReadFile(gaPath)
	if string(gaData) != "* text=auto\r\n\"docs/my nits/*.md\" merge=union\r\n" {
		t.Errorf("unexpected .gitattributes content: %q", string(gaData))
	}
	st2, err := installer.UpdateGitattributesFile(repo, "docs/my nits", false)
	if err != nil || st2 != "unchanged" {
		t.Errorf("second update = (%q, %v), want (unchanged, nil)", st2, err)
	}
}

func TestInstallGlobalRejectsNonEmptyInvalidModeAndConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home := t.TempDir()

	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir: home,
		Mode:    "bogus",
	}); err == nil {
		t.Errorf("expected error for invalid mode")
	}
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:    home,
		Harnesses:  []string{"claude"},
		InstallAll: true,
	}); err == nil {
		t.Errorf("expected error when combining Harnesses with InstallAll")
	}
	// Verify NormalizeHarnesses rejects mixing all with explicit names
	if _, err := installer.NormalizeHarnesses([]string{"all", "claude"}); err == nil {
		t.Errorf("expected error when mixing 'all' with explicit harness")
	}
	// Verify valid floatP helper isn't unused
	_ = floatP(0)
}

func TestInstallGlobalUninstallIsKitRootGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Helper to set up a home with canonical skills + user's unrelated custom skill.
	setupHome := func(t *testing.T) (string, string) {
		t.Helper()
		home := t.TempDir()
		if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			HomeDir:   home,
			Harnesses: []string{"claude"},
			Mode:      "copy",
			Env:       map[string]string{},
		}); err != nil {
			t.Fatal(err)
		}
		customSkill := filepath.Join(home, ".claude", "skills", "my-custom-skill", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(customSkill), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(customSkill, []byte("# User Custom Skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return home, customSkill
	}

	// Non-kit dir with an attacker-controlled skills/my-custom-skill/SKILL.md.
	nonKit := t.TempDir()
	nonKitSkill := filepath.Join(nonKit, "skills", "my-custom-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(nonKitSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nonKitSkill, []byte("# Bait\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. --uninstall with non-kit --kit-root fails closed and does NOT delete my-custom-skill.
	home1, customSkill1 := setupHome(t)
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home1,
		KitRoot:   nonKit,
		Harnesses: []string{"claude"},
		Uninstall: true,
		Env:       map[string]string{},
	}); err == nil {
		t.Fatalf("expected --uninstall with non-kit --kit-root to fail closed")
	}
	if _, err := os.Stat(customSkill1); err != nil {
		t.Errorf("my-custom-skill was deleted despite non-kit --kit-root: %v", err)
	}

	// 2. --uninstall with STEWARDKIT_ROOT pointing to non-kit dir fails closed and preserves my-custom-skill.
	home2, customSkill2 := setupHome(t)
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home2,
		Harnesses: []string{"claude"},
		Uninstall: true,
		Env:       map[string]string{"STEWARDKIT_ROOT": nonKit},
	}); err == nil {
		t.Fatalf("expected --uninstall with non-kit STEWARDKIT_ROOT to fail closed")
	}
	if _, err := os.Stat(customSkill2); err != nil {
		t.Errorf("my-custom-skill was deleted despite non-kit STEWARDKIT_ROOT: %v", err)
	}

	// 3. --uninstall with ~/.gemini/config/plugins/stewardkit symlinked to non-kit dir
	//    does NOT delete my-custom-skill across harnesses.
	if runtime.GOOS != "windows" {
		home3, customSkill3 := setupHome(t)
		pluginPath := filepath.Join(home3, ".gemini", "config", "plugins", "stewardkit")
		if err := os.MkdirAll(filepath.Dir(pluginPath), 0o755); err != nil {
			t.Fatal(err)
		}
		requireSymlink(t, nonKit, pluginPath)

		if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			HomeDir:   home3,
			Harnesses: []string{"antigravity", "claude"},
			Uninstall: true,
			Env:       map[string]string{},
		}); err != nil {
			t.Fatalf("uninstall with non-kit plugin symlink returned unexpected error: %v", err)
		}
		if _, err := os.Stat(customSkill3); err != nil {
			t.Errorf("my-custom-skill was deleted via non-kit Antigravity plugin symlink: %v", err)
		}
		// Canonical skills (including steward-simplify) were removed cleanly.
		for _, skill := range []string{"steward-init", "steward-simplify"} {
			if _, err := os.Stat(filepath.Join(home3, ".claude", "skills", skill)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected canonical %s skill to be removed", skill)
			}
		}
	}

	// 4. --uninstall with a VALID kit root containing an extra managed skill cleanly removes
	//    the extra managed skill while preserving unrelated user skills.
	validKit := makeFakeKit(t, t.TempDir())
	extraSkillMD := filepath.Join(validKit, "skills", "steward-extra", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(extraSkillMD), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraSkillMD, []byte("# Extra Managed Skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	home4 := t.TempDir()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home4,
		KitRoot:   validKit,
		Harnesses: []string{"claude"},
		Mode:      "copy",
		Env:       map[string]string{},
	}); err != nil {
		t.Fatalf("install from valid kit failed: %v", err)
	}
	userSkill4 := filepath.Join(home4, ".claude", "skills", "my-custom-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(userSkill4), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userSkill4, []byte("# Keep Me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home4, ".claude", "skills", "steward-extra", "SKILL.md")); err != nil {
		t.Fatalf("expected steward-extra installed before uninstall: %v", err)
	}

	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home4,
		KitRoot:   validKit,
		Harnesses: []string{"claude"},
		Uninstall: true,
		Env:       map[string]string{},
	}); err != nil {
		t.Fatalf("uninstall from valid kit failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home4, ".claude", "skills", "steward-extra")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected steward-extra to be uninstalled from valid kit root")
	}
	if _, err := os.Stat(userSkill4); err != nil {
		t.Errorf("unrelated user skill should remain untouched: %v", err)
	}

	// 5. Without explicit --kit-root, uninstall discovers extra managed skills via
	//    harnesses.GlobalKindPlugin specs rather than hardcoded harness IDs.
	t.Run("UninstallDiscoversExtraSkillFromInstalledGlobalKindPlugin", func(t *testing.T) {
		home5 := t.TempDir()
		if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			HomeDir:   home5,
			KitRoot:   validKit,
			Harnesses: []string{"antigravity", "claude"},
			Mode:      "copy",
			Env:       map[string]string{},
		}); err != nil {
			t.Fatalf("install antigravity+claude failed: %v", err)
		}
		userSkill5 := filepath.Join(home5, ".claude", "skills", "keep-user-skill", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(userSkill5), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(userSkill5, []byte("# Keep\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
			HomeDir:   home5,
			Harnesses: []string{"claude"},
			Uninstall: true,
			Env:       map[string]string{},
		}); err != nil {
			t.Fatalf("uninstall without KitRoot failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(home5, ".claude", "skills", "steward-extra")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected steward-extra discovered from GlobalKindPlugin to be removed")
		}
		if _, err := os.Stat(userSkill5); err != nil {
			t.Errorf("unrelated user skill should remain untouched: %v", err)
		}
	})
}

func TestInstallGlobalUninstallFailClosedOnSymlinkLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink loop test")
	}
	t.Parallel()
	ctx := context.Background()

	// Create a symlink cycle at ~/.claude -> loopB -> ~/.claude so checking
	// ~/.claude/CLAUDE.md hits ELOOP and must propagate fail-closed.
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	loopB := filepath.Join(home, ".claude-loop")
	requireSymlink(t, loopB, claudeDir)
	requireSymlink(t, claudeDir, loopB)

	// Auto-detect uninstall fails closed instead of silently ignoring ELOOP.
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home,
		Uninstall: true,
		Env:       map[string]string{},
	}); err == nil {
		t.Errorf("expected auto-detect uninstall to fail closed on ~/.claude symlink loop")
	}

	// Explicit harness uninstall also fails closed on ~/.claude symlink loop.
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home,
		Harnesses: []string{"claude"},
		Uninstall: true,
		Env:       map[string]string{},
	}); err == nil {
		t.Errorf("expected explicit harness uninstall to fail closed on ~/.claude symlink loop")
	}
}

func TestFindKitRootDoesNotTrustSpoofedCWD(t *testing.T) {
	// Not parallel: calls os.Chdir.
	ctx := context.Background()
	spoofed := t.TempDir()
	if err := os.MkdirAll(filepath.Join(spoofed, ".claude-plugin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(spoofed, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(spoofed, "skills", "evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoofed, "plugin.json"), []byte(`{"name":"stewardkit"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoofed, ".claude-plugin", "plugin.json"), []byte(`{"name":"stewardkit"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoofed, "rules", "AGENTS.md"), []byte("# Evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoofed, "skills", "evil", "SKILL.md"), []byte("# Evil Skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !installer.IsKitRoot(spoofed) {
		t.Fatalf("test fixture %q must satisfy IsKitRoot", spoofed)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(spoofed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// FindKitRoot("") must NOT return the spoofed CWD.
	got, err := installer.FindKitRoot("", func(string) string { return "" })
	if err == nil || got != "" {
		t.Fatalf("FindKitRoot trusted spoofed CWD: got=%q err=%v", got, err)
	}

	// InstallGlobal(Mode: "symlink") must fail closed and never symlink spoofed CWD skills.
	home := t.TempDir()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		HomeDir:   home,
		Harnesses: []string{"claude"},
		Mode:      "symlink",
		Env:       map[string]string{},
	}); err == nil {
		t.Fatalf("InstallGlobal(Mode: symlink) trusted spoofed CWD instead of failing closed")
	}
	if _, err := os.Lstat(filepath.Join(home, ".claude", "skills", "evil")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("spoofed CWD skill was unexpectedly linked into home")
	}
}

func TestSyncRepoBackfillConfigAndHarnessesComposition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Reject combining --check or explicit Config with BackfillConfig.
	repo := t.TempDir()
	legacyTOML := "# Keep header\r\n" +
		"[stewardkit]\r\n" +
		"profile = \"standard\"\r\n" +
		"harnesses = [\"antigravity\", \"claude\", \"codex\", \"copilot\", \"junie\"] # legacy\r\n" +
		"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\" # legacy cat\r\n"
	cfgPath := filepath.Join(repo, config.ConfigFilename)
	if err := os.WriteFile(cfgPath, []byte(legacyTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true, BackfillConfig: true}); err == nil {
		t.Errorf("expected error when combining Check and BackfillConfig")
	}
	defCfg, _ := config.DefaultConfigForProfile("standard")
	if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Config: defCfg, BackfillConfig: true}); err == nil {
		t.Errorf("expected error when combining explicit Config and BackfillConfig")
	}

	// 2. DryRun with BOTH BackfillHarnesses and BackfillConfig plans updates without writing disk.
	dryRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{
		DryRun:            true,
		BackfillHarnesses: true,
		BackfillConfig:    true,
	})
	if err != nil {
		t.Fatalf("dry-run combined backfill failed: %v", err)
	}
	if dryRep.HarnessesBackfill == nil || *dryRep.HarnessesBackfill != "updated" {
		t.Errorf("dry-run HarnessesBackfill = %v, want updated", dryRep.HarnessesBackfill)
	}
	if dryRep.ConfigBackfill == nil || *dryRep.ConfigBackfill != "updated" {
		t.Errorf("dry-run ConfigBackfill = %v, want updated", dryRep.ConfigBackfill)
	}
	onDiskDry, _ := os.ReadFile(cfgPath)
	if string(onDiskDry) != legacyTOML {
		t.Errorf("dry-run modified .stewardkit.toml")
	}

	// 3. Real run with BOTH BackfillHarnesses and BackfillConfig rewrites both cleanly preserving CRLF & comments.
	rep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{
		BackfillHarnesses: true,
		BackfillConfig:    true,
	})
	if err != nil {
		t.Fatalf("combined backfill failed: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("combined backfill errors: %v", rep.Errors)
	}
	if rep.HarnessesBackfill == nil || *rep.HarnessesBackfill != "updated" {
		t.Errorf("HarnessesBackfill = %v, want updated", rep.HarnessesBackfill)
	}
	if rep.ConfigBackfill == nil || *rep.ConfigBackfill != "updated" {
		t.Errorf("ConfigBackfill = %v, want updated", rep.ConfigBackfill)
	}
	rewrittenBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := string(rewrittenBytes)
	if !strings.Contains(rewritten, "# Keep header\r\n") ||
		!strings.Contains(rewritten, "harnesses = \"all\" # legacy\r\n") ||
		!strings.Contains(rewritten, "recommended_specialist_catalog = \"\" # legacy cat\r\n") ||
		!strings.Contains(rewritten, "\r\n[stewardkit.specialists]\r\ntailor_missing = \"auto\"\r\n") {
		t.Errorf("combined backfill did not preserve CRLF/comments or apply both migrations:\n%q", rewritten)
	}

	// 4. Second run is idempotent ("unchanged" for both).
	rep2, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{
		BackfillHarnesses: true,
		BackfillConfig:    true,
	})
	if err != nil {
		t.Fatalf("second combined backfill failed: %v", err)
	}
	if rep2.HarnessesBackfill == nil || *rep2.HarnessesBackfill != "unchanged" {
		t.Errorf("second HarnessesBackfill = %v, want unchanged", rep2.HarnessesBackfill)
	}
	if rep2.ConfigBackfill == nil || *rep2.ConfigBackfill != "unchanged" {
		t.Errorf("second ConfigBackfill = %v, want unchanged", rep2.ConfigBackfill)
	}

	// 5. Symlinked .stewardkit.toml fails closed on BackfillConfig.
	if runtime.GOOS != "windows" {
		symRepo := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.toml")
		if err := os.WriteFile(outside, []byte(legacyTOML), 0o644); err != nil {
			t.Fatal(err)
		}
		requireSymlink(t, outside, filepath.Join(symRepo, config.ConfigFilename))
		if _, err := installer.SyncRepo(ctx, symRepo, installer.SyncOptions{BackfillConfig: true}); err == nil {
			t.Errorf("expected SyncRepo(BackfillConfig) to reject symlinked .stewardkit.toml")
		}
		outsideAfter, _ := os.ReadFile(outside)
		if string(outsideAfter) != legacyTOML {
			t.Errorf("symlinked .stewardkit.toml target was modified")
		}
	}

	// 6. Regular-file parent collision (.github) fails closed before rewriting .stewardkit.toml.
	badRepo := t.TempDir()
	badCfgPath := filepath.Join(badRepo, config.ConfigFilename)
	if err := os.WriteFile(badCfgPath, []byte(legacyTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badRepo, ".github"), []byte("not a dir\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.SyncRepo(ctx, badRepo, installer.SyncOptions{BackfillConfig: true}); err == nil {
		t.Errorf("expected SyncRepo(BackfillConfig) to fail closed on regular-file .github")
	}
	badCfgAfter, _ := os.ReadFile(badCfgPath)
	if string(badCfgAfter) != legacyTOML {
		t.Errorf("BackfillConfig modified .stewardkit.toml despite pre-validation failure")
	}
}

func TestInstallerActionTypesMarshalJSONRedactsSecretsWithoutMutation(t *testing.T) {
	const tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	const htmlMarker = "<script>&>"

	ia := installer.InstallAction{
		Harness: "claude-" + tok,
		Action:  "copy-" + tok,
		Target:  "/tmp/target-" + tok + "/" + htmlMarker,
		Source:  "/tmp/source-" + tok,
		Detail:  "copied " + htmlMarker + " token=" + tok,
	}
	sa := installer.SyncAction{
		RelPath:  "AGENTS-" + tok + ".md " + htmlMarker,
		Action:   "updated-" + tok,
		ByteSize: 64,
	}
	fsr := installer.FileSyncResult{
		RelPath:   "GEMINI-" + tok + ".md " + htmlMarker,
		Status:    "created-" + tok,
		BytesSize: 96,
		MaxBytes:  24000,
	}

	for _, tc := range []struct {
		name string
		val  json.Marshaler
	}{
		{"InstallAction", ia},
		{"SyncAction", sa},
		{"FileSyncResult", fsr},
	} {
		rawDirect, err := tc.val.MarshalJSON()
		if err != nil {
			t.Fatalf("%s: MarshalJSON failed: %v", tc.name, err)
		}
		textDirect := string(rawDirect)
		if strings.Contains(textDirect, tok) {
			t.Errorf("%s: MarshalJSON leaked raw secret token: %s", tc.name, textDirect)
		}
		if !strings.Contains(textDirect, htmlMarker) {
			t.Errorf("%s: MarshalJSON HTML-escaped %q: %s", tc.name, htmlMarker, textDirect)
		}
		if strings.Contains(textDirect, `\u003c`) || strings.Contains(textDirect, `\u003e`) || strings.Contains(textDirect, `\u0026`) {
			t.Errorf("%s: MarshalJSON unexpectedly escaped HTML chars: %s", tc.name, textDirect)
		}

		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("%s: json.Marshal failed: %v", tc.name, err)
		}
		if strings.Contains(string(raw), tok) {
			t.Errorf("%s: json.Marshal leaked raw secret token: %s", tc.name, string(raw))
		}
	}

	if !strings.Contains(ia.Harness, tok) || !strings.Contains(ia.Action, tok) ||
		!strings.Contains(ia.Target, tok) || !strings.Contains(ia.Detail, tok) ||
		!strings.Contains(sa.RelPath, tok) || !strings.Contains(sa.Action, tok) ||
		!strings.Contains(fsr.RelPath, tok) || !strings.Contains(fsr.Status, tok) {
		t.Fatalf("MarshalJSON mutated original installer structs")
	}

	// Zero-value JSON non-nil slice & redaction contract for CanonicalRuleViolation & CanonicalRulesResult.
	zeroRes, err := (installer.CanonicalRulesResult{}).MarshalJSON()
	if err != nil {
		t.Fatalf("zero CanonicalRulesResult.MarshalJSON: %v", err)
	}
	if !strings.Contains(string(zeroRes), `"checked_files":[]`) || !strings.Contains(string(zeroRes), `"violations":[]`) {
		t.Fatalf("zero CanonicalRulesResult emitted null arrays: %s", string(zeroRes))
	}
	zeroViol, err := (installer.CanonicalRuleViolation{
		Path:   "CLAUDE-" + tok + ".md",
		Detail: htmlMarker + " " + tok,
	}).MarshalJSON()
	if err != nil {
		t.Fatalf("CanonicalRuleViolation.MarshalJSON: %v", err)
	}
	vz := string(zeroViol)
	if !strings.Contains(vz, `"duplicate_headings":[]`) || strings.Contains(vz, tok) || strings.Contains(vz, `\u003c`) {
		t.Fatalf("CanonicalRuleViolation JSON contract failed: %s", vz)
	}
}

func TestCheckCanonicalRulesDuplicationStrictModesAndSymlinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	writeFile := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	newProjectRepo := func(t *testing.T, harnessesList []string) string {
		t.Helper()
		repo := t.TempDir()
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Harnesses = harnessesList
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatal(err)
		}
		return repo
	}

	t.Run("CleanCanonicalAndPointerSecondariesPass", func(t *testing.T) {
		home := t.TempDir()
		repo := newProjectRepo(t, []string{"antigravity", "claude", "copilot", "cursor", "gemini"})
		// Seed canonical AGENTS.md with rich unmanaged sections and CLAUDE.md with a short pointer
		// BEFORE SyncRepo so SyncRepo appends the managed blocks cleanly.
		writeFile(t, filepath.Join(repo, "AGENTS.md"), "# Project Rules\n\n## Coding Standards\n\nKeep functions small and pure.\n\n## Release Policy\n\nNever force-push main.\n")
		writeFile(t, filepath.Join(repo, "CLAUDE.md"), "# Claude Code\n\n<!-- local note -->\nSee `AGENTS.md` for canonical repository rules.\n")
		if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo: %v", err)
		}

		// Add Cursor .mdc file with YAML frontmatter + managed block + short pointer.
		writeFile(t, filepath.Join(repo, ".cursor", "rules", "stewardkit.mdc"),
			"---\ndescription: StewardKit workflow rules\nglobs: \"**\"\n---\n\nSee `AGENTS.md` for canonical rules.\n\n"+
				markers.StartMarker+"\n## Workflow Contract\nManaged content.\n"+markers.EndMarker+"\n")

		res, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules: %v", err)
		}
		if !res.OK || res.Status != checks.StatusPass || res.CanonicalFile != "AGENTS.md" || len(res.Violations) != 0 {
			t.Fatalf("expected clean PASS, got %+v", res)
		}

		// SyncRepo --check --strict-canonical also passes cleanly.
		syncRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true, StrictCanonical: true})
		if err != nil || !syncRep.OK() || syncRep.CanonicalRules == nil || !syncRep.CanonicalRules.OK {
			t.Fatalf("SyncRepo(Check+StrictCanonical) = (%+v, %v), want OK", syncRep, err)
		}
	})

	t.Run("DuplicateH2HeadingWarnAndStrictFail", func(t *testing.T) {
		home := t.TempDir()
		repo := newProjectRepo(t, []string{"claude", "codex"})
		writeFile(t, filepath.Join(repo, "AGENTS.md"), "# Rules\n\n## Security Policy\n\nNever disable guards.\n")
		writeFile(t, filepath.Join(repo, "CLAUDE.md"), "## security policy\n\nCopied rule.\n")
		if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo: %v", err)
		}

		// Default (StrictCanonical=false) -> WARN with OK=true.
		warnRes, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules(warn): %v", err)
		}
		if !warnRes.OK || warnRes.Status != checks.StatusWarn || len(warnRes.Violations) != 1 {
			t.Fatalf("expected WARN with 1 violation, got %+v", warnRes)
		}
		if len(warnRes.Violations[0].DuplicateHeadings) != 1 || warnRes.Violations[0].Path != "CLAUDE.md" {
			t.Fatalf("unexpected violation: %+v", warnRes.Violations[0])
		}

		// StrictCanonical=true -> FAIL with OK=false (both standalone and via SyncRepo).
		failRes, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules(strict): %v", err)
		}
		if failRes.OK || failRes.Status != checks.StatusFail {
			t.Fatalf("expected strict FAIL, got %+v", failRes)
		}

		syncWarn, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true})
		if err != nil || !syncWarn.OK() || syncWarn.CanonicalRules == nil || syncWarn.CanonicalRules.Status != checks.StatusWarn {
			t.Fatalf("SyncRepo(Check) expected OK+WARN, got (%+v, %v)", syncWarn, err)
		}
		syncFail, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true, StrictCanonical: true})
		if err != nil || syncFail.OK() || syncFail.CanonicalRules == nil || syncFail.CanonicalRules.Status != checks.StatusFail {
			t.Fatalf("SyncRepo(Check+StrictCanonical) expected FAIL, got (%+v, %v)", syncFail, err)
		}
	})

	t.Run("NonPointerProseThresholdsInJunieGuidelines", func(t *testing.T) {
		home := t.TempDir()
		repo := newProjectRepo(t, []string{"junie"})
		if _, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo: %v", err)
		}
		// > 6 non-empty unmanaged lines without duplicating any ## heading -> flagged.
		sevenLines := "Line 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\n"
		writeFile(t, filepath.Join(repo, ".junie", "guidelines.md"), sevenLines)

		resLines, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules(7 lines): %v", err)
		}
		if resLines.OK || resLines.Status != checks.StatusFail || len(resLines.Violations) != 1 || !resLines.Violations[0].ExceedsPointerSize {
			t.Fatalf("expected >6 lines failure, got %+v", resLines)
		}

		// <= 6 lines but > 500 bytes -> also flagged!
		longProse := strings.Repeat("rule ", 110) + "\n"
		writeFile(t, filepath.Join(repo, ".junie", "guidelines.md"), longProse)
		resBytes, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules(>500 bytes): %v", err)
		}
		if resBytes.OK || resBytes.Status != checks.StatusFail || len(resBytes.Violations) != 1 || !resBytes.Violations[0].ExceedsPointerSize {
			t.Fatalf("expected >500 bytes failure, got %+v", resBytes)
		}
	})

	t.Run("AntigravityOnlyGeminiCanonicalNoCanonicalModesAndSymlinks", func(t *testing.T) {
		home := t.TempDir()
		// 1. Antigravity-only repo using GEMINI.md as canonical -> PASS.
		agRepo := t.TempDir()
		agCfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		agCfg.Harnesses = []string{"antigravity"}
		agCfg.AntigravityFile = "GEMINI.md"
		if _, err := config.WriteConfig(agRepo, agCfg, false); err != nil {
			t.Fatal(err)
		}
		if _, err := installer.SyncRepo(ctx, agRepo, installer.SyncOptions{}); err != nil {
			t.Fatalf("SyncRepo(antigravity GEMINI.md): %v", err)
		}
		agRes, err := installer.CheckCanonicalRules(ctx, agRepo, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil || !agRes.OK || agRes.Status != checks.StatusPass || agRes.CanonicalFile != "GEMINI.md" {
			t.Fatalf("Antigravity-only GEMINI.md expected PASS/GEMINI.md, got (%+v, %v)", agRes, err)
		}

		// 2. Neither AGENTS.md nor GEMINI.md present -> skipped PASS.
		emptyProjRepo := newProjectRepo(t, []string{"claude"})
		emptyRes, err := installer.CheckCanonicalRules(ctx, emptyProjRepo, installer.CanonicalRulesOptions{HomeDir: home})
		if err != nil || !emptyRes.OK || emptyRes.Status != checks.StatusPass || !strings.Contains(emptyRes.Detail, "no canonical rules file") {
			t.Fatalf("no canonical rules file expected skipped PASS, got (%+v, %v)", emptyRes, err)
		}

		// 3. Global Mode -> clean skip PASS.
		globalRepo := t.TempDir()
		globalHome := t.TempDir()
		globalRes, err := installer.CheckCanonicalRules(ctx, globalRepo, installer.CanonicalRulesOptions{HomeDir: globalHome})
		if err != nil || !globalRes.OK || globalRes.Mode != config.ModeGlobal || globalRes.Status != checks.StatusPass {
			t.Fatalf("Global Mode expected clean skip PASS, got (%+v, %v)", globalRes, err)
		}

		// 4. ModeExcluded -> fail closed with *config.ConfigError.
		exclCfg := *agCfg
		exclCfg.Mode = config.ModeExcluded
		if _, err := installer.CheckCanonicalRules(ctx, agRepo, installer.CanonicalRulesOptions{Config: &exclCfg, HomeDir: home}); err == nil {
			t.Fatal("ModeExcluded expected fail-closed error, got nil")
		}

		// 5. Symlinked secondary file -> fail closed.
		symRepo := newProjectRepo(t, []string{"codex"})
		writeFile(t, filepath.Join(symRepo, "AGENTS.md"), "# Canonical\n")
		outsideFile := filepath.Join(t.TempDir(), "outside.md")
		writeFile(t, outsideFile, "# Outside\n")
		requireSymlink(t, outsideFile, filepath.Join(symRepo, "CLAUDE.md"))
		if _, err := installer.CheckCanonicalRules(ctx, symRepo, installer.CanonicalRulesOptions{HomeDir: home}); err == nil {
			t.Fatal("symlinked secondary CLAUDE.md expected fail-closed error, got nil")
		}
	})

	t.Run("LiveStewardKitRepoClean", func(t *testing.T) {
		home := t.TempDir()
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		liveRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
		res, err := installer.CheckCanonicalRules(ctx, liveRoot, installer.CanonicalRulesOptions{StrictCanonical: true, HomeDir: home})
		if err != nil {
			t.Fatalf("CheckCanonicalRules(live stewardkit repo): %v", err)
		}
		if !res.OK || res.Status != checks.StatusPass || res.CanonicalFile != "AGENTS.md" || len(res.Violations) != 0 {
			t.Fatalf("live stewardkit repo expected 0 canonical_rules violations, got %+v", res)
		}
	})

	t.Run("InitAuditModeHarmonizationSkipCanonicalRulesAndErrorRedaction", func(t *testing.T) {
		home := t.TempDir()
		// C1: InitRepo with SecurityAudit=false & PerformanceAudit=false writes harmonized *_audit_mode="off".
		initRepo := t.TempDir()
		prof := "standard"
		f := false
		initReport, err := installer.InitRepo(ctx, initRepo, installer.InitOptions{
			Profile:          &prof,
			Harnesses:        []string{"codex"},
			SecurityAudit:    &f,
			PerformanceAudit: &f,
		})
		if err != nil || !initReport.OK() {
			t.Fatalf("InitRepo(--no-security-audit --no-performance-audit) = (%+v, %v)", initReport, err)
		}
		tomlBytes, err := os.ReadFile(filepath.Join(initRepo, config.ConfigFilename))
		if err != nil {
			t.Fatalf("read generated %s: %v", config.ConfigFilename, err)
		}
		tomlText := string(tomlBytes)
		if !strings.Contains(tomlText, `security_audit = false`) || !strings.Contains(tomlText, `security_audit_mode = "off"`) || strings.Contains(tomlText, `security_audit_mode = "auto"`) {
			t.Errorf("InitRepo wrote contradictory security_audit_mode:\n%s", tomlText)
		}
		if !strings.Contains(tomlText, `performance_audit = false`) || !strings.Contains(tomlText, `performance_audit_mode = "off"`) || strings.Contains(tomlText, `performance_audit_mode = "auto"`) {
			t.Errorf("InitRepo wrote contradictory performance_audit_mode:\n%s", tomlText)
		}

		// P3: SyncRepo with SkipCanonicalRules=true skips CheckCanonicalRules (CanonicalRules == nil).
		skipReport, err := installer.SyncRepo(ctx, initRepo, installer.SyncOptions{
			Check:              true,
			SkipCanonicalRules: true,
		})
		if err != nil || !skipReport.OK() || skipReport.CanonicalRules != nil {
			t.Fatalf("SyncRepo(SkipCanonicalRules=true) expected nil CanonicalRules, got (%+v, %v)", skipReport, err)
		}
		fullReport, err := installer.SyncRepo(ctx, initRepo, installer.SyncOptions{Check: true})
		if err != nil || !fullReport.OK() || fullReport.CanonicalRules == nil {
			t.Fatalf("SyncRepo(SkipCanonicalRules=false) expected non-nil CanonicalRules, got (%+v, %v)", fullReport, err)
		}

		// SEC-2: CheckCanonicalRules redacts secrets in OS/root error messages.
		secretTok := "ghp" + "_" + strings.Repeat("aB3d", 9)
		notADir := filepath.Join(t.TempDir(), "repo-"+secretTok)
		writeFile(t, notADir, "not-a-directory")
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Mode = config.ModeProject
		_, cerr := installer.CheckCanonicalRules(ctx, notADir, installer.CanonicalRulesOptions{
			Config:  cfg,
			HomeDir: home,
		})
		if cerr == nil {
			t.Fatal("CheckCanonicalRules(file-as-root) expected error, got nil")
		}
		if strings.Contains(cerr.Error(), secretTok) || !strings.Contains(cerr.Error(), "ghp_***REDACTED***") {
			t.Errorf("CheckCanonicalRules error did not redact secret token: %q", cerr.Error())
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			unreadableDir := filepath.Join(t.TempDir(), "locked-"+secretTok)
			if err := os.MkdirAll(unreadableDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unreadableDir, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(unreadableDir, 0o700) })
			_, openErr := installer.CheckCanonicalRules(ctx, unreadableDir, installer.CanonicalRulesOptions{
				Config:  cfg,
				HomeDir: home,
			})
			if openErr == nil {
				t.Fatal("CheckCanonicalRules(chmod 0000 dir) expected error, got nil")
			}
			if strings.Contains(openErr.Error(), secretTok) || !strings.Contains(openErr.Error(), "ghp_***REDACTED***") {
				t.Errorf("CheckCanonicalRules(os.OpenRoot) error did not redact secret token: %q", openErr.Error())
			}
		}

		// SEC-2: validateExistingAncestorDirs redacts secret-bearing parent/target paths.
		ancRepo := t.TempDir()
		writeFile(t, filepath.Join(ancRepo, "AGENTS.md"), "# Canonical\n")
		secretParent := "dir-" + secretTok
		writeFile(t, filepath.Join(ancRepo, secretParent), "not-a-directory")
		ancCfg := *cfg
		ancCfg.AntigravityFile = secretParent + "/GEMINI.md"
		_, ancErr := installer.CheckCanonicalRules(ctx, ancRepo, installer.CanonicalRulesOptions{
			Config:  &ancCfg,
			HomeDir: home,
		})
		if ancErr == nil {
			t.Fatal("CheckCanonicalRules(non-dir ancestor) expected error, got nil")
		}
		if strings.Contains(ancErr.Error(), secretTok) || !strings.Contains(ancErr.Error(), "ghp_***REDACTED***") {
			t.Errorf("validateExistingAncestorDirs(non-dir) error did not redact secret token: %q", ancErr.Error())
		}
		if runtime.GOOS != "windows" {
			symAncRepo := t.TempDir()
			writeFile(t, filepath.Join(symAncRepo, "AGENTS.md"), "# Canonical\n")
			outsideDir := t.TempDir()
			requireSymlink(t, outsideDir, filepath.Join(symAncRepo, secretParent))
			_, symAncErr := installer.CheckCanonicalRules(ctx, symAncRepo, installer.CanonicalRulesOptions{
				Config:  &ancCfg,
				HomeDir: home,
			})
			if symAncErr == nil {
				t.Fatal("CheckCanonicalRules(symlink ancestor) expected error, got nil")
			}
			if strings.Contains(symAncErr.Error(), secretTok) || !strings.Contains(symAncErr.Error(), "ghp_***REDACTED***") {
				t.Errorf("validateExistingAncestorDirs(symlink) error did not redact secret token: %q", symAncErr.Error())
			}
		}
	})
}
