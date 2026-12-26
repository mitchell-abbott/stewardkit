package config_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func intPtr(i int) *int       { return &i }

func TestDefaultConfigForProfiles(t *testing.T) {
	t.Parallel()

	cases := []struct {
		profile          string
		orch             string
		reqSpec          bool
		delivery         string
		parity           bool
		noTestFigs       bool
		maxFollowups     int
		allowOvernight   bool
		securityAudit    bool
		performanceAudit bool
	}{
		{"light", "auto", false, "direct-merge", false, false, 0, false, true, true},
		{"standard", "auto", false, "pull-request", false, true, 2, false, true, true},
		{"strict", "subagents", true, "pull-request", true, true, 2, false, true, true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.profile, func(t *testing.T) {
			t.Parallel()
			cfg, err := config.DefaultConfigForProfile(tc.profile)
			if err != nil {
				t.Fatalf("DefaultConfigForProfile(%q) failed: %v", tc.profile, err)
			}
			if cfg.OrchestrationMode != tc.orch {
				t.Errorf("OrchestrationMode = %q, want %q", cfg.OrchestrationMode, tc.orch)
			}
			if cfg.RequireSpecialistSkills != tc.reqSpec {
				t.Errorf("RequireSpecialistSkills = %v, want %v", cfg.RequireSpecialistSkills, tc.reqSpec)
			}
			if cfg.Git.DeliveryMode != tc.delivery {
				t.Errorf("Git.DeliveryMode = %q, want %q", cfg.Git.DeliveryMode, tc.delivery)
			}
			if cfg.Git.PushPolicy != config.DefaultGitPushPolicy {
				t.Errorf("Git.PushPolicy = %q, want %q", cfg.Git.PushPolicy, config.DefaultGitPushPolicy)
			}
			if cfg.Bar.RequireTestsDocParity != tc.parity {
				t.Errorf("Bar.RequireTestsDocParity = %v, want %v", cfg.Bar.RequireTestsDocParity, tc.parity)
			}
			if cfg.Bar.NoTestFiguresInDocs != tc.noTestFigs {
				t.Errorf("Bar.NoTestFiguresInDocs = %v, want %v", cfg.Bar.NoTestFiguresInDocs, tc.noTestFigs)
			}
			if cfg.Hygiene.MaxFollowupsBeforeCheckin != tc.maxFollowups {
				t.Errorf("MaxFollowupsBeforeCheckin = %d, want %d", cfg.Hygiene.MaxFollowupsBeforeCheckin, tc.maxFollowups)
			}
			if cfg.Hygiene.AllowOvernightLoops != tc.allowOvernight {
				t.Errorf("AllowOvernightLoops = %v, want %v", cfg.Hygiene.AllowOvernightLoops, tc.allowOvernight)
			}
			if cfg.Bar.SecurityAudit != tc.securityAudit {
				t.Errorf("Bar.SecurityAudit = %v, want %v", cfg.Bar.SecurityAudit, tc.securityAudit)
			}
			if cfg.Bar.PerformanceAudit != tc.performanceAudit {
				t.Errorf("Bar.PerformanceAudit = %v, want %v", cfg.Bar.PerformanceAudit, tc.performanceAudit)
			}
		})
	}

	if _, err := config.DefaultConfigForProfile("unknown"); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestProjectModeExplicitFalsyAndDerivedDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := t.TempDir()
	home := t.TempDir()

	tomlContent := `
[stewardkit]
profile = "strict"
harnesses = ["claude", "codex"]

[stewardkit.hygiene]
min_free_disk_gb = 0

[stewardkit.bar]
security_audit = false
performance_audit = false
protected_files = []

[stewardkit.docs]
intent = "docs/decisions"
findings = ""
nits_dir = ""

[stewardkit.tests]
roots = ["."]
check_doc_readers = false
command = ["go", "test", "./..."]
`
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(tomlContent), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ResolveWithSources failed: %v", err)
	}
	cfg := res.Config
	if cfg.Mode != config.ModeProject {
		t.Fatalf("Mode = %q, want %q", cfg.Mode, config.ModeProject)
	}
	if cfg.Hygiene.MinFreeDiskGB != 0 {
		t.Errorf("MinFreeDiskGB = %v, want 0", cfg.Hygiene.MinFreeDiskGB)
	}
	if res.Sources["hygiene.min_free_disk_gb"] != "shared" {
		t.Errorf("source(min_free_disk_gb) = %q, want shared", res.Sources["hygiene.min_free_disk_gb"])
	}
	if cfg.Bar.SecurityAudit || cfg.Bar.PerformanceAudit {
		t.Errorf("expected explicit false for security/performance audit, got sec=%v perf=%v", cfg.Bar.SecurityAudit, cfg.Bar.PerformanceAudit)
	}
	if len(cfg.Bar.ProtectedFiles) != 0 {
		t.Errorf("expected explicit empty protected_files, got %v", cfg.Bar.ProtectedFiles)
	}
	if res.Sources["bar.protected_files"] != "shared" {
		t.Errorf("source(bar.protected_files) = %q, want shared", res.Sources["bar.protected_files"])
	}
	// When docs.findings and docs.nits_dir are both "", default exempt_review_files is empty.
	if len(cfg.Bar.ExemptReviewFiles) != 0 {
		t.Errorf("expected derived empty exempt_review_files, got %v", cfg.Bar.ExemptReviewFiles)
	}
	if res.Sources["bar.exempt_review_files"] != "default" {
		t.Errorf("source(bar.exempt_review_files) = %q, want default", res.Sources["bar.exempt_review_files"])
	}
	if cfg.Docs.Findings != "" || cfg.Docs.NitsDir != "" {
		t.Errorf("expected empty findings/nits_dir, got %q / %q", cfg.Docs.Findings, cfg.Docs.NitsDir)
	}
	if !slices.Equal(cfg.Tests.Roots, []string{"."}) {
		t.Errorf("Tests.Roots = %v, want [\".\"]", cfg.Tests.Roots)
	}
	if cfg.Tests.CheckDocReaders {
		t.Errorf("Tests.CheckDocReaders = true, want false")
	}
	if !slices.Equal(cfg.Tests.Command, []string{"go", "test", "./..."}) {
		t.Errorf("Tests.Command = %v", cfg.Tests.Command)
	}
}

func TestLocalOverrideAllowlistAndLockout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("all 8 allowlisted keys accepted", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()

		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		localTOML := `
[stewardkit]
orchestration_mode = "single-agent"
recommended_specialist_catalog = ""

[stewardkit.git]
push_policy = "every-commit"

[stewardkit.docs]
timezone = "UTC"
clock_format = "24h"

[stewardkit.hygiene]
min_free_disk_gb = 12
disk_check_path = "/tmp"
allow_overnight_loops = true
`
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveWithSources failed: %v", err)
		}
		cfg := res.Config
		wantApplied := []string{
			"orchestration_mode",
			"recommended_specialist_catalog",
			"git.push_policy",
			"docs.timezone",
			"docs.clock_format",
			"hygiene.min_free_disk_gb",
			"hygiene.disk_check_path",
			"hygiene.allow_overnight_loops",
		}
		if !slices.Equal(cfg.LocalOverrides, wantApplied) {
			t.Fatalf("LocalOverrides = %v, want %v", cfg.LocalOverrides, wantApplied)
		}
		for _, key := range wantApplied {
			if res.Sources[key] != "local" {
				t.Errorf("Sources[%q] = %q, want local", key, res.Sources[key])
			}
		}
		if cfg.OrchestrationMode != "single-agent" || cfg.RecommendedSpecialistCatalog != "" {
			t.Errorf("unexpected stewardkit local overrides: %q / %q", cfg.OrchestrationMode, cfg.RecommendedSpecialistCatalog)
		}
		if cfg.Git.PushPolicy != "every-commit" {
			t.Errorf("Git.PushPolicy = %q, want every-commit", cfg.Git.PushPolicy)
		}
		if cfg.Docs.Timezone != "UTC" || cfg.Docs.ClockFormat != "24h" {
			t.Errorf("unexpected docs local overrides: %q / %q", cfg.Docs.Timezone, cfg.Docs.ClockFormat)
		}
		if cfg.Hygiene.MinFreeDiskGB != 12.0 || cfg.Hygiene.DiskCheckPath != "/tmp" || !cfg.Hygiene.AllowOvernightLoops {
			t.Errorf("unexpected hygiene local overrides: %+v", cfg.Hygiene)
		}
	})

	lockedCases := []struct {
		name      string
		localTOML string
		wantErr   string
	}{
		{
			name:      "rejects bar.security_audit",
			localTOML: "[stewardkit.bar]\nsecurity_audit = false\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects bar.performance_audit",
			localTOML: "[stewardkit.bar]\nperformance_audit = false\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects require_specialist_skills",
			localTOML: "[stewardkit]\nrequire_specialist_skills = false\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects profile",
			localTOML: "[stewardkit]\nprofile = \"light\"\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects git.default_branch",
			localTOML: "[stewardkit.git]\ndefault_branch = \"develop\"\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects git.delivery_mode",
			localTOML: "[stewardkit.git]\ndelivery_mode = \"direct-merge\"\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects git.merge_strategy",
			localTOML: "[stewardkit.git]\nmerge_strategy = \"squash\"\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects git.blocked_staged_globs",
			localTOML: "[stewardkit.git]\nblocked_staged_globs = []\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects unknown git key",
			localTOML: "[stewardkit.git]\nbogus_git_key = true\n",
			wantErr:   "unknown [stewardkit.git] key",
		},
		{
			name:      "rejects invalid git.push_policy",
			localTOML: "[stewardkit.git]\npush_policy = \"never\"\n",
			wantErr:   "git.push_policy must be one of",
		},
		{
			name:      "rejects tests table",
			localTOML: "[stewardkit.tests]\ncheck_doc_readers = false\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects docs.intent",
			localTOML: "[stewardkit.docs]\nintent = \"README.md\"\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects hygiene.max_followups_before_checkin",
			localTOML: "[stewardkit.hygiene]\nmax_followups_before_checkin = 99\n",
			wantErr:   "locked to shared",
		},
		{
			name:      "rejects unknown key",
			localTOML: "[stewardkit]\nbogus_key = true\n",
			wantErr:   "unknown [stewardkit] key",
		},
	}

	for _, tc := range lockedCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(tc.localTOML), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected *ConfigError, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestGlobalAndExcludedModesAndUserConfigPrecedence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home := t.TempDir()
	excludedDir := filepath.Join(home, "scratch-excl")
	globalRepo := filepath.Join(home, "work", "global-repo")
	projectRepo := filepath.Join(home, "work", "project-repo")
	for _, d := range []string{excludedDir, globalRepo, projectRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	opts := config.DefaultUserConfigInitOptions()
	opts.Profile = "light"
	opts.OrchestrationMode = strPtr("single-agent")
	opts.RequireSpecialistSkills = boolPtr(true)
	opts.DeliveryMode = strPtr("pull-request")
	opts.SecurityAudit = boolPtr(false)
	opts.PerformanceAudit = boolPtr(false)
	opts.Timezone = "America/New_York"
	opts.ClockFormat = "24h"
	opts.MinFreeDiskGB = 8.5
	opts.StateMode = "external"
	opts.ExcludePaths = []string{"~/scratch-excl"}
	if _, err := config.WriteUserConfig(ucPath, opts); err != nil {
		t.Fatalf("WriteUserConfig failed: %v", err)
	}

	// 1. Global Mode: receives full user config overrides + empty protected/exempt files (CFG-4).
	gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Global mode load failed: %v", err)
	}
	gCfg := gRes.Config
	if gCfg.Mode != config.ModeGlobal {
		t.Fatalf("Mode = %q, want global", gCfg.Mode)
	}
	if gCfg.Profile != "light" || gCfg.OrchestrationMode != "single-agent" || !gCfg.RequireSpecialistSkills {
		t.Errorf("unexpected global config: profile=%q orch=%q req=%v", gCfg.Profile, gCfg.OrchestrationMode, gCfg.RequireSpecialistSkills)
	}
	if gCfg.Bar.SecurityAudit || gCfg.Bar.PerformanceAudit {
		t.Errorf("expected Global Mode bar.security_audit/performance_audit from user config = false")
	}
	if len(gCfg.Bar.ProtectedFiles) != 0 || len(gCfg.Bar.ExemptReviewFiles) != 0 {
		t.Errorf("CFG-4 violation: Global Mode BarConfig must default ProtectedFiles/ExemptReviewFiles to [], got %v / %v",
			gCfg.Bar.ProtectedFiles, gCfg.Bar.ExemptReviewFiles)
	}
	if gCfg.Projectless.StateMode != "external" {
		t.Errorf("StateMode = %q, want external", gCfg.Projectless.StateMode)
	}
	if gRes.GitContext == nil || gRes.GitContext.IsGitRepo || gRes.GitContext.InferredDefaultBranch != "main" {
		t.Errorf("Global Mode GitContext = %+v, want &{IsGitRepo:false InferredDefaultBranch:main}", gRes.GitContext)
	}

	// 2. Excluded Mode: directory under projectless.exclude_paths.
	eRes, err := config.ResolveWithSources(ctx, excludedDir, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Excluded mode load failed: %v", err)
	}
	if eRes.Config.Mode != config.ModeExcluded {
		t.Fatalf("Mode = %q, want excluded", eRes.Config.Mode)
	}
	if eRes.GitContext == nil || eRes.GitContext.IsGitRepo || eRes.GitContext.InferredDefaultBranch != "main" {
		t.Errorf("Excluded Mode GitContext = %+v, want &{IsGitRepo:false InferredDefaultBranch:main}", eRes.GitContext)
	}

	t.Run("ModeExcluded ignores invalid, symlinked, and locked local config", func(t *testing.T) {
		t.Parallel()
		// 2a. Invalid TOML in .stewardkit.local.toml must never be parsed in Excluded Mode.
		invalidDir := filepath.Join(excludedDir, "invalid-local")
		if err := os.MkdirAll(invalidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(invalidDir, config.LocalConfigFilename), []byte("this is = [broken toml\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resInvalid, err := config.ResolveWithSources(ctx, invalidDir, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Excluded mode with invalid local config failed: %v", err)
		}
		if resInvalid.Config.Mode != config.ModeExcluded || len(resInvalid.Config.LocalOverrides) != 0 {
			t.Errorf("invalid local in excluded dir: mode=%q localOverrides=%v, want excluded and empty",
				resInvalid.Config.Mode, resInvalid.Config.LocalOverrides)
		}

		// 2b. Symlinked .stewardkit.local.toml pointing outside must not trigger symlink error.
		symDir := filepath.Join(excludedDir, "symlink-local")
		if err := os.MkdirAll(symDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outsideLocal := filepath.Join(t.TempDir(), "outside.toml")
		if err := os.WriteFile(outsideLocal, []byte("[stewardkit]\norchestration_mode = \"subagents\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideLocal, filepath.Join(symDir, config.LocalConfigFilename)); err == nil {
			resSym, err := config.ResolveWithSources(ctx, symDir, config.LoadOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("Excluded mode with symlinked local config failed: %v", err)
			}
			if resSym.Config.Mode != config.ModeExcluded || len(resSym.Config.LocalOverrides) != 0 {
				t.Errorf("symlinked local in excluded dir: mode=%q localOverrides=%v, want excluded and empty",
					resSym.Config.Mode, resSym.Config.LocalOverrides)
			}
		}

		// 2c. Unreadable (chmod 0000) .stewardkit.local.toml must not fail when excluded.
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			lockedDir := filepath.Join(excludedDir, "locked-local")
			if err := os.MkdirAll(lockedDir, 0o755); err != nil {
				t.Fatal(err)
			}
			lockedFile := filepath.Join(lockedDir, config.LocalConfigFilename)
			if err := os.WriteFile(lockedFile, []byte("[stewardkit]\norchestration_mode = \"subagents\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lockedFile, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(lockedFile, 0o644) })

			resLocked, err := config.ResolveWithSources(ctx, lockedDir, config.LoadOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("Excluded mode with unreadable local config failed: %v", err)
			}
			if resLocked.Config.Mode != config.ModeExcluded || len(resLocked.Config.LocalOverrides) != 0 {
				t.Errorf("locked local in excluded dir: mode=%q localOverrides=%v, want excluded and empty",
					resLocked.Config.Mode, resLocked.Config.LocalOverrides)
			}
		}
	})

	t.Run("SkipGitContext and ModeExcluded skip DetectGitContext", func(t *testing.T) {
		t.Parallel()
		makeGitRepoWithOriginTrunk := func(dir string) {
			t.Helper()
			for _, sub := range []string{
				filepath.Join(dir, ".git", "objects"),
				filepath.Join(dir, ".git", "refs", "heads"),
				filepath.Join(dir, ".git", "refs", "remotes", "origin"),
			} {
				if err := os.MkdirAll(sub, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/trunk\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".git", "refs", "remotes", "origin", "HEAD"), []byte("ref: refs/remotes/origin/trunk\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		gitGlobalRepo := filepath.Join(home, "work", "global-git-repo")
		gitExcludedRepo := filepath.Join(excludedDir, "excluded-git-repo")
		makeGitRepoWithOriginTrunk(gitGlobalRepo)
		makeGitRepoWithOriginTrunk(gitExcludedRepo)

		// Sanity-check: without SkipGitContext, Global Mode resolves the git repo's
		// origin/HEAD ("trunk") when git is available on PATH.
		baselineRes, err := config.ResolveWithSources(ctx, gitGlobalRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Global baseline load failed: %v", err)
		}
		if _, lookErr := exec.LookPath("git"); lookErr == nil {
			if !baselineRes.GitContext.IsGitRepo || baselineRes.Config.Git.DefaultBranch != "trunk" {
				t.Fatalf("baseline Global Mode = (IsGitRepo=%v, DefaultBranch=%q), want (true, %q)",
					baselineRes.GitContext.IsGitRepo, baselineRes.Config.Git.DefaultBranch, "trunk")
			}
		}

		// SkipGitContext: true in Global Mode skips DetectGitContext and succeeds even with empty PATH.
		noPathEnv := map[string]string{"PATH": ""}
		skipRes, err := config.ResolveWithSources(ctx, gitGlobalRepo, config.LoadOptions{
			HomeDir:        home,
			Env:            noPathEnv,
			SkipGitContext: true,
		})
		if err != nil {
			t.Fatalf("Global mode with SkipGitContext failed: %v", err)
		}
		if skipRes.Config.Mode != config.ModeGlobal {
			t.Errorf("SkipGitContext Mode = %q, want %q", skipRes.Config.Mode, config.ModeGlobal)
		}
		if skipRes.Config.Git.DefaultBranch != "main" {
			t.Errorf("SkipGitContext DefaultBranch = %q, want %q", skipRes.Config.Git.DefaultBranch, "main")
		}
		if skipRes.GitContext == nil || skipRes.GitContext.IsGitRepo || skipRes.GitContext.InferredDefaultBranch != "main" {
			t.Errorf("SkipGitContext GitContext = %+v, want &{IsGitRepo:false InferredDefaultBranch:main}", skipRes.GitContext)
		}

		skipCfg, err := config.Load(ctx, gitGlobalRepo, config.LoadOptions{
			HomeDir:        home,
			Env:            noPathEnv,
			SkipGitContext: true,
		})
		if err != nil {
			t.Fatalf("config.Load with SkipGitContext failed: %v", err)
		}
		if skipCfg.Mode != config.ModeGlobal || skipCfg.Git.DefaultBranch != "main" {
			t.Errorf("config.Load SkipGitContext = (mode=%q, default_branch=%q), want (global, main)",
				skipCfg.Mode, skipCfg.Git.DefaultBranch)
		}

		// ModeExcluded always skips DetectGitContext even when SkipGitContext is false and PATH is empty.
		exclRes, err := config.ResolveWithSources(ctx, gitExcludedRepo, config.LoadOptions{
			HomeDir: home,
			Env:     noPathEnv,
		})
		if err != nil {
			t.Fatalf("Excluded mode on git repo failed: %v", err)
		}
		if exclRes.Config.Mode != config.ModeExcluded {
			t.Errorf("Excluded git repo Mode = %q, want %q", exclRes.Config.Mode, config.ModeExcluded)
		}
		if exclRes.Config.Git.DefaultBranch != "main" {
			t.Errorf("Excluded git repo DefaultBranch = %q, want %q", exclRes.Config.Git.DefaultBranch, "main")
		}
		if exclRes.GitContext == nil || exclRes.GitContext.IsGitRepo || exclRes.GitContext.InferredDefaultBranch != "main" {
			t.Errorf("Excluded git repo GitContext = %+v, want &{IsGitRepo:false InferredDefaultBranch:main}", exclRes.GitContext)
		}

		exclCfg, err := config.Load(ctx, gitExcludedRepo, config.LoadOptions{
			HomeDir: home,
			Env:     noPathEnv,
		})
		if err != nil {
			t.Fatalf("config.Load on excluded git repo failed: %v", err)
		}
		if exclCfg.Mode != config.ModeExcluded || exclCfg.Git.DefaultBranch != "main" {
			t.Errorf("config.Load ModeExcluded = (mode=%q, default_branch=%q), want (excluded, main)",
				exclCfg.Mode, exclCfg.Git.DefaultBranch)
		}
	})

	// 3. Project Mode: user config NEVER weakens profile, require_specialist_skills, bar.security_audit, bar.performance_audit,
	//    and only fills the 7 allowlisted keys where omitted in shared .stewardkit.toml.
	projectTOML := `
[stewardkit]
profile = "strict"
`
	if err := os.WriteFile(filepath.Join(projectRepo, config.ConfigFilename), []byte(projectTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	pRes, err := config.ResolveWithSources(ctx, projectRepo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Project mode load failed: %v", err)
	}
	pCfg := pRes.Config
	if pCfg.Mode != config.ModeProject {
		t.Fatalf("Mode = %q, want project", pCfg.Mode)
	}
	if pRes.GitContext != nil {
		t.Errorf("Project Mode GitContext = %+v, want nil (deferred)", pRes.GitContext)
	}
	if pCfg.Profile != "strict" {
		t.Errorf("Profile = %q, want strict (user config must not weaken Project Mode)", pCfg.Profile)
	}
	if !pCfg.Bar.SecurityAudit || !pCfg.Bar.PerformanceAudit {
		t.Errorf("user config must not disable bar.security_audit or bar.performance_audit in Project Mode")
	}
	// 7 allowlisted keys omitted in shared fall back to user config:
	if pCfg.OrchestrationMode != "single-agent" || pRes.Sources["orchestration_mode"] != "user" {
		t.Errorf("orchestration_mode = %q (%q), want single-agent (user)", pCfg.OrchestrationMode, pRes.Sources["orchestration_mode"])
	}
	if pCfg.Docs.Timezone != "America/New_York" || pCfg.Docs.ClockFormat != "24h" {
		t.Errorf("docs user fallback failed: tz=%q cf=%q", pCfg.Docs.Timezone, pCfg.Docs.ClockFormat)
	}
	if pCfg.Hygiene.MinFreeDiskGB != 8.5 || pRes.Sources["hygiene.min_free_disk_gb"] != "user" {
		t.Errorf("min_free_disk_gb = %v (%q), want 8.5 (user)", pCfg.Hygiene.MinFreeDiskGB, pRes.Sources["hygiene.min_free_disk_gb"])
	}
	// Local override supersedes user override and removes key from UserOverrides.
	localTOML := "[stewardkit.docs]\ntimezone = \"UTC\"\n"
	if err := os.WriteFile(filepath.Join(projectRepo, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	pRes2, err := config.ResolveWithSources(ctx, projectRepo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Project+Local load failed: %v", err)
	}
	if pRes2.Config.Docs.Timezone != "UTC" || pRes2.Sources["docs.timezone"] != "local" {
		t.Errorf("local override did not beat user config: tz=%q src=%q", pRes2.Config.Docs.Timezone, pRes2.Sources["docs.timezone"])
	}
	if slices.Contains(pRes2.Config.UserOverrides, "docs.timezone") {
		t.Errorf("docs.timezone should be removed from UserOverrides when overridden locally: %v", pRes2.Config.UserOverrides)
	}

	t.Run("push_policy 4-layer precedence and invalid rejection", func(t *testing.T) {
		t.Parallel()
		ppHome := t.TempDir()
		ppGlobal := filepath.Join(ppHome, "global-pp")
		ppProj := filepath.Join(ppHome, "proj-pp")
		for _, d := range []string{ppGlobal, ppProj} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		ppUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: ppHome})
		if err != nil {
			t.Fatal(err)
		}
		ppOpts := config.DefaultUserConfigInitOptions()
		ppOpts.DeliveryMode = strPtr("direct-merge")
		ppOpts.PushPolicy = strPtr("every-commit")
		ppOpts.BlockedStagedGlobs = []string{".env", "*.custom-secret"}
		ppOpts.HasBlockedStagedGlobs = true
		if _, err := config.WriteUserConfig(ppUCPath, ppOpts); err != nil {
			t.Fatalf("WriteUserConfig(push_policy) failed: %v", err)
		}

		// Global Mode: applies user git.push_policy with source="user"
		gPP, err := config.ResolveWithSources(ctx, ppGlobal, config.LoadOptions{HomeDir: ppHome})
		if err != nil {
			t.Fatalf("Global mode push_policy load failed: %v", err)
		}
		if gPP.Config.Git.PushPolicy != "every-commit" || gPP.Sources["git.push_policy"] != "user" {
			t.Errorf("Global git.push_policy = %q (%q), want every-commit (user)", gPP.Config.Git.PushPolicy, gPP.Sources["git.push_policy"])
		}
		if !slices.Contains(gPP.Config.UserOverrides, "git.push_policy") {
			t.Errorf("Global UserOverrides missing git.push_policy: %v", gPP.Config.UserOverrides)
		}

		// Layer 2 (Project Mode): user git.push_policy applies as fallback when omitted in shared,
		// while user git.delivery_mode and git.blocked_staged_globs remain ignored!
		if err := os.WriteFile(filepath.Join(ppProj, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pLayer2, err := config.ResolveWithSources(ctx, ppProj, config.LoadOptions{HomeDir: ppHome})
		if err != nil {
			t.Fatalf("Project Layer 2 load failed: %v", err)
		}
		if pLayer2.Config.Git.PushPolicy != "every-commit" || pLayer2.Sources["git.push_policy"] != "user" {
			t.Errorf("Layer 2 git.push_policy = %q (%q), want every-commit (user)", pLayer2.Config.Git.PushPolicy, pLayer2.Sources["git.push_policy"])
		}
		if !slices.Contains(pLayer2.Config.UserOverrides, "git.push_policy") {
			t.Errorf("Layer 2 UserOverrides missing git.push_policy: %v", pLayer2.Config.UserOverrides)
		}
		if pLayer2.Config.Git.DeliveryMode != "pull-request" || pLayer2.Sources["git.delivery_mode"] != "profile" {
			t.Errorf("Project Mode must ignore user git.delivery_mode: got %q (%q), want pull-request (profile)",
				pLayer2.Config.Git.DeliveryMode, pLayer2.Sources["git.delivery_mode"])
		}
		if slices.Contains(pLayer2.Config.Git.BlockedStagedGlobs, "*.custom-secret") || pLayer2.Sources["git.blocked_staged_globs"] != "default" {
			t.Errorf("Project Mode must ignore user git.blocked_staged_globs: got %v (%q)",
				pLayer2.Config.Git.BlockedStagedGlobs, pLayer2.Sources["git.blocked_staged_globs"])
		}

		// Layer 3 (Project Mode): shared .stewardkit.toml overrides user
		sharedTOML := "[stewardkit]\nprofile = \"strict\"\n\n[stewardkit.git]\npush_policy = \"on-delivery\"\n"
		if err := os.WriteFile(filepath.Join(ppProj, config.ConfigFilename), []byte(sharedTOML), 0o644); err != nil {
			t.Fatal(err)
		}
		pLayer3, err := config.ResolveWithSources(ctx, ppProj, config.LoadOptions{HomeDir: ppHome})
		if err != nil {
			t.Fatalf("Project Layer 3 load failed: %v", err)
		}
		if pLayer3.Config.Git.PushPolicy != "on-delivery" || pLayer3.Sources["git.push_policy"] != "shared" {
			t.Errorf("Layer 3 git.push_policy = %q (%q), want on-delivery (shared)", pLayer3.Config.Git.PushPolicy, pLayer3.Sources["git.push_policy"])
		}
		if slices.Contains(pLayer3.Config.UserOverrides, "git.push_policy") {
			t.Errorf("Layer 3 UserOverrides should not contain git.push_policy when shared sets it: %v", pLayer3.Config.UserOverrides)
		}

		// Layer 4 (Project Mode): .stewardkit.local.toml overrides shared
		if err := os.WriteFile(filepath.Join(ppProj, config.LocalConfigFilename), []byte("[stewardkit.git]\npush_policy = \"every-commit\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pLayer4, err := config.ResolveWithSources(ctx, ppProj, config.LoadOptions{HomeDir: ppHome})
		if err != nil {
			t.Fatalf("Project Layer 4 load failed: %v", err)
		}
		if pLayer4.Config.Git.PushPolicy != "every-commit" || pLayer4.Sources["git.push_policy"] != "local" {
			t.Errorf("Layer 4 git.push_policy = %q (%q), want every-commit (local)", pLayer4.Config.Git.PushPolicy, pLayer4.Sources["git.push_policy"])
		}

		// Invalid git.push_policy fails closed with *ConfigError in shared and user configs
		badSharedRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(badSharedRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.git]\npush_policy = \"bogus\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(ctx, badSharedRepo, config.LoadOptions{HomeDir: t.TempDir()}); err == nil {
			t.Errorf("expected error for invalid shared git.push_policy")
		} else {
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Errorf("expected *ConfigError for invalid shared git.push_policy, got %T: %v", err, err)
			}
		}

		badUserHome := t.TempDir()
		badUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: badUserHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(badUCPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badUCPath, []byte("[stewardkit.git]\npush_policy = \"bogus\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: badUserHome}); err == nil {
			t.Errorf("expected error for invalid user git.push_policy")
		} else {
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Errorf("expected *ConfigError for invalid user git.push_policy, got %T: %v", err, err)
			}
		}
	})

	t.Run("R5_SEC_2_UserAndProjectConfigErrorsRedactSecrets", func(t *testing.T) {
		secretTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		assertRedactedCfgErr := func(label string, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("R5-SEC-2 %s: expected *ConfigError, got nil", label)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("R5-SEC-2 %s: expected *ConfigError, got %T (%v)", label, err, err)
			}
			if strings.Contains(err.Error(), secretTok) {
				t.Fatalf("R5-SEC-2 %s: error leaked raw secret token: %q", label, err.Error())
			}
		}

		// 1. User config path is a directory containing secret.
		dirHome := filepath.Join(t.TempDir(), "u-"+secretTok)
		ucDirPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: dirHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(ucDirPath, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: dirHome})
		assertRedactedCfgErr("user_config_dir", err)

		// 2. Invalid TOML under secret-containing user config path.
		badUserHome := filepath.Join(t.TempDir(), "badu-"+secretTok)
		badUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: badUserHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(badUCPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badUCPath, []byte("[stewardkit\nbroken = true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: badUserHome})
		assertRedactedCfgErr("user_config_invalid_toml", err)

		// 3. Invalid TOML under secret-containing project config path via ResolveWithSources.
		badProj := filepath.Join(t.TempDir(), "proj-"+secretTok)
		if err := os.MkdirAll(badProj, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(badProj, config.ConfigFilename), []byte("[stewardkit\nbroken = true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = config.ResolveWithSources(ctx, badProj, config.LoadOptions{HomeDir: t.TempDir()})
		assertRedactedCfgErr("project_config_invalid_toml", err)

		// 4. Cyclic/broken symlink user config on POSIX.
		if runtime.GOOS != "windows" {
			cycHome := filepath.Join(t.TempDir(), "cyc-"+secretTok)
			cycUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: cycHome})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(cycUCPath), 0o755); err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(filepath.Dir(cycUCPath), "other-"+secretTok)
			if err := os.Symlink(other, cycUCPath); err != nil {
				t.Skipf("os.Symlink unavailable: %v", err)
			}
			if err := os.Symlink(cycUCPath, other); err != nil {
				t.Fatal(err)
			}
			_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: cycHome})
			assertRedactedCfgErr("user_config_cyclic_symlink", err)
			if !errors.Is(err, fsutil.ErrSymlinkLoop) {
				t.Fatalf("R5-SEC-2 cyclic symlink lost errors.Is(fsutil.ErrSymlinkLoop): %v", err)
			}
		}
	})
}

type namedStringCase struct {
	name  string
	value string
}

func runParallelNamedCases(t *testing.T, cases []namedStringCase, fn func(t *testing.T, value string)) {
	t.Helper()
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fn(t, tc.value)
		})
	}
}

func assertConfigLoadFails(t *testing.T, ctx context.Context, body string) error {
	t.Helper()
	repo := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
	if err == nil {
		t.Fatalf("expected validation error for:\n%s", body)
	}
	return err
}

func TestValidationRejectsBadTypesUnknownKeysAndSymlinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runParallelNamedCases(t, []namedStringCase{
		{"unknown top-level key", "extra = 1\n[stewardkit]\nprofile = \"standard\"\n"},
		{"unknown stewardkit key", "[stewardkit]\nunknown_key = true\n"},
		{"unknown bar key", "[stewardkit]\n[stewardkit.bar]\nfoo = 1\n"},
		{"min_free_disk_gb bool", "[stewardkit]\n[stewardkit.hygiene]\nmin_free_disk_gb = true\n"},
		{"min_free_disk_gb string", "[stewardkit]\n[stewardkit.hygiene]\nmin_free_disk_gb = \"5\"\n"},
		{"min_free_disk_gb negative", "[stewardkit]\n[stewardkit.hygiene]\nmin_free_disk_gb = -1\n"},
		{"min_free_disk_gb nan", "[stewardkit]\n[stewardkit.hygiene]\nmin_free_disk_gb = nan\n"},
		{"min_free_disk_gb inf", "[stewardkit]\n[stewardkit.hygiene]\nmin_free_disk_gb = inf\n"},
		{"exempt config file", "[stewardkit]\n[stewardkit.bar]\nexempt_review_files = [\".stewardkit.toml\"]\n"},
		{"exempt local config file", "[stewardkit]\n[stewardkit.bar]\nexempt_review_files = [\".stewardkit.local.toml\"]\n"},
		{"docs path traversal", "[stewardkit]\n[stewardkit.docs]\nintent = \"../secret.md\"\n"},
		{"docs absolute path", "[stewardkit]\n[stewardkit.docs]\nintent = \"/etc/passwd\"\n"},
		{"invalid timezone", "[stewardkit]\n[stewardkit.docs]\ntimezone = \"Mars/Olympus\"\n"},
		{"mixed all harnesses", "[stewardkit]\nharnesses = [\"all\", \"claude\"]\n"},
		{"schema_version zero", "[stewardkit]\nschema_version = 0\n"},
	}, func(t *testing.T, body string) {
		assertConfigLoadFails(t, ctx, body)
	})

	t.Run("forward compat newer schema_version warns instead of failing", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		body := "future_root = 1\n[stewardkit]\nschema_version = 2\nfuture_key = \"ok\"\n"
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("expected newer schema_version to succeed with warnings, got %v", err)
		}
		if len(cfg.ConfigWarnings) < 3 {
			t.Errorf("expected at least 3 forward-compat warnings, got %v", cfg.ConfigWarnings)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("symlinked .stewardkit.toml and .stewardkit.local.toml rejected", func(t *testing.T) {
			t.Parallel()
			outside := t.TempDir()
			realCfg := filepath.Join(outside, "real.toml")
			if err := os.WriteFile(realCfg, []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			repo1 := t.TempDir()
			home := t.TempDir()
			if err := os.Symlink(realCfg, filepath.Join(repo1, config.ConfigFilename)); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(ctx, repo1, config.LoadOptions{HomeDir: home}); err == nil {
				t.Fatal("expected symlinked .stewardkit.toml to be rejected")
			}

			repo2 := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo2, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			realLocal := filepath.Join(outside, "local.toml")
			if err := os.WriteFile(realLocal, []byte("[stewardkit]\norchestration_mode = \"single-agent\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realLocal, filepath.Join(repo2, config.LocalConfigFilename)); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(ctx, repo2, config.LoadOptions{HomeDir: home}); err == nil {
				t.Fatal("expected symlinked .stewardkit.local.toml to be rejected")
			}
		})

		t.Run("symlinked user config allowed on load but refused on write", func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			dotfiles := t.TempDir()
			realUC := filepath.Join(dotfiles, "config.toml")
			if err := os.WriteFile(realUC, []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realUC, ucPath); err != nil {
				t.Fatal(err)
			}
			uc, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: home})
			if err != nil || uc == nil {
				t.Fatalf("expected symlinked user config to load cleanly, got uc=%v err=%v", uc, err)
			}
			if uc.WK["profile"] != "strict" {
				t.Errorf("profile = %v, want strict", uc.WK["profile"])
			}
			opts := config.DefaultUserConfigInitOptions()
			opts.Force = true
			if _, err := config.WriteUserConfig(ucPath, opts); err == nil {
				t.Fatal("expected WriteUserConfig to refuse overwriting symlinked user config even with Force=true")
			}
		})
	}
}

func TestUserConfigRejectsRepoOnlyKeys(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ucPath, []byte("[stewardkit]\nharnesses = [\"claude\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: home})
	if err == nil || !strings.Contains(err.Error(), "repo-only") {
		t.Fatalf("expected repo-only error, got %v", err)
	}
}

func TestPathsCrossOSAndFindRepoRoot(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	// POSIX XDG_CONFIG_HOME
	xdgDir := filepath.Join(home, "custom-xdg")
	p, err := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": xdgDir},
		Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdgDir, "stewardkit", config.UserConfigFilename); p != want {
		t.Errorf("POSIX XDG path = %q, want %q", p, want)
	}

	// Windows APPDATA valid vs drive-relative rejected
	wp, err := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": `C:\Users\dev\AppData\Roaming`},
		Platform: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(wp), "stewardkit/config.toml") || !strings.Contains(wp, `C:\Users\dev`) {
		t.Errorf("unexpected Windows APPDATA path: %q", wp)
	}

	wpRel, err := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": `C:relative`},
		Platform: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(filepath.ToSlash(wpRel), "AppData/Roaming/stewardkit/config.toml") {
		t.Errorf("expected fallback when APPDATA is drive-relative, got %q", wpRel)
	}

	// FindRepoRoot stops at .git and finds ancestor .stewardkit.toml
	outer := t.TempDir()
	if err := os.WriteFile(filepath.Join(outer, config.ConfigFilename), []byte("[stewardkit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(outer, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	found, err := config.FindRepoRoot(nested)
	if err != nil {
		t.Fatal(err)
	}
	outerReal, _ := filepath.EvalSymlinks(outer)
	if found != outerReal {
		t.Errorf("FindRepoRoot(nested) = %q, want %q", found, outerReal)
	}

	// Inner git repo without .stewardkit.toml must NOT escape to outer .stewardkit.toml
	innerGit := filepath.Join(outer, "inner-git")
	if err := os.MkdirAll(filepath.Join(innerGit, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	innerSub := filepath.Join(innerGit, "pkg")
	if err := os.MkdirAll(innerSub, 0o755); err != nil {
		t.Fatal(err)
	}
	foundInner, err := config.FindRepoRoot(innerSub)
	if err != nil {
		t.Fatal(err)
	}
	innerSubReal, _ := filepath.EvalSymlinks(innerSub)
	if foundInner != innerSubReal {
		t.Errorf("FindRepoRoot(innerSub) = %q, want %q (must stop at .git boundary)", foundInner, innerSubReal)
	}

	t.Run("ResolveOptionalHomeDir", func(t *testing.T) {
		gotEmpty, err := config.ResolveOptionalHomeDir("")
		if err != nil || gotEmpty != "" {
			t.Fatalf("ResolveOptionalHomeDir(\"\") = (%q, %v), want (\"\", nil)", gotEmpty, err)
		}

		wantHome, err := fsutil.ResolvePathStrictCycles(home)
		if err != nil {
			t.Fatal(err)
		}
		gotHome, err := config.ResolveOptionalHomeDir(home)
		if err != nil {
			t.Fatalf("ResolveOptionalHomeDir(home) unexpected error: %v", err)
		}
		if gotHome != wantHome {
			t.Errorf("ResolveOptionalHomeDir(home) = %q, want %q", gotHome, wantHome)
		}

		if runtime.GOOS != "windows" {
			cycA := filepath.Join(home, "opt_cyc_a")
			cycB := filepath.Join(home, "opt_cyc_b")
			if err := os.Symlink(cycB, cycA); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(cycA, cycB); err != nil {
				t.Fatal(err)
			}
			_, err := config.ResolveOptionalHomeDir(cycA)
			if err == nil {
				t.Fatal("ResolveOptionalHomeDir(cycle) succeeded, want wrapped error")
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Errorf("ResolveOptionalHomeDir(cycle) error = %T, want *config.ConfigError", err)
			}
			if !errors.Is(err, fsutil.ErrSymlinkLoop) {
				t.Errorf("ResolveOptionalHomeDir(cycle) error = %v, want wrapped fsutil.ErrSymlinkLoop", err)
			}
		}
	})
}

func TestSerializationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, full := range []bool{false, true} {
		repo := t.TempDir()
		home := t.TempDir()
		orig, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		orig.RecommendedSpecialistCatalog = "https://example.com/a<b>&\"c\"\\d"
		orig.Tests.Command = []string{"go", "test", "-race", "./..."}
		orig.Bar.SecurityAudit = false

		written, err := config.WriteConfig(repo, orig, full)
		if err != nil {
			t.Fatalf("WriteConfig(full=%v) failed: %v", full, err)
		}
		loaded, err := config.Load(ctx, written, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Load after WriteConfig(full=%v) failed: %v", full, err)
		}
		if loaded.Profile != orig.Profile ||
			loaded.RecommendedSpecialistCatalog != orig.RecommendedSpecialistCatalog ||
			loaded.Bar.SecurityAudit != orig.Bar.SecurityAudit ||
			loaded.Git.PushPolicy != orig.Git.PushPolicy ||
			!slices.Equal(loaded.Tests.Command, orig.Tests.Command) {
			t.Errorf("round-trip mismatch (full=%v): got %+v", full, loaded)
		}
		rawBytes, err := os.ReadFile(written)
		if err != nil {
			t.Fatal(err)
		}
		hasPushPolicyLine := strings.Contains(string(rawBytes), "push_policy = ")
		if full && !hasPushPolicyLine {
			t.Errorf("DumpConfig(full=true) should emit push_policy when default")
		}
		if !full && hasPushPolicyLine {
			t.Errorf("DumpConfig(full=false) should omit push_policy when default on-delivery:\n%s", string(rawBytes))
		}
	}

	// Minimal DumpConfig emits push_policy when non-default ("every-commit")
	nonDefCfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	nonDefCfg.Git.PushPolicy = "every-commit"
	nonDefTOML, err := config.DumpConfig(nonDefCfg, false)
	if err != nil {
		t.Fatalf("DumpConfig(every-commit, full=false) failed: %v", err)
	}
	if !strings.Contains(nonDefTOML, `push_policy = "every-commit"`) {
		t.Errorf("DumpConfig(full=false) should emit non-default push_policy:\n%s", nonDefTOML)
	}

	// User config round-trip
	home := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	opts := config.DefaultUserConfigInitOptions()
	opts.Profile = "strict"
	opts.OrchestrationMode = strPtr("subagents")
	opts.RequireSpecialistSkills = boolPtr(true)
	opts.RecommendedSpecialistCatalog = strPtr("https://example.com/catalog")
	opts.DeliveryMode = strPtr("pull-request")
	opts.PushPolicy = strPtr("every-commit")
	opts.BlockedStagedGlobs = []string{".env", "*.secret"}
	opts.HasBlockedStagedGlobs = true
	opts.MinFreeDiskGB = 10.5
	opts.DiskCheckPath = "/var/tmp"
	opts.MaxFollowupsBeforeCheckin = intPtr(3)
	opts.AllowOvernightLoops = boolPtr(true)
	opts.SecurityAudit = boolPtr(true)
	opts.PerformanceAudit = boolPtr(false)
	opts.Timezone = "Europe/London"
	opts.ClockFormat = "24h"
	opts.StateMode = "external"
	opts.ExcludePaths = []string{"~/tmp", "/opt/scratch"}

	if _, err := config.WriteUserConfig(ucPath, opts); err != nil {
		t.Fatalf("WriteUserConfig failed: %v", err)
	}
	// Without Force, second write fails closed.
	if _, err := config.WriteUserConfig(ucPath, opts); err == nil {
		t.Fatal("expected second WriteUserConfig without Force to fail")
	}
	uc, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: home})
	if err != nil || uc == nil {
		t.Fatalf("LoadUserConfig failed: uc=%v err=%v", uc, err)
	}
	if uc.WK["profile"] != "strict" || uc.Git["push_policy"] != "every-commit" || uc.Docs["timezone"] != "Europe/London" || uc.Bar["performance_audit"] != false {
		t.Errorf("user config round-trip mismatch: %+v", uc.ToMap())
	}
	if !slices.Equal(uc.Projectless.ExcludePaths, []string{"~/tmp", "/opt/scratch"}) {
		t.Errorf("ExcludePaths = %v", uc.Projectless.ExcludePaths)
	}
}

func TestExpandUserAndIsPathExcludedPreserveDotDotCycles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink cycle test requires POSIX symlinks")
	}
	home := t.TempDir()
	realDir := filepath.Join(home, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(home, "loop_a")
	loopB := filepath.Join(home, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	expanded, err := config.ExpandUser("~/loop_a/../real")
	if err != nil {
		t.Fatalf("ExpandUser failed: %v", err)
	}
	if !strings.Contains(expanded, "loop_a") || !strings.Contains(expanded, "..") {
		t.Fatalf("ExpandUser collapsed '..' prematurely: got %q", expanded)
	}
	if _, err := fsutil.ResolvePathStrictCycles(expanded); !errors.Is(err, fsutil.ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(%q) err = %v, want ErrSymlinkLoop", expanded, err)
	}

	// Both target and exclude entry containing ~/loop_a/../real must fail closed (not excluded).
	if config.IsPathExcluded("~/loop_a/../real", []string{"~/real"}, home) {
		t.Fatal("IsPathExcluded matched cyclic ~/loop_a/../real target against ~/real")
	}
	if config.IsPathExcluded(realDir, []string{"~/loop_a/../real"}, home) {
		t.Fatal("IsPathExcluded matched realDir against cyclic ~/loop_a/../real exclude entry")
	}
	// Sanity check: non-cyclic ~/real still matches.
	if !config.IsPathExcluded("~/real", []string{"~/real"}, home) {
		t.Fatal("expected non-cyclic ~/real to match ~/real")
	}
}

func TestDumpUserConfigRejectsEmptyAndInvalidFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*config.UserConfigInitOptions)
	}{
		{"empty profile", func(o *config.UserConfigInitOptions) { o.Profile = "" }},
		{"empty timezone", func(o *config.UserConfigInitOptions) { o.Timezone = "" }},
		{"empty clock_format", func(o *config.UserConfigInitOptions) { o.ClockFormat = "" }},
		{"empty state_mode", func(o *config.UserConfigInitOptions) { o.StateMode = "" }},
		{"zero schema_version", func(o *config.UserConfigInitOptions) { o.SchemaVersion = 0 }},
		{"negative schema_version", func(o *config.UserConfigInitOptions) { o.SchemaVersion = -1 }},
		{"invalid push_policy", func(o *config.UserConfigInitOptions) { o.PushPolicy = strPtr("invalid") }},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := config.DefaultUserConfigInitOptions()
			tc.mutate(&opts)
			_, err := config.DumpUserConfig(opts)
			if err == nil {
				t.Fatalf("DumpUserConfig(%s): expected error, got nil", tc.name)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("DumpUserConfig(%s): expected *ConfigError, got %T: %v", tc.name, err, err)
			}
		})
	}
}

func TestWriteUserConfigSymlinkedParentsAndLeafRejection(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink parent test requires POSIX symlinks")
	}

	t.Run("succeeds through dotfiles-symlinked .config with uncreated stewardkit child", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		dotfilesCfg := filepath.Join(t.TempDir(), "dotfiles-config")
		if err := os.MkdirAll(dotfilesCfg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dotfilesCfg, filepath.Join(home, ".config")); err != nil {
			t.Fatal(err)
		}

		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		opts := config.DefaultUserConfigInitOptions()
		opts.Profile = "strict"
		written, err := config.WriteUserConfig(ucPath, opts)
		if err != nil {
			t.Fatalf("WriteUserConfig through symlinked ~/.config failed: %v", err)
		}
		if written != ucPath {
			t.Errorf("written = %q, want %q", written, ucPath)
		}
		uc, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: home})
		if err != nil || uc == nil || uc.WK["profile"] != "strict" {
			t.Fatalf("LoadUserConfig after dotfiles write failed: uc=%v err=%v", uc, err)
		}
	})

	t.Run("succeeds with XDG_CONFIG_HOME under symlinked parent dir", func(t *testing.T) {
		t.Parallel()
		realParent := t.TempDir()
		linkParent := filepath.Join(t.TempDir(), "xdg-link")
		if err := os.Symlink(realParent, linkParent); err != nil {
			t.Fatal(err)
		}
		xdgDir := filepath.Join(linkParent, "new-xdg")
		ucPath, err := config.UserConfigPath(config.ResolveOptions{
			HomeDir:  t.TempDir(),
			Env:      map[string]string{"XDG_CONFIG_HOME": xdgDir},
			Platform: "linux",
		})
		if err != nil {
			t.Fatal(err)
		}
		opts := config.DefaultUserConfigInitOptions()
		if _, err := config.WriteUserConfig(ucPath, opts); err != nil {
			t.Fatalf("WriteUserConfig with symlinked XDG parent failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(realParent, "new-xdg", "stewardkit", config.UserConfigFilename)); err != nil {
			t.Fatalf("expected config.toml under real XDG target: %v", err)
		}
	})

	t.Run("fails closed on cyclic and broken symlink parents", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		loopA := filepath.Join(home, "loop_a")
		loopB := filepath.Join(home, "loop_b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, filepath.Join(home, ".config")); err != nil {
			t.Fatal(err)
		}

		opts := config.DefaultUserConfigInitOptions()
		cyclicTarget := filepath.Join(home, ".config", "stewardkit", config.UserConfigFilename)
		if _, err := config.WriteUserConfig(cyclicTarget, opts); err == nil {
			t.Fatal("expected WriteUserConfig to fail on cyclic symlink parent")
		}

		dotDotCyclic := filepath.Join(home, "loop_a") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real" + string(os.PathSeparator) + config.UserConfigFilename
		if _, err := config.WriteUserConfig(dotDotCyclic, opts); err == nil {
			t.Fatal("expected WriteUserConfig to fail on loop_a/../real cyclic parent")
		}

		brokenHome := t.TempDir()
		if err := os.Symlink(filepath.Join(brokenHome, "does-not-exist"), filepath.Join(brokenHome, ".config")); err != nil {
			t.Fatal(err)
		}
		brokenTarget := filepath.Join(brokenHome, ".config", "stewardkit", config.UserConfigFilename)
		if _, err := config.WriteUserConfig(brokenTarget, opts); err == nil {
			t.Fatal("expected WriteUserConfig to fail on broken symlink parent")
		}
	})
}

func TestWriteConfigRejectsSymlinksAndDirectories(t *testing.T) {
	t.Parallel()

	t.Run("rejects directory target", func(t *testing.T) {
		t.Parallel()
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, config.ConfigFilename), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err = config.WriteConfig(repo, cfg, false)
		if err == nil {
			t.Fatal("expected WriteConfig to fail when .stewardkit.toml is a directory")
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected *ConfigError, got %T: %v", err, err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("rejects symlinked and dangling .stewardkit.toml", func(t *testing.T) {
			t.Parallel()
			cfg, err := config.DefaultConfigForProfile("standard")
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "outside.toml")
			if err := os.WriteFile(outside, []byte("original"), 0o644); err != nil {
				t.Fatal(err)
			}
			repo1 := t.TempDir()
			if err := os.Symlink(outside, filepath.Join(repo1, config.ConfigFilename)); err != nil {
				t.Fatal(err)
			}
			if _, err := config.WriteConfig(repo1, cfg, false); err == nil {
				t.Fatal("expected WriteConfig to fail on symlinked .stewardkit.toml")
			}
			got, _ := os.ReadFile(outside)
			if string(got) != "original" {
				t.Fatalf("outside file was modified through symlink: %q", string(got))
			}

			repo2 := t.TempDir()
			if err := os.Symlink(filepath.Join(t.TempDir(), "missing.toml"), filepath.Join(repo2, config.ConfigFilename)); err != nil {
				t.Fatal(err)
			}
			if _, err := config.WriteConfig(repo2, cfg, false); err == nil {
				t.Fatal("expected WriteConfig to fail on dangling symlink .stewardkit.toml")
			}
		})
	}
}

func TestAtomicInRootReadRejectsDanglingSymlinksAndDirectories(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("directory local config fails closed", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, config.LocalConfigFilename), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
		if err == nil {
			t.Fatal("expected directory .stewardkit.local.toml to fail closed")
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected *ConfigError, got %T: %v", err, err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("dangling symlink config does not fall back to global mode", func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			home := t.TempDir()
			if err := os.Symlink(filepath.Join(t.TempDir(), "missing.toml"), filepath.Join(repo, config.ConfigFilename)); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
			if err == nil {
				t.Fatal("expected dangling symlink .stewardkit.toml to fail closed instead of falling back to global mode")
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected *ConfigError, got %T: %v", err, err)
			}
		})

		t.Run("dangling symlink local config fails closed", func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(t.TempDir(), "missing.local.toml"), filepath.Join(repo, config.LocalConfigFilename)); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
			if err == nil {
				t.Fatal("expected dangling symlink .stewardkit.local.toml to fail closed")
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected *ConfigError, got %T: %v", err, err)
			}
		})
	}
}

func TestGitDefaultBranchRejectsOptionsWhitespaceAndControlChars(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runParallelNamedCases(t, []namedStringCase{
		{"option flag", "--output=/tmp/pwn"},
		{"short flag", "-u"},
		{"nul byte", "main\x00"},
		{"ansi escape", "\x1b[31mmain"},
		{"newline", "main\n"},
		{"carriage return", "main\r"},
		{"c1 control", "\u009b31mmain"},
		{"del char", "main\x7f"},
		{"ascii space", "main branch"},
		{"unicode nbsp", "main\u00a0branch"},
	}, func(t *testing.T, branch string) {
		g := config.DefaultGitConfig()
		g.DefaultBranch = branch
		err := g.Validate()
		if err == nil {
			t.Fatalf("GitConfig.Validate(%q): expected error, got nil", branch)
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("GitConfig.Validate(%q): expected *ConfigError, got %T: %v", branch, err, err)
		}

		// Also verify loading via .stewardkit.toml fails closed with *ConfigError.
		escaped := strings.NewReplacer(
			`\`, `\\`,
			`"`, `\"`,
			"\x00", `\u0000`,
			"\x1b", `\u001b`,
			"\n", `\n`,
			"\r", `\r`,
			"\x7f", `\u007f`,
		).Replace(branch)
		body := "[stewardkit]\n[stewardkit.git]\ndefault_branch = \"" + escaped + "\"\n"
		loadErr := assertConfigLoadFails(t, ctx, body)
		if !errors.As(loadErr, &cfgErr) {
			t.Fatalf("config.Load(default_branch=%q): expected *ConfigError, got %T: %v", branch, loadErr, loadErr)
		}
	})
}

func TestRawParentDirPreservesDriveRootAndDotDot(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{`C:\file.toml`, `C:\`},
		{`C:/file.toml`, `C:/`},
		{`C:\dir\file.toml`, `C:\dir`},
		{`C:file.toml`, `C:`},
		{`1:/foo`, `1:`},
		{`/file.toml`, `/`},
		{`file.toml`, `.`},
		{`/tmp/dir_link/../.stewardkit.toml`, `/tmp/dir_link/..`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := config.RawParentDir(tc.in); got != tc.want {
				t.Errorf("RawParentDir(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func setupSymlinkDotDotDecoyFixture(t *testing.T) (tmp, home, otherDir, dirLink string) {
	t.Helper()
	tmp = t.TempDir()
	home = t.TempDir()
	otherDir = filepath.Join(tmp, "other")
	nestedDir := filepath.Join(otherDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink = filepath.Join(tmp, "dir_link")
	if err := os.Symlink(nestedDir, dirLink); err != nil {
		t.Fatal(err)
	}
	// Decoy config in <tmp> (what lexical filepath.Abs/Clean would wrongly read).
	if err := os.WriteFile(filepath.Join(tmp, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return tmp, home, otherDir, dirLink
}

func TestSymlinkDotDotResolutionAndCyclicValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}
	ctx := context.Background()

	t.Run("Load dir_link/.. resolves symlink target parent instead of lexical collapse", func(t *testing.T) {
		t.Parallel()
		tmp, home, otherDir, dirLink := setupSymlinkDotDotDecoyFixture(t)
		if err := os.WriteFile(filepath.Join(tmp, config.LocalConfigFilename), []byte("[stewardkit]\norchestration_mode = \"single-agent\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Real config in <tmp>/other (what dir_link/.. actually resolves to).
		if err := os.WriteFile(filepath.Join(otherDir, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(otherDir, config.LocalConfigFilename), []byte("[stewardkit]\norchestration_mode = \"auto\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		dotDotRepo := dirLink + string(os.PathSeparator) + ".."
		cfg, err := config.Load(ctx, dotDotRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load(%q) failed: %v", dotDotRepo, err)
		}
		if cfg.Profile != "strict" {
			t.Errorf("Profile = %q, want strict (from <tmp>/other/.stewardkit.toml, not <tmp>)", cfg.Profile)
		}
		if cfg.OrchestrationMode != "auto" {
			t.Errorf("OrchestrationMode = %q, want auto (from <tmp>/other/.stewardkit.local.toml)", cfg.OrchestrationMode)
		}

		// Explicit .stewardkit.toml path via dir_link/../.stewardkit.toml must also resolve <tmp>/other.
		dotDotCfg := dotDotRepo + string(os.PathSeparator) + config.ConfigFilename
		cfgExplicit, err := config.Load(ctx, dotDotCfg, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load(%q) failed: %v", dotDotCfg, err)
		}
		if cfgExplicit.Profile != "strict" || cfgExplicit.OrchestrationMode != "auto" {
			t.Errorf("explicit load got profile=%q orch=%q, want strict / auto", cfgExplicit.Profile, cfgExplicit.OrchestrationMode)
		}

		// FindRepoRoot on dir_link/../.stewardkit.toml must resolve canonical <tmp>/other, not <tmp>.
		otherReal, err := filepath.EvalSymlinks(otherDir)
		if err != nil {
			t.Fatal(err)
		}
		foundRoot, err := config.FindRepoRoot(dotDotCfg)
		if err != nil {
			t.Fatalf("FindRepoRoot(%q) failed: %v", dotDotCfg, err)
		}
		if foundRoot != otherReal {
			t.Errorf("FindRepoRoot(%q) = %q, want %q", dotDotCfg, foundRoot, otherReal)
		}
	})

	t.Run("dir_link/.. preserves leaf symlink and dangling config fail-closed guarantees", func(t *testing.T) {
		t.Parallel()
		tmp, home, otherDir, dirLink := setupSymlinkDotDotDecoyFixture(t)

		// Dangling symlink leaf in <tmp>/other alongside valid decoy config in <tmp>.
		if err := os.Symlink(filepath.Join(tmp, "missing.toml"), filepath.Join(otherDir, config.ConfigFilename)); err != nil {
			t.Fatal(err)
		}

		dotDotRepo := dirLink + string(os.PathSeparator) + ".."
		if _, err := config.Load(ctx, dotDotRepo, config.LoadOptions{HomeDir: home}); err == nil {
			t.Fatal("expected dangling .stewardkit.toml under dir_link/.. to fail closed instead of falling back to Global Mode")
		}
		dotDotCfg := dotDotRepo + string(os.PathSeparator) + config.ConfigFilename
		if _, err := config.Load(ctx, dotDotCfg, config.LoadOptions{HomeDir: home}); err == nil {
			t.Fatal("expected explicit dangling .stewardkit.toml under dir_link/.. to fail closed")
		}

		// Replace dangling leaf with a symlink to a valid outside file: must STILL be rejected.
		if err := os.Remove(filepath.Join(otherDir, config.ConfigFilename)); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside.toml")
		if err := os.WriteFile(outside, []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(otherDir, config.ConfigFilename)); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(ctx, dotDotCfg, config.LoadOptions{HomeDir: home}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction for symlinked leaf via dir_link/.., got %v", err)
		}
	})

	t.Run("ValidateLocalConfig and Load fail closed on cyclic loop_a/../real paths", func(t *testing.T) {
		home := t.TempDir()
		realDir := filepath.Join(home, "real")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, config.LocalConfigFilename), []byte("[stewardkit]\norchestration_mode = \"single-agent\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		loopA := filepath.Join(home, "loop_a")
		loopB := filepath.Join(home, "loop_b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}

		t.Setenv("HOME", home)

		for _, cyclicRepo := range []string{
			"~/loop_a/../real",
			loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real",
		} {
			_, err := config.ValidateLocalConfig(cyclicRepo)
			if err == nil {
				t.Fatalf("ValidateLocalConfig(%q): expected error, got nil", cyclicRepo)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("ValidateLocalConfig(%q): expected *ConfigError, got %T: %v", cyclicRepo, err, err)
			}
			if !errors.Is(err, fsutil.ErrSymlinkLoop) {
				t.Errorf("ValidateLocalConfig(%q): err = %v, want wrapped ErrSymlinkLoop", cyclicRepo, err)
			}
		}

		cyclicCfg := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + config.ConfigFilename
		if _, err := config.Load(ctx, cyclicCfg, config.LoadOptions{HomeDir: home}); !errors.Is(err, fsutil.ErrSymlinkLoop) {
			t.Fatalf("config.Load(%q): err = %v, want wrapped ErrSymlinkLoop", cyclicCfg, err)
		}
	})
}

func TestWriteConfigSymlinkDotDotCyclesAndDangling(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}

	cfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("dir_link/.. and dir_link/../new_repo write to resolved symlink target parent", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		otherDir := filepath.Join(tmp, "other")
		nestedDir := filepath.Join(otherDir, "nested")
		if err := os.MkdirAll(nestedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		dirLink := filepath.Join(tmp, "dir_link")
		if err := os.Symlink(nestedDir, dirLink); err != nil {
			t.Fatal(err)
		}

		otherReal, err := filepath.EvalSymlinks(otherDir)
		if err != nil {
			t.Fatal(err)
		}

		dotDotRoot := dirLink + string(os.PathSeparator) + ".."
		written, err := config.WriteConfig(dotDotRoot, cfg, false)
		if err != nil {
			t.Fatalf("WriteConfig(%q) failed: %v", dotDotRoot, err)
		}
		wantWritten := filepath.Join(otherReal, config.ConfigFilename)
		if written != wantWritten {
			t.Errorf("WriteConfig(%q) returned %q, want %q", dotDotRoot, written, wantWritten)
		}
		if _, err := os.Stat(wantWritten); err != nil {
			t.Errorf("expected config at %q: %v", wantWritten, err)
		}
		if _, err := os.Lstat(filepath.Join(tmp, config.ConfigFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("WriteConfig(%q) wrongly wrote decoy at <tmp>/.stewardkit.toml (err=%v)", dotDotRoot, err)
		}

		newRepoRoot := dotDotRoot + string(os.PathSeparator) + "new_repo"
		writtenNew, err := config.WriteConfig(newRepoRoot, cfg, false)
		if err != nil {
			t.Fatalf("WriteConfig(%q) failed: %v", newRepoRoot, err)
		}
		wantNew := filepath.Join(otherReal, "new_repo", config.ConfigFilename)
		if writtenNew != wantNew {
			t.Errorf("WriteConfig(%q) returned %q, want %q", newRepoRoot, writtenNew, wantNew)
		}
		if _, err := os.Stat(wantNew); err != nil {
			t.Errorf("expected config at %q: %v", wantNew, err)
		}
		if _, err := os.Lstat(filepath.Join(tmp, "new_repo")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("WriteConfig(%q) wrongly created <tmp>/new_repo (err=%v)", newRepoRoot, err)
		}
	})

	t.Run("loop_a/../real fails closed with ErrSymlinkLoop", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		loopA := filepath.Join(tmp, "loop_a")
		loopB := filepath.Join(tmp, "loop_b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}

		cyclicRoot := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real"
		_, err := config.WriteConfig(cyclicRoot, cfg, false)
		if err == nil {
			t.Fatalf("WriteConfig(%q): expected error, got nil", cyclicRoot)
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("WriteConfig(%q): expected *ConfigError, got %T: %v", cyclicRoot, err, err)
		}
		if !errors.Is(err, fsutil.ErrSymlinkLoop) {
			t.Errorf("WriteConfig(%q): err = %v, want wrapped ErrSymlinkLoop", cyclicRoot, err)
		}
		if _, statErr := os.Lstat(filepath.Join(realDir, config.ConfigFilename)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("WriteConfig(%q) unexpectedly wrote to realDir", cyclicRoot)
		}
	})

	t.Run("dangling_link/sub and dangling_link/.. fail closed without materializing target", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		missingTarget := filepath.Join(tmp, "missing_target")
		danglingLink := filepath.Join(tmp, "dangling_link")
		if err := os.Symlink(missingTarget, danglingLink); err != nil {
			t.Fatal(err)
		}

		for _, badRoot := range []string{
			danglingLink + string(os.PathSeparator) + "sub",
			danglingLink + string(os.PathSeparator) + "..",
		} {
			_, err := config.WriteConfig(badRoot, cfg, false)
			if err == nil {
				t.Fatalf("WriteConfig(%q): expected error, got nil", badRoot)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("WriteConfig(%q): expected *ConfigError, got %T: %v", badRoot, err, err)
			}
		}

		if _, statErr := os.Lstat(missingTarget); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("dangling target %q was materialized (err=%v)", missingTarget, statErr)
		}
		if _, statErr := os.Lstat(filepath.Join(tmp, config.ConfigFilename)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("WriteConfig wrongly wrote to <tmp>/.stewardkit.toml (err=%v)", statErr)
		}
	})
}

func TestUserConfigAndExternalStateEnvDotDotSymlinks(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}

	tmp := t.TempDir()
	home := t.TempDir()
	repo := t.TempDir()

	otherDir := filepath.Join(tmp, "other")
	nestedDir := filepath.Join(otherDir, "nested")
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}

	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(nestedDir, dirLink); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	missingTarget := filepath.Join(tmp, "missing_target")
	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(missingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	xdgLoop := loopA + sep + ".." + sep + "real"
	xdgDirDotDot := dirLink + sep + ".."
	xdgDanglingDotDot := danglingLink + sep + ".."

	// 1. UserConfigPath & ExternalStateDir preserve raw ".." segments from env vars.
	for _, rawEnv := range []string{xdgLoop, xdgDirDotDot, xdgDanglingDotDot} {
		ucPath, err := config.UserConfigPath(config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"XDG_CONFIG_HOME": rawEnv},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("UserConfigPath(%q) failed: %v", rawEnv, err)
		}
		if !strings.HasPrefix(ucPath, rawEnv+sep) {
			t.Errorf("UserConfigPath collapsed raw env %q -> %q", rawEnv, ucPath)
		}

		extDir, err := config.ExternalStateDir(repo, config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"XDG_STATE_HOME": rawEnv},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ExternalStateDir(%q) failed: %v", rawEnv, err)
		}
		if !strings.HasPrefix(extDir, rawEnv+sep) {
			t.Errorf("ExternalStateDir collapsed raw env %q -> %q", rawEnv, extDir)
		}
	}

	// Windows APPDATA raw segment preservation check.
	winAppData := `C:\Users\dev\dir_link\..`
	winPath, err := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": winAppData},
		Platform: "windows",
	})
	if err != nil {
		t.Fatalf("UserConfigPath(windows APPDATA) failed: %v", err)
	}
	if !strings.Contains(winPath, `dir_link\..`) {
		t.Errorf("UserConfigPath collapsed Windows APPDATA %q -> %q", winAppData, winPath)
	}

	// Place a decoy user config in <tmp>/stewardkit/config.toml (what lexical collapse would wrongly hit).
	decoyPath := filepath.Join(tmp, "stewardkit", config.UserConfigFilename)
	if err := os.MkdirAll(filepath.Dir(decoyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoyPath, []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. LoadUserConfig with XDG_CONFIG_HOME=dir_link/.. ignores decoy when real target is absent.
	optsDirDotDot := config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": xdgDirDotDot},
		Platform: "linux",
	}
	ucAbsent, err := config.LoadUserConfig(optsDirDotDot)
	if err != nil || ucAbsent != nil {
		t.Fatalf("LoadUserConfig(dir_link/.. absent) = (%v, %v), want (nil, nil) without reading decoy", ucAbsent, err)
	}

	// 3. WriteUserConfig through dir_link/.. writes to <tmp>/other/stewardkit/config.toml and honors Force=false.
	ucTarget, err := config.UserConfigPath(optsDirDotDot)
	if err != nil {
		t.Fatal(err)
	}
	initOpts := config.DefaultUserConfigInitOptions()
	initOpts.Profile = "strict"
	written, err := config.WriteUserConfig(ucTarget, initOpts)
	if err != nil {
		t.Fatalf("WriteUserConfig(%q) failed: %v", ucTarget, err)
	}
	if written != ucTarget {
		t.Errorf("WriteUserConfig returned %q, want %q", written, ucTarget)
	}
	realConfigPath := filepath.Join(otherDir, "stewardkit", config.UserConfigFilename)
	if _, err := os.Stat(realConfigPath); err != nil {
		t.Fatalf("expected user config at %q: %v", realConfigPath, err)
	}
	// Second write without Force must fail closed!
	if _, err := config.WriteUserConfig(ucTarget, initOpts); err == nil {
		t.Fatal("expected second WriteUserConfig(dir_link/..) with Force=false to fail closed")
	}
	// LoadUserConfig now reads "strict" from <tmp>/other, NOT "light" from decoy <tmp>.
	ucLoaded, err := config.LoadUserConfig(optsDirDotDot)
	if err != nil || ucLoaded == nil {
		t.Fatalf("LoadUserConfig(dir_link/.. present) failed: uc=%v err=%v", ucLoaded, err)
	}
	if ucLoaded.WK["profile"] != "strict" {
		t.Errorf("LoadUserConfig profile = %v, want strict", ucLoaded.WK["profile"])
	}
	// Verify decoy was never overwritten.
	decoyBytes, err := os.ReadFile(decoyPath)
	if err != nil || !strings.Contains(string(decoyBytes), `profile = "light"`) {
		t.Errorf("decoy file was unexpectedly modified: %q (err=%v)", string(decoyBytes), err)
	}

	// 4. LoadUserConfig and WriteUserConfig fail closed on loop_a/../real and dangling_link/..
	optsLoop := config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": xdgLoop},
		Platform: "linux",
	}
	if _, err := config.LoadUserConfig(optsLoop); !errors.Is(err, fsutil.ErrSymlinkLoop) {
		t.Fatalf("LoadUserConfig(loop_a/../real) err = %v, want wrapped ErrSymlinkLoop", err)
	}
	loopUCPath, _ := config.UserConfigPath(optsLoop)
	if _, err := config.WriteUserConfig(loopUCPath, initOpts); !errors.Is(err, fsutil.ErrSymlinkLoop) {
		t.Fatalf("WriteUserConfig(loop_a/../real) err = %v, want wrapped ErrSymlinkLoop", err)
	}

	optsDangling := config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": xdgDanglingDotDot},
		Platform: "linux",
	}
	if _, err := config.LoadUserConfig(optsDangling); err == nil {
		t.Fatal("LoadUserConfig(dangling_link/..): expected error, got nil")
	}
	danglingUCPath, _ := config.UserConfigPath(optsDangling)
	if _, err := config.WriteUserConfig(danglingUCPath, initOpts); err == nil {
		t.Fatal("WriteUserConfig(dangling_link/..): expected error, got nil")
	}
	if _, statErr := os.Lstat(missingTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("dangling target %q was materialized by WriteUserConfig (err=%v)", missingTarget, statErr)
	}
}

func TestLoadValidateLocalAndDetectGitFailClosedOnDanglingDotDot(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}
	ctx := context.Background()

	tmp := t.TempDir()
	home := t.TempDir()
	// Place valid decoy configs in <tmp> so any lexical collapse of dangling_link/..
	// or nonexistent/.. would silently load them instead of failing closed.
	if err := os.WriteFile(filepath.Join(tmp, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, config.LocalConfigFilename), []byte("[stewardkit]\norchestration_mode = \"single-agent\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(filepath.Join(tmp, "missing_target"), danglingLink); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	danglingDotDot := danglingLink + sep + ".."
	nonexistentDotDot := filepath.Join(tmp, "nonexistent") + sep + ".."

	for _, badDir := range []string{danglingDotDot, nonexistentDotDot} {
		if _, err := config.Load(ctx, badDir, config.LoadOptions{HomeDir: home}); err == nil {
			t.Fatalf("config.Load(%q): expected fail-closed error, got nil", badDir)
		}
		badCfg := badDir + sep + config.ConfigFilename
		if _, err := config.Load(ctx, badCfg, config.LoadOptions{HomeDir: home}); err == nil {
			t.Fatalf("config.Load(%q): expected fail-closed error, got nil", badCfg)
		}
		if _, err := config.ValidateLocalConfig(badDir); err == nil {
			t.Fatalf("config.ValidateLocalConfig(%q): expected fail-closed error, got nil", badDir)
		}
		if isGit, branch := config.DetectGitContext(ctx, badDir); isGit || branch != "main" {
			t.Errorf("DetectGitContext(%q) = (%v, %q), want (false, \"main\")", badDir, isGit, branch)
		}
	}

	if isGit, branch := config.DetectGitContext(ctx, loopA+sep+".."+sep+"real"); isGit || branch != "main" {
		t.Errorf("DetectGitContext(cyclic) = (%v, %q), want (false, \"main\")", isGit, branch)
	}
}

func TestFindRepoRootExternalStateExcludeHomeAndUserConfigTargetDotDotFailClosed(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}
	ctx := context.Background()

	tmp := t.TempDir()
	home := t.TempDir()
	repo := t.TempDir()

	// Decoy repo config in <tmp> and decoy user config under <tmp>/.config/stewardkit/config.toml.
	if err := os.WriteFile(filepath.Join(tmp, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	decoyHomeUC, err := config.UserConfigPath(config.ResolveOptions{HomeDir: tmp})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(decoyHomeUC), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoyHomeUC, []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(filepath.Join(tmp, "missing_target"), danglingLink); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	danglingDotDot := danglingLink + sep + ".."
	nonexistentDotDot := filepath.Join(tmp, "nonexistent") + sep + ".."

	// 1. FindRepoRoot fails closed on dangling_link/.. and nonexistent/..
	for _, badPath := range []string{danglingDotDot, nonexistentDotDot} {
		if got, err := config.FindRepoRoot(badPath); err == nil {
			t.Fatalf("FindRepoRoot(%q) = %q, want fail-closed error", badPath, got)
		}
	}

	// 2. ExternalStateDir fails closed on dangling_link/.. and nonexistent/..
	for _, badRepo := range []string{danglingDotDot, nonexistentDotDot} {
		got, err := config.ExternalStateDir(badRepo, config.ResolveOptions{HomeDir: home})
		if err == nil {
			t.Fatalf("ExternalStateDir(%q) = %q, want fail-closed error", badRepo, got)
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("ExternalStateDir(%q): expected *ConfigError, got %T: %v", badRepo, err, err)
		}
	}

	// 3. IsPathExcluded with exclude_paths = ["~/nonexistent/.."] or ["<tmp>/dangling_link/.."]
	//    must NOT silently exclude ~ or <tmp>.
	if config.IsPathExcluded(home, []string{"~/nonexistent/.."}, home) {
		t.Fatal("IsPathExcluded wrongly excluded home via ~/nonexistent/..")
	}
	if config.IsPathExcluded(tmp, []string{danglingDotDot}, home) {
		t.Fatal("IsPathExcluded wrongly excluded <tmp> via <tmp>/dangling_link/..")
	}
	if config.IsPathExcluded(tmp, []string{nonexistentDotDot}, home) {
		t.Fatal("IsPathExcluded wrongly excluded <tmp> via <tmp>/nonexistent/..")
	}

	// 4. config.Load with HomeDir = dangling_link/.. or nonexistent/.. fails closed.
	for _, badHome := range []string{danglingDotDot, nonexistentDotDot} {
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: badHome})
		if err == nil {
			t.Fatalf("config.Load(HomeDir=%q) succeeded with %+v, want fail-closed error", badHome, cfg)
		}
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("config.Load(HomeDir=%q): expected *ConfigError, got %T: %v", badHome, err, err)
		}
	}

	// 5. LoadUserConfig with config.toml -> <tmp>/missing/../decoy.toml fails closed
	//    instead of lexically collapsing missing/.. and reading decoy.toml.
	decoyFile := filepath.Join(tmp, "decoy.toml")
	if err := os.WriteFile(decoyFile, []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ucHome := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: ucHome})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(tmp, "missing") + sep + ".." + sep + "decoy.toml"
	if err := os.Symlink(danglingTarget, ucPath); err != nil {
		t.Fatal(err)
	}
	uc, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: ucHome})
	if err == nil {
		t.Fatalf("LoadUserConfig(symlink -> %q) succeeded with %+v, want fail-closed error", danglingTarget, uc)
	}
	var cfgErr *config.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("LoadUserConfig(dangling dotdot target): expected *ConfigError, got %T: %v", err, err)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadUserConfig(dangling dotdot target): err = %v, want wrapped os.ErrNotExist", err)
	}
}

func TestSpecialistsConfigValidationPrecedenceAndUserConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Profile-aware [stewardkit.specialists] defaults and empty catalog across all profiles.
	for _, prof := range config.ValidProfiles {
		cfg, err := config.DefaultConfigForProfile(prof)
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(%q): %v", prof, err)
		}
		if cfg.RecommendedSpecialistCatalog != "" {
			t.Errorf("profile %q RecommendedSpecialistCatalog = %q, want empty string", prof, cfg.RecommendedSpecialistCatalog)
		}
		wantSpec := config.DefaultSpecialistsConfigForProfile(prof)
		if !cfg.Specialists.Equal(wantSpec) {
			t.Errorf("profile %q Specialists = %+v, want %+v", prof, cfg.Specialists, wantSpec)
		}
		dumped, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(%q): %v", prof, err)
		}
		wantHandoffLine := fmt.Sprintf(`architect_handoff = %q`, wantSpec.ArchitectHandoff)
		if !strings.Contains(dumped, "[stewardkit.specialists]\n") ||
			!strings.Contains(dumped, `tailor_missing = "auto"`) ||
			!strings.Contains(dumped, `storage = "cache"`) ||
			!strings.Contains(dumped, `repo_dir = ".stewardkit/specialists"`) ||
			!strings.Contains(dumped, `min_match_score = 5.0`) ||
			!strings.Contains(dumped, `ttl_days = 30`) ||
			!strings.Contains(dumped, `installed_stale_days = 90`) ||
			!strings.Contains(dumped, wantHandoffLine) ||
			!strings.Contains(dumped, `recommended_specialist_catalog = ""`) {
			t.Errorf("DumpConfig(%q) missing expected specialists/catalog fields:\n%s", prof, dumped)
		}
	}

	// 2. Valid Project Mode overrides including Windows backslash normalization and integer min_match_score.
	validRepo := t.TempDir()
	validTOML := `
[stewardkit]
profile = "standard"

[stewardkit.specialists]
tailor_missing = "prompt"
storage = "repo"
repo_dir = '  .stewardkit\team-specialists\  '
min_match_score = 7
ttl_days = 0
installed_stale_days = 0
`
	if err := os.WriteFile(filepath.Join(validRepo, config.ConfigFilename), []byte(validTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	resValid, err := config.ResolveWithSources(ctx, validRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(valid specialists): %v", err)
	}
	gotSpec := resValid.Config.Specialists
	if gotSpec.TailorMissing != "prompt" ||
		gotSpec.Storage != "repo" ||
		gotSpec.RepoDir != ".stewardkit/team-specialists" ||
		gotSpec.MinMatchScore != 7.0 ||
		gotSpec.TTLDays != 0 ||
		gotSpec.InstalledStaleDays != 0 {
		t.Errorf("unexpected SpecialistsConfig: %+v", gotSpec)
	}
	for _, k := range []string{
		"specialists.tailor_missing",
		"specialists.storage",
		"specialists.repo_dir",
		"specialists.min_match_score",
		"specialists.ttl_days",
		"specialists.installed_stale_days",
	} {
		if resValid.Sources[k] != "shared" {
			t.Errorf("Sources[%q] = %q, want shared", k, resValid.Sources[k])
		}
	}

	// 3. Invalid Project Mode [stewardkit.specialists] values all fail closed with *ConfigError.
	badCases := []struct {
		name string
		toml string
	}{
		{"unknown key", "[stewardkit]\n[stewardkit.specialists]\nunknown = true\n"},
		{"non-table", "[stewardkit]\nspecialists = \"auto\"\n"},
		{"tailor_missing invalid enum", "[stewardkit]\n[stewardkit.specialists]\ntailor_missing = \"always\"\n"},
		{"tailor_missing non-string", "[stewardkit]\n[stewardkit.specialists]\ntailor_missing = true\n"},
		{"storage invalid enum", "[stewardkit]\n[stewardkit.specialists]\nstorage = \"global\"\n"},
		{"storage non-string", "[stewardkit]\n[stewardkit.specialists]\nstorage = 1\n"},
		{"repo_dir empty", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"\"\n"},
		{"repo_dir whitespace", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"   \"\n"},
		{"repo_dir posix abs", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"/etc/specialists\"\n"},
		{"repo_dir windows drive abs", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = 'C:\\specialists'\n"},
		{"repo_dir windows drive rel", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"C:specialists\"\n"},
		{"repo_dir unc", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = '\\\\server\\share\\spec'\n"},
		{"repo_dir colon ads", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"specs:stream\"\n"},
		{"repo_dir dotdot", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"../outside\"\n"},
		{"repo_dir nested dotdot", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"a/../b\"\n"},
		{"repo_dir dot", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \".\"\n"},
		{"repo_dir dot slash", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"./\"\n"},
		{"repo_dir .git", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \".git\"\n"},
		{"repo_dir .git subdir", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \".git/hooks\"\n"},
		{"repo_dir .GIT case", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \".GIT/specialists\"\n"},
		{"repo_dir NUL", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"spec\\u0000dir\"\n"},
		{"repo_dir tab", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"spec\\tdir\"\n"},
		{"repo_dir DEL", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = \"spec\\u007fdir\"\n"},
		{"repo_dir non-string", "[stewardkit]\n[stewardkit.specialists]\nrepo_dir = 42\n"},
		{"min_match_score negative", "[stewardkit]\n[stewardkit.specialists]\nmin_match_score = -0.5\n"},
		{"min_match_score nan", "[stewardkit]\n[stewardkit.specialists]\nmin_match_score = nan\n"},
		{"min_match_score inf", "[stewardkit]\n[stewardkit.specialists]\nmin_match_score = inf\n"},
		{"min_match_score bool", "[stewardkit]\n[stewardkit.specialists]\nmin_match_score = true\n"},
		{"min_match_score string", "[stewardkit]\n[stewardkit.specialists]\nmin_match_score = \"5.0\"\n"},
		{"ttl_days negative", "[stewardkit]\n[stewardkit.specialists]\nttl_days = -1\n"},
		{"ttl_days float", "[stewardkit]\n[stewardkit.specialists]\nttl_days = 1.5\n"},
		{"ttl_days bool", "[stewardkit]\n[stewardkit.specialists]\nttl_days = false\n"},
		{"installed_stale_days negative", "[stewardkit]\n[stewardkit.specialists]\ninstalled_stale_days = -1\n"},
		{"installed_stale_days float", "[stewardkit]\n[stewardkit.specialists]\ninstalled_stale_days = 2.5\n"},
		{"installed_stale_days string", "[stewardkit]\n[stewardkit.specialists]\ninstalled_stale_days = \"90\"\n"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.WriteFile(filepath.Join(d, config.ConfigFilename), []byte(tc.toml), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, d, config.LoadOptions{DisableLocal: true, DisableUser: true})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("%s: expected *ConfigError, got %T: %v", tc.name, err, err)
			}
		})
	}

	// 4. .stewardkit.local.toml MUST lock out [stewardkit.specialists].
	localLockRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(localLockRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localLockRepo, config.LocalConfigFilename), []byte("[stewardkit.specialists]\ntailor_missing = \"off\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(ctx, localLockRepo, config.LoadOptions{DisableUser: true}); err == nil || !strings.Contains(err.Error(), "locked to shared") {
		t.Fatalf("expected [stewardkit.specialists] in local config to be locked out, got: %v", err)
	}

	// 5. User config rejects repo-only storage/repo_dir, applies 4 allowed keys in Global Mode,
	//    and NEVER overrides or weakens Project Mode [stewardkit.specialists].
	for _, repoOnlyKey := range []string{`storage = "repo"`, `repo_dir = ".custom/spec"`} {
		badHome := t.TempDir()
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: badHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.specialists]\n" + repoOnlyKey + "\n"
		if err := os.WriteFile(ucPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: badHome}); err == nil || !strings.Contains(err.Error(), "repo-only") {
			t.Errorf("user config with %s: expected repo-only error, got %v", repoOnlyKey, err)
		}
	}

	userHome := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: userHome})
	if err != nil {
		t.Fatal(err)
	}
	tmOff := "off"
	minScore := 8.5
	ttl := 14
	stale := 45
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.SpecialistsTailorMissing = &tmOff
	ucOpts.SpecialistsMinMatchScore = &minScore
	ucOpts.SpecialistsTTLDays = &ttl
	ucOpts.SpecialistsInstalledStaleDays = &stale
	ucTOML, err := config.DumpUserConfig(ucOpts)
	if err != nil {
		t.Fatalf("DumpUserConfig: %v", err)
	}
	if strings.Contains(ucTOML, "storage =") || strings.Contains(ucTOML, "repo_dir =") {
		t.Errorf("DumpUserConfig must never emit repo-only storage/repo_dir:\n%s", ucTOML)
	}
	if !strings.Contains(ucTOML, "[stewardkit.specialists]\n") || !strings.Contains(ucTOML, `recommended_specialist_catalog = ""`) {
		t.Errorf("DumpUserConfig missing [stewardkit.specialists] or empty catalog:\n%s", ucTOML)
	}
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}

	// Global Mode picks up the 4 user keys and forces storage="cache", repo_dir=".stewardkit/specialists".
	globalRepo := t.TempDir()
	gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("ResolveWithSources(global): %v", err)
	}
	if gRes.Config.Mode != config.ModeGlobal {
		t.Fatalf("Mode = %q, want global", gRes.Config.Mode)
	}
	if gRes.Config.Specialists.TailorMissing != "off" ||
		gRes.Config.Specialists.MinMatchScore != 8.5 ||
		gRes.Config.Specialists.TTLDays != 14 ||
		gRes.Config.Specialists.InstalledStaleDays != 45 ||
		gRes.Config.Specialists.Storage != config.DefaultSpecialistsStorage ||
		gRes.Config.Specialists.RepoDir != config.DefaultSpecialistsRepoDir {
		t.Errorf("Global Mode Specialists mismatch: %+v", gRes.Config.Specialists)
	}
	if gRes.Sources["specialists.tailor_missing"] != "user" ||
		gRes.Sources["specialists.min_match_score"] != "user" ||
		gRes.Sources["specialists.ttl_days"] != "user" ||
		gRes.Sources["specialists.installed_stale_days"] != "user" ||
		gRes.Sources["specialists.storage"] != "default" ||
		gRes.Sources["specialists.repo_dir"] != "default" {
		t.Errorf("Global Mode Specialists sources mismatch: %+v", gRes.Sources)
	}

	// Project Mode (with [stewardkit.specialists] omitted) MUST ignore user config's [stewardkit.specialists]!
	projRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(projRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pRes, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("ResolveWithSources(project): %v", err)
	}
	if !pRes.Config.Specialists.Equal(config.DefaultSpecialistsConfig()) {
		t.Errorf("user config leaked into Project Mode Specialists: got %+v, want defaults", pRes.Config.Specialists)
	}
	if pRes.Sources["specialists.tailor_missing"] != "default" ||
		pRes.Sources["specialists.min_match_score"] != "default" ||
		pRes.Sources["specialists.ttl_days"] != "default" ||
		pRes.Sources["specialists.installed_stale_days"] != "default" {
		t.Errorf("Project Mode Specialists sources leaked user: %+v", pRes.Sources)
	}

	t.Run("SEC-01 SEC-02 repo_dir cross-platform git and device hardening", func(t *testing.T) {
		invalidDirs := []struct {
			name string
			dir  string
		}{
			{"C1 control", "specs\u0085dir"},
			{"ZWSP Cf", "specs\u200bdir"},
			{"RLM Cf", "specs\u200fdir"},
			{"RLO BiDi Cf", "specs\u202edir"},
			{"BOM Cf", "\ufeff.stewardkit/specialists"},
			{"line separator Zl", "specs\u2028dir"},
			{"paragraph separator Zp", "specs\u2029dir"},
			{"windows lt", "specs<a"},
			{"windows gt", "specs>a"},
			{"windows quote", `specs"a`},
			{"windows pipe", "specs|a"},
			{"windows question", "specs?a"},
			{"windows star", "specs*a"},
			{"trailing dot on .git", ".git./hooks"},
			{"trailing space on .git", ".git /hooks"},
			{"trailing dot segment", "specs./sub"},
			{"trailing space segment", "specs /sub"},
			{"leading space segment", "a/ b/c"},
			{"nested .git", "sub/.git/hooks"},
			{"nested .GIT upper", "a/b/.GIT/c"},
			{"NTFS 8.3 GIT~1", "GIT~1"},
			{"NTFS 8.3 GIT~1 subdir", "GIT~1/hooks"},
			{"NTFS 8.3 nested git~12", "sub/git~12/x"},
			{"NTFS 8.3 dot .git~1", ".git~1/hooks"},
			{"NTFS 8.3 GIT~1 with ext", "GIT~1.ext"},
			{"DOS CON", "CON"},
			{"DOS prn with ext", "prn.txt"},
			{"DOS Aux mixed", "Aux"},
			{"DOS nul", "nul"},
			{"DOS com0", "com0"},
			{"DOS COM1", "COM1"},
			{"DOS com9 with ext", "com9.log"},
			{"DOS LPT0", "LPT0"},
			{"DOS lpt9", "lpt9"},
			{"DOS com superscript 1", "com\u00b9"},
			{"DOS com superscript 2", "com\u00b2"},
			{"DOS com superscript 3", "com\u00b3"},
			{"DOS lpt superscript 1", "lpt\u00b9"},
			{"DOS lpt superscript 2", "lpt\u00b2"},
			{"DOS lpt superscript 3", "lpt\u00b3"},
			{"DOS nested CON.md", "sub/CON.md"},
			{"DOS nested com1 padded", "sub/com1 .txt"},
		}
		for _, tc := range invalidDirs {
			cfg, err := config.DefaultConfigForProfile("standard")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Specialists.RepoDir = tc.dir
			if err := cfg.Validate(); err == nil {
				t.Errorf("%s (%q): expected validation error, got nil", tc.name, tc.dir)
			}
		}

		validDirs := []struct {
			raw  string
			want string
		}{
			{".stewardkit/specialists", ".stewardkit/specialists"},
			{"team_v1.2/skills", "team_v1.2/skills"},
			{".custom/git~notdigits/ok", ".custom/git~notdigits/ok"},
			{"console/auxiliary/community", "console/auxiliary/community"},
		}
		for _, tc := range validDirs {
			cfg, err := config.DefaultConfigForProfile("standard")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Specialists.RepoDir = tc.raw
			if err := cfg.Validate(); err != nil {
				t.Errorf("valid repo_dir %q unexpectedly failed: %v", tc.raw, err)
			} else if cfg.Specialists.RepoDir != tc.want {
				t.Errorf("repo_dir %q normalized to %q, want %q", tc.raw, cfg.Specialists.RepoDir, tc.want)
			}
		}
	})
}

func TestBackfillProjectAndUserConfigTOML(t *testing.T) {
	t.Parallel()

	// 1. Project backfill: CRLF, comments, commented-out legacy catalog, active legacy catalog with inline comment, missing table.
	legacyProj := "# Header comment\r\n" +
		"[stewardkit]\r\n" +
		"schema_version = 1\r\n" +
		"profile = \"strict\"\r\n" +
		"# recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\r\n" +
		"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\" # keep inline\r\n" +
		"\r\n" +
		"[stewardkit.docs]\r\n" +
		"intent = \"docs/intent.md\"\r\n"

	res, err := config.BackfillProjectConfigTOML(legacyProj, config.ConfigFilename)
	if err != nil {
		t.Fatalf("BackfillProjectConfigTOML(legacy): %v", err)
	}
	if res.Action != "updated" || len(res.Changes) != 4 {
		t.Fatalf("unexpected backfill result: action=%q changes=%v", res.Action, res.Changes)
	}
	if !strings.Contains(res.Content, "# Header comment\r\n") ||
		!strings.Contains(res.Content, "# recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\r\n") ||
		!strings.Contains(res.Content, "recommended_specialist_catalog = \"\" # keep inline\r\n") ||
		!strings.Contains(res.Content, "\r\n[stewardkit.bar]\r\nsecurity_audit_mode = \"auto\"\r\nsecurity_audit_paths = []\r\nperformance_audit_mode = \"auto\"\r\nperformance_audit_paths = []\r\n") ||
		!strings.Contains(res.Content, "\r\n[stewardkit.specialists]\r\ntailor_missing = \"auto\"\r\nstorage = \"cache\"\r\nrepo_dir = \".stewardkit/specialists\"\r\nmin_match_score = 5.0\r\nttl_days = 30\r\ninstalled_stale_days = 90\r\n") ||
		!strings.Contains(res.Content, "\r\n[stewardkit.simplify]\r\nauto_sweep = true\r\ndedup_prescreen = true\r\nmin_lines = 8\r\ntest_min_lines = 15\r\nmin_tokens = 50\r\nignore_globs = []\r\n") {
		t.Errorf("CRLF/comments/bar/specialists/simplify backfill output unexpected:\n%q", res.Content)
	}
	if res.Config == nil || res.Config.RecommendedSpecialistCatalog != "" || !res.Config.Specialists.Equal(config.DefaultSpecialistsConfig()) || !res.Config.Simplify.AutoSweep || !res.Config.Simplify.DedupPrescreen || res.Config.Simplify.MinLines != config.DefaultSimplifyMinLines {
		t.Errorf("validated Config mismatch: %+v", res.Config)
	}

	// Idempotent second run
	res2, err := config.BackfillProjectConfigTOML(res.Content, config.ConfigFilename)
	if err != nil {
		t.Fatalf("second BackfillProjectConfigTOML: %v", err)
	}
	if res2.Action != "unchanged" || len(res2.Changes) != 0 || res2.Content != res.Content {
		t.Errorf("expected idempotent unchanged result, got action=%q changes=%v", res2.Action, res2.Changes)
	}

	// 2. Partial [stewardkit.specialists] table + custom catalog URL + comments + multiline string decoy.
	partialProj := "[stewardkit]\n" +
		"profile = \"standard\"\n" +
		"recommended_specialist_catalog = \"https://example.com/custom-catalog\"\n" +
		"copilot_apply_to = \"\"\"\n" +
		"[stewardkit.specialists]\n" +
		"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n" +
		"\"\"\"\n" +
		"\n" +
		"[stewardkit.specialists]\n" +
		"# Keep this comment\n" +
		"tailor_missing = \"prompt\" # custom mode\n" +
		"storage = \"repo\"\n" +
		"\n" +
		"# Next table comment\n" +
		"[stewardkit.tests]\n" +
		"roots = [\"tests\"]\n"

	resPartial, err := config.BackfillProjectConfigTOML(partialProj, config.ConfigFilename)
	if err != nil {
		t.Fatalf("BackfillProjectConfigTOML(partial): %v", err)
	}
	if resPartial.Action != "updated" {
		t.Fatalf("partial action = %q, want updated", resPartial.Action)
	}
	if !strings.Contains(resPartial.Content, `recommended_specialist_catalog = "https://example.com/custom-catalog"`) {
		t.Errorf("custom catalog was modified:\n%s", resPartial.Content)
	}
	if !strings.Contains(resPartial.Content, "tailor_missing = \"prompt\" # custom mode\nstorage = \"repo\"\nrepo_dir = \".stewardkit/specialists\"\nmin_match_score = 5.0\nttl_days = 30\ninstalled_stale_days = 90\narchitect_handoff = \"auto\"\n\n# Next table comment\n[stewardkit.tests]\n") {
		t.Errorf("partial table insertion did not preserve layout/comments:\n%s", resPartial.Content)
	}
	if !strings.Contains(resPartial.Content, "recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n\"\"\"") {
		t.Errorf("multiline string content was wrongly modified:\n%s", resPartial.Content)
	}

	// 3. Inline specialists table fails closed clearly.
	inlineProj := "[stewardkit]\nprofile = \"standard\"\nspecialists = { tailor_missing = \"off\" }\n"
	if _, err := config.BackfillProjectConfigTOML(inlineProj, config.ConfigFilename); err == nil || !strings.Contains(err.Error(), "inline") {
		t.Errorf("expected inline table backfill error, got: %v", err)
	}

	// 4. User config backfill: never inserts repo-only storage/repo_dir, preserves custom catalog & comments & CRLF.
	legacyUser := "# Personal config\r\n" +
		"[stewardkit]\r\n" +
		"schema_version = 1\r\n" +
		"profile = \"standard\"\r\n" +
		"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\r\n" +
		"\r\n" +
		"[stewardkit.docs]\r\n" +
		"timezone = \"UTC\"\r\n"
	uRes, err := config.BackfillUserConfigTOML(legacyUser, config.UserConfigFilename)
	if err != nil {
		t.Fatalf("BackfillUserConfigTOML(legacy): %v", err)
	}
	if uRes.Action != "updated" {
		t.Fatalf("user backfill action = %q, want updated", uRes.Action)
	}
	if strings.Contains(uRes.Content, "storage =") || strings.Contains(uRes.Content, "repo_dir =") {
		t.Errorf("user config backfill inserted repo-only keys:\n%s", uRes.Content)
	}
	if !strings.Contains(uRes.Content, "recommended_specialist_catalog = \"\"\r\n") ||
		!strings.Contains(uRes.Content, "\r\n[stewardkit.git]\r\npush_policy = \"on-delivery\"\r\n") ||
		!strings.Contains(uRes.Content, "\r\n[stewardkit.specialists]\r\ntailor_missing = \"auto\"\r\nmin_match_score = 5.0\r\nttl_days = 30\r\ninstalled_stale_days = 90\r\n") {
		t.Errorf("unexpected user backfill content:\n%q", uRes.Content)
	}

	// 5. On-disk BackfillUserConfig: missing file, dry-run, real write, idempotent, symlink & dangling-XDG fail-closed.
	home := t.TempDir()
	if _, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: home}, false); err == nil || !strings.Contains(err.Error(), "user-config init") {
		t.Errorf("expected missing user config error suggesting user-config init, got: %v", err)
	}

	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ucPath, []byte(legacyUser), 0o644); err != nil {
		t.Fatal(err)
	}
	dryRes, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: home}, true)
	if err != nil {
		t.Fatalf("BackfillUserConfig(dry-run): %v", err)
	}
	if dryRes.Action != "would-update" || !dryRes.DryRun || len(dryRes.Changes) == 0 {
		t.Errorf("unexpected dry-run result: %+v", dryRes)
	}
	onDiskAfterDry, _ := os.ReadFile(ucPath)
	if string(onDiskAfterDry) != legacyUser {
		t.Errorf("dry-run modified disk file")
	}

	realRes, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: home}, false)
	if err != nil {
		t.Fatalf("BackfillUserConfig(real): %v", err)
	}
	if realRes.Action != "updated" || realRes.DryRun {
		t.Errorf("unexpected real result: %+v", realRes)
	}
	idemRes, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: home}, false)
	if err != nil {
		t.Fatalf("BackfillUserConfig(idempotent): %v", err)
	}
	if idemRes.Action != "unchanged" || len(idemRes.Changes) != 0 {
		t.Errorf("unexpected idempotent result: %+v", idemRes)
	}

	if runtime.GOOS != "windows" {
		// Symlinked user config file fails closed.
		symHome := t.TempDir()
		symUC, err := config.UserConfigPath(config.ResolveOptions{HomeDir: symHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(symUC), 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside.toml")
		if err := os.WriteFile(outside, []byte(legacyUser), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, symUC); err != nil {
			t.Fatal(err)
		}
		if _, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: symHome}, false); err == nil || !strings.Contains(err.Error(), "symlinked") {
			t.Errorf("expected symlinked user config backfill to fail closed, got: %v", err)
		}

		// Dangling XDG ancestor fails closed.
		xdgTmp := t.TempDir()
		dangling := filepath.Join(xdgTmp, "dangling")
		if err := os.Symlink(filepath.Join(xdgTmp, "missing"), dangling); err != nil {
			t.Fatal(err)
		}
		badXDG := dangling + string(os.PathSeparator) + ".."
		if _, err := config.BackfillUserConfig(config.ResolveOptions{
			HomeDir: xdgTmp,
			Env:     map[string]string{"XDG_CONFIG_HOME": badXDG},
		}, false); err == nil {
			t.Errorf("expected dangling XDG_CONFIG_HOME backfill to fail closed")
		}
	}

	t.Run("CODE-2 schema_version 2 subtables dotted and quoted keys", func(t *testing.T) {
		// 1. schema_version = 2 with dotted key in [stewardkit] AND [stewardkit.specialists.extra] subtable.
		dottedPlusSub := "[stewardkit]\n" +
			"schema_version = 2\n" +
			"profile = \"standard\"\n" +
			"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n" +
			"specialists.tailor_missing = \"prompt\"\n" +
			"\n" +
			"[stewardkit.specialists.extra]\n" +
			"future_flag = true\n"
		resSub1, err := config.BackfillProjectConfigTOML(dottedPlusSub, config.ConfigFilename)
		if err != nil {
			t.Fatalf("schema_version=2 dotted+subtable failed: %v", err)
		}
		if resSub1.Action != "updated" ||
			!strings.Contains(resSub1.Content, "specialists.tailor_missing = \"prompt\"\nspecialists.storage = \"cache\"\n") ||
			!strings.Contains(resSub1.Content, "[stewardkit.specialists.extra]\nfuture_flag = true\n") ||
			resSub1.Config.Specialists.TailorMissing != "prompt" {
			t.Errorf("unexpected dotted+subtable output:\n%s", resSub1.Content)
		}

		// 2. schema_version = 2 with [stewardkit.specialists.extra] subtable alone (no [stewardkit.specialists] header).
		subOnly := "[stewardkit]\n" +
			"schema_version = 2\n" +
			"profile = \"standard\"\n" +
			"\n" +
			"[stewardkit.specialists.extra]\n" +
			"future_flag = true\n"
		resSub2, err := config.BackfillProjectConfigTOML(subOnly, config.ConfigFilename)
		if err != nil {
			t.Fatalf("schema_version=2 subtable-only failed: %v", err)
		}
		if resSub2.Action != "updated" ||
			!strings.Contains(resSub2.Content, "[stewardkit.specialists]\ntailor_missing = \"auto\"\n") ||
			!strings.Contains(resSub2.Content, "[stewardkit.specialists.extra]\nfuture_flag = true\n") {
			t.Errorf("unexpected subtable-only output:\n%s", resSub2.Content)
		}

		// 3. Quoted keys (unescaped, escaped, literal) and quoted table header ["stewardkit"."specialists"].
		quoted := "[stewardkit]\n" +
			"profile = \"standard\"\n" +
			"\"recommended_specialist_\\u0063atalog\" = \"https://github.com/msitarzewski/agency-agents\"\n" +
			"\n" +
			"[\"stewardkit\".\"specialists\"]\n" +
			"'tailor_missing' = \"off\"\n"
		resQuoted, err := config.BackfillProjectConfigTOML(quoted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("quoted keys backfill failed: %v", err)
		}
		if resQuoted.Action != "updated" ||
			resQuoted.Config.RecommendedSpecialistCatalog != "" ||
			resQuoted.Config.Specialists.TailorMissing != "off" ||
			resQuoted.Config.Specialists.Storage != "cache" {
			t.Errorf("unexpected quoted keys result: cfg=%+v\n%s", resQuoted.Config, resQuoted.Content)
		}

		// 4. Root dotted key + legacy catalog AFTER specialists table (single-scan offset check when specInsertPos < catalogValStart).
		specBeforeCat := "[stewardkit.specialists]\n" +
			"tailor_missing = \"prompt\"\n" +
			"\n" +
			"[stewardkit]\n" +
			"profile = \"standard\"\n" +
			"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n"
		resBefore, err := config.BackfillProjectConfigTOML(specBeforeCat, config.ConfigFilename)
		if err != nil {
			t.Fatalf("specialists-before-catalog failed: %v", err)
		}
		if resBefore.Action != "updated" ||
			resBefore.Config.RecommendedSpecialistCatalog != "" ||
			resBefore.Config.Specialists.TailorMissing != "prompt" ||
			resBefore.Config.Specialists.TTLDays != 30 {
			t.Errorf("unexpected specialists-before-catalog result: cfg=%+v\n%s", resBefore.Config, resBefore.Content)
		}

		// 5. Root-level dotted key stewardkit.specialists.tailor_missing.
		rootDotted := "stewardkit.profile = \"standard\"\n" +
			"stewardkit.specialists.tailor_missing = \"prompt\"\n"
		resRootDot, err := config.BackfillProjectConfigTOML(rootDotted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("root dotted key backfill failed: %v", err)
		}
		if resRootDot.Action != "updated" ||
			!strings.Contains(resRootDot.Content, "stewardkit.specialists.storage = \"cache\"\n") ||
			resRootDot.Config.Specialists.TailorMissing != "prompt" {
			t.Errorf("unexpected root dotted output:\n%s", resRootDot.Content)
		}
	})

	t.Run("SEC-03 dotfiles symlinked parent permission preservation and leaf refusal", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permission bits and symlinks")
		}
		dotHome := t.TempDir()
		realDotDir := filepath.Join(t.TempDir(), "dotfiles-stewardkit")
		if err := os.MkdirAll(realDotDir, 0o755); err != nil {
			t.Fatal(err)
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: dotHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Dir(ucPath)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDotDir, filepath.Dir(ucPath)); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(realDotDir, config.UserConfigFilename)
		if err := os.WriteFile(realFile, []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		resDot, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: dotHome}, false)
		if err != nil {
			t.Fatalf("BackfillUserConfig(dotfiles parent): %v", err)
		}
		if resDot.Action != "updated" {
			t.Errorf("action = %q, want updated", resDot.Action)
		}
		info, err := os.Stat(realFile)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %o, want 0600 preserved", info.Mode().Perm())
		}

		// WriteUserConfig with Force=true through dotfiles symlinked parent also succeeds and preserves os.Root containment.
		writeOpts := config.DefaultUserConfigInitOptions()
		writeOpts.Force = true
		if _, err := config.WriteUserConfig(ucPath, writeOpts); err != nil {
			t.Fatalf("WriteUserConfig(dotfiles parent force): %v", err)
		}

		// Leaf symlink refusal inside dotfiles dir.
		outside := filepath.Join(t.TempDir(), "outside.toml")
		if err := os.WriteFile(outside, []byte("[stewardkit]\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(realFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, realFile); err != nil {
			t.Fatal(err)
		}
		if _, err := config.BackfillUserConfig(config.ResolveOptions{HomeDir: dotHome}, false); err == nil || !strings.Contains(err.Error(), "symlinked") {
			t.Errorf("BackfillUserConfig(leaf symlink in dotfiles dir): got %v, want symlinked error", err)
		}
	})

	t.Run("PERF-1 PERF-2 deep headers and many quoted keys linear time", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("[stewardkit]\nschema_version = 2\nprofile = \"standard\"\n")
		b.WriteString("recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n\n")
		// Deep 50-segment foreign header with 1,000 unescaped quoted keys.
		segs := make([]string, 50)
		for i := range segs {
			segs[i] = fmt.Sprintf("s%d", i)
		}
		b.WriteString("[")
		b.WriteString(strings.Join(segs, "."))
		b.WriteString("]\n")
		for i := 0; i < 1000; i++ {
			fmt.Fprintf(&b, "\"quoted_key_%04d\" = %d\n", i, i)
		}

		resPerf, err := config.BackfillProjectConfigTOML(b.String(), config.ConfigFilename)
		if err != nil {
			t.Fatalf("deep header + quoted keys backfill failed: %v", err)
		}
		if resPerf.Action != "updated" || resPerf.Config.RecommendedSpecialistCatalog != "" {
			t.Errorf("unexpected perf backfill result: action=%q cat=%q", resPerf.Action, resPerf.Config.RecommendedSpecialistCatalog)
		}
	})

	t.Run("user_git_push_policy_backfill_and_project_omission", func(t *testing.T) {
		// 1. User config missing [stewardkit.git] appends [stewardkit.git] with push_policy = "on-delivery".
		noGitUser := "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n\n" +
			"[stewardkit.bar]\nsecurity_audit_mode = \"auto\"\nsecurity_audit_paths = []\nperformance_audit_mode = \"auto\"\nperformance_audit_paths = []\nverifier_audit_mode = \"auto\"\nverifier_audit_paths = []\nrelease_audit_mode = \"auto\"\nrelease_audit_paths = []\n\n" +
			"[stewardkit.specialists]\ntailor_missing = \"auto\"\nmin_match_score = 5.0\nttl_days = 30\ninstalled_stale_days = 90\nmodel_routing = \"recommended\"\ncoordinator_model_routing = \"advisory\"\narchitect_handoff = \"auto\"\n\n" +
			"[stewardkit.simplify]\nauto_sweep = true\ndedup_prescreen = true\nmin_lines = 8\ntest_min_lines = 15\nmin_tokens = 50\nignore_globs = []\n"
		resMissing, err := config.BackfillUserConfigTOML(noGitUser, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(missing git): %v", err)
		}
		if resMissing.Action != "updated" || len(resMissing.Changes) != 1 || resMissing.Changes[0] != "added [stewardkit.git] section with defaults" {
			t.Fatalf("missing git unexpected result: action=%q changes=%v", resMissing.Action, resMissing.Changes)
		}
		if !strings.Contains(resMissing.Content, "\n[stewardkit.git]\npush_policy = \"on-delivery\"\n") {
			t.Errorf("missing git unexpected content:\n%s", resMissing.Content)
		}
		resMissing2, err := config.BackfillUserConfigTOML(resMissing.Content, config.UserConfigFilename)
		if err != nil || resMissing2.Action != "unchanged" || len(resMissing2.Changes) != 0 || resMissing2.Content != resMissing.Content {
			t.Errorf("missing git second run not idempotent: res=%+v err=%v", resMissing2, err)
		}

		// 2. Existing [stewardkit.git] table preserves delivery_mode, blocked_staged_globs, comments, and CRLF.
		existingGitUser := "# User git settings\r\n" +
			"[stewardkit]\r\nschema_version = 1\r\nprofile = \"standard\"\r\n\r\n" +
			"[stewardkit.git]\r\n" +
			"# Keep delivery preference\r\n" +
			"delivery_mode = \"direct-merge\" # personal default\r\n" +
			"blocked_staged_globs = [\".env\", \"*.key\"]\r\n\r\n" +
			"[stewardkit.specialists]\r\ntailor_missing = \"auto\"\r\nmin_match_score = 5.0\r\nttl_days = 30\r\ninstalled_stale_days = 90\r\nmodel_routing = \"recommended\"\r\ncoordinator_model_routing = \"advisory\"\r\narchitect_handoff = \"auto\"\r\n\r\n" +
			"[stewardkit.bar]\r\nsecurity_audit_mode = \"auto\"\r\nsecurity_audit_paths = []\r\nperformance_audit_mode = \"auto\"\r\nperformance_audit_paths = []\r\nverifier_audit_mode = \"auto\"\r\nverifier_audit_paths = []\r\nrelease_audit_mode = \"auto\"\r\nrelease_audit_paths = []\r\n\r\n" +
			"[stewardkit.simplify]\r\nauto_sweep = true\r\ndedup_prescreen = true\r\nmin_lines = 8\r\ntest_min_lines = 15\r\nmin_tokens = 50\r\nignore_globs = []\r\n"
		resExisting, err := config.BackfillUserConfigTOML(existingGitUser, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(existing git): %v", err)
		}
		if resExisting.Action != "updated" || len(resExisting.Changes) != 1 || resExisting.Changes[0] != `added git.push_policy = "on-delivery"` {
			t.Fatalf("existing git unexpected result: action=%q changes=%v", resExisting.Action, resExisting.Changes)
		}
		wantExistingSlice := "# Keep delivery preference\r\n" +
			"delivery_mode = \"direct-merge\" # personal default\r\n" +
			"blocked_staged_globs = [\".env\", \"*.key\"]\r\n" +
			"push_policy = \"on-delivery\"\r\n\r\n" +
			"[stewardkit.specialists]\r\n"
		if !strings.Contains(resExisting.Content, wantExistingSlice) {
			t.Errorf("existing git surgical insert did not preserve comments/keys/CRLF:\n%q", resExisting.Content)
		}
		resExisting2, err := config.BackfillUserConfigTOML(resExisting.Content, config.UserConfigFilename)
		if err != nil || resExisting2.Action != "unchanged" || resExisting2.Content != resExisting.Content {
			t.Errorf("existing git second run not idempotent: res=%+v err=%v", resExisting2, err)
		}

		// 3. Custom push_policy = "every-commit" is preserved untouched.
		customPPUser := strings.Replace(existingGitUser, "blocked_staged_globs = [\".env\", \"*.key\"]\r\n", "blocked_staged_globs = [\".env\", \"*.key\"]\r\npush_policy = \"every-commit\"\r\n", 1)
		resCustom, err := config.BackfillUserConfigTOML(customPPUser, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(custom push_policy): %v", err)
		}
		if resCustom.Action != "unchanged" || len(resCustom.Changes) != 0 || resCustom.Content != customPPUser {
			t.Errorf("custom push_policy should remain untouched: action=%q changes=%v", resCustom.Action, resCustom.Changes)
		}

		// 4. Dotted key git.delivery_mode inside [stewardkit] inserts dotted git.push_policy; inline git table fails closed.
		dottedGitUser := "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\ngit.delivery_mode = \"direct-merge\"\n\n" +
			"[stewardkit.bar]\nsecurity_audit_mode = \"auto\"\nsecurity_audit_paths = []\nperformance_audit_mode = \"auto\"\nperformance_audit_paths = []\nverifier_audit_mode = \"auto\"\nverifier_audit_paths = []\nrelease_audit_mode = \"auto\"\nrelease_audit_paths = []\n\n" +
			"[stewardkit.specialists]\ntailor_missing = \"auto\"\nmin_match_score = 5.0\nttl_days = 30\ninstalled_stale_days = 90\nmodel_routing = \"recommended\"\ncoordinator_model_routing = \"advisory\"\narchitect_handoff = \"auto\"\n\n" +
			"[stewardkit.simplify]\nauto_sweep = true\ndedup_prescreen = true\nmin_lines = 8\ntest_min_lines = 15\nmin_tokens = 50\nignore_globs = []\n"
		resDotted, err := config.BackfillUserConfigTOML(dottedGitUser, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(dotted git): %v", err)
		}
		if resDotted.Action != "updated" || !strings.Contains(resDotted.Content, "git.delivery_mode = \"direct-merge\"\ngit.push_policy = \"on-delivery\"\n") {
			t.Errorf("dotted git unexpected output:\n%s", resDotted.Content)
		}
		inlineGitUser := "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\ngit = { delivery_mode = \"direct-merge\" }\n"
		if _, err := config.BackfillUserConfigTOML(inlineGitUser, config.UserConfigFilename); err == nil || !strings.Contains(err.Error(), "inline") {
			t.Errorf("expected inline git table backfill error, got: %v", err)
		}

		// 5. Fresh DumpUserConfig(DefaultUserConfigInitOptions()) emits [stewardkit.git] push_policy = "on-delivery"
		//    and immediately returns unchanged on BackfillUserConfigTOML.
		freshUser, err := config.DumpUserConfig(config.DefaultUserConfigInitOptions())
		if err != nil {
			t.Fatalf("DumpUserConfig(defaults): %v", err)
		}
		if !strings.Contains(freshUser, "[stewardkit.git]\npush_policy = \"on-delivery\"\n") {
			t.Errorf("DumpUserConfig(defaults) missing [stewardkit.git] push_policy:\n%s", freshUser)
		}
		resFresh, err := config.BackfillUserConfigTOML(freshUser, config.UserConfigFilename)
		if err != nil || resFresh.Action != "unchanged" || len(resFresh.Changes) != 0 {
			t.Errorf("fresh DumpUserConfig should immediately pass backfill unchanged: res=%+v err=%v", resFresh, err)
		}

		// 6. BackfillProjectConfigTOML MUST NOT backfill git.push_policy into shared .stewardkit.toml
		//    (writing it into shared config would shadow personal ~/.config/stewardkit/config.toml preferences).
		projWithGit := "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n\n[stewardkit.git]\ndefault_branch = \"main\"\n"
		resProj, err := config.BackfillProjectConfigTOML(projWithGit, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(with git): %v", err)
		}
		if strings.Contains(resProj.Content, "push_policy") {
			t.Errorf("BackfillProjectConfigTOML must NOT write push_policy into shared .stewardkit.toml:\n%s", resProj.Content)
		}
	})

	t.Run("unstable_ast_harnesses_arrays_and_catalog_string_variants", func(t *testing.T) {
		// 1. Multiline harnesses array with '#' comments (including ']' in comments) preserves layout & trailing comment.
		multilineHarnesses := "# Top comment\r\n" +
			"[stewardkit]\r\n" +
			"profile = \"standard\"\r\n" +
			"harnesses = [\r\n" +
			"  # comment with ] decoy\r\n" +
			"  \"claude\", # inline ]\r\n" +
			"  \"codex\",\r\n" +
			"] # keep trailing\r\n" +
			"\r\n" +
			"[stewardkit.docs]\r\n" +
			"intent = \"docs/intent.md\"\r\n"
		gotMulti, err := config.ReplaceTOMLHarnessesWithAll(multilineHarnesses)
		if err != nil {
			t.Fatalf("ReplaceTOMLHarnessesWithAll(multiline): %v", err)
		}
		if !strings.Contains(gotMulti, "harnesses = \"all\" # keep trailing\r\n") || !strings.Contains(gotMulti, "# Top comment\r\n") {
			t.Errorf("multiline harnesses rewrite unexpected:\n%q", gotMulti)
		}

		// 2. Root-level dotted stewardkit.harnesses and quoted key.
		rootHarnesses := "stewardkit.profile = \"standard\"\nstewardkit.\"harnesses\" = [\"claude\", \"codex\"] # keep\n"
		gotRoot, err := config.ReplaceTOMLHarnessesWithAll(rootHarnesses)
		if err != nil {
			t.Fatalf("ReplaceTOMLHarnessesWithAll(root dotted): %v", err)
		}
		if !strings.Contains(gotRoot, "stewardkit.\"harnesses\" = \"all\" # keep\n") {
			t.Errorf("root dotted harnesses rewrite unexpected:\n%q", gotRoot)
		}

		// 3. Inline stewardkit table fails closed.
		if _, err := config.ReplaceTOMLHarnessesWithAll("stewardkit = { harnesses = [\"claude\"] }\n"); err == nil || !strings.Contains(err.Error(), "inline") {
			t.Errorf("expected inline table error from ReplaceTOMLHarnessesWithAll, got: %v", err)
		}

		// 4. Literal, multiline basic, and multiline literal legacy recommended_specialist_catalog strings.
		catalogVariants := []struct {
			name string
			val  string
		}{
			{"literal", "'" + config.LegacyDefaultSpecialistCatalog + "'"},
			{"multiline_basic", "\"\"\"\n" + config.LegacyDefaultSpecialistCatalog + "\"\"\""},
			{"multiline_literal", "'''\n" + config.LegacyDefaultSpecialistCatalog + "'''"},
		}
		for _, tc := range catalogVariants {
			in := "[stewardkit]\nprofile = \"standard\"\nrecommended_specialist_catalog = " + tc.val + " # keep\n"
			res, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
			if err != nil {
				t.Fatalf("BackfillProjectConfigTOML(%s): %v", tc.name, err)
			}
			if !strings.Contains(res.Content, "recommended_specialist_catalog = \"\" # keep\n") || res.Config.RecommendedSpecialistCatalog != "" {
				t.Errorf("%s catalog variant unexpected:\n%s", tc.name, res.Content)
			}
		}
	})
}

func TestSimplifyConfigValidationPrecedenceAndUserConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Profile-aware [stewardkit.simplify] defaults across light, standard, and strict.
	for _, prof := range config.ValidProfiles {
		cfg, err := config.DefaultConfigForProfile(prof)
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(%q): %v", prof, err)
		}
		wantAutoSweep := prof != "light"
		wantDedup := prof != "light"
		if cfg.Simplify.AutoSweep != wantAutoSweep ||
			cfg.Simplify.DedupPrescreen != wantDedup ||
			cfg.Simplify.MinLines != config.DefaultSimplifyMinLines ||
			cfg.Simplify.TestMinLines != config.DefaultSimplifyTestMinLines ||
			cfg.Simplify.MinTokens != config.DefaultSimplifyMinTokens ||
			cfg.Simplify.IgnoreGlobs == nil || len(cfg.Simplify.IgnoreGlobs) != 0 {
			t.Errorf("profile %q Simplify = %+v, want auto_sweep=%v dedup=%v defaults", prof, cfg.Simplify, wantAutoSweep, wantDedup)
		}

		dict := cfg.ToDict()
		if dict.Simplify.AutoSweep != wantAutoSweep || dict.Simplify.DedupPrescreen != wantDedup || dict.Simplify.IgnoreGlobs == nil {
			t.Errorf("profile %q ToDict().Simplify = %+v", prof, dict.Simplify)
		}
		flatKeys := make(map[string]bool)
		for _, kv := range dict.FlatItems() {
			flatKeys[kv.Key] = true
		}
		for _, wantKey := range []string{
			"simplify.auto_sweep",
			"simplify.dedup_prescreen",
			"simplify.min_lines",
			"simplify.test_min_lines",
			"simplify.min_tokens",
			"simplify.ignore_globs",
		} {
			if !flatKeys[wantKey] {
				t.Errorf("profile %q FlatItems() missing %q", prof, wantKey)
			}
		}

		dumped, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(%q): %v", prof, err)
		}
		wantSimpTop := fmt.Sprintf("[stewardkit.simplify]\nauto_sweep = %t\ndedup_prescreen = %t\n", wantAutoSweep, wantDedup)
		specIdx := strings.Index(dumped, "[stewardkit.specialists]\n")
		simpIdx := strings.Index(dumped, wantSimpTop)
		if specIdx < 0 || simpIdx <= specIdx ||
			!strings.Contains(dumped, "min_lines = 8\n") ||
			!strings.Contains(dumped, "test_min_lines = 15\n") ||
			!strings.Contains(dumped, "min_tokens = 50\n") ||
			!strings.Contains(dumped, "ignore_globs = []\n") {
			t.Errorf("DumpConfig(%q) missing or misordered [stewardkit.simplify]:\n%s", prof, dumped)
		}
	}

	// DefaultSimplifyConfig falls back to "standard" for unknown profile names.
	t.Run("default_simplify_unknown_profile_fallback", func(t *testing.T) {
		def := config.DefaultSimplifyConfig("unknown-profile")
		std := config.DefaultSimplifyConfig("standard")
		if def.AutoSweep != std.AutoSweep || def.DedupPrescreen != std.DedupPrescreen || !def.AutoSweep || !def.DedupPrescreen {
			t.Errorf("DefaultSimplifyConfig(unknown) = %+v, want standard %+v", def, std)
		}
	})

	// 2. Profile inheritance: light omits [stewardkit.simplify] -> false (source=profile);
	//    light explicitly sets auto_sweep/dedup_prescreen = true -> true (source=shared);
	//    strict explicitly sets auto_sweep = false -> false (source=shared).
	lightOmitRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(lightOmitRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resLightOmit, err := config.ResolveWithSources(ctx, lightOmitRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(light omit): %v", err)
	}
	if resLightOmit.Config.Simplify.AutoSweep || resLightOmit.Sources["simplify.auto_sweep"] != "profile" ||
		resLightOmit.Config.Simplify.DedupPrescreen || resLightOmit.Sources["simplify.dedup_prescreen"] != "profile" {
		t.Errorf("light omitted simplify: auto_sweep=%v(%q) dedup=%v(%q), want false(profile)",
			resLightOmit.Config.Simplify.AutoSweep, resLightOmit.Sources["simplify.auto_sweep"],
			resLightOmit.Config.Simplify.DedupPrescreen, resLightOmit.Sources["simplify.dedup_prescreen"])
	}

	lightExplicitRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(lightExplicitRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n\n[stewardkit.simplify]\nauto_sweep = true\ndedup_prescreen = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resLightExplicit, err := config.ResolveWithSources(ctx, lightExplicitRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("ResolveWithSources(light explicit): %v", err)
	}
	if !resLightExplicit.Config.Simplify.AutoSweep || resLightExplicit.Sources["simplify.auto_sweep"] != "shared" ||
		!resLightExplicit.Config.Simplify.DedupPrescreen || resLightExplicit.Sources["simplify.dedup_prescreen"] != "shared" {
		t.Errorf("light explicit simplify: auto_sweep=%v(%q) dedup=%v(%q), want true(shared)",
			resLightExplicit.Config.Simplify.AutoSweep, resLightExplicit.Sources["simplify.auto_sweep"],
			resLightExplicit.Config.Simplify.DedupPrescreen, resLightExplicit.Sources["simplify.dedup_prescreen"])
	}

	t.Run("strict_explicit_auto_sweep_false", func(t *testing.T) {
		strictExplicitRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(strictExplicitRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n\n[stewardkit.simplify]\nauto_sweep = false\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resStrict, err := config.ResolveWithSources(ctx, strictExplicitRepo, config.LoadOptions{DisableLocal: true, DisableUser: true})
		if err != nil {
			t.Fatalf("ResolveWithSources(strict explicit auto_sweep=false): %v", err)
		}
		if resStrict.Config.Simplify.AutoSweep || resStrict.Sources["simplify.auto_sweep"] != "shared" {
			t.Errorf("strict explicit auto_sweep: val=%v src=%q, want false/shared",
				resStrict.Config.Simplify.AutoSweep, resStrict.Sources["simplify.auto_sweep"])
		}
		if !resStrict.Config.Simplify.DedupPrescreen || resStrict.Sources["simplify.dedup_prescreen"] != "profile" {
			t.Errorf("strict omitted dedup_prescreen: val=%v src=%q, want true/profile",
				resStrict.Config.Simplify.DedupPrescreen, resStrict.Sources["simplify.dedup_prescreen"])
		}
	})

	// 3. Valid boundary overrides (min/max bounds and ignore_globs trimming/dedup).
	for _, tc := range []struct {
		name         string
		minLines     int
		testMinLines int
		minTokens    int
	}{
		{"lower_bounds", config.MinSimplifyLines, config.MinSimplifyLines, config.MinSimplifyTokens},
		{"upper_bounds", config.MaxSimplifyLines, config.MaxSimplifyLines, config.MaxSimplifyTokens},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			body := fmt.Sprintf(`[stewardkit]
profile = "standard"

[stewardkit.simplify]
auto_sweep = false
dedup_prescreen = false
min_lines = %d
test_min_lines = %d
min_tokens = %d
ignore_globs = ["  *.pb.go  ", "vendor/**", "*.pb.go"]
`, tc.minLines, tc.testMinLines, tc.minTokens)
			if err := os.WriteFile(filepath.Join(d, config.ConfigFilename), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := config.ResolveWithSources(ctx, d, config.LoadOptions{DisableLocal: true, DisableUser: true})
			if err != nil {
				t.Fatalf("ResolveWithSources(%s): %v", tc.name, err)
			}
			got := res.Config.Simplify
			if got.AutoSweep ||
				got.DedupPrescreen ||
				got.MinLines != tc.minLines ||
				got.TestMinLines != tc.testMinLines ||
				got.MinTokens != tc.minTokens ||
				!slices.Equal(got.IgnoreGlobs, []string{"*.pb.go", "vendor/**"}) {
				t.Errorf("%s: got Simplify=%+v", tc.name, got)
			}
			for _, k := range []string{
				"simplify.auto_sweep",
				"simplify.dedup_prescreen",
				"simplify.min_lines",
				"simplify.test_min_lines",
				"simplify.min_tokens",
				"simplify.ignore_globs",
			} {
				if res.Sources[k] != "shared" {
					t.Errorf("%s: Sources[%q] = %q, want shared", tc.name, k, res.Sources[k])
				}
			}
		})
	}

	// 4. Invalid Project Mode [stewardkit.simplify] values all fail closed with *ConfigError.
	badCases := []struct {
		name string
		toml string
	}{
		{"unknown key", "[stewardkit]\n[stewardkit.simplify]\nunknown = true\n"},
		{"non-table", "[stewardkit]\nsimplify = true\n"},
		{"auto_sweep string", "[stewardkit]\n[stewardkit.simplify]\nauto_sweep = \"true\"\n"},
		{"auto_sweep int", "[stewardkit]\n[stewardkit.simplify]\nauto_sweep = 1\n"},
		{"dedup_prescreen string", "[stewardkit]\n[stewardkit.simplify]\ndedup_prescreen = \"true\"\n"},
		{"dedup_prescreen int", "[stewardkit]\n[stewardkit.simplify]\ndedup_prescreen = 1\n"},
		{"min_lines below min", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = 2\n"},
		{"min_lines zero", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = 0\n"},
		{"min_lines negative", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = -1\n"},
		{"min_lines above max", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = 201\n"},
		{"min_lines float", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = 8.5\n"},
		{"min_lines string", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = \"8\"\n"},
		{"min_lines bool", "[stewardkit]\n[stewardkit.simplify]\nmin_lines = true\n"},
		{"test_min_lines below min", "[stewardkit]\n[stewardkit.simplify]\ntest_min_lines = 2\n"},
		{"test_min_lines above max", "[stewardkit]\n[stewardkit.simplify]\ntest_min_lines = 201\n"},
		{"test_min_lines float", "[stewardkit]\n[stewardkit.simplify]\ntest_min_lines = 15.5\n"},
		{"test_min_lines string", "[stewardkit]\n[stewardkit.simplify]\ntest_min_lines = \"15\"\n"},
		{"min_tokens below min", "[stewardkit]\n[stewardkit.simplify]\nmin_tokens = 9\n"},
		{"min_tokens zero", "[stewardkit]\n[stewardkit.simplify]\nmin_tokens = 0\n"},
		{"min_tokens above max", "[stewardkit]\n[stewardkit.simplify]\nmin_tokens = 2001\n"},
		{"min_tokens float", "[stewardkit]\n[stewardkit.simplify]\nmin_tokens = 50.5\n"},
		{"min_tokens string", "[stewardkit]\n[stewardkit.simplify]\nmin_tokens = \"50\"\n"},
		{"ignore_globs non-list", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = \"*.pb.go\"\n"},
		{"ignore_globs non-string elem", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [42]\n"},
		{"ignore_globs empty elem", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"\"]\n"},
		{"ignore_globs whitespace elem", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"   \"]\n"},
		{"ignore_globs NUL", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\u0000.go\"]\n"},
		{"ignore_globs LF", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\n.go\"]\n"},
		{"ignore_globs CR", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\r.go\"]\n"},
		{"ignore_globs TAB", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\t.go\"]\n"},
		{"ignore_globs ESC", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\u001b.go\"]\n"},
		{"ignore_globs DEL", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"gen\\u007f.go\"]\n"},
		{"ignore_globs posix abs", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"/etc/*\"]\n"},
		{"ignore_globs windows drive abs", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = ['C:\\gen\\*']\n"},
		{"ignore_globs windows drive rel", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"C:gen/*\"]\n"},
		{"ignore_globs unc", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = ['\\\\server\\share\\*']\n"},
		{"ignore_globs dotdot", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"../outside/*\"]\n"},
		{"ignore_globs nested dotdot", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = [\"a/../b/*\"]\n"},
		{"ignore_globs backslash dotdot", "[stewardkit]\n[stewardkit.simplify]\nignore_globs = ['a\\..\\b\\*']\n"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.WriteFile(filepath.Join(d, config.ConfigFilename), []byte(tc.toml), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, d, config.LoadOptions{DisableLocal: true, DisableUser: true})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("%s: expected *ConfigError, got %T: %v", tc.name, err, err)
			}
		})
	}

	// 5. .stewardkit.local.toml MUST lock out [stewardkit.simplify] (including auto_sweep).
	t.Run("local_config_locks_out_simplify_auto_sweep", func(t *testing.T) {
		for _, localBody := range []string{
			"[stewardkit.simplify]\ndedup_prescreen = false\n",
			"[stewardkit.simplify]\nauto_sweep = false\n",
		} {
			localLockRepo := t.TempDir()
			if err := os.WriteFile(filepath.Join(localLockRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(localLockRepo, config.LocalConfigFilename), []byte(localBody), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(ctx, localLockRepo, config.LoadOptions{DisableUser: true})
			var lockErr *config.ConfigError
			if !errors.As(err, &lockErr) || !strings.Contains(err.Error(), "locked to shared") {
				t.Fatalf("expected [stewardkit.simplify] in local config (%q) to be locked out with *ConfigError, got: %v", localBody, err)
			}
		}
	})

	// 6. User config: profile-aware DumpUserConfig, Global Mode inheritance, Project Mode isolation, and ModeExcluded.
	lightUCOpts := config.DefaultUserConfigInitOptions()
	lightUCOpts.Profile = "light"
	lightUCTOML, err := config.DumpUserConfig(lightUCOpts)
	if err != nil {
		t.Fatalf("DumpUserConfig(light): %v", err)
	}
	if !strings.Contains(lightUCTOML, "[stewardkit.simplify]\nauto_sweep = false\ndedup_prescreen = false\nmin_lines = 8\ntest_min_lines = 15\nmin_tokens = 50\nignore_globs = []\n") {
		t.Errorf("DumpUserConfig(light) unexpected simplify section:\n%s", lightUCTOML)
	}

	userHome := t.TempDir()
	exclRepo := t.TempDir()
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: userHome})
	if err != nil {
		t.Fatal(err)
	}
	autoSweepOff := false
	dedupOff := false
	minL := 12
	testMinL := 25
	minT := 80
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.SimplifyAutoSweep = &autoSweepOff
	ucOpts.SimplifyDedupPrescreen = &dedupOff
	ucOpts.SimplifyMinLines = &minL
	ucOpts.SimplifyTestMinLines = &testMinL
	ucOpts.SimplifyMinTokens = &minT
	ucOpts.SimplifyIgnoreGlobs = []string{"*.pb.go", "generated/**"}
	ucOpts.HasSimplifyIgnoreGlobs = true
	ucOpts.ExcludePaths = []string{exclRepo}
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}

	// Verify UserConfig.ToMap() and FlatItems() expose simplify keys.
	ucLoaded, err := config.LoadUserConfig(config.ResolveOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("LoadUserConfig: %v", err)
	}
	ucMap := ucLoaded.ToMap()
	if _, ok := ucMap["simplify"].(map[string]any); !ok {
		t.Errorf("UserConfig.ToMap() missing simplify map: %+v", ucMap)
	}
	ucFlat := make(map[string]bool)
	for _, kv := range ucLoaded.FlatItems() {
		ucFlat[kv.Key] = true
	}
	if !ucFlat["simplify.auto_sweep"] || !ucFlat["simplify.dedup_prescreen"] || !ucFlat["simplify.min_lines"] || !ucFlat["simplify.ignore_globs"] {
		t.Errorf("UserConfig.FlatItems() missing simplify keys: %+v", ucFlat)
	}

	// Global Mode inherits all 6 user [stewardkit.simplify] keys.
	globalRepo := t.TempDir()
	gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("ResolveWithSources(global): %v", err)
	}
	if gRes.Config.Mode != config.ModeGlobal ||
		gRes.Config.Simplify.AutoSweep ||
		gRes.Config.Simplify.DedupPrescreen ||
		gRes.Config.Simplify.MinLines != 12 ||
		gRes.Config.Simplify.TestMinLines != 25 ||
		gRes.Config.Simplify.MinTokens != 80 ||
		!slices.Equal(gRes.Config.Simplify.IgnoreGlobs, []string{"*.pb.go", "generated/**"}) {
		t.Errorf("Global Mode Simplify mismatch: %+v", gRes.Config.Simplify)
	}
	for _, k := range []string{
		"simplify.auto_sweep",
		"simplify.dedup_prescreen",
		"simplify.min_lines",
		"simplify.test_min_lines",
		"simplify.min_tokens",
		"simplify.ignore_globs",
	} {
		if gRes.Sources[k] != "user" {
			t.Errorf("Global Mode Sources[%q] = %q, want user", k, gRes.Sources[k])
		}
		if !slices.Contains(gRes.Config.UserOverrides, k) {
			t.Errorf("Global Mode UserOverrides missing %q: %v", k, gRes.Config.UserOverrides)
		}
	}

	// Project Mode (with [stewardkit.simplify] omitted) MUST ignore user config's [stewardkit.simplify]!
	projRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(projRepo, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pRes, err := config.ResolveWithSources(ctx, projRepo, config.LoadOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("ResolveWithSources(project): %v", err)
	}
	wantStrictSimp := config.DefaultSimplifyConfig("strict")
	if pRes.Config.Simplify.AutoSweep != wantStrictSimp.AutoSweep ||
		pRes.Config.Simplify.DedupPrescreen != wantStrictSimp.DedupPrescreen ||
		pRes.Config.Simplify.MinLines != wantStrictSimp.MinLines ||
		pRes.Config.Simplify.TestMinLines != wantStrictSimp.TestMinLines ||
		pRes.Config.Simplify.MinTokens != wantStrictSimp.MinTokens ||
		len(pRes.Config.Simplify.IgnoreGlobs) != 0 {
		t.Errorf("user config leaked into Project Mode Simplify: got %+v, want %+v", pRes.Config.Simplify, wantStrictSimp)
	}
	if pRes.Sources["simplify.auto_sweep"] != "profile" ||
		pRes.Sources["simplify.dedup_prescreen"] != "profile" ||
		pRes.Sources["simplify.min_lines"] != "default" ||
		pRes.Sources["simplify.test_min_lines"] != "default" ||
		pRes.Sources["simplify.min_tokens"] != "default" ||
		pRes.Sources["simplify.ignore_globs"] != "default" {
		t.Errorf("Project Mode Simplify sources leaked user: %+v", pRes.Sources)
	}

	// Excluded Mode resolves cleanly without loading local overrides.
	exclRes, err := config.ResolveWithSources(ctx, exclRepo, config.LoadOptions{HomeDir: userHome})
	if err != nil {
		t.Fatalf("ResolveWithSources(excluded): %v", err)
	}
	if exclRes.Config.Mode != config.ModeExcluded {
		t.Errorf("excluded Mode = %q, want %q", exclRes.Config.Mode, config.ModeExcluded)
	}

	// Invalid user config [stewardkit.simplify] fails closed with *ConfigError.
	for _, badBody := range []string{
		"[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.simplify]\nmin_lines = 1\n",
		"[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.simplify]\nauto_sweep = \"yes\"\n",
	} {
		badUserHome := t.TempDir()
		badUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: badUserHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(badUCPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badUCPath, []byte(badBody), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: badUserHome})
		var badUCErr *config.ConfigError
		if !errors.As(err, &badUCErr) {
			t.Errorf("invalid user [stewardkit.simplify] (%q) expected *ConfigError, got: %v", badBody, err)
		}
	}
}

func TestBackfillSimplifyProjectAndUserConfigTOML(t *testing.T) {
	t.Parallel()

	// 1. Profile-aware backfill across light, standard, strict, and omitted profile (both project & user).
	profileCases := []struct {
		name      string
		profileLn string
		wantDedup bool
	}{
		{"light", "profile = \"light\"\n", false},
		{"standard", "profile = \"standard\"\n", true},
		{"strict", "profile = \"strict\"\n", true},
		{"omitted_defaults_standard", "", true},
	}
	for _, tc := range profileCases {
		t.Run("project_"+tc.name, func(t *testing.T) {
			in := "[stewardkit]\nschema_version = 1\n" + tc.profileLn +
				"\n[stewardkit.bar]\nsecurity_audit_mode = \"auto\"\nsecurity_audit_paths = []\nperformance_audit_mode = \"auto\"\nperformance_audit_paths = []\nverifier_audit_mode = \"auto\"\nverifier_audit_paths = []\nrelease_audit_mode = \"auto\"\nrelease_audit_paths = []\n" +
				"\n[stewardkit.specialists]\ntailor_missing = \"auto\"\nstorage = \"cache\"\nrepo_dir = \".stewardkit/specialists\"\nmin_match_score = 5.0\nttl_days = 30\ninstalled_stale_days = 90\narchitect_handoff = \"auto\"\n"
			res, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
			if err != nil {
				t.Fatalf("BackfillProjectConfigTOML(%s): %v", tc.name, err)
			}
			if res.Action != "updated" || len(res.Changes) != 1 || res.Changes[0] != "added [stewardkit.simplify] section with defaults" {
				t.Fatalf("unexpected changes for %s: action=%q changes=%v", tc.name, res.Action, res.Changes)
			}
			wantLines := fmt.Sprintf("auto_sweep = %t\ndedup_prescreen = %t\n", tc.wantDedup, tc.wantDedup)
			if !strings.Contains(res.Content, "[stewardkit.simplify]\n"+wantLines+"min_lines = 8\ntest_min_lines = 15\nmin_tokens = 50\nignore_globs = []\n") {
				t.Errorf("%s: unexpected content:\n%s", tc.name, res.Content)
			}
			if res.Config == nil || res.Config.Simplify.AutoSweep != tc.wantDedup || res.Config.Simplify.DedupPrescreen != tc.wantDedup {
				t.Errorf("%s: validated Simplify=(auto_sweep=%v, dedup=%v), want %v", tc.name, res.Config.Simplify.AutoSweep, res.Config.Simplify.DedupPrescreen, tc.wantDedup)
			}
			// Idempotent second run
			res2, err := config.BackfillProjectConfigTOML(res.Content, config.ConfigFilename)
			if err != nil || res2.Action != "unchanged" || len(res2.Changes) != 0 || res2.Content != res.Content {
				t.Errorf("%s: second run not idempotent: res=%+v err=%v", tc.name, res2, err)
			}
		})

		t.Run("user_"+tc.name, func(t *testing.T) {
			in := "[stewardkit]\nschema_version = 1\n" + tc.profileLn +
				"\n[stewardkit.git]\npush_policy = \"on-delivery\"\n" +
				"\n[stewardkit.bar]\nsecurity_audit_mode = \"auto\"\nsecurity_audit_paths = []\nperformance_audit_mode = \"auto\"\nperformance_audit_paths = []\nverifier_audit_mode = \"auto\"\nverifier_audit_paths = []\nrelease_audit_mode = \"auto\"\nrelease_audit_paths = []\n" +
				"\n[stewardkit.specialists]\ntailor_missing = \"auto\"\nmin_match_score = 5.0\nttl_days = 30\ninstalled_stale_days = 90\nmodel_routing = \"recommended\"\ncoordinator_model_routing = \"advisory\"\narchitect_handoff = \"auto\"\n"
			res, err := config.BackfillUserConfigTOML(in, config.UserConfigFilename)
			if err != nil {
				t.Fatalf("BackfillUserConfigTOML(%s): %v", tc.name, err)
			}
			if res.Action != "updated" || len(res.Changes) != 1 {
				t.Fatalf("unexpected user changes for %s: action=%q changes=%v", tc.name, res.Action, res.Changes)
			}
			wantLines := fmt.Sprintf("auto_sweep = %t\ndedup_prescreen = %t\n", tc.wantDedup, tc.wantDedup)
			if !strings.Contains(res.Content, "[stewardkit.simplify]\n"+wantLines+"min_lines = 8\ntest_min_lines = 15\nmin_tokens = 50\nignore_globs = []\n") {
				t.Errorf("%s: unexpected user content:\n%s", tc.name, res.Content)
			}
			res2, err := config.BackfillUserConfigTOML(res.Content, config.UserConfigFilename)
			if err != nil || res2.Action != "unchanged" || len(res2.Changes) != 0 || res2.Content != res.Content {
				t.Errorf("%s: user second run not idempotent: res=%+v err=%v", tc.name, res2, err)
			}
		})
	}

	// 2. Partial [stewardkit.simplify] table with comments, CRLF, and multiline string decoy.
	t.Run("partial_table_crlf_comments_and_decoy", func(t *testing.T) {
		in := "# Top comment\r\n" +
			"[stewardkit]\r\n" +
			"profile = \"light\"\r\n" +
			"copilot_apply_to = \"\"\"\r\n" +
			"[stewardkit.simplify]\r\n" +
			"min_lines = 99\r\n" +
			"\"\"\"\r\n" +
			"\r\n" +
			"[stewardkit.bar]\r\n" +
			"security_audit_mode = \"auto\"\r\n" +
			"security_audit_paths = []\r\n" +
			"performance_audit_mode = \"auto\"\r\n" +
			"performance_audit_paths = []\r\n" +
			"verifier_audit_mode = \"off\"\r\n" +
			"verifier_audit_paths = []\r\n" +
			"release_audit_mode = \"off\"\r\n" +
			"release_audit_paths = []\r\n" +
			"\r\n" +
			"[stewardkit.simplify]\r\n" +
			"# Keep custom thresholds\r\n" +
			"min_lines = 12 # custom\r\n" +
			"ignore_globs = [\"vendor/**\"]\r\n" +
			"\r\n" +
			"[stewardkit.specialists]\r\n" +
			"tailor_missing = \"auto\"\r\n" +
			"storage = \"cache\"\r\n" +
			"repo_dir = \".stewardkit/specialists\"\r\n" +
			"min_match_score = 5.0\r\n" +
			"ttl_days = 30\r\n" +
			"installed_stale_days = 90\r\n" +
			"architect_handoff = \"off\"\r\n"

		res, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(partial simplify): %v", err)
		}
		if res.Action != "updated" || len(res.Changes) != 4 {
			t.Fatalf("unexpected partial changes: action=%q changes=%v", res.Action, res.Changes)
		}
		if !strings.Contains(res.Content, "min_lines = 12 # custom\r\nignore_globs = [\"vendor/**\"]\r\nauto_sweep = false\r\ndedup_prescreen = false\r\ntest_min_lines = 15\r\nmin_tokens = 50\r\n\r\n[stewardkit.specialists]\r\n") {
			t.Errorf("partial simplify insertion did not preserve CRLF/comments/layout:\n%q", res.Content)
		}
		if res.Config.Simplify.MinLines != 12 || res.Config.Simplify.AutoSweep || res.Config.Simplify.DedupPrescreen || !slices.Equal(res.Config.Simplify.IgnoreGlobs, []string{"vendor/**"}) {
			t.Errorf("partial simplify validated config mismatch: %+v", res.Config.Simplify)
		}
	})

	// 2b. Surgical backfill of ONLY missing auto_sweep into an existing v1.2 [stewardkit.simplify]
	//     table for BOTH project .stewardkit.toml and user config.toml across light/standard/strict.
	t.Run("surgical_auto_sweep_into_existing_simplify_table", func(t *testing.T) {
		assertSurgicalAutoSweep := func(
			t *testing.T,
			label string,
			in string,
			wantAutoSweep bool,
			wantSubstrings []string,
			backfill func(string, string) (*config.BackfillResult, error),
			filename string,
		) *config.BackfillResult {
			t.Helper()
			res, err := backfill(in, filename)
			if err != nil {
				t.Fatalf("%s backfill failed: %v", label, err)
			}
			wantChange := fmt.Sprintf("added simplify.auto_sweep = %t", wantAutoSweep)
			if res.Action != "updated" || !slices.Equal(res.Changes, []string{wantChange}) {
				t.Fatalf("%s: action=%q changes=%v, want [%q]", label, res.Action, res.Changes, wantChange)
			}
			for _, sub := range wantSubstrings {
				if !strings.Contains(res.Content, sub) {
					t.Errorf("%s surgical insert did not preserve comments/values/EOL (missing %q):\n%q", label, sub, res.Content)
				}
			}
			res2, err := backfill(res.Content, filename)
			if err != nil || res2.Action != "unchanged" || len(res2.Changes) != 0 || res2.Content != res.Content {
				t.Errorf("%s second run not idempotent: res=%+v err=%v", label, res2, err)
			}
			return res
		}

		for _, tc := range []struct {
			profile       string
			wantAutoSweep bool
			eol           string
		}{
			{"light", false, "\n"},
			{"standard", true, "\r\n"},
			{"strict", true, "\n"},
		} {
			t.Run("project_"+tc.profile, func(t *testing.T) {
				eol := tc.eol
				in := strings.Join([]string{
					"# Existing project config",
					"[stewardkit]",
					"schema_version = 1",
					`profile = "` + tc.profile + `"`,
					"",
					"[stewardkit.bar]",
					`security_audit_mode = "auto"`,
					`security_audit_paths = []`,
					`performance_audit_mode = "auto"`,
					`performance_audit_paths = []`,
					`verifier_audit_mode = "auto"`,
					`verifier_audit_paths = []`,
					`release_audit_mode = "auto"`,
					`release_audit_paths = []`,
					"",
					"[stewardkit.specialists]",
					`tailor_missing = "auto"`,
					`storage = "cache"`,
					`repo_dir = ".stewardkit/specialists"`,
					"min_match_score = 5.0",
					"ttl_days = 30",
					"installed_stale_days = 90",
					`architect_handoff = "auto"`,
					"",
					"[stewardkit.simplify]",
					"# Existing simplify comment",
					"dedup_prescreen = true",
					"min_lines = 10 # custom threshold",
					"test_min_lines = 20",
					"min_tokens = 60",
					`ignore_globs = ["*.pb.go"]`,
				}, eol) + eol

				wantTail := `ignore_globs = ["*.pb.go"]` + eol + fmt.Sprintf("auto_sweep = %t", tc.wantAutoSweep) + eol
				res := assertSurgicalAutoSweep(
					t,
					"project "+tc.profile,
					in,
					tc.wantAutoSweep,
					[]string{
						"# Existing simplify comment" + eol,
						"min_lines = 10 # custom threshold" + eol,
						wantTail,
					},
					config.BackfillProjectConfigTOML,
					config.ConfigFilename,
				)
				if res.Config == nil ||
					res.Config.Simplify.AutoSweep != tc.wantAutoSweep ||
					!res.Config.Simplify.DedupPrescreen ||
					res.Config.Simplify.MinLines != 10 ||
					res.Config.Simplify.TestMinLines != 20 ||
					res.Config.Simplify.MinTokens != 60 {
					t.Errorf("project %s validated Simplify mismatch: %+v", tc.profile, res.Config.Simplify)
				}
			})

			t.Run("user_"+tc.profile, func(t *testing.T) {
				eol := tc.eol
				in := strings.Join([]string{
					"# Existing user config",
					"[stewardkit]",
					"schema_version = 1",
					`profile = "` + tc.profile + `"`,
					"",
					"[stewardkit.git]",
					`push_policy = "on-delivery"`,
					"",
					"[stewardkit.bar]",
					`security_audit_mode = "auto"`,
					`security_audit_paths = []`,
					`performance_audit_mode = "auto"`,
					`performance_audit_paths = []`,
					`verifier_audit_mode = "auto"`,
					`verifier_audit_paths = []`,
					`release_audit_mode = "auto"`,
					`release_audit_paths = []`,
					"",
					"[stewardkit.specialists]",
					`tailor_missing = "auto"`,
					"min_match_score = 5.0",
					"ttl_days = 30",
					"installed_stale_days = 90",
					`model_routing = "recommended"`,
					`coordinator_model_routing = "advisory"`,
					`architect_handoff = "auto"`,
					"",
					"[stewardkit.simplify]",
					"# Existing user simplify comment",
					"dedup_prescreen = false",
					"min_lines = 11",
					"test_min_lines = 18",
					"min_tokens = 55",
					`ignore_globs = ["vendor/**"]`,
				}, eol) + eol

				wantTail := `ignore_globs = ["vendor/**"]` + eol + fmt.Sprintf("auto_sweep = %t", tc.wantAutoSweep) + eol
				assertSurgicalAutoSweep(
					t,
					"user "+tc.profile,
					in,
					tc.wantAutoSweep,
					[]string{
						"# Existing user simplify comment" + eol,
						"dedup_prescreen = false" + eol,
						wantTail,
					},
					config.BackfillUserConfigTOML,
					config.UserConfigFilename,
				)
			})
		}
	})

	// 3. Dotted keys in [stewardkit] and at root.
	t.Run("dotted_keys_in_wk_and_root", func(t *testing.T) {
		inWK := "[stewardkit]\nprofile = \"light\"\nsimplify.min_lines = 10\n"
		resWK, err := config.BackfillProjectConfigTOML(inWK, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(dotted in wk): %v", err)
		}
		if !strings.Contains(resWK.Content, "simplify.min_lines = 10\nsimplify.auto_sweep = false\nsimplify.dedup_prescreen = false\nsimplify.test_min_lines = 15\nsimplify.min_tokens = 50\nsimplify.ignore_globs = []\n") {
			t.Errorf("unexpected dotted-in-wk output:\n%s", resWK.Content)
		}

		inRoot := "stewardkit.profile = \"standard\"\nstewardkit.simplify.min_lines = 11\n"
		resRoot, err := config.BackfillProjectConfigTOML(inRoot, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(root dotted): %v", err)
		}
		if !strings.Contains(resRoot.Content, "stewardkit.simplify.min_lines = 11\nstewardkit.simplify.auto_sweep = true\nstewardkit.simplify.dedup_prescreen = true\n") ||
			resRoot.Config.Simplify.MinLines != 11 {
			t.Errorf("unexpected root dotted output:\n%s", resRoot.Content)
		}
	})

	// 4. Inline [stewardkit].simplify table fails closed with actionable *ConfigError.
	t.Run("inline_table_fails_closed", func(t *testing.T) {
		in := "[stewardkit]\nprofile = \"standard\"\nsimplify = { min_lines = 10 }\n"
		_, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
		var cfgErr *config.ConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "inline") || !strings.Contains(err.Error(), "simplify") {
			t.Errorf("expected inline simplify *ConfigError, got: %v", err)
		}
	})

	// 5. Reversed ordering: [stewardkit.simplify] before [stewardkit.specialists] before [stewardkit] legacy catalog.
	t.Run("simplify_before_specialists_before_catalog", func(t *testing.T) {
		in := "[stewardkit.simplify]\nmin_lines = 9\n\n[stewardkit.specialists]\ntailor_missing = \"prompt\"\n\n[stewardkit]\nprofile = \"strict\"\nrecommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n"
		res, err := config.BackfillProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("reversed order backfill failed: %v", err)
		}
		if res.Action != "updated" ||
			res.Config.RecommendedSpecialistCatalog != "" ||
			res.Config.Specialists.TailorMissing != "prompt" ||
			res.Config.Specialists.TTLDays != 30 ||
			res.Config.Simplify.MinLines != 9 ||
			!res.Config.Simplify.AutoSweep ||
			!res.Config.Simplify.DedupPrescreen ||
			res.Config.Simplify.MinTokens != 50 {
			t.Errorf("unexpected reversed order result: cfg=%+v\n%s", res.Config, res.Content)
		}
		res2, err := config.BackfillProjectConfigTOML(res.Content, config.ConfigFilename)
		if err != nil || res2.Action != "unchanged" {
			t.Errorf("reversed order second run not idempotent: res=%+v err=%v", res2, err)
		}
	})
}

func TestBarAuditModeAndPathsConfigValidationPrecedenceAndBackfill(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writeTestFile := func(t *testing.T, p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	t.Run("defaults_and_harmonization", func(t *testing.T) {
		t.Parallel()
		for _, prof := range config.ValidProfiles {
			cfg, err := config.DefaultConfigForProfile(prof)
			if err != nil {
				t.Fatalf("DefaultConfigForProfile(%q): %v", prof, err)
			}
			if cfg.Bar.SecurityAuditMode != config.DefaultAuditMode ||
				cfg.Bar.PerformanceAuditMode != config.DefaultAuditMode ||
				cfg.Bar.SecurityAuditPaths == nil || len(cfg.Bar.SecurityAuditPaths) != 0 ||
				cfg.Bar.PerformanceAuditPaths == nil || len(cfg.Bar.PerformanceAuditPaths) != 0 {
				t.Errorf("profile %q unexpected bar audit defaults: %+v", prof, cfg.Bar)
			}
			if cfg.Bar.EffectiveSecurityAuditMode() != "auto" || !cfg.Bar.EffectiveSecurityAuditEnabled() {
				t.Errorf("profile %q expected effective security mode auto", prof)
			}
			if cfg.Bar.EffectivePerformanceAuditMode() != "auto" || !cfg.Bar.EffectivePerformanceAuditEnabled() {
				t.Errorf("profile %q expected effective performance mode auto", prof)
			}
		}

		// Legacy bool = false harmonizes omitted/auto mode to "off".
		b := config.DefaultBarConfig()
		b.SecurityAudit = false
		b.PerformanceAudit = false
		if b.EffectiveSecurityAuditMode() != "off" || b.EffectiveSecurityAuditEnabled() {
			t.Errorf("legacy security_audit=false did not harmonize to off")
		}
		if b.EffectivePerformanceAuditMode() != "off" || b.EffectivePerformanceAuditEnabled() {
			t.Errorf("legacy performance_audit=false did not harmonize to off")
		}

		// Explicit mode = "off" overrides default bool = true.
		b2 := config.DefaultBarConfig()
		b2.SecurityAuditMode = "off"
		b2.PerformanceAuditMode = "always"
		if b2.EffectiveSecurityAuditMode() != "off" || b2.EffectiveSecurityAuditEnabled() {
			t.Errorf("security_audit_mode=off should disable security audit")
		}
		if b2.EffectivePerformanceAuditMode() != "always" || !b2.EffectivePerformanceAuditEnabled() {
			t.Errorf("performance_audit_mode=always should enable performance audit")
		}

		// Validate() and DumpConfig harmonize bool=false + mode=""/"auto" to mode="off"
		// so serialized configs never contain contradictory false + "auto".
		b3 := config.DefaultBarConfig()
		b3.SecurityAudit = false
		b3.SecurityAuditMode = ""
		b3.PerformanceAudit = false
		b3.PerformanceAuditMode = "auto"
		if err := b3.Validate(); err != nil {
			t.Fatalf("BarConfig.Validate(false+auto): %v", err)
		}
		if b3.SecurityAuditMode != "off" || b3.PerformanceAuditMode != "off" {
			t.Errorf("Validate() failed to harmonize audit modes to off: %+v", b3)
		}

		cfgDump, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfgDump.Bar.SecurityAudit = false
		cfgDump.Bar.SecurityAuditMode = "auto"
		cfgDump.Bar.PerformanceAudit = false
		cfgDump.Bar.PerformanceAuditMode = ""
		dumped, err := config.DumpConfig(cfgDump, false)
		if err != nil {
			t.Fatalf("DumpConfig(false+auto): %v", err)
		}
		if !strings.Contains(dumped, `security_audit = false`) || !strings.Contains(dumped, `security_audit_mode = "off"`) || strings.Contains(dumped, `security_audit_mode = "auto"`) {
			t.Errorf("DumpConfig emitted contradictory security_audit_mode:\n%s", dumped)
		}
		if !strings.Contains(dumped, `performance_audit = false`) || !strings.Contains(dumped, `performance_audit_mode = "off"`) || strings.Contains(dumped, `performance_audit_mode = "auto"`) {
			t.Errorf("DumpConfig emitted contradictory performance_audit_mode:\n%s", dumped)
		}

		// Legacy TOML with security_audit = false and omitted security_audit_mode loads cleanly as "off".
		legacyRepo := t.TempDir()
		legacyHome := t.TempDir()
		writeTestFile(t, filepath.Join(legacyRepo, config.ConfigFilename),
			"[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n\n[stewardkit.bar]\nsecurity_audit = false\nperformance_audit = false\n",
		)
		loadedLegacy, err := config.Load(ctx, legacyRepo, config.LoadOptions{HomeDir: legacyHome})
		if err != nil {
			t.Fatalf("Load(legacy bool=false): %v", err)
		}
		if loadedLegacy.Bar.SecurityAuditMode != "off" || loadedLegacy.Bar.EffectiveSecurityAuditMode() != "off" ||
			loadedLegacy.Bar.PerformanceAuditMode != "off" || loadedLegacy.Bar.EffectivePerformanceAuditMode() != "off" {
			t.Errorf("legacy Load expected harmonized off modes, got %+v", loadedLegacy.Bar)
		}
	})

	t.Run("validation_rejects_invalid_enums_conflicts_and_bad_globs", func(t *testing.T) {
		t.Parallel()
		badCases := []struct {
			name    string
			barTOML string
			wantSub string
		}{
			{
				name:    "invalid_security_audit_mode",
				barTOML: "security_audit_mode = \"strict\"\n",
				wantSub: "bar.security_audit_mode",
			},
			{
				name:    "empty_security_audit_mode",
				barTOML: "security_audit_mode = \"\"\n",
				wantSub: "bar.security_audit_mode",
			},
			{
				name:    "invalid_performance_audit_mode",
				barTOML: "performance_audit_mode = \"never\"\n",
				wantSub: "bar.performance_audit_mode",
			},
			{
				name:    "conflict_security_false_with_always",
				barTOML: "security_audit = false\nsecurity_audit_mode = \"always\"\n",
				wantSub: "conflicts",
			},
			{
				name:    "conflict_performance_false_with_always",
				barTOML: "performance_audit = false\nperformance_audit_mode = \"always\"\n",
				wantSub: "conflicts",
			},
			{
				name:    "security_paths_traversal",
				barTOML: "security_audit_paths = [\"../secrets/**\"]\n",
				wantSub: "bar.security_audit_paths",
			},
			{
				name:    "security_paths_absolute",
				barTOML: "security_audit_paths = [\"/etc/passwd\"]\n",
				wantSub: "bar.security_audit_paths",
			},
			{
				name:    "performance_paths_bad_glob",
				barTOML: "performance_audit_paths = [\"internal/[unclosed\"]\n",
				wantSub: "invalid glob pattern",
			},
			{
				name:    "performance_paths_nul",
				barTOML: "performance_audit_paths = [\"a\\u0000b\"]\n",
				wantSub: "NUL",
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				repo := t.TempDir()
				home := t.TempDir()
				writeTestFile(t, filepath.Join(repo, config.ConfigFilename),
					"[stewardkit]\nschema_version = 1\nprofile = \"standard\"\n\n[stewardkit.bar]\n"+tc.barTOML,
				)
				_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
				var cfgErr *config.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Fatalf("expected *ConfigError, got %T (%v)", err, err)
				}
				if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
					t.Errorf("error %q missing %q", err.Error(), tc.wantSub)
				}
			})
		}
	})

	t.Run("local_override_lockout_and_global_only_user_config", func(t *testing.T) {
		t.Parallel()
		// 1. All 4 new keys are locked out of .stewardkit.local.toml (not in 8-key allowlist).
		for _, line := range []string{
			`security_audit_mode = "off"`,
			`performance_audit_mode = "off"`,
			`security_audit_paths = ["internal/auth/**"]`,
			`performance_audit_paths = ["internal/query/**"]`,
		} {
			repo := t.TempDir()
			home := t.TempDir()
			writeTestFile(t, filepath.Join(repo, config.ConfigFilename), "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n")
			writeTestFile(t, filepath.Join(repo, config.LocalConfigFilename), "[stewardkit.bar]\n"+line+"\n")
			if _, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home}); err == nil {
				t.Errorf(".stewardkit.local.toml should reject [stewardkit.bar] %s", line)
			}
		}

		// 2. User config applies in Global Mode, NEVER in Project Mode.
		home := t.TempDir()
		userTOML := strings.Join([]string{
			"[stewardkit]",
			"schema_version = 1",
			`profile = "standard"`,
			"",
			"[stewardkit.bar]",
			`security_audit_mode = "always"`,
			`security_audit_paths = ["internal/auth/**", "cmd/server.go"]`,
			`performance_audit_mode = "off"`,
			`performance_audit_paths = ["internal/cache/**"]`,
			"",
		}, "\n")
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, ucPath, userTOML)

		globalRepo := t.TempDir()
		gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Global Mode load failed: %v", err)
		}
		if gRes.Config.Bar.SecurityAuditMode != "always" ||
			gRes.Config.Bar.PerformanceAuditMode != "off" ||
			!slices.Equal(gRes.Config.Bar.SecurityAuditPaths, []string{"internal/auth/**", "cmd/server.go"}) ||
			!slices.Equal(gRes.Config.Bar.PerformanceAuditPaths, []string{"internal/cache/**"}) {
			t.Errorf("Global Mode did not inherit user bar audit keys: %+v", gRes.Config.Bar)
		}
		for _, k := range []string{"bar.security_audit_mode", "bar.security_audit_paths", "bar.performance_audit_mode", "bar.performance_audit_paths"} {
			if gRes.Sources[k] != "user" {
				t.Errorf("Global Mode source[%q] = %q, want user", k, gRes.Sources[k])
			}
		}

		projectRepo := t.TempDir()
		writeTestFile(t, filepath.Join(projectRepo, config.ConfigFilename), "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n")
		pRes, err := config.ResolveWithSources(ctx, projectRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Project Mode load failed: %v", err)
		}
		if pRes.Config.Bar.SecurityAuditMode != "auto" ||
			pRes.Config.Bar.PerformanceAuditMode != "auto" ||
			len(pRes.Config.Bar.SecurityAuditPaths) != 0 ||
			len(pRes.Config.Bar.PerformanceAuditPaths) != 0 {
			t.Errorf("Project Mode must ignore user [stewardkit.bar] audit keys, got: %+v", pRes.Config.Bar)
		}

		// Verify JSON serialization produces non-nil [] slices and ToDict/FlatItems include all 4 keys.
		rawJSON, err := json.Marshal(pRes.Config.ToDict())
		if err != nil {
			t.Fatalf("json.Marshal(ToDict): %v", err)
		}
		if !strings.Contains(string(rawJSON), `"security_audit_paths":[]`) || !strings.Contains(string(rawJSON), `"performance_audit_paths":[]`) {
			t.Errorf("expected non-nil empty JSON arrays for audit paths, got: %s", string(rawJSON))
		}
	})

	t.Run("backfill_and_roundtrip_legacy_bool_preservation", func(t *testing.T) {
		t.Parallel()
		// Legacy project config with security_audit = false backfills security_audit_mode = "off"
		// and performance_audit_mode = "auto", preserving existing keys and staying idempotent.
		legacy := strings.Join([]string{
			"[stewardkit]",
			"schema_version = 1",
			`profile = "standard"`,
			"",
			"[stewardkit.bar]",
			"security_audit = false",
			`protected_files = ["docs/intent.md"]`,
			"",
		}, "\n")
		res, err := config.BackfillProjectConfigTOML(legacy, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(legacy bar): %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("expected updated, got %q", res.Action)
		}
		if res.Config.Bar.SecurityAuditMode != "off" ||
			res.Config.Bar.PerformanceAuditMode != "auto" ||
			res.Config.Bar.EffectiveSecurityAuditMode() != "off" ||
			res.Config.Bar.EffectivePerformanceAuditMode() != "auto" {
			t.Errorf("unexpected backfilled bar config: %+v", res.Config.Bar)
		}
		res2, err := config.BackfillProjectConfigTOML(res.Content, config.ConfigFilename)
		if err != nil || res2.Action != "unchanged" {
			t.Errorf("second backfill not idempotent: res=%+v err=%v", res2, err)
		}

		// Fresh DumpConfig immediately passes BackfillProjectConfigTOML unchanged.
		freshCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		freshCfg.Bar.SecurityAuditMode = "always"
		freshCfg.Bar.SecurityAuditPaths = []string{"internal/auth/**"}
		freshCfg.Bar.PerformanceAuditPaths = []string{"internal/perf/*.go"}
		dumped, err := config.DumpConfig(freshCfg, false)
		if err != nil {
			t.Fatalf("DumpConfig: %v", err)
		}
		resFresh, err := config.BackfillProjectConfigTOML(dumped, config.ConfigFilename)
		if err != nil || resFresh.Action != "unchanged" {
			t.Errorf("fresh DumpConfig should pass backfill unchanged: res=%+v err=%v\n%s", resFresh, err, dumped)
		}

		// User config backfill adds bar audit keys and respects legacy performance_audit = false.
		legacyUser := strings.Join([]string{
			"[stewardkit]",
			"schema_version = 1",
			`profile = "standard"`,
			"",
			"[stewardkit.bar]",
			"performance_audit = false",
			"",
		}, "\n")
		uRes, err := config.BackfillUserConfigTOML(legacyUser, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(legacy bar): %v", err)
		}
		if uRes.Action != "updated" || !strings.Contains(uRes.Content, `performance_audit_mode = "off"`) || !strings.Contains(uRes.Content, `security_audit_mode = "auto"`) {
			t.Errorf("unexpected user bar backfill:\n%s", uRes.Content)
		}
		uRes2, err := config.BackfillUserConfigTOML(uRes.Content, config.UserConfigFilename)
		if err != nil || uRes2.Action != "unchanged" {
			t.Errorf("second user backfill not idempotent: res=%+v err=%v", uRes2, err)
		}
	})
}

func TestBarBlockedNewAndRatchetNoGrowthGlobs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	writeTestFile := func(t *testing.T, p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", p, err)
		}
	}

	t.Run("valid_globs_and_ordered_negations", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		tomlContent := strings.Join([]string{
			"[stewardkit]",
			"schema_version = 1",
			`profile = "strict"`,
			"",
			"[stewardkit.bar]",
			`blocked_new_globs = [" legacy/** ", "!legacy/allowed.go", "docs/generated/", "src/[a-z]*.txt"]`,
			`ratchet_no_growth_globs = ["internal/legacy/**/*.go", "!internal/legacy/ok_test.go", "internal/legacy/**/*.go"]`,
			"",
		}, "\n")
		writeTestFile(t, filepath.Join(repo, config.ConfigFilename), tomlContent)

		res, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ResolveWithSources failed: %v", err)
		}
		wantBlocked := []string{"legacy/**", "!legacy/allowed.go", "docs/generated/", "src/[a-z]*.txt"}
		if !slices.Equal(res.Config.Bar.BlockedNewGlobs, wantBlocked) {
			t.Errorf("BlockedNewGlobs = %q, want %q", res.Config.Bar.BlockedNewGlobs, wantBlocked)
		}
		// Order preserved without deduplication because ordered '!' negation depends on rule sequence.
		wantRatchet := []string{"internal/legacy/**/*.go", "!internal/legacy/ok_test.go", "internal/legacy/**/*.go"}
		if !slices.Equal(res.Config.Bar.RatchetNoGrowthGlobs, wantRatchet) {
			t.Errorf("RatchetNoGrowthGlobs = %q, want %q", res.Config.Bar.RatchetNoGrowthGlobs, wantRatchet)
		}
		if res.Sources["bar.blocked_new_globs"] != "shared" {
			t.Errorf("source[bar.blocked_new_globs] = %q, want shared", res.Sources["bar.blocked_new_globs"])
		}
		if res.Sources["bar.ratchet_no_growth_globs"] != "shared" {
			t.Errorf("source[bar.ratchet_no_growth_globs] = %q, want shared", res.Sources["bar.ratchet_no_growth_globs"])
		}
	})

	t.Run("invalid_globs_rejected", func(t *testing.T) {
		t.Parallel()
		badInputs := []struct {
			name    string
			val     string
			wantSub string
		}{
			{name: "empty", val: "", wantSub: "non-empty"},
			{name: "whitespace_only", val: "   ", wantSub: "non-empty"},
			{name: "control_newline", val: "foo\nbar", wantSub: "control"},
			{name: "control_nul", val: "foo\x00bar", wantSub: "control"},
			{name: "control_esc", val: "foo\x1b[31mbar", wantSub: "control"},
			{name: "traversal_dotdot", val: "../secrets/**", wantSub: ".."},
			{name: "traversal_mid_dotdot", val: "a/../b/**", wantSub: ".."},
			{name: "negated_traversal_dotdot", val: "!../secrets/**", wantSub: ".."},
			{name: "anchored_slash", val: "/etc/passwd", wantSub: "relative glob"},
			{name: "negated_anchored_slash", val: "!/etc/passwd", wantSub: "relative glob"},
			{name: "negated_space_anchored_slash", val: "! /etc/passwd", wantSub: "relative glob"},
			{name: "anchored_backslash", val: `\etc\passwd`, wantSub: "relative glob"},
			{name: "windows_drive_anchored", val: `C:\foo\bar`, wantSub: "relative glob"},
			{name: "windows_drive_relative", val: "C:foo/bar", wantSub: "relative glob"},
			{name: "negated_windows_drive", val: "!D:/foo/**", wantSub: "relative glob"},
			{name: "bare_bang", val: "!", wantSub: "negation pattern must not be empty"},
			{name: "bare_bang_spaces", val: "!   ", wantSub: "negation pattern must not be empty"},
			{name: "dot_only", val: ".", wantSub: "must not be empty"},
			{name: "negated_dot_only", val: "!.", wantSub: "negation pattern must not be empty"},
			{name: "invalid_glob_bracket", val: "src/[unclosed", wantSub: "invalid glob pattern"},
			{name: "negated_invalid_glob_bracket", val: "!src/[unclosed", wantSub: "invalid glob pattern"},
			{name: "invalid_glob_brace", val: "src/{a,b", wantSub: "invalid glob pattern"},
		}
		for _, field := range []string{"blocked_new_globs", "ratchet_no_growth_globs"} {
			for _, tc := range badInputs {
				t.Run(field+"_"+tc.name, func(t *testing.T) {
					t.Parallel()
					barCfg := config.DefaultBarConfig()
					if field == "blocked_new_globs" {
						barCfg.BlockedNewGlobs = []string{tc.val}
					} else {
						barCfg.RatchetNoGrowthGlobs = []string{tc.val}
					}
					err := barCfg.Validate()
					if err == nil {
						t.Fatalf("BarConfig.Validate() unexpectedly accepted %s = %q", field, tc.val)
					}
					var cfgErr *config.ConfigError
					if !errors.As(err, &cfgErr) {
						t.Fatalf("expected *ConfigError, got %T (%v)", err, err)
					}
					if !strings.Contains(err.Error(), "bar."+field) {
						t.Errorf("error %q missing field name bar.%s", err.Error(), field)
					}
					if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
						t.Errorf("error %q missing %q", err.Error(), tc.wantSub)
					}
				})
			}
		}
	})

	t.Run("local_config_lockout_and_user_config_rejection", func(t *testing.T) {
		t.Parallel()
		for _, line := range []string{
			`blocked_new_globs = ["legacy/**"]`,
			`ratchet_no_growth_globs = ["legacy/**"]`,
		} {
			// 1. .stewardkit.local.toml must reject [stewardkit.bar] overrides with *ConfigError.
			repo := t.TempDir()
			home := t.TempDir()
			writeTestFile(t, filepath.Join(repo, config.ConfigFilename), "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n")
			writeTestFile(t, filepath.Join(repo, config.LocalConfigFilename), "[stewardkit.bar]\n"+line+"\n")
			_, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
			if err == nil {
				t.Errorf(".stewardkit.local.toml unexpectedly accepted [stewardkit.bar] %s", line)
			} else {
				var cfgErr *config.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Errorf("local override expected *ConfigError, got %T (%v)", err, err)
				}
			}

			// 2. User config (~/.config/stewardkit/config.toml) must reject them as repo-only keys.
			uHome := t.TempDir()
			ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: uHome})
			if err != nil {
				t.Fatalf("UserConfigPath: %v", err)
			}
			writeTestFile(t, ucPath, "[stewardkit]\nschema_version = 1\n\n[stewardkit.bar]\n"+line+"\n")
			_, err = config.LoadUserConfig(config.ResolveOptions{HomeDir: uHome})
			if err == nil {
				t.Errorf("LoadUserConfig unexpectedly accepted repo-only [stewardkit.bar] %s", line)
			} else {
				var cfgErr *config.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Errorf("user config expected *ConfigError, got %T (%v)", err, err)
				}
				if !strings.Contains(strings.ToLower(err.Error()), "repo-only") {
					t.Errorf("user config error %q should mention repo-only", err.Error())
				}
			}
		}
	})

	t.Run("global_mode_defaults_and_local_override_deep_clone", func(t *testing.T) {
		t.Parallel()
		globalRepo := t.TempDir()
		home := t.TempDir()
		gRes, err := config.ResolveWithSources(ctx, globalRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Global Mode ResolveWithSources failed: %v", err)
		}
		if gRes.Config.Bar.BlockedNewGlobs == nil || len(gRes.Config.Bar.BlockedNewGlobs) != 0 {
			t.Errorf("Global Mode BlockedNewGlobs = %#v, want non-nil empty []string{}", gRes.Config.Bar.BlockedNewGlobs)
		}
		if gRes.Config.Bar.RatchetNoGrowthGlobs == nil || len(gRes.Config.Bar.RatchetNoGrowthGlobs) != 0 {
			t.Errorf("Global Mode RatchetNoGrowthGlobs = %#v, want non-nil empty []string{}", gRes.Config.Bar.RatchetNoGrowthGlobs)
		}
		if gRes.Sources["bar.blocked_new_globs"] != "default" {
			t.Errorf("Global Mode source[bar.blocked_new_globs] = %q, want default", gRes.Sources["bar.blocked_new_globs"])
		}
		if gRes.Sources["bar.ratchet_no_growth_globs"] != "default" {
			t.Errorf("Global Mode source[bar.ratchet_no_growth_globs] = %q, want default", gRes.Sources["bar.ratchet_no_growth_globs"])
		}

		// Project Mode with local override on allowed key preserves shared bar globs.
		projRepo := t.TempDir()
		writeTestFile(t, filepath.Join(projRepo, config.ConfigFilename), strings.Join([]string{
			"[stewardkit]",
			"schema_version = 1",
			`profile = "strict"`,
			"",
			"[stewardkit.bar]",
			`blocked_new_globs = ["vendor/**"]`,
			`ratchet_no_growth_globs = ["legacy/**"]`,
			"",
		}, "\n"))
		writeTestFile(t, filepath.Join(projRepo, config.LocalConfigFilename), "[stewardkit]\norchestration_mode = \"single-agent\"\n")
		pCfg, err := config.Load(ctx, projRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("Project Mode with local override failed: %v", err)
		}
		if !slices.Equal(pCfg.Bar.BlockedNewGlobs, []string{"vendor/**"}) ||
			!slices.Equal(pCfg.Bar.RatchetNoGrowthGlobs, []string{"legacy/**"}) {
			t.Errorf("bar globs not preserved across local override: %+v", pCfg.Bar)
		}
	})

	t.Run("dump_config_minimal_vs_full", func(t *testing.T) {
		t.Parallel()
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}

		minimal, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(minimal, empty): %v", err)
		}
		if strings.Contains(minimal, "blocked_new_globs") || strings.Contains(minimal, "ratchet_no_growth_globs") {
			t.Errorf("minimal DumpConfig should omit empty bar glob keys, got:\n%s", minimal)
		}

		fullOut, err := config.DumpConfig(cfg, true)
		if err != nil {
			t.Fatalf("DumpConfig(full, empty): %v", err)
		}
		if !strings.Contains(fullOut, "blocked_new_globs = []\n") || !strings.Contains(fullOut, "ratchet_no_growth_globs = []\n") {
			t.Errorf("full DumpConfig should emit empty bar glob keys, got:\n%s", fullOut)
		}

		cfg.Bar.BlockedNewGlobs = []string{"legacy/**", "!legacy/ok.go"}
		minimalWithBlocked, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(minimal, blocked set): %v", err)
		}
		if !strings.Contains(minimalWithBlocked, `blocked_new_globs = ["legacy/**", "!legacy/ok.go"]`) {
			t.Errorf("minimal DumpConfig should emit non-empty blocked_new_globs, got:\n%s", minimalWithBlocked)
		}
		if strings.Contains(minimalWithBlocked, "ratchet_no_growth_globs") {
			t.Errorf("minimal DumpConfig should omit empty ratchet_no_growth_globs, got:\n%s", minimalWithBlocked)
		}

		cfg.Bar.RatchetNoGrowthGlobs = []string{"internal/old/*.go"}
		minimalBoth, err := config.DumpConfig(cfg, false)
		if err != nil {
			t.Fatalf("DumpConfig(minimal, both set): %v", err)
		}
		if !strings.Contains(minimalBoth, `ratchet_no_growth_globs = ["internal/old/*.go"]`) {
			t.Errorf("minimal DumpConfig should emit non-empty ratchet_no_growth_globs, got:\n%s", minimalBoth)
		}
		// Round-trip parse back via ParseProjectConfigTOML.
		parsed, err := config.ParseProjectConfigTOML(minimalBoth, config.ConfigFilename)
		if err != nil {
			t.Fatalf("ParseProjectConfigTOML(roundtrip): %v", err)
		}
		if !slices.Equal(parsed.Bar.BlockedNewGlobs, cfg.Bar.BlockedNewGlobs) ||
			!slices.Equal(parsed.Bar.RatchetNoGrowthGlobs, cfg.Bar.RatchetNoGrowthGlobs) {
			t.Errorf("round-trip mismatch: got (%v, %v), want (%v, %v)",
				parsed.Bar.BlockedNewGlobs, parsed.Bar.RatchetNoGrowthGlobs,
				cfg.Bar.BlockedNewGlobs, cfg.Bar.RatchetNoGrowthGlobs)
		}
	})

	t.Run("to_dict_flat_items_and_redacted_copy_non_nil_slices", func(t *testing.T) {
		t.Parallel()
		// Nil-receiver RedactedCopy must yield non-nil empty slices.
		var nilDict *config.ConfigDict
		nilRedacted := nilDict.RedactedCopy()
		if nilRedacted.Bar.BlockedNewGlobs == nil || len(nilRedacted.Bar.BlockedNewGlobs) != 0 {
			t.Errorf("nil RedactedCopy().Bar.BlockedNewGlobs = %#v, want []string{}", nilRedacted.Bar.BlockedNewGlobs)
		}
		if nilRedacted.Bar.RatchetNoGrowthGlobs == nil || len(nilRedacted.Bar.RatchetNoGrowthGlobs) != 0 {
			t.Errorf("nil RedactedCopy().Bar.RatchetNoGrowthGlobs = %#v, want []string{}", nilRedacted.Bar.RatchetNoGrowthGlobs)
		}

		// Config with nil slices -> ToDict() and RedactedCopy() produce non-nil [] in JSON.
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.Bar.BlockedNewGlobs = nil
		cfg.Bar.RatchetNoGrowthGlobs = nil
		dict := cfg.ToDict()
		if dict.Bar.BlockedNewGlobs == nil || dict.Bar.RatchetNoGrowthGlobs == nil {
			t.Fatalf("ToDict() produced nil bar glob slices: %#v", dict.Bar)
		}
		rawJSON, err := json.Marshal(dict)
		if err != nil {
			t.Fatalf("json.Marshal(dict): %v", err)
		}
		if !strings.Contains(string(rawJSON), `"blocked_new_globs":[]`) ||
			!strings.Contains(string(rawJSON), `"ratchet_no_growth_globs":[]`) {
			t.Errorf("expected non-nil JSON arrays for new bar glob keys, got: %s", string(rawJSON))
		}

		// Non-nil RedactedCopy redacts secrets without mutating receiver.
		ghpTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		dictWithSecret := cfg.ToDict()
		dictWithSecret.Bar.BlockedNewGlobs = []string{"dir/" + ghpTok + "/**"}
		dictWithSecret.Bar.RatchetNoGrowthGlobs = []string{"other/" + ghpTok + "/*.go"}
		redacted := dictWithSecret.RedactedCopy()
		if strings.Contains(redacted.Bar.BlockedNewGlobs[0], ghpTok) ||
			strings.Contains(redacted.Bar.RatchetNoGrowthGlobs[0], ghpTok) {
			t.Errorf("RedactedCopy leaked secret in bar globs: %+v", redacted.Bar)
		}
		if !strings.Contains(dictWithSecret.Bar.BlockedNewGlobs[0], ghpTok) {
			t.Errorf("RedactedCopy mutated receiver slice")
		}

		// FlatItems includes both new keys.
		flatKeys := make(map[string]bool)
		for _, kv := range dict.FlatItems() {
			flatKeys[kv.Key] = true
		}
		for _, wantKey := range []string{"bar.blocked_new_globs", "bar.ratchet_no_growth_globs"} {
			if !flatKeys[wantKey] {
				t.Errorf("ConfigDict.FlatItems() missing %q", wantKey)
			}
		}
	})

	t.Run("load_user_config_with_warnings_masked", func(t *testing.T) {
		tmpHome := t.TempDir()
		xdgTmp, err := os.MkdirTemp("", "stewardkit-xdg-masked-*")
		if err != nil {
			t.Fatalf("MkdirTemp xdgTmp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(xdgTmp) })
		uc, warnings, err := config.LoadUserConfigWithWarnings(config.ResolveOptions{
			HomeDir:  tmpHome,
			Platform: "linux",
			Env: map[string]string{
				"HOME":            tmpHome,
				"XDG_CONFIG_HOME": xdgTmp,
			},
		})
		if err != nil {
			t.Fatalf("LoadUserConfigWithWarnings: %v", err)
		}
		if uc != nil {
			t.Fatalf("expected nil UserConfig when no file exists, got %+v", uc)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "user_config_masked") {
			t.Fatalf("expected single user_config_masked warning, got %v", warnings)
		}
		if got := config.DetectMaskedUserConfigWarning(config.ResolveOptions{
			HomeDir:  tmpHome,
			Platform: "linux",
			Env: map[string]string{
				"HOME":            tmpHome,
				"XDG_CONFIG_HOME": xdgTmp,
			},
		}); !strings.Contains(got, "user_config_masked") {
			t.Fatalf("DetectMaskedUserConfigWarning = %q, want user_config_masked", got)
		}

		// I7D-2: temp XDG_CONFIG_HOME WITH an existing stewardkit/config.toml MUST return "".
		cfgFile := filepath.Join(xdgTmp, "stewardkit", config.UserConfigFilename)
		if err := os.MkdirAll(filepath.Dir(cfgFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgFile, []byte("[stewardkit]\nschema_version = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := config.DetectMaskedUserConfigWarning(config.ResolveOptions{
			HomeDir:  tmpHome,
			Platform: "linux",
			Env: map[string]string{
				"HOME":            tmpHome,
				"XDG_CONFIG_HOME": xdgTmp,
			},
		}); got != "" {
			t.Fatalf("DetectMaskedUserConfigWarning with existing config.toml = %q, want empty", got)
		}

		// R4-9: unset and non-temp XDG_CONFIG_HOME short-circuit to "" purely in-memory.
		if got := config.DetectMaskedUserConfigWarning(config.ResolveOptions{
			HomeDir:  tmpHome,
			Platform: "linux",
			Env: map[string]string{
				"HOME": tmpHome,
			},
		}); got != "" {
			t.Fatalf("DetectMaskedUserConfigWarning with unset XDG_CONFIG_HOME = %q, want empty", got)
		}
		if got := config.DetectMaskedUserConfigWarning(config.ResolveOptions{
			HomeDir:  tmpHome,
			Platform: "linux",
			Env: map[string]string{
				"HOME":            tmpHome,
				"XDG_CONFIG_HOME": "/opt/stewardkit-non-temp-xdg",
			},
		}); got != "" {
			t.Fatalf("DetectMaskedUserConfigWarning with non-temp XDG_CONFIG_HOME = %q, want empty", got)
		}
	})

	t.Run("I7B_4_user_config_flat_items_41_key_completeness", func(t *testing.T) {
		u := &config.UserConfig{
			WK: map[string]any{
				"schema_version":                 1,
				"profile":                        "strict",
				"orchestration_mode":             "auto",
				"require_specialist_skills":      true,
				"recommended_specialist_catalog": "example",
			},
			Git: map[string]any{
				"delivery_mode":        "pull-request",
				"push_policy":          "on-delivery",
				"blocked_staged_globs": []string{".env.*"},
			},
			Hygiene: map[string]any{
				"min_free_disk_gb":             5,
				"disk_check_path":              ".",
				"max_followups_before_checkin": 3,
				"allow_overnight_loops":        false,
				"allow_agent_allow_once":       false,
			},
			Bar: map[string]any{
				"security_audit":          true,
				"security_audit_mode":     "auto",
				"security_audit_paths":    []string{"auth/**"},
				"performance_audit":       true,
				"performance_audit_mode":  "auto",
				"performance_audit_paths": []string{"db/**"},
				"verifier_audit_mode":     "auto",
				"verifier_audit_paths":    []string{"cli/**"},
				"release_audit_mode":      "auto",
				"release_audit_paths":     []string{"release/**"},
			},
			Docs: map[string]any{
				"timezone":     "UTC",
				"clock_format": "24h",
			},
			Specialists: map[string]any{
				"tailor_missing":            "auto",
				"min_match_score":           0.5,
				"ttl_days":                  30,
				"installed_stale_days":      90,
				"architect_handoff":         "auto",
				"model_routing":             "recommended",
				"coordinator_model_routing": "advisory",
				"tier_map":                  map[string]any{},
			},
			Simplify: map[string]any{
				"auto_sweep":      true,
				"dedup_prescreen": true,
				"min_lines":       10,
				"test_min_lines":  12,
				"min_tokens":      50,
				"ignore_globs":    []string{},
			},
			ProjectlessRaw: map[string]any{
				"state_mode":    "chat",
				"exclude_paths": []string{},
			},
		}

		expected := make(map[string]bool)
		addSection := func(prefix string, keys map[string]bool) {
			for k := range keys {
				if prefix == "" {
					switch k {
					case "git", "hygiene", "bar", "docs", "specialists", "simplify", "projectless":
						continue
					}
					expected[k] = true
				} else {
					expected[prefix+"."+k] = true
				}
			}
		}
		addSection("", config.UserAllowedStewardkitKeys)
		addSection("git", config.UserAllowedGitKeys)
		addSection("hygiene", config.UserAllowedHygieneKeys)
		addSection("bar", config.UserAllowedBarKeys)
		addSection("docs", config.UserAllowedDocsKeys)
		addSection("specialists", config.UserAllowedSpecialistsKeys)
		addSection("simplify", config.UserAllowedSimplifyKeys)
		addSection("projectless", config.UserAllowedProjectlessKeys)

		if len(expected) != 41 {
			t.Fatalf("expected 41 UserAllowed*Keys total, got %d", len(expected))
		}
		items := u.FlatItems()
		got := make(map[string]bool, len(items))
		for _, kv := range items {
			got[kv.Key] = true
		}
		if len(items) != len(expected) {
			t.Errorf("UserConfig.FlatItems() len = %d, want %d", len(items), len(expected))
		}
		for k := range expected {
			if !got[k] {
				t.Errorf("UserConfig.FlatItems() missing key %q", k)
			}
		}
		for k := range got {
			if !expected[k] {
				t.Errorf("UserConfig.FlatItems() unexpected extra key %q", k)
			}
		}
	})

	t.Run("validate_tier_map_models_rejects_invalid_utf8", func(t *testing.T) {
		badUTF8 := "bad-\xff-model"
		if _, err := config.ValidateTierMapModels([]string{badUTF8}, "specialists.tier_map.claude.standard"); err == nil {
			t.Fatalf("expected ValidateTierMapModels to reject invalid UTF-8")
		} else if !strings.Contains(strings.ToLower(err.Error()), "utf-8") {
			t.Errorf("expected UTF-8 error message, got %v", err)
		}
	})
}
