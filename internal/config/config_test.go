package config_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func intPtr(i int) *int       { return &i }

func TestDefaultConfigForProfiles(t *testing.T) {
	t.Parallel()

	cases := []struct {
		profile           string
		orch              string
		reqSpec           bool
		delivery          string
		parity            bool
		noTestFigs        bool
		maxFollowups      int
		allowOvernight    bool
		securityAudit     bool
		performanceAudit  bool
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

	t.Run("all 7 allowlisted keys accepted", func(t *testing.T) {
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
			name:      "rejects git table",
			localTOML: "[stewardkit.git]\ndelivery_mode = \"direct-merge\"\n",
			wantErr:   "locked to shared",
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

	// 2. Excluded Mode: directory under projectless.exclude_paths.
	eRes, err := config.ResolveWithSources(ctx, excludedDir, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("Excluded mode load failed: %v", err)
	}
	if eRes.Config.Mode != config.ModeExcluded {
		t.Fatalf("Mode = %q, want excluded", eRes.Config.Mode)
	}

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
}

func TestValidationRejectsBadTypesUnknownKeysAndSymlinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	badTOMLs := []struct {
		name string
		body string
	}{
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
	}

	for _, tc := range badTOMLs {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home}); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}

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
			!slices.Equal(loaded.Tests.Command, orig.Tests.Command) {
			t.Errorf("round-trip mismatch (full=%v): got %+v", full, loaded)
		}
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
	if uc.WK["profile"] != "strict" || uc.Docs["timezone"] != "Europe/London" || uc.Bar["performance_audit"] != false {
		t.Errorf("user config round-trip mismatch: %+v", uc.ToMap())
	}
	if !slices.Equal(uc.Projectless.ExcludePaths, []string{"~/tmp", "/opt/scratch"}) {
		t.Errorf("ExcludePaths = %v", uc.Projectless.ExcludePaths)
	}
}
