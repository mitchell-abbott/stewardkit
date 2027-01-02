package config_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
)

func TestEnsureSchemaDirective(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		in          string
		url         string
		want        string
		wantChanged bool
	}{
		{
			name:        "prepend_above_comment_lf",
			in:          "# Managed by maldrek\n[maldrek]\nprofile = \"standard\"\n",
			url:         config.SchemaURLProject,
			want:        "#:schema " + config.SchemaURLProject + "\n# Managed by maldrek\n[maldrek]\nprofile = \"standard\"\n",
			wantChanged: true,
		},
		{
			name:        "prepend_above_table_with_blank_line",
			in:          "[maldrek]\nprofile = \"standard\"\n",
			url:         config.SchemaURLProject,
			want:        "#:schema " + config.SchemaURLProject + "\n\n[maldrek]\nprofile = \"standard\"\n",
			wantChanged: true,
		},
		{
			name:        "preserve_bom_and_crlf",
			in:          "\xef\xbb\xbf# Header\r\n[maldrek]\r\nprofile = \"strict\"\r\n",
			url:         config.SchemaURLProject,
			want:        "\xef\xbb\xbf#:schema " + config.SchemaURLProject + "\r\n# Header\r\n[maldrek]\r\nprofile = \"strict\"\r\n",
			wantChanged: true,
		},
		{
			name:        "idempotent_when_matching",
			in:          "#:schema " + config.SchemaURLProject + "\n[maldrek]\nprofile = \"standard\"\n",
			url:         config.SchemaURLProject,
			want:        "#:schema " + config.SchemaURLProject + "\n[maldrek]\nprofile = \"standard\"\n",
			wantChanged: false,
		},
		{
			name:        "replaces_old_maldrek_schema_url",
			in:          "#:schema https://maldrek.dev/schemas/v2/maldrek.schema.json\n[maldrek]\nprofile = \"standard\"\n",
			url:         config.SchemaURLProject,
			want:        "#:schema " + config.SchemaURLProject + "\n[maldrek]\nprofile = \"standard\"\n",
			wantChanged: true,
		},
		{
			name:        "replaces_legacy_stewardkit_schema_url",
			in:          "#:schema https://stewardkit.dev/schemas/v2/maldrek.schema.json\r\n[maldrek]\r\n",
			url:         config.SchemaURLProject,
			want:        "#:schema " + config.SchemaURLProject + "\r\n[maldrek]\r\n",
			wantChanged: true,
		},
		{
			name:        "preserves_custom_non_maldrek_schema",
			in:          "#:schema https://example.com/custom.schema.json\n[maldrek]\nprofile = \"standard\"\n",
			url:         config.SchemaURLProject,
			want:        "#:schema https://example.com/custom.schema.json\n[maldrek]\nprofile = \"standard\"\n",
			wantChanged: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, changed := config.EnsureSchemaDirective(tc.in, tc.url)
			if changed != tc.wantChanged {
				t.Errorf("changed = %v, want %v", changed, tc.wantChanged)
			}
			if got != tc.want {
				t.Errorf("got:\n%q\nwant:\n%q", got, tc.want)
			}
		})
	}
}

func TestMigrateConfigTOMLRetiredKeysAndAuditModes(t *testing.T) {
	t.Parallel()

	t.Run("project_standalone_crlf_comments_and_audit_absent", func(t *testing.T) {
		t.Parallel()
		in := "\xef\xbb\xbf# Keep header\r\n" +
			"[maldrek]\r\n" +
			"schema_version = 1\r\n" +
			"profile = \"strict\"\r\n" +
			"skills_mode = \"global\"\r\n" +
			"recommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\r\n" +
			"\r\n" +
			"[maldrek.hygiene]\r\n" +
			"min_free_disk_gb = 8.0\r\n" +
			"allow_overnight_loops = true\r\n" +
			"\r\n" +
			"[maldrek.bar]\r\n" +
			"security_audit = false # keep inline\r\n" +
			"performance_audit = true\r\n"

		res, err := config.MigrateProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("MigrateProjectConfigTOML: %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("action = %q, want updated", res.Action)
		}
		wantPrefix := "\xef\xbb\xbf#:schema " + config.SchemaURLProject + "\r\n# Keep header\r\n"
		if !strings.HasPrefix(res.Content, wantPrefix) {
			t.Errorf("missing BOM/CRLF/#:schema prefix:\n%q", res.Content)
		}
		for _, gone := range []string{"schema_version", "skills_mode", "recommended_specialist_catalog", "allow_overnight_loops", "security_audit = false", "performance_audit = true"} {
			if strings.Contains(res.Content, gone) {
				t.Errorf("expected %q to be migrated away:\n%s", gone, res.Content)
			}
		}
		if !strings.Contains(res.Content, `security_audit_mode = "off" # keep inline`+"\r\n") {
			t.Errorf("expected in-place security_audit_mode migration preserving inline comment:\n%q", res.Content)
		}
		if res.Config == nil || res.Config.Bar.SecurityAuditMode != "off" {
			t.Errorf("expected validated SecurityAuditMode=off, got %+v", res.Config)
		}

		// Idempotent second pass.
		res2, err := config.MigrateProjectConfigTOML(res.Content, config.ConfigFilename)
		if err != nil || res2.Action != "unchanged" || res2.Content != res.Content {
			t.Errorf("expected idempotent second run, got action=%q err=%v", res2.Action, err)
		}
	})

	t.Run("bar_audit_false_with_auto_always_off", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			barLines string
			wantMode string
		}{
			{
				name:     "with_auto_rewrites_to_off",
				barLines: "security_audit = false\nsecurity_audit_mode = \"auto\"\n",
				wantMode: "off",
			},
			{
				name:     "with_always_keeps_always",
				barLines: "security_audit = false\nsecurity_audit_mode = \"always\"\n",
				wantMode: "always",
			},
			{
				name:     "with_off_keeps_off",
				barLines: "security_audit = false\nsecurity_audit_mode = \"off\"\n",
				wantMode: "off",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				in := "[maldrek]\nprofile = \"standard\"\n\n[maldrek.bar]\n" + tc.barLines
				res, err := config.MigrateProjectConfigTOML(in, config.ConfigFilename)
				if err != nil {
					t.Fatalf("MigrateProjectConfigTOML(%s): %v", tc.name, err)
				}
				if res.Config == nil || res.Config.Bar.SecurityAuditMode != tc.wantMode {
					t.Errorf("SecurityAuditMode = %v, want %q\n%s", res.Config, tc.wantMode, res.Content)
				}
				if strings.Contains(res.Content, "security_audit =") {
					t.Errorf("retired bool not stripped:\n%s", res.Content)
				}
			})
		}
	})

	t.Run("local_prunes_empty_hygiene_and_bar_tables", func(t *testing.T) {
		t.Parallel()
		in := "[maldrek]\n" +
			"orchestration_mode = \"single-agent\"\n" +
			"\n" +
			"[maldrek.hygiene]\n" +
			"allow_overnight_loops = true\n" +
			"\n" +
			"[maldrek.bar]\n" +
			"performance_audit = true\n"

		res, err := config.MigrateLocalConfigTOML(in, config.LocalConfigFilename)
		if err != nil {
			t.Fatalf("MigrateLocalConfigTOML: %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("action = %q, want updated", res.Action)
		}
		if !strings.HasPrefix(res.Content, "#:schema "+config.SchemaURLLocal+"\n") {
			t.Errorf("missing local #:schema directive:\n%s", res.Content)
		}
		if strings.Contains(res.Content, "[maldrek.hygiene]") || strings.Contains(res.Content, "[maldrek.bar]") {
			t.Errorf("expected empty tables to be pruned:\n%s", res.Content)
		}
		res2, err := config.MigrateLocalConfigTOML(res.Content, config.LocalConfigFilename)
		if err != nil || res2.Action != "unchanged" {
			t.Errorf("local migration not idempotent: action=%q err=%v", res2.Action, err)
		}
	})

	t.Run("dotted_and_inline_tables", func(t *testing.T) {
		t.Parallel()
		dotted := "maldrek.schema_version = 1\n" +
			"maldrek.profile = \"standard\"\n" +
			"maldrek.skills_mode = \"global\"\n" +
			"maldrek.bar.security_audit = false\n"
		resDot, err := config.MigrateProjectConfigTOML(dotted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("dotted MigrateProjectConfigTOML: %v", err)
		}
		if resDot.Config == nil || resDot.Config.Bar.SecurityAuditMode != "off" {
			t.Errorf("dotted migration failed: %+v\n%s", resDot.Config, resDot.Content)
		}
		if strings.Contains(resDot.Content, "schema_version") || strings.Contains(resDot.Content, "skills_mode") || strings.Contains(resDot.Content, "security_audit =") {
			t.Errorf("dotted retired keys left behind:\n%s", resDot.Content)
		}

		inline := "[maldrek]\nprofile = \"standard\"\nhygiene = { allow_overnight_loops = true }\nbar = { security_audit = false, performance_audit = true }\n"
		resInline, err := config.MigrateProjectConfigTOML(inline, config.ConfigFilename)
		if err != nil {
			t.Fatalf("inline MigrateProjectConfigTOML: %v", err)
		}
		if !strings.Contains(resInline.Content, "hygiene = {}") {
			t.Errorf("expected empty inline hygiene table to become {}:\n%s", resInline.Content)
		}
		if !strings.Contains(resInline.Content, `bar = { security_audit_mode = "off" }`) {
			t.Errorf("expected inline bar table rewrite:\n%s", resInline.Content)
		}
	})

	t.Run("dotted_and_inline_retired_only_tables_symmetric", func(t *testing.T) {
		t.Parallel()
		projDotted := "maldrek.schema_version = 1\n" +
			"maldrek.profile = \"standard\"\n" +
			"maldrek.hygiene.allow_overnight_loops = true\n" +
			"maldrek.bar.performance_audit = true\n"
		resProj, err := config.MigrateProjectConfigTOML(projDotted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("project dotted retired-only migration failed: %v", err)
		}
		if strings.Contains(resProj.Content, "schema_version") ||
			strings.Contains(resProj.Content, "allow_overnight_loops") ||
			strings.Contains(resProj.Content, "performance_audit") {
			t.Errorf("project dotted retired-only keys left behind:\n%s", resProj.Content)
		}

		userDotted := "maldrek.schema_version = 1\n" +
			"maldrek.hygiene.allow_overnight_loops = true\n" +
			"maldrek.bar.performance_audit = true\n"
		resUser, err := config.MigrateUserConfigTOML(userDotted, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("user dotted retired-only migration failed: %v", err)
		}
		if strings.Contains(resUser.Content, "schema_version") ||
			strings.Contains(resUser.Content, "allow_overnight_loops") ||
			strings.Contains(resUser.Content, "performance_audit") {
			t.Errorf("user dotted retired-only keys left behind:\n%s", resUser.Content)
		}

		localInline := "[maldrek]\n" +
			"hygiene = { allow_overnight_loops = true }\n" +
			"bar = { performance_audit = true }\n"
		resLocal, err := config.MigrateLocalConfigTOML(localInline, config.LocalConfigFilename)
		if err != nil {
			t.Fatalf("local inline retired-only migration failed: %v", err)
		}
		if strings.Contains(resLocal.Content, "allow_overnight_loops") ||
			strings.Contains(resLocal.Content, "performance_audit") {
			t.Errorf("local inline retired-only keys left behind:\n%s", resLocal.Content)
		}
	})

	t.Run("quoted_and_inline_dotted_audit_keys", func(t *testing.T) {
		t.Parallel()
		quoted := "[maldrek]\nprofile = \"standard\"\n\n[maldrek.bar]\n\"security_audit\" = false\n'performance_audit' = false\n"
		resQuoted, err := config.MigrateProjectConfigTOML(quoted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("quoted audit key migration failed: %v", err)
		}
		if resQuoted.Config == nil || resQuoted.Config.Bar.SecurityAuditMode != "off" || resQuoted.Config.Bar.PerformanceAuditMode != "off" {
			t.Errorf("expected both audit modes off, got %+v\n%s", resQuoted.Config, resQuoted.Content)
		}
		if !strings.Contains(resQuoted.Content, `security_audit_mode = "off"`) || !strings.Contains(resQuoted.Content, `performance_audit_mode = "off"`) {
			t.Errorf("quoted audit keys not rewritten cleanly:\n%s", resQuoted.Content)
		}

		dottedQuoted := "[maldrek]\nprofile = \"standard\"\nbar.\"security_audit\" = false\n"
		resDQ, err := config.MigrateProjectConfigTOML(dottedQuoted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("dotted quoted audit key migration failed: %v", err)
		}
		if !strings.Contains(resDQ.Content, `bar.security_audit_mode = "off"`) {
			t.Errorf("expected bar.security_audit_mode = \"off\", got:\n%s", resDQ.Content)
		}

		inlineDotted := "maldrek = { profile = \"standard\", bar.security_audit = false }\n"
		resID, err := config.MigrateProjectConfigTOML(inlineDotted, config.ConfigFilename)
		if err != nil {
			t.Fatalf("inline dotted audit key migration failed: %v", err)
		}
		if !strings.Contains(resID.Content, `bar.security_audit_mode = "off"`) {
			t.Errorf("expected inline bar.security_audit_mode = \"off\", got:\n%s", resID.Content)
		}

		inlineDottedAuto := "maldrek = { profile = \"standard\", bar.security_audit = false, bar.security_audit_mode = \"auto\" }\n"
		resIDA, err := config.MigrateProjectConfigTOML(inlineDottedAuto, config.ConfigFilename)
		if err != nil {
			t.Fatalf("inline dotted audit auto->off migration failed: %v", err)
		}
		if !strings.Contains(resIDA.Content, `bar.security_audit_mode = "off"`) || strings.Contains(resIDA.Content, "bar.security_audit =") {
			t.Errorf("expected inline bar.security_audit_mode = \"off\" with bool removed, got:\n%s", resIDA.Content)
		}
	})
}

func TestSilentRetiredKeyLoadingAndForwardCompat(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	home := t.TempDir()
	repo := t.TempDir()
	env := map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}

	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o700); err != nil {
		t.Fatal(err)
	}
	userTOML := "[maldrek]\nschema_version = 1\nprofile = \"standard\"\nrecommended_specialist_catalog = \"\"\n[maldrek.hygiene]\nallow_overnight_loops = true\n[maldrek.bar]\nsecurity_audit = false\n"
	if err := os.WriteFile(ucPath, []byte(userTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	sharedTOML := "[maldrek]\nschema_version = 1\nprofile = \"strict\"\nskills_mode = \"global\"\nrecommended_specialist_catalog = \"\"\n[maldrek.hygiene]\nallow_overnight_loops = false\n[maldrek.bar]\nperformance_audit = true\n"
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(sharedTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	localTOML := "[maldrek]\nschema_version = 1\nrecommended_specialist_catalog = \"\"\n[maldrek.hygiene]\nallow_overnight_loops = true\n[maldrek.bar]\nperformance_audit = false\n"
	if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux"})
	if err != nil {
		t.Fatalf("ResolveWithSources with retired keys: %v", err)
	}
	if len(res.Config.ConfigWarnings) != 0 {
		t.Errorf("expected zero load-time warnings for retired keys, got %v", res.Config.ConfigWarnings)
	}
	if res.Config.Bar.SecurityAuditMode != "off" || res.Config.Bar.PerformanceAuditMode != "off" {
		t.Errorf("expected retired false audit bools translated to off, got sec=%q perf=%q",
			res.Config.Bar.SecurityAuditMode, res.Config.Bar.PerformanceAuditMode)
	}

	// Genuine unknown key still fails closed.
	badRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(badRepo, config.ConfigFilename), []byte("[maldrek]\ntotally_unknown_key = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, badErr := config.Load(ctx, badRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux"})
	var cfgErr *config.ConfigError
	if !errors.As(badErr, &cfgErr) {
		t.Fatalf("expected *ConfigError for unknown key, got %v", badErr)
	}

	// schema_version = 2 still activates forward-compat unknown-key warning.
	futRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(futRepo, config.ConfigFilename), []byte("[maldrek]\nschema_version = 2\nprofile = \"standard\"\nfuture_key = 123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	futCfg, err := config.Load(ctx, futRepo, config.LoadOptions{HomeDir: home, Env: env, Platform: "linux", DisableUser: true})
	if err != nil {
		t.Fatalf("expected forward-compat load for schema_version=2, got %v", err)
	}
	if len(futCfg.ConfigWarnings) == 0 {
		t.Errorf("expected forward-compat warning for schema_version=2")
	}
}

func TestMigrateUserConfigOnUpgradeAndAutoMigratePersonalConfigs(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
	}
	rOpts := config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"}

	// 1. Absent user config returns Action="absent" and never creates a file.
	absRes, err := config.MigrateUserConfigOnUpgrade(rOpts, false)
	if err != nil || absRes.Action != "absent" {
		t.Fatalf("expected absent, got res=%+v err=%v", absRes, err)
	}

	// 2. AutoMigratePersonalConfigs migrates user + local, leaves shared .maldrek.toml untouched.
	ucPath, err := config.UserConfigPath(rOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o700); err != nil {
		t.Fatal(err)
	}
	origUser := "[maldrek]\nschema_version = 1\nprofile = \"standard\"\nrecommended_specialist_catalog = \"\"\n[maldrek.hygiene]\nallow_overnight_loops = true\n"
	if err := os.WriteFile(ucPath, []byte(origUser), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	origShared := "[maldrek]\nschema_version = 1\nprofile = \"strict\"\nskills_mode = \"global\"\n"
	sharedPath := filepath.Join(repo, config.ConfigFilename)
	if err := os.WriteFile(sharedPath, []byte(origShared), 0o644); err != nil {
		t.Fatal(err)
	}
	origLocal := "[maldrek]\norchestration_mode = \"single-agent\"\n[maldrek.bar]\nsecurity_audit = false\n"
	localPath := filepath.Join(repo, config.LocalConfigFilename)
	if err := os.WriteFile(localPath, []byte(origLocal), 0o600); err != nil {
		t.Fatal(err)
	}

	config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{
		ResolveOptions: rOpts,
		RepoRoot:       repo,
	})

	// Shared .maldrek.toml must be untouched!
	gotShared, err := os.ReadFile(sharedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotShared) != origShared {
		t.Errorf("AutoMigratePersonalConfigs must never touch .maldrek.toml, got:\n%s", string(gotShared))
	}

	// User config migrated (retired keys stripped, #:schema added) without backfilling newer schema keys.
	gotUser, err := os.ReadFile(ucPath)
	if err != nil {
		t.Fatal(err)
	}
	gotUserStr := string(gotUser)
	if !strings.HasPrefix(gotUserStr, "#:schema "+config.SchemaURLUser+"\n") {
		t.Errorf("user config missing #:schema header:\n%s", gotUserStr)
	}
	for _, retired := range []string{"allow_overnight_loops", "schema_version", "recommended_specialist_catalog"} {
		if strings.Contains(gotUserStr, retired) {
			t.Errorf("user config still contains retired key %q:\n%s", retired, gotUserStr)
		}
	}
	for _, newer := range []string{"docs_clarity_audit_paths", "auto_clean_on_delivery", "update_check"} {
		if strings.Contains(gotUserStr, newer) {
			t.Errorf("silent AutoMigratePersonalConfigs must not backfill newer schema key %q:\n%s", newer, gotUserStr)
		}
	}

	// Explicit MigrateUserConfigOnUpgrade DOES backfill missing newer schema keys cleanly.
	upRes, err := config.MigrateUserConfigOnUpgrade(rOpts, false)
	if err != nil || upRes.Action != "updated" {
		t.Fatalf("MigrateUserConfigOnUpgrade expected updated, got res=%+v err=%v", upRes, err)
	}
	gotUpUser, err := os.ReadFile(ucPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expectedKey := range []string{"docs_clarity_audit_paths", "auto_clean_on_delivery", "update_check"} {
		if !strings.Contains(string(gotUpUser), expectedKey) {
			t.Errorf("MigrateUserConfigOnUpgrade did not backfill expected key %q:\n%s", expectedKey, string(gotUpUser))
		}
	}

	// Local config migrated and has #:schema.
	gotLocal, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(gotLocal), "#:schema "+config.SchemaURLLocal+"\n") || !strings.Contains(string(gotLocal), `security_audit_mode = "off"`) {
		t.Errorf("local config not migrated properly:\n%s", string(gotLocal))
	}

	// Sentinels written with 0600.
	stateRoot, err := config.ExternalStateRoot(rOpts)
	if err != nil {
		t.Fatal(err)
	}
	userSent := filepath.Join(stateRoot, "config-migrated-v3.json")
	if _, err := os.Stat(userSent); err != nil {
		t.Errorf("expected user sentinel %s: %v", userSent, err)
	}
	stateDir, err := config.ExternalStateDir(repo, rOpts)
	if err != nil {
		t.Fatal(err)
	}
	localSent := filepath.Join(stateDir, "local-config-migrated-v3.json")
	if _, err := os.Stat(localSent); err != nil {
		t.Errorf("expected local sentinel %s: %v", localSent, err)
	}

	// Corrupt sentinel recovers gracefully.
	if err := os.WriteFile(userSent, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{
		ResolveOptions: rOpts,
		RepoRoot:       repo,
	})
	sentBytes, err := os.ReadFile(userSent)
	if err != nil || !strings.Contains(string(sentBytes), `"revision":2`) {
		t.Errorf("expected corrupt sentinel to be rewritten, got %q err=%v", string(sentBytes), err)
	}

	// 3. Symlinked user config is skipped cleanly.
	t.Run("symlink_skipped", func(t *testing.T) {
		symHome := t.TempDir()
		symEnv := map[string]string{
			"HOME":            symHome,
			"XDG_CONFIG_HOME": filepath.Join(symHome, ".config"),
			"XDG_STATE_HOME":  filepath.Join(symHome, ".local", "state"),
		}
		symOpts := config.ResolveOptions{HomeDir: symHome, Env: symEnv, Platform: "linux"}
		symUC, err := config.UserConfigPath(symOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(symUC), 0o700); err != nil {
			t.Fatal(err)
		}
		realTarget := filepath.Join(t.TempDir(), "dotfiles-config.toml")
		if err := os.WriteFile(realTarget, []byte("[maldrek]\nschema_version = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, symUC); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		symRes, err := config.MigrateUserConfigOnUpgrade(symOpts, false)
		if err != nil || symRes.Action != "skipped" {
			t.Errorf("expected symlink skip, got res=%+v err=%v", symRes, err)
		}
	})
}

func TestUTF8BOMAcrossConfigAndMigrationFunctions(t *testing.T) {
	t.Parallel()
	const bom = "\xef\xbb\xbf"

	t.Run("parse_and_load_decodeTOMLMap", func(t *testing.T) {
		t.Parallel()
		raw := bom + "[maldrek]\nprofile = \"strict\"\n"
		cfg, err := config.ParseProjectConfigTOML(raw, config.ConfigFilename)
		if err != nil || cfg.Profile != "strict" {
			t.Fatalf("ParseProjectConfigTOML(BOM): cfg=%+v err=%v", cfg, err)
		}
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Load(context.Background(), repo, config.LoadOptions{DisableUser: true, SkipGitContext: true})
		if err != nil || loaded.Profile != "strict" {
			t.Fatalf("Load(BOM): cfg=%+v err=%v", loaded, err)
		}
	})

	t.Run("replace_harnesses_with_all", func(t *testing.T) {
		t.Parallel()
		raw := bom + "[maldrek]\nprofile = \"standard\"\nharnesses = [\"claude\", \"codex\"]\n"
		out, err := config.ReplaceTOMLHarnessesWithAll(raw)
		if err != nil {
			t.Fatalf("ReplaceTOMLHarnessesWithAll(BOM): %v", err)
		}
		if !strings.HasPrefix(out, bom) {
			t.Errorf("expected leading BOM preserved, got %q", out)
		}
		if !strings.Contains(out, `harnesses = "all"`) {
			t.Errorf("expected harnesses = \"all\", got:\n%s", out)
		}
	})

	t.Run("backfill_project_and_user", func(t *testing.T) {
		t.Parallel()
		projRaw := bom + "[maldrek]\nprofile = \"standard\"\n"
		projRes, err := config.BackfillProjectConfigTOML(projRaw, config.ConfigFilename)
		if err != nil {
			t.Fatalf("BackfillProjectConfigTOML(BOM): %v", err)
		}
		if !strings.HasPrefix(projRes.Content, bom) {
			t.Errorf("BackfillProjectConfigTOML dropped BOM: %q", projRes.Content)
		}

		userRaw := bom + "[maldrek]\nprofile = \"standard\"\n"
		userRes, err := config.BackfillUserConfigTOML(userRaw, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("BackfillUserConfigTOML(BOM): %v", err)
		}
		if !strings.HasPrefix(userRes.Content, bom) {
			t.Errorf("BackfillUserConfigTOML dropped BOM: %q", userRes.Content)
		}
	})

	t.Run("legacy_rewrite_and_resolve_root_detection", func(t *testing.T) {
		t.Parallel()
		legacyRaw := bom + "[stewardkit]\nprofile = \"standard\"\n"
		rewritten, changed, err := config.RewriteLegacyTOMLHeadersWithOptions(legacyRaw, config.RewriteLegacyTOMLOptions{})
		if err != nil {
			t.Fatalf("RewriteLegacyTOMLHeadersWithOptions(BOM): %v", err)
		}
		if !changed || !strings.HasPrefix(rewritten, bom) || !strings.Contains(rewritten, "[maldrek]") {
			t.Errorf("unexpected legacy rewrite result: changed=%v out=%q", changed, rewritten)
		}

		// ResolveWithSources detects legacy [stewardkit] root even with BOM.
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(legacyRaw), 0o644); err != nil {
			t.Fatal(err)
		}
		_, resErr := config.ResolveWithSources(context.Background(), repo, config.LoadOptions{DisableUser: true, SkipGitContext: true})
		if resErr == nil {
			t.Fatalf("expected error for BOM-prefixed legacy [stewardkit] root")
		}
		if !strings.Contains(resErr.Error(), "stewardkit") {
			t.Errorf("expected legacy stewardkit migration hint, got: %v", resErr)
		}
	})

	t.Run("set_user_config_tier_map_add_update_remove", func(t *testing.T) {
		t.Parallel()
		raw := bom + "[maldrek]\nprofile = \"standard\"\n"
		addRes, err := config.SetUserConfigTierMapTOML(raw, config.UserConfigFilename, config.SetTierMapOptions{
			Harness: "codex",
			Tier:    config.ModelTierStandard,
			Models:  []string{"gpt-5"},
		})
		if err != nil {
			t.Fatalf("SetUserConfigTierMapTOML add(BOM): %v", err)
		}
		if !strings.HasPrefix(addRes.Content, bom) || !strings.Contains(addRes.Content, `standard = "gpt-5"`) {
			t.Errorf("add did not preserve BOM or set model: %q", addRes.Content)
		}

		updRes, err := config.SetUserConfigTierMapTOML(addRes.Content, config.UserConfigFilename, config.SetTierMapOptions{
			Harness: "codex",
			Tier:    config.ModelTierStandard,
			Models:  []string{"gpt-5.1"},
		})
		if err != nil {
			t.Fatalf("SetUserConfigTierMapTOML update(BOM): %v", err)
		}
		if !strings.HasPrefix(updRes.Content, bom) || !strings.Contains(updRes.Content, `standard = "gpt-5.1"`) {
			t.Errorf("update did not preserve BOM or update model: %q", updRes.Content)
		}

		remRes, err := config.SetUserConfigTierMapTOML(updRes.Content, config.UserConfigFilename, config.SetTierMapOptions{
			Harness: "codex",
			Tier:    config.ModelTierStandard,
			Remove:  true,
		})
		if err != nil {
			t.Fatalf("SetUserConfigTierMapTOML remove(BOM): %v", err)
		}
		if !strings.HasPrefix(remRes.Content, bom) || strings.Contains(remRes.Content, "gpt-5.1") {
			t.Errorf("remove did not preserve BOM or remove model: %q", remRes.Content)
		}
	})

	t.Run("migrate_project_local_user", func(t *testing.T) {
		t.Parallel()
		proj, err := config.MigrateProjectConfigTOML(bom+"[maldrek]\nschema_version = 1\nprofile = \"standard\"\n", config.ConfigFilename)
		if err != nil || !strings.HasPrefix(proj.Content, bom+"#:schema "+config.SchemaURLProject) {
			t.Fatalf("MigrateProjectConfigTOML(BOM): err=%v out=%q", err, proj.Content)
		}
		loc, err := config.MigrateLocalConfigTOML(bom+"[maldrek]\nschema_version = 1\n", config.LocalConfigFilename)
		if err != nil || !strings.HasPrefix(loc.Content, bom+"#:schema "+config.SchemaURLLocal) {
			t.Fatalf("MigrateLocalConfigTOML(BOM): err=%v out=%q", err, loc.Content)
		}
		usr, err := config.MigrateUserConfigTOML(bom+"[maldrek]\nschema_version = 1\n", config.UserConfigFilename)
		if err != nil || !strings.HasPrefix(usr.Content, bom+"#:schema "+config.SchemaURLUser) {
			t.Fatalf("MigrateUserConfigTOML(BOM): err=%v out=%q", err, usr.Content)
		}
	})
}

func TestAutoMigrateLocalConfigRequiresRegularProjectConfig(t *testing.T) {
	t.Parallel()

	newEnv := func(home string) (map[string]string, config.ResolveOptions) {
		env := map[string]string{
			"HOME":            home,
			"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
			"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		}
		return env, config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"}
	}

	assertNoLocalMigration := func(t *testing.T, repoRoot string, rOpts config.ResolveOptions, origLocal string) {
		t.Helper()
		localPath := filepath.Join(repoRoot, config.LocalConfigFilename)
		gotLocal, err := os.ReadFile(localPath)
		if err != nil {
			t.Fatalf("read local config: %v", err)
		}
		if string(gotLocal) != origLocal {
			t.Errorf("local config should not be mutated:\ngot:\n%s\nwant:\n%s", string(gotLocal), origLocal)
		}
		stateDir, err := config.ExternalStateDir(repoRoot, rOpts)
		if err != nil {
			t.Fatal(err)
		}
		sentPath := filepath.Join(stateDir, "local-config-migrated-v3.json")
		if _, err := os.Stat(sentPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no local sentinel at %s, stat err=%v", sentPath, err)
		}
	}

	t.Run("global_mode_dir_noop", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		_, rOpts := newEnv(home)
		repo := t.TempDir()
		origLocal := "[maldrek]\norchestration_mode = \"single-agent\"\n[maldrek.bar]\nsecurity_audit = false\n"
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(origLocal), 0o600); err != nil {
			t.Fatal(err)
		}
		config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{
			ResolveOptions: rOpts,
			RepoRoot:       repo,
		})
		assertNoLocalMigration(t, repo, rOpts, origLocal)
	})

	t.Run("excluded_mode_dir_noop", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		_, rOpts := newEnv(home)
		repo := t.TempDir()
		ucPath, err := config.UserConfigPath(rOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o700); err != nil {
			t.Fatal(err)
		}
		userTOML := "[maldrek.projectless]\nexclude_paths = [\"" + filepath.ToSlash(repo) + "\"]\n"
		if err := os.WriteFile(ucPath, []byte(userTOML), 0o600); err != nil {
			t.Fatal(err)
		}
		origLocal := "[maldrek]\norchestration_mode = \"single-agent\"\n"
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(origLocal), 0o600); err != nil {
			t.Fatal(err)
		}
		config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{
			ResolveOptions: rOpts,
			RepoRoot:       repo,
		})
		assertNoLocalMigration(t, repo, rOpts, origLocal)
	})

	t.Run("symlinked_project_config_noop", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		_, rOpts := newEnv(home)
		repo := t.TempDir()
		target := filepath.Join(t.TempDir(), "real.toml")
		if err := os.WriteFile(target, []byte("[maldrek]\nprofile = \"standard\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(repo, config.ConfigFilename)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		origLocal := "[maldrek]\norchestration_mode = \"single-agent\"\n"
		if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(origLocal), 0o600); err != nil {
			t.Fatal(err)
		}
		config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{
			ResolveOptions: rOpts,
			RepoRoot:       repo,
		})
		assertNoLocalMigration(t, repo, rOpts, origLocal)
	})
}

func TestAutoMigrateV2RetiresAntigravityFileAndModernizesHarnesses(t *testing.T) {
	t.Parallel()

	t.Run("standalone_bom_crlf_project_config", func(t *testing.T) {
		t.Parallel()
		in := "\xef\xbb\xbf[maldrek]\r\n" +
			"profile = \"standard\"\r\n" +
			"antigravity_file = \"GEMINI.md\"\r\n" +
			"harnesses = [\"claude\", \"windsurf\", \"roo\", \"gemini\", \"devin\"] # keep comment\r\n"
		res, err := config.MigrateProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("MigrateProjectConfigTOML: %v", err)
		}
		if res.Action != "updated" {
			t.Fatalf("action = %q, want updated", res.Action)
		}
		if !strings.HasPrefix(res.Content, "\xef\xbb\xbf") {
			t.Errorf("expected UTF-8 BOM to be preserved")
		}
		if !strings.Contains(res.Content, "\r\n") {
			t.Errorf("expected CRLF to be preserved")
		}
		if strings.Contains(res.Content, "antigravity_file") {
			t.Errorf("expected antigravity_file removed, got:\n%s", res.Content)
		}
		if !strings.Contains(res.Content, `harnesses = ["claude", "devin"] # keep comment`) {
			t.Errorf("expected deduplicated harnesses with comment preserved, got:\n%s", res.Content)
		}
	})

	t.Run("all_retired_harnesses_migrates_to_all", func(t *testing.T) {
		t.Parallel()
		in := "[maldrek]\nprofile = \"standard\"\nharnesses = [\"roo\", \"gemini\"]\n"
		res, err := config.MigrateProjectConfigTOML(in, config.ConfigFilename)
		if err != nil {
			t.Fatalf("MigrateProjectConfigTOML: %v", err)
		}
		if !strings.Contains(res.Content, `harnesses = "all"`) {
			t.Errorf("expected harnesses = \"all\", got:\n%s", res.Content)
		}
	})

	t.Run("inline_maldrek_and_tier_map_tables", func(t *testing.T) {
		t.Parallel()
		inProj := `maldrek = { antigravity_file = "AGENTS.md", harnesses = ["roo", "windsurf"] }` + "\n"
		resProj, err := config.MigrateProjectConfigTOML(inProj, config.ConfigFilename)
		if err != nil {
			t.Fatalf("MigrateProjectConfigTOML: %v", err)
		}
		if strings.Contains(resProj.Content, "antigravity_file") || strings.Contains(resProj.Content, "roo") || strings.Contains(resProj.Content, "windsurf") {
			t.Errorf("unexpected leftover retired/alias key in:\n%s", resProj.Content)
		}
		if !strings.Contains(resProj.Content, `harnesses = ["devin"]`) {
			t.Errorf("expected inline harness migration, got:\n%s", resProj.Content)
		}

		inLocal := `maldrek = { antigravity_file = "AGENTS.md", specialists = { tier_map = { roo = { flagship = "x" }, windsurf = { flagship = "w-model" } } } }` + "\n"
		resLocal, err := config.MigrateLocalConfigTOML(inLocal, config.LocalConfigFilename)
		if err != nil {
			t.Fatalf("MigrateLocalConfigTOML: %v", err)
		}
		if strings.Contains(resLocal.Content, "antigravity_file") || strings.Contains(resLocal.Content, "roo") || strings.Contains(resLocal.Content, "windsurf") {
			t.Errorf("unexpected leftover retired/alias key in:\n%s", resLocal.Content)
		}
		if !strings.Contains(resLocal.Content, `devin = { flagship = "w-model" }`) {
			t.Errorf("expected inline tier_map migration, got:\n%s", resLocal.Content)
		}
	})

	t.Run("user_tier_map_rename_and_prune", func(t *testing.T) {
		t.Parallel()
		in := "[maldrek]\n" +
			"profile = \"standard\"\n\n" +
			"[maldrek.specialists.tier_map.windsurf]\n" +
			"flagship = \"swe-1\"\n\n" +
			"[maldrek.specialists.tier_map.windsurf.domains]\n" +
			"backend = \"swe-1\"\n\n" +
			"[maldrek.specialists.tier_map.roo]\n" +
			"flagship = \"old-roo\"\n\n" +
			"[maldrek.specialists.tier_map.gemini]\n" +
			"standard = \"old-gem\"\n"
		res, err := config.MigrateUserConfigTOML(in, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("MigrateUserConfigTOML: %v", err)
		}
		if strings.Contains(res.Content, "windsurf") || strings.Contains(res.Content, "roo") || strings.Contains(res.Content, "gemini") {
			t.Errorf("unexpected leftover retired/alias section in:\n%s", res.Content)
		}
		if !strings.Contains(res.Content, "[maldrek.specialists.tier_map.devin]") ||
			!strings.Contains(res.Content, "[maldrek.specialists.tier_map.devin.domains]") {
			t.Errorf("expected windsurf sections renamed to devin, got:\n%s", res.Content)
		}
	})

	t.Run("both_devin_and_windsurf_preserves_devin_and_prunes_empty_parents", func(t *testing.T) {
		t.Parallel()
		inBoth := "[maldrek]\nprofile = \"standard\"\n\n" +
			"[maldrek.specialists.tier_map.devin]\nflagship = \"devin-primary\"\n\n" +
			"[maldrek.specialists.tier_map.windsurf]\nflagship = \"ws-stale\"\n"
		resBoth, err := config.MigrateUserConfigTOML(inBoth, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("MigrateUserConfigTOML both: %v", err)
		}
		if strings.Contains(resBoth.Content, "ws-stale") || !strings.Contains(resBoth.Content, "devin-primary") {
			t.Errorf("expected devin preserved and windsurf dropped, got:\n%s", resBoth.Content)
		}

		inOnlyRetired := "[maldrek]\norchestration_mode = \"auto\"\n\n" +
			"[maldrek.specialists]\n\n" +
			"[maldrek.specialists.tier_map]\n\n" +
			"[maldrek.specialists.tier_map.roo]\nflagship = \"old\"\n"
		resPrune, err := config.MigrateLocalConfigTOML(inOnlyRetired, config.LocalConfigFilename)
		if err != nil {
			t.Fatalf("MigrateLocalConfigTOML prune: %v", err)
		}
		if strings.Contains(resPrune.Content, "tier_map") || strings.Contains(resPrune.Content, "specialists") {
			t.Errorf("expected empty tier_map and specialists sections pruned, got:\n%s", resPrune.Content)
		}
	})

	t.Run("rev1_sentinel_upgrades_to_rev2", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		env := map[string]string{
			"HOME":            home,
			"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
			"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		}
		rOpts := config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"}
		ucPath, err := config.UserConfigPath(rOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(ucPath), 0o700); err != nil {
			t.Fatal(err)
		}
		ucBody := "[maldrek]\nprofile = \"standard\"\n\n[maldrek.specialists.tier_map.windsurf]\nflagship = \"swe-1\"\n"
		if err := os.WriteFile(ucPath, []byte(ucBody), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(ucPath)
		if err != nil {
			t.Fatal(err)
		}
		stateRoot, err := config.ExternalStateRoot(rOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stateRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		sentPath := filepath.Join(stateRoot, "config-migrated-v3.json")
		rev1 := `{"revision":1,"user_config":{"size":` + strconv.FormatInt(info.Size(), 10) + `,"mtime_ns":` + strconv.FormatInt(info.ModTime().UnixNano(), 10) + `}}`
		if err := os.WriteFile(sentPath, []byte(rev1), 0o600); err != nil {
			t.Fatal(err)
		}
		config.AutoMigratePersonalConfigs(config.AutoMigrateOptions{ResolveOptions: rOpts})
		gotUC, err := os.ReadFile(ucPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(gotUC), "[maldrek.specialists.tier_map.devin]") {
			t.Errorf("expected rev1 sentinel to trigger rev2 upgrade, got:\n%s", string(gotUC))
		}
		gotSent, err := os.ReadFile(sentPath)
		if err != nil || !strings.Contains(string(gotSent), `"revision":2`) {
			t.Errorf("expected sentinel upgraded to revision 2, got %q err=%v", string(gotSent), err)
		}
	})
}

func TestSilentLoadRetiredHarnessesAndAntigravityFile(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
	}
	rOpts := config.ResolveOptions{HomeDir: home, Env: env, Platform: "linux"}
	ucPath, err := config.UserConfigPath(rOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ucBody := "[maldrek]\nprofile = \"standard\"\n\n" +
		"[maldrek.specialists.tier_map.roo]\nflagship = 123\n\n" +
		"[maldrek.specialists.tier_map.gemini]\nflagship = \"old-gem\"\n\n" +
		"[maldrek.specialists.tier_map.windsurf]\nflagship = \"ws-model\"\n"
	if err := os.WriteFile(ucPath, []byte(ucBody), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	projBody := "[maldrek]\nprofile = \"standard\"\nantigravity_file = \"GEMINI.md\"\nharnesses = [\"roo\", \"gemini\", \"windsurf\", \"claude\"]\n"
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(projBody), 0o644); err != nil {
		t.Fatal(err)
	}
	localBody := "[maldrek.specialists.tier_map.roo]\nstandard = \"ignored\"\n"
	if err := os.WriteFile(filepath.Join(repo, config.LocalConfigFilename), []byte(localBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(context.Background(), repo, config.LoadOptions{
		HomeDir:        home,
		Env:            env,
		Platform:       "linux",
		SkipGitContext: true,
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if len(cfg.ConfigWarnings) != 0 {
		t.Errorf("expected zero warnings, got %v", cfg.ConfigWarnings)
	}
	wantHarnesses := []string{"devin", "claude"}
	if !slices.Equal(cfg.Harnesses, wantHarnesses) {
		t.Errorf("harnesses = %v, want %v", cfg.Harnesses, wantHarnesses)
	}
	if _, ok := cfg.Specialists.TierMap["devin"]; !ok {
		t.Errorf("expected windsurf tier_map mapped to devin, got %v", cfg.Specialists.TierMap)
	}
	if _, ok := cfg.Specialists.TierMap["roo"]; ok {
		t.Errorf("expected roo tier_map stripped, got %v", cfg.Specialists.TierMap)
	}
	if _, ok := cfg.Specialists.TierMap["gemini"]; ok {
		t.Errorf("expected gemini tier_map stripped, got %v", cfg.Specialists.TierMap)
	}

	if got, err := config.ValidateCLIHarnessID("windsurf"); err != nil || got != "devin" {
		t.Errorf("ValidateCLIHarnessID(windsurf) = (%q, %v), want (\"devin\", nil)", got, err)
	}
	for _, retired := range []string{"roo", "gemini"} {
		if _, err := config.ValidateCLIHarnessID(retired); err == nil {
			t.Errorf("ValidateCLIHarnessID(%q) expected error, got nil", retired)
		}
	}
	if _, err := config.ValidateCLIHarnessID("unknown-tool"); err == nil {
		t.Errorf("ValidateCLIHarnessID(unknown-tool) expected error, got nil")
	}
}

func TestAutoMigrateV2TierMapExactCaseRejectsUppercaseKeys(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"uppercase_ROO", "ROO"},
		{"uppercase_WINDSURF", "WINDSURF"},
		{"uppercase_CLAUDE", "CLAUDE"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := "[maldrek]\nprofile = \"standard\"\n\n[maldrek.specialists.tier_map." + tc.key + "]\nflagship = \"m\"\n"
			_, err := config.MigrateUserConfigTOML(in, config.UserConfigFilename)
			if err == nil {
				t.Fatalf("MigrateUserConfigTOML(%s) expected error, got nil", tc.key)
			}
			want := "unknown harness \"" + tc.key + "\" in specialists.tier_map"
			if !strings.Contains(err.Error(), want) {
				t.Errorf("MigrateUserConfigTOML(%s) err = %q, want substring %q", tc.key, err.Error(), want)
			}
			if strings.Contains(err.Error(), "altered settings outside retired keys") {
				t.Errorf("MigrateUserConfigTOML(%s) hit reflect.DeepEqual mismatch instead of failing closed: %q", tc.key, err.Error())
			}
		})
	}

	t.Run("lowercase_roo_gemini_windsurf_migrate_cleanly", func(t *testing.T) {
		t.Parallel()
		in := "[maldrek]\nprofile = \"standard\"\n\n" +
			"[maldrek.specialists.tier_map.roo]\nflagship = \"old-roo\"\n\n" +
			"[maldrek.specialists.tier_map.gemini]\nstandard = \"old-gem\"\n\n" +
			"[maldrek.specialists.tier_map.windsurf]\nflagship = \"ws-model\"\n"
		res, err := config.MigrateUserConfigTOML(in, config.UserConfigFilename)
		if err != nil {
			t.Fatalf("MigrateUserConfigTOML: %v", err)
		}
		if strings.Contains(res.Content, "roo") || strings.Contains(res.Content, "gemini") || strings.Contains(res.Content, "windsurf") {
			t.Errorf("expected lowercase retired/alias keys migrated away, got:\n%s", res.Content)
		}
		if !strings.Contains(res.Content, "[maldrek.specialists.tier_map.devin]") {
			t.Errorf("expected windsurf migrated to devin, got:\n%s", res.Content)
		}
	})
}
