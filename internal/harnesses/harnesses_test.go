package harnesses_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
)

func TestCanonicalSpecsMatchConfigValidHarnessesAndMetadata(t *testing.T) {
	t.Parallel()

	ids := harnesses.CanonicalIDs()
	if !slices.Equal(ids, config.ValidHarnesses) {
		t.Fatalf("CanonicalIDs() = %v, want %v", ids, config.ValidHarnesses)
	}
	if len(ids) != 17 {
		t.Fatalf("expected 17 harnesses, got %d", len(ids))
	}

	all := harnesses.AllSpecs()
	if len(all) != len(ids) {
		t.Fatalf("AllSpecs() len = %d, want %d", len(all), len(ids))
	}

	expected := map[string]struct {
		kind       string
		dirRel     string
		altDirRel  string
		rulesRel   string
		maxBytes   int
		specSkills string
	}{
		"antigravity": {"plugin", ".gemini/config/plugins/maldrek", "", "", harnesses.AntigravityMaxRuleBytes, ".gemini/config/skills"},
		"claude":      {"skills", ".claude/skills", "", ".claude/CLAUDE.md", 0, ""},
		"codex":       {"skills", ".agents/skills", ".codex/skills", ".codex/AGENTS.md", 0, ""},
		"copilot":     {"skills", ".copilot/skills", "", "", 0, ""},
		"junie":       {"skills", ".junie/skills", "", ".junie/AGENTS.md", 0, ""},
		"opencode":    {"skills", ".config/opencode/skills", "", ".config/opencode/AGENTS.md", 0, ""},
		"pi":          {"skills", ".pi/agent/skills", "", ".pi/agent/AGENTS.md", 0, ""},
		"qwen":        {"skills", ".qwen/skills", "", ".qwen/QWEN.md", 0, ""},
		"deepseek":    {"skills", ".dsh/skills", "", ".dsh/AGENTS.md", 0, ""},
		"goose":       {"skills", ".config/goose/skills", "", ".config/goose/AGENTS.md", 0, ""},
		"hermes":      {"skills", ".hermes/skills", "", ".hermes/SOUL.md", 0, ""},
		"cursor":      {"skills", ".cursor/skills", "", "", 0, ""},
		"devin":       {"skills", ".config/devin/skills", "", ".config/devin/AGENTS.md", 0, ""},
		"cline":       {"skills", ".cline/skills", "", "", 0, ""},
		"amp":         {"skills", ".config/amp/skills", "", ".config/amp/AGENTS.md", 0, ""},
		"kiro":        {"skills", ".kiro/skills", "", ".kiro/steering/maldrek.md", 0, ""},
		"factory":     {"skills", ".factory/skills", "", ".factory/AGENTS.md", 0, ""},
	}

	for i, spec := range all {
		if spec.ID != ids[i] {
			t.Errorf("AllSpecs()[%d].ID = %q, want %q", i, spec.ID, ids[i])
		}
		if spec.DisplayName == "" {
			t.Errorf("spec %q has empty DisplayName", spec.ID)
		}
		looked, ok := harnesses.Lookup(spec.ID)
		if !ok || !reflect.DeepEqual(looked, spec) {
			t.Errorf("Lookup(%q) = (%+v, %v), want (%+v, true)", spec.ID, looked, ok, spec)
		}
		want := expected[spec.ID]
		if spec.GlobalKind != want.kind ||
			spec.GlobalDirRel != want.dirRel ||
			spec.GlobalAltDirRel != want.altDirRel ||
			spec.GlobalRulesRel != want.rulesRel ||
			spec.MaxRuleBytes != want.maxBytes ||
			spec.SpecialistSkillsRel != want.specSkills {
			t.Errorf("spec %q mismatch: got %+v, want %+v", spec.ID, spec, want)
		}
	}

	if _, ok := harnesses.Lookup("unknown-agent"); ok {
		t.Error("Lookup(unknown-agent) unexpectedly succeeded")
	}
	if harnesses.AntigravityMaxRuleBytes != 24_000 {
		t.Errorf("AntigravityMaxRuleBytes = %d, want 24000", harnesses.AntigravityMaxRuleBytes)
	}
	if harnesses.AntigravitySkillBodyWarnBytes != 20_000 {
		t.Errorf("AntigravitySkillBodyWarnBytes = %d, want 20000", harnesses.AntigravitySkillBodyWarnBytes)
	}
	if harnesses.AntigravityMaxSkillBodyBytes != 24_000 {
		t.Errorf("AntigravityMaxSkillBodyBytes = %d, want 24000", harnesses.AntigravityMaxSkillBodyBytes)
	}
	if harnesses.AntigravityMaxSuggestedPrompts != 3 {
		t.Errorf("AntigravityMaxSuggestedPrompts = %d, want 3", harnesses.AntigravityMaxSuggestedPrompts)
	}
	if harnesses.KitPluginName != "maldrek" {
		t.Errorf("KitPluginName = %q, want maldrek", harnesses.KitPluginName)
	}
	if len(harnesses.AntigravityPluginAllowedKeys) != 10 || !harnesses.AntigravityPluginAllowedKeys["suggestedPrompts"] {
		t.Errorf("unexpected AntigravityPluginAllowedKeys: %v", harnesses.AntigravityPluginAllowedKeys)
	}
	if len(harnesses.ClaudePluginRequiredKeys) != 1 || !harnesses.ClaudePluginRequiredKeys["name"] {
		t.Errorf("unexpected ClaudePluginRequiredKeys: %v", harnesses.ClaudePluginRequiredKeys)
	}
}

func TestRepoManagedTargetsDefaultAndDeduplication(t *testing.T) {
	t.Parallel()

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}

	targets := harnesses.RepoManagedTargets(cfg)
	gotPaths := make([]string, len(targets))
	for i, tgt := range targets {
		gotPaths[i] = tgt.RelPath
	}
	wantPaths := []string{
		"AGENTS.md",
		"CLAUDE.md",
		".github/copilot-instructions.md",
		".github/instructions/maldrek.instructions.md",
	}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("default RepoManagedTargets paths = %v, want %v", gotPaths, wantPaths)
	}

	wantAgentsHarnesses := []string{
		"antigravity", "codex", "junie", "opencode", "pi", "qwen",
		"deepseek", "goose", "hermes", "cursor", "devin", "cline",
		"amp", "kiro", "factory",
	}
	if !slices.Equal(targets[0].Harnesses, wantAgentsHarnesses) {
		t.Errorf("AGENTS.md harnesses = %v, want %v", targets[0].Harnesses, wantAgentsHarnesses)
	}
	if targets[0].MaxBytes != harnesses.AntigravityMaxRuleBytes {
		t.Errorf("AGENTS.md MaxBytes = %d, want %d", targets[0].MaxBytes, harnesses.AntigravityMaxRuleBytes)
	}
	if targets[3].Kind != harnesses.TargetKindCopilotInstructions {
		t.Errorf("copilot instructions Kind = %q, want %q", targets[3].Kind, harnesses.TargetKindCopilotInstructions)
	}

	// Nil config returns empty slice cleanly.
	if got := harnesses.RepoManagedTargets(nil); len(got) != 0 {
		t.Errorf("RepoManagedTargets(nil) = %+v, want empty", got)
	}

	t.Run("DeclarativeRepoTargetsAndAllRepoRuleCandidatesParity", func(t *testing.T) {
		specs := harnesses.AllSpecs()
		if len(specs) != 17 {
			t.Fatalf("expected 17 canonical specs, got %d", len(specs))
		}
		for _, spec := range specs {
			if len(spec.RepoTargets) == 0 {
				t.Errorf("spec %q missing declarative RepoTargets", spec.ID)
			}
			for _, rt := range spec.RepoTargets {
				if rt.RelPath == "" {
					t.Errorf("spec %q has empty RepoTargetSpec.RelPath", spec.ID)
				}
				if rt.Kind != harnesses.TargetKindRules && rt.Kind != harnesses.TargetKindCopilotInstructions {
					t.Errorf("spec %q has invalid RepoTargetSpec.Kind %q", spec.ID, rt.Kind)
				}
			}
			solo := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{spec.ID}})
			if len(solo) == 0 {
				t.Errorf("spec %q produced zero solo RepoManagedTargets", spec.ID)
			}
		}

		// AllSpecs() and Lookup() return defensive copies of slice fields.
		specs[0].RepoTargets[0].RelPath = "MUTATED.md"
		if cursorSpec, ok := harnesses.Lookup("cursor"); !ok || len(cursorSpec.ExtraRepoRuleRels) == 0 {
			t.Fatalf("expected cursor spec with ExtraRepoRuleRels, got (%+v, %v)", cursorSpec, ok)
		} else {
			cursorSpec.ExtraRepoRuleRels[0] = "MUTATED.mdc"
		}
		if agFresh, ok := harnesses.Lookup("antigravity"); !ok || agFresh.RepoTargets[0].RelPath != "AGENTS.md" {
			t.Errorf("mutating AllSpecs() leaked into package registry: %+v", agFresh)
		}
		if curFresh, ok := harnesses.Lookup("cursor"); !ok || !slices.Equal(curFresh.ExtraRepoRuleRels, []string{".cursor/rules/maldrek.mdc"}) {
			t.Errorf("mutating Lookup() leaked into package registry: %+v", curFresh)
		}

		wantAll := []string{
			"AGENTS.md",
			"CLAUDE.md",
			".github/copilot-instructions.md",
			".github/instructions/maldrek.instructions.md",
			".junie/guidelines.md",
			".cursor/rules/maldrek.mdc",
		}
		gotAll := harnesses.AllRepoRuleCandidates()
		if !slices.Equal(gotAll, wantAll) {
			t.Errorf("AllRepoRuleCandidates() = %v, want %v", gotAll, wantAll)
		}
	})
}

func TestRepoManagedTargetsAntigravityStandardizedAndJunieLegacy(t *testing.T) {
	t.Parallel()

	// Solo antigravity targets AGENTS.md and keeps byte cap.
	soloAG := &config.Config{Harnesses: []string{"antigravity"}}
	targets := harnesses.RepoManagedTargets(soloAG)
	if len(targets) != 1 || targets[0].RelPath != "AGENTS.md" || targets[0].MaxBytes != harnesses.AntigravityMaxRuleBytes {
		t.Fatalf("solo antigravity targets = %+v", targets)
	}

	// Retired harnesses (roo, gemini) produce zero managed targets.
	for _, retired := range []string{"roo", "gemini", "windsurf"} {
		if got := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{retired}}); len(got) != 0 {
			t.Errorf("RepoManagedTargets(%s) = %+v, want empty", retired, got)
		}
	}

	// Junie legacy guidelines only added when enabled.
	junieNoLegacy := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{"junie"}, JunieLegacyGuidelines: false})
	if len(junieNoLegacy) != 1 || junieNoLegacy[0].RelPath != "AGENTS.md" {
		t.Errorf("junie without legacy = %+v", junieNoLegacy)
	}
	junieWithLegacy := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{"junie"}, JunieLegacyGuidelines: true})
	if len(junieWithLegacy) != 2 || junieWithLegacy[0].RelPath != "AGENTS.md" || junieWithLegacy[1].RelPath != ".junie/guidelines.md" {
		t.Errorf("junie with legacy = %+v", junieWithLegacy)
	}

	// Every AGENTS.md-based extended harness works solo and merges with antigravity.
	for _, hid := range []string{
		"opencode", "pi", "qwen", "deepseek", "goose", "hermes",
		"cursor", "devin", "cline", "amp", "kiro", "factory",
	} {
		solo := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{hid}})
		if len(solo) != 1 || solo[0].RelPath != "AGENTS.md" || !slices.Equal(solo[0].Harnesses, []string{hid}) || solo[0].MaxBytes != 0 {
			t.Errorf("solo %s = %+v", hid, solo)
		}
		comb := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{"antigravity", hid}})
		if len(comb) != 1 || comb[0].RelPath != "AGENTS.md" || !slices.Equal(comb[0].Harnesses, []string{"antigravity", hid}) || comb[0].MaxBytes != harnesses.AntigravityMaxRuleBytes {
			t.Errorf("combined antigravity+%s = %+v", hid, comb)
		}
	}
}

func mustResolvePaths(t *testing.T, harnessID string, opts config.ResolveOptions) harnesses.ResolvedPaths {
	t.Helper()
	got, err := harnesses.ResolvePaths(harnessID, opts)
	if err != nil {
		t.Fatalf("ResolvePaths(%s, %+v) error: %v", harnessID, opts, err)
	}
	return got
}

func assertResolvedGlobalPaths(t *testing.T, label, harnessID string, opts config.ResolveOptions, wantDir, wantRules string) harnesses.ResolvedPaths {
	t.Helper()
	got := mustResolvePaths(t, harnessID, opts)
	if got.GlobalDir != wantDir {
		t.Errorf("%s dir = %q, want %q", label, got.GlobalDir, wantDir)
	}
	if wantRules != "" && got.GlobalRulesPath != wantRules {
		t.Errorf("%s rules = %q, want %q", label, got.GlobalRulesPath, wantRules)
	}
	return got
}

func TestResolvePathsCrossOSAndHermesHome(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	realTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		realTmp = tmp
	}
	home := filepath.Join(realTmp, "home")
	xdg := filepath.Join(realTmp, "xdg_config")
	appdata := filepath.Join(realTmp, "AppData", "Roaming")
	hermesCustom := filepath.Join(realTmp, "custom_hermes")

	// 1. POSIX XDG_CONFIG_HOME overrides opencode, goose, amp.
	for _, hid := range []string{"opencode", "goose", "amp", "devin"} {
		wantDir := filepath.Join(xdg, hid, "skills")
		wantRules := filepath.Join(xdg, hid, "AGENTS.md")
		got := assertResolvedGlobalPaths(t, hid+" XDG", hid, config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"XDG_CONFIG_HOME": xdg},
			Platform: "linux",
		}, wantDir, wantRules)
		if !slices.Equal(got.SpecialistSkillDirs, []string{wantDir}) {
			t.Errorf("%s XDG SpecialistSkillDirs = %v, want [%q]", hid, got.SpecialistSkillDirs, wantDir)
		}
	}

	// 2. Relative, NUL, or unset XDG_CONFIG_HOME falls back to home/.config/<harness>.
	for _, env := range []map[string]string{{}, {"XDG_CONFIG_HOME": "relative/xdg"}, {"XDG_CONFIG_HOME": "/bad\x00path"}} {
		assertResolvedGlobalPaths(t, "opencode fallback", "opencode", config.ResolveOptions{
			HomeDir:  home,
			Env:      env,
			Platform: "linux",
		}, filepath.Join(home, ".config", "opencode", "skills"), "")
	}

	// 3. Windows APPDATA for goose (Block/goose/config), opencode, and amp.
	winAppData := appdata
	if runtime.GOOS != "windows" {
		winAppData = `C:\Users\dev\AppData\Roaming`
	}
	gooseWin := mustResolvePaths(t, "goose", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": winAppData},
		Platform: "windows",
	})
	if !strings.Contains(gooseWin.GlobalDir, winAppData) || !strings.HasSuffix(filepath.ToSlash(gooseWin.GlobalDir), "Block/goose/config/skills") {
		t.Errorf("goose win dir = %q, want %s/.../Block/goose/config/skills", gooseWin.GlobalDir, winAppData)
	}
	if !strings.Contains(gooseWin.GlobalRulesPath, winAppData) || !strings.HasSuffix(filepath.ToSlash(gooseWin.GlobalRulesPath), "Block/goose/config/AGENTS.md") {
		t.Errorf("goose win rules = %q, want %s/.../Block/goose/config/AGENTS.md", gooseWin.GlobalRulesPath, winAppData)
	}

	// Windows native drive-letter APPDATA & UNC path accepted; leading '/', drive-relative,
	// root-relative, and incomplete UNC prefixes rejected.
	ocWinDrive := mustResolvePaths(t, "opencode", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": `C:\Users\dev\AppData\Roaming`},
		Platform: "win32",
	})
	if !strings.Contains(ocWinDrive.GlobalDir, `C:\Users\dev\AppData\Roaming`) || !strings.HasSuffix(filepath.ToSlash(ocWinDrive.GlobalDir), "opencode/skills") {
		t.Errorf("opencode win drive = %q", ocWinDrive.GlobalDir)
	}

	for _, badAppData := range []string{
		"",
		"relative/dir",
		"/posix/leading/slash",
		`C:relative`,
		`\rootrel`,
		"/bad\x00dir",
		`\\server`,
		`\\server\\share`,
	} {
		assertResolvedGlobalPaths(t, "amp bad APPDATA", "amp", config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"APPDATA": badAppData},
			Platform: "windows",
		}, filepath.Join(home, ".config", "amp", "skills"), "")
	}

	// 4. Hermes honors HERMES_HOME on POSIX & Windows, else falls back to home/.hermes.
	assertResolvedGlobalPaths(t, "hermes posix", "hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": hermesCustom},
		Platform: "linux",
	}, filepath.Join(hermesCustom, "skills"), filepath.Join(hermesCustom, "SOUL.md"))

	for _, badHermes := range []string{"", "relative/hermes", "/bad\x00hermes"} {
		assertResolvedGlobalPaths(t, "hermes fallback", "hermes", config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"HERMES_HOME": badHermes},
			Platform: "linux",
		}, filepath.Join(home, ".hermes", "skills"), filepath.Join(home, ".hermes", "SOUL.md"))
	}

	winHermesBase := filepath.Join(appdata, "hermes")
	if runtime.GOOS != "windows" {
		winHermesBase = `C:\Users\dev\AppData\Roaming\hermes`
	}
	hermesWin := mustResolvePaths(t, "hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": winHermesBase},
		Platform: "windows",
	})
	if !strings.Contains(hermesWin.GlobalDir, winHermesBase) || !strings.HasSuffix(filepath.ToSlash(hermesWin.GlobalDir), "hermes/skills") {
		t.Errorf("hermes win dir = %q, want %s/.../skills", hermesWin.GlobalDir, winHermesBase)
	}
	if !strings.Contains(hermesWin.GlobalRulesPath, winHermesBase) || !strings.HasSuffix(filepath.ToSlash(hermesWin.GlobalRulesPath), "hermes/SOUL.md") {
		t.Errorf("hermes win rules = %q, want %s/.../SOUL.md", hermesWin.GlobalRulesPath, winHermesBase)
	}

	for _, badWinHermes := range []string{
		"/posix/hermes",
		`C:relative`,
		`\rootrel`,
		`\\server`,
		`\\server\\share`,
	} {
		assertResolvedGlobalPaths(t, "hermes bad win HERMES_HOME", "hermes", config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"HERMES_HOME": badWinHermes},
			Platform: "windows",
		}, filepath.Join(home, ".hermes", "skills"), filepath.Join(home, ".hermes", "SOUL.md"))
	}

	// 5. Specialist skill dirs for plugin and dual-root harnesses.
	ag, err := harnesses.ResolvePaths("antigravity", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if ag.GlobalDir != filepath.Join(home, ".gemini", "config", "plugins", "maldrek") ||
		!slices.Equal(ag.SpecialistSkillDirs, []string{filepath.Join(home, ".gemini", "config", "skills")}) {
		t.Errorf("antigravity paths = %+v", ag)
	}

	codex, err := harnesses.ResolvePaths("codex", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(codex.SpecialistSkillDirs, []string{filepath.Join(home, ".agents", "skills"), filepath.Join(home, ".codex", "skills")}) {
		t.Errorf("codex specialist dirs = %v", codex.SpecialistSkillDirs)
	}

	dvDefault, err := harnesses.ResolvePaths("devin", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if dvDefault.GlobalDir != filepath.Join(home, ".config", "devin", "skills") ||
		dvDefault.GlobalRulesPath != filepath.Join(home, ".config", "devin", "AGENTS.md") ||
		!slices.Equal(dvDefault.SpecialistSkillDirs, []string{filepath.Join(home, ".config", "devin", "skills")}) {
		t.Errorf("devin default linux paths = %+v", dvDefault)
	}
	dvXDG, err := harnesses.ResolvePaths("devin", config.ResolveOptions{HomeDir: home, Env: map[string]string{"XDG_CONFIG_HOME": xdg}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if dvXDG.GlobalDir != filepath.Join(xdg, "devin", "skills") ||
		dvXDG.GlobalRulesPath != filepath.Join(xdg, "devin", "AGENTS.md") {
		t.Errorf("devin XDG linux paths = %+v", dvXDG)
	}
	dvWinFallback, err := harnesses.ResolvePaths("devin", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if dvWinFallback.GlobalDir != filepath.Join(home, ".config", "devin", "skills") ||
		dvWinFallback.GlobalRulesPath != filepath.Join(home, ".config", "devin", "AGENTS.md") {
		t.Errorf("devin windows fallback paths = %+v", dvWinFallback)
	}
	dvWinAppData, err := harnesses.ResolvePaths("devin", config.ResolveOptions{HomeDir: home, Env: map[string]string{"APPDATA": `C:\Users\dev\AppData\Roaming`}, Platform: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dvWinAppData.GlobalDir, `C:\Users\dev\AppData\Roaming`) || !strings.HasSuffix(dvWinAppData.GlobalDir, "skills") {
		t.Errorf("devin windows APPDATA paths = %+v", dvWinAppData)
	}

	// 6. GlobalTargets deduplicates, normalizes case, and rejects unknown IDs.
	gt, err := harnesses.GlobalTargets([]string{"  Claude ", "hermes", "claude"}, config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{},
		Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(gt) != 2 || gt[0].Spec.ID != "claude" || gt[1].Spec.ID != "hermes" {
		t.Errorf("GlobalTargets = %+v", gt)
	}
	if _, err := harnesses.GlobalTargets([]string{"claude", "nonexistent"}, config.ResolveOptions{HomeDir: home, Env: map[string]string{}}); err == nil {
		t.Error("expected GlobalTargets error for unknown harness")
	}
}

func TestResolvePathsAmbientEnvContainedInCustomHomeOnly(t *testing.T) {
	// Not parallel: uses t.Setenv to exercise ambient os.Getenv path.
	tmp := t.TempDir()
	realTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		realTmp = tmp
	}
	customHome := filepath.Join(realTmp, "sandbox_home")
	if err := os.MkdirAll(customHome, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideXDG := filepath.Join(realTmp, "dotfiles", "xdg")
	outsideAppData := filepath.Join(realTmp, "redirected", "AppData", "Roaming")
	outsideHermes := filepath.Join(realTmp, "redirected", "hermes_home")

	// 1. Ambient env pointing outside customHome is ignored.
	t.Setenv("XDG_CONFIG_HOME", outsideXDG)
	t.Setenv("HERMES_HOME", outsideHermes)
	t.Setenv("APPDATA", outsideAppData)

	for _, hid := range []string{"opencode", "goose", "amp", "devin"} {
		want := filepath.Join(customHome, ".config", hid, "skills")
		assertResolvedGlobalPaths(t, hid+" external ambient XDG", hid, config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, want, "")
		assertResolvedGlobalPaths(t, hid+" external ambient APPDATA", hid, config.ResolveOptions{HomeDir: customHome, Platform: "windows"}, want, "")
	}

	assertResolvedGlobalPaths(t, "hermes external ambient", "hermes", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(customHome, ".hermes", "skills"), "")

	// 2. Escaping symlink and symlink cycle inside customHome are also ignored.
	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(outsideXDG, 0o755); err != nil {
			t.Fatal(err)
		}
		escLink := filepath.Join(customHome, "xdg_link")
		if err := os.Symlink(outsideXDG, escLink); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", escLink)
		assertResolvedGlobalPaths(t, "escaping symlink XDG", "opencode", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(customHome, ".config", "opencode", "skills"), "")

		cycA := filepath.Join(customHome, "cyc_a")
		cycB := filepath.Join(customHome, "cyc_b")
		if err := os.Symlink(cycB, cycA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(cycA, cycB); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", cycA)
		t.Setenv("HERMES_HOME", cycA)
		assertResolvedGlobalPaths(t, "cyclic XDG", "goose", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(customHome, ".config", "goose", "skills"), "")
		assertResolvedGlobalPaths(t, "cyclic HERMES_HOME", "hermes", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(customHome, ".hermes", "skills"), "")

		// Cyclic HomeDir itself fails closed.
		if _, err := harnesses.ResolvePaths("claude", config.ResolveOptions{HomeDir: cycA}); err == nil {
			t.Error("expected cyclic HomeDir to fail closed")
		}
	}

	// 3. Ambient env strictly inside customHome IS honored.
	insideXDG := filepath.Join(customHome, "custom_xdg")
	insideAppData := filepath.Join(customHome, "Roaming")
	insideHermes := filepath.Join(customHome, "my_hermes")
	t.Setenv("XDG_CONFIG_HOME", insideXDG)
	t.Setenv("APPDATA", insideAppData)
	t.Setenv("HERMES_HOME", insideHermes)

	assertResolvedGlobalPaths(t, "inside XDG", "opencode", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(insideXDG, "opencode", "skills"), "")
	if runtime.GOOS == "windows" {
		assertResolvedGlobalPaths(t, "inside APPDATA", "goose", config.ResolveOptions{HomeDir: customHome, Platform: "windows"}, filepath.Join(insideAppData, "Block", "goose", "config", "skills"), "")
	} else {
		// On POSIX hosts, POSIX APPDATA is rejected under simulated Platform: "windows".
		assertResolvedGlobalPaths(t, "inside APPDATA POSIX rejected on windows", "goose", config.ResolveOptions{HomeDir: customHome, Platform: "windows"}, filepath.Join(customHome, ".config", "goose", "skills"), "")
	}
	assertResolvedGlobalPaths(t, "inside HERMES_HOME", "hermes", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(insideHermes, "skills"), "")

	// 4. Explicit Env map is always honored even outside customHome.
	assertResolvedGlobalPaths(t, "explicit Env", "opencode", config.ResolveOptions{
		HomeDir:  customHome,
		Env:      map[string]string{"XDG_CONFIG_HOME": outsideXDG},
		Platform: "linux",
	}, filepath.Join(outsideXDG, "opencode", "skills"), "")
}

func TestDetectGlobalHarnessesRespectsXDGAppDataHermesAndNeverCreatesDirs(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	emptyHome := filepath.Join(tmp, "empty")
	if err := os.MkdirAll(emptyHome, 0o755); err != nil {
		t.Fatal(err)
	}
	detectedEmpty, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{
		HomeDir:  emptyHome,
		Env:      map[string]string{},
		Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(detectedEmpty) != 0 {
		t.Errorf("empty home detected = %v, want []", detectedEmpty)
	}
	entries, err := os.ReadDir(emptyHome)
	if err != nil || len(entries) != 0 {
		t.Errorf("DetectGlobalHarnesses mutated emptyHome: entries=%v err=%v", entries, err)
	}

	home := filepath.Join(tmp, "populated")
	xdg := filepath.Join(tmp, "xdg")
	appdata := filepath.Join(tmp, "appdata")
	hermesCustom := filepath.Join(tmp, "hermes_custom")

	dirs := []string{
		filepath.Join(home, ".gemini", "config"),
		filepath.Join(home, ".codex"),
		filepath.Join(home, ".pi"),
		filepath.Join(home, ".dsh"),
		filepath.Join(home, ".cursor"),
		filepath.Join(home, ".cline"),
		filepath.Join(home, ".roo"),
		filepath.Join(home, ".kiro"),
		filepath.Join(home, ".factory"),
		filepath.Join(xdg, "opencode"),
		filepath.Join(xdg, "amp"),
		filepath.Join(appdata, "Block", "goose", "config"),
		filepath.Join(appdata, "amp"),
		hermesCustom,
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		// Broken symlink for ~/.claude must be safely ignored.
		if err := os.Symlink(filepath.Join(tmp, "nonexistent_claude"), filepath.Join(home, ".claude")); err != nil {
			t.Fatal(err)
		}
	}

	linuxDetected, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": xdg, "HERMES_HOME": hermesCustom},
		Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantLinux := []string{
		"antigravity", "codex", "opencode", "pi", "deepseek",
		"hermes", "cursor", "cline", "amp", "kiro", "factory",
	}
	if !slices.Equal(linuxDetected, wantLinux) {
		t.Errorf("linux detected = %v, want %v", linuxDetected, wantLinux)
	}

	winDetected, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": appdata},
		Platform: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantWin := []string{
		"antigravity", "codex", "pi", "deepseek", "goose",
		"cursor", "cline", "amp", "kiro", "factory",
	}
	if runtime.GOOS != "windows" {
		// POSIX APPDATA path is rejected under simulated Platform: "windows".
		wantWin = []string{
			"antigravity", "codex", "pi", "deepseek",
			"cursor", "cline", "kiro", "factory",
		}
	}
	if !slices.Equal(winDetected, wantWin) {
		t.Errorf("win detected = %v, want %v", winDetected, wantWin)
	}

	winHermes, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": appdata, "HERMES_HOME": hermesCustom},
		Platform: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && !slices.Contains(winHermes, "hermes") {
		t.Errorf("expected hermes in winHermes = %v", winHermes)
	}
	if runtime.GOOS != "windows" && slices.Contains(winHermes, "hermes") {
		t.Errorf("expected POSIX HERMES_HOME to be rejected under simulated Platform: windows, got %v", winHermes)
	}

	t.Run("explicit_env_home_isolation_and_custom_home_masking", func(t *testing.T) {
		t.Parallel()

		envHome := filepath.Join(t.TempDir(), "env-home")
		sandbox := filepath.Join(t.TempDir(), "sandbox-home")
		outsideXDG := filepath.Join(t.TempDir(), "outside-xdg")
		for _, dir := range []string{envHome, sandbox, outsideXDG} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		envClaude := filepath.Join(envHome, ".claude", "skills")
		if err := os.MkdirAll(envClaude, 0o755); err != nil {
			t.Fatal(err)
		}

		// (a) HomeDir: "" + explicit Env resolves strictly inside envHome (not host os.UserHomeDir()).
		envMap := map[string]string{"HOME": envHome, "USERPROFILE": envHome}
		gotPaths, err := harnesses.ResolvePaths("claude", config.ResolveOptions{Env: envMap, Platform: "linux"})
		if err != nil {
			t.Fatalf("ResolvePaths(empty HomeDir, explicit Env): %v", err)
		}
		resolvedEnvHome, err := filepath.EvalSymlinks(envHome)
		if err != nil {
			resolvedEnvHome = envHome
		}
		if want := filepath.Join(resolvedEnvHome, ".claude", "skills"); gotPaths.GlobalDir != want {
			t.Errorf("ResolvePaths GlobalDir = %q, want %q", gotPaths.GlobalDir, want)
		}
		detected, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{Env: envMap, Platform: "linux"})
		if err != nil {
			t.Fatalf("DetectGlobalHarnesses(empty HomeDir, explicit Env): %v", err)
		}
		if !slices.Contains(detected, "claude") {
			t.Errorf("expected claude detected under envHome, got %v", detected)
		}

		// (b) Custom HomeDir differing from envHome masks outside XDG_CONFIG_HOME.
		resolvedSandbox, err := filepath.EvalSymlinks(sandbox)
		if err != nil {
			resolvedSandbox = sandbox
		}
		gotMasked, err := harnesses.ResolvePaths("opencode", config.ResolveOptions{
			HomeDir: sandbox,
			Env: map[string]string{
				"HOME":            envHome,
				"USERPROFILE":     envHome,
				"XDG_CONFIG_HOME": outsideXDG,
			},
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ResolvePaths(custom HomeDir, outside XDG): %v", err)
		}
		if want := filepath.Join(resolvedSandbox, ".config", "opencode", "skills"); gotMasked.GlobalDir != want {
			t.Errorf("masked opencode GlobalDir = %q, want %q", gotMasked.GlobalDir, want)
		}
	})
}

func TestDetectGlobalHarnessesAntigravitySpecificityAndDevinLegacyRoots(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	detect := func(home string) []string {
		t.Helper()
		got, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{},
			Platform: "linux",
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// 1. Bare ~/.gemini does NOT trigger Antigravity (gemini CLI is retired).
	bare := filepath.Join(tmp, "bare_gemini")
	if err := os.MkdirAll(filepath.Join(bare, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detect(bare); len(got) != 0 {
		t.Errorf("bare ~/.gemini detected %v, want []", got)
	}

	// 2. Antigravity-only subdirs (~/.gemini/config or ~/.gemini/antigravity).
	for _, sub := range []string{"config", "antigravity"} {
		h := filepath.Join(tmp, "ag_"+sub)
		if err := os.MkdirAll(filepath.Join(h, ".gemini", sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detect(h); !slices.Equal(got, []string{"antigravity"}) {
			t.Errorf("~/.gemini/%s detected %v, want [antigravity]", sub, got)
		}
	}

	// 3. Gemini-CLI-only markers (dirs: skills, extensions; files: settings.json, GEMINI.md) trigger neither.
	for _, sub := range []string{"skills", "extensions"} {
		h := filepath.Join(tmp, "gem_dir_"+sub)
		if err := os.MkdirAll(filepath.Join(h, ".gemini", sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detect(h); len(got) != 0 {
			t.Errorf("~/.gemini/%s detected %v, want []", sub, got)
		}
	}
	for _, file := range []string{"settings.json", "GEMINI.md"} {
		h := filepath.Join(tmp, "gem_file_"+strings.ReplaceAll(file, ".", "_"))
		if err := os.MkdirAll(filepath.Join(h, ".gemini"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(h, ".gemini", file), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := detect(h); len(got) != 0 {
			t.Errorf("~/.gemini/%s detected %v, want []", file, got)
		}
	}

	// 4. Coexisting Antigravity + Gemini CLI markers detect only antigravity.
	both := filepath.Join(tmp, "both_gemini")
	if err := os.MkdirAll(filepath.Join(both, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(both, ".gemini", "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detect(both); !slices.Equal(got, []string{"antigravity"}) {
		t.Errorf("coexisting detected %v, want [antigravity]", got)
	}

	// 5. Broken symlinks for all Antigravity/Gemini markers are safely ignored.
	if runtime.GOOS != "windows" {
		broken := filepath.Join(tmp, "broken_gemini")
		if err := os.MkdirAll(filepath.Join(broken, ".gemini"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"config", "antigravity", "skills", "extensions", "settings.json", "GEMINI.md"} {
			if err := os.Symlink(filepath.Join(tmp, "missing_"+name), filepath.Join(broken, ".gemini", name)); err != nil {
				t.Fatal(err)
			}
		}
		if got := detect(broken); len(got) != 0 {
			t.Errorf("broken symlinks detected %v, want []", got)
		}
	}

	// 6. Devin Desktop detects from ~/.config/devin, ~/.devin, ~/.windsurf, or ~/.codeium/windsurf, NOT bare ~/.codeium.
	bareCodeium := filepath.Join(tmp, "bare_codeium")
	if err := os.MkdirAll(filepath.Join(bareCodeium, ".codeium"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detect(bareCodeium); len(got) != 0 {
		t.Errorf("bare ~/.codeium detected %v, want []", got)
	}

	for name, relParts := range map[string][]string{
		"devin_config":    {".config", "devin"},
		"devin_dot":       {".devin"},
		"windsurf_legacy": {".windsurf"},
		"codeium_ws":      {".codeium", "windsurf"},
	} {
		h := filepath.Join(tmp, name)
		parts := append([]string{h}, relParts...)
		if err := os.MkdirAll(filepath.Join(parts...), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detect(h); !slices.Equal(got, []string{"devin"}) {
			t.Errorf("%v detected %v, want [devin]", relParts, got)
		}
	}
}

func TestResolveSpecPathsPlatformNormalization(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	localAppData := filepath.Join(home, "AppData", "Roaming")
	if runtime.GOOS == "windows" {
		// Ensure absolute Windows path.
		localAppData = filepath.Clean(localAppData)
	}
	for _, plat := range []string{"windows", "win32", " Windows ", "WIN32"} {
		res, err := harnesses.ResolvePaths("opencode", config.ResolveOptions{
			HomeDir:  home,
			Env:      map[string]string{"APPDATA": `C:\Users\dev\AppData\Roaming`},
			Platform: plat,
		})
		if err != nil {
			t.Fatalf("ResolvePaths(opencode, plat=%q) error: %v", plat, err)
		}
		if !strings.Contains(res.GlobalDir, `C:\Users\dev\AppData\Roaming`) {
			t.Errorf("ResolvePaths(opencode, plat=%q).GlobalDir = %q, want APPDATA path", plat, res.GlobalDir)
		}
	}
	_ = localAppData
}

func TestHarnessesCrossOSPlatformDispatchAndEqualResolvedPath(t *testing.T) {
	home := t.TempDir()
	malformedWinPaths := []string{"C:relative", `\rootrel`, `\\server`, "relative/dir"}

	// opencode on simulated linux: reject Windows drive path on POSIX hosts, accept valid Windows-host path on Windows hosts.
	resLinux, err := harnesses.ResolvePaths("opencode", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": `C:\Windows\Only`},
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(opencode, linux) error: %v", err)
	}
	if runtime.GOOS == "windows" {
		if filepath.ToSlash(resLinux.GlobalDir) != "C:/Windows/Only/opencode/skills" {
			t.Errorf("opencode(linux, windows host) = %q, want C:/Windows/Only/opencode/skills", resLinux.GlobalDir)
		}
		for _, bad := range malformedWinPaths {
			resBad, badErr := harnesses.ResolvePaths("opencode", config.ResolveOptions{
				HomeDir:  home,
				Env:      map[string]string{"XDG_CONFIG_HOME": bad},
				Platform: "linux",
			})
			if badErr != nil {
				t.Fatalf("ResolvePaths(opencode, linux, bad=%q) error: %v", bad, badErr)
			}
			if strings.Contains(resBad.GlobalDir, bad) || !strings.HasSuffix(filepath.ToSlash(resBad.GlobalDir), "/.config/opencode/skills") {
				t.Errorf("opencode(linux, bad=%q) = %q, want fallback under .config/opencode/skills", bad, resBad.GlobalDir)
			}
		}
	} else {
		if strings.Contains(resLinux.GlobalDir, `C:\Windows\Only`) || !strings.HasSuffix(filepath.ToSlash(resLinux.GlobalDir), "/.config/opencode/skills") {
			t.Errorf("opencode(linux) = %q, want fallback under .config/opencode/skills", resLinux.GlobalDir)
		}
	}
	resOpencodePosix, err := harnesses.ResolvePaths("opencode", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": "/opt/xdg-opencode"},
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(opencode, linux, posix path) error: %v", err)
	}
	if filepath.ToSlash(resOpencodePosix.GlobalDir) != "/opt/xdg-opencode/opencode/skills" {
		t.Errorf("opencode(linux, posix path) = %q, want /opt/xdg-opencode/opencode/skills", resOpencodePosix.GlobalDir)
	}
	resOpencodeWinReject, err := harnesses.ResolvePaths("opencode", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": "/tmp/posix-appdata"},
		Platform: "windows",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(opencode, windows, posix path) error: %v", err)
	}
	if strings.Contains(filepath.ToSlash(resOpencodeWinReject.GlobalDir), "/tmp/posix-appdata") ||
		!strings.HasSuffix(filepath.ToSlash(resOpencodeWinReject.GlobalDir), "/.config/opencode/skills") {
		t.Errorf("opencode(windows, posix path) = %q, want fallback under .config/opencode/skills", resOpencodeWinReject.GlobalDir)
	}

	// hermes on simulated linux: reject Windows drive path on POSIX hosts, accept valid Windows-host path on Windows hosts.
	hermesWin, err := harnesses.ResolvePaths("hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": `C:\Hermes\Win`},
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(hermes, linux, win path) error: %v", err)
	}
	if runtime.GOOS == "windows" {
		if filepath.ToSlash(hermesWin.GlobalDir) != "C:/Hermes/Win/skills" {
			t.Errorf("hermes(linux, windows host) = %q, want C:/Hermes/Win/skills", hermesWin.GlobalDir)
		}
		for _, bad := range malformedWinPaths {
			hermesBad, badErr := harnesses.ResolvePaths("hermes", config.ResolveOptions{
				HomeDir:  home,
				Env:      map[string]string{"HERMES_HOME": bad},
				Platform: "linux",
			})
			if badErr != nil {
				t.Fatalf("ResolvePaths(hermes, linux, bad=%q) error: %v", bad, badErr)
			}
			if strings.Contains(hermesBad.GlobalDir, bad) || !strings.HasSuffix(filepath.ToSlash(hermesBad.GlobalDir), "/.hermes/skills") {
				t.Errorf("hermes(linux, bad=%q) = %q, want fallback under .hermes/skills", bad, hermesBad.GlobalDir)
			}
		}
	} else {
		if strings.Contains(hermesWin.GlobalDir, `C:\Hermes\Win`) || !strings.HasSuffix(filepath.ToSlash(hermesWin.GlobalDir), "/.hermes/skills") {
			t.Errorf("hermes(linux) = %q, want fallback under .hermes/skills", hermesWin.GlobalDir)
		}
	}
	hermesGood, err := harnesses.ResolvePaths("hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": "/opt/hermes"},
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(hermes, linux, posix path) error: %v", err)
	}
	if filepath.ToSlash(hermesGood.GlobalDir) != "/opt/hermes/skills" {
		t.Errorf("hermes(linux) = %q, want /opt/hermes/skills", hermesGood.GlobalDir)
	}
	hermesWinReject, err := harnesses.ResolvePaths("hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": "/tmp/posix-hermes"},
		Platform: "windows",
	})
	if err != nil {
		t.Fatalf("ResolvePaths(hermes, windows, posix path) error: %v", err)
	}
	if strings.Contains(filepath.ToSlash(hermesWinReject.GlobalDir), "/tmp/posix-hermes") ||
		!strings.HasSuffix(filepath.ToSlash(hermesWinReject.GlobalDir), "/.hermes/skills") {
		t.Errorf("hermes(windows, posix path) = %q, want fallback under .hermes/skills", hermesWinReject.GlobalDir)
	}

	// Case-insensitive equalResolvedPath under simulated Platform="windows" vs "linux".
	realHome, err := os.UserHomeDir()
	if err == nil && realHome != "" {
		altHome := strings.ToUpper(realHome)
		if altHome == realHome {
			altHome = strings.ToLower(realHome)
		}
		if altHome != realHome {
			if _, statErr := os.Stat(altHome); statErr == nil {
				outsideWin := `C:\Other\AppData`
				t.Setenv("APPDATA", outsideWin)
				resWin, wErr := harnesses.ResolvePaths("opencode", config.ResolveOptions{
					HomeDir:  altHome,
					Platform: "windows",
				})
				if wErr != nil {
					t.Fatalf("ResolvePaths(opencode, windows, case-varied HomeDir) error: %v", wErr)
				}
				if !strings.HasPrefix(strings.ToLower(resWin.GlobalDir), strings.ToLower(outsideWin)) {
					t.Errorf("opencode(windows, case-varied HomeDir) = %q, want ambient APPDATA %q", resWin.GlobalDir, outsideWin)
				}
			}
		}
	}
}
