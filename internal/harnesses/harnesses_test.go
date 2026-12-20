package harnesses_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
)

func TestCanonicalSpecsMatchConfigValidHarnessesAndMetadata(t *testing.T) {
	t.Parallel()

	ids := harnesses.CanonicalIDs()
	if !slices.Equal(ids, config.ValidHarnesses) {
		t.Fatalf("CanonicalIDs() = %v, want %v", ids, config.ValidHarnesses)
	}
	if len(ids) != 19 {
		t.Fatalf("expected 19 harnesses, got %d", len(ids))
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
		"antigravity": {"plugin", ".gemini/config/plugins/stewardkit", "", "", harnesses.AntigravityMaxRuleBytes, ".gemini/config/skills"},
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
		"windsurf":    {"skills", ".codeium/windsurf/skills", ".windsurf/skills", ".codeium/windsurf/memories/global_rules.md", 0, ""},
		"gemini":      {"skills", ".gemini/skills", "", ".gemini/GEMINI.md", 0, ""},
		"cline":       {"skills", ".cline/skills", "", "", 0, ""},
		"roo":         {"skills", ".roo/skills", "", ".roo/rules/stewardkit.md", 0, ""},
		"amp":         {"skills", ".config/amp/skills", "", ".config/amp/AGENTS.md", 0, ""},
		"kiro":        {"skills", ".kiro/skills", "", ".kiro/steering/stewardkit.md", 0, ""},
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
	if harnesses.AntigravityMaxSuggestedPrompts != 3 {
		t.Errorf("AntigravityMaxSuggestedPrompts = %d, want 3", harnesses.AntigravityMaxSuggestedPrompts)
	}
	if harnesses.KitPluginName != "stewardkit" {
		t.Errorf("KitPluginName = %q, want stewardkit", harnesses.KitPluginName)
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
		".github/instructions/stewardkit.instructions.md",
		"GEMINI.md",
	}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("default RepoManagedTargets paths = %v, want %v", gotPaths, wantPaths)
	}

	wantAgentsHarnesses := []string{
		"antigravity", "codex", "junie", "opencode", "pi", "qwen",
		"deepseek", "goose", "hermes", "cursor", "windsurf", "cline",
		"roo", "amp", "kiro", "factory",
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
	if !slices.Equal(targets[4].Harnesses, []string{"gemini"}) || targets[4].MaxBytes != 0 {
		t.Errorf("GEMINI.md target = %+v, want gemini uncapped", targets[4])
	}

	// Nil config returns empty slice cleanly.
	if got := harnesses.RepoManagedTargets(nil); len(got) != 0 {
		t.Errorf("RepoManagedTargets(nil) = %+v, want empty", got)
	}

	t.Run("DeclarativeRepoTargetsAndAllRepoRuleCandidatesParity", func(t *testing.T) {
		specs := harnesses.AllSpecs()
		if len(specs) != 19 {
			t.Fatalf("expected 19 canonical specs, got %d", len(specs))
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
		if curFresh, ok := harnesses.Lookup("cursor"); !ok || !slices.Equal(curFresh.ExtraRepoRuleRels, []string{".cursor/rules/stewardkit.mdc"}) {
			t.Errorf("mutating Lookup() leaked into package registry: %+v", curFresh)
		}

		wantAll := []string{
			"AGENTS.md",
			"CLAUDE.md",
			".github/copilot-instructions.md",
			".github/instructions/stewardkit.instructions.md",
			".junie/guidelines.md",
			"GEMINI.md",
			".cursor/rules/stewardkit.mdc",
		}
		gotAll := harnesses.AllRepoRuleCandidates()
		if !slices.Equal(gotAll, wantAll) {
			t.Errorf("AllRepoRuleCandidates() = %v, want %v", gotAll, wantAll)
		}
	})
}

func TestRepoManagedTargetsGeminiDeduplicationAndJunieLegacy(t *testing.T) {
	t.Parallel()

	// Solo antigravity with GEMINI.md omits AGENTS.md and keeps byte cap.
	soloAG := &config.Config{Harnesses: []string{"antigravity"}, AntigravityFile: "GEMINI.md"}
	targets := harnesses.RepoManagedTargets(soloAG)
	if len(targets) != 1 || targets[0].RelPath != "GEMINI.md" || targets[0].MaxBytes != harnesses.AntigravityMaxRuleBytes {
		t.Fatalf("solo antigravity GEMINI.md targets = %+v", targets)
	}

	// Antigravity (AGENTS.md) + Gemini (GEMINI.md) stay separate.
	sep := &config.Config{Harnesses: []string{"antigravity", "gemini"}, AntigravityFile: "AGENTS.md"}
	sepTargets := harnesses.RepoManagedTargets(sep)
	if len(sepTargets) != 2 ||
		sepTargets[0].RelPath != "AGENTS.md" || sepTargets[0].MaxBytes != harnesses.AntigravityMaxRuleBytes ||
		sepTargets[1].RelPath != "GEMINI.md" || sepTargets[1].MaxBytes != 0 {
		t.Fatalf("separate antigravity+gemini targets = %+v", sepTargets)
	}

	// Shared GEMINI.md deduplicates and retains 24KB cap in both harness orderings.
	for _, tc := range []struct {
		name  string
		order []string
	}{
		{"antigravity-first", []string{"antigravity", "gemini"}},
		{"gemini-first", []string{"gemini", "antigravity"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := &config.Config{Harnesses: tc.order, AntigravityFile: "GEMINI.md"}
			got := harnesses.RepoManagedTargets(shared)
			if len(got) != 1 {
				t.Fatalf("expected 1 target, got %+v", got)
			}
			if got[0].RelPath != "GEMINI.md" || !slices.Equal(got[0].Harnesses, tc.order) || got[0].MaxBytes != harnesses.AntigravityMaxRuleBytes {
				t.Errorf("got %+v, want GEMINI.md with harnesses=%v maxBytes=%d", got[0], tc.order, harnesses.AntigravityMaxRuleBytes)
			}
		})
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
		"cursor", "windsurf", "cline", "roo", "amp", "kiro", "factory",
	} {
		solo := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{hid}})
		if len(solo) != 1 || solo[0].RelPath != "AGENTS.md" || !slices.Equal(solo[0].Harnesses, []string{hid}) || solo[0].MaxBytes != 0 {
			t.Errorf("solo %s = %+v", hid, solo)
		}
		comb := harnesses.RepoManagedTargets(&config.Config{Harnesses: []string{"antigravity", hid}, AntigravityFile: "AGENTS.md"})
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
	for _, hid := range []string{"opencode", "goose", "amp"} {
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
	assertResolvedGlobalPaths(t, "goose win", "goose", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": appdata},
		Platform: "windows",
	}, filepath.Join(appdata, "Block", "goose", "config", "skills"), filepath.Join(appdata, "Block", "goose", "config", "AGENTS.md"))

	// Windows native drive-letter APPDATA & UNC path accepted; drive-relative / root-relative rejected.
	ocWinDrive := mustResolvePaths(t, "opencode", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"APPDATA": `C:\Users\dev\AppData\Roaming`},
		Platform: "win32",
	})
	if !strings.Contains(ocWinDrive.GlobalDir, `C:\Users\dev\AppData\Roaming`) || !strings.HasSuffix(filepath.ToSlash(ocWinDrive.GlobalDir), "opencode/skills") {
		t.Errorf("opencode win drive = %q", ocWinDrive.GlobalDir)
	}

	for _, badAppData := range []string{"", "relative/dir", `C:relative`, `\rootrel`, "/bad\x00dir"} {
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

	assertResolvedGlobalPaths(t, "hermes win", "hermes", config.ResolveOptions{
		HomeDir:  home,
		Env:      map[string]string{"HERMES_HOME": filepath.Join(appdata, "hermes")},
		Platform: "windows",
	}, filepath.Join(appdata, "hermes", "skills"), filepath.Join(appdata, "hermes", "SOUL.md"))

	// 5. Specialist skill dirs for plugin and dual-root harnesses.
	ag, err := harnesses.ResolvePaths("antigravity", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if ag.GlobalDir != filepath.Join(home, ".gemini", "config", "plugins", "stewardkit") ||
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

	ws, err := harnesses.ResolvePaths("windsurf", config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if ws.GlobalDir != filepath.Join(home, ".codeium", "windsurf", "skills") ||
		ws.GlobalAltDir != filepath.Join(home, ".windsurf", "skills") ||
		ws.GlobalRulesPath != filepath.Join(home, ".codeium", "windsurf", "memories", "global_rules.md") ||
		!slices.Equal(ws.SpecialistSkillDirs, []string{filepath.Join(home, ".codeium", "windsurf", "skills"), filepath.Join(home, ".windsurf", "skills")}) {
		t.Errorf("windsurf paths = %+v", ws)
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

	for _, hid := range []string{"opencode", "goose", "amp"} {
		want := filepath.Join(customHome, ".config", hid, "skills")
		assertResolvedGlobalPaths(t, hid+" external ambient XDG", hid, config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, want, "")
		assertResolvedGlobalPaths(t, hid+" external ambient APPDATA", hid, config.ResolveOptions{HomeDir: customHome, Platform: "windows"}, want, "")
	}

	assertResolvedGlobalPaths(t, "hermes external ambient", "hermes", config.ResolveOptions{HomeDir: customHome, Platform: "linux"}, filepath.Join(customHome, ".hermes", "skills"), "")

	// 2. Escaping symlink and symlink cycle inside customHome are also ignored.
	if runtime.GOOS != "windows" {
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
	assertResolvedGlobalPaths(t, "inside APPDATA", "goose", config.ResolveOptions{HomeDir: customHome, Platform: "windows"}, filepath.Join(insideAppData, "Block", "goose", "config", "skills"), "")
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
		"hermes", "cursor", "cline", "roo", "amp", "kiro", "factory",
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
		"cursor", "cline", "roo", "amp", "kiro", "factory",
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
	if !slices.Contains(winHermes, "hermes") {
		t.Errorf("expected hermes in winHermes = %v", winHermes)
	}
}

func TestDetectGlobalHarnessesDisambiguatesGeminiAndWindsurfDualRoots(t *testing.T) {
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

	// 1. Bare ~/.gemini detects neither Antigravity nor Gemini CLI.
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

	// 3. Gemini-CLI-only markers (dirs: skills, extensions; files: settings.json, GEMINI.md).
	for _, sub := range []string{"skills", "extensions"} {
		h := filepath.Join(tmp, "gem_dir_"+sub)
		if err := os.MkdirAll(filepath.Join(h, ".gemini", sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detect(h); !slices.Equal(got, []string{"gemini"}) {
			t.Errorf("~/.gemini/%s detected %v, want [gemini]", sub, got)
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
		if got := detect(h); !slices.Equal(got, []string{"gemini"}) {
			t.Errorf("~/.gemini/%s detected %v, want [gemini]", file, got)
		}
	}

	// 4. Coexisting Antigravity + Gemini CLI markers detect both in canonical order.
	both := filepath.Join(tmp, "both_gemini")
	if err := os.MkdirAll(filepath.Join(both, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(both, ".gemini", "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detect(both); !slices.Equal(got, []string{"antigravity", "gemini"}) {
		t.Errorf("coexisting detected %v, want [antigravity gemini]", got)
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

	// 6. Windsurf detects from ~/.windsurf or ~/.codeium/windsurf, NOT bare ~/.codeium.
	bareCodeium := filepath.Join(tmp, "bare_codeium")
	if err := os.MkdirAll(filepath.Join(bareCodeium, ".codeium"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detect(bareCodeium); len(got) != 0 {
		t.Errorf("bare ~/.codeium detected %v, want []", got)
	}

	wsAlt := filepath.Join(tmp, "ws_alt")
	if err := os.MkdirAll(filepath.Join(wsAlt, ".windsurf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detect(wsAlt); !slices.Equal(got, []string{"windsurf"}) {
		t.Errorf("~/.windsurf detected %v, want [windsurf]", got)
	}

	wsPrimary := filepath.Join(tmp, "ws_primary")
	if err := os.MkdirAll(filepath.Join(wsPrimary, ".codeium", "windsurf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detect(wsPrimary); !slices.Equal(got, []string{"windsurf"}) {
		t.Errorf("~/.codeium/windsurf detected %v, want [windsurf]", got)
	}
}
