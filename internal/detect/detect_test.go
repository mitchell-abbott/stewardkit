package detect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func mustWriteFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func runGitCmd(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", cmdArgs...)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func snapshotTree(t *testing.T, root string) map[string]struct {
	kind string
	size int64
} {
	t.Helper()
	snap := make(map[string]struct {
		kind string
		size int64
	})
	var walk func(cur string)
	walk = func(cur string) {
		entries, err := os.ReadDir(cur)
		if err != nil {
			t.Fatalf("readdir %s: %v", cur, err)
		}
		for _, e := range entries {
			if e.Name() == ".git" {
				continue
			}
			full := filepath.Join(cur, e.Name())
			info, err := os.Lstat(full)
			if err != nil {
				t.Fatalf("lstat %s: %v", full, err)
			}
			rel, err := filepath.Rel(root, full)
			if err != nil {
				t.Fatalf("rel %s: %v", full, err)
			}
			rel = filepath.ToSlash(rel)
			if info.Mode()&os.ModeSymlink != 0 {
				snap[rel] = struct {
					kind string
					size int64
				}{kind: "symlink", size: info.Size()}
				continue
			}
			if info.IsDir() {
				walk(full)
				continue
			}
			snap[rel] = struct {
				kind string
				size int64
			}{kind: "file", size: info.Size()}
		}
	}
	walk(root)
	return snap
}

func TestDetectRepoOnboardingFullPolyglot(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 1 specialist skill + 1 managed skill (managed must NOT be counted)
	mustWriteFile(
		t,
		filepath.Join(home, ".gemini", "config", "skills", "engineering-backend-architect", "SKILL.md"),
		"---\nname: agency-backend-architect\ndescription: Backend architecture\n---\n# Skill\n",
	)
	mustWriteFile(
		t,
		filepath.Join(home, ".claude", "skills", "steward-sweep", "SKILL.md"),
		"---\nname: steward-sweep\ndescription: Managed sweep\n---\n# Managed\n",
	)

	repo := filepath.Join(tmp, "polyglot_repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	agentsContent := "# Team Rules\n\n" + startMarker + "\nmanaged\n" + endMarker + "\n"
	geminiContent := "# Gemini Project Instructions\n"
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), agentsContent)
	mustWriteFile(t, filepath.Join(repo, "GEMINI.md"), geminiContent)
	mustWriteFile(t, filepath.Join(repo, "README.md"), "# Polyglot Repo\n")
	mustWriteFile(t, filepath.Join(repo, ".gitignore"), "__pycache__/\n")
	mustWriteFile(t, filepath.Join(repo, ".github", "workflows", "ci.yml"), "name: CI\n")

	// Multi-language tests: Python, Go, Rust, TypeScript
	mustWriteFile(t, filepath.Join(repo, "tests", "test_core.py"), "def test_ok():\n    assert True\n")
	mustWriteFile(t, filepath.Join(repo, "pkg", "math", "math_test.go"), "package math\nfunc TestAdd(t *testing.T) {}\n")
	mustWriteFile(t, filepath.Join(repo, "crates", "engine", "tests", "engine_test.rs"), "#[test]\nfn it_works() {}\n")
	mustWriteFile(t, filepath.Join(repo, "web", "src", "app.test.ts"), "test('renders', () => {});\n")

	// Symlink fixtures pointing outside repo (must NEVER be followed)
	outside := filepath.Join(tmp, "outside")
	outsideRule := filepath.Join(outside, "secret_claude.md")
	mustWriteFile(t, outsideRule, "# OUTSIDE SECRET\n")
	outsideTests := filepath.Join(outside, "outside_tests")
	mustWriteFile(t, filepath.Join(outsideTests, "test_escape.py"), "def test_escape():\n    pass\n")
	_ = os.Symlink(outsideRule, filepath.Join(repo, "CLAUDE.md"))
	_ = os.Symlink(outsideTests, filepath.Join(repo, "linked_tests"))

	// Git repo with non-main default branch 'master' and 2 distinct authors
	runGitCmd(t, repo, nil, "init", "-b", "master")
	runGitCmd(t, repo, nil, "config", "commit.gpgsign", "false")
	runGitCmd(t, repo, nil, "add", "-A")
	runGitCmd(t, repo, []string{
		"GIT_AUTHOR_NAME=Alice",
		"GIT_AUTHOR_EMAIL=alice@example.com",
		"GIT_COMMITTER_NAME=Alice",
		"GIT_COMMITTER_EMAIL=alice@example.com",
	}, "commit", "-m", "initial commit by alice")
	mustWriteFile(t, filepath.Join(repo, "README.md"), "# Polyglot Repo\n\nUpdated.\n")
	runGitCmd(t, repo, nil, "add", "README.md")
	runGitCmd(t, repo, []string{
		"GIT_AUTHOR_NAME=Bob",
		"GIT_AUTHOR_EMAIL=bob@example.com",
		"GIT_COMMITTER_NAME=Bob",
		"GIT_COMMITTER_EMAIL=bob@example.com",
	}, "commit", "-m", "docs update by bob")

	beforeSnap := snapshotTree(t, repo)
	report, err := DetectRepoOnboarding(context.Background(), repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding failed: %v", err)
	}
	afterSnap := snapshotTree(t, repo)

	if !reflect.DeepEqual(beforeSnap, afterSnap) {
		t.Fatalf("DetectRepoOnboarding modified repository tree!\nbefore=%v\nafter=%v", beforeSnap, afterSnap)
	}
	if _, err := os.Lstat(filepath.Join(repo, config.ConfigFilename)); err == nil {
		t.Fatal("DetectRepoOnboarding must not create .stewardkit.toml")
	}

	if !report.IsGitRepo || report.DefaultBranch != "master" || report.CommitCount != 2 || report.AuthorCount != 2 {
		t.Fatalf("unexpected git fields: %+v", report)
	}
	if !report.HasWorkflows || report.HasCodeowners || !report.TeamDetected || !report.HasReadme {
		t.Fatalf("unexpected repo flags: %+v", report)
	}
	if report.HasStewardkitConfig || report.HasLocalConfig || report.GitignoreHasLocalConfig {
		t.Fatalf("unexpected config/gitignore flags: %+v", report)
	}
	wantDocs := map[string]bool{
		"intent":       false,
		"how_it_works": false,
		"tests":        false,
		"findings":     false,
		"nits_dir":     false,
	}
	if !reflect.DeepEqual(report.ExistingDocs, wantDocs) {
		t.Fatalf("ExistingDocs = %v, want %v", report.ExistingDocs, wantDocs)
	}

	// Rule files: AGENTS.md (markers=true), GEMINI.md (markers=false); symlinked CLAUDE.md skipped!
	rulesByPath := make(map[string]ExistingRuleFile)
	for _, rf := range report.ExistingRuleFiles {
		rulesByPath[rf.Path] = rf
	}
	if len(rulesByPath) != 2 || !rulesByPath["AGENTS.md"].HasManagedMarkers || rulesByPath["GEMINI.md"].HasManagedMarkers {
		t.Fatalf("unexpected existing rule files: %+v", report.ExistingRuleFiles)
	}
	if rulesByPath["AGENTS.md"].Bytes != int64(len(agentsContent)) {
		t.Fatalf("AGENTS.md bytes = %d, want %d", rulesByPath["AGENTS.md"].Bytes, len(agentsContent))
	}

	// Harnesses & specialist skills
	if !slices.Contains(report.InstalledHarnesses, "antigravity") || !slices.Contains(report.InstalledHarnesses, "claude") {
		t.Fatalf("InstalledHarnesses = %v, want antigravity & claude", report.InstalledHarnesses)
	}
	if report.SpecialistSkillCount != 1 {
		t.Fatalf("SpecialistSkillCount = %d, want 1", report.SpecialistSkillCount)
	}

	// Universal test discovery
	if report.DetectedTestFiles != 4 {
		t.Fatalf("DetectedTestFiles = %d, want 4", report.DetectedTestFiles)
	}
	wantLangs := []string{"Python", "JS/TS/TSX", "Go", "Rust"}
	if !reflect.DeepEqual(report.DetectedLanguages, wantLangs) {
		t.Fatalf("DetectedLanguages = %v, want %v", report.DetectedLanguages, wantLangs)
	}
	if len(report.DetectedCompanionFormats) != 0 {
		t.Fatalf("DetectedCompanionFormats = %v, want empty", report.DetectedCompanionFormats)
	}
	wantRoots := []string{"crates/engine/tests", "pkg", "tests", "web"}
	if !reflect.DeepEqual(report.DetectedTestRoots, wantRoots) {
		t.Fatalf("DetectedTestRoots = %v, want %v", report.DetectedTestRoots, wantRoots)
	}
	if report.ScanTruncated {
		t.Fatal("expected ScanTruncated == false")
	}

	// Recommendations
	if report.RecommendedProfile != "standard" || !report.RecommendedTeam ||
		report.RecommendedAntigravityFile != "GEMINI.md" || report.RecommendedDefaultBranch != "master" {
		t.Fatalf("unexpected recommendations: %+v", report)
	}
	for _, wantFlag := range []string{
		"--team", "--update-gitattributes", "--antigravity-file", "GEMINI.md",
		"--default-branch", "master", "--test-roots", "--update-gitignore", "--scaffold-docs",
	} {
		if !slices.Contains(report.RecommendedFlags, wantFlag) {
			t.Errorf("missing recommended flag %q in %v", wantFlag, report.RecommendedFlags)
		}
	}
	if !strings.HasPrefix(report.RecommendedCommand, "stewardkit init ") {
		t.Fatalf("unexpected recommended command: %q", report.RecommendedCommand)
	}

	// Verify exact JSON schema parity with `stewardkit init --detect --json`
	rawJSON, err := json.Marshal(report.ToJSONPayload())
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	requiredKeys := []string{
		"ok", "detect", "repo", "is_git_repo", "default_branch", "commit_count",
		"author_count", "has_codeowners", "has_workflows", "has_gitattributes",
		"team_detected", "has_stewardkit_config", "has_local_config",
		"existing_rule_files", "has_readme", "existing_docs",
		"gitignore_has_local_config", "installed_harnesses", "specialist_skill_count",
		"detected_test_roots", "detected_languages", "detected_companion_formats",
		"detected_test_files", "unsupported_test_files", "scan_truncated",
		"recommended_profile", "recommended_team", "recommended_antigravity_file",
		"recommended_default_branch", "recommended_test_roots",
		"recommended_flags", "recommended_command",
	}
	if len(decoded) != len(requiredKeys) {
		t.Fatalf("JSON key count = %d, want %d; decoded=%v", len(decoded), len(requiredKeys), decoded)
	}
	for _, k := range requiredKeys {
		v, ok := decoded[k]
		if !ok {
			t.Errorf("missing JSON key %q", k)
		}
		if v == nil {
			t.Errorf("JSON key %q serialized as null", k)
		}
	}
	if decoded["ok"] != true || decoded["detect"] != true {
		t.Fatalf("expected ok=true, detect=true, got %v / %v", decoded["ok"], decoded["detect"])
	}

	// When .gitignore contains .stewardkit.local.toml, --update-gitignore is omitted
	mustWriteFile(t, filepath.Join(repo, ".gitignore"), "__pycache__/\n"+config.LocalConfigFilename+"\n")
	reportGI, err := DetectRepoOnboarding(context.Background(), repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !reportGI.GitignoreHasLocalConfig {
		t.Fatal("expected GitignoreHasLocalConfig == true")
	}
	if slices.Contains(reportGI.RecommendedFlags, "--update-gitignore") {
		t.Fatalf("expected --update-gitignore to be omitted, got %v", reportGI.RecommendedFlags)
	}

	// Non-existent repo and regular-file repo return DetectError
	var detErr *DetectError
	if _, err := DetectRepoOnboarding(context.Background(), filepath.Join(tmp, "does_not_exist"), Options{HomeDir: home}); !errors.As(err, &detErr) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("expected DetectError(does not exist), got %v", err)
	}
	regFile := filepath.Join(tmp, "not_a_dir.txt")
	mustWriteFile(t, regFile, "hello\n")
	if _, err := DetectRepoOnboarding(context.Background(), regFile, Options{HomeDir: home}); !errors.As(err, &detErr) || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected DetectError(not a directory), got %v", err)
	}
}

func TestDetectAll27LanguagesAndUnsupported(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "all_langs")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	fixtures := map[string]string{
		"py/test_a.py":                      "def test_a(): pass\n",
		"js/app.spec.tsx":                   "test('x', () => {})\n",
		"go/a_test.go":                      "package a\n",
		"rust/src/lib.rs":                   "#[cfg(test)]\nmod tests { #[test] fn ok() {} }\n",
		"rust/tests/mod.rs":                 "// non-test module helper\n",
		"rust/tests/common.rs":              "// non-test common helper\n",
		"java/AppTest.java":                 "class AppTest {}\n",
		"kt/AppSpec.kt":                     "class AppSpec {}\n",
		"cs/ServiceTests.cs":                "class ServiceTests {}\n",
		"swift/ModelTests.swift":            "class ModelTests {}\n",
		"php/UserTest.php":                  "<?php\n",
		"zig/src/inline.zig":                "test \"inline ok\" {}\n",
		"cpp/math_test.cpp":                 "TEST(Math, Add) {}\n",
		"dart/widget_test.dart":             "void main() {}\n",
		"gleam/app_test.gleam":              "pub fn ok_test() {}\n",
		"elixir/app_test.exs":               "defmodule AppTest do end\n",
		"scala/AppSuite.scala":              "class AppSuite\n",
		"ruby/user_spec.rb":                 "describe 'u' do end\n",
		"lua/parser_spec.lua":               "describe('p', function() end)\n",
		"perl/basic.t":                      "use Test::More;\n",
		"bats/cli.bats":                     "@test 'ok' { true; }\n",
		"ps/Module.Tests.ps1":               "Describe 'M' {}\n",
		"r/test-stats.R":                    "test_that('ok', {})\n",
		"vb/OrderTests.vb":                  "Public Class OrderTests\nEnd Class\n",
		"sql/test_schema.sql":               "SELECT 1;\n",
		"cobol/payroll.cut":                 "TESTSUITE 'p'\n",
		"tf/main.tftest.hcl":                "run \"ok\" {}\n",
		"rego/authz_test.rego":              "package authz\n",
		"helm/deploy_test.yaml":             "suite: deploy\n",
		"unsup/ParserSpec.hs":               "-- haskell\n",
		"unsup/core_test.clj":               ";; clojure\n",
		"unsup/CalcTests.fs":                "// fsharp\n",
		"unsup/app_SUITE.erl":               "% erlang\n",
		"unsup/runtests.jl":                 "# julia\n",
		"unsup/ServiceSpec.groovy":          "// groovy\n",
		"unsup/Vault.t.sol":                 "// solidity\n",
		"rust/src/plain.rs":                 "fn main() {}\n",
		"zig/src/plain.zig":                 "pub fn main() void {}\n",
	}
	for rel, body := range fixtures {
		mustWriteFile(t, filepath.Join(repo, filepath.FromSlash(rel)), body)
	}

	// Oversized Rust and Zig files (> MaxDetectReadBytes) must be skipped safely without reading
	bigRS := filepath.Join(repo, "rust", "src", "big.rs")
	mustWriteFile(t, bigRS, "#[test]\nfn big() {}\n")
	if err := os.Truncate(bigRS, MaxDetectReadBytes+4096); err != nil {
		t.Fatal(err)
	}
	bigZig := filepath.Join(repo, "zig", "src", "big.zig")
	mustWriteFile(t, bigZig, "test \"big\" {}\n")
	if err := os.Truncate(bigZig, MaxDetectReadBytes+4096); err != nil {
		t.Fatal(err)
	}

	// Symlinked Rust and Zig files must be rejected by bounded readers
	realRS := filepath.Join(repo, "rust", "src", "lib.rs")
	symRS := filepath.Join(repo, "rust", "src", "sym.rs")
	if err := os.Symlink(realRS, symRS); err == nil {
		if isRustTestFileInRoot(repo, "rust/src/sym.rs", "sym.rs") {
			t.Fatal("isRustTestFileInRoot must reject symlinked .rs file")
		}
	}
	realZig := filepath.Join(repo, "zig", "src", "inline.zig")
	symZig := filepath.Join(repo, "zig", "src", "sym.zig")
	if err := os.Symlink(realZig, symZig); err == nil {
		if isZigTestFileInRoot(repo, "zig/src/sym.zig", "sym.zig") {
			t.Fatal("isZigTestFileInRoot must reject symlinked .zig file")
		}
	}
	if isRustTestFileInRoot(repo, "rust/src/big.rs", "big.rs") {
		t.Fatal("isRustTestFileInRoot must reject oversized .rs file")
	}
	if isZigTestFileInRoot(repo, "zig/src/big.zig", "big.zig") {
		t.Fatal("isZigTestFileInRoot must reject oversized .zig file")
	}

	walk := DiscoverTestsUniversal(repo, WalkLimits{})
	wantAll27 := SupportedLanguageNames()
	if len(wantAll27) != 27 {
		t.Fatalf("expected 27 supported languages, got %d", len(wantAll27))
	}
	if !reflect.DeepEqual(walk.DetectedLanguages, wantAll27) {
		t.Fatalf("DetectedLanguages = %v\nwant              = %v", walk.DetectedLanguages, wantAll27)
	}
	if walk.DetectedTestFiles != 27 {
		t.Fatalf("DetectedTestFiles = %d, want 27 (mod.rs, common.rs, plain.rs, plain.zig, big.*, sym.* excluded)", walk.DetectedTestFiles)
	}
	wantUnsup := []string{
		"unsup/CalcTests.fs",
		"unsup/ParserSpec.hs",
		"unsup/ServiceSpec.groovy",
		"unsup/Vault.t.sol",
		"unsup/app_SUITE.erl",
		"unsup/core_test.clj",
		"unsup/runtests.jl",
	}
	if !reflect.DeepEqual(walk.UnsupportedTestFiles, wantUnsup) {
		t.Fatalf("UnsupportedTestFiles = %v, want %v", walk.UnsupportedTestFiles, wantUnsup)
	}
}

func TestDetectAll9CompanionFormatsAndSymlinkSafety(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "companion_repo")

	// First test 7 companion formats + oversized .ipynb + symlinked Mobile UI skipped
	mustWriteFile(t, filepath.Join(repo, "project.godot"), "[application]\n")
	mustWriteFile(t, filepath.Join(repo, "src", "player.gd"), "extends Node2D\n")
	mustWriteFile(t, filepath.Join(repo, "index.html"), "<!doctype html>\n")
	mustWriteFile(t, filepath.Join(repo, "styles.css"), "body {}\n")
	mustWriteFile(t, filepath.Join(repo, "tauri.conf.json"), "{}\n")
	mustWriteFile(t, filepath.Join(repo, "Dockerfile"), "FROM alpine\n")
	bigNB := filepath.Join(repo, "notebooks", "large.ipynb")
	mustWriteFile(t, bigNB, "{}\n")
	if err := os.Truncate(bigNB, MaxDetectReadBytes+4096); err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(tmp, "outside_comp")
	outsideSB := filepath.Join(outside, "Main.storyboard")
	mustWriteFile(t, outsideSB, "<document/>\n")
	outsideIOS := filepath.Join(outside, "ios_ui")
	mustWriteFile(t, filepath.Join(outsideIOS, "Cell.xib"), "<document/>\n")
	_ = os.Symlink(outsideSB, filepath.Join(repo, "Main.storyboard"))
	_ = os.Symlink(outsideIOS, filepath.Join(repo, "linked_ios"))

	rep, err := DetectRepoOnboarding(context.Background(), repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding failed: %v", err)
	}
	want7 := []string{
		"Web Markup & Components",
		"Web Stylesheets",
		"GDScript",
		"Game Engine & Shaders",
		"Desktop UI",
		"Notebooks",
		"Containers & Serverless",
	}
	if !reflect.DeepEqual(rep.DetectedCompanionFormats, want7) {
		t.Fatalf("DetectedCompanionFormats = %v, want %v", rep.DetectedCompanionFormats, want7)
	}

	// Now add the remaining 2 companion formats (Mobile Layout & Apple UI + Web & App Bundlers)
	mustWriteFile(t, filepath.Join(repo, "app", "src", "main", "res", "layout", "activity_main.xml"), "<LinearLayout/>\n")
	mustWriteFile(t, filepath.Join(repo, "vite.config.ts"), "export default {}\n")

	repAll9, err := DetectRepoOnboarding(context.Background(), repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding failed: %v", err)
	}
	if !reflect.DeepEqual(repAll9.DetectedCompanionFormats, CompanionFormatNames) {
		t.Fatalf("DetectedCompanionFormats = %v, want all 9: %v", repAll9.DetectedCompanionFormats, CompanionFormatNames)
	}

	// Spot-check path matcher across Unity, Unreal, Godot, GLSL/WGSL, Vue/Svelte/Astro/MDX, Bundler ext filter, Serverless
	cases := []struct {
		rel  string
		want []string
	}{
		{"Assets/Shaders/water.hlsl", []string{"Game Engine & Shaders"}},
		{"Assets/Shaders/lighting.cginc", []string{"Game Engine & Shaders"}},
		{"Assets/Shaders/post.shader", []string{"Game Engine & Shaders"}},
		{"Game.uproject", []string{"Game Engine & Shaders"}},
		{"Plugins/Foo/Foo.uplugin", []string{"Game Engine & Shaders"}},
		{"Shaders/Custom.usf", []string{"Game Engine & Shaders"}},
		{"Shaders/Common.ush", []string{"Game Engine & Shaders"}},
		{"scenes/level.tscn", []string{"Game Engine & Shaders"}},
		{"shaders/blur.wgsl", []string{"Game Engine & Shaders"}},
		{"shaders/main.frag", []string{"Game Engine & Shaders"}},
		{"web/Card.svelte", []string{"Web Markup & Components"}},
		{"web/App.vue", []string{"Web Markup & Components"}},
		{"web/Page.astro", []string{"Web Markup & Components"}},
		{"docs/intro.mdx", []string{"Web Markup & Components"}},
		{"res/layout-land/main.xml", []string{"Mobile Layout & Apple UI"}},
		{"webpack.config.mjs", []string{"Web & App Bundlers"}},
		{"webpack.config.txt", nil}, // disallowed extension for bundler glob
		{"serverless.yaml", []string{"Containers & Serverless"}},
		{"Dockerfile.prod", []string{"Containers & Serverless"}},
		{".bashrc", nil}, // leading-dot file has no suffix
	}
	for _, tc := range cases {
		got := CompanionFormatNamesForPath(tc.rel)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("CompanionFormatNamesForPath(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestDetectBoundedWalkAndSkipDirs(t *testing.T) {
	tmp := t.TempDir()

	// 1. Directory cap truncates cleanly on empty-dir flood
	floodRepo := filepath.Join(tmp, "flood_repo")
	if err := os.MkdirAll(floodRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := os.MkdirAll(filepath.Join(floodRepo, "empty_"+string(rune('a'+i))), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := DiscoverTestsUniversal(floodRepo, WalkLimits{MaxDirs: 5})
	if !res.ScanTruncated {
		t.Fatal("expected ScanTruncated == true when MaxDirs exceeded")
	}

	// 2. File cap truncates cleanly
	fileFlood := filepath.Join(tmp, "file_flood")
	for i := 0; i < 10; i++ {
		mustWriteFile(t, filepath.Join(fileFlood, "test_"+string(rune('a'+i))+".py"), "def test_x(): pass\n")
	}
	resFiles := DiscoverTestsUniversal(fileFlood, WalkLimits{MaxFiles: 3})
	if !resFiles.ScanTruncated || resFiles.DetectedTestFiles != 3 {
		t.Fatalf("expected truncated at 3 files, got truncated=%v files=%d", resFiles.ScanTruncated, resFiles.DetectedTestFiles)
	}

	// 3. Entry cap truncates cleanly
	resEntries := DiscoverTestsUniversal(fileFlood, WalkLimits{MaxEntries: 4})
	if !resEntries.ScanTruncated {
		t.Fatal("expected ScanTruncated == true when MaxEntries exceeded")
	}

	// 4. Depth cap prevents descending beyond MaxDepth
	deepRepo := filepath.Join(tmp, "deep_repo")
	mustWriteFile(t, filepath.Join(deepRepo, "a", "b", "c", "d", "test_deep.py"), "def test_d(): pass\n")
	resShallow := DiscoverTestsUniversal(deepRepo, WalkLimits{MaxDepth: 2})
	if resShallow.DetectedTestFiles != 0 {
		t.Fatalf("expected 0 test files beyond MaxDepth=2, got %d", resShallow.DetectedTestFiles)
	}

	// 5. Skip directories are never traversed
	skipRepo := filepath.Join(tmp, "skip_repo")
	for _, skip := range []string{"node_modules", ".venv", "vendor", "target", "dist", "build", ".git", ".tox", ".idea"} {
		mustWriteFile(t, filepath.Join(skipRepo, skip, "test_hidden.py"), "def test_h(): pass\n")
	}
	resSkip := DiscoverTestsUniversal(skipRepo, WalkLimits{})
	if resSkip.DetectedTestFiles != 0 {
		t.Fatalf("expected skip dirs to yield 0 tests, got %d (%v)", resSkip.DetectedTestFiles, resSkip.DetectedTestRoots)
	}
}

func TestDetectCLIOptionInjectionAndEdgeCases(t *testing.T) {
	if got := CollapseTestRoots([]string{".", "tests", "pkg/unit"}); !reflect.DeepEqual(got, []string{"."}) {
		t.Fatalf("CollapseTestRoots('.') = %v, want ['.']", got)
	}
	if got := CollapseTestRoots([]string{"pkg/tests", "pkg/tests/sub", "tests", "tests/unit"}); !reflect.DeepEqual(got, []string{"pkg/tests", "tests"}) {
		t.Fatalf("CollapseTestRoots nested = %v, want [pkg/tests tests]", got)
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	injRepo := filepath.Join(tmp, "inj_repo")
	mustWriteFile(t, filepath.Join(injRepo, "--force", "test_a.py"), "def test_a(): pass\n")
	mustWriteFile(t, filepath.Join(injRepo, "bad,dir", "test_b.py"), "def test_b(): pass\n")
	if runtime.GOOS != "windows" {
		mustWriteFile(t, filepath.Join(injRepo, "ctrl\x07dir", "test_c.py"), "def test_c(): pass\n")
	}
	// Managed markers inside fenced code block must NOT set HasManagedMarkers=true
	mustWriteFile(t, filepath.Join(injRepo, "AGENTS.md"), "```markdown\n"+startMarker+"\n"+endMarker+"\n```\n")
	// CODEOWNERS sets team_detected=true even with 1 author
	mustWriteFile(t, filepath.Join(injRepo, ".github", "CODEOWNERS"), "* @alice\n")
	// Existing directory-mode docs
	if err := os.MkdirAll(filepath.Join(injRepo, "docs", "decisions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(injRepo, "docs", "architecture"), 0o755); err != nil {
		t.Fatal(err)
	}

	runGitCmd(t, injRepo, nil, "init", "-b", "main")
	runGitCmd(t, injRepo, nil, "config", "user.email", "a@example.com")
	runGitCmd(t, injRepo, nil, "config", "user.name", "A")
	runGitCmd(t, injRepo, nil, "config", "commit.gpgsign", "false")
	runGitCmd(t, injRepo, nil, "add", "-A")
	runGitCmd(t, injRepo, nil, "commit", "-m", "seed injection repo")
	// Option-like origin/HEAD ref `-evil` must fall back to "main"
	runGitCmd(t, injRepo, nil, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/-evil")

	rep, err := DetectRepoOnboarding(context.Background(), injRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding failed: %v", err)
	}
	if rep.RecommendedDefaultBranch != "main" {
		t.Fatalf("RecommendedDefaultBranch = %q, want main", rep.RecommendedDefaultBranch)
	}
	if slices.Contains(rep.RecommendedFlags, "--default-branch") {
		t.Fatalf("unexpected --default-branch in %v", rep.RecommendedFlags)
	}
	if !slices.Contains(rep.RecommendedFlags, "./--force") {
		t.Fatalf("expected ./--force in %v", rep.RecommendedFlags)
	}
	if slices.Contains(rep.RecommendedFlags, "--force") {
		t.Fatalf("raw --force must not appear in %v", rep.RecommendedFlags)
	}
	if slices.Contains(rep.RecommendedFlags, "bad,dir") {
		t.Fatalf("comma dir must be filtered from %v", rep.RecommendedFlags)
	}
	for _, f := range rep.RecommendedFlags {
		if strings.ContainsRune(f, '\x07') {
			t.Fatalf("control char leaked into recommended flag %q", f)
		}
	}
	if !rep.HasCodeowners || !rep.TeamDetected {
		t.Fatalf("CODEOWNERS should set HasCodeowners & TeamDetected: %+v", rep)
	}
	if len(rep.ExistingRuleFiles) != 1 || rep.ExistingRuleFiles[0].HasManagedMarkers {
		t.Fatalf("fenced markers must not be treated as live markers: %+v", rep.ExistingRuleFiles)
	}
	if !rep.ExistingDocs["intent"] || !rep.ExistingDocs["how_it_works"] {
		t.Fatalf("expected docs/decisions and docs/architecture detected: %v", rep.ExistingDocs)
	}
	if slices.Contains(rep.RecommendedFlags, "--scaffold-docs") {
		t.Fatalf("--scaffold-docs should be omitted when intent & how_it_works exist: %v", rep.RecommendedFlags)
	}

	// Verify shlexQuote parity
	if got := shlexQuote("simple/path_1.2-3"); got != "simple/path_1.2-3" {
		t.Errorf("shlexQuote(simple) = %q", got)
	}
	if got := shlexQuote("my tests"); got != "'my tests'" {
		t.Errorf("shlexQuote(space) = %q", got)
	}
	if got := shlexQuote("a'b"); got != `'a'"'"'b'` {
		t.Errorf("shlexQuote(quote) = %q", got)
	}
	if got := shlexQuote(""); got != "''" {
		t.Errorf("shlexQuote(empty) = %q", got)
	}
}

func TestDetectHarnessesAndSkillsIsolation(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "sandbox_home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	// Bare ~/.gemini/settings.json triggers gemini CLI, NOT antigravity
	mustWriteFile(t, filepath.Join(home, ".gemini", "settings.json"), "{}\n")
	// Nested category skill under ~/.gemini/skills/engineering/sec/SKILL.md
	mustWriteFile(
		t,
		filepath.Join(home, ".gemini", "skills", "engineering", "sec", "SKILL.md"),
		"---\nname: sec-auditor\ndescription: >-\n  Security auditing\n---\n# Sec\n",
	)
	// Same skill symlinked into ~/.claude/skills/sec -> deduplicated to 1!
	if err := os.MkdirAll(filepath.Join(home, ".claude", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(
		filepath.Join(home, ".gemini", "skills", "engineering", "sec"),
		filepath.Join(home, ".claude", "skills", "sec"),
	)

	rep, err := DetectRepoOnboarding(context.Background(), repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding failed: %v", err)
	}
	if slices.Contains(rep.InstalledHarnesses, "antigravity") {
		t.Fatalf("bare ~/.gemini/settings.json must NOT trigger antigravity: %v", rep.InstalledHarnesses)
	}
	if !slices.Contains(rep.InstalledHarnesses, "gemini") || !slices.Contains(rep.InstalledHarnesses, "claude") {
		t.Fatalf("expected gemini & claude in InstalledHarnesses, got %v", rep.InstalledHarnesses)
	}
	if rep.SpecialistSkillCount != 1 {
		t.Fatalf("expected canonical deduplicated SpecialistSkillCount=1, got %d", rep.SpecialistSkillCount)
	}
}
