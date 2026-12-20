package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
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
	// 1 specialist skill + managed skills (managed skills incl. steward-simplify must NOT be counted)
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
	mustWriteFile(
		t,
		filepath.Join(home, ".claude", "skills", "steward-simplify", "SKILL.md"),
		"---\nname: steward-simplify\ndescription: Managed simplify\n---\n# Managed\n",
	)
	mustWriteFile(
		t,
		filepath.Join(home, ".gemini", "config", "skills", "aliased-simplify", "SKILL.md"),
		"---\nname: steward-simplify\ndescription: Managed simplify via frontmatter\n---\n# Managed\n",
	)

	repo := filepath.Join(tmp, "polyglot_repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	agentsContent := "# Team Rules\n\n" + markers.StartMarker + "\nmanaged\n" + markers.EndMarker + "\n"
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
		"py/test_a.py":             "def test_a(): pass\n",
		"js/app.spec.tsx":          "test('x', () => {})\n",
		"go/a_test.go":             "package a\n",
		"rust/src/lib.rs":          "#[cfg(test)]\nmod tests { #[test] fn ok() {} }\n",
		"rust/tests/mod.rs":        "// non-test module helper\n",
		"rust/tests/common.rs":     "// non-test common helper\n",
		"java/AppTest.java":        "class AppTest {}\n",
		"kt/AppSpec.kt":            "class AppSpec {}\n",
		"cs/ServiceTests.cs":       "class ServiceTests {}\n",
		"swift/ModelTests.swift":   "class ModelTests {}\n",
		"php/UserTest.php":         "<?php\n",
		"zig/src/inline.zig":       "test \"inline ok\" {}\n",
		"cpp/math_test.cpp":        "TEST(Math, Add) {}\n",
		"dart/widget_test.dart":    "void main() {}\n",
		"gleam/app_test.gleam":     "pub fn ok_test() {}\n",
		"elixir/app_test.exs":      "defmodule AppTest do end\n",
		"scala/AppSuite.scala":     "class AppSuite\n",
		"ruby/user_spec.rb":        "describe 'u' do end\n",
		"lua/parser_spec.lua":      "describe('p', function() end)\n",
		"perl/basic.t":             "use Test::More;\n",
		"bats/cli.bats":            "@test 'ok' { true; }\n",
		"ps/Module.Tests.ps1":      "Describe 'M' {}\n",
		"r/test-stats.R":           "test_that('ok', {})\n",
		"vb/OrderTests.vb":         "Public Class OrderTests\nEnd Class\n",
		"sql/test_schema.sql":      "SELECT 1;\n",
		"cobol/payroll.cut":        "TESTSUITE 'p'\n",
		"tf/main.tftest.hcl":       "run \"ok\" {}\n",
		"rego/authz_test.rego":     "package authz\n",
		"helm/deploy_test.yaml":    "suite: deploy\n",
		"unsup/ParserSpec.hs":      "-- haskell\n",
		"unsup/core_test.clj":      ";; clojure\n",
		"unsup/CalcTests.fs":       "// fsharp\n",
		"unsup/app_SUITE.erl":      "% erlang\n",
		"unsup/runtests.jl":        "# julia\n",
		"unsup/ServiceSpec.groovy": "// groovy\n",
		"unsup/Vault.t.sol":        "// solidity\n",
		"rust/src/plain.rs":        "fn main() {}\n",
		"zig/src/plain.zig":        "pub fn main() void {}\n",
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

	t.Run("issue96_and_sibling_language_extensions", func(t *testing.T) {
		extRepo := filepath.Join(t.TempDir(), "ext_gaps")
		extFixtures := map[string]string{
			"js/a.test.mts":       "test('a', () => {})\n",
			"js/b.spec.mts":       "test('b', () => {})\n",
			"js/c.test.cts":       "test('c', () => {})\n",
			"js/d.spec.cts":       "test('d', () => {})\n",
			"js/e.test.jsx":       "test('e', () => {})\n",
			"js/f.spec.jsx":       "test('f', () => {})\n",
			"cpp/math_tests.cpp":  "TEST(Math, Sub) {}\n",
			"kt/OrderIT.kt":       "class OrderIT {}\n",
			"kt/OrderTestCase.kt": "class OrderTestCase {}\n",
			"gd/test_player.gd":   "extends GutTest\n",
			"gd/player_test.gd":   "extends GdUnitTestSuite\n",
			"gd/player.gd":        "extends Node2D\n",
		}
		for rel, body := range extFixtures {
			mustWriteFile(t, filepath.Join(extRepo, filepath.FromSlash(rel)), body)
		}
		extWalk := DiscoverTestsUniversal(extRepo, WalkLimits{})
		wantLangs := []string{"JS/TS/TSX", "Kotlin", "C/C++"}
		if !reflect.DeepEqual(extWalk.DetectedLanguages, wantLangs) {
			t.Fatalf("DetectedLanguages = %v, want %v", extWalk.DetectedLanguages, wantLangs)
		}
		if extWalk.DetectedTestFiles != 9 {
			t.Fatalf("DetectedTestFiles = %d, want 9", extWalk.DetectedTestFiles)
		}
		wantGD := []string{"gd/player_test.gd", "gd/test_player.gd"}
		if !reflect.DeepEqual(extWalk.UnsupportedTestFiles, wantGD) {
			t.Fatalf("UnsupportedTestFiles = %v, want %v", extWalk.UnsupportedTestFiles, wantGD)
		}
	})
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
	if got := CollapseTestRoots([]string{"tests", "tests2/sub", "tests2", "tests/a/b/c", "tests2"}); !reflect.DeepEqual(got, []string{"tests", "tests2"}) {
		t.Fatalf("CollapseTestRoots prefix boundary = %v, want [tests tests2]", got)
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
	mustWriteFile(t, filepath.Join(injRepo, "AGENTS.md"), "```markdown\n"+markers.StartMarker+"\n"+markers.EndMarker+"\n```\n")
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

	t.Run("RecognizesCursorRuleFromHarnessRegistry", func(t *testing.T) {
		cursorRepo := t.TempDir()
		cursorRule := "---\nalwaysApply: true\n---\n" + markers.StartMarker + "\nmanaged\n" + markers.EndMarker + "\n"
		mustWriteFile(t, filepath.Join(cursorRepo, ".cursor", "rules", "stewardkit.mdc"), cursorRule)
		cursorRep, err := DetectRepoOnboarding(context.Background(), cursorRepo, Options{
			HomeDir: t.TempDir(),
			Env:     map[string]string{},
		})
		if err != nil {
			t.Fatalf("DetectRepoOnboarding(cursor rule): %v", err)
		}
		if len(cursorRep.ExistingRuleFiles) != 1 ||
			cursorRep.ExistingRuleFiles[0].Path != ".cursor/rules/stewardkit.mdc" ||
			!cursorRep.ExistingRuleFiles[0].HasManagedMarkers {
			t.Fatalf("expected .cursor/rules/stewardkit.mdc detected with markers, got %+v", cursorRep.ExistingRuleFiles)
		}
	})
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

func assertAmbientXDGSymlinkDotDotRejected(t *testing.T, repo, home, linkTarget, linkPath, label string) string {
	t.Helper()
	if err := os.Symlink(linkTarget, linkPath); err != nil {
		t.Fatal(err)
	}
	rawXDG := linkPath + string(os.PathSeparator) + ".."
	t.Setenv("XDG_CONFIG_HOME", rawXDG)
	rep, err := DetectRepoOnboarding(context.Background(), repo, Options{
		HomeDir:  home,
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding(%s) failed: %v", label, err)
	}
	if slices.Contains(rep.InstalledHarnesses, "opencode") {
		t.Fatalf("%s must fail closed and ignore ambient XDG_CONFIG_HOME (detected opencode): %v", label, rep.InstalledHarnesses)
	}
	if rep.SpecialistSkillCount != 0 {
		t.Fatalf("%s must count 0 skills, got %d", label, rep.SpecialistSkillCount)
	}
	return rawXDG
}

func TestDetectDelegatesHarnessContainmentDirLinkDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink containment test requires POSIX symlinks")
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	outside := filepath.Join(tmp, "outside")
	outsideSub := filepath.Join(outside, "sub")
	repo := filepath.Join(tmp, "repo")
	for _, d := range []string{home, outsideSub, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Put an opencode installation and skill OUTSIDE home.
	mustWriteFile(
		t,
		filepath.Join(outside, "opencode", "skills", "escaped-skill", "SKILL.md"),
		"---\nname: escaped-skill\ndescription: Outside skill\n---\n# Escaped\n",
	)

	// 1. Symlink dir_link inside home pointing to outside/sub.
	// Raw path "<home>/dir_link/.." traverses dir_link -> outside/sub -> .. -> outside (escapes home!).
	rawEscapeXDG := assertAmbientXDGSymlinkDotDotRejected(
		t,
		repo,
		home,
		outsideSub,
		filepath.Join(home, "dir_link"),
		"escape ambient XDG",
	)

	// 2. Dangling symlink inside home: "<home>/dangling_link/.." must fail closed under
	// internal/harnesses's ResolveDirStrictCycles rather than collapsing to <home> and
	// falsely detecting <home>/opencode.
	mustWriteFile(
		t,
		filepath.Join(home, "opencode", "skills", "dangling-trap", "SKILL.md"),
		"---\nname: dangling-trap\ndescription: Should not be reached via dangling_link/..\n---\n# Trap\n",
	)
	_ = assertAmbientXDGSymlinkDotDotRejected(
		t,
		repo,
		home,
		filepath.Join(home, "nonexistent_target"),
		filepath.Join(home, "dangling_link"),
		"dangling ambient XDG",
	)

	// 3. Explicit Env map preserves raw dir_link/.. segments (never lexically collapsing to <home>/opencode),
	// so OS resolution lands on <outside>/opencode rather than <home>/opencode.
	if err := os.RemoveAll(filepath.Join(home, "opencode")); err != nil {
		t.Fatal(err)
	}
	repExplicit, err := DetectRepoOnboarding(context.Background(), repo, Options{
		HomeDir:  home,
		Env:      map[string]string{"XDG_CONFIG_HOME": rawEscapeXDG},
		Platform: "linux",
	})
	if err != nil {
		t.Fatalf("DetectRepoOnboarding(explicit Env dir_link/..) failed: %v", err)
	}
	if !slices.Contains(repExplicit.InstalledHarnesses, "opencode") {
		t.Fatalf("explicit Env dir_link/.. should preserve raw segments and resolve outside/opencode, got %v", repExplicit.InstalledHarnesses)
	}
	if repExplicit.SpecialistSkillCount != 1 {
		t.Fatalf("explicit Env dir_link/.. SpecialistSkillCount = %d, want 1", repExplicit.SpecialistSkillCount)
	}

	// 4. Error propagation: cyclic HomeDir fails closed instead of falling back to filepath.Clean.
	cycA := filepath.Join(tmp, "cyc_a")
	cycB := filepath.Join(tmp, "cyc_b")
	if err := os.Symlink(cycB, cycA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cycA, cycB); err != nil {
		t.Fatal(err)
	}
	if _, err := harnesses.DetectGlobalHarnesses(config.ResolveOptions{HomeDir: cycA}); err == nil {
		t.Fatal("harnesses.DetectGlobalHarnesses must propagate cyclic HomeDir error")
	}
	if _, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: cycA}); err == nil {
		t.Fatal("defaultCountSpecialistSkills must propagate cyclic HomeDir error")
	}
}

func TestReadSkillTextBoundedUTF8AndTruncation(t *testing.T) {
	// 1. Exhaustive RFC 3629 checks for isTruncatedUTF8Tail.
	validTails := [][]byte{
		{0xC2},             // 1/2 of 2-byte
		{0xDF},             // 1/2 of 2-byte
		{0xE0},             // 1/3 of 3-byte
		{0xE0, 0xA0},       // 2/3 of 3-byte (min non-overlong)
		{0xE2, 0x82},       // 2/3 of € (0xE2 0x82 0xAC)
		{0xED},             // 1/3 of U+D000..U+D7FF
		{0xED, 0x9F},       // 2/3 of U+D7FF (max pre-surrogate)
		{0xEF, 0xBF},       // 2/3 of 3-byte
		{0xF0},             // 1/4 of 4-byte
		{0xF0, 0x90},       // 2/4 of 4-byte (min non-overlong)
		{0xF0, 0x9F, 0x9A}, // 3/4 of 🚀 (0xF0 0x9F 0x9A 0x80)
		{0xF4, 0x8F, 0xBF}, // 3/4 of U+10FFFF
	}
	for _, tail := range validTails {
		if !skills.IsTruncatedUTF8Tail(tail) {
			t.Errorf("skills.IsTruncatedUTF8Tail(% X) = false, want true", tail)
		}
	}

	invalidTails := [][]byte{
		{},
		{0xF0, 0x9F, 0x9A, 0x80}, // > 3 bytes (complete)
		{0x41},                   // ASCII
		{0x80},                   // lone continuation
		{0xBF},                   // lone continuation
		{0xC0},                   // overlong 2-byte lead
		{0xC1},                   // overlong 2-byte lead
		{0xC3, 0xA9},             // complete 2-byte (n >= expected)
		{0xE0, 0x80},             // overlong 3-byte
		{0xE0, 0x9F},             // overlong 3-byte
		{0xED, 0xA0},             // UTF-16 surrogate start
		{0xED, 0xBF},             // UTF-16 surrogate end
		{0xE2, 0x82, 0xAC},       // complete 3-byte (n >= expected)
		{0xE2, 0xFF},             // invalid continuation byte
		{0xF0, 0x80},             // overlong 4-byte
		{0xF0, 0x8F},             // overlong 4-byte
		{0xF4, 0x90},             // > U+10FFFF
		{0xF5},                   // invalid 4-byte lead
		{0xFF},                   // invalid byte
	}
	for _, tail := range invalidTails {
		if skills.IsTruncatedUTF8Tail(tail) {
			t.Errorf("skills.IsTruncatedUTF8Tail(% X) = true, want false", tail)
		}
	}

	// 2. End-to-end specialist skill counting across short corrupted, oversized corrupted,
	// and oversized boundary-split valid multi-byte UTF-8 files.
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	writeSkillBytes := func(home, skillDir string, raw []byte) {
		t.Helper()
		p := filepath.Join(home, ".claude", "skills", skillDir, "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	header := []byte("---\nname: test-skill\ndescription: UTF-8 boundary test\n---\n")

	// 2a. Short corrupted SKILL.md ending in 0xFF MUST be rejected.
	homeShortFF := filepath.Join(tmp, "home_short_ff")
	writeSkillBytes(homeShortFF, "bad-ff", append(append([]byte{}, header...), 'o', 'k', 0xFF))
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeShortFF, Env: map[string]string{}}); err != nil || cnt != 0 {
		t.Fatalf("short 0xFF skill: got (%d, %v), want (0, nil)", cnt, err)
	}

	// 2b. Short SKILL.md ending in incomplete valid lead byte 0xC3 (non-truncated!) MUST be rejected.
	homeShortLead := filepath.Join(tmp, "home_short_lead")
	writeSkillBytes(homeShortLead, "bad-lead", append(append([]byte{}, header...), 'o', 'k', 0xC3))
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeShortLead, Env: map[string]string{}}); err != nil || cnt != 0 {
		t.Fatalf("short incomplete lead 0xC3 skill: got (%d, %v), want (0, nil)", cnt, err)
	}

	// 2c. Exact 64 KiB file ending in 0xC3 (not truncated by reader) MUST be rejected.
	homeExact64K := filepath.Join(tmp, "home_exact_64k")
	exactBuf := append(append([]byte{}, header...), bytes.Repeat([]byte("a"), skills.MaxSkillReadBytes-len(header)-1)...)
	exactBuf = append(exactBuf, 0xC3)
	if len(exactBuf) != skills.MaxSkillReadBytes {
		t.Fatalf("expected len=%d, got %d", skills.MaxSkillReadBytes, len(exactBuf))
	}
	writeSkillBytes(homeExact64K, "exact-bad", exactBuf)
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeExact64K, Env: map[string]string{}}); err != nil || cnt != 0 {
		t.Fatalf("exact 64 KiB incomplete 0xC3 skill: got (%d, %v), want (0, nil)", cnt, err)
	}

	// 2d. Oversized (> 64 KiB) SKILL.md ending at 64 KiB with invalid 0xFF MUST be rejected.
	homeBigFF := filepath.Join(tmp, "home_big_ff")
	bigFF := append(append([]byte{}, header...), bytes.Repeat([]byte("a"), skills.MaxSkillReadBytes-len(header)-1)...)
	bigFF = append(bigFF, 0xFF, 'z', 'z')
	writeSkillBytes(homeBigFF, "big-ff", bigFF)
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeBigFF, Env: map[string]string{}}); err != nil || cnt != 0 {
		t.Fatalf("oversized 0xFF at 64 KiB boundary: got (%d, %v), want (0, nil)", cnt, err)
	}

	// 2e. Oversized (> 64 KiB) SKILL.md ending at 64 KiB with UTF-16 surrogate bytes (0xED 0xA0) MUST be rejected.
	homeBigSurr := filepath.Join(tmp, "home_big_surr")
	bigSurr := append(append([]byte{}, header...), bytes.Repeat([]byte("a"), skills.MaxSkillReadBytes-len(header)-2)...)
	bigSurr = append(bigSurr, 0xED, 0xA0, 0x80, 'z')
	writeSkillBytes(homeBigSurr, "big-surr", bigSurr)
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeBigSurr, Env: map[string]string{}}); err != nil || cnt != 0 {
		t.Fatalf("oversized surrogate at 64 KiB boundary: got (%d, %v), want (0, nil)", cnt, err)
	}

	// 2f. Oversized (> 64 KiB) SKILL.md whose 64 KiB cut splits a valid 2-byte rune 'é' (0xC3 0xA9) IS accepted.
	homeBigEAcute := filepath.Join(tmp, "home_big_eacute")
	bigEAcute := append(append([]byte{}, header...), bytes.Repeat([]byte("a"), skills.MaxSkillReadBytes-len(header)-1)...)
	bigEAcute = append(bigEAcute, []byte("é trailing")...)
	writeSkillBytes(homeBigEAcute, "big-eacute", bigEAcute)
	if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeBigEAcute, Env: map[string]string{}}); err != nil || cnt != 1 {
		t.Fatalf("oversized split 'é' at 64 KiB boundary: got (%d, %v), want (1, nil)", cnt, err)
	}

	// 2g. Oversized (> 64 KiB) SKILL.md whose 64 KiB cut splits a valid 4-byte rune '🚀' after 1, 2, or 3 bytes IS accepted.
	for _, splitOffset := range []int{1, 2, 3} {
		homeBigRocket := filepath.Join(tmp, fmt.Sprintf("home_big_rocket_%d", splitOffset))
		bigRocket := append(append([]byte{}, header...), bytes.Repeat([]byte("a"), skills.MaxSkillReadBytes-len(header)-splitOffset)...)
		bigRocket = append(bigRocket, []byte("🚀 trailing")...)
		writeSkillBytes(homeBigRocket, fmt.Sprintf("big-rocket-%d", splitOffset), bigRocket)
		if cnt, err := defaultCountSpecialistSkills(context.Background(), repo, config.ResolveOptions{HomeDir: homeBigRocket, Env: map[string]string{}}); err != nil || cnt != 1 {
			t.Fatalf("oversized split '🚀' (offset=%d) at 64 KiB boundary: got (%d, %v), want (1, nil)", splitOffset, cnt, err)
		}
	}
}

func TestParseSkillFrontmatterLargeContinuations(t *testing.T) {
	const numCont = 1500
	var sb strings.Builder
	sb.WriteString("---\n")
	sb.WriteString("name: perf-skill\n")
	sb.WriteString("description: token_0\n")
	wantTokens := make([]string, 0, numCont+1)
	wantTokens = append(wantTokens, "token_0")
	for i := 1; i <= numCont; i++ {
		tok := fmt.Sprintf("token_%d", i)
		sb.WriteString("  " + tok + "\n")
		wantTokens = append(wantTokens, tok)
	}
	sb.WriteString("empty_cont:\n")
	sb.WriteString("  first\n")
	sb.WriteString("  second\n")
	sb.WriteString("quoted_only: \"  keep spaces  \"\n")
	sb.WriteString("tail_key: final\n")
	sb.WriteString("---\n# Body\n")

	fm := skills.ParseFrontmatter(sb.String())
	if fm == nil {
		t.Fatal("skills.ParseFrontmatter returned nil")
	}
	if fm["name"] != "perf-skill" {
		t.Fatalf("name = %q, want perf-skill", fm["name"])
	}
	wantDesc := strings.Join(wantTokens, " ")
	if fm["description"] != wantDesc {
		t.Fatalf("description len=%d mismatch (want len=%d)", len(fm["description"]), len(wantDesc))
	}
	if fm["empty_cont"] != "first second" {
		t.Fatalf("empty_cont = %q, want %q", fm["empty_cont"], "first second")
	}
	if fm["quoted_only"] != "  keep spaces  " {
		t.Fatalf("quoted_only = %q, want %q", fm["quoted_only"], "  keep spaces  ")
	}
	if fm["tail_key"] != "final" {
		t.Fatalf("tail_key = %q, want final", fm["tail_key"])
	}
}

func TestDefaultCountSpecialistSkillsConfigGate(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")

	// Install one specialist skill under claude and one under gemini.
	mustWriteFile(
		t,
		filepath.Join(home, ".claude", "skills", "claude-specialist", "SKILL.md"),
		"---\nname: claude-specialist\ndescription: Claude skill\n---\n# Claude\n",
	)
	mustWriteFile(
		t,
		filepath.Join(home, ".gemini", "skills", "gemini-specialist", "SKILL.md"),
		"---\nname: gemini-specialist\ndescription: Gemini skill\n---\n# Gemini\n",
	)

	opts := config.ResolveOptions{HomeDir: home, Env: map[string]string{}, Platform: "linux"}

	// 1. Uninitialized repo (no .stewardkit.toml): skips config.Load and scans all harnesses -> 2 skills.
	uninitRepo := filepath.Join(tmp, "uninit_repo")
	if err := os.MkdirAll(uninitRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	cntUninit, err := defaultCountSpecialistSkills(context.Background(), uninitRepo, opts)
	if err != nil {
		t.Fatalf("defaultCountSpecialistSkills(uninit) failed: %v", err)
	}
	if cntUninit != 2 {
		t.Fatalf("uninit repo skill count = %d, want 2", cntUninit)
	}

	// 2. Initialized repo with .stewardkit.toml restricting harnesses = ["claude"] -> only 1 skill.
	// Also write an invalid .stewardkit.local.toml to verify DisableLocal: true ignores local overrides.
	initRepo := filepath.Join(tmp, "init_repo")
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses = []string{"claude"}
	if err := os.MkdirAll(initRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := config.WriteConfig(initRepo, cfg, false); err != nil {
		t.Fatalf("WriteConfig failed: %v", err)
	}
	mustWriteFile(t, filepath.Join(initRepo, config.LocalConfigFilename), "this is = [invalid toml\n")

	cntRestricted, err := defaultCountSpecialistSkills(context.Background(), initRepo, opts)
	if err != nil {
		t.Fatalf("defaultCountSpecialistSkills(restricted) failed: %v", err)
	}
	if cntRestricted != 1 {
		t.Fatalf("restricted repo skill count = %d, want 1", cntRestricted)
	}

	// 3. Corrupt .stewardkit.toml safely falls back to scanning all harnesses -> 2 skills.
	corruptRepo := filepath.Join(tmp, "corrupt_repo")
	mustWriteFile(t, filepath.Join(corruptRepo, config.ConfigFilename), "not valid = [toml\n")
	cntCorrupt, err := defaultCountSpecialistSkills(context.Background(), corruptRepo, opts)
	if err != nil {
		t.Fatalf("defaultCountSpecialistSkills(corrupt) failed: %v", err)
	}
	if cntCorrupt != 2 {
		t.Fatalf("corrupt repo fallback skill count = %d, want 2", cntCorrupt)
	}
}

func TestDetectMarshalJSONRedactsSecretsWithoutMutation(t *testing.T) {
	const tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	const htmlMarker = "<script>&>"

	orig := Report{
		RepoRoot:      "/tmp/repo-" + tok + "/" + htmlMarker,
		IsGitRepo:     true,
		DefaultBranch: "main-" + tok,
		ExistingRuleFiles: []ExistingRuleFile{
			{Path: "AGENTS-" + tok + "-" + htmlMarker + ".md", Bytes: 42, HasManagedMarkers: true},
		},
		ExistingDocs: map[string]bool{
			"docs/intent-" + tok + ".md": true,
		},
		InstalledHarnesses:         []string{"claude-" + tok},
		DetectedTestRoots:          []string{"tests-" + tok},
		DetectedLanguages:          []string{"Go-" + tok},
		DetectedCompanionFormats:   []string{"YAML-" + tok},
		UnsupportedTestFiles:       []string{"spec-" + tok + ".unknown"},
		RecommendedProfile:         "strict-" + tok,
		RecommendedAntigravityFile: "GEMINI-" + tok + ".md",
		RecommendedDefaultBranch:   "release-" + tok,
		RecommendedTestRoots:       []string{"unit-" + tok},
		RecommendedFlags:           []string{"--base-branch", "main-" + tok},
		RecommendedCommand:         "stewardkit init --token " + tok + " " + htmlMarker,
	}

	// Verify nil receiver RedactedCopy returns non-nil slices and map.
	var nilReport *Report
	nilCopy := nilReport.RedactedCopy()
	if nilCopy.ExistingRuleFiles == nil || nilCopy.ExistingDocs == nil ||
		nilCopy.InstalledHarnesses == nil || nilCopy.DetectedTestRoots == nil ||
		nilCopy.DetectedLanguages == nil || nilCopy.DetectedCompanionFormats == nil ||
		nilCopy.UnsupportedTestFiles == nil || nilCopy.RecommendedTestRoots == nil ||
		nilCopy.RecommendedFlags == nil {
		t.Fatalf("(*Report)(nil).RedactedCopy() returned nil slice or map: %+v", nilCopy)
	}

	payload := orig.ToJSONPayload()
	for _, tc := range []struct {
		name string
		val  json.Marshaler
	}{
		{"ExistingRuleFile", orig.ExistingRuleFiles[0]},
		{"Report", orig},
		{"JSONPayloadFromToJSONPayload", payload},
		{"JSONPayloadDirect", JSONPayload{OK: true, Detect: true, Report: orig}},
	} {
		// Verify MarshalJSON directly (so encoding/json.Marshal does not re-escape HTML).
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

		// Verify standard json.Marshal also redacts every secret.
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("%s: json.Marshal failed: %v", tc.name, err)
		}
		if strings.Contains(string(raw), tok) {
			t.Errorf("%s: json.Marshal leaked raw secret token: %s", tc.name, string(raw))
		}
	}

	// Verify non-mutating semantics on the original Report, its slices, and its map.
	if !strings.Contains(orig.RepoRoot, tok) ||
		!strings.Contains(orig.DefaultBranch, tok) ||
		!strings.Contains(orig.ExistingRuleFiles[0].Path, tok) ||
		!orig.ExistingDocs["docs/intent-"+tok+".md"] ||
		!strings.Contains(orig.InstalledHarnesses[0], tok) ||
		!strings.Contains(orig.DetectedTestRoots[0], tok) ||
		!strings.Contains(orig.DetectedLanguages[0], tok) ||
		!strings.Contains(orig.DetectedCompanionFormats[0], tok) ||
		!strings.Contains(orig.UnsupportedTestFiles[0], tok) ||
		!strings.Contains(orig.RecommendedProfile, tok) ||
		!strings.Contains(orig.RecommendedAntigravityFile, tok) ||
		!strings.Contains(orig.RecommendedDefaultBranch, tok) ||
		!strings.Contains(orig.RecommendedTestRoots[0], tok) ||
		!strings.Contains(orig.RecommendedFlags[1], tok) ||
		!strings.Contains(orig.RecommendedCommand, tok) {
		t.Fatalf("RedactedCopy / MarshalJSON mutated original Report: %+v", orig)
	}
}
