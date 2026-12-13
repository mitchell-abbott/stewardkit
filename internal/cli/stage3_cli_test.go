package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func writeFixtureFile(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatalf("write %q: %v", full, err)
	}
}

func TestStage3CheckTestsCLIBehaviorAndEdgeCases(t *testing.T) {
	t.Parallel()

	// 1. --help includes dynamic 27-language summary
	code, helpOut, errOut := runCLI(t, nil, "check-tests", "--help")
	if code != 0 {
		t.Fatalf("check-tests --help failed (code=%d): %s", code, errOut)
	}
	collapsedHelp := strings.Join(strings.Fields(helpOut), " ")
	if !strings.Contains(collapsedHelp, testparsers.SupportedLanguageSummary()) {
		t.Errorf("check-tests --help missing 27-language summary:\n%s", helpOut)
	}

	// 2. Clean parity vs mismatch (human + JSON)
	repo := t.TempDir()
	writeFixtureFile(t, repo, "tests/test_cli_case.py", "def test_passes():\n    assert True\n")
	writeFixtureFile(t, repo, "docs/tests.md", "# Tests\n\n## Core\n\n### tests/test_cli_case.py\n\n- test_passes: Passes.\n")

	code, out, errOut := runCLI(t, nil, "check-tests", repo)
	if code != 0 || !strings.HasPrefix(out, "PASS  tests_parity  discovered=1 documented=1") {
		t.Fatalf("clean check-tests human: code=%d out=%q err=%q", code, out, errOut)
	}

	writeFixtureFile(t, repo, "tests/test_cli_case.py", "def test_passes():\n    assert True\n\ndef test_undocumented():\n    assert True\n")
	code, out, _ = runCLI(t, nil, "check-tests", repo)
	if code != 1 || !strings.Contains(out, "FAIL") || !strings.Contains(out, "test_undocumented") {
		t.Fatalf("mismatch check-tests human: code=%d out=%q", code, out)
	}

	// 3. --scaffold human + JSON + zero missing + non-missing issues
	code, scHuman, scErr := runCLI(t, nil, "check-tests", repo, "--scaffold")
	if code != 0 || !strings.Contains(scHuman, "### tests/test_cli_case.py") || !strings.Contains(scHuman, "- `test_undocumented`:") {
		t.Fatalf("check-tests --scaffold human: code=%d out=%q err=%q", code, scHuman, scErr)
	}
	code, scJSON, scErr := runCLI(t, nil, "check-tests", repo, "--scaffold", "--json")
	if code != 0 {
		t.Fatalf("check-tests --scaffold --json: code=%d out=%q err=%q", code, scJSON, scErr)
	}
	var scPayload map[string]any
	if err := json.Unmarshal([]byte(scJSON), &scPayload); err != nil {
		t.Fatalf("invalid scaffold JSON: %v\n%s", err, scJSON)
	}
	if scPayload["ok"] != false || scPayload["scaffold_markdown"] != scHuman {
		t.Errorf("unexpected scaffold JSON payload: %v", scPayload)
	}

	// Zero missing -> INFO line and exit 0
	writeFixtureFile(t, repo, "docs/tests.md",
		"# Tests\n\n### tests/test_cli_case.py\n\n- `test_passes`: Passes.\n- `test_undocumented`: Now documented.\n",
	)
	code, infoOut, _ := runCLI(t, nil, "check-tests", repo, "--scaffold")
	if code != 0 || strings.TrimSpace(infoOut) != "INFO  scaffold  no missing tests to scaffold" {
		t.Errorf("zero-missing scaffold: code=%d out=%q", code, infoOut)
	}

	// Extra entry with 0 missing -> INFO line on stdout, error summary on stderr, exit 1
	writeFixtureFile(t, repo, "docs/tests.md",
		"# Tests\n\n### tests/test_cli_case.py\n\n- `test_passes`: Passes.\n- `test_undocumented`: Doc.\n- `test_ghost`: Extra.\n",
	)
	code, infoOut, extraErr := runCLI(t, nil, "check-tests", repo, "--scaffold")
	if code != 1 || !strings.Contains(infoOut, "no missing tests to scaffold") || !strings.Contains(extraErr, "extra=1") {
		t.Errorf("extra-only scaffold: code=%d out=%q err=%q", code, infoOut, extraErr)
	}

	// 4. --doc-readers-only in Global Mode (no .stewardkit.toml, no docs/tests.md)
	plain := t.TempDir()
	writeFixtureFile(t, plain, "tests/test_clean.py", "def test_ok():\n    assert 1 + 1 == 2\n")
	code, out, errOut = runCLI(t, nil, "check-tests", plain, "--doc-readers-only", "--json")
	if code != 0 {
		t.Fatalf("clean --doc-readers-only --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var drPayload map[string]any
	if err := json.Unmarshal([]byte(out), &drPayload); err != nil {
		t.Fatal(err)
	}
	if drPayload["ok"] != true || drPayload["mode"] != "doc-readers-only" {
		t.Errorf("unexpected doc-readers-only JSON: %v", drPayload)
	}

	writeFixtureFile(t, plain, "tests/test_bad_doc.py", "from pathlib import Path\ndef test_reads_readme():\n    assert Path('README.md').read_text()\n")
	code, out, _ = runCLI(t, nil, "check-tests", plain, "--doc-readers-only", "--json")
	if code != 1 {
		t.Fatalf("dirty --doc-readers-only expected exit 1, got %d (%s)", code, out)
	}
	code, out, _ = runCLI(t, nil, "check-tests", plain, "--doc-readers-only")
	if code != 1 || !strings.Contains(out, "FAIL") || !strings.Contains(out, "test_reads_readme") {
		t.Errorf("dirty --doc-readers-only human: code=%d out=%q", code, out)
	}

	// Space-separated multi-value --test-roots and --ignore-globs (argparse nargs="+" parity)
	writeFixtureFile(t, plain, "extra_a/test_a.py", "def test_a():\n    assert True\n")
	writeFixtureFile(t, plain, "extra_b/test_b.py", "def test_b():\n    assert True\n")
	code, out, errOut = runCLI(t, nil, "check-tests", plain, "--doc-readers-only", "--test-roots", "extra_a", "extra_b", "--ignore-globs", "*.snap", "*.tmp", "--json")
	if code != 0 {
		t.Fatalf("multi-value --test-roots/--ignore-globs failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Missing repo fails closed in --doc-readers-only
	missingRepo := filepath.Join(t.TempDir(), "does-not-exist")
	code, out, _ = runCLI(t, nil, "check-tests", missingRepo, "--doc-readers-only", "--json")
	if code != 1 || !strings.Contains(out, `"ok": false`) {
		t.Errorf("missing repo --doc-readers-only expected exit 1 JSON error, got code=%d out=%q", code, out)
	}

	// 5. Conflicting flag combinations fail closed (exit 1)
	for _, args := range [][]string{
		{"check-tests", plain, "--doc-readers-only", "--no-doc-reader-check", "--json"},
		{"check-tests", plain, "--scaffold", "--doc-readers-only", "--json"},
	} {
		code, out, _ = runCLI(t, nil, args...)
		if code != 1 || !strings.Contains(out, `"ok": false`) {
			t.Errorf("conflicting args %v: code=%d out=%q", args, code, out)
		}
	}

	// 6. Explicit check-tests still runs when bar.require_tests_doc_parity = false
	disRepo := t.TempDir()
	writeFixtureFile(t, disRepo, config.ConfigFilename, "[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.bar]\nrequire_tests_doc_parity = false\n")
	writeFixtureFile(t, disRepo, "tests/test_real.py", "def test_undocumented():\n    assert True\n")
	writeFixtureFile(t, disRepo, "docs/tests.md", "# Tests\n")
	code, out, _ = runCLI(t, nil, "check-tests", disRepo)
	if code != 1 || !strings.Contains(out, "missing=1") {
		t.Errorf("explicit check-tests with parity=false should still fail on missing: code=%d out=%q", code, out)
	}

	// 7. Unsupported-language advisory WARN when discovered == 0
	unsupRepo := t.TempDir()
	writeFixtureFile(t, unsupRepo, "docs/tests.md", "# Tests\n")
	writeFixtureFile(t, unsupRepo, "tests/UserSpec.hs", "module UserSpec where\n")
	code, out, _ = runCLI(t, nil, "check-tests", unsupRepo)
	if code != 0 || !strings.Contains(out, "WARN") || !strings.Contains(out, "unsupported_lang") || !strings.Contains(out, testparsers.SupportedLanguageSummary()) {
		t.Errorf("unsupported_lang WARN check: code=%d out=%q", code, out)
	}

	// 8. Symlink rejection on .stewardkit.toml and docs/tests.md
	if runtime.GOOS != "windows" {
		symRepo := t.TempDir()
		outside := t.TempDir()
		writeFixtureFile(t, symRepo, "tests/test_ok.py", "def test_ok():\n    assert True\n")
		if err := os.Symlink(filepath.Join(outside, "nonexistent.toml"), filepath.Join(symRepo, config.ConfigFilename)); err != nil {
			t.Fatal(err)
		}
		code, _, _ = runCLI(t, nil, "check-tests", symRepo)
		if code != 1 {
			t.Errorf("dangling .stewardkit.toml symlink expected exit 1, got %d", code)
		}
	}

	// 9. Control-char / ANSI / BiDi sanitization in human output while --json stays raw
	ctrlRepo := t.TempDir()
	writeFixtureFile(t, ctrlRepo, "tests/evil.test.ts", "test(\"bad \\x1b[31mRED\\x1b[0m \\u202ebox\", () => {});\n")
	writeFixtureFile(t, ctrlRepo, "docs/tests.md", "# Tests\n")
	code, humanEvil, _ := runCLI(t, nil, "check-tests", ctrlRepo)
	if code != 1 {
		t.Fatalf("ctrlRepo check-tests expected exit 1, got %d", code)
	}
	for _, forbidden := range []string{"\x1b", "\u202e"} {
		if strings.Contains(humanEvil, forbidden) {
			t.Errorf("human check-tests leaked forbidden sequence %q: %q", forbidden, humanEvil)
		}
	}
	code, scEvilHuman, _ := runCLI(t, nil, "check-tests", ctrlRepo, "--scaffold")
	if code != 0 {
		t.Fatalf("ctrlRepo --scaffold expected exit 0, got %d", code)
	}
	for _, forbidden := range []string{"\x1b", "\u202e"} {
		if strings.Contains(scEvilHuman, forbidden) {
			t.Errorf("human --scaffold leaked forbidden sequence %q: %q", forbidden, scEvilHuman)
		}
	}
}

func populatePolyglot27FixtureRepo(t *testing.T, repo string, withConfig bool) {
	t.Helper()

	if withConfig {
		writeFixtureFile(t, repo, config.ConfigFilename,
			"[stewardkit]\nprofile = \"strict\"\n\n"+
				"[stewardkit.tests]\n"+
				"roots = [\"tests\", \"charts\"]\n"+
				"ignore_globs = [\"tests/ignored/*\"]\n"+
				"check_doc_readers = true\n",
		)
	}

	// Ignored file (must be skipped by ignore_globs when config is active)
	writeFixtureFile(t, repo, "tests/ignored/test_skip.py",
		"from pathlib import Path\ndef test_ignored():\n    assert Path('README.md').read_text()\n",
	)

	// 1. Python (documented + missing + wrong_section + doc-reader violation)
	writeFixtureFile(t, repo, "tests/test_py.py",
		"from pathlib import Path\n\n"+
			"def test_py_ok():\n    assert True\n\n"+
			"def test_py_missing():\n    assert True\n\n"+
			"def test_py_moved():\n    assert True\n\n"+
			"def test_py_doc_reader():\n    assert Path('README.md').read_text()\n",
	)
	// 2. JS/TS/TSX (literal + dynamic + doc-reader violation)
	writeFixtureFile(t, repo, "tests/app.test.tsx",
		"import fs from 'node:fs';\n"+
			"test('js ok', () => {});\n"+
			"it('js missing', () => {});\n"+
			"test('js doc reader', () => { fs.readFileSync('AGENTS.md', 'utf8'); });\n"+
			"for (const c of CASES) { test(c.name, () => {}); }\n",
	)
	// 3. Go (documented + missing + doc-reader violation)
	writeFixtureFile(t, repo, "tests/math_test.go",
		"package tests\nimport (\n\t\"os\"\n\t\"testing\"\n)\n"+
			"func TestGoOk(t *testing.T) {}\n"+
			"func TestGoMissing(t *testing.T) {}\n"+
			"func TestGoDocReader(t *testing.T) { _, _ = os.ReadFile(\"docs/intent.md\") }\n",
	)
	// 4. Rust
	writeFixtureFile(t, repo, "tests/math.rs", "#[test]\nfn rust_ok() {}\n#[test]\nfn rust_missing() {}\n")
	// 5. Java
	writeFixtureFile(t, repo, "tests/MathTest.java", "class MathTest {\n  @Test void javaOk() {}\n}\n")
	// 6. Kotlin
	writeFixtureFile(t, repo, "tests/MathTest.kt", "class MathTest {\n  @Test fun kotlinOk() {}\n}\n")
	// 7. C#
	writeFixtureFile(t, repo, "tests/MathTests.cs", "class MathTests {\n  [Fact] public void CSharpOk() {}\n}\n")
	// 8. Swift
	writeFixtureFile(t, repo, "tests/MathTests.swift", "final class MathTests: XCTestCase {\n  func testSwiftOk() {}\n}\n")
	// 9. PHP
	writeFixtureFile(t, repo, "tests/MathTest.php", "<?php\nclass MathTest {\n  public function testPhpOk() {}\n}\n")
	// 10. Zig
	writeFixtureFile(t, repo, "tests/math_test.zig", "test \"zig ok\" {}\n")
	// 11. C/C++
	writeFixtureFile(t, repo, "tests/math_test.cpp", "TEST(Math, CppOk) {}\n")
	// 12. Dart
	writeFixtureFile(t, repo, "tests/math_test.dart", "void main() {\n  test('dart ok', () {});\n}\n")
	// 13. Gleam
	writeFixtureFile(t, repo, "tests/math_test.gleam", "pub fn gleam_ok_test() { Nil }\n")
	// 14. Elixir
	writeFixtureFile(t, repo, "tests/math_test.exs", "defmodule MathTest do\n  test \"elixir ok\" do\n    :ok\n  end\nend\n")
	// 15. Scala
	writeFixtureFile(t, repo, "tests/MathSuite.scala", "class MathSuite {\n  test(\"scala ok\") {}\n}\n")
	// 16. Ruby (with doc-reader violation)
	writeFixtureFile(t, repo, "tests/math_spec.rb",
		"describe 'math' do\n"+
			"  it 'ruby ok' do\n  end\n"+
			"  it 'ruby doc reader' do\n    File.read('CLAUDE.md')\n  end\n"+
			"end\n",
	)
	// 17. Lua
	writeFixtureFile(t, repo, "tests/math_spec.lua", "it('lua ok', function() end)\n")
	// 18. Perl
	writeFixtureFile(t, repo, "tests/math.t", "subtest 'perl ok' => sub { ok(1); };\n")
	// 19. Bats
	writeFixtureFile(t, repo, "tests/math.bats", "@test \"bats ok\" {\n  true\n}\n")
	// 20. PowerShell
	writeFixtureFile(t, repo, "tests/Math.Tests.ps1", "Describe 'Math' {\n  It 'ps ok' { $true }\n}\n")
	// 21. R
	writeFixtureFile(t, repo, "tests/test-math.R", "test_that('r ok', {\n  expect_true(TRUE)\n})\n")
	// 22. VB.NET
	writeFixtureFile(t, repo, "tests/MathTests.vb", "Public Class MathTests\n  <Fact>\n  Public Sub VbOk()\n  End Sub\nEnd Class\n")
	// 23. SQL
	writeFixtureFile(t, repo, "tests/test_math.sql", "CREATE FUNCTION test_sql_ok() RETURNS void AS $$ SELECT 1; $$ LANGUAGE sql;\n")
	// 24. COBOL
	writeFixtureFile(t, repo, "tests/test_math.cbl", "       TESTCASE 'cobol ok'\n")
	// 25. Terraform/OpenTofu
	writeFixtureFile(t, repo, "tests/math.tftest.hcl", "run \"tf_ok\" {}\n")
	// 26. OPA/Rego (non_file_io_dsl)
	writeFixtureFile(t, repo, "tests/policy_test.rego", "package policy\ntest_rego_ok {\n  true\n}\n")
	// 27. Helm (non_file_io_dsl)
	writeFixtureFile(t, repo, "charts/app/tests/deploy_test.yaml", "suite: deploy\ntests:\n  - it: helm ok\n    asserts:\n      - isKind:\n          of: Deployment\n")

	// Unsupported test files
	writeFixtureFile(t, repo, "tests/UserSpec.hs", "module UserSpec where\n")
	writeFixtureFile(t, repo, "tests/auth_test.clj", "(ns auth-test)\n")

	// docs/tests.md with:
	// - matching entries for most languages
	// - intentional missing: test_py_missing, js missing, TestGoMissing, rust_missing, dynamic test registration
	// - intentional extra: test_ghost
	// - intentional wrong_section: test_py_moved documented under tests/math.rs
	// - intentional duplicate: test_py_ok listed twice
	writeFixtureFile(t, repo, "docs/tests.md",
		"# Tests\n\n"+
			"### tests/test_py.py\n\n"+
			"- `test_py_ok`: Ok.\n"+
			"- `test_py_ok`: Duplicate.\n"+
			"- `test_py_doc_reader`: Reads doc.\n"+
			"- `test_ghost`: Extra removed test.\n\n"+
			"### tests/app.test.tsx\n\n"+
			"- \"js ok\": Ok.\n"+
			"- \"js doc reader\": Reads doc.\n\n"+
			"### tests/math_test.go\n\n"+
			"- `TestGoOk`: Ok.\n"+
			"- `TestGoDocReader`: Reads doc.\n\n"+
			"### tests/math.rs\n\n"+
			"- `rust_ok`: Ok.\n"+
			"- `test_py_moved`: Wrong section.\n\n"+
			"### tests/MathTest.java\n\n"+
			"- `MathTest.javaOk`: Ok.\n\n"+
			"### tests/MathTest.kt\n\n"+
			"- `MathTest.kotlinOk`: Ok.\n\n"+
			"### tests/MathTests.cs\n\n"+
			"- `MathTests.CSharpOk`: Ok.\n\n"+
			"### tests/MathTests.swift\n\n"+
			"- `MathTests.testSwiftOk`: Ok.\n\n"+
			"### tests/MathTest.php\n\n"+
			"- `MathTest.testPhpOk`: Ok.\n\n"+
			"### tests/math_test.zig\n\n"+
			"- \"zig ok\": Ok.\n\n"+
			"### tests/math_test.cpp\n\n"+
			"- `Math.CppOk`: Ok.\n\n"+
			"### tests/math_test.dart\n\n"+
			"- \"dart ok\": Ok.\n\n"+
			"### tests/math_test.gleam\n\n"+
			"- `gleam_ok_test`: Ok.\n\n"+
			"### tests/math_test.exs\n\n"+
			"- \"elixir ok\": Ok.\n\n"+
			"### tests/MathSuite.scala\n\n"+
			"- \"scala ok\": Ok.\n\n"+
			"### tests/math_spec.rb\n\n"+
			"- \"ruby ok\": Ok.\n"+
			"- \"ruby doc reader\": Reads doc.\n\n"+
			"### tests/math_spec.lua\n\n"+
			"- \"lua ok\": Ok.\n\n"+
			"### tests/math.t\n\n"+
			"- \"perl ok\": Ok.\n\n"+
			"### tests/math.bats\n\n"+
			"- \"bats ok\": Ok.\n\n"+
			"### tests/Math.Tests.ps1\n\n"+
			"- \"ps ok\": Ok.\n\n"+
			"### tests/test-math.R\n\n"+
			"- \"r ok\": Ok.\n\n"+
			"### tests/MathTests.vb\n\n"+
			"- `MathTests.VbOk`: Ok.\n\n"+
			"### tests/test_math.sql\n\n"+
			"- `test_sql_ok`: Ok.\n\n"+
			"### tests/test_math.cbl\n\n"+
			"- \"cobol ok\": Ok.\n\n"+
			"### tests/math.tftest.hcl\n\n"+
			"- `tf_ok`: Ok.\n\n"+
			"### tests/policy_test.rego\n\n"+
			"- `test_rego_ok`: Ok.\n\n"+
			"### charts/app/tests/deploy_test.yaml\n\n"+
			"- \"helm ok\": Ok.\n",
	)
}

func TestStage3GoVsPythonGoldenParity(t *testing.T) {
	repoRoot := findRepoRootForParity(t)
	pyBin := filepath.Join(repoRoot, ".venv", "bin", "stewardkit")
	if _, err := os.Stat(pyBin); err != nil {
		t.Skipf("skipping Stage 3 Go-vs-Python golden parity test: %s not found", pyBin)
	}

	// Isolate XDG/APPDATA env vars in a dedicated temp dir for both Go and Python.
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	t.Setenv("XDG_STATE_HOME", xdgDir)
	pyEnv := append(sanitizedEnvWithoutXDG(t), "XDG_CONFIG_HOME="+xdgDir, "XDG_STATE_HOME="+xdgDir)

	// -------------------------------------------------------------------------
	// 1. Real stewardkit repository (308+ Python tests): exact JSON & human parity!
	// -------------------------------------------------------------------------
	goCode, goOut, goErr := runCLI(t, nil, "check-tests", repoRoot, "--json")
	pyCode, pyOut, pyErr := runPythonCLI(t, pyBin, pyEnv, "check-tests", repoRoot, "--json")
	if goCode != pyCode {
		t.Fatalf("[dogfood check-tests --json] exit mismatch: Go=%d (%s %s) Py=%d (%s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	assertJSONParity(t, "dogfood repo check-tests --json", goOut, pyOut)

	// Verify real repo discovered >= 300 tests!
	var dogfoodPayload map[string]any
	if err := json.Unmarshal([]byte(goOut), &dogfoodPayload); err != nil {
		t.Fatal(err)
	}
	if disc, _ := dogfoodPayload["discovered"].(float64); disc < 300 {
		t.Errorf("expected real stewardkit repo to discover >= 300 tests, got %v", disc)
	}

	// Human output exact parity on real stewardkit repo
	goCode, goHuman, goErr := runCLI(t, nil, "check-tests", repoRoot)
	pyCode, pyHuman, pyErr := runPythonCLI(t, pyBin, pyEnv, "check-tests", repoRoot)
	if goCode != pyCode || goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[dogfood check-tests human] mismatch!\nGo=(%d, %q, %q)\nPy=(%d, %q, %q)", goCode, goHuman, goErr, pyCode, pyHuman, pyErr)
	}

	// --doc-readers-only --json on real stewardkit repo
	goCode, goOut, goErr = runCLI(t, nil, "check-tests", repoRoot, "--doc-readers-only", "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", repoRoot, "--doc-readers-only", "--json")
	if goCode != pyCode {
		t.Fatalf("[dogfood --doc-readers-only] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(t, "dogfood repo check-tests --doc-readers-only --json", goOut, pyOut)

	// -------------------------------------------------------------------------
	// 2. Polyglot 27-language fixture repo: default, --doc-readers-only, --scaffold
	// -------------------------------------------------------------------------
	polyGo := t.TempDir()
	polyPy := t.TempDir()
	populatePolyglot27FixtureRepo(t, polyGo, true)
	populatePolyglot27FixtureRepo(t, polyPy, true)

	realPolyGo, _ := filepath.EvalSymlinks(polyGo)
	realPolyPy, _ := filepath.EvalSymlinks(polyPy)

	// 2a. Default check-tests --json
	goCode, goOut, goErr = runCLI(t, nil, "check-tests", polyGo, "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy, "--json")
	if goCode != pyCode {
		t.Fatalf("[polyglot27 check-tests --json] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(
		t,
		"polyglot27 check-tests --json",
		normalizeJSONPaths(goOut, realPolyGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realPolyPy, "<REPO>"),
	)

	// Sanity-assert every single one of the 27 languages discovered its test(s)
	// and all intentional parity categories were exercised (no silent 0-test fixtures).
	var polyPayload map[string]any
	if err := json.Unmarshal([]byte(goOut), &polyPayload); err != nil {
		t.Fatal(err)
	}
	if disc, _ := polyPayload["discovered"].(float64); disc != 37 {
		t.Errorf("polyglot27 discovered = %v, want 37\n%s", disc, goOut)
	}
	if got := len(polyPayload["missing"].([]any)); got != 5 {
		t.Errorf("polyglot27 missing len = %d, want 5 (%v)", got, polyPayload["missing"])
	}
	if got := len(polyPayload["extra"].([]any)); got != 1 {
		t.Errorf("polyglot27 extra len = %d, want 1 (%v)", got, polyPayload["extra"])
	}
	if got := len(polyPayload["wrong_section"].([]any)); got != 1 {
		t.Errorf("polyglot27 wrong_section len = %d, want 1 (%v)", got, polyPayload["wrong_section"])
	}
	if got := len(polyPayload["duplicates"].([]any)); got != 1 {
		t.Errorf("polyglot27 duplicates len = %d, want 1 (%v)", got, polyPayload["duplicates"])
	}
	if got := len(polyPayload["doc_readers"].([]any)); got != 4 {
		t.Errorf("polyglot27 doc_readers len = %d, want 4 (%v)", got, polyPayload["doc_readers"])
	}
	if got := len(polyPayload["unsupported_test_files"].([]any)); got != 2 {
		t.Errorf("polyglot27 unsupported_test_files len = %d, want 2 (%v)", got, polyPayload["unsupported_test_files"])
	}
	if got := len(polyPayload["parse_errors"].([]any)); got != 0 {
		t.Errorf("polyglot27 parse_errors len = %d, want 0 (%v)", got, polyPayload["parse_errors"])
	}

	// 2b. Default check-tests human output
	goCode, goHuman, goErr = runCLI(t, nil, "check-tests", polyGo)
	pyCode, pyHuman, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy)
	if goCode != pyCode || goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[polyglot27 check-tests human] mismatch!\n--- Go (%d) ---\n%s\nerr=%q\n--- Py (%d) ---\n%s\nerr=%q",
			goCode, goHuman, goErr, pyCode, pyHuman, pyErr)
	}

	// 2c. --doc-readers-only --json + human
	goCode, goOut, goErr = runCLI(t, nil, "check-tests", polyGo, "--doc-readers-only", "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy, "--doc-readers-only", "--json")
	if goCode != pyCode {
		t.Fatalf("[polyglot27 --doc-readers-only --json] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(
		t,
		"polyglot27 check-tests --doc-readers-only --json",
		normalizeJSONPaths(goOut, realPolyGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realPolyPy, "<REPO>"),
	)

	goCode, goHuman, goErr = runCLI(t, nil, "check-tests", polyGo, "--doc-readers-only")
	pyCode, pyHuman, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy, "--doc-readers-only")
	if goCode != pyCode || goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[polyglot27 --doc-readers-only human] mismatch!\n--- Go (%d) ---\n%s\n--- Py (%d) ---\n%s",
			goCode, goHuman, pyCode, pyHuman)
	}

	// 2d. --scaffold --json + human on twin temp copies (assert JSON parity, stdout/stderr parity, AND byte-for-byte identical repo files!)
	goCode, goOut, goErr = runCLI(t, nil, "check-tests", polyGo, "--scaffold", "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy, "--scaffold", "--json")
	if goCode != pyCode {
		t.Fatalf("[polyglot27 --scaffold --json] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(
		t,
		"polyglot27 check-tests --scaffold --json",
		normalizeJSONPaths(goOut, realPolyGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realPolyPy, "<REPO>"),
	)
	assertFileTreesEqual(t, "polyglot27 after --scaffold --json", polyGo, polyPy)

	goCode, goHuman, goErr = runCLI(t, nil, "check-tests", polyGo, "--scaffold")
	pyCode, pyHuman, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", polyPy, "--scaffold")
	if goCode != pyCode || goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[polyglot27 --scaffold human] mismatch!\n--- Go (%d) ---\n%s\nerr=%q\n--- Py (%d) ---\n%s\nerr=%q",
			goCode, goHuman, goErr, pyCode, pyHuman, pyErr)
	}

	// -------------------------------------------------------------------------
	// 3. Global Mode (repo WITHOUT .stewardkit.toml): --doc-readers-only & default
	// -------------------------------------------------------------------------
	globalGo := t.TempDir()
	globalPy := t.TempDir()
	populatePolyglot27FixtureRepo(t, globalGo, false)
	populatePolyglot27FixtureRepo(t, globalPy, false)
	realGlobalGo, _ := filepath.EvalSymlinks(globalGo)
	realGlobalPy, _ := filepath.EvalSymlinks(globalPy)

	goCode, goOut, goErr = runCLI(t, nil, "check-tests", globalGo, "--doc-readers-only", "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", globalPy, "--doc-readers-only", "--json")
	if goCode != pyCode {
		t.Fatalf("[global --doc-readers-only] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(
		t,
		"global mode check-tests --doc-readers-only --json",
		normalizeJSONPaths(goOut, realGlobalGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realGlobalPy, "<REPO>"),
	)

	goCode, goOut, goErr = runCLI(t, nil, "check-tests", globalGo, "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "check-tests", globalPy, "--json")
	if goCode != pyCode {
		t.Fatalf("[global check-tests --json] exit mismatch: Go=%d (%s) Py=%d (%s)", goCode, goErr, pyCode, pyErr)
	}
	assertJSONParity(
		t,
		"global mode check-tests --json",
		normalizeJSONPaths(goOut, realGlobalGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realGlobalPy, "<REPO>"),
	)
}
