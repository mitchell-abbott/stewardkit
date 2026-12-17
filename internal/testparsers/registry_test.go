package testparsers_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func TestRegistryCanonicalAdaptersAndContracts(t *testing.T) {
	t.Parallel()

	wantNames := []string{
		"Python",
		"JS/TS/TSX",
		"Go",
		"Rust",
		"Java",
		"Kotlin",
		"C#",
		"Swift",
		"PHP",
		"Zig",
		"C/C++",
		"Dart",
		"Gleam",
		"Elixir",
		"Scala",
		"Ruby",
		"Lua",
		"Perl",
		"Bats",
		"PowerShell",
		"R",
		"VB.NET",
		"SQL",
		"COBOL",
		"Terraform/OpenTofu",
		"OPA/Rego",
		"Helm",
	}

	if len(testparsers.AllLanguageAdapters) != 27 {
		t.Fatalf("len(AllLanguageAdapters) = %d, want 27", len(testparsers.AllLanguageAdapters))
	}
	gotNames := testparsers.SupportedLanguageNames()
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("SupportedLanguageNames() =\n%v\nwant:\n%v", gotNames, wantNames)
	}
	wantSummary := strings.Join(wantNames, ", ")
	if got := testparsers.SupportedLanguageSummary(); got != wantSummary {
		t.Errorf("SupportedLanguageSummary() = %q, want %q", got, wantSummary)
	}

	extra := testparsers.ExtraLanguageAdapters()
	if len(extra) != 25 {
		t.Fatalf("len(ExtraLanguageAdapters()) = %d, want 25", len(extra))
	}
	for i, a := range extra {
		if a.Name != wantNames[i+2] {
			t.Errorf("ExtraLanguageAdapters()[%d].Name = %q, want %q", i, a.Name, wantNames[i+2])
		}
	}

	seen := make(map[string]bool, len(testparsers.AllLanguageAdapters))
	astCount, lexerCount, dslCount := 0, 0, 0
	sourceDocReaderCount := 0
	pathOnlyCount := 0
	for _, adapter := range testparsers.AllLanguageAdapters {
		if seen[adapter.Name] {
			t.Errorf("duplicate adapter name %q", adapter.Name)
		}
		seen[adapter.Name] = true
		if adapter.MatchesFile == nil {
			t.Errorf("adapter %q has nil MatchesFile", adapter.Name)
		}
		if len(adapter.TestExtensions) == 0 {
			t.Errorf("adapter %q has empty TestExtensions", adapter.Name)
		}
		for _, ext := range adapter.TestExtensions {
			if ext == "" || ext[0] != '.' || ext != strings.ToLower(ext) {
				t.Errorf("adapter %q has non-canonical TestExtension %q (want lowercase starting with '.')", adapter.Name, ext)
			}
		}
		if adapter.Discover == nil {
			t.Errorf("adapter %q has nil Discover", adapter.Name)
		}
		if adapter.DiscoverSource == nil {
			t.Errorf("adapter %q has nil DiscoverSource", adapter.Name)
		}
		if !testparsers.ValidDocReaderModes[adapter.DocReaderMode] {
			t.Errorf("adapter %q has invalid DocReaderMode %q", adapter.Name, adapter.DocReaderMode)
		}

		if adapter.Name == "Rust" || adapter.Name == "Zig" {
			pathOnlyCount++
			if adapter.MatchesPathOnly == nil {
				t.Errorf("adapter %q has nil MatchesPathOnly", adapter.Name)
			}
			if adapter.MatchesContent == nil {
				t.Errorf("adapter %q has nil MatchesContent", adapter.Name)
			}
		} else {
			if adapter.MatchesPathOnly != nil || adapter.MatchesContent != nil {
				t.Errorf("adapter %q unexpectedly defines MatchesPathOnly/MatchesContent", adapter.Name)
			}
		}

		switch adapter.DocReaderMode {
		case testparsers.DocReaderModeAST:
			astCount++
			if adapter.Name != "Python" {
				t.Errorf("unexpected AST adapter %q", adapter.Name)
			}
			if adapter.CheckDocReaders == nil {
				t.Errorf("adapter %q (ast) has nil CheckDocReaders", adapter.Name)
			}
			if adapter.CheckDocReadersSource == nil {
				t.Errorf("adapter %q (ast) has nil CheckDocReadersSource", adapter.Name)
			} else {
				sourceDocReaderCount++
			}
			if adapter.DiscoverAndCheckDocReadersSource == nil {
				t.Errorf("adapter %q (ast) has nil DiscoverAndCheckDocReadersSource", adapter.Name)
			}
		case testparsers.DocReaderModeLexer:
			lexerCount++
			if adapter.CheckDocReaders == nil {
				t.Errorf("adapter %q (lexer) has nil CheckDocReaders", adapter.Name)
			}
			if adapter.CheckDocReadersSource == nil {
				t.Errorf("adapter %q (lexer) has nil CheckDocReadersSource", adapter.Name)
			} else {
				sourceDocReaderCount++
			}
			if adapter.DiscoverAndCheckDocReadersSource != nil {
				t.Errorf("adapter %q (lexer) unexpectedly defines DiscoverAndCheckDocReadersSource", adapter.Name)
			}
		case testparsers.DocReaderModeNonFileIODSL:
			dslCount++
			if adapter.CheckDocReaders != nil {
				t.Errorf("adapter %q (non_file_io_dsl) should have nil CheckDocReaders", adapter.Name)
			}
			if adapter.CheckDocReadersSource != nil {
				t.Errorf("adapter %q (non_file_io_dsl) should have nil CheckDocReadersSource", adapter.Name)
			}
			if adapter.DiscoverAndCheckDocReadersSource != nil {
				t.Errorf("adapter %q (non_file_io_dsl) should have nil DiscoverAndCheckDocReadersSource", adapter.Name)
			}
			if strings.TrimSpace(adapter.DocReaderNote) == "" {
				t.Errorf("adapter %q (non_file_io_dsl) must have non-empty DocReaderNote", adapter.Name)
			}
		}
	}

	if astCount != 1 || lexerCount != 24 || dslCount != 2 {
		t.Errorf("doc_reader_mode counts: ast=%d lexer=%d non_file_io_dsl=%d, want 1/24/2", astCount, lexerCount, dslCount)
	}
	if sourceDocReaderCount != 25 {
		t.Errorf("CheckDocReadersSource count = %d, want 25", sourceDocReaderCount)
	}
	if pathOnlyCount != 2 {
		t.Errorf("MatchesPathOnly/MatchesContent count = %d, want 2 (Rust, Zig)", pathOnlyCount)
	}
}

func TestRegistryUnsupportedTestFileRe(t *testing.T) {
	t.Parallel()

	shouldMatch := []string{
		"UserTest.hs",
		"UserSpec.hs",
		"auth_test.clj",
		"auth_test.cljs",
		"auth_test.cljc",
		"OrderTest.fs",
		"OrderTests.fs",
		"worker_SUITE.erl",
		"worker_tests.erl",
		"runtests.jl",
		"math_test.jl",
		"RouterTest.groovy",
		"RouterSpec.groovy",
		"Counter.t.sol",
	}
	for _, name := range shouldMatch {
		if !testparsers.UnsupportedTestFileRe.MatchString(name) {
			t.Errorf("UnsupportedTestFileRe did not match %q", name)
		}
	}

	shouldNotMatch := []string{
		"helper.go",
		"test_app.py",
		"app.test.ts",
		"my_runtests.jl",
		"User.hs",
		"Order.fs",
		"Counter.sol",
		"README.md",
	}
	for _, name := range shouldNotMatch {
		if testparsers.UnsupportedTestFileRe.MatchString(name) {
			t.Errorf("UnsupportedTestFileRe unexpectedly matched %q", name)
		}
	}

	t.Run("gdscript_unsupported_test_files", func(t *testing.T) {
		for _, name := range []string{"test_player.gd", "player_test.gd"} {
			if !testparsers.UnsupportedTestFileRe.MatchString(name) {
				t.Errorf("UnsupportedTestFileRe did not match %q", name)
			}
		}
		for _, name := range []string{"player.gd", "my_test_player.gd"} {
			if testparsers.UnsupportedTestFileRe.MatchString(name) {
				t.Errorf("UnsupportedTestFileRe unexpectedly matched %q", name)
			}
		}
	})
}

func TestRegistryAdapterForFileAll27Languages(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cases := []struct {
		rel      string
		content  string
		wantLang string
	}{
		{"tests/test_py.py", "def test_ok(): pass\n", "Python"},
		{"tests/app.test.tsx", "test('ok', () => {});\n", "JS/TS/TSX"},
		{"pkg/math_test.go", "package pkg\nfunc TestAdd(t *testing.T) {}\n", "Go"},
		{"tests/math.rs", "#[test]\nfn adds() {}\n", "Rust"},
		{"tests/MathTest.java", "class MathTest { @Test void adds() {} }\n", "Java"},
		{"tests/MathTest.kt", "class MathTest { @Test fun adds() {} }\n", "Kotlin"},
		{"tests/MathTests.cs", "class MathTests { [Fact] void Adds() {} }\n", "C#"},
		{"tests/MathTests.swift", "final class MathTests: XCTestCase { func testAdds() {} }\n", "Swift"},
		{"tests/MathTest.php", "<?php class MathTest { public function testAdds() {} }\n", "PHP"},
		{"tests/math_test.zig", "test \"adds\" {}\n", "Zig"},
		{"tests/math_test.cpp", "TEST(Math, Adds) {}\n", "C/C++"},
		{"tests/math_test.dart", "void main() { test('adds', () {}); }\n", "Dart"},
		{"tests/math_test.gleam", "pub fn adds_test() { Nil }\n", "Gleam"},
		{"tests/math_test.exs", "defmodule MathTest do test \"adds\" do :ok end end\n", "Elixir"},
		{"tests/MathSuite.scala", "class MathSuite { test(\"adds\") {} }\n", "Scala"},
		{"tests/math_spec.rb", "describe 'math' do it 'adds' do end end\n", "Ruby"},
		{"tests/math_spec.lua", "it('adds', function() end)\n", "Lua"},
		{"tests/math.t", "subtest 'adds' => sub {};\n", "Perl"},
		{"tests/math.bats", "@test \"adds\" { true; }\n", "Bats"},
		{"tests/Math.Tests.ps1", "It 'adds' { $true }\n", "PowerShell"},
		{"tests/test-math.R", "test_that('adds', { expect_true(TRUE) })\n", "R"},
		{"tests/MathTests.vb", "Public Class MathTests\n<Fact>\nPublic Sub Adds()\nEnd Sub\nEnd Class\n", "VB.NET"},
		{"tests/test_math.sql", "CREATE FUNCTION test_adds() RETURNS void AS $$ $$ LANGUAGE sql;\n", "SQL"},
		{"tests/test_math.cbl", "       TESTCASE 'adds'\n", "COBOL"},
		{"tests/math.tftest.hcl", "run \"adds\" {}\n", "Terraform/OpenTofu"},
		{"tests/policy_test.rego", "package p\ntest_allow { true }\n", "OPA/Rego"},
		{"charts/app/tests/deploy_test.yaml", "tests:\n  - it: deploys\n", "Helm"},
	}

	if len(cases) != len(testparsers.AllLanguageAdapters) {
		t.Fatalf("test cases count = %d, want %d", len(cases), len(testparsers.AllLanguageAdapters))
	}

	for _, tc := range cases {
		full := filepath.Join(tmp, filepath.FromSlash(tc.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		adapter, ok := testparsers.AdapterForFile(full, tc.rel)
		if !ok || adapter == nil {
			t.Errorf("AdapterForFile(%q) returned unmatched, want %q", tc.rel, tc.wantLang)
			continue
		}
		if adapter.Name != tc.wantLang {
			t.Errorf("AdapterForFile(%q) = %q, want %q", tc.rel, adapter.Name, tc.wantLang)
		}
	}

	// Non-test file returns unmatched
	plain := filepath.Join(tmp, "README.md")
	if err := os.WriteFile(plain, []byte("# Docs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if adapter, ok := testparsers.AdapterForFile(plain, "README.md"); ok || adapter != nil {
		t.Errorf("AdapterForFile(README.md) = (%v, %v), want (nil, false)", adapter, ok)
	}

	t.Run("matches_test_path_all_27_languages_no_io", func(t *testing.T) {
		for _, tc := range cases {
			if !testparsers.MatchesTestPath(tc.rel) {
				t.Errorf("MatchesTestPath(%q) = false, want true (%s)", tc.rel, tc.wantLang)
			}
			winPath := strings.ReplaceAll(tc.rel, "/", `\`)
			if !testparsers.MatchesTestPath(winPath) {
				t.Errorf("MatchesTestPath(%q) = false, want true (%s)", winPath, tc.wantLang)
			}
			dotPath := "./" + tc.rel
			adapter, ok := testparsers.AdapterForTestPath(dotPath)
			if !ok || adapter == nil || adapter.Name != tc.wantLang {
				t.Errorf("AdapterForTestPath(%q) = (%v, %v), want (%q, true)", dotPath, adapter, ok, tc.wantLang)
			}
		}

		// Non-test production paths (including Rust/Zig files outside tests/ that
		// would require content probing on disk) must return false without I/O.
		prodPaths := []string{
			"",
			".",
			"/",
			"tests/",
			"README.md",
			"src/app.py",
			"src/api.ts",
			"cmd/server.go",
			"src/lib.rs",
			"tests/mod.rs",
			"src/Service.java",
			"src/Screen.kt",
			"src/Service.cs",
			"Sources/App.swift",
			"src/Controller.php",
			"src/main.zig",
			"src/engine.cpp",
			"lib/main.dart",
			"src/app.gleam",
			"lib/app.ex",
			"src/Main.scala",
			"lib/app.rb",
			"src/mod.lua",
			"lib/App.pm",
			"scripts/deploy.sh",
			"scripts/Deploy.ps1",
			"R/model.R",
			"src/Ledger.vb",
			"db/queries.sql",
			"src/PAYROLL.cbl",
			"infra/main.tf",
			"policy/authz.rego",
			"charts/app/values.yaml",
		}
		for _, p := range prodPaths {
			if testparsers.MatchesTestPath(p) {
				t.Errorf("MatchesTestPath(%q) = true, want false", p)
			}
			if a, ok := testparsers.AdapterForTestPath(p); ok || a != nil {
				t.Errorf("AdapterForTestPath(%q) = (%v, %v), want (nil, false)", p, a, ok)
			}
		}
	})

	t.Run("LP1_R1_9_ext_indexed_dispatch_parity", func(t *testing.T) {
		linearScan := func(relPosix string) (*testparsers.LanguageAdapter, bool) {
			raw := strings.ReplaceAll(strings.TrimSpace(relPosix), `\`, "/")
			for strings.HasPrefix(raw, "./") {
				raw = raw[2:]
			}
			raw = strings.TrimLeft(raw, "/")
			if raw == "" || raw == "." || strings.HasSuffix(raw, "/") {
				return nil, false
			}
			norm := filepath.ToSlash(filepath.Clean(raw))
			if norm == "" || norm == "." || norm == ".." {
				return nil, false
			}
			base := filepath.Base(norm)
			if base == "" || base == "." || base == "/" || base == ".." {
				return nil, false
			}
			for i := range testparsers.AllLanguageAdapters {
				a := &testparsers.AllLanguageAdapters[i]
				if a.MatchesPathOnly != nil {
					if matched, _ := a.MatchesPathOnly(base, norm); matched {
						return a, true
					}
					continue
				}
				if a.MatchesFile != nil && a.MatchesFile(base, norm) {
					return a, true
				}
			}
			return nil, false
		}

		allPaths := []string{
			"tests/test_py.py", "tests/test_py.PY", "tests/app.test.tsx", "tests/app.spec.mts",
			"pkg/math_test.go", "tests/math.rs", "src/lib.rs", "tests/MathTest.java",
			"tests/MathTest.kt", "tests/MathTests.cs", "tests/MathTests.swift", "tests/MathTest.php",
			"tests/math_test.zig", "src/main.zig", "tests/math_test.cpp", "tests/math_test.c",
			"tests/math_test.dart", "tests/math_test.gleam", "tests/math_test.exs",
			"tests/MathSuite.scala", "tests/math_spec.rb", "tests/math_spec.lua",
			"tests/math.t", "tests/math.T", "tests/math.bats",
			"tests/Math.Tests.ps1", "tests/math.tests.PS1",
			"tests/test-math.R", "tests/test_math.r", "tests/MathTests.vb", "tests/MathTests.VB",
			"tests/test_math.sql", "tests/test_math.SQL",
			"tests/test_math.cbl", "tests/TEST_MATH.CBL", "tests/math.cut", "tests/math.CUT",
			"tests/math.tftest.hcl", "tests/math.tofutest.hcl", "tests/math.tftest.json", "tests/math.tofutest.JSON",
			"tests/policy_test.rego", "tests/policy_test.REGO",
			"charts/app/tests/deploy_test.yaml", "charts/app/tests/deploy_test.YAML", "charts/app/tests/deploy_test.yml",
			"README.md", "docs/intent.md", "Makefile", ".gitignore", "config.toml", "src/app.py",
		}
		for _, p := range allPaths {
			gotA, gotOK := testparsers.AdapterForTestPath(p)
			wantA, wantOK := linearScan(p)
			if gotOK != wantOK || (gotA == nil) != (wantA == nil) || (gotA != nil && gotA.Name != wantA.Name) {
				t.Errorf("AdapterForTestPath(%q) = (%v, %v), linear scan = (%v, %v)", p, gotA, gotOK, wantA, wantOK)
			}
		}
	})
}

func TestRegistryMatchAdapterInRootAndSourceHooks(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	outside := t.TempDir()

	write := func(base, rel string, data []byte) string {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return full
	}

	// Path-only matched files return hasSource=false (zero disk reads during matching).
	pyPath := write(tmp, "tests/test_py.py", []byte("def test_ok():\n    assert True\n"))
	adapter, src, hasSource, err := testparsers.MatchAdapterInRoot(tmp, pyPath, "tests/test_py.py")
	if err != nil || adapter == nil || adapter.Name != "Python" || hasSource || src != "" {
		t.Fatalf("MatchAdapterInRoot(tests/test_py.py) = (%v, %q, %v, %v), want Python/no-source", adapter, src, hasSource, err)
	}

	rustInTests := write(tmp, "tests/math.rs", []byte("#[test]\nfn adds() {}\n"))
	adapter, src, hasSource, err = testparsers.MatchAdapterInRoot(tmp, rustInTests, "tests/math.rs")
	if err != nil || adapter == nil || adapter.Name != "Rust" || hasSource || src != "" {
		t.Fatalf("MatchAdapterInRoot(tests/math.rs) = (%v, %q, %v, %v), want Rust/no-source", adapter, src, hasSource, err)
	}

	// Content-probed Rust & Zig files outside tests/ read once via os.Root and return source.
	rustSrcText := "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[test]\nfn adds() {}\n"
	rustLib := write(tmp, "src/lib.rs", []byte("\xef\xbb\xbf"+strings.ReplaceAll(rustSrcText, "\n", "\r\n")))
	adapter, src, hasSource, err = testparsers.MatchAdapterInRoot(tmp, rustLib, "src/lib.rs")
	if err != nil || adapter == nil || adapter.Name != "Rust" || !hasSource || src != rustSrcText {
		t.Fatalf("MatchAdapterInRoot(src/lib.rs) = (%v, %q, %v, %v), want Rust + normalized source", adapter, src, hasSource, err)
	}

	zigSrcText := "const std = @import(\"std\");\ntest \"adds\" {}\n"
	zigLib := write(tmp, "src/math.zig", []byte(zigSrcText))
	adapter, src, hasSource, err = testparsers.MatchAdapterInRoot(tmp, zigLib, "src/math.zig")
	if err != nil || adapter == nil || adapter.Name != "Zig" || !hasSource || src != zigSrcText {
		t.Fatalf("MatchAdapterInRoot(src/math.zig) = (%v, %q, %v, %v), want Zig + source", adapter, src, hasSource, err)
	}

	// Non-test .rs and .zig files outside tests/ do not match.
	rustPlain := write(tmp, "src/plain.rs", []byte("pub fn plain() {}\n"))
	if a, _, _, err := testparsers.MatchAdapterInRoot(tmp, rustPlain, "src/plain.rs"); err != nil || a != nil {
		t.Errorf("MatchAdapterInRoot(src/plain.rs) = (%v, %v), want (nil, nil)", a, err)
	}
	zigPlain := write(tmp, "src/plain.zig", []byte("pub fn plain() void {}\n"))
	if a, _, _, err := testparsers.MatchAdapterInRoot(tmp, zigPlain, "src/plain.zig"); err != nil || a != nil {
		t.Errorf("MatchAdapterInRoot(src/plain.zig) = (%v, %v), want (nil, nil)", a, err)
	}

	// Non-UTF-8 .rs outside tests/ fails closed cleanly as non-matching (matching IsRustTestFile).
	rustBadUTF8 := write(tmp, "src/bad.rs", []byte{0xff, 0xfe, '#', '[', 't', 'e', 's', 't', ']'})
	if a, _, _, err := testparsers.MatchAdapterInRoot(tmp, rustBadUTF8, "src/bad.rs"); err != nil || a != nil {
		t.Errorf("MatchAdapterInRoot(src/bad.rs) = (%v, %v), want (nil, nil)", a, err)
	}

	// Symlinked .rs outside tests/ rejected by os.Root fail-closed.
	if runtime.GOOS != "windows" {
		outsideRS := write(outside, "leak.rs", []byte("#[test]\nfn leaked() {}\n"))
		linkRS := filepath.Join(tmp, "src", "link.rs")
		if err := os.Symlink(outsideRS, linkRS); err != nil {
			t.Fatal(err)
		}
		if a, _, _, err := testparsers.MatchAdapterInRoot(tmp, linkRS, "src/link.rs"); err != nil || a != nil {
			t.Errorf("MatchAdapterInRoot(symlink src/link.rs) = (%v, %v), want (nil, nil)", a, err)
		}
	}

	// Python CheckDocReadersSource matches ScanPythonFileForDocReaders 1:1 on syntax errors.
	pyAdapter := &testparsers.AllLanguageAdapters[0]
	if _, err := pyAdapter.CheckDocReadersSource("def test_bad(:\n    pass\n", "tests/test_bad.py"); err == nil || !strings.Contains(err.Error(), "Python syntax error:") {
		t.Errorf("Python CheckDocReadersSource syntax error = %v, want Python syntax error", err)
	}
	findings, err := pyAdapter.CheckDocReadersSource("from pathlib import Path\ndef test_reads():\n    Path('README.md').read_text()\n", "tests/test_doc.py")
	if err != nil || len(findings) != 1 || findings[0].TestName != "test_reads" {
		t.Errorf("Python CheckDocReadersSource findings = (%+v, %v), want 1 finding", findings, err)
	}

	// Terraform DiscoverTestsSourceWithPath preserves .json extension dispatch on malformed JSON.
	var tfAdapter *testparsers.LanguageAdapter
	for i := range testparsers.AllLanguageAdapters {
		if testparsers.AllLanguageAdapters[i].Name == "Terraform/OpenTofu" {
			tfAdapter = &testparsers.AllLanguageAdapters[i]
			break
		}
	}
	if tfAdapter == nil {
		t.Fatal("Terraform/OpenTofu adapter not found")
	}
	badJSON := testparsers.DiscoverTestsSourceWithPath(tfAdapter, "not valid json", "tests/bad.tftest.json")
	if !strings.Contains(badJSON.ParseError, "invalid JSON") {
		t.Errorf("DiscoverTestsSourceWithPath(.tftest.json invalid) ParseError = %q, want invalid JSON", badJSON.ParseError)
	}
}
