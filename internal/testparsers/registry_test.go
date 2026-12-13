package testparsers_test

import (
	"os"
	"path/filepath"
	"reflect"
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
	for _, adapter := range testparsers.AllLanguageAdapters {
		if seen[adapter.Name] {
			t.Errorf("duplicate adapter name %q", adapter.Name)
		}
		seen[adapter.Name] = true
		if adapter.MatchesFile == nil {
			t.Errorf("adapter %q has nil MatchesFile", adapter.Name)
		}
		if adapter.Discover == nil {
			t.Errorf("adapter %q has nil Discover", adapter.Name)
		}
		if !testparsers.ValidDocReaderModes[adapter.DocReaderMode] {
			t.Errorf("adapter %q has invalid DocReaderMode %q", adapter.Name, adapter.DocReaderMode)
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
		case testparsers.DocReaderModeLexer:
			lexerCount++
			if adapter.CheckDocReaders == nil {
				t.Errorf("adapter %q (lexer) has nil CheckDocReaders", adapter.Name)
			}
		case testparsers.DocReaderModeNonFileIODSL:
			dslCount++
			if adapter.CheckDocReaders != nil {
				t.Errorf("adapter %q (non_file_io_dsl) should have nil CheckDocReaders", adapter.Name)
			}
			if strings.TrimSpace(adapter.DocReaderNote) == "" {
				t.Errorf("adapter %q (non_file_io_dsl) must have non-empty DocReaderNote", adapter.Name)
			}
		}
	}

	if astCount != 1 || lexerCount != 24 || dslCount != 2 {
		t.Errorf("doc_reader_mode counts: ast=%d lexer=%d non_file_io_dsl=%d, want 1/24/2", astCount, lexerCount, dslCount)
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
}
