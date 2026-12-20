package testparsers

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func cfWriteFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func cfAssertSliceEqual(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("slice mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func TestCFamilyFileMatchers(t *testing.T) {
	tmp := t.TempDir()

	// Python
	if !IsPythonTestFile("tests/test_alpha.py", "tests/test_alpha.py") ||
		!IsPythonTestFile("tests/alpha_test.py", "tests/alpha_test.py") ||
		IsPythonTestFile("tests/conftest.py", "tests/conftest.py") {
		t.Fatalf("unexpected IsPythonTestFile result")
	}

	// JS/TS/TSX
	for _, okName := range []string{"a.test.js", "a.spec.mjs", "a.test.cjs", "a.spec.ts", "a.test.tsx"} {
		if !IsJSTestFile(okName, okName) {
			t.Fatalf("expected IsJSTestFile(%q) = true", okName)
		}
	}
	if IsJSTestFile("widget.tsx", "widget.tsx") {
		t.Fatalf("expected IsJSTestFile(widget.tsx) = false")
	}

	// Go
	if !IsGoTestFile("pkg/math_test.go", "pkg/math_test.go") || IsGoTestFile("pkg/math.go", "pkg/math.go") {
		t.Fatalf("unexpected IsGoTestFile result")
	}

	// Java / Kotlin / C# / Swift / PHP
	for _, tc := range []struct {
		name string
		fn   func(string, string) bool
		good []string
		bad  []string
	}{
		{"Java", IsJavaTestFile, []string{"OrderTest.java", "OrderTests.java", "OrderTestCase.java", "OrderIT.java"}, []string{"Order.java"}},
		{"Kotlin", IsKotlinTestFile, []string{"CalcTest.kt", "CalcTests.kt", "CalcSpec.kt"}, []string{"Calc.kt"}},
		{"C#", IsCSharpTestFile, []string{"BillingTest.cs", "BillingTests.cs"}, []string{"Billing.cs"}},
		{"Swift", IsSwiftTestFile, []string{"AccountTest.swift", "AccountTests.swift"}, []string{"Account.swift"}},
		{"PHP", IsPHPTestFile, []string{"CartTest.php", "CartTests.php"}, []string{"Cart.php"}},
	} {
		for _, g := range tc.good {
			if !tc.fn(g, g) {
				t.Fatalf("%s: expected %q to match", tc.name, g)
			}
		}
		for _, b := range tc.bad {
			if tc.fn(b, b) {
				t.Fatalf("%s: expected %q not to match", tc.name, b)
			}
		}
	}

	// Rust matcher: filename, tests/ dir (excluding mod.rs/common.rs), and content attribute sniffing
	rsTestName := cfWriteFile(t, tmp, "src/foo_test.rs", "fn helper() {}\n")
	rsTestPrefix := cfWriteFile(t, tmp, "src/test_bar.rs", "fn helper() {}\n")
	rsInt := cfWriteFile(t, tmp, "tests/integration.rs", "fn integration() {}\n")
	rsCommon := cfWriteFile(t, tmp, "tests/common.rs", "pub fn helper() {}\n")
	rsMod := cfWriteFile(t, tmp, "tests/common/mod.rs", "pub fn setup() {}\n")
	rsAttr := cfWriteFile(t, tmp, "src/math.rs", "#[test]\nfn adds() {}\n")
	rsCfg := cfWriteFile(t, tmp, "src/cfg_mod.rs", "#[cfg(test)]\nmod tests {}\n")
	rsTokio := cfWriteFile(t, tmp, "src/async_worker.rs", "#[tokio::test]\nasync fn runs() {}\n")
	rsLib := cfWriteFile(t, tmp, "src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")

	if !IsRustTestFile(rsTestName, "src/foo_test.rs") ||
		!IsRustTestFile(rsTestPrefix, "src/test_bar.rs") ||
		!IsRustTestFile(rsInt, "tests/integration.rs") ||
		!IsRustTestFile(rsAttr, "src/math.rs") ||
		!IsRustTestFile(rsCfg, "src/cfg_mod.rs") ||
		!IsRustTestFile(rsTokio, "src/async_worker.rs") {
		t.Fatalf("expected Rust test files to match")
	}
	if IsRustTestFile(rsCommon, "tests/common.rs") ||
		IsRustTestFile(rsMod, "tests/common/mod.rs") ||
		IsRustTestFile(rsLib, "src/lib.rs") {
		t.Fatalf("expected Rust non-test files not to match")
	}

	t.Run("issue96_jsts_and_kotlin_extensions", func(t *testing.T) {
		for _, okJS := range []string{
			"app.test.mts", "app.spec.mts",
			"app.test.cts", "app.spec.cts",
			"app.test.jsx", "app.spec.jsx",
		} {
			if !IsJSTestFile(okJS, okJS) {
				t.Errorf("IsJSTestFile(%q) = false, want true", okJS)
			}
		}
		for _, badJS := range []string{"app.mts", "app.cts", "app.jsx"} {
			if IsJSTestFile(badJS, badJS) {
				t.Errorf("IsJSTestFile(%q) = true, want false", badJS)
			}
		}
		for _, okKt := range []string{"FooIT.kt", "FooTestCase.kt"} {
			if !IsKotlinTestFile(okKt, okKt) {
				t.Errorf("IsKotlinTestFile(%q) = false, want true", okKt)
			}
		}
		for _, badKt := range []string{"Foo.kt", "FooITCase.kt"} {
			if IsKotlinTestFile(badKt, badKt) {
				t.Errorf("IsKotlinTestFile(%q) = true, want false", badKt)
			}
		}
	})
}

func TestPythonDiscoveryTopLevelAsyncClassesUnittestAndOptOut(t *testing.T) {
	tmp := t.TempDir()

	pyFile := cfWriteFile(t, tmp, "test_sample.py", ""+
		"def helper():\n"+
		"    pass\n\n"+
		"def test_sync_case():\n"+
		"    def test_nested_ignored():\n"+
		"        pass\n"+
		"    assert True\n\n"+
		"async def test_async_case():\n"+
		"    assert True\n\n"+
		"class TestSuite:\n"+
		"    def test_method_one(self):\n"+
		"        assert True\n"+
		"    async def test_method_two(self):\n"+
		"        assert True\n"+
		"    def helper_method(self):\n"+
		"        pass\n")

	found, err := DiscoverPythonTests(pyFile)
	if err != nil {
		t.Fatalf("DiscoverPythonTests failed: %v", err)
	}
	if found.ParseError != "" {
		t.Fatalf("unexpected ParseError: %s", found.ParseError)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"test_sync_case",
		"test_async_case",
		"TestSuite.test_method_one",
		"TestSuite.test_method_two",
	})

	// unittest.TestCase, inherited subclasses, IsolatedAsyncioTestCase, nested classes
	unittestFile := cfWriteFile(t, tmp, "test_unittest_nested.py", ""+
		"import unittest\n"+
		"from unittest import IsolatedAsyncioTestCase\n\n"+
		"class AuthTests(unittest.TestCase):\n"+
		"    def test_login(self):\n"+
		"        self.assertTrue(True)\n\n"+
		"class ChildAuthSuite(AuthTests):\n"+
		"    def test_child_case(self):\n"+
		"        self.assertTrue(True)\n\n"+
		"class AsyncWorkerCases(IsolatedAsyncioTestCase):\n"+
		"    async def test_async_run(self):\n"+
		"        self.assertTrue(True)\n\n"+
		"class TestOuter:\n"+
		"    def test_outer_case(self):\n"+
		"        assert True\n"+
		"    class TestInner:\n"+
		"        def test_inner_leaf(self):\n"+
		"            assert True\n\n"+
		"class HelperNotATest:\n"+
		"    def test_ignored(self):\n"+
		"        pass\n")

	foundUT, err := DiscoverPythonTests(unittestFile)
	if err != nil {
		t.Fatalf("DiscoverPythonTests unittest failed: %v", err)
	}
	cfAssertSliceEqual(t, foundUT.LiteralTests, []string{
		"AuthTests.test_login",
		"ChildAuthSuite.test_child_case",
		"AsyncWorkerCases.test_async_run",
		"TestOuter.test_outer_case",
		"TestOuter.TestInner.test_inner_leaf",
	})

	// __test__ = False and __test__: bool = False opt-out
	optOutFile := cfWriteFile(t, tmp, "test_opt_out.py", ""+
		"import unittest\n\n"+
		"class TestHelperData:\n"+
		"    __test__ = False\n"+
		"    def test_should_be_ignored(self):\n"+
		"        assert True\n\n"+
		"class TestAnnotatedHelper:\n"+
		"    __test__: bool = False\n"+
		"    def test_also_ignored(self):\n"+
		"        assert True\n\n"+
		"class TestBaseCase(unittest.TestCase):\n"+
		"    __test__ = False\n"+
		"    def test_abstract_base(self):\n"+
		"        self.assertTrue(True)\n\n"+
		"class ConcreteSubCase(TestBaseCase):\n"+
		"    def test_concrete_runs(self):\n"+
		"        self.assertTrue(True)\n\n"+
		"class TestRealSuite:\n"+
		"    def test_real_case(self):\n"+
		"        assert True\n")

	foundOptOut, err := DiscoverPythonTests(optOutFile)
	if err != nil {
		t.Fatalf("DiscoverPythonTests opt-out failed: %v", err)
	}
	cfAssertSliceEqual(t, foundOptOut.LiteralTests, []string{
		"ConcreteSubCase.test_concrete_runs",
		"TestRealSuite.test_real_case",
	})

	// Decorators, triple quotes, raw strings, f-strings, line continuations
	decoSrc := `import pytest

DOC = """
def test_fake_in_triple_quote():
    pass
"""
RAW = r'def test_fake_in_raw(): pass'
FSTR = f"val { {'k': 'v'}['k'] }"

@pytest.mark.parametrize(
    "x",
    [1, 2],
)
def test_decorated(x):
    y = 1 + \
        2
    assert x + y > 0
`
	foundDeco := DiscoverPythonTestsSource(decoSrc)
	if foundDeco.ParseError != "" {
		t.Fatalf("unexpected ParseError: %s", foundDeco.ParseError)
	}
	cfAssertSliceEqual(t, foundDeco.LiteralTests, []string{"test_decorated"})

	// Syntax errors -> ParseError
	for _, badSrc := range []string{
		"def test_broken(:\n",
		"x = \"\"\"unclosed triple quote\ndef test_nope(): pass\n",
		"def test_bad_indent():\n    x = 1\n  y = 2\n",
	} {
		res := DiscoverPythonTestsSource(badSrc)
		if res.ParseError == "" {
			t.Fatalf("expected ParseError for invalid Python source %q", badSrc)
		}
	}
}

func TestPythonDocReaderScanning(t *testing.T) {
	tmp := t.TempDir()

	behaviorFile := cfWriteFile(t, tmp, "tests/test_behavior.py", ""+
		"from pathlib import Path\n\n"+
		"README = Path('README.md')\n\n"+
		"def test_bad_readme_wording():\n"+
		"    assert 'foo' in README.read_text()\n\n"+
		"def test_bad_direct_docs_open():\n"+
		"    with open('docs/how-it-works.md') as fh:\n"+
		"        assert 'bar' in fh.read()\n\n"+
		"def test_good_alert_mentions_doc_anchor():\n"+
		"    alert = 'See docs/manual-cases.md#orders-refused'\n"+
		"    assert alert.endswith('docs/manual-cases.md#orders-refused')\n\n"+
		"def test_good_tmp_path_fixture(tmp_path):\n"+
		"    home = tmp_path / 'home'\n"+
		"    p = home / 'docs' / 'tests.md'\n"+
		"    p.parent.mkdir(parents=True)\n"+
		"    p.write_text('# Tests\\n')\n"+
		"    assert 'Tests' in p.read_text()\n"+
		"    assert 'x' not in (home / 'AGENTS.md').read_text()\n")

	findings, err := ScanPythonFileForDocReaders(behaviorFile, "tests/test_behavior.py")
	if err != nil {
		t.Fatalf("ScanPythonFileForDocReaders failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %#v", findings)
	}
	for _, f := range findings {
		if f.Language != "Python" || f.File != "tests/test_behavior.py" {
			t.Fatalf("unexpected finding metadata: %#v", f)
		}
	}
	gotPairs := map[string]string{}
	for _, f := range findings {
		gotPairs[f.TestName] = f.DocRef
	}
	wantPairs := map[string]string{
		"test_bad_readme_wording":   "README.md",
		"test_bad_direct_docs_open": "docs/how-it-works.md",
	}
	if !reflect.DeepEqual(gotPairs, wantPairs) {
		t.Fatalf("doc reader findings mismatch:\n got: %#v\nwant: %#v", gotPairs, wantPairs)
	}

	// Tuple unpacking, TemporaryDirectory, mkdtemp, paired assignment
	unpackedFile := cfWriteFile(t, tmp, "tests/test_unpacked.py", ""+
		"from pathlib import Path\n"+
		"import tempfile\n\n"+
		"def test_tuple_unpacked_tmp_helper(tmp_path):\n"+
		"    kit, home, *rest = _setup(tmp_path)\n"+
		"    assert (kit / 'AGENTS.md').read_text() == ''\n"+
		"    assert (home / 'CLAUDE.md').read_text() == ''\n"+
		"    assert (rest[0] / 'README.md').read_text() == ''\n\n"+
		"def test_temporary_directory_and_mkdtemp():\n"+
		"    with tempfile.TemporaryDirectory() as d:\n"+
		"        assert (Path(d) / 'README.md').read_text() == ''\n"+
		"    d2 = tempfile.mkdtemp()\n"+
		"    assert (Path(d2) / 'AGENTS.md').read_text() == ''\n\n"+
		"def test_real_doc_reader_beside_tmp_path(tmp_path):\n"+
		"    doc_p, tmp_p = Path('README.md'), tmp_path\n"+
		"    assert (tmp_p / 'README.md').read_text() == ''\n"+
		"    assert 'x' in doc_p.read_text()\n")

	unpackedFindings, err := ScanPythonFileForDocReaders(unpackedFile, "tests/test_unpacked.py")
	if err != nil {
		t.Fatalf("ScanPythonFileForDocReaders unpacked failed: %v", err)
	}
	if len(unpackedFindings) != 1 ||
		unpackedFindings[0].TestName != "test_real_doc_reader_beside_tmp_path" ||
		unpackedFindings[0].DocRef != "README.md" {
		t.Fatalf("unexpected unpacked findings: %#v", unpackedFindings)
	}

	// Custom pytest fixtures, open(file=...), io.open, codecs.open, module REPO_ROOT
	fixtureFile := cfWriteFile(t, tmp, "tests/test_fixtures.py", ""+
		"import codecs\n"+
		"import io\n"+
		"from pathlib import Path\n\n"+
		"REPO_ROOT = Path('.')\n\n"+
		"def test_custom_fixture_not_flagged(sample_repo, *, extra_dir):\n"+
		"    assert 'ok' in (sample_repo / 'README.md').read_text()\n"+
		"    sub = sample_repo / 'docs'\n"+
		"    with open(sub / 'intent.md') as fh:\n"+
		"        assert fh.read()\n"+
		"    assert (extra_dir / 'AGENTS.md').read_text()\n\n"+
		"def test_open_file_keyword_flagged(sample_repo):\n"+
		"    with open(file='README.md') as fh:\n"+
		"        assert fh.read()\n\n"+
		"def test_io_and_codecs_keyword_flagged():\n"+
		"    with io.open(file='docs/how-it-works.md') as fh:\n"+
		"        assert fh.read()\n"+
		"    with codecs.open(filename='CLAUDE.md') as fh:\n"+
		"        assert fh.read()\n\n"+
		"def test_module_root_still_flagged(sample_repo):\n"+
		"    assert (REPO_ROOT / 'README.md').read_text()\n")

	fixtureFindings, err := ScanPythonFileForDocReaders(fixtureFile, "tests/test_fixtures.py")
	if err != nil {
		t.Fatalf("ScanPythonFileForDocReaders fixtures failed: %v", err)
	}
	gotFixture := map[string]bool{}
	for _, f := range fixtureFindings {
		gotFixture[f.TestName+"::"+f.DocRef] = true
	}
	wantFixture := map[string]bool{
		"test_open_file_keyword_flagged::README.md":                true,
		"test_io_and_codecs_keyword_flagged::docs/how-it-works.md": true,
		"test_io_and_codecs_keyword_flagged::CLAUDE.md":            true,
		"test_module_root_still_flagged::README.md":                true,
	}
	if !reflect.DeepEqual(gotFixture, wantFixture) {
		t.Fatalf("fixture findings mismatch:\n got: %#v\nwant: %#v", gotFixture, wantFixture)
	}

	// os.path.join + pathlib.Path + joinpath
	joinSrc := "" +
		"import os\n" +
		"import pathlib\n\n" +
		"def test_os_path_join_and_joinpath(tmp_path):\n" +
		"    with open(os.path.join('docs', 'intent.md')) as fh:\n" +
		"        assert fh.read()\n" +
		"    assert pathlib.Path('docs').joinpath('how-it-works.md').read_text()\n" +
		"    with open(os.path.join(tmp_path, 'README.md')) as fh:\n" +
		"        assert fh.read()\n"
	joinFindings := ScanPythonSourceForDocReaders(joinSrc, "tests/test_join.py")
	if len(joinFindings) != 2 {
		t.Fatalf("expected 2 join findings, got %#v", joinFindings)
	}
	if joinFindings[0].DocRef != "docs/intent.md" || joinFindings[1].DocRef != "docs/how-it-works.md" {
		t.Fatalf("unexpected join findings: %#v", joinFindings)
	}

	// C-R4-1 + sibling defects: drive-relative TestDrive: escapes & non-canonical /tmp escapes
	cr41Src := "" +
		"from pathlib import Path\n\n" +
		"def test_cr41_escapes():\n" +
		"    open('TestDrive:../docs/intent.md').read()\n" +
		"    open('TestDrive:../test_other.py').read()\n" +
		"    (Path('TestDrive:..') / 'docs' / 'intent.md').read_text()\n" +
		"    (Path('/./tmp') / '..' / 'tmp' / 'README.md').read_text()\n" +
		"    open('TestDrive:README.md').read()\n"
	cr41Findings := ScanPythonSourceForDocReaders(cr41Src, "tests/test_cr41.py")
	gotCR41 := make([]string, 0, len(cr41Findings))
	for _, f := range cr41Findings {
		gotCR41 = append(gotCR41, f.DocRef)
	}
	wantCR41 := []string{
		"TestDrive:../docs/intent.md",
		"TestDrive:../test_other.py",
		"TestDrive:../docs/intent.md",
		"/./tmp/../tmp/README.md",
	}
	if !reflect.DeepEqual(gotCR41, wantCR41) {
		t.Fatalf("C-R4-1 python findings mismatch:\n got: %#v\nwant: %#v", gotCR41, wantCR41)
	}

	// Syntax error in ScanPythonFileForDocReaders returns error
	syntaxFile := cfWriteFile(t, tmp, "tests/test_syntax_err.py", "def test_broken(:\n")
	if _, err := ScanPythonFileForDocReaders(syntaxFile, "tests/test_syntax_err.py"); err == nil {
		t.Fatalf("expected error from ScanPythonFileForDocReaders on syntax error")
	}
}

func TestPythonParserOnRealRepoTestsDir(t *testing.T) {
	testsDir := filepath.Join("..", "..", "tests")
	entries, err := os.ReadDir(testsDir)
	if err != nil {
		t.Skipf("real tests/ dir not present: %v", err)
	}
	totalTests := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		full := filepath.Join(testsDir, name)
		rel := "tests/" + name
		if !IsPythonTestFile(full, rel) {
			continue
		}
		disc, err := DiscoverPythonTests(full)
		if err != nil {
			t.Fatalf("DiscoverPythonTests(%s) error: %v", rel, err)
		}
		if disc.ParseError != "" {
			t.Fatalf("DiscoverPythonTests(%s) unexpected ParseError: %s", rel, disc.ParseError)
		}
		totalTests += len(disc.LiteralTests)

		findings, err := ScanPythonFileForDocReaders(full, rel)
		if err != nil {
			t.Fatalf("ScanPythonFileForDocReaders(%s) error: %v", rel, err)
		}
		if len(findings) != 0 {
			t.Fatalf("unexpected doc-reader findings in real repo %s: %#v", rel, findings)
		}
	}
	if totalTests == 0 {
		t.Fatalf("expected non-zero discovered Python tests in real tests/ dir")
	}
}

func TestJSTSDiscoveryLiteralsModifiersGenericsAndTemplates(t *testing.T) {
	tmp := t.TempDir()

	tsxFile := cfWriteFile(t, tmp, "widget.test.tsx", ""+
		`// test("commented out line", () => {});`+"\n"+
		`/* it("commented out block", () => {}); */`+"\n"+
		`import { test } from "node:test";`+"\n"+
		`const el = () => render(<Tag attr={x} />).matchAll(/title="([^"]*)"/g);`+"\n"+
		`test("renders: title with colon", () => {`+"\n"+
		`  const ok = !/bad|evil/i.test("good");`+"\n"+
		`  return ok;`+"\n"+
		`});`+"\n"+
		`it('supports single quotes', () => {});`+"\n"+
		"test.skip(`supports static template`, () => {});\n"+
		"for (const [name] of CASES) {\n"+
		"  test(name, () => {});\n"+
		"}\n")

	foundTSX, err := DiscoverJSTests(tsxFile)
	if err != nil {
		t.Fatalf("DiscoverJSTests tsx failed: %v", err)
	}
	cfAssertSliceEqual(t, foundTSX.LiteralTests, []string{
		"renders: title with colon",
		"supports single quotes",
		"supports static template",
	})
	if foundTSX.DynamicCount != 1 {
		t.Fatalf("expected DynamicCount=1, got %d", foundTSX.DynamicCount)
	}

	// Modern modifiers & describe-scoped duplicate disambiguation
	modernFile := cfWriteFile(t, tmp, "modern.test.ts", ""+
		`test.each([[1, 2], [3, 4]])("adds %i and %i", (a, b) => {});`+"\n"+
		"it.each`a | b`(\"table handles $a\", ({ a }) => {});\n"+
		`test.for([{ x: 1 }])("for checks $x", ({ x }) => {});`+"\n"+
		`it.concurrent("runs concurrently", async () => {});`+"\n"+
		`test.fails("captures expected failure", () => {});`+"\n"+
		`test.skipIf(process.platform === "win32")("posix only", () => {});`+"\n"+
		`test.runIf(process.platform === "darwin")("macos only", () => {});`+"\n"+
		`describe("Suite A", { timeout: 5000 }, () => {`+"\n"+
		`  it("unique inside suite A", () => {});`+"\n"+
		`  test("shared title", () => {});`+"\n"+
		`});`+"\n"+
		`describe("Suite B", () => {`+"\n"+
		`  test("shared title", () => {});`+"\n"+
		`  describe("Nested", () => {`+"\n"+
		`    it("shared title", () => {});`+"\n"+
		`  });`+"\n"+
		`});`+"\n")

	foundModern, err := DiscoverJSTests(modernFile)
	if err != nil {
		t.Fatalf("DiscoverJSTests modern failed: %v", err)
	}
	if foundModern.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", foundModern.DynamicCount)
	}
	cfAssertSliceEqual(t, foundModern.LiteralTests, []string{
		"adds %i and %i",
		"table handles $a",
		"for checks $x",
		"runs concurrently",
		"captures expected failure",
		"posix only",
		"macos only",
		"unique inside suite A",
		"Suite A > shared title",
		"Suite B > shared title",
		"Suite B > Nested > shared title",
	})

	// TypeScript generic type args on parameterized tests
	genFile := cfWriteFile(t, tmp, "generics.test.ts", ""+
		`test.each<[number, number]>([[1, 2], [3, 4]])("adds tuple %i and %i", (a, b) => {});`+"\n"+
		`test.for<{ x: number; y: Array<string> }>([{ x: 1, y: ["a"] }])("for typed object $x", ({ x }) => {});`+"\n"+
		"it.each<{ a: number; b: string }>`a | b`(\"tagged template generic $a\", ({ a }) => {});\n"+
		`test.each<(x: number) => void>([fn1])("fat arrow generic callback", (cb) => {});`+"\n"+
		`test.each<(fn: (a: number) => Promise<Array<number>>) => { run: (b: boolean) => void }>([h])("nested arrow and generic", () => {});`+"\n"+
		`test.skip.each<readonly [string, boolean]>([["a", true]])("chained modifier generic", () => {});`+"\n"+
		`describe.each<string>(["Alpha", "Beta"])("Generic Suite %s", (s: string) => {`+"\n"+
		`  test("shared title", () => {});`+"\n"+
		`});`+"\n"+
		`describe.for<{ name: string }>([{ name: "Gamma" }])("For Suite $name", ({ name }: { name: string }) => {`+"\n"+
		`  it("shared title", () => {});`+"\n"+
		`});`+"\n"+
		`const broken = test.each<Unclosed;`+"\n"+
		`test("after unbalanced generic", () => {});`+"\n")

	foundGen, err := DiscoverJSTests(genFile)
	if err != nil {
		t.Fatalf("DiscoverJSTests generics failed: %v", err)
	}
	if foundGen.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", foundGen.DynamicCount)
	}
	cfAssertSliceEqual(t, foundGen.LiteralTests, []string{
		"adds tuple %i and %i",
		"for typed object $x",
		"tagged template generic $a",
		"fat arrow generic callback",
		"nested arrow and generic",
		"chained modifier generic",
		"Generic Suite %s > shared title",
		"For Suite $name > shared title",
		"after unbalanced generic",
	})

	// Template interpolations containing strings, comments, and nested templates with `}`
	tmplSrc := "const a = `${fn(\"}\")}`;\n" +
		"const b = `${fn('}') /* } */ // }\n}`;\n" +
		"const c = `${`nested } ${fn(\"}\")}`}`;\n" +
		"test(\"after template with brace in string\", () => {\n" +
		"  const label = `${wrap(\"}\")}`;\n" +
		"  return label;\n" +
		"});\n" +
		"it(\"second test after template\", () => {});\n"
	foundTmpl := DiscoverJSTestsSource(tmplSrc)
	if foundTmpl.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", foundTmpl.DynamicCount)
	}
	cfAssertSliceEqual(t, foundTmpl.LiteralTests, []string{
		"after template with brace in string",
		"second test after template",
	})
}

func TestGoDiscovery(t *testing.T) {
	tmp := t.TempDir()
	goFile := cfWriteFile(t, tmp, "ledger_test.go", ""+
		"package ledger\n\n"+
		"import \"testing\"\n\n"+
		"// func TestCommentedOut(t *testing.T) {}\n"+
		"/* func BenchmarkCommented(b *testing.B) {} */\n"+
		"const fixture = `\n"+
		"func TestInsideRawString(t *testing.T) {}\n"+
		"`\n"+
		"const quoted = \"func FuzzInsideQuoted(f *testing.F) {}\"\n\n"+
		"func TestMain(m *testing.M) {\n"+
		"    m.Run()\n"+
		"}\n\n"+
		"func Test(t *testing.T) {}\n"+
		"func TestAdd(t *testing.T) {\n"+
		"    helper := func() {}\n"+
		"    _ = helper\n"+
		"}\n"+
		"func Test_underscore(t *testing.T) {}\n"+
		"func TestlowercaseSkipped(t *testing.T) {}\n"+
		"func BenchmarkSort(b *testing.B) {}\n"+
		"func BenchmarklowercaseSkipped(b *testing.B) {}\n"+
		"func FuzzParse(f *testing.F) {}\n"+
		"func Example() {}\n"+
		"func ExampleClient_Do() {}\n"+
		"func ExampleWithComment() /* ok */ {}\n"+
		"func ExampleWithParam(x int) {}\n"+
		"func ExampleWithReturn() int { return 1 }\n"+
		"func ExampleWithTupleReturn() (int, error) { return 0, nil }\n"+
		"func (s *Suite) TestMethodReceiverSkipped(t *testing.T) {}\n"+
		"func helperFunc() {}\n")

	found, err := DiscoverGoTests(goFile)
	if err != nil {
		t.Fatalf("DiscoverGoTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"Test",
		"TestAdd",
		"Test_underscore",
		"BenchmarkSort",
		"FuzzParse",
		"Example",
		"ExampleClient_Do",
		"ExampleWithComment",
	})
}

func TestRustDiscovery(t *testing.T) {
	tmp := t.TempDir()
	rsFile := cfWriteFile(t, tmp, "engine.rs", ""+
		"/* outer comment /* nested #[test] fn hidden_nested() {} */ still comment\n"+
		"#[test]\n"+
		"fn hidden_after_nested() {}\n"+
		"*/\n"+
		"// #[test] fn hidden_line() {}\n\n"+
		"pub fn borrow<'a>(input: &'a str) -> &'a str {\n"+
		"    let raw = r#\"\n"+
		"        #[test]\n"+
		"        fn inside_raw_string() {}\n"+
		"    \"#;\n"+
		"    let bytes = br##\"#[test] fn inside_byte_raw() {}\"##;\n"+
		"    let cstr = cr#\"#[test] fn inside_c_raw() {}\"#;\n"+
		"    let brace_char = '}';\n"+
		"    let byte_brace = b'{';\n"+
		"    let _ = (raw, bytes, cstr, brace_char, byte_brace);\n"+
		"    'outer: loop { break 'outer; }\n"+
		"    input\n"+
		"}\n\n"+
		"#[test]\n"+
		"fn top_level_test() {}\n\n"+
		"#[cfg(test)]\n"+
		"mod tests {\n"+
		"    mod external_decl;\n"+
		"    fn helper<'a>(s: &'a str) -> &'a str { s }\n\n"+
		"    #[test]\n"+
		"    #[should_panic(expected = \"boom\")]\n"+
		"    pub(crate) fn panics_on_invalid() {}\n\n"+
		"    #[tokio::test(flavor = \"multi_thread\")]\n"+
		"    async fn runs_async_worker() {}\n\n"+
		"    #[rstest::rstest]\n"+
		"    fn checks_rstest() {}\n\n"+
		"    #[test_case(1, 2)]\n"+
		"    #[test_case(3, 4)]\n"+
		"    fn adds_cases(a: i32, b: i32) { let _ = (a, b); }\n\n"+
		"    #[wasm_bindgen_test]\n"+
		"    pub unsafe extern \"C\" fn wasm_entry() {}\n\n"+
		"    #[test]\n"+
		"    fn checks_callback<F: Fn(i32) -> i32>() {}\n\n"+
		"    mod nested {\n"+
		"        #[sqlx::test]\n"+
		"        async fn queries_db() {}\n"+
		"    }\n"+
		"}\n")

	found, err := DiscoverRustTests(rsFile)
	if err != nil {
		t.Fatalf("DiscoverRustTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"top_level_test",
		"tests.panics_on_invalid",
		"tests.runs_async_worker",
		"tests.checks_rstest",
		"tests.adds_cases",
		"tests.wasm_entry",
		"tests.checks_callback",
		"tests.nested.queries_db",
	})
}

func TestJavaDiscovery(t *testing.T) {
	tmp := t.TempDir()
	javaFile := cfWriteFile(t, tmp, "OrderTest.java", ""+
		"package com.example;\n\n"+
		"public class OrderTest {\n"+
		"    private static final String TEXT_BLOCK = \"\"\"\n"+
		"        @Test\n"+
		"        void fakeInsideTextBlock() {}\n"+
		"    \"\"\";\n"+
		"    // @Test void fakeCommented() {}\n"+
		"    private final Class<?> cls = OrderTest.class;\n\n"+
		"    @Test\n"+
		"    @DisplayName(\"calculates total\")\n"+
		"    void calculatesTotal() {}\n\n"+
		"    @org.junit.jupiter.api.ParameterizedTest\n"+
		"    @ValueSource(strings = {\"a\", \"b\"})\n"+
		"    @Tag(\"fast\")\n"+
		"    public <T extends Comparable<T>> void validatesItems(T item) {}\n\n"+
		"    @RepeatedTest(3)\n"+
		"    protected synchronized void retriesTransientFailure() {}\n\n"+
		"    @TestFactory\n"+
		"    java.util.List<String> buildsDynamicCases() { return null; }\n\n"+
		"    @TestTemplate\n"+
		"    @Order(2)\n"+
		"    String[] runsTemplate() { return new String[0]; }\n\n"+
		"    void helperMethod() {}\n\n"+
		"    @Nested\n"+
		"    class RefundTests {\n"+
		"        @org.testng.annotations.Test(groups = {\"smoke\"})\n"+
		"        @Disabled\n"+
		"        public void refundsOrder() {}\n"+
		"    }\n\n"+
		"    record SnapshotTest(int id) {\n"+
		"        @Test\n"+
		"        void checksSnapshot() {}\n"+
		"    }\n"+
		"}\n")

	found, err := DiscoverJavaTests(javaFile)
	if err != nil {
		t.Fatalf("DiscoverJavaTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"OrderTest.calculatesTotal",
		"OrderTest.validatesItems",
		"OrderTest.retriesTransientFailure",
		"OrderTest.buildsDynamicCases",
		"OrderTest.runsTemplate",
		"OrderTest.RefundTests.refundsOrder",
		"OrderTest.SnapshotTest.checksSnapshot",
	})
}

func TestKotlinDiscovery(t *testing.T) {
	tmp := t.TempDir()
	ktFile := cfWriteFile(t, tmp, "CalcSpec.kt", ""+
		"package demo\n\n"+
		"data class InputRow(val a: Int, val b: Int)\n\n"+
		"val raw = \"\"\"\n"+
		"    @Test fun fakeInsideRaw() {}\n"+
		"\"\"\"\n"+
		"/* outer /* nested @Test fun fakeNestedComment() {} */ end */\n\n"+
		"@kotlin.test.Test\n"+
		"fun topLevelSmoke() {}\n\n"+
		"class CalcSpec {\n"+
		"    private val kClass = InputRow::class\n"+
		"    private val anon = object : Runnable { override fun run() {} }\n"+
		"    private val interp = \"brace ${x ?: \"}\"}\"\n"+
		"    private val quoted1 = \"\"\"\"hello\"\"\"\"\n"+
		"    private val quoted2 = \"\"\"say \"hi\"\"\"\"\n\n"+
		"    @Test\n"+
		"    fun afterTrailingQuotes() {}\n\n"+
		"    @Test\n"+
		"    fun `should calculate total with spaces`() {}\n\n"+
		"    @Test\n"+
		"    fun <T : (Int) -> Unit> handlesLambda() {}\n\n"+
		"    @org.junit.jupiter.api.ParameterizedTest\n"+
		"    suspend fun <T> handlesGenericSuspend(value: T) {}\n\n"+
		"    fun helperNotATest() {}\n\n"+
		"    object NestedCases {\n"+
		"        @RepeatedTest(2)\n"+
		"        fun repeatsCleanly() {}\n"+
		"    }\n"+
		"}\n")

	found, err := DiscoverKotlinTests(ktFile)
	if err != nil {
		t.Fatalf("DiscoverKotlinTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"topLevelSmoke",
		"CalcSpec.afterTrailingQuotes",
		"CalcSpec.should calculate total with spaces",
		"CalcSpec.handlesLambda",
		"CalcSpec.handlesGenericSuspend",
		"CalcSpec.NestedCases.repeatsCleanly",
	})
}

func TestCSharpDiscovery(t *testing.T) {
	tmp := t.TempDir()
	csFile := cfWriteFile(t, tmp, "BillingTests.cs", ""+
		"namespace Demo.Tests;\n\n"+
		"public record InvoiceRow(int Id);\n\n"+
		"public class BillingTests\n"+
		"{\n"+
		"    private const string Verbatim = @\"[Fact] public void FakeVerbatim() {} \"\"quoted\"\"\";\n"+
		"    private const string Raw = \"\"\"\n"+
		"        [TestMethod]\n"+
		"        public void FakeRaw() {}\n"+
		"    \"\"\";\n"+
		"    private const string Raw4 = \"\"\"\"\n"+
		"        \"\"\" [Test] public void FakeRaw4() {} \"\"\"\n"+
		"    \"\"\"\";\n\n"+
		"    [Fact, Trait(\"Category\", \"Unit\")]\n"+
		"    public void ChargesCard()\n"+
		"    {\n"+
		"        var idx = items[Test].Foo.Bar(1);\n"+
		"        var idx2 = arr[0][Fact];\n"+
		"        var interp = $\"brace {x ?? \"}\"} and {{escaped}}\";\n"+
		"        var vinterp = $@\"brace {x ?? \"}\"} \"\"quoted\"\"\";\n"+
		"        var rinterp = $$\"\"\"brace {{x ?? \"}\"}} end\"\"\";\n"+
		"        foreach (var record in items)\n"+
		"        {\n"+
		"            _ = record;\n"+
		"        }\n"+
		"        for (var record = 0; record < 2; record++)\n"+
		"        {\n"+
		"            _ = record;\n"+
		"        }\n"+
		"    }\n\n"+
		"    [Trait(\"Category\", \"Unit\")]\n"+
		"    [Fact]\n"+
		"    public void StackedTraitBeforeFact() {}\n\n"+
		"    [InlineData(1)]\n"+
		"    [Theory]\n"+
		"    public void StackedInlineDataBeforeTheory(int x) {}\n\n"+
		"    [Category(\"Slow\")]\n"+
		"    [Test]\n"+
		"    public void StackedCategoryBeforeNUnitTest() {}\n\n"+
		"    [TestCategory(\"CI\")]\n"+
		"    [TestMethod]\n"+
		"    public void StackedTestCategoryBeforeMsTest() {}\n\n"+
		"    [method: Xunit.TheoryAttribute]\n"+
		"    [InlineData(1)]\n"+
		"    [InlineData(2)]\n"+
		"    public async Task<int> ComputesAsync<T>(T value) where T : class => 0;\n\n"+
		"    [NUnit.Framework.TestCase(1, 2)]\n"+
		"    [NUnit.Framework.TestCase(3, 4)]\n"+
		"    public void AddsPairs(int a, int b) {}\n\n"+
		"    [TestCaseSource(nameof(Cases))]\n"+
		"    public (int Sum, bool Ok) ReturnsTuple(int x) => (x, true);\n\n"+
		"    [Fact]\n"+
		"    public (int?, string[])? ReturnsNullableTuple() => null;\n\n"+
		"    [Fact]\n"+
		"    public (int, string)[] ReturnsTupleArray() => [];\n\n"+
		"    [Fact]\n"+
		"    public Task<(int?, string)?> ReturnsAsyncNullableTuple() => Task.FromResult<(int?, string)?>(null);\n\n"+
		"    [DataTestMethod]\n"+
		"    public System.Threading.Tasks.Task RunsMsTest() => Task.CompletedTask;\n\n"+
		"    public void HelperMethod() {}\n\n"+
		"#region Billing's diagnostics\n"+
		"#if false\n"+
		"#error can't run\n"+
		"#endif\n"+
		"#warning don't use legacy path\n"+
		"#warning don't break \\\n"+
		"    [Fact]\n"+
		"    public void AfterPreprocessorDiagnostics() {}\n"+
		"#endregion\n\n"+
		"    public struct NestedStructTests\n"+
		"    {\n"+
		"        [TestMethod]\n"+
		"        public void VerifiesStruct() {}\n"+
		"    }\n"+
		"}\n")

	found, err := DiscoverCSharpTests(csFile)
	if err != nil {
		t.Fatalf("DiscoverCSharpTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"BillingTests.ChargesCard",
		"BillingTests.StackedTraitBeforeFact",
		"BillingTests.StackedInlineDataBeforeTheory",
		"BillingTests.StackedCategoryBeforeNUnitTest",
		"BillingTests.StackedTestCategoryBeforeMsTest",
		"BillingTests.ComputesAsync",
		"BillingTests.AddsPairs",
		"BillingTests.ReturnsTuple",
		"BillingTests.ReturnsNullableTuple",
		"BillingTests.ReturnsTupleArray",
		"BillingTests.ReturnsAsyncNullableTuple",
		"BillingTests.RunsMsTest",
		"BillingTests.AfterPreprocessorDiagnostics",
		"BillingTests.NestedStructTests.VerifiesStruct",
	})
}

func TestSwiftDiscoveryAndLinearPerformance(t *testing.T) {
	tmp := t.TempDir()
	swiftFile := cfWriteFile(t, tmp, "AccountTests.swift", ""+
		"import XCTest\n"+
		"import Testing\n\n"+
		"/* outer /* nested @Test func fakeNested() {} */ still comment */\n"+
		"let extended = #\"@Test func fakeExtended() {}\"#\n"+
		"let multiline = \"\"\"\n"+
		"    @Test func fakeMultiline() {}\n"+
		"\"\"\"\n\n"+
		"@Test\n"+
		"func topLevelSwiftTesting() async throws {}\n\n"+
		"final class AccountTests: XCTestCase {\n"+
		"    class func testClassModifierIgnored() {}\n"+
		"    class override func testHelperOverride() {}\n"+
		"    class final func testHelperFinal() {}\n"+
		"    class private func testHelperPrivate() {}\n"+
		"    class fileprivate func testHelperFilePrivate() {}\n"+
		"    class public func testHelperPublic() {}\n"+
		"    class dynamic func testHelperDynamic() {}\n"+
		"    func testDeposit() { let msg = \"val \\(x ?? \"{\")\" }\n"+
		"    func testWithdrawAsync() async throws {}\n"+
		"    func testReturnsVoid() async throws -> Void {}\n"+
		"    func testReturnsEmptyTuple() throws -> () {}\n"+
		"    func testReturnsSwiftVoid() -> Swift.Void {}\n"+
		"    func testHelperReturnsInt() -> Int { 42 }\n"+
		"    func testHelperReturnsOptionalVoid() -> Void? { nil }\n"+
		"    func testHelperReturnsClosure() -> () -> Int { { 1 } }\n"+
		"    private func testPrivateHelperIgnored() {}\n"+
		"    fileprivate func testFilePrivateHelperIgnored() {}\n"+
		"    func testWithParamsIgnored(amount: Int) {}\n"+
		"    func helperNotATest() {}\n"+
		"    @Test\n"+
		"    func testBothAnnotationsEmittedOnce() {}\n"+
		"}\n\n"+
		"extension AccountTests {\n"+
		"    func testFromExtension() {}\n"+
		"    func testExtHelperReturnsInt() -> Int { 1 }\n"+
		"}\n\n"+
		"struct LedgerSuite {\n"+
		"    @Testing.Test(\"checks balance\", arguments: [1, 2])\n"+
		"    @MainActor\n"+
		"    func checksBalance(value: Int) async {}\n\n"+
		"    @Test\n"+
		"    func checksClosure<F: () -> Void>() {}\n\n"+
		"    func testNotXCTestCaseIgnored() {}\n"+
		"}\n\n"+
		"extension LedgerSuite {\n"+
		"    @Test\n"+
		"    func checksInExtension() {}\n"+
		"    func testNonXCTestExtIgnored() {}\n"+
		"}\n\n"+
		"@Suite\n"+
		"enum EnumSuite {\n"+
		"    @Test\n"+
		"    func checksInsideEnum() {}\n"+
		"}\n\n"+
		"actor SyncActorTests {\n"+
		"    @available(macOS 14, *)\n"+
		"    @Test\n"+
		"    func syncsState() {}\n"+
		"}\n")

	found, err := DiscoverSwiftTests(swiftFile)
	if err != nil {
		t.Fatalf("DiscoverSwiftTests failed: %v", err)
	}
	if found.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", found.DynamicCount)
	}
	cfAssertSliceEqual(t, found.LiteralTests, []string{
		"topLevelSwiftTesting",
		"AccountTests.testDeposit",
		"AccountTests.testWithdrawAsync",
		"AccountTests.testReturnsVoid",
		"AccountTests.testReturnsEmptyTuple",
		"AccountTests.testReturnsSwiftVoid",
		"AccountTests.testBothAnnotationsEmittedOnce",
		"AccountTests.testFromExtension",
		"LedgerSuite.checksBalance",
		"LedgerSuite.checksClosure",
		"LedgerSuite.checksInExtension",
		"EnumSuite.checksInsideEnum",
		"SyncActorTests.syncsState",
	})

	// Legacy `where T: class`, function-type arrow, array constraints
	constraintSrc := "" +
		"class Foo<T>: XCTestCase where T: class {\n" +
		"    func testClassConstraint() {}\n" +
		"}\n" +
		"class Bar<T> where T: class {\n" +
		"    @Test\n" +
		"    func checksClassConstraint() {}\n" +
		"}\n" +
		"class ArrowTests<T>: XCTestCase where T == (Int) -> Void {\n" +
		"    func testArrow() {}\n" +
		"}\n" +
		"class ArrayTests<T>: XCTestCase where T == [Int] {\n" +
		"    func testArray() {}\n" +
		"}\n"
	cfAssertSliceEqual(t, DiscoverSwiftTestsSource(constraintSrc).LiteralTests, []string{
		"Foo.testClassConstraint",
		"Bar.checksClassConstraint",
		"ArrowTests.testArrow",
		"ArrayTests.testArray",
	})

	// Nested XCTestCase prefix trie resolves `extension Outer.Inner`
	nestedExtSrc := "" +
		"class Outer {\n" +
		"    class Inner: XCTestCase {}\n" +
		"}\n" +
		"extension Outer.Inner {\n" +
		"    func testNestedExt() {}\n" +
		"}\n" +
		"class Other {\n" +
		"    class Inner {}\n" +
		"}\n" +
		"extension Other.Inner {\n" +
		"    func testOtherInnerIgnored() {}\n" +
		"}\n"
	cfAssertSliceEqual(t, DiscoverSwiftTestsSource(nestedExtSrc).LiteralTests, []string{
		"Outer.Inner.testNestedExt",
	})

	// Linear-time adversarial payloads (< 1s each)
	payloads := []string{
		strings.Repeat("extension A\n", 20_000),
		strings.Repeat("enum A\n", 20_000),
		strings.Repeat("class A\n", 20_000) + "{}",
		strings.Repeat("class A < ", 20_000) + "{}",
		strings.Repeat("class A ( ", 20_000) + "{}",
		strings.Repeat("class A (", 10_000) + strings.Repeat(" )", 10_000) + " {}",
		strings.Repeat("class A <", 10_000) + strings.Repeat(" >", 10_000) + " {}",
		strings.Repeat("class A [", 10_000) + strings.Repeat(" ]", 10_000) + " {}",
		strings.Repeat("extension A (", 10_000) + strings.Repeat(" )", 10_000) + " {}",
		strings.Repeat("class A:XCTestCase{", 20_000),
	}
	for idx, payload := range payloads {
		start := time.Now()
		res := DiscoverSwiftTestsSource(payload)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("payload %d: expected 0 tests, got %d", idx, len(res.LiteralTests))
		}
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("payload %d took %v (expected <= %v)", idx, elapsed, testutil.LinearBudget(2*time.Second))
		}
	}
}

func TestPHPDiscoveryPHPUnitAndPest(t *testing.T) {
	tmp := t.TempDir()
	phpunitFile := cfWriteFile(t, tmp, "CartTest.php", ""+
		"<?php\n"+
		"# public function testHashCommentIgnored() {}\n"+
		"// public function testLineCommentIgnored() {}\n"+
		"/* public function testBlockCommentIgnored() {} */\n"+
		"$doc = <<<'EOT'\n"+
		"public function testHeredocIgnored() {}\n"+
		"EOT;\n\n"+
		"final class CartTest extends TestCase\n"+
		"{\n"+
		"    public function testAddsItem(): void {\n"+
		"        $interp = \"{$arr[\"{\"]}\";\n"+
		"        $anon1 = new readonly class extends Base {\n"+
		"            public function testHelper(): void {}\n"+
		"        };\n"+
		"        $anon2 = new #[SomeAttr] class extends Base {\n"+
		"            public function testHelper2(): void {}\n"+
		"        };\n"+
		"    }\n"+
		"    function testImplicitPublic(): void {}\n"+
		"    private function testPrivateHelperIgnored(): void {}\n"+
		"    protected function testProtectedHelperIgnored(): void {}\n\n"+
		"    #[Test]\n"+
		"    public function appliesDiscount(): void {}\n\n"+
		"    #[\\PHPUnit\\Framework\\Attributes\\Test, DataProvider('cases')]\n"+
		"    public function handlesQualifiedAttribute(): void {}\n\n"+
		"    /**\n"+
		"     * Verifies tax calculation.\n"+
		"     * @test\n"+
		"     */\n"+
		"    public function calculatesTax(): void {}\n\n"+
		"    /** @testdox Not a test annotation */\n"+
		"    public function helperWithTestdoxOnly(): void {}\n"+
		"}\n")

	phpunitFound, err := DiscoverPHPTests(phpunitFile)
	if err != nil {
		t.Fatalf("DiscoverPHPTests phpunit failed: %v", err)
	}
	if phpunitFound.DynamicCount != 0 {
		t.Fatalf("expected DynamicCount=0, got %d", phpunitFound.DynamicCount)
	}
	cfAssertSliceEqual(t, phpunitFound.LiteralTests, []string{
		"CartTest.testAddsItem",
		"CartTest.testImplicitPublic",
		"CartTest.appliesDiscount",
		"CartTest.handlesQualifiedAttribute",
		"CartTest.calculatesTax",
	})

	pestFile := cfWriteFile(t, tmp, "PestCheckoutTest.php", ""+
		"<?php\n"+
		"# test('hash commented pest ignored', function () {});\n"+
		"function buildCase() { $obj->test('method call ignored', fn() => true); }\n"+
		"$nested = \"{$arr[\"test('fake', fn() => true)\"]}\";\n"+
		"test('charges checkout total', function () {});\n"+
		`test('keeps \n and \'quote\' and \\slash', function () {});`+"\n"+
		"it(\"sends receipt email\", fn () => expect(true)->toBeTrue());\n"+
		"it('supports todo chain')->todo();\n"+
		"test('supports test todo chain')->todo();\n"+
		"foreach ($cases as $name) {\n"+
		"    test($name, function () {});\n"+
		"    it(\"handles $name\", function () {});\n"+
		"    it($name)->todo();\n"+
		"    test(\"pending $name\")->todo();\n"+
		"}\n")

	pestFound, err := DiscoverPHPTests(pestFile)
	if err != nil {
		t.Fatalf("DiscoverPHPTests pest failed: %v", err)
	}
	cfAssertSliceEqual(t, pestFound.LiteralTests, []string{
		"charges checkout total",
		`keeps \n and 'quote' and \slash`,
		"sends receipt email",
		"supports todo chain",
		"supports test todo chain",
	})
	if pestFound.DynamicCount != 4 {
		t.Fatalf("expected DynamicCount=4, got %d", pestFound.DynamicCount)
	}
}

func TestCFamilyParsersRejectSymlinksInvalidUTF8AndOversizedFiles(t *testing.T) {
	tmp := t.TempDir()

	// Invalid UTF-8 rejected across parsers
	badUTF8 := filepath.Join(tmp, "test_bad_utf8.py")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 'd', 'e', 'f', ' '}, 0o644); err != nil {
		t.Fatalf("write invalid utf8: %v", err)
	}
	if _, err := DiscoverPythonTests(badUTF8); err == nil {
		t.Fatalf("expected error on invalid UTF-8 Python file")
	}
	if _, err := ScanPythonFileForDocReaders(badUTF8, "test_bad_utf8.py"); err == nil {
		t.Fatalf("expected error on invalid UTF-8 doc-reader scan")
	}
	if _, err := DiscoverJSTests(badUTF8); err == nil {
		t.Fatalf("expected error on invalid UTF-8 JS file")
	}
	if _, err := DiscoverGoTests(badUTF8); err == nil {
		t.Fatalf("expected error on invalid UTF-8 Go file")
	}

	// Oversized file (> MaxParserReadBytes) rejected
	oversized := filepath.Join(tmp, "big_test.go")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatalf("create oversized: %v", err)
	}
	if err := f.Truncate(MaxParserReadBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized: %v", err)
	}
	_ = f.Close()
	if _, err := DiscoverGoTests(oversized); err == nil {
		t.Fatalf("expected error on oversized file")
	}

	// Symlink rejected (skip symlink creation only if OS disallows it)
	target := cfWriteFile(t, tmp, "real_test.go", "package p\nfunc TestReal(t *testing.T) {}\n")
	link := filepath.Join(tmp, "link_test.go")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows: %v", err)
		}
		t.Fatalf("symlink failed: %v", err)
	}
	if _, err := DiscoverGoTests(link); err == nil {
		t.Fatalf("expected DiscoverGoTests to reject symlink")
	}
	if _, err := DiscoverPythonTests(link); err == nil {
		t.Fatalf("expected DiscoverPythonTests to reject symlink")
	}
	if _, err := DiscoverRustTests(link); err == nil {
		t.Fatalf("expected DiscoverRustTests to reject symlink")
	}
	if _, err := DiscoverJavaTests(link); err == nil {
		t.Fatalf("expected DiscoverJavaTests to reject symlink")
	}
	if _, err := DiscoverKotlinTests(link); err == nil {
		t.Fatalf("expected DiscoverKotlinTests to reject symlink")
	}
	if _, err := DiscoverCSharpTests(link); err == nil {
		t.Fatalf("expected DiscoverCSharpTests to reject symlink")
	}
	if _, err := DiscoverSwiftTests(link); err == nil {
		t.Fatalf("expected DiscoverSwiftTests to reject symlink")
	}
	if _, err := DiscoverPHPTests(link); err == nil {
		t.Fatalf("expected DiscoverPHPTests to reject symlink")
	}

	// IsRustTestFile must NOT follow symlinks during content sniffing
	rsTarget := cfWriteFile(t, tmp, "real.rs", "#[test]\nfn leaked() {}\n")
	rsLink := filepath.Join(tmp, "sneaky.rs")
	if err := os.Symlink(rsTarget, rsLink); err != nil {
		t.Fatalf("rs symlink failed: %v", err)
	}
	if IsRustTestFile(rsLink, "src/sneaky.rs") {
		t.Fatalf("expected IsRustTestFile to reject symlinked .rs file during content sniffing")
	}
}
