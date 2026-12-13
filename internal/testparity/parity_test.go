package testparity_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func writeFile(t *testing.T, base, rel, content string) string {
	t.Helper()
	full := filepath.Join(base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %q: %v", full, err)
	}
	return full
}

func writeBytes(t *testing.T, base, rel string, data []byte) string {
	t.Helper()
	full := filepath.Join(base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %q: %v", full, err)
	}
	return full
}

func requireSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping symlink test on Windows without symlink privilege: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
}

func TestCheckTestsParityMatchingPythonAndTSXIgnoringHelperSections(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_alpha.py",
		"def test_one():\n    assert True\n\n"+
			"class TestGroup:\n    def test_two(self):\n        assert True\n",
	)
	writeFile(t, repo, "ui/test/panel.test.tsx",
		"test(\"Panel: shows balance\", () => {});\n"+
			"for (const row of ROWS) { test(row.name, () => {}); }\n",
	)
	writeFile(t, repo, "docs/tests.md",
		"# Tests\n\n"+
			"## 1 Core\n\n"+
			"### tests/test_alpha.py\n\n"+
			"- `test_one` (param_a; param_b): Protects behavior one.\n"+
			"- TestGroup::test_two: Protects grouped behavior two.\n\n"+
			"## 2 UI\n\n"+
			"### ui/test/panel.test.tsx\n\n"+
			"- \"Panel: shows balance\": Renders balance.\n"+
			"- each ROWS entry: Checks every row.\n\n"+
			"## 3 Test helpers\n\n"+
			"- `tests/conftest.py`: Shared fixtures, not a test.\n",
	)

	report, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests.md",
		TestRoots:     []string{"tests", "ui/test"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity failed: %v", err)
	}
	if !report.OK() {
		t.Fatalf("expected report.OK(), got missing=%v extra=%v wrong=%v dups=%v dr=%v errs=%v",
			report.Missing, report.Extra, report.WrongSection, report.Duplicates, report.DocReaders, report.ParseErrors)
	}
	if report.DiscoveredCount != 4 || report.DocumentedCount != 4 {
		t.Errorf("counts = (%d, %d), want (4, 4)", report.DiscoveredCount, report.DocumentedCount)
	}
}

func TestCheckTestsParityReportsMissingExtraWrongSectionDuplicates(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_a.py",
		"def test_ok(): pass\n"+
			"def test_missing_from_doc(): pass\n"+
			"def test_moved(): pass\n",
	)
	writeFile(t, repo, "tests/test_b.py",
		"def test_b_ok(): pass\n",
	)
	writeFile(t, repo, "docs/tests.md",
		"# Tests\n\n"+
			"## 1 Group\n\n"+
			"### tests/test_a.py\n\n"+
			"- test_ok: First listing.\n"+
			"- test_ok: Duplicate listing.\n"+
			"- test_ghost: Removed from code.\n\n"+
			"### tests/test_b.py\n\n"+
			"- test_b_ok: Present.\n"+
			"- test_moved: Listed under wrong file.\n",
	)

	report, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatalf("CheckTestsParity failed: %v", err)
	}
	if report.OK() {
		t.Fatal("expected parity failure")
	}
	if !reflect.DeepEqual(report.Missing, []string{"tests/test_a.py::test_missing_from_doc"}) {
		t.Errorf("Missing = %v", report.Missing)
	}
	if len(report.Extra) != 1 || !strings.Contains(report.Extra[0], "test_ghost") {
		t.Errorf("Extra = %v", report.Extra)
	}
	if len(report.Duplicates) != 1 || !strings.Contains(report.Duplicates[0], "test_ok") {
		t.Errorf("Duplicates = %v", report.Duplicates)
	}
	if len(report.WrongSection) != 1 {
		t.Fatalf("WrongSection = %v, want 1 entry", report.WrongSection)
	}
	ws := report.WrongSection[0]
	if ws.Name != "test_moved" || ws.ActualFile != "tests/test_a.py" || ws.DocumentedFile != "tests/test_b.py" {
		t.Errorf("WrongSection[0] = %+v", ws)
	}
}

func TestCheckTestsParityIgnoreGlobsAndBackslashesAndOverlappingRoots(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_kept.py", "def test_kept():\n    assert True\n")
	writeFile(t, repo, "tests/generated/test_auto.py",
		"from pathlib import Path\n"+
			"def test_ignored_gen():\n"+
			"    assert Path('README.md').read_text()\n",
	)
	writeFile(t, repo, "docs/tests.md", "# Tests\n\n### tests/test_kept.py\n\n- test_kept: Kept.\n")

	without, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if without.OK() || len(without.Missing) != 1 || len(without.DocReaders) != 1 {
		t.Fatalf("expected 1 missing and 1 doc_reader without ignore, got missing=%v dr=%v", without.Missing, without.DocReaders)
	}

	// Forward slash glob
	withFwd, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		IgnoreGlobs: []string{"tests/generated/*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !withFwd.OK() || withFwd.DiscoveredCount != 1 || len(withFwd.DocReaders) != 0 {
		t.Errorf("with forward ignore failed: ok=%v disc=%d dr=%v", withFwd.OK(), withFwd.DiscoveredCount, withFwd.DocReaders)
	}

	// Windows backslash glob
	withBack, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		IgnoreGlobs: []string{`tests\generated\*`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !withBack.OK() || withBack.DiscoveredCount != 1 {
		t.Errorf("with backslash ignore failed: ok=%v disc=%d", withBack.OK(), withBack.DiscoveredCount)
	}

	// Overlapping test_roots deduplicate findings
	findings, _, err := testparity.FindDocReaderTests(repo, testparity.FindDocReadersOptions{
		TestRoots: []string{"tests", "tests/generated"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Errorf("overlapping roots findings = %d, want 1 (%+v)", len(findings), findings)
	}
}

func TestCheckTestsParityRejectsOutsideAbsoluteAndCyclicTestRoots(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")
	writeFile(t, outside, "test_leak.py", "def test_leaked():\n    assert True\n")
	writeFile(t, repo, "docs/tests.md", "# Tests\n")
	if err := os.MkdirAll(filepath.Join(repo, "tests"), 0o755); err != nil {
		t.Fatal(err)
	}

	relRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{TestRoots: []string{"../outside"}})
	if err != nil {
		t.Fatal(err)
	}
	if relRep.OK() || relRep.DiscoveredCount != 0 || !anyContains(relRep.ParseErrors, "outside") {
		t.Errorf("expected outside error, got %+v", relRep.ParseErrors)
	}

	absRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{TestRoots: []string{outside}})
	if err != nil {
		t.Fatal(err)
	}
	if absRep.OK() || absRep.DiscoveredCount != 0 || !anyContains(absRep.ParseErrors, "relative path") {
		t.Errorf("expected relative path error, got %+v", absRep.ParseErrors)
	}

	// Non-existent test root is skipped cleanly (0 errors)
	nonExistRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{TestRoots: []string{"no_such_dir"}})
	if err != nil {
		t.Fatal(err)
	}
	if !nonExistRep.OK() || nonExistRep.DiscoveredCount != 0 {
		t.Errorf("non-existent test root should pass with 0 discovered, got ok=%v errs=%v", nonExistRep.OK(), nonExistRep.ParseErrors)
	}

	// Cyclic symlink test root fails cleanly
	loopA := filepath.Join(repo, "loop_a")
	loopB := filepath.Join(repo, "loop_b")
	requireSymlink(t, loopB, loopA)
	requireSymlink(t, loopA, loopB)
	loopRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{TestRoots: []string{"loop_a"}})
	if err != nil {
		t.Fatal(err)
	}
	if loopRep.OK() || !anyContains(loopRep.ParseErrors, "cannot be resolved") {
		t.Errorf("expected cannot be resolved error for symlink loop, got %+v", loopRep.ParseErrors)
	}
}

func TestCheckTestsParityMissingDocsStillDiscoversTestsAndDocReaders(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_day_one.py",
		"from pathlib import Path\n\n"+
			"def test_alpha():\n    assert True\n\n"+
			"def test_beta_reads_readme():\n    assert Path('README.md').read_text()\n",
	)
	writeFile(t, repo, "tests/widget.test.ts", "test(\"renders widget\", () => {});\n")

	rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() {
		t.Fatal("expected !OK when docs/tests.md missing")
	}
	if !anyContains(rep.ParseErrors, "tests doc not found") {
		t.Errorf("expected tests doc not found error, got %v", rep.ParseErrors)
	}
	if rep.DocumentedCount != 0 || rep.DiscoveredCount != 3 {
		t.Errorf("counts = (%d, %d), want (3, 0)", rep.DiscoveredCount, rep.DocumentedCount)
	}
	if len(rep.DocReaders) != 1 || rep.DocReaders[0].TestName != "test_beta_reads_readme" {
		t.Errorf("DocReaders = %+v", rep.DocReaders)
	}
}

func TestCheckTestsParitySkipsSymlinksInTestsAndBlocksSymlinkedDocs(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")

	writeFile(t, repo, "tests/test_good.py", "def test_ok():\n    assert True\n")
	writeFile(t, repo, "docs/tests.md", "# Tests\n\n### tests/test_good.py\n\n- `test_ok`: Valid.\n")
	outsidePy := writeFile(t, outside, "secret_test.py",
		"from pathlib import Path\ndef test_leaked():\n    Path('README.md').read_text()\n",
	)
	outsideDoc := writeFile(t, outside, "tests.md", "# Tests\n\n### tests/test_good.py\n\n- test_ok: Outside.\n")

	// Escaping, broken, and cyclic symlinks inside tests/ are skipped cleanly
	requireSymlink(t, outsidePy, filepath.Join(repo, "tests", "test_escape.py"))
	requireSymlink(t, filepath.Join(repo, "tests", "missing.py"), filepath.Join(repo, "tests", "test_broken.py"))
	cycA := filepath.Join(repo, "tests", "test_cyc_a.py")
	cycB := filepath.Join(repo, "tests", "test_cyc_b.py")
	requireSymlink(t, cycB, cycA)
	requireSymlink(t, cycA, cycB)

	rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.DiscoveredCount != 1 || len(rep.DocReaders) != 0 || len(rep.ParseErrors) != 0 {
		t.Fatalf("expected clean skip of file symlinks, got ok=%v disc=%d dr=%v errs=%v",
			rep.OK(), rep.DiscoveredCount, rep.DocReaders, rep.ParseErrors)
	}

	// Escaping docs_tests_path (relative & absolute) blocked
	for _, badDoc := range []string{"../outside/tests.md", outsideDoc} {
		badRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{DocsTestsPath: badDoc})
		if err != nil {
			t.Fatal(err)
		}
		if badRep.OK() || badRep.DocumentedCount != 0 || !anyContains(badRep.ParseErrors, "escapes repository root") {
			t.Errorf("badDoc=%q: expected escapes repository root, got %v", badDoc, badRep.ParseErrors)
		}
	}

	// Live symlink for docs/tests.md blocked
	docLink := filepath.Join(repo, "docs", "tests.md")
	if err := os.Remove(docLink); err != nil {
		t.Fatal(err)
	}
	requireSymlink(t, outsideDoc, docLink)
	liveRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if liveRep.OK() || liveRep.DocumentedCount != 0 || !anyContains(liveRep.ParseErrors, "symlink") {
		t.Errorf("expected symlink rejection on docs/tests.md, got %v", liveRep.ParseErrors)
	}
}

func TestCheckTestsParityDocsDirectoryCrossFileDuplicatesAndNonUTF8(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")

	writeFile(t, repo, "tests/test_alpha.py", "def test_one():\n    assert True\n\ndef test_two():\n    assert True\n")
	writeFile(t, repo, "tests/test_beta.py", "def test_three():\n    assert True\n")
	writeFile(t, repo, "docs/tests/README.md", "# Index\n\n### tests/test_fake.py\n\n- test_ignored_readme: Skip.\n")
	writeFile(t, repo, "docs/tests/alpha.md", "# Alpha\n\n### tests/test_alpha.py\n\n- test_one: One.\n")
	writeFile(t, repo, "docs/tests/nested/more.md",
		"# More\n\n### tests/test_alpha.py\n\n- test_two: Two.\n\n### tests/test_beta.py\n\n- test_three: Three.\n",
	)
	outsideLeak := writeFile(t, outside, "leak.md", "### tests/test_leak.py\n\n- test_leak: Bad.\n")
	if runtime.GOOS != "windows" {
		requireSymlink(t, outsideLeak, filepath.Join(repo, "docs", "tests", "linked.md"))
		requireSymlink(t, outside, filepath.Join(repo, "docs", "tests", "linked_dir"))
	}

	okRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{DocsTestsPath: "docs/tests"})
	if err != nil {
		t.Fatal(err)
	}
	if !okRep.OK() || okRep.DiscoveredCount != 3 || okRep.DocumentedCount != 3 {
		t.Fatalf("docs/tests dir parity failed: ok=%v disc=%d doc=%d errs=%v extra=%v",
			okRep.OK(), okRep.DiscoveredCount, okRep.DocumentedCount, okRep.ParseErrors, okRep.Extra)
	}

	// Cross-file duplicate
	writeFile(t, repo, "docs/tests/nested/more.md",
		"# More\n\n### tests/test_alpha.py\n\n- test_one: Dup.\n- test_two: Two.\n\n### tests/test_beta.py\n\n- test_three: Three.\n",
	)
	dupRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{DocsTestsPath: "docs/tests"})
	if err != nil {
		t.Fatal(err)
	}
	if dupRep.OK() || len(dupRep.Duplicates) != 1 ||
		!strings.Contains(dupRep.Duplicates[0], "docs/tests/alpha.md") ||
		!strings.Contains(dupRep.Duplicates[0], "docs/tests/nested/more.md") {
		t.Errorf("expected cross-file duplicate, got %v", dupRep.Duplicates)
	}

	// Non-UTF-8 files recorded as parse_errors without crashing
	writeBytes(t, repo, "docs/tests/corrupt.md", []byte{0xff, 0xfe, '#', ' ', 'B', 'a', 'd'})
	writeBytes(t, repo, "tests/test_bad_utf8.py", []byte{0xff, 0xfe, 'd', 'e', 'f'})
	badRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{DocsTestsPath: "docs/tests"})
	if err != nil {
		t.Fatal(err)
	}
	if badRep.OK() || !anyContains(badRep.ParseErrors, "corrupt.md") || !anyContains(badRep.ParseErrors, "test_bad_utf8.py") {
		t.Errorf("expected UTF-8 parse errors, got %v", badRep.ParseErrors)
	}
}

func TestCheckTestsParityUnsupportedFilesAndOversizedTestFile(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "docs/tests.md", "# Tests\n")
	expectedUnsupported := []string{
		"tests/Counter.t.sol",
		"tests/OrderTests.fs",
		"tests/RouterSpec.groovy",
		"tests/UserSpec.hs",
		"tests/auth_test.clj",
		"tests/math_test.jl",
		"tests/runtests.jl",
		"tests/worker_SUITE.erl",
	}
	for _, rel := range expectedUnsupported {
		writeFile(t, repo, rel, "// test\n")
	}
	writeFile(t, repo, "tests/helper.go", "package helper\n")

	found, err := testparity.FindUnsupportedLanguageTestFiles(repo, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(found, expectedUnsupported) {
		t.Errorf("FindUnsupportedLanguageTestFiles = %v, want %v", found, expectedUnsupported)
	}

	rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.DiscoveredCount != 0 || !reflect.DeepEqual(rep.UnsupportedTestFiles, expectedUnsupported) {
		t.Errorf("unsupported repo parity: ok=%v disc=%d unsup=%v", rep.OK(), rep.DiscoveredCount, rep.UnsupportedTestFiles)
	}

	// Oversized test file (> MaxParserReadBytes) fails closed as parse_error
	bigBuf := make([]byte, testparsers.MaxParserReadBytes+64)
	for i := range bigBuf {
		bigBuf[i] = ' '
	}
	writeBytes(t, repo, "tests/test_huge.py", bigBuf)
	bigRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if bigRep.OK() || !anyContains(bigRep.ParseErrors, "test_huge.py") {
		t.Errorf("expected oversized file parse error, got %v", bigRep.ParseErrors)
	}
}

func TestScaffoldPreservesSourceOrderRoundTripsAndSanitizesControls(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_order.py",
		"def test_zeta():\n    assert True\n\n"+
			"def test_alpha():\n    assert True\n\n"+
			"class TestFlow:\n    def test_middle(self):\n        assert True\n",
	)
	writeFile(t, repo, "ui/panel.test.ts",
		"test(\"renders: title with \\\"quotes\\\" and $9.99\", () => {});\n"+
			"it(\"handles user's input cleanly\", () => {});\n"+
			"it('formats `inline` code spans', () => {});\n"+
			"for (const row of ROWS) { test(row.name, () => {}); }\n",
	)
	testsDocPath := writeFile(t, repo, "docs/tests.md",
		"# Tests\n\n## 1 Core\n\n### tests/test_order.py\n\n- `test_alpha`: Already documented.\n",
	)

	rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests.md",
		TestRoots:     []string{"tests", "ui"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() {
		t.Fatal("expected missing tests")
	}

	grouped := testparity.GroupMissingTestsByFile(rep)
	wantOrder := []string{"test_zeta", "TestFlow.test_middle"}
	if !reflect.DeepEqual(grouped["tests/test_order.py"], wantOrder) {
		t.Errorf("grouped[tests/test_order.py] = %v, want %v", grouped["tests/test_order.py"], wantOrder)
	}
	wantUI := []string{
		`renders: title with "quotes" and $9.99`,
		"handles user's input cleanly",
		"formats `inline` code spans",
		"<dynamic test registration>",
	}
	if !reflect.DeepEqual(grouped["ui/panel.test.ts"], wantUI) {
		t.Errorf("grouped[ui/panel.test.ts] = %v, want %v", grouped["ui/panel.test.ts"], wantUI)
	}

	stubs := testparity.RenderMissingTestStubs(rep)
	parsed := testparity.ParseTestsDocEntries(stubs, "")
	if len(parsed) != 6 {
		t.Fatalf("parsed stub entries = %d, want 6 (%+v)", len(parsed), parsed)
	}

	// Round-trip paste stubs into docs/tests.md -> 0 missing, 0 extra
	existing, err := os.ReadFile(testsDocPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testsDocPath, []byte(string(existing)+"\n"+stubs), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests.md",
		TestRoots:     []string{"tests", "ui"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !after.OK() || testparity.RenderMissingTestStubs(after) != "" {
		t.Errorf("after round-trip expected OK and empty stubs, got missing=%v extra=%v", after.Missing, after.Extra)
	}

	// Control / Unicode line-break / BiDi chars never inject headings
	injected := testparity.NewTestParityReport()
	injected.Missing = []string{"tests/bad\x1c\u2028path\u202e.py::handles\x1c### injected\x1e\u2028\u202ecase"}
	injected.DiscoveredByFile["tests/bad\x1c\u2028path\u202e.py"] = []string{"handles\x1c### injected\x1e\u2028\u202ecase"}
	sanitized := testparity.RenderMissingTestStubs(injected)
	for _, forbidden := range []string{"\x1c", "\x1e", "\u2028", "\u202e", "\n### injected"} {
		if strings.Contains(sanitized, forbidden) {
			t.Errorf("sanitized stubs leaked %q: %q", forbidden, sanitized)
		}
	}
	if !strings.HasPrefix(sanitized, "### tests/bad path.py\n\n- `\"handles ### injected case\"`:") {
		t.Errorf("unexpected sanitized stub prefix: %q", sanitized)
	}

	// ParseTestsDocEntries splits strictly on LF/CR (never \x1c/\x1e)
	rawDoc := "### tests/test_order.py\n\n- `test_one`: ok\x1c### tests/evil.py\x1e- `test_fake`: bad\n"
	parsedRaw := testparity.ParseTestsDocEntries(rawDoc, "")
	if len(parsedRaw) != 1 || parsedRaw[0].File != "tests/test_order.py" || parsedRaw[0].Name != "test_one" {
		t.Errorf("ParseTestsDocEntries split on control char: %+v", parsedRaw)
	}
}

func anyContains(items []string, needle string) bool {
	for _, s := range items {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
