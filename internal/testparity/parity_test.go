package testparity_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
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

func assertParityParseError(
	t *testing.T,
	repo string,
	opts testparity.CheckOptions,
	wantSubstr string,
	requireZeroDiscovered bool,
	desc string,
) {
	t.Helper()
	rep, err := testparity.CheckTestsParity(repo, opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || (requireZeroDiscovered && rep.DiscoveredCount != 0) || !anyContains(rep.ParseErrors, wantSubstr) {
		t.Errorf("expected %s error (%q), got ok=%v disc=%d errs=%+v", desc, wantSubstr, rep.OK(), rep.DiscoveredCount, rep.ParseErrors)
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

	assertParityParseError(t, repo, testparity.CheckOptions{TestRoots: []string{"../outside"}}, "outside", true, "outside")
	assertParityParseError(t, repo, testparity.CheckOptions{TestRoots: []string{outside}}, "relative path", true, "relative path")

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
	assertParityParseError(t, repo, testparity.CheckOptions{TestRoots: []string{"loop_a"}}, "cannot be resolved", false, "symlink loop")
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

	t.Run("GATE09_SiblingTestsSkillsInstructionsAndExclusions", func(t *testing.T) {
		t.Parallel()
		gRepo := t.TempDir()

		// 1. Go test: sibling test read + skill/instruction/governance reads flagged;
		//    self-read, temp dir, testdata fixture, and embed.FS reads NOT flagged.
		writeFile(t, gRepo, "tests/pkg_a/alpha_test.go",
			"package pkg_a\n\n"+
				"import (\n"+
				"\t\"os\"\n"+
				"\t\"path/filepath\"\n"+
				"\t\"testing\"\n"+
				")\n\n"+
				"func TestAlpha(t *testing.T) {\n"+
				"\t// Flagged: sibling test file + cross-package same-basename test file.\n"+
				"\t_, _ = os.ReadFile(\"beta_test.go\")\n"+
				"\t_, _ = os.ReadFile(filepath.Join(\"tests\", \"pkg_b\", \"alpha_test.go\"))\n"+
				"\t// Flagged: skill, instruction, and governance Markdown files.\n"+
				"\t_, _ = os.ReadFile(\"skills/steward-sweep/SKILL.md\")\n"+
				"\t_, _ = os.ReadFile(\".github/copilot-instructions.md\")\n"+
				"\t_, _ = os.ReadFile(\".github/instructions/go.instructions.md\")\n"+
				"\t_, _ = os.ReadFile(\".junie/guidelines.md\")\n"+
				"\t_, _ = os.ReadFile(\".cursor/rules/style.mdc\")\n"+
				"\t_, _ = os.ReadFile(\"CONTRIBUTING.md\")\n"+
				"\t_, _ = os.ReadFile(\"CHANGELOG.md\")\n"+
				"\t_, _ = os.ReadFile(\"SECURITY.md\")\n"+
				"\t_, _ = os.ReadFile(\"CODE_OF_CONDUCT.md\")\n"+
				"\t_, _ = os.ReadFile(\"ACCESSIBILITY.md\")\n"+
				"\t// Excluded: self-reads, temp dirs, testdata fixtures, and embed.FS.\n"+
				"\t_, _ = os.ReadFile(\"alpha_test.go\")\n"+
				"\t_, _ = os.ReadFile(filepath.Join(\"tests\", \"pkg_a\", \"alpha_test.go\"))\n"+
				"\t_, _ = os.ReadFile(\"testdata/beta_test.go\")\n"+
				"\t_, _ = os.ReadFile(filepath.Join(\"testdata\", \"beta_test.go\"))\n"+
				"\ttmp := t.TempDir()\n"+
				"\t_, _ = os.ReadFile(filepath.Join(tmp, \"beta_test.go\"))\n"+
				"\t_, _ = KitAssets.ReadFile(\"skills/steward-sweep/SKILL.md\")\n"+
				"}\n",
		)

		// 2. Python test: sibling test read + skill read flagged; self-read & fixtures excluded.
		writeFile(t, gRepo, "tests/test_py_alpha.py",
			"from pathlib import Path\n\n"+
				"def test_py_reads_sibling_and_skill():\n"+
				"    _ = Path('tests/test_py_beta.py').read_text()\n"+
				"    _ = (Path('skills') / 'steward-init' / 'SKILL.md').read_text()\n"+
				"    _ = Path('test_py_alpha.py').read_text()\n"+
				"    _ = (Path('tests') / 'test_py_alpha.py').read_text()\n"+
				"    _ = (Path('fixtures') / 'test_py_beta.py').read_text()\n"+
				"    _ = Path('testdata/test_py_beta.py').read_text()\n",
		)

		// 3. JS/TS test: sibling .spec.ts read flagged; self-read excluded.
		writeFile(t, gRepo, "tests/alpha.spec.ts",
			"import fs from 'fs';\n"+
				"test('checks sibling', () => {\n"+
				"  fs.readFileSync('src/foo.spec.ts', 'utf8');\n"+
				"  fs.readFileSync('alpha.spec.ts', 'utf8');\n"+
				"  fs.readFileSync('__fixtures__/foo.spec.ts', 'utf8');\n"+
				"});\n",
		)

		// 4. Rust test: sibling tests/other.rs read flagged; self-read excluded.
		writeFile(t, gRepo, "tests/self_check.rs",
			"use std::fs;\n"+
				"#[test]\n"+
				"fn test_reads_other() {\n"+
				"    let _ = fs::read_to_string(\"tests/other.rs\");\n"+
				"    let _ = fs::read_to_string(\"tests/self_check.rs\");\n"+
				"}\n",
		)

		findings, parseErrs, err := testparity.FindDocReaderTests(gRepo, testparity.FindDocReadersOptions{
			TestRoots:          []string{"tests"},
			CollectParseErrors: true,
		})
		if err != nil {
			t.Fatalf("FindDocReaderTests failed: %v", err)
		}
		if len(parseErrs) != 0 {
			t.Fatalf("unexpected parse errors: %v", parseErrs)
		}

		gotRefs := make(map[string]bool, len(findings))
		for _, f := range findings {
			gotRefs[f.File+"::"+f.DocRef] = true
		}

		wantFlagged := []string{
			"tests/pkg_a/alpha_test.go::beta_test.go",
			"tests/pkg_a/alpha_test.go::tests/pkg_b/alpha_test.go",
			"tests/pkg_a/alpha_test.go::skills/steward-sweep/SKILL.md",
			"tests/pkg_a/alpha_test.go::.github/copilot-instructions.md",
			"tests/pkg_a/alpha_test.go::.github/instructions/go.instructions.md",
			"tests/pkg_a/alpha_test.go::.junie/guidelines.md",
			"tests/pkg_a/alpha_test.go::.cursor/rules/style.mdc",
			"tests/pkg_a/alpha_test.go::CONTRIBUTING.md",
			"tests/pkg_a/alpha_test.go::CHANGELOG.md",
			"tests/pkg_a/alpha_test.go::SECURITY.md",
			"tests/pkg_a/alpha_test.go::CODE_OF_CONDUCT.md",
			"tests/pkg_a/alpha_test.go::ACCESSIBILITY.md",
			"tests/test_py_alpha.py::tests/test_py_beta.py",
			"tests/test_py_alpha.py::skills/steward-init/SKILL.md",
			"tests/alpha.spec.ts::src/foo.spec.ts",
			"tests/self_check.rs::tests/other.rs",
		}
		for _, w := range wantFlagged {
			if !gotRefs[w] {
				t.Errorf("expected finding %q, got findings=%+v", w, findings)
			}
		}
		if len(findings) != len(wantFlagged) {
			t.Errorf("got %d findings, want exact %d (no self-read/fixture/embed.FS false positives); findings=%+v", len(findings), len(wantFlagged), findings)
		}
	})

	t.Run("SEC1_BypassVectorsClosed", func(t *testing.T) {
		t.Parallel()
		sRepo := t.TempDir()

		// Go root test file reading sub/foo_test.go + Vector A/B bypass attempts.
		writeFile(t, sRepo, "foo_test.go",
			"package root\n\n"+
				"import (\n"+
				"\t\"os\"\n"+
				"\t\"path/filepath\"\n"+
				"\t\"testing\"\n"+
				")\n\n"+
				"func TestRootBypass(t *testing.T) {\n"+
				"\t_, _ = os.ReadFile(\"testdata/../README.md\")\n"+
				"\t_, _ = os.ReadFile(\"fixtures/../../docs/intent.md\")\n"+
				"\t_, _ = os.ReadFile(\"/tmp/../docs/intent.md\")\n"+
				"\t_, _ = os.ReadFile(filepath.Join(\"testdata\", \"..\", \"docs\", \"intent.md\"))\n"+
				"\t_ = helper(\"tmp\", os.ReadFile(\"docs/intent.md\"))\n"+
				"\t_, _ = os.ReadFile(\"sub/foo_test.go\")\n"+
				"\t// Legitimate exclusions remain unsuppressed false-positive-free.\n"+
				"\t_, _ = os.ReadFile(filepath.Join(\"testdata\", \"other_test.go\"))\n"+
				"\t_, _ = os.ReadFile(\"./foo_test.go\")\n"+
				"}\n",
		)

		// Go nested test file reading other/a/foo_test.go & ../other/a/foo_test.go.
		writeFile(t, sRepo, "a/foo_test.go",
			"package a\n\n"+
				"import (\n"+
				"\t\"os\"\n"+
				"\t\"testing\"\n"+
				")\n\n"+
				"func TestNestedBypass(t *testing.T) {\n"+
				"\t_, _ = os.ReadFile(\"other/a/foo_test.go\")\n"+
				"\t_, _ = os.ReadFile(\"../other/a/foo_test.go\")\n"+
				"\t// Genuine self-reads excluded.\n"+
				"\t_, _ = os.ReadFile(\"foo_test.go\")\n"+
				"\t_, _ = os.ReadFile(\"a/foo_test.go\")\n"+
				"\t_, _ = os.ReadFile(\"/abs/repo/a/foo_test.go\")\n"+
				"}\n",
		)

		// Python: Path("testdata") / ".." / "docs" / "intent.md", /tmp/.., fixtures/.., suffix sibling.
		writeFile(t, sRepo, "tests/test_sec1.py",
			"from pathlib import Path\n\n"+
				"def test_py_sec1():\n"+
				"    _ = (Path('testdata') / '..' / 'docs' / 'intent.md').read_text()\n"+
				"    _ = Path('/tmp/../docs/intent.md').read_text()\n"+
				"    _ = Path('fixtures/../../docs/intent.md').read_text()\n"+
				"    _ = Path('other/tests/test_sec1.py').read_text()\n"+
				"    # Legitimate exclusions.\n"+
				"    _ = (Path('testdata') / 'test_other.py').read_text()\n"+
				"    _ = Path('tests/test_sec1.py').read_text()\n",
		)

		// JS/TS: traversal, cross-call helper, suffix sibling.
		writeFile(t, sRepo, "tests/sec1.spec.ts",
			"import fs from 'fs';\n"+
				"import path from 'path';\n"+
				"test('sec1', () => {\n"+
				"  fs.readFileSync('testdata/../README.md', 'utf8');\n"+
				"  fs.readFileSync('/tmp/../docs/intent.md', 'utf8');\n"+
				"  fs.readFileSync(path.join('testdata', '..', 'docs', 'intent.md'), 'utf8');\n"+
				"  helper('tmp', fs.readFileSync('docs/intent.md', 'utf8'));\n"+
				"  fs.readFileSync('other/tests/sec1.spec.ts', 'utf8');\n"+
				"  // Legitimate exclusions.\n"+
				"  fs.readFileSync(path.join('testdata', 'other.spec.ts'), 'utf8');\n"+
				"  fs.readFileSync('tests/sec1.spec.ts', 'utf8');\n"+
				"});\n",
		)

		// Rust: traversal & suffix sibling.
		writeFile(t, sRepo, "tests/sec1_test.rs",
			"use std::fs;\n"+
				"#[test]\n"+
				"fn test_sec1_rs() {\n"+
				"    let _ = fs::read_to_string(\"testdata/../README.md\");\n"+
				"    let _ = fs::read_to_string(\"/tmp/../docs/intent.md\");\n"+
				"    let _ = fs::read_to_string(\"other/tests/sec1_test.rs\");\n"+
				"    // Genuine self-read excluded.\n"+
				"    let _ = fs::read_to_string(\"tests/sec1_test.rs\");\n"+
				"}\n",
		)

		findings, parseErrs, err := testparity.FindDocReaderTests(sRepo, testparity.FindDocReadersOptions{
			TestRoots:          []string{"."},
			CollectParseErrors: true,
		})
		if err != nil {
			t.Fatalf("FindDocReaderTests failed: %v", err)
		}
		if len(parseErrs) != 0 {
			t.Fatalf("unexpected parse errors: %v", parseErrs)
		}

		gotRefs := make(map[string]bool, len(findings))
		for _, f := range findings {
			gotRefs[f.File+"::"+f.DocRef] = true
		}

		wantFlagged := []string{
			"foo_test.go::testdata/../README.md",
			"foo_test.go::fixtures/../../docs/intent.md",
			"foo_test.go::/tmp/../docs/intent.md",
			"foo_test.go::../docs/intent.md",
			"foo_test.go::docs/intent.md",
			"foo_test.go::sub/foo_test.go",
			"a/foo_test.go::other/a/foo_test.go",
			"a/foo_test.go::../other/a/foo_test.go",
			"tests/test_sec1.py::testdata/../docs/intent.md",
			"tests/test_sec1.py::/tmp/../docs/intent.md",
			"tests/test_sec1.py::fixtures/../../docs/intent.md",
			"tests/test_sec1.py::other/tests/test_sec1.py",
			"tests/sec1.spec.ts::testdata/../README.md",
			"tests/sec1.spec.ts::/tmp/../docs/intent.md",
			"tests/sec1.spec.ts::../docs/intent.md",
			"tests/sec1.spec.ts::docs/intent.md",
			"tests/sec1.spec.ts::other/tests/sec1.spec.ts",
			"tests/sec1_test.rs::testdata/../README.md",
			"tests/sec1_test.rs::/tmp/../docs/intent.md",
			"tests/sec1_test.rs::other/tests/sec1_test.rs",
		}
		for _, w := range wantFlagged {
			if !gotRefs[w] {
				t.Errorf("expected SEC-1 finding %q, got findings=%+v", w, findings)
			}
		}
		if len(findings) != len(wantFlagged) {
			t.Errorf("got %d findings, want exact %d (no false positives); findings=%+v", len(findings), len(wantFlagged), findings)
		}
	})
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
	assertParityParseError(t, repo, testparity.CheckOptions{}, "test_huge.py", false, "oversized file parse")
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
	if fromGroups := testparity.RenderMissingTestStubsFromGroups(grouped); fromGroups != stubs {
		t.Errorf("RenderMissingTestStubsFromGroups mismatch:\ngot:\n%s\nwant:\n%s", fromGroups, stubs)
	}
	if testparity.RenderMissingTestStubsFromGroups(nil) != "" || testparity.RenderMissingTestStubsFromGroups(map[string][]string{}) != "" {
		t.Error("expected empty string from RenderMissingTestStubsFromGroups on empty input")
	}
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

	// Control / Unicode line-break / BiDi chars and full ANSI CSI/OSC sequences never leak
	injected := testparity.NewTestParityReport()
	injected.Missing = []string{
		"tests/bad\x1c\u2028path\u202e.py::handles\x1c### injected\x1e\u2028\u202ecase",
		"tests/\x1b[31mansi\x1b[0m.py::\x1b[32mgreen\x1b[0m_\x1b]8;;https://evil.example\x07link\x1b]8;;\x07_\u009b1mbold\u009b0m",
	}
	injected.DiscoveredByFile["tests/bad\x1c\u2028path\u202e.py"] = []string{"handles\x1c### injected\x1e\u2028\u202ecase"}
	injected.DiscoveredByFile["tests/\x1b[31mansi\x1b[0m.py"] = []string{"\x1b[32mgreen\x1b[0m_\x1b]8;;https://evil.example\x07link\x1b]8;;\x07_\u009b1mbold\u009b0m"}
	sanitized := testparity.RenderMissingTestStubs(injected)
	for _, forbidden := range []string{"\x1c", "\x1e", "\u2028", "\u202e", "\n### injected", "\x1b", "[31m", "[32m", "[0m", "evil.example", "\u009b", "1m"} {
		if strings.Contains(sanitized, forbidden) {
			t.Errorf("sanitized stubs leaked %q: %q", forbidden, sanitized)
		}
	}
	if !strings.Contains(sanitized, "### tests/bad path.py\n\n- `\"handles ### injected case\"`:") {
		t.Errorf("unexpected sanitized stub for control/bidi case: %q", sanitized)
	}
	if !strings.Contains(sanitized, "### tests/ansi.py\n\n- `green_link_bold`:") {
		t.Errorf("unexpected sanitized stub for ANSI CSI/OSC case: %q", sanitized)
	}

	// ParseTestsDocEntries splits strictly on LF/CR (never \x1c/\x1e)
	rawDoc := "### tests/test_order.py\n\n- `test_one`: ok\x1c### tests/evil.py\x1e- `test_fake`: bad\n"
	parsedRaw := testparity.ParseTestsDocEntries(rawDoc, "")
	if len(parsedRaw) != 1 || parsedRaw[0].File != "tests/test_order.py" || parsedRaw[0].Name != "test_one" {
		t.Errorf("ParseTestsDocEntries split on control char: %+v", parsedRaw)
	}
}

func TestR1_8SinglePassRootContainmentPythonSyntaxRustZigParity(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")

	// 1. Valid Python test + doc-reader finding
	writeFile(t, repo, "tests/test_py_ok.py",
		"from pathlib import Path\n\n"+
			"def test_py_good():\n    assert True\n\n"+
			"def test_py_reads_doc():\n    assert Path('README.md').read_text()\n",
	)
	// 2. Python file with syntax error (must yield 1 parse error, 0 doc-reader findings)
	writeFile(t, repo, "tests/test_py_bad.py", "def test_broken(:\n    pass\n")

	// 3. Rust file outside tests/ (probed via os.Root, source reused for discovery + doc-readers)
	writeFile(t, repo, "src/lib.rs",
		"pub fn add(a: i32, b: i32) -> i32 { a + b }\n"+
			"#[test]\n"+
			"fn rust_adds() {\n"+
			"    let _ = std::fs::read_to_string(\"README.md\");\n"+
			"}\n",
	)
	writeFile(t, repo, "src/plain.rs", "pub fn helper() {}\n")

	// 4. Zig file outside tests/ (probed via os.Root) + plain Zig file
	writeFile(t, repo, "src/math.zig",
		"const std = @import(\"std\");\n"+
			"test \"zig adds\" {}\n",
	)
	writeFile(t, repo, "src/helper.zig", "pub fn noop() void {}\n")

	// 5. Intermediate symlink directory inside tests/ pointing outside root -> must fail closed
	writeFile(t, outside, "test_secret.py",
		"from pathlib import Path\n"+
			"def test_leaked():\n    Path('README.md').read_text()\n",
	)
	requireSymlink(t, outside, filepath.Join(repo, "tests", "symdir"))

	// Document all expected discovered tests
	writeFile(t, repo, "docs/tests.md",
		"# Tests\n\n"+
			"### tests/test_py_ok.py\n\n"+
			"- `test_py_good`: Good python test.\n"+
			"- `test_py_reads_doc`: Reads README.\n\n"+
			"### src/lib.rs\n\n"+
			"- `rust_adds`: Rust inline test.\n\n"+
			"### src/math.zig\n\n"+
			"- \"zig adds\": Zig inline test.\n",
	)

	rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests.md",
		TestRoots:     []string{"tests", "src"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity failed: %v", err)
	}
	if rep.OK() {
		t.Fatal("expected !OK due to syntax error and doc-reader findings")
	}
	if rep.DiscoveredCount != 4 {
		t.Errorf("DiscoveredCount = %d, want 4 (discovered=%+v)", rep.DiscoveredCount, rep.DiscoveredByFile)
	}
	if len(rep.Missing) != 0 || len(rep.Extra) != 0 || len(rep.WrongSection) != 0 {
		t.Errorf("unexpected parity diff: missing=%v extra=%v wrong=%v", rep.Missing, rep.Extra, rep.WrongSection)
	}
	if len(rep.ParseErrors) != 1 || !strings.Contains(rep.ParseErrors[0], "tests/test_py_bad.py: Python syntax error:") {
		t.Errorf("ParseErrors = %v, want single Python syntax error for test_py_bad.py", rep.ParseErrors)
	}
	if len(rep.DocReaders) != 2 {
		t.Fatalf("DocReaders len = %d, want 2 (%+v)", len(rep.DocReaders), rep.DocReaders)
	}
	if rep.DocReaders[0].File != "tests/test_py_ok.py" || rep.DocReaders[0].TestName != "test_py_reads_doc" {
		t.Errorf("DocReaders[0] = %+v, want tests/test_py_ok.py::test_py_reads_doc", rep.DocReaders[0])
	}
	if rep.DocReaders[1].File != "src/lib.rs" || rep.DocReaders[1].Language != "Rust" {
		t.Errorf("DocReaders[1] = %+v, want src/lib.rs (Rust)", rep.DocReaders[1])
	}

	// SkipDocReaders=true skips doc-reader findings while keeping discovery & syntax error identical
	skipRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath:  "docs/tests.md",
		TestRoots:      []string{"tests", "src"},
		SkipDocReaders: true,
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(SkipDocReaders) failed: %v", err)
	}
	if len(skipRep.DocReaders) != 0 || skipRep.DiscoveredCount != 4 || len(skipRep.ParseErrors) != 1 {
		t.Errorf("SkipDocReaders report mismatch: dr=%v disc=%d errs=%v", skipRep.DocReaders, skipRep.DiscoveredCount, skipRep.ParseErrors)
	}

	// Standalone FindDocReaderTests matches single-pass findings and reports parse errors when requested
	standalone, parseErrs, err := testparity.FindDocReaderTests(repo, testparity.FindDocReadersOptions{
		TestRoots:          []string{"tests", "src"},
		CollectParseErrors: true,
	})
	if err != nil {
		t.Fatalf("FindDocReaderTests failed: %v", err)
	}
	if !reflect.DeepEqual(standalone, rep.DocReaders) {
		t.Errorf("FindDocReaderTests = %+v, want %+v", standalone, rep.DocReaders)
	}
	if len(parseErrs) != 1 || !strings.Contains(parseErrs[0], "tests/test_py_bad.py: Python syntax error:") {
		t.Errorf("FindDocReaderTests parseErrs = %v, want single Python syntax error", parseErrs)
	}
}

func TestR1_9IgnoreGlobsSubtreePruningAndNonPruningEdgeCases(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_root.py", "def test_root_ok():\n    assert True\n")
	writeFile(t, repo, "tests/fixtures/test_ignored_py.py",
		"from pathlib import Path\ndef test_fix_py():\n    Path('README.md').read_text()\n",
	)
	writeFile(t, repo, "tests/fixtures/widget.test.ts", "test('fixture ts', () => {});\n")
	writeFile(t, repo, "tests/fixtures/sub/keep_test.go", "package sub\nfunc TestKeepGo(t *testing.T) {}\n")
	writeFile(t, repo, "tests/deep/generated/test_gen.py",
		"from pathlib import Path\ndef test_gen_bad(:\n    Path('README.md').read_text()\n",
	)
	writeFile(t, repo, "tests/deep/generated/BadTest.hs", "module BadTest where\n")

	// On non-Windows non-root environments, make a poisoned unreadable dir inside
	// tests/fixtures and tests/deep/generated to prove pruned subtrees are never entered.
	poisonFixtures := filepath.Join(repo, "tests", "fixtures", "poison_unreadable")
	poisonGenerated := filepath.Join(repo, "tests", "deep", "generated", "poison_unreadable")
	if err := os.MkdirAll(poisonFixtures, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(poisonGenerated, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(poisonFixtures, 0o000); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(poisonGenerated, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(poisonFixtures, 0o755)
			_ = os.Chmod(poisonGenerated, 0o755)
		})
	}

	writeFile(t, repo, "docs/tests.md", "# Tests\n\n### tests/test_root.py\n\n- `test_root_ok`: Root test.\n")

	// 1. Positive subtree pruning: tests/fixtures/** and **/generated/** prune entire subtrees
	// (including malformed Python & unsupported Haskell files inside them).
	prunedRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		IgnoreGlobs: []string{"tests/fixtures/**", "**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(pruned) failed: %v", err)
	}
	if !prunedRep.OK() || prunedRep.DiscoveredCount != 1 || len(prunedRep.DocReaders) != 0 || len(prunedRep.UnsupportedTestFiles) != 0 {
		t.Errorf("pruned parity failed: ok=%v disc=%d dr=%v unsup=%v errs=%v",
			prunedRep.OK(), prunedRep.DiscoveredCount, prunedRep.DocReaders, prunedRep.UnsupportedTestFiles, prunedRep.ParseErrors)
	}

	// Trailing /* (POSIX and Windows backslash) also prunes nested descendants cleanly.
	starRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		IgnoreGlobs: []string{`tests\fixtures\*`, "**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(star pruned) failed: %v", err)
	}
	if !starRep.OK() || starRep.DiscoveredCount != 1 {
		t.Errorf("star pruned parity failed: ok=%v disc=%d missing=%v errs=%v",
			starRep.OK(), starRep.DiscoveredCount, starRep.Missing, starRep.ParseErrors)
	}

	// 2. Negative pruning test: file-only globs (tests/fixtures/*.py, *_skip.py)
	// MUST NOT prune tests/fixtures/ — sibling .ts and nested _test.go must still be discovered!
	writeFile(t, repo, "docs/tests_partial.md",
		"# Tests\n\n"+
			"### tests/test_root.py\n\n- `test_root_ok`: Root.\n\n"+
			"### tests/fixtures/widget.test.ts\n\n- \"fixture ts\": Fixture TS.\n\n"+
			"### tests/fixtures/sub/keep_test.go\n\n- `TestKeepGo`: Nested Go.\n",
	)
	partialRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests_partial.md",
		IgnoreGlobs:   []string{"tests/fixtures/*.py", "*_skip.py", "**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(file-only glob) failed: %v", err)
	}
	if !partialRep.OK() || partialRep.DiscoveredCount != 3 || len(partialRep.DocReaders) != 0 {
		t.Errorf("file-only glob unexpectedly pruned sibling/nested tests: ok=%v disc=%d missing=%v extra=%v dr=%v errs=%v",
			partialRep.OK(), partialRep.DiscoveredCount, partialRep.Missing, partialRep.Extra, partialRep.DocReaders, partialRep.ParseErrors)
	}

	// 3. Relative single-level glob "fixtures/*" ignores tests/fixtures/widget.test.ts
	// and tests/fixtures/test_ignored_py.py, but MUST NOT prune tests/fixtures/
	// because tests/fixtures/sub/keep_test.go is NOT ignored by "fixtures/*".
	writeFile(t, repo, "docs/tests_relstar.md",
		"# Tests\n\n"+
			"### tests/test_root.py\n\n- `test_root_ok`: Root.\n\n"+
			"### tests/fixtures/sub/keep_test.go\n\n- `TestKeepGo`: Nested Go.\n",
	)
	relStarRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests_relstar.md",
		IgnoreGlobs:   []string{"fixtures/*", "**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(fixtures/*) failed: %v", err)
	}
	if !relStarRep.OK() || relStarRep.DiscoveredCount != 2 {
		t.Errorf("fixtures/* prematurely pruned tests/fixtures/sub: ok=%v disc=%d missing=%v extra=%v errs=%v",
			relStarRep.OK(), relStarRep.DiscoveredCount, relStarRep.Missing, relStarRep.Extra, relStarRep.ParseErrors)
	}

	// 4. Leading-slash glob "/**" never matches relative paths and MUST NOT prune any dir.
	leadSlashRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests_partial.md",
		IgnoreGlobs:   []string{"/**", "tests/fixtures/*.py", "**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(/**) failed: %v", err)
	}
	if !leadSlashRep.OK() || leadSlashRep.DiscoveredCount != 3 {
		t.Errorf("leading-slash /** erroneously pruned dirs: ok=%v disc=%d missing=%v extra=%v",
			leadSlashRep.OK(), leadSlashRep.DiscoveredCount, leadSlashRep.Missing, leadSlashRep.Extra)
	}

	// 5. Trailing-slash and repeated-** fnmatch-style globs ("tests*fixtures/**/",
	// "tests*fixtures/**/**") do NOT ignore tests/sub/fixtures/test_a.py via
	// isIgnored, so shouldPruneIgnoredDir MUST NOT prune tests/sub/fixtures.
	subRepo := t.TempDir()
	writeFile(t, subRepo, "tests/sub/fixtures/test_a.py", "def test_a():\n    assert True\n")
	writeFile(t, subRepo, "docs/tests.md", "# Tests\n\n### tests/sub/fixtures/test_a.py\n\n- `test_a`: Sub fixture test.\n")
	for _, glob := range []string{"tests*fixtures/**/", "tests*fixtures/**/**"} {
		rep, err := testparity.CheckTestsParity(subRepo, testparity.CheckOptions{
			IgnoreGlobs: []string{glob},
		})
		if err != nil {
			t.Fatalf("CheckTestsParity(%q) failed: %v", glob, err)
		}
		if !rep.OK() || rep.DiscoveredCount != 1 {
			t.Errorf("glob %q falsely pruned tests/sub/fixtures: ok=%v disc=%d missing=%v extra=%v",
				glob, rep.OK(), rep.DiscoveredCount, rep.Missing, rep.Extra)
		}
	}

	// 6. Multi-segment ** globs exercise single-pass DP across multiple start offsets.
	dpRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests.md",
		IgnoreGlobs:   []string{"**/fixtures/**/sub/**", "tests/fixtures/*.py", "tests/fixtures/*.ts", "**/deep/**/generated/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(multi-**) failed: %v", err)
	}
	if !dpRep.OK() || dpRep.DiscoveredCount != 1 {
		t.Errorf("multi-** single-pass DP mismatch: ok=%v disc=%d missing=%v extra=%v errs=%v",
			dpRep.OK(), dpRep.DiscoveredCount, dpRep.Missing, dpRep.Extra, dpRep.ParseErrors)
	}
}

func TestR2_5ConsecutiveSlashGlobsNeverOverPrune(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	writeFile(t, repo, "tests/test_a.py", "def test_a():\n    assert True\n")
	writeFile(t, repo, "tests/sub/test_b.py", "def test_b():\n    assert True\n")
	writeFile(t, repo, "tests/a/sub/test_c.py", "def test_c():\n    assert True\n")
	writeFile(t, repo, "tests/fixtures/test_ignored.py", "def test_ignored():\n    assert True\n")
	writeFile(t, repo, "docs/tests.md",
		"# Tests\n\n"+
			"### tests/test_a.py\n\n- `test_a`: Top-level test.\n\n"+
			"### tests/sub/test_b.py\n\n- `test_b`: Subdirectory test.\n\n"+
			"### tests/a/sub/test_c.py\n\n- `test_c`: Nested a/sub test.\n\n"+
			"### tests/fixtures/test_ignored.py\n\n- `test_ignored`: Fixture test.\n",
	)

	// Consecutive-slash globs split into empty segments in posixPathMatch and
	// never ignore normalized relative file paths, so shouldPruneIgnoredDir
	// MUST NOT prune tests/, tests/sub/, or tests/a/.
	for _, glob := range []string{"tests//**", "tests///**", "a/**//**", "tests/sub///**"} {
		rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
			IgnoreGlobs: []string{glob},
		})
		if err != nil {
			t.Fatalf("CheckTestsParity(%q) failed: %v", glob, err)
		}
		if !rep.OK() || rep.DiscoveredCount != 4 {
			t.Errorf("consecutive-slash glob %q falsely pruned tests: ok=%v disc=%d missing=%v extra=%v",
				glob, rep.OK(), rep.DiscoveredCount, rep.Missing, rep.Extra)
		}
	}

	// Mixing a consecutive-slash glob with a valid ignore glob must still honor
	// the valid ignore glob without over-pruning other directories.
	writeFile(t, repo, "docs/tests_no_fixtures.md",
		"# Tests\n\n"+
			"### tests/test_a.py\n\n- `test_a`: Top-level test.\n\n"+
			"### tests/sub/test_b.py\n\n- `test_b`: Subdirectory test.\n\n"+
			"### tests/a/sub/test_c.py\n\n- `test_c`: Nested a/sub test.\n",
	)
	mixedRep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
		DocsTestsPath: "docs/tests_no_fixtures.md",
		IgnoreGlobs:   []string{"tests//**", "tests/fixtures/**"},
	})
	if err != nil {
		t.Fatalf("CheckTestsParity(mixed) failed: %v", err)
	}
	if !mixedRep.OK() || mixedRep.DiscoveredCount != 3 {
		t.Errorf("mixed consecutive-slash + valid glob failed: ok=%v disc=%d missing=%v extra=%v",
			mixedRep.OK(), mixedRep.DiscoveredCount, mixedRep.Missing, mixedRep.Extra)
	}
}

func TestR3PythonDocReaderBudgetOverflowFailsClosed(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()

	hugeName := strings.Repeat("A", 1<<20) // 1 MiB class name
	const testCount = 50                   // ~50 MiB > 40 MiB MaxDiscoveredTestBytes

	var b strings.Builder
	b.Grow(len(hugeName) + testCount*40 + 128)
	b.WriteString("from pathlib import Path\n")
	b.WriteString("class Test")
	b.WriteString(hugeName)
	b.WriteString(":\n")
	b.WriteString("    def test_doc_reader(self):\n")
	b.WriteString(`        _ = Path("README.md").read_text()` + "\n")
	for i := 0; i < testCount; i++ {
		b.WriteString("    def test_m(self): pass\n")
	}

	const relFile = "tests/test_budget_doc_reader.py"
	writeFile(t, repo, relFile, b.String())

	findings, parseErrs, err := testparity.FindDocReaderTests(repo, testparity.FindDocReadersOptions{
		CollectParseErrors: true,
	})
	if err != nil {
		t.Fatalf("FindDocReaderTests failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on budget overflow, got %+v", findings)
	}
	wantErr := relFile + ": " + testparsers.DiscoveredOutputBudgetError
	if len(parseErrs) != 1 || parseErrs[0] != wantErr {
		t.Fatalf("FindDocReaderTests parseErrs = %q, want [%q]", parseErrs, wantErr)
	}
}

func TestTestParityReportMarshalJSONRedactsSecrets(t *testing.T) {
	t.Parallel()
	tok := "ghp_" + strings.Repeat("P4r1tyT3st", 3) + "777777"

	// Zero value must emit non-nil empty [] slices.
	rawZero, err := json.Marshal(testparity.TestParityReport{})
	if err != nil {
		t.Fatalf("json.Marshal(zero TestParityReport): %v", err)
	}
	sZero := string(rawZero)
	for _, want := range []string{
		`"missing":[]`,
		`"extra":[]`,
		`"wrong_section":[]`,
		`"duplicates":[]`,
		`"doc_readers":[]`,
		`"parse_errors":[]`,
		`"unsupported_test_files":[]`,
	} {
		if !strings.Contains(sZero, want) {
			t.Fatalf("zero TestParityReport JSON missing %s: %s", want, sZero)
		}
	}

	rep := testparity.TestParityReport{
		DiscoveredCount: 1,
		DocumentedCount: 1,
		Missing:         []string{"tests/test_" + tok + ".py::test_a"},
		Extra:           []string{"tests/extra_" + tok + ".py::test_b"},
		WrongSection: []testparity.WrongSectionEntry{{
			Name:           "test_" + tok,
			ActualFile:     "tests/actual_" + tok + ".py",
			DocumentedFile: "tests/doc_" + tok + ".py",
			DocLine:        7,
		}},
		Duplicates: []string{"tests/dup_" + tok + ".py::test_dup"},
		DocReaders: []testparsers.DocReaderFinding{{
			File:     "tests/dr_" + tok + ".py",
			TestName: "test_dr_" + tok,
			Line:     9,
			DocRef:   "docs/" + tok + ".md",
			Language: "Python",
		}},
		ParseErrors:          []string{"syntax error near " + tok + " (<tag>&1)"},
		UnsupportedTestFiles: []string{"tests/foo_" + tok + ".clj"},
		DiscoveredByFile: map[string][]string{
			"tests/test_" + tok + ".py": {"test_a_" + tok},
		},
	}

	rawNoEsc, err := rep.MarshalJSON()
	if err != nil {
		t.Fatalf("rep.MarshalJSON(): %v", err)
	}
	sNoEsc := string(rawNoEsc)
	if strings.Contains(sNoEsc, tok) {
		t.Fatalf("TestParityReport.MarshalJSON leaked secret: %s", sNoEsc)
	}
	if strings.Contains(sNoEsc, `\u003c`) || strings.Contains(sNoEsc, `\u0026`) {
		t.Fatalf("TestParityReport.MarshalJSON HTML-escaped output: %s", sNoEsc)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal(TestParityReport): %v", err)
	}
	if strings.Contains(string(raw), tok) {
		t.Fatalf("json.Marshal(TestParityReport) leaked secret: %s", string(raw))
	}
	// Verify caller struct was not mutated.
	if !strings.Contains(rep.Missing[0], tok) ||
		!strings.Contains(rep.WrongSection[0].ActualFile, tok) ||
		!strings.Contains(rep.DocReaders[0].DocRef, tok) ||
		!strings.Contains(rep.ParseErrors[0], tok) {
		t.Fatalf("TestParityReport.MarshalJSON mutated caller struct: %+v", rep)
	}

	// Nil receiver RedactedCopy returns guaranteed non-nil empty slices.
	var nilRep *testparity.TestParityReport
	rc := nilRep.RedactedCopy()
	if rc.Missing == nil || rc.Extra == nil || rc.WrongSection == nil || rc.Duplicates == nil ||
		rc.DocReaders == nil || rc.ParseErrors == nil || rc.UnsupportedTestFiles == nil {
		t.Fatalf("(*TestParityReport)(nil).RedactedCopy() returned nil slice: %+v", rc)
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

func TestApplyScaffoldToTestsDoc(t *testing.T) {
	t.Parallel()

	t.Run("create_new_doc_and_dry_run_skips_missing_parent", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		writeFile(t, repo, "tests/test_alpha.py", "def test_one(): pass\ndef test_two(): pass\n")

		rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
			DocsTestsPath: "docs/tests.md",
			TestRoots:     []string{"tests"},
		})
		if err != nil {
			t.Fatalf("CheckTestsParity: %v", err)
		}

		// Dry-run must NOT create missing docs/ directory or write file.
		dryRes, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", rep, testparity.ScaffoldWriteOptions{DryRun: true})
		if err != nil {
			t.Fatalf("ApplyScaffoldToTestsDoc(dry-run): %v", err)
		}
		if dryRes.Applied || !dryRes.DryRun || dryRes.AddedCount != 2 || !slices.Equal(dryRes.SectionsAdded, []string{"tests/test_alpha.py"}) {
			t.Fatalf("unexpected dry-run result: %+v", dryRes)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "docs")); !os.IsNotExist(statErr) {
			t.Fatalf("dry-run unexpectedly created docs/ directory (statErr=%v)", statErr)
		}

		// Live apply creates docs/tests.md and achieves 100% parity round-trip.
		liveRes, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", rep, testparity.ScaffoldWriteOptions{})
		if err != nil {
			t.Fatalf("ApplyScaffoldToTestsDoc(live): %v", err)
		}
		if !liveRes.Applied || liveRes.DryRun || liveRes.AddedCount != 2 || liveRes.PrunedCount != 0 {
			t.Fatalf("unexpected live result: %+v", liveRes)
		}

		after, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
			DocsTestsPath: "docs/tests.md",
			TestRoots:     []string{"tests"},
		})
		if err != nil {
			t.Fatalf("CheckTestsParity(after): %v", err)
		}
		if !after.OK() || len(after.Missing) != 0 || len(after.Extra) != 0 {
			t.Fatalf("expected 100%% parity after scaffold write; missing=%v extra=%v errs=%v", after.Missing, after.Extra, after.ParseErrors)
		}

		// Re-running with clean report is a no-op (Applied=false).
		noopRes, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", after, testparity.ScaffoldWriteOptions{PruneExtra: true})
		if err != nil || noopRes.Applied || noopRes.AddedCount != 0 || noopRes.PrunedCount != 0 {
			t.Fatalf("no-op scaffold write = (%+v, %v), want Applied=false 0/0", noopRes, err)
		}
	})

	t.Run("splice_existing_preserve_descriptions_sorted_sections_fences_and_prune_extra", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		writeFile(t, repo, "tests/test_a.py", "def test_keep(): pass\ndef test_new_a(): pass\n")
		writeFile(t, repo, "tests/test_b.py", "def test_b_only(): pass\n")
		writeFile(t, repo, "tests/test_c.py", "def test_c_keep(): pass\n")

		initialDoc := strings.Join([]string{
			"# Tests",
			"",
			"Custom intro paragraph.",
			"",
			"```markdown",
			"### tests/test_b.py",
			"Example heading inside code fence.",
			"```",
			"",
			"### tests/test_a.py",
			"",
			"- `test_keep`: Preserved custom description verbatim.",
			"- `test_stale_a`: Removed from code.",
			"",
			"### tests/test_c.py",
			"",
			"- `test_c_keep`: Keep C.",
			"",
			"### tests/test_removed.py",
			"",
			"- `test_gone_1`: Entire file deleted.",
			"",
			"## Test helpers",
			"",
			"- `tests/conftest.py`: Shared fixtures.",
			"",
		}, "\n")
		writeFile(t, repo, "docs/tests.md", initialDoc)

		rep, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
			DocsTestsPath: "docs/tests.md",
			TestRoots:     []string{"tests"},
		})
		if err != nil {
			t.Fatalf("CheckTestsParity: %v", err)
		}

		res, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", rep, testparity.ScaffoldWriteOptions{PruneExtra: true})
		if err != nil {
			t.Fatalf("ApplyScaffoldToTestsDoc: %v", err)
		}
		if !res.Applied || res.AddedCount != 2 || res.PrunedCount != 2 {
			t.Fatalf("unexpected apply counts: %+v", res)
		}
		if !slices.Equal(res.SectionsAdded, []string{"tests/test_b.py"}) {
			t.Errorf("SectionsAdded = %v, want [tests/test_b.py]", res.SectionsAdded)
		}
		if !slices.Equal(res.SectionsPruned, []string{"tests/test_removed.py"}) {
			t.Errorf("SectionsPruned = %v, want [tests/test_removed.py]", res.SectionsPruned)
		}
		// Custom description, fenced block, and trailing ## Test helpers preserved verbatim.
		for _, want := range []string{
			"Custom intro paragraph.",
			"- `test_keep`: Preserved custom description verbatim.",
			"Example heading inside code fence.",
			"## Test helpers",
			"- `tests/conftest.py`: Shared fixtures.",
		} {
			if !strings.Contains(res.RenderedMarkdown, want) {
				t.Errorf("RenderedMarkdown missing %q:\n%s", want, res.RenderedMarkdown)
			}
		}
		// New section tests/test_b.py inserted in sorted order between test_a.py and test_c.py.
		idxA := strings.Index(res.RenderedMarkdown, "### tests/test_a.py")
		idxB := strings.LastIndex(res.RenderedMarkdown, "### tests/test_b.py")
		idxC := strings.Index(res.RenderedMarkdown, "### tests/test_c.py")
		if !(idxA >= 0 && idxA < idxB && idxB < idxC) {
			t.Errorf("sections not sorted (a=%d b=%d c=%d):\n%s", idxA, idxB, idxC, res.RenderedMarkdown)
		}
		if strings.Contains(res.RenderedMarkdown, "test_stale_a") || strings.Contains(res.RenderedMarkdown, "tests/test_removed.py") {
			t.Errorf("pruned entries still present:\n%s", res.RenderedMarkdown)
		}

		// Round-trip parity check MUST now pass 100%.
		after, err := testparity.CheckTestsParity(repo, testparity.CheckOptions{
			DocsTestsPath: "docs/tests.md",
			TestRoots:     []string{"tests"},
		})
		if err != nil || !after.OK() {
			t.Fatalf("round-trip CheckTestsParity expected OK, got err=%v missing=%v extra=%v wrong=%v dups=%v errs=%v",
				err, after.Missing, after.Extra, after.WrongSection, after.Duplicates, after.ParseErrors)
		}
	})

	t.Run("symlink_and_path_traversal_refusal_and_json_invariants", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		rep := testparity.NewTestParityReport()
		rep.Missing = []string{"tests/test_x.py::test_x"}

		// Reject nil report, empty path, anchored path, and .. traversal.
		if _, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", nil, testparity.ScaffoldWriteOptions{}); err == nil {
			t.Error("nil report expected error")
		}
		for _, badRel := range []string{"", "../escape.md", "/abs/tests.md", "docs/../tests.md"} {
			if _, err := testparity.ApplyScaffoldToTestsDoc(repo, badRel, rep, testparity.ScaffoldWriteOptions{}); err == nil {
				t.Errorf("bad path %q expected error", badRel)
			}
		}

		// Reject symlinked parent dir and symlinked leaf file.
		outside := t.TempDir()
		requireSymlink(t, outside, filepath.Join(repo, "symdocs"))
		if _, err := testparity.ApplyScaffoldToTestsDoc(repo, "symdocs/tests.md", rep, testparity.ScaffoldWriteOptions{DryRun: true}); err == nil {
			t.Error("symlinked parent dir expected fail-closed error")
		}
		outLeaf := writeFile(t, outside, "real.md", "# Tests\n")
		if err := os.MkdirAll(filepath.Join(repo, "realdocs"), 0o755); err != nil {
			t.Fatal(err)
		}
		requireSymlink(t, outLeaf, filepath.Join(repo, "realdocs", "tests.md"))
		if _, err := testparity.ApplyScaffoldToTestsDoc(repo, "realdocs/tests.md", rep, testparity.ScaffoldWriteOptions{DryRun: true}); err == nil {
			t.Error("symlinked leaf file expected fail-closed error")
		}

		// JSON marshaling invariants: non-nil empty slices, no HTML escape, secret redaction.
		tok := "ghp" + "_" + strings.Repeat("aB3d", 9)
		r := testparity.ScaffoldWriteResult{
			TestsDoc:         "docs/<tag>&" + tok + ".md",
			RenderedMarkdown: "# <tag>&" + tok,
		}
		raw, err := r.MarshalJSON()
		if err != nil {
			t.Fatalf("MarshalJSON: %v", err)
		}
		s := string(raw)
		if strings.Contains(s, tok) || strings.Contains(s, `\u003c`) || strings.Contains(s, `:null`) {
			t.Errorf("ScaffoldWriteResult.MarshalJSON violated invariants: %s", s)
		}
	})

	t.Run("sensitive_control_paths_protected_files_and_raw_syntax_refusal", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		rep := testparity.NewTestParityReport()
		rep.Missing = []string{"tests/test_x.py::test_x"}

		// Sensitive repo control paths refused unconditionally.
		for _, bad := range []string{
			".git/hooks/pre-commit",
			".GIT/config",
			"sub/.git/config",
			".stewardkit.toml",
			".stewardkit.local.toml",
			"sub/.stewardkit.toml",
		} {
			if _, err := testparity.ApplyScaffoldToTestsDoc(repo, bad, rep, testparity.ScaffoldWriteOptions{}); err == nil {
				t.Errorf("sensitive path %q expected fail-closed error", bad)
			}
		}

		// ProtectedFiles blocks exact and glob matches.
		protOpts := testparity.ScaffoldWriteOptions{
			ProtectedFiles: []string{"docs/intent.md", "docs/tests.md", "locked/*.md"},
		}
		for _, protPath := range []string{"docs/intent.md", "docs/tests.md", "locked/spec.md"} {
			if _, err := testparity.ApplyScaffoldToTestsDoc(repo, protPath, rep, protOpts); err == nil {
				t.Errorf("protected path %q expected fail-closed error", protPath)
			}
		}

		// W5B-R2-4: plain non-glob ProtectedFiles entries are repo-root-anchored only
		// (e.g., "tests.md" blocks "tests.md" without falsely blocking "docs/tests.md"),
		// while explicit globs (e.g., "locked/*.md") still match.
		rootAnchoredOpts := testparity.ScaffoldWriteOptions{
			DryRun:         true,
			ProtectedFiles: []string{"tests.md"},
		}
		if _, err := testparity.ApplyScaffoldToTestsDoc(repo, "tests.md", rep, rootAnchoredOpts); err == nil {
			t.Error(`ProtectedFiles ["tests.md"] expected fail-closed error for "tests.md"`)
		}
		if res, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", rep, rootAnchoredOpts); err != nil {
			t.Errorf(`ProtectedFiles ["tests.md"] falsely blocked "docs/tests.md": %v`, err)
		} else if !res.DryRun || res.Applied || res.AddedCount != 1 {
			t.Errorf(`expected dry-run result (DryRun=true Applied=false AddedCount=1) for "docs/tests.md", got %+v`, res)
		}
		globOnlyOpts := testparity.ScaffoldWriteOptions{
			DryRun:         true,
			ProtectedFiles: []string{"locked/*.md"},
		}
		if _, err := testparity.ApplyScaffoldToTestsDoc(repo, "locked/spec.md", rep, globOnlyOpts); err == nil {
			t.Error(`ProtectedFiles ["locked/*.md"] expected fail-closed error for "locked/spec.md"`)
		}

		// Tilde, trailing separators, '.' segments, and Windows path aliases (PRE130-SEC-12) refused with zero files/dirs created.
		for _, badSyntax := range []string{
			"~/outside/tests.md",
			"~",
			"docs/tests.md/",
			`docs/tests.md\`,
			"docs/tests.md/.",
			".",
			".stewardkit.local.toml.",
			".stewardkit.toml.",
			"docs/intent.md.",
			"docs/intent.md ",
			".git./hooks/pre-commit",
			"GIT~1/config",
			".GIT~1/config",
			"docs/intent.md:$DATA",
			"docs/CON.md",
			"docs/NUL.md",
			"docs/COM1.txt",
			"docs/LPT9.md",
			"docs/bad\x01.md",
		} {
			if _, err := testparity.ApplyScaffoldToTestsDoc(repo, badSyntax, rep, testparity.ScaffoldWriteOptions{}); err == nil {
				t.Errorf("bad syntax path %q expected fail-closed error", badSyntax)
			}
		}
		if entries, err := os.ReadDir(repo); err != nil || len(entries) != 0 {
			t.Fatalf("refused paths unexpectedly created files/dirs in repo: entries=%v err=%v", entries, err)
		}
	})

	t.Run("linear_scaling_2000_missing_sections_with_trailing_helpers", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		initial := strings.Join([]string{
			"# Tests",
			"",
			"### pkg/file_0500_test.go",
			"",
			"- `TestExisting`: Preserved verbatim.",
			"",
			"## Test helpers",
			"",
			"- `pkg/helpers.go`: Shared test fixtures.",
			"",
		}, "\n")
		writeFile(t, repo, "docs/tests.md", initial)

		const n = 2200
		rep := testparity.NewTestParityReport()
		rep.Missing = make([]string, 0, n)
		for i := range n {
			file := fmt.Sprintf("pkg/file_%04d_test.go", i)
			name := fmt.Sprintf("TestCase%04d", i)
			rep.Missing = append(rep.Missing, file+"::"+name)
			rep.DiscoveredByFile[file] = []string{name}
		}

		start := time.Now()
		res, err := testparity.ApplyScaffoldToTestsDoc(repo, "docs/tests.md", rep, testparity.ScaffoldWriteOptions{DryRun: true})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ApplyScaffoldToTestsDoc(2200): %v", err)
		}
		if res.AddedCount != n || len(res.SectionsAdded) != n-1 {
			t.Fatalf("counts = (added=%d, sections=%d), want (%d, %d)", res.AddedCount, len(res.SectionsAdded), n, n-1)
		}
		budget := testutil.LinearBudget(2 * time.Second)
		if elapsed > budget {
			t.Errorf("splicing %d sections took %v > linear budget %v", n, elapsed, budget)
		}
		if !strings.Contains(res.RenderedMarkdown, "- `TestExisting`: Preserved verbatim.") {
			t.Error("existing custom description was not preserved")
		}
		idxFirst := strings.Index(res.RenderedMarkdown, "### pkg/file_0000_test.go")
		idxMid := strings.Index(res.RenderedMarkdown, "### pkg/file_0500_test.go")
		idxLast := strings.Index(res.RenderedMarkdown, fmt.Sprintf("### pkg/file_%04d_test.go", n-1))
		idxHelpers := strings.Index(res.RenderedMarkdown, "## Test helpers")
		if !(idxFirst >= 0 && idxFirst < idxMid && idxMid < idxLast && idxLast < idxHelpers) {
			t.Errorf("sections not sorted or helpers displaced: first=%d mid=%d last=%d helpers=%d", idxFirst, idxMid, idxLast, idxHelpers)
		}
	})

	t.Run("lazy_redaction_deep_path_linear_and_secret_redacted_on_error", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		rep := testparity.NewTestParityReport()
		rep.Missing = []string{"tests/test_x.py::test_x"}

		// 1. Deeply nested valid multi-thousand-segment path validates in strictly O(N) time (PRE130-R1-8).
		deepRel := strings.Repeat("a/", 2000) + "tests.md"
		start := time.Now()
		res, err := testparity.ApplyScaffoldToTestsDoc(repo, deepRel, rep, testparity.ScaffoldWriteOptions{DryRun: true})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ApplyScaffoldToTestsDoc(2000 segments) failed: %v", err)
		}
		if !res.DryRun || res.AddedCount != 1 {
			t.Fatalf("unexpected dry-run result for deep path: %+v", res)
		}
		budget := testutil.LinearBudget(2 * time.Second)
		if elapsed > budget {
			t.Errorf("validating 2000-segment path took %v > linear budget %v", elapsed, budget)
		}

		// 2. Invalid segment inside a secret-bearing path still returns a redacted error with zero raw secret.
		fakeToken := "ghp_" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4"
		secretBadRel := fakeToken + "/CON.md"
		_, badErr := testparity.ApplyScaffoldToTestsDoc(repo, secretBadRel, rep, testparity.ScaffoldWriteOptions{DryRun: true})
		if badErr == nil {
			t.Fatal("expected fail-closed error for secret-bearing CON.md path")
		}
		if strings.Contains(badErr.Error(), fakeToken) {
			t.Errorf("error leaked raw secret token: %v", badErr)
		}
		if !strings.Contains(badErr.Error(), "reserved Windows device name") {
			t.Errorf("unexpected error message: %v", badErr)
		}
	})
}
