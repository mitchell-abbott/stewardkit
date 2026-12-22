package testparsers

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func TestPyR2_R1_8_DiscoverAndScanPythonSource(t *testing.T) {
	cases := []struct {
		name           string
		path           string
		src            string
		wantErr        bool
		wantFindings   int
		wantSyntaxText string
	}{
		{
			name: "valid_file_parity",
			path: "tests/test_ok.py",
			src: strings.Join([]string{
				"import unittest",
				"def test_top():",
				"    assert 1 == 1",
				"class TestSuite(unittest.TestCase):",
				"    def test_method(self):",
				"        self.assertTrue(True)",
			}, "\n"),
			wantFindings: -1,
		},
		{
			name: "doc_reader_file_parity",
			path: "tests/test_doc.py",
			src: strings.Join([]string{
				"from pathlib import Path",
				`DOC = Path("README.md")`,
				"def test_reads():",
				"    _ = DOC.read_text()",
				`    _ = open('AGENTS.md').read()`,
			}, "\n"),
			wantFindings: 2,
		},
		{
			name:           "syntax_error_parity",
			path:           "tests/test_bad.py",
			src:            "def test_broken(:\n    pass\n",
			wantErr:        true,
			wantFindings:   -1,
			wantSyntaxText: "Python syntax error:",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			disc, findings, err := DiscoverAndScanPythonSource(tc.src, tc.path)
			if tc.wantErr && err == nil {
				t.Fatal("expected non-nil error on syntax error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantDisc := DiscoverPythonTestsSource(tc.src)
			wantFindings := ScanPythonSourceForDocReaders(tc.src, tc.path)
			if !reflect.DeepEqual(disc, wantDisc) {
				t.Fatalf("disc mismatch: got %+v want %+v", disc, wantDisc)
			}
			if !reflect.DeepEqual(findings, wantFindings) {
				t.Fatalf("findings mismatch: got %+v want %+v", findings, wantFindings)
			}
			if tc.wantFindings >= 0 && len(findings) != tc.wantFindings {
				t.Fatalf("expected %d findings, got %+v", tc.wantFindings, findings)
			}
			if tc.wantSyntaxText != "" && (disc.ParseError == "" || !strings.Contains(err.Error(), tc.wantSyntaxText)) {
				t.Fatalf("expected %q in both disc and err: disc=%+v err=%v", tc.wantSyntaxText, disc, err)
			}
		})
	}

	t.Run("SEC2A1_unpaired_tuple_and_with_as_linear_time", func(t *testing.T) {
		targets := strings.Repeat("a,", 4000) + "b"
		largeRHS := `helper("` + strings.Repeat("x", 40000) + `", Path("README.md"))`
		tupleSrc := "from pathlib import Path\ndef test_unpack():\n    " + targets + " = " + largeRHS + "\n    _ = b.read_text()\n"
		start := time.Now()
		_, findings, err := DiscoverAndScanPythonSource(tupleSrc, "tests/test_sec2a1_tuple.py")
		if err != nil {
			t.Fatalf("unexpected error on unpaired tuple: %v", err)
		}
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(3*time.Second) {
			t.Errorf("unpaired tuple 4000 targets x 40KiB RHS took %v (> %v)", elapsed, testutil.LinearBudget(3*time.Second))
		}
		if len(findings) != 1 || findings[0].DocRef != "README.md" {
			t.Errorf("expected 1 README.md finding from unpaired tuple, got %+v", findings)
		}

		largeWithExpr := `tempfile.TemporaryDirectory(prefix="` + strings.Repeat("y", 40000) + `")`
		withSrc := "import tempfile\nfrom pathlib import Path\ndef test_with():\n    with " + largeWithExpr + " as (" + targets + "):\n        _ = (Path(b) / 'README.md').read_text()\n"
		start = time.Now()
		_, withFindings, err := DiscoverAndScanPythonSource(withSrc, "tests/test_sec2a1_with.py")
		if err != nil {
			t.Fatalf("unexpected error on with-as tuple: %v", err)
		}
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(3*time.Second) {
			t.Errorf("with-as 4000 targets x 40KiB expr took %v (> %v)", elapsed, testutil.LinearBudget(3*time.Second))
		}
		if len(withFindings) != 0 {
			t.Errorf("expected 0 findings for TemporaryDirectory with-as, got %+v", withFindings)
		}
	})

	t.Run("PERF_R1_1_5000_module_vars_2000_tests_linear_and_isolated", func(t *testing.T) {
		const numModVars = 5000
		const numFuncs = 2000
		var sb strings.Builder
		sb.Grow(numModVars*32 + numFuncs*32 + 512)
		sb.WriteString("from pathlib import Path\n")
		for i := 0; i < numModVars; i++ {
			sb.WriteString("M")
			sb.WriteString(strconv.Itoa(i))
			sb.WriteString(" = Path(\"README.md\")\n")
		}
		// test_0 shadows M0 via param, overwrites M1 with tmp_path, and defines local temp var.
		sb.WriteString("def test_0(M0, tmp_path):\n")
		sb.WriteString("    _ = M0.read_text()\n")
		sb.WriteString("    M1 = tmp_path / \"README.md\"\n")
		sb.WriteString("    _ = M1.read_text()\n")
		sb.WriteString("    local_tmp = tmp_path\n")
		sb.WriteString("    _ = (local_tmp / \"AGENTS.md\").read_text()\n")
		// test_1 verifies M0 and M1 module bindings were restored cleanly and local_tmp did not leak.
		sb.WriteString("def test_1():\n")
		sb.WriteString("    _ = M0.read_text()\n")
		sb.WriteString("    _ = M1.read_text()\n")
		sb.WriteString("    _ = (local_tmp / \"AGENTS.md\").read_text()\n")
		for i := 2; i < numFuncs; i++ {
			sb.WriteString("def test_")
			sb.WriteString(strconv.Itoa(i))
			sb.WriteString("():\n    pass\n")
		}

		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(sb.String(), "tests/test_perf_r1_1.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > testutil.LinearBudget(5*time.Second) {
			t.Errorf("5000 modVars x 2000 funcs took %v (> %v, quadratic clone regression)", elapsed, testutil.LinearBudget(5*time.Second))
		}
		if len(disc.LiteralTests) != numFuncs {
			t.Fatalf("expected %d discovered tests, got %d", numFuncs, len(disc.LiteralTests))
		}
		if len(findings) != 3 {
			t.Fatalf("expected 3 findings in test_1 (M0, M1, local_tmp/AGENTS.md), got %+v", findings)
		}
		wantRefs := []string{"README.md", "README.md", "AGENTS.md"}
		for i, wantRef := range wantRefs {
			if findings[i].TestName != "test_1" || findings[i].DocRef != wantRef {
				t.Errorf("finding[%d] = (%q, %q), want (\"test_1\", %q)", i, findings[i].TestName, findings[i].DocRef, wantRef)
			}
		}
	})
}

func TestPyR3_DocReaderBudgetOverflowFailsClosed(t *testing.T) {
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
	src := b.String()
	const relFile = "tests/test_budget_doc_reader.py"

	t.Run("ScanPythonFileForDocReaders", func(t *testing.T) {
		tmpPath := filepath.Join(t.TempDir(), "test_budget_doc_reader.py")
		if err := os.WriteFile(tmpPath, []byte(src), 0o644); err != nil {
			t.Fatalf("write temp python file: %v", err)
		}
		findings, err := ScanPythonFileForDocReaders(tmpPath, relFile)
		if err == nil {
			t.Fatalf("expected error on output budget overflow, got nil (findings=%+v)", findings)
		}
		if err.Error() != DiscoveredOutputBudgetError {
			t.Fatalf("ScanPythonFileForDocReaders error = %q, want %q", err.Error(), DiscoveredOutputBudgetError)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings on budget overflow, got %d", len(findings))
		}
	})

	t.Run("AllLanguageAdapters_0_CheckDocReadersSource", func(t *testing.T) {
		adapter := AllLanguageAdapters[0]
		if adapter.Name != "Python" {
			t.Fatalf("AllLanguageAdapters[0].Name = %q, want %q", adapter.Name, "Python")
		}
		findings, err := adapter.CheckDocReadersSource(src, relFile)
		if err == nil {
			t.Fatalf("expected error on output budget overflow, got nil (findings=%+v)", findings)
		}
		if err.Error() != DiscoveredOutputBudgetError {
			t.Fatalf("CheckDocReadersSource error = %q, want %q", err.Error(), DiscoveredOutputBudgetError)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings on budget overflow, got %d", len(findings))
		}
	})

	t.Run("ScanPythonSourceForDocReaders_convenience_empty_slice", func(t *testing.T) {
		findings := ScanPythonSourceForDocReaders(src, relFile)
		if findings == nil || len(findings) != 0 {
			t.Fatalf("expected empty non-nil findings slice on budget overflow, got %#v", findings)
		}
	})
}
