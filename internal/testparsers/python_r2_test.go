package testparsers

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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
