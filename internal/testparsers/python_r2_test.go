package testparsers

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPyR2_R1_1_ReassignmentAndLongChain(t *testing.T) {
	t.Run("reassignment_terminates_and_flags", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_reassigned():",
			`    p = Path("README.md")`,
			"    _ = p.read_text()",
			`    p = Path("AGENTS.md")`,
			"    _ = p.read_text()",
		}, "\n")

		done := make(chan []DocReaderFinding, 1)
		go func() {
			done <- ScanPythonSourceForDocReaders(src, "tests/test_reassign.py")
		}()

		select {
		case findings := <-done:
			if len(findings) != 2 {
				t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
			}
			if findings[0].Line != 4 || findings[1].Line != 6 {
				t.Fatalf("expected findings on lines 4 and 6, got %+v", findings)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ScanPythonSourceForDocReaders hung on variable reassignment (R1-1)")
		}
	})

	t.Run("module_doc_var_local_override", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			`DOC = Path("README.md")`,
			"def test_override():",
			`    DOC = Path("AGENTS.md")`,
			"    _ = DOC.read_text()",
		}, "\n")

		findings := ScanPythonSourceForDocReaders(src, "tests/test_override.py")
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		if findings[0].Line != 5 || findings[0].DocRef != "AGENTS.md" {
			t.Fatalf("expected line 5 AGENTS.md, got %+v", findings[0])
		}
	})

	t.Run("module_doc_var_alias_without_override", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			`DOC = Path("README.md")`,
			"def test_alias():",
			"    x = DOC",
			"    y = x",
			"    _ = y.read_text()",
		}, "\n")

		findings := ScanPythonSourceForDocReaders(src, "tests/test_alias.py")
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		if findings[0].Line != 6 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected line 6 README.md, got %+v", findings[0])
		}
	})

	t.Run("reversed_1000_doc_var_chain", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("from pathlib import Path\n")
		sb.WriteString("def test_chain():\n")
		const chainLen = 1000
		for i := 0; i < chainLen; i++ {
			sb.WriteString("    v")
			sb.WriteString(itoa(i))
			sb.WriteString(" = v")
			sb.WriteString(itoa(i + 1))
			sb.WriteString("\n")
		}
		sb.WriteString("    v1000 = Path(\"README.md\")\n")
		sb.WriteString("    _ = v0.read_text()\n")

		start := time.Now()
		findings := ScanPythonSourceForDocReaders(sb.String(), "tests/test_chain.py")
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("reversed 1000-step doc chain took too long: %v", elapsed)
		}
		if len(findings) != 1 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 README.md finding, got %+v", findings)
		}
	})

	t.Run("reversed_1000_tmp_var_chain", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("def test_tmp_chain(tmp_path):\n")
		const chainLen = 1000
		for i := 0; i < chainLen; i++ {
			sb.WriteString("    v")
			sb.WriteString(itoa(i))
			sb.WriteString(" = v")
			sb.WriteString(itoa(i + 1))
			sb.WriteString("\n")
		}
		sb.WriteString("    v1000 = tmp_path / \"README.md\"\n")
		sb.WriteString("    _ = v0.read_text()\n")

		start := time.Now()
		findings := ScanPythonSourceForDocReaders(sb.String(), "tests/test_tmp_chain.py")
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("reversed 1000-step tmp chain took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for tmp_path chain, got %+v", findings)
		}
	})

	t.Run("cyclic_assignments_terminate", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			`a = Path("README.md")`,
			"def test_cycle():",
			"    a = b",
			"    b = a",
			"    _ = b.read_text()",
		}, "\n")

		done := make(chan []DocReaderFinding, 1)
		go func() {
			done <- ScanPythonSourceForDocReaders(src, "tests/test_cycle.py")
		}()

		select {
		case findings := <-done:
			if len(findings) != 1 || findings[0].DocRef != "README.md" {
				t.Fatalf("expected 1 README.md finding, got %+v", findings)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ScanPythonSourceForDocReaders hung on cyclic assignment")
		}
	})
}

func TestPyR2_R1_2_FStringFormatSpecs(t *testing.T) {
	cases := []struct {
		name string
		expr string
	}{
		{"hex_alt_form", `f"{255:#x}"`},
		{"hash_fill_align", `f"{title:#^20}"`},
		{"single_quote_fill_in_double", `f"{42:'<5}"`},
		{"double_quote_fill_in_single", `f'{42:"<5}'`},
		{"nested_width_spec", `f"{val:{width}}"`},
		{"nested_width_with_hex", `f"{val:{width:#x}}"`},
		{"debug_equals_with_hex", `f"{x=:#x}"`},
		{"debug_equals_conv_and_spec", `f"{x=!r:#^10}"`},
		{"conversion_and_spec", `f"{x!s:>10}"`},
		{"not_equal_with_conv", `f"{x != 1!r}"`},
		{"lambda_in_fstring_with_spec", `f"{(lambda x: x)(1):#x}"`},
		{"dict_single_quote_with_spec", `f"{d['key']:#x}"`},
		{"py312_nested_same_quote_with_spec", `f"{d["key"]:#x}"`},
		{"triple_quoted_fstring", "f\"\"\"{title:#^20}\n{42:\"<5}\n\"\"\""},
		{"raw_fstring_with_spec", `rf"{title:#^20}\n"`},
		{"raw_fstring_escaped_brace_prefix", `rf"\{val:#x}"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "def test_fmt():\n    s = " + tc.expr + "\n    assert s\n"
			res := DiscoverPythonTestsSource(src)
			if res.ParseError != "" {
				t.Fatalf("unexpected ParseError for %s (%s): %s", tc.name, tc.expr, res.ParseError)
			}
			if !reflect.DeepEqual(res.LiteralTests, []string{"test_fmt"}) {
				t.Fatalf("expected [test_fmt], got %+v", res.LiteralTests)
			}
		})
	}
}

func TestPyR2_R1_3_FStringDocReaderAST(t *testing.T) {
	t.Run("fstring_path_read_text", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_fstring_path():",
			`    msg = f"{Path('README.md').read_text()}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 3 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 3 for README.md, got %+v", findings)
		}
	})

	t.Run("fstring_open_read", func(t *testing.T) {
		src := strings.Join([]string{
			"def test_fstring_open():",
			`    msg = f"{open('README.md').read()}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 2 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 2 for README.md, got %+v", findings)
		}
	})

	t.Run("fstring_format_spec_expr", func(t *testing.T) {
		src := strings.Join([]string{
			"def test_fstring_spec_open():",
			`    msg = f"{x:{open('README.md').read()}}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 2 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 2 for README.md, got %+v", findings)
		}
	})

	t.Run("implicit_concat_with_fstring", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_concat():",
			`    msg = "hi " f"{Path('README.md').read_text()}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 3 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 3 for README.md, got %+v", findings)
		}
	})

	t.Run("nested_fstring_doc_read", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_nested_f():",
			`    msg = f"{f'{Path("README.md").read_text()}'}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 3 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 3 for README.md, got %+v", findings)
		}
	})

	t.Run("kwarg_open_and_lambda_in_fstring", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_kwarg_and_lambda_f():",
			`    a = f"{open(file='README.md').read()!r}"`,
			`    b = f"{(lambda x: Path('AGENTS.md').read_text())(1):#x}"`,
			"    assert a and b",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %+v", findings)
		}
		if findings[0].Line != 3 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected line 3 README.md, got %+v", findings[0])
		}
		if findings[1].Line != 4 || findings[1].DocRef != "AGENTS.md" {
			t.Fatalf("expected line 4 AGENTS.md, got %+v", findings[1])
		}
	})

	t.Run("multiline_fstring_exact_line", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_multiline_f():",
			`    msg = f"""{`,
			`        Path('README.md').read_text()`,
			`    }"""`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 1 || findings[0].Line != 4 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 4 for README.md, got %+v", findings)
		}
	})

	t.Run("debug_equals_and_conversion_fstring", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_debug_f():",
			`    a = f"{Path('README.md').read_text()=}"`,
			`    b = f"{Path('AGENTS.md').read_text()!r}"`,
			"    assert a and b",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %+v", findings)
		}
		if findings[0].Line != 3 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected line 3 README.md, got %+v", findings[0])
		}
		if findings[1].Line != 4 || findings[1].DocRef != "AGENTS.md" {
			t.Fatalf("expected line 4 AGENTS.md, got %+v", findings[1])
		}
	})

	t.Run("tmp_path_negative_case", func(t *testing.T) {
		src := strings.Join([]string{
			"def test_tmp_f(tmp_path):",
			`    msg = f"{(tmp_path / 'README.md').read_text()}"`,
			"    assert msg",
		}, "\n")
		findings := ScanPythonSourceForDocReaders(src, "tests/test_f.py")
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for tmp_path inside f-string, got %+v", findings)
		}
	})
}

func TestPyR2_R1_4_MatchCaseSoftKeywords(t *testing.T) {
	t.Run("case_ann_assign_flagged", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_case_var():",
			`    case: Path = Path("README.md")`,
			"    _ = case.read_text()",
		}, "\n")
		disc := DiscoverPythonTestsSource(src)
		if disc.ParseError != "" {
			t.Fatalf("unexpected ParseError: %s", disc.ParseError)
		}
		findings := ScanPythonSourceForDocReaders(src, "tests/test_soft.py")
		if len(findings) != 1 || findings[0].Line != 4 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 4 README.md, got %+v", findings)
		}
	})

	t.Run("match_ann_assign_tmp_not_flagged", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_match_var(tmp_path):",
			`    match: Path = tmp_path / "README.md"`,
			"    _ = match.read_text()",
		}, "\n")
		disc := DiscoverPythonTestsSource(src)
		if disc.ParseError != "" {
			t.Fatalf("unexpected ParseError: %s", disc.ParseError)
		}
		findings := ScanPythonSourceForDocReaders(src, "tests/test_soft.py")
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for tmp_path match variable, got %+v", findings)
		}
	})

	t.Run("ann_assign_variants_and_compound_match_case", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_soft_variants():",
			"    case: str",
			"    match: int = 1",
			"    match.x: int = 1",
			"    case[0]: int = 1",
			"    match (a, b):",
			"        case 1: x = 2",
			"        case [a, b]: x = 3",
			"        case _:",
			`            _ = Path("README.md").read_text()`,
			"    match [a, b]:",
			"        case [1, 2]:",
			"            pass",
		}, "\n")
		disc := DiscoverPythonTestsSource(src)
		if disc.ParseError != "" {
			t.Fatalf("unexpected ParseError: %s", disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_soft_variants"}) {
			t.Fatalf("expected [test_soft_variants], got %+v", disc.LiteralTests)
		}
		findings := ScanPythonSourceForDocReaders(src, "tests/test_soft.py")
		if len(findings) != 1 || findings[0].Line != 11 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding at line 11 README.md, got %+v", findings)
		}
	})
}

func TestPyR2_R1_5_NoUnboundedRecursion(t *testing.T) {
	t.Run("deep_parens_50000", func(t *testing.T) {
		src := "x = " + strings.Repeat("(", 50000) + "1" + strings.Repeat(")", 50000) + "\n"
		res := DiscoverPythonTestsSource(src)
		if res.ParseError == "" {
			t.Fatal("expected ParseError for 50,000 nested parens")
		}
		if !strings.Contains(res.ParseError, "maximum nesting depth exceeded") {
			t.Fatalf("expected maximum nesting depth exceeded error, got: %s", res.ParseError)
		}
	})

	t.Run("deep_unterminated_fstrings_50000", func(t *testing.T) {
		src := "x = " + strings.Repeat(`f"{`, 50000) + "\n"
		res := DiscoverPythonTestsSource(src)
		if res.ParseError == "" {
			t.Fatal("expected ParseError for 50,000 nested unterminated f-strings")
		}
	})

	t.Run("deep_terminated_fstrings_50000", func(t *testing.T) {
		src := "x = " + strings.Repeat(`f"{`, 50000) + "1" + strings.Repeat(`}"`, 50000) + "\n"
		start := time.Now()
		res := DiscoverPythonTestsSource(src)
		if time.Since(start) > 2*time.Second {
			t.Fatalf("50,000 nested terminated f-strings took too long: %v", time.Since(start))
		}
		if res.ParseError == "" {
			t.Fatal("expected ParseError for 50,000 nested terminated f-strings")
		}
	})

	t.Run("chained_attrs_50000", func(t *testing.T) {
		src := "def test_attrs():\n    x = a" + strings.Repeat(".b", 50000) + "\n"
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_attrs.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error for 50,000 chained attrs: err=%v parse=%s", err, disc.ParseError)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("chained_path_divs_50000", func(t *testing.T) {
		src := "def test_divs():\n    p = " + strings.Repeat(`"a"/`, 50000) + `"README.md"` + "\n    _ = p.read_text()\n"
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_divs.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error for 50,000 chained divs: err=%v parse=%s", err, disc.ParseError)
		}
		if len(findings) != 1 || findings[0].Line != 3 {
			t.Fatalf("expected 1 finding on line 3, got %+v", findings)
		}
	})

	t.Run("chained_not_and_unary_10000", func(t *testing.T) {
		src := "def test_unary():\n" +
			"    a = " + strings.Repeat("not ", 10000) + "True\n" +
			"    b = " + strings.Repeat("+", 10000) + "1\n" +
			"    c = 2" + strings.Repeat("**2", 10000) + "\n" +
			"    assert a or b or c\n"
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_unary.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error for 10,000 unary/not/power ops: err=%v parse=%s", err, disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_unary"}) {
			t.Fatalf("expected [test_unary], got %+v", disc.LiteralTests)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("deep_if_nesting_300", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < 300; i++ {
			sb.WriteString(strings.Repeat(" ", i))
			sb.WriteString("if True:\n")
		}
		sb.WriteString(strings.Repeat(" ", 300))
		sb.WriteString("pass\n")
		res := DiscoverPythonTestsSource(sb.String())
		if res.ParseError == "" || !strings.Contains(res.ParseError, "maximum nesting depth exceeded") {
			t.Fatalf("expected maximum nesting depth exceeded error, got: %q", res.ParseError)
		}
	})
}

func TestPyR2_R1_8_DiscoverAndScanPythonSource(t *testing.T) {
	t.Run("valid_file_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"import unittest",
			"def test_top():",
			"    assert 1 == 1",
			"class TestSuite(unittest.TestCase):",
			"    def test_method(self):",
			"        self.assertTrue(True)",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_ok.py")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantDisc := DiscoverPythonTestsSource(src)
		wantFindings := ScanPythonSourceForDocReaders(src, "tests/test_ok.py")
		if !reflect.DeepEqual(disc, wantDisc) {
			t.Fatalf("disc mismatch: got %+v want %+v", disc, wantDisc)
		}
		if !reflect.DeepEqual(findings, wantFindings) {
			t.Fatalf("findings mismatch: got %+v want %+v", findings, wantFindings)
		}
	})

	t.Run("doc_reader_file_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			`DOC = Path("README.md")`,
			"def test_reads():",
			"    _ = DOC.read_text()",
			`    _ = f"{open('AGENTS.md').read()}"`,
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_doc.py")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantDisc := DiscoverPythonTestsSource(src)
		wantFindings := ScanPythonSourceForDocReaders(src, "tests/test_doc.py")
		if !reflect.DeepEqual(disc, wantDisc) {
			t.Fatalf("disc mismatch: got %+v want %+v", disc, wantDisc)
		}
		if !reflect.DeepEqual(findings, wantFindings) {
			t.Fatalf("findings mismatch: got %+v want %+v", findings, wantFindings)
		}
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %+v", findings)
		}
	})

	t.Run("syntax_error_parity", func(t *testing.T) {
		src := "def test_broken(:\n    pass\n"
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_bad.py")
		if err == nil {
			t.Fatal("expected non-nil error on syntax error")
		}
		wantDisc := DiscoverPythonTestsSource(src)
		wantFindings := ScanPythonSourceForDocReaders(src, "tests/test_bad.py")
		if !reflect.DeepEqual(disc, wantDisc) {
			t.Fatalf("disc mismatch: got %+v want %+v", disc, wantDisc)
		}
		if !reflect.DeepEqual(findings, wantFindings) {
			t.Fatalf("findings mismatch: got %+v want %+v", findings, wantFindings)
		}
		if disc.ParseError == "" || !strings.Contains(err.Error(), "Python syntax error:") {
			t.Fatalf("expected Python syntax error in both disc and err: disc=%+v err=%v", disc, err)
		}
	})
}

func TestPyR2_R2_2_ChainedPostfixLinearTime(t *testing.T) {
	t.Run("chained_open_50000_no_tmp", func(t *testing.T) {
		src := "def test_chain():\n    x" + strings.Repeat(".open()", 50000) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_chain_open.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("50,000 chained .open() calls took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("chained_open_50000_with_tmp", func(t *testing.T) {
		src := "def test_chain(tmp_path):\n    x = tmp_path\n    x" + strings.Repeat(".open()", 50000) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_chain_open_tmp.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("50,000 chained .open() calls with tmp_path took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("chained_read_text_50000_doc_ref", func(t *testing.T) {
		src := "from pathlib import Path\ndef test_chain():\n    x = Path(\"README.md\")\n    x" + strings.Repeat(".read_text()", 50000) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_chain_read.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("50,000 chained .read_text() calls took too long: %v", elapsed)
		}
		if len(findings) != 1 || findings[0].Line != 4 || findings[0].DocRef != "README.md" {
			t.Fatalf("expected 1 finding on line 4 README.md, got %+v", findings)
		}
	})

	t.Run("chained_read_text_50000_with_tmp", func(t *testing.T) {
		src := "def test_chain(tmp_path):\n    x = tmp_path / \"README.md\"\n    x" + strings.Repeat(".read_text()", 50000) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_chain_read_tmp.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("50,000 chained .read_text() calls with tmp_path took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for tmp_path chain, got %+v", findings)
		}
	})
}

func TestPyR2_R2_3_NestedFStringBoundedRelex(t *testing.T) {
	t.Run("nested_126_fstrings_2mib_payload", func(t *testing.T) {
		payload := "'" + strings.Repeat("a", 2<<20) + "'"
		src := "x = " + strings.Repeat(`f"{`, 126) + payload + strings.Repeat(`}"`, 126) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_fstring_126.py")
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("126 nested f-strings wrapping 2 MiB payload took too long: %v", elapsed)
		}
		if err == nil || disc.ParseError == "" {
			t.Fatalf("expected parse error for 126 nested f-strings, got err=%v disc=%+v", err, disc)
		}
		if !strings.Contains(disc.ParseError, "maximum f-string nesting depth exceeded") &&
			!strings.Contains(disc.ParseError, "f-string complexity limit exceeded") {
			t.Fatalf("unexpected error message: %q", disc.ParseError)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("nested_30_fstrings_1mib_payload", func(t *testing.T) {
		payload := "'" + strings.Repeat("b", 1<<20) + "'"
		src := "x = " + strings.Repeat(`f"{`, 30) + payload + strings.Repeat(`}"`, 30) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_fstring_30.py")
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("30 nested f-strings wrapping 1 MiB payload took too long: %v", elapsed)
		}
		if err == nil || disc.ParseError == "" {
			t.Fatalf("expected complexity limit parse error for 30 nested f-strings wrapping 1 MiB, got err=%v disc=%+v", err, disc)
		}
		if !strings.Contains(disc.ParseError, "f-string complexity limit exceeded") {
			t.Fatalf("expected f-string complexity limit exceeded error, got: %q", disc.ParseError)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("nested_33_fstrings_tiny_payload_depth_cap", func(t *testing.T) {
		src := "x = " + strings.Repeat(`f"{`, 33) + "1" + strings.Repeat(`}"`, 33) + "\n"
		res := DiscoverPythonTestsSource(src)
		if res.ParseError == "" || !strings.Contains(res.ParseError, "maximum f-string nesting depth exceeded") {
			t.Fatalf("expected maximum f-string nesting depth exceeded, got: %q", res.ParseError)
		}
	})

	t.Run("valid_nested_2_to_4_levels_detect_doc_readers", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_valid_nested():",
			`    a = f"{f'{Path("README.md").read_text()}'}"`,
			`    b = f"{f"{f'{open("AGENTS.md").read()}'}"}"`,
			`    c = f"{f"{f'{f"{Path('docs/intent.md').read_text()}"}'}"}"`,
			`    d = f"{1, Path('docs/tests.md').read_text()}"`,
			"    assert a and b and c and d",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_nested_ok.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error for valid nested f-strings: err=%v parse=%s", err, disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_valid_nested"}) {
			t.Fatalf("expected [test_valid_nested], got %+v", disc.LiteralTests)
		}
		if len(findings) != 4 {
			t.Fatalf("expected 4 findings, got %d: %+v", len(findings), findings)
		}
		want := []struct {
			line int
			ref  string
		}{
			{3, "README.md"},
			{4, "AGENTS.md"},
			{5, "docs/intent.md"},
			{6, "docs/tests.md"},
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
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

func TestPyR4_R3_1_ChainedAssignmentAndManyFuncsLinearTime(t *testing.T) {
	t.Run("chained_20000_targets_and_20000_list_elems_linear", func(t *testing.T) {
		var sb strings.Builder
		sb.Grow(20000*4 + 20000*3 + 64)
		sb.WriteString("def test_chained_big():\n    ")
		for i := 0; i < 20000; i++ {
			sb.WriteString("a = ")
		}
		sb.WriteString("[")
		for i := 0; i < 20000; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteByte('x')
		}
		sb.WriteString("]\n")

		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(sb.String(), "tests/test_chained_big.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("20,000-target chained assignment with 20,000-elem RHS took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("chained_doc_ref_and_tuple_unpack_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_chained_parity(tmp_path):",
			`    a = b = Path("README.md")`,
			"    _ = b.read_text()",
			`    (c, d) = (e, f) = (Path("AGENTS.md"), tmp_path / "docs/intent.md")`,
			"    _ = c.read_text()",
			"    _ = d.read_text()",
			"    _ = e.read_text()",
			"    _ = f.read_text()",
		}, "\n")

		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_chained_parity.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		want := []struct {
			line int
			ref  string
		}{
			{4, "README.md"},
			{6, "AGENTS.md"},
			{8, "AGENTS.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
			}
		}
	})

	t.Run("5000_module_doc_vars_and_2000_test_funcs_linear", func(t *testing.T) {
		const numModVars = 5000
		const numFuncs = 2000
		var sb strings.Builder
		sb.Grow(numModVars*32 + numFuncs*32 + 256)
		sb.WriteString("from pathlib import Path\n")
		for i := 0; i < numModVars; i++ {
			sb.WriteString("M")
			sb.WriteString(itoa(i))
			sb.WriteString(" = Path(\"README.md\")\n")
		}
		for i := 0; i < numFuncs-1; i++ {
			sb.WriteString("def test_")
			sb.WriteString(itoa(i))
			sb.WriteString("():\n    pass\n")
		}
		// Final function tests direct module read, aliased module read, and tmp_path shadow.
		// Line numbers:
		// 1: from pathlib import Path
		// 2..5001: M0..M4999 (5000 lines)
		// 5002..8999: test_0..test_1998 (1999 * 2 = 3998 lines)
		// 9000: def test_1999(tmp_path):
		// 9001:     _ = M0.read_text()
		// 9002:     alias = M1
		// 9003:     _ = alias.read_text()
		// 9004:     M2 = tmp_path / "README.md"
		// 9005:     _ = M2.read_text()
		sb.WriteString("def test_1999(tmp_path):\n")
		sb.WriteString("    _ = M0.read_text()\n")
		sb.WriteString("    alias = M1\n")
		sb.WriteString("    _ = alias.read_text()\n")
		sb.WriteString("    M2 = tmp_path / \"README.md\"\n")
		sb.WriteString("    _ = M2.read_text()\n")

		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(sb.String(), "tests/test_many_mod_vars.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("5,000 module doc vars x 2,000 test funcs took too long: %v", elapsed)
		}
		if len(disc.LiteralTests) != numFuncs {
			t.Fatalf("expected %d discovered tests, got %d", numFuncs, len(disc.LiteralTests))
		}
		const baseLine = 1 + numModVars + (numFuncs-1)*2
		want := []struct {
			line int
			ref  string
		}{
			{baseLine + 2, "README.md"},
			{baseLine + 4, "README.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref || findings[i].TestName != "test_1999" {
				t.Errorf("finding[%d] = %+v, want (test_1999, line %d, %q)", i, findings[i], w.line, w.ref)
			}
		}
	})
}

func TestPyR4_R3_2_NamedUnicodeEscapeLinearTime(t *testing.T) {
	t.Run("fstring_body_100k_unclosed_named_unicode_escapes", func(t *testing.T) {
		src := `x = f"` + strings.Repeat(`\N{{`, 100000) + "\"\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_named_unicode_body.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("100k unclosed \\N{{ in f-string body took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("format_spec_unclosed_named_unicode_escapes_linear", func(t *testing.T) {
		// Repeatedly enter inFormatSpec via `\N{a:` without any closing `}` on a long single line.
		src := `x = f"{v:` + strings.Repeat(`\N{a:`, 150) + strings.Repeat("x", 200000) + "\"\n"
		start := time.Now()
		res := DiscoverPythonTestsSource(src)
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("format-spec unclosed \\N{ scan on long line took too long: %v", elapsed)
		}
		if res.ParseError == "" {
			t.Fatal("expected ParseError for unterminated format-spec f-string")
		}
	})

	t.Run("valid_named_unicode_escapes_in_body_and_format_spec", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_unicode_ok():",
			`    a = f"\N{SNOWMAN}\N{LATIN SMALL LETTER A}{Path('README.md').read_text()}"`,
			`    b = f"{Path('AGENTS.md').read_text():\N{SNOWMAN}>10}"`,
			`    c = f"""\N{{ \N{{`,
			`\N{SNOWMAN}{Path('docs/intent.md').read_text()}"""`,
			"    assert a and b and c",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_unicode_ok.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_unicode_ok"}) {
			t.Fatalf("expected [test_unicode_ok], got %+v", disc.LiteralTests)
		}
		want := []struct {
			line int
			ref  string
		}{
			{3, "README.md"},
			{4, "AGENTS.md"},
			{6, "docs/intent.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
			}
		}
	})

	t.Run("multiple_short_fstrings_on_single_line_linear", func(t *testing.T) {
		src := "x = " + strings.Repeat("f\"\\N{{\" ", 100000) + "\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_multi_short_fstrings.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("100k short f-strings with unclosed \\N{{ on a single line took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("multiple_short_fstrings_line1_does_not_suppress_line2_doc_reader", func(t *testing.T) {
		src := strings.Join([]string{
			`x = f"\N{{" f"\N{{" f"\N{{"`,
			`def test_x(): _ = f"\N{SNOWMAN}{Path('README.md').read_text()}"`,
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_multi_short_line2.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_x"}) {
			t.Fatalf("expected [test_x], got %+v", disc.LiteralTests)
		}
		if len(findings) != 1 || findings[0].Line != 2 || findings[0].DocRef != "README.md" || findings[0].TestName != "test_x" {
			t.Fatalf("expected 1 finding (test_x, line 2, README.md), got %+v", findings)
		}
	})
}

func TestPyR6_R5_1_NoConditionalBacktrackingLinearTime(t *testing.T) {
	t.Run("nested_subscript_unclosed_ternary_d40_and_d120", func(t *testing.T) {
		for _, depth := range []int{40, 120} {
			src := "def test_sub():\n    x = " + strings.Repeat("a[1 if ", depth) + "1" + strings.Repeat("]", depth) + "\n"
			start := time.Now()
			disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_nested_cond.py")
			elapsed := time.Since(start)
			if err != nil || disc.ParseError != "" {
				t.Fatalf("depth=%d unexpected error: err=%v parse=%s", depth, err, disc.ParseError)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("depth=%d nested subscript conditional took too long: %v", depth, elapsed)
			}
			if !reflect.DeepEqual(disc.LiteralTests, []string{"test_sub"}) {
				t.Fatalf("depth=%d expected [test_sub], got %+v", depth, disc.LiteralTests)
			}
			if len(findings) != 0 {
				t.Fatalf("depth=%d expected 0 findings, got %+v", depth, findings)
			}
		}
	})

	t.Run("pep695_type_param_skipBalancedExpr_d60", func(t *testing.T) {
		const depth = 60
		src := "def f[1 if " + strings.Repeat("a[1 if ", depth) + "1" + strings.Repeat("]", depth) + "](): pass\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_pep695_cond.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("skipBalancedExpr d=60 took too long: %v", elapsed)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("pep634_case_guard_nested_subscript_d60", func(t *testing.T) {
		const depth = 60
		src := "def test_case_dos():\n    match x:\n        case 1 if " +
			strings.Repeat("a[1 if ", depth) + "1" + strings.Repeat("]", depth) + ": pass\n"
		start := time.Now()
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_case_dos.py")
		elapsed := time.Since(start)
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("case guard d=60 took too long: %v", elapsed)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_case_dos"}) {
			t.Fatalf("expected [test_case_dos], got %+v", disc.LiteralTests)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("chained_and_lambda_ternary_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_ternaries():",
			`    v1 = a if c1 else b if c2 else Path("README.md").read_text()`,
			`    v2 = a if c else lambda y: Path("AGENTS.md").read_text()`,
			"    assert v1 and v2",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_ternaries.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		want := []struct {
			line int
			ref  string
		}{
			{3, "README.md"},
			{4, "AGENTS.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
			}
		}
	})

	t.Run("comprehensions_multi_if_and_ternary_elements_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_comps(xs):",
			`    l = [a if c else b for x in xs if cond1 if Path("README.md").read_text()]`,
			`    d = {k: (v1 if c else v2) for k in xs if cond1 if Path("AGENTS.md").read_text()}`,
			`    s = {a if c else b for x in xs if cond1 if Path("docs/intent.md").read_text()}`,
			`    g = (a if c else b for x in xs if cond1 if Path("docs/tests.md").read_text())`,
			`    r = any(a if c else b for x in xs if cond1 if Path("docs/how-it-works.md").read_text())`,
			"    assert l or d or s or g or r",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_comps.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		want := []struct {
			line int
			ref  string
		}{
			{3, "README.md"},
			{4, "AGENTS.md"},
			{5, "docs/intent.md"},
			{6, "docs/tests.md"},
			{7, "docs/how-it-works.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
			}
		}
	})

	t.Run("pep634_match_case_guards_parity", func(t *testing.T) {
		src := strings.Join([]string{
			"from pathlib import Path",
			"def test_case_guards(val):",
			"    match val:",
			`        case x if Path("README.md").read_text():`,
			"            pass",
			`        case x if a if b else Path("AGENTS.md").read_text():`,
			"            pass",
			`        case x if (m := Path("docs/intent.md").read_text()):`,
			"            pass",
			`        case x if m := Path("docs/tests.md").read_text():`,
			"            pass",
			`        case x if (lambda y: Path("docs/how-it-works.md").read_text()):`,
			"            pass",
			`        case x if lambda y: Path("docs/guide.md").read_text():`,
			"            pass",
		}, "\n")
		disc, findings, err := DiscoverAndScanPythonSource(src, "tests/test_case_guards.py")
		if err != nil || disc.ParseError != "" {
			t.Fatalf("unexpected error: err=%v parse=%s", err, disc.ParseError)
		}
		if !reflect.DeepEqual(disc.LiteralTests, []string{"test_case_guards"}) {
			t.Fatalf("expected [test_case_guards], got %+v", disc.LiteralTests)
		}
		want := []struct {
			line int
			ref  string
		}{
			{4, "README.md"},
			{6, "AGENTS.md"},
			{8, "docs/intent.md"},
			{10, "docs/tests.md"},
			{12, "docs/how-it-works.md"},
			{14, "docs/guide.md"},
		}
		if len(findings) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(findings), findings)
		}
		for i, w := range want {
			if findings[i].Line != w.line || findings[i].DocRef != w.ref {
				t.Errorf("finding[%d] = (line %d, %q), want (line %d, %q)", i, findings[i].Line, findings[i].DocRef, w.line, w.ref)
			}
		}
	})

	t.Run("hex_and_unicode_escape_narrow_bounds", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{`\x41`, "A"},
			{`\xff`, "\u00ff"},
			{`\u00e9`, "\u00e9"},
			{`\uffff`, "\uffff"},
			{`\xZZ`, `\xZZ`},
			{`\uZZZZ`, `\uZZZZ`},
			{`\x4`, `\x4`},
			{`\u00e`, `\u00e`},
		}
		for _, tc := range cases {
			if got := pyDecodeStringEscapes(tc.in); got != tc.want {
				t.Errorf("pyDecodeStringEscapes(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
