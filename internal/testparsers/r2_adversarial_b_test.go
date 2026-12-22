package testparsers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func assertNestedInterpNoStackOverflow(
	t *testing.T,
	discover func(string) DiscoveredFileTests,
	unclosedSrc string,
	checkUnclosedZero bool,
	balancedSrc string,
	wantBalancedTest string,
) {
	t.Helper()
	res := discover(unclosedSrc)
	if res.ParseError != "" {
		t.Fatalf("unexpected parse error: %s", res.ParseError)
	}
	if checkUnclosedZero && len(res.LiteralTests) != 0 {
		t.Fatalf("expected 0 tests inside unclosed string, got %d", len(res.LiteralTests))
	}
	balRes := discover(balancedSrc)
	if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != wantBalancedTest {
		t.Fatalf("expected [%s], got %v", wantBalancedTest, balRes.LiteralTests)
	}
}

func assertNestedSuitesLinearTime(
	t *testing.T,
	discover func(string) DiscoveredFileTests,
	suiteFmt, testFmt, closeStr string,
	wantCount int,
) {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sb, suiteFmt, i)
	}
	for i := 0; i < 10000; i++ {
		fmt.Fprintf(&sb, testFmt, i)
	}
	for i := 0; i < 2000; i++ {
		sb.WriteString(closeStr)
	}
	res := discover(sb.String())
	if len(res.LiteralTests) != wantCount {
		t.Fatalf("expected %d tests, got %d", wantCount, len(res.LiteralTests))
	}
}

func TestR2AdversarialGroupB_NestedInterpolationsNoStackOverflow(t *testing.T) {
	const depth = 50000
	const balancedDepth = 10000

	t.Run("elixir_quoted_interp_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverElixirTestsSource,
			strings.Repeat(`"#{`, depth)+"\n"+`test "after deep interp" do :ok end`,
			true,
			strings.Repeat(`"#{`, balancedDepth)+`1`+strings.Repeat(`}"`, balancedDepth)+"\n"+`test "after balanced interp" do :ok end`+"\n",
			"after balanced interp",
		)
	})

	t.Run("elixir_sigil_interp_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverElixirTestsSource,
			strings.Repeat(`~s(#{`, depth),
			false,
			strings.Repeat(`~s(#{`, balancedDepth)+`1`+strings.Repeat(`})`, balancedDepth)+"\n"+`test "after balanced sigil" do :ok end`+"\n",
			"after balanced sigil",
		)
	})

	t.Run("bats_dollar_group_50k", func(t *testing.T) {
		// mvdan.cc/sh/v3/syntax bounds AST nesting via maxNesting (10,000 open nodes)
		// to prevent stack overflow, returning a clean ParseError on 50k unclosed `$(`.
		unclosed := DiscoverBatsTestsSource(strings.Repeat(`$(`, depth))
		if unclosed.ParseError == "" {
			t.Fatalf("expected non-empty ParseError on 50k unclosed $(, got %+v", unclosed)
		}
		const batsBalancedDepth = 500
		balSrc := "x=" + strings.Repeat(`$(`, batsBalancedDepth) + "echo ok" + strings.Repeat(`)`, batsBalancedDepth) + "\n" + `@test "after deep dollar" { true; }` + "\n"
		balRes := DiscoverBatsTestsSource(balSrc)
		if balRes.ParseError != "" || len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after deep dollar" {
			t.Fatalf("expected [after deep dollar] with no ParseError, got %+v", balRes)
		}
	})

	t.Run("bats_dquote_dollar_50k", func(t *testing.T) {
		unclosed := DiscoverBatsTestsSource(strings.Repeat(`"$(`, depth))
		if unclosed.ParseError == "" {
			t.Fatalf("expected non-empty ParseError on 50k unclosed \"$(, got %+v", unclosed)
		}
		const batsBalancedDepth = 500
		balSrc := "x=" + strings.Repeat(`"$(`, batsBalancedDepth) + "echo ok" + strings.Repeat(`)"`, batsBalancedDepth) + "\n" + `@test "after deep dquote dollar" { true; }` + "\n"
		balRes := DiscoverBatsTestsSource(balSrc)
		if balRes.ParseError != "" || len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after deep dquote dollar" {
			t.Fatalf("expected [after deep dquote dollar] with no ParseError, got %+v", balRes)
		}
	})

	t.Run("powershell_dquote_subexpr_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverPowerShellTestsSource,
			strings.Repeat(`"$(`, depth),
			false,
			"$x = "+strings.Repeat(`"$(`, balancedDepth)+"1"+strings.Repeat(`)"`, balancedDepth)+"\n"+`It 'after deep subexpr' { $true | Should -BeTrue }`+"\n",
			"after deep subexpr",
		)
	})

	t.Run("vbnet_interp_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverVBNetTestsSource,
			strings.Repeat(`$"{`, depth),
			false,
			"Module M\nDim s = "+strings.Repeat(`$"{`, balancedDepth)+"1"+strings.Repeat(`}"`, balancedDepth)+"\n<Fact>\nPublic Sub AfterDeepInterp()\nEnd Sub\nEnd Module\n",
			"M.AfterDeepInterp",
		)
	})

	t.Run("terraform_hcl_template_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverTerraformTestsSource,
			strings.Repeat(`"${`, depth),
			false,
			"variables {\n  x = "+strings.Repeat(`"${`, balancedDepth)+"1"+strings.Repeat(`}"`, balancedDepth)+"\n}\n"+`run "after_deep_template" {`+"\n}\n",
			"after_deep_template",
		)
	})

	t.Run("rego_template_50k", func(t *testing.T) {
		assertNestedInterpNoStackOverflow(
			t,
			DiscoverRegoTestsSource,
			strings.Repeat(`$"{`, depth),
			false,
			"package p\nx := "+strings.Repeat(`$"{`, balancedDepth)+"1"+strings.Repeat(`}"`, balancedDepth)+"\ntest_after_deep_template if { true }\n",
			"test_after_deep_template",
		)
	})
}

func TestR2AdversarialGroupB_RubyLinearTimeAndParity(t *testing.T) {
	t.Run("50k_do_plus_50k_rbrace", func(t *testing.T) {
		src := strings.Repeat("do ", 50000) + strings.Repeat("} ", 50000) + "\nit 'works' do end\n"
		res := DiscoverRubyTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "works" {
			t.Fatalf("expected [works], got %v", res.LiteralTests)
		}
	})

	t.Run("50k_lbrace_plus_50k_end", func(t *testing.T) {
		src := strings.Repeat("{ ", 50000) + strings.Repeat("end ", 50000) + "\nit 'works' do end\n"
		res := DiscoverRubyTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "works" {
			t.Fatalf("expected [works], got %v", res.LiteralTests)
		}
	})

	t.Run("20k_do_plus_20k_it", func(t *testing.T) {
		var sb strings.Builder
		sb.Grow(20000 * 24)
		for i := 0; i < 20000; i++ {
			sb.WriteString("do\n")
		}
		for i := 0; i < 20000; i++ {
			sb.WriteString("it \"a\" do end\n")
		}
		res := DiscoverRubyTestsSource(sb.String())
		if len(res.LiteralTests) != 20000 {
			t.Fatalf("expected 20000 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("50k_unclosed_it_paren", func(t *testing.T) {
		src := strings.Repeat("it(", 50000)
		res := DiscoverRubyTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("interleaved_do_and_brace_describe_parity", func(t *testing.T) {
		src := `
describe "Outer" do
  context "Mid" {
    describe "Inner" do
      it "dup" do end
    end
  }
  it "dup" do end
end
`
		res := DiscoverRubyTestsSource(src)
		want := []string{"Outer > Mid > Inner > dup", "Outer > dup"}
		if len(res.LiteralTests) != len(want) || res.LiteralTests[0] != want[0] || res.LiteralTests[1] != want[1] {
			t.Fatalf("got %v, want %v", res.LiteralTests, want)
		}
	})
}

func TestR2AdversarialGroupB_PerlLinearTime(t *testing.T) {
	t.Run("50k_unclosed_regex_class_on_one_line", func(t *testing.T) {
		src := strings.Repeat("/[", 50000) + "\nsubtest 'after regex' => sub { ok(1); };\n"
		res := DiscoverPerlTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "after regex" {
			t.Fatalf("expected [after regex], got %v", res.LiteralTests)
		}
	})

	t.Run("50k_unclosed_subtest_paren", func(t *testing.T) {
		src := strings.Repeat("subtest(\n", 50000)
		res := DiscoverPerlTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("50k_unparenthesized_subtest_no_sep", func(t *testing.T) {
		src := strings.Repeat("subtest foo\n", 50000)
		res := DiscoverPerlTestsSource(src)
		if len(res.LiteralTests) != 0 || res.DynamicCount != 0 {
			t.Fatalf("expected 0 literals / 0 dynamic, got %d / %d", len(res.LiteralTests), res.DynamicCount)
		}
	})

	t.Run("50k_unparenthesized_subtest_no_body", func(t *testing.T) {
		src := strings.Repeat("subtest 'a',\n", 50000)
		res := DiscoverPerlTestsSource(src)
		if len(res.LiteralTests) != 50000 || res.DynamicCount != 0 {
			t.Fatalf("expected 50000 literals / 0 dynamic, got %d / %d", len(res.LiteralTests), res.DynamicCount)
		}
	})

	t.Run("unparenthesized_subtest_nested_in_balanced_group_preserved", func(t *testing.T) {
		src := "subtest foo(\n  subtest 'inner' => sub {\n    subtest 'dup' => sub { ok(1); };\n  };\n);\nsubtest 'outer', bar(\n  subtest 'inner2' => sub {\n    subtest 'dup' => sub { ok(1); };\n  };\n);\n"
		res := DiscoverPerlTestsSource(src)
		want := []string{"inner", "inner > dup", "outer", "inner2", "inner2 > dup"}
		if len(res.LiteralTests) != len(want) {
			t.Fatalf("got %v, want %v", res.LiteralTests, want)
		}
		for i := range want {
			if res.LiteralTests[i] != want[i] {
				t.Fatalf("got %v, want %v", res.LiteralTests, want)
			}
		}
	})

	t.Run("2k_nested_subtests_plus_10k_unique_subtests", func(t *testing.T) {
		assertNestedSuitesLinearTime(t, DiscoverPerlTestsSource, "subtest 's%d' => sub {\n", "subtest 't%d' => sub { ok(1); };\n", "};\n", 12000)
	})
}

func TestR2AdversarialGroupB_LuaElixirPowerShellLinearTime(t *testing.T) {
	t.Run("lua_2k_nested_suites_plus_10k_tests", func(t *testing.T) {
		assertNestedSuitesLinearTime(t, DiscoverLuaTestsSource, "describe('s%d', function()\n", "it('t%d', function() end)\n", "end)\n", 10000)
	})

	t.Run("lua_50k_unclosed_it_paren", func(t *testing.T) {
		src := strings.Repeat("it(\n", 50000)
		res := DiscoverLuaTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("elixir_2k_nested_describes_plus_10k_tests", func(t *testing.T) {
		assertNestedSuitesLinearTime(t, DiscoverElixirTestsSource, "describe \"s%d\" do\n", "test \"t%d\" do :ok end\n", "end\n", 10000)
	})

	t.Run("elixir_50k_unclosed_test_paren", func(t *testing.T) {
		src := strings.Repeat("test(\n", 50000)
		res := DiscoverElixirTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("elixir_50k_triple_quotes_on_one_line", func(t *testing.T) {
		src := strings.Repeat(`"""`, 50000) + "\n" + `"""` + "\n" + `test "after heredoc" do :ok end` + "\n"
		res := DiscoverElixirTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "after heredoc" {
			t.Fatalf("expected [after heredoc], got %v", res.LiteralTests)
		}
	})

	t.Run("elixir_50k_same_line_test_ident_assign", func(t *testing.T) {
		src := strings.Repeat("test a; ", 50000) + "x = 1\n"
		res := DiscoverElixirTestsSource(src)
		if len(res.LiteralTests) != 0 || res.DynamicCount != 0 {
			t.Fatalf("expected 0 literals / 0 dynamic, got %d / %d", len(res.LiteralTests), res.DynamicCount)
		}
	})

	t.Run("elixir_50k_same_line_test_ident_do", func(t *testing.T) {
		src := strings.Repeat("test a; ", 50000) + "do\n"
		res := DiscoverElixirTestsSource(src)
		if len(res.LiteralTests) != 0 || res.DynamicCount != 50000 {
			t.Fatalf("expected 0 literals / 50000 dynamic, got %d / %d", len(res.LiteralTests), res.DynamicCount)
		}
	})

	t.Run("powershell_2k_nested_describes_plus_10k_tests", func(t *testing.T) {
		assertNestedSuitesLinearTime(t, DiscoverPowerShellTestsSource, "Describe 's%d' {\n", "It 't%d' { $true }\n", "}\n", 10000)
	})

	t.Run("powershell_50k_unclosed_it_paren", func(t *testing.T) {
		src := strings.Repeat("It (\n", 50000)
		res := DiscoverPowerShellTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})
}

func TestR2AdversarialGroupB_VBNetAndSQLLinearTime(t *testing.T) {
	t.Run("vbnet_a_plus_50k_double_hash_on_one_line", func(t *testing.T) {
		src := "a" + strings.Repeat("##", 50000) + "\n<Fact>\nPublic Sub AfterHashes()\nEnd Sub\n"
		res := DiscoverVBNetTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "AfterHashes" {
			t.Fatalf("expected [AfterHashes], got %v", res.LiteralTests)
		}
	})

	t.Run("vbnet_50k_open_brackets_on_one_line", func(t *testing.T) {
		src := strings.Repeat("[", 50000) + "\n<Fact>\nPublic Sub AfterBrackets()\nEnd Sub\n"
		res := DiscoverVBNetTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "AfterBrackets" {
			t.Fatalf("expected [AfterBrackets], got %v", res.LiteralTests)
		}
	})

	t.Run("vbnet_50k_unclosed_attr_paren", func(t *testing.T) {
		src := strings.Repeat("<(\n", 50000) + "\n<Fact>\nPublic Sub AfterAttrs()\nEnd Sub\n"
		res := DiscoverVBNetTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "AfterAttrs" {
			t.Fatalf("expected [AfterAttrs], got %v", res.LiteralTests)
		}
	})

	t.Run("sql_50k_open_brackets_on_one_line", func(t *testing.T) {
		src := strings.Repeat("[", 50000) + "\nCREATE PROCEDURE [dbo].[test_after_brackets] AS BEGIN SELECT 1 END;\n"
		res := DiscoverSQLTestsSource(src)
		if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "dbo.test_after_brackets" {
			t.Fatalf("expected [dbo.test_after_brackets], got %v", res.LiteralTests)
		}
	})
}

func assertBudgetExceeded(t *testing.T, res DiscoveredFileTests) {
	t.Helper()
	if res.ParseError != DiscoveredOutputBudgetError {
		t.Fatalf("expected ParseError=%q, got %q (literals=%d)", DiscoveredOutputBudgetError, res.ParseError, len(res.LiteralTests))
	}
	if len(res.LiteralTests) != 0 {
		t.Fatalf("expected 0 literals on budget error, got %d", len(res.LiteralTests))
	}
}

func TestR2AdversarialGroupB_OutputBudgetDeepNestedSuites(t *testing.T) {
	const depth = 5000
	const dups = 2500

	cases := []struct {
		name     string
		open     string
		openN    int
		body     string
		bodyN    int
		close    string
		closeN   int
		discover func(string) DiscoveredFileTests
	}{
		{"jsts_5k_nested_2500_dup", `describe("a", () => {` + "\n", depth, `it("t", () => {});` + "\n", dups, "});\n", depth, DiscoverJSTestsSource},
		{"dart_5k_nested_2500_dup", `group("a", () {` + "\n", depth, `test("t", () {});` + "\n", dups, "});\n", depth, DiscoverDartTestsSource},
		{"r_lang_5k_nested_2500_dup", `describe("a", {` + "\n", depth, `it("t", {})` + "\n", dups, "})\n", depth, DiscoverRTestsSource},
		{"elixir_5k_nested_2500_dup", "describe \"a\" do\n", depth, "test \"t\" do :ok end\n", dups, "end\n", depth, DiscoverElixirTestsSource},
		{"powershell_5k_nested_2500_dup", "Describe 'a' {\n", depth, "It 't' { $true }\n", dups, "}\n", depth, DiscoverPowerShellTestsSource},
		{"lua_5k_nested_2500_dup", "describe('a', function()\n", depth, "it('t', function() end)\n", dups, "end)\n", depth, DiscoverLuaTestsSource},
		{"perl_subtest_5k_nested_2500_dup", "subtest 'a' => sub {\n", depth, "subtest 't' => sub { ok(1); };\n", dups, "};\n", depth, DiscoverPerlTestsSource},
		{"ruby_rspec_do_5k_nested_2500_dup", "describe 'a' do\n", depth, "it 't' do end\n", dups, "end\n", depth, DiscoverRubyTestsSource},
		{"ruby_rspec_interleaved_do_brace_5k_nested_2500_dup", "describe 'a' do\ncontext 'b' {\n", depth / 2, "it 't' do end\n", dups, "}\nend\n", depth / 2, DiscoverRubyTestsSource},
		{"ruby_minitest_5k_nested_classes_5k_methods", "class A\n", depth, "def test_t; end\n", 5000, "end\n", depth, DiscoverRubyTestsSource},
		{"ruby_rails_test_5k_nested_classes_2500_dup", "class A\n", depth, "test 't' do end\n", dups, "end\n", depth, DiscoverRubyTestsSource},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Repeat(tc.open, tc.openN) +
				strings.Repeat(tc.body, tc.bodyN) +
				strings.Repeat(tc.close, tc.closeN)
			assertBudgetExceeded(t, tc.discover(src))
		})
	}

	t.Run("ruby_describe_joined_len_exact_parity", func(t *testing.T) {
		var endDesc *rbDescribeNode
		var braceDesc *rbDescribeNode
		if got := rbDescribeJoinedLen(nil, nil, 3); got != 0 {
			t.Fatalf("empty joined len = %d, want 0", got)
		}
		endDesc = rbPushDescribe(endDesc, "Outer", 1)
		if got, want := rbDescribeJoinedLen(endDesc, nil, 3), len(rbJoinDescribeScope(endDesc, nil)); got != want {
			t.Fatalf("end-only len = %d, want %d", got, want)
		}
		braceDesc = rbPushDescribe(braceDesc, "Mid", 2)
		if got, want := rbDescribeJoinedLen(nil, braceDesc, 3), len(rbJoinDescribeScope(nil, braceDesc)); got != want {
			t.Fatalf("brace-only len = %d, want %d", got, want)
		}
		endDesc = rbPushDescribe(endDesc, "Inner", 3)
		braceDesc = rbPushDescribe(braceDesc, "Leaf", 4)
		if got, want := rbDescribeJoinedLen(endDesc, braceDesc, 3), len(rbJoinDescribeScope(endDesc, braceDesc)); got != want {
			t.Fatalf("interleaved len = %d, want %d", got, want)
		}
	})
}

func TestR2AdversarialGroupB_OutputBudgetLargeSuiteTitle(t *testing.T) {
	bigSuite := strings.Repeat("s", 1024*1024) // 1 MiB
	const dups = 50

	t.Run("jsts_1mib_suite_50_dup", func(t *testing.T) {
		src := "describe(\"" + bigSuite + "\", () => {\n" +
			strings.Repeat("it(\"dup\", () => {});\n", dups) +
			"});\n"
		assertBudgetExceeded(t, DiscoverJSTestsSource(src))
	})

	t.Run("ruby_rspec_1mib_suite_50_dup", func(t *testing.T) {
		src := "describe '" + bigSuite + "' do\n" +
			strings.Repeat("it 'dup' do end\n", dups) +
			"end\n"
		assertBudgetExceeded(t, DiscoverRubyTestsSource(src))
	})

	t.Run("ruby_shared_minitest_and_rspec_budget", func(t *testing.T) {
		bigClass := "C" + strings.Repeat("a", 1024*1024)
		var over strings.Builder
		over.WriteString("class " + bigClass + "\n")
		for i := 0; i < 25; i++ {
			fmt.Fprintf(&over, "  def test_m%d; end\n", i)
		}
		over.WriteString("end\n")
		over.WriteString("describe '" + bigSuite + "' do\n")
		over.WriteString(strings.Repeat("  it 'dup' do end\n", 20))
		over.WriteString("end\n")
		assertBudgetExceeded(t, DiscoverRubyTestsSource(over.String()))

		var under strings.Builder
		under.WriteString("class " + bigClass + "\n")
		for i := 0; i < 5; i++ {
			fmt.Fprintf(&under, "  def test_m%d; end\n", i)
		}
		under.WriteString("end\n")
		under.WriteString("describe '" + bigSuite + "' do\n")
		under.WriteString(strings.Repeat("  it 'dup' do end\n", 5))
		under.WriteString("end\n")
		res := DiscoverRubyTestsSource(under.String())
		if res.ParseError != "" {
			t.Fatalf("expected under-budget Ruby file to succeed, got ParseError=%q", res.ParseError)
		}
		if len(res.LiteralTests) != 10 {
			t.Fatalf("expected 10 tests under budget, got %d", len(res.LiteralTests))
		}
	})

	t.Run("perl_test_class_1mib_package_50_subs", func(t *testing.T) {
		bigPkg := "P" + strings.Repeat("a", 1024*1024)
		var sb strings.Builder
		sb.WriteString("package " + bigPkg + ";\n")
		for i := 0; i < dups; i++ {
			fmt.Fprintf(&sb, "sub test_%d : Test { ok(1); }\n", i)
		}
		assertBudgetExceeded(t, DiscoverPerlTestsSource(sb.String()))
	})

	t.Run("cobol_1mib_suite_50_dup", func(t *testing.T) {
		src := "TESTSUITE '" + bigSuite + "'\n" +
			strings.Repeat("TESTCASE 'dup'\n", dups)
		assertBudgetExceeded(t, DiscoverCOBOLTestsSource(src))
	})

	t.Run("helm_1mib_suite_50_dup", func(t *testing.T) {
		src := "suite: " + bigSuite + "\ntests:\n" +
			strings.Repeat("  - it: dup\n", dups)
		assertBudgetExceeded(t, DiscoverHelmTestsSource(src))
	})

	t.Run("helm_yaml_alias_bombs_bounded", func(t *testing.T) {
		budget := testutil.LinearBudget(2 * time.Second)

		// (a) Cubic 3-level duplicate-key alias bomb: &m with 2000 `it:` keys aliased 2000 times
		// in tests[] must fail closed with ExceededOutputBudgetResult() immediately.
		var sbA strings.Builder
		sbA.WriteString("anchors:\n  m: &m\n")
		for i := 0; i < 2000; i++ {
			sbA.WriteString("    it: dup\n")
		}
		sbA.WriteString("tests:\n")
		for i := 0; i < 2000; i++ {
			sbA.WriteString("  - *m\n")
		}
		startA := time.Now()
		assertBudgetExceeded(t, DiscoverHelmTestsSource(sbA.String()))
		if elapsed := time.Since(startA); elapsed > budget {
			t.Errorf("helm cubic alias bomb took %v, want <= %v", elapsed, budget)
		}

		// (b) Quadratic unique-key non-`it` &m x - *m alias CPU bomb: memoized itemTitlesCache
		// ensures &m's keys are scanned only once.
		var sbB strings.Builder
		sbB.WriteString("anchors:\n  m: &m\n")
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&sbB, "    k%d: v%d\n", i, i)
		}
		sbB.WriteString("tests:\n")
		for i := 0; i < 2000; i++ {
			sbB.WriteString("  - *m\n")
		}
		sbB.WriteString("  - it: after memoized aliases\n")
		startB := time.Now()
		resB := DiscoverHelmTestsSource(sbB.String())
		if elapsed := time.Since(startB); elapsed > budget {
			t.Errorf("helm non-it alias memoization bomb took %v, want <= %v", elapsed, budget)
		}
		if resB.ParseError != "" || len(resB.LiteralTests) != 1 || resB.LiteralTests[0] != "after memoized aliases" {
			t.Errorf("helm non-it alias memoization got %+v, want [after memoized aliases]", resB)
		}

		// (c) 64 KiB whitespace-only &p x - it: *p alias bomb: memoized scalarCache ensures
		// the 64 KiB whitespace scalar is trimmed at most once.
		var sbC strings.Builder
		sbC.WriteString("anchors:\n  p: &p \"")
		sbC.WriteString(strings.Repeat(" ", 64*1024))
		sbC.WriteString("\"\ntests:\n")
		for i := 0; i < 2000; i++ {
			sbC.WriteString("  - it: *p\n")
		}
		sbC.WriteString("  - it: after whitespace alias\n")
		startC := time.Now()
		resC := DiscoverHelmTestsSource(sbC.String())
		if elapsed := time.Since(startC); elapsed > budget {
			t.Errorf("helm whitespace alias memoization bomb took %v, want <= %v", elapsed, budget)
		}
		if resC.ParseError != "" || len(resC.LiteralTests) != 1 || resC.LiteralTests[0] != "after whitespace alias" {
			t.Errorf("helm whitespace alias memoization got %+v, want [after whitespace alias]", resC)
		}
	})
}
