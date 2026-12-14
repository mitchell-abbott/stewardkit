package testparsers

import (
	"fmt"
	"strings"
	"testing"
)

func TestR2AdversarialGroupB_NestedInterpolationsNoStackOverflow(t *testing.T) {
	const depth = 50000

	t.Run("elixir_quoted_interp_50k", func(t *testing.T) {
		src := strings.Repeat(`"#{`, depth) + "\n" + `test "after deep interp" do :ok end`
		res := DiscoverElixirTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}
		// Unclosed outer string consumes to EOF without stack overflow.
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests inside unclosed string, got %d", len(res.LiteralTests))
		}

		// Also verify balanced nested interpolation preserves following test discovery.
		const balancedDepth = 10000
		balSrc := strings.Repeat(`"#{`, balancedDepth) + `1` + strings.Repeat(`}"`, balancedDepth) + "\n" +
			`test "after balanced interp" do :ok end` + "\n"
		balRes := DiscoverElixirTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after balanced interp" {
			t.Fatalf("expected [after balanced interp], got %v", balRes.LiteralTests)
		}
	})

	t.Run("elixir_sigil_interp_50k", func(t *testing.T) {
		src := strings.Repeat(`~s(#{`, depth)
		res := DiscoverElixirTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}
		const balancedDepth = 10000
		balSrc := strings.Repeat(`~s(#{`, balancedDepth) + `1` + strings.Repeat(`})`, balancedDepth) + "\n" +
			`test "after balanced sigil" do :ok end` + "\n"
		balRes := DiscoverElixirTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after balanced sigil" {
			t.Fatalf("expected [after balanced sigil], got %v", balRes.LiteralTests)
		}
	})

	t.Run("bats_dollar_group_50k", func(t *testing.T) {
		src := strings.Repeat(`$(`, depth)
		res := DiscoverBatsTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "x=" + strings.Repeat(`$(`, balancedDepth) + "echo ok" + strings.Repeat(`)`, balancedDepth) + "\n" +
			`@test "after deep dollar" { true; }` + "\n"
		balRes := DiscoverBatsTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after deep dollar" {
			t.Fatalf("expected [after deep dollar], got %v", balRes.LiteralTests)
		}
	})

	t.Run("bats_dquote_dollar_50k", func(t *testing.T) {
		src := strings.Repeat(`"$(`, depth)
		res := DiscoverBatsTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "x=" + strings.Repeat(`"$(`, balancedDepth) + "echo ok" + strings.Repeat(`)"`, balancedDepth) + "\n" +
			`@test "after deep dquote dollar" { true; }` + "\n"
		balRes := DiscoverBatsTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after deep dquote dollar" {
			t.Fatalf("expected [after deep dquote dollar], got %v", balRes.LiteralTests)
		}
	})

	t.Run("powershell_dquote_subexpr_50k", func(t *testing.T) {
		src := strings.Repeat(`"$(`, depth)
		res := DiscoverPowerShellTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "$x = " + strings.Repeat(`"$(`, balancedDepth) + "1" + strings.Repeat(`)"`, balancedDepth) + "\n" +
			`It 'after deep subexpr' { $true | Should -BeTrue }` + "\n"
		balRes := DiscoverPowerShellTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after deep subexpr" {
			t.Fatalf("expected [after deep subexpr], got %v", balRes.LiteralTests)
		}
	})

	t.Run("vbnet_interp_50k", func(t *testing.T) {
		src := strings.Repeat(`$"{`, depth)
		res := DiscoverVBNetTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "Module M\nDim s = " + strings.Repeat(`$"{`, balancedDepth) + "1" + strings.Repeat(`}"`, balancedDepth) + "\n" +
			"<Fact>\nPublic Sub AfterDeepInterp()\nEnd Sub\nEnd Module\n"
		balRes := DiscoverVBNetTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "M.AfterDeepInterp" {
			t.Fatalf("expected [M.AfterDeepInterp], got %v", balRes.LiteralTests)
		}
	})

	t.Run("terraform_hcl_template_50k", func(t *testing.T) {
		src := strings.Repeat(`"${`, depth)
		res := DiscoverTerraformTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "variables {\n  x = " + strings.Repeat(`"${`, balancedDepth) + "1" + strings.Repeat(`}"`, balancedDepth) + "\n}\n" +
			`run "after_deep_template" {` + "\n}\n"
		balRes := DiscoverTerraformTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "after_deep_template" {
			t.Fatalf("expected [after_deep_template], got %v", balRes.LiteralTests)
		}
	})

	t.Run("rego_template_50k", func(t *testing.T) {
		src := strings.Repeat(`$"{`, depth)
		res := DiscoverRegoTestsSource(src)
		if res.ParseError != "" {
			t.Fatalf("unexpected parse error: %s", res.ParseError)
		}

		const balancedDepth = 10000
		balSrc := "package p\nx := " + strings.Repeat(`$"{`, balancedDepth) + "1" + strings.Repeat(`}"`, balancedDepth) + "\n" +
			"test_after_deep_template if { true }\n"
		balRes := DiscoverRegoTestsSource(balSrc)
		if len(balRes.LiteralTests) != 1 || balRes.LiteralTests[0] != "test_after_deep_template" {
			t.Fatalf("expected [test_after_deep_template], got %v", balRes.LiteralTests)
		}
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
		var sb strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&sb, "subtest 's%d' => sub {\n", i)
		}
		for i := 0; i < 10000; i++ {
			fmt.Fprintf(&sb, "subtest 't%d' => sub { ok(1); };\n", i)
		}
		for i := 0; i < 2000; i++ {
			sb.WriteString("};\n")
		}
		res := DiscoverPerlTestsSource(sb.String())
		if len(res.LiteralTests) != 12000 {
			t.Fatalf("expected 12000 tests, got %d", len(res.LiteralTests))
		}
	})
}

func TestR2AdversarialGroupB_LuaElixirPowerShellLinearTime(t *testing.T) {
	t.Run("lua_2k_nested_suites_plus_10k_tests", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&sb, "describe('s%d', function()\n", i)
		}
		for i := 0; i < 10000; i++ {
			fmt.Fprintf(&sb, "it('t%d', function() end)\n", i)
		}
		for i := 0; i < 2000; i++ {
			sb.WriteString("end)\n")
		}
		res := DiscoverLuaTestsSource(sb.String())
		if len(res.LiteralTests) != 10000 {
			t.Fatalf("expected 10000 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("lua_50k_unclosed_it_paren", func(t *testing.T) {
		src := strings.Repeat("it(\n", 50000)
		res := DiscoverLuaTestsSource(src)
		if len(res.LiteralTests) != 0 {
			t.Fatalf("expected 0 tests, got %d", len(res.LiteralTests))
		}
	})

	t.Run("elixir_2k_nested_describes_plus_10k_tests", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&sb, "describe \"s%d\" do\n", i)
		}
		for i := 0; i < 10000; i++ {
			fmt.Fprintf(&sb, "test \"t%d\" do :ok end\n", i)
		}
		for i := 0; i < 2000; i++ {
			sb.WriteString("end\n")
		}
		res := DiscoverElixirTestsSource(sb.String())
		if len(res.LiteralTests) != 10000 {
			t.Fatalf("expected 10000 tests, got %d", len(res.LiteralTests))
		}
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
		var sb strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&sb, "Describe 's%d' {\n", i)
		}
		for i := 0; i < 10000; i++ {
			fmt.Fprintf(&sb, "It 't%d' { $true }\n", i)
		}
		for i := 0; i < 2000; i++ {
			sb.WriteString("}\n")
		}
		res := DiscoverPowerShellTestsSource(sb.String())
		if len(res.LiteralTests) != 10000 {
			t.Fatalf("expected 10000 tests, got %d", len(res.LiteralTests))
		}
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

	t.Run("jsts_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat(`describe("a", () => {`+"\n", depth) +
			strings.Repeat(`it("t", () => {});`+"\n", dups) +
			strings.Repeat("});\n", depth)
		assertBudgetExceeded(t, DiscoverJSTestsSource(src))
	})

	t.Run("dart_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat(`group("a", () {`+"\n", depth) +
			strings.Repeat(`test("t", () {});`+"\n", dups) +
			strings.Repeat("});\n", depth)
		assertBudgetExceeded(t, DiscoverDartTestsSource(src))
	})

	t.Run("r_lang_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat(`describe("a", {`+"\n", depth) +
			strings.Repeat(`it("t", {})`+"\n", dups) +
			strings.Repeat("})\n", depth)
		assertBudgetExceeded(t, DiscoverRTestsSource(src))
	})

	t.Run("elixir_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("describe \"a\" do\n", depth) +
			strings.Repeat("test \"t\" do :ok end\n", dups) +
			strings.Repeat("end\n", depth)
		assertBudgetExceeded(t, DiscoverElixirTestsSource(src))
	})

	t.Run("powershell_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("Describe 'a' {\n", depth) +
			strings.Repeat("It 't' { $true }\n", dups) +
			strings.Repeat("}\n", depth)
		assertBudgetExceeded(t, DiscoverPowerShellTestsSource(src))
	})

	t.Run("lua_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("describe('a', function()\n", depth) +
			strings.Repeat("it('t', function() end)\n", dups) +
			strings.Repeat("end)\n", depth)
		assertBudgetExceeded(t, DiscoverLuaTestsSource(src))
	})

	t.Run("perl_subtest_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("subtest 'a' => sub {\n", depth) +
			strings.Repeat("subtest 't' => sub { ok(1); };\n", dups) +
			strings.Repeat("};\n", depth)
		assertBudgetExceeded(t, DiscoverPerlTestsSource(src))
	})

	t.Run("ruby_rspec_do_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("describe 'a' do\n", depth) +
			strings.Repeat("it 't' do end\n", dups) +
			strings.Repeat("end\n", depth)
		assertBudgetExceeded(t, DiscoverRubyTestsSource(src))
	})

	t.Run("ruby_rspec_interleaved_do_brace_5k_nested_2500_dup", func(t *testing.T) {
		src := strings.Repeat("describe 'a' do\ncontext 'b' {\n", depth/2) +
			strings.Repeat("it 't' do end\n", dups) +
			strings.Repeat("}\nend\n", depth/2)
		assertBudgetExceeded(t, DiscoverRubyTestsSource(src))
	})

	t.Run("ruby_minitest_5k_nested_classes_5k_methods", func(t *testing.T) {
		src := strings.Repeat("class A\n", depth) +
			strings.Repeat("def test_t; end\n", 5000) +
			strings.Repeat("end\n", depth)
		assertBudgetExceeded(t, DiscoverRubyTestsSource(src))
	})

	t.Run("ruby_rails_test_5k_nested_classes_2500_dup", func(t *testing.T) {
		src := strings.Repeat("class A\n", depth) +
			strings.Repeat("test 't' do end\n", dups) +
			strings.Repeat("end\n", depth)
		assertBudgetExceeded(t, DiscoverRubyTestsSource(src))
	})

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
}
