package testparsers

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

func nsaWriteFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func nsaAssertDiscovered(t *testing.T, got DiscoveredFileTests, wantLiterals []string, wantDynamic int) {
	t.Helper()
	if wantLiterals == nil {
		wantLiterals = []string{}
	}
	if !reflect.DeepEqual(got.LiteralTests, wantLiterals) {
		t.Errorf("LiteralTests mismatch:\n got: %#v\nwant: %#v", got.LiteralTests, wantLiterals)
	}
	if got.DynamicCount != wantDynamic {
		t.Errorf("DynamicCount = %d, want %d", got.DynamicCount, wantDynamic)
	}
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestNSACppDiscoveryAndMatcher(t *testing.T) {
	// File matcher positive and negative checks
	for _, name := range []string{
		"test_math.c",
		"test_engine.cpp",
		"engine_test.cc",
		"engine_test.cxx",
		"foo_tests.cpp",
		"foo_tests.cc",
		"foo_tests.c",
		"foo_tests.cxx",
		"OrderTest.cpp",
		"OrderTests.cc",
	} {
		if !IsCppTestFile(filepath.Join("tests", name), "tests/"+name) {
			t.Errorf("IsCppTestFile(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"engine.cpp", "test_helper.h", "testing.cc", "foo_testing.cpp"} {
		if IsCppTestFile(filepath.Join("src", name), "src/"+name) {
			t.Errorf("IsCppTestFile(%q) = true, want false", name)
		}
	}

	tmp := t.TempDir()
	cppFile := nsaWriteFile(t, tmp, "engine_test.cpp",
		"#include <gtest/gtest.h>\n"+
			"// TEST(Commented, LineIgnored) {}\n"+
			"/* TEST_CASE(\"block comment ignored\") {} */\n"+
			"#define TEST(suite, name) void suite##_##name()\n"+
			"#define WRAP_TEST(s, n) \\\n"+
			"    TEST(s, n) { \\\n"+
			"        TEST_CASE(\"macro body ignored\"); \\\n"+
			"    }\n"+
			"#if 0\n"+
			"#error don't compile this block\n"+
			"#warning can't optimize \\\n"+
			"    when flag isn't set\n"+
			"#endif\n\n"+
			"const char* raw1 = R\"(TEST(Raw, Ignored) {})\";\n"+
			"const char* raw2 = u8R\"delim(TEST_CASE(\"raw delim ignored\"))delim\";\n"+
			"constexpr int million = 1'000'000;\n"+
			"constexpr int thousand = 1'000;\n\n"+
			"static_assert(sizeof(int) >= 2, \"TEST_CASE(\\\"ignored\\\")\");\n\n"+
			"TEST(MathSuite, AddsIntegers) {\n"+
			"    EXPECT_EQ(1 + 1, 2);\n"+
			"}\n"+
			"TEST_F(DbFixture, QueriesRows) {}\n"+
			"TEST_P(ParamFixture, HandlesInputs) {}\n"+
			"TYPED_TEST(TypedSuite, RunsForAllTypes) {}\n"+
			"TYPED_TEST_P(TypedParamSuite, RunsParamTypes) {}\n\n"+
			"TEST_CASE(\"parses \" \"concatenated name\", \"[parser]\") {}\n"+
			"SCENARIO(\"user checks out cart\", \"[e2e]\") {}\n"+
			"TEMPLATE_TEST_CASE(\"handles template types\", \"[tpl]\", int, double) {}\n"+
			"TEST_CASE_METHOD(ServerFixture, \"serves healthcheck\", \"[http]\") {}\n"+
			"TEST_CASE(dynamic_name_var) {}\n",
	)
	got, err := DiscoverCppTests(cppFile)
	if err != nil {
		t.Fatalf("DiscoverCppTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"MathSuite.AddsIntegers",
		"DbFixture.QueriesRows",
		"ParamFixture.HandlesInputs",
		"TypedSuite.RunsForAllTypes",
		"TypedParamSuite.RunsParamTypes",
		"parses concatenated name",
		"user checks out cart",
		"handles template types",
		"serves healthcheck",
	}, 1)
}

func TestNSAZigDiscoveryAndMatcher(t *testing.T) {
	tmp := t.TempDir()

	// Co-located Zig test in src/ with escaped quotes, non-test Zig file, and tests/ subdir
	utilZig := nsaWriteFile(t, tmp, "src/util.zig", "pub fn add(a: i32, b: i32) i32 { return a + b; }\n")
	if IsZigTestFile(utilZig, "src/util.zig") {
		t.Errorf("IsZigTestFile(src/util.zig) = true, want false")
	}
	lexerZig := nsaWriteFile(t, tmp, "src/lexer.zig", "test \"parses \\\"quoted\\\" string\" {}\n")
	if !IsZigTestFile(lexerZig, "src/lexer.zig") {
		t.Errorf("IsZigTestFile(src/lexer.zig) = false, want true")
	}
	dirZig := nsaWriteFile(t, tmp, "tests/helpers.zig", "pub const x = 1;\n")
	if !IsZigTestFile(dirZig, "tests/helpers.zig") {
		t.Errorf("IsZigTestFile(tests/helpers.zig) = false, want true")
	}
	nameZig := nsaWriteFile(t, tmp, "src/test_core.zig", "pub const x = 1;\n")
	if !IsZigTestFile(nameZig, "src/test_core.zig") {
		t.Errorf("IsZigTestFile(src/test_core.zig) = false, want true")
	}
	if IsZigTestFile(filepath.Join(tmp, "src/not_zig.rs"), "src/not_zig.rs") {
		t.Errorf("IsZigTestFile(.rs) = true, want false")
	}

	zigFile := nsaWriteFile(t, tmp, "math_test.zig",
		"const std = @import(\"std\");\n"+
			"// test \"commented out\" {}\n"+
			"const multiline = \n"+
			"    \\\\test \"inside multiline string\" {\n"+
			"    \\\\}\n"+
			";\n"+
			"const quoted = \"test \\\"inside quoted\\\" {}\";\n"+
			"const test_val = 1;\n"+
			"const S = struct {\n"+
			"    test: i32,\n"+
			"    test \"nested container test\" {}\n"+
			"};\n"+
			"fn helper() void {\n"+
			"    const x = S{ .test = 42 };\n"+
			"    _ = x.test;\n"+
			"}\n\n"+
			"test \"adds two numbers\" {\n"+
			"    try std.testing.expectEqual(2, 1 + 1);\n"+
			"}\n\n"+
			"test S {\n"+
			"    _ = S;\n"+
			"}\n\n"+
			"test @\"escaped ident\" {\n"+
			"}\n\n"+
			"test {\n"+
			"    std.testing.refAllDecls(@This());\n"+
			"}\n",
	)
	got, err := DiscoverZigTests(zigFile)
	if err != nil {
		t.Fatalf("DiscoverZigTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"nested container test",
		"adds two numbers",
		"S",
		"escaped ident",
	}, 1)

	// Verify escaped quotes discovery in lexer.zig
	gotLexer, err := DiscoverZigTests(lexerZig)
	if err != nil {
		t.Fatalf("DiscoverZigTests(lexer.zig): %v", err)
	}
	nsaAssertDiscovered(t, gotLexer, []string{`parses "quoted" string`}, 0)
}

func TestNSADartDiscoveryAndMatcher(t *testing.T) {
	if !IsDartTestFile("test/widget_test.dart", "test/widget_test.dart") {
		t.Errorf("IsDartTestFile(widget_test.dart) = false, want true")
	}
	if IsDartTestFile("lib/widget.dart", "lib/widget.dart") {
		t.Errorf("IsDartTestFile(widget.dart) = true, want false")
	}

	tmp := t.TempDir()
	dartFile := nsaWriteFile(t, tmp, "widget_test.dart",
		"import 'package:flutter_test/flutter_test.dart';\n\n"+
			"// test('line comment ignored', () {});\n"+
			"/* testWidgets('block comment ignored', (tester) async {}); */\n"+
			"/* outer /* inner */ test('nested block comment ignored', () {}); */\n"+
			"void test(String helper) {}\n"+
			"Future<void> testWidgets(String helper) async {}\n\n"+
			"void main() {\n"+
			"  final raw1 = r'test(\"raw single ignored\", () {})';\n"+
			"  final raw2 = r'''\n"+
			"    test('raw triple ignored', () {});\n"+
			"  ''';\n"+
			"  final interp = \"brace ${x ?? \"test('nested ignored', () {})\"}\";\n"+
			"  final escapedDollar = 'costs \\$5';\n"+
			"  obj.test('member call ignored', () {});\n\n"+
			"  test('handles escaped \\$5 literal', () {});\n"+
			"  test(r'handles raw $literal', () {});\n\n"+
			"  group('Counter', () {\n"+
			"    test('increments value', () {});\n"+
			"    test('shared case', () {});\n"+
			"  });\n\n"+
			"  group('Panel', () async {\n"+
			"    testWidgets('renders balance', (tester) async {});\n"+
			"    test('shared case', () {});\n"+
			"    group('Nested', () {\n"+
			"      test('shared case', () {});\n"+
			"    });\n"+
			"  });\n\n"+
			"  for (final name in cases) {\n"+
			"    test(name, () {});\n"+
			"    test(\"runs $name\", () {});\n"+
			"    testWidgets(\"renders ${name.toUpperCase()}\", (t) async {});\n"+
			"  }\n"+
			"}\n",
	)
	got, err := DiscoverDartTests(dartFile)
	if err != nil {
		t.Fatalf("DiscoverDartTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"handles escaped $5 literal",
		"handles raw $literal",
		"increments value",
		"Counter > shared case",
		"renders balance",
		"Panel > shared case",
		"Panel > Nested > shared case",
	}, 3)
}

func TestNSAGleamDiscoveryAndMatcher(t *testing.T) {
	if !IsGleamTestFile("test/ledger_test.gleam", "test/ledger_test.gleam") {
		t.Errorf("IsGleamTestFile(ledger_test.gleam) = false, want true")
	}
	if IsGleamTestFile("src/ledger.gleam", "src/ledger.gleam") {
		t.Errorf("IsGleamTestFile(ledger.gleam) = true, want false")
	}

	tmp := t.TempDir()
	gleamFile := nsaWriteFile(t, tmp, "ledger_test.gleam",
		"import gleeunit/should\n\n"+
			"// pub fn commented_out_test() {}\n"+
			"const fake = \"pub fn inside_string_test() {}\"\n"+
			"// Gleam has no block comments, so /* does not swallow the next test\n"+
			"pub fn adds_numbers_test() {\n"+
			"  let _ = \"/*\"\n"+
			"  should.equal(1 + 1, 2)\n"+
			"}\n\n"+
			"pub fn handles_multiline_parens_test(\n"+
			"  // no parameters\n"+
			") {\n"+
			"  should.be_true(True)\n"+
			"}\n\n"+
			"fn private_helper_test() {\n"+
			"  should.be_true(True)\n"+
			"}\n\n"+
			"pub fn public_non_test_helper() {\n"+
			"  1\n"+
			"}\n\n"+
			"pub fn parameterized_helper_test(x: Int) {\n"+
			"  x\n"+
			"}\n",
	)
	got, err := DiscoverGleamTests(gleamFile)
	if err != nil {
		t.Fatalf("DiscoverGleamTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"adds_numbers_test",
		"handles_multiline_parens_test",
	}, 0)
}

func TestNSAScalaDiscoveryAndMatcher(t *testing.T) {
	for _, name := range []string{"OrderSpec.scala", "OrderTest.scala", "OrderTests.scala", "OrderSuite.scala"} {
		if !IsScalaTestFile(filepath.Join("src/test/scala", name), "src/test/scala/"+name) {
			t.Errorf("IsScalaTestFile(%q) = false, want true", name)
		}
	}
	if IsScalaTestFile("src/main/scala/Order.scala", "src/main/scala/Order.scala") {
		t.Errorf("IsScalaTestFile(Order.scala) = true, want false")
	}

	tmp := t.TempDir()
	scalaFile := nsaWriteFile(t, tmp, "OrderSpec.scala",
		"package demo\n\n"+
			"/* outer /* nested test(\"nested comment ignored\") {} */ end */\n"+
			"// test(\"line comment ignored\") {}\n"+
			"case class Row(id: Int)\n\n"+
			"class OrderSpec {\n"+
			"  val raw = \"\"\"test(\"raw ignored\") {}\"\"\"\n"+
			"  val trailing = \"\"\"\"quoted\"\"\"\"\n"+
			"  val interp = s\"brace ${x.getOrElse(\"}\")}\"\n"+
			"  val query = sql\"select ${Map(\"k\" -> \"v\")}\"\n"+
			"  val payload = json\"\"\"{\"a\": \"${v}\"}\"\"\"\n"+
			"  val `}` = 1\n"+
			"  val sym = 'mySymbol\n"+
			"  val ch = '}'\n"+
			"  val mapped = List(Map(\"k\" -> 1)).map(it => it(\"k\"))\n"+
			"  val indexed = items.map(it => it(0))\n"+
			"  def test(name: String): Unit = ()\n"+
			"  obj.test(\"member call ignored\")\n\n"+
			"  test(\"runs query\") {}\n"+
			"  test(\"calculates total\") {}\n"+
			"  test(\"focused case\".only) {}\n"+
			"  property(\"addition commutes\") {}\n"+
			"  test(s\"dynamic $item\") {}\n\n"+
			"  describe(\"Cart\") {\n"+
			"    it(\"adds item\") {}\n"+
			"    it(\"shared case\") {}\n"+
			"    ignore(\"pending cleanup\") {}\n"+
			"  }\n\n"+
			"  suite(\"Checkout\")(\n"+
			"    test(\"shared case\") {},\n"+
			"    test(\"charges card\") {}\n"+
			"  )\n\n"+
			"  \"A Stack\" should \"pop values\" in {}\n"+
			"  it must \"reject empty pop\" in {}\n"+
			"  they can \"grow dynamically\" in {}\n\n"+
			"  @org.junit.jupiter.api.Test\n"+
			"  final def verifiesJUnit(): Unit = ()\n\n"+
			"  @Test\n"+
			"  def `adds two numbers`(): Unit = ()\n"+
			"}\n",
	)
	got, err := DiscoverScalaTests(scalaFile)
	if err != nil {
		t.Fatalf("DiscoverScalaTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"runs query",
		"calculates total",
		"focused case",
		"addition commutes",
		"adds item",
		"Cart > shared case",
		"pending cleanup",
		"Checkout > shared case",
		"charges card",
		"pop values",
		"reject empty pop",
		"grow dynamically",
		"OrderSpec.verifiesJUnit",
		"OrderSpec.adds two numbers",
	}, 1)

	// Scala 3 indentation syntax + ScalaCheck `property("...") = forAll` vs `::`, `==`, `=>`
	scala3 := DiscoverScalaTestsSource(
		"class S3Suite:\n" +
			"  test(\"scala3 indent\"):\n" +
			"    assert(true)\n" +
			"  val listCons = test(\"not a test\") :: Nil\n" +
			"  property(\"commutes\") = forAll { (a: Int) => a == a }\n" +
			"  val cmp = property(\"not prop\") == true\n" +
			"  val fn = property(\"not prop2\") => 1\n",
	)
	nsaAssertDiscovered(t, scala3, []string{"scala3 indent", "commutes"}, 0)
}

func TestNSAElixirDiscoveryAndMatcher(t *testing.T) {
	if !IsElixirTestFile("test/billing_test.exs", "test/billing_test.exs") {
		t.Errorf("IsElixirTestFile(billing_test.exs) = false, want true")
	}
	if IsElixirTestFile("lib/billing.ex", "lib/billing.ex") {
		t.Errorf("IsElixirTestFile(billing.ex) = true, want false")
	}

	tmp := t.TempDir()
	exsFile := nsaWriteFile(t, tmp, "billing_test.exs",
		"defmodule BillingTest do\n"+
			"  use ExUnit.Case\n\n"+
			"  # test \"commented out\" do end\n"+
			"  @heredoc \"\"\"\n"+
			"  test \"inside heredoc ignored\" do end\n"+
			"  \"\"\"\n"+
			"  @doc ~S\"\"\"\n"+
			"  Inline \"\"\" triple quotes do not close heredoc\n"+
			"  test \"still inside doc heredoc ignored\" do end\n"+
			"  \"\"\"\n"+
			"  @sigil1 ~s(test \"inside sigil (nested) ignored\" do end)\n"+
			"  @sigil2 ~S[test \"inside raw sigil ignored\" do end]\n"+
			"  @url_re ~R/https?:\\/\\/\"quoted/\n"+
			"  @codepoint ?\"\n"+
			"  @opts [test: \"keyword key ignored\"]\n\n"+
			"  def test(x), do: x\n"+
			"  defp helper(x), do: x\n\n"+
			"  test \"top level smoke\" do\n"+
			"    msg = \"brace #{Map.get(m, \"}\")}\"\n"+
			"    status = \"ready=#{ready?}\"\n"+
			"    f = fn x -> x + 1 end\n"+
			"    Module.test(\"module call ignored\")\n"+
			"    test = 1\n"+
			"    if test and ok do\n"+
			"      assert test(\"helper\") == :ok\n"+
			"      assert test(1) == 1\n"+
			"    end\n"+
			"    assert msg != nil and status != nil and f.(test) == 2\n"+
			"  end\n\n"+
			"  test(\"parenthesized test\", %{user: _u}) do\n"+
			"    assert true\n"+
			"  end\n\n"+
			"  describe \"invoicing\" do\n"+
			"    test \"creates invoice\", _ctx do\n"+
			"      _ = window.end\n"+
			"      _ = mod.do()\n"+
			"      _ = cfg.fn\n"+
			"      assert true\n"+
			"    end\n\n"+
			"    test \"shared name\" do\n"+
			"      assert true\n"+
			"    end\n"+
			"  end\n\n"+
			"  describe \"refunds\" do\n"+
			"    test \"shared name\" do\n"+
			"      assert true\n"+
			"    end\n\n"+
			"    test \"pending test\"\n"+
			"  end\n\n"+
			"  for item <- items do\n"+
			"    test \"handles #{item}\" do\n"+
			"      assert item != nil\n"+
			"    end\n"+
			"    test \"prefix \" <> item do\n"+
			"      assert item != nil\n"+
			"    end\n"+
			"    test item do\n"+
			"      assert item != nil\n"+
			"    end\n"+
			"  end\n"+
			"end\n",
	)
	got, err := DiscoverElixirTests(exsFile)
	if err != nil {
		t.Fatalf("DiscoverElixirTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"top level smoke",
		"parenthesized test",
		"creates invoice",
		"invoicing > shared name",
		"refunds > shared name",
		"pending test",
	}, 3)
}

func TestNSARubyDiscoveryMatcherAndLinearPerformance(t *testing.T) {
	for _, name := range []string{"order_spec.rb", "billing_test.rb", "test_cart.rb"} {
		if !IsRubyTestFile(filepath.Join("spec", name), "spec/"+name) {
			t.Errorf("IsRubyTestFile(%q) = false, want true", name)
		}
	}
	if IsRubyTestFile("lib/order.rb", "lib/order.rb") {
		t.Errorf("IsRubyTestFile(order.rb) = true, want false")
	}

	tmp := t.TempDir()
	rspecFile := nsaWriteFile(t, tmp, "order_spec.rb",
		"=begin\n"+
			"it \"inside block comment ignored\" do\n"+
			"end\n"+
			"=end\n"+
			"# it \"line comment ignored\" do end\n"+
			"sql = <<~'SQL'\n"+
			"  it \"inside heredoc ignored\" do\n"+
			"  end\n"+
			"SQL\n"+
			"pct = %q(it 'inside percent literal ignored' do end)\n"+
			"re = %r/https?:\\/\\/\"quoted/\n"+
			"fmt = \"%s\" %[1]\n"+
			"fmt_hash = \"%{a}\" %{ a: \"}\" }\n"+
			"opts = { end: 1, do: 2, test: 3 }\n"+
			"syms = [:end, :do, :test]\n\n"+
			"RSpec.describe 'Order' do\n"+
			"  feature 'dark_mode'\n"+
			"  let(:tags) do\n"+
			"    prepare()\n"+
			"    %w[end]\n"+
			"  end\n"+
			"  let(:doc) do\n"+
			"    prepare()\n"+
			"    <<~SQL\n"+
			"      it \"not a test\" do\n"+
			"      end\n"+
			"    SQL\n"+
			"  end\n"+
			"  context 'when paid', meta: { a: 1 } do\n"+
			"    it \"ships order\" do\n"+
			"      msg = \"brace #{hash.fetch(\"}\")}\"\n"+
			"      sym_lit = %s(end)\n"+
			"      return if msg.nil?\n"+
			"      for x in [1, 2] do\n"+
			"        @buf <<x\n"+
			"        arr<<\"foo\"\n"+
			"      end\n"+
			"      val = msg ? 1 : begin\n"+
			"        2\n"+
			"      end\n"+
			"      expect(msg).to match /don't/\n"+
			"      out = `echo 'hi' \"#{hash.fetch(\"}\")}\"`\n"+
			"      [1, 2].each { |x| if x > 0; x; end }\n"+
			"      [1, 2].each do |x| if x > 0; x; end end\n"+
			"      example.run\n"+
			"      scenario = :ok\n"+
			"      test.each do |t| t end\n"+
			"      window.end\n"+
			"      obj.it('member call ignored')\n"+
			"    end\n"+
			"    it \"with hash\", meta: { a: 1 } do; end\n"+
			"    it \"shared case\" do; end\n"+
			"    specify \"prints receipt\" { expect(true).to be(true) }\n"+
			"    xit \"pending feature\"\n"+
			"  end\n\n"+
			"  context 'when refunded' do\n"+
			"    example \"shared case\" do; end\n"+
			"    scenario \"issues credit\" do; end\n"+
			"    fit \"focused case\" do; end\n"+
			"  end\n\n"+
			"  items.each do |name|\n"+
			"    it \"handles #{name}\" do; end\n"+
			"    it name do; end\n"+
			"    it `echo 'dyn'` do; end\n"+
			"  end\n"+
			"end\n\n"+
			"control 'cis-1.1', meta: { a: 1 } do\n"+
			"  impact 1.0\n"+
			"end\n"+
			"__END__\n"+
			"it \"after __END__ ignored\" do\n"+
			"  \"unclosed quote in fixture data\n",
	)
	rspecGot, err := DiscoverRubyTests(rspecFile)
	if err != nil {
		t.Fatalf("DiscoverRubyTests(rspec): %v", err)
	}
	nsaAssertDiscovered(t, rspecGot, []string{
		"ships order",
		"with hash",
		"Order > when paid > shared case",
		"prints receipt",
		"pending feature",
		"Order > when refunded > shared case",
		"issues credit",
		"focused case",
		"cis-1.1",
	}, 3)

	minitestFile := nsaWriteFile(t, tmp, "billing_test.rb",
		"class BillingTest < Minitest::Test\n"+
			"  class <<self\n"+
			"    def class_helper; end\n"+
			"  end\n"+
			"  def helper_val = 42\n"+
			"  def name=(val)\n"+
			"    @name = val\n"+
			"  end\n"+
			"  def ==(other)\n"+
			"    true\n"+
			"  end\n"+
			"  def <=>(other)\n"+
			"    0\n"+
			"  end\n"+
			"  def []=(k, v)\n"+
			"    @map[k] = v\n"+
			"  end\n"+
			"  def self.test_singleton_ignored; end\n"+
			"  def test_charges_card\n"+
			"    assert true\n"+
			"  end\n\n"+
			"  test \"applies coupon\" do\n"+
			"    assert true\n"+
			"  end\n\n"+
			"  test \"multiline args\",\n"+
			"    skip: false do\n"+
			"    assert true\n"+
			"  end\n"+
			"end\n",
	)
	minitestGot, err := DiscoverRubyTests(minitestFile)
	if err != nil {
		t.Fatalf("DiscoverRubyTests(minitest): %v", err)
	}
	nsaAssertDiscovered(t, minitestGot, []string{
		"BillingTest.test_charges_card",
		"applies coupon",
		"multiline args",
	}, 0)

	// SEC-M-2: Deeply nested Ruby interpolations (1,500+ levels) stay iterative with zero stack overflow
	deepPayloads := []string{
		strings.Repeat("`#{", 1500),
		strings.Repeat(`"#{`, 1500),
		strings.Repeat("%Q(#{", 1500),
		strings.Repeat(`("%Q(#{"`+"`#{`#{", 400),
	}
	for idx, payload := range deepPayloads {
		start := time.Now()
		res := DiscoverRubyTestsSource(payload + "\n")
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("deep payload %d took %v, want < 1s", idx, elapsed)
		}
		if len(res.LiteralTests) != 0 {
			t.Errorf("deep payload %d literal_tests = %v, want empty", idx, res.LiteralTests)
		}
	}

	// SEC-L-1 / SEC-R2-L-1 / SEC-R3-L-1: Speculative Ruby regex scanning stays strictly linear
	regexPayloads := []string{
		strings.Repeat("x /[ ", 20_000),
		strings.Repeat("x /#{\n", 20_000),
		strings.Repeat("x /#{\n", 20_000) + "}",
		strings.Repeat("x /\\\n", 20_000),
		strings.Repeat(`\/ `, 20_000) + "[]",
		strings.Repeat(`\/ `, 20_000) + "#{}",
		strings.Repeat("\\/#{}\\\n", 20_000),
		strings.Repeat("\\/[]\\\n", 20_000),
		strings.Repeat("x /[\\\n", 10_000) + "#{']'}",
		strings.Repeat("x /[#{a[0]}\\\n", 10_000),
		strings.Repeat("x /[#{']'}\\\n", 20_000),
		strings.Repeat("x /'#{\\'' ", 20_000),
		strings.Repeat("x /'#{\\''{ ", 10_000) + strings.Repeat("}", 10_001),
		strings.Repeat("x /%q(#{\\)) ", 20_000),
		strings.Repeat("/'#{\"' ; ", 20_000),
		strings.Repeat("/'#{%q[' ; ", 20_000),
		strings.Repeat("/'#{\"' ; ", 10_000) + strings.Repeat(`"}`, 10_000),
		strings.Repeat("/'#{' ; ", 20_000),
	}
	for idx, payload := range regexPayloads {
		start := time.Now()
		res := DiscoverRubyTestsSource(payload)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("regex payload %d took %v, want < 1s", idx, elapsed)
		}
		if len(res.LiteralTests) != 0 {
			t.Errorf("regex payload %d literal_tests = %v, want empty", idx, res.LiteralTests)
		}
	}

	// Valid regexes after failed speculative scans are preserved
	hasRegex := func(tokens []Token, want string) bool {
		for _, tk := range tokens {
			if tk.Kind == rbTokRegex && tk.Value == want {
				return true
			}
		}
		return false
	}
	if !hasRegex(rbTokenize("a /[ b /c/"), "/c/") {
		t.Errorf("rbTokenize missed /c/ after failed class regex")
	}
	if !hasRegex(rbTokenize("a /#{\n b = /foo#{bar}/"), "/foo#{bar}/") {
		t.Errorf("rbTokenize missed /foo#{bar}/ after failed interp regex")
	}
	if !hasRegex(rbTokenize("x /'#{\\'' y = /foo#{bar}/"), "/foo#{bar}/") {
		t.Errorf("rbTokenize missed /foo#{bar}/ after failed squote interp regex")
	}
}

func TestNSALuaDiscoveryAndMatcher(t *testing.T) {
	for _, name := range []string{"engine_spec.lua", "math_test.lua", "test_parser.lua"} {
		if !IsLuaTestFile(filepath.Join("spec", name), "spec/"+name) {
			t.Errorf("IsLuaTestFile(%q) = false, want true", name)
		}
	}
	if IsLuaTestFile("src/engine.lua", "src/engine.lua") {
		t.Errorf("IsLuaTestFile(engine.lua) = true, want false")
	}

	tmp := t.TempDir()
	luaFile := nsaWriteFile(t, tmp, "engine_spec.lua",
		"-- it(\"line comment ignored\", function() end)\n"+
			"--[=[\n"+
			"  it(\"long comment ignored\", function() end)\n"+
			"  ]] still in comment\n"+
			"]=]\n"+
			"local fixture = [[\n"+
			"  it(\"long string ignored\", function() end)\n"+
			"]]\n"+
			"local function test_local_helper_ignored() end\n"+
			"local function it(x) return x end\n\n"+
			"describe(\"Parser\", function()\n"+
			"  for i = 1, 2 do\n"+
			"    local _ = window.end\n"+
			"    local _ = obj:do()\n"+
			"    local _ = \"x\" .. tostring(function() return 1 end)\n"+
			"    local _ = \"y\" .. function() return 2 end\n"+
			"  end\n"+
			"  obj.it(\"member call ignored\", function() end)\n"+
			"  it(\"parses header\", function() end)\n"+
			"  it(\"shared case\", function() end)\n"+
			"  pending(\"deferred feature\")\n"+
			"end)\n\n"+
			"context(\"Serializer\", function()\n"+
			"  it(\"shared case\", function() end)\n"+
			"  for _, name in ipairs(cases) do\n"+
			"    it(name, function() end)\n"+
			"    it(\"case \" .. name, function() end)\n"+
			"  end\n"+
			"end)\n\n"+
			"function TestMath:setUp() end\n"+
			"function TestMath:testAdd() end\n"+
			"function TestMath.test_sub() end\n"+
			"function M.Suite:setUp() end\n"+
			"function M.Suite:testAdd() end\n"+
			"function M.Suite.testSub() end\n"+
			"Suite.testAdd = function() end\n"+
			"M.Suite.testMul = function() end\n"+
			"local test_local_assigned = function() end\n"+
			"local tbl = {\n"+
			"  test_table_field = function() end,\n"+
			"}\n"+
			"function test_top_level() end\n",
	)
	got, err := DiscoverLuaTests(luaFile)
	if err != nil {
		t.Fatalf("DiscoverLuaTests: %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"parses header",
		"Parser > shared case",
		"deferred feature",
		"Serializer > shared case",
		"TestMath.testAdd",
		"TestMath.test_sub",
		"M.Suite.testAdd",
		"M.Suite.testSub",
		"Suite.testAdd",
		"M.Suite.testMul",
		"test_top_level",
	}, 2)
}

func TestNSAPerlDiscoveryAndMatcher(t *testing.T) {
	if !IsPerlTestFile("t/router.t", "t/router.t") {
		t.Errorf("IsPerlTestFile(router.t) = false, want true")
	}
	if IsPerlTestFile("lib/Router.pm", "lib/Router.pm") {
		t.Errorf("IsPerlTestFile(Router.pm) = true, want false")
	}

	tmp := t.TempDir()
	perlFile := nsaWriteFile(t, tmp, "router.t",
		"use strict;\n"+
			"use Test::More;\n\n"+
			"=pod\n"+
			"subtest 'inside pod ignored' => sub { ok(1); };\n"+
			"=cut\n\n"+
			"# subtest 'line comment ignored' => sub { ok(1); };\n"+
			"my $doc = <<~'EOF';\n"+
			"  subtest 'inside heredoc ignored' => sub { ok(1); };\n"+
			"  EOF\n"+
			"my $qstr = q(subtest 'inside q ignored' => sub {});\n"+
			"my $re = qr/subtest 'inside qr ignored'/i;\n"+
			"my $m1 = $x =~ /subtest 'regex ignored' \"quote/;\n"+
			"my $s1 = s/foo\\/bar/subtest 's ignored'/g;\n"+
			"my $s2 = s{a}{subtest 'paired s ignored'}g;\n"+
			"tr/a-z/A-Z/;\n"+
			"my $cmd = qx(subtest 'qx ignored');\n"+
			"my $bt = `subtest 'bt ignored'`;\n"+
			"my $v = $params{q}; my %h = (q=>1); foo(q); my $cmp = $a > q(b);\n"+
			"my $shift = $mask <<BITS; my $shift2 = $a <<~MASK;\n"+
			"my $x = $_s{key} ? 1 : 0; my $y = $$s{key} ? 1 : 0;\n"+
			"my $last = $#items; my $sep = $\"; my $post = $'; my $rs = $/;\n\n"+
			"subtest 'coderef first' => \\&run_helper;\n"+
			"subtest 'routing' => sub {\n"+
			"    s/\"/'/g; s{a}{'}g; my $c1 = qx(echo '); my $c2 = `echo '`;\n"+
			"    subtest 'matches root', sub { ok(1); };\n"+
			"    subtest('shared case', sub { ok(1); });\n"+
			"};\n\n"+
			"subtest 'auth' => sub {\n"+
			"    subtest 'shared case' => sub { ok(1); };\n"+
			"};\n\n"+
			"subtest bareword_auth => sub {\n"+
			"    subtest 'shared case' => sub { ok(1); };\n"+
			"};\n"+
			"subtest(paren_bareword => sub { ok(1); });\n"+
			"subtest dynamic_bareword, sub { ok(1); };\n\n"+
			"for my $name (@cases) { subtest \"handles $name\" => sub { ok(1); }; }\n\n"+
			"package My::RouterTest;\n"+
			"sub boot : Test(startup) {}\n"+
			"sub prep : Test(setup) {}\n"+
			"sub clean : Test(teardown) {}\n"+
			"sub done : Test(shutdown) {}\n"+
			"sub dispatches_get : Test(2) {}\n"+
			"package Inner::Scoped {\n"+
			"    sub inner_case : Test {}\n"+
			"}\n"+
			"package Versioned::Pkg v1.2.3 {\n"+
			"    sub ver_case : Test {}\n"+
			"}\n"+
			"{ package Block::Scoped; sub block_case : Test {} }\n"+
			"sub handles_errors : Tests {}\n"+
			"sub helper_sub {}\n"+
			"__DATA__\n"+
			"subtest 'after __DATA__ ignored' => sub { ok(1); };\n"+
			"'unclosed fixture quote\n",
	)
	got, err := DiscoverPerlTests(perlFile)
	if err != nil {
		t.Fatalf("DiscoverPerlTests(router.t): %v", err)
	}
	nsaAssertDiscovered(t, got, []string{
		"coderef first",
		"routing",
		"matches root",
		"routing > shared case",
		"auth",
		"auth > shared case",
		"bareword_auth",
		"bareword_auth > shared case",
		"paren_bareword",
		"My.RouterTest.dispatches_get",
		"Inner.Scoped.inner_case",
		"Versioned.Pkg.ver_case",
		"Block.Scoped.block_case",
		"My.RouterTest.handles_errors",
	}, 2)

	flatFile := nsaWriteFile(t, tmp, "flat.t",
		"use Test::More;\n"+
			"ok(1 == 1, 'basic arithmetic');\n"+
			"is('a', 'a', 'strings match');\n"+
			"done_testing();\n"+
			"__END__\n"+
			"subtest 'after __END__ ignored' => sub { ok(1); };\n",
	)
	flatGot, err := DiscoverPerlTests(flatFile)
	if err != nil {
		t.Fatalf("DiscoverPerlTests(flat.t): %v", err)
	}
	nsaAssertDiscovered(t, flatGot, []string{}, 0)
}

func TestNSASymlinkAndOversizedFileGuards(t *testing.T) {
	tmp := t.TempDir()

	type parserCase struct {
		name     string
		filename string
		discover func(string) (DiscoveredFileTests, error)
	}
	cases := []parserCase{
		{"cpp", "a_test.cpp", DiscoverCppTests},
		{"zig", "a_test.zig", DiscoverZigTests},
		{"dart", "a_test.dart", DiscoverDartTests},
		{"scala", "ASpec.scala", DiscoverScalaTests},
		{"elixir", "a_test.exs", DiscoverElixirTests},
		{"gleam", "a_test.gleam", DiscoverGleamTests},
		{"ruby", "a_spec.rb", DiscoverRubyTests},
		{"lua", "a_spec.lua", DiscoverLuaTests},
		{"perl", "a.t", DiscoverPerlTests},
	}

	// 1. Symlink rejection across all 9 Discover*Tests + IsZigTestFile
	target := nsaWriteFile(t, tmp, "target.txt", "test \"symlinked\" {}\n")
	for _, tc := range cases {
		link := filepath.Join(tmp, "link_"+tc.filename)
		if err := os.Symlink(target, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skip("symlinks unavailable on Windows without privileges")
			}
			t.Fatalf("symlink %s: %v", link, err)
		}
		if _, err := tc.discover(link); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Errorf("%s Discover*(symlink) err = %v, want ErrSymlinkOrJunction", tc.name, err)
		}
	}
	zigLink := filepath.Join(tmp, "symlinked.zig")
	if err := os.Symlink(target, zigLink); err == nil {
		if IsZigTestFile(zigLink, "src/symlinked.zig") {
			t.Errorf("IsZigTestFile(symlink) = true, want false")
		}
	}

	// 2. Oversized file (> MaxParserReadBytes = 10 MiB) rejection
	oversized := filepath.Join(tmp, "oversized_test.cpp")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatalf("create oversized: %v", err)
	}
	if err := f.Truncate(MaxParserReadBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oversized: %v", err)
	}
	for _, tc := range cases {
		if _, err := tc.discover(oversized); !errors.Is(err, fsutil.ErrFileTooLarge) {
			t.Errorf("%s Discover*(oversized) err = %v, want ErrFileTooLarge", tc.name, err)
		}
	}
	if IsZigTestFile(oversized, "src/oversized.zig") {
		t.Errorf("IsZigTestFile(oversized) = true, want false")
	}

	// 3. Invalid UTF-8 rejection
	badUTF8 := filepath.Join(tmp, "bad_utf8.txt")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 't', 'e', 's', 't'}, 0o644); err != nil {
		t.Fatalf("write bad utf8: %v", err)
	}
	for _, tc := range cases {
		if _, err := tc.discover(badUTF8); !errors.Is(err, fsutil.ErrInvalidUTF8) {
			t.Errorf("%s Discover*(invalid UTF-8) err = %v, want ErrInvalidUTF8", tc.name, err)
		}
	}
}
