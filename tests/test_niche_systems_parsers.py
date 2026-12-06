"""Unit and integration tests for niche & systems static test parsers (Zig, C/C++, Dart, Gleam, Elixir, Scala)."""

from __future__ import annotations

from pathlib import Path

from stewardkit.cli import build_parser
from stewardkit.test_parity import (
    C_FAMILY_ADAPTERS,
    EXTRA_LANGUAGE_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    discover_cpp_tests,
    discover_dart_tests,
    discover_elixir_tests,
    discover_gleam_tests,
    discover_scala_tests,
    discover_zig_tests,
    find_unsupported_language_test_files,
)
from stewardkit.test_parsers import is_zig_test_file


def test_zig_discovery_handles_named_ident_anonymous_tests_comments_and_multiline_strings(
    tmp_path: Path,
) -> None:
    zig_file = tmp_path / "math_test.zig"
    zig_file.write_text(
        'const std = @import("std");\n'
        '// test "commented out" {}\n'
        "const multiline = \n"
        '    \\\\test "inside multiline string" {\n'
        "    \\\\}\n"
        ";\n"
        'const quoted = "test \\"inside quoted\\" {}";\n'
        "const test_val = 1;\n"
        "const S = struct {\n"
        "    test: i32,\n"
        '    test "nested container test" {}\n'
        "};\n"
        "fn helper() void {\n"
        "    const x = S{ .test = 42 };\n"
        "    _ = x.test;\n"
        "}\n\n"
        'test "adds two numbers" {\n'
        "    try std.testing.expectEqual(2, 1 + 1);\n"
        "}\n\n"
        "test S {\n"
        "    _ = S;\n"
        "}\n\n"
        'test @"escaped ident" {\n'
        "}\n\n"
        "test {\n"
        "    std.testing.refAllDecls(@This());\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_zig_tests(zig_file)
    assert found.literal_tests == [
        "nested container test",
        "adds two numbers",
        "S",
        "escaped ident",
    ]
    assert found.dynamic_count == 1


def test_cpp_discovery_handles_gtest_catch2_raw_strings_comments_and_define_macros(
    tmp_path: Path,
) -> None:
    cpp_file = tmp_path / "engine_test.cpp"
    cpp_file.write_text(
        "#include <gtest/gtest.h>\n"
        "// TEST(Commented, LineIgnored) {}\n"
        "/* TEST_CASE(\"block comment ignored\") {} */\n"
        "#define TEST(suite, name) void suite##_##name()\n"
        "#define WRAP_TEST(s, n) \\\n"
        "    TEST(s, n) { \\\n"
        "        TEST_CASE(\"macro body ignored\"); \\\n"
        "    }\n"
        "#if 0\n"
        "#error don't compile this block\n"
        "#warning can't optimize \\\n"
        "    when flag isn't set\n"
        "#endif\n\n"
        'const char* raw1 = R"(TEST(Raw, Ignored) {})";\n'
        'const char* raw2 = u8R"delim(TEST_CASE("raw delim ignored"))delim";\n'
        "constexpr int million = 1'000'000;\n"
        "constexpr int thousand = 1'000;\n\n"
        "TEST(MathSuite, AddsIntegers) {\n"
        "    EXPECT_EQ(1 + 1, 2);\n"
        "}\n"
        "TEST_F(DbFixture, QueriesRows) {}\n"
        "TEST_P(ParamFixture, HandlesInputs) {}\n"
        "TYPED_TEST(TypedSuite, RunsForAllTypes) {}\n"
        "TYPED_TEST_P(TypedParamSuite, RunsParamTypes) {}\n\n"
        'TEST_CASE("parses " "concatenated name", "[parser]") {}\n'
        'SCENARIO("user checks out cart", "[e2e]") {}\n'
        'TEMPLATE_TEST_CASE("handles template types", "[tpl]", int, double) {}\n'
        'TEST_CASE_METHOD(ServerFixture, "serves healthcheck", "[http]") {}\n'
        "TEST_CASE(dynamic_name_var) {}\n",
        encoding="utf-8",
    )
    found = discover_cpp_tests(cpp_file)
    assert found.literal_tests == [
        "MathSuite.AddsIntegers",
        "DbFixture.QueriesRows",
        "ParamFixture.HandlesInputs",
        "TypedSuite.RunsForAllTypes",
        "TypedParamSuite.RunsParamTypes",
        "parses concatenated name",
        "user checks out cart",
        "handles template types",
        "serves healthcheck",
    ]
    assert found.dynamic_count == 1


def test_dart_discovery_handles_groups_test_widgets_raw_interpolated_strings_and_duplicates(
    tmp_path: Path,
) -> None:
    dart_file = tmp_path / "widget_test.dart"
    dart_file.write_text(
        "import 'package:flutter_test/flutter_test.dart';\n\n"
        "// test('line comment ignored', () {});\n"
        "/* testWidgets('block comment ignored', (tester) async {}); */\n"
        "/* outer /* inner */ test('nested block comment ignored', () {}); */\n"
        "void test(String helper) {}\n"
        "Future<void> testWidgets(String helper) async {}\n\n"
        "void main() {\n"
        "  final raw1 = r'test(\"raw single ignored\", () {})';\n"
        "  final raw2 = r'''\n"
        "    test('raw triple ignored', () {});\n"
        "  ''';\n"
        '  final interp = "brace ${x ?? "test(\'nested ignored\', () {})"}";\n'
        "  final escapedDollar = 'costs \\$5';\n"
        "  obj.test('member call ignored', () {});\n\n"
        "  test('handles escaped \\$5 literal', () {});\n"
        "  test(r'handles raw $literal', () {});\n\n"
        "  group('Counter', () {\n"
        "    test('increments value', () {});\n"
        "    test('shared case', () {});\n"
        "  });\n\n"
        "  group('Panel', () async {\n"
        "    testWidgets('renders balance', (tester) async {});\n"
        "    test('shared case', () {});\n"
        "    group('Nested', () {\n"
        "      test('shared case', () {});\n"
        "    });\n"
        "  });\n\n"
        "  for (final name in cases) {\n"
        "    test(name, () {});\n"
        '    test("runs $name", () {});\n'
        '    testWidgets("renders ${name.toUpperCase()}", (t) async {});\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_dart_tests(dart_file)
    assert found.literal_tests == [
        "handles escaped $5 literal",
        "handles raw $literal",
        "increments value",
        "Counter > shared case",
        "renders balance",
        "Panel > shared case",
        "Panel > Nested > shared case",
    ]
    assert found.dynamic_count == 3


def test_gleam_discovery_handles_pub_fn_test_suffix_and_ignores_private_or_parameterized(
    tmp_path: Path,
) -> None:
    gleam_file = tmp_path / "ledger_test.gleam"
    gleam_file.write_text(
        "import gleeunit/should\n\n"
        "// pub fn commented_out_test() {}\n"
        'const fake = "pub fn inside_string_test() {}"\n'
        "// Gleam has no block comments, so /* does not swallow the next test\n"
        "pub fn adds_numbers_test() {\n"
        "  let _ = \"/*\"\n"
        "  should.equal(1 + 1, 2)\n"
        "}\n\n"
        "pub fn handles_multiline_parens_test(\n"
        "  // no parameters\n"
        ") {\n"
        "  should.be_true(True)\n"
        "}\n\n"
        "fn private_helper_test() {\n"
        "  should.be_true(True)\n"
        "}\n\n"
        "pub fn public_non_test_helper() {\n"
        "  1\n"
        "}\n\n"
        "pub fn parameterized_helper_test(x: Int) {\n"
        "  x\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_gleam_tests(gleam_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "adds_numbers_test",
        "handles_multiline_parens_test",
    ]


def test_scala_discovery_handles_munit_funspec_flatspec_junit_and_interpolated_raw_strings(
    tmp_path: Path,
) -> None:
    scala_file = tmp_path / "OrderSpec.scala"
    scala_file.write_text(
        "package demo\n\n"
        "/* outer /* nested test(\"nested comment ignored\") {} */ end */\n"
        "// test(\"line comment ignored\") {}\n"
        "case class Row(id: Int)\n\n"
        "class OrderSpec {\n"
        '  val raw = """test("raw ignored") {}"""\n'
        '  val trailing = """"quoted""""\n'
        '  val interp = s"brace ${x.getOrElse("}")}"\n'
        '  val query = sql"select ${Map("k" -> "v")}"\n'
        '  val payload = json"""{"a": "${v}"}"""\n'
        "  val `}` = 1\n"
        "  val sym = 'mySymbol\n"
        "  val ch = '}'\n"
        "  val mapped = List(Map(\"k\" -> 1)).map(it => it(\"k\"))\n"
        "  val indexed = items.map(it => it(0))\n"
        "  def test(name: String): Unit = ()\n"
        '  obj.test("member call ignored")\n\n'
        '  test("runs query") {}\n'
        '  test("calculates total") {}\n'
        '  test("focused case".only) {}\n'
        '  property("addition commutes") {}\n'
        '  test(s"dynamic $item") {}\n\n'
        '  describe("Cart") {\n'
        '    it("adds item") {}\n'
        '    it("shared case") {}\n'
        '    ignore("pending cleanup") {}\n'
        "  }\n\n"
        '  suite("Checkout")(\n'
        '    test("shared case") {},\n'
        '    test("charges card") {}\n'
        "  )\n\n"
        '  "A Stack" should "pop values" in {}\n'
        '  it must "reject empty pop" in {}\n'
        '  they can "grow dynamically" in {}\n\n'
        "  @org.junit.jupiter.api.Test\n"
        "  final def verifiesJUnit(): Unit = ()\n\n"
        "  @Test\n"
        "  def `adds two numbers`(): Unit = ()\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_scala_tests(scala_file)
    assert found.literal_tests == [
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
    ]
    assert found.dynamic_count == 1


def test_elixir_discovery_handles_exunit_describe_nesting_heredocs_sigils_and_interpolation(
    tmp_path: Path,
) -> None:
    exs_file = tmp_path / "billing_test.exs"
    exs_file.write_text(
        "defmodule BillingTest do\n"
        "  use ExUnit.Case\n\n"
        '  # test "commented out" do end\n'
        '  @heredoc """\n'
        '  test "inside heredoc ignored" do end\n'
        '  """\n'
        '  @doc ~S"""\n'
        '  Inline """ triple quotes do not close heredoc\n'
        '  test "still inside doc heredoc ignored" do end\n'
        '  """\n'
        "  @sigil1 ~s(test \"inside sigil (nested) ignored\" do end)\n"
        "  @sigil2 ~S[test \"inside raw sigil ignored\" do end]\n"
        '  @url_re ~R/https?:\\/\\/"quoted/\n'
        '  @codepoint ?"\n'
        "  @opts [test: \"keyword key ignored\"]\n\n"
        "  def test(x), do: x\n"
        "  defp helper(x), do: x\n\n"
        '  test "top level smoke" do\n'
        '    msg = "brace #{Map.get(m, "}")}"\n'
        '    status = "ready=#{ready?}"\n'
        "    f = fn x -> x + 1 end\n"
        '    Module.test("module call ignored")\n'
        "    test = 1\n"
        "    if test and ok do\n"
        '      assert test("helper") == :ok\n'
        "      assert test(1) == 1\n"
        "    end\n"
        "    assert msg != nil and status != nil and f.(test) == 2\n"
        "  end\n\n"
        '  test("parenthesized test", %{user: _u}) do\n'
        "    assert true\n"
        "  end\n\n"
        '  describe "invoicing" do\n'
        '    test "creates invoice", _ctx do\n'
        "      _ = window.end\n"
        "      _ = mod.do()\n"
        "      _ = cfg.fn\n"
        "      assert true\n"
        "    end\n\n"
        '    test "shared name" do\n'
        "      assert true\n"
        "    end\n"
        "  end\n\n"
        '  describe "refunds" do\n'
        '    test "shared name" do\n'
        "      assert true\n"
        "    end\n\n"
        '    test "pending test"\n'
        "  end\n\n"
        "  for item <- items do\n"
        '    test "handles #{item}" do\n'
        "      assert item != nil\n"
        "    end\n"
        '    test "prefix " <> item do\n'
        "      assert item != nil\n"
        "    end\n"
        "    test item do\n"
        "      assert item != nil\n"
        "    end\n"
        "  end\n"
        "end\n",
        encoding="utf-8",
    )
    found = discover_elixir_tests(exs_file)
    assert found.literal_tests == [
        "top level smoke",
        "parenthesized test",
        "creates invoice",
        "invoicing > shared name",
        "refunds > shared name",
        "pending test",
    ]
    assert found.dynamic_count == 3


def test_check_tests_parity_end_to_end_across_all_niche_and_systems_languages(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "systems_polyglot"
    for rel_dir in ("src", "tests", "docs", ".zig-cache", "zig-out", "_build", ".dart_tool", "deps"):
        (repo / rel_dir).mkdir(parents=True)

    # Non-test Zig file and skipped build/cache directories must never produce tests
    (repo / "src" / "util.zig").write_text("pub fn add(a: i32, b: i32) i32 { return a + b; }\n", encoding="utf-8")
    (repo / ".zig-cache" / "cached_test.zig").write_text('test "cached" {}\n', encoding="utf-8")
    (repo / "zig-out" / "out_test.zig").write_text('test "out" {}\n', encoding="utf-8")
    (repo / "_build" / "build_test.exs").write_text('test "built" do end\n', encoding="utf-8")
    (repo / "deps" / "dep_test.exs").write_text('test "dep" do end\n', encoding="utf-8")
    (repo / ".dart_tool" / "gen_test.dart").write_text("test('gen', () {});\n", encoding="utf-8")

    # Co-located Zig test in src/ (including escaped quotes) + test files for all 6 new languages
    (repo / "src" / "math.zig").write_text(
        'pub fn add(a: i32, b: i32) i32 { return a + b; }\ntest "adds ints" {}\ntest {}\n',
        encoding="utf-8",
    )
    lexer_zig = repo / "src" / "lexer.zig"
    lexer_zig.write_text('test "parses \\"quoted\\" string" {}\n', encoding="utf-8")
    assert is_zig_test_file(lexer_zig, "src/lexer.zig")
    (repo / "tests" / "codec_test.cpp").write_text(
        'TEST(Codec, Encodes) {}\nTEST_CASE("decodes utf8") {}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "app_test.dart").write_text(
        "void main() { testWidgets('renders app', (t) async {}); }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "parser_test.gleam").write_text(
        "pub fn parses_ok_test() { Nil }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "RouterSpec.scala").write_text(
        'class RouterSpec { test("matches path") {} }\n',
        encoding="utf-8",
    )
    (repo / "tests" / "worker_test.exs").write_text(
        'defmodule WorkerTest do\n  test "runs job" do end\n  test "case #{x}" do end\nend\n',
        encoding="utf-8",
    )

    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### src/lexer.zig\n\n"
        '- "parses \\"quoted\\" string": Verifies escaped quotes in co-located Zig test.\n\n'
        "### src/math.zig\n\n"
        '- "adds ints": Verifies Zig integer addition.\n'
        "- anonymous Zig refAllDecls test: Checks decl compilation.\n\n"
        "### tests/codec_test.cpp\n\n"
        "- Codec.Encodes: Verifies GoogleTest encoding.\n"
        '- "decodes utf8": Verifies Catch2 decoding.\n\n'
        "### tests/app_test.dart\n\n"
        '- "renders app": Verifies Flutter widget rendering.\n\n'
        "### tests/parser_test.gleam\n\n"
        "- `parses_ok_test`: Verifies Gleam parser.\n\n"
        "### tests/RouterSpec.scala\n\n"
        '- "matches path": Verifies Scala router matching.\n\n'
        "### tests/worker_test.exs\n\n"
        '- "runs job": Verifies Elixir worker job.\n'
        "- dynamic interpolated worker case: Covers dynamic ExUnit case.\n",
        encoding="utf-8",
    )

    assert C_FAMILY_ADAPTERS is EXTRA_LANGUAGE_ADAPTERS
    for lang in ("Zig", "C/C++", "Dart", "Gleam", "Elixir", "Scala"):
        assert lang in SUPPORTED_LANGUAGE_NAMES
        assert lang in SUPPORTED_LANGUAGE_SUMMARY
    parser = build_parser()
    check_tests_help = next(
        act.choices["check-tests"].format_help()
        for act in parser._actions
        if getattr(act, "choices", None) and "check-tests" in act.choices
    )
    assert SUPPORTED_LANGUAGE_SUMMARY in " ".join(check_tests_help.split())
    assert find_unsupported_language_test_files(repo, test_roots=["."]) == []

    report = check_tests_parity(repo, test_roots=["."])
    assert report.ok, report
    assert report.discovered_count == 10
    assert report.documented_count == 10
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.parse_errors == []
    assert report.unsupported_test_files == []
