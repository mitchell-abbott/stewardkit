"""Unit and integration tests for scripting & data-science static test parsers (Ruby, Lua, Perl, Bats, PowerShell, R)."""

from __future__ import annotations

from pathlib import Path
import time

from stewardkit.cli import build_parser
from stewardkit.test_parsers.ruby import _tokenize_ruby
from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    discover_bats_tests,
    discover_lua_tests,
    discover_perl_tests,
    discover_powershell_tests,
    discover_r_tests,
    discover_ruby_tests,
    find_unsupported_language_test_files,
)


def test_ruby_discovery_handles_rspec_minitest_inspec_heredocs_interpolation_and_symbols(
    tmp_path: Path,
) -> None:
    rspec_file = tmp_path / "order_spec.rb"
    rspec_file.write_text(
        "=begin\n"
        'it "inside block comment ignored" do\n'
        "end\n"
        "=end\n"
        '# it "line comment ignored" do end\n'
        "sql = <<~'SQL'\n"
        '  it "inside heredoc ignored" do\n'
        "  end\n"
        "SQL\n"
        "pct = %q(it 'inside percent literal ignored' do end)\n"
        "re = %r/https?:\\/\\/\"quoted/\n"
        'fmt = "%s" %[1]\n'
        'fmt_hash = "%{a}" %{ a: "}" }\n'
        "opts = { end: 1, do: 2, test: 3 }\n"
        "syms = [:end, :do, :test]\n\n"
        "RSpec.describe 'Order' do\n"
        "  feature 'dark_mode'\n"
        "  let(:tags) do\n"
        "    prepare()\n"
        "    %w[end]\n"
        "  end\n"
        "  let(:doc) do\n"
        "    prepare()\n"
        "    <<~SQL\n"
        '      it "not a test" do\n'
        "      end\n"
        "    SQL\n"
        "  end\n"
        "  context 'when paid', meta: { a: 1 } do\n"
        '    it "ships order" do\n'
        '      msg = "brace #{hash.fetch("}")}"\n'
        "      sym_lit = %s(end)\n"
        "      return if msg.nil?\n"
        "      for x in [1, 2] do\n"
        "        @buf <<x\n"
        '        arr<<"foo"\n'
        "      end\n"
        "      val = msg ? 1 : begin\n"
        "        2\n"
        "      end\n"
        "      expect(msg).to match /don't/\n"
        "      out = `echo 'hi' \"#{hash.fetch(\"}\")}\"`\n"
        "      [1, 2].each { |x| if x > 0; x; end }\n"
        "      [1, 2].each do |x| if x > 0; x; end end\n"
        "      example.run\n"
        "      scenario = :ok\n"
        "      test.each do |t| t end\n"
        "      window.end\n"
        "      obj.it('member call ignored')\n"
        "    end\n"
        '    it "with hash", meta: { a: 1 } do; end\n'
        '    it "shared case" do; end\n'
        '    specify "prints receipt" { expect(true).to be(true) }\n'
        '    xit "pending feature"\n'
        "  end\n\n"
        "  context 'when refunded' do\n"
        '    example "shared case" do; end\n'
        '    scenario "issues credit" do; end\n'
        '    fit "focused case" do; end\n'
        "  end\n\n"
        "  items.each do |name|\n"
        '    it "handles #{name}" do; end\n'
        "    it name do; end\n"
        "    it `echo 'dyn'` do; end\n"
        "  end\n"
        "end\n\n"
        "control 'cis-1.1', meta: { a: 1 } do\n"
        "  impact 1.0\n"
        "end\n"
        "__END__\n"
        'it "after __END__ ignored" do\n'
        '  "unclosed quote in fixture data\n',
        encoding="utf-8",
    )
    rspec_found = discover_ruby_tests(rspec_file)
    assert rspec_found.literal_tests == [
        "ships order",
        "with hash",
        "Order > when paid > shared case",
        "prints receipt",
        "pending feature",
        "Order > when refunded > shared case",
        "issues credit",
        "focused case",
        "cis-1.1",
    ]
    assert rspec_found.dynamic_count == 3

    minitest_file = tmp_path / "billing_test.rb"
    minitest_file.write_text(
        "class BillingTest < Minitest::Test\n"
        "  class <<self\n"
        "    def class_helper; end\n"
        "  end\n"
        "  def helper_val = 42\n"
        "  def name=(val)\n"
        "    @name = val\n"
        "  end\n"
        "  def ==(other)\n"
        "    true\n"
        "  end\n"
        "  def <=>(other)\n"
        "    0\n"
        "  end\n"
        "  def []=(k, v)\n"
        "    @map[k] = v\n"
        "  end\n"
        "  def self.test_singleton_ignored; end\n"
        "  def test_charges_card\n"
        "    assert true\n"
        "  end\n\n"
        '  test "applies coupon" do\n'
        "    assert true\n"
        "  end\n\n"
        '  test "multiline args",\n'
        "    skip: false do\n"
        "    assert true\n"
        "  end\n"
        "end\n",
        encoding="utf-8",
    )
    minitest_found = discover_ruby_tests(minitest_file)
    assert minitest_found.dynamic_count == 0
    assert minitest_found.literal_tests == [
        "BillingTest.test_charges_card",
        "applies coupon",
        "multiline args",
    ]

    # SEC-M-2: Deeply nested Ruby interpolations (1,500+ levels) stay iterative with zero RecursionError
    for idx, deep_payload in enumerate(
        (
            "`#{" * 1500,
            '"#{' * 1500,
            "%Q(#{" * 1500,
            '("%Q(#{"`#{`#{' * 400,
        )
    ):
        deep_file = tmp_path / f"deep_interp_{idx}_spec.rb"
        deep_file.write_text(deep_payload + "\n", encoding="utf-8")
        t_deep = time.monotonic()
        res_deep = discover_ruby_tests(deep_file)
        assert time.monotonic() - t_deep < 1.0
        assert res_deep.literal_tests == []

    # SEC-L-1 / SEC-R2-L-1 / SEC-R3-L-1: Speculative Ruby regex scanning stays strictly linear
    # on adversarial payloads (including single-line and multi-line `#{...}` chains, nested
    # quotes/percent literals, escaped-slash, bracket/interp, and line-continuation chains)
    # while preserving valid regexes after failed speculative scans
    for idx, regex_payload in enumerate(
        (
            "x /[ " * 20_000,
            "x /#{\n" * 20_000,
            "x /#{\n" * 20_000 + "}",
            "x /\\\n" * 20_000,
            r"\/ " * 20_000 + "[]",
            r"\/ " * 20_000 + "#{}",
            "\\/#{}\\\n" * 20_000,
            "\\/[]\\\n" * 20_000,
            "x /[\\\n" * 10_000 + "#{']'}",
            "x /[#{a[0]}\\\n" * 10_000,
            "x /[#{']'}\\\n" * 20_000,
            "x /'#{\\'' " * 20_000,
            ("x /'#{\\''{ " * 10_000) + ("}" * 10_001),
            "x /%q(#{\\)) " * 20_000,
            "/'#{\"' ; " * 20_000,
            "/'#{%q[' ; " * 20_000,
            ("/'#{\"' ; " * 10_000) + ('"}' * 10_000),
            "/'#{' ; " * 20_000,
        )
    ):
        perf_file = tmp_path / f"regex_perf_{idx}_spec.rb"
        perf_file.write_text(regex_payload, encoding="utf-8")
        t_reg = time.monotonic()
        res_reg = discover_ruby_tests(perf_file)
        assert time.monotonic() - t_reg < 1.0
        assert res_reg.literal_tests == []

    toks_after_class = _tokenize_ruby("a /[ b /c/")
    assert any(t.kind == "REGEX" and t.value == "/c/" for t in toks_after_class)
    toks_after_interp = _tokenize_ruby("a /#{\n b = /foo#{bar}/")
    assert any(t.kind == "REGEX" and t.value == "/foo#{bar}/" for t in toks_after_interp)
    toks_after_squote_interp = _tokenize_ruby("x /'#{\\'' y = /foo#{bar}/")
    assert any(t.kind == "REGEX" and t.value == "/foo#{bar}/" for t in toks_after_squote_interp)


def test_lua_discovery_handles_busted_luaunit_long_brackets_comments_and_locals(
    tmp_path: Path,
) -> None:
    lua_file = tmp_path / "engine_spec.lua"
    lua_file.write_text(
        '-- it("line comment ignored", function() end)\n'
        "--[=[\n"
        '  it("long comment ignored", function() end)\n'
        "  ]] still in comment\n"
        "]=]\n"
        "local fixture = [[\n"
        '  it("long string ignored", function() end)\n'
        "]]\n"
        "local function test_local_helper_ignored() end\n"
        "local function it(x) return x end\n\n"
        'describe("Parser", function()\n'
        "  for i = 1, 2 do\n"
        "    local _ = window.end\n"
        "    local _ = obj:do()\n"
        '    local _ = "x" .. tostring(function() return 1 end)\n'
        '    local _ = "y" .. function() return 2 end\n'
        "  end\n"
        '  obj.it("member call ignored", function() end)\n'
        '  it("parses header", function() end)\n'
        '  it("shared case", function() end)\n'
        '  pending("deferred feature")\n'
        "end)\n\n"
        'context("Serializer", function()\n'
        '  it("shared case", function() end)\n'
        "  for _, name in ipairs(cases) do\n"
        "    it(name, function() end)\n"
        '    it("case " .. name, function() end)\n'
        "  end\n"
        "end)\n\n"
        "function TestMath:setUp() end\n"
        "function TestMath:testAdd() end\n"
        "function TestMath.test_sub() end\n"
        "function M.Suite:setUp() end\n"
        "function M.Suite:testAdd() end\n"
        "function M.Suite.testSub() end\n"
        "Suite.testAdd = function() end\n"
        "M.Suite.testMul = function() end\n"
        "local test_local_assigned = function() end\n"
        "local tbl = {\n"
        "  test_table_field = function() end,\n"
        "}\n"
        "function test_top_level() end\n",
        encoding="utf-8",
    )
    found = discover_lua_tests(lua_file)
    assert found.literal_tests == [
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
    ]
    assert found.dynamic_count == 2


def test_perl_discovery_handles_subtest_test_class_pod_heredocs_and_flat_scripts(
    tmp_path: Path,
) -> None:
    perl_file = tmp_path / "router.t"
    perl_file.write_text(
        "use strict;\n"
        "use Test::More;\n\n"
        "=pod\n"
        "subtest 'inside pod ignored' => sub { ok(1); };\n"
        "=cut\n\n"
        "# subtest 'line comment ignored' => sub { ok(1); };\n"
        "my $doc = <<~'EOF';\n"
        "  subtest 'inside heredoc ignored' => sub { ok(1); };\n"
        "  EOF\n"
        "my $qstr = q(subtest 'inside q ignored' => sub {});\n"
        "my $re = qr/subtest 'inside qr ignored'/i;\n"
        "my $m1 = $x =~ /subtest 'regex ignored' \"quote/;\n"
        "my $s1 = s/foo\\/bar/subtest 's ignored'/g;\n"
        "my $s2 = s{a}{subtest 'paired s ignored'}g;\n"
        "tr/a-z/A-Z/;\n"
        "my $cmd = qx(subtest 'qx ignored');\n"
        "my $bt = `subtest 'bt ignored'`;\n"
        "my $v = $params{q}; my %h = (q=>1); foo(q); my $cmp = $a > q(b);\n"
        "my $shift = $mask <<BITS; my $shift2 = $a <<~MASK;\n"
        "my $x = $_s{key} ? 1 : 0; my $y = $$s{key} ? 1 : 0;\n"
        "my $last = $#items; my $sep = $\"; my $post = $'; my $rs = $/;\n\n"
        "subtest 'coderef first' => \\&run_helper;\n"
        "subtest 'routing' => sub {\n"
        "    s/\"/'/g; s{a}{'}g; my $c1 = qx(echo '); my $c2 = `echo '`;\n"
        "    subtest 'matches root', sub { ok(1); };\n"
        "    subtest('shared case', sub { ok(1); });\n"
        "};\n\n"
        "subtest 'auth' => sub {\n"
        "    subtest 'shared case' => sub { ok(1); };\n"
        "};\n\n"
        "subtest bareword_auth => sub {\n"
        "    subtest 'shared case' => sub { ok(1); };\n"
        "};\n"
        "subtest(paren_bareword => sub { ok(1); });\n"
        "subtest dynamic_bareword, sub { ok(1); };\n\n"
        'for my $name (@cases) { subtest "handles $name" => sub { ok(1); }; }\n\n'
        "package My::RouterTest;\n"
        "sub boot : Test(startup) {}\n"
        "sub prep : Test(setup) {}\n"
        "sub clean : Test(teardown) {}\n"
        "sub done : Test(shutdown) {}\n"
        "sub dispatches_get : Test(2) {}\n"
        "package Inner::Scoped {\n"
        "    sub inner_case : Test {}\n"
        "}\n"
        "package Versioned::Pkg v1.2.3 {\n"
        "    sub ver_case : Test {}\n"
        "}\n"
        "{ package Block::Scoped; sub block_case : Test {} }\n"
        "sub handles_errors : Tests {}\n"
        "sub helper_sub {}\n"
        "__DATA__\n"
        "subtest 'after __DATA__ ignored' => sub { ok(1); };\n"
        "'unclosed fixture quote\n",
        encoding="utf-8",
    )
    found = discover_perl_tests(perl_file)
    assert found.literal_tests == [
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
    ]
    assert found.dynamic_count == 2

    flat_file = tmp_path / "flat.t"
    flat_file.write_text(
        "use Test::More;\n"
        "ok(1 == 1, 'basic arithmetic');\n"
        "is('a', 'a', 'strings match');\n"
        "done_testing();\n"
        "__END__\n"
        "subtest 'after __END__ ignored' => sub { ok(1); };\n",
        encoding="utf-8",
    )
    flat_found = discover_perl_tests(flat_file)
    assert flat_found.literal_tests == []
    assert flat_found.dynamic_count == 0


def test_bats_discovery_handles_quoted_tags_heredocs_comments_and_dynamic_titles(
    tmp_path: Path,
) -> None:
    bats_file = tmp_path / "cli.bats"
    bats_file.write_text(
        "#!/usr/bin/env bats\n\n"
        '# @test "commented out ignored" {\n'
        "# }\n\n"
        "setup() {\n"
        "  cat <<'EOF' >/dev/null\n"
        '@test "inside heredoc ignored" {\n'
        "  true\n"
        "}\n"
        "EOF\n"
        "  cat <<-INDENT >/dev/null\n"
        '\t@test "inside indented heredoc ignored" {}\n'
        "\tINDENT\n"
        '  local x=${FOO:-"}"}\n'
        "  local cnt=${#arr[@]}\n"
        "  local trimmed=${var#prefix}\n"
        "  local esc=$'it\\'s {not a brace}'\n"
        "  local sub=$(echo $'a\\'b' # comment ) {\n  )\n"
        "  local nested=$(echo ${FOO:-)})\n"
        "  local n=$(( a << b ))\n"
        "  (( mask = 1 << shift ))\n"
        '  grep foo <<< "here string"\n'
        "  cat <<< 'single'\n"
        "  cat <<< word\n"
        "  foo<<<bar\n"
        "  echo foo#bar\n"
        "}\n\n"
        'helper() { x="${a}"#tag; y=$(echo hi)#c; }\n\n'
        '@test "prints version" {\n'
        '  run ./bin/tool --msg="hello world" --data=\'{"ok": true}\'\n'
        "}\n\n"
        "@test 'handles single quotes' {\n"
        "  true\n"
        "}\n\n"
        '@test --tags=slow,integration --tags=ci "runs tagged suite" {\n'
        "  true\n"
        "}\n\n"
        '@test --tags="slow,fast" "runs quoted tags" {\n'
        "  true\n"
        "}\n\n"
        '@test --tags=${TAGS} "var tag" {\n'
        "  true\n"
        "}\n\n"
        '@test --tags=$(get_tags) "cmd tag" {\n'
        "  true\n"
        "}\n\n"
        "@test $'ansi\\tcontrol\\nline' {\n"
        "  true\n"
        "}\n\n"
        '@test "runs for $TARGET" {\n'
        "  true\n"
        "}\n\n"
        '@test "runs with $(uname)" {\n'
        "  true\n"
        "}\n\n"
        '@test "pid $$" {\n'
        '  echo "pid $$("\n'
        '  echo "pid $${"\n'
        "}\n\n"
        '@test "pid $$(" {\n'
        "  true\n"
        "}\n\n"
        '@test "opts $-" {\n'
        "  true\n"
        "}\n\n"
        '@test "after double dollar paren" {\n'
        "  true\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_bats_tests(bats_file)
    assert found.literal_tests == [
        "prints version",
        "handles single quotes",
        "runs tagged suite",
        "runs quoted tags",
        "var tag",
        "cmd tag",
        "ansi\tcontrol\nline",
        "after double dollar paren",
    ]
    assert found.dynamic_count == 5


def test_powershell_discovery_handles_pester_describe_context_it_here_strings_and_subexpressions(
    tmp_path: Path,
) -> None:
    ps_file = tmp_path / "Storage.Tests.ps1"
    ps_file.write_text(
        "<#\n"
        "  It 'inside block comment ignored' {}\n"
        "#>\n"
        "# It 'inside line comment ignored' {}\n"
        "$raw = @'\n"
        "It 'inside single here-string ignored' {}\n"
        "'@\n"
        '$interp = @"\n'
        'It "inside double here-string ignored" {}\n'
        '"@\n\n'
        "Describe -Tag 'Unit', 'Fast' 'Storage' {\n"
        "    $cfg = @{ It = { return 1 } }\n"
        "    Context 'when online' {\n"
        "        It 'reads bucket''s key' {\n"
        '            $msg = "val $($map["}"]) and `$literal"\n'
        "            $msg | Should -Not -BeNullOrEmpty\n"
        "        }\n"
        '        It "handles ""doubled"" quotes" {\n'
        "            $true | Should -BeTrue\n"
        "        }\n"
        "        It -Skip:(-not $IsLinux) -ForEach $data.Items 'bound skip' {\n"
        "            $true | Should -BeTrue\n"
        "        }\n"
        "        It -Name:'colon bound' {\n"
        "            $true | Should -BeTrue\n"
        "        }\n"
        "        It -Name 'shared case' -Skip {\n"
        "            $true | Should -BeTrue\n"
        "        }\n"
        "        It 'deferred work' -Pending\n"
        "    }\n\n"
        '    context "when offline" {\n'
        '        it "shared case" {\n'
        "            $true | Should -BeTrue\n"
        "        }\n"
        '        It "handles $envName" {\n'
        "            $true | Should -BeTrue\n"
        "        }\n"
        "        It $dynamicName {\n"
        "            $true | Should -BeTrue\n"
        "        }\n"
        "    }\n"
        "}\n\n"
        "Describe -Fixture {\n"
        "    It -Test { $true | Should -BeTrue } -Name 'trailing named test'\n"
        "    It -Test { $true | Should -BeTrue } -Tag 'Unit', 'Fast' 'trailing positional'\n"
        "    It -Test { $true | Should -BeTrue } -Name 'shared case'\n"
        "} -Name 'NamedFixture'\n",
        encoding="utf-8",
    )
    found = discover_powershell_tests(ps_file)
    assert found.literal_tests == [
        "reads bucket's key",
        'handles "doubled" quotes',
        "bound skip",
        "colon bound",
        "Storage > when online > shared case",
        "deferred work",
        "Storage > when offline > shared case",
        "trailing named test",
        "trailing positional",
        "NamedFixture > shared case",
    ]
    assert found.dynamic_count == 2


def test_r_discovery_handles_testthat_describe_it_raw_strings_and_keyword_args(
    tmp_path: Path,
) -> None:
    r_file = tmp_path / "test-stats.R"
    r_file.write_text(
        "# test_that('commented out ignored', {})\n"
        'raw1 <- r"(test_that("inside raw paren ignored", {}))"\n'
        'raw2 <- R"-[test_that("inside raw bracket ignored", {})]-"\n'
        "test_that <- function(a, b) list(a, b)\n"
        "obj$test_that('member call ignored', {})\n"
        "otherpkg::it('other namespace ignored', {})\n"
        "my.testthat::test_that('foreign prefix ignored', {})\n\n"
        'test_that("computes mean", {\n'
        "  expect_equal(mean(c(1, 3)), 2)\n"
        "})\n\n"
        'testthat::test_that(code = { expect_true(TRUE) }, desc = "handles keyword desc")\n\n'
        'testthat::describe("matrix()", {\n'
        '  it("transposes values", {})\n'
        '  it("shared case", {})\n'
        '  it("pending spec")\n'
        "})\n\n"
        'describe(description = "vector()", {\n'
        '  testthat::it(description = "shared case", code = {})\n'
        "})\n\n"
        'describe(desc = "partial()", {\n'
        '  it(d = "uses partial kw", {})\n'
        '  it(d = "shared case", {})\n'
        "})\n\n"
        'test_that(paste("dynamic", idx), {})\n'
        "it(dynamic_desc, {})\n",
        encoding="utf-8",
    )
    found = discover_r_tests(r_file)
    assert found.literal_tests == [
        "computes mean",
        "handles keyword desc",
        "transposes values",
        "matrix() > shared case",
        "pending spec",
        "vector() > shared case",
        "uses partial kw",
        "partial() > shared case",
    ]
    assert found.dynamic_count == 2


def test_check_tests_parity_end_to_end_across_all_scripting_and_data_languages(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "scripting_polyglot"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    (repo / "tests" / "cart_spec.rb").write_text(
        "RSpec.describe 'Cart' do\n  it 'adds item' do\n  end\nend\n",
        encoding="utf-8",
    )
    (repo / "tests" / "calc_spec.lua").write_text(
        'it("multiplies", function() end)\nfunction TestCalc:testDiv() end\n',
        encoding="utf-8",
    )
    (repo / "tests" / "api.t").write_text(
        "subtest 'returns 200' => sub { ok(1); };\n",
        encoding="utf-8",
    )
    (repo / "tests" / "deploy.bats").write_text(
        '@test "deploys cleanly" {\n  true\n}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "Sync.Tests.ps1").write_text(
        "Describe 'Sync' {\n  It 'pulls changes' {}\n}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_model.R").write_text(
        'test_that("fits linear model", {})\n',
        encoding="utf-8",
    )

    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### tests/cart_spec.rb\n\n"
        '- "adds item": Verifies Ruby RSpec cart addition.\n\n'
        "### tests/calc_spec.lua\n\n"
        '- "multiplies": Verifies busted multiplication.\n'
        "- TestCalc.testDiv: Verifies LuaUnit division.\n\n"
        "### tests/api.t\n\n"
        '- "returns 200": Verifies Perl API subtest.\n\n'
        "### tests/deploy.bats\n\n"
        '- "deploys cleanly": Verifies Bats deploy test.\n\n'
        "### tests/Sync.Tests.ps1\n\n"
        '- "pulls changes": Verifies PowerShell Pester sync.\n\n'
        "### tests/test_model.R\n\n"
        '- "fits linear model": Verifies R testthat model fit.\n',
        encoding="utf-8",
    )

    for lang in ("Ruby", "Lua", "Perl", "Bats", "PowerShell", "R"):
        assert lang in SUPPORTED_LANGUAGE_NAMES
        assert lang in SUPPORTED_LANGUAGE_SUMMARY
    parser = build_parser()
    check_tests_help = next(
        act.choices["check-tests"].format_help()
        for act in parser._actions
        if getattr(act, "choices", None) and "check-tests" in act.choices
    )
    assert SUPPORTED_LANGUAGE_SUMMARY in " ".join(check_tests_help.split())
    assert find_unsupported_language_test_files(repo, test_roots=["tests"]) == []

    report = check_tests_parity(repo, test_roots=["tests"])
    assert report.ok, report
    assert report.discovered_count == 7
    assert report.documented_count == 7
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.parse_errors == []
    assert report.unsupported_test_files == []
