package testparsers

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func seiAssertEqualSlice(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s mismatch:\n got: %#v\nwant: %#v", label, got, want)
	}
}

func seiWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func seiAssertMatcher(t *testing.T, fn func(string, string) bool, positive, negative [][2]string) {
	t.Helper()
	for _, p := range positive {
		if !fn(p[0], p[1]) {
			t.Fatalf("expected (%q, %q) to match", p[0], p[1])
		}
	}
	for _, p := range negative {
		if fn(p[0], p[1]) {
			t.Fatalf("expected (%q, %q) not to match", p[0], p[1])
		}
	}
}

func seiAssertDiscover(
	t *testing.T,
	dir, filename, content string,
	discover func(string) (DiscoveredFileTests, error),
	label string,
	wantLiterals []string,
	wantDynamic int,
) {
	t.Helper()
	path := filepath.Join(dir, filename)
	seiWriteFile(t, path, content)
	res, err := discover(path)
	if err != nil {
		t.Fatalf("%s discover: %v", label, err)
	}
	if res.ParseError != "" {
		t.Fatalf("%s unexpected parse_error: %q", label, res.ParseError)
	}
	if res.DynamicCount != wantDynamic {
		t.Fatalf("%s dynamic_count = %d, want %d", label, res.DynamicCount, wantDynamic)
	}
	seiAssertEqualSlice(t, label+" literal_tests", res.LiteralTests, wantLiterals)
}

func tpCreateOversizedFile(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create oversized file %s: %v", path, err)
	}
	if err := f.Truncate(MaxParserReadBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized file %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oversized file %s: %v", path, err)
	}
}

func TestBatsDiscoveryHandlesQuotedTagsHeredocsCommentsAndDynamicTitles(t *testing.T) {
	seiAssertMatcher(t, IsBatsTestFile,
		[][2]string{{"tests/cli.bats", "tests/cli.bats"}},
		[][2]string{{"tests/cli.sh", "tests/cli.sh"}, {"tests/cli.BATS", "tests/cli.BATS"}},
	)

	seiAssertDiscover(t, t.TempDir(), "cli.bats",
		"#!/usr/bin/env bats\n\n"+
			"# @test \"commented out ignored\" {\n"+
			"# }\n\n"+
			"setup() {\n"+
			"  cat <<'EOF' >/dev/null\n"+
			"@test \"inside heredoc ignored\" {\n"+
			"  true\n"+
			"}\n"+
			"EOF\n"+
			"  cat <<-INDENT >/dev/null\n"+
			"\t@test \"inside indented heredoc ignored\" {}\n"+
			"\tINDENT\n"+
			"  local x=${FOO:-\"}\"}\n"+
			"  local cnt=${#arr[@]}\n"+
			"  local trimmed=${var#prefix}\n"+
			"  local esc=$'it\\'s {not a brace}'\n"+
			"  local sub=$(echo $'a\\'b' # comment ) {\n  )\n"+
			"  local nested=$(echo ${FOO:-)})\n"+
			"  local n=$(( a << b ))\n"+
			"  (( mask = 1 << shift ))\n"+
			"  grep foo <<< \"here string\"\n"+
			"  cat <<< 'single'\n"+
			"  cat <<< word\n"+
			"  foo<<<bar\n"+
			"  echo foo#bar\n"+
			"}\n\n"+
			"helper() { x=\"${a}\"#tag; y=$(echo hi)#c; }\n\n"+
			"@test \"prints version\" {\n"+
			"  run ./bin/tool --msg=\"hello world\" --data='{\"ok\": true}'\n"+
			"}\n\n"+
			"@test 'handles single quotes' {\n"+
			"  true\n"+
			"}\n\n"+
			"@test --tags=slow,integration --tags=ci \"runs tagged suite\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test --tags=\"slow,fast\" \"runs quoted tags\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test --tags=${TAGS} \"var tag\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test --tags=$(get_tags) \"cmd tag\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test $'ansi\\tcontrol\\nline' {\n"+
			"  true\n"+
			"}\n\n"+
			"@test \"runs for $TARGET\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test \"runs with $(uname)\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test \"pid $$\" {\n"+
			"  echo \"pid $$(\"\n"+
			"  echo \"pid $${\"\n"+
			"}\n\n"+
			"@test \"pid $$(\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test \"opts $-\" {\n"+
			"  true\n"+
			"}\n\n"+
			"@test \"after double dollar paren\" {\n"+
			"  true\n"+
			"}\n",
		DiscoverBatsTests, "bats",
		[]string{
			"prints version",
			"handles single quotes",
			"runs tagged suite",
			"runs quoted tags",
			"var tag",
			"cmd tag",
			"ansi\tcontrol\nline",
			"after double dollar paren",
		}, 5,
	)

	// Multi-byte UTF-8 inside --tags option preserves exact byte offset of test title,
	// plus single-line, header-line pipeline, and multiline description tagged @test blocks.
	seiAssertDiscover(t, t.TempDir(), "utf8_tags.bats",
		"@test --tags=\"日本語,ci\" \"runs utf8 tagged\" {\n  true\n}\n"+
			"@test --tags=slow \"runs fast\" { true; }\n"+
			"@test --tags=slow \"pipe\" { echo hi | grep hi; }\n"+
			"@test --tags=slow \"line one\nline two\" {\n  true\n}\n",
		DiscoverBatsTests, "bats tagged edge cases",
		[]string{
			"runs utf8 tagged",
			"runs fast",
			"pipe",
			"line one\nline two",
		}, 0,
	)
}

func TestPowerShellDiscoveryHandlesPesterDescribeContextItHereStringsAndSubexpressions(t *testing.T) {
	seiAssertMatcher(t, IsPowerShellTestFile,
		[][2]string{
			{"tests/Storage.Tests.ps1", "tests/Storage.Tests.ps1"},
			{"tests/sync.tests.PS1", "tests/sync.tests.PS1"},
		},
		[][2]string{{"src/Storage.ps1", "src/Storage.ps1"}},
	)

	seiAssertDiscover(t, t.TempDir(), "Storage.Tests.ps1",
		"<#\n"+
			"  It 'inside block comment ignored' {}\n"+
			"#>\n"+
			"# It 'inside line comment ignored' {}\n"+
			"$raw = @'\n"+
			"It 'inside single here-string ignored' {}\n"+
			"'@\n"+
			"$interp = @\"\n"+
			"It \"inside double here-string ignored\" {}\n"+
			"\"@\n\n"+
			"Describe -Tag 'Unit', 'Fast' 'Storage' {\n"+
			"    $cfg = @{ It = { return 1 } }\n"+
			"    Context 'when online' {\n"+
			"        It 'reads bucket''s key' {\n"+
			"            $msg = \"val $($map[\"}\"]) and `$literal\"\n"+
			"            $msg | Should -Not -BeNullOrEmpty\n"+
			"        }\n"+
			"        It \"handles \"\"doubled\"\" quotes\" {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It -Skip:(-not $IsLinux) -ForEach $data.Items 'bound skip' {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It -Name:'colon bound' {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It -Name 'shared case' -Skip {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It 'deferred work' -Pending\n"+
			"    }\n\n"+
			"    context \"when offline\" {\n"+
			"        it \"shared case\" {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It \"handles $envName\" {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"        It $dynamicName {\n"+
			"            $true | Should -BeTrue\n"+
			"        }\n"+
			"    }\n"+
			"}\n\n"+
			"Describe -Fixture {\n"+
			"    It -Test { $true | Should -BeTrue } -Name 'trailing named test'\n"+
			"    It -Test { $true | Should -BeTrue } -Tag 'Unit', 'Fast' 'trailing positional'\n"+
			"    It -Test { $true | Should -BeTrue } -Name 'shared case'\n"+
			"} -Name 'NamedFixture'\n",
		DiscoverPowerShellTests, "powershell",
		[]string{
			"reads bucket's key",
			`handles "doubled" quotes`,
			"bound skip",
			"colon bound",
			"Storage > when online > shared case",
			"deferred work",
			"Storage > when offline > shared case",
			"trailing named test",
			"trailing positional",
			"NamedFixture > shared case",
		}, 2,
	)
}

func TestRDiscoveryHandlesTestthatDescribeItRawStringsAndKeywordArgs(t *testing.T) {
	seiAssertMatcher(t, IsRTestFile,
		[][2]string{
			{"tests/test-stats.R", "tests/test-stats.R"},
			{"tests/test_model.r", "tests/test_model.r"},
		},
		[][2]string{{"R/stats.R", "R/stats.R"}},
	)

	seiAssertDiscover(t, t.TempDir(), "test-stats.R",
		"# test_that('commented out ignored', {})\n"+
			"raw1 <- r\"(test_that(\"inside raw paren ignored\", {}))\"\n"+
			"raw2 <- R\"-[test_that(\"inside raw bracket ignored\", {})]-\"\n"+
			"test_that <- function(a, b) list(a, b)\n"+
			"obj$test_that('member call ignored', {})\n"+
			"otherpkg::it('other namespace ignored', {})\n"+
			"my.testthat::test_that('foreign prefix ignored', {})\n\n"+
			"test_that(\"computes mean\", {\n"+
			"  expect_equal(mean(c(1, 3)), 2)\n"+
			"})\n\n"+
			"testthat::test_that(code = { expect_true(TRUE) }, desc = \"handles keyword desc\")\n\n"+
			"testthat::describe(\"matrix()\", {\n"+
			"  it(\"transposes values\", {})\n"+
			"  it(\"shared case\", {})\n"+
			"  it(\"pending spec\")\n"+
			"})\n\n"+
			"describe(description = \"vector()\", {\n"+
			"  testthat::it(description = \"shared case\", code = {})\n"+
			"})\n\n"+
			"describe(desc = \"partial()\", {\n"+
			"  it(d = \"uses partial kw\", {})\n"+
			"  it(d = \"shared case\", {})\n"+
			"})\n\n"+
			"test_that(paste(\"dynamic\", idx), {})\n"+
			"it(dynamic_desc, {})\n",
		DiscoverRTests, "r",
		[]string{
			"computes mean",
			"handles keyword desc",
			"transposes values",
			"matrix() > shared case",
			"pending spec",
			"vector() > shared case",
			"uses partial kw",
			"partial() > shared case",
		}, 2,
	)
}

func TestVBNetDiscoveryHandlesXUnitNUnitMSTestInterpolatedStringsREMAndBrackets(t *testing.T) {
	seiAssertMatcher(t, IsVBNetTestFile,
		[][2]string{
			{"OrderTests.vb", "tests/OrderTests.vb"},
			{"order_test.VB", "tests/order_test.VB"},
		},
		[][2]string{
			{"Order.vb", "src/Order.vb"},
			{"TestHelper.vb", "tests/TestHelper.vb"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "OrderTests.vb", `' Single-quote comment: <Fact> Public Sub FakeFromComment()
''' XML doc comment: <Test> Public Sub FakeFromXmlDoc()
REM Statement-start REM comment: <TestMethod> Public Sub FakeFromRem()
#Region "Orders"
#If DEBUG Then
#Const MODE = 1
#End If

<Assembly: SomeAssemblyAttr()>
<Module: SomeModuleAttr()>

Public Interface IOrderContract
    <Fact>
    Sub FakeInterfaceMethod()
End Interface

Public MustInherit Class BaseOrderTests(Of T As Class)
    <Fact>
    Public MustOverride Sub FakeAbstractTest()

    Public Delegate Sub FakeDelegate()
    Public Declare Function FakeApi Lib "user32" () As Integer
End Class

Public Class OrderTests
    Private ReadOnly _created As Date = #1/1/2026#
    Private ReadOnly _banner As String = "multiline ""quoted""
<Fact>
Public Sub FakeInsideMultilineString()
End Sub"
    Private ReadOnly _interp As String = $"prefix {{escaped}} {If(True, "<Fact> Public Sub FakeInterp()", "x")} ""q""
<TestMethod>
Public Sub FakeInsideInterpolatedString()
End Sub"
    Private ReadOnly _isoFmt As String = $"{DateTime.UtcNow:yyyy-MM-dd'T'HH:mm:ss}"
    Private ReadOnly _hashFmt As String = $"{42:#0} #ok"
    Private ReadOnly _namedArg As String = $"{FormatItem(bar:="}")}"
    Private ReadOnly _ch As Char = "x"c
    Private ReadOnly _remVal As Integer = 10

    <Trait("Category", "Unit")>
    <Fact>
    Public Sub CalculatesTotal()
        Dim rem_val = 1 : REM inline rem after colon <Fact> Public Sub FakeAfterColonRem()
        Dim [End] = "not end"
        Dim [Class] = "not class"
        Dim [Sub] = "not sub"
        Dim singleLine = Sub() Console.WriteLine("ok")
        Dim multiLine = Sub(x As Integer)
            If x < 0 Then Exit Sub
            Console.WriteLine(x)
        End Sub
        Dim xmlLit = <Fact>fake</Fact>
        If _remVal < 20 Then
            Exit Sub
        End If
    End Sub

    <Xunit.TheoryAttribute>
    <InlineData(1)>
    <InlineData(2)>
    Public Async Function AppliesDiscountAsync(amount As Integer) As Task
        Dim fn = Function(v As Integer) As Integer()
            Return New Integer() {v}
        End Function
        Await Task.CompletedTask
    End Function

    <Trait("Tier", "Fast"),
     Global.NUnit.Framework.Test>
    Public Sub CommaMultilineAttribute()
    End Sub

    <
        Trait("Group", "Multi"),

        ' comment line inside attribute block
        Fact
    >
    Public Sub MultilineBracketedAttributeBlock()
    End Sub

    <Global.
     Xunit.
     Fact>
    Public Sub MultilineDottedAttribute()
    End Sub

    <Method:
     Fact>
    Public Sub MultilineTargetSpecifierAttribute()
    End Sub

    <TestCase(1)>
    <TestCase(2)>
    Public Sub StackedTestCasesDeduped(v As Integer)
    End Sub

    <TestCaseSource(NameOf(Cases))>
    Public Sub SourceDrivenCase(v As Integer)
    End Sub

    <Method: TestMethod>
    Public Sub _
        LineContinuedMethod()
    End Sub

    <Microsoft.VisualStudio.TestTools.UnitTesting.DataTestMethodAttribute>
    <DataRow("a")>
    Public Sub DataDrivenMsTest(x As String)
    End Sub

    Public Sub NonTestHelper()
    End Sub

    <Fact> : Public Sub NotAfterColon()
    End Sub

    Public Shared Operator +(a As OrderTests, b As OrderTests) As OrderTests
        Dim fake = <Fact>ignored</Fact>
        Return a
    End Operator

    Public Class NestedSpec
        <Fact>
        Public Sub [End]()
        End Sub
    End Class
End Class

Public Module OrderModuleTests
    <Test>
    Public Sub ModuleLevelTest()
    End Sub
End Module

Public Structure OrderStructTests
    <Fact>
    Public Sub StructLevelTest()
    End Sub
End Structure
#End Region
`,
		DiscoverVBNetTests, "vbnet",
		[]string{
			"OrderTests.CalculatesTotal",
			"OrderTests.AppliesDiscountAsync",
			"OrderTests.CommaMultilineAttribute",
			"OrderTests.MultilineBracketedAttributeBlock",
			"OrderTests.MultilineDottedAttribute",
			"OrderTests.MultilineTargetSpecifierAttribute",
			"OrderTests.StackedTestCasesDeduped",
			"OrderTests.SourceDrivenCase",
			"OrderTests.LineContinuedMethod",
			"OrderTests.DataDrivenMsTest",
			"OrderTests.NestedSpec.End",
			"OrderModuleTests.ModuleLevelTest",
			"OrderStructTests.StructLevelTest",
		}, 0,
	)

	// Termination safety on unclosed string, interpolated string, format spec, and attribute block at EOF
	seiAssertDiscover(t, tmpDir, "UnclosedTests.vb",
		"Public Class BrokenTests\n"+
			"  Private ReadOnly _badFmt As String = $\"{1:00\"\n"+
			"  <Fact>\n"+
			"  Public Sub AfterUnclosedFormatSpec()\n"+
			"  End Sub\n"+
			"  <Fact\n"+
			"  Dim s = $\"unclosed {1\n",
		DiscoverVBNetTests, "vbnet unclosed",
		[]string{"BrokenTests.AfterUnclosedFormatSpec"}, 0,
	)
}

func TestSQLDiscoveryHandlesPgTAPtSQLtDollarQuotesBracketIdentsAndComments(t *testing.T) {
	seiAssertMatcher(t, IsSQLTestFile,
		[][2]string{
			{"users_test.sql", "tests/users_test.sql"},
			{"test_orders.SQL", "tests/test_orders.SQL"},
		},
		[][2]string{
			{"001_schema.sql", "migrations/001_schema.sql"},
			{"helpers.sql", "tests/helpers.sql"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "users_test.sql", `-- Line comment: CREATE FUNCTION test_fake_comment() RETURNS SETOF TEXT AS $$ $$ LANGUAGE plpgsql;
/* Outer comment
   /* Nested comment: CREATE FUNCTION test_fake_nested() RETURNS SETOF TEXT AS $$ $$ LANGUAGE plpgsql; */
   CREATE OR REPLACE FUNCTION test_still_commented() RETURNS SETOF TEXT AS $$ $$ LANGUAGE plpgsql;
*/

CREATE FUNCTION helper_seed_users() RETURNS void AS $$
BEGIN
    PERFORM 1;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.test_creates_user() RETURNS SETOF TEXT AS $pgtap$
BEGIN
    -- Inside dollar-quoted body, inner DDL strings must be hidden
    EXECUTE 'CREATE FUNCTION test_fake_inside_dollar() RETURNS void AS ''SELECT 1'' LANGUAGE sql';
    RETURN NEXT ok(true, E'handles escaped \' quote and ''doubled'' quote');
END;
$pgtap$ LANGUAGE plpgsql;

CREATE FUNCTION "AuditSchema"."test_logs_""quoted""_event"() RETURNS SETOF TEXT AS $$
BEGIN
    RETURN NEXT pass('ok');
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION test_bare_name() RETURNS SETOF TEXT AS '
    CREATE FUNCTION test_fake_single_quote() RETURNS void LANGUAGE sql AS $inner$ SELECT 1 $inner$;
    SELECT ok(true);
' LANGUAGE sql;

SELECT ARRAY[ARRAY[1, 2]], ARRAY[']'], arr[idx[1]], doc['a]b'], '{}'::int[];
SELECT ARRAY[[']']];
SELECT ARRAY[['a'], ['b]c']];
SELECT ARRAY[
  ['a]b']
];
SELECT col$foo$bar FROM tbl;

CREATE FUNCTION public.test_after_arrays_and_dollar_ident() RETURNS SETOF TEXT AS $$
SELECT pass('ok');
$$ LANGUAGE sql;

SELECT ARRAY[1;
CREATE PROC [dbo].[test_after_unclosed_array] AS SELECT 1;

CREATE FUNCTION public.test_after_2d_array() RETURNS SETOF TEXT AS $$
SELECT pass('ok');
$$ LANGUAGE sql;

DROP FUNCTION IF EXISTS public.test_dropped();
ALTER FUNCTION public.test_creates_user() OWNER TO postgres;
GRANT CREATE ON SCHEMA public TO tester;
REVOKE CREATE ON SCHEMA public FROM tester;
GRANT EXECUTE ON FUNCTION public.test_creates_user() TO tester;
REVOKE EXECUTE ON FUNCTION public.test_creates_user() FROM tester;
`,
		DiscoverSQLTests, "pgtap",
		[]string{
			"public.test_creates_user",
			`AuditSchema.test_logs_"quoted"_event`,
			"test_bare_name",
			"public.test_after_arrays_and_dollar_ident",
			"dbo.test_after_unclosed_array",
			"public.test_after_2d_array",
		}, 0,
	)

	seiAssertDiscover(t, tmpDir, "test_orders.sql", `-- tSQLt suite
CREATE PROCEDURE [OrderTests].[SetUp]
AS
BEGIN
    SET NOCOUNT ON;
END;
GO

CREATE PROCEDURE [OrderTests].[helper_reset]
AS
BEGIN
    SELECT 1;
END;
GO

CREATE PROCEDURE [OrderTests].[test calculates total]
AS
BEGIN
    DECLARE @sql NVARCHAR(MAX) = N'CREATE PROCEDURE [OrderTests].[test fake inside N string] AS SELECT 1';
    EXEC sp_executesql @sql;
END;
GO

CREATE OR ALTER PROC [OrderTests].[test handles ]]bracket]] name]
AS
BEGIN
    EXEC tSQLt.AssertEquals 1, 1;
END;
GO

CREATE PROC dbo.TestAppliesTax
AS
BEGIN
    EXEC tSQLt.AssertEquals 10, 10;
END;
GO

DROP PROCEDURE [OrderTests].[test calculates total];
`,
		DiscoverSQLTests, "tsqlt",
		[]string{
			"OrderTests.test calculates total",
			"OrderTests.test handles ]bracket] name",
			"dbo.TestAppliesTax",
		}, 0,
	)

	seiAssertDiscover(t, tmpDir, "broken_test.sql",
		"SELECT [unclosed_bracket\n"+
			"CREATE PROC [dbo].[test_bracketed_after_unclosed] AS SELECT 1;\n"+
			"CREATE FUNCTION public.test_after_unclosed_bracket() RETURNS SETOF TEXT AS $$ SELECT pass('ok'); $$ LANGUAGE sql;\n"+
			"/* unclosed /* nested\n"+
			"$$ unclosed dollar quote",
		DiscoverSQLTests, "sql unclosed",
		[]string{
			"dbo.test_bracketed_after_unclosed",
			"public.test_after_unclosed_bracket",
		}, 0,
	)

	seiAssertDiscover(t, tmpDir, "eof_bracket_test.sql", "SELECT [eof_bracket", DiscoverSQLTests, "sql eof_bracket", []string{}, 0)
}

func TestCOBOLDiscoveryHandlesCobolcheckTestsuitesTestcasesFixedAndFreeComments(t *testing.T) {
	seiAssertMatcher(t, IsCOBOLTestFile,
		[][2]string{
			{"payroll_test.cbl", "tests/payroll_test.cbl"},
			{"TEST_LEDGER.COB", "tests/TEST_LEDGER.COB"},
			{"payroll.cut", "tests/payroll.cut"},
		},
		[][2]string{
			{"payroll.cbl", "src/payroll.cbl"},
			{"ledger.cob", "src/ledger.cob"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "payroll.cut", `      * Fixed-format col-7 star comment: TESTCASE 'fake col7 star'
000010* Fixed-format numbered col-7 star comment: TESTCASE 'fake num star'
000020/ Fixed-format col-7 slash comment: TESTCASE 'fake num slash'
000030D Fixed-format col-7 upper debug line: TESTCASE 'fake debug upper'
      D Fixed-format col-7 space-prefixed debug line: TESTCASE 'fake debug space'
      d Fixed-format col-7 lower debug line: TESTCASE 'fake debug lower'
*> Free-format comment: TESTCASE "fake free comment"
   * Leading star comment: TESTCASE 'fake leading star'

       TESTSUITE "Hourly Payroll"
000100     TESTCASE 'calculates regular pay'
           MOVE 40 TO WS-HOURS
           DISPLAY "TESTCASE 'fake inside display string'"
           MOVE TESTCASE TO WS-OTHER
           PERFORM CALC-PAY *> inline comment TESTCASE 'fake inline'
           EXPECT WS-PAY TO BE 800

000200     TESTCASE "handles ""overtime"" rate"
           PERFORM CALC-PAY. TESTCASE 'after period on same line'
           EXPECT WS-PAY TO BE 800. TESTCASE 'after numeric period'
100-CALC.  TESTCASE 'after numbered paragraph'
  0100     TESTCASE 'right-padded sequence'
0100       TESTCASE 'left-padded sequence'
      DISPLAY 'setup'. TESTCASE 'after six-space display'
      data-init. TESTCASE 'after six-space label'

       TESTCASE 'handles zero hours'

       TESTSUITE "Salaried Payroll"
           TESTCASE 'handles zero hours'
           TESTCASE 'handles ''bonuses'''
           TESTCASE WS-DYNAMIC-CASE-NAME
           TESTCASE.
           TESTCASE
               MOVE 1 TO WS-HOURS.

       TESTSUITE
      * comment between TESTSUITE and title
           "Multiline Suite"
           TESTCASE
               *> comment between TESTCASE and title
               "handles zero hours"
           TESTCASE
               "handles multiline declaration"
`,
		DiscoverCOBOLTests, "cobol",
		[]string{
			"calculates regular pay",
			`handles "overtime" rate`,
			"after period on same line",
			"after numeric period",
			"after numbered paragraph",
			"right-padded sequence",
			"left-padded sequence",
			"after six-space display",
			"after six-space label",
			"Hourly Payroll > handles zero hours",
			"Salaried Payroll > handles zero hours",
			"handles 'bonuses'",
			"Multiline Suite > handles zero hours",
			"handles multiline declaration",
		}, 1,
	)

	seiAssertDiscover(t, tmpDir, "unclosed.cut", "TESTCASE \"unterminated literal\n", DiscoverCOBOLTests, "cobol unclosed", []string{"unterminated literal"}, 0)
}

func TestTerraformDiscoveryHandlesHCLJSONTofutestHeredocsAndInterpolations(t *testing.T) {
	seiAssertMatcher(t, IsTerraformTestFile,
		[][2]string{
			{"network.tftest.hcl", "tests/network.tftest.hcl"},
			{"network.tftest.json", "tests/network.tftest.json"},
			{"storage.tofutest.hcl", "tests/storage.tofutest.hcl"},
			{"STORAGE.TOFUTEST.JSON", "tests/STORAGE.TOFUTEST.JSON"},
		},
		[][2]string{
			{"main.tf", "main.tf"},
			{"config.hcl", "config.hcl"},
			{"vars.json", "vars.json"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "network.tftest.hcl", "\ufeff"+`# Hash comment: run "fake_hash" {}
// Slash comment: run "fake_slash" {}
/* Block comment:
   run "fake_block" {}
*/

variables {
  run = "not_a_block"
  note = "escaped $${not_interp} %%{not_dir} ${join(",", ["run \"fake\" {}", "{}"])} %{ if true }ok%{ endif }"
  doc = <<EOF
run "fake_heredoc" {}
EOF
  indented_doc = <<-INDENT
    run "fake_indented_heredoc" {}
  INDENT
}

mock_provider "aws" {
  override_resource {
    target = aws_vpc.main
  }
}

run "valid_plan" {
  command = plan

  assert {
    condition     = output.vpc_id != ""
    error_message = "expected vpc id"
  }
}

run unquoted-plan-check /* inline comment */ {
  command = apply
}

run "handles \"quoted\" \u0041 label" {} run "inline_second" {}
`,
		DiscoverTerraformTests, "terraform HCL",
		[]string{
			"valid_plan",
			"unquoted-plan-check",
			`handles "quoted" A label`,
			"inline_second",
		}, 0,
	)

	// JSON object form (insertion order must be preserved!)
	seiAssertDiscover(t, tmpDir, "vpc.tftest.json",
		"\ufeff{\n"+
			"  \"variables\": {\"region\": \"us-east-1\"},\n"+
			"  \"mock_provider\": {\"aws\": {}},\n"+
			"  \"run\": {\n"+
			"    \"creates_vpc\": {\"command\": \"plan\"},\n"+
			"    \"tags_subnets\": {\"command\": \"apply\"}\n"+
			"  }\n"+
			"}\n",
		DiscoverTerraformTests, "terraform JSON obj",
		[]string{"creates_vpc", "tags_subnets"}, 0,
	)

	// Also verify DiscoverTerraformTestsSource handles JSON object directly
	srcObjRes := DiscoverTerraformTestsSource(`{"run":{"alpha":{},"beta":{},"gamma":{}}}`)
	seiAssertEqualSlice(t, "terraform source JSON obj", srcObjRes.LiteralTests, []string{"alpha", "beta", "gamma"})

	// JSON canonical ordered list form (.tofutest.json)
	seiAssertDiscover(t, tmpDir, "ordered.tofutest.json",
		"{\n"+
			"  \"override_module\": {},\n"+
			"  \"run\": [\n"+
			"    {\"setup_state\": {\"command\": \"apply\"}},\n"+
			"    {\"verify_outputs\": {\"command\": \"plan\"}}\n"+
			"  ]\n"+
			"}\n",
		DiscoverTerraformTests, "terraform JSON list",
		[]string{"setup_state", "verify_outputs"}, 0,
	)

	// Invalid JSON reports parse_error cleanly (streaming decoder edge cases)
	badJSON := filepath.Join(tmpDir, "broken.tftest.json")
	seiWriteFile(t, badJSON, `{"run": [}`)
	badRes, err := DiscoverTerraformTests(badJSON)
	if err != nil {
		t.Fatalf("DiscoverTerraformTests bad JSON: %v", err)
	}
	seiAssertEqualSlice(t, "terraform bad JSON", badRes.LiteralTests, []string{})
	if !strings.Contains(badRes.ParseError, "invalid JSON") {
		t.Fatalf("expected invalid JSON parse_error, got %q", badRes.ParseError)
	}
	for _, malformed := range []string{
		"",
		"   \n\t ",
		`{"run": {"ok": {}}} trailing`,
		`[1, 2] extra`,
		`[1, 2`,
		`{"run": {"ok": {}}, "variables": {bad}}`,
		`{"run": {"ok": 1,}}`,
		`{"run": {"ok": {}}`,
	} {
		mRes := tfDiscoverJSON(malformed)
		seiAssertEqualSlice(t, "terraform malformed JSON", mRes.LiteralTests, []string{})
		if !strings.Contains(mRes.ParseError, "invalid JSON") {
			t.Fatalf("expected invalid JSON parse_error on %q, got %q", malformed, mRes.ParseError)
		}
	}
	// Duplicate "run" key uses last occurrence; non-object items in "run" array are skipped cleanly
	dupRunRes := tfDiscoverJSON(`{"run":{"old":{}},"variables":{"k":"v"},"run":[{"first":{}},123,{"second":{},"second":{}}]}`)
	if dupRunRes.ParseError != "" {
		t.Fatalf("unexpected parse_error on duplicate run JSON: %q", dupRunRes.ParseError)
	}
	seiAssertEqualSlice(t, "terraform duplicate run JSON", dupRunRes.LiteralTests, []string{"first", "second"})

	// Top-level non-object JSON returns empty test list cleanly without crashing
	for idxCase, payload := range []string{"[1, 2]", `"hello"`, "null"} {
		seiAssertDiscover(t, tmpDir, "non_obj_"+string(rune('0'+idxCase))+".tftest.json", payload, DiscoverTerraformTests, "terraform non-obj", []string{}, 0)
	}

	// EOF termination safety on unclosed heredoc, string interpolation, and block comment
	seiAssertDiscover(t, tmpDir, "unclosed.tofutest.hcl",
		"run \"before_unclosed\" {}\n"+
			"variables {\n"+
			"  x = \"${\"unclosed\n"+
			"  y = <<EOF\n"+
			"run \"never_reached\" {}\n",
		DiscoverTerraformTests, "terraform unclosed",
		[]string{"before_unclosed"}, 0,
	)
}

func TestRegoDiscoveryHandlesV0V1RulesHelpersRawAndTemplateStrings(t *testing.T) {
	seiAssertMatcher(t, IsRegoTestFile,
		[][2]string{
			{"authz_test.rego", "policy/authz_test.rego"},
			{"RBAC_TEST.REGO", "policy/RBAC_TEST.REGO"},
		},
		[][2]string{
			{"authz.rego", "policy/authz.rego"},
			{"test_helpers.rego", "policy/test_helpers.rego"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "authz_test.rego", "\ufeff"+
		"# Comment: test_fake_comment if { true }\n"+
		"package test_authz_pkg\n\n"+
		"import rego.v1\n"+
		"import data.test_helpers\n\n"+
		"default test_incremental := false\n\n"+
		"# Skipped non-test / partial / function / todo rules\n"+
		"todo_test_pending if {\n"+
		"    true\n"+
		"}\n\n"+
		"Test_WrongCase if {\n"+
		"    true\n"+
		"}\n\n"+
		"helper_rule if {\n"+
		"    true\n"+
		"}\n\n"+
		"helper_ok if\n"+
		"    test_flag == true\n\n"+
		"helper_assign if\n"+
		"    test_unify = true\n\n"+
		"test_helper_fn(x) if {\n"+
		"    x > 0\n"+
		"}\n\n"+
		"test_partial_obj[k] := v if {\n"+
		"    k := \"a\"\n"+
		"    v := 1\n"+
		"}\n\n"+
		"test_partial_set contains item if {\n"+
		"    item := \"ok\"\n"+
		"}\n\n"+
		"test_ref.nested := true\n\n"+
		"# Discovered complete zero-arg test_* rules (v0 and v1)\n"+
		"test_v0_block {\n"+
		"    msg := \"quoted \\\"test_fake_str { true }\\\"\"\n"+
		"    raw := `\n"+
		"test_fake_raw { true }\n"+
		"`\n"+
		"    lit_brace := $\"literal \\{ brace\"\n"+
		"    esc_bs := $\"escaped \\\\{\"}\"}\"\n"+
		"    raw_lit_brace := $`literal \\{ brace`\n"+
		"    win_path := $`C:\\path\\`\n"+
		"    set_tmpl := $\"val: {{\"{\"}}\"\n"+
		"    raw_set_tmpl := $`val: {{`{`}}`\n"+
		"    tmpl := $\"prefix {sprintf(\"%s\", [\"test_fake_tmpl { true }\"])}\"\n"+
		"    raw_tmpl := $`raw {\n"+
		"        # comment inside interp\n"+
		"        \"test_fake_raw_tmpl { true }\"\n"+
		"    }\n"+
		"test_fake_raw_tmpl_line { true }\n"+
		"`\n"+
		"    10 / 2 == 5\n"+
		"}\n\n"+
		"test_outer if\n"+
		"    test_expected == data.authz.actual\n\n"+
		"test_v0_assign_eq = true {\n"+
		"    true\n"+
		"}\n\n"+
		"test_v1_if if {\n"+
		"    every x in [1, 2] {\n"+
		"        x > 0\n"+
		"    }\n"+
		"}\n\n"+
		"test_v1_assign := true if {\n"+
		"    true\n"+
		"}\n\n"+
		"test_v1_single_line if true\n\n"+
		"test_multiline_head\n"+
		"if {\n"+
		"    true\n"+
		"}\n\n"+
		"test_incremental if {\n"+
		"    true\n"+
		"}\n\n"+
		"test_incremental if {\n"+
		"    false\n"+
		"}\n\n"+
		"test_semi_a if { true }; test_semi_b if { true }\n",
		DiscoverRegoTests, "rego",
		[]string{
			"test_v0_block",
			"test_outer",
			"test_v0_assign_eq",
			"test_v1_if",
			"test_v1_assign",
			"test_v1_single_line",
			"test_multiline_head",
			"test_incremental",
			"test_semi_a",
			"test_semi_b",
		}, 0,
	)

	seiAssertDiscover(t, tmpDir, "unclosed_test.rego",
		"test_before_eof if { true }\n"+
			"bad := $`unclosed { \"x\n"+
			"test_hidden if { true }\n",
		DiscoverRegoTests, "rego unclosed",
		[]string{"test_before_eof"}, 0,
	)
}

func TestHelmDiscoveryHandlesUnittestSuitesMultidocBlockScalarsAndNestedKeys(t *testing.T) {
	seiAssertMatcher(t, IsHelmTestFile,
		[][2]string{
			{"deployment_test.yaml", "tests/deployment_test.yaml"},
			{"SERVICE_TEST.YML", "tests/SERVICE_TEST.YML"},
		},
		[][2]string{
			{"values.yaml", "values.yaml"},
			{"deployment.yml", "templates/deployment.yml"},
			{"test_helper.yaml", "tests/test_helper.yaml"},
		},
	)

	tmpDir := t.TempDir()
	seiAssertDiscover(t, tmpDir, "deployment_test.yaml", "\ufeff"+`# Helm unittest multi-doc suite
suite: Deployment Suite # trailing comment
templates:
  - deployment.yaml
values:
  - "outside multiline
    tests:
      - it: fake inside outside seq quote"
  - |
    tests:
      - it: fake inside outside seq block
  -
    "next line outside quote
    tests:
      - it: fake inside next line outside quote"
  -
    {
      tests: fake inside next line outside flow
    }
tests:
  - it: renders app#1 cleanly # inline comment
    set:
      it: nested map key must be ignored
      rawConfig: |
        # inside block scalar
        - it: fake inside block scalar
        tests:
          - it: fake nested tests
      nextLineDouble:
        "line one
        ---#not-a-doc-marker
          - it: fake inside next-line double quote"
      nextLineSingle:
        'line one
          - it: fake inside next-line single quote'
      nextLineFlow:
        {
          it: fake inside next-line flow map
        }
      flowApostrophe: { note: Bob's service }
      flowInch: { label: 5" pipe }
      allowedRoles: [
        admin, # comment with } and '
        user's-role
      ]
      nestedSeq:
        - "nested seq multiline
          - it: fake inside nested seq quote"
        - |
          - it: fake inside nested seq block
    asserts:
      - equal:
          path: data.note
          value: "line one
            - it: fake inside multiline double quote"
      - equal:
          path: data.flow
          value: {
            it: fake inside multiline flow map
          }

  - set:
      replicas: 3
    it: "sets \"replicas\" \u0041 and folds
      multiline double quote"

  -
    it: 'handles ''single'' quotes and
      multiline single quote'

  - it: !!str &shared >-
      folds block scalar
      description

  - it:
      next line scalar title

  - it: shared duplicate title
---
tests:
- it: zero-indented first test
- set:
    enabled: true
  it: shared duplicate title
suite: Service Suite
---
suite: Flow Suite
tests: [
  {it: "renders flow double"},
  {set: {it: "nested flow ignored", replicas: 2}, 'it': 'renders ''single'' flow'},
  {"it":"json style flow"},
  {it: shared duplicate title}
]
---
tests:
  - {it: "block seq flow item", asserts: [{equal: {it: "nested ignored"}}]}
---
tests:
  [{it: next line flow item}]
---
suite: Empty Suite
tests: []
...
`,
		DiscoverHelmTests, "helm",
		[]string{
			"renders app#1 cleanly",
			`sets "replicas" A and folds multiline double quote`,
			"handles 'single' quotes and multiline single quote",
			"folds block scalar description",
			"next line scalar title",
			"Deployment Suite > shared duplicate title",
			"zero-indented first test",
			"Service Suite > shared duplicate title",
			"renders flow double",
			"renders 'single' flow",
			"json style flow",
			"Flow Suite > shared duplicate title",
			"block seq flow item",
			"next line flow item",
		}, 0,
	)

	// Malformed YAML with unterminated quotes fails closed with a ParseError without panicking.
	unclosedPath := filepath.Join(tmpDir, "unclosed_test.yml")
	seiWriteFile(t, unclosedPath,
		"tests:\n"+
			"  - it: valid before eof\n"+
			"    set:\n"+
			"      bad: \"unterminated quote\n"+
			"  - it: swallowed by unclosed quote\n",
	)
	unclosedGot, unclosedErr := DiscoverHelmTests(unclosedPath)
	if unclosedErr != nil {
		t.Fatalf("helm unclosed unexpected I/O err: %v", unclosedErr)
	}
	if unclosedGot.ParseError == "" {
		t.Errorf("helm unclosed expected non-empty ParseError on malformed YAML, got %+v", unclosedGot)
	}

	// Flow mappings with standard YAML mapping separators
	seiAssertDiscover(t, tmpDir, "compact_flow_test.yaml",
		"tests:\n"+
			"  - {set: {replicas: 2}, it: \"renders compact flow\"}\n"+
			"---\n"+
			"tests: [{asserts: [{equal: {path: spec.replicas, value: 2}}], it: \"first\"}, {it: \"second\"}]\n",
		DiscoverHelmTests, "helm compact flow",
		[]string{
			"renders compact flow",
			"first",
			"second",
		}, 0,
	)
}

func TestScriptingEnterpriseIaCRejectsSymlinksAndOversizedFiles(t *testing.T) {
	type parserCase struct {
		name     string
		filename string
		discover func(string) (DiscoveredFileTests, error)
	}
	cases := []parserCase{
		{"bats", "a.bats", DiscoverBatsTests},
		{"powershell", "A.Tests.ps1", DiscoverPowerShellTests},
		{"r", "test-a.R", DiscoverRTests},
		{"vbnet", "ATests.vb", DiscoverVBNetTests},
		{"sql", "a_test.sql", DiscoverSQLTests},
		{"cobol", "a.cut", DiscoverCOBOLTests},
		{"terraform", "a.tftest.hcl", DiscoverTerraformTests},
		{"rego", "a_test.rego", DiscoverRegoTests},
		{"helm", "a_test.yaml", DiscoverHelmTests},
	}

	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "real_target.txt")
	seiWriteFile(t, realFile, "hello\n")

	// Symlink rejection across all 9 parsers (skip only if OS denies symlink creation)
	if runtime.GOOS != "windows" {
		for _, tc := range cases {
			linkPath := filepath.Join(tmpDir, "link_"+tc.filename)
			if err := os.Symlink(realFile, linkPath); err != nil {
				t.Fatalf("symlink %s: %v", tc.name, err)
			}
			if _, err := tc.discover(linkPath); err == nil {
				t.Errorf("%s: expected symlink rejection error, got nil", tc.name)
			}
		}
	}

	// Oversized file (> MaxParserReadBytes) rejection across all 9 parsers
	bigFile := filepath.Join(tmpDir, "oversized_payload")
	tpCreateOversizedFile(t, bigFile)

	for _, tc := range cases {
		if _, err := tc.discover(bigFile); err == nil {
			t.Errorf("%s: expected oversized file error, got nil", tc.name)
		}
	}
}
