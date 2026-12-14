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
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestBatsDiscoveryHandlesQuotedTagsHeredocsCommentsAndDynamicTitles(t *testing.T) {
	if !IsBatsTestFile("tests/cli.bats", "tests/cli.bats") {
		t.Fatalf("expected cli.bats to match")
	}
	if IsBatsTestFile("tests/cli.sh", "tests/cli.sh") || IsBatsTestFile("tests/cli.BATS", "tests/cli.BATS") {
		t.Fatalf("expected non-.bats files not to match")
	}

	tmpDir := t.TempDir()
	batsFile := filepath.Join(tmpDir, "cli.bats")
	seiWriteFile(t, batsFile,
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
	)

	found, err := DiscoverBatsTests(batsFile)
	if err != nil {
		t.Fatalf("DiscoverBatsTests: %v", err)
	}
	want := []string{
		"prints version",
		"handles single quotes",
		"runs tagged suite",
		"runs quoted tags",
		"var tag",
		"cmd tag",
		"ansi\tcontrol\nline",
		"after double dollar paren",
	}
	seiAssertEqualSlice(t, "bats literal_tests", found.LiteralTests, want)
	if found.DynamicCount != 5 {
		t.Fatalf("bats dynamic_count = %d, want 5", found.DynamicCount)
	}
}

func TestPowerShellDiscoveryHandlesPesterDescribeContextItHereStringsAndSubexpressions(t *testing.T) {
	if !IsPowerShellTestFile("tests/Storage.Tests.ps1", "tests/Storage.Tests.ps1") {
		t.Fatalf("expected Storage.Tests.ps1 to match")
	}
	if !IsPowerShellTestFile("tests/sync.tests.PS1", "tests/sync.tests.PS1") {
		t.Fatalf("expected case-insensitive .tests.ps1 to match")
	}
	if IsPowerShellTestFile("src/Storage.ps1", "src/Storage.ps1") {
		t.Fatalf("expected non-test .ps1 not to match")
	}

	tmpDir := t.TempDir()
	psFile := filepath.Join(tmpDir, "Storage.Tests.ps1")
	seiWriteFile(t, psFile,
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
	)

	found, err := DiscoverPowerShellTests(psFile)
	if err != nil {
		t.Fatalf("DiscoverPowerShellTests: %v", err)
	}
	want := []string{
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
	}
	seiAssertEqualSlice(t, "powershell literal_tests", found.LiteralTests, want)
	if found.DynamicCount != 2 {
		t.Fatalf("powershell dynamic_count = %d, want 2", found.DynamicCount)
	}
}

func TestRDiscoveryHandlesTestthatDescribeItRawStringsAndKeywordArgs(t *testing.T) {
	if !IsRTestFile("tests/test-stats.R", "tests/test-stats.R") {
		t.Fatalf("expected test-stats.R to match")
	}
	if !IsRTestFile("tests/test_model.r", "tests/test_model.r") {
		t.Fatalf("expected test_model.r to match")
	}
	if IsRTestFile("R/stats.R", "R/stats.R") {
		t.Fatalf("expected stats.R not to match")
	}

	tmpDir := t.TempDir()
	rFile := filepath.Join(tmpDir, "test-stats.R")
	seiWriteFile(t, rFile,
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
	)

	found, err := DiscoverRTests(rFile)
	if err != nil {
		t.Fatalf("DiscoverRTests: %v", err)
	}
	want := []string{
		"computes mean",
		"handles keyword desc",
		"transposes values",
		"matrix() > shared case",
		"pending spec",
		"vector() > shared case",
		"uses partial kw",
		"partial() > shared case",
	}
	seiAssertEqualSlice(t, "r literal_tests", found.LiteralTests, want)
	if found.DynamicCount != 2 {
		t.Fatalf("r dynamic_count = %d, want 2", found.DynamicCount)
	}
}

func TestVBNetDiscoveryHandlesXUnitNUnitMSTestInterpolatedStringsREMAndBrackets(t *testing.T) {
	if !IsVBNetTestFile("OrderTests.vb", "tests/OrderTests.vb") {
		t.Fatalf("expected OrderTests.vb to match")
	}
	if !IsVBNetTestFile("order_test.VB", "tests/order_test.VB") {
		t.Fatalf("expected order_test.VB to match")
	}
	if IsVBNetTestFile("Order.vb", "src/Order.vb") || IsVBNetTestFile("TestHelper.vb", "tests/TestHelper.vb") {
		t.Fatalf("expected non-test .vb files not to match")
	}

	tmpDir := t.TempDir()
	vbFile := filepath.Join(tmpDir, "OrderTests.vb")
	seiWriteFile(t, vbFile, `' Single-quote comment: <Fact> Public Sub FakeFromComment()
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
`)

	res, err := DiscoverVBNetTests(vbFile)
	if err != nil {
		t.Fatalf("DiscoverVBNetTests: %v", err)
	}
	if res.DynamicCount != 0 {
		t.Fatalf("vbnet dynamic_count = %d, want 0", res.DynamicCount)
	}
	want := []string{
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
	}
	seiAssertEqualSlice(t, "vbnet literal_tests", res.LiteralTests, want)

	// Termination safety on unclosed string, interpolated string, format spec, and attribute block at EOF
	unclosed := filepath.Join(tmpDir, "UnclosedTests.vb")
	seiWriteFile(t, unclosed,
		"Public Class BrokenTests\n"+
			"  Private ReadOnly _badFmt As String = $\"{1:00\"\n"+
			"  <Fact>\n"+
			"  Public Sub AfterUnclosedFormatSpec()\n"+
			"  End Sub\n"+
			"  <Fact\n"+
			"  Dim s = $\"unclosed {1\n",
	)
	unclosedRes, err := DiscoverVBNetTests(unclosed)
	if err != nil {
		t.Fatalf("DiscoverVBNetTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "vbnet unclosed", unclosedRes.LiteralTests, []string{"BrokenTests.AfterUnclosedFormatSpec"})
}

func TestSQLDiscoveryHandlesPgTAPtSQLtDollarQuotesBracketIdentsAndComments(t *testing.T) {
	if !IsSQLTestFile("users_test.sql", "tests/users_test.sql") {
		t.Fatalf("expected users_test.sql to match")
	}
	if !IsSQLTestFile("test_orders.SQL", "tests/test_orders.SQL") {
		t.Fatalf("expected test_orders.SQL to match")
	}
	if IsSQLTestFile("001_schema.sql", "migrations/001_schema.sql") || IsSQLTestFile("helpers.sql", "tests/helpers.sql") {
		t.Fatalf("expected non-test .sql files not to match")
	}

	tmpDir := t.TempDir()
	pgtapFile := filepath.Join(tmpDir, "users_test.sql")
	seiWriteFile(t, pgtapFile, `-- Line comment: CREATE FUNCTION test_fake_comment() RETURNS SETOF TEXT AS $$ $$ LANGUAGE plpgsql;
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
`)

	pgRes, err := DiscoverSQLTests(pgtapFile)
	if err != nil {
		t.Fatalf("DiscoverSQLTests pgTAP: %v", err)
	}
	if pgRes.DynamicCount != 0 {
		t.Fatalf("pgtap dynamic_count = %d, want 0", pgRes.DynamicCount)
	}
	seiAssertEqualSlice(t, "pgtap literal_tests", pgRes.LiteralTests, []string{
		"public.test_creates_user",
		`AuditSchema.test_logs_"quoted"_event`,
		"test_bare_name",
		"public.test_after_arrays_and_dollar_ident",
		"dbo.test_after_unclosed_array",
		"public.test_after_2d_array",
	})

	tsqltFile := filepath.Join(tmpDir, "test_orders.sql")
	seiWriteFile(t, tsqltFile, `-- tSQLt suite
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
`)

	tsqlRes, err := DiscoverSQLTests(tsqltFile)
	if err != nil {
		t.Fatalf("DiscoverSQLTests tSQLt: %v", err)
	}
	if tsqlRes.DynamicCount != 0 {
		t.Fatalf("tsqlt dynamic_count = %d, want 0", tsqlRes.DynamicCount)
	}
	seiAssertEqualSlice(t, "tsqlt literal_tests", tsqlRes.LiteralTests, []string{
		"OrderTests.test calculates total",
		"OrderTests.test handles ]bracket] name",
		"dbo.TestAppliesTax",
	})

	unclosed := filepath.Join(tmpDir, "broken_test.sql")
	seiWriteFile(t, unclosed,
		"SELECT [unclosed_bracket\n"+
			"CREATE PROC [dbo].[test_bracketed_after_unclosed] AS SELECT 1;\n"+
			"CREATE FUNCTION public.test_after_unclosed_bracket() RETURNS SETOF TEXT AS $$ SELECT pass('ok'); $$ LANGUAGE sql;\n"+
			"/* unclosed /* nested\n"+
			"$$ unclosed dollar quote",
	)
	unclosedRes, err := DiscoverSQLTests(unclosed)
	if err != nil {
		t.Fatalf("DiscoverSQLTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "sql unclosed", unclosedRes.LiteralTests, []string{
		"dbo.test_bracketed_after_unclosed",
		"public.test_after_unclosed_bracket",
	})

	eofBracket := filepath.Join(tmpDir, "eof_bracket_test.sql")
	seiWriteFile(t, eofBracket, "SELECT [eof_bracket")
	eofRes, err := DiscoverSQLTests(eofBracket)
	if err != nil {
		t.Fatalf("DiscoverSQLTests eof_bracket: %v", err)
	}
	seiAssertEqualSlice(t, "sql eof_bracket", eofRes.LiteralTests, []string{})
}

func TestCOBOLDiscoveryHandlesCobolcheckTestsuitesTestcasesFixedAndFreeComments(t *testing.T) {
	if !IsCOBOLTestFile("payroll_test.cbl", "tests/payroll_test.cbl") {
		t.Fatalf("expected payroll_test.cbl to match")
	}
	if !IsCOBOLTestFile("TEST_LEDGER.COB", "tests/TEST_LEDGER.COB") {
		t.Fatalf("expected TEST_LEDGER.COB to match")
	}
	if !IsCOBOLTestFile("payroll.cut", "tests/payroll.cut") {
		t.Fatalf("expected payroll.cut to match")
	}
	if IsCOBOLTestFile("payroll.cbl", "src/payroll.cbl") || IsCOBOLTestFile("ledger.cob", "src/ledger.cob") {
		t.Fatalf("expected non-test cobol files not to match")
	}

	tmpDir := t.TempDir()
	cutFile := filepath.Join(tmpDir, "payroll.cut")
	seiWriteFile(t, cutFile, `      * Fixed-format col-7 star comment: TESTCASE 'fake col7 star'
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
`)

	res, err := DiscoverCOBOLTests(cutFile)
	if err != nil {
		t.Fatalf("DiscoverCOBOLTests: %v", err)
	}
	want := []string{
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
	}
	seiAssertEqualSlice(t, "cobol literal_tests", res.LiteralTests, want)
	if res.DynamicCount != 1 {
		t.Fatalf("cobol dynamic_count = %d, want 1", res.DynamicCount)
	}

	unclosed := filepath.Join(tmpDir, "unclosed.cut")
	seiWriteFile(t, unclosed, "TESTCASE \"unterminated literal\n")
	unclosedRes, err := DiscoverCOBOLTests(unclosed)
	if err != nil {
		t.Fatalf("DiscoverCOBOLTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "cobol unclosed", unclosedRes.LiteralTests, []string{"unterminated literal"})
}

func TestTerraformDiscoveryHandlesHCLJSONTofutestHeredocsAndInterpolations(t *testing.T) {
	if !IsTerraformTestFile("network.tftest.hcl", "tests/network.tftest.hcl") {
		t.Fatalf("expected network.tftest.hcl to match")
	}
	if !IsTerraformTestFile("network.tftest.json", "tests/network.tftest.json") {
		t.Fatalf("expected network.tftest.json to match")
	}
	if !IsTerraformTestFile("storage.tofutest.hcl", "tests/storage.tofutest.hcl") {
		t.Fatalf("expected storage.tofutest.hcl to match")
	}
	if !IsTerraformTestFile("STORAGE.TOFUTEST.JSON", "tests/STORAGE.TOFUTEST.JSON") {
		t.Fatalf("expected STORAGE.TOFUTEST.JSON to match")
	}
	if IsTerraformTestFile("main.tf", "main.tf") ||
		IsTerraformTestFile("config.hcl", "config.hcl") ||
		IsTerraformTestFile("vars.json", "vars.json") {
		t.Fatalf("expected non-test terraform files not to match")
	}

	tmpDir := t.TempDir()
	hclFile := filepath.Join(tmpDir, "network.tftest.hcl")
	seiWriteFile(t, hclFile, "\ufeff"+`# Hash comment: run "fake_hash" {}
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
`)

	hclRes, err := DiscoverTerraformTests(hclFile)
	if err != nil {
		t.Fatalf("DiscoverTerraformTests HCL: %v", err)
	}
	if hclRes.ParseError != "" {
		t.Fatalf("unexpected parse_error: %q", hclRes.ParseError)
	}
	if hclRes.DynamicCount != 0 {
		t.Fatalf("terraform dynamic_count = %d, want 0", hclRes.DynamicCount)
	}
	seiAssertEqualSlice(t, "terraform HCL", hclRes.LiteralTests, []string{
		"valid_plan",
		"unquoted-plan-check",
		`handles "quoted" A label`,
		"inline_second",
	})

	// JSON object form (insertion order must be preserved!)
	jsonObj := filepath.Join(tmpDir, "vpc.tftest.json")
	seiWriteFile(t, jsonObj,
		"\ufeff{\n"+
			"  \"variables\": {\"region\": \"us-east-1\"},\n"+
			"  \"mock_provider\": {\"aws\": {}},\n"+
			"  \"run\": {\n"+
			"    \"creates_vpc\": {\"command\": \"plan\"},\n"+
			"    \"tags_subnets\": {\"command\": \"apply\"}\n"+
			"  }\n"+
			"}\n",
	)
	objRes, err := DiscoverTerraformTests(jsonObj)
	if err != nil {
		t.Fatalf("DiscoverTerraformTests JSON obj: %v", err)
	}
	if objRes.ParseError != "" {
		t.Fatalf("unexpected JSON obj parse_error: %q", objRes.ParseError)
	}
	seiAssertEqualSlice(t, "terraform JSON obj", objRes.LiteralTests, []string{"creates_vpc", "tags_subnets"})

	// Also verify DiscoverTerraformTestsSource handles JSON object directly
	srcObjRes := DiscoverTerraformTestsSource(`{"run":{"alpha":{},"beta":{},"gamma":{}}}`)
	seiAssertEqualSlice(t, "terraform source JSON obj", srcObjRes.LiteralTests, []string{"alpha", "beta", "gamma"})

	// JSON canonical ordered list form (.tofutest.json)
	jsonList := filepath.Join(tmpDir, "ordered.tofutest.json")
	seiWriteFile(t, jsonList,
		"{\n"+
			"  \"override_module\": {},\n"+
			"  \"run\": [\n"+
			"    {\"setup_state\": {\"command\": \"apply\"}},\n"+
			"    {\"verify_outputs\": {\"command\": \"plan\"}}\n"+
			"  ]\n"+
			"}\n",
	)
	listRes, err := DiscoverTerraformTests(jsonList)
	if err != nil {
		t.Fatalf("DiscoverTerraformTests JSON list: %v", err)
	}
	if listRes.ParseError != "" {
		t.Fatalf("unexpected JSON list parse_error: %q", listRes.ParseError)
	}
	seiAssertEqualSlice(t, "terraform JSON list", listRes.LiteralTests, []string{"setup_state", "verify_outputs"})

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
		nonObj := filepath.Join(tmpDir, "non_obj_"+string(rune('0'+idxCase))+".tftest.json")
		seiWriteFile(t, nonObj, payload)
		nonObjRes, err := DiscoverTerraformTests(nonObj)
		if err != nil {
			t.Fatalf("DiscoverTerraformTests non-obj %d: %v", idxCase, err)
		}
		if nonObjRes.ParseError != "" {
			t.Fatalf("unexpected parse_error on %s: %q", payload, nonObjRes.ParseError)
		}
		if nonObjRes.DynamicCount != 0 {
			t.Fatalf("unexpected dynamic_count on %s: %d", payload, nonObjRes.DynamicCount)
		}
		seiAssertEqualSlice(t, "terraform non-obj", nonObjRes.LiteralTests, []string{})
	}

	// EOF termination safety on unclosed heredoc, string interpolation, and block comment
	unclosedHCL := filepath.Join(tmpDir, "unclosed.tofutest.hcl")
	seiWriteFile(t, unclosedHCL,
		"run \"before_unclosed\" {}\n"+
			"variables {\n"+
			"  x = \"${\"unclosed\n"+
			"  y = <<EOF\n"+
			"run \"never_reached\" {}\n",
	)
	unclosedRes, err := DiscoverTerraformTests(unclosedHCL)
	if err != nil {
		t.Fatalf("DiscoverTerraformTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "terraform unclosed", unclosedRes.LiteralTests, []string{"before_unclosed"})
}

func TestRegoDiscoveryHandlesV0V1RulesHelpersRawAndTemplateStrings(t *testing.T) {
	if !IsRegoTestFile("authz_test.rego", "policy/authz_test.rego") {
		t.Fatalf("expected authz_test.rego to match")
	}
	if !IsRegoTestFile("RBAC_TEST.REGO", "policy/RBAC_TEST.REGO") {
		t.Fatalf("expected RBAC_TEST.REGO to match")
	}
	if IsRegoTestFile("authz.rego", "policy/authz.rego") || IsRegoTestFile("test_helpers.rego", "policy/test_helpers.rego") {
		t.Fatalf("expected non-test .rego files not to match")
	}

	tmpDir := t.TempDir()
	regoFile := filepath.Join(tmpDir, "authz_test.rego")
	seiWriteFile(t, regoFile, "\ufeff"+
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
	)

	res, err := DiscoverRegoTests(regoFile)
	if err != nil {
		t.Fatalf("DiscoverRegoTests: %v", err)
	}
	if res.ParseError != "" {
		t.Fatalf("unexpected parse_error: %q", res.ParseError)
	}
	if res.DynamicCount != 0 {
		t.Fatalf("rego dynamic_count = %d, want 0", res.DynamicCount)
	}
	seiAssertEqualSlice(t, "rego literal_tests", res.LiteralTests, []string{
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
	})

	unclosed := filepath.Join(tmpDir, "unclosed_test.rego")
	seiWriteFile(t, unclosed,
		"test_before_eof if { true }\n"+
			"bad := $`unclosed { \"x\n"+
			"test_hidden if { true }\n",
	)
	unclosedRes, err := DiscoverRegoTests(unclosed)
	if err != nil {
		t.Fatalf("DiscoverRegoTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "rego unclosed", unclosedRes.LiteralTests, []string{"test_before_eof"})
}

func TestHelmDiscoveryHandlesUnittestSuitesMultidocBlockScalarsAndNestedKeys(t *testing.T) {
	if !IsHelmTestFile("deployment_test.yaml", "tests/deployment_test.yaml") {
		t.Fatalf("expected deployment_test.yaml to match")
	}
	if !IsHelmTestFile("SERVICE_TEST.YML", "tests/SERVICE_TEST.YML") {
		t.Fatalf("expected SERVICE_TEST.YML to match")
	}
	if IsHelmTestFile("values.yaml", "values.yaml") ||
		IsHelmTestFile("deployment.yml", "templates/deployment.yml") ||
		IsHelmTestFile("test_helper.yaml", "tests/test_helper.yaml") {
		t.Fatalf("expected non-test yaml files not to match")
	}

	tmpDir := t.TempDir()
	helmFile := filepath.Join(tmpDir, "deployment_test.yaml")
	seiWriteFile(t, helmFile, "\ufeff"+`# Helm unittest multi-doc suite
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
`)

	res, err := DiscoverHelmTests(helmFile)
	if err != nil {
		t.Fatalf("DiscoverHelmTests: %v", err)
	}
	if res.ParseError != "" {
		t.Fatalf("unexpected parse_error: %q", res.ParseError)
	}
	if res.DynamicCount != 0 {
		t.Fatalf("helm dynamic_count = %d, want 0", res.DynamicCount)
	}
	seiAssertEqualSlice(t, "helm literal_tests", res.LiteralTests, []string{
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
	})

	// EOF termination safety on unclosed quote, escaped-newline before doc marker, and block scalar
	unclosed := filepath.Join(tmpDir, "unclosed_test.yml")
	seiWriteFile(t, unclosed,
		"tests:\n"+
			"  - it: valid before eof\n"+
			"    set:\n"+
			"      esc: \"escaped before marker\\\n"+
			"---\n"+
			"tests:\n"+
			"  - it: recovered after marker\n"+
			"    set:\n"+
			"      bad: \"unterminated quote\n"+
			"  - it: swallowed by unclosed quote\n",
	)
	unclosedRes, err := DiscoverHelmTests(unclosed)
	if err != nil {
		t.Fatalf("DiscoverHelmTests unclosed: %v", err)
	}
	seiAssertEqualSlice(t, "helm unclosed", unclosedRes.LiteralTests, []string{
		"valid before eof",
		"recovered after marker",
	})

	// Compact flow mappings without space after `:` before `{` or `[`
	compactFlow := filepath.Join(tmpDir, "compact_flow_test.yaml")
	seiWriteFile(t, compactFlow,
		"tests:\n"+
			"  - {set:{replicas: 2}, it: \"renders compact flow\"}\n"+
			"---\n"+
			"tests: [{asserts:[{equal: {path: spec.replicas, value: 2}}], it: \"first\"}, {it: \"second\"}]\n",
	)
	compactRes, err := DiscoverHelmTests(compactFlow)
	if err != nil {
		t.Fatalf("DiscoverHelmTests compactFlow: %v", err)
	}
	seiAssertEqualSlice(t, "helm compact flow", compactRes.LiteralTests, []string{
		"renders compact flow",
		"first",
		"second",
	})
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
	f, err := os.Create(bigFile)
	if err != nil {
		t.Fatalf("create big file: %v", err)
	}
	if err := f.Truncate(MaxParserReadBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate big file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close big file: %v", err)
	}

	for _, tc := range cases {
		if _, err := tc.discover(bigFile); err == nil {
			t.Errorf("%s: expected oversized file error, got nil", tc.name)
		}
	}
}
