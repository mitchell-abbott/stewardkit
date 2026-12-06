"""Unit tests for PR 4 enterprise & data static test-parity parsers (VB.NET, SQL, COBOL)."""

from __future__ import annotations

from pathlib import Path

from stewardkit.cli import build_parser
from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    discover_cobol_tests,
    discover_sql_tests,
    discover_vbnet_tests,
    find_unsupported_language_test_files,
)
from stewardkit.test_parsers import (
    is_cobol_test_file,
    is_sql_test_file,
    is_vbnet_test_file,
)


def test_vbnet_discovery_handles_xunit_nunit_mstest_interpolated_strings_rem_and_brackets(
    tmp_path: Path,
) -> None:
    assert is_vbnet_test_file(Path("OrderTests.vb"), "tests/OrderTests.vb")
    assert is_vbnet_test_file(Path("order_test.VB"), "tests/order_test.VB")
    assert not is_vbnet_test_file(Path("Order.vb"), "src/Order.vb")
    assert not is_vbnet_test_file(Path("TestHelper.vb"), "tests/TestHelper.vb")

    vb_file = tmp_path / "OrderTests.vb"
    vb_file.write_text(
        """' Single-quote comment: <Fact> Public Sub FakeFromComment()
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
""",
        encoding="utf-8",
    )

    res = discover_vbnet_tests(vb_file)
    assert res.dynamic_count == 0
    assert res.literal_tests == [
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
    ]

    # Termination safety on unclosed string, interpolated string, format spec, and attribute block at EOF
    unclosed = tmp_path / "UnclosedTests.vb"
    unclosed.write_text(
        'Public Class BrokenTests\n'
        '  Private ReadOnly _badFmt As String = $"{1:00"\n'
        '  <Fact>\n'
        '  Public Sub AfterUnclosedFormatSpec()\n'
        '  End Sub\n'
        '  <Fact\n'
        '  Dim s = $"unclosed {1\n',
        encoding="utf-8",
    )
    assert discover_vbnet_tests(unclosed).literal_tests == ["BrokenTests.AfterUnclosedFormatSpec"]


def test_sql_discovery_handles_pgtap_tsqlt_dollar_quotes_bracket_idents_and_comments(
    tmp_path: Path,
) -> None:
    assert is_sql_test_file(Path("users_test.sql"), "tests/users_test.sql")
    assert is_sql_test_file(Path("test_orders.SQL"), "tests/test_orders.SQL")
    assert not is_sql_test_file(Path("001_schema.sql"), "migrations/001_schema.sql")
    assert not is_sql_test_file(Path("helpers.sql"), "tests/helpers.sql")

    pgtap_file = tmp_path / "users_test.sql"
    pgtap_file.write_text(
        """-- Line comment: CREATE FUNCTION test_fake_comment() RETURNS SETOF TEXT AS $$ $$ LANGUAGE plpgsql;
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
    RETURN NEXT ok(true, E'handles escaped \\' quote and ''doubled'' quote');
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
""",
        encoding="utf-8",
    )

    pg_res = discover_sql_tests(pgtap_file)
    assert pg_res.dynamic_count == 0
    assert pg_res.literal_tests == [
        "public.test_creates_user",
        'AuditSchema.test_logs_"quoted"_event',
        "test_bare_name",
        "public.test_after_arrays_and_dollar_ident",
        "dbo.test_after_unclosed_array",
        "public.test_after_2d_array",
    ]

    tsqlt_file = tmp_path / "test_orders.sql"
    tsqlt_file.write_text(
        """-- tSQLt suite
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
""",
        encoding="utf-8",
    )

    tsql_res = discover_sql_tests(tsqlt_file)
    assert tsql_res.dynamic_count == 0
    assert tsql_res.literal_tests == [
        "OrderTests.test calculates total",
        "OrderTests.test handles ]bracket] name",
        "dbo.TestAppliesTax",
    ]

    # Termination safety on unclosed `[` (same-line fallback), nested block comment, and dollar-quote
    unclosed = tmp_path / "broken_test.sql"
    unclosed.write_text(
        "SELECT [unclosed_bracket\n"
        "CREATE PROC [dbo].[test_bracketed_after_unclosed] AS SELECT 1;\n"
        "CREATE FUNCTION public.test_after_unclosed_bracket() RETURNS SETOF TEXT AS $$ SELECT pass('ok'); $$ LANGUAGE sql;\n"
        "/* unclosed /* nested\n"
        "$$ unclosed dollar quote",
        encoding="utf-8",
    )
    assert discover_sql_tests(unclosed).literal_tests == [
        "dbo.test_bracketed_after_unclosed",
        "public.test_after_unclosed_bracket",
    ]
    eof_bracket = tmp_path / "eof_bracket_test.sql"
    eof_bracket.write_text("SELECT [eof_bracket", encoding="utf-8")
    assert discover_sql_tests(eof_bracket).literal_tests == []


def test_cobol_discovery_handles_cobolcheck_testsuites_testcases_fixed_and_free_comments(
    tmp_path: Path,
) -> None:
    assert is_cobol_test_file(Path("payroll_test.cbl"), "tests/payroll_test.cbl")
    assert is_cobol_test_file(Path("TEST_LEDGER.COB"), "tests/TEST_LEDGER.COB")
    assert is_cobol_test_file(Path("payroll.cut"), "tests/payroll.cut")
    assert not is_cobol_test_file(Path("payroll.cbl"), "src/payroll.cbl")
    assert not is_cobol_test_file(Path("ledger.cob"), "src/ledger.cob")

    cut_file = tmp_path / "payroll.cut"
    cut_file.write_text(
        """      * Fixed-format col-7 star comment: TESTCASE 'fake col7 star'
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
""",
        encoding="utf-8",
    )

    res = discover_cobol_tests(cut_file)
    assert res.literal_tests == [
        "calculates regular pay",
        'handles "overtime" rate',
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
    ]
    assert res.dynamic_count == 1

    # Termination safety on unclosed string at EOF
    unclosed = tmp_path / "unclosed.cut"
    unclosed.write_text('TESTCASE "unterminated literal\n', encoding="utf-8")
    assert discover_cobol_tests(unclosed).literal_tests == ["unterminated literal"]


def test_check_tests_parity_end_to_end_across_all_enterprise_and_data_languages(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "enterprise_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    (repo / "tests" / "InvoiceTests.vb").write_text(
        "Public Class InvoiceTests\n"
        "  <Fact>\n"
        "  Public Sub ComputesSubtotal()\n"
        "  End Sub\n"
        "End Class\n",
        encoding="utf-8",
    )
    (repo / "tests" / "users_test.sql").write_text(
        "CREATE OR REPLACE FUNCTION public.test_active_users() RETURNS SETOF TEXT AS $$\n"
        "SELECT pass('ok');\n"
        "$$ LANGUAGE sql;\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_billing.sql").write_text(
        "CREATE PROCEDURE [BillingTests].[test applies credit]\n"
        "AS\n"
        "BEGIN\n"
        "  EXEC tSQLt.AssertEquals 1, 1;\n"
        "END;\n",
        encoding="utf-8",
    )
    (repo / "tests" / "payroll.cut").write_text(
        'TESTSUITE "Payroll"\nTESTCASE "computes net pay"\n',
        encoding="utf-8",
    )
    (repo / "tests" / "ledger_test.cbl").write_text(
        "000100 TESTCASE 'balances accounts'\n",
        encoding="utf-8",
    )

    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### tests/InvoiceTests.vb\n\n"
        "- `InvoiceTests.ComputesSubtotal`: Verifies VB.NET invoice subtotal.\n\n"
        "### tests/users_test.sql\n\n"
        "- `public.test_active_users`: Verifies pgTAP active-users query.\n\n"
        "### tests/test_billing.sql\n\n"
        "- `BillingTests.test applies credit`: Verifies tSQLt credit application.\n\n"
        "### tests/payroll.cut\n\n"
        '- "computes net pay": Verifies cobolcheck net pay calculation.\n\n'
        "### tests/ledger_test.cbl\n\n"
        '- "balances accounts": Verifies COBOL ledger balancing.\n',
        encoding="utf-8",
    )

    for lang in ("VB.NET", "SQL", "COBOL"):
        assert lang in SUPPORTED_LANGUAGE_NAMES
        assert lang in SUPPORTED_LANGUAGE_SUMMARY
    assert SUPPORTED_LANGUAGE_SUMMARY == ", ".join(SUPPORTED_LANGUAGE_NAMES)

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
    assert report.discovered_count == 5
    assert report.documented_count == 5
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.parse_errors == []
    assert report.unsupported_test_files == []
