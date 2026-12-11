"""Unit and integration tests for C-family static test parsers (Go, Rust, Java, Kotlin, C#, Swift, PHP)."""

from __future__ import annotations

from pathlib import Path
import time

from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    discover_csharp_tests,
    discover_go_tests,
    discover_java_tests,
    discover_kotlin_tests,
    discover_php_tests,
    discover_rust_tests,
    discover_swift_tests,
    find_unsupported_language_test_files,
)


def test_go_discovery_handles_test_benchmark_fuzz_example_comments_raw_strings_and_skips_testmain(
    tmp_path: Path,
) -> None:
    go_file = tmp_path / "ledger_test.go"
    go_file.write_text(
        "package ledger\n\n"
        'import "testing"\n\n'
        "// func TestCommentedOut(t *testing.T) {}\n"
        "/* func BenchmarkCommented(b *testing.B) {} */\n"
        "const fixture = `\n"
        "func TestInsideRawString(t *testing.T) {}\n"
        "`\n"
        'const quoted = "func FuzzInsideQuoted(f *testing.F) {}"\n\n'
        "func TestMain(m *testing.M) {\n"
        "    m.Run()\n"
        "}\n\n"
        "func Test(t *testing.T) {}\n"
        "func TestAdd(t *testing.T) {\n"
        "    helper := func() {}\n"
        "    _ = helper\n"
        "}\n"
        "func Test_underscore(t *testing.T) {}\n"
        "func TestlowercaseSkipped(t *testing.T) {}\n"
        "func BenchmarkSort(b *testing.B) {}\n"
        "func BenchmarklowercaseSkipped(b *testing.B) {}\n"
        "func FuzzParse(f *testing.F) {}\n"
        "func Example() {}\n"
        "func ExampleClient_Do() {}\n"
        "func ExampleWithComment() /* ok */ {}\n"
        "func ExampleWithParam(x int) {}\n"
        "func ExampleWithReturn() int { return 1 }\n"
        "func ExampleWithTupleReturn() (int, error) { return 0, nil }\n"
        "func (s *Suite) TestMethodReceiverSkipped(t *testing.T) {}\n"
        "func helperFunc() {}\n",
        encoding="utf-8",
    )
    found = discover_go_tests(go_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "Test",
        "TestAdd",
        "Test_underscore",
        "BenchmarkSort",
        "FuzzParse",
        "Example",
        "ExampleClient_Do",
        "ExampleWithComment",
    ]


def test_rust_discovery_handles_attributes_mod_nesting_lifetimes_raw_strings_and_nested_comments(
    tmp_path: Path,
) -> None:
    rs_file = tmp_path / "engine.rs"
    rs_file.write_text(
        "/* outer comment /* nested #[test] fn hidden_nested() {} */ still comment\n"
        "#[test]\n"
        "fn hidden_after_nested() {}\n"
        "*/\n"
        "// #[test] fn hidden_line() {}\n\n"
        "pub fn borrow<'a>(input: &'a str) -> &'a str {\n"
        "    let raw = r#\"\n"
        "        #[test]\n"
        "        fn inside_raw_string() {}\n"
        "    \"#;\n"
        "    let bytes = br##\"#[test] fn inside_byte_raw() {}\"##;\n"
        "    let cstr = cr#\"#[test] fn inside_c_raw() {}\"#;\n"
        "    let brace_char = '}';\n"
        "    let byte_brace = b'{';\n"
        "    let _ = (raw, bytes, cstr, brace_char, byte_brace);\n"
        "    'outer: loop { break 'outer; }\n"
        "    input\n"
        "}\n\n"
        "#[test]\n"
        "fn top_level_test() {}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    mod external_decl;\n"
        "    fn helper<'a>(s: &'a str) -> &'a str { s }\n\n"
        "    #[test]\n"
        "    #[should_panic(expected = \"boom\")]\n"
        "    pub(crate) fn panics_on_invalid() {}\n\n"
        "    #[tokio::test(flavor = \"multi_thread\")]\n"
        "    async fn runs_async_worker() {}\n\n"
        "    #[rstest::rstest]\n"
        "    fn checks_rstest() {}\n\n"
        "    #[test_case(1, 2)]\n"
        "    #[test_case(3, 4)]\n"
        "    fn adds_cases(a: i32, b: i32) { let _ = (a, b); }\n\n"
        "    #[wasm_bindgen_test]\n"
        "    pub unsafe extern \"C\" fn wasm_entry() {}\n\n"
        "    #[test]\n"
        "    fn checks_callback<F: Fn(i32) -> i32>() {}\n\n"
        "    mod nested {\n"
        "        #[sqlx::test]\n"
        "        async fn queries_db() {}\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_rust_tests(rs_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "top_level_test",
        "tests.panics_on_invalid",
        "tests.runs_async_worker",
        "tests.checks_rstest",
        "tests.adds_cases",
        "tests.wasm_entry",
        "tests.checks_callback",
        "tests.nested.queries_db",
    ]


def test_java_discovery_handles_junit_testng_annotations_nested_classes_and_generics(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "OrderTest.java"
    java_file.write_text(
        "package com.example;\n\n"
        "public class OrderTest {\n"
        '    private static final String TEXT_BLOCK = """\n'
        "        @Test\n"
        "        void fakeInsideTextBlock() {}\n"
        '    """;\n'
        "    // @Test void fakeCommented() {}\n"
        "    private final Class<?> cls = OrderTest.class;\n\n"
        "    @Test\n"
        '    @DisplayName("calculates total")\n'
        "    void calculatesTotal() {}\n\n"
        "    @org.junit.jupiter.api.ParameterizedTest\n"
        '    @ValueSource(strings = {"a", "b"})\n'
        "    @Tag(\"fast\")\n"
        "    public <T extends Comparable<T>> void validatesItems(T item) {}\n\n"
        "    @RepeatedTest(3)\n"
        "    protected synchronized void retriesTransientFailure() {}\n\n"
        "    @TestFactory\n"
        "    java.util.List<String> buildsDynamicCases() { return null; }\n\n"
        "    @TestTemplate\n"
        "    @Order(2)\n"
        "    String[] runsTemplate() { return new String[0]; }\n\n"
        "    void helperMethod() {}\n\n"
        "    @Nested\n"
        "    class RefundTests {\n"
        "        @org.testng.annotations.Test(groups = {\"smoke\"})\n"
        "        @Disabled\n"
        "        public void refundsOrder() {}\n"
        "    }\n\n"
        "    record SnapshotTest(int id) {\n"
        "        @Test\n"
        "        void checksSnapshot() {}\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_java_tests(java_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "OrderTest.calculatesTotal",
        "OrderTest.validatesItems",
        "OrderTest.retriesTransientFailure",
        "OrderTest.buildsDynamicCases",
        "OrderTest.runsTemplate",
        "OrderTest.RefundTests.refundsOrder",
        "OrderTest.SnapshotTest.checksSnapshot",
    ]


def test_kotlin_discovery_handles_annotations_backtick_names_and_top_level_functions(
    tmp_path: Path,
) -> None:
    kt_file = tmp_path / "CalcSpec.kt"
    kt_file.write_text(
        "package demo\n\n"
        "data class InputRow(val a: Int, val b: Int)\n\n"
        'val raw = """\n'
        "    @Test fun fakeInsideRaw() {}\n"
        '"""\n'
        "/* outer /* nested @Test fun fakeNestedComment() {} */ end */\n\n"
        "@kotlin.test.Test\n"
        "fun topLevelSmoke() {}\n\n"
        "class CalcSpec {\n"
        "    private val kClass = InputRow::class\n"
        "    private val anon = object : Runnable { override fun run() {} }\n"
        '    private val interp = "brace ${x ?: "}"}"\n'
        '    private val quoted1 = """"hello""""\n'
        '    private val quoted2 = """say "hi""""\n\n'
        "    @Test\n"
        "    fun afterTrailingQuotes() {}\n\n"
        "    @Test\n"
        "    fun `should calculate total with spaces`() {}\n\n"
        "    @Test\n"
        "    fun <T : (Int) -> Unit> handlesLambda() {}\n\n"
        "    @org.junit.jupiter.api.ParameterizedTest\n"
        "    suspend fun <T> handlesGenericSuspend(value: T) {}\n\n"
        "    fun helperNotATest() {}\n\n"
        "    object NestedCases {\n"
        "        @RepeatedTest(2)\n"
        "        fun repeatsCleanly() {}\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_kotlin_tests(kt_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "topLevelSmoke",
        "CalcSpec.afterTrailingQuotes",
        "CalcSpec.should calculate total with spaces",
        "CalcSpec.handlesLambda",
        "CalcSpec.handlesGenericSuspend",
        "CalcSpec.NestedCases.repeatsCleanly",
    ]


def test_csharp_discovery_handles_xunit_nunit_mstest_verbatim_raw_strings_and_combined_attributes(
    tmp_path: Path,
) -> None:
    cs_file = tmp_path / "BillingTests.cs"
    cs_file.write_text(
        "namespace Demo.Tests;\n\n"
        "public record InvoiceRow(int Id);\n\n"
        "public class BillingTests\n"
        "{\n"
        '    private const string Verbatim = @"[Fact] public void FakeVerbatim() {} ""quoted""";\n'
        '    private const string Raw = """\n'
        "        [TestMethod]\n"
        "        public void FakeRaw() {}\n"
        '    """;\n'
        '    private const string Raw4 = """"\n'
        '        """ [Test] public void FakeRaw4() {} """\n'
        '    """";\n\n'
        '    [Fact, Trait("Category", "Unit")]\n'
        "    public void ChargesCard()\n"
        "    {\n"
        "        var idx = items[Test].Foo.Bar(1);\n"
        "        var idx2 = arr[0][Fact];\n"
        '        var interp = $"brace {x ?? "}"} and {{escaped}}";\n'
        '        var vinterp = $@"brace {x ?? "}"} ""quoted""";\n'
        '        var rinterp = $$"""brace {{x ?? "}"}} end""";\n'
        "        foreach (var record in items)\n"
        "        {\n"
        "            _ = record;\n"
        "        }\n"
        "        for (var record = 0; record < 2; record++)\n"
        "        {\n"
        "            _ = record;\n"
        "        }\n"
        "    }\n\n"
        '    [Trait("Category", "Unit")]\n'
        "    [Fact]\n"
        "    public void StackedTraitBeforeFact() {}\n\n"
        "    [InlineData(1)]\n"
        "    [Theory]\n"
        "    public void StackedInlineDataBeforeTheory(int x) {}\n\n"
        '    [Category("Slow")]\n'
        "    [Test]\n"
        "    public void StackedCategoryBeforeNUnitTest() {}\n\n"
        '    [TestCategory("CI")]\n'
        "    [TestMethod]\n"
        "    public void StackedTestCategoryBeforeMsTest() {}\n\n"
        "    [method: Xunit.TheoryAttribute]\n"
        "    [InlineData(1)]\n"
        "    [InlineData(2)]\n"
        "    public async Task<int> ComputesAsync<T>(T value) where T : class => 0;\n\n"
        "    [NUnit.Framework.TestCase(1, 2)]\n"
        "    [NUnit.Framework.TestCase(3, 4)]\n"
        "    public void AddsPairs(int a, int b) {}\n\n"
        "    [TestCaseSource(nameof(Cases))]\n"
        "    public (int Sum, bool Ok) ReturnsTuple(int x) => (x, true);\n\n"
        "    [Fact]\n"
        "    public (int?, string[])? ReturnsNullableTuple() => null;\n\n"
        "    [Fact]\n"
        "    public (int, string)[] ReturnsTupleArray() => [];\n\n"
        "    [Fact]\n"
        "    public Task<(int?, string)?> ReturnsAsyncNullableTuple() => Task.FromResult<(int?, string)?>(null);\n\n"
        "    [DataTestMethod]\n"
        "    public System.Threading.Tasks.Task RunsMsTest() => Task.CompletedTask;\n\n"
        "    public void HelperMethod() {}\n\n"
        "#region Billing's diagnostics\n"
        "#if false\n"
        "#error can't run\n"
        "#endif\n"
        "#warning don't use legacy path\n"
        "#warning don't break \\\n"
        "    [Fact]\n"
        "    public void AfterPreprocessorDiagnostics() {}\n"
        "#endregion\n\n"
        "    public struct NestedStructTests\n"
        "    {\n"
        "        [TestMethod]\n"
        "        public void VerifiesStruct() {}\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_csharp_tests(cs_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "BillingTests.ChargesCard",
        "BillingTests.StackedTraitBeforeFact",
        "BillingTests.StackedInlineDataBeforeTheory",
        "BillingTests.StackedCategoryBeforeNUnitTest",
        "BillingTests.StackedTestCategoryBeforeMsTest",
        "BillingTests.ComputesAsync",
        "BillingTests.AddsPairs",
        "BillingTests.ReturnsTuple",
        "BillingTests.ReturnsNullableTuple",
        "BillingTests.ReturnsTupleArray",
        "BillingTests.ReturnsAsyncNullableTuple",
        "BillingTests.RunsMsTest",
        "BillingTests.AfterPreprocessorDiagnostics",
        "BillingTests.NestedStructTests.VerifiesStruct",
    ]


def test_swift_discovery_handles_xctestcase_and_swift_testing_macros(tmp_path: Path) -> None:
    swift_file = tmp_path / "AccountTests.swift"
    swift_file.write_text(
        "import XCTest\n"
        "import Testing\n\n"
        '/* outer /* nested @Test func fakeNested() {} */ still comment */\n'
        'let extended = #"@Test func fakeExtended() {}"#\n'
        'let multiline = """\n'
        "    @Test func fakeMultiline() {}\n"
        '"""\n\n'
        "@Test\n"
        "func topLevelSwiftTesting() async throws {}\n\n"
        "final class AccountTests: XCTestCase {\n"
        "    class func testClassModifierIgnored() {}\n"
        "    class override func testHelperOverride() {}\n"
        "    class final func testHelperFinal() {}\n"
        "    class private func testHelperPrivate() {}\n"
        "    class fileprivate func testHelperFilePrivate() {}\n"
        "    class public func testHelperPublic() {}\n"
        "    class dynamic func testHelperDynamic() {}\n"
        '    func testDeposit() { let msg = "val \\(x ?? "{")" }\n'
        "    func testWithdrawAsync() async throws {}\n"
        "    func testReturnsVoid() async throws -> Void {}\n"
        "    func testReturnsEmptyTuple() throws -> () {}\n"
        "    func testReturnsSwiftVoid() -> Swift.Void {}\n"
        "    func testHelperReturnsInt() -> Int { 42 }\n"
        "    func testHelperReturnsOptionalVoid() -> Void? { nil }\n"
        "    func testHelperReturnsClosure() -> () -> Int { { 1 } }\n"
        "    private func testPrivateHelperIgnored() {}\n"
        "    fileprivate func testFilePrivateHelperIgnored() {}\n"
        "    func testWithParamsIgnored(amount: Int) {}\n"
        "    func helperNotATest() {}\n"
        "    @Test\n"
        "    func testBothAnnotationsEmittedOnce() {}\n"
        "}\n\n"
        "extension AccountTests {\n"
        "    func testFromExtension() {}\n"
        "    func testExtHelperReturnsInt() -> Int { 1 }\n"
        "}\n\n"
        "struct LedgerSuite {\n"
        '    @Testing.Test("checks balance", arguments: [1, 2])\n'
        "    @MainActor\n"
        "    func checksBalance(value: Int) async {}\n\n"
        "    @Test\n"
        "    func checksClosure<F: () -> Void>() {}\n\n"
        "    func testNotXCTestCaseIgnored() {}\n"
        "}\n\n"
        "extension LedgerSuite {\n"
        "    @Test\n"
        "    func checksInExtension() {}\n"
        "    func testNonXCTestExtIgnored() {}\n"
        "}\n\n"
        "@Suite\n"
        "enum EnumSuite {\n"
        "    @Test\n"
        "    func checksInsideEnum() {}\n"
        "}\n\n"
        "actor SyncActorTests {\n"
        "    @available(macOS 14, *)\n"
        "    @Test\n"
        "    func syncsState() {}\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_swift_tests(swift_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "topLevelSwiftTesting",
        "AccountTests.testDeposit",
        "AccountTests.testWithdrawAsync",
        "AccountTests.testReturnsVoid",
        "AccountTests.testReturnsEmptyTuple",
        "AccountTests.testReturnsSwiftVoid",
        "AccountTests.testBothAnnotationsEmittedOnce",
        "AccountTests.testFromExtension",
        "LedgerSuite.checksBalance",
        "LedgerSuite.checksClosure",
        "LedgerSuite.checksInExtension",
        "EnumSuite.checksInsideEnum",
        "SyncActorTests.syncsState",
    ]

    # SEC-L-2 / SEC-R2-L-2: Legacy `where T: class`, function-type arrow, and array
    # constraints remain supported while adversarial brace-less, unclosed-delimiter, and
    # nested-balanced headers stay strictly linear (< 1s)
    constraint_file = tmp_path / "ConstraintTests.swift"
    constraint_file.write_text(
        "class Foo<T>: XCTestCase where T: class {\n"
        "    func testClassConstraint() {}\n"
        "}\n"
        "class Bar<T> where T: class {\n"
        "    @Test\n"
        "    func checksClassConstraint() {}\n"
        "}\n"
        "class ArrowTests<T>: XCTestCase where T == (Int) -> Void {\n"
        "    func testArrow() {}\n"
        "}\n"
        "class ArrayTests<T>: XCTestCase where T == [Int] {\n"
        "    func testArray() {}\n"
        "}\n",
        encoding="utf-8",
    )
    assert discover_swift_tests(constraint_file).literal_tests == [
        "Foo.testClassConstraint",
        "Bar.checksClassConstraint",
        "ArrowTests.testArrow",
        "ArrayTests.testArray",
    ]

    # SEC-R3-L-2: Nested XCTestCase prefix trie resolves `extension Outer.Inner` without
    # quadratic qualified-name string concatenation
    nested_ext_file = tmp_path / "NestedExtTests.swift"
    nested_ext_file.write_text(
        "class Outer {\n"
        "    class Inner: XCTestCase {}\n"
        "}\n"
        "extension Outer.Inner {\n"
        "    func testNestedExt() {}\n"
        "}\n"
        "class Other {\n"
        "    class Inner {}\n"
        "}\n"
        "extension Other.Inner {\n"
        "    func testOtherInnerIgnored() {}\n"
        "}\n",
        encoding="utf-8",
    )
    assert discover_swift_tests(nested_ext_file).literal_tests == [
        "Outer.Inner.testNestedExt",
    ]

    for idx, swift_payload in enumerate(
        (
            "extension A\n" * 20_000,
            "enum A\n" * 20_000,
            "class A\n" * 20_000 + "{}",
            "class A < " * 20_000 + "{}",
            "class A ( " * 20_000 + "{}",
            ("class A (" * 10_000) + (" )" * 10_000) + " {}",
            ("class A <" * 10_000) + (" >" * 10_000) + " {}",
            ("class A [" * 10_000) + (" ]" * 10_000) + " {}",
            ("extension A (" * 10_000) + (" )" * 10_000) + " {}",
            "class A:XCTestCase{" * 20_000,
        )
    ):
        perf_swift = tmp_path / f"Perf{idx}Tests.swift"
        perf_swift.write_text(swift_payload, encoding="utf-8")
        t_sw = time.monotonic()
        assert discover_swift_tests(perf_swift).literal_tests == []
        assert time.monotonic() - t_sw < 1.0


def test_php_discovery_handles_phpunit_attributes_docblocks_and_pest_literal_and_dynamic_tests(
    tmp_path: Path,
) -> None:
    phpunit_file = tmp_path / "CartTest.php"
    phpunit_file.write_text(
        "<?php\n"
        "# public function testHashCommentIgnored() {}\n"
        "// public function testLineCommentIgnored() {}\n"
        "/* public function testBlockCommentIgnored() {} */\n"
        "$doc = <<<'EOT'\n"
        "public function testHeredocIgnored() {}\n"
        "EOT;\n\n"
        "final class CartTest extends TestCase\n"
        "{\n"
        "    public function testAddsItem(): void {\n"
        '        $interp = "{$arr["{"]}";\n'
        "        $anon1 = new readonly class extends Base {\n"
        "            public function testHelper(): void {}\n"
        "        };\n"
        "        $anon2 = new #[SomeAttr] class extends Base {\n"
        "            public function testHelper2(): void {}\n"
        "        };\n"
        "    }\n"
        "    function testImplicitPublic(): void {}\n"
        "    private function testPrivateHelperIgnored(): void {}\n"
        "    protected function testProtectedHelperIgnored(): void {}\n\n"
        "    #[Test]\n"
        "    public function appliesDiscount(): void {}\n\n"
        "    #[\\PHPUnit\\Framework\\Attributes\\Test, DataProvider('cases')]\n"
        "    public function handlesQualifiedAttribute(): void {}\n\n"
        "    /**\n"
        "     * Verifies tax calculation.\n"
        "     * @test\n"
        "     */\n"
        "    public function calculatesTax(): void {}\n\n"
        "    /** @testdox Not a test annotation */\n"
        "    public function helperWithTestdoxOnly(): void {}\n"
        "}\n",
        encoding="utf-8",
    )
    phpunit_found = discover_php_tests(phpunit_file)
    assert phpunit_found.dynamic_count == 0
    assert phpunit_found.literal_tests == [
        "CartTest.testAddsItem",
        "CartTest.testImplicitPublic",
        "CartTest.appliesDiscount",
        "CartTest.handlesQualifiedAttribute",
        "CartTest.calculatesTax",
    ]

    pest_file = tmp_path / "PestCheckoutTest.php"
    pest_file.write_text(
        "<?php\n"
        "# test('hash commented pest ignored', function () {});\n"
        "function buildCase() { $obj->test('method call ignored', fn() => true); }\n"
        '$nested = "{$arr["test(\'fake\', fn() => true)"]}";\n'
        "test('charges checkout total', function () {});\n"
        r"test('keeps \n and \'quote\' and \\slash', function () {});" + "\n"
        'it("sends receipt email", fn () => expect(true)->toBeTrue());\n'
        "it('supports todo chain')->todo();\n"
        "test('supports test todo chain')->todo();\n"
        "foreach ($cases as $name) {\n"
        "    test($name, function () {});\n"
        "    it(\"handles $name\", function () {});\n"
        "    it($name)->todo();\n"
        "    test(\"pending $name\")->todo();\n"
        "}\n",
        encoding="utf-8",
    )
    pest_found = discover_php_tests(pest_file)
    assert pest_found.literal_tests == [
        "charges checkout total",
        r"keeps \n and 'quote' and \slash",
        "sends receipt email",
        "supports todo chain",
        "supports test todo chain",
    ]
    assert pest_found.dynamic_count == 4


def test_check_tests_parity_end_to_end_across_all_c_family_languages_and_skip_dirs(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "polyglot"
    for rel_dir in (
        "tests",
        "docs",
        "vendor/pkg",
        "bin",
        "obj",
        ".gradle/cache",
        ".zig-cache",
        "zig-out",
        "_build",
        ".dart_tool",
        "deps",
        "out",
        ".next",
        ".nuxt",
        "coverage",
    ):
        (repo / rel_dir).mkdir(parents=True)

    # Files in skipped build/vendor directories must never be discovered
    (repo / "vendor" / "pkg" / "skip_test.go").write_text(
        "package pkg\nfunc TestVendorSkipped(t *testing.T) {}\n", encoding="utf-8"
    )
    (repo / "obj" / "GeneratedTests.cs").write_text(
        "class Gen { [Fact] public void Skipped() {} }\n", encoding="utf-8"
    )
    (repo / ".gradle" / "cache" / "CacheTest.java").write_text(
        "class CacheTest { @Test void skipped() {} }\n", encoding="utf-8"
    )

    # Real test files for all 7 new C-family languages
    (repo / "tests" / "math_test.go").write_text(
        "package math\nfunc TestAdd(t *testing.T) {}\nfunc BenchmarkAdd(b *testing.B) {}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "calc_test.rs").write_text(
        "mod math { #[test] fn multiplies() {} }\n#[test] fn top() {}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "OrderTest.java").write_text(
        "class OrderTest { @Test void calculatesTotal() {} }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "CartTest.kt").write_text(
        "class CartTest { @Test fun `adds item`() {} }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "AuthTests.cs").write_text(
        "class AuthTests { [Fact] public void SignsIn() {} }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "SyncTests.swift").write_text(
        "class SyncTests: XCTestCase { func testPull() {} }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "BillingTest.php").write_text(
        "<?php\nclass BillingTest { #[Test] public function charges(): void {} }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "PestApiTest.php").write_text(
        "<?php\nit('returns 200', fn () => true);\nforeach ($rows as $r) { test($r, fn () => true); }\n",
        encoding="utf-8",
    )

    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### tests/math_test.go\n\n"
        "- TestAdd: Verifies addition.\n"
        "- BenchmarkAdd: Benchmarks addition.\n\n"
        "### tests/calc_test.rs\n\n"
        "- math::multiplies: Verifies multiplication in module.\n"
        "- `top`: Verifies top-level Rust test.\n\n"
        "### tests/OrderTest.java\n\n"
        "- OrderTest.calculatesTotal: Verifies Java order total.\n\n"
        "### tests/CartTest.kt\n\n"
        "- `CartTest.adds item`: Verifies Kotlin backtick test.\n\n"
        "### tests/AuthTests.cs\n\n"
        "- AuthTests.SignsIn: Verifies C# login.\n\n"
        "### tests/SyncTests.swift\n\n"
        "- SyncTests.testPull: Verifies Swift pull.\n\n"
        "### tests/BillingTest.php\n\n"
        "- BillingTest.charges: Verifies PHPUnit charge.\n\n"
        "### tests/PestApiTest.php\n\n"
        '- "returns 200": Verifies literal Pest test.\n'
        "- each row in Pest loop: Verifies dynamic Pest test.\n",
        encoding="utf-8",
    )

    for lang in ("Python", "JS/TS/TSX", "Go", "Rust", "Java", "Kotlin", "C#", "Swift", "PHP"):
        assert lang in SUPPORTED_LANGUAGE_NAMES
        assert lang in SUPPORTED_LANGUAGE_SUMMARY
    assert find_unsupported_language_test_files(repo, test_roots=["."]) == []

    report = check_tests_parity(repo, test_roots=["."])
    assert report.ok, report
    assert report.discovered_count == 11
    assert report.documented_count == 11
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.parse_errors == []
    assert report.unsupported_test_files == []
