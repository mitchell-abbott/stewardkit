package testparsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const r2MaxAdversarialDuration = 5 * time.Second

func TestR2JSNestedTemplateLiteralNoStackOverflow(t *testing.T) {
	// Unclosed 50,000-deep nested template literals must not overflow the stack.
	unclosed := strings.Repeat("`${", 50000)
	start := time.Now()
	res := DiscoverJSTestsSource(unclosed)
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("unclosed nested template literal took too long: %v", elapsed)
	}
	if len(res.LiteralTests) != 0 || res.DynamicCount != 0 {
		t.Fatalf("unexpected tests for unclosed template: %+v", res)
	}

	// Closed 50,000-deep nested template literals followed by a real test.
	closed := "const s = " + strings.Repeat("`${", 50000) + "1" + strings.Repeat("}`", 50000) + ";\ntest('after deep template', () => {});\n"
	start = time.Now()
	res = DiscoverJSTestsSource(closed)
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("closed nested template literal took too long: %v", elapsed)
	}
	if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "after deep template" {
		t.Fatalf("expected ['after deep template'], got %+v", res)
	}
}

func TestR2JSDeepNestedDescribeLowMemoryLinearTime(t *testing.T) {
	const depth = 2000
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`describe("s", () => {`)
	}
	b.WriteString(strings.Repeat(";", 20000))
	b.WriteString(`test("dup", () => {}); test("dup", () => {});`)
	for i := 0; i < depth; i++ {
		b.WriteString(`});`)
	}
	src := b.String()

	start := time.Now()
	res := DiscoverJSTestsSource(src)
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("deep nested JS describe took too long: %v", elapsed)
	}
	expectedPrefix := strings.Repeat("s > ", depth) + "dup"
	if len(res.LiteralTests) != 2 || res.LiteralTests[0] != expectedPrefix || res.LiteralTests[1] != expectedPrefix {
		t.Fatalf("unexpected disambiguated tests: count=%d len0=%d", len(res.LiteralTests), len(res.LiteralTests[0]))
	}
}

func TestR2JSUnclosedRegexLineLinearTime(t *testing.T) {
	// 50,000 repeated `/[` on a single line must stay linear via failedRegexStates memoization.
	src := strings.Repeat("/[", 50000) + "\ntest('after regex', () => {});\n"
	start := time.Now()
	res := DiscoverJSTestsSource(src)
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("unclosed JS regex scan took too long: %v", elapsed)
	}
	if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "after regex" {
		t.Fatalf("expected ['after regex'], got %+v", res)
	}

	// Ensure distinct inClass=false state still recognizes a valid regex later on the same line.
	mixed := `const a = /[/[ /test("not a test", () => {})/g; test("real", () => {});`
	res = DiscoverJSTestsSource(mixed)
	if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "real" {
		t.Fatalf("expected ['real'], got %+v", res)
	}
}

func TestR2JSUnclosedTestCallsAndTypeArgsLinearTime(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"unclosed_test", strings.Repeat("test(", 50000)},
		{"unclosed_describe", strings.Repeat(`describe("s", (`, 50000)},
		{"unclosed_ts_each", strings.Repeat("test.each<", 50000) + ">"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverJSTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("%s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2DartDeepNestedGroupAndUnclosedCallsLinearTime(t *testing.T) {
	const depth = 2000
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`group('g', () {`)
	}
	b.WriteString(strings.Repeat(";", 20000))
	b.WriteString(`test('dup', () {}); test('dup', () {});`)
	for i := 0; i < depth; i++ {
		b.WriteString(`});`)
	}
	start := time.Now()
	res := DiscoverDartTestsSource(b.String())
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("deep nested Dart group took too long: %v", elapsed)
	}
	expected := strings.Repeat("g > ", depth) + "dup"
	if len(res.LiteralTests) != 2 || res.LiteralTests[0] != expected || res.LiteralTests[1] != expected {
		t.Fatalf("unexpected Dart disambiguated tests: count=%d", len(res.LiteralTests))
	}

	start = time.Now()
	_ = DiscoverDartTestsSource(strings.Repeat("test(", 50000))
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("unclosed Dart test( took too long: %v", elapsed)
	}
}

func TestR2ScalaDeepNestedDescribeAndUnclosedCallsLinearTime(t *testing.T) {
	const depth = 2000
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`describe("s") {`)
	}
	b.WriteString(strings.Repeat(";", 20000))
	b.WriteString(`test("dup") {}; test("dup") {}`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}`)
	}
	start := time.Now()
	res := DiscoverScalaTestsSource(b.String())
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("deep nested Scala describe took too long: %v", elapsed)
	}
	expected := strings.Repeat("s > ", depth) + "dup"
	if len(res.LiteralTests) != 2 || res.LiteralTests[0] != expected || res.LiteralTests[1] != expected {
		t.Fatalf("unexpected Scala disambiguated tests: count=%d", len(res.LiteralTests))
	}

	start = time.Now()
	_ = DiscoverScalaTestsSource(strings.Repeat("test(", 50000))
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("unclosed Scala test( took too long: %v", elapsed)
	}
}

func TestR2RDeepNestedDescribeAndUnclosedCallsLinearTime(t *testing.T) {
	const depth = 2000
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`describe("s", {`)
	}
	b.WriteString(strings.Repeat(";", 20000))
	b.WriteString(`it("dup", {}); it("dup", {})`)
	for i := 0; i < depth; i++ {
		b.WriteString(`})`)
	}
	start := time.Now()
	res := DiscoverRTestsSource(b.String())
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("deep nested R describe took too long: %v", elapsed)
	}
	expected := strings.Repeat("s > ", depth) + "dup"
	if len(res.LiteralTests) != 2 || res.LiteralTests[0] != expected || res.LiteralTests[1] != expected {
		t.Fatalf("unexpected R disambiguated tests: count=%d", len(res.LiteralTests))
	}

	start = time.Now()
	_ = DiscoverRTestsSource(strings.Repeat("test_that(", 50000))
	if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
		t.Fatalf("unclosed R test_that( took too long: %v", elapsed)
	}
}

func TestR2CSharpAdversarialLinearTime(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"unclosed_attr", strings.Repeat("[", 50000)},
		{"stacked_fact", strings.Repeat("[Fact]", 50000)},
		{"repeated_class_decl", strings.Repeat("public class A ", 50000) + "{}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverCSharpTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("C# %s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2RustAdversarialLinearTime(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"unclosed_outer_attr", strings.Repeat("#[", 50000)},
		{"unclosed_inner_attr", strings.Repeat("#![", 50000)},
		{"unclosed_generics", strings.Repeat("fn a<", 50000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverRustTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("Rust %s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2JVMAdversarialLinearTime(t *testing.T) {
	javaCases := []struct {
		name string
		src  string
	}{
		{"unclosed_annotation", strings.Repeat("@Test(", 50000)},
		{"stacked_test_annotations", strings.Repeat("@Test ", 50000)},
	}
	for _, tc := range javaCases {
		t.Run("java_"+tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverJavaTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("Java %s took too long: %v", tc.name, elapsed)
			}
		})
	}

	ktCases := []struct {
		name string
		src  string
	}{
		{"unclosed_annotation", strings.Repeat("@Test(", 50000)},
		{"unclosed_generics", strings.Repeat("fun <", 50000)},
	}
	for _, tc := range ktCases {
		t.Run("kotlin_"+tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverKotlinTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("Kotlin %s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2PHPAdversarialLinearTime(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"unclosed_attr", "<?php " + strings.Repeat("#[", 50000)},
		{"unclosed_pest_test", "<?php " + strings.Repeat("test(", 50000)},
		{"unmatched_close_bracket_before_class", "<?php " + strings.Repeat("] class A ", 50000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverPHPTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("PHP %s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2CppAdversarialLinearTime(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"unclosed_gtest", strings.Repeat("TEST(", 50000)},
		{"unclosed_static_assert", strings.Repeat("static_assert(", 50000)},
		{"many_angles_in_test", "TEST(" + strings.Repeat("a < ", 50000) + "b)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = DiscoverCppTestsSource(tc.src)
			if elapsed := time.Since(start); elapsed > r2MaxAdversarialDuration {
				t.Fatalf("C++ %s took too long: %v", tc.name, elapsed)
			}
		})
	}
}

func TestR2RustPathOnlyAndContentParity(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		rel          string
		content      string
		wantMatched  bool
		wantNeeds    bool
		wantContent  bool
		wantIsTest   bool
	}{
		{"src/main.py", "#[test]", false, false, true, false},
		{"src/foo_test.rs", "fn helper() {}", true, false, false, true},
		{"src/foo_tests.rs", "fn helper() {}", true, false, false, true},
		{"src/test_foo.rs", "fn helper() {}", true, false, false, true},
		{"tests/integration.rs", "fn helper() {}", true, false, false, true},
		{"crates/a/tests/api.rs", "fn helper() {}", true, false, false, true},
		{"tests/mod.rs", "pub fn helper() {}", false, true, false, false},
		{"tests/common.rs", "#[test]\nfn t() {}", false, true, true, true},
		{"src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }", false, true, false, false},
		{"src/unit.rs", "#[cfg(test)]\nmod tests {}", false, true, true, true},
		{"src/async_unit.rs", "#[tokio::test]\nasync fn t() {}", false, true, true, true},
		{"src/rstest_unit.rs", "#[rstest]\nfn t() {}", false, true, true, true},
		{"src/case_unit.rs", "#[test_case(1)]\nfn t() {}", false, true, true, true},
		{"src/wasm_unit.rs", "#[wasm_bindgen_test]\nfn t() {}", false, true, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.rel, func(t *testing.T) {
			fullPath := filepath.Join(dir, filepath.FromSlash(tc.rel))
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(fullPath, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("write: %v", err)
			}

			gotMatched, gotNeeds := IsRustTestPathOnly(fullPath, tc.rel)
			if gotMatched != tc.wantMatched || gotNeeds != tc.wantNeeds {
				t.Fatalf("IsRustTestPathOnly(%q) = (%v, %v), want (%v, %v)",
					tc.rel, gotMatched, gotNeeds, tc.wantMatched, tc.wantNeeds)
			}
			if gotContent := IsRustTestContent(tc.content); gotContent != tc.wantContent {
				t.Fatalf("IsRustTestContent(%q) = %v, want %v", tc.rel, gotContent, tc.wantContent)
			}
			gotFile := IsRustTestFile(fullPath, tc.rel)
			if gotFile != tc.wantIsTest {
				t.Fatalf("IsRustTestFile(%q) = %v, want %v", tc.rel, gotFile, tc.wantIsTest)
			}
			// Verify 1:1 composition equivalence with IsRustTestFile.
			composed := gotMatched || (gotNeeds && IsRustTestContent(tc.content))
			if composed != gotFile {
				t.Fatalf("composed matcher (%v) != IsRustTestFile (%v) for %q", composed, gotFile, tc.rel)
			}
		})
	}
}

func TestR2ZigPathOnlyAndContentParity(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		rel         string
		content     string
		wantMatched bool
		wantNeeds   bool
		wantContent bool
		wantIsTest  bool
	}{
		{"src/main.rs", `test "x" {}`, false, false, true, false},
		{"src/math_test.zig", "pub fn add() void {}", true, false, false, true},
		{"src/test_math.zig", "pub fn add() void {}", true, false, false, true},
		{"tests/suite.zig", "pub fn helper() void {}", true, false, false, true},
		{"test/unit.zig", "pub fn helper() void {}", true, false, false, true},
		{"src/lib.zig", "pub fn add(a: i32, b: i32) i32 { return a + b; }", false, true, false, false},
		{"src/inline_named.zig", "const x = 1;\ntest \"adds\" {\n}\n", false, true, true, true},
		{"src/inline_anon.zig", "test {\n}\n", false, true, true, true},
		{"src/inline_decl.zig", "test Foo {\n}\n", false, true, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.rel, func(t *testing.T) {
			fullPath := filepath.Join(dir, filepath.FromSlash(tc.rel))
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(fullPath, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("write: %v", err)
			}

			gotMatched, gotNeeds := IsZigTestPathOnly(fullPath, tc.rel)
			if gotMatched != tc.wantMatched || gotNeeds != tc.wantNeeds {
				t.Fatalf("IsZigTestPathOnly(%q) = (%v, %v), want (%v, %v)",
					tc.rel, gotMatched, gotNeeds, tc.wantMatched, tc.wantNeeds)
			}
			if gotContent := IsZigTestContent(tc.content); gotContent != tc.wantContent {
				t.Fatalf("IsZigTestContent(%q) = %v, want %v", tc.rel, gotContent, tc.wantContent)
			}
			gotFile := IsZigTestFile(fullPath, tc.rel)
			if gotFile != tc.wantIsTest {
				t.Fatalf("IsZigTestFile(%q) = %v, want %v", tc.rel, gotFile, tc.wantIsTest)
			}
			composed := gotMatched || (gotNeeds && IsZigTestContent(tc.content))
			if composed != gotFile {
				t.Fatalf("composed matcher (%v) != IsZigTestFile (%v) for %q", composed, gotFile, tc.rel)
			}
		})
	}
}

func TestR2AdversarialVBNetSingleLineBracketAndHashLinearTime(t *testing.T) {
	const trailingTest = "\nClass Suite\n<Fact>\nPublic Sub RealTest()\nEnd Sub\nEnd Class\n"
	const maxDuration = 200 * time.Millisecond

	cases := []struct {
		name string
		src  string
	}{
		{"matched_brackets", strings.Repeat("[a]", 100000) + trailingTest},
		{"unmatched_brackets", strings.Repeat("[", 100000) + trailingTest},
		{"matched_hashes", "a" + strings.Repeat("#1#", 100000) + trailingTest},
		{"unmatched_hashes_even", "a" + strings.Repeat("#", 100000) + trailingTest},
		{"unmatched_hashes_odd", "a" + strings.Repeat("#", 100001) + trailingTest},
		{"interpolated_matched_brackets", `Dim s = $"{` + strings.Repeat("[a]", 100000) + `}"` + trailingTest},
		{"interpolated_matched_hashes", `Dim s = $"{` + strings.Repeat("#1#", 100000) + `}"` + trailingTest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			res := DiscoverVBNetTestsSource(tc.src)
			elapsed := time.Since(start)
			if elapsed > maxDuration {
				t.Fatalf("VB.NET %s took %v (limit %v)", tc.name, elapsed, maxDuration)
			}
			if res.ParseError != "" {
				t.Fatalf("VB.NET %s unexpected ParseError: %q", tc.name, res.ParseError)
			}
			if len(res.LiteralTests) != 1 || res.LiteralTests[0] != "Suite.RealTest" {
				t.Fatalf("VB.NET %s expected [Suite.RealTest], got %+v", tc.name, res.LiteralTests)
			}
		})
	}
}

func TestR2AdversarialClassModuleOutputBudget(t *testing.T) {
	hugeName := strings.Repeat("A", 1<<20) // 1 MiB identifier/suite name
	const testCount = 50                   // ~50 MiB > 40 MiB MaxDiscoveredTestBytes

	buildHugeBody := func(prefix, perTest, suffix string) string {
		var b strings.Builder
		b.Grow(len(prefix) + testCount*len(perTest) + len(suffix))
		b.WriteString(prefix)
		for i := 0; i < testCount; i++ {
			b.WriteString(perTest)
		}
		b.WriteString(suffix)
		return b.String()
	}

	buildDeepRust := func() string {
		const depth = 5000
		const tests = 3000 // ~15 KB prefix * 3000 = ~45 MB > 40 MiB budget
		var b strings.Builder
		b.Grow(depth*8 + tests*16)
		for i := 0; i < depth; i++ {
			b.WriteString("mod aa{")
		}
		for i := 0; i < tests; i++ {
			b.WriteString("#[test]fn t(){}")
		}
		for i := 0; i < depth; i++ {
			b.WriteByte('}')
		}
		return b.String()
	}

	buildDeepJava := func() string {
		const depth = 5000
		const tests = 3000
		var b strings.Builder
		b.Grow(depth*10 + tests*18)
		for i := 0; i < depth; i++ {
			b.WriteString("class AA{")
		}
		for i := 0; i < tests; i++ {
			b.WriteString("@Test void t(){}")
		}
		for i := 0; i < depth; i++ {
			b.WriteByte('}')
		}
		return b.String()
	}

	buildDeepKotlin := func() string {
		const depth = 5000
		const tests = 3000
		var b strings.Builder
		b.Grow(depth*10 + tests*17)
		for i := 0; i < depth; i++ {
			b.WriteString("class AA{")
		}
		for i := 0; i < tests; i++ {
			b.WriteString("@Test fun t(){}")
		}
		for i := 0; i < depth; i++ {
			b.WriteByte('}')
		}
		return b.String()
	}

	cases := []struct {
		name     string
		discover func(string) DiscoveredFileTests
		src      string
	}{
		{
			name:     "rust_deep_nested_mods",
			discover: DiscoverRustTestsSource,
			src:      buildDeepRust(),
		},
		{
			name:     "rust_huge_mod_name",
			discover: DiscoverRustTestsSource,
			src:      buildHugeBody("mod "+hugeName+" {\n", "#[test] fn t() {}\n", "}\n"),
		},
		{
			name:     "java_deep_nested_classes",
			discover: DiscoverJavaTestsSource,
			src:      buildDeepJava(),
		},
		{
			name:     "java_huge_class_name",
			discover: DiscoverJavaTestsSource,
			src:      buildHugeBody("class "+hugeName+" {\n", "@Test void t() {}\n", "}\n"),
		},
		{
			name:     "kotlin_deep_nested_classes",
			discover: DiscoverKotlinTestsSource,
			src:      buildDeepKotlin(),
		},
		{
			name:     "kotlin_huge_class_name",
			discover: DiscoverKotlinTestsSource,
			src:      buildHugeBody("class "+hugeName+" {\n", "@Test fun t() {}\n", "}\n"),
		},
		{
			name:     "csharp_huge_class_name",
			discover: DiscoverCSharpTestsSource,
			src:      buildHugeBody("class "+hugeName+" {\n", "[Fact] public void T() {}\n", "}\n"),
		},
		{
			name:     "swift_testing_huge_struct_name",
			discover: DiscoverSwiftTestsSource,
			src:      buildHugeBody("struct "+hugeName+" {\n", "@Test func t() {}\n", "}\n"),
		},
		{
			name:     "swift_xctest_huge_class_name",
			discover: DiscoverSwiftTestsSource,
			src:      buildHugeBody("class "+hugeName+": XCTestCase {\n", "func testA() {}\n", "}\n"),
		},
		{
			name:     "php_phpunit_huge_class_name",
			discover: DiscoverPHPTestsSource,
			src:      buildHugeBody("<?php class "+hugeName+" {\n", "public function testA() {}\n", "}\n"),
		},
		{
			name:     "vbnet_huge_class_name",
			discover: DiscoverVBNetTestsSource,
			src:      buildHugeBody("Class "+hugeName+"\n", "<Fact>\nPublic Sub T()\nEnd Sub\n", "End Class\n"),
		},
		{
			name:     "scala_junit_huge_class_name",
			discover: DiscoverScalaTestsSource,
			src:      buildHugeBody("class "+hugeName+" {\n", "@Test def t(): Unit = {}\n", "}\n"),
		},
		{
			name:     "scala_suite_huge_describe_name",
			discover: DiscoverScalaTestsSource,
			src:      buildHugeBody(`describe("`+hugeName+`") {`+"\n", `test("dup") {}`+"\n", "}\n"),
		},
		{
			name:     "python_huge_class_name",
			discover: DiscoverPythonTestsSource,
			src:      buildHugeBody("class Test"+hugeName+":\n", "    def test_a(self): pass\n", ""),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			res := tc.discover(tc.src)
			elapsed := time.Since(start)
			if elapsed > r2MaxAdversarialDuration {
				t.Fatalf("%s took too long: %v", tc.name, elapsed)
			}
			if res.ParseError != DiscoveredOutputBudgetError {
				t.Fatalf("%s ParseError = %q, want %q", tc.name, res.ParseError, DiscoveredOutputBudgetError)
			}
			if len(res.LiteralTests) != 0 {
				t.Fatalf("%s expected 0 LiteralTests on budget overflow, got %d", tc.name, len(res.LiteralTests))
			}
		})
	}

	t.Run("python_discover_and_scan_huge_class_name", func(t *testing.T) {
		src := buildHugeBody("class Test"+hugeName+":\n", "    def test_a(self): pass\n", "")
		start := time.Now()
		res, findings, err := DiscoverAndScanPythonSource(src, "tests/test_huge.py")
		elapsed := time.Since(start)
		if elapsed > r2MaxAdversarialDuration {
			t.Fatalf("DiscoverAndScanPythonSource took too long: %v", elapsed)
		}
		if err != nil {
			t.Fatalf("DiscoverAndScanPythonSource unexpected error: %v", err)
		}
		if res.ParseError != DiscoveredOutputBudgetError {
			t.Fatalf("DiscoverAndScanPythonSource ParseError = %q, want %q", res.ParseError, DiscoveredOutputBudgetError)
		}
		if len(res.LiteralTests) != 0 {
			t.Fatalf("DiscoverAndScanPythonSource expected 0 LiteralTests, got %d", len(res.LiteralTests))
		}
		if len(findings) != 0 {
			t.Fatalf("DiscoverAndScanPythonSource expected 0 findings, got %d", len(findings))
		}
	})
}
