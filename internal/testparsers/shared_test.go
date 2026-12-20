package testparsers

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func TestTypesAndReadTestFileUTF8(t *testing.T) {
	if MaxParserReadBytes != 10*1024*1024 {
		t.Fatalf("MaxParserReadBytes = %d, want %d", MaxParserReadBytes, 10*1024*1024)
	}
	for _, mode := range []string{DocReaderModeAST, DocReaderModeLexer, DocReaderModeNonFileIODSL} {
		if !ValidDocReaderModes[mode] {
			t.Errorf("ValidDocReaderModes missing %q", mode)
		}
	}
	if len(ValidDocReaderModes) != 3 {
		t.Errorf("ValidDocReaderModes has %d entries, want 3", len(ValidDocReaderModes))
	}

	// Verify exact JSON field names matching v0.9.0 CLI contract.
	finding := DocReaderFinding{
		File:     "tests/app_test.go",
		TestName: "<module>",
		Line:     12,
		DocRef:   "README.md",
		Language: "Go",
	}
	rawJSON, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("marshal DocReaderFinding: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal DocReaderFinding: %v", err)
	}
	for _, key := range []string{"file", "test_name", "line", "doc_ref", "language"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("DocReaderFinding JSON missing key %q: %s", key, string(rawJSON))
		}
	}

	tmp := t.TempDir()

	// BOM + CRLF + lone CR normalization.
	bomPath := filepath.Join(tmp, "bom_crlf.go")
	if err := os.WriteFile(bomPath, []byte("\xef\xbb\xbfline1\r\nline2\rline3\n"), 0o644); err != nil {
		t.Fatalf("write bom file: %v", err)
	}
	got, err := ReadTestFileUTF8(bomPath)
	if err != nil {
		t.Fatalf("ReadTestFileUTF8(bom): %v", err)
	}
	if want := "line1\nline2\nline3\n"; got != want {
		t.Errorf("ReadTestFileUTF8(bom) = %q, want %q", got, want)
	}

	// Oversized file rejected via ReadTestFileUTF8Bounded.
	bigPath := filepath.Join(tmp, "big.txt")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("a", 64)), 0o644); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := ReadTestFileUTF8Bounded(bigPath, 16); !errors.Is(err, fsutil.ErrFileTooLarge) {
		t.Errorf("ReadTestFileUTF8Bounded oversized err = %v, want ErrFileTooLarge", err)
	}

	// Invalid UTF-8 rejected.
	badUTF8 := filepath.Join(tmp, "bad_utf8.txt")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 'a'}, 0o644); err != nil {
		t.Fatalf("write bad utf8: %v", err)
	}
	if _, err := ReadTestFileUTF8(badUTF8); !errors.Is(err, fsutil.ErrInvalidUTF8) {
		t.Errorf("ReadTestFileUTF8 invalid UTF-8 err = %v, want ErrInvalidUTF8", err)
	}

	// Directory rejected as non-regular file.
	if _, err := ReadTestFileUTF8(tmp); err == nil {
		t.Errorf("ReadTestFileUTF8(dir) expected error, got nil")
	}

	// Symlink rejected (skip if platform denies symlink creation).
	linkPath := filepath.Join(tmp, "link.go")
	if err := os.Symlink(bomPath, linkPath); err == nil {
		if _, err := ReadTestFileUTF8(linkPath); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Errorf("ReadTestFileUTF8(symlink) err = %v, want ErrSymlinkOrJunction", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("os.Symlink failed: %v", err)
	}
}

func TestDecodeCStringAndRustCharLiteral(t *testing.T) {
	if got, want := DecodeCString(`a\nb\tc\"d\'e\\f\0\q`), "a\nb\tc\"d'e\\f\x00q"; got != want {
		t.Errorf("DecodeCString = %q, want %q", got, want)
	}
	if got, want := DecodeCString(`café\é`), "caféé"; got != want {
		t.Errorf("DecodeCString UTF-8 = %q, want %q", got, want)
	}

	charCases := []struct {
		src     string
		wantOK  bool
		wantEnd int
	}{
		{`'a'`, true, 3},
		{`'"'`, true, 3},
		{`'\n'`, true, 4},
		{`'\''`, true, 4},
		{`'\x7f'`, true, 6},
		{`'\u{1F600}'`, true, 11},
		{`'\u0041'`, true, 8},
		{`'é'`, true, 4},
		{`'😀'`, true, 6},
		{`'a lifetime`, false, 0},
		{`''`, false, 0},
		{"'\n'", false, 0},
	}
	for _, tc := range charCases {
		end, ok := MatchRustCharLiteral(tc.src, 0)
		if ok != tc.wantOK || (ok && end != tc.wantEnd) {
			t.Errorf("MatchRustCharLiteral(%q) = (%d, %v), want (%d, %v)", tc.src, end, ok, tc.wantEnd, tc.wantOK)
		}
	}
}

func TestTokenizeCFamilyCommentsStringsAndSkipHelpers(t *testing.T) {
	// 1. Go comments + raw backtick strings + line tracking.
	goCfg := DefaultLexerConfig()
	goCfg.BacktickRawStrings = true
	goSrc := "package p\n// func TestHidden()\n/* func BenchmarkHidden() */\nconst s = `\nfunc TestInRaw() {}\n`\nfunc TestReal() {}\n"
	goToks := TokenizeCFamily(goSrc, &goCfg)
	var goIdents []string
	for _, tk := range goToks {
		if tk.Kind == TokIdent {
			goIdents = append(goIdents, tk.Value)
		}
	}
	if got := strings.Join(goIdents, ","); got != "package,p,const,s,func,TestReal" {
		t.Errorf("Go idents = %q, want package,p,const,s,func,TestReal", got)
	}

	// 2. Rust nested block comments, raw strings, byte strings, lifetimes, raw ident.
	rustCfg := DefaultLexerConfig()
	rustCfg.NestedBlockComments = true
	rustCfg.SingleQuoteStrings = false
	rustCfg.RustCharAndLifetimes = true
	rustCfg.RustRawStrings = true
	rustSrc := "/* outer /* nested #[test] fn hidden() {} */ still comment */\n" +
		"let a = r#\"#[test] fn in_raw() {}\"#;\n" +
		"let b = br##\"}\"##;\n" +
		"let c = cr#\"{\\\"\"#;\n" +
		"let d = b'{';\n" +
		"fn borrow<'a>(r#type: &'a str) {}\n"
	rustToks := TokenizeCFamily(rustSrc, &rustCfg)
	foundRawIdent := false
	foundHidden := false
	for _, tk := range rustToks {
		if tk.Kind == TokIdent && tk.Value == "r#type" {
			foundRawIdent = true
		}
		if tk.Kind == TokIdent && (tk.Value == "hidden" || tk.Value == "in_raw") {
			foundHidden = true
		}
	}
	if !foundRawIdent {
		t.Errorf("Rust r#type raw identifier not emitted: %+v", rustToks)
	}
	if foundHidden {
		t.Errorf("Rust hidden identifiers leaked from comment/raw string: %+v", rustToks)
	}

	// 3. Kotlin triple-quoted raw strings with trailing quotes, interpolation, and backtick idents.
	ktCfg := DefaultLexerConfig()
	ktCfg.NestedBlockComments = true
	ktCfg.TripleQuoteStrings = true
	ktCfg.TripleQuoteRaw = true
	ktCfg.BacktickIdentifiers = true
	ktCfg.KotlinInterpolatedStrings = true
	ktSrc := "val a = \"\"\"\"hello\"\"\"\"\nval b = \"brace ${x ?: \"}\"}\"\n@Test fun `adds two numbers`() {}\n"
	ktToks := TokenizeCFamily(ktSrc, &ktCfg)
	foundBacktick := ""
	for _, tk := range ktToks {
		if tk.Kind == TokBacktickIdent {
			foundBacktick = tk.Value
		}
	}
	if foundBacktick != "adds two numbers" {
		t.Errorf("Kotlin backtick ident = %q, want %q", foundBacktick, "adds two numbers")
	}

	// 4. C# verbatim, raw, interpolated strings + preprocessor diagnostics.
	csCfg := DefaultLexerConfig()
	csCfg.CSharpVerbatimStrings = true
	csCfg.CSharpRawStrings = true
	csCfg.CSharpInterpolatedStrings = true
	csCfg.CPreprocessorDiagnostics = true
	csSrc := "#region Billing's tests\n" +
		"#warning don't fail\n" +
		"var a = @\"[Fact] \"\"quoted\"\"\";\n" +
		"var b = $$\"\"\"brace {{x ?? \"}\"}} end\"\"\";\n" +
		"var @class = $\"val {y ?? \"}\"}\";\n" +
		"[Fact] public void Works() {}\n" +
		"#endregion\n"
	csToks := TokenizeCFamily(csSrc, &csCfg)
	hasFact, hasWorks, hasClassIdent := false, false, false
	for _, tk := range csToks {
		if tk.Kind == TokIdent {
			switch tk.Value {
			case "Fact":
				hasFact = true
			case "Works":
				hasWorks = true
			case "class":
				hasClassIdent = true
			}
		}
	}
	if !hasFact || !hasWorks || !hasClassIdent {
		t.Errorf("C# tokens missing expected idents (Fact=%v Works=%v class=%v): %+v", hasFact, hasWorks, hasClassIdent, csToks)
	}

	// 5. Swift extended strings and interpolation with nested braces.
	swCfg := DefaultLexerConfig()
	swCfg.NestedBlockComments = true
	swCfg.TripleQuoteStrings = true
	swCfg.SwiftExtendedStrings = true
	swCfg.SwiftInterpolatedStrings = true
	swSrc := "let e = #\"@Test func fake() {}\"#\nlet m = \"val \\(x ?? \"{\")\"\n@Test func real() {}\n"
	swToks := TokenizeCFamily(swSrc, &swCfg)
	hasReal, hasFake := false, false
	for _, tk := range swToks {
		if tk.Kind == TokIdent && tk.Value == "real" {
			hasReal = true
		}
		if tk.Kind == TokIdent && tk.Value == "fake" {
			hasFake = true
		}
	}
	if !hasReal || hasFake {
		t.Errorf("Swift tokens wrong (real=%v fake=%v): %+v", hasReal, hasFake, swToks)
	}

	// 6. PHP docblock, hash comments vs #[Test], heredoc/nowdoc, single-quote escapes, interpolation.
	phpCfg := DefaultLexerConfig()
	phpCfg.HashLineComments = true
	phpCfg.EmitDocblocks = true
	phpCfg.PHPHeredoc = true
	phpCfg.AllowDollarIdent = true
	phpCfg.PHPInterpolatedStrings = true
	phpCfg.PHPSingleQuoteEscapes = true
	phpSrc := "<?php\n" +
		"# function hiddenHash() {}\n" +
		"$h = <<<'EOT'\nfunction hiddenNowdoc() {}\nEOT;\n" +
		"$d = <<<EOF\nhello $name\nEOF;\n" +
		"$s = 'keeps \\n and \\'quote\\' and \\\\slash';\n" +
		"$i = \"{$arr[\"{\"]}\";\n" +
		"/** @test */\n#[Test]\nfunction realPhp() {}\n"
	phpToks := TokenizeCFamily(phpSrc, &phpCfg)
	var sawDocblock, sawSingleDecoded, sawDynamicHeredoc, sawHashAttr, sawRealPhp bool
	for idx, tk := range phpToks {
		if tk.Kind == TokDocblock && strings.Contains(tk.Value, "@test") {
			sawDocblock = true
		}
		if tk.Kind == TokString && tk.Value == `keeps \n and 'quote' and \slash` {
			sawSingleDecoded = true
		}
		if tk.Kind == TokTemplateDynamic && strings.Contains(tk.Value, "$name") {
			sawDynamicHeredoc = true
		}
		if tk.Kind == TokPunct && tk.Value == "#" && idx+1 < len(phpToks) && phpToks[idx+1].Value == "[" {
			sawHashAttr = true
		}
		if tk.Kind == TokIdent && tk.Value == "realPhp" {
			sawRealPhp = true
		}
	}
	if !sawDocblock || !sawSingleDecoded || !sawDynamicHeredoc || !sawHashAttr || !sawRealPhp {
		t.Errorf("PHP token check failed: doc=%v single=%v dynHeredoc=%v attr=%v real=%v",
			sawDocblock, sawSingleDecoded, sawDynamicHeredoc, sawHashAttr, sawRealPhp)
	}

	// 7. C++ raw strings, digit separators, and #warning with line continuation.
	cppCfg := DefaultLexerConfig()
	cppCfg.CPPRawStrings = true
	cppCfg.CPreprocessorDiagnostics = true
	cppSrc := "#warning don't break \\\n  still warning's line\n" +
		"auto s = R\"delim(TEST(A, Fake))delim\";\n" +
		"int n = 1'000'000;\n" +
		"TEST(Suite, Real) {}\n"
	cppToks := TokenizeCFamily(cppSrc, &cppCfg)
	hasCppReal, hasCppNum, hasCppFake := false, false, false
	for _, tk := range cppToks {
		if tk.Kind == TokIdent && tk.Value == "Real" {
			hasCppReal = true
		}
		if tk.Kind == TokIdent && tk.Value == "Fake" {
			hasCppFake = true
		}
		if tk.Kind == TokNumber && tk.Value == "1'000'000" {
			hasCppNum = true
		}
	}
	if !hasCppReal || !hasCppNum || hasCppFake {
		t.Errorf("C++ tokens wrong (real=%v num=%v fake=%v)", hasCppReal, hasCppNum, hasCppFake)
	}

	// 8. Zig multiline strings & disabled block comments.
	zigCfg := DefaultLexerConfig()
	zigCfg.BlockComments = false
	zigCfg.ZigMultilineStrings = true
	zigSrc := "const txt =\n    \\\\test \"hidden\" {}\n;\ntest \"real zig\" {}\n"
	zigToks := TokenizeCFamily(zigSrc, &zigCfg)
	hasZigRaw, hasZigReal := false, false
	for _, tk := range zigToks {
		if tk.Kind == TokRawString && strings.Contains(tk.Value, "hidden") {
			hasZigRaw = true
		}
		if tk.Kind == TokString && tk.Value == "real zig" {
			hasZigReal = true
		}
	}
	if !hasZigRaw || !hasZigReal {
		t.Errorf("Zig tokens wrong (raw=%v real=%v)", hasZigRaw, hasZigReal)
	}

	// 9. Dart & Scala strings.
	dartCfg := DefaultLexerConfig()
	dartCfg.DartStrings = true
	dartToks := TokenizeCFamily(`test('literal', () {}); test("dyn $x", () {}); test(r'raw\n', () {});`, &dartCfg)
	var dartKinds []string
	for _, tk := range dartToks {
		if tk.Kind == TokString || tk.Kind == TokRawString || tk.Kind == TokTemplateDynamic {
			dartKinds = append(dartKinds, tk.Kind+":"+tk.Value)
		}
	}
	if got := strings.Join(dartKinds, "|"); got != `STRING:literal|TEMPLATE_DYNAMIC:dyn $x|RAW_STRING:raw\n` {
		t.Errorf("Dart string tokens = %q", got)
	}

	scalaCfg := DefaultLexerConfig()
	scalaCfg.NestedBlockComments = true
	scalaCfg.SingleQuoteStrings = false
	scalaCfg.RustCharAndLifetimes = true
	scalaCfg.BacktickIdentifiers = true
	scalaCfg.TripleQuoteStrings = true
	scalaCfg.TripleQuoteRaw = true
	scalaCfg.ScalaStrings = true
	scalaToks := TokenizeCFamily(`val a = s"hi $x"; val b = raw"a\nb"; return "ok"; val c = s"cost $$5"`, &scalaCfg)
	var scalaStrings []string
	for _, tk := range scalaToks {
		if tk.Kind == TokString || tk.Kind == TokRawString || tk.Kind == TokTemplateDynamic {
			scalaStrings = append(scalaStrings, tk.Kind+":"+tk.Value)
		}
	}
	if got := strings.Join(scalaStrings, "|"); got != `TEMPLATE_DYNAMIC:hi $x|STRING:a\nb|STRING:ok|STRING:cost $$5` {
		t.Errorf("Scala string tokens = %q", got)
	}

	// 10. SkipBalanced & SkipAngleBrackets.
	genToks := TokenizeCFamily(`fn<T: Fn(i32) -> Result<Vec<i32>, E>>(x) { a }`, nil)
	angleIdx := -1
	parenIdx := -1
	for idx, tk := range genToks {
		if tk.Kind == TokPunct && tk.Value == "<" && angleIdx == -1 {
			angleIdx = idx
		}
	}
	afterAngle, ok := SkipAngleBrackets(genToks, angleIdx)
	if !ok || afterAngle >= len(genToks) || genToks[afterAngle].Value != "(" {
		t.Fatalf("SkipAngleBrackets = (%d, %v), next=%+v", afterAngle, ok, genToks)
	}
	parenIdx = afterAngle
	afterParen, ok := SkipBalanced(genToks, parenIdx, "(", ")")
	if !ok || afterParen >= len(genToks) || genToks[afterParen].Value != "{" {
		t.Fatalf("SkipBalanced = (%d, %v)", afterParen, ok)
	}

	unclosedAngle := TokenizeCFamily(`test.each<Unclosed; test("ok")`, nil)
	if _, ok := SkipAngleBrackets(unclosedAngle, 3); ok {
		t.Errorf("SkipAngleBrackets should reject angle bracket interrupted by ';'")
	}
}

func TestLooksLikeDocRef(t *testing.T) {
	positives := []string{
		"README.md",
		"GEMINI.md",
		"AGENTS.md",
		"CLAUDE.md",
		"CONTRIBUTING.md",
		"CHANGELOG.md",
		"SECURITY.md",
		"CODE_OF_CONDUCT.md",
		"ACCESSIBILITY.md",
		"../README.md",
		`docs\intent.md`,
		"docs/how-it-works.md",
		"/repo/docs/tests.md",
		"sub/docs/guide/setup.md",
		"skills/steward-sweep/SKILL.md",
		"../skills/steward-init/SKILL.md",
		".github/copilot-instructions.md",
		".github/instructions/go.instructions.md",
		".junie/guidelines.md",
		".cursor/rules/style.mdc",
		"other_test.go",
		"tests/test_other.py",
		"src/foo.spec.ts",
		"tests/other.rs",
		// SEC-1 Vector A: ".." traversal escaping synthetic fixture or temp prefixes MUST be flagged.
		"testdata/../README.md",
		"fixtures/../../docs/intent.md",
		"/tmp/../docs/intent.md",
		"/var/tmp/../../README.md",
		"testdata/../testdata/README.md",
		"__fixtures__/../foo.spec.ts",
		"TestDrive:/../README.md",
		// C-R4-1 + sibling defects: drive-relative TestDrive:/TestRegistry:, C:../, and non-canonical /tmp escapes.
		"TestDrive:../docs/intent.md",
		`TestDrive:..\README.md`,
		"TestRegistry:../README.md",
		"TestDrive:../Other.Tests.ps1",
		"TestDrive:/../Other.Tests.ps1",
		"TestRegistry:../foo_test.go",
		"TestDrive:sub/../README.md",
		"C:../foo_test.go",
		"C:./foo_test.go",
		"C:./README.md",
		"C:sub/../foo_test.go",
		"C:sub/../README.md",
		"C:./docs/intent.md",
		"C:./skills/steward-sweep/SKILL.md",
		"TestDrive:///../Other.Tests.ps1",
		"C:/../tmp/../README.md",
		"//tmp/../tmp/README.md",
		"/./tmp/../tmp/README.md",
		"/var//tmp/../var/tmp/README.md",
		"/var/./tmp/../tmp/README.md",
		"/foo/../tmp/../tmp/README.md",
	}
	for _, p := range positives {
		if !LooksLikeDocRef(p) {
			t.Errorf("LooksLikeDocRef(%q) = false, want true", p)
		}
	}

	negatives := []string{
		"",
		"   ",
		"https://example.com/README.md",
		"http://example.com/docs/intent.md",
		"docs/intent.md#section",
		"README.md#install",
		"/tmp/README.md",
		"/tmp/other_test.go",
		"/var/tmp/docs/intent.md",
		"TestDrive:/README.md",
		"TestRegistry:/docs/a.md",
		"TestDrive:README.md",
		"TestRegistry:docs/a.md",
		"TestDrive:foo..bar/README.md",
		"/var/tmp/sub/../README.md",
		"../testdata/README.md",
		"x:foo_test.go",
		"notes.md",
		"fixture/sample.md",
		"docs/config.toml",
		"testdata/other_test.go",
		"testdata/sub/../other_test.go",
		"/tmp/sub/../README.md",
		"internal/pkg/testdata/README.md",
		"fixtures/test_sample.py",
		"__fixtures__/foo.spec.ts",
		".stewardkit/specialists/backend/SKILL.md",
		"error: foo_test.go",
		"failed reading other_test.go",
	}
	for _, n := range negatives {
		if LooksLikeDocRef(n) {
			t.Errorf("LooksLikeDocRef(%q) = true, want false", n)
		}
	}
	if isSyntheticOrTempExemptPath("TestDrive:..") {
		t.Errorf("isSyntheticOrTempExemptPath(%q) = true, want false", "TestDrive:..")
	}

	// Self-read vs sibling-read disambiguation via LooksLikeDocRefForFile.
	selfCases := []struct {
		ref     string
		curFile string
		want    bool
	}{
		{ref: "foo_test.go", curFile: "internal/a/foo_test.go", want: false},
		{ref: "./foo_test.go", curFile: "internal/a/foo_test.go", want: false},
		{ref: "internal/a/foo_test.go", curFile: "internal/a/foo_test.go", want: false},
		{ref: "../a/foo_test.go", curFile: "internal/a/foo_test.go", want: false},
		{ref: "/repo/internal/a/foo_test.go", curFile: "internal/a/foo_test.go", want: false},
		{ref: "C:/repo/a/foo_test.go", curFile: "a/foo_test.go", want: false},
		{ref: "/abs/repo/a/foo_test.go", curFile: "a/foo_test.go", want: false},
		{ref: "internal/b/foo_test.go", curFile: "internal/a/foo_test.go", want: true},
		{ref: "bar_test.go", curFile: "internal/a/foo_test.go", want: true},
		{ref: "sub/foo_test.go", curFile: "foo_test.go", want: true},
		{ref: "other/a/foo_test.go", curFile: "a/foo_test.go", want: true},
		{ref: "../other/a/foo_test.go", curFile: "a/foo_test.go", want: true},
		{ref: "../foo_test.go", curFile: "a/foo_test.go", want: true},
		{ref: "test_self.py", curFile: "tests/test_self.py", want: false},
		{ref: "tests/test_other.py", curFile: "tests/test_self.py", want: true},
	}
	for _, tc := range selfCases {
		if got := LooksLikeDocRefForFile(tc.ref, tc.curFile); got != tc.want {
			t.Errorf("LooksLikeDocRefForFile(%q, %q) = %v, want %v", tc.ref, tc.curFile, got, tc.want)
		}
	}

	// SEC-1 Vector A & B: lookahead suppression scoping & temp-path traversal checks.
	t.Run("SEC1_BypassVectors", func(t *testing.T) {
		// Contiguous synthetic fixture join stays suppressed.
		if got := ScanSourceForDocReaders(
			"package p\nfunc TestFixture(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"testdata\", \"other_test.go\")) }\n",
			"Go", "pkg/a_test.go",
		); len(got) != 0 {
			t.Errorf("contiguous testdata join should be suppressed, got %+v", got)
		}
		if got := ScanSourceForDocReaders(
			"package p\nfunc TestTmpJoin(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"/tmp/\", \"README.md\")) }\n",
			"Go", "pkg/a_test.go",
		); len(got) != 0 {
			t.Errorf("safe /tmp/ join should be suppressed, got %+v", got)
		}

		// Traversal & cross-call boundaries MUST be flagged.
		mustFlag := []struct {
			name string
			lang string
			rel  string
			src  string
		}{
			{
				name: "go_testdata_dotdot_join",
				lang: "Go",
				rel:  "pkg/a_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"testdata\", \"..\", \"docs\", \"intent.md\")) }\n",
			},
			{
				name: "go_helper_tmp_cross_call",
				lang: "Go",
				rel:  "pkg/a_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _ = helper(\"tmp\", os.ReadFile(\"docs/intent.md\")) }\n",
			},
			{
				name: "go_tmp_dotdot_literal",
				lang: "Go",
				rel:  "pkg/a_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(\"/tmp/../docs/intent.md\") }\n",
			},
			{
				name: "go_tmp_dotdot_join",
				lang: "Go",
				rel:  "pkg/a_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"/tmp/\", \"..\", \"docs\", \"intent.md\")) }\n",
			},
			{
				name: "go_root_reads_sub_same_basename",
				lang: "Go",
				rel:  "foo_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(\"sub/foo_test.go\") }\n",
			},
			{
				name: "go_nested_reads_other_same_suffix",
				lang: "Go",
				rel:  "a/foo_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(\"other/a/foo_test.go\") }\n",
			},
			{
				name: "go_nested_reads_dotdot_other_same_suffix",
				lang: "Go",
				rel:  "a/foo_test.go",
				src:  "package p\nfunc TestBypass(t *testing.T) { _, _ = os.ReadFile(\"../other/a/foo_test.go\") }\n",
			},
			{
				name: "js_testdata_dotdot_join",
				lang: "JS/TS/TSX",
				rel:  "tests/a.spec.ts",
				src:  "import fs from 'fs';\ntest('b', () => { fs.readFileSync(path.join('testdata', '..', 'docs', 'intent.md')); });\n",
			},
			{
				name: "js_helper_tmp_cross_call",
				lang: "JS/TS/TSX",
				rel:  "tests/a.spec.ts",
				src:  "import fs from 'fs';\ntest('b', () => { helper('tmp', fs.readFileSync('docs/intent.md')); });\n",
			},
			{
				name: "rust_tmp_dotdot_literal",
				lang: "Rust",
				rel:  "tests/a_test.rs",
				src:  "#[test]\nfn b() { let _ = std::fs::read_to_string(\"/tmp/../docs/intent.md\"); }\n",
			},
			{
				name: "rust_fixtures_dotdot_literal",
				lang: "Rust",
				rel:  "tests/a_test.rs",
				src:  "#[test]\nfn b() { let _ = std::fs::read_to_string(\"fixtures/../../docs/intent.md\"); }\n",
			},
		}
		for _, tc := range mustFlag {
			if got := ScanSourceForDocReaders(tc.src, tc.lang, tc.rel); len(got) == 0 {
				t.Errorf("%s: expected doc-reader finding, got 0", tc.name)
			}
		}

		// Direct extractDocRefsFromText check for cross-call boundary inside a single window.
		if refs := extractDocRefsFromText(`helper("tmp", os.ReadFile("docs/intent.md"))`, "", "c_style", true, "pkg/a_test.go"); len(refs) != 1 || refs[0] != "docs/intent.md" {
			t.Errorf("extractDocRefsFromText cross-call = %v, want [docs/intent.md]", refs)
		}
	})
}

func TestStripCommentsPreservingLines(t *testing.T) {
	cases := []struct {
		name     string
		style    string
		nested   bool
		rawBT    bool
		src      string
		wantText string
		noSubstr string
	}{
		{
			name:     "c_style",
			style:    "c_style",
			src:      "a\n// comment README.md\n/* multi\nline README.md */\nb\n",
			noSubstr: "README.md",
		},
		{
			name:     "rust_nested",
			style:    "rust_nested",
			nested:   true,
			src:      "/* outer /* inner README.md */ still AGENTS.md */\nlet x = r#\"// kept\"#;\n",
			wantText: "kept",
			noSubstr: "AGENTS.md",
		},
		{
			name:     "hash_ruby_and_pod",
			style:    "hash",
			src:      "=begin\nFile.read('README.md')\n=end\n=pod\nopen('AGENTS.md')\n=cut\nx = 1 # README.md\n",
			wantText: "x = 1",
			noSubstr: "README.md",
		},
		{
			name:     "powershell",
			style:    "powershell",
			src:      "<#\nGet-Content README.md\n#>\n$x = 1 # AGENTS.md\n",
			wantText: "$x = 1",
			noSubstr: "README.md",
		},
		{
			name:     "lua",
			style:    "double_dash_lua",
			src:      "--[=[\nio.open('README.md')\n]=]\nlocal s = [[-- kept]]\n-- AGENTS.md\n",
			wantText: "kept",
			noSubstr: "README.md",
		},
		{
			name:     "sql",
			style:    "double_dash_sql",
			src:      "/* outer /* inner README.md */ still */\n-- AGENTS.md\nSELECT 'ok';\n",
			wantText: "SELECT 'ok';",
			noSubstr: "README.md",
		},
		{
			name:     "vb",
			style:    "vb",
			src:      "REM File.ReadAllText(\"README.md\")\nDim s = \"a'b\" ' AGENTS.md\n",
			wantText: `Dim s = "a'b"`,
			noSubstr: "README.md",
		},
		{
			name:     "cobol",
			style:    "cobol",
			src:      "000100* OPEN INPUT README.md\n      * also comment\n       DISPLAY 'OK' *> AGENTS.md\n",
			wantText: "DISPLAY 'OK'",
			noSubstr: "README.md",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := StripCommentsPreservingLines(tc.src, tc.style, tc.nested, tc.rawBT)
			if err != nil {
				t.Fatalf("StripCommentsPreservingLines error: %v", err)
			}
			if strings.Count(out, "\n") != strings.Count(tc.src, "\n") {
				t.Errorf("line count changed: got %d newlines, want %d", strings.Count(out, "\n"), strings.Count(tc.src, "\n"))
			}
			if tc.wantText != "" && !strings.Contains(out, tc.wantText) {
				t.Errorf("output %q missing %q", out, tc.wantText)
			}
			if tc.noSubstr != "" && strings.Contains(out, tc.noSubstr) {
				t.Errorf("output %q still contains %q", out, tc.noSubstr)
			}
		})
	}

	if _, err := StripCommentsPreservingLines("x", "unknown_style", false, false); err == nil {
		t.Errorf("expected error for unsupported comment_style")
	}
}

func TestDocReadersAcrossAllLanguagesAndEdgeCases(t *testing.T) {
	if len(DocReaderSpecs) != 24 {
		t.Fatalf("DocReaderSpecs has %d languages, want 24", len(DocReaderSpecs))
	}

	// Positive detection across C-family, scripting, enterprise/data, and IaC languages.
	positiveCases := []struct {
		lang   string
		rel    string
		src    string
		docRef string
		line   int
	}{
		{
			lang:   "JS/TS/TSX",
			rel:    "tests/app.test.ts",
			src:    "import fs from 'node:fs';\ntest('x', () => {\n  fs.readFileSync('README.md', 'utf8');\n});\n",
			docRef: "README.md",
			line:   3,
		},
		{
			lang:   "Go",
			rel:    "tests/app_test.go",
			src:    "package p\nfunc TestX(t *testing.T) {\n\t_, _ = os.ReadFile(\n\t\tfilepath.Join(\"docs\", \"intent.md\"),\n\t)\n}\n",
			docRef: "docs/intent.md",
			line:   3,
		},
		{
			lang:   "Rust",
			rel:    "tests/raw_test.rs",
			src:    "#[test]\nfn reads_raw() {\n    let _ = std::fs::read_to_string(r#\"README.md\"#);\n}\n",
			docRef: "README.md",
			line:   3,
		},
		{
			lang:   "Java",
			rel:    "tests/AppTest.java",
			src:    "class AppTest {\n  void t() throws Exception {\n    Files.readString(Path.of(\"docs\", \"guides\", \"arch.md\"));\n  }\n}\n",
			docRef: "docs/guides/arch.md",
			line:   3,
		},
		{
			lang:   "Kotlin",
			rel:    "tests/AppTest.kt",
			src:    "fun t() {\n  File(\"AGENTS.md\").readText()\n}\n",
			docRef: "AGENTS.md",
			line:   2,
		},
		{
			lang:   "C#",
			rel:    "tests/AppTests.cs",
			src:    "class AppTests {\n  void T() { File.ReadAllText(\"CLAUDE.md\"); }\n}\n",
			docRef: "CLAUDE.md",
			line:   2,
		},
		{
			lang:   "Swift",
			rel:    "tests/AppTests.swift",
			src:    "func testDoc() {\n  _ = try String(contentsOfFile: \"GEMINI.md\")\n}\n",
			docRef: "GEMINI.md",
			line:   2,
		},
		{
			lang:   "PHP",
			rel:    "tests/AppTest.php",
			src:    "<?php\n$raw = file_get_contents('README.md');\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Zig",
			rel:    "tests/app_test.zig",
			src:    "test \"doc\" {\n  const s = @embedFile(\"docs/intent.md\");\n}\n",
			docRef: "docs/intent.md",
			line:   2,
		},
		{
			lang:   "C/C++",
			rel:    "tests/app_test.cpp",
			src:    "void t() {\n  std::ifstream f(\"README.md\");\n}\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Dart",
			rel:    "tests/app_test.dart",
			src:    "void main() {\n  File('docs/intent.md').readAsStringSync();\n}\n",
			docRef: "docs/intent.md",
			line:   2,
		},
		{
			lang:   "Gleam",
			rel:    "tests/app_test.gleam",
			src:    "pub fn t() {\n  let _ = simplifile.read(\"README.md\")\n}\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Elixir",
			rel:    "tests/app_test.exs",
			src:    "test \"reads\" do\n  File.read!(\"README.md\")\nend\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Scala",
			rel:    "tests/AppSpec.scala",
			src:    "class AppSpec {\n  Source.fromFile(\"docs/intent.md\")\n}\n",
			docRef: "docs/intent.md",
			line:   2,
		},
		{
			lang:   "Ruby",
			rel:    "tests/app_spec.rb",
			src:    "it 'reads' do\n  File.read('README.md')\nend\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Lua",
			rel:    "tests/app_spec.lua",
			src:    "local f = io.open('docs/intent.md', 'r')\n",
			docRef: "docs/intent.md",
			line:   1,
		},
		{
			lang:   "Perl",
			rel:    "tests/real.t",
			src:    "use strict;\nmy $txt = path(\"README.md\")->slurp;\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Bats",
			rel:    "tests/app.bats",
			src:    "@test \"reads doc\" {\n  cat docs/intent.md\n}\n",
			docRef: "docs/intent.md",
			line:   2,
		},
		{
			lang:   "PowerShell",
			rel:    "tests/Real.Tests.ps1",
			src:    "Describe \"Real\" {\n  It \"reads via alias\" {\n    $txt = cat \"docs/intent.md\"\n  }\n}\n",
			docRef: "docs/intent.md",
			line:   3,
		},
		{
			lang:   "R",
			rel:    "tests/test-app.R",
			src:    "lines <- readLines(\"README.md\")\n",
			docRef: "README.md",
			line:   1,
		},
		{
			lang:   "VB.NET",
			rel:    "tests/AppTests.vb",
			src:    "Dim s = File.ReadAllText(\"README.md\")\n",
			docRef: "README.md",
			line:   1,
		},
		{
			lang:   "SQL",
			rel:    "tests/app_test.sql",
			src:    "COPY docs_tbl FROM 'README.md';\n",
			docRef: "README.md",
			line:   1,
		},
		{
			lang:   "COBOL",
			rel:    "tests/app_test.cbl",
			src:    "       01 DOC-PATH PIC X(32) VALUE 'README.md'.\n       OPEN INPUT DOC-PATH.\n",
			docRef: "README.md",
			line:   2,
		},
		{
			lang:   "Terraform/OpenTofu",
			rel:    "tests/app.tftest.hcl",
			src:    "run \"check\" {\n  assert { condition = file(\"README.md\") != \"\" }\n}\n",
			docRef: "README.md",
			line:   2,
		},
	}

	for _, tc := range positiveCases {
		t.Run("positive/"+tc.lang, func(t *testing.T) {
			got := ScanSourceForDocReaders(tc.src, tc.lang, tc.rel)
			if len(got) != 1 {
				t.Fatalf("%s: got %d findings (%+v), want 1", tc.lang, len(got), got)
			}
			f := got[0]
			if f.File != tc.rel || f.Line != tc.line || f.DocRef != tc.docRef || f.Language != tc.lang || f.TestName != "<module>" {
				t.Errorf("%s: got %+v, want file=%q line=%d docRef=%q lang=%q", tc.lang, f, tc.rel, tc.line, tc.docRef, tc.lang)
			}
		})
	}

	// Negative cases: quote-masked prose, comments, non-doc files, temp dirs, lookbehind exclusions.
	negativeCases := []struct {
		name string
		lang string
		src  string
	}{
		{
			name: "js_quoted_prose_and_non_doc",
			lang: "JS/TS/TSX",
			src: "import fs from 'node:fs';\n" +
				"expect(fs.readFileSync(outPath, 'utf8')).toContain('See README.md for details');\n" +
				"fs.readFileSync('fixtures/sample.json', 'utf8');\n",
		},
		{
			name: "bats_title_and_tmpdir",
			lang: "Bats",
			src: "@test \"rejects cat README.md input\" {\n" +
				"  cat \"$BATS_TEST_TMPDIR/README.md\"\n" +
				"}\n",
		},
		{
			name: "powershell_tightened_patterns_and_testdrive",
			lang: "PowerShell",
			src: "Describe \"Validator\" {\n" +
				"  It \"validates file type for README.md\" {\n" +
				"    $type = \"README.md\"\n" +
				"    $obj.Type = \"README.md\"\n" +
				"    Invoke-Thing -Type \"README.md\"\n" +
				"    $cfg = @{ type = \"README.md\" }\n" +
				"    $cfg2 = @{ cat  = \"README.md\" }\n" +
				"    $Get-Content cat \"README.md\"\n" +
				"    Get-Content \"TestDrive:/README.md\"\n" +
				"  }\n" +
				"}\n",
		},
		{
			name: "perl_var_and_hash_key",
			lang: "Perl",
			src:  "use strict;\nmy $path = \"README.md\";\nmy %cfg = ( path => \"README.md\" );\n",
		},
		{
			name: "php_method_and_var_exclusion",
			lang: "PHP",
			src:  "<?php\n$obj->file('README.md');\n$file('README.md');\n",
		},
		{
			name: "kotlin_and_swift_nested_comments",
			lang: "Kotlin",
			src:  "/* outer /* inner File(\"README.md\").readText() */ still File(\"docs/intent.md\").readText() */\n",
		},
		{
			name: "rust_char_quote_and_tempdir",
			lang: "Rust",
			src: "fn f() {\n" +
				"  let q = '\"'; // std::fs::read_to_string(\"README.md\")\n" +
				"  let bq = b'\"'; // std::fs::read_to_string(\"AGENTS.md\")\n" +
				"  let dir = tempfile::tempdir().unwrap();\n" +
				"  let dir = std::fs::read_to_string(dir.path().join(\"README.md\")).unwrap();\n" +
				"}\n",
		},
		{
			name: "go_raw_backtick_trailing_backslash",
			lang: "Go",
			src: "package p\nfunc TestNeg(t *testing.T) {\n" +
				"  raw := `C:\\path\\`\n" +
				"  // _, _ = os.ReadFile(\"README.md\")\n" +
				"  _ = raw\n" +
				"}\n",
		},
	}

	for _, tc := range negativeCases {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			if got := ScanSourceForDocReaders(tc.src, tc.lang, "tests/neg"); len(got) != 0 {
				t.Errorf("%s (%s): expected 0 findings, got %+v", tc.name, tc.lang, got)
			}
		})
	}
}

type docReaderCaseExpect struct {
	line int
	ref  string
}

type docReaderScanCase struct {
	desc string
	src  string
	lang string
	path string
	want []docReaderCaseExpect
}

func assertDocReaderScanCases(t *testing.T, cases []docReaderScanCase) {
	t.Helper()
	for _, tc := range cases {
		got := ScanSourceForDocReaders(tc.src, tc.lang, tc.path)
		if len(got) != len(tc.want) {
			t.Fatalf("%s findings = %+v, want %d entries (%+v)", tc.desc, got, len(tc.want), tc.want)
		}
		for i, w := range tc.want {
			if w.line != 0 && got[i].Line != w.line {
				t.Fatalf("%s finding[%d] = %+v, want line %d", tc.desc, i, got[i], w.line)
			}
			if w.ref != "" && got[i].DocRef != w.ref {
				t.Fatalf("%s finding[%d] = %+v, want DocRef %q", tc.desc, i, got[i], w.ref)
			}
		}
	}
}

func TestDocReadersVariableTrackingShadowingAndRebinding(t *testing.T) {
	assertDocReaderScanCases(t, []docReaderScanCase{
		{
			// 1. Go: `_, err := os.ReadFile(tmp)` must not taint `err` or `_`; subsequent repo read is caught.
			desc: "Go err-taint",
			src: "package svc\n" +
				"func TestErrNotTainted(t *testing.T) {\n" +
				"    dir := t.TempDir()\n" +
				"    _, err := os.ReadFile(filepath.Join(dir, \"README.md\"))\n" +
				"    if err != nil { t.Fatal(err) }\n" +
				"    if _, err := os.ReadFile(\"README.md\"); err != nil {}\n" +
				"}\n",
			lang: "Go",
			path: "tests/svc_test.go",
			want: []docReaderCaseExpect{{line: 6, ref: "README.md"}},
		},
		{
			// 2. Rust: self-shadowing doc read uses pre-assignment docVars, then clears binding.
			desc: "Rust self-shadow",
			src: "#[test]\n" +
				"fn test_doc_shadow() {\n" +
				"    let doc = \"README.md\";\n" +
				"    let doc = std::fs::read_to_string(doc).unwrap();\n" +
				"    let _ = std::fs::read_to_string(doc);\n" +
				"}\n",
			lang: "Rust",
			path: "tests/shadow_test.rs",
			want: []docReaderCaseExpect{{line: 4, ref: "README.md"}},
		},
		{
			// 3. Rust: lifetime annotation in LHS binds docVars and clears tempVars.
			desc: "Rust lifetime",
			src: "#[test]\n" +
				"fn test_lifetime() {\n" +
				"    let doc: &'a str = \"README.md\";\n" +
				"    let _ = std::fs::read_to_string(doc);\n" +
				"    let dir = tempfile::tempdir().unwrap();\n" +
				"    let dir: &'a str = get_repo_root();\n" +
				"    let _ = std::fs::read_to_string(format!(\"{}/README.md\", dir));\n" +
				"}\n",
			lang: "Rust",
			path: "tests/lifetime_test.rs",
			want: []docReaderCaseExpect{{line: 4}, {line: 7}},
		},
		{
			// 4. Quoted "tmpDir" in assertion must NOT suppress a real doc read.
			desc: "JS quoted tmpDir",
			src:  "expect(fs.readFileSync(\"README.md\", \"utf8\")).toContain(\"tmpDir\");\n",
			lang: "JS/TS/TSX",
			path: "tests/q.test.ts",
			want: []docReaderCaseExpect{{ref: "README.md"}},
		},
		{
			// 5. Rust raw strings with trailing `\` and embedded `"` + temp_dir.
			desc: "Rust raw",
			src: "fn reads_raw() {\n" +
				"    let _ = r#\"\\\"#; let _ = std::fs::read_to_string(\"README.md\");\n" +
				"    let _ = br#\"a \" temp_dir\"#; let _ = std::fs::read_to_string(\"README.md\");\n" +
				"}\n",
			lang: "Rust",
			path: "tests/rr_test.rs",
			want: []docReaderCaseExpect{{line: 2}, {line: 3}},
		},
		{
			// 6. Multi-byte UTF-8 before read API keeps byte offsets aligned.
			desc: "UTF-8 offset",
			src:  "const label = \"café 😀 \u202ebidi\"; fs.readFileSync(\"docs/intent.md\", \"utf8\");\n",
			lang: "JS/TS/TSX",
			path: "tests/utf8.test.ts",
			want: []docReaderCaseExpect{{ref: "docs/intent.md"}},
		},
	})

	t.Run("B12_multi_call_and_statement_bounded_windows", func(t *testing.T) {
		assertDocReaderScanCases(t, []docReaderScanCase{
			{
				// 1. Second read on same line after a temp read must be caught.
				desc: "multi-call line",
				src: "package svc\n" +
					"func TestTwoReads(t *testing.T) {\n" +
					"    a := os.ReadFile(filepath.Join(t.TempDir(), \"tmp.md\")); b := os.ReadFile(\"README.md\")\n" +
					"    _, _ = a, b\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_1_test.go",
				want: []docReaderCaseExpect{{line: 3, ref: "README.md"}},
			},
			{
				// 2. Temp var in second statement on the same line must NOT suppress first statement's repo read.
				desc: "trailing-temp statement",
				src: "package svc\n" +
					"func TestTrailingTemp(t *testing.T) {\n" +
					"    tmp := t.TempDir()\n" +
					"    doc := os.ReadFile(\"README.md\"); os.WriteFile(filepath.Join(tmp, \"out.md\"), doc, 0o644)\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_2_test.go",
				want: []docReaderCaseExpect{{line: 4, ref: "README.md"}},
			},
			{
				// 3. Multi-argument single-statement temp read remains cleanly allowed.
				desc: "single-statement temp read",
				src: "package svc\n" +
					"func TestSingleTemp(t *testing.T) {\n" +
					"    _, _ = os.ReadFile(filepath.Join(t.TempDir(), \"README.md\"))\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_3_test.go",
				want: nil,
			},
			{
				// 4. Two distinct repo doc reads on one line report both refs.
				desc: "two repo reads",
				src: "package svc\n" +
					"func TestBothRepo(t *testing.T) {\n" +
					"    a := os.ReadFile(\"README.md\"); b := os.ReadFile(\"AGENTS.md\")\n" +
					"    _, _ = a, b\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_4_test.go",
				want: []docReaderCaseExpect{{ref: "README.md"}, {ref: "AGENTS.md"}},
			},
			{
				// 5. Continuation line ending in `;` before a temp statement still catches repo read.
				desc: "continuation statement-bounded",
				src: "package svc\n" +
					"func TestCont(t *testing.T) {\n" +
					"    tmp := t.TempDir()\n" +
					"    doc := os.ReadFile(\n" +
					"        \"README.md\",\n" +
					"    ); os.WriteFile(filepath.Join(tmp, \"out.md\"), doc, 0o644)\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_5_test.go",
				want: []docReaderCaseExpect{{line: 4, ref: "README.md"}},
			},
			{
				// 6. Bats & PowerShell without space after `;` still catch second read.
				desc: "Bats multi-statement",
				src:  "cat \"$TMPDIR/README.md\";cat README.md\n",
				lang: "Bats",
				path: "tests/b12.bats",
				want: []docReaderCaseExpect{{ref: "README.md"}},
			},
			{
				desc: "PowerShell multi-statement",
				src:  "gc TestDrive:\\a.md;gc README.md\n",
				lang: "PowerShell",
				path: "tests/b12.Tests.ps1",
				want: []docReaderCaseExpect{{ref: "README.md"}},
			},
			{
				// 7. Second call opening a multiline continuation after a balanced-paren wrapper must not be skipped.
				desc: "multiline second-call both-doc",
				src: "package svc\n" +
					"func TestMultiContBoth(t *testing.T) {\n" +
					"    x := foo(os.ReadFile(\"README.md\")) + os.ReadFile(\n" +
					"        \"AGENTS.md\",\n" +
					"    )\n" +
					"    _ = x\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_7a_test.go",
				want: []docReaderCaseExpect{{ref: "README.md"}, {ref: "AGENTS.md"}},
			},
			{
				desc: "multiline second-call after safe read",
				src: "package svc\n" +
					"func TestMultiContSafeFirst(t *testing.T) {\n" +
					"    x := foo(os.ReadFile(\"safe.txt\")) + os.ReadFile(\n" +
					"        \"AGENTS.md\",\n" +
					"    )\n" +
					"    _ = x\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_7b_test.go",
				want: []docReaderCaseExpect{{line: 3, ref: "AGENTS.md"}},
			},
			{
				// 8. Same-statement dual docVars reads must report BOTH doc refs.
				desc: "dual docVars same-statement",
				src: "package svc\n" +
					"func TestDualDocVars(t *testing.T) {\n" +
					"    d1 := \"README.md\"\n" +
					"    d2 := \"AGENTS.md\"\n" +
					"    a, b := os.ReadFile(d1), os.ReadFile(d2)\n" +
					"    _, _ = a, b\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_8a_test.go",
				want: []docReaderCaseExpect{{ref: "README.md"}, {ref: "AGENTS.md"}},
			},
			{
				// 9. Same-statement literal + path-join reads (with and without `;` / trailing line) must report BOTH refs.
				desc: "literal + path-join same-statement",
				src: "package svc\n" +
					"func TestLitPlusJoin(t *testing.T) {\n" +
					"    a, b := os.ReadFile(\"README.md\"), os.ReadFile(filepath.Join(\"docs\", \"intent.md\"))\n" +
					"    _, _ = a, b\n" +
					"}\n",
				lang: "Go",
				path: "tests/b12_8b_test.go",
				want: []docReaderCaseExpect{{ref: "README.md"}, {ref: "docs/intent.md"}},
			},
			{
				desc: "literal + path-join semicolon-terminated",
				src:  "a, b := os.ReadFile(\"README.md\"), os.ReadFile(filepath.Join(\"docs\", \"intent.md\"));",
				lang: "Go",
				path: "tests/b12_8c_test.go",
				want: []docReaderCaseExpect{{ref: "README.md"}, {ref: "docs/intent.md"}},
			},
			{
				// 10. R3-1 Bypass 1: outer chained receiver read spanning before an inner non-doc read
				// (both `;`-terminated and EOF without `;`) must NOT be skipped.
				desc: "Dart chained receiver (`;`)",
				src:  "File(\"README.md\").renameSync(File(\"other.txt\").readAsStringSync()).readAsStringSync();\n",
				lang: "Dart",
				path: "tests/r31_1a_test.dart",
				want: []docReaderCaseExpect{{ref: "README.md"}},
			},
			{
				desc: "Dart chained receiver (EOF)",
				src:  "File(\"README.md\").renameSync(File(\"other.txt\").readAsStringSync()).readAsStringSync()",
				lang: "Dart",
				path: "tests/r31_1b_test.dart",
				want: []docReaderCaseExpect{{ref: "README.md"}},
			},
			{
				// 11. R3-1 Bypass 2: wrapped paren lowering Span 1's continuation depth must NOT suppress
				// Span 2's deeper multiline continuation reaching README.md on line 3.
				desc: "JS wrapped-paren continuation",
				src: "String(fs.readFileSync(\"a.txt\")) + fs.readFileSync(resolve(\n" +
					"    base),\n" +
					"    \"README.md\")\n",
				lang: "JS/TS/TSX",
				path: "tests/r31_2.test.js",
				want: []docReaderCaseExpect{{line: 1, ref: "README.md"}},
			},
		})

		// 12–17. R4-1 quote/escape/delimiter cases across JS/TS, C++, PowerShell, VB.NET, and Lua.
		r41Cases := []struct {
			desc    string
			src     string
			lang    string
			path    string
			wantRef string
		}{
			{"JS single-quote escape (1-call)", "fs.readFileSync(cond ? 'it\\'s' : 'README.md')\n", "JS/TS/TSX", "tests/r41_1a.test.js", "README.md"},
			{"JS single-quote escape (2-call)", "fs.readFileSync(\"a.txt\") + '\\'' + fs.readFileSync(\"README.md\");\n", "JS/TS/TSX", "tests/r41_1b.test.js", "README.md"},
			{"C++14 digit sep (1-call)", "fopen(n > 1'000 ? \"README.md\" : \"x\", \"r\");\n", "C/C++", "tests/r41_2a_test.cpp", "README.md"},
			{"C++14 digit sep (2-call)", "auto a = fopen(\"a.txt\", \"r\"), b = 1'000, c = fopen(\"README.md\", \"r\");\n", "C/C++", "tests/r41_2b_test.cpp", "README.md"},
			{"PS backtick-quote escape", "(Get-Content \"a.txt\") + \"`\"\" + (Get-Content \"README.md\")\n", "PowerShell", "tests/r41_3a.Tests.ps1", "README.md"},
			{"PS bare backtick", "(Get-Content \"a.txt\") + ` + (Get-Content \"README.md\")\n", "PowerShell", "tests/r41_3b.Tests.ps1", "README.md"},
			{"PS trailing backslash", "(Get-Content \"C:\\dir\\\") + (Get-Content \"README.md\")\n", "PowerShell", "tests/r41_3c.Tests.ps1", "README.md"},
			{"PS doubled single quote", "(Get-Content 'it''s') + (Get-Content \"README.md\")\n", "PowerShell", "tests/r41_3d.Tests.ps1", "README.md"},
			{"VB trailing backslash", "Dim x = File.ReadAllText(\"a.txt\") & \"C:\\\" & File.ReadAllText(\"README.md\")\n", "VB.NET", "tests/r41_4aTests.vb", "README.md"},
			{"VB trailing backslash path-join", "Dim y = File.ReadAllText(\"docs\\\" & \"intent.md\")\n", "VB.NET", "tests/r41_4bTests.vb", "docs/intent.md"},
			{"Lua [[README.md]]", "io.open([[README.md]], 'r')\n", "Lua", "tests/r41_5a_test.lua", "README.md"},
			{"Lua [==[docs/intent.md]==]", "io.open([==[docs/intent.md]==], 'r')\n", "Lua", "tests/r41_5b_test.lua", "docs/intent.md"},
			{"Lua [[\"]] before README.md", "local x = io.open(\"a.txt\") and [[\"]] and io.open(\"README.md\")\n", "Lua", "tests/r41_5c_test.lua", "README.md"},
			{"JS unclosed quote (a'b)", "fs.readFileSync(a'b) + fs.readFileSync(\"README.md\")\n", "JS/TS/TSX", "tests/r41_6a.test.js", "README.md"},
			{"JS unclosed quote ( ' )", "fs.readFileSync( ' + x) + fs.readFileSync(\"README.md\")\n", "JS/TS/TSX", "tests/r41_6b.test.js", "README.md"},
		}
		for _, tc := range r41Cases {
			if got := ScanSourceForDocReaders(tc.src, tc.lang, tc.path); len(got) != 1 || got[0].DocRef != tc.wantRef {
				t.Fatalf("%s findings = %+v, want %s", tc.desc, got, tc.wantRef)
			}
		}
	})
}

func TestDocReadersLinearTimeOnPathologicalInputs(t *testing.T) {
	cases := []struct {
		name      string
		lang      string
		src       string
		wantCount int
	}{
		{
			name:      "cobol_long_ident",
			lang:      "COBOL",
			src:       "01 " + strings.Repeat("A-", 30000) + "A\n",
			wantCount: 0,
		},
		{
			name:      "sql_repeated_copy",
			lang:      "SQL",
			src:       strings.Repeat("COPY ", 25000) + ";\nCOPY docs_tbl FROM 'README.md';\n",
			wantCount: 1,
		},
		{
			name: "js_unclosed_escaped_quotes",
			lang: "JS/TS/TSX",
			src: "\"" + strings.Repeat(`\"`, 25000) + "\n" +
				"'" + strings.Repeat(`\'`, 25000) + "\n" +
				"`" + strings.Repeat("\\`", 25000) + "\n",
			wantCount: 0,
		},
		{
			name:      "ps_unclosed_backtick_quotes",
			lang:      "PowerShell",
			src:       "\"" + strings.Repeat("`\"", 25000) + "\n",
			wantCount: 0,
		},
		{
			name: "js_unclosed_interpolations",
			lang: "JS/TS/TSX",
			src: "const a = \"" + strings.Repeat("${", 30000) + "\";\n" +
				"const b = \"" + strings.Repeat("#{", 30000) + "\";\n" +
				"const c = \"" + strings.Repeat(`\(`, 30000) + "\";\n",
			wantCount: 0,
		},
		{
			name:      "rust_unclosed_raw_string",
			lang:      "Rust",
			src:       "let a = r#\"" + strings.Repeat("br#\"", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "go_repeated_readfile_single_stmt",
			lang:      "Go",
			src:       strings.Repeat("os.ReadFile(", 10000) + "t.TempDir()\n",
			wantCount: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := ScanSourceForDocReaders(tc.src, tc.lang, "tests/perf")
			elapsed := time.Since(start)
			if elapsed > testutil.LinearBudget(5*time.Second) {
				t.Errorf("%s took %v, expected <= %v", tc.name, elapsed, testutil.LinearBudget(5*time.Second))
			}
			if len(got) != tc.wantCount {
				t.Errorf("%s: got %d findings, want %d", tc.name, len(got), tc.wantCount)
			}
		})
	}

	r21Cases := []struct {
		name      string
		lang      string
		src       string
		wantCount int
		wantRef   string
	}{
		{
			name:      "r21_ruby_chained_non_temp_trailing_line",
			lang:      "Ruby",
			src:       "a" + strings.Repeat(".read", 10000) + "\nnext\n",
			wantCount: 0,
		},
		{
			name:      "r21_js_chained_temp_anchored",
			lang:      "JS/TS/TSX",
			src:       "tmpdir" + strings.Repeat(".readFile()", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "r21_js_unmatched_close_paren_chained",
			lang:      "JS/TS/TSX",
			src:       "tmpdir" + strings.Repeat(").readFile()", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "r21_ruby_unmatched_close_paren_trailing_line",
			lang:      "Ruby",
			src:       strings.Repeat(").read", 10000) + "\nnext\n",
			wantCount: 0,
		},
		{
			name:      "r21_js_deeply_nested_balanced_parens_chained",
			lang:      "JS/TS/TSX",
			src:       "tmpdir" + strings.Repeat("a(", 10000) + strings.Repeat(").readFile()", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "r21_ruby_non_empty_docvars_chained",
			lang:      "Ruby",
			src:       "doc = \"README.md\"\na" + strings.Repeat(".read", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "r21_js_chained_temp_then_readme_parity",
			lang:      "JS/TS/TSX",
			src:       "tmpdir" + strings.Repeat(".readFile()", 10000) + " + fs.readFileSync('README.md')\n",
			wantCount: 1,
			wantRef:   "README.md",
		},
		{
			name:      "r41_cstyle_unclosed_quotes_extract_linear",
			lang:      "JS/TS/TSX",
			src:       "fs.readFileSync(\"" + strings.Repeat(`\"`, 10000) + ")\n" + "fs.readFileSync('" + strings.Repeat(`\'`, 10000) + ")\n",
			wantCount: 0,
		},
		{
			name:      "r41_ps_unclosed_backtick_quotes_extract_linear",
			lang:      "PowerShell",
			src:       "Get-Content \"" + strings.Repeat("`\"", 10000) + "\n",
			wantCount: 0,
		},
		{
			name:      "r41_vb_doubled_unclosed_quotes_extract_linear",
			lang:      "VB.NET",
			src:       "File.ReadAllText(\"" + strings.Repeat(`x""`, 10000) + ")\nFile.ReadAllText(\"\"\"" + strings.Repeat(`x""`, 10000) + ")\n",
			wantCount: 0,
		},
	}

	for _, tc := range r21Cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := ScanSourceForDocReaders(tc.src, tc.lang, "tests/perf")
			elapsed := time.Since(start)
			if elapsed > testutil.LinearBudget(10*time.Second) {
				t.Errorf("%s took %v, expected <= %v", tc.name, elapsed, testutil.LinearBudget(10*time.Second))
			}
			if len(got) != tc.wantCount {
				t.Fatalf("%s: got %d findings (%+v), want %d", tc.name, len(got), got, tc.wantCount)
			}
			if tc.wantRef != "" && got[0].DocRef != tc.wantRef {
				t.Errorf("%s: DocRef = %q, want %q", tc.name, got[0].DocRef, tc.wantRef)
			}
		})
	}

	t.Run("r21_callStartIndex_exact_parity_with_findCallStart", func(t *testing.T) {
		samples := []string{
			"a.b.c().d[0].readFile()",
			"tmpdir . readFile()",
			"café[0](x).résumé!.read()",
			"foo(bar[1) + baz].readFile()",
			"unmatched)).readFile() + nested((a[b])).read()",
			"x = a(b).c .readFile(); y = File(tmp).readText()",
		}
		for _, line := range samples {
			for minStart := 0; minStart <= len(line); minStart++ {
				// minStart is always on a UTF-8 rune boundary (0, after `;`, or after an ASCII assignment operator).
				if minStart < len(line) && !utf8.RuneStart(line[minStart]) {
					continue
				}
				idx := buildCallStartIndex(line, minStart, len(line))
				for apiStart := 0; apiStart < len(line); apiStart++ {
					if !utf8.RuneStart(line[apiStart]) {
						continue
					}
					want := findCallStart(line, apiStart, minStart)
					got := idx.resolve(line, apiStart)
					if got != want {
						t.Fatalf("parity mismatch on %q (minStart=%d, apiStart=%d): got %d, want %d",
							line, minStart, apiStart, got, want)
					}
				}
			}
		}
	})

	t.Run("perf_r2_1_temp_path_match_linear_and_semantics", func(t *testing.T) {
		// 1. 64 KiB+ single-line benign repeated temp paths (lastTempMatchOffset fast path).
		benign64K := "package p\nfunc TestBenign64K(t *testing.T) { _, _ = os.ReadFile(filepath.Join(" +
			strings.Repeat(`"/tmp/a", `, 7000) + `"/tmp/z")) }` + "\n"
		start := time.Now()
		if got := ScanSourceForDocReaders(benign64K, "Go", "tests/perf_test.go"); len(got) != 0 {
			t.Errorf("benign 64K temp join expected 0 findings, got %+v", got)
		}
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(5*time.Second) {
			t.Errorf("benign 64K temp join took %v, expected <= %v", elapsed, testutil.LinearBudget(5*time.Second))
		}

		// 2. 64 KiB+ single-line assignment with trailing ".." escaping to docs/intent.md (textUsesTemp O(N) path)
		//    and direct os.ReadFile call (lastTempMatchOffset O(N) path with ".." present).
		assign64K := "package p\nfunc TestAssign64K(t *testing.T) {\n\tp := filepath.Join(" +
			strings.Repeat(`"/tmp/a", `, 7000) + `"..", "docs/intent.md")` + "\n\t_, _ = os.ReadFile(p)\n}\n"
		start = time.Now()
		gotAssign := ScanSourceForDocReaders(assign64K, "Go", "tests/perf_test.go")
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(5*time.Second) {
			t.Errorf("assign 64K temp+dotdot took %v, expected <= %v", elapsed, testutil.LinearBudget(5*time.Second))
		}
		if len(gotAssign) != 1 || gotAssign[0].DocRef != "docs/intent.md" {
			t.Errorf("assign 64K temp+dotdot findings = %+v, want [docs/intent.md]", gotAssign)
		}

		direct64K := "package p\nfunc TestDirect64K(t *testing.T) { _, _ = os.ReadFile(filepath.Join(" +
			strings.Repeat(`"/tmp/a", `, 7000) + `"..", "docs/intent.md")) }` + "\n"
		start = time.Now()
		gotDirect := ScanSourceForDocReaders(direct64K, "Go", "tests/perf_test.go")
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(5*time.Second) {
			t.Errorf("direct 64K temp+dotdot took %v, expected <= %v", elapsed, testutil.LinearBudget(5*time.Second))
		}
		if len(gotDirect) != 1 || gotDirect[0].DocRef != "docs/intent.md" {
			t.Errorf("direct 64K temp+dotdot findings = %+v, want [docs/intent.md]", gotDirect)
		}

		// 3. Single "/tmp/a" followed by 10,000+ unclosed ", ', and ` quotes (including JS/TS escaped backticks)
		//    plus overlapping '=' and '(' delimiter runs (all strictly O(N)).
		linearCases := []struct {
			name  string
			style string
			rawBT bool
			text  string
		}{
			{
				name:  "unclosed_double_quotes",
				style: "c_style",
				rawBT: true,
				text:  `filepath.Join("/tmp/a", "` + strings.Repeat(`\"`, 12000) + ` ..)`,
			},
			{
				name:  "unclosed_single_quotes",
				style: "c_style",
				rawBT: true,
				text:  `filepath.Join("/tmp/a", '` + strings.Repeat(`\'`, 12000) + ` ..)`,
			},
			{
				name:  "unclosed_backtick_quotes",
				style: "c_style",
				rawBT: true,
				text:  "filepath.Join(\"/tmp/a\", `" + strings.Repeat("a", 12000) + " ..)",
			},
			{
				name:  "js_unclosed_escaped_backticks",
				style: "c_style",
				rawBT: false,
				text:  "path.join(\"/tmp/a\", `" + strings.Repeat("\\`", 12000) + " ..)",
			},
			{
				name:  "overlap_eq_tmp_with_dotdot",
				style: "c_style",
				rawBT: true,
				text:  strings.Repeat("=/tmp/", 10000) + `", ".."`,
			},
			{
				name:  "overlap_paren_tmp_with_dotdot",
				style: "c_style",
				rawBT: true,
				text:  strings.Repeat("(/tmp/", 10000) + `", ".."`,
			},
			{
				name:  "overlap_eq_testdrive_with_dotdot",
				style: "powershell",
				rawBT: false,
				text:  strings.Repeat("=TestDrive:", 10000) + "/..",
			},
			{
				name:  "lua_64k_concat_dotdot",
				style: "double_dash_lua",
				rawBT: false,
				text:  `io.open("/tmp/a/"` + strings.Repeat(` .. "x"`, 8000) + ` .. "README.md")`,
			},
		}
		for _, tc := range linearCases {
			start = time.Now()
			_ = findTempPathMatchOffset(tc.text, tc.style, tc.rawBT, true)
			_ = findTempPathMatchOffset(tc.text, tc.style, tc.rawBT, false)
			if elapsed := time.Since(start); elapsed > testutil.LinearBudget(3*time.Second) {
				t.Errorf("%s took %v, expected <= %v", tc.name, elapsed, testutil.LinearBudget(3*time.Second))
			}
		}

		// 4. White-box fail-closed contract for findTempPathMatchOffset & SQL/COBOL TempAnchorRE cleanup.
		semCases := []struct {
			name      string
			style     string
			rawBT     bool
			text      string
			wantMatch bool
		}{
			{
				name:      "same_text_dotdot_fails_closed",
				style:     "c_style",
				rawBT:     true,
				text:      `filepath.Join("/tmp/a", "..", "docs/intent.md")`,
				wantMatch: false,
			},
			{
				name:      "dotdot_anywhere_in_same_text_fails_closed",
				style:     "c_style",
				rawBT:     true,
				text:      `filepath.Join("/tmp/a", sanitize(x, ".."))`,
				wantMatch: false,
			},
			{
				name:      "internal_dotdot_fails_closed_for_per_ref_validation",
				style:     "c_style",
				rawBT:     true,
				text:      `os.ReadFile("/tmp/sub/../README.md")`,
				wantMatch: false,
			},
			{
				name:      "eq_inside_quoted_temp_with_dotdot_fails_closed",
				style:     "c_style",
				rawBT:     true,
				text:      `os.ReadFile("/tmp/a=b/../docs/intent.md")`,
				wantMatch: false,
			},
			{
				name:      "js_spread_three_dots_stays_exempt",
				style:     "c_style",
				rawBT:     false,
				text:      `fs.readFileSync(path.join("/tmp/a", ...parts, "README.md"))`,
				wantMatch: true,
			},
			{
				name:      "rust_numeric_range_stays_exempt",
				style:     "rust_nested",
				rawBT:     false,
				text:      `std::fs::read_to_string(format!("/tmp/a/{:?}/README.md", &arr[0..5]))`,
				wantMatch: true,
			},
			{
				name:      "rust_open_ranges_stay_exempt",
				style:     "rust_nested",
				rawBT:     false,
				text:      `std::fs::read_to_string(format!("/tmp/a/{:?}/{:?}/README.md", &arr[0..], &arr[..5]))`,
				wantMatch: true,
			},
			{
				name:      "ident_range_stays_exempt",
				style:     "c_style",
				rawBT:     false,
				text:      `read("/tmp/a", foo..bar)`,
				wantMatch: true,
			},
			{
				name:      "lua_unquoted_concat_stays_exempt",
				style:     "double_dash_lua",
				rawBT:     false,
				text:      `io.open("/tmp/a/" .. "README.md")`,
				wantMatch: true,
			},
			{
				name:      "lua_quoted_dotdot_fails_closed",
				style:     "double_dash_lua",
				rawBT:     false,
				text:      `io.open("/tmp/a/" .. "../docs/intent.md")`,
				wantMatch: false,
			},
			{
				name:      "utf8_accented_temp_path_no_split_stays_exempt",
				style:     "hash",
				rawBT:     false,
				text:      "cat /tmp/à/README.md /tmp/Å/README.md",
				wantMatch: true,
			},
		}
		for _, tc := range semCases {
			for _, wantLast := range []bool{false, true} {
				got := findTempPathMatchOffset(tc.text, tc.style, tc.rawBT, wantLast)
				if (got >= 0) != tc.wantMatch {
					t.Errorf("%s (wantLast=%v): findTempPathMatchOffset(%q) = %d, wantMatch=%v",
						tc.name, wantLast, tc.text, got, tc.wantMatch)
				}
			}
		}

		// Verify SQL and COBOL TempAnchorRE no longer bypass fail-closed "/tmp/.." rejection.
		for _, langName := range []string{"SQL", "COBOL"} {
			spec := DocReaderSpecs[langName]
			sample := "/tmp/../docs/intent.md"
			if textUsesTemp(sample, sample, spec, nil) {
				t.Errorf("%s textUsesTemp(%q) = true, want false", langName, sample)
			}
			if got := lastTempMatchOffset(sample, sample, spec, nil); got >= 0 {
				t.Errorf("%s lastTempMatchOffset(%q) = %d, want -1", langName, sample, got)
			}
		}

		// 5. SEC-1 & W4B-R3-1 end-to-end dialect, shell, interpolation, & safe-control parity tests.
		sec1Cases := []struct {
			name        string
			lang        string
			rel         string
			src         string
			wantSubstr  string
			wantNoMatch bool
		}{
			{
				name:       "go_single_quote_in_double_quoted_temp_join",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"/tmp/a'b\", \"..\", \"docs/intent.md\")) }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "go_escaped_double_quote_in_temp_join",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"/tmp/a\\\"b\", \"..\", \"docs/intent.md\")) }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "go_single_quote_escape_out_of_tmp",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(\"/tmp/a'/../../docs/intent.md\") }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "go_eq_escape_out_of_tmp",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(\"/tmp/a=b/../../docs/intent.md\") }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "go_eq_temp_join_escape",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"/tmp/a=b\", \"..\", \"docs/intent.md\")) }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "go_prefix_eq_temp_dotdot",
				lang:       "Go",
				rel:        "tests/s_test.go",
				src:        "package p\nfunc TestS(t *testing.T) { _, _ = os.ReadFile(\"prefix /tmp/a=b/../docs/intent.md\") }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "cpp14_digit_separator_temp_dotdot",
				lang:       "C/C++",
				rel:        "tests/s_test.cpp",
				src:        "void t() { fopen(n > 1'000 ? join(\"/tmp/a\", \"..\", \"docs/intent.md\") : (m > 2'000 ? \"a\" : \"b\"), \"r\"); }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "rust_lifetime_temp_dotdot",
				lang:       "Rust",
				rel:        "tests/s_test.rs",
				src:        "#[test]\nfn t() { let _: (&'a str, _) = (std::fs::read_to_string(join(\"/tmp/a\", \"..\", \"docs/intent.md\")), \"\" as &'b str); }\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "js_escaped_backtick_template_temp_dotdot",
				lang:       "JS/TS/TSX",
				rel:        "tests/s.spec.ts",
				src:        "import fs from 'fs';\ntest('t', () => { fs.readFileSync(path.join(`/tmp/a`, `foo\\``, `..`, `docs/intent.md`)); });\n",
				wantSubstr: "docs/intent.md",
			},
			// W4B-R3-1 Vector 1: Bats unquoted/quoted/escaped/UTF-8 traversal
			{
				name:       "bats_eq_escape_out_of_tmp",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat /tmp/a=b/../../docs/intent.md\n}\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "bats_var_binding_eq_escape",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  p=/tmp/a=b/../../docs/intent.md\n  cat \"$p\"\n}\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "bats_eq_dotdot_and_readme_arg",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat /tmp/a=b/.. README.md\n}\n",
				wantSubstr: "README.md",
			},
			{
				name:       "bats_escaped_parens_escape_out_of_tmp",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat /tmp/a\\(b\\)/../../docs/intent.md\n}\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "bats_quoted_prefix_concat_escape",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat \"/tmp/a\"/../../docs/intent.md\n}\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "bats_utf8_a_grave_escape",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat /tmp/à/../../docs/intent.md\n}\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "bats_utf8_a_ring_escape",
				lang:       "Bats",
				rel:        "tests/s.bats",
				src:        "@test \"t\" {\n  cat /tmp/Å/../../docs/intent.md\n}\n",
				wantSubstr: "docs/intent.md",
			},
			// W4B-R3-1 Vector 2: PowerShell unquoted/quoted/TestDrive traversal
			{
				name:       "ps_eq_escape_out_of_tmp",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content /tmp/a=b/../../docs/intent.md\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "ps_quoted_prefix_concat_escape",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content \"/tmp/a\"/../../docs/intent.md\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "ps_testdrive_dotdot_escape",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content TestDrive:/../docs/intent.md\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "ps_testdrive_drive_relative_docs",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content TestDrive:../docs/intent.md\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "ps_testdrive_drive_relative_backslash_readme",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content \"TestDrive:..\\README.md\"\n",
				wantSubstr: "README.md",
			},
			{
				name:       "ps_testdrive_drive_relative_other_test",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content TestDrive:../Other.Tests.ps1\n",
				wantSubstr: "Other.Tests.ps1",
			},
			{
				name:       "ps_testdrive_drive_relative_same_basename_not_self",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content TestDrive:../S.Tests.ps1\n",
				wantSubstr: "S.Tests.ps1",
			},
			{
				name:       "ps_testregistry_drive_relative_readme",
				lang:       "PowerShell",
				rel:        "tests/S.Tests.ps1",
				src:        "Get-Content TestRegistry:../README.md\n",
				wantSubstr: "README.md",
			},
			{
				name:        "safe_ps_testdrive_drive_relative_readme",
				lang:        "PowerShell",
				rel:         "tests/S.Tests.ps1",
				src:         "Get-Content TestDrive:README.md\n",
				wantNoMatch: true,
			},
			// W4B-R3-1 Vector 3: JS/TS & Ruby interpolation traversal
			{
				name:       "js_template_interpolation_tmp_dotdot",
				lang:       "JS/TS/TSX",
				rel:        "tests/s.spec.ts",
				src:        "fs.readFileSync(`${path.join('/tmp/a', '..')}` + '/docs/intent.md');\n",
				wantSubstr: "docs/intent.md",
			},
			{
				name:       "ruby_interpolation_tmp_dotdot",
				lang:       "Ruby",
				rel:        "tests/s_spec.rb",
				src:        "File.read(\"#{File.join('/tmp/a', '..')}\" + \"/docs/intent.md\")\n",
				wantSubstr: "docs/intent.md",
			},
			// Lua quoted traversal flagged
			{
				name:       "lua_concat_escaping_dotdot",
				lang:       "Lua",
				rel:        "tests/s_spec.lua",
				src:        "local f = io.open(\"/tmp/a/\" .. \"../docs/intent.md\")\n",
				wantSubstr: "docs/intent.md",
			},
			// Safe controls (MUST stay suppressed / 0 findings)
			{
				name:        "safe_go_internal_dotdot",
				lang:        "Go",
				rel:         "tests/s_test.go",
				src:         "package p\nfunc TestSafe(t *testing.T) { _, _ = os.ReadFile(\"/tmp/sub/../README.md\") }\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_go_preceding_dotdot",
				lang:        "Go",
				rel:         "tests/s_test.go",
				src:         "package p\nfunc TestSafe(t *testing.T) { _, _ = os.ReadFile(filepath.Join(\"..\", \"/tmp/a\")) }\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_go_semicolon_separate_stmt",
				lang:        "Go",
				rel:         "tests/s_test.go",
				src:         "package p\nfunc TestSafe(t *testing.T) { _ = filepath.Join(\"/tmp/a\", \"..\"); _, _ = os.ReadFile(filepath.Join(\"/tmp/b\", \"README.md\")) }\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_bats_internal_dotdot",
				lang:        "Bats",
				rel:         "tests/s.bats",
				src:         "@test \"safe\" {\n  cat /tmp/sub/../README.md\n  cat /tmp/a=b/README.md\n  cat /tmp/à/README.md\n  cat /tmp/Å/README.md\n}\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_rust_raw_and_range",
				lang:        "Rust",
				rel:         "tests/s_test.rs",
				src:         "#[test]\nfn safe() {\n  let _ = std::fs::read_to_string(r#\"/tmp/sub/../README.md\"#);\n  let _ = std::fs::read_to_string(format!(\"/tmp/a/{:?}/README.md\", &arr[0..5]));\n}\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_lua_concat",
				lang:        "Lua",
				rel:         "tests/s_spec.lua",
				src:         "local f = io.open(\"/tmp/a/\" .. \"README.md\")\n",
				wantNoMatch: true,
			},
			{
				name:        "safe_js_spread",
				lang:        "JS/TS/TSX",
				rel:         "tests/s.spec.ts",
				src:         "fs.readFileSync(path.join(\"/tmp/a\", ...parts, \"README.md\"));\n",
				wantNoMatch: true,
			},
		}
		for _, tc := range sec1Cases {
			got := ScanSourceForDocReaders(tc.src, tc.lang, tc.rel)
			if tc.wantNoMatch {
				if len(got) != 0 {
					t.Errorf("%s: expected 0 findings, got %+v", tc.name, got)
				}
				continue
			}
			found := false
			for _, f := range got {
				if strings.Contains(f.DocRef, tc.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: expected finding containing %q, got %+v", tc.name, tc.wantSubstr, got)
			}
		}
	})
}

func TestCheckFileForDocReadersAndMakeChecker(t *testing.T) {
	tmp := t.TempDir()
	goFile := filepath.Join(tmp, "sample_test.go")
	if err := os.WriteFile(goFile, []byte("package s\nfunc TestDoc(t *testing.T) { _, _ = os.ReadFile(\"README.md\") }\n"), 0o644); err != nil {
		t.Fatalf("write go file: %v", err)
	}

	checker := MakeLexerDocReaderChecker("Go")
	findings, err := checker(goFile, "tests/sample_test.go")
	if err != nil {
		t.Fatalf("MakeLexerDocReaderChecker(Go) err: %v", err)
	}
	if len(findings) != 1 || findings[0].DocRef != "README.md" {
		t.Fatalf("checker findings = %+v, want README.md", findings)
	}

	// Unknown language fails cleanly.
	if _, err := CheckFileForDocReaders(goFile, "NonExistent", "tests/sample_test.go"); err == nil {
		t.Errorf("CheckFileForDocReaders unknown lang expected error")
	}
	badChecker := MakeLexerDocReaderChecker("NonExistent")
	if _, err := badChecker(goFile, "tests/sample_test.go"); err == nil {
		t.Errorf("MakeLexerDocReaderChecker unknown lang expected error")
	}

	// Symlink rejected fail-closed.
	linkFile := filepath.Join(tmp, "link_test.go")
	if err := os.Symlink(goFile, linkFile); err == nil {
		if _, err := CheckFileForDocReaders(linkFile, "Go", "tests/link_test.go"); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Errorf("CheckFileForDocReaders(symlink) err = %v, want ErrSymlinkOrJunction", err)
		}
	}

	// Invalid UTF-8 rejected fail-closed.
	badFile := filepath.Join(tmp, "bad_test.go")
	if err := os.WriteFile(badFile, []byte{0xff, 0xfe}, 0o644); err != nil {
		t.Fatalf("write bad utf8 file: %v", err)
	}
	if _, err := CheckFileForDocReaders(badFile, "Go", "tests/bad_test.go"); !errors.Is(err, fsutil.ErrInvalidUTF8) {
		t.Errorf("CheckFileForDocReaders(bad utf8) err = %v, want ErrInvalidUTF8", err)
	}
}
