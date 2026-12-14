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
		"../README.md",
		`docs\intent.md`,
		"docs/how-it-works.md",
		"/repo/docs/tests.md",
		"sub/docs/guide/setup.md",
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
		"/var/tmp/docs/intent.md",
		"TestDrive:/README.md",
		"TestRegistry:/docs/a.md",
		"notes.md",
		"fixture/sample.md",
		"docs/config.toml",
	}
	for _, n := range negatives {
		if LooksLikeDocRef(n) {
			t.Errorf("LooksLikeDocRef(%q) = true, want false", n)
		}
	}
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

func TestDocReadersVariableTrackingShadowingAndRebinding(t *testing.T) {
	// 1. Go: `_, err := os.ReadFile(tmp)` must not taint `err` or `_`; subsequent repo read is caught.
	goSrc := "package svc\n" +
		"func TestErrNotTainted(t *testing.T) {\n" +
		"    dir := t.TempDir()\n" +
		"    _, err := os.ReadFile(filepath.Join(dir, \"README.md\"))\n" +
		"    if err != nil { t.Fatal(err) }\n" +
		"    if _, err := os.ReadFile(\"README.md\"); err != nil {}\n" +
		"}\n"
	goFindings := ScanSourceForDocReaders(goSrc, "Go", "tests/svc_test.go")
	if len(goFindings) != 1 || goFindings[0].Line != 6 || goFindings[0].DocRef != "README.md" {
		t.Fatalf("Go err-taint findings = %+v, want line 6 README.md", goFindings)
	}

	// 2. Rust: self-shadowing doc read uses pre-assignment docVars, then clears binding.
	rustShadow := "#[test]\n" +
		"fn test_doc_shadow() {\n" +
		"    let doc = \"README.md\";\n" +
		"    let doc = std::fs::read_to_string(doc).unwrap();\n" +
		"    let _ = std::fs::read_to_string(doc);\n" +
		"}\n"
	shadowFindings := ScanSourceForDocReaders(rustShadow, "Rust", "tests/shadow_test.rs")
	if len(shadowFindings) != 1 || shadowFindings[0].Line != 4 || shadowFindings[0].DocRef != "README.md" {
		t.Fatalf("Rust self-shadow findings = %+v, want line 4 README.md", shadowFindings)
	}

	// 3. Rust: lifetime annotation in LHS binds docVars and clears tempVars.
	rustLifetime := "#[test]\n" +
		"fn test_lifetime() {\n" +
		"    let doc: &'a str = \"README.md\";\n" +
		"    let _ = std::fs::read_to_string(doc);\n" +
		"    let dir = tempfile::tempdir().unwrap();\n" +
		"    let dir: &'a str = get_repo_root();\n" +
		"    let _ = std::fs::read_to_string(format!(\"{}/README.md\", dir));\n" +
		"}\n"
	ltFindings := ScanSourceForDocReaders(rustLifetime, "Rust", "tests/lifetime_test.rs")
	if len(ltFindings) != 2 || ltFindings[0].Line != 4 || ltFindings[1].Line != 7 {
		t.Fatalf("Rust lifetime findings = %+v, want lines 4 and 7", ltFindings)
	}

	// 4. Quoted "tmpDir" in assertion must NOT suppress a real doc read.
	jsQuotedTmp := "expect(fs.readFileSync(\"README.md\", \"utf8\")).toContain(\"tmpDir\");\n"
	qtFindings := ScanSourceForDocReaders(jsQuotedTmp, "JS/TS/TSX", "tests/q.test.ts")
	if len(qtFindings) != 1 || qtFindings[0].DocRef != "README.md" {
		t.Fatalf("JS quoted tmpDir findings = %+v, want 1 finding", qtFindings)
	}

	// 5. Rust raw strings with trailing `\` and embedded `"` + temp_dir.
	rustRaw := "fn reads_raw() {\n" +
		"    let _ = r#\"\\\"#; let _ = std::fs::read_to_string(\"README.md\");\n" +
		"    let _ = br#\"a \" temp_dir\"#; let _ = std::fs::read_to_string(\"README.md\");\n" +
		"}\n"
	rrFindings := ScanSourceForDocReaders(rustRaw, "Rust", "tests/rr_test.rs")
	if len(rrFindings) != 2 || rrFindings[0].Line != 2 || rrFindings[1].Line != 3 {
		t.Fatalf("Rust raw findings = %+v, want lines 2 and 3", rrFindings)
	}

	// 6. Multi-byte UTF-8 before read API keeps byte offsets aligned.
	utf8JS := "const label = \"café 😀 \u202ebidi\"; fs.readFileSync(\"docs/intent.md\", \"utf8\");\n"
	utf8Findings := ScanSourceForDocReaders(utf8JS, "JS/TS/TSX", "tests/utf8.test.ts")
	if len(utf8Findings) != 1 || utf8Findings[0].DocRef != "docs/intent.md" {
		t.Fatalf("UTF-8 offset findings = %+v, want docs/intent.md", utf8Findings)
	}

	t.Run("B12_multi_call_and_statement_bounded_windows", func(t *testing.T) {
		// 1. Second read on same line after a temp read must be caught.
		goTwoReads := "package svc\n" +
			"func TestTwoReads(t *testing.T) {\n" +
			"    a := os.ReadFile(filepath.Join(t.TempDir(), \"tmp.md\")); b := os.ReadFile(\"README.md\")\n" +
			"    _, _ = a, b\n" +
			"}\n"
		got1 := ScanSourceForDocReaders(goTwoReads, "Go", "tests/b12_1_test.go")
		if len(got1) != 1 || got1[0].Line != 3 || got1[0].DocRef != "README.md" {
			t.Fatalf("multi-call line findings = %+v, want line 3 README.md", got1)
		}

		// 2. Temp var in second statement on the same line must NOT suppress first statement's repo read.
		goTrailingTemp := "package svc\n" +
			"func TestTrailingTemp(t *testing.T) {\n" +
			"    tmp := t.TempDir()\n" +
			"    doc := os.ReadFile(\"README.md\"); os.WriteFile(filepath.Join(tmp, \"out.md\"), doc, 0o644)\n" +
			"}\n"
		got2 := ScanSourceForDocReaders(goTrailingTemp, "Go", "tests/b12_2_test.go")
		if len(got2) != 1 || got2[0].Line != 4 || got2[0].DocRef != "README.md" {
			t.Fatalf("trailing-temp statement findings = %+v, want line 4 README.md", got2)
		}

		// 3. Multi-argument single-statement temp read remains cleanly allowed.
		goSingleTemp := "package svc\n" +
			"func TestSingleTemp(t *testing.T) {\n" +
			"    _, _ = os.ReadFile(filepath.Join(t.TempDir(), \"README.md\"))\n" +
			"}\n"
		if got3 := ScanSourceForDocReaders(goSingleTemp, "Go", "tests/b12_3_test.go"); len(got3) != 0 {
			t.Fatalf("single-statement temp read produced unexpected findings: %+v", got3)
		}

		// 4. Two distinct repo doc reads on one line report both refs.
		goBothRepo := "package svc\n" +
			"func TestBothRepo(t *testing.T) {\n" +
			"    a := os.ReadFile(\"README.md\"); b := os.ReadFile(\"AGENTS.md\")\n" +
			"    _, _ = a, b\n" +
			"}\n"
		got4 := ScanSourceForDocReaders(goBothRepo, "Go", "tests/b12_4_test.go")
		if len(got4) != 2 || got4[0].DocRef != "README.md" || got4[1].DocRef != "AGENTS.md" {
			t.Fatalf("two repo reads findings = %+v, want README.md and AGENTS.md", got4)
		}

		// 5. Continuation line ending in `;` before a temp statement still catches repo read.
		goCont := "package svc\n" +
			"func TestCont(t *testing.T) {\n" +
			"    tmp := t.TempDir()\n" +
			"    doc := os.ReadFile(\n" +
			"        \"README.md\",\n" +
			"    ); os.WriteFile(filepath.Join(tmp, \"out.md\"), doc, 0o644)\n" +
			"}\n"
		got5 := ScanSourceForDocReaders(goCont, "Go", "tests/b12_5_test.go")
		if len(got5) != 1 || got5[0].Line != 4 || got5[0].DocRef != "README.md" {
			t.Fatalf("continuation statement-bounded findings = %+v, want line 4 README.md", got5)
		}

		// 6. Bats & PowerShell without space after `;` still catch second read.
		batsSrc := "cat \"$TMPDIR/README.md\";cat README.md\n"
		gotBats := ScanSourceForDocReaders(batsSrc, "Bats", "tests/b12.bats")
		if len(gotBats) != 1 || gotBats[0].DocRef != "README.md" {
			t.Fatalf("Bats multi-statement findings = %+v, want README.md", gotBats)
		}
		psSrc := "gc TestDrive:\\a.md;gc README.md\n"
		gotPS := ScanSourceForDocReaders(psSrc, "PowerShell", "tests/b12.Tests.ps1")
		if len(gotPS) != 1 || gotPS[0].DocRef != "README.md" {
			t.Fatalf("PowerShell multi-statement findings = %+v, want README.md", gotPS)
		}

		// 7. Second call opening a multiline continuation after a balanced-paren wrapper must not be skipped.
		goMultiBoth := "package svc\n" +
			"func TestMultiContBoth(t *testing.T) {\n" +
			"    x := foo(os.ReadFile(\"README.md\")) + os.ReadFile(\n" +
			"        \"AGENTS.md\",\n" +
			"    )\n" +
			"    _ = x\n" +
			"}\n"
		gotMultiBoth := ScanSourceForDocReaders(goMultiBoth, "Go", "tests/b12_7a_test.go")
		if len(gotMultiBoth) != 2 || gotMultiBoth[0].DocRef != "README.md" || gotMultiBoth[1].DocRef != "AGENTS.md" {
			t.Fatalf("multiline second-call both-doc findings = %+v, want README.md and AGENTS.md", gotMultiBoth)
		}

		goMultiSafeFirst := "package svc\n" +
			"func TestMultiContSafeFirst(t *testing.T) {\n" +
			"    x := foo(os.ReadFile(\"safe.txt\")) + os.ReadFile(\n" +
			"        \"AGENTS.md\",\n" +
			"    )\n" +
			"    _ = x\n" +
			"}\n"
		gotMultiSafe := ScanSourceForDocReaders(goMultiSafeFirst, "Go", "tests/b12_7b_test.go")
		if len(gotMultiSafe) != 1 || gotMultiSafe[0].Line != 3 || gotMultiSafe[0].DocRef != "AGENTS.md" {
			t.Fatalf("multiline second-call after safe read findings = %+v, want line 3 AGENTS.md", gotMultiSafe)
		}

		// 8. Same-statement dual docVars reads must report BOTH doc refs.
		goDualDocVars := "package svc\n" +
			"func TestDualDocVars(t *testing.T) {\n" +
			"    d1 := \"README.md\"\n" +
			"    d2 := \"AGENTS.md\"\n" +
			"    a, b := os.ReadFile(d1), os.ReadFile(d2)\n" +
			"    _, _ = a, b\n" +
			"}\n"
		gotDualVars := ScanSourceForDocReaders(goDualDocVars, "Go", "tests/b12_8a_test.go")
		if len(gotDualVars) != 2 || gotDualVars[0].DocRef != "README.md" || gotDualVars[1].DocRef != "AGENTS.md" {
			t.Fatalf("dual docVars same-statement findings = %+v, want README.md and AGENTS.md", gotDualVars)
		}

		// 9. Same-statement literal + path-join reads (with and without `;` / trailing line) must report BOTH refs.
		goLitPlusJoin := "package svc\n" +
			"func TestLitPlusJoin(t *testing.T) {\n" +
			"    a, b := os.ReadFile(\"README.md\"), os.ReadFile(filepath.Join(\"docs\", \"intent.md\"))\n" +
			"    _, _ = a, b\n" +
			"}\n"
		gotLitJoin := ScanSourceForDocReaders(goLitPlusJoin, "Go", "tests/b12_8b_test.go")
		if len(gotLitJoin) != 2 || gotLitJoin[0].DocRef != "README.md" || gotLitJoin[1].DocRef != "docs/intent.md" {
			t.Fatalf("literal + path-join same-statement findings = %+v, want README.md and docs/intent.md", gotLitJoin)
		}
		goLitPlusJoinSemi := "a, b := os.ReadFile(\"README.md\"), os.ReadFile(filepath.Join(\"docs\", \"intent.md\"));"
		gotLitJoinSemi := ScanSourceForDocReaders(goLitPlusJoinSemi, "Go", "tests/b12_8c_test.go")
		if len(gotLitJoinSemi) != 2 || gotLitJoinSemi[0].DocRef != "README.md" || gotLitJoinSemi[1].DocRef != "docs/intent.md" {
			t.Fatalf("literal + path-join semicolon-terminated findings = %+v, want README.md and docs/intent.md", gotLitJoinSemi)
		}

		// 10. R3-1 Bypass 1: outer chained receiver read spanning before an inner non-doc read
		// (both `;`-terminated and EOF without `;`) must NOT be skipped.
		dartChainedSemi := "File(\"README.md\").renameSync(File(\"other.txt\").readAsStringSync()).readAsStringSync();\n"
		gotDartSemi := ScanSourceForDocReaders(dartChainedSemi, "Dart", "tests/r31_1a_test.dart")
		if len(gotDartSemi) != 1 || gotDartSemi[0].DocRef != "README.md" {
			t.Fatalf("Dart chained receiver (`;`) findings = %+v, want README.md", gotDartSemi)
		}
		dartChainedEOF := "File(\"README.md\").renameSync(File(\"other.txt\").readAsStringSync()).readAsStringSync()"
		gotDartEOF := ScanSourceForDocReaders(dartChainedEOF, "Dart", "tests/r31_1b_test.dart")
		if len(gotDartEOF) != 1 || gotDartEOF[0].DocRef != "README.md" {
			t.Fatalf("Dart chained receiver (EOF) findings = %+v, want README.md", gotDartEOF)
		}

		// 11. R3-1 Bypass 2: wrapped paren lowering Span 1's continuation depth must NOT suppress
		// Span 2's deeper multiline continuation reaching README.md on line 3.
		jsWrappedCont := "String(fs.readFileSync(\"a.txt\")) + fs.readFileSync(resolve(\n" +
			"    base),\n" +
			"    \"README.md\")\n"
		gotJSCont := ScanSourceForDocReaders(jsWrappedCont, "JS/TS/TSX", "tests/r31_2.test.js")
		if len(gotJSCont) != 1 || gotJSCont[0].Line != 1 || gotJSCont[0].DocRef != "README.md" {
			t.Fatalf("JS wrapped-paren continuation findings = %+v, want line 1 README.md", gotJSCont)
		}

		// 12. R4-1 (1): JS/TS `\'` inside single-quoted strings (single-call and 2-call).
		jsSingleEsc1 := "fs.readFileSync(cond ? 'it\\'s' : 'README.md')\n"
		if got := ScanSourceForDocReaders(jsSingleEsc1, "JS/TS/TSX", "tests/r41_1a.test.js"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("JS single-quote escape (1-call) findings = %+v, want README.md", got)
		}
		jsSingleEsc2 := "fs.readFileSync(\"a.txt\") + '\\'' + fs.readFileSync(\"README.md\");\n"
		if got := ScanSourceForDocReaders(jsSingleEsc2, "JS/TS/TSX", "tests/r41_1b.test.js"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("JS single-quote escape (2-call) findings = %+v, want README.md", got)
		}

		// 13. R4-1 (2): C++14 digit separator `1'000` (single-call and 2-call).
		cppSep1 := "fopen(n > 1'000 ? \"README.md\" : \"x\", \"r\");\n"
		if got := ScanSourceForDocReaders(cppSep1, "C/C++", "tests/r41_2a_test.cpp"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("C++14 digit sep (1-call) findings = %+v, want README.md", got)
		}
		cppSep2 := "auto a = fopen(\"a.txt\", \"r\"), b = 1'000, c = fopen(\"README.md\", \"r\");\n"
		if got := ScanSourceForDocReaders(cppSep2, "C/C++", "tests/r41_2b_test.cpp"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("C++14 digit sep (2-call) findings = %+v, want README.md", got)
		}

		// 14. R4-1 (3): PowerShell backtick escapes (`"`), bare `, trailing \, and '' before README.md.
		psEsc1 := "(Get-Content \"a.txt\") + \"`\"\" + (Get-Content \"README.md\")\n"
		if got := ScanSourceForDocReaders(psEsc1, "PowerShell", "tests/r41_3a.Tests.ps1"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("PS backtick-quote escape findings = %+v, want README.md", got)
		}
		psBareBacktick := "(Get-Content \"a.txt\") + ` + (Get-Content \"README.md\")\n"
		if got := ScanSourceForDocReaders(psBareBacktick, "PowerShell", "tests/r41_3b.Tests.ps1"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("PS bare backtick findings = %+v, want README.md", got)
		}
		psTrailingSlash := "(Get-Content \"C:\\dir\\\") + (Get-Content \"README.md\")\n"
		if got := ScanSourceForDocReaders(psTrailingSlash, "PowerShell", "tests/r41_3c.Tests.ps1"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("PS trailing backslash findings = %+v, want README.md", got)
		}
		psDoubledSingle := "(Get-Content 'it''s') + (Get-Content \"README.md\")\n"
		if got := ScanSourceForDocReaders(psDoubledSingle, "PowerShell", "tests/r41_3d.Tests.ps1"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("PS doubled single quote findings = %+v, want README.md", got)
		}

		// 15. R4-1 (4): VB.NET isDoubled literal trailing `\` and path-join.
		vbSlash1 := "Dim x = File.ReadAllText(\"a.txt\") & \"C:\\\" & File.ReadAllText(\"README.md\")\n"
		if got := ScanSourceForDocReaders(vbSlash1, "VB.NET", "tests/r41_4aTests.vb"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("VB trailing backslash findings = %+v, want README.md", got)
		}
		vbSlashJoin := "Dim y = File.ReadAllText(\"docs\\\" & \"intent.md\")\n"
		if got := ScanSourceForDocReaders(vbSlashJoin, "VB.NET", "tests/r41_4bTests.vb"); len(got) != 1 || got[0].DocRef != "docs/intent.md" {
			t.Fatalf("VB trailing backslash path-join findings = %+v, want docs/intent.md", got)
		}

		// 16. R4-1 (5): Lua long-bracket strings [[...]] and [==[...]==].
		luaLong1 := "io.open([[README.md]], 'r')\n"
		if got := ScanSourceForDocReaders(luaLong1, "Lua", "tests/r41_5a_test.lua"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("Lua [[README.md]] findings = %+v, want README.md", got)
		}
		luaLong2 := "io.open([==[docs/intent.md]==], 'r')\n"
		if got := ScanSourceForDocReaders(luaLong2, "Lua", "tests/r41_5b_test.lua"); len(got) != 1 || got[0].DocRef != "docs/intent.md" {
			t.Fatalf("Lua [==[docs/intent.md]==] findings = %+v, want docs/intent.md", got)
		}
		luaLongQuote := "local x = io.open(\"a.txt\") and [[\"]] and io.open(\"README.md\")\n"
		if got := ScanSourceForDocReaders(luaLongQuote, "Lua", "tests/r41_5c_test.lua"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("Lua [[\"]] before README.md findings = %+v, want README.md", got)
		}

		// 17. R4-1 (6): Unclosed quote in Span 1 before Span 2 must not swallow README.md.
		jsUnclosed1 := "fs.readFileSync(a'b) + fs.readFileSync(\"README.md\")\n"
		if got := ScanSourceForDocReaders(jsUnclosed1, "JS/TS/TSX", "tests/r41_6a.test.js"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("JS unclosed quote (a'b) findings = %+v, want README.md", got)
		}
		jsUnclosed2 := "fs.readFileSync( ' + x) + fs.readFileSync(\"README.md\")\n"
		if got := ScanSourceForDocReaders(jsUnclosed2, "JS/TS/TSX", "tests/r41_6b.test.js"); len(got) != 1 || got[0].DocRef != "README.md" {
			t.Fatalf("JS unclosed quote ( ' ) findings = %+v, want README.md", got)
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
			if elapsed > 5*time.Second {
				t.Errorf("%s took %v, expected < 5s", tc.name, elapsed)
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
			if elapsed > 10*time.Second {
				t.Errorf("%s took %v, expected < 10s", tc.name, elapsed)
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
