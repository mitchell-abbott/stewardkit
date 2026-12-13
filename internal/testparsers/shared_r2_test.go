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

func TestSharedR2ReadTestFileInRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	// 1. Regular UTF-8 file with BOM + CRLF/CR normalization in nested directory.
	subDir := filepath.Join(root, "tests", "unit")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	regularRel := "tests/unit/sample_test.go"
	regularPath := filepath.Join(root, filepath.FromSlash(regularRel))
	if err := os.WriteFile(regularPath, []byte("\xef\xbb\xbfline1\r\nline2\rline3\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, err := ReadTestFileInRoot(root, regularRel)
	if err != nil {
		t.Fatalf("ReadTestFileInRoot regular file failed: %v", err)
	}
	if got != "line1\nline2\nline3\n" {
		t.Errorf("ReadTestFileInRoot = %q, want %q", got, "line1\nline2\nline3\n")
	}

	// 2. Oversized file rejection.
	if _, err := ReadTestFileInRootBounded(root, regularRel, 4); err == nil {
		t.Fatalf("ReadTestFileInRootBounded expected size-limit error, got nil")
	} else {
		var tooLarge *fsutil.FileTooLargeError
		if !errors.As(err, &tooLarge) {
			t.Errorf("ReadTestFileInRootBounded err = %v, want *fsutil.FileTooLargeError", err)
		}
	}

	// 3. Invalid UTF-8 rejection.
	badUTF8Rel := "tests/unit/bad_utf8.txt"
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(badUTF8Rel)), []byte{0xff, 0xfe, 0x00}, 0o644); err != nil {
		t.Fatalf("WriteFile bad UTF-8: %v", err)
	}
	if _, err := ReadTestFileInRoot(root, badUTF8Rel); !errors.Is(err, fsutil.ErrInvalidUTF8) {
		t.Errorf("ReadTestFileInRoot invalid UTF-8 err = %v, want ErrInvalidUTF8", err)
	}

	// 4. Outside-root traversal rejection.
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}
	for _, escapeRel := range []string{"../secret.txt", "tests/../../secret.txt", outsideFile} {
		if _, err := ReadTestFileInRoot(root, escapeRel); err == nil {
			t.Errorf("ReadTestFileInRoot(%q) expected error, got nil", escapeRel)
		}
	}

	// 5. Directory rejection.
	if _, err := ReadTestFileInRoot(root, "tests/unit"); err == nil {
		t.Errorf("ReadTestFileInRoot on directory expected error, got nil")
	}

	// 6. Symlink rejection (leaf and intermediate directory).
	if runtime.GOOS != "windows" {
		leafLink := filepath.Join(root, "tests", "unit", "link_test.go")
		if err := os.Symlink(regularPath, leafLink); err != nil {
			t.Fatalf("Symlink leaf: %v", err)
		}
		if _, err := ReadTestFileInRoot(root, "tests/unit/link_test.go"); err == nil {
			t.Errorf("ReadTestFileInRoot on leaf symlink expected error, got nil")
		}

		outsideLink := filepath.Join(root, "tests", "unit", "outside_link.txt")
		if err := os.Symlink(outsideFile, outsideLink); err != nil {
			t.Fatalf("Symlink outside: %v", err)
		}
		if _, err := ReadTestFileInRoot(root, "tests/unit/outside_link.txt"); err == nil {
			t.Errorf("ReadTestFileInRoot on outside symlink expected error, got nil")
		}

		dirLink := filepath.Join(root, "tests", "symdir")
		if err := os.Symlink(subDir, dirLink); err != nil {
			t.Fatalf("Symlink dir: %v", err)
		}
		if _, err := ReadTestFileInRoot(root, "tests/symdir/sample_test.go"); err == nil {
			t.Errorf("ReadTestFileInRoot through intermediate symlink dir expected error, got nil")
		}
	}
}

func TestSharedR2LanguageAdapterSourceHooks(t *testing.T) {
	adapter := LanguageAdapter{
		Name: "probe-lang",
		MatchesFile: func(path, relPosix string) bool {
			return strings.HasSuffix(relPosix, ".probe")
		},
		MatchesPathOnly: func(path, relPosix string) (bool, bool) {
			if strings.HasSuffix(relPosix, "_test.probe") {
				return true, false
			}
			if strings.HasSuffix(relPosix, ".probe") {
				return false, true
			}
			return false, false
		},
		MatchesContent: func(source string) bool {
			return strings.Contains(source, "@test")
		},
		DiscoverSource: func(source string) DiscoveredFileTests {
			return DiscoveredFileTests{LiteralTests: []string{"test_a"}}
		},
		CheckDocReadersSource: func(source, relFile string) ([]DocReaderFinding, error) {
			return nil, nil
		},
		DiscoverAndCheckDocReadersSource: func(source, relFile string) (DiscoveredFileTests, []DocReaderFinding, error) {
			return DiscoveredFileTests{LiteralTests: []string{"test_a"}}, nil, nil
		},
		DocReaderMode: DocReaderModeAST,
	}

	if matched, needs := adapter.MatchesPathOnly("a_test.probe", "a_test.probe"); !matched || needs {
		t.Errorf("MatchesPathOnly immediate match = (%v, %v), want (true, false)", matched, needs)
	}
	if matched, needs := adapter.MatchesPathOnly("lib.probe", "lib.probe"); matched || !needs {
		t.Errorf("MatchesPathOnly probe = (%v, %v), want (false, true)", matched, needs)
	}
	if !adapter.MatchesContent("@test fn a() {}") {
		t.Errorf("MatchesContent expected true")
	}
	disc, findings, err := adapter.DiscoverAndCheckDocReadersSource("@test fn a() {}", "lib.probe")
	if err != nil || len(findings) != 0 || !reflect.DeepEqual(disc.LiteralTests, []string{"test_a"}) {
		t.Errorf("DiscoverAndCheckDocReadersSource = (%+v, %+v, %v)", disc, findings, err)
	}
}

func TestSharedR2ScopeNode(t *testing.T) {
	var nilScope *ScopeNode
	if got := nilScope.Path(); got != nil {
		t.Errorf("nil ScopeNode.Path() = %v, want nil", got)
	}
	if got := nilScope.Join("::"); got != "" {
		t.Errorf("nil ScopeNode.Join() = %q, want empty", got)
	}

	root := PushScope(nil, "Outer")
	if !reflect.DeepEqual(root.Path(), []string{"Outer"}) {
		t.Errorf("root.Path() = %v, want [Outer]", root.Path())
	}
	if got := root.Join("::"); got != "Outer" {
		t.Errorf("root.Join = %q, want Outer", got)
	}

	mid := PushScope(root, "Middle")
	leafA := PushScope(mid, "LeafA")
	leafB := PushScope(mid, "LeafB")

	if !reflect.DeepEqual(leafA.Path(), []string{"Outer", "Middle", "LeafA"}) {
		t.Errorf("leafA.Path() = %v", leafA.Path())
	}
	if !reflect.DeepEqual(leafB.Path(), []string{"Outer", "Middle", "LeafB"}) {
		t.Errorf("leafB.Path() = %v", leafB.Path())
	}
	if got := leafA.Join("::"); got != "Outer::Middle::LeafA" {
		t.Errorf("leafA.Join = %q", got)
	}
	if got := leafB.Join(" > "); got != "Outer > Middle > LeafB" {
		t.Errorf("leafB.Join = %q", got)
	}

	// Verify O(1) push scaling for deep scope chains.
	var cur *ScopeNode
	for i := 0; i < 10000; i++ {
		cur = PushScope(cur, "s")
	}
	if len(cur.Path()) != 10000 {
		t.Fatalf("deep ScopeNode.Path() len = %d, want 10000", len(cur.Path()))
	}
}

func TestSharedR2DelimTable(t *testing.T) {
	// 1. Matched (), [], {}, and nested <...> generics with => / -> arrows.
	src := `fn foo<Map<List<Fn(a) => b>, Vec<int -> str>>>(x[0]) { return bar(1); }`
	tokens := TokenizeCFamily(src, nil)
	dt := PrecomputeDelims(tokens)

	findTok := func(val string) int {
		for i, tk := range tokens {
			if tk.Kind == TokPunct && tk.Value == val {
				return i
			}
		}
		t.Fatalf("token %q not found in %+v", val, tokens)
		return -1
	}

	angleIdx := findTok("<")
	afterAngle, ok := dt.SkipAngle(tokens, angleIdx)
	if !ok {
		t.Fatalf("dt.SkipAngle failed at %d", angleIdx)
	}
	if tokens[afterAngle].Value != "(" {
		t.Errorf("token after outer <...> = %+v, want '('", tokens[afterAngle])
	}
	afterAngleFn, okFn := SkipAngleWithTable(tokens, angleIdx, dt)
	if !okFn || afterAngleFn != afterAngle {
		t.Errorf("SkipAngleWithTable = (%d, %v), want (%d, true)", afterAngleFn, okFn, afterAngle)
	}

	parenIdx := afterAngle
	if closeIdx := dt.Match(parenIdx); closeIdx < 0 || tokens[closeIdx].Value != ")" {
		t.Errorf("dt.Match(parenIdx) = %d, want ')'", closeIdx)
	}
	afterParen := SkipBalancedWithTable(tokens, parenIdx, dt)
	if tokens[afterParen].Value != "{" {
		t.Errorf("token after (...) = %+v, want '{'", tokens[afterParen])
	}

	bracketIdx := findTok("[")
	afterBracket, okB := dt.SkipBalanced(tokens, bracketIdx, "[")
	if !okB || tokens[afterBracket].Value != ")" {
		t.Errorf("dt.SkipBalanced('[') = (%d, %v)", afterBracket, okB)
	}

	braceIdx := afterParen
	if dt.LastOpenBrace() != braceIdx {
		t.Errorf("LastOpenBrace() = %d, want %d", dt.LastOpenBrace(), braceIdx)
	}
	if afterBrace := SkipBalancedWithTable(tokens, braceIdx, dt); afterBrace != len(tokens) {
		t.Errorf("SkipBalancedWithTable('{') = %d, want %d", afterBrace, len(tokens))
	}

	// 2. Interrupted / mismatched delimiters.
	badTokens := TokenizeCFamily(`a < b; c > d; ( [ ) {`, nil)
	badDT := PrecomputeDelims(badTokens)
	if badDT.MatchAngle(1) != -1 {
		t.Errorf("expected interrupted '<' to return -1, got %d", badDT.MatchAngle(1))
	}
	if _, ok := badDT.SkipAngle(badTokens, 1); ok {
		t.Errorf("expected SkipAngle on interrupted '<' to return false")
	}
	// Unclosed '{' at end -> SkipBalancedWithTable returns len(tokens).
	lastIdx := len(badTokens) - 1
	if got := SkipBalancedWithTable(badTokens, lastIdx, badDT); got != len(badTokens) {
		t.Errorf("unclosed '{' SkipBalancedWithTable = %d, want %d", got, len(badTokens))
	}

	// 3. Nil DelimTable safety & fallback.
	var nilDT *DelimTable
	if nilDT.Match(0) != -1 || nilDT.MatchAngle(0) != -1 || nilDT.LastOpenBrace() != -1 {
		t.Errorf("nil DelimTable methods must return -1")
	}
	if got := SkipBalancedWithTable(tokens, parenIdx, nil); got != afterParen {
		t.Errorf("SkipBalancedWithTable(nil) = %d, want %d", got, afterParen)
	}
	if got, ok := SkipAngleWithTable(tokens, angleIdx, nil); !ok || got != afterAngle {
		t.Errorf("SkipAngleWithTable(nil) = (%d, %v), want (%d, true)", got, ok, afterAngle)
	}

	// 4. 100,000 unclosed '(' in strictly linear time.
	const n = 100000
	unclosedParens := make([]Token, n)
	for i := range unclosedParens {
		unclosedParens[i] = Token{Kind: TokPunct, Value: "(", Line: 1}
	}
	start := time.Now()
	parenDT := PrecomputeDelims(unclosedParens)
	for i := 0; i < n; i++ {
		if got := SkipBalancedWithTable(unclosedParens, i, parenDT); got != n {
			t.Fatalf("unclosed '(' at %d returned %d, want %d", i, got, n)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("100k unclosed '(' took %v, expected linear time", elapsed)
	}

	// 5. 100,000 unclosed '<' in strictly linear time.
	unclosedAngles := make([]Token, n)
	for i := range unclosedAngles {
		unclosedAngles[i] = Token{Kind: TokPunct, Value: "<", Line: 1}
	}
	start = time.Now()
	angleDT := PrecomputeDelims(unclosedAngles)
	for i := 0; i < n; i++ {
		if got := angleDT.MatchAngle(i); got != -1 {
			t.Fatalf("unclosed '<' at %d returned %d, want -1", i, got)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("100k unclosed '<' took %v, expected linear time", elapsed)
	}
}

func TestSharedR2CFamilyLinearTimeAndNoStackOverflow(t *testing.T) {
	const budget = 5 * time.Second

	// 1. 100,000 '#' in Swift mode (failed homogeneous hash run memoization).
	t.Run("swift_100k_hashes", func(t *testing.T) {
		cfg := DefaultLexerConfig()
		cfg.SwiftExtendedStrings = true
		cfg.SwiftInterpolatedStrings = true
		src := strings.Repeat("#", 100000) + " tail"
		start := time.Now()
		toks := TokenizeCFamily(src, &cfg)
		if elapsed := time.Since(start); elapsed > budget {
			t.Fatalf("swift 100k hashes took %v (> %v)", elapsed, budget)
		}
		if len(toks) != 100001 || toks[len(toks)-1].Value != "tail" {
			t.Errorf("unexpected tokens count=%d last=%+v", len(toks), toks[len(toks)-1])
		}
	})

	// 2. 100,000 '$' in C# mode (failed homogeneous dollar run memoization).
	t.Run("csharp_100k_dollars", func(t *testing.T) {
		cfg := DefaultLexerConfig()
		cfg.CSharpRawStrings = true
		cfg.CSharpVerbatimStrings = true
		cfg.CSharpInterpolatedStrings = true
		src := strings.Repeat("$", 100000) + `"" tail`
		start := time.Now()
		toks := TokenizeCFamily(src, &cfg)
		if elapsed := time.Since(start); elapsed > budget {
			t.Fatalf("csharp 100k dollars took %v (> %v)", elapsed, budget)
		}
		if toks[len(toks)-1].Value != "tail" {
			t.Errorf("unexpected last token = %+v, want tail", toks[len(toks)-1])
		}
	})

	// 3. Near-matching Swift extended strings (single-line and multiline).
	t.Run("swift_near_matching_extended_strings", func(t *testing.T) {
		cfg := DefaultLexerConfig()
		cfg.SwiftExtendedStrings = true
		cfg.SwiftInterpolatedStrings = true
		const h = 500
		nearClose := `"` + strings.Repeat("#", h-1)
		nearEsc := `\` + strings.Repeat("#", h-1)
		single := strings.Repeat("#", h) + `"` + strings.Repeat(nearClose+nearEsc, 200) + `"` + strings.Repeat("#", h) + " ok1"
		multiNear := `"""` + strings.Repeat("#", h-1)
		multi := strings.Repeat("#", h) + `"""` + strings.Repeat(multiNear+nearEsc, 200) + `"""` + strings.Repeat("#", h) + " ok2"

		start := time.Now()
		toks1 := TokenizeCFamily(single, &cfg)
		toks2 := TokenizeCFamily(multi, &cfg)
		if elapsed := time.Since(start); elapsed > budget {
			t.Fatalf("swift near-matching extended strings took %v (> %v)", elapsed, budget)
		}
		if len(toks1) != 2 || toks1[0].Kind != TokRawString || toks1[1].Value != "ok1" {
			t.Errorf("single-line near-match tokens = %+v", toks1)
		}
		if len(toks2) != 2 || toks2[0].Kind != TokRawString || toks2[1].Value != "ok2" {
			t.Errorf("multiline near-match tokens = %+v", toks2)
		}

		// Verify 4-quote closing parity in multiline Swift extended string: #"""foo""""#
		toks3 := TokenizeCFamily(`#"""foo""""# end`, &cfg)
		if len(toks3) != 2 || toks3[0].Kind != TokRawString || toks3[0].Value != `foo"` || toks3[1].Value != "end" {
			t.Errorf("4-quote Swift extended string = %+v", toks3)
		}

		// Verify escape & interpolation in ##"..."##
		toks4 := TokenizeCFamily(`##"a\##"b\###c\##("x")d"## done`, &cfg)
		if len(toks4) != 2 || toks4[0].Kind != TokRawString || toks4[1].Value != "done" {
			t.Errorf("Swift extended escapes/interp = %+v", toks4)
		}
	})

	// 4. Near-matching C# raw strings (non-interpolated and interpolated).
	t.Run("csharp_near_matching_raw_strings", func(t *testing.T) {
		cfg := DefaultLexerConfig()
		cfg.CSharpRawStrings = true
		cfg.CSharpInterpolatedStrings = true
		const q = 500
		nearClose := strings.Repeat(`"`, q-1) + "x"
		nonInterp := strings.Repeat(`"`, q) + "a" + strings.Repeat(nearClose, 200) + strings.Repeat(`"`, q) + " ok1"
		interp := "$$" + strings.Repeat(`"`, q) + "a" + strings.Repeat(nearClose+"{a}", 200) + "{{1}}" + strings.Repeat(`"`, q) + " ok2"

		start := time.Now()
		toks1 := TokenizeCFamily(nonInterp, &cfg)
		toks2 := TokenizeCFamily(interp, &cfg)
		if elapsed := time.Since(start); elapsed > budget {
			t.Fatalf("csharp near-matching raw strings took %v (> %v)", elapsed, budget)
		}
		if len(toks1) != 2 || toks1[0].Kind != TokRawString || toks1[1].Value != "ok1" {
			t.Errorf("non-interp C# raw tokens len=%d last=%+v", len(toks1), toks1[len(toks1)-1])
		}
		if len(toks2) != 2 || toks2[0].Kind != TokRawString || toks2[1].Value != "ok2" {
			t.Errorf("interp C# raw tokens len=%d last=%+v", len(toks2), toks2[len(toks2)-1])
		}
	})

	// 5. 100,000 '#' on a single long line in C/C++ and C# modes (no LastIndexByte O(N^2)).
	t.Run("preprocessor_100k_hashes_single_line", func(t *testing.T) {
		cppCfg := DefaultLexerConfig()
		cppCfg.CPPRawStrings = true
		cppCfg.CPreprocessorDiagnostics = true

		csCfg := DefaultLexerConfig()
		csCfg.CPreprocessorDiagnostics = true

		src := "a" + strings.Repeat("#", 100000)
		start := time.Now()
		toksCPP := TokenizeCFamily(src, &cppCfg)
		toksCS := TokenizeCFamily(src, &csCfg)
		if elapsed := time.Since(start); elapsed > budget {
			t.Fatalf("100k '#' on single line took %v (> %v)", elapsed, budget)
		}
		if len(toksCPP) != 100001 || len(toksCS) != 100001 {
			t.Errorf("unexpected token counts: cpp=%d cs=%d", len(toksCPP), len(toksCS))
		}

		// Verify incremental onlyIndent correctness across comments/strings/newlines.
		diagSrc := strings.Join([]string{
			"   #error stripped_indent",
			"/* c */ #error kept_after_block_comment",
			"// line comment",
			"\t#warning stripped_after_line_comment",
			"\"a\\n\" #error kept_after_string",
			"int ok = 1;",
		}, "\n")
		toks := TokenizeCFamily(diagSrc, &cppCfg)
		var vals []string
		for _, tk := range toks {
			vals = append(vals, tk.Value)
		}
		joined := strings.Join(vals, " ")
		if strings.Contains(joined, "stripped_indent") || strings.Contains(joined, "stripped_after_line_comment") {
			t.Errorf("line-leading #error/#warning should be stripped, got: %s", joined)
		}
		if !strings.Contains(joined, "kept_after_block_comment") || !strings.Contains(joined, "kept_after_string") {
			t.Errorf("non-line-leading #error should be preserved, got: %s", joined)
		}
	})

	// 6. 50,000 deeply nested string interpolations across Swift, C#, Kotlin, Dart, Scala, PHP.
	const depth = 50000
	nestingCases := []struct {
		name string
		cfg  func() LexerConfig
		open string
		shut string
	}{
		{
			name: "swift_double_quote",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.SwiftInterpolatedStrings = true
				return c
			},
			open: `"\(`,
			shut: `)"`,
		},
		{
			name: "swift_extended",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.SwiftExtendedStrings = true
				c.SwiftInterpolatedStrings = true
				return c
			},
			open: `#"a\#(`,
			shut: `)"#`,
		},
		{
			name: "csharp_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.CSharpInterpolatedStrings = true
				return c
			},
			open: `$"{`,
			shut: `}"`,
		},
		{
			name: "csharp_verbatim_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.CSharpVerbatimStrings = true
				c.CSharpInterpolatedStrings = true
				return c
			},
			open: `$@"{`,
			shut: `}"`,
		},
		{
			name: "csharp_raw_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.CSharpRawStrings = true
				c.CSharpInterpolatedStrings = true
				return c
			},
			open: `$$"""{{`,
			shut: `}}"""`,
		},
		{
			name: "kotlin_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.KotlinInterpolatedStrings = true
				return c
			},
			open: `"${`,
			shut: `}"`,
		},
		{
			name: "dart_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.DartStrings = true
				return c
			},
			open: `"${`,
			shut: `}"`,
		},
		{
			name: "scala_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.ScalaStrings = true
				return c
			},
			open: `s"${`,
			shut: `}"`,
		},
		{
			name: "php_interpolated",
			cfg: func() LexerConfig {
				c := DefaultLexerConfig()
				c.PHPInterpolatedStrings = true
				return c
			},
			open: `"${`,
			shut: `}"`,
		},
	}

	for _, tc := range nestingCases {
		t.Run("nested_50k_"+tc.name, func(t *testing.T) {
			cfg := tc.cfg()
			src := strings.Repeat(tc.open, depth) + "x" + strings.Repeat(tc.shut, depth) + " after"
			start := time.Now()
			toks := TokenizeCFamily(src, &cfg)
			if elapsed := time.Since(start); elapsed > budget {
				t.Fatalf("%s 50k nested interpolation took %v (> %v)", tc.name, elapsed, budget)
			}
			if len(toks) != 2 || toks[1].Value != "after" {
				t.Errorf("%s expected [string, after], got len=%d last=%+v", tc.name, len(toks), toks[len(toks)-1])
			}
		})
	}
}
