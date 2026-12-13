package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

var (
	cppTestFileRE = regexp.MustCompile(`(?:^test_.*|_test|Tests?)\.(?:c|cc|cpp|cxx)$`)

	cppGTestMacros = map[string]bool{
		"TEST":         true,
		"TEST_F":       true,
		"TEST_P":       true,
		"TYPED_TEST":   true,
		"TYPED_TEST_P": true,
	}
	cppCatchFirstArgMacros = map[string]bool{
		"TEST_CASE":          true,
		"SCENARIO":           true,
		"TEMPLATE_TEST_CASE": true,
	}
	cppCatchSecondArgMacros = map[string]bool{
		"TEST_CASE_METHOD": true,
	}
)

func cppLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.SingleQuoteStrings = true
	cfg.CPPRawStrings = true
	cfg.CPreprocessorDiagnostics = true
	return &cfg
}

// IsCppTestFile reports whether path matches C/C++ test file naming conventions.
func IsCppTestFile(path, relPosix string) bool {
	_ = relPosix
	return cppTestFileRE.MatchString(filepath.Base(path))
}

func cppReadCallArgs(tokens []Token, openParenIdx int) ([][]Token, int) {
	total := len(tokens)
	var args [][]Token
	var cur []Token
	depth := 0
	pos := openParenIdx + 1

	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				depth++
				cur = append(cur, tk)
			case "<":
				if depth == 0 {
					if afterAng, ok := SkipAngleBrackets(tokens, pos); ok {
						cur = append(cur, tokens[pos:afterAng]...)
						pos = afterAng
						continue
					}
				}
				cur = append(cur, tk)
			case ")", "]", "}":
				if depth == 0 && tk.Value == ")" {
					if len(cur) > 0 || len(args) > 0 {
						args = append(args, cur)
					}
					return args, pos + 1
				}
				if depth > 0 {
					depth--
				}
				cur = append(cur, tk)
			case ",":
				if depth == 0 {
					args = append(args, cur)
					cur = nil
				} else {
					cur = append(cur, tk)
				}
			default:
				cur = append(cur, tk)
			}
		} else {
			cur = append(cur, tk)
		}
		pos++
	}

	if len(cur) > 0 {
		args = append(args, cur)
	}
	return args, total
}

func cppExtractStringArg(argTokens []Token) (string, bool) {
	if len(argTokens) == 0 {
		return "", false
	}
	var out strings.Builder
	for _, tk := range argTokens {
		if tk.Kind != TokString && tk.Kind != TokRawString {
			return "", false
		}
		out.WriteString(tk.Value)
	}
	return out.String(), true
}

// DiscoverCppTests extracts GoogleTest and Catch2/doctest test registrations from a C/C++ test file.
func DiscoverCppTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverCppTestsSource(source), nil
}

// DiscoverCppTestsSource extracts GoogleTest and Catch2/doctest test registrations from C/C++ source text.
func DiscoverCppTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	sourceLines := strings.Split(source, "\n")
	tokens := TokenizeCFamily(source, cppLexerConfig())
	total := len(tokens)

	literalTests := []string{}
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		// Skip preprocessor `#define ...` lines (including trailing `\` continuations).
		if tk.Kind == TokPunct &&
			tk.Value == "#" &&
			(i == 0 || tokens[i-1].Line < tk.Line) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent &&
			tokens[i+1].Value == "define" {
			endLine := tk.Line
			for endLine <= len(sourceLines) &&
				strings.HasSuffix(strings.TrimRightFunc(sourceLines[endLine-1], unicode.IsSpace), `\`) {
				endLine++
			}
			for i < total && tokens[i].Line <= endLine {
				i++
			}
			continue
		}

		if tk.Kind == TokIdent &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "(" &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == "." || tokens[i-1].Value == ">" || tokens[i-1].Value == ":"))) {
			macro := tk.Value
			if cppGTestMacros[macro] {
				args, nextIdx := cppReadCallArgs(tokens, i+1)
				if len(args) >= 2 &&
					len(args[0]) == 1 &&
					args[0][0].Kind == TokIdent &&
					len(args[1]) == 1 &&
					args[1][0].Kind == TokIdent {
					literalTests = append(literalTests, args[0][0].Value+"."+args[1][0].Value)
				}
				i = nextIdx
				continue
			}

			if cppCatchFirstArgMacros[macro] || cppCatchSecondArgMacros[macro] {
				args, nextIdx := cppReadCallArgs(tokens, i+1)
				argIndex := 0
				if cppCatchSecondArgMacros[macro] {
					argIndex = 1
				}
				if len(args) > argIndex && len(args[argIndex]) > 0 {
					if literalName, ok := cppExtractStringArg(args[argIndex]); ok {
						literalTests = append(literalTests, literalName)
					} else {
						dynamicCount++
					}
				}
				i = nextIdx
				continue
			}

			if macro == "static_assert" {
				if after, ok := SkipBalanced(tokens, i+1, "(", ")"); ok {
					i = after
				} else {
					i += 2
				}
				continue
			}
		}

		i++
	}

	return DiscoveredFileTests{
		LiteralTests: literalTests,
		DynamicCount: dynamicCount,
	}
}
