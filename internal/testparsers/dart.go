package testparsers

import (
	"path/filepath"
	"strings"
)

var dartDeclPrevIdents = map[string]bool{
	"void":      true,
	"Future":    true,
	"Stream":    true,
	"class":     true,
	"mixin":     true,
	"enum":      true,
	"typedef":   true,
	"extension": true,
	"var":       true,
	"final":     true,
	"const":     true,
	"dynamic":   true,
	"Function":  true,
	"bool":      true,
	"int":       true,
	"double":    true,
	"num":       true,
	"String":    true,
	"get":       true,
	"set":       true,
}

type dartBraceEntry struct {
	title   string
	isGroup bool
}

type dartRawLiteral struct {
	suites []string
	title  string
}

func dartLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.NestedBlockComments = true
	cfg.SingleQuoteStrings = true
	cfg.DartStrings = true
	return &cfg
}

// IsDartTestFile reports whether path is a Dart/Flutter test file (*_test.dart).
func IsDartTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), "_test.dart")
}

func dartReadFirstArg(tokens []Token, openParenIdx int) ([]Token, string, int) {
	var argTokens []Token
	depth := 0
	scan := openParenIdx + 1
	total := len(tokens)
	term := ""
	for scan < total {
		tk := tokens[scan]
		if tk.Kind == TokPunct && (tk.Value == "(" || tk.Value == "[" || tk.Value == "{") {
			depth++
			argTokens = append(argTokens, tk)
		} else if tk.Kind == TokPunct && (tk.Value == ")" || tk.Value == "]" || tk.Value == "}") {
			if depth == 0 && tk.Value == ")" {
				term = ")"
				break
			}
			if depth > 0 {
				depth--
			}
			argTokens = append(argTokens, tk)
		} else if tk.Kind == TokPunct && tk.Value == "," && depth == 0 {
			term = ","
			break
		} else {
			argTokens = append(argTokens, tk)
		}
		scan++
	}
	return argTokens, term, scan
}

func dartStaticStringLiteral(argTokens []Token) (string, bool) {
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

func dartIsMemberOrDecl(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && (prev.Value == "." || prev.Value == ">") {
		return true
	}
	if prev.Kind == TokIdent && dartDeclPrevIdents[prev.Value] {
		return true
	}
	return false
}

func dartFindGroupBodyBraces(tokens []Token) map[int]string {
	braces := make(map[int]string)
	total := len(tokens)
	idx := 0

	for idx < total {
		tk := tokens[idx]
		if tk.Kind != TokIdent ||
			tk.Value != "group" ||
			dartIsMemberOrDecl(tokens, idx) ||
			idx+1 >= total ||
			tokens[idx+1].Kind != TokPunct ||
			tokens[idx+1].Value != "(" {
			idx++
			continue
		}

		callIdx := idx + 1
		argTokens, term, commaIdx := dartReadFirstArg(tokens, callIdx)
		var suiteTitle string
		hasSuite := false
		if term == "," {
			suiteTitle, hasSuite = dartStaticStringLiteral(argTokens)
		}
		if hasSuite {
			limit := total
			if closeCall, ok := SkipBalanced(tokens, callIdx, "(", ")"); ok {
				limit = closeCall - 1
			}
			scan := commaIdx + 1
			parenDepth := 0
			bracketDepth := 0
			for scan < limit {
				stk := tokens[scan]
				if stk.Kind == TokPunct {
					switch stk.Value {
					case "(":
						parenDepth++
					case ")":
						if parenDepth > 0 {
							parenDepth--
						}
					case "[":
						bracketDepth++
					case "]":
						if bracketDepth > 0 {
							bracketDepth--
						}
					case "{":
						if parenDepth == 0 && bracketDepth == 0 {
							isCallback := false
							if scan > 0 {
								prev := tokens[scan-1]
								isCallback = (prev.Kind == TokPunct && (prev.Value == ")" || prev.Value == "*")) ||
									(prev.Kind == TokIdent && (prev.Value == "async" || prev.Value == "sync"))
							}
							if isCallback {
								braces[scan] = suiteTitle
								scan = limit
								continue
							}
							afterMap, ok := SkipBalanced(tokens, scan, "{", "}")
							if !ok {
								scan = limit
								continue
							}
							scan = afterMap
							continue
						}
					}
				}
				scan++
			}
		}
		idx = callIdx + 1
	}

	return braces
}

// DiscoverDartTests extracts literal and dynamic test(...)/testWidgets(...) calls with group(...) scoping.
func DiscoverDartTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverDartTestsSource(source), nil
}

// DiscoverDartTestsSource extracts Dart/Flutter test(...) and testWidgets(...) calls from Dart source text.
func DiscoverDartTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := TokenizeCFamily(source, dartLexerConfig())
	total := len(tokens)

	// Pass 1: enclosing `group(...)` scope stack for every token position.
	groupBraces := dartFindGroupBodyBraces(tokens)
	var braceStack []dartBraceEntry
	scopeAtToken := make([][]string, total)
	for i, tk := range tokens {
		var curScope []string
		for _, entry := range braceStack {
			if entry.isGroup {
				curScope = append(curScope, entry.title)
			}
		}
		scopeAtToken[i] = curScope
		if tk.Kind == TokPunct && tk.Value == "{" {
			if title, ok := groupBraces[i]; ok {
				braceStack = append(braceStack, dartBraceEntry{title: title, isGroup: true})
			} else {
				braceStack = append(braceStack, dartBraceEntry{})
			}
		} else if tk.Kind == TokPunct && tk.Value == "}" {
			if len(braceStack) > 0 {
				braceStack = braceStack[:len(braceStack)-1]
			}
		}
	}

	// Pass 2: collect `test(...)` and `testWidgets(...)` calls.
	var rawLiterals []dartRawLiteral
	dynamicCount := 0

	idx := 0
	for idx < total {
		tk := tokens[idx]
		if tk.Kind != TokIdent ||
			(tk.Value != "test" && tk.Value != "testWidgets") ||
			dartIsMemberOrDecl(tokens, idx) ||
			idx+1 >= total ||
			tokens[idx+1].Kind != TokPunct ||
			tokens[idx+1].Value != "(" {
			idx++
			continue
		}

		callIdx := idx + 1
		argTokens, term, _ := dartReadFirstArg(tokens, callIdx)
		if term == "," && len(argTokens) > 0 {
			if literalName, ok := dartStaticStringLiteral(argTokens); ok {
				rawLiterals = append(rawLiterals, dartRawLiteral{
					suites: scopeAtToken[idx],
					title:  literalName,
				})
			} else {
				dynamicCount++
			}
		}

		idx = callIdx + 1
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, item := range rawLiterals {
		titleCounts[item.title]++
	}
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 && len(item.suites) > 0 {
			parts := make([]string, 0, len(item.suites)+1)
			parts = append(parts, item.suites...)
			parts = append(parts, item.title)
			literals = append(literals, strings.Join(parts, " > "))
		} else {
			literals = append(literals, item.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}
