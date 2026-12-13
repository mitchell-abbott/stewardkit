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

type dartRawLiteral struct {
	scope *ScopeNode
	title string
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

func dartReadFirstArg(tokens []Token, openParenIdx int, dt *DelimTable) ([]Token, string, int) {
	var argTokens []Token
	scan := openParenIdx + 1
	total := len(tokens)
	term := ""
	for scan < total {
		tk := tokens[scan]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				argTokens = append(argTokens, tk)
				closeIdx := dt.Match(scan)
				if closeIdx < 0 {
					return argTokens, "", total
				}
				scan = closeIdx + 1
				continue
			case ")":
				return argTokens, ")", scan
			case ",":
				return argTokens, ",", scan
			}
		}
		argTokens = append(argTokens, tk)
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

func dartFindGroupBodyBraces(tokens []Token, dt *DelimTable) map[int]string {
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
		argTokens, term, commaIdx := dartReadFirstArg(tokens, callIdx, dt)
		var suiteTitle string
		hasSuite := false
		if term == "," {
			suiteTitle, hasSuite = dartStaticStringLiteral(argTokens)
		}
		if hasSuite {
			limit := total
			if closeCall, ok := dt.SkipBalanced(tokens, callIdx, "("); ok {
				limit = closeCall - 1
			}
			scan := commaIdx + 1
			for scan < limit {
				stk := tokens[scan]
				if stk.Kind == TokPunct {
					switch stk.Value {
					case "(", "[":
						after, ok := dt.SkipBalanced(tokens, scan, stk.Value)
						if !ok {
							scan = limit
							continue
						}
						scan = after
						continue
					case "{":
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
						afterMap, ok := dt.SkipBalanced(tokens, scan, "{")
						if !ok {
							scan = limit
							continue
						}
						scan = afterMap
						continue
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
	dt := PrecomputeDelims(tokens)

	groupBraces := dartFindGroupBodyBraces(tokens, dt)

	var braceStack []*ScopeNode
	var curScope *ScopeNode
	bracePos := 0
	advanceScope := func(target int) {
		for bracePos < target {
			tk := tokens[bracePos]
			if tk.Kind == TokPunct {
				if tk.Value == "{" {
					braceStack = append(braceStack, curScope)
					if title, ok := groupBraces[bracePos]; ok {
						curScope = PushScope(curScope, title)
					}
				} else if tk.Value == "}" {
					if len(braceStack) > 0 {
						curScope = braceStack[len(braceStack)-1]
						braceStack = braceStack[:len(braceStack)-1]
					}
				}
			}
			bracePos++
		}
	}

	// Collect `test(...)` and `testWidgets(...)` calls in a single O(N) pass.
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
		argTokens, term, _ := dartReadFirstArg(tokens, callIdx, dt)
		if term == "," && len(argTokens) > 0 {
			if literalName, ok := dartStaticStringLiteral(argTokens); ok {
				if len(groupBraces) > 0 {
					advanceScope(idx)
				}
				rawLiterals = append(rawLiterals, dartRawLiteral{
					scope: curScope,
					title: literalName,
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
	budget := NewTestOutputBudget()
	var scopePrefix map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 && item.scope != nil {
			if !budget.ReserveQualified(item.scope.JoinedLen(3), 3, len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			if scopePrefix == nil {
				scopePrefix = make(map[*ScopeNode]string)
			}
			prefix := item.scope.JoinCached(" > ", scopePrefix)
			literals = append(literals, prefix+" > "+item.title)
		} else {
			if !budget.Reserve(len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, item.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}
