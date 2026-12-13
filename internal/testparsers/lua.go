package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	luaTestFileRE    = regexp.MustCompile(`(?:^test_.*|_spec|_test)\.lua$`)
	luaTopTestNameRE = regexp.MustCompile(`^test(?:_|[A-Z])`)
)

type luaBlockEntry struct {
	title   string
	isSuite bool
}

type luaRawLiteral struct {
	suites []string
	title  string
}

// IsLuaTestFile reports whether path matches Lua test file conventions (*_spec.lua, *_test.lua, test_*.lua).
func IsLuaTestFile(path, relPosix string) bool {
	_ = relPosix
	return luaTestFileRE.MatchString(filepath.Base(path))
}

func luaTryLongBracket(source string, start int) (int, string, int, bool) {
	n := len(source)
	if start >= n || source[start] != '[' {
		return 0, "", 0, false
	}
	p := start + 1
	for p < n && source[p] == '=' {
		p++
	}
	if p >= n || source[p] != '[' {
		return 0, "", 0, false
	}
	eqCount := p - (start + 1)
	closing := "]" + strings.Repeat("=", eqCount) + "]"
	bodyStart := p + 1
	rel := strings.Index(source[bodyStart:], closing)
	if rel == -1 {
		body := source[bodyStart:]
		return n, body, strings.Count(body, "\n"), true
	}
	end := bodyStart + rel
	body := source[bodyStart:end]
	return end + len(closing), body, strings.Count(body, "\n"), true
}

func luaScanQuoted(source string, start int, quote byte) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	for j < n {
		c := source[j]
		if c == '\\' {
			if j+1 < n && source[j+1] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+1)
			continue
		}
		if c == quote {
			return j + 1, DecodeCString(source[start+1 : j]), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, DecodeCString(source[start+1 : n]), newlines
}

func luaTokenize(source string) []Token {
	var tokens []Token
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		if isSp, spSz := runeAtSpace(source, i); isSp {
			if ch == '\n' {
				line++
			}
			i += spSz
			continue
		}

		// Comments `--[=[ ... ]=]` or `-- ...`
		if ch == '-' && i+1 < n && source[i+1] == '-' {
			if endPos, _, added, ok := luaTryLongBracket(source, i+2); ok {
				line += added
				i = endPos
				continue
			}
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				break
			}
			line++
			i = i + 2 + relNL + 1
			continue
		}

		// Long bracket string `[=[ ... ]=]`
		if ch == '[' {
			if endPos, body, added, ok := luaTryLongBracket(source, i); ok {
				if strings.HasPrefix(body, "\r\n") {
					body = body[2:]
				} else if strings.HasPrefix(body, "\n") {
					body = body[1:]
				}
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Quoted strings `'...'` and `"..."`
		if ch == '"' || ch == '\'' {
			endPos, val, added := luaScanQuoted(source, i, ch)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Identifiers
		alpha, alphaSz := runeAtAlpha(source, i)
		if alpha || ch == '_' {
			j := i + alphaSz
			if !alpha {
				j = i + 1
			}
			for j < n {
				if source[j] == '_' {
					j++
					continue
				}
				alnum, step := runeAtAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokIdent, Value: source[i:j], Line: line})
			i = j
			continue
		}

		// Numbers
		if isDigit, digitSz := runeAtDigit(source, i); isDigit {
			j := i + digitSz
			for j < n {
				if source[j] == '.' {
					j++
					continue
				}
				alnum, step := runeAtAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokNumber, Value: source[i:j], Line: line})
			i = j
			continue
		}

		nextI := nextRuneEnd(source, i)
		tokens = append(tokens, Token{Kind: TokPunct, Value: source[i:nextI], Line: line})
		i = nextI
	}

	return tokens
}

func luaReadFirstArg(tokens []Token, openParenIdx int) ([]Token, string) {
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
	return argTokens, term
}

func luaIsMemberAccess(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind != TokPunct || (prev.Value != "." && prev.Value != ":") {
		return false
	}
	// Reject Lua `..` concat, `...` vararg, and `::label::` delimiters.
	if idx >= 2 && tokens[idx-2].Kind == TokPunct && tokens[idx-2].Value == prev.Value {
		return false
	}
	return true
}

func luaIsStmtStart(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Line < tokens[idx].Line {
		return true
	}
	if prev.Kind == TokPunct && (prev.Value == ";" || prev.Value == ")") {
		return true
	}
	if prev.Kind == TokIdent &&
		(prev.Value == "do" || prev.Value == "then" || prev.Value == "else" || prev.Value == "end" || prev.Value == "repeat") {
		return true
	}
	return false
}

// DiscoverLuaTests extracts busted (describe/context/it/pending) and LuaUnit test functions.
func DiscoverLuaTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverLuaTestsSource(source), nil
}

// DiscoverLuaTestsSource extracts busted and LuaUnit tests from Lua source text.
func DiscoverLuaTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := luaTokenize(source)
	total := len(tokens)

	// Track `end`-terminated Lua blocks: `function`, `if`, `do` (covers `for..do`, `while..do`, bare `do`).
	var blockStack []luaBlockEntry
	braceDepth := 0
	describeFnIndices := make(map[int]string)
	var rawLiterals []luaRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct {
			if tk.Value == "{" {
				braceDepth++
			} else if tk.Value == "}" {
				if braceDepth > 0 {
					braceDepth--
				}
			}
			i++
			continue
		}

		// `end` pops innermost `end`-terminated block.
		if tk.Kind == TokIdent && tk.Value == "end" && !luaIsMemberAccess(tokens, i) {
			if len(blockStack) > 0 {
				blockStack = blockStack[:len(blockStack)-1]
			}
			i++
			continue
		}

		// `if` and `do` open an `end`-terminated block.
		if tk.Kind == TokIdent && (tk.Value == "if" || tk.Value == "do") && !luaIsMemberAccess(tokens, i) {
			blockStack = append(blockStack, luaBlockEntry{})
			i++
			continue
		}

		// `function` opens an `end`-terminated block + checks LuaUnit non-local declarations.
		if tk.Kind == TokIdent && tk.Value == "function" && !luaIsMemberAccess(tokens, i) {
			if suiteName, ok := describeFnIndices[i]; ok {
				delete(describeFnIndices, i)
				blockStack = append(blockStack, luaBlockEntry{title: suiteName, isSuite: true})
			} else {
				blockStack = append(blockStack, luaBlockEntry{})
			}
			isLocal := i > 0 && tokens[i-1].Kind == TokIdent && tokens[i-1].Value == "local"
			if !isLocal && len(blockStack) == 1 {
				// Named function: `function [M.]Suite[:|.]testMethod(` or `function test_something(`
				if i+1 < total && tokens[i+1].Kind == TokIdent {
					parts := []string{tokens[i+1].Value}
					pos := i + 2
					for pos+1 < total &&
						tokens[pos].Kind == TokPunct &&
						tokens[pos].Value == "." &&
						tokens[pos+1].Kind == TokIdent {
						parts = append(parts, tokens[pos+1].Value)
						pos += 2
					}
					if pos+1 < total &&
						tokens[pos].Kind == TokPunct &&
						tokens[pos].Value == ":" &&
						tokens[pos+1].Kind == TokIdent {
						parts = append(parts, tokens[pos+1].Value)
						pos += 2
					}
					if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
						if len(parts) >= 2 {
							if strings.HasPrefix(strings.ToLower(parts[len(parts)-1]), "test") {
								rawLiterals = append(rawLiterals, luaRawLiteral{title: strings.Join(parts, ".")})
							}
						} else if luaTopTestNameRE.MatchString(parts[0]) {
							rawLiterals = append(rawLiterals, luaRawLiteral{title: parts[0]})
						}
					}
				} else if braceDepth == 0 &&
					i+1 < total &&
					tokens[i+1].Kind == TokPunct &&
					tokens[i+1].Value == "(" &&
					i >= 2 &&
					tokens[i-1].Kind == TokPunct &&
					tokens[i-1].Value == "=" &&
					tokens[i-2].Kind == TokIdent {
					// Assigned anonymous function: `[M.]Suite.testAdd = function() end` or `test_foo = function() end`
					parts := []string{tokens[i-2].Value}
					pos := i - 3
					for pos >= 1 &&
						tokens[pos].Kind == TokPunct &&
						tokens[pos].Value == "." &&
						tokens[pos-1].Kind == TokIdent {
						parts = append(parts, tokens[pos-1].Value)
						pos -= 2
					}
					for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
						parts[l], parts[r] = parts[r], parts[l]
					}
					lhsStart := pos + 1
					lhsIsLocal := lhsStart > 0 && tokens[lhsStart-1].Kind == TokIdent && tokens[lhsStart-1].Value == "local"
					if !lhsIsLocal && luaIsStmtStart(tokens, lhsStart) {
						if len(parts) >= 2 {
							if strings.HasPrefix(strings.ToLower(parts[len(parts)-1]), "test") {
								rawLiterals = append(rawLiterals, luaRawLiteral{title: strings.Join(parts, ".")})
							}
						} else if luaTopTestNameRE.MatchString(parts[0]) {
							rawLiterals = append(rawLiterals, luaRawLiteral{title: parts[0]})
						}
					}
				}
			}
			i++
			continue
		}

		// busted `describe("suite", function() ... end)` / `context("suite", function() ... end)`
		if tk.Kind == TokIdent &&
			(tk.Value == "describe" || tk.Value == "context") &&
			!luaIsMemberAccess(tokens, i) &&
			luaIsStmtStart(tokens, i) &&
			(i == 0 || !(tokens[i-1].Kind == TokIdent && tokens[i-1].Value == "function")) &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "(" {
			argTokens, term := luaReadFirstArg(tokens, i+1)
			if term == "," && len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
				suiteTitle := argTokens[0].Value
				limit := total
				if afterCall, ok := SkipBalanced(tokens, i+1, "(", ")"); ok {
					limit = afterCall - 1
				}
				scan := i + 2
				depth := 0
				sawComma := false
				for scan < limit {
					stk := tokens[scan]
					if stk.Kind == TokPunct && (stk.Value == "(" || stk.Value == "[" || stk.Value == "{") {
						depth++
					} else if stk.Kind == TokPunct && (stk.Value == ")" || stk.Value == "]" || stk.Value == "}") {
						if depth > 0 {
							depth--
						}
					} else if stk.Kind == TokPunct && stk.Value == "," && depth == 0 {
						sawComma = true
					} else if sawComma && depth == 0 && stk.Kind == TokIdent && stk.Value == "function" {
						describeFnIndices[scan] = suiteTitle
						break
					}
					scan++
				}
			}
			i += 2
			continue
		}

		// busted `it("name", function() ... end)` / `pending("name", ...)`
		if tk.Kind == TokIdent &&
			(tk.Value == "it" || tk.Value == "pending") &&
			!luaIsMemberAccess(tokens, i) &&
			luaIsStmtStart(tokens, i) &&
			(i == 0 || !(tokens[i-1].Kind == TokIdent && tokens[i-1].Value == "function")) &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "(" {
			argTokens, term := luaReadFirstArg(tokens, i+1)
			validTerm := term == "," || (tk.Value == "pending" && term == ")")
			if validTerm && len(argTokens) > 0 {
				var scope []string
				for _, entry := range blockStack {
					if entry.isSuite {
						scope = append(scope, entry.title)
					}
				}
				if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
					rawLiterals = append(rawLiterals, luaRawLiteral{
						suites: scope,
						title:  argTokens[0].Value,
					})
				} else {
					dynamicCount++
				}
			}
			i += 2
			continue
		}

		i++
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
