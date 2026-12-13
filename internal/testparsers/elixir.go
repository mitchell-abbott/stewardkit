package testparsers

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	exTokCharlist = "CHARLIST"
	exTokAtom     = "ATOM"
	exTokKWKey    = "KW_KEY"
)

var (
	exSigilCloseDelims = map[byte]byte{
		'(':  ')',
		'[':  ']',
		'{':  '}',
		'<':  '>',
		'/':  '/',
		'|':  '|',
		'"':  '"',
		'\'': '\'',
	}
	exPairedSigilDelims = map[byte]bool{
		'(': true,
		'[': true,
		'{': true,
		'<': true,
	}
	exDeclPrevIdents = map[string]bool{
		"def":       true,
		"defp":      true,
		"defmacro":  true,
		"defmacrop": true,
		"alias":     true,
		"import":    true,
		"use":       true,
		"require":   true,
	}
)

type exBlockEntry struct {
	title      string
	isDescribe bool
}

type exRawLiteral struct {
	suites []string
	title  string
}

// IsElixirTestFile reports whether path is an Elixir ExUnit test file (*_test.exs).
func IsElixirTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), "_test.exs")
}

func exScanInterpExpr(source string, start int) (int, int) {
	n := len(source)
	j := start
	depth := 1
	newlines := 0

	for j < n && depth > 0 {
		c := source[j]
		if c == '\n' {
			newlines++
			j++
			continue
		}
		if c == '#' {
			relNL := strings.IndexByte(source[j+1:], '\n')
			if relNL == -1 {
				return n, newlines
			}
			newlines++
			j = j + 1 + relNL + 1
			continue
		}
		if c == '~' {
			if endPos, _, _, added, ok := exScanSigil(source, j); ok {
				j = endPos
				newlines += added
				continue
			}
		}
		if c == '"' || c == '\'' {
			endPos, _, _, added := exScanQuoted(source, j, c)
			j = endPos
			newlines += added
			continue
		}
		if c == '?' && j+1 < n {
			isSp, _ := runeAtSpace(source, j+1)
			if !isSp && !prevIsIdentChar(source, j) {
				if source[j+1] == '\\' && j+2 < n {
					j = nextRuneEnd(source, j+2)
				} else {
					j = nextRuneEnd(source, j+1)
				}
				continue
			}
		}
		if c == '{' {
			depth++
			j++
			continue
		}
		if c == '}' {
			depth--
			j++
			continue
		}
		j = nextRuneEnd(source, j)
	}

	return j, newlines
}

func exIsHeredocClose(source string, pos int) bool {
	lineStart := strings.LastIndexByte(source[:pos], '\n') + 1
	for k := lineStart; k < pos; k++ {
		if source[k] != ' ' && source[k] != '\t' {
			return false
		}
	}
	return true
}

func exScanQuoted(source string, start int, quote byte) (int, string, string, int) {
	n := len(source)
	triple := `"""`
	if quote == '\'' {
		triple = `'''`
	}
	isTriple := strings.HasPrefix(source[start:], triple)
	bodyStart := start + 1
	if isTriple {
		bodyStart = start + 3
	}
	j := bodyStart
	newlines := 0
	isDynamic := false

	for j < n {
		c := source[j]
		if c == '\\' {
			if j+1 < n && source[j+1] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+1)
			continue
		}
		if isTriple && strings.HasPrefix(source[j:], triple) && exIsHeredocClose(source, j) {
			rawBody := source[bodyStart:j]
			if isDynamic {
				return j + 3, TokTemplateDynamic, rawBody, newlines
			}
			return j + 3, TokRawString, rawBody, newlines
		}
		if !isTriple && c == quote {
			rawBody := source[bodyStart:j]
			if isDynamic {
				return j + 1, TokTemplateDynamic, rawBody, newlines
			}
			tokKind := TokString
			if quote != '"' {
				tokKind = exTokCharlist
			}
			return j + 1, tokKind, DecodeCString(rawBody), newlines
		}
		if c == '#' && j+1 < n && source[j+1] == '{' {
			isDynamic = true
			var added int
			j, added = exScanInterpExpr(source, j+2)
			newlines += added
			continue
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	rawBody := source[bodyStart:n]
	if isDynamic {
		return n, TokTemplateDynamic, rawBody, newlines
	}
	if isTriple {
		return n, TokRawString, rawBody, newlines
	}
	tokKind := TokString
	if quote != '"' {
		tokKind = exTokCharlist
	}
	return n, tokKind, DecodeCString(rawBody), newlines
}

func exScanSigil(source string, start int) (int, string, string, int, bool) {
	n := len(source)
	if start+2 >= n || source[start] != '~' {
		return 0, "", "", 0, false
	}
	p := start + 1
	firstR, firstSz := utf8.DecodeRuneInString(source[p:])
	if !unicode.IsLetter(firstR) {
		return 0, "", "", 0, false
	}
	isUpper := unicode.IsUpper(firstR)
	if isUpper {
		for p < n {
			r, sz := utf8.DecodeRuneInString(source[p:])
			if !unicode.IsUpper(r) && !unicode.IsDigit(r) {
				break
			}
			p += sz
		}
	} else {
		p += firstSz
	}

	if p >= n {
		return 0, "", "", 0, false
	}
	openDelim := source[p]
	closeDelim, ok := exSigilCloseDelims[openDelim]
	if !ok {
		return 0, "", "", 0, false
	}

	newlines := 0
	isDynamic := false

	// Heredoc sigils: `~s"""..."""` / `~S"""..."""` / `~s'''...'''` / `~S'''...'''`
	if openDelim == '"' || openDelim == '\'' {
		triple := `"""`
		if openDelim == '\'' {
			triple = `'''`
		}
		if strings.HasPrefix(source[p:], triple) {
			bodyStart := p + 3
			j := bodyStart
			for j < n {
				if !isUpper && source[j] == '\\' {
					if j+1 < n && source[j+1] == '\n' {
						newlines++
					}
					j = nextRuneEnd(source, j+1)
					continue
				}
				if strings.HasPrefix(source[j:], triple) && exIsHeredocClose(source, j) {
					body := source[bodyStart:j]
					j += 3
					for j < n {
						alpha, sz := runeAtAlpha(source, j)
						if !alpha {
							break
						}
						j += sz
					}
					kind := TokRawString
					if isDynamic {
						kind = TokTemplateDynamic
					}
					return j, kind, body, newlines, true
				}
				if !isUpper && source[j] == '#' && j+1 < n && source[j+1] == '{' {
					isDynamic = true
					var added int
					j, added = exScanInterpExpr(source, j+2)
					newlines += added
					continue
				}
				if source[j] == '\n' {
					newlines++
				}
				j++
			}
			kind := TokRawString
			if isDynamic {
				kind = TokTemplateDynamic
			}
			return n, kind, source[bodyStart:], newlines, true
		}
	}

	isPaired := exPairedSigilDelims[openDelim]
	bodyStart := p + 1
	j := bodyStart
	depth := 1

	for j < n {
		c := source[j]
		if c == '\\' {
			if !isUpper {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if j+1 < n && (source[j+1] == '\\' || source[j+1] == closeDelim || (isPaired && source[j+1] == openDelim)) {
				j += 2
				continue
			}
		}
		if !isUpper && c == '#' && j+1 < n && source[j+1] == '{' {
			isDynamic = true
			var added int
			j, added = exScanInterpExpr(source, j+2)
			newlines += added
			continue
		}
		if isPaired && c == openDelim {
			depth++
			j++
			continue
		}
		if c == closeDelim {
			depth--
			if depth == 0 {
				body := source[bodyStart:j]
				j++
				for j < n {
					alpha, sz := runeAtAlpha(source, j)
					if !alpha {
						break
					}
					j += sz
				}
				kind := TokRawString
				if isDynamic {
					kind = TokTemplateDynamic
				}
				return j, kind, body, newlines, true
			}
			j++
			continue
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	kind := TokRawString
	if isDynamic {
		kind = TokTemplateDynamic
	}
	return n, kind, source[bodyStart:], newlines, true
}

func exTokenize(source string) []Token {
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

		// `#` line comment
		if ch == '#' {
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			line++
			i = i + 1 + relNL + 1
			continue
		}

		// Character codepoint literal (`?a`, `?"`, `?'`, `?#`, `?\\`)
		if ch == '?' && i+1 < n {
			isSp, _ := runeAtSpace(source, i+1)
			if !isSp && !prevIsIdentChar(source, i) {
				var end int
				if source[i+1] == '\\' && i+2 < n {
					end = nextRuneEnd(source, i+2)
				} else {
					end = nextRuneEnd(source, i+1)
				}
				tokens = append(tokens, Token{Kind: TokNumber, Value: source[i:end], Line: line})
				i = end
				continue
			}
		}

		// Sigils `~s(...)`, `~S(...)`, `~r/.../`
		if ch == '~' {
			if endPos, kind, val, added, ok := exScanSigil(source, i); ok {
				tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Strings, heredocs, and charlists
		if ch == '"' || ch == '\'' {
			endPos, kind, val, added := exScanQuoted(source, i, ch)
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Atoms `:foo`, `:"quoted"`, `:'quoted'`
		if ch == ':' && i+1 < n && source[i+1] != ':' {
			nxt := source[i+1]
			if nxt == '"' || nxt == '\'' {
				endPos, _, val, added := exScanQuoted(source, i+1, nxt)
				tokens = append(tokens, Token{Kind: exTokAtom, Value: val, Line: line})
				line += added
				i = endPos
				continue
			}
			alpha, sz := runeAtAlpha(source, i+1)
			if alpha || nxt == '_' {
				j := i + 1 + sz
				if !alpha {
					j = i + 2
				}
				for j < n {
					if source[j] == '_' || source[j] == '@' {
						j++
						continue
					}
					alnum, step := runeAtAlnum(source, j)
					if !alnum {
						break
					}
					j += step
				}
				if j < n && (source[j] == '?' || source[j] == '!') {
					j++
				}
				tokens = append(tokens, Token{Kind: exTokAtom, Value: source[i+1 : j], Line: line})
				i = j
				continue
			}
		}

		// Identifiers and keyword-list keys (`test:`, `do:`)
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
			if j < n && (source[j] == '?' || source[j] == '!') {
				j++
			}
			ident := source[i:j]
			if j < n && source[j] == ':' && !(j+1 < n && source[j+1] == ':') {
				tokens = append(tokens, Token{Kind: exTokKWKey, Value: ident, Line: line})
				i = j + 1
				continue
			}
			tokens = append(tokens, Token{Kind: TokIdent, Value: ident, Line: line})
			i = j
			continue
		}

		// Numbers
		if isDigit, digitSz := runeAtDigit(source, i); isDigit {
			j := i + digitSz
			for j < n {
				if source[j] == '.' || source[j] == '_' {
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

func exReadFirstParenArg(tokens []Token, openParenIdx int) ([]Token, string) {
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

func exIsMemberOrDecl(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && prev.Value == "." {
		return true
	}
	if prev.Kind == TokIdent && exDeclPrevIdents[prev.Value] {
		return true
	}
	return false
}

func exIsStmtStart(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Line < tokens[idx].Line {
		return true
	}
	if prev.Kind == TokPunct && prev.Value == ";" {
		return true
	}
	if prev.Kind == TokIdent && prev.Value == "do" {
		return true
	}
	if prev.Kind == exTokKWKey && prev.Value == "do" {
		return true
	}
	if prev.Kind == TokPunct &&
		prev.Value == ">" &&
		idx >= 2 &&
		tokens[idx-2].Kind == TokPunct &&
		tokens[idx-2].Value == "-" {
		return true
	}
	return false
}

// DiscoverElixirTests extracts ExUnit test registrations and describe nesting from an Elixir *_test.exs file.
func DiscoverElixirTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverElixirTestsSource(source), nil
}

// DiscoverElixirTestsSource extracts ExUnit test registrations and describe nesting from Elixir source text.
func DiscoverElixirTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := exTokenize(source)
	total := len(tokens)

	var blockStack []exBlockEntry
	pendingDescribe := ""
	hasPendingDescribe := false
	var rawLiterals []exRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == exTokKWKey && tk.Value == "do" {
			pendingDescribe = ""
			hasPendingDescribe = false
			i++
			continue
		}

		if tk.Kind == TokIdent && tk.Value == "do" && !exIsMemberOrDecl(tokens, i) {
			blockStack = append(blockStack, exBlockEntry{
				title:      pendingDescribe,
				isDescribe: hasPendingDescribe,
			})
			pendingDescribe = ""
			hasPendingDescribe = false
			i++
			continue
		}

		if tk.Kind == TokIdent && tk.Value == "fn" && !exIsMemberOrDecl(tokens, i) {
			blockStack = append(blockStack, exBlockEntry{})
			i++
			continue
		}

		if tk.Kind == TokIdent && tk.Value == "end" && !exIsMemberOrDecl(tokens, i) {
			if len(blockStack) > 0 {
				blockStack = blockStack[:len(blockStack)-1]
			}
			pendingDescribe = ""
			hasPendingDescribe = false
			i++
			continue
		}

		// `describe "suite" do ... end`
		if tk.Kind == TokIdent &&
			tk.Value == "describe" &&
			!exIsMemberOrDecl(tokens, i) &&
			exIsStmtStart(tokens, i) &&
			i+1 < total {
			nxt := tokens[i+1]
			if nxt.Kind == TokString || nxt.Kind == TokRawString {
				pendingDescribe = nxt.Value
				hasPendingDescribe = true
				i += 2
				continue
			}
			if nxt.Kind == TokPunct && nxt.Value == "(" {
				argTokens, _ := exReadFirstParenArg(tokens, i+1)
				if afterCall, ok := SkipBalanced(tokens, i+1, "(", ")"); ok &&
					afterCall < total &&
					tokens[afterCall].Kind == TokIdent &&
					tokens[afterCall].Value == "do" {
					if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
						pendingDescribe = argTokens[0].Value
						hasPendingDescribe = true
					}
					i = afterCall
					continue
				}
				i += 2
				continue
			}
		}

		// `test "name" do`, `test "name", ctx do`, `test("name", ...)`, `test "name"` (pending)
		if tk.Kind == TokIdent &&
			tk.Value == "test" &&
			!exIsMemberOrDecl(tokens, i) &&
			exIsStmtStart(tokens, i) &&
			i+1 < total {
			var currentScope []string
			for _, entry := range blockStack {
				if entry.isDescribe {
					currentScope = append(currentScope, entry.title)
				}
			}
			nxt := tokens[i+1]

			// Parenthesized `test("name", ...)`
			if nxt.Kind == TokPunct && nxt.Value == "(" {
				argTokens, _ := exReadFirstParenArg(tokens, i+1)
				afterCall, ok := SkipBalanced(tokens, i+1, "(", ")")
				if len(argTokens) > 0 {
					if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
						rawLiterals = append(rawLiterals, exRawLiteral{
							suites: currentScope,
							title:  argTokens[0].Value,
						})
					} else {
						dynamicCount++
					}
				}
				if ok {
					i = afterCall
				} else {
					i += 2
				}
				continue
			}

			// Unparenthesized literal or concatenated string
			if nxt.Kind == TokString || nxt.Kind == TokRawString {
				isConcat := i+3 < total &&
					tokens[i+2].Kind == TokPunct &&
					tokens[i+2].Value == "<" &&
					tokens[i+3].Kind == TokPunct &&
					tokens[i+3].Value == ">"
				if isConcat {
					dynamicCount++
				} else {
					rawLiterals = append(rawLiterals, exRawLiteral{
						suites: currentScope,
						title:  nxt.Value,
					})
				}
				i += 2
				continue
			}

			// Unparenthesized interpolated string `test "handles #{x}" do`
			if nxt.Kind == TokTemplateDynamic {
				dynamicCount++
				i += 2
				continue
			}

			// Unparenthesized variable/expr `test name do` or `test name, ctx do` (skip `test = 1`)
			if nxt.Kind == TokIdent && nxt.Value != "do" && nxt.Value != "end" {
				scan := i + 2
				for scan < total && tokens[scan].Line == tk.Line {
					stk := tokens[scan]
					if stk.Kind == TokPunct && stk.Value == "=" {
						break
					}
					if (stk.Kind == TokIdent && stk.Value == "do") ||
						(stk.Kind == TokPunct && stk.Value == ",") ||
						(stk.Kind == exTokKWKey && stk.Value == "do") {
						dynamicCount++
						break
					}
					scan++
				}
				i += 2
				continue
			}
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
