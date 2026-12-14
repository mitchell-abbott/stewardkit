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

type exRawLiteral struct {
	suite *ScopeNode
	title string
}

const (
	exFrameQuoted = iota
	exFrameSigilHeredoc
	exFrameSigil
	exFrameInterp
)

type exScanFrame struct {
	kind       int
	quote      byte
	isTriple   bool
	triple     string
	openDelim  byte
	closeDelim byte
	isUpper    bool
	isPaired   bool
	depth      int
	bodyStart  int
}

// IsElixirTestFile reports whether path is an Elixir ExUnit test file (*_test.exs).
func IsElixirTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), "_test.exs")
}

func exParseSigilHeader(source string, start int) (exScanFrame, bool) {
	n := len(source)
	if start+2 >= n || source[start] != '~' {
		return exScanFrame{}, false
	}
	p := start + 1
	firstR, firstSz := utf8.DecodeRuneInString(source[p:])
	if !unicode.IsLetter(firstR) {
		return exScanFrame{}, false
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
		return exScanFrame{}, false
	}
	openDelim := source[p]
	closeDelim, ok := exSigilCloseDelims[openDelim]
	if !ok {
		return exScanFrame{}, false
	}

	// Heredoc sigils: `~s"""..."""` / `~S"""..."""` / `~s'''...'''` / `~S'''...'''`
	if openDelim == '"' || openDelim == '\'' {
		triple := `"""`
		if openDelim == '\'' {
			triple = `'''`
		}
		if strings.HasPrefix(source[p:], triple) {
			return exScanFrame{
				kind:      exFrameSigilHeredoc,
				triple:    triple,
				isUpper:   isUpper,
				bodyStart: p + 3,
			}, true
		}
	}

	return exScanFrame{
		kind:       exFrameSigil,
		openDelim:  openDelim,
		closeDelim: closeDelim,
		isUpper:    isUpper,
		isPaired:   exPairedSigilDelims[openDelim],
		depth:      1,
		bodyStart:  p + 1,
	}, true
}

func exMakeQuotedFrame(source string, start int, quote byte) exScanFrame {
	triple := `"""`
	if quote == '\'' {
		triple = `'''`
	}
	isTriple := strings.HasPrefix(source[start:], triple)
	bodyStart := start + 1
	if isTriple {
		bodyStart = start + 3
	}
	return exScanFrame{
		kind:      exFrameQuoted,
		quote:     quote,
		isTriple:  isTriple,
		triple:    triple,
		bodyStart: bodyStart,
	}
}

func exScanNested(source string, initial exScanFrame) (int, string, string, int) {
	n := len(source)
	j := initial.bodyStart
	newlines := 0
	isDynamic := false
	onlyIndentOnLine := false

	stack := []exScanFrame{initial}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		switch stack[topIdx].kind {
		case exFrameQuoted:
			frame := stack[topIdx]
			c := source[j]
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				onlyIndentOnLine = j > 0 && source[j-1] == '\n'
				continue
			}
			if frame.isTriple && onlyIndentOnLine && strings.HasPrefix(source[j:], frame.triple) {
				if topIdx == 0 {
					rawBody := source[frame.bodyStart:j]
					if isDynamic {
						return j + 3, TokTemplateDynamic, rawBody, newlines
					}
					return j + 3, TokRawString, rawBody, newlines
				}
				j += 3
				onlyIndentOnLine = false
				stack = stack[:topIdx]
				continue
			}
			if !frame.isTriple && c == frame.quote {
				if topIdx == 0 {
					rawBody := source[frame.bodyStart:j]
					if isDynamic {
						return j + 1, TokTemplateDynamic, rawBody, newlines
					}
					tokKind := TokString
					if frame.quote != '"' {
						tokKind = exTokCharlist
					}
					return j + 1, tokKind, DecodeCString(rawBody), newlines
				}
				j++
				onlyIndentOnLine = false
				stack = stack[:topIdx]
				continue
			}
			if c == '#' && j+1 < n && source[j+1] == '{' {
				if topIdx == 0 {
					isDynamic = true
				}
				stack = append(stack, exScanFrame{kind: exFrameInterp, depth: 1})
				j += 2
				onlyIndentOnLine = false
				continue
			}
			if c == '\n' {
				newlines++
				onlyIndentOnLine = true
			} else if c != ' ' && c != '\t' {
				onlyIndentOnLine = false
			}
			j++

		case exFrameSigilHeredoc:
			frame := stack[topIdx]
			c := source[j]
			if !frame.isUpper && c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				onlyIndentOnLine = j > 0 && source[j-1] == '\n'
				continue
			}
			if onlyIndentOnLine && strings.HasPrefix(source[j:], frame.triple) {
				bodyEnd := j
				j += 3
				for j < n {
					alpha, sz := runeAtAlpha(source, j)
					if !alpha {
						break
					}
					j += sz
				}
				if topIdx == 0 {
					kind := TokRawString
					if isDynamic {
						kind = TokTemplateDynamic
					}
					return j, kind, source[frame.bodyStart:bodyEnd], newlines
				}
				onlyIndentOnLine = false
				stack = stack[:topIdx]
				continue
			}
			if !frame.isUpper && c == '#' && j+1 < n && source[j+1] == '{' {
				if topIdx == 0 {
					isDynamic = true
				}
				stack = append(stack, exScanFrame{kind: exFrameInterp, depth: 1})
				j += 2
				onlyIndentOnLine = false
				continue
			}
			if c == '\n' {
				newlines++
				onlyIndentOnLine = true
			} else if c != ' ' && c != '\t' {
				onlyIndentOnLine = false
			}
			j++

		case exFrameSigil:
			frame := &stack[topIdx]
			c := source[j]
			if c == '\\' {
				if !frame.isUpper {
					if j+1 < n && source[j+1] == '\n' {
						newlines++
					}
					j = nextRuneEnd(source, j+1)
					onlyIndentOnLine = j > 0 && source[j-1] == '\n'
					continue
				}
				if j+1 < n && (source[j+1] == '\\' || source[j+1] == frame.closeDelim || (frame.isPaired && source[j+1] == frame.openDelim)) {
					j += 2
					onlyIndentOnLine = false
					continue
				}
			}
			if !frame.isUpper && c == '#' && j+1 < n && source[j+1] == '{' {
				if topIdx == 0 {
					isDynamic = true
				}
				stack = append(stack, exScanFrame{kind: exFrameInterp, depth: 1})
				j += 2
				onlyIndentOnLine = false
				continue
			}
			if frame.isPaired && c == frame.openDelim {
				frame.depth++
				j++
				onlyIndentOnLine = false
				continue
			}
			if c == frame.closeDelim {
				frame.depth--
				if frame.depth == 0 {
					bodyEnd := j
					bodyStart := frame.bodyStart
					j++
					for j < n {
						alpha, sz := runeAtAlpha(source, j)
						if !alpha {
							break
						}
						j += sz
					}
					if topIdx == 0 {
						kind := TokRawString
						if isDynamic {
							kind = TokTemplateDynamic
						}
						return j, kind, source[bodyStart:bodyEnd], newlines
					}
					onlyIndentOnLine = false
					stack = stack[:topIdx]
					continue
				}
				j++
				onlyIndentOnLine = false
				continue
			}
			if c == '\n' {
				newlines++
				onlyIndentOnLine = true
			} else if c != ' ' && c != '\t' {
				onlyIndentOnLine = false
			}
			j++

		case exFrameInterp:
			c := source[j]
			if c == '\n' {
				newlines++
				onlyIndentOnLine = true
				j++
				continue
			}
			if c == '#' {
				relNL := strings.IndexByte(source[j+1:], '\n')
				if relNL == -1 {
					j = n
					break
				}
				newlines++
				j = j + 1 + relNL + 1
				onlyIndentOnLine = true
				continue
			}
			if c == '~' {
				if sigFrame, ok := exParseSigilHeader(source, j); ok {
					stack = append(stack, sigFrame)
					j = sigFrame.bodyStart
					onlyIndentOnLine = false
					continue
				}
			}
			if c == '"' || c == '\'' {
				qFrame := exMakeQuotedFrame(source, j, c)
				stack = append(stack, qFrame)
				j = qFrame.bodyStart
				onlyIndentOnLine = false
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
					onlyIndentOnLine = j > 0 && source[j-1] == '\n'
					continue
				}
			}
			if c == '{' {
				stack[topIdx].depth++
				j++
				onlyIndentOnLine = false
				continue
			}
			if c == '}' {
				stack[topIdx].depth--
				j++
				onlyIndentOnLine = false
				if stack[topIdx].depth == 0 {
					stack = stack[:topIdx]
				}
				continue
			}
			if c != ' ' && c != '\t' {
				onlyIndentOnLine = false
			}
			j = nextRuneEnd(source, j)
		}
	}

	// Unclosed outer literal reached EOF
	rawBody := source[initial.bodyStart:n]
	if isDynamic {
		return n, TokTemplateDynamic, rawBody, newlines
	}
	if initial.kind == exFrameQuoted {
		if initial.isTriple {
			return n, TokRawString, rawBody, newlines
		}
		tokKind := TokString
		if initial.quote != '"' {
			tokKind = exTokCharlist
		}
		return n, tokKind, DecodeCString(rawBody), newlines
	}
	return n, TokRawString, rawBody, newlines
}

func exScanQuoted(source string, start int, quote byte) (int, string, string, int) {
	return exScanNested(source, exMakeQuotedFrame(source, start, quote))
}

func exScanSigil(source string, start int) (int, string, string, int, bool) {
	frame, ok := exParseSigilHeader(source, start)
	if !ok {
		return 0, "", "", 0, false
	}
	endPos, kind, body, newlines := exScanNested(source, frame)
	return endPos, kind, body, newlines, true
}

func exTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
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

func exReadFirstParenArg(tokens []Token, openParenIdx int, dt *DelimTable) (argCount int, firstTok Token, term string) {
	scan := openParenIdx + 1
	total := len(tokens)
	for scan < total {
		tk := tokens[scan]
		if tk.Kind == TokPunct && (tk.Value == "(" || tk.Value == "[" || tk.Value == "{") {
			if argCount == 0 {
				firstTok = tk
			}
			after, ok := dt.SkipBalanced(tokens, scan, tk.Value)
			if !ok {
				argCount++
				return argCount, firstTok, ""
			}
			argCount += after - scan
			scan = after
			continue
		}
		if tk.Kind == TokPunct && tk.Value == ")" {
			return argCount, firstTok, ")"
		}
		if tk.Kind == TokPunct && tk.Value == "," {
			return argCount, firstTok, ","
		}
		if argCount == 0 {
			firstTok = tk
		}
		argCount++
		scan++
	}
	return argCount, firstTok, ""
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
	dt := PrecomputeDelims(tokens)

	var blockStack []*ScopeNode
	var currentSuite *ScopeNode
	pendingDescribe := ""
	hasPendingDescribe := false
	cachedTestLine := -1
	cachedTestStop := -1
	cachedTestIsDo := false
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
			blockStack = append(blockStack, currentSuite)
			if hasPendingDescribe {
				currentSuite = PushScope(currentSuite, pendingDescribe)
			}
			pendingDescribe = ""
			hasPendingDescribe = false
			i++
			continue
		}

		if tk.Kind == TokIdent && tk.Value == "fn" && !exIsMemberOrDecl(tokens, i) {
			blockStack = append(blockStack, currentSuite)
			i++
			continue
		}

		if tk.Kind == TokIdent && tk.Value == "end" && !exIsMemberOrDecl(tokens, i) {
			if len(blockStack) > 0 {
				currentSuite = blockStack[len(blockStack)-1]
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
				if afterCall, ok := dt.SkipBalanced(tokens, i+1, "("); ok &&
					afterCall < total &&
					tokens[afterCall].Kind == TokIdent &&
					tokens[afterCall].Value == "do" {
					argCount, firstTok, _ := exReadFirstParenArg(tokens, i+1, dt)
					if argCount == 1 && (firstTok.Kind == TokString || firstTok.Kind == TokRawString) {
						pendingDescribe = firstTok.Value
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
			nxt := tokens[i+1]

			// Parenthesized `test("name", ...)`
			if nxt.Kind == TokPunct && nxt.Value == "(" {
				argCount, firstTok, _ := exReadFirstParenArg(tokens, i+1, dt)
				afterCall, ok := dt.SkipBalanced(tokens, i+1, "(")
				if argCount > 0 {
					if argCount == 1 && (firstTok.Kind == TokString || firstTok.Kind == TokRawString) {
						rawLiterals = append(rawLiterals, exRawLiteral{
							suite: currentSuite,
							title: firstTok.Value,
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
						suite: currentSuite,
						title: nxt.Value,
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
				if tk.Line != cachedTestLine || i+2 > cachedTestStop {
					scan := i + 2
					isDo := false
					for scan < total && tokens[scan].Line == tk.Line {
						stk := tokens[scan]
						if stk.Kind == TokPunct && stk.Value == "=" {
							isDo = false
							break
						}
						if (stk.Kind == TokIdent && stk.Value == "do") ||
							(stk.Kind == TokPunct && stk.Value == ",") ||
							(stk.Kind == exTokKWKey && stk.Value == "do") {
							isDo = true
							break
						}
						scan++
					}
					cachedTestLine = tk.Line
					cachedTestStop = scan
					cachedTestIsDo = isDo
				}
				if cachedTestIsDo {
					dynamicCount++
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
	budget := NewTestOutputBudget()
	var joinedSuites map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 && item.suite != nil {
			if !budget.ReserveQualified(item.suite.JoinedLen(3), 3, len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			if joinedSuites == nil {
				joinedSuites = make(map[*ScopeNode]string)
			}
			prefix := item.suite.JoinCached(" > ", joinedSuites)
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
