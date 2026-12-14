package testparsers

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	psTokVar   = "VAR"
	psTokParam = "PARAM"
)

var psEscapes = map[byte]byte{
	'n':  '\n',
	'r':  '\r',
	't':  '\t',
	'`':  '`',
	'"':  '"',
	'\'': '\'',
	'$':  '$',
	'0':  0,
}

var psPesterSuites = map[string]bool{
	"describe": true,
	"context":  true,
}

var psSwitchParams = map[string]bool{
	"skip":    true,
	"pending": true,
}

type psRawLiteral struct {
	suite *ScopeNode
	title string
}

// IsPowerShellTestFile reports whether path matches PowerShell Pester naming
// (*.Tests.ps1, case-insensitive).
func IsPowerShellTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(strings.ToLower(filepath.Base(path)), ".tests.ps1")
}

func psDecodeDouble(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] == '`' && i+1 < n {
			nxt := raw[i+1]
			if nxt < utf8.RuneSelf {
				if repl, ok := psEscapes[nxt]; ok {
					out.WriteByte(repl)
				} else {
					out.WriteByte(nxt)
				}
				i += 2
				continue
			}
			r, sz := utf8.DecodeRuneInString(raw[i+1:])
			out.WriteRune(r)
			i += 1 + sz
			continue
		}
		if raw[i] == '"' && i+1 < n && raw[i+1] == '"' {
			out.WriteByte('"')
			i += 2
			continue
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String()
}

func psHasInterpolation(raw string) bool {
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] == '`' {
			i = nextRuneEnd(raw, i+1)
			continue
		}
		if raw[i] == '$' && i+1 < n {
			nxt := raw[i+1]
			if nxt == '_' || nxt == '(' || nxt == '{' {
				return true
			}
			if alpha, _ := runeAtAlpha(raw, i+1); alpha {
				return true
			}
		}
		i++
	}
	return false
}

func psScanSingleQuote(source string, start int) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '\'' {
			if j+1 < n && source[j+1] == '\'' {
				out.WriteByte('\'')
				j += 2
				continue
			}
			return j + 1, out.String(), newlines
		}
		if c == '\n' {
			newlines++
		}
		out.WriteByte(c)
		j++
	}
	return n, out.String(), newlines
}

type psScanFrame struct {
	isSubexpr bool
	depth     int
}

func psScanDoubleQuote(source string, start int) (int, string, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	isDynamic := false
	rawEnd := n

	stack := []psScanFrame{{isSubexpr: false}}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		if !stack[topIdx].isSubexpr {
			isOuter := topIdx == 0
			c := source[j]
			if c == '`' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' {
				if j+1 < n && source[j+1] == '"' {
					j += 2
					continue
				}
				if isOuter {
					rawEnd = j
				}
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '$' && j+1 < n {
				nxt := source[j+1]
				if nxt == '(' {
					if isOuter {
						isDynamic = true
					}
					stack = append(stack, psScanFrame{isSubexpr: true, depth: 1})
					j += 2
					continue
				}
				alpha, _ := runeAtAlpha(source, j+1)
				if alpha || nxt == '_' || nxt == '{' {
					if isOuter {
						isDynamic = true
					}
					j++
					continue
				}
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue
		}

		// Inside subexpression `$(...)`
		c := source[j]
		if c == '\n' {
			newlines++
			j++
			continue
		}
		if c == '<' && j+1 < n && source[j+1] == '#' {
			rel := strings.Index(source[j+2:], "#>")
			if rel == -1 {
				newlines += strings.Count(source[j:], "\n")
				j = n
				break
			}
			end := j + 2 + rel
			newlines += strings.Count(source[j:end+2], "\n")
			j = end + 2
			continue
		}
		if c == '#' {
			rel := strings.IndexByte(source[j+1:], '\n')
			if rel == -1 {
				j = n
				break
			}
			newlines++
			j = j + 1 + rel + 1
			continue
		}
		if c == '\'' {
			var added int
			j, _, added = psScanSingleQuote(source, j)
			newlines += added
			continue
		}
		if c == '"' {
			stack = append(stack, psScanFrame{isSubexpr: false})
			j++
			continue
		}
		if c == '(' {
			stack[topIdx].depth++
			j++
			continue
		}
		if c == ')' {
			stack[topIdx].depth--
			j++
			if stack[topIdx].depth == 0 {
				stack = stack[:topIdx]
			}
			continue
		}
		j++
	}

	raw := source[start+1 : rawEnd]
	if isDynamic {
		return j, TokTemplateDynamic, raw, newlines
	}
	return j, TokString, psDecodeDouble(raw), newlines
}

func psTryHereString(source string, start int) (int, string, string, int, bool) {
	n := len(source)
	if start+2 >= n || source[start] != '@' || (source[start+1] != '\'' && source[start+1] != '"') {
		return 0, "", "", 0, false
	}
	quote := source[start+1]
	p := start + 2
	for p < n && (source[p] == ' ' || source[p] == '\t') {
		p++
	}
	if p < n && source[p] == '\r' {
		p++
	}
	if p >= n || source[p] != '\n' {
		return 0, "", "", 0, false
	}

	closing := string(quote) + "@"
	cur := p + 1
	linesAdded := 1
	var bodyLines []string

	for cur < n {
		rel := strings.IndexByte(source[cur:], '\n')
		lineEnd := n
		if rel != -1 {
			lineEnd = cur + rel
		}
		rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
		if strings.HasPrefix(rawLine, closing) {
			closePos := cur + 2
			body := strings.Join(bodyLines, "\n")
			if quote == '"' && psHasInterpolation(body) {
				return closePos, TokTemplateDynamic, body, linesAdded, true
			}
			return closePos, TokRawString, body, linesAdded, true
		}
		bodyLines = append(bodyLines, rawLine)
		if rel == -1 {
			break
		}
		linesAdded++
		cur = lineEnd + 1
	}

	body := strings.Join(bodyLines, "\n")
	if quote == '"' && psHasInterpolation(body) {
		return n, TokTemplateDynamic, body, linesAdded, true
	}
	return n, TokRawString, body, linesAdded, true
}

func psPrevAllowsParam(source string, pos int) bool {
	if pos == 0 {
		return true
	}
	prev := source[pos-1]
	if prev < utf8.RuneSelf {
		return isASCIISpace(prev) || prev == '(' || prev == ';' || prev == '{'
	}
	r, _ := utf8.DecodeLastRuneInString(source[:pos])
	return unicode.IsSpace(r)
}

func psTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		if sp, sz := runeAtSpace(source, i); sp {
			if ch == '\n' {
				line++
			}
			i += sz
			continue
		}

		// Block comment `<# ... #>`
		if ch == '<' && i+1 < n && source[i+1] == '#' {
			rel := strings.Index(source[i+2:], "#>")
			if rel == -1 {
				line += strings.Count(source[i:], "\n")
				break
			}
			end := i + 2 + rel
			line += strings.Count(source[i:end+2], "\n")
			i = end + 2
			continue
		}

		// `#` line comment
		if ch == '#' {
			rel := strings.IndexByte(source[i+1:], '\n')
			if rel == -1 {
				break
			}
			line++
			i = i + 1 + rel + 1
			continue
		}

		// Here-string `@' ... '@` / `@" ... "@`
		if ch == '@' {
			if endPos, kind, val, added, ok := psTryHereString(source, i); ok {
				tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Single-quoted string `'...'`
		if ch == '\'' {
			endPos, val, added := psScanSingleQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Double-quoted string `"..."`
		if ch == '"' {
			endPos, kind, val, added := psScanDoubleQuote(source, i)
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Variables `$var`, `${var}`
		if ch == '$' {
			if i+1 < n && source[i+1] == '{' {
				rel := strings.IndexByte(source[i+2:], '}')
				endPos := n
				if rel != -1 {
					endPos = i + 2 + rel + 1
				}
				tokens = append(tokens, Token{Kind: psTokVar, Value: source[i:endPos], Line: line})
				line += strings.Count(source[i:endPos], "\n")
				i = endPos
				continue
			}
			if i+1 < n {
				alpha, sz := runeAtAlpha(source, i+1)
				if alpha || source[i+1] == '_' {
					j := i + 1 + sz
					for j < n {
						if source[j] == '_' || source[j] == ':' {
							j++
							continue
						}
						alnum, step := runeAtAlnum(source, j)
						if !alnum {
							break
						}
						j += step
					}
					tokens = append(tokens, Token{Kind: psTokVar, Value: source[i:j], Line: line})
					i = j
					continue
				}
			}
		}

		// Named parameter `-Name`, `-Tag`, `-Pending`, `-Skip`, `-ForEach`, `-TestCases`
		if ch == '-' && i+1 < n && psPrevAllowsParam(source, i) {
			alpha, sz := runeAtAlpha(source, i+1)
			if alpha || source[i+1] == '_' {
				j := i + 1 + sz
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
				tokens = append(tokens, Token{Kind: psTokParam, Value: source[i+1 : j], Line: line})
				i = j
				continue
			}
		}

		// Identifier
		if alpha, sz := runeAtAlpha(source, i); alpha || ch == '_' {
			j := i + sz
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

		// Number
		if dig, sz := runeAtDigit(source, i); dig {
			j := i + sz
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

func psIsStmtStart(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Line < tokens[idx].Line {
		return true
	}
	if prev.Kind == TokPunct && (prev.Value == ";" || prev.Value == "{" || prev.Value == "}") {
		return true
	}
	return false
}

func psIsMemberOrDecl(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && (prev.Value == "." || prev.Value == ":") {
		return true
	}
	if prev.Kind == TokIdent {
		low := strings.ToLower(prev.Value)
		if low == "function" || low == "filter" || low == "workflow" {
			return true
		}
	}
	return false
}

func psConsumeValueExpr(tokens []Token, pos, stmtLine int, dt *DelimTable) ([]Token, int) {
	total := len(tokens)
	if pos >= total {
		return nil, pos
	}
	start := pos
	tk := tokens[pos]
	var end int

	if tk.Kind == TokPunct && tk.Value == "@" && pos+1 < total && tokens[pos+1].Kind == TokPunct {
		nxt := tokens[pos+1].Value
		if nxt == "(" || nxt == "{" {
			if after, ok := dt.SkipBalanced(tokens, pos+1, nxt); ok {
				end = after
			} else {
				end = pos + 2
			}
		} else {
			end = pos + 1
		}
	} else if tk.Kind == TokPunct && tk.Value == "(" {
		if after, ok := dt.SkipBalanced(tokens, pos, "("); ok {
			end = after
		} else {
			end = pos + 1
		}
	} else if tk.Kind == TokPunct && tk.Value == "[" {
		if after, ok := dt.SkipBalanced(tokens, pos, "["); ok {
			end = after
		} else {
			end = pos + 1
		}
	} else {
		if tk.Line > stmtLine &&
			tk.Kind != TokString &&
			tk.Kind != TokRawString &&
			tk.Kind != TokTemplateDynamic &&
			tk.Kind != psTokVar {
			return nil, pos
		}
		end = pos + 1
	}

	// Consume trailing `.Member`, `::Member`, `[...]`, and attached `(...)` call suffixes on the same line
	exprLine := tokens[end-1].Line
	for end < total && tokens[end].Line == exprLine {
		cur := tokens[end]
		if cur.Kind == TokPunct && cur.Value == "." && end+1 < total && tokens[end+1].Kind == TokIdent {
			end += 2
			exprLine = tokens[end-1].Line
			if end < total && tokens[end].Line == exprLine && tokens[end].Kind == TokPunct && tokens[end].Value == "(" {
				if afterCall, ok := dt.SkipBalanced(tokens, end, "("); ok {
					end = afterCall
					exprLine = tokens[end-1].Line
				}
			}
			continue
		}
		if cur.Kind == TokPunct &&
			cur.Value == ":" &&
			end+2 < total &&
			tokens[end+1].Kind == TokPunct &&
			tokens[end+1].Value == ":" &&
			tokens[end+2].Kind == TokIdent {
			end += 3
			exprLine = tokens[end-1].Line
			if end < total && tokens[end].Line == exprLine && tokens[end].Kind == TokPunct && tokens[end].Value == "(" {
				if afterCall, ok := dt.SkipBalanced(tokens, end, "("); ok {
					end = afterCall
					exprLine = tokens[end-1].Line
				}
			}
			continue
		}
		if cur.Kind == TokPunct && cur.Value == "[" {
			if afterIdx, ok := dt.SkipBalanced(tokens, end, "["); ok {
				end = afterIdx
				exprLine = tokens[end-1].Line
				continue
			}
		}
		break
	}

	return tokens[start:end], end
}

func psParsePesterHeader(tokens []Token, startIdx, stmtLine int, dt *DelimTable) ([]Token, int, bool, bool, int) {
	total := len(tokens)
	pos := startIdx
	var nameTokens []Token
	var explicitNameTokens []Token
	hasPendingOrSkip := false
	openBraceIdx := 0
	hasOpenBrace := false
	lastLine := stmtLine

	for pos < total {
		tk := tokens[pos]

		// Backtick line continuation in PowerShell
		if tk.Kind == TokPunct && tk.Value == "`" {
			pos++
			if pos < total {
				lastLine = tokens[pos].Line
			}
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "{" {
			openBraceIdx = pos
			hasOpenBrace = true
			break
		}
		if tk.Kind == TokPunct && (tk.Value == ";" || tk.Value == "}") {
			break
		}
		if tk.Line > lastLine {
			break
		}

		if tk.Kind == psTokParam {
			pname := strings.ToLower(tk.Value)
			pos++
			hasColon := pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == ":"
			if hasColon {
				pos++
			}

			if psSwitchParams[pname] {
				hasPendingOrSkip = true
				if hasColon {
					_, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
					if pos > 0 {
						lastLine = tokens[pos-1].Line
					}
				}
				continue
			}

			if pname == "test" || pname == "fixture" {
				if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "{" {
					openBraceIdx = pos
					hasOpenBrace = true
					// Look ahead past `{ ... }` in case `-Name` / `-Skip` / `-Pending` trails the block
					if afterBlock, ok := dt.SkipBalanced(tokens, pos, "{"); ok && len(explicitNameTokens) == 0 && len(nameTokens) == 0 {
						scan := afterBlock
						trailLine := tokens[afterBlock-1].Line
						for scan < total {
							stk := tokens[scan]
							if stk.Kind == TokPunct && stk.Value == "`" {
								scan++
								if scan < total {
									trailLine = tokens[scan].Line
								}
								continue
							}
							if stk.Line > trailLine || (stk.Kind == TokPunct && (stk.Value == ";" || stk.Value == "}")) {
								break
							}
							if stk.Kind == psTokParam {
								tp := strings.ToLower(stk.Value)
								scan++
								tcolon := scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == ":"
								if tcolon {
									scan++
								}
								if psSwitchParams[tp] {
									hasPendingOrSkip = true
									if tcolon {
										_, scan = psConsumeValueExpr(tokens, scan, trailLine, dt)
										if scan > 0 {
											trailLine = tokens[scan-1].Line
										}
									}
									continue
								}
								if tp == "name" {
									var valToks []Token
									valToks, scan = psConsumeValueExpr(tokens, scan, trailLine, dt)
									if len(valToks) > 0 {
										explicitNameTokens = valToks
										trailLine = tokens[scan-1].Line
									}
									continue
								}
								_, scan = psConsumeValueExpr(tokens, scan, trailLine, dt)
								if scan > 0 {
									trailLine = tokens[scan-1].Line
								}
								for scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "," {
									scan++
									_, scan = psConsumeValueExpr(tokens, scan, trailLine, dt)
									if scan > 0 {
										trailLine = tokens[scan-1].Line
									}
								}
								continue
							}
							var valToks []Token
							valToks, scan = psConsumeValueExpr(tokens, scan, trailLine, dt)
							if len(valToks) == 0 {
								scan++
								continue
							}
							trailLine = tokens[scan-1].Line
							if len(nameTokens) == 0 {
								nameTokens = valToks
							}
						}
					}
					break
				}
				_, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
				if pos > 0 {
					lastLine = tokens[pos-1].Line
				}
				continue
			}

			if pname == "name" {
				var valToks []Token
				valToks, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
				if len(valToks) > 0 {
					explicitNameTokens = valToks
					lastLine = tokens[pos-1].Line
				}
				continue
			}

			// Value-taking parameter (`-Tag`, `-ForEach`, `-TestCases`, `-Because`, etc.)
			_, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
			if pos > 0 {
				lastLine = tokens[pos-1].Line
			}
			for pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "," {
				pos++
				_, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
				if pos > 0 {
					lastLine = tokens[pos-1].Line
				}
			}
			continue
		}

		// Positional argument
		var valToks []Token
		valToks, pos = psConsumeValueExpr(tokens, pos, lastLine, dt)
		if len(valToks) == 0 {
			pos++
			continue
		}
		lastLine = tokens[pos-1].Line
		if len(nameTokens) == 0 {
			nameTokens = valToks
		}
	}

	resumeIdx := pos
	if hasOpenBrace {
		resumeIdx = openBraceIdx
	}
	chosen := nameTokens
	if len(explicitNameTokens) > 0 {
		chosen = explicitNameTokens
	}
	return chosen, openBraceIdx, hasOpenBrace, hasPendingOrSkip, resumeIdx
}

// DiscoverPowerShellTestsSource extracts Pester Describe/Context nesting and It test cases
// from PowerShell test source text.
func DiscoverPowerShellTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := psTokenize(source)
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	var braceStack []*ScopeNode
	var currentSuite *ScopeNode
	suiteOpenBraces := make(map[int]string)
	var rawLiterals []psRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct && tk.Value == "{" {
			braceStack = append(braceStack, currentSuite)
			if suiteName, ok := suiteOpenBraces[i]; ok {
				delete(suiteOpenBraces, i)
				currentSuite = PushScope(currentSuite, suiteName)
			}
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(braceStack) > 0 {
				currentSuite = braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
			}
			i++
			continue
		}

		if tk.Kind == TokIdent &&
			psIsStmtStart(tokens, i) &&
			!psIsMemberOrDecl(tokens, i) &&
			!(i+1 < total && tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "=") {
			lower := strings.ToLower(tk.Value)
			if psPesterSuites[lower] {
				nameToks, openBrace, hasOpenBrace, _, resumeIdx := psParsePesterHeader(tokens, i+1, tk.Line, dt)
				if hasOpenBrace &&
					len(nameToks) == 1 &&
					(nameToks[0].Kind == TokString || nameToks[0].Kind == TokRawString) {
					suiteOpenBraces[openBrace] = nameToks[0].Value
				}
				if resumeIdx > i {
					i = resumeIdx
				} else {
					i++
				}
				continue
			}

			if lower == "it" {
				nameToks, _, hasOpenBrace, hasPendingOrSkip, resumeIdx := psParsePesterHeader(tokens, i+1, tk.Line, dt)
				if len(nameToks) > 0 && (hasOpenBrace || hasPendingOrSkip) {
					if len(nameToks) == 1 && (nameToks[0].Kind == TokString || nameToks[0].Kind == TokRawString) {
						rawLiterals = append(rawLiterals, psRawLiteral{
							suite: currentSuite,
							title: nameToks[0].Value,
						})
					} else {
						dynamicCount++
					}
				}
				if resumeIdx > i {
					i = resumeIdx
				} else {
					i++
				}
				continue
			}
		}

		i++
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, entry := range rawLiterals {
		titleCounts[entry.title]++
	}

	budget := NewTestOutputBudget()
	var joinedSuites map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, entry := range rawLiterals {
		if titleCounts[entry.title] > 1 && entry.suite != nil {
			if !budget.ReserveQualified(entry.suite.JoinedLen(3), 3, len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			if joinedSuites == nil {
				joinedSuites = make(map[*ScopeNode]string)
			}
			prefix := entry.suite.JoinCached(" > ", joinedSuites)
			literals = append(literals, prefix+" > "+entry.title)
		} else {
			if !budget.Reserve(len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, entry.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}

// DiscoverPowerShellTests reads a PowerShell Pester test file and extracts its test cases.
func DiscoverPowerShellTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverPowerShellTestsSource(source), nil
}
