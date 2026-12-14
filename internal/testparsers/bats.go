package testparsers

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	batsTokWord    = "WORD"
	batsTokHeredoc = "HEREDOC"
	batsTokVar     = "VAR"
	batsTokAtTest  = "AT_TEST"
	batsTokFlag    = "FLAG"
)

var batsANSICEscapes = map[byte]byte{
	'a':  '\a',
	'b':  '\b',
	'e':  0x1b,
	'E':  0x1b,
	'f':  '\f',
	'n':  '\n',
	'r':  '\r',
	't':  '\t',
	'v':  '\v',
	'\\': '\\',
	'\'': '\'',
	'"':  '"',
	'?':  '?',
}

type batsPendingHeredoc struct {
	label     string
	stripTabs bool
}

// IsBatsTestFile reports whether path is a Bats test file (*.bats).
func IsBatsTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), ".bats")
}

func batsScanSingleQuote(source string, start int) (int, string, int) {
	rel := strings.IndexByte(source[start+1:], '\'')
	if rel == -1 {
		body := source[start+1:]
		return len(source), body, strings.Count(body, "\n")
	}
	end := start + 1 + rel
	body := source[start+1 : end]
	return end + 1, body, strings.Count(body, "\n")
}

func batsScanANSICQuote(source string, start int) (int, string, int) {
	n := len(source)
	j := start + 2
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '\\' && j+1 < n {
			nxt := source[j+1]
			if nxt < utf8.RuneSelf {
				if nxt == '\n' {
					newlines++
				}
				if repl, ok := batsANSICEscapes[nxt]; ok {
					out.WriteByte(repl)
				} else {
					out.WriteByte('\\')
					out.WriteByte(nxt)
				}
				j += 2
				continue
			}
			r, sz := utf8.DecodeRuneInString(source[j+1:])
			out.WriteByte('\\')
			out.WriteRune(r)
			j += 1 + sz
			continue
		}
		if c == '\'' {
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

func batsIsCommentBoundary(source string, pos, floor int) bool {
	if pos <= floor {
		return true
	}
	prev := source[pos-1]
	if prev < utf8.RuneSelf {
		return isASCIISpace(prev) || prev == ';' || prev == '&' || prev == '|' || prev == '('
	}
	r, _ := utf8.DecodeLastRuneInString(source[:pos])
	return unicode.IsSpace(r)
}

const (
	batsFrameArith = iota
	batsFrameDollar
	batsFrameDQuote
)

type batsScanFrame struct {
	kind    int
	openCh  byte
	closeCh byte
	depth   int
	floor   int
}

func batsScanNested(source string, start int, initial batsScanFrame) (endPos int, rawEnd int, isDynamic bool, newlines int) {
	n := len(source)
	j := start
	rawEnd = n
	stack := []batsScanFrame{initial}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		switch stack[topIdx].kind {
		case batsFrameArith:
			c := source[j]
			if c == '\n' {
				newlines++
				j++
				continue
			}
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '$' && j+1 < n && source[j+1] == '\'' {
				var added int
				j, _, added = batsScanANSICQuote(source, j)
				newlines += added
				continue
			}
			if c == '\'' {
				var added int
				j, _, added = batsScanSingleQuote(source, j)
				newlines += added
				continue
			}
			if c == '"' {
				stack = append(stack, batsScanFrame{kind: batsFrameDQuote})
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

		case batsFrameDollar:
			c := source[j]
			if c == '\n' {
				newlines++
				j++
				continue
			}
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if stack[topIdx].openCh == '(' && c == '#' && batsIsCommentBoundary(source, j, stack[topIdx].floor) {
				rel := strings.IndexByte(source[j+1:], '\n')
				if rel == -1 {
					return n, rawEnd, isDynamic, newlines
				}
				newlines++
				j = j + 1 + rel + 1
				continue
			}
			if c == '$' && j+1 < n && source[j+1] == '\'' {
				var added int
				j, _, added = batsScanANSICQuote(source, j)
				newlines += added
				continue
			}
			if c == '$' && j+1 < n && (source[j+1] == '(' || source[j+1] == '{') {
				nestedOpen := source[j+1]
				nestedClose := byte(')')
				if nestedOpen == '{' {
					nestedClose = '}'
				}
				stack = append(stack, batsScanFrame{
					kind:    batsFrameDollar,
					openCh:  nestedOpen,
					closeCh: nestedClose,
					depth:   1,
					floor:   j + 2,
				})
				j += 2
				continue
			}
			if c == '\'' {
				var added int
				j, _, added = batsScanSingleQuote(source, j)
				newlines += added
				continue
			}
			if c == '"' {
				stack = append(stack, batsScanFrame{kind: batsFrameDQuote})
				j++
				continue
			}
			if c == stack[topIdx].openCh {
				stack[topIdx].depth++
				j++
				continue
			}
			if c == stack[topIdx].closeCh {
				stack[topIdx].depth--
				j++
				if stack[topIdx].depth == 0 {
					stack = stack[:topIdx]
				}
				continue
			}
			j++

		case batsFrameDQuote:
			isOuter := topIdx == 0
			c := source[j]
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' {
				if isOuter {
					rawEnd = j
				}
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '`' {
				if isOuter {
					isDynamic = true
				}
				j++
				continue
			}
			if c == '$' && j+1 < n {
				nxt := source[j+1]
				if nxt == '(' {
					if isOuter {
						isDynamic = true
					}
					stack = append(stack, batsScanFrame{
						kind:    batsFrameDollar,
						openCh:  '(',
						closeCh: ')',
						depth:   1,
						floor:   j + 2,
					})
					j += 2
					continue
				}
				if nxt == '{' {
					if isOuter {
						isDynamic = true
					}
					stack = append(stack, batsScanFrame{
						kind:    batsFrameDollar,
						openCh:  '{',
						closeCh: '}',
						depth:   1,
						floor:   j + 2,
					})
					j += 2
					continue
				}
				alnum, sz := runeAtAlnum(source, j+1)
				if alnum || nxt == '_' || nxt == '*' || nxt == '@' || nxt == '#' || nxt == '?' || nxt == '!' || nxt == '$' || nxt == '-' {
					if isOuter {
						isDynamic = true
					}
					j += 1 + sz
					continue
				}
			}
			if c == '\n' {
				newlines++
			}
			j++
		}
	}

	return j, rawEnd, isDynamic, newlines
}

func batsScanArithGroup(source string, start int) (int, int) {
	endPos, _, _, newlines := batsScanNested(source, start, batsScanFrame{
		kind:  batsFrameArith,
		depth: 2,
	})
	return endPos, newlines
}

func batsScanDollarGroup(source string, start int, openCh, closeCh byte) (int, int) {
	endPos, _, _, newlines := batsScanNested(source, start, batsScanFrame{
		kind:    batsFrameDollar,
		openCh:  openCh,
		closeCh: closeCh,
		depth:   1,
		floor:   start,
	})
	return endPos, newlines
}

func batsDecodeDoubleString(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] == '\\' && i+1 < n {
			nxt := raw[i+1]
			if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' {
				out.WriteByte(nxt)
				i += 2
				continue
			}
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String()
}

func batsScanDoubleQuote(source string, start int) (int, string, string, int) {
	endPos, rawEnd, isDynamic, newlines := batsScanNested(source, start+1, batsScanFrame{
		kind: batsFrameDQuote,
	})
	raw := source[start+1 : rawEnd]
	if isDynamic {
		return endPos, TokTemplateDynamic, raw, newlines
	}
	return endPos, TokString, batsDecodeDoubleString(raw), newlines
}

func batsTryHeredocOpener(source string, start int) (int, string, bool, bool) {
	n := len(source)
	if !strings.HasPrefix(source[start:], "<<") || strings.HasPrefix(source[start:], "<<<") {
		return 0, "", false, false
	}
	p := start + 2
	stripTabs := false
	if p < n && source[p] == '-' {
		stripTabs = true
		p++
	}
	for p < n && (source[p] == ' ' || source[p] == '\t') {
		p++
	}
	if p >= n {
		return 0, "", false, false
	}

	var quote byte
	if source[p] == '\'' || source[p] == '"' {
		quote = source[p]
		p++
	} else if source[p] == '\\' {
		p++
	}

	labelStart := p
	if p >= n {
		return 0, "", false, false
	}
	alpha, sz := runeAtAlpha(source, p)
	if !alpha && source[p] != '_' {
		return 0, "", false, false
	}
	p += sz
	for p < n {
		if source[p] == '_' || source[p] == '-' {
			p++
			continue
		}
		alnum, step := runeAtAlnum(source, p)
		if !alnum {
			break
		}
		p += step
	}
	label := source[labelStart:p]
	if quote != 0 {
		if p >= n || source[p] != quote {
			return 0, "", false, false
		}
		p++
	}
	return p, label, stripTabs, true
}

func batsConsumeHeredocs(source string, start int, pending *[]batsPendingHeredoc) (int, int) {
	n := len(source)
	cur := start
	linesAdded := 0
	for _, hd := range *pending {
		for cur < n {
			rel := strings.IndexByte(source[cur:], '\n')
			lineEnd := n
			if rel != -1 {
				lineEnd = cur + rel
			}
			rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
			if rel != -1 {
				linesAdded++
				cur = lineEnd + 1
			} else {
				cur = n
			}
			check := rawLine
			if hd.stripTabs {
				check = strings.TrimLeft(rawLine, "\t")
			}
			if check == hd.label {
				break
			}
		}
	}
	*pending = (*pending)[:0]
	return cur, linesAdded
}

func batsIsWordStop(b byte) bool {
	return b == '{' || b == '}' || b == ';' || b == '\'' || b == '"' || b == '$' || b == '\\'
}

func batsTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	var pendingHeredocs []batsPendingHeredoc
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		if ch == '\n' {
			line++
			i++
			if len(pendingHeredocs) > 0 {
				var added int
				i, added = batsConsumeHeredocs(source, i, &pendingHeredocs)
				line += added
			}
			continue
		}

		if sp, sz := runeAtSpace(source, i); sp {
			i += sz
			continue
		}

		// `#` line comment only at word start (leave `\n` for heredoc flush)
		if ch == '#' && batsIsCommentBoundary(source, i, 0) {
			rel := strings.IndexByte(source[i+1:], '\n')
			if rel == -1 {
				break
			}
			i = i + 1 + rel
			continue
		}

		// Backslash escape outside quotes
		if ch == '\\' && i+1 < n {
			if source[i+1] == '\n' {
				line++
			}
			i = nextRuneEnd(source, i+1)
			continue
		}

		// Standalone Bash arithmetic `(( ... ))`
		if ch == '(' && i+1 < n && source[i+1] == '(' {
			endPos, added := batsScanArithGroup(source, i+2)
			tokens = append(tokens, Token{Kind: batsTokWord, Value: source[i:endPos], Line: line})
			line += added
			i = endPos
			continue
		}

		// Here-string `<<<` consumed explicitly before `<<` heredoc check
		if ch == '<' && strings.HasPrefix(source[i:], "<<<") {
			tokens = append(tokens, Token{Kind: batsTokWord, Value: "<<<", Line: line})
			i += 3
			continue
		}

		// Heredoc opener `<<EOF` / `<<-'EOF'`
		if ch == '<' && strings.HasPrefix(source[i:], "<<") {
			if endPos, label, stripTabs, ok := batsTryHeredocOpener(source, i); ok {
				pendingHeredocs = append(pendingHeredocs, batsPendingHeredoc{
					label:     label,
					stripTabs: stripTabs,
				})
				tokens = append(tokens, Token{Kind: batsTokHeredoc, Value: label, Line: line})
				i = endPos
				continue
			}
		}

		// ANSI-C `$'...'` string
		if ch == '$' && i+1 < n && source[i+1] == '\'' {
			endPos, val, added := batsScanANSICQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// `$(...)` / `$((...))` / `${...}` outside quotes
		if ch == '$' && i+1 < n && (source[i+1] == '(' || source[i+1] == '{') {
			openCh := source[i+1]
			closeCh := byte(')')
			if openCh == '{' {
				closeCh = '}'
			}
			endPos, added := batsScanDollarGroup(source, i+2, openCh, closeCh)
			tokens = append(tokens, Token{Kind: batsTokVar, Value: source[i:endPos], Line: line})
			line += added
			i = endPos
			continue
		}

		// Single-quoted string `'...'`
		if ch == '\'' {
			endPos, val, added := batsScanSingleQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Double-quoted string `"..."`
		if ch == '"' {
			endPos, kind, val, added := batsScanDoubleQuote(source, i)
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// `@test` directive
		if ch == '@' && strings.HasPrefix(source[i:], "@test") {
			atEnd := i+5 == n
			if !atEnd {
				sp, _ := runeAtSpace(source, i+5)
				atEnd = sp
			}
			if atEnd {
				tokens = append(tokens, Token{Kind: batsTokAtTest, Value: "@test", Line: line})
				i += 5
				continue
			}
		}

		// Bats option flag `--tags=slow,fast`
		if ch == '-' && i+1 < n && source[i+1] == '-' {
			j := i + 2
			for j < n {
				if sp, _ := runeAtSpace(source, j); sp {
					break
				}
				if batsIsWordStop(source[j]) {
					break
				}
				j = nextRuneEnd(source, j)
			}
			tokens = append(tokens, Token{Kind: batsTokFlag, Value: source[i:j], Line: line})
			i = j
			continue
		}

		if ch == '{' || ch == '}' || ch == ';' {
			tokens = append(tokens, Token{Kind: TokPunct, Value: source[i : i+1], Line: line})
			i++
			continue
		}

		// Bare word token
		j := nextRuneEnd(source, i)
		for j < n {
			if sp, _ := runeAtSpace(source, j); sp {
				break
			}
			if batsIsWordStop(source[j]) {
				break
			}
			if source[j] == '<' && strings.HasPrefix(source[j:], "<<") {
				break
			}
			if source[j] == '(' && j+1 < n && source[j+1] == '(' {
				break
			}
			j = nextRuneEnd(source, j)
		}
		tokens = append(tokens, Token{Kind: batsTokWord, Value: source[i:j], Line: line})
		i = j
	}

	return tokens
}

// DiscoverBatsTestsSource extracts top-level @test blocks (including --tags=... options)
// from Bats test source text.
func DiscoverBatsTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := batsTokenize(source)
	total := len(tokens)

	braceDepth := 0
	literalTests := []string{}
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

		if tk.Kind == batsTokAtTest && braceDepth == 0 {
			atStmtStart := i == 0 ||
				tokens[i-1].Line < tk.Line ||
				(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == ";" || tokens[i-1].Value == "}"))
			if atStmtStart {
				pos := i + 1
				for pos < total && tokens[pos].Line == tk.Line && tokens[pos].Kind == batsTokFlag {
					flagVal := tokens[pos].Value
					pos++
					if strings.HasSuffix(flagVal, "=") &&
						pos < total &&
						tokens[pos].Line == tk.Line &&
						(tokens[pos].Kind == TokString ||
							tokens[pos].Kind == TokTemplateDynamic ||
							tokens[pos].Kind == batsTokWord ||
							tokens[pos].Kind == batsTokVar) {
						pos++
					}
				}
				var descTokens []Token
				foundBrace := false
				for pos < total {
					ptk := tokens[pos]
					if ptk.Kind == TokPunct && ptk.Value == "{" {
						foundBrace = true
						break
					}
					if ptk.Kind == TokPunct && (ptk.Value == ";" || ptk.Value == "}") {
						break
					}
					if ptk.Line > tk.Line && len(descTokens) == 0 {
						break
					}
					descTokens = append(descTokens, ptk)
					pos++
				}
				if foundBrace && len(descTokens) > 0 {
					if len(descTokens) == 1 && descTokens[0].Kind == TokString {
						literalTests = append(literalTests, descTokens[0].Value)
					} else {
						dynamicCount++
					}
				}
				i = pos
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

// DiscoverBatsTests reads a Bats test file and extracts top-level @test blocks.
func DiscoverBatsTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverBatsTestsSource(source), nil
}
