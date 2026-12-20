package testparsers

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsPythonTestFile reports whether path matches Python test file naming
// conventions (test_*.py or *_test.py).
func IsPythonTestFile(path, relPosix string) bool {
	_ = relPosix
	name := filepath.Base(path)
	return strings.HasSuffix(name, ".py") &&
		(strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py"))
}

// --- Pure-Go Python Lexer ---

const (
	pyTokEOF = iota
	pyTokNewline
	pyTokIndent
	pyTokDedent
	pyTokIdent
	pyTokNumber
	pyTokString  // plain str literal (non-bytes, non-fstring)
	pyTokBytes   // b"..." / rb"..."
	pyTokFString // f"..." / fr"..."
	pyTokPunct
)

const (
	pyMaxParseDepth   = 256
	pyMaxFStringDepth = 32
)

type pyFStringExpr struct {
	source string
	line   int
}

type pyToken struct {
	kind   int
	value  string
	line   int
	fExprs []pyFStringExpr
}

func pyIsAlpha(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r), sz
}

func pyIsAlnum(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9'), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r), sz
}

func pyNextRuneEnd(s string, i int) int {
	if i >= len(s) {
		return len(s)
	}
	if s[i] < utf8.RuneSelf {
		return i + 1
	}
	_, sz := utf8.DecodeRuneInString(s[i:])
	return i + sz
}

func pyIsStringPrefixChar(b byte) bool {
	switch b {
	case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
		return true
	}
	return false
}

func pyMatchStringPrefix(s string, i int) (prefixLen int, isRaw, isBytes, isFString bool, ok bool) {
	n := len(s)
	if i >= n {
		return 0, false, false, false, false
	}
	if s[i] == '"' || s[i] == '\'' {
		return 0, false, false, false, true
	}
	if !pyIsStringPrefixChar(s[i]) {
		return 0, false, false, false, false
	}
	if i+1 < n && (s[i+1] == '"' || s[i+1] == '\'') {
		p := unicode.ToLower(rune(s[i]))
		return 1, p == 'r', p == 'b', p == 'f', true
	}
	if i+2 < n && pyIsStringPrefixChar(s[i+1]) && (s[i+2] == '"' || s[i+2] == '\'') {
		p1 := unicode.ToLower(rune(s[i]))
		p2 := unicode.ToLower(rune(s[i+1]))
		if p1 == p2 {
			return 0, false, false, false, false
		}
		// Valid 2-char prefixes in Python: rb, br, rf, fr
		hasR := p1 == 'r' || p2 == 'r'
		hasB := p1 == 'b' || p2 == 'b'
		hasF := p1 == 'f' || p2 == 'f'
		if hasR && (hasB || hasF) {
			return 2, hasR, hasB, hasF, true
		}
	}
	return 0, false, false, false, false
}

func pyDecodeStringEscapes(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] != '\\' || i+1 >= n {
			out.WriteByte(raw[i])
			i++
			continue
		}
		nxt := raw[i+1]
		switch nxt {
		case '\n':
			i += 2
		case '\\':
			out.WriteByte('\\')
			i += 2
		case '\'':
			out.WriteByte('\'')
			i += 2
		case '"':
			out.WriteByte('"')
			i += 2
		case 'a':
			out.WriteByte('\a')
			i += 2
		case 'b':
			out.WriteByte('\b')
			i += 2
		case 'f':
			out.WriteByte('\f')
			i += 2
		case 'n':
			out.WriteByte('\n')
			i += 2
		case 'r':
			out.WriteByte('\r')
			i += 2
		case 't':
			out.WriteByte('\t')
			i += 2
		case 'v':
			out.WriteByte('\v')
			i += 2
		case 'x':
			if i+4 <= n {
				if v, err := strconv.ParseUint(raw[i+2:i+4], 16, 8); err == nil && v <= 0xFF {
					out.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			out.WriteString(`\x`)
			i += 2
		case 'u':
			if i+6 <= n {
				if v, err := strconv.ParseUint(raw[i+2:i+6], 16, 16); err == nil && v <= 0xFFFF {
					out.WriteRune(rune(v))
					i += 6
					continue
				}
			}
			out.WriteString(`\u`)
			i += 2
		case 'U':
			if i+10 <= n {
				if v, err := strconv.ParseUint(raw[i+2:i+10], 16, 32); err == nil && v <= unicode.MaxRune {
					out.WriteRune(rune(v))
					i += 10
					continue
				}
			}
			out.WriteString(`\U`)
			i += 2
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i + 2
			for end < n && end < i+4 && raw[end] >= '0' && raw[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(raw[i+1:end], 8, 32); err == nil {
				out.WriteRune(rune(v & 0xff))
				i = end
				continue
			}
			out.WriteByte('\\')
			i++
		default:
			// Python keeps unrecognized escape sequences literally (e.g. `\d`, `\s`).
			out.WriteByte('\\')
			r, sz := utf8.DecodeRuneInString(raw[i+1:])
			out.WriteRune(r)
			i += 1 + sz
		}
	}
	return out.String()
}

const (
	pyScanFrameString = iota
	pyScanFrameFExpr
)

type pyScanFrame struct {
	kind int
	// String frame fields
	quote        byte
	triple       bool
	isRaw        bool
	isFString    bool
	contentStart int
	// F-expression frame fields
	parentQuote    byte
	parentTriple   bool
	parentIsRaw    bool
	collect        bool
	exprStart      int
	exprEnd        int
	exprLine       int
	exprRecorded   bool
	delimDepth     int
	inFormatSpec   bool
	inLambdaHeader bool
}

// pyScanNamedUnicodeEscape advances past a \N{...} escape in a non-raw f-string
// starting at the backslash index j (where s[j:j+3] == `\N{`). When no '}'
// appears before '\n' or EOF, it records the line boundary in *noCloseBraceUntil
// (scoped to pyLexWithStartLine) so subsequent \N{ scans on the same line—even
// across separate f-string literals—skip in O(1).
func pyScanNamedUnicodeEscape(s string, j int, noCloseBraceUntil *int) int {
	if noCloseBraceUntil != nil && j < *noCloseBraceUntil {
		return j + 2
	}
	end := j + 3
	for end < len(s) && s[end] != '}' && s[end] != '\n' {
		end++
	}
	if end < len(s) && s[end] == '}' {
		return end + 1
	}
	if noCloseBraceUntil != nil {
		*noCloseBraceUntil = end
	}
	return j + 2
}

// pyScanStringLiteral scans a single- or triple-quoted Python string starting at
// quoteStart (the index of the opening `'` or `"`) using an explicit heap stack
// (zero call-stack recursion). For f-strings, it is format-spec-aware (PEP 498 /
// PEP 701) and extracts top-level `{...}` expression substrings (including nested
// format-spec `{...}` expressions) with their starting line numbers.
// Returns (endPos, rawBody, newlines, fExprs, errMsg).
func pyScanStringLiteral(s string, quoteStart, startLine int, isRaw, isFString bool, noCloseBraceUntil *int) (int, string, int, []pyFStringExpr, string) {
	n := len(s)
	quote := s[quoteStart]
	triple := quoteStart+2 < n && s[quoteStart+1] == quote && s[quoteStart+2] == quote
	contentStart := quoteStart + 1
	if triple {
		contentStart = quoteStart + 3
	}

	stack := []pyScanFrame{{
		kind:         pyScanFrameString,
		quote:        quote,
		triple:       triple,
		isRaw:        isRaw,
		isFString:    isFString,
		contentStart: contentStart,
	}}
	j := contentStart
	newlines := 0
	fstringDepth := 0
	if isFString {
		fstringDepth = 1
	}
	var fExprs []pyFStringExpr

	for j < n && len(stack) > 0 {
		frame := &stack[len(stack)-1]

		if frame.kind == pyScanFrameString {
			c := s[j]
			if c == '\\' {
				// Named Unicode escape `\N{...}` in non-raw f-string does not open an expression.
				if frame.isFString && !frame.isRaw && j+2 < n && s[j+1] == 'N' && s[j+2] == '{' {
					j = pyScanNamedUnicodeEscape(s, j, noCloseBraceUntil)
					continue
				}
				if j+1 < n {
					// `\{` and `\}` do not escape `{` / `}` in Python f-strings.
					if frame.isFString && (s[j+1] == '{' || s[j+1] == '}') {
						j++
						continue
					}
					if s[j+1] == '\n' {
						newlines++
					}
					j = pyNextRuneEnd(s, j+1)
					continue
				}
				j++
				continue
			}
			if frame.isFString && c == '{' {
				if j+1 < n && s[j+1] == '{' {
					j += 2
					continue
				}
				if len(stack) >= pyMaxParseDepth*2 {
					return j, "", newlines, nil, "maximum nesting depth exceeded"
				}
				pQuote, pTriple, pRaw := frame.quote, frame.triple, frame.isRaw
				collect := len(stack) == 1
				stack = append(stack, pyScanFrame{
					kind:         pyScanFrameFExpr,
					parentQuote:  pQuote,
					parentTriple: pTriple,
					parentIsRaw:  pRaw,
					collect:      collect,
					exprStart:    j + 1,
					exprEnd:      -1,
					exprLine:     startLine + newlines,
				})
				j++
				continue
			}
			if frame.isFString && c == '}' && j+1 < n && s[j+1] == '}' {
				j += 2
				continue
			}
			if frame.triple {
				if c == frame.quote && j+2 < n && s[j+1] == frame.quote && s[j+2] == frame.quote {
					if len(stack) == 1 {
						return j + 3, s[frame.contentStart:j], newlines, fExprs, ""
					}
					if frame.isFString {
						fstringDepth--
					}
					stack = stack[:len(stack)-1]
					j += 3
					continue
				}
				if c == '\n' {
					newlines++
				}
				j++
				continue
			}
			if c == frame.quote {
				if len(stack) == 1 {
					return j + 1, s[frame.contentStart:j], newlines, fExprs, ""
				}
				if frame.isFString {
					fstringDepth--
				}
				stack = stack[:len(stack)-1]
				j++
				continue
			}
			if c == '\n' {
				return j, "", newlines, nil, "unterminated string literal"
			}
			j++
			continue
		}

		// pyScanFrameFExpr: either format-spec mode or expression mode.
		if frame.inFormatSpec {
			c := s[j]
			if c == '\\' {
				if !frame.parentIsRaw && j+2 < n && s[j+1] == 'N' && s[j+2] == '{' {
					j = pyScanNamedUnicodeEscape(s, j, noCloseBraceUntil)
					continue
				}
				if j+1 < n {
					if s[j+1] == '{' || s[j+1] == '}' {
						j++
						continue
					}
					if s[j+1] == '\n' {
						newlines++
					}
					j = pyNextRuneEnd(s, j+1)
					continue
				}
				j++
				continue
			}
			if c == '{' {
				if len(stack) >= pyMaxParseDepth*2 {
					return j, "", newlines, nil, "maximum nesting depth exceeded"
				}
				pQuote, pTriple, pRaw, collect := frame.parentQuote, frame.parentTriple, frame.parentIsRaw, frame.collect
				stack = append(stack, pyScanFrame{
					kind:         pyScanFrameFExpr,
					parentQuote:  pQuote,
					parentTriple: pTriple,
					parentIsRaw:  pRaw,
					collect:      collect,
					exprStart:    j + 1,
					exprEnd:      -1,
					exprLine:     startLine + newlines,
				})
				j++
				continue
			}
			if c == '}' {
				stack = stack[:len(stack)-1]
				j++
				continue
			}
			if c == '\n' {
				if !frame.parentTriple {
					return j, "", newlines, nil, "unterminated string literal"
				}
				newlines++
				j++
				continue
			}
			if frame.parentTriple {
				if c == frame.parentQuote && j+2 < n && s[j+1] == c && s[j+2] == c {
					return j, "", newlines, nil, "unterminated f-string expression"
				}
			} else if c == frame.parentQuote {
				return j, "", newlines, nil, "unterminated f-string expression"
			}
			j++
			continue
		}

		// Expression mode inside `{ ... }`.
		ch := s[j]
		if ch == '\n' {
			newlines++
			j++
			continue
		}
		if ch == '#' {
			relNL := strings.IndexByte(s[j+1:], '\n')
			if relNL == -1 {
				return n, "", newlines, nil, "unterminated f-string expression"
			}
			newlines++
			j = j + 1 + relNL + 1
			continue
		}
		if pLen, subRaw, _, subF, ok := pyMatchStringPrefix(s, j); ok {
			if len(stack) >= pyMaxParseDepth*2 {
				return j, "", newlines, nil, "maximum nesting depth exceeded"
			}
			if subF {
				fstringDepth++
				if fstringDepth > pyMaxFStringDepth {
					return j, "", newlines, nil, "maximum f-string nesting depth exceeded"
				}
			}
			qStart := j + pLen
			subQuote := s[qStart]
			subTriple := qStart+2 < n && s[qStart+1] == subQuote && s[qStart+2] == subQuote
			subContent := qStart + 1
			if subTriple {
				subContent = qStart + 3
			}
			stack = append(stack, pyScanFrame{
				kind:         pyScanFrameString,
				quote:        subQuote,
				triple:       subTriple,
				isRaw:        subRaw,
				isFString:    subF,
				contentStart: subContent,
			})
			j = subContent
			continue
		}
		alpha, alphaSz := pyIsAlpha(s, j)
		if alpha || ch == '_' {
			end := j + alphaSz
			for end < n {
				if s[end] == '_' {
					end++
					continue
				}
				alnum, step := pyIsAlnum(s, end)
				if !alnum {
					break
				}
				end += step
			}
			if frame.delimDepth == 0 && s[j:end] == "lambda" {
				frame.inLambdaHeader = true
			}
			j = end
			continue
		}
		if ch == '(' || ch == '[' || ch == '{' {
			frame.delimDepth++
			j++
			continue
		}
		if ch == ')' || ch == ']' {
			if frame.delimDepth > 0 {
				frame.delimDepth--
			}
			j++
			continue
		}
		if ch == '}' {
			if frame.delimDepth > 0 {
				frame.delimDepth--
				j++
				continue
			}
			if frame.exprEnd < 0 {
				frame.exprEnd = j
			}
			if frame.collect && !frame.exprRecorded && frame.exprEnd >= frame.exprStart {
				fExprs = append(fExprs, pyFStringExpr{
					source: s[frame.exprStart:frame.exprEnd],
					line:   frame.exprLine,
				})
			}
			stack = stack[:len(stack)-1]
			j++
			continue
		}
		// Keep 2-char operators intact so `:=`, `==`, `!=`, `<=`, `>=` do not trigger
		// format-spec `:`, debug `=`, or conversion `!`.
		if (ch == ':' || ch == '=' || ch == '!' || ch == '<' || ch == '>') && j+1 < n && s[j+1] == '=' {
			j += 2
			continue
		}
		if frame.delimDepth == 0 {
			if ch == '=' || ch == '!' {
				if frame.exprEnd < 0 {
					frame.exprEnd = j
				}
				j++
				continue
			}
			if ch == ':' {
				if frame.inLambdaHeader {
					frame.inLambdaHeader = false
					j++
					continue
				}
				if frame.exprEnd < 0 {
					frame.exprEnd = j
				}
				if frame.collect && !frame.exprRecorded && frame.exprEnd >= frame.exprStart {
					fExprs = append(fExprs, pyFStringExpr{
						source: s[frame.exprStart:frame.exprEnd],
						line:   frame.exprLine,
					})
					frame.exprRecorded = true
				}
				frame.inFormatSpec = true
				j++
				continue
			}
		}
		j++
	}

	if len(stack) > 0 {
		top := stack[len(stack)-1]
		if top.kind == pyScanFrameFExpr {
			return n, "", newlines, nil, "unterminated f-string expression"
		}
		if top.triple {
			return n, "", newlines, nil, "unterminated triple-quoted string literal"
		}
	}
	return n, "", newlines, nil, "unterminated string literal"
}

func pyLex(source string) ([]pyToken, string) {
	return pyLexWithStartLine(source, 1, false)
}

func pyLexWithStartLine(source string, startLine int, implicitParens bool) ([]pyToken, string) {
	if !implicitParens {
		source = normalizeTestSource(source)
	}
	n := len(source)
	tokens := make([]pyToken, 0, preSizeTokensCap(n))
	line := startLine
	atLineStart := !implicitParens
	var delimStack []byte
	indentStack := []int{0}

	emitNewlineIfNeeded := func(nlLine int) {
		if len(tokens) == 0 {
			return
		}
		last := tokens[len(tokens)-1].kind
		if last != pyTokNewline && last != pyTokIndent && last != pyTokDedent {
			tokens = append(tokens, pyToken{kind: pyTokNewline, value: "\n", line: nlLine})
		}
	}

	noCloseBraceUntil := -1
	i := 0
	for i < n {
		if atLineStart && !implicitParens && len(delimStack) == 0 {
			col := 0
			for i < n {
				if source[i] == ' ' {
					col++
					i++
				} else if source[i] == '\t' {
					col = (col/8 + 1) * 8
					i++
				} else if source[i] == '\f' {
					col = 0
					i++
				} else {
					break
				}
			}
			if i >= n {
				break
			}
			if source[i] == '\n' {
				line++
				i++
				continue
			}
			if source[i] == '#' {
				relNL := strings.IndexByte(source[i+1:], '\n')
				if relNL == -1 {
					i = n
					break
				}
				i = i + 1 + relNL + 1
				line++
				continue
			}
			if source[i] == '\\' && i+1 < n && source[i+1] == '\n' {
				line++
				i += 2
				continue
			}

			top := indentStack[len(indentStack)-1]
			if col > top {
				indentStack = append(indentStack, col)
				tokens = append(tokens, pyToken{kind: pyTokIndent, line: line})
			} else if col < top {
				for len(indentStack) > 1 && indentStack[len(indentStack)-1] > col {
					indentStack = indentStack[:len(indentStack)-1]
					tokens = append(tokens, pyToken{kind: pyTokDedent, line: line})
				}
				if indentStack[len(indentStack)-1] != col {
					return nil, fmt.Sprintf("line %d: unindent does not match any outer indentation level", line)
				}
			}
			atLineStart = false
		}

		ch := source[i]
		if ch == ' ' || ch == '\t' || ch == '\f' || ch == '\v' {
			i++
			continue
		}
		if ch == '#' {
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 1 + relNL
			continue
		}
		if ch == '\\' {
			if i+1 < n && source[i+1] == '\n' {
				line++
				i += 2
				continue
			}
			return nil, fmt.Sprintf("line %d: unexpected character after line continuation character", line)
		}
		if ch == '\n' {
			if !implicitParens && len(delimStack) == 0 {
				emitNewlineIfNeeded(line)
				atLineStart = true
			}
			line++
			i++
			continue
		}

		// String literal (with optional prefix)
		if pLen, isRaw, isBytes, isFString, ok := pyMatchStringPrefix(source, i); ok {
			strStartLine := line
			endPos, rawBody, nl, fExprs, errMsg := pyScanStringLiteral(source, i+pLen, strStartLine, isRaw, isFString, &noCloseBraceUntil)
			if errMsg != "" {
				return nil, fmt.Sprintf("line %d: %s", strStartLine, errMsg)
			}
			line += nl
			switch {
			case isBytes:
				tokens = append(tokens, pyToken{kind: pyTokBytes, value: rawBody, line: strStartLine})
			case isFString:
				tokens = append(tokens, pyToken{kind: pyTokFString, value: rawBody, line: strStartLine, fExprs: fExprs})
			default:
				val := rawBody
				if !isRaw {
					val = pyDecodeStringEscapes(rawBody)
				}
				tokens = append(tokens, pyToken{kind: pyTokString, value: val, line: strStartLine})
			}
			i = endPos
			continue
		}

		// Identifier / keyword
		alpha, alphaSz := pyIsAlpha(source, i)
		if alpha || ch == '_' {
			j := i + alphaSz
			for j < n {
				if source[j] == '_' {
					j++
					continue
				}
				alnum, step := pyIsAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, pyToken{kind: pyTokIdent, value: source[i:j], line: line})
			i = j
			continue
		}

		// Number literal
		if (ch >= '0' && ch <= '9') || (ch == '.' && i+1 < n && source[i+1] >= '0' && source[i+1] <= '9') {
			j := i + 1
			for j < n {
				c := source[j]
				if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.' {
					if (c == 'e' || c == 'E') && j+1 < n && (source[j+1] == '+' || source[j+1] == '-') {
						j += 2
						continue
					}
					j++
					continue
				}
				break
			}
			tokens = append(tokens, pyToken{kind: pyTokNumber, value: source[i:j], line: line})
			i = j
			continue
		}

		// Delimiters
		if ch == '(' || ch == '[' || ch == '{' {
			delimStack = append(delimStack, ch)
			tokens = append(tokens, pyToken{kind: pyTokPunct, value: string(ch), line: line})
			i++
			continue
		}
		if ch == ')' || ch == ']' || ch == '}' {
			if len(delimStack) == 0 {
				return nil, fmt.Sprintf("line %d: unmatched '%c'", line, ch)
			}
			open := delimStack[len(delimStack)-1]
			if (open == '(' && ch != ')') || (open == '[' && ch != ']') || (open == '{' && ch != '}') {
				return nil, fmt.Sprintf("line %d: closing '%c' does not match opening '%c'", line, ch, open)
			}
			delimStack = delimStack[:len(delimStack)-1]
			tokens = append(tokens, pyToken{kind: pyTokPunct, value: string(ch), line: line})
			i++
			continue
		}

		// 3-char operators
		if i+2 < n {
			tri := source[i : i+3]
			if tri == "..." || tri == "//=" || tri == "**=" || tri == "<<=" || tri == ">>=" {
				tokens = append(tokens, pyToken{kind: pyTokPunct, value: tri, line: line})
				i += 3
				continue
			}
		}

		// 2-char operators
		if i+1 < n {
			bi := source[i : i+2]
			switch bi {
			case "->", ":=", "==", "!=", "<=", ">=", "//", "**", "<<", ">>",
				"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=":
				tokens = append(tokens, pyToken{kind: pyTokPunct, value: bi, line: line})
				i += 2
				continue
			}
		}

		nextI := pyNextRuneEnd(source, i)
		tokens = append(tokens, pyToken{kind: pyTokPunct, value: source[i:nextI], line: line})
		i = nextI
	}

	if len(delimStack) > 0 {
		return nil, fmt.Sprintf("line %d: unclosed '%c'", line, delimStack[len(delimStack)-1])
	}

	if !implicitParens {
		emitNewlineIfNeeded(line)
		for len(indentStack) > 1 {
			indentStack = indentStack[:len(indentStack)-1]
			tokens = append(tokens, pyToken{kind: pyTokDedent, line: line})
		}
	}
	tokens = append(tokens, pyToken{kind: pyTokEOF, line: line})
	return tokens, ""
}

// --- Lightweight Pure-Go Python AST & Parser ---

const (
	pyExprOther = iota
	pyExprName
	pyExprString
	pyExprBoolFalse
	pyExprAttr
	pyExprCall
	pyExprDiv
	pyExprSeq
	pyExprStarred
)

type pyKwArg struct {
	name string
	val  *pyExpr
}

type pyExpr struct {
	kind   int
	line   int
	strVal string
	left   *pyExpr
	right  *pyExpr
	args   []*pyExpr
	kwargs []pyKwArg
}

const (
	pyStmtOther = iota
	pyStmtFuncDef
	pyStmtClassDef
	pyStmtAssign
	pyStmtAnnAssign
	pyStmtWith
	pyStmtBlock
)

type pyWithItem struct {
	ctxExpr *pyExpr
	optVars *pyExpr
}

type pyStmt struct {
	kind      int
	line      int
	name      string
	params    []string
	bases     []*pyExpr
	targets   []*pyExpr
	value     *pyExpr
	withItems []pyWithItem
	exprs     []*pyExpr
	body      []*pyStmt
}

type pyParser struct {
	tokens                []pyToken
	pos                   int
	err                   string
	depth                 int
	fstringDepth          int
	fstringRelexRemaining *int
	inMatchBody           bool
}

func (p *pyParser) enterDepth(line int) bool {
	if p.err != "" {
		return false
	}
	p.depth++
	if p.depth > pyMaxParseDepth {
		p.fail(line, "maximum nesting depth exceeded")
		return false
	}
	return true
}

func (p *pyParser) leaveDepth() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *pyParser) peek() pyToken {
	if p.pos >= len(p.tokens) {
		return pyToken{kind: pyTokEOF}
	}
	return p.tokens[p.pos]
}

func (p *pyParser) peekAt(offset int) pyToken {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.tokens) {
		return pyToken{kind: pyTokEOF}
	}
	return p.tokens[idx]
}

func (p *pyParser) advance() pyToken {
	tk := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tk
}

func (p *pyParser) fail(line int, msg string) {
	if p.err == "" {
		p.err = fmt.Sprintf("line %d: %s", line, msg)
	}
}

func (p *pyParser) isPunct(val string) bool {
	tk := p.peek()
	return tk.kind == pyTokPunct && tk.value == val
}

func (p *pyParser) isIdent(val string) bool {
	tk := p.peek()
	return tk.kind == pyTokIdent && tk.value == val
}

func (p *pyParser) matchPunct(val string) bool {
	if p.isPunct(val) {
		p.advance()
		return true
	}
	return false
}

func (p *pyParser) matchIdent(val string) bool {
	if p.isIdent(val) {
		p.advance()
		return true
	}
	return false
}

func (p *pyParser) parseModule() []*pyStmt {
	var stmts []*pyStmt
	for p.peek().kind != pyTokEOF && p.err == "" {
		if p.peek().kind == pyTokNewline || p.isPunct(";") {
			p.advance()
			continue
		}
		if p.peek().kind == pyTokDedent || p.peek().kind == pyTokIndent {
			p.fail(p.peek().line, "unexpected indentation")
			break
		}
		parsed := p.parseStmt()
		stmts = append(stmts, parsed...)
	}
	return stmts
}

func (p *pyParser) parseStmt() []*pyStmt {
	if p.err != "" {
		return nil
	}
	tk := p.peek()
	if !p.enterDepth(tk.line) {
		return nil
	}
	defer p.leaveDepth()

	// Decorated def / async def / class
	if p.isPunct("@") {
		var decoExprs []*pyExpr
		for p.isPunct("@") && p.err == "" {
			p.advance()
			expr := p.parseTupleOrExpr(false)
			if expr != nil {
				decoExprs = append(decoExprs, expr)
			}
			if p.peek().kind == pyTokNewline {
				p.advance()
			} else if p.peek().kind != pyTokEOF {
				p.fail(p.peek().line, "expected newline after decorator")
				return nil
			}
		}
		nxt := p.peek()
		if nxt.kind == pyTokIdent && (nxt.value == "def" || nxt.value == "class" ||
			(nxt.value == "async" && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "def")) {
			stmts := p.parseStmt()
			if len(stmts) > 0 {
				stmts[0].exprs = append(decoExprs, stmts[0].exprs...)
			}
			return stmts
		}
		p.fail(nxt.line, "expected 'def' or 'class' after decorator")
		return nil
	}

	if tk.kind == pyTokIdent {
		switch tk.value {
		case "def":
			return []*pyStmt{p.parseFuncDef(false)}
		case "class":
			return []*pyStmt{p.parseClassDef()}
		case "with":
			return []*pyStmt{p.parseWithStmt(false)}
		case "async":
			nxt := p.peekAt(1)
			if nxt.kind == pyTokIdent {
				switch nxt.value {
				case "def":
					p.advance()
					return []*pyStmt{p.parseFuncDef(true)}
				case "with":
					p.advance()
					return []*pyStmt{p.parseWithStmt(true)}
				case "for":
					p.advance()
					return []*pyStmt{p.parseGenericCompoundStmt()}
				}
			}
		case "if", "elif", "else", "for", "while", "try", "except", "finally":
			return []*pyStmt{p.parseGenericCompoundStmt()}
		case "match", "case":
			if p.isMatchOrCaseCompoundHeader(tk.value) {
				return []*pyStmt{p.parseGenericCompoundStmt()}
			}
		}
	}

	return p.parseSimpleStmtLine()
}

// isAnnAssignTargetRange reports whether tokens[start:end] form a valid Python
// annotated-assignment target starting with an identifier and ending with
// `.attr` or `[subscript]` (e.g. `match.x`, `case[0]`, `case.a[0]`).
func (p *pyParser) isAnnAssignTargetRange(start, end int) bool {
	if start >= end || p.tokens[start].kind != pyTokIdent {
		return false
	}
	if end == start+1 {
		return true
	}
	i := start + 1
	lastSuffix := byte(0) // '.' or '[' or '('
	for i < end {
		tk := p.tokens[i]
		if tk.kind != pyTokPunct {
			return false
		}
		switch tk.value {
		case ".":
			if i+1 >= end || p.tokens[i+1].kind != pyTokIdent {
				return false
			}
			i += 2
			lastSuffix = '.'
		case "[", "(":
			openCh := tk.value
			closeCh := "]"
			if openCh == "(" {
				closeCh = ")"
			}
			depth := 1
			i++
			for i < end && depth > 0 {
				if p.tokens[i].kind == pyTokPunct {
					if p.tokens[i].value == openCh {
						depth++
					} else if p.tokens[i].value == closeCh {
						depth--
					}
				}
				i++
			}
			if depth != 0 {
				return false
			}
			lastSuffix = openCh[0]
		default:
			return false
		}
	}
	return lastSuffix == '.' || lastSuffix == '['
}

func (p *pyParser) isMatchOrCaseCompoundHeader(kw string) bool {
	nxt := p.peekAt(1)
	if nxt.kind == pyTokNewline || nxt.kind == pyTokEOF {
		return false
	}
	if nxt.kind == pyTokPunct {
		if nxt.value == ":" || nxt.value == "=" || nxt.value == "." || nxt.value == "," || nxt.value == ";" || pyAugAssignOps[nxt.value] {
			return false
		}
	}

	depth := 0
	colonIdx := -1
	for i := p.pos + 1; i < len(p.tokens); i++ {
		tk := p.tokens[i]
		if tk.kind == pyTokNewline || tk.kind == pyTokEOF {
			break
		}
		if tk.kind == pyTokPunct {
			switch tk.value {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			case ":":
				if depth == 0 {
					colonIdx = i
				}
			case "=":
				if depth == 0 {
					return false
				}
			default:
				if depth == 0 && pyAugAssignOps[tk.value] {
					return false
				}
			}
			if colonIdx >= 0 {
				break
			}
		}
	}
	if colonIdx < 0 {
		return false
	}

	afterColon := pyToken{kind: pyTokEOF}
	if colonIdx+1 < len(p.tokens) {
		afterColon = p.tokens[colonIdx+1]
	}

	// PEP 634: `match <subject>:` always terminates its header with `:` followed by NEWLINE.
	if kw == "match" {
		return afterColon.kind == pyTokNewline
	}

	// `case <pattern>:` followed by NEWLINE can never be an annotated assignment.
	if afterColon.kind == pyTokNewline {
		return true
	}
	// Inside a `match` suite, inline `case <pattern>: <stmt>` is a case clause.
	if p.inMatchBody {
		return true
	}
	// Outside a `match` suite, `case[0]: int = 1` / `case[0]: int` is an AnnAssign,
	// whereas `case 1: x = 2` / `case _: x = 2` is not a valid AnnAssign target.
	return !p.isAnnAssignTargetRange(p.pos, colonIdx)
}

func (p *pyParser) parseFuncDef(isAsync bool) *pyStmt {
	_ = isAsync
	defTok := p.advance() // consume `def`
	nameTok := p.peek()
	if nameTok.kind != pyTokIdent {
		p.fail(nameTok.line, "expected function name after 'def'")
		return &pyStmt{kind: pyStmtFuncDef, line: defTok.line}
	}
	p.advance()

	// Optional PEP 695 type parameters `[T, ...]`
	if p.isPunct("[") {
		p.skipBalancedExpr("[", "]")
	}

	if !p.matchPunct("(") {
		p.fail(p.peek().line, "expected '(' after function name")
		return &pyStmt{kind: pyStmtFuncDef, line: defTok.line, name: nameTok.value}
	}

	var params []string
	var headerExprs []*pyExpr
	for !p.isPunct(")") && p.peek().kind != pyTokEOF && p.err == "" {
		if p.matchPunct("/") || p.matchPunct("*") {
			// Positional-only `/` or bare `*` or `*args`
			if p.peek().kind == pyTokIdent {
				pName := p.advance().value
				if pName != "self" && pName != "cls" {
					params = append(params, pName)
				}
				if p.matchPunct(":") {
					if ann := p.parseSingleExpr(); ann != nil {
						headerExprs = append(headerExprs, ann)
					}
				}
			}
			if !p.matchPunct(",") {
				break
			}
			continue
		}
		if p.matchPunct("**") {
			if p.peek().kind != pyTokIdent {
				p.fail(p.peek().line, "expected parameter name after '**'")
				return &pyStmt{kind: pyStmtFuncDef, line: defTok.line, name: nameTok.value}
			}
			pName := p.advance().value
			if pName != "self" && pName != "cls" {
				params = append(params, pName)
			}
			if p.matchPunct(":") {
				if ann := p.parseSingleExpr(); ann != nil {
					headerExprs = append(headerExprs, ann)
				}
			}
			if !p.matchPunct(",") {
				break
			}
			continue
		}
		if p.peek().kind != pyTokIdent {
			p.fail(p.peek().line, "invalid parameter in function definition")
			return &pyStmt{kind: pyStmtFuncDef, line: defTok.line, name: nameTok.value}
		}
		pName := p.advance().value
		if pName != "self" && pName != "cls" {
			params = append(params, pName)
		}
		if p.matchPunct(":") {
			if ann := p.parseSingleExpr(); ann != nil {
				headerExprs = append(headerExprs, ann)
			}
		}
		if p.matchPunct("=") {
			if defVal := p.parseSingleExpr(); defVal != nil {
				headerExprs = append(headerExprs, defVal)
			}
		}
		if !p.matchPunct(",") {
			break
		}
	}
	if !p.matchPunct(")") {
		p.fail(p.peek().line, "expected ')' after function parameters")
		return &pyStmt{kind: pyStmtFuncDef, line: defTok.line, name: nameTok.value}
	}

	// Optional return type annotation `-> Expr`
	if p.matchPunct("->") {
		if retAnn := p.parseSingleExpr(); retAnn != nil {
			headerExprs = append(headerExprs, retAnn)
		}
	}

	if !p.matchPunct(":") {
		p.fail(p.peek().line, "expected ':' after function header")
		return &pyStmt{kind: pyStmtFuncDef, line: defTok.line, name: nameTok.value}
	}

	prevInMatch := p.inMatchBody
	p.inMatchBody = false
	body := p.parseSuite()
	p.inMatchBody = prevInMatch
	return &pyStmt{
		kind:   pyStmtFuncDef,
		line:   defTok.line,
		name:   nameTok.value,
		params: params,
		exprs:  headerExprs,
		body:   body,
	}
}

func (p *pyParser) parseClassDef() *pyStmt {
	clsTok := p.advance() // consume `class`
	nameTok := p.peek()
	if nameTok.kind != pyTokIdent {
		p.fail(nameTok.line, "expected class name after 'class'")
		return &pyStmt{kind: pyStmtClassDef, line: clsTok.line}
	}
	p.advance()

	// Optional PEP 695 type parameters `[T, ...]`
	if p.isPunct("[") {
		p.skipBalancedExpr("[", "]")
	}

	var bases []*pyExpr
	var headerExprs []*pyExpr
	if p.matchPunct("(") {
		for !p.isPunct(")") && p.peek().kind != pyTokEOF && p.err == "" {
			if p.matchPunct("**") {
				if e := p.parseSingleExpr(); e != nil {
					headerExprs = append(headerExprs, e)
				}
			} else if p.matchPunct("*") {
				if e := p.parseSingleExpr(); e != nil {
					headerExprs = append(headerExprs, e)
				}
			} else if p.peek().kind == pyTokIdent && p.peekAt(1).kind == pyTokPunct && p.peekAt(1).value == "=" {
				// Keyword arg like metaclass=ABCMeta
				p.advance()
				p.advance()
				if e := p.parseSingleExpr(); e != nil {
					headerExprs = append(headerExprs, e)
				}
			} else {
				if e := p.parseSingleExpr(); e != nil {
					bases = append(bases, e)
					headerExprs = append(headerExprs, e)
				}
			}
			if !p.matchPunct(",") {
				break
			}
		}
		if !p.matchPunct(")") {
			p.fail(p.peek().line, "expected ')' after class bases")
			return &pyStmt{kind: pyStmtClassDef, line: clsTok.line, name: nameTok.value}
		}
	}

	if !p.matchPunct(":") {
		p.fail(p.peek().line, "expected ':' after class header")
		return &pyStmt{kind: pyStmtClassDef, line: clsTok.line, name: nameTok.value}
	}

	prevInMatch := p.inMatchBody
	p.inMatchBody = false
	body := p.parseSuite()
	p.inMatchBody = prevInMatch
	return &pyStmt{
		kind:  pyStmtClassDef,
		line:  clsTok.line,
		name:  nameTok.value,
		bases: bases,
		exprs: headerExprs,
		body:  body,
	}
}

func (p *pyParser) isParenthesizedWithList() bool {
	if !p.isPunct("(") {
		return false
	}
	depth := 0
	sawAsAtDepth1 := false
	sawCommaAtDepth1 := false
	for i := p.pos; i < len(p.tokens); i++ {
		tk := p.tokens[i]
		if tk.kind == pyTokPunct {
			switch tk.value {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
				if depth == 0 {
					if sawAsAtDepth1 {
						return true
					}
					return sawCommaAtDepth1 && i+1 < len(p.tokens) &&
						p.tokens[i+1].kind == pyTokPunct && p.tokens[i+1].value == ":"
				}
			case ",":
				if depth == 1 {
					sawCommaAtDepth1 = true
				}
			}
		} else if tk.kind == pyTokIdent && tk.value == "as" && depth == 1 {
			sawAsAtDepth1 = true
		}
	}
	return false
}

func (p *pyParser) parseWithStmt(isAsync bool) *pyStmt {
	_ = isAsync
	withTok := p.advance() // consume `with`
	var items []pyWithItem

	if p.isParenthesizedWithList() {
		p.advance() // consume `(`
		for !p.isPunct(")") && p.peek().kind != pyTokEOF && p.err == "" {
			ctx := p.parseSingleExpr()
			var target *pyExpr
			if p.matchIdent("as") {
				target = p.parseSingleExpr()
			}
			if ctx != nil {
				items = append(items, pyWithItem{ctxExpr: ctx, optVars: target})
			}
			if !p.matchPunct(",") {
				break
			}
		}
		if !p.matchPunct(")") {
			p.fail(p.peek().line, "expected ')' in with statement")
			return &pyStmt{kind: pyStmtWith, line: withTok.line}
		}
	} else {
		for !p.isPunct(":") && p.peek().kind != pyTokNewline && p.peek().kind != pyTokEOF && p.err == "" {
			ctx := p.parseSingleExpr()
			var target *pyExpr
			if p.matchIdent("as") {
				target = p.parseSingleExpr()
			}
			if ctx != nil {
				items = append(items, pyWithItem{ctxExpr: ctx, optVars: target})
			}
			if !p.matchPunct(",") {
				break
			}
		}
	}

	if !p.matchPunct(":") {
		p.fail(p.peek().line, "expected ':' after with items")
		return &pyStmt{kind: pyStmtWith, line: withTok.line}
	}

	prevInMatch := p.inMatchBody
	p.inMatchBody = false
	body := p.parseSuite()
	p.inMatchBody = prevInMatch
	return &pyStmt{
		kind:      pyStmtWith,
		line:      withTok.line,
		withItems: items,
		body:      body,
	}
}

func (p *pyParser) parseGenericCompoundStmt() *pyStmt {
	kwTok := p.advance() // consume keyword
	var headerExprs []*pyExpr
	inCaseGuard := false
	// Consume header tokens/expressions up to top-level `:`
	for !p.isPunct(":") && p.peek().kind != pyTokNewline && p.peek().kind != pyTokEOF && p.err == "" {
		if kwTok.value == "except" && p.matchPunct("*") {
			continue
		}
		if kwTok.value == "case" && !inCaseGuard {
			if p.matchIdent("if") {
				inCaseGuard = true
				continue
			}
			before := p.pos
			if expr := p.parseOr(); expr != nil {
				headerExprs = append(headerExprs, expr)
			}
			if p.matchIdent("as") || p.matchPunct(",") {
				continue
			}
			if p.pos == before {
				// Guard against non-progress on pattern syntax (e.g. `case ...:`)
				p.advance()
			}
			continue
		}
		before := p.pos
		expr := p.parseSingleExpr()
		if expr != nil {
			headerExprs = append(headerExprs, expr)
		}
		if p.matchIdent("in") || p.matchIdent("as") || p.matchPunct(",") || p.matchIdent("if") {
			continue
		}
		if p.pos == before {
			// Guard against non-progress on pattern syntax (e.g. `case ...:`)
			p.advance()
		}
	}
	if !p.matchPunct(":") {
		p.fail(p.peek().line, fmt.Sprintf("expected ':' after '%s'", kwTok.value))
		return &pyStmt{kind: pyStmtBlock, line: kwTok.line, exprs: headerExprs}
	}
	prevInMatch := p.inMatchBody
	p.inMatchBody = kwTok.value == "match"
	body := p.parseSuite()
	p.inMatchBody = prevInMatch
	return &pyStmt{
		kind:  pyStmtBlock,
		line:  kwTok.line,
		exprs: headerExprs,
		body:  body,
	}
}

func (p *pyParser) parseSuite() []*pyStmt {
	if p.err != "" {
		return nil
	}
	if p.peek().kind == pyTokNewline {
		p.advance()
		for p.peek().kind == pyTokNewline {
			p.advance()
		}
		if p.peek().kind != pyTokIndent {
			p.fail(p.peek().line, "expected an indented block")
			return nil
		}
		p.advance() // consume INDENT
		var stmts []*pyStmt
		for p.peek().kind != pyTokDedent && p.peek().kind != pyTokEOF && p.err == "" {
			if p.peek().kind == pyTokNewline || p.isPunct(";") {
				p.advance()
				continue
			}
			stmts = append(stmts, p.parseStmt()...)
		}
		if p.peek().kind == pyTokDedent {
			p.advance()
		}
		return stmts
	}
	// Inline simple suite (e.g. `def test_ok(): pass`)
	return p.parseSimpleStmtLine()
}

func (p *pyParser) parseSimpleStmtLine() []*pyStmt {
	var stmts []*pyStmt
	for p.peek().kind != pyTokNewline && p.peek().kind != pyTokEOF && p.peek().kind != pyTokDedent && p.err == "" {
		before := p.pos
		stmt := p.parseOneSimpleStmt()
		if stmt != nil {
			stmts = append(stmts, stmt)
		}
		if p.matchPunct(";") {
			continue
		}
		if p.peek().kind == pyTokNewline || p.peek().kind == pyTokEOF || p.peek().kind == pyTokDedent {
			break
		}
		if p.pos == before {
			p.advance()
		} else {
			// Skip any remaining tokens on this simple statement segment up to `;` or NEWLINE
			for !p.isPunct(";") && p.peek().kind != pyTokNewline && p.peek().kind != pyTokEOF && p.peek().kind != pyTokDedent {
				p.advance()
			}
			p.matchPunct(";")
		}
	}
	if p.peek().kind == pyTokNewline {
		p.advance()
	}
	return stmts
}

func (p *pyParser) skipToSimpleStmtEnd() {
	depth := 0
	for p.peek().kind != pyTokEOF && p.peek().kind != pyTokDedent {
		tk := p.peek()
		if depth == 0 && (tk.kind == pyTokNewline || (tk.kind == pyTokPunct && tk.value == ";")) {
			return
		}
		if tk.kind == pyTokPunct {
			switch tk.value {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
		}
		p.advance()
	}
}

var pyAugAssignOps = map[string]bool{
	"+=":  true,
	"-=":  true,
	"*=":  true,
	"/=":  true,
	"//=": true,
	"%=":  true,
	"**=": true,
	"&=":  true,
	"|=":  true,
	"^=":  true,
	">>=": true,
	"<<=": true,
	"@=":  true,
}

func (p *pyParser) parseOneSimpleStmt() *pyStmt {
	tk := p.peek()
	if tk.kind == pyTokIdent {
		switch tk.value {
		case "pass", "break", "continue", "import", "from", "global", "nonlocal":
			p.skipToSimpleStmtEnd()
			return nil
		case "type":
			// PEP 695 `type Alias = ...` if followed by IDENT
			if p.peekAt(1).kind == pyTokIdent {
				p.skipToSimpleStmtEnd()
				return nil
			}
		case "return", "raise", "assert", "del":
			p.advance()
			if p.peek().kind == pyTokNewline || p.isPunct(";") || p.peek().kind == pyTokEOF {
				return nil
			}
			expr := p.parseTupleOrExpr(true)
			var exprs []*pyExpr
			if expr != nil {
				exprs = append(exprs, expr)
			}
			// `raise X from Y`
			if tk.value == "raise" && p.matchIdent("from") {
				if cause := p.parseSingleExpr(); cause != nil {
					exprs = append(exprs, cause)
				}
			}
			return &pyStmt{kind: pyStmtOther, line: tk.line, exprs: exprs}
		case "yield":
			p.advance()
			p.matchIdent("from")
			if p.peek().kind == pyTokNewline || p.isPunct(";") || p.peek().kind == pyTokEOF {
				return nil
			}
			expr := p.parseTupleOrExpr(true)
			return &pyStmt{kind: pyStmtOther, line: tk.line, exprs: []*pyExpr{expr}}
		}
	}

	lhs := p.parseTupleOrExpr(true)
	if lhs == nil {
		return nil
	}

	// Chained assignment: `t1 = t2 = ... = val`
	if p.isPunct("=") {
		targets := []*pyExpr{lhs}
		var rhs *pyExpr
		for p.matchPunct("=") {
			if p.isIdent("yield") {
				p.advance()
				p.matchIdent("from")
			}
			nextExpr := p.parseTupleOrExpr(true)
			if p.isPunct("=") {
				if nextExpr != nil {
					targets = append(targets, nextExpr)
				}
			} else {
				rhs = nextExpr
			}
		}
		return &pyStmt{
			kind:    pyStmtAssign,
			line:    tk.line,
			targets: targets,
			value:   rhs,
		}
	}

	// Annotated assignment: `target: Ann [= val]`
	if p.matchPunct(":") {
		ann := p.parseSingleExpr()
		var val *pyExpr
		if p.matchPunct("=") {
			if p.isIdent("yield") {
				p.advance()
				p.matchIdent("from")
			}
			val = p.parseTupleOrExpr(true)
		}
		var exprs []*pyExpr
		if ann != nil {
			exprs = append(exprs, ann)
		}
		return &pyStmt{
			kind:    pyStmtAnnAssign,
			line:    tk.line,
			targets: []*pyExpr{lhs},
			value:   val,
			exprs:   exprs,
		}
	}

	// Augmented assignment: `x += y`
	if p.peek().kind == pyTokPunct && pyAugAssignOps[p.peek().value] {
		p.advance()
		rhs := p.parseTupleOrExpr(true)
		exprs := []*pyExpr{lhs}
		if rhs != nil {
			exprs = append(exprs, rhs)
		}
		return &pyStmt{kind: pyStmtOther, line: tk.line, exprs: exprs}
	}

	return &pyStmt{kind: pyStmtOther, line: tk.line, exprs: []*pyExpr{lhs}}
}

func (p *pyParser) skipBalancedExpr(openCh, closeCh string) *pyExpr {
	if !p.matchPunct(openCh) {
		return nil
	}
	line := p.peek().line
	if !p.enterDepth(line) {
		return nil
	}
	defer p.leaveDepth()
	var subs []*pyExpr
	depth := 1
	for depth > 0 && p.peek().kind != pyTokEOF && p.err == "" {
		if p.isPunct(openCh) {
			depth++
			p.advance()
			continue
		}
		if p.isPunct(closeCh) {
			depth--
			p.advance()
			continue
		}
		before := p.pos
		if e := p.parseSingleExpr(); e != nil {
			subs = append(subs, e)
		}
		if p.pos == before {
			p.advance()
		}
	}
	return &pyExpr{kind: pyExprOther, line: line, args: subs}
}

func (p *pyParser) parseTupleOrExpr(allowStarred bool) *pyExpr {
	first := p.parseSingleExprAllowStar(allowStarred)
	if first == nil {
		return nil
	}
	if !p.isPunct(",") {
		return first
	}
	elts := []*pyExpr{first}
	for p.matchPunct(",") {
		if p.peek().kind == pyTokNewline || p.peek().kind == pyTokEOF ||
			p.isPunct(";") || p.isPunct("=") || p.isPunct(":") ||
			p.isPunct(")") || p.isPunct("]") || p.isPunct("}") {
			break
		}
		next := p.parseSingleExprAllowStar(allowStarred)
		if next == nil {
			break
		}
		elts = append(elts, next)
	}
	return &pyExpr{kind: pyExprSeq, line: first.line, args: elts}
}

func (p *pyParser) parseSingleExpr() *pyExpr {
	return p.parseSingleExprAllowStar(false)
}

func (p *pyParser) parseSingleExprAllowStar(allowStarred bool) *pyExpr {
	if p.err != "" {
		return nil
	}
	// Lambda expression: `lambda ...: expr`
	if p.isIdent("lambda") {
		lamTok := p.advance()
		if !p.enterDepth(lamTok.line) {
			return nil
		}
		defer p.leaveDepth()
		var subs []*pyExpr
		for !p.isPunct(":") && p.peek().kind != pyTokEOF && p.peek().kind != pyTokNewline && p.err == "" {
			if p.matchPunct("=") {
				if defVal := p.parseSingleExpr(); defVal != nil {
					subs = append(subs, defVal)
				}
				continue
			}
			p.advance()
		}
		if p.matchPunct(":") {
			if body := p.parseSingleExpr(); body != nil {
				subs = append(subs, body)
			}
		}
		return &pyExpr{kind: pyExprOther, line: lamTok.line, args: subs}
	}

	if allowStarred && p.isPunct("*") {
		starTok := p.advance()
		inner := p.parseConditional()
		return &pyExpr{kind: pyExprStarred, line: starTok.line, left: inner}
	}

	expr := p.parseConditional()
	if expr == nil {
		return nil
	}
	// Walrus operator `name := expr`
	if p.matchPunct(":=") {
		if !p.enterDepth(expr.line) {
			return nil
		}
		defer p.leaveDepth()
		rhs := p.parseSingleExpr()
		subs := []*pyExpr{expr}
		if rhs != nil {
			subs = append(subs, rhs)
		}
		return &pyExpr{kind: pyExprOther, line: expr.line, args: subs}
	}
	return expr
}

func (p *pyParser) parseConditional() *pyExpr {
	expr := p.parseOr()
	if expr == nil {
		return nil
	}
	if !p.isIdent("if") {
		return expr
	}
	// Inline ternary `a if cond else b` (iterative across chained `else ... if ... else ...`,
	// strictly forward-only with zero backtracking; comprehension `if` filters are parsed by
	// parseCompClauses via parseOr, and PEP 634 `case` guards are split in parseGenericCompoundStmt).
	subs := []*pyExpr{expr}
	for p.isIdent("if") && p.err == "" {
		p.advance()
		if cond := p.parseOr(); cond != nil {
			subs = append(subs, cond)
		}
		if !p.matchIdent("else") {
			break
		}
		if p.isIdent("lambda") {
			if lam := p.parseSingleExpr(); lam != nil {
				subs = append(subs, lam)
			}
			break
		}
		elseExpr := p.parseOr()
		if elseExpr != nil {
			subs = append(subs, elseExpr)
		}
	}
	return &pyExpr{kind: pyExprOther, line: expr.line, args: subs}
}

func (p *pyParser) parseOr() *pyExpr {
	left := p.parseAnd()
	if left == nil {
		return nil
	}
	for p.matchIdent("or") {
		right := p.parseAnd()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseAnd() *pyExpr {
	left := p.parseNot()
	if left == nil {
		return nil
	}
	for p.matchIdent("and") {
		right := p.parseNot()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseNot() *pyExpr {
	firstLine := 0
	count := 0
	for p.isIdent("not") && p.err == "" {
		tok := p.advance()
		if count == 0 {
			firstLine = tok.line
		}
		count++
	}
	inner := p.parseComparison()
	if count == 0 {
		return inner
	}
	var subs []*pyExpr
	if inner != nil {
		subs = []*pyExpr{inner}
	}
	return &pyExpr{kind: pyExprOther, line: firstLine, args: subs}
}

func (p *pyParser) parseComparison() *pyExpr {
	left := p.parseBitOr()
	if left == nil {
		return nil
	}
	for {
		matched := false
		tk := p.peek()
		if tk.kind == pyTokPunct {
			switch tk.value {
			case "==", "!=", "<", "<=", ">", ">=":
				p.advance()
				matched = true
			}
		} else if tk.kind == pyTokIdent {
			switch tk.value {
			case "in":
				p.advance()
				matched = true
			case "is":
				p.advance()
				p.matchIdent("not")
				matched = true
			case "not":
				if p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "in" {
					p.advance()
					p.advance()
					matched = true
				}
			}
		}
		if !matched {
			break
		}
		right := p.parseBitOr()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseBitOr() *pyExpr {
	left := p.parseBitXor()
	if left == nil {
		return nil
	}
	for p.matchPunct("|") {
		right := p.parseBitXor()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseBitXor() *pyExpr {
	left := p.parseBitAnd()
	if left == nil {
		return nil
	}
	for p.matchPunct("^") {
		right := p.parseBitAnd()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseBitAnd() *pyExpr {
	left := p.parseShift()
	if left == nil {
		return nil
	}
	for p.matchPunct("&") {
		right := p.parseShift()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseShift() *pyExpr {
	left := p.parseAdd()
	if left == nil {
		return nil
	}
	for p.isPunct("<<") || p.isPunct(">>") {
		p.advance()
		right := p.parseAdd()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseAdd() *pyExpr {
	left := p.parseMul()
	if left == nil {
		return nil
	}
	for p.isPunct("+") || p.isPunct("-") {
		p.advance()
		right := p.parseMul()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
}

func (p *pyParser) parseMul() *pyExpr {
	left := p.parseUnary()
	if left == nil {
		return nil
	}
	for {
		tk := p.peek()
		if tk.kind != pyTokPunct {
			break
		}
		if tk.value == "/" {
			p.advance()
			right := p.parseUnary()
			left = &pyExpr{kind: pyExprDiv, line: left.line, left: left, right: right}
			continue
		}
		if tk.value == "*" || tk.value == "//" || tk.value == "%" || tk.value == "@" {
			p.advance()
			right := p.parseUnary()
			subs := []*pyExpr{left}
			if right != nil {
				subs = append(subs, right)
			}
			left = &pyExpr{kind: pyExprOther, line: left.line, args: subs}
			continue
		}
		break
	}
	return left
}

func (p *pyParser) parseUnary() *pyExpr {
	firstLine := 0
	count := 0
	for p.err == "" {
		tk := p.peek()
		if (tk.kind == pyTokPunct && (tk.value == "+" || tk.value == "-" || tk.value == "~")) ||
			(tk.kind == pyTokIdent && tk.value == "await") {
			p.advance()
			if count == 0 {
				firstLine = tk.line
			}
			count++
			continue
		}
		break
	}
	inner := p.parsePower()
	if count == 0 {
		return inner
	}
	var subs []*pyExpr
	if inner != nil {
		subs = []*pyExpr{inner}
	}
	return &pyExpr{kind: pyExprOther, line: firstLine, args: subs}
}

func (p *pyParser) parsePower() *pyExpr {
	left := p.parsePostfix()
	if left == nil {
		return nil
	}
	if !p.isPunct("**") {
		return left
	}
	subs := []*pyExpr{left}
	for p.matchPunct("**") && p.err == "" {
		// Consume right-hand unary ops iteratively so `2 ** -2 ** -2 ...` never recurses.
		for p.err == "" {
			tk := p.peek()
			if (tk.kind == pyTokPunct && (tk.value == "+" || tk.value == "-" || tk.value == "~")) ||
				(tk.kind == pyTokIdent && tk.value == "await") {
				p.advance()
				continue
			}
			break
		}
		right := p.parsePostfix()
		if right != nil {
			subs = append(subs, right)
		}
	}
	return &pyExpr{kind: pyExprOther, line: left.line, args: subs}
}

func (p *pyParser) parsePostfix() *pyExpr {
	expr := p.parsePrimary()
	if expr == nil {
		return nil
	}
	for {
		if p.matchPunct(".") {
			attrTok := p.peek()
			if attrTok.kind == pyTokIdent {
				p.advance()
				expr = &pyExpr{kind: pyExprAttr, line: expr.line, left: expr, strVal: attrTok.value}
				continue
			}
			break
		}
		if p.isPunct("(") {
			openTok := p.advance()
			if !p.enterDepth(openTok.line) {
				return expr
			}
			var args []*pyExpr
			var kwargs []pyKwArg
			for !p.isPunct(")") && p.peek().kind != pyTokEOF && p.err == "" {
				if p.matchPunct("**") {
					if e := p.parseSingleExpr(); e != nil {
						args = append(args, e)
					}
				} else if p.matchPunct("*") {
					if e := p.parseSingleExpr(); e != nil {
						args = append(args, &pyExpr{kind: pyExprStarred, line: e.line, left: e})
					}
				} else if p.peek().kind == pyTokIdent && p.peekAt(1).kind == pyTokPunct && p.peekAt(1).value == "=" {
					kwName := p.advance().value
					p.advance() // `=`
					val := p.parseSingleExpr()
					kwargs = append(kwargs, pyKwArg{name: kwName, val: val})
				} else {
					val := p.parseSingleExpr()
					if val != nil {
						// Handle generator expression as sole call arg: `any(x for x in xs)`
						if p.isIdent("for") || (p.isIdent("async") && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "for") {
							compSubs := []*pyExpr{val}
							compSubs = append(compSubs, p.parseCompClauses()...)
							args = append(args, &pyExpr{kind: pyExprOther, line: val.line, args: compSubs})
						} else {
							args = append(args, val)
						}
					}
				}
				if !p.matchPunct(",") {
					break
				}
			}
			p.matchPunct(")")
			p.leaveDepth()
			expr = &pyExpr{kind: pyExprCall, line: expr.line, left: expr, args: args, kwargs: kwargs}
			continue
		}
		if p.isPunct("[") {
			openTok := p.advance()
			if !p.enterDepth(openTok.line) {
				return expr
			}
			subs := []*pyExpr{expr}
			for !p.isPunct("]") && p.peek().kind != pyTokEOF && p.err == "" {
				if p.matchPunct(":") || p.matchPunct(",") {
					continue
				}
				before := p.pos
				if e := p.parseSingleExprAllowStar(true); e != nil {
					subs = append(subs, e)
				}
				if p.pos == before {
					p.advance()
				}
			}
			p.matchPunct("]")
			p.leaveDepth()
			expr = &pyExpr{kind: pyExprOther, line: expr.line, args: subs}
			continue
		}
		break
	}
	return expr
}

func (p *pyParser) parseCompClauses() []*pyExpr {
	var subs []*pyExpr
	for p.isIdent("for") || (p.isIdent("async") && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "for") {
		p.matchIdent("async")
		p.advance() // `for`
		// Target(s) up to `in`
		for !p.isIdent("in") && p.peek().kind != pyTokEOF && !p.isPunct(")") && !p.isPunct("]") && !p.isPunct("}") {
			p.advance()
		}
		if p.matchIdent("in") {
			if iter := p.parseOr(); iter != nil {
				subs = append(subs, iter)
			}
		}
		for p.matchIdent("if") {
			if cond := p.parseOr(); cond != nil {
				subs = append(subs, cond)
			}
		}
	}
	return subs
}

func (p *pyParser) parsePrimary() *pyExpr {
	tk := p.peek()
	switch tk.kind {
	case pyTokIdent:
		// Don't consume statement/clause terminator keywords as primary expressions
		switch tk.value {
		case "in", "is", "and", "or", "if", "else", "elif", "for", "while",
			"def", "class", "with", "as", "try", "except", "finally",
			"return", "raise", "assert", "import", "from", "pass", "break",
			"continue", "del", "global", "nonlocal", "yield":
			return nil
		case "False":
			p.advance()
			return &pyExpr{kind: pyExprBoolFalse, line: tk.line}
		case "True", "None":
			p.advance()
			return &pyExpr{kind: pyExprOther, line: tk.line}
		default:
			p.advance()
			return &pyExpr{kind: pyExprName, line: tk.line, strVal: tk.value}
		}

	case pyTokString:
		p.advance()
		// Python implicit adjacent string literal concatenation (`"a" "b"` -> `"ab"`).
		// If concatenated with an f-string, result is no longer a plain Constant(str),
		// and we still parse all interpolated f-string expressions as child AST nodes.
		var sb strings.Builder
		sb.WriteString(tk.value)
		mixedFString := false
		var fExprs []pyFStringExpr
		for p.peek().kind == pyTokString || p.peek().kind == pyTokFString {
			nxt := p.advance()
			if nxt.kind == pyTokFString {
				mixedFString = true
				fExprs = append(fExprs, nxt.fExprs...)
			} else {
				sb.WriteString(nxt.value)
			}
		}
		if mixedFString {
			return p.parseFStringNode(tk.line, fExprs)
		}
		return &pyExpr{kind: pyExprString, line: tk.line, strVal: sb.String()}

	case pyTokBytes:
		p.advance()
		for p.peek().kind == pyTokBytes {
			p.advance()
		}
		return &pyExpr{kind: pyExprOther, line: tk.line}

	case pyTokFString:
		p.advance()
		var fExprs []pyFStringExpr
		fExprs = append(fExprs, tk.fExprs...)
		for p.peek().kind == pyTokString || p.peek().kind == pyTokFString {
			nxt := p.advance()
			if nxt.kind == pyTokFString {
				fExprs = append(fExprs, nxt.fExprs...)
			}
		}
		return p.parseFStringNode(tk.line, fExprs)

	case pyTokNumber:
		p.advance()
		return &pyExpr{kind: pyExprOther, line: tk.line}

	case pyTokPunct:
		switch tk.value {
		case "...":
			p.advance()
			return &pyExpr{kind: pyExprOther, line: tk.line}
		case "(":
			p.advance()
			if !p.enterDepth(tk.line) {
				return nil
			}
			defer p.leaveDepth()
			if p.matchPunct(")") {
				return &pyExpr{kind: pyExprSeq, line: tk.line}
			}
			// `(yield ...)` expression
			if p.isIdent("yield") {
				p.advance()
				p.matchIdent("from")
				var subs []*pyExpr
				if !p.isPunct(")") {
					if e := p.parseTupleOrExpr(true); e != nil {
						subs = append(subs, e)
					}
				}
				p.matchPunct(")")
				return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
			}
			first := p.parseSingleExprAllowStar(true)
			if first == nil {
				p.matchPunct(")")
				return &pyExpr{kind: pyExprOther, line: tk.line}
			}
			if p.isIdent("for") || (p.isIdent("async") && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "for") {
				subs := []*pyExpr{first}
				subs = append(subs, p.parseCompClauses()...)
				p.matchPunct(")")
				return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
			}
			if !p.isPunct(",") {
				p.matchPunct(")")
				// Unwrap grouping parens so `(a / "README.md").read_text()` sees `pyExprDiv` directly.
				return first
			}
			elts := []*pyExpr{first}
			for p.matchPunct(",") && p.err == "" {
				if p.isPunct(")") {
					break
				}
				next := p.parseSingleExprAllowStar(true)
				if next == nil {
					break
				}
				elts = append(elts, next)
			}
			p.matchPunct(")")
			return &pyExpr{kind: pyExprSeq, line: tk.line, args: elts}

		case "[":
			p.advance()
			if !p.enterDepth(tk.line) {
				return nil
			}
			defer p.leaveDepth()
			if p.matchPunct("]") {
				return &pyExpr{kind: pyExprSeq, line: tk.line}
			}
			first := p.parseSingleExprAllowStar(true)
			if first == nil {
				p.matchPunct("]")
				return &pyExpr{kind: pyExprSeq, line: tk.line}
			}
			if p.isIdent("for") || (p.isIdent("async") && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "for") {
				subs := []*pyExpr{first}
				subs = append(subs, p.parseCompClauses()...)
				p.matchPunct("]")
				return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
			}
			elts := []*pyExpr{first}
			for p.matchPunct(",") && p.err == "" {
				if p.isPunct("]") {
					break
				}
				next := p.parseSingleExprAllowStar(true)
				if next == nil {
					break
				}
				elts = append(elts, next)
			}
			p.matchPunct("]")
			return &pyExpr{kind: pyExprSeq, line: tk.line, args: elts}

		case "{":
			p.advance()
			if !p.enterDepth(tk.line) {
				return nil
			}
			defer p.leaveDepth()
			var subs []*pyExpr
			for !p.isPunct("}") && p.peek().kind != pyTokEOF && p.err == "" {
				if p.matchPunct("**") {
					if e := p.parseSingleExpr(); e != nil {
						subs = append(subs, e)
					}
				} else if p.matchPunct("*") {
					if e := p.parseSingleExpr(); e != nil {
						subs = append(subs, e)
					}
				} else {
					first := p.parseSingleExpr()
					if first != nil {
						subs = append(subs, first)
					}
					if p.matchPunct(":") {
						if val := p.parseSingleExpr(); val != nil {
							subs = append(subs, val)
						}
					}
					if p.isIdent("for") || (p.isIdent("async") && p.peekAt(1).kind == pyTokIdent && p.peekAt(1).value == "for") {
						subs = append(subs, p.parseCompClauses()...)
						break
					}
				}
				if !p.matchPunct(",") {
					break
				}
			}
			p.matchPunct("}")
			return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
		}
	}
	return nil
}

func pyIsFatalSubParseErr(msg string) bool {
	return strings.Contains(msg, "maximum nesting depth exceeded") ||
		strings.Contains(msg, "maximum f-string nesting depth exceeded") ||
		strings.Contains(msg, "f-string complexity limit exceeded")
}

func (p *pyParser) parseFStringNode(line int, fExprs []pyFStringExpr) *pyExpr {
	if len(fExprs) == 0 {
		return &pyExpr{kind: pyExprOther, line: line}
	}
	if p.depth+1 > pyMaxParseDepth {
		p.fail(line, "maximum nesting depth exceeded")
		return &pyExpr{kind: pyExprOther, line: line}
	}
	if p.fstringDepth+1 > pyMaxFStringDepth {
		p.fail(line, "maximum f-string nesting depth exceeded")
		return &pyExpr{kind: pyExprOther, line: line}
	}
	var children []*pyExpr
	for _, fe := range fExprs {
		if strings.TrimSpace(fe.source) == "" {
			continue
		}
		if p.fstringRelexRemaining != nil {
			if *p.fstringRelexRemaining < len(fe.source) {
				p.fail(fe.line, "f-string complexity limit exceeded")
				return &pyExpr{kind: pyExprOther, line: line, args: children}
			}
			*p.fstringRelexRemaining -= len(fe.source)
		}
		// F-string `{...}` expressions are implicitly parenthesized in Python;
		// zero-copy sub-lexing with implicitParens=true suppresses indentation
		// and newline tokens while preserving exact line numbers and allowing
		// trailing `# comments` before `}`.
		subTokens, lexErr := pyLexWithStartLine(fe.source, fe.line, true)
		if lexErr != "" {
			if p.err == "" {
				p.err = lexErr
			}
			return &pyExpr{kind: pyExprOther, line: line, args: children}
		}
		subParser := &pyParser{
			tokens:                subTokens,
			depth:                 p.depth + 1,
			fstringDepth:          p.fstringDepth + 1,
			fstringRelexRemaining: p.fstringRelexRemaining,
		}
		var expr *pyExpr
		if subParser.isIdent("yield") {
			yieldTok := subParser.advance()
			subParser.matchIdent("from")
			var subs []*pyExpr
			if subParser.peek().kind != pyTokEOF {
				if e := subParser.parseTupleOrExpr(true); e != nil {
					subs = append(subs, e)
				}
			}
			expr = &pyExpr{kind: pyExprOther, line: yieldTok.line, args: subs}
		} else {
			expr = subParser.parseTupleOrExpr(true)
		}
		if subParser.err != "" {
			if pyIsFatalSubParseErr(subParser.err) {
				if p.err == "" {
					p.err = subParser.err
				}
				return &pyExpr{kind: pyExprOther, line: line, args: children}
			}
			// Gracefully tolerate non-depth sub-parse hiccups without breaking valid Python.
			if expr != nil {
				children = append(children, expr)
			}
			continue
		}
		if expr != nil {
			children = append(children, expr)
		}
	}
	return &pyExpr{kind: pyExprOther, line: line, args: children}
}

func pyParseSource(source string) ([]*pyStmt, string) {
	tokens, lexErr := pyLex(source)
	if lexErr != "" {
		return nil, lexErr
	}
	const maxRelexBudget = int(MaxParserReadBytes)
	relexBudget := maxRelexBudget
	if len(source) < maxRelexBudget/4 {
		relexBudget = len(source) * 4
		if relexBudget < 64<<10 {
			relexBudget = 64 << 10
		}
	}
	parser := &pyParser{
		tokens:                tokens,
		fstringRelexRemaining: &relexBudget,
	}
	stmts := parser.parseModule()
	if parser.err != "" {
		return nil, parser.err
	}
	return stmts, ""
}

// --- Python Test Discovery ---

var pyTestCaseBaseNames = map[string]bool{
	"TestCase":                true,
	"IsolatedAsyncioTestCase": true,
}

func pyBaseIdentName(base *pyExpr) string {
	if base == nil {
		return ""
	}
	if base.kind == pyExprName {
		return base.strVal
	}
	if base.kind == pyExprAttr {
		return base.strVal
	}
	return ""
}

func pyIsTestCaseSubclass(cls *pyStmt, knownTestCaseNames map[string]bool) bool {
	for _, base := range cls.bases {
		bname := pyBaseIdentName(base)
		if bname != "" && knownTestCaseNames[bname] {
			return true
		}
	}
	return false
}

func pyClassOptedOutOfTests(cls *pyStmt) bool {
	optedOut := false
	for _, stmt := range cls.body {
		switch stmt.kind {
		case pyStmtAssign:
			for _, t := range stmt.targets {
				if t != nil && t.kind == pyExprName && t.strVal == "__test__" {
					optedOut = stmt.value != nil && stmt.value.kind == pyExprBoolFalse
					break
				}
			}
		case pyStmtAnnAssign:
			if len(stmt.targets) == 1 &&
				stmt.targets[0] != nil &&
				stmt.targets[0].kind == pyExprName &&
				stmt.targets[0].strVal == "__test__" &&
				stmt.value != nil {
				optedOut = stmt.value.kind == pyExprBoolFalse
			}
		}
	}
	return optedOut
}

type pyDiscoveredTest struct {
	name string
	node *pyStmt
}

func pyIterTests(stmts []*pyStmt) ([]pyDiscoveredTest, bool) {
	var found []pyDiscoveredTest
	knownTestCaseNames := make(map[string]bool, len(pyTestCaseBaseNames)+4)
	for k := range pyTestCaseBaseNames {
		knownTestCaseNames[k] = true
	}
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()

	type walkFrame struct {
		body  []*pyStmt
		idx   int
		scope *ScopeNode
	}
	stack := []walkFrame{{body: stmts}}
	for len(stack) > 0 {
		frame := &stack[len(stack)-1]
		if frame.idx >= len(frame.body) {
			stack = stack[:len(stack)-1]
			continue
		}
		stmt := frame.body[frame.idx]
		frame.idx++
		if stmt == nil {
			continue
		}
		switch stmt.kind {
		case pyStmtFuncDef:
			if strings.HasPrefix(stmt.name, "test_") {
				var qual string
				if frame.scope != nil {
					if !budget.ReserveQualified(frame.scope.JoinedLen(1), 1, len(stmt.name)) {
						return nil, false
					}
					qual = frame.scope.JoinCached(".", prefixCache) + "." + stmt.name
				} else {
					if !budget.Reserve(len(stmt.name)) {
						return nil, false
					}
					qual = stmt.name
				}
				found = append(found, pyDiscoveredTest{name: qual, node: stmt})
			}
		case pyStmtClassDef:
			isTC := pyIsTestCaseSubclass(stmt, knownTestCaseNames)
			if isTC {
				knownTestCaseNames[stmt.name] = true
			}
			if pyClassOptedOutOfTests(stmt) {
				continue
			}
			if strings.HasPrefix(stmt.name, "Test") || isTC {
				stack = append(stack, walkFrame{
					body:  stmt.body,
					scope: PushScope(frame.scope, stmt.name),
				})
			}
		}
	}
	return found, true
}

// DiscoverPythonTests extracts top-level test_* functions and Test* /
// unittest.TestCase (including nested) methods from the Python file at path.
func DiscoverPythonTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverPythonTestsSource(source), nil
}

// DiscoverPythonTestsSource extracts top-level test_* functions and Test* /
// unittest.TestCase (including nested) methods from Python source text.
func DiscoverPythonTestsSource(source string) DiscoveredFileTests {
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   "Python syntax error: " + parseErr,
		}
	}
	discovered, ok := pyIterTests(stmts)
	if !ok {
		return ExceededOutputBudgetResult()
	}
	names := make([]string, 0, len(discovered))
	for _, item := range discovered {
		names = append(names, item.name)
	}
	return DiscoveredFileTests{LiteralTests: names}
}

// --- Pure-Go Python Doc-Reader Scanner ---

var (
	pyTmpAnchors = map[string]bool{
		"tmp_path":         true,
		"tmpdir":           true,
		"tmp_path_factory": true,
		"temp_dir":         true,
		"tempdir":          true,
	}
	pyTmpCallNames = map[string]bool{
		"TemporaryDirectory": true,
		"mkdtemp":            true,
	}
	pyOpenCalls = map[string]bool{
		"open": true,
	}
	pyReadMethods = map[string]bool{
		"read_text":  true,
		"read_bytes": true,
		"open":       true,
	}
)

func pyWalkExpr(expr *pyExpr, visit func(*pyExpr) bool) {
	if expr == nil {
		return
	}
	stack := []*pyExpr{expr}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		if !visit(cur) {
			continue
		}
		for i := len(cur.kwargs) - 1; i >= 0; i-- {
			if cur.kwargs[i].val != nil {
				stack = append(stack, cur.kwargs[i].val)
			}
		}
		for i := len(cur.args) - 1; i >= 0; i-- {
			if cur.args[i] != nil {
				stack = append(stack, cur.args[i])
			}
		}
		if cur.right != nil {
			stack = append(stack, cur.right)
		}
		if cur.left != nil {
			stack = append(stack, cur.left)
		}
	}
}

func pyWalkStmt(stmt *pyStmt, visitStmt func(*pyStmt), visitExpr func(*pyExpr)) {
	if stmt == nil {
		return
	}
	var walkAll func(*pyExpr)
	if visitExpr != nil {
		walkAll = func(e *pyExpr) {
			pyWalkExpr(e, func(sub *pyExpr) bool {
				visitExpr(sub)
				return true
			})
		}
	}
	stack := []*pyStmt{stmt}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		if visitStmt != nil {
			visitStmt(cur)
		}
		if walkAll != nil {
			for _, t := range cur.targets {
				walkAll(t)
			}
			if cur.value != nil {
				walkAll(cur.value)
			}
			for _, item := range cur.withItems {
				walkAll(item.ctxExpr)
				walkAll(item.optVars)
			}
			for _, e := range cur.exprs {
				walkAll(e)
			}
		}
		for i := len(cur.body) - 1; i >= 0; i-- {
			if cur.body[i] != nil {
				stack = append(stack, cur.body[i])
			}
		}
	}
}

func pyNodeIsDirectTmpAnchor(sub *pyExpr, tmpVars map[string]bool) bool {
	if sub == nil {
		return false
	}
	if sub.kind == pyExprName && tmpVars[sub.strVal] {
		return true
	}
	if sub.kind == pyExprCall && sub.left != nil {
		if (sub.left.kind == pyExprName || sub.left.kind == pyExprAttr) && pyTmpCallNames[sub.left.strVal] {
			return true
		}
	}
	return false
}

// pyExprUsesTmpAnchorCached reports whether root or any descendant references a
// tmp_path/tmpdir/pytest fixture variable or TemporaryDirectory/mkdtemp call.
// When cache is non-nil (for an immutable tmpVars map), it runs an iterative
// 2-phase post-order traversal that memoizes every visited *pyExpr bottom-up so
// repeated queries across chained postfix calls visit each AST node at most once.
func pyExprUsesTmpAnchorCached(root *pyExpr, tmpVars map[string]bool, cache map[*pyExpr]bool) bool {
	if root == nil {
		return false
	}
	if cache == nil {
		stack := []*pyExpr{root}
		for len(stack) > 0 {
			sub := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if sub == nil {
				continue
			}
			if pyNodeIsDirectTmpAnchor(sub, tmpVars) {
				return true
			}
			for i := len(sub.kwargs) - 1; i >= 0; i-- {
				if sub.kwargs[i].val != nil {
					stack = append(stack, sub.kwargs[i].val)
				}
			}
			for i := len(sub.args) - 1; i >= 0; i-- {
				if sub.args[i] != nil {
					stack = append(stack, sub.args[i])
				}
			}
			if sub.right != nil {
				stack = append(stack, sub.right)
			}
			if sub.left != nil {
				stack = append(stack, sub.left)
			}
		}
		return false
	}

	if res, ok := cache[root]; ok {
		return res
	}

	type frame struct {
		node     *pyExpr
		expanded bool
	}
	stack := []frame{{node: root}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		sub := top.node
		if sub == nil {
			continue
		}
		if _, ok := cache[sub]; ok {
			continue
		}
		if !top.expanded {
			if pyNodeIsDirectTmpAnchor(sub, tmpVars) {
				cache[sub] = true
				continue
			}
			stack = append(stack, frame{node: sub, expanded: true})
			for i := len(sub.kwargs) - 1; i >= 0; i-- {
				if child := sub.kwargs[i].val; child != nil {
					if _, ok := cache[child]; !ok {
						stack = append(stack, frame{node: child})
					}
				}
			}
			for i := len(sub.args) - 1; i >= 0; i-- {
				if child := sub.args[i]; child != nil {
					if _, ok := cache[child]; !ok {
						stack = append(stack, frame{node: child})
					}
				}
			}
			if sub.right != nil {
				if _, ok := cache[sub.right]; !ok {
					stack = append(stack, frame{node: sub.right})
				}
			}
			if sub.left != nil {
				if _, ok := cache[sub.left]; !ok {
					stack = append(stack, frame{node: sub.left})
				}
			}
			continue
		}

		usesTmp := false
		if sub.left != nil && cache[sub.left] {
			usesTmp = true
		}
		if !usesTmp && sub.right != nil && cache[sub.right] {
			usesTmp = true
		}
		if !usesTmp {
			for _, arg := range sub.args {
				if arg != nil && cache[arg] {
					usesTmp = true
					break
				}
			}
		}
		if !usesTmp {
			for _, kw := range sub.kwargs {
				if kw.val != nil && cache[kw.val] {
					usesTmp = true
					break
				}
			}
		}
		cache[sub] = usesTmp
	}

	return cache[root]
}

func pyExtractTargetNames(target *pyExpr) []string {
	if target == nil {
		return nil
	}
	var names []string
	stack := []*pyExpr{target}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		switch cur.kind {
		case pyExprName:
			names = append(names, cur.strVal)
		case pyExprSeq:
			for i := len(cur.args) - 1; i >= 0; i-- {
				if cur.args[i] != nil {
					stack = append(stack, cur.args[i])
				}
			}
		case pyExprStarred:
			if cur.left != nil {
				stack = append(stack, cur.left)
			}
		}
	}
	return names
}

type pyAssignment struct {
	names   []string
	nameSet map[string]struct{}
	val     *pyExpr
}

func (a *pyAssignment) addName(name string) {
	if len(a.names) == 0 {
		a.names = append(a.names, name)
		return
	}
	if a.nameSet == nil {
		if a.names[0] == name {
			return
		}
		a.nameSet = map[string]struct{}{a.names[0]: {}}
	}
	if _, exists := a.nameSet[name]; exists {
		return
	}
	a.nameSet[name] = struct{}{}
	a.names = append(a.names, name)
}

func pyCollectTargetAssignments(target, value *pyExpr, out *[]pyAssignment, valToIdx map[*pyExpr]int) {
	if target == nil || value == nil {
		return
	}
	type pair struct {
		t *pyExpr
		v *pyExpr
	}
	stack := []pair{{t: target, v: value}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.t == nil || cur.v == nil {
			continue
		}
		if cur.t.kind == pyExprSeq && cur.v.kind == pyExprSeq && len(cur.t.args) == len(cur.v.args) {
			hasStarred := false
			for _, e := range cur.t.args {
				if e != nil && e.kind == pyExprStarred {
					hasStarred = true
					break
				}
			}
			if !hasStarred {
				for i := len(cur.t.args) - 1; i >= 0; i-- {
					stack = append(stack, pair{t: cur.t.args[i], v: cur.v.args[i]})
				}
				continue
			}
		}
		names := pyExtractTargetNames(cur.t)
		if len(names) > 0 {
			idx, exists := valToIdx[cur.v]
			if !exists {
				idx = len(*out)
				valToIdx[cur.v] = idx
				*out = append(*out, pyAssignment{val: cur.v})
			}
			a := &(*out)[idx]
			for _, name := range names {
				a.addName(name)
			}
		}
	}
}

func pyIsPathCtor(callee *pyExpr) bool {
	if callee == nil {
		return false
	}
	if callee.kind == pyExprName && callee.strVal == "Path" {
		return true
	}
	return callee.kind == pyExprAttr && callee.strVal == "Path" &&
		callee.left != nil && callee.left.kind == pyExprName && callee.left.strVal == "pathlib"
}

func pyIsOSPathJoin(callee *pyExpr) bool {
	if callee == nil || callee.kind != pyExprAttr || callee.strVal != "join" || callee.left == nil {
		return false
	}
	return callee.left.kind == pyExprAttr && callee.left.strVal == "path" &&
		callee.left.left != nil && callee.left.left.kind == pyExprName && callee.left.left.strVal == "os"
}

func pyPathLiteralParts(expr *pyExpr) []string {
	if expr == nil {
		return nil
	}
	var parts []string
	stack := []*pyExpr{expr}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		switch cur.kind {
		case pyExprString:
			parts = append(parts, cur.strVal)
		case pyExprDiv:
			if cur.right != nil {
				stack = append(stack, cur.right)
			}
			if cur.left != nil {
				stack = append(stack, cur.left)
			}
		case pyExprCall:
			if pyIsPathCtor(cur.left) || pyIsOSPathJoin(cur.left) {
				for i := len(cur.args) - 1; i >= 0; i-- {
					if cur.args[i] != nil {
						stack = append(stack, cur.args[i])
					}
				}
			}
		}
	}
	return parts
}

func pyExtractLeafDocRef(expr *pyExpr, localDocVars, moduleDocVars map[string]string, tmpVars map[string]bool, relFile string) string {
	if expr == nil {
		return ""
	}
	switch expr.kind {
	case pyExprString:
		if LooksLikeDocRefForFile(expr.strVal, relFile) {
			return expr.strVal
		}
		return ""
	case pyExprName:
		if localDocVars != nil {
			if ref, ok := localDocVars[expr.strVal]; ok {
				return ref
			}
		}
		if moduleDocVars != nil && !tmpVars[expr.strVal] {
			return moduleDocVars[expr.strVal]
		}
		return ""
	case pyExprCall:
		if pyIsPathCtor(expr.left) || pyIsOSPathJoin(expr.left) {
			parts := pyPathLiteralParts(expr)
			if len(parts) > 0 {
				combined := strings.Join(parts, "/")
				if LooksLikeDocRefForFile(combined, relFile) {
					return combined
				}
			}
		}
		if expr.left != nil && expr.left.kind == pyExprAttr && expr.left.strVal == "joinpath" {
			parts := pyPathLiteralParts(expr.left.left)
			for _, arg := range expr.args {
				if arg != nil && arg.kind == pyExprString {
					parts = append(parts, arg.strVal)
				}
			}
			combined := strings.Join(parts, "/")
			if LooksLikeDocRefForFile(combined, relFile) {
				return combined
			}
		}
	}
	return ""
}

// pyExtractDocRefNoTmpCheck iteratively extracts a doc ref from expr assuming
// the caller has already verified expr does not reference any tmp anchor.
func pyExtractDocRefNoTmpCheck(expr *pyExpr, localDocVars, moduleDocVars map[string]string, tmpVars map[string]bool, relFile string) string {
	if expr == nil {
		return ""
	}
	if expr.kind != pyExprDiv {
		return pyExtractLeafDocRef(expr, localDocVars, moduleDocVars, tmpVars, relFile)
	}
	allParts := pyPathLiteralParts(expr)
	if len(allParts) >= 2 {
		combined := strings.Join(allParts, "/")
		if hasSyntheticFixtureSegment(strings.ToLower(strings.ReplaceAll(combined, `\`, "/"))) {
			return ""
		}
		if LooksLikeDocRef(combined) {
			if isSelfTestFileRef(combined, relFile) {
				return ""
			}
			return combined
		}
	}
	var chain []*pyExpr
	cur := expr
	for cur != nil && cur.kind == pyExprDiv {
		chain = append(chain, cur)
		cur = cur.right
	}
	if ref := pyExtractLeafDocRef(cur, localDocVars, moduleDocVars, tmpVars, relFile); ref != "" {
		return ref
	}
	for i := len(chain) - 1; i >= 0; i-- {
		d := chain[i]
		if d.right != nil && d.right.kind == pyExprString {
			leftParts := pyPathLiteralParts(d.left)
			combined := d.right.strVal
			if len(leftParts) > 0 {
				combined = strings.Join(append(leftParts, d.right.strVal), "/")
			}
			if LooksLikeDocRefForFile(combined, relFile) {
				return combined
			}
		}
	}
	return ""
}

// pyExtractDocRefAndDep returns either a direct literal doc ref or the single
// variable name on which expr depends for doc-ref resolution (assuming expr is
// already known not to reference any tmp anchor).
func pyExtractDocRefAndDep(expr *pyExpr, relFile string) (directRef, depVar string) {
	if expr == nil {
		return "", ""
	}
	cur := expr
	for cur != nil && cur.kind == pyExprDiv {
		cur = cur.right
	}
	if cur != nil && cur.kind == pyExprName {
		return "", cur.strVal
	}
	return pyExtractDocRefNoTmpCheck(expr, nil, nil, nil, relFile), ""
}

func pyExtractDocRefLayeredCached(expr *pyExpr, localDocVars, moduleDocVars map[string]string, tmpVars map[string]bool, tmpCache map[*pyExpr]bool, relFile string) string {
	if expr == nil || pyExprUsesTmpAnchorCached(expr, tmpVars, tmpCache) {
		return ""
	}
	return pyExtractDocRefNoTmpCheck(expr, localDocVars, moduleDocVars, tmpVars, relFile)
}

func pyExtractDocRefCached(expr *pyExpr, docVars map[string]string, tmpVars map[string]bool, tmpCache map[*pyExpr]bool, relFile string) string {
	return pyExtractDocRefLayeredCached(expr, docVars, nil, tmpVars, tmpCache, relFile)
}

func pyGetOpenTargetArg(call *pyExpr) *pyExpr {
	if len(call.args) > 0 {
		return call.args[0]
	}
	for _, kw := range call.kwargs {
		if kw.name == "file" || kw.name == "filename" {
			return kw.val
		}
	}
	return nil
}

func pyScanFunctionForDocReaders(
	relFile string,
	testName string,
	funcNode *pyStmt,
	moduleDocVars map[string]string,
) []DocReaderFinding {
	tmpVars := make(map[string]bool, len(pyTmpAnchors)+len(funcNode.params))
	for k := range pyTmpAnchors {
		tmpVars[k] = true
	}
	for _, pName := range funcNode.params {
		tmpVars[pName] = true
	}

	var assignments []pyAssignment
	valToIdx := make(map[*pyExpr]int)
	pyWalkStmt(funcNode, func(s *pyStmt) {
		switch s.kind {
		case pyStmtAssign:
			for _, t := range s.targets {
				pyCollectTargetAssignments(t, s.value, &assignments, valToIdx)
			}
		case pyStmtAnnAssign:
			if len(s.targets) == 1 && s.value != nil {
				pyCollectTargetAssignments(s.targets[0], s.value, &assignments, valToIdx)
			}
		case pyStmtWith:
			for _, item := range s.withItems {
				if item.optVars != nil {
					pyCollectTargetAssignments(item.optVars, item.ctxExpr, &assignments, valToIdx)
				}
			}
		}
	}, nil)

	// Strictly monotonic O(A + E) worklist propagation for variables derived from
	// tmp_path / tmpdir / pytest fixtures.
	taintedAssign := make([]bool, len(assignments))
	tmpDeps := make(map[string][]int)
	var tmpQueue []string

	for idx, a := range assignments {
		if a.val == nil {
			continue
		}
		directTmp := false
		var referenced []string
		var seenDep map[string]struct{}
		pyWalkExpr(a.val, func(sub *pyExpr) bool {
			if directTmp {
				return false
			}
			if sub.kind == pyExprName {
				if tmpVars[sub.strVal] {
					directTmp = true
				} else if len(referenced) == 0 {
					referenced = append(referenced, sub.strVal)
				} else if seenDep == nil {
					if referenced[0] != sub.strVal {
						seenDep = map[string]struct{}{
							referenced[0]: {},
							sub.strVal:    {},
						}
						referenced = append(referenced, sub.strVal)
					}
				} else if _, dup := seenDep[sub.strVal]; !dup {
					seenDep[sub.strVal] = struct{}{}
					referenced = append(referenced, sub.strVal)
				}
			} else if sub.kind == pyExprCall && sub.left != nil {
				if (sub.left.kind == pyExprName || sub.left.kind == pyExprAttr) && pyTmpCallNames[sub.left.strVal] {
					directTmp = true
				}
			}
			return !directTmp
		})
		if directTmp {
			taintedAssign[idx] = true
			for _, name := range a.names {
				if !tmpVars[name] {
					tmpVars[name] = true
					tmpQueue = append(tmpQueue, name)
				}
			}
			continue
		}
		for _, dep := range referenced {
			tmpDeps[dep] = append(tmpDeps[dep], idx)
		}
	}

	for head := 0; head < len(tmpQueue); head++ {
		src := tmpQueue[head]
		for _, idx := range tmpDeps[src] {
			if taintedAssign[idx] {
				continue
			}
			taintedAssign[idx] = true
			for _, name := range assignments[idx].names {
				if !tmpVars[name] {
					tmpVars[name] = true
					tmpQueue = append(tmpQueue, name)
				}
			}
		}
	}

	// Strictly monotonic O(A + E) worklist propagation for docVars without
	// cloning moduleDocVars per function: localDocVars stores local/propagated
	// bindings (overriding moduleDocVars once without oscillation), and
	// read-call resolution falls back to moduleDocVars for non-tmp names.
	localDocVars := make(map[string]string)
	docDeps := make(map[string][]int)
	var docQueue []string

	for idx, a := range assignments {
		if taintedAssign[idx] || a.val == nil {
			continue
		}
		directRef, depVar := pyExtractDocRefAndDep(a.val, relFile)
		if directRef != "" {
			for _, name := range a.names {
				if !tmpVars[name] {
					if _, set := localDocVars[name]; !set {
						localDocVars[name] = directRef
						docQueue = append(docQueue, name)
					}
				}
			}
		} else if depVar != "" && !tmpVars[depVar] {
			docDeps[depVar] = append(docDeps[depVar], idx)
		}
	}

	propagateDocQueue := func(queue []string) {
		for head := 0; head < len(queue); head++ {
			src := queue[head]
			ref, ok := localDocVars[src]
			if !ok && !tmpVars[src] {
				ref = moduleDocVars[src]
			}
			if ref == "" {
				continue
			}
			for _, idx := range docDeps[src] {
				for _, name := range assignments[idx].names {
					if !tmpVars[name] {
						if _, set := localDocVars[name]; !set {
							localDocVars[name] = ref
							queue = append(queue, name)
						}
					}
				}
			}
		}
	}

	// Phase 1: propagate local bindings first (so local chains override moduleDocVars).
	propagateDocQueue(docQueue)

	// Phase 2: propagate only moduleDocVars keys actually referenced by docDeps in this function.
	var modQueue []string
	for k := range docDeps {
		if _, isLocal := localDocVars[k]; !isLocal && !tmpVars[k] {
			if ref, isMod := moduleDocVars[k]; isMod && ref != "" {
				modQueue = append(modQueue, k)
			}
		}
	}
	slices.Sort(modQueue)
	propagateDocQueue(modQueue)

	var findings []DocReaderFinding
	seenLines := make(map[int]bool)
	// tmpVars is completely immutable after propagation above, so memoize
	// pyExprUsesTmpAnchorCached bottom-up across the entire call-scanning pass.
	tmpAnchorCache := make(map[*pyExpr]bool)

	pyWalkStmt(funcNode, nil, func(e *pyExpr) {
		if e.kind != pyExprCall || e.left == nil {
			return
		}
		docRef := ""
		// open(<doc_ref>, ...) / open(file=<doc_ref>, ...)
		if e.left.kind == pyExprName && pyOpenCalls[e.left.strVal] {
			if targetArg := pyGetOpenTargetArg(e); targetArg != nil {
				docRef = pyExtractDocRefLayeredCached(targetArg, localDocVars, moduleDocVars, tmpVars, tmpAnchorCache, relFile)
			}
		} else if e.left.kind == pyExprAttr && e.left.strVal == "open" &&
			e.left.left != nil && e.left.left.kind == pyExprName &&
			(e.left.left.strVal == "io" || e.left.left.strVal == "codecs") {
			if targetArg := pyGetOpenTargetArg(e); targetArg != nil {
				docRef = pyExtractDocRefLayeredCached(targetArg, localDocVars, moduleDocVars, tmpVars, tmpAnchorCache, relFile)
			}
		} else if e.left.kind == pyExprAttr && pyReadMethods[e.left.strVal] {
			// <doc_ref>.read_text() / .read_bytes() / .open()
			docRef = pyExtractDocRefLayeredCached(e.left.left, localDocVars, moduleDocVars, tmpVars, tmpAnchorCache, relFile)
		}

		if docRef != "" && !seenLines[e.line] {
			seenLines[e.line] = true
			findings = append(findings, DocReaderFinding{
				File:     relFile,
				TestName: testName,
				Line:     e.line,
				DocRef:   docRef,
				Language: "Python",
			})
		}
	})

	return findings
}

func pyScanParsedWithTests(stmts []*pyStmt, discovered []pyDiscoveredTest, relFile string) []DocReaderFinding {
	moduleDocVars := make(map[string]string)
	moduleTmpCache := make(map[*pyExpr]bool)
	for _, stmt := range stmts {
		if stmt.kind == pyStmtAssign {
			ref := pyExtractDocRefCached(stmt.value, moduleDocVars, pyTmpAnchors, moduleTmpCache, relFile)
			if ref != "" {
				for _, t := range stmt.targets {
					if t != nil && t.kind == pyExprName {
						moduleDocVars[t.strVal] = ref
					}
				}
			}
		}
	}

	findings := []DocReaderFinding{}
	for _, item := range discovered {
		findings = append(findings, pyScanFunctionForDocReaders(relFile, item.name, item.node, moduleDocVars)...)
	}
	return findings
}

func pyScanParsedForDocReaders(stmts []*pyStmt, relFile string) ([]DocReaderFinding, error) {
	discovered, ok := pyIterTests(stmts)
	if !ok {
		return nil, errors.New(DiscoveredOutputBudgetError)
	}
	return pyScanParsedWithTests(stmts, discovered, relFile), nil
}

// DiscoverAndScanPythonSource parses Python source text ONCE and runs both
// static test discovery and AST-based doc-reader scanning on the same AST.
// On syntax error, it returns DiscoveredFileTests with ParseError populated,
// an empty findings slice, and a non-nil error matching ScanPythonFileForDocReaders.
func DiscoverAndScanPythonSource(source, relFile string) (DiscoveredFileTests, []DocReaderFinding, error) {
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		msg := "Python syntax error: " + parseErr
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   msg,
		}, []DocReaderFinding{}, fmt.Errorf("%s", msg)
	}
	discovered, ok := pyIterTests(stmts)
	if !ok {
		return ExceededOutputBudgetResult(), []DocReaderFinding{}, nil
	}
	names := make([]string, 0, len(discovered))
	for _, item := range discovered {
		names = append(names, item.name)
	}
	findings := pyScanParsedWithTests(stmts, discovered, relFile)
	return DiscoveredFileTests{LiteralTests: names}, findings, nil
}

// ScanPythonFileForDocReaders scans a Python test file for reads of repository
// Markdown docs using a pure-Go Python parser (zero Python runtime dependency).
func ScanPythonFileForDocReaders(path, relFile string) ([]DocReaderFinding, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return nil, err
	}
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		return nil, fmt.Errorf("Python syntax error: %s", parseErr)
	}
	return pyScanParsedForDocReaders(stmts, relFile)
}

// ScanPythonSourceForDocReaders scans Python source text for reads of
// repository Markdown docs. Returns an empty slice if source has syntax errors
// or exceeds the discovered test output budget.
func ScanPythonSourceForDocReaders(source, relFile string) []DocReaderFinding {
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		return []DocReaderFinding{}
	}
	findings, err := pyScanParsedForDocReaders(stmts, relFile)
	if err != nil {
		return []DocReaderFinding{}
	}
	return findings
}
