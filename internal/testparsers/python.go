package testparsers

import (
	"fmt"
	"path/filepath"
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

type pyToken struct {
	kind  int
	value string
	line  int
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
				if v, err := strconv.ParseUint(raw[i+2:i+4], 16, 32); err == nil {
					out.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			out.WriteString(`\x`)
			i += 2
		case 'u':
			if i+6 <= n {
				if v, err := strconv.ParseUint(raw[i+2:i+6], 16, 32); err == nil {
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

// pyScanFStringExpr scans inside a `{ ... }` expression within a Python f-string,
// starting immediately after `{`. Returns the index immediately after the matching `}`,
// newlines encountered, and any syntax error.
func pyScanFStringExpr(s string, start int) (int, int, string) {
	n := len(s)
	j := start
	depth := 1
	newlines := 0
	for j < n && depth > 0 {
		ch := s[j]
		if ch == '\n' {
			newlines++
			j++
			continue
		}
		if ch == '#' {
			relNL := strings.IndexByte(s[j+1:], '\n')
			if relNL == -1 {
				return n, newlines, "unterminated f-string expression"
			}
			newlines++
			j = j + 1 + relNL + 1
			continue
		}
		if pLen, isRaw, _, isF, ok := pyMatchStringPrefix(s, j); ok {
			endPos, _, nl, errMsg := pyScanStringLiteral(s, j+pLen, isRaw, isF)
			if errMsg != "" {
				return endPos, newlines + nl, errMsg
			}
			newlines += nl
			j = endPos
			continue
		}
		if ch == '{' {
			depth++
			j++
			continue
		}
		if ch == '}' {
			depth--
			j++
			continue
		}
		j++
	}
	if depth != 0 {
		return n, newlines, "unterminated f-string expression"
	}
	return j, newlines, ""
}

// pyScanStringLiteral scans a single- or triple-quoted Python string starting at
// quoteStart (the index of the opening `'` or `"`). Returns (endPos, rawBody, newlines, errMsg).
func pyScanStringLiteral(s string, quoteStart int, isRaw, isFString bool) (int, string, int, string) {
	n := len(s)
	quote := s[quoteStart]
	triple := quoteStart+2 < n && s[quoteStart+1] == quote && s[quoteStart+2] == quote

	if triple {
		j := quoteStart + 3
		newlines := 0
		for j < n {
			c := s[j]
			if c == '\\' {
				if j+1 < n && s[j+1] == '\n' {
					newlines++
				}
				j = pyNextRuneEnd(s, j+1)
				continue
			}
			if isFString && c == '{' {
				if j+1 < n && s[j+1] == '{' {
					j += 2
					continue
				}
				nextPos, nl, errMsg := pyScanFStringExpr(s, j+1)
				if errMsg != "" {
					return nextPos, "", newlines + nl, errMsg
				}
				newlines += nl
				j = nextPos
				continue
			}
			if c == quote && j+2 < n && s[j+1] == quote && s[j+2] == quote {
				return j + 3, s[quoteStart+3 : j], newlines, ""
			}
			if c == '\n' {
				newlines++
			}
			j++
		}
		return n, "", newlines, "unterminated triple-quoted string literal"
	}

	j := quoteStart + 1
	newlines := 0
	for j < n {
		c := s[j]
		if c == '\\' {
			if j+1 < n && s[j+1] == '\n' {
				newlines++
			}
			j = pyNextRuneEnd(s, j+1)
			continue
		}
		if isFString && c == '{' {
			if j+1 < n && s[j+1] == '{' {
				j += 2
				continue
			}
			nextPos, nl, errMsg := pyScanFStringExpr(s, j+1)
			if errMsg != "" {
				return nextPos, "", newlines + nl, errMsg
			}
			newlines += nl
			j = nextPos
			continue
		}
		if c == quote {
			return j + 1, s[quoteStart+1 : j], newlines, ""
		}
		if c == '\n' {
			return j, "", newlines, "unterminated string literal"
		}
		j++
	}
	_ = isRaw
	return n, "", newlines, "unterminated string literal"
}

func pyLex(source string) ([]pyToken, string) {
	source = normalizeTestSource(source)
	n := len(source)
	var tokens []pyToken
	line := 1
	atLineStart := true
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

	i := 0
	for i < n {
		if atLineStart && len(delimStack) == 0 {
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
			if len(delimStack) == 0 {
				emitNewlineIfNeeded(line)
				atLineStart = true
			}
			line++
			i++
			continue
		}

		// String literal (with optional prefix)
		if pLen, isRaw, isBytes, isFString, ok := pyMatchStringPrefix(source, i); ok {
			startLine := line
			endPos, rawBody, nl, errMsg := pyScanStringLiteral(source, i+pLen, isRaw, isFString)
			if errMsg != "" {
				return nil, fmt.Sprintf("line %d: %s", startLine, errMsg)
			}
			line += nl
			switch {
			case isBytes:
				tokens = append(tokens, pyToken{kind: pyTokBytes, value: rawBody, line: startLine})
			case isFString:
				tokens = append(tokens, pyToken{kind: pyTokFString, value: rawBody, line: startLine})
			default:
				val := rawBody
				if !isRaw {
					val = pyDecodeStringEscapes(rawBody)
				}
				tokens = append(tokens, pyToken{kind: pyTokString, value: val, line: startLine})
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

	emitNewlineIfNeeded(line)
	for len(indentStack) > 1 {
		indentStack = indentStack[:len(indentStack)-1]
		tokens = append(tokens, pyToken{kind: pyTokDedent, line: line})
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
	tokens []pyToken
	pos    int
	err    string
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
			if p.lineHasTopLevelColon() {
				return []*pyStmt{p.parseGenericCompoundStmt()}
			}
		}
	}

	return p.parseSimpleStmtLine()
}

func (p *pyParser) lineHasTopLevelColon() bool {
	depth := 0
	for i := p.pos; i < len(p.tokens); i++ {
		tk := p.tokens[i]
		if tk.kind == pyTokNewline || tk.kind == pyTokEOF {
			return false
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
					// Must be followed by NEWLINE or inline statement, not `:=` or type annotation followed by `=`
					// Check if it's the last colon before newline (soft-keyword match/case header)
					return true
				}
			case "=":
				if depth == 0 {
					return false
				}
			}
		}
	}
	return false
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
	expectParam := false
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
			expectParam = false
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
			expectParam = false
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
		expectParam = false
		if p.matchPunct(",") {
			expectParam = true
			continue
		}
		break
	}
	_ = expectParam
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

	body := p.parseSuite()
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

	body := p.parseSuite()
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
					if sawCommaAtDepth1 && i+1 < len(p.tokens) &&
						p.tokens[i+1].kind == pyTokPunct && p.tokens[i+1].value == ":" {
						return true
					}
					return false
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

	body := p.parseSuite()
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
	// Consume header tokens/expressions up to top-level `:`
	for !p.isPunct(":") && p.peek().kind != pyTokNewline && p.peek().kind != pyTokEOF && p.err == "" {
		if kwTok.value == "except" && p.matchPunct("*") {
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
	body := p.parseSuite()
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
	var subs []*pyExpr
	depth := 1
	for depth > 0 && p.peek().kind != pyTokEOF {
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
		var subs []*pyExpr
		for !p.isPunct(":") && p.peek().kind != pyTokEOF && p.peek().kind != pyTokNewline {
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
	// Inline ternary `a if cond else b` (do NOT consume `if` in comprehensions where `else` doesn't follow)
	if p.isIdent("if") {
		saved := p.pos
		p.advance()
		cond := p.parseOr()
		if p.matchIdent("else") {
			elseExpr := p.parseSingleExpr()
			subs := []*pyExpr{expr}
			if cond != nil {
				subs = append(subs, cond)
			}
			if elseExpr != nil {
				subs = append(subs, elseExpr)
			}
			return &pyExpr{kind: pyExprOther, line: expr.line, args: subs}
		}
		// Not a ternary (likely a comprehension `if` clause); rewind!
		p.pos = saved
	}
	return expr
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
	if p.isIdent("not") {
		tok := p.advance()
		inner := p.parseNot()
		var subs []*pyExpr
		if inner != nil {
			subs = append(subs, inner)
		}
		return &pyExpr{kind: pyExprOther, line: tok.line, args: subs}
	}
	return p.parseComparison()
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
	tk := p.peek()
	if tk.kind == pyTokPunct && (tk.value == "+" || tk.value == "-" || tk.value == "~") {
		p.advance()
		inner := p.parseUnary()
		var subs []*pyExpr
		if inner != nil {
			subs = append(subs, inner)
		}
		return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
	}
	if tk.kind == pyTokIdent && tk.value == "await" {
		p.advance()
		inner := p.parseUnary()
		var subs []*pyExpr
		if inner != nil {
			subs = append(subs, inner)
		}
		return &pyExpr{kind: pyExprOther, line: tk.line, args: subs}
	}
	return p.parsePower()
}

func (p *pyParser) parsePower() *pyExpr {
	left := p.parsePostfix()
	if left == nil {
		return nil
	}
	if p.matchPunct("**") {
		right := p.parseUnary()
		subs := []*pyExpr{left}
		if right != nil {
			subs = append(subs, right)
		}
		return &pyExpr{kind: pyExprOther, line: left.line, args: subs}
	}
	return left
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
			p.advance()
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
			expr = &pyExpr{kind: pyExprCall, line: expr.line, left: expr, args: args, kwargs: kwargs}
			continue
		}
		if p.isPunct("[") {
			p.advance()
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
		// If concatenated with an f-string, result is no longer a plain Constant(str).
		var sb strings.Builder
		sb.WriteString(tk.value)
		mixedFString := false
		for p.peek().kind == pyTokString || p.peek().kind == pyTokFString {
			nxt := p.advance()
			if nxt.kind == pyTokFString {
				mixedFString = true
			} else {
				sb.WriteString(nxt.value)
			}
		}
		if mixedFString {
			return &pyExpr{kind: pyExprOther, line: tk.line}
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
		for p.peek().kind == pyTokString || p.peek().kind == pyTokFString {
			p.advance()
		}
		return &pyExpr{kind: pyExprOther, line: tk.line}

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
			for p.matchPunct(",") {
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
			for p.matchPunct(",") {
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

func pyParseSource(source string) ([]*pyStmt, string) {
	tokens, lexErr := pyLex(source)
	if lexErr != "" {
		return nil, lexErr
	}
	parser := &pyParser{tokens: tokens}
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

func pyIterTests(stmts []*pyStmt) []pyDiscoveredTest {
	var found []pyDiscoveredTest
	knownTestCaseNames := make(map[string]bool, len(pyTestCaseBaseNames)+4)
	for k := range pyTestCaseBaseNames {
		knownTestCaseNames[k] = true
	}

	var walkBody func(body []*pyStmt, classPrefix []string)
	walkBody = func(body []*pyStmt, classPrefix []string) {
		for _, stmt := range body {
			switch stmt.kind {
			case pyStmtFuncDef:
				if strings.HasPrefix(stmt.name, "test_") {
					qual := stmt.name
					if len(classPrefix) > 0 {
						parts := make([]string, 0, len(classPrefix)+1)
						parts = append(parts, classPrefix...)
						parts = append(parts, stmt.name)
						qual = strings.Join(parts, ".")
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
					nextPrefix := make([]string, 0, len(classPrefix)+1)
					nextPrefix = append(nextPrefix, classPrefix...)
					nextPrefix = append(nextPrefix, stmt.name)
					walkBody(stmt.body, nextPrefix)
				}
			}
		}
	}

	walkBody(stmts, nil)
	return found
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
	discovered := pyIterTests(stmts)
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
	if !visit(expr) {
		return
	}
	pyWalkExpr(expr.left, visit)
	pyWalkExpr(expr.right, visit)
	for _, arg := range expr.args {
		pyWalkExpr(arg, visit)
	}
	for _, kw := range expr.kwargs {
		pyWalkExpr(kw.val, visit)
	}
}

func pyWalkStmt(stmt *pyStmt, visitStmt func(*pyStmt), visitExpr func(*pyExpr)) {
	if stmt == nil {
		return
	}
	if visitStmt != nil {
		visitStmt(stmt)
	}
	if visitExpr != nil {
		for _, t := range stmt.targets {
			pyWalkExpr(t, func(e *pyExpr) bool {
				visitExpr(e)
				return true
			})
		}
		if stmt.value != nil {
			pyWalkExpr(stmt.value, func(e *pyExpr) bool {
				visitExpr(e)
				return true
			})
		}
		for _, item := range stmt.withItems {
			pyWalkExpr(item.ctxExpr, func(e *pyExpr) bool {
				visitExpr(e)
				return true
			})
			pyWalkExpr(item.optVars, func(e *pyExpr) bool {
				visitExpr(e)
				return true
			})
		}
		for _, e := range stmt.exprs {
			pyWalkExpr(e, func(sub *pyExpr) bool {
				visitExpr(sub)
				return true
			})
		}
	}
	for _, child := range stmt.body {
		pyWalkStmt(child, visitStmt, visitExpr)
	}
}

func pyExprUsesTmpAnchor(expr *pyExpr, tmpVars map[string]bool) bool {
	found := false
	pyWalkExpr(expr, func(sub *pyExpr) bool {
		if found {
			return false
		}
		if sub.kind == pyExprName && tmpVars[sub.strVal] {
			found = true
			return false
		}
		if sub.kind == pyExprCall && sub.left != nil {
			if sub.left.kind == pyExprName && pyTmpCallNames[sub.left.strVal] {
				found = true
				return false
			}
			if sub.left.kind == pyExprAttr && pyTmpCallNames[sub.left.strVal] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func pyExtractTargetNames(target *pyExpr) []string {
	if target == nil {
		return nil
	}
	switch target.kind {
	case pyExprName:
		return []string{target.strVal}
	case pyExprSeq:
		var names []string
		for _, elt := range target.args {
			names = append(names, pyExtractTargetNames(elt)...)
		}
		return names
	case pyExprStarred:
		return pyExtractTargetNames(target.left)
	}
	return nil
}

type pyAssignment struct {
	names []string
	val   *pyExpr
}

func pyCollectTargetAssignments(target, value *pyExpr, out *[]pyAssignment) {
	if target == nil || value == nil {
		return
	}
	if target.kind == pyExprSeq && value.kind == pyExprSeq && len(target.args) == len(value.args) {
		hasStarred := false
		for _, e := range target.args {
			if e != nil && e.kind == pyExprStarred {
				hasStarred = true
				break
			}
		}
		if !hasStarred {
			for i := range target.args {
				pyCollectTargetAssignments(target.args[i], value.args[i], out)
			}
			return
		}
	}
	names := pyExtractTargetNames(target)
	if len(names) > 0 {
		*out = append(*out, pyAssignment{names: names, val: value})
	}
}

func pyIsPathCtor(callee *pyExpr) bool {
	if callee == nil {
		return false
	}
	if callee.kind == pyExprName && callee.strVal == "Path" {
		return true
	}
	if callee.kind == pyExprAttr && callee.strVal == "Path" &&
		callee.left != nil && callee.left.kind == pyExprName && callee.left.strVal == "pathlib" {
		return true
	}
	return false
}

func pyIsOSPathJoin(callee *pyExpr) bool {
	if callee == nil || callee.kind != pyExprAttr || callee.strVal != "join" || callee.left == nil {
		return false
	}
	if callee.left.kind == pyExprAttr && callee.left.strVal == "path" &&
		callee.left.left != nil && callee.left.left.kind == pyExprName && callee.left.left.strVal == "os" {
		return true
	}
	return false
}

func pyPathLiteralParts(expr *pyExpr) []string {
	if expr == nil {
		return nil
	}
	switch expr.kind {
	case pyExprString:
		return []string{expr.strVal}
	case pyExprDiv:
		left := pyPathLiteralParts(expr.left)
		right := pyPathLiteralParts(expr.right)
		return append(left, right...)
	case pyExprCall:
		if pyIsPathCtor(expr.left) || pyIsOSPathJoin(expr.left) {
			var parts []string
			for _, arg := range expr.args {
				if arg == nil {
					continue
				}
				if arg.kind == pyExprString {
					parts = append(parts, arg.strVal)
				} else if sub := pyPathLiteralParts(arg); len(sub) > 0 {
					parts = append(parts, sub...)
				}
			}
			return parts
		}
	}
	return nil
}

func pyExtractDocRef(expr *pyExpr, docVars map[string]string, tmpVars map[string]bool) string {
	if expr == nil || pyExprUsesTmpAnchor(expr, tmpVars) {
		return ""
	}
	switch expr.kind {
	case pyExprString:
		if LooksLikeDocRef(expr.strVal) {
			return expr.strVal
		}
		return ""
	case pyExprName:
		return docVars[expr.strVal]
	case pyExprDiv:
		if right := pyExtractDocRef(expr.right, docVars, tmpVars); right != "" {
			return right
		}
		if expr.right != nil && expr.right.kind == pyExprString {
			leftParts := pyPathLiteralParts(expr.left)
			combined := expr.right.strVal
			if len(leftParts) > 0 {
				combined = strings.Join(append(leftParts, expr.right.strVal), "/")
			}
			if LooksLikeDocRef(combined) {
				return combined
			}
		}
		return ""
	case pyExprCall:
		if pyIsPathCtor(expr.left) || pyIsOSPathJoin(expr.left) {
			parts := pyPathLiteralParts(expr)
			if len(parts) > 0 {
				combined := strings.Join(parts, "/")
				if LooksLikeDocRef(combined) {
					return combined
				}
			}
		}
		if expr.left != nil && expr.left.kind == pyExprAttr && expr.left.strVal == "joinpath" {
			if pyExprUsesTmpAnchor(expr.left.left, tmpVars) {
				return ""
			}
			parts := pyPathLiteralParts(expr.left.left)
			for _, arg := range expr.args {
				if arg != nil && arg.kind == pyExprString {
					parts = append(parts, arg.strVal)
				}
			}
			combined := strings.Join(parts, "/")
			if LooksLikeDocRef(combined) {
				return combined
			}
		}
	}
	return ""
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
	pyWalkStmt(funcNode, func(s *pyStmt) {
		switch s.kind {
		case pyStmtAssign:
			for _, t := range s.targets {
				pyCollectTargetAssignments(t, s.value, &assignments)
			}
		case pyStmtAnnAssign:
			if len(s.targets) == 1 && s.value != nil {
				pyCollectTargetAssignments(s.targets[0], s.value, &assignments)
			}
		case pyStmtWith:
			for _, item := range s.withItems {
				if item.optVars != nil {
					pyCollectTargetAssignments(item.optVars, item.ctxExpr, &assignments)
				}
			}
		}
	}, nil)

	// Fixed-point propagate variables derived from tmp_path / tmpdir / pytest fixtures
	changed := true
	for changed {
		changed = false
		for _, a := range assignments {
			if pyExprUsesTmpAnchor(a.val, tmpVars) {
				for _, name := range a.names {
					if !tmpVars[name] {
						tmpVars[name] = true
						changed = true
					}
				}
			}
		}
	}

	docVars := make(map[string]string, len(moduleDocVars))
	for k, v := range moduleDocVars {
		if !tmpVars[k] {
			docVars[k] = v
		}
	}

	changed = true
	for changed {
		changed = false
		for _, a := range assignments {
			ref := pyExtractDocRef(a.val, docVars, tmpVars)
			if ref != "" {
				for _, name := range a.names {
					if !tmpVars[name] && docVars[name] != ref {
						docVars[name] = ref
						changed = true
					}
				}
			}
		}
	}

	var findings []DocReaderFinding
	seenLines := make(map[int]bool)

	pyWalkStmt(funcNode, nil, func(e *pyExpr) {
		if e.kind != pyExprCall || e.left == nil {
			return
		}
		docRef := ""
		// open(<doc_ref>, ...) / open(file=<doc_ref>, ...)
		if e.left.kind == pyExprName && pyOpenCalls[e.left.strVal] {
			if targetArg := pyGetOpenTargetArg(e); targetArg != nil {
				docRef = pyExtractDocRef(targetArg, docVars, tmpVars)
			}
		} else if e.left.kind == pyExprAttr && e.left.strVal == "open" &&
			e.left.left != nil && e.left.left.kind == pyExprName &&
			(e.left.left.strVal == "io" || e.left.left.strVal == "codecs") {
			if targetArg := pyGetOpenTargetArg(e); targetArg != nil {
				docRef = pyExtractDocRef(targetArg, docVars, tmpVars)
			}
		} else if e.left.kind == pyExprAttr && pyReadMethods[e.left.strVal] {
			// <doc_ref>.read_text() / .read_bytes() / .open()
			docRef = pyExtractDocRef(e.left.left, docVars, tmpVars)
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

func pyScanParsedForDocReaders(stmts []*pyStmt, relFile string) []DocReaderFinding {
	moduleDocVars := make(map[string]string)
	for _, stmt := range stmts {
		if stmt.kind == pyStmtAssign {
			ref := pyExtractDocRef(stmt.value, moduleDocVars, pyTmpAnchors)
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
	for _, item := range pyIterTests(stmts) {
		findings = append(findings, pyScanFunctionForDocReaders(relFile, item.name, item.node, moduleDocVars)...)
	}
	return findings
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
	return pyScanParsedForDocReaders(stmts, relFile), nil
}

// ScanPythonSourceForDocReaders scans Python source text for reads of
// repository Markdown docs. Returns an empty slice if source has syntax errors.
func ScanPythonSourceForDocReaders(source, relFile string) []DocReaderFinding {
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		return []DocReaderFinding{}
	}
	return pyScanParsedForDocReaders(stmts, relFile)
}
