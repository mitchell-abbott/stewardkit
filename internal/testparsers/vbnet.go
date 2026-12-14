package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	vbTokNewline      = "NEWLINE"
	vbTokDate         = "DATE"
	vbTokBracketIdent = "BRACKET_IDENT"
)

var vbTestFileRE = regexp.MustCompile(`(?i)Tests?\.vb$`)

var vbPreprocDirectives = map[string]bool{
	"if":             true,
	"elseif":         true,
	"else":           true,
	"end":            true,
	"region":         true,
	"const":          true,
	"externalsource": true,
	"disable":        true,
	"enable":         true,
}

var vbTestAttrs = map[string]bool{
	"fact":           true,
	"theory":         true,
	"test":           true,
	"testcase":       true,
	"testcasesource": true,
	"testmethod":     true,
	"datatestmethod": true,
}

var vbTypeKeywords = map[string]bool{
	"class":     true,
	"module":    true,
	"structure": true,
}

var vbBodyKeywords = map[string]bool{
	"sub":      true,
	"function": true,
	"property": true,
	"operator": true,
}

var vbNoBodyModifiers = map[string]bool{
	"mustoverride": true,
	"declare":      true,
	"delegate":     true,
}

var vbMethodModifiers = map[string]bool{
	"public":         true,
	"private":        true,
	"protected":      true,
	"friend":         true,
	"shared":         true,
	"overloads":      true,
	"overrides":      true,
	"overridable":    true,
	"notoverridable": true,
	"mustoverride":   true,
	"async":          true,
	"iterator":       true,
	"partial":        true,
	"readonly":       true,
	"writeonly":      true,
	"shadows":        true,
	"default":        true,
	"declare":        true,
	"delegate":       true,
	"ansi":           true,
	"unicode":        true,
	"auto":           true,
}

var vbOperatorPunct = map[string]bool{
	"+":  true,
	"-":  true,
	"*":  true,
	"/":  true,
	"\\": true,
	"^":  true,
	"&":  true,
	"=":  true,
	"<":  true,
	">":  true,
}

// IsVBNetTestFile reports whether path matches VB.NET test naming
// (*Test.vb, *Tests.vb, case-insensitive).
func IsVBNetTestFile(path, relPosix string) bool {
	_ = relPosix
	return vbTestFileRE.MatchString(filepath.Base(path))
}

func vbScanDoubleQuote(source string, start int) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	runeCount := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '"' {
			if j+1 < n && source[j+1] == '"' {
				out.WriteByte('"')
				runeCount++
				j += 2
				continue
			}
			j++
			// Optional VB char literal suffix `"x"c` / `"x"C`
			if runeCount == 1 && j < n && (source[j] == 'c' || source[j] == 'C') {
				afterC := true
				if j+1 < n {
					alnum, _ := runeAtAlnum(source, j+1)
					afterC = !alnum && source[j+1] != '_'
				}
				if afterC {
					j++
				}
			}
			return j, out.String(), newlines
		}
		if c == '\n' {
			newlines++
		}
		if c < utf8.RuneSelf {
			out.WriteByte(c)
			runeCount++
			j++
		} else {
			r, sz := utf8.DecodeRuneInString(source[j:])
			out.WriteRune(r)
			runeCount++
			j += sz
		}
	}
	return n, out.String(), newlines
}

type vbScanFrame struct {
	isExpr       bool
	depth        int
	parenDepth   int
	inFormatSpec bool
}

func vbFindCloseOnLine(source string, openPos int, closeByte byte, noCloseUntil *int) (int, bool) {
	if openPos < *noCloseUntil {
		return -1, false
	}
	n := len(source)
	for j := openPos + 1; j < n; j++ {
		c := source[j]
		if c == '\n' || c == '\r' {
			if j > *noCloseUntil {
				*noCloseUntil = j
			}
			return -1, false
		}
		if c == closeByte {
			return j, true
		}
	}
	if n > *noCloseUntil {
		*noCloseUntil = n
	}
	return -1, false
}

func vbFindCloseBracketOnLine(source string, openPos int, noCloseBracketUntil *int) (int, bool) {
	return vbFindCloseOnLine(source, openPos, ']', noCloseBracketUntil)
}

func vbFindCloseHashOnLine(source string, openPos int, noCloseHashUntil *int) (int, bool) {
	return vbFindCloseOnLine(source, openPos, '#', noCloseHashUntil)
}

func vbScanInterpolatedString(source string, start int, noCloseBracketUntil, noCloseHashUntil *int) (int, string, int) {
	n := len(source)
	j := start + 2
	newlines := 0
	rawEnd := n

	stack := []vbScanFrame{{isExpr: false}}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		if !stack[topIdx].isExpr {
			c := source[j]
			if c == '"' {
				if j+1 < n && source[j+1] == '"' {
					j += 2
					continue
				}
				if topIdx == 0 {
					rawEnd = j
				}
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '{' {
				if j+1 < n && source[j+1] == '{' {
					j += 2
					continue
				}
				stack = append(stack, vbScanFrame{isExpr: true, depth: 1})
				j++
				continue
			}
			if c == '}' && j+1 < n && source[j+1] == '}' {
				j += 2
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue
		}

		// Inside `{...}` interpolation expression
		frame := &stack[topIdx]
		c := source[j]
		if frame.inFormatSpec {
			if c == '}' {
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '"' {
				if j+1 < n && source[j+1] == '"' {
					j += 2
					continue
				}
				// Unclosed format spec hits enclosing string terminator; pop without consuming `"`
				stack = stack[:topIdx]
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue
		}

		if c == '\n' {
			newlines++
			j++
			continue
		}
		if c == '\'' {
			rel := strings.IndexByte(source[j+1:], '\n')
			if rel == -1 {
				return n, source[start+2:], newlines
			}
			newlines++
			j = j + 1 + rel + 1
			continue
		}
		if c == '$' && j+1 < n && source[j+1] == '"' {
			stack = append(stack, vbScanFrame{isExpr: false})
			j += 2
			continue
		}
		if c == '"' {
			var added int
			j, _, added = vbScanDoubleQuote(source, j)
			newlines += added
			continue
		}
		if c == '[' {
			if endBr, ok := vbFindCloseBracketOnLine(source, j, noCloseBracketUntil); ok {
				j = endBr + 1
				continue
			}
		}
		if c == '#' {
			if endDt, ok := vbFindCloseHashOnLine(source, j, noCloseHashUntil); ok {
				j = endDt + 1
				continue
			}
		}
		if c == '(' {
			frame.parenDepth++
			j++
			continue
		}
		if c == ')' {
			if frame.parenDepth > 0 {
				frame.parenDepth--
			}
			j++
			continue
		}
		if frame.depth == 1 && frame.parenDepth == 0 && c == ':' && (j+1 >= n || source[j+1] != '=') {
			frame.inFormatSpec = true
			j++
			continue
		}
		if c == '{' {
			frame.depth++
			j++
			continue
		}
		if c == '}' {
			frame.depth--
			j++
			if frame.depth == 0 {
				stack = stack[:topIdx]
			}
			continue
		}
		j++
	}

	return j, source[start+2 : rawEnd], newlines
}

func vbIsLineContinuation(source string, underscorePos int) (int, bool) {
	if underscorePos == 0 || (source[underscorePos-1] != ' ' && source[underscorePos-1] != '\t') {
		return 0, false
	}
	n := len(source)
	p := underscorePos + 1
	for p < n && (source[p] == ' ' || source[p] == '\t' || source[p] == '\r') {
		p++
	}
	if p < n && source[p] == '\n' {
		return p + 1, true
	}
	return 0, false
}

func vbIsPreprocDirective(source string, hashPos int, onlyIndentOnLine bool) bool {
	if !onlyIndentOnLine {
		return false
	}
	n := len(source)
	p := hashPos + 1
	for p < n && (source[p] == ' ' || source[p] == '\t') {
		p++
	}
	wordStart := p
	for p < n {
		alpha, sz := runeAtAlpha(source, p)
		if !alpha {
			break
		}
		p += sz
	}
	return vbPreprocDirectives[strings.ToLower(source[wordStart:p])]
}

func vbTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	line := 1
	onlyIndentOnLine := true
	noCloseBracketUntil := -1
	noCloseHashUntil := -1

	for i < n {
		ch := source[i]

		if ch == '\n' {
			tokens = append(tokens, Token{Kind: vbTokNewline, Value: "\n", Line: line})
			line++
			i++
			onlyIndentOnLine = true
			continue
		}

		if ch == ' ' || ch == '\t' {
			i++
			continue
		}

		if ch == '\r' {
			onlyIndentOnLine = false
			i++
			continue
		}

		// VB line continuation ` _\r?\n`
		if ch == '_' {
			if afterCont, ok := vbIsLineContinuation(source, i); ok {
				line++
				i = afterCont
				onlyIndentOnLine = true
				continue
			}
		}

		// Single-quote comment `'` / `'''` (leave `\n` so logical newline is emitted)
		if ch == '\'' {
			onlyIndentOnLine = false
			rel := strings.IndexByte(source[i+1:], '\n')
			if rel == -1 {
				break
			}
			i = i + 1 + rel
			continue
		}

		// Preprocessor directive vs date literal `#1/1/2026#`
		if ch == '#' {
			if vbIsPreprocDirective(source, i, onlyIndentOnLine) {
				onlyIndentOnLine = false
				rel := strings.IndexByte(source[i+1:], '\n')
				if rel == -1 {
					break
				}
				i = i + 1 + rel
				continue
			}
			onlyIndentOnLine = false
			if endDt, ok := vbFindCloseHashOnLine(source, i, &noCloseHashUntil); ok {
				tokens = append(tokens, Token{Kind: vbTokDate, Value: source[i : endDt+1], Line: line})
				i = endDt + 1
				continue
			}
			tokens = append(tokens, Token{Kind: TokPunct, Value: "#", Line: line})
			i++
			continue
		}

		onlyIndentOnLine = false

		// Interpolated string `$"..."`
		if ch == '$' && i+1 < n && source[i+1] == '"' {
			endPos, rawBody, added := vbScanInterpolatedString(source, i, &noCloseBracketUntil, &noCloseHashUntil)
			tokens = append(tokens, Token{Kind: TokTemplateDynamic, Value: rawBody, Line: line})
			line += added
			i = endPos
			continue
		}

		// Double-quoted string `"..."`
		if ch == '"' {
			endPos, val, added := vbScanDoubleQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Bracket-escaped identifier `[End]`, `[Class]`, `[Sub]`
		if ch == '[' {
			if endBr, ok := vbFindCloseBracketOnLine(source, i, &noCloseBracketUntil); ok {
				tokens = append(tokens, Token{Kind: vbTokBracketIdent, Value: source[i+1 : endBr], Line: line})
				i = endBr + 1
				continue
			}
			tokens = append(tokens, Token{Kind: TokPunct, Value: "[", Line: line})
			i++
			continue
		}

		// Identifier or statement-start `REM` comment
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
			ident := source[i:j]
			if strings.EqualFold(ident, "rem") {
				remFollowsSpace := j == n
				if !remFollowsSpace {
					sp, _ := runeAtSpace(source, j)
					remFollowsSpace = sp
				}
				if remFollowsSpace {
					atStmt := len(tokens) == 0 ||
						tokens[len(tokens)-1].Kind == vbTokNewline ||
						(tokens[len(tokens)-1].Kind == TokPunct && tokens[len(tokens)-1].Value == ":")
					if atStmt {
						rel := strings.IndexByte(source[j:], '\n')
						if rel == -1 {
							break
						}
						i = j + rel
						continue
					}
				}
			}
			tokens = append(tokens, Token{Kind: TokIdent, Value: ident, Line: line})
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

func vbIsTestAttrName(name string) bool {
	low := strings.ToLower(name)
	if vbTestAttrs[low] {
		return true
	}
	if strings.HasSuffix(low, "attribute") {
		base := low[:len(low)-len("attribute")]
		if vbTestAttrs[base] {
			return true
		}
	}
	return false
}

func vbSkipAttrBlock(tokens []Token, openIdx int, dt *DelimTable) (int, bool) {
	total := len(tokens)
	if openIdx >= total || tokens[openIdx].Kind != TokPunct || tokens[openIdx].Value != "<" {
		return 0, false
	}
	pos := openIdx + 1
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == vbTokNewline {
			pBack := pos - 1
			for pBack > openIdx && tokens[pBack].Kind == vbTokNewline {
				pBack--
			}
			prevNonNL := tokens[pBack]

			pFwd := pos + 1
			for pFwd < total && tokens[pFwd].Kind == vbTokNewline {
				pFwd++
			}
			hasNext := pFwd < total

			prevCont := prevNonNL.Kind == TokPunct &&
				(prevNonNL.Value == "<" || prevNonNL.Value == "," || prevNonNL.Value == "." || prevNonNL.Value == ":")
			nextClose := hasNext && tokens[pFwd].Kind == TokPunct && tokens[pFwd].Value == ">"
			if prevCont || nextClose {
				pos = pFwd
				continue
			}
			return 0, false
		}
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(":
				afterParen, ok := dt.SkipBalanced(tokens, pos, "(")
				if !ok {
					return 0, false
				}
				pos = afterParen
				continue
			case ")":
				return 0, false
			case ">":
				return pos + 1, true
			case "<":
				return 0, false
			}
		}
		pos++
	}
	return 0, false
}

func vbAttrBlockHasTestAttr(tokens []Token, openIdx, closeAfter int) bool {
	inner := make([]Token, 0, closeAfter-openIdx-2)
	for k := openIdx + 1; k < closeAfter-1; k++ {
		if tokens[k].Kind != vbTokNewline {
			inner = append(inner, tokens[k])
		}
	}
	end := len(inner)
	pos := 0
	if pos >= end {
		return false
	}

	// Optional target specifier: `<Method: Fact>`, `<Assembly: ...>`, `<Module: ...>`
	if pos+1 < end &&
		inner[pos].Kind == TokIdent &&
		inner[pos+1].Kind == TokPunct &&
		inner[pos+1].Value == ":" {
		if !strings.EqualFold(inner[pos].Value, "method") {
			return false
		}
		pos += 2
	}

	for pos < end {
		// Optional `Global.` prefix
		if pos+1 < end &&
			inner[pos].Kind == TokIdent &&
			strings.EqualFold(inner[pos].Value, "global") &&
			inner[pos+1].Kind == TokPunct &&
			inner[pos+1].Value == "." {
			pos += 2
		}

		if pos >= end || (inner[pos].Kind != TokIdent && inner[pos].Kind != vbTokBracketIdent) {
			return false
		}

		lastSeg := inner[pos].Value
		pos++
		for pos+1 < end &&
			inner[pos].Kind == TokPunct &&
			inner[pos].Value == "." &&
			(inner[pos+1].Kind == TokIdent || inner[pos+1].Kind == vbTokBracketIdent) {
			lastSeg = inner[pos+1].Value
			pos += 2
		}

		// Optional constructor/named args `(...)`
		if pos < end && inner[pos].Kind == TokPunct && inner[pos].Value == "(" {
			afterArgs, ok := SkipBalanced(inner, pos, "(", ")")
			if !ok || afterArgs > end {
				return false
			}
			pos = afterArgs
		}

		if vbIsTestAttrName(lastSeg) {
			return true
		}

		if pos < end && inner[pos].Kind == TokPunct && inner[pos].Value == "," {
			pos++
			continue
		}
		break
	}

	return false
}

func vbIsMultilineLambda(tokens []Token, openParenIdx int, dt *DelimTable) bool {
	afterParams, ok := dt.SkipBalanced(tokens, openParenIdx, "(")
	if !ok {
		return false
	}
	total := len(tokens)
	pos := afterParams
	if pos < total && tokens[pos].Kind == TokIdent && strings.EqualFold(tokens[pos].Value, "as") {
		pos++
		for pos < total && tokens[pos].Kind != vbTokNewline {
			if tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
				afterOf, okOf := dt.SkipBalanced(tokens, pos, "(")
				if !okOf {
					return false
				}
				pos = afterOf
				continue
			}
			if tokens[pos].Kind == TokIdent ||
				tokens[pos].Kind == vbTokBracketIdent ||
				(tokens[pos].Kind == TokPunct && (tokens[pos].Value == "." || tokens[pos].Value == "?")) {
				pos++
				continue
			}
			break
		}
	}
	return pos < total && tokens[pos].Kind == vbTokNewline
}

// DiscoverVBNetTestsSource extracts xUnit, NUnit, and MSTest attributed Sub/Function
// tests from VB.NET source text.
func DiscoverVBNetTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := vbTokenize(source)
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	var typeScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	interfaceDepth := 0
	methodDepth := 0
	hasTestAttr := false
	pendingModifiers := make(map[string]bool)
	found := []string{}

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == vbTokNewline {
			clear(pendingModifiers)
			i++
			continue
		}

		// `End Class` / `End Module` / `End Structure` / `End Interface` / `End Sub` / `End Function` / `End Property`
		if tk.Kind == TokIdent &&
			strings.EqualFold(tk.Value, "end") &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent {
			nxtLow := strings.ToLower(tokens[i+1].Value)
			if vbTypeKeywords[nxtLow] {
				if typeScope != nil {
					typeScope = typeScope.Parent
				}
				hasTestAttr = false
				clear(pendingModifiers)
				i += 2
				continue
			}
			if nxtLow == "interface" {
				if interfaceDepth > 0 {
					interfaceDepth--
				}
				hasTestAttr = false
				clear(pendingModifiers)
				i += 2
				continue
			}
			if vbBodyKeywords[nxtLow] {
				if methodDepth > 0 {
					methodDepth--
				}
				hasTestAttr = false
				clear(pendingModifiers)
				i += 2
				continue
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i += 2
			continue
		}

		// `Exit Sub` / `Exit Function` / `Exit Property`
		if tk.Kind == TokIdent &&
			strings.EqualFold(tk.Value, "exit") &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent &&
			vbBodyKeywords[strings.ToLower(tokens[i+1].Value)] {
			i += 2
			continue
		}

		// Inside a method body: only track nested multiline lambdas
		if methodDepth > 0 {
			if tk.Kind == TokIdent &&
				(strings.EqualFold(tk.Value, "sub") || strings.EqualFold(tk.Value, "function")) &&
				(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) &&
				i+1 < total &&
				tokens[i+1].Kind == TokPunct &&
				tokens[i+1].Value == "(" {
				if vbIsMultilineLambda(tokens, i+1, dt) {
					methodDepth++
				}
				i += 2
				continue
			}
			i++
			continue
		}

		// Attribute block `<...>` at member/top-level depth
		if tk.Kind == TokPunct && tk.Value == "<" && interfaceDepth == 0 {
			prevAllowsAttr := i == 0 ||
				tokens[i-1].Kind == vbTokNewline ||
				(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == ":" || tokens[i-1].Value == ">"))
			if prevAllowsAttr {
				if afterAttr, ok := vbSkipAttrBlock(tokens, i, dt); ok {
					if vbAttrBlockHasTestAttr(tokens, i, afterAttr) {
						hasTestAttr = true
					}
					i = afterAttr
					continue
				}
			}
		}

		// `Interface <Name>`
		if tk.Kind == TokIdent &&
			strings.EqualFold(tk.Value, "interface") &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) &&
			i+1 < total &&
			(tokens[i+1].Kind == TokIdent || tokens[i+1].Kind == vbTokBracketIdent) {
			interfaceDepth++
			hasTestAttr = false
			clear(pendingModifiers)
			i += 2
			continue
		}

		// `Class` / `Module` / `Structure <Name>` (skipping `Of T As Class` / `As Structure`)
		if tk.Kind == TokIdent &&
			vbTypeKeywords[strings.ToLower(tk.Value)] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) &&
			(i == 0 || !(tokens[i-1].Kind == TokIdent && strings.EqualFold(tokens[i-1].Value, "as"))) &&
			i+1 < total &&
			(tokens[i+1].Kind == TokIdent || tokens[i+1].Kind == vbTokBracketIdent) {
			typeScope = PushScope(typeScope, tokens[i+1].Value)
			hasTestAttr = false
			clear(pendingModifiers)
			i += 2
			continue
		}

		// `Sub` / `Function` / `Property` / `Operator` declarations
		if tk.Kind == TokIdent &&
			vbBodyKeywords[strings.ToLower(tk.Value)] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) {
			low := strings.ToLower(tk.Value)
			// Anonymous lambda `Sub(...)` / `Function(...)` in a field initializer
			if i+1 < total && tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "(" {
				if (low == "sub" || low == "function") && vbIsMultilineLambda(tokens, i+1, dt) {
					methodDepth++
				}
				hasTestAttr = false
				clear(pendingModifiers)
				i += 2
				continue
			}

			if i+1 < total &&
				(tokens[i+1].Kind == TokIdent ||
					tokens[i+1].Kind == vbTokBracketIdent ||
					(low == "operator" && tokens[i+1].Kind == TokPunct && vbOperatorPunct[tokens[i+1].Value])) {
				memberName := tokens[i+1].Value
				noBody := interfaceDepth > 0
				if !noBody {
					for mod := range pendingModifiers {
						if vbNoBodyModifiers[mod] {
							noBody = true
							break
						}
					}
				}
				if (low == "sub" || low == "function") && hasTestAttr && !noBody {
					if typeScope != nil {
						if !budget.ReserveQualified(typeScope.JoinedLen(1), 1, len(memberName)) {
							return ExceededOutputBudgetResult()
						}
						found = append(found, typeScope.JoinCached(".", prefixCache)+"."+memberName)
					} else {
						if !budget.Reserve(len(memberName)) {
							return ExceededOutputBudgetResult()
						}
						found = append(found, memberName)
					}
				}
				if !noBody && (low == "sub" || low == "function" || low == "operator") {
					methodDepth++
				}
				hasTestAttr = false
				clear(pendingModifiers)
				i += 2
				continue
			}
		}

		// Modifiers between `<Fact>` and `Sub`/`Function`
		if tk.Kind == TokIdent && vbMethodModifiers[strings.ToLower(tk.Value)] {
			pendingModifiers[strings.ToLower(tk.Value)] = true
			i++
			continue
		}

		// Statement separator `:` resets attributes & modifiers
		if tk.Kind == TokPunct && tk.Value == ":" {
			hasTestAttr = false
			clear(pendingModifiers)
			i++
			continue
		}

		// Any other token breaks pending attribute -> Sub/Function attachment
		hasTestAttr = false
		clear(pendingModifiers)
		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}

// DiscoverVBNetTests reads a VB.NET test file and extracts xUnit/NUnit/MSTest tests.
func DiscoverVBNetTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverVBNetTestsSource(source), nil
}
