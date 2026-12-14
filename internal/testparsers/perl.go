package testparsers

import (
	"path/filepath"
	"strings"
)

const (
	plTokVar   = "VAR"
	plTokRegex = "REGEX"
)

var (
	plPodOpeners = map[string]bool{
		"pod":      true,
		"head1":    true,
		"head2":    true,
		"head3":    true,
		"head4":    true,
		"over":     true,
		"item":     true,
		"back":     true,
		"begin":    true,
		"for":      true,
		"encoding": true,
	}
	plPairedDelims = map[byte]byte{
		'(': ')',
		'[': ']',
		'{': '}',
		'<': '>',
	}
	plTwoPartOps = map[string]bool{
		"s":  true,
		"tr": true,
		"y":  true,
	}
	plInvalidQuoteDelims = map[byte]bool{
		')': true,
		']': true,
		'}': true,
		';': true,
		',': true,
		':': true,
		'.': true,
		'+': true,
		'-': true,
		'*': true,
		'=': true,
	}
	plValueEndKinds = map[string]bool{
		plTokVar:           true,
		TokNumber:          true,
		TokString:          true,
		TokRawString:       true,
		TokTemplateDynamic: true,
		plTokRegex:         true,
	}
	plPunctVars = map[byte]bool{
		'"':  true,
		'\'': true,
		'`':  true,
		'/':  true,
		'\\': true,
		'@':  true,
		'!':  true,
		'?':  true,
		'&':  true,
		'+':  true,
		'*':  true,
		'|':  true,
		'~':  true,
	}
	plRegexPrecedingKeywords = map[string]bool{
		"if":     true,
		"unless": true,
		"while":  true,
		"until":  true,
		"when":   true,
		"and":    true,
		"or":     true,
		"not":    true,
		"return": true,
		"split":  true,
		"grep":   true,
		"map":    true,
		"like":   true,
		"unlike": true,
		"cmp_ok": true,
		"ok":     true,
		"is":     true,
		"isnt":   true,
	}
	plLifecycleAttrs = map[string]bool{
		"startup":  true,
		"setup":    true,
		"teardown": true,
		"shutdown": true,
	}
	plQuoteOpCandidates = []string{"qq", "qw", "qr", "qx", "tr", "q", "m", "s", "y"}
)

type plPendingHeredoc struct {
	tokIdx      int
	label       string
	allowIndent bool
	isInterp    bool
}

type plRegexVisit struct {
	pos int
	bit byte
}

type plBraceEntry struct {
	prevSuite *ScopeNode
	savedPkg  string
}

type plRawLiteral struct {
	suite          *ScopeNode
	title          string
	budgetReserved bool
}

// IsPerlTestFile reports whether path is a Perl test file (*.t).
func IsPerlTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), ".t")
}

func plHasInterpolation(raw string) bool {
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] == '\\' {
			i = nextRuneEnd(raw, i+1)
			continue
		}
		if (raw[i] == '$' || raw[i] == '@') && i+1 < n {
			if raw[i+1] == '_' || raw[i+1] == '{' {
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

func plDecodeSingle(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	n := len(raw)
	for i < n {
		if raw[i] == '\\' && i+1 < n && (raw[i+1] == '\'' || raw[i+1] == '\\') {
			out.WriteByte(raw[i+1])
			i += 2
			continue
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String()
}

func plScanSingleQuote(source string, start int) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	for j < n {
		c := source[j]
		if c == '\\' && j+1 < n && (source[j+1] == '\'' || source[j+1] == '\\') {
			j += 2
			continue
		}
		if c == '\'' {
			return j + 1, plDecodeSingle(source[start+1 : j]), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, plDecodeSingle(source[start+1 : n]), newlines
}

func plScanDoubleQuote(source string, start int) (int, string, string, int) {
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
		if c == '"' {
			raw := source[start+1 : j]
			if plHasInterpolation(raw) {
				return j + 1, TokTemplateDynamic, raw, newlines
			}
			return j + 1, TokString, DecodeCString(raw), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	raw := source[start+1 : n]
	if plHasInterpolation(raw) {
		return n, TokTemplateDynamic, raw, newlines
	}
	return n, TokString, DecodeCString(raw), newlines
}

func plScanDelimitedPart(source string, start int, openDelim byte) (int, string, int) {
	n := len(source)
	closeDelim, isPaired := plPairedDelims[openDelim]
	if !isPaired {
		closeDelim = openDelim
	}
	bodyStart := start + 1
	j := bodyStart
	depth := 1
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
		if isPaired && c == openDelim {
			depth++
			j++
			continue
		}
		if c == closeDelim {
			depth--
			if depth == 0 {
				return j + 1, source[bodyStart:j], newlines
			}
			j++
			continue
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	return n, source[bodyStart:n], newlines
}

func plTryQuoteOp(source string, start int, tokens []Token) (int, string, string, int, bool) {
	if len(tokens) > 0 {
		prev := tokens[len(tokens)-1]
		if prev.Kind == TokPunct &&
			(prev.Value == ":" || prev.Value == "$" || prev.Value == "@" || prev.Value == "%" || prev.Value == "&") {
			return 0, "", "", 0, false
		}
		if prev.Kind == TokPunct &&
			prev.Value == ">" &&
			len(tokens) >= 2 &&
			tokens[len(tokens)-2].Kind == TokPunct &&
			tokens[len(tokens)-2].Value == "-" {
			return 0, "", "", 0, false
		}
		if prev.Kind == TokIdent && prev.Value == "sub" {
			return 0, "", "", 0, false
		}
	}

	n := len(source)
	op := ""
	for _, cand := range plQuoteOpCandidates {
		if strings.HasPrefix(source[start:], cand) {
			after := start + len(cand)
			if after < n {
				alnum, _ := runeAtAlnum(source, after)
				isSp, _ := runeAtSpace(source, after)
				if !alnum && source[after] != '_' && !isSp &&
					!plInvalidQuoteDelims[source[after]] &&
					!strings.HasPrefix(source[after:], "=>") {
					op = cand
					break
				}
			}
		}
	}
	if op == "" {
		return 0, "", "", 0, false
	}

	p := start + len(op)
	openDelim := source[p]
	end1, raw1, nl1 := plScanDelimitedPart(source, p, openDelim)
	newlines := nl1
	j := end1

	if plTwoPartOps[op] {
		if _, isPaired := plPairedDelims[openDelim]; isPaired {
			// Two-part paired delimiter: `s{foo}{bar}g`, `tr[a-z][A-Z]`
			for j < n {
				isSp, spSz := runeAtSpace(source, j)
				if !isSp {
					break
				}
				if source[j] == '\n' {
					newlines++
				}
				j += spSz
			}
			if j < n {
				alnum, _ := runeAtAlnum(source, j)
				if !alnum && source[j] != '_' &&
					!plInvalidQuoteDelims[source[j]] &&
					!strings.HasPrefix(source[j:], "=>") {
					end2, _, nl2 := plScanDelimitedPart(source, j, source[j])
					j = end2
					newlines += nl2
				}
			}
		} else {
			// Same-char two-part delimiter: `s/foo/bar/g`, `tr|a|b|`
			if j > p+1 && source[j-1] == openDelim {
				end2, _, nl2 := plScanDelimitedPart(source, j-1, openDelim)
				j = end2
				newlines += nl2
			}
		}
	}

	if op == "qr" || op == "m" || op == "s" || op == "tr" || op == "y" {
		for j < n {
			alpha, sz := runeAtAlpha(source, j)
			if !alpha {
				break
			}
			j += sz
		}
		return j, plTokRegex, raw1, newlines, true
	}

	if op == "q" {
		return j, TokString, raw1, newlines, true
	}
	if op == "qq" {
		if plHasInterpolation(raw1) {
			return j, TokTemplateDynamic, raw1, newlines, true
		}
		return j, TokString, DecodeCString(raw1), newlines, true
	}
	return j, TokRawString, raw1, newlines, true
}

func plCanStartRegex(tokens []Token) bool {
	if len(tokens) == 0 {
		return true
	}
	prev := tokens[len(tokens)-1]
	if prev.Kind == TokIdent {
		return plRegexPrecedingKeywords[prev.Value]
	}
	if prev.Kind == TokPunct {
		switch prev.Value {
		case "~", "(", ",", ";", "{", "=", "?", ":", "&", "|", "!", "[":
			return true
		}
	}
	return false
}

func plTryHeredocOpener(source string, start int, tokens []Token) (int, string, bool, bool, bool) {
	n := len(source)
	if !strings.HasPrefix(source[start:], "<<") {
		return 0, "", false, false, false
	}
	if start > 0 {
		if prevIsAlnum(source, start) {
			return 0, "", false, false, false
		}
		switch source[start-1] {
		case '_', ')', ']', '}':
			return 0, "", false, false, false
		}
	}
	if len(tokens) > 0 {
		prev := tokens[len(tokens)-1]
		if plValueEndKinds[prev.Kind] || (prev.Kind == TokPunct && (prev.Value == ")" || prev.Value == "]" || prev.Value == "}")) {
			return 0, "", false, false, false
		}
	}
	p := start + 2
	allowIndent := false
	if p < n && source[p] == '~' {
		allowIndent = true
		p++
	}
	hadSpace := false
	for p < n && (source[p] == ' ' || source[p] == '\t') {
		hadSpace = true
		p++
	}
	var quote byte
	if p < n && (source[p] == '\'' || source[p] == '"' || source[p] == '`') {
		quote = source[p]
		p++
	} else if hadSpace {
		return 0, "", false, false, false
	}
	labelStart := p
	if p >= n {
		return 0, "", false, false, false
	}
	alpha, sz := runeAtAlpha(source, p)
	if !alpha && source[p] != '_' {
		return 0, "", false, false, false
	}
	if alpha {
		p += sz
	} else {
		p++
	}
	for p < n {
		if source[p] == '_' {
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
			return 0, "", false, false, false
		}
		p++
	}
	return p, label, allowIndent, quote != '\'', true
}

func plConsumeHeredocs(source string, start int, pending *[]plPendingHeredoc, tokens []Token) (int, int) {
	n := len(source)
	cur := start
	linesAdded := 0
	for _, h := range *pending {
		var bodyLines []string
		for cur < n {
			relNL := strings.IndexByte(source[cur:], '\n')
			lineEnd := n
			if relNL != -1 {
				lineEnd = cur + relNL
				linesAdded++
			}
			rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
			if relNL == -1 {
				cur = n
			} else {
				cur = lineEnd + 1
			}
			check := rawLine
			if h.allowIndent {
				check = strings.TrimLeft(rawLine, " \t")
			}
			if check == h.label {
				break
			}
			bodyLines = append(bodyLines, rawLine)
		}
		body := strings.Join(bodyLines, "\n")
		isDyn := h.isInterp && plHasInterpolation(body)
		old := tokens[h.tokIdx]
		kind := TokRawString
		if isDyn {
			kind = TokTemplateDynamic
		}
		tokens[h.tokIdx] = Token{Kind: kind, Value: body, Line: old.Line}
	}
	*pending = (*pending)[:0]
	return cur, linesAdded
}

func plTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	var pendingHeredocs []plPendingHeredoc
	var failedRegexStates []byte
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		// Column-0 `__END__` / `__DATA__` data section terminator
		if ch == '_' && (i == 0 || source[i-1] == '\n') {
			markerLen := 0
			if strings.HasPrefix(source[i:], "__END__") {
				markerLen = 7
			} else if strings.HasPrefix(source[i:], "__DATA__") {
				markerLen = 8
			}
			if markerLen > 0 {
				p := i + markerLen
				for p < n && (source[p] == ' ' || source[p] == '\t') {
					p++
				}
				if p == n || source[p] == '\n' || source[p] == '\r' {
					break
				}
			}
		}

		// Column-0 POD block (`=pod`, `=head1`, `=begin`, ...) through column-0 `=cut`
		if ch == '=' && (i == 0 || source[i-1] == '\n') {
			p := i + 1
			for p < n {
				if source[p] == '_' {
					p++
					continue
				}
				alnum, step := runeAtAlnum(source, p)
				if !alnum {
					break
				}
				p += step
			}
			directive := source[i+1 : p]
			afterOK := p == n
			if !afterOK {
				isSp, _ := runeAtSpace(source, p)
				afterOK = isSp
			}
			if plPodOpeners[directive] && afterOK {
				relNL := strings.IndexByte(source[p:], '\n')
				if relNL == -1 {
					break
				}
				line++
				cur := p + relNL + 1
				for cur < n {
					nxtRelNL := strings.IndexByte(source[cur:], '\n')
					lineEnd := n
					if nxtRelNL != -1 {
						lineEnd = cur + nxtRelNL
					}
					rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
					isCut := rawLine == "=cut"
					if !isCut && strings.HasPrefix(rawLine, "=cut") && len(rawLine) > 4 {
						isSp, _ := runeAtSpace(rawLine, 4)
						isCut = isSp
					}
					if isCut {
						if nxtRelNL == -1 {
							cur = n
						} else {
							line++
							cur = lineEnd + 1
						}
						break
					}
					if nxtRelNL == -1 {
						cur = n
						break
					}
					line++
					cur = lineEnd + 1
				}
				i = cur
				continue
			}
		}

		if ch == '\n' {
			line++
			i++
			if len(pendingHeredocs) > 0 {
				var added int
				i, added = plConsumeHeredocs(source, i, &pendingHeredocs, tokens)
				line += added
			}
			continue
		}

		if isSp, spSz := runeAtSpace(source, i); isSp {
			i += spSz
			continue
		}

		// `#` line comment (leave `\n` for heredoc flush)
		if ch == '#' {
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 1 + relNL
			continue
		}

		// Heredoc opener
		if ch == '<' && strings.HasPrefix(source[i:], "<<") {
			if endPos, label, allowIndent, isInterp, ok := plTryHeredocOpener(source, i, tokens); ok {
				tokIdx := len(tokens)
				tokens = append(tokens, Token{Kind: TokRawString, Value: "", Line: line})
				pendingHeredocs = append(pendingHeredocs, plPendingHeredoc{
					tokIdx:      tokIdx,
					label:       label,
					allowIndent: allowIndent,
					isInterp:    isInterp,
				})
				i = endPos
				continue
			}
		}

		if ch == '\'' {
			endPos, val, added := plScanSingleQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		if ch == '"' {
			endPos, kind, val, added := plScanDoubleQuote(source, i)
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Backtick command literal `` `...` ``
		if ch == '`' {
			j := i + 1
			newlines := 0
			closed := false
			for j < n {
				if source[j] == '\\' {
					if j+1 < n && source[j+1] == '\n' {
						newlines++
					}
					j = nextRuneEnd(source, j+1)
					continue
				}
				if source[j] == '`' {
					tokens = append(tokens, Token{Kind: TokRawString, Value: source[i+1 : j], Line: line})
					line += newlines
					i = j + 1
					closed = true
					break
				}
				if source[j] == '\n' {
					newlines++
				}
				j++
			}
			if !closed {
				tokens = append(tokens, Token{Kind: TokRawString, Value: source[i+1:], Line: line})
				line += newlines
				i = n
			}
			continue
		}

		// Single-line regex literal `/.../`
		if ch == '/' && plCanStartRegex(tokens) {
			j := i + 1
			inClass := false
			closed := false
			var visited []plRegexVisit
			for j < n {
				var bit byte = 1
				if inClass {
					bit = 2
				}
				if failedRegexStates != nil && (failedRegexStates[j]&bit) != 0 {
					break
				}
				visited = append(visited, plRegexVisit{pos: j, bit: bit})
				c := source[j]
				if c == '\\' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '[' {
					inClass = true
				} else if c == ']' {
					inClass = false
				} else if c == '/' && !inClass {
					j++
					for j < n {
						alpha, sz := runeAtAlpha(source, j)
						if !alpha {
							break
						}
						j += sz
					}
					closed = true
					break
				} else if c == '\n' {
					break
				}
				j++
			}
			if closed {
				tokens = append(tokens, Token{Kind: plTokRegex, Value: source[i:j], Line: line})
				i = j
				continue
			}
			if len(visited) > 0 {
				if failedRegexStates == nil {
					failedRegexStates = make([]byte, n)
				}
				for _, v := range visited {
					failedRegexStates[v.pos] |= v.bit
				}
			}
		}

		// Quote-like operators `q`, `qq`, `qw`, `qr`, `qx`, `m`, `s`, `tr`, `y`
		if ch == 'q' || ch == 'm' || ch == 's' || ch == 't' || ch == 'y' {
			if endPos, kind, val, added, ok := plTryQuoteOp(source, i, tokens); ok {
				tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// `$#` array last-index variable (`$#items`, `$#_`) and built-in punctuation vars (`$"`, `$'`, `$/`, etc.)
		if ch == '$' && i+1 < n {
			if source[i+1] == '#' {
				j := i + 2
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
				tokens = append(tokens, Token{Kind: plTokVar, Value: source[i:j], Line: line})
				i = j
				continue
			}
			if source[i+1] == '$' {
				nextStartsVar := false
				if i+2 < n {
					c2 := source[i+2]
					alpha, _ := runeAtAlpha(source, i+2)
					nextStartsVar = alpha || c2 == '_' || c2 == '$' || c2 == '{'
				}
				if !nextStartsVar {
					tokens = append(tokens, Token{Kind: plTokVar, Value: "$$", Line: line})
					i += 2
					continue
				}
			}
			if plPunctVars[source[i+1]] {
				tokens = append(tokens, Token{Kind: plTokVar, Value: source[i : i+2], Line: line})
				i += 2
				continue
			}
		}

		// Sigiled variables `$var`, `@arr`, `%hash`
		if (ch == '$' || ch == '@' || ch == '%') && i+1 < n {
			alpha, sz := runeAtAlpha(source, i+1)
			if alpha || source[i+1] == '_' {
				j := i + 1 + sz
				if !alpha {
					j = i + 2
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
				tokens = append(tokens, Token{Kind: plTokVar, Value: source[i:j], Line: line})
				i = j
				continue
			}
		}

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

func plIsStmtStart(tokens []Token, idx int) bool {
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

func plIsMemberOrSubDecl(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && (prev.Value == ">" || prev.Value == ":" || prev.Value == "&") {
		return true
	}
	if prev.Kind == TokIdent && prev.Value == "sub" {
		return true
	}
	return false
}

func plComputeEnclosingScopes(tokens []Token, dt *DelimTable) []int {
	total := len(tokens)
	scopes := make([]int, total)
	type scopeFrame struct {
		openIdx  int
		closeIdx int
	}
	var stack []scopeFrame
	for idx := 0; idx < total; idx++ {
		for len(stack) > 0 && idx >= stack[len(stack)-1].closeIdx {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			scopes[idx] = stack[len(stack)-1].openIdx
		} else {
			scopes[idx] = -1
		}
		tk := tokens[idx]
		if tk.Kind == TokPunct && (tk.Value == "(" || tk.Value == "[" || tk.Value == "{") {
			if after, ok := dt.SkipBalanced(tokens, idx, tk.Value); ok && after > idx+1 {
				closeIdx := after - 1
				if len(stack) == 0 || closeIdx < stack[len(stack)-1].closeIdx {
					stack = append(stack, scopeFrame{openIdx: idx, closeIdx: closeIdx})
				}
			}
		}
	}
	return scopes
}

func plFindSubtestBodyBrace(tokens []Token, startIdx, limit int, dt *DelimTable) (int, bool, int) {
	pos := startIdx
	for pos < limit {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				after, ok := dt.SkipBalanced(tokens, pos, tk.Value)
				if !ok || after > limit {
					return 0, false, pos
				}
				pos = after
				continue
			case "}", ";", ")", "]":
				return 0, false, pos
			}
		} else if tk.Kind == TokIdent && tk.Value == "sub" {
			scan := pos + 1
			for scan < limit {
				stk := tokens[scan]
				if stk.Kind == TokPunct && stk.Value == "{" {
					return scan, true, scan
				}
				if stk.Kind == TokPunct && (stk.Value == ";" || stk.Value == "}" || stk.Value == ")" || stk.Value == "]") {
					return 0, false, scan
				}
				if stk.Kind == TokPunct && stk.Value == "(" {
					after, ok := dt.SkipBalanced(tokens, scan, "(")
					if !ok || after > limit {
						return 0, false, scan
					}
					scan = after
					continue
				}
				scan++
			}
			return 0, false, scan
		}
		pos++
	}
	return 0, false, pos
}

func plIsAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); {
		isDig, sz := runeAtDigit(s, i)
		if !isDig {
			return false
		}
		i += sz
	}
	return true
}

// DiscoverPerlTests extracts Test::More/Test2::V0 subtest and Test::Class : Test/: Tests methods.
func DiscoverPerlTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverPerlTestsSource(source), nil
}

// DiscoverPerlTestsSource extracts Perl tests from Perl source text.
func DiscoverPerlTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := plTokenize(source)
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	var braceStack []plBraceEntry
	var currentSuite *ScopeNode
	subtestOpenBraces := make(map[int]string)
	packageOpenBraces := make(map[int]string)
	currentPackage := ""
	budget := NewTestOutputBudget()
	var rawLiterals []plRawLiteral
	dynamicCount := 0
	var enclosingScope []int
	var noSubtestSepUntil map[int]int
	var noSubtestBodyUntil map[int]int

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct && tk.Value == "{" {
			braceStack = append(braceStack, plBraceEntry{
				prevSuite: currentSuite,
				savedPkg:  currentPackage,
			})
			if title, hasTitle := subtestOpenBraces[i]; hasTitle {
				delete(subtestOpenBraces, i)
				currentSuite = PushScope(currentSuite, title)
			}
			if pkg, ok := packageOpenBraces[i]; ok {
				delete(packageOpenBraces, i)
				currentPackage = pkg
			}
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(braceStack) > 0 {
				top := braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
				currentSuite = top.prevSuite
				currentPackage = top.savedPkg
			}
			i++
			continue
		}

		// `package Foo::Bar;` or Perl 5.14+ `package Foo::Bar [ver] { ... }`
		if tk.Kind == TokIdent &&
			tk.Value == "package" &&
			plIsStmtStart(tokens, i) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent {
			parts := []string{tokens[i+1].Value}
			pos := i + 2
			for pos+2 < total &&
				tokens[pos].Kind == TokPunct &&
				tokens[pos].Value == ":" &&
				tokens[pos+1].Kind == TokPunct &&
				tokens[pos+1].Value == ":" &&
				tokens[pos+2].Kind == TokIdent {
				parts = append(parts, tokens[pos+2].Value)
				pos += 3
			}
			pkg := strings.Join(parts, ".")
			normalizedPkg := pkg
			if pkg == "main" {
				normalizedPkg = ""
			}
			// Optional version / v-string (`1.2`, `v1.2.3`) before `{` or `;`
			scan := pos
			if scan < total && (tokens[scan].Kind == TokNumber ||
				(tokens[scan].Kind == TokIdent && strings.HasPrefix(tokens[scan].Value, "v") && plIsAllDigits(tokens[scan].Value[1:]))) {
				scan++
				for scan+1 < total &&
					tokens[scan].Kind == TokPunct &&
					tokens[scan].Value == "." &&
					tokens[scan+1].Kind == TokNumber {
					scan += 2
				}
			}
			if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "{" {
				packageOpenBraces[scan] = normalizedPkg
				i = scan
			} else {
				currentPackage = normalizedPkg
				i = pos
			}
			continue
		}

		// `Test::Class` / `Test::Class::Moose`: `sub <name> : Test[(...)]` / `: Tests[(...)]`
		if tk.Kind == TokIdent &&
			tk.Value == "sub" &&
			plIsStmtStart(tokens, i) &&
			i+2 < total &&
			tokens[i+1].Kind == TokIdent {
			subName := tokens[i+1].Value
			scan := i + 2
			// Optional prototype `(...)` before `:`
			if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "(" {
				if afterProto, ok := dt.SkipBalanced(tokens, scan, "("); ok {
					scan = afterProto
				}
			}
			if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == ":" {
				scan++
				isTestSub := false
				isLifecycle := false
				for scan < total {
					stk := tokens[scan]
					if stk.Kind == TokPunct && (stk.Value == "{" || stk.Value == ";") {
						break
					}
					if stk.Kind == TokIdent && (stk.Value == "Test" || stk.Value == "Tests") {
						isTestSub = true
						if scan+1 < total && tokens[scan+1].Kind == TokPunct && tokens[scan+1].Value == "(" {
							afterAttr, ok := dt.SkipBalanced(tokens, scan+1, "(")
							endAttr := total
							if ok {
								endAttr = afterAttr - 1
							}
							for k := scan + 2; k < endAttr; k++ {
								if tokens[k].Kind == TokIdent && plLifecycleAttrs[tokens[k].Value] {
									isLifecycle = true
									break
								}
							}
							if ok {
								scan = afterAttr
							} else {
								scan += 2
							}
							continue
						}
					}
					scan++
				}
				if isTestSub && !isLifecycle {
					if currentPackage != "" {
						if !budget.ReserveQualified(len(currentPackage), 1, len(subName)) {
							return ExceededOutputBudgetResult()
						}
						rawLiterals = append(rawLiterals, plRawLiteral{
							title:          currentPackage + "." + subName,
							budgetReserved: true,
						})
					} else {
						if !budget.Reserve(len(subName)) {
							return ExceededOutputBudgetResult()
						}
						rawLiterals = append(rawLiterals, plRawLiteral{
							title:          subName,
							budgetReserved: true,
						})
					}
				}
				i = scan
				continue
			}
		}

		// `Test::More` / `Test2::V0`: `subtest 'name' => sub { ... }` / `subtest("name", sub { ... })`
		if tk.Kind == TokIdent &&
			tk.Value == "subtest" &&
			plIsStmtStart(tokens, i) &&
			!plIsMemberOrSubDecl(tokens, i) &&
			i+1 < total {
			isParen := tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "("
			limit := total
			argStart := i + 1
			if isParen {
				if afterCall, ok := dt.SkipBalanced(tokens, i+1, "("); ok {
					limit = afterCall - 1
				}
				argStart = i + 2
			}

			// Read first arg tokens up to `,` or `=>`
			argCount := 0
			var firstArg Token
			pos := argStart
			foundSep := false
			isFatComma := false
			skipSepScan := !isParen && noSubtestSepUntil != nil && argStart < noSubtestSepUntil[enclosingScope[argStart]]
			if !skipSepScan {
				for pos < limit {
					ptk := tokens[pos]
					if ptk.Kind == TokPunct && ptk.Value == "," {
						foundSep = true
						pos++
						break
					}
					if ptk.Kind == TokPunct &&
						ptk.Value == "=" &&
						pos+1 < limit &&
						tokens[pos+1].Kind == TokPunct &&
						tokens[pos+1].Value == ">" {
						foundSep = true
						isFatComma = true
						pos += 2
						break
					}
					if ptk.Kind == TokPunct && (ptk.Value == ";" || ptk.Value == "}" || ptk.Value == ")" || ptk.Value == "]") {
						break
					}
					if ptk.Kind == TokPunct && (ptk.Value == "(" || ptk.Value == "[" || ptk.Value == "{") {
						after, ok := dt.SkipBalanced(tokens, pos, ptk.Value)
						if !ok || after > limit {
							break
						}
						if argCount == 0 {
							firstArg = ptk
						}
						argCount += after - pos
						pos = after
						continue
					}
					if argCount == 0 {
						firstArg = ptk
					}
					argCount++
					pos++
				}
				if !isParen && !foundSep {
					if enclosingScope == nil {
						enclosingScope = plComputeEnclosingScopes(tokens, dt)
					}
					if noSubtestSepUntil == nil {
						noSubtestSepUntil = make(map[int]int)
					}
					scope := enclosingScope[argStart]
					if pos > noSubtestSepUntil[scope] {
						noSubtestSepUntil[scope] = pos
					}
				}
			}

			if foundSep && argCount > 0 {
				bodyBrace := 0
				hasBodyBrace := false
				bodyEnd := pos
				skipBodyScan := !isParen && noSubtestBodyUntil != nil && pos < total && pos < noSubtestBodyUntil[enclosingScope[pos]]
				if !skipBodyScan {
					bodyBrace, hasBodyBrace, bodyEnd = plFindSubtestBodyBrace(tokens, pos, limit, dt)
					if !isParen && !hasBodyBrace && pos < total {
						if enclosingScope == nil {
							enclosingScope = plComputeEnclosingScopes(tokens, dt)
						}
						if noSubtestBodyUntil == nil {
							noSubtestBodyUntil = make(map[int]int)
						}
						scope := enclosingScope[pos]
						if bodyEnd > noSubtestBodyUntil[scope] {
							noSubtestBodyUntil[scope] = bodyEnd
						}
					}
				}
				if argCount == 1 && (firstArg.Kind == TokString || firstArg.Kind == TokRawString ||
					(isFatComma && firstArg.Kind == TokIdent)) {
					title := firstArg.Value
					rawLiterals = append(rawLiterals, plRawLiteral{
						suite: currentSuite,
						title: title,
					})
					if hasBodyBrace {
						subtestOpenBraces[bodyBrace] = title
					}
				} else {
					dynamicCount++
				}
				if hasBodyBrace {
					i = bodyBrace
				} else {
					i = pos
				}
				continue
			}
		}

		i++
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, item := range rawLiterals {
		titleCounts[item.title]++
	}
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
			if !item.budgetReserved && !budget.Reserve(len(item.title)) {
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
