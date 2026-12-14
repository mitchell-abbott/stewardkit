package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

const (
	rbTokVar    = "VAR"
	rbTokRegex  = "REGEX"
	rbTokSymbol = "SYMBOL"
	rbTokKWKey  = "KW_KEY"
)

var (
	rbTestFileRE = regexp.MustCompile(`(?:^test_.*|_spec|_test)\.rb$`)

	rbPairedDelims = map[byte]byte{
		'(': ')',
		'[': ']',
		'{': '}',
		'<': '>',
	}
	rbInterpPercent = map[byte]bool{
		'Q': true,
		'W': true,
		'r': true,
		'x': true,
		'I': true,
	}
	rbRawPercent = map[byte]bool{
		'q': true,
		'w': true,
		'i': true,
		's': true,
	}
	rbValueEndKinds = map[string]bool{
		rbTokVar:           true,
		TokNumber:          true,
		TokString:          true,
		TokRawString:       true,
		TokTemplateDynamic: true,
		rbTokRegex:         true,
		rbTokSymbol:        true,
	}
	rbNonArgStartPuncts = map[string]bool{
		".": true,
		"&": true,
		"=": true,
		"+": true,
		"-": true,
		"*": true,
		"/": true,
		"%": true,
		"|": true,
		"<": true,
		">": true,
		"!": true,
		"^": true,
		"[": true,
		"?": true,
	}
	rbLoopHeaderKeywords = map[string]bool{
		"for":   true,
		"while": true,
		"until": true,
	}
	rbRegexPrecedingKeywords = map[string]bool{
		"if":     true,
		"unless": true,
		"while":  true,
		"until":  true,
		"when":   true,
		"and":    true,
		"or":     true,
		"not":    true,
		"return": true,
		"yield":  true,
		"then":   true,
		"else":   true,
		"elsif":  true,
		"do":     true,
		"case":   true,
		"begin":  true,
	}
	rbCondBlockOpeners = map[string]bool{
		"if":     true,
		"unless": true,
		"while":  true,
		"until":  true,
		"for":    true,
	}
	rbCondStartPrevIdents = map[string]bool{
		"do":     true,
		"then":   true,
		"else":   true,
		"elsif":  true,
		"when":   true,
		"rescue": true,
		"ensure": true,
		"and":    true,
		"or":     true,
		"not":    true,
		"begin":  true,
	}
	rbRSpecSuites = map[string]bool{
		"describe": true,
		"context":  true,
		"feature":  true,
	}
	rbRSpecExamples = map[string]bool{
		"it":       true,
		"specify":  true,
		"example":  true,
		"scenario": true,
		"xit":      true,
		"fit":      true,
	}
	rbOperatorPuncts = map[string]bool{
		"=": true,
		"!": true,
		"<": true,
		">": true,
		"~": true,
		"+": true,
		"-": true,
		"*": true,
		"/": true,
		"%": true,
		"&": true,
		"|": true,
		"^": true,
		"@": true,
		"`": true,
	}
)

type rbScanFrame struct {
	kind       string // "interp" | "dquote" | "backtick" | "percent"
	depth      int
	isDynamic  bool
	spec       byte
	openDelim  byte
	closeDelim byte
	isInterp   bool
	isPaired   bool
}

type rbPercentHeader struct {
	spec       byte
	openDelim  byte
	closeDelim byte
	isInterp   bool
	isPaired   bool
	bodyStart  int
}

type rbPendingHeredoc struct {
	tokIdx      int
	label       string
	allowIndent bool
	isInterp    bool
}

type rbRegexVisit struct {
	pos int
	bit byte
}

type rbDescribeNode struct {
	parent         *rbDescribeNode
	name           string
	seq            int
	depth          int
	totalNameBytes int
}

func rbPushDescribe(parent *rbDescribeNode, name string, seq int) *rbDescribeNode {
	if parent == nil {
		return &rbDescribeNode{
			name:           name,
			seq:            seq,
			depth:          1,
			totalNameBytes: len(name),
		}
	}
	return &rbDescribeNode{
		parent:         parent,
		name:           name,
		seq:            seq,
		depth:          parent.depth + 1,
		totalNameBytes: parent.totalNameBytes + len(name),
	}
}

func rbDescribeJoinedLen(endDesc, braceDesc *rbDescribeNode, sepLen int) int {
	depth := 0
	totalBytes := 0
	if endDesc != nil {
		depth += endDesc.depth
		totalBytes += endDesc.totalNameBytes
	}
	if braceDesc != nil {
		depth += braceDesc.depth
		totalBytes += braceDesc.totalNameBytes
	}
	if depth == 0 {
		return 0
	}
	if sepLen <= 0 || depth <= 1 {
		return totalBytes
	}
	return totalBytes + (depth-1)*sepLen
}

type rbEndScopeFrame struct {
	prevDescribe *rbDescribeNode
	prevClass    *ScopeNode
}

type rbDescKey struct {
	endDesc   *rbDescribeNode
	braceDesc *rbDescribeNode
}

type rbRawLiteral struct {
	endDesc        *rbDescribeNode
	braceDesc      *rbDescribeNode
	clsScope       *ScopeNode
	title          string
	budgetReserved bool
}

func rbJoinDescribeScope(endDesc, braceDesc *rbDescribeNode) string {
	if endDesc == nil && braceDesc == nil {
		return ""
	}
	if braceDesc == nil {
		depth := endDesc.depth
		parts := make([]string, depth)
		for cur := endDesc; cur != nil; cur = cur.parent {
			depth--
			parts[depth] = cur.name
		}
		return strings.Join(parts, " > ")
	}
	if endDesc == nil {
		depth := braceDesc.depth
		parts := make([]string, depth)
		for cur := braceDesc; cur != nil; cur = cur.parent {
			depth--
			parts[depth] = cur.name
		}
		return strings.Join(parts, " > ")
	}
	endNodes := make([]*rbDescribeNode, 0, endDesc.depth)
	for cur := endDesc; cur != nil; cur = cur.parent {
		endNodes = append(endNodes, cur)
	}
	braceNodes := make([]*rbDescribeNode, 0, braceDesc.depth)
	for cur := braceDesc; cur != nil; cur = cur.parent {
		braceNodes = append(braceNodes, cur)
	}
	parts := make([]string, 0, len(endNodes)+len(braceNodes))
	ei := len(endNodes) - 1
	bi := len(braceNodes) - 1
	for ei >= 0 && bi >= 0 {
		if endNodes[ei].seq < braceNodes[bi].seq {
			parts = append(parts, endNodes[ei].name)
			ei--
		} else {
			parts = append(parts, braceNodes[bi].name)
			bi--
		}
	}
	for ei >= 0 {
		parts = append(parts, endNodes[ei].name)
		ei--
	}
	for bi >= 0 {
		parts = append(parts, braceNodes[bi].name)
		bi--
	}
	return strings.Join(parts, " > ")
}

// IsRubyTestFile reports whether path matches Ruby test file conventions (*_spec.rb, *_test.rb, test_*.rb).
func IsRubyTestFile(path, relPosix string) bool {
	_ = relPosix
	return rbTestFileRE.MatchString(filepath.Base(path))
}

func rbDecodeSingleString(raw string) string {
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

func rbScanSingleQuote(source string, start int) (int, string, int) {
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
			return j + 1, rbDecodeSingleString(source[start+1 : j]), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, rbDecodeSingleString(source[start+1 : n]), newlines
}

func rbParsePercentHeader(source string, start int, tokens []Token, line int, hasLine bool) (rbPercentHeader, bool) {
	n := len(source)
	if start+1 >= n || source[start] != '%' {
		return rbPercentHeader{}, false
	}
	if start > 0 {
		if prevIsAlnum(source, start) || source[start-1] == '_' || source[start-1] == ')' || source[start-1] == ']' {
			return rbPercentHeader{}, false
		}
	}
	if len(tokens) > 0 {
		prev := tokens[len(tokens)-1]
		if (!hasLine || prev.Line == line) &&
			(rbValueEndKinds[prev.Kind] || (prev.Kind == TokPunct && (prev.Value == ")" || prev.Value == "]" || prev.Value == "}"))) {
			return rbPercentHeader{}, false
		}
	}

	p := start + 1
	var spec byte
	var openDelim byte
	if rbInterpPercent[source[p]] || rbRawPercent[source[p]] {
		spec = source[p]
		p++
		if p >= n {
			return rbPercentHeader{}, false
		}
		alnum, _ := runeAtAlnum(source, p)
		isSp, _ := runeAtSpace(source, p)
		if alnum || isSp {
			return rbPercentHeader{}, false
		}
		openDelim = source[p]
	} else if _, ok := rbPairedDelims[source[p]]; ok {
		openDelim = source[p]
	} else {
		return rbPercentHeader{}, false
	}

	isInterp := rbInterpPercent[spec] || spec == 0
	closeDelim, isPaired := rbPairedDelims[openDelim]
	if !isPaired {
		closeDelim = openDelim
	}
	return rbPercentHeader{
		spec:       spec,
		openDelim:  openDelim,
		closeDelim: closeDelim,
		isInterp:   isInterp,
		isPaired:   isPaired,
		bodyStart:  p + 1,
	}, true
}

func rbScanSingleQuoteBounded(source string, start, limit int) (int, int, bool) {
	j := start + 1
	newlines := 0
	for j < limit {
		c := source[j]
		if c == '\\' && j+1 < limit && (source[j+1] == '\'' || source[j+1] == '\\') {
			j += 2
			continue
		}
		if c == '\'' {
			return j + 1, newlines, true
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return limit, newlines, false
}

// rbScanNested iteratively scans nested Ruby #{...}, "...", `...`, and % literals in O(N) time.
func rbScanNested(
	source string,
	start int,
	initialFrame rbScanFrame,
	maxSteps int,
	hasMaxSteps bool,
) (endPos int, closeBodyEnd int, newlines int, closed bool, stepsUsed int, rootDynamic bool) {
	n := len(source)
	j := start
	closeBodyEnd = n
	stepsLeft := maxSteps
	stack := []rbScanFrame{initialFrame}

	for j < n && len(stack) > 0 {
		if hasMaxSteps {
			if stepsLeft <= 0 {
				return j, closeBodyEnd, newlines, false, maxSteps, rootDynamic
			}
			stepsLeft--
		}

		topIdx := len(stack) - 1
		c := source[j]

		switch stack[topIdx].kind {
		case "interp":
			if c == '\n' {
				newlines++
				j++
				continue
			}
			if c == '#' {
				if !hasMaxSteps {
					relNL := strings.IndexByte(source[j+1:], '\n')
					if relNL == -1 {
						return n, n, newlines, false, 0, rootDynamic
					}
					newlines++
					j = j + 1 + relNL + 1
					continue
				}
				searchEnd := min(n, j+1+stepsLeft)
				relNL := strings.IndexByte(source[j+1:searchEnd], '\n')
				if relNL == -1 {
					stepsLeft = max(0, stepsLeft-(searchEnd-(j+1)))
					return searchEnd, n, newlines, false, maxSteps - stepsLeft, rootDynamic
				}
				nl := j + 1 + relNL
				stepsLeft = max(0, stepsLeft-(nl-j))
				newlines++
				j = nl + 1
				continue
			}
			if c == '\'' {
				if !hasMaxSteps {
					var added int
					j, added, _ = rbScanSingleQuoteBounded(source, j, n)
					newlines += added
					continue
				}
				limit := min(n, j+1+stepsLeft)
				oldJ := j
				var added int
				var sqClosed bool
				j, added, sqClosed = rbScanSingleQuoteBounded(source, oldJ, limit)
				newlines += added
				stepsLeft = max(0, stepsLeft-(j-(oldJ+1)))
				if !sqClosed {
					return j, n, newlines, false, maxSteps - stepsLeft, rootDynamic
				}
				continue
			}
			if c == '"' {
				stack = append(stack, rbScanFrame{kind: "dquote", depth: 1})
				j++
				continue
			}
			if c == '`' {
				stack = append(stack, rbScanFrame{kind: "backtick", depth: 1})
				j++
				continue
			}
			if c == '%' {
				if hdr, ok := rbParsePercentHeader(source, j, nil, 0, false); ok {
					stack = append(stack, rbScanFrame{
						kind:       "percent",
						depth:      1,
						spec:       hdr.spec,
						openDelim:  hdr.openDelim,
						closeDelim: hdr.closeDelim,
						isInterp:   hdr.isInterp,
						isPaired:   hdr.isPaired,
					})
					j = hdr.bodyStart
					continue
				}
			}
			if c == '{' {
				stack[topIdx].depth++
				j++
				continue
			}
			if c == '}' {
				stack[topIdx].depth--
				j++
				if stack[topIdx].depth == 0 {
					popped := stack[topIdx]
					stack = stack[:topIdx]
					if len(stack) == 0 {
						rootDynamic = popped.isDynamic
						closed = true
					}
				}
				continue
			}
			j++
			continue

		case "dquote":
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' {
				bodyEnd := j
				j++
				popped := stack[topIdx]
				stack = stack[:topIdx]
				if len(stack) == 0 {
					rootDynamic = popped.isDynamic
					closeBodyEnd = bodyEnd
					closed = true
				}
				continue
			}
			if c == '#' && j+1 < n && source[j+1] == '{' {
				stack[topIdx].isDynamic = true
				stack = append(stack, rbScanFrame{kind: "interp", depth: 1})
				j += 2
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue

		case "backtick":
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '`' {
				bodyEnd := j
				j++
				popped := stack[topIdx]
				stack = stack[:topIdx]
				if len(stack) == 0 {
					rootDynamic = popped.isDynamic
					closeBodyEnd = bodyEnd
					closed = true
				}
				continue
			}
			if c == '#' && j+1 < n && source[j+1] == '{' {
				stack = append(stack, rbScanFrame{kind: "interp", depth: 1})
				j += 2
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue

		default: // "percent"
			if c == '\\' {
				if stack[topIdx].isInterp {
					if j+1 < n && source[j+1] == '\n' {
						newlines++
					}
					j = nextRuneEnd(source, j+1)
					continue
				}
				if j+1 < n && (source[j+1] == '\\' ||
					source[j+1] == stack[topIdx].closeDelim ||
					(stack[topIdx].isPaired && source[j+1] == stack[topIdx].openDelim)) {
					j += 2
					continue
				}
			}
			if stack[topIdx].isInterp && c == '#' && j+1 < n && source[j+1] == '{' {
				stack[topIdx].isDynamic = true
				stack = append(stack, rbScanFrame{kind: "interp", depth: 1})
				j += 2
				continue
			}
			if stack[topIdx].isPaired && c == stack[topIdx].openDelim {
				stack[topIdx].depth++
				j++
				continue
			}
			if c == stack[topIdx].closeDelim {
				stack[topIdx].depth--
				if stack[topIdx].depth == 0 {
					bodyEnd := j
					j++
					if stack[topIdx].spec == 'r' {
						if !hasMaxSteps {
							for j < n {
								alpha, sz := runeAtAlpha(source, j)
								if !alpha {
									break
								}
								j += sz
							}
						} else {
							for j < n {
								alpha, sz := runeAtAlpha(source, j)
								if !alpha {
									break
								}
								if stepsLeft <= 0 {
									return j, closeBodyEnd, newlines, false, maxSteps, rootDynamic
								}
								stepsLeft--
								j += sz
							}
						}
					}
					popped := stack[topIdx]
					stack = stack[:topIdx]
					if len(stack) == 0 {
						rootDynamic = popped.isDynamic
						closeBodyEnd = bodyEnd
						closed = true
					}
					continue
				}
				j++
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
		}
	}

	if len(stack) > 0 {
		rootDynamic = stack[0].isDynamic
	}
	if hasMaxSteps {
		stepsUsed = maxSteps - stepsLeft
	}
	return j, closeBodyEnd, newlines, closed, stepsUsed, rootDynamic
}

func rbScanBacktick(source string, start int) (int, string, int) {
	endPos, bodyEnd, newlines, _, _, _ := rbScanNested(source, start+1, rbScanFrame{kind: "backtick", depth: 1}, 0, false)
	return endPos, source[start+1 : bodyEnd], newlines
}

func rbScanDoubleQuote(source string, start int) (int, string, string, int) {
	endPos, bodyEnd, newlines, _, _, isDynamic := rbScanNested(source, start+1, rbScanFrame{kind: "dquote", depth: 1}, 0, false)
	raw := source[start+1 : bodyEnd]
	if isDynamic {
		return endPos, TokTemplateDynamic, raw, newlines
	}
	return endPos, TokString, DecodeCString(raw), newlines
}

func rbTryPercentLiteral(source string, start int, tokens []Token, line int, hasLine bool) (int, string, string, int, bool) {
	hdr, ok := rbParsePercentHeader(source, start, tokens, line, hasLine)
	if !ok {
		return 0, "", "", 0, false
	}
	frame := rbScanFrame{
		kind:       "percent",
		depth:      1,
		spec:       hdr.spec,
		openDelim:  hdr.openDelim,
		closeDelim: hdr.closeDelim,
		isInterp:   hdr.isInterp,
		isPaired:   hdr.isPaired,
	}
	endPos, bodyEnd, newlines, closed, _, isDynamic := rbScanNested(source, hdr.bodyStart, frame, 0, false)
	body := source[hdr.bodyStart:bodyEnd]
	if isDynamic {
		return endPos, TokTemplateDynamic, body, newlines, true
	}
	if !closed {
		return endPos, TokRawString, body, newlines, true
	}
	kind := TokRawString
	if hdr.spec == 'q' || hdr.spec == 'Q' || hdr.spec == 0 {
		kind = TokString
	}
	val := body
	if hdr.spec == 'Q' || hdr.spec == 0 {
		val = DecodeCString(body)
	}
	return endPos, kind, val, newlines, true
}

func rbTryHeredocOpener(source string, start int, tokens []Token, line int) (int, string, bool, bool, bool) {
	n := len(source)
	if !strings.HasPrefix(source[start:], "<<") {
		return 0, "", false, false, false
	}
	if start > 0 {
		if prevIsAlnum(source, start) {
			return 0, "", false, false, false
		}
		switch source[start-1] {
		case '_', '?', '!', ')', ']', '}', '"', '\'':
			return 0, "", false, false, false
		}
	}
	if len(tokens) > 0 {
		prev := tokens[len(tokens)-1]
		if prev.Line == line {
			if prev.Kind == TokIdent && prev.Value == "class" {
				return 0, "", false, false, false
			}
			if rbValueEndKinds[prev.Kind] || (prev.Kind == TokPunct && (prev.Value == ")" || prev.Value == "]" || prev.Value == "}")) {
				return 0, "", false, false, false
			}
		}
	}
	p := start + 2
	allowIndent := false
	if p < n && (source[p] == '-' || source[p] == '~') {
		allowIndent = true
		p++
	}
	var quote byte
	if p < n && (source[p] == '\'' || source[p] == '"' || source[p] == '`') {
		quote = source[p]
		p++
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

func rbConsumePendingHeredocs(source string, start int, pending *[]rbPendingHeredoc, tokens []Token) (int, int) {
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
		isDyn := h.isInterp && strings.Contains(body, "#{")
		oldTok := tokens[h.tokIdx]
		kind := TokRawString
		if isDyn {
			kind = TokTemplateDynamic
		}
		tokens[h.tokIdx] = Token{Kind: kind, Value: body, Line: oldTok.Line}
	}

	*pending = (*pending)[:0]
	return cur, linesAdded
}

func rbCanStartRegex(tokens []Token, source string, idx int) bool {
	if len(tokens) == 0 {
		return true
	}
	prev := tokens[len(tokens)-1]
	if prev.Kind == TokIdent {
		if rbRegexPrecedingKeywords[prev.Value] {
			return true
		}
		// Unparenthesized method call with regex arg: `match /don't/`
		if idx > 0 &&
			(source[idx-1] == ' ' || source[idx-1] == '\t' || source[idx-1] == '\n' || source[idx-1] == '\r') &&
			idx+1 < len(source) &&
			source[idx+1] != ' ' && source[idx+1] != '\t' && source[idx+1] != '\n' && source[idx+1] != '\r' && source[idx+1] != '=' {
			return true
		}
		return false
	}
	if prev.Kind == rbTokKWKey {
		return true
	}
	if prev.Kind == TokPunct {
		return prev.Value != ")" && prev.Value != "]" && prev.Value != "}"
	}
	return false
}

func rbTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	var pendingHeredocs []rbPendingHeredoc
	i := 0
	n := len(source)
	line := 1
	// Lazy 2-state memoization for failed speculative regex scans:
	// bit 1 = failed with inClass=false, bit 2 = failed with inClass=true
	var failedRegexStates []byte
	// Cumulative O(N) step budget across failed speculative `#{...}` scans inside `/.../`
	failedInterpBudget := max(4096, 2*n)

	for i < n {
		ch := source[i]

		// Column-0 `__END__` data section terminator
		if ch == '_' &&
			(i == 0 || source[i-1] == '\n') &&
			strings.HasPrefix(source[i:], "__END__") &&
			(i+7 == n || source[i+7] == '\n' || source[i+7] == '\r') {
			break
		}

		// Column-0 `=begin` ... `=end` block comment
		if ch == '=' &&
			(i == 0 || source[i-1] == '\n') &&
			strings.HasPrefix(source[i:], "=begin") {
			afterOK := i+6 == n
			if !afterOK {
				isSp, _ := runeAtSpace(source, i+6)
				afterOK = isSp
			}
			if afterOK {
				relNL := strings.IndexByte(source[i+6:], '\n')
				if relNL == -1 {
					break
				}
				line++
				cur := i + 6 + relNL + 1
				for cur < n {
					nxtRelNL := strings.IndexByte(source[cur:], '\n')
					lineEnd := n
					if nxtRelNL != -1 {
						lineEnd = cur + nxtRelNL
					}
					rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
					isEnd := rawLine == "=end"
					if !isEnd && strings.HasPrefix(rawLine, "=end") && len(rawLine) > 4 {
						isSp, _ := runeAtSpace(rawLine, 4)
						isEnd = isSp
					}
					if isEnd {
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

		// Newline (flush pending heredocs)
		if ch == '\n' {
			line++
			i++
			if len(pendingHeredocs) > 0 {
				var added int
				i, added = rbConsumePendingHeredocs(source, i, &pendingHeredocs, tokens)
				line += added
			}
			continue
		}

		if isSp, spSz := runeAtSpace(source, i); isSp {
			i += spSz
			continue
		}

		// `#` line comment (leave newline for heredoc flush!)
		if ch == '#' {
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 1 + relNL
			continue
		}

		// Heredoc opener `<<EOF`, `<<-EOF`, `<<~'EOF'`, etc.
		if ch == '<' && strings.HasPrefix(source[i:], "<<") {
			if endPos, label, allowIndent, isInterp, ok := rbTryHeredocOpener(source, i, tokens, line); ok {
				tokIdx := len(tokens)
				tokens = append(tokens, Token{Kind: TokRawString, Value: "", Line: line})
				pendingHeredocs = append(pendingHeredocs, rbPendingHeredoc{
					tokIdx:      tokIdx,
					label:       label,
					allowIndent: allowIndent,
					isInterp:    isInterp,
				})
				i = endPos
				continue
			}
		}

		// Single-quoted string `'...'`
		if ch == '\'' {
			endPos, val, added := rbScanSingleQuote(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Double-quoted string `"..."` with `#{...}`
		if ch == '"' {
			endPos, kind, val, added := rbScanDoubleQuote(source, i)
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Backtick command literal `` `...` `` (preserving `def \`(...)` and `obj.\`(...)`)
		if ch == '`' && !(len(tokens) > 0 &&
			((tokens[len(tokens)-1].Kind == TokIdent && tokens[len(tokens)-1].Value == "def") ||
				(tokens[len(tokens)-1].Kind == TokPunct && tokens[len(tokens)-1].Value == "."))) {
			endPos, raw, added := rbScanBacktick(source, i)
			tokens = append(tokens, Token{Kind: TokTemplateDynamic, Value: raw, Line: line})
			line += added
			i = endPos
			continue
		}

		// Percent literals `%q`, `%Q`, `%w`, `%W`, `%r`, `%x`, `%i`, `%I`, `%s`, `%(...)`
		if ch == '%' {
			if endPos, kind, val, added, ok := rbTryPercentLiteral(source, i, tokens, line, true); ok {
				tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Single-line regex literal `/.../`
		if ch == '/' && rbCanStartRegex(tokens, source, i) {
			j := i + 1
			inClass := false
			closed := false
			regexNewlines := 0
			scanInterpSteps := 0
			var visited []rbRegexVisit
			for j < n {
				var bit byte = 1
				if inClass {
					bit = 2
				}
				if failedRegexStates != nil && (failedRegexStates[j]&bit) != 0 {
					break
				}
				visited = append(visited, rbRegexVisit{pos: j, bit: bit})
				c := source[j]
				if c == '\\' {
					if j+1 < n && source[j+1] == '\n' {
						regexNewlines++
					}
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '#' && j+1 < n && source[j+1] == '{' {
					remaining := failedInterpBudget - scanInterpSteps
					if remaining <= 0 {
						break
					}
					interpEnd, _, added, interpClosed, used, _ := rbScanNested(
						source,
						j+2,
						rbScanFrame{kind: "interp", depth: 1},
						remaining,
						true,
					)
					scanInterpSteps += used
					if !interpClosed {
						j = interpEnd
						break
					}
					j = interpEnd
					regexNewlines += added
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
				tokens = append(tokens, Token{Kind: rbTokRegex, Value: source[i:j], Line: line})
				line += regexNewlines
				i = j
				continue
			}
			if scanInterpSteps > 0 {
				failedInterpBudget = max(0, failedInterpBudget-scanInterpSteps)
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

		// Symbols `:foo`, `:"foo"`, `:'foo'` (preserving `::`)
		if ch == ':' && !strings.HasPrefix(source[i:], "::") {
			prevBlocksSym := false
			if i > 0 {
				prevBlocksSym = prevIsAlnum(source, i) ||
					source[i-1] == '_' || source[i-1] == ')' || source[i-1] == ']' || source[i-1] == ':'
			}
			if !prevBlocksSym {
				if i+1 < n && source[i+1] == '"' {
					endPos, _, val, added := rbScanDoubleQuote(source, i+1)
					tokens = append(tokens, Token{Kind: rbTokSymbol, Value: val, Line: line})
					line += added
					i = endPos
					continue
				}
				if i+1 < n && source[i+1] == '\'' {
					endPos, val, added := rbScanSingleQuote(source, i+1)
					tokens = append(tokens, Token{Kind: rbTokSymbol, Value: val, Line: line})
					line += added
					i = endPos
					continue
				}
				if i+1 < n {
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
						if j < n && (source[j] == '?' || source[j] == '!' || source[j] == '=') {
							j++
						}
						tokens = append(tokens, Token{Kind: rbTokSymbol, Value: source[i+1 : j], Line: line})
						i = j
						continue
					}
				}
			}
		}

		// Instance / class / global variables `@foo`, `@@foo`, `$foo`
		if ch == '@' || ch == '$' {
			p := i + 1
			if ch == '@' && p < n && source[p] == '@' {
				p++
			}
			if p < n {
				alpha, sz := runeAtAlpha(source, p)
				if alpha || source[p] == '_' {
					j := p + sz
					if !alpha {
						j = p + 1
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
					tokens = append(tokens, Token{Kind: rbTokVar, Value: source[i:j], Line: line})
					i = j
					continue
				}
			}
		}

		// Identifiers and keyword hash keys (`end:`, `do:`, `test:`)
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
			if j < n && source[j] == ':' && !strings.HasPrefix(source[j:], "::") {
				tokens = append(tokens, Token{Kind: rbTokKWKey, Value: ident, Line: line})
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

func rbIsMemberAccess(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && prev.Value == "." {
		return true
	}
	if prev.Kind == TokPunct &&
		prev.Value == ":" &&
		idx >= 2 &&
		tokens[idx-2].Kind == TokPunct &&
		tokens[idx-2].Value == ":" {
		return true
	}
	return false
}

func rbIsStmtStart(tokens []Token, idx int) bool {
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
	if prev.Kind == TokIdent && (prev.Value == "do" || prev.Value == "then" || prev.Value == "else") {
		return true
	}
	if prev.Kind == TokPunct && prev.Value == "|" {
		// Block param list `|x| it "foo" do`
		return true
	}
	return false
}

func rbIsCondOpener(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Line < tokens[idx].Line {
		return true
	}
	if prev.Kind == TokPunct {
		switch prev.Value {
		case ";", "(", "[", "{", ",", "=", "?", ":", "|":
			return true
		case ">":
			if idx >= 2 && tokens[idx-2].Kind == TokPunct && (tokens[idx-2].Value == "=" || tokens[idx-2].Value == "-") {
				return true
			}
		}
	}
	if prev.Kind == rbTokKWKey {
		return true
	}
	if prev.Kind == TokIdent && rbCondStartPrevIdents[prev.Value] {
		return true
	}
	return false
}

func rbIsEndlessDef(tokens []Token, defIdx int, dt *DelimTable) bool {
	total := len(tokens)
	lineNo := tokens[defIdx].Line
	pos := defIdx + 1
	// Skip optional receiver `self.` / `Const.` / `var.`
	if pos+2 < total &&
		(tokens[pos].Kind == TokIdent || tokens[pos].Kind == rbTokVar) &&
		tokens[pos+1].Kind == TokPunct &&
		tokens[pos+1].Value == "." {
		pos += 2
	}
	if pos >= total || tokens[pos].Line != lineNo {
		return false
	}

	// Consume method name (identifier, setter `name=`, or operator `==`, `<=>`, `[]=`, etc.)
	if tokens[pos].Kind == TokIdent {
		pos++
		// Setter `def name=(val)` — `=` immediately followed by `(` is part of method name
		if pos+1 < total &&
			tokens[pos].Line == lineNo &&
			tokens[pos].Kind == TokPunct &&
			tokens[pos].Value == "=" &&
			tokens[pos+1].Kind == TokPunct &&
			tokens[pos+1].Value == "(" {
			pos++
		}
	} else if tokens[pos].Kind == TokPunct {
		if tokens[pos].Value == "[" &&
			pos+1 < total &&
			tokens[pos+1].Kind == TokPunct &&
			tokens[pos+1].Value == "]" {
			pos += 2
			if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "=" {
				pos++
			}
		} else {
			opStart := pos
			for pos < total &&
				pos-opStart < 3 &&
				tokens[pos].Line == lineNo &&
				tokens[pos].Kind == TokPunct &&
				rbOperatorPuncts[tokens[pos].Value] {
				pos++
			}
		}
	} else {
		return false
	}

	if pos < total && tokens[pos].Line == lineNo && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
		after, ok := dt.SkipBalanced(tokens, pos, "(")
		if !ok {
			return false
		}
		pos = after
	}

	return pos < total &&
		tokens[pos].Line == lineNo &&
		tokens[pos].Kind == TokPunct &&
		tokens[pos].Value == "=" &&
		!(pos+1 < total &&
			tokens[pos+1].Kind == TokPunct &&
			(tokens[pos+1].Value == "=" || tokens[pos+1].Value == ">" || tokens[pos+1].Value == "~"))
}

func rbIsHashBrace(tokens []Token, braceIdx int) bool {
	if braceIdx == 0 {
		return false
	}
	prev := tokens[braceIdx-1]
	if prev.Kind == rbTokKWKey {
		return true
	}
	if prev.Kind == TokPunct {
		switch prev.Value {
		case ",", "(", "[", "=":
			return true
		case ">":
			if braceIdx >= 2 && tokens[braceIdx-2].Kind == TokPunct && tokens[braceIdx-2].Value == "=" {
				return true
			}
		}
	}
	return false
}

func rbExtractCallFirstArg(tokens []Token, startIdx, stmtLine int, dt *DelimTable) (argTokens []Token, isValid bool, resumeIdx int, blockIdx int, hasBlock bool) {
	total := len(tokens)
	if startIdx >= total {
		return nil, false, startIdx, 0, false
	}

	scan := startIdx

	// Parenthesized call `it("name", ...) do` / `it("name") { ... }`
	if tokens[scan].Kind == TokPunct && tokens[scan].Value == "(" {
		afterCall, ok := dt.SkipBalanced(tokens, scan, "(")
		if !ok {
			return nil, false, scan + 1, 0, false
		}
		closeIdx := afterCall - 1
		pos := scan + 1
		for pos < closeIdx {
			tk := tokens[pos]
			if tk.Kind == TokPunct && (tk.Value == "(" || tk.Value == "[" || tk.Value == "{") {
				after, matched := dt.SkipBalanced(tokens, pos, tk.Value)
				if !matched || after > closeIdx {
					argTokens = append(argTokens, tk)
					break
				}
				argTokens = append(argTokens, tk, tokens[after-1])
				pos = after
				continue
			}
			if tk.Kind == TokPunct && tk.Value == "," {
				break
			}
			argTokens = append(argTokens, tk)
			pos++
		}
		if afterCall < total &&
			((tokens[afterCall].Kind == TokIdent && tokens[afterCall].Value == "do") ||
				(tokens[afterCall].Kind == TokPunct && tokens[afterCall].Value == "{")) {
			return argTokens, true, afterCall, afterCall, true
		}
		isPending := afterCall >= total ||
			tokens[afterCall].Line > tokens[afterCall-1].Line ||
			(tokens[afterCall].Kind == TokPunct && (tokens[afterCall].Value == ";" || tokens[afterCall].Value == "}")) ||
			(tokens[afterCall].Kind == TokIdent && tokens[afterCall].Value == "end")
		return argTokens, isPending, afterCall, 0, false
	}

	// Unparenthesized call: reject member access, assignment, or infix operator right after keyword
	if tokens[scan].Line > stmtLine {
		return nil, false, scan, 0, false
	}
	if tokens[scan].Kind == TokPunct && rbNonArgStartPuncts[tokens[scan].Value] {
		return nil, false, scan, 0, false
	}

	pos := scan
	curLine := stmtLine
	collectingFirst := true

	for pos < total {
		tk := tokens[pos]
		if tk.Line > curLine {
			break
		}
		if tk.Kind == TokIdent && tk.Value == "do" {
			return argTokens, true, pos, pos, true
		}
		if tk.Kind == TokPunct && tk.Value == "{" {
			if rbIsHashBrace(tokens, pos) {
				afterHash, ok := dt.SkipBalanced(tokens, pos, "{")
				if !ok {
					return argTokens, false, pos + 1, 0, false
				}
				if collectingFirst {
					argTokens = append(argTokens, tk, tokens[afterHash-1])
				}
				pos = afterHash
				curLine = tokens[pos-1].Line
				continue
			}
			return argTokens, true, pos, pos, true
		}
		if tk.Kind == TokPunct && (tk.Value == ";" || tk.Value == "}") {
			break
		}
		if tk.Kind == TokIdent && tk.Value == "end" {
			break
		}
		if tk.Kind == TokPunct && tk.Value == "," {
			collectingFirst = false
			pos++
			// Trailing comma continues onto the next line in Ruby
			if pos < total && tokens[pos].Line > curLine {
				curLine = tokens[pos].Line
			}
			continue
		}
		if tk.Kind == TokPunct && (tk.Value == "(" || tk.Value == "[") {
			afterGroup, ok := dt.SkipBalanced(tokens, pos, tk.Value)
			if !ok {
				if collectingFirst {
					argTokens = append(argTokens, tk)
				}
				pos = total
				break
			}
			if collectingFirst {
				argTokens = append(argTokens, tk, tokens[afterGroup-1])
			}
			pos = afterGroup
			curLine = tokens[pos-1].Line
			continue
		}
		if collectingFirst {
			argTokens = append(argTokens, tk)
		}
		curLine = tk.Line
		pos++
	}

	// No block found; valid only as a clean statement-ending pending call
	if pos < total && tokens[pos].Line == curLine {
		if !((tokens[pos].Kind == TokPunct && (tokens[pos].Value == ";" || tokens[pos].Value == "}")) ||
			(tokens[pos].Kind == TokIdent && tokens[pos].Value == "end")) {
			return argTokens, false, pos, 0, false
		}
	}
	return argTokens, true, pos, 0, false
}

// DiscoverRubyTests extracts RSpec, Minitest, Rails ActiveSupport, and InSpec tests from a Ruby test file.
func DiscoverRubyTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverRubyTestsSource(source), nil
}

// DiscoverRubyTestsSource extracts RSpec, Minitest, Rails ActiveSupport, and InSpec tests from Ruby source text.
func DiscoverRubyTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := rbTokenize(source)
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	// Separate O(1) LIFO stacks for `end`-terminated and `}`-terminated scopes so
	// unmatched `}` / `end` never scan or shift across the other stack.
	var endStack []rbEndScopeFrame
	var braceStack []*rbDescribeNode
	var currentEndDescribe *rbDescribeNode
	var currentBraceDescribe *rbDescribeNode
	var currentClass *ScopeNode
	nextDescSeq := 0
	var classDotCache map[*ScopeNode]string

	describeBlockIndices := make(map[int]string)
	inLoopHeader := false
	loopHeaderLine := -1

	budget := NewTestOutputBudget()
	var rawLiterals []rbRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if inLoopHeader && (tk.Line > loopHeaderLine || (tk.Kind == TokPunct && tk.Value == ";")) {
			inLoopHeader = false
		}

		// Brace blocks `{ ... }`
		if tk.Kind == TokPunct && tk.Value == "{" {
			braceStack = append(braceStack, currentBraceDescribe)
			if suiteName, ok := describeBlockIndices[i]; ok {
				delete(describeBlockIndices, i)
				nextDescSeq++
				currentBraceDescribe = rbPushDescribe(currentBraceDescribe, suiteName, nextDescSeq)
			}
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(braceStack) > 0 {
				currentBraceDescribe = braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
			}
			i++
			continue
		}

		// `end` closes the innermost `"end"` scope in O(1)
		if tk.Kind == TokIdent && tk.Value == "end" && !rbIsMemberAccess(tokens, i) {
			if len(endStack) > 0 {
				top := endStack[len(endStack)-1]
				endStack = endStack[:len(endStack)-1]
				currentEndDescribe = top.prevDescribe
				currentClass = top.prevClass
			}
			inLoopHeader = false
			i++
			continue
		}

		// `do` opens an `"end"` scope (unless consuming optional `for`/`while`/`until` header `do`)
		if tk.Kind == TokIdent && tk.Value == "do" && !rbIsMemberAccess(tokens, i) {
			if inLoopHeader {
				inLoopHeader = false
				i++
				continue
			}
			endStack = append(endStack, rbEndScopeFrame{
				prevDescribe: currentEndDescribe,
				prevClass:    currentClass,
			})
			if suiteName, ok := describeBlockIndices[i]; ok {
				delete(describeBlockIndices, i)
				nextDescSeq++
				currentEndDescribe = rbPushDescribe(currentEndDescribe, suiteName, nextDescSeq)
			}
			i++
			continue
		}

		// `class <Name>` / `class << self`
		if tk.Kind == TokIdent && tk.Value == "class" && !rbIsMemberAccess(tokens, i) {
			endStack = append(endStack, rbEndScopeFrame{
				prevDescribe: currentEndDescribe,
				prevClass:    currentClass,
			})
			if i+2 < total &&
				tokens[i+1].Kind == TokPunct &&
				tokens[i+1].Value == "<" &&
				tokens[i+2].Kind == TokPunct &&
				tokens[i+2].Value == "<" {
				i += 3
				continue
			}
			if i+1 < total && tokens[i+1].Kind == TokIdent {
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
				currentClass = PushScope(currentClass, strings.Join(parts, "."))
				i = pos
				continue
			}
			i++
			continue
		}

		// `def <name>` (Minitest `def test_*`)
		if tk.Kind == TokIdent && tk.Value == "def" && !rbIsMemberAccess(tokens, i) {
			if !rbIsEndlessDef(tokens, i, dt) {
				endStack = append(endStack, rbEndScopeFrame{
					prevDescribe: currentEndDescribe,
					prevClass:    currentClass,
				})
			}
			if i+1 < total && tokens[i+1].Kind == TokIdent {
				isSingleton := i+2 < total && tokens[i+2].Kind == TokPunct && tokens[i+2].Value == "."
				if !isSingleton && strings.HasPrefix(tokens[i+1].Value, "test_") {
					methodName := tokens[i+1].Value
					if currentClass != nil {
						if !budget.ReserveQualified(currentClass.JoinedLen(1), 1, len(methodName)) {
							return ExceededOutputBudgetResult()
						}
						if classDotCache == nil {
							classDotCache = make(map[*ScopeNode]string)
						}
						prefix := currentClass.JoinCached(".", classDotCache)
						rawLiterals = append(rawLiterals, rbRawLiteral{
							title:          prefix + "." + methodName,
							budgetReserved: true,
						})
					} else {
						if !budget.Reserve(len(methodName)) {
							return ExceededOutputBudgetResult()
						}
						rawLiterals = append(rawLiterals, rbRawLiteral{
							title:          methodName,
							budgetReserved: true,
						})
					}
				}
				i += 2
				continue
			}
			i++
			continue
		}

		// Other always-block openers: `module`, `begin`, `case`
		if tk.Kind == TokIdent &&
			(tk.Value == "module" || tk.Value == "begin" || tk.Value == "case") &&
			!rbIsMemberAccess(tokens, i) {
			endStack = append(endStack, rbEndScopeFrame{
				prevDescribe: currentEndDescribe,
				prevClass:    currentClass,
			})
			i++
			continue
		}

		// Conditional block openers (`if`, `unless`, `while`, `until`, `for`) — skip postfix modifiers
		if tk.Kind == TokIdent &&
			rbCondBlockOpeners[tk.Value] &&
			!rbIsMemberAccess(tokens, i) &&
			rbIsCondOpener(tokens, i) {
			endStack = append(endStack, rbEndScopeFrame{
				prevDescribe: currentEndDescribe,
				prevClass:    currentClass,
			})
			if rbLoopHeaderKeywords[tk.Value] {
				inLoopHeader = true
				loopHeaderLine = tk.Line
			}
			i++
			continue
		}

		// `RSpec.describe ...`
		isRSpecDescribe := tk.Kind == TokIdent &&
			tk.Value == "RSpec" &&
			rbIsStmtStart(tokens, i) &&
			i+2 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "." &&
			tokens[i+2].Kind == TokIdent &&
			rbRSpecSuites[tokens[i+2].Value]
		if isRSpecDescribe || (tk.Kind == TokIdent &&
			rbRSpecSuites[tk.Value] &&
			!rbIsMemberAccess(tokens, i) &&
			rbIsStmtStart(tokens, i)) {
			argStart := i + 1
			if isRSpecDescribe {
				argStart = i + 3
			}
			argTokens, ok, resumeIdx, blockIdx, hasBlock := rbExtractCallFirstArg(tokens, argStart, tk.Line, dt)
			if ok && hasBlock && len(argTokens) > 0 {
				if len(argTokens) == 1 &&
					(argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString || argTokens[0].Kind == TokIdent) {
					describeBlockIndices[blockIdx] = argTokens[0].Value
				} else {
					allConst := true
					var sb strings.Builder
					for _, t := range argTokens {
						if t.Kind == TokIdent || (t.Kind == TokPunct && t.Value == ":") {
							sb.WriteString(t.Value)
						} else {
							allConst = false
							break
						}
					}
					if allConst {
						describeBlockIndices[blockIdx] = strings.ReplaceAll(sb.String(), "::", ".")
					}
				}
			}
			if resumeIdx > i {
				i = resumeIdx
			} else {
				i++
			}
			continue
		}

		// RSpec examples: `it`, `specify`, `example`, `scenario`, `xit`, `fit`
		if tk.Kind == TokIdent &&
			rbRSpecExamples[tk.Value] &&
			!rbIsMemberAccess(tokens, i) &&
			rbIsStmtStart(tokens, i) {
			argTokens, ok, resumeIdx, _, hasBlock := rbExtractCallFirstArg(tokens, i+1, tk.Line, dt)
			if ok && len(argTokens) > 0 {
				if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
					rawLiterals = append(rawLiterals, rbRawLiteral{
						endDesc:   currentEndDescribe,
						braceDesc: currentBraceDescribe,
						title:     argTokens[0].Value,
					})
				} else if hasBlock {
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

		// Rails ActiveSupport `test "description" do ... end`
		if tk.Kind == TokIdent &&
			tk.Value == "test" &&
			!rbIsMemberAccess(tokens, i) &&
			rbIsStmtStart(tokens, i) &&
			i+1 < total {
			argTokens, ok, resumeIdx, _, hasBlock := rbExtractCallFirstArg(tokens, i+1, tk.Line, dt)
			if ok && hasBlock && len(argTokens) > 0 {
				if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
					item := rbRawLiteral{title: argTokens[0].Value}
					if currentEndDescribe != nil || currentBraceDescribe != nil {
						item.endDesc = currentEndDescribe
						item.braceDesc = currentBraceDescribe
					} else {
						item.clsScope = currentClass
					}
					rawLiterals = append(rawLiterals, item)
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

		// InSpec `control 'id' do ... end`
		if tk.Kind == TokIdent &&
			tk.Value == "control" &&
			!rbIsMemberAccess(tokens, i) &&
			rbIsStmtStart(tokens, i) {
			argTokens, ok, resumeIdx, blockIdx, hasBlock := rbExtractCallFirstArg(tokens, i+1, tk.Line, dt)
			hasDo := hasBlock && tokens[blockIdx].Kind == TokIdent && tokens[blockIdx].Value == "do"
			if ok && hasDo && len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
				rawLiterals = append(rawLiterals, rbRawLiteral{
					endDesc:   currentEndDescribe,
					braceDesc: currentBraceDescribe,
					title:     argTokens[0].Value,
				})
			}
			if resumeIdx > i {
				i = resumeIdx
			} else {
				i++
			}
			continue
		}

		i++
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, item := range rawLiterals {
		titleCounts[item.title]++
	}
	var descJoinCache map[rbDescKey]string
	var clsJoinCache map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 {
			if item.endDesc != nil || item.braceDesc != nil {
				if !budget.ReserveQualified(rbDescribeJoinedLen(item.endDesc, item.braceDesc, 3), 3, len(item.title)) {
					return ExceededOutputBudgetResult()
				}
				if descJoinCache == nil {
					descJoinCache = make(map[rbDescKey]string)
				}
				key := rbDescKey{endDesc: item.endDesc, braceDesc: item.braceDesc}
				prefix, ok := descJoinCache[key]
				if !ok {
					prefix = rbJoinDescribeScope(item.endDesc, item.braceDesc)
					descJoinCache[key] = prefix
				}
				literals = append(literals, prefix+" > "+item.title)
				continue
			}
			if item.clsScope != nil {
				if !budget.ReserveQualified(item.clsScope.JoinedLen(3), 3, len(item.title)) {
					return ExceededOutputBudgetResult()
				}
				if clsJoinCache == nil {
					clsJoinCache = make(map[*ScopeNode]string)
				}
				prefix := item.clsScope.JoinCached(" > ", clsJoinCache)
				literals = append(literals, prefix+" > "+item.title)
				continue
			}
		}
		if !item.budgetReserved && !budget.Reserve(len(item.title)) {
			return ExceededOutputBudgetResult()
		}
		literals = append(literals, item.title)
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}
