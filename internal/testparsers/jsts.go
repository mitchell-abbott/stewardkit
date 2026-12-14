package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	jsTokTemplateStatic = "TEMPLATE_STATIC"
	jsTokRegex          = "REGEX"
)

type jsRegexVisit struct {
	pos int
	bit byte
}

type jsTSAngleFrame struct {
	openIdx      int
	parenDepth   int
	bracketDepth int
	braceDepth   int
}

var (
	jsTestFileRE = regexp.MustCompile(`\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$`)

	jsRegexPrecedingKeywords = map[string]bool{
		"return": true,
		"case":   true,
		"throw":  true,
		"in":     true,
		"of":     true,
		"typeof": true,
		"void":   true,
		"delete": true,
		"new":    true,
		"yield":  true,
		"await":  true,
		"else":   true,
		"do":     true,
	}
	jsDeclKeywords = map[string]bool{
		"function": true,
		"const":    true,
		"let":      true,
		"var":      true,
		"class":    true,
		"import":   true,
		"export":   true,
	}
	jsSimpleModifiers = map[string]bool{
		"only":       true,
		"skip":       true,
		"todo":       true,
		"concurrent": true,
		"fails":      true,
	}
	jsCurriedModifiers = map[string]bool{
		"each":   true,
		"for":    true,
		"skipIf": true,
		"runIf":  true,
	}
	jsDescribeSimpleModifiers = map[string]bool{
		"only":       true,
		"skip":       true,
		"concurrent": true,
		"shuffle":    true,
	}
	jsDescribeCurriedModifiers = map[string]bool{
		"each":   true,
		"for":    true,
		"skipIf": true,
		"runIf":  true,
	}
)

// IsJSTestFile reports whether path matches JS/TS/TSX test file naming conventions.
func IsJSTestFile(path, relPosix string) bool {
	_ = relPosix
	return jsTestFileRE.MatchString(filepath.Base(path))
}

func jsDecodeString(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	n := len(raw)
	for i < n {
		ch := raw[i]
		if ch == '\\' && i+1 < n {
			nxt := raw[i+1]
			if nxt < utf8.RuneSelf {
				switch nxt {
				case 'n':
					out.WriteByte('\n')
				case 'r':
					out.WriteByte('\r')
				case 't':
					out.WriteByte('\t')
				case '\\':
					out.WriteByte('\\')
				case '"':
					out.WriteByte('"')
				case '\'':
					out.WriteByte('\'')
				case '`':
					out.WriteByte('`')
				default:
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
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func jsNextRuneEnd(s string, i int) int {
	if i >= len(s) {
		return len(s)
	}
	if s[i] < utf8.RuneSelf {
		return i + 1
	}
	_, sz := utf8.DecodeRuneInString(s[i:])
	return i + sz
}

func jsIsAlpha(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r), sz
}

func jsIsAlnum(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9'), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r), sz
}

func jsIsDigit(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return b >= '0' && b <= '9', 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsDigit(r), sz
}

func jsIsSpace(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v', 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsSpace(r), sz
}

func jsScanTemplateLiteral(source string, startIdx int) (int, bool) {
	n := len(source)
	j := startIdx + 1
	dynamic := false
	braceDepth := 0
	var stack []int
	for j < n {
		c := source[j]
		if braceDepth == 0 {
			if c == '\\' {
				j = jsNextRuneEnd(source, j+1)
				continue
			}
			if c == '$' && j+1 < n && source[j+1] == '{' {
				if len(stack) == 0 {
					dynamic = true
				}
				braceDepth = 1
				j += 2
				continue
			}
			if c == '`' {
				if len(stack) == 0 {
					return j, dynamic
				}
				braceDepth = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				j++
				continue
			}
			j++
			continue
		}

		// Inside `${ ... }` JS expression
		if c == '/' && j+1 < n && source[j+1] == '/' {
			relNL := strings.IndexByte(source[j+2:], '\n')
			if relNL == -1 {
				j = n
			} else {
				j = j + 2 + relNL + 1
			}
			continue
		}
		if c == '/' && j+1 < n && source[j+1] == '*' {
			relEnd := strings.Index(source[j+2:], "*/")
			if relEnd == -1 {
				j = n
			} else {
				j = j + 2 + relEnd + 2
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			j++
			for j < n {
				sc := source[j]
				if sc == '\\' {
					j = jsNextRuneEnd(source, j+1)
					continue
				}
				if sc == quote {
					j++
					break
				}
				j++
			}
			continue
		}
		if c == '`' {
			stack = append(stack, braceDepth)
			braceDepth = 0
			j++
			continue
		}
		if c == '{' {
			braceDepth++
		} else if c == '}' {
			braceDepth--
		}
		j++
	}
	return n, dynamic
}

func jsCanStartRegex(tokens []Token) bool {
	if len(tokens) == 0 {
		return true
	}
	last := tokens[len(tokens)-1]
	if last.Kind == TokIdent {
		return jsRegexPrecedingKeywords[last.Value]
	}
	if last.Kind == TokPunct {
		return last.Value != ")" && last.Value != "]"
	}
	return false
}

func jsTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	// Lazy 2-state memoization for failed speculative regex scans:
	// bit 1 = failed with inClass=false, bit 2 = failed with inClass=true
	var failedRegexStates []byte

	for i < n {
		if sp, sz := jsIsSpace(source, i); sp {
			i += sz
			continue
		}
		ch := source[i]

		// Line comment
		if ch == '/' && i+1 < n && source[i+1] == '/' {
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				i = n
			} else {
				i = i + 2 + relNL + 1
			}
			continue
		}

		// Block comment
		if ch == '/' && i+1 < n && source[i+1] == '*' {
			relEnd := strings.Index(source[i+2:], "*/")
			if relEnd == -1 {
				i = n
			} else {
				i = i + 2 + relEnd + 2
			}
			continue
		}

		// JSX self-closing `/>` or closing `</` is never a regex literal
		if ch == '/' &&
			((i+1 < n && source[i+1] == '>') ||
				(len(tokens) > 0 && tokens[len(tokens)-1].Kind == TokPunct && tokens[len(tokens)-1].Value == "<")) {
			tokens = append(tokens, Token{Kind: TokPunct, Value: "/"})
			i++
			continue
		}

		// Regex literal
		if ch == '/' && jsCanStartRegex(tokens) {
			j := i + 1
			inClass := false
			closed := false
			var visited []jsRegexVisit
			for j < n {
				var bit byte = 1
				if inClass {
					bit = 2
				}
				if failedRegexStates != nil && (failedRegexStates[j]&bit) != 0 {
					break
				}
				visited = append(visited, jsRegexVisit{pos: j, bit: bit})
				c := source[j]
				if c == '\\' {
					j = jsNextRuneEnd(source, j+1)
					continue
				}
				if c == '[' {
					inClass = true
				} else if c == ']' {
					inClass = false
				} else if c == '/' && !inClass {
					j++
					for j < n {
						alpha, sz := jsIsAlpha(source, j)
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
				tokens = append(tokens, Token{Kind: jsTokRegex, Value: source[i:j]})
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

		// Single or double quoted string
		if ch == '"' || ch == '\'' {
			quote := ch
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\\' {
					j = jsNextRuneEnd(source, j+1)
					continue
				}
				if c == quote {
					break
				}
				j++
			}
			content := jsDecodeString(source[i+1 : j])
			tokens = append(tokens, Token{Kind: TokString, Value: content})
			if j < n {
				i = j + 1
			} else {
				i = n
			}
			continue
		}

		// Template literal
		if ch == '`' {
			j, dynamic := jsScanTemplateLiteral(source, i)
			rawInner := source[i+1 : j]
			if dynamic {
				tokens = append(tokens, Token{Kind: TokTemplateDynamic, Value: rawInner})
			} else {
				tokens = append(tokens, Token{Kind: jsTokTemplateStatic, Value: jsDecodeString(rawInner)})
			}
			if j < n {
				i = j + 1
			} else {
				i = n
			}
			continue
		}

		// Identifier
		alpha, alphaSz := jsIsAlpha(source, i)
		if alpha || ch == '_' || ch == '$' {
			j := i + alphaSz
			for j < n {
				if source[j] == '_' || source[j] == '$' {
					j++
					continue
				}
				alnum, step := jsIsAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokIdent, Value: source[i:j]})
			i = j
			continue
		}

		// Number
		if isDigit, digitSz := jsIsDigit(source, i); isDigit {
			j := i + digitSz
			for j < n {
				if source[j] == '.' || source[j] == '_' {
					j++
					continue
				}
				alnum, step := jsIsAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokNumber, Value: source[i:j]})
			i = j
			continue
		}

		nextI := jsNextRuneEnd(source, i)
		tokens = append(tokens, Token{Kind: TokPunct, Value: source[i:nextI]})
		i = nextI
	}

	return tokens
}

func jsPrecomputeTSAngles(tokens []Token) []int {
	n := len(tokens)
	matches := make([]int, n)
	for i := range matches {
		matches[i] = -1
	}
	var stack []jsTSAngleFrame
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	for idx, tk := range tokens {
		if tk.Kind != TokPunct {
			continue
		}
		switch tk.Value {
		case "(":
			parenDepth++
		case ")":
			for len(stack) > 0 && stack[len(stack)-1].parenDepth >= parenDepth {
				stack = stack[:len(stack)-1]
			}
			if parenDepth > 0 {
				parenDepth--
			}
		case "[":
			bracketDepth++
		case "]":
			for len(stack) > 0 && stack[len(stack)-1].bracketDepth >= bracketDepth {
				stack = stack[:len(stack)-1]
			}
			if bracketDepth > 0 {
				bracketDepth--
			}
		case "{":
			braceDepth++
		case "}":
			for len(stack) > 0 && stack[len(stack)-1].braceDepth >= braceDepth {
				stack = stack[:len(stack)-1]
			}
			if braceDepth > 0 {
				braceDepth--
			}
		case ";":
			for len(stack) > 0 && stack[len(stack)-1].braceDepth == braceDepth {
				stack = stack[:len(stack)-1]
			}
		case "<":
			stack = append(stack, jsTSAngleFrame{
				openIdx:      idx,
				parenDepth:   parenDepth,
				bracketDepth: bracketDepth,
				braceDepth:   braceDepth,
			})
		case ">":
			if idx > 0 && tokens[idx-1].Kind == TokPunct && tokens[idx-1].Value == "=" {
				continue
			}
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if parenDepth == top.parenDepth && bracketDepth == top.bracketDepth && braceDepth == top.braceDepth {
					matches[top.openIdx] = idx
				}
			}
		}
	}
	return matches
}

func jsConsumeModifiers(
	tokens []Token,
	startIdx int,
	simpleMods map[string]bool,
	curriedMods map[string]bool,
	dt *DelimTable,
	tsAngles *[]int,
) (int, map[string]bool, bool) {
	pos := startIdx
	total := len(tokens)
	seen := make(map[string]bool)
	for pos+1 < total &&
		tokens[pos].Kind == TokPunct && tokens[pos].Value == "." &&
		tokens[pos+1].Kind == TokIdent {
		mod := tokens[pos+1].Value
		if simpleMods[mod] {
			seen[mod] = true
			pos += 2
			continue
		}
		if curriedMods[mod] {
			seen[mod] = true
			pos += 2
			if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "<" {
				if *tsAngles == nil {
					*tsAngles = jsPrecomputeTSAngles(tokens)
				}
				closeAngle := (*tsAngles)[pos]
				if closeAngle < 0 {
					return 0, nil, false
				}
				pos = closeAngle + 1
			}
			if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
				after, ok := dt.SkipBalanced(tokens, pos, "(")
				if !ok {
					return 0, nil, false
				}
				pos = after
				continue
			}
			if pos < total && (tokens[pos].Kind == jsTokTemplateStatic || tokens[pos].Kind == TokTemplateDynamic) {
				pos++
				continue
			}
			return 0, nil, false
		}
		break
	}
	return pos, seen, true
}

func jsReadFirstCallArg(tokens []Token, openParenIdx int, dt *DelimTable) (firstTok Token, argLen int, term string, termIdx int) {
	scan := openParenIdx + 1
	total := len(tokens)
	for scan < total {
		tk := tokens[scan]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				if argLen == 0 {
					firstTok = tk
				}
				argLen++
				closeIdx := dt.Match(scan)
				if closeIdx < 0 {
					// Unclosed nested delimiter: cannot reach a depth-0 ',' or ')' before EOF.
					return firstTok, argLen, "", total
				}
				scan = closeIdx + 1
				continue
			case ")":
				return firstTok, argLen, ")", scan
			case ",":
				return firstTok, argLen, ",", scan
			}
		}
		if argLen == 0 {
			firstTok = tk
		}
		argLen++
		scan++
	}
	return firstTok, argLen, "", scan
}

func jsFindDescribeBodyBraces(tokens []Token, dt *DelimTable, tsAngles *[]int) map[int]string {
	braces := make(map[int]string)
	total := len(tokens)
	idx := 0
	for idx < total {
		tk := tokens[idx]
		isDescribe := false
		if tk.Kind == TokIdent && tk.Value == "describe" {
			if idx == 0 {
				isDescribe = true
			} else {
				prev := tokens[idx-1]
				if prev.Kind == TokPunct && prev.Value == "." {
					// Allow Playwright's `test.describe(...)` / `it.describe(...)`
					if idx >= 2 &&
						tokens[idx-2].Kind == TokIdent &&
						(tokens[idx-2].Value == "test" || tokens[idx-2].Value == "it") &&
						(idx < 3 || !(tokens[idx-3].Kind == TokPunct && tokens[idx-3].Value == ".")) {
						isDescribe = true
					}
				} else if !(prev.Kind == TokIdent && jsDeclKeywords[prev.Value]) {
					isDescribe = true
				}
			}
		}

		if !isDescribe {
			idx++
			continue
		}

		callIdx, _, ok := jsConsumeModifiers(tokens, idx+1, jsDescribeSimpleModifiers, jsDescribeCurriedModifiers, dt, tsAngles)
		if !ok || callIdx >= total || tokens[callIdx].Kind != TokPunct || tokens[callIdx].Value != "(" {
			idx++
			continue
		}

		firstTok, argLen, term, commaIdx := jsReadFirstCallArg(tokens, callIdx, dt)
		if term == "," && argLen == 1 &&
			(firstTok.Kind == TokString || firstTok.Kind == jsTokTemplateStatic) {
			suiteTitle := firstTok.Value
			limit := total
			if closeCall, okClose := dt.SkipBalanced(tokens, callIdx, "("); okClose {
				limit = closeCall - 1
			}
			scan := commaIdx + 1
			for scan < limit {
				stk := tokens[scan]
				if stk.Kind == TokPunct {
					switch stk.Value {
					case "(", "[":
						after, okBal := dt.SkipBalanced(tokens, scan, stk.Value)
						if !okBal {
							scan = limit
							continue
						}
						scan = after
						continue
					case "{":
						prevIsArrow := scan >= 2 &&
							tokens[scan-2].Kind == TokPunct && tokens[scan-2].Value == "=" &&
							tokens[scan-1].Kind == TokPunct && tokens[scan-1].Value == ">"
						prevIsFnClose := scan >= 1 && tokens[scan-1].Kind == TokPunct && tokens[scan-1].Value == ")"
						if prevIsArrow || prevIsFnClose {
							braces[scan] = suiteTitle
							scan = limit
							continue
						}
						// Skip non-callback object literal (e.g., Vitest options `{ timeout: 5000 }`)
						afterObj, okObj := dt.SkipBalanced(tokens, scan, "{")
						if !okObj {
							scan = limit
							continue
						}
						scan = afterObj
						continue
					}
				}
				scan++
			}
		}

		idx = callIdx + 1
	}
	return braces
}

type jsRawLiteral struct {
	scope *ScopeNode
	title string
}

// DiscoverJSTests extracts literal and dynamic test(...) / it(...) registrations
// from the JS/TS/TSX test file at path.
func DiscoverJSTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverJSTestsSource(source), nil
}

// DiscoverJSTestsSource extracts literal and dynamic test(...) / it(...)
// registrations from JS/TS/TSX source text.
func DiscoverJSTestsSource(source string) DiscoveredFileTests {
	tokens := jsTokenize(source)
	total := len(tokens)
	dt := PrecomputeDelims(tokens)
	var tsAngles []int

	describeBraces := jsFindDescribeBodyBraces(tokens, dt, &tsAngles)

	var braceStack []*ScopeNode
	var curScope *ScopeNode
	bracePos := 0
	advanceScope := func(target int) {
		for bracePos < target {
			tk := tokens[bracePos]
			if tk.Kind == TokPunct {
				if tk.Value == "{" {
					braceStack = append(braceStack, curScope)
					if title, ok := describeBraces[bracePos]; ok {
						curScope = PushScope(curScope, title)
					}
				} else if tk.Value == "}" {
					if len(braceStack) > 0 {
						curScope = braceStack[len(braceStack)-1]
						braceStack = braceStack[:len(braceStack)-1]
					}
				}
			}
			bracePos++
		}
	}

	// Collect test/it registrations with modern modifiers in a single O(N) pass.
	var rawLiterals []jsRawLiteral
	dynamicCount := 0

	idx := 0
	for idx < total {
		tk := tokens[idx]
		if tk.Kind != TokIdent || (tk.Value != "test" && tk.Value != "it") {
			idx++
			continue
		}

		// Skip property access (`regex.test(...)`, `obj.it(...)`) and declarations
		if idx > 0 {
			prev := tokens[idx-1]
			if prev.Kind == TokPunct && prev.Value == "." {
				idx++
				continue
			}
			if prev.Kind == TokIdent && jsDeclKeywords[prev.Value] {
				idx++
				continue
			}
		}

		callIdx, modifiers, ok := jsConsumeModifiers(tokens, idx+1, jsSimpleModifiers, jsCurriedModifiers, dt, &tsAngles)
		if !ok || callIdx >= total || tokens[callIdx].Kind != TokPunct || tokens[callIdx].Value != "(" {
			idx++
			continue
		}

		firstTok, argLen, term, _ := jsReadFirstCallArg(tokens, callIdx, dt)
		if argLen > 0 {
			if argLen == 1 && (firstTok.Kind == TokString || firstTok.Kind == jsTokTemplateStatic) {
				if term == "," || (modifiers["todo"] && term == ")") {
					if len(describeBraces) > 0 {
						advanceScope(idx)
					}
					rawLiterals = append(rawLiterals, jsRawLiteral{
						scope: curScope,
						title: firstTok.Value,
					})
				}
			} else if term == "," {
				dynamicCount++
			}
		}

		idx = callIdx + 1
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, item := range rawLiterals {
		titleCounts[item.title]++
	}

	budget := NewTestOutputBudget()
	var scopePrefix map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 && item.scope != nil {
			if !budget.ReserveQualified(item.scope.JoinedLen(3), 3, len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			if scopePrefix == nil {
				scopePrefix = make(map[*ScopeNode]string)
			}
			prefix := item.scope.JoinCached(" > ", scopePrefix)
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
