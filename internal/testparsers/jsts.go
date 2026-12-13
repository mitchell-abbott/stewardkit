package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	jsTokIdent           = "IDENT"
	jsTokNumber          = "NUMBER"
	jsTokString          = "STRING"
	jsTokTemplateStatic  = "TEMPLATE_STATIC"
	jsTokTemplateDynamic = "TEMPLATE_DYNAMIC"
	jsTokRegex           = "REGEX"
	jsTokPunct           = "PUNCT"
)

type jsToken struct {
	kind  string
	value string
}

var (
	jsTestFileRE = regexp.MustCompile(`\.(?:test|spec)\.(?:js|mjs|cjs|ts|tsx)$`)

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
	for j < n {
		c := source[j]
		if braceDepth == 0 {
			if c == '\\' {
				j = jsNextRuneEnd(source, j+1)
				continue
			}
			if c == '$' && j+1 < n && source[j+1] == '{' {
				dynamic = true
				braceDepth = 1
				j += 2
				continue
			}
			if c == '`' {
				return j, dynamic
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
			nestedEnd, _ := jsScanTemplateLiteral(source, j)
			if nestedEnd < n {
				j = nestedEnd + 1
			} else {
				j = n
			}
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

func jsCanStartRegex(tokens []jsToken) bool {
	if len(tokens) == 0 {
		return true
	}
	last := tokens[len(tokens)-1]
	if last.kind == jsTokIdent {
		return jsRegexPrecedingKeywords[last.value]
	}
	if last.kind == jsTokPunct {
		return last.value != ")" && last.value != "]"
	}
	return false
}

func jsTokenize(source string) []jsToken {
	var tokens []jsToken
	i := 0
	n := len(source)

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
				(len(tokens) > 0 && tokens[len(tokens)-1] == jsToken{kind: jsTokPunct, value: "<"})) {
			tokens = append(tokens, jsToken{kind: jsTokPunct, value: "/"})
			i++
			continue
		}

		// Regex literal
		if ch == '/' && jsCanStartRegex(tokens) {
			j := i + 1
			inClass := false
			closed := false
			for j < n {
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
				tokens = append(tokens, jsToken{kind: jsTokRegex, value: source[i:j]})
				i = j
				continue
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
			tokens = append(tokens, jsToken{kind: jsTokString, value: content})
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
				tokens = append(tokens, jsToken{kind: jsTokTemplateDynamic, value: rawInner})
			} else {
				tokens = append(tokens, jsToken{kind: jsTokTemplateStatic, value: jsDecodeString(rawInner)})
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
			tokens = append(tokens, jsToken{kind: jsTokIdent, value: source[i:j]})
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
			tokens = append(tokens, jsToken{kind: jsTokNumber, value: source[i:j]})
			i = j
			continue
		}

		nextI := jsNextRuneEnd(source, i)
		tokens = append(tokens, jsToken{kind: jsTokPunct, value: source[i:nextI]})
		i = nextI
	}

	return tokens
}

func jsSkipBalancedGroup(tokens []jsToken, openIdx int, openChar, closeChar string) (int, bool) {
	depth := 0
	total := len(tokens)
	for pos := openIdx; pos < total; pos++ {
		tk := tokens[pos]
		if tk.kind == jsTokPunct && tk.value == openChar {
			depth++
		} else if tk.kind == jsTokPunct && tk.value == closeChar {
			depth--
			if depth == 0 {
				return pos + 1, true
			}
		}
	}
	return 0, false
}

func jsSkipTSTypeArgs(tokens []jsToken, openIdx int) (int, bool) {
	total := len(tokens)
	if openIdx >= total || tokens[openIdx] != (jsToken{kind: jsTokPunct, value: "<"}) {
		return 0, false
	}
	angleDepth := 0
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	for pos := openIdx; pos < total; pos++ {
		tk := tokens[pos]
		if tk.kind == jsTokPunct {
			switch tk.value {
			case "(":
				parenDepth++
			case ")":
				if parenDepth == 0 {
					return 0, false
				}
				parenDepth--
			case "[":
				bracketDepth++
			case "]":
				if bracketDepth == 0 {
					return 0, false
				}
				bracketDepth--
			case "{":
				braceDepth++
			case "}":
				if braceDepth == 0 {
					return 0, false
				}
				braceDepth--
			case ";":
				if braceDepth == 0 {
					return 0, false
				}
			case "<":
				angleDepth++
			case ">":
				if pos > openIdx && tokens[pos-1] == (jsToken{kind: jsTokPunct, value: "="}) {
					continue
				}
				angleDepth--
				if angleDepth == 0 {
					if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
						return pos + 1, true
					}
					return 0, false
				}
			}
		}
	}
	return 0, false
}

func jsConsumeModifiers(
	tokens []jsToken,
	startIdx int,
	simpleMods map[string]bool,
	curriedMods map[string]bool,
) (int, map[string]bool, bool) {
	pos := startIdx
	total := len(tokens)
	seen := make(map[string]bool)
	for pos+1 < total &&
		tokens[pos] == (jsToken{kind: jsTokPunct, value: "."}) &&
		tokens[pos+1].kind == jsTokIdent {
		mod := tokens[pos+1].value
		if simpleMods[mod] {
			seen[mod] = true
			pos += 2
			continue
		}
		if curriedMods[mod] {
			seen[mod] = true
			pos += 2
			if pos < total && tokens[pos] == (jsToken{kind: jsTokPunct, value: "<"}) {
				afterTypes, ok := jsSkipTSTypeArgs(tokens, pos)
				if !ok {
					return 0, nil, false
				}
				pos = afterTypes
			}
			if pos < total && tokens[pos] == (jsToken{kind: jsTokPunct, value: "("}) {
				after, ok := jsSkipBalancedGroup(tokens, pos, "(", ")")
				if !ok {
					return 0, nil, false
				}
				pos = after
				continue
			}
			if pos < total && (tokens[pos].kind == jsTokTemplateStatic || tokens[pos].kind == jsTokTemplateDynamic) {
				pos++
				continue
			}
			return 0, nil, false
		}
		break
	}
	return pos, seen, true
}

func jsReadFirstCallArg(tokens []jsToken, openParenIdx int) ([]jsToken, string, int) {
	var argTokens []jsToken
	depth := 0
	scan := openParenIdx + 1
	total := len(tokens)
	term := ""
	for scan < total {
		tk := tokens[scan]
		if tk.kind == jsTokPunct && (tk.value == "(" || tk.value == "[" || tk.value == "{") {
			depth++
			argTokens = append(argTokens, tk)
		} else if tk.kind == jsTokPunct && (tk.value == ")" || tk.value == "]" || tk.value == "}") {
			if depth == 0 && tk.value == ")" {
				term = ")"
				break
			}
			if depth > 0 {
				depth--
			}
			argTokens = append(argTokens, tk)
		} else if tk.kind == jsTokPunct && tk.value == "," && depth == 0 {
			term = ","
			break
		} else {
			argTokens = append(argTokens, tk)
		}
		scan++
	}
	return argTokens, term, scan
}

func jsFindDescribeBodyBraces(tokens []jsToken) map[int]string {
	braces := make(map[int]string)
	total := len(tokens)
	idx := 0
	for idx < total {
		tk := tokens[idx]
		isDescribe := false
		if tk.kind == jsTokIdent && tk.value == "describe" {
			if idx == 0 {
				isDescribe = true
			} else {
				prev := tokens[idx-1]
				if prev.kind == jsTokPunct && prev.value == "." {
					// Allow Playwright's `test.describe(...)` / `it.describe(...)`
					if idx >= 2 &&
						tokens[idx-2].kind == jsTokIdent &&
						(tokens[idx-2].value == "test" || tokens[idx-2].value == "it") &&
						(idx < 3 || tokens[idx-3] != (jsToken{kind: jsTokPunct, value: "."})) {
						isDescribe = true
					}
				} else if !(prev.kind == jsTokIdent && jsDeclKeywords[prev.value]) {
					isDescribe = true
				}
			}
		}

		if !isDescribe {
			idx++
			continue
		}

		callIdx, _, ok := jsConsumeModifiers(tokens, idx+1, jsDescribeSimpleModifiers, jsDescribeCurriedModifiers)
		if !ok || callIdx >= total || tokens[callIdx] != (jsToken{kind: jsTokPunct, value: "("}) {
			idx++
			continue
		}

		argTokens, term, commaIdx := jsReadFirstCallArg(tokens, callIdx)
		if term == "," && len(argTokens) == 1 &&
			(argTokens[0].kind == jsTokString || argTokens[0].kind == jsTokTemplateStatic) {
			suiteTitle := argTokens[0].value
			limit := total
			if closeCall, okClose := jsSkipBalancedGroup(tokens, callIdx, "(", ")"); okClose {
				limit = closeCall - 1
			}
			scan := commaIdx + 1
			parenDepth := 0
			bracketDepth := 0
			for scan < limit {
				stk := tokens[scan]
				if stk == (jsToken{kind: jsTokPunct, value: "("}) {
					parenDepth++
				} else if stk == (jsToken{kind: jsTokPunct, value: ")"}) {
					if parenDepth > 0 {
						parenDepth--
					}
				} else if stk == (jsToken{kind: jsTokPunct, value: "["}) {
					bracketDepth++
				} else if stk == (jsToken{kind: jsTokPunct, value: "]"}) {
					if bracketDepth > 0 {
						bracketDepth--
					}
				} else if stk == (jsToken{kind: jsTokPunct, value: "{"}) && parenDepth == 0 && bracketDepth == 0 {
					prevIsArrow := scan >= 2 &&
						tokens[scan-2] == (jsToken{kind: jsTokPunct, value: "="}) &&
						tokens[scan-1] == (jsToken{kind: jsTokPunct, value: ">"})
					prevIsFnClose := scan >= 1 && tokens[scan-1] == (jsToken{kind: jsTokPunct, value: ")"})
					if prevIsArrow || prevIsFnClose {
						braces[scan] = suiteTitle
						break
					}
					// Skip non-callback object literal (e.g., Vitest options `{ timeout: 5000 }`)
					afterObj, okObj := jsSkipBalancedGroup(tokens, scan, "{", "}")
					if !okObj {
						break
					}
					scan = afterObj
					continue
				}
				scan++
			}
		}

		idx = callIdx + 1
	}
	return braces
}

type jsRawLiteral struct {
	suites []string
	title  string
}

type jsBraceEntry struct {
	hasSuite bool
	suite    string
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

	// Pass 1: track enclosing `describe(...)` suite scopes for every token position
	describeBraces := jsFindDescribeBodyBraces(tokens)
	var braceStack []jsBraceEntry
	scopeAtToken := make([][]string, total)
	for i, tk := range tokens {
		var suites []string
		for _, entry := range braceStack {
			if entry.hasSuite {
				suites = append(suites, entry.suite)
			}
		}
		scopeAtToken[i] = suites
		if tk == (jsToken{kind: jsTokPunct, value: "{"}) {
			if title, ok := describeBraces[i]; ok {
				braceStack = append(braceStack, jsBraceEntry{hasSuite: true, suite: title})
			} else {
				braceStack = append(braceStack, jsBraceEntry{})
			}
		} else if tk == (jsToken{kind: jsTokPunct, value: "}"}) {
			if len(braceStack) > 0 {
				braceStack = braceStack[:len(braceStack)-1]
			}
		}
	}

	// Pass 2: collect test/it registrations with modern modifiers
	var rawLiterals []jsRawLiteral
	dynamicCount := 0

	idx := 0
	for idx < total {
		tk := tokens[idx]
		if tk.kind != jsTokIdent || (tk.value != "test" && tk.value != "it") {
			idx++
			continue
		}

		// Skip property access (`regex.test(...)`, `obj.it(...)`) and declarations
		if idx > 0 {
			prev := tokens[idx-1]
			if prev.kind == jsTokPunct && prev.value == "." {
				idx++
				continue
			}
			if prev.kind == jsTokIdent && jsDeclKeywords[prev.value] {
				idx++
				continue
			}
		}

		callIdx, modifiers, ok := jsConsumeModifiers(tokens, idx+1, jsSimpleModifiers, jsCurriedModifiers)
		if !ok || callIdx >= total || tokens[callIdx] != (jsToken{kind: jsTokPunct, value: "("}) {
			idx++
			continue
		}

		argTokens, term, _ := jsReadFirstCallArg(tokens, callIdx)
		if len(argTokens) > 0 {
			if len(argTokens) == 1 && (argTokens[0].kind == jsTokString || argTokens[0].kind == jsTokTemplateStatic) {
				if term == "," || (modifiers["todo"] && term == ")") {
					rawLiterals = append(rawLiterals, jsRawLiteral{
						suites: scopeAtToken[idx],
						title:  argTokens[0].value,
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
