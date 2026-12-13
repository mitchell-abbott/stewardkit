package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var rlangTestFileRE = regexp.MustCompile(`^test[-_].*\.[Rr]$`)

var rlangRawClosers = map[byte]byte{
	'(': ')',
	'{': '}',
	'[': ']',
}

type rlangCallArg struct {
	kwName   string
	hasKw    bool
	valToks  []Token
	valStart int
}

type rlangRawLiteral struct {
	suites []string
	title  string
}

// IsRTestFile reports whether path matches R testthat naming
// (test-*.R, test_*.R, case-insensitive .r).
func IsRTestFile(path, relPosix string) bool {
	_ = relPosix
	return rlangTestFileRE.MatchString(filepath.Base(path))
}

func rlangTryRawString(source string, start int) (int, string, int, bool) {
	n := len(source)
	if start+3 >= n || (source[start] != 'r' && source[start] != 'R') || (source[start+1] != '"' && source[start+1] != '\'') {
		return 0, "", 0, false
	}
	quote := source[start+1]
	p := start + 2
	dashStart := p
	for p < n && source[p] == '-' {
		p++
	}
	if p >= n {
		return 0, "", 0, false
	}
	closeBracket, ok := rlangRawClosers[source[p]]
	if !ok {
		return 0, "", 0, false
	}
	dashes := p - dashStart
	closing := string(closeBracket) + strings.Repeat("-", dashes) + string(quote)
	bodyStart := p + 1
	rel := strings.Index(source[bodyStart:], closing)
	if rel == -1 {
		body := source[bodyStart:]
		return n, body, strings.Count(body, "\n"), true
	}
	end := bodyStart + rel
	body := source[bodyStart:end]
	return end + len(closing), body, strings.Count(body, "\n"), true
}

func rlangScanQuoted(source string, start int, quote byte) (int, string, int) {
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
		if c == quote {
			return j + 1, DecodeCString(source[start+1 : j]), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, DecodeCString(source[start+1 : n]), newlines
}

func rlangTokenize(source string) []Token {
	tokens := make([]Token, 0, 64)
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

		// R 4.0+ raw string `r"(...)"`, `R'-(...)-'`
		if ch == 'r' || ch == 'R' {
			if endPos, body, added, ok := rlangTryRawString(source, i); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Quoted strings `'...'` / `"..."`
		if ch == '"' || ch == '\'' {
			endPos, val, added := rlangScanQuoted(source, i, ch)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Backtick identifier `` `...` ``
		if ch == '`' {
			j := i + 1
			closed := false
			for j < n {
				if source[j] == '\\' {
					if j+1 < n && source[j+1] == '\n' {
						line++
					}
					j = nextRuneEnd(source, j+1)
					continue
				}
				if source[j] == '`' {
					tokens = append(tokens, Token{Kind: TokBacktickIdent, Value: source[i+1 : j], Line: line})
					i = j + 1
					closed = true
					break
				}
				if source[j] == '\n' {
					line++
				}
				j++
			}
			if !closed {
				tokens = append(tokens, Token{Kind: TokBacktickIdent, Value: source[i+1:], Line: line})
				i = n
			}
			continue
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

func rlangIsValidTestthatCall(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && (prev.Value == "$" || prev.Value == "@" || prev.Value == ".") {
		return false
	}
	if prev.Kind == TokPunct && prev.Value == ":" {
		if idx >= 3 &&
			tokens[idx-2].Kind == TokPunct &&
			tokens[idx-2].Value == ":" &&
			tokens[idx-3].Kind == TokIdent &&
			tokens[idx-3].Value == "testthat" &&
			!(idx >= 4 &&
				tokens[idx-4].Kind == TokPunct &&
				(tokens[idx-4].Value == "." || tokens[idx-4].Value == "$" || tokens[idx-4].Value == "@" || tokens[idx-4].Value == ":")) {
			return true
		}
		return false
	}
	return true
}

func rlangSplitCallArgs(tokens []Token, openParenIdx int) ([]rlangCallArg, int) {
	total := len(tokens)
	type rawArg struct {
		toks  []Token
		start int
	}
	var rawArgs []rawArg
	var cur []Token
	curStart := openParenIdx + 1
	depth := 0
	pos := openParenIdx + 1
	closed := false

	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				depth++
				cur = append(cur, tk)
			case ")", "]", "}":
				if depth == 0 && tk.Value == ")" {
					if len(cur) > 0 || len(rawArgs) > 0 {
						rawArgs = append(rawArgs, rawArg{toks: cur, start: curStart})
					}
					pos++
					closed = true
				} else {
					if depth > 0 {
						depth--
					}
					cur = append(cur, tk)
				}
			case ",":
				if depth == 0 {
					rawArgs = append(rawArgs, rawArg{toks: cur, start: curStart})
					cur = nil
					curStart = pos + 1
				} else {
					cur = append(cur, tk)
				}
			default:
				cur = append(cur, tk)
			}
		} else {
			cur = append(cur, tk)
		}
		if closed {
			break
		}
		pos++
	}
	if !closed && len(cur) > 0 {
		rawArgs = append(rawArgs, rawArg{toks: cur, start: curStart})
	}

	parsed := make([]rlangCallArg, 0, len(rawArgs))
	for _, ra := range rawArgs {
		if len(ra.toks) >= 2 &&
			ra.toks[0].Kind == TokIdent &&
			ra.toks[1].Kind == TokPunct &&
			ra.toks[1].Value == "=" &&
			!(len(ra.toks) >= 3 && ra.toks[2].Kind == TokPunct && ra.toks[2].Value == "=") {
			parsed = append(parsed, rlangCallArg{
				kwName:   ra.toks[0].Value,
				hasKw:    true,
				valToks:  ra.toks[2:],
				valStart: ra.start + 2,
			})
		} else {
			parsed = append(parsed, rlangCallArg{
				valToks:  ra.toks,
				valStart: ra.start,
			})
		}
	}
	return parsed, pos
}

func rlangMatchesDescKw(name string, hasKw bool, kwName string) bool {
	if !hasKw || name == "" {
		return false
	}
	if name == kwName {
		return true
	}
	return strings.HasPrefix(kwName, name) && !strings.HasPrefix("code", name)
}

func rlangExtractDescArg(args []rlangCallArg, kwName string) []Token {
	for _, a := range args {
		if a.hasKw && a.kwName == kwName {
			return a.valToks
		}
	}
	for _, a := range args {
		if rlangMatchesDescKw(a.kwName, a.hasKw, kwName) {
			return a.valToks
		}
	}
	for _, a := range args {
		if !a.hasKw {
			return a.valToks
		}
	}
	return nil
}

func rlangFindDescribeBodyBraces(tokens []Token) map[int]string {
	braces := make(map[int]string)
	total := len(tokens)
	idx := 0

	for idx < total {
		tk := tokens[idx]
		if tk.Kind != TokIdent ||
			tk.Value != "describe" ||
			!rlangIsValidTestthatCall(tokens, idx) ||
			idx+1 >= total ||
			tokens[idx+1].Kind != TokPunct ||
			tokens[idx+1].Value != "(" {
			idx++
			continue
		}

		callIdx := idx + 1
		args, _ := rlangSplitCallArgs(tokens, callIdx)
		descToks := rlangExtractDescArg(args, "description")
		if len(descToks) == 1 && (descToks[0].Kind == TokString || descToks[0].Kind == TokRawString) {
			suiteTitle := descToks[0].Value
			codeStart := -1
			for _, a := range args {
				if a.hasKw && a.kwName == "code" && len(a.valToks) > 0 && a.valToks[0].Kind == TokPunct && a.valToks[0].Value == "{" {
					codeStart = a.valStart
					break
				}
			}
			if codeStart == -1 {
				for _, a := range args {
					if !a.hasKw && len(a.valToks) > 0 && a.valToks[0].Kind == TokPunct && a.valToks[0].Value == "{" {
						codeStart = a.valStart
						break
					}
				}
			}
			if codeStart != -1 {
				braces[codeStart] = suiteTitle
			}
		}
		idx = callIdx + 1
	}

	return braces
}

// DiscoverRTestsSource extracts testthat test_that(...) and describe(...)/it(...) cases
// from R test source text.
func DiscoverRTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := rlangTokenize(source)
	total := len(tokens)

	// Pass 1: enclosing `describe(...)` scopes per token position
	describeBraces := rlangFindDescribeBodyBraces(tokens)
	type scopeEntry struct {
		hasSuite bool
		name     string
	}
	var braceStack []scopeEntry
	scopeAtToken := make([][]string, total)
	for i, tk := range tokens {
		var scope []string
		for _, s := range braceStack {
			if s.hasSuite {
				scope = append(scope, s.name)
			}
		}
		scopeAtToken[i] = scope
		if tk.Kind == TokPunct && tk.Value == "{" {
			if suite, ok := describeBraces[i]; ok {
				braceStack = append(braceStack, scopeEntry{hasSuite: true, name: suite})
			} else {
				braceStack = append(braceStack, scopeEntry{})
			}
		} else if tk.Kind == TokPunct && tk.Value == "}" {
			if len(braceStack) > 0 {
				braceStack = braceStack[:len(braceStack)-1]
			}
		}
	}

	// Pass 2: collect `test_that(...)` and `it(...)` registrations
	var rawLiterals []rlangRawLiteral
	dynamicCount := 0

	idx := 0
	for idx < total {
		tk := tokens[idx]
		if tk.Kind != TokIdent ||
			(tk.Value != "test_that" && tk.Value != "it") ||
			!rlangIsValidTestthatCall(tokens, idx) ||
			idx+1 >= total ||
			tokens[idx+1].Kind != TokPunct ||
			tokens[idx+1].Value != "(" {
			idx++
			continue
		}

		callIdx := idx + 1
		args, _ := rlangSplitCallArgs(tokens, callIdx)
		kwName := "description"
		if tk.Value == "test_that" {
			kwName = "desc"
		}
		descToks := rlangExtractDescArg(args, kwName)
		scope := scopeAtToken[idx]

		hasDescKw := false
		for _, a := range args {
			if rlangMatchesDescKw(a.kwName, a.hasKw, kwName) {
				hasDescKw = true
				break
			}
		}
		hasEnoughArgs := len(args) >= 2 ||
			hasDescKw ||
			(tk.Value == "it" &&
				len(scope) > 0 &&
				len(descToks) == 1 &&
				(descToks[0].Kind == TokString || descToks[0].Kind == TokRawString))

		if hasEnoughArgs && len(descToks) > 0 {
			if len(descToks) == 1 && (descToks[0].Kind == TokString || descToks[0].Kind == TokRawString) {
				rawLiterals = append(rawLiterals, rlangRawLiteral{
					suites: scope,
					title:  descToks[0].Value,
				})
			} else {
				dynamicCount++
			}
		}

		idx = callIdx + 1
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, entry := range rawLiterals {
		titleCounts[entry.title]++
	}

	literals := make([]string, 0, len(rawLiterals))
	for _, entry := range rawLiterals {
		if titleCounts[entry.title] > 1 && len(entry.suites) > 0 {
			parts := make([]string, 0, len(entry.suites)+1)
			parts = append(parts, entry.suites...)
			parts = append(parts, entry.title)
			literals = append(literals, strings.Join(parts, " > "))
		} else {
			literals = append(literals, entry.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}

// DiscoverRTests reads an R testthat file and extracts its test cases.
func DiscoverRTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverRTestsSource(source), nil
}
