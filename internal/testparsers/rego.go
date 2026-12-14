package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const regoTokOp = "OP"

var regoTestFileRE = regexp.MustCompile(`(?i)_test\.rego$`)

var regoTwoCharOps = map[string]bool{
	":=": true,
	"==": true,
	"!=": true,
	"<=": true,
	">=": true,
}

var regoContKeywords = map[string]bool{
	"default":  true,
	"package":  true,
	"import":   true,
	"if":       true,
	"else":     true,
	"with":     true,
	"as":       true,
	"not":      true,
	"some":     true,
	"in":       true,
	"contains": true,
	"every":    true,
}

var regoContPunct = map[string]bool{
	"=": true,
	"<": true,
	">": true,
	"+": true,
	"-": true,
	"*": true,
	"/": true,
	"%": true,
	"&": true,
	"|": true,
	",": true,
	".": true,
}

// IsRegoTestFile reports whether path matches OPA/Rego test file naming
// (*_test.rego, case-insensitive).
func IsRegoTestFile(path, relPosix string) bool {
	_ = relPosix
	return regoTestFileRE.MatchString(filepath.Base(path))
}

func regoScanDoubleString(source string, start int) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '\\' && j+1 < n {
			nxt := source[j+1]
			if nxt == '\n' {
				newlines++
			}
			if nxt < utf8.RuneSelf {
				out.WriteByte(nxt)
				j += 2
			} else {
				r, sz := utf8.DecodeRuneInString(source[j+1:])
				out.WriteRune(r)
				j += 1 + sz
			}
			continue
		}
		if c == '"' {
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

func regoScanRawString(source string, start int) (int, string, int) {
	n := len(source)
	rel := strings.IndexByte(source[start+1:], '`')
	if rel == -1 {
		body := source[start+1:]
		return n, body, strings.Count(body, "\n")
	}
	end := start + 1 + rel
	body := source[start+1 : end]
	return end + 1, body, strings.Count(body, "\n")
}

type regoScanFrame struct {
	isExpr bool
	delim  byte
	raw    bool
	depth  int
}

func regoScanTemplateString(source string, start int, raw bool) (int, int) {
	n := len(source)
	delim := byte('"')
	if raw {
		delim = '`'
	}
	j := start + 2
	newlines := 0

	stack := []regoScanFrame{{isExpr: false, delim: delim, raw: raw}}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		if !stack[topIdx].isExpr {
			frame := stack[topIdx]
			c := source[j]
			if frame.raw {
				if c == '\\' && j+1 < n && source[j+1] == '{' {
					j += 2
					continue
				}
			} else if c == '\\' && j+1 < n {
				if source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == frame.delim {
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '{' {
				stack = append(stack, regoScanFrame{isExpr: true, depth: 1})
				j++
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++
			continue
		}

		// Inside `{...}` interpolation expression
		c := source[j]
		if c == '\n' {
			newlines++
			j++
			continue
		}
		if c == '#' {
			rel := strings.IndexByte(source[j+1:], '\n')
			if rel == -1 {
				return n, newlines
			}
			newlines++
			j = j + 1 + rel + 1
			continue
		}
		if c == '$' && j+1 < n && (source[j+1] == '"' || source[j+1] == '`') {
			nestedDelim := source[j+1]
			stack = append(stack, regoScanFrame{
				isExpr: false,
				delim:  nestedDelim,
				raw:    nestedDelim == '`',
			})
			j += 2
			continue
		}
		if c == '"' {
			var added int
			j, _, added = regoScanDoubleString(source, j)
			newlines += added
			continue
		}
		if c == '`' {
			var added int
			j, _, added = regoScanRawString(source, j)
			newlines += added
			continue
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
				stack = stack[:topIdx]
			}
			continue
		}
		j++
	}

	return j, newlines
}

func regoTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		if ch == ' ' || ch == '\t' || ch == '\r' {
			i++
			continue
		}
		if ch == '\n' {
			line++
			i++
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

		// Template string `$"..."` or `` $`...` `` (OPA v1.9+)
		if ch == '$' && i+1 < n && (source[i+1] == '"' || source[i+1] == '`') {
			endPos, added := regoScanTemplateString(source, i, source[i+1] == '`')
			tokens = append(tokens, Token{Kind: TokTemplateDynamic, Value: "", Line: line})
			line += added
			i = endPos
			continue
		}

		// Double-quoted string `"..."`
		if ch == '"' {
			endPos, val, added := regoScanDoubleString(source, i)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Raw backtick string `` `...` ``
		if ch == '`' {
			endPos, val, added := regoScanRawString(source, i)
			tokens = append(tokens, Token{Kind: TokRawString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Two-character operators (`:=`, `==`, `!=`, `<=`, `>=`)
		if i+1 < n && regoTwoCharOps[source[i:i+2]] {
			tokens = append(tokens, Token{Kind: regoTokOp, Value: source[i : i+2], Line: line})
			i += 2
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
				if source[j] == '.' {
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

// DiscoverRegoTestsSource extracts top-level zero-argument test_* complete rules
// from OPA/Rego test source text.
func DiscoverRegoTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := regoTokenize(source)
	total := len(tokens)

	found := []string{}
	seen := make(map[string]bool)
	braceDepth := 0
	parenDepth := 0
	bracketDepth := 0

	for i := 0; i < total; i++ {
		tk := tokens[i]

		if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
			var hasPrev bool
			var prev Token
			if i > 0 {
				hasPrev = true
				prev = tokens[i-1]
			}
			prevContinuesExpr := hasPrev && (prev.Kind == regoTokOp ||
				(prev.Kind == TokIdent && regoContKeywords[prev.Value]) ||
				(prev.Kind == TokPunct && regoContPunct[prev.Value]))
			atLineStart := (!hasPrev ||
				prev.Line < tk.Line ||
				(prev.Kind == TokPunct && prev.Value == ";")) && !prevContinuesExpr
			if atLineStart &&
				tk.Kind == TokIdent &&
				strings.HasPrefix(tk.Value, "test_") &&
				i+1 < total {
				nxt := tokens[i+1]
				isCompleteRule := (nxt.Kind == TokPunct && (nxt.Value == "{" || nxt.Value == "=")) ||
					(nxt.Kind == TokIdent && nxt.Value == "if") ||
					(nxt.Kind == regoTokOp && nxt.Value == ":=")
				if isCompleteRule && !seen[tk.Value] {
					seen[tk.Value] = true
					found = append(found, tk.Value)
				}
			}
		}

		if tk.Kind == TokPunct {
			switch tk.Value {
			case "{":
				braceDepth++
			case "}":
				if braceDepth > 0 {
					braceDepth--
				}
			case "(":
				parenDepth++
			case ")":
				if parenDepth > 0 {
					parenDepth--
				}
			case "[":
				bracketDepth++
			case "]":
				if bracketDepth > 0 {
					bracketDepth--
				}
			}
		}
	}

	return DiscoveredFileTests{LiteralTests: found}
}

// DiscoverRegoTests reads an OPA/Rego test file and extracts its test_* rules.
func DiscoverRegoTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverRegoTestsSource(source), nil
}
