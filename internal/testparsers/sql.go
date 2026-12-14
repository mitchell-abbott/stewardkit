package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	sqlTokQuotedIdent = "QUOTED_IDENT"
	sqlTokVar         = "VAR"
)

var sqlTestFileRE = regexp.MustCompile(`(?i)(?:^test_.*|_test)\.sql$`)

// IsSQLTestFile reports whether path matches SQL test file naming
// (*_test.sql, test_*.sql, case-insensitive).
func IsSQLTestFile(path, relPosix string) bool {
	_ = relPosix
	return sqlTestFileRE.MatchString(filepath.Base(path))
}

func sqlTryPGDollarQuote(source string, start int) (int, string, int, bool) {
	n := len(source)
	if start+1 >= n || source[start] != '$' {
		return 0, "", 0, false
	}
	p := start + 1
	if p < n && source[p] != '$' {
		alpha, sz := runeAtAlpha(source, p)
		if !alpha && source[p] != '_' {
			return 0, "", 0, false
		}
		p += sz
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
		if p >= n || source[p] != '$' {
			return 0, "", 0, false
		}
	}
	tag := source[start : p+1]
	bodyStart := p + 1
	rel := strings.Index(source[bodyStart:], tag)
	if rel == -1 {
		body := source[bodyStart:]
		return n, body, strings.Count(body, "\n"), true
	}
	end := bodyStart + rel
	body := source[bodyStart:end]
	return end + len(tag), body, strings.Count(body, "\n"), true
}

func sqlScanSingleString(source string, start int, backslashEscapes bool) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if backslashEscapes && c == '\\' && j+1 < n {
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
		if c == '\'' {
			if j+1 < n && source[j+1] == '\'' {
				out.WriteByte('\'')
				j += 2
				continue
			}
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

func sqlScanQuotedIdent(source string, start int, closeCh byte) (int, string, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == closeCh {
			if j+1 < n && source[j+1] == closeCh {
				out.WriteByte(closeCh)
				j += 2
				continue
			}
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

func sqlTryScanBracketIdent(source string, start int) (int, string, int, bool) {
	n := len(source)
	j := start + 1
	if j >= n || source[j] == ']' {
		return 0, "", -1, false
	}
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '\n' {
			return 0, "", j, false
		}
		if c == ']' {
			if j+1 < n && source[j+1] == ']' {
				out.WriteByte(']')
				j += 2
				continue
			}
			return j + 1, out.String(), -1, true
		}
		out.WriteByte(c)
		j++
	}
	return 0, "", n, false
}

func sqlPrevIsSubscriptBase(source string, pos int) bool {
	if pos <= 0 {
		return false
	}
	prev := source[pos-1]
	if prev == '_' || prev == '$' || prev == ')' || prev == ']' || prev == '"' || prev == '\'' {
		return true
	}
	return prevIsAlnum(source, pos)
}

func sqlTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	line := 1
	pgBracketDepth := 0
	noCloseBracketUntil := -1

	for i < n {
		ch := source[i]

		if sp, sz := runeAtSpace(source, i); sp {
			if ch == '\n' {
				line++
			}
			i += sz
			continue
		}

		// `--` line comment
		if ch == '-' && i+1 < n && source[i+1] == '-' {
			rel := strings.IndexByte(source[i+2:], '\n')
			if rel == -1 {
				break
			}
			line++
			i = i + 2 + rel + 1
			continue
		}

		// Nested `/* ... */` block comment
		if ch == '/' && i+1 < n && source[i+1] == '*' {
			depth := 1
			j := i + 2
			for j < n && depth > 0 {
				if source[j] == '/' && j+1 < n && source[j+1] == '*' {
					depth++
					j += 2
				} else if source[j] == '*' && j+1 < n && source[j+1] == '/' {
					depth--
					j += 2
				} else {
					if source[j] == '\n' {
						line++
					}
					j++
				}
			}
			i = j
			continue
		}

		// PostgreSQL dollar-quoted string `$$...$$` / `$tag$...$tag$`
		if ch == '$' {
			if endPos, body, added, ok := sqlTryPGDollarQuote(source, i); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// PostgreSQL `E'...'` / `e'...'` escape strings and T-SQL `N'...'` / `n'...'` Unicode strings
		if (ch == 'E' || ch == 'e' || ch == 'N' || ch == 'n') && i+1 < n && source[i+1] == '\'' {
			endPos, val, added := sqlScanSingleString(source, i+1, ch == 'E' || ch == 'e')
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// Standard single-quoted string `'...'`
		if ch == '\'' {
			endPos, val, added := sqlScanSingleString(source, i, false)
			tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// ANSI / PostgreSQL double-quoted identifier `"..."`
		if ch == '"' {
			endPos, ident, added := sqlScanQuotedIdent(source, i, '"')
			tokens = append(tokens, Token{Kind: sqlTokQuotedIdent, Value: ident, Line: line})
			line += added
			i = endPos
			continue
		}

		// SQL Server / tSQLt bracketed identifier `[...]` (avoiding PostgreSQL `ARRAY[...]` and subscripts)
		if ch == '[' {
			prevIsArray := len(tokens) > 0 && tokens[len(tokens)-1].Kind == TokIdent && strings.EqualFold(tokens[len(tokens)-1].Value, "array")
			prevIsSubscript := sqlPrevIsSubscriptBase(source, i)
			if pgBracketDepth > 0 || prevIsArray || prevIsSubscript {
				pgBracketDepth++
				tokens = append(tokens, Token{Kind: TokPunct, Value: "[", Line: line})
				i++
				continue
			}
			if i >= noCloseBracketUntil {
				endPos, ident, failPos, ok := sqlTryScanBracketIdent(source, i)
				if ok {
					tokens = append(tokens, Token{Kind: sqlTokQuotedIdent, Value: ident, Line: line})
					i = endPos
					continue
				}
				if failPos > noCloseBracketUntil {
					noCloseBracketUntil = failPos
				}
			}
			tokens = append(tokens, Token{Kind: TokPunct, Value: "[", Line: line})
			i++
			continue
		}

		// T-SQL `@variable`
		if ch == '@' && i+1 < n {
			alpha, sz := runeAtAlpha(source, i+1)
			if alpha || source[i+1] == '_' || source[i+1] == '@' {
				j := i + 1 + sz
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
				tokens = append(tokens, Token{Kind: sqlTokVar, Value: source[i:j], Line: line})
				i = j
				continue
			}
		}

		// Identifier (PostgreSQL/Oracle allow `$` inside unquoted identifiers)
		if alpha, sz := runeAtAlpha(source, i); alpha || ch == '_' {
			j := i + sz
			for j < n {
				if source[j] == '_' || source[j] == '$' {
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

		if ch == ']' {
			if pgBracketDepth > 0 {
				pgBracketDepth--
			}
		} else if ch == ';' {
			pgBracketDepth = 0
		}

		nextI := nextRuneEnd(source, i)
		tokens = append(tokens, Token{Kind: TokPunct, Value: source[i:nextI], Line: line})
		i = nextI
	}

	return tokens
}

func sqlReadQualifiedName(tokens []Token, startIdx int) ([]string, int) {
	total := len(tokens)
	if startIdx >= total || (tokens[startIdx].Kind != TokIdent && tokens[startIdx].Kind != sqlTokQuotedIdent) {
		return nil, startIdx
	}
	parts := []string{tokens[startIdx].Value}
	pos := startIdx + 1
	for pos+1 < total &&
		tokens[pos].Kind == TokPunct &&
		tokens[pos].Value == "." &&
		(tokens[pos+1].Kind == TokIdent || tokens[pos+1].Kind == sqlTokQuotedIdent) {
		parts = append(parts, tokens[pos+1].Value)
		pos += 2
	}
	return parts, pos
}

func sqlIsCreateDisallowedPrev(tk Token) bool {
	if tk.Kind == TokPunct && tk.Value == "." {
		return true
	}
	if tk.Kind == TokIdent {
		low := strings.ToLower(tk.Value)
		return low == "drop" || low == "alter" || low == "grant" || low == "revoke"
	}
	return false
}

// DiscoverSQLTestsSource extracts pgTAP CREATE FUNCTION test_* and tSQLt
// CREATE PROCEDURE test* tests from SQL source text.
func DiscoverSQLTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := sqlTokenize(source)
	total := len(tokens)
	found := []string{}

	i := 0
	for i < total {
		tk := tokens[i]
		if tk.Kind == TokIdent &&
			strings.EqualFold(tk.Value, "create") &&
			(i == 0 || !sqlIsCreateDisallowedPrev(tokens[i-1])) {
			pos := i + 1
			// Optional `OR REPLACE` (PostgreSQL) or `OR ALTER` (SQL Server)
			if pos+1 < total &&
				tokens[pos].Kind == TokIdent &&
				strings.EqualFold(tokens[pos].Value, "or") &&
				tokens[pos+1].Kind == TokIdent &&
				(strings.EqualFold(tokens[pos+1].Value, "replace") || strings.EqualFold(tokens[pos+1].Value, "alter")) {
				pos += 2
			}

			if pos < total && tokens[pos].Kind == TokIdent {
				kindWord := strings.ToLower(tokens[pos].Value)
				if kindWord == "function" {
					parts, afterName := sqlReadQualifiedName(tokens, pos+1)
					if len(parts) > 0 &&
						afterName < total &&
						tokens[afterName].Kind == TokPunct &&
						tokens[afterName].Value == "(" &&
						strings.HasPrefix(strings.ToLower(parts[len(parts)-1]), "test_") {
						found = append(found, strings.Join(parts, "."))
					}
					i = afterName
					continue
				}

				if kindWord == "proc" || kindWord == "procedure" {
					parts, afterName := sqlReadQualifiedName(tokens, pos+1)
					if len(parts) > 0 && strings.HasPrefix(strings.ToLower(parts[len(parts)-1]), "test") {
						found = append(found, strings.Join(parts, "."))
					}
					i = afterName
					continue
				}
			}
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}

// DiscoverSQLTests reads an SQL test file and extracts pgTAP/tSQLt test names.
func DiscoverSQLTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverSQLTestsSource(source), nil
}
