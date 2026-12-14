package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var cobolTestFileRE = regexp.MustCompile(`(?i)(?:(?:^test_.*|_test)\.(?:cbl|cob)|\.cut)$`)

type cobolRawLiteral struct {
	suite string
	title string
}

// IsCOBOLTestFile reports whether path matches COBOL/cobolcheck test naming
// (*_test.cbl, *_test.cob, test_*.cbl, test_*.cob, *.cut, case-insensitive).
func IsCOBOLTestFile(path, relPosix string) bool {
	_ = relPosix
	return cobolTestFileRE.MatchString(filepath.Base(path))
}

func cobolScanQuoted(lineText string, start int, quote byte) (int, string) {
	n := len(lineText)
	j := start + 1
	var out strings.Builder
	for j < n {
		c := lineText[j]
		if c == quote {
			if j+1 < n && lineText[j+1] == quote {
				out.WriteByte(quote)
				j += 2
				continue
			}
			return j + 1, out.String()
		}
		out.WriteByte(c)
		j++
	}
	return n, out.String()
}

func cobolSplitLines(source string) []string {
	if source == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(source, "\n")
	return strings.Split(trimmed, "\n")
}

func cobolSeqAreaInfo(prefix string) (allDigitOrSpace bool, hasDigit bool) {
	allDigitOrSpace = true
	for k := 0; k < len(prefix); k++ {
		c := prefix[k]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if c != ' ' {
			allDigitOrSpace = false
			break
		}
	}
	return allDigitOrSpace, hasDigit
}

func cobolTokenize(source string) []Token {
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	lines := cobolSplitLines(source)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		lineText := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(lineText) == "" {
			continue
		}

		// Fixed-format comment/debug line: cols 1-6 are digits/spaces and col 7 is `*`/`/`,
		// or col 7 is `D`/`d` with a numeric sequence area or whitespace/EOL in col 8
		if len(lineText) >= 7 {
			allDS, hasDig := cobolSeqAreaInfo(lineText[:6])
			if allDS {
				col7 := lineText[6]
				if col7 == '*' || col7 == '/' {
					continue
				}
				if (col7 == 'D' || col7 == 'd') &&
					(hasDig || len(lineText) == 7 || lineText[7] == ' ' || lineText[7] == '\t') {
					continue
				}
			}
		}

		stripped := strings.TrimLeft(lineText, " \t")
		// Free-format `*>` or leading `*` comment line
		if strings.HasPrefix(stripped, "*") {
			continue
		}

		// Skip fixed-format 6-column numeric/space-padded sequence area
		i := 0
		if len(lineText) >= 7 && lineText[6] == ' ' {
			allDS, hasDig := cobolSeqAreaInfo(lineText[:6])
			if allDS && hasDig {
				i = 7
			}
		}

		n := len(lineText)
		for i < n {
			ch := lineText[i]
			if ch == ' ' || ch == '\t' {
				i++
				continue
			}

			// Free-format inline comment `*>`
			if ch == '*' && i+1 < n && lineText[i+1] == '>' {
				break
			}

			// Quoted string literal `'...'` or `"..."`
			if ch == '\'' || ch == '"' {
				endPos, val := cobolScanQuoted(lineText, i, ch)
				tokens = append(tokens, Token{Kind: TokString, Value: val, Line: lineNo})
				i = endPos
				continue
			}

			// COBOL identifier (letters, digits, hyphens, underscores)
			if alpha, sz := runeAtAlpha(lineText, i); alpha || ch == '_' {
				j := i + sz
				for j < n {
					if lineText[j] == '-' || lineText[j] == '_' {
						j++
						continue
					}
					alnum, step := runeAtAlnum(lineText, j)
					if !alnum {
						break
					}
					j += step
				}
				tokens = append(tokens, Token{Kind: TokIdent, Value: lineText[i:j], Line: lineNo})
				i = j
				continue
			}

			// Number (only include `.` when followed by a digit so sentence-ending `.` stays `PUNCT`)
			if dig, sz := runeAtDigit(lineText, i); dig {
				j := i + sz
				for j < n {
					if lineText[j] == '-' {
						j++
						continue
					}
					if lineText[j] == '.' && j+1 < n {
						if nextDig, _ := runeAtDigit(lineText, j+1); nextDig {
							j++
							continue
						}
						break
					}
					alnum, step := runeAtAlnum(lineText, j)
					if !alnum {
						break
					}
					j += step
				}
				tokens = append(tokens, Token{Kind: TokNumber, Value: lineText[i:j], Line: lineNo})
				i = j
				continue
			}

			nextI := nextRuneEnd(lineText, i)
			tokens = append(tokens, Token{Kind: TokPunct, Value: lineText[i:nextI], Line: lineNo})
			i = nextI
		}
	}

	return tokens
}

// DiscoverCOBOLTestsSource extracts cobolcheck TESTSUITE / TESTCASE tests
// with duplicate disambiguation from COBOL source text.
func DiscoverCOBOLTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := cobolTokenize(source)
	total := len(tokens)

	currentSuite := ""
	var rawLiterals []cobolRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]
		atStmtStart := i == 0 ||
			tokens[i-1].Line < tk.Line ||
			(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")
		if atStmtStart && tk.Kind == TokIdent {
			upper := strings.ToUpper(tk.Value)
			if upper == "TESTSUITE" {
				if i+1 < total && tokens[i+1].Kind == TokString {
					currentSuite = tokens[i+1].Value
					i += 2
					continue
				}
				currentSuite = ""
				i++
				continue
			}

			if upper == "TESTCASE" {
				if i+1 < total {
					nxt := tokens[i+1]
					if nxt.Kind == TokString {
						rawLiterals = append(rawLiterals, cobolRawLiteral{
							suite: currentSuite,
							title: nxt.Value,
						})
						i += 2
						continue
					}
					if nxt.Line == tk.Line && nxt.Kind != TokPunct {
						dynamicCount++
						i += 2
						continue
					}
				}
			}
		}

		i++
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, entry := range rawLiterals {
		titleCounts[entry.title]++
	}

	budget := NewTestOutputBudget()
	literals := make([]string, 0, len(rawLiterals))
	for _, entry := range rawLiterals {
		if titleCounts[entry.title] > 1 && entry.suite != "" {
			if !budget.ReserveQualified(len(entry.suite), 3, len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, entry.suite+" > "+entry.title)
		} else {
			if !budget.Reserve(len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, entry.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}

// DiscoverCOBOLTests reads a COBOL/cobolcheck test file and extracts its test cases.
func DiscoverCOBOLTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverCOBOLTestsSource(source), nil
}
