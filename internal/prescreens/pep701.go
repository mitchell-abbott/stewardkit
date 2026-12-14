package prescreens

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

var pySpecClauseRE = regexp.MustCompile(
	`^\s*(>=|~=|==|>)\s*(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}|\*))?(?:\.?[A-Za-z][A-Za-z0-9._-]{0,15})?\s*$`,
)

var (
	pyVersion311 = PythonVersion{Major: 3, Minor: 11}
	pyVersion312 = PythonVersion{Major: 3, Minor: 12}
)

// ParseRequiresPythonSpec extracts the minimum (major, minor) Python 3.x version
// from a PEP 440 `requires-python` specifier string. Returns nil when absent or unsupported.
func ParseRequiresPythonSpec(spec string) *PythonVersion {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	var best *PythonVersion
	for _, clause := range strings.Split(spec, ",") {
		m := pySpecClauseRE.FindStringSubmatch(clause)
		if m == nil {
			continue
		}
		op := m[1]
		major, err1 := strconv.Atoi(m[2])
		minor, err2 := strconv.Atoi(m[3])
		if err1 != nil || err2 != nil || major != 3 {
			continue
		}
		patch := m[4]
		cand := PythonVersion{Major: major, Minor: minor}
		if op == ">" && (patch == "" || patch == "*") {
			cand.Minor = minor + 1
		}
		if best == nil || best.Less(cand) {
			v := cand
			best = &v
		}
	}
	if best == nil || best.Major != 3 || best.Minor < 4 {
		return nil
	}
	return best
}

// ParseMinPythonVersion safely reads `[project].requires-python` from `repoRoot/pyproject.toml`
// using os.Root containment (failing closed on symlinks, junctions, non-regular files, and
// oversized files).
func ParseMinPythonVersion(repoRoot string) *PythonVersion {
	rawText, err := fsutil.ReadRegularUTF8InRoot(repoRoot, "pyproject.toml", testparsers.MaxParserReadBytes)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := toml.Unmarshal([]byte(rawText), &doc); err != nil {
		return nil
	}
	projectRaw, ok := doc["project"]
	if !ok {
		return nil
	}
	project, ok := projectRaw.(map[string]any)
	if !ok {
		return nil
	}
	reqPyRaw, ok := project["requires-python"]
	if !ok {
		return nil
	}
	reqPy, ok := reqPyRaw.(string)
	if !ok {
		return nil
	}
	return ParseRequiresPythonSpec(reqPy)
}

const (
	qBitSingle uint8 = 1 << iota
	qBitDouble
	qBitTripleSingle
	qBitTripleDouble
)

func quoteBitFor(delim string) uint8 {
	switch delim {
	case "'":
		return qBitSingle
	case `"`:
		return qBitDouble
	case "'''":
		return qBitTripleSingle
	case `"""`:
		return qBitTripleDouble
	default:
		return 0
	}
}

func firstMatchingQuote(mask uint8, s string) string {
	if mask == 0 || s == "" {
		return ""
	}
	if mask&qBitSingle != 0 && strings.ContainsRune(s, '\'') {
		return "'"
	}
	if mask&qBitDouble != 0 && strings.ContainsRune(s, '"') {
		return `"`
	}
	if mask&qBitTripleSingle != 0 && strings.Contains(s, "'''") {
		return "'''"
	}
	if mask&qBitTripleDouble != 0 && strings.Contains(s, `"""`) {
		return `"""`
	}
	return ""
}

func prefixMatchingQuote(mask uint8, s string) string {
	if mask == 0 || s == "" {
		return ""
	}
	if mask&qBitTripleSingle != 0 && strings.HasPrefix(s, "'''") {
		return "'''"
	}
	if mask&qBitTripleDouble != 0 && strings.HasPrefix(s, `"""`) {
		return `"""`
	}
	if mask&qBitSingle != 0 && s[0] == '\'' {
		return "'"
	}
	if mask&qBitDouble != 0 && s[0] == '"' {
		return `"`
	}
	return ""
}

type fstrFrameKind uint8

const (
	frameFString fstrFrameKind = iota
	frameFExpr
	frameFormatSpec
)

type fstrLexFrame struct {
	kind              fstrFrameKind
	quote             string
	quoteBit          uint8
	isTriple          bool
	isRaw             bool
	outerActiveQuotes uint8
	activeQuotes      uint8
	nestedBrace       int
	parenDepth        int
	inLambda          bool
	startLine         int
	exprStartLine     int
	exprStartPos      int
	exprHasBackslash  bool
	parentFExprIdx    int
}

func isPyStringPrefixByte(b byte) bool {
	switch b {
	case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
		return true
	}
	return false
}

// matchPyStringStart checks whether s[i:] starts a Python string/bytes/f-string literal.
// Returns (prefixLen, isRaw, isBytes, isFString, delim, ok).
func matchPyStringStart(s string, i int) (prefixLen int, isRaw, isBytes, isFString bool, delim string, ok bool) {
	n := len(s)
	if i >= n {
		return 0, false, false, false, "", false
	}
	qPos := -1
	if s[i] == '"' || s[i] == '\'' {
		qPos = i
	} else if isPyStringPrefixByte(s[i]) {
		if i+1 < n && (s[i+1] == '"' || s[i+1] == '\'') {
			p := s[i] | 0x20
			isRaw = p == 'r'
			isBytes = p == 'b'
			isFString = p == 'f'
			prefixLen = 1
			qPos = i + 1
		} else if i+2 < n && isPyStringPrefixByte(s[i+1]) && (s[i+2] == '"' || s[i+2] == '\'') {
			p1 := s[i] | 0x20
			p2 := s[i+1] | 0x20
			if p1 != p2 {
				hasR := p1 == 'r' || p2 == 'r'
				hasB := p1 == 'b' || p2 == 'b'
				hasF := p1 == 'f' || p2 == 'f'
				if hasR && (hasB || hasF) {
					isRaw = true
					isBytes = hasB
					isFString = hasF
					prefixLen = 2
					qPos = i + 2
				}
			}
		}
	}
	if qPos < 0 {
		return 0, false, false, false, "", false
	}
	q := s[qPos]
	if qPos+2 < n && s[qPos+1] == q && s[qPos+2] == q {
		delim = s[qPos : qPos+3]
	} else {
		delim = s[qPos : qPos+1]
	}
	return prefixLen, isRaw, isBytes, isFString, delim, true
}

func isPyIdentStart(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_', 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || r == '_', sz
}

func isPyIdentCont(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_', 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_', sz
}

func scanPyIdent(s string, i int) (string, int) {
	n := len(s)
	ok, sz := isPyIdentStart(s, i)
	if !ok {
		return "", i
	}
	j := i + sz
	for j < n {
		cOK, cSz := isPyIdentCont(s, j)
		if !cOK {
			break
		}
		j += cSz
	}
	return s[i:j], j
}

func skipSpacesTabs(s string, i int) int {
	n := len(s)
	for i < n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// skipBalancedBrackets skips a single `[...]` type-parameter list with bounded lookahead
// and O(1) fast-rejection using lazily computed lastCloseIdx so adversarial inputs with
// thousands of unclosed `[` run in strict O(N) total time.
func skipBalancedBrackets(s string, i int, lastCloseIdx *int) (int, bool) {
	const maxBracketScanBytes = 2048
	n := len(s)
	if i >= n || s[i] != '[' {
		return i, false
	}
	if *lastCloseIdx == -2 {
		*lastCloseIdx = strings.LastIndexByte(s, ']')
	}
	if i >= *lastCloseIdx {
		return i, false
	}
	limit := i + maxBracketScanBytes
	if limit > *lastCloseIdx+1 {
		limit = *lastCloseIdx + 1
	}
	depth := 0
	for j := i; j < limit; {
		ch := s[j]
		switch ch {
		case '[':
			depth++
			j++
		case ']':
			depth--
			j++
			if depth == 0 {
				return j, true
			}
		case '\'', '"':
			// Skip string literal inside type param annotations (e.g. ForwardRef).
			_, _, _, _, delim, ok := matchPyStringStart(s, j)
			if !ok {
				j++
				continue
			}
			j += len(delim)
			for j < limit {
				if s[j] == '\\' && j+1 < limit {
					j += 2
					continue
				}
				if strings.HasPrefix(s[j:], delim) {
					j += len(delim)
					break
				}
				j++
			}
		case '#':
			for j < limit && s[j] != '\n' {
				j++
			}
		default:
			j++
		}
	}
	return i, false
}

// looksLikePEP695TypeAlias reports whether s[pos:] (immediately after statement-start `type`)
// matches PEP 695 `type <ident>[...] = ...` (excluding `==`, `type(x)`, `type = ...`, `type: ...`).
func looksLikePEP695TypeAlias(s string, pos int, lastCloseIdx *int) bool {
	j := skipSpacesTabs(s, pos)
	if j == pos || j >= len(s) {
		return false
	}
	ident, afterIdent := scanPyIdent(s, j)
	if ident == "" {
		return false
	}
	k := skipSpacesTabs(s, afterIdent)
	if k < len(s) && s[k] == '[' {
		afterBracket, ok := skipBalancedBrackets(s, k, lastCloseIdx)
		if !ok {
			return false
		}
		k = skipSpacesTabs(s, afterBracket)
	}
	if k < len(s) && s[k] == '=' && (k+1 >= len(s) || s[k+1] != '=') {
		return true
	}
	return false
}

// looksLikePEP695GenericDef reports whether s[pos:] (immediately after `def` or `class`)
// matches PEP 695 `<ident>[...]`.
func looksLikePEP695GenericDef(s string, pos int) bool {
	j := skipSpacesTabs(s, pos)
	if j == pos || j >= len(s) {
		return false
	}
	ident, afterIdent := scanPyIdent(s, j)
	if ident == "" {
		return false
	}
	k := skipSpacesTabs(s, afterIdent)
	return k < len(s) && s[k] == '['
}

// ScanPEP701Violations scans Python source in 100% pure Go using an explicit heap frame stack
// (zero recursion, strictly O(N) time) for Python compatibility violations against minVersion:
//   - NUL bytes and unterminated/invalid f-string syntax (`python_syntax_compat`)
//   - PEP 701 f-string backslashes, same-quote reuse, comments, and single-quoted newlines when minVersion < 3.12
//   - PEP 695 `type Alias = ...`, `def f[T](...)`, `class C[T]:` when minVersion < 3.12
//   - PEP 654 `except*` when minVersion < 3.11
func ScanPEP701Violations(source, relPath string, minVersion PythonVersion) []PrescreenFinding {
	source = normalizeLineEndings(source)
	findings := []PrescreenFinding{}
	minVerStr := minVersion.String()

	type findingKey struct {
		line   int
		ruleID string
	}
	seen := make(map[findingKey]bool)
	var rawLines []string
	lineAt := func(lineNo int) string {
		if rawLines == nil {
			rawLines = strings.Split(source, "\n")
		}
		if lineNo >= 1 && lineNo <= len(rawLines) {
			return rawLines[lineNo-1]
		}
		return ""
	}
	addFinding := func(lineNo int, ruleID, summary, snippet string) {
		key := findingKey{line: lineNo, ruleID: ruleID}
		if seen[key] || len(findings) >= maxFindingsPerCategory {
			return
		}
		seen[key] = true
		findings = append(findings, PrescreenFinding{
			Category: CategoryPythonCompat,
			RuleID:   ruleID,
			Severity: SeverityFail,
			Path:     relPath,
			Line:     intPtr(lineNo),
			Summary:  summary,
			Snippet:  compactSnippet(snippet),
		})
	}

	// 1. NUL byte check (invalid in all Python versions).
	if nulIdx := strings.IndexByte(source, 0); nulIdx >= 0 {
		lineNo := 1 + strings.Count(source[:nulIdx], "\n")
		addFinding(
			lineNo,
			"python_syntax_compat",
			fmt.Sprintf("Incompatible with Python >=%s: source code string cannot contain null bytes", minVerStr),
			"source code string cannot contain null bytes",
		)
		return findings
	}

	checkPEP701 := minVersion.Less(pyVersion312)
	checkPEP695 := minVersion.Less(pyVersion312)
	checkPEP654 := minVersion.Less(pyVersion311)

	stack := make([]fstrLexFrame, 0, 16)
	inFExprDepth := 0
	singleQuoteFExprDepth := 0
	topParenDepth := 0
	atStmtStart := true
	afterAsync := false
	stmtIsCompound := false
	topLambdaDepth := 0
	lastCloseIdx := -2

	n := len(source)
	pos := 0
	lineNo := 1

	for pos < n && len(findings) < maxFindingsPerCategory {
		// Branch A: inside f-string literal body.
		if len(stack) > 0 && stack[len(stack)-1].kind == frameFString {
			top := &stack[len(stack)-1]
			if strings.HasPrefix(source[pos:], top.quote) {
				pos += len(top.quote)
				stack = stack[:len(stack)-1]
				continue
			}
			ch := source[pos]
			if ch == '\n' {
				if !top.isTriple {
					addFinding(
						lineNo,
						"python_syntax_compat",
						fmt.Sprintf("Incompatible with Python >=%s: unterminated f-string literal", minVerStr),
						lineAt(lineNo),
					)
					return findings
				}
				lineNo++
				pos++
				continue
			}
			if ch == '\\' {
				if inFExprDepth > 0 && top.parentFExprIdx >= 0 && top.parentFExprIdx < len(stack) {
					stack[top.parentFExprIdx].exprHasBackslash = true
				}
				if pos+1 < n {
					if source[pos+1] == '\n' {
						lineNo++
					} else if checkPEP701 && top.outerActiveQuotes != 0 {
						if q := prefixMatchingQuote(top.outerActiveQuotes, source[pos+1:]); q != "" {
							addFinding(
								lineNo,
								"pep701_fstring_same_quote",
								fmt.Sprintf("PEP 701 nested f-string literal reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
								lineAt(lineNo),
							)
						}
					}
					pos += 2
				} else {
					pos++
				}
				continue
			}
			if ch == '{' {
				if pos+1 < n && source[pos+1] == '{' {
					pos += 2
					continue
				}
				newActive := top.outerActiveQuotes | top.quoteBit
				newFrame := fstrLexFrame{
					kind:              frameFExpr,
					quote:             top.quote,
					quoteBit:          top.quoteBit,
					isTriple:          top.isTriple,
					isRaw:             top.isRaw,
					outerActiveQuotes: top.outerActiveQuotes,
					activeQuotes:      newActive,
					startLine:         lineNo,
					exprStartLine:     lineNo,
					exprStartPos:      pos,
					parentFExprIdx:    len(stack),
				}
				stack = append(stack, newFrame)
				inFExprDepth++
				if !newFrame.isTriple {
					singleQuoteFExprDepth++
				}
				pos++
				continue
			}
			if ch == '}' {
				if pos+1 < n && source[pos+1] == '}' {
					pos += 2
					continue
				}
				addFinding(
					lineNo,
					"python_syntax_compat",
					fmt.Sprintf("Incompatible with Python >=%s: f-string: single '}' is not allowed", minVerStr),
					lineAt(lineNo),
				)
				return findings
			}
			if checkPEP701 && top.outerActiveQuotes != 0 {
				if q := prefixMatchingQuote(top.outerActiveQuotes, source[pos:]); q != "" {
					addFinding(
						lineNo,
						"pep701_fstring_same_quote",
						fmt.Sprintf("PEP 701 nested f-string literal reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
						lineAt(lineNo),
					)
				}
			}
			pos++
			continue
		}

		// Branch B: inside f-string format_spec (after `:` until matching `}`).
		if len(stack) > 0 && stack[len(stack)-1].kind == frameFormatSpec {
			top := &stack[len(stack)-1]
			if strings.HasPrefix(source[pos:], top.quote) {
				addFinding(
					lineNo,
					"python_syntax_compat",
					fmt.Sprintf("Incompatible with Python >=%s: f-string: expecting '}'", minVerStr),
					lineAt(lineNo),
				)
				return findings
			}
			ch := source[pos]
			if ch == '\n' {
				if !top.isTriple {
					addFinding(
						lineNo,
						"python_syntax_compat",
						fmt.Sprintf("Incompatible with Python >=%s: unterminated f-string literal", minVerStr),
						lineAt(lineNo),
					)
					return findings
				}
				lineNo++
				pos++
				continue
			}
			if ch == '\\' {
				if checkPEP701 && inFExprDepth > 0 {
					addFinding(
						lineNo,
						"pep701_fstring_backslash",
						fmt.Sprintf("PEP 701 backslash inside f-string expression is incompatible with Python %s", minVerStr),
						lineAt(lineNo),
					)
				}
				if pos+1 < n {
					if source[pos+1] == '\n' {
						lineNo++
					} else if checkPEP701 && top.outerActiveQuotes != 0 {
						if q := prefixMatchingQuote(top.outerActiveQuotes, source[pos+1:]); q != "" {
							addFinding(
								lineNo,
								"pep701_fstring_same_quote",
								fmt.Sprintf("PEP 701 nested f-string literal reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
								lineAt(lineNo),
							)
						}
					}
					pos += 2
				} else {
					pos++
				}
				continue
			}
			if ch == '{' {
				newFrame := fstrLexFrame{
					kind:              frameFExpr,
					quote:             top.quote,
					quoteBit:          top.quoteBit,
					isTriple:          top.isTriple,
					isRaw:             top.isRaw,
					outerActiveQuotes: top.outerActiveQuotes,
					activeQuotes:      top.activeQuotes,
					startLine:         lineNo,
					exprStartLine:     lineNo,
					exprStartPos:      pos,
					parentFExprIdx:    len(stack),
				}
				stack = append(stack, newFrame)
				inFExprDepth++
				if !newFrame.isTriple {
					singleQuoteFExprDepth++
				}
				pos++
				continue
			}
			if ch == '}' {
				isTriple := top.isTriple
				stack = stack[:len(stack)-1]
				if !isTriple && singleQuoteFExprDepth > 0 {
					singleQuoteFExprDepth--
				}
				pos++
				continue
			}
			if checkPEP701 && top.outerActiveQuotes != 0 {
				if q := prefixMatchingQuote(top.outerActiveQuotes, source[pos:]); q != "" {
					addFinding(
						lineNo,
						"pep701_fstring_same_quote",
						fmt.Sprintf("PEP 701 nested f-string literal reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
						lineAt(lineNo),
					)
				}
			}
			pos++
			continue
		}

		// Branch C: normal Python code (top-level or inside frameFExpr).
		inFExpr := len(stack) > 0 && stack[len(stack)-1].kind == frameFExpr
		ch := source[pos]

		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\f' {
			pos++
			continue
		}
		if ch == '\n' {
			if singleQuoteFExprDepth > 0 && checkPEP701 {
				addFinding(
					lineNo,
					"pep701_fstring_newline",
					fmt.Sprintf("PEP 701 newline inside single-quoted f-string expression is incompatible with Python %s", minVerStr),
					lineAt(lineNo),
				)
			}
			lineNo++
			pos++
			if !inFExpr && topParenDepth == 0 {
				atStmtStart = true
				afterAsync = false
				stmtIsCompound = false
				topLambdaDepth = 0
			}
			continue
		}

		// Backslash (line continuation or stray backslash in expression)
		if ch == '\\' {
			if inFExpr {
				stack[len(stack)-1].exprHasBackslash = true
			}
			if pos+1 < n && source[pos+1] == '\n' {
				lineNo++
				pos += 2
			} else {
				pos++
			}
			continue
		}

		// Comment
		if ch == '#' {
			if inFExpr && checkPEP701 {
				addFinding(
					lineNo,
					"pep701_fstring_comment",
					fmt.Sprintf("PEP 701 comment inside f-string expression is incompatible with Python %s", minVerStr),
					lineAt(lineNo),
				)
			}
			for pos < n && source[pos] != '\n' {
				pos++
			}
			continue
		}

		// String / bytes / f-string literal
		if pfxLen, isRaw, _, isFStr, delim, ok := matchPyStringStart(source, pos); ok {
			if isFStr {
				var outerMask uint8
				parentFExprIdx := -1
				if inFExpr {
					topExpr := &stack[len(stack)-1]
					outerMask = topExpr.activeQuotes
					parentFExprIdx = len(stack) - 1
					if checkPEP701 && !seen[findingKey{line: lineNo, ruleID: "pep701_fstring_same_quote"}] {
						if q := firstMatchingQuote(topExpr.activeQuotes, delim); q != "" {
							addFinding(
								lineNo,
								"pep701_fstring_same_quote",
								fmt.Sprintf("PEP 701 nested f-string reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
								lineAt(lineNo),
							)
						}
					}
				} else {
					atStmtStart = false
					afterAsync = false
				}
				stack = append(stack, fstrLexFrame{
					kind:              frameFString,
					quote:             delim,
					quoteBit:          quoteBitFor(delim),
					isTriple:          len(delim) == 3,
					isRaw:             isRaw,
					outerActiveQuotes: outerMask,
					startLine:         lineNo,
					parentFExprIdx:    parentFExprIdx,
				})
				pos += pfxLen + len(delim)
				continue
			}

			// Plain or bytes string literal: scan linearly to closing delimiter.
			tokStart := pos
			startLine := lineNo
			pos += pfxLen + len(delim)
			isTriple := len(delim) == 3
			hasBackslash := false
			for pos < n {
				if source[pos] == '\\' {
					hasBackslash = true
					if pos+1 < n {
						if source[pos+1] == '\n' {
							lineNo++
						}
						pos += 2
						continue
					}
					pos++
					break
				}
				if strings.HasPrefix(source[pos:], delim) {
					pos += len(delim)
					break
				}
				if source[pos] == '\n' {
					if !isTriple {
						// Unterminated non-triple string; stop scanning this literal.
						break
					}
					lineNo++
				}
				pos++
			}
			if inFExpr {
				topExpr := &stack[len(stack)-1]
				if hasBackslash {
					topExpr.exprHasBackslash = true
				}
				if checkPEP701 {
					tokStr := source[tokStart:pos]
					if q := firstMatchingQuote(topExpr.activeQuotes, tokStr); q != "" {
						addFinding(
							startLine,
							"pep701_fstring_same_quote",
							fmt.Sprintf("PEP 701 string inside f-string reuses enclosing quote (%s) and is incompatible with Python %s", q, minVerStr),
							lineAt(startLine),
						)
					}
				}
			} else {
				atStmtStart = false
				afterAsync = false
			}
			continue
		}

		// Expression delimiters when inside frameFExpr
		if inFExpr {
			topExpr := &stack[len(stack)-1]
			switch ch {
			case '(', '[':
				topExpr.parenDepth++
				pos++
				continue
			case ')', ']':
				if topExpr.parenDepth > 0 {
					topExpr.parenDepth--
				}
				pos++
				continue
			case '{':
				topExpr.nestedBrace++
				pos++
				continue
			case '}':
				if topExpr.nestedBrace > 0 {
					topExpr.nestedBrace--
					pos++
					continue
				}
				if topExpr.exprHasBackslash && checkPEP701 {
					fvSlice := source[topExpr.exprStartPos : pos+1]
					addFinding(
						topExpr.exprStartLine,
						"pep701_fstring_backslash",
						fmt.Sprintf("PEP 701 backslash inside f-string expression is incompatible with Python %s", minVerStr),
						fvSlice,
					)
				}
				isTriple := topExpr.isTriple
				stack = stack[:len(stack)-1]
				if inFExprDepth > 0 {
					inFExprDepth--
				}
				if !isTriple && singleQuoteFExprDepth > 0 {
					singleQuoteFExprDepth--
				}
				pos++
				continue
			case ':':
				if topExpr.nestedBrace == 0 && topExpr.parenDepth == 0 {
					if pos+1 < n && source[pos+1] == '=' {
						pos += 2
						continue
					}
					if topExpr.inLambda {
						topExpr.inLambda = false
						pos++
						continue
					}
					if topExpr.exprHasBackslash && checkPEP701 {
						fvSlice := source[topExpr.exprStartPos:pos]
						addFinding(
							topExpr.exprStartLine,
							"pep701_fstring_backslash",
							fmt.Sprintf("PEP 701 backslash inside f-string expression is incompatible with Python %s", minVerStr),
							fvSlice,
						)
					}
					if inFExprDepth > 0 {
						inFExprDepth--
					}
					topExpr.kind = frameFormatSpec
					topExpr.exprHasBackslash = false
					pos++
					continue
				}
				pos++
				continue
			}
		} else {
			switch ch {
			case '(', '[', '{':
				topParenDepth++
				atStmtStart = false
				afterAsync = false
				pos++
				continue
			case ')', ']', '}':
				if topParenDepth > 0 {
					topParenDepth--
				}
				atStmtStart = false
				afterAsync = false
				pos++
				continue
			case ';':
				if topParenDepth == 0 {
					atStmtStart = true
					afterAsync = false
					stmtIsCompound = false
					topLambdaDepth = 0
				}
				pos++
				continue
			case ':':
				if topParenDepth == 0 {
					if pos+1 < n && source[pos+1] == '=' {
						atStmtStart = false
						afterAsync = false
						pos += 2
						continue
					}
					if topLambdaDepth > 0 {
						topLambdaDepth--
						atStmtStart = false
						afterAsync = false
					} else if stmtIsCompound {
						atStmtStart = true
						afterAsync = false
						stmtIsCompound = false
					} else {
						atStmtStart = false
						afterAsync = false
					}
				} else {
					atStmtStart = false
					afterAsync = false
				}
				pos++
				continue
			}
		}

		// Identifiers & keywords
		if ok, _ := isPyIdentStart(source, pos); ok {
			ident, nextPos := scanPyIdent(source, pos)
			if inFExpr {
				topExpr := &stack[len(stack)-1]
				if ident == "lambda" && topExpr.nestedBrace == 0 && topExpr.parenDepth == 0 {
					topExpr.inLambda = true
				}
			} else if topParenDepth == 0 {
				if atStmtStart {
					switch ident {
					case "async":
						atStmtStart = false
						afterAsync = true
						stmtIsCompound = false
					case "def":
						if checkPEP695 && looksLikePEP695GenericDef(source, nextPos) {
							addFinding(
								lineNo,
								"python_syntax_compat",
								fmt.Sprintf("Incompatible with Python >=%s: PEP 695 generic function syntax requires Python 3.12+", minVerStr),
								lineAt(lineNo),
							)
						}
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = true
					case "class":
						if checkPEP695 && looksLikePEP695GenericDef(source, nextPos) {
							addFinding(
								lineNo,
								"python_syntax_compat",
								fmt.Sprintf("Incompatible with Python >=%s: PEP 695 generic class syntax requires Python 3.12+", minVerStr),
								lineAt(lineNo),
							)
						}
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = true
					case "type":
						if checkPEP695 && looksLikePEP695TypeAlias(source, nextPos, &lastCloseIdx) {
							addFinding(
								lineNo,
								"python_syntax_compat",
								fmt.Sprintf("Incompatible with Python >=%s: PEP 695 type alias statement requires Python 3.12+", minVerStr),
								lineAt(lineNo),
							)
						}
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = false
					case "except":
						if checkPEP654 {
							k := skipSpacesTabs(source, nextPos)
							if k < n && source[k] == '*' {
								addFinding(
									lineNo,
									"python_syntax_compat",
									fmt.Sprintf("Incompatible with Python >=%s: PEP 654 except* syntax requires Python 3.11+", minVerStr),
									lineAt(lineNo),
								)
							}
						}
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = true
					case "if", "elif", "else", "for", "while", "try", "finally", "with", "match", "case":
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = true
					default:
						atStmtStart = false
						afterAsync = false
						stmtIsCompound = false
						if ident == "lambda" {
							topLambdaDepth++
						}
					}
				} else if afterAsync {
					switch ident {
					case "def":
						if checkPEP695 && looksLikePEP695GenericDef(source, nextPos) {
							addFinding(
								lineNo,
								"python_syntax_compat",
								fmt.Sprintf("Incompatible with Python >=%s: PEP 695 generic function syntax requires Python 3.12+", minVerStr),
								lineAt(lineNo),
							)
						}
						stmtIsCompound = true
					case "for", "with":
						stmtIsCompound = true
					default:
						if ident == "lambda" {
							topLambdaDepth++
						}
					}
					afterAsync = false
				} else {
					afterAsync = false
					if ident == "lambda" {
						topLambdaDepth++
					}
				}
			}
			pos = nextPos
			continue
		}

		if !inFExpr {
			atStmtStart = false
			afterAsync = false
		}
		pos++
	}

	// Emit syntax error for any f-string / expression / format-spec frame still open at EOF.
	if pos >= n && len(stack) > 0 && len(findings) < maxFindingsPerCategory {
		top := stack[len(stack)-1]
		errLine := top.startLine
		if errLine <= 0 {
			errLine = lineNo
		}
		switch top.kind {
		case frameFString:
			addFinding(
				errLine,
				"python_syntax_compat",
				fmt.Sprintf("Incompatible with Python >=%s: unterminated f-string literal", minVerStr),
				lineAt(errLine),
			)
		case frameFExpr, frameFormatSpec:
			addFinding(
				errLine,
				"python_syntax_compat",
				fmt.Sprintf("Incompatible with Python >=%s: f-string: expecting '}'", minVerStr),
				lineAt(errLine),
			)
		}
	}

	return findings
}

// CheckPythonCompat verifies changed Python files against minVersion (or `[project].requires-python`
// from `repoRoot/pyproject.toml` when minVersion is nil). Reads files safely via os.Root
// (rejecting symlinks, junctions, and root-escaping paths) and never invokes a Python runtime.
func CheckPythonCompat(
	repoRoot string,
	changedPyPaths []string,
	minVersion *PythonVersion,
) (*PythonVersion, []PrescreenFinding) {
	return checkPythonCompat(repoRoot, changedPyPaths, minVersion, nil)
}

func checkPythonCompat(
	repoRoot string,
	changedPyPaths []string,
	minVersion *PythonVersion,
	cache *pySourceCache,
) (*PythonVersion, []PrescreenFinding) {
	findings := []PrescreenFinding{}

	effectiveMin := minVersion
	if effectiveMin == nil {
		effectiveMin = ParseMinPythonVersion(repoRoot)
	}
	if effectiveMin == nil {
		return nil, findings
	}

	// Deduplicate changed .py paths while preserving order.
	seen := make(map[string]bool, len(changedPyPaths))
	pyPaths := make([]string, 0, len(changedPyPaths))
	for _, p := range changedPyPaths {
		if p == "" || seen[p] || !strings.HasSuffix(strings.ToLower(p), ".py") {
			continue
		}
		seen[p] = true
		pyPaths = append(pyPaths, p)
	}
	if len(pyPaths) == 0 {
		return effectiveMin, findings
	}

	for _, relPath := range pyPaths {
		if len(findings) >= maxFindingsPerCategory {
			break
		}
		source, err := readPySource(repoRoot, relPath, cache)
		if err != nil {
			continue
		}
		hits := ScanPEP701Violations(source, relPath, *effectiveMin)
		for _, hit := range hits {
			findings = append(findings, hit)
			if len(findings) >= maxFindingsPerCategory {
				break
			}
		}
	}

	return effectiveMin, findings
}
