package testparsers

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Token kind constants emitted by TokenizeCFamily and language-specific tokenizers.
const (
	TokIdent           = "IDENT"
	TokNumber          = "NUMBER"
	TokString          = "STRING"
	TokRawString       = "RAW_STRING"
	TokTemplateDynamic = "TEMPLATE_DYNAMIC"
	TokChar            = "CHAR"
	TokBacktickIdent   = "BACKTICK_IDENT"
	TokDocblock        = "DOCBLOCK"
	TokPunct           = "PUNCT"
)

// Token represents a single lexical token emitted by TokenizeCFamily.
type Token struct {
	Kind  string
	Value string
	Line  int
}

// LexerConfig controls C-family lexical rules for TokenizeCFamily.
//
// Callers should start from DefaultLexerConfig() so BlockComments and
// SingleQuoteStrings default to true (matching Python's LexerConfig defaults).
type LexerConfig struct {
	NestedBlockComments       bool
	BlockComments             bool
	HashLineComments          bool
	EmitDocblocks             bool
	SingleQuoteStrings        bool
	RustCharAndLifetimes      bool
	BacktickRawStrings        bool
	BacktickIdentifiers       bool
	RustRawStrings            bool
	CSharpVerbatimStrings     bool
	TripleQuoteStrings        bool
	TripleQuoteRaw            bool
	CSharpRawStrings          bool
	SwiftExtendedStrings      bool
	PHPHeredoc                bool
	AllowDollarIdent          bool
	CSharpInterpolatedStrings bool
	KotlinInterpolatedStrings bool
	SwiftInterpolatedStrings  bool
	PHPInterpolatedStrings    bool
	PHPSingleQuoteEscapes     bool
	ZigMultilineStrings       bool
	CPPRawStrings             bool
	CPreprocessorDiagnostics  bool
	DartStrings               bool
	ScalaStrings              bool
}

// DefaultLexerConfig returns a LexerConfig with standard C-family defaults
// (BlockComments: true, SingleQuoteStrings: true).
func DefaultLexerConfig() LexerConfig {
	return LexerConfig{
		BlockComments:      true,
		SingleQuoteStrings: true,
	}
}

var scalaControlKeywords = map[string]bool{
	"return":  true,
	"throw":   true,
	"yield":   true,
	"case":    true,
	"else":    true,
	"do":      true,
	"then":    true,
	"if":      true,
	"while":   true,
	"match":   true,
	"new":     true,
	"val":     true,
	"var":     true,
	"def":     true,
	"type":    true,
	"class":   true,
	"object":  true,
	"trait":   true,
	"extends": true,
	"with":    true,
	"for":     true,
	"try":     true,
	"catch":   true,
	"finally": true,
	"import":  true,
	"package": true,
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlnum(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b)
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// runeAtAlpha reports whether s[i:] starts with a Unicode letter and returns its byte width.
func runeAtAlpha(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return isASCIIAlpha(b), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r), sz
}

// runeAtAlnum reports whether s[i:] starts with a Unicode letter or digit and returns its byte width.
func runeAtAlnum(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return isASCIIAlnum(b), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r), sz
}

// runeAtDigit reports whether s[i:] starts with a Unicode decimal digit and returns its byte width.
func runeAtDigit(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return isASCIIDigit(b), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsDigit(r), sz
}

// runeAtSpace reports whether s[i:] starts with Unicode whitespace and returns its byte width.
func runeAtSpace(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return isASCIISpace(b), 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsSpace(r), sz
}

// prevIsAlnum reports whether the rune immediately preceding byte index i is alphanumeric.
func prevIsAlnum(s string, i int) bool {
	if i <= 0 {
		return false
	}
	b := s[i-1]
	if b < utf8.RuneSelf {
		return isASCIIAlnum(b)
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// prevIsIdentChar reports whether the rune immediately preceding byte index i is alphanumeric or '_'.
func prevIsIdentChar(s string, i int) bool {
	if i <= 0 {
		return false
	}
	b := s[i-1]
	if b < utf8.RuneSelf {
		return isASCIIAlnum(b) || b == '_'
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// nextRuneEnd returns the byte offset immediately after the single rune starting at i.
func nextRuneEnd(s string, i int) int {
	if i >= len(s) {
		return len(s)
	}
	if s[i] < utf8.RuneSelf {
		return i + 1
	}
	_, sz := utf8.DecodeRuneInString(s[i:])
	return i + sz
}

// DecodeCString decodes common backslash escape sequences inside a string literal.
func DecodeCString(raw string) string {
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
				case '0':
					out.WriteByte(0)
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

// MatchRustCharLiteral returns the byte index immediately after a Rust char literal
// at start, or (0, false) if start is a lifetime (e.g. 'a) or not a char literal.
func MatchRustCharLiteral(source string, start int) (int, bool) {
	n := len(source)
	if start >= n || source[start] != '\'' {
		return 0, false
	}
	if start+2 >= n {
		return 0, false
	}
	nxt := source[start+1]
	if nxt == '\'' || nxt == '\n' || nxt == '\r' {
		return 0, false
	}
	if nxt != '\\' {
		afterChar := nextRuneEnd(source, start+1)
		if afterChar < n && source[afterChar] == '\'' {
			return afterChar + 1, true
		}
		return 0, false
	}

	// Escaped char literal: '\n', '\'', '\\', '\x7f', '\u{1F600}', or '\uXXXX'
	esc := source[start+2]
	if esc == 'x' {
		if start+5 < n && source[start+5] == '\'' {
			return start + 6, true
		}
		return 0, false
	}
	if esc == 'u' && start+3 < n && source[start+3] == '{' {
		j := start + 4
		for j < n && source[j] != '}' && source[j] != '\n' && source[j] != '\r' && j-start <= 16 {
			j++
		}
		if j < n && source[j] == '}' && j+1 < n && source[j+1] == '\'' {
			return j + 2, true
		}
		return 0, false
	}
	if esc == 'u' && start+7 < n && source[start+7] == '\'' {
		allHex := true
		for k := start + 3; k < start+7; k++ {
			if !isHexByte(source[k]) {
				allHex = false
				break
			}
		}
		if allHex {
			return start + 8, true
		}
	}
	afterEsc := nextRuneEnd(source, start+2)
	if afterEsc < n && source[afterEsc] == '\'' {
		return afterEsc + 1, true
	}
	return 0, false
}

func tryRustRawString(source string, start int) (endPos int, body string, newlines int, ok bool) {
	n := len(source)
	var p int
	if strings.HasPrefix(source[start:], "br") || strings.HasPrefix(source[start:], "cr") {
		p = start + 2
	} else if source[start] == 'r' {
		p = start + 1
	} else {
		return 0, "", 0, false
	}

	hashStart := p
	for p < n && source[p] == '#' {
		p++
	}
	if p >= n || source[p] != '"' {
		return 0, "", 0, false
	}

	hashes := p - hashStart
	bodyStart := p + 1
	j := bodyStart
	for j < n {
		rel := strings.IndexByte(source[j:], '"')
		if rel == -1 {
			body = source[bodyStart:]
			return n, body, strings.Count(body, "\n"), true
		}
		qPos := j + rel
		if hashes == 0 {
			body = source[bodyStart:qPos]
			return qPos + 1, body, strings.Count(body, "\n"), true
		}
		k := qPos + 1
		for k < n && source[k] == '#' {
			k++
		}
		if k-(qPos+1) >= hashes {
			body = source[bodyStart:qPos]
			return qPos + 1 + hashes, body, strings.Count(body, "\n"), true
		}
		j = k
	}
	body = source[bodyStart:]
	return n, body, strings.Count(body, "\n"), true
}

func tryPHPHeredoc(source string, start int) (endPos int, body string, newlines int, isNowdoc bool, ok bool) {
	n := len(source)
	if !strings.HasPrefix(source[start:], "<<<") {
		return 0, "", 0, false, false
	}
	p := start + 3
	for p < n && (source[p] == ' ' || source[p] == '\t') {
		p++
	}
	if p >= n {
		return 0, "", 0, false, false
	}

	var quote byte
	if source[p] == '\'' || source[p] == '"' {
		quote = source[p]
		p++
	}

	labelStart := p
	if p >= n {
		return 0, "", 0, false, false
	}
	isAlpha, sz := runeAtAlpha(source, p)
	if !isAlpha && source[p] != '_' {
		return 0, "", 0, false, false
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
	label := source[labelStart:p]

	if quote != 0 {
		if p >= n || source[p] != quote {
			return 0, "", 0, false, false
		}
		p++
	}
	if p < n && source[p] == '\r' {
		p++
	}
	if p >= n || source[p] != '\n' {
		return 0, "", 0, false, false
	}

	bodyStart := p + 1
	linesAdded := 1
	cur := bodyStart
	for cur < n {
		relNL := strings.IndexByte(source[cur:], '\n')
		lineEnd := n
		if relNL != -1 {
			lineEnd = cur + relNL
		}
		rawLine := strings.TrimRight(source[cur:lineEnd], "\r")
		stripped := strings.TrimLeft(rawLine, " \t")
		if strings.HasPrefix(stripped, label) {
			afterLabel := stripped[len(label):]
			validBoundary := len(afterLabel) == 0
			if !validBoundary {
				alnum, _ := runeAtAlnum(afterLabel, 0)
				validBoundary = !alnum && afterLabel[0] != '_'
			}
			if validBoundary {
				indentLen := len(rawLine) - len(stripped)
				closePos := cur + indentLen + len(label)
				body = source[bodyStart:cur]
				if strings.HasSuffix(body, "\r\n") {
					body = body[:len(body)-2]
				} else if strings.HasSuffix(body, "\n") {
					body = body[:len(body)-1]
				}
				return closePos, body, linesAdded, quote == '\'', true
			}
		}
		if relNL == -1 {
			return n, source[bodyStart:n], linesAdded, quote == '\'', true
		}
		linesAdded++
		cur = lineEnd + 1
	}

	return n, source[bodyStart:n], linesAdded, quote == '\'', true
}

func hasPHPInterpolation(raw string) bool {
	i := 0
	n := len(raw)
	for i < n {
		ch := raw[i]
		if ch == '\\' {
			i = nextRuneEnd(raw, i+1)
			continue
		}
		if ch == '$' && i+1 < n {
			nxt := raw[i+1]
			if nxt == '_' || nxt == '{' {
				return true
			}
			if alpha, _ := runeAtAlpha(raw, i+1); alpha {
				return true
			}
		}
		if ch == '{' && i+1 < n && raw[i+1] == '$' {
			return true
		}
		i++
	}
	return false
}

func decodePHPSingleString(raw string) string {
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

func scanPHPSingleQuote(source string, start int) (int, string, int) {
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
			return j + 1, decodePHPSingleString(source[start+1 : j]), newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, decodePHPSingleString(source[start+1 : n]), newlines
}

func scanEscapedQuote(source string, start int, quote byte) (int, string, int) {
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
			return j + 1, source[start+1 : j], newlines
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, source[start+1 : n], newlines
}

// cfLexerState caches failed delimiter-run and backtick EOL boundaries so
// adversarial inputs such as ####... (Swift), $$$$... (C#), or single-line
// Kotlin/Scala backtick runs are scanned in O(N) total time.
type cfLexerState struct {
	failedSwiftHashStart    int
	failedSwiftHashEnd      int
	failedCSharpDollarStart int
	failedCSharpDollarEnd   int
	noCloseBacktickUntil    int
}

// cfFindCloseBacktickOnLine scans forward from openPos+1 on the same line to
// locate the closing '`' of a Kotlin/Scala backtick identifier in linear time.
// If no closing '`' exists before '\n' or EOF, it records the scanned boundary
// in st.noCloseBacktickUntil so subsequent checks before that boundary return
// immediately in O(1).
func cfFindCloseBacktickOnLine(source string, openPos int, st *cfLexerState) (int, bool) {
	if st != nil && openPos < st.noCloseBacktickUntil {
		return -1, false
	}
	n := len(source)
	for j := openPos + 1; j < n; j++ {
		c := source[j]
		if c == '\n' || c == '\r' {
			if st != nil {
				st.noCloseBacktickUntil = j
			}
			return -1, false
		}
		if c == '`' {
			return j, true
		}
	}
	if st != nil {
		st.noCloseBacktickUntil = n
	}
	return -1, false
}

type cfScanFrameKind uint8

const (
	cfFrameInterp cfScanFrameKind = iota
	cfFrameSwiftExtended
	cfFrameCSharpRaw
	cfFrameCSharpVerbatim
	cfFrameCSharpInterp
	cfFrameTripleQuote
	cfFrameDoubleQuote
	cfFrameDart
	cfFrameScala
)

type cfScanFrame struct {
	kind           cfScanFrameKind
	openDelim      byte // cfFrameInterp
	closeDelim     byte // cfFrameInterp
	depth          int  // cfFrameInterp
	hashes         int  // cfFrameSwiftExtended
	qCount         int  // cfFrameCSharpRaw
	dollarCount    int  // cfFrameCSharpRaw
	quote          byte // cfFrameDart
	isTriple       bool // cfFrameSwiftExtended, cfFrameDart, cfFrameScala
	isRaw          bool // cfFrameTripleQuote, cfFrameScala
	isInterpolated bool // cfFrameCSharpVerbatim
	bodyStart      int
	hasPHPInterp   bool // cfFrameDoubleQuote
	isDynamic      bool // cfFrameDart, cfFrameScala
}

func cfMatchSwiftExtendedHeader(source string, start int, st *cfLexerState) (bodyStart, hashes int, isTriple, ok bool) {
	if st != nil && start >= st.failedSwiftHashStart && start < st.failedSwiftHashEnd {
		return 0, 0, false, false
	}
	n := len(source)
	p := start
	for p < n && source[p] == '#' {
		p++
	}
	hashes = p - start
	if hashes == 0 || p >= n || source[p] != '"' {
		if st != nil && p > start {
			st.failedSwiftHashStart = start
			st.failedSwiftHashEnd = p
		}
		return 0, 0, false, false
	}
	if p+2 < n && source[p+1] == '"' && source[p+2] == '"' {
		return p + 3, hashes, true, true
	}
	return p + 1, hashes, false, true
}

func cfMatchCSharpRawHeader(source string, start int, st *cfLexerState) (bodyStart, dollarCount, qCount int, ok bool) {
	n := len(source)
	if start >= n {
		return 0, 0, 0, false
	}
	if st != nil && source[start] == '$' && start >= st.failedCSharpDollarStart && start < st.failedCSharpDollarEnd {
		return 0, 0, 0, false
	}
	p := start
	for p < n && source[p] == '$' {
		p++
	}
	dollarEnd := p
	dollarCount = dollarEnd - start
	for p < n && source[p] == '"' {
		p++
	}
	qCount = p - dollarEnd
	if qCount < 3 {
		if st != nil && dollarEnd > start {
			st.failedCSharpDollarStart = start
			st.failedCSharpDollarEnd = dollarEnd
		}
		return 0, 0, 0, false
	}
	return p, dollarCount, qCount, true
}

func cfScanCSharpRawNonInterp(source string, bodyStart, qCount int) (int, string, int) {
	n := len(source)
	j := bodyStart
	for j < n {
		rel := strings.IndexByte(source[j:], '"')
		if rel == -1 {
			body := source[bodyStart:]
			return n, body, strings.Count(body, "\n")
		}
		qPos := j + rel
		runEnd := qPos
		for runEnd < n && source[runEnd] == '"' {
			runEnd++
		}
		if runEnd-qPos >= qCount {
			body := source[bodyStart:qPos]
			return qPos + qCount, body, strings.Count(body, "\n")
		}
		j = runEnd
	}
	body := source[bodyStart:]
	return n, body, strings.Count(body, "\n")
}

func cfMatchCSharpVerbatimHeader(source string, start int, cfg LexerConfig) (bodyStart int, isInterpolated, ok bool) {
	if strings.HasPrefix(source[start:], `@"`) {
		return start + 2, false, true
	}
	if strings.HasPrefix(source[start:], `$@"`) || strings.HasPrefix(source[start:], `@$"`) {
		return start + 3, cfg.CSharpInterpolatedStrings, true
	}
	return 0, false, false
}

func cfMatchCSharpInterpHeader(source string, start int) (int, bool) {
	if !strings.HasPrefix(source[start:], `$"`) || strings.HasPrefix(source[start:], `$"""`) {
		return 0, false
	}
	return start + 2, true
}

func tryCPPRawString(source string, start int) (int, string, int, bool) {
	n := len(source)
	quotePos := -1
	for _, prefix := range [...]string{`u8R"`, `uR"`, `UR"`, `LR"`, `R"`} {
		if strings.HasPrefix(source[start:], prefix) {
			quotePos = start + len(prefix) - 1
			break
		}
	}
	if quotePos == -1 {
		return 0, "", 0, false
	}

	p := quotePos + 1
	delimStart := p
	for p < n && source[p] != '(' {
		isSp, _ := runeAtSpace(source, p)
		if isSp || source[p] == ')' || source[p] == '\\' || (p-delimStart) > 16 {
			return 0, "", 0, false
		}
		p++
	}
	if p >= n || source[p] != '(' {
		return 0, "", 0, false
	}

	delim := source[delimStart:p]
	closing := ")" + delim + `"`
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

func cfScanDartRawString(source string, start int) (int, string, int, bool) {
	n := len(source)
	if start+1 >= n || source[start] != 'r' {
		return 0, "", 0, false
	}
	q := source[start+1]
	if q != '\'' && q != '"' {
		return 0, "", 0, false
	}
	triple := `'''`
	if q == '"' {
		triple = `"""`
	}
	if strings.HasPrefix(source[start+1:], triple) {
		bodyStart := start + 4
		rel := strings.Index(source[bodyStart:], triple)
		if rel == -1 {
			body := source[bodyStart:]
			return n, body, strings.Count(body, "\n"), true
		}
		runEnd := bodyStart + rel + 3
		for runEnd < n && source[runEnd] == q {
			runEnd++
		}
		body := source[bodyStart : runEnd-3]
		return runEnd, body, strings.Count(body, "\n"), true
	}
	bodyStart := start + 2
	j := bodyStart
	for j < n && source[j] != q && source[j] != '\n' {
		j++
	}
	if j < n && source[j] == q {
		return j + 1, source[bodyStart:j], 0, true
	}
	if j < n && source[j] == '\n' {
		return j + 1, source[bodyStart:j], 1, true
	}
	return n, source[bodyStart:n], 0, true
}

func cfMatchDartInterpHeader(source string, start int) (bodyStart int, quote byte, isTriple, ok bool) {
	n := len(source)
	if start >= n {
		return 0, 0, false, false
	}
	q := source[start]
	if q != '\'' && q != '"' {
		return 0, 0, false, false
	}
	if start+2 < n && source[start+1] == q && source[start+2] == q {
		return start + 3, q, true, true
	}
	return start + 1, q, false, true
}

func cfMatchScalaInterpHeader(source string, start int) (bodyStart int, isTriple, isRaw, ok bool) {
	n := len(source)
	if start >= n {
		return 0, false, false, false
	}
	alpha, sz := runeAtAlpha(source, start)
	if !alpha && source[start] != '_' {
		return 0, false, false, false
	}
	if prevIsIdentChar(source, start) {
		return 0, false, false, false
	}
	p := start + sz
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
	if p >= n || source[p] != '"' {
		return 0, false, false, false
	}
	ident := source[start:p]
	if scalaControlKeywords[ident] {
		return 0, false, false, false
	}
	isRaw = ident == "raw"
	if p+2 < n && source[p+1] == '"' && source[p+2] == '"' {
		return p + 3, true, isRaw, true
	}
	return p + 1, false, isRaw, true
}

func cfTryEnterNestedString(
	source string,
	start int,
	cfg LexerConfig,
	st *cfLexerState,
) (nextPos, addedNL int, frame cfScanFrame, push, handled bool) {
	n := len(source)
	ch := source[start]

	if cfg.DartStrings && (ch == 'r' || ch == '\'' || ch == '"') {
		if ch == 'r' {
			if endPos, _, nlCount, ok := cfScanDartRawString(source, start); ok {
				return endPos, nlCount, cfScanFrame{}, false, true
			}
		} else if bodyStart, q, isTriple, ok := cfMatchDartInterpHeader(source, start); ok {
			return bodyStart, 0, cfScanFrame{
				kind:      cfFrameDart,
				quote:     q,
				isTriple:  isTriple,
				bodyStart: bodyStart,
			}, true, true
		}
	}

	if cfg.ScalaStrings {
		alpha, _ := runeAtAlpha(source, start)
		if alpha || ch == '_' {
			if bodyStart, isTriple, isRaw, ok := cfMatchScalaInterpHeader(source, start); ok {
				return bodyStart, 0, cfScanFrame{
					kind:      cfFrameScala,
					isTriple:  isTriple,
					isRaw:     isRaw,
					bodyStart: bodyStart,
				}, true, true
			}
		}
	}

	if cfg.BacktickIdentifiers && ch == '`' {
		if closePos, ok := cfFindCloseBacktickOnLine(source, start, st); ok {
			return closePos + 1, 0, cfScanFrame{}, false, true
		}
	}

	if cfg.SwiftExtendedStrings && ch == '#' {
		if bodyStart, hashes, isTriple, ok := cfMatchSwiftExtendedHeader(source, start, st); ok {
			return bodyStart, 0, cfScanFrame{
				kind:      cfFrameSwiftExtended,
				hashes:    hashes,
				isTriple:  isTriple,
				bodyStart: bodyStart,
			}, true, true
		}
	}

	if cfg.CSharpRawStrings && (ch == '"' || ch == '$') {
		if bodyStart, dollarCount, qCount, ok := cfMatchCSharpRawHeader(source, start, st); ok {
			if dollarCount == 0 || !cfg.CSharpInterpolatedStrings {
				endPos, _, nlCount := cfScanCSharpRawNonInterp(source, bodyStart, qCount)
				return endPos, nlCount, cfScanFrame{}, false, true
			}
			return bodyStart, 0, cfScanFrame{
				kind:        cfFrameCSharpRaw,
				qCount:      qCount,
				dollarCount: dollarCount,
				bodyStart:   bodyStart,
			}, true, true
		}
	}

	if cfg.CSharpVerbatimStrings && (ch == '@' || ch == '$') {
		if bodyStart, isInterp, ok := cfMatchCSharpVerbatimHeader(source, start, cfg); ok {
			return bodyStart, 0, cfScanFrame{
				kind:           cfFrameCSharpVerbatim,
				isInterpolated: isInterp,
				bodyStart:      bodyStart,
			}, true, true
		}
	}

	if cfg.CSharpInterpolatedStrings && ch == '$' {
		if bodyStart, ok := cfMatchCSharpInterpHeader(source, start); ok {
			return bodyStart, 0, cfScanFrame{
				kind:      cfFrameCSharpInterp,
				bodyStart: bodyStart,
			}, true, true
		}
	}

	if cfg.TripleQuoteStrings && ch == '"' && start+2 < n && source[start+1] == '"' && source[start+2] == '"' {
		return start + 3, 0, cfScanFrame{
			kind:      cfFrameTripleQuote,
			isRaw:     cfg.TripleQuoteRaw,
			bodyStart: start + 3,
		}, true, true
	}

	if cfg.RustCharAndLifetimes && ch == '\'' {
		if charEnd, ok := MatchRustCharLiteral(source, start); ok {
			return charEnd, 0, cfScanFrame{}, false, true
		}
	}

	if ch == '"' {
		if !(cfg.KotlinInterpolatedStrings || cfg.SwiftInterpolatedStrings || cfg.PHPInterpolatedStrings) {
			endPos, _, nlCount := scanEscapedQuote(source, start, '"')
			return endPos, nlCount, cfScanFrame{}, false, true
		}
		return start + 1, 0, cfScanFrame{
			kind:      cfFrameDoubleQuote,
			bodyStart: start + 1,
		}, true, true
	}

	if cfg.SingleQuoteStrings && ch == '\'' {
		if cfg.PHPSingleQuoteEscapes {
			endPos, _, nlCount := scanPHPSingleQuote(source, start)
			return endPos, nlCount, cfScanFrame{}, false, true
		}
		endPos, _, nlCount := scanEscapedQuote(source, start, '\'')
		return endPos, nlCount, cfScanFrame{}, false, true
	}

	return 0, 0, cfScanFrame{}, false, false
}

// cfRunStringStack iteratively scans any C-family string literal and arbitrarily
// nested interpolation expressions using an explicit heap stack in strictly O(N)
// time and O(1) call-stack depth.
func cfRunStringStack(
	source string,
	startPos int,
	root cfScanFrame,
	cfg LexerConfig,
	st *cfLexerState,
) (endPos, bodyEnd, newlines int, outRoot cfScanFrame, verbatimVal string) {
	n := len(source)
	j := startPos
	stack := make([]cfScanFrame, 1, 8)
	stack[0] = root
	outerBodyEnd := n
	outerVerbatim := root.kind == cfFrameCSharpVerbatim
	outerVerbatimInterpStart := -1
	var verbatimOut strings.Builder

	pop := func(closedBodyEnd int) {
		if len(stack) == 1 {
			outerBodyEnd = closedBodyEnd
			outRoot = stack[0]
			stack = stack[:0]
			return
		}
		stack = stack[:len(stack)-1]
		if outerVerbatim && len(stack) == 1 && outerVerbatimInterpStart >= 0 {
			verbatimOut.WriteString(source[outerVerbatimInterpStart:j])
			outerVerbatimInterpStart = -1
		}
	}

	for j < n && len(stack) > 0 {
		top := len(stack) - 1
		f := &stack[top]

		switch f.kind {
		case cfFrameInterp:
			c := source[j]
			if c == '\n' {
				newlines++
				j++
				continue
			}

			// Line comment // ...
			if c == '/' && j+1 < n && source[j+1] == '/' {
				relNL := strings.IndexByte(source[j+2:], '\n')
				if relNL == -1 {
					j = n
					continue
				}
				newlines++
				j = j + 2 + relNL + 1
				continue
			}

			// Block comment /* ... */
			if cfg.BlockComments && c == '/' && j+1 < n && source[j+1] == '*' {
				if cfg.NestedBlockComments {
					cdepth := 1
					j += 2
					for j < n && cdepth > 0 {
						if source[j] == '/' && j+1 < n && source[j+1] == '*' {
							cdepth++
							j += 2
						} else if source[j] == '*' && j+1 < n && source[j+1] == '/' {
							cdepth--
							j += 2
						} else {
							if source[j] == '\n' {
								newlines++
							}
							j++
						}
					}
					continue
				}
				relEnd := strings.Index(source[j+2:], "*/")
				if relEnd == -1 {
					newlines += strings.Count(source[j:], "\n")
					j = n
					continue
				}
				end := j + 2 + relEnd
				newlines += strings.Count(source[j:end+2], "\n")
				j = end + 2
				continue
			}

			// PHP # line comment (preserving #[)
			if cfg.HashLineComments && c == '#' && !(j+1 < n && source[j+1] == '[') {
				relNL := strings.IndexByte(source[j+1:], '\n')
				if relNL == -1 {
					j = n
					continue
				}
				newlines++
				j = j + 1 + relNL + 1
				continue
			}

			if nextPos, addedNL, nextFrame, shouldPush, handled := cfTryEnterNestedString(source, j, cfg, st); handled {
				j = nextPos
				newlines += addedNL
				if shouldPush {
					stack = append(stack, nextFrame)
				}
				continue
			}

			if c == f.openDelim {
				f.depth++
				j++
				continue
			}
			if c == f.closeDelim {
				f.depth--
				j++
				if f.depth == 0 {
					pop(0)
				}
				continue
			}
			j++

		case cfFrameSwiftExtended:
			c := source[j]
			if c == '\\' {
				k := j + 1
				for k < n && source[k] == '#' {
					k++
				}
				runLen := k - (j + 1)
				if cfg.SwiftInterpolatedStrings && runLen == f.hashes && k < n && source[k] == '(' {
					j = k + 1
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '(',
						closeDelim: ')',
						depth:      1,
					})
					continue
				}
				if runLen >= f.hashes {
					escPos := j + 1 + f.hashes
					if escPos < n && source[escPos] == '\n' {
						newlines++
					}
					j = nextRuneEnd(source, escPos)
					continue
				}
				j = k
				continue
			}
			if c == '"' {
				if f.isTriple {
					qEnd := j
					for qEnd < n && source[qEnd] == '"' {
						qEnd++
					}
					if qEnd-j >= 3 {
						k := qEnd
						for k < n && source[k] == '#' {
							k++
						}
						if k-qEnd >= f.hashes {
							j = qEnd + f.hashes
							pop(qEnd - 3)
							continue
						}
						j = k
						continue
					}
					j = qEnd
					continue
				}
				k := j + 1
				for k < n && source[k] == '#' {
					k++
				}
				if k-(j+1) >= f.hashes {
					closeBodyEnd := j
					j = j + 1 + f.hashes
					pop(closeBodyEnd)
					continue
				}
				j = k
				continue
			}
			if c == '\n' {
				newlines++
				if !f.isTriple {
					closeBodyEnd := j
					j++
					pop(closeBodyEnd)
					continue
				}
			}
			j++

		case cfFrameCSharpRaw:
			c := source[j]
			if c == '"' {
				runEnd := j
				for runEnd < n && source[runEnd] == '"' {
					runEnd++
				}
				if runEnd-j >= f.qCount {
					closeBodyEnd := j
					j += f.qCount
					pop(closeBodyEnd)
					continue
				}
				j = runEnd
				continue
			}
			if c == '{' {
				braceEnd := j
				for braceEnd < n && source[braceEnd] == '{' {
					braceEnd++
				}
				if braceEnd-j >= f.dollarCount {
					dCount := f.dollarCount
					j = braceEnd
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      dCount,
					})
					continue
				}
				j = braceEnd
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++

		case cfFrameCSharpVerbatim:
			c := source[j]
			collect := outerVerbatim && top == 0
			if c == '"' {
				if j+1 < n && source[j+1] == '"' {
					if collect {
						verbatimOut.WriteByte('"')
					}
					j += 2
					continue
				}
				closeBodyEnd := j
				j++
				pop(closeBodyEnd)
				continue
			}
			if f.isInterpolated && c == '{' {
				if j+1 < n && source[j+1] == '{' {
					if collect {
						verbatimOut.WriteString("{{")
					}
					j += 2
					continue
				}
				if collect {
					outerVerbatimInterpStart = j
				}
				j++
				stack = append(stack, cfScanFrame{
					kind:       cfFrameInterp,
					openDelim:  '{',
					closeDelim: '}',
					depth:      1,
				})
				continue
			}
			if f.isInterpolated && c == '}' && j+1 < n && source[j+1] == '}' {
				if collect {
					verbatimOut.WriteString("}}")
				}
				j += 2
				continue
			}
			if c == '\n' {
				newlines++
			}
			if collect {
				verbatimOut.WriteByte(c)
			}
			j++

		case cfFrameCSharpInterp:
			c := source[j]
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' {
				closeBodyEnd := j
				j++
				pop(closeBodyEnd)
				continue
			}
			if c == '{' {
				if j+1 < n && source[j+1] == '{' {
					j += 2
					continue
				}
				j++
				stack = append(stack, cfScanFrame{
					kind:       cfFrameInterp,
					openDelim:  '{',
					closeDelim: '}',
					depth:      1,
				})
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

		case cfFrameTripleQuote:
			c := source[j]
			if f.isRaw {
				if cfg.KotlinInterpolatedStrings && c == '$' && j+1 < n && source[j+1] == '{' {
					j += 2
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      1,
					})
					continue
				}
				if c == '"' && j+2 < n && source[j+1] == '"' && source[j+2] == '"' {
					runEnd := j + 3
					for runEnd < n && source[runEnd] == '"' {
						runEnd++
					}
					j = runEnd
					pop(runEnd - 3)
					continue
				}
				if c == '\n' {
					newlines++
				}
				j++
				continue
			}
			if cfg.SwiftInterpolatedStrings && c == '\\' && j+1 < n && source[j+1] == '(' {
				j += 2
				stack = append(stack, cfScanFrame{
					kind:       cfFrameInterp,
					openDelim:  '(',
					closeDelim: ')',
					depth:      1,
				})
				continue
			}
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' && j+2 < n && source[j+1] == '"' && source[j+2] == '"' {
				closeBodyEnd := j
				j += 3
				pop(closeBodyEnd)
				continue
			}
			if c == '\n' {
				newlines++
			}
			j++

		case cfFrameDoubleQuote:
			c := source[j]
			if cfg.SwiftInterpolatedStrings && c == '\\' && j+1 < n && source[j+1] == '(' {
				j += 2
				stack = append(stack, cfScanFrame{
					kind:       cfFrameInterp,
					openDelim:  '(',
					closeDelim: ')',
					depth:      1,
				})
				continue
			}
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if c == '"' {
				closeBodyEnd := j
				j++
				pop(closeBodyEnd)
				continue
			}
			if cfg.KotlinInterpolatedStrings && c == '$' && j+1 < n && source[j+1] == '{' {
				j += 2
				stack = append(stack, cfScanFrame{
					kind:       cfFrameInterp,
					openDelim:  '{',
					closeDelim: '}',
					depth:      1,
				})
				continue
			}
			if cfg.PHPInterpolatedStrings {
				if c == '{' && j+1 < n && source[j+1] == '$' {
					f.hasPHPInterp = true
					j++
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      1,
					})
					continue
				}
				if c == '$' && j+1 < n && source[j+1] == '{' {
					f.hasPHPInterp = true
					j += 2
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      1,
					})
					continue
				}
				if c == '$' && j+1 < n {
					alpha, _ := runeAtAlpha(source, j+1)
					if alpha || source[j+1] == '_' {
						f.hasPHPInterp = true
						j++
						continue
					}
				}
			}
			if c == '\n' {
				newlines++
			}
			j++

		case cfFrameDart:
			c := source[j]
			if c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if f.isTriple && c == f.quote && j+2 < n && source[j+1] == f.quote && source[j+2] == f.quote {
				runEnd := j + 3
				for runEnd < n && source[runEnd] == f.quote {
					runEnd++
				}
				j = runEnd
				pop(runEnd - 3)
				continue
			}
			if !f.isTriple && c == f.quote {
				closeBodyEnd := j
				j++
				pop(closeBodyEnd)
				continue
			}
			if c == '$' && j+1 < n {
				nxt := source[j+1]
				if nxt == '{' {
					f.isDynamic = true
					j += 2
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      1,
					})
					continue
				}
				alpha, _ := runeAtAlpha(source, j+1)
				if alpha || nxt == '_' {
					f.isDynamic = true
					j++
					continue
				}
			}
			if c == '\n' {
				newlines++
			}
			j++

		case cfFrameScala:
			c := source[j]
			if !f.isTriple && c == '\\' {
				if j+1 < n && source[j+1] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+1)
				continue
			}
			if f.isTriple && c == '"' && j+2 < n && source[j+1] == '"' && source[j+2] == '"' {
				runEnd := j + 3
				for runEnd < n && source[runEnd] == '"' {
					runEnd++
				}
				j = runEnd
				pop(runEnd - 3)
				continue
			}
			if !f.isTriple && c == '"' {
				closeBodyEnd := j
				j++
				pop(closeBodyEnd)
				continue
			}
			if c == '$' && j+1 < n {
				nxt := source[j+1]
				if nxt == '$' {
					j += 2
					continue
				}
				if nxt == '{' {
					f.isDynamic = true
					j += 2
					stack = append(stack, cfScanFrame{
						kind:       cfFrameInterp,
						openDelim:  '{',
						closeDelim: '}',
						depth:      1,
					})
					continue
				}
				a, _ := runeAtAlpha(source, j+1)
				if a || nxt == '_' {
					f.isDynamic = true
					j++
					continue
				}
			}
			if c == '\n' {
				newlines++
			}
			j++
		}
	}

	if len(stack) > 0 {
		outRoot = stack[0]
		if outerVerbatim && outerVerbatimInterpStart >= 0 {
			verbatimOut.WriteString(source[outerVerbatimInterpStart:n])
		}
	}
	return j, outerBodyEnd, newlines, outRoot, verbatimOut.String()
}

func scanSwiftExtendedString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	bodyStart, hashes, isTriple, ok := cfMatchSwiftExtendedHeader(source, start, st)
	if !ok {
		return 0, "", 0, false
	}
	endPos, bodyEnd, newlines, _, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameSwiftExtended,
		hashes:    hashes,
		isTriple:  isTriple,
		bodyStart: bodyStart,
	}, cfg, st)
	return endPos, source[bodyStart:bodyEnd], newlines, true
}

func scanCSharpRawString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	bodyStart, dollarCount, qCount, ok := cfMatchCSharpRawHeader(source, start, st)
	if !ok {
		return 0, "", 0, false
	}
	if dollarCount == 0 || !cfg.CSharpInterpolatedStrings {
		endPos, body, newlines := cfScanCSharpRawNonInterp(source, bodyStart, qCount)
		return endPos, body, newlines, true
	}
	endPos, bodyEnd, newlines, _, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:        cfFrameCSharpRaw,
		qCount:      qCount,
		dollarCount: dollarCount,
		bodyStart:   bodyStart,
	}, cfg, st)
	return endPos, source[bodyStart:bodyEnd], newlines, true
}

func scanCSharpVerbatimString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	bodyStart, isInterp, ok := cfMatchCSharpVerbatimHeader(source, start, cfg)
	if !ok {
		return 0, "", 0, false
	}
	endPos, _, newlines, _, val := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:           cfFrameCSharpVerbatim,
		isInterpolated: isInterp,
		bodyStart:      bodyStart,
	}, cfg, st)
	return endPos, val, newlines, true
}

func scanCSharpInterpolatedString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	bodyStart, ok := cfMatchCSharpInterpHeader(source, start)
	if !ok {
		return 0, "", 0, false
	}
	endPos, bodyEnd, newlines, _, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameCSharpInterp,
		bodyStart: bodyStart,
	}, cfg, st)
	return endPos, source[bodyStart:bodyEnd], newlines, true
}

func scanTripleQuoteString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	if !strings.HasPrefix(source[start:], `"""`) {
		return 0, "", 0, false
	}
	bodyStart := start + 3
	endPos, bodyEnd, newlines, _, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameTripleQuote,
		isRaw:     cfg.TripleQuoteRaw,
		bodyStart: bodyStart,
	}, cfg, st)
	return endPos, source[bodyStart:bodyEnd], newlines, true
}

func scanDoubleQuotedString(source string, start int, cfg LexerConfig, st *cfLexerState) (int, string, int, bool) {
	if !(cfg.KotlinInterpolatedStrings || cfg.SwiftInterpolatedStrings || cfg.PHPInterpolatedStrings) {
		endPos, rawBody, nlCount := scanEscapedQuote(source, start, '"')
		isPHPDyn := cfg.PHPHeredoc && hasPHPInterpolation(rawBody)
		return endPos, rawBody, nlCount, isPHPDyn
	}
	bodyStart := start + 1
	endPos, bodyEnd, newlines, rootOut, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameDoubleQuote,
		bodyStart: bodyStart,
	}, cfg, st)
	return endPos, source[bodyStart:bodyEnd], newlines, rootOut.hasPHPInterp
}

func scanDartString(source string, start int, cfg LexerConfig, st *cfLexerState) (endPos int, tokKind, val string, newlines int, ok bool) {
	if end, body, nlCount, matched := cfScanDartRawString(source, start); matched {
		return end, TokRawString, body, nlCount, true
	}
	bodyStart, q, isTriple, matched := cfMatchDartInterpHeader(source, start)
	if !matched {
		return 0, "", "", 0, false
	}
	endPos, bodyEnd, newlines, rootOut, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameDart,
		quote:     q,
		isTriple:  isTriple,
		bodyStart: bodyStart,
	}, cfg, st)
	rawBody := source[bodyStart:bodyEnd]
	if rootOut.isDynamic {
		return endPos, TokTemplateDynamic, rawBody, newlines, true
	}
	return endPos, TokString, DecodeCString(rawBody), newlines, true
}

func scanScalaInterpolatedString(source string, start int, cfg LexerConfig, st *cfLexerState) (endPos int, tokKind, val string, newlines int, ok bool) {
	bodyStart, isTriple, isRaw, matched := cfMatchScalaInterpHeader(source, start)
	if !matched {
		return 0, "", "", 0, false
	}
	endPos, bodyEnd, newlines, rootOut, _ := cfRunStringStack(source, bodyStart, cfScanFrame{
		kind:      cfFrameScala,
		isTriple:  isTriple,
		isRaw:     isRaw,
		bodyStart: bodyStart,
	}, cfg, st)
	rawBody := source[bodyStart:bodyEnd]
	if rootOut.isDynamic {
		return endPos, TokTemplateDynamic, rawBody, newlines, true
	}
	if isTriple {
		return endPos, TokRawString, rawBody, newlines, true
	}
	if isRaw {
		return endPos, TokString, rawBody, newlines, true
	}
	return endPos, TokString, DecodeCString(rawBody), newlines, true
}

// TokenizeCFamily tokenizes C-family source code while stripping comments and
// preserving string, raw-string, char, interpolation, and identifier boundaries.
//
// If config is nil, DefaultLexerConfig() is used.
func TokenizeCFamily(source string, config *LexerConfig) []Token {
	cfg := DefaultLexerConfig()
	if config != nil {
		cfg = *config
	}
	tokens := make([]Token, 0, preSizeTokensCap(len(source)))
	i := 0
	n := len(source)
	line := 1
	onlyIndent := true
	prevWasToken := false
	st := &cfLexerState{}

	for i < n {
		if prevWasToken {
			if i > 0 && source[i-1] == '\n' {
				onlyIndent = true
			} else {
				onlyIndent = false
			}
			prevWasToken = false
		}

		ch := source[i]

		// Whitespace
		if sp, sz := runeAtSpace(source, i); sp {
			if ch == '\n' {
				line++
				onlyIndent = true
			} else if ch != ' ' && ch != '\t' {
				onlyIndent = false
			}
			i += sz
			continue
		}

		prevWasToken = true

		// Line comment // ...
		if ch == '/' && i+1 < n && source[i+1] == '/' {
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				break
			}
			line++
			i = i + 2 + relNL + 1
			continue
		}

		// Block comment /* ... */ (optionally nested or PHP /** ... */ docblock)
		if cfg.BlockComments && ch == '/' && i+1 < n && source[i+1] == '*' {
			startLine := line
			if cfg.NestedBlockComments {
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

			isDocblock := cfg.EmitDocblocks &&
				i+2 < n && source[i+2] == '*' &&
				!(i+3 < n && source[i+3] == '/')
			relEnd := strings.Index(source[i+2:], "*/")
			if relEnd == -1 {
				if isDocblock {
					tokens = append(tokens, Token{Kind: TokDocblock, Value: source[i+3:], Line: startLine})
				}
				line += strings.Count(source[i:], "\n")
				break
			}
			end := i + 2 + relEnd
			line += strings.Count(source[i:end+2], "\n")
			if isDocblock {
				tokens = append(tokens, Token{Kind: TokDocblock, Value: source[i+3 : end], Line: startLine})
			}
			i = end + 2
			continue
		}

		// C/C++ #error/#warning (with \ continuations) and C# line-leading #... preprocessor directives
		if cfg.CPreprocessorDiagnostics && ch == '#' {
			if onlyIndent {
				if !cfg.CPPRawStrings {
					relNL := strings.IndexByte(source[i+1:], '\n')
					if relNL == -1 {
						break
					}
					line++
					i = i + 1 + relNL + 1
					continue
				}
				p := i + 1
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
				word := source[wordStart:p]
				atBoundary := p == n
				if !atBoundary {
					sp, _ := runeAtSpace(source, p)
					atBoundary = sp
				}
				if (word == "error" || word == "warning") && atBoundary {
					cur := p
					for cur < n {
						relNL := strings.IndexByte(source[cur:], '\n')
						if relNL == -1 {
							cur = n
							break
						}
						nl := cur + relNL
						line++
						seg := strings.TrimRight(source[cur:nl], " \t\r")
						cur = nl + 1
						if !strings.HasSuffix(seg, `\`) {
							break
						}
					}
					i = cur
					continue
				}
			}
		}

		// PHP # line comment (preserving PHP 8 #[...] attributes)
		if cfg.HashLineComments && ch == '#' {
			if i+1 < n && source[i+1] == '[' {
				tokens = append(tokens, Token{Kind: TokPunct, Value: "#", Line: line})
				i++
				continue
			}
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			line++
			i = i + 1 + relNL + 1
			continue
		}

		// Swift extended string delimiters: #"..."#, #"""..."""#, ##"..."##
		if cfg.SwiftExtendedStrings && ch == '#' {
			if endPos, body, nlCount, ok := scanSwiftExtendedString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// PHP heredoc / nowdoc <<<EOF ... EOF
		if cfg.PHPHeredoc && ch == '<' && strings.HasPrefix(source[i:], "<<<") {
			if endPos, body, nlCount, isNowdoc, ok := tryPHPHeredoc(source, i); ok {
				kind := TokTemplateDynamic
				if isNowdoc || !hasPHPInterpolation(body) {
					kind = TokRawString
				}
				tokens = append(tokens, Token{Kind: kind, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// C# raw string literals: """...""", """"..."""", $"""...""", $$"""..."""
		if cfg.CSharpRawStrings && (ch == '"' || ch == '$') {
			if endPos, body, nlCount, ok := scanCSharpRawString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// C# verbatim strings: @"...", $@"...", @$"..." and verbatim identifiers @class, @event
		if cfg.CSharpVerbatimStrings && (ch == '@' || ch == '$') {
			if endPos, body, nlCount, ok := scanCSharpVerbatimString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
			if ch == '@' && i+1 < n {
				alpha, sz := runeAtAlpha(source, i+1)
				if alpha || source[i+1] == '_' {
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
					tokens = append(tokens, Token{Kind: TokIdent, Value: source[i+1 : j], Line: line})
					i = j
					continue
				}
			}
		}

		// C# interpolated string $"..."
		if cfg.CSharpInterpolatedStrings && ch == '$' {
			if endPos, body, nlCount, ok := scanCSharpInterpolatedString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: TokString, Value: DecodeCString(body), Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// Zig multiline string line \\... to end of line
		if cfg.ZigMultilineStrings && ch == '\\' && i+1 < n && source[i+1] == '\\' {
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				tokens = append(tokens, Token{Kind: TokRawString, Value: source[i+2:], Line: line})
				break
			}
			nl := i + 2 + relNL
			tokens = append(tokens, Token{Kind: TokRawString, Value: source[i+2 : nl], Line: line})
			line++
			i = nl + 1
			continue
		}

		// C++ raw strings R"delim(...)delim" and prefixed string literals (u8", u", U", L")
		if cfg.CPPRawStrings && (ch == 'R' || ch == 'u' || ch == 'U' || ch == 'L') {
			if endPos, body, nlCount, ok := tryCPPRawString(source, i); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
			matchedPrefix := false
			for _, strPrefix := range [...]string{`u8"`, `u"`, `U"`, `L"`} {
				if strings.HasPrefix(source[i:], strPrefix) {
					endPos, rawBody, nlCount := scanEscapedQuote(source, i+len(strPrefix)-1, '"')
					tokens = append(tokens, Token{Kind: TokString, Value: DecodeCString(rawBody), Line: line})
					line += nlCount
					i = endPos
					matchedPrefix = true
					break
				}
			}
			if matchedPrefix {
				continue
			}
		}

		// Dart raw/triple/single/double strings with ${...} / $ident interpolation
		if cfg.DartStrings && (ch == 'r' || ch == '\'' || ch == '"') {
			if endPos, tokKind, val, nlCount, ok := scanDartString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: tokKind, Value: val, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// Scala interpolated strings (s"...", f"...", raw"...", sql"...", and triple-quoted variants)
		if cfg.ScalaStrings {
			alpha, _ := runeAtAlpha(source, i)
			if alpha || ch == '_' {
				if endPos, tokKind, val, nlCount, ok := scanScalaInterpolatedString(source, i, cfg, st); ok {
					tokens = append(tokens, Token{Kind: tokKind, Value: val, Line: line})
					line += nlCount
					i = endPos
					continue
				}
			}
		}

		// Java / Kotlin / Swift / Scala """...""" multiline strings
		if cfg.TripleQuoteStrings && ch == '"' && strings.HasPrefix(source[i:], `"""`) {
			if endPos, body, nlCount, ok := scanTripleQuoteString(source, i, cfg, st); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// Rust raw strings (r"...", r#"..."#, br#"..."#, cr#"..."#) & byte/C strings (b"...", c"...", b'x') & r#ident
		if cfg.RustRawStrings && (ch == 'r' || ch == 'b' || ch == 'c') {
			if endPos, body, nlCount, ok := tryRustRawString(source, i); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
			if (ch == 'b' || ch == 'c') && i+1 < n && source[i+1] == '"' {
				endPos, rawBody, nlCount := scanEscapedQuote(source, i+1, '"')
				tokens = append(tokens, Token{Kind: TokString, Value: DecodeCString(rawBody), Line: line})
				line += nlCount
				i = endPos
				continue
			}
			if ch == 'b' && cfg.RustCharAndLifetimes && i+1 < n && source[i+1] == '\'' {
				if charEnd, ok := MatchRustCharLiteral(source, i+1); ok {
					tokens = append(tokens, Token{Kind: TokChar, Value: source[i:charEnd], Line: line})
					i = charEnd
					continue
				}
			}
			// Rust raw identifier r#ident
			if ch == 'r' && i+2 < n && source[i+1] == '#' {
				alpha, sz := runeAtAlpha(source, i+2)
				if alpha || source[i+2] == '_' {
					j := i + 2 + sz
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
			}
		}

		// Rust char literal vs lifetime 'a
		if cfg.RustCharAndLifetimes && ch == '\'' {
			if charEnd, ok := MatchRustCharLiteral(source, i); ok {
				tokens = append(tokens, Token{Kind: TokChar, Value: source[i:charEnd], Line: line})
				i = charEnd
			} else {
				tokens = append(tokens, Token{Kind: TokPunct, Value: "'", Line: line})
				i++
			}
			continue
		}

		// Standard double-quoted string "..." (with optional Kotlin/Swift/PHP interpolation)
		if ch == '"' {
			endPos, rawBody, nlCount, isPHPDyn := scanDoubleQuotedString(source, i, cfg, st)
			if isPHPDyn {
				tokens = append(tokens, Token{Kind: TokTemplateDynamic, Value: rawBody, Line: line})
			} else {
				tokens = append(tokens, Token{Kind: TokString, Value: DecodeCString(rawBody), Line: line})
			}
			line += nlCount
			i = endPos
			continue
		}

		// Standard single-quoted string/char '...'
		if cfg.SingleQuoteStrings && ch == '\'' {
			if cfg.PHPSingleQuoteEscapes {
				endPos, val, nlCount := scanPHPSingleQuote(source, i)
				tokens = append(tokens, Token{Kind: TokString, Value: val, Line: line})
				line += nlCount
				i = endPos
			} else {
				endPos, rawBody, nlCount := scanEscapedQuote(source, i, '\'')
				tokens = append(tokens, Token{Kind: TokString, Value: DecodeCString(rawBody), Line: line})
				line += nlCount
				i = endPos
			}
			continue
		}

		// Go backtick raw string `...`
		if cfg.BacktickRawStrings && ch == '`' {
			startLine := line
			relEnd := strings.IndexByte(source[i+1:], '`')
			if relEnd == -1 {
				body := source[i+1:]
				line += strings.Count(body, "\n")
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: startLine})
				i = n
			} else {
				end := i + 1 + relEnd
				body := source[i+1 : end]
				line += strings.Count(body, "\n")
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: startLine})
				i = end + 1
			}
			continue
		}

		// Kotlin / Scala backtick identifier `ident with spaces`
		if cfg.BacktickIdentifiers && ch == '`' {
			if closePos, ok := cfFindCloseBacktickOnLine(source, i, st); ok {
				tokens = append(tokens, Token{Kind: TokBacktickIdent, Value: source[i+1 : closePos], Line: line})
				i = closePos + 1
				continue
			}
			tokens = append(tokens, Token{Kind: TokPunct, Value: "`", Line: line})
			i++
			continue
		}

		// Identifier
		alpha, alphaSz := runeAtAlpha(source, i)
		if alpha || ch == '_' || (cfg.AllowDollarIdent && ch == '$') {
			j := i + alphaSz
			for j < n {
				if source[j] == '_' || (cfg.AllowDollarIdent && source[j] == '$') {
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

		// Number (including C++14 1'000 digit separators when CPPRawStrings is enabled)
		if isDigit, digitSz := runeAtDigit(source, i); isDigit {
			j := i + digitSz
			for j < n {
				if source[j] == '.' || source[j] == '_' {
					j++
					continue
				}
				if alnum, step := runeAtAlnum(source, j); alnum {
					j += step
					continue
				}
				if cfg.CPPRawStrings && source[j] == '\'' && j+1 < n {
					if alnum, step := runeAtAlnum(source, j+1); alnum {
						j += 1 + step
						continue
					}
				}
				break
			}
			tokens = append(tokens, Token{Kind: TokNumber, Value: source[i:j], Line: line})
			i = j
			continue
		}

		// Punctuation (preserve full UTF-8 rune if non-ASCII)
		nextI := nextRuneEnd(source, i)
		tokens = append(tokens, Token{Kind: TokPunct, Value: source[i:nextI], Line: line})
		i = nextI
	}

	return tokens
}

type angleDelimFrame struct {
	openIdx      int
	parenDepth   int
	bracketDepth int
}

// DelimTable stores O(1) precomputed matching delimiter positions for a token
// slice. Construct once via PrecomputeDelims in a single O(len(tokens)) pass.
type DelimTable struct {
	n             int
	match         []int // for '(', '[', '{': index of matching close token, or -1
	angleMatch    []int // lazily allocated for '<': index of matching '>' token, or -1
	lastOpenBrace int   // index of the last '{' token, or -1
}

// PrecomputeDelims computes matching closing-token indices for (), [], {}, and
// balanced <...> generics in a single O(len(tokens)) stack pass with flat slice
// storage (zero map overhead).
func PrecomputeDelims(tokens []Token) *DelimTable {
	n := len(tokens)
	dt := &DelimTable{
		n:             n,
		lastOpenBrace: -1,
	}
	if n == 0 {
		return dt
	}

	dt.match = make([]int, n)
	for k := range dt.match {
		dt.match[k] = -1
	}

	var parenStack []int
	var bracketStack []int
	var braceStack []int
	var angleStack []angleDelimFrame
	parenDepth := 0
	bracketDepth := 0

	for idx, tk := range tokens {
		if tk.Kind != TokPunct {
			continue
		}
		switch tk.Value {
		case "{":
			dt.lastOpenBrace = idx
			braceStack = append(braceStack, idx)
			angleStack = angleStack[:0]
		case "}":
			if len(braceStack) > 0 {
				top := braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
				dt.match[top] = idx
			}
			angleStack = angleStack[:0]
		case ";":
			angleStack = angleStack[:0]
		case "(":
			parenStack = append(parenStack, idx)
			parenDepth++
		case ")":
			if len(parenStack) > 0 {
				top := parenStack[len(parenStack)-1]
				parenStack = parenStack[:len(parenStack)-1]
				dt.match[top] = idx
			}
			for len(angleStack) > 0 && angleStack[len(angleStack)-1].parenDepth >= parenDepth {
				angleStack = angleStack[:len(angleStack)-1]
			}
			parenDepth--
		case "[":
			bracketStack = append(bracketStack, idx)
			bracketDepth++
		case "]":
			if len(bracketStack) > 0 {
				top := bracketStack[len(bracketStack)-1]
				bracketStack = bracketStack[:len(bracketStack)-1]
				dt.match[top] = idx
			}
			for len(angleStack) > 0 && angleStack[len(angleStack)-1].bracketDepth >= bracketDepth {
				angleStack = angleStack[:len(angleStack)-1]
			}
			bracketDepth--
		case "<":
			angleStack = append(angleStack, angleDelimFrame{
				openIdx:      idx,
				parenDepth:   parenDepth,
				bracketDepth: bracketDepth,
			})
		case ">":
			if idx > 0 && tokens[idx-1].Kind == TokPunct && (tokens[idx-1].Value == "=" || tokens[idx-1].Value == "-") {
				continue
			}
			if len(angleStack) > 0 {
				top := angleStack[len(angleStack)-1]
				angleStack = angleStack[:len(angleStack)-1]
				if parenDepth == top.parenDepth && bracketDepth == top.bracketDepth {
					if dt.angleMatch == nil {
						dt.angleMatch = make([]int, n)
						for k := range dt.angleMatch {
							dt.angleMatch[k] = -1
						}
					}
					dt.angleMatch[top.openIdx] = idx
				}
			}
		}
	}

	return dt
}

// Match returns the token index of the matching closing delimiter for the open
// delimiter ('(', '[', or '{') at openIdx, or -1 if unmatched or out of range.
func (dt *DelimTable) Match(openIdx int) int {
	if dt == nil || openIdx < 0 || openIdx >= len(dt.match) {
		return -1
	}
	return dt.match[openIdx]
}

// MatchAngle returns the token index of the matching '>' for '<' at openIdx
// (respecting nested parentheses/brackets and ignoring '=>' / '->'), or -1 if
// unmatched, interrupted by '{', '}', ';', or out of range.
func (dt *DelimTable) MatchAngle(openIdx int) int {
	if dt == nil || openIdx < 0 || openIdx >= len(dt.angleMatch) {
		return -1
	}
	return dt.angleMatch[openIdx]
}

// LastOpenBrace returns the token index of the last '{' in the token slice, or -1.
func (dt *DelimTable) LastOpenBrace() int {
	if dt == nil {
		return -1
	}
	return dt.lastOpenBrace
}

// SkipBalanced returns the token index immediately after the matching closing
// delimiter for openCh ('(', '[', or '{') at openIdx in O(1) time, or (0, false)
// if openIdx does not hold openCh or is unclosed.
func (dt *DelimTable) SkipBalanced(tokens []Token, openIdx int, openCh string) (int, bool) {
	if openIdx < 0 || openIdx >= len(tokens) || tokens[openIdx].Kind != TokPunct || tokens[openIdx].Value != openCh {
		return 0, false
	}
	if closeIdx := dt.Match(openIdx); closeIdx >= 0 {
		return closeIdx + 1, true
	}
	return 0, false
}

// SkipAngle returns the token index immediately after balanced <...> generics
// starting at openIdx in O(1) time, or (0, false) if unbalanced or interrupted.
func (dt *DelimTable) SkipAngle(tokens []Token, openIdx int) (int, bool) {
	if openIdx < 0 || openIdx >= len(tokens) || tokens[openIdx].Kind != TokPunct || tokens[openIdx].Value != "<" {
		return 0, false
	}
	if closeIdx := dt.MatchAngle(openIdx); closeIdx >= 0 {
		return closeIdx + 1, true
	}
	return 0, false
}

// SkipBalancedWithTable returns dt.Match(idx)+1 if idx is a matched open
// delimiter ('(', '[', or '{'), or len(tokens) if unmatched, in O(1) time.
// If dt is nil, it falls back to SkipBalanced.
func SkipBalancedWithTable(tokens []Token, idx int, dt *DelimTable) int {
	if dt != nil {
		if closeIdx := dt.Match(idx); closeIdx >= 0 {
			return closeIdx + 1
		}
		return len(tokens)
	}
	if idx < 0 || idx >= len(tokens) || tokens[idx].Kind != TokPunct {
		return len(tokens)
	}
	var closeCh string
	switch tokens[idx].Value {
	case "(":
		closeCh = ")"
	case "[":
		closeCh = "]"
	case "{":
		closeCh = "}"
	default:
		return len(tokens)
	}
	if after, ok := SkipBalanced(tokens, idx, tokens[idx].Value, closeCh); ok {
		return after
	}
	return len(tokens)
}

// SkipAngleWithTable returns the token index immediately after balanced <...>
// generics starting at idx in O(1) time when dt is non-nil, falling back to
// SkipAngleBrackets if dt is nil.
func SkipAngleWithTable(tokens []Token, idx int, dt *DelimTable) (int, bool) {
	if dt != nil {
		return dt.SkipAngle(tokens, idx)
	}
	return SkipAngleBrackets(tokens, idx)
}

// SkipBalanced returns the token index immediately after the matching closeCh
// starting from openIdx, or (0, false) if openIdx does not hold openCh or is unclosed.
func SkipBalanced(tokens []Token, openIdx int, openCh, closeCh string) (int, bool) {
	total := len(tokens)
	if openIdx < 0 || openIdx >= total || tokens[openIdx].Kind != TokPunct || tokens[openIdx].Value != openCh {
		return 0, false
	}
	depth := 0
	for pos := openIdx; pos < total; pos++ {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			if tk.Value == openCh {
				depth++
			} else if tk.Value == closeCh {
				depth--
				if depth == 0 {
					return pos + 1, true
				}
			}
		}
	}
	return 0, false
}

// SkipAngleBrackets returns the token index immediately after balanced <...>
// generics starting from openIdx, or (0, false) if unbalanced or interrupted by
// statement/block delimiters ({, }, ;) or unmatched parentheses/brackets.
func SkipAngleBrackets(tokens []Token, openIdx int) (int, bool) {
	total := len(tokens)
	if openIdx < 0 || openIdx >= total || tokens[openIdx].Kind != TokPunct || tokens[openIdx].Value != "<" {
		return 0, false
	}
	angleDepth := 0
	parenDepth := 0
	bracketDepth := 0
	for pos := openIdx; pos < total; pos++ {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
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
			case "{", "}", ";":
				return 0, false
			case "<":
				angleDepth++
			case ">":
				if pos > openIdx && tokens[pos-1].Kind == TokPunct && (tokens[pos-1].Value == "=" || tokens[pos-1].Value == "-") {
					continue
				}
				angleDepth--
				if angleDepth == 0 {
					if parenDepth == 0 && bracketDepth == 0 {
						return pos + 1, true
					}
					return 0, false
				}
			}
		}
	}
	return 0, false
}
