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
	closing := `"` + strings.Repeat("#", hashes)
	bodyStart := p + 1
	rel := strings.Index(source[bodyStart:], closing)
	if rel == -1 {
		body = source[bodyStart:]
		return n, body, strings.Count(body, "\n"), true
	}
	end := bodyStart + rel
	body = source[bodyStart:end]
	return end + len(closing), body, strings.Count(body, "\n"), true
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

func scanSwiftExtendedString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	n := len(source)
	p := start
	for p < n && source[p] == '#' {
		p++
	}
	hashes := p - start
	if hashes == 0 || p >= n || source[p] != '"' {
		return 0, "", 0, false
	}

	escPrefix := `\` + strings.Repeat("#", hashes)
	interpPrefix := escPrefix + "("
	if strings.HasPrefix(source[p:], `"""`) {
		closing := `"""` + strings.Repeat("#", hashes)
		j := p + 3
		newlines := 0
		for j < n {
			if cfg.SwiftInterpolatedStrings && strings.HasPrefix(source[j:], interpPrefix) {
				var added int
				j, added = scanInterpolationExpr(source, j+len(interpPrefix), '(', ')', cfg, 1)
				newlines += added
				continue
			}
			if strings.HasPrefix(source[j:], escPrefix) {
				if j+len(escPrefix) < n && source[j+len(escPrefix)] == '\n' {
					newlines++
				}
				j = nextRuneEnd(source, j+len(escPrefix))
				continue
			}
			if strings.HasPrefix(source[j:], closing) {
				return j + len(closing), source[p+3 : j], newlines, true
			}
			if source[j] == '\n' {
				newlines++
			}
			j++
		}
		return n, source[p+3:], newlines, true
	}

	closing := `"` + strings.Repeat("#", hashes)
	j := p + 1
	newlines := 0
	for j < n {
		if cfg.SwiftInterpolatedStrings && strings.HasPrefix(source[j:], interpPrefix) {
			var added int
			j, added = scanInterpolationExpr(source, j+len(interpPrefix), '(', ')', cfg, 1)
			newlines += added
			continue
		}
		if strings.HasPrefix(source[j:], escPrefix) {
			if j+len(escPrefix) < n && source[j+len(escPrefix)] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+len(escPrefix))
			continue
		}
		if strings.HasPrefix(source[j:], closing) {
			return j + len(closing), source[p+1 : j], newlines, true
		}
		if source[j] == '\n' {
			return j + 1, source[p+1 : j], newlines + 1, true
		}
		j++
	}
	return n, source[p+1:], newlines, true
}

func scanCSharpRawString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	n := len(source)
	p := start
	for p < n && source[p] == '$' {
		p++
	}
	dollarCount := p - start
	qStart := p
	for p < n && source[p] == '"' {
		p++
	}
	qCount := p - qStart
	if qCount < 3 {
		return 0, "", 0, false
	}

	closing := strings.Repeat(`"`, qCount)
	if dollarCount == 0 || !cfg.CSharpInterpolatedStrings {
		rel := strings.Index(source[p:], closing)
		if rel == -1 {
			body := source[p:]
			return n, body, strings.Count(body, "\n"), true
		}
		end := p + rel
		body := source[p:end]
		return end + qCount, body, strings.Count(body, "\n"), true
	}

	j := p
	newlines := 0
	for j < n {
		if strings.HasPrefix(source[j:], closing) {
			return j + qCount, source[p:j], newlines, true
		}
		if source[j] == '{' {
			braceEnd := j
			for braceEnd < n && source[braceEnd] == '{' {
				braceEnd++
			}
			runLen := braceEnd - j
			if runLen >= dollarCount {
				var added int
				j, added = scanInterpolationExpr(source, braceEnd, '{', '}', cfg, dollarCount)
				newlines += added
				continue
			}
			j = braceEnd
			continue
		}
		if source[j] == '\n' {
			newlines++
		}
		j++
	}
	return n, source[p:], newlines, true
}

func scanCSharpVerbatimString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	var quotePos int
	isInterpolated := false
	if strings.HasPrefix(source[start:], `@"`) {
		quotePos = start + 1
	} else if strings.HasPrefix(source[start:], `$@"`) || strings.HasPrefix(source[start:], `@$"`) {
		quotePos = start + 2
		isInterpolated = cfg.CSharpInterpolatedStrings
	} else {
		return 0, "", 0, false
	}

	n := len(source)
	j := quotePos + 1
	newlines := 0
	var out strings.Builder
	for j < n {
		c := source[j]
		if c == '"' {
			if j+1 < n && source[j+1] == '"' {
				out.WriteByte('"')
				j += 2
				continue
			}
			return j + 1, out.String(), newlines, true
		}
		if isInterpolated && c == '{' {
			if j+1 < n && source[j+1] == '{' {
				out.WriteString("{{")
				j += 2
				continue
			}
			exprEnd, added := scanInterpolationExpr(source, j+1, '{', '}', cfg, 1)
			out.WriteString(source[j:exprEnd])
			newlines += added
			j = exprEnd
			continue
		}
		if isInterpolated && c == '}' && j+1 < n && source[j+1] == '}' {
			out.WriteString("}}")
			j += 2
			continue
		}
		if c == '\n' {
			newlines++
		}
		out.WriteByte(c)
		j++
	}
	return n, out.String(), newlines, true
}

func scanCSharpInterpolatedString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	if !strings.HasPrefix(source[start:], `$"`) || strings.HasPrefix(source[start:], `$"""`) {
		return 0, "", 0, false
	}
	n := len(source)
	j := start + 2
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
			return j + 1, source[start+2 : j], newlines, true
		}
		if c == '{' {
			if j+1 < n && source[j+1] == '{' {
				j += 2
				continue
			}
			var added int
			j, added = scanInterpolationExpr(source, j+1, '{', '}', cfg, 1)
			newlines += added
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
	}
	return n, source[start+2:], newlines, true
}

func scanTripleQuoteString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	if !strings.HasPrefix(source[start:], `"""`) {
		return 0, "", 0, false
	}
	n := len(source)
	j := start + 3
	newlines := 0

	if cfg.TripleQuoteRaw {
		for j < n {
			if cfg.KotlinInterpolatedStrings && strings.HasPrefix(source[j:], "${") {
				var added int
				j, added = scanInterpolationExpr(source, j+2, '{', '}', cfg, 1)
				newlines += added
				continue
			}
			if strings.HasPrefix(source[j:], `"""`) {
				runEnd := j + 3
				for runEnd < n && source[runEnd] == '"' {
					runEnd++
				}
				return runEnd, source[start+3 : runEnd-3], newlines, true
			}
			if source[j] == '\n' {
				newlines++
			}
			j++
		}
		return n, source[start+3:], newlines, true
	}

	for j < n {
		c := source[j]
		if cfg.SwiftInterpolatedStrings && c == '\\' && j+1 < n && source[j+1] == '(' {
			var added int
			j, added = scanInterpolationExpr(source, j+2, '(', ')', cfg, 1)
			newlines += added
			continue
		}
		if c == '\\' {
			if j+1 < n && source[j+1] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+1)
			continue
		}
		if strings.HasPrefix(source[j:], `"""`) {
			return j + 3, source[start+3 : j], newlines, true
		}
		if c == '\n' {
			newlines++
		}
		j++
	}
	return n, source[start+3:], newlines, true
}

func scanDoubleQuotedString(source string, start int, cfg LexerConfig) (int, string, int, bool) {
	if !(cfg.KotlinInterpolatedStrings || cfg.SwiftInterpolatedStrings || cfg.PHPInterpolatedStrings) {
		endPos, rawBody, nlCount := scanEscapedQuote(source, start, '"')
		isPHPDyn := cfg.PHPHeredoc && hasPHPInterpolation(rawBody)
		return endPos, rawBody, nlCount, isPHPDyn
	}

	n := len(source)
	j := start + 1
	newlines := 0
	hasPHPInterp := false

	for j < n {
		c := source[j]
		if cfg.SwiftInterpolatedStrings && c == '\\' && j+1 < n && source[j+1] == '(' {
			var added int
			j, added = scanInterpolationExpr(source, j+2, '(', ')', cfg, 1)
			newlines += added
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
			return j + 1, source[start+1 : j], newlines, hasPHPInterp
		}
		if cfg.KotlinInterpolatedStrings && c == '$' && j+1 < n && source[j+1] == '{' {
			var added int
			j, added = scanInterpolationExpr(source, j+2, '{', '}', cfg, 1)
			newlines += added
			continue
		}
		if cfg.PHPInterpolatedStrings {
			if c == '{' && j+1 < n && source[j+1] == '$' {
				hasPHPInterp = true
				var added int
				j, added = scanInterpolationExpr(source, j+1, '{', '}', cfg, 1)
				newlines += added
				continue
			}
			if c == '$' && j+1 < n && source[j+1] == '{' {
				hasPHPInterp = true
				var added int
				j, added = scanInterpolationExpr(source, j+2, '{', '}', cfg, 1)
				newlines += added
				continue
			}
			if c == '$' && j+1 < n {
				alpha, _ := runeAtAlpha(source, j+1)
				if alpha || source[j+1] == '_' {
					hasPHPInterp = true
					j++
					continue
				}
			}
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	return n, source[start+1 : n], newlines, hasPHPInterp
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

func scanDartString(source string, start int, cfg LexerConfig) (endPos int, tokKind, val string, newlines int, ok bool) {
	n := len(source)
	ch := source[start]

	// Raw strings: r'''...''', r"""...""", r'...', r"..."
	if ch == 'r' && start+1 < n && (source[start+1] == '\'' || source[start+1] == '"') {
		q := source[start+1]
		triple := strings.Repeat(string(q), 3)
		if strings.HasPrefix(source[start+1:], triple) {
			bodyStart := start + 4
			rel := strings.Index(source[bodyStart:], triple)
			if rel == -1 {
				body := source[bodyStart:]
				return n, TokRawString, body, strings.Count(body, "\n"), true
			}
			runEnd := bodyStart + rel + 3
			for runEnd < n && source[runEnd] == q {
				runEnd++
			}
			body := source[bodyStart : runEnd-3]
			return runEnd, TokRawString, body, strings.Count(body, "\n"), true
		}
		bodyStart := start + 2
		j := bodyStart
		for j < n && source[j] != q && source[j] != '\n' {
			j++
		}
		if j < n && source[j] == q {
			return j + 1, TokRawString, source[bodyStart:j], 0, true
		}
		if j < n && source[j] == '\n' {
			return j + 1, TokRawString, source[bodyStart:j], 1, true
		}
		return n, TokRawString, source[bodyStart:n], 0, true
	}

	if ch != '\'' && ch != '"' {
		return 0, "", "", 0, false
	}

	q := ch
	triple := strings.Repeat(string(q), 3)
	isTriple := strings.HasPrefix(source[start:], triple)
	bodyStart := start + 1
	if isTriple {
		bodyStart = start + 3
	}
	j := bodyStart
	newlines = 0
	isDynamic := false

	for j < n {
		c := source[j]
		if c == '\\' {
			if j+1 < n && source[j+1] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+1)
			continue
		}
		if isTriple && strings.HasPrefix(source[j:], triple) {
			runEnd := j + 3
			for runEnd < n && source[runEnd] == q {
				runEnd++
			}
			rawBody := source[bodyStart : runEnd-3]
			if isDynamic {
				return runEnd, TokTemplateDynamic, rawBody, newlines, true
			}
			return runEnd, TokString, DecodeCString(rawBody), newlines, true
		}
		if !isTriple && c == q {
			rawBody := source[bodyStart:j]
			if isDynamic {
				return j + 1, TokTemplateDynamic, rawBody, newlines, true
			}
			return j + 1, TokString, DecodeCString(rawBody), newlines, true
		}
		if c == '$' && j+1 < n {
			nxt := source[j+1]
			if nxt == '{' {
				isDynamic = true
				var added int
				j, added = scanInterpolationExpr(source, j+2, '{', '}', cfg, 1)
				newlines += added
				continue
			}
			alpha, _ := runeAtAlpha(source, j+1)
			if alpha || nxt == '_' {
				isDynamic = true
				j++
				continue
			}
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	rawBody := source[bodyStart:n]
	if isDynamic {
		return n, TokTemplateDynamic, rawBody, newlines, true
	}
	return n, TokString, DecodeCString(rawBody), newlines, true
}

func scanScalaInterpolatedString(source string, start int, cfg LexerConfig) (endPos int, tokKind, val string, newlines int, ok bool) {
	n := len(source)
	if start >= n {
		return 0, "", "", 0, false
	}
	alpha, sz := runeAtAlpha(source, start)
	if !alpha && source[start] != '_' {
		return 0, "", "", 0, false
	}
	if prevIsIdentChar(source, start) {
		return 0, "", "", 0, false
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
		return 0, "", "", 0, false
	}
	ident := source[start:p]
	if scalaControlKeywords[ident] {
		return 0, "", "", 0, false
	}

	isRaw := ident == "raw"
	quotePos := p
	isTriple := strings.HasPrefix(source[quotePos:], `"""`)
	bodyStart := quotePos + 1
	if isTriple {
		bodyStart = quotePos + 3
	}
	j := bodyStart
	newlines = 0
	isDynamic := false

	for j < n {
		c := source[j]
		if !isTriple && c == '\\' {
			if j+1 < n && source[j+1] == '\n' {
				newlines++
			}
			j = nextRuneEnd(source, j+1)
			continue
		}
		if isTriple && strings.HasPrefix(source[j:], `"""`) {
			runEnd := j + 3
			for runEnd < n && source[runEnd] == '"' {
				runEnd++
			}
			rawBody := source[bodyStart : runEnd-3]
			if isDynamic {
				return runEnd, TokTemplateDynamic, rawBody, newlines, true
			}
			return runEnd, TokRawString, rawBody, newlines, true
		}
		if !isTriple && c == '"' {
			rawBody := source[bodyStart:j]
			if isDynamic {
				return j + 1, TokTemplateDynamic, rawBody, newlines, true
			}
			if isRaw {
				return j + 1, TokString, rawBody, newlines, true
			}
			return j + 1, TokString, DecodeCString(rawBody), newlines, true
		}
		if c == '$' && j+1 < n {
			nxt := source[j+1]
			if nxt == '$' {
				j += 2
				continue
			}
			if nxt == '{' {
				isDynamic = true
				var added int
				j, added = scanInterpolationExpr(source, j+2, '{', '}', cfg, 1)
				newlines += added
				continue
			}
			a, _ := runeAtAlpha(source, j+1)
			if a || nxt == '_' {
				isDynamic = true
				j++
				continue
			}
		}
		if c == '\n' {
			newlines++
		}
		j++
	}

	rawBody := source[bodyStart:n]
	if isDynamic {
		return n, TokTemplateDynamic, rawBody, newlines, true
	}
	if isTriple {
		return n, TokRawString, rawBody, newlines, true
	}
	if isRaw {
		return n, TokString, rawBody, newlines, true
	}
	return n, TokString, DecodeCString(rawBody), newlines, true
}

func tryScanNestedString(source string, start int, cfg LexerConfig) (int, int, bool) {
	ch := source[start]

	if cfg.DartStrings && (ch == 'r' || ch == '\'' || ch == '"') {
		if endPos, _, _, nlCount, ok := scanDartString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.ScalaStrings {
		alpha, _ := runeAtAlpha(source, start)
		if alpha || ch == '_' {
			if endPos, _, _, nlCount, ok := scanScalaInterpolatedString(source, start, cfg); ok {
				return endPos, nlCount, true
			}
		}
	}

	if cfg.BacktickIdentifiers && ch == '`' {
		relEnd := strings.IndexByte(source[start+1:], '`')
		relNL := strings.IndexByte(source[start+1:], '\n')
		if relEnd != -1 && (relNL == -1 || relEnd < relNL) {
			return start + 1 + relEnd + 1, 0, true
		}
	}

	if cfg.SwiftExtendedStrings && ch == '#' {
		if endPos, _, nlCount, ok := scanSwiftExtendedString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.CSharpRawStrings && (ch == '"' || ch == '$') {
		if endPos, _, nlCount, ok := scanCSharpRawString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.CSharpVerbatimStrings && (ch == '@' || ch == '$') {
		if endPos, _, nlCount, ok := scanCSharpVerbatimString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.CSharpInterpolatedStrings && ch == '$' {
		if endPos, _, nlCount, ok := scanCSharpInterpolatedString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.TripleQuoteStrings && ch == '"' && strings.HasPrefix(source[start:], `"""`) {
		if endPos, _, nlCount, ok := scanTripleQuoteString(source, start, cfg); ok {
			return endPos, nlCount, true
		}
	}

	if cfg.RustCharAndLifetimes && ch == '\'' {
		if charEnd, ok := MatchRustCharLiteral(source, start); ok {
			return charEnd, 0, true
		}
	}

	if ch == '"' {
		endPos, _, nlCount, _ := scanDoubleQuotedString(source, start, cfg)
		return endPos, nlCount, true
	}

	if cfg.SingleQuoteStrings && ch == '\'' {
		if cfg.PHPSingleQuoteEscapes {
			endPos, _, nlCount := scanPHPSingleQuote(source, start)
			return endPos, nlCount, true
		}
		endPos, _, nlCount := scanEscapedQuote(source, start, '\'')
		return endPos, nlCount, true
	}

	return 0, 0, false
}

func scanInterpolationExpr(source string, start int, openDelim, closeDelim byte, cfg LexerConfig, initialDepth int) (int, int) {
	n := len(source)
	j := start
	depth := initialDepth
	newlines := 0

	for j < n && depth > 0 {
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
				return n, newlines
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
				return n, newlines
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
				return n, newlines
			}
			newlines++
			j = j + 1 + relNL + 1
			continue
		}

		if nextPos, addedNL, ok := tryScanNestedString(source, j, cfg); ok {
			j = nextPos
			newlines += addedNL
			continue
		}

		if c == openDelim {
			depth++
			j++
			continue
		}
		if c == closeDelim {
			depth--
			j++
			continue
		}

		j++
	}

	return j, newlines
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
	var tokens []Token
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		// Whitespace
		if sp, sz := runeAtSpace(source, i); sp {
			if ch == '\n' {
				line++
			}
			i += sz
			continue
		}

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
			lineStart := strings.LastIndexByte(source[:i], '\n') + 1
			onlyIndent := true
			for k := lineStart; k < i; k++ {
				if source[k] != ' ' && source[k] != '\t' {
					onlyIndent = false
					break
				}
			}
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
			if endPos, body, nlCount, ok := scanSwiftExtendedString(source, i, cfg); ok {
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
			if endPos, body, nlCount, ok := scanCSharpRawString(source, i, cfg); ok {
				tokens = append(tokens, Token{Kind: TokRawString, Value: body, Line: line})
				line += nlCount
				i = endPos
				continue
			}
		}

		// C# verbatim strings: @"...", $@"...", @$"..." and verbatim identifiers @class, @event
		if cfg.CSharpVerbatimStrings && (ch == '@' || ch == '$') {
			if endPos, body, nlCount, ok := scanCSharpVerbatimString(source, i, cfg); ok {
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
			if endPos, body, nlCount, ok := scanCSharpInterpolatedString(source, i, cfg); ok {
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
			if endPos, tokKind, val, nlCount, ok := scanDartString(source, i, cfg); ok {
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
				if endPos, tokKind, val, nlCount, ok := scanScalaInterpolatedString(source, i, cfg); ok {
					tokens = append(tokens, Token{Kind: tokKind, Value: val, Line: line})
					line += nlCount
					i = endPos
					continue
				}
			}
		}

		// Java / Kotlin / Swift / Scala """...""" multiline strings
		if cfg.TripleQuoteStrings && ch == '"' && strings.HasPrefix(source[i:], `"""`) {
			if endPos, body, nlCount, ok := scanTripleQuoteString(source, i, cfg); ok {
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
			endPos, rawBody, nlCount, isPHPDyn := scanDoubleQuotedString(source, i, cfg)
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
			relEnd := strings.IndexByte(source[i+1:], '`')
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relEnd != -1 && (relNL == -1 || relEnd < relNL) {
				end := i + 1 + relEnd
				tokens = append(tokens, Token{Kind: TokBacktickIdent, Value: source[i+1 : end], Line: line})
				i = end + 1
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
