package simplify

import (
	"path"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type langFamily uint8

const (
	familyOther langFamily = iota
	familyBrace
	familyIndent
	familyKeyword
)

type langID uint8

const (
	langOther langID = iota
	langGo
	langPython
	langGDScript
	langJSTS
	langRust
	langJava
	langCSharp
	langKotlin
	langSwift
	langPHP
	langZig
	langCCpp
	langDart
	langScala
	langGleam
	langRuby
	langElixir
	langLua
	langPerl
	langShell
	langPowerShell
	langR
	langVBNet
	langCOBOL
	langSQL
	langHCL
	langRego
	langHelm
	langShader
	langQML
)

type lexStyle uint32

const (
	lexSlashLine      lexStyle = 1 << iota // // ...
	lexSlashBlock                          // /* ... */
	lexHashLine                            // # ...
	lexDashLine                            // -- ...
	lexLuaBlock                            // Lua --[=*[ ... ]=*] long-bracket comments (strictly O(N))
	lexPSBlock                             // PowerShell <# ... #> block comments
	lexApostropheLine                      // VB.NET ' ... line comments
	lexCOBOL                               // COBOL *> free-format & fixed-format col-7 */ comments
	lexHTMLBlock                           // <!-- ... --> block comments
	lexDoubleQuote                         // "..."
	lexSingleQuote                         // '...'
	lexRustChar                            // Rust 'c' char literal without eating 'lifetime
	lexBacktickRaw                         // `...` without backslash escapes (Go/Rego)
	lexBacktickEsc                         // `...` with backslash escapes and ${...} interpolation (JS/TS)
	lexTripleQuote                         // """...""" and '''...'''
	lexRDotIdent                           // R identifiers allowing leading/embedded '.' (e.g., ._helper)
	lexFoldCase                            // case-insensitive keywords/symbols (VB.NET, PowerShell)
)

type langSpec struct {
	id     langID
	family langFamily
	style  lexStyle
}

// simplifyExtSpecs is populated in registry.go init() directly from
// SimplifyLanguageRegistry (27) and SimplifyCompanionRegistry (9) so there is
// zero unlinked ad-hoc extension map drift.
var simplifyExtSpecs map[string]langSpec

var builtInSkipDirs = map[string]bool{
	".git":          true,
	"vendor":        true,
	"node_modules":  true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".terraform":    true,
	".next":         true,
	".nuxt":         true,
	".dart_tool":    true,
	".gradle":       true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	"coverage":      true,
}

var builtInGeneratedSuffixes = []string{
	".min.js",
	".min.css",
	".pb.go",
	"_pb2.py",
	"_pb2_grpc.py",
	".g.dart",
	".freezed.dart",
	".d.ts",
}

var builtInLockFiles = map[string]bool{
	"go.sum":            true,
	"package-lock.json": true,
	"yarn.lock":         true,
	"pnpm-lock.yaml":    true,
	"cargo.lock":        true,
	"poetry.lock":       true,
	"uv.lock":           true,
	"gemfile.lock":      true,
	"composer.lock":     true,
	"pubspec.lock":      true,
	"mix.lock":          true,
	"flake.lock":        true,
}

func normalizeRelPathForOS(relPath string) string {
	if runtime.GOOS == "windows" {
		return strings.ReplaceAll(relPath, `\`, "/")
	}
	return relPath
}

func isBuiltInSkippedPath(relPath string) bool {
	if relPath == "" {
		return true
	}
	norm := normalizeRelPathForOS(relPath)
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if builtInSkipDirs[strings.ToLower(seg)] {
			return true
		}
	}
	baseLower := strings.ToLower(path.Base(norm))
	if builtInLockFiles[baseLower] {
		return true
	}
	for _, sfx := range builtInGeneratedSuffixes {
		if strings.HasSuffix(baseLower, sfx) {
			return true
		}
	}
	return strings.Contains(baseLower, ".generated.") || strings.Contains(baseLower, "_generated.")
}

// langSpecForPath returns the language specification for relPath if it is an
// eligible source file (not vendored, generated, lockfile, or unknown binary/text).
func langSpecForPath(relPath string) (langSpec, bool) {
	if isBuiltInSkippedPath(relPath) {
		return langSpec{}, false
	}
	norm := normalizeRelPathForOS(relPath)
	ext := strings.ToLower(path.Ext(path.Base(norm)))
	if spec, ok := simplifyExtSpecs[ext]; ok {
		return spec, true
	}
	if prescreens.IsDedupSourceFile(norm) {
		return langSpec{
			id:     langOther,
			family: familyOther,
			style:  lexSlashLine | lexSlashBlock | lexHashLine | lexDoubleQuote | lexSingleQuote,
		}, true
	}
	return langSpec{}, false
}

type tokKind uint8

const (
	tokIdent tokKind = iota
	tokString
	tokNumber
	tokPunct
)

// token is a compact lexical token whose text slices directly into source (zero allocations).
type token struct {
	kind tokKind
	text string
	line int32
}

func isIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_' || b == '$'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func isASCIIIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isASCIIIdentPart(b byte) bool {
	return isASCIIIdentStart(b) || (b >= '0' && b <= '9')
}

// asciiLowerInto writes ASCII-lowercased s into buf and returns len(s), or -1 if len(s) > len(buf).
func asciiLowerInto(s string, buf []byte) int {
	if len(s) > len(buf) {
		return -1
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		buf[i] = b
	}
	return len(s)
}

// equalFoldASCII reports whether s equals lowerTarget (lowercase ASCII) ignoring ASCII case, with zero allocations.
func equalFoldASCII(s, lowerTarget string) bool {
	if len(s) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerTarget[i] {
			return false
		}
	}
	return true
}

// equalFoldASCIIAny reports whether s matches any lowercase ASCII target, with zero allocations.
func equalFoldASCIIAny(s string, lowerTargets ...string) bool {
	for _, t := range lowerTargets {
		if equalFoldASCII(s, t) {
			return true
		}
	}
	return false
}

// mapHasLowerASCII looks up ASCII-lowercased s in m using a fixed 32-byte stack buffer
// with zero heap allocations. Strictly for static ASCII keyword maps where every key has
// len(key) <= 32; any input with len(s) > 32 immediately returns false.
func mapHasLowerASCII(m map[string]bool, s string) bool {
	var buf [32]byte
	n := asciiLowerInto(s, buf[:])
	if n < 0 {
		return false
	}
	return m[string(buf[:n])]
}

// lookupLowerASCII looks up ASCII-lowercased s in m using a fixed 32-byte stack buffer
// with zero heap allocations. Strictly for static ASCII keyword maps where every key has
// len(key) <= 32; any input with len(s) > 32 immediately returns (zero, false).
func lookupLowerASCII[V any](m map[string]V, s string) (V, bool) {
	var buf [32]byte
	n := asciiLowerInto(s, buf[:])
	if n < 0 {
		var zero V
		return zero, false
	}
	v, ok := m[string(buf[:n])]
	return v, ok
}

// quoteEscCharForStyle returns the escape character for quoted strings of quote ('"' or '\'') under style.
// PowerShell uses backtick '`' in double-quoted strings and has no escape char in single-quoted strings.
// VB.NET and COBOL have no backslash escape in string literals.
func quoteEscCharForStyle(style lexStyle, quote byte) byte {
	if style&lexPSBlock != 0 {
		if quote == '"' {
			return '`'
		}
		return 0
	}
	if style&(lexApostropheLine|lexCOBOL) != 0 {
		return 0
	}
	return '\\'
}

func isLangIdentStart(source string, i int, style lexStyle) bool {
	c := source[i]
	if style&lexRDotIdent != 0 {
		if isASCIIIdentStart(c) {
			return true
		}
		return c == '.' && i+1 < len(source) && isASCIIIdentStart(source[i+1])
	}
	return isIdentStart(c)
}

func scanIdentEnd(source string, start int, style lexStyle) int {
	n := len(source)
	i := start + 1
	if style&lexRDotIdent != 0 {
		for i < n && (isASCIIIdentPart(source[i]) || source[i] == '.') {
			i++
		}
		return i
	}
	if style&lexCOBOL != 0 {
		for i < n {
			b := source[i]
			if isASCIIIdentPart(b) {
				i++
				continue
			}
			if b == '-' && i+1 < n && isASCIIIdentPart(source[i+1]) {
				i++
				continue
			}
			break
		}
		return i
	}
	if style&lexPSBlock != 0 && source[start] != '$' {
		for i < n {
			b := source[i]
			if isIdentPart(b) {
				i++
				continue
			}
			if b == '-' && i+1 < n && isASCIIIdentPart(source[i+1]) {
				i++
				continue
			}
			break
		}
		return i
	}
	for i < n && isIdentPart(source[i]) {
		i++
	}
	return i
}

// isCOBOLFixedCommentAt reports whether the line starting at lineStart has a
// valid COBOL fixed-format comment indicator ('*' or '/') in column 7 (index 6)
// preceded strictly by spaces or sequence digits in columns 1-6.
func isCOBOLFixedCommentAt(source string, lineStart int) bool {
	if lineStart+6 >= len(source) {
		return false
	}
	ind := source[lineStart+6]
	if ind != '*' && ind != '/' {
		return false
	}
	for p := lineStart; p < lineStart+6; p++ {
		c := source[p]
		if c != ' ' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// skipLuaLongBracketComment scans from start (immediately after opening `[=*[`)
// to immediately after the matching `]=*]` in strictly O(N) time and zero allocations.
// If unclosed, returns len(source) and total newlines consumed.
func skipLuaLongBracketComment(source string, start, eq int) (int, int32) {
	n := len(source)
	var newlines int32
	j := start
	for j < n {
		if source[j] == '\n' {
			newlines++
			j++
			continue
		}
		if source[j] != ']' {
			j++
			continue
		}
		k := j + 1
		endEq := k + eq
		if endEq >= n {
			for m := k; m < n; m++ {
				if source[m] == '\n' {
					newlines++
				}
			}
			return n, newlines
		}
		for k < endEq && source[k] == '=' {
			k++
		}
		if k == endEq && source[k] == ']' {
			return k + 1, newlines
		}
		j = k
	}
	return n, newlines
}

func normalizeLineEndings(s string) string {
	if strings.IndexByte(s, '\r') < 0 {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// tokenizeFile performs a single-pass O(N) comment/string-aware lexical scan of source.
func tokenizeFile(source string, style lexStyle) []token {
	n := len(source)
	if n == 0 {
		return nil
	}
	tokens := make([]token, 0, min(n/4+16, maxTokensPerFile))
	line := int32(1)
	lineStart := 0
	// Template literal brace depth stack for JS/TS `${ ... }` interpolations.
	var tplBraceDepth []int
	braceDepth := 0
	doubleQuoteEsc := quoteEscCharForStyle(style, '"')
	singleQuoteEsc := quoteEscCharForStyle(style, '\'')

	emit := func(kind tokKind, text string, tokLine int32) bool {
		tokens = append(tokens, token{kind: kind, text: text, line: tokLine})
		return len(tokens) < maxTokensPerFile
	}

	skipToEOL := func(i int) int {
		for i < n && source[i] != '\n' {
			i++
		}
		return i
	}

	skipUntilDelim := func(i int, delim string) int {
		dLen := len(delim)
		for i < n {
			if i+dLen <= n && source[i:i+dLen] == delim {
				return i + dLen
			}
			if source[i] == '\n' {
				line++
			}
			i++
		}
		return n
	}

	scanQuoted := func(start int, quote byte, escChar byte, allowMultiline bool) int {
		i := start + 1
		for i < n {
			c := source[i]
			if c == '\n' {
				if !allowMultiline {
					return i
				}
				line++
				i++
				continue
			}
			if escChar != 0 && c == escChar {
				i++
				if i < n {
					if source[i] == '\n' {
						line++
					}
					i++
				}
				continue
			}
			if c == quote {
				return i + 1
			}
			i++
		}
		return n
	}

	scanTripleQuoted := func(start int, quote byte) int {
		i := start + 3
		for i < n {
			c := source[i]
			if c == '\n' {
				line++
				i++
				continue
			}
			if c == '\\' {
				i++
				if i < n {
					if source[i] == '\n' {
						line++
					}
					i++
				}
				continue
			}
			if c == quote && i+2 < n && source[i+1] == quote && source[i+2] == quote {
				return i + 3
			}
			i++
		}
		return n
	}

	// scanTemplateSegment scans a JS/TS backtick template string from start (after ` or closing } of ${...}).
	// Returns next index and true if paused at `${` interpolation.
	scanTemplateSegment := func(start int) (int, bool) {
		i := start
		for i < n {
			c := source[i]
			if c == '\n' {
				line++
				i++
				continue
			}
			if c == '\\' {
				i++
				if i < n {
					if source[i] == '\n' {
						line++
					}
					i++
				}
				continue
			}
			if c == '$' && i+1 < n && source[i+1] == '{' {
				return i + 2, true
			}
			if c == '`' {
				return i + 1, false
			}
			i++
		}
		return n, false
	}

	for i := 0; i < n && len(tokens) < maxTokensPerFile; {
		if i == lineStart && style&lexCOBOL != 0 && isCOBOLFixedCommentAt(source, lineStart) {
			i = skipToEOL(lineStart + 7)
			continue
		}
		c := source[i]

		if c == ' ' || c == '\t' || c == '\f' || c == '\v' || c == '\r' {
			i++
			continue
		}
		if c == '\n' {
			line++
			i++
			lineStart = i
			continue
		}

		// Comments
		if style&lexSlashLine != 0 && c == '/' && i+1 < n && source[i+1] == '/' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexSlashBlock != 0 && c == '/' && i+1 < n && source[i+1] == '*' {
			i = skipUntilDelim(i+2, "*/")
			continue
		}
		if style&lexHashLine != 0 && c == '#' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexDashLine != 0 && c == '-' && i+1 < n && source[i+1] == '-' {
			if style&lexLuaBlock != 0 && i+2 < n && source[i+2] == '[' {
				eq := 0
				for i+3+eq < n && source[i+3+eq] == '=' {
					eq++
				}
				if i+3+eq < n && source[i+3+eq] == '[' {
					nextI, nl := skipLuaLongBracketComment(source, i+3+eq+1, eq)
					line += nl
					i = nextI
					continue
				}
				i = skipToEOL(i + 3 + eq)
				continue
			}
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexPSBlock != 0 && c == '<' && i+1 < n && source[i+1] == '#' {
			i = skipUntilDelim(i+2, "#>")
			continue
		}
		if style&lexApostropheLine != 0 && c == '\'' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexCOBOL != 0 && c == '*' && i+1 < n && source[i+1] == '>' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexHTMLBlock != 0 && c == '<' && i+3 < n && source[i+1] == '!' && source[i+2] == '-' && source[i+3] == '-' {
			i = skipUntilDelim(i+4, "-->")
			continue
		}

		// Strings
		if style&lexTripleQuote != 0 && (c == '"' || c == '\'') && i+2 < n && source[i+1] == c && source[i+2] == c {
			tokLine := line
			start := i
			i = scanTripleQuoted(i, c)
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			continue
		}
		if style&lexDoubleQuote != 0 && c == '"' {
			tokLine := line
			start := i
			i = scanQuoted(i, '"', doubleQuoteEsc, false)
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			continue
		}
		if style&lexSingleQuote != 0 && c == '\'' {
			tokLine := line
			start := i
			i = scanQuoted(i, '\'', singleQuoteEsc, false)
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			continue
		}
		if style&lexRustChar != 0 && c == '\'' {
			tokLine := line
			start := i
			if nextI, ok := tryScanRustChar(source, i); ok {
				i = nextI
				if !emit(tokString, source[start:i], tokLine) {
					break
				}
				continue
			}
		}
		if style&lexBacktickRaw != 0 && c == '`' {
			tokLine := line
			start := i
			i = scanQuoted(i, '`', 0, true)
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			continue
		}
		if style&lexBacktickEsc != 0 && c == '`' {
			tokLine := line
			start := i
			nextI, hasInterp := scanTemplateSegment(i + 1)
			i = nextI
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			if hasInterp && len(tplBraceDepth) < 16 {
				tplBraceDepth = append(tplBraceDepth, braceDepth)
				braceDepth++
			}
			continue
		}

		// Template interpolation closing `}` resumes scanning the enclosing backtick string.
		if c == '}' && len(tplBraceDepth) > 0 && braceDepth-1 == tplBraceDepth[len(tplBraceDepth)-1] {
			tokLine := line
			braceDepth--
			tplBraceDepth = tplBraceDepth[:len(tplBraceDepth)-1]
			start := i
			nextI, hasInterp := scanTemplateSegment(i + 1)
			i = nextI
			if !emit(tokString, source[start:i], tokLine) {
				break
			}
			if hasInterp && len(tplBraceDepth) < 16 {
				tplBraceDepth = append(tplBraceDepth, braceDepth)
				braceDepth++
			}
			continue
		}

		// Identifiers
		if isLangIdentStart(source, i, style) {
			tokLine := line
			start := i
			i = scanIdentEnd(source, start, style)
			if !emit(tokIdent, source[start:i], tokLine) {
				break
			}
			continue
		}

		// Numbers
		if c >= '0' && c <= '9' {
			tokLine := line
			start := i
			i++
			for i < n && (isASCIIIdentPart(source[i]) || source[i] == '.') {
				i++
			}
			if !emit(tokNumber, source[start:i], tokLine) {
				break
			}
			continue
		}

		// Multi-char operators
		tokLine := line
		if i+2 < n {
			s3 := source[i : i+3]
			if s3 == "..." || s3 == "===" || s3 == "!==" {
				i += 3
				if !emit(tokPunct, s3, tokLine) {
					break
				}
				continue
			}
		}
		if i+1 < n {
			s2 := source[i : i+2]
			switch s2 {
			case "&&", "||", "==", "!=", "<=", ">=", ":=", "=>", "->", "<-", "::", "??", "?.":
				i += 2
				if !emit(tokPunct, s2, tokLine) {
					break
				}
				continue
			}
		}

		if c == '{' {
			braceDepth++
		} else if c == '}' && braceDepth > 0 {
			braceDepth--
		}

		i++
		if !emit(tokPunct, source[i-1:i], tokLine) {
			break
		}
	}

	return tokens
}

// scanIdentifiers streams every identifier word outside comments and string literals
// directly to onIdent in strictly linear O(N) time with zero heap allocations.
func scanIdentifiers(source string, style lexStyle, onIdent func(ident string)) {
	n := len(source)
	var tplBraceDepth []int
	braceDepth := 0
	lineStart := 0
	doubleQuoteEsc := quoteEscCharForStyle(style, '"')
	singleQuoteEsc := quoteEscCharForStyle(style, '\'')

	skipToEOL := func(i int) int {
		for i < n && source[i] != '\n' {
			i++
		}
		return i
	}
	skipUntilDelim := func(i int, delim string) int {
		dLen := len(delim)
		for i < n {
			if i+dLen <= n && source[i:i+dLen] == delim {
				return i + dLen
			}
			i++
		}
		return n
	}
	scanQuoted := func(start int, quote byte, escChar byte, allowMultiline bool) int {
		i := start + 1
		for i < n {
			c := source[i]
			if c == '\n' && !allowMultiline {
				return i
			}
			if escChar != 0 && c == escChar {
				i += 2
				if i > n {
					return n
				}
				continue
			}
			if c == quote {
				return i + 1
			}
			i++
		}
		return n
	}
	scanTripleQuoted := func(start int, quote byte) int {
		i := start + 3
		for i < n {
			c := source[i]
			if c == '\\' {
				i += 2
				if i > n {
					return n
				}
				continue
			}
			if c == quote && i+2 < n && source[i+1] == quote && source[i+2] == quote {
				return i + 3
			}
			i++
		}
		return n
	}
	scanTemplateSegment := func(start int) (int, bool) {
		i := start
		for i < n {
			c := source[i]
			if c == '\\' {
				i += 2
				if i > n {
					return n, false
				}
				continue
			}
			if c == '$' && i+1 < n && source[i+1] == '{' {
				return i + 2, true
			}
			if c == '`' {
				return i + 1, false
			}
			i++
		}
		return n, false
	}

	for i := 0; i < n; {
		if i == lineStart && style&lexCOBOL != 0 && isCOBOLFixedCommentAt(source, lineStart) {
			i = skipToEOL(lineStart + 7)
			continue
		}
		c := source[i]

		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			i++
			continue
		}
		if c == '\n' {
			i++
			lineStart = i
			continue
		}
		if style&lexSlashLine != 0 && c == '/' && i+1 < n && source[i+1] == '/' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexSlashBlock != 0 && c == '/' && i+1 < n && source[i+1] == '*' {
			i = skipUntilDelim(i+2, "*/")
			continue
		}
		if style&lexHashLine != 0 && c == '#' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexDashLine != 0 && c == '-' && i+1 < n && source[i+1] == '-' {
			if style&lexLuaBlock != 0 && i+2 < n && source[i+2] == '[' {
				eq := 0
				for i+3+eq < n && source[i+3+eq] == '=' {
					eq++
				}
				if i+3+eq < n && source[i+3+eq] == '[' {
					nextI, _ := skipLuaLongBracketComment(source, i+3+eq+1, eq)
					i = nextI
					continue
				}
				i = skipToEOL(i + 3 + eq)
				continue
			}
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexPSBlock != 0 && c == '<' && i+1 < n && source[i+1] == '#' {
			i = skipUntilDelim(i+2, "#>")
			continue
		}
		if style&lexApostropheLine != 0 && c == '\'' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexCOBOL != 0 && c == '*' && i+1 < n && source[i+1] == '>' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexHTMLBlock != 0 && c == '<' && i+3 < n && source[i+1] == '!' && source[i+2] == '-' && source[i+3] == '-' {
			i = skipUntilDelim(i+4, "-->")
			continue
		}
		if style&lexTripleQuote != 0 && (c == '"' || c == '\'') && i+2 < n && source[i+1] == c && source[i+2] == c {
			i = scanTripleQuoted(i, c)
			continue
		}
		if style&lexDoubleQuote != 0 && c == '"' {
			i = scanQuoted(i, '"', doubleQuoteEsc, false)
			continue
		}
		if style&lexSingleQuote != 0 && c == '\'' {
			i = scanQuoted(i, '\'', singleQuoteEsc, false)
			continue
		}
		if style&lexRustChar != 0 && c == '\'' {
			if nextI, ok := tryScanRustChar(source, i); ok {
				i = nextI
				continue
			}
		}
		if style&lexBacktickRaw != 0 && c == '`' {
			i = scanQuoted(i, '`', 0, true)
			continue
		}
		if style&lexBacktickEsc != 0 && c == '`' {
			nextI, hasInterp := scanTemplateSegment(i + 1)
			i = nextI
			if hasInterp && len(tplBraceDepth) < 16 {
				tplBraceDepth = append(tplBraceDepth, braceDepth)
				braceDepth++
			}
			continue
		}
		if c == '}' && len(tplBraceDepth) > 0 && braceDepth-1 == tplBraceDepth[len(tplBraceDepth)-1] {
			braceDepth--
			tplBraceDepth = tplBraceDepth[:len(tplBraceDepth)-1]
			nextI, hasInterp := scanTemplateSegment(i + 1)
			i = nextI
			if hasInterp && len(tplBraceDepth) < 16 {
				tplBraceDepth = append(tplBraceDepth, braceDepth)
				braceDepth++
			}
			continue
		}
		if isLangIdentStart(source, i, style) {
			start := i
			i = scanIdentEnd(source, start, style)
			onIdent(source[start:i])
			continue
		}
		if c == '{' {
			braceDepth++
		} else if c == '}' && braceDepth > 0 {
			braceDepth--
		}
		i++
	}
}

func tryScanRustChar(source string, start int) (int, bool) {
	n := len(source)
	if start+2 >= n || source[start] != '\'' {
		return start, false
	}
	if source[start+1] == '\\' {
		j := start + 2
		for j < n && j < start+16 && source[j] != '\n' {
			if source[j] == '\'' {
				return j + 1, true
			}
			j++
		}
		return start, false
	}
	if source[start+1] == '\'' || source[start+1] == '\n' {
		return start, false
	}
	_, width := utf8.DecodeRuneInString(source[start+1:])
	if start+1+width < n && source[start+1+width] == '\'' {
		return start + 1 + width + 1, true
	}
	return start, false
}

// hashIdentFNV1a computes a zero-allocation FNV-1a 64-bit hash over ident bytes.
func hashIdentFNV1a(ident string) uint64 {
	return hashIdentFNV1aFold(ident, false)
}

// hashIdentFNV1aFold computes a zero-allocation FNV-1a 64-bit hash over ident bytes,
// folding ASCII uppercase to lowercase when fold is true.
func hashIdentFNV1aFold(ident string, fold bool) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := 0; i < len(ident); i++ {
		b := ident[i]
		if fold && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		h ^= uint64(b)
		h *= prime64
	}
	return h
}

// extractRedactedSnippet builds a compact, secret-redacted 1-to-3 line snippet.
func extractRedactedSnippet(lines []string, startLine, endLine int) string {
	return prescreens.ExtractRedactedSnippet(lines, startLine, endLine)
}

type indentLine struct {
	indent  int
	trimmed string
}

func appendHashedString(b *strings.Builder, raw string) {
	var buf [16]byte
	b.WriteByte('"')
	b.Write(strconv.AppendUint(buf[:0], hashIdentFNV1a(raw), 16))
	b.WriteByte('"')
}

// stripIndentLangLines produces comment/string-sanitized lines with exact indent
// widths in a single strictly linear O(N) time and space pass for Python and GDScript.
func stripIndentLangLines(source string) []indentLine {
	n := len(source)
	var out []indentLine
	var cur strings.Builder
	lineIndent := 0
	inLeadingIndent := true

	flushLine := func() {
		trimmed := strings.TrimSpace(cur.String())
		ind := lineIndent
		if trimmed == "" {
			ind = 0
		}
		out = append(out, indentLine{indent: ind, trimmed: trimmed})
		cur.Reset()
		lineIndent = 0
		inLeadingIndent = true
	}

	for i := 0; i < n; {
		c := source[i]
		if c == '\n' {
			flushLine()
			i++
			continue
		}
		if c == '#' {
			for i < n && source[i] != '\n' {
				i++
			}
			continue
		}
		if inLeadingIndent {
			switch c {
			case ' ':
				lineIndent++
				i++
				continue
			case '\t':
				lineIndent += 4
				i++
				continue
			case '\r':
				i++
				continue
			default:
				inLeadingIndent = false
			}
		}
		if (c == '"' || c == '\'') && i+2 < n && source[i+1] == c && source[i+2] == c {
			q := c
			start := i
			i += 3
			newlines := 0
			for i < n {
				if source[i] == '\n' {
					newlines++
					i++
					continue
				}
				if source[i] == '\\' && i+1 < n {
					if source[i+1] == '\n' {
						newlines++
					}
					i += 2
					continue
				}
				if source[i] == q && i+2 < n && source[i+1] == q && source[i+2] == q {
					i += 3
					break
				}
				i++
			}
			// Emit FNV-1a-hashed literal token on the opening line so distinct triple-quoted
			// literals stay distinct while preserving opening indentation.
			appendHashedString(&cur, source[start:i])
			if newlines > 0 {
				openIndent := lineIndent
				trimmed := strings.TrimSpace(cur.String())
				ind := openIndent
				if trimmed == "" {
					ind = 0
				}
				out = append(out, indentLine{indent: ind, trimmed: trimmed})
				cur.Reset()
				// Preserve 1:1 line numbering with blank lines for interior lines.
				for nl := 1; nl < newlines; nl++ {
					out = append(out, indentLine{})
				}
				// Check whether non-whitespace code follows the closing triple-quote on the same line.
				hasTrailingCode := false
				for peek := i; peek < n && source[peek] != '\n'; peek++ {
					ch := source[peek]
					if ch == ' ' || ch == '\t' || ch == '\r' {
						continue
					}
					if ch == '#' {
						break
					}
					hasTrailingCode = true
					break
				}
				if hasTrailingCode {
					// Trailing code inherits opening line's indentation in O(1) without copying spaces.
					lineIndent = openIndent
					inLeadingIndent = false
				} else {
					// Skip trailing spaces/comments up to '\n' (or EOF) so the closing line stays blank "".
					for i < n && source[i] != '\n' {
						i++
					}
					lineIndent = 0
					inLeadingIndent = true
				}
			}
			continue
		}
		if c == '"' || c == '\'' {
			q := c
			start := i
			i++
			for i < n && source[i] != '\n' {
				if source[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if source[i] == q {
					i++
					break
				}
				i++
			}
			// Encode a compact FNV-1a hex token so distinct string literals stay distinct
			// for identical_if_else_branch without exposing Python keywords (`if`/`and`/`or`).
			appendHashedString(&cur, source[start:i])
			continue
		}
		cur.WriteByte(c)
		i++
	}
	flushLine()
	return out
}
