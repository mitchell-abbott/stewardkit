package testparsers

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// DocBasenames lists canonical repository Markdown documentation basenames.
var DocBasenames = map[string]bool{
	"README.md":          true,
	"GEMINI.md":          true,
	"AGENTS.md":          true,
	"CLAUDE.md":          true,
	"CONTRIBUTING.md":    true,
	"CHANGELOG.md":       true,
	"SECURITY.md":        true,
	"CODE_OF_CONDUCT.md": true,
	"ACCESSIBILITY.md":   true,
}

var (
	universalTempPathRE = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(=,])(?:/tmp/|/var/tmp/|TestDrive:|TestRegistry:)`)
	identRE             = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_-]*)\b`)
	unquotedTokenRE     = regexp.MustCompile(`[^\s"'` + "`" + `()\[\]{},;<>|&]+`)
	perlPodStartRE      = regexp.MustCompile(`^=(?:pod|head\d|over|item|encoding)(?:\s|$)`)
	cobolValueRE        = regexp.MustCompile(`(?i)^\s*\d+\s+([A-Za-z][A-Za-z0-9-]*)\s+[^\n]*?\bVALUE\s+(.+)$`)

	// Custom RE2 matchers replacing Python lookbehind/lookahead read_api_re specs.
	phpReadAPIRE        = regexp.MustCompile(`\b(?:file_get_contents|fopen|readfile|file|SplFileObject)\s*\(`)
	perlReadAPIRE       = regexp.MustCompile(`\b(?:open|sysopen|read_file|slurp)\s*(?:\(|\s)|\bpath\s*\(|\bPath::Tiny->`)
	psReadAPIRE         = regexp.MustCompile(`(?i)(\b(?:Get-Content|Import-Csv|Import-Clixml|Select-String|File::ReadAllText|File::ReadAllLines|File::ReadAllBytes)\b)|(\[(?:System\.)?IO\.File\]::Read(?:AllText|AllLines|AllBytes)\b)|((?:^|[;|&({=])\s*(?:gc|cat|type)\s+)`)
	sqlSimpleReadAPIRE  = regexp.MustCompile(`(?i)\b(?:pg_read_file|pg_read_binary_file|LOAD_FILE|OPENROWSET|BULK\s+INSERT)\b`)
	sqlCopyTokenRE      = regexp.MustCompile(`(?i)\b(?:COPY|FROM)\b|;`)
	interpolationExprRE = regexp.MustCompile(`\$\{[^}\n]+\}|\$[A-Za-z_][A-Za-z0-9_]*|#\{[^}\n]+\}|\\\([^)\n]+\)`)
)

var nonBindingKeywords = map[string]bool{
	"if":        true,
	"elif":      true,
	"else":      true,
	"while":     true,
	"for":       true,
	"return":    true,
	"assert":    true,
	"expect":    true,
	"require":   true,
	"print":     true,
	"echo":      true,
	"select":    true,
	"where":     true,
	"from":      true,
	"when":      true,
	"case":      true,
	"match":     true,
	"switch":    true,
	"catch":     true,
	"throw":     true,
	"raise":     true,
	"yield":     true,
	"await":     true,
	"import":    true,
	"export":    true,
	"package":   true,
	"namespace": true,
	"use":       true,
	"include":   true,
	"open":      true,
	"read":      true,
	"with":      true,
}

var compoundAssignPrev = map[byte]bool{
	'=': true,
	'!': true,
	'<': true,
	'>': true,
	'+': true,
	'-': true,
	'*': true,
	'/': true,
	'%': true,
	'&': true,
	'|': true,
	'^': true,
	'~': true,
	'.': true,
	'?': true,
}

// DocReaderLangSpec is the declarative lexer doc-reader specification for one file-I/O language.
type DocReaderLangSpec struct {
	Language            string
	CommentStyle        string
	ReadAPIRE           *regexp.Regexp
	FindReadAPI         func(maskedLine string) (start, end int, ok bool)
	TempAnchorRE        *regexp.Regexp
	CaseInsensitive     bool
	NestedBlockComments bool
	RawBacktickStrings  bool
}

func (s DocReaderLangSpec) findReadAPI(maskedLine string) (int, int, bool) {
	if s.FindReadAPI != nil {
		return s.FindReadAPI(maskedLine)
	}
	if s.ReadAPIRE == nil {
		return 0, 0, false
	}
	loc := s.ReadAPIRE.FindStringIndex(maskedLine)
	if loc == nil {
		return 0, 0, false
	}
	return loc[0], loc[1], true
}

func findAllPHPReadAPIs(maskedLine string) [][2]int {
	var spans [][2]int
	for _, loc := range phpReadAPIRE.FindAllStringIndex(maskedLine, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && (maskedLine[start-1] == '$' || maskedLine[start-1] == '>') {
			continue
		}
		spans = append(spans, [2]int{start, end})
	}
	return spans
}

func findPHPReadAPI(maskedLine string) (int, int, bool) {
	spans := findAllPHPReadAPIs(maskedLine)
	if len(spans) == 0 {
		return 0, 0, false
	}
	return spans[0][0], spans[0][1], true
}

func findAllPerlReadAPIs(maskedLine string) [][2]int {
	var spans [][2]int
	for _, loc := range perlReadAPIRE.FindAllStringIndex(maskedLine, -1) {
		start, end := loc[0], loc[1]
		if strings.HasPrefix(maskedLine[start:], "Path::Tiny->") {
			spans = append(spans, [2]int{start, end})
			continue
		}
		if start > 0 {
			switch maskedLine[start-1] {
			case '$', '@', '%', '&', '.', '>':
				continue
			}
		}
		spans = append(spans, [2]int{start, end})
	}
	return spans
}

func findPerlReadAPI(maskedLine string) (int, int, bool) {
	spans := findAllPerlReadAPIs(maskedLine)
	if len(spans) == 0 {
		return 0, 0, false
	}
	return spans[0][0], spans[0][1], true
}

func findAllPowerShellReadAPIs(maskedLine string) [][2]int {
	n := len(maskedLine)
	var spans [][2]int
	for _, loc := range psReadAPIRE.FindAllStringSubmatchIndex(maskedLine, -1) {
		mStart, mEnd := loc[0], loc[1]
		switch {
		case loc[2] >= 0:
			// Group 1: cmdlets / File::Read* with (?<![$.-])
			if mStart == 0 || (maskedLine[mStart-1] != '$' && maskedLine[mStart-1] != '.' && maskedLine[mStart-1] != '-') {
				spans = append(spans, [2]int{mStart, mEnd})
			}
		case loc[4] >= 0:
			// Group 2: [(System.)?IO.File]::Read*
			spans = append(spans, [2]int{mStart, mEnd})
		case loc[6] >= 0:
			// Group 3: (?:^|[;|&({=])\s*(?:gc|cat|type)\s+ with (?!=)
			if mEnd == n || maskedLine[mEnd] != '=' {
				spans = append(spans, [2]int{mStart, mEnd})
			}
		}
	}
	return spans
}

func findPowerShellReadAPI(maskedLine string) (int, int, bool) {
	spans := findAllPowerShellReadAPIs(maskedLine)
	if len(spans) == 0 {
		return 0, 0, false
	}
	return spans[0][0], spans[0][1], true
}

func findAllSQLCopyFrom(maskedLine string) [][2]int {
	copyStart := -1
	var spans [][2]int
	for _, loc := range sqlCopyTokenRE.FindAllStringIndex(maskedLine, -1) {
		s, e := loc[0], loc[1]
		tok := maskedLine[s:e]
		if tok == ";" {
			copyStart = -1
			continue
		}
		if strings.EqualFold(tok, "COPY") {
			copyStart = s
			continue
		}
		// FROM
		if copyStart >= 0 {
			spans = append(spans, [2]int{copyStart, e})
			copyStart = -1
		}
	}
	return spans
}

func findAllSQLReadAPIs(maskedLine string) [][2]int {
	simpleLocs := sqlSimpleReadAPIRE.FindAllStringIndex(maskedLine, -1)
	copySpans := findAllSQLCopyFrom(maskedLine)
	if len(simpleLocs) == 0 {
		return copySpans
	}
	if len(copySpans) == 0 {
		spans := make([][2]int, len(simpleLocs))
		for i, loc := range simpleLocs {
			spans[i] = [2]int{loc[0], loc[1]}
		}
		return spans
	}
	// Merge two already-sorted span lists in linear time.
	out := make([][2]int, 0, len(simpleLocs)+len(copySpans))
	i, j := 0, 0
	for i < len(simpleLocs) && j < len(copySpans) {
		if simpleLocs[i][0] <= copySpans[j][0] {
			out = append(out, [2]int{simpleLocs[i][0], simpleLocs[i][1]})
			i++
		} else {
			out = append(out, copySpans[j])
			j++
		}
	}
	for ; i < len(simpleLocs); i++ {
		out = append(out, [2]int{simpleLocs[i][0], simpleLocs[i][1]})
	}
	for ; j < len(copySpans); j++ {
		out = append(out, copySpans[j])
	}
	return out
}

func findSQLReadAPI(maskedLine string) (int, int, bool) {
	spans := findAllSQLReadAPIs(maskedLine)
	if len(spans) == 0 {
		return 0, 0, false
	}
	return spans[0][0], spans[0][1], true
}

func hasSyntheticFixtureSegment(lowerPath string) bool {
	for _, seg := range strings.Split(lowerPath, "/") {
		switch seg {
		case "testdata", "fixtures", "__fixtures__":
			return true
		}
	}
	return false
}

func isRepoSkillOrInstructionDocRef(lower, base string) bool {
	if strings.EqualFold(base, "SKILL.md") &&
		(strings.HasPrefix(lower, "skills/") || strings.Contains(lower, "/skills/")) {
		return true
	}
	if strings.HasSuffix(lower, ".md") &&
		(strings.HasPrefix(lower, ".github/instructions/") || strings.Contains(lower, "/.github/instructions/")) {
		return true
	}
	if lower == ".github/copilot-instructions.md" || strings.HasSuffix(lower, "/.github/copilot-instructions.md") {
		return true
	}
	if lower == ".junie/guidelines.md" || strings.HasSuffix(lower, "/.junie/guidelines.md") {
		return true
	}
	return strings.HasSuffix(lower, ".mdc") &&
		(strings.HasPrefix(lower, ".cursor/rules/") || strings.Contains(lower, "/.cursor/rules/"))
}

func isSyntheticOrTempExemptPath(value string) bool {
	normalized := strings.TrimSpace(strings.ReplaceAll(value, `\`, "/"))
	if normalized == "" {
		return false
	}
	lower := strings.ToLower(normalized)
	if lower == "/tmp" || strings.HasPrefix(lower, "/tmp/") ||
		lower == "/var/tmp" || strings.HasPrefix(lower, "/var/tmp/") ||
		strings.HasPrefix(lower, "testdrive:") || strings.HasPrefix(lower, "testregistry:") {
		return true
	}
	return hasSyntheticFixtureSegment(lower)
}

func looksLikeTestFilePath(normalized string) bool {
	if containsWhitespace(normalized) || strings.ContainsAny(normalized, "*?%{}<>|\"'") {
		return false
	}
	checkPath := normalized
	if colon := strings.IndexByte(normalized, ':'); colon >= 0 {
		if !(colon == 1 && isASCIIAlpha(normalized[0]) && len(normalized) > 2) {
			return false
		}
		rest := normalized[2:]
		if !strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "../") && !strings.HasPrefix(rest, "./") {
			return false
		}
		checkPath = rest
	}
	return MatchesTestPath(checkPath)
}

func isAnchoredOrAbsSlashPath(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && p[2] == '/'
}

func isSelfTestFileRef(ref, currentRelFile string) bool {
	if strings.TrimSpace(currentRelFile) == "" {
		return false
	}
	refNorm := strings.TrimSpace(strings.ReplaceAll(ref, `\`, "/"))
	if refNorm == "" || !looksLikeTestFilePath(refNorm) {
		return false
	}
	curNorm := strings.TrimPrefix(path.Clean(strings.TrimSpace(strings.ReplaceAll(currentRelFile, `\`, "/"))), "/")
	if curNorm == "" || curNorm == "." || curNorm == ".." {
		return false
	}
	anchored := isAnchoredOrAbsSlashPath(refNorm)
	refClean := path.Clean(refNorm)
	if refClean == "" || refClean == "." || refClean == ".." {
		return false
	}
	if path.Base(refClean) != path.Base(curNorm) {
		return false
	}
	if anchored {
		return strings.HasSuffix(refClean, "/"+curNorm)
	}
	return refClean == curNorm || path.Clean(path.Join(path.Dir(curNorm), refClean)) == curNorm
}

// LooksLikeDocRef reports whether value points to a repository Markdown doc,
// skill/instruction file, or test file (excluding URLs, #anchors, synthetic
// fixture dirs, and common temp-directory prefixes).
func LooksLikeDocRef(value string) bool {
	normalized := strings.TrimSpace(strings.ReplaceAll(value, `\`, "/"))
	if normalized == "" || strings.ContainsRune(normalized, '#') {
		return false
	}
	rawLower := strings.ToLower(normalized)
	if strings.HasPrefix(rawLower, "http://") || strings.HasPrefix(rawLower, "https://") {
		return false
	}
	if isSyntheticOrTempExemptPath(normalized) {
		return false
	}
	matchPath := path.Clean(normalized)
	lower := strings.ToLower(matchPath)
	base := matchPath
	if slash := strings.LastIndexByte(matchPath, '/'); slash >= 0 {
		base = matchPath[slash+1:]
	}
	if DocBasenames[base] {
		return true
	}
	if strings.HasSuffix(lower, ".md") &&
		(strings.HasPrefix(lower, "docs/") || strings.Contains(lower, "/docs/")) {
		return true
	}
	if isRepoSkillOrInstructionDocRef(lower, base) {
		return true
	}
	return looksLikeTestFilePath(matchPath)
}

// LooksLikeDocRefForFile reports whether value points to a repository Markdown
// doc, skill/instruction file, or sibling test file relative to currentRelFile
// (excluding self-reads of currentRelFile).
func LooksLikeDocRefForFile(value, currentRelFile string) bool {
	if !LooksLikeDocRef(value) {
		return false
	}
	return !isSelfTestFileRef(value, currentRelFile)
}

func matchRustRawStringSpan(text string, start int) (bodyStart, bodyEnd, closeEnd int, ok bool) {
	n := len(text)
	if start >= n {
		return 0, 0, 0, false
	}
	if prevIsIdentChar(text, start) {
		return 0, 0, 0, false
	}
	ch := text[start]
	var p int
	if ch == 'r' {
		p = start + 1
	} else if (ch == 'b' || ch == 'c') && start+1 < n && text[start+1] == 'r' {
		p = start + 2
	} else {
		return 0, 0, 0, false
	}

	hashStart := p
	for p < n && text[p] == '#' {
		p++
	}
	if p >= n || text[p] != '"' {
		return 0, 0, 0, false
	}

	hashes := p - hashStart
	bodyStart = p + 1
	closeLen := 1 + hashes
	rel := findByteThenRun(text[bodyStart:], '"', '#', hashes, 0, false)
	if rel == -1 {
		return bodyStart, n, n, true
	}
	end := bodyStart + rel
	return bodyStart, end, end + closeLen, true
}

func stripCStyleComments(source string, nestedBlock, hashComments, rustLiterals, rawBacktickStrings bool) string {
	var out strings.Builder
	out.Grow(len(source))
	i := 0
	n := len(source)
	for i < n {
		ch := source[i]

		// Rust raw strings (r"...", r#"..."#, br#"..."#, cr#"..."#) & byte char literals (b'"')
		if rustLiterals && (ch == 'r' || ch == 'b' || ch == 'c') {
			if _, _, closeEnd, ok := matchRustRawStringSpan(source, i); ok {
				out.WriteString(source[i:closeEnd])
				i = closeEnd
				continue
			}
			if ch == 'b' && i+1 < n && source[i+1] == '\'' && !prevIsIdentChar(source, i) {
				if charEnd, ok := MatchRustCharLiteral(source, i+1); ok {
					out.WriteString(source[i:charEnd])
					i = charEnd
					continue
				}
			}
		}

		// Rust char literals ('"', 'x', '\n', '\x7f', '\u{...}') vs lifetimes ('a)
		if rustLiterals && ch == '\'' {
			if charEnd, ok := MatchRustCharLiteral(source, i); ok {
				out.WriteString(source[i:charEnd])
				i = charEnd
				continue
			}
			out.WriteByte(ch)
			i++
			continue
		}

		// Double-quoted string (single-line safe unless escaped newline)
		if ch == '"' {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\\' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '"' {
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}

		// Single-quoted string/char (never cross newline; skip C++ digit separators)
		if ch == '\'' && !rustLiterals {
			if prevIsAlnum(source, i) {
				out.WriteByte(ch)
				i++
				continue
			}
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\\' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '\'' {
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}

		// Go raw backtick string `...` (no backslash escapes; may span lines & contain //, /*, ")
		if rawBacktickStrings && ch == '`' {
			relEnd := strings.IndexByte(source[i+1:], '`')
			if relEnd == -1 {
				out.WriteString(source[i:])
				break
			}
			end := i + 1 + relEnd
			out.WriteString(source[i : end+1])
			i = end + 1
			continue
		}

		// Backtick template string / identifier (JS/TS/Kotlin)
		if ch == '`' && !rustLiterals {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\\' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '`' {
					j++
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}

		// Line comment //
		if ch == '/' && i+1 < n && source[i+1] == '/' {
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 2 + relNL
			continue
		}

		// Block comment /* ... */
		if ch == '/' && i+1 < n && source[i+1] == '*' {
			if nestedBlock {
				depth := 1
				j := i + 2
				newlines := 0
				for j < n && depth > 0 {
					if source[j] == '/' && j+1 < n && source[j+1] == '*' {
						depth++
						j += 2
						continue
					}
					if source[j] == '*' && j+1 < n && source[j+1] == '/' {
						depth--
						j += 2
						continue
					}
					if source[j] == '\n' {
						newlines++
					}
					j++
				}
				for k := 0; k < newlines; k++ {
					out.WriteByte('\n')
				}
				out.WriteByte(' ')
				i = j
				continue
			}
			relEnd := strings.Index(source[i+2:], "*/")
			if relEnd == -1 {
				newlines := strings.Count(source[i:], "\n")
				for k := 0; k < newlines; k++ {
					out.WriteByte('\n')
				}
				break
			}
			end := i + 2 + relEnd
			newlines := strings.Count(source[i:end+2], "\n")
			for k := 0; k < newlines; k++ {
				out.WriteByte('\n')
			}
			out.WriteByte(' ')
			i = end + 2
			continue
		}

		// Hash line comment (PHP / HCL — skip PHP #[ attributes)
		if hashComments && ch == '#' {
			if i+1 < n && source[i+1] == '[' {
				out.WriteByte(ch)
				i++
				continue
			}
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 1 + relNL
			continue
		}

		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func stripHashComments(source string) string {
	lines := strings.Split(source, "\n")
	outLines := make([]string, 0, len(lines))
	inRubyBlock := false
	inPodBlock := false

	for _, line := range lines {
		stripped := strings.TrimLeft(line, " \t")
		if inRubyBlock {
			if strings.HasPrefix(stripped, "=end") {
				if len(stripped) == 4 {
					inRubyBlock = false
				} else if sp, _ := runeAtSpace(stripped, 4); sp {
					inRubyBlock = false
				}
			}
			outLines = append(outLines, "")
			continue
		}
		if inPodBlock {
			if strings.HasPrefix(stripped, "=cut") {
				if len(stripped) == 4 {
					inPodBlock = false
				} else if sp, _ := runeAtSpace(stripped, 4); sp {
					inPodBlock = false
				}
			}
			outLines = append(outLines, "")
			continue
		}
		if strings.HasPrefix(line, "=begin") {
			if len(line) == 6 {
				inRubyBlock = true
				outLines = append(outLines, "")
				continue
			}
			if sp, _ := runeAtSpace(line, 6); sp {
				inRubyBlock = true
				outLines = append(outLines, "")
				continue
			}
		}
		if strings.HasPrefix(line, "=pod") ||
			strings.HasPrefix(line, "=head") ||
			strings.HasPrefix(line, "=over") ||
			strings.HasPrefix(line, "=item") ||
			strings.HasPrefix(line, "=encoding") {
			if perlPodStartRE.MatchString(line) {
				inPodBlock = true
				outLines = append(outLines, "")
				continue
			}
		}

		// Strip # ... outside quotes
		var buf strings.Builder
		buf.Grow(len(line))
		i := 0
		n := len(line)
		for i < n {
			ch := line[i]
			if ch == '"' || ch == '\'' || ch == '`' {
				quote := ch
				j := i + 1
				for j < n {
					c := line[j]
					if c == '\\' && quote != '\'' {
						j = nextRuneEnd(line, j+1)
						continue
					}
					if c == quote {
						j++
						break
					}
					j++
				}
				buf.WriteString(line[i:j])
				i = j
				continue
			}
			if ch == '#' {
				// Avoid stripping Ruby/Elixir #{ or Bash ${#var} when preceded by $
				if i > 0 && line[i-1] == '$' {
					buf.WriteByte(ch)
					i++
					continue
				}
				break
			}
			buf.WriteByte(ch)
			i++
		}
		outLines = append(outLines, buf.String())
	}

	return strings.Join(outLines, "\n")
}

func stripPowerShellComments(source string) string {
	var out strings.Builder
	out.Grow(len(source))
	i := 0
	n := len(source)
	for i < n {
		ch := source[i]
		if ch == '"' {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '`' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == '"' {
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}
		if ch == '\'' {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\'' {
					if j+1 < n && source[j+1] == '\'' {
						j += 2
						continue
					}
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}
		if ch == '<' && i+1 < n && source[i+1] == '#' {
			relEnd := strings.Index(source[i+2:], "#>")
			if relEnd == -1 {
				newlines := strings.Count(source[i:], "\n")
				for k := 0; k < newlines; k++ {
					out.WriteByte('\n')
				}
				break
			}
			end := i + 2 + relEnd
			newlines := strings.Count(source[i:end+2], "\n")
			for k := 0; k < newlines; k++ {
				out.WriteByte('\n')
			}
			out.WriteByte(' ')
			i = end + 2
			continue
		}
		if ch == '#' {
			relNL := strings.IndexByte(source[i+1:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 1 + relNL
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func matchLuaLongBracket(source string, start int) (bodyStart, eqCount int, ok bool) {
	n := len(source)
	if start >= n || source[start] != '[' {
		return 0, 0, false
	}
	p := start + 1
	for p < n && source[p] == '=' {
		p++
	}
	if p < n && source[p] == '[' {
		return p + 1, p - (start + 1), true
	}
	return 0, 0, false
}

func stripLuaComments(source string) string {
	var out strings.Builder
	out.Grow(len(source))
	i := 0
	n := len(source)
	for i < n {
		ch := source[i]
		if ch == '"' || ch == '\'' {
			quote := ch
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\\' {
					j = nextRuneEnd(source, j+1)
					continue
				}
				if c == quote {
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}
		if ch == '[' {
			if bodyStart, eqCount, ok := matchLuaLongBracket(source, i); ok {
				closeLen := 2 + eqCount
				relEnd := findByteThenRun(source[bodyStart:], ']', '=', eqCount, ']', true)
				if relEnd == -1 {
					out.WriteString(source[i:])
					break
				}
				end := bodyStart + relEnd
				out.WriteString(source[i : end+closeLen])
				i = end + closeLen
				continue
			}
		}
		if ch == '-' && i+1 < n && source[i+1] == '-' {
			if bodyStart, eqCount, ok := matchLuaLongBracket(source, i+2); ok {
				closeLen := 2 + eqCount
				relEnd := findByteThenRun(source[bodyStart:], ']', '=', eqCount, ']', true)
				if relEnd == -1 {
					newlines := strings.Count(source[i:], "\n")
					for k := 0; k < newlines; k++ {
						out.WriteByte('\n')
					}
					break
				}
				end := bodyStart + relEnd
				newlines := strings.Count(source[i:end+closeLen], "\n")
				for k := 0; k < newlines; k++ {
					out.WriteByte('\n')
				}
				out.WriteByte(' ')
				i = end + closeLen
				continue
			}
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 2 + relNL
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func stripSQLComments(source string) string {
	var out strings.Builder
	out.Grow(len(source))
	i := 0
	n := len(source)
	for i < n {
		ch := source[i]
		if ch == '\'' {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '\'' {
					if j+1 < n && source[j+1] == '\'' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}
		if ch == '"' {
			j := i + 1
			for j < n {
				c := source[j]
				if c == '"' {
					if j+1 < n && source[j+1] == '"' {
						j += 2
						continue
					}
					j++
					break
				}
				if c == '\n' {
					break
				}
				j++
			}
			out.WriteString(source[i:j])
			i = j
			continue
		}
		if ch == '-' && i+1 < n && source[i+1] == '-' {
			relNL := strings.IndexByte(source[i+2:], '\n')
			if relNL == -1 {
				break
			}
			i = i + 2 + relNL
			continue
		}
		if ch == '/' && i+1 < n && source[i+1] == '*' {
			depth := 1
			j := i + 2
			newlines := 0
			for j < n && depth > 0 {
				if source[j] == '/' && j+1 < n && source[j+1] == '*' {
					depth++
					j += 2
					continue
				}
				if source[j] == '*' && j+1 < n && source[j+1] == '/' {
					depth--
					j += 2
					continue
				}
				if source[j] == '\n' {
					newlines++
				}
				j++
			}
			for k := 0; k < newlines; k++ {
				out.WriteByte('\n')
			}
			out.WriteByte(' ')
			i = j
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func stripVBComments(source string) string {
	lines := strings.Split(source, "\n")
	outLines := make([]string, 0, len(lines))
	for _, line := range lines {
		stripped := strings.TrimLeft(line, " \t")
		if len(stripped) >= 3 && strings.EqualFold(stripped[:3], "REM") {
			if len(stripped) == 3 {
				outLines = append(outLines, "")
				continue
			}
			if sp, _ := runeAtSpace(stripped, 3); sp {
				outLines = append(outLines, "")
				continue
			}
		}
		var buf strings.Builder
		buf.Grow(len(line))
		i := 0
		n := len(line)
		for i < n {
			ch := line[i]
			if ch == '"' {
				j := i + 1
				for j < n {
					if line[j] == '"' {
						if j+1 < n && line[j+1] == '"' {
							j += 2
							continue
						}
						j++
						break
					}
					j++
				}
				buf.WriteString(line[i:j])
				i = j
				continue
			}
			if ch == '\'' {
				break
			}
			buf.WriteByte(ch)
			i++
		}
		outLines = append(outLines, buf.String())
	}
	return strings.Join(outLines, "\n")
}

func stripCOBOLComments(source string) string {
	lines := strings.Split(source, "\n")
	outLines := make([]string, 0, len(lines))
	for _, line := range lines {
		stripped := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(stripped, "*") {
			outLines = append(outLines, "")
			continue
		}
		if len(line) >= 7 && (line[6] == '*' || line[6] == '/') {
			seqAreaOK := true
			for k := 0; k < 6; k++ {
				c := line[k]
				if c != ' ' && (c < '0' || c > '9') {
					seqAreaOK = false
					break
				}
			}
			if seqAreaOK {
				outLines = append(outLines, "")
				continue
			}
		}
		var buf strings.Builder
		buf.Grow(len(line))
		i := 0
		n := len(line)
		for i < n {
			ch := line[i]
			if ch == '"' || ch == '\'' {
				quote := ch
				j := i + 1
				for j < n {
					if line[j] == quote {
						if j+1 < n && line[j+1] == quote {
							j += 2
							continue
						}
						j++
						break
					}
					j++
				}
				buf.WriteString(line[i:j])
				i = j
				continue
			}
			if ch == '*' && i+1 < n && line[i+1] == '>' {
				break
			}
			buf.WriteByte(ch)
			i++
		}
		outLines = append(outLines, buf.String())
	}
	return strings.Join(outLines, "\n")
}

// StripCommentsPreservingLines strips comments according to style while keeping
// exact 1-based line numbers intact.
func StripCommentsPreservingLines(source, style string, nestedBlock, rawBacktickStrings bool) (string, error) {
	switch style {
	case "c_style":
		return stripCStyleComments(source, nestedBlock, false, false, rawBacktickStrings), nil
	case "rust_nested":
		return stripCStyleComments(source, true, false, true, false), nil
	case "php", "hcl":
		return stripCStyleComments(source, nestedBlock, true, false, false), nil
	case "hash":
		return stripHashComments(source), nil
	case "powershell":
		return stripPowerShellComments(source), nil
	case "double_dash_lua":
		return stripLuaComments(source), nil
	case "double_dash_sql":
		return stripSQLComments(source), nil
	case "vb":
		return stripVBComments(source), nil
	case "cobol":
		return stripCOBOLComments(source), nil
	default:
		return "", fmt.Errorf("unsupported comment_style: %q", style)
	}
}

func unescapeBackslashQuotes(body string) string {
	if strings.IndexByte(body, '\\') < 0 {
		return body
	}
	var buf strings.Builder
	buf.Grow(len(body))
	n := len(body)
	for k := 0; k < n; {
		if body[k] == '\\' && k+1 < n {
			nxt := body[k+1]
			if nxt == '"' || nxt == '\'' || nxt == '`' || nxt == '\\' {
				buf.WriteByte(nxt)
				k += 2
				continue
			}
			nextEnd := nextRuneEnd(body, k+1)
			buf.WriteString(body[k:nextEnd])
			k = nextEnd
			continue
		}
		buf.WriteByte(body[k])
		k++
	}
	return buf.String()
}

func unescapePowerShellDouble(body string) string {
	if strings.IndexByte(body, '`') < 0 {
		return body
	}
	var buf strings.Builder
	buf.Grow(len(body))
	n := len(body)
	for k := 0; k < n; {
		if body[k] == '`' && k+1 < n {
			nxt := body[k+1]
			if nxt == '"' || nxt == '\'' || nxt == '`' {
				buf.WriteByte(nxt)
				k += 2
				continue
			}
			nextEnd := nextRuneEnd(body, k+1)
			buf.WriteString(body[k:nextEnd])
			k = nextEnd
			continue
		}
		buf.WriteByte(body[k])
		k++
	}
	return buf.String()
}

func unescapeDoubledQuote(body string, quote byte) string {
	if strings.IndexByte(body, quote) < 0 {
		return body
	}
	var buf strings.Builder
	buf.Grow(len(body))
	n := len(body)
	for k := 0; k < n; {
		if body[k] == quote && k+1 < n && body[k+1] == quote {
			buf.WriteByte(quote)
			k += 2
			continue
		}
		buf.WriteByte(body[k])
		k++
	}
	return buf.String()
}

func writeMaskedInterior(out *strings.Builder, segment string) {
	if !strings.ContainsRune(segment, '\n') {
		for k := 0; k < len(segment); k++ {
			out.WriteByte(' ')
		}
		return
	}
	for k := 0; k < len(segment); k++ {
		if segment[k] == '\n' {
			out.WriteByte('\n')
		} else {
			out.WriteByte(' ')
		}
	}
}

type quotedSpan struct {
	val   string
	start int
	end   int
}

// scanQuotedStrings is the single unified O(len(text)) string literal scanner shared by
// maskQuotedStrings and extractQuotedStrings so masking and extraction never desync on
// language-specific escapes, C++ digit separators, PowerShell backticks, doubled quotes,
// Lua long brackets, Rust raw/char literals, or unclosed quotes.
func scanQuotedStrings(text, style string, rawBacktickStrings, wantMask, wantExtract bool) (string, []quotedSpan) {
	var out strings.Builder
	if wantMask {
		out.Grow(len(text))
	}
	var strs []quotedSpan
	i := 0
	n := len(text)
	isRust := style == "rust_nested"
	isPS := style == "powershell"
	isLua := style == "double_dash_lua"
	isDoubled := style == "double_dash_sql" || style == "vb" || style == "cobol"
	isHash := style == "hash"
	noCloseDouble := -1
	noCloseSingle := -1
	noCloseBacktick := -1

	for i < n {
		ch := text[i]

		// Rust raw strings & byte char literals
		if isRust && (ch == 'r' || ch == 'b' || ch == 'c') {
			if bodyStart, bodyEnd, closeEnd, ok := matchRustRawStringSpan(text, i); ok {
				if wantMask {
					writeMaskedInterior(&out, text[i:closeEnd])
				}
				if wantExtract {
					strs = append(strs, quotedSpan{val: text[bodyStart:bodyEnd], start: i, end: closeEnd})
				}
				i = closeEnd
				continue
			}
			if ch == 'b' && i+1 < n && text[i+1] == '\'' && !prevIsIdentChar(text, i) {
				if charEnd, ok := MatchRustCharLiteral(text, i+1); ok {
					if wantMask {
						for k := i; k < charEnd; k++ {
							out.WriteByte(' ')
						}
					}
					i = charEnd
					continue
				}
			}
		}

		// Lua long-bracket strings [===[ ... ]===]
		if isLua && ch == '[' {
			if bodyStart, eqCount, ok := matchLuaLongBracket(text, i); ok {
				closeLen := 2 + eqCount
				relEnd := findByteThenRun(text[bodyStart:], ']', '=', eqCount, ']', true)
				if relEnd == -1 {
					if wantMask {
						out.WriteString(text[i:bodyStart])
						writeMaskedInterior(&out, text[bodyStart:])
					}
					if wantExtract {
						strs = append(strs, quotedSpan{val: text[bodyStart:], start: i, end: n})
					}
					break
				}
				end := bodyStart + relEnd
				if wantMask {
					out.WriteString(text[i:bodyStart])
					writeMaskedInterior(&out, text[bodyStart:end])
					out.WriteString(text[end : end+closeLen])
				}
				if wantExtract {
					strs = append(strs, quotedSpan{val: text[bodyStart:end], start: i, end: end + closeLen})
				}
				i = end + closeLen
				continue
			}
		}

		// Rust char literals (skip lifetimes like 'a)
		if isRust && ch == '\'' {
			if charEnd, ok := MatchRustCharLiteral(text, i); ok {
				if wantMask {
					out.WriteByte('\'')
					for k := i + 1; k < charEnd-1; k++ {
						out.WriteByte(' ')
					}
					out.WriteByte('\'')
				}
				i = charEnd
				continue
			}
			if wantMask {
				out.WriteByte(ch)
			}
			i++
			continue
		}

		// Double-quoted strings
		if ch == '"' {
			if !isDoubled && i < noCloseDouble {
				if wantMask {
					out.WriteByte(ch)
				}
				i++
				continue
			}
			j := i + 1
			closed := false
			for j < n {
				c := text[j]
				if c == '\n' {
					break
				}
				if isPS && c == '`' && j+1 < n && text[j+1] != '\n' {
					j = nextRuneEnd(text, j+1)
					continue
				}
				if isDoubled && c == '"' {
					if j+1 < n && text[j+1] == '"' {
						j += 2
						continue
					}
					closed = true
					break
				}
				if !isPS && !isDoubled && c == '\\' && j+1 < n && text[j+1] != '\n' {
					j = nextRuneEnd(text, j+1)
					continue
				}
				if c == '"' {
					closed = true
					break
				}
				j++
			}
			if closed {
				if wantMask {
					out.WriteByte('"')
					for k := i + 1; k < j; k++ {
						out.WriteByte(' ')
					}
					out.WriteByte('"')
				}
				if wantExtract {
					body := text[i+1 : j]
					switch {
					case isDoubled:
						strs = append(strs, quotedSpan{val: unescapeDoubledQuote(body, '"'), start: i, end: j + 1})
					case isPS:
						strs = append(strs, quotedSpan{val: unescapePowerShellDouble(body), start: i, end: j + 1})
					default:
						strs = append(strs, quotedSpan{val: unescapeBackslashQuotes(body), start: i, end: j + 1})
					}
				}
				i = j + 1
			} else {
				if !isDoubled && j > noCloseDouble {
					noCloseDouble = j
				}
				if wantMask {
					out.WriteByte(ch)
				}
				i++
			}
			continue
		}

		// Single-quoted strings (skip C++ digit separators like 1'000; VB ' is comment)
		if ch == '\'' && style != "vb" {
			if !isDoubled && !isPS && !isHash && !isLua {
				if prevIsAlnum(text, i) {
					if wantMask {
						out.WriteByte(ch)
					}
					i++
					continue
				}
			}
			if !(isDoubled || isPS) && i < noCloseSingle {
				if wantMask {
					out.WriteByte(ch)
				}
				i++
				continue
			}
			j := i + 1
			closed := false
			for j < n {
				c := text[j]
				if c == '\n' && style != "double_dash_sql" {
					break
				}
				if (isDoubled || isPS) && c == '\'' {
					if j+1 < n && text[j+1] == '\'' {
						j += 2
						continue
					}
					closed = true
					break
				}
				if !isDoubled && !isPS && !isHash && c == '\\' && j+1 < n && text[j+1] != '\n' {
					j = nextRuneEnd(text, j+1)
					continue
				}
				if c == '\'' {
					closed = true
					break
				}
				j++
			}
			if closed {
				if wantMask {
					out.WriteByte('\'')
					writeMaskedInterior(&out, text[i+1:j])
					out.WriteByte('\'')
				}
				if wantExtract {
					body := text[i+1 : j]
					switch {
					case isDoubled || isPS:
						strs = append(strs, quotedSpan{val: unescapeDoubledQuote(body, '\''), start: i, end: j + 1})
					case isHash:
						strs = append(strs, quotedSpan{val: body, start: i, end: j + 1})
					default:
						strs = append(strs, quotedSpan{val: unescapeBackslashQuotes(body), start: i, end: j + 1})
					}
				}
				i = j + 1
			} else {
				if !(isDoubled || isPS) && j > noCloseSingle {
					noCloseSingle = j
				}
				if wantMask {
					out.WriteByte(ch)
				}
				i++
			}
			continue
		}

		// Backtick template/raw strings (JS/TS/Go/hash; NOT PowerShell escape char)
		if ch == '`' && !isRust && !isPS && !isDoubled && !isLua {
			if i < noCloseBacktick {
				if wantMask {
					out.WriteByte(ch)
				}
				i++
				continue
			}
			j := i + 1
			closed := false
			for j < n {
				c := text[j]
				if !rawBacktickStrings && c == '\\' && j+1 < n {
					j = nextRuneEnd(text, j+1)
					continue
				}
				if c == '`' {
					closed = true
					break
				}
				j++
			}
			if closed {
				if wantMask {
					out.WriteByte('`')
					writeMaskedInterior(&out, text[i+1:j])
					out.WriteByte('`')
				}
				if wantExtract {
					body := text[i+1 : j]
					if rawBacktickStrings {
						strs = append(strs, quotedSpan{val: body, start: i, end: j + 1})
					} else {
						strs = append(strs, quotedSpan{val: unescapeBackslashQuotes(body), start: i, end: j + 1})
					}
				}
				i = j + 1
			} else {
				if j > noCloseBacktick {
					noCloseBacktick = j
				}
				if wantMask {
					out.WriteByte(ch)
				}
				i++
			}
			continue
		}

		if wantMask {
			out.WriteByte(ch)
		}
		i++
	}

	if wantMask {
		return out.String(), strs
	}
	return "", strs
}

func extractQuotedStringSpans(text, style string, rawBacktickStrings bool) []quotedSpan {
	_, spans := scanQuotedStrings(text, style, rawBacktickStrings, false, true)
	return spans
}

func extractQuotedStrings(text, style string, rawBacktickStrings bool) []string {
	spans := extractQuotedStringSpans(text, style, rawBacktickStrings)
	if len(spans) == 0 {
		return nil
	}
	strs := make([]string, len(spans))
	for i, sp := range spans {
		strs[i] = sp.val
	}
	return strs
}

// maskQuotedStrings replaces interiors of quoted string literals with spaces in O(len(text)) time.
// Preserves delimiters, newlines, and exact byte offsets so regex match spans on the masked string
// map 1:1 onto text.
func maskQuotedStrings(text, style string, rawBacktickStrings bool) string {
	masked, _ := scanQuotedStrings(text, style, rawBacktickStrings, true, false)
	return masked
}

func containsWhitespace(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func isSyntheticOrTempPrefix(seg string) bool {
	norm := strings.ToLower(strings.Trim(strings.ReplaceAll(strings.TrimSpace(seg), `\`, "/"), "/"))
	return norm == "tmp" || norm == "var/tmp" || hasSyntheticFixtureSegment(norm)
}

func isPathSegmentSafe(seg string) bool {
	if seg == "" || containsWhitespace(seg) {
		return false
	}
	return !strings.ContainsAny(seg, `'"?!:;()[]{}<>|*&`)
}

func extractDocRefsFromText(text, maskedText, style string, rawBacktickStrings bool, currentRelFile string) []string {
	var refs []string
	seen := make(map[string]bool)
	add := func(ref string) {
		if !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}

	const pathSeps = `/\`
	spans := extractQuotedStringSpans(text, style, rawBacktickStrings)

	for idx := 0; idx < len(spans); idx++ {
		s := spans[idx].val
		if isSyntheticOrTempPrefix(s) {
			for idx+1 < len(spans) {
				gap := strings.TrimSpace(text[spans[idx].end:spans[idx+1].start])
				if gap != "," && gap != "/" && gap != ") /" && gap != "+" && gap != "." && gap != ".." && gap != ").join(" && gap != ").joinpath(" {
					break
				}
				idx++
			}
			continue
		}
		if LooksLikeDocRef(s) {
			if !isSelfTestFileRef(s, currentRelFile) {
				add(s)
			}
			continue
		}
		a := strings.TrimSpace(s)
		if !isPathSegmentSafe(a) || idx+1 >= len(spans) {
			continue
		}
		b := strings.TrimSpace(spans[idx+1].val)
		if b == "" || containsWhitespace(b) {
			continue
		}
		if idx+2 < len(spans) && isPathSegmentSafe(b) && !LooksLikeDocRef(b) {
			c := strings.TrimSpace(spans[idx+2].val)
			if c != "" && !containsWhitespace(c) && (!LooksLikeDocRef(c) || isSelfTestFileRef(c, currentRelFile)) {
				joined3 := strings.TrimRight(a, pathSeps) + "/" + strings.Trim(b, pathSeps) + "/" + strings.TrimLeft(c, pathSeps)
				if LooksLikeDocRef(joined3) {
					if !isSelfTestFileRef(joined3, currentRelFile) {
						add(joined3)
					}
					idx += 2
					continue
				}
			}
		}
		if !LooksLikeDocRef(b) || isSelfTestFileRef(b, currentRelFile) {
			joined2 := strings.TrimRight(a, pathSeps) + "/" + strings.TrimLeft(b, pathSeps)
			if LooksLikeDocRef(joined2) {
				if !isSelfTestFileRef(joined2, currentRelFile) {
					add(joined2)
				}
				idx++
			}
		}
	}

	// Scan unquoted path tokens ONLY on quote-masked code text (excludes quoted English prose)
	unquotedSource := maskedText
	if unquotedSource == "" && text != "" {
		unquotedSource = maskQuotedStrings(text, style, rawBacktickStrings)
	}
	for _, tok := range unquotedTokenRE.FindAllString(unquotedSource, -1) {
		if strings.ContainsRune(tok, '.') && LooksLikeDocRefForFile(tok, currentRelFile) {
			add(tok)
		}
	}

	return refs
}

func findAssignmentSplitIndex(maskedLine string) (opStart, opEnd int, ok bool) {
	i := 0
	n := len(maskedLine)
	for i < n {
		ch := maskedLine[i]
		if ch == ':' && i+1 < n && maskedLine[i+1] == '=' {
			return i, i + 2, true
		}
		if ch == '<' && i+1 < n && maskedLine[i+1] == '-' {
			return i, i + 2, true
		}
		if ch == '=' {
			var prevCh, nextCh byte
			if i > 0 {
				prevCh = maskedLine[i-1]
			}
			if i+1 < n {
				nextCh = maskedLine[i+1]
			}
			if !compoundAssignPrev[prevCh] &&
				nextCh != '=' && nextCh != '>' &&
				!(prevCh == '[' && nextCh == '[') &&
				!(prevCh == ']' && nextCh == ']') {
				return i, i + 1, true
			}
		}
		i++
	}
	return 0, 0, false
}

func extractBinding(line, maskedLine string, spec DocReaderLangSpec, opStart, opEnd int, hasAssign bool) (varName, rhs, maskedRHS string, ok bool) {
	if spec.CommentStyle == "cobol" {
		if m := cobolValueRE.FindStringSubmatchIndex(maskedLine); m != nil {
			return maskedLine[m[2]:m[3]], line[m[4]:m[5]], maskedLine[m[4]:m[5]], true
		}
	}

	if !hasAssign {
		return "", "", "", false
	}
	lhs := maskedLine[:opStart]
	rhs = line[opEnd:]
	maskedRHS = maskedLine[opEnd:]
	if strings.ContainsAny(lhs, "(),") {
		return "", "", "", false
	}
	// Strip type annotations like `let doc: PathBuf`, `val doc: String`, or `let doc: &'a str`
	if colon := strings.IndexByte(lhs, ':'); colon >= 0 {
		lhs = lhs[:colon]
	}
	lhsStripped := strings.TrimSpace(lhs)
	if lhsStripped == "" {
		return "", "", "", false
	}
	tokens := identRE.FindAllString(lhsStripped, -1)
	if len(tokens) == 0 {
		return "", "", "", false
	}
	if nonBindingKeywords[strings.ToLower(tokens[0])] {
		return "", "", "", false
	}
	varName = tokens[len(tokens)-1]
	if varName == "_" || nonBindingKeywords[strings.ToLower(varName)] {
		return "", "", "", false
	}
	return varName, rhs, maskedRHS, true
}

func normalizeVar(name string, caseInsensitive bool) string {
	if caseInsensitive {
		return strings.ToLower(name)
	}
	return name
}

func extractInterpolationExprs(s string) []string {
	return interpolationExprRE.FindAllString(s, -1)
}

func hasInterpolationMarker(s string) bool {
	return strings.ContainsRune(s, '$') || strings.Contains(s, "#{") || strings.Contains(s, `\(`)
}

func forEachQuotedInterpolation(text string, spec DocReaderLangSpec, fn func(expr string) bool) bool {
	if !hasInterpolationMarker(text) {
		return false
	}
	for _, quotedVal := range extractQuotedStrings(text, spec.CommentStyle, spec.RawBacktickStrings) {
		if !hasInterpolationMarker(quotedVal) {
			continue
		}
		for _, expr := range extractInterpolationExprs(quotedVal) {
			if fn(expr) {
				return true
			}
		}
	}
	return false
}

func codeUsesTempAnchorOrVar(code string, spec DocReaderLangSpec, tempVars map[string]bool) bool {
	if spec.TempAnchorRE != nil && spec.TempAnchorRE.MatchString(code) {
		return true
	}
	if len(tempVars) > 0 {
		for _, tok := range identRE.FindAllString(code, -1) {
			if tempVars[normalizeVar(tok, spec.CaseInsensitive)] {
				return true
			}
		}
	}
	return false
}

func interpolationUsesTemp(text string, spec DocReaderLangSpec, tempVars map[string]bool) bool {
	return forEachQuotedInterpolation(text, spec, func(expr string) bool {
		return codeUsesTempAnchorOrVar(expr, spec, tempVars)
	})
}

func firstDocVarRef(text string, docVars map[string]string, caseInsensitive bool) (string, bool) {
	if len(docVars) == 0 {
		return "", false
	}
	for _, tok := range identRE.FindAllString(text, -1) {
		if ref, exists := docVars[normalizeVar(tok, caseInsensitive)]; exists {
			return ref, true
		}
	}
	return "", false
}

func allDocVarRefs(text string, docVars map[string]string, caseInsensitive bool) []string {
	if len(docVars) == 0 {
		return nil
	}
	var refs []string
	seen := make(map[string]bool)
	for _, tok := range identRE.FindAllString(text, -1) {
		if ref, exists := docVars[normalizeVar(tok, caseInsensitive)]; exists && !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	return refs
}

func textUsesTemp(text, maskedText string, spec DocReaderLangSpec, tempVars map[string]bool) bool {
	if universalTempPathRE.MatchString(text) {
		return true
	}
	codeText := maskedText
	if codeText == "" && text != "" {
		codeText = maskQuotedStrings(text, spec.CommentStyle, spec.RawBacktickStrings)
	}
	if codeUsesTempAnchorOrVar(codeText, spec, tempVars) {
		return true
	}
	return interpolationUsesTemp(text, spec, tempVars)
}

func scanTopLevelSemicolon(s string, start, end, step, parenDepth int) (pos, newParenDepth int, hitSemi bool) {
	if step == 0 || (step > 0 && start >= end) || (step < 0 && start <= end) {
		return end, parenDepth, false
	}
	openParen, closeParen := byte('('), byte(')')
	openBrack, closeBrack := byte('['), byte(']')
	openBrace, closeBrace := byte('{'), byte('}')
	if step < 0 {
		openParen, closeParen = closeParen, openParen
		openBrack, closeBrack = closeBrack, openBrack
		openBrace, closeBrace = closeBrace, openBrace
	}
	bracketDepth := 0
	braceDepth := 0
	for i := start; (step > 0 && i < end) || (step < 0 && i > end); i += step {
		switch s[i] {
		case openParen:
			parenDepth++
		case closeParen:
			if parenDepth > 0 {
				parenDepth--
			}
		case openBrack:
			bracketDepth++
		case closeBrack:
			if bracketDepth > 0 {
				bracketDepth--
			}
		case openBrace:
			braceDepth++
		case closeBrace:
			if braceDepth > 0 {
				braceDepth--
			}
		case ';':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				return i, 0, true
			}
		}
	}
	return end, parenDepth, false
}

func extendReadStatementWindow(lines []string, idx int, window, maskedWindow string, spec DocReaderLangSpec) (string, string) {
	openCount := strings.Count(maskedWindow, "(")
	closeCount := strings.Count(maskedWindow, ")")
	if openCount <= closeCount || idx+1 >= len(lines) {
		return window, maskedWindow
	}
	depth := openCount - closeCount
	parts := []string{window}
	maskedParts := []string{maskedWindow}
	for lookahead := idx + 1; lookahead < idx+3 && lookahead < len(lines); lookahead++ {
		nxt := lines[lookahead]
		maskedNxt := maskQuotedStrings(nxt, spec.CommentStyle, spec.RawBacktickStrings)
		nxtEnd, newDepth, hitSemi := scanTopLevelSemicolon(maskedNxt, 0, len(maskedNxt), 1, depth)
		parts = append(parts, nxt[:nxtEnd])
		maskedParts = append(maskedParts, maskedNxt[:nxtEnd])
		depth = newDepth
		if hitSemi || depth <= 0 {
			break
		}
	}
	return strings.Join(parts, " "), strings.Join(maskedParts, " ")
}

func resolveReadStatementRefs(
	window, maskedWindow string,
	spec DocReaderLangSpec,
	relFile string,
	tempVars map[string]bool,
	docVars map[string]string,
) []string {
	if textUsesTemp(window, maskedWindow, spec, tempVars) {
		return nil
	}
	refs := extractDocRefsFromText(window, maskedWindow, spec.CommentStyle, spec.RawBacktickStrings, relFile)
	if len(refs) > 0 || len(docVars) == 0 {
		return refs
	}
	refs = append(refs, allDocVarRefs(maskedWindow, docVars, spec.CaseInsensitive)...)
	if len(refs) > 0 {
		return refs
	}
	forEachQuotedInterpolation(window, spec, func(expr string) bool {
		if matched := allDocVarRefs(expr, docVars, spec.CaseInsensitive); len(matched) > 0 {
			refs = append(refs, matched...)
			return true
		}
		return false
	})
	return refs
}

func trackDocReaderBinding(
	rawVar, rhs, maskedRHS string,
	spec DocReaderLangSpec,
	relFile string,
	tempVars map[string]bool,
	docVars map[string]string,
) {
	varKey := normalizeVar(rawVar, spec.CaseInsensitive)
	if _, _, rhsIsRead := spec.findReadAPI(maskedRHS); rhsIsRead {
		delete(tempVars, varKey)
		delete(docVars, varKey)
		return
	}
	if textUsesTemp(rhs, maskedRHS, spec, tempVars) {
		tempVars[varKey] = true
		delete(docVars, varKey)
		return
	}
	if rhsRefs := extractDocRefsFromText(rhs, maskedRHS, spec.CommentStyle, spec.RawBacktickStrings, relFile); len(rhsRefs) > 0 {
		docVars[varKey] = rhsRefs[0]
		delete(tempVars, varKey)
		return
	}
	if copiedRef, ok := firstDocVarRef(maskedRHS, docVars, spec.CaseInsensitive); ok {
		docVars[varKey] = copiedRef
		delete(tempVars, varKey)
		return
	}
	delete(tempVars, varKey)
	delete(docVars, varKey)
}

type docReaderDedupKey struct {
	line int
	ref  string
}

type docReaderScanCtx struct {
	lines       []string
	spec        DocReaderLangSpec
	relFile     string
	testName    string
	tempVars    map[string]bool
	docVars     map[string]string
	seen        map[docReaderDedupKey]bool
	findings    []DocReaderFinding
	trackCustom func(stmt, maskedStmt string, opStart, opEnd int, hasAssign bool)
}

func (c *docReaderScanCtx) scanLine(line string, lineno, lineIdx int, allowExtend bool) {
	if strings.TrimSpace(line) == "" {
		return
	}
	maskedLine := maskQuotedStrings(line, c.spec.CommentStyle, c.spec.RawBacktickStrings)
	for pos := 0; pos < len(maskedLine); {
		stmtEnd, _, hitSemi := scanTopLevelSemicolon(maskedLine, pos, len(maskedLine), 1, 0)
		stmt := line[pos:stmtEnd]
		maskedStmt := maskedLine[pos:stmtEnd]
		pos = stmtEnd
		if hitSemi {
			pos++
		}
		if strings.TrimSpace(stmt) == "" {
			continue
		}

		opStart, opEnd, hasAssign := findAssignmentSplitIndex(maskedStmt)
		if apiStart, _, hasRead := c.spec.findReadAPI(maskedStmt); hasRead {
			winStart := 0
			if hasAssign && opStart <= apiStart {
				winStart = opEnd
			}
			window := stmt[winStart:]
			maskedWindow := maskedStmt[winStart:]
			if allowExtend && !hitSemi {
				window, maskedWindow = extendReadStatementWindow(c.lines, lineIdx, window, maskedWindow, c.spec)
			}
			for _, ref := range resolveReadStatementRefs(window, maskedWindow, c.spec, c.relFile, c.tempVars, c.docVars) {
				dk := docReaderDedupKey{line: lineno, ref: ref}
				if !c.seen[dk] {
					c.seen[dk] = true
					c.findings = append(c.findings, DocReaderFinding{
						File:     c.relFile,
						TestName: c.testName,
						Line:     lineno,
						DocRef:   ref,
						Language: c.spec.Language,
					})
				}
			}
		}

		if c.trackCustom != nil {
			c.trackCustom(stmt, maskedStmt, opStart, opEnd, hasAssign)
		} else if rawVar, rhs, maskedRHS, ok := extractBinding(stmt, maskedStmt, c.spec, opStart, opEnd, hasAssign); ok {
			trackDocReaderBinding(rawVar, rhs, maskedRHS, c.spec, c.relFile, c.tempVars, c.docVars)
		}
	}
}

// ScanLexerDocReadersSource scans in-memory source code of a file-I/O test file
// for repository Markdown doc reads according to spec.
func ScanLexerDocReadersSource(source, relFile string, spec DocReaderLangSpec) []DocReaderFinding {
	source = normalizeTestSource(source)
	stripped, err := StripCommentsPreservingLines(
		source,
		spec.CommentStyle,
		spec.NestedBlockComments,
		spec.RawBacktickStrings,
	)
	if err != nil {
		return nil
	}
	lines := strings.Split(stripped, "\n")
	sc := docReaderScanCtx{
		lines:    lines,
		spec:     spec,
		relFile:  relFile,
		testName: "<module>",
		tempVars: make(map[string]bool),
		docVars:  make(map[string]string),
		seen:     make(map[docReaderDedupKey]bool),
	}
	for idx, line := range lines {
		sc.scanLine(line, idx+1, idx, true)
	}
	return sc.findings
}

// ScanLexerDocReaders reads path safely (bounded, non-blocking, symlink-rejecting)
// and scans it for repository Markdown doc reads according to spec.
func ScanLexerDocReaders(path, relFile string, spec DocReaderLangSpec) ([]DocReaderFinding, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return nil, err
	}
	return ScanLexerDocReadersSource(source, relFile, spec), nil
}

// DocReaderSpecs maps all 25 lexer-scanned file-I/O languages to their declarative specs.
var DocReaderSpecs = map[string]DocReaderLangSpec{
	"Python": {
		Language:     "Python",
		CommentStyle: "hash",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:open|io\.open|codecs\.open)\s*\(|\.(?:read_text|read_bytes|open)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tmp_path|tmpdir|tmp_path_factory|temp_dir|tempdir|TemporaryDirectory|mkdtemp)\b`,
		),
	},
	"JS/TS/TSX": {
		Language:     "JS/TS/TSX",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:readFileSync|readFile|openSync|createReadStream` +
				`|readTextFileSync|readTextFile)\s*\(` +
				`|\b(?:fs|fsPromises|promises|Deno)\.open\s*\(` +
				`|\bBun\.file\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:mkdtemp(?:Sync)?|tmpdir|tmpDir|tempDir|temp_dir|tmp_dir|tmpPath|tmp_path)\b`,
		),
	},
	"Go": {
		Language:     "Go",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:os\.ReadFile|ioutil\.ReadFile|os\.Open|os\.OpenFile` +
				`|fs\.ReadFile|bufio\.NewScanner)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:TempDir|MkdirTemp|CreateTemp|TempFile|tmpDir|tempDir|tmp_dir|temp_dir)\b`,
		),
		RawBacktickStrings: true,
	},
	"Rust": {
		Language:     "Rust",
		CommentStyle: "rust_nested",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:fs::read_to_string|fs::read|File::open|OpenOptions::new` +
				`|BufReader::new|include_str!|include_bytes!)\s*(?:\(|\.)`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tempdir|TempDir|temp_dir|tmp_dir|NamedTempFile|TempPath|tempfile)\b`,
		),
		NestedBlockComments: true,
	},
	"Java": {
		Language:     "Java",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:Files\.readString|Files\.readAllBytes|Files\.readAllLines|Files\.lines` +
				`|Files\.newBufferedReader|Files\.newInputStream` +
				`|new\s+FileReader|new\s+FileInputStream|new\s+Scanner)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tempDir|tmpDir|temp_dir|tmp_dir|TempDir` +
				`|createTempDirectory|createTempFile|TemporaryFolder)\b`,
		),
	},
	"Kotlin": {
		Language:     "Kotlin",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:readText|readBytes|readLines|bufferedReader|inputStream` +
				`|Files\.readString|Files\.readAllBytes|Files\.readAllLines` +
				`|FileReader|FileInputStream)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tempDir|tmpDir|temp_dir|tmp_dir|TempDir|createTempDirectory|createTempFile)\b`,
		),
		NestedBlockComments: true,
	},
	"C#": {
		Language:     "C#",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:File\.ReadAllText(?:Async)?|File\.ReadAllLines(?:Async)?` +
				`|File\.ReadAllBytes(?:Async)?|File\.ReadLines|File\.OpenRead` +
				`|File\.OpenText|File\.Open|StreamReader|FileStream)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:GetTempPath|GetTempFileName|CreateTempSubdirectory` +
				`|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
	},
	"Swift": {
		Language:     "Swift",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:String\s*\(\s*contentsOf|Data\s*\(\s*contentsOf` +
				`|contentsOfFile|FileHandle\s*\(\s*forReading` +
				`|FileManager\.default\.contents\s*\()`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:temporaryDirectory|NSTemporaryDirectory|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
		NestedBlockComments: true,
	},
	"PHP": {
		Language:     "PHP",
		CommentStyle: "php",
		FindReadAPI:  findPHPReadAPI,
		TempAnchorRE: regexp.MustCompile(
			`\b(?:sys_get_temp_dir|tempnam|tmpfile|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
	},
	"Zig": {
		Language:     "Zig",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:readFileAlloc|readFile|openFile|openFileAbsolute)\s*\(|@embedFile\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tmpDir|tempDir|tmp_dir|temp_dir|testing\.tmpDir)\b`,
		),
	},
	"C/C++": {
		Language:     "C/C++",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:fopen|fopen_s|freopen|open)\s*\(` +
				`|\b(?:i?fstream|wi?fstream)\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*)?[({]`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:temp_directory_path|mkdtemp|mkstemp|tmpnam|tmpfile` +
				`|tmp_dir|temp_dir|tmpDir|tempDir)\b`,
		),
	},
	"Dart": {
		Language:     "Dart",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:readAsString(?:Sync)?|readAsLines(?:Sync)?|readAsBytes(?:Sync)?` +
				`|openRead|openSync|open)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:createTemp(?:Sync)?|systemTemp|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
	},
	"Gleam": {
		Language:     "Gleam",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:simplifile\.read|simplifile\.read_bits|file\.read)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:temp_dir|tmp_dir|tempDir|tmpDir|temporary)\b`,
		),
	},
	"Elixir": {
		Language:     "Elixir",
		CommentStyle: "hash",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:File\.read!|File\.read|File\.open!|File\.open|File\.stream!)\s*(?:\(|\s)`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:System\.tmp_dir!?|tmp_dir|temp_dir)\b`,
		),
	},
	"Scala": {
		Language:     "Scala",
		CommentStyle: "c_style",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:Source\.fromFile|Files\.readString|Files\.readAllBytes|Files\.readAllLines` +
				`|os\.read|os\.read\.lines|FileReader|FileInputStream)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:createTempDirectory|createTempFile|tempDir|tmpDir|temp_dir|tmp_dir|os\.temp\.dir)\b`,
		),
	},
	"Ruby": {
		Language:     "Ruby",
		CommentStyle: "hash",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:File\.read|File\.readlines|File\.open|File\.foreach|IO\.read|IO\.readlines` +
				`|Pathname\.new)\s*(?:\(|\s)|\.(?:read|readlines|binread)\b`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:Dir\.mktmpdir|Tempfile|tmpdir|tmp_dir|temp_dir|tempdir)\b`,
		),
	},
	"Lua": {
		Language:     "Lua",
		CommentStyle: "double_dash_lua",
		ReadAPIRE:    regexp.MustCompile(`\b(?:io\.open|io\.lines|io\.input)\s*\(`),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:os\.tmpname|tmp_dir|temp_dir|tmpDir|tempDir|tmpdir)\b`,
		),
	},
	"Perl": {
		Language:     "Perl",
		CommentStyle: "hash",
		FindReadAPI:  findPerlReadAPI,
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tempdir|tempfile|File::Temp|tmp_dir|temp_dir|tmpdir)\b`,
		),
	},
	"Bats": {
		Language:     "Bats",
		CommentStyle: "hash",
		ReadAPIRE: regexp.MustCompile(
			`(?:(?:^|[;|&(\s])(?:cat|head|tail|grep|egrep|fgrep|rg|awk|sed|wc|source)\s+` +
				`|\$\(\s*<|(?:^|[;|&(\s])<\s+)`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:BATS_TEST_TMPDIR|BATS_FILE_TMPDIR|BATS_RUN_TMPDIR|BATS_TMPDIR` +
				`|TMPDIR|mktemp|tmp_dir|temp_dir)\b`,
		),
	},
	"PowerShell": {
		Language:     "PowerShell",
		CommentStyle: "powershell",
		FindReadAPI:  findPowerShellReadAPI,
		TempAnchorRE: regexp.MustCompile(
			`(?i)\b(?:GetTempPath|New-TemporaryFile|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
		CaseInsensitive: true,
	},
	"R": {
		Language:     "R",
		CommentStyle: "hash",
		ReadAPIRE: regexp.MustCompile(
			`\b(?:readLines|readChar|readBin|read\.table|read\.csv|read\.delim` +
				`|read_file|read_lines|scan|file)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`\b(?:tempdir|tempfile|local_tempdir|tmp_dir|temp_dir|tmpDir|tempDir)\b`,
		),
	},
	"VB.NET": {
		Language:     "VB.NET",
		CommentStyle: "vb",
		ReadAPIRE: regexp.MustCompile(
			`(?i)\b(?:File\.ReadAllText(?:Async)?|File\.ReadAllLines(?:Async)?` +
				`|File\.ReadAllBytes(?:Async)?|File\.ReadLines|File\.OpenRead` +
				`|File\.OpenText|File\.Open|StreamReader|FileStream|ReadAllText)\s*\(`,
		),
		TempAnchorRE: regexp.MustCompile(
			`(?i)\b(?:GetTempPath|GetTempFileName|CreateTempSubdirectory` +
				`|tempDir|tmpDir|temp_dir|tmp_dir)\b`,
		),
		CaseInsensitive: true,
	},
	"SQL": {
		Language:        "SQL",
		CommentStyle:    "double_dash_sql",
		FindReadAPI:     findSQLReadAPI,
		TempAnchorRE:    regexp.MustCompile(`(?i)\b(?:tmp_dir|temp_dir|tmpDir|tempDir)\b`),
		CaseInsensitive: true,
	},
	"COBOL": {
		Language:        "COBOL",
		CommentStyle:    "cobol",
		ReadAPIRE:       regexp.MustCompile(`(?i)\b(?:ASSIGN\s+TO|OPEN\s+INPUT|OPEN\s+I-O)\b`),
		TempAnchorRE:    regexp.MustCompile(`(?i)\b(?:TMP-DIR|TEMP-DIR|TMP_DIR|TEMP_DIR|TMPDIR)\b`),
		CaseInsensitive: true,
	},
	"Terraform/OpenTofu": {
		Language:     "Terraform/OpenTofu",
		CommentStyle: "hcl",
		ReadAPIRE:    regexp.MustCompile(`\b(?:file|filebase64|templatefile|fileset)\s*\(`),
		TempAnchorRE: regexp.MustCompile(`\b(?:tmp_dir|temp_dir|tmpDir|tempDir|tmpdir)\b`),
	},
}

// ScanSourceForDocReaders scans in-memory source code for langName and returns
// all detected repository Markdown doc-reader findings. Returns nil for unknown
// or non-lexer languages.
func ScanSourceForDocReaders(source, langName, relFile string) []DocReaderFinding {
	spec, ok := DocReaderSpecs[langName]
	if !ok {
		return nil
	}
	return ScanLexerDocReadersSource(source, relFile, spec)
}

// CheckFileForDocReaders reads path safely (bounded, non-blocking, symlink-rejecting)
// and scans it for repository Markdown doc reads using langName's lexer spec.
func CheckFileForDocReaders(path, langName, relFile string) ([]DocReaderFinding, error) {
	spec, ok := DocReaderSpecs[langName]
	if !ok {
		return nil, fmt.Errorf("unsupported doc-reader language: %q", langName)
	}
	return ScanLexerDocReaders(path, relFile, spec)
}

// MakeLexerDocReaderChecker returns a bound LanguageAdapter.CheckDocReaders
// function for langName.
func MakeLexerDocReaderChecker(langName string) func(path, relFile string) ([]DocReaderFinding, error) {
	spec, ok := DocReaderSpecs[langName]
	if !ok {
		return func(_, _ string) ([]DocReaderFinding, error) {
			return nil, fmt.Errorf("unsupported doc-reader language: %q", langName)
		}
	}
	return func(path, relFile string) ([]DocReaderFinding, error) {
		return ScanLexerDocReaders(path, relFile, spec)
	}
}
