package testparsers

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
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
	phpReadAPIRE       = regexp.MustCompile(`\b(?:file_get_contents|fopen|readfile|file|SplFileObject)\s*\(`)
	perlReadAPIRE      = regexp.MustCompile(`\b(?:open|sysopen|read_file|slurp)\s*(?:\(|\s)|\bpath\s*\(|\bPath::Tiny->`)
	psReadAPIRE        = regexp.MustCompile(`(?i)(\b(?:Get-Content|Import-Csv|Import-Clixml|Select-String|File::ReadAllText|File::ReadAllLines|File::ReadAllBytes)\b)|(\[(?:System\.)?IO\.File\]::Read(?:AllText|AllLines|AllBytes)\b)|((?:^|[;|&({=])\s*(?:gc|cat|type)\s+)`)
	sqlSimpleReadAPIRE = regexp.MustCompile(`(?i)\b(?:pg_read_file|pg_read_binary_file|LOAD_FILE|OPENROWSET|BULK\s+INSERT)\b`)
	sqlCopyTokenRE     = regexp.MustCompile(`(?i)\b(?:COPY|FROM)\b|;`)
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
	findAllReadAPI      func(maskedLine string) [][2]int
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

func (s DocReaderLangSpec) findAllReadAPIs(maskedLine string) [][2]int {
	if s.findAllReadAPI != nil {
		return s.findAllReadAPI(maskedLine)
	}
	if s.FindReadAPI != nil {
		var spans [][2]int
		offset := 0
		for offset < len(maskedLine) {
			relStart, relEnd, ok := s.FindReadAPI(maskedLine[offset:])
			if !ok {
				break
			}
			start := offset + relStart
			end := offset + relEnd
			spans = append(spans, [2]int{start, end})
			if end <= start {
				offset = start + 1
			} else {
				offset = end
			}
		}
		return spans
	}
	if s.ReadAPIRE == nil {
		return nil
	}
	locs := s.ReadAPIRE.FindAllStringIndex(maskedLine, -1)
	if len(locs) == 0 {
		return nil
	}
	spans := make([][2]int, len(locs))
	for i, loc := range locs {
		spans[i] = [2]int{loc[0], loc[1]}
	}
	return spans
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

func containsDotDotSegment(p string) bool {
	if !strings.Contains(p, "..") {
		return false
	}
	s := strings.TrimSpace(p)
	n := len(s)
	segStart := 0
	for i := 0; i <= n; i++ {
		if i == n || s[i] == '/' || s[i] == '\\' {
			if i-segStart == 2 && s[segStart] == '.' && s[segStart+1] == '.' {
				return true
			}
			segStart = i + 1
		}
	}
	return false
}

func splitPSDriveTempPrefix(s string) (prefix, rest string, ok bool) {
	const (
		testDrive    = "testdrive:"
		testRegistry = "testregistry:"
	)
	if len(s) >= len(testDrive) && strings.EqualFold(s[:len(testDrive)], testDrive) {
		return s[:len(testDrive)], s[len(testDrive):], true
	}
	if len(s) >= len(testRegistry) && strings.EqualFold(s[:len(testRegistry)], testRegistry) {
		return s[:len(testRegistry)], s[len(testRegistry):], true
	}
	return "", "", false
}

// cleanRefPath lexically cleans a slash-normalized path via path.Clean while
// preserving PowerShell temp drive prefixes (TestDrive:/TestRegistry:) and
// Windows drive prefixes (e.g. "C:/").
func cleanRefPath(normalized string) string {
	if prefix, rest, ok := splitPSDriveTempPrefix(normalized); ok {
		if rest == "" {
			return normalized
		}
		return prefix + path.Clean(rest)
	}
	if len(normalized) >= 2 && isASCIIAlpha(normalized[0]) && normalized[1] == ':' {
		rest := normalized[2:]
		if rest == "" {
			return normalized
		}
		return normalized[:2] + path.Clean(rest)
	}
	return path.Clean(normalized)
}

func pathHasEscapingDotDotFromTempOrFixture(rawLower string) bool {
	if !strings.Contains(rawLower, "..") {
		return false
	}
	isAbs := strings.HasPrefix(rawLower, "/")
	inExempt := false
	depth := 0
	rootDepth := 0
	firstIsVar := false
	n := len(rawLower)
	segStart := 0
	for i := 0; i <= n; i++ {
		if i < n && rawLower[i] != '/' {
			continue
		}
		seg := rawLower[segStart:i]
		segStart = i + 1
		switch seg {
		case "", ".":
			continue
		case "..":
			if inExempt {
				depth--
				if depth < 0 {
					return true
				}
			} else if isAbs && rootDepth > 0 {
				rootDepth--
				if rootDepth == 0 {
					firstIsVar = false
				}
			}
			continue
		}
		if inExempt {
			depth++
			continue
		}
		if seg == "testdata" || seg == "fixtures" || seg == "__fixtures__" {
			inExempt = true
			depth = 0
			continue
		}
		if isAbs && rootDepth == 0 && seg == "tmp" {
			inExempt = true
			depth = 0
			continue
		}
		if isAbs && rootDepth == 1 && firstIsVar && seg == "tmp" {
			inExempt = true
			depth = 0
			continue
		}
		if isAbs && rootDepth == 0 {
			firstIsVar = seg == "var"
		}
		rootDepth++
	}
	return false
}

func isSyntheticOrTempExemptPath(value string) bool {
	normalized := strings.TrimSpace(strings.ReplaceAll(value, `\`, "/"))
	if normalized == "" {
		return false
	}
	rawLower := strings.ToLower(normalized)
	if _, rest, ok := splitPSDriveTempPrefix(rawLower); ok {
		return !containsDotDotSegment(rest)
	}
	if pathHasEscapingDotDotFromTempOrFixture(rawLower) {
		return false
	}
	cleanedLower := strings.ToLower(cleanRefPath(normalized))
	if cleanedLower == "/tmp" || strings.HasPrefix(cleanedLower, "/tmp/") ||
		cleanedLower == "/var/tmp" || strings.HasPrefix(cleanedLower, "/var/tmp/") {
		return true
	}
	return hasSyntheticFixtureSegment(cleanedLower)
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
	refClean := cleanRefPath(refNorm)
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
	cleaned := cleanRefPath(normalized)
	matchPath := cleaned
	if _, rest, ok := splitPSDriveTempPrefix(cleaned); ok {
		matchPath = rest
	} else if len(normalized) > 2 && isASCIIAlpha(normalized[0]) && normalized[1] == ':' {
		rawRest := normalized[2:]
		if strings.HasPrefix(rawRest, "/") || strings.HasPrefix(rawRest, "../") || strings.HasPrefix(rawRest, "./") || containsDotDotSegment(rawRest) {
			matchPath = cleaned[2:]
		}
	}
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

func isSyntheticOrTempPrefixSegment(seg string) bool {
	if containsDotDotSegment(seg) {
		return false
	}
	norm := strings.ToLower(strings.Trim(strings.ReplaceAll(strings.TrimSpace(seg), `\`, "/"), "/"))
	if norm == "" {
		return false
	}
	if norm == "tmp" || norm == "var/tmp" {
		return true
	}
	return hasSyntheticFixtureSegment(norm)
}

func isContiguousPathJoinGap(gap string) bool {
	trimmed := strings.TrimSpace(gap)
	switch trimmed {
	case ",", "/", "+", ".", "..", ").join(", ").joinpath(":
		return true
	}
	return false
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

	// Suppress segments strictly within contiguous path-join arguments following
	// synthetic fixture or temp directory prefixes (e.g. filepath.Join("testdata", "other_test.go")).
	// Stop suppressing immediately on call/statement boundaries or any ".." traversal token.
	suppressedIdx := make([]bool, len(spans))
	for idx := 0; idx < len(spans); idx++ {
		if !isSyntheticOrTempPrefixSegment(spans[idx].val) {
			continue
		}
		suppressedIdx[idx] = true
		for k := idx + 1; k < len(spans) && k <= idx+3; k++ {
			gap := text[spans[k-1].end:spans[k].start]
			if !isContiguousPathJoinGap(gap) {
				break
			}
			tok := strings.TrimSpace(spans[k].val)
			if tok == "" || containsWhitespace(tok) || tok == ".." || containsDotDotSegment(tok) {
				break
			}
			suppressedIdx[k] = true
		}
	}

	for idx := 0; idx < len(spans); idx++ {
		if suppressedIdx[idx] {
			continue
		}
		s := spans[idx].val
		if LooksLikeDocRef(s) {
			if !isSelfTestFileRef(s, currentRelFile) {
				add(s)
			}
			continue
		}
		a := strings.TrimSpace(s)
		if !isPathSegmentSafe(a) || idx+1 >= len(spans) || suppressedIdx[idx+1] {
			continue
		}
		b := strings.TrimSpace(spans[idx+1].val)
		if b == "" || containsWhitespace(b) {
			continue
		}
		if idx+2 < len(spans) && !suppressedIdx[idx+2] && isPathSegmentSafe(b) && !LooksLikeDocRef(b) {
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

// extractInterpolationExprs extracts ${...}, $ident, #{...}, and \(...) interpolation
// expressions from a quoted string in guaranteed O(len(s)) time with zero backtracking.
func extractInterpolationExprs(s string) []string {
	var exprs []string
	n := len(s)
	noCloseBrace := -1
	noCloseParen := -1

	for i := 0; i < n; {
		ch := s[i]
		// ${...}
		if ch == '$' && i+1 < n && s[i+1] == '{' {
			if i >= noCloseBrace {
				j := i + 2
				found := false
				hitOpener := false
				for j < n {
					c := s[j]
					if c == '\n' {
						break
					}
					if c == '}' {
						found = true
						break
					}
					if c == '$' && j+1 < n && s[j+1] == '{' {
						hitOpener = true
						break
					}
					j++
				}
				if found && j > i+2 {
					exprs = append(exprs, s[i:j+1])
					i = j + 1
					continue
				}
				if !found && !hitOpener && j > noCloseBrace {
					noCloseBrace = j
				}
			}
			i++
			continue
		}

		// $ident
		if ch == '$' && i+1 < n && (isASCIIAlpha(s[i+1]) || s[i+1] == '_') {
			j := i + 2
			for j < n && (isASCIIAlnum(s[j]) || s[j] == '_') {
				j++
			}
			exprs = append(exprs, s[i:j])
			i = j
			continue
		}

		// #{...}
		if ch == '#' && i+1 < n && s[i+1] == '{' {
			if i >= noCloseBrace {
				j := i + 2
				found := false
				hitOpener := false
				for j < n {
					c := s[j]
					if c == '\n' {
						break
					}
					if c == '}' {
						found = true
						break
					}
					if c == '#' && j+1 < n && s[j+1] == '{' {
						hitOpener = true
						break
					}
					j++
				}
				if found && j > i+2 {
					exprs = append(exprs, s[i:j+1])
					i = j + 1
					continue
				}
				if !found && !hitOpener && j > noCloseBrace {
					noCloseBrace = j
				}
			}
			i++
			continue
		}

		// \(...)
		if ch == '\\' && i+1 < n && s[i+1] == '(' {
			if i >= noCloseParen {
				j := i + 2
				found := false
				hitOpener := false
				for j < n {
					c := s[j]
					if c == '\n' {
						break
					}
					if c == ')' {
						found = true
						break
					}
					if c == '\\' && j+1 < n && s[j+1] == '(' {
						hitOpener = true
						break
					}
					j++
				}
				if found && j > i+2 {
					exprs = append(exprs, s[i:j+1])
					i = j + 1
					continue
				}
				if !found && !hitOpener && j > noCloseParen {
					noCloseParen = j
				}
			}
			i++
			continue
		}

		i++
	}
	return exprs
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

// lastTempMatchOffset returns the highest byte offset in text where a temp path,
// temp anchor, or temp variable starts, -1 if none exists, or -2 if an interpolated
// string literal contains a temp reference (signaling exact per-call evaluation).
func lastTempMatchOffset(text, maskedText string, spec DocReaderLangSpec, tempVars map[string]bool) int {
	if interpolationUsesTemp(text, spec, tempVars) {
		return -2
	}
	last := findTempPathMatchOffset(text, spec.CommentStyle, spec.RawBacktickStrings, true)
	codeText := maskedText
	if codeText == "" && text != "" {
		codeText = maskQuotedStrings(text, spec.CommentStyle, spec.RawBacktickStrings)
	}
	if spec.TempAnchorRE != nil {
		for _, loc := range spec.TempAnchorRE.FindAllStringIndex(codeText, -1) {
			if loc[0] > last {
				last = loc[0]
			}
		}
	}
	if len(tempVars) > 0 {
		for _, loc := range identRE.FindAllStringIndex(codeText, -1) {
			if tempVars[normalizeVar(codeText[loc[0]:loc[1]], spec.CaseInsensitive)] && loc[0] > last {
				last = loc[0]
			}
		}
	}
	return last
}

func extractTempPathTokenSpan(text string, matchStart, matchEnd int) (prefixStart, tokEnd int, ok bool) {
	if matchStart < 0 || matchEnd > len(text) || matchStart >= matchEnd {
		return 0, 0, false
	}
	prefixStart = matchStart
	switch text[prefixStart] {
	case ' ', '\t', '\r', '\n', '\v', '\f', '"', '\'', '`', '(', '=', ',':
		prefixStart++
	}
	if prefixStart >= len(text) {
		return 0, 0, false
	}
	tokEnd = matchEnd
	for tokEnd < len(text) {
		ch := text[tokEnd]
		// Stop on every universalTempPathRE leading delimiter (including '(' and '=')
		// and explicit ASCII whitespace (never unicode.IsSpace on raw bytes, so UTF-8
		// continuation bytes 0x85/0xA0 cannot split multi-byte runes) so token spans
		// stay pairwise-disjoint O(N).
		if ch == '"' || ch == '\'' || ch == '`' || ch == '(' || ch == ')' || ch == '[' ||
			ch == ']' || ch == '}' || ch == '=' || ch == ',' || ch == ';' || ch == '<' ||
			ch == '>' || ch == '|' || ch == '&' ||
			ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f' {
			break
		}
		tokEnd++
	}
	return prefixStart, tokEnd, true
}

func isASCIIAlnumOrUnderscore(b byte) bool {
	return isASCIIAlnum(b) || b == '_'
}

// hasDotDotOutsideRangesAndSpreads reports whether s contains a standalone ".."
// traversal token in strictly O(len(s)) time with zero allocations, ignoring
// 3+ dot spreads/variadics ("...") and identifier/numeric ranges ("0..5", "0..",
// "..5", "foo..bar").
func hasDotDotOutsideRangesAndSpreads(s string) bool {
	if !strings.Contains(s, "..") {
		return false
	}
	n := len(s)
	for i := 0; i+1 < n; {
		if s[i] == '.' && s[i+1] == '.' {
			j := i + 2
			for j < n && s[j] == '.' {
				j++
			}
			if j-i == 2 {
				prevAlnum := i > 0 && isASCIIAlnumOrUnderscore(s[i-1])
				nextAlnum := j < n && isASCIIAlnumOrUnderscore(s[j])
				if !prevAlnum && !nextAlnum {
					return true
				}
			}
			i = j
			continue
		}
		i++
	}
	return false
}

func hasPotentialDotDotTraversal(text, commentStyle string, rawBacktickStrings bool) bool {
	if !strings.Contains(text, "..") {
		return false
	}
	if commentStyle == "double_dash_lua" {
		for _, sp := range extractQuotedStringSpans(text, commentStyle, rawBacktickStrings) {
			if hasDotDotOutsideRangesAndSpreads(sp.val) {
				return true
			}
		}
		return false
	}
	return hasDotDotOutsideRangesAndSpreads(text)
}

func findTempPathMatchOffset(text, commentStyle string, rawBacktickStrings, wantLast bool) int {
	locs := universalTempPathRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return -1
	}
	if hasPotentialDotDotTraversal(text, commentStyle, rawBacktickStrings) {
		return -1
	}
	start, end, step := 0, len(locs), 1
	if wantLast {
		start, end, step = len(locs)-1, -1, -1
	}
	for i := start; i != end; i += step {
		prefixStart, tokEnd, ok := extractTempPathTokenSpan(text, locs[i][0], locs[i][1])
		if ok && isSyntheticOrTempExemptPath(text[prefixStart:tokEnd]) {
			return locs[i][0]
		}
	}
	return -1
}

func textUsesTemp(text, maskedText string, spec DocReaderLangSpec, tempVars map[string]bool) bool {
	if findTempPathMatchOffset(text, spec.CommentStyle, spec.RawBacktickStrings, false) >= 0 {
		return true
	}
	codeText := maskedText
	if codeText == "" && text != "" {
		codeText = maskQuotedStrings(text, spec.CommentStyle, spec.RawBacktickStrings)
	}
	if codeUsesTempAnchorOrVar(codeText, spec, tempVars) {
		return true
	}
	// Also inspect explicit string interpolation expressions (e.g. $dir, ${var.tmp_dir}, #{tmpdir})
	return interpolationUsesTemp(text, spec, tempVars)
}

func findCallStart(maskedLine string, apiStart, minStart int) int {
	pos := apiStart
	if minStart > pos {
		pos = minStart
	}
	if pos < len(maskedLine) && maskedLine[pos] == '.' {
		// already at leading dot
	} else {
		scan := pos
		for scan > minStart {
			r, sz := utf8.DecodeLastRuneInString(maskedLine[:scan])
			if !unicode.IsSpace(r) {
				break
			}
			scan -= sz
		}
		if scan <= minStart || maskedLine[scan-1] != '.' {
			return pos
		}
		pos = scan
	}

	for pos > minStart {
		b := maskedLine[pos-1]
		if b < utf8.RuneSelf {
			if isASCIIAlnum(b) || b == '_' || b == '.' || b == '?' || b == '!' {
				pos--
				continue
			}
			if b == ')' || b == ']' {
				closeCh := b
				var openCh byte = '('
				if closeCh == ']' {
					openCh = '['
				}
				depth := 1
				j := pos - 2
				for j >= minStart && depth > 0 {
					c := maskedLine[j]
					if c == closeCh {
						depth++
					} else if c == openCh {
						depth--
					}
					j--
				}
				if depth == 0 {
					pos = j + 1
					continue
				}
				break
			}
			break
		}
		r, sz := utf8.DecodeLastRuneInString(maskedLine[:pos])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			pos -= sz
			continue
		}
		break
	}
	return pos
}

type callStartIndex struct {
	minStart   int
	chainStart []int
}

// buildCallStartIndex precomputes receiver-chain start offsets over maskedLine[minStart:stmtEnd]
// in a single linear O(L) pass using independent `(` and `[` stacks so multi-call statements
// resolve findCallStart with bit-for-bit parity in O(1) per span.
func buildCallStartIndex(maskedLine string, minStart, stmtEnd int) callStartIndex {
	if minStart > stmtEnd {
		minStart = stmtEnd
	}
	s := maskedLine[minStart:stmtEnd]
	n := len(s)
	matchOpen := make([]int, n)
	for i := range matchOpen {
		matchOpen[i] = -1
	}
	var parenStack []int
	var brackStack []int
	for i := 0; i < n; i++ {
		switch s[i] {
		case '(':
			parenStack = append(parenStack, i)
		case ')':
			if l := len(parenStack); l > 0 {
				matchOpen[i] = parenStack[l-1]
				parenStack = parenStack[:l-1]
			}
		case '[':
			brackStack = append(brackStack, i)
		case ']':
			if l := len(brackStack); l > 0 {
				matchOpen[i] = brackStack[l-1]
				brackStack = brackStack[:l-1]
			}
		}
	}

	chainStart := make([]int, n+1)
	chainStart[0] = 0
	for k := 1; k <= n; k++ {
		b := s[k-1]
		if b < utf8.RuneSelf {
			if isASCIIAlnum(b) || b == '_' || b == '.' || b == '?' || b == '!' {
				chainStart[k] = chainStart[k-1]
				continue
			}
			if b == ')' || b == ']' {
				if openIdx := matchOpen[k-1]; openIdx >= 0 {
					chainStart[k] = chainStart[openIdx]
					continue
				}
			}
			chainStart[k] = k
			continue
		}
		r, sz := utf8.DecodeLastRuneInString(s[:k])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			chainStart[k] = chainStart[k-sz]
		} else {
			chainStart[k] = k
		}
	}
	return callStartIndex{
		minStart:   minStart,
		chainStart: chainStart,
	}
}

func (idx callStartIndex) resolve(maskedLine string, apiStart int) int {
	pos := apiStart
	if idx.minStart > pos {
		pos = idx.minStart
	}
	if pos < len(maskedLine) && maskedLine[pos] == '.' {
		// already at leading dot
	} else {
		scan := pos
		for scan > idx.minStart {
			r, sz := utf8.DecodeLastRuneInString(maskedLine[:scan])
			if !unicode.IsSpace(r) {
				break
			}
			scan -= sz
		}
		if scan <= idx.minStart || maskedLine[scan-1] != '.' {
			return pos
		}
		pos = scan
	}
	rel := pos - idx.minStart
	if rel < 0 {
		return idx.minStart
	}
	if rel >= len(idx.chainStart) {
		return findCallStart(maskedLine, apiStart, idx.minStart)
	}
	return idx.minStart + idx.chainStart[rel]
}

const maxReadCallsPerDocReaderStmt = 16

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

func findStatementStart(maskedLine string, minStart, apiStart int) int {
	if pos, _, hit := scanTopLevelSemicolon(maskedLine, apiStart-1, minStart-1, -1, 0); hit {
		return pos + 1
	}
	return minStart
}

func findStatementEnd(maskedLine string, start int) int {
	pos, _, _ := scanTopLevelSemicolon(maskedLine, start, len(maskedLine), 1, 0)
	return pos
}

func scanContinuationStmtEnd(maskedNxt string, parenDepth int) (end int, newParenDepth int, hitSemi bool) {
	return scanTopLevelSemicolon(maskedNxt, 0, len(maskedNxt), 1, parenDepth)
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

	tempVars := make(map[string]bool)
	docVars := make(map[string]string)
	var findings []DocReaderFinding
	type dedupKey struct {
		line int
		ref  string
	}
	seen := make(map[dedupKey]bool)

	total := len(lines)
	for idx, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}

		maskedLine := maskQuotedStrings(line, spec.CommentStyle, spec.RawBacktickStrings)
		opStart, opEnd, hasAssign := findAssignmentSplitIndex(maskedLine)
		rawVar, rhs, maskedRHS, hasBinding := extractBinding(line, maskedLine, spec, opStart, opEnd, hasAssign)

		// 1. Check ALL file-reading APIs on the line FIRST against pre-assignment
		//    tempVars/docVars (and up to 2 continuation lines if parens stay open),
		//    bounding each call's window to its enclosing statement (stopping at the
		//    next top-level `;` when parens/brackets/braces are balanced) so
		//    self-shadowing like `let doc = read_to_string(doc)` sees the prior
		//    binding and multi-statement lines cannot hide or cross-suppress reads.
		prevStmtEnd := -1
		stmtStart := 0
		sameStmtCalls := 0
		stmtHasAssign := false
		stmtOpStart := 0
		stmtOpEnd := 0
		stmtLastTemp := -1
		stmtSingleLineEmptyFrom := -1
		stmtCallLookups := 0
		hasCallIdx := false
		var callIdx callStartIndex
		for _, span := range spec.findAllReadAPIs(maskedLine) {
			apiStart, apiEnd := span[0], span[1]
			for apiStart < apiEnd && maskedLine[apiStart] == ';' {
				apiStart++
			}
			if apiStart >= len(maskedLine) {
				continue
			}
			var stmtEnd int
			if prevStmtEnd >= 0 && apiStart < prevStmtEnd {
				stmtEnd = prevStmtEnd
			} else {
				if prevStmtEnd >= 0 {
					stmtStart = prevStmtEnd
					if stmtStart < len(maskedLine) && maskedLine[stmtStart] == ';' {
						stmtStart++
					}
				}
				stmtStart = findStatementStart(maskedLine, stmtStart, apiStart)
				stmtEnd = findStatementEnd(maskedLine, apiStart)
				prevStmtEnd = stmtEnd
				sameStmtCalls = 0
				stmtSingleLineEmptyFrom = -1
				stmtCallLookups = 0
				hasCallIdx = false
				stmtOpStart, stmtOpEnd, stmtHasAssign = findAssignmentSplitIndex(maskedLine[stmtStart:stmtEnd])
				stmtLastTemp = lastTempMatchOffset(line[stmtStart:stmtEnd], maskedLine[stmtStart:stmtEnd], spec, tempVars)
			}
			if sameStmtCalls >= maxReadCallsPerDocReaderStmt {
				continue
			}
			minStart := stmtStart
			if stmtHasAssign && stmtStart+stmtOpStart <= apiStart {
				minStart = stmtStart + stmtOpEnd
			}
			effectiveStart := apiStart
			if minStart > effectiveStart {
				effectiveStart = minStart
			}
			// Since callStart <= effectiveStart, a temp match at or after effectiveStart
			// guarantees the call window contains that temp reference without resolving callStart.
			if stmtLastTemp >= 0 && effectiveStart-stmtStart <= stmtLastTemp {
				continue
			}

			var callStart int
			if hasCallIdx && callIdx.minStart == minStart {
				callStart = callIdx.resolve(maskedLine, apiStart)
			} else if stmtCallLookups == 0 {
				stmtCallLookups = 1
				callStart = findCallStart(maskedLine, apiStart, minStart)
			} else {
				callIdx = buildCallStartIndex(maskedLine, minStart, stmtEnd)
				hasCallIdx = true
				callStart = callIdx.resolve(maskedLine, apiStart)
			}

			// If the single-line statement slice from callStart already contains a temp
			// anchor/path/var, appending continuation lines cannot remove it.
			if stmtLastTemp >= 0 && callStart-stmtStart <= stmtLastTemp {
				continue
			}

			sameStmtCalls++

			window := line[callStart:stmtEnd]
			maskedWindow := maskedLine[callStart:stmtEnd]
			extended := false
			if stmtEnd == len(maskedLine) && idx+1 < total {
				openCount := strings.Count(maskedWindow, "(")
				closeCount := strings.Count(maskedWindow, ")")
				if openCount > closeCount {
					extended = true
					depth := openCount - closeCount
					parts := []string{window}
					maskedParts := []string{maskedWindow}
					for lookahead := idx + 1; lookahead < idx+3 && lookahead < total; lookahead++ {
						nxt := lines[lookahead]
						maskedNxt := maskQuotedStrings(nxt, spec.CommentStyle, spec.RawBacktickStrings)
						nxtEnd, newDepth, hitSemi := scanContinuationStmtEnd(maskedNxt, depth)
						parts = append(parts, nxt[:nxtEnd])
						maskedParts = append(maskedParts, maskedNxt[:nxtEnd])
						depth = newDepth
						if hitSemi || depth <= 0 {
							break
						}
					}
					window = strings.Join(parts, " ")
					maskedWindow = strings.Join(maskedParts, " ")
				}
			}

			usesTemp := false
			if extended || stmtLastTemp == -2 {
				usesTemp = textUsesTemp(window, maskedWindow, spec, tempVars)
			}

			if !usesTemp {
				if !extended && stmtSingleLineEmptyFrom >= 0 && callStart >= stmtSingleLineEmptyFrom {
					continue
				}
				matchedRefs := extractDocRefsFromText(window, maskedWindow, spec.CommentStyle, spec.RawBacktickStrings, relFile)
				if len(matchedRefs) == 0 && len(docVars) > 0 {
					if ref, ok := firstDocVarRef(maskedWindow, docVars, spec.CaseInsensitive); ok {
						matchedRefs = append(matchedRefs, ref)
					} else {
						forEachQuotedInterpolation(window, spec, func(expr string) bool {
							if ref, ok := firstDocVarRef(expr, docVars, spec.CaseInsensitive); ok {
								matchedRefs = append(matchedRefs, ref)
								return true
							}
							return false
						})
					}
				}
				if len(matchedRefs) == 0 && !extended &&
					(stmtSingleLineEmptyFrom < 0 || callStart < stmtSingleLineEmptyFrom) {
					stmtSingleLineEmptyFrom = callStart
				}

				lineno := idx + 1
				for _, ref := range matchedRefs {
					dk := dedupKey{line: lineno, ref: ref}
					if !seen[dk] {
						seen[dk] = true
						findings = append(findings, DocReaderFinding{
							File:     relFile,
							TestName: "<module>",
							Line:     lineno,
							DocRef:   ref,
							Language: spec.Language,
						})
					}
				}
			}
		}

		// 2. Track variable bindings (temp-anchored vars vs repo-doc vars) for subsequent lines
		if hasBinding {
			varKey := normalizeVar(rawVar, spec.CaseInsensitive)
			if _, _, rhsIsRead := spec.findReadAPI(maskedRHS); rhsIsRead {
				// File-read output is content/status, never a temp-dir or doc-path anchor
				delete(tempVars, varKey)
				delete(docVars, varKey)
			} else if textUsesTemp(rhs, maskedRHS, spec, tempVars) {
				tempVars[varKey] = true
				delete(docVars, varKey)
			} else {
				rhsRefs := extractDocRefsFromText(rhs, maskedRHS, spec.CommentStyle, spec.RawBacktickStrings, relFile)
				if len(rhsRefs) > 0 {
					docVars[varKey] = rhsRefs[0]
					delete(tempVars, varKey)
				} else {
					// Check if RHS copies an existing doc var (code identifiers only)
					if copiedRef, foundCopied := firstDocVarRef(maskedRHS, docVars, spec.CaseInsensitive); foundCopied {
						docVars[varKey] = copiedRef
						delete(tempVars, varKey)
					} else {
						delete(tempVars, varKey)
						delete(docVars, varKey)
					}
				}
			}
		}
	}

	return findings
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

// DocReaderSpecs maps all 24 lexer-scanned file-I/O languages to their declarative specs.
var DocReaderSpecs = map[string]DocReaderLangSpec{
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
		Language:       "PHP",
		CommentStyle:   "php",
		FindReadAPI:    findPHPReadAPI,
		findAllReadAPI: findAllPHPReadAPIs,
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
		Language:       "Perl",
		CommentStyle:   "hash",
		FindReadAPI:    findPerlReadAPI,
		findAllReadAPI: findAllPerlReadAPIs,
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
		Language:       "PowerShell",
		CommentStyle:   "powershell",
		FindReadAPI:    findPowerShellReadAPI,
		findAllReadAPI: findAllPowerShellReadAPIs,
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
		findAllReadAPI:  findAllSQLReadAPIs,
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
