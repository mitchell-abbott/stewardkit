package testparsers

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	helmTestFileRE    = regexp.MustCompile(`(?i)_test\.ya?ml$`)
	helmBlockHeaderRE = regexp.MustCompile(`^([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?(?:[ \t]+(?:#.*)?)?$`)
	helmYAMLPrefixRE  = regexp.MustCompile(`^(?:![^\s,\[\]{}]*|&[^\s,\[\]{}]+)(?:[ \t]+|$)`)
)

var helmYAMLSimpleEscapes = map[byte]byte{
	'0':  0,
	'a':  '\a',
	'b':  '\b',
	't':  '\t',
	'\t': '\t',
	'n':  '\n',
	'v':  '\v',
	'f':  '\f',
	'r':  '\r',
	'e':  0x1b,
	' ':  ' ',
	'"':  '"',
	'/':  '/',
	'\\': '\\',
}

type helmRawEntry struct {
	docIdx int
	title  string
}

// IsHelmTestFile reports whether path matches Helm unittest naming
// (*_test.yaml, *_test.yml, case-insensitive).
func IsHelmTestFile(path, relPosix string) bool {
	_ = relPosix
	return helmTestFileRE.MatchString(filepath.Base(path))
}

func helmSplitLines(source string) []string {
	if source == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(source, "\n")
	rawLines := strings.Split(trimmed, "\n")
	for i, ln := range rawLines {
		rawLines[i] = strings.TrimRight(ln, "\r")
	}
	return rawLines
}

func helmIndentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

func helmIsBlankOrComment(line string) bool {
	stripped := strings.TrimLeft(line, " \t")
	return stripped == "" || strings.HasPrefix(stripped, "#")
}

func helmIsDocMarker(line string) bool {
	if len(line) >= 3 && (line[:3] == "---" || line[:3] == "...") {
		return len(line) == 3 || line[3] == ' ' || line[3] == '\t'
	}
	return false
}

func helmStripYAMLComment(text string) string {
	for idx := 0; idx < len(text); idx++ {
		if text[idx] == '#' && (idx == 0 || text[idx-1] == ' ' || text[idx-1] == '\t') {
			return strings.TrimRight(text[:idx], " \t")
		}
	}
	return strings.TrimRight(text, " \t")
}

func helmStripYAMLPrefixes(text string) string {
	s := strings.TrimLeft(text, " \t")
	for s != "" {
		loc := helmYAMLPrefixRE.FindStringIndex(s)
		if loc == nil {
			break
		}
		s = strings.TrimLeft(s[loc[1]:], " \t")
	}
	return s
}

func helmParseBlockScalarHeader(text string) (byte, int, bool) {
	s := helmStripYAMLPrefixes(text)
	if s == "" || (s[0] != '|' && s[0] != '>') {
		return 0, -1, false
	}
	m := helmBlockHeaderRE.FindStringSubmatch(s)
	if m == nil {
		return 0, -1, false
	}
	style := m[1][0]
	indentStr := m[3]
	if indentStr == "" {
		indentStr = m[4]
	}
	if indentStr == "" {
		return style, -1, true
	}
	v, err := strconv.Atoi(indentStr)
	if err != nil {
		return style, -1, true
	}
	return style, v, true
}

func helmConsumeBlockScalar(lines []string, startIdx, parentIndent, explicitIndent int) (int, []string) {
	total := len(lines)
	minIndent := -1
	if explicitIndent >= 0 {
		minIndent = parentIndent + explicitIndent
	}
	var bodyLines []string
	j := startIdx

	for j < total {
		raw := lines[j]
		if helmIsDocMarker(raw) {
			break
		}
		if strings.Trim(raw, " \t") == "" {
			bodyLines = append(bodyLines, "")
			j++
			continue
		}
		ind := helmIndentOf(raw)
		if minIndent == -1 {
			if ind <= parentIndent {
				break
			}
			minIndent = ind
		} else if ind < minIndent {
			break
		}
		bodyLines = append(bodyLines, raw[minIndent:])
		j++
	}

	return j, bodyLines
}

func helmDecodeYAMLHex(text string, start, width int) (rune, int, bool) {
	end := start + width
	if end > len(text) {
		return 0, 0, false
	}
	hexDigits := text[start:end]
	for k := 0; k < len(hexDigits); k++ {
		if !isHexByte(hexDigits[k]) {
			return 0, 0, false
		}
	}
	cp, err := strconv.ParseUint(hexDigits, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	if cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
		return 0, 0, false
	}
	return rune(cp), end, true
}

func helmLastRuneIsSpace(s string) bool {
	if s == "" {
		return false
	}
	last := s[len(s)-1]
	if last < utf8.RuneSelf {
		return isASCIISpace(last)
	}
	r, _ := utf8.DecodeLastRuneInString(s)
	return unicode.IsSpace(r)
}

func helmConsumeDoubleQuotedScalar(lines []string, lineIdx int, text string) (string, int) {
	total := len(lines)
	curIdx := lineIdx
	cur := text
	j := 1
	var out strings.Builder

	for {
		n := len(cur)
		for j < n {
			c := cur[j]
			if c == '"' {
				return out.String(), curIdx + 1
			}
			if c == '\\' {
				if j+1 >= n {
					// Escaped line break: join directly with next line's stripped leading whitespace
					if curIdx+1 < total {
						if helmIsDocMarker(lines[curIdx+1]) {
							return out.String(), curIdx + 1
						}
						curIdx++
						cur = strings.TrimLeft(lines[curIdx], " \t")
						j = 0
						n = len(cur)
						continue
					}
					return out.String(), curIdx + 1
				}
				nxt := cur[j+1]
				if repl, ok := helmYAMLSimpleEscapes[nxt]; ok {
					out.WriteByte(repl)
					j += 2
					continue
				}
				if nxt == 'x' {
					if r, nextJ, ok := helmDecodeYAMLHex(cur, j+2, 2); ok {
						out.WriteRune(r)
						j = nextJ
						continue
					}
				}
				if nxt == 'u' {
					if r, nextJ, ok := helmDecodeYAMLHex(cur, j+2, 4); ok {
						out.WriteRune(r)
						j = nextJ
						continue
					}
				}
				if nxt == 'U' {
					if r, nextJ, ok := helmDecodeYAMLHex(cur, j+2, 8); ok {
						out.WriteRune(r)
						j = nextJ
						continue
					}
				}
				if nxt < utf8.RuneSelf {
					out.WriteByte(nxt)
					j += 2
				} else {
					r, sz := utf8.DecodeRuneInString(cur[j+1:])
					out.WriteRune(r)
					j += 1 + sz
				}
				continue
			}
			out.WriteByte(c)
			j++
		}

		// Reached end of physical line without closing `"` -> fold newline into space
		if curIdx+1 >= total {
			return out.String(), curIdx + 1
		}
		curIdx++
		if helmIsDocMarker(lines[curIdx]) {
			return out.String(), curIdx
		}
		nxtLine := strings.TrimLeft(lines[curIdx], " \t")
		if out.Len() > 0 && !helmLastRuneIsSpace(out.String()) {
			out.WriteByte(' ')
		}
		cur = nxtLine
		j = 0
	}
}

func helmConsumeSingleQuotedScalar(lines []string, lineIdx int, text string) (string, int) {
	total := len(lines)
	curIdx := lineIdx
	cur := text
	j := 1
	var out strings.Builder

	for {
		n := len(cur)
		for j < n {
			c := cur[j]
			if c == '\'' {
				if j+1 < n && cur[j+1] == '\'' {
					out.WriteByte('\'')
					j += 2
					continue
				}
				return out.String(), curIdx + 1
			}
			out.WriteByte(c)
			j++
		}

		if curIdx+1 >= total {
			return out.String(), curIdx + 1
		}
		curIdx++
		if helmIsDocMarker(lines[curIdx]) {
			return out.String(), curIdx
		}
		nxtLine := strings.TrimLeft(lines[curIdx], " \t")
		if out.Len() > 0 && !helmLastRuneIsSpace(out.String()) {
			out.WriteByte(' ')
		}
		cur = nxtLine
		j = 0
	}
}

func helmCollectFlowCollection(lines []string, lineIdx int, text string) (string, int) {
	total := len(lines)
	curIdx := lineIdx
	cur := text
	depth := 0
	var inQuote byte
	var chunks []string

	for curIdx < total {
		n := len(cur)
		j := 0
		for j < n {
			c := cur[j]
			if inQuote == '"' {
				if c == '\\' && j+1 < n {
					j = nextRuneEnd(cur, j+1)
					continue
				}
				if c == '"' {
					inQuote = 0
				}
				j++
				continue
			}
			if inQuote == '\'' {
				if c == '\'' {
					if j+1 < n && cur[j+1] == '\'' {
						j += 2
						continue
					}
					inQuote = 0
				}
				j++
				continue
			}
			if c == '#' && (j == 0 || cur[j-1] == ' ' || cur[j-1] == '\t') {
				break
			}
			if (c == '"' || c == '\'') &&
				(j == 0 || cur[j-1] == ' ' || cur[j-1] == '\t' || cur[j-1] == '{' || cur[j-1] == '[' || cur[j-1] == ',' || cur[j-1] == ':') {
				inQuote = c
				j++
				continue
			}
			if c == '{' || c == '[' {
				depth++
			} else if c == '}' || c == ']' {
				depth--
				if depth <= 0 {
					chunks = append(chunks, cur[:j+1])
					return strings.Join(chunks, "\n"), curIdx + 1
				}
			}
			j++
		}
		chunks = append(chunks, cur[:j])
		curIdx++
		if curIdx >= total || helmIsDocMarker(lines[curIdx]) {
			return strings.Join(chunks, "\n"), curIdx
		}
		cur = lines[curIdx]
	}
	return strings.Join(chunks, "\n"), curIdx
}

func helmConsumeFlowCollection(lines []string, lineIdx int, text string) int {
	_, nextIdx := helmCollectFlowCollection(lines, lineIdx, text)
	return nextIdx
}

func helmSkipFlowWSAndComments(text string, pos int) int {
	n := len(text)
	for pos < n {
		ch := text[pos]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			pos++
			continue
		}
		if ch == '#' && (pos == 0 || text[pos-1] == ' ' || text[pos-1] == '\t' || text[pos-1] == '\n' || text[pos-1] == '\r') {
			rel := strings.IndexByte(text[pos+1:], '\n')
			if rel == -1 {
				return n
			}
			pos = pos + 1 + rel + 1
			continue
		}
		break
	}
	return pos
}

func helmSkipFlowPrefixes(text string, pos int) int {
	n := len(text)
	for {
		pos = helmSkipFlowWSAndComments(text, pos)
		if pos >= n || (text[pos] != '!' && text[pos] != '&') {
			return pos
		}
		j := pos + 1
		for j < n {
			c := text[j]
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '[' || c == ']' || c == '{' || c == '}' {
				break
			}
			j++
		}
		if text[pos] == '&' && j == pos+1 {
			return pos
		}
		pos = j
	}
}

func helmScanFlowDoubleQuoted(text string, start int) (string, int) {
	n := len(text)
	j := start + 1
	var out strings.Builder
	for j < n {
		c := text[j]
		if c == '"' {
			return out.String(), j + 1
		}
		if c == '\\' {
			if j+1 >= n {
				return out.String(), n
			}
			nxt := text[j+1]
			if nxt == '\n' {
				j += 2
				for j < n && (text[j] == ' ' || text[j] == '\t') {
					j++
				}
				continue
			}
			if repl, ok := helmYAMLSimpleEscapes[nxt]; ok {
				out.WriteByte(repl)
				j += 2
				continue
			}
			if nxt == 'x' {
				if r, nextJ, ok := helmDecodeYAMLHex(text, j+2, 2); ok {
					out.WriteRune(r)
					j = nextJ
					continue
				}
			}
			if nxt == 'u' {
				if r, nextJ, ok := helmDecodeYAMLHex(text, j+2, 4); ok {
					out.WriteRune(r)
					j = nextJ
					continue
				}
			}
			if nxt == 'U' {
				if r, nextJ, ok := helmDecodeYAMLHex(text, j+2, 8); ok {
					out.WriteRune(r)
					j = nextJ
					continue
				}
			}
			if nxt < utf8.RuneSelf {
				out.WriteByte(nxt)
				j += 2
			} else {
				r, sz := utf8.DecodeRuneInString(text[j+1:])
				out.WriteRune(r)
				j += 1 + sz
			}
			continue
		}
		if c == '\n' {
			j++
			for j < n && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			if out.Len() > 0 && !helmLastRuneIsSpace(out.String()) {
				out.WriteByte(' ')
			}
			continue
		}
		out.WriteByte(c)
		j++
	}
	return out.String(), n
}

func helmScanFlowSingleQuoted(text string, start int) (string, int) {
	n := len(text)
	j := start + 1
	var out strings.Builder
	for j < n {
		c := text[j]
		if c == '\'' {
			if j+1 < n && text[j+1] == '\'' {
				out.WriteByte('\'')
				j += 2
				continue
			}
			return out.String(), j + 1
		}
		if c == '\n' {
			j++
			for j < n && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			if out.Len() > 0 && !helmLastRuneIsSpace(out.String()) {
				out.WriteByte(' ')
			}
			continue
		}
		out.WriteByte(c)
		j++
	}
	return out.String(), n
}

func helmSkipNestedFlowCollection(text string, start int) int {
	n := len(text)
	j := start
	depth := 0
	var inQuote byte
	for j < n {
		c := text[j]
		if inQuote == '"' {
			if c == '\\' && j+1 < n {
				j = nextRuneEnd(text, j+1)
				continue
			}
			if c == '"' {
				inQuote = 0
			}
			j++
			continue
		}
		if inQuote == '\'' {
			if c == '\'' {
				if j+1 < n && text[j+1] == '\'' {
					j += 2
					continue
				}
				inQuote = 0
			}
			j++
			continue
		}
		if c == '#' && (j == 0 || text[j-1] == ' ' || text[j-1] == '\t' || text[j-1] == '\n' || text[j-1] == '\r') {
			rel := strings.IndexByte(text[j+1:], '\n')
			if rel == -1 {
				return n
			}
			j = j + 1 + rel + 1
			continue
		}
		if (c == '"' || c == '\'') &&
			(j == 0 || text[j-1] == ' ' || text[j-1] == '\t' || text[j-1] == '\n' || text[j-1] == '\r' || text[j-1] == '{' || text[j-1] == '[' || text[j-1] == ',' || text[j-1] == ':') {
			inQuote = c
			j++
			continue
		}
		if c == '{' || c == '[' {
			depth++
		} else if c == '}' || c == ']' {
			depth--
			if depth <= 0 {
				return j + 1
			}
		}
		j++
	}
	return n
}

func helmIsFlowIndicator(b byte) bool {
	return b == ',' || b == '{' || b == '}' || b == '[' || b == ']'
}

func helmIsFlowColonFollower(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || helmIsFlowIndicator(b)
}

func helmScanFlowPlain(text string, start int, stopOnColon bool) (string, int) {
	n := len(text)
	j := start
	for j < n {
		c := text[j]
		if helmIsFlowIndicator(c) {
			break
		}
		if stopOnColon && c == ':' && (j+1 == n || helmIsFlowColonFollower(text[j+1])) {
			break
		}
		if c == '#' && j > start && (text[j-1] == ' ' || text[j-1] == '\t' || text[j-1] == '\n' || text[j-1] == '\r') {
			break
		}
		j++
	}
	raw := strings.Trim(text[start:j], " \t\r\n")
	if strings.ContainsRune(raw, '\n') {
		var parts []string
		for _, part := range helmSplitLines(raw) {
			trimmed := strings.Trim(part, " \t\r")
			if trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
		raw = strings.Join(parts, " ")
	}
	return raw, j
}

func helmExtractItFromFlowMapping(text string, start int) (string, int) {
	n := len(text)
	if start >= n || text[start] != '{' {
		return "", start
	}
	pos := start + 1
	foundIt := ""

	for pos < n {
		pos = helmSkipFlowWSAndComments(text, pos)
		if pos >= n {
			break
		}
		if text[pos] == '}' {
			return foundIt, pos + 1
		}
		if text[pos] == ',' {
			pos++
			continue
		}

		prevPos := pos
		pos = helmSkipFlowPrefixes(text, pos)
		if pos >= n || text[pos] == ',' || text[pos] == '}' {
			continue
		}

		// Parse mapping key
		key := ""
		hasKey := false
		switch text[pos] {
		case '"':
			key, pos = helmScanFlowDoubleQuoted(text, pos)
			hasKey = true
		case '\'':
			key, pos = helmScanFlowSingleQuoted(text, pos)
			hasKey = true
		case '{', '[':
			pos = helmSkipNestedFlowCollection(text, pos)
		default:
			key, pos = helmScanFlowPlain(text, pos, true)
			hasKey = true
		}

		pos = helmSkipFlowWSAndComments(text, pos)
		if pos < n && text[pos] == ':' {
			pos++
			pos = helmSkipFlowPrefixes(text, pos)
			if pos >= n || text[pos] == ',' || text[pos] == '}' {
				continue
			}
			if hasKey && key == "it" {
				var val string
				switch text[pos] {
				case '"':
					val, pos = helmScanFlowDoubleQuoted(text, pos)
				case '\'':
					val, pos = helmScanFlowSingleQuoted(text, pos)
				case '{', '[':
					pos = helmSkipNestedFlowCollection(text, pos)
					val = ""
				default:
					val, pos = helmScanFlowPlain(text, pos, false)
				}
				if val != "" {
					foundIt = val
				}
			} else {
				switch text[pos] {
				case '"':
					_, pos = helmScanFlowDoubleQuoted(text, pos)
				case '\'':
					_, pos = helmScanFlowSingleQuoted(text, pos)
				case '{', '[':
					pos = helmSkipNestedFlowCollection(text, pos)
				default:
					_, pos = helmScanFlowPlain(text, pos, false)
				}
			}
			continue
		}

		if pos == prevPos {
			pos++
		}
	}

	return foundIt, n
}

func helmExtractFlowTestsSequence(text string) []string {
	n := len(text)
	if n == 0 || text[0] != '[' {
		return nil
	}
	pos := 1
	var titles []string

	for pos < n {
		pos = helmSkipFlowWSAndComments(text, pos)
		if pos >= n || text[pos] == ']' {
			break
		}
		if text[pos] == ',' {
			pos++
			continue
		}

		prevPos := pos
		pos = helmSkipFlowPrefixes(text, pos)
		if pos >= n || text[pos] == ',' || text[pos] == ']' {
			continue
		}

		switch text[pos] {
		case '{':
			var itVal string
			itVal, pos = helmExtractItFromFlowMapping(text, pos)
			if itVal != "" {
				titles = append(titles, itVal)
			}
			continue
		case '[':
			pos = helmSkipNestedFlowCollection(text, pos)
			continue
		case '"':
			_, pos = helmScanFlowDoubleQuoted(text, pos)
			continue
		case '\'':
			_, pos = helmScanFlowSingleQuoted(text, pos)
			continue
		}
		_, pos = helmScanFlowPlain(text, pos, false)
		if pos == prevPos {
			pos++
		}
	}

	return titles
}

func helmSkipValueMultilineOrBlock(lines []string, lineIdx int, rawValue string, parentIndent int) int {
	if _, explicitIndent, ok := helmParseBlockScalarHeader(rawValue); ok {
		nextIdx, _ := helmConsumeBlockScalar(lines, lineIdx+1, parentIndent, explicitIndent)
		return nextIdx
	}
	s := helmStripYAMLPrefixes(rawValue)
	if strings.HasPrefix(s, `"`) {
		_, nextIdx := helmConsumeDoubleQuotedScalar(lines, lineIdx, s)
		return nextIdx
	}
	if strings.HasPrefix(s, `'`) {
		_, nextIdx := helmConsumeSingleQuotedScalar(lines, lineIdx, s)
		return nextIdx
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return helmConsumeFlowCollection(lines, lineIdx, s)
	}
	return lineIdx + 1
}

func helmIsSeqItem(content string) bool {
	return content == "-" || (len(content) >= 2 && content[0] == '-' && (content[1] == ' ' || content[1] == '\t'))
}

func helmSplitYAMLMapping(content string) (string, string, bool) {
	if content == "" {
		return "", "", false
	}
	first := content[0]
	if first == '{' || first == '[' || first == '#' || first == '?' || first == '*' || first == '!' || first == '&' {
		return "", "", false
	}
	if first == '-' && (len(content) == 1 || content[1] == ' ' || content[1] == '\t') {
		return "", "", false
	}

	// Double-quoted key `"it": value`
	if first == '"' {
		j := 1
		var out strings.Builder
		n := len(content)
		for j < n {
			c := content[j]
			if c == '\\' && j+1 < n {
				if content[j+1] < utf8.RuneSelf {
					out.WriteByte(content[j+1])
					j += 2
				} else {
					r, sz := utf8.DecodeRuneInString(content[j+1:])
					out.WriteRune(r)
					j += 1 + sz
				}
				continue
			}
			if c == '"' {
				rest := strings.TrimLeft(content[j+1:], " \t")
				if strings.HasPrefix(rest, ":") && (len(rest) == 1 || rest[1] == ' ' || rest[1] == '\t') {
					return out.String(), rest[1:], true
				}
				return "", "", false
			}
			out.WriteByte(c)
			j++
		}
		return "", "", false
	}

	// Single-quoted key `'it': value`
	if first == '\'' {
		j := 1
		var out strings.Builder
		n := len(content)
		for j < n {
			c := content[j]
			if c == '\'' {
				if j+1 < n && content[j+1] == '\'' {
					out.WriteByte('\'')
					j += 2
					continue
				}
				rest := strings.TrimLeft(content[j+1:], " \t")
				if strings.HasPrefix(rest, ":") && (len(rest) == 1 || rest[1] == ' ' || rest[1] == '\t') {
					return out.String(), rest[1:], true
				}
				return "", "", false
			}
			out.WriteByte(c)
			j++
		}
		return "", "", false
	}

	// Plain unquoted key `key: value`
	n := len(content)
	for idx := 0; idx < n; idx++ {
		ch := content[idx]
		if ch == '#' && idx > 0 && (content[idx-1] == ' ' || content[idx-1] == '\t') {
			return "", "", false
		}
		if ch == ':' && (idx+1 == n || content[idx+1] == ' ' || content[idx+1] == '\t') {
			key := strings.Trim(content[:idx], " \t")
			if key == "" {
				return "", "", false
			}
			return key, content[idx+1:], true
		}
	}
	return "", "", false
}

func helmParseYAMLScalar(lines []string, lineIdx int, rawValue string, parentIndent int) (string, int) {
	curIdx := lineIdx
	curRaw := rawValue

	for {
		if _, explicitIndent, ok := helmParseBlockScalarHeader(curRaw); ok {
			nextIdx, bodyLines := helmConsumeBlockScalar(lines, curIdx+1, parentIndent, explicitIndent)
			var parts []string
			for _, ln := range bodyLines {
				trimmed := strings.TrimSpace(ln)
				if trimmed != "" {
					parts = append(parts, trimmed)
				}
			}
			return strings.Join(parts, " "), nextIdx
		}

		s := helmStripYAMLPrefixes(curRaw)
		if strings.HasPrefix(s, `"`) {
			val, nextIdx := helmConsumeDoubleQuotedScalar(lines, curIdx, s)
			return val, nextIdx
		}
		if strings.HasPrefix(s, `'`) {
			val, nextIdx := helmConsumeSingleQuotedScalar(lines, curIdx, s)
			return val, nextIdx
		}

		plain := helmStripYAMLComment(s)
		if plain != "" {
			parts := []string{plain}
			j := curIdx + 1
			for j < len(lines) {
				nxt := lines[j]
				if helmIsDocMarker(nxt) || helmIsBlankOrComment(nxt) {
					break
				}
				if helmIndentOf(nxt) <= parentIndent {
					break
				}
				cont := helmStripYAMLComment(strings.TrimLeft(nxt, " \t"))
				if cont == "" {
					break
				}
				parts = append(parts, cont)
				j++
			}
			return strings.Join(parts, " "), j
		}

		// Empty value on the same line: scalar may start on the next more-indented line (`it:\n  "value"`)
		j := curIdx + 1
		for j < len(lines) && helmIsBlankOrComment(lines[j]) && !helmIsDocMarker(lines[j]) {
			j++
		}
		if j < len(lines) && !helmIsDocMarker(lines[j]) && helmIndentOf(lines[j]) > parentIndent {
			nxtContent := strings.TrimLeft(lines[j], " \t")
			if _, _, isMap := helmSplitYAMLMapping(nxtContent); !helmIsSeqItem(nxtContent) && !isMap {
				curIdx = j
				curRaw = nxtContent
				continue
			}
		}

		return "", curIdx + 1
	}
}

func helmSkipYAMLLine(lines []string, idx int, content string, indent int) int {
	if helmIsSeqItem(content) {
		afterDash := content[1:]
		trimmedAfter := strings.TrimLeft(afterDash, " \t")
		if _, rawVal, ok := helmSplitYAMLMapping(trimmedAfter); ok {
			nestedCol := indent + 1 + (len(afterDash) - len(trimmedAfter))
			return helmSkipValueMultilineOrBlock(lines, idx, rawVal, nestedCol)
		}
		return helmSkipValueMultilineOrBlock(lines, idx, trimmedAfter, indent)
	}

	if _, rawVal, ok := helmSplitYAMLMapping(content); ok {
		return helmSkipValueMultilineOrBlock(lines, idx, rawVal, indent)
	}

	return helmSkipValueMultilineOrBlock(lines, idx, content, indent)
}

// DiscoverHelmTestsSource extracts helm-unittest tests[].it names (with multi-doc
// suite duplicate disambiguation) from YAML source text.
func DiscoverHelmTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	lines := helmSplitLines(source)
	total := len(lines)

	docIdx := 0
	docSuites := make(map[int]string)
	var rawEntries []helmRawEntry

	inTests := false
	testsSeqIndent := -1
	itemKeyIndent := -1

	idx := 0
	for idx < total {
		rawLine := lines[idx]

		// Top-level YAML document separator `---` or `...`
		if helmIsDocMarker(rawLine) {
			docIdx++
			inTests = false
			testsSeqIndent = -1
			itemKeyIndent = -1
			idx++
			continue
		}

		if helmIsBlankOrComment(rawLine) {
			idx++
			continue
		}

		indent := helmIndentOf(rawLine)
		content := rawLine[indent:]

		// Top-level (indent == 0) handling
		if indent == 0 {
			if inTests && helmIsSeqItem(content) && (testsSeqIndent == -1 || testsSeqIndent == 0) {
				// Zero-indented sequence item under `tests:` — fall through to `if inTests`
			} else {
				inTests = false
				testsSeqIndent = -1
				itemKeyIndent = -1

				if key, rawVal, ok := helmSplitYAMLMapping(content); ok {
					if key == "suite" {
						var suiteVal string
						suiteVal, idx = helmParseYAMLScalar(lines, idx, rawVal, 0)
						if suiteVal != "" {
							docSuites[docIdx] = suiteVal
						}
						continue
					}
					if key == "tests" {
						prefixed := helmStripYAMLPrefixes(rawVal)
						cleaned := helmStripYAMLComment(prefixed)
						if cleaned == "" {
							inTests = true
							testsSeqIndent = -1
							itemKeyIndent = -1
							idx++
							continue
						}
						if strings.HasPrefix(prefixed, "[") {
							var flowText string
							flowText, idx = helmCollectFlowCollection(lines, idx, prefixed)
							for _, title := range helmExtractFlowTestsSequence(flowText) {
								rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: title})
							}
							continue
						}
						idx = helmSkipValueMultilineOrBlock(lines, idx, rawVal, 0)
						continue
					}
					idx = helmSkipValueMultilineOrBlock(lines, idx, rawVal, 0)
					continue
				}

				idx = helmSkipYAMLLine(lines, idx, content, 0)
				continue
			}
		}

		// Inside a `tests:` block sequence
		if inTests {
			// Next-line flow sequence: `tests:\n  [{it: "..."}]`
			if testsSeqIndent == -1 && !helmIsSeqItem(content) {
				prefixedSeq := helmStripYAMLPrefixes(content)
				if strings.HasPrefix(prefixedSeq, "[") {
					var flowText string
					flowText, idx = helmCollectFlowCollection(lines, idx, prefixedSeq)
					for _, title := range helmExtractFlowTestsSequence(flowText) {
						rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: title})
					}
					inTests = false
					continue
				}
			}

			// New sequence item at `testsSeqIndent` (or establishing `testsSeqIndent` on first item)
			if helmIsSeqItem(content) && (testsSeqIndent == -1 || indent == testsSeqIndent) {
				testsSeqIndent = indent
				afterDash := content[1:]
				trimmedAfter := strings.TrimLeft(afterDash, " \t")
				if trimmedAfter == "" || strings.HasPrefix(trimmedAfter, "#") {
					itemKeyIndent = -1
					idx++
					continue
				}

				keyCol := indent + 1 + (len(afterDash) - len(trimmedAfter))
				itemKeyIndent = keyCol
				if key, rawVal, ok := helmSplitYAMLMapping(trimmedAfter); ok {
					if key == "it" {
						var itVal string
						itVal, idx = helmParseYAMLScalar(lines, idx, rawVal, keyCol)
						if itVal != "" {
							rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: itVal})
						}
						continue
					}
					idx = helmSkipValueMultilineOrBlock(lines, idx, rawVal, keyCol)
					continue
				}

				prefixedItem := helmStripYAMLPrefixes(trimmedAfter)
				if strings.HasPrefix(prefixedItem, "{") {
					var flowText string
					flowText, idx = helmCollectFlowCollection(lines, idx, prefixedItem)
					if itVal, _ := helmExtractItFromFlowMapping(flowText, 0); itVal != "" {
						rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: itVal})
					}
					continue
				}

				idx = helmSkipValueMultilineOrBlock(lines, idx, trimmedAfter, indent)
				continue
			}

			// Exited `testsSeqIndent` to a shallower indent
			if testsSeqIndent != -1 && indent < testsSeqIndent {
				inTests = false
				testsSeqIndent = -1
				itemKeyIndent = -1
				idx = helmSkipYAMLLine(lines, idx, content, indent)
				continue
			}

			// Mapping key directly belonging to the current test item
			if testsSeqIndent != -1 && indent > testsSeqIndent {
				if itemKeyIndent == -1 && !helmIsSeqItem(content) {
					prefixedItem := helmStripYAMLPrefixes(content)
					if strings.HasPrefix(prefixedItem, "{") {
						var flowText string
						flowText, idx = helmCollectFlowCollection(lines, idx, prefixedItem)
						if itVal, _ := helmExtractItFromFlowMapping(flowText, 0); itVal != "" {
							rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: itVal})
						}
						continue
					}
					itemKeyIndent = indent
				}

				if itemKeyIndent != -1 && indent == itemKeyIndent {
					if key, rawVal, ok := helmSplitYAMLMapping(content); ok {
						if key == "it" {
							var itVal string
							itVal, idx = helmParseYAMLScalar(lines, idx, rawVal, indent)
							if itVal != "" {
								rawEntries = append(rawEntries, helmRawEntry{docIdx: docIdx, title: itVal})
							}
							continue
						}
						idx = helmSkipValueMultilineOrBlock(lines, idx, rawVal, indent)
						continue
					}
				}

				// Deeper nested lines inside `set:`, `values:`, `asserts:`, etc.
				idx = helmSkipYAMLLine(lines, idx, content, indent)
				continue
			}
		}

		// Outside `tests:` (indented lines under top-level `values:`, `templates:`, etc.)
		idx = helmSkipYAMLLine(lines, idx, content, indent)
	}

	titleCounts := make(map[string]int, len(rawEntries))
	for _, entry := range rawEntries {
		titleCounts[entry.title]++
	}

	budget := NewTestOutputBudget()
	literals := make([]string, 0, len(rawEntries))
	for _, entry := range rawEntries {
		suite := docSuites[entry.docIdx]
		if titleCounts[entry.title] > 1 && suite != "" {
			if !budget.ReserveQualified(len(suite), 3, len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, suite+" > "+entry.title)
		} else {
			if !budget.Reserve(len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, entry.title)
		}
	}

	return DiscoveredFileTests{LiteralTests: literals}
}

// DiscoverHelmTests reads a Helm unittest YAML file and extracts tests[].it names.
func DiscoverHelmTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverHelmTestsSource(source), nil
}
