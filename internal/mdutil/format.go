package mdutil

import (
	"fmt"
	"strings"
)

func normalizeLF(text string) string {
	if strings.IndexByte(text, '\r') < 0 {
		return text
	}
	s := strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func splitNormalizedLFLines(norm string) []string {
	if norm == "" {
		return []string{}
	}
	trimmed := strings.TrimSuffix(norm, "\n")
	return strings.Split(trimmed, "\n")
}

// SplitLFLines splits text strictly on LF, CRLF, or CR line endings (never C0
// or Unicode line separators such as U+001C, U+0085, U+2028, or U+2029).
func SplitLFLines(text string) []string {
	if text == "" {
		return []string{}
	}
	return splitNormalizedLFLines(normalizeLF(text))
}

func isEscapedAt(text string, idx int) bool {
	backslashes := 0
	for pos := idx - 1; pos >= 0 && text[pos] == '\\'; pos-- {
		backslashes++
	}
	return backslashes%2 == 1
}

// SplitTableRow splits a strict pipe-delimited GFM Markdown table row on
// unescaped `|` only, preserving `\|` inside cells and rejecting rows missing
// a leading or unescaped closing `|`, in strictly O(N) linear time.
func SplitTableRow(line string) (cells []string, ok bool) {
	stripped := strings.TrimSpace(line)
	if len(stripped) < 2 || stripped[0] != '|' || stripped[len(stripped)-1] != '|' {
		return nil, false
	}
	if isEscapedAt(stripped, len(stripped)-1) {
		return nil, false
	}

	inner := stripped[1 : len(stripped)-1]
	var cur strings.Builder
	backslashes := 0
	for i := 0; i < len(inner); i++ {
		b := inner[i]
		if b == '|' && backslashes%2 == 0 {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			backslashes = 0
			continue
		}
		cur.WriteByte(b)
		if b == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells, true
}

// IsTableSeparatorRow reports whether every cell in cells is a valid GFM table
// alignment separator (`^:?-+:?$`).
func IsTableSeparatorRow(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		s := strings.TrimSpace(cell)
		if len(s) == 0 {
			return false
		}
		if s[0] == ':' {
			s = s[1:]
		}
		if len(s) > 0 && s[len(s)-1] == ':' {
			s = s[:len(s)-1]
		}
		if len(s) == 0 {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] != '-' {
				return false
			}
		}
	}
	return true
}

// MaxBacktickRun returns the length of the longest consecutive run of ASCII
// backtick (`) bytes in text (0 if none).
func MaxBacktickRun(text string) int {
	maxRun := 0
	curRun := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	return maxRun
}

// FormatInlineCode wraps text in a CommonMark §6.1 inline code span using a
// dynamic backtick fence (MaxBacktickRun(text)+1) and single-space padding when
// text begins or ends with a backtick or both begins and ends with an ASCII
// space (and is not all spaces).
func FormatInlineCode(text string) string {
	fence := strings.Repeat("`", MaxBacktickRun(text)+1)
	needsPad := strings.HasPrefix(text, "`") ||
		strings.HasSuffix(text, "`") ||
		(len(text) >= 2 &&
			strings.HasPrefix(text, " ") &&
			strings.HasSuffix(text, " ") &&
			strings.Trim(text, " ") != "")
	if needsPad {
		return fence + " " + text + " " + fence
	}
	return fence + text + fence
}

func isInlineUnicodeControl(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x2028, // LINE SEPARATOR
		0x2029, // PARAGRAPH SEPARATOR
		0x202A, // LEFT-TO-RIGHT EMBEDDING
		0x202B, // RIGHT-TO-LEFT EMBEDDING
		0x202C, // POP DIRECTIONAL FORMATTING
		0x202D, // LEFT-TO-RIGHT OVERRIDE
		0x202E, // RIGHT-TO-LEFT OVERRIDE
		0x2066, // LEFT-TO-RIGHT ISOLATE
		0x2067, // RIGHT-TO-LEFT ISOLATE
		0x2068, // FIRST STRONG ISOLATE
		0x2069: // POP DIRECTIONAL ISOLATE
		return true
	default:
		return false
	}
}

// SanitizeInlineControlChars escapes ASCII C0/DEL/C1 control characters and
// Unicode line-separator/BiDi formatting characters so untrusted values render
// safely inside single-line Markdown inline spans or table cells.
func SanitizeInlineControlChars(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F):
			fmt.Fprintf(&b, `\x%02x`, r)
		case isInlineUnicodeControl(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeTablePipes escapes unescaped GFM table pipes (`|` -> `\|`) in strictly
// O(N) linear time. Already-escaped pipes (preceded by an odd number of
// backslashes) are preserved verbatim; pipes preceded by an even number of
// backslashes have a single backslash inserted before `|`.
func EscapeTablePipes(text string) string {
	if strings.IndexByte(text, '|') < 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text) + 4)
	backslashes := 0
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch == '|' {
			if backslashes%2 == 0 {
				b.WriteByte('\\')
			}
			b.WriteByte('|')
			backslashes = 0
			continue
		}
		b.WriteByte(ch)
		if ch == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
	}
	return b.String()
}

// EscapeTableCell sanitizes inline control characters and escapes literal
// pipes (doubling any immediately preceding backslash run and adding a pipe
// escape backslash) in strictly O(N) linear time.
func EscapeTableCell(text string) string {
	sanitized := SanitizeInlineControlChars(text)
	if strings.IndexByte(sanitized, '|') < 0 {
		return sanitized
	}
	var b strings.Builder
	b.Grow(len(sanitized) + 8)
	n := len(sanitized)
	for i := 0; i < n; {
		if sanitized[i] == '\\' {
			j := i
			for j < n && sanitized[j] == '\\' {
				j++
			}
			if j < n && sanitized[j] == '|' {
				bsCount := j - i
				for k := 0; k < 2*bsCount+1; k++ {
					b.WriteByte('\\')
				}
				b.WriteByte('|')
				i = j + 1
				continue
			}
			b.WriteString(sanitized[i:j])
			i = j
			continue
		}
		if sanitized[i] == '|' {
			b.WriteString(`\|`)
			i++
			continue
		}
		b.WriteByte(sanitized[i])
		i++
	}
	return b.String()
}

// UnescapeTablePipes unescapes Markdown table pipe escapes (`\|` -> `|`) when
// rendering cell values outside pipe tables.
func UnescapeTablePipes(text string) string {
	return strings.ReplaceAll(text, `\|`, "|")
}

// FormatTableRow renders cells as a canonical GFM Markdown table row
// (`| a | b |`).
func FormatTableRow(cells []string) string {
	return "| " + strings.Join(cells, " | ") + " |"
}

// SafeBacktickFence returns a CommonMark backtick fence guaranteed to be at
// least 3 backticks long and strictly longer than any backtick run in content.
func SafeBacktickFence(content string) string {
	n := MaxBacktickRun(content) + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

// RenderFencedBlock renders content inside a dynamically sized backtick fenced
// code block with optional info language string lang.
func RenderFencedBlock(content, lang string) string {
	fence := SafeBacktickFence(content)
	body := content
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return fence + lang + "\n" + body + fence
}
