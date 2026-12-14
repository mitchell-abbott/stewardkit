package skills

import (
	"strings"
	"unicode/utf8"
)

// SanitizeTerminalText strips ANSI/C1 escape sequences, lone/invalid UTF-8 bytes,
// C0/C1 control characters, and Unicode BiDi override characters in strictly O(N)
// single-pass time, collapsing all line-break controls and whitespace runs into
// single ASCII spaces.
func SanitizeTerminalText(text string) string {
	cleaned := stripTerminalControls(text)
	return strings.Join(strings.Fields(cleaned), " ")
}

// SanitizeMultilineTerminalText strips ANSI/C1 escape sequences, control characters,
// and Unicode BiDi overrides while preserving normalized LF newlines.
func SanitizeMultilineTerminalText(text string) string {
	norm := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(norm, "\n")
	for i, line := range lines {
		lines[i] = stripTerminalControls(line)
	}
	return strings.Join(lines, "\n")
}

// SingleLineTruncate sanitizes text to a single terminal-safe line and truncates
// it to at most maxLen runes (appending "..." when truncated). If maxLen <= 0,
// defaults to 80.
func SingleLineTruncate(text string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 80
	}
	collapsed := SanitizeTerminalText(text)
	runes := []rune(collapsed)
	if len(runes) <= maxLen {
		return collapsed
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return strings.TrimRight(string(runes[:maxLen-3]), " \t") + "..."
}

func isCSIParamByte(b byte) bool {
	return b >= 0x30 && b <= 0x3f // '0'-'?'
}

func isCSIIntermediateByte(b byte) bool {
	return b >= 0x20 && b <= 0x2f // ' '-'/'
}

func isCSIFinalByte(b byte) bool {
	return b >= 0x40 && b <= 0x7e // '@'-'~'
}

func isESCFeTwoByte(b byte) bool {
	return (b >= '@' && b <= 'Z') || (b >= '\\' && b <= '_')
}

// scanCSI attempts to consume a CSI parameter/intermediate/final sequence starting
// immediately after ESC '[' or C1 0x9B. Returns (endIdx, matched).
func scanCSI(s string, start int) (int, bool) {
	n := len(s)
	j := start
	for j < n && isCSIParamByte(s[j]) {
		j++
	}
	for j < n && isCSIIntermediateByte(s[j]) {
		j++
	}
	if j < n && isCSIFinalByte(s[j]) {
		return j + 1, true
	}
	return start, false
}

// scanStringEscape consumes an OSC (allowBEL=true) or DCS/SOS/PM/APC (allowBEL=false)
// payload starting immediately after the introducer, terminating on BEL (when allowed),
// ST (ESC '\\' or U+009C), a bare ESC starting another escape sequence (left unconsumed),
// or end-of-string.
func scanStringEscape(s string, start int, allowBEL bool) int {
	n := len(s)
	j := start
	for j < n {
		b := s[j]
		if allowBEL && b == 0x07 {
			return j + 1
		}
		if b == 0x1b {
			if j+1 < n && s[j+1] == '\\' {
				return j + 2
			}
			// ESC-aborted string sequence: leave the ESC for the next iteration.
			return j
		}
		// U+009C in UTF-8 is 0xC2 0x9C.
		if b == 0xc2 && j+1 < n && s[j+1] == 0x9c {
			return j + 2
		}
		j++
	}
	return n
}

func isLineBreakCtrlRune(r rune) bool {
	switch r {
	case '\t', '\n', '\r', '\v', '\f', 0x0085, 0x2028, 0x2029:
		return true
	default:
		return false
	}
}

func isDisallowedTerminalCtrlRune(r rune) bool {
	if (r >= 0x00 && r <= 0x08) ||
		(r >= 0x0e && r <= 0x1f) ||
		(r >= 0x7f && r <= 0x84) ||
		(r >= 0x86 && r <= 0x9f) {
		return true
	}
	switch r {
	case 0x061c, 0x200e, 0x200f:
		return true
	}
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// stripTerminalControls removes ANSI/C1 escape sequences, replaces line-break
// control characters with ASCII space, drops disallowed C0/C1/BiDi controls,
// and replaces invalid UTF-8 bytes with U+FFFD in strictly O(len(s)) time.
func stripTerminalControls(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))

	n := len(s)
	for i := 0; i < n; {
		b := s[i]
		// Fast path for printable ASCII (0x20..0x7E).
		if b >= 0x20 && b <= 0x7e {
			out.WriteByte(b)
			i++
			continue
		}

		// ESC-introduced sequences (0x1B).
		if b == 0x1b {
			if i+1 < n {
				next := s[i+1]
				switch next {
				case '[':
					if end, ok := scanCSI(s, i+2); ok {
						i = end
						continue
					}
					// Incomplete CSI: strip bare ESC only, preserving '[' and following text.
					i++
					continue
				case ']':
					i = scanStringEscape(s, i+2, true)
					continue
				case 'P', 'X', '^', '_':
					i = scanStringEscape(s, i+2, false)
					continue
				default:
					if isESCFeTwoByte(next) {
						i += 2
						continue
					}
				}
			}
			// Bare ESC.
			i++
			continue
		}

		// C0 controls (non-ESC).
		if b < 0x20 {
			if isLineBreakCtrlRune(rune(b)) {
				out.WriteByte(' ')
			}
			i++
			continue
		}
		if b == 0x7f {
			i++
			continue
		}

		// Multibyte UTF-8 rune (including C1 escapes U+0090..U+009F and BiDi controls).
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			out.WriteRune(utf8.RuneError)
			i++
			continue
		}

		switch r {
		case 0x009b: // C1 CSI
			if end, ok := scanCSI(s, i+size); ok {
				i = end
				continue
			}
			// Incomplete C1 CSI: drop U+009B as disallowed C1 control.
			i += size
			continue
		case 0x009d: // C1 OSC
			i = scanStringEscape(s, i+size, true)
			continue
		case 0x0090, 0x0098, 0x009e, 0x009f: // C1 DCS / SOS / PM / APC
			i = scanStringEscape(s, i+size, false)
			continue
		}

		if isLineBreakCtrlRune(r) {
			out.WriteByte(' ')
			i += size
			continue
		}
		if isDisallowedTerminalCtrlRune(r) {
			i += size
			continue
		}

		out.WriteString(s[i : i+size])
		i += size
	}

	return out.String()
}
