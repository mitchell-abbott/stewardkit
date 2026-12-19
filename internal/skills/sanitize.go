package skills

import (
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

// SanitizeTerminalText strips ANSI/C1 escape sequences, lone/invalid UTF-8 bytes,
// C0/C1 control characters, and Unicode BiDi override characters in strictly O(N)
// single-pass time, collapsing all line-break controls and whitespace runs into
// single ASCII spaces.
func SanitizeTerminalText(text string) string {
	cleaned := gitutil.StripTerminalControlsSingleLine(text)
	return strings.Join(strings.Fields(cleaned), " ")
}

// SanitizeMultilineTerminalText strips ANSI/C1 escape sequences, control characters,
// and Unicode BiDi overrides while preserving normalized LF newlines.
func SanitizeMultilineTerminalText(text string) string {
	norm := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(norm, "\n")
	for i, line := range lines {
		lines[i] = gitutil.StripTerminalControlsSingleLine(line)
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
