package gitutil

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Linear-time RE2 patterns compiled once at package init (zero ReDoS risk).
// Mirrors internal/prescreens/secrets.go so gitutil can sanitize subprocess
// stderr without introducing an import cycle with internal/prescreens.
var (
	gitURLUserinfoRE = regexp.MustCompile(
		`([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^\s/?#"'` + "`" + `<>]+)@([A-Za-z0-9.\[\]-])`,
	)
	gitPrivateKeyHeaderRE = regexp.MustCompile(
		`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)
	gitPrivateKeyFooterRE = regexp.MustCompile(
		`-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)
	gitGithubClassicTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_)([A-Za-z0-9]{36,})`,
	)
	gitGithubPatTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(github_pat_)([A-Za-z0-9_]{22,})`,
	)
	gitPyPITokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(pypi-)([A-Za-z0-9_-]{32,})`,
	)
	gitAWSAccessKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(AKIA|ASIA)([0-9A-Z]{16})`,
	)
	gitSlackTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(xox[baprs]-)([0-9A-Za-z-]{10,})`,
	)
	gitStripeLiveKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])([sr]k_live_)([0-9A-Za-z]{20,})`,
	)
	gitAIProviderKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(sk-(?:ant-api\d{2}|proj)-)([A-Za-z0-9_-]{20,})`,
	)
)

type gitTokenRule struct {
	needles     []string
	pattern     *regexp.Regexp
	disallowedR func(byte) bool
}

func (r gitTokenRule) hasAnyNeedle(s string) bool {
	for _, needle := range r.needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isASCIIAlnumOrUnderscore(b byte) bool {
	return isASCIIAlnum(b) || b == '_'
}

func isASCIIAlnumDash(b byte) bool {
	return isASCIIAlnum(b) || b == '-'
}

func isASCIIAlnumDashUnderscore(b byte) bool {
	return isASCIIAlnum(b) || b == '-' || b == '_'
}

var gitTokenRules = []gitTokenRule{
	{
		needles:     []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		pattern:     gitGithubClassicTokenRE,
		disallowedR: isASCIIAlnum,
	},
	{
		needles:     []string{"github_pat_"},
		pattern:     gitGithubPatTokenRE,
		disallowedR: isASCIIAlnumOrUnderscore,
	},
	{
		needles:     []string{"pypi-"},
		pattern:     gitPyPITokenRE,
		disallowedR: isASCIIAlnumDashUnderscore,
	},
	{
		needles:     []string{"AKIA", "ASIA"},
		pattern:     gitAWSAccessKeyRE,
		disallowedR: isASCIIAlnum,
	},
	{
		needles:     []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"},
		pattern:     gitSlackTokenRE,
		disallowedR: isASCIIAlnumDash,
	},
	{
		needles:     []string{"k_live_"},
		pattern:     gitStripeLiveKeyRE,
		disallowedR: isASCIIAlnum,
	},
	{
		needles:     []string{"sk-ant-api", "sk-proj-"},
		pattern:     gitAIProviderKeyRE,
		disallowedR: isASCIIAlnumDashUnderscore,
	},
}

var gitPlaceholderMarkers = []string{
	"PLACEHOLDER",
	"REDACTED",
	"EXAMPLE",
	"YOUR_",
	"DUMMY",
	"FAKE",
	"XXXX",
}

var gitDashUnderscoreStripper = strings.NewReplacer("-", "", "_", "")

func distinctRuneCount(s string) int {
	if s == "" {
		return 0
	}
	seen := make(map[rune]struct{}, 16)
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

// IsPlaceholderTokenBody reports whether a secret token body (excluding its
// provider prefix) is a low-entropy placeholder rather than a real credential.
// Single source of truth shared with internal/prescreens.
func IsPlaceholderTokenBody(body string) bool {
	upper := strings.ToUpper(body)
	strippedUpper := gitDashUnderscoreStripper.Replace(upper)
	if strippedUpper == "" || distinctRuneCount(strippedUpper) <= 1 {
		return true
	}
	for _, marker := range gitPlaceholderMarkers {
		if strings.HasPrefix(upper, marker) {
			return true
		}
	}
	reduced := upper
	for _, marker := range gitPlaceholderMarkers {
		reduced = strings.ReplaceAll(reduced, marker, "")
	}
	reduced = gitDashUnderscoreStripper.Replace(reduced)
	if reduced != strippedUpper {
		return utf8.RuneCountInString(reduced) < 12 || distinctRuneCount(reduced) < 4
	}
	return false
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
		// U+009C (ST) in UTF-8 is 0xC2 0x9C.
		if b == 0xc2 && j+1 < n && s[j+1] == 0x9c {
			return j + 2
		}
		j++
	}
	return n
}

func isDisallowedCtrlRune(r rune) bool {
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

// StripTerminalControlsMultiline strips ANSI/C1 escape sequences (CSI, OSC,
// DCS/SOS/PM/APC, 2-byte ESC Fe, lone ESC), disallowed C0/C1 control characters,
// and Unicode BiDi override characters in strictly O(N) single-pass time.
// CRLF is normalized to LF; lone CR and vertical/Unicode line-break controls
// are replaced with ASCII space to neutralize line-overwrite spoofing while
// preserving legitimate multiline text and PEM key blocks.
func StripTerminalControlsMultiline(s string) string {
	return stripTerminalControls(s, true)
}

// StripTerminalControlsSingleLine strips ANSI/C1 escape sequences (CSI, OSC,
// DCS/SOS/PM/APC, 2-byte ESC Fe, lone ESC), maps all line-break and horizontal
// tab controls (\t, \n, \r, \v, \f, U+0085, U+2028, U+2029) to ASCII space,
// drops disallowed C0/C1/BiDi controls, and replaces invalid UTF-8 bytes with
// U+FFFD in strictly O(N) single-pass time.
func StripTerminalControlsSingleLine(s string) string {
	return stripTerminalControls(s, false)
}

func isCleanASCIIByte(b byte, multiline bool) bool {
	if b >= 0x20 && b <= 0x7e {
		return true
	}
	return multiline && (b == '\n' || b == '\t')
}

func stripTerminalControls(s string, multiline bool) string {
	n := len(s)
	if n == 0 {
		return ""
	}

	// Clean-ASCII zero-allocation fast path.
	i := 0
	for i < n && isCleanASCIIByte(s[i], multiline) {
		i++
	}
	if i == n {
		return s
	}

	var out strings.Builder
	out.Grow(n)
	out.WriteString(s[:i])

	for i < n {
		b := s[i]
		// Fast path for printable ASCII (and LF/TAB in multiline mode).
		if isCleanASCIIByte(b, multiline) {
			out.WriteByte(b)
			i++
			continue
		}

		if b == '\r' {
			if multiline && i+1 < n && s[i+1] == '\n' {
				out.WriteByte('\n')
				i += 2
			} else {
				out.WriteByte(' ')
				i++
			}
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
			i++
			continue
		}

		if b == '\v' || b == '\f' || (!multiline && (b == '\n' || b == '\t')) {
			out.WriteByte(' ')
			i++
			continue
		}

		// Other C0 controls and DEL.
		if b < 0x20 || b == 0x7f {
			i++
			continue
		}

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
			i += size
			continue
		case 0x009d: // C1 OSC
			i = scanStringEscape(s, i+size, true)
			continue
		case 0x0090, 0x0098, 0x009e, 0x009f: // C1 DCS / SOS / PM / APC
			i = scanStringEscape(s, i+size, false)
			continue
		case 0x0085, 0x2028, 0x2029: // NEL, LS, PS
			out.WriteByte(' ')
			i += size
			continue
		}

		if isDisallowedCtrlRune(r) {
			i += size
			continue
		}

		out.WriteString(s[i : i+size])
		i += size
	}

	return out.String()
}

func redactGitPEMBlocks(text string) string {
	if !strings.Contains(text, "PRIVATE KEY") || !strings.Contains(text, "-----") {
		return text
	}
	lines := strings.Split(text, "\n")
	outLines := make([]string, len(lines))
	inPEMBody := false
	for i, rawLine := range lines {
		var b strings.Builder
		pos := 0
		if inPEMBody {
			loc := gitPrivateKeyFooterRE.FindStringIndex(rawLine)
			if loc == nil {
				outLines[i] = "***REDACTED PEM KEY MATERIAL***"
				continue
			}
			if loc[0] > 0 {
				b.WriteString("***REDACTED PEM KEY MATERIAL*** ")
			}
			b.WriteString(rawLine[loc[0]:loc[1]])
			inPEMBody = false
			pos = loc[1]
		}
		if pos == 0 && !strings.Contains(rawLine, "PRIVATE KEY") {
			outLines[i] = rawLine
			continue
		}
		for pos < len(rawLine) {
			hLoc := gitPrivateKeyHeaderRE.FindStringIndex(rawLine[pos:])
			if hLoc == nil {
				b.WriteString(rawLine[pos:])
				break
			}
			hStart := pos + hLoc[0]
			hEnd := pos + hLoc[1]
			b.WriteString(rawLine[pos:hStart])
			if fLoc := gitPrivateKeyFooterRE.FindStringIndex(rawLine[hEnd:]); fLoc != nil {
				fStart := hEnd + fLoc[0]
				fEnd := hEnd + fLoc[1]
				b.WriteString(rawLine[hStart:hEnd])
				b.WriteString(" ***REDACTED PEM KEY MATERIAL*** ")
				b.WriteString(rawLine[fStart:fEnd])
				pos = fEnd
			} else {
				b.WriteString(rawLine[hStart:hEnd])
				b.WriteString(" (redacted)")
				inPEMBody = true
				break
			}
		}
		outLines[i] = b.String()
	}
	return strings.Join(outLines, "\n")
}

func redactGitTokens(text string) string {
	for _, rule := range gitTokenRules {
		if !rule.hasAnyNeedle(text) {
			continue
		}
		matches := rule.pattern.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		changed := false
		for _, m := range matches {
			prefixStart, prefixEnd := m[2], m[3]
			bodyEnd := m[5]
			if bodyEnd < len(text) && rule.disallowedR != nil && rule.disallowedR(text[bodyEnd]) {
				continue
			}
			if IsPlaceholderTokenBody(text[prefixEnd:bodyEnd]) {
				continue
			}
			if !changed {
				b.Grow(len(text))
				changed = true
			}
			b.WriteString(text[last:prefixStart])
			b.WriteString(text[prefixStart:prefixEnd])
			b.WriteString("***REDACTED***")
			last = bodyEnd
		}
		if changed {
			b.WriteString(text[last:])
			text = b.String()
		}
	}
	return text
}

// SanitizeGitErrText strips ANSI/C1/terminal control and BiDi escape sequences,
// redacts URL userinfo credentials, PEM private key blocks, and known secret
// token families in strictly linear O(N) time.
func SanitizeGitErrText(text string) string {
	if text == "" {
		return ""
	}
	cleaned := StripTerminalControlsMultiline(text)
	if strings.Contains(cleaned, "://") && strings.Contains(cleaned, "@") {
		cleaned = gitURLUserinfoRE.ReplaceAllString(cleaned, "${1}***REDACTED***@${3}")
	}
	cleaned = redactGitPEMBlocks(cleaned)
	cleaned = redactGitTokens(cleaned)
	return cleaned
}

// FormatGitErrDetail returns a trimmed, terminal-safe, secret-redacted error
// detail for a failed git subprocess, preferring stderr when non-empty and
// falling back to err.Error().
func FormatGitErrDetail(err error, stderr string) string {
	if s := strings.TrimSpace(SanitizeGitErrText(stderr)); s != "" {
		return s
	}
	if err != nil {
		if s := strings.TrimSpace(SanitizeGitErrText(err.Error())); s != "" {
			return s
		}
	}
	return ""
}
