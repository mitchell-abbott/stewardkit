package prescreens

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

// All regular expressions are compiled once at package init using Go's linear-time RE2 engine
// (zero catastrophic backtracking / ReDoS risk).
//
// Python's 7 token rules used negative lookbehind `(?<![A-Za-z0-9])` and negative lookahead
// `(?![...])`. Each is converted to an exact, mathematically equivalent linear-time RE2 pattern
// `(?:^|[^A-Za-z0-9])(prefix)(body)` paired with an O(1) trailing boundary predicate.
var (
	privateKeyHeaderRE = regexp.MustCompile(
		`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)
	privateKeyFooterRE = regexp.MustCompile(
		`-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)

	githubClassicTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_)([A-Za-z0-9]{36,})`,
	)
	githubPatTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(github_pat_)([A-Za-z0-9_]{22,})`,
	)
	pypiTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(pypi-)([A-Za-z0-9_-]{32,})`,
	)
	awsAccessKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(AKIA|ASIA)([0-9A-Z]{16})`,
	)
	slackTokenRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(xox[baprs]-)([0-9A-Za-z-]{10,})`,
	)
	stripeLiveKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])([sr]k_live_)([0-9A-Za-z]{20,})`,
	)
	aiProviderKeyRE = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9])(sk-(?:ant-api\d{2}|proj)-)([A-Za-z0-9_-]{20,})`,
	)

	urlEmbeddedCredsRE = regexp.MustCompile(
		`((?:https?|postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?|amqps?)://)` +
			`([A-Za-z0-9._%+-]{1,64}):([^/\s@"'` + "`" + `<>]{8,512})@([A-Za-z0-9.-]{1,128})`,
	)
	// urlUserinfoSubprocessRE strips any URL userinfo (including short <8-char passwords,
	// user-only tokens, email-style usernames like alice@corp.com:pass, and passwords
	// containing '@') from subprocess error output using linear-time RE2 matching.
	urlUserinfoSubprocessRE = regexp.MustCompile(
		`([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^\s/?#"'` + "`" + `<>]+)@([A-Za-z0-9.\[\]-])`,
	)
	templateVarBodyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
)

type tokenSecretRule struct {
	ruleID      string
	summary     string
	needles     []string // fast SIMD literal precheck (matches if ANY needle is present)
	pattern     *regexp.Regexp
	disallowedR func(byte) bool // returns true if the byte immediately after match invalidates it
}

func (r tokenSecretRule) hasAnyNeedle(s string) bool {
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

var tokenSecretRules = []tokenSecretRule{
	{
		ruleID:      "github_token",
		summary:     "Potential GitHub token detected in added line",
		needles:     []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		pattern:     githubClassicTokenRE,
		disallowedR: isASCIIAlnum,
	},
	{
		ruleID:      "github_token",
		summary:     "Potential GitHub fine-grained PAT detected in added line",
		needles:     []string{"github_pat_"},
		pattern:     githubPatTokenRE,
		disallowedR: isASCIIAlnumOrUnderscore,
	},
	{
		ruleID:      "pypi_token",
		summary:     "Potential PyPI API token detected in added line",
		needles:     []string{"pypi-"},
		pattern:     pypiTokenRE,
		disallowedR: isASCIIAlnumDashUnderscore,
	},
	{
		ruleID:      "aws_access_key",
		summary:     "Potential AWS access key ID detected in added line",
		needles:     []string{"AKIA", "ASIA"},
		pattern:     awsAccessKeyRE,
		disallowedR: isASCIIAlnum,
	},
	{
		ruleID:      "slack_token",
		summary:     "Potential Slack token detected in added line",
		needles:     []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"},
		pattern:     slackTokenRE,
		disallowedR: isASCIIAlnumDash,
	},
	{
		ruleID:      "stripe_live_key",
		summary:     "Potential Stripe live API key detected in added line",
		needles:     []string{"k_live_"},
		pattern:     stripeLiveKeyRE,
		disallowedR: isASCIIAlnum,
	},
	{
		ruleID:      "ai_provider_key",
		summary:     "Potential AI provider API key detected in added line",
		needles:     []string{"sk-ant-api", "sk-proj-"},
		pattern:     aiProviderKeyRE,
		disallowedR: isASCIIAlnumDashUnderscore,
	},
}

var placeholderMarkers = []string{
	"PLACEHOLDER",
	"REDACTED",
	"EXAMPLE",
	"YOUR_",
	"DUMMY",
	"FAKE",
	"XXXX",
}

var urlPlaceholderHosts = map[string]bool{
	"example.com": true,
	"example.org": true,
	"example.net": true,
	"localhost":   true,
	"127.0.0.1":   true,
}

var urlPlaceholderHostSuffixes = []string{
	".example.com",
	".example.org",
	".example.net",
	".localhost",
}

var urlPlaceholderPairs = map[string]bool{
	"user:pass":         true,
	"user:password":     true,
	"username:pass":     true,
	"username:password": true,
}

var urlPlaceholderPasswords = map[string]bool{
	"password":      true,
	"passwd":        true,
	"changeme":      true,
	"your_password": true,
	"your-password": true,
	"yourpassword":  true,
	"secret":        true,
	"secret_here":   true,
	"secrethere":    true,
	"example":       true,
	"redacted":      true,
	"placeholder":   true,
	"dummy":         true,
	"fake":          true,
}

var dashUnderscoreStripper = strings.NewReplacer("-", "", "_", "")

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

func isPlaceholderTokenBody(body string) bool {
	upper := strings.ToUpper(body)
	strippedUpper := dashUnderscoreStripper.Replace(upper)
	if strippedUpper == "" || distinctRuneCount(strippedUpper) <= 1 {
		return true
	}
	for _, marker := range placeholderMarkers {
		if strings.HasPrefix(upper, marker) {
			return true
		}
	}
	reduced := upper
	for _, marker := range placeholderMarkers {
		reduced = strings.ReplaceAll(reduced, marker, "")
	}
	reduced = dashUnderscoreStripper.Replace(reduced)
	if reduced != strippedUpper {
		return utf8.RuneCountInString(reduced) < 12 || distinctRuneCount(reduced) < 4
	}
	return false
}

func isWholeTemplateExpr(val string) bool {
	if len(val) < 3 {
		return false
	}
	var inner string
	var matched bool
	switch {
	case strings.HasPrefix(val, "${") && strings.HasSuffix(val, "}"):
		inner = val[2 : len(val)-1]
		matched = true
	case strings.HasPrefix(val, "{{") && strings.HasSuffix(val, "}}") && len(val) >= 5:
		inner = strings.TrimSpace(val[2 : len(val)-2])
		matched = true
	case strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}"):
		inner = val[1 : len(val)-1]
		matched = true
	case strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">"):
		inner = val[1 : len(val)-1]
		matched = true
	case strings.HasPrefix(val, "%") && strings.HasSuffix(val, "%"):
		inner = val[1 : len(val)-1]
		matched = true
	}
	if !matched {
		return false
	}
	return templateVarBodyRE.MatchString(inner)
}

func isPlaceholderURLCreds(user, password, host string) bool {
	if isWholeTemplateExpr(password) || isWholeTemplateExpr(host) {
		return true
	}
	pair := strings.ToLower(user) + ":" + strings.ToLower(password)
	if urlPlaceholderPairs[pair] {
		return true
	}
	pwLower := strings.ToLower(password)
	pwCompact := dashUnderscoreStripper.Replace(pwLower)
	if pwCompact == "" || distinctRuneCount(pwCompact) <= 1 {
		return true
	}
	if urlPlaceholderPasswords[pwLower] || urlPlaceholderPasswords[pwCompact] {
		return true
	}
	hostClean := strings.ToLower(strings.TrimRight(host, "."))
	if urlPlaceholderHosts[hostClean] {
		return true
	}
	for _, sfx := range urlPlaceholderHostSuffixes {
		if strings.HasSuffix(hostClean, sfx) {
			return true
		}
	}
	return false
}

func (r tokenSecretRule) rightBoundaryOK(text string, bodyEnd int) bool {
	if bodyEnd >= len(text) {
		return true
	}
	return !r.disallowedR(text[bodyEnd])
}

// ScanDiffSecrets scans added unified-diff lines for high-confidence secrets with strict redaction.
//
// Zero-trust: never honors inline allow/ignore comments and never echoes raw secret
// token values in findings or snippets. Always returns a non-nil slice.
func ScanDiffSecrets(diffText, repoSubpath string, exemptPatterns []string) []PrescreenFinding {
	return scanDiffSecrets(diffText, repoSubpath, exemptPatterns, false)
}

func scanDiffSecrets(diffText, repoSubpath string, exemptPatterns []string, caseInsensitiveSubpath bool) []PrescreenFinding {
	findings := []PrescreenFinding{}
	if diffText == "" {
		return findings
	}

	normExempt := NormalizeExemptPatterns(exemptPatterns)

	type secretDedupKey struct {
		path    string
		line    int
		ruleID  string
		snippet string
	}
	seen := make(map[secretDedupKey]bool)
	appendFinding := func(f PrescreenFinding) bool {
		ln := 0
		if f.Line != nil {
			ln = *f.Line
		}
		k := secretDedupKey{
			path:    f.Path,
			line:    ln,
			ruleID:  f.RuleID,
			snippet: f.Snippet,
		}
		if seen[k] {
			return len(findings) < maxFindingsPerCategory
		}
		seen[k] = true
		findings = append(findings, f)
		return len(findings) < maxFindingsPerCategory
	}

	lastPath := ""
	lastExempt := false
	hasLast := false

	walkDiffAddedLines(diffText, repoSubpath, caseInsensitiveSubpath, func(entry DiffAddedLine) bool {
		if !hasLast || entry.Path != lastPath {
			lastPath = entry.Path
			lastExempt = len(normExempt) > 0 && IsPathExempt(entry.Path, normExempt)
			hasLast = true
		}
		if lastExempt {
			return true
		}

		added := entry.Text

		// 1. Private key headers ALWAYS flag (never placeholder-exempt).
		if strings.Contains(added, "PRIVATE KEY") {
			if pkMatch := privateKeyHeaderRE.FindString(added); pkMatch != "" {
				if !appendFinding(PrescreenFinding{
					Category: CategorySecret,
					RuleID:   "private_key_header",
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  "Private key PEM header detected in added line",
					Snippet:  pkMatch + " (redacted)",
				}) {
					return false
				}
			}
		}

		// 2. High-confidence provider token patterns.
		for _, rule := range tokenSecretRules {
			if !rule.hasAnyNeedle(added) {
				continue
			}
			matches := rule.pattern.FindAllStringSubmatchIndex(added, -1)
			for _, m := range matches {
				pfxStart, pfxEnd := m[2], m[3]
				bodyStart, bodyEnd := m[4], m[5]
				if !rule.rightBoundaryOK(added, bodyEnd) {
					continue
				}
				prefix := added[pfxStart:pfxEnd]
				body := added[bodyStart:bodyEnd]
				if rule.ruleID == "aws_access_key" && (prefix+body) == "AKIAIOSFODNN7EXAMPLE" {
					continue
				}
				if isPlaceholderTokenBody(body) {
					continue
				}
				if !appendFinding(PrescreenFinding{
					Category: CategorySecret,
					RuleID:   rule.ruleID,
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  rule.summary,
					Snippet:  prefix + "***REDACTED***",
				}) {
					return false
				}
			}
		}

		// 3. URL embedded credentials (https://user:password@host).
		if strings.Contains(added, "://") && strings.Contains(added, "@") {
			for _, m := range urlEmbeddedCredsRE.FindAllStringSubmatch(added, -1) {
				scheme, user, password, host := m[1], m[2], m[3], m[4]
				if isPlaceholderURLCreds(user, password, host) {
					continue
				}
				if !appendFinding(PrescreenFinding{
					Category: CategorySecret,
					RuleID:   "url_embedded_credentials",
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  "Potential credentials embedded in URL detected in added line",
					Snippet:  scheme + "***REDACTED***@" + host,
				}) {
					return false
				}
			}
		}

		return true
	})

	return findings
}

func diffLinePrefix(rawLine string) string {
	if len(rawLine) > 0 {
		switch rawLine[0] {
		case '+', '-', ' ':
			return rawLine[:1]
		}
	}
	return ""
}

// redactPEMLine redacts PEM private key material on a single line while tracking multiline PEM state.
// Resets unterminated PEM blocks ONLY on genuine diff/hunk boundaries (never on `+++ ` / `--- `).
func redactPEMLine(rawLine string, inPEMBody bool) (string, bool) {
	out, nextInPEM, _ := redactPEMLineWithCutoff(rawLine, inPEMBody, -1)
	return out, nextInPEM
}

// redactPEMLineWithCutoff redacts PEM private key material on a single line and, when
// lineCutoff >= 0, maps that rawLine byte cutoff into the corresponding byte offset in the
// returned redacted line (mapping any cutoff inside a redacted PEM span to the end of the
// redacted replacement so markers are never split and trailing unredacted bytes after the
// cutoff are never included).
func redactPEMLineWithCutoff(rawLine string, inPEMBody bool, lineCutoff int) (string, bool, int) {
	track := lineCutoff >= 0
	if inPEMBody && (strings.HasPrefix(rawLine, "diff --git ") || hunkRangeRE.MatchString(rawLine)) {
		inPEMBody = false
	}
	if !inPEMBody && !strings.Contains(rawLine, "PRIVATE KEY") {
		if track {
			return rawLine, false, lineCutoff
		}
		return rawLine, false, -1
	}

	var out strings.Builder
	pos := 0
	n := len(rawLine)
	mappedCutoff := 0
	cutoffDone := !track

	if inPEMBody {
		fm := privateKeyFooterRE.FindStringIndex(rawLine[pos:])
		prefix := diffLinePrefix(rawLine)
		if fm == nil {
			red := prefix + "***REDACTED PEM KEY MATERIAL***"
			if track {
				if lineCutoff == 0 {
					return red, true, 0
				}
				return red, true, len(red)
			}
			return red, true, -1
		}
		fStart, fEnd := pos+fm[0], pos+fm[1]
		if fStart < len(prefix) {
			prefix = ""
		}
		if !cutoffDone && lineCutoff <= len(prefix) {
			mappedCutoff = lineCutoff
			cutoffDone = true
		}
		preFooter := rawLine[len(prefix):fStart]
		if preFooter != "" {
			out.WriteString(prefix)
			out.WriteString("***REDACTED PEM KEY MATERIAL*** ")
			out.WriteString(rawLine[fStart:fEnd])
		} else {
			out.WriteString(prefix)
			out.WriteString(rawLine[fStart:fEnd])
		}
		if !cutoffDone && lineCutoff <= fEnd {
			mappedCutoff = out.Len()
			cutoffDone = true
		}
		inPEMBody = false
		pos = fEnd
	}

	for pos < n {
		hm := privateKeyHeaderRE.FindStringIndex(rawLine[pos:])
		if hm == nil {
			if pos == 0 {
				if track {
					return rawLine, false, lineCutoff
				}
				return rawLine, false, -1
			}
			if !cutoffDone {
				mappedCutoff = out.Len() + (lineCutoff - pos)
				cutoffDone = true
			}
			out.WriteString(rawLine[pos:])
			break
		}
		hStart, hEnd := pos+hm[0], pos+hm[1]
		if !cutoffDone && lineCutoff <= hStart {
			mappedCutoff = out.Len() + (lineCutoff - pos)
			cutoffDone = true
		}
		out.WriteString(rawLine[pos:hStart])
		fm := privateKeyFooterRE.FindStringIndex(rawLine[hEnd:])
		if fm != nil {
			fStart, fEnd := hEnd+fm[0], hEnd+fm[1]
			out.WriteString(rawLine[hStart:hEnd])
			out.WriteString(" ***REDACTED PEM KEY MATERIAL*** ")
			out.WriteString(rawLine[fStart:fEnd])
			if !cutoffDone && lineCutoff <= fEnd {
				mappedCutoff = out.Len()
				cutoffDone = true
			}
			pos = fEnd
		} else {
			out.WriteString(rawLine[hStart:hEnd])
			out.WriteString(" (redacted)")
			if !cutoffDone {
				mappedCutoff = out.Len()
				cutoffDone = true
			}
			inPEMBody = true
			break
		}
	}

	if !cutoffDone {
		mappedCutoff = out.Len()
	}
	return out.String(), inPEMBody, mappedCutoff
}

// RedactSecretsInText redacts all detected non-placeholder secret tokens, URL credentials,
// and PEM private key blocks from text in strictly linear O(N) time.
func RedactSecretsInText(text string) string {
	out, _ := redactSecretsInTextWithCutoff(text, -1)
	return out
}

// SanitizeSubprocessErrorText strips ANSI/C1/terminal escape and BiDi control
// sequences, strips URL userinfo credentials (including short passwords,
// user-only tokens, email-style usernames, and passwords containing '@'), and
// redacts all detected secrets (tokens, PEM private key blocks, etc.) from
// subprocess error output in strictly linear O(N) time.
func SanitizeSubprocessErrorText(text string) string {
	if text == "" {
		return ""
	}
	cleaned := gitutil.StripTerminalControlsMultiline(text)
	if strings.Contains(cleaned, "://") && strings.Contains(cleaned, "@") {
		cleaned = urlUserinfoSubprocessRE.ReplaceAllString(cleaned, "${1}***REDACTED***@${3}")
	}
	return RedactSecretsInText(cleaned)
}

// FormatGitErrDetail returns a trimmed, terminal-safe, secret-sanitized error
// detail for a failed git subprocess, preferring stderr when non-empty and
// falling back to err.Error().
func FormatGitErrDetail(err error, stderr string) string {
	if s := strings.TrimSpace(SanitizeSubprocessErrorText(stderr)); s != "" {
		return s
	}
	if err != nil {
		if s := strings.TrimSpace(SanitizeSubprocessErrorText(err.Error())); s != "" {
			return s
		}
	}
	return ""
}

// redactSecretsInTextWithCutoff redacts secrets in text and, when cutoff >= 0, tracks the
// exact byte position in the redacted output corresponding to byte offset `cutoff` in the
// input. Any cutoff falling inside a redacted secret maps to the end of its replacement
// marker so markers are never split and unredacted bytes beyond the cutoff are excluded.
func redactSecretsInTextWithCutoff(text string, cutoff int) (string, int) {
	if text == "" {
		if cutoff > 0 {
			return text, 0
		}
		return text, cutoff
	}
	track := cutoff >= 0
	if track && cutoff > len(text) {
		cutoff = len(text)
	}

	// 1. Redact PEM private key blocks line-by-line (handles single-line, multiline, and PGP blocks).
	if strings.Contains(text, "PRIVATE KEY") && strings.Contains(text, "-----") {
		lines := strings.Split(text, "\n")
		outLines := make([]string, len(lines))
		inPEMBody := false
		rawStart := 0
		outPos := 0
		mappedCutoff := 0
		cutoffDone := !track
		for i, rawLine := range lines {
			rawEnd := rawStart + len(rawLine)
			if !cutoffDone && cutoff <= rawEnd {
				var outLineCutoff int
				outLines[i], inPEMBody, outLineCutoff = redactPEMLineWithCutoff(rawLine, inPEMBody, cutoff-rawStart)
				mappedCutoff = outPos + outLineCutoff
				cutoffDone = true
			} else {
				outLines[i], inPEMBody = redactPEMLine(rawLine, inPEMBody)
			}
			outPos += len(outLines[i]) + 1
			rawStart = rawEnd + 1
		}
		text = strings.Join(outLines, "\n")
		if track {
			if !cutoffDone {
				cutoff = len(text)
			} else {
				cutoff = mappedCutoff
			}
		}
	}

	return redactNonPEMSecretsWithCutoff(text, cutoff)
}

func redactNonPEMSecretsWithCutoff(text string, cutoff int) (string, int) {
	if text == "" {
		if cutoff > 0 {
			return text, 0
		}
		return text, cutoff
	}
	track := cutoff >= 0
	if track && cutoff > len(text) {
		cutoff = len(text)
	}

	// 2. Redact provider tokens.
	for _, rule := range tokenSecretRules {
		if !rule.hasAnyNeedle(text) {
			continue
		}
		matches := rule.pattern.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			continue
		}
		var b strings.Builder
		b.Grow(len(text))
		lastPos := 0
		changed := false
		mappedCutoff := 0
		cutoffDone := !track
		for _, m := range matches {
			pfxStart, pfxEnd := m[2], m[3]
			bodyStart, bodyEnd := m[4], m[5]
			if !rule.rightBoundaryOK(text, bodyEnd) {
				continue
			}
			prefix := text[pfxStart:pfxEnd]
			body := text[bodyStart:bodyEnd]
			if rule.ruleID == "aws_access_key" && (prefix+body) == "AKIAIOSFODNN7EXAMPLE" {
				continue
			}
			if isPlaceholderTokenBody(body) {
				continue
			}
			if !cutoffDone && cutoff <= pfxStart {
				mappedCutoff = b.Len() + (cutoff - lastPos)
				cutoffDone = true
			}
			b.WriteString(text[lastPos:pfxStart])
			b.WriteString(prefix)
			b.WriteString("***REDACTED***")
			if !cutoffDone && cutoff <= bodyEnd {
				mappedCutoff = b.Len()
				cutoffDone = true
			}
			lastPos = bodyEnd
			changed = true
		}
		if changed {
			if !cutoffDone {
				mappedCutoff = b.Len() + (cutoff - lastPos)
				cutoffDone = true
			}
			b.WriteString(text[lastPos:])
			text = b.String()
			if track {
				cutoff = mappedCutoff
			}
		}
	}

	// 3. Redact URL embedded credentials.
	if strings.Contains(text, "://") && strings.Contains(text, "@") {
		matches := urlEmbeddedCredsRE.FindAllStringSubmatchIndex(text, -1)
		if len(matches) > 0 {
			var b strings.Builder
			b.Grow(len(text))
			lastPos := 0
			changed := false
			mappedCutoff := 0
			cutoffDone := !track
			for _, m := range matches {
				fullStart, fullEnd := m[0], m[1]
				scheme := text[m[2]:m[3]]
				user := text[m[4]:m[5]]
				password := text[m[6]:m[7]]
				host := text[m[8]:m[9]]
				if isPlaceholderURLCreds(user, password, host) {
					continue
				}
				if !cutoffDone && cutoff <= fullStart {
					mappedCutoff = b.Len() + (cutoff - lastPos)
					cutoffDone = true
				}
				b.WriteString(text[lastPos:fullStart])
				b.WriteString(scheme)
				b.WriteString("***REDACTED***@")
				b.WriteString(host)
				if !cutoffDone && cutoff <= fullEnd {
					mappedCutoff = b.Len()
					cutoffDone = true
				}
				lastPos = fullEnd
				changed = true
			}
			if changed {
				if !cutoffDone {
					mappedCutoff = b.Len() + (cutoff - lastPos)
					cutoffDone = true
				}
				b.WriteString(text[lastPos:])
				text = b.String()
				if track {
					cutoff = mappedCutoff
				}
			}
		}
	}

	return text, cutoff
}

const (
	maxCompactSnippetWorkBytes = 8192
	// Longest secret rule match (urlEmbeddedCredsRE: scheme 14 + user 64 + ':' 1 + pass 512 + '@' 1 + host 128 = 720 B)
	// fits strictly inside 768 B, so any secret starting before len(work)-768 has full lookahead during redaction.
	compactSnippetTailGuardBytes = 768
)

// AdvancePEMState updates multiline PEM private-key block state after rawLine
// without allocating or running non-PEM secret regexes, preserving O(1) fast-path
// performance on benign document lines.
func AdvancePEMState(rawLine string, inPEMBody bool) bool {
	if !strings.Contains(rawLine, "PRIVATE KEY") {
		return inPEMBody
	}
	pos := 0
	n := len(rawLine)
	if inPEMBody {
		fm := privateKeyFooterRE.FindStringIndex(rawLine[pos:])
		if fm == nil {
			return true
		}
		inPEMBody = false
		pos = fm[1]
	}
	for pos < n {
		hm := privateKeyHeaderRE.FindStringIndex(rawLine[pos:])
		if hm == nil {
			return false
		}
		hEnd := pos + hm[1]
		fm := privateKeyFooterRE.FindStringIndex(rawLine[hEnd:])
		if fm == nil {
			return true
		}
		pos = hEnd + fm[1]
	}
	return inPEMBody
}

// RedactDocumentLine redacts PEM private-key blocks, provider tokens, and
// embedded URL credentials from a single non-diff document line while tracking
// multiline PEM state. Unlike diff-oriented PEM redaction, it never preserves
// leading '+', '-', or ' ' characters inside multiline PEM bodies (since Base64
// key material can legitimately start with '+').
func RedactDocumentLine(rawLine string, inPEMBody bool) (redacted string, nextInPEMBody bool) {
	if inPEMBody {
		if !strings.Contains(rawLine, "PRIVATE KEY") {
			return "***REDACTED PEM KEY MATERIAL***", true
		}
		fm := privateKeyFooterRE.FindStringIndex(rawLine)
		if fm == nil {
			return "***REDACTED PEM KEY MATERIAL***", true
		}
		prefix := rawLine[fm[0]:fm[1]]
		if fm[0] > 0 {
			prefix = "***REDACTED PEM KEY MATERIAL*** " + prefix
		}
		afterRed, next := RedactDocumentLine(rawLine[fm[1]:], false)
		return prefix + afterRed, next
	}

	if strings.Contains(rawLine, "PRIVATE KEY") && strings.Contains(rawLine, "-----") {
		pemRed, nextInPEM := redactPEMLine(rawLine, false)
		out, _ := redactNonPEMSecretsWithCutoff(pemRed, -1)
		return out, nextInPEM
	}
	out, _ := redactNonPEMSecretsWithCutoff(rawLine, -1)
	return out, false
}

// TruncateExcerptRunes trims surrounding whitespace and truncates s to at most
// maxRunes Unicode runes, cloning the returned substring so it never retains
// a large backing buffer.
func TruncateExcerptRunes(s string, maxRunes int) string {
	return truncateToMaxRunes(strings.TrimSpace(s), maxRunes)
}

func clampRuneBoundary(s string, end int) int {
	if end < 0 {
		return 0
	}
	if end > len(s) {
		end = len(s)
	}
	for end > 0 && end < len(s) && !utf8.RuneStart(s[end]) {
		end--
	}
	return end
}

func truncateToMaxRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return strings.Clone(s[:i])
		}
		count++
	}
	return strings.Clone(s)
}

// RedactLineExcerpt trims rawLine, tracks multiline PEM private-key state across lines,
// redacts detected secrets in O(1)-bounded working memory (8 KiB + 768 B lookahead guard)
// BEFORE truncating to at most maxRunes runes so secrets straddling maxRunes or byte 8192
// are completely redacted and never severed into unmatchable partial prefixes.
func RedactLineExcerpt(rawLine string, maxRunes int, inPEMBody bool) (excerpt string, nextInPEMBody bool) {
	nextInPEMBody = AdvancePEMState(rawLine, inPEMBody)
	if maxRunes <= 0 {
		return "", nextInPEMBody
	}
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return "", nextInPEMBody
	}

	const maxExcerptWorkBytes = maxCompactSnippetWorkBytes + compactSnippetTailGuardBytes
	work := trimmed
	workTruncated := false
	if len(work) > maxExcerptWorkBytes {
		end := clampRuneBoundary(work, maxExcerptWorkBytes)
		work = work[:end]
		workTruncated = true
	}

	var redacted string
	if inPEMBody {
		fm := privateKeyFooterRE.FindStringIndex(work)
		if fm == nil {
			redacted = "***REDACTED PEM KEY MATERIAL***"
		} else {
			fStart, fEnd := fm[0], fm[1]
			var prefixBuf strings.Builder
			if fStart > 0 {
				prefixBuf.WriteString("***REDACTED PEM KEY MATERIAL*** ")
			}
			prefixBuf.WriteString(work[fStart:fEnd])
			after := work[fEnd:]
			if workTruncated {
				rawCutoff := len(work) - compactSnippetTailGuardBytes
				if rawCutoff <= fEnd {
					redacted = prefixBuf.String()
				} else {
					afterRed, safeEnd := redactSecretsInTextWithCutoff(after, rawCutoff-fEnd)
					safeEnd = clampRuneBoundary(afterRed, safeEnd)
					redacted = prefixBuf.String() + afterRed[:safeEnd]
				}
			} else {
				redacted = prefixBuf.String() + RedactSecretsInText(after)
			}
		}
	} else if workTruncated {
		rawCutoff := len(work) - compactSnippetTailGuardBytes
		if rawCutoff < 0 {
			rawCutoff = 0
		}
		var safeEnd int
		redacted, safeEnd = redactSecretsInTextWithCutoff(work, rawCutoff)
		safeEnd = clampRuneBoundary(redacted, safeEnd)
		redacted = redacted[:safeEnd]
	} else {
		redacted = RedactSecretsInText(work)
	}

	return truncateToMaxRunes(redacted, maxRunes), nextInPEMBody
}

// ExtractRedactedSnippet builds a compact, secret-redacted 1-to-3 line snippet
// directly from lines[startLine-1:endLine] without copying arbitrarily long source
// lines into an intermediate builder.
func ExtractRedactedSnippet(lines []string, startLine, endLine int) string {
	if len(lines) == 0 || startLine <= 0 || startLine > len(lines) {
		return ""
	}
	if endLine < startLine {
		endLine = startLine
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	var selected [3]string
	collected := 0
	for ln := startLine; ln <= endLine && collected < 3; ln++ {
		trimmed := strings.TrimSpace(lines[ln-1])
		if trimmed == "" {
			continue
		}
		selected[collected] = trimmed
		collected++
	}
	if collected == 0 {
		return ""
	}
	return compactSnippetLines(selected[:collected])
}

// CompactSnippet redacts secrets (including multiline PEM blocks and tokens
// straddling truncation boundaries via an 8 KiB + 768 B tail-guard window),
// collapses whitespace, and truncates to maxSnippetChars in O(1) bounded memory/time.
func CompactSnippet(text string) string {
	return compactSnippet(text)
}

// compactSnippet redacts secrets, collapses whitespace, and truncates to maxSnippetChars
// in O(1) bounded memory/time regardless of input size (never allocates strings.Fields or
// full-string []rune slices over unbounded inputs).
func compactSnippet(text string) string {
	if text == "" {
		return ""
	}
	return compactSnippetLines([]string{text})
}

func compactSnippetLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}

	// Phase 1: stream each line directly into a bounded <=8 KiB working buffer,
	// collapsing horizontal whitespace and preserving '\n' between non-empty lines
	// so multiline PEM redaction still triggers without copying oversized source lines.
	workCap := 0
	for _, line := range lines {
		workCap += len(line)
		if workCap >= maxCompactSnippetWorkBytes {
			workCap = maxCompactSnippetWorkBytes
			break
		}
	}
	if workCap == 0 {
		return ""
	}
	var work strings.Builder
	work.Grow(workCap)

	pendingSpace := false
	pendingNewline := false
	workTruncated := false

outer:
	for lineIdx, line := range lines {
		if lineIdx > 0 && work.Len() > 0 {
			pendingNewline = true
			pendingSpace = false
		}
		i := 0
		n := len(line)
		for i < n {
			r, sz := utf8.DecodeRuneInString(line[i:])
			if r == '\n' {
				if work.Len() > 0 {
					pendingNewline = true
					pendingSpace = false
				}
				i += sz
				continue
			}
			if unicode.IsSpace(r) {
				if work.Len() > 0 && !pendingNewline {
					pendingSpace = true
				}
				i += sz
				continue
			}
			need := sz
			if work.Len() > 0 && (pendingNewline || pendingSpace) {
				need++
			}
			if work.Len()+need > maxCompactSnippetWorkBytes {
				workTruncated = true
				break outer
			}
			if work.Len() > 0 {
				if pendingNewline {
					work.WriteByte('\n')
				} else if pendingSpace {
					work.WriteByte(' ')
				}
			}
			pendingNewline = false
			pendingSpace = false
			work.WriteString(line[i : i+sz])
			i += sz
		}
	}
	if work.Len() == 0 {
		return ""
	}

	// Phase 2: redact secrets on the bounded working buffer (<=8 KiB).
	// When Phase 1 truncated the input, drop the mapped trailing guard window (768 B of
	// pre-redaction work bytes) so a secret split across the 8 KiB cutoff can never leak
	// unredacted bytes into the snippet if an earlier huge token/PEM shrank the buffer.
	workStr := work.String()
	var redacted string
	if workTruncated {
		rawCutoff := len(workStr) - compactSnippetTailGuardBytes
		if rawCutoff < 0 {
			rawCutoff = 0
		}
		var safeEnd int
		redacted, safeEnd = redactSecretsInTextWithCutoff(workStr, rawCutoff)
		if safeEnd < 0 {
			safeEnd = 0
		}
		if safeEnd > len(redacted) {
			safeEnd = len(redacted)
		}
		for safeEnd > 0 && safeEnd < len(redacted) && !utf8.RuneStart(redacted[safeEnd]) {
			safeEnd--
		}
		redacted = redacted[:safeEnd]
	} else {
		redacted = RedactSecretsInText(workStr)
	}

	// Phase 3: stream-collapse all whitespace (including '\n') and stop once maxSnippetChars
	// runes are exceeded, preserving exact prior truncation semantics.
	var out strings.Builder
	outCap := len(redacted)
	if outCap > maxSnippetChars*4 {
		outCap = maxSnippetChars * 4
	}
	out.Grow(outCap)

	runeCount := 0
	prefixEndByte := 0
	pendingOutSpace := false
	exceeded := workTruncated
	prefixLimit := maxSnippetChars - 3

	for _, r := range redacted {
		if unicode.IsSpace(r) {
			if runeCount > 0 {
				pendingOutSpace = true
			}
			continue
		}
		if pendingOutSpace {
			if runeCount >= maxSnippetChars {
				exceeded = true
				break
			}
			out.WriteByte(' ')
			runeCount++
			if runeCount <= prefixLimit {
				prefixEndByte = out.Len()
			}
			pendingOutSpace = false
		}
		if runeCount >= maxSnippetChars {
			exceeded = true
			break
		}
		out.WriteRune(r)
		runeCount++
		if runeCount <= prefixLimit {
			prefixEndByte = out.Len()
		}
	}

	if !exceeded {
		return out.String()
	}
	prefix := strings.TrimRightFunc(out.String()[:prefixEndByte], unicode.IsSpace)
	return prefix + "..."
}

// MarshalJSONNoEscape marshals v to compact JSON without HTML-escaping '<', '>', or '&',
// trimming the trailing newline emitted by json.Encoder.Encode.
func MarshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// RedactStringSlice returns a newly allocated slice of the same length as src
// with RedactSecretsInText applied to every element. A nil input returns a
// non-nil empty slice so JSON marshaling always emits [] rather than null.
func RedactStringSlice(src []string) []string {
	out := make([]string, len(src))
	for i, s := range src {
		out[i] = RedactSecretsInText(s)
	}
	return out
}

// PythonReprString formats s using Python's repr(str) quoting rules so detail
// messages and CLI table rows match Python `check-bar` byte-for-byte.
func PythonReprString(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteByte(quote)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}
