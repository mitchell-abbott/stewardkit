package prescreens

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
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
	findings := []PrescreenFinding{}
	if diffText == "" {
		return findings
	}

	normExempt := normalizeExemptPatterns(exemptPatterns)

	WalkDiffAddedLines(diffText, repoSubpath, func(entry DiffAddedLine) bool {
		if len(normExempt) > 0 && isPathExempt(entry.Path, normExempt) {
			return true
		}

		added := entry.Text

		// 1. Private key headers ALWAYS flag (never placeholder-exempt).
		if strings.Contains(added, "PRIVATE KEY") {
			if pkMatch := privateKeyHeaderRE.FindString(added); pkMatch != "" {
				findings = append(findings, PrescreenFinding{
					Category: CategorySecret,
					RuleID:   "private_key_header",
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  "Private key PEM header detected in added line",
					Snippet:  pkMatch + " (redacted)",
				})
				if len(findings) >= maxFindingsPerCategory {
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
				findings = append(findings, PrescreenFinding{
					Category: CategorySecret,
					RuleID:   rule.ruleID,
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  rule.summary,
					Snippet:  prefix + "***REDACTED***",
				})
				if len(findings) >= maxFindingsPerCategory {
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
				findings = append(findings, PrescreenFinding{
					Category: CategorySecret,
					RuleID:   "url_embedded_credentials",
					Severity: SeverityFail,
					Path:     entry.Path,
					Line:     intPtr(entry.Line),
					Summary:  "Potential credentials embedded in URL detected in added line",
					Snippet:  scheme + "***REDACTED***@" + host,
				})
				if len(findings) >= maxFindingsPerCategory {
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
	if inPEMBody && (strings.HasPrefix(rawLine, "diff --git ") || hunkRangeRE.MatchString(rawLine)) {
		inPEMBody = false
	}

	var out strings.Builder
	pos := 0
	n := len(rawLine)

	if inPEMBody {
		fm := privateKeyFooterRE.FindStringIndex(rawLine[pos:])
		prefix := diffLinePrefix(rawLine)
		if fm == nil {
			return prefix + "***REDACTED PEM KEY MATERIAL***", true
		}
		fStart, fEnd := pos+fm[0], pos+fm[1]
		preFooter := rawLine[len(prefix):fStart]
		if preFooter != "" {
			out.WriteString(prefix)
			out.WriteString("***REDACTED PEM KEY MATERIAL*** ")
			out.WriteString(rawLine[fStart:fEnd])
		} else {
			out.WriteString(prefix)
			out.WriteString(rawLine[fStart:fEnd])
		}
		inPEMBody = false
		pos = fEnd
	}

	for pos < n {
		hm := privateKeyHeaderRE.FindStringIndex(rawLine[pos:])
		if hm == nil {
			out.WriteString(rawLine[pos:])
			break
		}
		hStart, hEnd := pos+hm[0], pos+hm[1]
		out.WriteString(rawLine[pos:hStart])
		fm := privateKeyFooterRE.FindStringIndex(rawLine[hEnd:])
		if fm != nil {
			fStart, fEnd := hEnd+fm[0], hEnd+fm[1]
			out.WriteString(rawLine[hStart:hEnd])
			out.WriteString(" ***REDACTED PEM KEY MATERIAL*** ")
			out.WriteString(rawLine[fStart:fEnd])
			pos = fEnd
		} else {
			out.WriteString(rawLine[hStart:hEnd])
			out.WriteString(" (redacted)")
			inPEMBody = true
			break
		}
	}

	return out.String(), inPEMBody
}

// RedactSecretsInText redacts all detected non-placeholder secret tokens, URL credentials,
// and PEM private key blocks from text in strictly linear O(N) time.
func RedactSecretsInText(text string) string {
	if text == "" {
		return text
	}

	// 1. Redact PEM private key blocks line-by-line (handles single-line, multiline, and PGP blocks).
	if strings.Contains(text, "PRIVATE KEY") && strings.Contains(text, "-----") {
		lines := strings.Split(text, "\n")
		outLines := make([]string, len(lines))
		inPEMBody := false
		for i, rawLine := range lines {
			outLines[i], inPEMBody = redactPEMLine(rawLine, inPEMBody)
		}
		text = strings.Join(outLines, "\n")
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
			b.WriteString(text[lastPos:pfxStart])
			b.WriteString(prefix)
			b.WriteString("***REDACTED***")
			lastPos = bodyEnd
			changed = true
		}
		if changed {
			b.WriteString(text[lastPos:])
			text = b.String()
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
			for _, m := range matches {
				fullStart, fullEnd := m[0], m[1]
				scheme := text[m[2]:m[3]]
				user := text[m[4]:m[5]]
				password := text[m[6]:m[7]]
				host := text[m[8]:m[9]]
				if isPlaceholderURLCreds(user, password, host) {
					continue
				}
				b.WriteString(text[lastPos:fullStart])
				b.WriteString(scheme)
				b.WriteString("***REDACTED***@")
				b.WriteString(host)
				lastPos = fullEnd
				changed = true
			}
			if changed {
				b.WriteString(text[lastPos:])
				text = b.String()
			}
		}
	}

	return text
}

// compactSnippet redacts secrets, collapses whitespace, and truncates to maxSnippetChars.
func compactSnippet(text string) string {
	redacted := RedactSecretsInText(text)
	collapsed := strings.Join(strings.Fields(redacted), " ")
	if utf8.RuneCountInString(collapsed) <= maxSnippetChars {
		return collapsed
	}
	runes := []rune(collapsed)
	prefix := strings.TrimRightFunc(string(runes[:maxSnippetChars-3]), unicode.IsSpace)
	return prefix + "..."
}
