// Package checkbar implements StewardKit's automated Bar gate checker
// (`stewardkit check-bar`):
//  1. protected_files: no unapproved modifications to bar.protected_files across
//     committed branch diffs (merge-base..HEAD), staged changes, and working tree.
//  2. doc_readers: zero test files across all 27 supported languages reading
//     repository Markdown docs instead of testing application behavior.
//  3. no_test_figures_in_docs: zero concrete test figures leaked into docs.tests
//     prose when bar.no_test_figures_in_docs = true.
//  4. Folded static pre-screens: secret_scan, python_compat, and advisory
//     perf_prescreen (when enabled).
package checkbar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxUntrackedDiffFiles  = 100
	maxUntrackedFileBytes  = 256 * 1024
	maxUntrackedTotalBytes = 1024 * 1024
)

// CheckBarError is returned when RunCheckBar cannot validate inputs, mode, or git state.
type CheckBarError struct {
	Msg string
	Err error
}

func (e *CheckBarError) Error() string {
	return e.Msg
}

func (e *CheckBarError) Unwrap() error {
	return e.Err
}

// FigureViolation represents a concrete numeric/date/currency test figure detected
// in docs.tests prose.
type FigureViolation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Match   string `json:"match"`
	Reason  string `json:"reason"`
	Excerpt string `json:"excerpt"`
}

// CheckBarReport is the structured result returned by RunCheckBar.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type CheckBarReport struct {
	OK                  bool                           `json:"ok"`
	Mode                string                         `json:"mode"`
	RepoRoot            string                         `json:"repo"`
	BaseRef             *string                        `json:"base_ref"`
	AllowProtected      bool                           `json:"allow_protected"`
	Checks              []checks.CheckResult           `json:"checks"`
	ProtectedViolations []string                       `json:"protected_violations"`
	DocReaders          []testparsers.DocReaderFinding `json:"doc_readers"`
	FigureViolations    []FigureViolation              `json:"figure_violations"`
	PrescreenFindings   []prescreens.PrescreenFinding  `json:"prescreen_findings"`
	ParseErrors         []string                       `json:"parse_errors"`
}

// ToDict returns a JSON-compatible map matching Python `check-bar --json` 1:1,
// applying mandatory defense-in-depth secret redaction on prescreen finding snippets.
func (r *CheckBarReport) ToDict() map[string]any {
	checksOut := make([]map[string]any, 0, len(r.Checks))
	for _, c := range r.Checks {
		checksOut = append(checksOut, map[string]any{
			"name":   c.Name,
			"status": c.Status,
			"detail": c.Detail,
		})
	}

	protOut := make([]string, len(r.ProtectedViolations))
	copy(protOut, r.ProtectedViolations)

	docReadersOut := make([]map[string]any, 0, len(r.DocReaders))
	for _, dr := range r.DocReaders {
		docReadersOut = append(docReadersOut, map[string]any{
			"file":      dr.File,
			"test_name": dr.TestName,
			"line":      dr.Line,
			"doc_ref":   dr.DocRef,
			"language":  dr.Language,
		})
	}

	figOut := make([]map[string]any, 0, len(r.FigureViolations))
	for _, fv := range r.FigureViolations {
		figOut = append(figOut, map[string]any{
			"file":    fv.File,
			"line":    fv.Line,
			"match":   fv.Match,
			"reason":  fv.Reason,
			"excerpt": fv.Excerpt,
		})
	}

	psOut := make([]map[string]any, 0, len(r.PrescreenFindings))
	for _, pf := range r.PrescreenFindings {
		psOut = append(psOut, pf.ToDict())
	}

	parseErrOut := make([]string, len(r.ParseErrors))
	copy(parseErrOut, r.ParseErrors)

	var baseVal any
	if r.BaseRef != nil {
		baseVal = *r.BaseRef
	}

	return map[string]any{
		"ok":                   r.OK,
		"mode":                 r.Mode,
		"repo":                 r.RepoRoot,
		"base_ref":             baseVal,
		"allow_protected":      r.AllowProtected,
		"checks":               checksOut,
		"protected_violations": protOut,
		"doc_readers":          docReadersOut,
		"figure_violations":    figOut,
		"prescreen_findings":   psOut,
		"parse_errors":         parseErrOut,
	}
}

// Options configures RunCheckBar.
// A nil IncludePrescreens defaults to true.
type Options struct {
	BaseRef           *string
	AllowProtected    bool
	IncludePrescreens *bool
	HomeDir           string
}

// Bool returns a pointer to v for optional boolean Options fields.
func Bool(v bool) *bool {
	return &v
}

// String returns a pointer to v for optional string Options fields.
func String(v string) *string {
	return &v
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

var (
	oidHexRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

	// Safe technical non-figure tokens stripped from prose before figure matching.
	// Split by leading-token class and guarded by cheap literal byte checks so
	// digit-heavy lines (e.g. "alpha 1,000,000,...") never wake digit-leading NFAs.
	// All patterns match against ASCII-lowercased prose (zero unicode.SimpleFold).
	safeTechLetterRE = regexp.MustCompile(
		`(` +
			`\b(?:utf|iso|sha|md|aes|rsa|ecdsa|base|pkcs|ieee|ecma|hcl|tls|ssl|https|http|html|css|es|ipv|oauth|posix|ascii|ansi)[/\s#-]?\d+(?:[.-]\d+)*` +
			`|\b(?:rfc|pep|cve|cwe|wcag)\s+\d+(?:\.\d+)*` +
			`|\bv\d+(?:\.\d+)*` +
			`)|(` +
			`\b(?:python|windows|macos|linux|node\.js|node|go|rust|java|kotlin|swift|php|ruby|perl|lua|dart|scala|elixir|gleam|zig|vb|c#|c\+\+)\s+\d+(?:\.\d+)*\+?` +
			`)`,
	)
	safeTechRatioRE   = regexp.MustCompile(`\b\d+:\d+`)
	safeTechHyphenRE  = regexp.MustCompile(`\b\d+(?:-level|-column|-item|-based|-bit|-way|-to-\d+|-byte|-part|-line|-step|-stage|-tier|-pass)`)
	safeTechSectionRE = regexp.MustCompile(`§\d+(?:\.\d+)*`)
	safeTech83RE      = regexp.MustCompile(`\b8\.3\b`)
)

type figurePatternSpec struct {
	reason            string
	re                *regexp.Regexp
	matchLower        bool
	rejectPrevDigit   bool
	rejectPrevComma   bool
	requireTrailingWB bool
}

// Concrete test-figure patterns in priority order (strictly linear-time RE2).
// Case-insensitive patterns match against ASCII-lowercased prose to avoid
// per-byte unicode.SimpleFold overhead while preserving exact byte offsets.
var figurePatterns = []figurePatternSpec{
	{
		reason: "currency",
		re:     regexp.MustCompile(`[$€£¥]\s*\d[\d,]*(?:\.\d+)?`),
	},
	{
		reason:          "percentage",
		re:              regexp.MustCompile(`\b\d+(?:\.\d+)?%`),
		rejectPrevDigit: true,
	},
	{
		reason: "iso_date",
		re:     regexp.MustCompile(`\b(?:19|20)\d{2}-\d{2}-\d{2}\b`),
	},
	{
		reason:     "quantity_with_unit",
		matchLower: true,
	},
	{
		reason:     "assertion_figure",
		matchLower: true,
		re: regexp.MustCompile(
			`\b(?:returns?|expects?|asserts?|yields?|equals?|produces?|computes?|totals?` +
				`|exits?(?:\s+with)?(?:\s+code)?|status(?:\s+code)?|exit\s+code` +
				`|count\s+of|score\s+of|limit\s+of|threshold\s+of)\s+` +
				`-?\d+(?:,\d{3})*(?:\.\d+)?`,
		),
		requireTrailingWB: true,
	},
	{
		reason:            "decimal_number",
		re:                regexp.MustCompile(`\b\d+\.\d+`),
		rejectPrevDigit:   true,
		requireTrailingWB: true,
	},
}

var skipDocsDirs = map[string]bool{
	".git":          true,
	".venv":         true,
	"venv":          true,
	"node_modules":  true,
	"__pycache__":   true,
	".pytest_cache": true,
	"dist":          true,
	"build":         true,
	"target":        true,
	"vendor":        true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	".dart_tool":    true,
	".gradle":       true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	".next":         true,
	".nuxt":         true,
	".terraform":    true,
	"coverage":      true,
}

var quantityUnits = map[string]bool{
	"ms": true, "sec": true, "secs": true, "second": true, "seconds": true,
	"minute": true, "minutes": true, "min": true, "mins": true,
	"hour": true, "hours": true, "hr": true, "hrs": true,
	"day": true, "days": true,
	"byte": true, "bytes": true, "kb": true, "kib": true,
	"mb": true, "mib": true, "gb": true, "gib": true,
	"item": true, "items": true, "row": true, "rows": true, "entries": true,
	"file": true, "files": true, "line": true, "lines": true,
	"test": true, "tests": true, "case": true, "cases": true,
	"error": true, "errors": true, "warning": true, "warnings": true,
	"retries": true, "attempt": true, "attempts": true,
	"char": true, "chars": true, "character": true, "characters": true,
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isWordBeforeByte(s string, idx int) bool {
	if idx <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:idx])
	return isWordRune(r)
}

// findQuantityWithUnitMatches matches Python's `quantity_with_unit` pattern
// (`(?<![\d,])\b\d++(?:,\d{3})*+(?:\.\d++)?+\s*+(?:ms|...|characters?)\b`)
// in strictly O(len(s)) single-pass time with zero regex NFA overhead.
func findQuantityWithUnitMatches(lower string) [][2]int {
	var out [][2]int
	n := len(lower)
	for i := 0; i < n; {
		if !isASCIIDigit(lower[i]) {
			i++
			continue
		}
		if i > 0 && (lower[i-1] == ',' || isWordBeforeByte(lower, i)) {
			for i < n && isASCIIDigit(lower[i]) {
				i++
			}
			continue
		}
		start := i
		j := i + 1
		for j < n && isASCIIDigit(lower[j]) {
			j++
		}
		for j+3 < n && lower[j] == ',' && isASCIIDigit(lower[j+1]) && isASCIIDigit(lower[j+2]) && isASCIIDigit(lower[j+3]) {
			j += 4
		}
		afterComma := j
		if j+1 < n && lower[j] == '.' && isASCIIDigit(lower[j+1]) {
			j += 2
			for j < n && isASCIIDigit(lower[j]) {
				j++
			}
		}
		for j < n && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r' || lower[j] == '\f' || lower[j] == '\v') {
			j++
		}
		wStart := j
		for j < n && lower[j] >= 'a' && lower[j] <= 'z' {
			j++
		}
		wEnd := j
		if wEnd > wStart && quantityUnits[lower[wStart:wEnd]] && !isWordAtByte(lower, wEnd) {
			out = append(out, [2]int{start, wEnd})
			i = wEnd
			continue
		}
		i = afterComma
	}
	return out
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func isWordAtByte(s string, idx int) bool {
	if idx < 0 || idx >= len(s) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s[idx:])
	return isWordRune(r)
}

func asciiLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func scanProseFlags(s string) (hasDigit, hasLetter bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
		}
		if hasDigit && hasLetter {
			return true, true
		}
	}
	return hasDigit, hasLetter
}

func replaceAllWithTrailingWB(s string, lower string, re *regexp.Regexp, checkTrailingWB bool) string {
	matches := re.FindAllStringIndex(lower, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if checkTrailingWB && isWordAtByte(s, end) {
			continue
		}
		b.WriteString(s[pos:start])
		b.WriteByte(' ')
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

func stripSafeTechTokens(s string) string {
	hasDigit, hasLetter := scanProseFlags(s)
	if !hasDigit {
		return s
	}
	// 1. Letter-prefixed tokens first (so e.g. UTF-8:1, v2-level, v8.3 match leftmost).
	if hasLetter {
		lower := asciiLower(s)
		if matches := safeTechLetterRE.FindAllStringSubmatchIndex(lower, -1); len(matches) > 0 {
			var b strings.Builder
			b.Grow(len(s))
			pos := 0
			for _, m := range matches {
				start, end := m[0], m[1]
				if m[2] != -1 && isWordAtByte(s, end) {
					continue
				}
				b.WriteString(s[pos:start])
				b.WriteByte(' ')
				pos = end
			}
			b.WriteString(s[pos:])
			s = b.String()
		}
	}
	// 2. Digit- and symbol-prefixed tokens guarded by cheap literal byte checks.
	if strings.IndexByte(s, ':') >= 0 {
		s = replaceAllWithTrailingWB(s, s, safeTechRatioRE, true)
	}
	if strings.IndexByte(s, '-') >= 0 {
		s = replaceAllWithTrailingWB(s, asciiLower(s), safeTechHyphenRE, true)
	}
	if strings.Contains(s, "§") {
		s = replaceAllWithTrailingWB(s, s, safeTechSectionRE, false)
	}
	if strings.Contains(s, "8.3") {
		s = replaceAllWithTrailingWB(s, s, safeTech83RE, false)
	}
	return s
}

func isHeadingLine(line string) bool {
	trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "#") {
		return false
	}
	count := 0
	for count < len(trimmed) && trimmed[count] == '#' {
		count++
	}
	if count < 1 || count > 6 {
		return false
	}
	if count == len(trimmed) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(trimmed[count:])
	return unicode.IsSpace(r)
}

func validateBarBaseRef(ref string) (string, error) {
	if err := gitutil.ValidateGitRef(ref); err != nil {
		if ref == "" {
			return "", &CheckBarError{Msg: "base ref must be a non-empty git ref", Err: err}
		}
		if strings.HasPrefix(ref, "-") {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("invalid base ref %s: must not start with '-'", PythonReprString(ref)),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("invalid base ref %s: must not contain whitespace or control characters", PythonReprString(ref)),
			Err: err,
		}
	}
	return ref, nil
}

// stripInlineCodeSpans replaces CommonMark inline backtick code spans with spaces
// in strictly O(len(line)) time and O(len(line)) space.
func stripInlineCodeSpans(line string) string {
	if strings.IndexByte(line, '`') < 0 {
		return line
	}
	type tickRun struct {
		start   int
		end     int
		tickLen int
	}
	var runs []tickRun
	byLen := make(map[int][]int)

	n := len(line)
	for i := 0; i < n; {
		if line[i] != '`' {
			i++
			continue
		}
		j := i + 1
		for j < n && line[j] == '`' {
			j++
		}
		tickLen := j - i
		runIdx := len(runs)
		runs = append(runs, tickRun{start: i, end: j, tickLen: tickLen})
		byLen[tickLen] = append(byLen[tickLen], runIdx)
		i = j
	}

	var out strings.Builder
	out.Grow(n)
	pos := 0
	r := 0
	totalRuns := len(runs)
	for r < totalRuns {
		run := runs[r]
		if run.start < pos {
			r++
			continue
		}
		q := byLen[run.tickLen]
		for len(q) > 0 && q[0] <= r {
			q = q[1:]
		}
		if len(q) > 0 {
			closeR := q[0]
			q = q[1:]
			byLen[run.tickLen] = q
			closeEnd := runs[closeR].end
			out.WriteString(line[pos:run.start])
			out.WriteByte(' ')
			pos = closeEnd
			r = closeR + 1
		} else {
			byLen[run.tickLen] = q
			out.WriteString(line[pos:run.end])
			pos = run.end
			r++
		}
	}
	if pos < n {
		out.WriteString(line[pos:])
	}
	return out.String()
}

func normalizeExemptPatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		norm := strings.ReplaceAll(raw, `\`, "/")
		for strings.HasPrefix(norm, "./") {
			norm = norm[2:]
		}
		norm = strings.Trim(norm, "/")
		if norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func isPathExempt(relPath string, exemptPatterns []string) bool {
	if len(exemptPatterns) == 0 {
		return false
	}
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	baseLower := strings.ToLower(path.Base(norm))
	if baseLower == ".stewardkit.toml" || baseLower == ".stewardkit.local.toml" {
		return false
	}
	for _, ex := range exemptPatterns {
		if norm == ex || strings.HasPrefix(norm, ex+"/") {
			return true
		}
	}
	return false
}

func isPathProtected(relPath string, protectedPatterns []string, caseInsensitive bool) bool {
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	if caseInsensitive {
		normSegs := strings.Split(norm, "/")
		for _, prot := range protectedPatterns {
			protSegs := strings.Split(prot, "/")
			if len(normSegs) < len(protSegs) {
				continue
			}
			matched := true
			for i := range protSegs {
				if !strings.EqualFold(normSegs[i], protSegs[i]) {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}
	for _, prot := range protectedPatterns {
		if norm == prot || strings.HasPrefix(norm, prot+"/") {
			return true
		}
	}
	return false
}

func toRepoRel(gitPath, repoSubpath string) (string, bool) {
	norm := strings.TrimLeft(gitPath, "/")
	if repoSubpath == "" {
		return norm, true
	}
	prefix := repoSubpath + "/"
	if strings.HasPrefix(norm, prefix) {
		return norm[len(prefix):], true
	}
	if norm == repoSubpath {
		return ".", true
	}
	return norm, false
}

func isGitIgnorecase(ctx context.Context, gitToplevel string) bool {
	res, err := gitutil.RunGit(ctx, gitToplevel, "config", "--bool", "--get", "core.ignorecase")
	if err != nil {
		return runtime.GOOS == "windows"
	}
	val := strings.ToLower(strings.TrimSpace(res.Stdout))
	switch val {
	case "true":
		return true
	case "false":
		return false
	default:
		return runtime.GOOS == "windows"
	}
}

func parseDiffChangedPathsZ(raw, repoSubpath string) []string {
	tokens := strings.Split(raw, "\x00")
	var out []string
	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			for _, candidate := range [2]string{oldGit, newGit} {
				rel, inside := toRepoRel(candidate, repoSubpath)
				if inside && rel != "" && rel != "." {
					out = append(out, rel)
				}
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := toRepoRel(gitPath, repoSubpath)
			if inside && rel != "" && rel != "." {
				out = append(out, rel)
			}
		}
	}
	return out
}

func parsePorcelainChangedPathsZ(raw, repoSubpath string) []string {
	tokens := strings.Split(raw, "\x00")
	var out []string
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		if xy == "!!" {
			continue
		}
		destGit := entry[3:]
		destRel, destInside := toRepoRel(destGit, repoSubpath)
		if destInside && destRel != "" && destRel != "." {
			out = append(out, destRel)
		}
		if strings.ContainsAny(xy, "RC") {
			if idx < total {
				srcGit := tokens[idx]
				idx++
				srcRel, srcInside := toRepoRel(srcGit, repoSubpath)
				if srcInside && srcRel != "" && srcRel != "." {
					out = append(out, srcRel)
				}
			}
		}
	}
	return out
}

func gitErrDetail(res gitutil.RunResult, err error) string {
	if s := strings.TrimSpace(res.Stderr); s != "" {
		return s
	}
	if res.ExitCode == -1 {
		if errors.Is(err, gitutil.ErrOutputTooLarge) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return err.Error()
		}
		return "git unavailable"
	}
	return ""
}

func resolveGitToplevelAndSubpath(root, toplevelStr string) (gitToplevel, repoSubpath string, err error) {
	gitToplevel, err = fsutil.ResolveDirStrictCycles(toplevelStr)
	if err != nil {
		return "", "", err
	}
	relSub, err := filepath.Rel(gitToplevel, root)
	if err != nil {
		return "", "", err
	}
	if relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) || filepath.IsAbs(relSub) {
		return "", "", fmt.Errorf("repository root %s is not inside git worktree %s", root, gitToplevel)
	}
	if relSub == "." {
		return gitToplevel, "", nil
	}
	return gitToplevel, filepath.ToSlash(relSub), nil
}

func checkProtectedFiles(
	ctx context.Context,
	root string,
	cfg *config.Config,
	explicitBaseRef *string,
	allowProtected bool,
) (checks.CheckResult, []string, error) {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no bar.protected_files)",
		}, []string{}, nil
	}
	if len(cfg.Bar.ProtectedFiles) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}, []string{}, nil
	}

	protectedPatterns := normalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}, []string{}, nil
	}

	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil {
		if topRes.ExitCode == -1 {
			return checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusWarn,
				Detail: "git executable not available; cannot verify protected_files",
			}, []string{}, nil
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: "not a git repository; cannot verify protected_files",
		}, []string{}, nil
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	if toplevelStr == "" {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: "not a git repository; cannot verify protected_files",
		}, []string{}, nil
	}

	gitToplevel, repoSubpath, err := resolveGitToplevelAndSubpath(root, toplevelStr)
	if err != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve git worktree for %s: %v", root, err),
			Err: err,
		}
	}

	scope := "."
	if repoSubpath != "" {
		scope = ":(literal)" + repoSubpath
	}

	rawBase := cfg.Git.DefaultBranch
	if explicitBaseRef != nil {
		rawBase = *explicitBaseRef
	}
	effectiveBase, err := validateBarBaseRef(rawBase)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}

	changedPaths := make(map[string]bool)
	var advisoryNote string

	// 1. Committed diff merge-base..HEAD
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := ""
	if headErr == nil {
		headSHA = strings.TrimSpace(headRes.Stdout)
	}
	if headSHA == "" || !oidHexRE.MatchString(headSHA) {
		if explicitBaseRef != nil {
			baseProbe, probeErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
			if probeErr != nil || !oidHexRE.MatchString(strings.TrimSpace(baseProbe.Stdout)) {
				return checks.CheckResult{}, nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
		}
		advisoryNote = "HEAD has no commits yet; inspected working tree only"
	} else {
		baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
		baseSHA := ""
		if baseErr == nil {
			baseSHA = strings.TrimSpace(baseRes.Stdout)
		}
		if baseSHA == "" || !oidHexRE.MatchString(baseSHA) {
			if explicitBaseRef != nil {
				return checks.CheckResult{}, nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
			advisoryNote = fmt.Sprintf("base ref %s not found; inspected working tree only", PythonReprString(effectiveBase))
		} else {
			mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA)
			mbSHA := ""
			if mbErr == nil {
				mbSHA = strings.TrimSpace(mbRes.Stdout)
			}
			diffBase := baseSHA
			if oidHexRE.MatchString(mbSHA) {
				diffBase = mbSHA
			}
			diffRes, diffErr := gitutil.RunGit(
				ctx,
				gitToplevel,
				"-c", "core.quotepath=false",
				"diff",
				"--no-ext-diff",
				"--no-textconv",
				"--no-color",
				"--name-status",
				"-z",
				diffBase+".."+headSHA,
				"--",
				scope,
			)
			if diffErr != nil {
				return checks.CheckResult{}, nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to inspect git diff against %s: %s", PythonReprString(effectiveBase), gitErrDetail(diffRes, diffErr)),
					Err: diffErr,
				}
			}
			for _, rel := range parseDiffChangedPathsZ(diffRes.Stdout, repoSubpath) {
				changedPaths[rel] = true
			}
		}
	}

	// 2. Working tree and staged index changes
	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--untracked-files=all",
		"--",
		scope,
	)
	if statusErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", gitErrDetail(statusRes, statusErr)),
			Err: statusErr,
		}
	}
	for _, rel := range parsePorcelainChangedPathsZ(statusRes.Stdout, repoSubpath) {
		changedPaths[rel] = true
	}

	caseInsensitive := isGitIgnorecase(ctx, gitToplevel)
	violations := make([]string, 0)
	for rel := range changedPaths {
		if isPathProtected(rel, protectedPatterns, caseInsensitive) {
			violations = append(violations, rel)
		}
	}
	sort.Strings(violations)

	if len(violations) > 0 {
		sample := strings.Join(violations, ", ")
		if allowProtected {
			return checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("protected file(s) modified (allowed via --allow-protected): %s", sample),
			}, violations, nil
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"protected file(s) modified without approval: %s \u2014 obtain owner approval or pass --allow-protected",
				sample,
			),
		}, violations, nil
	}

	if advisoryNote != "" {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("no protected files modified (%s)", advisoryNote),
		}, []string{}, nil
	}
	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusPass,
		Detail: "no protected files modified",
	}, []string{}, nil
}

func joinPreservingRaw(base, rel string) string {
	sep := string(os.PathSeparator)
	var parts []string
	start := 0
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' || rel[i] == '\\' {
			if i > start {
				parts = append(parts, rel[start:i])
			}
			start = i + 1
		}
	}
	if start < len(rel) {
		parts = append(parts, rel[start:])
	}
	if len(parts) == 0 {
		return base
	}
	tail := strings.Join(parts, sep)
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

func collectTestsDocRelFiles(containedPath, repoRoot string) []string {
	info, err := os.Lstat(containedPath)
	if err != nil {
		return nil
	}
	if info.Mode().IsRegular() {
		rel, rerr := filepath.Rel(repoRoot, containedPath)
		if rerr != nil {
			return nil
		}
		return []string{filepath.ToSlash(rel)}
	}
	if !info.IsDir() {
		return nil
	}

	var collected []string
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		var files []string
		var dirs []string
		for _, entry := range entries {
			name := entry.Name()
			typ := entry.Type()
			if typ&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(dir, name)
			if typ.IsDir() {
				if skipDocsDirs[name] {
					continue
				}
				isLink, lerr := fsutil.IsSymlinkOrJunction(full)
				if lerr != nil || isLink {
					continue
				}
				dirs = append(dirs, name)
				continue
			}
			if typ.IsRegular() {
				lower := strings.ToLower(name)
				if !strings.HasSuffix(lower, ".md") || lower == "readme.md" {
					continue
				}
				isLink, lerr := fsutil.IsSymlinkOrJunction(full)
				if lerr != nil || isLink {
					continue
				}
				files = append(files, name)
			}
		}
		sort.Strings(files)
		sort.Strings(dirs)
		for _, fname := range files {
			full := filepath.Join(dir, fname)
			rel, rerr := filepath.Rel(repoRoot, full)
			if rerr != nil {
				continue
			}
			collected = append(collected, filepath.ToSlash(rel))
		}
		for _, dname := range dirs {
			walk(filepath.Join(dir, dname))
		}
	}
	walk(containedPath)
	sort.Strings(collected)
	return collected
}

func splitMarkdownLines(content string) []string {
	if content == "" {
		return nil
	}
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	return strings.Split(norm, "\n")
}

func scanContainedTestsDocForFigures(
	root string,
	contained string,
	allowISODates bool,
) ([]FigureViolation, []string) {
	info, err := os.Lstat(contained)
	if err != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
		return []FigureViolation{}, []string{}
	}

	violations := []FigureViolation{}
	parseErrors := []string{}

	for _, relFile := range collectTestsDocRelFiles(contained, root) {
		content, readErr := fsutil.ReadRegularUTF8InRoot(root, relFile, testparsers.MaxParserReadBytes)
		if readErr != nil {
			if errors.Is(readErr, fsutil.ErrInvalidUTF8) {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to decode UTF-8: %v", relFile, readErr))
			} else {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to read file: %v", relFile, readErr))
			}
			continue
		}

		var inFenceChar byte
		inFenceLen := 0

		for idx, rawLine := range splitMarkdownLines(content) {
			lineNo := idx + 1
			strippedLead := strings.TrimLeft(rawLine, " ")
			indent := len(rawLine) - len(strippedLead)

			if inFenceLen > 0 {
				if indent <= 3 && len(strippedLead) >= inFenceLen && strippedLead[0] == inFenceChar {
					k := 0
					for k < len(strippedLead) && strippedLead[k] == inFenceChar {
						k++
					}
					if k >= inFenceLen && strings.TrimSpace(strippedLead[k:]) == "" {
						inFenceChar = 0
						inFenceLen = 0
					}
				}
				continue
			}

			if indent <= 3 && len(strippedLead) >= 3 && (strippedLead[0] == '`' || strippedLead[0] == '~') {
				fc := strippedLead[0]
				k := 0
				for k < len(strippedLead) && strippedLead[k] == fc {
					k++
				}
				if k >= 3 {
					infoStr := strippedLead[k:]
					if !(fc == '`' && strings.IndexByte(infoStr, '`') >= 0) {
						inFenceChar = fc
						inFenceLen = k
						continue
					}
				}
			}

			if isHeadingLine(rawLine) {
				continue
			}

			prose := stripInlineCodeSpans(rawLine)
			prose = stripSafeTechTokens(prose)

			hasDigit, hasLetter := scanProseFlags(prose)
			if !hasDigit {
				continue
			}

			proseLower := asciiLower(prose)
			occupiedMask := make([]bool, len(prose))
			excerpt := strings.TrimSpace(rawLine)
			if utf8.RuneCountInString(excerpt) > 120 {
				excerpt = string([]rune(excerpt)[:120])
			}

			for _, spec := range figurePatterns {
				if allowISODates && spec.reason == "iso_date" {
					continue
				}
				switch spec.reason {
				case "currency":
					if !strings.ContainsAny(prose, "$€£¥") {
						continue
					}
				case "percentage":
					if strings.IndexByte(prose, '%') < 0 {
						continue
					}
				case "iso_date":
					if strings.IndexByte(prose, '-') < 0 {
						continue
					}
				case "quantity_with_unit", "assertion_figure":
					if !hasLetter {
						continue
					}
				case "decimal_number":
					if strings.IndexByte(prose, '.') < 0 {
						continue
					}
				}
				var locs [][2]int
				if spec.reason == "quantity_with_unit" {
					locs = findQuantityWithUnitMatches(proseLower)
				} else {
					target := prose
					if spec.matchLower {
						target = proseLower
					}
					rawLocs := spec.re.FindAllStringIndex(target, -1)
					locs = make([][2]int, len(rawLocs))
					for k, loc := range rawLocs {
						locs[k] = [2]int{loc[0], loc[1]}
					}
				}
				for _, loc := range locs {
					start, end := loc[0], loc[1]
					if start > 0 {
						prev := prose[start-1]
						if spec.rejectPrevDigit && prev >= '0' && prev <= '9' {
							continue
						}
						if spec.rejectPrevComma && prev == ',' {
							continue
						}
					}
					if spec.requireTrailingWB && isWordAtByte(prose, end) {
						continue
					}
					overlaps := false
					for p := start; p < end; p++ {
						if occupiedMask[p] {
							overlaps = true
							break
						}
					}
					if overlaps {
						continue
					}
					for p := start; p < end; p++ {
						occupiedMask[p] = true
					}
					violations = append(violations, FigureViolation{
						File:    relFile,
						Line:    lineNo,
						Match:   prose[start:end],
						Reason:  spec.reason,
						Excerpt: excerpt,
					})
				}
			}
		}
	}

	return violations, parseErrors
}

// ScanTestsDocForFigures scans docs.tests (file or directory) inside repoRoot
// for concrete test figures leaked into prose. Rejects symlinks, junctions, and
// paths escaping repoRoot.
func ScanTestsDocForFigures(repoRoot, docsTestsPath string, allowISODates bool) ([]FigureViolation, []string) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	root, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}

	expandedDoc, err := config.ExpandUser(docsTestsPath)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	docTarget := expandedDoc
	if !fsutil.IsAnchoredPath(docsTestsPath) && !fsutil.IsAnchoredPath(expandedDoc) {
		docTarget = joinPreservingRaw(root, expandedDoc)
	}

	contained, err := fsutil.EnsureContained(root, docTarget)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	return scanContainedTestsDocForFigures(root, contained, allowISODates)
}

func checkDocReadersGate(
	root string,
	cfg *config.Config,
	parseErrors *[]string,
) (checks.CheckResult, []testparsers.DocReaderFinding) {
	if !cfg.Tests.CheckDocReaders {
		return checks.CheckResult{
			Name:   "doc_readers",
			Status: checks.StatusPass,
			Detail: "disabled by config (tests.check_doc_readers = false)",
		}, []testparsers.DocReaderFinding{}
	}

	findings, docParseErrors, err := testparity.FindDocReaderTests(root, testparity.FindDocReadersOptions{
		TestRoots:          cfg.Tests.Roots,
		IgnoreGlobs:        cfg.Tests.IgnoreGlobs,
		CollectParseErrors: true,
	})
	if err != nil {
		docParseErrors = append(docParseErrors, err.Error())
	}
	*parseErrors = append(*parseErrors, docParseErrors...)

	if len(findings) > 0 || len(docParseErrors) > 0 {
		var parts []string
		if len(findings) > 0 {
			first := findings[0]
			parts = append(parts, fmt.Sprintf(
				"%d doc-reader violation(s) (e.g., %s:%d [%s] reads %s)",
				len(findings), first.File, first.Line, first.Language, first.DocRef,
			))
		}
		if len(docParseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("%d parse error(s)", len(docParseErrors)))
		}
		if findings == nil {
			findings = []testparsers.DocReaderFinding{}
		}
		return checks.CheckResult{
			Name:   "doc_readers",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, "; "),
		}, findings
	}

	return checks.CheckResult{
		Name:   "doc_readers",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 doc-reader violations across %d supported languages", len(testparsers.AllLanguageAdapters)),
	}, []testparsers.DocReaderFinding{}
}

func checkNoTestFiguresGate(
	root string,
	cfg *config.Config,
	parseErrors *[]string,
) (checks.CheckResult, []FigureViolation) {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no docs.tests)",
		}, []FigureViolation{}
	}
	if !cfg.Bar.NoTestFiguresInDocs {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "disabled by config (bar.no_test_figures_in_docs = false)",
		}, []FigureViolation{}
	}

	docsTests := cfg.Docs.Tests
	expandedDoc, err := config.ExpandUser(docsTests)
	if err != nil {
		*parseErrors = append(*parseErrors, err.Error())
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}, []FigureViolation{}
	}
	docTarget := expandedDoc
	if !fsutil.IsAnchoredPath(docsTests) && !fsutil.IsAnchoredPath(expandedDoc) {
		docTarget = joinPreservingRaw(root, expandedDoc)
	}

	contained, err := fsutil.EnsureContained(root, docTarget)
	if err != nil {
		*parseErrors = append(*parseErrors, err.Error())
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}, []FigureViolation{}
	}

	info, statErr := os.Lstat(contained)
	if statErr != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
		if !cfg.Bar.RequireTestsDocParity {
			return checks.CheckResult{
				Name:   "no_test_figures_in_docs",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("skipped (%s not present; bar.require_tests_doc_parity = false)", docsTests),
			}, []FigureViolation{}
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%s not found", docsTests),
		}, []FigureViolation{}
	}

	violations, figParseErrors := scanContainedTestsDocForFigures(root, contained, cfg.Bar.RealCasesOnly)
	*parseErrors = append(*parseErrors, figParseErrors...)

	if len(violations) > 0 || len(figParseErrors) > 0 {
		var parts []string
		if len(violations) > 0 {
			first := violations[0]
			parts = append(parts, fmt.Sprintf(
				"%d concrete test figure(s) in %s (e.g., %s:%d %s: %s)",
				len(violations), docsTests, first.File, first.Line, first.Reason, PythonReprString(first.Match),
			))
		}
		if len(figParseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("%d parse error(s)", len(figParseErrors)))
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, "; "),
		}, violations
	}

	return checks.CheckResult{
		Name:   "no_test_figures_in_docs",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 concrete test figures in %s", docsTests),
	}, []FigureViolation{}
}

func partitionDiffPathsZ(raw, repoSubpath string, exemptPatterns []string) (reviewableRel, exemptGit []string) {
	tokens := strings.Split(raw, "\x00")
	seenRel := make(map[string]bool)
	reviewableGit := make(map[string]bool)
	var exemptGitCandidates []string

	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			oldRel, oldInside := toRepoRel(oldGit, repoSubpath)
			newRel, newInside := toRepoRel(newGit, repoSubpath)
			exempt := oldInside && newInside &&
				isPathExempt(oldRel, exemptPatterns) &&
				isPathExempt(newRel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, oldGit, newGit)
			} else {
				reviewableGit[oldGit] = true
				reviewableGit[newGit] = true
				if newInside && newRel != "" && newRel != "." && !seenRel[newRel] {
					seenRel[newRel] = true
					reviewableRel = append(reviewableRel, newRel)
				}
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := toRepoRel(gitPath, repoSubpath)
			exempt := inside && isPathExempt(rel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, gitPath)
			} else {
				reviewableGit[gitPath] = true
				if inside && rel != "" && rel != "." && !seenRel[rel] {
					seenRel[rel] = true
					reviewableRel = append(reviewableRel, rel)
				}
			}
		}
	}

	seenEx := make(map[string]bool)
	for _, p := range exemptGitCandidates {
		if !reviewableGit[p] && !seenEx[p] {
			seenEx[p] = true
			exemptGit = append(exemptGit, p)
		}
	}
	return reviewableRel, exemptGit
}

type untrackedEntry struct {
	rel     string
	gitPath string
}

func parsePorcelainUntrackedZ(raw, repoSubpath string) []untrackedEntry {
	tokens := strings.Split(raw, "\x00")
	var untracked []untrackedEntry
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		gitPath := entry[3:]
		if strings.ContainsAny(xy, "RC") {
			if idx < total {
				idx++
			}
			continue
		}
		if xy == "??" {
			rel, inside := toRepoRel(gitPath, repoSubpath)
			if inside && rel != "" && rel != "." {
				untracked = append(untracked, untrackedEntry{rel: rel, gitPath: gitPath})
			}
		}
	}
	return untracked
}

func escapeSyntheticDiffPath(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	p = strings.ReplaceAll(p, "\n", `\n`)
	p = strings.ReplaceAll(p, "\r", `\r`)
	p = strings.ReplaceAll(p, "\t", `\t`)
	return p
}

func synthesizeUntrackedDiff(root string, untracked []untrackedEntry, exemptPatterns []string) (string, []string) {
	var chunks strings.Builder
	var addedRelPaths []string
	var totalBytes int64

	for _, item := range untracked {
		if isPathExempt(item.rel, exemptPatterns) {
			continue
		}
		if len(addedRelPaths) >= maxUntrackedDiffFiles {
			break
		}
		addedRelPaths = append(addedRelPaths, item.rel)
		if totalBytes >= maxUntrackedTotalBytes {
			continue
		}
		remaining := maxUntrackedTotalBytes - totalBytes
		readCap := int64(maxUntrackedFileBytes)
		if remaining < readCap {
			readCap = remaining
		}
		text, err := fsutil.ReadRegularUTF8InRoot(root, item.rel, readCap)
		if err != nil {
			continue
		}
		if strings.ContainsRune(text, 0) {
			continue
		}
		totalBytes += int64(len(text))
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) == 0 {
			continue
		}
		safeGitPath := escapeSyntheticDiffPath(item.gitPath)
		safeRelPath := escapeSyntheticDiffPath(item.rel)
		if len(exemptPatterns) > 0 && isPathExempt(safeRelPath, exemptPatterns) {
			safeGitPath = safeGitPath + "#untracked"
		}
		fmt.Fprintf(
			&chunks,
			"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
			safeGitPath, safeGitPath, safeGitPath, len(lines),
		)
		for _, ln := range lines {
			chunks.WriteByte('+')
			chunks.WriteString(ln)
			chunks.WriteByte('\n')
		}
	}

	return chunks.String(), addedRelPaths
}

type gitPrescreenInputs struct {
	diffText       string
	changedPaths   []string
	repoSubpath    string
	exemptPatterns []string
}

func collectGitPrescreenInputs(
	ctx context.Context,
	root string,
	cfg *config.Config,
	explicitBaseRef *string,
) (*gitPrescreenInputs, error) {
	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil {
		return nil, nil
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	if toplevelStr == "" {
		return nil, nil
	}
	gitToplevel, repoSubpath, err := resolveGitToplevelAndSubpath(root, toplevelStr)
	if err != nil {
		return nil, nil
	}

	scope := "."
	if repoSubpath != "" {
		scope = ":(literal)" + repoSubpath
	}
	exemptPatterns := normalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)

	rawBase := cfg.Git.DefaultBranch
	if explicitBaseRef != nil {
		rawBase = *explicitBaseRef
	}
	effectiveBase, err := validateBarBaseRef(rawBase)
	if err != nil {
		return nil, err
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := ""
	if headErr == nil {
		headSHA = strings.TrimSpace(headRes.Stdout)
	}

	var diffTargetArgs []string
	if headSHA == "" || !oidHexRE.MatchString(headSHA) {
		if explicitBaseRef != nil {
			baseProbe, probeErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
			if probeErr != nil || !oidHexRE.MatchString(strings.TrimSpace(baseProbe.Stdout)) {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
		}
		diffTargetArgs = []string{"--cached"}
	} else {
		baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
		baseSHA := ""
		if baseErr == nil {
			baseSHA = strings.TrimSpace(baseRes.Stdout)
		}
		if baseSHA == "" || !oidHexRE.MatchString(baseSHA) {
			if explicitBaseRef != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
			diffTargetArgs = []string{headSHA}
		} else {
			mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA)
			mbSHA := ""
			if mbErr == nil {
				mbSHA = strings.TrimSpace(mbRes.Stdout)
			}
			diffBase := baseSHA
			if oidHexRE.MatchString(mbSHA) {
				diffBase = mbSHA
			}
			diffTargetArgs = []string{diffBase}
		}
	}

	nsArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
	}
	nsArgs = append(nsArgs, diffTargetArgs...)
	nsArgs = append(nsArgs, "--", scope)
	nsRes, nsErr := gitutil.RunGit(ctx, gitToplevel, nsArgs...)
	if nsErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to list git diff paths for prescreens: %s", gitErrDetail(nsRes, nsErr)),
			Err: nsErr,
		}
	}
	reviewableRel, exemptGit := partitionDiffPathsZ(nsRes.Stdout, repoSubpath, exemptPatterns)

	diffText := ""
	if len(reviewableRel) > 0 {
		diffArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
		}
		diffArgs = append(diffArgs, diffTargetArgs...)
		diffArgs = append(diffArgs, "--", scope)
		for _, p := range exemptGit {
			diffArgs = append(diffArgs, ":(exclude,literal)"+p)
		}
		diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
		if diffErr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to generate git diff for prescreens: %s", gitErrDetail(diffRes, diffErr)),
				Err: diffErr,
			}
		}
		diffText = diffRes.Stdout
	}

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--untracked-files=all",
		"--",
		scope,
	)
	if statusErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect working tree status for prescreens: %s", gitErrDetail(statusRes, statusErr)),
			Err: statusErr,
		}
	}
	untracked := parsePorcelainUntrackedZ(statusRes.Stdout, repoSubpath)
	if len(untracked) > 0 {
		untrackedDiff, untrackedRel := synthesizeUntrackedDiff(root, untracked, exemptPatterns)
		if untrackedDiff != "" {
			if diffText != "" && !strings.HasSuffix(diffText, "\n") {
				diffText += "\n"
			}
			diffText += untrackedDiff
		}
		seenRel := make(map[string]bool, len(reviewableRel))
		for _, r := range reviewableRel {
			seenRel[r] = true
		}
		for _, rel := range untrackedRel {
			if !seenRel[rel] {
				seenRel[rel] = true
				reviewableRel = append(reviewableRel, rel)
			}
		}
	}

	return &gitPrescreenInputs{
		diffText:       diffText,
		changedPaths:   reviewableRel,
		repoSubpath:    repoSubpath,
		exemptPatterns: exemptPatterns,
	}, nil
}

// RunCheckBar executes all automated Bar gates (protected_files, doc_readers,
// no_test_figures_in_docs, and optional static pre-screens) for repoRoot.
func RunCheckBar(ctx context.Context, repoRoot string, opts Options) (*CheckBarReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	root, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: err,
			}
		}
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	info, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: err,
			}
		}
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	if !info.IsDir() {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("repository path is not a directory: %s", root),
		}
	}

	var resolvedHome string
	if opts.HomeDir != "" {
		expandedHome, herr := config.ExpandUser(opts.HomeDir)
		if herr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
				Err: herr,
			}
		}
		resolvedHome, herr = fsutil.ResolveDirStrictCycles(expandedHome)
		if herr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
				Err: herr,
			}
		}
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir: resolvedHome,
	})
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	var validatedBase *string
	if opts.BaseRef != nil {
		b, berr := validateBarBaseRef(*opts.BaseRef)
		if berr != nil {
			return nil, berr
		}
		validatedBase = &b
	}

	parseErrors := []string{}

	protCheck, protectedViolations, err := checkProtectedFiles(ctx, root, cfg, validatedBase, opts.AllowProtected)
	if err != nil {
		return nil, err
	}
	docCheck, docReaders := checkDocReadersGate(root, cfg, &parseErrors)
	figCheck, figureViolations := checkNoTestFiguresGate(root, cfg, &parseErrors)

	checkList := []checks.CheckResult{protCheck, docCheck, figCheck}
	prescreenFindings := []prescreens.PrescreenFinding{}

	includePrescreens := opts.IncludePrescreens == nil || *opts.IncludePrescreens
	if includePrescreens {
		gitInputs, gerr := collectGitPrescreenInputs(ctx, root, cfg, validatedBase)
		if gerr != nil {
			return nil, gerr
		}
		if gitInputs != nil {
			psReport := prescreens.RunStaticPrescreens(root, prescreens.Options{
				DiffText:            gitInputs.diffText,
				ChangedPaths:        gitInputs.changedPaths,
				RepoSubpath:         gitInputs.repoSubpath,
				ExemptPatterns:      gitInputs.exemptPatterns,
				EnablePerfPrescreen: prescreens.Bool(cfg.Bar.PerformanceAudit),
			})
			checkList = append(checkList, psReport.Checks...)
			prescreenFindings = psReport.Findings
		}
	}

	var reportBase *string
	if validatedBase != nil {
		b := *validatedBase
		reportBase = &b
	} else if cfg.Mode == config.ModeProject {
		b := cfg.Git.DefaultBranch
		reportBase = &b
	}

	return &CheckBarReport{
		OK:                  !checks.HasFailures(checkList),
		Mode:                cfg.Mode,
		RepoRoot:            root,
		BaseRef:             reportBase,
		AllowProtected:      opts.AllowProtected,
		Checks:              checkList,
		ProtectedViolations: protectedViolations,
		DocReaders:          docReaders,
		FigureViolations:    figureViolations,
		PrescreenFindings:   prescreenFindings,
		ParseErrors:         parseErrors,
	}, nil
}
