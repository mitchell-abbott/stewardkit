// Package nits implements pure-stdlib categorized nits logging, archiving,
// counting, one-way GitHub Issues synchronization, and shared GFM Markdown
// table & symlink/junction containment helpers reused by findings and doctor.
package nits

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

var (
	// NitMarkerRE matches the hidden HTML comment fingerprint marker embedded in synced GitHub Issues.
	NitMarkerRE = regexp.MustCompile(`<!--\s*stewardkit-nit:\s*([0-9a-fA-F]{16})\s*-->`)

	// FenceOpenRE matches a GFM fenced code block opener with 0-3 leading spaces.
	FenceOpenRE = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")

	// WindowsReservedStems lists case-folded Windows reserved device stems disallowed as filenames.
	WindowsReservedStems = map[string]bool{
		"con": true, "prn": true, "aux": true, "nul": true,
		"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
		"com6": true, "com7": true, "com8": true, "com9": true,
		"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
		"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
	}

	reservedNitCategories = buildReservedNitCategories()

	issueURLRE          = regexp.MustCompile("(?:^|[\\s`\\[(])https?://[^\\s`\\[\\]()]+/issues/(\\d+)(?:[/?#][^\\s`\\[\\]()]*)?")
	issueHashRE         = regexp.MustCompile("(?:^|[\\s`\\[(])#(\\d+)")
	lifecycleVerbPrefix = regexp.MustCompile(`(?i)^(?:resolved|closed|done|fixed|completed|wontfix|won(?:'|\x{2019})t\s+fix|dropped|verified)`)
	categoryNameRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,48}$`)
	statusDelims        = map[rune]bool{' ': true, '(': true, ':': true, ';': true, ',': true, '-': true, '/': true, '\u2014': true, '\u2013': true}
	isSymlinkOrJunction = fsutil.IsSymlinkOrJunction
	detectGitBranchHook func(ctx context.Context, repoRoot string) string
)

func buildReservedNitCategories() map[string]bool {
	m := make(map[string]bool, len(WindowsReservedStems)+3)
	m["readme"] = true
	m["archive"] = true
	m["nits"] = true
	for k := range WindowsReservedStems {
		m[k] = true
	}
	return m
}

// NitsError represents an operational error raised during `stewardkit nits` commands.
type NitsError struct {
	Msg string
	Err error
}

func (e *NitsError) Error() string {
	return e.Msg
}

func (e *NitsError) Unwrap() error {
	return e.Err
}

func newNitsError(format string, args ...any) error {
	return &NitsError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...))}
}

func wrapNitsError(err error, format string, args ...any) error {
	return &NitsError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...)), Err: err}
}

func newConfigError(format string, args ...any) error {
	return &config.ConfigError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...))}
}

func wrapConfigError(err error, format string, args ...any) error {
	return &config.ConfigError{Msg: prescreens.RedactSecretsInText(fmt.Sprintf(format, args...)), Err: err}
}

// MatchFenceOpen reports whether line opens a GFM fenced code block (up to 3 leading spaces,
// 3+ backticks or tildes). Backtick fences whose info string contains a backtick are NOT
// valid CommonMark/GFM code fences and return ok=false.
func MatchFenceOpen(line string) (fenceSeq, info string, ok bool) {
	m := FenceOpenRE.FindStringSubmatch(line)
	if len(m) != 3 {
		return "", "", false
	}
	fenceSeq = m[1]
	info = m[2]
	if fenceSeq[0] == '`' && strings.ContainsRune(info, '`') {
		return "", "", false
	}
	return fenceSeq, info, true
}

// SplitLFLines splits text strictly on LF, CRLF, or CR line endings (never C0/Unicode
// line separators such as U+001C, U+0085, U+2028, or U+2029).
func SplitLFLines(text string) []string {
	if text == "" {
		return []string{}
	}
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	return strings.Split(normalized, "\n")
}

func isEscapedAt(text string, idx int) bool {
	backslashes := 0
	for pos := idx - 1; pos >= 0 && text[pos] == '\\'; pos-- {
		backslashes++
	}
	return backslashes%2 == 1
}

// SplitMDTableRow splits a GFM Markdown table row on unescaped `|` only, preserving `\|`
// inside cells, in strictly O(N) linear time.
func SplitMDTableRow(line string) ([]string, bool) {
	stripped := strings.TrimSpace(line)
	if len(stripped) < 2 || stripped[0] != '|' || stripped[len(stripped)-1] != '|' {
		return nil, false
	}
	if isEscapedAt(stripped, len(stripped)-1) {
		return nil, false
	}

	inner := stripped[1 : len(stripped)-1]
	var cells []string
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

// IsSeparatorRow reports whether every cell in cells is a valid GFM table separator (`^:?-+:?$`).
func IsSeparatorRow(cells []string) bool {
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

// FormatMDTableRow renders cells as a canonical GFM Markdown table row (`| a | b |`).
func FormatMDTableRow(cells []string) string {
	return "| " + strings.Join(cells, " | ") + " |"
}

// EscapeMDTablePipes escapes unescaped GFM table pipes (`|` -> `\|`) in strictly O(N) linear time.
// Already-escaped pipes (odd run of preceding backslashes) are preserved verbatim; even runs of
// preceding backslashes have a backslash inserted before `|`.
func EscapeMDTablePipes(text string) string {
	if !strings.ContainsRune(text, '|') {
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

// UnescapeMDTablePipes unescapes Markdown table pipe escapes (`\|` -> `|`) when rendering outside tables.
func UnescapeMDTablePipes(text string) string {
	return strings.ReplaceAll(text, `\|`, "|")
}

// FormatMDInlineCode wraps text in a GFM-safe inline code span using dynamic backtick fences.
func FormatMDInlineCode(text string) string {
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
	fence := strings.Repeat("`", maxRun+1)
	needsPad := strings.HasPrefix(text, "`") ||
		strings.HasSuffix(text, "`") ||
		(len(text) >= 2 && strings.HasPrefix(text, " ") && strings.HasSuffix(text, " ") && strings.TrimSpace(text) != "")
	if needsPad {
		return fence + " " + text + " " + fence
	}
	return fence + text + fence
}

func isCellLineBreak(r rune) bool {
	switch r {
	case '\r', '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

func isDisallowedMDCtrl(r rune) bool {
	if (r >= 0x01 && r <= 0x08) ||
		(r >= 0x0e && r <= 0x1b) ||
		r == 0x1f ||
		(r >= 0x7f && r <= 0x84) ||
		(r >= 0x86 && r <= 0x9f) {
		return true
	}
	switch r {
	case '\u061c', '\u200e', '\u200f',
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069':
		return true
	default:
		return false
	}
}

// SanitizeMDCellInput validates cell text (rejecting NUL bytes), collapses contiguous line
// breaks (`\r`, `\n`, `\v`, `\f`, U+001C-U+001E, U+0085, U+2028, U+2029) to single spaces,
// strips disallowed control/BiDi characters, trims whitespace, and checks required non-emptiness.
func SanitizeMDCellInput(value, fieldName string, required bool) (string, error) {
	if strings.ContainsRune(value, 0) {
		return "", newNitsError("%s must not contain NUL bytes", fieldName)
	}

	// Pass 1: collapse contiguous line-break runs to a single space.
	var step1 strings.Builder
	step1.Grow(len(value))
	inBreak := false
	for _, r := range value {
		if isCellLineBreak(r) {
			if !inBreak {
				step1.WriteByte(' ')
				inBreak = true
			}
			continue
		}
		inBreak = false
		step1.WriteRune(r)
	}

	// Pass 2: strip disallowed control/BiDi characters.
	s1 := step1.String()
	var step2 strings.Builder
	step2.Grow(len(s1))
	for _, r := range s1 {
		if isDisallowedMDCtrl(r) {
			continue
		}
		step2.WriteRune(r)
	}

	cleaned := strings.TrimSpace(step2.String())
	if required && cleaned == "" {
		return "", newNitsError("%s must be non-empty", fieldName)
	}
	return cleaned, nil
}

// DetectCurrentGitBranch returns the current git branch name (including an
// unborn HEAD before the first commit), or "" for non-git directories or
// detached HEAD.
func DetectCurrentGitBranch(ctx context.Context, repoRoot string) string {
	if detectGitBranchHook != nil {
		return detectGitBranchHook(ctx, repoRoot)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := gitutil.RunGit(ctx, repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || res.ExitCode != 0 {
		if ctx.Err() != nil {
			return ""
		}
		res, err = gitutil.RunGit(ctx, repoRoot, "symbolic-ref", "--short", "HEAD")
		if err != nil || res.ExitCode != 0 {
			return ""
		}
	}
	branch := strings.TrimSpace(res.Stdout)
	if branch == "" || branch == "HEAD" {
		return ""
	}
	return branch
}

// ClassifyNitStatus normalizes a nit status cell into "open", "resolved", "closed", or "unknown".
func ClassifyNitStatus(rawStatus string) string {
	cleaned := strings.TrimSpace(rawStatus)
	cleaned = strings.Trim(cleaned, "`")
	cleaned = strings.TrimSpace(cleaned)
	cleaned = strings.ReplaceAll(cleaned, "\u2019", "'")
	cleaned = strings.ToLower(cleaned)

	if cleaned == "open" {
		return "open"
	}
	for _, prefix := range []string{"done", "resolved", "fixed", "completed"} {
		if matchesStatusPrefix(cleaned, prefix) {
			return "resolved"
		}
	}
	for _, prefix := range []string{"wontfix", "won't fix", "closed", "dropped"} {
		if matchesStatusPrefix(cleaned, prefix) {
			return "closed"
		}
	}
	return "unknown"
}

func matchesStatusPrefix(cleaned, prefix string) bool {
	if cleaned == prefix {
		return true
	}
	if !strings.HasPrefix(cleaned, prefix) {
		return false
	}
	nextRune, _ := utf8.DecodeRuneInString(cleaned[len(prefix):])
	return statusDelims[nextRune]
}

// ExtractIssueNumber extracts a positive GitHub issue number from `.../issues/123`,
// `[#123](...)`, or `#123`. Explicit `/issues/<num>` URLs take precedence over `#<num>`.
// Returns 0 when no valid positive issue number is found.
func ExtractIssueNumber(cell string) int {
	text := strings.TrimSpace(cell)
	if text == "" {
		return 0
	}
	for _, re := range []*regexp.Regexp{issueURLRE, issueHashRE} {
		m := re.FindStringSubmatch(text)
		if len(m) == 2 {
			num, err := strconv.Atoi(m[1])
			if err == nil && num > 0 {
				return num
			}
		}
	}
	return 0
}

func findMatchingOpenParen(text string, closeIdx int) int {
	depth := 0
	for pos := closeIdx; pos >= 0; pos-- {
		switch text[pos] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return pos
			}
		}
	}
	return -1
}

func matchesLifecycleVerb(s string) bool {
	if len(s) == 0 {
		return false
	}
	var probe string
	switch s[0] {
	case 'r', 'R', 'c', 'C', 'd', 'D', 'f', 'F', 'v', 'V':
		// Longest fixed-length verb is "completed" (9 bytes) + 1 trailing boundary byte.
		if len(s) > 10 {
			probe = s[:10]
		} else {
			probe = s
		}
	case 'w', 'W':
		if len(s) >= 7 && strings.EqualFold(s[:7], "wontfix") {
			if len(s) > 8 {
				probe = s[:8]
			} else {
				probe = s
			}
		} else if len(s) >= 8 && strings.EqualFold(s[:3], "won") {
			idx := 3
			switch {
			case s[idx] == '\'':
				idx++
			case strings.HasPrefix(s[idx:], "\u2019"):
				idx += len("\u2019")
			default:
				return false
			}
			if idx >= len(s) || (s[idx] != 't' && s[idx] != 'T') {
				return false
			}
			idx++
			wsStart := idx
			for idx < len(s) {
				r, sz := utf8.DecodeRuneInString(s[idx:])
				if !unicode.IsSpace(r) {
					break
				}
				idx += sz
			}
			if idx == wsStart || idx+3 > len(s) {
				return false
			}
			end := idx + 4 // "fix" + 1 trailing boundary byte
			if end > len(s) {
				end = len(s)
			}
			probe = s[:end]
		} else {
			return false
		}
	default:
		return false
	}

	loc := lifecycleVerbPrefix.FindStringIndex(probe)
	if loc == nil {
		return false
	}
	if loc[1] == len(probe) {
		return true
	}
	ch := probe[loc[1]]
	isWordOrHyphen := (ch >= 'A' && ch <= 'Z') ||
		(ch >= 'a' && ch <= 'z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '_' || ch == '-'
	return !isWordOrHyphen
}

func stripTrailingLifecycleClauses(note string) string {
	cur := strings.TrimSpace(note)
	for {
		base := cur
		if strings.HasSuffix(cur, ".") {
			base = strings.TrimRightFunc(cur[:len(cur)-1], unicode.IsSpace)
		}
		if !strings.HasSuffix(base, ")") {
			break
		}
		openIdx := findMatchingOpenParen(base, len(base)-1)
		if openIdx < 0 {
			break
		}
		inner := base[openIdx+1 : len(base)-1]
		if matchesLifecycleVerb(strings.TrimLeftFunc(inner, unicode.IsSpace)) {
			cur = strings.TrimRightFunc(base[:openIdx], unicode.IsSpace)
			continue
		}

		depth := 0
		splitPos := -1
		for pos := 0; pos < len(inner); pos++ {
			switch inner[pos] {
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
				}
			case ';':
				if depth == 0 {
					rhs := strings.TrimLeftFunc(inner[pos+1:], unicode.IsSpace)
					if matchesLifecycleVerb(rhs) {
						splitPos = pos
					}
				}
			}
			if splitPos >= 0 {
				break
			}
		}
		if splitPos >= 0 {
			keptInner := strings.TrimRightFunc(inner[:splitPos], unicode.IsSpace)
			if keptInner != "" {
				cur = base[:openIdx] + "(" + keptInner + ")"
			} else {
				cur = strings.TrimRightFunc(base[:openIdx], unicode.IsSpace)
			}
			continue
		}
		break
	}
	return cur
}

// ComputeNitFingerprint computes a stable 16-hex-char SHA-256 fingerprint across
// status and lifecycle transitions.
func ComputeNitFingerprint(category, location, note string) string {
	normCat := strings.ToLower(strings.TrimSpace(category))
	trimmedLoc := strings.TrimSpace(strings.Trim(strings.TrimSpace(location), "`"))
	normLoc := strings.Join(strings.Fields(strings.ToLower(trimmedLoc)), " ")

	cleanedNote := strings.TrimSpace(strings.TrimRight(stripTrailingLifecycleClauses(note), "."))
	normNote := strings.Join(strings.Fields(strings.ToLower(cleanedNote)), " ")

	payload := normCat + "\n" + normLoc + "\n" + normNote
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])[:16]
}

// FormatNitMarker formats the hidden HTML comment marker embedded in synced GitHub Issue bodies.
func FormatNitMarker(fingerprint string) string {
	return fmt.Sprintf("<!-- stewardkit-nit: %s -->", fingerprint)
}

func hasLoggedProvenance(note string) bool {
	cur := strings.TrimSpace(note)
	base := cur
	if strings.HasSuffix(cur, ".") {
		base = strings.TrimRightFunc(cur[:len(cur)-1], unicode.IsSpace)
	}
	if !strings.HasSuffix(base, ")") {
		return false
	}
	openIdx := findMatchingOpenParen(base, len(base)-1)
	if openIdx < 0 {
		return false
	}
	inner := strings.ToLower(strings.TrimSpace(base[openIdx+1 : len(base)-1]))
	return strings.HasPrefix(inner, "logged ") || strings.Contains(inner, ", logged ")
}

func stripTrailingLoggedProvenance(note string) string {
	cur := strings.TrimSpace(note)
	base := cur
	if strings.HasSuffix(cur, ".") {
		base = strings.TrimRightFunc(cur[:len(cur)-1], unicode.IsSpace)
	}
	if !strings.HasSuffix(base, ")") {
		return cur
	}
	openIdx := findMatchingOpenParen(base, len(base)-1)
	if openIdx < 0 {
		return cur
	}
	inner := strings.ToLower(strings.TrimSpace(base[openIdx+1 : len(base)-1]))
	if strings.HasPrefix(inner, "logged ") || strings.Contains(inner, ", logged ") {
		return strings.TrimRightFunc(base[:openIdx], unicode.IsSpace)
	}
	return cur
}

func computeDedupFingerprint(category, location, note string) string {
	stripped := stripTrailingLoggedProvenance(stripTrailingLifecycleClauses(note))
	return ComputeNitFingerprint(category, location, stripped)
}

func categoryTitle(category string) string {
	if strings.EqualFold(category, "dx") {
		return "DX"
	}
	s := strings.ReplaceAll(strings.ReplaceAll(category, "-", " "), "_", " ")
	var b strings.Builder
	b.Grow(len(s))
	prevCased := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			if prevCased {
				b.WriteRune(unicode.ToLower(r))
			} else {
				b.WriteRune(unicode.ToTitle(r))
			}
			prevCased = true
		} else {
			b.WriteRune(r)
			prevCased = false
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Containment & symlink-safe directory creation helpers (shared with findings)
// ---------------------------------------------------------------------------

func splitAnchorAndRawParts(p string) (string, []string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	hasRoot := false
	for len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\') {
		hasRoot = true
		rest = rest[1:]
	}
	var anchor string
	if vol != "" {
		if hasRoot {
			anchor = vol + string(os.PathSeparator)
		} else {
			anchor = vol
		}
	} else if hasRoot {
		anchor = string(os.PathSeparator)
	}
	return anchor, fsutil.SplitRawSegments(rest)
}

func equalPathSeg(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func relativePartsLexical(child string, bases ...string) ([]string, bool) {
	childAnchor, childParts := splitAnchorAndRawParts(child)
	for _, base := range bases {
		if base == "" {
			continue
		}
		baseAnchor, baseParts := splitAnchorAndRawParts(filepath.Clean(base))
		if !equalPathSeg(baseAnchor, childAnchor) {
			continue
		}
		if len(childParts) < len(baseParts) {
			continue
		}
		match := true
		for i := range baseParts {
			if !equalPathSeg(childParts[i], baseParts[i]) {
				match = false
				break
			}
		}
		if match {
			return childParts[len(baseParts):], true
		}
	}
	return nil, false
}

func ensureAnchorDir(rawAnchor string) (string, error) {
	info, statErr := os.Stat(rawAnchor)
	if statErr == nil {
		if !info.IsDir() {
			return "", newNitsError("state anchor is not a directory: %s", rawAnchor)
		}
		resolved, err := fsutil.ResolvePathStrictCycles(rawAnchor)
		if err != nil {
			return "", wrapNitsError(err, "unable to resolve state anchor %s: %v", rawAnchor, err)
		}
		return resolved, nil
	}

	var toCreate []string
	cur := filepath.Clean(rawAnchor)
	for {
		isLink, err := isSymlinkOrJunction(cur)
		if err != nil {
			return "", wrapNitsError(err, "unable to inspect state anchor component %s: %v", cur, err)
		}
		if isLink {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", cur)
		}
		cInfo, cErr := os.Stat(cur)
		if cErr == nil {
			if !cInfo.IsDir() {
				return "", newNitsError("state anchor ancestor is not a directory: %s", cur)
			}
			break
		}
		toCreate = append(toCreate, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	for i := len(toCreate) - 1; i >= 0; i-- {
		seg := toCreate[i]
		isLink, err := isSymlinkOrJunction(seg)
		if err != nil {
			return "", wrapNitsError(err, "unable to create state anchor directory %s: %v", seg, err)
		}
		if isLink {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", seg)
		}
		if mkErr := os.Mkdir(seg, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", wrapNitsError(mkErr, "unable to create state anchor directory %s: %v", seg, mkErr)
		}
		isLinkAfter, err := isSymlinkOrJunction(seg)
		if err != nil {
			return "", wrapNitsError(err, "unable to create state anchor directory %s: %v", seg, err)
		}
		if isLinkAfter {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", seg)
		}
		sInfo, sErr := os.Stat(seg)
		if sErr != nil {
			return "", wrapNitsError(sErr, "unable to create state anchor directory %s: %v", seg, sErr)
		}
		if !sInfo.IsDir() {
			return "", newNitsError("state anchor component is not a directory: %s", seg)
		}
	}

	resolved, err := fsutil.ResolvePathStrictCycles(rawAnchor)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve state anchor %s: %v", rawAnchor, err)
	}
	return resolved, nil
}

// AssertContainedMaybeUncreated verifies that target stays strictly inside container and
// anchor with no symlinks or NTFS junctions, even when intermediate directories under
// anchor do not exist yet.
//
// When anchor is empty, container is used as the anchor.
func AssertContainedMaybeUncreated(target, container, anchor string) (string, error) {
	anchorInput := anchor
	if anchorInput == "" {
		anchorInput = container
	}
	rawAnchor, err := config.ExpandUser(anchorInput)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve state anchor %s: %v", anchorInput, err)
	}

	if _, statErr := os.Stat(rawAnchor); errors.Is(statErr, os.ErrNotExist) {
		isLink, linkErr := isSymlinkOrJunction(rawAnchor)
		if linkErr != nil {
			return "", wrapNitsError(linkErr, "unable to inspect state anchor %s: %v", rawAnchor, linkErr)
		}
		if isLink {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", rawAnchor)
		}
	}

	anchorResolved, err := fsutil.ResolvePathStrictCycles(rawAnchor)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve state anchor %s: %v", rawAnchor, err)
	}
	if aInfo, aErr := os.Stat(anchorResolved); aErr == nil && !aInfo.IsDir() {
		return "", newNitsError("state anchor is not a directory: %s", anchorResolved)
	}

	rawContainer, err := config.ExpandUser(container)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve state container %s: %v", container, err)
	}
	rawAnchorAbs, _ := filepath.Abs(rawAnchor)
	containerRel, ok := relativePartsLexical(rawContainer, anchorResolved, rawAnchor, rawAnchorAbs)
	if !ok {
		return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "state container %s escapes anchor %s", container, anchorResolved)
	}

	cur := anchorResolved
	for _, part := range containerRel {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			cur = filepath.Dir(cur)
			if !fsutil.IsWithinRoot(anchorResolved, cur) {
				return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "state container %s escapes anchor %s", container, anchorResolved)
			}
			continue
		}
		cur = filepath.Join(cur, part)
		isLink, linkErr := isSymlinkOrJunction(cur)
		if linkErr != nil {
			return "", wrapNitsError(linkErr, "unable to inspect path component %s: %v", cur, linkErr)
		}
		if isLink {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", cur)
		}
		if cInfo, cErr := os.Stat(cur); cErr == nil && !cInfo.IsDir() {
			return "", newNitsError("state container component is not a directory: %s", cur)
		}
	}
	walkedContainer := cur

	rawTarget, err := config.ExpandUser(target)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve path %s: %v", target, err)
	}
	var targetRel []string
	if !fsutil.IsAnchoredPath(target) && !fsutil.IsAnchoredPath(rawTarget) {
		targetRel = fsutil.SplitRawSegments(rawTarget)
	} else {
		var matched bool
		targetRel, matched = relativePartsLexical(rawTarget, walkedContainer, rawContainer)
		if !matched {
			return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "path %s escapes state container %s", target, walkedContainer)
		}
	}

	targetParts := make([]string, 0, len(targetRel))
	for _, p := range targetRel {
		if p != "" && p != "." {
			targetParts = append(targetParts, p)
		}
	}

	cur = walkedContainer
	for idx, part := range targetParts {
		if part == ".." {
			cur = filepath.Dir(cur)
			if !fsutil.IsWithinRoot(walkedContainer, cur) || !fsutil.IsWithinRoot(anchorResolved, cur) {
				return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "path %s escapes state container %s", target, walkedContainer)
			}
			continue
		}
		cur = filepath.Join(cur, part)
		isLink, linkErr := isSymlinkOrJunction(cur)
		if linkErr != nil {
			return "", wrapNitsError(linkErr, "unable to inspect path component %s: %v", cur, linkErr)
		}
		if isLink {
			return "", wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", cur)
		}
		isLast := idx == len(targetParts)-1
		if !isLast {
			if cInfo, cErr := os.Stat(cur); cErr == nil && !cInfo.IsDir() {
				return "", newNitsError("path component is not a directory: %s", cur)
			}
		}
	}

	resolved, err := fsutil.ResolvePathStrictCycles(cur)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve path %s: %v", target, err)
	}
	if !fsutil.IsWithinRoot(walkedContainer, resolved) || !fsutil.IsWithinRoot(anchorResolved, resolved) {
		return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "path %s resolves outside state container %s", target, walkedContainer)
	}
	return resolved, nil
}

// MkdirContainedNoSymlinks creates directory downward from anchor one component at a time
// using a Go 1.24 os.Root handle pinned to anchor, strictly rejecting any symlink or NTFS
// junction or non-directory component encountered before or after creation.
func MkdirContainedNoSymlinks(directory, anchor string) (string, error) {
	rawAnchor, err := config.ExpandUser(anchor)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve state anchor %s: %v", anchor, err)
	}
	anchorResolved, err := ensureAnchorDir(rawAnchor)
	if err != nil {
		return "", err
	}

	rawDir, err := config.ExpandUser(directory)
	if err != nil {
		return "", wrapNitsError(err, "unable to resolve directory %s: %v", directory, err)
	}
	var relParts []string
	if !fsutil.IsAnchoredPath(directory) && !fsutil.IsAnchoredPath(rawDir) {
		relParts = fsutil.SplitRawSegments(rawDir)
	} else {
		rawAnchorAbs, _ := filepath.Abs(rawAnchor)
		var ok bool
		relParts, ok = relativePartsLexical(rawDir, anchorResolved, rawAnchor, rawAnchorAbs)
		if !ok {
			return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "directory %s escapes anchor %s", directory, anchorResolved)
		}
	}

	rootHandle, err := os.OpenRoot(anchorResolved)
	if err != nil {
		return "", wrapNitsError(err, "unable to open state anchor %s: %v", anchorResolved, err)
	}
	defer rootHandle.Close()

	checkSymlinkOrJunction := func(info os.FileInfo, fullSeg string) error {
		if info != nil && info.Mode()&os.ModeSymlink != 0 {
			return wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", fullSeg)
		}
		isLink, linkErr := isSymlinkOrJunction(fullSeg)
		if linkErr != nil {
			return wrapNitsError(linkErr, "unable to inspect directory component %s: %v", fullSeg, linkErr)
		}
		if isLink {
			return wrapNitsError(fsutil.ErrSymlinkOrJunction, "refusing to traverse or modify symlink or junction: %s", fullSeg)
		}
		return nil
	}

	// Pass 1: validate every segment (including any popped by "..") inside rootHandle
	// to reject escapes, existing symlinks/junctions, and non-directory components.
	stack := make([]string, 0, len(relParts))
	for _, part := range relParts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) == 0 {
				return "", wrapNitsError(fsutil.ErrPathEscapesRoot, "directory %s escapes anchor %s", directory, anchorResolved)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, part)
		segSlash := strings.Join(stack, "/")
		fullSeg := filepath.Join(anchorResolved, filepath.FromSlash(segSlash))

		info, lstatErr := rootHandle.Lstat(segSlash)
		switch {
		case lstatErr == nil:
			if err := checkSymlinkOrJunction(info, fullSeg); err != nil {
				return "", err
			}
			if !info.IsDir() {
				return "", newNitsError("path component is not a directory: %s", fullSeg)
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			if err := checkSymlinkOrJunction(nil, fullSeg); err != nil {
				return "", err
			}
		default:
			return "", wrapNitsError(lstatErr, "unable to inspect directory component %s: %v", fullSeg, lstatErr)
		}
	}

	// Pass 2: create missing segments inside rootHandle one component at a time
	// and re-verify via rootHandle.Lstat + isSymlinkOrJunction to eliminate TOCTOU.
	for i := 0; i < len(stack); i++ {
		segSlash := strings.Join(stack[:i+1], "/")
		fullSeg := filepath.Join(anchorResolved, filepath.FromSlash(segSlash))

		info, lstatErr := rootHandle.Lstat(segSlash)
		switch {
		case lstatErr == nil:
			if err := checkSymlinkOrJunction(info, fullSeg); err != nil {
				return "", err
			}
			if !info.IsDir() {
				return "", newNitsError("path component is not a directory: %s", fullSeg)
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			if err := checkSymlinkOrJunction(nil, fullSeg); err != nil {
				return "", err
			}
			if mkErr := rootHandle.Mkdir(segSlash, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return "", wrapNitsError(mkErr, "unable to create directory %s: %v", fullSeg, mkErr)
			}
			reInfo, reErr := rootHandle.Lstat(segSlash)
			if reErr != nil {
				return "", wrapNitsError(reErr, "unable to inspect directory component %s: %v", fullSeg, reErr)
			}
			if err := checkSymlinkOrJunction(reInfo, fullSeg); err != nil {
				return "", err
			}
			if !reInfo.IsDir() {
				return "", newNitsError("path component is not a directory: %s", fullSeg)
			}
		default:
			return "", wrapNitsError(lstatErr, "unable to inspect directory component %s: %v", fullSeg, lstatErr)
		}
	}

	cur := anchorResolved
	if len(stack) > 0 {
		cur = filepath.Join(anchorResolved, filepath.FromSlash(strings.Join(stack, "/")))
	}
	verified, err := fsutil.EnsureContained(anchorResolved, cur)
	if err != nil {
		return "", wrapNitsError(err, "%v", err)
	}
	return verified, nil
}

// WrapWriteError wraps err as either a domain error E (when useDomainErr is true)
// or a *config.ConfigError (when false), preserving errors that already match
// the target error type. Shared with internal/findings.
func WrapWriteError[E error](err error, useDomainErr bool, wrapDomain func(error) error) error {
	if useDomainErr {
		var target E
		if errors.As(err, &target) {
			return err
		}
		return wrapDomain(err)
	}
	var ce *config.ConfigError
	if errors.As(err, &ce) {
		return err
	}
	return wrapConfigError(err, "%v", err)
}

// WriteContainedMarkdownFile optionally creates parent directories under containmentRoot
// without traversing symlinks or NTFS junctions and atomically writes text to targetPath.
// Shared with internal/findings.
func WriteContainedMarkdownFile(
	targetPath, containmentRoot, text string,
	createParents bool,
	checkLink func(string) (bool, error),
) error {
	if createParents {
		if _, err := MkdirContainedNoSymlinks(filepath.Dir(targetPath), containmentRoot); err != nil {
			return err
		}
	}
	return fsutil.WriteContainedFileNoSymlinks(containmentRoot, targetPath, []byte(text), 0o644, checkLink)
}
