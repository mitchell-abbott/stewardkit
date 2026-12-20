package prescreens

import (
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Strictly linear-time RE2 hunk header regex (zero backtracking).
var hunkRangeRE = regexp.MustCompile(`^@@\s+-\d{1,12}(?:,\d{1,12})?\s+\+(\d{1,12})(?:,\d{1,12})?\s+@@`)

// DiffAddedLine represents a single added line parsed from unified git diff output.
type DiffAddedLine struct {
	Path    string
	GitPath string
	Line    int
	Text    string
}

// WalkDiffAddedLines iterates over added lines in unified git diff text in strictly
// O(len(diffText)) time and calls fn for each added line. Stops early if fn returns false.
//
// Splits strictly on LF ("\n", stripping at most one trailing "\r"), tracks explicit
// in-hunk state so in-hunk lines starting with "+++ " or containing "\r"/"\x0c" cannot
// spoof file headers or blind scanning, decodes git C-quoted paths (including octal
// UTF-8 byte escapes), and skips /dev/null and binary diff sections.
func WalkDiffAddedLines(diffText, repoSubpath string, fn func(DiffAddedLine) bool) {
	WalkDiffAddedLinesWithOptions(diffText, repoSubpath, false, fn)
}

// WalkDiffAddedLinesWithOptions iterates over added lines in unified git diff text
// in strictly O(len(diffText)) time and calls fn for each added line. Stops early
// if fn returns false.
//
// When caseInsensitiveSubpath is true, repoSubpath prefix matching uses Unicode
// case-folding on full slash-delimited path segments (matching ToRepoRel).
func WalkDiffAddedLinesWithOptions(diffText, repoSubpath string, caseInsensitiveSubpath bool, fn func(DiffAddedLine) bool) {
	walkDiffAddedLines(diffText, repoSubpath, caseInsensitiveSubpath, fn)
}

func walkDiffAddedLines(diffText, repoSubpath string, caseInsensitiveSubpath bool, fn func(DiffAddedLine) bool) {
	if diffText == "" || fn == nil {
		return
	}

	inHunk := false
	inBinary := false
	currentPath := ""
	currentGitPath := ""
	targetLine := 0

	pos := 0
	n := len(diffText)
	for pos <= n {
		nl := strings.IndexByte(diffText[pos:], '\n')
		var rawLine string
		if nl < 0 {
			rawLine = diffText[pos:]
			pos = n + 1
		} else {
			rawLine = diffText[pos : pos+nl]
			pos += nl + 1
		}

		if strings.HasSuffix(rawLine, "\r") {
			rawLine = rawLine[:len(rawLine)-1]
		}

		if strings.HasPrefix(rawLine, "diff --git ") {
			inHunk = false
			inBinary = false
			currentPath = ""
			currentGitPath = ""
			targetLine = 0
			continue
		}

		if inBinary {
			continue
		}

		if !inHunk && (strings.HasPrefix(rawLine, "Binary files ") || rawLine == "GIT binary patch") {
			inBinary = true
			currentPath = ""
			currentGitPath = ""
			continue
		}

		if !inHunk && strings.HasPrefix(rawLine, "+++ ") {
			target := parseDiffTargetPath(rawLine[4:])
			if target == "" || target == "/dev/null" {
				currentPath = ""
				currentGitPath = ""
			} else {
				gitPath := strings.TrimPrefix(target, "b/")
				rel, inside := ToRepoRel(gitPath, repoSubpath, caseInsensitiveSubpath)
				if inside && rel != "" && rel != "." {
					currentPath = rel
					currentGitPath = gitPath
				} else {
					currentPath = ""
					currentGitPath = ""
				}
			}
			continue
		}

		if strings.HasPrefix(rawLine, "@@ ") {
			if m := hunkRangeRE.FindStringSubmatch(rawLine); m != nil {
				if lineNum, err := strconv.Atoi(m[1]); err == nil {
					inHunk = true
					targetLine = lineNum
				}
			}
			continue
		}

		if !inHunk {
			continue
		}

		if strings.HasPrefix(rawLine, "+") {
			if currentPath != "" {
				if !fn(DiffAddedLine{
					Path:    currentPath,
					GitPath: currentGitPath,
					Line:    targetLine,
					Text:    rawLine[1:],
				}) {
					return
				}
			}
			targetLine++
		} else if strings.HasPrefix(rawLine, " ") {
			targetLine++
		}
		// Deleted lines ("-") and "\ No newline at end of file" do not advance targetLine.
	}
}

// IterDiffAddedLines parses unified git diff text and returns all added lines
// as a non-nil slice of DiffAddedLine.
func IterDiffAddedLines(diffText, repoSubpath string) []DiffAddedLine {
	out := []DiffAddedLine{}
	WalkDiffAddedLines(diffText, repoSubpath, func(entry DiffAddedLine) bool {
		out = append(out, entry)
		return true
	})
	return out
}

// parseDiffTargetPath extracts the path after "+++ ", stripping any trailing tab
// timestamp and decoding git C-quoted paths (including octal byte escapes).
func parseDiffTargetPath(raw string) string {
	if raw == "" {
		return ""
	}
	if raw[0] == '"' {
		if decoded, ok := decodeGitCQuotedPath(raw); ok {
			return decoded
		}
	}
	if tab := strings.IndexByte(raw, '\t'); tab >= 0 {
		raw = raw[:tab]
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if decoded, ok := decodeGitCQuotedPath(raw); ok {
			return decoded
		}
		return raw[1 : len(raw)-1]
	}
	return raw
}

// decodeGitCQuotedPath decodes a git C-style quoted path starting at raw[0] == '"'.
// Stops at the closing unescaped '"' (ignoring any trailing timestamp after it).
func decodeGitCQuotedPath(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	buf := make([]byte, 0, len(raw))
	i := 1
	n := len(raw)
	for i < n {
		ch := raw[i]
		if ch == '"' {
			return string(buf), true
		}
		if ch != '\\' {
			buf = append(buf, ch)
			i++
			continue
		}
		if i+1 >= n {
			return "", false
		}
		esc := raw[i+1]
		switch esc {
		case 'a':
			buf = append(buf, '\a')
			i += 2
		case 'b':
			buf = append(buf, '\b')
			i += 2
		case 't':
			buf = append(buf, '\t')
			i += 2
		case 'n':
			buf = append(buf, '\n')
			i += 2
		case 'v':
			buf = append(buf, '\v')
			i += 2
		case 'f':
			buf = append(buf, '\f')
			i += 2
		case 'r':
			buf = append(buf, '\r')
			i += 2
		case '"', '\\':
			buf = append(buf, esc)
			i += 2
		default:
			if esc >= '0' && esc <= '7' && i+3 < n &&
				raw[i+2] >= '0' && raw[i+2] <= '7' &&
				raw[i+3] >= '0' && raw[i+3] <= '7' {
				val := (int(esc-'0') << 6) | (int(raw[i+2]-'0') << 3) | int(raw[i+3]-'0')
				if val <= 0xff {
					buf = append(buf, byte(val))
					i += 4
					continue
				}
			}
			buf = append(buf, esc)
			i += 2
		}
	}
	return "", false
}

// ToRepoRel converts a git-toplevel-relative POSIX path to a repo_root-relative POSIX path.
// When caseInsensitive is true, repoSubpath prefix matching uses Unicode case-folding
// (strings.EqualFold) on full slash-delimited path segments (UTF-8 byte-length safe).
// Mirrors Python `stewardkit._git_utils._to_repo_rel`.
func ToRepoRel(gitPath, repoSubpath string, caseInsensitive bool) (string, bool) {
	norm := strings.TrimLeft(gitPath, "/")
	if repoSubpath == "" {
		return norm, true
	}
	sub := strings.Trim(strings.ReplaceAll(repoSubpath, `\`, "/"), "/")
	if sub == "" {
		return norm, true
	}
	if !caseInsensitive {
		prefix := sub + "/"
		if strings.HasPrefix(norm, prefix) {
			return norm[len(prefix):], true
		}
		if norm == sub {
			return ".", true
		}
		return norm, false
	}

	slashIdx := -1
	searchFrom := 0
	for rem := strings.Count(sub, "/") + 1; rem > 0; rem-- {
		rel := strings.IndexByte(norm[searchFrom:], '/')
		if rel < 0 {
			slashIdx = -1
			break
		}
		slashIdx = searchFrom + rel
		searchFrom = slashIdx + 1
	}
	if slashIdx >= 0 {
		if strings.EqualFold(norm[:slashIdx], sub) {
			return norm[slashIdx+1:], true
		}
		return norm, false
	}
	if strings.EqualFold(norm, sub) {
		return ".", true
	}
	return norm, false
}

// NormalizeExemptPatterns normalizes exempt file/directory prefixes to clean POSIX form,
// dropping empty, dot, or parent-traversing patterns fail-closed.
// Mirrors Python `stewardkit._git_utils._normalize_exempt_patterns`.
func NormalizeExemptPatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		norm := strings.ReplaceAll(raw, `\`, "/")
		norm = strings.TrimLeft(norm, "/")
		if norm == "" {
			continue
		}
		norm = path.Clean(norm)
		for strings.HasPrefix(norm, "./") {
			norm = norm[2:]
		}
		norm = strings.Trim(norm, "/")
		if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
			continue
		}
		out = append(out, norm)
	}
	return out
}

// IsPathExempt reports whether relPath matches any normalized exempt pattern.
// On Windows backslashes are folded to forward slashes before cleaning; on POSIX
// literal backslashes are preserved for exempt prefix matching so `docs\nits\file`
// is never falsely exempted. Paths that clean to empty, `.`, `..`, or `../...` fail
// closed (return false), and policy files (`.stewardkit.toml`, `.stewardkit.local.toml`)
// are NEVER exempt regardless of directory separator (`/` or `\`).
func IsPathExempt(relPath string, normExempt []string) bool {
	return isPathExemptWithOS(relPath, normExempt, runtime.GOOS == "windows")
}

func isPathExemptWithOS(relPath string, normExempt []string, foldBackslash bool) bool {
	if len(normExempt) == 0 || relPath == "" {
		return false
	}
	norm := relPath
	if foldBackslash {
		norm = strings.ReplaceAll(norm, `\`, "/")
	}
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return false
	}
	norm = path.Clean(norm)
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
		return false
	}

	// Policy-file guard: extract basename across BOTH '/' and '\' on every OS so
	// `docs/nits/sub\.stewardkit.toml` is never exempted anywhere.
	base := norm
	if idx := strings.LastIndexAny(norm, `/\`); idx >= 0 {
		base = norm[idx+1:]
	}
	baseLower := strings.ToLower(base)
	if baseLower == ".stewardkit.toml" || baseLower == ".stewardkit.local.toml" {
		return false
	}

	for _, ex := range normExempt {
		if ex == "" {
			continue
		}
		if norm == ex || strings.HasPrefix(norm, ex+"/") {
			return true
		}
	}
	return false
}

// normalizeLineEndings lazily converts CRLF ("\r\n") and lone CR ("\r") to LF ("\n").
// Zero allocations when source contains no '\r'.
func normalizeLineEndings(source string) string {
	if strings.IndexByte(source, '\r') < 0 {
		return source
	}
	source = strings.ReplaceAll(source, "\r\n", "\n")
	if strings.IndexByte(source, '\r') >= 0 {
		source = strings.ReplaceAll(source, "\r", "\n")
	}
	return source
}
