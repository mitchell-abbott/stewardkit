package prescreens

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Strictly linear-time RE2 hunk header regex (zero backtracking).
var hunkRangeRE = regexp.MustCompile(`^@@\s+-\d{1,12}(?:,\d{1,12})?\s+\+(\d{1,12})(?:,\d{1,12})?\s+@@`)

// DiffAddedLine represents a single added line parsed from unified git diff output.
type DiffAddedLine struct {
	Path string
	Line int
	Text string
}

// WalkDiffAddedLines iterates over added lines in unified git diff text in strictly
// O(len(diffText)) time and calls fn for each added line. Stops early if fn returns false.
//
// Splits strictly on LF ("\n", stripping at most one trailing "\r"), tracks explicit
// in-hunk state so in-hunk lines starting with "+++ " or containing "\r"/"\x0c" cannot
// spoof file headers or blind scanning, decodes git C-quoted paths (including octal
// UTF-8 byte escapes), and skips /dev/null and binary diff sections.
func WalkDiffAddedLines(diffText, repoSubpath string, fn func(DiffAddedLine) bool) {
	if diffText == "" {
		return
	}

	inHunk := false
	currentPath := ""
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
			currentPath = ""
			targetLine = 0
			continue
		}

		if !inHunk && (strings.HasPrefix(rawLine, "Binary files ") || rawLine == "GIT binary patch") {
			currentPath = ""
			continue
		}

		if !inHunk && strings.HasPrefix(rawLine, "+++ ") {
			target := parseDiffTargetPath(rawLine[4:])
			if target == "" || target == "/dev/null" {
				currentPath = ""
			} else {
				gitPath := strings.TrimPrefix(target, "b/")
				rel, inside := toRepoRel(gitPath, repoSubpath)
				if inside && rel != "" && rel != "." {
					currentPath = rel
				} else {
					currentPath = ""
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
					Path: currentPath,
					Line: targetLine,
					Text: rawLine[1:],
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

// toRepoRel converts a git-toplevel-relative POSIX path to a repo_root-relative POSIX path.
// Mirrors Python `stewardkit._git_utils._to_repo_rel`.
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

// normalizeExemptPatterns normalizes exempt file/directory prefixes to clean POSIX form.
// Mirrors Python `stewardkit._git_utils._normalize_exempt_patterns`.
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

// isPathExempt reports whether relPath matches any normalized exempt pattern.
// Policy files (`.stewardkit.toml`, `.stewardkit.local.toml`) are NEVER exempt.
// Mirrors Python `stewardkit._git_utils._is_path_exempt`.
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
