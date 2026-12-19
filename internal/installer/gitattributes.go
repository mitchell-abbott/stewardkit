package installer

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

var asciiHspaceSplitRE = regexp.MustCompile(`[ \t]+`)

func isGitattributesForbiddenRune(r rune) bool {
	switch r {
	case '\r', '\n', 0x00, 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

func gitignoreHasEntry(text, entry string) bool {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		if stripped == entry || stripped == "/"+entry || stripped == "./"+entry {
			return true
		}
	}
	return false
}

// UpdateGitignoreFile idempotently appends `.stewardkit.local.toml` to `<root>/.gitignore`.
// Returns "created", "updated", or "unchanged".
func UpdateGitignoreFile(root string, dryRun bool) (string, error) {
	rootExists, err := dirExists(root)
	if err != nil {
		return "", err
	}

	if rootExists {
		giPath, err := fsutil.EnsureContained(root, ".gitignore")
		if err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(giPath)
		if lerr == nil {
			if !info.Mode().IsRegular() {
				return "", &config.ConfigError{Msg: fmt.Sprintf(".gitignore must be a regular file: %s", giPath)}
			}
			existing, rerr := fsutil.ReadRegularUTF8InRoot(root, ".gitignore", MaxManagedFileBytes)
			if rerr != nil {
				return "", &config.ConfigError{Msg: rerr.Error(), Err: rerr}
			}
			if gitignoreHasEntry(existing, config.LocalConfigFilename) {
				return "unchanged", nil
			}
			eol := "\n"
			if strings.Contains(existing, "\r\n") {
				eol = "\r\n"
			}
			var updated string
			switch {
			case existing == "":
				updated = config.LocalConfigFilename + eol
			case strings.HasSuffix(existing, "\r\n") || strings.HasSuffix(existing, "\n"):
				updated = existing + config.LocalConfigFilename + eol
			default:
				updated = existing + eol + config.LocalConfigFilename + eol
			}
			if !dryRun {
				if err := fsutil.WriteFileAtomicInRoot(root, ".gitignore", []byte(updated), 0); err != nil {
					return "", &config.ConfigError{Msg: err.Error(), Err: err}
				}
			}
			return "updated", nil
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return "", &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
	}

	if !dryRun {
		if err := os.MkdirAll(root, 0o755); err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
		if err := fsutil.WriteFileAtomicInRoot(root, ".gitignore", []byte(config.LocalConfigFilename+"\n"), 0); err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return "created", nil
}

// FormatGitattributesPattern formats a `.gitattributes` path pattern per `gitattributes(5)` rules:
// rejects newline/line-separator/NUL characters, anchors leading `!` with `/`, and applies
// C-quoting when starting with `#` or containing `"`, `\`, or whitespace.
func FormatGitattributesPattern(pattern string) (string, error) {
	for _, r := range pattern {
		if isGitattributesForbiddenRune(r) {
			return "", &config.ConfigError{
				Msg: fmt.Sprintf(
					".gitattributes pattern must not contain newline, line-separator, or NUL characters (got %q)",
					prescreens.RedactSecretsInText(pattern),
				),
			}
		}
	}
	if strings.HasPrefix(pattern, "!") {
		// gitattributes(5) forbids unanchored leading `!` even inside double quotes.
		pattern = "/" + pattern
	}
	needsQuote := strings.HasPrefix(pattern, "#") ||
		strings.ContainsRune(pattern, '"') ||
		strings.ContainsRune(pattern, '\\')
	if !needsQuote {
		for _, r := range pattern {
			if unicode.IsSpace(r) {
				needsQuote = true
				break
			}
		}
	}
	if !needsQuote {
		return pattern, nil
	}
	escaped := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\t", `\t`,
	).Replace(pattern)
	return `"` + escaped + `"`, nil
}

// NormalizeGitattributesPattern strips a leading `./` or `/` anchor for semantic comparison.
func NormalizeGitattributesPattern(pattern string) string {
	if strings.HasPrefix(pattern, "./") {
		return pattern[2:]
	}
	if strings.HasPrefix(pattern, "/") {
		return pattern[1:]
	}
	return pattern
}

// ParseGitattributesLine parses one non-comment `.gitattributes` line into `(pattern, attributes, ok)`,
// supporting C-quoted patterns (including octal escapes `\0`..`\377`) per `gitattributes(5)`.
func ParseGitattributesLine(rawLine string) (string, []string, bool) {
	stripped := strings.Trim(rawLine, " \t\r")
	if stripped == "" || strings.HasPrefix(stripped, "#") {
		return "", nil, false
	}

	if strings.HasPrefix(stripped, `"`) {
		runes := []rune(stripped)
		i := 1
		n := len(runes)
		buf := make([]byte, 0, len(stripped))
		closed := false
		for i < n {
			ch := runes[i]
			if ch == '"' {
				closed = true
				i++
				break
			}
			if ch == '\\' && i+1 < n {
				nxt := runes[i+1]
				if nxt >= '0' && nxt <= '7' {
					end := i + 2
					for end < n && end < i+4 && runes[end] >= '0' && runes[end] <= '7' {
						end++
					}
					val, err := strconv.ParseInt(string(runes[i+1:end]), 8, 32)
					if err != nil || val > 255 {
						return "", nil, false
					}
					buf = append(buf, byte(val))
					i = end
					continue
				}
				switch nxt {
				case '\\':
					buf = append(buf, '\\')
				case '"':
					buf = append(buf, '"')
				case 't':
					buf = append(buf, '\t')
				case 'n':
					buf = append(buf, '\n')
				case 'r':
					buf = append(buf, '\r')
				default:
					buf = utf8.AppendRune(buf, nxt)
				}
				i += 2
				continue
			}
			buf = utf8.AppendRune(buf, ch)
			i++
		}
		if !closed || i >= n || (runes[i] != ' ' && runes[i] != '\t') {
			return "", nil, false
		}
		if !utf8.Valid(buf) {
			return "", nil, false
		}
		attrsPart := strings.Trim(string(runes[i:]), " \t")
		if attrsPart == "" {
			return "", nil, false
		}
		attrs := asciiHspaceSplitRE.Split(attrsPart, -1)
		return string(buf), attrs, true
	}

	tokens := asciiHspaceSplitRE.Split(stripped, -1)
	if len(tokens) < 2 {
		return "", nil, false
	}
	return tokens[0], tokens[1:], true
}

// GitattributesHasEntry reports whether text already defines a `merge`, `-merge`,
// `!merge`, or `merge=...` attribute rule for pattern.
func GitattributesHasEntry(text, pattern string) bool {
	target := NormalizeGitattributesPattern(pattern)
	for _, rawLine := range strings.Split(text, "\n") {
		linePattern, attrs, ok := ParseGitattributesLine(strings.TrimRight(rawLine, "\r"))
		if !ok {
			continue
		}
		if NormalizeGitattributesPattern(linePattern) == target {
			for _, tok := range attrs {
				if tok == "merge" || tok == "-merge" || tok == "!merge" || strings.HasPrefix(tok, "merge=") {
					return true
				}
			}
		}
	}
	return false
}

// UpdateGitattributesFile idempotently adds `<nitsDir>/*.md merge=union` to `<root>/.gitattributes`.
// Returns "created", "updated", "unchanged", or "skipped" (when nitsDir is empty).
func UpdateGitattributesFile(root, nitsDir string, dryRun bool) (string, error) {
	if nitsDir == "" {
		return "skipped", nil
	}
	pattern := nitsDir + "/*.md"
	formatted, err := FormatGitattributesPattern(pattern)
	if err != nil {
		return "", err
	}
	entry := formatted + " merge=union"

	rootExists, err := dirExists(root)
	if err != nil {
		return "", err
	}

	if rootExists {
		gaPath, err := fsutil.EnsureContained(root, ".gitattributes")
		if err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
		info, lerr := os.Lstat(gaPath)
		if lerr == nil {
			if !info.Mode().IsRegular() {
				return "", &config.ConfigError{Msg: fmt.Sprintf(".gitattributes must be a regular file: %s", gaPath)}
			}
			existing, rerr := fsutil.ReadRegularUTF8InRoot(root, ".gitattributes", MaxManagedFileBytes)
			if rerr != nil {
				return "", &config.ConfigError{Msg: rerr.Error(), Err: rerr}
			}
			if GitattributesHasEntry(existing, pattern) {
				return "unchanged", nil
			}
			eol := "\n"
			if strings.Contains(existing, "\r\n") {
				eol = "\r\n"
			}
			var updated string
			switch {
			case existing == "":
				updated = entry + eol
			case strings.HasSuffix(existing, "\r\n") || strings.HasSuffix(existing, "\n"):
				updated = existing + entry + eol
			default:
				updated = existing + eol + entry + eol
			}
			if !dryRun {
				if err := fsutil.WriteFileAtomicInRoot(root, ".gitattributes", []byte(updated), 0); err != nil {
					return "", &config.ConfigError{Msg: err.Error(), Err: err}
				}
			}
			return "updated", nil
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return "", &config.ConfigError{Msg: lerr.Error(), Err: lerr}
		}
	}

	if !dryRun {
		if err := os.MkdirAll(root, 0o755); err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
		if err := fsutil.WriteFileAtomicInRoot(root, ".gitattributes", []byte(entry+"\n"), 0); err != nil {
			return "", &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return "created", nil
}
