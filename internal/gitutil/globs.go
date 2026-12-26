package gitutil

import (
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

const blockedGlobDirProbeStem = "__stewardkit_probe__"

func isASCIILiteralExt(ext string) bool {
	if len(ext) < 2 || ext[0] != '.' {
		return false
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func extractDirProbeExts(patterns []string) []string {
	seen := make(map[string]bool)
	for _, pattern := range patterns {
		negated, _, dirOnly, rawSegs := NormalizeBlockedStagedGlobPattern(pattern)
		if negated || dirOnly || len(rawSegs) == 0 {
			continue
		}
		last := strings.ToLower(rawSegs[len(rawSegs)-1])
		dot := strings.LastIndexByte(last, '.')
		if dot < 0 || dot >= len(last)-1 {
			continue
		}
		ext := last[dot:]
		if isASCIILiteralExt(ext) {
			seen[ext] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	exts := make([]string, 0, len(seen))
	for ext := range seen {
		exts = append(exts, ext)
	}
	sort.Strings(exts)
	return exts
}

// NormalizeBlockedStagedGlobPattern parses a git.blocked_staged_globs entry into
// (negated, anchored, dirOnly, segments), matching StewardKit v0.9.0 semantics:
//   - leading '!' negates the rule
//   - backslashes normalize to '/'
//   - any '/' other than trailing slashes anchors the rule to repo root
//   - trailing '/' or '/.' marks a directory-only rule
//   - empty and '.' segments are dropped
func NormalizeBlockedStagedGlobPattern(pattern string) (negated, anchored, dirOnly bool, segments []string) {
	negated = strings.HasPrefix(pattern, "!")
	rawPat := pattern
	if negated {
		rawPat = pattern[1:]
	}
	if strings.TrimSpace(rawPat) == "" {
		return negated, false, false, nil
	}
	patNorm := strings.ReplaceAll(rawPat, `\`, "/")
	strippedTrailing := strings.TrimRight(patNorm, "/")
	anchored = strings.Contains(strippedTrailing, "/")
	dirOnly = strings.HasSuffix(patNorm, "/") || strings.HasSuffix(strippedTrailing, "/.")
	for _, seg := range strings.Split(patNorm, "/") {
		if seg != "" && seg != "." {
			segments = append(segments, seg)
		}
	}
	return negated, anchored, dirOnly, segments
}

// SanitizeDoublestarPattern transforms pat in strictly O(len(pat)) time so it
// is always a valid doublestar.Match pattern with gitignore/fnmatch semantics:
//   - literal '\', '{', and '}' are escaped so brace expansion and stray
//     backslash escapes are disabled
//   - closed character classes '[...]' (including leading ']' after '[', '[!',
//     or '[^') are preserved with any internal '\' escaped
//   - unclosed '[' characters are escaped to '\[' in O(1) amortized time using
//     a precomputed lastClose index so adversarial inputs like "*[[[[..."
//     complete linearly without ErrBadPattern
func SanitizeDoublestarPattern(pat string) string {
	n := len(pat)
	if n == 0 {
		return ""
	}
	lastClose := strings.LastIndexByte(pat, ']')

	// Fast path: if pat has none of '\', '{', '}', '[', return unchanged.
	if !strings.ContainsAny(pat, `\{}[`) {
		return pat
	}

	var b strings.Builder
	b.Grow(n + 8)
	for i := 0; i < n; {
		c := pat[i]
		switch c {
		case '\\', '{', '}':
			b.WriteByte('\\')
			b.WriteByte(c)
			i++
		case '[':
			j := i + 1
			if j < n && (pat[j] == '!' || pat[j] == '^') {
				j++
			}
			classStart := j
			if classStart < n && pat[classStart] == ']' {
				// Leading ']' right after '[', '[!', or '[^' is a literal member
				// of the class; a closing ']' must appear strictly after it.
				j = classStart + 1
			}
			if lastClose < j {
				b.WriteString(`\[`)
				i++
				continue
			}
			closeIdx := -1
			for k := j; k <= lastClose; k++ {
				if pat[k] == ']' {
					closeIdx = k
					break
				}
			}
			if closeIdx == -1 {
				b.WriteString(`\[`)
				i++
				continue
			}
			b.WriteByte('[')
			for k := i + 1; k < closeIdx; k++ {
				if pat[k] == '\\' {
					b.WriteString(`\\`)
				} else {
					b.WriteByte(pat[k])
				}
			}
			b.WriteByte(']')
			i = closeIdx + 1
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

type compiledBlockedPattern struct {
	negated       bool
	dirOnly       bool
	matchBasename bool
	matchAll      bool
	dsPattern     string
}

func collapseDoubleStars(segs []string) []string {
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "**" && len(out) > 0 && out[len(out)-1] == "**" {
			continue
		}
		out = append(out, seg)
	}
	return out
}

func compileBlockedPatterns(patterns []string) []compiledBlockedPattern {
	compiled := make([]compiledBlockedPattern, 0, len(patterns))
	for _, pattern := range patterns {
		negated, anchored, dirOnly, rawSegs := NormalizeBlockedStagedGlobPattern(pattern)
		if len(rawSegs) == 0 {
			continue
		}
		patSegs := make([]string, len(rawSegs))
		for i, seg := range rawSegs {
			patSegs[i] = SanitizeDoublestarPattern(strings.ToLower(seg))
		}

		cp := compiledBlockedPattern{
			negated: negated,
			dirOnly: dirOnly,
		}
		switch {
		case dirOnly:
			// In doublestar/v4, "foo/**" matches "foo" itself (0 trailing segments).
			// Appending "**/*" (and guarding len(pathSegs) >= 2) guarantees a
			// directory-only rule "foo/" ONLY matches paths strictly beneath "foo/",
			// never a regular file literally named "foo" or "a/foo".
			var effective []string
			if anchored || len(patSegs) > 1 {
				effective = make([]string, 0, len(patSegs)+2)
				effective = append(effective, patSegs...)
				effective = append(effective, "**")
			} else {
				effective = make([]string, 0, len(patSegs)+3)
				effective = append(effective, "**")
				effective = append(effective, patSegs...)
				effective = append(effective, "**")
			}
			effective = collapseDoubleStars(effective)
			effective = append(effective, "*")
			cp.dsPattern = strings.Join(effective, "/")
		case !anchored && len(patSegs) == 1:
			cp.matchBasename = true
			if patSegs[0] == "**" {
				cp.matchAll = true
			} else {
				cp.dsPattern = patSegs[0]
			}
		default:
			effective := collapseDoubleStars(patSegs)
			if len(effective) == 1 && effective[0] == "**" {
				cp.matchAll = true
			} else {
				// Preserve strict trailing '**' semantics requiring at least one
				// remaining path segment (never matching the bare parent file).
				if len(effective) > 1 && effective[len(effective)-1] == "**" {
					effective = append(effective, "*")
				}
				cp.dsPattern = strings.Join(effective, "/")
			}
		}
		compiled = append(compiled, cp)
	}
	return compiled
}

func normalizeBlockedMatchPath(pathStr string) (normPath, baseName string, segCount int) {
	relNorm := strings.ReplaceAll(pathStr, `\`, "/")
	rawParts := strings.Split(relNorm, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" && seg != "." {
			parts = append(parts, strings.ToLower(seg))
		}
	}
	if len(parts) == 0 {
		return "", "", 0
	}
	return strings.Join(parts, "/"), parts[len(parts)-1], len(parts)
}

// BlockedGlobMatcher pre-compiles an ordered list of git.blocked_staged_globs
// patterns backed by doublestar/v4 (hardcoded POSIX '/' separator) with
// last-match-wins '!' negation semantics.
//
// A compiled BlockedGlobMatcher is immutable and safe for concurrent Match calls.
type BlockedGlobMatcher struct {
	compiled     []compiledBlockedPattern
	dirProbeExts []string
}

// CompileBlockedStagedGlobs pre-compiles ordered gitignore-style patterns
// (supporting '!' negations where the last matching rule wins) for repeated
// matching against candidate paths.
func CompileBlockedStagedGlobs(patterns []string) *BlockedGlobMatcher {
	return &BlockedGlobMatcher{
		compiled:     compileBlockedPatterns(patterns),
		dirProbeExts: extractDirProbeExts(patterns),
	}
}

// MatchDir reports whether any file placed under directory dirRel would be
// blocked by the matcher's ordered patterns, probing both an extensionless
// probe file and every literal file extension referenced by positive rules
// while preserving full ordered '!' negation semantics.
func (m *BlockedGlobMatcher) MatchDir(dirRel string) bool {
	if m == nil || len(m.compiled) == 0 {
		return false
	}
	base := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(dirRel), `\`, "/"), "/")
	if base == "" || base == "." {
		return false
	}
	if m.Match(base + "/" + blockedGlobDirProbeStem) {
		return true
	}
	for _, ext := range m.dirProbeExts {
		if m.Match(base + "/" + blockedGlobDirProbeStem + ext) {
			return true
		}
	}
	return false
}

// Match reports whether pathStr is blocked by the matcher's ordered patterns.
// A nil or empty matcher always returns false.
func (m *BlockedGlobMatcher) Match(pathStr string) bool {
	if m == nil || len(m.compiled) == 0 {
		return false
	}
	normPath, baseName, segCount := normalizeBlockedMatchPath(pathStr)
	if segCount == 0 {
		return false
	}

	blocked := false
	for i := range m.compiled {
		cp := &m.compiled[i]
		var matched bool
		switch {
		case cp.dirOnly:
			if segCount >= 2 {
				matched, _ = doublestar.Match(cp.dsPattern, normPath)
			}
		case cp.matchAll:
			matched = true
		case cp.matchBasename:
			matched, _ = doublestar.Match(cp.dsPattern, baseName)
		default:
			matched, _ = doublestar.Match(cp.dsPattern, normPath)
		}
		if matched {
			blocked = !cp.negated
		}
	}
	return blocked
}

// MatchesBlockedStagedGlob reports whether pathStr is blocked by ordered gitignore-style
// patterns (supporting '!' negations where the last matching rule wins).
func MatchesBlockedStagedGlob(pathStr string, patterns []string) bool {
	return CompileBlockedStagedGlobs(patterns).Match(pathStr)
}

// MatchBlockedStagedGlobs filters paths and returns those blocked by ordered patterns
// (honoring '!' negation rules with last-match-wins semantics).
func MatchBlockedStagedGlobs(paths []string, patterns []string) []string {
	if len(paths) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := CompileBlockedStagedGlobs(patterns)
	if len(matcher.compiled) == 0 {
		return nil
	}
	var matched []string
	for _, p := range paths {
		if matcher.Match(p) {
			matched = append(matched, p)
		}
	}
	return matched
}
