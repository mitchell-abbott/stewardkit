package gitutil

import (
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// IgnoreGlobOptions configures CompileIgnoreGlobsWithOptions.
type IgnoreGlobOptions struct {
	// CaseInsensitiveFnmatch controls whether fnmatch-style full-path and
	// basename checks fold case. When nil, defaults to runtime.GOOS == "windows"
	// (matching Python fnmatch.fnmatch). PurePosixPath suffix matching is always
	// case-sensitive.
	CaseInsensitiveFnmatch *bool
}

type compiledIgnoreGlobRule struct {
	normPat                    string
	trimmed                    string
	hasDoubleSlash             bool
	fnmatchPat                 string // '/' mapped to NUL so '*' crosses path separators
	hasNul                     bool
	posixValid                 bool
	posixDSPat                 string // PurePosixPath.match suffix pattern for doublestar.Match
	hasTrailingStar            bool
	slashStarPrefixFnPat       string
	slashDoubleStarPrefixFnPat string
	pruneAlways                bool
	prunePosixPrefixValid      bool
	prunePosixPrefixDSPat      string
}

// IgnoreGlobMatcher pre-compiles ignore_globs patterns backed by doublestar/v4
// (hardcoded POSIX '/' separator), unifying Python fnmatch + PurePosixPath.match
// semantics and safe directory-pruning checks across baseline sweeps and test
// discovery.
//
// A compiled IgnoreGlobMatcher is immutable and safe for concurrent calls.
type IgnoreGlobMatcher struct {
	caseInsensitiveFnmatch bool
	rules                  []compiledIgnoreGlobRule
}

func fnmatchEncodePattern(rawPat string, caseInsensitive bool) (string, bool) {
	if strings.IndexByte(rawPat, 0) >= 0 {
		return "", true
	}
	s := rawPat
	if caseInsensitive {
		s = strings.ToLower(s)
	}
	// Replace '/' with '\x00' before delegating to doublestar.Match (whose
	// separator is hardcoded '/') so single '*' and '?' match across '/'.
	s = strings.ReplaceAll(s, "/", "\x00")
	return SanitizeDoublestarPattern(s), false
}

func buildPosixSuffixPattern(trimmed string) string {
	// Consecutive slashes cannot match normalized relative paths; preserve them
	// verbatim so doublestar.Match never collapses them into a match.
	if strings.Contains(trimmed, "//") {
		return "**/" + SanitizeDoublestarPattern(trimmed)
	}
	segs := strings.Split(trimmed, "/")
	collapsed := collapseDoubleStars(segs)
	for i, seg := range collapsed {
		collapsed[i] = SanitizeDoublestarPattern(seg)
	}
	joined := strings.Join(collapsed, "/")
	if joined == "**" || strings.HasPrefix(joined, "**/") {
		return joined
	}
	return "**/" + joined
}

func compileIgnoreGlobRule(rawPattern string, caseInsensitiveFnmatch bool) compiledIgnoreGlobRule {
	normPat := strings.ReplaceAll(rawPattern, `\`, "/")
	fnPat, hasNul := fnmatchEncodePattern(normPat, caseInsensitiveFnmatch)
	r := compiledIgnoreGlobRule{
		normPat:         normPat,
		fnmatchPat:      fnPat,
		hasNul:          hasNul,
		hasTrailingStar: strings.HasSuffix(normPat, "*"),
	}
	if normPat == "" {
		return r
	}
	trimmed := strings.TrimRight(normPat, "/")
	r.trimmed = trimmed
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return r
	}
	r.hasDoubleSlash = strings.Contains(trimmed, "//")
	r.posixValid = true
	r.posixDSPat = buildPosixSuffixPattern(trimmed)

	if !r.hasDoubleSlash {
		if strings.HasSuffix(normPat, "/*") {
			if prefix := strings.TrimSuffix(normPat, "/*"); prefix != "" {
				if p, pNul := fnmatchEncodePattern(prefix, caseInsensitiveFnmatch); !pNul {
					r.slashStarPrefixFnPat = p
				}
			}
		}
		if strings.HasSuffix(normPat, "/**") {
			if prefix := strings.TrimSuffix(normPat, "/**"); prefix != "" {
				if p, pNul := fnmatchEncodePattern(prefix, caseInsensitiveFnmatch); !pNul {
					r.slashDoubleStarPrefixFnPat = p
				}
			}
		}
		if trimmed == "**" {
			r.pruneAlways = true
		} else if strings.HasSuffix(trimmed, "/**") {
			prefix := trimmed
			for strings.HasSuffix(prefix, "/**") {
				prefix = strings.TrimSuffix(prefix, "/**")
			}
			if !strings.HasSuffix(prefix, "/") {
				if prefix == "" || prefix == "**" {
					r.pruneAlways = true
				} else {
					r.prunePosixPrefixValid = true
					r.prunePosixPrefixDSPat = buildPosixSuffixPattern(prefix)
				}
			}
		}
	}
	return r
}

// CompileIgnoreGlobs compiles ignore_globs patterns using default platform
// fnmatch case-sensitivity (case-insensitive on Windows, case-sensitive on
// POSIX) and case-sensitive PurePosixPath suffix matching.
func CompileIgnoreGlobs(patterns []string) *IgnoreGlobMatcher {
	return CompileIgnoreGlobsWithOptions(patterns, IgnoreGlobOptions{})
}

// CompileIgnoreGlobsWithOptions compiles ignore_globs patterns with explicit
// fnmatch case-folding options.
func CompileIgnoreGlobsWithOptions(patterns []string, opts IgnoreGlobOptions) *IgnoreGlobMatcher {
	caseInsensitive := runtime.GOOS == "windows"
	if opts.CaseInsensitiveFnmatch != nil {
		caseInsensitive = *opts.CaseInsensitiveFnmatch
	}
	if len(patterns) == 0 {
		return &IgnoreGlobMatcher{caseInsensitiveFnmatch: caseInsensitive}
	}
	rules := make([]compiledIgnoreGlobRule, len(patterns))
	for i, pat := range patterns {
		rules[i] = compileIgnoreGlobRule(pat, caseInsensitive)
	}
	return &IgnoreGlobMatcher{
		caseInsensitiveFnmatch: caseInsensitive,
		rules:                  rules,
	}
}

func matchFnmatchEncoded(encodedPat, candidate string, caseInsensitive bool) bool {
	if encodedPat == "" && candidate != "" {
		return false
	}
	if strings.IndexByte(candidate, 0) >= 0 {
		return false
	}
	s := candidate
	if caseInsensitive {
		s = strings.ToLower(s)
	}
	s = strings.ReplaceAll(s, "/", "\x00")
	ok, _ := doublestar.Match(encodedPat, s)
	return ok
}

// Match reports whether relPosix (a repo-relative path) is matched by any
// compiled ignore glob via fnmatch(relPosix), fnmatch(basename), or
// PurePosixPath.match(relPosix) suffix semantics.
func (m *IgnoreGlobMatcher) Match(relPosix string) bool {
	if m == nil || len(m.rules) == 0 || relPosix == "" {
		return false
	}
	normRel := strings.ReplaceAll(relPosix, `\`, "/")
	fname := path.Base(normRel)
	for i := range m.rules {
		r := &m.rules[i]
		if !r.hasNul {
			if matchFnmatchEncoded(r.fnmatchPat, normRel, m.caseInsensitiveFnmatch) ||
				matchFnmatchEncoded(r.fnmatchPat, fname, m.caseInsensitiveFnmatch) {
				return true
			}
		}
		if r.posixValid {
			if ok, _ := doublestar.Match(r.posixDSPat, normRel); ok {
				return true
			}
		}
	}
	return false
}

// MatchPosixSuffix reports whether normRel matches any compiled rule under
// PurePosixPath.match suffix semantics (case-sensitive, supporting '**').
func (m *IgnoreGlobMatcher) MatchPosixSuffix(normRel string) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	for i := range m.rules {
		r := &m.rules[i]
		if !r.posixValid {
			continue
		}
		if ok, _ := doublestar.Match(r.posixDSPat, normRel); ok {
			return true
		}
	}
	return false
}

// PosixPathMatch reports whether normRel matches pattern under
// PurePosixPath.match suffix semantics (case-sensitive, supporting '**').
func PosixPathMatch(normRel, pattern string) bool {
	if pattern == "" {
		return false
	}
	r := compileIgnoreGlobRule(pattern, false)
	if !r.posixValid {
		return false
	}
	ok, _ := doublestar.Match(r.posixDSPat, normRel)
	return ok
}

// ShouldPruneDir reports whether a compiled ignore glob unambiguously matches
// EVERY possible descendant file inside relPosix (at any depth), allowing
// directory walks to prune the entire subtree safely without over-pruning.
//
// File-only patterns (e.g. "tests/fixtures/*.py"), single-level relative
// patterns (e.g. "fixtures/*" against "tests/fixtures"), leading-slash patterns
// ("/**"), and consecutive-slash patterns ("tests//**") never over-prune.
func (m *IgnoreGlobMatcher) ShouldPruneDir(relPosix string) bool {
	if m == nil || len(m.rules) == 0 || relPosix == "" || relPosix == "." {
		return false
	}
	normDir := strings.Trim(strings.ReplaceAll(relPosix, `\`, "/"), "/")
	if normDir == "" {
		return false
	}
	for i := range m.rules {
		r := &m.rules[i]
		if !r.posixValid || r.hasDoubleSlash {
			continue
		}
		// 1. fnmatch with trailing '*' matches normDir -> also matches every descendant.
		if !r.hasNul && r.hasTrailingStar && matchFnmatchEncoded(r.fnmatchPat, normDir, m.caseInsensitiveFnmatch) {
			return true
		}
		// 2. Pattern ending in "/*" matches every descendant when prefix matches normDir.
		if r.slashStarPrefixFnPat != "" && matchFnmatchEncoded(r.slashStarPrefixFnPat, normDir, m.caseInsensitiveFnmatch) {
			return true
		}
		// 3. Pattern ending in "/**" matches every descendant when prefix matches normDir.
		if r.slashDoubleStarPrefixFnPat != "" && matchFnmatchEncoded(r.slashDoubleStarPrefixFnPat, normDir, m.caseInsensitiveFnmatch) {
			return true
		}
		// 4. PurePosixPath.match with trailing "/**" matches every descendant when prefix matches normDir.
		if r.pruneAlways {
			return true
		}
		if r.prunePosixPrefixValid {
			if ok, _ := doublestar.Match(r.prunePosixPrefixDSPat, normDir); ok {
				return true
			}
		}
	}
	return false
}

func normalizeAuditPath(relPath string) string {
	norm := filepath.ToSlash(relPath)
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	return strings.TrimLeft(norm, "/")
}

func cleanPosixSegments(norm string) []string {
	raw := strings.Split(norm, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

// MatchAuditPathPattern matches a repo-relative file path against a configured
// bar.security_audit_paths or bar.performance_audit_paths pattern using
// doublestar/v4 (hardcoded POSIX '/' separator).
//
// Supports exact paths, directory prefixes (when pattern contains no glob
// metacharacters), basename globs without '/' (e.g. "*.sql"), and multi-segment
// globs including "**".
func MatchAuditPathPattern(relPath, pattern string, caseInsensitive bool) bool {
	normPath := normalizeAuditPath(relPath)
	normPat := strings.TrimRight(normalizeAuditPath(pattern), "/")
	if normPath == "" || normPat == "" {
		return false
	}
	if caseInsensitive {
		normPath = strings.ToLower(normPath)
		normPat = strings.ToLower(normPat)
	}
	if !strings.ContainsAny(normPat, "*?[") {
		return normPath == normPat || strings.HasPrefix(normPath, normPat+"/")
	}
	if !strings.Contains(normPat, "/") {
		base := path.Base(normPath)
		matched, err := doublestar.Match(SanitizeDoublestarPattern(normPat), base)
		return err == nil && matched
	}
	patSegs := cleanPosixSegments(normPat)
	pathSegs := cleanPosixSegments(normPath)
	if len(patSegs) == 0 || len(pathSegs) == 0 {
		return false
	}
	patSegs = collapseDoubleStars(patSegs)
	for i, seg := range patSegs {
		patSegs[i] = SanitizeDoublestarPattern(seg)
	}
	matched, err := doublestar.Match(strings.Join(patSegs, "/"), strings.Join(pathSegs, "/"))
	return err == nil && matched
}
