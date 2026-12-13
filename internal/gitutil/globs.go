package gitutil

import "strings"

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

// matchCharClass attempts to match r against a Python fnmatch character class
// starting at pat[start] == '['. Returns (matched, nextIdx, validClass).
// If no closing ']' exists, validClass is false and '[' is matched literally.
func matchCharClass(r rune, pat []rune, start int) (bool, int, bool) {
	n := len(pat)
	i := start + 1
	if i >= n {
		return false, start, false
	}
	negate := false
	if pat[i] == '!' {
		negate = true
		i++
	}
	if i >= n {
		return false, start, false
	}
	// A leading ']' right after '[' or '[!' is treated as a literal character in the class.
	classStart := i
	closeIdx := -1
	for j := i; j < n; j++ {
		if pat[j] == ']' && j > classStart {
			closeIdx = j
			break
		}
	}
	if closeIdx == -1 {
		return false, start, false
	}

	hit := false
	for j := classStart; j < closeIdx; j++ {
		if j+2 < closeIdx && pat[j+1] == '-' {
			lo, hi := pat[j], pat[j+2]
			if lo <= r && r <= hi {
				hit = true
			}
			j += 2
		} else if pat[j] == r {
			hit = true
		}
	}
	if negate {
		hit = !hit
	}
	return hit, closeIdx + 1, true
}

// matchSegment matches a single path segment against a glob segment using
// Python fnmatchcase semantics (*, ?, [...], [!...] with zero regex/ReDoS risk).
// Runs in O(len(text) * len(pattern)) worst-case time and O(len(text)+len(pattern)) space.
func matchSegment(text, pattern string) bool {
	sr := []rune(text)
	pr := []rune(pattern)
	si, pi := 0, 0
	starPi, starSi := -1, -1

	for si < len(sr) {
		if pi < len(pr) {
			switch pr[pi] {
			case '*':
				starPi = pi
				starSi = si
				pi++
				continue
			case '?':
				si++
				pi++
				continue
			case '[':
				if hit, nextPi, ok := matchCharClass(sr[si], pr, pi); ok {
					if hit {
						si++
						pi = nextPi
						continue
					}
				} else if sr[si] == '[' {
					si++
					pi++
					continue
				}
			default:
				if pr[pi] == sr[si] {
					si++
					pi++
					continue
				}
			}
		}
		if starPi != -1 {
			starSi++
			si = starSi
			pi = starPi + 1
			continue
		}
		return false
	}

	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

// matchGlobSegments matches normalized path segments against glob pattern segments
// using O(P * S) iterative DP (1:1 port of Python _match_glob_segments).
func matchGlobSegments(pathSegs, patSegs []string) bool {
	collapsed := make([]string, 0, len(patSegs))
	for _, seg := range patSegs {
		if seg == "**" && len(collapsed) > 0 && collapsed[len(collapsed)-1] == "**" {
			continue
		}
		collapsed = append(collapsed, seg)
	}

	m := len(collapsed)
	n := len(pathSegs)
	if m == 0 {
		return n == 0
	}

	dp := make([]bool, n+1)
	dp[0] = true

	for i, pat := range collapsed {
		nextDP := make([]bool, n+1)
		if pat == "**" {
			if i == m-1 {
				// Trailing '**' requires at least one remaining path segment.
				seen := false
				for j := 1; j <= n; j++ {
					if dp[j-1] {
						seen = true
					}
					nextDP[j] = seen
				}
			} else {
				// Non-trailing '**' matches zero or more path segments.
				seen := false
				for j := 0; j <= n; j++ {
					if dp[j] {
						seen = true
					}
					nextDP[j] = seen
				}
			}
		} else {
			for j := 1; j <= n; j++ {
				if dp[j-1] && matchSegment(pathSegs[j-1], pat) {
					nextDP[j] = true
				}
			}
		}
		dp = nextDP
	}
	return dp[n]
}

// MatchesBlockedStagedGlob reports whether pathStr is blocked by ordered gitignore-style
// patterns (supporting '!' negations where the last matching rule wins).
func MatchesBlockedStagedGlob(pathStr string, patterns []string) bool {
	relNorm := strings.ReplaceAll(pathStr, `\`, "/")
	rawParts := strings.Split(relNorm, "/")
	relSegs := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" && seg != "." {
			relSegs = append(relSegs, strings.ToLower(seg))
		}
	}
	if len(relSegs) == 0 {
		return false
	}
	nameLower := relSegs[len(relSegs)-1]

	blocked := false
	for _, pattern := range patterns {
		negated, anchored, dirOnly, rawSegs := NormalizeBlockedStagedGlobPattern(pattern)
		if len(rawSegs) == 0 {
			continue
		}
		patSegs := make([]string, len(rawSegs))
		for i, seg := range rawSegs {
			patSegs[i] = strings.ToLower(seg)
		}

		var matched bool
		switch {
		case dirOnly:
			if len(relSegs) < 2 {
				matched = false
			} else {
				var effective []string
				if anchored || len(patSegs) > 1 {
					effective = make([]string, 0, len(patSegs)+1)
					effective = append(effective, patSegs...)
					effective = append(effective, "**")
				} else {
					effective = make([]string, 0, len(patSegs)+2)
					effective = append(effective, "**")
					effective = append(effective, patSegs...)
					effective = append(effective, "**")
				}
				matched = matchGlobSegments(relSegs, effective)
			}
		case !anchored && len(patSegs) == 1:
			if patSegs[0] == "**" {
				matched = true
			} else {
				matched = matchSegment(nameLower, patSegs[0])
			}
		default:
			matched = matchGlobSegments(relSegs, patSegs)
		}

		if matched {
			blocked = !negated
		}
	}
	return blocked
}

// MatchBlockedStagedGlobs filters paths and returns those blocked by ordered patterns
// (honoring '!' negation rules with last-match-wins semantics).
func MatchBlockedStagedGlobs(paths []string, patterns []string) []string {
	var matched []string
	for _, p := range paths {
		if MatchesBlockedStagedGlob(p, patterns) {
			matched = append(matched, p)
		}
	}
	return matched
}
