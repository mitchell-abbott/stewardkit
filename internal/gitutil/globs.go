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

type globTokenKind uint8

const (
	globTokenLiteral globTokenKind = iota
	globTokenStar
	globTokenAny
	globTokenClass
)

type runeRange struct {
	lo rune
	hi rune
}

type globCharClass struct {
	negate   bool
	literals []rune
	ranges   []runeRange
}

func (c *globCharClass) match(r rune) bool {
	hit := false
	for _, lit := range c.literals {
		if lit == r {
			hit = true
			break
		}
	}
	if !hit {
		for _, rg := range c.ranges {
			if rg.lo <= r && r <= rg.hi {
				hit = true
				break
			}
		}
	}
	if c.negate {
		return !hit
	}
	return hit
}

type globToken struct {
	kind  globTokenKind
	lit   rune
	class *globCharClass
}

type compiledSegment struct {
	isDoubleStar bool
	tokens       []globToken
}

// compileSegment pre-parses a single lowercase glob segment into tokens in
// O(len(seg)) time, resolving all character classes and unclosed '[' brackets
// up front so matching is guaranteed O(len(text) * len(pattern)) even on
// adversarial inputs like "*[[[[...".
func compileSegment(seg string) compiledSegment {
	if seg == "**" {
		return compiledSegment{isDoubleStar: true}
	}
	pr := []rune(seg)
	n := len(pr)
	lastClose := -1
	for i := n - 1; i >= 0; i-- {
		if pr[i] == ']' {
			lastClose = i
			break
		}
	}

	tokens := make([]globToken, 0, n)
	for i := 0; i < n; {
		switch pr[i] {
		case '*':
			if len(tokens) == 0 || tokens[len(tokens)-1].kind != globTokenStar {
				tokens = append(tokens, globToken{kind: globTokenStar})
			}
			i++
		case '?':
			tokens = append(tokens, globToken{kind: globTokenAny})
			i++
		case '[':
			if cls, nextIdx, ok := parseCharClass(pr, i, lastClose); ok {
				tokens = append(tokens, globToken{kind: globTokenClass, class: cls})
				i = nextIdx
			} else {
				tokens = append(tokens, globToken{kind: globTokenLiteral, lit: '['})
				i++
			}
		default:
			tokens = append(tokens, globToken{kind: globTokenLiteral, lit: pr[i]})
			i++
		}
	}
	return compiledSegment{tokens: tokens}
}

// parseCharClass parses a Python fnmatch character class starting at pat[start] == '['.
// Uses precomputed lastClose so unclosed '[' resolves in O(1) and closed classes
// advance start past closeIdx, ensuring O(len(pat)) total compile time.
func parseCharClass(pat []rune, start, lastClose int) (*globCharClass, int, bool) {
	n := len(pat)
	i := start + 1
	if i >= n {
		return nil, start, false
	}
	negate := false
	if pat[i] == '!' {
		negate = true
		i++
	}
	if i >= n {
		return nil, start, false
	}
	classStart := i
	// A leading ']' right after '[' or '[!' is treated as a literal character in
	// the class, so a valid closing ']' must appear strictly after classStart.
	if lastClose <= classStart {
		return nil, start, false
	}
	closeIdx := -1
	for j := classStart + 1; j <= lastClose; j++ {
		if pat[j] == ']' {
			closeIdx = j
			break
		}
	}
	if closeIdx == -1 {
		return nil, start, false
	}

	cls := &globCharClass{negate: negate}
	for j := classStart; j < closeIdx; j++ {
		if j+2 < closeIdx && pat[j+1] == '-' {
			cls.ranges = append(cls.ranges, runeRange{lo: pat[j], hi: pat[j+2]})
			j += 2
		} else {
			cls.literals = append(cls.literals, pat[j])
		}
	}
	return cls, closeIdx + 1, true
}

// matchCompiledSegment matches a single path segment rune slice against pre-compiled
// glob tokens in strict O(len(sr) * len(pattern)) worst-case time and O(1) extra space.
func matchCompiledSegment(sr []rune, tokens []globToken) bool {
	si, pi := 0, 0
	starPi, starSi := -1, -1

	for si < len(sr) {
		if pi < len(tokens) {
			tok := tokens[pi]
			switch tok.kind {
			case globTokenStar:
				starPi = pi
				starSi = si
				pi++
				continue
			case globTokenAny:
				si++
				pi++
				continue
			case globTokenClass:
				if tok.class.match(sr[si]) {
					si++
					pi++
					continue
				}
			case globTokenLiteral:
				if tok.lit == sr[si] {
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

	for pi < len(tokens) && tokens[pi].kind == globTokenStar {
		pi++
	}
	return pi == len(tokens)
}

type compiledBlockedPattern struct {
	negated       bool
	dirOnly       bool
	matchBasename bool
	matchAll      bool
	baseSeg       compiledSegment
	effectiveSegs []compiledSegment
}

func collapseAndCompileSegments(segs []string) []compiledSegment {
	out := make([]compiledSegment, 0, len(segs))
	for _, seg := range segs {
		if seg == "**" && len(out) > 0 && out[len(out)-1].isDoubleStar {
			continue
		}
		out = append(out, compileSegment(seg))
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
			patSegs[i] = strings.ToLower(seg)
		}

		cp := compiledBlockedPattern{
			negated: negated,
			dirOnly: dirOnly,
		}
		switch {
		case dirOnly:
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
			cp.effectiveSegs = collapseAndCompileSegments(effective)
		case !anchored && len(patSegs) == 1:
			cp.matchBasename = true
			if patSegs[0] == "**" {
				cp.matchAll = true
			} else {
				cp.baseSeg = compileSegment(patSegs[0])
			}
		default:
			cp.effectiveSegs = collapseAndCompileSegments(patSegs)
		}
		compiled = append(compiled, cp)
	}
	return compiled
}

// matchGlobSegmentsCompiled matches normalized path segment rune slices against
// pre-compiled glob pattern segments using O(P * S) iterative DP with two
// reused ping-pong DP buffers (zero per-step allocations).
func matchGlobSegmentsCompiled(pathRunes [][]rune, patSegs []compiledSegment, dpBuf, nextDPBuf *[]bool) bool {
	m := len(patSegs)
	n := len(pathRunes)
	if m == 0 {
		return n == 0
	}

	needed := n + 1
	if cap(*dpBuf) < needed {
		*dpBuf = make([]bool, needed)
	}
	if cap(*nextDPBuf) < needed {
		*nextDPBuf = make([]bool, needed)
	}
	dp := (*dpBuf)[:needed]
	nextDP := (*nextDPBuf)[:needed]

	clear(dp)
	dp[0] = true

	for i, pat := range patSegs {
		clear(nextDP)
		if pat.isDoubleStar {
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
				if dp[j-1] && matchCompiledSegment(pathRunes[j-1], pat.tokens) {
					nextDP[j] = true
				}
			}
		}
		dp, nextDP = nextDP, dp
	}
	return dp[n]
}

func splitNormalizedPathRunes(pathStr string) [][]rune {
	relNorm := strings.ReplaceAll(pathStr, `\`, "/")
	rawParts := strings.Split(relNorm, "/")
	relRunes := make([][]rune, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" && seg != "." {
			relRunes = append(relRunes, []rune(strings.ToLower(seg)))
		}
	}
	return relRunes
}

func matchesCompiledBlockedGlobs(relRunes [][]rune, compiled []compiledBlockedPattern, dpBuf, nextDPBuf *[]bool) bool {
	if len(relRunes) == 0 {
		return false
	}
	nameRunes := relRunes[len(relRunes)-1]

	blocked := false
	for i := range compiled {
		cp := &compiled[i]
		var matched bool
		switch {
		case cp.dirOnly:
			if len(relRunes) < 2 {
				matched = false
			} else {
				matched = matchGlobSegmentsCompiled(relRunes, cp.effectiveSegs, dpBuf, nextDPBuf)
			}
		case cp.matchBasename:
			if cp.matchAll {
				matched = true
			} else {
				matched = matchCompiledSegment(nameRunes, cp.baseSeg.tokens)
			}
		default:
			matched = matchGlobSegmentsCompiled(relRunes, cp.effectiveSegs, dpBuf, nextDPBuf)
		}

		if matched {
			blocked = !cp.negated
		}
	}
	return blocked
}

// BlockedGlobMatcher pre-compiles an ordered list of git.blocked_staged_globs
// patterns and reuses internal DP scratch buffers across repeated Match calls.
//
// A BlockedGlobMatcher instance is not safe for concurrent use by multiple
// goroutines; construct one instance per goroutine when matching concurrently.
type BlockedGlobMatcher struct {
	compiled  []compiledBlockedPattern
	dpBuf     []bool
	nextDPBuf []bool
}

// CompileBlockedStagedGlobs pre-compiles ordered gitignore-style patterns
// (supporting '!' negations where the last matching rule wins) for repeated
// matching against candidate paths.
func CompileBlockedStagedGlobs(patterns []string) *BlockedGlobMatcher {
	return &BlockedGlobMatcher{
		compiled: compileBlockedPatterns(patterns),
	}
}

// Match reports whether pathStr is blocked by the matcher's ordered patterns.
// A nil or empty matcher always returns false.
func (m *BlockedGlobMatcher) Match(pathStr string) bool {
	if m == nil || len(m.compiled) == 0 {
		return false
	}
	relRunes := splitNormalizedPathRunes(pathStr)
	return matchesCompiledBlockedGlobs(relRunes, m.compiled, &m.dpBuf, &m.nextDPBuf)
}

// MatchesBlockedStagedGlob reports whether pathStr is blocked by ordered gitignore-style
// patterns (supporting '!' negations where the last matching rule wins).
func MatchesBlockedStagedGlob(pathStr string, patterns []string) bool {
	return CompileBlockedStagedGlobs(patterns).Match(pathStr)
}

// MatchBlockedStagedGlobs filters paths and returns those blocked by ordered patterns
// (honoring '!' negation rules with last-match-wins semantics). Patterns are
// compiled once and DP buffers are reused across all paths.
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
