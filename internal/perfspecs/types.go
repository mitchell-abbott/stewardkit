// Package perfspecs implements the registry-enforced 27-language, 9-companion-format,
// and 8-domain performance audit specifications ported 1:1 from `src/stewardkit/_perf_specs.py`.
//
// All regular expressions are compiled once using Go's linear-time RE2 engine
// (zero catastrophic backtracking / ReDoS risk). The four Python regexes that relied
// on lookahead or lookbehind are implemented with equivalent linear-time RE2 patterns
// and single-pass O(N) Go predicates.
package perfspecs

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// PerfHunkRule is an extension/path-scoped unified-diff added-line performance trigger rule.
type PerfHunkRule struct {
	Category string
	Reason   string
	Needle   string
	Pattern  *regexp.Regexp
	Match    func(line string) bool
}

// Matches reports whether line triggers this hunk rule, applying the case-sensitive
// literal Needle precheck before invoking Match or Pattern.
func (r PerfHunkRule) Matches(line string) bool {
	if r.Needle != "" && !strings.Contains(line, r.Needle) {
		return false
	}
	if r.Match != nil {
		return r.Match(line)
	}
	return r.Pattern != nil && r.Pattern.MatchString(line)
}

// PerfPrescreenRule is an extension/path-scoped advisory WARN static performance pre-screen rule.
type PerfPrescreenRule struct {
	RuleID         string
	Summary        string
	Needle         string
	Pattern        *regexp.Regexp
	Match          func(line string) bool
	ExcludePattern *regexp.Regexp
	Exclude        func(line string) bool
}

// IsExcluded reports whether line matches the rule's exclusion predicate or regex.
func (r PerfPrescreenRule) IsExcluded(line string) bool {
	if r.Exclude != nil && r.Exclude(line) {
		return true
	}
	return r.ExcludePattern != nil && r.ExcludePattern.MatchString(line)
}

// Matches reports whether line triggers this prescreen rule, applying the literal
// Needle precheck, positive Match/Pattern check, and Exclude/ExcludePattern check.
func (r PerfPrescreenRule) Matches(line string) bool {
	if r.Needle != "" && !strings.Contains(line, r.Needle) {
		return false
	}
	var matched bool
	if r.Match != nil {
		matched = r.Match(line)
	} else {
		matched = r.Pattern != nil && r.Pattern.MatchString(line)
	}
	if !matched {
		return false
	}
	return !r.IsExcluded(line)
}

// LanguagePerfSpec defines the performance audit surface specification for one
// language or companion file family.
type LanguagePerfSpec struct {
	Name           string
	Extensions     []string
	PathGlobs      []string
	SkillsDomain   string
	PerfDomains    []string
	PathCategory   string
	HunkRules      []PerfHunkRule
	PrescreenRules []PerfPrescreenRule
	GlobExtensions []string
}

// PerfFocusDomain describes one of the 8 canonical performance audit domains.
type PerfFocusDomain struct {
	Key      string
	Label    string
	Guidance string
}

// TriggerInput represents a performance surface trigger passed to ResolvePerfFocusDomains,
// matching the fields read from Python `PerformanceTrigger`.
type TriggerInput struct {
	Category string
	Path     string
	Reasons  []string
}

func hr(category, reason, needle, pattern string) PerfHunkRule {
	return PerfHunkRule{
		Category: category,
		Reason:   reason,
		Needle:   needle,
		Pattern:  regexp.MustCompile(pattern),
	}
}

func pr(ruleID, summary, needle, pattern string) PerfPrescreenRule {
	return PerfPrescreenRule{
		RuleID:  ruleID,
		Summary: summary,
		Needle:  needle,
		Pattern: regexp.MustCompile(pattern),
	}
}

func prExclude(ruleID, summary, needle, pattern, exclude string) PerfPrescreenRule {
	return PerfPrescreenRule{
		RuleID:         ruleID,
		Summary:        summary,
		Needle:         needle,
		Pattern:        regexp.MustCompile(pattern),
		ExcludePattern: regexp.MustCompile(exclude),
	}
}

// Compiled RE2 helpers supporting the O(N) predicates that replace Python lookaround regexes.
var (
	cobolSearchTokenRE         = regexp.MustCompile(`\bSEARCH\s+([A-Z0-9-][0-9A-Za-z_]*)`)
	webRenderBlockingExcludeRE = regexp.MustCompile(`(?:^|\s)(?:defer|async)(?:\s*=|\s|>|$)|\btype\s*=\s*["']module["']`)
	webWidthAttrRE             = regexp.MustCompile(`\bwidth\s*=`)
	webHeightAttrRE            = regexp.MustCompile(`\bheight\s*=`)
	webAspectRE                = regexp.MustCompile(`\baspect-`)
)

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

// matchCOBOLLinearSearch is the exact linear-time equivalent of Python's
// `\bSEARCH\s++(?!ALL\b)[A-Z0-9-]` (flags sequential SEARCH, skips binary SEARCH ALL).
// Iterates match-by-match so it returns immediately on the first non-ALL match.
func matchCOBOLLinearSearch(line string) bool {
	for off := 0; off < len(line); {
		m := cobolSearchTokenRE.FindStringSubmatchIndex(line[off:])
		if m == nil {
			return false
		}
		if line[off+m[2]:off+m[3]] != "ALL" {
			return true
		}
		if m[1] <= 0 {
			off++
		} else {
			off += m[1]
		}
	}
	return false
}

// matchWebRenderBlockingScript is the exact single-pass O(N) equivalent of Python's
// `<script\b\s++(?:(?!src\s*+=)[^<>\s]++\s++){0,32}+src\s*+=\s*+["']`.
func matchWebRenderBlockingScript(line string) bool {
	const needle = "<script"
	n := len(line)
	for pos := 0; pos < n; {
		rel := strings.Index(line[pos:], needle)
		if rel < 0 {
			return false
		}
		idx := pos + rel
		p := idx + len(needle)
		if p >= n || !isSpaceByte(line[p]) {
			pos = p
			continue
		}
		for p < n && isSpaceByte(line[p]) {
			p++
		}
		for tok := 0; tok <= 32; tok++ {
			if strings.HasPrefix(line[p:], "src") {
				q := p + 3
				for q < n && isSpaceByte(line[q]) {
					q++
				}
				if q < n && line[q] == '=' {
					q++
					for q < n && isSpaceByte(line[q]) {
						q++
					}
					if q < n && (line[q] == '"' || line[q] == '\'') {
						return true
					}
					break
				}
			}
			if tok == 32 {
				break
			}
			tokStart := p
			for p < n && line[p] != '<' && line[p] != '>' && !isSpaceByte(line[p]) {
				p++
			}
			if p == tokStart {
				break
			}
			wsStart := p
			for p < n && isSpaceByte(line[p]) {
				p++
			}
			if p == wsStart {
				break
			}
		}
		if p > idx+len(needle) {
			pos = p
		} else {
			pos = idx + len(needle)
		}
	}
	return false
}

// scanWebImgTagBodies scans all `<img\b[^<>]{0,256}>` tags in line in strictly O(N) time,
// invoking fn with each tag's inner body and stopping early when fn returns true.
func scanWebImgTagBodies(line string, fn func(body string) bool) bool {
	const needle = "<img"
	n := len(line)
	for pos := 0; pos < n; {
		rel := strings.Index(line[pos:], needle)
		if rel < 0 {
			return false
		}
		idx := pos + rel
		bodyStart := idx + len(needle)
		if bodyStart >= n || isASCIIWordByte(line[bodyStart]) {
			pos = bodyStart
			continue
		}
		p := bodyStart
		runes := 0
		matched := false
		for p < n {
			if line[p] == '>' {
				matched = true
				break
			}
			if line[p] == '<' {
				break
			}
			if runes >= 256 {
				break
			}
			_, size := utf8.DecodeRuneInString(line[p:])
			p += size
			runes++
		}
		if matched {
			if fn(line[bodyStart:p]) {
				return true
			}
			pos = p + 1
			continue
		}
		if p > bodyStart {
			pos = p
		} else {
			pos = bodyStart
		}
	}
	return false
}

// matchWebImgTag is the exact single-pass O(N) equivalent of Python's `<img\b[^<>]{0,256}+>`.
func matchWebImgTag(line string) bool {
	return scanWebImgTagBodies(line, func(_ string) bool { return true })
}

// excludeWebImgDimensions is the exact single-pass O(N) equivalent of Python's
// `<img\b(?=[^<>]{0,256}\bwidth\s*+=)(?=[^<>]{0,256}\bheight\s*+=)[^<>]{0,256}+>|\baspect-`.
func excludeWebImgDimensions(line string) bool {
	if strings.Contains(line, "aspect-") && webAspectRE.MatchString(line) {
		return true
	}
	return scanWebImgTagBodies(line, func(body string) bool {
		return strings.Contains(body, "width") &&
			strings.Contains(body, "height") &&
			webWidthAttrRE.MatchString(body) &&
			webHeightAttrRE.MatchString(body)
	})
}
