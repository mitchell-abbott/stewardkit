package perfspecs

import (
	"fmt"
	"path"
	"strings"
)

type preparedSegment struct {
	raw        string
	isGlobStar bool
	hasStar    bool
	parts      []string
}

type preparedGlob struct {
	basenameOnly bool
	segments     []preparedSegment
}

type globSpecEntry struct {
	globs       []preparedGlob
	allowedExts map[string]bool
	spec        LanguagePerfSpec
}

type companionGlobEntry struct {
	globs       []preparedGlob
	allowedExts map[string]bool
	specName    string
}

var (
	extToHunkRules       map[string][]PerfHunkRule
	extToPrescreenRules  map[string][]PerfPrescreenRule
	extToPathCategories  map[string][][2]string
	globSpecs            []globSpecEntry
	extToCompanionFormat map[string][]string
	companionGlobSpecs   []companionGlobEntry
)

func init() {
	buildLookupTables()
	buildCompanionLookupTables()
}

func buildLookupTables() {
	extToHunkRules = make(map[string][]PerfHunkRule)
	extHunkSeen := make(map[string]map[[2]string]bool)
	extToPrescreenRules = make(map[string][]PerfPrescreenRule)
	extPreSeen := make(map[string]map[[2]string]bool)
	extToPathCategories = make(map[string][][2]string)
	extPathSeen := make(map[string]map[string]bool)

	for _, spec := range AllPerfSpecs {
		for _, rawExt := range spec.Extensions {
			ext := strings.ToLower(rawExt)

			hSeen := extHunkSeen[ext]
			if hSeen == nil {
				hSeen = make(map[[2]string]bool)
				extHunkSeen[ext] = hSeen
			}
			for _, rule := range spec.HunkRules {
				key := [2]string{rule.Category, rule.Reason}
				if !hSeen[key] {
					hSeen[key] = true
					extToHunkRules[ext] = append(extToHunkRules[ext], rule)
				}
			}

			pSeen := extPreSeen[ext]
			if pSeen == nil {
				pSeen = make(map[[2]string]bool)
				extPreSeen[ext] = pSeen
			}
			for _, rule := range spec.PrescreenRules {
				key := [2]string{rule.RuleID, rule.Summary}
				if !pSeen[key] {
					pSeen[key] = true
					extToPrescreenRules[ext] = append(extToPrescreenRules[ext], rule)
				}
			}

			if spec.PathCategory != "" {
				cSeen := extPathSeen[ext]
				if cSeen == nil {
					cSeen = make(map[string]bool)
					extPathSeen[ext] = cSeen
				}
				if !cSeen[spec.PathCategory] {
					cSeen[spec.PathCategory] = true
					extToPathCategories[ext] = append(
						extToPathCategories[ext],
						[2]string{spec.PathCategory, fmt.Sprintf("%s file (%s)", spec.Name, ext)},
					)
				}
			}
		}

		if len(spec.PathGlobs) > 0 {
			compiled := make([]preparedGlob, 0, len(spec.PathGlobs))
			for _, g := range spec.PathGlobs {
				compiled = append(compiled, prepareGlobMatcher(g))
			}
			var allowed map[string]bool
			if len(spec.GlobExtensions) > 0 {
				allowed = make(map[string]bool, len(spec.GlobExtensions))
				for _, rawExt := range spec.GlobExtensions {
					allowed[strings.ToLower(rawExt)] = true
				}
			}
			globSpecs = append(globSpecs, globSpecEntry{
				globs:       compiled,
				allowedExts: allowed,
				spec:        spec,
			})
		}
	}
}

func buildCompanionLookupTables() {
	extToCompanionFormat = make(map[string][]string)
	for _, spec := range ExtraSurfacePerfSpecs {
		for _, rawExt := range spec.Extensions {
			ext := strings.ToLower(rawExt)
			bucket := extToCompanionFormat[ext]
			exists := false
			for _, existing := range bucket {
				if existing == spec.Name {
					exists = true
					break
				}
			}
			if !exists {
				extToCompanionFormat[ext] = append(bucket, spec.Name)
			}
		}
		if len(spec.PathGlobs) > 0 {
			compiled := make([]preparedGlob, 0, len(spec.PathGlobs))
			for _, g := range spec.PathGlobs {
				compiled = append(compiled, prepareGlobMatcher(g))
			}
			var allowed map[string]bool
			if len(spec.GlobExtensions) > 0 {
				allowed = make(map[string]bool, len(spec.GlobExtensions))
				for _, rawExt := range spec.GlobExtensions {
					allowed[strings.ToLower(rawExt)] = true
				}
			}
			companionGlobSpecs = append(companionGlobSpecs, companionGlobEntry{
				globs:       compiled,
				allowedExts: allowed,
				specName:    spec.Name,
			})
		}
	}
}

func prepareSegment(seg string) preparedSegment {
	if strings.IndexByte(seg, '*') < 0 {
		return preparedSegment{raw: seg}
	}
	return preparedSegment{
		raw:        seg,
		isGlobStar: seg == "**",
		hasStar:    true,
		parts:      strings.Split(seg, "*"),
	}
}

func prepareGlobMatcher(glob string) preparedGlob {
	lower := strings.Trim(strings.ToLower(glob), "/")
	if !strings.Contains(lower, "/") {
		return preparedGlob{basenameOnly: true, segments: []preparedSegment{prepareSegment(lower)}}
	}
	rawParts := strings.Split(lower, "/")
	parts := make([]preparedSegment, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" {
			parts = append(parts, prepareSegment(seg))
		}
	}
	return preparedGlob{basenameOnly: false, segments: parts}
}

// matchPreparedSegment matches a single path segment against a pre-split `*`-wildcard segment in linear time.
func matchPreparedSegment(text string, seg preparedSegment) bool {
	if !seg.hasStar {
		return text == seg.raw
	}
	parts := seg.parts
	if len(parts) == 2 {
		prefix, suffix := parts[0], parts[1]
		return len(text) >= len(prefix)+len(suffix) &&
			strings.HasPrefix(text, prefix) &&
			strings.HasSuffix(text, suffix)
	}
	prefix := parts[0]
	suffix := parts[len(parts)-1]
	if !strings.HasPrefix(text, prefix) || !strings.HasSuffix(text, suffix) {
		return false
	}
	pos := len(prefix)
	limit := len(text) - len(suffix)
	if pos > limit {
		return false
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(text[pos:limit], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}

// matchSegmentWildcard matches a single path segment against a `*`-wildcard pattern in linear time.
func matchSegmentWildcard(text, pattern string) bool {
	return matchPreparedSegment(text, prepareSegment(pattern))
}

// matchPreparedPathSegments matches POSIX path segments against pre-split glob segments
// (supporting `**` and `*`) in strictly polynomial worst-case O(len(pathParts) * len(globSegs))
// time (zero exponential backtracking).
func matchPreparedPathSegments(pathParts []string, globSegs []preparedSegment) bool {
	pi, gi := 0, 0
	pn, gn := len(pathParts), len(globSegs)
	starGI, starPI := -1, -1

	for pi < pn {
		if gi < gn && globSegs[gi].isGlobStar {
			starGI = gi
			starPI = pi
			gi++
		} else if gi < gn && matchPreparedSegment(pathParts[pi], globSegs[gi]) {
			pi++
			gi++
		} else if starGI != -1 {
			starPI++
			pi = starPI
			gi = starGI + 1
		} else {
			return false
		}
	}

	for gi < gn && globSegs[gi].isGlobStar {
		gi++
	}
	return gi == gn
}

// matchPathSegments matches POSIX path segments against glob segments (supporting `**` and `*`)
// in strictly polynomial worst-case O(len(pathParts) * len(globParts)) time (zero exponential backtracking).
func matchPathSegments(pathParts, globParts []string) bool {
	segs := make([]preparedSegment, len(globParts))
	for i, p := range globParts {
		segs[i] = prepareSegment(p)
	}
	return matchPreparedPathSegments(pathParts, segs)
}

// posixSuffix mirrors Python's `PurePosixPath.suffix`:
// leading dots alone (".bashrc", "..foo") and trailing dots ("file.") return "".
func posixSuffix(name string) string {
	trimmed := strings.TrimLeft(name, ".")
	if trimmed == "" || strings.HasSuffix(name, ".") {
		return ""
	}
	dotIdx := strings.LastIndexByte(trimmed, '.')
	if dotIdx < 0 {
		return ""
	}
	return trimmed[dotIdx:]
}

func normalizeRelPosix(relPath string) (lowerNorm string, parts []string, lowerName string, ext string) {
	norm := strings.ReplaceAll(relPath, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return "", nil, "", ""
	}
	lowerNorm = strings.ToLower(norm)
	cleaned := path.Clean(lowerNorm)
	if cleaned == "." || cleaned == "" {
		return "", nil, "", ""
	}
	parts = strings.Split(cleaned, "/")
	lowerName = parts[len(parts)-1]
	ext = posixSuffix(lowerName)
	return cleaned, parts, lowerName, ext
}

func matchingGlobSpecs(pathParts []string, lowerName, ext string) []LanguagePerfSpec {
	var matched []LanguagePerfSpec
	for _, entry := range globSpecs {
		if len(entry.allowedExts) > 0 && !entry.allowedExts[ext] {
			continue
		}
		for _, g := range entry.globs {
			if g.basenameOnly {
				if matchPreparedSegment(lowerName, g.segments[0]) {
					matched = append(matched, entry.spec)
					break
				}
			} else if matchPreparedPathSegments(pathParts, g.segments) {
				matched = append(matched, entry.spec)
				break
			}
		}
	}
	return matched
}

func collectHunkRules(ext string, matchedGlobs []LanguagePerfSpec) []PerfHunkRule {
	baseHunk := extToHunkRules[ext]
	extraCount := 0
	for _, spec := range matchedGlobs {
		extraCount += len(spec.HunkRules)
	}
	if extraCount == 0 {
		if len(baseHunk) == 0 {
			return nil
		}
		hOut := make([]PerfHunkRule, len(baseHunk))
		copy(hOut, baseHunk)
		return hOut
	}

	hunkOut := make([]PerfHunkRule, len(baseHunk), len(baseHunk)+extraCount)
	copy(hunkOut, baseHunk)
	hunkSeen := make(map[[2]string]bool, len(baseHunk)+extraCount)
	for _, r := range hunkOut {
		hunkSeen[[2]string{r.Category, r.Reason}] = true
	}
	for _, spec := range matchedGlobs {
		for _, r := range spec.HunkRules {
			key := [2]string{r.Category, r.Reason}
			if !hunkSeen[key] {
				hunkSeen[key] = true
				hunkOut = append(hunkOut, r)
			}
		}
	}
	return hunkOut
}

func collectPrescreenRules(ext string, matchedGlobs []LanguagePerfSpec) []PerfPrescreenRule {
	basePre := extToPrescreenRules[ext]
	extraCount := 0
	for _, spec := range matchedGlobs {
		extraCount += len(spec.PrescreenRules)
	}
	if extraCount == 0 {
		if len(basePre) == 0 {
			return nil
		}
		pOut := make([]PerfPrescreenRule, len(basePre))
		copy(pOut, basePre)
		return pOut
	}

	preOut := make([]PerfPrescreenRule, len(basePre), len(basePre)+extraCount)
	copy(preOut, basePre)
	preSeen := make(map[[2]string]bool, len(basePre)+extraCount)
	for _, r := range preOut {
		preSeen[[2]string{r.RuleID, r.Summary}] = true
	}
	for _, spec := range matchedGlobs {
		for _, r := range spec.PrescreenRules {
			key := [2]string{r.RuleID, r.Summary}
			if !preSeen[key] {
				preSeen[key] = true
				preOut = append(preOut, r)
			}
		}
	}
	return preOut
}

// RulesForPath returns `(hunkRules, prescreenRules)` scoped to relPath in O(1) for extensions,
// deduplicated while preserving canonical deterministic spec order.
func RulesForPath(relPath string) ([]PerfHunkRule, []PerfPrescreenRule) {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil, nil
	}

	matchedGlobs := matchingGlobSpecs(pathParts, lowerName, ext)
	return collectHunkRules(ext, matchedGlobs), collectPrescreenRules(ext, matchedGlobs)
}

// HunkRulesForPath returns extension/path-scoped hunk trigger rules for relPath.
func HunkRulesForPath(relPath string) []PerfHunkRule {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil
	}
	return collectHunkRules(ext, matchingGlobSpecs(pathParts, lowerName, ext))
}

// PrescreenRulesForPath returns extension/path-scoped advisory prescreen rules for relPath.
func PrescreenRulesForPath(relPath string) []PerfPrescreenRule {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil
	}
	return collectPrescreenRules(ext, matchingGlobSpecs(pathParts, lowerName, ext))
}

// CompanionFormatNamesForPath returns canonical ExtraSurfacePerfSpecs names matching relPath.
func CompanionFormatNamesForPath(relPath string) []string {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil
	}

	extMatches := extToCompanionFormat[ext]
	var globMatches []string
	for _, entry := range companionGlobSpecs {
		if len(entry.allowedExts) > 0 && !entry.allowedExts[ext] {
			continue
		}
		for _, g := range entry.globs {
			if g.basenameOnly {
				if matchPreparedSegment(lowerName, g.segments[0]) {
					globMatches = append(globMatches, entry.specName)
					break
				}
			} else if matchPreparedPathSegments(pathParts, g.segments) {
				globMatches = append(globMatches, entry.specName)
				break
			}
		}
	}

	if len(globMatches) == 0 {
		if len(extMatches) == 0 {
			return nil
		}
		out := make([]string, len(extMatches))
		copy(out, extMatches)
		return out
	}
	if len(extMatches) == 0 {
		return globMatches
	}

	matched := make(map[string]bool, len(extMatches)+len(globMatches))
	for _, m := range extMatches {
		matched[m] = true
	}
	for _, m := range globMatches {
		matched[m] = true
	}
	out := make([]string, 0, len(matched))
	for _, name := range CompanionFormatNames {
		if matched[name] {
			out = append(out, name)
		}
	}
	return out
}

// PathCategoriesForPath returns path-based `[2]string{category, reason}` performance
// triggers from specs matching relPath, deduplicated by category in canonical order.
func PathCategoriesForPath(relPath string) [][2]string {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil
	}

	base := extToPathCategories[ext]
	var out [][2]string
	seenCats := make(map[string]bool, len(base))
	if len(base) > 0 {
		out = make([][2]string, len(base))
		copy(out, base)
		for _, item := range out {
			seenCats[item[0]] = true
		}
	}
	for _, spec := range matchingGlobSpecs(pathParts, lowerName, ext) {
		if spec.PathCategory != "" && !seenCats[spec.PathCategory] {
			seenCats[spec.PathCategory] = true
			out = append(out, [2]string{
				spec.PathCategory,
				fmt.Sprintf("%s file (%s)", spec.Name, lowerName),
			})
		}
	}
	return out
}
