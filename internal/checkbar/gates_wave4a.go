package checkbar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const stewardkitStartMarker = "<!-- stewardkit:start -->"

var (
	// GATE-08: linear-time RE2 for unconfirmed intent markers in docs.intent.
	unconfirmedIntentRE = regexp.MustCompile(`(?i)\(inferred\s*(?:—|--|-)\s*confirm\)`)

	// Shared unified diff hunk header parser (`@@ -a,b +c,d @@`).
	unifiedHunkNewStartRE = regexp.MustCompile(`^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@`)

	// GATE-14: pure structural RE2 patterns for real_cases_only provenance (zero NLP).
	realCaseBulletRE  = regexp.MustCompile("^-[ \t]+`[^`]+`:")
	realCaseDateRE    = regexp.MustCompile(`(?i)(?:\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+(?:19|20)\d{2}\b|\b(?:19|20)\d{2}\b)`)
	realCaseSourceRE  = regexp.MustCompile(`(?i)(?:https?://|\b(?:source\s*:|ref\s*:|sec\b|rfc\b|cve-|incidents?\b|filings?\b|specs?\b|post-?mortems?\b|issues?\b|pr\s*#|tickets?\b|cases?\b|reports?\b|outages?\b|bugs?\b|commits?\b|advisor(?:y|ies)\b))`)
	realCaseTestDefRE = regexp.MustCompile(`(?i)^\s*(?:func\s+Test\w+|(?:async\s+)?def\s+test_\w+|(?:it|test)\s*\(|fn\s+test_\w+|#\[test\]|@test\b|\[(?:fact|theory|test)\])`)

	// GATE-10: assertion- and test-figure patterns for diff-added lines in
	// non-docs.tests Markdown files (avoids false positives on product-doc
	// section numbers like "docs/intent.md 1.28", latency specs like "Sub-10ms",
	// and whole-number doc idioms like "100% parity").
	diffMarkdownFigurePatterns = []figurePatternSpec{
		{
			reason: "currency",
			re:     regexp.MustCompile(`[$€£¥]\s*\d[\d,]*(?:\.\d+)?`),
		},
		{
			reason:       "assertion_number",
			re:           regexp.MustCompile(`\b(?:expects?|returns?|yields?|equals?|asserts?|produces?|outputs?|computes?)\s+-?\d+(?:,\d{3})*(?:\.\d+)?(?:%|\b)`),
			matchLower:   true,
			startsWithWB: true,
		},
		{
			reason:            "test_count_figure",
			re:                regexp.MustCompile(`\b\d[\d,]*\s+(?:(?:unit|integration|contract|regression|passing|failing)\s+)?(?:tests?|test\s+cases?|subtests?|assertions?)\b|\b\d[\d,]*\s+checks?\s+pass(?:ed|ing)?\b`),
			matchLower:        true,
			startsWithWB:      true,
			rejectPrevDigit:   true,
			rejectPrevComma:   true,
			requireTrailingWB: true,
		},
		{
			reason:          "test_percentage_figure",
			re:              regexp.MustCompile(`\b\d+\.\d+%|\b\d+(?:\.\d+)?%\s+(?:test|coverage|pass(?:ed|ing|es|rate)?|fail(?:ed|ing|ure|s|rate)?|accuracy|precision|recall|error(?:[- ]rate)?)\b`),
			matchLower:      true,
			startsWithWB:    true,
			rejectPrevDigit: true,
		},
	}
)

// markdownFenceState tracks CommonMark fenced code blocks (``` / ~~~).
type markdownFenceState struct {
	char byte
	len  int
}

// advance updates the fence state for rawLine and reports whether rawLine is
// inside (or delimiting) a CommonMark fenced code block.
func (f *markdownFenceState) advance(rawLine string) bool {
	strippedLead := strings.TrimLeft(rawLine, " ")
	indent := len(rawLine) - len(strippedLead)

	if f.len > 0 {
		if indent <= 3 && len(strippedLead) >= f.len && strippedLead[0] == f.char {
			k := 0
			for k < len(strippedLead) && strippedLead[k] == f.char {
				k++
			}
			if k >= f.len && strings.TrimSpace(strippedLead[k:]) == "" {
				f.char = 0
				f.len = 0
			}
		}
		return true
	}

	if indent <= 3 && len(strippedLead) >= 3 && (strippedLead[0] == '`' || strippedLead[0] == '~') {
		fc := strippedLead[0]
		k := 0
		for k < len(strippedLead) && strippedLead[k] == fc {
			k++
		}
		if k >= 3 {
			infoStr := strippedLead[k:]
			if !(fc == '`' && strings.IndexByte(infoStr, '`') >= 0) {
				f.char = fc
				f.len = k
				return true
			}
		}
	}
	return false
}

// yamlFrontmatterEndLine returns the 0-based line index immediately following a
// valid leading YAML frontmatter block (`---` on line 0 through closing `---`),
// or 0 if lines does not start with YAML frontmatter.
func yamlFrontmatterEndLine(lines []string) int {
	if len(lines) < 2 {
		return 0
	}
	first := strings.TrimPrefix(lines[0], "\ufeff")
	if strings.TrimRight(first, " \t") != "---" {
		return 0
	}
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t") == "---" {
			return i + 1
		}
	}
	return 0
}

type diffAddedLine struct {
	lineNo int
	text   string
}

type parsedUnifiedDiff struct {
	files        []string
	addedByFile  map[string][]diffAddedLine
	gitPathByRel map[string]string
}

// parseUnifiedDiffAddedLines parses unified git diff text (with --src-prefix=a/
// and --dst-prefix=b/) into per-file 1-based added line numbers and line texts.
func parseUnifiedDiffAddedLines(diffText, repoSubpath string, caseInsensitive bool) parsedUnifiedDiff {
	out := parsedUnifiedDiff{
		addedByFile:  make(map[string][]diffAddedLine),
		gitPathByRel: make(map[string]string),
	}
	if diffText == "" {
		return out
	}

	var currentRel string
	inHunk := false
	newLineNo := 0

	lines := strings.Split(diffText, "\n")
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "diff --git ") {
			currentRel = ""
			inHunk = false
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			inHunk = false
			dest := strings.TrimPrefix(line, "+++ ")
			if dest == "/dev/null" {
				currentRel = ""
				continue
			}
			gitPath := strings.TrimPrefix(dest, "b/")
			if gitPath == dest {
				currentRel = ""
				continue
			}
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if !inside || rel == "" || rel == "." {
				currentRel = ""
				continue
			}
			currentRel = rel
			if _, seen := out.gitPathByRel[rel]; !seen {
				out.gitPathByRel[rel] = gitPath
				out.files = append(out.files, rel)
			}
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			if currentRel == "" {
				inHunk = false
				continue
			}
			m := unifiedHunkNewStartRE.FindStringSubmatch(line)
			if m == nil {
				inHunk = false
				continue
			}
			start, err := strconv.Atoi(m[1])
			if err != nil || start < 0 {
				inHunk = false
				continue
			}
			newLineNo = start
			inHunk = true
			continue
		}
		if !inHunk || currentRel == "" {
			continue
		}
		if strings.HasPrefix(line, "+") {
			out.addedByFile[currentRel] = append(out.addedByFile[currentRel], diffAddedLine{
				lineNo: newLineNo,
				text:   line[1:],
			})
			newLineNo++
		} else if strings.HasPrefix(line, " ") {
			newLineNo++
		}
	}
	sort.Strings(out.files)
	return out
}

// readStagedIndexBlob reads the staged git index blob for gitPath using raw git
// plumbing (`git ls-files -s -z` + `git cat-file blob`), avoiding porcelain
// `git show` and never touching unstaged working-tree edits.
func readStagedIndexBlob(ctx context.Context, gctx *gitCheckContext, gitPath string, maxBytes int64) (string, bool, error) {
	lsRes, lsErr := gitutil.RunGit(
		ctx,
		gctx.gitToplevel,
		"-c", "core.quotepath=false",
		"ls-files",
		"-s",
		"-z",
		"--",
		":(literal)"+gitPath,
	)
	if lsErr != nil {
		return "", false, fmt.Errorf("list staged index entry: %s", prescreens.FormatGitErrDetail(lsErr, lsRes.Stderr))
	}
	var oid string
	for _, rec := range strings.Split(lsRes.Stdout, "\x00") {
		if rec == "" {
			continue
		}
		meta, _, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		mode, candOID := fields[0], fields[1]
		if (mode == "100644" || mode == "100755") && oidHexRE.MatchString(candOID) {
			oid = candOID
			break
		}
	}
	if oid == "" {
		return "", false, nil
	}
	catRes, catErr := gitutil.RunGitWithLimits(
		ctx,
		gctx.gitToplevel,
		maxBytes,
		gitutil.DefaultMaxStderrBytes,
		"cat-file",
		"blob",
		oid,
	)
	if catErr != nil {
		if errors.Is(catErr, gitutil.ErrOutputTooLarge) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read staged blob: %s", prescreens.FormatGitErrDetail(catErr, catRes.Stderr))
	}
	return catRes.Stdout, true, nil
}

// scanMarkdownLinesForFigures scans lines of a Markdown file for concrete test
// figures using StewardKit's canonical figurePatterns, stripInlineCodeSpans,
// stripSafeTechTokens, and isHeadingLine logic.
// When lineFilter is non-nil, fence and PEM states still advance across every
// line, but figure matching runs only on lines where lineFilter[lineNo] is true.
// When skipFrontmatter is true, a leading YAML frontmatter block (`---`...`---`)
// is skipped.
func scanMarkdownLinesForFigures(
	redactedFile string,
	lines []string,
	allowISODates bool,
	skipFrontmatter bool,
	lineFilter map[int]bool,
	maxViolations int,
) []FigureViolation {
	return scanMarkdownLinesWithPatterns(
		redactedFile,
		lines,
		figurePatterns,
		allowISODates,
		skipFrontmatter,
		lineFilter,
		maxViolations,
	)
}

func scanMarkdownLinesWithPatterns(
	redactedFile string,
	lines []string,
	patterns []figurePatternSpec,
	allowISODates bool,
	skipFrontmatter bool,
	lineFilter map[int]bool,
	maxViolations int,
) []FigureViolation {
	if maxViolations <= 0 || len(lines) == 0 {
		return nil
	}

	var violations []FigureViolation
	var fence markdownFenceState
	inPEMBody := false
	startIdx := 0
	if skipFrontmatter {
		startIdx = yamlFrontmatterEndLine(lines)
	}

	for idx := startIdx; idx < len(lines); idx++ {
		lineNo := idx + 1
		rawLine := lines[idx]

		if fence.advance(rawLine) {
			if fence.len > 0 {
				inPEMBody = false
			}
			continue
		}

		if isHeadingLine(rawLine) {
			inPEMBody = prescreens.AdvancePEMState(rawLine, inPEMBody)
			continue
		}

		if inPEMBody && !strings.Contains(rawLine, "PRIVATE KEY") {
			continue
		}

		if lineFilter != nil && !lineFilter[lineNo] {
			inPEMBody = prescreens.AdvancePEMState(rawLine, inPEMBody)
			continue
		}

		if !inPEMBody && !hasASCIIDigit(rawLine) {
			inPEMBody = prescreens.AdvancePEMState(rawLine, false)
			continue
		}

		redactedLine, nextInPEM := prescreens.RedactDocumentLine(rawLine, inPEMBody)
		inPEMBody = nextInPEM

		prose := stripInlineCodeSpans(redactedLine)
		prose = stripSafeTechTokens(prose)

		hasDigit, hasLetter := scanProseFlags(prose)
		if !hasDigit {
			continue
		}

		var proseLower string
		if hasLetter {
			proseLower = asciiLower(prose)
		}
		var occupiedMask []bool
		var excerpt string
		excerptReady := false

		for _, spec := range patterns {
			if allowISODates && spec.reason == "iso_date" {
				continue
			}
			switch spec.reason {
			case "currency":
				if !strings.ContainsAny(prose, "$€£¥") {
					continue
				}
			case "percentage", "test_percentage_figure":
				if strings.IndexByte(prose, '%') < 0 {
					continue
				}
			case "iso_date":
				if strings.IndexByte(prose, '-') < 0 || (!strings.Contains(prose, "19") && !strings.Contains(prose, "20")) {
					continue
				}
			case "quantity_with_unit", "assertion_figure", "assertion_number", "test_count_figure":
				if !hasLetter {
					continue
				}
			case "decimal_number":
				if strings.IndexByte(prose, '.') < 0 {
					continue
				}
			}
			remaining := maxViolations - len(violations)
			if remaining <= 0 {
				return violations
			}
			recordMatch := func(start, end int, checkOverlap bool) bool {
				if start > 0 {
					prev := prose[start-1]
					if spec.rejectPrevDigit && prev >= '0' && prev <= '9' {
						return false
					}
					if spec.rejectPrevComma && prev == ',' {
						return false
					}
				}
				if spec.requireTrailingWB && isWordAtByte(prose, end) {
					return false
				}
				if occupiedMask == nil {
					occupiedMask = make([]bool, len(prose))
				} else if checkOverlap {
					for p := start; p < end; p++ {
						if occupiedMask[p] {
							return false
						}
					}
				}
				for p := start; p < end; p++ {
					occupiedMask[p] = true
				}
				if !excerptReady {
					excerpt = prescreens.TruncateExcerptRunes(redactedLine, 120)
					excerptReady = true
				}
				violations = append(violations, FigureViolation{
					File:    redactedFile,
					Line:    lineNo,
					Match:   strings.Clone(prose[start:end]),
					Reason:  spec.reason,
					Excerpt: excerpt,
				})
				return len(violations) >= maxViolations
			}
			switch spec.reason {
			case "quantity_with_unit":
				for _, loc := range findQuantityWithUnitMatches(proseLower, occupiedMask, remaining) {
					if recordMatch(loc[0], loc[1], false) {
						return violations
					}
				}
			case "assertion_figure":
				for _, loc := range findAssertionFigureMatches(proseLower, occupiedMask, remaining) {
					if recordMatch(loc[0], loc[1], false) {
						return violations
					}
				}
			default:
				target := prose
				if spec.matchLower {
					target = proseLower
				}
				const (
					figureMatchMinBatchSize = 8
					figureMatchBatchSize    = 1024
				)
				for off := 0; off < len(target); {
					if spec.startsWithWB && off > 0 && isASCIIWordByte(target[off-1]) {
						for off < len(target) && isASCIIWordByte(target[off]) {
							off++
						}
						if off >= len(target) {
							break
						}
					}
					batch := maxViolations - len(violations)
					if batch < figureMatchMinBatchSize {
						batch = figureMatchMinBatchSize
					} else if batch > figureMatchBatchSize {
						batch = figureMatchBatchSize
					}
					batchLocs := spec.re.FindAllStringIndex(target[off:], batch)
					if len(batchLocs) == 0 {
						break
					}
					baseOff := off
					for _, loc := range batchLocs {
						if recordMatch(baseOff+loc[0], baseOff+loc[1], true) {
							return violations
						}
					}
					if len(batchLocs) < batch {
						break
					}
					lastEnd := baseOff + batchLocs[len(batchLocs)-1][1]
					if lastEnd <= off {
						off++
					} else {
						off = lastEnd
					}
				}
			}
		}
	}

	return violations
}

// --- GATE-07: global_zero_footprint ---

func isGlobalFootprintPath(rel string, caseInsensitive bool) bool {
	norm := rel
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	if matchRelPathExact(norm, config.ConfigFilename, caseInsensitive) {
		return true
	}
	if matchRelPathOrDescendant(norm, ".stewardkit/specialists", caseInsensitive) {
		return true
	}
	if matchRelPathExact(norm, "docs/findings.md", caseInsensitive) {
		return true
	}
	return matchRelPathOrDescendant(norm, "docs/nits", caseInsensitive)
}

func collectAddedPathsFromNameStatusZ(raw, repoSubpath string, caseInsensitive bool) []string {
	var out []string
	skills.ForEachDiffNameStatusZEntry(raw, func(status, pathA, pathB string, isRenameOrCopy bool) {
		if status == "" {
			return
		}
		code := status[0]
		switch code {
		case 'A':
			rel, inside := prescreens.ToRepoRel(pathA, repoSubpath, caseInsensitive)
			if inside && rel != "" && rel != "." {
				out = append(out, rel)
			}
		case 'R', 'C':
			if isRenameOrCopy && pathB != "" {
				rel, inside := prescreens.ToRepoRel(pathB, repoSubpath, caseInsensitive)
				if inside && rel != "" && rel != "." {
					out = append(out, rel)
				}
			}
		}
	})
	return out
}

func checkGlobalZeroFootprintWithCache(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) checks.CheckResult {
	if cfg == nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeGlobal {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusPass,
			Detail: "project mode: global zero-footprint check not applicable",
		}
	}

	gctx, err := gitCache.get()
	if err != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}

	if !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		rootHandle, openErr := os.OpenRoot(root)
		if openErr != nil {
			return checks.CheckResult{
				Name:   "global_zero_footprint",
				Status: checks.StatusPass,
				Detail: "global zero-footprint preserved (non-git directory)",
			}
		}
		defer rootHandle.Close()

		var found []string
		if statIntentTargetInOpenRoot(rootHandle, config.ConfigFilename) != intentTargetMissing {
			found = append(found, config.ConfigFilename)
		}
		if statIntentTargetInOpenRoot(rootHandle, ".stewardkit/specialists") != intentTargetMissing {
			found = append(found, ".stewardkit/specialists")
		}
		if len(found) > 0 {
			return checks.CheckResult{
				Name:   "global_zero_footprint",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("global mode zero-footprint violation: StewardKit artifact(s) present (%s)", strings.Join(found, ", ")),
			}
		}
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusPass,
			Detail: "global zero-footprint preserved (non-git directory)",
		}
	}

	violationSet := make(map[string]bool)
	var violations []string
	addViolation := func(msg string) {
		safe := prescreens.RedactSecretsInText(msg)
		if !violationSet[safe] {
			violationSet[safe] = true
			violations = append(violations, safe)
		}
	}

	// 1. Check newly added (A/R-dest/C-dest) and untracked (??) footprint paths.
	if gitCache.stagedOnly {
		stagedNS, stagedErr := gitCache.stagedDiffNameStatusZ(gctx)
		if stagedErr != nil {
			return checks.CheckResult{
				Name:   "global_zero_footprint",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(stagedErr.Error()),
			}
		}
		for _, rel := range collectAddedPathsFromNameStatusZ(stagedNS, gctx.repoSubpath, gctx.caseInsensitive) {
			if isGlobalFootprintPath(rel, gctx.caseInsensitive) {
				addViolation(rel)
			}
		}
	} else {
		if gctx.headSHA != "" && gctx.diffBase != "" {
			committedNS, committedErr := gitCache.committedDiffNameStatusZ(gctx)
			if committedErr != nil {
				return checks.CheckResult{
					Name:   "global_zero_footprint",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(committedErr.Error()),
				}
			}
			for _, rel := range collectAddedPathsFromNameStatusZ(committedNS, gctx.repoSubpath, gctx.caseInsensitive) {
				if isGlobalFootprintPath(rel, gctx.caseInsensitive) {
					addViolation(rel)
				}
			}
		}
		if gctx.porcelainErr != nil {
			return checks.CheckResult{
				Name:   "global_zero_footprint",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			}
		}
		forEachPorcelainZEntry(gctx.porcelainRaw, func(xy, destGit, _ string, _ bool) {
			if xy == "!!" {
				return
			}
			if xy == "??" || xy[0] == 'A' || xy[0] == 'R' || xy[0] == 'C' {
				rel, inside := prescreens.ToRepoRel(destGit, gctx.repoSubpath, gctx.caseInsensitive)
				if inside && rel != "" && rel != "." && isGlobalFootprintPath(rel, gctx.caseInsensitive) {
					addViolation(rel)
				}
			}
		})
	}

	// 2. Check diff-added '+' lines (and untracked files when !stagedOnly) for <!-- stewardkit:start -->.
	diffText, diffErr := gitCache.gateUnifiedDiff(gctx)
	if diffErr != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(diffErr.Error()),
		}
	}
	parsed := parseUnifiedDiffAddedLines(diffText, gctx.repoSubpath, gctx.caseInsensitive)
	for _, rel := range parsed.files {
		for _, added := range parsed.addedByFile[rel] {
			if strings.Contains(added.text, stewardkitStartMarker) {
				addViolation(fmt.Sprintf("%s:%d introduces %s", rel, added.lineNo, stewardkitStartMarker))
				break
			}
		}
	}

	if !gitCache.stagedOnly && gctx.porcelainErr == nil {
		untracked := parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)
		if len(untracked) > 0 {
			rootHandle, openErr := os.OpenRoot(root)
			if openErr == nil {
				defer rootHandle.Close()
				limit := len(untracked)
				if limit > maxUntrackedDiffFiles {
					limit = maxUntrackedDiffFiles
				}
				for _, item := range untracked[:limit] {
					content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, item.rel, item.rel, maxUntrackedFileBytes)
					if readErr != nil || strings.ContainsRune(content, 0) {
						continue
					}
					for idx, line := range splitMarkdownLines(content) {
						if strings.Contains(line, stewardkitStartMarker) {
							addViolation(fmt.Sprintf("%s:%d introduces %s", item.rel, idx+1, stewardkitStartMarker))
							break
						}
					}
				}
			}
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("global mode zero-footprint violation: %s", strings.Join(violations, ", ")),
		}
	}

	return checks.CheckResult{
		Name:   "global_zero_footprint",
		Status: checks.StatusPass,
		Detail: "global zero-footprint preserved (0 StewardKit artifacts introduced)",
	}
}

// CheckGlobalZeroFootprint verifies that Global Mode sessions have not
// introduced StewardKit project artifacts (.stewardkit.toml,
// .stewardkit/specialists/**, docs/findings.md, docs/nits/**) or managed
// workflow markers (`<!-- stewardkit:start -->`) into the repository.
func CheckGlobalZeroFootprint(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	baseRef string,
	stagedOnly bool,
) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeGlobal {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusPass,
			Detail: "project mode: global zero-footprint check not applicable",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(repoRoot)
	if err != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	var explicitBase *string
	if strings.TrimSpace(baseRef) != "" {
		validated, berr := validateBarBaseRef(baseRef)
		if berr != nil {
			return checks.CheckResult{
				Name:   "global_zero_footprint",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(berr.Error()),
			}
		}
		explicitBase = &validated
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: explicitBase,
		stagedOnly:      stagedOnly,
	}
	return checkGlobalZeroFootprintWithCache(ctx, resolvedRoot, cfg, gitCache)
}

// --- GATE-08: unconfirmed_intent ---

func collectIntentDocRelFiles(containedPath, repoRoot string) []string {
	relBase, err := filepath.Rel(repoRoot, containedPath)
	if err != nil {
		return nil
	}
	relBaseSlash := filepath.ToSlash(relBase)
	if relBaseSlash == ".." || strings.HasPrefix(relBaseSlash, "../") || filepath.IsAbs(relBase) {
		return nil
	}

	repoRootHandle, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer repoRootHandle.Close()

	startRoot := repoRootHandle
	ownsStart := false
	startPrefix := ""
	if relBaseSlash != "." {
		parts := strings.Split(relBaseSlash, "/")
		for _, seg := range parts {
			if seg == "" || seg == "." || seg == ".." {
				return nil
			}
		}

		cur := repoRootHandle
		ownsCur := false
		for _, seg := range parts[:len(parts)-1] {
			next, ok := testparity.OpenSubdirRoot(cur, seg)
			if ownsCur {
				_ = cur.Close()
			}
			if !ok {
				return nil
			}
			cur = next
			ownsCur = true
		}

		leaf := parts[len(parts)-1]
		linfo, lerr := cur.Lstat(leaf)
		if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
			if ownsCur {
				_ = cur.Close()
			}
			return nil
		}
		if linfo.Mode().IsRegular() {
			if ownsCur {
				_ = cur.Close()
			}
			return []string{relBaseSlash}
		}
		if !linfo.IsDir() {
			if ownsCur {
				_ = cur.Close()
			}
			return nil
		}

		sub, openErr := cur.OpenRoot(leaf)
		if ownsCur {
			_ = cur.Close()
		}
		if openErr != nil {
			return nil
		}
		sinfo, statErr := sub.Stat(".")
		if statErr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = sub.Close()
			return nil
		}
		startRoot = sub
		ownsStart = true
		startPrefix = relBaseSlash
	}
	if ownsStart {
		defer startRoot.Close()
	}

	var collected []string
	testparity.WalkOpenRootPreOrder(startRoot, testparity.RootWalkOptions{
		MaxDepth:            maxTestsDocDirDepth,
		StartRelPosix:       startPrefix,
		RejectPathSepInName: true,
		VerifyEntryLstat:    true,
		SkipDir:             func(name, _ string) bool { return skipDocsDirs[name] },
		MatchFile: func(name string) bool {
			return strings.HasSuffix(strings.ToLower(name), ".md")
		},
		VisitFile: func(_ *os.Root, relFilePosix, _, _ string) {
			collected = append(collected, relFilePosix)
		},
	})
	sort.Strings(collected)
	return collected
}

// CheckUnconfirmedIntent scans cfg.Docs.Intent (single-file or --team directory
// mode via os.OpenRoot, skipping CommonMark fenced code blocks and inline code
// spans) for unconfirmed `(Inferred — confirm)` / `(Inferred -- confirm)` /
// `(Inferred - confirm)` markers. Returns StatusFail when failOnUnconfirmed is
// true, or StatusWarn otherwise.
func CheckUnconfirmedIntent(repoRoot string, cfg *config.Config, failOnUnconfirmed bool) checks.CheckResult {
	if cfg == nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}
	}
	rawIntent := strings.TrimSpace(cfg.Docs.Intent)
	if rawIntent == "" {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}
	}

	resolvedRoot, err := ResolveRepoRoot(repoRoot)
	if err != nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}

	expandedIntent, err := config.ExpandUser(rawIntent)
	if err != nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	intentTarget := expandedIntent
	if !fsutil.IsAnchoredPath(rawIntent) && !fsutil.IsAnchoredPath(expandedIntent) {
		intentTarget = fsutil.JoinPreservingRaw(resolvedRoot, expandedIntent)
	}
	contained, err := fsutil.EnsureContained(resolvedRoot, intentTarget)
	if err != nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}

	files := collectIntentDocRelFiles(contained, resolvedRoot)
	if len(files) == 0 {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (%s not present)", prescreens.RedactSecretsInText(rawIntent)),
		}
	}

	rootHandle, openErr := os.OpenRoot(resolvedRoot)
	if openErr != nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(openErr.Error()),
		}
	}
	defer rootHandle.Close()

	var hits []string
	for _, relFile := range files {
		content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relFile, relFile, testparsers.MaxParserReadBytes)
		if readErr != nil {
			continue
		}
		redactedFile := prescreens.RedactSecretsInText(relFile)
		var fence markdownFenceState
		for idx, rawLine := range splitMarkdownLines(content) {
			if fence.advance(rawLine) {
				continue
			}
			prose := stripInlineCodeSpans(rawLine)
			if unconfirmedIntentRE.MatchString(prose) {
				hits = append(hits, fmt.Sprintf("%s:%d", redactedFile, idx+1))
			}
		}
	}

	if len(hits) > 0 {
		status := checks.StatusWarn
		if failOnUnconfirmed {
			status = checks.StatusFail
		}
		const maxCited = 5
		shown := hits
		suffix := ""
		if len(hits) > maxCited {
			shown = hits[:maxCited]
			suffix = fmt.Sprintf(" (+%d more)", len(hits)-maxCited)
		}
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: status,
			Detail: fmt.Sprintf(
				"%d unconfirmed intent marker(s) in %s (%s%s) \u2014 confirm with owner and remove marker",
				len(hits),
				prescreens.RedactSecretsInText(rawIntent),
				strings.Join(shown, ", "),
				suffix,
			),
		}
	}

	return checks.CheckResult{
		Name:   "unconfirmed_intent",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 unconfirmed intent markers in %s", prescreens.RedactSecretsInText(rawIntent)),
	}
}

// --- GATE-10: diff-added non-exempt Markdown figure scanning ---

func isDiffFigureScanTargetMD(rel string, cfg *config.Config, exemptPatterns []string, caseInsensitive bool) bool {
	if !strings.HasSuffix(strings.ToLower(rel), ".md") {
		return false
	}
	if matchRelPathExact(rel, "CHANGELOG.md", true) {
		return false
	}
	if prescreens.IsPathExempt(rel, exemptPatterns) {
		return false
	}
	if findingsPath := normalizeRepoRelDir(cfg.Docs.Findings); findingsPath != "" {
		if matchRelPathOrDescendant(rel, findingsPath, caseInsensitive) {
			return false
		}
	}
	if nitsDir := normalizeRepoRelDir(cfg.Docs.NitsDir); nitsDir != "" {
		if matchRelPathOrDescendant(rel, nitsDir, caseInsensitive) {
			return false
		}
	}
	if testsPath := normalizeRepoRelDir(cfg.Docs.Tests); testsPath != "" {
		if matchRelPathOrDescendant(rel, testsPath, caseInsensitive) {
			return false
		}
	}
	return true
}

func scanDiffMarkdownForFiguresWithCache(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
	maxViolations int,
) ([]FigureViolation, []string, error) {
	if cfg == nil {
		return nil, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject || !cfg.Bar.NoTestFiguresInDocs || maxViolations <= 0 {
		return []FigureViolation{}, []string{}, nil
	}

	gctx, err := gitCache.get()
	if err != nil {
		return nil, nil, err
	}
	if !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return []FigureViolation{}, []string{}, nil
	}

	diffText, diffErr := gitCache.gateUnifiedDiff(gctx)
	if diffErr != nil {
		return nil, nil, diffErr
	}

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	parsed := parseUnifiedDiffAddedLines(diffText, gctx.repoSubpath, gctx.caseInsensitive)

	violations := []FigureViolation{}
	parseErrors := []string{}
	seenFiles := make(map[string]bool)

	var rootHandle *os.Root
	if !gitCache.stagedOnly {
		h, openErr := os.OpenRoot(root)
		if openErr != nil {
			return nil, nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to open repository root %s: %s", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(openErr.Error())),
				Err: openErr,
			}
		}
		rootHandle = h
		defer rootHandle.Close()
	}

	for _, rel := range parsed.files {
		if len(violations) >= maxViolations {
			break
		}
		if !isDiffFigureScanTargetMD(rel, cfg, exemptPatterns, gctx.caseInsensitive) {
			continue
		}
		added := parsed.addedByFile[rel]
		if len(added) == 0 {
			continue
		}
		seenFiles[rel] = true

		lineFilter := make(map[int]bool, len(added))
		for _, a := range added {
			lineFilter[a.lineNo] = true
		}

		var (
			content string
			found   bool
		)
		if gitCache.stagedOnly {
			var readErr error
			content, found, readErr = readStagedIndexBlob(ctx, gctx, parsed.gitPathByRel[rel], testparsers.MaxParserReadBytes)
			if readErr != nil || !found {
				continue
			}
		} else {
			c, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, testparsers.MaxParserReadBytes)
			if readErr != nil {
				continue
			}
			content = c
		}

		redactedFile := prescreens.RedactSecretsInText(rel)
		remaining := maxViolations - len(violations)
		foundViols := scanMarkdownLinesWithPatterns(
			redactedFile,
			splitMarkdownLines(content),
			diffMarkdownFigurePatterns,
			cfg.Bar.RealCasesOnly,
			true,
			lineFilter,
			remaining,
		)
		violations = append(violations, foundViols...)
	}

	// Also scan untracked non-exempt .md files when !stagedOnly.
	if !gitCache.stagedOnly && gctx.porcelainErr == nil && len(violations) < maxViolations {
		untracked := parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)
		limit := len(untracked)
		if limit > maxUntrackedDiffFiles {
			limit = maxUntrackedDiffFiles
		}
		for _, item := range untracked[:limit] {
			if len(violations) >= maxViolations {
				break
			}
			if seenFiles[item.rel] || !isDiffFigureScanTargetMD(item.rel, cfg, exemptPatterns, gctx.caseInsensitive) {
				continue
			}
			content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, item.rel, item.rel, maxUntrackedFileBytes)
			if readErr != nil || strings.ContainsRune(content, 0) {
				continue
			}
			redactedFile := prescreens.RedactSecretsInText(item.rel)
			remaining := maxViolations - len(violations)
			foundViols := scanMarkdownLinesWithPatterns(
				redactedFile,
				splitMarkdownLines(content),
				diffMarkdownFigurePatterns,
				cfg.Bar.RealCasesOnly,
				true,
				nil,
				remaining,
			)
			violations = append(violations, foundViols...)
		}
	}

	return violations, parseErrors, nil
}

// ScanDiffMarkdownForFigures scans diff-added lines (and untracked non-exempt
// .md files when !stagedOnly) across non-exempt Markdown files in repoRoot for
// concrete test figures, excluding bar.exempt_review_files, docs.findings,
// docs.nits_dir, docs.tests, CHANGELOG.md, YAML frontmatter, and CommonMark
// fenced code blocks.
func ScanDiffMarkdownForFigures(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	baseRef string,
	stagedOnly bool,
) ([]FigureViolation, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return nil, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(repoRoot)
	if err != nil {
		return nil, nil, err
	}
	var explicitBase *string
	if strings.TrimSpace(baseRef) != "" {
		validated, berr := validateBarBaseRef(baseRef)
		if berr != nil {
			return nil, nil, berr
		}
		explicitBase = &validated
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: explicitBase,
		stagedOnly:      stagedOnly,
	}
	return scanDiffMarkdownForFiguresWithCache(ctx, resolvedRoot, cfg, gitCache, maxFigureViolations)
}

// --- GATE-14: real_cases_only structural provenance check ---

func isCommentOrDocstringLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "--") ||
		strings.HasPrefix(trimmed, `"""`) ||
		strings.HasPrefix(trimmed, `'''`)
}

func pathMatchesTestRoots(rel string, roots []string, ignoreGlobs []string, caseInsensitive bool) bool {
	if len(ignoreGlobs) > 0 && prescreens.IsPathExempt(rel, prescreens.NormalizeExemptPatterns(ignoreGlobs)) {
		return false
	}
	if len(roots) == 0 {
		return true
	}
	for _, rawRoot := range roots {
		normRoot := normalizeRepoRelDir(rawRoot)
		if normRoot == "" || normRoot == "." {
			return true
		}
		if matchRelPathOrDescendant(rel, normRoot, caseInsensitive) {
			return true
		}
	}
	return false
}

func checkProvenanceLineMissing(text string) string {
	hasDate := realCaseDateRE.MatchString(text)
	hasSource := realCaseSourceRE.MatchString(text)
	switch {
	case !hasDate && !hasSource:
		return "missing date and source citation"
	case !hasDate:
		return "missing date"
	case !hasSource:
		return "missing source citation"
	default:
		return ""
	}
}

func checkRealCasesOnlyWithCache(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) checks.CheckResult {
	if cfg == nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject || !cfg.Bar.RealCasesOnly {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusPass,
			Detail: "bar.real_cases_only is disabled",
		}
	}

	gctx, err := gitCache.get()
	if err != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	if !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusPass,
			Detail: "skipped (not a git repository)",
		}
	}

	diffText, diffErr := gitCache.gateUnifiedDiff(gctx)
	if diffErr != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(diffErr.Error()),
		}
	}

	parsed := parseUnifiedDiffAddedLines(diffText, gctx.repoSubpath, gctx.caseInsensitive)

	var rootHandle *os.Root
	if !gitCache.stagedOnly {
		h, openErr := os.OpenRoot(root)
		if openErr != nil {
			return checks.CheckResult{
				Name:   "real_cases_only",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(openErr.Error()),
			}
		}
		rootHandle = h
		defer rootHandle.Close()
	}

	readContent := func(rel, gitPath string) (string, bool) {
		if gitCache.stagedOnly {
			c, found, readErr := readStagedIndexBlob(ctx, gctx, gitPath, testparsers.MaxParserReadBytes)
			if readErr != nil || !found {
				return "", false
			}
			return c, true
		}
		c, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, testparsers.MaxParserReadBytes)
		if readErr != nil {
			return "", false
		}
		return c, true
	}

	docsTestsNorm := normalizeRepoRelDir(cfg.Docs.Tests)
	checkedDocsEntries := 0
	var violations []string

	// 1. Inspect diff-added test bullet entries in cfg.Docs.Tests outside fenced blocks.
	if docsTestsNorm != "" {
		for _, rel := range parsed.files {
			if !matchRelPathOrDescendant(rel, docsTestsNorm, gctx.caseInsensitive) {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(rel), ".md") {
				continue
			}
			added := parsed.addedByFile[rel]
			if len(added) == 0 {
				continue
			}
			content, ok := readContent(rel, parsed.gitPathByRel[rel])
			if !ok {
				continue
			}
			addedSet := make(map[int]bool, len(added))
			for _, a := range added {
				addedSet[a.lineNo] = true
			}
			lines := splitMarkdownLines(content)
			var fence markdownFenceState
			redactedFile := prescreens.RedactSecretsInText(rel)

			for idx := 0; idx < len(lines); idx++ {
				lineNo := idx + 1
				rawLine := lines[idx]
				if fence.advance(rawLine) {
					continue
				}
				if !addedSet[lineNo] || !realCaseBulletRE.MatchString(rawLine) {
					continue
				}
				checkedDocsEntries++
				// Include immediately following indented continuation lines of the same bullet.
				var entryBuf strings.Builder
				entryBuf.WriteString(rawLine)
				for j := idx + 1; j < len(lines); j++ {
					cont := lines[j]
					if strings.TrimSpace(cont) == "" || isHeadingLine(cont) || realCaseBulletRE.MatchString(cont) {
						break
					}
					if !strings.HasPrefix(cont, " ") && !strings.HasPrefix(cont, "\t") {
						break
					}
					entryBuf.WriteByte(' ')
					entryBuf.WriteString(cont)
				}
				if reason := checkProvenanceLineMissing(entryBuf.String()); reason != "" {
					violations = append(violations, fmt.Sprintf("%s:%d (%s)", redactedFile, lineNo, reason))
				}
			}
		}
	}

	// 2. Fallback: when !cfg.Bar.RequireTestsDocParity and docs.tests has no added
	// entries, inspect diff-added comment/docstring lines adjacent to newly added
	// test definitions in cfg.Tests.Roots.
	checkedCodeEntries := 0
	if !cfg.Bar.RequireTestsDocParity && checkedDocsEntries == 0 {
		for _, rel := range parsed.files {
			if !testparsers.MatchesTestPath(rel) {
				continue
			}
			if !pathMatchesTestRoots(rel, cfg.Tests.Roots, cfg.Tests.IgnoreGlobs, gctx.caseInsensitive) {
				continue
			}
			added := parsed.addedByFile[rel]
			if len(added) == 0 {
				continue
			}
			content, ok := readContent(rel, parsed.gitPathByRel[rel])
			if !ok {
				continue
			}
			addedSet := make(map[int]bool, len(added))
			for _, a := range added {
				addedSet[a.lineNo] = true
			}
			lines := splitMarkdownLines(content)
			redactedFile := prescreens.RedactSecretsInText(rel)

			for idx, rawLine := range lines {
				lineNo := idx + 1
				if !addedSet[lineNo] || !realCaseTestDefRE.MatchString(rawLine) {
					continue
				}
				checkedCodeEntries++
				var window strings.Builder
				// Collect contiguous diff-added comment/docstring lines immediately preceding the test definition.
				start := idx
				for start > 0 && addedSet[start] && isCommentOrDocstringLine(lines[start-1]) {
					start--
				}
				for j := start; j < idx; j++ {
					window.WriteString(lines[j])
					window.WriteByte('\n')
				}
				window.WriteString(rawLine)
				window.WriteByte('\n')
				// Also inspect up to 3 immediately following diff-added comment/docstring lines (e.g. Python docstrings).
				for j := idx + 1; j < len(lines) && j <= idx+3; j++ {
					if !addedSet[j+1] || !isCommentOrDocstringLine(lines[j]) {
						break
					}
					window.WriteString(lines[j])
					window.WriteByte('\n')
				}
				if reason := checkProvenanceLineMissing(window.String()); reason != "" {
					violations = append(violations, fmt.Sprintf("%s:%d (%s)", redactedFile, lineNo, reason))
				}
			}
		}
	}

	if len(violations) > 0 {
		const maxCited = 5
		shown := violations
		suffix := ""
		if len(violations) > maxCited {
			shown = violations[:maxCited]
			suffix = fmt.Sprintf(" (+%d more)", len(violations)-maxCited)
		}
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%d newly added test entry/entries missing real_cases_only provenance (date + source): %s%s",
				len(violations),
				strings.Join(shown, ", "),
				suffix,
			),
		}
	}

	totalChecked := checkedDocsEntries + checkedCodeEntries
	if totalChecked == 0 {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusPass,
			Detail: "no newly added test case entries to verify for real_cases_only provenance",
		}
	}
	return checks.CheckResult{
		Name:   "real_cases_only",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("all %d newly added test case entry/entries include date and source provenance", totalChecked),
	}
}

// CheckRealCasesOnlyProvenance enforces structural real-case provenance
// (date + source citation) on newly added test entries in docs.tests (or
// newly added test comments/docstrings under tests.roots when
// bar.require_tests_doc_parity = false) whenever bar.real_cases_only = true.
func CheckRealCasesOnlyProvenance(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	baseRef string,
	stagedOnly bool,
) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject || !cfg.Bar.RealCasesOnly {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusPass,
			Detail: "bar.real_cases_only is disabled",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(repoRoot)
	if err != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	var explicitBase *string
	if strings.TrimSpace(baseRef) != "" {
		validated, berr := validateBarBaseRef(baseRef)
		if berr != nil {
			return checks.CheckResult{
				Name:   "real_cases_only",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(berr.Error()),
			}
		}
		explicitBase = &validated
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: explicitBase,
		stagedOnly:      stagedOnly,
	}
	return checkRealCasesOnlyWithCache(ctx, resolvedRoot, cfg, gitCache)
}
