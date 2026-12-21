package checkbar

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	stewardkitStartMarker      = "<!-- stewardkit:start -->"
	maxProvenanceAttrLines     = 8
	maxProvenanceLookbackLines = 16
	maxProvenancePostLines     = 3
	maxProvenanceWindowBytes   = 8 * 1024
	maxBatchHeaderLineBytes    = 512
	minBatchTotalReadBytes     = 32 * 1024 * 1024
	maxStagedTestsDocFiles     = 512
)

// RealCasesTestDefSpec declares real_cases_only code-test definition and
// attribute/decorator syntax for one canonical language.
type RealCasesTestDefSpec struct {
	Name          string
	Status        prescreens.LanguageSupportStatus
	Rationale     string
	TestDefRE     *regexp.Regexp
	AttrRE        *regexp.Regexp
	TestAttrRE    *regexp.Regexp
	AttrTestDefRE *regexp.Regexp
}

var (
	// GATE-08: linear-time RE2 for unconfirmed intent markers in docs.intent.
	unconfirmedIntentRE = regexp.MustCompile(`(?i)\(inferred\s*(?:—|--|-)\s*confirm\)`)

	// GATE-14: pure structural RE2 patterns for real_cases_only provenance (zero NLP).
	realCaseBulletRE = regexp.MustCompile("^-[ \t]+`[^`]+`:")
	realCaseDateRE   = regexp.MustCompile(`(?i)(?:\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+(?:19|20)\d{2}\b|\b(?:19|20)\d{2}\b)`)
	realCaseSourceRE = regexp.MustCompile(`(?i)(?:https?://|\b(?:source\s*:|ref\s*:|sec\b|rfc\b|cve-|incidents?\b|filings?\b|specs?\b|post-?mortems?\b|issues?\b|pr\s*#|tickets?\b|cases?\b|reports?\b|outages?\b|bugs?\b|commits?\b|advisor(?:y|ies)\b))`)

	// RealCasesTestDefLanguageRegistry declares code-test definition and
	// attribute/decorator patterns keyed by all 27 canonical languages from
	// testparsers.SupportedLanguageNames(). Standalone attributes/decorators
	// (such as #[test], @Test, @pytest.mark.*, [Fact], [Theory]) are strictly
	// decoupled from test declarations so lookback remains O(N) and attributed
	// tests never false-fail.
	RealCasesTestDefLanguageRegistry = map[string]RealCasesTestDefSpec{
		"Python": {
			Name:      "Python",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`(?i)^\s*(?:async\s+)?def\s+test_\w+\s*\(`),
			AttrRE:    regexp.MustCompile(`^\s*@\w`),
		},
		"JS/TS/TSX": {
			Name:      "JS/TS/TSX",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:it|test)(?:\.(?:only|skip|todo|each|concurrent|failing))?\s*\(`),
		},
		"Go": {
			Name:      "Go",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*func\s+(?:Test|Fuzz|Benchmark|Example)\w*\s*\(`),
		},
		"Rust": {
			Name:          "Rust",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+test_\w+\s*(?:<[^>]*>)?\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*#\[`),
			TestAttrRE:    regexp.MustCompile(`(?i)^\s*#\[[^\]]*\btest\b`),
			AttrTestDefRE: regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+\w+\s*(?:<[^>]*>)?\s*\(`),
		},
		"Java": {
			Name:          "Java",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`^\s*(?:(?:public|protected|private|static|final|synchronized)\s+)*(?:void|[A-Za-z_][\w<>\[\]]*)\s+test[A-Za-z0-9_]*\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*@\w`),
			TestAttrRE:    regexp.MustCompile(`^\s*@(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b`),
			AttrTestDefRE: regexp.MustCompile(`^\s*(?:(?:public|protected|private|static|final|synchronized)\s+)*(?:void|[A-Za-z_][\w<>\[\]]*)\s+[A-Za-z_]\w*\s*\(`),
		},
		"Kotlin": {
			Name:          "Kotlin",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile("^\\s*(?:(?:public|internal|private|suspend|override)\\s+)*fun\\s+(?:`[^`]+`|test\\w*)\\s*\\("),
			AttrRE:        regexp.MustCompile(`^\s*@\w`),
			TestAttrRE:    regexp.MustCompile(`^\s*@(?:Test|ParameterizedTest|RepeatedTest)\b`),
			AttrTestDefRE: regexp.MustCompile("^\\s*(?:(?:public|internal|private|suspend|override)\\s+)*fun\\s+(?:`[^`]+`|[A-Za-z_]\\w*)\\s*\\("),
		},
		"C#": {
			Name:          "C#",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`^\s*(?:(?:public|internal|private|protected|static|async|virtual|override)\s+)*(?:void|Task(?:<[^>]+>)?|[A-Za-z_][\w<>?]*)\s+Test\w*\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*\[\s*[A-Za-z_]`),
			TestAttrRE:    regexp.MustCompile(`^\s*\[\s*(?:Fact|Theory|Test|TestMethod|TestCase|DataTestMethod)\b`),
			AttrTestDefRE: regexp.MustCompile(`^\s*(?:(?:public|internal|private|protected|static|async|virtual|override)\s+)*(?:void|Task(?:<[^>]+>)?|[A-Za-z_][\w<>?]*)\s+[A-Za-z_]\w*\s*\(`),
		},
		"Swift": {
			Name:          "Swift",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`^\s*(?:(?:public|internal|private|fileprivate|open|override|static|class|final|nonisolated)\s+)*func\s+test\w*\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*@\w`),
			TestAttrRE:    regexp.MustCompile(`^\s*@Test\b`),
			AttrTestDefRE: regexp.MustCompile(`^\s*(?:(?:public|internal|private|fileprivate|open|override|static|class|final|nonisolated)\s+)*func\s+[A-Za-z_]\w*\s*\(`),
		},
		"PHP": {
			Name:          "PHP",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`(?i)^\s*(?:(?:public|protected|private|static|final)\s+)*function\s+test\w*\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*#\[`),
			TestAttrRE:    regexp.MustCompile(`(?i)^\s*#\[[^\]]*\btest\b`),
			AttrTestDefRE: regexp.MustCompile(`(?i)^\s*(?:(?:public|protected|private|static|final)\s+)*function\s+[A-Za-z_]\w*\s*\(`),
		},
		"Zig": {
			Name:      "Zig",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*test\s+(?:"|\{)`),
		},
		"C/C++": {
			Name:      "C/C++",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:TEST(?:_F|_P)?|TYPED_TEST(?:_P)?|TEST_CASE|SCENARIO|BOOST_(?:AUTO|FIXTURE)_TEST_CASE|DOCTEST_TEST_CASE|START_TEST)\s*\(|^\s*(?:static\s+)?void\s+test_\w+\s*\(`),
		},
		"Dart": {
			Name:      "Dart",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:test|testWidgets)\s*\(`),
		},
		"Gleam": {
			Name:      "Gleam",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*pub\s+fn\s+\w+_test\s*\(`),
		},
		"Elixir": {
			Name:      "Elixir",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*test\s+(?:"|')`),
			AttrRE:    regexp.MustCompile(`^\s*@\w`),
		},
		"Scala": {
			Name:          "Scala",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`^\s*(?:test|it|scenario|property)\s*\(|^\s*def\s+test\w*\s*\(|\bin\s*\{`),
			AttrRE:        regexp.MustCompile(`^\s*@\w`),
			TestAttrRE:    regexp.MustCompile(`^\s*@Test\b`),
			AttrTestDefRE: regexp.MustCompile(`^\s*def\s+[A-Za-z_]\w*\s*\(`),
		},
		"Ruby": {
			Name:      "Ruby",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:def\s+test_\w+|(?:it|specify|example|test)\s+(?:"|'))`),
		},
		"Lua": {
			Name:      "Lua",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:(?:local\s+)?function\s+(?:[\w.]+[:.])?test\w*\s*\(|it\s*\()`),
		},
		"Perl": {
			Name:      "Perl",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*(?:sub\s+test_\w+|subtest\s+(?:"|'))`),
		},
		"Bats": {
			Name:      "Bats",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*@test\s+(?:"|')`),
		},
		"PowerShell": {
			Name:      "PowerShell",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`(?i)^\s*It\s+(?:"|')`),
		},
		"R": {
			Name:      "R",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*test_that\s*\(|^\s*test_\w+\s*<-\s*function\s*\(`),
		},
		"VB.NET": {
			Name:          "VB.NET",
			Status:        prescreens.LanguageSupported,
			TestDefRE:     regexp.MustCompile(`(?i)^\s*(?:(?:Public|Friend|Private|Protected|Shared|Async|Overrides)\s+)*(?:Sub|Function)\s+Test\w*\s*\(`),
			AttrRE:        regexp.MustCompile(`^\s*<[A-Za-z_]`),
			TestAttrRE:    regexp.MustCompile(`(?i)^\s*<(?:Fact|Theory|Test|TestMethod|TestCase)\b`),
			AttrTestDefRE: regexp.MustCompile(`(?i)^\s*(?:(?:Public|Friend|Private|Protected|Shared|Async|Overrides)\s+)*(?:Sub|Function)\s+[A-Za-z_]\w*\s*\(`),
		},
		"SQL": {
			Name:      "SQL",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`(?i)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(?:[\w."]+\.)?"?test_\w+"?\s*\(`),
		},
		"COBOL": {
			Name:      "COBOL",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`(?i)^\s*(?:TESTCASE|TESTSUITE|PROGRAM-ID\.\s+TEST|[A-Z0-9-]*TEST[A-Z0-9-]*\s*\.)`),
		},
		"Terraform/OpenTofu": {
			Name:      "Terraform/OpenTofu",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*run\s+"[^"]+"\s*\{`),
		},
		"OPA/Rego": {
			Name:      "OPA/Rego",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*test_\w+\b`),
		},
		"Helm": {
			Name:      "Helm",
			Status:    prescreens.LanguageSupported,
			TestDefRE: regexp.MustCompile(`^\s*-\s*it\s*:`),
		},
	}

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

func newParsedUnifiedDiff() parsedUnifiedDiff {
	return parsedUnifiedDiff{
		addedByFile:  make(map[string][]diffAddedLine),
		gitPathByRel: make(map[string]string),
	}
}

func appendWalkedDiffToParsed(out *parsedUnifiedDiff, diffText, repoSubpath string, caseInsensitive bool) {
	if diffText == "" {
		return
	}
	prescreens.WalkDiffAddedLinesWithOptions(diffText, repoSubpath, caseInsensitive, func(line prescreens.DiffAddedLine) bool {
		rel := line.Path
		if rel == "" || rel == "." {
			return true
		}
		if _, seen := out.gitPathByRel[rel]; !seen {
			out.gitPathByRel[rel] = line.GitPath
			out.files = append(out.files, rel)
		}
		out.addedByFile[rel] = append(out.addedByFile[rel], diffAddedLine{
			lineNo: line.Line,
			text:   line.Text,
		})
		return true
	})
}

func parseDiffAddedLinesWithWalker(diffText, repoSubpath string, caseInsensitive bool) parsedUnifiedDiff {
	out := newParsedUnifiedDiff()
	appendWalkedDiffToParsed(&out, diffText, repoSubpath, caseInsensitive)
	sort.Strings(out.files)
	return out
}

func buildAddedLineSet(added []diffAddedLine) map[int]bool {
	set := make(map[int]bool, len(added))
	for _, a := range added {
		set[a.lineNo] = true
	}
	return set
}

func joinRepoSubpathPosix(repoSubpath, relPath string) string {
	norm := strings.TrimPrefix(relPath, "./")
	norm = strings.TrimPrefix(norm, "/")
	if repoSubpath == "" {
		return norm
	}
	if norm == "" || norm == "." {
		return repoSubpath
	}
	return path.Join(repoSubpath, norm)
}

// --- P3: Batched staged index lookup + bounded `git cat-file --batch` reader ---

type stagedIndexEntry struct {
	exists bool
	mode   string
	oid    string
	isLink bool
	nonReg bool
}

type cachedGitBlob struct {
	found    bool
	content  string
	size     int64
	oversize bool
	maxLimit int64
}

type stagedBlobResult struct {
	found   bool
	oid     string
	content string
	err     error
}

func parseLsFilesStageZ(raw string, dst map[string]stagedIndexEntry) []string {
	stageByPath := make(map[string]string)
	var ordered []string
	seen := make(map[string]bool)

	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		meta, gitPath, ok := strings.Cut(rec, "\t")
		if !ok || gitPath == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		mode, candOID, stage := fields[0], fields[1], fields[2]
		isLink := mode == "120000"
		nonReg := mode != "100644" && mode != "100755"
		if prevStage, hasPrev := stageByPath[gitPath]; hasPrev && prevStage == "0" && stage != "0" {
			if isLink {
				prev := dst[gitPath]
				prev.isLink = true
				prev.nonReg = true
				prev.mode = mode
				dst[gitPath] = prev
			}
			continue
		}
		prevEntry := dst[gitPath]
		stageByPath[gitPath] = stage
		entry := stagedIndexEntry{
			exists: true,
			mode:   mode,
			oid:    candOID,
			isLink: isLink || prevEntry.isLink,
			nonReg: nonReg || prevEntry.isLink,
		}
		if prevEntry.isLink {
			entry.mode = "120000"
		}
		dst[gitPath] = entry
		if !seen[gitPath] {
			seen[gitPath] = true
			ordered = append(ordered, gitPath)
		}
	}
	sort.Strings(ordered)
	return ordered
}

func (c *gitContextCache) recordStagedIndexEntries(raw string) []string {
	if c.stagedIndexOIDs == nil {
		c.stagedIndexOIDs = make(map[string]stagedIndexEntry)
	}
	if c.stagedIndexLower == nil {
		c.stagedIndexLower = make(map[string][]string)
	}
	ordered := parseLsFilesStageZ(raw, c.stagedIndexOIDs)
	for _, gp := range ordered {
		lk := strings.ToLower(gp)
		existing := c.stagedIndexLower[lk]
		dup := false
		for _, prev := range existing {
			if prev == gp {
				dup = true
				break
			}
		}
		if !dup {
			existing = append(existing, gp)
			sort.Strings(existing)
			c.stagedIndexLower[lk] = existing
		}
	}
	return ordered
}

func (c *gitContextCache) resolveStagedIndexEntry(reqPath string, caseInsensitive bool) (stagedIndexEntry, error) {
	if !caseInsensitive {
		return c.stagedIndexOIDs[reqPath], nil
	}
	matches := c.stagedIndexLower[strings.ToLower(reqPath)]
	if len(matches) == 0 {
		return stagedIndexEntry{exists: false}, nil
	}
	for _, m := range matches {
		if ent := c.stagedIndexOIDs[m]; ent.isLink {
			return stagedIndexEntry{exists: true, mode: "120000", isLink: true, nonReg: true}, nil
		}
	}
	if len(matches) > 1 {
		return stagedIndexEntry{exists: true}, fmt.Errorf(
			"ambiguous case-colliding staged git index entries for %q: %s",
			prescreens.RedactSecretsInText(reqPath),
			prescreens.RedactSecretsInText(strings.Join(matches, ", ")),
		)
	}
	return c.stagedIndexOIDs[matches[0]], nil
}

func (c *gitContextCache) loadStagedIndexEntries(gctx *gitCheckContext, gitPaths []string) error {
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil || len(gitPaths) == 0 {
		return nil
	}
	if c.stagedIndexOIDs == nil {
		c.stagedIndexOIDs = make(map[string]stagedIndexEntry, len(gitPaths))
	}
	if c.stagedIndexQueried == nil {
		c.stagedIndexQueried = make(map[string]bool, len(gitPaths))
	}

	missingSet := make(map[string]bool)
	missingPaths := make([]string, 0, len(gitPaths))
	for _, p := range gitPaths {
		if p == "" || missingSet[p] {
			continue
		}
		queryKey := p
		if gctx.caseInsensitive {
			queryKey = strings.ToLower(p)
		}
		if c.stagedIndexQueried[queryKey] {
			continue
		}
		if !gctx.caseInsensitive {
			if _, cached := c.stagedIndexOIDs[p]; cached {
				continue
			}
		}
		missingSet[p] = true
		missingPaths = append(missingPaths, p)
	}
	if len(missingPaths) == 0 {
		return nil
	}
	sort.Strings(missingPaths)

	baseArgs := []string{
		"-c", "core.quotepath=false",
		"ls-files",
		"-s",
		"-z",
		"--",
	}
	for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseArgs, missingPaths, gctx.caseInsensitive, gitCmdBudgetBytes()) {
		args := make([]string, 0, len(baseArgs)+len(batch))
		args = append(args, baseArgs...)
		args = append(args, batch...)
		lsRes, lsErr := gitutil.RunGit(c.ctx, gctx.gitToplevel, args...)
		if lsErr != nil {
			return &CheckBarError{
				Msg: fmt.Sprintf("unable to inspect staged git index entries: %s", prescreens.FormatGitErrDetail(lsErr, lsRes.Stderr)),
				Err: lsErr,
			}
		}
		c.recordStagedIndexEntries(lsRes.Stdout)
	}
	for _, p := range missingPaths {
		queryKey := p
		if gctx.caseInsensitive {
			queryKey = strings.ToLower(p)
		}
		c.stagedIndexQueried[queryKey] = true
	}
	return nil
}

func (c *gitContextCache) listStagedPrefixEntries(gctx *gitCheckContext, gitPrefix string) ([]string, error) {
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil || gitPrefix == "" {
		return nil, nil
	}
	if c.stagedIndexOIDs == nil {
		c.stagedIndexOIDs = make(map[string]stagedIndexEntry)
	}
	pathspec := ":(literal)" + gitPrefix
	if gitPrefix == "." {
		pathspec = "."
	} else if gctx.caseInsensitive {
		pathspec = ":(icase,literal)" + gitPrefix
	}
	lsRes, lsErr := gitutil.RunGit(
		c.ctx,
		gctx.gitToplevel,
		"-c", "core.quotepath=false",
		"ls-files",
		"-s",
		"-z",
		"--",
		pathspec,
	)
	if lsErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to list staged git index entries: %s", prescreens.FormatGitErrDetail(lsErr, lsRes.Stderr)),
			Err: lsErr,
		}
	}
	return c.recordStagedIndexEntries(lsRes.Stdout), nil
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	buf := make([]byte, 0, 128)
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return strings.TrimSuffix(string(buf), "\r"), nil
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(string(buf), "\r"), nil
		}
		if len(buf) >= maxLen {
			return "", fmt.Errorf("git cat-file --batch header line exceeded %d bytes", maxLen)
		}
		buf = append(buf, b)
	}
}

func runGitCatFileBatchCheck(
	ctx context.Context,
	gitExe string,
	gitToplevel string,
	oids []string,
	maxBytes int64,
) (map[string]cachedGitBlob, []string, error) {
	var stdinBuf strings.Builder
	for _, oid := range oids {
		stdinBuf.WriteString(oid)
		stdinBuf.WriteByte('\n')
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	cmd := exec.CommandContext(
		runCtx,
		gitExe,
		"-C", gitToplevel,
		"-c", "core.fsmonitor=false",
		"cat-file",
		"--batch-check",
	)
	cmd.Env = gitutil.CleanGitEnv()
	cmd.WaitDelay = gitutil.DefaultWaitDelay
	fsutil.ConfigureProcessGroup(cmd)
	cmd.Stdin = strings.NewReader(stdinBuf.String())

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, &CheckBarError{Msg: fmt.Sprintf("git cat-file --batch-check pipe error: %s", prescreens.RedactSecretsInText(err.Error())), Err: err}
	}
	stderr := gitutil.NewLimitedBuffer(gitutil.DefaultMaxStderrBytes, nil, cancelRun)
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		return nil, nil, &CheckBarError{Msg: fmt.Sprintf("unable to start git cat-file --batch-check: %s", prescreens.RedactSecretsInText(err.Error())), Err: err}
	}
	pt, _ := fsutil.AttachProcessTree(cmd)
	var stopKill func() bool
	if pt != nil {
		defer pt.Close()
		stopKill = context.AfterFunc(runCtx, pt.Kill)
	}

	out := make(map[string]cachedGitBlob, len(oids))
	fetchOIDs := make([]string, 0, len(oids))
	var readErr error

	br := bufio.NewReaderSize(stdoutPipe, 64*1024)
	for _, reqOID := range oids {
		hdr, herr := readBoundedLine(br, maxBatchHeaderLineBytes)
		if herr != nil {
			readErr = fmt.Errorf("read git cat-file --batch-check header: %w", herr)
			cancelRun()
			break
		}
		fields := strings.Fields(hdr)
		if len(fields) == 2 && fields[1] == "missing" {
			if !strings.EqualFold(fields[0], reqOID) {
				readErr = fmt.Errorf("git cat-file --batch-check OID mismatch %q != %q", prescreens.RedactSecretsInText(fields[0]), prescreens.RedactSecretsInText(reqOID))
				cancelRun()
				break
			}
			out[reqOID] = cachedGitBlob{found: false, maxLimit: maxBytes}
			continue
		}
		if len(fields) != 3 || !strings.EqualFold(fields[0], reqOID) || fields[1] != "blob" {
			readErr = fmt.Errorf("unexpected git cat-file --batch-check header %q", prescreens.RedactSecretsInText(hdr))
			cancelRun()
			break
		}
		size, serr := strconv.ParseInt(fields[2], 10, 64)
		if serr != nil || size < 0 {
			readErr = fmt.Errorf("invalid blob size in git cat-file --batch-check header %q", prescreens.RedactSecretsInText(hdr))
			cancelRun()
			break
		}
		if size > maxBytes {
			out[reqOID] = cachedGitBlob{
				found:    true,
				size:     size,
				oversize: true,
				maxLimit: maxBytes,
			}
			continue
		}
		fetchOIDs = append(fetchOIDs, reqOID)
	}

	_ = stdoutPipe.Close()
	waitErr := cmd.Wait()
	if stopKill != nil {
		stopKill()
	}

	if readErr != nil {
		return nil, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect staged git blobs: %s", prescreens.FormatGitErrDetail(readErr, stderr.String())),
			Err: readErr,
		}
	}
	if stderr.Exceeded() {
		return nil, nil, &CheckBarError{
			Msg: fmt.Sprintf("git cat-file --batch-check stderr exceeded %d bytes", gitutil.DefaultMaxStderrBytes),
			Err: gitutil.ErrOutputTooLarge,
		}
	}
	if waitErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, &CheckBarError{
				Msg: fmt.Sprintf("git cat-file --batch-check aborted: %s", prescreens.RedactSecretsInText(ctxErr.Error())),
				Err: ctxErr,
			}
		}
		return nil, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect staged git blobs: %s", prescreens.FormatGitErrDetail(waitErr, stderr.String())),
			Err: waitErr,
		}
	}
	return out, fetchOIDs, nil
}

// readGitBlobsBatch classifies all OIDs via a bounded `git cat-file --batch-check`
// pass first (recording missing and oversize entries without aborting mid-stream),
// then streams only valid size<=maxBytes blobs through a single bounded
// `git cat-file --batch` plumbing invocation.
func readGitBlobsBatch(
	ctx context.Context,
	gitToplevel string,
	oids []string,
	maxBytes int64,
) (map[string]cachedGitBlob, error) {
	if len(oids) == 0 {
		return map[string]cachedGitBlob{}, nil
	}
	if maxBytes < 0 {
		return nil, &CheckBarError{Msg: fmt.Sprintf("invalid maxBytes %d", maxBytes)}
	}
	for _, oid := range oids {
		if !oidHexRE.MatchString(oid) {
			return nil, &CheckBarError{Msg: fmt.Sprintf("invalid git object ID %q", prescreens.RedactSecretsInText(oid))}
		}
	}

	gitExe, err := gitutil.ResolveSafeGit(gitToplevel)
	if err != nil {
		return nil, &CheckBarError{Msg: prescreens.RedactSecretsInText(err.Error()), Err: err}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, gitutil.DefaultTimeout)
		defer timeoutCancel()
	}

	out, fetchOIDs, err := runGitCatFileBatchCheck(ctx, gitExe, gitToplevel, oids, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(fetchOIDs) == 0 {
		return out, nil
	}

	var stdinBuf strings.Builder
	for _, oid := range fetchOIDs {
		stdinBuf.WriteString(oid)
		stdinBuf.WriteByte('\n')
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	cmd := exec.CommandContext(
		runCtx,
		gitExe,
		"-C", gitToplevel,
		"-c", "core.fsmonitor=false",
		"cat-file",
		"--batch",
	)
	cmd.Env = gitutil.CleanGitEnv()
	cmd.WaitDelay = gitutil.DefaultWaitDelay
	fsutil.ConfigureProcessGroup(cmd)
	cmd.Stdin = strings.NewReader(stdinBuf.String())

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, &CheckBarError{Msg: fmt.Sprintf("git cat-file pipe error: %s", prescreens.RedactSecretsInText(err.Error())), Err: err}
	}
	stderr := gitutil.NewLimitedBuffer(gitutil.DefaultMaxStderrBytes, nil, cancelRun)
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		return nil, &CheckBarError{Msg: fmt.Sprintf("unable to start git cat-file --batch: %s", prescreens.RedactSecretsInText(err.Error())), Err: err}
	}
	pt, _ := fsutil.AttachProcessTree(cmd)
	var stopKill func() bool
	if pt != nil {
		defer pt.Close()
		stopKill = context.AfterFunc(runCtx, pt.Kill)
	}

	totalCap := maxBytes * 4
	if totalCap < minBatchTotalReadBytes {
		totalCap = minBatchTotalReadBytes
	}
	var totalRead int64
	var readErr error

	br := bufio.NewReaderSize(stdoutPipe, 64*1024)
	for _, reqOID := range fetchOIDs {
		hdr, herr := readBoundedLine(br, maxBatchHeaderLineBytes)
		if herr != nil {
			readErr = fmt.Errorf("read git cat-file --batch header: %w", herr)
			cancelRun()
			break
		}
		fields := strings.Fields(hdr)
		if len(fields) == 2 && fields[1] == "missing" {
			if !strings.EqualFold(fields[0], reqOID) {
				readErr = fmt.Errorf("git cat-file --batch OID mismatch %q != %q", prescreens.RedactSecretsInText(fields[0]), prescreens.RedactSecretsInText(reqOID))
				cancelRun()
				break
			}
			out[reqOID] = cachedGitBlob{found: false, maxLimit: maxBytes}
			continue
		}
		if len(fields) != 3 || !strings.EqualFold(fields[0], reqOID) || fields[1] != "blob" {
			readErr = fmt.Errorf("unexpected git cat-file --batch header %q", prescreens.RedactSecretsInText(hdr))
			cancelRun()
			break
		}
		size, serr := strconv.ParseInt(fields[2], 10, 64)
		if serr != nil || size < 0 {
			readErr = fmt.Errorf("invalid blob size in git cat-file --batch header %q", prescreens.RedactSecretsInText(hdr))
			cancelRun()
			break
		}
		if size > maxBytes {
			readErr = fmt.Errorf("staged blob %s exceeded %d bytes (%d bytes): %w", prescreens.RedactSecretsInText(reqOID), maxBytes, size, gitutil.ErrOutputTooLarge)
			cancelRun()
			break
		}
		if totalRead+size > totalCap {
			readErr = fmt.Errorf("batched staged blob read exceeded %d bytes: %w", totalCap, gitutil.ErrOutputTooLarge)
			cancelRun()
			break
		}
		body := make([]byte, size)
		if size > 0 {
			if _, berr := io.ReadFull(br, body); berr != nil {
				readErr = fmt.Errorf("read git cat-file --batch body: %w", berr)
				cancelRun()
				break
			}
		}
		if term, terr := br.ReadByte(); terr != nil || term != '\n' {
			if terr != nil {
				readErr = fmt.Errorf("read git cat-file --batch delimiter: %w", terr)
			} else {
				readErr = fmt.Errorf("invalid git cat-file --batch delimiter byte 0x%02x", term)
			}
			cancelRun()
			break
		}
		totalRead += size
		out[reqOID] = cachedGitBlob{
			found:    true,
			content:  string(body),
			size:     size,
			maxLimit: maxBytes,
		}
	}

	_ = stdoutPipe.Close()
	waitErr := cmd.Wait()
	if stopKill != nil {
		stopKill()
	}

	if readErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to read staged git blobs: %s", prescreens.FormatGitErrDetail(readErr, stderr.String())),
			Err: readErr,
		}
	}
	if stderr.Exceeded() {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("git cat-file --batch stderr exceeded %d bytes", gitutil.DefaultMaxStderrBytes),
			Err: gitutil.ErrOutputTooLarge,
		}
	}
	if waitErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("git cat-file --batch aborted: %s", prescreens.RedactSecretsInText(ctxErr.Error())),
				Err: ctxErr,
			}
		}
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to read staged git blobs: %s", prescreens.FormatGitErrDetail(waitErr, stderr.String())),
			Err: waitErr,
		}
	}
	return out, nil
}

func (c *gitContextCache) readStagedBlobs(
	gctx *gitCheckContext,
	gitPaths []string,
	maxBytes int64,
) (map[string]stagedBlobResult, error) {
	results := make(map[string]stagedBlobResult, len(gitPaths))
	if len(gitPaths) == 0 {
		return results, nil
	}
	if err := c.loadStagedIndexEntries(gctx, gitPaths); err != nil {
		return nil, err
	}
	if c.stagedBlobs == nil {
		c.stagedBlobs = make(map[string]cachedGitBlob, len(gitPaths))
	}

	needOIDSet := make(map[string]bool)
	var needOIDs []string
	for _, p := range gitPaths {
		entry, resolveErr := c.resolveStagedIndexEntry(p, gctx.caseInsensitive)
		if resolveErr != nil || !entry.exists || entry.isLink || entry.nonReg || !oidHexRE.MatchString(entry.oid) {
			continue
		}
		if cached, ok := c.stagedBlobs[entry.oid]; ok {
			if !cached.oversize || cached.maxLimit >= maxBytes {
				continue
			}
		}
		if !needOIDSet[entry.oid] {
			needOIDSet[entry.oid] = true
			needOIDs = append(needOIDs, entry.oid)
		}
	}
	sort.Strings(needOIDs)

	if len(needOIDs) > 0 {
		fetched, err := readGitBlobsBatch(c.ctx, gctx.gitToplevel, needOIDs, maxBytes)
		if err != nil {
			return nil, err
		}
		for oid, blob := range fetched {
			c.stagedBlobs[oid] = blob
		}
	}

	for _, p := range gitPaths {
		entry, resolveErr := c.resolveStagedIndexEntry(p, gctx.caseInsensitive)
		if resolveErr != nil {
			results[p] = stagedBlobResult{found: true, err: resolveErr}
			continue
		}
		if !entry.exists {
			results[p] = stagedBlobResult{found: false}
			continue
		}
		if entry.isLink {
			results[p] = stagedBlobResult{found: true, err: fsutil.ErrSymlinkOrJunction}
			continue
		}
		if entry.nonReg {
			results[p] = stagedBlobResult{
				found: true,
				err:   fmt.Errorf("staged entry has non-regular git mode %s", entry.mode),
			}
			continue
		}
		if !oidHexRE.MatchString(entry.oid) {
			results[p] = stagedBlobResult{
				found: true,
				err:   fmt.Errorf("staged entry has invalid git object ID %q", prescreens.RedactSecretsInText(entry.oid)),
			}
			continue
		}
		blob, ok := c.stagedBlobs[entry.oid]
		if !ok {
			results[p] = stagedBlobResult{
				found: true,
				err:   fmt.Errorf("staged git object %s missing from batch read cache", prescreens.RedactSecretsInText(entry.oid)),
			}
			continue
		}
		if !blob.found {
			results[p] = stagedBlobResult{
				found: true,
				err:   fmt.Errorf("staged git object %s missing from object database", prescreens.RedactSecretsInText(entry.oid)),
			}
			continue
		}
		if blob.oversize || blob.size > maxBytes {
			results[p] = stagedBlobResult{
				found: true,
				err:   fmt.Errorf("staged file exceeds %d-byte safety read limit (%d bytes): %w", maxBytes, blob.size, gitutil.ErrOutputTooLarge),
			}
			continue
		}
		if !utf8.ValidString(blob.content) {
			results[p] = stagedBlobResult{found: true, err: fsutil.ErrInvalidUTF8}
			continue
		}
		results[p] = stagedBlobResult{found: true, oid: entry.oid, content: blob.content}
	}
	return results, nil
}

// --- P2: Path-scoped diff caching & ResolvedGitInput bridge ---

func (c *gitContextCache) ensurePorcelain(gctx *gitCheckContext) error {
	if c.porcelainReady {
		return gctx.porcelainErr
	}
	c.porcelainReady = true
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return nil
	}
	if c.fromResolvedGit && !c.hasWorktreeChanges {
		return nil
	}
	out, err := RunPorcelainStatusZ(c.ctx, gctx.gitToplevel, gctx.scope, "all")
	if err != nil {
		gctx.porcelainErr = err
		return err
	}
	gctx.porcelainRaw = out
	return nil
}

func (c *gitContextCache) collectGateCandidatePaths(gctx *gitCheckContext) ([]string, error) {
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return nil, nil
	}
	seen := make(map[string]bool)
	addRel := func(rel string) {
		if rel != "" && rel != "." && !seen[rel] {
			seen[rel] = true
		}
	}

	if c.stagedOnly {
		stagedNS, err := c.stagedDiffNameStatusZ(gctx)
		if err != nil {
			return nil, err
		}
		for _, rel := range parseDiffChangedPathsZ(stagedNS, gctx.repoSubpath, gctx.caseInsensitive) {
			addRel(rel)
		}
	} else {
		if c.fromResolvedGit {
			for _, rel := range c.resolvedCommittedPaths {
				addRel(rel)
			}
			if c.hasWorktreeChanges {
				if c.resolvedWorktreePaths != nil {
					for _, rel := range c.resolvedWorktreePaths {
						addRel(rel)
					}
				} else {
					if err := c.ensurePorcelain(gctx); err != nil {
						return nil, err
					}
					for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
						addRel(rel)
					}
				}
			}
		} else {
			if gctx.headSHA != "" && gctx.diffBase != "" {
				committedNS, err := c.committedDiffNameStatusZ(gctx)
				if err != nil {
					return nil, err
				}
				for _, rel := range parseDiffChangedPathsZ(committedNS, gctx.repoSubpath, gctx.caseInsensitive) {
					addRel(rel)
				}
			}
			if err := c.ensurePorcelain(gctx); err != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(err, gctx.porcelainRes.Stderr)),
					Err: err,
				}
			}
			for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
				addRel(rel)
			}
		}
	}

	out := make([]string, 0, len(seen))
	for rel := range seen {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out, nil
}

// gateParsedDiffForCandidates returns parsed added lines for candidate paths
// matching matchRel. If pre-seeded DiffText is available (ResolvedGitInput),
// parses it once with 0 git spawns. Otherwise scopes `git diff --unified=0`
// strictly to the matched literal pathspecs (skipping git diff entirely when
// 0 candidate paths match).
func (c *gitContextCache) gateParsedDiffForCandidates(
	gctx *gitCheckContext,
	cacheKey string,
	matchRel func(string) bool,
) (parsedUnifiedDiff, error) {
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return newParsedUnifiedDiff(), nil
	}
	if c.gateDiffLoaded {
		if c.gateDiffErr != nil {
			return parsedUnifiedDiff{}, c.gateDiffErr
		}
		if c.gateDiffParsed == nil {
			p := parseDiffAddedLinesWithWalker(c.gateDiffRaw, gctx.repoSubpath, gctx.caseInsensitive)
			c.gateDiffParsed = &p
		}
		return *c.gateDiffParsed, nil
	}
	if cacheKey != "" && c.scopedDiffCache != nil {
		if cached, ok := c.scopedDiffCache[cacheKey]; ok {
			return cached, nil
		}
	}

	candidates, err := c.collectGateCandidatePaths(gctx)
	if err != nil {
		return parsedUnifiedDiff{}, err
	}
	var targetGitPaths []string
	seenGitPath := make(map[string]bool)
	for _, rel := range candidates {
		if matchRel != nil && !matchRel(rel) {
			continue
		}
		gitPath := joinRepoSubpathPosix(gctx.repoSubpath, rel)
		if !seenGitPath[gitPath] {
			seenGitPath[gitPath] = true
			targetGitPaths = append(targetGitPaths, gitPath)
		}
	}
	if len(targetGitPaths) == 0 {
		empty := newParsedUnifiedDiff()
		if cacheKey != "" {
			if c.scopedDiffCache == nil {
				c.scopedDiffCache = make(map[string]parsedUnifiedDiff)
			}
			c.scopedDiffCache[cacheKey] = empty
		}
		return empty, nil
	}
	sort.Strings(targetGitPaths)

	baseArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--unified=0",
		"--src-prefix=a/",
		"--dst-prefix=b/",
	}
	if c.stagedOnly || gctx.headSHA == "" {
		baseArgs = append(baseArgs, "--cached")
	} else if gctx.diffBase != "" {
		baseArgs = append(baseArgs, gctx.diffBase)
	} else {
		baseArgs = append(baseArgs, gctx.headSHA)
	}
	baseArgs = append(baseArgs, "--")

	out := newParsedUnifiedDiff()
	for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseArgs, targetGitPaths, gctx.caseInsensitive, gitCmdBudgetBytes()) {
		args := make([]string, 0, len(baseArgs)+len(batch))
		args = append(args, baseArgs...)
		args = append(args, batch...)
		diffRes, diffErr := gitutil.RunGit(c.ctx, gctx.gitToplevel, args...)
		if diffErr != nil {
			return parsedUnifiedDiff{}, &CheckBarError{
				Msg: fmt.Sprintf("unable to generate git diff: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
				Err: diffErr,
			}
		}
		appendWalkedDiffToParsed(&out, diffRes.Stdout, gctx.repoSubpath, gctx.caseInsensitive)
	}
	sort.Strings(out.files)

	if cacheKey != "" {
		if c.scopedDiffCache == nil {
			c.scopedDiffCache = make(map[string]parsedUnifiedDiff)
		}
		c.scopedDiffCache[cacheKey] = out
	}
	return out, nil
}

func newGitContextCacheFromResolvedGit(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
) (*gitContextCache, error) {
	if strings.TrimSpace(gitIn.GitToplevel) == "" {
		return &gitContextCache{
			ctx:             ctx,
			root:            resolvedRoot,
			cfg:             cfg,
			resolved:        true,
			fromResolvedGit: true,
			porcelainReady:  true,
			gctx:            &gitCheckContext{inGitRepo: false},
		}, nil
	}
	resolvedTop, err := fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
	if err != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to resolve git worktree %s: %s",
				prescreens.RedactSecretsInText(gitIn.GitToplevel),
				prescreens.RedactSecretsInText(err.Error()),
			),
			Err: err,
		}
	}
	if strings.TrimSpace(gitIn.DiffBase) != "" {
		if _, berr := validateBarBaseRef(gitIn.DiffBase); berr != nil {
			return nil, berr
		}
	}
	if strings.TrimSpace(gitIn.HeadSHA) != "" {
		if _, herr := validateBarBaseRef(gitIn.HeadSHA); herr != nil {
			return nil, herr
		}
	}

	scope := "."
	if gitIn.RepoSubpath != "" {
		if gitIn.CaseInsensitive {
			scope = ":(icase,literal)" + gitIn.RepoSubpath
		} else {
			scope = ":(literal)" + gitIn.RepoSubpath
		}
	}
	effectiveBase := gitIn.EffectiveBase
	if effectiveBase == "" {
		effectiveBase = gitIn.DiffBase
	}
	gctx := &gitCheckContext{
		inGitRepo:       true,
		gitToplevel:     resolvedTop,
		repoSubpath:     gitIn.RepoSubpath,
		caseInsensitive: gitIn.CaseInsensitive,
		scope:           scope,
		effectiveBase:   effectiveBase,
		diffBase:        gitIn.DiffBase,
		headSHA:         gitIn.HeadSHA,
	}
	cache := &gitContextCache{
		ctx:                    ctx,
		root:                   resolvedRoot,
		cfg:                    cfg,
		resolved:               true,
		gctx:                   gctx,
		fromResolvedGit:        true,
		hasWorktreeChanges:     gitIn.HasWorktreeChanges,
		porcelainReady:         !gitIn.HasWorktreeChanges,
		resolvedCommittedPaths: gitIn.CommittedChangedPaths,
		resolvedWorktreePaths:  gitIn.WorktreeChangedPaths,
	}
	if gitIn.DiffText != "" {
		cache.gateDiffLoaded = true
		cache.gateDiffRaw = gitIn.DiffText
	}
	return cache, nil
}

func readGateTargetUTF8(
	stagedOnly bool,
	stagedBlobs map[string]stagedBlobResult,
	rootHandle *os.Root,
	rel string,
	gitPath string,
	maxBytes int64,
) (content string, found bool, err error) {
	if stagedOnly {
		res := stagedBlobs[gitPath]
		if !res.found {
			return "", false, nil
		}
		if res.err != nil {
			return "", true, res.err
		}
		return res.content, true, nil
	}
	c, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, maxBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", true, readErr
	}
	return c, true, nil
}

func capUntrackedEntries(untracked []porcelainPathEntry) []porcelainPathEntry {
	if len(untracked) > maxUntrackedDiffFiles {
		return untracked[:maxUntrackedDiffFiles]
	}
	return untracked
}

func readUntrackedUTF8Text(rootHandle *os.Root, rel string) (content string, ok bool, err error) {
	c, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, maxUntrackedFileBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, readErr
	}
	if strings.ContainsRune(c, 0) {
		return "", false, nil
	}
	return c, true, nil
}

// --- R1: Shared contained Markdown walker for docs.tests & docs.intent ---

func isMarkdownFileExt(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".md")
}

func collectContainedMarkdownRelFiles(containedPath, repoRoot string, matchFile func(string) bool) ([]string, error) {
	relBase, err := filepath.Rel(repoRoot, containedPath)
	if err != nil {
		return nil, err
	}
	relBaseSlash := filepath.ToSlash(relBase)
	if relBaseSlash == ".." || strings.HasPrefix(relBaseSlash, "../") || filepath.IsAbs(relBase) {
		return nil, fmt.Errorf("path %q escapes repository root", prescreens.RedactSecretsInText(relBaseSlash))
	}

	repoRootHandle, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer repoRootHandle.Close()

	startRoot := repoRootHandle
	ownsStart := false
	startPrefix := ""
	if relBaseSlash != "." {
		parts := strings.Split(relBaseSlash, "/")
		for _, seg := range parts {
			if seg == "" || seg == "." || seg == ".." {
				return nil, fmt.Errorf("invalid path segment in %q", prescreens.RedactSecretsInText(relBaseSlash))
			}
		}

		cur := repoRootHandle
		ownsCur := false
		for i, seg := range parts[:len(parts)-1] {
			segRel := strings.Join(parts[:i+1], "/")
			segInfo, lerr := cur.Lstat(seg)
			if lerr != nil {
				if ownsCur {
					_ = cur.Close()
				}
				if errors.Is(lerr, os.ErrNotExist) {
					return nil, nil
				}
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(segRel), lerr)
			}
			if fsutil.IsInfoSymlinkOrJunction(segInfo) {
				if ownsCur {
					_ = cur.Close()
				}
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(segRel), fsutil.ErrSymlinkOrJunction)
			}
			if !segInfo.IsDir() {
				if ownsCur {
					_ = cur.Close()
				}
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(segRel), fsutil.ErrNotRegularFile)
			}
			next, openErr := cur.OpenRoot(seg)
			if ownsCur {
				_ = cur.Close()
			}
			if openErr != nil {
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(segRel), openErr)
			}
			ninfo, statErr := next.Stat(".")
			if statErr != nil {
				_ = next.Close()
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(segRel), statErr)
			}
			if !ninfo.IsDir() || !os.SameFile(segInfo, ninfo) {
				_ = next.Close()
				return nil, fmt.Errorf("%s: directory changed concurrently while opening", prescreens.RedactSecretsInText(segRel))
			}
			cur = next
			ownsCur = true
		}

		leaf := parts[len(parts)-1]
		linfo, lerr := cur.Lstat(leaf)
		if lerr != nil {
			if ownsCur {
				_ = cur.Close()
			}
			if errors.Is(lerr, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), lerr)
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			if ownsCur {
				_ = cur.Close()
			}
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), fsutil.ErrSymlinkOrJunction)
		}
		if linfo.Mode().IsRegular() {
			if ownsCur {
				_ = cur.Close()
			}
			return []string{relBaseSlash}, nil
		}
		if !linfo.IsDir() {
			if ownsCur {
				_ = cur.Close()
			}
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), fsutil.ErrNotRegularFile)
		}

		sub, openErr := cur.OpenRoot(leaf)
		if ownsCur {
			_ = cur.Close()
		}
		if openErr != nil {
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), openErr)
		}
		sinfo, statErr := sub.Stat(".")
		if statErr != nil {
			_ = sub.Close()
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), statErr)
		}
		if !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = sub.Close()
			return nil, fmt.Errorf("%s: directory changed concurrently while opening", prescreens.RedactSecretsInText(relBaseSlash))
		}
		startRoot = sub
		ownsStart = true
		startPrefix = relBaseSlash
	}
	if ownsStart {
		defer startRoot.Close()
	}

	var collected []string
	var walkErrs []string
	testparity.WalkOpenRootPreOrder(startRoot, testparity.RootWalkOptions{
		MaxDepth:            maxTestsDocDirDepth,
		StartRelPosix:       startPrefix,
		RejectPathSepInName: true,
		VerifyEntryLstat:    true,
		SkipDir:             func(name, _ string) bool { return skipDocsDirs[name] },
		MatchFile:           matchFile,
		VisitFile: func(_ *os.Root, relFilePosix, _, _ string) {
			collected = append(collected, relFilePosix)
		},
		OnError: func(relPosix string, walkErr error) {
			label := relPosix
			if label == "" {
				label = relBaseSlash
			}
			walkErrs = append(walkErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(label), prescreens.RedactSecretsInText(walkErr.Error())))
		},
	})
	if len(walkErrs) > 0 {
		return nil, fmt.Errorf("unable to traverse %s: %s", prescreens.RedactSecretsInText(relBaseSlash), strings.Join(walkErrs, "; "))
	}
	sort.Strings(collected)
	return collected, nil
}

// --- GATE-10 figure scanning helpers (R4 decomposed) ---

func shouldSkipFigurePattern(spec figurePatternSpec, prose string, hasLetter, allowISODates bool) bool {
	if allowISODates && spec.reason == "iso_date" {
		return true
	}
	switch spec.reason {
	case "currency":
		return !strings.ContainsAny(prose, "$€£¥")
	case "percentage", "test_percentage_figure":
		return strings.IndexByte(prose, '%') < 0
	case "iso_date":
		return strings.IndexByte(prose, '-') < 0 || (!strings.Contains(prose, "19") && !strings.Contains(prose, "20"))
	case "quantity_with_unit", "assertion_figure", "assertion_number", "test_count_figure":
		return !hasLetter
	case "decimal_number":
		return strings.IndexByte(prose, '.') < 0
	default:
		return false
	}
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
			if shouldSkipFigurePattern(spec, prose, hasLetter, allowISODates) {
				continue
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

// --- GATE-07: global_zero_footprint (R4 decomposed + C3/SEC-7 fail-closed) ---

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

func checkGlobalZeroFootprintNonGit(root string) checks.CheckResult {
	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to open directory %s: %s", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(openErr.Error())),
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

func collectGlobalFootprintPathViolations(
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	addViolation func(string),
) error {
	if gitCache.stagedOnly {
		stagedNS, stagedErr := gitCache.stagedDiffNameStatusZ(gctx)
		if stagedErr != nil {
			return stagedErr
		}
		for _, rel := range collectAddedPathsFromNameStatusZ(stagedNS, gctx.repoSubpath, gctx.caseInsensitive) {
			if isGlobalFootprintPath(rel, gctx.caseInsensitive) {
				addViolation(rel)
			}
		}
		return nil
	}

	if gctx.headSHA != "" && gctx.diffBase != "" {
		needCommittedNS := true
		if gitCache.fromResolvedGit {
			needCommittedNS = false
			for _, rel := range gitCache.resolvedCommittedPaths {
				if isGlobalFootprintPath(rel, gctx.caseInsensitive) {
					needCommittedNS = true
					break
				}
			}
		}
		if needCommittedNS {
			committedNS, committedErr := gitCache.committedDiffNameStatusZ(gctx)
			if committedErr != nil {
				return committedErr
			}
			for _, rel := range collectAddedPathsFromNameStatusZ(committedNS, gctx.repoSubpath, gctx.caseInsensitive) {
				if isGlobalFootprintPath(rel, gctx.caseInsensitive) {
					addViolation(rel)
				}
			}
		}
	}

	if err := gitCache.ensurePorcelain(gctx); err != nil {
		return fmt.Errorf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(err, gctx.porcelainRes.Stderr))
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
	return nil
}

func collectGlobalFootprintMarkerViolations(
	root string,
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	addViolation func(string),
) error {
	parsed, diffErr := gitCache.gateParsedDiffForCandidates(gctx, "global_zero_footprint", nil)
	if diffErr != nil {
		return diffErr
	}
	for _, rel := range parsed.files {
		for _, added := range parsed.addedByFile[rel] {
			if strings.Contains(added.text, stewardkitStartMarker) {
				addViolation(fmt.Sprintf("%s:%d introduces %s", rel, added.lineNo, stewardkitStartMarker))
				break
			}
		}
	}

	if gitCache.stagedOnly {
		return nil
	}
	if err := gitCache.ensurePorcelain(gctx); err != nil {
		return fmt.Errorf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(err, gctx.porcelainRes.Stderr))
	}
	untracked := parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)
	if len(untracked) == 0 {
		return nil
	}

	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return fmt.Errorf("unable to open repository root %s: %s", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(openErr.Error()))
	}
	defer rootHandle.Close()

	for _, item := range capUntrackedEntries(untracked) {
		content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.rel)
		if readErr != nil {
			return fmt.Errorf("unable to scan untracked file %s: %s", prescreens.RedactSecretsInText(item.rel), prescreens.RedactSecretsInText(readErr.Error()))
		}
		if !ok {
			continue
		}
		for idx, line := range splitMarkdownLines(content) {
			if strings.Contains(line, stewardkitStartMarker) {
				addViolation(fmt.Sprintf("%s:%d introduces %s", item.rel, idx+1, stewardkitStartMarker))
				break
			}
		}
	}
	return nil
}

func checkGlobalZeroFootprintWithCache(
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
		return checkGlobalZeroFootprintNonGit(root)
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

	if pathErr := collectGlobalFootprintPathViolations(gctx, gitCache, addViolation); pathErr != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(pathErr.Error()),
		}
	}
	if markerErr := collectGlobalFootprintMarkerViolations(root, gctx, gitCache, addViolation); markerErr != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(markerErr.Error()),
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
	var basePtr *string
	if trimmed := strings.TrimSpace(baseRef); trimmed != "" {
		basePtr = &trimmed
	}
	_, resolvedRoot, gitCache, err := prepareGitBarGateWithOptions(ctx, repoRoot, cfg, basePtr, stagedOnly)
	if err != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	return checkGlobalZeroFootprintWithCache(resolvedRoot, cfg, gitCache)
}

// CheckGlobalZeroFootprintWithResolvedGit evaluates global_zero_footprint using
// caller-supplied git metadata (and optional pre-computed DiffText) to avoid
// redundant git subprocess spawns.
func CheckGlobalZeroFootprintWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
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
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	gitCache, err := newGitContextCacheFromResolvedGit(ctx, resolvedRoot, cfg, gitIn)
	if err != nil {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	return checkGlobalZeroFootprintWithCache(resolvedRoot, cfg, gitCache)
}

// --- GATE-08: unconfirmed_intent (C3 fail-closed + C6 --staged support) ---

func collectIntentDocRelFiles(containedPath, repoRoot string) ([]string, error) {
	return collectContainedMarkdownRelFiles(containedPath, repoRoot, isMarkdownFileExt)
}

const maxCitedUnconfirmedIntent = 5

func findUnconfirmedIntentLines(content string) []int {
	var lineNos []int
	var fence markdownFenceState
	for idx, rawLine := range splitMarkdownLines(content) {
		if fence.advance(rawLine) {
			continue
		}
		prose := stripInlineCodeSpans(rawLine)
		if unconfirmedIntentRE.MatchString(prose) {
			lineNos = append(lineNos, idx+1)
		}
	}
	return lineNos
}

func appendUnconfirmedIntentHits(relFile string, lineNos []int, cited *[]string, totalHits *int) {
	if len(lineNos) == 0 {
		return
	}
	*totalHits += len(lineNos)
	if len(*cited) >= maxCitedUnconfirmedIntent {
		return
	}
	redactedFile := prescreens.RedactSecretsInText(relFile)
	for _, ln := range lineNos {
		if len(*cited) >= maxCitedUnconfirmedIntent {
			break
		}
		*cited = append(*cited, fmt.Sprintf("%s:%d", redactedFile, ln))
	}
}

func stripRelPathPrefixSegs(rel, relBaseSlash string, caseInsensitive bool) ([]string, bool) {
	relSegs := strings.Split(rel, "/")
	if relBaseSlash == "." {
		return relSegs, true
	}
	baseSegs := strings.Split(relBaseSlash, "/")
	if len(relSegs) <= len(baseSegs) {
		return nil, false
	}
	for i, bSeg := range baseSegs {
		if !sameRelPath(relSegs[i], bSeg, caseInsensitive) {
			return nil, false
		}
	}
	return relSegs[len(baseSegs):], true
}

func filterStagedMarkdownPaths(
	gitPaths []string,
	relBaseSlash string,
	gctx *gitCheckContext,
	matchDirFile func(string) bool,
) ([]string, []string) {
	var matchedRel []string
	var matchedGit []string
	for _, gp := range gitPaths {
		rel, inside := prescreens.ToRepoRel(gp, gctx.repoSubpath, gctx.caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		if relBaseSlash == "." || !matchRelPathExact(rel, relBaseSlash, gctx.caseInsensitive) {
			segs, underBase := stripRelPathPrefixSegs(rel, relBaseSlash, gctx.caseInsensitive)
			if !underBase || len(segs) == 0 {
				continue
			}
			if !matchDirFile(path.Base(rel)) {
				continue
			}
			if len(segs) > maxTestsDocDirDepth+1 {
				continue
			}
			skip := false
			for _, dirSeg := range segs[:len(segs)-1] {
				if skipDocsDirs[dirSeg] {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
		}
		matchedRel = append(matchedRel, rel)
		matchedGit = append(matchedGit, gp)
	}
	return matchedRel, matchedGit
}

func filterStagedIntentPaths(gitPaths []string, relBaseSlash string, gctx *gitCheckContext) ([]string, []string) {
	return filterStagedMarkdownPaths(gitPaths, relBaseSlash, gctx, isMarkdownFileExt)
}

func scanStagedTestsDocForFigures(
	root string,
	contained string,
	allowISODates bool,
	gitCache *gitContextCache,
) (usedStaged bool, present bool, violations []FigureViolation, parseErrors []string) {
	if gitCache == nil || !gitCache.stagedOnly {
		return false, false, nil, nil
	}
	gctx, gerr := gitCache.get()
	if gerr != nil {
		return true, false, []FigureViolation{}, []string{prescreens.RedactSecretsInText(gerr.Error())}
	}
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return false, false, nil, nil
	}

	relBase, relErr := filepath.Rel(root, contained)
	if relErr != nil {
		return true, false, []FigureViolation{}, []string{prescreens.RedactSecretsInText(relErr.Error())}
	}
	relBaseSlash := filepath.ToSlash(relBase)
	gitPrefix := joinRepoSubpathPosix(gctx.repoSubpath, relBaseSlash)
	if gitPrefix == "" {
		gitPrefix = "."
	}

	indexedPaths, lsErr := gitCache.listStagedPrefixEntries(gctx, gitPrefix)
	if lsErr != nil {
		return true, false, []FigureViolation{}, []string{prescreens.RedactSecretsInText(lsErr.Error())}
	}
	matchedRel, matchedGit := filterStagedMarkdownPaths(indexedPaths, relBaseSlash, gctx, isTestsDocMarkdownFile)
	if len(matchedGit) == 0 {
		return true, false, []FigureViolation{}, []string{}
	}
	if len(matchedGit) > maxStagedTestsDocFiles {
		return true, true, []FigureViolation{}, []string{
			fmt.Sprintf("staged docs.tests exceeds safety limit of %d files (%d indexed)", maxStagedTestsDocFiles, len(matchedGit)),
		}
	}

	blobs, batchErr := gitCache.readStagedBlobs(gctx, matchedGit, testparsers.MaxParserReadBytes)
	if batchErr != nil {
		return true, true, []FigureViolation{}, []string{prescreens.RedactSecretsInText(batchErr.Error())}
	}

	violations = []FigureViolation{}
	parseErrors = []string{}
	for i, relFile := range matchedRel {
		res := blobs[matchedGit[i]]
		if !res.found {
			continue
		}
		redactedFile := prescreens.RedactSecretsInText(relFile)
		if res.err != nil {
			redactedErr := prescreens.RedactSecretsInText(res.err.Error())
			if errors.Is(res.err, fsutil.ErrInvalidUTF8) {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to decode UTF-8: %s", redactedFile, redactedErr))
			} else {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to read staged file: %s", redactedFile, redactedErr))
			}
			continue
		}
		remaining := maxFigureViolations - len(violations)
		if remaining <= 0 {
			return true, true, violations, parseErrors
		}
		found := scanMarkdownLinesForFigures(
			redactedFile,
			splitMarkdownLines(res.content),
			allowISODates,
			false,
			nil,
			remaining,
		)
		violations = append(violations, found...)
		if len(violations) >= maxFigureViolations {
			return true, true, violations, parseErrors
		}
	}
	return true, true, violations, parseErrors
}

func checkUnconfirmedIntentWithCache(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	failOnUnconfirmed bool,
	gitCache *gitContextCache,
) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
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

	var cited []string
	totalHits := 0
	usedStaged := false
	if gitCache != nil && gitCache.stagedOnly {
		gctx, gerr := gitCache.get()
		if gerr != nil {
			return checks.CheckResult{
				Name:   "unconfirmed_intent",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(gerr.Error()),
			}
		}
		if gctx != nil && gctx.inGitRepo && gctx.toplevelResolveErr == nil {
			usedStaged = true
			relBase, relErr := filepath.Rel(resolvedRoot, contained)
			if relErr != nil {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(relErr.Error()),
				}
			}
			relBaseSlash := filepath.ToSlash(relBase)
			gitPrefix := joinRepoSubpathPosix(gctx.repoSubpath, relBaseSlash)
			indexedPaths, lsErr := gitCache.listStagedPrefixEntries(gctx, gitPrefix)
			if lsErr != nil {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(lsErr.Error()),
				}
			}
			matchedRel, matchedGit := filterStagedIntentPaths(indexedPaths, relBaseSlash, gctx)
			if len(matchedGit) > maxStagedTestsDocFiles {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("staged %s directory exceeds %d-file safety scan limit (%d files)", prescreens.RedactSecretsInText(rawIntent), maxStagedTestsDocFiles, len(matchedGit)),
				}
			}
			if len(matchedGit) == 0 {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusPass,
					Detail: fmt.Sprintf("skipped (%s not present)", prescreens.RedactSecretsInText(rawIntent)),
				}
			}
			blobs, batchErr := gitCache.readStagedBlobs(gctx, matchedGit, testparsers.MaxParserReadBytes)
			if batchErr != nil {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(batchErr.Error()),
				}
			}
			oidLines := make(map[string][]int, len(matchedGit))
			for i, relFile := range matchedRel {
				if err := ctx.Err(); err != nil {
					return checks.CheckResult{
						Name:   "unconfirmed_intent",
						Status: checks.StatusFail,
						Detail: prescreens.RedactSecretsInText(err.Error()),
					}
				}
				res := blobs[matchedGit[i]]
				if !res.found {
					continue
				}
				if res.err != nil {
					return checks.CheckResult{
						Name:   "unconfirmed_intent",
						Status: checks.StatusFail,
						Detail: fmt.Sprintf("unable to read staged %s: %s", prescreens.RedactSecretsInText(relFile), prescreens.RedactSecretsInText(res.err.Error())),
					}
				}
				var lineNos []int
				if res.oid != "" {
					var cached bool
					lineNos, cached = oidLines[res.oid]
					if !cached {
						lineNos = findUnconfirmedIntentLines(res.content)
						oidLines[res.oid] = lineNos
					}
				} else {
					lineNos = findUnconfirmedIntentLines(res.content)
				}
				appendUnconfirmedIntentHits(relFile, lineNos, &cited, &totalHits)
			}
		}
	}

	if !usedStaged {
		files, collectErr := collectIntentDocRelFiles(contained, resolvedRoot)
		if collectErr != nil {
			res := checks.CheckResult{
				Name:   "unconfirmed_intent",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(collectErr.Error()),
			}
			return res
		}
		if len(files) > maxStagedTestsDocFiles {
			return checks.CheckResult{
				Name:   "unconfirmed_intent",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("%s directory exceeds %d-file safety scan limit (%d files)", prescreens.RedactSecretsInText(rawIntent), maxStagedTestsDocFiles, len(files)),
			}
		}
		if len(files) == 0 {
			res := checks.CheckResult{
				Name:   "unconfirmed_intent",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("skipped (%s not present)", prescreens.RedactSecretsInText(rawIntent)),
			}
			return res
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

		for _, relFile := range files {
			if err := ctx.Err(); err != nil {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(err.Error()),
				}
			}
			content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relFile, relFile, testparsers.MaxParserReadBytes)
			if readErr != nil {
				return checks.CheckResult{
					Name:   "unconfirmed_intent",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("unable to read %s: %s", prescreens.RedactSecretsInText(relFile), prescreens.RedactSecretsInText(readErr.Error())),
				}
			}
			appendUnconfirmedIntentHits(relFile, findUnconfirmedIntentLines(content), &cited, &totalHits)
		}
	}

	if totalHits > 0 {
		status := checks.StatusWarn
		if failOnUnconfirmed {
			status = checks.StatusFail
		}
		suffix := ""
		if totalHits > len(cited) {
			suffix = fmt.Sprintf(" (+%d more)", totalHits-len(cited))
		}
		return checks.CheckResult{
			Name:   "unconfirmed_intent",
			Status: status,
			Detail: fmt.Sprintf(
				"%d unconfirmed intent marker(s) in %s (%s%s) \u2014 confirm with owner and remove marker",
				totalHits,
				prescreens.RedactSecretsInText(rawIntent),
				strings.Join(cited, ", "),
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
	return checkUnconfirmedIntentWithCache(context.Background(), repoRoot, cfg, failOnUnconfirmed, nil)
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

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	matchTarget := func(rel string) bool {
		return isDiffFigureScanTargetMD(rel, cfg, exemptPatterns, gctx.caseInsensitive)
	}
	parsed, diffErr := gitCache.gateParsedDiffForCandidates(gctx, "no_test_figures_md", matchTarget)
	if diffErr != nil {
		return nil, nil, diffErr
	}

	violations := []FigureViolation{}
	parseErrors := []string{}
	seenFiles := make(map[string]bool)

	var targetRels []string
	var targetGitPaths []string
	for _, rel := range parsed.files {
		if !matchTarget(rel) || len(parsed.addedByFile[rel]) == 0 {
			continue
		}
		targetRels = append(targetRels, rel)
		targetGitPaths = append(targetGitPaths, parsed.gitPathByRel[rel])
	}

	var stagedBlobs map[string]stagedBlobResult
	var rootHandle *os.Root
	if gitCache.stagedOnly {
		if len(targetGitPaths) > 0 {
			var batchErr error
			stagedBlobs, batchErr = gitCache.readStagedBlobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
			if batchErr != nil {
				return nil, nil, batchErr
			}
		}
	} else {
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

	for i, rel := range targetRels {
		if len(violations) >= maxViolations {
			break
		}
		seenFiles[rel] = true
		redactedFile := prescreens.RedactSecretsInText(rel)

		content, found, readErr := readGateTargetUTF8(gitCache.stagedOnly, stagedBlobs, rootHandle, rel, targetGitPaths[i], testparsers.MaxParserReadBytes)
		if !found {
			continue
		}
		if readErr != nil {
			label := "unable to read file"
			if gitCache.stagedOnly {
				label = "unable to read staged file"
			}
			parseErrors = append(parseErrors, fmt.Sprintf("%s: %s: %s", redactedFile, label, prescreens.RedactSecretsInText(readErr.Error())))
			continue
		}

		lineFilter := buildAddedLineSet(parsed.addedByFile[rel])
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
	if !gitCache.stagedOnly && len(violations) < maxViolations {
		if porErr := gitCache.ensurePorcelain(gctx); porErr != nil {
			return nil, nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(porErr, gctx.porcelainRes.Stderr)),
				Err: porErr,
			}
		}
		untracked := parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)
		for _, item := range capUntrackedEntries(untracked) {
			if len(violations) >= maxViolations {
				break
			}
			if seenFiles[item.rel] || !matchTarget(item.rel) {
				continue
			}
			redactedFile := prescreens.RedactSecretsInText(item.rel)
			content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.rel)
			if readErr != nil {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to read untracked file: %s", redactedFile, prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !ok {
				continue
			}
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
	var basePtr *string
	if trimmed := strings.TrimSpace(baseRef); trimmed != "" {
		basePtr = &trimmed
	}
	ctx, resolvedRoot, gitCache, err := prepareGitBarGateWithOptions(ctx, repoRoot, cfg, basePtr, stagedOnly)
	if err != nil {
		return nil, nil, err
	}
	return scanDiffMarkdownForFiguresWithCache(ctx, resolvedRoot, cfg, gitCache, maxFigureViolations)
}

// CheckNoTestFiguresGateWithResolvedGit evaluates the no_test_figures_in_docs
// Bar gate using caller-supplied git metadata (and optional pre-computed
// DiffText) to avoid redundant git subprocess spawns.
func CheckNoTestFiguresGateWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject || !cfg.Bar.NoTestFiguresInDocs {
		var parseErrors []string
		res, _ := checkNoTestFiguresGate(ctx, root, cfg, nil, &parseErrors)
		return res
	}
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	gitCache, err := newGitContextCacheFromResolvedGit(ctx, resolvedRoot, cfg, gitIn)
	if err != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	var parseErrors []string
	res, _ := checkNoTestFiguresGate(ctx, resolvedRoot, cfg, gitCache, &parseErrors)
	return res
}

// --- GATE-14: real_cases_only structural provenance check (C2+P1+C3+R4) ---

func commentSyntaxForProvenancePath(relPath string) prescreens.CommentSyntax {
	syntax := prescreens.CommentSyntaxForPath(relPath)
	if syntax != 0 {
		return syntax
	}
	switch strings.ToLower(path.Ext(relPath)) {
	case ".jsx", ".tsx":
		return prescreens.CommentSlashSlash | prescreens.CommentCBlock
	default:
		return 0
	}
}

func isCommentOrDocstringLineForSyntax(rawLine string, syntax prescreens.CommentSyntax, langName string) bool {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return false
	}
	if syntax&prescreens.CommentSlashSlash != 0 && strings.HasPrefix(trimmed, "//") {
		return true
	}
	if syntax&(prescreens.CommentCBlock|prescreens.CommentCBlockNested|prescreens.CommentSQLCBlock) != 0 {
		if strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasSuffix(trimmed, "*/") {
			return true
		}
	}
	if syntax&prescreens.CommentHash != 0 && strings.HasPrefix(trimmed, "#") {
		return true
	}
	if syntax&prescreens.CommentPHPHash != 0 && strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#[") {
		return true
	}
	if syntax&(prescreens.CommentDashDash|prescreens.CommentLuaBlock|prescreens.CommentSQLDash) != 0 && strings.HasPrefix(trimmed, "--") {
		return true
	}
	if syntax&prescreens.CommentApostrophe != 0 && strings.HasPrefix(trimmed, "'") {
		return true
	}
	if syntax&prescreens.CommentCOBOL != 0 && (strings.HasPrefix(trimmed, "*>") || prescreens.IsCOBOLFixedFormatComment(rawLine)) {
		return true
	}
	if syntax&prescreens.CommentPSBlock != 0 && (strings.HasPrefix(trimmed, "<#") || strings.HasPrefix(trimmed, "#>")) {
		return true
	}
	if syntax&prescreens.CommentHTMLBlock != 0 && strings.HasPrefix(trimmed, "<!--") {
		return true
	}
	switch langName {
	case "Python":
		return strings.HasPrefix(trimmed, `"""`) || strings.HasPrefix(trimmed, `'''`)
	case "Elixir":
		return strings.HasPrefix(trimmed, "@doc") || strings.HasPrefix(trimmed, `"""`)
	case "Perl":
		return strings.HasPrefix(trimmed, "=pod") || strings.HasPrefix(trimmed, "=head")
	default:
		return false
	}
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

func writeBoundedWindowLine(buf *strings.Builder, line string) {
	remaining := maxProvenanceWindowBytes - buf.Len()
	if remaining <= 0 {
		return
	}
	if len(line)+1 <= remaining {
		buf.WriteString(line)
		buf.WriteByte('\n')
		return
	}
	if remaining > 1 {
		buf.WriteString(line[:remaining-1])
	}
	buf.WriteByte('\n')
}

func isRealCaseTestDefAt(lines []string, idx int, spec RealCasesTestDefSpec) bool {
	rawLine := lines[idx]
	if spec.TestDefRE != nil && spec.TestDefRE.MatchString(rawLine) {
		return true
	}
	if spec.AttrTestDefRE == nil || spec.TestAttrRE == nil || !spec.AttrTestDefRE.MatchString(rawLine) {
		return false
	}
	limit := idx - maxProvenanceAttrLines
	if limit < 0 {
		limit = 0
	}
	for k := idx - 1; k >= limit; k-- {
		if spec.AttrRE != nil && spec.AttrRE.MatchString(lines[k]) {
			if spec.TestAttrRE.MatchString(lines[k]) {
				return true
			}
			continue
		}
		break
	}
	return false
}

func scanDocsTestsLinesForProvenance(rel, content string, addedSet map[int]bool) (int, []string) {
	lines := splitMarkdownLines(content)
	var fence markdownFenceState
	redactedFile := prescreens.RedactSecretsInText(rel)
	checked := 0
	var violations []string

	for idx := 0; idx < len(lines); idx++ {
		lineNo := idx + 1
		rawLine := lines[idx]
		if fence.advance(rawLine) {
			continue
		}
		if (addedSet != nil && !addedSet[lineNo]) || !realCaseBulletRE.MatchString(rawLine) {
			continue
		}
		checked++
		var entryBuf strings.Builder
		writeBoundedWindowLine(&entryBuf, rawLine)
		for j := idx + 1; j < len(lines) && entryBuf.Len() < maxProvenanceWindowBytes; j++ {
			cont := lines[j]
			if strings.TrimSpace(cont) == "" || isHeadingLine(cont) || realCaseBulletRE.MatchString(cont) {
				break
			}
			if !strings.HasPrefix(cont, " ") && !strings.HasPrefix(cont, "\t") {
				break
			}
			writeBoundedWindowLine(&entryBuf, cont)
		}
		if reason := checkProvenanceLineMissing(entryBuf.String()); reason != "" {
			violations = append(violations, fmt.Sprintf("%s:%d (%s)", redactedFile, lineNo, reason))
		}
	}
	return checked, violations
}

func scanCodeTestLinesForProvenance(rel, content, langName string, spec RealCasesTestDefSpec, addedSet map[int]bool) (int, []string) {
	lines := splitMarkdownLines(content)
	syntax := commentSyntaxForProvenancePath(rel)
	redactedFile := prescreens.RedactSecretsInText(rel)
	checked := 0
	var violations []string

	for idx := 0; idx < len(lines); idx++ {
		lineNo := idx + 1
		if addedSet != nil && !addedSet[lineNo] {
			continue
		}
		if !isRealCaseTestDefAt(lines, idx, spec) {
			continue
		}
		checked++

		// Step upward across at most maxProvenanceAttrLines attribute/decorator lines.
		attrStart := idx
		attrLimit := idx - maxProvenanceAttrLines
		if attrLimit < 0 {
			attrLimit = 0
		}
		if spec.AttrRE != nil {
			for attrStart > attrLimit && spec.AttrRE.MatchString(lines[attrStart-1]) {
				attrStart--
			}
		}

		// From the top of the attribute block, scan at most maxProvenanceLookbackLines
		// contiguous comment/docstring lines (strictly O(1) bounded per test def).
		commentStart := attrStart
		commentLimit := attrStart - maxProvenanceLookbackLines
		if commentLimit < 0 {
			commentLimit = 0
		}
		for commentStart > commentLimit {
			if addedSet != nil && !addedSet[commentStart] {
				break
			}
			if !isCommentOrDocstringLineForSyntax(lines[commentStart-1], syntax, langName) {
				break
			}
			commentStart--
		}

		var window strings.Builder
		for j := commentStart; j < attrStart; j++ {
			writeBoundedWindowLine(&window, lines[j])
		}
		for j := attrStart; j < idx; j++ {
			writeBoundedWindowLine(&window, lines[j])
		}
		writeBoundedWindowLine(&window, lines[idx])
		postLimit := idx + maxProvenancePostLines
		if postLimit >= len(lines) {
			postLimit = len(lines) - 1
		}
		for j := idx + 1; j <= postLimit; j++ {
			if (addedSet != nil && !addedSet[j+1]) || !isCommentOrDocstringLineForSyntax(lines[j], syntax, langName) {
				break
			}
			writeBoundedWindowLine(&window, lines[j])
		}

		if reason := checkProvenanceLineMissing(window.String()); reason != "" {
			violations = append(violations, fmt.Sprintf("%s:%d (%s)", redactedFile, lineNo, reason))
		}
	}
	return checked, violations
}

func scanDocsTestsRealCaseProvenance(
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	rootHandle *os.Root,
	parsed parsedUnifiedDiff,
	docsTestsNorm string,
	untracked []porcelainPathEntry,
) (int, []string, []string, error) {
	if docsTestsNorm == "" {
		return 0, nil, nil, nil
	}
	matchesDocsTests := func(rel string) bool {
		return matchRelPathOrDescendant(rel, docsTestsNorm, gctx.caseInsensitive) &&
			strings.HasSuffix(strings.ToLower(rel), ".md")
	}

	var targetRels []string
	var targetGitPaths []string
	for _, rel := range parsed.files {
		if matchesDocsTests(rel) && len(parsed.addedByFile[rel]) > 0 {
			targetRels = append(targetRels, rel)
			targetGitPaths = append(targetGitPaths, parsed.gitPathByRel[rel])
		}
	}

	var stagedBlobs map[string]stagedBlobResult
	if gitCache.stagedOnly && len(targetGitPaths) > 0 {
		var batchErr error
		stagedBlobs, batchErr = gitCache.readStagedBlobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
		if batchErr != nil {
			return 0, nil, nil, batchErr
		}
	}

	checked := 0
	var violations []string
	var readErrs []string
	seenFiles := make(map[string]bool)

	for i, rel := range targetRels {
		seenFiles[rel] = true
		content, found, readErr := readGateTargetUTF8(gitCache.stagedOnly, stagedBlobs, rootHandle, rel, targetGitPaths[i], testparsers.MaxParserReadBytes)
		if !found {
			continue
		}
		if readErr != nil {
			readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(rel), prescreens.RedactSecretsInText(readErr.Error())))
			continue
		}
		n, v := scanDocsTestsLinesForProvenance(rel, content, buildAddedLineSet(parsed.addedByFile[rel]))
		checked += n
		violations = append(violations, v...)
	}

	if !gitCache.stagedOnly {
		for _, item := range capUntrackedEntries(untracked) {
			if seenFiles[item.rel] || !matchesDocsTests(item.rel) {
				continue
			}
			content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.rel)
			if readErr != nil {
				readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(item.rel), prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !ok {
				continue
			}
			n, v := scanDocsTestsLinesForProvenance(item.rel, content, nil)
			checked += n
			violations = append(violations, v...)
		}
	}

	return checked, violations, readErrs, nil
}

func scanCodeTestsRealCaseProvenance(
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	cfg *config.Config,
	rootHandle *os.Root,
	parsed parsedUnifiedDiff,
	untracked []porcelainPathEntry,
) (int, []string, []string, error) {
	type codeTarget struct {
		rel      string
		gitPath  string
		langName string
		spec     RealCasesTestDefSpec
	}
	resolveTarget := func(rel, gitPath string) (codeTarget, bool) {
		adapter, ok := testparsers.AdapterForTestPath(rel)
		if !ok || adapter == nil {
			return codeTarget{}, false
		}
		if !pathMatchesTestRoots(rel, cfg.Tests.Roots, cfg.Tests.IgnoreGlobs, gctx.caseInsensitive) {
			return codeTarget{}, false
		}
		spec, hasSpec := RealCasesTestDefLanguageRegistry[adapter.Name]
		if !hasSpec || spec.Status != prescreens.LanguageSupported {
			return codeTarget{}, false
		}
		return codeTarget{rel: rel, gitPath: gitPath, langName: adapter.Name, spec: spec}, true
	}

	var targets []codeTarget
	var targetGitPaths []string
	for _, rel := range parsed.files {
		if len(parsed.addedByFile[rel]) == 0 {
			continue
		}
		if t, ok := resolveTarget(rel, parsed.gitPathByRel[rel]); ok {
			targets = append(targets, t)
			targetGitPaths = append(targetGitPaths, t.gitPath)
		}
	}

	var stagedBlobs map[string]stagedBlobResult
	if gitCache.stagedOnly && len(targetGitPaths) > 0 {
		var batchErr error
		stagedBlobs, batchErr = gitCache.readStagedBlobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
		if batchErr != nil {
			return 0, nil, nil, batchErr
		}
	}

	checked := 0
	var violations []string
	var readErrs []string
	seenFiles := make(map[string]bool)

	for _, t := range targets {
		seenFiles[t.rel] = true
		content, found, readErr := readGateTargetUTF8(gitCache.stagedOnly, stagedBlobs, rootHandle, t.rel, t.gitPath, testparsers.MaxParserReadBytes)
		if !found {
			continue
		}
		if readErr != nil {
			readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(t.rel), prescreens.RedactSecretsInText(readErr.Error())))
			continue
		}
		n, v := scanCodeTestLinesForProvenance(t.rel, content, t.langName, t.spec, buildAddedLineSet(parsed.addedByFile[t.rel]))
		checked += n
		violations = append(violations, v...)
	}

	if !gitCache.stagedOnly {
		for _, item := range capUntrackedEntries(untracked) {
			if seenFiles[item.rel] {
				continue
			}
			t, ok := resolveTarget(item.rel, "")
			if !ok {
				continue
			}
			content, okRead, readErr := readUntrackedUTF8Text(rootHandle, item.rel)
			if readErr != nil {
				readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(item.rel), prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !okRead {
				continue
			}
			n, v := scanCodeTestLinesForProvenance(t.rel, content, t.langName, t.spec, nil)
			checked += n
			violations = append(violations, v...)
		}
	}

	return checked, violations, readErrs, nil
}

func checkRealCasesOnlyWithCache(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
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

	docsTestsNorm := normalizeRepoRelDir(cfg.Docs.Tests)
	matchCandidate := func(rel string) bool {
		if docsTestsNorm != "" && matchRelPathOrDescendant(rel, docsTestsNorm, gctx.caseInsensitive) && strings.HasSuffix(strings.ToLower(rel), ".md") {
			return true
		}
		return !cfg.Bar.RequireTestsDocParity && testparsers.MatchesTestPath(rel) && pathMatchesTestRoots(rel, cfg.Tests.Roots, cfg.Tests.IgnoreGlobs, gctx.caseInsensitive)
	}

	parsed, diffErr := gitCache.gateParsedDiffForCandidates(gctx, "real_cases_only", matchCandidate)
	if diffErr != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(diffErr.Error()),
		}
	}

	var (
		rootHandle *os.Root
		untracked  []porcelainPathEntry
	)
	if !gitCache.stagedOnly {
		if porErr := gitCache.ensurePorcelain(gctx); porErr != nil {
			return checks.CheckResult{
				Name:   "real_cases_only",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(porErr, gctx.porcelainRes.Stderr)),
			}
		}
		untracked = parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)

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

	checkedDocsEntries, violations, readErrs, docsErr := scanDocsTestsRealCaseProvenance(
		gctx, gitCache, rootHandle, parsed, docsTestsNorm, untracked,
	)
	if docsErr != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(docsErr.Error()),
		}
	}

	checkedCodeEntries := 0
	if !cfg.Bar.RequireTestsDocParity && checkedDocsEntries == 0 {
		codeChecked, codeViols, codeReadErrs, codeErr := scanCodeTestsRealCaseProvenance(
			gctx, gitCache, cfg, rootHandle, parsed, untracked,
		)
		if codeErr != nil {
			return checks.CheckResult{
				Name:   "real_cases_only",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(codeErr.Error()),
			}
		}
		checkedCodeEntries = codeChecked
		violations = append(violations, codeViols...)
		readErrs = append(readErrs, codeReadErrs...)
	}

	if len(readErrs) > 0 {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to verify real_cases_only provenance (%s)", strings.Join(readErrs, "; ")),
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
	var basePtr *string
	if trimmed := strings.TrimSpace(baseRef); trimmed != "" {
		basePtr = &trimmed
	}
	ctx, resolvedRoot, gitCache, err := prepareGitBarGateWithOptions(ctx, repoRoot, cfg, basePtr, stagedOnly)
	if err != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	return checkRealCasesOnlyWithCache(ctx, resolvedRoot, cfg, gitCache)
}

// CheckRealCasesOnlyWithResolvedGit evaluates real_cases_only provenance using
// caller-supplied git metadata (and optional pre-computed DiffText) to avoid
// redundant git subprocess spawns.
func CheckRealCasesOnlyWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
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
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	gitCache, err := newGitContextCacheFromResolvedGit(ctx, resolvedRoot, cfg, gitIn)
	if err != nil {
		return checks.CheckResult{
			Name:   "real_cases_only",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	return checkRealCasesOnlyWithCache(ctx, resolvedRoot, cfg, gitCache)
}

// --- GATE-11: nits_hygiene ---

// NitsHygieneOptions configures CheckNitsHygiene.
type NitsHygieneOptions struct {
	StagedOnly bool
	HomeDir    string
	Env        map[string]string
	Platform   string
}

func summarizeNitsHygieneParts(parts []string) string {
	const maxCited = 5
	if len(parts) <= maxCited {
		return strings.Join(parts, "; ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(parts[:maxCited], "; "), len(parts)-maxCited)
}

// CheckNitsHygiene evaluates GATE-11 structural nits hygiene via nits.LintNits,
// failing on structural integrity errors (malformed_row, missing_table,
// unknown_status, duplicate_id, monolithic_nits_file, or read/symlink errors),
// warning on advisory duplicate_open_fingerprint or exempt_review_files_drift,
// and enforcing config.ModeExcluded fail-closed.
func CheckNitsHygiene(ctx context.Context, root string, cfg *config.Config, opts NitsHygieneOptions) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
		return res
	}
	if cfg.Mode == config.ModeExcluded {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
		return res
	}

	lintRes, err := nits.LintNits(ctx, root, nits.LintOptions{
		Strict:     false,
		StagedOnly: opts.StagedOnly,
		HomeDir:    opts.HomeDir,
		Env:        opts.Env,
		Platform:   opts.Platform,
		Config:     cfg,
	})
	if err != nil {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
		return res
	}
	if lintRes.Skipped {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusPass,
			Detail: prescreens.RedactSecretsInText(lintRes.Detail),
		}
		return res
	}

	var failParts []string
	var warnParts []string
	for _, iss := range lintRes.Issues {
		detail := prescreens.RedactSecretsInText(iss.Detail)
		if iss.Severity == "FAIL" {
			failParts = append(failParts, detail)
		} else {
			warnParts = append(warnParts, detail)
		}
	}

	if len(failParts) > 0 {
		combined := append(failParts, warnParts...)
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: summarizeNitsHygieneParts(combined),
		}
		return res
	}
	if len(warnParts) > 0 {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusWarn,
			Detail: summarizeNitsHygieneParts(warnParts),
		}
		return res
	}
	res := checks.CheckResult{
		Name:   "nits_hygiene",
		Status: checks.StatusPass,
		Detail: prescreens.RedactSecretsInText(lintRes.Detail),
	}
	return res
}
