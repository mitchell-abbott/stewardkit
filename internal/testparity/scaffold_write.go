package testparity

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxScaffoldTestsDocBytes int64 = 4 << 20 // 4 MiB

var extraLineSuffixRE = regexp.MustCompile(`\s+\(line \d+\)$`)

// ScaffoldWriteOptions configures ApplyScaffoldToTestsDoc.
type ScaffoldWriteOptions struct {
	PruneExtra bool
	DryRun     bool
}

// ScaffoldWriteResult summarizes the result of ApplyScaffoldToTestsDoc.
type ScaffoldWriteResult struct {
	Applied          bool     `json:"applied"`
	DryRun           bool     `json:"dry_run"`
	TestsDoc         string   `json:"tests_doc"`
	AddedCount       int      `json:"added_count"`
	PrunedCount      int      `json:"pruned_count"`
	Added            []string `json:"added"`
	Pruned           []string `json:"pruned"`
	SectionsAdded    []string `json:"sections_added"`
	SectionsPruned   []string `json:"sections_pruned"`
	RenderedMarkdown string   `json:"rendered_markdown"`
}

// RedactedCopy returns a deep, non-mutating copy of ScaffoldWriteResult with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r ScaffoldWriteResult) RedactedCopy() ScaffoldWriteResult {
	return ScaffoldWriteResult{
		Applied:          r.Applied,
		DryRun:           r.DryRun,
		TestsDoc:         prescreens.RedactSecretsInText(r.TestsDoc),
		AddedCount:       r.AddedCount,
		PrunedCount:      r.PrunedCount,
		Added:            prescreens.RedactStringSlice(r.Added),
		Pruned:           prescreens.RedactStringSlice(r.Pruned),
		SectionsAdded:    prescreens.RedactStringSlice(r.SectionsAdded),
		SectionsPruned:   prescreens.RedactStringSlice(r.SectionsPruned),
		RenderedMarkdown: prescreens.RedactSecretsInText(r.RenderedMarkdown),
	}
}

// MarshalJSON serializes ScaffoldWriteResult with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r ScaffoldWriteResult) MarshalJSON() ([]byte, error) {
	type scaffoldWriteResultAlias ScaffoldWriteResult
	return prescreens.MarshalJSONNoEscape(scaffoldWriteResultAlias(r.RedactedCopy()))
}

func validateScaffoldRelPath(resolvedRoot, testsDocRel string) (relPosix string, parentSegs []string, leaf string, err error) {
	rawRel := strings.TrimSpace(testsDocRel)
	if rawRel == "" || strings.IndexByte(rawRel, 0) >= 0 {
		return "", nil, "", errors.New("tests doc path must be non-empty and free of NUL bytes")
	}
	if fsutil.IsAnchoredPath(rawRel) {
		return "", nil, "", fmt.Errorf("tests doc path %q must be relative to repository root", prescreens.RedactSecretsInText(rawRel))
	}
	if slices.Contains(fsutil.SplitRawSegments(rawRel), "..") {
		return "", nil, "", fmt.Errorf("tests doc path %q must not contain parent traversal '..'", prescreens.RedactSecretsInText(rawRel))
	}
	joined := fsutil.JoinPreservingRaw(resolvedRoot, rawRel)
	if err := fsutil.CheckSymlinksBeforeDotDot(joined); err != nil {
		return "", nil, "", fmt.Errorf("invalid tests doc path %q: %s", prescreens.RedactSecretsInText(rawRel), prescreens.RedactSecretsInText(err.Error()))
	}
	contained, err := fsutil.EnsureContained(resolvedRoot, joined)
	if err != nil {
		return "", nil, "", fmt.Errorf("invalid tests doc path %q: %s", prescreens.RedactSecretsInText(rawRel), prescreens.RedactSecretsInText(err.Error()))
	}
	relPosix, err = relPosixPath(resolvedRoot, contained)
	if err != nil || relPosix == "" || relPosix == "." || strings.HasPrefix(relPosix, "../") || relPosix == ".." {
		return "", nil, "", fmt.Errorf("tests doc path %q escapes repository root", prescreens.RedactSecretsInText(rawRel))
	}
	parts := strings.Split(relPosix, "/")
	return relPosix, parts[:len(parts)-1], parts[len(parts)-1], nil
}

func resolveScaffoldTarget(repoRoot, testsDocRel string) (resolvedRoot, relPosix string, parentSegs []string, leaf string, err error) {
	expandedRoot, err := config.ExpandUser(strings.TrimSpace(repoRoot))
	if err != nil {
		return "", "", nil, "", fmt.Errorf("invalid repo root %q: %s", prescreens.RedactSecretsInText(repoRoot), prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRoot, err = fsutil.ResolvePathStrictCycles(expandedRoot)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("unable to resolve repo root %q: %s", prescreens.RedactSecretsInText(repoRoot), prescreens.RedactSecretsInText(err.Error()))
	}
	relPosix, parentSegs, leaf, err = validateScaffoldRelPath(resolvedRoot, testsDocRel)
	return resolvedRoot, relPosix, parentSegs, leaf, err
}

func readExistingTestsDoc(resolvedRoot, relPosix string, parentSegs []string, leaf string) (string, bool, error) {
	parentRoot, _, err := fsutil.OpenVerifiedSegmentsInRoot(resolvedRoot, parentSegs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("unable to verify tests doc parent for %q: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(err.Error()))
	}
	defer parentRoot.Close()

	linfo, lerr := parentRoot.Lstat(leaf)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("unable to inspect tests doc %q: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(lerr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return "", false, fmt.Errorf("refusing symlink or junction tests doc %q", prescreens.RedactSecretsInText(relPosix))
	}
	if !linfo.Mode().IsRegular() {
		return "", false, fmt.Errorf("tests doc path %q is not a regular file", prescreens.RedactSecretsInText(relPosix))
	}
	raw, rerr := fsutil.ReadRegularUTF8InOpenRoot(parentRoot, leaf, relPosix, maxScaffoldTestsDocBytes)
	if rerr != nil {
		return "", false, fmt.Errorf("unable to read tests doc %q: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(rerr.Error()))
	}
	return raw, true, nil
}

func parseTestsDocBulletLine(rawLine string) (name string, isDescriptive, ok bool) {
	bullet := bulletRE.FindStringSubmatch(rawLine)
	if bullet == nil {
		return "", false, false
	}
	body := strings.TrimSpace(bullet[1])
	if m := backtickQuoteRE.FindStringSubmatch(body); m != nil {
		q := m[1]
		return unescapeQuoted(q[1 : len(q)-1]), false, true
	}
	if m := doubleQuoteRE.FindStringSubmatch(body); m != nil {
		return unescapeQuoted(m[1]), false, true
	}
	if m := singleQuoteRE.FindStringSubmatch(body); m != nil {
		return unescapeQuoted(m[1]), false, true
	}
	if m := backtickIdentRE.FindStringSubmatch(body); m != nil {
		return strings.ReplaceAll(strings.TrimSpace(m[1]), "::", "."), false, true
	}
	if m := bareTestIdentRE.FindStringSubmatch(body); m != nil {
		return strings.ReplaceAll(strings.TrimSpace(m[1]), "::", "."), false, true
	}
	if colonIdx := strings.IndexByte(body, ':'); colonIdx >= 0 {
		return strings.TrimSpace(body[:colonIdx]), true, true
	}
	return "", false, false
}

func buildExtraCountsByFile(extra []string) map[string]map[string]int {
	out := make(map[string]map[string]int)
	for _, item := range extra {
		relFile, rest, ok := strings.Cut(item, "::")
		if !ok || relFile == "" {
			continue
		}
		name := strings.TrimSpace(extraLineSuffixRE.ReplaceAllString(rest, ""))
		if name == "" {
			continue
		}
		if out[relFile] == nil {
			out[relFile] = make(map[string]int)
		}
		out[relFile][name]++
	}
	return out
}

type testsDocBlock struct {
	isFileSection bool
	relFile       string
	lines         []string
}

func parseTestsDocBlocks(text string) []testsDocBlock {
	lines := splitLFLines(text)
	if len(lines) == 0 {
		return nil
	}
	var blocks []testsDocBlock
	cur := testsDocBlock{}
	flush := func() {
		if len(cur.lines) > 0 {
			blocks = append(blocks, cur)
		}
	}
	var fenceChar byte
	fenceLen := 0
	for _, line := range lines {
		if fenceLen > 0 {
			cur.lines = append(cur.lines, line)
			if markers.IsCodeFenceClose(line, fenceChar, fenceLen) {
				fenceLen = 0
			}
			continue
		}
		if ch, flen, opened := markers.ParseCodeFenceOpen(line); opened {
			fenceChar, fenceLen = ch, flen
			cur.lines = append(cur.lines, line)
			continue
		}
		if h3 := h3RE.FindStringSubmatch(line); h3 != nil {
			heading := strings.ReplaceAll(strings.Trim(strings.TrimSpace(h3[1]), "`"), `\`, "/")
			if heading != "" {
				flush()
				cur = testsDocBlock{isFileSection: true, relFile: heading, lines: []string{line}}
				continue
			}
		}
		if h12RE.MatchString(line) && cur.isFileSection {
			flush()
			cur = testsDocBlock{isFileSection: false, lines: []string{line}}
			continue
		}
		cur.lines = append(cur.lines, line)
	}
	flush()
	return blocks
}

func appendStubsToSection(block *testsDocBlock, names []string) {
	insertAt := len(block.lines)
	for insertAt > 0 && strings.TrimSpace(block.lines[insertAt-1]) == "" {
		insertAt--
	}
	stubs := make([]string, 0, len(names)+1)
	if insertAt == 1 {
		stubs = append(stubs, "")
	}
	for _, name := range names {
		stubs = append(stubs, formatStubBullet(name))
	}
	updated := make([]string, 0, len(block.lines)+len(stubs))
	updated = append(updated, block.lines[:insertAt]...)
	updated = append(updated, stubs...)
	updated = append(updated, block.lines[insertAt:]...)
	block.lines = updated
}

func insertSortedFileSection(blocks []testsDocBlock, newBlock testsDocBlock) []testsDocBlock {
	insertIdx := -1
	lastFileIdx := -1
	for i, b := range blocks {
		if !b.isFileSection {
			continue
		}
		lastFileIdx = i
		if b.relFile > newBlock.relFile {
			insertIdx = i
			break
		}
	}
	if insertIdx < 0 {
		if lastFileIdx >= 0 {
			insertIdx = lastFileIdx + 1
		} else {
			insertIdx = len(blocks)
		}
	}
	out := make([]testsDocBlock, 0, len(blocks)+1)
	out = append(out, blocks[:insertIdx]...)
	out = append(out, newBlock)
	out = append(out, blocks[insertIdx:]...)
	return out
}

func spliceMissingIntoBlocks(
	blocks []testsDocBlock,
	missingByFile map[string][]string,
) (updated []testsDocBlock, added, sectionsAdded []string, addedFiles map[string]bool) {
	addedFiles = make(map[string]bool, len(missingByFile))
	if len(missingByFile) == 0 {
		return blocks, []string{}, []string{}, addedFiles
	}
	files := make([]string, 0, len(missingByFile))
	for f := range missingByFile {
		files = append(files, f)
	}
	sort.Strings(files)

	added = []string{}
	sectionsAdded = []string{}
	for _, relFile := range files {
		names := missingByFile[relFile]
		if len(names) == 0 {
			continue
		}
		addedFiles[relFile] = true
		matchedIdx := -1
		for i := range blocks {
			if blocks[i].isFileSection && blocks[i].relFile == relFile {
				matchedIdx = i
				break
			}
		}
		if matchedIdx >= 0 {
			appendStubsToSection(&blocks[matchedIdx], names)
		} else {
			safeFile := strings.TrimSpace(sanitizeStubText(relFile))
			secLines := make([]string, 0, len(names)+2)
			secLines = append(secLines, "### "+safeFile, "")
			for _, name := range names {
				secLines = append(secLines, formatStubBullet(name))
			}
			blocks = insertSortedFileSection(blocks, testsDocBlock{
				isFileSection: true,
				relFile:       relFile,
				lines:         secLines,
			})
			sectionsAdded = append(sectionsAdded, relFile)
		}
		for _, name := range names {
			added = append(added, relFile+"::"+name)
		}
	}
	return blocks, added, sectionsAdded, addedFiles
}

func pruneSectionLines(block testsDocBlock, extraCounts map[string]int) (kept []string, prunedNames []string, remainingBullets int) {
	kept = make([]string, 0, len(block.lines))
	var fenceChar byte
	fenceLen := 0
	for i, line := range block.lines {
		if i == 0 {
			kept = append(kept, line)
			continue
		}
		if fenceLen > 0 {
			kept = append(kept, line)
			if markers.IsCodeFenceClose(line, fenceChar, fenceLen) {
				fenceLen = 0
			}
			continue
		}
		if ch, flen, opened := markers.ParseCodeFenceOpen(line); opened {
			fenceChar, fenceLen = ch, flen
			kept = append(kept, line)
			continue
		}
		name, _, isBullet := parseTestsDocBulletLine(line)
		if isBullet && extraCounts[name] > 0 {
			extraCounts[name]--
			prunedNames = append(prunedNames, name)
			continue
		}
		if isBullet {
			remainingBullets++
		}
		kept = append(kept, line)
	}
	return kept, prunedNames, remainingBullets
}

func pruneExtraFromBlocks(
	blocks []testsDocBlock,
	extraByFile map[string]map[string]int,
	addedFiles map[string]bool,
) (keptBlocks []testsDocBlock, pruned, sectionsPruned []string) {
	pruned = []string{}
	sectionsPruned = []string{}
	if len(extraByFile) == 0 {
		return blocks, pruned, sectionsPruned
	}
	keptBlocks = make([]testsDocBlock, 0, len(blocks))
	for _, b := range blocks {
		if !b.isFileSection || len(extraByFile[b.relFile]) == 0 {
			keptBlocks = append(keptBlocks, b)
			continue
		}
		keptLines, prunedNames, remaining := pruneSectionLines(b, extraByFile[b.relFile])
		for _, name := range prunedNames {
			pruned = append(pruned, b.relFile+"::"+name)
		}
		if len(prunedNames) > 0 && remaining == 0 && !addedFiles[b.relFile] {
			sectionsPruned = append(sectionsPruned, b.relFile)
			continue
		}
		b.lines = keptLines
		keptBlocks = append(keptBlocks, b)
	}
	return keptBlocks, pruned, sectionsPruned
}

func trimBlockBlankEdges(lines []string) []string {
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	end := len(lines)
	for end > start && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return lines[start:end]
}

func renderTestsDocBlocks(blocks []testsDocBlock) string {
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		trimmed := trimBlockBlankEdges(b.lines)
		if len(trimmed) == 0 {
			continue
		}
		parts = append(parts, strings.Join(trimmed, "\n"))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n\n") + "\n"
}

func writeScaffoldTestsDoc(resolvedRoot, relPosix string, parentSegs []string, rendered string) error {
	if len(parentSegs) > 0 {
		parentRoot, _, mkErr := fsutil.EnsureVerifiedSegmentsInRoot(resolvedRoot, parentSegs, 0o755)
		if mkErr != nil {
			return fmt.Errorf("unable to ensure tests doc directory for %q: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(mkErr.Error()))
		}
		_ = parentRoot.Close()
	}
	if werr := fsutil.WriteFileAtomicInRoot(resolvedRoot, relPosix, []byte(rendered), 0o644); werr != nil {
		return fmt.Errorf("unable to write tests doc %q: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(werr.Error()))
	}
	return nil
}

// ApplyScaffoldToTestsDoc splices missing test stubs (and optionally prunes
// stale extra entries) directly into docs/tests.md while preserving existing
// custom descriptions and fenced code blocks, writing atomically via os.Root.
func ApplyScaffoldToTestsDoc(repoRoot, testsDocRel string, report *TestParityReport, opts ScaffoldWriteOptions) (ScaffoldWriteResult, error) {
	if report == nil {
		return ScaffoldWriteResult{}, errors.New("test parity report must not be nil")
	}
	resolvedRoot, relPosix, parentSegs, leaf, err := resolveScaffoldTarget(repoRoot, testsDocRel)
	if err != nil {
		return ScaffoldWriteResult{}, err
	}
	existingText, exists, err := readExistingTestsDoc(resolvedRoot, relPosix, parentSegs, leaf)
	if err != nil {
		return ScaffoldWriteResult{}, err
	}

	blocks := parseTestsDocBlocks(existingText)
	if !exists || len(blocks) == 0 {
		blocks = []testsDocBlock{{isFileSection: false, lines: []string{"# Tests"}}}
	}

	blocks, added, sectionsAdded, addedFiles := spliceMissingIntoBlocks(blocks, GroupMissingTestsByFile(report))
	pruned, sectionsPruned := []string{}, []string{}
	if opts.PruneExtra {
		blocks, pruned, sectionsPruned = pruneExtraFromBlocks(blocks, buildExtraCountsByFile(report.Extra), addedFiles)
	}

	result := ScaffoldWriteResult{
		DryRun: opts.DryRun, TestsDoc: relPosix, AddedCount: len(added), PrunedCount: len(pruned),
		Added: added, Pruned: pruned, SectionsAdded: sectionsAdded, SectionsPruned: sectionsPruned,
	}
	if len(added) == 0 && len(pruned) == 0 {
		result.RenderedMarkdown = existingText
		return result, nil
	}
	result.RenderedMarkdown = renderTestsDocBlocks(blocks)
	if opts.DryRun {
		return result, nil
	}
	if err := writeScaffoldTestsDoc(resolvedRoot, relPosix, parentSegs, result.RenderedMarkdown); err != nil {
		return ScaffoldWriteResult{}, err
	}
	result.Applied = true
	return result, nil
}
