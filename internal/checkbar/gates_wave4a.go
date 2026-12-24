package checkbar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	stewardkitStartMarker    = "<!-- stewardkit:start -->"
	maxProvenanceBeforeLines = 6
	maxProvenanceAfterLines  = 2
	maxProvenanceWindowBytes = 8 * 1024
	maxStagedTestsDocFiles   = 512
)

// RealCasesTestDefSpec declares real_cases_only code-test discovery support
// for one canonical language (delegating parsing to testparsers.AllLanguageAdapters).
type RealCasesTestDefSpec struct {
	Name      string
	Status    prescreens.LanguageSupportStatus
	Rationale string
}

var (
	// GATE-08: linear-time RE2 for unconfirmed intent markers in docs.intent.
	unconfirmedIntentRE = regexp.MustCompile(`(?i)\(inferred\s*(?:—|--|-)\s*confirm\)`)

	// GATE-14: strict structured RE2 patterns for real_cases_only provenance (zero NLP).
	realCaseBulletRE = regexp.MustCompile("^-[ \t]+`[^`]+`:")
	realCaseDateRE   = regexp.MustCompile(`(?i)\b(?:(?:19|20)\d{2}-\d{2}-\d{2}|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+(?:19|20)\d{2})\b`)
	realCaseSourceRE = regexp.MustCompile(`(?i)(?:https?://|\b(?:real[_ -]?case|source|ref|incident|ticket|issue)\s*:|\b(?:issue|pr|incident|ticket)\s*#\d+|\bCVE-\d{4}-\d+\b|\bRFC\s+\d+\b|\bSEC\b)`)

	// RealCasesTestDefLanguageRegistry declares code-test discovery support
	// keyed by all 27 canonical languages from testparsers.AllLanguageAdapters.
	RealCasesTestDefLanguageRegistry = buildRealCasesTestDefLanguageRegistry()

	// GATE-10: strictly structural test-figure patterns for diff-added lines in
	// non-docs.tests Markdown files (zero English verbs; avoids false positives
	// on product-doc section numbers like "docs/intent.md 1.28", latency specs
	// like "Sub-10ms", and whole-number doc idioms like "100% parity").
	diffMarkdownFigurePatterns = []figurePatternSpec{
		{
			reason: "currency",
			re:     regexp.MustCompile(`[$€£¥]\s*\d[\d,]*(?:\.\d+)?`),
		},
		{
			reason:            "test_count_figure",
			re:                regexp.MustCompile(`(?i)\b\d[\d,]*\s+(?:(?:unit|integration|contract|regression|passing|failing)\s+)?(?:tests?|test\s+cases?|subtests?|assertions?)\b|\b\d[\d,]*\s+checks?\s+pass(?:ed|ing)?\b`),
			startsWithWB:      true,
			rejectPrevDigit:   true,
			rejectPrevComma:   true,
			requireTrailingWB: true,
		},
		{
			reason:          "decimal_percentage",
			re:              regexp.MustCompile(`(?i)\b\d+\.\d+%|\b\d+(?:\.\d+)?%\s+(?:test|coverage|pass(?:ed|ing|es|rate)?|fail(?:ed|ing|ure|s|rate)?|accuracy|precision|recall|error(?:[- ]rate)?)\b`),
			startsWithWB:    true,
			rejectPrevDigit: true,
		},
	}
)

func buildRealCasesTestDefLanguageRegistry() map[string]RealCasesTestDefSpec {
	reg := make(map[string]RealCasesTestDefSpec, len(testparsers.AllLanguageAdapters))
	for _, adapter := range testparsers.AllLanguageAdapters {
		reg[adapter.Name] = RealCasesTestDefSpec{
			Name:   adapter.Name,
			Status: prescreens.LanguageSupported,
		}
	}
	return reg
}

func headingLineSet(doc *mdutil.Document) map[int]bool {
	headings := doc.Headings()
	if len(headings) == 0 {
		return nil
	}
	set := make(map[int]bool, len(headings))
	for _, h := range headings {
		if h.IsATX && h.TopLevel {
			set[h.Line] = true
		}
	}
	return set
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

// --- P3: Staged index lookup + bounded `git cat-file --batch` reader via gitutil.StagedSnapshot ---

func (c *gitContextCache) stagedSnapshot(gctx *gitCheckContext) (*gitutil.StagedSnapshot, error) {
	if c.StagedSnapshot != nil {
		return c.StagedSnapshot, nil
	}
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return nil, nil
	}
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		return nil, err
	}
	snap, err := gitutil.NewStagedSnapshot(gctx.gitToplevel, gctx.repoSubpath, gctx.caseInsensitive)
	if err != nil {
		return nil, &CheckBarError{
			Msg: prescreens.RedactSecretsInText(err.Error()),
			Err: err,
		}
	}
	c.StagedSnapshot = snap
	return snap, nil
}

func (c *gitContextCache) loadStagedPrefix(gctx *gitCheckContext, gitPrefix string) ([]gitutil.StagedIndexEntry, error) {
	if gitPrefix == "" {
		return nil, nil
	}
	snap, err := c.stagedSnapshot(gctx)
	if err != nil || snap == nil {
		return nil, err
	}
	entries, err := snap.LoadPrefix(c.ctx, gitPrefix)
	if err != nil {
		return nil, &CheckBarError{
			Msg: prescreens.RedactSecretsInText(err.Error()),
			Err: err,
		}
	}
	return entries, nil
}

func (c *gitContextCache) readStagedUTF8Blobs(
	gctx *gitCheckContext,
	gitPaths []string,
	maxBytes int64,
) (map[string]gitutil.StagedBlobResult, error) {
	if len(gitPaths) == 0 {
		return map[string]gitutil.StagedBlobResult{}, nil
	}
	snap, err := c.stagedSnapshot(gctx)
	if err != nil {
		return nil, err
	}
	if snap == nil {
		return map[string]gitutil.StagedBlobResult{}, nil
	}
	blobs, err := snap.ReadBlobs(c.ctx, gitPaths, gitutil.StagedBlobValidation{
		MaxBlobBytes: maxBytes,
		RequireUTF8:  true,
	})
	if err != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to read staged git blobs: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	return blobs, nil
}

// --- P2: Path-scoped diff caching & ResolvedGitInput bridge ---

func requireNonEmptyGitToplevel(gitToplevel string) error {
	if strings.TrimSpace(gitToplevel) == "" {
		return &CheckBarError{Msg: "resolved git toplevel must not be empty"}
	}
	return nil
}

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
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		gctx.porcelainErr = err
		return err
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
		if rel != "" && rel != "." {
			seen[rel] = true
		}
	}

	switch {
	case c.stagedOnly:
		stagedNS, err := c.stagedDiffNameStatusZ(gctx)
		if err != nil {
			return nil, err
		}
		for _, rel := range parseDiffChangedPathsZ(stagedNS, gctx.repoSubpath, gctx.caseInsensitive) {
			addRel(rel)
		}
	case c.fromResolvedGit:
		if err := walkResolvedGitChangedPaths(c, gctx, true, addRel); err != nil {
			return nil, err
		}
	default:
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
			var cbErr *CheckBarError
			if errors.As(err, &cbErr) {
				return nil, cbErr
			}
			return nil, &CheckBarError{
				Msg: prescreens.RedactSecretsInText(err.Error()),
				Err: err,
			}
		}
		for _, rel := range gitutil.PorcelainChangedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive) {
			addRel(rel)
		}
	}

	out := make([]string, 0, len(seen))
	for rel := range seen {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out, nil
}

func filterGateTargetGitPaths(candidates []string, repoSubpath string, matchRel func(string) bool) []string {
	var targetGitPaths []string
	seenGitPath := make(map[string]bool)
	for _, rel := range candidates {
		if matchRel != nil && !matchRel(rel) {
			continue
		}
		gitPath := joinRepoSubpathPosix(repoSubpath, rel)
		if !seenGitPath[gitPath] {
			seenGitPath[gitPath] = true
			targetGitPaths = append(targetGitPaths, gitPath)
		}
	}
	sort.Strings(targetGitPaths)
	return targetGitPaths
}

func buildGateDiffBaseArgs(stagedOnly bool, gctx *gitCheckContext) []string {
	baseArgs := []string{
		"-c", "core.quotepath=false",
		"diff", "--no-ext-diff", "--no-textconv", "--no-color",
		"--unified=0", "--src-prefix=a/", "--dst-prefix=b/",
	}
	if stagedOnly || gctx.headSHA == "" {
		baseArgs = append(baseArgs, "--cached")
	} else if gctx.diffBase != "" {
		baseArgs = append(baseArgs, gctx.diffBase)
	} else {
		baseArgs = append(baseArgs, gctx.headSHA)
	}
	return append(baseArgs, "--")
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
	targetGitPaths := filterGateTargetGitPaths(candidates, gctx.repoSubpath, matchRel)
	if len(targetGitPaths) == 0 {
		empty := newParsedUnifiedDiff()
		c.storeScopedDiffCache(cacheKey, empty)
		return empty, nil
	}
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		return parsedUnifiedDiff{}, err
	}

	baseArgs := buildGateDiffBaseArgs(c.stagedOnly, gctx)
	out := newParsedUnifiedDiff()
	for _, batch := range gitutil.ChunkLiteralPathspecs(gctx.gitToplevel, baseArgs, targetGitPaths, gctx.caseInsensitive, gitutil.GitCmdBudgetBytes()) {
		args := append(append(make([]string, 0, len(baseArgs)+len(batch)), baseArgs...), batch...)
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
	c.storeScopedDiffCache(cacheKey, out)
	return out, nil
}

func (c *gitContextCache) storeScopedDiffCache(cacheKey string, val parsedUnifiedDiff) {
	if cacheKey == "" {
		return
	}
	if c.scopedDiffCache == nil {
		c.scopedDiffCache = make(map[string]parsedUnifiedDiff)
	}
	c.scopedDiffCache[cacheKey] = val
}

func newGitContextCacheFromResolvedGit(ctx context.Context, resolvedRoot string, cfg *config.Config, gitIn ResolvedGitInput) (*gitContextCache, error) {
	resolvedTop := ""
	if strings.TrimSpace(gitIn.GitToplevel) == "" {
		hasResolvedRefs := gitIn.HeadSHA != "" || gitIn.DiffBase != "" ||
			len(gitIn.CommittedChangedPaths) > 0 || gitIn.WorktreeChangedPaths != nil ||
			gitIn.DiffText != "" || gitIn.HasWorktreeChanges
		if !hasResolvedRefs {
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
	} else {
		var err error
		resolvedTop, err = fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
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

	scope := gitutil.FormatSubpathScope(gitIn.RepoSubpath, gitIn.CaseInsensitive)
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
	stagedBlobs map[string]gitutil.StagedBlobResult,
	rootHandle *os.Root,
	rel string,
	gitPath string,
	maxBytes int64,
) (content string, found bool, err error) {
	if stagedOnly {
		res := stagedBlobs[gitPath]
		if !res.Found {
			return "", false, nil
		}
		if res.Err != nil {
			return "", true, res.Err
		}
		return res.Content, true, nil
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

func capUntrackedEntries(untracked []gitutil.PorcelainPath) []gitutil.PorcelainPath {
	if len(untracked) > gitutil.DefaultMaxUntrackedDiffFiles {
		return untracked[:gitutil.DefaultMaxUntrackedDiffFiles]
	}
	return untracked
}

func readUntrackedUTF8Text(rootHandle *os.Root, rel string) (content string, ok bool, err error) {
	c, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, gitutil.DefaultMaxUntrackedFileBytes)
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

		res, inspectErr := fsutil.InspectRelPathInOpenRoot(repoRootHandle, relBaseSlash)
		if inspectErr != nil {
			if errors.Is(inspectErr, fsutil.ErrNotDirectory) {
				return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), fsutil.ErrNotRegularFile)
			}
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), inspectErr)
		}
		if !res.Exists {
			return nil, nil
		}
		if res.IsSymlinkOrJunction {
			_ = res.Close()
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), fsutil.ErrSymlinkOrJunction)
		}
		if res.IsRegular {
			_ = res.Close()
			return []string{relBaseSlash}, nil
		}
		if !res.IsDir {
			_ = res.Close()
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), fsutil.ErrNotRegularFile)
		}
		sub, openErr := fsutil.OpenVerifiedChildRoot(res.ParentRoot, res.LeafName)
		_ = res.Close()
		if openErr != nil {
			return nil, fmt.Errorf("%s: %w", prescreens.RedactSecretsInText(relBaseSlash), openErr)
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
		SkipDir:             func(name, _ string) bool { return fsutil.IsDefaultSkipDirExact(name) },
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
	case "percentage", "decimal_percentage":
		return strings.IndexByte(prose, '%') < 0
	case "iso_date":
		return strings.IndexByte(prose, '-') < 0 || (!strings.Contains(prose, "19") && !strings.Contains(prose, "20"))
	case "quantity_with_unit", "test_count_figure":
		return !hasLetter
	case "decimal_number":
		return strings.IndexByte(prose, '.') < 0
	default:
		return false
	}
}

// scanMarkdownForFigures scans a Markdown document for concrete test figures
// using StewardKit's canonical figurePatterns, mdutil.ParseGFM,
// mdutil.StripInlineCodeSpans, and stripSafeTechTokens logic.
// When lineFilter is non-nil, fence and PEM states still advance across every
// line, but figure matching runs only on lines where lineFilter[lineNo] is true.
// When skipFrontmatter is true, a leading YAML frontmatter block (`---`...`---`)
// is skipped.
func scanMarkdownForFigures(
	redactedFile string,
	content string,
	allowISODates bool,
	skipFrontmatter bool,
	lineFilter map[int]bool,
	maxViolations int,
) []FigureViolation {
	return scanMarkdownWithPatterns(
		redactedFile,
		content,
		figurePatterns,
		allowISODates,
		skipFrontmatter,
		lineFilter,
		maxViolations,
	)
}

func scanProseLineWithPatterns(
	redactedFile, redactedLine, prose string,
	lineNo int,
	patterns []figurePatternSpec,
	hasLetter, allowISODates bool,
	maxViolations int,
	violations *[]FigureViolation,
) bool {
	var occupiedMask []bool
	var excerpt string
	excerptReady := false

	for _, spec := range patterns {
		if shouldSkipFigurePattern(spec, prose, hasLetter, allowISODates) {
			continue
		}
		for off := 0; off < len(prose); {
			if spec.startsWithWB && off > 0 && isASCIIWordByte(prose[off-1]) {
				for off < len(prose) && isASCIIWordByte(prose[off]) {
					off++
				}
				if off >= len(prose) {
					break
				}
			}
			loc := spec.re.FindStringIndex(prose[off:])
			if loc == nil {
				break
			}
			start, end := off+loc[0], off+loc[1]
			if end <= off {
				off++
			} else {
				off = end
			}
			if start > 0 {
				prev := prose[start-1]
				if (spec.rejectPrevDigit && prev >= '0' && prev <= '9') || (spec.rejectPrevComma && prev == ',') {
					continue
				}
			}
			if spec.requireTrailingWB && isWordAtByte(prose, end) {
				continue
			}
			if occupiedMask == nil {
				occupiedMask = make([]bool, len(prose))
			} else if slices.Contains(occupiedMask[start:end], true) {
				continue
			}
			for p := start; p < end; p++ {
				occupiedMask[p] = true
			}
			if !excerptReady {
				excerpt = prescreens.TruncateExcerptRunes(redactedLine, 120)
				excerptReady = true
			}
			*violations = append(*violations, FigureViolation{
				File:    redactedFile,
				Line:    lineNo,
				Match:   strings.Clone(prose[start:end]),
				Reason:  spec.reason,
				Excerpt: excerpt,
			})
			if len(*violations) >= maxViolations {
				return true
			}
		}
	}
	return false
}

func scanMarkdownWithPatterns(
	redactedFile string,
	content string,
	patterns []figurePatternSpec,
	allowISODates bool,
	skipFrontmatter bool,
	lineFilter map[int]bool,
	maxViolations int,
) []FigureViolation {
	if maxViolations <= 0 || content == "" {
		return nil
	}

	doc := mdutil.ParseGFM(content, mdutil.ParseOptions{StripFrontmatter: skipFrontmatter})
	lines := doc.Lines
	if len(lines) == 0 {
		return nil
	}
	fencedMask := doc.FencedCodeLineMask()
	headingLines := headingLineSet(doc)

	var violations []FigureViolation
	inPEMBody := false
	startIdx := 0
	if skipFrontmatter && doc.HasFrontmatter {
		startIdx = doc.BodyStartLine - 1
	}

	for idx := startIdx; idx < len(lines); idx++ {
		lineNo := idx + 1
		rawLine := lines[idx]

		if idx < len(fencedMask) && fencedMask[idx] {
			inPEMBody = false
			continue
		}
		if headingLines[lineNo] {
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

		prose := stripSafeTechTokens(mdutil.StripInlineCodeSpans(redactedLine))
		hasDigit, hasLetter := scanProseFlags(prose)
		if !hasDigit {
			continue
		}
		if scanProseLineWithPatterns(redactedFile, redactedLine, prose, lineNo, patterns, hasLetter, allowISODates, maxViolations, &violations) {
			return violations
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
		return fmt.Errorf("%s", prescreens.RedactSecretsInText(err.Error()))
	}
	gitutil.ForEachPorcelainZEntry(gctx.porcelainRaw, func(e gitutil.PorcelainEntry) {
		if e.XY == "!!" {
			return
		}
		if isPorcelainAddedEntry(e) {
			rel, inside := prescreens.ToRepoRel(e.GitPath, gctx.repoSubpath, gctx.caseInsensitive)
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
		return fmt.Errorf("%s", prescreens.RedactSecretsInText(err.Error()))
	}
	untracked := gitutil.PorcelainUntrackedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive)
	if len(untracked) == 0 {
		return nil
	}

	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return fmt.Errorf("unable to open repository root %s: %s", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(openErr.Error()))
	}
	defer rootHandle.Close()

	for _, item := range capUntrackedEntries(untracked) {
		content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.Rel)
		if readErr != nil {
			return fmt.Errorf("unable to scan untracked file %s: %s", prescreens.RedactSecretsInText(item.Rel), prescreens.RedactSecretsInText(readErr.Error()))
		}
		if !ok {
			continue
		}
		for idx, line := range mdutil.SplitLFLines(content) {
			if strings.Contains(line, stewardkitStartMarker) {
				addViolation(fmt.Sprintf("%s:%d introduces %s", item.Rel, idx+1, stewardkitStartMarker))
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

func runGateWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gateName string,
	skipFn func(cfg *config.Config) *checks.CheckResult,
	gitIn ResolvedGitInput,
	runFn func(ctx context.Context, resolvedRoot string, gitCache *gitContextCache) checks.CheckResult,
) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{Name: gateName, Status: checks.StatusFail, Detail: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{Name: gateName, Status: checks.StatusFail, Detail: "directory is excluded by user config (projectless.exclude_paths)"}
	}
	if skipFn != nil {
		if skip := skipFn(cfg); skip != nil {
			return *skip
		}
	}
	ctx, resolvedRoot, gitCache, err := prepareResolvedGitBarGate(ctx, root, cfg, gitIn, false)
	if err != nil {
		return checks.CheckResult{Name: gateName, Status: checks.StatusFail, Detail: prescreens.RedactSecretsInText(err.Error())}
	}
	return runFn(ctx, resolvedRoot, gitCache)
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
	return runGateWithResolvedGit(ctx, root, cfg, "global_zero_footprint", func(c *config.Config) *checks.CheckResult {
		if c.Mode != config.ModeGlobal {
			return &checks.CheckResult{Name: "global_zero_footprint", Status: checks.StatusPass, Detail: "project mode: global zero-footprint check not applicable"}
		}
		return nil
	}, gitIn, func(_ context.Context, resolvedRoot string, gitCache *gitContextCache) checks.CheckResult {
		return checkGlobalZeroFootprintWithCache(resolvedRoot, cfg, gitCache)
	})
}

// --- GATE-08: unconfirmed_intent (C3 fail-closed + C6 --staged support) ---

func collectIntentDocRelFiles(containedPath, repoRoot string) ([]string, error) {
	return collectContainedMarkdownRelFiles(containedPath, repoRoot, isMarkdownFileExt)
}

const maxCitedUnconfirmedIntent = 5

func findUnconfirmedIntentLines(content string) []int {
	if content == "" {
		return nil
	}
	doc := mdutil.ParseGFM(content, mdutil.ParseOptions{StripFrontmatter: false})
	fencedMask := doc.FencedCodeLineMask()
	var lineNos []int
	for idx, rawLine := range doc.Lines {
		if idx < len(fencedMask) && fencedMask[idx] {
			continue
		}
		prose := mdutil.StripInlineCodeSpans(rawLine)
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
	entries []gitutil.StagedIndexEntry,
	relBaseSlash string,
	gctx *gitCheckContext,
	matchDirFile func(string) bool,
) ([]string, []string) {
	var matchedRel []string
	var matchedGit []string
	for _, ent := range entries {
		gp := ent.GitPath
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
				if fsutil.IsDefaultSkipDirExact(dirSeg) {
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

func filterStagedIntentPaths(entries []gitutil.StagedIndexEntry, relBaseSlash string, gctx *gitCheckContext) ([]string, []string) {
	return filterStagedMarkdownPaths(entries, relBaseSlash, gctx, isMarkdownFileExt)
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

	indexedEntries, lsErr := gitCache.loadStagedPrefix(gctx, gitPrefix)
	if lsErr != nil {
		return true, false, []FigureViolation{}, []string{prescreens.RedactSecretsInText(lsErr.Error())}
	}
	matchedRel, matchedGit := filterStagedMarkdownPaths(indexedEntries, relBaseSlash, gctx, isTestsDocMarkdownFile)
	if len(matchedGit) == 0 {
		return true, false, []FigureViolation{}, []string{}
	}
	if len(matchedGit) > maxStagedTestsDocFiles {
		return true, true, []FigureViolation{}, []string{
			fmt.Sprintf("staged docs.tests exceeds safety limit of %d files (%d indexed)", maxStagedTestsDocFiles, len(matchedGit)),
		}
	}

	blobs, batchErr := gitCache.readStagedUTF8Blobs(gctx, matchedGit, testparsers.MaxParserReadBytes)
	if batchErr != nil {
		return true, true, []FigureViolation{}, []string{prescreens.RedactSecretsInText(batchErr.Error())}
	}

	violations = []FigureViolation{}
	parseErrors = []string{}
	for i, relFile := range matchedRel {
		res := blobs[matchedGit[i]]
		if !res.Found {
			continue
		}
		redactedFile := prescreens.RedactSecretsInText(relFile)
		if res.Err != nil {
			redactedErr := prescreens.RedactSecretsInText(res.Err.Error())
			if errors.Is(res.Err, fsutil.ErrInvalidUTF8) {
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
		found := scanMarkdownForFigures(
			redactedFile,
			res.Content,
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

func unconfirmedIntentResult(status, detail string) checks.CheckResult {
	return checks.CheckResult{
		Name:   "unconfirmed_intent",
		Status: status,
		Detail: detail,
	}
}

func scanStagedUnconfirmedIntent(
	ctx context.Context,
	resolvedRoot, contained, rawIntent string,
	gctx *gitCheckContext,
	gitCache *gitContextCache,
) (cited []string, totalHits int, early *checks.CheckResult) {
	relBase, relErr := filepath.Rel(resolvedRoot, contained)
	if relErr != nil {
		res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(relErr.Error()))
		return nil, 0, &res
	}
	relBaseSlash := filepath.ToSlash(relBase)
	gitPrefix := joinRepoSubpathPosix(gctx.repoSubpath, relBaseSlash)
	indexedEntries, lsErr := gitCache.loadStagedPrefix(gctx, gitPrefix)
	if lsErr != nil {
		res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(lsErr.Error()))
		return nil, 0, &res
	}
	matchedRel, matchedGit := filterStagedIntentPaths(indexedEntries, relBaseSlash, gctx)
	if len(matchedGit) > maxStagedTestsDocFiles {
		res := unconfirmedIntentResult(
			checks.StatusFail,
			fmt.Sprintf("staged %s directory exceeds %d-file safety scan limit (%d files)", prescreens.RedactSecretsInText(rawIntent), maxStagedTestsDocFiles, len(matchedGit)),
		)
		return nil, 0, &res
	}
	if len(matchedGit) == 0 {
		res := unconfirmedIntentResult(checks.StatusPass, fmt.Sprintf("skipped (%s not present)", prescreens.RedactSecretsInText(rawIntent)))
		return nil, 0, &res
	}
	blobs, batchErr := gitCache.readStagedUTF8Blobs(gctx, matchedGit, testparsers.MaxParserReadBytes)
	if batchErr != nil {
		res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(batchErr.Error()))
		return nil, 0, &res
	}
	oidLines := make(map[string][]int, len(matchedGit))
	for i, relFile := range matchedRel {
		if err := ctx.Err(); err != nil {
			res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(err.Error()))
			return nil, 0, &res
		}
		blob := blobs[matchedGit[i]]
		if !blob.Found {
			continue
		}
		if blob.Err != nil {
			res := unconfirmedIntentResult(
				checks.StatusFail,
				fmt.Sprintf("unable to read staged %s: %s", prescreens.RedactSecretsInText(relFile), prescreens.RedactSecretsInText(blob.Err.Error())),
			)
			return nil, 0, &res
		}
		lineNos := findMemoizedUnconfirmedIntentLines(blob.OID, blob.Content, oidLines)
		appendUnconfirmedIntentHits(relFile, lineNos, &cited, &totalHits)
	}
	return cited, totalHits, nil
}

func findMemoizedUnconfirmedIntentLines(oid, content string, oidLines map[string][]int) []int {
	if oid == "" {
		return findUnconfirmedIntentLines(content)
	}
	if cached, ok := oidLines[oid]; ok {
		return cached
	}
	lines := findUnconfirmedIntentLines(content)
	oidLines[oid] = lines
	return lines
}

func scanWorkingTreeUnconfirmedIntent(
	ctx context.Context,
	resolvedRoot, contained, rawIntent string,
) (cited []string, totalHits int, early *checks.CheckResult) {
	files, collectErr := collectIntentDocRelFiles(contained, resolvedRoot)
	if collectErr != nil {
		res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(collectErr.Error()))
		return nil, 0, &res
	}
	if len(files) > maxStagedTestsDocFiles {
		res := unconfirmedIntentResult(
			checks.StatusFail,
			fmt.Sprintf("%s directory exceeds %d-file safety scan limit (%d files)", prescreens.RedactSecretsInText(rawIntent), maxStagedTestsDocFiles, len(files)),
		)
		return nil, 0, &res
	}
	if len(files) == 0 {
		res := unconfirmedIntentResult(checks.StatusPass, fmt.Sprintf("skipped (%s not present)", prescreens.RedactSecretsInText(rawIntent)))
		return nil, 0, &res
	}

	rootHandle, openErr := os.OpenRoot(resolvedRoot)
	if openErr != nil {
		res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(openErr.Error()))
		return nil, 0, &res
	}
	defer rootHandle.Close()

	for _, relFile := range files {
		if err := ctx.Err(); err != nil {
			res := unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(err.Error()))
			return nil, 0, &res
		}
		content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relFile, relFile, testparsers.MaxParserReadBytes)
		if readErr != nil {
			res := unconfirmedIntentResult(
				checks.StatusFail,
				fmt.Sprintf("unable to read %s: %s", prescreens.RedactSecretsInText(relFile), prescreens.RedactSecretsInText(readErr.Error())),
			)
			return nil, 0, &res
		}
		appendUnconfirmedIntentHits(relFile, findUnconfirmedIntentLines(content), &cited, &totalHits)
	}
	return cited, totalHits, nil
}

func resolveContainedIntentTarget(repoRoot, rawIntent string) (resolvedRoot, contained string, err error) {
	resolvedRoot, err = ResolveRepoRoot(repoRoot)
	if err != nil {
		return "", "", err
	}
	expandedIntent, err := config.ExpandUser(rawIntent)
	if err != nil {
		return "", "", err
	}
	intentTarget := expandedIntent
	if !fsutil.IsAnchoredPath(rawIntent) && !fsutil.IsAnchoredPath(expandedIntent) {
		intentTarget = fsutil.JoinPreservingRaw(resolvedRoot, expandedIntent)
	}
	contained, err = fsutil.EnsureContained(resolvedRoot, intentTarget)
	if err != nil {
		return "", "", err
	}
	return resolvedRoot, contained, nil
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
		return unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(err.Error()))
	}
	if cfg == nil {
		return unconfirmedIntentResult(checks.StatusFail, "config must not be nil")
	}
	if cfg.Mode == config.ModeExcluded {
		return unconfirmedIntentResult(checks.StatusFail, "directory is excluded by user config (projectless.exclude_paths)")
	}
	if cfg.Mode != config.ModeProject {
		return unconfirmedIntentResult(checks.StatusPass, "skipped (not in project mode)")
	}
	rawIntent := strings.TrimSpace(cfg.Docs.Intent)
	if rawIntent == "" {
		return unconfirmedIntentResult(checks.StatusPass, "skipped (docs.intent is empty)")
	}
	resolvedRoot, contained, err := resolveContainedIntentTarget(repoRoot, rawIntent)
	if err != nil {
		return unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(err.Error()))
	}

	var cited []string
	totalHits := 0
	var early *checks.CheckResult
	usedStaged := false
	if gitCache != nil && gitCache.stagedOnly {
		gctx, gerr := gitCache.get()
		if gerr != nil {
			return unconfirmedIntentResult(checks.StatusFail, prescreens.RedactSecretsInText(gerr.Error()))
		}
		if gctx != nil && gctx.inGitRepo && gctx.toplevelResolveErr == nil {
			usedStaged = true
			cited, totalHits, early = scanStagedUnconfirmedIntent(ctx, resolvedRoot, contained, rawIntent, gctx, gitCache)
		}
	}
	if !usedStaged {
		cited, totalHits, early = scanWorkingTreeUnconfirmedIntent(ctx, resolvedRoot, contained, rawIntent)
	}
	if early != nil {
		return *early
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
		return unconfirmedIntentResult(
			status,
			fmt.Sprintf(
				"%d unconfirmed intent marker(s) in %s (%s%s) \u2014 confirm with owner and remove marker",
				totalHits,
				prescreens.RedactSecretsInText(rawIntent),
				strings.Join(cited, ", "),
				suffix,
			),
		)
	}
	return unconfirmedIntentResult(checks.StatusPass, fmt.Sprintf("0 unconfirmed intent markers in %s", prescreens.RedactSecretsInText(rawIntent)))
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

	var stagedBlobs map[string]gitutil.StagedBlobResult
	var rootHandle *os.Root
	if gitCache.stagedOnly {
		if len(targetGitPaths) > 0 {
			var batchErr error
			stagedBlobs, batchErr = gitCache.readStagedUTF8Blobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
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
		foundViols := scanMarkdownWithPatterns(
			redactedFile,
			content,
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
		if porErr := ensurePorcelainCheckBarError(gitCache, gctx); porErr != nil {
			return nil, nil, porErr
		}
		untracked := gitutil.PorcelainUntrackedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive)
		for _, item := range capUntrackedEntries(untracked) {
			if len(violations) >= maxViolations {
				break
			}
			if seenFiles[item.Rel] || !matchTarget(item.Rel) {
				continue
			}
			redactedFile := prescreens.RedactSecretsInText(item.Rel)
			content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.Rel)
			if readErr != nil {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to read untracked file: %s", redactedFile, prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !ok {
				continue
			}
			remaining := maxViolations - len(violations)
			foundViols := scanMarkdownWithPatterns(
				redactedFile,
				content,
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
	return runGateWithResolvedGit(ctx, root, cfg, "no_test_figures_in_docs", func(c *config.Config) *checks.CheckResult {
		if c.Mode != config.ModeProject || !c.Bar.NoTestFiguresInDocs {
			var parseErrors []string
			res, _ := checkNoTestFiguresGate(ctx, root, c, nil, &parseErrors)
			return &res
		}
		return nil
	}, gitIn, func(c context.Context, resolvedRoot string, gitCache *gitContextCache) checks.CheckResult {
		var parseErrors []string
		res, _ := checkNoTestFiguresGate(c, resolvedRoot, cfg, gitCache, &parseErrors)
		return res
	})
}

// --- GATE-14: real_cases_only structural provenance check ---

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

func scanDocsTestsLinesForProvenance(rel, content string, addedSet map[int]bool) (int, []string) {
	if content == "" {
		return 0, nil
	}
	doc := mdutil.ParseGFM(content, mdutil.ParseOptions{StripFrontmatter: false})
	lines := doc.Lines
	fencedMask := doc.FencedCodeLineMask()
	headingLines := headingLineSet(doc)
	redactedFile := prescreens.RedactSecretsInText(rel)
	checked := 0
	var violations []string

	for idx := 0; idx < len(lines); idx++ {
		lineNo := idx + 1
		rawLine := lines[idx]
		if idx < len(fencedMask) && fencedMask[idx] {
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
			if strings.TrimSpace(cont) == "" || headingLines[j+1] || realCaseBulletRE.MatchString(cont) {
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

func lastTestNameLeaf(name string) string {
	leaf := strings.TrimSpace(name)
	for _, sep := range []string{" :: ", "::", " > "} {
		if idx := strings.LastIndex(leaf, sep); idx >= 0 && idx+len(sep) < len(leaf) {
			leaf = strings.TrimSpace(leaf[idx+len(sep):])
		}
	}
	if !strings.ContainsAny(leaf, " \t") {
		if idx := strings.LastIndex(leaf, "."); idx >= 0 && idx+1 < len(leaf) {
			leaf = strings.TrimSpace(leaf[idx+1:])
		}
	}
	return leaf
}

func commentSyntaxForProvenance(rel string, adapter *testparsers.LanguageAdapter) prescreens.CommentSyntax {
	syntax := prescreens.CommentSyntaxForPath(rel)
	if syntax == 0 && adapter != nil && adapter.Name == "JS/TS/TSX" {
		syntax = prescreens.CommentSlashSlash | prescreens.CommentCBlock
	}
	syntax &^= prescreens.CommentGoDirective | prescreens.CommentTemplateBraces
	return syntax
}

func isLeadingCommentLine(rawLine string, syntax prescreens.CommentSyntax) bool {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" || syntax == 0 {
		return false
	}
	if _, isCommentOnly := prescreens.StripLeadingComments(rawLine, syntax); isCommentOnly {
		return true
	}
	return syntax&(prescreens.CommentCBlock|prescreens.CommentCBlockNested|prescreens.CommentSQLCBlock|prescreens.CommentCOBOL) != 0 &&
		strings.HasPrefix(trimmed, "*")
}

func isLeadingCommentOrAttrLine(rawLine string, syntax prescreens.CommentSyntax) bool {
	if isLeadingCommentLine(rawLine, syntax) {
		return true
	}
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return false
	}
	isBatsTestDecl := strings.HasPrefix(trimmed, "@test") && len(trimmed) > 5 && (trimmed[5] == ' ' || trimmed[5] == '\t')
	return (strings.HasPrefix(trimmed, "@") && !isBatsTestDecl) ||
		strings.HasPrefix(trimmed, "#[") ||
		strings.HasPrefix(trimmed, "[") ||
		strings.HasPrefix(trimmed, "<")
}

func isImportOrPackageLine(trimmed string) bool {
	for _, kw := range []string{"import", "imports", "use", "using", "package", "namespace", "from", "#include"} {
		if len(trimmed) < len(kw) || !strings.EqualFold(trimmed[:len(kw)], kw) {
			continue
		}
		if len(trimmed) == len(kw) {
			return true
		}
		switch trimmed[len(kw)] {
		case ' ', '\t', ';', '(', '{', '"', '\'', '`', '<':
			return true
		}
	}
	return false
}

func isMinimalQuoteEscape(b byte) bool {
	return b == '"' || b == '\'' || b == '\\'
}

func quoteBitMask(q byte) uint8 {
	switch q {
	case '"':
		return 1
	case '\'':
		return 2
	case '`':
		return 4
	default:
		return 0
	}
}

func addTestIndexLine(idx map[string][]int, key string, lineIdx int) {
	if key == "" {
		return
	}
	pos := idx[key]
	if len(pos) > 0 && pos[len(pos)-1] == lineIdx {
		return
	}
	idx[key] = append(pos, lineIdx)
}

func scanQuotedLiteral(line string, start int) (string, int, bool) {
	q := line[start]
	var sb strings.Builder
	hasEsc := false
	for j := start + 1; j < len(line); j++ {
		ch := line[j]
		if ch == '\\' && j+1 < len(line) && isMinimalQuoteEscape(line[j+1]) {
			if !hasEsc {
				sb.WriteString(line[start+1 : j])
				hasEsc = true
			}
			sb.WriteByte(line[j+1])
			j++
			continue
		}
		if ch == q {
			if hasEsc {
				return sb.String(), j + 1, true
			}
			return line[start+1 : j], j + 1, true
		}
		if hasEsc {
			sb.WriteByte(ch)
		}
	}
	return "", start + 1, false
}

func indexTestSourceLine(idx map[string][]int, lineIdx int, line string, syntax prescreens.CommentSyntax) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || isLeadingCommentLine(line, syntax) {
		return
	}
	code := trimmed
	if syntax != 0 {
		stripped, isCommentOnly := prescreens.StripLeadingComments(line, syntax)
		if isCommentOnly {
			return
		}
		if stripped != "" {
			code = stripped
		}
	}
	if isImportOrPackageLine(code) {
		return
	}
	helmRest := code
	if rest, ok := strings.CutPrefix(helmRest, "-"); ok && (len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t') {
		helmRest = strings.TrimSpace(rest)
	}
	if val, ok := strings.CutPrefix(helmRest, "it:"); ok {
		addTestIndexLine(idx, strings.TrimSpace(val), lineIdx)
	}

	var unclosedMask uint8
	for i := 0; i < len(code); {
		ch := code[i]
		if mask := quoteBitMask(ch); mask != 0 {
			if unclosedMask&mask != 0 {
				i++
				continue
			}
			lit, next, ok := scanQuotedLiteral(code, i)
			if ok {
				addTestIndexLine(idx, lit, lineIdx)
			} else {
				unclosedMask |= mask
			}
			i = next
			continue
		}
		if !isASCIIWordByte(ch) {
			i++
			continue
		}
		j := i + 1
		hasHyphen := false
		for j < len(code) {
			if isASCIIWordByte(code[j]) {
				j++
				continue
			}
			if code[j] == '-' && j+1 < len(code) && isASCIIWordByte(code[j+1]) {
				hasHyphen = true
				j++
				continue
			}
			break
		}
		tok := code[i:j]
		addTestIndexLine(idx, tok, lineIdx)
		if hasHyphen {
			for _, part := range strings.Split(tok, "-") {
				addTestIndexLine(idx, part, lineIdx)
			}
		}
		i = j
	}
}

func indexTestSourceLines(lines []string, syntax prescreens.CommentSyntax) map[string][]int {
	idx := make(map[string][]int, len(lines))
	for i, line := range lines {
		indexTestSourceLine(idx, i, line, syntax)
	}
	return idx
}

func findFirstLineAtOrAfter(idx map[string][]int, key string, cursor int) int {
	positions := idx[key]
	if len(positions) == 0 {
		return -1
	}
	pos := sort.SearchInts(positions, cursor)
	if pos >= len(positions) {
		return -1
	}
	return positions[pos]
}

func locateDiscoveredTestLines(lines []string, discovered []string, syntax prescreens.CommentSyntax) []int {
	if len(lines) == 0 || len(discovered) == 0 {
		return nil
	}
	idx := indexTestSourceLines(lines, syntax)
	var defLines []int
	cursor := 0
	for _, fullName := range discovered {
		leaf := lastTestNameLeaf(fullName)
		if leaf == "" {
			continue
		}
		matchIdx := findFirstLineAtOrAfter(idx, fullName, cursor)
		if matchIdx < 0 && leaf != fullName {
			matchIdx = findFirstLineAtOrAfter(idx, leaf, cursor)
		}
		if matchIdx < 0 {
			continue
		}
		if len(defLines) == 0 || defLines[len(defLines)-1] != matchIdx {
			defLines = append(defLines, matchIdx)
		}
		cursor = matchIdx
	}
	return defLines
}

func lineSelfClosesBraces(rawLine string) bool {
	depth := 0
	sawOpen := false
	for i := 0; i < len(rawLine); i++ {
		switch rawLine[i] {
		case '{':
			depth++
			sawOpen = true
		case '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return sawOpen && depth == 0
}

func computeTestLeadStarts(lines []string, defLines []int, syntax prescreens.CommentSyntax) []int {
	leadStart := make([]int, len(defLines))
	for k, idx := range defLines {
		floor := max(0, idx-maxProvenanceBeforeLines)
		if k > 0 && floor <= defLines[k-1] {
			floor = defLines[k-1] + 1
		}
		start := idx
		for j := idx - 1; j >= floor; j-- {
			if !isLeadingCommentOrAttrLine(lines[j], syntax) {
				break
			}
			start = j
		}
		leadStart[k] = start
	}
	return leadStart
}

func buildCodeTestProvenanceWindow(lines []string, leadStart, idx, nextLeadStart int) string {
	var window strings.Builder
	for j := leadStart; j <= idx; j++ {
		writeBoundedWindowLine(&window, lines[j])
	}
	if lineSelfClosesBraces(lines[idx]) {
		return window.String()
	}
	forwardEnd := min(nextLeadStart-1, idx+maxProvenanceAfterLines)
	for j := idx + 1; j <= forwardEnd; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" || strings.HasPrefix(trimmed, "}") {
			break
		}
		writeBoundedWindowLine(&window, lines[j])
		if strings.HasSuffix(trimmed, "}") {
			break
		}
	}
	return window.String()
}

func scanCodeTestLinesForProvenance(rel, content string, adapter *testparsers.LanguageAdapter, addedSet map[int]bool) (int, []string) {
	if adapter == nil || adapter.DiscoverSource == nil {
		return 0, nil
	}
	disc := adapter.DiscoverSource(content)
	if len(disc.LiteralTests) == 0 {
		return 0, nil
	}
	lines := mdutil.SplitLFLines(content)
	syntax := commentSyntaxForProvenance(rel, adapter)
	defLines := locateDiscoveredTestLines(lines, disc.LiteralTests, syntax)
	leadStart := computeTestLeadStarts(lines, defLines, syntax)
	redactedFile := prescreens.RedactSecretsInText(rel)
	checked := 0
	var violations []string

	for k, idx := range defLines {
		lineNo := idx + 1
		if addedSet != nil && !addedSet[lineNo] {
			continue
		}
		checked++
		nextLeadStart := len(lines)
		if k+1 < len(leadStart) {
			nextLeadStart = leadStart[k+1]
		}
		windowText := buildCodeTestProvenanceWindow(lines, leadStart[k], idx, nextLeadStart)
		if reason := checkProvenanceLineMissing(windowText); reason != "" {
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
	untracked []gitutil.PorcelainPath,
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

	var stagedBlobs map[string]gitutil.StagedBlobResult
	if gitCache.stagedOnly && len(targetGitPaths) > 0 {
		var batchErr error
		stagedBlobs, batchErr = gitCache.readStagedUTF8Blobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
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
			if seenFiles[item.Rel] || !matchesDocsTests(item.Rel) {
				continue
			}
			content, ok, readErr := readUntrackedUTF8Text(rootHandle, item.Rel)
			if readErr != nil {
				readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(item.Rel), prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !ok {
				continue
			}
			n, v := scanDocsTestsLinesForProvenance(item.Rel, content, nil)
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
	untracked []gitutil.PorcelainPath,
) (int, []string, []string, error) {
	type codeTarget struct {
		rel     string
		gitPath string
		adapter *testparsers.LanguageAdapter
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
		return codeTarget{rel: rel, gitPath: gitPath, adapter: adapter}, true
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

	var stagedBlobs map[string]gitutil.StagedBlobResult
	if gitCache.stagedOnly && len(targetGitPaths) > 0 {
		var batchErr error
		stagedBlobs, batchErr = gitCache.readStagedUTF8Blobs(gctx, targetGitPaths, testparsers.MaxParserReadBytes)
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
		n, v := scanCodeTestLinesForProvenance(t.rel, content, t.adapter, buildAddedLineSet(parsed.addedByFile[t.rel]))
		checked += n
		violations = append(violations, v...)
	}

	if !gitCache.stagedOnly {
		for _, item := range capUntrackedEntries(untracked) {
			if seenFiles[item.Rel] {
				continue
			}
			t, ok := resolveTarget(item.Rel, "")
			if !ok {
				continue
			}
			content, okRead, readErr := readUntrackedUTF8Text(rootHandle, item.Rel)
			if readErr != nil {
				readErrs = append(readErrs, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(item.Rel), prescreens.RedactSecretsInText(readErr.Error())))
				continue
			}
			if !okRead {
				continue
			}
			n, v := scanCodeTestLinesForProvenance(t.rel, content, t.adapter, nil)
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
		untracked  []gitutil.PorcelainPath
	)
	if !gitCache.stagedOnly {
		if porErr := gitCache.ensurePorcelain(gctx); porErr != nil {
			return checks.CheckResult{
				Name:   "real_cases_only",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(porErr.Error()),
			}
		}
		untracked = gitutil.PorcelainUntrackedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive)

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
	return runGateWithResolvedGit(ctx, root, cfg, "real_cases_only", func(c *config.Config) *checks.CheckResult {
		if c.Mode != config.ModeProject || !c.Bar.RealCasesOnly {
			return &checks.CheckResult{Name: "real_cases_only", Status: checks.StatusPass, Detail: "bar.real_cases_only is disabled"}
		}
		return nil
	}, gitIn, func(c context.Context, resolvedRoot string, gitCache *gitContextCache) checks.CheckResult {
		return checkRealCasesOnlyWithCache(c, resolvedRoot, cfg, gitCache)
	})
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

// --- Architectural Guardrail Bar Gates: blocked_new_globs & ratchet_no_growth_globs ---

func normBarPathKey(rel string, caseInsensitive bool) string {
	if caseInsensitive {
		return strings.ToLower(rel)
	}
	return rel
}

func isPorcelainAddedEntry(e gitutil.PorcelainEntry) bool {
	return e.XY == "??" || e.X == 'A' || e.Y == 'A' || e.X == 'R' || e.X == 'C' || e.Y == 'R' || e.Y == 'C'
}

func ensurePorcelainCheckBarError(gitCache *gitContextCache, gctx *gitCheckContext) error {
	if porErr := gitCache.ensurePorcelain(gctx); porErr != nil {
		var cbErr *CheckBarError
		if errors.As(porErr, &cbErr) {
			return cbErr
		}
		return &CheckBarError{
			Msg: prescreens.RedactSecretsInText(porErr.Error()),
			Err: porErr,
		}
	}
	return nil
}

func anyPathMatches(paths []string, matcher *gitutil.BlockedGlobMatcher) bool {
	for _, rel := range paths {
		if matcher.Match(rel) {
			return true
		}
	}
	return false
}

func countTextLines(content string) int {
	if content == "" {
		return 0
	}
	n := strings.Count(content, "\n")
	if !strings.HasSuffix(content, "\n") {
		n++
	}
	return n
}

func validateProjectGlobBarGate(
	ctx context.Context,
	cfg *config.Config,
	gateName string,
	globs []string,
) (context.Context, *checks.CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return ctx, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return ctx, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		skip := checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode \u2014 no bar.%s)", gateName),
		}
		return ctx, &skip, nil
	}
	if len(globs) == 0 {
		skip := checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("no bar.%s configured", gateName),
		}
		return ctx, &skip, nil
	}
	return ctx, nil, nil
}

type lsTreeEntry struct {
	objType string
	oid     string
}

type caseFoldTreeWalker struct {
	ctx           context.Context
	gitToplevel   string
	effectiveBase string
	cache         map[string]map[string][]lsTreeEntry
}

func (w *caseFoldTreeWalker) entriesForTree(treeOID string) (map[string][]lsTreeEntry, error) {
	if cached, ok := w.cache[treeOID]; ok {
		return cached, nil
	}
	lsRes, lsErr := gitutil.RunGit(
		w.ctx, w.gitToplevel,
		"-c", "core.quotepath=false",
		"ls-tree", "-z", treeOID,
	)
	if lsErr != nil {
		return nil, wrapLsTreeError(w.ctx, w.effectiveBase, "checking base paths", "list base paths", lsErr, lsRes.Stderr)
	}
	byLower := make(map[string][]lsTreeEntry)
	for _, rec := range strings.Split(lsRes.Stdout, "\x00") {
		if rec == "" {
			continue
		}
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok || name == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 || !oidHexRE.MatchString(fields[2]) {
			continue
		}
		lower := strings.ToLower(name)
		byLower[lower] = append(byLower[lower], lsTreeEntry{
			objType: fields[1],
			oid:     fields[2],
		})
	}
	w.cache[treeOID] = byLower
	return byLower, nil
}

func (w *caseFoldTreeWalker) stepSubtrees(curOIDs []string, seg string) ([]string, error) {
	lowerSeg := strings.ToLower(seg)
	var next []string
	var seen map[string]bool
	for _, oid := range curOIDs {
		byLower, err := w.entriesForTree(oid)
		if err != nil {
			return nil, err
		}
		for _, ent := range byLower[lowerSeg] {
			if ent.objType != "tree" {
				continue
			}
			if seen == nil {
				seen = make(map[string]bool, 2)
			}
			if seen[ent.oid] {
				continue
			}
			seen[ent.oid] = true
			next = append(next, ent.oid)
		}
	}
	return next, nil
}

func (w *caseFoldTreeWalker) hasLeafEntry(curOIDs []string, seg string) (bool, error) {
	lowerSeg := strings.ToLower(seg)
	for _, oid := range curOIDs {
		byLower, err := w.entriesForTree(oid)
		if err != nil {
			return false, err
		}
		for _, ent := range byLower[lowerSeg] {
			if ent.objType != "tree" {
				return true, nil
			}
		}
	}
	return false, nil
}

func splitNonEmptySlashSegments(p string) []string {
	raw := strings.Split(p, "/")
	segs := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" && s != "." {
			segs = append(segs, s)
		}
	}
	return segs
}

func pathsExistingAtTreeCaseInsensitive(
	ctx context.Context,
	gctx *gitCheckContext,
	treeRef string,
	relPaths []string,
) (map[string]bool, error) {
	existed := make(map[string]bool)
	walker := &caseFoldTreeWalker{
		ctx:           ctx,
		gitToplevel:   gctx.gitToplevel,
		effectiveBase: gctx.effectiveBase,
		cache:         make(map[string]map[string][]lsTreeEntry),
	}
	baseTreeOIDs := []string{treeRef}
	for _, seg := range splitNonEmptySlashSegments(gctx.repoSubpath) {
		var stepErr error
		baseTreeOIDs, stepErr = walker.stepSubtrees(baseTreeOIDs, seg)
		if stepErr != nil {
			return nil, stepErr
		}
		if len(baseTreeOIDs) == 0 {
			return existed, nil
		}
	}
	for _, rel := range relPaths {
		segs := splitNonEmptySlashSegments(rel)
		if len(segs) == 0 {
			continue
		}
		curOIDs := baseTreeOIDs
		for _, dirSeg := range segs[:len(segs)-1] {
			var stepErr error
			curOIDs, stepErr = walker.stepSubtrees(curOIDs, dirSeg)
			if stepErr != nil {
				return nil, stepErr
			}
			if len(curOIDs) == 0 {
				break
			}
		}
		if len(curOIDs) == 0 {
			continue
		}
		found, leafErr := walker.hasLeafEntry(curOIDs, segs[len(segs)-1])
		if leafErr != nil {
			return nil, leafErr
		}
		if found {
			existed[strings.ToLower(rel)] = true
		}
	}
	return existed, nil
}

func pathsExistingAtTree(
	ctx context.Context,
	gctx *gitCheckContext,
	treeRef string,
	relPaths []string,
) (map[string]bool, error) {
	existed := make(map[string]bool)
	if gctx == nil || treeRef == "" || len(relPaths) == 0 {
		return existed, nil
	}
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		return nil, err
	}
	if gctx.caseInsensitive {
		return pathsExistingAtTreeCaseInsensitive(ctx, gctx, treeRef, relPaths)
	}

	gitPaths := filterGateTargetGitPaths(relPaths, gctx.repoSubpath, nil)
	if len(gitPaths) == 0 {
		return existed, nil
	}
	baseArgs := []string{
		"-c", "core.quotepath=false",
		"ls-tree", "-r", "--name-only", "-z", treeRef, "--",
	}
	for _, batch := range gitutil.ChunkLiteralPathspecs(gctx.gitToplevel, baseArgs, gitPaths, false, gitutil.GitCmdBudgetBytes()) {
		args := make([]string, 0, len(baseArgs)+len(batch))
		args = append(args, baseArgs...)
		args = append(args, batch...)
		lsRes, lsErr := gitutil.RunGit(ctx, gctx.gitToplevel, args...)
		if lsErr != nil {
			return nil, wrapLsTreeError(ctx, gctx.effectiveBase, "checking base paths", "list base paths", lsErr, lsRes.Stderr)
		}
		for _, gp := range strings.Split(lsRes.Stdout, "\x00") {
			if gp == "" {
				continue
			}
			rel, inside := prescreens.ToRepoRel(gp, gctx.repoSubpath, false)
			if inside && rel != "" && rel != "." {
				existed[rel] = true
			}
		}
	}
	return existed, nil
}

func workingTreePathExists(rootHandle *os.Root, rel string) bool {
	res, err := fsutil.InspectRelPathInOpenRoot(rootHandle, rel)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	exists := res.Exists
	_ = res.Close()
	return exists
}

func collectStagedDeletedKeys(raw, repoSubpath string, caseInsensitive bool) map[string]bool {
	deleted := make(map[string]bool)
	present := make(map[string]bool)
	addKey := func(dst map[string]bool, gitPath string) {
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." {
			dst[normBarPathKey(rel, caseInsensitive)] = true
		}
	}
	skills.ForEachDiffNameStatusZEntry(raw, func(status, pathA, pathB string, isRenameOrCopy bool) {
		if status == "" {
			return
		}
		switch status[0] {
		case 'D':
			addKey(deleted, pathA)
		case 'R':
			addKey(deleted, pathA)
			if isRenameOrCopy && pathB != "" {
				addKey(present, pathB)
			}
		case 'C':
			if isRenameOrCopy && pathB != "" {
				addKey(present, pathB)
			}
		default:
			addKey(present, pathA)
		}
	})
	for key := range present {
		delete(deleted, key)
	}
	return deleted
}

func collectBlockedNewFullCandidates(
	ctx context.Context,
	root string,
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	matcher *gitutil.BlockedGlobMatcher,
) (map[string]bool, error) {
	candidateSet := make(map[string]bool)
	committedCandidateKeys := make(map[string]bool)

	if gctx.headSHA != "" && gctx.diffBase != "" {
		needCommittedNS := !gitCache.fromResolvedGit || anyPathMatches(gitCache.resolvedCommittedPaths, matcher)
		if needCommittedNS {
			committedNS, committedErr := gitCache.committedDiffNameStatusZ(gctx)
			if committedErr != nil {
				return nil, committedErr
			}
			for _, rel := range collectAddedPathsFromNameStatusZ(committedNS, gctx.repoSubpath, gctx.caseInsensitive) {
				if matcher.Match(rel) {
					candidateSet[rel] = true
					if gitCache.checkCommittedHead {
						committedCandidateKeys[normBarPathKey(rel, gctx.caseInsensitive)] = true
					}
				}
			}
		}
	}

	needPorcelain := !gitCache.fromResolvedGit || gitCache.hasWorktreeChanges
	if needPorcelain && gitCache.fromResolvedGit && gitCache.resolvedWorktreePaths != nil {
		needPorcelain = anyPathMatches(gitCache.resolvedWorktreePaths, matcher)
	}
	if needPorcelain {
		if porErr := ensurePorcelainCheckBarError(gitCache, gctx); porErr != nil {
			return nil, porErr
		}
		gitutil.ForEachPorcelainZEntry(gctx.porcelainRaw, func(e gitutil.PorcelainEntry) {
			if e.XY == "!!" || !isPorcelainAddedEntry(e) {
				return
			}
			rel, inside := prescreens.ToRepoRel(e.GitPath, gctx.repoSubpath, gctx.caseInsensitive)
			if inside && rel != "" && rel != "." && matcher.Match(rel) {
				candidateSet[rel] = true
			}
		})
	}

	if len(candidateSet) == 0 {
		return candidateSet, nil
	}

	rootHandle, openErr := openRepoRoot(root)
	if openErr != nil {
		return nil, openErr
	}
	defer rootHandle.Close()

	existingCandidates := make([]string, 0, len(candidateSet))
	for rel := range candidateSet {
		if !workingTreePathExists(rootHandle, rel) {
			if gitCache.checkCommittedHead && committedCandidateKeys[normBarPathKey(rel, gctx.caseInsensitive)] {
				existingCandidates = append(existingCandidates, rel)
				continue
			}
			delete(candidateSet, rel)
			continue
		}
		existingCandidates = append(existingCandidates, rel)
	}

	baseTree := gctx.diffBase
	if baseTree == "" {
		baseTree = gctx.headSHA
	}
	if len(existingCandidates) > 0 && baseTree != "" {
		existedAtBase, lsErr := pathsExistingAtTree(ctx, gctx, baseTree, existingCandidates)
		if lsErr != nil {
			return nil, lsErr
		}
		for _, rel := range existingCandidates {
			if existedAtBase[normBarPathKey(rel, gctx.caseInsensitive)] {
				delete(candidateSet, rel)
			}
		}
	}
	return candidateSet, nil
}

func checkBlockedNewGlobs(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitCache *gitContextCache,
) (checks.CheckResult, []string, error) {
	ctx, skipRes, err := validateProjectGlobBarGate(ctx, cfg, "blocked_new_globs", cfg.Bar.BlockedNewGlobs)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if skipRes != nil {
		return *skipRes, []string{}, nil
	}

	matcher := gitutil.CompileBlockedStagedGlobs(cfg.Bar.BlockedNewGlobs)
	gctx, nonGitRes, err := resolveGitContextForBarGate(root, gitCache, "blocked_new_globs", false)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if nonGitRes != nil {
		return *nonGitRes, []string{}, nil
	}

	var candidateSet map[string]bool
	if gitCache.stagedOnly {
		stagedNS, stagedErr := gitCache.stagedDiffNameStatusZ(gctx)
		if stagedErr != nil {
			return checks.CheckResult{}, nil, stagedErr
		}
		candidateSet = make(map[string]bool)
		for _, rel := range collectAddedPathsFromNameStatusZ(stagedNS, gctx.repoSubpath, gctx.caseInsensitive) {
			if matcher.Match(rel) {
				candidateSet[rel] = true
			}
		}
	} else {
		candidateSet, err = collectBlockedNewFullCandidates(ctx, root, gctx, gitCache, matcher)
		if err != nil {
			return checks.CheckResult{}, nil, err
		}
	}

	violations := make([]string, 0, len(candidateSet))
	for rel := range candidateSet {
		violations = append(violations, rel)
	}
	sort.Strings(violations)

	if len(violations) > 0 {
		redactedViols := prescreens.RedactStringSlice(violations)
		quoted := make([]string, len(redactedViols))
		for i, safePath := range redactedViols {
			quoted[i] = fmt.Sprintf("%q", safePath)
		}
		sample := strings.Join(quoted, ", ")
		if allowProtected {
			return checks.CheckResult{
				Name:   "blocked_new_globs",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("new file(s) matching bar.blocked_new_globs (allowed via --allow-protected): %s", sample),
			}, violations, nil
		}
		return checks.CheckResult{
			Name:   "blocked_new_globs",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("new file(s) blocked by bar.blocked_new_globs: %s \u2014 remove or pass --allow-protected", sample),
		}, violations, nil
	}

	return checks.CheckResult{
		Name:   "blocked_new_globs",
		Status: checks.StatusPass,
		Detail: "no new files matching bar.blocked_new_globs",
	}, []string{}, nil
}

func appendNumstatRatchetViolations(
	ctx context.Context,
	gctx *gitCheckContext,
	matcher *gitutil.BlockedGlobMatcher,
	diffRange string,
	stagedOnly bool,
	matchedGitPaths []string,
	errLabel string,
	isBinaryDeleted func(rel, key string) bool,
	seenRel map[string]bool,
	violations []RatchetNoGrowthViolation,
) ([]RatchetNoGrowthViolation, error) {
	entries, numErr := gitutil.DiffNumstat(ctx, gctx.gitToplevel, diffRange, stagedOnly, matchedGitPaths, gctx.caseInsensitive)
	if numErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to compute %s for ratchet_no_growth_globs: %s", errLabel, prescreens.RedactSecretsInText(numErr.Error())),
			Err: numErr,
		}
	}
	for _, ent := range entries {
		rel, inside := prescreens.ToRepoRel(ent.Path, gctx.repoSubpath, gctx.caseInsensitive)
		if !inside || rel == "" || rel == "." || !matcher.Match(rel) {
			continue
		}
		key := normBarPathKey(rel, gctx.caseInsensitive)
		if seenRel[key] {
			continue
		}
		seenRel[key] = true
		if ent.Binary {
			if isBinaryDeleted != nil && isBinaryDeleted(rel, key) {
				continue
			}
			violations = append(violations, RatchetNoGrowthViolation{
				Path:   rel,
				Binary: true,
			})
			continue
		}
		if net := ent.Added - ent.Deleted; net > 0 {
			violations = append(violations, RatchetNoGrowthViolation{
				Path:     rel,
				Added:    ent.Added,
				Deleted:  ent.Deleted,
				NetDelta: net,
			})
		}
	}
	return violations, nil
}

func collectUntrackedRatchetViolations(
	gctx *gitCheckContext,
	gitCache *gitContextCache,
	rootHandle *os.Root,
	matcher *gitutil.BlockedGlobMatcher,
	diffRange string,
	matchedRels []string,
	seenRel map[string]bool,
	violations []RatchetNoGrowthViolation,
) ([]RatchetNoGrowthViolation, error) {
	var extraRels []string
	if diffRange == "" {
		extraRels = matchedRels
	} else if !gitCache.fromResolvedGit || gitCache.hasWorktreeChanges {
		if porErr := ensurePorcelainCheckBarError(gitCache, gctx); porErr != nil {
			return nil, porErr
		}
		for _, item := range gitutil.PorcelainUntrackedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive) {
			if matcher.Match(item.Rel) {
				extraRels = append(extraRels, item.Rel)
			}
		}
	}
	for _, rel := range extraRels {
		key := normBarPathKey(rel, gctx.caseInsensitive)
		if seenRel[key] {
			continue
		}
		seenRel[key] = true

		content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, rel, gitutil.DefaultMaxUntrackedFileBytes)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			if errors.Is(readErr, fsutil.ErrInvalidUTF8) {
				violations = append(violations, RatchetNoGrowthViolation{
					Path:   rel,
					Binary: true,
				})
				continue
			}
			return nil, &CheckBarError{
				Msg: fmt.Sprintf(
					"unable to read %q for ratchet_no_growth_globs: %s",
					prescreens.RedactSecretsInText(rel),
					prescreens.RedactSecretsInText(readErr.Error()),
				),
				Err: readErr,
			}
		}
		if strings.ContainsRune(content, 0) {
			violations = append(violations, RatchetNoGrowthViolation{
				Path:   rel,
				Binary: true,
			})
			continue
		}
		if lines := countTextLines(content); lines > 0 {
			violations = append(violations, RatchetNoGrowthViolation{
				Path:     rel,
				Added:    lines,
				Deleted:  0,
				NetDelta: lines,
			})
		}
	}
	return violations, nil
}

func checkRatchetNoGrowthGlobs(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitCache *gitContextCache,
) (checks.CheckResult, []RatchetNoGrowthViolation, error) {
	ctx, skipRes, err := validateProjectGlobBarGate(ctx, cfg, "ratchet_no_growth_globs", cfg.Bar.RatchetNoGrowthGlobs)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if skipRes != nil {
		return *skipRes, []RatchetNoGrowthViolation{}, nil
	}

	matcher := gitutil.CompileBlockedStagedGlobs(cfg.Bar.RatchetNoGrowthGlobs)
	gctx, nonGitRes, err := resolveGitContextForBarGate(root, gitCache, "ratchet_no_growth_globs", false)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if nonGitRes != nil {
		return *nonGitRes, []RatchetNoGrowthViolation{}, nil
	}

	candidates, err := gitCache.collectGateCandidatePaths(gctx)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	matchedRels := make([]string, 0)
	for _, rel := range candidates {
		if matcher.Match(rel) {
			matchedRels = append(matchedRels, rel)
		}
	}
	if len(matchedRels) == 0 {
		return checks.CheckResult{
			Name:   "ratchet_no_growth_globs",
			Status: checks.StatusPass,
			Detail: "no files matching bar.ratchet_no_growth_globs changed",
		}, []RatchetNoGrowthViolation{}, nil
	}
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		return checks.CheckResult{}, nil, err
	}

	matchedGitPaths := filterGateTargetGitPaths(matchedRels, gctx.repoSubpath, nil)
	violations := make([]RatchetNoGrowthViolation, 0)
	seenRel := make(map[string]bool, len(matchedRels))

	if gitCache.stagedOnly {
		stagedNS, stagedErr := gitCache.stagedDiffNameStatusZ(gctx)
		if stagedErr != nil {
			return checks.CheckResult{}, nil, stagedErr
		}
		stagedDeleted := collectStagedDeletedKeys(stagedNS, gctx.repoSubpath, gctx.caseInsensitive)
		violations, err = appendNumstatRatchetViolations(
			ctx, gctx, matcher, "", true, matchedGitPaths, "staged numstat",
			func(_, key string) bool { return stagedDeleted[key] },
			seenRel, violations,
		)
		if err != nil {
			return checks.CheckResult{}, nil, err
		}
	} else {
		rootHandle, openErr := openRepoRoot(root)
		if openErr != nil {
			return checks.CheckResult{}, nil, openErr
		}
		defer rootHandle.Close()

		if gitCache.checkCommittedHead && gctx.diffBase != "" && gctx.headSHA != "" && gctx.diffBase != gctx.headSHA {
			committedNS, committedErr := gitCache.committedDiffNameStatusZ(gctx)
			if committedErr != nil {
				return checks.CheckResult{}, nil, committedErr
			}
			committedDeleted := collectStagedDeletedKeys(committedNS, gctx.repoSubpath, gctx.caseInsensitive)
			committedSeen := make(map[string]bool, len(matchedRels))
			violations, err = appendNumstatRatchetViolations(
				ctx, gctx, matcher, gctx.diffBase+".."+gctx.headSHA, false, matchedGitPaths, "committed numstat",
				func(_, key string) bool { return committedDeleted[key] },
				committedSeen, violations,
			)
			if err != nil {
				return checks.CheckResult{}, nil, err
			}
			// Seed seenRel only with paths that already violated in committed HEAD
			// so violations are deduplicated per path without masking working-tree
			// growth on paths that did not grow in HEAD.
			for _, v := range violations {
				seenRel[normBarPathKey(v.Path, gctx.caseInsensitive)] = true
			}
		}

		diffRange := gctx.diffBase
		if diffRange == "" {
			diffRange = gctx.headSHA
		}
		if diffRange != "" {
			violations, err = appendNumstatRatchetViolations(
				ctx, gctx, matcher, diffRange, false, matchedGitPaths, "numstat",
				func(rel, _ string) bool { return !workingTreePathExists(rootHandle, rel) },
				seenRel, violations,
			)
			if err != nil {
				return checks.CheckResult{}, nil, err
			}
		}

		// Account for untracked ("??") matching files (and working-tree files on unborn HEAD)
		// not covered by git diff --numstat.
		violations, err = collectUntrackedRatchetViolations(
			gctx, gitCache, rootHandle, matcher, diffRange, matchedRels, seenRel, violations,
		)
		if err != nil {
			return checks.CheckResult{}, nil, err
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		return violations[i].Path < violations[j].Path
	})

	if len(violations) > 0 {
		parts := make([]string, len(violations))
		for i, v := range violations {
			safePath := prescreens.RedactSecretsInText(v.Path)
			if v.Binary {
				parts[i] = fmt.Sprintf("%q (binary)", safePath)
			} else {
				parts[i] = fmt.Sprintf("%q (+%d/-%d, net +%d)", safePath, v.Added, v.Deleted, v.NetDelta)
			}
		}
		sample := strings.Join(parts, ", ")
		if allowProtected {
			return checks.CheckResult{
				Name:   "ratchet_no_growth_globs",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("ratchet no-growth file(s) grew (allowed via --allow-protected): %s", sample),
			}, violations, nil
		}
		return checks.CheckResult{
			Name:   "ratchet_no_growth_globs",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("ratchet no-growth file(s) grew: %s \u2014 reduce net lines or pass --allow-protected", sample),
		}, violations, nil
	}

	return checks.CheckResult{
		Name:   "ratchet_no_growth_globs",
		Status: checks.StatusPass,
		Detail: "no net line growth on bar.ratchet_no_growth_globs files",
	}, []RatchetNoGrowthViolation{}, nil
}

func runArchGuardrailBarGates(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	allowProtected bool,
	gitCache *gitContextCache,
) (blockedNewCheck, ratchetCheck checks.CheckResult, err error) {
	blockedNewCheck, _, err = checkBlockedNewGlobs(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, err
	}
	ratchetCheck, _, err = checkRatchetNoGrowthGlobs(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, err
	}
	return blockedNewCheck, ratchetCheck, nil
}

// CheckArchGuardrailBarGates evaluates the blocked_new_globs and
// ratchet_no_growth_globs Bar gates in a single pass sharing one gitContextCache.
func CheckArchGuardrailBarGates(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	baseRef *string,
) (blockedNewCheck, ratchetCheck checks.CheckResult, err error) {
	ctx, resolvedRoot, gitCache, err := prepareGitBarGate(ctx, root, cfg, baseRef)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, err
	}
	return runArchGuardrailBarGates(ctx, resolvedRoot, cfg, allowProtected, gitCache)
}

// CheckArchGuardrailBarGatesWithResolvedGit evaluates blocked_new_globs and
// ratchet_no_growth_globs using git state already resolved by the caller,
// running zero extra git subprocesses when no configured globs match.
func CheckArchGuardrailBarGatesWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitIn ResolvedGitInput,
) (blockedNewCheck, ratchetCheck checks.CheckResult, err error) {
	ctx, resolvedRoot, gitCache, err := prepareResolvedGitBarGate(ctx, root, cfg, gitIn, false)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, err
	}
	return runArchGuardrailBarGates(ctx, resolvedRoot, cfg, allowProtected, gitCache)
}
