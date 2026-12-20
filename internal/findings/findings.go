// Package findings implements pure-stdlib deterministic findings ledger management
// for `stewardkit findings {record,drop,complete,archive}` across single-file mode,
// per-branch directory mode, Project Mode, Global Mode (chat and external), and
// Excluded Mode.
package findings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
	"github.com/mitchell-abbott/stewardkit/internal/timeutil"
)

// MaxFindingsFileBytes caps reads of individual findings Markdown files (10 MiB).
const MaxFindingsFileBytes int64 = testparsers.MaxParserReadBytes

var (
	mergeCommitRE = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	nonSlugRE     = regexp.MustCompile(`[^A-Za-z0-9_-]+`)
	multiDashRE   = regexp.MustCompile(`-{2,}`)
	// h2RE mirrors Python's possessive `^##[ \t]++(.+)$`: requires at least one
	// space/tab after `##` followed by at least one non-space/tab character.
	h2RE = regexp.MustCompile(`^##[ \t]+([^ \t].*)$`)
	h1RE = regexp.MustCompile(`^#[ \t]+`)

	reservedBranchSlugs = buildReservedBranchSlugs()

	disallowedRecordStatuses = map[string]bool{
		"delete":  true,
		"deleted": true,
		"remove":  true,
		"removed": true,
	}

	placeholderFirstMarkers = map[string]bool{
		"":       true,
		"-":      true,
		"--":     true,
		"\u2014": true,
		"\u2013": true,
	}

	placeholderMarkers = map[string]bool{
		"":         true,
		"-":        true,
		"--":       true,
		"\u2014":   true,
		"\u2013":   true,
		"none":     true,
		"none yet": true,
	}

	archiveColGroups = [][]string{
		{"branch"},
		{"started"},
		{"completed", "merged"},
		{"merge commit", "commit", "sha"},
		{"summary", "notes"},
	}

	archiveGroupKeywords = buildArchiveGroupKeywords()

	// Package-private test hooks (nil in production).
	isSymlinkOrJunction = fsutil.IsSymlinkOrJunction
	detectGitBranchHook func(ctx context.Context, repoRoot string) string
)

func buildReservedBranchSlugs() map[string]bool {
	m := make(map[string]bool, len(nits.WindowsReservedStems)+2)
	m["readme"] = true
	m["archive"] = true
	for stem := range nits.WindowsReservedStems {
		m[stem] = true
	}
	return m
}

func buildArchiveGroupKeywords() []string {
	var out []string
	for _, group := range archiveColGroups {
		out = append(out, group...)
	}
	return out
}

// FindingsError represents an operational error raised during `stewardkit findings` commands.
type FindingsError struct {
	Msg string
	Err error
}

func (e *FindingsError) Error() string {
	return e.Msg
}

func (e *FindingsError) Unwrap() error {
	return e.Err
}

func newFindingsError(format string, args ...any) error {
	return &FindingsError{Msg: fmt.Sprintf(format, args...)}
}

func wrapFindingsError(err error, format string, args ...any) error {
	return &FindingsError{Msg: fmt.Sprintf(format, args...), Err: err}
}

func newConfigError(format string, args ...any) error {
	return &config.ConfigError{Msg: fmt.Sprintf(format, args...)}
}

func wrapConfigError(err error, format string, args ...any) error {
	return &config.ConfigError{Msg: fmt.Sprintf(format, args...), Err: err}
}

// FindingsActionResult is the structured result returned by RecordFinding,
// DropFinding, CompleteBranch, and ArchiveFindings.
type FindingsActionResult struct {
	Action           string `json:"action"`
	Mode             string `json:"mode"`
	StateMode        string `json:"state_mode"`
	StorageMode      string `json:"storage_mode"`
	File             string `json:"file"`
	ArchiveFile      string `json:"archive_file"`
	Branch           string `json:"branch"`
	FindingID        string `json:"finding_id"`
	Status           string `json:"status"`
	Timestamp        string `json:"timestamp"`
	CreatedFile      bool   `json:"created_file"`
	UpdatedExisting  bool   `json:"updated_existing"`
	ArchivedCount    int    `json:"archived_count"`
	Deleted          bool   `json:"deleted"`
	Written          bool   `json:"written"`
	DryRun           bool   `json:"dry_run"`
	RenderedMarkdown string `json:"rendered_markdown"`
	Detail           string `json:"detail"`
}

// RedactedCopy returns a non-mutating copy of FindingsActionResult with
// defense-in-depth secret redaction across every string field.
func (r *FindingsActionResult) RedactedCopy() FindingsActionResult {
	if r == nil {
		return FindingsActionResult{}
	}
	return FindingsActionResult{
		Action:           prescreens.RedactSecretsInText(r.Action),
		Mode:             prescreens.RedactSecretsInText(r.Mode),
		StateMode:        prescreens.RedactSecretsInText(r.StateMode),
		StorageMode:      prescreens.RedactSecretsInText(r.StorageMode),
		File:             prescreens.RedactSecretsInText(r.File),
		ArchiveFile:      prescreens.RedactSecretsInText(r.ArchiveFile),
		Branch:           prescreens.RedactSecretsInText(r.Branch),
		FindingID:        prescreens.RedactSecretsInText(r.FindingID),
		Status:           prescreens.RedactSecretsInText(r.Status),
		Timestamp:        prescreens.RedactSecretsInText(r.Timestamp),
		CreatedFile:      r.CreatedFile,
		UpdatedExisting:  r.UpdatedExisting,
		ArchivedCount:    r.ArchivedCount,
		Deleted:          r.Deleted,
		Written:          r.Written,
		DryRun:           r.DryRun,
		RenderedMarkdown: prescreens.RedactSecretsInText(r.RenderedMarkdown),
		Detail:           prescreens.RedactSecretsInText(r.Detail),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (r FindingsActionResult) MarshalJSON() ([]byte, error) {
	type alias FindingsActionResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

// RecordOptions configures RecordFinding.
type RecordOptions struct {
	FindingID    string
	Status       string
	Summary      string
	Triage       string
	Bar          string
	Branch       *string // nil -> auto-detect current git branch
	BranchStatus string  // non-empty -> update Current Branch status table
	Step         string  // non-empty -> insert timestamped step bullet
	DryRun       bool
	HomeDir      string
	Now          *time.Time // nil -> time.Now().UTC()
}

// DropOptions configures DropFinding.
type DropOptions struct {
	FindingID string
	Reason    string
	Summary   string
	Branch    *string // nil -> auto-detect current git branch
	DryRun    bool
	HomeDir   string
	Now       *time.Time // nil -> time.Now().UTC()
}

// CompleteOptions configures CompleteBranch.
type CompleteOptions struct {
	Summary     string
	Branch      *string // nil -> auto-detect current git branch
	MergeCommit string
	ClearActive bool
	Force       bool
	DryRun      bool
	HomeDir     string
	Now         *time.Time // nil -> time.Now().UTC()
}

// ArchiveOptions configures ArchiveFindings.
type ArchiveOptions struct {
	Branch     *string // nil -> auto-detect current git branch
	Delete     bool
	KeepRecent int
	DryRun     bool
	HomeDir    string
	Now        *time.Time // nil -> time.Now().UTC()
}

type mdSection struct {
	heading  string
	startIdx int
	endIdx   int
}

type mdTable struct {
	headerIdx     int
	sepIdx        int
	endIdx        int
	headerCells   []string
	sepCells      []string
	rows          [][]string
	malformedRows []string
}

type findingsContext struct {
	root            string
	cfg             *config.Config
	mode            string
	stateMode       string
	storageMode     string
	branch          string
	branchSlug      string
	containmentRoot string
	targetPath      string
	findingsDirAbs  string
	fileLabel       string
}

func sanitizeFindingsInput(value, fieldName string, required bool) (string, error) {
	cleaned, err := nits.SanitizeMDCellInput(value, fieldName, required)
	if err != nil {
		return "", wrapFindingsError(err, "%s", err.Error())
	}
	return cleaned, nil
}

// SlugifyBranchName converts a git branch name into a safe `<branch-slug>` filename stem.
func SlugifyBranchName(branch string) (string, error) {
	cleaned, err := sanitizeFindingsInput(branch, "branch", true)
	if err != nil {
		return "", err
	}
	slug := nonSlugRE.ReplaceAllString(strings.ToLower(cleaned), "-")
	slug = strings.Trim(multiDashRE.ReplaceAllString(slug, "-"), "-_")
	if slug == "" || reservedBranchSlugs[slug] || len(slug) > 120 {
		return "", newFindingsError(
			"branch name %q produces invalid or reserved findings slug %q",
			prescreens.RedactSecretsInText(branch),
			prescreens.RedactSecretsInText(slug),
		)
	}
	return slug, nil
}

func validateMergeCommit(sha string) (string, error) {
	cleaned, err := sanitizeFindingsInput(sha, "merge_commit", false)
	if err != nil {
		return "", err
	}
	if cleaned == "" {
		return "", nil
	}
	if !mergeCommitRE.MatchString(cleaned) {
		return "", newFindingsError(
			"invalid merge commit SHA %q: expected 7 to 64 hexadecimal characters",
			prescreens.RedactSecretsInText(sha),
		)
	}
	return cleaned, nil
}

func normalizeIDCell(cell string) string {
	text := strings.TrimSpace(cell)
	if strings.HasPrefix(text, "`") {
		lead := 0
		for lead < len(text) && text[lead] == '`' {
			lead++
		}
		fence := strings.Repeat("`", lead)
		if len(text) >= 2*lead && strings.HasSuffix(text, fence) {
			inner := text[lead : len(text)-lead]
			if len(inner) >= 2 && strings.HasPrefix(inner, " ") && strings.HasSuffix(inner, " ") && strings.TrimSpace(inner) != "" {
				inner = inner[1 : len(inner)-1]
			}
			text = strings.TrimSpace(inner)
		}
	}
	return nits.UnescapeMDTablePipes(text)
}

func isPlaceholderRow(cells []string) bool {
	if len(cells) == 0 {
		return true
	}
	first := strings.ToLower(normalizeIDCell(cells[0]))
	if !placeholderFirstMarkers[first] {
		return false
	}
	for _, c := range cells {
		if !placeholderMarkers[strings.ToLower(normalizeIDCell(c))] {
			return false
		}
	}
	return true
}

func isFenceClose(rawLine, inFencePrefix string) bool {
	strippedLead := strings.TrimLeft(rawLine, " ")
	indent := len(rawLine) - len(strippedLead)
	return indent <= 3 &&
		strings.HasPrefix(strippedLead, inFencePrefix) &&
		strings.TrimSpace(strings.TrimLeft(strippedLead, inFencePrefix[:1])) == ""
}

func findSections(lines []string) []mdSection {
	type secStart struct {
		heading  string
		startIdx int
	}
	var starts []secStart
	inFencePrefix := ""
	total := len(lines)

	for idx, rawLine := range lines {
		if inFencePrefix != "" {
			if isFenceClose(rawLine, inFencePrefix) {
				inFencePrefix = ""
			}
			continue
		}

		if fenceSeq, _, ok := nits.MatchFenceOpen(rawLine); ok {
			inFencePrefix = fenceSeq
			continue
		}

		if m2 := h2RE.FindStringSubmatch(rawLine); len(m2) == 2 {
			heading := strings.TrimSpace(m2[1])
			if heading != "" {
				starts = append(starts, secStart{heading: heading, startIdx: idx})
			}
		} else if idx > 0 && h1RE.MatchString(rawLine) && len(starts) > 0 {
			starts = append(starts, secStart{heading: "", startIdx: idx})
		}
	}

	sections := make([]mdSection, 0, len(starts))
	for pos, s := range starts {
		if s.heading == "" {
			continue
		}
		endIdx := total
		if pos+1 < len(starts) {
			endIdx = starts[pos+1].startIdx
		}
		sections = append(sections, mdSection{
			heading:  s.heading,
			startIdx: s.startIdx,
			endIdx:   endIdx,
		})
	}
	return sections
}

func isNewTableHeaderAt(lines []string, rowIdx, limit int, cells []string) bool {
	if len(cells) < 2 || rowIdx+1 >= limit {
		return false
	}
	nextSep, ok := nits.SplitMDTableRow(lines[rowIdx+1])
	return ok && len(nextSep) == len(cells) && nits.IsSeparatorRow(nextSep)
}

func formatMalformedTableRow(lineNum, expectedCols int, cells []string, rowOK bool) string {
	if !rowOK {
		return fmt.Sprintf("line %d: malformed table row (missing closing '|')", lineNum)
	}
	return fmt.Sprintf("line %d: expected %d columns, got %d", lineNum, expectedCols, len(cells))
}

func scanTablesInRange(lines []string, start, end int, firstOnly bool, match func(hdr []string) bool) []*mdTable {
	inFencePrefix := ""
	limit := min(end, len(lines))
	var tables []*mdTable
	for idx := max(0, start); idx < limit-1; idx++ {
		rawLine := lines[idx]
		if inFencePrefix != "" {
			if isFenceClose(rawLine, inFencePrefix) {
				inFencePrefix = ""
			}
			continue
		}

		if fenceSeq, _, ok := nits.MatchFenceOpen(rawLine); ok {
			inFencePrefix = fenceSeq
			continue
		}

		hdr, ok := nits.SplitMDTableRow(rawLine)
		if !ok || len(hdr) < 2 {
			continue
		}
		sep, ok := nits.SplitMDTableRow(lines[idx+1])
		if !ok || len(sep) != len(hdr) || !nits.IsSeparatorRow(sep) {
			continue
		}

		rows := make([][]string, 0)
		var malformed []string
		rowIdx := idx + 2
		for rowIdx < limit {
			rawRow := lines[rowIdx]
			cells, rowOK := nits.SplitMDTableRow(rawRow)
			if rowOK && len(cells) == len(hdr) {
				rows = append(rows, cells)
				rowIdx++
				continue
			}
			if !strings.HasPrefix(strings.TrimSpace(rawRow), "|") {
				break
			}
			if rowOK && isNewTableHeaderAt(lines, rowIdx, limit, cells) {
				break
			}
			malformed = append(malformed, formatMalformedTableRow(rowIdx+1, len(hdr), cells, rowOK))
			rowIdx++
		}

		if match == nil || match(hdr) {
			tables = append(tables, &mdTable{
				headerIdx:     idx,
				sepIdx:        idx + 1,
				endIdx:        rowIdx,
				headerCells:   hdr,
				sepCells:      sep,
				rows:          rows,
				malformedRows: malformed,
			})
			if firstOnly {
				return tables
			}
		}
		idx = rowIdx - 1
	}
	return tables
}

func findTableInRange(lines []string, start, end int) *mdTable {
	tables := scanTablesInRange(lines, start, end, true, nil)
	if len(tables) == 0 {
		return nil
	}
	return tables[0]
}

func replaceTableRows(lines []string, table *mdTable, newRows [][]string) []string {
	out := make([]string, 0, table.sepIdx+1+len(newRows)+(len(lines)-table.endIdx))
	out = append(out, lines[:table.sepIdx+1]...)
	for _, r := range newRows {
		out = append(out, nits.FormatMDTableRow(r))
	}
	out = append(out, lines[table.endIdx:]...)
	return out
}

func renderLines(lines []string) string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	if end == 0 {
		return ""
	}
	return strings.Join(lines[:end], "\n") + "\n"
}

func renderPerBranchScaffold(branchName, defaultBranch string) string {
	branchCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(branchName))
	defaultCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(defaultBranch))
	return "# Sweep Log: " + branchCell + "\n\n" +
		"| Branch | Status | Notes |\n" +
		"| --- | --- | --- |\n" +
		"| " + branchCell + " | In progress | Target: " + defaultCell + " |\n\n" +
		"## Kept Findings\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| \u2014 | \u2014 | None yet |\n\n" +
		"## Dropped Findings\n\n" +
		"| ID | Status | Reason |\n" +
		"| --- | --- | --- |\n" +
		"| \u2014 | \u2014 | None yet |\n\n" +
		"## Follow-Ups\n\n" +
		"- None yet.\n"
}

func renderSingleFileScaffold(cfg *config.Config, branchName string) string {
	base := templates.RenderFindingsScaffold(cfg)
	if branchName != "" {
		branchCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(branchName))
		base = strings.Replace(base, "`<active-branch>`", branchCell, 1)
	}
	return base
}

func detectGitBranch(ctx context.Context, repoRoot string) string {
	if detectGitBranchHook != nil {
		return detectGitBranchHook(ctx, repoRoot)
	}
	return nits.DetectCurrentGitBranch(ctx, repoRoot)
}

func assertContainedNoSymlinks(target, containmentRoot string) (string, error) {
	contained, err := fsutil.VerifyContainedNoSymlinks(containmentRoot, target, isSymlinkOrJunction)
	if err != nil {
		return "", wrapConfigError(err, "%v", err)
	}
	return contained, nil
}

func relToPosix(root, target string) string {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return filepath.ToSlash(target)
	}
	return filepath.ToSlash(rel)
}

func equalCleanPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveFindingsContext(
	ctx context.Context,
	repoRoot string,
	branch *string,
	homeDir string,
	requireBranch bool,
) (*findingsContext, error) {
	root, err := nits.ResolveExistingRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	resolved, err := config.ResolveWithSources(ctx, root, config.LoadOptions{HomeDir: homeDir})
	if err != nil {
		return nil, err
	}
	cfg := resolved.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, newFindingsError("repository is excluded from stewardkit (projectless.exclude_paths)")
	}

	var rawBranch string
	if branch == nil {
		rawBranch = detectGitBranch(ctx, root)
	} else {
		rawBranch = *branch
	}
	effectiveBranch, err := sanitizeFindingsInput(rawBranch, "branch", false)
	if err != nil {
		return nil, err
	}

	if cfg.Mode == config.ModeGlobal {
		stateMode := cfg.Projectless.StateMode
		if requireBranch && effectiveBranch == "" {
			return nil, newFindingsError("unable to determine active branch; pass --branch explicitly")
		}
		if stateMode == "chat" {
			return &findingsContext{
				root:            root,
				cfg:             cfg,
				mode:            config.ModeGlobal,
				stateMode:       "chat",
				storageMode:     "chat",
				branch:          effectiveBranch,
				containmentRoot: root,
			}, nil
		}
		resolveOpts := config.ResolveOptions{HomeDir: homeDir}
		stateBase, err := config.ExternalStateBase(resolveOpts)
		if err != nil {
			return nil, err
		}
		extRoot, err := config.ExternalStateDir(root, resolveOpts)
		if err != nil {
			return nil, err
		}
		targetPath, err := nits.AssertContainedMaybeUncreated(filepath.Join(extRoot, "findings.md"), extRoot, stateBase)
		if err != nil {
			return nil, wrapFindingsError(err, "%s", err.Error())
		}
		if info, statErr := os.Stat(targetPath); statErr == nil && info.IsDir() {
			return nil, newFindingsError("external findings path is a directory, not a file: %s", targetPath)
		}
		return &findingsContext{
			root:            root,
			cfg:             cfg,
			mode:            config.ModeGlobal,
			stateMode:       "external",
			storageMode:     "single_file",
			branch:          effectiveBranch,
			containmentRoot: stateBase,
			targetPath:      targetPath,
			fileLabel:       targetPath,
		}, nil
	}

	// Project Mode
	if cfg.Docs.Findings == "" {
		return nil, newFindingsError("docs.findings is disabled in .stewardkit.toml")
	}

	relFindings, err := config.ValidateRelPath(cfg.Docs.Findings, "docs.findings", false)
	if err != nil {
		return nil, err
	}
	absFindings, err := assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relFindings)), root)
	if err != nil {
		return nil, err
	}

	absInfo, absStatErr := os.Stat(absFindings)
	absExists := absStatErr == nil
	isSingleFile := strings.HasSuffix(strings.ToLower(relFindings), ".md") ||
		(absExists && absInfo.Mode().IsRegular())
	if isSingleFile {
		if absExists && absInfo.IsDir() {
			return nil, newFindingsError("docs.findings path is a directory, not a file: %s", relFindings)
		}
		if requireBranch && effectiveBranch == "" {
			return nil, newFindingsError("unable to determine active branch; pass --branch explicitly")
		}
		return &findingsContext{
			root:            root,
			cfg:             cfg,
			mode:            config.ModeProject,
			storageMode:     "single_file",
			branch:          effectiveBranch,
			containmentRoot: root,
			targetPath:      absFindings,
			fileLabel:       relToPosix(root, absFindings),
		}, nil
	}

	// Per-branch directory mode
	if absExists && !absInfo.IsDir() {
		return nil, newFindingsError("docs.findings directory path is not a directory: %s", relFindings)
	}
	if effectiveBranch == "" {
		return nil, newFindingsError(
			"unable to determine active branch for per-branch findings directory; pass --branch explicitly",
		)
	}
	slug, err := SlugifyBranchName(effectiveBranch)
	if err != nil {
		return nil, err
	}
	targetPath, err := assertContainedNoSymlinks(filepath.Join(absFindings, slug+".md"), root)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Base(targetPath), "readme.md") {
		return nil, newFindingsError("refusing to target README.md as a branch findings file")
	}
	if info, statErr := os.Stat(targetPath); statErr == nil && info.IsDir() {
		return nil, newFindingsError("branch findings target is a directory: %s", targetPath)
	}
	return &findingsContext{
		root:            root,
		cfg:             cfg,
		mode:            config.ModeProject,
		storageMode:     "per_branch_dir",
		branch:          effectiveBranch,
		branchSlug:      slug,
		containmentRoot: root,
		targetPath:      targetPath,
		findingsDirAbs:  absFindings,
		fileLabel:       relToPosix(root, targetPath),
	}, nil
}

func readRegularFileContained(targetPath, containmentRoot, fileLabel string, useFindingsForContainment bool) (string, error) {
	isLink, linkErr := isSymlinkOrJunction(targetPath)
	if linkErr != nil {
		return "", wrapWriteErr(linkErr, useFindingsForContainment)
	}
	if isLink {
		err := fmt.Errorf("%w: refusing to read or modify symlink or junction: %s", fsutil.ErrSymlinkOrJunction, targetPath)
		return "", wrapWriteErr(err, useFindingsForContainment)
	}
	text, err := fsutil.ReadRegularUTF8InRoot(containmentRoot, targetPath, MaxFindingsFileBytes)
	if err != nil {
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
			return "", wrapWriteErr(err, useFindingsForContainment)
		}
		return "", wrapFindingsError(err, "unable to read findings file %s: %v", fileLabel, err)
	}
	return text, nil
}

func readExistingOrScaffold(fctx *findingsContext) ([]string, bool, error) {
	useFindingsErr := fctx.mode == config.ModeGlobal
	isLink, linkErr := isSymlinkOrJunction(fctx.targetPath)
	if linkErr != nil {
		return nil, false, wrapWriteErr(linkErr, useFindingsErr)
	}
	if isLink {
		err := fmt.Errorf("%w: refusing to read or modify symlink or junction: %s", fsutil.ErrSymlinkOrJunction, fctx.targetPath)
		return nil, false, wrapWriteErr(err, useFindingsErr)
	}

	if _, statErr := os.Stat(fctx.targetPath); statErr == nil {
		text, err := readRegularFileContained(fctx.targetPath, fctx.containmentRoot, fctx.fileLabel, useFindingsErr)
		if err != nil {
			return nil, false, err
		}
		return nits.SplitLFLines(text), false, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, false, wrapFindingsError(statErr, "unable to read findings file %s: %v", fctx.fileLabel, statErr)
	}

	var scaffold string
	if fctx.storageMode == "per_branch_dir" {
		scaffold = renderPerBranchScaffold(fctx.branch, fctx.cfg.Git.DefaultBranch)
	} else {
		scaffold = renderSingleFileScaffold(fctx.cfg, fctx.branch)
	}
	return nits.SplitLFLines(scaffold), true, nil
}

func wrapWriteErr(err error, useFindingsErr bool) error {
	return nits.WrapWriteError[*FindingsError](err, useFindingsErr, func(e error) error {
		return wrapFindingsError(e, "%v", e)
	})
}

func writeContainedFile(targetPath, containmentRoot, text string, useFindingsErr bool) error {
	if err := nits.WriteContainedMarkdownFile(targetPath, containmentRoot, text, true, isSymlinkOrJunction); err != nil {
		return wrapWriteErr(err, useFindingsErr)
	}
	return nil
}

func removeContainedFile(targetPath, containmentRoot string) error {
	verified, err := assertContainedNoSymlinks(targetPath, containmentRoot)
	if err != nil {
		return err
	}
	isLink, linkErr := isSymlinkOrJunction(verified)
	if linkErr != nil {
		return wrapConfigError(linkErr, "unable to inspect path %s: %v", verified, linkErr)
	}
	if isLink {
		return wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to delete symlink or junction: %s", verified)
	}

	rootResolved, err := fsutil.ResolveDirStrictCycles(containmentRoot)
	if err != nil {
		return wrapConfigError(err, "unable to resolve containment root %s: %v", containmentRoot, err)
	}
	rel, err := filepath.Rel(rootResolved, verified)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return wrapConfigError(fsutil.ErrPathEscapesRoot, "path %s escapes root %s", verified, rootResolved)
	}
	relSlash := filepath.ToSlash(rel)

	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return wrapConfigError(err, "unable to open root %s: %v", rootResolved, err)
	}
	defer rootHandle.Close()

	info, err := rootHandle.Lstat(relSlash)
	if err != nil {
		return wrapFindingsError(err, "unable to remove findings file %s: %v", verified, err)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) {
		return wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to delete symlink or junction: %s", verified)
	}
	if !info.Mode().IsRegular() {
		return wrapConfigError(fsutil.ErrNotRegularFile, "refusing to delete non-regular findings path: %s", verified)
	}
	if err := rootHandle.Remove(relSlash); err != nil {
		return wrapFindingsError(err, "unable to remove findings file %s: %v", verified, err)
	}
	return nil
}

func findSectionByKeywords(sections []mdSection, keywords []string) *mdSection {
	for i := range sections {
		lower := strings.ToLower(sections[i].heading)
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				return &sections[i]
			}
		}
	}
	return nil
}

func colIndex(headers []string, names []string) int {
	lowered := make([]string, len(headers))
	for i, h := range headers {
		lowered[i] = strings.ToLower(strings.TrimSpace(h))
	}
	for _, exact := range names {
		for idx, col := range lowered {
			if col == exact {
				return idx
			}
		}
	}
	for _, prefix := range names {
		for idx, col := range lowered {
			if strings.HasPrefix(col, prefix) {
				return idx
			}
		}
	}
	return -1
}

func updateBranchStatusTable(
	lines []string,
	storageMode string,
	branch string,
	statusText string,
	notesText *string,
	startedText *string,
) ([]string, string) {
	sections := findSections(lines)
	var table *mdTable
	if storageMode == "per_branch_dir" {
		firstEnd := len(lines)
		if len(sections) > 0 {
			firstEnd = sections[0].startIdx
		}
		table = findTableInRange(lines, 0, firstEnd)
	}
	if table == nil {
		if branchSec := findSectionByKeywords(sections, []string{"current branch"}); branchSec != nil {
			table = findTableInRange(lines, branchSec.startIdx+1, branchSec.endIdx)
		}
	}
	if table == nil {
		return lines, "\u2014"
	}

	branchCol := colIndex(table.headerCells, []string{"branch"})
	startedCol := colIndex(table.headerCells, []string{"started"})
	statusCol := colIndex(table.headerCells, []string{"status"})
	notesCol := colIndex(table.headerCells, []string{"notes", "next gate", "summary"})

	startedVal := "\u2014"
	width := len(table.headerCells)
	rows := make([][]string, len(table.rows))
	for i, r := range table.rows {
		rowCopy := make([]string, len(r))
		copy(rowCopy, r)
		rows[i] = rowCopy
	}
	if len(rows) == 0 {
		emptyRow := make([]string, width)
		for i := range emptyRow {
			emptyRow[i] = "\u2014"
		}
		rows = [][]string{emptyRow}
	}
	row := rows[0]

	if startedCol >= 0 {
		priorBranch := ""
		if branchCol >= 0 {
			priorBranch = normalizeIDCell(row[branchCol])
		}
		isPriorPlaceholder := priorBranch == "" ||
			placeholderMarkers[strings.ToLower(priorBranch)] ||
			(strings.HasPrefix(priorBranch, "<") && strings.HasSuffix(priorBranch, ">"))
		sameBranch := branchCol >= 0 && branch != "" && !isPriorPlaceholder && priorBranch == branch

		rawStarted := strings.TrimSpace(row[startedCol])
		hasRealStarted := rawStarted != "" &&
			!placeholderMarkers[strings.ToLower(rawStarted)] &&
			!(strings.HasPrefix(rawStarted, "<") && strings.HasSuffix(rawStarted, ">"))

		switch {
		case sameBranch && hasRealStarted:
			startedVal = rawStarted
		case branch == "" && hasRealStarted:
			startedVal = rawStarted
		case startedText != nil:
			escapedStarted := nits.EscapeMDTablePipes(*startedText)
			row[startedCol] = escapedStarted
			startedVal = escapedStarted
		default:
			row[startedCol] = "\u2014"
			startedVal = "\u2014"
		}
	}

	if branchCol >= 0 && branch != "" {
		row[branchCol] = nits.FormatMDInlineCode(nits.EscapeMDTablePipes(branch))
	}
	if statusCol >= 0 {
		row[statusCol] = nits.EscapeMDTablePipes(statusText)
	}
	if notesCol >= 0 && notesText != nil {
		row[notesCol] = nits.EscapeMDTablePipes(*notesText)
	}

	rows[0] = row
	return replaceTableRows(lines, table, rows), startedVal
}

func insertStepBullet(lines []string, section *mdSection, bulletLine string) []string {
	table := findTableInRange(lines, section.startIdx+1, section.endIdx)
	searchEnd := section.endIdx
	if table != nil {
		searchEnd = table.headerIdx
	}

	lastBulletIdx := -1
	for idx := section.startIdx + 1; idx < searchEnd; idx++ {
		if strings.HasPrefix(lines[idx], "- ") {
			lastBulletIdx = idx
		}
	}

	if lastBulletIdx >= 0 {
		insertAt := lastBulletIdx + 1
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:insertAt]...)
		out = append(out, bulletLine)
		out = append(out, lines[insertAt:]...)
		return out
	}

	insertAt := section.startIdx + 1
	for insertAt < searchEnd && strings.TrimSpace(lines[insertAt]) == "" {
		insertAt++
	}
	before := lines[:section.startIdx+1]
	after := lines[insertAt:]
	out := make([]string, 0, len(before)+len(after)+3)
	out = append(out, before...)
	out = append(out, "", bulletLine)
	if len(after) > 0 && strings.TrimSpace(after[0]) != "" {
		out = append(out, "")
	}
	out = append(out, after...)
	return out
}

func buildFindingRow(
	headers []string,
	idCell string,
	statusCell string,
	summaryCell string,
	triageCell string,
	barCell string,
	existingRow []string,
	triageProvided bool,
	barProvided bool,
) []string {
	idCol := colIndex(headers, []string{"id"})
	triageCol := colIndex(headers, []string{"triage"})
	barCol := colIndex(headers, []string{"bar"})
	statusCol := colIndex(headers, []string{"status"})
	summaryCol := colIndex(headers, []string{"summary", "reason", "notes"})

	row := make([]string, len(headers))
	if existingRow != nil {
		copy(row, existingRow)
	} else {
		for i := range row {
			row[i] = "\u2014"
		}
	}

	if idCol >= 0 {
		row[idCol] = idCell
	}
	if triageCol >= 0 {
		if existingRow == nil || triageProvided {
			row[triageCol] = triageCell
		}
	}
	if barCol >= 0 {
		if existingRow == nil || barProvided {
			row[barCol] = barCell
		}
	}
	if statusCol >= 0 {
		row[statusCol] = statusCell
	}
	if summaryCol >= 0 {
		row[summaryCol] = summaryCell
	}
	return row
}

func effectiveNow(now *time.Time) time.Time {
	if now != nil {
		return *now
	}
	return time.Now().UTC()
}

func formatTimestampForCfg(cfg *config.Config, now *time.Time) (string, error) {
	ts, err := timeutil.FormatTimestamp(effectiveNow(now), cfg.Docs.Timezone, cfg.Docs.ClockFormat)
	if err != nil {
		return "", wrapConfigError(err, "%v", err)
	}
	return ts, nil
}

type findingsFieldSpec struct {
	dst      *string
	value    string
	name     string
	required bool
}

func sanitizeFindingsFields(fields ...findingsFieldSpec) error {
	for _, f := range fields {
		cleaned, err := sanitizeFindingsInput(f.value, f.name, f.required)
		if err != nil {
			return err
		}
		*f.dst = cleaned
	}
	return nil
}

func prepareFindingsMutation(
	ctx context.Context,
	repoRoot string,
	branch *string,
	homeDir string,
	now *time.Time,
	requireBranch bool,
) (*findingsContext, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fctx, err := resolveFindingsContext(ctx, repoRoot, branch, homeDir, requireBranch)
	if err != nil {
		return nil, "", err
	}
	timestamp, err := formatTimestampForCfg(fctx.cfg, now)
	if err != nil {
		return nil, "", err
	}
	return fctx, timestamp, nil
}

func persistFindingsLines(fctx *findingsContext, lines []string, dryRun bool) (bool, error) {
	if dryRun {
		return false, nil
	}
	useFindingsErr := fctx.mode == config.ModeGlobal
	if err := writeContainedFile(fctx.targetPath, fctx.containmentRoot, renderLines(lines), useFindingsErr); err != nil {
		return false, err
	}
	return true, nil
}

func appendMarkdownTableSection(lines []string, heading, headerLine, sepLine, rowLine string) []string {
	out := make([]string, 0, len(lines)+6)
	out = append(out, lines...)
	if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
		out = append(out, "")
	}
	return append(out, heading, "", headerLine, sepLine, rowLine)
}

func persistAndBuildActionResult(fctx *findingsContext, lines []string, dryRun bool, res FindingsActionResult) (*FindingsActionResult, error) {
	written, err := persistFindingsLines(fctx, lines, dryRun)
	if err != nil {
		return nil, err
	}
	res.Mode = fctx.mode
	res.StateMode = fctx.stateMode
	res.StorageMode = fctx.storageMode
	res.File = fctx.fileLabel
	res.Branch = fctx.branch
	res.Written = written
	res.DryRun = dryRun
	return &res, nil
}

// RecordFinding records or updates a finding row in the configured findings log
// without ever deleting rows.
func RecordFinding(ctx context.Context, repoRoot string, opts RecordOptions) (*FindingsActionResult, error) {
	var cleanID, cleanStatus, cleanSummary, cleanTriage, cleanBar, cleanBranchStatus, cleanStep string
	if err := sanitizeFindingsFields(
		findingsFieldSpec{&cleanID, opts.FindingID, "id", true},
		findingsFieldSpec{&cleanStatus, opts.Status, "status", true},
	); err != nil {
		return nil, err
	}
	normStatus := strings.ToLower(strings.TrimSpace(strings.Trim(cleanStatus, "`")))
	if disallowedRecordStatuses[normStatus] {
		return nil, newFindingsError(
			"findings rows are never deleted; use `stewardkit findings drop --reason ...` to mark a finding Dropped",
		)
	}
	if err := sanitizeFindingsFields(
		findingsFieldSpec{&cleanSummary, opts.Summary, "summary", true},
		findingsFieldSpec{&cleanTriage, opts.Triage, "triage", false},
		findingsFieldSpec{&cleanBar, opts.Bar, "bar", false},
		findingsFieldSpec{&cleanBranchStatus, opts.BranchStatus, "branch_status", false},
		findingsFieldSpec{&cleanStep, opts.Step, "step", false},
	); err != nil {
		return nil, err
	}

	fctx, timestamp, err := prepareFindingsMutation(ctx, repoRoot, opts.Branch, opts.HomeDir, opts.Now, false)
	if err != nil {
		return nil, err
	}

	idCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(cleanID))
	statusCell := nits.EscapeMDTablePipes(cleanStatus)
	summaryCell := nits.EscapeMDTablePipes(cleanSummary)
	triageVal := cleanTriage
	if triageVal == "" {
		triageVal = "Keep"
	}
	triageCell := nits.EscapeMDTablePipes(triageVal)
	barVal := cleanBar
	if barVal == "" {
		barVal = "\u2014"
	}
	barCell := nits.EscapeMDTablePipes(barVal)

	stepBullet := ""
	if cleanStep != "" {
		stepBullet = fmt.Sprintf("- **%s (%s):** %s", cleanStep, timestamp, cleanSummary)
	}

	if fctx.storageMode == "chat" {
		var rowMD string
		if cleanTriage != "" || cleanBar != "" {
			rowMD = nits.FormatMDTableRow([]string{idCell, triageCell, barCell, statusCell, summaryCell})
		} else {
			rowMD = nits.FormatMDTableRow([]string{idCell, statusCell, summaryCell})
		}
		var snippetLines []string
		if cleanBranchStatus != "" {
			snippetLines = append(snippetLines, fmt.Sprintf("Branch status: %s (%s)", cleanBranchStatus, timestamp))
		}
		if stepBullet != "" {
			snippetLines = append(snippetLines, stepBullet)
		}
		snippetLines = append(snippetLines, rowMD)
		return &FindingsActionResult{
			Action:           "record",
			Mode:             fctx.mode,
			StateMode:        fctx.stateMode,
			StorageMode:      fctx.storageMode,
			File:             "",
			Branch:           fctx.branch,
			FindingID:        cleanID,
			Status:           cleanStatus,
			Timestamp:        timestamp,
			Written:          false,
			DryRun:           opts.DryRun,
			RenderedMarkdown: strings.Join(snippetLines, "\n"),
			Detail:           fmt.Sprintf("rendered finding %s for chat output", cleanID),
		}, nil
	}

	lines, createdFile, err := readExistingOrScaffold(fctx)
	if err != nil {
		return nil, err
	}
	if cleanBranchStatus != "" {
		tsCopy := timestamp
		lines, _ = updateBranchStatusTable(lines, fctx.storageMode, fctx.branch, cleanBranchStatus, nil, &tsCopy)
	}

	sections := findSections(lines)
	keptSec := findSectionByKeywords(sections, []string{"kept findings", "active branch"})
	var table *mdTable
	if keptSec != nil {
		table = findTableInRange(lines, keptSec.startIdx+1, keptSec.endIdx)
	}

	updatedExisting := false
	renderedRow := ""

	if table != nil && colIndex(table.headerCells, []string{"id"}) >= 0 {
		idCol := colIndex(table.headerCells, []string{"id"})
		newRows := make([][]string, 0, len(table.rows)+1)
		for _, existing := range table.rows {
			if normalizeIDCell(existing[idCol]) == cleanID {
				updatedRow := buildFindingRow(
					table.headerCells,
					idCell,
					statusCell,
					summaryCell,
					triageCell,
					barCell,
					existing,
					cleanTriage != "",
					cleanBar != "",
				)
				newRows = append(newRows, updatedRow)
				renderedRow = nits.FormatMDTableRow(updatedRow)
				updatedExisting = true
			} else {
				newRows = append(newRows, existing)
			}
		}
		if !updatedExisting {
			filtered := make([][]string, 0, len(newRows)+1)
			for _, r := range newRows {
				if !isPlaceholderRow(r) {
					filtered = append(filtered, r)
				}
			}
			appended := buildFindingRow(
				table.headerCells,
				idCell,
				statusCell,
				summaryCell,
				triageCell,
				barCell,
				nil,
				false,
				false,
			)
			filtered = append(filtered, appended)
			renderedRow = nits.FormatMDTableRow(appended)
			newRows = filtered
		}
		lines = replaceTableRows(lines, table, newRows)
	} else {
		var hdrLine, sepLine string
		if cleanTriage != "" || cleanBar != "" {
			hdrLine = "| ID | Triage | Bar | Status | Summary |"
			sepLine = "| --- | --- | --- | --- | --- |"
			renderedRow = nits.FormatMDTableRow([]string{idCell, triageCell, barCell, statusCell, summaryCell})
		} else {
			hdrLine = "| ID | Status | Summary |"
			sepLine = "| --- | --- | --- |"
			renderedRow = nits.FormatMDTableRow([]string{idCell, statusCell, summaryCell})
		}
		if keptSec != nil {
			insertAt := keptSec.endIdx
			for insertAt > keptSec.startIdx+1 && strings.TrimSpace(lines[insertAt-1]) == "" {
				insertAt--
			}
			out := make([]string, 0, len(lines)+5)
			out = append(out, lines[:insertAt]...)
			out = append(out, "", hdrLine, sepLine, renderedRow, "")
			out = append(out, lines[insertAt:]...)
			lines = out
		} else {
			lines = appendMarkdownTableSection(lines, "## Kept Findings", hdrLine, sepLine, renderedRow)
		}
	}

	if stepBullet != "" {
		sectionsAfter := findSections(lines)
		if keptAfter := findSectionByKeywords(sectionsAfter, []string{"kept findings", "active branch"}); keptAfter != nil {
			lines = insertStepBullet(lines, keptAfter, stepBullet)
		}
	}

	verb := "recorded"
	if updatedExisting {
		verb = "updated"
	}
	return persistAndBuildActionResult(fctx, lines, opts.DryRun, FindingsActionResult{
		Action:           "record",
		FindingID:        cleanID,
		Status:           cleanStatus,
		Timestamp:        timestamp,
		CreatedFile:      createdFile,
		UpdatedExisting:  updatedExisting,
		RenderedMarkdown: renderedRow,
		Detail:           fmt.Sprintf("%s finding %s (%s)", verb, cleanID, cleanStatus),
	})
}

// DropFinding marks a finding `Dropped` with a mandatory reason and timestamp
// (never deletes rows).
func DropFinding(ctx context.Context, repoRoot string, opts DropOptions) (*FindingsActionResult, error) {
	var cleanID, cleanReason, cleanSummary string
	if err := sanitizeFindingsFields(
		findingsFieldSpec{&cleanID, opts.FindingID, "id", true},
		findingsFieldSpec{&cleanReason, opts.Reason, "reason", true},
		findingsFieldSpec{&cleanSummary, opts.Summary, "summary", false},
	); err != nil {
		return nil, err
	}

	fctx, timestamp, err := prepareFindingsMutation(ctx, repoRoot, opts.Branch, opts.HomeDir, opts.Now, false)
	if err != nil {
		return nil, err
	}

	idCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(cleanID))
	var droppedDetail string
	if cleanSummary != "" {
		droppedDetail = fmt.Sprintf("%s \u2014 Dropped: %s (%s)", cleanSummary, cleanReason, timestamp)
	} else {
		droppedDetail = fmt.Sprintf("%s (%s)", cleanReason, timestamp)
	}
	droppedDetailCell := nits.EscapeMDTablePipes(droppedDetail)

	if fctx.storageMode == "chat" {
		rowMD := nits.FormatMDTableRow([]string{idCell, "Dropped", droppedDetailCell})
		return &FindingsActionResult{
			Action:           "drop",
			Mode:             fctx.mode,
			StateMode:        fctx.stateMode,
			StorageMode:      fctx.storageMode,
			File:             "",
			Branch:           fctx.branch,
			FindingID:        cleanID,
			Status:           "Dropped",
			Timestamp:        timestamp,
			Written:          false,
			DryRun:           opts.DryRun,
			RenderedMarkdown: rowMD,
			Detail:           fmt.Sprintf("rendered Dropped finding %s for chat output", cleanID),
		}, nil
	}

	lines, createdFile, err := readExistingOrScaffold(fctx)
	if err != nil {
		return nil, err
	}
	sections := findSections(lines)
	keptSec := findSectionByKeywords(sections, []string{"kept findings", "active branch"})
	droppedSec := findSectionByKeywords(sections, []string{"dropped findings"})

	var keptTable, droppedTable *mdTable
	if keptSec != nil {
		keptTable = findTableInRange(lines, keptSec.startIdx+1, keptSec.endIdx)
	}
	if droppedSec != nil {
		droppedTable = findTableInRange(lines, droppedSec.startIdx+1, droppedSec.endIdx)
	}

	updatedExisting := false
	renderedRow := ""

	// 1. Update matching row in place if already present in Kept Findings or Dropped Findings.
	for _, candidateTable := range []*mdTable{keptTable, droppedTable} {
		if candidateTable == nil {
			continue
		}
		idCol := colIndex(candidateTable.headerCells, []string{"id"})
		if idCol < 0 {
			continue
		}
		matchIdx := -1
		for idx, existing := range candidateTable.rows {
			if normalizeIDCell(existing[idCol]) == cleanID {
				matchIdx = idx
				break
			}
		}
		if matchIdx < 0 {
			continue
		}

		existing := make([]string, len(candidateTable.rows[matchIdx]))
		copy(existing, candidateTable.rows[matchIdx])
		triageCol := colIndex(candidateTable.headerCells, []string{"triage"})
		statusCol := colIndex(candidateTable.headerCells, []string{"status"})
		textCol := colIndex(candidateTable.headerCells, []string{"reason", "summary", "notes"})

		if triageCol >= 0 {
			existing[triageCol] = "Dropped"
		}
		if statusCol >= 0 {
			existing[statusCol] = "Dropped"
		}
		if textCol >= 0 {
			prior := strings.TrimSpace(existing[textCol])
			if cleanSummary != "" {
				existing[textCol] = droppedDetailCell
			} else if prior != "" && !placeholderMarkers[strings.ToLower(prior)] && candidateTable == keptTable {
				suffix := nits.EscapeMDTablePipes(fmt.Sprintf("Dropped: %s (%s)", cleanReason, timestamp))
				existing[textCol] = prior + " \u2014 " + suffix
			} else {
				existing[textCol] = droppedDetailCell
			}
		}

		newRows := make([][]string, len(candidateTable.rows))
		copy(newRows, candidateTable.rows)
		newRows[matchIdx] = existing
		renderedRow = nits.FormatMDTableRow(existing)
		lines = replaceTableRows(lines, candidateTable, newRows)
		updatedExisting = true
		break
	}

	// 2. Otherwise append to `## Dropped Findings` (preferred when present) or `## Kept Findings`.
	if !updatedExisting {
		targetTable := droppedTable
		if targetTable == nil {
			targetTable = keptTable
		}
		if targetTable != nil && colIndex(targetTable.headerCells, []string{"id"}) >= 0 {
			newRows := make([][]string, 0, len(targetTable.rows)+1)
			for _, r := range targetTable.rows {
				if !isPlaceholderRow(r) {
					newRows = append(newRows, r)
				}
			}
			appended := buildFindingRow(
				targetTable.headerCells,
				idCell,
				"Dropped",
				droppedDetailCell,
				"Dropped",
				"\u2014",
				nil,
				false,
				false,
			)
			newRows = append(newRows, appended)
			renderedRow = nits.FormatMDTableRow(appended)
			lines = replaceTableRows(lines, targetTable, newRows)
		} else {
			renderedRow = nits.FormatMDTableRow([]string{idCell, "Dropped", droppedDetailCell})
			lines = appendMarkdownTableSection(
				lines,
				"## Dropped Findings",
				"| ID | Status | Reason |",
				"| --- | --- | --- |",
				renderedRow,
			)
		}
	}

	return persistAndBuildActionResult(fctx, lines, opts.DryRun, FindingsActionResult{
		Action:           "drop",
		FindingID:        cleanID,
		Status:           "Dropped",
		Timestamp:        timestamp,
		CreatedFile:      createdFile,
		UpdatedExisting:  updatedExisting,
		RenderedMarkdown: renderedRow,
		Detail:           fmt.Sprintf("marked finding %s Dropped", cleanID),
	})
}

func isUnmergedCommitCell(cell string) bool {
	norm := strings.ToLower(strings.TrimSpace(normalizeIDCell(cell)))
	switch norm {
	case "", "-", "--", "\u2014", "\u2013", "tbd":
		return true
	default:
		return false
	}
}

func makePlaceholderRowForTable(headers []string) []string {
	row := make([]string, len(headers))
	for i := range row {
		row[i] = "\u2014"
	}
	if sumCol := colIndex(headers, []string{"summary", "reason", "notes"}); sumCol >= 0 {
		row[sumCol] = "None yet"
	}
	return row
}

// clearActiveBranchRows clears non-dropped active branch finding rows while
// preserving all Dropped rows and their reasons (and never modifying any
// `## Dropped Findings` or `## Completed Branches` section).
func clearActiveBranchRows(lines []string) ([]string, int) {
	sections := findSections(lines)
	completedSec := findSectionByKeywords(sections, []string{"completed branches"})
	activeEnd := len(lines)
	if completedSec != nil {
		activeEnd = completedSec.startIdx
	}

	activeSections := make([]mdSection, 0, len(sections))
	for _, s := range sections {
		if s.startIdx < activeEnd {
			activeSections = append(activeSections, s)
		}
	}

	var tables []*mdTable
	if keptSec := findSectionByKeywords(activeSections, []string{"active branch", "kept findings"}); keptSec != nil {
		tables = findFindingsTablesInRange(lines, keptSec.startIdx+1, keptSec.endIdx)
	} else {
		for i := range activeSections {
			lower := strings.ToLower(activeSections[i].heading)
			if strings.Contains(lower, "findings") &&
				!strings.Contains(lower, "dropped") &&
				!strings.Contains(lower, "completed") &&
				!strings.Contains(lower, "archive") {
				if found := findFindingsTablesInRange(lines, activeSections[i].startIdx+1, activeSections[i].endIdx); len(found) > 0 {
					tables = found
					break
				}
			}
		}
		if len(tables) == 0 {
			topEnd := activeEnd
			if len(activeSections) > 0 {
				topEnd = activeSections[0].startIdx
			}
			tables = findFindingsTablesInRange(lines, 0, topEnd)
		}
	}

	if len(tables) == 0 {
		return lines, 0
	}

	type tableEdit struct {
		table    *mdTable
		keptRows [][]string
	}
	edits := make([]tableEdit, 0, len(tables))
	clearedCount := 0
	deltaLines := 0
	for _, table := range tables {
		triageCol := colIndex(table.headerCells, []string{"triage"})
		statusCol := colIndex(table.headerCells, []string{"status"})
		if statusCol < 0 {
			continue
		}

		keptRows := make([][]string, 0, len(table.rows))
		tableCleared := 0
		for _, r := range table.rows {
			if isPlaceholderRow(r) {
				continue
			}
			triage := ""
			if triageCol >= 0 {
				triage = cleanFindingCell(r[triageCol])
			}
			status := cleanFindingCell(r[statusCol])
			if cat, _ := classifyFindingRow(triage, status, false); cat == "dropped" {
				keptRows = append(keptRows, r)
				continue
			}
			tableCleared++
		}
		if tableCleared == 0 {
			continue
		}
		clearedCount += tableCleared
		if len(keptRows) == 0 {
			keptRows = [][]string{makePlaceholderRowForTable(table.headerCells)}
		}
		deltaLines += len(keptRows) - (table.endIdx - (table.sepIdx + 1))
		edits = append(edits, tableEdit{table: table, keptRows: keptRows})
	}
	if len(edits) == 0 {
		return lines, 0
	}

	outCap := len(lines) + deltaLines
	if outCap < 0 {
		outCap = 0
	}
	out := make([]string, 0, outCap)
	cursor := 0
	for _, edit := range edits {
		out = append(out, lines[cursor:edit.table.sepIdx+1]...)
		for _, r := range edit.keptRows {
			out = append(out, nits.FormatMDTableRow(r))
		}
		cursor = edit.table.endIdx
	}
	out = append(out, lines[cursor:]...)
	return out, clearedCount
}

// CompleteBranch records branch completion with timestamp, optional merge commit SHA,
// and summary.
func CompleteBranch(ctx context.Context, repoRoot string, opts CompleteOptions) (*FindingsActionResult, error) {
	cleanSummary, err := sanitizeFindingsInput(opts.Summary, "summary", true)
	if err != nil {
		return nil, err
	}
	cleanSHA, err := validateMergeCommit(opts.MergeCommit)
	if err != nil {
		return nil, err
	}

	fctx, timestamp, err := prepareFindingsMutation(ctx, repoRoot, opts.Branch, opts.HomeDir, opts.Now, true)
	if err != nil {
		return nil, err
	}

	statusLabel := fmt.Sprintf("Completed (%s)", timestamp)
	branchCell := nits.FormatMDInlineCode(nits.EscapeMDTablePipes(fctx.branch))
	shaCell := "\u2014"
	if cleanSHA != "" {
		shaCell = nits.FormatMDInlineCode(cleanSHA)
	}
	summaryCell := nits.EscapeMDTablePipes(cleanSummary)

	if fctx.storageMode == "chat" {
		rowMD := nits.FormatMDTableRow([]string{branchCell, "\u2014", timestamp, shaCell, summaryCell})
		return &FindingsActionResult{
			Action:           "complete",
			Mode:             fctx.mode,
			StateMode:        fctx.stateMode,
			StorageMode:      fctx.storageMode,
			File:             "",
			Branch:           fctx.branch,
			Status:           statusLabel,
			Timestamp:        timestamp,
			Written:          false,
			DryRun:           opts.DryRun,
			RenderedMarkdown: rowMD,
			Detail:           fmt.Sprintf("rendered completion row for %s for chat output", fctx.branch),
		}, nil
	}

	lines, createdFile, err := readExistingOrScaffold(fctx)
	if err != nil {
		return nil, err
	}

	if !createdFile && !opts.Force {
		if blockers := completeBranchIntegrityBlockers(lines, fctx.storageMode, fctx.branch); len(blockers) > 0 {
			return nil, newFindingsError(
				"refusing to complete branch %s with unresolved findings hygiene issues (%s); resolve them or pass --force to override",
				prescreens.RedactSecretsInText(fctx.branch),
				strings.Join(blockers, "; "),
			)
		}
	}

	var (
		renderedRow     string
		updatedExisting bool
	)
	if fctx.storageMode == "per_branch_dir" {
		notesText := cleanSummary
		if cleanSHA != "" {
			notesText = fmt.Sprintf("%s (merge commit `%s`)", cleanSummary, cleanSHA)
		}
		lines, _ = updateBranchStatusTable(lines, "per_branch_dir", fctx.branch, statusLabel, &notesText, nil)
		renderedRow = nits.FormatMDTableRow([]string{
			branchCell,
			nits.EscapeMDTablePipes(statusLabel),
			nits.EscapeMDTablePipes(notesText),
		})
	} else {
		var startedVal string
		lines, startedVal = updateBranchStatusTable(lines, "single_file", fctx.branch, statusLabel, &cleanSummary, nil)
		sections := findSections(lines)
		compSec := findSectionByKeywords(sections, []string{"completed branches"})
		var compTable *mdTable
		if compSec != nil {
			compTable = findTableInRange(lines, compSec.startIdx+1, compSec.endIdx)
		}
		if compTable != nil {
			compRow := make([]string, len(compTable.headerCells))
			for i := range compRow {
				compRow[i] = "\u2014"
			}
			bCol := colIndex(compTable.headerCells, []string{"branch"})
			sCol := colIndex(compTable.headerCells, []string{"started"})
			cCol := colIndex(compTable.headerCells, []string{"completed", "merged"})
			mCol := colIndex(compTable.headerCells, []string{"merge commit", "commit", "sha"})
			sumCol := colIndex(compTable.headerCells, []string{"summary", "notes"})
			if bCol >= 0 {
				compRow[bCol] = branchCell
			}
			if sCol >= 0 {
				compRow[sCol] = startedVal
			}
			if cCol >= 0 {
				compRow[cCol] = timestamp
			}
			if mCol >= 0 {
				compRow[mCol] = shaCell
			}
			if sumCol >= 0 {
				compRow[sumCol] = summaryCell
			}

			// Upsert in-place if Completed Branches already has an unmerged row
			// for the same branch rather than prepending a duplicate row.
			newRows := make([][]string, 0, len(compTable.rows)+1)
			for _, r := range compTable.rows {
				if isPlaceholderRow(r) {
					continue
				}
				if !updatedExisting && bCol >= 0 && mCol >= 0 &&
					normalizeIDCell(r[bCol]) == fctx.branch &&
					isUnmergedCommitCell(r[mCol]) {
					existing := make([]string, len(r))
					copy(existing, r)
					existing[bCol] = branchCell
					if sCol >= 0 {
						priorStarted := strings.TrimSpace(existing[sCol])
						if (priorStarted == "" || placeholderMarkers[strings.ToLower(priorStarted)]) && startedVal != "\u2014" {
							existing[sCol] = startedVal
						}
					}
					if cCol >= 0 {
						existing[cCol] = timestamp
					}
					if cleanSHA != "" {
						existing[mCol] = shaCell
					} else if strings.TrimSpace(existing[mCol]) == "" {
						existing[mCol] = "\u2014"
					}
					if sumCol >= 0 {
						existing[sumCol] = summaryCell
					}
					newRows = append(newRows, existing)
					renderedRow = nits.FormatMDTableRow(existing)
					updatedExisting = true
					continue
				}
				newRows = append(newRows, r)
			}
			if !updatedExisting {
				prepended := make([][]string, 0, len(newRows)+1)
				prepended = append(prepended, compRow)
				prepended = append(prepended, newRows...)
				newRows = prepended
				renderedRow = nits.FormatMDTableRow(compRow)
			}
			lines = replaceTableRows(lines, compTable, newRows)
		} else {
			compRow := []string{branchCell, startedVal, timestamp, shaCell, summaryCell}
			renderedRow = nits.FormatMDTableRow(compRow)
			lines = appendMarkdownTableSection(
				lines,
				"## Completed Branches",
				"| Branch | Started | Completed | Merge Commit | Summary |",
				"| --- | --- | --- | --- | --- |",
				renderedRow,
			)
		}
	}

	clearedCount := 0
	if opts.ClearActive {
		lines, clearedCount = clearActiveBranchRows(lines)
	}

	detail := fmt.Sprintf("completed branch %s", fctx.branch)
	if opts.ClearActive {
		detail = fmt.Sprintf("completed branch %s (cleared %d active row(s))", fctx.branch, clearedCount)
	}

	return persistAndBuildActionResult(fctx, lines, opts.DryRun, FindingsActionResult{
		Action:           "complete",
		Status:           statusLabel,
		Timestamp:        timestamp,
		CreatedFile:      createdFile,
		UpdatedExisting:  updatedExisting,
		RenderedMarkdown: renderedRow,
		Detail:           detail,
	})
}

func indexArchiveHeaders(normHeaders []string) (map[string]int, map[int]int) {
	exactMap := make(map[string]int, len(normHeaders))
	prefixMap := make(map[string]int, len(archiveGroupKeywords))
	remaining := make([]string, len(archiveGroupKeywords))
	copy(remaining, archiveGroupKeywords)

	for idx, col := range normHeaders {
		if _, exists := exactMap[col]; !exists {
			exactMap[col] = idx
		}
		if len(remaining) > 0 {
			stillRemaining := remaining[:0]
			for _, kw := range remaining {
				if strings.HasPrefix(col, kw) {
					prefixMap[kw] = idx
				} else {
					stillRemaining = append(stillRemaining, kw)
				}
			}
			remaining = stillRemaining
		}
	}

	groupMap := make(map[int]int, len(archiveColGroups))
	for groupIdx, group := range archiveColGroups {
		matchedIdx := -1
		for _, kw := range group {
			if idx, ok := exactMap[kw]; ok {
				matchedIdx = idx
				break
			}
		}
		if matchedIdx < 0 {
			for _, kw := range group {
				if idx, ok := prefixMap[kw]; ok {
					matchedIdx = idx
					break
				}
			}
		}
		if matchedIdx >= 0 {
			groupMap[groupIdx] = matchedIdx
		}
	}
	return exactMap, groupMap
}

type archiveColMapInfo struct {
	colMap     []int
	matchedAny bool
}

func buildArchiveColMap(srcHeaders, dstHeaders []string) archiveColMapInfo {
	srcNorm := make([]string, len(srcHeaders))
	for i, h := range srcHeaders {
		srcNorm[i] = strings.ToLower(strings.TrimSpace(h))
	}
	dstNorm := make([]string, len(dstHeaders))
	for i, h := range dstHeaders {
		dstNorm[i] = strings.ToLower(strings.TrimSpace(h))
	}
	dstWidth := len(dstNorm)
	if slices.Equal(srcNorm, dstNorm) {
		identity := make([]int, dstWidth)
		for i := range identity {
			identity[i] = i
		}
		return archiveColMapInfo{colMap: identity, matchedAny: dstWidth > 0}
	}

	srcExact, srcGroups := indexArchiveHeaders(srcNorm)
	_, dstGroups := indexArchiveHeaders(dstNorm)

	colMap := make([]int, dstWidth)
	for i := range colMap {
		colMap[i] = -1
	}
	matchedAny := false

	// 1. Exact lowercased header name match (first occurrence in srcHeaders).
	for dstIdx, dName := range dstNorm {
		if srcIdx, ok := srcExact[dName]; ok {
			colMap[dstIdx] = srcIdx
			matchedAny = true
		}
	}

	// 2. Semantic Completed Branches column group match (e.g., `Started (CT)` <-> `Started`).
	for groupIdx, dstIdx := range dstGroups {
		if colMap[dstIdx] >= 0 {
			continue
		}
		if srcIdx, ok := srcGroups[groupIdx]; ok {
			colMap[dstIdx] = srcIdx
			matchedAny = true
		}
	}

	return archiveColMapInfo{colMap: colMap, matchedAny: matchedAny}
}

func reconcileArchiveRow(
	row []string,
	srcHeaders []string,
	dstHeaders []string,
	precomputed *archiveColMapInfo,
) []string {
	dstWidth := len(dstHeaders)
	if dstWidth == 0 {
		return []string{}
	}

	var info archiveColMapInfo
	if precomputed == nil || len(precomputed.colMap) != dstWidth {
		info = buildArchiveColMap(srcHeaders, dstHeaders)
	} else {
		info = *precomputed
	}

	if info.matchedAny {
		rowLen := len(row)
		reconciled := make([]string, dstWidth)
		for i := range reconciled {
			reconciled[i] = "\u2014"
		}
		rowMatched := false
		for dstIdx, srcIdx := range info.colMap {
			if srcIdx >= 0 && srcIdx < rowLen {
				reconciled[dstIdx] = row[srcIdx]
				rowMatched = true
			}
		}
		if rowMatched {
			return reconciled
		}
	}

	// 3. Positional fallback when headers share no recognizable column names.
	if len(row) <= dstWidth {
		out := make([]string, dstWidth)
		copy(out, row)
		for i := len(row); i < dstWidth; i++ {
			out[i] = "\u2014"
		}
		return out
	}
	if dstWidth == 1 {
		return []string{strings.Join(row, "; ")}
	}
	out := make([]string, dstWidth)
	copy(out, row[:dstWidth-1])
	out[dstWidth-1] = strings.Join(row[dstWidth-1:], "; ")
	return out
}

// ArchiveFindings archives completed branch history (single-file mode) or
// archives/deletes a per-branch findings file (per-branch directory mode).
func ArchiveFindings(ctx context.Context, repoRoot string, opts ArchiveOptions) (*FindingsActionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	_ = opts.Now
	if opts.KeepRecent < 0 {
		return nil, newFindingsError("--keep-recent must be >= 0")
	}

	fctx, err := resolveFindingsContext(ctx, repoRoot, opts.Branch, opts.HomeDir, false)
	if err != nil {
		return nil, err
	}

	if fctx.storageMode == "chat" {
		return &FindingsActionResult{
			Action:           "archive",
			Mode:             fctx.mode,
			StateMode:        fctx.stateMode,
			StorageMode:      fctx.storageMode,
			File:             "",
			Branch:           fctx.branch,
			Written:          false,
			DryRun:           opts.DryRun,
			RenderedMarkdown: "",
			Detail:           "Global Mode (chat) stores no findings files on disk",
		}, nil
	}

	if fctx.storageMode == "per_branch_dir" {
		srcPath := fctx.targetPath
		if strings.EqualFold(filepath.Base(srcPath), "readme.md") {
			return nil, newFindingsError("refusing to archive or delete README.md")
		}
		isSrcLink, linkErr := isSymlinkOrJunction(srcPath)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect path %s: %v", srcPath, linkErr)
		}
		if isSrcLink {
			return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to archive or delete symlink or junction: %s", srcPath)
		}
		if _, statErr := os.Stat(srcPath); errors.Is(statErr, os.ErrNotExist) {
			return nil, newFindingsError("branch findings file not found: %s", fctx.fileLabel)
		} else if statErr != nil {
			return nil, wrapFindingsError(statErr, "unable to read branch findings file %s: %v", fctx.fileLabel, statErr)
		}
		srcText, err := readRegularFileContained(srcPath, fctx.containmentRoot, fctx.fileLabel, false)
		if err != nil {
			return nil, err
		}

		if opts.Delete {
			if !opts.DryRun {
				if err := removeContainedFile(srcPath, fctx.containmentRoot); err != nil {
					return nil, err
				}
			}
			return &FindingsActionResult{
				Action:        "archive",
				Mode:          fctx.mode,
				StateMode:     fctx.stateMode,
				StorageMode:   fctx.storageMode,
				File:          fctx.fileLabel,
				Branch:        fctx.branch,
				ArchivedCount: 0,
				Deleted:       true,
				Written:       !opts.DryRun,
				DryRun:        opts.DryRun,
				Detail:        fmt.Sprintf("deleted %s", fctx.fileLabel),
			}, nil
		}

		archiveDir, err := assertContainedNoSymlinks(filepath.Join(fctx.findingsDirAbs, "archive"), fctx.containmentRoot)
		if err != nil {
			return nil, err
		}
		if info, statErr := os.Stat(archiveDir); statErr == nil && !info.IsDir() {
			return nil, newFindingsError("findings archive path is not a directory")
		}
		dstPath, err := assertContainedNoSymlinks(filepath.Join(archiveDir, fctx.branchSlug+".md"), fctx.containmentRoot)
		if err != nil {
			return nil, err
		}
		isDstLink, linkErr := isSymlinkOrJunction(dstPath)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect path %s: %v", dstPath, linkErr)
		}
		if isDstLink {
			return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to overwrite symlink or junction: %s", dstPath)
		}
		dstRel := relToPosix(fctx.root, dstPath)

		if !opts.DryRun {
			if err := fsutil.WriteFileAtomicInRoot(fctx.containmentRoot, dstPath, []byte(srcText), 0o644); err != nil {
				if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) || errors.Is(err, fsutil.ErrNotRegularFile) {
					return nil, wrapWriteErr(err, false)
				}
				return nil, wrapFindingsError(err, "unable to archive %s -> %s: %v", fctx.fileLabel, dstRel, err)
			}
			if err := removeContainedFile(srcPath, fctx.containmentRoot); err != nil {
				return nil, err
			}
		}

		return &FindingsActionResult{
			Action:        "archive",
			Mode:          fctx.mode,
			StateMode:     fctx.stateMode,
			StorageMode:   fctx.storageMode,
			File:          fctx.fileLabel,
			ArchiveFile:   dstRel,
			Branch:        fctx.branch,
			ArchivedCount: 1,
			Deleted:       false,
			Written:       !opts.DryRun,
			DryRun:        opts.DryRun,
			Detail:        fmt.Sprintf("archived %s -> %s", fctx.fileLabel, dstRel),
		}, nil
	}

	// Single-file mode (Project Mode single-file or Global external mode)
	if opts.Delete {
		return nil, newFindingsError(
			"--delete is not allowed in single-file findings mode (single-file history is never deleted)",
		)
	}
	useFindingsErr := fctx.mode == config.ModeGlobal
	isTargetLink, linkErr := isSymlinkOrJunction(fctx.targetPath)
	if linkErr != nil {
		return nil, wrapWriteErr(linkErr, useFindingsErr)
	}
	if isTargetLink {
		return nil, wrapWriteErr(
			fmt.Errorf("%w: refusing to read or modify symlink or junction: %s", fsutil.ErrSymlinkOrJunction, fctx.targetPath),
			useFindingsErr,
		)
	}
	if _, statErr := os.Stat(fctx.targetPath); errors.Is(statErr, os.ErrNotExist) {
		return &FindingsActionResult{
			Action:        "archive",
			Mode:          fctx.mode,
			StateMode:     fctx.stateMode,
			StorageMode:   fctx.storageMode,
			File:          fctx.fileLabel,
			ArchivedCount: 0,
			Written:       false,
			DryRun:        opts.DryRun,
			Detail:        "findings file does not exist",
		}, nil
	} else if statErr != nil {
		return nil, wrapFindingsError(statErr, "unable to read findings file %s: %v", fctx.fileLabel, statErr)
	}

	mainText, err := readRegularFileContained(fctx.targetPath, fctx.containmentRoot, fctx.fileLabel, useFindingsErr)
	if err != nil {
		return nil, err
	}

	lines := nits.SplitLFLines(mainText)
	sections := findSections(lines)
	compSec := findSectionByKeywords(sections, []string{"completed branches"})
	if compSec == nil {
		return &FindingsActionResult{
			Action:        "archive",
			Mode:          fctx.mode,
			StateMode:     fctx.stateMode,
			StorageMode:   fctx.storageMode,
			File:          fctx.fileLabel,
			ArchivedCount: 0,
			Written:       false,
			DryRun:        opts.DryRun,
			Detail:        "no Completed Branches section to archive",
		}, nil
	}
	compTable := findTableInRange(lines, compSec.startIdx+1, compSec.endIdx)
	if compTable == nil {
		return &FindingsActionResult{
			Action:        "archive",
			Mode:          fctx.mode,
			StateMode:     fctx.stateMode,
			StorageMode:   fctx.storageMode,
			File:          fctx.fileLabel,
			ArchivedCount: 0,
			Written:       false,
			DryRun:        opts.DryRun,
			Detail:        "no Completed Branches table to archive",
		}, nil
	}

	realRows := make([][]string, 0, len(compTable.rows))
	for _, r := range compTable.rows {
		if !isPlaceholderRow(r) {
			realRows = append(realRows, r)
		}
	}
	cut := min(opts.KeepRecent, len(realRows))
	keptRows := realRows[:cut]
	toArchive := realRows[cut:]
	if len(toArchive) == 0 {
		return &FindingsActionResult{
			Action:        "archive",
			Mode:          fctx.mode,
			StateMode:     fctx.stateMode,
			StorageMode:   fctx.storageMode,
			File:          fctx.fileLabel,
			ArchivedCount: 0,
			Written:       false,
			DryRun:        opts.DryRun,
			Detail:        fmt.Sprintf("no Completed Branches rows beyond keep_recent=%d", opts.KeepRecent),
		}, nil
	}

	rawArchivePath := filepath.Join(filepath.Dir(fctx.targetPath), "findings-archive.md")
	var archivePath, archiveLabel string
	if fctx.mode == config.ModeGlobal {
		archivePath, err = nits.AssertContainedMaybeUncreated(rawArchivePath, filepath.Dir(fctx.targetPath), fctx.containmentRoot)
		if err != nil {
			return nil, wrapFindingsError(err, "%s", err.Error())
		}
		archiveLabel = archivePath
	} else {
		archivePath, err = assertContainedNoSymlinks(rawArchivePath, fctx.containmentRoot)
		if err != nil {
			return nil, err
		}
		archiveLabel = relToPosix(fctx.root, archivePath)
	}

	if equalCleanPath(archivePath, fctx.targetPath) || strings.EqualFold(filepath.Base(archivePath), filepath.Base(fctx.targetPath)) {
		return nil, newFindingsError(
			"refusing to archive %s into itself (findings file is named %s)",
			fctx.fileLabel,
			filepath.Base(fctx.targetPath),
		)
	}

	isArchLink, linkErr := isSymlinkOrJunction(archivePath)
	if linkErr != nil {
		return nil, wrapWriteErr(linkErr, useFindingsErr)
	}
	if isArchLink {
		return nil, wrapWriteErr(
			fmt.Errorf("%w: refusing to read or modify symlink or junction: %s", fsutil.ErrSymlinkOrJunction, archivePath),
			useFindingsErr,
		)
	}

	var archLines []string
	if archInfo, statErr := os.Stat(archivePath); statErr == nil {
		if archInfo.IsDir() {
			return nil, newFindingsError("findings archive path is a directory, not a file: %s", archiveLabel)
		}
		existingArchiveText, err := readRegularFileContained(archivePath, fctx.containmentRoot, archiveLabel, useFindingsErr)
		if err != nil {
			return nil, err
		}
		archLines = nits.SplitLFLines(existingArchiveText)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, wrapFindingsError(statErr, "unable to read archive file %s: %v", archiveLabel, statErr)
	} else {
		archLines = []string{
			"# Archived Completed Branches",
			"",
			fmt.Sprintf("Completed branch history archived from `%s`.", fctx.fileLabel),
			"",
			nits.FormatMDTableRow(compTable.headerCells),
			nits.FormatMDTableRow(compTable.sepCells),
		}
	}

	archTable := findTableInRange(archLines, 0, len(archLines))
	if archTable != nil {
		existingReal := make([][]string, 0, len(archTable.rows))
		existingRendered := make(map[string]bool, len(archTable.rows))
		for _, r := range archTable.rows {
			if !isPlaceholderRow(r) {
				existingReal = append(existingReal, r)
				existingRendered[nits.FormatMDTableRow(r)] = true
			}
		}
		mergedArchRows := make([][]string, len(existingReal), len(existingReal)+len(toArchive))
		copy(mergedArchRows, existingReal)

		colMapInfo := buildArchiveColMap(compTable.headerCells, archTable.headerCells)
		for _, row := range toArchive {
			reconciled := reconcileArchiveRow(row, compTable.headerCells, archTable.headerCells, &colMapInfo)
			rendered := nits.FormatMDTableRow(reconciled)
			if !existingRendered[rendered] {
				existingRendered[rendered] = true
				mergedArchRows = append(mergedArchRows, reconciled)
			}
		}
		archLines = replaceTableRows(archLines, archTable, mergedArchRows)
	} else {
		existingSet := make(map[string]bool, len(archLines))
		for _, ln := range archLines {
			existingSet[strings.TrimSpace(ln)] = true
		}
		out := make([]string, 0, len(archLines)+3+len(toArchive))
		out = append(out, archLines...)
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		out = append(out,
			nits.FormatMDTableRow(compTable.headerCells),
			nits.FormatMDTableRow(compTable.sepCells),
		)
		for _, row := range toArchive {
			rendered := nits.FormatMDTableRow(row)
			if !existingSet[rendered] {
				existingSet[rendered] = true
				out = append(out, rendered)
			}
		}
		archLines = out
	}

	updatedMainLines := replaceTableRows(lines, compTable, keptRows)
	updatedArchiveText := renderLines(archLines)
	updatedMainText := renderLines(updatedMainLines)

	written := false
	if !opts.DryRun {
		// Write archive first so a mid-run failure can never lose completed branch history.
		if err := writeContainedFile(archivePath, fctx.containmentRoot, updatedArchiveText, useFindingsErr); err != nil {
			return nil, err
		}
		if err := writeContainedFile(fctx.targetPath, fctx.containmentRoot, updatedMainText, useFindingsErr); err != nil {
			return nil, err
		}
		written = true
	}

	return &FindingsActionResult{
		Action:        "archive",
		Mode:          fctx.mode,
		StateMode:     fctx.stateMode,
		StorageMode:   fctx.storageMode,
		File:          fctx.fileLabel,
		ArchiveFile:   archiveLabel,
		ArchivedCount: len(toArchive),
		Written:       written,
		DryRun:        opts.DryRun,
		Detail:        fmt.Sprintf("archived %d completed branch row(s) to %s", len(toArchive), archiveLabel),
	}, nil
}
