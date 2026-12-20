package findings

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxFindingsArchiveFiles = 512

// HygieneOptions configures CheckFindingsHygiene.
type HygieneOptions struct {
	BaseRef          string
	Branch           string
	RequireCompleted bool
	RequireZeroOpen  bool
	HomeDir          string
	Config           *config.Config
	Env              map[string]string
	Platform         string
}

// HygieneReport is the structured result returned by CheckFindingsHygiene.
type HygieneReport struct {
	OK                     bool                `json:"ok"`
	Mode                   string              `json:"mode"`
	Check                  checks.CheckResult  `json:"check"`
	NonConvergenceCheck    *checks.CheckResult `json:"non_convergence_check,omitempty"`
	List                   *FindingsListResult `json:"list,omitempty"`
	DeletedDroppedIDs      []string            `json:"deleted_dropped_ids"`
	MissingCompletionStamp bool                `json:"missing_completion_stamp"`
}

func redactCheckResult(c checks.CheckResult) checks.CheckResult {
	return checks.CheckResult{
		Name:   prescreens.RedactSecretsInText(c.Name),
		Status: prescreens.RedactSecretsInText(c.Status),
		Detail: prescreens.RedactSecretsInText(c.Detail),
	}
}

// RedactedCopy returns a deep, non-mutating copy of HygieneReport with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r *HygieneReport) RedactedCopy() HygieneReport {
	if r == nil {
		return HygieneReport{
			DeletedDroppedIDs: []string{},
		}
	}
	out := HygieneReport{
		OK:                     r.OK,
		Mode:                   prescreens.RedactSecretsInText(r.Mode),
		Check:                  redactCheckResult(r.Check),
		DeletedDroppedIDs:      prescreens.RedactStringSlice(r.DeletedDroppedIDs),
		MissingCompletionStamp: r.MissingCompletionStamp,
	}
	if r.NonConvergenceCheck != nil {
		nc := redactCheckResult(*r.NonConvergenceCheck)
		out.NonConvergenceCheck = &nc
	}
	if r.List != nil {
		lc := r.List.RedactedCopy()
		out.List = &lc
	}
	return out
}

// MarshalJSON guarantees non-nil slice serialization ([] instead of null),
// defense-in-depth secret redaction, and SetEscapeHTML(false).
func (r HygieneReport) MarshalJSON() ([]byte, error) {
	type alias HygieneReport
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

func newSkippedHygieneReport(mode, detail string) *HygieneReport {
	return &HygieneReport{
		OK:   true,
		Mode: mode,
		Check: checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: detail,
		},
		DeletedDroppedIDs: []string{},
	}
}

// CheckFindingsHygiene evaluates GATE-01 (findings ledger structural integrity,
// dropped-row retention, branch scoping, and optional completion/zero-open gates)
// and GATE-17 (3+ consecutive round same-file non-convergence warning).
func CheckFindingsHygiene(ctx context.Context, repoRoot string, opts HygieneOptions) (*HygieneReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root, err := nits.ResolveExistingRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg := opts.Config
	if cfg == nil {
		resolved, loadErr := config.ResolveWithSources(ctx, root, config.LoadOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if loadErr != nil {
			return nil, loadErr
		}
		cfg = resolved.Config
	}

	if cfg.Mode == config.ModeExcluded {
		return newSkippedHygieneReport(config.ModeExcluded, "excluded by user config"), nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") {
		return newSkippedHygieneReport(cfg.Mode, "skipped in light profile"), nil
	}
	if cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Docs.Findings) == "" {
		return newSkippedHygieneReport(cfg.Mode, "findings disabled"), nil
	}
	if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode != "external" {
		return newSkippedHygieneReport(cfg.Mode, "global chat mode"), nil
	}

	listOpts := ListOptions{
		StatusFilter: "all",
		HomeDir:      opts.HomeDir,
	}
	if trimmedBranch := strings.TrimSpace(opts.Branch); trimmedBranch != "" {
		listOpts.Branch = &trimmedBranch
	}

	loaded, err := listFindingsResolved(ctx, root, cfg, listOpts)
	if err != nil {
		return nil, err
	}
	list := loaded.result
	targetBranch := list.Branch

	deletedDroppedIDs, err := findDeletedCommittedDroppedIDs(ctx, root, cfg, opts.BaseRef, loaded)
	if err != nil {
		return nil, err
	}

	missingCompletion := false
	if opts.RequireCompleted && list.Exists && targetBranch != "" {
		missingCompletion = !hasBranchCompletionStamp(loaded.rawText, list.StorageMode, targetBranch)
	}

	hygieneCheck, ok := buildFindingsHygieneCheck(list, opts, targetBranch, deletedDroppedIDs, missingCompletion)
	nonConvCheck := buildNonConvergenceCheck(list)

	return &HygieneReport{
		OK:                     ok,
		Mode:                   cfg.Mode,
		Check:                  hygieneCheck,
		NonConvergenceCheck:    &nonConvCheck,
		List:                   list,
		DeletedDroppedIDs:      deletedDroppedIDs,
		MissingCompletionStamp: missingCompletion,
	}, nil
}

func buildFindingsHygieneCheck(
	list *FindingsListResult,
	opts HygieneOptions,
	targetBranch string,
	deletedDroppedIDs []string,
	missingCompletion bool,
) (checks.CheckResult, bool) {
	var failReasons []string
	if opts.RequireZeroOpen && list.OpenCount > 0 {
		failReasons = append(failReasons, fmt.Sprintf("%d open finding(s)", list.OpenCount))
	}
	if len(list.MissingDropReasons) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("dropped findings missing reason: %s", strings.Join(list.MissingDropReasons, ", ")))
	}
	if len(list.DuplicateIDs) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("duplicate finding ID(s): %s", strings.Join(list.DuplicateIDs, ", ")))
	}
	if len(list.UnknownStatuses) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("unrecognized finding status(es): %s", strings.Join(list.UnknownStatuses, ", ")))
	}
	if len(list.MalformedRows) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("malformed findings table row(s): %s", strings.Join(list.MalformedRows, "; ")))
	}
	if len(list.MixedActiveBranches) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("mixed active branch(es) in Current Branch table: %s", strings.Join(list.MixedActiveBranches, ", ")))
	}
	if len(deletedDroppedIDs) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("deleted committed Dropped finding(s): %s", strings.Join(deletedDroppedIDs, ", ")))
	}
	if missingCompletion {
		failReasons = append(failReasons, fmt.Sprintf("missing completion stamp for branch %s", targetBranch))
	}

	if len(failReasons) > 0 {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: strings.Join(failReasons, "; "),
		}, false
	}

	if list.FollowupCheckinRequired {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf(
				"open_followup_count=%d exceeds max_followups_before_checkin=%d (owner check-in required)",
				list.OpenFollowupCount,
				list.MaxFollowupsBeforeCheckin,
			),
		}, true
	}

	if !list.Exists {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "findings ledger not yet created",
		}, true
	}

	return checks.CheckResult{
		Name:   "findings_hygiene",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf(
			"findings ledger clean (total=%d open=%d closed=%d dropped=%d followup=%d)",
			list.TotalCount, list.OpenCount, list.ClosedCount, list.DroppedCount, list.OpenFollowupCount,
		),
	}, true
}

func buildNonConvergenceCheck(list *FindingsListResult) checks.CheckResult {
	if !list.NonConvergenceWarning || len(list.NonConvergenceWarnings) == 0 {
		return checks.CheckResult{
			Name:   "non_convergence",
			Status: checks.StatusPass,
			Detail: "no 3-round same-file non-convergence detected",
		}
	}
	parts := make([]string, 0, len(list.NonConvergenceWarnings))
	for _, w := range list.NonConvergenceWarnings {
		if len(w.Rounds) > 0 {
			parts = append(parts, fmt.Sprintf("%s (R%d-R%d)", w.File, w.Rounds[0], w.Rounds[len(w.Rounds)-1]))
		} else {
			parts = append(parts, w.File)
		}
	}
	return checks.CheckResult{
		Name:   "non_convergence",
		Status: checks.StatusWarn,
		Detail: fmt.Sprintf("3+ consecutive rounds on same file: %s — pause for owner design check-in", strings.Join(parts, ", ")),
	}
}

func hasCompletedBranchesRow(lines []string, sections []mdSection, targetBranch string) bool {
	compSec := findSectionByKeywords(sections, []string{"completed branches"})
	if compSec == nil {
		return false
	}
	table := findTableInRange(lines, compSec.startIdx+1, compSec.endIdx)
	if table == nil {
		return false
	}
	bCol := colIndex(table.headerCells, []string{"branch"})
	if bCol < 0 {
		return false
	}
	for _, row := range table.rows {
		if !isPlaceholderRow(row) && normalizeIDCell(row[bCol]) == targetBranch {
			return true
		}
	}
	return false
}

func hasPerBranchCompletedRow(lines []string, sections []mdSection, targetBranch string) bool {
	table := findActiveBranchTable(lines, sections, "per_branch_dir")
	if table == nil {
		return false
	}
	bCol := colIndex(table.headerCells, []string{"branch"})
	sCol := colIndex(table.headerCells, []string{"status"})
	if bCol < 0 || sCol < 0 {
		return false
	}
	for _, row := range table.rows {
		if isPlaceholderRow(row) || normalizeIDCell(row[bCol]) != targetBranch {
			continue
		}
		if hasStatusPrefix(normalizeTokenForMatch(cleanFindingCell(row[sCol])), "completed") {
			return true
		}
	}
	return false
}

func hasBranchCompletionStamp(rawText, storageMode, targetBranch string) bool {
	lines := nits.SplitLFLines(rawText)
	sections := findSections(lines)
	if hasCompletedBranchesRow(lines, sections, targetBranch) {
		return true
	}
	return storageMode == "per_branch_dir" && hasPerBranchCompletedRow(lines, sections, targetBranch)
}

func findDeletedCommittedDroppedIDs(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	rawBaseRef string,
	loaded *loadedFindingsList,
) ([]string, error) {
	baseRef := strings.TrimSpace(rawBaseRef)
	if cfg.Mode != config.ModeProject || baseRef == "" || loaded == nil || loaded.result == nil {
		return []string{}, nil
	}
	if err := gitutil.ValidateGitRef(baseRef); err != nil {
		return nil, newFindingsError("invalid base ref %q: %v", prescreens.RedactSecretsInText(baseRef), err)
	}

	gitTop, err := gitutil.RepoRoot(ctx, repoRoot)
	if err != nil {
		return []string{}, nil
	}
	resolvedTop, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, repoRoot)

	ledgerRelPosix := loaded.result.File
	if ledgerRelPosix == "" {
		ledgerRelPosix = loaded.relFindingsPath
	}
	if ledgerRelPosix == "" {
		return []string{}, nil
	}
	gitRelPath := ledgerRelPosix
	if repoSubpath != "" {
		gitRelPath = path.Join(repoSubpath, ledgerRelPosix)
	}

	res, err := gitutil.RunGit(ctx, resolvedTop, "cat-file", "blob", baseRef+":"+gitRelPath)
	if err != nil {
		// Ledger file did not exist at baseRef (or ref has no blob at path).
		return []string{}, nil
	}

	baseParsed := parseActiveFindingsLines(nits.SplitLFLines(res.Stdout))
	var baseDropped []string
	baseSeen := make(map[string]bool)
	for _, item := range baseParsed.items {
		if item.Category != "dropped" {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(item.ID))
		if key != "" && !baseSeen[key] {
			baseSeen[key] = true
			baseDropped = append(baseDropped, item.ID)
		}
	}
	if len(baseDropped) == 0 {
		return []string{}, nil
	}

	surviving := make(map[string]bool, len(loaded.result.Items))
	if loaded.result.Exists {
		for _, item := range loaded.result.Items {
			key := strings.ToLower(strings.TrimSpace(item.ID))
			if key != "" {
				surviving[key] = true
			}
		}
	}
	collectArchivedFindingIDs(repoRoot, loaded, surviving)

	deleted := make([]string, 0)
	for _, id := range baseDropped {
		if !surviving[strings.ToLower(strings.TrimSpace(id))] {
			deleted = append(deleted, id)
		}
	}
	return deleted, nil
}

func collectFindingIDsFromMarkdown(text string, dst map[string]bool) {
	lines := nits.SplitLFLines(text)
	for _, table := range findFindingsTablesInRange(lines, 0, len(lines)) {
		items, _ := parseTableItemsWithDiagnostics(table, false)
		for _, item := range items {
			key := strings.ToLower(strings.TrimSpace(item.ID))
			if key != "" {
				dst[key] = true
			}
		}
	}
}

func collectArchivedFindingIDs(repoRoot string, loaded *loadedFindingsList, dst map[string]bool) {
	if loaded == nil || loaded.absFindingsPath == "" {
		return
	}

	var singleArchivePath string
	var archiveDirs []string
	if loaded.result != nil && loaded.result.StorageMode == "per_branch_dir" {
		archiveDirs = append(archiveDirs, filepath.Join(loaded.absFindingsPath, "archive"))
	} else {
		parent := filepath.Dir(loaded.absFindingsPath)
		singleArchivePath = filepath.Join(parent, "findings-archive.md")
		archiveDirs = append(archiveDirs, filepath.Join(parent, "findings", "archive"))
	}

	if singleArchivePath != "" {
		collectArchiveSingleFileIDs(repoRoot, singleArchivePath, dst)
	}
	for _, dir := range archiveDirs {
		collectArchiveDirIDs(repoRoot, dir, dst)
	}
}

func collectArchiveSingleFileIDs(repoRoot, archivePath string, dst map[string]bool) {
	contained, err := assertContainedNoSymlinks(archivePath, repoRoot)
	if err != nil {
		return
	}
	isLink, err := isSymlinkOrJunction(contained)
	if err != nil || isLink {
		return
	}
	info, err := os.Stat(contained)
	if err != nil || info.IsDir() {
		return
	}
	text, err := readRegularFileContained(contained, repoRoot, relToPosix(repoRoot, contained), false)
	if err != nil {
		return
	}
	collectFindingIDsFromMarkdown(text, dst)
}

func collectArchiveDirIDs(repoRoot, archiveDir string, dst map[string]bool) {
	contained, err := assertContainedNoSymlinks(archiveDir, repoRoot)
	if err != nil {
		return
	}
	info, err := os.Stat(contained)
	if err != nil || !info.IsDir() {
		return
	}
	dirRoot, err := os.OpenRoot(contained)
	if err != nil {
		return
	}
	defer dirRoot.Close()

	entries, err := os.ReadDir(contained)
	if err != nil {
		return
	}
	readCount := 0
	for _, entry := range entries {
		if readCount >= maxFindingsArchiveFiles {
			break
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		label := relToPosix(repoRoot, filepath.Join(contained, name))
		text, readErr := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, name, label, MaxFindingsFileBytes)
		if readErr != nil {
			continue
		}
		readCount++
		collectFindingIDsFromMarkdown(text, dst)
	}
}
