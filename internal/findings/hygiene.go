package findings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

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
	DiffBase         string
	StagedOnly       bool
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
	if err := ctx.Err(); err != nil {
		return nil, err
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

	var loaded *loadedFindingsList
	if opts.StagedOnly && cfg.Mode == config.ModeProject {
		loaded, err = loadStagedProjectFindings(ctx, root, cfg, listOpts)
	} else {
		loaded, err = listFindingsResolved(ctx, root, cfg, listOpts)
	}
	if err != nil {
		return nil, err
	}
	list := loaded.result
	targetBranch := list.Branch

	deletedDroppedIDs, _, err := findDeletedCommittedDroppedIDsInternal(ctx, root, cfg, opts, loaded)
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

func validateCompareGitRef(ref, label string) error {
	if err := gitutil.ValidateGitRef(ref); err != nil {
		return newFindingsError("invalid %s %q: %v", label, prescreens.RedactSecretsInText(ref), err)
	}
	if strings.Contains(ref, ":") {
		return newFindingsError("invalid %s %q: must not contain ':'", label, prescreens.RedactSecretsInText(ref))
	}
	return nil
}

func isFatalCatFileStderr(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "corrupt") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "unable to read") ||
		strings.Contains(lower, "bad object") ||
		strings.Contains(lower, "short read")
}

// readGitBlobBounded reads a git blob with a strict MaxFindingsFileBytes (10 MiB)
// stdout cap, returning (content, true, nil) on success, ("", false, nil) only
// when the object/path genuinely does not exist, and failing closed on context
// cancellation, ErrOutputTooLarge, spawn errors, or unexpected git failures.
func readGitBlobBounded(ctx context.Context, resolvedTop, spec string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	res, err := gitutil.RunGitWithLimits(
		ctx,
		resolvedTop,
		MaxFindingsFileBytes,
		gitutil.DefaultMaxStderrBytes,
		"cat-file", "blob", spec,
	)
	if err == nil {
		return res.Stdout, true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	if errors.Is(err, gitutil.ErrOutputTooLarge) {
		return "", false, wrapFindingsError(
			err,
			"git blob %s exceeds maximum allowed size (%d bytes)",
			prescreens.RedactSecretsInText(spec),
			MaxFindingsFileBytes,
		)
	}
	if res.ExitCode < 0 || isFatalCatFileStderr(res.Stderr) {
		return "", false, wrapFindingsError(
			err,
			"unable to read git blob %s: %s",
			prescreens.RedactSecretsInText(spec),
			gitutil.FormatGitErrDetail(err, res.Stderr),
		)
	}

	// Verify non-existence via `git cat-file -e`. If `-e` succeeds (object exists)
	// or hits a context/spawn error, fail closed instead of treating it as absent.
	existRes, existErr := gitutil.RunGit(ctx, resolvedTop, "cat-file", "-e", spec)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	if existErr == nil {
		return "", false, wrapFindingsError(
			err,
			"unable to read existing git blob %s: %s",
			prescreens.RedactSecretsInText(spec),
			gitutil.FormatGitErrDetail(err, res.Stderr),
		)
	}
	if existRes.ExitCode < 0 || isFatalCatFileStderr(existRes.Stderr) {
		return "", false, wrapFindingsError(
			existErr,
			"unable to inspect git blob %s: %s",
			prescreens.RedactSecretsInText(spec),
			gitutil.FormatGitErrDetail(existErr, existRes.Stderr),
		)
	}
	return "", false, nil
}

func joinGitPathFindings(repoSubpath, relPosix string) string {
	clean := strings.TrimPrefix(path.Clean(relPosix), "./")
	if repoSubpath == "" {
		return clean
	}
	if clean == "" || clean == "." {
		return repoSubpath
	}
	return path.Join(repoSubpath, clean)
}

func resolveSingleStagedEntry(
	entries []gitutil.StagedIndexEntry,
	expectedGitPath, displayLabel string,
	caseInsensitive, rejectDirChildren bool,
) (gitutil.StagedIndexEntry, bool, error) {
	if len(entries) == 0 {
		return gitutil.StagedIndexEntry{}, false, nil
	}
	var exact []gitutil.StagedIndexEntry
	var exactPaths []string
	var children []string
	for _, ent := range entries {
		rel, inside := prescreens.ToRepoRel(ent.GitPath, expectedGitPath, caseInsensitive)
		if !inside {
			continue
		}
		if rel == "." {
			exact = append(exact, ent)
			exactPaths = append(exactPaths, ent.GitPath)
		} else if rel != "" {
			children = append(children, ent.GitPath)
		}
	}
	if rejectDirChildren && len(children) > 0 {
		return gitutil.StagedIndexEntry{}, false, newFindingsError(
			"staged directory exists at configured single-file findings path %s (%s)",
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(children[0]),
		)
	}
	if len(exact) == 0 {
		return gitutil.StagedIndexEntry{}, false, nil
	}
	for _, ent := range exact {
		if ent.IsLink {
			return gitutil.StagedIndexEntry{}, false, wrapConfigError(
				fsutil.ErrSymlinkOrJunction,
				"refusing to read staged symlink: %s",
				prescreens.RedactSecretsInText(displayLabel),
			)
		}
	}
	for _, ent := range exact {
		if ent.NonReg {
			return gitutil.StagedIndexEntry{}, false, newFindingsError(
				"refusing staged non-regular git mode %s at %s",
				ent.Mode,
				prescreens.RedactSecretsInText(ent.GitPath),
			)
		}
	}
	if len(exact) > 1 {
		return gitutil.StagedIndexEntry{}, false, newFindingsError(
			"ambiguous case-colliding staged findings entries for %s: %s",
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(strings.Join(exactPaths, ", ")),
		)
	}
	return exact[0], true, nil
}

type lsTreeEntry struct {
	mode    string
	objType string
	oid     string
	name    string
}

func parseLsTreeEntriesZ(raw string) []lsTreeEntry {
	if raw == "" {
		return nil
	}
	var out []lsTreeEntry
	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok || name == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		out = append(out, lsTreeEntry{
			mode:    fields[0],
			objType: fields[1],
			oid:     fields[2],
			name:    name,
		})
	}
	return out
}

func classifyTopLevelLsTreeErr(ctx context.Context, resolvedTop, compareRef string, tRes gitutil.RunResult, tErr error) error {
	if errors.Is(tErr, gitutil.ErrOutputTooLarge) || tRes.ExitCode < 0 || isFatalCatFileStderr(tRes.Stderr) {
		return wrapFindingsError(
			tErr,
			"unable to inspect base commit tree %s: %s",
			prescreens.RedactSecretsInText(compareRef),
			gitutil.FormatGitErrDetail(tErr, tRes.Stderr),
		)
	}
	existRes, existErr := gitutil.RunGit(ctx, resolvedTop, "cat-file", "-e", compareRef+"^{tree}")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if existErr == nil {
		return wrapFindingsError(
			tErr,
			"unable to list existing base commit tree %s: %s",
			prescreens.RedactSecretsInText(compareRef),
			gitutil.FormatGitErrDetail(tErr, tRes.Stderr),
		)
	}
	if existRes.ExitCode < 0 || isFatalCatFileStderr(existRes.Stderr) {
		return wrapFindingsError(
			existErr,
			"unable to inspect base commit tree %s: %s",
			prescreens.RedactSecretsInText(compareRef),
			gitutil.FormatGitErrDetail(existErr, existRes.Stderr),
		)
	}
	return nil
}

type baseTreeNode struct {
	oid    string
	prefix string
}

func stepBaseTreeLevel(
	ctx context.Context,
	resolvedTop, compareRef, gitRelPath, seg string,
	idx int,
	isLeaf, caseInsensitive bool,
	curTrees []baseTreeNode,
	maxFanout int,
) (nextTrees []baseTreeNode, leafOID string, leafFound bool, err error) {
	seenTreePath := make(map[string]bool)
	var leafMatches []lsTreeEntry
	var leafPaths []string

	for _, node := range curTrees {
		tRes, tErr := gitutil.RunGit(ctx, resolvedTop, "-c", "core.quotepath=false", "ls-tree", "-z", node.oid)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, "", false, ctxErr
		}
		if tErr != nil {
			if idx == 0 {
				if cerr := classifyTopLevelLsTreeErr(ctx, resolvedTop, compareRef, tRes, tErr); cerr != nil {
					return nil, "", false, cerr
				}
				return nil, "", false, nil
			}
			return nil, "", false, wrapFindingsError(
				tErr,
				"unable to traverse base commit tree %s for %s: %s",
				prescreens.RedactSecretsInText(node.oid),
				prescreens.RedactSecretsInText(gitRelPath),
				gitutil.FormatGitErrDetail(tErr, tRes.Stderr),
			)
		}
		for _, ent := range parseLsTreeEntriesZ(tRes.Stdout) {
			matched := ent.name == seg
			if caseInsensitive {
				matched = strings.EqualFold(ent.name, seg)
			}
			if !matched {
				continue
			}
			full := ent.name
			if node.prefix != "" {
				full = node.prefix + "/" + ent.name
			}
			if ent.mode == "120000" {
				return nil, "", false, wrapConfigError(
					fsutil.ErrSymlinkOrJunction,
					"refusing to read base commit symlink for %s (%s)",
					prescreens.RedactSecretsInText(gitRelPath),
					prescreens.RedactSecretsInText(full),
				)
			}
			if !isLeaf {
				if ent.mode == "160000" {
					return nil, "", false, newFindingsError(
						"refusing base commit non-regular mode %s at %s",
						ent.mode,
						prescreens.RedactSecretsInText(full),
					)
				}
				if ent.objType != "tree" || seenTreePath[full] {
					continue
				}
				if len(nextTrees) >= maxFanout {
					return nil, "", false, newFindingsError(
						"base commit case-folding fanout exceeded %d matching directories for %s",
						maxFanout,
						prescreens.RedactSecretsInText(gitRelPath),
					)
				}
				seenTreePath[full] = true
				nextTrees = append(nextTrees, baseTreeNode{oid: ent.oid, prefix: full})
				continue
			}
			if ent.objType != "blob" || (ent.mode != "100644" && ent.mode != "100755") {
				return nil, "", false, newFindingsError(
					"refusing base commit non-regular mode %s at %s",
					ent.mode,
					prescreens.RedactSecretsInText(full),
				)
			}
			leafMatches = append(leafMatches, ent)
			leafPaths = append(leafPaths, full)
		}
	}

	if !isLeaf {
		return nextTrees, "", false, nil
	}
	if len(leafMatches) == 0 {
		return nil, "", false, nil
	}
	if len(leafMatches) > 1 {
		sort.Strings(leafPaths)
		return nil, "", false, newFindingsError(
			"ambiguous case-colliding base commit findings entries for %s: %s",
			prescreens.RedactSecretsInText(gitRelPath),
			prescreens.RedactSecretsInText(strings.Join(leafPaths, ", ")),
		)
	}
	return nil, leafMatches[0].oid, true, nil
}

func resolveBaseBlobOID(
	ctx context.Context,
	resolvedTop, compareRef, gitRelPath string,
	caseInsensitive bool,
) (string, bool, error) {
	segs := strings.Split(strings.Trim(gitRelPath, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return "", false, nil
	}
	const maxFanout = 16
	curTrees := []baseTreeNode{{oid: compareRef, prefix: ""}}
	for idx, seg := range segs {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		isLeaf := idx == len(segs)-1
		nextTrees, leafOID, leafFound, err := stepBaseTreeLevel(
			ctx, resolvedTop, compareRef, gitRelPath, seg, idx, isLeaf, caseInsensitive, curTrees, maxFanout,
		)
		if err != nil {
			return "", false, err
		}
		if isLeaf {
			return leafOID, leafFound, nil
		}
		if len(nextTrees) == 0 {
			return "", false, nil
		}
		curTrees = nextTrees
	}
	return "", false, nil
}

func loadStagedProjectFindings(
	ctx context.Context,
	root string,
	cfg *config.Config,
	opts ListOptions,
) (*loadedFindingsList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normFilter, err := normalizeListStatusFilter(opts.StatusFilter)
	if err != nil {
		return nil, err
	}
	maxFollowups := cfg.Hygiene.MaxFollowupsBeforeCheckin

	var rawBranch string
	if opts.Branch == nil {
		rawBranch = detectGitBranch(ctx, root)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	} else {
		rawBranch = *opts.Branch
	}
	effectiveBranch, err := sanitizeFindingsInput(rawBranch, "branch", false)
	if err != nil {
		return nil, err
	}

	target, err := resolveProjectFindingsTarget(root, cfg, effectiveBranch)
	if err != nil {
		return nil, err
	}

	gitTop, topErr := gitutil.RepoRoot(ctx, root)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if topErr != nil {
		// Outside a git repository, fall back to normal project ledger inspection.
		return listProjectFindings(root, cfg, effectiveBranch, normFilter, maxFollowups)
	}
	resolvedTop, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, root)
	caseInsensitive := gitutil.IsGitIgnorecase(ctx, resolvedTop)
	gitRelPath := joinGitPathFindings(repoSubpath, target.fileLabel)

	entries, lsStderr, lsErr := gitutil.ListStagedEntries(ctx, resolvedTop, caseInsensitive, gitRelPath)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if lsErr != nil {
		return nil, wrapFindingsError(
			lsErr,
			"unable to inspect staged index entry for %s: %s",
			prescreens.RedactSecretsInText(target.fileLabel),
			gitutil.FormatGitErrDetail(lsErr, lsStderr),
		)
	}

	emptyLoaded := &loadedFindingsList{
		result: newEmptyListResult(
			config.ModeProject, "", target.storageMode, target.fileLabel, effectiveBranch, normFilter, maxFollowups,
		),
		absFindingsPath: target.absFindings,
		relFindingsPath: target.relFindings,
	}

	entry, found, entryErr := resolveSingleStagedEntry(entries, gitRelPath, target.fileLabel, caseInsensitive, true)
	if entryErr != nil {
		return nil, entryErr
	}
	if !found {
		return emptyLoaded, nil
	}
	if err := validateCompareGitRef(entry.OID, "staged blob OID"); err != nil {
		return nil, err
	}

	blobText, exists, err := readGitBlobBounded(ctx, resolvedTop, entry.OID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return emptyLoaded, nil
	}
	if !utf8.ValidString(blobText) {
		return nil, wrapFindingsError(fsutil.ErrInvalidUTF8, "staged findings file is not valid UTF-8: %s", target.fileLabel)
	}

	return &loadedFindingsList{
		result: buildFindingsListResult(
			blobText, config.ModeProject, "", target.storageMode, target.fileLabel, effectiveBranch, normFilter, maxFollowups,
		),
		rawText:         blobText,
		absFindingsPath: target.absFindings,
		relFindingsPath: target.relFindings,
	}, nil
}

func findDeletedCommittedDroppedIDsInternal(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	opts HygieneOptions,
	loaded *loadedFindingsList,
) ([]string, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if cfg.Mode != config.ModeProject || loaded == nil || loaded.result == nil {
		return []string{}, 0, nil
	}

	diffBase := strings.TrimSpace(opts.DiffBase)
	baseRef := strings.TrimSpace(opts.BaseRef)
	if diffBase != "" {
		if err := validateCompareGitRef(diffBase, "diff base"); err != nil {
			return nil, 0, err
		}
	} else {
		if baseRef == "" {
			baseRef = strings.TrimSpace(cfg.Git.DefaultBranch)
		}
		if baseRef == "" {
			return []string{}, 0, nil
		}
		if err := validateCompareGitRef(baseRef, "base ref"); err != nil {
			return nil, 0, err
		}
	}

	gitTop, err := gitutil.RepoRoot(ctx, repoRoot)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, 0, ctxErr
	}
	if err != nil {
		return []string{}, 0, nil
	}
	resolvedTop, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, repoRoot)
	caseInsensitive := gitutil.IsGitIgnorecase(ctx, resolvedTop)

	ledgerRelPosix := loaded.result.File
	if ledgerRelPosix == "" {
		ledgerRelPosix = loaded.relFindingsPath
	}
	if ledgerRelPosix == "" {
		return []string{}, 0, nil
	}
	gitRelPath := joinGitPathFindings(repoSubpath, ledgerRelPosix)

	compareRef := diffBase
	if compareRef == "" {
		mbRes, mbErr := gitutil.RunGit(ctx, resolvedTop, "merge-base", baseRef, "HEAD")
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		if mbErr == nil {
			if mb := strings.TrimSpace(mbRes.Stdout); mb != "" && validateCompareGitRef(mb, "merge-base") == nil {
				compareRef = mb
			}
		}
		if compareRef == "" {
			compareRef = baseRef
		}
	}

	baseOID, exists, err := resolveBaseBlobOID(ctx, resolvedTop, compareRef, gitRelPath, caseInsensitive)
	if err != nil {
		return nil, 0, err
	}
	if !exists {
		return []string{}, 0, nil
	}
	baseText, exists, err := readGitBlobBounded(ctx, resolvedTop, baseOID)
	if err != nil {
		return nil, 0, err
	}
	if !exists {
		return []string{}, 0, nil
	}

	baseParsed := parseActiveFindingsLines(nits.SplitLFLines(baseText))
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
		return []string{}, 0, nil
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

	missingKeys := make(map[string]bool)
	for _, id := range baseDropped {
		key := strings.ToLower(strings.TrimSpace(id))
		if key != "" && !surviving[key] {
			missingKeys[key] = true
		}
	}
	// Fast path (P4): if all committed Dropped IDs survive in the active ledger,
	// skip archive disk reads entirely.
	if len(missingKeys) == 0 {
		return []string{}, 0, nil
	}

	var archiveFilesRead int
	if opts.StagedOnly {
		archiveFilesRead, err = resolveMissingIDsFromStagedArchives(ctx, resolvedTop, repoSubpath, ledgerRelPosix, loaded, caseInsensitive, missingKeys)
		if err != nil {
			return nil, 0, err
		}
	} else {
		archiveFilesRead = resolveMissingIDsFromArchives(repoRoot, loaded, missingKeys)
	}

	deleted := make([]string, 0, len(missingKeys))
	for _, id := range baseDropped {
		key := strings.ToLower(strings.TrimSpace(id))
		if missingKeys[key] {
			deleted = append(deleted, id)
		}
	}
	return deleted, archiveFilesRead, nil
}

func resolveMissingFindingIDsFromMarkdown(text string, missing map[string]bool) {
	lines := nits.SplitLFLines(text)
	for _, table := range findFindingsTablesInRange(lines, 0, len(lines)) {
		items, _ := parseTableItemsWithDiagnostics(table, false)
		for _, item := range items {
			key := strings.ToLower(strings.TrimSpace(item.ID))
			if key != "" {
				delete(missing, key)
				if len(missing) == 0 {
					return
				}
			}
		}
	}
}

func collectStagedArchiveDirOIDs(
	ctx context.Context,
	resolvedTop, archiveDirGit string,
	caseInsensitive bool,
) ([]string, map[string]string, error) {
	entries, lsStderr, lsErr := gitutil.ListStagedEntries(ctx, resolvedTop, caseInsensitive, archiveDirGit)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}
	if lsErr != nil {
		return nil, nil, wrapFindingsError(
			lsErr,
			"unable to inspect staged archive directory %s: %s",
			prescreens.RedactSecretsInText(archiveDirGit),
			gitutil.FormatGitErrDetail(lsErr, lsStderr),
		)
	}

	candCount := 0
	var uniqueOIDs []string
	oidPath := make(map[string]string)
	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		rel, inside := prescreens.ToRepoRel(ent.GitPath, archiveDirGit, caseInsensitive)
		if !inside {
			continue
		}
		if ent.IsLink {
			return nil, nil, wrapConfigError(
				fsutil.ErrSymlinkOrJunction,
				"refusing to read staged symlink archive: %s",
				prescreens.RedactSecretsInText(ent.GitPath),
			)
		}
		if rel == "." {
			if ent.NonReg {
				return nil, nil, newFindingsError(
					"refusing staged non-regular archive git mode %s at %s",
					ent.Mode,
					prescreens.RedactSecretsInText(ent.GitPath),
				)
			}
			continue
		}
		if strings.Contains(rel, "/") || !strings.HasSuffix(strings.ToLower(rel), ".md") {
			continue
		}
		if ent.NonReg {
			return nil, nil, newFindingsError(
				"refusing staged non-regular archive git mode %s at %s",
				ent.Mode,
				prescreens.RedactSecretsInText(ent.GitPath),
			)
		}
		candCount++
		if candCount > maxFindingsArchiveFiles {
			return nil, nil, newFindingsError(
				"staged archive directory %s exceeds %d-file safety limit",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxFindingsArchiveFiles,
			)
		}
		if err := validateCompareGitRef(ent.OID, "staged archive blob OID"); err != nil {
			return nil, nil, err
		}
		if _, seen := oidPath[ent.OID]; !seen {
			oidPath[ent.OID] = ent.GitPath
			uniqueOIDs = append(uniqueOIDs, ent.OID)
		}
	}
	return uniqueOIDs, oidPath, nil
}

func resolveStagedArchiveDirMissingIDs(
	ctx context.Context,
	resolvedTop, archiveDirGit string,
	caseInsensitive bool,
	missing map[string]bool,
	maxTotalBytes int64,
) (int, error) {
	// Phase 1: Inspect ALL staged entries under archiveDirGit before streaming
	// blobs so symlinks, non-regular modes, and file-count caps always fail closed.
	uniqueOIDs, oidPath, err := collectStagedArchiveDirOIDs(ctx, resolvedTop, archiveDirGit, caseInsensitive)
	if err != nil {
		return 0, err
	}
	if len(uniqueOIDs) == 0 || len(missing) == 0 {
		return 0, nil
	}

	// Phase 2: Stream deduplicated candidate blobs via gitutil.StreamBlobsBatch
	// with aggregate byte cap and early stop once all missing IDs are resolved.
	filesRead := 0
	streamErr := gitutil.StreamBlobsBatch(
		ctx,
		resolvedTop,
		uniqueOIDs,
		gitutil.BatchBlobOptions{
			MaxBlobBytes:  MaxFindingsFileBytes,
			MaxTotalBytes: maxTotalBytes,
		},
		func(blob gitutil.BatchBlob) (bool, error) {
			displayPath := oidPath[blob.OID]
			if displayPath == "" {
				displayPath = blob.OID
			}
			if !blob.Found {
				return false, newFindingsError(
					"staged findings archive blob %s missing from object database",
					prescreens.RedactSecretsInText(blob.OID),
				)
			}
			if blob.Oversize {
				return false, wrapFindingsError(
					gitutil.ErrOutputTooLarge,
					"staged findings archive %s exceeds maximum allowed size (%d bytes)",
					prescreens.RedactSecretsInText(displayPath),
					MaxFindingsFileBytes,
				)
			}
			if blob.ObjType != "blob" {
				return false, newFindingsError(
					"staged findings archive %s has unexpected git object type %q",
					prescreens.RedactSecretsInText(displayPath),
					prescreens.RedactSecretsInText(blob.ObjType),
				)
			}
			if !utf8.Valid(blob.Content) {
				return false, wrapFindingsError(
					fsutil.ErrInvalidUTF8,
					"staged findings archive is not valid UTF-8: %s",
					prescreens.RedactSecretsInText(displayPath),
				)
			}
			filesRead++
			resolveMissingFindingIDsFromMarkdown(string(blob.Content), missing)
			if len(missing) == 0 {
				return false, nil
			}
			return true, nil
		},
	)
	if streamErr != nil {
		if errors.Is(streamErr, gitutil.ErrBatchTotalBytesExceeded) {
			return filesRead, wrapFindingsError(
				streamErr,
				"staged findings archives in %s exceeded aggregate read limit (%d bytes)",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxTotalBytes,
			)
		}
		return filesRead, streamErr
	}
	return filesRead, nil
}

func resolveMissingIDsFromStagedArchives(
	ctx context.Context,
	resolvedTop, repoSubpath, ledgerRelPosix string,
	loaded *loadedFindingsList,
	caseInsensitive bool,
	missing map[string]bool,
) (int, error) {
	if loaded == nil || len(missing) == 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	var singleArchiveGit string
	var archiveDirGit string
	if loaded.result != nil && loaded.result.StorageMode == "per_branch_dir" {
		dirBase := loaded.relFindingsPath
		if dirBase == "" {
			dirBase = path.Dir(ledgerRelPosix)
		}
		archiveDirGit = joinGitPathFindings(repoSubpath, path.Join(dirBase, "archive"))
	} else {
		parentRel := path.Dir(ledgerRelPosix)
		if parentRel == "." || parentRel == "" {
			singleArchiveGit = joinGitPathFindings(repoSubpath, "findings-archive.md")
			archiveDirGit = joinGitPathFindings(repoSubpath, "findings/archive")
		} else {
			singleArchiveGit = joinGitPathFindings(repoSubpath, path.Join(parentRel, "findings-archive.md"))
			archiveDirGit = joinGitPathFindings(repoSubpath, path.Join(parentRel, "findings", "archive"))
		}
	}

	filesRead := 0
	if singleArchiveGit != "" {
		entries, lsStderr, lsErr := gitutil.ListStagedEntries(ctx, resolvedTop, caseInsensitive, singleArchiveGit)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return filesRead, ctxErr
		}
		if lsErr != nil {
			return filesRead, wrapFindingsError(
				lsErr,
				"unable to inspect staged archive %s: %s",
				prescreens.RedactSecretsInText(singleArchiveGit),
				gitutil.FormatGitErrDetail(lsErr, lsStderr),
			)
		}
		ent, found, entErr := resolveSingleStagedEntry(entries, singleArchiveGit, singleArchiveGit, caseInsensitive, false)
		if entErr != nil {
			return filesRead, entErr
		}
		if found {
			if err := validateCompareGitRef(ent.OID, "staged archive blob OID"); err != nil {
				return filesRead, err
			}
			text, exists, rerr := readGitBlobBounded(ctx, resolvedTop, ent.OID)
			if rerr != nil {
				return filesRead, rerr
			}
			if exists {
				if !utf8.ValidString(text) {
					return filesRead, wrapFindingsError(fsutil.ErrInvalidUTF8, "staged findings archive is not valid UTF-8: %s", prescreens.RedactSecretsInText(ent.GitPath))
				}
				filesRead++
				resolveMissingFindingIDsFromMarkdown(text, missing)
			}
		}
		if len(missing) == 0 {
			return filesRead, nil
		}
	}

	if archiveDirGit != "" {
		dirRead, err := resolveStagedArchiveDirMissingIDs(ctx, resolvedTop, archiveDirGit, caseInsensitive, missing, 4*MaxFindingsFileBytes)
		filesRead += dirRead
		if err != nil {
			return filesRead, err
		}
	}
	return filesRead, nil
}

func resolveMissingIDsFromArchives(repoRoot string, loaded *loadedFindingsList, missing map[string]bool) int {
	if loaded == nil || loaded.absFindingsPath == "" || len(missing) == 0 {
		return 0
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

	filesRead := 0
	if singleArchivePath != "" {
		if resolveArchiveSingleFileMissingIDs(repoRoot, singleArchivePath, missing) {
			filesRead++
		}
		if len(missing) == 0 {
			return filesRead
		}
	}
	for _, dir := range archiveDirs {
		filesRead += resolveArchiveDirMissingIDs(repoRoot, dir, missing)
		if len(missing) == 0 {
			return filesRead
		}
	}
	return filesRead
}

func resolveArchiveSingleFileMissingIDs(repoRoot, archivePath string, missing map[string]bool) bool {
	contained, err := assertContainedNoSymlinks(archivePath, repoRoot)
	if err != nil {
		return false
	}
	isLink, err := isSymlinkOrJunction(contained)
	if err != nil || isLink {
		return false
	}
	info, err := os.Stat(contained)
	if err != nil || info.IsDir() {
		return false
	}
	text, err := readRegularFileContained(contained, repoRoot, relToPosix(repoRoot, contained), false)
	if err != nil {
		return false
	}
	resolveMissingFindingIDsFromMarkdown(text, missing)
	return true
}

func resolveArchiveDirMissingIDs(repoRoot, archiveDir string, missing map[string]bool) int {
	contained, err := assertContainedNoSymlinks(archiveDir, repoRoot)
	if err != nil {
		return 0
	}
	info, err := os.Stat(contained)
	if err != nil || !info.IsDir() {
		return 0
	}
	dirRoot, err := os.OpenRoot(contained)
	if err != nil {
		return 0
	}
	defer dirRoot.Close()

	entries, err := os.ReadDir(contained)
	if err != nil {
		return 0
	}
	readCount := 0
	for _, entry := range entries {
		if len(missing) == 0 || readCount >= maxFindingsArchiveFiles {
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
		resolveMissingFindingIDsFromMarkdown(text, missing)
	}
	return readCount
}
