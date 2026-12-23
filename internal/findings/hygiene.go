package findings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxFindingsArchiveFiles = 512

// HygieneOptions configures CheckFindingsHygiene.
type HygieneOptions struct {
	BaseRef              string
	DiffBase             string
	StagedOnly           bool
	CommitRef            string
	Branch               string
	RequireCompleted     bool
	RequireZeroOpen      bool
	RequireClearedActive bool
	HomeDir              string
	Config               *config.Config
	Env                  map[string]string
	Platform             string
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
	UnclearedActiveCount   int                 `json:"uncleared_active_count"`
	UnclearedActiveIDs     []string            `json:"uncleared_active_ids"`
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
			DeletedDroppedIDs:  []string{},
			UnclearedActiveIDs: []string{},
		}
	}
	out := HygieneReport{
		OK:                     r.OK,
		Mode:                   prescreens.RedactSecretsInText(r.Mode),
		Check:                  redactCheckResult(r.Check),
		DeletedDroppedIDs:      prescreens.RedactStringSlice(r.DeletedDroppedIDs),
		MissingCompletionStamp: r.MissingCompletionStamp,
		UnclearedActiveCount:   r.UnclearedActiveCount,
		UnclearedActiveIDs:     prescreens.RedactStringSlice(r.UnclearedActiveIDs),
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
		DeletedDroppedIDs:  []string{},
		UnclearedActiveIDs: []string{},
	}
}

// CheckFindingsHygiene evaluates GATE-01 (findings ledger structural integrity,
// dropped-row retention, branch scoping, and optional completion/zero-open gates)
// and GATE-17 (2+ consecutive round same-file non-convergence warning).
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

	commitRef := strings.TrimSpace(opts.CommitRef)
	if opts.StagedOnly && commitRef != "" {
		return nil, newFindingsError("cannot combine StagedOnly and CommitRef in CheckFindingsHygiene")
	}
	if commitRef != "" {
		if err := validateCompareGitRef(commitRef, "commit ref"); err != nil {
			return nil, err
		}
	}

	listOpts := ListOptions{
		StatusFilter: "all",
		HomeDir:      opts.HomeDir,
		Env:          opts.Env,
		Platform:     opts.Platform,
	}
	if trimmedBranch := strings.TrimSpace(opts.Branch); trimmedBranch != "" {
		if strings.EqualFold(trimmedBranch, "HEAD") {
			empty := ""
			listOpts.Branch = &empty
		} else {
			listOpts.Branch = &trimmedBranch
		}
	}

	var loaded *loadedFindingsList
	if opts.StagedOnly && cfg.Mode == config.ModeProject {
		loaded, err = loadStagedProjectFindings(ctx, root, cfg, listOpts)
	} else if commitRef != "" && cfg.Mode == config.ModeProject {
		loaded, err = loadCommitProjectFindings(ctx, root, cfg, commitRef, listOpts)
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

	detachedHead := targetBranch == "" || strings.EqualFold(targetBranch, "HEAD")
	hasCompletionStamp := false
	if list.Exists && !detachedHead && (opts.RequireCompleted || list.StorageMode == "single_file") {
		hasCompletionStamp = hasBranchCompletionStampFromParsed(loaded.lines, loaded.fenced, loaded.sections, list.StorageMode, targetBranch)
	}
	branchCompleted := list.Exists && list.StorageMode == "single_file" && !detachedHead && hasCompletionStamp
	missingCompletion := opts.RequireCompleted && list.Exists && (detachedHead || !hasCompletionStamp)

	unclearedCap := list.TotalCount - list.DroppedCount
	if unclearedCap < 0 {
		unclearedCap = 0
	}
	unclearedActiveIDs := make([]string, 0, unclearedCap)
	if list.Exists && list.StorageMode == "single_file" {
		for _, item := range list.Items {
			if item.Category != "dropped" {
				unclearedActiveIDs = append(unclearedActiveIDs, item.ID)
			}
		}
	}

	hygieneCheck, ok := buildFindingsHygieneCheck(list, opts, targetBranch, deletedDroppedIDs, missingCompletion, branchCompleted)
	nonConvCheck := buildNonConvergenceCheck(list)

	return &HygieneReport{
		OK:                     ok,
		Mode:                   cfg.Mode,
		Check:                  hygieneCheck,
		NonConvergenceCheck:    &nonConvCheck,
		List:                   list,
		DeletedDroppedIDs:      deletedDroppedIDs,
		MissingCompletionStamp: missingCompletion,
		UnclearedActiveCount:   len(unclearedActiveIDs),
		UnclearedActiveIDs:     unclearedActiveIDs,
	}, nil
}

func buildFindingsHygieneCheck(
	list *FindingsListResult,
	opts HygieneOptions,
	targetBranch string,
	deletedDroppedIDs []string,
	missingCompletion bool,
	branchCompleted bool,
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
		if targetBranch == "" || strings.EqualFold(targetBranch, "HEAD") {
			failReasons = append(failReasons, "cannot verify completion stamp: unable to determine target branch (detached HEAD)")
		} else {
			failReasons = append(failReasons, fmt.Sprintf("missing completion stamp for branch %s", targetBranch))
		}
	}
	if list.Exists && list.StorageMode == "single_file" && (opts.RequireClearedActive || branchCompleted) {
		if opts.RequireZeroOpen {
			if remaining := list.ClosedCount + list.OpenFollowupCount; remaining > 0 {
				failReasons = append(failReasons, fmt.Sprintf(
					"%d uncleared active finding row(s) in single-file ledger (closed=%d, followup=%d); run 'stewardkit findings complete --summary \"...\"' to clear active rows while preserving Dropped rows",
					remaining, list.ClosedCount, list.OpenFollowupCount,
				))
			}
		} else {
			if unclearedCount := list.OpenCount + list.ClosedCount + list.OpenFollowupCount; unclearedCount > 0 {
				failReasons = append(failReasons, fmt.Sprintf(
					"%d uncleared active finding row(s) in completed single-file ledger (open=%d, closed=%d, followup=%d); run 'stewardkit findings complete --summary \"...\"' to clear active rows while preserving Dropped rows",
					unclearedCount, list.OpenCount, list.ClosedCount, list.OpenFollowupCount,
				))
			}
		}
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
			Detail: "no 2-round same-file non-convergence detected",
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
		Detail: fmt.Sprintf("2+ consecutive rounds on same file: %s — pause for owner design check-in", strings.Join(parts, ", ")),
	}
}

func hasCompletedBranchesRow(lines []string, fenced []bool, sections []mdSection, targetBranch string) bool {
	compSec := findSectionByKeywords(sections, []string{"completed branches"})
	if compSec == nil {
		return false
	}
	table := findTableInRangeWithMask(lines, fenced, compSec.startIdx+1, compSec.endIdx)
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

func hasPerBranchCompletedRow(lines []string, fenced []bool, sections []mdSection, targetBranch string) bool {
	table := findActiveBranchTableWithMask(lines, fenced, sections, "per_branch_dir")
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

func hasBranchCompletionStampFromParsed(lines []string, fenced []bool, sections []mdSection, storageMode, targetBranch string) bool {
	if hasCompletedBranchesRow(lines, fenced, sections, targetBranch) {
		return true
	}
	return storageMode == "per_branch_dir" && hasPerBranchCompletedRow(lines, fenced, sections, targetBranch)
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

func readStagedSingleFindingsFile(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	gitRelPath, displayLabel, fileKind string,
	rejectDirChildren bool,
) (string, bool, error) {
	if err := snap.CheckAncestors(ctx, []string{gitRelPath}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", false, ctxErr
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return "", false, wrapConfigError(
				err,
				"refusing to traverse staged symlink for %s: %s",
				prescreens.RedactSecretsInText(displayLabel),
				prescreens.RedactSecretsInText(err.Error()),
			)
		}
		return "", false, wrapFindingsError(
			err,
			"unable to inspect staged index entry for %s: %s",
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	if err := snap.LoadPaths(ctx, []string{gitRelPath}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", false, ctxErr
		}
		return "", false, wrapFindingsError(
			err,
			"unable to inspect staged index entry for %s: %s",
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	if rejectDirChildren {
		if childPath, hasDir := snap.HasPrefixChildren(gitRelPath); hasDir {
			if ent, ok := snap.Lookup(gitRelPath); ok && ent.IsLink {
				return "", false, wrapConfigError(
					fsutil.ErrSymlinkOrJunction,
					"refusing to read staged symlink: %s",
					prescreens.RedactSecretsInText(displayLabel),
				)
			}
			return "", false, newFindingsError(
				"staged directory exists at configured single-file findings path %s (%s)",
				prescreens.RedactSecretsInText(displayLabel),
				prescreens.RedactSecretsInText(childPath),
			)
		}
	}

	resMap, err := snap.ReadBlobs(ctx, []string{gitRelPath}, gitutil.StagedBlobValidation{
		MaxBlobBytes: MaxFindingsFileBytes,
		RequireUTF8:  true,
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", false, ctxErr
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return "", false, wrapConfigError(
				err,
				"refusing to traverse staged symlink for %s: %s",
				prescreens.RedactSecretsInText(displayLabel),
				prescreens.RedactSecretsInText(err.Error()),
			)
		}
		return "", false, wrapFindingsError(
			err,
			"unable to read staged %s %s: %s",
			fileKind,
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	res := resMap[gitRelPath]
	if !res.Found {
		return "", false, nil
	}
	if res.Err != nil {
		if errors.Is(res.Err, fsutil.ErrSymlinkOrJunction) {
			return "", false, wrapConfigError(
				fsutil.ErrSymlinkOrJunction,
				"refusing to read staged symlink: %s",
				prescreens.RedactSecretsInText(displayLabel),
			)
		}
		if errors.Is(res.Err, gitutil.ErrStagedNonRegular) {
			ent, _ := snap.Lookup(gitRelPath)
			return "", false, newFindingsError(
				"refusing staged non-regular git mode %s at %s",
				ent.Mode,
				prescreens.RedactSecretsInText(ent.GitPath),
			)
		}
		if errors.Is(res.Err, gitutil.ErrOutputTooLarge) {
			return "", false, wrapFindingsError(
				res.Err,
				"git blob %s exceeds maximum allowed size (%d bytes)",
				prescreens.RedactSecretsInText(displayLabel),
				MaxFindingsFileBytes,
			)
		}
		if errors.Is(res.Err, fsutil.ErrInvalidUTF8) {
			return "", false, wrapFindingsError(
				fsutil.ErrInvalidUTF8,
				"staged %s is not valid UTF-8: %s",
				fileKind,
				prescreens.RedactSecretsInText(displayLabel),
			)
		}
		return "", false, wrapFindingsError(
			res.Err,
			"unable to read staged %s %s: %s",
			fileKind,
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(res.Err.Error()),
		)
	}
	return res.Content, true, nil
}

func resolveBaseBlobOID(
	ctx context.Context,
	resolvedTop, compareRef, gitRelPath string,
	caseInsensitive bool,
) (string, bool, error) {
	cleanPath := strings.Trim(gitRelPath, "/")
	if cleanPath == "" || cleanPath == "." {
		return "", false, nil
	}
	existRes, existErr := gitutil.RunGit(ctx, resolvedTop, "cat-file", "-e", compareRef+"^{tree}")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, ctxErr
	}
	if existErr != nil {
		if existRes.ExitCode < 0 || gitutil.IsFatalCatFileStderr(existRes.Stderr) {
			return "", false, wrapFindingsError(
				existErr,
				"unable to inspect base commit tree %s: %s",
				prescreens.RedactSecretsInText(compareRef),
				gitutil.FormatGitErrDetail(existErr, existRes.Stderr),
			)
		}
		return "", false, nil
	}

	ent, exists, err := lookupCommitTreeEntry(ctx, resolvedTop, compareRef, cleanPath, caseInsensitive)
	if err != nil {
		return "", false, err
	}
	if !exists {
		return "", false, nil
	}
	if ent.mode == "120000" {
		return "", false, wrapFindingsError(
			fsutil.ErrSymlinkOrJunction,
			"refusing to read base commit symlink for %s (%s)",
			prescreens.RedactSecretsInText(cleanPath),
			prescreens.RedactSecretsInText(ent.gitPath),
		)
	}
	if ent.objType != "blob" || (ent.mode != "100644" && ent.mode != "100755") {
		return "", false, newFindingsError(
			"refusing base commit non-regular mode %s at %s",
			ent.mode,
			prescreens.RedactSecretsInText(ent.gitPath),
		)
	}
	return ent.oid, true, nil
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

	snap, snapErr := gitutil.OpenStagedSnapshot(ctx, root)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if snapErr != nil {
		// Outside a git repository, fall back to normal project ledger inspection.
		return listProjectFindings(root, cfg, effectiveBranch, normFilter, maxFollowups)
	}
	gitRelPath := snap.ToGitPath(target.fileLabel)

	blobText, exists, err := readStagedSingleFindingsFile(ctx, snap, gitRelPath, target.fileLabel, "findings file", true)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &loadedFindingsList{
			result: newEmptyListResult(
				config.ModeProject, "", target.storageMode, target.fileLabel, effectiveBranch, normFilter, maxFollowups,
			),
			absFindingsPath: target.absFindings,
			relFindingsPath: target.relFindings,
			stagedSnap:      snap,
		}, nil
	}

	res, lines, fenced, sections := buildFindingsListResultWithParsed(
		blobText, config.ModeProject, "", target.storageMode, target.fileLabel, effectiveBranch, normFilter, maxFollowups,
	)
	return &loadedFindingsList{
		result:          res,
		lines:           lines,
		fenced:          fenced,
		sections:        sections,
		absFindingsPath: target.absFindings,
		relFindingsPath: target.relFindings,
		stagedSnap:      snap,
	}, nil
}

type commitTreeEntry struct {
	mode    string
	objType string
	oid     string
	gitPath string
}

func parseLsTreeZOutput(raw string) []commitTreeEntry {
	if raw == "" {
		return nil
	}
	var out []commitTreeEntry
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
		out = append(out, commitTreeEntry{
			mode:    fields[0],
			objType: fields[1],
			oid:     fields[2],
			gitPath: name,
		})
	}
	return out
}

func isValidGitOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		c := oid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func lookupCommitTreeEntryCaseInsensitive(
	ctx context.Context,
	resolvedTop, commitRef, cleanPath string,
) (commitTreeEntry, bool, error) {
	rawSegs := strings.Split(cleanPath, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		if s != "" && s != "." {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return commitTreeEntry{}, false, nil
	}

	curTreeSpec := commitRef + "^{tree}"
	matchedSegs := make([]string, 0, len(segs))
	for i, seg := range segs {
		lsRes, lsErr := gitutil.RunGit(ctx, resolvedTop, "-c", "core.quotepath=false", "ls-tree", "-z", curTreeSpec)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return commitTreeEntry{}, false, ctxErr
		}
		if lsErr != nil {
			return commitTreeEntry{}, false, wrapFindingsError(
				lsErr,
				"unable to inspect commit tree %s at %s: %s",
				prescreens.RedactSecretsInText(commitRef),
				prescreens.RedactSecretsInText(cleanPath),
				gitutil.FormatGitErrDetail(lsErr, lsRes.Stderr),
			)
		}

		var matches []commitTreeEntry
		var symlinkMatch *commitTreeEntry
		for _, ent := range parseLsTreeZOutput(lsRes.Stdout) {
			if !strings.EqualFold(ent.gitPath, seg) {
				continue
			}
			matches = append(matches, ent)
			if ent.mode == "120000" && symlinkMatch == nil {
				e := ent
				symlinkMatch = &e
			}
		}

		// Sticky symlink taint (fail-closed): if ANY case-folded match has mode
		// 120000, refuse immediately even when an exact-case regular file or
		// directory also exists alongside it.
		if symlinkMatch != nil {
			symPath := strings.Join(append(matchedSegs[:len(matchedSegs):len(matchedSegs)], symlinkMatch.gitPath), "/")
			return commitTreeEntry{}, false, wrapFindingsError(
				fsutil.ErrSymlinkOrJunction,
				"refusing to traverse committed symlink %s for %s",
				prescreens.RedactSecretsInText(symPath),
				prescreens.RedactSecretsInText(cleanPath),
			)
		}

		if len(matches) == 0 {
			return commitTreeEntry{}, false, nil
		}
		if len(matches) > 1 {
			colliding := make([]string, 0, len(matches))
			for _, m := range matches {
				p := strings.Join(append(matchedSegs[:len(matchedSegs):len(matchedSegs)], m.gitPath), "/")
				colliding = append(colliding, prescreens.RedactSecretsInText(p))
			}
			slices.Sort(colliding)
			return commitTreeEntry{}, false, newFindingsError(
				"ambiguous case-colliding entries in commit tree %s for %s: %s",
				prescreens.RedactSecretsInText(commitRef),
				prescreens.RedactSecretsInText(cleanPath),
				strings.Join(colliding, ", "),
			)
		}

		match := matches[0]
		matchedSegs = append(matchedSegs, match.gitPath)
		if i == len(segs)-1 {
			match.gitPath = strings.Join(matchedSegs, "/")
			return match, true, nil
		}
		if match.mode != "040000" || match.objType != "tree" {
			return commitTreeEntry{}, false, nil
		}
		if !isValidGitOID(match.oid) {
			return commitTreeEntry{}, false, newFindingsError(
				"invalid git tree OID %q in commit tree %s at %s",
				prescreens.RedactSecretsInText(match.oid),
				prescreens.RedactSecretsInText(commitRef),
				prescreens.RedactSecretsInText(strings.Join(matchedSegs, "/")),
			)
		}
		curTreeSpec = match.oid
	}
	return commitTreeEntry{}, false, nil
}

func lookupCommitTreeEntry(
	ctx context.Context,
	resolvedTop, commitRef, gitRelPath string,
	caseInsensitive bool,
) (commitTreeEntry, bool, error) {
	cleanPath := strings.Trim(gitRelPath, "/")
	if cleanPath == "" || cleanPath == "." {
		return commitTreeEntry{}, false, nil
	}
	if caseInsensitive {
		return lookupCommitTreeEntryCaseInsensitive(ctx, resolvedTop, commitRef, cleanPath)
	}
	lsRes, lsErr := gitutil.RunGit(ctx, resolvedTop, "-c", "core.quotepath=false", "ls-tree", "-z", commitRef, "--", ":(literal)"+cleanPath)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return commitTreeEntry{}, false, ctxErr
	}
	if lsErr != nil {
		return commitTreeEntry{}, false, wrapFindingsError(
			lsErr,
			"unable to inspect commit tree %s at %s: %s",
			prescreens.RedactSecretsInText(commitRef),
			prescreens.RedactSecretsInText(cleanPath),
			gitutil.FormatGitErrDetail(lsErr, lsRes.Stderr),
		)
	}
	if entries := parseLsTreeZOutput(lsRes.Stdout); len(entries) > 0 {
		return entries[0], true, nil
	}
	for parent := path.Dir(cleanPath); parent != "." && parent != "" && parent != "/"; parent = path.Dir(parent) {
		pRes, pErr := gitutil.RunGit(ctx, resolvedTop, "-c", "core.quotepath=false", "ls-tree", "-z", commitRef, "--", ":(literal)"+parent)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return commitTreeEntry{}, false, ctxErr
		}
		if pErr != nil {
			return commitTreeEntry{}, false, wrapFindingsError(
				pErr,
				"unable to inspect commit tree %s at %s: %s",
				prescreens.RedactSecretsInText(commitRef),
				prescreens.RedactSecretsInText(parent),
				gitutil.FormatGitErrDetail(pErr, pRes.Stderr),
			)
		}
		if pEntries := parseLsTreeZOutput(pRes.Stdout); len(pEntries) > 0 {
			if pEntries[0].mode == "120000" {
				return commitTreeEntry{}, false, wrapFindingsError(
					fsutil.ErrSymlinkOrJunction,
					"refusing to traverse committed symlink %s for %s",
					prescreens.RedactSecretsInText(pEntries[0].gitPath),
					prescreens.RedactSecretsInText(cleanPath),
				)
			}
			break
		}
	}
	return commitTreeEntry{}, false, nil
}

func readCommitRegularBlob(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	ent commitTreeEntry,
	displayLabel, fileKind string,
) (string, error) {
	if ent.mode == "120000" {
		return "", wrapConfigError(
			fsutil.ErrSymlinkOrJunction,
			"refusing to read committed symlink: %s",
			prescreens.RedactSecretsInText(displayLabel),
		)
	}
	if ent.objType != "blob" || (ent.mode != "100644" && ent.mode != "100755") {
		return "", newFindingsError(
			"refusing committed non-regular git mode %s at %s",
			ent.mode,
			prescreens.RedactSecretsInText(displayLabel),
		)
	}
	text, exists, err := snap.ReadBlobBounded(ctx, ent.oid, MaxFindingsFileBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if errors.Is(err, gitutil.ErrOutputTooLarge) {
			return "", wrapFindingsError(
				err,
				"git blob %s exceeds maximum allowed size (%d bytes)",
				prescreens.RedactSecretsInText(displayLabel),
				MaxFindingsFileBytes,
			)
		}
		return "", wrapFindingsError(
			err,
			"unable to read committed %s %s: %s",
			fileKind,
			prescreens.RedactSecretsInText(displayLabel),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}
	if !exists {
		return "", newFindingsError(
			"committed %s blob missing for %s",
			fileKind,
			prescreens.RedactSecretsInText(displayLabel),
		)
	}
	if !utf8.ValidString(text) {
		return "", wrapFindingsError(
			fsutil.ErrInvalidUTF8,
			"committed %s is not valid UTF-8: %s",
			fileKind,
			prescreens.RedactSecretsInText(displayLabel),
		)
	}
	return text, nil
}

func loadCommitProjectFindings(
	ctx context.Context,
	root string,
	cfg *config.Config,
	commitRef string,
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

	relFindings, err := config.ValidateRelPath(cfg.Docs.Findings, "docs.findings", false)
	if err != nil {
		return nil, err
	}

	snap, snapErr := gitutil.OpenStagedSnapshot(ctx, root)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if snapErr != nil {
		return nil, wrapFindingsError(
			snapErr,
			"unable to open git repository for commit %s: %s",
			prescreens.RedactSecretsInText(commitRef),
			prescreens.RedactSecretsInText(snapErr.Error()),
		)
	}
	resolvedTop := snap.GitToplevel()

	existRes, existErr := gitutil.RunGit(ctx, resolvedTop, "cat-file", "-e", commitRef+"^{tree}")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if existErr != nil {
		return nil, wrapFindingsError(
			existErr,
			"unable to resolve commit tree %s: %s",
			prescreens.RedactSecretsInText(commitRef),
			gitutil.FormatGitErrDetail(existErr, existRes.Stderr),
		)
	}

	relFindingsGit := snap.ToGitPath(relFindings)
	baseEnt, baseExists, err := lookupCommitTreeEntry(ctx, resolvedTop, commitRef, relFindingsGit, snap.CaseInsensitive())
	if err != nil {
		return nil, err
	}
	if baseExists && baseEnt.mode == "120000" {
		return nil, wrapConfigError(
			fsutil.ErrSymlinkOrJunction,
			"refusing to read committed symlink: %s",
			prescreens.RedactSecretsInText(relFindings),
		)
	}

	isSingleFile := strings.HasSuffix(strings.ToLower(relFindings), ".md") ||
		(baseExists && baseEnt.objType == "blob" && (baseEnt.mode == "100644" || baseEnt.mode == "100755"))

	var (
		storageMode  string
		fileLabel    string
		targetEnt    commitTreeEntry
		targetExists bool
	)
	if isSingleFile {
		if baseExists && baseEnt.objType == "tree" {
			return nil, newFindingsError(
				"docs.findings path is a directory, not a file in commit %s: %s",
				prescreens.RedactSecretsInText(commitRef),
				prescreens.RedactSecretsInText(relFindings),
			)
		}
		if baseExists && (baseEnt.objType != "blob" || (baseEnt.mode != "100644" && baseEnt.mode != "100755")) {
			return nil, newFindingsError(
				"refusing committed non-regular git mode %s at %s",
				baseEnt.mode,
				prescreens.RedactSecretsInText(relFindings),
			)
		}
		storageMode = "single_file"
		fileLabel = relFindings
		targetEnt = baseEnt
		targetExists = baseExists
	} else {
		if baseExists && baseEnt.objType != "tree" {
			return nil, newFindingsError(
				"docs.findings directory path is not a directory in commit %s (mode %s): %s",
				prescreens.RedactSecretsInText(commitRef),
				baseEnt.mode,
				prescreens.RedactSecretsInText(relFindings),
			)
		}
		if effectiveBranch == "" || strings.EqualFold(effectiveBranch, "HEAD") {
			return nil, newFindingsError(
				"unable to determine active branch for per-branch findings directory; pass --branch explicitly",
			)
		}
		slug, slugErr := SlugifyBranchName(effectiveBranch)
		if slugErr != nil {
			return nil, slugErr
		}
		if strings.EqualFold(slug+".md", "readme.md") {
			return nil, newFindingsError("refusing to target README.md as a branch findings file")
		}
		storageMode = "per_branch_dir"
		fileLabel = path.Join(relFindings, slug+".md")
		if baseExists {
			targetGitPath := snap.ToGitPath(fileLabel)
			targetEnt, targetExists, err = lookupCommitTreeEntry(ctx, resolvedTop, commitRef, targetGitPath, snap.CaseInsensitive())
			if err != nil {
				return nil, err
			}
		}
	}

	if !targetExists {
		return &loadedFindingsList{
			result: newEmptyListResult(
				config.ModeProject, "", storageMode, fileLabel, effectiveBranch, normFilter, maxFollowups,
			),
			relFindingsPath: relFindings,
			stagedSnap:      snap,
		}, nil
	}

	blobText, err := readCommitRegularBlob(ctx, snap, targetEnt, fileLabel, "findings file")
	if err != nil {
		return nil, err
	}
	res, lines, fenced, sections := buildFindingsListResultWithParsed(
		blobText, config.ModeProject, "", storageMode, fileLabel, effectiveBranch, normFilter, maxFollowups,
	)
	return &loadedFindingsList{
		result:          res,
		lines:           lines,
		fenced:          fenced,
		sections:        sections,
		relFindingsPath: relFindings,
		stagedSnap:      snap,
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

	snap := loaded.stagedSnap
	if snap == nil {
		var snapErr error
		snap, snapErr = gitutil.OpenStagedSnapshot(ctx, repoRoot)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		if snapErr != nil {
			return []string{}, 0, nil
		}
	}
	resolvedTop := snap.GitToplevel()

	ledgerRelPosix := loaded.result.File
	if ledgerRelPosix == "" {
		ledgerRelPosix = loaded.relFindingsPath
	}
	if ledgerRelPosix == "" {
		return []string{}, 0, nil
	}
	gitRelPath := snap.ToGitPath(ledgerRelPosix)

	compareRef := diffBase
	if compareRef == "" {
		targetRef := "HEAD"
		if trimmedCommit := strings.TrimSpace(opts.CommitRef); trimmedCommit != "" {
			targetRef = trimmedCommit
		}
		mbRes, mbErr := gitutil.RunGit(ctx, resolvedTop, "merge-base", baseRef, targetRef)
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

	baseOID, exists, err := resolveBaseBlobOID(ctx, resolvedTop, compareRef, gitRelPath, snap.CaseInsensitive())
	if err != nil {
		return nil, 0, err
	}
	if !exists {
		return []string{}, 0, nil
	}
	baseText, exists, err := snap.ReadBlobBounded(ctx, baseOID, MaxFindingsFileBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, wrapFindingsError(err, "%s", prescreens.RedactSecretsInText(err.Error()))
	}
	if !exists {
		return []string{}, 0, nil
	}

	baseParsed := parseActiveFindingsLines(mdutil.SplitLFLines(baseText))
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
		archiveFilesRead, err = resolveMissingIDsFromStagedArchives(ctx, snap, ledgerRelPosix, loaded, missingKeys)
		if err != nil {
			return nil, 0, err
		}
	} else if trimmedCommit := strings.TrimSpace(opts.CommitRef); trimmedCommit != "" {
		archiveFilesRead, err = resolveMissingIDsFromCommitArchives(ctx, snap, trimmedCommit, ledgerRelPosix, loaded, missingKeys)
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
	doc := mdutil.ParseGFM(text, mdutil.ParseOptions{})
	lines := doc.Lines
	fenced := doc.FencedCodeLineMask()
	for _, table := range findFindingsTablesInRangeWithMask(lines, fenced, 0, len(lines)) {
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

func resolveStagedArchiveDirMissingIDs(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	archiveDirGit string,
	missing map[string]bool,
	maxTotalBytes int64,
) (int, error) {
	if len(missing) == 0 {
		return 0, nil
	}
	filesRead := 0
	streamErr := snap.StreamPrefixBlobs(
		ctx,
		archiveDirGit,
		gitutil.StagedBlobValidation{
			MaxBlobBytes:  MaxFindingsFileBytes,
			MaxTotalBytes: maxTotalBytes,
			MaxFiles:      maxFindingsArchiveFiles,
			RequireUTF8:   true,
		},
		func(_ gitutil.StagedIndexEntry, relUnder string) bool {
			return !strings.Contains(relUnder, "/") && strings.HasSuffix(strings.ToLower(relUnder), ".md")
		},
		func(blob gitutil.StagedPrefixBlob) (bool, error) {
			filesRead++
			resolveMissingFindingIDsFromMarkdown(string(blob.Content), missing)
			return len(missing) > 0, nil
		},
	)
	if streamErr != nil {
		if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
			return filesRead, streamErr
		}
		if errors.Is(streamErr, fsutil.ErrSymlinkOrJunction) {
			return filesRead, wrapConfigError(streamErr, "%s", prescreens.RedactSecretsInText(streamErr.Error()))
		}
		if errors.Is(streamErr, gitutil.ErrBatchTotalBytesExceeded) {
			return filesRead, wrapFindingsError(
				streamErr,
				"staged findings archives in %s exceeded aggregate read limit (%d bytes)",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxTotalBytes,
			)
		}
		return filesRead, wrapFindingsError(streamErr, "%s", prescreens.RedactSecretsInText(streamErr.Error()))
	}
	return filesRead, nil
}

func resolveMissingIDsFromStagedArchives(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	ledgerRelPosix string,
	loaded *loadedFindingsList,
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
		archiveDirGit = snap.ToGitPath(path.Join(dirBase, "archive"))
	} else {
		parentRel := path.Dir(ledgerRelPosix)
		if parentRel == "." || parentRel == "" {
			singleArchiveGit = snap.ToGitPath("findings-archive.md")
			archiveDirGit = snap.ToGitPath("findings/archive")
		} else {
			singleArchiveGit = snap.ToGitPath(path.Join(parentRel, "findings-archive.md"))
			archiveDirGit = snap.ToGitPath(path.Join(parentRel, "findings", "archive"))
		}
	}

	filesRead := 0
	if singleArchiveGit != "" {
		text, exists, rerr := readStagedSingleFindingsFile(ctx, snap, singleArchiveGit, singleArchiveGit, "findings archive", false)
		if rerr != nil {
			return filesRead, rerr
		}
		if exists {
			filesRead++
			resolveMissingFindingIDsFromMarkdown(text, missing)
		}
		if len(missing) == 0 {
			return filesRead, nil
		}
	}

	if archiveDirGit != "" {
		dirRead, err := resolveStagedArchiveDirMissingIDs(ctx, snap, archiveDirGit, missing, 4*MaxFindingsFileBytes)
		filesRead += dirRead
		if err != nil {
			return filesRead, err
		}
	}
	return filesRead, nil
}

func resolveCommitArchiveDirMissingIDs(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	commitRef, archiveDirGit string,
	missing map[string]bool,
	maxTotalBytes int64,
) (int, error) {
	if len(missing) == 0 {
		return 0, nil
	}
	resolvedTop := snap.GitToplevel()
	dirEnt, exists, err := lookupCommitTreeEntry(ctx, resolvedTop, commitRef, archiveDirGit, snap.CaseInsensitive())
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	if dirEnt.mode == "120000" {
		return 0, wrapConfigError(
			fsutil.ErrSymlinkOrJunction,
			"refusing to traverse committed symlink archive directory %s",
			prescreens.RedactSecretsInText(archiveDirGit),
		)
	}
	if dirEnt.objType != "tree" {
		if dirEnt.mode != "100644" && dirEnt.mode != "100755" {
			return 0, newFindingsError(
				"refusing committed non-regular git mode %s at %s",
				dirEnt.mode,
				prescreens.RedactSecretsInText(archiveDirGit),
			)
		}
		return 0, nil
	}

	lsRes, lsErr := gitutil.RunGit(ctx, resolvedTop, "-c", "core.quotepath=false", "ls-tree", "-z", dirEnt.oid)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if lsErr != nil {
		return 0, wrapFindingsError(
			lsErr,
			"unable to list committed archive directory %s: %s",
			prescreens.RedactSecretsInText(archiveDirGit),
			gitutil.FormatGitErrDetail(lsErr, lsRes.Stderr),
		)
	}

	var uniqueOIDs []string
	pathsByOID := make(map[string][]string)
	matchedCount := 0
	archiveBasePath := dirEnt.gitPath
	if archiveBasePath == "" {
		archiveBasePath = archiveDirGit
	}
	for _, child := range parseLsTreeZOutput(lsRes.Stdout) {
		childPath := path.Join(archiveBasePath, child.gitPath)
		if child.mode == "120000" {
			return 0, wrapConfigError(
				fsutil.ErrSymlinkOrJunction,
				"refusing to read committed symlink archive %s",
				prescreens.RedactSecretsInText(childPath),
			)
		}
		if child.objType == "tree" || !strings.HasSuffix(strings.ToLower(child.gitPath), ".md") {
			continue
		}
		if child.objType != "blob" || (child.mode != "100644" && child.mode != "100755") {
			return 0, newFindingsError(
				"refusing committed non-regular git mode %s at %s",
				child.mode,
				prescreens.RedactSecretsInText(childPath),
			)
		}
		matchedCount++
		if matchedCount > maxFindingsArchiveFiles {
			return 0, wrapFindingsError(
				gitutil.ErrStagedFileLimitExceeded,
				"committed findings archives in %s exceeded maximum file limit (%d)",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxFindingsArchiveFiles,
			)
		}
		if _, seen := pathsByOID[child.oid]; !seen {
			uniqueOIDs = append(uniqueOIDs, child.oid)
		}
		pathsByOID[child.oid] = append(pathsByOID[child.oid], childPath)
	}
	if len(uniqueOIDs) == 0 {
		return 0, nil
	}

	filesRead := 0
	var totalLogicalBytes int64
	streamErr := gitutil.StreamBlobsBatch(ctx, resolvedTop, uniqueOIDs, gitutil.BatchBlobOptions{
		MaxBlobBytes:  MaxFindingsFileBytes,
		MaxTotalBytes: maxTotalBytes,
	}, func(blob gitutil.BatchBlob) (bool, error) {
		targets := pathsByOID[blob.OID]
		firstPath := blob.OID
		if len(targets) > 0 {
			firstPath = targets[0]
		}
		safeFirst := prescreens.RedactSecretsInText(firstPath)
		if blob.Oversize {
			return false, wrapFindingsError(
				gitutil.ErrOutputTooLarge,
				"committed findings archive %s exceeds maximum allowed size (%d bytes)",
				safeFirst,
				MaxFindingsFileBytes,
			)
		}
		if !blob.Found {
			return false, wrapFindingsError(
				gitutil.ErrStagedBlobMissing,
				"committed findings archive blob missing: %s",
				prescreens.RedactSecretsInText(blob.OID),
			)
		}
		if blob.ObjType != "blob" {
			return false, wrapFindingsError(
				gitutil.ErrStagedNonBlob,
				"committed findings archive %s has non-blob type %q",
				safeFirst,
				prescreens.RedactSecretsInText(blob.ObjType),
			)
		}
		if !utf8.Valid(blob.Content) {
			return false, wrapFindingsError(
				fsutil.ErrInvalidUTF8,
				"committed findings archive is not valid UTF-8: %s",
				safeFirst,
			)
		}
		blobLen := int64(len(blob.Content))
		if blobLen > 0 && int64(len(targets)) > (maxTotalBytes-totalLogicalBytes)/blobLen {
			return false, wrapFindingsError(
				gitutil.ErrBatchTotalBytesExceeded,
				"committed findings archives in %s exceeded aggregate read limit (%d bytes)",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxTotalBytes,
			)
		}
		totalLogicalBytes += int64(len(targets)) * blobLen
		filesRead++
		resolveMissingFindingIDsFromMarkdown(string(blob.Content), missing)
		return len(missing) > 0, nil
	})
	if streamErr != nil {
		if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
			return filesRead, streamErr
		}
		if errors.Is(streamErr, gitutil.ErrBatchTotalBytesExceeded) {
			return filesRead, wrapFindingsError(
				streamErr,
				"committed findings archives in %s exceeded aggregate read limit (%d bytes)",
				prescreens.RedactSecretsInText(archiveDirGit),
				maxTotalBytes,
			)
		}
		var fe *FindingsError
		if errors.As(streamErr, &fe) {
			return filesRead, streamErr
		}
		return filesRead, wrapFindingsError(streamErr, "%s", prescreens.RedactSecretsInText(streamErr.Error()))
	}
	return filesRead, nil
}

func resolveMissingIDsFromCommitArchives(
	ctx context.Context,
	snap *gitutil.StagedSnapshot,
	commitRef, ledgerRelPosix string,
	loaded *loadedFindingsList,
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
		archiveDirGit = snap.ToGitPath(path.Join(dirBase, "archive"))
	} else {
		parentRel := path.Dir(ledgerRelPosix)
		if parentRel == "." || parentRel == "" {
			singleArchiveGit = snap.ToGitPath("findings-archive.md")
			archiveDirGit = snap.ToGitPath("findings/archive")
		} else {
			singleArchiveGit = snap.ToGitPath(path.Join(parentRel, "findings-archive.md"))
			archiveDirGit = snap.ToGitPath(path.Join(parentRel, "findings", "archive"))
		}
	}

	filesRead := 0
	if singleArchiveGit != "" {
		ent, exists, err := lookupCommitTreeEntry(ctx, snap.GitToplevel(), commitRef, singleArchiveGit, snap.CaseInsensitive())
		if err != nil {
			return filesRead, err
		}
		if exists {
			if ent.mode == "120000" {
				return filesRead, wrapFindingsError(
					fsutil.ErrSymlinkOrJunction,
					"refusing to read committed symlink: %s",
					prescreens.RedactSecretsInText(singleArchiveGit),
				)
			}
			if ent.objType != "tree" {
				text, rerr := readCommitRegularBlob(ctx, snap, ent, singleArchiveGit, "findings archive")
				if rerr != nil {
					return filesRead, rerr
				}
				filesRead++
				resolveMissingFindingIDsFromMarkdown(text, missing)
				if len(missing) == 0 {
					return filesRead, nil
				}
			}
		}
	}
	if archiveDirGit != "" {
		dirRead, err := resolveCommitArchiveDirMissingIDs(ctx, snap, commitRef, archiveDirGit, missing, 4*MaxFindingsFileBytes)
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
