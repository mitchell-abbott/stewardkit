package findings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

var (
	findingRoundIDRE = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])R([0-9]+)(?:[-_]|$)`)
	fileLineSuffixRE = regexp.MustCompile(`:[0-9][0-9:-]*$`)
	fileHashLineRE   = regexp.MustCompile(`#L[0-9]+(?:-L?[0-9]+)?$`)

	// knownSummaryFileExts is seeded in init() from the canonical 27-language and
	// 9-companion-format registries in prescreens plus summaryDocConfigSupplementExts.
	knownSummaryFileExts map[string]bool

	summaryDocConfigSupplementExts = []string{
		".md", ".markdown", ".mdx", ".rst", ".adoc", ".txt",
		".mod", ".sum", ".ini", ".cfg", ".conf", ".env",
		".svg", ".csv", ".tsv", ".mk", ".cmake", ".gradle",
		".hcl", ".tfvars", ".proto", ".graphql", ".gql",
		".lock", ".properties", ".plist", ".nix", ".bazel", ".bzl",
	}
)

func init() {
	exts := make(map[string]bool, 128)
	addExt := func(raw string) {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			return
		}
		if !strings.HasPrefix(lower, ".") {
			lower = "." + lower
		}
		exts[lower] = true
	}
	for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
		for _, ext := range cap.AllExtensions() {
			addExt(ext)
		}
	}
	for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
		for _, ext := range cap.AllExtensions() {
			addExt(ext)
		}
	}
	for _, ext := range summaryDocConfigSupplementExts {
		addExt(ext)
	}
	knownSummaryFileExts = exts
}

// IsKnownSummaryFileExt reports whether ext (case-insensitive, with or without
// a leading '.') is recognized for summary file-path extraction across all 27
// canonical languages, all 9 companion format families, and the documented
// non-code doc/config supplement.
func IsKnownSummaryFileExt(ext string) bool {
	lower := strings.ToLower(strings.TrimSpace(ext))
	if lower == "" {
		return false
	}
	if !strings.HasPrefix(lower, ".") {
		lower = "." + lower
	}
	return knownSummaryFileExts[lower]
}

// ListOptions configures ListFindings.
type ListOptions struct {
	StatusFilter string  // "" or "all" | "open" | "closed" | "dropped" | "followup"
	Branch       *string // nil -> auto-detect current git branch
	HomeDir      string
	Env          map[string]string
	Platform     string
}

// FindingItem represents a single active finding row parsed from a findings ledger.
type FindingItem struct {
	ID       string `json:"id"`
	Triage   string `json:"triage"`
	Bar      string `json:"bar"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
	Category string `json:"category"`
}

// RedactedCopy returns a copy of FindingItem with defense-in-depth secret
// redaction across every string field.
func (f FindingItem) RedactedCopy() FindingItem {
	return FindingItem{
		ID:       prescreens.RedactSecretsInText(f.ID),
		Triage:   prescreens.RedactSecretsInText(f.Triage),
		Bar:      prescreens.RedactSecretsInText(f.Bar),
		Status:   prescreens.RedactSecretsInText(f.Status),
		Summary:  prescreens.RedactSecretsInText(f.Summary),
		Category: prescreens.RedactSecretsInText(f.Category),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (f FindingItem) MarshalJSON() ([]byte, error) {
	type alias FindingItem
	return prescreens.MarshalJSONNoEscape(alias(f.RedactedCopy()))
}

// NonConvergenceWarning records a file appearing in non-dropped Bar findings
// across 2 or more consecutive review rounds.
type NonConvergenceWarning struct {
	File       string   `json:"file"`
	Rounds     []int    `json:"rounds"`
	FindingIDs []string `json:"finding_ids"`
	Detail     string   `json:"detail"`
}

// RedactedCopy returns a deep, non-mutating copy of NonConvergenceWarning with
// non-nil slices and defense-in-depth secret redaction.
func (w NonConvergenceWarning) RedactedCopy() NonConvergenceWarning {
	rounds := make([]int, len(w.Rounds))
	copy(rounds, w.Rounds)
	return NonConvergenceWarning{
		File:       prescreens.RedactSecretsInText(w.File),
		Rounds:     rounds,
		FindingIDs: prescreens.RedactStringSlice(w.FindingIDs),
		Detail:     prescreens.RedactSecretsInText(w.Detail),
	}
}

// MarshalJSON guarantees non-nil slice serialization ([] instead of null),
// defense-in-depth secret redaction, and SetEscapeHTML(false).
func (w NonConvergenceWarning) MarshalJSON() ([]byte, error) {
	type alias NonConvergenceWarning
	return prescreens.MarshalJSONNoEscape(alias(w.RedactedCopy()))
}

// FindingsListResult is the structured result returned by ListFindings.
type FindingsListResult struct {
	Mode                      string                  `json:"mode"`
	StateMode                 string                  `json:"state_mode"`
	StorageMode               string                  `json:"storage_mode"`
	File                      string                  `json:"file"`
	Branch                    string                  `json:"branch"`
	Exists                    bool                    `json:"exists"`
	StatusFilter              string                  `json:"status_filter"`
	TotalCount                int                     `json:"total_count"`
	OpenCount                 int                     `json:"open_count"`
	ClosedCount               int                     `json:"closed_count"`
	DroppedCount              int                     `json:"dropped_count"`
	OpenFollowupCount         int                     `json:"open_followup_count"`
	MaxFollowupsBeforeCheckin int                     `json:"max_followups_before_checkin"`
	FollowupCheckinRequired   bool                    `json:"followup_checkin_required"`
	MissingDropReasons        []string                `json:"missing_drop_reasons"`
	DuplicateIDs              []string                `json:"duplicate_ids"`
	UnknownStatuses           []string                `json:"unknown_statuses"`
	MalformedRows             []string                `json:"malformed_rows"`
	MixedActiveBranches       []string                `json:"mixed_active_branches"`
	NonConvergenceWarnings    []NonConvergenceWarning `json:"non_convergence_warnings"`
	NonConvergenceWarning     bool                    `json:"non_convergence_warning"`
	Items                     []FindingItem           `json:"items"`
}

// RedactedCopy returns a deep, non-mutating copy of FindingsListResult with
// guaranteed non-nil slices ([] rather than null) and defense-in-depth secret
// redaction across every string field, slice element, warning, and FindingItem.
func (r *FindingsListResult) RedactedCopy() FindingsListResult {
	if r == nil {
		return FindingsListResult{
			MissingDropReasons:     []string{},
			DuplicateIDs:           []string{},
			UnknownStatuses:        []string{},
			MalformedRows:          []string{},
			MixedActiveBranches:    []string{},
			NonConvergenceWarnings: []NonConvergenceWarning{},
			Items:                  []FindingItem{},
		}
	}
	items := make([]FindingItem, len(r.Items))
	for i, item := range r.Items {
		items[i] = item.RedactedCopy()
	}
	warnings := make([]NonConvergenceWarning, len(r.NonConvergenceWarnings))
	for i, w := range r.NonConvergenceWarnings {
		warnings[i] = w.RedactedCopy()
	}
	return FindingsListResult{
		Mode:                      prescreens.RedactSecretsInText(r.Mode),
		StateMode:                 prescreens.RedactSecretsInText(r.StateMode),
		StorageMode:               prescreens.RedactSecretsInText(r.StorageMode),
		File:                      prescreens.RedactSecretsInText(r.File),
		Branch:                    prescreens.RedactSecretsInText(r.Branch),
		Exists:                    r.Exists,
		StatusFilter:              prescreens.RedactSecretsInText(r.StatusFilter),
		TotalCount:                r.TotalCount,
		OpenCount:                 r.OpenCount,
		ClosedCount:               r.ClosedCount,
		DroppedCount:              r.DroppedCount,
		OpenFollowupCount:         r.OpenFollowupCount,
		MaxFollowupsBeforeCheckin: r.MaxFollowupsBeforeCheckin,
		FollowupCheckinRequired:   r.FollowupCheckinRequired,
		MissingDropReasons:        prescreens.RedactStringSlice(r.MissingDropReasons),
		DuplicateIDs:              prescreens.RedactStringSlice(r.DuplicateIDs),
		UnknownStatuses:           prescreens.RedactStringSlice(r.UnknownStatuses),
		MalformedRows:             prescreens.RedactStringSlice(r.MalformedRows),
		MixedActiveBranches:       prescreens.RedactStringSlice(r.MixedActiveBranches),
		NonConvergenceWarnings:    warnings,
		NonConvergenceWarning:     r.NonConvergenceWarning,
		Items:                     items,
	}
}

// MarshalJSON guarantees non-nil slice serialization ([] instead of null),
// defense-in-depth secret redaction, and SetEscapeHTML(false).
func (r FindingsListResult) MarshalJSON() ([]byte, error) {
	type alias FindingsListResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

func normalizeListStatusFilter(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", "all":
		return "all", nil
	case "open", "closed", "dropped", "followup":
		return norm, nil
	default:
		return "", newFindingsError(
			"invalid status filter %q: expected one of all, open, closed, dropped, followup",
			prescreens.RedactSecretsInText(raw),
		)
	}
}

func newEmptyListResult(
	mode, stateMode, storageMode, file, branch, statusFilter string,
	maxFollowups int,
) *FindingsListResult {
	return &FindingsListResult{
		Mode:                      mode,
		StateMode:                 stateMode,
		StorageMode:               storageMode,
		File:                      file,
		Branch:                    branch,
		Exists:                    false,
		StatusFilter:              statusFilter,
		MaxFollowupsBeforeCheckin: maxFollowups,
		FollowupCheckinRequired:   false,
		MissingDropReasons:        []string{},
		DuplicateIDs:              []string{},
		UnknownStatuses:           []string{},
		MalformedRows:             []string{},
		MixedActiveBranches:       []string{},
		NonConvergenceWarnings:    []NonConvergenceWarning{},
		NonConvergenceWarning:     false,
		Items:                     []FindingItem{},
	}
}

type loadedFindingsList struct {
	result          *FindingsListResult
	lines           []string
	fenced          []bool
	sections        []mdSection
	absFindingsPath string
	relFindingsPath string
	stagedSnap      *gitutil.StagedSnapshot
}

// ListFindings parses the active findings ledger for repo, computes counts and
// hygiene gates across all active rows, and filters returned items by StatusFilter.
func ListFindings(ctx context.Context, repo string, opts ListOptions) (*FindingsListResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root, err := nits.ResolveExistingRepoRoot(repo)
	if err != nil {
		return nil, err
	}

	resolved, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return nil, err
	}

	loaded, err := listFindingsResolved(ctx, root, resolved.Config, opts)
	if err != nil {
		return nil, err
	}
	return loaded.result, nil
}

func listFindingsResolved(
	ctx context.Context,
	root string,
	cfg *config.Config,
	opts ListOptions,
) (*loadedFindingsList, error) {
	normFilter, err := normalizeListStatusFilter(opts.StatusFilter)
	if err != nil {
		return nil, err
	}
	maxFollowups := cfg.Hygiene.MaxFollowupsBeforeCheckin

	if cfg.Mode == config.ModeExcluded {
		return &loadedFindingsList{
			result: newEmptyListResult(
				config.ModeExcluded, "excluded", "excluded", "", "", normFilter, maxFollowups,
			),
		}, nil
	}

	if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "chat" {
		res, err := emptyListResultWithOptionalBranch(config.ModeGlobal, "chat", "chat", opts.Branch, normFilter, maxFollowups)
		if err != nil {
			return nil, err
		}
		return &loadedFindingsList{result: res}, nil
	}

	if cfg.Mode == config.ModeProject && cfg.Docs.Findings == "" {
		res, err := emptyListResultWithOptionalBranch(config.ModeProject, "", "disabled", opts.Branch, normFilter, maxFollowups)
		if err != nil {
			return nil, err
		}
		return &loadedFindingsList{result: res}, nil
	}

	var rawBranch string
	if opts.Branch == nil {
		rawBranch = detectGitBranch(ctx, root)
	} else {
		rawBranch = *opts.Branch
	}
	effectiveBranch, err := sanitizeFindingsInput(rawBranch, "branch", false)
	if err != nil {
		return nil, err
	}

	if cfg.Mode == config.ModeGlobal {
		return listExternalFindings(root, opts.HomeDir, opts.Env, opts.Platform, effectiveBranch, normFilter, maxFollowups)
	}
	return listProjectFindings(root, cfg, effectiveBranch, normFilter, maxFollowups)
}

func listExternalFindings(
	root, homeDir string,
	env map[string]string,
	platform string,
	effectiveBranch, normFilter string,
	maxFollowups int,
) (*loadedFindingsList, error) {
	resolveOpts := config.ResolveOptions{HomeDir: homeDir, Env: env, Platform: platform}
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
	isLink, linkErr := isSymlinkOrJunction(targetPath)
	if linkErr != nil {
		return nil, wrapFindingsError(linkErr, "unable to inspect path %s: %v", targetPath, linkErr)
	}
	if isLink {
		return nil, wrapFindingsError(fsutil.ErrSymlinkOrJunction, "refusing to read symlink or junction: %s", targetPath)
	}
	info, statErr := os.Stat(targetPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return &loadedFindingsList{
				result: newEmptyListResult(
					config.ModeGlobal, "external", "single_file", targetPath, effectiveBranch, normFilter, maxFollowups,
				),
				absFindingsPath: targetPath,
			}, nil
		}
		return nil, wrapFindingsError(statErr, "unable to read findings file %s: %v", targetPath, statErr)
	}
	if info.IsDir() {
		return nil, newFindingsError("external findings path is a directory, not a file: %s", targetPath)
	}
	text, err := readRegularFileContained(targetPath, stateBase, targetPath, true)
	if err != nil {
		return nil, err
	}
	res, lines, fenced, sections := buildFindingsListResultWithParsed(
		text, config.ModeGlobal, "external", "single_file", targetPath, effectiveBranch, normFilter, maxFollowups,
	)
	return &loadedFindingsList{
		result:          res,
		lines:           lines,
		fenced:          fenced,
		sections:        sections,
		absFindingsPath: targetPath,
	}, nil
}

type projectFindingsTarget struct {
	storageMode string
	targetPath  string
	fileLabel   string
	absFindings string
	relFindings string
}

func resolveProjectFindingsTarget(
	root string,
	cfg *config.Config,
	effectiveBranch string,
) (projectFindingsTarget, error) {
	relFindings, err := config.ValidateRelPath(cfg.Docs.Findings, "docs.findings", false)
	if err != nil {
		return projectFindingsTarget{}, err
	}
	absFindings, err := assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relFindings)), root)
	if err != nil {
		return projectFindingsTarget{}, err
	}

	absInfo, absStatErr := os.Stat(absFindings)
	absExists := absStatErr == nil
	isSingleFile := strings.HasSuffix(strings.ToLower(relFindings), ".md") ||
		(absExists && absInfo.Mode().IsRegular())

	var storageMode, targetPath, fileLabel string
	if isSingleFile {
		if absExists && absInfo.IsDir() {
			return projectFindingsTarget{}, newFindingsError("docs.findings path is a directory, not a file: %s", relFindings)
		}
		storageMode = "single_file"
		targetPath = absFindings
		fileLabel = relToPosix(root, absFindings)
	} else {
		if absExists && !absInfo.IsDir() {
			return projectFindingsTarget{}, newFindingsError("docs.findings directory path is not a directory: %s", relFindings)
		}
		if effectiveBranch == "" {
			return projectFindingsTarget{}, newFindingsError(
				"unable to determine active branch for per-branch findings directory; pass --branch explicitly",
			)
		}
		slug, err := SlugifyBranchName(effectiveBranch)
		if err != nil {
			return projectFindingsTarget{}, err
		}
		targetPath, err = assertContainedNoSymlinks(filepath.Join(absFindings, slug+".md"), root)
		if err != nil {
			return projectFindingsTarget{}, err
		}
		if strings.EqualFold(filepath.Base(targetPath), "readme.md") {
			return projectFindingsTarget{}, newFindingsError("refusing to target README.md as a branch findings file")
		}
		storageMode = "per_branch_dir"
		fileLabel = relToPosix(root, targetPath)
	}

	return projectFindingsTarget{
		storageMode: storageMode,
		targetPath:  targetPath,
		fileLabel:   fileLabel,
		absFindings: absFindings,
		relFindings: relFindings,
	}, nil
}

func listProjectFindings(
	root string,
	cfg *config.Config,
	effectiveBranch, normFilter string,
	maxFollowups int,
) (*loadedFindingsList, error) {
	target, err := resolveProjectFindingsTarget(root, cfg, effectiveBranch)
	if err != nil {
		return nil, err
	}
	storageMode := target.storageMode
	targetPath := target.targetPath
	fileLabel := target.fileLabel
	absFindings := target.absFindings
	relFindings := target.relFindings

	isLink, linkErr := isSymlinkOrJunction(targetPath)
	if linkErr != nil {
		return nil, wrapConfigError(linkErr, "unable to inspect path %s: %v", targetPath, linkErr)
	}
	if isLink {
		return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to read symlink or junction: %s", targetPath)
	}

	info, statErr := os.Stat(targetPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return &loadedFindingsList{
				result: newEmptyListResult(
					config.ModeProject, "", storageMode, fileLabel, effectiveBranch, normFilter, maxFollowups,
				),
				absFindingsPath: absFindings,
				relFindingsPath: relFindings,
			}, nil
		}
		return nil, wrapFindingsError(statErr, "unable to read findings file %s: %v", fileLabel, statErr)
	}
	if info.IsDir() {
		return nil, newFindingsError("findings path is a directory, not a file: %s", fileLabel)
	}

	text, err := readRegularFileContained(targetPath, root, fileLabel, false)
	if err != nil {
		return nil, err
	}

	res, lines, fenced, sections := buildFindingsListResultWithParsed(
		text, config.ModeProject, "", storageMode, fileLabel, effectiveBranch, normFilter, maxFollowups,
	)
	return &loadedFindingsList{
		result:          res,
		lines:           lines,
		fenced:          fenced,
		sections:        sections,
		absFindingsPath: absFindings,
		relFindingsPath: relFindings,
	}, nil
}

func emptyListResultWithOptionalBranch(
	mode, stateMode, storageMode string,
	branchOpt *string,
	normFilter string,
	maxFollowups int,
) (*FindingsListResult, error) {
	var cleanBranch string
	if branchOpt != nil {
		var err error
		cleanBranch, err = sanitizeFindingsInput(*branchOpt, "branch", false)
		if err != nil {
			return nil, err
		}
	}
	return newEmptyListResult(mode, stateMode, storageMode, "", cleanBranch, normFilter, maxFollowups), nil
}

func findFindingsTablesInRangeWithMask(lines []string, fenced []bool, start, end int) []*mdTable {
	return scanTablesInRangeWithMask(lines, fenced, start, end, false, func(hdr []string) bool {
		return colIndex(hdr, []string{"id"}) >= 0 && colIndex(hdr, []string{"status"}) >= 0
	})
}

func cleanFindingCell(cell string) string {
	return strings.TrimSpace(mdutil.UnescapeTablePipes(cell))
}

func normalizeTokenForMatch(s string) string {
	return strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "`")))
}

func hasStatusPrefix(norm, prefix string) bool {
	if !strings.HasPrefix(norm, prefix) {
		return false
	}
	if len(norm) == len(prefix) {
		return true
	}
	next := norm[len(prefix)]
	return next == ' ' || next == '(' || next == ':' || next == '-' || next == '/' || next == ';' || next == ','
}

func isBareDroppedOrPlaceholder(s string) bool {
	cleaned := strings.TrimSpace(strings.Trim(strings.ToLower(strings.TrimSpace(s)), "`"))
	switch cleaned {
	case "", "-", "--", "\u2014", "\u2013", "dropped", "dropped.", "dropped:":
		return true
	default:
		return false
	}
}

func isPlaceholderBranchName(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if placeholderMarkers[strings.ToLower(trimmed)] {
		return true
	}
	return strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")
}

func hasDropReason(summary string) bool {
	lower := strings.ToLower(strings.TrimSpace(summary))
	if isBareDroppedOrPlaceholder(lower) {
		return false
	}
	if _, after, ok := strings.Cut(lower, "reason:"); ok {
		return !isBareDroppedOrPlaceholder(strings.Trim(after, "*_ \t"))
	}
	bare := strings.TrimSpace(strings.Trim(lower, "`"))
	if rest, ok := strings.CutPrefix(bare, "dropped"); ok {
		rest = strings.TrimSpace(rest)
		for _, sep := range []string{":", "\u2014", "\u2013", "-"} {
			if after, matched := strings.CutPrefix(rest, sep); matched {
				return !isBareDroppedOrPlaceholder(after)
			}
		}
	}
	return true
}

func isKnownOpenOrFollowupStatus(statusNorm string) bool {
	return hasStatusPrefix(statusNorm, "open") ||
		hasStatusPrefix(statusNorm, "in progress") ||
		hasStatusPrefix(statusNorm, "in-progress") ||
		hasStatusPrefix(statusNorm, "pending") ||
		hasStatusPrefix(statusNorm, "deferred") ||
		hasStatusPrefix(statusNorm, "follow-up") ||
		hasStatusPrefix(statusNorm, "followup")
}

func isKnownClosedStatus(statusNorm string) bool {
	return hasStatusPrefix(statusNorm, "closed") ||
		hasStatusPrefix(statusNorm, "resolved") ||
		hasStatusPrefix(statusNorm, "done") ||
		hasStatusPrefix(statusNorm, "fixed") ||
		hasStatusPrefix(statusNorm, "verified")
}

func classifyFindingRow(triage, status string, fromDroppedSection bool) (string, bool) {
	triageNorm := normalizeTokenForMatch(triage)
	statusNorm := normalizeTokenForMatch(status)

	if hasStatusPrefix(statusNorm, "dropped") {
		return "dropped", false
	}
	if fromDroppedSection && placeholderFirstMarkers[statusNorm] {
		return "dropped", false
	}
	if hasStatusPrefix(triageNorm, "dropped") {
		known := placeholderFirstMarkers[statusNorm] || isKnownOpenOrFollowupStatus(statusNorm) || isKnownClosedStatus(statusNorm)
		return "dropped", !known
	}

	isClosed := isKnownClosedStatus(statusNorm)
	isFollowup := strings.Contains(triageNorm, "follow-up") ||
		strings.Contains(triageNorm, "followup") ||
		strings.Contains(statusNorm, "follow-up") ||
		strings.Contains(statusNorm, "followup")
	statusRecognized := isClosed || isKnownOpenOrFollowupStatus(statusNorm)

	if isFollowup && !isClosed {
		return "followup", !statusRecognized
	}
	if isClosed {
		return "closed", false
	}
	return "open", !statusRecognized
}

func parseTableItemsWithDiagnostics(table *mdTable, fromDroppedSection bool) ([]FindingItem, []string) {
	if table == nil {
		return nil, nil
	}
	idCol := colIndex(table.headerCells, []string{"id"})
	triageCol := colIndex(table.headerCells, []string{"triage"})
	barCol := colIndex(table.headerCells, []string{"bar"})
	statusCol := colIndex(table.headerCells, []string{"status"})
	summaryCol := colIndex(table.headerCells, []string{"summary", "reason", "notes"})
	if idCol < 0 || statusCol < 0 {
		return nil, nil
	}

	items := make([]FindingItem, 0, len(table.rows))
	var unknownStatuses []string
	for _, row := range table.rows {
		if isPlaceholderRow(row) {
			continue
		}
		id := normalizeIDCell(row[idCol])
		if id == "" || placeholderFirstMarkers[strings.ToLower(id)] {
			continue
		}
		triage := ""
		if triageCol >= 0 {
			triage = cleanFindingCell(row[triageCol])
		}
		bar := ""
		if barCol >= 0 {
			bar = cleanFindingCell(row[barCol])
		}
		status := cleanFindingCell(row[statusCol])
		summary := ""
		if summaryCol >= 0 {
			summary = cleanFindingCell(row[summaryCol])
		}
		category, unknown := classifyFindingRow(triage, status, fromDroppedSection)
		if unknown {
			statusLabel := status
			if statusLabel == "" {
				statusLabel = "<empty>"
			}
			unknownStatuses = append(unknownStatuses, fmt.Sprintf("%s: %s", id, statusLabel))
		}
		items = append(items, FindingItem{
			ID:       id,
			Triage:   triage,
			Bar:      bar,
			Status:   status,
			Summary:  summary,
			Category: category,
		})
	}
	return items, unknownStatuses
}

type parsedFindingsData struct {
	items           []FindingItem
	unknownStatuses []string
	malformedRows   []string
	sections        []mdSection
	fenced          []bool
}

func appendParsedTables(dst *parsedFindingsData, tables []*mdTable, fromDroppedSection bool) {
	for _, table := range tables {
		if len(table.malformedRows) > 0 {
			dst.malformedRows = append(dst.malformedRows, table.malformedRows...)
		}
		items, unknown := parseTableItemsWithDiagnostics(table, fromDroppedSection)
		dst.items = append(dst.items, items...)
		dst.unknownStatuses = append(dst.unknownStatuses, unknown...)
	}
}

func parseActiveFindingsLines(lines []string) parsedFindingsData {
	doc := parseFindingsDocFromLines(lines)
	fenced := doc.FencedCodeLineMask()
	sections := findSectionsFromDoc(doc, lines)
	out := parsedFindingsData{sections: sections, fenced: fenced}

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

	keptSec := findSectionByKeywords(activeSections, []string{"active branch", "kept findings"})
	droppedSec := findSectionByKeywords(activeSections, []string{"dropped findings"})

	if keptSec != nil || droppedSec != nil {
		if keptSec != nil {
			appendParsedTables(&out, findFindingsTablesInRangeWithMask(lines, fenced, keptSec.startIdx+1, keptSec.endIdx), false)
		}
		if droppedSec != nil && (keptSec == nil || droppedSec.startIdx != keptSec.startIdx) {
			appendParsedTables(&out, findFindingsTablesInRangeWithMask(lines, fenced, droppedSec.startIdx+1, droppedSec.endIdx), true)
		}
		return out
	}

	// Fallback for custom findings ledgers without canonical `## Active Branch...` / `## Kept Findings` headings:
	// look for an active `## ...findings...` section before `## Completed Branches`, or a top-level findings table.
	for i := range activeSections {
		lower := strings.ToLower(activeSections[i].heading)
		if strings.Contains(lower, "findings") &&
			!strings.Contains(lower, "completed") &&
			!strings.Contains(lower, "archive") {
			if tables := findFindingsTablesInRangeWithMask(lines, fenced, activeSections[i].startIdx+1, activeSections[i].endIdx); len(tables) > 0 {
				appendParsedTables(&out, tables, false)
				return out
			}
		}
	}

	topEnd := activeEnd
	if len(activeSections) > 0 {
		topEnd = activeSections[0].startIdx
	}
	if tables := findFindingsTablesInRangeWithMask(lines, fenced, 0, topEnd); len(tables) > 0 {
		appendParsedTables(&out, tables, false)
	}
	return out
}

func findActiveBranchTableWithMask(lines []string, fenced []bool, sections []mdSection, storageMode string) *mdTable {
	if storageMode == "per_branch_dir" {
		firstEnd := len(lines)
		if len(sections) > 0 {
			firstEnd = sections[0].startIdx
		}
		if tbl := findTableInRangeWithMask(lines, fenced, 0, firstEnd); tbl != nil {
			return tbl
		}
	}
	if branchSec := findSectionByKeywords(sections, []string{"current branch"}); branchSec != nil {
		return findTableInRangeWithMask(lines, fenced, branchSec.startIdx+1, branchSec.endIdx)
	}
	return nil
}

func detectMixedActiveBranches(
	lines []string,
	fenced []bool,
	sections []mdSection,
	storageMode, activeBranch string,
	hasActiveNonDropped bool,
) ([]string, []string) {
	table := findActiveBranchTableWithMask(lines, fenced, sections, storageMode)
	if table == nil {
		return []string{}, nil
	}
	branchCol := colIndex(table.headerCells, []string{"branch"})
	if branchCol < 0 {
		return []string{}, table.malformedRows
	}
	statusCol := colIndex(table.headerCells, []string{"status"})

	seen := make(map[string]bool)
	var distinctBranches []string
	var completedFlags []bool
	for _, row := range table.rows {
		if isPlaceholderRow(row) {
			continue
		}
		name := normalizeIDCell(row[branchCol])
		if isPlaceholderBranchName(name) {
			continue
		}
		rowCompleted := false
		if statusCol >= 0 {
			rowCompleted = hasStatusPrefix(normalizeTokenForMatch(cleanFindingCell(row[statusCol])), "completed")
		}
		if !seen[name] {
			seen[name] = true
			distinctBranches = append(distinctBranches, name)
			completedFlags = append(completedFlags, rowCompleted)
		}
	}

	if len(distinctBranches) > 1 {
		return distinctBranches, table.malformedRows
	}
	if len(distinctBranches) == 1 && !isPlaceholderBranchName(activeBranch) && distinctBranches[0] != activeBranch {
		// Allow a clean rollover where the previous completed branch remains in
		// the overview table before the new branch records any active findings.
		if completedFlags[0] && !hasActiveNonDropped {
			return []string{}, table.malformedRows
		}
		return distinctBranches, table.malformedRows
	}
	return []string{}, table.malformedRows
}

func parseFindingRound(id string) (int, bool) {
	m := findingRoundIDRE.FindStringSubmatch(id)
	if len(m) != 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func extractFilePathsFromSummary(summary string) []string {
	if strings.TrimSpace(summary) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var files []string
	for _, raw := range strings.Fields(summary) {
		tok := strings.TrimRight(strings.Trim(raw, "()[]{}<>'\",;"), ".:")
		tok = strings.TrimRight(strings.Trim(tok, "`()[]{}<>'\",;"), ".:")
		if tok == "" || strings.Contains(tok, "://") || strings.Contains(tok, "@") {
			continue
		}
		tok = fileLineSuffixRE.ReplaceAllString(fileHashLineRE.ReplaceAllString(tok, ""), "")
		tok = strings.TrimRight(tok, ".:")
		if tok == "" || strings.ContainsAny(tok, `:\`) || strings.HasPrefix(tok, "/") {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(tok, "./"))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			continue
		}
		if !knownSummaryFileExts[strings.ToLower(path.Ext(clean))] || seen[clean] {
			continue
		}
		seen[clean] = true
		files = append(files, clean)
	}
	return files
}

func longestConsecutiveRun(sorted []int, minLen int) []int {
	if len(sorted) < minLen {
		return nil
	}
	var best []int
	runStart := 0
	for i := 1; i <= len(sorted); i++ {
		if i < len(sorted) && sorted[i] == sorted[i-1]+1 {
			continue
		}
		run := sorted[runStart:i]
		if len(run) >= minLen && len(run) >= len(best) {
			best = run
		}
		runStart = i
	}
	if best == nil {
		return nil
	}
	out := make([]int, len(best))
	copy(out, best)
	return out
}

func collectRunFindingIDs(roundIDs map[int][]string, run []int) []string {
	idSeen := make(map[string]bool)
	findingIDs := make([]string, 0, len(run))
	for _, r := range run {
		for _, id := range roundIDs[r] {
			if !idSeen[id] {
				idSeen[id] = true
				findingIDs = append(findingIDs, id)
			}
		}
	}
	return findingIDs
}

func detectNonConvergenceWarnings(items []FindingItem) []NonConvergenceWarning {
	byFile := make(map[string]map[int][]string)
	for _, item := range items {
		if item.Category == "dropped" {
			continue
		}
		round, ok := parseFindingRound(item.ID)
		if !ok {
			continue
		}
		for _, f := range extractFilePathsFromSummary(item.Summary) {
			if byFile[f] == nil {
				byFile[f] = make(map[int][]string)
			}
			byFile[f][round] = append(byFile[f][round], item.ID)
		}
	}
	if len(byFile) == 0 {
		return []NonConvergenceWarning{}
	}

	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	slices.Sort(files)

	warnings := make([]NonConvergenceWarning, 0)
	for _, f := range files {
		roundMap := byFile[f]
		rounds := make([]int, 0, len(roundMap))
		for r := range roundMap {
			rounds = append(rounds, r)
		}
		slices.Sort(rounds)
		run := longestConsecutiveRun(rounds, 2)
		if len(run) == 0 {
			continue
		}
		warnings = append(warnings, NonConvergenceWarning{
			File:       f,
			Rounds:     run,
			FindingIDs: collectRunFindingIDs(roundMap, run),
			Detail: fmt.Sprintf(
				"%s appeared in non-dropped findings across %d consecutive rounds (R%d-R%d); pause for owner design check-in",
				f, len(run), run[0], run[len(run)-1],
			),
		})
	}
	return warnings
}

func buildFindingsListResultWithParsed(
	text, mode, stateMode, storageMode, file, branch, statusFilter string,
	maxFollowups int,
) (*FindingsListResult, []string, []bool, []mdSection) {
	lines := mdutil.SplitLFLines(text)
	res, parsed := buildFindingsListResultFromLinesWithParsed(
		lines, mode, stateMode, storageMode, file, branch, statusFilter, maxFollowups,
	)
	return res, lines, parsed.fenced, parsed.sections
}

func buildFindingsListResultFromLines(
	lines []string,
	mode, stateMode, storageMode, file, branch, statusFilter string,
	maxFollowups int,
) *FindingsListResult {
	res, _ := buildFindingsListResultFromLinesWithParsed(
		lines, mode, stateMode, storageMode, file, branch, statusFilter, maxFollowups,
	)
	return res
}

func buildFindingsListResultFromLinesWithParsed(
	lines []string,
	mode, stateMode, storageMode, file, branch, statusFilter string,
	maxFollowups int,
) (*FindingsListResult, parsedFindingsData) {
	parsed := parseActiveFindingsLines(lines)

	res := &FindingsListResult{
		Mode:                      mode,
		StateMode:                 stateMode,
		StorageMode:               storageMode,
		File:                      file,
		Branch:                    branch,
		Exists:                    true,
		StatusFilter:              statusFilter,
		MaxFollowupsBeforeCheckin: maxFollowups,
		MissingDropReasons:        []string{},
		DuplicateIDs:              []string{},
		UnknownStatuses:           []string{},
		MalformedRows:             []string{},
		MixedActiveBranches:       []string{},
		NonConvergenceWarnings:    []NonConvergenceWarning{},
		Items:                     []FindingItem{},
	}

	if len(parsed.unknownStatuses) > 0 {
		res.UnknownStatuses = append(res.UnknownStatuses, parsed.unknownStatuses...)
	}
	if len(parsed.malformedRows) > 0 {
		res.MalformedRows = append(res.MalformedRows, parsed.malformedRows...)
	}

	seenIDs := make(map[string]bool, len(parsed.items))
	dupAdded := make(map[string]bool)
	for _, item := range parsed.items {
		res.TotalCount++
		idKey := strings.ToLower(strings.TrimSpace(item.ID))
		if seenIDs[idKey] {
			if !dupAdded[idKey] {
				dupAdded[idKey] = true
				res.DuplicateIDs = append(res.DuplicateIDs, item.ID)
			}
		} else {
			seenIDs[idKey] = true
		}

		switch item.Category {
		case "open":
			res.OpenCount++
		case "closed":
			res.ClosedCount++
		case "dropped":
			res.DroppedCount++
			if !hasDropReason(item.Summary) {
				res.MissingDropReasons = append(res.MissingDropReasons, item.ID)
			}
		case "followup":
			res.OpenFollowupCount++
		}

		if statusFilter == "all" || item.Category == statusFilter {
			res.Items = append(res.Items, item)
		}
	}

	hasActiveNonDropped := res.TotalCount-res.DroppedCount > 0
	mixed, branchMalformed := detectMixedActiveBranches(lines, parsed.fenced, parsed.sections, storageMode, branch, hasActiveNonDropped)
	if len(mixed) > 0 {
		res.MixedActiveBranches = mixed
	}
	if len(branchMalformed) > 0 {
		res.MalformedRows = append(res.MalformedRows, branchMalformed...)
	}

	warnings := detectNonConvergenceWarnings(parsed.items)
	res.NonConvergenceWarnings = warnings
	res.NonConvergenceWarning = len(warnings) > 0
	res.FollowupCheckinRequired = maxFollowups > 0 && res.OpenFollowupCount > maxFollowups
	return res, parsed
}

func completeBranchIntegrityBlockers(lines []string, storageMode, branch string) []string {
	res := buildFindingsListResultFromLines(lines, "", "", storageMode, "", branch, "all", 0)
	var blockers []string
	if res.OpenCount > 0 {
		blockers = append(blockers, fmt.Sprintf("%d open finding(s)", res.OpenCount))
	}
	if len(res.MissingDropReasons) > 0 {
		blockers = append(blockers, fmt.Sprintf("dropped findings missing reason: %s", strings.Join(res.MissingDropReasons, ", ")))
	}
	if len(res.DuplicateIDs) > 0 {
		blockers = append(blockers, fmt.Sprintf("duplicate finding ID(s): %s", strings.Join(res.DuplicateIDs, ", ")))
	}
	if len(res.UnknownStatuses) > 0 {
		blockers = append(blockers, fmt.Sprintf("unrecognized finding status(es): %s", strings.Join(res.UnknownStatuses, ", ")))
	}
	if len(res.MalformedRows) > 0 {
		blockers = append(blockers, fmt.Sprintf("malformed findings table row(s): %s", strings.Join(res.MalformedRows, "; ")))
	}
	return prescreens.RedactStringSlice(blockers)
}

// HasActiveLedger reports whether cfg enables a persisted findings ledger
// (Project Mode with non-empty docs.findings, or Global Mode with
// projectless.state_mode="external"). Returns false for nil or excluded configs.
func HasActiveLedger(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return (cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Docs.Findings) != "") ||
		(cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "external")
}

func isSecurityBarField(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return false
	}
	if strings.Contains(low, "safety") || strings.Contains(low, "security") {
		return true
	}
	for _, prefix := range []string{"3", "#3", "bar 3", "bar #3", "bar3"} {
		if low == prefix {
			return true
		}
		if strings.HasPrefix(low, prefix) && len(low) > len(prefix) {
			next := low[len(prefix)]
			if next == ' ' || next == ':' || next == '-' || next == '(' || next == '/' {
				return true
			}
		}
	}
	return false
}

func isSecurityFindingID(raw string) bool {
	up := strings.ToUpper(strings.TrimSpace(raw))
	if up == "" {
		return false
	}
	if strings.Contains(up, "SECURITY") {
		return true
	}
	if up == "SEC" || strings.HasPrefix(up, "SEC-") || strings.HasPrefix(up, "SEC_") {
		return true
	}
	if strings.HasPrefix(up, "SEC") && len(up) > 3 && up[3] >= '0' && up[3] <= '9' {
		return true
	}
	return strings.Contains(up, "-SEC-") || strings.Contains(up, "_SEC_") ||
		strings.HasSuffix(up, "-SEC") || strings.HasSuffix(up, "_SEC")
}

// HasOpenSecurityFinding reports whether items contains any open or follow-up
// finding classified as security-related via its Bar field, ID, or Summary.
func HasOpenSecurityFinding(items []FindingItem) bool {
	for _, item := range items {
		cat := strings.ToLower(strings.TrimSpace(item.Category))
		if cat != "open" && cat != "followup" {
			continue
		}
		if isSecurityBarField(item.Bar) ||
			isSecurityFindingID(item.ID) ||
			strings.Contains(strings.ToLower(strings.TrimSpace(item.Summary)), "security") {
			return true
		}
	}
	return false
}
