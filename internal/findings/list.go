package findings

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// ListOptions configures ListFindings.
type ListOptions struct {
	StatusFilter string  // "" or "all" | "open" | "closed" | "dropped" | "followup"
	Branch       *string // nil -> auto-detect current git branch
	HomeDir      string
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

// FindingsListResult is the structured result returned by ListFindings.
type FindingsListResult struct {
	Mode                      string        `json:"mode"`
	StateMode                 string        `json:"state_mode"`
	StorageMode               string        `json:"storage_mode"`
	File                      string        `json:"file"`
	Branch                    string        `json:"branch"`
	Exists                    bool          `json:"exists"`
	StatusFilter              string        `json:"status_filter"`
	TotalCount                int           `json:"total_count"`
	OpenCount                 int           `json:"open_count"`
	ClosedCount               int           `json:"closed_count"`
	DroppedCount              int           `json:"dropped_count"`
	OpenFollowupCount         int           `json:"open_followup_count"`
	MaxFollowupsBeforeCheckin int           `json:"max_followups_before_checkin"`
	FollowupCheckinRequired   bool          `json:"followup_checkin_required"`
	MissingDropReasons        []string      `json:"missing_drop_reasons"`
	Items                     []FindingItem `json:"items"`
}

// RedactedCopy returns a deep, non-mutating copy of FindingsListResult with
// guaranteed non-nil slices ([] rather than null) and defense-in-depth secret
// redaction across every string field, slice element, and FindingItem.
func (r *FindingsListResult) RedactedCopy() FindingsListResult {
	if r == nil {
		return FindingsListResult{
			MissingDropReasons: []string{},
			Items:              []FindingItem{},
		}
	}
	items := make([]FindingItem, len(r.Items))
	for i, item := range r.Items {
		items[i] = item.RedactedCopy()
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
		Items:                     []FindingItem{},
	}
}

// ListFindings parses the active findings ledger for repo, computes counts and
// hygiene gates across all active rows, and filters returned items by StatusFilter.
func ListFindings(ctx context.Context, repo string, opts ListOptions) (*FindingsListResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	normFilter, err := normalizeListStatusFilter(opts.StatusFilter)
	if err != nil {
		return nil, err
	}

	root, err := nits.ResolveExistingRepoRoot(repo)
	if err != nil {
		return nil, err
	}

	resolved, err := config.ResolveWithSources(ctx, root, config.LoadOptions{HomeDir: opts.HomeDir})
	if err != nil {
		return nil, err
	}
	cfg := resolved.Config
	maxFollowups := cfg.Hygiene.MaxFollowupsBeforeCheckin

	if cfg.Mode == config.ModeExcluded {
		return newEmptyListResult(
			config.ModeExcluded,
			"excluded",
			"excluded",
			"",
			"",
			normFilter,
			maxFollowups,
		), nil
	}

	if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode == "chat" {
		return emptyListResultWithOptionalBranch(config.ModeGlobal, "chat", "chat", opts.Branch, normFilter, maxFollowups)
	}

	if cfg.Mode == config.ModeProject && cfg.Docs.Findings == "" {
		return emptyListResultWithOptionalBranch(config.ModeProject, "", "disabled", opts.Branch, normFilter, maxFollowups)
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
		resolveOpts := config.ResolveOptions{HomeDir: opts.HomeDir}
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
				return newEmptyListResult(
					config.ModeGlobal,
					"external",
					"single_file",
					targetPath,
					effectiveBranch,
					normFilter,
					maxFollowups,
				), nil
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
		return buildFindingsListResult(
			text,
			config.ModeGlobal,
			"external",
			"single_file",
			targetPath,
			effectiveBranch,
			normFilter,
			maxFollowups,
		), nil
	}

	// Project Mode (single-file or per-branch directory)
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

	var storageMode, targetPath, fileLabel string
	if isSingleFile {
		if absExists && absInfo.IsDir() {
			return nil, newFindingsError("docs.findings path is a directory, not a file: %s", relFindings)
		}
		storageMode = "single_file"
		targetPath = absFindings
		fileLabel = relToPosix(root, absFindings)
	} else {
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
		targetPath, err = assertContainedNoSymlinks(filepath.Join(absFindings, slug+".md"), root)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(filepath.Base(targetPath), "readme.md") {
			return nil, newFindingsError("refusing to target README.md as a branch findings file")
		}
		storageMode = "per_branch_dir"
		fileLabel = relToPosix(root, targetPath)
	}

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
			return newEmptyListResult(
				config.ModeProject,
				"",
				storageMode,
				fileLabel,
				effectiveBranch,
				normFilter,
				maxFollowups,
			), nil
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

	return buildFindingsListResult(
		text,
		config.ModeProject,
		"",
		storageMode,
		fileLabel,
		effectiveBranch,
		normFilter,
		maxFollowups,
	), nil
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

func findFindingsTablesInRange(lines []string, start, end int) []*mdTable {
	return scanTablesInRange(lines, start, end, false, func(hdr []string) bool {
		return colIndex(hdr, []string{"id"}) >= 0 && colIndex(hdr, []string{"status"}) >= 0
	})
}

func cleanFindingCell(cell string) string {
	return strings.TrimSpace(nits.UnescapeMDTablePipes(cell))
}

func normalizeTokenForMatch(s string) string {
	return strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "`")))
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

func indexReasonLabel(lower string) int {
	const needle = "reason:"
	offset := 0
	for {
		pos := strings.Index(lower[offset:], needle)
		if pos < 0 {
			return -1
		}
		abs := offset + pos
		if abs == 0 {
			return abs
		}
		prev, _ := utf8.DecodeLastRuneInString(lower[:abs])
		if !unicode.IsLetter(prev) && !unicode.IsDigit(prev) {
			return abs
		}
		offset = abs + len(needle)
	}
}

func hasDropReason(summary string) bool {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if isBareDroppedOrPlaceholder(lower) {
		return false
	}

	if idx := indexReasonLabel(lower); idx >= 0 {
		after := lower[idx+len("reason:"):]
		after = strings.TrimLeft(after, "*_ \t")
		after = strings.TrimRight(after, "*_ \t")
		return !isBareDroppedOrPlaceholder(after)
	}

	bare := strings.TrimSpace(strings.Trim(lower, "`"))
	for _, prefix := range []string{"dropped:", "dropped \u2014", "dropped \u2013", "dropped -"} {
		if strings.HasPrefix(bare, prefix) {
			after := strings.TrimSpace(bare[len(prefix):])
			return !isBareDroppedOrPlaceholder(after)
		}
	}

	return true
}

func classifyFindingRow(triage, status string, fromDroppedSection bool) string {
	triageNorm := normalizeTokenForMatch(triage)
	statusNorm := normalizeTokenForMatch(status)

	if strings.HasPrefix(triageNorm, "dropped") || strings.HasPrefix(statusNorm, "dropped") {
		return "dropped"
	}
	if fromDroppedSection && placeholderFirstMarkers[statusNorm] {
		return "dropped"
	}

	isClosed := strings.HasPrefix(statusNorm, "closed") ||
		strings.HasPrefix(statusNorm, "resolved") ||
		strings.HasPrefix(statusNorm, "done") ||
		strings.HasPrefix(statusNorm, "fixed") ||
		strings.HasPrefix(statusNorm, "verified")

	isFollowup := strings.Contains(triageNorm, "follow-up") ||
		strings.Contains(triageNorm, "followup") ||
		strings.Contains(statusNorm, "follow-up") ||
		strings.Contains(statusNorm, "followup")

	if isFollowup && !isClosed {
		return "followup"
	}
	if isClosed {
		return "closed"
	}
	return "open"
}

func parseTableItems(table *mdTable, fromDroppedSection bool) []FindingItem {
	if table == nil {
		return nil
	}
	idCol := colIndex(table.headerCells, []string{"id"})
	triageCol := colIndex(table.headerCells, []string{"triage"})
	barCol := colIndex(table.headerCells, []string{"bar"})
	statusCol := colIndex(table.headerCells, []string{"status"})
	summaryCol := colIndex(table.headerCells, []string{"summary", "reason", "notes"})
	if idCol < 0 || statusCol < 0 {
		return nil
	}

	items := make([]FindingItem, 0, len(table.rows))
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
		category := classifyFindingRow(triage, status, fromDroppedSection)
		items = append(items, FindingItem{
			ID:       id,
			Triage:   triage,
			Bar:      bar,
			Status:   status,
			Summary:  summary,
			Category: category,
		})
	}
	return items
}

func parseActiveFindings(text string) []FindingItem {
	lines := nits.SplitLFLines(text)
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

	keptSec := findSectionByKeywords(activeSections, []string{"active branch", "kept findings"})
	droppedSec := findSectionByKeywords(activeSections, []string{"dropped findings"})

	if keptSec != nil || droppedSec != nil {
		var all []FindingItem
		if keptSec != nil {
			for _, table := range findFindingsTablesInRange(lines, keptSec.startIdx+1, keptSec.endIdx) {
				all = append(all, parseTableItems(table, false)...)
			}
		}
		if droppedSec != nil && (keptSec == nil || droppedSec.startIdx != keptSec.startIdx) {
			for _, table := range findFindingsTablesInRange(lines, droppedSec.startIdx+1, droppedSec.endIdx) {
				all = append(all, parseTableItems(table, true)...)
			}
		}
		return all
	}

	// Fallback for custom findings ledgers without canonical `## Active Branch...` / `## Kept Findings` headings:
	// look for an active `## ...findings...` section before `## Completed Branches`, or a top-level findings table.
	for i := range activeSections {
		lower := strings.ToLower(activeSections[i].heading)
		if strings.Contains(lower, "findings") &&
			!strings.Contains(lower, "completed") &&
			!strings.Contains(lower, "archive") {
			if tables := findFindingsTablesInRange(lines, activeSections[i].startIdx+1, activeSections[i].endIdx); len(tables) > 0 {
				var all []FindingItem
				for _, table := range tables {
					all = append(all, parseTableItems(table, false)...)
				}
				return all
			}
		}
	}

	topEnd := activeEnd
	if len(activeSections) > 0 {
		topEnd = activeSections[0].startIdx
	}
	if tables := findFindingsTablesInRange(lines, 0, topEnd); len(tables) > 0 {
		var all []FindingItem
		for _, table := range tables {
			all = append(all, parseTableItems(table, false)...)
		}
		return all
	}
	return nil
}

func buildFindingsListResult(
	text, mode, stateMode, storageMode, file, branch, statusFilter string,
	maxFollowups int,
) *FindingsListResult {
	allItems := parseActiveFindings(text)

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
		Items:                     []FindingItem{},
	}

	for _, item := range allItems {
		res.TotalCount++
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

	res.FollowupCheckinRequired = maxFollowups > 0 && res.OpenFollowupCount > maxFollowups
	return res
}
