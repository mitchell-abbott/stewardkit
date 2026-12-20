package nits

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// ListNitsOptions configures ListNits.
type ListNitsOptions struct {
	StatusFilter   string  // "" or "all" | "open" | "resolved"
	Category       string  // optional single category filter
	NitsDir        *string // optional explicit override
	IncludeArchive bool
	UnlinkedOnly   bool // return only open rows that have no linked issue number
	HomeDir        string
}

// NitListItem represents a single parsed nit row returned by ListNits.
type NitListItem struct {
	ID          string `json:"id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Category    string `json:"category"`
	File        string `json:"file"`
	Archived    bool   `json:"archived"`
	Status      string `json:"status"`
	IsResolved  bool   `json:"is_resolved"`
	Issue       string `json:"issue"`
	Location    string `json:"location"`
	Note        string `json:"note"`
}

// RedactedCopy returns a copy of NitListItem with defense-in-depth secret
// redaction across every string field.
func (i NitListItem) RedactedCopy() NitListItem {
	return NitListItem{
		ID:          prescreens.RedactSecretsInText(i.ID),
		Fingerprint: prescreens.RedactSecretsInText(i.Fingerprint),
		Category:    prescreens.RedactSecretsInText(i.Category),
		File:        prescreens.RedactSecretsInText(i.File),
		Archived:    i.Archived,
		Status:      prescreens.RedactSecretsInText(i.Status),
		IsResolved:  i.IsResolved,
		Issue:       prescreens.RedactSecretsInText(i.Issue),
		Location:    prescreens.RedactSecretsInText(i.Location),
		Note:        prescreens.RedactSecretsInText(i.Note),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (i NitListItem) MarshalJSON() ([]byte, error) {
	type alias NitListItem
	return prescreens.MarshalJSONNoEscape(alias(i.RedactedCopy()))
}

// CategoryCount summarizes nit row counts for a single category.
type CategoryCount struct {
	Open     int `json:"open"`
	Resolved int `json:"resolved"`
	Total    int `json:"total"`
}

// MarshalJSON encodes CategoryCount with SetEscapeHTML(false).
func (c CategoryCount) MarshalJSON() ([]byte, error) {
	type alias CategoryCount
	return prescreens.MarshalJSONNoEscape(alias(c))
}

// NitsListResult is the structured result returned by ListNits.
type NitsListResult struct {
	Mode           string                   `json:"mode"`
	StateMode      string                   `json:"state_mode"`
	NitsDir        string                   `json:"nits_dir"`
	Exists         bool                     `json:"exists"`
	StatusFilter   string                   `json:"status_filter"`
	CategoryFilter string                   `json:"category_filter"`
	IncludeArchive bool                     `json:"include_archive"`
	UnlinkedOnly   bool                     `json:"unlinked_only,omitempty"`
	TotalCount     int                      `json:"total_count"`
	OpenCount      int                      `json:"open_count"`
	ResolvedCount  int                      `json:"resolved_count"`
	ArchivedCount  int                      `json:"archived_count"`
	ByCategory     map[string]CategoryCount `json:"by_category"`
	Items          []NitListItem            `json:"items"`
}

// RedactedCopy returns a deep, non-mutating copy of NitsListResult with
// guaranteed non-nil slices/maps ([] / {}, never null), defense-in-depth
// secret redaction across strings, map keys (with collision-safe aggregation),
// and NitListItem elements.
func (r *NitsListResult) RedactedCopy() NitsListResult {
	if r == nil {
		return NitsListResult{
			ByCategory: map[string]CategoryCount{},
			Items:      []NitListItem{},
		}
	}
	byCat := make(map[string]CategoryCount, len(r.ByCategory))
	for k, v := range r.ByCategory {
		rk := prescreens.RedactSecretsInText(k)
		cur := byCat[rk]
		cur.Open += v.Open
		cur.Resolved += v.Resolved
		cur.Total += v.Total
		byCat[rk] = cur
	}
	items := make([]NitListItem, len(r.Items))
	for i, item := range r.Items {
		items[i] = item.RedactedCopy()
	}
	return NitsListResult{
		Mode:           prescreens.RedactSecretsInText(r.Mode),
		StateMode:      prescreens.RedactSecretsInText(r.StateMode),
		NitsDir:        prescreens.RedactSecretsInText(r.NitsDir),
		Exists:         r.Exists,
		StatusFilter:   prescreens.RedactSecretsInText(r.StatusFilter),
		CategoryFilter: prescreens.RedactSecretsInText(r.CategoryFilter),
		IncludeArchive: r.IncludeArchive,
		UnlinkedOnly:   r.UnlinkedOnly,
		TotalCount:     r.TotalCount,
		OpenCount:      r.OpenCount,
		ResolvedCount:  r.ResolvedCount,
		ArchivedCount:  r.ArchivedCount,
		ByCategory:     byCat,
		Items:          items,
	}
}

// MarshalJSON guarantees non-nil slice/map serialization, defense-in-depth
// secret redaction, and SetEscapeHTML(false).
func (r NitsListResult) MarshalJSON() ([]byte, error) {
	type alias NitsListResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

// ValidateCategory validates and normalizes a nit category filename stem.
// Returns the lowercase normalized category or a *NitsError when invalid or reserved.
func ValidateCategory(category string) (string, error) {
	if strings.ContainsRune(category, 0) {
		return "", newNitsError("category must be a non-empty string without NUL bytes")
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	if !categoryNameRE.MatchString(cat) || reservedNitCategories[cat] {
		return "", newNitsError(
			"invalid nit category %q: must match ^[a-z0-9][a-z0-9_-]{0,48}$ "+
				"and must not be a reserved name (readme, archive, nits, or Windows device names)",
			prescreens.RedactSecretsInText(category),
		)
	}
	return cat, nil
}

// IsResolvedStatus reports whether rawStatus classifies as a terminal resolved or closed status.
func IsResolvedStatus(rawStatus string) bool {
	bucket := ClassifyNitStatus(rawStatus)
	return bucket == "resolved" || bucket == "closed"
}

// stripSingleInlineCode removes a single enclosing CommonMark inline-code fence
// (the exact inverse of FormatMDInlineCode) while preserving plain text and
// multi-span values such as "`a.go`, `b.go`".
func stripSingleInlineCode(text string) string {
	s := strings.TrimSpace(text)
	if len(s) < 2 || s[0] != '`' || s[len(s)-1] != '`' {
		return s
	}
	openLen := 0
	for openLen < len(s) && s[openLen] == '`' {
		openLen++
	}
	closeLen := 0
	for closeLen < len(s) && s[len(s)-1-closeLen] == '`' {
		closeLen++
	}
	if openLen != closeLen || openLen*2 >= len(s) {
		return s
	}
	inner := s[openLen : len(s)-closeLen]
	for i := 0; i < len(inner); {
		if inner[i] != '`' {
			i++
			continue
		}
		run := 0
		for i < len(inner) && inner[i] == '`' {
			run++
			i++
		}
		if run == openLen {
			return s
		}
	}
	if len(inner) >= 2 && inner[0] == ' ' && inner[len(inner)-1] == ' ' && strings.TrimSpace(inner) != "" {
		inner = inner[1 : len(inner)-1]
	}
	return inner
}

// ListNits deterministically discovers, parses, filters, and counts categorized nits
// across Project Mode, Global Mode (chat and external), and Excluded Mode while
// enforcing os.Root containment and symlink/junction refusal.
func ListNits(ctx context.Context, repo string, opts ListNitsOptions) (*NitsListResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	normStatus := strings.ToLower(strings.TrimSpace(opts.StatusFilter))
	if normStatus == "" {
		normStatus = "all"
	}
	switch normStatus {
	case "all", "open", "resolved":
	default:
		return nil, newNitsError("invalid status filter %q: expected all, open, or resolved", prescreens.RedactSecretsInText(opts.StatusFilter))
	}

	normCategory := ""
	if opts.Category != "" {
		var err error
		normCategory, err = ValidateCategory(opts.Category)
		if err != nil {
			return nil, err
		}
	}

	root, err := ResolveExistingRepoRoot(repo)
	if err != nil {
		return nil, err
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{HomeDir: opts.HomeDir})
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config

	res := &NitsListResult{
		Mode:           cfg.Mode,
		StatusFilter:   normStatus,
		CategoryFilter: normCategory,
		IncludeArchive: opts.IncludeArchive,
		UnlinkedOnly:   opts.UnlinkedOnly,
		ByCategory:     map[string]CategoryCount{},
		Items:          []NitListItem{},
	}

	if cfg.Mode == config.ModeExcluded {
		res.StateMode = "excluded"
		return res, nil
	}

	var (
		containmentRoot string
		labelRoot       string
		nitsDirLabel    string
		absDir          string
	)

	if opts.NitsDir != nil {
		if cfg.Mode == config.ModeGlobal {
			res.StateMode = cfg.Projectless.StateMode
		}
		relDir, valErr := config.ValidateRelPath(*opts.NitsDir, "nits_dir", false)
		if valErr != nil {
			return nil, valErr
		}
		absDir, err = assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
		if err != nil {
			return nil, err
		}
		containmentRoot = root
		labelRoot = root
		nitsDirLabel = relDir
	} else if cfg.Mode == config.ModeGlobal {
		res.StateMode = cfg.Projectless.StateMode
		if cfg.Projectless.StateMode == "chat" {
			return res, nil
		}
		resolveOpts := config.ResolveOptions{HomeDir: opts.HomeDir}
		stateBase, err := config.ExternalStateBase(resolveOpts)
		if err != nil {
			return nil, err
		}
		extRoot, err := config.ExternalStateDir(root, resolveOpts)
		if err != nil {
			return nil, err
		}
		absDir, err = AssertContainedMaybeUncreated(filepath.Join(extRoot, "nits"), extRoot, stateBase)
		if err != nil {
			return nil, err
		}
		containmentRoot = stateBase
		labelRoot = filepath.Dir(absDir)
		nitsDirLabel = absDir
	} else {
		if cfg.Docs.NitsDir == "" {
			return res, nil
		}
		relDir, valErr := config.ValidateRelPath(cfg.Docs.NitsDir, "docs.nits_dir", false)
		if valErr != nil {
			return nil, valErr
		}
		absDir, err = assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
		if err != nil {
			return nil, err
		}
		containmentRoot = root
		labelRoot = root
		nitsDirLabel = relDir
	}

	res.NitsDir = nitsDirLabel

	dirInfo, statErr := os.Stat(absDir)
	if errors.Is(statErr, os.ErrNotExist) {
		return res, nil
	}
	if statErr != nil {
		return nil, wrapConfigError(statErr, "unable to inspect nits directory %s: %v", absDir, statErr)
	}
	if !dirInfo.IsDir() {
		if cfg.Mode == config.ModeGlobal && opts.NitsDir == nil {
			return nil, newConfigError("external nits path is not a directory: %s", absDir)
		}
		return nil, newConfigError("nits_dir path is not a directory: %s", nitsDirLabel)
	}
	res.Exists = true

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	processFiles := func(paths []string, archived bool) error {
		for _, fpath := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			cat := strings.ToLower(fileStem(fpath))
			if normCategory != "" && cat != normCategory {
				continue
			}
			parsed, err := parseNitsFileContained(fpath, containmentRoot, labelRoot)
			if err != nil {
				return err
			}
			for _, row := range parsed.Rows {
				isResolved := row.StatusBucket == "resolved" || row.StatusBucket == "closed"
				res.TotalCount++
				if archived {
					res.ArchivedCount++
				}
				cc := res.ByCategory[cat]
				cc.Total++
				if isResolved {
					res.ResolvedCount++
					cc.Resolved++
				} else {
					res.OpenCount++
					cc.Open++
				}
				res.ByCategory[cat] = cc

				include := normStatus == "all" ||
					(normStatus == "open" && !isResolved) ||
					(normStatus == "resolved" && isResolved)
				if opts.UnlinkedOnly && (isResolved || row.IssueNumber != 0) {
					include = false
				}
				if !include {
					continue
				}

				res.Items = append(res.Items, NitListItem{
					ID:          row.EffectiveID(),
					Fingerprint: row.Fingerprint,
					Category:    cat,
					File:        parsed.RelPosix,
					Archived:    archived,
					Status:      stripSingleInlineCode(UnescapeMDTablePipes(row.Status)),
					IsResolved:  isResolved,
					Issue:       UnescapeMDTablePipes(row.Issue),
					Location:    stripSingleInlineCode(UnescapeMDTablePipes(row.Location)),
					Note:        UnescapeMDTablePipes(row.Note),
				})
			}
		}
		return nil
	}

	activeFiles, err := scanContainedMarkdownDir(containmentRoot, absDir)
	if err != nil {
		return nil, err
	}
	if err := processFiles(activeFiles, false); err != nil {
		return nil, err
	}

	if opts.IncludeArchive {
		archiveRaw := filepath.Join(absDir, "archive")
		isArchLink, linkErr := isSymlinkOrJunction(archiveRaw)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect nits archive path %s: %v", archiveRaw, linkErr)
		}
		_, archStatErr := os.Stat(archiveRaw)
		if isArchLink || archStatErr == nil || !errors.Is(archStatErr, os.ErrNotExist) {
			archiveDir, err := assertContainedNoSymlinks(archiveRaw, containmentRoot)
			if err != nil {
				return nil, err
			}
			archInfo, infoErr := os.Stat(archiveDir)
			if infoErr != nil || !archInfo.IsDir() {
				return nil, newConfigError("nits archive path is not a directory: %s/archive", nitsDirLabel)
			}
			archFiles, err := scanContainedMarkdownDir(containmentRoot, archiveDir)
			if err != nil {
				return nil, err
			}
			if err := processFiles(archFiles, true); err != nil {
				return nil, err
			}
		}
	}

	return res, nil
}
