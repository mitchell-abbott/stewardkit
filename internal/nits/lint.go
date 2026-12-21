package nits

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

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxStagedNitsFiles = 512

// NitDuplicateGroup records two or more open nit rows sharing the same fingerprint.
type NitDuplicateGroup struct {
	Category    string   `json:"category"`
	Fingerprint string   `json:"fingerprint"`
	Files       []string `json:"files"`
	Lines       []int    `json:"lines"`
}

// RedactedCopy returns a deep, non-mutating copy of NitDuplicateGroup with
// non-nil slices and secret redaction across string fields.
func (g NitDuplicateGroup) RedactedCopy() NitDuplicateGroup {
	lines := make([]int, len(g.Lines))
	copy(lines, g.Lines)
	return NitDuplicateGroup{
		Category:    prescreens.RedactSecretsInText(g.Category),
		Fingerprint: prescreens.RedactSecretsInText(g.Fingerprint),
		Files:       prescreens.RedactStringSlice(g.Files),
		Lines:       lines,
	}
}

// MarshalJSON guarantees non-nil slices, secret redaction, and SetEscapeHTML(false).
func (g NitDuplicateGroup) MarshalJSON() ([]byte, error) {
	type alias NitDuplicateGroup
	return prescreens.MarshalJSONNoEscape(alias(g.RedactedCopy()))
}

// NitUnknownRow records a nit row whose Status cell could not be classified.
type NitUnknownRow struct {
	Category string `json:"category"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Status   string `json:"status"`
}

// RedactedCopy returns a copy of NitUnknownRow with secret redaction across
// every string field.
func (u NitUnknownRow) RedactedCopy() NitUnknownRow {
	return NitUnknownRow{
		Category: prescreens.RedactSecretsInText(u.Category),
		File:     prescreens.RedactSecretsInText(u.File),
		Line:     u.Line,
		Status:   prescreens.RedactSecretsInText(u.Status),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (u NitUnknownRow) MarshalJSON() ([]byte, error) {
	type alias NitUnknownRow
	return prescreens.MarshalJSONNoEscape(alias(u.RedactedCopy()))
}

// NitsScanResult captures structural hygiene findings across a nits directory.
type NitsScanResult struct {
	FilesScanned              int                 `json:"files_scanned"`
	TotalRows                 int                 `json:"total_rows"`
	OpenRows                  int                 `json:"open_rows"`
	ResolvedRows              int                 `json:"resolved_rows"`
	UnknownStatusCount        int                 `json:"unknown_status_count"`
	UnknownRows               []NitUnknownRow     `json:"unknown_rows"`
	MalformedRows             []MalformedNitRow   `json:"malformed_rows"`
	MissingTableFiles         []string            `json:"missing_table_files"`
	DuplicateIDs              []string            `json:"duplicate_ids"`
	DuplicateOpenFingerprints []NitDuplicateGroup `json:"duplicate_open_fingerprints"`
}

// RedactedCopy returns a deep, non-mutating copy of NitsScanResult with
// guaranteed non-nil slices and secret redaction across every string field.
func (s *NitsScanResult) RedactedCopy() NitsScanResult {
	if s == nil {
		return NitsScanResult{
			UnknownRows:               []NitUnknownRow{},
			MalformedRows:             []MalformedNitRow{},
			MissingTableFiles:         []string{},
			DuplicateIDs:              []string{},
			DuplicateOpenFingerprints: []NitDuplicateGroup{},
		}
	}
	unknownRows := make([]NitUnknownRow, len(s.UnknownRows))
	for i, u := range s.UnknownRows {
		unknownRows[i] = u.RedactedCopy()
	}
	malformedRows := make([]MalformedNitRow, len(s.MalformedRows))
	for i, m := range s.MalformedRows {
		malformedRows[i] = m.RedactedCopy()
	}
	dupGroups := make([]NitDuplicateGroup, len(s.DuplicateOpenFingerprints))
	for i, g := range s.DuplicateOpenFingerprints {
		dupGroups[i] = g.RedactedCopy()
	}
	return NitsScanResult{
		FilesScanned:              s.FilesScanned,
		TotalRows:                 s.TotalRows,
		OpenRows:                  s.OpenRows,
		ResolvedRows:              s.ResolvedRows,
		UnknownStatusCount:        s.UnknownStatusCount,
		UnknownRows:               unknownRows,
		MalformedRows:             malformedRows,
		MissingTableFiles:         prescreens.RedactStringSlice(s.MissingTableFiles),
		DuplicateIDs:              prescreens.RedactStringSlice(s.DuplicateIDs),
		DuplicateOpenFingerprints: dupGroups,
	}
}

// MarshalJSON guarantees non-nil slice serialization, secret redaction, and SetEscapeHTML(false).
func (s NitsScanResult) MarshalJSON() ([]byte, error) {
	type alias NitsScanResult
	return prescreens.MarshalJSONNoEscape(alias(s.RedactedCopy()))
}

// NitLintIssue describes a single hygiene or structural issue reported by LintNits.
type NitLintIssue struct {
	Severity string `json:"severity"` // "WARN" | "FAIL"
	Code     string `json:"code"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detail   string `json:"detail"`
}

// RedactedCopy returns a copy of NitLintIssue with secret redaction across
// every string field.
func (i NitLintIssue) RedactedCopy() NitLintIssue {
	return NitLintIssue{
		Severity: prescreens.RedactSecretsInText(i.Severity),
		Code:     prescreens.RedactSecretsInText(i.Code),
		File:     prescreens.RedactSecretsInText(i.File),
		Line:     i.Line,
		Detail:   prescreens.RedactSecretsInText(i.Detail),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (i NitLintIssue) MarshalJSON() ([]byte, error) {
	type alias NitLintIssue
	return prescreens.MarshalJSONNoEscape(alias(i.RedactedCopy()))
}

// LintOptions configures LintNits.
type LintOptions struct {
	Strict     bool
	StagedOnly bool
	NitsDir    *string
	HomeDir    string
	Env        map[string]string
	Platform   string
	Config     *config.Config
}

// LintResult is the structured result returned by LintNits.
type LintResult struct {
	OK        bool            `json:"ok"`
	Mode      string          `json:"mode"`
	StateMode string          `json:"state_mode"`
	NitsDir   string          `json:"nits_dir"`
	Strict    bool            `json:"strict"`
	Skipped   bool            `json:"skipped"`
	Detail    string          `json:"detail"`
	Scan      *NitsScanResult `json:"scan,omitempty"`
	Issues    []NitLintIssue  `json:"issues"`
}

// RedactedCopy returns a deep, non-mutating copy of LintResult with
// guaranteed non-nil slices and secret redaction across every string field.
func (r *LintResult) RedactedCopy() LintResult {
	if r == nil {
		return LintResult{
			Issues: []NitLintIssue{},
		}
	}
	issues := make([]NitLintIssue, len(r.Issues))
	for i, iss := range r.Issues {
		issues[i] = iss.RedactedCopy()
	}
	out := LintResult{
		OK:        r.OK,
		Mode:      prescreens.RedactSecretsInText(r.Mode),
		StateMode: prescreens.RedactSecretsInText(r.StateMode),
		NitsDir:   prescreens.RedactSecretsInText(r.NitsDir),
		Strict:    r.Strict,
		Skipped:   r.Skipped,
		Detail:    prescreens.RedactSecretsInText(r.Detail),
		Issues:    issues,
	}
	if r.Scan != nil {
		sc := r.Scan.RedactedCopy()
		out.Scan = &sc
	}
	return out
}

// MarshalJSON guarantees non-nil slice serialization, secret redaction, and SetEscapeHTML(false).
func (r LintResult) MarshalJSON() ([]byte, error) {
	type alias LintResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

// ResolveOptions configures ResolveNit.
type ResolveOptions struct {
	ID       string
	Category string  // optional; if empty, search all active category files
	Status   string  // "" -> "Resolved", or "Resolved" / "Closed"
	Issue    string  // optional #N or GitHub issue URL link update
	Note     string  // optional resolution note suffix
	NitsDir  *string // optional explicit override (Project Mode only)
	DryRun   bool
	HomeDir  string
	Env      map[string]string
	Platform string
	Config   *config.Config
}

// ResolveResult is the structured result returned by ResolveNit.
type ResolveResult struct {
	OK          bool   `json:"ok"`
	ID          string `json:"id"`
	Category    string `json:"category"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	OldStatus   string `json:"old_status"`
	Status      string `json:"status"`
	Issue       string `json:"issue"`
	Location    string `json:"location"`
	Note        string `json:"note"`
	RenderedRow string `json:"rendered_row"`
	Written     bool   `json:"written"`
	DryRun      bool   `json:"dry_run"`
	Mode        string `json:"mode"`
	StateMode   string `json:"state_mode"`
}

// RedactedCopy returns a non-mutating copy of ResolveResult with
// defense-in-depth secret redaction across every string field.
func (r *ResolveResult) RedactedCopy() ResolveResult {
	if r == nil {
		return ResolveResult{}
	}
	return ResolveResult{
		OK:          r.OK,
		ID:          prescreens.RedactSecretsInText(r.ID),
		Category:    prescreens.RedactSecretsInText(r.Category),
		File:        prescreens.RedactSecretsInText(r.File),
		Line:        r.Line,
		OldStatus:   prescreens.RedactSecretsInText(r.OldStatus),
		Status:      prescreens.RedactSecretsInText(r.Status),
		Issue:       prescreens.RedactSecretsInText(r.Issue),
		Location:    prescreens.RedactSecretsInText(r.Location),
		Note:        prescreens.RedactSecretsInText(r.Note),
		RenderedRow: prescreens.RedactSecretsInText(r.RenderedRow),
		Written:     r.Written,
		DryRun:      r.DryRun,
		Mode:        prescreens.RedactSecretsInText(r.Mode),
		StateMode:   prescreens.RedactSecretsInText(r.StateMode),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (r ResolveResult) MarshalJSON() ([]byte, error) {
	type alias ResolveResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

func hasNonWhitespaceLines(lines []string) bool {
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			return true
		}
	}
	return false
}

type nitOpenOcc struct {
	file string
	line int
}

type nitsScanAggregator struct {
	res       *NitsScanResult
	seenIDs   map[string]bool
	dupIDSeen map[string]bool
	openByFP  map[string][]nitOpenOcc
	fpMeta    map[string][2]string // key -> [category, fingerprint]
}

func newNitsScanAggregator() *nitsScanAggregator {
	return &nitsScanAggregator{
		res: &NitsScanResult{
			UnknownRows:               []NitUnknownRow{},
			MalformedRows:             []MalformedNitRow{},
			MissingTableFiles:         []string{},
			DuplicateIDs:              []string{},
			DuplicateOpenFingerprints: []NitDuplicateGroup{},
		},
		seenIDs:   make(map[string]bool),
		dupIDSeen: make(map[string]bool),
		openByFP:  make(map[string][]nitOpenOcc),
		fpMeta:    make(map[string][2]string),
	}
}

func (a *nitsScanAggregator) add(parsed *NitsFile) {
	if parsed == nil {
		return
	}
	a.addParsedForTarget(parsed, parsed.RelPosix, parsed.Category)
}

func (a *nitsScanAggregator) addParsedForTarget(parsed *NitsFile, relPosix, category string) {
	if parsed == nil {
		return
	}
	a.res.FilesScanned++
	if !parsed.HasTable {
		if hasNonWhitespaceLines(parsed.PrefixLines) {
			a.res.MissingTableFiles = append(a.res.MissingTableFiles, relPosix)
		}
		return
	}
	for _, mr := range parsed.MalformedRowDetails {
		a.res.MalformedRows = append(a.res.MalformedRows, MalformedNitRow{
			File: relPosix,
			Line: mr.Line,
			Raw:  mr.Raw,
		})
	}

	for _, row := range parsed.Rows {
		a.res.TotalRows++
		if explicitID := stripSingleInlineCode(UnescapeMDTablePipes(row.ID)); explicitID != "" {
			idKey := strings.ToLower(explicitID)
			if a.seenIDs[idKey] {
				if !a.dupIDSeen[idKey] {
					a.dupIDSeen[idKey] = true
					a.res.DuplicateIDs = append(a.res.DuplicateIDs, explicitID)
				}
			} else {
				a.seenIDs[idKey] = true
			}
		}

		switch row.StatusBucket {
		case "open":
			a.res.OpenRows++
			dedupFP := computeDedupFingerprint(category, row.Location, row.Note)
			fpKey := category + "\x00" + dedupFP
			a.openByFP[fpKey] = append(a.openByFP[fpKey], nitOpenOcc{file: relPosix, line: row.Line})
			a.fpMeta[fpKey] = [2]string{category, dedupFP}
		case "resolved", "closed":
			a.res.ResolvedRows++
		default:
			a.res.UnknownStatusCount++
			a.res.UnknownRows = append(a.res.UnknownRows, NitUnknownRow{
				Category: category,
				File:     relPosix,
				Line:     row.Line,
				Status:   stripSingleInlineCode(UnescapeMDTablePipes(row.Status)),
			})
		}
	}
}

func (a *nitsScanAggregator) finish() *NitsScanResult {
	res := a.res
	sort.Strings(res.MissingTableFiles)
	sort.Strings(res.DuplicateIDs)
	sort.Slice(res.MalformedRows, func(i, j int) bool {
		if res.MalformedRows[i].File != res.MalformedRows[j].File {
			return res.MalformedRows[i].File < res.MalformedRows[j].File
		}
		if res.MalformedRows[i].Line != res.MalformedRows[j].Line {
			return res.MalformedRows[i].Line < res.MalformedRows[j].Line
		}
		return res.MalformedRows[i].Raw < res.MalformedRows[j].Raw
	})
	sort.Slice(res.UnknownRows, func(i, j int) bool {
		if res.UnknownRows[i].File != res.UnknownRows[j].File {
			return res.UnknownRows[i].File < res.UnknownRows[j].File
		}
		if res.UnknownRows[i].Line != res.UnknownRows[j].Line {
			return res.UnknownRows[i].Line < res.UnknownRows[j].Line
		}
		return res.UnknownRows[i].Status < res.UnknownRows[j].Status
	})

	dupKeys := make([]string, 0)
	for k, occs := range a.openByFP {
		if len(occs) > 1 {
			dupKeys = append(dupKeys, k)
		}
	}
	sort.Strings(dupKeys)
	for _, k := range dupKeys {
		occs := a.openByFP[k]
		sort.Slice(occs, func(i, j int) bool {
			if occs[i].file != occs[j].file {
				return occs[i].file < occs[j].file
			}
			return occs[i].line < occs[j].line
		})
		meta := a.fpMeta[k]
		files := make([]string, 0, len(occs))
		lines := make([]int, 0, len(occs))
		for _, occ := range occs {
			files = append(files, occ.file)
			lines = append(lines, occ.line)
		}
		res.DuplicateOpenFingerprints = append(res.DuplicateOpenFingerprints, NitDuplicateGroup{
			Category:    meta[0],
			Fingerprint: meta[1],
			Files:       files,
			Lines:       lines,
		})
	}
	return res
}

// ScanNitsDir scans all active category `.md` files under nitsDirAbs (contained
// inside containmentRoot, rejecting symlinks and NTFS junctions) and aggregates
// malformed rows, missing tables, unknown statuses, duplicate explicit IDs, and
// duplicate open fingerprints without truncating on malformed rows.
func ScanNitsDir(containmentRoot, labelRoot, nitsDirAbs string) (*NitsScanResult, error) {
	activeFiles, err := DiscoverNitsFiles(containmentRoot, nitsDirAbs, false)
	if err != nil {
		return nil, err
	}
	agg := newNitsScanAggregator()
	for _, fpath := range activeFiles {
		parsed, parseErr := parseNitsFileContained(fpath, containmentRoot, labelRoot)
		if parseErr != nil {
			return nil, parseErr
		}
		agg.add(parsed)
	}
	return agg.finish(), nil
}

func inspectRelRegularInRoot(rootHandle *os.Root, relPosix string) (bool, error) {
	parts := strings.Split(relPosix, "/")
	if len(parts) == 0 {
		return false, nil
	}
	cur := rootHandle
	ownsCur := false
	defer func() {
		if ownsCur && cur != nil {
			_ = cur.Close()
		}
	}()

	for _, seg := range parts[:len(parts)-1] {
		info, err := cur.Lstat(seg)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, wrapConfigError(err, "unable to inspect %s: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(err.Error()))
		}
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return false, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to traverse symlink or junction while checking %s", prescreens.RedactSecretsInText(relPosix))
		}
		if !info.IsDir() {
			return false, nil
		}
		next, openErr := cur.OpenRoot(seg)
		if openErr != nil {
			return false, wrapConfigError(openErr, "unable to open directory while checking %s: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(openErr.Error()))
		}
		if ownsCur {
			_ = cur.Close()
		}
		cur = next
		ownsCur = true
	}

	leaf := parts[len(parts)-1]
	leafInfo, err := cur.Lstat(leaf)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, wrapConfigError(err, "unable to inspect %s: %s", prescreens.RedactSecretsInText(relPosix), prescreens.RedactSecretsInText(err.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(leafInfo) {
		return false, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to inspect symlink or junction %s", prescreens.RedactSecretsInText(relPosix))
	}
	return leafInfo.Mode().IsRegular(), nil
}

func monolithicNitsCandidates(cfg *config.Config, explicitNitsDir string) []string {
	candidates := map[string]bool{
		"nits.md":      true,
		"docs/nits.md": true,
	}
	effectiveDir := strings.TrimSpace(cfg.Docs.NitsDir)
	if explicitNitsDir != "" {
		effectiveDir = explicitNitsDir
	}
	cleanDir := strings.Trim(path.Clean(strings.ReplaceAll(effectiveDir, `\`, "/")), "/")
	if cleanDir != "" && cleanDir != "." && !strings.HasPrefix(cleanDir, "..") {
		candidates[cleanDir+".md"] = true
	}

	sortedCands := make([]string, 0, len(candidates))
	for c := range candidates {
		sortedCands = append(sortedCands, c)
	}
	sort.Strings(sortedCands)
	return sortedCands
}

func checkMonolithicNitsFiles(root string, cfg *config.Config, explicitNitsDir string) ([]string, error) {
	sortedCands := monolithicNitsCandidates(cfg, explicitNitsDir)

	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, wrapConfigError(err, "unable to open repository root %s: %s", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(err.Error()))
	}
	defer rootHandle.Close()

	var found []string
	for _, relPosix := range sortedCands {
		exists, inspectErr := inspectRelRegularInRoot(rootHandle, relPosix)
		if inspectErr != nil {
			return nil, inspectErr
		}
		if exists {
			found = append(found, relPosix)
		}
	}
	return found, nil
}

func joinGitSubpathNits(repoSubpath, relPosix string) string {
	if repoSubpath == "" {
		return relPosix
	}
	return path.Join(repoSubpath, relPosix)
}

func sameRelPathNits(a, b string, caseInsensitive bool) bool {
	if caseInsensitive {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func listStagedNitsIndex(
	ctx context.Context,
	resolvedTop string,
	caseInsensitive bool,
	label string,
	gitPaths ...string,
) ([]gitutil.StagedIndexEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, stderr, err := gitutil.ListStagedEntries(ctx, resolvedTop, caseInsensitive, gitPaths...)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, wrapConfigError(
			err,
			"unable to inspect staged git index for %s: %s",
			prescreens.RedactSecretsInText(label),
			gitutil.FormatGitErrDetail(err, stderr),
		)
	}
	return entries, nil
}

func checkStagedMonolithicNitsFiles(
	ctx context.Context,
	resolvedTop, repoSubpath string,
	caseInsensitive bool,
	cfg *config.Config,
	explicitNitsDir string,
) ([]string, error) {
	sortedCands := monolithicNitsCandidates(cfg, explicitNitsDir)
	if len(sortedCands) == 0 {
		return nil, nil
	}
	gitCands := make([]string, len(sortedCands))
	for i, relPosix := range sortedCands {
		gitCands[i] = joinGitSubpathNits(repoSubpath, relPosix)
	}
	entries, err := listStagedNitsIndex(ctx, resolvedTop, caseInsensitive, strings.Join(sortedCands, ", "), gitCands...)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var found []string
	for _, ent := range entries {
		rel, inside := prescreens.ToRepoRel(ent.GitPath, repoSubpath, caseInsensitive)
		if !inside {
			continue
		}
		matched := false
		for _, cand := range sortedCands {
			if sameRelPathNits(rel, cand, caseInsensitive) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if ent.IsLink {
			return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to inspect staged symlink %s", prescreens.RedactSecretsInText(rel))
		}
		if ent.NonReg {
			return nil, newConfigError("staged monolithic nits entry has non-regular git mode %s: %s", ent.Mode, prescreens.RedactSecretsInText(rel))
		}
		if !seen[rel] {
			seen[rel] = true
			found = append(found, rel)
		}
	}
	sort.Strings(found)
	return found, nil
}

type stagedNitTarget struct {
	rel      string
	category string
}

func collectStagedNitTargets(
	ctx context.Context,
	entries []gitutil.StagedIndexEntry,
	repoSubpath, relDir string,
	caseInsensitive bool,
) (uniqueOIDs []string, targetsByOID map[string][]stagedNitTarget, err error) {
	targetsByOID = make(map[string][]stagedNitTarget)
	targetCount := 0
	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		rel, inside := prescreens.ToRepoRel(ent.GitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		suffix, under := prescreens.ToRepoRel(rel, relDir, caseInsensitive)
		if !under {
			continue
		}
		if suffix == "." {
			if ent.IsLink {
				return nil, nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to traverse staged symlink %s", prescreens.RedactSecretsInText(rel))
			}
			return nil, nil, newConfigError("staged nits_dir path is not a directory: %s", prescreens.RedactSecretsInText(relDir))
		}
		if suffix == "" {
			continue
		}
		if ent.IsLink {
			return nil, nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to inspect staged symlink %s", prescreens.RedactSecretsInText(rel))
		}
		if ent.NonReg {
			return nil, nil, newConfigError("staged nits entry has non-regular git mode %s: %s", ent.Mode, prescreens.RedactSecretsInText(rel))
		}
		if strings.Contains(suffix, "/") {
			continue
		}
		if strings.EqualFold(suffix, "readme.md") || !strings.HasSuffix(strings.ToLower(suffix), ".md") {
			continue
		}
		targetCount++
		if targetCount > maxStagedNitsFiles {
			return nil, nil, newConfigError(
				"staged %s directory exceeds %d-file safety scan limit",
				prescreens.RedactSecretsInText(relDir),
				maxStagedNitsFiles,
			)
		}
		if _, seenOID := targetsByOID[ent.OID]; !seenOID {
			uniqueOIDs = append(uniqueOIDs, ent.OID)
		}
		targetsByOID[ent.OID] = append(targetsByOID[ent.OID], stagedNitTarget{
			rel:      rel,
			category: fileStem(rel),
		})
	}
	return uniqueOIDs, targetsByOID, nil
}

func scanStagedNitsDir(
	ctx context.Context,
	resolvedTop, repoSubpath, relDir string,
	caseInsensitive bool,
) (*NitsScanResult, error) {
	return scanStagedNitsDirWithLimits(ctx, resolvedTop, repoSubpath, relDir, caseInsensitive, MaxNitFileBytes, 4*MaxNitFileBytes)
}

func scanStagedNitsDirWithLimits(
	ctx context.Context,
	resolvedTop, repoSubpath, relDir string,
	caseInsensitive bool,
	maxBlobBytes, maxTotalBytes int64,
) (*NitsScanResult, error) {
	gitDir := joinGitSubpathNits(repoSubpath, relDir)
	entries, err := listStagedNitsIndex(ctx, resolvedTop, caseInsensitive, gitDir, gitDir)
	if err != nil {
		return nil, err
	}

	uniqueOIDs, targetsByOID, err := collectStagedNitTargets(ctx, entries, repoSubpath, relDir, caseInsensitive)
	if err != nil {
		return nil, err
	}

	agg := newNitsScanAggregator()
	if len(uniqueOIDs) == 0 {
		return agg.finish(), nil
	}

	var totalLogicalBytes int64
	streamErr := gitutil.StreamBlobsBatch(
		ctx,
		resolvedTop,
		uniqueOIDs,
		gitutil.BatchBlobOptions{
			MaxBlobBytes:  maxBlobBytes,
			MaxTotalBytes: maxTotalBytes,
		},
		func(blob gitutil.BatchBlob) (bool, error) {
			targets := targetsByOID[blob.OID]
			firstRel := relDir
			if len(targets) > 0 {
				firstRel = targets[0].rel
			}
			if blob.Oversize {
				return false, wrapConfigError(
					gitutil.ErrOutputTooLarge,
					"staged nit file %s exceeds maximum allowed size (%d bytes)",
					prescreens.RedactSecretsInText(firstRel),
					maxBlobBytes,
				)
			}
			if !blob.Found || blob.ObjType != "blob" {
				return false, newConfigError(
					"unable to read staged nit file %s: staged git object missing or non-blob",
					prescreens.RedactSecretsInText(firstRel),
				)
			}
			if !utf8.Valid(blob.Content) {
				return false, wrapConfigError(
					fsutil.ErrInvalidUTF8,
					"staged nit file is not valid UTF-8: %s",
					prescreens.RedactSecretsInText(firstRel),
				)
			}
			if len(targets) == 0 {
				return true, nil
			}
			blobLen := int64(len(blob.Content))
			if blobLen > 0 && int64(len(targets)) > (maxTotalBytes-totalLogicalBytes)/blobLen {
				return false, fmt.Errorf(
					"%w: expanded staged nit files exceed %d-byte aggregate read limit",
					gitutil.ErrBatchTotalBytesExceeded,
					maxTotalBytes,
				)
			}
			totalLogicalBytes += int64(len(targets)) * blobLen
			baseParsed := ParseNitsText(string(blob.Content), targets[0].rel, targets[0].rel, targets[0].category)
			for _, t := range targets {
				if err := ctx.Err(); err != nil {
					return false, err
				}
				agg.addParsedForTarget(baseParsed, t.rel, t.category)
			}
			return true, nil
		},
	)
	if streamErr != nil {
		if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
			return nil, streamErr
		}
		var cfgErr *config.ConfigError
		if errors.As(streamErr, &cfgErr) {
			return nil, streamErr
		}
		if errors.Is(streamErr, gitutil.ErrBatchTotalBytesExceeded) {
			return nil, wrapConfigError(
				streamErr,
				"staged %s directory exceeds maximum aggregate read size (%d bytes)",
				prescreens.RedactSecretsInText(relDir),
				maxTotalBytes,
			)
		}
		return nil, wrapConfigError(
			streamErr,
			"unable to read staged nit files under %s: %s",
			prescreens.RedactSecretsInText(relDir),
			gitutil.SanitizeGitErrText(streamErr.Error()),
		)
	}
	return agg.finish(), nil
}

func lintProjectNitsDir(
	ctx context.Context,
	root string,
	cfg *config.Config,
	relDir string,
	stagedOnly bool,
) (monolithicFiles []string, stagedScanRes *NitsScanResult, absDir string, err error) {
	if stagedOnly {
		gitTop, topErr := gitutil.RepoRoot(ctx, root)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, "", ctxErr
		}
		if topErr == nil {
			resolvedTop, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, root)
			caseInsensitive := gitutil.IsGitIgnorecase(ctx, resolvedTop)
			monolithicFiles, err = checkStagedMonolithicNitsFiles(ctx, resolvedTop, repoSubpath, caseInsensitive, cfg, relDir)
			if err != nil {
				return nil, nil, "", err
			}
			stagedScanRes, err = scanStagedNitsDir(ctx, resolvedTop, repoSubpath, relDir, caseInsensitive)
			if err != nil {
				return nil, nil, "", err
			}
			return monolithicFiles, stagedScanRes, "", nil
		}
	}

	monolithicFiles, err = checkMonolithicNitsFiles(root, cfg, relDir)
	if err != nil {
		return nil, nil, "", err
	}
	absDir, err = assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
	if err != nil {
		return nil, nil, "", err
	}
	if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
		return nil, nil, "", newConfigError("nits_dir path is not a directory: %s", relDir)
	}
	return monolithicFiles, nil, absDir, nil
}

func detectExemptReviewFilesDrift(cfg *config.Config, severity string) []NitLintIssue {
	if cfg == nil || cfg.Mode != config.ModeProject {
		return nil
	}
	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	var issues []NitLintIssue

	if nitsDir := strings.TrimSpace(cfg.Docs.NitsDir); nitsDir != "" {
		cleanDir := strings.Trim(path.Clean(strings.ReplaceAll(nitsDir, `\`, "/")), "/")
		if cleanDir != "" && cleanDir != "." &&
			!prescreens.IsPathExempt(cleanDir, exemptPatterns) &&
			!prescreens.IsPathExempt(cleanDir+"/sample.md", exemptPatterns) {
			issues = append(issues, NitLintIssue{
				Severity: severity,
				Code:     "exempt_review_files_drift",
				File:     ".stewardkit.toml",
				Detail:   fmt.Sprintf("docs.nits_dir (%s) is not matched by bar.exempt_review_files", cleanDir),
			})
		}
	}

	if findingsPath := strings.TrimSpace(cfg.Docs.Findings); findingsPath != "" {
		cleanFindings := strings.Trim(path.Clean(strings.ReplaceAll(findingsPath, `\`, "/")), "/")
		if cleanFindings != "" && cleanFindings != "." {
			exempt := prescreens.IsPathExempt(cleanFindings, exemptPatterns)
			if !exempt && !strings.HasSuffix(strings.ToLower(cleanFindings), ".md") {
				exempt = prescreens.IsPathExempt(cleanFindings+"/sample.md", exemptPatterns)
			}
			if !exempt {
				issues = append(issues, NitLintIssue{
					Severity: severity,
					Code:     "exempt_review_files_drift",
					File:     ".stewardkit.toml",
					Detail:   fmt.Sprintf("docs.findings (%s) is not matched by bar.exempt_review_files", cleanFindings),
				})
			}
		}
	}

	return issues
}

// LintNits evaluates GATE-11 / CMD-07 structural nits hygiene across Project
// Mode and Global Mode (external/chat), enforcing config.ModeExcluded fail-closed.
func LintNits(ctx context.Context, repoRoot string, opts LintOptions) (*LintResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root, err := ResolveExistingRepoRoot(repoRoot)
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
		return nil, newNitsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") && opts.NitsDir == nil {
		skipped := &LintResult{
			OK:      true,
			Mode:    cfg.Mode,
			Strict:  opts.Strict,
			Skipped: true,
			Detail:  "skipped in light profile",
			Issues:  []NitLintIssue{},
		}
		return skipped, nil
	}

	advisorySeverity := "WARN"
	if opts.Strict {
		advisorySeverity = "FAIL"
	}

	issues := []NitLintIssue{}
	var (
		stateMode       string
		nitsDirLabel    string
		containmentRoot string
		labelRoot       string
		absDir          string
		checkDir        bool
		stagedScanRes   *NitsScanResult
	)

	if cfg.Mode == config.ModeGlobal {
		if opts.NitsDir != nil {
			return nil, newNitsError("--nits-dir cannot be used in Global Mode (zero-footprint)")
		}
		stateMode = cfg.Projectless.StateMode
		if stateMode != "external" {
			skipped := &LintResult{
				OK:        true,
				Mode:      config.ModeGlobal,
				StateMode: stateMode,
				Strict:    opts.Strict,
				Skipped:   true,
				Detail:    "skipped (global chat mode)",
				Issues:    []NitLintIssue{},
			}
			return skipped, nil
		}
		resolveOpts := config.ResolveOptions{HomeDir: opts.HomeDir, Env: opts.Env, Platform: opts.Platform}
		var stateBase string
		absDir, _, stateBase, err = resolveExternalNitsDir(root, resolveOpts)
		if err != nil {
			return nil, err
		}
		containmentRoot = stateBase
		labelRoot = filepath.Dir(absDir)
		nitsDirLabel = absDir
		checkDir = true
	} else {
		issues = append(issues, detectExemptReviewFilesDrift(cfg, advisorySeverity)...)

		effectiveDir := strings.TrimSpace(cfg.Docs.NitsDir)
		fieldName := "docs.nits_dir"
		if opts.NitsDir != nil {
			effectiveDir = *opts.NitsDir
			fieldName = "nits_dir"
		}
		if effectiveDir != "" {
			relDir, valErr := config.ValidateRelPath(effectiveDir, fieldName, false)
			if valErr != nil {
				return nil, valErr
			}

			var monolithicFiles []string
			monolithicFiles, stagedScanRes, absDir, err = lintProjectNitsDir(ctx, root, cfg, relDir, opts.StagedOnly)
			if err != nil {
				return nil, err
			}
			for _, mf := range monolithicFiles {
				issues = append(issues, NitLintIssue{
					Severity: "FAIL",
					Code:     "monolithic_nits_file",
					File:     mf,
					Detail:   fmt.Sprintf("monolithic %s found while categorized docs.nits_dir (%s) is enabled; split into %s/<category>.md", mf, relDir, relDir),
				})
			}
			containmentRoot = root
			labelRoot = root
			nitsDirLabel = relDir
			checkDir = true
		} else if len(issues) == 0 {
			skipped := &LintResult{
				OK:      true,
				Mode:    cfg.Mode,
				Strict:  opts.Strict,
				Skipped: true,
				Detail:  "skipped (docs.nits_dir is disabled)",
				Issues:  []NitLintIssue{},
			}
			return skipped, nil
		}
	}

	var scanRes *NitsScanResult
	if checkDir {
		if stagedScanRes != nil {
			scanRes = stagedScanRes
		} else {
			scanRes, err = ScanNitsDir(containmentRoot, labelRoot, absDir)
			if err != nil {
				return nil, err
			}
		}
		for _, mf := range scanRes.MissingTableFiles {
			issues = append(issues, NitLintIssue{
				Severity: "FAIL",
				Code:     "missing_table",
				File:     mf,
				Detail:   fmt.Sprintf("category file %s is non-empty but lacks a valid nits Markdown table", mf),
			})
		}
		for _, mr := range scanRes.MalformedRows {
			issues = append(issues, NitLintIssue{
				Severity: "FAIL",
				Code:     "malformed_row",
				File:     mr.File,
				Line:     mr.Line,
				Detail:   fmt.Sprintf("malformed or truncated table row at %s:%d: %s", mr.File, mr.Line, mr.Raw),
			})
		}
		for _, ur := range scanRes.UnknownRows {
			issues = append(issues, NitLintIssue{
				Severity: "FAIL",
				Code:     "unknown_status",
				File:     ur.File,
				Line:     ur.Line,
				Detail:   fmt.Sprintf("unrecognized nit status %q at %s:%d (expected Open, Resolved/Done, or Closed/Wontfix)", prescreens.RedactSecretsInText(ur.Status), ur.File, ur.Line),
			})
		}
		for _, dupID := range scanRes.DuplicateIDs {
			issues = append(issues, NitLintIssue{
				Severity: "FAIL",
				Code:     "duplicate_id",
				File:     nitsDirLabel,
				Detail:   fmt.Sprintf("duplicate nit ID %q across active nits files", prescreens.RedactSecretsInText(dupID)),
			})
		}
		for _, grp := range scanRes.DuplicateOpenFingerprints {
			firstFile := ""
			firstLine := 0
			if len(grp.Files) > 0 {
				firstFile = grp.Files[0]
			}
			if len(grp.Lines) > 0 {
				firstLine = grp.Lines[0]
			}
			issues = append(issues, NitLintIssue{
				Severity: advisorySeverity,
				Code:     "duplicate_open_fingerprint",
				File:     firstFile,
				Line:     firstLine,
				Detail:   fmt.Sprintf("duplicate open nit fingerprint %s in category %s (%d occurrences)", grp.Fingerprint, grp.Category, len(grp.Lines)),
			})
		}
	}

	failCount := 0
	warnCount := 0
	for _, iss := range issues {
		if iss.Severity == "FAIL" {
			failCount++
		} else {
			warnCount++
		}
	}

	detail := "nits hygiene clean"
	if scanRes != nil {
		detail = fmt.Sprintf("nits hygiene clean (%d file(s), %d open, %d resolved)", scanRes.FilesScanned, scanRes.OpenRows, scanRes.ResolvedRows)
	}
	if failCount > 0 || warnCount > 0 {
		detail = fmt.Sprintf("%d fail, %d warn across nits hygiene checks", failCount, warnCount)
	}

	out := &LintResult{
		OK:        failCount == 0,
		Mode:      cfg.Mode,
		StateMode: stateMode,
		NitsDir:   nitsDirLabel,
		Strict:    opts.Strict,
		Skipped:   false,
		Detail:    detail,
		Scan:      scanRes,
		Issues:    issues,
	}
	return out, nil
}

func isHexPrefix(s string) bool {
	if len(s) < 6 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func rowMatchesResolveID(row NitRow, queryID string) bool {
	if explicitID := stripSingleInlineCode(UnescapeMDTablePipes(row.ID)); explicitID != "" {
		if strings.EqualFold(explicitID, queryID) {
			return true
		}
	}
	if strings.EqualFold(row.Fingerprint, queryID) {
		return true
	}
	return isHexPrefix(queryID) && strings.HasPrefix(strings.ToLower(row.Fingerprint), strings.ToLower(queryID))
}

// ResolveNit updates a matching nit row's status (default "Resolved", or "Closed"),
// optional issue link, and optional resolution note suffix atomically via
// fsutil.WriteFileAtomicInRoot while preserving surrounding Markdown.
func ResolveNit(ctx context.Context, repoRoot string, opts ResolveOptions) (*ResolveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cleanID, err := SanitizeMDCellInput(opts.ID, "id", true)
	if err != nil {
		return nil, err
	}

	rawStatus := strings.TrimSpace(opts.Status)
	if rawStatus == "" {
		rawStatus = "Resolved"
	}
	cleanStatus, err := SanitizeMDCellInput(rawStatus, "status", true)
	if err != nil {
		return nil, err
	}
	var normStatus string
	switch strings.ToLower(cleanStatus) {
	case "resolved":
		normStatus = "Resolved"
	case "closed":
		normStatus = "Closed"
	default:
		return nil, newNitsError(
			"invalid resolve status %q: expected Resolved or Closed",
			prescreens.RedactSecretsInText(opts.Status),
		)
	}

	cleanIssue, err := SanitizeMDCellInput(opts.Issue, "issue", false)
	if err != nil {
		return nil, err
	}
	if cleanIssue != "" && ExtractIssueNumber(cleanIssue) == 0 {
		return nil, newNitsError(
			"invalid issue reference %q: expected #<number> or GitHub issue URL",
			prescreens.RedactSecretsInText(opts.Issue),
		)
	}

	cleanNote, err := SanitizeMDCellInput(opts.Note, "note", false)
	if err != nil {
		return nil, err
	}

	normCategory := ""
	if strings.TrimSpace(opts.Category) != "" {
		normCategory, err = ValidateCategory(opts.Category)
		if err != nil {
			return nil, err
		}
	}

	root, err := ResolveExistingRepoRoot(repoRoot)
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
		return nil, newNitsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	var (
		containmentRoot string
		labelRoot       string
		absDir          string
		stateMode       string
		useNitsErr      bool
	)

	if cfg.Mode == config.ModeGlobal {
		if opts.NitsDir != nil {
			return nil, newNitsError("--nits-dir cannot be used in Global Mode (zero-footprint)")
		}
		stateMode = cfg.Projectless.StateMode
		if stateMode != "external" {
			return nil, newNitsError(
				"Global Mode state_mode = 'chat' keeps nits in chat only (zero-footprint); " +
					"set projectless.state_mode = 'external' or initialize .stewardkit.toml to resolve nit files",
			)
		}
		resolveOpts := config.ResolveOptions{HomeDir: opts.HomeDir, Env: opts.Env, Platform: opts.Platform}
		var stateBase string
		absDir, _, stateBase, err = resolveExternalNitsDir(root, resolveOpts)
		if err != nil {
			return nil, err
		}
		containmentRoot = stateBase
		labelRoot = filepath.Dir(absDir)
		useNitsErr = true
	} else {
		effectiveDir := strings.TrimSpace(cfg.Docs.NitsDir)
		fieldName := "docs.nits_dir"
		if opts.NitsDir != nil {
			effectiveDir = *opts.NitsDir
			fieldName = "nits_dir"
		}
		if effectiveDir == "" {
			return nil, newNitsError("docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory")
		}
		relDir, valErr := config.ValidateRelPath(effectiveDir, fieldName, false)
		if valErr != nil {
			return nil, valErr
		}
		absDir, err = assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
		if err != nil {
			return nil, err
		}
		if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
			return nil, newConfigError("nits_dir path is not a directory: %s", relDir)
		}
		containmentRoot = root
		labelRoot = root
		useNitsErr = false
	}

	var candidatePaths []string
	if normCategory != "" {
		rawPath := filepath.Join(absDir, normCategory+".md")
		isLink, linkErr := isSymlinkOrJunction(rawPath)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect target path %s: %v", rawPath, linkErr)
		}
		if isLink {
			return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to read or modify symlink or junction: %s", rawPath)
		}
		contained, cerr := assertContainedNoSymlinks(rawPath, containmentRoot)
		if cerr != nil {
			return nil, cerr
		}
		if _, statErr := os.Stat(contained); errors.Is(statErr, os.ErrNotExist) {
			return nil, newNitsError("nit category file not found: %s.md", normCategory)
		} else if statErr != nil {
			return nil, wrapNitsError(statErr, "unable to inspect category file %s.md: %v", normCategory, statErr)
		}
		candidatePaths = []string{contained}
	} else {
		candidatePaths, err = DiscoverNitsFiles(containmentRoot, absDir, false)
		if err != nil {
			return nil, err
		}
	}

	type nitMatch struct {
		file   *NitsFile
		rowIdx int
	}
	var matches []nitMatch
	for _, fpath := range candidatePaths {
		parsed, parseErr := parseNitsFileContained(fpath, containmentRoot, labelRoot)
		if parseErr != nil {
			return nil, parseErr
		}
		for idx, row := range parsed.Rows {
			if rowMatchesResolveID(row, cleanID) {
				matches = append(matches, nitMatch{file: parsed, rowIdx: idx})
			}
		}
	}

	if len(matches) == 0 {
		return nil, newNitsError("nit %q not found", prescreens.RedactSecretsInText(cleanID))
	}
	if len(matches) > 1 {
		catSet := make(map[string]bool)
		var cats []string
		for _, m := range matches {
			if !catSet[m.file.Category] {
				catSet[m.file.Category] = true
				cats = append(cats, m.file.Category)
			}
		}
		sort.Strings(cats)
		return nil, newNitsError(
			"nit %q is ambiguous: matched %d rows across %s — specify --category or a unique ID",
			prescreens.RedactSecretsInText(cleanID),
			len(matches),
			strings.Join(cats, ", "),
		)
	}

	matched := matches[0]
	parsed := matched.file
	row := &parsed.Rows[matched.rowIdx]

	oldStatus := stripSingleInlineCode(UnescapeMDTablePipes(row.Status))
	row.Status = FormatMDInlineCode(EscapeMDTablePipes(normStatus))
	row.StatusBucket = ClassifyNitStatus(normStatus)

	if cleanIssue != "" {
		row.Issue = EscapeMDTablePipes(cleanIssue)
		row.IssueNumber = ExtractIssueNumber(cleanIssue)
	}
	if cleanNote != "" {
		escapedNote := EscapeMDTablePipes(cleanNote)
		if strings.TrimSpace(row.Note) != "" {
			row.Note = fmt.Sprintf("%s (%s)", strings.TrimSpace(row.Note), escapedNote)
		} else {
			row.Note = escapedNote
		}
	}

	upgradeFour := parsed.IssueCol < 0 && strings.TrimSpace(row.Issue) != ""
	renderedRow := formatRowForNitsFile(parsed, *row, upgradeFour)
	updatedText := RenderNitsFile(parsed, upgradeFour)

	written := false
	if !opts.DryRun {
		if err := writeContainedNitsFile(parsed.Path, containmentRoot, updatedText, false, useNitsErr); err != nil {
			return nil, err
		}
		written = true
	}

	out := &ResolveResult{
		OK:          true,
		ID:          row.EffectiveID(),
		Category:    parsed.Category,
		File:        parsed.RelPosix,
		Line:        row.Line,
		OldStatus:   oldStatus,
		Status:      normStatus,
		Issue:       UnescapeMDTablePipes(row.Issue),
		Location:    stripSingleInlineCode(UnescapeMDTablePipes(row.Location)),
		Note:        UnescapeMDTablePipes(row.Note),
		RenderedRow: renderedRow,
		Written:     written,
		DryRun:      opts.DryRun,
		Mode:        cfg.Mode,
		StateMode:   stateMode,
	}
	return out, nil
}
