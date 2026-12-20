package nits

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
	"github.com/mitchell-abbott/stewardkit/internal/timeutil"
)

// MaxNitFileBytes caps reads of individual nits Markdown files (10 MiB).
const MaxNitFileBytes int64 = testparsers.MaxParserReadBytes

// NitRow represents a single row parsed from a categorized nits Markdown table.
type NitRow struct {
	ID           string
	Line         int // 1-based line number in source file (0 if synthesized)
	Status       string
	Location     string
	Note         string
	Issue        string
	IssueNumber  int // 0 when unlinked
	StatusBucket string
	Fingerprint  string
	RawCells     []string
}

// EffectiveID returns the row's explicit ID cell (stripped of inline code fences)
// when present, or falls back to its deterministic 16-hex-char Fingerprint.
func (r NitRow) EffectiveID() string {
	if id := stripSingleInlineCode(UnescapeMDTablePipes(r.ID)); id != "" {
		return id
	}
	return r.Fingerprint
}

// MalformedNitRow describes a malformed or truncated Markdown table row encountered
// while parsing a categorized nits document.
type MalformedNitRow struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Raw  string `json:"raw"`
}

// RedactedCopy returns a copy of MalformedNitRow with secret redaction across
// every string field.
func (m MalformedNitRow) RedactedCopy() MalformedNitRow {
	return MalformedNitRow{
		File: prescreens.RedactSecretsInText(m.File),
		Line: m.Line,
		Raw:  prescreens.RedactSecretsInText(m.Raw),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (m MalformedNitRow) MarshalJSON() ([]byte, error) {
	type alias MalformedNitRow
	return prescreens.MarshalJSONNoEscape(alias(m.RedactedCopy()))
}

// RawTableLine preserves an unparsed (malformed or interleaved non-pipe) line
// encountered inside a nits Markdown table so RenderNitsFile re-emits it verbatim
// at its original relative row position instead of dropping it on rewrite.
type RawTableLine struct {
	AfterRowIndex int
	Line          string
}

// NitsFile represents a parsed `<nits_dir>/<category>.md` (or archive) document.
type NitsFile struct {
	Path                string
	RelPosix            string
	Category            string
	HasTable            bool
	PrefixLines         []string
	SuffixLines         []string
	HeaderCells         []string
	SeparatorCells      []string
	IDCol               int // -1 when table has no ID column
	StatusCol           int
	IssueCol            int // -1 when table has no Issue column
	LocationCol         int
	NoteCol             int
	Rows                []NitRow
	MalformedRows       []int             // 1-based line numbers of malformed/non-pipe rows inside the table
	MalformedRowDetails []MalformedNitRow // structured malformed/truncated row details (redacted)
	RawTableLines       []RawTableLine    // unparsed lines inside the table preserved verbatim by RenderNitsFile
}

// MarshalJSON guarantees non-nil slice serialization, defense-in-depth secret redaction,
// and SetEscapeHTML(false).
func (nf NitsFile) MarshalJSON() ([]byte, error) {
	type alias NitsFile
	rows := make([]NitRow, len(nf.Rows))
	for i, r := range nf.Rows {
		r.ID = prescreens.RedactSecretsInText(r.ID)
		r.Status = prescreens.RedactSecretsInText(r.Status)
		r.Location = prescreens.RedactSecretsInText(r.Location)
		r.Note = prescreens.RedactSecretsInText(r.Note)
		r.Issue = prescreens.RedactSecretsInText(r.Issue)
		r.StatusBucket = prescreens.RedactSecretsInText(r.StatusBucket)
		r.Fingerprint = prescreens.RedactSecretsInText(r.Fingerprint)
		r.RawCells = prescreens.RedactStringSlice(r.RawCells)
		rows[i] = r
	}
	malformed := make([]int, len(nf.MalformedRows))
	copy(malformed, nf.MalformedRows)
	malformedDetails := make([]MalformedNitRow, len(nf.MalformedRowDetails))
	for i, md := range nf.MalformedRowDetails {
		malformedDetails[i] = md.RedactedCopy()
	}
	rawLines := make([]RawTableLine, len(nf.RawTableLines))
	for i, rl := range nf.RawTableLines {
		rl.Line = prescreens.RedactSecretsInText(rl.Line)
		rawLines[i] = rl
	}
	out := alias{
		Path:                prescreens.RedactSecretsInText(nf.Path),
		RelPosix:            prescreens.RedactSecretsInText(nf.RelPosix),
		Category:            prescreens.RedactSecretsInText(nf.Category),
		HasTable:            nf.HasTable,
		PrefixLines:         prescreens.RedactStringSlice(nf.PrefixLines),
		SuffixLines:         prescreens.RedactStringSlice(nf.SuffixLines),
		HeaderCells:         prescreens.RedactStringSlice(nf.HeaderCells),
		SeparatorCells:      prescreens.RedactStringSlice(nf.SeparatorCells),
		IDCol:               nf.IDCol,
		StatusCol:           nf.StatusCol,
		IssueCol:            nf.IssueCol,
		LocationCol:         nf.LocationCol,
		NoteCol:             nf.NoteCol,
		Rows:                rows,
		MalformedRows:       malformed,
		MalformedRowDetails: malformedDetails,
		RawTableLines:       rawLines,
	}
	return prescreens.MarshalJSONNoEscape(out)
}

// NitCounts holds active and archived nit counts returned by CountNits (used by doctor's nits_hygiene check).
type NitCounts struct {
	Open       int `json:"open"`
	Archivable int `json:"archivable"`
	Resolved   int `json:"resolved"`
	Closed     int `json:"closed"`
	Unknown    int `json:"unknown"`
	Archived   int `json:"archived"`
}

// MarshalJSON encodes NitCounts with SetEscapeHTML(false).
func (c NitCounts) MarshalJSON() ([]byte, error) {
	type alias NitCounts
	return prescreens.MarshalJSONNoEscape(alias(c))
}

// AddNitOptions configures AddNit.
// Pointer fields distinguish omitted (nil -> default/auto-detect) from explicit empty values.
type AddNitOptions struct {
	Category       string
	Location       string
	Note           string
	Status         *string // nil -> "Open"
	Issue          string
	Branch         *string // nil -> auto-detect current git branch
	NitsDir        *string // nil -> cfg.Docs.NitsDir (disallowed in Global Mode)
	NoNewNits      bool
	AllowDuplicate bool
	DryRun         bool
	HomeDir        string
	Now            *time.Time // nil -> time.Now().UTC()
}

// AddNitResult is the structured result returned by AddNit.
type AddNitResult struct {
	Category     string `json:"category"`
	File         string `json:"file"`
	Status       string `json:"status"`
	Issue        string `json:"issue"`
	Location     string `json:"location"`
	Note         string `json:"note"`
	Timestamp    string `json:"timestamp"`
	RenderedRow  string `json:"rendered_row"`
	CreatedFile  bool   `json:"created_file"`
	Written      bool   `json:"written"`
	DryRun       bool   `json:"dry_run"`
	Deduplicated bool   `json:"deduplicated"`
	ExistingID   string `json:"existing_id,omitempty"`
	Mode         string `json:"mode"`
	StateMode    string `json:"state_mode"`
}

// RedactedCopy returns a non-mutating copy of AddNitResult with
// defense-in-depth secret redaction across every string field.
func (r *AddNitResult) RedactedCopy() AddNitResult {
	if r == nil {
		return AddNitResult{}
	}
	return AddNitResult{
		Category:     prescreens.RedactSecretsInText(r.Category),
		File:         prescreens.RedactSecretsInText(r.File),
		Status:       prescreens.RedactSecretsInText(r.Status),
		Issue:        prescreens.RedactSecretsInText(r.Issue),
		Location:     prescreens.RedactSecretsInText(r.Location),
		Note:         prescreens.RedactSecretsInText(r.Note),
		Timestamp:    prescreens.RedactSecretsInText(r.Timestamp),
		RenderedRow:  prescreens.RedactSecretsInText(r.RenderedRow),
		CreatedFile:  r.CreatedFile,
		Written:      r.Written,
		DryRun:       r.DryRun,
		Deduplicated: r.Deduplicated,
		ExistingID:   prescreens.RedactSecretsInText(r.ExistingID),
		Mode:         prescreens.RedactSecretsInText(r.Mode),
		StateMode:    prescreens.RedactSecretsInText(r.StateMode),
	}
}

// MarshalJSON applies defense-in-depth secret redaction and SetEscapeHTML(false).
func (r AddNitResult) MarshalJSON() ([]byte, error) {
	type alias AddNitResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

// ArchiveOptions configures ArchiveNits.
type ArchiveOptions struct {
	Category string  // optional single category filter
	NitsDir  *string // nil -> cfg.Docs.NitsDir (disallowed in Global Mode)
	DryRun   bool
	HomeDir  string
}

// ArchiveResult is the structured result returned by ArchiveNits.
type ArchiveResult struct {
	NitsDir             string         `json:"nits_dir"`
	DryRun              bool           `json:"dry_run"`
	ArchivedCount       int            `json:"archived_count"`
	DeduplicatedCount   int            `json:"deduplicated_count"`
	OpenRemaining       int            `json:"open_remaining"`
	FilesUpdated        []string       `json:"files_updated"`
	ArchiveFilesUpdated []string       `json:"archive_files_updated"`
	ByCategory          map[string]int `json:"by_category"`
}

// RedactedCopy returns a deep, non-mutating copy of ArchiveResult with
// guaranteed non-nil slices/maps ([] / {}, never null), defense-in-depth
// secret redaction across strings and map keys, and collision-safe key
// aggregation.
func (r *ArchiveResult) RedactedCopy() ArchiveResult {
	if r == nil {
		return ArchiveResult{
			FilesUpdated:        []string{},
			ArchiveFilesUpdated: []string{},
			ByCategory:          map[string]int{},
		}
	}
	byCat := make(map[string]int, len(r.ByCategory))
	for k, v := range r.ByCategory {
		rk := prescreens.RedactSecretsInText(k)
		byCat[rk] += v
	}
	return ArchiveResult{
		NitsDir:             prescreens.RedactSecretsInText(r.NitsDir),
		DryRun:              r.DryRun,
		ArchivedCount:       r.ArchivedCount,
		DeduplicatedCount:   r.DeduplicatedCount,
		OpenRemaining:       r.OpenRemaining,
		FilesUpdated:        prescreens.RedactStringSlice(r.FilesUpdated),
		ArchiveFilesUpdated: prescreens.RedactStringSlice(r.ArchiveFilesUpdated),
		ByCategory:          byCat,
	}
}

// MarshalJSON guarantees non-nil slice and map serialization, defense-in-depth
// secret redaction, and SetEscapeHTML(false).
func (r ArchiveResult) MarshalJSON() ([]byte, error) {
	type alias ArchiveResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

func isNitsTableTerminatorLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return true
	}
	if _, _, isFence := MatchFenceOpen(line); isFence {
		return true
	}
	strippedLead := strings.TrimLeft(line, " ")
	indent := len(line) - len(strippedLead)
	if indent <= 3 && strings.HasPrefix(strippedLead, "#") {
		hashes := 0
		for hashes < len(strippedLead) && strippedLead[hashes] == '#' {
			hashes++
		}
		if hashes >= 1 && hashes <= 6 && (hashes == len(strippedLead) || strippedLead[hashes] == ' ' || strippedLead[hashes] == '\t') {
			return true
		}
	}
	return false
}

// ParseNitsText parses a categorized nits Markdown document (3-column or 4-column table in any column order),
// ignoring tables inside fenced code blocks.
func ParseNitsText(text, filePath, relPosix, category string) *NitsFile {
	lines := SplitLFLines(text)
	total := len(lines)

	tableStart := -1
	var headerCells []string
	var sepCells []string
	colMap := make(map[string]int)
	inFencePrefix := ""

	for idx := 0; idx < total-1; idx++ {
		rawLine := lines[idx]
		strippedLead := strings.TrimLeft(rawLine, " ")
		indent := len(rawLine) - len(strippedLead)

		if inFencePrefix != "" {
			if indent <= 3 &&
				strings.HasPrefix(strippedLead, inFencePrefix) &&
				strings.TrimSpace(strings.TrimLeft(strippedLead, inFencePrefix[:1])) == "" {
				inFencePrefix = ""
			}
			continue
		}

		if fenceSeq, _, ok := MatchFenceOpen(rawLine); ok {
			inFencePrefix = fenceSeq
			continue
		}

		hdr, ok := SplitMDTableRow(rawLine)
		if !ok || len(hdr) < 3 || len(hdr) > 5 {
			continue
		}
		sep, ok := SplitMDTableRow(lines[idx+1])
		if !ok || len(sep) != len(hdr) || !IsSeparatorRow(sep) {
			continue
		}

		lowerCols := make([]string, len(hdr))
		seen := make(map[string]int, len(hdr))
		dup := false
		for i, c := range hdr {
			lc := strings.ToLower(strings.TrimSpace(c))
			lowerCols[i] = lc
			if _, exists := seen[lc]; exists {
				dup = true
				break
			}
			seen[lc] = i
		}
		if dup {
			continue
		}
		_, hasStatus := seen["status"]
		_, hasLocation := seen["location"]
		_, hasNote := seen["note"]
		_, hasIssue := seen["issue"]
		_, hasID := seen["id"]
		valid3 := len(hdr) == 3 && hasStatus && hasLocation && hasNote
		valid4 := len(hdr) == 4 && hasStatus && hasLocation && hasNote && (hasIssue || hasID)
		valid5 := len(hdr) == 5 && hasStatus && hasLocation && hasNote && hasIssue && hasID
		if !valid3 && !valid4 && !valid5 {
			continue
		}

		tableStart = idx
		headerCells = hdr
		sepCells = sep
		colMap = seen
		break
	}

	if tableStart < 0 {
		return &NitsFile{
			Path:                filePath,
			RelPosix:            relPosix,
			Category:            category,
			HasTable:            false,
			PrefixLines:         lines,
			SuffixLines:         []string{},
			HeaderCells:         []string{},
			SeparatorCells:      []string{},
			IDCol:               -1,
			StatusCol:           0,
			IssueCol:            -1,
			LocationCol:         1,
			NoteCol:             2,
			Rows:                []NitRow{},
			MalformedRows:       []int{},
			MalformedRowDetails: []MalformedNitRow{},
			RawTableLines:       []RawTableLine{},
		}
	}

	idCol := -1
	if idx, ok := colMap["id"]; ok {
		idCol = idx
	}
	statusCol := colMap["status"]
	issueCol := -1
	if idx, ok := colMap["issue"]; ok {
		issueCol = idx
	}
	locationCol := colMap["location"]
	noteCol := colMap["note"]
	expectedWidth := len(headerCells)

	blockStart := tableStart + 2
	blockEnd := blockStart
	lastPipeIdx := blockStart - 1
	for blockEnd < total {
		if isNitsTableTerminatorLine(lines[blockEnd]) {
			break
		}
		if strings.Contains(lines[blockEnd], "|") {
			lastPipeIdx = blockEnd
		}
		blockEnd++
	}

	rows := make([]NitRow, 0)
	malformedRows := make([]int, 0)
	malformedRowDetails := make([]MalformedNitRow, 0)
	rawTableLines := make([]RawTableLine, 0)
	for rowIdx := blockStart; rowIdx <= lastPipeIdx; rowIdx++ {
		cells, ok := SplitMDTableRow(lines[rowIdx])
		if !ok || len(cells) != expectedWidth {
			malformedRows = append(malformedRows, rowIdx+1)
			malformedRowDetails = append(malformedRowDetails, MalformedNitRow{
				File: relPosix,
				Line: rowIdx + 1,
				Raw:  prescreens.RedactSecretsInText(lines[rowIdx]),
			})
			rawTableLines = append(rawTableLines, RawTableLine{
				AfterRowIndex: len(rows),
				Line:          lines[rowIdx],
			})
			continue
		}
		idVal := ""
		if idCol >= 0 {
			idVal = cells[idCol]
		}
		status := cells[statusCol]
		issue := ""
		if issueCol >= 0 {
			issue = cells[issueCol]
		}
		location := cells[locationCol]
		note := cells[noteCol]

		rawCopy := make([]string, len(cells))
		copy(rawCopy, cells)

		rows = append(rows, NitRow{
			ID:           idVal,
			Line:         rowIdx + 1,
			Status:       status,
			Location:     location,
			Note:         note,
			Issue:        issue,
			IssueNumber:  ExtractIssueNumber(issue),
			StatusBucket: ClassifyNitStatus(status),
			Fingerprint:  ComputeNitFingerprint(category, location, note),
			RawCells:     rawCopy,
		})
	}

	suffixStart := lastPipeIdx + 1
	prefix := make([]string, tableStart)
	copy(prefix, lines[:tableStart])
	suffix := make([]string, total-suffixStart)
	copy(suffix, lines[suffixStart:])

	return &NitsFile{
		Path:                filePath,
		RelPosix:            relPosix,
		Category:            category,
		HasTable:            true,
		PrefixLines:         prefix,
		SuffixLines:         suffix,
		HeaderCells:         headerCells,
		SeparatorCells:      sepCells,
		IDCol:               idCol,
		StatusCol:           statusCol,
		IssueCol:            issueCol,
		LocationCol:         locationCol,
		NoteCol:             noteCol,
		Rows:                rows,
		MalformedRows:       malformedRows,
		MalformedRowDetails: malformedRowDetails,
		RawTableLines:       rawTableLines,
	}
}

func fileStem(filePath string) string {
	base := filepath.Base(filePath)
	ext := filepath.Ext(base)
	return strings.TrimSuffix(base, ext)
}

func parseNitsFileContained(filePath, containmentRoot, labelRoot string) (*NitsFile, error) {
	text, err := fsutil.ReadRegularUTF8InRoot(containmentRoot, filePath, MaxNitFileBytes)
	if err != nil {
		return nil, wrapConfigError(err, "%v", err)
	}
	rel, err := filepath.Rel(labelRoot, filePath)
	if err != nil {
		rel = filepath.Base(filePath)
	}
	return ParseNitsText(text, filePath, filepath.ToSlash(rel), fileStem(filePath)), nil
}

// ParseNitsFile reads and parses a contained nits Markdown file inside repoRoot.
func ParseNitsFile(filePath, repoRoot string) (*NitsFile, error) {
	rootResolved, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return nil, wrapConfigError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	contained, err := fsutil.EnsureContained(rootResolved, filePath)
	if err != nil {
		return nil, wrapConfigError(err, "%v", err)
	}
	return parseNitsFileContained(contained, rootResolved, rootResolved)
}

// RenderNitsFile renders nf back to Markdown, upgrading tables to include
// `Issue` and/or `ID` columns when forceIssueCol is true or any row carries
// an issue reference or explicit ID.
func RenderNitsFile(nf *NitsFile, forceIssueCol bool) string {
	if !nf.HasTable {
		body := strings.Join(nf.PrefixLines, "\n")
		if body != "" || len(nf.PrefixLines) > 0 {
			return body + "\n"
		}
		return ""
	}

	needsIssueCol := forceIssueCol || nf.IssueCol >= 0
	if !needsIssueCol {
		for _, r := range nf.Rows {
			if strings.TrimSpace(r.Issue) != "" {
				needsIssueCol = true
				break
			}
		}
	}

	needsIDCol := nf.IDCol >= 0
	if !needsIDCol {
		for _, r := range nf.Rows {
			if strings.TrimSpace(r.ID) != "" {
				needsIDCol = true
				break
			}
		}
	}

	rawLines := nf.RawTableLines
	if len(rawLines) > 1 {
		sorted := true
		for i := 1; i < len(rawLines); i++ {
			if rawLines[i].AfterRowIndex < rawLines[i-1].AfterRowIndex {
				sorted = false
				break
			}
		}
		if !sorted {
			cp := make([]RawTableLine, len(rawLines))
			copy(cp, rawLines)
			slices.SortStableFunc(cp, func(a, b RawTableLine) int {
				return cmp.Compare(a.AfterRowIndex, b.AfterRowIndex)
			})
			rawLines = cp
		}
	}

	outLines := make([]string, 0, len(nf.PrefixLines)+2+len(nf.Rows)+len(rawLines)+len(nf.SuffixLines))
	outLines = append(outLines, nf.PrefixLines...)

	rawIdx := 0
	emitRawUpTo := func(limit int) {
		for rawIdx < len(rawLines) && rawLines[rawIdx].AfterRowIndex <= limit {
			outLines = append(outLines, rawLines[rawIdx].Line)
			rawIdx++
		}
	}

	if (nf.IssueCol < 0 && needsIssueCol) || (nf.IDCol < 0 && needsIDCol) {
		switch {
		case needsIDCol && needsIssueCol:
			outLines = append(outLines, "| ID | Status | Issue | Location | Note |")
			outLines = append(outLines, "| --- | --- | --- | --- | --- |")
			emitRawUpTo(0)
			for i, r := range nf.Rows {
				outLines = append(outLines, FormatMDTableRow([]string{r.ID, r.Status, r.Issue, r.Location, r.Note}))
				emitRawUpTo(i + 1)
			}
		case needsIDCol:
			outLines = append(outLines, "| ID | Status | Location | Note |")
			outLines = append(outLines, "| --- | --- | --- | --- |")
			emitRawUpTo(0)
			for i, r := range nf.Rows {
				outLines = append(outLines, FormatMDTableRow([]string{r.ID, r.Status, r.Location, r.Note}))
				emitRawUpTo(i + 1)
			}
		default:
			outLines = append(outLines, "| Status | Issue | Location | Note |")
			outLines = append(outLines, "| --- | --- | --- | --- |")
			emitRawUpTo(0)
			for i, r := range nf.Rows {
				outLines = append(outLines, FormatMDTableRow([]string{r.Status, r.Issue, r.Location, r.Note}))
				emitRawUpTo(i + 1)
			}
		}
	} else {
		outLines = append(outLines, FormatMDTableRow(nf.HeaderCells))
		outLines = append(outLines, FormatMDTableRow(nf.SeparatorCells))
		width := len(nf.HeaderCells)
		emitRawUpTo(0)
		for i, r := range nf.Rows {
			cells := make([]string, width)
			if nf.IDCol >= 0 {
				cells[nf.IDCol] = r.ID
			}
			cells[nf.StatusCol] = r.Status
			if nf.IssueCol >= 0 {
				cells[nf.IssueCol] = r.Issue
			}
			cells[nf.LocationCol] = r.Location
			cells[nf.NoteCol] = r.Note
			outLines = append(outLines, FormatMDTableRow(cells))
			emitRawUpTo(i + 1)
		}
	}
	for rawIdx < len(rawLines) {
		outLines = append(outLines, rawLines[rawIdx].Line)
		rawIdx++
	}

	outLines = append(outLines, nf.SuffixLines...)
	return strings.Join(outLines, "\n") + "\n"
}

func formatRowForNitsFile(nf *NitsFile, row NitRow, forceIssueCol bool) string {
	if nf.IssueCol < 0 && forceIssueCol {
		if nf.IDCol >= 0 {
			return FormatMDTableRow([]string{row.ID, row.Status, row.Issue, row.Location, row.Note})
		}
		return FormatMDTableRow([]string{row.Status, row.Issue, row.Location, row.Note})
	}
	width := len(nf.HeaderCells)
	cells := make([]string, width)
	if nf.IDCol >= 0 {
		cells[nf.IDCol] = row.ID
	}
	cells[nf.StatusCol] = row.Status
	if nf.IssueCol >= 0 {
		cells[nf.IssueCol] = row.Issue
	}
	cells[nf.LocationCol] = row.Location
	cells[nf.NoteCol] = row.Note
	return FormatMDTableRow(cells)
}

// ResolveExistingRepoRoot expands and resolves repoRoot, verifying that it
// exists and is a directory. Shared with internal/findings.
func ResolveExistingRepoRoot(repoRoot string) (string, error) {
	expanded, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	root, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	info, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", newConfigError("repository directory does not exist: %s", repoRoot)
		}
		return "", wrapConfigError(statErr, "unable to resolve repository directory %s: %v", repoRoot, statErr)
	}
	if !info.IsDir() {
		return "", newConfigError("repository path is not a directory: %s", root)
	}
	return root, nil
}

func assertContainedNoSymlinks(target, containmentRoot string) (string, error) {
	contained, err := fsutil.VerifyContainedNoSymlinks(containmentRoot, target, isSymlinkOrJunction)
	if err != nil {
		return "", wrapConfigError(err, "%v", err)
	}
	return contained, nil
}

func resolveRepoAndNitsDir(ctx context.Context, repoRoot string, nitsDir *string) (root, relDir, absDir string, err error) {
	root, err = ResolveExistingRepoRoot(repoRoot)
	if err != nil {
		return "", "", "", err
	}

	if nitsDir != nil {
		relDir, err = config.ValidateRelPath(*nitsDir, "nits_dir", false)
		if err != nil {
			return "", "", "", err
		}
	} else {
		cfg, loadErr := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if loadErr != nil {
			return "", "", "", loadErr
		}
		if cfg.Docs.NitsDir == "" {
			return "", "", "", newConfigError(
				"docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory",
			)
		}
		relDir, err = config.ValidateRelPath(cfg.Docs.NitsDir, "docs.nits_dir", false)
		if err != nil {
			return "", "", "", err
		}
	}

	absDir, err = assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
	if err != nil {
		return "", "", "", err
	}
	if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
		return "", "", "", newConfigError("nits_dir path is not a directory: %s", relDir)
	}
	return root, relDir, absDir, nil
}

func scanContainedMarkdownDir(containmentRoot, dirAbs string) ([]string, error) {
	entries, err := os.ReadDir(dirAbs)
	if err != nil {
		return nil, wrapConfigError(err, "unable to read nits directory %s: %v", dirAbs, err)
	}
	found := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, "readme.md") {
			continue
		}
		childPath := filepath.Join(dirAbs, name)
		isLink, linkErr := isSymlinkOrJunction(childPath)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect %s: %v", childPath, linkErr)
		}
		if !isLink {
			if info, statErr := os.Stat(childPath); statErr == nil && info.IsDir() {
				continue
			}
		}
		if !strings.EqualFold(filepath.Ext(name), ".md") {
			continue
		}
		contained, err := assertContainedNoSymlinks(childPath, containmentRoot)
		if err != nil {
			return nil, err
		}
		if info, statErr := os.Stat(contained); statErr == nil && info.Mode().IsRegular() {
			found = append(found, contained)
		}
	}
	return found, nil
}

// DiscoverNitsFiles returns sorted contained `*.md` category files (excluding `README.md`),
// optionally including `<nits_dir>/archive/*.md`. Rejects symlinks and NTFS junctions.
func DiscoverNitsFiles(containmentRoot, nitsDirAbs string, includeArchive bool) ([]string, error) {
	if _, err := os.Stat(nitsDirAbs); errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	} else if err != nil {
		return nil, wrapConfigError(err, "unable to inspect nits directory %s: %v", nitsDirAbs, err)
	}

	found, err := scanContainedMarkdownDir(containmentRoot, nitsDirAbs)
	if err != nil {
		return nil, err
	}

	if includeArchive {
		archiveRaw := filepath.Join(nitsDirAbs, "archive")
		isLink, linkErr := isSymlinkOrJunction(archiveRaw)
		if linkErr != nil {
			return nil, wrapConfigError(linkErr, "unable to inspect nits archive path %s: %v", archiveRaw, linkErr)
		}
		_, statErr := os.Stat(archiveRaw)
		if isLink || statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
			archiveDir, err := assertContainedNoSymlinks(archiveRaw, containmentRoot)
			if err != nil {
				return nil, err
			}
			archInfo, archStatErr := os.Stat(archiveDir)
			if archStatErr != nil || !archInfo.IsDir() {
				return nil, newConfigError("nits archive path is not a directory: %s", archiveDir)
			}
			archFiles, err := scanContainedMarkdownDir(containmentRoot, archiveDir)
			if err != nil {
				return nil, err
			}
			found = append(found, archFiles...)
		}
	}

	return found, nil
}

// CountNits counts active (open/resolved/closed/unknown) and archived nits across
// `<nits_dir>/*.md` and `<nits_dir>/archive/*.md` while enforcing symlink/junction containment.
func CountNits(ctx context.Context, repoRoot, nitsDir string) (NitCounts, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var dirPtr *string
	if nitsDir != "" {
		d := nitsDir
		dirPtr = &d
	}
	root, relDir, absDir, err := resolveRepoAndNitsDir(ctx, repoRoot, dirPtr)
	if err != nil {
		return NitCounts{}, err
	}
	if _, statErr := os.Stat(absDir); errors.Is(statErr, os.ErrNotExist) {
		return NitCounts{}, nil
	} else if statErr != nil {
		return NitCounts{}, wrapConfigError(statErr, "unable to inspect nits directory %s: %v", absDir, statErr)
	}

	var counts NitCounts
	activeFiles, err := DiscoverNitsFiles(root, absDir, false)
	if err != nil {
		return NitCounts{}, err
	}
	for _, fpath := range activeFiles {
		parsed, err := parseNitsFileContained(fpath, root, root)
		if err != nil {
			return NitCounts{}, err
		}
		for _, row := range parsed.Rows {
			switch row.StatusBucket {
			case "open":
				counts.Open++
			case "resolved":
				counts.Resolved++
				counts.Archivable++
			case "closed":
				counts.Closed++
				counts.Archivable++
			default:
				counts.Unknown++
			}
		}
	}

	// Validate archive directory containment and count archived rows when present.
	archiveRaw := filepath.Join(absDir, "archive")
	isArchLink, linkErr := isSymlinkOrJunction(archiveRaw)
	if linkErr != nil {
		return NitCounts{}, wrapConfigError(linkErr, "unable to inspect nits archive path %s: %v", archiveRaw, linkErr)
	}
	_, archStatErr := os.Stat(archiveRaw)
	if isArchLink || archStatErr == nil || !errors.Is(archStatErr, os.ErrNotExist) {
		archiveDir, err := assertContainedNoSymlinks(archiveRaw, root)
		if err != nil {
			return NitCounts{}, err
		}
		archInfo, infoErr := os.Stat(archiveDir)
		if infoErr != nil || !archInfo.IsDir() {
			return NitCounts{}, newConfigError("nits archive path is not a directory: %s/archive", relDir)
		}
		archFiles, err := scanContainedMarkdownDir(root, archiveDir)
		if err != nil {
			return NitCounts{}, err
		}
		for _, af := range archFiles {
			parsed, err := parseNitsFileContained(af, root, root)
			if err != nil {
				return NitCounts{}, err
			}
			counts.Archived += len(parsed.Rows)
		}
	}

	return counts, nil
}

func resolveExternalNitsDir(root string, resolveOpts config.ResolveOptions) (absDir, extRoot, stateBase string, err error) {
	stateBase, err = config.ExternalStateBase(resolveOpts)
	if err != nil {
		return "", "", "", err
	}
	extRoot, err = config.ExternalStateDir(root, resolveOpts)
	if err != nil {
		return "", "", "", err
	}
	absDir, err = AssertContainedMaybeUncreated(filepath.Join(extRoot, "nits"), extRoot, stateBase)
	if err != nil {
		return "", "", "", err
	}
	if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
		return "", "", "", newConfigError("external nits path is not a directory: %s", absDir)
	}
	return absDir, extRoot, stateBase, nil
}

type nitsTarget struct {
	repoRoot        string
	containmentRoot string
	labelRoot       string
	nitsDirLabel    string
	absDir          string
	extRoot         string // empty in Project Mode
	useNitsErr      bool   // true in Global Mode, false (ConfigError) in Project Mode
}

func resolveNitsTargetForCommand(ctx context.Context, repoRoot string, nitsDir *string, homeDir string) (*nitsTarget, error) {
	root, err := ResolveExistingRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	resolved, err := config.ResolveWithSources(ctx, root, config.LoadOptions{HomeDir: homeDir})
	if err != nil {
		return nil, err
	}
	cfg := resolved.Config

	if cfg.Mode == config.ModeExcluded {
		return nil, newNitsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	if cfg.Mode == config.ModeGlobal {
		if nitsDir != nil {
			return nil, newNitsError("--nits-dir cannot be used in Global Mode (zero-footprint)")
		}
		if cfg.Projectless.StateMode == "chat" {
			return nil, newNitsError(
				"Global Mode state_mode = 'chat' keeps nits in chat only (zero-footprint); " +
					"set projectless.state_mode = 'external' or initialize .stewardkit.toml to archive/sync nits",
			)
		}
		absDir, extRoot, stateBase, err := resolveExternalNitsDir(root, config.ResolveOptions{HomeDir: homeDir})
		if err != nil {
			return nil, err
		}
		return &nitsTarget{
			repoRoot:        root,
			containmentRoot: stateBase,
			labelRoot:       filepath.Dir(absDir),
			nitsDirLabel:    absDir,
			absDir:          absDir,
			extRoot:         extRoot,
			useNitsErr:      true,
		}, nil
	}

	var relDir string
	if nitsDir != nil {
		relDir, err = config.ValidateRelPath(*nitsDir, "nits_dir", false)
		if err != nil {
			return nil, err
		}
	} else {
		if cfg.Docs.NitsDir == "" {
			return nil, newConfigError(
				"docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory",
			)
		}
		relDir, err = config.ValidateRelPath(cfg.Docs.NitsDir, "docs.nits_dir", false)
		if err != nil {
			return nil, err
		}
	}

	absDir, err := assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
	if err != nil {
		return nil, err
	}
	if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
		return nil, newConfigError("nits_dir path is not a directory: %s", relDir)
	}
	return &nitsTarget{
		repoRoot:        root,
		containmentRoot: root,
		labelRoot:       root,
		nitsDirLabel:    relDir,
		absDir:          absDir,
		extRoot:         "",
		useNitsErr:      false,
	}, nil
}

func wrapWriteErr(err error, useNitsErr bool) error {
	return WrapWriteError[*NitsError](err, useNitsErr, func(e error) error {
		return wrapNitsError(e, "%v", e)
	})
}

func writeContainedNitsFile(targetPath, containmentRoot, text string, createParents, useNitsErr bool) error {
	if err := WriteContainedMarkdownFile(targetPath, containmentRoot, text, createParents, isSymlinkOrJunction); err != nil {
		return wrapWriteErr(err, useNitsErr)
	}
	return nil
}

// ArchiveNits moves resolved and closed rows from `<nits_dir>/<category>.md` into
// `<nits_dir>/archive/<category>.md`, deduplicating across issue numbers and fingerprints
// while preserving open/unknown rows and surrounding Markdown prose.
func ArchiveNits(ctx context.Context, repoRoot string, opts ArchiveOptions) (*ArchiveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normCategory := ""
	if strings.TrimSpace(opts.Category) != "" {
		var catErr error
		normCategory, catErr = ValidateCategory(opts.Category)
		if catErr != nil {
			return nil, catErr
		}
	}
	target, err := resolveNitsTargetForCommand(ctx, repoRoot, opts.NitsDir, opts.HomeDir)
	if err != nil {
		return nil, err
	}

	result := &ArchiveResult{
		NitsDir:             target.nitsDirLabel,
		DryRun:              opts.DryRun,
		FilesUpdated:        []string{},
		ArchiveFilesUpdated: []string{},
		ByCategory:          map[string]int{},
	}

	if _, statErr := os.Stat(target.absDir); errors.Is(statErr, os.ErrNotExist) {
		return result, nil
	} else if statErr != nil {
		return nil, wrapConfigError(statErr, "unable to inspect nits directory %s: %v", target.absDir, statErr)
	}

	activePaths, err := DiscoverNitsFiles(target.containmentRoot, target.absDir, false)
	if err != nil {
		return nil, err
	}

	archiveRaw := filepath.Join(target.absDir, "archive")
	var archiveDir string
	if target.extRoot != "" {
		archiveDir, err = AssertContainedMaybeUncreated(archiveRaw, target.extRoot, target.containmentRoot)
	} else {
		archiveDir, err = assertContainedNoSymlinks(archiveRaw, target.containmentRoot)
	}
	if err != nil {
		return nil, err
	}
	if info, statErr := os.Stat(archiveDir); statErr == nil && !info.IsDir() {
		return nil, newConfigError("nits archive path is not a directory: %s/archive", target.nitsDirLabel)
	}

	type fpKey struct {
		fp     string
		bucket string
	}

	for _, fpath := range activePaths {
		if normCategory != "" && strings.ToLower(fileStem(fpath)) != normCategory {
			continue
		}
		active, err := parseNitsFileContained(fpath, target.containmentRoot, target.labelRoot)
		if err != nil {
			return nil, err
		}

		kept := make([]NitRow, 0, len(active.Rows))
		toArchive := make([]NitRow, 0)
		keptCountAtOrig := make([]int, len(active.Rows)+1)
		for idx, row := range active.Rows {
			if row.StatusBucket == "resolved" || row.StatusBucket == "closed" {
				toArchive = append(toArchive, row)
			} else {
				kept = append(kept, row)
				if row.StatusBucket == "open" {
					result.OpenRemaining++
				}
			}
			keptCountAtOrig[idx+1] = len(kept)
		}
		if len(toArchive) == 0 {
			continue
		}

		var archPath string
		if target.extRoot != "" {
			archPath, err = AssertContainedMaybeUncreated(
				filepath.Join(archiveDir, filepath.Base(fpath)),
				target.extRoot,
				target.containmentRoot,
			)
		} else {
			archPath, err = assertContainedNoSymlinks(
				filepath.Join(archiveDir, filepath.Base(fpath)),
				target.containmentRoot,
			)
		}
		if err != nil {
			return nil, err
		}

		relArch, relErr := filepath.Rel(target.labelRoot, archPath)
		if relErr != nil {
			relArch = filepath.Base(archPath)
		}
		archRel := filepath.ToSlash(relArch)

		var archiveDoc *NitsFile
		archExists := false
		if archInfo, statErr := os.Stat(archPath); statErr == nil {
			archExists = true
			if !archInfo.Mode().IsRegular() {
				return nil, newConfigError("archive target is not a file: %s", archRel)
			}
			archiveDoc, err = parseNitsFileContained(archPath, target.containmentRoot, target.labelRoot)
			if err != nil {
				return nil, err
			}
			if !archiveDoc.HasTable {
				return nil, newConfigError("existing archive file has no valid nits table: %s", archRel)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, wrapConfigError(statErr, "unable to inspect archive target %s: %v", archRel, statErr)
		} else {
			title := categoryTitle(active.Category)
			useID := active.IDCol >= 0
			if !useID {
				for _, r := range toArchive {
					if strings.TrimSpace(r.ID) != "" {
						useID = true
						break
					}
				}
			}
			useIssue := active.IssueCol >= 0
			if !useIssue {
				for _, r := range toArchive {
					if strings.TrimSpace(r.Issue) != "" {
						useIssue = true
						break
					}
				}
			}
			var hdr, sep []string
			var idCol, sCol, iCol, lCol, nCol int
			switch {
			case useID && useIssue:
				hdr = []string{"ID", "Status", "Issue", "Location", "Note"}
				sep = []string{"---", "---", "---", "---", "---"}
				idCol, sCol, iCol, lCol, nCol = 0, 1, 2, 3, 4
			case useID:
				hdr = []string{"ID", "Status", "Location", "Note"}
				sep = []string{"---", "---", "---", "---"}
				idCol, sCol, iCol, lCol, nCol = 0, 1, -1, 2, 3
			case useIssue:
				hdr = []string{"Status", "Issue", "Location", "Note"}
				sep = []string{"---", "---", "---", "---"}
				idCol, sCol, iCol, lCol, nCol = -1, 0, 1, 2, 3
			default:
				hdr = []string{"Status", "Location", "Note"}
				sep = []string{"---", "---", "---"}
				idCol, sCol, iCol, lCol, nCol = -1, 0, -1, 1, 2
			}
			archiveDoc = &NitsFile{
				Path:     archPath,
				RelPosix: archRel,
				Category: active.Category,
				HasTable: true,
				PrefixLines: []string{
					fmt.Sprintf("# Archived %s Nits", title),
					"",
					fmt.Sprintf("Resolved and closed nits archived from `%s`.", active.RelPosix),
					"",
				},
				SuffixLines:         []string{},
				HeaderCells:         hdr,
				SeparatorCells:      sep,
				IDCol:               idCol,
				StatusCol:           sCol,
				IssueCol:            iCol,
				LocationCol:         lCol,
				NoteCol:             nCol,
				Rows:                []NitRow{},
				MalformedRows:       []int{},
				MalformedRowDetails: []MalformedNitRow{},
				RawTableLines:       []RawTableLine{},
			}
		}

		existingIssues := make(map[int]bool, len(archiveDoc.Rows))
		existingByFP := make(map[fpKey]int, len(archiveDoc.Rows))
		for i := range archiveDoc.Rows {
			r := &archiveDoc.Rows[i]
			if r.IssueNumber > 0 {
				existingIssues[r.IssueNumber] = true
			}
			existingByFP[fpKey{fp: r.Fingerprint, bucket: r.StatusBucket}] = i
		}

		addedRows := make([]NitRow, 0, len(toArchive))
		addedByFP := make(map[fpKey]int)
		backfilledArchive := false
		for _, row := range toArchive {
			key := fpKey{fp: row.Fingerprint, bucket: row.StatusBucket}
			if row.IssueNumber > 0 && existingIssues[row.IssueNumber] {
				result.DeduplicatedCount++
				continue
			}
			if existingIdx, ok := existingByFP[key]; ok {
				existingRow := &archiveDoc.Rows[existingIdx]
				if existingRow.IssueNumber == 0 && row.IssueNumber > 0 {
					existingRow.Issue = row.Issue
					existingRow.IssueNumber = row.IssueNumber
					existingIssues[row.IssueNumber] = true
					backfilledArchive = true
				}
				if strings.TrimSpace(existingRow.ID) == "" && strings.TrimSpace(row.ID) != "" {
					existingRow.ID = row.ID
					backfilledArchive = true
				}
				result.DeduplicatedCount++
				continue
			}
			if addedIdx, ok := addedByFP[key]; ok {
				addedRow := &addedRows[addedIdx]
				if addedRow.IssueNumber == 0 && row.IssueNumber > 0 {
					addedRow.Issue = row.Issue
					addedRow.IssueNumber = row.IssueNumber
					existingIssues[row.IssueNumber] = true
				}
				if strings.TrimSpace(addedRow.ID) == "" && strings.TrimSpace(row.ID) != "" {
					addedRow.ID = row.ID
				}
				result.DeduplicatedCount++
				continue
			}
			if row.IssueNumber > 0 {
				existingIssues[row.IssueNumber] = true
			}
			addedByFP[key] = len(addedRows)
			addedRows = append(addedRows, row)
		}

		archiveDoc.Rows = append(archiveDoc.Rows, addedRows...)
		if len(active.RawTableLines) > 0 {
			remapped := make([]RawTableLine, len(active.RawTableLines))
			for i, rl := range active.RawTableLines {
				pos := rl.AfterRowIndex
				if pos < 0 {
					pos = 0
				} else if pos >= len(keptCountAtOrig) {
					pos = len(keptCountAtOrig) - 1
				}
				remapped[i] = RawTableLine{
					AfterRowIndex: keptCountAtOrig[pos],
					Line:          rl.Line,
				}
			}
			active.RawTableLines = remapped
		}
		active.Rows = kept

		forceArchiveFour := archiveDoc.IssueCol >= 0 || active.IssueCol >= 0
		if !forceArchiveFour {
			for _, r := range archiveDoc.Rows {
				if strings.TrimSpace(r.Issue) != "" {
					forceArchiveFour = true
					break
				}
			}
		}
		forceArchiveID := archiveDoc.IDCol >= 0 || active.IDCol >= 0
		if !forceArchiveID {
			for _, r := range archiveDoc.Rows {
				if strings.TrimSpace(r.ID) != "" {
					forceArchiveID = true
					break
				}
			}
		}
		if forceArchiveID && archiveDoc.IDCol < 0 {
			archiveDoc.HeaderCells = append([]string{"ID"}, archiveDoc.HeaderCells...)
			archiveDoc.SeparatorCells = append([]string{"---"}, archiveDoc.SeparatorCells...)
			archiveDoc.IDCol = 0
			archiveDoc.StatusCol++
			if archiveDoc.IssueCol >= 0 {
				archiveDoc.IssueCol++
			}
			archiveDoc.LocationCol++
			archiveDoc.NoteCol++
		}

		result.ArchivedCount += len(toArchive)
		result.ByCategory[active.Category] = len(toArchive)
		result.FilesUpdated = append(result.FilesUpdated, active.RelPosix)
		archiveChanged := len(addedRows) > 0 || backfilledArchive || !archExists
		if archiveChanged {
			result.ArchiveFilesUpdated = append(result.ArchiveFilesUpdated, archRel)
		}

		if !opts.DryRun {
			if archiveChanged {
				if err := writeContainedNitsFile(
					archPath,
					target.containmentRoot,
					RenderNitsFile(archiveDoc, forceArchiveFour),
					true,
					target.useNitsErr,
				); err != nil {
					return nil, err
				}
			}
			if err := writeContainedNitsFile(
				fpath,
				target.containmentRoot,
				RenderNitsFile(active, false),
				false,
				target.useNitsErr,
			); err != nil {
				return nil, err
			}
		}
	}

	return result, nil
}

// AddNit deterministically appends a GFM-escaped, timestamped nit entry to
// `<nits_dir>/<category>.md` (or external state / chat output in Global Mode).
func AddNit(ctx context.Context, repoRoot string, opts AddNitOptions) (*AddNitResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.NoNewNits {
		return nil, newNitsError("adding new nits is blocked (--no-new-nits is active)")
	}

	cat, err := ValidateCategory(opts.Category)
	if err != nil {
		return nil, err
	}

	cleanLocation, err := SanitizeMDCellInput(opts.Location, "location", true)
	if err != nil {
		return nil, err
	}
	cleanNote, err := SanitizeMDCellInput(opts.Note, "note", true)
	if err != nil {
		return nil, err
	}

	statusInput := "Open"
	if opts.Status != nil {
		statusInput = *opts.Status
	}
	rawStatus, err := SanitizeMDCellInput(statusInput, "status", true)
	if err != nil {
		return nil, err
	}
	cleanStatus := rawStatus
	if len(rawStatus) >= 2 &&
		strings.HasPrefix(rawStatus, "`") &&
		strings.HasSuffix(rawStatus, "`") &&
		!strings.ContainsRune(rawStatus[1:len(rawStatus)-1], '`') {
		cleanStatus = strings.TrimSpace(rawStatus[1 : len(rawStatus)-1])
	}
	if cleanStatus == "" || ClassifyNitStatus(cleanStatus) == "unknown" {
		return nil, newNitsError(
			"invalid nit status %q: expected Open, Resolved/Done, or Closed/Wontfix",
			prescreens.RedactSecretsInText(statusInput),
		)
	}

	cleanIssue, err := SanitizeMDCellInput(opts.Issue, "issue", false)
	if err != nil {
		return nil, err
	}

	root, err := ResolveExistingRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{HomeDir: opts.HomeDir})
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, newNitsError("repository is excluded from stewardkit (projectless.exclude_paths)")
	}

	var rawBranch string
	if opts.Branch == nil {
		rawBranch = DetectCurrentGitBranch(ctx, root)
	} else {
		rawBranch = *opts.Branch
	}
	effectiveBranch, err := SanitizeMDCellInput(rawBranch, "branch", false)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if opts.Now != nil {
		now = *opts.Now
	}
	timestamp, err := timeutil.FormatTimestamp(now, cfg.Docs.Timezone, cfg.Docs.ClockFormat)
	if err != nil {
		return nil, wrapNitsError(err, "unable to format timestamp: %v", err)
	}

	var fullNote string
	switch {
	case hasLoggedProvenance(cleanNote):
		fullNote = cleanNote
	case effectiveBranch != "":
		fullNote = fmt.Sprintf("%s (%s, logged %s)", cleanNote, effectiveBranch, timestamp)
	default:
		fullNote = fmt.Sprintf("%s (logged %s)", cleanNote, timestamp)
	}

	statusCell := FormatMDInlineCode(EscapeMDTablePipes(cleanStatus))
	issueCell := ""
	if cleanIssue != "" {
		issueCell = EscapeMDTablePipes(cleanIssue)
	}
	locationCell := FormatMDInlineCode(EscapeMDTablePipes(cleanLocation))
	noteCell := EscapeMDTablePipes(fullNote)

	var (
		stateMode       string
		targetPath      string
		containmentRoot string
		fileLabel       string
	)

	if cfg.Mode == config.ModeGlobal {
		if opts.NitsDir != nil {
			return nil, newNitsError(
				"--nits-dir cannot be used in Global Mode; files are never written inside the repository",
			)
		}
		stateMode = cfg.Projectless.StateMode
		if stateMode == "chat" {
			renderedRow := FormatMDTableRow([]string{statusCell, issueCell, locationCell, noteCell})
			return &AddNitResult{
				Category:    cat,
				File:        "",
				Status:      cleanStatus,
				Issue:       cleanIssue,
				Location:    cleanLocation,
				Note:        fullNote,
				Timestamp:   timestamp,
				RenderedRow: renderedRow,
				CreatedFile: false,
				Written:     false,
				DryRun:      opts.DryRun,
				Mode:        config.ModeGlobal,
				StateMode:   "chat",
			}, nil
		}
		absDir, extRoot, stateBase, err := resolveExternalNitsDir(root, config.ResolveOptions{HomeDir: opts.HomeDir})
		if err != nil {
			return nil, err
		}
		targetPath, err = AssertContainedMaybeUncreated(filepath.Join(absDir, cat+".md"), extRoot, stateBase)
		if err != nil {
			return nil, err
		}
		containmentRoot = stateBase
		fileLabel = targetPath
	} else {
		stateMode = ""
		effectiveNitsDir := cfg.Docs.NitsDir
		fieldName := "docs.nits_dir"
		if opts.NitsDir != nil {
			effectiveNitsDir = *opts.NitsDir
			fieldName = "nits_dir"
		}
		if effectiveNitsDir == "" {
			return nil, newNitsError(
				"docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory",
			)
		}
		relDir, err := config.ValidateRelPath(effectiveNitsDir, fieldName, false)
		if err != nil {
			return nil, err
		}
		absDir, err := assertContainedNoSymlinks(filepath.Join(root, filepath.FromSlash(relDir)), root)
		if err != nil {
			return nil, err
		}
		if info, statErr := os.Stat(absDir); statErr == nil && !info.IsDir() {
			return nil, newConfigError("nits_dir path is not a directory: %s", relDir)
		}
		targetPath, err = assertContainedNoSymlinks(filepath.Join(absDir, cat+".md"), root)
		if err != nil {
			return nil, err
		}
		containmentRoot = root
		relTarget, relErr := filepath.Rel(root, targetPath)
		if relErr != nil {
			return nil, wrapConfigError(relErr, "unable to compute relative nits path: %v", relErr)
		}
		fileLabel = filepath.ToSlash(relTarget)
	}

	isLink, linkErr := isSymlinkOrJunction(targetPath)
	if linkErr != nil {
		return nil, wrapConfigError(linkErr, "unable to inspect target path %s: %v", targetPath, linkErr)
	}
	if isLink {
		return nil, wrapConfigError(fsutil.ErrSymlinkOrJunction, "refusing to read or modify symlink or junction: %s", targetPath)
	}

	var (
		renderedRow string
		updatedText string
		createdFile bool
	)

	if _, statErr := os.Stat(targetPath); statErr == nil {
		existingText, readErr := fsutil.ReadRegularUTF8InRoot(containmentRoot, targetPath, MaxNitFileBytes)
		if readErr != nil {
			return nil, wrapNitsError(readErr, "unable to read existing nits file %s: %v", fileLabel, readErr)
		}
		parsed := ParseNitsText(existingText, targetPath, fileLabel, cat)
		if !parsed.HasTable {
			return nil, newNitsError("existing nits file has no valid nits table: %s", fileLabel)
		}
		newFP := ComputeNitFingerprint(cat, locationCell, noteCell)
		newDedupFP := computeDedupFingerprint(cat, locationCell, noteCell)
		if !opts.AllowDuplicate {
			for _, existing := range parsed.Rows {
				if existing.StatusBucket != "open" {
					continue
				}
				if existing.Fingerprint == newFP || computeDedupFingerprint(cat, existing.Location, existing.Note) == newDedupFP {
					res := &AddNitResult{
						Category:     cat,
						File:         fileLabel,
						Status:       stripSingleInlineCode(UnescapeMDTablePipes(existing.Status)),
						Issue:        UnescapeMDTablePipes(existing.Issue),
						Location:     stripSingleInlineCode(UnescapeMDTablePipes(existing.Location)),
						Note:         UnescapeMDTablePipes(existing.Note),
						Timestamp:    timestamp,
						RenderedRow:  formatRowForNitsFile(parsed, existing, false),
						CreatedFile:  false,
						Written:      false,
						DryRun:       opts.DryRun,
						Deduplicated: true,
						ExistingID:   existing.EffectiveID(),
						Mode:         cfg.Mode,
						StateMode:    stateMode,
					}
					return res, nil
				}
			}
		}
		newRow := NitRow{
			Status:       statusCell,
			Location:     locationCell,
			Note:         noteCell,
			Issue:        issueCell,
			IssueNumber:  ExtractIssueNumber(issueCell),
			StatusBucket: ClassifyNitStatus(cleanStatus),
			Fingerprint:  newFP,
		}
		parsed.Rows = append(parsed.Rows, newRow)
		upgradeFour := parsed.IssueCol < 0 && issueCell != ""
		renderedRow = formatRowForNitsFile(parsed, newRow, upgradeFour)
		updatedText = RenderNitsFile(parsed, upgradeFour)
		createdFile = false
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, wrapNitsError(statErr, "unable to inspect nits file %s: %v", fileLabel, statErr)
	} else {
		title := categoryTitle(cat)
		renderedRow = FormatMDTableRow([]string{statusCell, issueCell, locationCell, noteCell})
		updatedText = fmt.Sprintf(
			"# %s Nits\n\n"+
				"Out-of-bar items in the `%s` category (sweep-exempt; addressed strictly on the owner's schedule).\n\n"+
				"| Status | Issue | Location | Note |\n"+
				"| --- | --- | --- | --- |\n"+
				"%s\n",
			title,
			cat,
			renderedRow,
		)
		createdFile = true
	}

	written := false
	if !opts.DryRun {
		useNitsErr := cfg.Mode == config.ModeGlobal
		if err := writeContainedNitsFile(targetPath, containmentRoot, updatedText, true, useNitsErr); err != nil {
			return nil, err
		}
		written = true
	}

	return &AddNitResult{
		Category:    cat,
		File:        fileLabel,
		Status:      cleanStatus,
		Issue:       cleanIssue,
		Location:    cleanLocation,
		Note:        fullNote,
		Timestamp:   timestamp,
		RenderedRow: renderedRow,
		CreatedFile: createdFile,
		Written:     written,
		DryRun:      opts.DryRun,
		Mode:        cfg.Mode,
		StateMode:   stateMode,
	}, nil
}
