// Package simplify implements StewardKit's Stage 3 Tier 2 deterministic
// multi-language simplification & deduplication analyzer (`stewardkit sweep-prep --simplify`).
//
// All 4 detectors operate in strictly linear O(N) time with zero external
// dependencies, strict os.Root containment, hard file/byte/directory budgets,
// deterministic ranking/capping, and unconditional defense-in-depth secret redaction.
package simplify

import (
	"bytes"
	"encoding/json"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Supported --simplify analysis scope kinds.
const (
	ScopeDiff     = "diff"
	ScopePaths    = "paths"
	ScopeBaseline = "baseline"
)

// Canonical trivial redundancy rule IDs.
const (
	RuleRedundantBoolReturn     = "redundant_bool_return"
	RuleIdenticalIfElseBranch   = "identical_if_else_branch"
	RuleEmptyPassthroughWrapper = "empty_passthrough_wrapper"
)

// UnusedHelperNote is attached to every zero-caller private helper candidate.
const UnusedHelperNote = "Candidate only — verify no reflection, template, build-tag, or dynamic callers before removing"

// Hard I/O, traversal, complexity, and output bounds.
const (
	maxWalkDirs            = 4000
	maxWalkEntries         = 40000
	maxFiles               = 2000
	maxFileBytes     int64 = 512 * 1024       // 512 KiB per source file
	maxTotalBytes    int64 = 32 * 1024 * 1024 // 32 MiB total bytes read per scan
	maxDirDepth            = 32
	maxFindingsPerDetector = 50
	maxSnippetCollectBytes = 8192
	maxTokensPerFile       = 65536
	maxIdentMapEntries     = 250000

	complexityNestingThreshold     = 5
	complexityLineCountThreshold   = 80
	complexityBranchCountThreshold = 12
)

// SimplifyError represents a fail-closed scope validation or analysis error.
type SimplifyError struct {
	Msg string
	Err error
}

func (e *SimplifyError) Error() string {
	return prescreens.SanitizeSubprocessErrorText(e.Msg)
}

func (e *SimplifyError) Unwrap() error {
	return e.Err
}

// Options configures Analyze.
type Options struct {
	ScopeKind       string
	ScopePaths      []string
	MinLines        int
	TestMinLines    int
	MinTokens       int
	IgnoreGlobs     []string
	ExemptPatterns  []string
	CaseInsensitive bool
}

// ComplexityHotspot reports a function or method exceeding structural complexity thresholds.
type ComplexityHotspot struct {
	Path            string `json:"path"`
	Symbol          string `json:"symbol"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	LineCount       int    `json:"line_count"`
	MaxNestingDepth int    `json:"max_nesting_depth"`
	BranchCount     int    `json:"branch_count"`
	Reason          string `json:"reason"`
	Snippet         string `json:"snippet"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to Path, Symbol, Reason, and Snippet.
func (h ComplexityHotspot) MarshalJSON() ([]byte, error) {
	type alias ComplexityHotspot
	out := alias(h)
	out.Path = prescreens.RedactSecretsInText(out.Path)
	out.Symbol = prescreens.RedactSecretsInText(out.Symbol)
	out.Reason = prescreens.RedactSecretsInText(out.Reason)
	out.Snippet = prescreens.RedactSecretsInText(out.Snippet)
	return marshalJSONNoEscape(out)
}

// UnusedHelperCandidate reports an unexported/private free helper function with <= 1 repo-wide reference.
type UnusedHelperCandidate struct {
	Path                 string `json:"path"`
	Symbol               string `json:"symbol"`
	Line                 int    `json:"line"`
	Snippet              string `json:"snippet"`
	VerifyBeforeDeleting bool   `json:"verify_before_deleting"`
	Note                 string `json:"note"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to Path, Symbol, Snippet, and Note.
func (u UnusedHelperCandidate) MarshalJSON() ([]byte, error) {
	type alias UnusedHelperCandidate
	out := alias(u)
	out.Path = prescreens.RedactSecretsInText(out.Path)
	out.Symbol = prescreens.RedactSecretsInText(out.Symbol)
	out.Snippet = prescreens.RedactSecretsInText(out.Snippet)
	out.Note = prescreens.RedactSecretsInText(out.Note)
	return marshalJSONNoEscape(out)
}

// RedundancyPattern reports a deterministic trivial redundancy pattern in source code.
type RedundancyPattern struct {
	RuleID    string `json:"rule_id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Summary   string `json:"summary"`
	Snippet   string `json:"snippet"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to Path, Summary, and Snippet.
func (p RedundancyPattern) MarshalJSON() ([]byte, error) {
	type alias RedundancyPattern
	out := alias(p)
	out.Path = prescreens.RedactSecretsInText(out.Path)
	out.Summary = prescreens.RedactSecretsInText(out.Summary)
	out.Snippet = prescreens.RedactSecretsInText(out.Snippet)
	return marshalJSONNoEscape(out)
}

// SimplifyReport holds deterministic, bounded, redacted results from all 4 Tier 2 detectors.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type SimplifyReport struct {
	ScopeKind              string                    `json:"scope_kind"`
	ScopePaths             []string                  `json:"scope_paths"`
	ScannedFiles           []string                  `json:"scanned_files"`
	ScannedFileCount       int                       `json:"scanned_file_count"`
	TotalRepoFilesScanned  int                       `json:"total_repo_files_scanned"`
	Truncated              bool                      `json:"truncated"`
	CloneClusters          []prescreens.CloneCluster `json:"clone_clusters"`
	ComplexityHotspots     []ComplexityHotspot       `json:"complexity_hotspots"`
	UnusedHelperCandidates []UnusedHelperCandidate   `json:"unused_helper_candidates"`
	RedundancyPatterns     []RedundancyPattern       `json:"redundancy_patterns"`
}

// RedactedCopy returns a deep-copied SimplifyReport with all slice fields non-nil and
// every Path, Symbol, ScopePath, ScannedFile, Summary, Snippet, Reason, and Note passed
// through prescreens.RedactSecretsInText.
func (r SimplifyReport) RedactedCopy() SimplifyReport {
	out := SimplifyReport{
		ScopeKind:              prescreens.RedactSecretsInText(r.ScopeKind),
		ScopePaths:             redactStrings(r.ScopePaths),
		ScannedFiles:           redactStrings(r.ScannedFiles),
		ScannedFileCount:       r.ScannedFileCount,
		TotalRepoFilesScanned:  r.TotalRepoFilesScanned,
		Truncated:              r.Truncated,
		CloneClusters:          make([]prescreens.CloneCluster, len(r.CloneClusters)),
		ComplexityHotspots:     make([]ComplexityHotspot, len(r.ComplexityHotspots)),
		UnusedHelperCandidates: make([]UnusedHelperCandidate, len(r.UnusedHelperCandidates)),
		RedundancyPatterns:     make([]RedundancyPattern, len(r.RedundancyPatterns)),
	}
	for i, c := range r.CloneClusters {
		occs := make([]prescreens.CloneOccurrence, len(c.Occurrences))
		for j, occ := range c.Occurrences {
			occ.Path = prescreens.RedactSecretsInText(occ.Path)
			occs[j] = occ
		}
		c.Occurrences = occs
		c.Snippet = prescreens.RedactSecretsInText(c.Snippet)
		out.CloneClusters[i] = c
	}
	for i, h := range r.ComplexityHotspots {
		h.Path = prescreens.RedactSecretsInText(h.Path)
		h.Symbol = prescreens.RedactSecretsInText(h.Symbol)
		h.Reason = prescreens.RedactSecretsInText(h.Reason)
		h.Snippet = prescreens.RedactSecretsInText(h.Snippet)
		out.ComplexityHotspots[i] = h
	}
	for i, u := range r.UnusedHelperCandidates {
		u.Path = prescreens.RedactSecretsInText(u.Path)
		u.Symbol = prescreens.RedactSecretsInText(u.Symbol)
		u.Snippet = prescreens.RedactSecretsInText(u.Snippet)
		u.Note = prescreens.RedactSecretsInText(u.Note)
		out.UnusedHelperCandidates[i] = u
	}
	for i, p := range r.RedundancyPatterns {
		p.Path = prescreens.RedactSecretsInText(p.Path)
		p.Summary = prescreens.RedactSecretsInText(p.Summary)
		p.Snippet = prescreens.RedactSecretsInText(p.Snippet)
		out.RedundancyPatterns[i] = p
	}
	return out
}

// MarshalJSON guarantees non-nil slice serialization and mandatory defense-in-depth
// secret redaction across every Path, Symbol, Summary, Snippet, Reason, and Note.
func (r SimplifyReport) MarshalJSON() ([]byte, error) {
	type alias SimplifyReport
	return marshalJSONNoEscape(alias(r.RedactedCopy()))
}

// TotalCandidates returns the combined count across all 4 deterministic detectors.
func (r *SimplifyReport) TotalCandidates() int {
	if r == nil {
		return 0
	}
	return len(r.CloneClusters) +
		len(r.ComplexityHotspots) +
		len(r.UnusedHelperCandidates) +
		len(r.RedundancyPatterns)
}

func nonNilStrings(src []string) []string {
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func redactStrings(src []string) []string {
	out := make([]string, len(src))
	for i, s := range src {
		out[i] = prescreens.RedactSecretsInText(s)
	}
	return out
}
