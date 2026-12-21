// Package checkbar implements StewardKit's automated Bar gate checker
// (`stewardkit check-bar`):
//  1. protected_files: no unapproved modifications to bar.protected_files across
//     committed branch diffs (merge-base..HEAD), staged changes, and working tree.
//  2. doc_readers: zero test files across all 27 supported languages reading
//     repository Markdown docs instead of testing application behavior.
//  3. no_test_figures_in_docs: zero concrete test figures leaked into docs.tests
//     prose when bar.no_test_figures_in_docs = true.
//  4. specialist_generated_at: existing repo-stored specialists only update
//     frontmatter `generated_at` when their Markdown body changes (and always
//     update it with a valid RFC3339 timestamp when the body changes).
//  5. repo_specialists_fresh: repo-stored tailored specialists under
//     specialists.repo_dir pass Gate A-E validation and are not stale_version
//     or stale_fingerprint (stale_ttl remains non-blocking PASS).
//  6. intent_propagation: edits to docs.intent propagate in the same diff to
//     README.md and/or docs.how_it_works when present in the repository.
//  7. Folded static pre-screens: secret_scan, python_compat, advisory
//     perf_prescreen, and advisory dedup_prescreen (when enabled).
package checkbar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxUntrackedDiffFiles       = 100
	maxUntrackedFileBytes       = 256 * 1024
	maxUntrackedTotalBytes      = 1024 * 1024
	maxFigureViolations         = 10_000
	maxTestsDocDirDepth         = 32
	maxSpecialistSkillBytes     = 1024 * 1024
	maxRepoSpecialistDirEntries = 512
	windowsGitCmdBudgetBytes    = 15 * 1024
	unixGitCmdBudgetBytes       = 128 * 1024
)

// CheckBarError is returned when RunCheckBar cannot validate inputs, mode, or git state.
type CheckBarError struct {
	Msg string
	Err error
}

func (e *CheckBarError) Error() string {
	return e.Msg
}

func (e *CheckBarError) Unwrap() error {
	return e.Err
}

// FigureViolation represents a concrete numeric/date/currency test figure detected
// in docs.tests prose.
type FigureViolation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Match   string `json:"match"`
	Reason  string `json:"reason"`
	Excerpt string `json:"excerpt"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to File, Match,
// Reason, and Excerpt with SetEscapeHTML(false) so direct json.Marshal callers cannot leak secrets.
func (fv FigureViolation) MarshalJSON() ([]byte, error) {
	type figureViolationAlias FigureViolation
	out := figureViolationAlias(fv)
	out.File = prescreens.RedactSecretsInText(out.File)
	out.Match = prescreens.RedactSecretsInText(out.Match)
	out.Reason = prescreens.RedactSecretsInText(out.Reason)
	out.Excerpt = prescreens.RedactSecretsInText(out.Excerpt)
	return prescreens.MarshalJSONNoEscape(out)
}

// SpecialistGeneratedAtViolation represents a violation of the specialist
// `generated_at` body-only hard rule for a modified repo-stored SKILL.md.
type SpecialistGeneratedAtViolation struct {
	File               string `json:"file"`
	Reason             string `json:"reason"`
	BaseGeneratedAt    string `json:"base_generated_at,omitempty"`
	CurrentGeneratedAt string `json:"current_generated_at,omitempty"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to all string
// fields with SetEscapeHTML(false) so direct json.Marshal callers cannot leak secrets.
func (sv SpecialistGeneratedAtViolation) MarshalJSON() ([]byte, error) {
	type specialistGeneratedAtViolationAlias SpecialistGeneratedAtViolation
	out := specialistGeneratedAtViolationAlias(sv)
	out.File = prescreens.RedactSecretsInText(out.File)
	out.Reason = prescreens.RedactSecretsInText(out.Reason)
	out.BaseGeneratedAt = prescreens.RedactSecretsInText(out.BaseGeneratedAt)
	out.CurrentGeneratedAt = prescreens.RedactSecretsInText(out.CurrentGeneratedAt)
	return prescreens.MarshalJSONNoEscape(out)
}

// RepoSpecialistFreshnessViolation represents a Gate A-E validation, freshness,
// or containment failure for a repo-stored tailored specialist under specialists.repo_dir.
type RepoSpecialistFreshnessViolation struct {
	File      string `json:"file"`
	Domain    string `json:"domain,omitempty"`
	Freshness string `json:"freshness"`
	Reason    string `json:"reason"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to all string
// fields with SetEscapeHTML(false) so direct json.Marshal callers cannot leak secrets.
func (rv RepoSpecialistFreshnessViolation) MarshalJSON() ([]byte, error) {
	type repoSpecialistFreshnessViolationAlias RepoSpecialistFreshnessViolation
	out := repoSpecialistFreshnessViolationAlias(rv)
	out.File = prescreens.RedactSecretsInText(out.File)
	out.Domain = prescreens.RedactSecretsInText(out.Domain)
	out.Freshness = prescreens.RedactSecretsInText(out.Freshness)
	out.Reason = prescreens.RedactSecretsInText(out.Reason)
	return prescreens.MarshalJSONNoEscape(out)
}

// CheckBarReport is the structured result returned by RunCheckBar.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type CheckBarReport struct {
	OK                                bool                               `json:"ok"`
	Mode                              string                             `json:"mode"`
	RepoRoot                          string                             `json:"repo"`
	BaseRef                           *string                            `json:"base_ref"`
	AllowProtected                    bool                               `json:"allow_protected"`
	Checks                            []checks.CheckResult               `json:"checks"`
	ProtectedViolations               []string                           `json:"protected_violations"`
	DocReaders                        []testparsers.DocReaderFinding     `json:"doc_readers"`
	FigureViolations                  []FigureViolation                  `json:"figure_violations"`
	SpecialistGeneratedAtViolations   []SpecialistGeneratedAtViolation   `json:"specialist_generated_at_violations"`
	RepoSpecialistFreshnessViolations []RepoSpecialistFreshnessViolation `json:"repo_specialist_freshness_violations"`
	PrescreenFindings                 []prescreens.PrescreenFinding      `json:"prescreen_findings"`
	ParseErrors                       []string                           `json:"parse_errors"`
}

// RedactedCopy returns a deep-copied CheckBarReport with guaranteed non-nil slices
// and mandatory defense-in-depth secret redaction applied to every string field.
func (r *CheckBarReport) RedactedCopy() CheckBarReport {
	if r == nil {
		return CheckBarReport{
			Checks:                            []checks.CheckResult{},
			ProtectedViolations:               []string{},
			DocReaders:                        []testparsers.DocReaderFinding{},
			FigureViolations:                  []FigureViolation{},
			SpecialistGeneratedAtViolations:   []SpecialistGeneratedAtViolation{},
			RepoSpecialistFreshnessViolations: []RepoSpecialistFreshnessViolation{},
			PrescreenFindings:                 []prescreens.PrescreenFinding{},
			ParseErrors:                       []string{},
		}
	}

	baseRefCopy := prescreens.RedactStringPtr(r.BaseRef)
	checksOut := prescreens.RedactCheckResults(r.Checks)
	protOut := prescreens.RedactStringSlice(r.ProtectedViolations)

	docReadersOut := make([]testparsers.DocReaderFinding, len(r.DocReaders))
	for i, dr := range r.DocReaders {
		dr.File = prescreens.RedactSecretsInText(dr.File)
		dr.TestName = prescreens.RedactSecretsInText(dr.TestName)
		dr.DocRef = prescreens.RedactSecretsInText(dr.DocRef)
		dr.Language = prescreens.RedactSecretsInText(dr.Language)
		docReadersOut[i] = dr
	}

	figOut := make([]FigureViolation, len(r.FigureViolations))
	for i, fv := range r.FigureViolations {
		fv.File = prescreens.RedactSecretsInText(fv.File)
		fv.Match = prescreens.RedactSecretsInText(fv.Match)
		fv.Reason = prescreens.RedactSecretsInText(fv.Reason)
		fv.Excerpt = prescreens.RedactSecretsInText(fv.Excerpt)
		figOut[i] = fv
	}

	specGenOut := make([]SpecialistGeneratedAtViolation, len(r.SpecialistGeneratedAtViolations))
	for i, sv := range r.SpecialistGeneratedAtViolations {
		sv.File = prescreens.RedactSecretsInText(sv.File)
		sv.Reason = prescreens.RedactSecretsInText(sv.Reason)
		sv.BaseGeneratedAt = prescreens.RedactSecretsInText(sv.BaseGeneratedAt)
		sv.CurrentGeneratedAt = prescreens.RedactSecretsInText(sv.CurrentGeneratedAt)
		specGenOut[i] = sv
	}

	specFreshOut := make([]RepoSpecialistFreshnessViolation, len(r.RepoSpecialistFreshnessViolations))
	for i, rv := range r.RepoSpecialistFreshnessViolations {
		rv.File = prescreens.RedactSecretsInText(rv.File)
		rv.Domain = prescreens.RedactSecretsInText(rv.Domain)
		rv.Freshness = prescreens.RedactSecretsInText(rv.Freshness)
		rv.Reason = prescreens.RedactSecretsInText(rv.Reason)
		specFreshOut[i] = rv
	}

	psOut := prescreens.RedactPrescreenFindings(r.PrescreenFindings)
	parseErrOut := prescreens.RedactStringSlice(r.ParseErrors)

	return CheckBarReport{
		OK:                                r.OK,
		Mode:                              prescreens.RedactSecretsInText(r.Mode),
		RepoRoot:                          prescreens.RedactSecretsInText(r.RepoRoot),
		BaseRef:                           baseRefCopy,
		AllowProtected:                    r.AllowProtected,
		Checks:                            checksOut,
		ProtectedViolations:               protOut,
		DocReaders:                        docReadersOut,
		FigureViolations:                  figOut,
		SpecialistGeneratedAtViolations:   specGenOut,
		RepoSpecialistFreshnessViolations: specFreshOut,
		PrescreenFindings:                 psOut,
		ParseErrors:                       parseErrOut,
	}
}

// MarshalJSON delegates to RedactedCopy with SetEscapeHTML(false) so direct
// json.Marshal callers get non-nil slices and full secret redaction parity.
func (r CheckBarReport) MarshalJSON() ([]byte, error) {
	type checkBarReportAlias CheckBarReport
	return prescreens.MarshalJSONNoEscape(checkBarReportAlias(r.RedactedCopy()))
}

// ToDict returns a JSON-compatible map matching Python `check-bar --json` 1:1,
// applying mandatory defense-in-depth secret redaction across every report field.
func (r *CheckBarReport) ToDict() map[string]any {
	redacted := r.RedactedCopy()

	checksOut := make([]map[string]any, 0, len(redacted.Checks))
	for _, c := range redacted.Checks {
		checksOut = append(checksOut, map[string]any{
			"name":   c.Name,
			"status": c.Status,
			"detail": c.Detail,
		})
	}

	docReadersOut := make([]map[string]any, 0, len(redacted.DocReaders))
	for _, dr := range redacted.DocReaders {
		docReadersOut = append(docReadersOut, map[string]any{
			"file":      dr.File,
			"test_name": dr.TestName,
			"line":      dr.Line,
			"doc_ref":   dr.DocRef,
			"language":  dr.Language,
		})
	}

	figOut := make([]map[string]any, 0, len(redacted.FigureViolations))
	for _, fv := range redacted.FigureViolations {
		figOut = append(figOut, map[string]any{
			"file":    fv.File,
			"line":    fv.Line,
			"match":   fv.Match,
			"reason":  fv.Reason,
			"excerpt": fv.Excerpt,
		})
	}

	specGenOut := make([]map[string]any, 0, len(redacted.SpecialistGeneratedAtViolations))
	for _, sv := range redacted.SpecialistGeneratedAtViolations {
		entry := map[string]any{
			"file":   sv.File,
			"reason": sv.Reason,
		}
		if sv.BaseGeneratedAt != "" {
			entry["base_generated_at"] = sv.BaseGeneratedAt
		}
		if sv.CurrentGeneratedAt != "" {
			entry["current_generated_at"] = sv.CurrentGeneratedAt
		}
		specGenOut = append(specGenOut, entry)
	}

	specFreshOut := make([]map[string]any, 0, len(redacted.RepoSpecialistFreshnessViolations))
	for _, rv := range redacted.RepoSpecialistFreshnessViolations {
		entry := map[string]any{
			"file":      rv.File,
			"freshness": rv.Freshness,
			"reason":    rv.Reason,
		}
		if rv.Domain != "" {
			entry["domain"] = rv.Domain
		}
		specFreshOut = append(specFreshOut, entry)
	}

	psOut := make([]map[string]any, 0, len(redacted.PrescreenFindings))
	for _, pf := range redacted.PrescreenFindings {
		psOut = append(psOut, pf.ToDict())
	}

	var baseVal any
	if redacted.BaseRef != nil {
		baseVal = *redacted.BaseRef
	}

	return map[string]any{
		"ok":                                   redacted.OK,
		"mode":                                 redacted.Mode,
		"repo":                                 redacted.RepoRoot,
		"base_ref":                             baseVal,
		"allow_protected":                      redacted.AllowProtected,
		"checks":                               checksOut,
		"protected_violations":                 redacted.ProtectedViolations,
		"doc_readers":                          docReadersOut,
		"figure_violations":                    figOut,
		"specialist_generated_at_violations":   specGenOut,
		"repo_specialist_freshness_violations": specFreshOut,
		"prescreen_findings":                   psOut,
		"parse_errors":                         redacted.ParseErrors,
	}
}

// Options configures RunCheckBar.
// A nil IncludePrescreens defaults to true.
// When SkipAdvisoryPrescreens is true (and prescreens are enabled), WARN-only
// perf_prescreen and dedup_prescreen are skipped while FAIL-capable secret_scan
// and python_compat remain active.
// When SkipDocReaders is true, checkDocReadersGate is skipped for callers that
// run testparity doc-reader checks directly.
// When Config is non-nil, RunCheckBar reuses it instead of calling config.Load
// again while still enforcing config.ModeExcluded fail-closed.
type Options struct {
	BaseRef                *string
	AllowProtected         bool
	StagedOnly             bool
	IncludePrescreens      *bool
	SkipAdvisoryPrescreens bool
	SkipDocReaders         bool
	HomeDir                string
	Config                 *config.Config
}

// Bool returns a pointer to v for optional boolean Options fields.
func Bool(v bool) *bool {
	return &v
}

// String returns a pointer to v for optional string Options fields.
func String(v string) *string {
	return &v
}

// PythonReprString formats s using Python's repr(str) quoting rules so detail
// messages match the Python reference implementation.
var PythonReprString = prescreens.PythonReprString

var (
	oidHexRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

	// Digit- and symbol-prefixed safe technical tokens stripped after letter-prefixed tokens.
	safeTechRatioRE   = regexp.MustCompile(`\b\d+:\d+`)
	safeTechHyphenRE  = regexp.MustCompile(`\b\d+(?:-level|-column|-item|-based|-bit|-way|-to-\d+|-byte|-part|-line|-step|-stage|-tier|-pass)`)
	safeTechSectionRE = regexp.MustCompile(`§\d+(?:\.\d+)*`)
	safeTech83RE      = regexp.MustCompile(`\b8\.3\b`)
)

type figurePatternSpec struct {
	reason            string
	re                *regexp.Regexp
	matchLower        bool
	startsWithWB      bool
	rejectPrevDigit   bool
	rejectPrevComma   bool
	requireTrailingWB bool
}

// Concrete test-figure patterns in priority order (strictly linear-time RE2).
// Case-insensitive patterns match against ASCII-lowercased prose to avoid
// per-byte unicode.SimpleFold overhead while preserving exact byte offsets.
var figurePatterns = []figurePatternSpec{
	{
		reason: "currency",
		re:     regexp.MustCompile(`[$€£¥]\s*\d[\d,]*(?:\.\d+)?`),
	},
	{
		reason:          "percentage",
		re:              regexp.MustCompile(`\b\d+(?:\.\d+)?%`),
		startsWithWB:    true,
		rejectPrevDigit: true,
	},
	{
		reason:       "iso_date",
		re:           regexp.MustCompile(`\b(?:19|20)\d{2}-\d{2}-\d{2}\b`),
		startsWithWB: true,
	},
	{
		reason:     "quantity_with_unit",
		matchLower: true,
	},
	{
		reason:     "assertion_figure",
		matchLower: true,
	},
	{
		reason:            "decimal_number",
		re:                regexp.MustCompile(`\b\d+\.\d+`),
		startsWithWB:      true,
		rejectPrevDigit:   true,
		requireTrailingWB: true,
	},
}

var skipDocsDirs = map[string]bool{
	".git":          true,
	".venv":         true,
	"venv":          true,
	"node_modules":  true,
	"__pycache__":   true,
	".pytest_cache": true,
	"dist":          true,
	"build":         true,
	"target":        true,
	"vendor":        true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	".dart_tool":    true,
	".gradle":       true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	".next":         true,
	".nuxt":         true,
	".terraform":    true,
	"coverage":      true,
}

var quantityUnits = map[string]bool{
	"ms": true, "sec": true, "secs": true, "second": true, "seconds": true,
	"minute": true, "minutes": true, "min": true, "mins": true,
	"hour": true, "hours": true, "hr": true, "hrs": true,
	"day": true, "days": true,
	"byte": true, "bytes": true, "kb": true, "kib": true,
	"mb": true, "mib": true, "gb": true, "gib": true,
	"item": true, "items": true, "row": true, "rows": true, "entries": true,
	"file": true, "files": true, "line": true, "lines": true,
	"test": true, "tests": true, "case": true, "cases": true,
	"error": true, "errors": true, "warning": true, "warnings": true,
	"retries": true, "attempt": true, "attempts": true,
	"char": true, "chars": true, "character": true, "characters": true,
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isWordBeforeByte(s string, idx int) bool {
	if idx <= 0 || idx > len(s) {
		return false
	}
	if c := s[idx-1]; c < utf8.RuneSelf {
		return isASCIIWordByte(c)
	}
	r, _ := utf8.DecodeLastRuneInString(s[:idx])
	return isWordRune(r)
}

// findAssertionFigureMatches matches Python's `assertion_figure` pattern
// (`\b(?:returns?|expects?|asserts?|yields?|equals?|produces?|computes?|totals?
//
//	|exits?(?:\s++with)?+(?:\s++code)?+|status(?:\s++code)?+|exit\s++code
//	|count\s++of|score\s++of|limit\s++of|threshold\s++of)\s++-?\d++(?:,\d{3})*+(?:\.\d++)?+\b`)
//
// in strictly O(len(lower)) single-pass time with zero regex NFA overhead.
// When maxMatches > 0, stops once maxMatches non-overlapping matches are collected.
func findAssertionFigureMatches(lower string, occupiedMask []bool, maxMatches int) [][2]int {
	if maxMatches == 0 {
		return nil
	}
	const (
		assertNone uint8 = iota
		assertDirect
		assertExit
		assertStatus
		assertOf
	)

	var out [][2]int
	n := len(lower)
	for i := 0; i < n; {
		b := lower[i]
		if b < 'a' || b > 'z' {
			i++
			continue
		}
		start := i
		for i < n && lower[i] >= 'a' && lower[i] <= 'z' {
			i++
		}
		wEnd := i

		if isWordBeforeByte(lower, start) {
			continue
		}

		kind := assertNone
		switch lower[start:wEnd] {
		case "return", "returns",
			"expect", "expects",
			"assert", "asserts",
			"yield", "yields",
			"equal", "equals",
			"produce", "produces",
			"compute", "computes",
			"total", "totals":
			kind = assertDirect
		case "exit", "exits":
			kind = assertExit
		case "status":
			kind = assertStatus
		case "count", "score", "limit", "threshold":
			kind = assertOf
		}
		if kind == assertNone {
			continue
		}

		j := wEnd
		if j >= n || !isASCIIWhitespace(lower[j]) {
			continue
		}
		for j < n && isASCIIWhitespace(lower[j]) {
			j++
		}

		switch kind {
		case assertExit:
			if j+4 < n && lower[j:j+4] == "with" && isASCIIWhitespace(lower[j+4]) {
				j += 4
				for j < n && isASCIIWhitespace(lower[j]) {
					j++
				}
			}
			if j+4 < n && lower[j:j+4] == "code" && isASCIIWhitespace(lower[j+4]) {
				j += 4
				for j < n && isASCIIWhitespace(lower[j]) {
					j++
				}
			}
		case assertStatus:
			if j+4 < n && lower[j:j+4] == "code" && isASCIIWhitespace(lower[j+4]) {
				j += 4
				for j < n && isASCIIWhitespace(lower[j]) {
					j++
				}
			}
		case assertOf:
			if !(j+2 < n && lower[j:j+2] == "of" && isASCIIWhitespace(lower[j+2])) {
				continue
			}
			j += 2
			for j < n && isASCIIWhitespace(lower[j]) {
				j++
			}
		}

		if j < n && lower[j] == '-' {
			j++
		}
		if j >= n || !isASCIIDigit(lower[j]) {
			continue
		}
		j++
		for j < n && isASCIIDigit(lower[j]) {
			j++
		}
		for j+3 < n && lower[j] == ',' && isASCIIDigit(lower[j+1]) && isASCIIDigit(lower[j+2]) && isASCIIDigit(lower[j+3]) {
			j += 4
		}
		if j+1 < n && lower[j] == '.' && isASCIIDigit(lower[j+1]) {
			j += 2
			for j < n && isASCIIDigit(lower[j]) {
				j++
			}
		}
		end := j
		if isWordAtByte(lower, end) {
			continue
		}

		overlaps := false
		for p := start; p < end && p < len(occupiedMask); p++ {
			if occupiedMask[p] {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, [2]int{start, end})
			if maxMatches > 0 && len(out) >= maxMatches {
				return out
			}
		}
		i = end
	}
	return out
}

// findQuantityWithUnitMatches matches Python's `quantity_with_unit` pattern
// (`(?<![\d,])\b\d++(?:,\d{3})*+(?:\.\d++)?+\s*+(?:ms|...|characters?)\b`)
// in strictly O(len(s)) single-pass time with zero regex NFA overhead.
// When maxMatches > 0, stops once maxMatches non-overlapping matches are collected.
func findQuantityWithUnitMatches(lower string, occupiedMask []bool, maxMatches int) [][2]int {
	if maxMatches == 0 {
		return nil
	}
	var out [][2]int
	n := len(lower)
	for i := 0; i < n; {
		if !isASCIIDigit(lower[i]) {
			i++
			continue
		}
		if i > 0 && (lower[i-1] == ',' || isWordBeforeByte(lower, i)) {
			for i < n && isASCIIDigit(lower[i]) {
				i++
			}
			continue
		}
		start := i
		j := i + 1
		for j < n && isASCIIDigit(lower[j]) {
			j++
		}
		for j+3 < n && lower[j] == ',' && isASCIIDigit(lower[j+1]) && isASCIIDigit(lower[j+2]) && isASCIIDigit(lower[j+3]) {
			j += 4
		}
		afterComma := j
		if j+1 < n && lower[j] == '.' && isASCIIDigit(lower[j+1]) {
			j += 2
			for j < n && isASCIIDigit(lower[j]) {
				j++
			}
		}
		for j < n && isASCIIWhitespace(lower[j]) {
			j++
		}
		wStart := j
		for j < n && lower[j] >= 'a' && lower[j] <= 'z' {
			j++
		}
		wEnd := j
		if wEnd > wStart && quantityUnits[lower[wStart:wEnd]] && !isWordAtByte(lower, wEnd) {
			overlaps := false
			for p := start; p < wEnd && p < len(occupiedMask); p++ {
				if occupiedMask[p] {
					overlaps = true
					break
				}
			}
			if !overlaps {
				out = append(out, [2]int{start, wEnd})
				if maxMatches > 0 && len(out) >= maxMatches {
					return out
				}
			}
			i = wEnd
			continue
		}
		i = afterComma
	}
	return out
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func isWordAtByte(s string, idx int) bool {
	if idx < 0 || idx >= len(s) {
		return false
	}
	if c := s[idx]; c < utf8.RuneSelf {
		return isASCIIWordByte(c)
	}
	r, _ := utf8.DecodeRuneInString(s[idx:])
	return isWordRune(r)
}

func asciiLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func hasASCIIDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func scanProseFlags(s string) (hasDigit, hasLetter bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
		}
		if hasDigit && hasLetter {
			return true, true
		}
	}
	return hasDigit, hasLetter
}

func replaceAllWithTrailingWB(s string, lower string, re *regexp.Regexp, checkTrailingWB bool) string {
	matches := re.FindAllStringIndex(lower, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if checkTrailingWB && isWordAtByte(s, end) {
			continue
		}
		b.WriteString(s[pos:start])
		b.WriteByte(' ')
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// SafeRuntimeVersionLanguageSpec declares safe runtime version prefixes
// recognized by ScanTestsDocForFigures for one canonical language.
type SafeRuntimeVersionLanguageSpec struct {
	Name          string
	Status        prescreens.LanguageSupportStatus
	Rationale     string
	RuntimeTokens []string
	SampleVersion string
}

// SafeRuntimeVersionLanguageRegistry declares safe runtime version label support
// for all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
var SafeRuntimeVersionLanguageRegistry = []SafeRuntimeVersionLanguageSpec{
	{Name: "Python", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"python"}, SampleVersion: "Python 3.12"},
	{Name: "JS/TS/TSX", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"node", "node.js", "typescript", "javascript", "deno", "bun"}, SampleVersion: "Node.js 22.1"},
	{Name: "Go", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"go"}, SampleVersion: "Go 1.24"},
	{Name: "Rust", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"rust"}, SampleVersion: "Rust 1.84"},
	{Name: "Java", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"java"}, SampleVersion: "Java 21.0"},
	{Name: "Kotlin", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"kotlin"}, SampleVersion: "Kotlin 2.1"},
	{Name: "C#", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"c#"}, SampleVersion: "C# 13.0"},
	{Name: "Swift", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"swift"}, SampleVersion: "Swift 6.0"},
	{Name: "PHP", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"php"}, SampleVersion: "PHP 8.4"},
	{Name: "Zig", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"zig"}, SampleVersion: "Zig 0.14"},
	{Name: "C/C++", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"c++"}, SampleVersion: "C++ 20.0"},
	{Name: "Dart", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"dart"}, SampleVersion: "Dart 3.6"},
	{Name: "Gleam", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"gleam"}, SampleVersion: "Gleam 1.6"},
	{Name: "Elixir", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"elixir"}, SampleVersion: "Elixir 1.18"},
	{Name: "Scala", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"scala"}, SampleVersion: "Scala 3.6"},
	{Name: "Ruby", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"ruby"}, SampleVersion: "Ruby 3.4"},
	{Name: "Lua", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"lua"}, SampleVersion: "Lua 5.4"},
	{Name: "Perl", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"perl"}, SampleVersion: "Perl 5.40"},
	{Name: "Bats", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"bats", "bash", "shell", "zsh"}, SampleVersion: "Bats 1.11"},
	{Name: "PowerShell", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"powershell"}, SampleVersion: "PowerShell 7.4"},
	{Name: "R", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"r"}, SampleVersion: "R 4.4"},
	{Name: "VB.NET", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"vb", "vb.net"}, SampleVersion: "VB.NET 16.9"},
	{Name: "SQL", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"sql", "postgresql", "postgres", "mysql", "sqlite"}, SampleVersion: "SQL 2023.1"},
	{Name: "COBOL", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"cobol"}, SampleVersion: "COBOL 3.2"},
	{Name: "Terraform/OpenTofu", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"terraform", "opentofu"}, SampleVersion: "Terraform 1.9"},
	{Name: "OPA/Rego", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"opa", "rego"}, SampleVersion: "Rego 1.0"},
	{Name: "Helm", Status: prescreens.LanguageSupported, RuntimeTokens: []string{"helm"}, SampleVersion: "Helm 3.16"},
}

// stripSafeTechLetterTokens strips letter-prefixed safe technical tokens
// (standards/protocols, RFC/PEP/CVE/CWE/WCAG, v-versions, and language/OS
// version labels) in a single O(len(s)) pass with zero allocations when no
// token matches.
func stripSafeTechLetterTokens(s string) string {
	const (
		safeClassNone    uint8 = iota
		safeClassA             // optional single sep ([/\s#-]), \d+(?:[.-]\d+)*, trailing !word
		safeClassB             // \s+, \d+(?:\.\d+)*, trailing !word
		safeClassC             // \d+(?:\.\d+)*, trailing !word
		safeClassRuntime       // \s+, \d+(?:\.\d+)*\+?, no trailing !word
	)

	n := len(s)
	var b strings.Builder
	var wordBuf [16]byte
	matchedAny := false
	pos := 0

	for i := 0; i < n; {
		if !isASCIILetter(s[i]) {
			i++
			continue
		}
		start := i
		wLen := 0
		for i < n && isASCIILetter(s[i]) {
			if wLen < len(wordBuf) {
				wordBuf[wLen] = s[i] | 0x20
			}
			wLen++
			i++
		}
		wEnd := i

		if wLen > len(wordBuf) || isWordBeforeByte(s, start) {
			continue
		}

		prefixEnd := wEnd
		cls := safeClassNone
		switch string(wordBuf[:wLen]) {
		case "utf", "iso", "sha", "md", "aes", "rsa", "ecdsa", "base", "pkcs",
			"ieee", "ecma", "hcl", "tls", "ssl", "https", "http", "html",
			"css", "es", "ipv", "oauth", "posix", "ascii", "ansi":
			cls = safeClassA
		case "rfc", "pep", "cve", "cwe", "wcag":
			cls = safeClassB
		case "v":
			cls = safeClassC
		case "python", "windows", "macos", "linux", "go", "rust", "java",
			"kotlin", "swift", "php", "ruby", "perl", "lua", "dart", "scala",
			"elixir", "gleam", "zig", "bats", "bash", "shell", "zsh",
			"powershell", "sql", "postgresql", "postgres", "mysql",
			"sqlite", "cobol", "terraform", "opentofu", "opa", "rego", "helm",
			"typescript", "javascript", "deno", "bun":
			cls = safeClassRuntime
		case "r":
			// Require uppercase 'R' so R runtime versions ("R 4.4") stay allowlisted
			// while lowercase statistics/variables ("r 0.95", "r 12.5") are still flagged.
			if s[start] == 'R' {
				cls = safeClassRuntime
			}
		case "vb":
			cls = safeClassRuntime
			if wEnd+4 <= n && s[wEnd] == '.' && (s[wEnd+1]|0x20) == 'n' && (s[wEnd+2]|0x20) == 'e' && (s[wEnd+3]|0x20) == 't' {
				prefixEnd = wEnd + 4
			}
		case "node":
			cls = safeClassRuntime
			if wEnd+3 <= n && s[wEnd] == '.' && (s[wEnd+1]|0x20) == 'j' && (s[wEnd+2]|0x20) == 's' {
				prefixEnd = wEnd + 3
			}
		case "c":
			if wEnd < n && s[wEnd] == '#' {
				prefixEnd = wEnd + 1
				cls = safeClassRuntime
			} else if wEnd+1 < n && s[wEnd] == '+' && s[wEnd+1] == '+' {
				prefixEnd = wEnd + 2
				cls = safeClassRuntime
			}
		}

		if cls == safeClassNone {
			continue
		}

		j := prefixEnd
		end := -1
		switch cls {
		case safeClassA:
			if j < n && (s[j] == '/' || s[j] == '#' || s[j] == '-' || isASCIIWhitespace(s[j])) {
				j++
			}
			if next := scanNumericVersion(s, j, true); next >= 0 && !isWordAtByte(s, next) {
				end = next
			}
		case safeClassB:
			wsStart := j
			for j < n && isASCIIWhitespace(s[j]) {
				j++
			}
			if j > wsStart {
				if next := scanNumericVersion(s, j, false); next >= 0 && !isWordAtByte(s, next) {
					end = next
				}
			}
		case safeClassC:
			if next := scanNumericVersion(s, j, false); next >= 0 && !isWordAtByte(s, next) {
				end = next
			}
		case safeClassRuntime:
			wsStart := j
			for j < n && isASCIIWhitespace(s[j]) {
				j++
			}
			if j > wsStart {
				if next := scanNumericVersion(s, j, false); next >= 0 {
					if next < n && s[next] == '+' {
						next++
					}
					end = next
				}
			}
		}

		if end > start {
			if !matchedAny {
				b.Grow(n)
				matchedAny = true
			}
			b.WriteString(s[pos:start])
			b.WriteByte(' ')
			pos = end
			i = end
		}
	}

	if !matchedAny {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// scanNumericVersion scans a dotted numeric version starting at byte offset j
// in s (and hyphen-separated numeric segments when allowHyphen is true).
// Returns the byte offset immediately after the scanned version, or -1 if s[j]
// is not an ASCII digit.
func scanNumericVersion(s string, j int, allowHyphen bool) int {
	n := len(s)
	if j >= n || !isASCIIDigit(s[j]) {
		return -1
	}
	j++
	for j < n && isASCIIDigit(s[j]) {
		j++
	}
	for j+1 < n && (s[j] == '.' || (allowHyphen && s[j] == '-')) && isASCIIDigit(s[j+1]) {
		j += 2
		for j < n && isASCIIDigit(s[j]) {
			j++
		}
	}
	return j
}

func hasDigitColonDigit(s string) bool {
	for i := 0; i < len(s); {
		rel := strings.IndexByte(s[i:], ':')
		if rel < 0 {
			return false
		}
		idx := i + rel
		if idx > 0 && idx+1 < len(s) && isASCIIDigit(s[idx-1]) && isASCIIDigit(s[idx+1]) {
			return true
		}
		i = idx + 1
	}
	return false
}

func hasDigitHyphenLetter(s string) bool {
	for i := 0; i < len(s); {
		rel := strings.IndexByte(s[i:], '-')
		if rel < 0 {
			return false
		}
		idx := i + rel
		if idx > 0 && idx+1 < len(s) && isASCIIDigit(s[idx-1]) && isASCIILetter(s[idx+1]) {
			return true
		}
		i = idx + 1
	}
	return false
}

func stripSafeTechTokens(s string) string {
	hasDigit, hasLetter := scanProseFlags(s)
	if !hasDigit {
		return s
	}
	// 1. Letter-prefixed tokens first (so e.g. UTF-8:1, v2-level, v8.3 match leftmost).
	if hasLetter {
		s = stripSafeTechLetterTokens(s)
	}
	// 2. Digit- and symbol-prefixed tokens guarded by cheap literal byte checks.
	if hasDigitColonDigit(s) {
		s = replaceAllWithTrailingWB(s, s, safeTechRatioRE, true)
	}
	if hasLetter && hasDigitHyphenLetter(s) {
		s = replaceAllWithTrailingWB(s, asciiLower(s), safeTechHyphenRE, true)
	}
	if strings.Contains(s, "§") {
		s = replaceAllWithTrailingWB(s, s, safeTechSectionRE, false)
	}
	if strings.Contains(s, "8.3") {
		s = replaceAllWithTrailingWB(s, s, safeTech83RE, false)
	}
	return s
}

func isHeadingLine(line string) bool {
	trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "#") {
		return false
	}
	count := 0
	for count < len(trimmed) && trimmed[count] == '#' {
		count++
	}
	if count < 1 || count > 6 {
		return false
	}
	if count == len(trimmed) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(trimmed[count:])
	return unicode.IsSpace(r)
}

// ValidateLabeledGitRef validates ref via gitutil.ValidateGitRef and returns a
// *CheckBarError formatted with label (e.g. "base ref" or "prev sha") on
// rejection.
func ValidateLabeledGitRef(ref, label string) (string, error) {
	if err := gitutil.ValidateGitRef(ref); err != nil {
		if ref == "" {
			return "", &CheckBarError{Msg: fmt.Sprintf("%s must be a non-empty git ref", label), Err: err}
		}
		if strings.HasPrefix(ref, "-") {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("invalid %s %s: must not start with '-'", label, PythonReprString(ref)),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("invalid %s %s: must not contain whitespace or control characters", label, PythonReprString(ref)),
			Err: err,
		}
	}
	return ref, nil
}

func validateBarBaseRef(ref string) (string, error) {
	return ValidateLabeledGitRef(ref, "base ref")
}

// stripInlineCodeSpans replaces CommonMark inline backtick code spans with spaces
// in strictly O(len(line)) time and O(len(line)) space.
func stripInlineCodeSpans(line string) string {
	if strings.IndexByte(line, '`') < 0 {
		return line
	}
	type tickRun struct {
		start   int
		end     int
		tickLen int
	}
	var runs []tickRun
	byLen := make(map[int][]int)

	n := len(line)
	for i := 0; i < n; {
		if line[i] != '`' {
			i++
			continue
		}
		j := i + 1
		for j < n && line[j] == '`' {
			j++
		}
		tickLen := j - i
		runIdx := len(runs)
		runs = append(runs, tickRun{start: i, end: j, tickLen: tickLen})
		byLen[tickLen] = append(byLen[tickLen], runIdx)
		i = j
	}

	var out strings.Builder
	out.Grow(n)
	pos := 0
	r := 0
	totalRuns := len(runs)
	for r < totalRuns {
		run := runs[r]
		if run.start < pos {
			r++
			continue
		}
		q := byLen[run.tickLen]
		for len(q) > 0 && q[0] <= r {
			q = q[1:]
		}
		if len(q) > 0 {
			closeR := q[0]
			q = q[1:]
			byLen[run.tickLen] = q
			closeEnd := runs[closeR].end
			out.WriteString(line[pos:run.start])
			out.WriteByte(' ')
			pos = closeEnd
			r = closeR + 1
		} else {
			byLen[run.tickLen] = q
			out.WriteString(line[pos:run.end])
			pos = run.end
			r++
		}
	}
	if pos < n {
		out.WriteString(line[pos:])
	}
	return out.String()
}

type protectedPathMatcher struct {
	caseInsensitive bool
	patterns        []string
	patternSegs     [][]string
}

func newProtectedPathMatcher(protectedPatterns []string, caseInsensitive bool) protectedPathMatcher {
	m := protectedPathMatcher{
		caseInsensitive: caseInsensitive,
		patterns:        protectedPatterns,
	}
	if caseInsensitive {
		m.patternSegs = make([][]string, len(protectedPatterns))
		for i, prot := range protectedPatterns {
			m.patternSegs[i] = strings.Split(prot, "/")
		}
	}
	return m
}

func (m protectedPathMatcher) matches(relPath string) bool {
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	if m.caseInsensitive {
		normSegs := strings.Split(norm, "/")
		for _, protSegs := range m.patternSegs {
			if len(normSegs) < len(protSegs) {
				continue
			}
			matched := true
			for i := range protSegs {
				if !strings.EqualFold(normSegs[i], protSegs[i]) {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}
	for _, prot := range m.patterns {
		if norm == prot || strings.HasPrefix(norm, prot+"/") {
			return true
		}
	}
	return false
}

// IsGitIgnorecase reports whether git's core.ignorecase is enabled in
// gitToplevel, falling back to runtime.GOOS == "windows" when unset or
// unreadable.
func IsGitIgnorecase(ctx context.Context, gitToplevel string) bool {
	res, err := gitutil.RunGit(ctx, gitToplevel, "config", "--bool", "--get", "core.ignorecase")
	if err != nil {
		return runtime.GOOS == "windows"
	}
	val := strings.ToLower(strings.TrimSpace(res.Stdout))
	switch val {
	case "true":
		return true
	case "false":
		return false
	default:
		return runtime.GOOS == "windows"
	}
}

// RunPorcelainStatusZ runs `git -c core.quotepath=false status --porcelain -z`
// scoped to scope inside gitToplevel. When untrackedMode is non-empty (e.g.
// "normal" or "all"), `--untracked-files=<untrackedMode>` is passed.
func RunPorcelainStatusZ(ctx context.Context, gitToplevel, scope, untrackedMode string) (string, error) {
	args := []string{
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
	}
	if untrackedMode != "" {
		args = append(args, "--untracked-files="+untrackedMode)
	}
	args = append(args, "--", scope)
	statusRes, statusErr := gitutil.RunGit(ctx, gitToplevel, args...)
	if statusErr != nil {
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr)),
			Err: statusErr,
		}
	}
	return statusRes.Stdout, nil
}

// RunRepoSyncAndDocChecks executes the folded repo_sync and tests_parity /
// doc_readers checks shared by sweep-prep and check-delivery across Project
// Mode and Global Mode, failing closed on ModeExcluded.
func RunRepoSyncAndDocChecks(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	sharedLoadOpts config.LoadOptions,
) ([]checks.CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode == config.ModeProject {
		sharedLoadOpts.DisableLocal = true
		sharedLoadOpts.DisableUser = true
		sharedCfg, err := config.Load(ctx, repoRoot, sharedLoadOpts)
		if err != nil {
			return nil, err
		}
		results := make([]checks.CheckResult, 0, 2)
		results = append(results, doctor.CheckRepoSync(ctx, repoRoot, sharedCfg))
		if cfg.Bar.RequireTestsDocParity {
			results = append(results, doctor.CheckTestsParity(ctx, repoRoot, cfg))
		} else {
			results = append(results, doctor.CheckDocReaders(ctx, repoRoot, cfg))
		}
		return results, nil
	}
	return []checks.CheckResult{
		{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode \u2014 no %s)", config.ConfigFilename),
		},
		doctor.CheckDocReaders(ctx, repoRoot, cfg),
	}, nil
}

func forEachPorcelainZEntry(raw string, fn func(xy, pathA, pathB string, hasB bool)) {
	tokens := strings.Split(raw, "\x00")
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		pathA := entry[3:]
		pathB := ""
		hasB := false
		if strings.ContainsAny(xy, "RC") && idx < total {
			pathB = tokens[idx]
			idx++
			hasB = true
		}
		fn(xy, pathA, pathB, hasB)
	}
}

func parseDiffChangedPathsZ(raw, repoSubpath string, caseInsensitive bool) []string {
	var out []string
	skills.ForEachDiffNameStatusZEntry(raw, func(_, pathA, pathB string, isRenameOrCopy bool) {
		if isRenameOrCopy {
			for _, candidate := range [2]string{pathA, pathB} {
				rel, inside := prescreens.ToRepoRel(candidate, repoSubpath, caseInsensitive)
				if inside && rel != "" && rel != "." {
					out = append(out, rel)
				}
			}
			return
		}
		rel, inside := prescreens.ToRepoRel(pathA, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." {
			out = append(out, rel)
		}
	})
	return out
}

func parsePorcelainChangedPathsZ(raw, repoSubpath string, caseInsensitive bool) []string {
	var out []string
	forEachPorcelainZEntry(raw, func(xy, destGit, srcGit string, hasSrc bool) {
		if xy == "!!" {
			return
		}
		destRel, destInside := prescreens.ToRepoRel(destGit, repoSubpath, caseInsensitive)
		if destInside && destRel != "" && destRel != "." {
			out = append(out, destRel)
		}
		if hasSrc {
			srcRel, srcInside := prescreens.ToRepoRel(srcGit, repoSubpath, caseInsensitive)
			if srcInside && srcRel != "" && srcRel != "." {
				out = append(out, srcRel)
			}
		}
	})
	return out
}

func resolveGitToplevelAndSubpath(root, toplevelStr string) (gitToplevel, repoSubpath string, err error) {
	gitToplevel, err = fsutil.ResolveDirStrictCycles(toplevelStr)
	if err != nil {
		return "", "", err
	}
	relSub, err := filepath.Rel(gitToplevel, root)
	if err != nil {
		return "", "", err
	}
	if relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) || filepath.IsAbs(relSub) {
		return "", "", fmt.Errorf("repository root %s is not inside git worktree %s", root, gitToplevel)
	}
	if relSub == "." {
		return gitToplevel, "", nil
	}
	return gitToplevel, filepath.ToSlash(relSub), nil
}

// gitCheckContext caches git metadata resolved once per RunCheckBar invocation
// and shared across protected_files and static pre-screens.
type gitCheckContext struct {
	inGitRepo          bool
	gitUnavailable     bool
	toplevelResolveErr error
	gitToplevel        string
	repoSubpath        string
	scope              string
	effectiveBase      string
	caseInsensitive    bool
	headSHA            string
	baseSHA            string
	diffBase           string
	porcelainRaw       string
	porcelainRes       gitutil.RunResult
	porcelainErr       error
}

type gitContextCache struct {
	ctx                    context.Context
	root                   string
	cfg                    *config.Config
	explicitBaseRef        *string
	stagedOnly             bool
	resolved               bool
	gctx                   *gitCheckContext
	err                    error
	fromResolvedGit        bool
	hasWorktreeChanges     bool
	porcelainReady         bool
	resolvedCommittedPaths []string
	resolvedWorktreePaths  []string
	diffLoaded             bool
	diffRaw                string
	diffErr                error
	stagedDiffLoaded       bool
	stagedDiffRaw          string
	stagedDiffErr          error
	gateDiffLoaded         bool
	gateDiffRaw            string
	gateDiffErr            error
	gateDiffParsed         *parsedUnifiedDiff
	scopedDiffCache        map[string]parsedUnifiedDiff
	stagedIndexOIDs        map[string]stagedIndexEntry
	stagedIndexQueried     map[string]bool
	stagedIndexLower       map[string][]string
	stagedBlobs            map[string]cachedGitBlob
}

func (c *gitContextCache) get() (*gitCheckContext, error) {
	if c.resolved {
		return c.gctx, c.err
	}
	c.resolved = true
	c.gctx, c.err = resolveGitCheckContext(c.ctx, c.root, c.cfg, c.explicitBaseRef)
	c.porcelainReady = true
	return c.gctx, c.err
}

func (c *gitContextCache) stagedDiffNameStatusZ(gctx *gitCheckContext) (string, error) {
	if c.stagedDiffLoaded {
		return c.stagedDiffRaw, c.stagedDiffErr
	}
	c.stagedDiffLoaded = true
	if gctx == nil || !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return "", nil
	}
	diffRes, diffErr := gitutil.RunGit(
		c.ctx,
		gctx.gitToplevel,
		"-c", "core.quotepath=false",
		"diff",
		"--cached",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		"--",
		gctx.scope,
	)
	if diffErr != nil {
		c.stagedDiffErr = &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect staged git diff: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
			Err: diffErr,
		}
		return "", c.stagedDiffErr
	}
	c.stagedDiffRaw = diffRes.Stdout
	return c.stagedDiffRaw, nil
}

func (c *gitContextCache) committedDiffNameStatusZ(gctx *gitCheckContext) (string, error) {
	if c.diffLoaded {
		return c.diffRaw, c.diffErr
	}
	c.diffLoaded = true
	if gctx == nil || gctx.headSHA == "" || gctx.diffBase == "" {
		return "", nil
	}
	diffRes, diffErr := gitutil.RunGit(
		c.ctx,
		gctx.gitToplevel,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		gctx.diffBase+".."+gctx.headSHA,
		"--",
		gctx.scope,
	)
	if diffErr != nil {
		c.diffErr = &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git diff against %s: %s", PythonReprString(gctx.effectiveBase), prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
			Err: diffErr,
		}
		return "", c.diffErr
	}
	c.diffRaw = diffRes.Stdout
	return c.diffRaw, nil
}

func resolveGitCheckContext(
	ctx context.Context,
	root string,
	cfg *config.Config,
	explicitBaseRef *string,
) (*gitCheckContext, error) {
	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil {
		if topRes.ExitCode == -1 {
			return &gitCheckContext{inGitRepo: false, gitUnavailable: true}, nil
		}
		return &gitCheckContext{inGitRepo: false}, nil
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	if toplevelStr == "" {
		return &gitCheckContext{inGitRepo: false}, nil
	}

	gitToplevel, repoSubpath, err := resolveGitToplevelAndSubpath(root, toplevelStr)
	if err != nil {
		return &gitCheckContext{
			inGitRepo:          true,
			toplevelResolveErr: err,
		}, nil
	}

	caseInsensitive := IsGitIgnorecase(ctx, gitToplevel)

	scope := "."
	if repoSubpath != "" {
		if caseInsensitive {
			scope = ":(icase,literal)" + repoSubpath
		} else {
			scope = ":(literal)" + repoSubpath
		}
	}

	rawBase := cfg.Git.DefaultBranch
	if explicitBaseRef != nil {
		rawBase = *explicitBaseRef
	}
	effectiveBase, err := validateBarBaseRef(rawBase)
	if err != nil {
		return nil, err
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := ""
	if headErr == nil {
		cand := strings.TrimSpace(headRes.Stdout)
		if oidHexRE.MatchString(cand) {
			headSHA = cand
		}
	}

	baseSHA := ""
	diffBase := ""
	if headSHA == "" {
		if explicitBaseRef != nil {
			baseProbe, probeErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
			if probeErr != nil || !oidHexRE.MatchString(strings.TrimSpace(baseProbe.Stdout)) {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
			baseSHA = strings.TrimSpace(baseProbe.Stdout)
		}
	} else {
		baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
		if baseErr == nil {
			cand := strings.TrimSpace(baseRes.Stdout)
			if oidHexRE.MatchString(cand) {
				baseSHA = cand
			}
		}
		if baseSHA == "" {
			if explicitBaseRef != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(effectiveBase)),
				}
			}
		} else {
			mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA)
			mbSHA := ""
			if mbErr == nil {
				mbSHA = strings.TrimSpace(mbRes.Stdout)
			}
			diffBase = baseSHA
			if oidHexRE.MatchString(mbSHA) {
				diffBase = mbSHA
			}
		}
	}

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--untracked-files=all",
		"--",
		scope,
	)

	return &gitCheckContext{
		inGitRepo:       true,
		gitToplevel:     gitToplevel,
		repoSubpath:     repoSubpath,
		scope:           scope,
		effectiveBase:   effectiveBase,
		caseInsensitive: caseInsensitive,
		headSHA:         headSHA,
		baseSHA:         baseSHA,
		diffBase:        diffBase,
		porcelainRaw:    statusRes.Stdout,
		porcelainRes:    statusRes,
		porcelainErr:    statusErr,
	}, nil
}

func validateProjectModeBarGate(
	ctx context.Context,
	cfg *config.Config,
	gateName string,
) (context.Context, *checks.CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return ctx, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return ctx, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		skip := checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}
		return ctx, &skip, nil
	}
	return ctx, nil, nil
}

func validateSpecialistGeneratedAtGate(
	ctx context.Context,
	cfg *config.Config,
) (context.Context, string, *checks.CheckResult, error) {
	ctx, skipRes, err := validateProjectModeBarGate(ctx, cfg, "specialist_generated_at")
	if err != nil || skipRes != nil {
		return ctx, "", skipRes, err
	}
	if cfg.Specialists.Storage != "repo" {
		skip := checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.storage is not repo)",
		}
		return ctx, "", &skip, nil
	}
	repoDir := normalizeRepoRelDir(cfg.Specialists.RepoDir)
	if repoDir == "" {
		skip := checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.repo_dir is empty)",
		}
		return ctx, "", &skip, nil
	}
	return ctx, repoDir, nil, nil
}

func validateIntentPropagationGate(
	ctx context.Context,
	cfg *config.Config,
) (context.Context, string, *checks.CheckResult, error) {
	ctx, skipRes, err := validateProjectModeBarGate(ctx, cfg, "intent_propagation")
	if err != nil || skipRes != nil {
		return ctx, "", skipRes, err
	}
	intentPath := normalizeRepoRelDir(cfg.Docs.Intent)
	if intentPath == "" {
		skip := checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}
		return ctx, "", &skip, nil
	}
	return ctx, intentPath, nil, nil
}

func validateResolvedGitBase(gateName string, gitIn ResolvedGitInput) *checks.CheckResult {
	if gitIn.HeadSHA == "" {
		return &checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}
	}
	if gitIn.DiffBase == "" {
		return &checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gitIn.EffectiveBase))),
		}
	}
	return nil
}

func resolveGitContextForBarGate(
	root string,
	gitCache *gitContextCache,
	gateName string,
	warnOnNonGit bool,
) (*gitCheckContext, *checks.CheckResult, error) {
	gctx, err := gitCache.get()
	if err != nil {
		return nil, nil, err
	}
	if !gctx.inGitRepo {
		var res checks.CheckResult
		if warnOnNonGit {
			detail := fmt.Sprintf("not a git repository; cannot verify %s", gateName)
			if gctx.gitUnavailable {
				detail = fmt.Sprintf("git executable not available; cannot verify %s", gateName)
			}
			res = checks.CheckResult{
				Name:   gateName,
				Status: checks.StatusWarn,
				Detail: detail,
			}
		} else {
			detail := "skipped (not a git repository)"
			if gctx.gitUnavailable {
				detail = "skipped (git executable not available)"
			}
			res = checks.CheckResult{
				Name:   gateName,
				Status: checks.StatusPass,
				Detail: detail,
			}
		}
		return nil, &res, nil
	}
	if gctx.toplevelResolveErr != nil {
		return nil, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to resolve git worktree for %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(gctx.toplevelResolveErr.Error()),
			),
			Err: gctx.toplevelResolveErr,
		}
	}
	return gctx, nil, nil
}

func collectGitCacheChangedPaths(
	gitCache *gitContextCache,
	gctx *gitCheckContext,
	includeCommitted bool,
) (map[string]bool, error) {
	changedPaths := make(map[string]bool)
	if gitCache.stagedOnly {
		stagedStdout, stagedErr := gitCache.stagedDiffNameStatusZ(gctx)
		if stagedErr != nil {
			return nil, stagedErr
		}
		for _, rel := range parseDiffChangedPathsZ(stagedStdout, gctx.repoSubpath, gctx.caseInsensitive) {
			changedPaths[rel] = true
		}
		return changedPaths, nil
	}
	if includeCommitted {
		diffStdout, diffErr := gitCache.committedDiffNameStatusZ(gctx)
		if diffErr != nil {
			return nil, diffErr
		}
		for _, rel := range parseDiffChangedPathsZ(diffStdout, gctx.repoSubpath, gctx.caseInsensitive) {
			changedPaths[rel] = true
		}
	}
	if gctx.porcelainErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			Err: gctx.porcelainErr,
		}
	}
	for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
	}
	return changedPaths, nil
}

func collectBaseDiffGateChangedPaths(
	root string,
	gitCache *gitContextCache,
	gateName string,
) (*gitCheckContext, map[string]bool, *checks.CheckResult, error) {
	gctx, nonGitRes, err := resolveGitContextForBarGate(root, gitCache, gateName, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if nonGitRes != nil {
		return nil, nil, nonGitRes, nil
	}
	if gctx.headSHA == "" {
		skip := checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}
		return nil, nil, &skip, nil
	}
	if gctx.diffBase == "" {
		skip := checks.CheckResult{
			Name:   gateName,
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gctx.effectiveBase))),
		}
		return nil, nil, &skip, nil
	}
	changedPaths, err := collectGitCacheChangedPaths(gitCache, gctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	return gctx, changedPaths, nil, nil
}

func validateProtectedFilesGate(
	ctx context.Context,
	cfg *config.Config,
) (context.Context, []string, *checks.CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return ctx, nil, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return ctx, nil, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		skip := checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no bar.protected_files)",
		}
		return ctx, nil, &skip, nil
	}
	if len(cfg.Bar.ProtectedFiles) == 0 {
		skip := checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}
		return ctx, nil, &skip, nil
	}
	protectedPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		skip := checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}
		return ctx, nil, &skip, nil
	}
	return ctx, protectedPatterns, nil, nil
}

func evaluateProtectedFilesFromPaths(
	protectedPatterns []string,
	allowProtected bool,
	caseInsensitive bool,
	advisoryNote string,
	changedPaths map[string]bool,
) (checks.CheckResult, []string) {
	matcher := newProtectedPathMatcher(protectedPatterns, caseInsensitive)
	violations := make([]string, 0)
	for rel := range changedPaths {
		if matcher.matches(rel) {
			violations = append(violations, rel)
		}
	}
	sort.Strings(violations)

	if len(violations) > 0 {
		sample := strings.Join(violations, ", ")
		if allowProtected {
			return checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf("protected file(s) modified (allowed via --allow-protected): %s", sample),
			}, violations
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"protected file(s) modified without approval: %s \u2014 obtain owner approval or pass --allow-protected",
				sample,
			),
		}, violations
	}

	if advisoryNote != "" {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("no protected files modified (%s)", advisoryNote),
		}, []string{}
	}
	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusPass,
		Detail: "no protected files modified",
	}, []string{}
}

func checkProtectedFiles(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitCache *gitContextCache,
) (checks.CheckResult, []string, error) {
	_, protectedPatterns, skipRes, err := validateProtectedFilesGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if skipRes != nil {
		return *skipRes, []string{}, nil
	}

	gctx, nonGitRes, err := resolveGitContextForBarGate(root, gitCache, "protected_files", true)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if nonGitRes != nil {
		return *nonGitRes, []string{}, nil
	}

	var advisoryNote string
	includeCommitted := false
	if !gitCache.stagedOnly {
		// 1. Committed diff merge-base..HEAD
		if gctx.headSHA == "" {
			advisoryNote = "HEAD has no commits yet; inspected working tree only"
		} else if gctx.diffBase == "" {
			advisoryNote = fmt.Sprintf("base ref %s not found; inspected working tree only", PythonReprString(gctx.effectiveBase))
		} else {
			includeCommitted = true
		}
	}

	// 2. Collect committed diff (when available) + working tree / staged index changes
	changedPaths, err := collectGitCacheChangedPaths(gitCache, gctx, includeCommitted)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}

	res, violations := evaluateProtectedFilesFromPaths(protectedPatterns, allowProtected, gctx.caseInsensitive, advisoryNote, changedPaths)
	return res, violations, nil
}

func normalizeRepoRelDir(dir string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(dir), "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	return strings.Trim(norm, "/")
}

func matchRepoSpecialistSkillPath(relPath, repoDir string, caseInsensitive bool) bool {
	if repoDir == "" {
		return false
	}
	return matchRepoSpecialistSkillPathSegs(relPath, strings.Split(repoDir, "/"), caseInsensitive)
}

func matchRepoSpecialistSkillPathSegs(relPath string, dirSegs []string, caseInsensitive bool) bool {
	if len(dirSegs) == 0 {
		return false
	}
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}

	pathSegs := strings.Split(norm, "/")
	if len(pathSegs) != len(dirSegs)+2 {
		return false
	}
	for i, ds := range dirSegs {
		if caseInsensitive {
			if !strings.EqualFold(pathSegs[i], ds) {
				return false
			}
		} else if pathSegs[i] != ds {
			return false
		}
	}
	domainSeg := pathSegs[len(dirSegs)]
	if domainSeg == "" || domainSeg == "." || domainSeg == ".." {
		return false
	}
	leaf := pathSegs[len(dirSegs)+1]
	if caseInsensitive {
		return strings.EqualFold(leaf, "SKILL.md")
	}
	return leaf == "SKILL.md"
}

func parseYAMLFrontmatterSingleLineValue(rawVal string) (string, bool) {
	val := strings.Trim(rawVal, " \t")
	if val == "" {
		return "", false
	}
	switch val[0] {
	case '!', '&', '*', '[', '{', '?', '@', '`', '>', '|':
		return "", false
	case '"':
		if len(val) < 2 || val[len(val)-1] != '"' {
			return "", false
		}
		decoded, err := strconv.Unquote(val)
		if err != nil || decoded == "" {
			return "", false
		}
		return decoded, true
	case '\'':
		if len(val) < 2 || val[len(val)-1] != '\'' {
			return "", false
		}
		inner := val[1 : len(val)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return "", false
			}
			b.WriteByte(inner[i])
		}
		decoded := b.String()
		if decoded == "" {
			return "", false
		}
		return decoded, true
	default:
		if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimRight(val[:idx], " \t")
		} else if idx := strings.Index(val, "\t#"); idx >= 0 {
			val = strings.TrimRight(val[:idx], " \t")
		}
		if val == "" || val[0] == '#' {
			return "", false
		}
		return val, true
	}
}

// parseSpecialistFrontmatterAndBody normalizes line endings to LF, splits a
// Markdown document strictly into YAML frontmatter (delimited by opening `---`
// on line 1 and closing `---`) and body, and extracts `generated_at` strictly
// from top-level frontmatter.
func parseSpecialistFrontmatterAndBody(raw string) (genAt, body string, ok bool) {
	norm := strings.TrimPrefix(raw, "\ufeff")
	norm = strings.ReplaceAll(norm, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")

	firstNL := strings.IndexByte(norm, '\n')
	if firstNL < 0 {
		return "", "", false
	}
	if strings.TrimRight(norm[:firstNL], " \t") != "---" {
		return "", "", false
	}

	rest := norm[firstNL+1:]
	var fmLines []string
	foundClose := false
	pos := 0
	for pos <= len(rest) {
		var line string
		var nextPos int
		if nl := strings.IndexByte(rest[pos:], '\n'); nl >= 0 {
			line = rest[pos : pos+nl]
			nextPos = pos + nl + 1
		} else {
			line = rest[pos:]
			nextPos = len(rest) + 1
		}
		if strings.TrimRight(line, " \t") == "---" {
			foundClose = true
			if nextPos <= len(rest) {
				body = rest[nextPos:]
			} else {
				body = ""
			}
			break
		}
		fmLines = append(fmLines, line)
		if nextPos > len(rest) {
			break
		}
		pos = nextPos
	}
	if !foundClose {
		return "", "", false
	}

	foundGenAt := false
	inGenAtKey := false
	for _, line := range fmLines {
		isIndented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isIndented {
			if inGenAtKey {
				return "", "", false
			}
			continue
		}
		inGenAtKey = false
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		if colonIdx+1 < len(line) && line[colonIdx+1] != ' ' && line[colonIdx+1] != '\t' {
			continue
		}
		key := strings.TrimRight(line[:colonIdx], " \t")
		if key != "generated_at" {
			continue
		}
		if foundGenAt {
			return "", "", false
		}
		val, valOK := parseYAMLFrontmatterSingleLineValue(line[colonIdx+1:])
		if !valOK {
			return "", "", false
		}
		genAt = val
		foundGenAt = true
		inGenAtKey = true
	}
	if !foundGenAt {
		return "", "", false
	}
	return genAt, body, true
}

type baseSpecialistBlob struct {
	oid  string
	size int64
}

type baseSpecialistEntry struct {
	rel  string
	blob baseSpecialistBlob
}

type baseSpecialistIndex struct {
	exact map[string]baseSpecialistBlob
	fold  map[string]baseSpecialistBlob
	order []baseSpecialistEntry
}

func (idx *baseSpecialistIndex) add(rel string, blob baseSpecialistBlob, caseInsensitive bool) {
	if _, exists := idx.exact[rel]; !exists {
		idx.exact[rel] = blob
		idx.order = append(idx.order, baseSpecialistEntry{rel: rel, blob: blob})
	}
	if caseInsensitive {
		lower := strings.ToLower(rel)
		if _, exists := idx.fold[lower]; !exists {
			idx.fold[lower] = blob
		}
	}
}

func (idx *baseSpecialistIndex) lookup(rel string, caseInsensitive bool) (baseSpecialistBlob, bool) {
	if blob, ok := idx.exact[rel]; ok {
		return blob, true
	}
	if !caseInsensitive {
		return baseSpecialistBlob{}, false
	}
	if blob, ok := idx.fold[strings.ToLower(rel)]; ok {
		return blob, true
	}
	for _, ent := range idx.order {
		if strings.EqualFold(ent.rel, rel) {
			return ent.blob, true
		}
	}
	return baseSpecialistBlob{}, false
}

func parseLsTreeBlobEntries(raw string, emit func(gitPath string, blob baseSpecialistBlob)) {
	if raw == "" {
		return
	}
	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		meta, gitPath, ok := strings.Cut(rec, "\t")
		if !ok || gitPath == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 4 {
			continue
		}
		mode, objType, oid, sizeStr := fields[0], fields[1], fields[2], fields[3]
		if (mode != "100644" && mode != "100755") || objType != "blob" {
			continue
		}
		if !oidHexRE.MatchString(oid) {
			continue
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 {
			continue
		}
		emit(gitPath, baseSpecialistBlob{oid: oid, size: size})
	}
}

func parseLsTreeSubtrees(raw string, targetSeg string) []struct {
	name string
	oid  string
} {
	if raw == "" {
		return nil
	}
	var out []struct {
		name string
		oid  string
	}
	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok || name == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			continue
		}
		mode, objType, oid := fields[0], fields[1], fields[2]
		if mode != "040000" || objType != "tree" || !oidHexRE.MatchString(oid) {
			continue
		}
		if strings.EqualFold(name, targetSeg) {
			out = append(out, struct {
				name string
				oid  string
			}{name: name, oid: oid})
		}
	}
	return out
}

type specialistDiskEntry struct {
	relPath string
	content string
	readErr error
}

func wrapLsTreeError(ctx context.Context, effectiveBase, abortPhase, failPhase string, err error, stderr string) error {
	safeBase := PythonReprString(prescreens.RedactSecretsInText(effectiveBase))
	if ctx.Err() != nil {
		return &CheckBarError{
			Msg: fmt.Sprintf("git ls-tree aborted while %s at %s: %s", abortPhase, safeBase, prescreens.RedactSecretsInText(ctx.Err().Error())),
			Err: ctx.Err(),
		}
	}
	return &CheckBarError{
		Msg: fmt.Sprintf("unable to %s at %s: %s", failPhase, safeBase, prescreens.FormatGitErrDetail(err, stderr)),
		Err: err,
	}
}

func loadBaseSpecialistBlobs(
	ctx context.Context,
	gitToplevel string,
	effectiveBase string,
	diffBase string,
	repoSubpath string,
	repoDir string,
	dirSegs []string,
	caseInsensitive bool,
	diskEntries []specialistDiskEntry,
) (*baseSpecialistIndex, error) {
	idx := &baseSpecialistIndex{
		exact: make(map[string]baseSpecialistBlob),
		fold:  make(map[string]baseSpecialistBlob),
	}

	gitRepoDir := repoDir
	if repoSubpath != "" {
		gitRepoDir = repoSubpath + "/" + repoDir
	}

	lsRes, lsErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"ls-tree",
		"-r",
		"-l",
		"-z",
		diffBase,
		"--",
		":(literal)"+gitRepoDir,
	)
	if lsErr != nil {
		return nil, wrapLsTreeError(ctx, effectiveBase, "checking base specialists", "list base specialist tree", lsErr, lsRes.Stderr)
	}

	parseLsTreeBlobEntries(lsRes.Stdout, func(gitPath string, blob baseSpecialistBlob) {
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." {
			return
		}
		if !matchRepoSpecialistSkillPathSegs(rel, dirSegs, caseInsensitive) {
			return
		}
		idx.add(rel, blob, caseInsensitive)
	})

	if !caseInsensitive {
		return idx, nil
	}

	// git ls-tree does not support :(icase) pathspec magic and matches :(literal)
	// case-sensitively even when core.ignorecase = true. If any modified on-disk
	// specialist was not found under the exact-cased gitRepoDir prefix (e.g. a
	// case-mismatched monorepo subpath or repo_dir), resolve matching tree OIDs
	// segment-by-segment using case-folding and list any non-exact subtrees.
	hasUnmatched := false
	for _, item := range diskEntries {
		if _, found := idx.lookup(item.relPath, true); !found {
			hasUnmatched = true
			break
		}
	}
	if !hasUnmatched {
		return idx, nil
	}

	type treeNode struct {
		oid        string
		exactMatch bool
	}
	const maxCaseFoldTreeFanout = 16
	curTrees := []treeNode{{oid: diffBase, exactMatch: true}}
	gitDirSegs := strings.Split(gitRepoDir, "/")
	for _, seg := range gitDirSegs {
		if seg == "" {
			continue
		}
		var nextTrees []treeNode
		seenOID := make(map[string]bool)
		for _, node := range curTrees {
			tRes, tErr := gitutil.RunGit(
				ctx,
				gitToplevel,
				"-c", "core.quotepath=false",
				"ls-tree",
				"-z",
				node.oid,
			)
			if tErr != nil {
				return nil, wrapLsTreeError(ctx, effectiveBase, "traversing base specialist path", "traverse base specialist tree", tErr, tRes.Stderr)
			}
			for _, child := range parseLsTreeSubtrees(tRes.Stdout, seg) {
				if seenOID[child.oid] {
					continue
				}
				seenOID[child.oid] = true
				nextTrees = append(nextTrees, treeNode{
					oid:        child.oid,
					exactMatch: node.exactMatch && child.name == seg,
				})
				if len(nextTrees) >= maxCaseFoldTreeFanout {
					break
				}
			}
			if len(nextTrees) >= maxCaseFoldTreeFanout {
				break
			}
		}
		curTrees = nextTrees
		if len(curTrees) == 0 {
			break
		}
	}

	for _, leaf := range curTrees {
		if leaf.exactMatch {
			// Exact-cased subtree was already listed by the initial ls-tree call.
			continue
		}
		subRes, subErr := gitutil.RunGit(
			ctx,
			gitToplevel,
			"-c", "core.quotepath=false",
			"ls-tree",
			"-r",
			"-l",
			"-z",
			leaf.oid,
		)
		if subErr != nil {
			return nil, wrapLsTreeError(ctx, effectiveBase, "listing base specialists", "list base specialist tree", subErr, subRes.Stderr)
		}
		parseLsTreeBlobEntries(subRes.Stdout, func(subPath string, blob baseSpecialistBlob) {
			rel := repoDir + "/" + subPath
			if !matchRepoSpecialistSkillPathSegs(rel, dirSegs, true) {
				return
			}
			idx.add(rel, blob, true)
		})
	}

	return idx, nil
}

func evaluateSpecialistGeneratedAt(
	ctx context.Context,
	root string,
	gitToplevel string,
	repoSubpath string,
	effectiveBase string,
	diffBase string,
	caseInsensitive bool,
	repoDir string,
	changedPaths map[string]bool,
	gitCache *gitContextCache,
) (checks.CheckResult, []SpecialistGeneratedAtViolation, error) {
	dirSegs := strings.Split(repoDir, "/")
	matchedSet := make(map[string]bool)
	matchedPaths := make([]string, 0)
	for rel := range changedPaths {
		norm := rel
		for strings.HasPrefix(norm, "./") {
			norm = norm[2:]
		}
		norm = strings.Trim(norm, "/")
		if norm == "" || matchedSet[norm] {
			continue
		}
		if matchRepoSpecialistSkillPathSegs(norm, dirSegs, caseInsensitive) {
			matchedSet[norm] = true
			matchedPaths = append(matchedPaths, norm)
		}
	}
	sort.Strings(matchedPaths)

	if len(matchedPaths) == 0 {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "no existing repo specialists modified",
		}, []SpecialistGeneratedAtViolation{}, nil
	}

	diskEntries := make([]specialistDiskEntry, 0, len(matchedPaths))
	if gitCache != nil && gitCache.stagedOnly {
		gctx, gerr := gitCache.get()
		if gerr != nil {
			return checks.CheckResult{}, nil, gerr
		}
		gitPaths := make([]string, len(matchedPaths))
		for i, relPath := range matchedPaths {
			gitPaths[i] = joinRepoSubpathPosix(repoSubpath, relPath)
		}
		stagedBlobs, batchErr := gitCache.readStagedBlobs(gctx, gitPaths, maxSpecialistSkillBytes)
		if batchErr != nil {
			return checks.CheckResult{}, nil, batchErr
		}
		for i, relPath := range matchedPaths {
			res := stagedBlobs[gitPaths[i]]
			if !res.found {
				continue
			}
			diskEntries = append(diskEntries, specialistDiskEntry{
				relPath: relPath,
				content: res.content,
				readErr: res.err,
			})
		}
	} else {
		// Open a single os.Root handle and read matched current files FIRST so
		// deleted specialists (os.ErrNotExist) are skipped with 0 extra git spawns.
		rootHandle, openErr := openRepoRoot(root)
		if openErr != nil {
			return checks.CheckResult{}, nil, openErr
		}
		defer rootHandle.Close()

		for _, relPath := range matchedPaths {
			content, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relPath, relPath, maxSpecialistSkillBytes)
			if readErr != nil && errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			diskEntries = append(diskEntries, specialistDiskEntry{
				relPath: relPath,
				content: content,
				readErr: readErr,
			})
		}
	}
	if len(diskEntries) == 0 {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "no existing repo specialists modified",
		}, []SpecialistGeneratedAtViolation{}, nil
	}

	baseIndex, lsErr := loadBaseSpecialistBlobs(
		ctx,
		gitToplevel,
		effectiveBase,
		diffBase,
		repoSubpath,
		repoDir,
		dirSegs,
		caseInsensitive,
		diskEntries,
	)
	if lsErr != nil {
		return checks.CheckResult{}, nil, lsErr
	}

	violations := make([]SpecialistGeneratedAtViolation, 0)
	checkedExisting := 0

	for _, item := range diskEntries {
		baseBlob, existsAtBase := baseIndex.lookup(item.relPath, caseInsensitive)
		if !existsAtBase {
			// Newly added specialist (or non-regular entry such as 120000 symlink at base).
			continue
		}

		safeFile := prescreens.RedactSecretsInText(item.relPath)

		if item.readErr != nil {
			reason := fmt.Sprintf("unable to read modified specialist safely: %s", prescreens.RedactSecretsInText(item.readErr.Error()))
			if errors.Is(item.readErr, fsutil.ErrSymlinkOrJunction) {
				reason = "modified specialist is a symlink or junction (refused for containment safety)"
			}
			violations = append(violations, SpecialistGeneratedAtViolation{
				File:   safeFile,
				Reason: reason,
			})
			continue
		}

		if baseBlob.size > maxSpecialistSkillBytes {
			violations = append(violations, SpecialistGeneratedAtViolation{
				File:   safeFile,
				Reason: fmt.Sprintf("base specialist exceeds %d-byte safety read limit", maxSpecialistSkillBytes),
			})
			continue
		}

		// Read raw base blob via plumbing `git cat-file blob <oid>` (immune to
		// .gitattributes textconv, ext-diff, and color filters) bounded to 1 MiB.
		catRes, catErr := gitutil.RunGitWithLimits(
			ctx,
			gitToplevel,
			maxSpecialistSkillBytes,
			gitutil.DefaultMaxStderrBytes,
			"cat-file",
			"blob",
			baseBlob.oid,
		)
		if catErr != nil {
			if ctx.Err() != nil {
				return checks.CheckResult{}, nil, &CheckBarError{
					Msg: fmt.Sprintf("git cat-file aborted while reading %s: %s", safeFile, prescreens.RedactSecretsInText(ctx.Err().Error())),
					Err: ctx.Err(),
				}
			}
			if errors.Is(catErr, gitutil.ErrOutputTooLarge) {
				violations = append(violations, SpecialistGeneratedAtViolation{
					File:   safeFile,
					Reason: fmt.Sprintf("base specialist exceeds %d-byte safety read limit", maxSpecialistSkillBytes),
				})
				continue
			}
			return checks.CheckResult{}, nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to read base specialist %s: %s", safeFile, prescreens.FormatGitErrDetail(catErr, catRes.Stderr)),
				Err: catErr,
			}
		}

		baseGenAt, baseBody, baseOK := parseSpecialistFrontmatterAndBody(catRes.Stdout)
		if !baseOK {
			// Base is not an existing valid tailored specialist with frontmatter generated_at; skip cleanly.
			continue
		}
		checkedExisting++

		safeBaseGenAt := prescreens.RedactSecretsInText(baseGenAt)

		curGenAt, curBody, curOK := parseSpecialistFrontmatterAndBody(item.content)
		if !curOK {
			violations = append(violations, SpecialistGeneratedAtViolation{
				File:            safeFile,
				Reason:          "modified specialist is missing valid YAML frontmatter 'generated_at'",
				BaseGeneratedAt: safeBaseGenAt,
			})
			continue
		}

		safeCurGenAt := prescreens.RedactSecretsInText(curGenAt)
		bodyChanged := curBody != baseBody
		genAtChanged := curGenAt != baseGenAt

		switch {
		case !bodyChanged && genAtChanged:
			violations = append(violations, SpecialistGeneratedAtViolation{
				File:               safeFile,
				Reason:             "frontmatter 'generated_at' changed without any Markdown body change (generated_at is strictly for specialist body updates)",
				BaseGeneratedAt:    safeBaseGenAt,
				CurrentGeneratedAt: safeCurGenAt,
			})
		case bodyChanged && !genAtChanged:
			violations = append(violations, SpecialistGeneratedAtViolation{
				File:               safeFile,
				Reason:             "Markdown body changed without updating frontmatter 'generated_at' (generated_at is strictly for specialist body updates)",
				BaseGeneratedAt:    safeBaseGenAt,
				CurrentGeneratedAt: safeCurGenAt,
			})
		case bodyChanged && genAtChanged:
			if _, parseErr := time.Parse(time.RFC3339, curGenAt); parseErr != nil {
				violations = append(violations, SpecialistGeneratedAtViolation{
					File:               safeFile,
					Reason:             fmt.Sprintf("modified specialist has invalid RFC3339 frontmatter 'generated_at' (%q)", prescreens.TruncateExcerptRunes(safeCurGenAt, 128)),
					BaseGeneratedAt:    safeBaseGenAt,
					CurrentGeneratedAt: safeCurGenAt,
				})
			}
		}
	}

	if len(violations) > 0 {
		first := violations[0]
		detail := prescreens.RedactSecretsInText(fmt.Sprintf(
			"%d specialist generated_at violation(s) (e.g., %s: %s)",
			len(violations), first.File, first.Reason,
		))
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusFail,
			Detail: detail,
		}, violations, nil
	}

	if checkedExisting == 0 {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "no existing repo specialists modified",
		}, []SpecialistGeneratedAtViolation{}, nil
	}
	return checks.CheckResult{
		Name:   "specialist_generated_at",
		Status: checks.StatusPass,
		Detail: "0 specialist generated_at violations",
	}, []SpecialistGeneratedAtViolation{}, nil
}

func checkSpecialistGeneratedAt(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) (checks.CheckResult, []SpecialistGeneratedAtViolation, error) {
	ctx, repoDir, skipRes, err := validateSpecialistGeneratedAtGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if skipRes != nil {
		return *skipRes, []SpecialistGeneratedAtViolation{}, nil
	}

	gctx, changedPaths, gitSkipRes, err := collectBaseDiffGateChangedPaths(root, gitCache, "specialist_generated_at")
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if gitSkipRes != nil {
		return *gitSkipRes, []SpecialistGeneratedAtViolation{}, nil
	}

	return evaluateSpecialistGeneratedAt(
		ctx,
		root,
		gctx.gitToplevel,
		gctx.repoSubpath,
		gctx.effectiveBase,
		gctx.diffBase,
		gctx.caseInsensitive,
		repoDir,
		changedPaths,
		gitCache,
	)
}

type intentTargetKind int

const (
	intentTargetMissing intentTargetKind = iota
	intentTargetFile
	intentTargetDir
)

// statIntentTargetInOpenRoot verifies relPath inside rootHandle one directory
// segment at a time via os.Root, rejecting symlinks, NTFS junctions, and
// non-regular/non-directory nodes.
func statIntentTargetInOpenRoot(rootHandle *os.Root, relPath string) intentTargetKind {
	if rootHandle == nil || relPath == "" {
		return intentTargetMissing
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return intentTargetMissing
		}
	}
	cur := rootHandle
	ownsCur := false
	defer func() {
		if ownsCur && cur != nil {
			_ = cur.Close()
		}
	}()
	for _, seg := range parts[:len(parts)-1] {
		next, ok := testparity.OpenSubdirRoot(cur, seg)
		if ownsCur {
			_ = cur.Close()
			ownsCur = false
		}
		if !ok {
			return intentTargetMissing
		}
		cur = next
		ownsCur = true
	}
	leaf := parts[len(parts)-1]
	linfo, lerr := cur.Lstat(leaf)
	if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
		return intentTargetMissing
	}
	if linfo.Mode().IsRegular() {
		return intentTargetFile
	}
	if linfo.IsDir() {
		if dirRoot, ok := testparity.OpenSubdirRoot(cur, leaf); ok {
			_ = dirRoot.Close()
			return intentTargetDir
		}
	}
	return intentTargetMissing
}

func formatRepoSpecialistsFreshResult(violations []RepoSpecialistFreshnessViolation, checkedCount int) checks.CheckResult {
	if len(violations) > 0 {
		first := violations[0]
		detail := prescreens.RedactSecretsInText(fmt.Sprintf(
			"%d repo specialist freshness/validation violation(s) (e.g., %s [%s]: %s)",
			len(violations), first.File, first.Freshness, first.Reason,
		))
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusFail,
			Detail: detail,
		}
	}
	return checks.CheckResult{
		Name:   "repo_specialists_fresh",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%d repo specialist(s) valid and fresh", checkedCount),
	}
}

func openRepoRoot(root string) (*os.Root, error) {
	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to open repository root %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(openErr.Error()),
			),
			Err: openErr,
		}
	}
	return rootHandle, nil
}

func invalidRepoSpecialistViolation(file, domain, reason string) RepoSpecialistFreshnessViolation {
	return RepoSpecialistFreshnessViolation{
		File:      file,
		Domain:    domain,
		Freshness: string(skills.FreshnessInvalid),
		Reason:    reason,
	}
}

func resolveRepoSpecialistsDirConfig(rawDir string) (repoDir string, dirSegs []string, skipRes *checks.CheckResult, viols []RepoSpecialistFreshnessViolation) {
	rawRepoDir := strings.TrimSpace(rawDir)
	if rawRepoDir == "" {
		return "", nil, &checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.repo_dir is empty)",
		}, nil
	}
	if fsutil.IsAnchoredPath(rawRepoDir) {
		return "", nil, nil, []RepoSpecialistFreshnessViolation{
			invalidRepoSpecialistViolation(
				prescreens.RedactSecretsInText(rawRepoDir),
				"",
				"specialists.repo_dir must be a repository-relative path",
			),
		}
	}
	repoDir = normalizeRepoRelDir(rawRepoDir)
	if repoDir == "" {
		return "", nil, nil, []RepoSpecialistFreshnessViolation{
			invalidRepoSpecialistViolation(
				prescreens.RedactSecretsInText(rawRepoDir),
				"",
				"specialists.repo_dir must resolve to a non-empty repository-relative directory",
			),
		}
	}
	safeRepoDir := prescreens.RedactSecretsInText(repoDir)
	dirSegs = strings.Split(repoDir, "/")
	for _, seg := range dirSegs {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return "", nil, nil, []RepoSpecialistFreshnessViolation{
				invalidRepoSpecialistViolation(safeRepoDir, "", "specialists.repo_dir contains invalid path segment"),
			}
		}
	}
	return repoDir, dirSegs, nil, nil
}

// openVerifiedRepoSpecialistsDir walks every ancestor segment of dirSegs through
// rootHandle, rejecting symlinks, junctions, non-directories, and symlink swaps
// fail-closed. On success the caller owns and must close dirRoot.
func openVerifiedRepoSpecialistsDir(
	rootHandle *os.Root,
	dirSegs []string,
) (dirRoot *os.Root, leafLinfo os.FileInfo, missing bool, viol *RepoSpecialistFreshnessViolation) {
	curRoot := rootHandle
	ownsCur := false
	keepCur := false
	defer func() {
		if ownsCur && !keepCur && curRoot != nil {
			_ = curRoot.Close()
		}
	}()

	curRel := ""
	for i, seg := range dirSegs {
		if curRel == "" {
			curRel = seg
		} else {
			curRel = curRel + "/" + seg
		}
		safeCurRel := prescreens.RedactSecretsInText(curRel)
		linfo, lerr := curRoot.Lstat(seg)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil, nil, true, nil
			}
			v := invalidRepoSpecialistViolation(
				safeCurRel,
				"",
				fmt.Sprintf("unable to inspect specialists.repo_dir: %s", prescreens.RedactSecretsInText(lerr.Error())),
			)
			return nil, nil, false, &v
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			v := invalidRepoSpecialistViolation(safeCurRel, "", "specialists.repo_dir path is a symlink or junction (refused for containment safety)")
			return nil, nil, false, &v
		}
		if !linfo.IsDir() {
			v := invalidRepoSpecialistViolation(safeCurRel, "", "specialists.repo_dir path is not a directory")
			return nil, nil, false, &v
		}
		nextRoot, subErr := curRoot.OpenRoot(seg)
		if subErr != nil {
			v := invalidRepoSpecialistViolation(
				safeCurRel,
				"",
				fmt.Sprintf("unable to open specialists.repo_dir: %s", prescreens.RedactSecretsInText(subErr.Error())),
			)
			return nil, nil, false, &v
		}
		sinfo, statErr := nextRoot.Stat(".")
		if statErr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = nextRoot.Close()
			v := invalidRepoSpecialistViolation(safeCurRel, "", "specialists.repo_dir identity verification failed (possible symlink swap)")
			return nil, nil, false, &v
		}
		if ownsCur {
			_ = curRoot.Close()
		}
		curRoot = nextRoot
		ownsCur = true
		if i == len(dirSegs)-1 {
			leafLinfo = linfo
		}
	}

	keepCur = true
	return curRoot, leafLinfo, false, nil
}

func readRepoSpecialistDirEntries(
	dirRoot *os.Root,
	safeRepoDir string,
	leafLinfo os.FileInfo,
) ([]os.DirEntry, *RepoSpecialistFreshnessViolation) {
	dirFile, dirOpenErr := dirRoot.Open(".")
	if dirOpenErr != nil {
		v := invalidRepoSpecialistViolation(
			safeRepoDir,
			"",
			fmt.Sprintf("unable to open specialists.repo_dir: %s", prescreens.RedactSecretsInText(dirOpenErr.Error())),
		)
		return nil, &v
	}
	dirStat, dirStatErr := dirFile.Stat()
	if dirStatErr != nil || !dirStat.IsDir() || (leafLinfo != nil && !os.SameFile(leafLinfo, dirStat)) {
		_ = dirFile.Close()
		v := invalidRepoSpecialistViolation(safeRepoDir, "", "specialists.repo_dir handle identity verification failed")
		return nil, &v
	}

	entries, readDirErr := dirFile.ReadDir(maxRepoSpecialistDirEntries + 1)
	_ = dirFile.Close()
	if readDirErr != nil && !errors.Is(readDirErr, io.EOF) {
		v := invalidRepoSpecialistViolation(
			safeRepoDir,
			"",
			fmt.Sprintf("unable to read specialists.repo_dir: %s", prescreens.RedactSecretsInText(readDirErr.Error())),
		)
		return nil, &v
	}
	if len(entries) > maxRepoSpecialistDirEntries {
		v := invalidRepoSpecialistViolation(
			safeRepoDir,
			"",
			fmt.Sprintf("specialists.repo_dir exceeds maximum entry limit (%d)", maxRepoSpecialistDirEntries),
		)
		return nil, &v
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	return entries, nil
}

func readVerifiedSpecialistSkill(
	domRoot *os.Root,
	entLinfo os.FileInfo,
	skillRel, safeSkillRel, safeDomain string,
) (string, *RepoSpecialistFreshnessViolation) {
	domStat, domStatErr := domRoot.Stat(".")
	if domStatErr != nil || !domStat.IsDir() || !os.SameFile(entLinfo, domStat) {
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, "specialist directory identity verification failed (possible symlink swap)")
		return "", &v
	}

	sLinfo, sLerr := domRoot.Lstat("SKILL.md")
	if sLerr != nil {
		reason := fmt.Sprintf("unable to inspect SKILL.md: %s", prescreens.RedactSecretsInText(sLerr.Error()))
		if errors.Is(sLerr, os.ErrNotExist) {
			reason = "missing SKILL.md"
		}
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, reason)
		return "", &v
	}
	if fsutil.IsInfoSymlinkOrJunction(sLinfo) {
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, "SKILL.md is a symlink or junction (refused for containment safety)")
		return "", &v
	}
	if !sLinfo.Mode().IsRegular() {
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, "SKILL.md is not a regular file")
		return "", &v
	}

	content, readErr := fsutil.ReadRegularUTF8InOpenRoot(domRoot, "SKILL.md", skillRel, skills.MaxSkillReadBytes)
	if readErr != nil {
		reason := fmt.Sprintf("unable to read SKILL.md safely: %s", prescreens.RedactSecretsInText(readErr.Error()))
		switch {
		case errors.Is(readErr, fsutil.ErrSymlinkOrJunction):
			reason = "SKILL.md is a symlink or junction (refused for containment safety)"
		case errors.Is(readErr, fsutil.ErrNotRegularFile):
			reason = "SKILL.md is not a regular file"
		case errors.Is(readErr, fsutil.ErrInvalidUTF8):
			reason = "SKILL.md is not valid UTF-8"
		default:
			var tooLarge *fsutil.FileTooLargeError
			if errors.As(readErr, &tooLarge) {
				reason = fmt.Sprintf("SKILL.md exceeds maximum size (%d bytes)", skills.MaxSkillReadBytes)
			}
		}
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, reason)
		return "", &v
	}
	return content, nil
}

func evaluateTailoredValidationOutcome(
	valRes *skills.TailoredValidationResult,
	safeSkillRel, safeDomain string,
) (bool, *RepoSpecialistFreshnessViolation) {
	freshOK := valRes.Freshness == skills.FreshnessFresh || valRes.Freshness == skills.FreshnessStaleTTL
	if valRes.OK && freshOK {
		return true, nil
	}

	if !valRes.OK {
		reason := "failed Gate A-E tailored specialist validation"
		if len(valRes.Errors) > 0 {
			firstErr := valRes.Errors[0]
			safeErrMsg := prescreens.RedactSecretsInText(firstErr.Message)
			reason = fmt.Sprintf("[%s] %s", firstErr.Code, safeErrMsg)
			if len(valRes.Errors) > 1 {
				reason = fmt.Sprintf("%s (+%d more validation error(s))", reason, len(valRes.Errors)-1)
			}
		}
		if valRes.Freshness == skills.FreshnessStaleVersion || valRes.Freshness == skills.FreshnessStaleFingerprint {
			reason = fmt.Sprintf("%s; freshness=%s (run 'stewardkit skills sync-metadata' after fixing)", reason, valRes.Freshness)
		}
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, prescreens.RedactSecretsInText(reason))
		return false, &v
	}

	// Valid Gate A-E structure, but stale_version or stale_fingerprint.
	freshnessStr := string(valRes.Freshness)
	warnMsg := fmt.Sprintf("specialist frontmatter is %s", freshnessStr)
	for _, w := range valRes.Warnings {
		if w.Code == freshnessStr && strings.TrimSpace(w.Message) != "" {
			warnMsg = w.Message
			break
		}
	}
	safeWarnMsg := prescreens.RedactSecretsInText(warnMsg)
	reason := fmt.Sprintf("%s \u2014 run 'stewardkit skills sync-metadata' to refresh frontmatter", safeWarnMsg)
	v := RepoSpecialistFreshnessViolation{
		File:      safeSkillRel,
		Domain:    safeDomain,
		Freshness: freshnessStr,
		Reason:    prescreens.RedactSecretsInText(reason),
	}
	return false, &v
}

func validateRepoSpecialistEntry(
	ctx context.Context,
	dirRoot *os.Root,
	repoDir string,
	entry os.DirEntry,
	cfg *config.Config,
	pkt *skills.RepoContextPacket,
) (bool, *RepoSpecialistFreshnessViolation, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	name := entry.Name()
	entryRel := repoDir + "/" + name
	safeEntryRel := prescreens.RedactSecretsInText(entryRel)

	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		v := invalidRepoSpecialistViolation(safeEntryRel, "", "invalid specialist directory entry name")
		return false, &v, nil
	}

	entLinfo, entLerr := dirRoot.Lstat(name)
	if entLerr != nil {
		v := invalidRepoSpecialistViolation(
			safeEntryRel,
			"",
			fmt.Sprintf("unable to inspect specialist entry: %s", prescreens.RedactSecretsInText(entLerr.Error())),
		)
		return false, &v, nil
	}
	if fsutil.IsInfoSymlinkOrJunction(entLinfo) {
		v := invalidRepoSpecialistViolation(safeEntryRel, "", "specialist entry is a symlink or junction (refused for containment safety)")
		return false, &v, nil
	}
	if !entLinfo.IsDir() {
		v := invalidRepoSpecialistViolation(safeEntryRel, "", "unexpected non-directory entry inside specialists.repo_dir")
		return false, &v, nil
	}

	slug, slugErr := skills.ValidateDomainSlug(name)
	if slugErr != nil || slug != name {
		reason := "invalid specialist domain slug: directory name must match canonical domain slug exactly (no leading/trailing whitespace)"
		if slugErr != nil {
			reason = fmt.Sprintf("invalid specialist domain slug: %s", prescreens.RedactSecretsInText(slugErr.Error()))
		}
		v := invalidRepoSpecialistViolation(safeEntryRel, "", reason)
		return false, &v, nil
	}

	safeDomain := prescreens.RedactSecretsInText(slug)
	skillRel := entryRel + "/SKILL.md"
	safeSkillRel := prescreens.RedactSecretsInText(skillRel)

	domRoot, domOpenErr := dirRoot.OpenRoot(name)
	if domOpenErr != nil {
		v := invalidRepoSpecialistViolation(
			safeSkillRel,
			safeDomain,
			fmt.Sprintf("unable to open specialist directory: %s", prescreens.RedactSecretsInText(domOpenErr.Error())),
		)
		return false, &v, nil
	}
	defer domRoot.Close()

	content, readViol := readVerifiedSpecialistSkill(domRoot, entLinfo, skillRel, safeSkillRel, safeDomain)
	if readViol != nil {
		return false, readViol, nil
	}

	valRes, valErr := skills.ValidateTailoredSkillContent(ctx, skillRel, content, skills.ValidateTailoredOptions{
		Domain:  slug,
		Config:  cfg,
		Context: pkt,
	})
	if valErr != nil {
		if ctx.Err() != nil {
			return false, nil, ctx.Err()
		}
		v := invalidRepoSpecialistViolation(safeSkillRel, safeDomain, prescreens.RedactSecretsInText(valErr.Error()))
		return false, &v, nil
	}

	valid, valViol := evaluateTailoredValidationOutcome(valRes, safeSkillRel, safeDomain)
	return valid, valViol, nil
}

type stagedSpecialistCandidate struct {
	gitPath string
	relPath string
	domain  string
}

func classifyStagedSpecialists(
	gitPaths []string,
	repoDir string,
	gitCache *gitContextCache,
	gctx *gitCheckContext,
) (candidates []stagedSpecialistCandidate, violations []RepoSpecialistFreshnessViolation) {
	safeRepoDir := prescreens.RedactSecretsInText(repoDir)
	violations = make([]RepoSpecialistFreshnessViolation, 0)
	matchedEntries := 0
	for _, gp := range gitPaths {
		rel, inside := prescreens.ToRepoRel(gp, gctx.repoSubpath, gctx.caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		isExactRepoDir := matchRelPathExact(rel, repoDir, gctx.caseInsensitive)
		var suffixSegs []string
		if !isExactRepoDir {
			var under bool
			suffixSegs, under = stripRelPathPrefixSegs(rel, repoDir, gctx.caseInsensitive)
			if !under || len(suffixSegs) == 0 {
				continue
			}
		}
		matchedEntries++
		if matchedEntries > maxRepoSpecialistDirEntries {
			limitViol := invalidRepoSpecialistViolation(
				safeRepoDir,
				"",
				fmt.Sprintf("specialists.repo_dir exceeds maximum entry limit (%d)", maxRepoSpecialistDirEntries),
			)
			return nil, []RepoSpecialistFreshnessViolation{limitViol}
		}
		safeRel := prescreens.RedactSecretsInText(rel)
		idxEntry := gitCache.stagedIndexOIDs[gp]
		if isExactRepoDir {
			reason := "specialists.repo_dir is not a directory in staged index"
			if idxEntry.isLink {
				reason = "specialists.repo_dir is a symlink (mode 120000) in staged index"
			} else if idxEntry.nonReg {
				reason = fmt.Sprintf("specialists.repo_dir has non-regular git mode %s in staged index", idxEntry.mode)
			}
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", reason))
			continue
		}
		if idxEntry.isLink {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", "staged specialist entry is a symlink (mode 120000, refused for containment safety)"))
			continue
		}
		if idxEntry.nonReg {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", fmt.Sprintf("staged specialist entry has non-regular git mode %s", idxEntry.mode)))
			continue
		}
		if len(suffixSegs) == 1 {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", "unexpected non-directory entry inside specialists.repo_dir"))
			continue
		}
		if len(suffixSegs) != 2 || suffixSegs[1] != "SKILL.md" {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", "unexpected file or nesting inside specialists.repo_dir (only <domain>/SKILL.md is allowed)"))
			continue
		}
		rawDomain := suffixSegs[0]
		slug, slugErr := skills.ValidateDomainSlug(rawDomain)
		if slugErr != nil || slug != rawDomain {
			reason := "invalid specialist domain slug: directory name must match canonical domain slug exactly"
			if slugErr != nil {
				reason = fmt.Sprintf("invalid specialist domain slug: %s", prescreens.RedactSecretsInText(slugErr.Error()))
			}
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", reason))
			continue
		}
		candidates = append(candidates, stagedSpecialistCandidate{
			gitPath: gp,
			relPath: rel,
			domain:  slug,
		})
	}
	return candidates, violations
}

func checkRepoSpecialistsFreshStaged(
	ctx context.Context,
	root, repoDir string,
	cfg *config.Config,
	gitCache *gitContextCache,
	gctx *gitCheckContext,
) (checks.CheckResult, []RepoSpecialistFreshnessViolation, error) {
	gitPrefix := repoDir
	if gctx.repoSubpath != "" {
		gitPrefix = gctx.repoSubpath + "/" + repoDir
	}
	gitPaths, err := gitCache.listStagedPrefixEntries(gctx, gitPrefix)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	candidates, violations := classifyStagedSpecialists(gitPaths, repoDir, gitCache, gctx)
	if len(candidates) == 0 && len(violations) == 0 {
		res := checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "no repo specialists present",
		}
		return res, []RepoSpecialistFreshnessViolation{}, nil
	}
	if len(candidates) == 0 {
		return formatRepoSpecialistsFreshResult(violations, 0), violations, nil
	}

	candGitPaths := make([]string, len(candidates))
	for i, c := range candidates {
		candGitPaths[i] = c.gitPath
	}
	blobs, batchErr := gitCache.readStagedBlobs(gctx, candGitPaths, skills.MaxSkillReadBytes)
	if batchErr != nil {
		return checks.CheckResult{}, nil, batchErr
	}

	pkt, ctxErr := skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
	if ctxErr != nil {
		if ctx.Err() != nil {
			return checks.CheckResult{}, nil, ctx.Err()
		}
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to inspect live repository context for repo_specialists_fresh: %s",
				prescreens.RedactSecretsInText(ctxErr.Error()),
			),
			Err: ctxErr,
		}
	}

	checkedCount := 0
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return checks.CheckResult{}, nil, err
		}
		safeSkillRel := prescreens.RedactSecretsInText(cand.relPath)
		safeDomain := prescreens.RedactSecretsInText(cand.domain)
		blob := blobs[cand.gitPath]
		if blob.err != nil {
			violations = append(violations, invalidRepoSpecialistViolation(safeSkillRel, safeDomain, prescreens.RedactSecretsInText(blob.err.Error())))
			continue
		}
		if !blob.found {
			violations = append(violations, invalidRepoSpecialistViolation(safeSkillRel, safeDomain, "staged SKILL.md blob missing from git index"))
			continue
		}
		valRes, valErr := skills.ValidateTailoredSkillContent(ctx, cand.relPath, blob.content, skills.ValidateTailoredOptions{
			Domain:  cand.domain,
			Config:  cfg,
			Context: pkt,
		})
		if valErr != nil {
			if ctx.Err() != nil {
				return checks.CheckResult{}, nil, ctx.Err()
			}
			violations = append(violations, invalidRepoSpecialistViolation(safeSkillRel, safeDomain, prescreens.RedactSecretsInText(valErr.Error())))
			continue
		}
		valid, valViol := evaluateTailoredValidationOutcome(valRes, safeSkillRel, safeDomain)
		if valid {
			checkedCount++
		}
		if valViol != nil {
			violations = append(violations, *valViol)
		}
	}
	return formatRepoSpecialistsFreshResult(violations, checkedCount), violations, nil
}

func checkRepoSpecialistsFresh(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) (checks.CheckResult, []RepoSpecialistFreshnessViolation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return checks.CheckResult{}, nil, err
	}
	ctx, skipRes, err := validateProjectModeBarGate(ctx, cfg, "repo_specialists_fresh")
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if skipRes != nil {
		return *skipRes, []RepoSpecialistFreshnessViolation{}, nil
	}
	if cfg.Specialists.Storage != string(skills.TailoredStorageRepo) {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.storage is not repo)",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}

	repoDir, dirSegs, dirSkipRes, cfgViols := resolveRepoSpecialistsDirConfig(cfg.Specialists.RepoDir)
	if dirSkipRes != nil {
		return *dirSkipRes, []RepoSpecialistFreshnessViolation{}, nil
	}
	if len(cfgViols) > 0 {
		return formatRepoSpecialistsFreshResult(cfgViols, 0), cfgViols, nil
	}

	if gitCache != nil && gitCache.stagedOnly {
		gctx, gerr := gitCache.get()
		if gerr != nil {
			return checks.CheckResult{}, nil, gerr
		}
		if gctx != nil && gctx.inGitRepo && gctx.toplevelResolveErr == nil {
			return checkRepoSpecialistsFreshStaged(ctx, root, repoDir, cfg, gitCache, gctx)
		}
	}

	rootHandle, openErr := openRepoRoot(root)
	if openErr != nil {
		return checks.CheckResult{}, nil, openErr
	}
	defer rootHandle.Close()

	dirRoot, leafLinfo, missing, walkViol := openVerifiedRepoSpecialistsDir(rootHandle, dirSegs)
	if missing {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "no repo specialists directory present",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}
	if walkViol != nil {
		viols := []RepoSpecialistFreshnessViolation{*walkViol}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}
	defer dirRoot.Close()

	safeRepoDir := prescreens.RedactSecretsInText(repoDir)
	entries, readViol := readRepoSpecialistDirEntries(dirRoot, safeRepoDir, leafLinfo)
	if readViol != nil {
		viols := []RepoSpecialistFreshnessViolation{*readViol}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}
	if len(entries) == 0 {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "no repo specialists present",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}

	// Build live repository context ONCE and reuse across all repo specialists.
	pkt, ctxErr := skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
	if ctxErr != nil {
		if ctx.Err() != nil {
			return checks.CheckResult{}, nil, ctx.Err()
		}
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to inspect live repository context for repo_specialists_fresh: %s",
				prescreens.RedactSecretsInText(ctxErr.Error()),
			),
			Err: ctxErr,
		}
	}

	violations := make([]RepoSpecialistFreshnessViolation, 0)
	checkedCount := 0
	for _, entry := range entries {
		valid, viol, entryErr := validateRepoSpecialistEntry(ctx, dirRoot, repoDir, entry, cfg, pkt)
		if entryErr != nil {
			return checks.CheckResult{}, nil, entryErr
		}
		if valid {
			checkedCount++
		}
		if viol != nil {
			violations = append(violations, *viol)
		}
	}

	return formatRepoSpecialistsFreshResult(violations, checkedCount), violations, nil
}

func sameRelPath(a, b string, caseInsensitive bool) bool {
	if caseInsensitive {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func matchRelPathExact(relPath, target string, caseInsensitive bool) bool {
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" || target == "" {
		return false
	}
	return sameRelPath(norm, target, caseInsensitive)
}

func matchRelPathOrDescendant(relPath, target string, caseInsensitive bool) bool {
	norm := relPath
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.Trim(norm, "/")
	if norm == "" || target == "" {
		return false
	}
	pathSegs := strings.Split(norm, "/")
	targetSegs := strings.Split(target, "/")
	if len(pathSegs) < len(targetSegs) {
		return false
	}
	for i, tseg := range targetSegs {
		if !sameRelPath(pathSegs[i], tseg, caseInsensitive) {
			return false
		}
	}
	return true
}

func changedPathsContain(changedPaths map[string]bool, target string, caseInsensitive bool) bool {
	for rel := range changedPaths {
		if matchRelPathExact(rel, target, caseInsensitive) {
			return true
		}
	}
	return false
}

func changedPathsContainOrDescendant(changedPaths map[string]bool, target string, caseInsensitive bool) bool {
	for rel := range changedPaths {
		if matchRelPathOrDescendant(rel, target, caseInsensitive) {
			return true
		}
	}
	return false
}

type intentPropTarget struct {
	path  string
	isDir bool
}

func changedPathsContainTarget(
	changedPaths map[string]bool,
	target intentPropTarget,
	intentPath string,
	caseInsensitive bool,
) bool {
	if !target.isDir {
		return changedPathsContain(changedPaths, target.path, caseInsensitive)
	}
	targetEnclosesIntent := matchRelPathOrDescendant(intentPath, target.path, caseInsensitive)
	for rel := range changedPaths {
		if !matchRelPathOrDescendant(rel, target.path, caseInsensitive) {
			continue
		}
		if targetEnclosesIntent && matchRelPathOrDescendant(rel, intentPath, caseInsensitive) {
			continue
		}
		return true
	}
	return false
}

func checkIntentPropagationFromPaths(
	root string,
	cfg *config.Config,
	changedPaths map[string]bool,
	caseInsensitive bool,
) (checks.CheckResult, error) {
	_, intentPath, skipRes, err := validateIntentPropagationGate(nil, cfg)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if skipRes != nil {
		return *skipRes, nil
	}

	if !changedPathsContainOrDescendant(changedPaths, intentPath, caseInsensitive) {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "docs.intent not modified",
		}, nil
	}

	rootHandle, openErr := openRepoRoot(root)
	if openErr != nil {
		return checks.CheckResult{}, openErr
	}
	defer rootHandle.Close()

	existingTargets := make([]intentPropTarget, 0, 2)
	if !sameRelPath("README.md", intentPath, caseInsensitive) &&
		!matchRelPathOrDescendant("README.md", intentPath, caseInsensitive) {
		if statIntentTargetInOpenRoot(rootHandle, "README.md") == intentTargetFile {
			existingTargets = append(existingTargets, intentPropTarget{path: "README.md", isDir: false})
		}
	}
	rawHow := strings.TrimSpace(cfg.Docs.HowItWorks)
	if rawHow != "" && !fsutil.IsAnchoredPath(rawHow) {
		howPath := normalizeRepoRelDir(rawHow)
		if howPath != "" &&
			!sameRelPath(howPath, intentPath, caseInsensitive) &&
			!sameRelPath(howPath, "README.md", caseInsensitive) {
			switch statIntentTargetInOpenRoot(rootHandle, howPath) {
			case intentTargetFile:
				existingTargets = append(existingTargets, intentPropTarget{path: howPath, isDir: false})
			case intentTargetDir:
				existingTargets = append(existingTargets, intentPropTarget{path: howPath, isDir: true})
			}
		}
	}

	if len(existingTargets) == 0 {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "docs.intent modified (no README.md or docs.how_it_works target in repo)",
		}, nil
	}

	updated := make([]string, 0, len(existingTargets))
	missing := make([]string, 0, len(existingTargets))
	for _, target := range existingTargets {
		safeTarget := prescreens.RedactSecretsInText(target.path)
		if changedPathsContainTarget(changedPaths, target, intentPath, caseInsensitive) {
			updated = append(updated, safeTarget)
		} else {
			missing = append(missing, safeTarget)
		}
	}

	if len(updated) == 0 {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("docs.intent modified without updating %s in the same diff", strings.Join(missing, " or ")),
		}, nil
	}
	if len(missing) > 0 {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf(
				"docs.intent modified; %s updated \u2014 verify %s does not also require same-turn propagation",
				strings.Join(updated, ", "),
				strings.Join(missing, ", "),
			),
		}, nil
	}
	return checks.CheckResult{
		Name:   "intent_propagation",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("docs.intent propagated to %s", strings.Join(updated, ", ")),
	}, nil
}

func checkIntentPropagation(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) (checks.CheckResult, error) {
	_, _, skipRes, err := validateIntentPropagationGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if skipRes != nil {
		return *skipRes, nil
	}

	gctx, changedPaths, gitSkipRes, err := collectBaseDiffGateChangedPaths(root, gitCache, "intent_propagation")
	if err != nil {
		return checks.CheckResult{}, err
	}
	if gitSkipRes != nil {
		return *gitSkipRes, nil
	}

	return checkIntentPropagationFromPaths(root, cfg, changedPaths, gctx.caseInsensitive)
}

func isTestsDocMarkdownFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".md") && lower != "readme.md"
}

func collectTestsDocRelFiles(containedPath, repoRoot string) ([]string, error) {
	return collectContainedMarkdownRelFiles(containedPath, repoRoot, isTestsDocMarkdownFile)
}

func splitMarkdownLines(content string) []string {
	if content == "" {
		return nil
	}
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	return strings.Split(norm, "\n")
}

func scanTestsDocRelFilesForFigures(
	root string,
	relFiles []string,
	allowISODates bool,
) ([]FigureViolation, []string) {
	violations := []FigureViolation{}
	parseErrors := []string{}

	for _, relFile := range relFiles {
		redactedFile := prescreens.RedactSecretsInText(relFile)
		content, readErr := fsutil.ReadRegularUTF8InRoot(root, relFile, testparsers.MaxParserReadBytes)
		if readErr != nil {
			redactedErr := prescreens.RedactSecretsInText(readErr.Error())
			if errors.Is(readErr, fsutil.ErrInvalidUTF8) {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to decode UTF-8: %s", redactedFile, redactedErr))
			} else {
				parseErrors = append(parseErrors, fmt.Sprintf("%s: unable to read file: %s", redactedFile, redactedErr))
			}
			continue
		}

		remaining := maxFigureViolations - len(violations)
		if remaining <= 0 {
			return violations, parseErrors
		}
		found := scanMarkdownLinesForFigures(
			redactedFile,
			splitMarkdownLines(content),
			allowISODates,
			false,
			nil,
			remaining,
		)
		violations = append(violations, found...)
		if len(violations) >= maxFigureViolations {
			return violations, parseErrors
		}
	}

	return violations, parseErrors
}

func scanContainedTestsDocForFigures(
	root string,
	contained string,
	allowISODates bool,
) ([]FigureViolation, []string) {
	relFiles, collectErr := collectTestsDocRelFiles(contained, root)
	if collectErr != nil {
		return []FigureViolation{}, []string{prescreens.RedactSecretsInText(collectErr.Error())}
	}
	return scanTestsDocRelFilesForFigures(root, relFiles, allowISODates)
}

// ScanTestsDocForFigures scans docs.tests (file or directory) inside repoRoot
// for concrete test figures leaked into prose. Rejects symlinks, junctions, and
// paths escaping repoRoot.
func ScanTestsDocForFigures(repoRoot, docsTestsPath string, allowISODates bool) ([]FigureViolation, []string) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	root, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}

	expandedDoc, err := config.ExpandUser(docsTestsPath)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	docTarget := expandedDoc
	if !fsutil.IsAnchoredPath(docsTestsPath) && !fsutil.IsAnchoredPath(expandedDoc) {
		docTarget = fsutil.JoinPreservingRaw(root, expandedDoc)
	}

	contained, err := fsutil.EnsureContained(root, docTarget)
	if err != nil {
		return []FigureViolation{}, []string{err.Error()}
	}
	return scanContainedTestsDocForFigures(root, contained, allowISODates)
}

func checkDocReadersGate(
	root string,
	cfg *config.Config,
	parseErrors *[]string,
) (checks.CheckResult, []testparsers.DocReaderFinding) {
	if !cfg.Tests.CheckDocReaders {
		return checks.CheckResult{
			Name:   "doc_readers",
			Status: checks.StatusPass,
			Detail: "disabled by config (tests.check_doc_readers = false)",
		}, []testparsers.DocReaderFinding{}
	}

	findings, docParseErrors, err := testparity.FindDocReaderTests(root, testparity.FindDocReadersOptions{
		TestRoots:          cfg.Tests.Roots,
		IgnoreGlobs:        cfg.Tests.IgnoreGlobs,
		CollectParseErrors: true,
	})
	if err != nil {
		docParseErrors = append(docParseErrors, err.Error())
	}
	*parseErrors = append(*parseErrors, docParseErrors...)

	if len(findings) > 0 || len(docParseErrors) > 0 {
		var parts []string
		if len(findings) > 0 {
			first := findings[0]
			parts = append(parts, fmt.Sprintf(
				"%d doc-reader violation(s) (e.g., %s:%d [%s] reads %s)",
				len(findings), first.File, first.Line, first.Language, first.DocRef,
			))
		}
		if len(docParseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("%d parse error(s)", len(docParseErrors)))
		}
		if findings == nil {
			findings = []testparsers.DocReaderFinding{}
		}
		return checks.CheckResult{
			Name:   "doc_readers",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, "; "),
		}, findings
	}

	return checks.CheckResult{
		Name:   "doc_readers",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 doc-reader violations across %d supported languages", len(testparsers.AllLanguageAdapters)),
	}, []testparsers.DocReaderFinding{}
}

func checkNoTestFiguresGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
	parseErrors *[]string,
) (checks.CheckResult, []FigureViolation) {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no docs.tests)",
		}, []FigureViolation{}
	}
	if !cfg.Bar.NoTestFiguresInDocs {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusPass,
			Detail: "disabled by config (bar.no_test_figures_in_docs = false)",
		}, []FigureViolation{}
	}

	docsTests := cfg.Docs.Tests
	expandedDoc, err := config.ExpandUser(docsTests)
	if err != nil {
		*parseErrors = append(*parseErrors, err.Error())
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}, []FigureViolation{}
	}
	docTarget := expandedDoc
	if !fsutil.IsAnchoredPath(docsTests) && !fsutil.IsAnchoredPath(expandedDoc) {
		docTarget = fsutil.JoinPreservingRaw(root, expandedDoc)
	}

	contained, err := fsutil.EnsureContained(root, docTarget)
	if err != nil {
		*parseErrors = append(*parseErrors, err.Error())
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}, []FigureViolation{}
	}

	violations := []FigureViolation{}
	figParseErrors := []string{}
	testsDocPresent := false
	usedStaged, stagedPresent, stagedViols, stagedErrs := scanStagedTestsDocForFigures(root, contained, cfg.Bar.RealCasesOnly, gitCache)
	if usedStaged {
		testsDocPresent = stagedPresent
		violations = append(violations, stagedViols...)
		figParseErrors = append(figParseErrors, stagedErrs...)
	} else {
		relFiles, collectErr := collectTestsDocRelFiles(contained, root)
		if collectErr != nil {
			figParseErrors = append(figParseErrors, prescreens.RedactSecretsInText(collectErr.Error()))
		} else if len(relFiles) > 0 {
			testsDocPresent = true
			docViols, docErrs := scanTestsDocRelFilesForFigures(root, relFiles, cfg.Bar.RealCasesOnly)
			violations = append(violations, docViols...)
			figParseErrors = append(figParseErrors, docErrs...)
		} else {
			info, statErr := os.Lstat(contained)
			testsDocPresent = statErr == nil && info.IsDir()
		}
	}

	diffViolCount := 0
	if gitCache != nil && len(violations) < maxFigureViolations {
		diffViols, diffErrs, diffErr := scanDiffMarkdownForFiguresWithCache(
			ctx,
			root,
			cfg,
			gitCache,
			maxFigureViolations-len(violations),
		)
		if diffErr != nil {
			figParseErrors = append(figParseErrors, prescreens.RedactSecretsInText(diffErr.Error()))
		} else {
			diffViolCount = len(diffViols)
			violations = append(violations, diffViols...)
			figParseErrors = append(figParseErrors, diffErrs...)
		}
	}

	*parseErrors = append(*parseErrors, figParseErrors...)

	if len(violations) > 0 || len(figParseErrors) > 0 {
		var parts []string
		if len(violations) > 0 {
			first := violations[0]
			scopeLabel := docsTests
			if diffViolCount > 0 && (!testsDocPresent || diffViolCount == len(violations)) {
				scopeLabel = "docs"
			}
			parts = append(parts, fmt.Sprintf(
				"%d concrete test figure(s) in %s (e.g., %s:%d %s: %s)",
				len(violations), scopeLabel, first.File, first.Line, first.Reason, PythonReprString(first.Match),
			))
		}
		if len(figParseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("%d parse error(s)", len(figParseErrors)))
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, "; "),
		}, violations
	}

	if !testsDocPresent {
		if !cfg.Bar.RequireTestsDocParity {
			return checks.CheckResult{
				Name:   "no_test_figures_in_docs",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("skipped (%s not present; bar.require_tests_doc_parity = false)", docsTests),
			}, []FigureViolation{}
		}
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%s not found", docsTests),
		}, []FigureViolation{}
	}

	return checks.CheckResult{
		Name:   "no_test_figures_in_docs",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 concrete test figures in %s", docsTests),
	}, []FigureViolation{}
}

func partitionDiffPathsZ(raw, repoSubpath string, exemptPatterns []string, caseInsensitive bool) (reviewableRel, exemptGit []string) {
	return skills.PartitionDiffNameStatusZ(raw, repoSubpath, exemptPatterns, caseInsensitive, false)
}

type porcelainPathEntry struct {
	rel     string
	gitPath string
}

func parsePorcelainUntrackedZ(raw, repoSubpath string, caseInsensitive bool) []porcelainPathEntry {
	var untracked []porcelainPathEntry
	forEachPorcelainZEntry(raw, func(xy, gitPath, _ string, _ bool) {
		if xy != "??" {
			return
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." {
			untracked = append(untracked, porcelainPathEntry{rel: rel, gitPath: gitPath})
		}
	})
	return untracked
}

func collectNonExemptPorcelainPathsZ(
	raw, repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
	selectPaths func(xy, destGit, srcGit string, hasSrc bool, emit func(gitPath string)),
) []porcelainPathEntry {
	var out []porcelainPathEntry
	seenGit := make(map[string]bool)
	emit := func(gitPath string) {
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." {
			return
		}
		if prescreens.IsPathExempt(rel, exemptPatterns) {
			return
		}
		if !seenGit[gitPath] {
			seenGit[gitPath] = true
			out = append(out, porcelainPathEntry{rel: rel, gitPath: gitPath})
		}
	}
	forEachPorcelainZEntry(raw, func(xy, destGit, srcGit string, hasSrc bool) {
		selectPaths(xy, destGit, srcGit, hasSrc, emit)
	})
	return out
}

// parsePorcelainDivergentZ extracts non-exempt tracked paths where the working
// tree (Y) diverges from the index (y != ' ', including " M", " D", " T",
// unborn " A", "AD", "MM", "MD", "AM", "RM", "RD"), while skipping untracked
// ("??"), ignored ("!!"), and non-divergent staged entries (y == ' ', e.g.,
// "A ", "M ") so normal staged files are never double-diffed.
func parsePorcelainDivergentZ(
	raw, repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
) []porcelainPathEntry {
	return collectNonExemptPorcelainPathsZ(raw, repoSubpath, exemptPatterns, caseInsensitive, func(xy, gitPath, _ string, _ bool, emit func(string)) {
		x, y := xy[0], xy[1]
		if x == '?' || x == '!' || y == ' ' {
			return
		}
		emit(gitPath)
	})
}

// parsePorcelainHeadDivergentZ extracts non-exempt paths where the index (X)
// diverges from HEAD (x != ' ', excluding untracked "??", ignored "!!", and
// non-unmerged staged adds "A "/"AM"/"AD"/"AT" which do not exist in HEAD).
// For renames and copies ("R"/"C"), both destination and source paths are
// considered so staged renames to exempt paths or overwrites of committed files
// still surface committed diffBase..HEAD content.
func parsePorcelainHeadDivergentZ(
	raw, repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
) []porcelainPathEntry {
	return collectNonExemptPorcelainPathsZ(raw, repoSubpath, exemptPatterns, caseInsensitive, func(xy, destGit, srcGit string, hasSrc bool, emit func(string)) {
		x, y := xy[0], xy[1]
		if x == ' ' || x == '?' || x == '!' {
			return
		}
		if x == 'A' && y != 'U' && y != 'A' {
			return
		}
		emit(destGit)
		if hasSrc && srcGit != "" {
			emit(srcGit)
		}
	})
}

func escapeSyntheticDiffPath(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	p = strings.ReplaceAll(p, "\n", `\n`)
	p = strings.ReplaceAll(p, "\r", `\r`)
	p = strings.ReplaceAll(p, "\t", `\t`)
	return p
}

func synthesizeUntrackedDiff(root string, untracked []porcelainPathEntry, exemptPatterns []string) (string, []string) {
	var chunks strings.Builder
	var addedRelPaths []string
	var totalBytes int64

	for _, item := range untracked {
		if prescreens.IsPathExempt(item.rel, exemptPatterns) {
			continue
		}
		if len(addedRelPaths) >= maxUntrackedDiffFiles {
			break
		}
		addedRelPaths = append(addedRelPaths, item.rel)
		if totalBytes >= maxUntrackedTotalBytes {
			continue
		}
		remaining := maxUntrackedTotalBytes - totalBytes
		readCap := int64(maxUntrackedFileBytes)
		if remaining < readCap {
			readCap = remaining
		}
		text, err := fsutil.ReadRegularUTF8InRoot(root, item.rel, readCap)
		if err != nil {
			continue
		}
		if strings.ContainsRune(text, 0) {
			continue
		}
		totalBytes += int64(len(text))
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) == 0 {
			continue
		}
		safeGitPath := escapeSyntheticDiffPath(item.gitPath)
		safeRelPath := escapeSyntheticDiffPath(item.rel)
		if len(exemptPatterns) > 0 && prescreens.IsPathExempt(safeRelPath, exemptPatterns) {
			safeGitPath = safeGitPath + "#untracked"
		}
		fmt.Fprintf(
			&chunks,
			"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
			safeGitPath, safeGitPath, safeGitPath, len(lines),
		)
		for _, ln := range lines {
			chunks.WriteByte('+')
			chunks.WriteString(ln)
			chunks.WriteByte('\n')
		}
	}

	return chunks.String(), addedRelPaths
}

type gitPrescreenInputs struct {
	diffText        string
	changedPaths    []string
	repoSubpath     string
	exemptPatterns  []string
	caseInsensitive bool
}

func gitCmdBudgetBytes() int {
	if runtime.GOOS == "windows" {
		return windowsGitCmdBudgetBytes
	}
	return unixGitCmdBudgetBytes
}

func estimateCmdBytes(dir string, args []string) int {
	total := 16 + len(dir)
	for _, a := range args {
		total += len(a) + 4
	}
	return total
}

// appendBoundedExcludePathspecs appends as many `:(exclude,literal)<p>` pathspecs
// as fit within budgetBytes; any omitted exempt paths remain safely post-filtered
// by prescreens' exemptPatterns check.
func appendBoundedExcludePathspecs(dir string, baseArgs, exemptGit []string, budgetBytes int) []string {
	args := make([]string, len(baseArgs), len(baseArgs)+len(exemptGit))
	copy(args, baseArgs)
	used := estimateCmdBytes(dir, baseArgs)
	for _, p := range exemptGit {
		spec := ":(exclude,literal)" + p
		cost := len(spec) + 4
		if used+cost > budgetBytes {
			break
		}
		args = append(args, spec)
		used += cost
	}
	return args
}

// chunkLiteralPathspecs splits literal pathspecs into batches whose estimated
// command-line length fits within budgetBytes (always emitting at least one
// pathspec per batch so progress is guaranteed). When caseInsensitive is true,
// uses `:(icase,literal)` so Git matches paths case-insensitively under
// core.ignorecase = true.
func chunkLiteralPathspecs(dir string, baseArgs, gitPaths []string, caseInsensitive bool, budgetBytes int) [][]string {
	if len(gitPaths) == 0 {
		return nil
	}
	prefix := ":(literal)"
	if caseInsensitive {
		prefix = ":(icase,literal)"
	}
	baseUsed := estimateCmdBytes(dir, baseArgs)
	var batches [][]string
	var cur []string
	used := baseUsed
	for _, p := range gitPaths {
		spec := prefix + p
		cost := len(spec) + 4
		if len(cur) > 0 && used+cost > budgetBytes {
			batches = append(batches, cur)
			cur = nil
			used = baseUsed
		}
		cur = append(cur, spec)
		used += cost
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// diffChunkAccumulator appends unified-diff chunks in O(total bytes) amortized
// time while avoiding an extra copy for single-chunk diffs. Non-empty chunks
// are separated by '\n' whenever the preceding chunk did not end with '\n'.
type diffChunkAccumulator struct {
	first      string
	buf        strings.Builder
	usingBuf   bool
	endsWithNL bool
}

func (a *diffChunkAccumulator) Append(chunk string) {
	if chunk == "" {
		return
	}
	if !a.usingBuf {
		if a.first == "" {
			a.first = chunk
			a.endsWithNL = chunk[len(chunk)-1] == '\n'
			return
		}
		a.buf.Grow(len(a.first) + len(chunk) + 1)
		a.buf.WriteString(a.first)
		a.first = ""
		a.usingBuf = true
	}
	if !a.endsWithNL {
		a.buf.WriteByte('\n')
	}
	a.buf.WriteString(chunk)
	a.endsWithNL = chunk[len(chunk)-1] == '\n'
}

func (a *diffChunkAccumulator) String() string {
	if a.usingBuf {
		return a.buf.String()
	}
	return a.first
}

func collectGitPrescreenInputs(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitCache *gitContextCache,
) (*gitPrescreenInputs, error) {
	gctx, err := gitCache.get()
	if err != nil {
		return nil, err
	}
	if !gctx.inGitRepo || gctx.toplevelResolveErr != nil {
		return nil, nil
	}

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)

	var diffTargetArgs []string
	primaryDiffBase := ""
	if gitCache.stagedOnly || gctx.headSHA == "" {
		diffTargetArgs = []string{"--cached"}
	} else if gctx.diffBase != "" {
		primaryDiffBase = gctx.diffBase
		diffTargetArgs = []string{gctx.diffBase}
	} else {
		primaryDiffBase = gctx.headSHA
		diffTargetArgs = []string{gctx.headSHA}
	}

	nsArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
	}
	nsArgs = append(nsArgs, diffTargetArgs...)
	nsArgs = append(nsArgs, "--", gctx.scope)
	nsRes, nsErr := gitutil.RunGit(ctx, gctx.gitToplevel, nsArgs...)
	if nsErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to list git diff paths for prescreens: %s", prescreens.FormatGitErrDetail(nsErr, nsRes.Stderr)),
			Err: nsErr,
		}
	}
	reviewableRel, exemptGit := partitionDiffPathsZ(nsRes.Stdout, gctx.repoSubpath, exemptPatterns, gctx.caseInsensitive)

	cmdBudget := gitCmdBudgetBytes()

	var diffAcc diffChunkAccumulator
	if len(reviewableRel) > 0 {
		baseDiffArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
		}
		baseDiffArgs = append(baseDiffArgs, diffTargetArgs...)
		baseDiffArgs = append(baseDiffArgs, "--", gctx.scope)
		diffArgs := appendBoundedExcludePathspecs(gctx.gitToplevel, baseDiffArgs, exemptGit, cmdBudget)
		diffRes, diffErr := gitutil.RunGit(ctx, gctx.gitToplevel, diffArgs...)
		if diffErr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to generate git diff for prescreens: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
				Err: diffErr,
			}
		}
		diffAcc.Append(diffRes.Stdout)
	}

	if gitCache.stagedOnly {
		return &gitPrescreenInputs{
			diffText:        diffAcc.String(),
			changedPaths:    reviewableRel,
			repoSubpath:     gctx.repoSubpath,
			exemptPatterns:  exemptPatterns,
			caseInsensitive: gctx.caseInsensitive,
		}, nil
	}

	if gctx.porcelainErr != nil {
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect working tree status for prescreens: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			Err: gctx.porcelainErr,
		}
	}

	seenRel := make(map[string]bool, len(reviewableRel))
	for _, r := range reviewableRel {
		seenRel[r] = true
	}

	// Close index vs. working-tree divergence blind spots for any tracked entry
	// where y != ' ' (including " M", " D", " T", unborn " A", "AD", "MM", "AM"),
	// strictly scoped to divergent paths so normal staged "A "/"M " files (y == ' ')
	// are never double-diffed.
	divergent := parsePorcelainDivergentZ(gctx.porcelainRaw, gctx.repoSubpath, exemptPatterns, gctx.caseInsensitive)
	if len(divergent) > 0 {
		baseDivArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
			"--unified=3",
		}
		if gctx.headSHA != "" {
			baseDivArgs = append(baseDivArgs, "--cached", primaryDiffBase)
		}
		baseDivArgs = append(baseDivArgs, "--")
		divGitPaths := make([]string, 0, len(divergent))
		for _, item := range divergent {
			divGitPaths = append(divGitPaths, item.gitPath)
			if !seenRel[item.rel] {
				seenRel[item.rel] = true
				reviewableRel = append(reviewableRel, item.rel)
			}
		}
		for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseDivArgs, divGitPaths, gctx.caseInsensitive, cmdBudget) {
			divArgs := make([]string, 0, len(baseDivArgs)+len(batch))
			divArgs = append(divArgs, baseDivArgs...)
			divArgs = append(divArgs, batch...)
			divRes, divErr := gitutil.RunGit(ctx, gctx.gitToplevel, divArgs...)
			if divErr != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to generate staged/working-tree git diff for prescreens: %s", prescreens.FormatGitErrDetail(divErr, divRes.Stderr)),
					Err: divErr,
				}
			}
			diffAcc.Append(divRes.Stdout)
		}
	}

	// Close HEAD vs. index divergence blind spots for staged entries where x != ' '
	// (excluding non-unmerged staged adds) so committed secrets in diffBase..HEAD
	// cannot be masked by staged reverts, deletions, renames to exempt paths,
	// overwrites, or typechanges. Intentionally do NOT append headDivergent to
	// reviewableRel so working-tree file counts for python_compat remain exact.
	if gctx.headSHA != "" && gctx.diffBase != "" && gctx.diffBase != gctx.headSHA {
		headDivergent := parsePorcelainHeadDivergentZ(gctx.porcelainRaw, gctx.repoSubpath, exemptPatterns, gctx.caseInsensitive)
		if len(headDivergent) > 0 {
			baseHeadArgs := []string{
				"-c", "core.quotepath=false",
				"diff",
				"--no-ext-diff",
				"--no-textconv",
				"--no-color",
				"--src-prefix=a/",
				"--dst-prefix=b/",
				"--unified=3",
				gctx.diffBase + ".." + gctx.headSHA,
				"--",
			}
			headGitPaths := make([]string, 0, len(headDivergent))
			for _, item := range headDivergent {
				headGitPaths = append(headGitPaths, item.gitPath)
			}
			for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseHeadArgs, headGitPaths, gctx.caseInsensitive, cmdBudget) {
				headArgs := make([]string, 0, len(baseHeadArgs)+len(batch))
				headArgs = append(headArgs, baseHeadArgs...)
				headArgs = append(headArgs, batch...)
				headRes, headErr := gitutil.RunGit(ctx, gctx.gitToplevel, headArgs...)
				if headErr != nil {
					return nil, &CheckBarError{
						Msg: fmt.Sprintf("unable to compute git HEAD diff: %s", prescreens.FormatGitErrDetail(headErr, headRes.Stderr)),
						Err: headErr,
					}
				}
				diffAcc.Append(headRes.Stdout)
			}
		}
	}

	untracked := parsePorcelainUntrackedZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive)
	if len(untracked) > 0 {
		untrackedDiff, untrackedRel := synthesizeUntrackedDiff(root, untracked, exemptPatterns)
		diffAcc.Append(untrackedDiff)
		for _, rel := range untrackedRel {
			if !seenRel[rel] {
				seenRel[rel] = true
				reviewableRel = append(reviewableRel, rel)
			}
		}
	}

	return &gitPrescreenInputs{
		diffText:        diffAcc.String(),
		changedPaths:    reviewableRel,
		repoSubpath:     gctx.repoSubpath,
		exemptPatterns:  exemptPatterns,
		caseInsensitive: gctx.caseInsensitive,
	}, nil
}

// ResolveExistingDir canonicalizes expandedPath as an existing directory while
// failing closed on symlink loops, missing paths, and non-directory paths.
func ResolveExistingDir(expandedPath, displayPath, kind, statErrVerb string) (string, error) {
	root, err := fsutil.ResolveDirStrictCycles(expandedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("%s directory does not exist: %s", kind, displayPath),
				Err: err,
			}
		}
		if strings.Contains(err.Error(), "not a directory") {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("%s path is not a directory: %s", kind, displayPath),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve %s directory %s: %v", kind, displayPath, err),
			Err: err,
		}
	}
	info, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("%s directory does not exist: %s", kind, displayPath),
				Err: statErr,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to %s %s directory %s: %v", statErrVerb, kind, displayPath, statErr),
			Err: statErr,
		}
	}
	if !info.IsDir() {
		return "", &CheckBarError{
			Msg: fmt.Sprintf("%s path is not a directory: %s", kind, root),
		}
	}
	return root, nil
}

// ResolveRepoRoot expands "~" and resolves repoRoot as an existing directory,
// failing closed on symlink loops, missing paths, and non-directory paths.
func ResolveRepoRoot(repoRoot string) (string, error) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	return ResolveExistingDir(expandedRepo, repoRoot, "repository", "resolve")
}

func prepareGitBarGateWithOptions(
	ctx context.Context,
	root string,
	cfg *config.Config,
	baseRef *string,
	stagedOnly bool,
) (context.Context, string, *gitContextCache, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return nil, "", nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, "", nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return nil, "", nil, err
	}
	var validatedBase *string
	if baseRef != nil {
		b, berr := validateBarBaseRef(*baseRef)
		if berr != nil {
			return nil, "", nil, berr
		}
		validatedBase = &b
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
		stagedOnly:      stagedOnly,
	}
	return ctx, resolvedRoot, gitCache, nil
}

func prepareGitBarGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	baseRef *string,
) (context.Context, string, *gitContextCache, error) {
	return prepareGitBarGateWithOptions(ctx, root, cfg, baseRef, false)
}

// CheckProtectedFilesGate evaluates the protected_files Bar gate using an
// already-loaded Config without re-loading config, running 27-language
// doc_readers, or spawning redundant prescreen git commands.
func CheckProtectedFilesGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	baseRef *string,
) (checks.CheckResult, error) {
	ctx, resolvedRoot, gitCache, err := prepareGitBarGate(ctx, root, cfg, baseRef)
	if err != nil {
		return checks.CheckResult{}, err
	}
	res, _, err := checkProtectedFiles(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return res, nil
}

func runNoTestFiguresGateForBase(ctx context.Context, root string, cfg *config.Config, baseRef string) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: "config must not be nil",
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject || !cfg.Bar.NoTestFiguresInDocs {
		var parseErrors []string
		res, _ := checkNoTestFiguresGate(ctx, root, cfg, nil, &parseErrors)
		return res
	}
	var basePtr *string
	if trimmed := strings.TrimSpace(baseRef); trimmed != "" {
		basePtr = &trimmed
	}
	ctx, resolvedRoot, gitCache, err := prepareGitBarGateWithOptions(ctx, root, cfg, basePtr, false)
	if err != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
	}
	var parseErrors []string
	res, _ := checkNoTestFiguresGate(ctx, resolvedRoot, cfg, gitCache, &parseErrors)
	return res
}

// CheckNoTestFiguresGateForBase evaluates the no_test_figures_in_docs Bar gate
// using an already-loaded Config (full-file docs.tests scan plus diff-added
// lines on non-exempt Markdown files diffed against baseRef when non-empty).
func CheckNoTestFiguresGateForBase(ctx context.Context, repoRoot string, cfg *config.Config, baseRef string) checks.CheckResult {
	return runNoTestFiguresGateForBase(ctx, repoRoot, cfg, baseRef)
}

// CheckNoTestFiguresGate evaluates the no_test_figures_in_docs Bar gate using an
// already-loaded Config (full-file docs.tests scan plus diff-added lines on
// non-exempt Markdown files diffed against cfg.Git.DefaultBranch).
func CheckNoTestFiguresGate(root string, cfg *config.Config) checks.CheckResult {
	return runNoTestFiguresGateForBase(context.Background(), root, cfg, "")
}

// CheckSpecialistGeneratedAtGate evaluates the specialist_generated_at hard
// rule Bar gate using an already-loaded Config without re-loading config,
// running 27-language doc_readers, or spawning redundant prescreen commands.
func CheckSpecialistGeneratedAtGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	baseRef *string,
) (checks.CheckResult, error) {
	ctx, resolvedRoot, gitCache, err := prepareGitBarGate(ctx, root, cfg, baseRef)
	if err != nil {
		return checks.CheckResult{}, err
	}
	res, _, err := checkSpecialistGeneratedAt(ctx, resolvedRoot, cfg, gitCache)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return res, nil
}

// CheckRepoSpecialistsFreshGate evaluates the repo_specialists_fresh Bar gate
// (Gate A-E validation + stale_version/stale_fingerprint enforcement for
// storage = "repo"; stale_ttl remains PASS) using an already-loaded Config.
func CheckRepoSpecialistsFreshGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
) (checks.CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return checks.CheckResult{}, err
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	res, _, err := checkRepoSpecialistsFresh(ctx, resolvedRoot, cfg, nil)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return res, nil
}

// CheckIntentPropagationGate evaluates the intent_propagation Bar gate using an
// already-loaded Config without running 27-language doc_readers or prescreens.
func CheckIntentPropagationGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	baseRef *string,
) (checks.CheckResult, error) {
	ctx, resolvedRoot, gitCache, err := prepareGitBarGate(ctx, root, cfg, baseRef)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return checkIntentPropagation(ctx, resolvedRoot, cfg, gitCache)
}

// CheckFoldedGitBarGates evaluates protected_files, specialist_generated_at,
// and intent_propagation Bar gates in a single pass sharing one gitContextCache
// so callers like sweep-prep and sweep-prep --pre-commit resolve git metadata,
// merge-base, committed diff, and working-tree status only once.
func CheckFoldedGitBarGates(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	baseRef *string,
) (protCheck, specGenCheck, intentPropCheck checks.CheckResult, err error) {
	ctx, resolvedRoot, gitCache, err := prepareGitBarGate(ctx, root, cfg, baseRef)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	protCheck, _, err = checkProtectedFiles(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	specGenCheck, _, err = checkSpecialistGeneratedAt(ctx, resolvedRoot, cfg, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	intentPropCheck, err = checkIntentPropagation(ctx, resolvedRoot, cfg, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	return protCheck, specGenCheck, intentPropCheck, nil
}

// ResolvedGitInput supplies pre-resolved git metadata so callers like
// check-delivery can run specialist_generated_at and intent_propagation without
// re-running rev-parse, merge-base, core.ignorecase, diff, or (on clean trees
// or when WorktreeChangedPaths is supplied) working-tree status.
type ResolvedGitInput struct {
	GitToplevel           string
	RepoSubpath           string
	EffectiveBase         string
	DiffBase              string
	HeadSHA               string
	CaseInsensitive       bool
	CommittedChangedPaths []string
	HasWorktreeChanges    bool
	WorktreeChangedPaths  []string
	DiffText              string
}

func collectResolvedGitChangedPaths(
	ctx context.Context,
	gitIn ResolvedGitInput,
	resolvedTop string,
) (map[string]bool, error) {
	changedPaths := make(map[string]bool, len(gitIn.CommittedChangedPaths))
	for _, rel := range gitIn.CommittedChangedPaths {
		if rel != "" && rel != "." {
			changedPaths[rel] = true
		}
	}

	if !gitIn.HasWorktreeChanges {
		return changedPaths, nil
	}
	if gitIn.WorktreeChangedPaths != nil {
		for _, rel := range gitIn.WorktreeChangedPaths {
			if rel != "" && rel != "." {
				changedPaths[rel] = true
			}
		}
		return changedPaths, nil
	}

	if resolvedTop == "" {
		if strings.TrimSpace(gitIn.GitToplevel) == "" {
			return nil, &CheckBarError{Msg: "resolved git toplevel must not be empty"}
		}
		var topErr error
		resolvedTop, topErr = fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
		if topErr != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf(
					"unable to resolve git worktree %s: %s",
					prescreens.RedactSecretsInText(gitIn.GitToplevel),
					prescreens.RedactSecretsInText(topErr.Error()),
				),
				Err: topErr,
			}
		}
	}

	scope := "."
	if gitIn.RepoSubpath != "" {
		if gitIn.CaseInsensitive {
			scope = ":(icase,literal)" + gitIn.RepoSubpath
		} else {
			scope = ":(literal)" + gitIn.RepoSubpath
		}
	}
	statusOut, statusErr := RunPorcelainStatusZ(ctx, resolvedTop, scope, "all")
	if statusErr != nil {
		return nil, statusErr
	}
	for _, rel := range parsePorcelainChangedPathsZ(statusOut, gitIn.RepoSubpath, gitIn.CaseInsensitive) {
		changedPaths[rel] = true
	}
	return changedPaths, nil
}

// CheckFoldedGitBarGatesWithResolvedGit evaluates protected_files,
// specialist_generated_at, and intent_propagation Bar gates in a single pass
// using git state already resolved by the caller, running zero extra git
// subprocesses on clean trees (or when WorktreeChangedPaths is supplied) and
// at most one `git status --porcelain -z --untracked-files=all` call across
// all three gates on dirty trees.
func CheckFoldedGitBarGatesWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitIn ResolvedGitInput,
) (protCheck, specGenCheck, intentPropCheck checks.CheckResult, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}

	var (
		resolvedTop      string
		worktreeLoaded   bool
		worktreePaths    []string
		fullPathsLoaded  bool
		fullChangedPaths map[string]bool
	)
	resolveTopOnce := func() (string, error) {
		if resolvedTop != "" {
			return resolvedTop, nil
		}
		if strings.TrimSpace(gitIn.GitToplevel) == "" {
			return "", &CheckBarError{Msg: "resolved git toplevel must not be empty"}
		}
		top, topErr := fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
		if topErr != nil {
			return "", &CheckBarError{
				Msg: fmt.Sprintf(
					"unable to resolve git worktree %s: %s",
					prescreens.RedactSecretsInText(gitIn.GitToplevel),
					prescreens.RedactSecretsInText(topErr.Error()),
				),
				Err: topErr,
			}
		}
		resolvedTop = top
		return resolvedTop, nil
	}
	loadWorktreeOnce := func() ([]string, error) {
		if !gitIn.HasWorktreeChanges {
			return nil, nil
		}
		if gitIn.WorktreeChangedPaths != nil {
			return gitIn.WorktreeChangedPaths, nil
		}
		if !worktreeLoaded {
			top, topErr := resolveTopOnce()
			if topErr != nil {
				return nil, topErr
			}
			scope := "."
			if gitIn.RepoSubpath != "" {
				if gitIn.CaseInsensitive {
					scope = ":(icase,literal)" + gitIn.RepoSubpath
				} else {
					scope = ":(literal)" + gitIn.RepoSubpath
				}
			}
			statusOut, statusErr := RunPorcelainStatusZ(ctx, top, scope, "all")
			if statusErr != nil {
				return nil, statusErr
			}
			worktreePaths = parsePorcelainChangedPathsZ(statusOut, gitIn.RepoSubpath, gitIn.CaseInsensitive)
			worktreeLoaded = true
		}
		return worktreePaths, nil
	}
	getChangedPaths := func(includeCommitted bool) (map[string]bool, error) {
		if includeCommitted && fullPathsLoaded {
			return fullChangedPaths, nil
		}
		wtPaths, wtErr := loadWorktreeOnce()
		if wtErr != nil {
			return nil, wtErr
		}
		capHint := len(wtPaths)
		if includeCommitted {
			capHint += len(gitIn.CommittedChangedPaths)
		}
		changedPaths := make(map[string]bool, capHint)
		if includeCommitted {
			for _, rel := range gitIn.CommittedChangedPaths {
				if rel != "" && rel != "." {
					changedPaths[rel] = true
				}
			}
		}
		for _, rel := range wtPaths {
			if rel != "" && rel != "." {
				changedPaths[rel] = true
			}
		}
		if includeCommitted {
			fullChangedPaths = changedPaths
			fullPathsLoaded = true
		}
		return changedPaths, nil
	}

	// 1. protected_files
	_, protectedPatterns, protSkip, err := validateProtectedFilesGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	if protSkip != nil {
		protCheck = *protSkip
	} else {
		var advisoryNote string
		includeCommitted := false
		if gitIn.HeadSHA == "" {
			advisoryNote = "HEAD has no commits yet; inspected working tree only"
		} else if gitIn.DiffBase == "" {
			advisoryNote = fmt.Sprintf(
				"base ref %s not found; inspected working tree only",
				PythonReprString(prescreens.RedactSecretsInText(gitIn.EffectiveBase)),
			)
		} else {
			includeCommitted = true
		}
		changedPaths, cpErr := getChangedPaths(includeCommitted)
		if cpErr != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, cpErr
		}
		protCheck, _ = evaluateProtectedFilesFromPaths(protectedPatterns, allowProtected, gitIn.CaseInsensitive, advisoryNote, changedPaths)
	}

	// 2. specialist_generated_at
	_, repoDir, specSkip, err := validateSpecialistGeneratedAtGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	if specSkip != nil {
		specGenCheck = *specSkip
	} else {
		top, topErr := resolveTopOnce()
		if topErr != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, topErr
		}
		if gitSkip := validateResolvedGitBase("specialist_generated_at", gitIn); gitSkip != nil {
			specGenCheck = *gitSkip
		} else {
			if _, berr := validateBarBaseRef(gitIn.DiffBase); berr != nil {
				return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, berr
			}
			changedPaths, cpErr := getChangedPaths(true)
			if cpErr != nil {
				return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, cpErr
			}
			effectiveBase := gitIn.EffectiveBase
			if effectiveBase == "" {
				effectiveBase = gitIn.DiffBase
			}
			specGenCheck, _, err = evaluateSpecialistGeneratedAt(
				ctx,
				resolvedRoot,
				top,
				gitIn.RepoSubpath,
				effectiveBase,
				gitIn.DiffBase,
				gitIn.CaseInsensitive,
				repoDir,
				changedPaths,
				nil,
			)
			if err != nil {
				return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
			}
		}
	}

	// 3. intent_propagation
	_, _, intentSkip, err := validateIntentPropagationGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	if intentSkip != nil {
		intentPropCheck = *intentSkip
	} else if gitSkip := validateResolvedGitBase("intent_propagation", gitIn); gitSkip != nil {
		intentPropCheck = *gitSkip
	} else {
		changedPaths, cpErr := getChangedPaths(true)
		if cpErr != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, cpErr
		}
		intentPropCheck, err = checkIntentPropagationFromPaths(resolvedRoot, cfg, changedPaths, gitIn.CaseInsensitive)
		if err != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
		}
	}

	return protCheck, specGenCheck, intentPropCheck, nil
}

// CheckSpecialistGeneratedAtWithResolvedGit evaluates specialist_generated_at
// using git state already resolved by the caller, running zero extra git
// subprocesses on clean delivery trees when no specialist files changed.
func CheckSpecialistGeneratedAtWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
) (checks.CheckResult, error) {
	ctx, repoDir, skipRes, err := validateSpecialistGeneratedAtGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if skipRes != nil {
		return *skipRes, nil
	}

	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if strings.TrimSpace(gitIn.GitToplevel) == "" {
		return checks.CheckResult{}, &CheckBarError{Msg: "resolved git toplevel must not be empty"}
	}
	resolvedTop, err := fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
	if err != nil {
		return checks.CheckResult{}, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to resolve git worktree %s: %s",
				prescreens.RedactSecretsInText(gitIn.GitToplevel),
				prescreens.RedactSecretsInText(err.Error()),
			),
			Err: err,
		}
	}
	if gitSkip := validateResolvedGitBase("specialist_generated_at", gitIn); gitSkip != nil {
		return *gitSkip, nil
	}
	if _, berr := validateBarBaseRef(gitIn.DiffBase); berr != nil {
		return checks.CheckResult{}, berr
	}

	changedPaths, err := collectResolvedGitChangedPaths(ctx, gitIn, resolvedTop)
	if err != nil {
		return checks.CheckResult{}, err
	}

	effectiveBase := gitIn.EffectiveBase
	if effectiveBase == "" {
		effectiveBase = gitIn.DiffBase
	}
	res, _, err := evaluateSpecialistGeneratedAt(
		ctx,
		resolvedRoot,
		resolvedTop,
		gitIn.RepoSubpath,
		effectiveBase,
		gitIn.DiffBase,
		gitIn.CaseInsensitive,
		repoDir,
		changedPaths,
		nil,
	)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return res, nil
}

// CheckIntentPropagationWithResolvedGit evaluates intent_propagation using git
// state already resolved by the caller, running zero extra git subprocesses on
// clean delivery trees (or when WorktreeChangedPaths is provided).
func CheckIntentPropagationWithResolvedGit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
) (checks.CheckResult, error) {
	ctx, _, skipRes, err := validateIntentPropagationGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if skipRes != nil {
		return *skipRes, nil
	}

	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if gitSkip := validateResolvedGitBase("intent_propagation", gitIn); gitSkip != nil {
		return *gitSkip, nil
	}

	changedPaths, err := collectResolvedGitChangedPaths(ctx, gitIn, "")
	if err != nil {
		return checks.CheckResult{}, err
	}

	return checkIntentPropagationFromPaths(resolvedRoot, cfg, changedPaths, gitIn.CaseInsensitive)
}

// RunCheckBar executes all automated Bar gates (protected_files, doc_readers,
// no_test_figures_in_docs, specialist_generated_at, repo_specialists_fresh,
// intent_propagation, and optional static pre-screens) for repoRoot.
func RunCheckBar(ctx context.Context, repoRoot string, opts Options) (*CheckBarReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	root, err := ResolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	var cfg *config.Config
	if opts.Config != nil {
		cfg = opts.Config
	} else {
		var resolvedHome string
		if opts.HomeDir != "" {
			expandedHome, herr := config.ExpandUser(opts.HomeDir)
			if herr != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
					Err: herr,
				}
			}
			resolvedHome, herr = fsutil.ResolveDirStrictCycles(expandedHome)
			if herr != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
					Err: herr,
				}
			}
		}

		resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
			HomeDir: resolvedHome,
		})
		if err != nil {
			return nil, err
		}
		cfg = resolvedCfg.Config
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	var validatedBase *string
	if opts.BaseRef != nil {
		b, berr := validateBarBaseRef(*opts.BaseRef)
		if berr != nil {
			return nil, berr
		}
		validatedBase = &b
	}

	parseErrors := []string{}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            root,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
		stagedOnly:      opts.StagedOnly,
	}

	protCheck, protectedViolations, err := checkProtectedFiles(ctx, root, cfg, opts.AllowProtected, gitCache)
	if err != nil {
		return nil, err
	}
	var (
		docCheck   checks.CheckResult
		docReaders = []testparsers.DocReaderFinding{}
	)
	if !opts.SkipDocReaders {
		docCheck, docReaders = checkDocReadersGate(root, cfg, &parseErrors)
	}
	figCheck, figureViolations := checkNoTestFiguresGate(ctx, root, cfg, gitCache, &parseErrors)
	specGenCheck, specGenViolations, err := checkSpecialistGeneratedAt(ctx, root, cfg, gitCache)
	if err != nil {
		return nil, err
	}
	specFreshCheck, specFreshViolations, err := checkRepoSpecialistsFresh(ctx, root, cfg, gitCache)
	if err != nil {
		return nil, err
	}
	intentPropCheck, err := checkIntentPropagation(ctx, root, cfg, gitCache)
	if err != nil {
		return nil, err
	}
	var gitHygieneCheck checks.CheckResult
	if gctx, gerr := gitCache.get(); gerr == nil && (gctx == nil || !gctx.inGitRepo) {
		gitHygieneCheck = checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusPass,
			Detail: "skipped (not a git repository)",
		}
	} else {
		gitHygieneCheck = doctor.CheckGitHygiene(ctx, root, cfg)
	}
	globalZeroFootprintCheck := checkGlobalZeroFootprintWithCache(root, cfg, gitCache)
	unconfirmedIntentCheck := checkUnconfirmedIntentWithCache(ctx, root, cfg, false, gitCache)
	realCasesOnlyCheck := checkRealCasesOnlyWithCache(ctx, root, cfg, gitCache)
	hygieneBaseRef := ""
	hygieneDiffBase := ""
	if gctx, gerr := gitCache.get(); gerr == nil && gctx != nil && gctx.inGitRepo && gctx.toplevelResolveErr == nil {
		hygieneBaseRef = gctx.effectiveBase
		hygieneDiffBase = gctx.diffBase
	}
	if hygieneBaseRef == "" && validatedBase != nil {
		hygieneBaseRef = *validatedBase
	}
	var findingsHygieneCheck checks.CheckResult
	hygieneRep, hygieneErr := findings.CheckFindingsHygiene(ctx, root, findings.HygieneOptions{
		BaseRef:          hygieneBaseRef,
		DiffBase:         hygieneDiffBase,
		StagedOnly:       opts.StagedOnly,
		RequireZeroOpen:  false,
		RequireCompleted: false,
		HomeDir:          opts.HomeDir,
		Config:           cfg,
	})
	if hygieneErr != nil {
		findingsHygieneCheck = checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(hygieneErr.Error()),
		}
	} else {
		findingsHygieneCheck = hygieneRep.Check
	}
	nitsHygieneCheck := CheckNitsHygiene(ctx, root, cfg, NitsHygieneOptions{
		StagedOnly: opts.StagedOnly,
		HomeDir:    opts.HomeDir,
	})

	checkList := make([]checks.CheckResult, 0, 16)
	checkList = append(checkList, protCheck)
	if !opts.SkipDocReaders {
		checkList = append(checkList, docCheck)
	}
	checkList = append(
		checkList,
		figCheck,
		specGenCheck,
		specFreshCheck,
		intentPropCheck,
		gitHygieneCheck,
		globalZeroFootprintCheck,
		unconfirmedIntentCheck,
		realCasesOnlyCheck,
		findingsHygieneCheck,
		nitsHygieneCheck,
	)
	prescreenFindings := []prescreens.PrescreenFinding{}

	includePrescreens := opts.IncludePrescreens == nil || *opts.IncludePrescreens
	if includePrescreens {
		gitInputs, gerr := collectGitPrescreenInputs(ctx, root, cfg, gitCache)
		if gerr != nil {
			return nil, gerr
		}
		if gitInputs != nil {
			enablePerf := cfg.Bar.EffectivePerformanceAuditEnabled() && !opts.SkipAdvisoryPrescreens
			enableDedup := cfg.Simplify.DedupPrescreen && !opts.SkipAdvisoryPrescreens
			psReport := prescreens.RunStaticPrescreens(root, prescreens.Options{
				DiffText:               gitInputs.diffText,
				ChangedPaths:           gitInputs.changedPaths,
				RepoSubpath:            gitInputs.repoSubpath,
				CaseInsensitiveSubpath: gitInputs.caseInsensitive,
				ExemptPatterns:         gitInputs.exemptPatterns,
				EnablePerfPrescreen:    prescreens.Bool(enablePerf),
				EnableDedupPrescreen:   prescreens.Bool(enableDedup),
				DedupMinLines:          cfg.Simplify.MinLines,
				DedupTestMinLines:      cfg.Simplify.TestMinLines,
				DedupMinTokens:         cfg.Simplify.MinTokens,
				DedupIgnoreGlobs:       cfg.Simplify.IgnoreGlobs,
			})
			if opts.SkipAdvisoryPrescreens {
				for _, c := range psReport.Checks {
					if c.Name == "perf_prescreen" || c.Name == "dedup_prescreen" {
						continue
					}
					checkList = append(checkList, c)
				}
			} else {
				checkList = append(checkList, psReport.Checks...)
			}
			prescreenFindings = psReport.Findings
		}
	}

	var reportBase *string
	if validatedBase != nil {
		b := *validatedBase
		reportBase = &b
	} else if cfg.Mode == config.ModeProject {
		b := cfg.Git.DefaultBranch
		reportBase = &b
	}

	return &CheckBarReport{
		OK:                                !checks.HasFailures(checkList),
		Mode:                              cfg.Mode,
		RepoRoot:                          root,
		BaseRef:                           reportBase,
		AllowProtected:                    opts.AllowProtected,
		Checks:                            checkList,
		ProtectedViolations:               protectedViolations,
		DocReaders:                        docReaders,
		FigureViolations:                  figureViolations,
		SpecialistGeneratedAtViolations:   specGenViolations,
		RepoSpecialistFreshnessViolations: specFreshViolations,
		PrescreenFindings:                 prescreenFindings,
		ParseErrors:                       parseErrors,
	}, nil
}
