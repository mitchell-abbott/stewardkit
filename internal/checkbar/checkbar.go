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
	"bytes"
	"context"
	"encoding/json"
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

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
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
// and Excerpt with SetEscapeHTML(false) so direct json.Marshal callers cannot leak secrets.
func (fv FigureViolation) MarshalJSON() ([]byte, error) {
	type figureViolationAlias FigureViolation
	out := figureViolationAlias(fv)
	out.File = prescreens.RedactSecretsInText(out.File)
	out.Match = prescreens.RedactSecretsInText(out.Match)
	out.Excerpt = prescreens.RedactSecretsInText(out.Excerpt)
	return marshalJSONNoEscape(out)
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
	return marshalJSONNoEscape(out)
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
	return marshalJSONNoEscape(out)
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

	var baseRefCopy *string
	if r.BaseRef != nil {
		v := *r.BaseRef
		baseRefCopy = &v
	}

	checksOut := make([]checks.CheckResult, len(r.Checks))
	for i, c := range r.Checks {
		c.Detail = prescreens.RedactSecretsInText(c.Detail)
		checksOut[i] = c
	}

	protOut := make([]string, len(r.ProtectedViolations))
	for i, p := range r.ProtectedViolations {
		protOut[i] = prescreens.RedactSecretsInText(p)
	}

	docReadersOut := make([]testparsers.DocReaderFinding, len(r.DocReaders))
	for i, dr := range r.DocReaders {
		dr.File = prescreens.RedactSecretsInText(dr.File)
		dr.TestName = prescreens.RedactSecretsInText(dr.TestName)
		dr.DocRef = prescreens.RedactSecretsInText(dr.DocRef)
		docReadersOut[i] = dr
	}

	figOut := make([]FigureViolation, len(r.FigureViolations))
	for i, fv := range r.FigureViolations {
		fv.File = prescreens.RedactSecretsInText(fv.File)
		fv.Match = prescreens.RedactSecretsInText(fv.Match)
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

	psOut := make([]prescreens.PrescreenFinding, len(r.PrescreenFindings))
	for i, pf := range r.PrescreenFindings {
		if pf.Line != nil {
			ln := *pf.Line
			pf.Line = &ln
		}
		pf.Path = prescreens.RedactSecretsInText(pf.Path)
		pf.Summary = prescreens.RedactSecretsInText(pf.Summary)
		pf.Snippet = prescreens.RedactSecretsInText(pf.Snippet)
		psOut[i] = pf
	}

	parseErrOut := make([]string, len(r.ParseErrors))
	for i, pe := range r.ParseErrors {
		parseErrOut[i] = prescreens.RedactSecretsInText(pe)
	}

	return CheckBarReport{
		OK:                                r.OK,
		Mode:                              r.Mode,
		RepoRoot:                          r.RepoRoot,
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
	return marshalJSONNoEscape(checkBarReportAlias(r.RedactedCopy()))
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
type Options struct {
	BaseRef           *string
	AllowProtected    bool
	IncludePrescreens *bool
	HomeDir           string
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
// messages and CLI table rows match Python `check-bar` byte-for-byte.
func PythonReprString(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteByte(quote)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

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
//   |exits?(?:\s++with)?+(?:\s++code)?+|status(?:\s++code)?+|exit\s++code
//   |count\s++of|score\s++of|limit\s++of|threshold\s++of)\s++-?\d++(?:,\d{3})*+(?:\.\d++)?+\b`)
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
		safeClassNone uint8 = iota
		safeClassA          // optional single sep ([/\s#-]), \d+(?:[.-]\d+)*, trailing !word
		safeClassB          // \s+, \d+(?:\.\d+)*, trailing !word
		safeClassC          // \d+(?:\.\d+)*, trailing !word
		safeClassRuntime    // \s+, \d+(?:\.\d+)*\+?, no trailing !word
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
			if j < n && isASCIIDigit(s[j]) {
				j++
				for j < n && isASCIIDigit(s[j]) {
					j++
				}
				for j+1 < n && (s[j] == '.' || s[j] == '-') && isASCIIDigit(s[j+1]) {
					j += 2
					for j < n && isASCIIDigit(s[j]) {
						j++
					}
				}
				if !isWordAtByte(s, j) {
					end = j
				}
			}
		case safeClassB:
			wsStart := j
			for j < n && isASCIIWhitespace(s[j]) {
				j++
			}
			if j > wsStart && j < n && isASCIIDigit(s[j]) {
				j++
				for j < n && isASCIIDigit(s[j]) {
					j++
				}
				for j+1 < n && s[j] == '.' && isASCIIDigit(s[j+1]) {
					j += 2
					for j < n && isASCIIDigit(s[j]) {
						j++
					}
				}
				if !isWordAtByte(s, j) {
					end = j
				}
			}
		case safeClassC:
			if j < n && isASCIIDigit(s[j]) {
				j++
				for j < n && isASCIIDigit(s[j]) {
					j++
				}
				for j+1 < n && s[j] == '.' && isASCIIDigit(s[j+1]) {
					j += 2
					for j < n && isASCIIDigit(s[j]) {
						j++
					}
				}
				if !isWordAtByte(s, j) {
					end = j
				}
			}
		case safeClassRuntime:
			wsStart := j
			for j < n && isASCIIWhitespace(s[j]) {
				j++
			}
			if j > wsStart && j < n && isASCIIDigit(s[j]) {
				j++
				for j < n && isASCIIDigit(s[j]) {
					j++
				}
				for j+1 < n && s[j] == '.' && isASCIIDigit(s[j+1]) {
					j += 2
					for j < n && isASCIIDigit(s[j]) {
						j++
					}
				}
				if j < n && s[j] == '+' {
					j++
				}
				end = j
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

func validateBarBaseRef(ref string) (string, error) {
	if err := gitutil.ValidateGitRef(ref); err != nil {
		if ref == "" {
			return "", &CheckBarError{Msg: "base ref must be a non-empty git ref", Err: err}
		}
		if strings.HasPrefix(ref, "-") {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("invalid base ref %s: must not start with '-'", PythonReprString(ref)),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("invalid base ref %s: must not contain whitespace or control characters", PythonReprString(ref)),
			Err: err,
		}
	}
	return ref, nil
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

func isGitIgnorecase(ctx context.Context, gitToplevel string) bool {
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

func parseDiffChangedPathsZ(raw, repoSubpath string, caseInsensitive bool) []string {
	tokens := strings.Split(raw, "\x00")
	var out []string
	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			for _, candidate := range [2]string{oldGit, newGit} {
				rel, inside := prescreens.ToRepoRel(candidate, repoSubpath, caseInsensitive)
				if inside && rel != "" && rel != "." {
					out = append(out, rel)
				}
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if inside && rel != "" && rel != "." {
				out = append(out, rel)
			}
		}
	}
	return out
}

func parsePorcelainChangedPathsZ(raw, repoSubpath string, caseInsensitive bool) []string {
	tokens := strings.Split(raw, "\x00")
	var out []string
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		if xy == "!!" {
			continue
		}
		destGit := entry[3:]
		destRel, destInside := prescreens.ToRepoRel(destGit, repoSubpath, caseInsensitive)
		if destInside && destRel != "" && destRel != "." {
			out = append(out, destRel)
		}
		if strings.ContainsAny(xy, "RC") {
			if idx < total {
				srcGit := tokens[idx]
				idx++
				srcRel, srcInside := prescreens.ToRepoRel(srcGit, repoSubpath, caseInsensitive)
				if srcInside && srcRel != "" && srcRel != "." {
					out = append(out, srcRel)
				}
			}
		}
	}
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
	ctx             context.Context
	root            string
	cfg             *config.Config
	explicitBaseRef *string
	resolved        bool
	gctx            *gitCheckContext
	err             error
	diffLoaded      bool
	diffRaw         string
	diffErr         error
}

func (c *gitContextCache) get() (*gitCheckContext, error) {
	if c.resolved {
		return c.gctx, c.err
	}
	c.resolved = true
	c.gctx, c.err = resolveGitCheckContext(c.ctx, c.root, c.cfg, c.explicitBaseRef)
	return c.gctx, c.err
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

	caseInsensitive := isGitIgnorecase(ctx, gitToplevel)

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

func checkProtectedFiles(
	ctx context.Context,
	root string,
	cfg *config.Config,
	allowProtected bool,
	gitCache *gitContextCache,
) (checks.CheckResult, []string, error) {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "skipped (global mode \u2014 no bar.protected_files)",
		}, []string{}, nil
	}
	if len(cfg.Bar.ProtectedFiles) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}, []string{}, nil
	}

	protectedPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}, []string{}, nil
	}

	gctx, err := gitCache.get()
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if !gctx.inGitRepo {
		if gctx.gitUnavailable {
			return checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusWarn,
				Detail: "git executable not available; cannot verify protected_files",
			}, []string{}, nil
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: "not a git repository; cannot verify protected_files",
		}, []string{}, nil
	}
	if gctx.toplevelResolveErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve git worktree for %s: %v", root, gctx.toplevelResolveErr),
			Err: gctx.toplevelResolveErr,
		}
	}

	changedPaths := make(map[string]bool)
	var advisoryNote string

	// 1. Committed diff merge-base..HEAD
	if gctx.headSHA == "" {
		advisoryNote = "HEAD has no commits yet; inspected working tree only"
	} else if gctx.diffBase == "" {
		advisoryNote = fmt.Sprintf("base ref %s not found; inspected working tree only", PythonReprString(gctx.effectiveBase))
	} else {
		diffStdout, diffErr := gitCache.committedDiffNameStatusZ(gctx)
		if diffErr != nil {
			return checks.CheckResult{}, nil, diffErr
		}
		for _, rel := range parseDiffChangedPathsZ(diffStdout, gctx.repoSubpath, gctx.caseInsensitive) {
			changedPaths[rel] = true
		}
	}

	// 2. Working tree and staged index changes (reusing cached porcelain status)
	if gctx.porcelainErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			Err: gctx.porcelainErr,
		}
	}
	for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
	}

	matcher := newProtectedPathMatcher(protectedPatterns, gctx.caseInsensitive)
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
			}, violations, nil
		}
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"protected file(s) modified without approval: %s \u2014 obtain owner approval or pass --allow-protected",
				sample,
			),
		}, violations, nil
	}

	if advisoryNote != "" {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("no protected files modified (%s)", advisoryNote),
		}, []string{}, nil
	}
	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusPass,
		Detail: "no protected files modified",
	}, []string{}, nil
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
		safeBase := PythonReprString(prescreens.RedactSecretsInText(effectiveBase))
		if ctx.Err() != nil {
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("git ls-tree aborted while checking base specialists at %s: %s", safeBase, prescreens.RedactSecretsInText(ctx.Err().Error())),
				Err: ctx.Err(),
			}
		}
		return nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to list base specialist tree at %s: %s", safeBase, prescreens.FormatGitErrDetail(lsErr, lsRes.Stderr)),
			Err: lsErr,
		}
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
				safeBase := PythonReprString(prescreens.RedactSecretsInText(effectiveBase))
				if ctx.Err() != nil {
					return nil, &CheckBarError{
						Msg: fmt.Sprintf("git ls-tree aborted while traversing base specialist path at %s: %s", safeBase, prescreens.RedactSecretsInText(ctx.Err().Error())),
						Err: ctx.Err(),
					}
				}
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("unable to traverse base specialist tree at %s: %s", safeBase, prescreens.FormatGitErrDetail(tErr, tRes.Stderr)),
					Err: tErr,
				}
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
			safeBase := PythonReprString(prescreens.RedactSecretsInText(effectiveBase))
			if ctx.Err() != nil {
				return nil, &CheckBarError{
					Msg: fmt.Sprintf("git ls-tree aborted while listing base specialists at %s: %s", safeBase, prescreens.RedactSecretsInText(ctx.Err().Error())),
					Err: ctx.Err(),
				}
			}
			return nil, &CheckBarError{
				Msg: fmt.Sprintf("unable to list base specialist tree at %s: %s", safeBase, prescreens.FormatGitErrDetail(subErr, subRes.Stderr)),
				Err: subErr,
			}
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

	// Open a single os.Root handle and read matched current files FIRST so
	// deleted specialists (os.ErrNotExist) are skipped with 0 extra git spawns.
	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to open repository root %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(openErr.Error()),
			),
			Err: openErr,
		}
	}
	defer rootHandle.Close()

	diskEntries := make([]specialistDiskEntry, 0, len(matchedPaths))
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
	if cfg == nil {
		return checks.CheckResult{}, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, []SpecialistGeneratedAtViolation{}, nil
	}
	if cfg.Specialists.Storage != "repo" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.storage is not repo)",
		}, []SpecialistGeneratedAtViolation{}, nil
	}

	repoDir := normalizeRepoRelDir(cfg.Specialists.RepoDir)
	if repoDir == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.repo_dir is empty)",
		}, []SpecialistGeneratedAtViolation{}, nil
	}

	gctx, err := gitCache.get()
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if !gctx.inGitRepo {
		if gctx.gitUnavailable {
			return checks.CheckResult{
				Name:   "specialist_generated_at",
				Status: checks.StatusPass,
				Detail: "skipped (git executable not available)",
			}, []SpecialistGeneratedAtViolation{}, nil
		}
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (not a git repository)",
		}, []SpecialistGeneratedAtViolation{}, nil
	}
	if gctx.toplevelResolveErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to resolve git worktree for %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(gctx.toplevelResolveErr.Error()),
			),
			Err: gctx.toplevelResolveErr,
		}
	}
	if gctx.headSHA == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}, []SpecialistGeneratedAtViolation{}, nil
	}
	if gctx.diffBase == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gctx.effectiveBase))),
		}, []SpecialistGeneratedAtViolation{}, nil
	}

	changedPaths := make(map[string]bool)

	// 1. Committed diff merge-base..HEAD (reusing cached diff output)
	diffStdout, diffErr := gitCache.committedDiffNameStatusZ(gctx)
	if diffErr != nil {
		return checks.CheckResult{}, nil, diffErr
	}
	for _, rel := range parseDiffChangedPathsZ(diffStdout, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
	}

	// 2. Staged index and working tree changes (reusing cached porcelain status)
	if gctx.porcelainErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			Err: gctx.porcelainErr,
		}
	}
	for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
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
	)
}

func isRegularFileInOpenRoot(rootHandle *os.Root, relPath string) bool {
	if rootHandle == nil || relPath == "" {
		return false
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return false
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
		next, ok := openVerifiedSubdirRoot(cur, seg)
		if ownsCur {
			_ = cur.Close()
			ownsCur = false
		}
		if !ok {
			return false
		}
		cur = next
		ownsCur = true
	}
	leaf := parts[len(parts)-1]
	linfo, lerr := cur.Lstat(leaf)
	if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) || !linfo.Mode().IsRegular() {
		return false
	}
	return true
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

func checkRepoSpecialistsFresh(
	ctx context.Context,
	root string,
	cfg *config.Config,
) (checks.CheckResult, []RepoSpecialistFreshnessViolation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return checks.CheckResult{}, nil, err
	}
	if cfg == nil {
		return checks.CheckResult{}, nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}
	if cfg.Specialists.Storage != string(skills.TailoredStorageRepo) {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.storage is not repo)",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}

	rawRepoDir := strings.TrimSpace(cfg.Specialists.RepoDir)
	if rawRepoDir == "" {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.repo_dir is empty)",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}
	if fsutil.IsAnchoredPath(rawRepoDir) {
		viols := []RepoSpecialistFreshnessViolation{{
			File:      prescreens.RedactSecretsInText(rawRepoDir),
			Freshness: string(skills.FreshnessInvalid),
			Reason:    "specialists.repo_dir must be a repository-relative path",
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}

	repoDir := normalizeRepoRelDir(rawRepoDir)
	if repoDir == "" {
		viols := []RepoSpecialistFreshnessViolation{{
			File:      prescreens.RedactSecretsInText(rawRepoDir),
			Freshness: string(skills.FreshnessInvalid),
			Reason:    "specialists.repo_dir must resolve to a non-empty repository-relative directory",
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}

	safeRepoDir := prescreens.RedactSecretsInText(repoDir)
	dirSegs := strings.Split(repoDir, "/")
	for _, seg := range dirSegs {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeRepoDir,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "specialists.repo_dir contains invalid path segment",
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
		}
	}

	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return checks.CheckResult{}, nil, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to open repository root %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(openErr.Error()),
			),
			Err: openErr,
		}
	}
	defer rootHandle.Close()

	// Walk every ancestor segment of <repo_dir> through os.Root, rejecting
	// symlinks, junctions, and non-directory components fail-closed.
	curRoot := rootHandle
	ownsCur := false
	defer func() {
		if ownsCur && curRoot != nil {
			_ = curRoot.Close()
		}
	}()
	var leafLinfo os.FileInfo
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
				return checks.CheckResult{
					Name:   "repo_specialists_fresh",
					Status: checks.StatusPass,
					Detail: "no repo specialists directory present",
				}, []RepoSpecialistFreshnessViolation{}, nil
			}
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeCurRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    fmt.Sprintf("unable to inspect specialists.repo_dir: %s", prescreens.RedactSecretsInText(lerr.Error())),
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeCurRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "specialists.repo_dir path is a symlink or junction (refused for containment safety)",
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
		}
		if !linfo.IsDir() {
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeCurRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "specialists.repo_dir path is not a directory",
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
		}
		nextRoot, subErr := curRoot.OpenRoot(seg)
		if subErr != nil {
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeCurRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    fmt.Sprintf("unable to open specialists.repo_dir: %s", prescreens.RedactSecretsInText(subErr.Error())),
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
		}
		sinfo, statErr := nextRoot.Stat(".")
		if statErr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = nextRoot.Close()
			viols := []RepoSpecialistFreshnessViolation{{
				File:      safeCurRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "specialists.repo_dir identity verification failed (possible symlink swap)",
			}}
			return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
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

	dirFile, dirOpenErr := curRoot.Open(".")
	if dirOpenErr != nil {
		viols := []RepoSpecialistFreshnessViolation{{
			File:      safeRepoDir,
			Freshness: string(skills.FreshnessInvalid),
			Reason:    fmt.Sprintf("unable to open specialists.repo_dir: %s", prescreens.RedactSecretsInText(dirOpenErr.Error())),
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}
	dirStat, dirStatErr := dirFile.Stat()
	if dirStatErr != nil || !dirStat.IsDir() || (leafLinfo != nil && !os.SameFile(leafLinfo, dirStat)) {
		_ = dirFile.Close()
		viols := []RepoSpecialistFreshnessViolation{{
			File:      safeRepoDir,
			Freshness: string(skills.FreshnessInvalid),
			Reason:    "specialists.repo_dir handle identity verification failed",
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}

	entries, readDirErr := dirFile.ReadDir(maxRepoSpecialistDirEntries + 1)
	_ = dirFile.Close()
	if readDirErr != nil && !errors.Is(readDirErr, io.EOF) {
		viols := []RepoSpecialistFreshnessViolation{{
			File:      safeRepoDir,
			Freshness: string(skills.FreshnessInvalid),
			Reason:    fmt.Sprintf("unable to read specialists.repo_dir: %s", prescreens.RedactSecretsInText(readDirErr.Error())),
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}
	if len(entries) > maxRepoSpecialistDirEntries {
		viols := []RepoSpecialistFreshnessViolation{{
			File:      safeRepoDir,
			Freshness: string(skills.FreshnessInvalid),
			Reason:    fmt.Sprintf("specialists.repo_dir exceeds maximum entry limit (%d)", maxRepoSpecialistDirEntries),
		}}
		return formatRepoSpecialistsFreshResult(viols, 0), viols, nil
	}
	if len(entries) == 0 {
		return checks.CheckResult{
			Name:   "repo_specialists_fresh",
			Status: checks.StatusPass,
			Detail: "no repo specialists present",
		}, []RepoSpecialistFreshnessViolation{}, nil
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	// Build live repository context ONCE and reuse across all repo specialists.
	pkt, ctxErr := skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
	if ctxErr != nil {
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
		if err := ctx.Err(); err != nil {
			return checks.CheckResult{}, nil, err
		}
		name := entry.Name()
		entryRel := repoDir + "/" + name
		safeEntryRel := prescreens.RedactSecretsInText(entryRel)

		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeEntryRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "invalid specialist directory entry name",
			})
			continue
		}

		entLinfo, entLerr := curRoot.Lstat(name)
		if entLerr != nil {
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeEntryRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    fmt.Sprintf("unable to inspect specialist entry: %s", prescreens.RedactSecretsInText(entLerr.Error())),
			})
			continue
		}
		if fsutil.IsInfoSymlinkOrJunction(entLinfo) {
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeEntryRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "specialist entry is a symlink or junction (refused for containment safety)",
			})
			continue
		}
		if !entLinfo.IsDir() {
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeEntryRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    "unexpected non-directory entry inside specialists.repo_dir",
			})
			continue
		}

		slug, slugErr := skills.ValidateDomainSlug(name)
		if slugErr != nil || slug != name {
			reason := "invalid specialist domain slug: directory name must match canonical domain slug exactly (no leading/trailing whitespace)"
			if slugErr != nil {
				reason = fmt.Sprintf("invalid specialist domain slug: %s", prescreens.RedactSecretsInText(slugErr.Error()))
			}
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeEntryRel,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    reason,
			})
			continue
		}

		safeDomain := prescreens.RedactSecretsInText(slug)
		skillRel := entryRel + "/SKILL.md"
		safeSkillRel := prescreens.RedactSecretsInText(skillRel)

		domRoot, domOpenErr := curRoot.OpenRoot(name)
		if domOpenErr != nil {
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeSkillRel,
				Domain:    safeDomain,
				Freshness: string(skills.FreshnessInvalid),
				Reason:    fmt.Sprintf("unable to open specialist directory: %s", prescreens.RedactSecretsInText(domOpenErr.Error())),
			})
			continue
		}

		var abortErr error
		func() {
			defer domRoot.Close()

			domStat, domStatErr := domRoot.Stat(".")
			if domStatErr != nil || !domStat.IsDir() || !os.SameFile(entLinfo, domStat) {
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    "specialist directory identity verification failed (possible symlink swap)",
				})
				return
			}

			sLinfo, sLerr := domRoot.Lstat("SKILL.md")
			if sLerr != nil {
				reason := fmt.Sprintf("unable to inspect SKILL.md: %s", prescreens.RedactSecretsInText(sLerr.Error()))
				if errors.Is(sLerr, os.ErrNotExist) {
					reason = "missing SKILL.md"
				}
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    reason,
				})
				return
			}
			if fsutil.IsInfoSymlinkOrJunction(sLinfo) {
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    "SKILL.md is a symlink or junction (refused for containment safety)",
				})
				return
			}
			if !sLinfo.Mode().IsRegular() {
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    "SKILL.md is not a regular file",
				})
				return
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
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    reason,
				})
				return
			}

			valRes, valErr := skills.ValidateTailoredSkillContent(ctx, skillRel, content, skills.ValidateTailoredOptions{
				Domain:  slug,
				Config:  cfg,
				Context: pkt,
			})
			if valErr != nil {
				if ctx.Err() != nil {
					abortErr = ctx.Err()
					return
				}
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    prescreens.RedactSecretsInText(valErr.Error()),
				})
				return
			}

			freshOK := valRes.Freshness == skills.FreshnessFresh || valRes.Freshness == skills.FreshnessStaleTTL
			if valRes.OK && freshOK {
				checkedCount++
				return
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
				violations = append(violations, RepoSpecialistFreshnessViolation{
					File:      safeSkillRel,
					Domain:    safeDomain,
					Freshness: string(skills.FreshnessInvalid),
					Reason:    prescreens.RedactSecretsInText(reason),
				})
				return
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
			violations = append(violations, RepoSpecialistFreshnessViolation{
				File:      safeSkillRel,
				Domain:    safeDomain,
				Freshness: freshnessStr,
				Reason:    prescreens.RedactSecretsInText(reason),
			})
		}()
		if abortErr != nil {
			return checks.CheckResult{}, nil, abortErr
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

func changedPathsContain(changedPaths map[string]bool, target string, caseInsensitive bool) bool {
	for rel := range changedPaths {
		if matchRelPathExact(rel, target, caseInsensitive) {
			return true
		}
	}
	return false
}

func checkIntentPropagationFromPaths(
	root string,
	cfg *config.Config,
	changedPaths map[string]bool,
	caseInsensitive bool,
) (checks.CheckResult, error) {
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, nil
	}
	rawIntent := strings.TrimSpace(cfg.Docs.Intent)
	if rawIntent == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}, nil
	}
	intentPath := normalizeRepoRelDir(rawIntent)
	if intentPath == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}, nil
	}

	if !changedPathsContain(changedPaths, intentPath, caseInsensitive) {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "docs.intent not modified",
		}, nil
	}

	candidates := make([]string, 0, 2)
	if !sameRelPath("README.md", intentPath, caseInsensitive) {
		candidates = append(candidates, "README.md")
	}
	rawHow := strings.TrimSpace(cfg.Docs.HowItWorks)
	if rawHow != "" && !fsutil.IsAnchoredPath(rawHow) {
		howPath := normalizeRepoRelDir(rawHow)
		if howPath != "" &&
			!sameRelPath(howPath, intentPath, caseInsensitive) &&
			!sameRelPath(howPath, "README.md", caseInsensitive) {
			candidates = append(candidates, howPath)
		}
	}

	rootHandle, openErr := os.OpenRoot(root)
	if openErr != nil {
		return checks.CheckResult{}, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to open repository root %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(openErr.Error()),
			),
			Err: openErr,
		}
	}
	defer rootHandle.Close()

	existingTargets := make([]string, 0, len(candidates))
	for _, target := range candidates {
		if isRegularFileInOpenRoot(rootHandle, target) {
			existingTargets = append(existingTargets, target)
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
		safeTarget := prescreens.RedactSecretsInText(target)
		if changedPathsContain(changedPaths, target, caseInsensitive) {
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
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, nil
	}
	if normalizeRepoRelDir(cfg.Docs.Intent) == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}, nil
	}

	gctx, err := gitCache.get()
	if err != nil {
		return checks.CheckResult{}, err
	}
	if !gctx.inGitRepo {
		if gctx.gitUnavailable {
			return checks.CheckResult{
				Name:   "intent_propagation",
				Status: checks.StatusPass,
				Detail: "skipped (git executable not available)",
			}, nil
		}
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (not a git repository)",
		}, nil
	}
	if gctx.toplevelResolveErr != nil {
		return checks.CheckResult{}, &CheckBarError{
			Msg: fmt.Sprintf(
				"unable to resolve git worktree for %s: %s",
				prescreens.RedactSecretsInText(root),
				prescreens.RedactSecretsInText(gctx.toplevelResolveErr.Error()),
			),
			Err: gctx.toplevelResolveErr,
		}
	}
	if gctx.headSHA == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}, nil
	}
	if gctx.diffBase == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gctx.effectiveBase))),
		}, nil
	}

	changedPaths := make(map[string]bool)

	// 1. Committed diff merge-base..HEAD (reusing cached diff output)
	diffStdout, diffErr := gitCache.committedDiffNameStatusZ(gctx)
	if diffErr != nil {
		return checks.CheckResult{}, diffErr
	}
	for _, rel := range parseDiffChangedPathsZ(diffStdout, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
	}

	// 2. Staged index and working tree changes (reusing cached porcelain status)
	if gctx.porcelainErr != nil {
		return checks.CheckResult{}, &CheckBarError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(gctx.porcelainErr, gctx.porcelainRes.Stderr)),
			Err: gctx.porcelainErr,
		}
	}
	for _, rel := range parsePorcelainChangedPathsZ(gctx.porcelainRaw, gctx.repoSubpath, gctx.caseInsensitive) {
		changedPaths[rel] = true
	}

	return checkIntentPropagationFromPaths(root, cfg, changedPaths, gctx.caseInsensitive)
}

func joinPreservingRaw(base, rel string) string {
	sep := string(os.PathSeparator)
	var parts []string
	start := 0
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' || rel[i] == '\\' {
			if i > start {
				parts = append(parts, rel[start:i])
			}
			start = i + 1
		}
	}
	if start < len(rel) {
		parts = append(parts, rel[start:])
	}
	if len(parts) == 0 {
		return base
	}
	tail := strings.Join(parts, sep)
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

func isTestsDocMarkdownFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".md") && lower != "readme.md"
}

func openVerifiedSubdirRoot(parent *os.Root, name string) (*os.Root, bool) {
	linfo, lerr := parent.Lstat(name)
	if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) || !linfo.IsDir() {
		return nil, false
	}
	sub, openErr := parent.OpenRoot(name)
	if openErr != nil {
		return nil, false
	}
	sinfo, statErr := sub.Stat(".")
	if statErr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
		_ = sub.Close()
		return nil, false
	}
	return sub, true
}

func collectTestsDocRelFiles(containedPath, repoRoot string) []string {
	relBase, err := filepath.Rel(repoRoot, containedPath)
	if err != nil {
		return nil
	}
	relBaseSlash := filepath.ToSlash(relBase)
	if relBaseSlash == ".." || strings.HasPrefix(relBaseSlash, "../") || filepath.IsAbs(relBase) {
		return nil
	}

	repoRootHandle, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer repoRootHandle.Close()

	startRoot := repoRootHandle
	ownsStart := false
	startPrefix := ""
	if relBaseSlash != "." {
		parts := strings.Split(relBaseSlash, "/")
		for _, seg := range parts {
			if seg == "" || seg == "." || seg == ".." {
				return nil
			}
		}

		cur := repoRootHandle
		ownsCur := false
		for _, seg := range parts[:len(parts)-1] {
			next, ok := openVerifiedSubdirRoot(cur, seg)
			if ownsCur {
				_ = cur.Close()
			}
			if !ok {
				return nil
			}
			cur = next
			ownsCur = true
		}

		leaf := parts[len(parts)-1]
		linfo, lerr := cur.Lstat(leaf)
		if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
			if ownsCur {
				_ = cur.Close()
			}
			return nil
		}
		if linfo.Mode().IsRegular() {
			if ownsCur {
				_ = cur.Close()
			}
			return []string{relBaseSlash}
		}
		if !linfo.IsDir() {
			if ownsCur {
				_ = cur.Close()
			}
			return nil
		}

		sub, openErr := cur.OpenRoot(leaf)
		if ownsCur {
			_ = cur.Close()
		}
		if openErr != nil {
			return nil
		}
		sinfo, statErr := sub.Stat(".")
		if statErr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = sub.Close()
			return nil
		}
		startRoot = sub
		ownsStart = true
		startPrefix = relBaseSlash
	}
	if ownsStart {
		defer startRoot.Close()
	}

	type dirEntryInfo struct {
		name  string
		linfo os.FileInfo
	}
	var collected []string
	var walk func(curRoot *os.Root, relPrefix string, depth int)
	walk = func(curRoot *os.Root, relPrefix string, depth int) {
		if depth > maxTestsDocDirDepth {
			return
		}
		dirFile, openErr := curRoot.Open(".")
		if openErr != nil {
			return
		}
		entries, readErr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if readErr != nil {
			return
		}

		var files []string
		var dirs []dirEntryInfo
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				continue
			}
			typ := entry.Type()
			if typ&os.ModeSymlink != 0 {
				continue
			}
			if typ.IsDir() {
				if depth >= maxTestsDocDirDepth || skipDocsDirs[name] {
					continue
				}
			} else if typ.IsRegular() {
				if !isTestsDocMarkdownFile(name) {
					continue
				}
			} else if typ != 0 {
				continue
			}

			linfo, lerr := curRoot.Lstat(name)
			if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
				continue
			}
			if linfo.IsDir() {
				if depth >= maxTestsDocDirDepth || skipDocsDirs[name] {
					continue
				}
				dirs = append(dirs, dirEntryInfo{name: name, linfo: linfo})
				continue
			}
			if linfo.Mode().IsRegular() {
				if !isTestsDocMarkdownFile(name) {
					continue
				}
				files = append(files, name)
			}
		}
		sort.Strings(files)
		sort.Slice(dirs, func(i, j int) bool { return dirs[i].name < dirs[j].name })

		for _, fname := range files {
			relFile := fname
			if relPrefix != "" {
				relFile = relPrefix + "/" + fname
			}
			collected = append(collected, relFile)
		}
		if depth >= maxTestsDocDirDepth {
			return
		}
		for _, d := range dirs {
			subRoot, subErr := curRoot.OpenRoot(d.name)
			if subErr != nil {
				continue
			}
			subStat, statErr := subRoot.Stat(".")
			if statErr != nil || !subStat.IsDir() || !os.SameFile(d.linfo, subStat) {
				_ = subRoot.Close()
				continue
			}
			nextPrefix := d.name
			if relPrefix != "" {
				nextPrefix = relPrefix + "/" + d.name
			}
			walk(subRoot, nextPrefix, depth+1)
			_ = subRoot.Close()
		}
	}
	walk(startRoot, startPrefix, 0)
	sort.Strings(collected)
	return collected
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

func scanContainedTestsDocForFigures(
	root string,
	contained string,
	allowISODates bool,
) ([]FigureViolation, []string) {
	info, err := os.Lstat(contained)
	if err != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
		return []FigureViolation{}, []string{}
	}

	violations := []FigureViolation{}
	parseErrors := []string{}

	for _, relFile := range collectTestsDocRelFiles(contained, root) {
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

		var inFenceChar byte
		inFenceLen := 0
		inPEMBody := false

		for idx, rawLine := range splitMarkdownLines(content) {
			lineNo := idx + 1
			strippedLead := strings.TrimLeft(rawLine, " ")
			indent := len(rawLine) - len(strippedLead)

			if inFenceLen > 0 {
				if indent <= 3 && len(strippedLead) >= inFenceLen && strippedLead[0] == inFenceChar {
					k := 0
					for k < len(strippedLead) && strippedLead[k] == inFenceChar {
						k++
					}
					if k >= inFenceLen && strings.TrimSpace(strippedLead[k:]) == "" {
						inFenceChar = 0
						inFenceLen = 0
					}
				}
				continue
			}

			if indent <= 3 && len(strippedLead) >= 3 && (strippedLead[0] == '`' || strippedLead[0] == '~') {
				fc := strippedLead[0]
				k := 0
				for k < len(strippedLead) && strippedLead[k] == fc {
					k++
				}
				if k >= 3 {
					infoStr := strippedLead[k:]
					if !(fc == '`' && strings.IndexByte(infoStr, '`') >= 0) {
						inFenceChar = fc
						inFenceLen = k
						inPEMBody = false
						continue
					}
				}
			}

			if isHeadingLine(rawLine) {
				inPEMBody = prescreens.AdvancePEMState(rawLine, inPEMBody)
				continue
			}

			if inPEMBody && !strings.Contains(rawLine, "PRIVATE KEY") {
				continue
			}

			if !inPEMBody && !hasASCIIDigit(rawLine) {
				inPEMBody = prescreens.AdvancePEMState(rawLine, false)
				continue
			}

			redactedLine, nextInPEM := prescreens.RedactDocumentLine(rawLine, inPEMBody)
			inPEMBody = nextInPEM

			prose := stripInlineCodeSpans(redactedLine)
			prose = stripSafeTechTokens(prose)

			hasDigit, hasLetter := scanProseFlags(prose)
			if !hasDigit {
				continue
			}

			var proseLower string
			if hasLetter {
				proseLower = asciiLower(prose)
			}
			var occupiedMask []bool
			var excerpt string
			excerptReady := false

			for _, spec := range figurePatterns {
				if allowISODates && spec.reason == "iso_date" {
					continue
				}
				switch spec.reason {
				case "currency":
					if !strings.ContainsAny(prose, "$€£¥") {
						continue
					}
				case "percentage":
					if strings.IndexByte(prose, '%') < 0 {
						continue
					}
				case "iso_date":
					if strings.IndexByte(prose, '-') < 0 || (!strings.Contains(prose, "19") && !strings.Contains(prose, "20")) {
						continue
					}
				case "quantity_with_unit", "assertion_figure":
					if !hasLetter {
						continue
					}
				case "decimal_number":
					if strings.IndexByte(prose, '.') < 0 {
						continue
					}
				}
				remaining := maxFigureViolations - len(violations)
				if remaining <= 0 {
					return violations, parseErrors
				}
				recordMatch := func(start, end int, checkOverlap bool) bool {
					if start > 0 {
						prev := prose[start-1]
						if spec.rejectPrevDigit && prev >= '0' && prev <= '9' {
							return false
						}
						if spec.rejectPrevComma && prev == ',' {
							return false
						}
					}
					if spec.requireTrailingWB && isWordAtByte(prose, end) {
						return false
					}
					if occupiedMask == nil {
						occupiedMask = make([]bool, len(prose))
					} else if checkOverlap {
						for p := start; p < end; p++ {
							if occupiedMask[p] {
								return false
							}
						}
					}
					for p := start; p < end; p++ {
						occupiedMask[p] = true
					}
					if !excerptReady {
						excerpt = prescreens.TruncateExcerptRunes(redactedLine, 120)
						excerptReady = true
					}
					violations = append(violations, FigureViolation{
						File:    redactedFile,
						Line:    lineNo,
						Match:   strings.Clone(prose[start:end]),
						Reason:  spec.reason,
						Excerpt: excerpt,
					})
					return len(violations) >= maxFigureViolations
				}
				switch spec.reason {
				case "quantity_with_unit":
					for _, loc := range findQuantityWithUnitMatches(proseLower, occupiedMask, remaining) {
						if recordMatch(loc[0], loc[1], false) {
							return violations, parseErrors
						}
					}
				case "assertion_figure":
					for _, loc := range findAssertionFigureMatches(proseLower, occupiedMask, remaining) {
						if recordMatch(loc[0], loc[1], false) {
							return violations, parseErrors
						}
					}
				default:
					target := prose
					if spec.matchLower {
						target = proseLower
					}
					const (
						figureMatchMinBatchSize = 8
						figureMatchBatchSize    = 1024
					)
					for off := 0; off < len(target); {
						if spec.startsWithWB && off > 0 && isASCIIWordByte(target[off-1]) {
							for off < len(target) && isASCIIWordByte(target[off]) {
								off++
							}
							if off >= len(target) {
								break
							}
						}
						batch := maxFigureViolations - len(violations)
						if batch < figureMatchMinBatchSize {
							batch = figureMatchMinBatchSize
						} else if batch > figureMatchBatchSize {
							batch = figureMatchBatchSize
						}
						batchLocs := spec.re.FindAllStringIndex(target[off:], batch)
						if len(batchLocs) == 0 {
							break
						}
						baseOff := off
						for _, loc := range batchLocs {
							if recordMatch(baseOff+loc[0], baseOff+loc[1], true) {
								return violations, parseErrors
							}
						}
						if len(batchLocs) < batch {
							break
						}
						lastEnd := baseOff + batchLocs[len(batchLocs)-1][1]
						if lastEnd <= off {
							off++
						} else {
							off = lastEnd
						}
					}
				}
			}
		}
	}

	return violations, parseErrors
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
		docTarget = joinPreservingRaw(root, expandedDoc)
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
	root string,
	cfg *config.Config,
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
		docTarget = joinPreservingRaw(root, expandedDoc)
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

	info, statErr := os.Lstat(contained)
	if statErr != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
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

	violations, figParseErrors := scanContainedTestsDocForFigures(root, contained, cfg.Bar.RealCasesOnly)
	*parseErrors = append(*parseErrors, figParseErrors...)

	if len(violations) > 0 || len(figParseErrors) > 0 {
		var parts []string
		if len(violations) > 0 {
			first := violations[0]
			parts = append(parts, fmt.Sprintf(
				"%d concrete test figure(s) in %s (e.g., %s:%d %s: %s)",
				len(violations), docsTests, first.File, first.Line, first.Reason, PythonReprString(first.Match),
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

	return checks.CheckResult{
		Name:   "no_test_figures_in_docs",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 concrete test figures in %s", docsTests),
	}, []FigureViolation{}
}

func partitionDiffPathsZ(raw, repoSubpath string, exemptPatterns []string, caseInsensitive bool) (reviewableRel, exemptGit []string) {
	tokens := strings.Split(raw, "\x00")
	seenRel := make(map[string]bool)
	reviewableGit := make(map[string]bool)
	var exemptGitCandidates []string

	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			oldRel, oldInside := prescreens.ToRepoRel(oldGit, repoSubpath, caseInsensitive)
			newRel, newInside := prescreens.ToRepoRel(newGit, repoSubpath, caseInsensitive)
			exempt := oldInside && newInside &&
				prescreens.IsPathExempt(oldRel, exemptPatterns) &&
				prescreens.IsPathExempt(newRel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, oldGit, newGit)
			} else {
				reviewableGit[oldGit] = true
				reviewableGit[newGit] = true
				if newInside && newRel != "" && newRel != "." && !seenRel[newRel] {
					seenRel[newRel] = true
					reviewableRel = append(reviewableRel, newRel)
				}
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			exempt := inside && prescreens.IsPathExempt(rel, exemptPatterns)
			if exempt {
				exemptGitCandidates = append(exemptGitCandidates, gitPath)
			} else {
				reviewableGit[gitPath] = true
				if inside && rel != "" && rel != "." && !seenRel[rel] {
					seenRel[rel] = true
					reviewableRel = append(reviewableRel, rel)
				}
			}
		}
	}

	seenEx := make(map[string]bool)
	for _, p := range exemptGitCandidates {
		if !reviewableGit[p] && !seenEx[p] {
			seenEx[p] = true
			exemptGit = append(exemptGit, p)
		}
	}
	return reviewableRel, exemptGit
}

type porcelainPathEntry struct {
	rel     string
	gitPath string
}

func parsePorcelainUntrackedZ(raw, repoSubpath string, caseInsensitive bool) []porcelainPathEntry {
	tokens := strings.Split(raw, "\x00")
	var untracked []porcelainPathEntry
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		gitPath := entry[3:]
		if strings.ContainsAny(xy, "RC") {
			if idx < total {
				idx++
			}
			continue
		}
		if xy == "??" {
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if inside && rel != "" && rel != "." {
				untracked = append(untracked, porcelainPathEntry{rel: rel, gitPath: gitPath})
			}
		}
	}
	return untracked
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
	tokens := strings.Split(raw, "\x00")
	var divergent []porcelainPathEntry
	seenGit := make(map[string]bool)
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		gitPath := entry[3:]
		if strings.ContainsAny(xy, "RC") {
			if idx < total {
				idx++
			}
		}
		x, y := xy[0], xy[1]
		if x == '?' || x == '!' || y == ' ' {
			continue
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		if prescreens.IsPathExempt(rel, exemptPatterns) {
			continue
		}
		if !seenGit[gitPath] {
			seenGit[gitPath] = true
			divergent = append(divergent, porcelainPathEntry{rel: rel, gitPath: gitPath})
		}
	}
	return divergent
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
	tokens := strings.Split(raw, "\x00")
	var headDivergent []porcelainPathEntry
	seenGit := make(map[string]bool)
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		destGit := entry[3:]
		srcGit := ""
		hasSrc := false
		if strings.ContainsAny(xy, "RC") && idx < total {
			srcGit = tokens[idx]
			idx++
			hasSrc = true
		}
		x, y := xy[0], xy[1]
		if x == ' ' || x == '?' || x == '!' {
			continue
		}
		if x == 'A' && y != 'U' && y != 'A' {
			continue
		}
		candidates := []string{destGit}
		if hasSrc && srcGit != "" {
			candidates = append(candidates, srcGit)
		}
		for _, gitPath := range candidates {
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if !inside || rel == "" || rel == "." {
				continue
			}
			if prescreens.IsPathExempt(rel, exemptPatterns) {
				continue
			}
			if !seenGit[gitPath] {
				seenGit[gitPath] = true
				headDivergent = append(headDivergent, porcelainPathEntry{rel: rel, gitPath: gitPath})
			}
		}
	}
	return headDivergent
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
// pathspec per batch so progress is guaranteed).
func chunkLiteralPathspecs(dir string, baseArgs, gitPaths []string, budgetBytes int) [][]string {
	if len(gitPaths) == 0 {
		return nil
	}
	baseUsed := estimateCmdBytes(dir, baseArgs)
	var batches [][]string
	var cur []string
	used := baseUsed
	for _, p := range gitPaths {
		spec := ":(literal)" + p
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
	if gctx.headSHA == "" {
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
		for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseDivArgs, divGitPaths, cmdBudget) {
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
			for _, batch := range chunkLiteralPathspecs(gctx.gitToplevel, baseHeadArgs, headGitPaths, cmdBudget) {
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

func resolveRepoRoot(repoRoot string) (string, error) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	root, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: err,
			}
		}
		if strings.Contains(err.Error(), "not a directory") {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("repository path is not a directory: %s", repoRoot),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	if _, err := os.Stat(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", &CheckBarError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: err,
			}
		}
		return "", &CheckBarError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	return root, nil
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
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	var validatedBase *string
	if baseRef != nil {
		b, berr := validateBarBaseRef(*baseRef)
		if berr != nil {
			return checks.CheckResult{}, berr
		}
		validatedBase = &b
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
	}
	res, _, err := checkProtectedFiles(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return res, nil
}

// CheckNoTestFiguresGate evaluates the no_test_figures_in_docs Bar gate using an
// already-loaded Config without re-loading config or spawning git commands.
func CheckNoTestFiguresGate(root string, cfg *config.Config) checks.CheckResult {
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
		res, _ := checkNoTestFiguresGate(root, cfg, &parseErrors)
		return res
	}
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{
			Name:   "no_test_figures_in_docs",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}
	var parseErrors []string
	res, _ := checkNoTestFiguresGate(resolvedRoot, cfg, &parseErrors)
	return res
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
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	var validatedBase *string
	if baseRef != nil {
		b, berr := validateBarBaseRef(*baseRef)
		if berr != nil {
			return checks.CheckResult{}, berr
		}
		validatedBase = &b
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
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
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	res, _, err := checkRepoSpecialistsFresh(ctx, resolvedRoot, cfg)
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
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	var validatedBase *string
	if baseRef != nil {
		b, berr := validateBarBaseRef(*baseRef)
		if berr != nil {
			return checks.CheckResult{}, berr
		}
		validatedBase = &b
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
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
	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	var validatedBase *string
	if baseRef != nil {
		b, berr := validateBarBaseRef(*baseRef)
		if berr != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, berr
		}
		validatedBase = &b
	}
	gitCache := &gitContextCache{
		ctx:             ctx,
		root:            resolvedRoot,
		cfg:             cfg,
		explicitBaseRef: validatedBase,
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
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, nil
	}
	if cfg.Specialists.Storage != "repo" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.storage is not repo)",
		}, nil
	}
	repoDir := normalizeRepoRelDir(cfg.Specialists.RepoDir)
	if repoDir == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (specialists.repo_dir is empty)",
		}, nil
	}

	resolvedRoot, err := resolveRepoRoot(root)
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
	if gitIn.HeadSHA == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}, nil
	}
	if gitIn.DiffBase == "" {
		return checks.CheckResult{
			Name:   "specialist_generated_at",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gitIn.EffectiveBase))),
		}, nil
	}
	if _, berr := validateBarBaseRef(gitIn.DiffBase); berr != nil {
		return checks.CheckResult{}, berr
	}

	changedPaths := make(map[string]bool, len(gitIn.CommittedChangedPaths))
	for _, rel := range gitIn.CommittedChangedPaths {
		if rel != "" && rel != "." {
			changedPaths[rel] = true
		}
	}

	if gitIn.HasWorktreeChanges {
		if gitIn.WorktreeChangedPaths != nil {
			for _, rel := range gitIn.WorktreeChangedPaths {
				if rel != "" && rel != "." {
					changedPaths[rel] = true
				}
			}
		} else {
			scope := "."
			if gitIn.RepoSubpath != "" {
				if gitIn.CaseInsensitive {
					scope = ":(icase,literal)" + gitIn.RepoSubpath
				} else {
					scope = ":(literal)" + gitIn.RepoSubpath
				}
			}
			statusRes, statusErr := gitutil.RunGit(
				ctx,
				resolvedTop,
				"-c", "core.quotepath=false",
				"status",
				"--porcelain",
				"-z",
				"--untracked-files=all",
				"--",
				scope,
			)
			if statusErr != nil {
				return checks.CheckResult{}, &CheckBarError{
					Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr)),
					Err: statusErr,
				}
			}
			for _, rel := range parsePorcelainChangedPathsZ(statusRes.Stdout, gitIn.RepoSubpath, gitIn.CaseInsensitive) {
				changedPaths[rel] = true
			}
		}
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
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checks.CheckResult{}, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (not in project mode)",
		}, nil
	}
	if normalizeRepoRelDir(cfg.Docs.Intent) == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (docs.intent is empty)",
		}, nil
	}

	resolvedRoot, err := resolveRepoRoot(root)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if gitIn.HeadSHA == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: "skipped (HEAD has no commits yet)",
		}, nil
	}
	if gitIn.DiffBase == "" {
		return checks.CheckResult{
			Name:   "intent_propagation",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (base ref %s not found)", PythonReprString(prescreens.RedactSecretsInText(gitIn.EffectiveBase))),
		}, nil
	}

	changedPaths := make(map[string]bool, len(gitIn.CommittedChangedPaths))
	for _, rel := range gitIn.CommittedChangedPaths {
		if rel != "" && rel != "." {
			changedPaths[rel] = true
		}
	}

	if gitIn.HasWorktreeChanges {
		if gitIn.WorktreeChangedPaths != nil {
			for _, rel := range gitIn.WorktreeChangedPaths {
				if rel != "" && rel != "." {
					changedPaths[rel] = true
				}
			}
		} else {
			if strings.TrimSpace(gitIn.GitToplevel) == "" {
				return checks.CheckResult{}, &CheckBarError{Msg: "resolved git toplevel must not be empty"}
			}
			resolvedTop, topErr := fsutil.ResolveDirStrictCycles(gitIn.GitToplevel)
			if topErr != nil {
				return checks.CheckResult{}, &CheckBarError{
					Msg: fmt.Sprintf(
						"unable to resolve git worktree %s: %s",
						prescreens.RedactSecretsInText(gitIn.GitToplevel),
						prescreens.RedactSecretsInText(topErr.Error()),
					),
					Err: topErr,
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
			statusRes, statusErr := gitutil.RunGit(
				ctx,
				resolvedTop,
				"-c", "core.quotepath=false",
				"status",
				"--porcelain",
				"-z",
				"--untracked-files=all",
				"--",
				scope,
			)
			if statusErr != nil {
				return checks.CheckResult{}, &CheckBarError{
					Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr)),
					Err: statusErr,
				}
			}
			for _, rel := range parsePorcelainChangedPathsZ(statusRes.Stdout, gitIn.RepoSubpath, gitIn.CaseInsensitive) {
				changedPaths[rel] = true
			}
		}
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

	root, err := resolveRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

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
	cfg := resolvedCfg.Config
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
	}

	protCheck, protectedViolations, err := checkProtectedFiles(ctx, root, cfg, opts.AllowProtected, gitCache)
	if err != nil {
		return nil, err
	}
	docCheck, docReaders := checkDocReadersGate(root, cfg, &parseErrors)
	figCheck, figureViolations := checkNoTestFiguresGate(root, cfg, &parseErrors)
	specGenCheck, specGenViolations, err := checkSpecialistGeneratedAt(ctx, root, cfg, gitCache)
	if err != nil {
		return nil, err
	}
	specFreshCheck, specFreshViolations, err := checkRepoSpecialistsFresh(ctx, root, cfg)
	if err != nil {
		return nil, err
	}
	intentPropCheck, err := checkIntentPropagation(ctx, root, cfg, gitCache)
	if err != nil {
		return nil, err
	}

	checkList := []checks.CheckResult{protCheck, docCheck, figCheck, specGenCheck, specFreshCheck, intentPropCheck}
	prescreenFindings := []prescreens.PrescreenFinding{}

	includePrescreens := opts.IncludePrescreens == nil || *opts.IncludePrescreens
	if includePrescreens {
		gitInputs, gerr := collectGitPrescreenInputs(ctx, root, cfg, gitCache)
		if gerr != nil {
			return nil, gerr
		}
		if gitInputs != nil {
			psReport := prescreens.RunStaticPrescreens(root, prescreens.Options{
				DiffText:               gitInputs.diffText,
				ChangedPaths:           gitInputs.changedPaths,
				RepoSubpath:            gitInputs.repoSubpath,
				CaseInsensitiveSubpath: gitInputs.caseInsensitive,
				ExemptPatterns:         gitInputs.exemptPatterns,
				EnablePerfPrescreen:    prescreens.Bool(cfg.Bar.PerformanceAudit),
				EnableDedupPrescreen:   prescreens.Bool(cfg.Simplify.DedupPrescreen),
				DedupMinLines:          cfg.Simplify.MinLines,
				DedupTestMinLines:      cfg.Simplify.TestMinLines,
				DedupMinTokens:         cfg.Simplify.MinTokens,
				DedupIgnoreGlobs:       cfg.Simplify.IgnoreGlobs,
			})
			checkList = append(checkList, psReport.Checks...)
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
