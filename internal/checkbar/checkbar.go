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
//  7. blocked_new_globs: no newly added files matching bar.blocked_new_globs
//     without explicit owner approval (--allow-protected).
//  8. ratchet_no_growth_globs: no net line growth (or binary additions) on
//     files matching bar.ratchet_no_growth_globs without --allow-protected.
//  9. Folded static pre-screens: secret_scan, python_compat, advisory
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
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"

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
	maxFigureViolations         = 10_000
	maxTestsDocDirDepth         = 32
	maxSpecialistSkillBytes     = 1024 * 1024
	maxRepoSpecialistDirEntries = 512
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

// RatchetNoGrowthViolation represents a net line-count growth (or binary
// addition/modification) detected on a path matching bar.ratchet_no_growth_globs.
type RatchetNoGrowthViolation struct {
	Path     string `json:"path"`
	Added    int    `json:"added"`
	Deleted  int    `json:"deleted"`
	NetDelta int    `json:"net_delta"`
	Binary   bool   `json:"binary,omitempty"`
}

// RedactedCopy returns a copy of RatchetNoGrowthViolation with defense-in-depth
// secret redaction applied to Path.
func (v RatchetNoGrowthViolation) RedactedCopy() RatchetNoGrowthViolation {
	v.Path = prescreens.RedactSecretsInText(v.Path)
	return v
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to all string
// fields with SetEscapeHTML(false) so direct json.Marshal callers cannot leak secrets.
func (v RatchetNoGrowthViolation) MarshalJSON() ([]byte, error) {
	type ratchetNoGrowthViolationAlias RatchetNoGrowthViolation
	return prescreens.MarshalJSONNoEscape(ratchetNoGrowthViolationAlias(v.RedactedCopy()))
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
	BlockedNewViolations              []string                           `json:"blocked_new_violations"`
	RatchetNoGrowthViolations         []RatchetNoGrowthViolation         `json:"ratchet_no_growth_violations"`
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
			BlockedNewViolations:              []string{},
			RatchetNoGrowthViolations:         []RatchetNoGrowthViolation{},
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
	blockedNewOut := prescreens.RedactStringSlice(r.BlockedNewViolations)

	ratchetOut := make([]RatchetNoGrowthViolation, len(r.RatchetNoGrowthViolations))
	for i, rv := range r.RatchetNoGrowthViolations {
		ratchetOut[i] = rv.RedactedCopy()
	}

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
		BlockedNewViolations:              blockedNewOut,
		RatchetNoGrowthViolations:         ratchetOut,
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

	ratchetOut := make([]map[string]any, 0, len(redacted.RatchetNoGrowthViolations))
	for _, rv := range redacted.RatchetNoGrowthViolations {
		entry := map[string]any{
			"path":      rv.Path,
			"added":     rv.Added,
			"deleted":   rv.Deleted,
			"net_delta": rv.NetDelta,
		}
		if rv.Binary {
			entry["binary"] = true
		}
		ratchetOut = append(ratchetOut, entry)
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
		"blocked_new_violations":               redacted.BlockedNewViolations,
		"ratchet_no_growth_violations":         ratchetOut,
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
// When SkipFindingsHygiene is true, CheckFindingsHygiene is skipped for callers
// (such as pre-push hooks) that run per-branch findings hygiene checks directly.
// When Config is non-nil, RunCheckBar reuses it instead of calling config.Load
// again while still enforcing config.ModeExcluded fail-closed.
type Options struct {
	BaseRef                *string
	AllowProtected         bool
	StagedOnly             bool
	IncludePrescreens      *bool
	SkipAdvisoryPrescreens bool
	SkipDocReaders         bool
	SkipFindingsHygiene    bool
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

	// Package-level RE2 compiled once from SafeRuntimeVersionLanguageRegistry +
	// standard technical prefixes so safe version/protocol labels are stripped in
	// a single linear O(N) pass before structural figure detection.
	safeTechTokenRE = regexp.MustCompile(buildSafeTechTokenPattern())
)

type figurePatternSpec struct {
	reason            string
	re                *regexp.Regexp
	startsWithWB      bool
	rejectPrevDigit   bool
	rejectPrevComma   bool
	requireTrailingWB bool
}

// Concrete test-figure patterns in priority order (strictly linear-time structural RE2).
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
		reason: "quantity_with_unit",
		re: regexp.MustCompile(
			`(?i)\b\d+(?:,\d{3})*(?:\.\d+)?\s*(?:ms|secs?|seconds?|mins?|minutes?|hrs?|hours?|days?|bytes?|kb|kib|mb|mib|gb|gib|items?|rows?|entries|files?|lines?|tests?|cases?|errors?|warnings?|retries|attempts?|chars?|characters?)\b`,
		),
		startsWithWB:      true,
		rejectPrevDigit:   true,
		rejectPrevComma:   true,
		requireTrailingWB: true,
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

func buildSafeTechTokenPattern() string {
	seen := make(map[string]bool)
	var runtimes []string
	addRuntime := func(tok string) {
		lower := strings.ToLower(strings.TrimSpace(tok))
		if lower == "" || lower == "r" || seen[lower] {
			return
		}
		seen[lower] = true
		runtimes = append(runtimes, lower)
	}
	for _, spec := range SafeRuntimeVersionLanguageRegistry {
		for _, tok := range spec.RuntimeTokens {
			addRuntime(tok)
		}
	}
	for _, osTok := range []string{"windows", "macos", "linux"} {
		addRuntime(osTok)
	}
	// Longest-first ensures "node.js" precedes "node" and "vb.net" precedes "vb".
	sort.Slice(runtimes, func(i, j int) bool {
		if len(runtimes[i]) != len(runtimes[j]) {
			return len(runtimes[i]) > len(runtimes[j])
		}
		return runtimes[i] < runtimes[j]
	})
	escaped := make([]string, len(runtimes))
	for i, tok := range runtimes {
		escaped[i] = regexp.QuoteMeta(tok)
	}
	return `\b(?i:utf|iso|sha|md|aes|rsa|ecdsa|base|pkcs|ieee|ecma|hcl|tls|ssl|https?|html|css|es|ipv|oauth|posix|ascii|ansi)[/\s#-]?\d+(?:[.-]\d+)*\b` +
		`|\b(?i:rfc|pep|cve|cwe|wcag)\s+\d+(?:\.\d+)*\b` +
		`|\b(?i:v)\d+(?:\.\d+)*\b` +
		`|\b(?i:` + strings.Join(escaped, "|") + `)\s+\d+(?:\.\d+)*\+?` +
		`|\b(?-i:R)\s+\d+(?:\.\d+)*\+?` +
		`|\b\d+:\d+\b`
}

func stripSafeTechTokens(s string) string {
	if !hasASCIIDigit(s) {
		return s
	}
	return safeTechTokenRE.ReplaceAllString(s, " ")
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
	return gitutil.IsGitIgnorecase(ctx, gitToplevel)
}

// RunPorcelainStatusZ runs `git -c core.quotepath=false status --porcelain -z`
// scoped to scope inside gitToplevel. When untrackedMode is non-empty (e.g.
// "normal" or "all"), `--untracked-files=<untrackedMode>` is passed.
func RunPorcelainStatusZ(ctx context.Context, gitToplevel, scope, untrackedMode string) (string, error) {
	out, err := gitutil.RunPorcelainStatusZ(ctx, gitToplevel, scope, untrackedMode)
	if err != nil {
		return "", &CheckBarError{Msg: prescreens.RedactSecretsInText(err.Error()), Err: err}
	}
	return out, nil
}

// RunRepoSyncAndDocChecks executes the folded repo_sync and tests_parity /
// doc_readers checks shared by sweep-prep across Project Mode and Global Mode,
// failing closed on ModeExcluded.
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
	porcelainErr       error
}

type gitContextCache struct {
	*gitutil.StagedSnapshot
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
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		c.stagedDiffErr = err
		return "", err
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
	if err := requireNonEmptyGitToplevel(gctx.gitToplevel); err != nil {
		c.diffErr = err
		return "", err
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
			Msg: fmt.Sprintf("unable to inspect git diff against %s: %s", PythonReprString(prescreens.RedactSecretsInText(gctx.effectiveBase)), prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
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
	scope := gitutil.FormatSubpathScope(repoSubpath, caseInsensitive)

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
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(prescreens.RedactSecretsInText(effectiveBase))),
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
					Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", PythonReprString(prescreens.RedactSecretsInText(effectiveBase))),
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

	porcelainRaw, porcelainErr := RunPorcelainStatusZ(ctx, gitToplevel, scope, "all")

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
		porcelainRaw:    porcelainRaw,
		porcelainErr:    porcelainErr,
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

func walkResolvedGitChangedPaths(
	gitCache *gitContextCache,
	gctx *gitCheckContext,
	includeCommitted bool,
	addRel func(string),
) error {
	if includeCommitted {
		for _, rel := range gitCache.resolvedCommittedPaths {
			addRel(rel)
		}
	}
	if !gitCache.hasWorktreeChanges {
		return nil
	}
	if gitCache.resolvedWorktreePaths != nil {
		for _, rel := range gitCache.resolvedWorktreePaths {
			addRel(rel)
		}
		return nil
	}
	if err := gitCache.ensurePorcelain(gctx); err != nil {
		return err
	}
	for _, rel := range gitutil.PorcelainChangedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive) {
		addRel(rel)
	}
	return nil
}

func collectGitCacheChangedPaths(
	gitCache *gitContextCache,
	gctx *gitCheckContext,
	includeCommitted bool,
) (map[string]bool, error) {
	changedPaths := make(map[string]bool)
	addRel := func(rel string) {
		if rel != "" && rel != "." {
			changedPaths[rel] = true
		}
	}
	if gitCache.fromResolvedGit {
		if err := walkResolvedGitChangedPaths(gitCache, gctx, includeCommitted, addRel); err != nil {
			return nil, err
		}
		return changedPaths, nil
	}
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
		var cbErr *CheckBarError
		if errors.As(gctx.porcelainErr, &cbErr) {
			return nil, cbErr
		}
		return nil, &CheckBarError{
			Msg: prescreens.RedactSecretsInText(gctx.porcelainErr.Error()),
			Err: gctx.porcelainErr,
		}
	}
	for _, rel := range gitutil.PorcelainChangedPaths(gitutil.ParsePorcelainZ(gctx.porcelainRaw), gctx.repoSubpath, gctx.caseInsensitive) {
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
			advisoryNote = fmt.Sprintf("base ref %s not found; inspected working tree only", PythonReprString(prescreens.RedactSecretsInText(gctx.effectiveBase)))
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

// parseSpecialistFrontmatterAndBody normalizes line endings to LF, splits a
// Markdown document strictly into YAML frontmatter (delimited by opening `---`
// on line 1 and closing `---`) and body, and extracts `generated_at` strictly
// from top-level frontmatter via go.yaml.in/yaml/v4.
func parseSpecialistFrontmatterAndBody(raw string) (genAt, body string, ok bool) {
	norm := strings.TrimPrefix(raw, "\ufeff")
	norm = strings.ReplaceAll(norm, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")

	firstNL := strings.IndexByte(norm, '\n')
	if firstNL < 0 || strings.TrimRight(norm[:firstNL], " \t") != "---" {
		return "", "", false
	}

	rest := norm[firstNL+1:]
	frontmatter, foundClose := "", false
	for pos := 0; pos <= len(rest); {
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
			frontmatter = rest[:pos]
			if nextPos <= len(rest) {
				body = rest[nextPos:]
			}
			foundClose = true
			break
		}
		if nextPos > len(rest) {
			break
		}
		pos = nextPos
	}
	if !foundClose {
		return "", "", false
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(frontmatter), &doc); err != nil {
		return "", "", false
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return "", "", false
	}

	foundGenAt := false
	mapping := doc.Content[0]
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		kNode, vNode := mapping.Content[i], mapping.Content[i+1]
		if kNode.Kind != yaml.ScalarNode || kNode.Anchor != "" || kNode.Style&yaml.TaggedStyle != 0 || kNode.Value != "generated_at" {
			continue
		}
		if foundGenAt {
			return "", "", false
		}
		if vNode.Kind != yaml.ScalarNode ||
			vNode.Anchor != "" ||
			vNode.Tag == "!!null" ||
			vNode.Style&(yaml.TaggedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 ||
			vNode.Value == "" {
			return "", "", false
		}
		genAt = vNode.Value
		foundGenAt = true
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

func findCaseFoldTreeEntryOID(raw, seg string) (string, bool) {
	for _, rec := range strings.Split(raw, "\x00") {
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok || !strings.EqualFold(name, seg) {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) == 3 && fields[0] == "040000" && fields[1] == "tree" && oidHexRE.MatchString(fields[2]) {
			return fields[2], true
		}
	}
	return "", false
}

func resolveCaseFoldTreeOID(
	ctx context.Context,
	gitToplevel, effectiveBase, diffBase, gitRepoDir string,
) (string, bool, error) {
	curOID := diffBase
	matchedAny := false
	for _, seg := range strings.Split(gitRepoDir, "/") {
		if seg == "" {
			continue
		}
		lsRes, lsErr := gitutil.RunGit(
			ctx, gitToplevel,
			"-c", "core.quotepath=false",
			"ls-tree", "-d", "-z", curOID,
		)
		if lsErr != nil {
			return "", false, wrapLsTreeError(ctx, effectiveBase, "checking base specialists", "list base specialist tree", lsErr, lsRes.Stderr)
		}
		nextOID, ok := findCaseFoldTreeEntryOID(lsRes.Stdout, seg)
		if !ok {
			return "", false, nil
		}
		curOID = nextOID
		matchedAny = true
	}
	return curOID, matchedAny, nil
}

func loadBaseSpecialistBlobs(
	ctx context.Context,
	gitToplevel, effectiveBase, diffBase, repoSubpath, repoDir string,
	dirSegs []string,
	caseInsensitive bool,
) (map[string]baseSpecialistBlob, error) {
	if err := requireNonEmptyGitToplevel(gitToplevel); err != nil {
		return nil, err
	}
	blobs := make(map[string]baseSpecialistBlob)
	gitRepoDir := repoDir
	if repoSubpath != "" {
		gitRepoDir = repoSubpath + "/" + repoDir
	}

	lsRes, lsErr := gitutil.RunGit(ctx, gitToplevel, "-c", "core.quotepath=false", "ls-tree", "-r", "-l", "-z", diffBase, "--", ":(literal)"+gitRepoDir)
	if lsErr != nil {
		return nil, wrapLsTreeError(ctx, effectiveBase, "checking base specialists", "list base specialist tree", lsErr, lsRes.Stderr)
	}
	pathPrefix := ""
	if caseInsensitive && lsRes.Stdout == "" {
		leafOID, found, foldErr := resolveCaseFoldTreeOID(ctx, gitToplevel, effectiveBase, diffBase, gitRepoDir)
		if foldErr != nil || !found {
			return blobs, foldErr
		}
		lsRes, lsErr = gitutil.RunGit(ctx, gitToplevel, "-c", "core.quotepath=false", "ls-tree", "-r", "-l", "-z", leafOID)
		if lsErr != nil {
			return nil, wrapLsTreeError(ctx, effectiveBase, "checking base specialists", "list base specialist tree", lsErr, lsRes.Stderr)
		}
		pathPrefix = gitRepoDir + "/"
	}

	parseLsTreeBlobEntries(lsRes.Stdout, func(gitPath string, blob baseSpecialistBlob) {
		if pathPrefix != "" {
			gitPath = pathPrefix + gitPath
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." || !matchRepoSpecialistSkillPathSegs(rel, dirSegs, caseInsensitive) {
			return
		}
		key := rel
		if caseInsensitive {
			key = strings.ToLower(rel)
		}
		if _, exists := blobs[key]; !exists {
			blobs[key] = blob
		}
	})
	return blobs, nil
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
		stagedBlobs, batchErr := gitCache.readStagedUTF8Blobs(gctx, gitPaths, maxSpecialistSkillBytes)
		if batchErr != nil {
			return checks.CheckResult{}, nil, batchErr
		}
		for i, relPath := range matchedPaths {
			res := stagedBlobs[gitPaths[i]]
			if !res.Found {
				continue
			}
			diskEntries = append(diskEntries, specialistDiskEntry{
				relPath: relPath,
				content: res.Content,
				readErr: res.Err,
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

	baseBlobs, lsErr := loadBaseSpecialistBlobs(
		ctx,
		gitToplevel,
		effectiveBase,
		diffBase,
		repoSubpath,
		repoDir,
		dirSegs,
		caseInsensitive,
	)
	if lsErr != nil {
		return checks.CheckResult{}, nil, lsErr
	}

	violations := make([]SpecialistGeneratedAtViolation, 0)
	checkedExisting := 0

	for _, item := range diskEntries {
		lookupKey := item.relPath
		if caseInsensitive {
			lookupKey = strings.ToLower(item.relPath)
		}
		baseBlob, existsAtBase := baseBlobs[lookupKey]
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
	for _, seg := range strings.Split(relPath, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return intentTargetMissing
		}
	}
	res, err := fsutil.InspectRelPathInOpenRoot(rootHandle, relPath)
	if err != nil || !res.Exists {
		return intentTargetMissing
	}
	defer res.Close()
	if res.IsSymlinkOrJunction {
		return intentTargetMissing
	}
	if res.IsRegular {
		return intentTargetFile
	}
	if res.IsDir {
		dirRoot, openErr := fsutil.OpenVerifiedChildRoot(res.ParentRoot, res.LeafName)
		if openErr == nil {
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
// rootHandle via fsutil.OpenVerifiedChildRoot, rejecting symlinks, junctions,
// non-directories, and symlink swaps fail-closed. On success the caller owns
// and must close dirRoot.
func openVerifiedRepoSpecialistsDir(
	rootHandle *os.Root,
	dirSegs []string,
) (dirRoot *os.Root, leafLinfo os.FileInfo, missing bool, viol *RepoSpecialistFreshnessViolation) {
	if len(dirSegs) == 0 {
		return nil, nil, true, nil
	}
	curRoot := rootHandle
	ownsCur := false

	curRel := ""
	for _, seg := range dirSegs {
		if curRel == "" {
			curRel = seg
		} else {
			curRel = curRel + "/" + seg
		}
		safeCurRel := prescreens.RedactSecretsInText(curRel)
		nextRoot, stepErr := fsutil.OpenVerifiedChildRoot(curRoot, seg)
		if ownsCur {
			_ = curRoot.Close()
			ownsCur = false
		}
		if stepErr != nil {
			if errors.Is(stepErr, os.ErrNotExist) {
				return nil, nil, true, nil
			}
			var reason string
			switch {
			case errors.Is(stepErr, fsutil.ErrSymlinkOrJunction):
				if strings.Contains(stepErr.Error(), "changed during open") {
					reason = "specialists.repo_dir identity verification failed (possible symlink swap)"
				} else {
					reason = "specialists.repo_dir path is a symlink or junction (refused for containment safety)"
				}
			case errors.Is(stepErr, fsutil.ErrNotDirectory):
				reason = "specialists.repo_dir path is not a directory"
			default:
				reason = fmt.Sprintf("unable to open specialists.repo_dir: %s", prescreens.RedactSecretsInText(stepErr.Error()))
			}
			v := invalidRepoSpecialistViolation(safeCurRel, "", reason)
			return nil, nil, false, &v
		}
		curRoot = nextRoot
		ownsCur = true
	}

	sinfo, statErr := curRoot.Stat(".")
	if statErr != nil || !sinfo.IsDir() {
		_ = curRoot.Close()
		v := invalidRepoSpecialistViolation(prescreens.RedactSecretsInText(curRel), "", "specialists.repo_dir identity verification failed (possible symlink swap)")
		return nil, nil, false, &v
	}
	return curRoot, sinfo, false, nil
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
	entries []gitutil.StagedIndexEntry,
	repoDir string,
	snap *gitutil.StagedSnapshot,
	gctx *gitCheckContext,
) (candidates []stagedSpecialistCandidate, violations []RepoSpecialistFreshnessViolation) {
	safeRepoDir := prescreens.RedactSecretsInText(repoDir)
	violations = make([]RepoSpecialistFreshnessViolation, 0)
	matchedEntries := 0
	for _, ent := range entries {
		gp := ent.GitPath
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
		idxEntry := ent
		if looked, ok := snap.Lookup(gp); ok {
			idxEntry = looked
		}
		if isExactRepoDir {
			reason := "specialists.repo_dir is not a directory in staged index"
			if idxEntry.IsLink {
				reason = "specialists.repo_dir is a symlink (mode 120000) in staged index"
			} else if idxEntry.NonReg {
				reason = fmt.Sprintf("specialists.repo_dir has non-regular git mode %s in staged index", idxEntry.Mode)
			}
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", reason))
			continue
		}
		if idxEntry.IsLink {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", "staged specialist entry is a symlink (mode 120000, refused for containment safety)"))
			continue
		}
		if idxEntry.NonReg {
			violations = append(violations, invalidRepoSpecialistViolation(safeRel, "", fmt.Sprintf("staged specialist entry has non-regular git mode %s", idxEntry.Mode)))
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
	entries, err := gitCache.loadStagedPrefix(gctx, gitPrefix)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	candidates, violations := classifyStagedSpecialists(entries, repoDir, gitCache.StagedSnapshot, gctx)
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
	blobs, batchErr := gitCache.readStagedUTF8Blobs(gctx, candGitPaths, skills.MaxSkillReadBytes)
	if batchErr != nil {
		return checks.CheckResult{}, nil, batchErr
	}

	const maxStagedAgentsMDBytes int64 = 128 * 1024
	var tailorOpts skills.TailorContextOptions
	agentsGitPath := joinRepoSubpathPosix(gctx.repoSubpath, "AGENTS.md")
	agentsBlobs, agentsErr := gitCache.readStagedUTF8Blobs(gctx, []string{agentsGitPath}, maxStagedAgentsMDBytes)
	if agentsErr != nil {
		return checks.CheckResult{}, nil, agentsErr
	}
	if ab := agentsBlobs[agentsGitPath]; ab.Found {
		if ab.Err != nil {
			return checks.CheckResult{}, nil, &CheckBarError{
				Msg: fmt.Sprintf(
					"unable to read staged AGENTS.md for repo_specialists_fresh: %s",
					prescreens.RedactSecretsInText(ab.Err.Error()),
				),
				Err: ab.Err,
			}
		}
		stagedAgents := ab.Content
		tailorOpts.AgentsMDOverride = &stagedAgents
	}

	pkt, ctxErr := skills.InspectRepoContext(ctx, root, cfg, tailorOpts)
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
		if blob.Err != nil {
			violations = append(violations, invalidRepoSpecialistViolation(safeSkillRel, safeDomain, prescreens.RedactSecretsInText(blob.Err.Error())))
			continue
		}
		if !blob.Found {
			violations = append(violations, invalidRepoSpecialistViolation(safeSkillRel, safeDomain, "staged SKILL.md blob missing from git index"))
			continue
		}
		valRes, valErr := skills.ValidateTailoredSkillContent(ctx, cand.relPath, blob.Content, skills.ValidateTailoredOptions{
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
		found := scanMarkdownForFigures(
			redactedFile,
			content,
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
			parts = append(parts, fmt.Sprintf("%d parse error(s): %s", len(figParseErrors), prescreens.RedactSecretsInText(figParseErrors[0])))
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

type gitPrescreenInputs struct {
	diffText        string
	changedPaths    []string
	repoSubpath     string
	exemptPatterns  []string
	caseInsensitive bool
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

	cmdBudget := gitutil.GitCmdBudgetBytes()

	var diffAcc gitutil.DiffChunkAccumulator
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
		diffArgs := gitutil.AppendBoundedExcludePathspecs(gctx.gitToplevel, baseDiffArgs, exemptGit, cmdBudget)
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
			Msg: fmt.Sprintf("unable to inspect working tree status for prescreens: %s", prescreens.RedactSecretsInText(gctx.porcelainErr.Error())),
			Err: gctx.porcelainErr,
		}
	}

	seenRel := make(map[string]bool, len(reviewableRel))
	for _, r := range reviewableRel {
		seenRel[r] = true
	}

	porcelainEntries := gitutil.ParsePorcelainZ(gctx.porcelainRaw)
	allowNonExempt := func(rel, _ string, inside bool) bool {
		return inside && rel != "" && rel != "." && !prescreens.IsPathExempt(rel, exemptPatterns)
	}

	// Close index vs. working-tree divergence blind spots for any tracked entry
	// where y != ' ' (including " M", " D", " T", unborn " A", "AD", "MM", "AM"),
	// strictly scoped to divergent paths so normal staged "A "/"M " files (y == ' ')
	// are never double-diffed.
	divergent := gitutil.PorcelainDivergentPaths(porcelainEntries, gctx.repoSubpath, gctx.caseInsensitive, gitutil.PorcelainDivergentWorktree, allowNonExempt)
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
			divGitPaths = append(divGitPaths, item.GitPath)
			if !seenRel[item.Rel] {
				seenRel[item.Rel] = true
				reviewableRel = append(reviewableRel, item.Rel)
			}
		}
		for _, batch := range gitutil.ChunkLiteralPathspecs(gctx.gitToplevel, baseDivArgs, divGitPaths, gctx.caseInsensitive, cmdBudget) {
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
		headDivergent := gitutil.PorcelainDivergentPaths(porcelainEntries, gctx.repoSubpath, gctx.caseInsensitive, gitutil.PorcelainDivergentHead, allowNonExempt)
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
				headGitPaths = append(headGitPaths, item.GitPath)
			}
			for _, batch := range gitutil.ChunkLiteralPathspecs(gctx.gitToplevel, baseHeadArgs, headGitPaths, gctx.caseInsensitive, cmdBudget) {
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

	untracked := gitutil.PorcelainUntrackedPaths(porcelainEntries, gctx.repoSubpath, gctx.caseInsensitive)
	if len(untracked) > 0 {
		relPaths := make([]string, 0, len(untracked))
		gitPaths := make([]string, 0, len(untracked))
		for _, item := range untracked {
			if prescreens.IsPathExempt(item.Rel, exemptPatterns) {
				continue
			}
			relPaths = append(relPaths, item.Rel)
			gitPaths = append(gitPaths, item.GitPath)
		}
		if len(relPaths) > 0 {
			if rootHandle, openErr := os.OpenRoot(root); openErr == nil {
				synth := gitutil.SynthesizeUntrackedDiff(rootHandle, relPaths, gitutil.UntrackedDiffOptions{
					MaxFiles:        gitutil.DefaultMaxUntrackedDiffFiles,
					MaxFileBytes:    gitutil.DefaultMaxUntrackedFileBytes,
					MaxTotalBytes:   gitutil.DefaultMaxUntrackedTotalBytes,
					GitPaths:        gitPaths,
					RequireUTF8:     true,
					EmitDiagnostics: false,
					TransformHeaderPath: func(safeRelPath, safeGitPath string) string {
						if len(exemptPatterns) > 0 && prescreens.IsPathExempt(safeRelPath, exemptPatterns) {
							return safeGitPath + "#untracked"
						}
						return safeGitPath
					},
				})
				_ = rootHandle.Close()
				diffAcc.Append(synth.Diff)
				for _, rel := range synth.AddedRelPaths {
					if !seenRel[rel] {
						seenRel[rel] = true
						reviewableRel = append(reviewableRel, rel)
					}
				}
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

// ResolvedGitInput supplies pre-resolved git metadata so callers can run
// specialist_generated_at and intent_propagation without re-running rev-parse, merge-base, core.ignorecase, diff, or (on clean trees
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

func prepareResolvedGitBarGate(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitIn ResolvedGitInput,
	requireGitToplevel bool,
) (context.Context, string, *gitContextCache, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return ctx, "", nil, &CheckBarError{Msg: "config must not be nil"}
	}
	if cfg.Mode == config.ModeExcluded {
		return ctx, "", nil, &CheckBarError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	resolvedRoot, err := ResolveRepoRoot(root)
	if err != nil {
		return ctx, "", nil, err
	}
	if requireGitToplevel && strings.TrimSpace(gitIn.GitToplevel) == "" {
		return ctx, "", nil, &CheckBarError{Msg: "resolved git toplevel must not be empty"}
	}
	gitCache, err := newGitContextCacheFromResolvedGit(ctx, resolvedRoot, cfg, gitIn)
	if err != nil {
		return ctx, "", nil, err
	}
	return ctx, resolvedRoot, gitCache, nil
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
	ctx, resolvedRoot, gitCache, err := prepareResolvedGitBarGate(ctx, root, cfg, gitIn, false)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	protCheck, _, err = checkProtectedFiles(ctx, resolvedRoot, cfg, allowProtected, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	_, _, specSkip, err := validateSpecialistGeneratedAtGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
	}
	if specSkip != nil {
		specGenCheck = *specSkip
	} else {
		if strings.TrimSpace(gitIn.GitToplevel) == "" {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, &CheckBarError{Msg: "resolved git toplevel must not be empty"}
		}
		specGenCheck, _, err = checkSpecialistGeneratedAt(ctx, resolvedRoot, cfg, gitCache)
		if err != nil {
			return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
		}
	}
	intentPropCheck, err = checkIntentPropagation(ctx, resolvedRoot, cfg, gitCache)
	if err != nil {
		return checks.CheckResult{}, checks.CheckResult{}, checks.CheckResult{}, err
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
	ctx, _, skipRes, err := validateSpecialistGeneratedAtGate(ctx, cfg)
	if err != nil {
		return checks.CheckResult{}, err
	}
	if skipRes != nil {
		return *skipRes, nil
	}
	ctx, resolvedRoot, gitCache, err := prepareResolvedGitBarGate(ctx, root, cfg, gitIn, true)
	if err != nil {
		return checks.CheckResult{}, err
	}
	res, _, err := checkSpecialistGeneratedAt(ctx, resolvedRoot, cfg, gitCache)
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
	ctx, resolvedRoot, gitCache, err := prepareResolvedGitBarGate(ctx, root, cfg, gitIn, false)
	if err != nil {
		return checks.CheckResult{}, err
	}
	return checkIntentPropagation(ctx, resolvedRoot, cfg, gitCache)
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
	blockedNewCheck, blockedNewViolations, err := checkBlockedNewGlobs(ctx, root, cfg, opts.AllowProtected, gitCache)
	if err != nil {
		return nil, err
	}
	ratchetCheck, ratchetViolations, err := checkRatchetNoGrowthGlobs(ctx, root, cfg, opts.AllowProtected, gitCache)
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
	var (
		findingsHygieneCheck checks.CheckResult
		hygieneRep           *findings.HygieneReport
		hygieneErr           error
	)
	if !opts.SkipFindingsHygiene {
		hygieneBaseRef := ""
		hygieneDiffBase := ""
		if gctx, gerr := gitCache.get(); gerr == nil && gctx != nil && gctx.inGitRepo && gctx.toplevelResolveErr == nil {
			hygieneBaseRef = gctx.effectiveBase
			hygieneDiffBase = gctx.diffBase
		}
		if hygieneBaseRef == "" && validatedBase != nil {
			hygieneBaseRef = *validatedBase
		}
		hygieneRep, hygieneErr = findings.CheckFindingsHygiene(ctx, root, findings.HygieneOptions{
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
	}
	nitsHygieneCheck := CheckNitsHygiene(ctx, root, cfg, NitsHygieneOptions{
		StagedOnly: opts.StagedOnly,
		HomeDir:    opts.HomeDir,
	})

	checkList := make([]checks.CheckResult, 0, 18)
	checkList = append(checkList, protCheck, blockedNewCheck, ratchetCheck)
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
	)
	if !opts.SkipFindingsHygiene {
		checkList = append(checkList, findingsHygieneCheck)
		if hygieneErr == nil && hygieneRep != nil && hygieneRep.NonConvergenceCheck != nil && hygieneRep.NonConvergenceCheck.Status != checks.StatusPass {
			checkList = append(checkList, *hygieneRep.NonConvergenceCheck)
		}
	}
	checkList = append(checkList, nitsHygieneCheck)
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
		BlockedNewViolations:              blockedNewViolations,
		RatchetNoGrowthViolations:         ratchetViolations,
		DocReaders:                        docReaders,
		FigureViolations:                  figureViolations,
		SpecialistGeneratedAtViolations:   specGenViolations,
		RepoSpecialistFreshnessViolations: specFreshViolations,
		PrescreenFindings:                 prescreenFindings,
		ParseErrors:                       parseErrors,
	}, nil
}
