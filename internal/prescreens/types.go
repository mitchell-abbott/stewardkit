// Package prescreens provides pure-Go deterministic static pre-screens:
//  1. secret_scan (FAIL gate): diff-scoped high-confidence secret/credential detection
//     with mandatory redaction (never echoes raw secret tokens).
//  2. python_compat (FAIL gate): reads [project].requires-python from pyproject.toml
//     via os.Root and checks changed .py files for PEP 701 / PEP 695 / syntax compatibility
//     in 100% pure Go (zero Python runtime dependency).
//  3. perf_prescreen (advisory WARN): linear-time nested-quantifier regex scanner,
//     unbounded whole-file read check, pure-Go Python hot-loop / async-blocking-IO
//     analyzer, plus extension/path-scoped rules from internal/perfspecs.
//  4. dedup_prescreen (advisory WARN): pure-Go linear-time Type-1/Type-2 structural
//     duplication scanner (diff-vs-diff, same-file, and diff-vs-repo) across prod
//     and test partitions.
package prescreens

import (
	"fmt"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
)

// Canonical prescreen finding categories.
const (
	CategorySecret       = "secret"
	CategoryPythonCompat = "python_compat"
	CategoryPerformance  = "performance"
	CategoryDedup        = "dedup"
)

// Canonical prescreen severities.
const (
	SeverityFail = checks.StatusFail
	SeverityWarn = checks.StatusWarn
)

// LanguageSupportStatus indicates whether a subsystem actively supports a
// canonical language or companion format, or marks it explicitly not applicable.
type LanguageSupportStatus string

const (
	LanguageSupported     LanguageSupportStatus = "supported"
	LanguageNotApplicable LanguageSupportStatus = "not_applicable"
)

// LanguageCapability declares a subsystem's support status, rationale (required
// when Status == LanguageNotApplicable), and associated file extensions for a
// canonical language or companion format.
type LanguageCapability struct {
	Name       string
	Status     LanguageSupportStatus
	Rationale  string
	Extensions []string
}

const (
	maxFindingsPerCategory = 50
	maxSnippetChars        = 120
	maxPerfGuardWindow     = 30
)

// PythonVersion represents a minimum Python (major, minor) version pair.
type PythonVersion struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
}

// String formats PythonVersion as "major.minor" (e.g. "3.11").
func (v PythonVersion) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Less reports whether v is strictly older than other.
func (v PythonVersion) Less(other PythonVersion) bool {
	if v.Major != other.Major {
		return v.Major < other.Major
	}
	return v.Minor < other.Minor
}

// PrescreenFinding is a single deterministic finding emitted by static pre-screens.
type PrescreenFinding struct {
	Category string `json:"category"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Line     *int   `json:"line"`
	Summary  string `json:"summary"`
	Snippet  string `json:"snippet"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to all string
// fields with SetEscapeHTML(false) so direct json.Marshal / Encoder callers
// cannot leak unredacted secrets or HTML-escape '<', '>', or '&'.
func (f PrescreenFinding) MarshalJSON() ([]byte, error) {
	type prescreenFindingAlias PrescreenFinding
	out := prescreenFindingAlias(f)
	out.Category = RedactSecretsInText(out.Category)
	out.RuleID = RedactSecretsInText(out.RuleID)
	out.Severity = RedactSecretsInText(out.Severity)
	out.Path = RedactSecretsInText(out.Path)
	out.Summary = RedactSecretsInText(out.Summary)
	out.Snippet = RedactSecretsInText(out.Snippet)
	return MarshalJSONNoEscape(out)
}

// ToDict returns a JSON-compatible map matching Python `_serialize_prescreen_finding` 1:1,
// applying mandatory defense-in-depth secret redaction to all string fields.
func (f PrescreenFinding) ToDict() map[string]any {
	var lineVal any
	if f.Line != nil {
		lineVal = *f.Line
	}
	return map[string]any{
		"category": RedactSecretsInText(f.Category),
		"rule_id":  RedactSecretsInText(f.RuleID),
		"severity": RedactSecretsInText(f.Severity),
		"path":     RedactSecretsInText(f.Path),
		"line":     lineVal,
		"summary":  RedactSecretsInText(f.Summary),
		"snippet":  RedactSecretsInText(f.Snippet),
	}
}

// Location returns "path:line" when Line is set, or "path" otherwise.
func (f PrescreenFinding) Location() string {
	if f.Line != nil {
		return fmt.Sprintf("%s:%d", f.Path, *f.Line)
	}
	return f.Path
}

// PrescreenReport is the structured aggregate result from RunStaticPrescreens.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type PrescreenReport struct {
	Findings         []PrescreenFinding   `json:"findings"`
	SecretFindings   []PrescreenFinding   `json:"secret_findings"`
	CompatFindings   []PrescreenFinding   `json:"compat_findings"`
	PerfFindings     []PrescreenFinding   `json:"perf_findings"`
	DedupFindings    []PrescreenFinding   `json:"dedup_findings"`
	Checks           []checks.CheckResult `json:"checks"`
	PythonMinVersion *PythonVersion       `json:"python_min_version,omitempty"`
}

// RedactStringPtr returns nil when p is nil, or a newly allocated pointer to
// RedactSecretsInText(*p) without mutating the caller's value.
func RedactStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := RedactSecretsInText(*p)
	return &v
}

// RedactCheckResults returns a newly allocated non-nil slice of checks.CheckResult
// with RedactSecretsInText applied to Name, Status, and Detail without mutating src.
func RedactCheckResults(src []checks.CheckResult) []checks.CheckResult {
	out := make([]checks.CheckResult, len(src))
	for i, c := range src {
		c.Name = RedactSecretsInText(c.Name)
		c.Status = RedactSecretsInText(c.Status)
		c.Detail = RedactSecretsInText(c.Detail)
		out[i] = c
	}
	return out
}

// RedactPrescreenFindings returns a newly allocated non-nil slice of PrescreenFinding
// with deep-copied Line pointers and RedactSecretsInText applied to all string fields
// without mutating src.
func RedactPrescreenFindings(src []PrescreenFinding) []PrescreenFinding {
	out := make([]PrescreenFinding, len(src))
	for i, item := range src {
		if item.Line != nil {
			ln := *item.Line
			item.Line = &ln
		}
		item.Category = RedactSecretsInText(item.Category)
		item.RuleID = RedactSecretsInText(item.RuleID)
		item.Severity = RedactSecretsInText(item.Severity)
		item.Path = RedactSecretsInText(item.Path)
		item.Summary = RedactSecretsInText(item.Summary)
		item.Snippet = RedactSecretsInText(item.Snippet)
		out[i] = item
	}
	return out
}

// RedactedCopy returns a deep-copied PrescreenReport with guaranteed non-nil
// slices and mandatory defense-in-depth secret redaction across every finding
// and check diagnostic.
func (r PrescreenReport) RedactedCopy() PrescreenReport {
	var pyMin *PythonVersion
	if r.PythonMinVersion != nil {
		v := *r.PythonMinVersion
		pyMin = &v
	}

	return PrescreenReport{
		Findings:         RedactPrescreenFindings(r.Findings),
		SecretFindings:   RedactPrescreenFindings(r.SecretFindings),
		CompatFindings:   RedactPrescreenFindings(r.CompatFindings),
		PerfFindings:     RedactPrescreenFindings(r.PerfFindings),
		DedupFindings:    RedactPrescreenFindings(r.DedupFindings),
		Checks:           RedactCheckResults(r.Checks),
		PythonMinVersion: pyMin,
	}
}

// MarshalJSON guarantees non-nil JSON arrays and mandatory defense-in-depth
// secret redaction across all findings and checks with SetEscapeHTML(false).
func (r PrescreenReport) MarshalJSON() ([]byte, error) {
	type prescreenReportAlias PrescreenReport
	return MarshalJSONNoEscape(prescreenReportAlias(r.RedactedCopy()))
}

// ToDict returns a JSON-compatible map representation of PrescreenReport with
// redacted finding snippets/checks and non-nil empty arrays.
func (r PrescreenReport) ToDict() map[string]any {
	redacted := r.RedactedCopy()
	serializeFindings := func(items []PrescreenFinding) []map[string]any {
		out := make([]map[string]any, 0, len(items))
		for _, item := range items {
			out = append(out, item.ToDict())
		}
		return out
	}
	checksOut := make([]map[string]any, 0, len(redacted.Checks))
	for _, c := range redacted.Checks {
		checksOut = append(checksOut, map[string]any{
			"name":   c.Name,
			"status": c.Status,
			"detail": c.Detail,
		})
	}
	res := map[string]any{
		"findings":        serializeFindings(redacted.Findings),
		"secret_findings": serializeFindings(redacted.SecretFindings),
		"compat_findings": serializeFindings(redacted.CompatFindings),
		"perf_findings":   serializeFindings(redacted.PerfFindings),
		"dedup_findings":  serializeFindings(redacted.DedupFindings),
		"checks":          checksOut,
	}
	if redacted.PythonMinVersion != nil {
		res["python_min_version"] = []int{redacted.PythonMinVersion.Major, redacted.PythonMinVersion.Minor}
	} else {
		res["python_min_version"] = nil
	}
	return res
}

// Bool returns a pointer to v, useful for setting optional boolean fields in Options.
func Bool(v bool) *bool {
	return &v
}

func intPtr(v int) *int {
	return &v
}
