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
	"encoding/json"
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

// MarshalJSON applies mandatory defense-in-depth secret redaction to Path, Summary, and Snippet so
// direct json.Marshal callers cannot leak unredacted secrets when bypassing ToDict().
func (f PrescreenFinding) MarshalJSON() ([]byte, error) {
	type prescreenFindingAlias PrescreenFinding
	out := prescreenFindingAlias(f)
	out.Path = RedactSecretsInText(out.Path)
	out.Summary = RedactSecretsInText(out.Summary)
	out.Snippet = RedactSecretsInText(out.Snippet)
	return json.Marshal(out)
}

// ToDict returns a JSON-compatible map matching Python `_serialize_prescreen_finding` 1:1,
// applying mandatory defense-in-depth secret redaction to path, summary, and snippet.
func (f PrescreenFinding) ToDict() map[string]any {
	var lineVal any
	if f.Line != nil {
		lineVal = *f.Line
	}
	return map[string]any{
		"category": f.Category,
		"rule_id":  f.RuleID,
		"severity": f.Severity,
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

// ToDict returns a JSON-compatible map representation of PrescreenReport with
// redacted finding snippets and non-nil empty arrays.
func (r PrescreenReport) ToDict() map[string]any {
	serializeFindings := func(items []PrescreenFinding) []map[string]any {
		out := make([]map[string]any, 0, len(items))
		for _, item := range items {
			out = append(out, item.ToDict())
		}
		return out
	}
	checksOut := make([]map[string]any, 0, len(r.Checks))
	for _, c := range r.Checks {
		checksOut = append(checksOut, map[string]any{
			"name":   c.Name,
			"status": c.Status,
			"detail": RedactSecretsInText(c.Detail),
		})
	}
	res := map[string]any{
		"findings":        serializeFindings(r.Findings),
		"secret_findings": serializeFindings(r.SecretFindings),
		"compat_findings": serializeFindings(r.CompatFindings),
		"perf_findings":   serializeFindings(r.PerfFindings),
		"dedup_findings":  serializeFindings(r.DedupFindings),
		"checks":          checksOut,
	}
	if r.PythonMinVersion != nil {
		res["python_min_version"] = []int{r.PythonMinVersion.Major, r.PythonMinVersion.Minor}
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
