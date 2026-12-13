// Package checks provides the shared diagnostic CheckResult type and helpers
// used across doctor, check-bar, prescreens, and delivery gates.
package checks

// Canonical diagnostic status values matching Python `stewardkit.doctor.CheckResult`.
const (
	StatusPass = "PASS"
	StatusWarn = "WARN"
	StatusFail = "FAIL"
)

// CheckResult is a single structured diagnostic result returned by doctor,
// prescreen, check-bar, and delivery gates.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// HasFailures reports whether any diagnostic result in results has StatusFail.
func HasFailures(results []CheckResult) bool {
	for _, r := range results {
		if r.Status == StatusFail {
			return true
		}
	}
	return false
}
