package prescreens

import (
	"fmt"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
)

// Options configures RunStaticPrescreens.
// Nil Enable* pointers default to enabled (true) so zero-value Options runs all three pre-screens.
type Options struct {
	DiffText            string
	ChangedPaths        []string
	RepoSubpath         string
	ExemptPatterns      []string
	NoPrescreens        bool
	EnableSecretScan    *bool
	EnablePythonCompat  *bool
	EnablePerfPrescreen *bool
}

func isEnabled(opt *bool) bool {
	return opt == nil || *opt
}

// RunStaticPrescreens coordinates secret_scan, python_compat, and perf_prescreen
// and returns a structured PrescreenReport with CheckResult summaries in canonical order.
func RunStaticPrescreens(repoRoot string, opts Options) PrescreenReport {
	if opts.NoPrescreens {
		return PrescreenReport{
			Findings:       []PrescreenFinding{},
			SecretFindings: []PrescreenFinding{},
			CompatFindings: []PrescreenFinding{},
			PerfFindings:   []PrescreenFinding{},
			Checks:         []checks.CheckResult{},
		}
	}

	normExempt := normalizeExemptPatterns(opts.ExemptPatterns)

	// Filter changed paths to non-exempt paths (never exempts .stewardkit*.toml).
	nonExemptPaths := make([]string, 0, len(opts.ChangedPaths))
	seenPaths := make(map[string]bool, len(opts.ChangedPaths))
	for _, p := range opts.ChangedPaths {
		if p == "" || seenPaths[p] {
			continue
		}
		if len(normExempt) > 0 && isPathExempt(p, normExempt) {
			continue
		}
		seenPaths[p] = true
		nonExemptPaths = append(nonExemptPaths, p)
	}

	// If ChangedPaths was not provided, infer modified paths from diff added lines.
	if len(nonExemptPaths) == 0 && opts.DiffText != "" {
		WalkDiffAddedLines(opts.DiffText, opts.RepoSubpath, func(entry DiffAddedLine) bool {
			if seenPaths[entry.Path] {
				return true
			}
			if len(normExempt) > 0 && isPathExempt(entry.Path, normExempt) {
				return true
			}
			seenPaths[entry.Path] = true
			nonExemptPaths = append(nonExemptPaths, entry.Path)
			return true
		})
	}

	// 1. Secret / credential content scan (FAIL gate).
	var secretFindings []PrescreenFinding
	var secretCheck checks.CheckResult
	if !isEnabled(opts.EnableSecretScan) {
		secretFindings = []PrescreenFinding{}
		secretCheck = checks.CheckResult{
			Name:   "secret_scan",
			Status: checks.StatusPass,
			Detail: "skipped (secret_scan disabled)",
		}
	} else {
		secretFindings = ScanDiffSecrets(opts.DiffText, opts.RepoSubpath, normExempt)
		if len(secretFindings) > 0 {
			first := secretFindings[0]
			secretCheck = checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"%d potential secret(s) detected in diff (e.g., %s [%s] %s)",
					len(secretFindings), first.Location(), first.RuleID, first.Snippet,
				),
			}
		} else {
			secretCheck = checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusPass,
				Detail: "0 secret/credential patterns in diff",
			}
		}
	}

	// 2. Python runtime compatibility check (FAIL gate).
	var minVer *PythonVersion
	var compatFindings []PrescreenFinding
	var compatCheck checks.CheckResult
	if !isEnabled(opts.EnablePythonCompat) {
		compatFindings = []PrescreenFinding{}
		compatCheck = checks.CheckResult{
			Name:   "python_compat",
			Status: checks.StatusPass,
			Detail: "skipped (python_compat disabled)",
		}
	} else {
		changedPyPaths := make([]string, 0)
		for _, p := range nonExemptPaths {
			if strings.HasSuffix(strings.ToLower(p), ".py") {
				changedPyPaths = append(changedPyPaths, p)
			}
		}
		minVer, compatFindings = CheckPythonCompat(repoRoot, changedPyPaths, nil)
		switch {
		case minVer == nil:
			compatCheck = checks.CheckResult{
				Name:   "python_compat",
				Status: checks.StatusPass,
				Detail: "skipped (no [project].requires-python in pyproject.toml)",
			}
		case len(changedPyPaths) == 0:
			compatCheck = checks.CheckResult{
				Name:   "python_compat",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("skipped (0 changed Python files; requires Python >=%s)", minVer.String()),
			}
		case len(compatFindings) > 0:
			first := compatFindings[0]
			compatCheck = checks.CheckResult{
				Name:   "python_compat",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"%d Python >=%s syntax incompatibility(ies) (e.g., %s [%s])",
					len(compatFindings), minVer.String(), first.Location(), first.RuleID,
				),
			}
		default:
			compatCheck = checks.CheckResult{
				Name:   "python_compat",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("Python >=%s compatible (%d file(s) checked)", minVer.String(), len(changedPyPaths)),
			}
		}
	}

	// 3. Advisory static performance pre-screen (WARN-only — NEVER FAIL).
	var perfFindings []PrescreenFinding
	var perfCheck checks.CheckResult
	if !isEnabled(opts.EnablePerfPrescreen) {
		perfFindings = []PrescreenFinding{}
		perfCheck = checks.CheckResult{
			Name:   "perf_prescreen",
			Status: checks.StatusPass,
			Detail: "skipped (bar.performance_audit = false)",
		}
	} else {
		perfFindings = ScanDiffPerformance(repoRoot, opts.DiffText, opts.RepoSubpath, nonExemptPaths, normExempt)
		if len(perfFindings) > 0 {
			first := perfFindings[0]
			perfCheck = checks.CheckResult{
				Name:   "perf_prescreen",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf(
					"%d advisory static performance warning(s) (non-blocking; e.g., %s [%s])",
					len(perfFindings), first.Location(), first.RuleID,
				),
			}
		} else {
			perfCheck = checks.CheckResult{
				Name:   "perf_prescreen",
				Status: checks.StatusPass,
				Detail: "0 advisory static performance warnings",
			}
		}
	}

	allFindings := make([]PrescreenFinding, 0, len(secretFindings)+len(compatFindings)+len(perfFindings))
	allFindings = append(allFindings, secretFindings...)
	allFindings = append(allFindings, compatFindings...)
	allFindings = append(allFindings, perfFindings...)

	return PrescreenReport{
		Findings:         allFindings,
		SecretFindings:   secretFindings,
		CompatFindings:   compatFindings,
		PerfFindings:     perfFindings,
		Checks:           []checks.CheckResult{secretCheck, compatCheck, perfCheck},
		PythonMinVersion: minVer,
	}
}
