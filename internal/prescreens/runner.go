package prescreens

import (
	"fmt"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxCachedPySourceBytes   int64 = 20 * 1024 * 1024
	maxCachedPySourceEntries       = 4096
)

type pySourceCacheEntry struct {
	content string
	err     error
}

// pySourceCache is a per-run bounded cache of `.py` file contents shared between
// python_compat and perf_prescreen inside RunStaticPrescreens to avoid double os.Root reads.
type pySourceCache struct {
	repoRoot  string
	entries   map[string]pySourceCacheEntry
	usedBytes int64
	maxBytes  int64
}

func newPySourceCache(repoRoot string, maxBytes int64) *pySourceCache {
	return &pySourceCache{
		repoRoot: repoRoot,
		entries:  make(map[string]pySourceCacheEntry),
		maxBytes: maxBytes,
	}
}

func readPySource(repoRoot, relPath string, cache *pySourceCache) (string, error) {
	if cache == nil {
		return testparsers.ReadTestFileInRoot(repoRoot, relPath)
	}
	if entry, ok := cache.entries[relPath]; ok {
		return entry.content, entry.err
	}
	content, err := testparsers.ReadTestFileInRoot(cache.repoRoot, relPath)
	if len(cache.entries) < maxCachedPySourceEntries {
		if err != nil {
			cache.entries[relPath] = pySourceCacheEntry{err: err}
		} else if cache.usedBytes+int64(len(content)) <= cache.maxBytes {
			cache.entries[relPath] = pySourceCacheEntry{content: content}
			cache.usedBytes += int64(len(content))
		}
	}
	return content, err
}

// Options configures RunStaticPrescreens.
// Nil Enable* pointers default to enabled (true) so zero-value Options runs all four pre-screens.
type Options struct {
	DiffText               string
	ChangedPaths           []string
	RepoSubpath            string
	CaseInsensitiveSubpath bool
	ExemptPatterns         []string
	NoPrescreens           bool
	EnableSecretScan       *bool
	EnablePythonCompat     *bool
	EnablePerfPrescreen    *bool
	EnableDedupPrescreen   *bool
	DedupMinLines          int
	DedupTestMinLines      int
	DedupMinTokens         int
	DedupIgnoreGlobs       []string
}

func isEnabled(opt *bool) bool {
	return opt == nil || *opt
}

// AdvisoryDedupPrescreenCheck formats the canonical CheckResult for dedup_prescreen findings
// so fused callers produce byte-identical check entries to RunStaticPrescreens.
func AdvisoryDedupPrescreenCheck(findings []PrescreenFinding) checks.CheckResult {
	return advisoryPrescreenCheck("dedup_prescreen", "duplication", findings)
}

func advisoryPrescreenCheck(name, kindLabel string, findings []PrescreenFinding) checks.CheckResult {
	if len(findings) > 0 {
		first := findings[0]
		return checks.CheckResult{
			Name:   name,
			Status: checks.StatusWarn,
			Detail: RedactSecretsInText(fmt.Sprintf(
				"%d advisory %s warning(s) (non-blocking; e.g., %s [%s])",
				len(findings), kindLabel, first.Location(), first.RuleID,
			)),
		}
	}
	return checks.CheckResult{
		Name:   name,
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("0 advisory %s warnings", kindLabel),
	}
}

// RunStaticPrescreens coordinates secret_scan, python_compat, perf_prescreen, and
// dedup_prescreen and returns a structured PrescreenReport with CheckResult summaries
// in canonical order.
func RunStaticPrescreens(repoRoot string, opts Options) PrescreenReport {
	if opts.NoPrescreens {
		return PrescreenReport{
			Findings:       []PrescreenFinding{},
			SecretFindings: []PrescreenFinding{},
			CompatFindings: []PrescreenFinding{},
			PerfFindings:   []PrescreenFinding{},
			DedupFindings:  []PrescreenFinding{},
			Checks:         []checks.CheckResult{},
		}
	}

	normExempt := NormalizeExemptPatterns(opts.ExemptPatterns)

	// Filter changed paths to non-exempt paths (never exempts .stewardkit*.toml).
	nonExemptPaths := make([]string, 0, len(opts.ChangedPaths))
	seenPaths := make(map[string]bool, len(opts.ChangedPaths))
	for _, p := range opts.ChangedPaths {
		if p == "" || seenPaths[p] {
			continue
		}
		if len(normExempt) > 0 && IsPathExempt(p, normExempt) {
			continue
		}
		seenPaths[p] = true
		nonExemptPaths = append(nonExemptPaths, p)
	}

	// If ChangedPaths was not provided, infer modified paths from diff added lines.
	if len(nonExemptPaths) == 0 && opts.DiffText != "" {
		lastPath := ""
		lastSkip := false
		hasLast := false
		walkDiffAddedLines(opts.DiffText, opts.RepoSubpath, opts.CaseInsensitiveSubpath, func(entry DiffAddedLine) bool {
			if !hasLast || entry.Path != lastPath {
				lastPath = entry.Path
				lastSkip = seenPaths[entry.Path] || (len(normExempt) > 0 && IsPathExempt(entry.Path, normExempt))
				hasLast = true
			}
			if lastSkip {
				return true
			}
			seenPaths[entry.Path] = true
			nonExemptPaths = append(nonExemptPaths, entry.Path)
			lastSkip = true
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
		secretFindings = scanDiffSecrets(opts.DiffText, opts.RepoSubpath, normExempt, opts.CaseInsensitiveSubpath)
		if len(secretFindings) > 0 {
			first := secretFindings[0]
			secretCheck = checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusFail,
				Detail: RedactSecretsInText(fmt.Sprintf(
					"%d potential secret(s) detected in diff (e.g., %s [%s] %s)",
					len(secretFindings), first.Location(), first.RuleID, first.Snippet,
				)),
			}
		} else {
			secretCheck = checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusPass,
				Detail: "0 secret/credential patterns in diff",
			}
		}
	}

	// Shared per-run bounded .py file source cache for python_compat + perf_prescreen.
	var srcCache *pySourceCache
	if isEnabled(opts.EnablePythonCompat) && isEnabled(opts.EnablePerfPrescreen) {
		srcCache = newPySourceCache(repoRoot, maxCachedPySourceBytes)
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
		minVer, compatFindings = checkPythonCompat(repoRoot, changedPyPaths, nil, srcCache)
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
				Detail: RedactSecretsInText(fmt.Sprintf(
					"%d Python >=%s syntax incompatibility(ies) (e.g., %s [%s])",
					len(compatFindings), minVer.String(), first.Location(), first.RuleID,
				)),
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
			Detail: `skipped (bar.performance_audit_mode = "off" / bar.performance_audit = false)`,
		}
	} else {
		perfFindings = scanDiffPerformance(
			repoRoot,
			opts.DiffText,
			opts.RepoSubpath,
			nonExemptPaths,
			normExempt,
			opts.CaseInsensitiveSubpath,
			srcCache,
		)
		perfCheck = advisoryPrescreenCheck("perf_prescreen", "static performance", perfFindings)
	}

	// 4. Advisory static duplication pre-screen (WARN-only — NEVER FAIL).
	var dedupFindings []PrescreenFinding
	var dedupCheck checks.CheckResult
	if !isEnabled(opts.EnableDedupPrescreen) {
		dedupFindings = []PrescreenFinding{}
		dedupCheck = checks.CheckResult{
			Name:   "dedup_prescreen",
			Status: checks.StatusPass,
			Detail: "skipped (simplify.dedup_prescreen = false)",
		}
	} else {
		dedupFindings = ScanDiffDedup(
			repoRoot,
			opts.DiffText,
			opts.RepoSubpath,
			opts.CaseInsensitiveSubpath,
			DedupConfig{
				MinLines:       opts.DedupMinLines,
				TestMinLines:   opts.DedupTestMinLines,
				MinTokens:      opts.DedupMinTokens,
				IgnoreGlobs:    opts.DedupIgnoreGlobs,
				ExemptPatterns: normExempt,
			},
		)
		dedupCheck = advisoryPrescreenCheck("dedup_prescreen", "duplication", dedupFindings)
	}

	allFindings := make([]PrescreenFinding, 0, len(secretFindings)+len(compatFindings)+len(perfFindings)+len(dedupFindings))
	allFindings = append(allFindings, secretFindings...)
	allFindings = append(allFindings, compatFindings...)
	allFindings = append(allFindings, perfFindings...)
	allFindings = append(allFindings, dedupFindings...)

	return PrescreenReport{
		Findings:         allFindings,
		SecretFindings:   secretFindings,
		CompatFindings:   compatFindings,
		PerfFindings:     perfFindings,
		DedupFindings:    dedupFindings,
		Checks:           []checks.CheckResult{secretCheck, compatCheck, perfCheck, dedupCheck},
		PythonMinVersion: minVer,
	}
}
