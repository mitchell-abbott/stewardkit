package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

const (
	maxFilesJSONBytes   = 64 * 1024 * 1024
	maxPayloadNestDepth = 32
)

var (
	nonReleasableRootFiles = map[string]struct{}{
		"CONTRIBUTING.md":    {},
		"SECURITY.md":        {},
		"CODE_OF_CONDUCT.md": {},
		"ACCESSIBILITY.md":   {},
		"LICENSE":            {},
		".gitignore":         {},
		".gitattributes":     {},
	}
	releasableGitHubExact = map[string]struct{}{
		".github/copilot-instructions.md": {},
	}
	releasableGitHubPrefixes = []string{
		".github/instructions/",
	}
	nonReleasablePrefixes = []string{
		"tools/",
		"scripts/",
		"docs/nits/",
		"docs/findings/",
	}
	nonReleasableExact = map[string]struct{}{
		"docs/findings.md": {},
	}
	mainOverrideLabels = map[string]struct{}{
		"allow-main": {},
		"hotfix":     {},
	}
	releaseOverrideLabels = map[string]struct{}{
		"allow-release": {},
	}
)

// NormalizeRepoPath normalizes a repository path to forward-slash relative form,
// dropping empty and "." segments.
func NormalizeRepoPath(p string) string {
	replaced := strings.ReplaceAll(p, `\`, "/")
	rawParts := strings.Split(replaced, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/")
}

// IsNonReleasablePath returns true iff path is strictly main-only (non-releasable).
//
// Defaults fail-safe to false (releasable) for all unknown/new paths, all Go/product/
// doc/test/manifest/installer files, and Copilot instruction files under .github/.
func IsNonReleasablePath(p string) bool {
	return isNormalizedNonReleasablePath(NormalizeRepoPath(p))
}

func isNormalizedNonReleasablePath(norm string) bool {
	if norm == "" {
		return false
	}
	if norm == ".." || strings.HasPrefix(norm, "../") || strings.HasSuffix(norm, "/..") || strings.Contains(norm, "/../") {
		return false
	}

	if _, ok := releasableGitHubExact[norm]; ok {
		return false
	}
	for _, prefix := range releasableGitHubPrefixes {
		if strings.HasPrefix(norm, prefix) {
			return false
		}
	}
	if strings.HasPrefix(norm, ".github/") {
		return true
	}

	if _, ok := nonReleasableExact[norm]; ok {
		return true
	}
	for _, prefix := range nonReleasablePrefixes {
		if strings.HasPrefix(norm, prefix) {
			return true
		}
	}

	if _, ok := nonReleasableRootFiles[norm]; ok {
		return true
	}

	return false
}

// ParseLabelsJSON parses a JSON array of label strings or GitHub label objects {"name": "..."}.
func ParseLabelsJSON(raw string) ([]string, error) {
	var payload any
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("Invalid --labels-json: %w", err)
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return nil, fmt.Errorf("Invalid --labels-json: %w", err)
	}

	arr, ok := payload.([]any)
	if !ok {
		return nil, errors.New("--labels-json must decode to a JSON array")
	}

	labels := make([]string, 0, len(arr))
	for idx, item := range arr {
		switch v := item.(type) {
		case string:
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				labels = append(labels, trimmed)
			}
		case map[string]any:
			nameVal, exists := v["name"]
			nameStr, isStr := nameVal.(string)
			if !exists || !isStr {
				return nil, fmt.Errorf("Invalid label entry at index %d: expected string or object with string 'name'", idx)
			}
			trimmed := strings.TrimSpace(nameStr)
			if trimmed != "" {
				labels = append(labels, trimmed)
			}
		default:
			return nil, fmt.Errorf("Invalid label entry at index %d: expected string or object with string 'name'", idx)
		}
	}
	return labels, nil
}

// ExtractPathsFromFilesPayload extracts file paths from strings, GitHub PR file objects,
// or paginated nested arrays (e.g. `gh api --paginate --slurp`).
//
// Extracts BOTH `filename` and `previous_filename` (when present) from file objects
// so renaming a releasable file cannot bypass the guard.
func ExtractPathsFromFilesPayload(payload any) ([]string, error) {
	arr, ok := payload.([]any)
	if !ok {
		return nil, errors.New("PR files JSON payload must be a JSON array")
	}

	paths := make([]string, 0, len(arr))
	var walk func(items []any, depth int) error
	walk = func(items []any, depth int) error {
		if depth > maxPayloadNestDepth {
			return fmt.Errorf("PR files JSON payload nesting exceeds maximum depth (%d)", maxPayloadNestDepth)
		}
		for idx, entry := range items {
			switch v := entry.(type) {
			case []any:
				if err := walk(v, depth+1); err != nil {
					return err
				}
			case string:
				if v != "" {
					paths = append(paths, v)
				}
			case map[string]any:
				rawFilename, hasFilename := v["filename"]
				filename, isStr := rawFilename.(string)
				if !hasFilename || !isStr || filename == "" {
					return fmt.Errorf("PR file object at index %d is missing non-empty string 'filename'", idx)
				}
				paths = append(paths, filename)

				if rawPrev, hasPrev := v["previous_filename"]; hasPrev && rawPrev != nil {
					prevStr, prevIsStr := rawPrev.(string)
					if !prevIsStr {
						return fmt.Errorf("PR file object at index %d has non-string 'previous_filename'", idx)
					}
					if prevStr != "" {
						paths = append(paths, prevStr)
					}
				}
			default:
				return fmt.Errorf("Invalid PR file entry at index %d: expected string, object, or array", idx)
			}
		}
		return nil
	}

	if err := walk(arr, 0); err != nil {
		return nil, err
	}
	return paths, nil
}

// LoadFilesJSONFile reads and parses a JSON file containing PR changed file entries.
func LoadFilesJSONFile(path string) ([]string, error) {
	raw, err := fsutil.ReadRegularUTF8Bounded(path, maxFilesJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("Failed to read --files-json-file %s: %w", path, err)
	}
	var payload any
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("Invalid JSON in %s: %w", path, err)
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return nil, fmt.Errorf("Invalid JSON in %s: %w", path, err)
	}
	return ExtractPathsFromFilesPayload(payload)
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

// ParseGitDiffNameStatusZ parses NUL-delimited output from
// `git diff --name-status -z --find-renames`. For rename (R*) and copy (C*)
// records, both old and new paths are emitted so renaming a releasable file
// cannot bypass branch policy.
func ParseGitDiffNameStatusZ(raw string) ([]string, error) {
	if raw == "" {
		return []string{}, nil
	}
	trimmed := strings.TrimSuffix(raw, "\x00")
	if trimmed == "" {
		return []string{}, nil
	}
	tokens := strings.Split(trimmed, "\x00")
	paths := make([]string, 0, len(tokens)/2)
	for i := 0; i < len(tokens); {
		status := tokens[i]
		if status == "" {
			i++
			continue
		}
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+2 >= len(tokens) {
				return nil, fmt.Errorf("malformed git diff --name-status -z output for status %q", gitutil.SanitizeGitErrText(status))
			}
			if tokens[i+1] != "" {
				paths = append(paths, tokens[i+1])
			}
			if tokens[i+2] != "" {
				paths = append(paths, tokens[i+2])
			}
			i += 3
			continue
		}
		if i+1 >= len(tokens) {
			return nil, fmt.Errorf("malformed git diff --name-status -z output for status %q", gitutil.SanitizeGitErrText(status))
		}
		if tokens[i+1] != "" {
			paths = append(paths, tokens[i+1])
		}
		i += 2
	}
	return paths, nil
}

func loadGitDiffFilesResolved(ctx context.Context, resolvedRepo, baseRef string) ([]string, error) {
	if err := gitutil.ValidateGitRef(baseRef); err != nil {
		return nil, fmt.Errorf("invalid --from-git-diff ref: %w", err)
	}
	if strings.Contains(baseRef, "..") {
		return nil, fmt.Errorf("invalid --from-git-diff ref %q: must be a single git ref, not a range", gitutil.SanitizeGitErrText(baseRef))
	}
	res, err := gitutil.RunGit(
		ctx,
		resolvedRepo,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		"--find-renames",
		baseRef+"...HEAD",
		"--",
	)
	if err != nil {
		return nil, fmt.Errorf(
			"git diff %s...HEAD failed: %s",
			gitutil.SanitizeGitErrText(baseRef),
			gitutil.FormatGitErrDetail(err, res.Stderr),
		)
	}
	return ParseGitDiffNameStatusZ(res.Stdout)
}

// LoadGitDiffFiles validates baseRef, resolves repoDir strictly, and returns
// all changed paths (including both old and new paths for renames/copies) from
// `git diff --name-status -z --find-renames <baseRef>...HEAD`.
func LoadGitDiffFiles(ctx context.Context, repoDir, baseRef string) ([]string, error) {
	if err := gitutil.ValidateGitRef(baseRef); err != nil {
		return nil, fmt.Errorf("invalid --from-git-diff ref: %w", err)
	}
	if strings.Contains(baseRef, "..") {
		return nil, fmt.Errorf("invalid --from-git-diff ref %q: must be a single git ref, not a range", gitutil.SanitizeGitErrText(baseRef))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(repoDir)
	if err != nil {
		return nil, fmt.Errorf("invalid --repo %q: %w", gitutil.SanitizeGitErrText(repoDir), err)
	}
	return loadGitDiffFilesResolved(ctx, resolvedRepo, baseRef)
}

func inferGitHeadRef(ctx context.Context, resolvedRepo string) string {
	res, err := gitutil.RunGit(ctx, resolvedRepo, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(res.Stdout)
}

// EvalRequest holds inputs for EvaluatePRTarget.
type EvalRequest struct {
	BaseRef          string
	HeadRef          string
	BaseRepo         string
	HeadRepo         string
	Labels           []string
	Files            []string
	RequireChangelog bool
}

// LocalClassifyRequest holds inputs for standalone local diff classification.
type LocalClassifyRequest struct {
	DiffBaseRef      string
	HeadRef          string
	Labels           []string
	Files            []string
	RequireChangelog bool
}

// TargetCheckResult is the structured result of evaluating a PR's target branch policy.
type TargetCheckResult struct {
	OK                 bool     `json:"ok"`
	BaseRef            string   `json:"base_ref"`
	HeadRef            string   `json:"head_ref"`
	RecommendedBase    string   `json:"recommended_base"`
	RequiredLabels     []string `json:"required_labels"`
	Reason             string   `json:"reason"`
	ReleasableFiles    []string `json:"releasable_files"`
	NonReleasableFiles []string `json:"non_releasable_files"`
	Remediation        []string `json:"remediation"`
}

func classifyPaths(files []string) (seen map[string]struct{}, releasable, nonReleasable []string, recommendedBase string) {
	seen = make(map[string]struct{}, len(files))
	normalizedUnique := make([]string, 0, len(files))
	for _, p := range files {
		if p == "" {
			continue
		}
		norm := NormalizeRepoPath(p)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		normalizedUnique = append(normalizedUnique, norm)
	}
	sort.Strings(normalizedUnique)

	releasable = make([]string, 0)
	nonReleasable = make([]string, 0)
	for _, p := range normalizedUnique {
		if isNormalizedNonReleasablePath(p) {
			nonReleasable = append(nonReleasable, p)
		} else {
			releasable = append(releasable, p)
		}
	}

	if len(releasable) > 0 || len(nonReleasable) == 0 {
		recommendedBase = "release/next"
	} else {
		recommendedBase = "main"
	}
	return seen, releasable, nonReleasable, recommendedBase
}

func buildLabelSet(labels []string) map[string]struct{} {
	labelSet := make(map[string]struct{}, len(labels))
	for _, lbl := range labels {
		trimmed := strings.ToLower(strings.TrimSpace(lbl))
		if trimmed != "" {
			labelSet[trimmed] = struct{}{}
		}
	}
	return labelSet
}

func missingRequiredChangelog(requireChangelog bool, targetBranch string, releasable []string, seen, labelSet map[string]struct{}) bool {
	if !requireChangelog || targetBranch != "release/next" || len(releasable) == 0 {
		return false
	}
	if _, ok := seen["CHANGELOG.md"]; ok {
		return false
	}
	if _, ok := labelSet["skip-changelog"]; ok {
		return false
	}
	return true
}

func changelogBlockedResult(baseRef, headRef, recommendedBase string, releasable, nonReleasable []string) TargetCheckResult {
	return TargetCheckResult{
		OK:                 false,
		BaseRef:            baseRef,
		HeadRef:            headRef,
		RecommendedBase:    recommendedBase,
		RequiredLabels:     []string{"skip-changelog"},
		Reason:             "Blocked: PR targeting 'release/next' modifies releasable file(s) without updating CHANGELOG.md (under ## [Unreleased]).",
		ReleasableFiles:    releasable,
		NonReleasableFiles: nonReleasable,
		Remediation: []string{
			"Add an entry under '## [Unreleased]' in CHANGELOG.md describing the change.",
			"Or apply the 'skip-changelog' label if this change does not require a changelog entry.",
		},
	}
}

// ClassifyLocalDiff classifies changed paths from a local git diff in advisory
// mode (without a PR --base-ref) and optionally enforces --require-changelog
// when recommended_base is "release/next" with releasable file(s).
func ClassifyLocalDiff(req LocalClassifyRequest) TargetCheckResult {
	headRefClean := strings.TrimSpace(req.HeadRef)
	seen, releasable, nonReleasable, recommendedBase := classifyPaths(req.Files)
	labelSet := buildLabelSet(req.Labels)

	if missingRequiredChangelog(req.RequireChangelog, recommendedBase, releasable, seen, labelSet) {
		return changelogBlockedResult("", headRefClean, recommendedBase, releasable, nonReleasable)
	}

	safeDiffBase := gitutil.SanitizeGitErrText(strings.TrimSpace(req.DiffBaseRef))
	var reason string
	if len(releasable) == 0 && len(nonReleasable) == 0 {
		reason = fmt.Sprintf("Recommended base: %s (no changed files relative to '%s').", recommendedBase, safeDiffBase)
	} else {
		reason = fmt.Sprintf("Recommended base: %s (%d releasable, %d non-releasable file(s) relative to '%s').", recommendedBase, len(releasable), len(nonReleasable), safeDiffBase)
	}

	return TargetCheckResult{
		OK:                 true,
		BaseRef:            "",
		HeadRef:            headRefClean,
		RecommendedBase:    recommendedBase,
		RequiredLabels:     []string{},
		Reason:             reason,
		ReleasableFiles:    releasable,
		NonReleasableFiles: nonReleasable,
		Remediation:        []string{},
	}
}

// EvaluatePRTarget evaluates whether a PR targeting BaseRef conforms to rolling release branch rules.
func EvaluatePRTarget(req EvalRequest) TargetCheckResult {
	baseRefClean := strings.TrimSpace(req.BaseRef)
	headRefClean := strings.TrimSpace(req.HeadRef)

	seen, releasable, nonReleasable, recommendedBase := classifyPaths(req.Files)
	labelSet := buildLabelSet(req.Labels)

	baseRepoClean := strings.TrimSpace(req.BaseRepo)
	headRepoClean := strings.TrimSpace(req.HeadRepo)
	sameRepoReleasePR := headRefClean == "release/next" &&
		baseRepoClean != "" &&
		headRepoClean != "" &&
		strings.EqualFold(headRepoClean, baseRepoClean)

	if baseRefClean == "main" {
		if sameRepoReleasePR {
			return TargetCheckResult{
				OK:                 false,
				BaseRef:            baseRefClean,
				HeadRef:            headRefClean,
				RecommendedBase:    recommendedBase,
				RequiredLabels:     []string{},
				Reason:             "Blocked: PRs from 'release/next' to 'main' are preview-only and cannot be merged manually (even with override labels).",
				ReleasableFiles:    releasable,
				NonReleasableFiles: nonReleasable,
				Remediation: []string{
					"Preview queued release changes via GitHub's compare view (compare/main...release/next) instead of opening a 'release/next' -> 'main' PR; close this PR rather than merging via the PR button.",
					"Cut releases exclusively via the Release workflow (.github/workflows/release.yml, workflow_dispatch on 'release/next'), which bumps versions, builds and publishes release artifacts/manifests, promotes 'main' cleanly via fast-forward/--no-ff, and creates the release tag.",
				},
			}
		}

		matchedMain := intersectSorted(mainOverrideLabels, labelSet)
		if len(matchedMain) > 0 {
			return TargetCheckResult{
				OK:                 true,
				BaseRef:            baseRefClean,
				HeadRef:            headRefClean,
				RecommendedBase:    recommendedBase,
				RequiredLabels:     []string{},
				Reason:             fmt.Sprintf("Allowed: override label present (%s).", strings.Join(matchedMain, ", ")),
				ReleasableFiles:    releasable,
				NonReleasableFiles: nonReleasable,
				Remediation:        []string{},
			}
		}

		if len(releasable) == 0 {
			return TargetCheckResult{
				OK:                 true,
				BaseRef:            baseRefClean,
				HeadRef:            headRefClean,
				RecommendedBase:    recommendedBase,
				RequiredLabels:     []string{},
				Reason:             "Allowed: PR modifies no releasable files (main-only changes).",
				ReleasableFiles:    releasable,
				NonReleasableFiles: nonReleasable,
				Remediation:        []string{},
			}
		}

		return TargetCheckResult{
			OK:                 false,
			BaseRef:            baseRefClean,
			HeadRef:            headRefClean,
			RecommendedBase:    recommendedBase,
			RequiredLabels:     []string{"allow-main"},
			Reason:             fmt.Sprintf("Blocked: PR targeting 'main' modifies %d releasable file(s) without an override label.", len(releasable)),
			ReleasableFiles:    releasable,
			NonReleasableFiles: nonReleasable,
			Remediation: []string{
				"Retarget this PR's base branch from 'main' to 'release/next'.",
				"Or apply the 'allow-main' or 'hotfix' label if this change must land directly on 'main'.",
			},
		}
	}

	if baseRefClean == "release/next" {
		if missingRequiredChangelog(req.RequireChangelog, baseRefClean, releasable, seen, labelSet) {
			return changelogBlockedResult(baseRefClean, headRefClean, recommendedBase, releasable, nonReleasable)
		}

		matchedRelease := intersectSorted(releaseOverrideLabels, labelSet)
		if len(matchedRelease) > 0 {
			return TargetCheckResult{
				OK:                 true,
				BaseRef:            baseRefClean,
				HeadRef:            headRefClean,
				RecommendedBase:    recommendedBase,
				RequiredLabels:     []string{},
				Reason:             fmt.Sprintf("Allowed: override label present (%s).", strings.Join(matchedRelease, ", ")),
				ReleasableFiles:    releasable,
				NonReleasableFiles: nonReleasable,
				Remediation:        []string{},
			}
		}

		if len(releasable) > 0 || len(nonReleasable) == 0 {
			reason := "Allowed: PR has no changed files."
			if len(releasable) > 0 {
				reason = "Allowed: PR modifies releasable file(s) targeting 'release/next'."
			}
			return TargetCheckResult{
				OK:                 true,
				BaseRef:            baseRefClean,
				HeadRef:            headRefClean,
				RecommendedBase:    recommendedBase,
				RequiredLabels:     []string{},
				Reason:             reason,
				ReleasableFiles:    releasable,
				NonReleasableFiles: nonReleasable,
				Remediation:        []string{},
			}
		}

		return TargetCheckResult{
			OK:                 false,
			BaseRef:            baseRefClean,
			HeadRef:            headRefClean,
			RecommendedBase:    recommendedBase,
			RequiredLabels:     []string{"allow-release"},
			Reason:             fmt.Sprintf("Blocked: PR targeting 'release/next' modifies only non-releasable file(s) (%d file(s)).", len(nonReleasable)),
			ReleasableFiles:    releasable,
			NonReleasableFiles: nonReleasable,
			Remediation: []string{
				"Retarget this PR's base branch from 'release/next' to 'main' (sync-release.yml automatically rebases 'release/next' onto 'main' after merge).",
				"Or apply the 'allow-release' label if this change must land on 'release/next'.",
			},
		}
	}

	return TargetCheckResult{
		OK:                 true,
		BaseRef:            baseRefClean,
		HeadRef:            headRefClean,
		RecommendedBase:    recommendedBase,
		RequiredLabels:     []string{},
		Reason:             fmt.Sprintf("Allowed: base branch '%s' is not guarded by PR target policy.", baseRefClean),
		ReleasableFiles:    releasable,
		NonReleasableFiles: nonReleasable,
		Remediation:        []string{},
	}
}

func intersectSorted(a, b map[string]struct{}) []string {
	out := make([]string, 0)
	for k := range a {
		if _, ok := b[k]; ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func writeIndentedJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func emitError(stdout, stderr io.Writer, asJSON bool, err error) int {
	if asJSON {
		_ = writeIndentedJSON(stdout, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	} else {
		fmt.Fprintf(stderr, "error: %s\n", err.Error())
	}
	return 1
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-pr-target", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		baseRef          string
		headRef          string
		baseRepo         string
		headRepo         string
		labelsJSON       string
		filesJSONFile    string
		extraFiles       stringSliceFlag
		fromGitDiff      string
		repoPath         string
		requireChangelog bool
		asJSON           bool
	)

	fs.StringVar(&baseRef, "base-ref", "", "PR target/base branch name (required unless --from-git-diff is used standalone).")
	fs.StringVar(&headRef, "head-ref", "", "PR source/head branch name (required unless --from-git-diff is used).")
	fs.StringVar(&baseRepo, "base-repo", "", "Base repository full name (owner/repo) (required unless --from-git-diff is used).")
	fs.StringVar(&headRepo, "head-repo", "", "Head repository full name (owner/repo), or empty if fork was deleted.")
	fs.StringVar(&labelsJSON, "labels-json", "[]", "JSON array of PR label strings or GitHub label objects.")
	fs.StringVar(&filesJSONFile, "files-json-file", "", "Path to a JSON file listing PR files (strings, objects, or paginated arrays).")
	fs.Var(&extraFiles, "file", "Changed file path (repeatable).")
	fs.StringVar(&fromGitDiff, "from-git-diff", "", "Compute changed file paths locally from `git diff <base-ref>...HEAD`.")
	fs.StringVar(&repoPath, "repo", ".", "Repository path used with --from-git-diff (default '.').")
	fs.BoolVar(&requireChangelog, "require-changelog", false, "Require CHANGELOG.md update when releasable files target 'release/next' (unless 'skip-changelog' label is present).")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON output on stdout.")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() > 0 {
		return emitError(stdout, stderr, asJSON, fmt.Errorf("unexpected positional argument(s): %s", strings.Join(fs.Args(), " ")))
	}

	seenFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		seenFlags[f.Name] = true
	})

	useGitDiff := seenFlags["from-git-diff"]
	if !useGitDiff {
		for _, reqFlag := range []string{"base-ref", "head-ref", "base-repo"} {
			if !seenFlags[reqFlag] {
				return emitError(stdout, stderr, asJSON, fmt.Errorf("missing required flag: --%s", reqFlag))
			}
		}
	}

	labels, err := ParseLabelsJSON(labelsJSON)
	if err != nil {
		return emitError(stdout, stderr, asJSON, err)
	}

	allFiles := make([]string, 0, len(extraFiles))
	allFiles = append(allFiles, extraFiles...)
	if seenFlags["files-json-file"] {
		loaded, err := LoadFilesJSONFile(filesJSONFile)
		if err != nil {
			return emitError(stdout, stderr, asJSON, err)
		}
		allFiles = append(allFiles, loaded...)
	}

	ctx := context.Background()
	if useGitDiff {
		resolvedRepo, err := fsutil.ResolveDirStrictCycles(repoPath)
		if err != nil {
			return emitError(stdout, stderr, asJSON, fmt.Errorf("invalid --repo %q: %w", gitutil.SanitizeGitErrText(repoPath), err))
		}
		diffFiles, err := loadGitDiffFilesResolved(ctx, resolvedRepo, fromGitDiff)
		if err != nil {
			return emitError(stdout, stderr, asJSON, err)
		}
		allFiles = append(allFiles, diffFiles...)
		if !seenFlags["head-ref"] {
			headRef = inferGitHeadRef(ctx, resolvedRepo)
		}
	}

	var result TargetCheckResult
	if useGitDiff && !seenFlags["base-ref"] {
		result = ClassifyLocalDiff(LocalClassifyRequest{
			DiffBaseRef:      fromGitDiff,
			HeadRef:          headRef,
			Labels:           labels,
			Files:            allFiles,
			RequireChangelog: requireChangelog,
		})
	} else {
		result = EvaluatePRTarget(EvalRequest{
			BaseRef:          baseRef,
			HeadRef:          headRef,
			BaseRepo:         baseRepo,
			HeadRepo:         headRepo,
			Labels:           labels,
			Files:            allFiles,
			RequireChangelog: requireChangelog,
		})
	}

	if asJSON {
		if err := writeIndentedJSON(stdout, result); err != nil {
			fmt.Fprintf(stderr, "error: failed to serialize JSON output: %v\n", err)
			return 1
		}
	} else {
		stream := stdout
		if !result.OK {
			stream = stderr
		}
		fmt.Fprintln(stream, result.Reason)
		if !result.OK {
			if len(result.ReleasableFiles) > 0 && (result.BaseRef == "main" || result.BaseRef == "release/next" || result.BaseRef == "") {
				fmt.Fprintln(stream, "Releasable files:")
				for _, p := range result.ReleasableFiles {
					fmt.Fprintf(stream, "  - %s\n", p)
				}
			} else if result.BaseRef == "release/next" && len(result.NonReleasableFiles) > 0 {
				fmt.Fprintln(stream, "Non-releasable files:")
				for _, p := range result.NonReleasableFiles {
					fmt.Fprintf(stream, "  - %s\n", p)
				}
			}
			if len(result.Remediation) > 0 {
				fmt.Fprintln(stream, "How to fix:")
				for _, step := range result.Remediation {
					fmt.Fprintf(stream, "  - %s\n", step)
				}
			}
		}
	}

	if result.OK {
		return 0
	}
	return 1
}
