// Package scaffoldci implements the hardened GitHub Actions CI workflow scaffolder
// (`stewardkit scaffold-ci`), generating SHA-pinned, least-privilege,
// `persist-credentials: false`, expression-injection-free workflow files that
// install and execute the SHA-256-verified static StewardKit Go binary.
package scaffoldci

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
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	// PinnedCheckoutAction is the SHA-pinned actions/checkout reference.
	PinnedCheckoutAction = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
	// StewardKitReleaseRepo is the GitHub repository hosting static StewardKit release binaries.
	StewardKitReleaseRepo = "mitchell-abbott/stewardkit"
	// StewardKitRunnerBin is the runner-temporary path where scaffolded workflows install stewardkit.
	StewardKitRunnerBin = `"${RUNNER_TEMP}/stewardkit-bin/stewardkit"`

	// CIWorkflowRel is the repo-relative path of the StewardKit CI checks workflow.
	CIWorkflowRel = ".github/workflows/stewardkit-ci.yml"
	// SyncNitsWorkflowRel is the repo-relative path of the one-way nits-to-Issues sync workflow.
	SyncNitsWorkflowRel = ".github/workflows/stewardkit-sync-nits.yml"

	// MaxWorkflowReadBytes bounds reads of existing workflow files (1 MiB).
	MaxWorkflowReadBytes int64 = 1024 * 1024
)

var (
	workflowBranchRE    = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	nitsDirForbiddenSet = "*?+![]${}\"'"
	isSymlinkOrJunction = fsutil.IsSymlinkOrJunction
)

// ScaffoldCIError is returned when workflow scaffolding inputs, mode, or containment checks fail.
type ScaffoldCIError struct {
	Msg string
	Err error
}

func (e *ScaffoldCIError) Error() string {
	return e.Msg
}

func (e *ScaffoldCIError) Unwrap() error {
	return e.Err
}

func newScaffoldError(format string, args ...any) error {
	return &ScaffoldCIError{Msg: fmt.Sprintf(format, args...)}
}

func wrapScaffoldError(err error, format string, args ...any) error {
	return &ScaffoldCIError{Msg: fmt.Sprintf(format, args...), Err: err}
}

// Action describes one workflow file action taken (or planned under dry-run) by ScaffoldCI.
type Action struct {
	RelPath  string `json:"path"`
	Status   string `json:"action"` // "created", "updated", "unchanged", "skipped"
	ByteSize int    `json:"byte_size"`
	Detail   string `json:"detail"`
}

// MarshalJSON serializes Action with SetEscapeHTML(false) and mandatory
// defense-in-depth secret redaction across RelPath, Status, and Detail.
func (a Action) MarshalJSON() ([]byte, error) {
	type actionAlias Action
	out := actionAlias(a)
	out.RelPath = prescreens.RedactSecretsInText(out.RelPath)
	out.Status = prescreens.RedactSecretsInText(out.Status)
	out.Detail = prescreens.RedactSecretsInText(out.Detail)
	return prescreens.MarshalJSONNoEscape(out)
}

// Report is the structured result returned by ScaffoldCI and serialized directly
// for `stewardkit scaffold-ci --json`.
type Report struct {
	OK         bool     `json:"ok"`
	RepoRoot   string   `json:"repo"`
	BaseBranch string   `json:"base_branch"`
	DryRun     bool     `json:"dry_run"`
	Force      bool     `json:"force"`
	Actions    []Action `json:"actions"`
}

// RedactedCopy returns a deep-copied Report with a guaranteed non-nil Actions
// slice (`[]`, never `null`) and mandatory defense-in-depth secret redaction
// across RepoRoot, BaseBranch, and every Action without mutating the receiver.
func (r *Report) RedactedCopy() Report {
	if r == nil {
		return Report{
			Actions: []Action{},
		}
	}
	actions := make([]Action, len(r.Actions))
	for i, a := range r.Actions {
		a.RelPath = prescreens.RedactSecretsInText(a.RelPath)
		a.Status = prescreens.RedactSecretsInText(a.Status)
		a.Detail = prescreens.RedactSecretsInText(a.Detail)
		actions[i] = a
	}
	return Report{
		OK:         r.OK,
		RepoRoot:   prescreens.RedactSecretsInText(r.RepoRoot),
		BaseBranch: prescreens.RedactSecretsInText(r.BaseBranch),
		DryRun:     r.DryRun,
		Force:      r.Force,
		Actions:    actions,
	}
}

// MarshalJSON serializes Report with SetEscapeHTML(false), a guaranteed non-nil
// Actions slice (`[]`, never `null`), and non-mutating defense-in-depth secret
// redaction.
func (r Report) MarshalJSON() ([]byte, error) {
	type reportAlias Report
	return prescreens.MarshalJSONNoEscape(reportAlias(r.RedactedCopy()))
}

// Options configures ScaffoldCI behavior.
type Options struct {
	WithCheckBar bool
	WithSyncNits bool
	// BaseBranch overrides cfg.Git.DefaultBranch when non-nil.
	// Passing a pointer to "" fails validation rather than falling back.
	BaseBranch *string
	Force      bool
	DryRun     bool
	// Config supplies a pre-loaded or constructed Project Mode Config (e.g. from `init --scaffold-ci`).
	// When nil, ScaffoldCI loads `.stewardkit.toml` from repoRoot without local or user layers.
	Config *config.Config
}

func jsonString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

// ValidateWorkflowBranch strictly validates a git branch name before embedding it
// in GitHub Actions YAML.
//
// Rejects empty/whitespace strings, leading `-`, `..`, leading/trailing `/` or `.`,
// `//`, `.lock` suffixes, dot-prefixed path components, and any character outside
// ASCII `[A-Za-z0-9._/-]` so branch names can never inject YAML syntax, quotes,
// GitHub Actions expressions, or shell metacharacters.
func ValidateWorkflowBranch(branch string) (string, error) {
	if branch == "" {
		return "", newScaffoldError("workflow base branch must be a non-empty string")
	}
	safeBranch := prescreens.RedactSecretsInText(branch)
	if !workflowBranchRE.MatchString(branch) {
		return "", newScaffoldError(
			"invalid workflow base branch %q: only [A-Za-z0-9._/-] characters are allowed",
			safeBranch,
		)
	}
	if err := gitutil.ValidateGitRef(branch); err != nil {
		return "", wrapScaffoldError(err, "invalid workflow base branch %q", safeBranch)
	}
	if strings.HasPrefix(branch, "-") ||
		strings.Contains(branch, "..") ||
		strings.HasPrefix(branch, "/") ||
		strings.HasPrefix(branch, ".") ||
		strings.HasSuffix(branch, "/") ||
		strings.HasSuffix(branch, ".") ||
		strings.Contains(branch, "//") ||
		strings.HasSuffix(branch, ".lock") {
		return "", newScaffoldError("invalid workflow base branch %q", safeBranch)
	}
	for _, seg := range strings.Split(branch, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return "", newScaffoldError("invalid workflow base branch %q", safeBranch)
		}
	}
	return branch, nil
}

// ValidateNitsDirForWorkflow strictly validates cfg.Docs.NitsDir before embedding it
// in a GitHub Actions `paths:` filter, rejecting empty/disabled values, control chars,
// Unicode line separators, anchored paths, traversal segments, colons, glob/expression
// wildcards, and quotes.
func ValidateNitsDirForWorkflow(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", newScaffoldError(`cannot scaffold sync-nits workflow when docs.nits_dir is disabled ("")`)
	}
	raw := cfg.Docs.NitsDir
	if strings.TrimSpace(raw) == "" {
		return "", newScaffoldError(`cannot scaffold sync-nits workflow when docs.nits_dir is disabled ("")`)
	}
	safeRaw := prescreens.RedactSecretsInText(raw)
	if !utf8.ValidString(raw) {
		return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
	}
	for _, r := range raw {
		if r < 0x20 || (r >= 0x7F && r <= 0x9F) || r == '\u2028' || r == '\u2029' {
			return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
		}
	}
	stripped := strings.TrimSpace(raw)
	if fsutil.IsAnchoredPath(stripped) {
		return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
	}
	normalized := strings.ReplaceAll(stripped, `\`, "/")
	if strings.Contains(normalized, "//") {
		return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
	}
	normalized = strings.TrimRight(normalized, "/")
	if normalized == "" {
		return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "" ||
			seg == "." ||
			seg == ".." ||
			strings.ContainsRune(seg, ':') ||
			strings.ContainsAny(seg, nitsDirForbiddenSet) {
			return "", newScaffoldError("invalid docs.nits_dir value for workflow: %q", safeRaw)
		}
	}
	return normalized, nil
}

// ValidateScaffoldCIPaths pre-validates `.github`, `.github/workflows`, and every
// workflow target path inside repoRoot fail-closed. Rejects symlinks/junctions at
// any component and rejects non-directory parent components or non-regular-file
// workflow targets.
func ValidateScaffoldCIPaths(repoRoot string, relPaths []string) ([]string, error) {
	githubDir, err := fsutil.EnsureContained(repoRoot, ".github")
	if err != nil {
		return nil, wrapScaffoldError(err, "%v", err)
	}
	if info, lErr := os.Lstat(githubDir); lErr == nil {
		isLink, linkErr := isSymlinkOrJunction(githubDir)
		if linkErr != nil && !errors.Is(linkErr, os.ErrNotExist) {
			return nil, wrapScaffoldError(linkErr, "unable to inspect .github: %v", linkErr)
		}
		if isLink {
			return nil, newScaffoldError("refusing to traverse symlink or junction: %s", githubDir)
		}
		if !info.IsDir() {
			return nil, newScaffoldError(".github exists and is not a directory: %s", githubDir)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, wrapScaffoldError(lErr, "unable to inspect .github: %v", lErr)
	}

	workflowsDir, err := fsutil.EnsureContained(repoRoot, filepath.Join(".github", "workflows"))
	if err != nil {
		return nil, wrapScaffoldError(err, "%v", err)
	}
	if info, lErr := os.Lstat(workflowsDir); lErr == nil {
		isLink, linkErr := isSymlinkOrJunction(workflowsDir)
		if linkErr != nil && !errors.Is(linkErr, os.ErrNotExist) {
			return nil, wrapScaffoldError(linkErr, "unable to inspect .github/workflows: %v", linkErr)
		}
		if isLink {
			return nil, newScaffoldError("refusing to traverse symlink or junction: %s", workflowsDir)
		}
		if !info.IsDir() {
			return nil, newScaffoldError(".github/workflows exists and is not a directory: %s", workflowsDir)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, wrapScaffoldError(lErr, "unable to inspect .github/workflows: %v", lErr)
	}

	resolved := make([]string, 0, len(relPaths))
	for _, rel := range relPaths {
		target, err := fsutil.EnsureContained(repoRoot, rel)
		if err != nil {
			return nil, wrapScaffoldError(err, "%v", err)
		}
		if info, lErr := os.Lstat(target); lErr == nil {
			isLink, linkErr := isSymlinkOrJunction(target)
			if linkErr != nil && !errors.Is(linkErr, os.ErrNotExist) {
				return nil, wrapScaffoldError(linkErr, "unable to inspect workflow target %s: %v", rel, linkErr)
			}
			if isLink {
				return nil, newScaffoldError("refusing to modify symlink or junction: %s", rel)
			}
			if !info.Mode().IsRegular() {
				return nil, newScaffoldError("workflow target path is not a regular file: %s", rel)
			}
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return nil, wrapScaffoldError(lErr, "unable to inspect workflow target %s: %v", rel, lErr)
		}
		resolved = append(resolved, target)
	}
	return resolved, nil
}

func renderInstallStewardKitStep() []string {
	return []string{
		"      - name: Install stewardkit binary",
		"        shell: bash",
		"        run: |",
		"          set -euo pipefail",
		`          REPO="` + StewardKitReleaseRepo + `"`,
		`          TAG="${STEWARDKIT_VERSION:-}"`,
		`          if [ -z "${TAG}" ]; then`,
		`            API_BODY="$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \`,
		`              --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 2 \`,
		`              -H "Accept: application/vnd.github+json" \`,
		`              -H "User-Agent: stewardkit-ci" \`,
		`              "https://api.github.com/repos/${REPO}/releases/latest" || true)"`,
		`            if [ -n "${API_BODY}" ]; then`,
		`              TAG="$(printf '%s\n' "${API_BODY}" | jq -er '.tag_name // empty' 2>/dev/null || true)"`,
		"            fi",
		`            if [ -z "${TAG}" ]; then`,
		`              LATEST_URL="$(curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2 \`,
		`                --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 2 \`,
		`                -H "User-Agent: stewardkit-ci" \`,
		`                -o /dev/null -w '%{url_effective}' \`,
		`                "https://github.com/${REPO}/releases/latest" || true)"`,
		`              TAG_PREFIX="https://github.com/${REPO}/releases/tag/"`,
		`              if [[ "${LATEST_URL}" == "${TAG_PREFIX}"* ]]; then`,
		`                TAG="${LATEST_URL#"${TAG_PREFIX}"}"`,
		"              fi",
		"            fi",
		"          fi",
		`          if [[ ! "${TAG}" =~ ^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then`,
		`            echo "Invalid stewardkit release tag: ${TAG}" >&2`,
		"            exit 1",
		"          fi",
		`          VER="${TAG#v}"`,
		`          TAG="v${VER}"`,
		`          ARCHIVE="stewardkit_${VER}_linux_amd64.tar.gz"`,
		`          BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"`,
		`          STAGE_DIR="$(mktemp -d "${RUNNER_TEMP}/stewardkit-stage.XXXXXX")"`,
		`          trap 'rm -rf "${STAGE_DIR}"' EXIT`,
		`          curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \`,
		`            --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 \`,
		`            -H "User-Agent: stewardkit-ci" \`,
		`            -o "${STAGE_DIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"`,
		`          curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \`,
		`            --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 2 \`,
		`            -H "User-Agent: stewardkit-ci" \`,
		`            -o "${STAGE_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"`,
		`          EXPECTED_SHA="$(awk -v target="${ARCHIVE}" '{ gsub(/\r$/, "", $0); if (NF == 2) { f = $2; sub(/^\*/, "", f); if (f == target) { print tolower($1); found++ } } } END { if (found != 1) exit 1 }' "${STAGE_DIR}/checksums.txt")"`,
		`          if [[ ! "${EXPECTED_SHA}" =~ ^[0-9a-f]{64}$ ]]; then`,
		`            echo "Invalid or missing SHA-256 entry for ${ARCHIVE}" >&2`,
		"            exit 1",
		"          fi",
		`          ACTUAL_SHA="$(sha256sum "${STAGE_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"`,
		`          if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then`,
		`            echo "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}" >&2`,
		"            exit 1",
		"          fi",
		`          BIN_MEMBER="$(tar -tzf "${STAGE_DIR}/${ARCHIVE}" | awk '$0 == "stewardkit" || $0 == "./stewardkit" { count++; match_path = $0 } END { if (count == 1) print match_path }')"`,
		`          if [ -z "${BIN_MEMBER}" ]; then`,
		`            echo "Archive ${ARCHIVE} must contain a unique top-level stewardkit binary" >&2`,
		"            exit 1",
		"          fi",
		`          mkdir -p "${STAGE_DIR}/extract" "${RUNNER_TEMP}/stewardkit-bin"`,
		`          tar --no-same-owner --no-same-permissions -xzf "${STAGE_DIR}/${ARCHIVE}" -C "${STAGE_DIR}/extract" "${BIN_MEMBER}"`,
		`          if [ ! -f "${STAGE_DIR}/extract/stewardkit" ] || [ -L "${STAGE_DIR}/extract/stewardkit" ]; then`,
		`            echo "Extracted stewardkit is not a regular file" >&2`,
		"            exit 1",
		"          fi",
		`          chmod 0755 "${STAGE_DIR}/extract/stewardkit"`,
		`          mv -f "${STAGE_DIR}/extract/stewardkit" ` + StewardKitRunnerBin,
	}
}

// RenderCIWorkflow renders `.github/workflows/stewardkit-ci.yml` using the
// SHA-256-verified static StewardKit Go binary.
func RenderCIWorkflow(cfg *config.Config, baseBranch string, withCheckBar bool) (string, error) {
	if cfg == nil {
		return "", newScaffoldError("config must not be nil")
	}
	branch, err := ValidateWorkflowBranch(baseBranch)
	if err != nil {
		return "", err
	}
	branchJSON := jsonString(branch)

	lines := []string{
		"name: StewardKit Checks",
		"",
		"on:",
		"  push:",
		"    branches: [" + branchJSON + "]",
		"  pull_request:",
		"    branches: [" + branchJSON + "]",
		"  workflow_dispatch:",
		"",
		"permissions:",
		"  contents: read",
		"",
		"concurrency:",
		"  group: stewardkit-ci-${{ github.event.pull_request.number || github.ref }}",
		fmt.Sprintf("  cancel-in-progress: ${{ github.ref != 'refs/heads/%s' }}", branch),
		"",
		"jobs:",
		"  stewardkit:",
		"    runs-on: ubuntu-latest",
		"    timeout-minutes: 10",
		"    steps:",
		"      - name: Checkout repository",
		"        uses: " + PinnedCheckoutAction,
		"        with:",
	}
	if withCheckBar {
		lines = append(lines, "          fetch-depth: 0")
	}
	lines = append(lines,
		"          persist-credentials: false",
		"",
	)
	lines = append(lines, renderInstallStewardKitStep()...)
	lines = append(lines,
		"",
		"      - name: Check managed harness sync",
		"        shell: bash",
		"        run: |",
		"          "+StewardKitRunnerBin+" sync --check --json",
		"",
		"      - name: Run doctor diagnostics",
		"        shell: bash",
		"        run: |",
		"          "+StewardKitRunnerBin+" doctor --allow-missing-specialists --json",
	)

	if cfg.Bar.RequireTestsDocParity {
		lines = append(lines,
			"",
			"      - name: Check test-doc parity",
			"        shell: bash",
			"        run: |",
			"          "+StewardKitRunnerBin+" check-tests --json",
		)
	} else if cfg.Tests.CheckDocReaders && !withCheckBar {
		lines = append(lines,
			"",
			"      - name: Check doc-reading tests",
			"        shell: bash",
			"        run: |",
			"          "+StewardKitRunnerBin+" check-tests --doc-readers-only --json",
		)
	}

	if withCheckBar {
		lines = append(lines,
			"",
			"      - name: Check automated Bar gates",
			"        shell: bash",
			"        env:",
			"          PR_BASE_REF: ${{ github.event.pull_request.base.ref }}",
			"          DEFAULT_BASE_REF: "+branchJSON,
			"        run: |",
			"          set -euo pipefail",
			`          BASE_BRANCH="${PR_BASE_REF:-$DEFAULT_BASE_REF}"`,
			`          `+StewardKitRunnerBin+` check-bar --base "origin/${BASE_BRANCH}" --json`,
		)
	}

	return strings.Join(lines, "\n") + "\n", nil
}

// RenderSyncNitsWorkflow renders `.github/workflows/stewardkit-sync-nits.yml`
// using the SHA-256-verified static StewardKit Go binary.
func RenderSyncNitsWorkflow(cfg *config.Config, baseBranch string) (string, error) {
	if cfg == nil {
		return "", newScaffoldError("config must not be nil")
	}
	branch, err := ValidateWorkflowBranch(baseBranch)
	if err != nil {
		return "", err
	}
	nitsDir, err := ValidateNitsDirForWorkflow(cfg)
	if err != nil {
		return "", err
	}
	branchJSON := jsonString(branch)
	nitsGlobJSON := jsonString(nitsDir + "/**")

	lines := []string{
		"name: Sync Nits to Issues",
		"",
		"on:",
		"  pull_request:",
		"    types: [closed]",
		"    branches: [" + branchJSON + "]",
		"    paths: [" + nitsGlobJSON + "]",
		"  workflow_dispatch:",
		"    inputs:",
		"      backfill_closed:",
		`        description: "Backfill GitHub issues for archived/closed nits"`,
		"        required: false",
		"        type: boolean",
		"        default: false",
		"      dry_run:",
		`        description: "Preview sync actions without creating or updating GitHub issues"`,
		"        required: false",
		"        type: boolean",
		"        default: false",
		"",
		"permissions:",
		"  contents: read",
		"  issues: write",
		"",
		"concurrency:",
		"  group: stewardkit-sync-nits",
		"  cancel-in-progress: false",
		"",
		"jobs:",
		"  sync-nits:",
		"    # Merged fork PRs receive a read-only GITHUB_TOKEN on pull_request; sync them via workflow_dispatch.",
		"    if: >-",
		fmt.Sprintf("      (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/%s') ||", branch),
		"      (github.event.pull_request.merged == true && github.event.pull_request.head.repo.full_name == github.repository)",
		"    runs-on: ubuntu-latest",
		"    timeout-minutes: 10",
		"    steps:",
		"      - name: Checkout repository",
		"        uses: " + PinnedCheckoutAction,
		"        with:",
		"          ref: ${{ github.event.pull_request.merge_commit_sha || github.sha }}",
		"          persist-credentials: false",
		"",
	}
	lines = append(lines, renderInstallStewardKitStep()...)
	lines = append(lines,
		"",
		"      - name: Sync nits to GitHub Issues",
		"        shell: bash",
		"        env:",
		"          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
		"          INPUT_BACKFILL_CLOSED: ${{ inputs.backfill_closed }}",
		"          INPUT_DRY_RUN: ${{ inputs.dry_run }}",
		"        run: |",
		"          set -euo pipefail",
		`          args=(nits sync-github --repo "$GITHUB_REPOSITORY" --include-archive --no-write)`,
		`          if [ "${INPUT_BACKFILL_CLOSED:-false}" = "true" ]; then`,
		"            args+=(--backfill-closed)",
		"          fi",
		`          if [ "${INPUT_DRY_RUN:-false}" = "true" ]; then`,
		"            args+=(--dry-run)",
		"          fi",
		`          `+StewardKitRunnerBin+` "${args[@]}"`,
	)

	return strings.Join(lines, "\n") + "\n", nil
}

// readRegularBytesInRoot opens relPath strictly inside root without following
// symlinks/junctions or blocking on FIFOs, reading at most maxBytes.
// Returns (nil, false, nil) if the file or its parent directory does not exist.
func readRegularBytesInRoot(root, relPath string, maxBytes int64) ([]byte, bool, error) {
	f, err := fsutil.OpenInRoot(root, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, relPath)
	}
	if info.Size() > maxBytes {
		return nil, false, &fsutil.FileTooLargeError{Path: relPath, MaxBytes: maxBytes}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, false, &fsutil.FileTooLargeError{Path: relPath, MaxBytes: maxBytes}
	}
	return data, true, nil
}

// ScaffoldCI generates hardened GitHub Actions workflow files for a Project Mode repository.
func ScaffoldCI(ctx context.Context, repoRoot string, opts Options) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	expanded, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, wrapScaffoldError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	root, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return nil, wrapScaffoldError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}

	rootExists := false
	if info, statErr := os.Stat(root); statErr == nil {
		if !info.IsDir() {
			return nil, newScaffoldError("repository path is not a directory: %s", root)
		}
		rootExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, wrapScaffoldError(statErr, "unable to inspect repository root %s: %v", root, statErr)
	} else if opts.Config == nil || !opts.DryRun {
		return nil, newScaffoldError("repository directory does not exist: %s", root)
	}

	var cfg *config.Config
	if opts.Config == nil {
		cfgCandidate := filepath.Join(root, config.ConfigFilename)
		if _, lErr := os.Lstat(cfgCandidate); errors.Is(lErr, os.ErrNotExist) {
			return nil, newScaffoldError(
				"missing %s; scaffold-ci requires Project Mode — run `stewardkit init` first",
				config.ConfigFilename,
			)
		}
		loaded, loadErr := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if loadErr != nil {
			return nil, loadErr
		}
		cfg = loaded
	} else {
		cfg = opts.Config
	}

	if cfg.Mode != config.ModeProject {
		return nil, newScaffoldError(
			"scaffold-ci requires Project Mode (got mode=%q); run `stewardkit init` first",
			prescreens.RedactSecretsInText(cfg.Mode),
		)
	}

	rawBranch := cfg.Git.DefaultBranch
	if opts.BaseBranch != nil {
		rawBranch = *opts.BaseBranch
	}
	effectiveBranch, err := ValidateWorkflowBranch(rawBranch)
	if err != nil {
		return nil, err
	}

	type plannedWorkflow struct {
		relPath string
		content string
	}

	ciContent, err := RenderCIWorkflow(cfg, effectiveBranch, opts.WithCheckBar)
	if err != nil {
		return nil, err
	}
	planned := []plannedWorkflow{{relPath: CIWorkflowRel, content: ciContent}}

	if opts.WithSyncNits {
		nitsContent, err := RenderSyncNitsWorkflow(cfg, effectiveBranch)
		if err != nil {
			return nil, err
		}
		planned = append(planned, plannedWorkflow{relPath: SyncNitsWorkflowRel, content: nitsContent})
	}

	if rootExists {
		relPaths := make([]string, len(planned))
		for i, item := range planned {
			relPaths[i] = item.relPath
		}
		if _, err := ValidateScaffoldCIPaths(root, relPaths); err != nil {
			return nil, err
		}
	}

	actions := make([]Action, 0, len(planned))
	var writes []plannedWorkflow

	for _, item := range planned {
		desiredBytes := []byte(item.content)
		var existingBytes []byte
		exists := false
		if rootExists {
			var readErr error
			existingBytes, exists, readErr = readRegularBytesInRoot(root, item.relPath, MaxWorkflowReadBytes)
			if readErr != nil {
				return nil, wrapScaffoldError(readErr, "unable to read existing workflow %s: %v", item.relPath, readErr)
			}
		}

		if exists {
			normalizedExisting := bytes.ReplaceAll(existingBytes, []byte("\r\n"), []byte("\n"))
			if bytes.Equal(normalizedExisting, desiredBytes) {
				actions = append(actions, Action{
					RelPath:  item.relPath,
					Status:   "unchanged",
					ByteSize: len(desiredBytes),
					Detail:   "up to date",
				})
			} else if !opts.Force {
				actions = append(actions, Action{
					RelPath:  item.relPath,
					Status:   "skipped",
					ByteSize: len(existingBytes),
					Detail:   "exists (pass --force to overwrite)",
				})
			} else {
				actions = append(actions, Action{
					RelPath:  item.relPath,
					Status:   "updated",
					ByteSize: len(desiredBytes),
					Detail:   "overwritten via --force",
				})
				writes = append(writes, item)
			}
		} else {
			actions = append(actions, Action{
				RelPath:  item.relPath,
				Status:   "created",
				ByteSize: len(desiredBytes),
				Detail:   "generated",
			})
			writes = append(writes, item)
		}
	}

	if !opts.DryRun {
		for _, item := range writes {
			if err := fsutil.WriteFileAtomicInRoot(root, item.relPath, []byte(item.content), 0o644); err != nil {
				return nil, wrapScaffoldError(err, "unable to write workflow %s: %v", item.relPath, err)
			}
		}
	}

	return &Report{
		OK:         true,
		RepoRoot:   root,
		BaseBranch: effectiveBranch,
		DryRun:     opts.DryRun,
		Force:      opts.Force,
		Actions:    actions,
	}, nil
}
