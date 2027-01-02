package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/maldrek/v3/internal/cli"
	"github.com/mitchell-abbott/maldrek/v3/internal/hooks"
	"github.com/mitchell-abbott/maldrek/v3/internal/scaffoldci"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
)

var (
	workflowUsesPinnedRE           = regexp.MustCompile(`^([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([0-9a-f]{40})\s+#\s+\S+`)
	workflowRunUnsafeExprRE        = regexp.MustCompile(`\$\{\{[^}]*\b(?:github\.event\.|github\.head_ref\b|inputs\.)`)
	workflowPermWriteAllRE         = regexp.MustCompile(`(?i)\bwrite-all\b`)
	workflowContentsWriteRE        = regexp.MustCompile(`\bcontents:\s*write\b`)
	workflowLabeledTypesRE         = regexp.MustCompile(`(?m)^\s*types:\s*\[[^\]]*\b(?:labeled|unlabeled)\b`)
	workflowCancelInProgressTrueRE = regexp.MustCompile(`(?m)^\s*cancel-in-progress:\s*true\b`)
	workflowJobKeyRE               = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$`)
	workflowStepKeyRE              = regexp.MustCompile(`^      -\s+`)
	workflowBlockScalarHeadRE      = regexp.MustCompile(`^(\s*(?:-\s+)?)run:\s*([|>][+-]?[0-9]*)\s*(?:#.*)?$`)
	workflowInlineRunRE            = regexp.MustCompile(`^\s*(?:-\s+)?run:\s*(.+)$`)
	workflowUsesLineRE             = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(.+?)\s*$`)
	workflowLocalReusableCallRE    = regexp.MustCompile(`^    uses:\s+\./\.github/workflows/[A-Za-z0-9._-]+\.ya?ml(?:\s*#.*)?$`)
	workflowWithLineRE             = regexp.MustCompile(`^(\s*)with:\s*(?:#.*)?$`)
	workflowSetupGoRefRE           = regexp.MustCompile(`^actions/setup-go@`)
	workflowCheckoutRefRE          = regexp.MustCompile(`^actions/checkout@`)
)

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

func stripYAMLInlineComment(s string) string {
	if cut, _, hasComment := strings.Cut(s, "#"); hasComment {
		return strings.TrimSpace(cut)
	}
	return strings.TrimSpace(s)
}

type workflowJobInfo struct {
	name           string
	startLine      int
	hasTimeout     bool
	hasJobIf       bool
	jobIfLine      int
	checkoutCount  int
	isReusableCall bool
	hasSteps       bool
}

type workflowStepWatch struct {
	kind            string // "checkout" or "setup-go"
	lineNo          int
	indent          int
	hasPersistFalse bool
	hasCacheFalse   bool
	hasBaseSHARef   bool
	hasHeadSHARef   bool
	inWithBlock     bool
	withIndent      int
	jobName         string
}

func (w *workflowStepWatch) validate(wfName string) []string {
	if w == nil {
		return nil
	}
	var violations []string
	switch w.kind {
	case "checkout":
		if !w.hasPersistFalse {
			violations = append(violations, fmt.Sprintf("%s:%d (job %s): actions/checkout step must set `persist-credentials: false`", wfName, w.lineNo, w.jobName))
		}
		if wfName == "pr-target-branch.yml" {
			if !w.hasBaseSHARef {
				violations = append(violations, fmt.Sprintf("%s:%d (job %s): pr-target-branch.yml must explicitly check out `base.sha`", wfName, w.lineNo, w.jobName))
			}
			if w.hasHeadSHARef {
				violations = append(violations, fmt.Sprintf("%s:%d (job %s): pr-target-branch.yml must NEVER check out `head.sha`", wfName, w.lineNo, w.jobName))
			}
		}
	case "setup-go":
		if wfName == "release.yml" && (w.jobName == "publish-github-release" || w.jobName == "update-homebrew") {
			if !w.hasCacheFalse {
				violations = append(violations, fmt.Sprintf("%s:%d (job %s): privileged release job actions/setup-go must set `cache: false`", wfName, w.lineNo, w.jobName))
			}
		}
	}
	return violations
}

// observeLine inspects a non-blank, non-comment line for step-level `with:`
// properties. It returns true when the line was a `with:` header line.
func (w *workflowStepWatch) observeLine(line, trimmed string) bool {
	if w == nil {
		return false
	}
	ind := leadingSpaces(line)
	if ind <= w.indent && !strings.HasPrefix(trimmed, "-") && w.inWithBlock && ind <= w.withIndent {
		w.inWithBlock = false
	}
	if m := workflowWithLineRE.FindStringSubmatch(line); len(m) == 2 {
		w.inWithBlock = true
		w.withIndent = len(m[1])
		return true
	}
	if !w.inWithBlock {
		return false
	}
	if ind <= w.withIndent {
		w.inWithBlock = false
		return false
	}
	switch {
	case trimmed == "persist-credentials: false":
		w.hasPersistFalse = true
	case trimmed == "cache: false":
		w.hasCacheFalse = true
	case strings.HasPrefix(trimmed, "ref:"):
		if strings.Contains(trimmed, "base.sha") {
			w.hasBaseSHARef = true
		}
		if strings.Contains(trimmed, "head.sha") {
			w.hasHeadSHARef = true
		}
	}
	return false
}

func checkWorkflowTopPermissions(wfName string, lines []string) []string {
	var violations []string
	hasTopPermissions := false
	inTopPermissions := false
	for i, line := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if workflowPermWriteAllRE.MatchString(line) {
			violations = append(violations, fmt.Sprintf("%s:%d: workflow grants forbidden `write-all` permission", wfName, lineNo))
		}
		if strings.HasPrefix(line, "permissions:") {
			hasTopPermissions = true
			inTopPermissions = true
			rest := stripYAMLInlineComment(strings.TrimPrefix(line, "permissions:"))
			if rest == "" {
				continue
			}
			if workflowContentsWriteRE.MatchString(rest) {
				violations = append(violations, fmt.Sprintf("%s:%d: top-level `contents: write` is forbidden; restrict write scopes to individual jobs", wfName, lineNo))
			}
			// Only an unclosed multiline flow mapping (`{` without `}`) continues onto following lines.
			if !strings.HasPrefix(rest, "{") || strings.Contains(rest, "}") {
				inTopPermissions = false
			}
			continue
		}
		if !inTopPermissions {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inTopPermissions = false
			continue
		}
		if workflowContentsWriteRE.MatchString(stripYAMLInlineComment(line)) {
			violations = append(violations, fmt.Sprintf("%s:%d: top-level `contents: write` is forbidden; restrict write scopes to individual jobs", wfName, lineNo))
		}
	}
	if !hasTopPermissions {
		violations = append(violations, fmt.Sprintf("%s: missing top-level least-privilege `permissions:` block", wfName))
	}
	return violations
}

func checkGitHubWorkflowText(wfName, text, pinnedCheckoutSHA string) []string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	violations := checkWorkflowTopPermissions(wfName, lines)

	if wfName == "ci.yml" && workflowLabeledTypesRE.MatchString(text) {
		violations = append(violations, "ci.yml: forbidden `labeled`/`unlabeled` pull_request trigger; fetch PR labels dynamically instead")
	}
	if wfName == "pr-target-branch.yml" && workflowCancelInProgressTrueRE.MatchString(text) {
		violations = append(violations, "pr-target-branch.yml: forbidden `cancel-in-progress: true`; use `cancel-in-progress: false` so label updates do not cancel in-flight runs")
	}

	var jobs []*workflowJobInfo
	var curJob *workflowJobInfo
	var activeWatch *workflowStepWatch
	inJobs := false
	inJobSteps := false
	inRunBlock := false
	runBlockIndent := 0

	flushWatch := func() {
		violations = append(violations, activeWatch.validate(wfName)...)
		activeWatch = nil
	}

	for i, line := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(line)

		// Handle active multiline `run:` block first so shell body lines are
		// never misinterpreted as YAML keys.
		if inRunBlock {
			if trimmed != "" && leadingSpaces(line) <= runBlockIndent {
				inRunBlock = false
			} else {
				if workflowRunUnsafeExprRE.MatchString(line) {
					violations = append(violations, fmt.Sprintf("%s:%d: direct `${{ github.event.* }}`, `${{ github.head_ref }}`, or `${{ inputs.* }}` interpolation inside `run:` block is forbidden; bind via `env:`", wfName, lineNo))
				}
				continue
			}
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Track top-level `jobs:` section.
		if leadingSpaces(line) == 0 {
			flushWatch()
			inJobs = strings.HasPrefix(line, "jobs:")
			inJobSteps = false
			curJob = nil
			continue
		}
		if inJobs {
			if m := workflowJobKeyRE.FindStringSubmatch(line); len(m) == 2 {
				flushWatch()
				inJobSteps = false
				curJob = &workflowJobInfo{name: m[1], startLine: lineNo}
				jobs = append(jobs, curJob)
				continue
			}
			if curJob != nil {
				if leadingSpaces(line) == 4 && !strings.HasPrefix(trimmed, "-") {
					if strings.HasPrefix(line, "    steps:") {
						curJob.hasSteps = true
						inJobSteps = true
					} else {
						inJobSteps = false
					}
					if !inJobSteps && workflowLocalReusableCallRE.MatchString(line) {
						curJob.isReusableCall = true
						continue
					}
				}
				if strings.HasPrefix(line, "    timeout-minutes:") {
					curJob.hasTimeout = true
				}
				if strings.HasPrefix(line, "    if:") {
					curJob.hasJobIf = true
					curJob.jobIfLine = lineNo
				}
				if workflowStepKeyRE.MatchString(line) {
					flushWatch()
				}
			}
		}

		if activeWatch.observeLine(line, trimmed) {
			continue
		}

		// Check `uses:` SHA pinning and checkout / setup-go contracts.
		if m := workflowUsesLineRE.FindStringSubmatch(line); len(m) == 2 {
			usesVal := strings.TrimSpace(m[1])
			if !workflowUsesPinnedRE.MatchString(usesVal) {
				violations = append(violations, fmt.Sprintf("%s:%d: `uses: %s` must be pinned to a 40-hex commit SHA with a version comment (`@<40-hex> # v...`)", wfName, lineNo, usesVal))
			}
			jobName := ""
			if curJob != nil {
				jobName = curJob.name
			}
			if workflowCheckoutRefRE.MatchString(usesVal) {
				if usesVal != pinnedCheckoutSHA {
					violations = append(violations, fmt.Sprintf("%s:%d: actions/checkout reference %q does not match scaffoldci.PinnedCheckoutAction (%q)", wfName, lineNo, usesVal, pinnedCheckoutSHA))
				}
				flushWatch()
				activeWatch = &workflowStepWatch{kind: "checkout", lineNo: lineNo, indent: leadingSpaces(line), jobName: jobName}
				if curJob != nil {
					curJob.checkoutCount++
				}
			} else if workflowSetupGoRefRE.MatchString(usesVal) {
				flushWatch()
				activeWatch = &workflowStepWatch{kind: "setup-go", lineNo: lineNo, indent: leadingSpaces(line), jobName: jobName}
			}
			continue
		}

		// Check multiline and single-line `run:` blocks (including `- run:` sequence items).
		if m := workflowBlockScalarHeadRE.FindStringSubmatch(line); len(m) == 3 {
			inRunBlock = true
			runBlockIndent = len(m[1])
			continue
		}
		if m := workflowInlineRunRE.FindStringSubmatch(line); len(m) == 2 && workflowRunUnsafeExprRE.MatchString(m[1]) {
			violations = append(violations, fmt.Sprintf("%s:%d: direct `${{ github.event.* }}`, `${{ github.head_ref }}`, or `${{ inputs.* }}` interpolation inside inline `run:` is forbidden; bind via `env:`", wfName, lineNo))
		}
	}
	flushWatch()

	if len(jobs) == 0 {
		violations = append(violations, fmt.Sprintf("%s: expected at least one job under `jobs:`", wfName))
	}
	totalCheckouts := 0
	for _, job := range jobs {
		isValidLocalReusable := job.isReusableCall && !job.hasSteps && job.checkoutCount == 0
		if !job.hasTimeout && !isValidLocalReusable {
			violations = append(violations, fmt.Sprintf("%s:%d (job %s): missing `timeout-minutes:`", wfName, job.startLine, job.name))
		}
		if job.hasJobIf {
			if (wfName == "ci.yml" && (job.name == "go-test" || job.name == "go-test-windows-shard")) || (wfName == "pr-target-branch.yml" && job.name == "check-target-branch") {
				violations = append(violations, fmt.Sprintf("%s:%d (job %s): job-level `if:` is forbidden on required gate job", wfName, job.jobIfLine, job.name))
			}
		}
		totalCheckouts += job.checkoutCount
	}
	if wfName == "pr-target-branch.yml" && totalCheckouts == 0 {
		violations = append(violations, "pr-target-branch.yml: expected an actions/checkout step verifying base.sha")
	}
	return violations
}

// TestRepoGitHubWorkflowsSecurityContract enforces supply-chain and expression-
// injection hardening across every GitHub Actions workflow under
// `.github/workflows/*.yml`.
func TestRepoGitHubWorkflowsSecurityContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	wfDir := filepath.Join(root, ".github", "workflows")

	entries, err := os.ReadDir(wfDir)
	if err != nil {
		t.Fatalf("read %s: %v", wfDir, err)
	}
	var wfFiles []string
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
			wfFiles = append(wfFiles, filepath.Join(wfDir, e.Name()))
		}
	}
	sort.Strings(wfFiles)
	if len(wfFiles) < 5 {
		t.Fatalf("expected at least 5 workflow files under .github/workflows, found %d", len(wfFiles))
	}

	requiredWorkflows := map[string]bool{
		"ci.yml": false, "codeql.yml": false, "harness-smoke.yml": false,
		"pr-target-branch.yml": false, "release.yml": false, "sync-release.yml": false,
	}
	workflowContents := make(map[string]string, len(wfFiles))
	for _, wfPath := range wfFiles {
		base := filepath.Base(wfPath)
		if _, tracked := requiredWorkflows[base]; tracked {
			requiredWorkflows[base] = true
		}
		rawBytes, err := os.ReadFile(wfPath)
		if err != nil {
			t.Fatalf("read %s: %v", base, err)
		}
		text := string(rawBytes)
		workflowContents[base] = text
		for _, v := range checkGitHubWorkflowText(base, text, scaffoldci.PinnedCheckoutAction) {
			t.Error(v)
		}
	}
	for name, seen := range requiredWorkflows {
		if !seen {
			t.Errorf("expected required workflow .github/workflows/%s to exist", name)
		}
	}

	requiredWorkflowSnippets := map[string][]string{
		"ci.yml": {
			"types: [opened, synchronize, reopened]",
			"pull-requests: read",
			`pulls/${PR_NUMBER}" --jq '.labels'`,
			"pulls/$($env:PR_NUMBER)",
			`$psi.ArgumentList.Add(".labels")`,
			"$psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8",
			"$psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8",
			"refs/heads/${BASE_REF}:refs/remotes/origin/${BASE_REF}",
			"check-bar",
			"check-tests",
			"sync --check",
			"doctor",
			"skills validate --all-repo",
			"tools/check-docs-parity",
			"gofmt",
			"shellcheck install.sh",
			"actionlint",
			"[System.Management.Automation.Language.Parser]::ParseFile",
			"timeout 10m",
			"go-test-windows-shard",
			"shard: [cli, core]",
			"go-test-windows:",
			"name: go-test (windows-latest)",
			"sh.exe",
			"bash.exe",
			"needs.go-test-windows-shard.result",
			"180s",
			"300s",
		},
		"release.yml": {
			"check-bar",
			"skills validate --all-repo",
			"/commits/${GITHUB_SHA}/status",
			"maldrek/pre-release-security-audit",
			"code-scanning/analyses",
			"/language:go",
			"/language:actions",
			"code-scanning/alerts",
			"bump-version --manifest-hash",
			"bump-version --verify-manifest-hash",
			"bump-version --verify-only-managed-dirty",
			"bump-version --list-managed-files",
		},
		"pr-target-branch.yml": {
			"--require-changelog",
			"cancel-in-progress: false",
			`pulls/${PR_NUMBER}" --jq '.labels'`,
		},
	}
	for wfName, snippets := range requiredWorkflowSnippets {
		text, ok := workflowContents[wfName]
		if !ok {
			continue
		}
		for _, needle := range snippets {
			if !strings.Contains(text, needle) {
				t.Errorf("%s: missing required workflow gate invocation %q", wfName, needle)
			}
		}
	}

	verifyWorkflowParserSelfChecks(t)
}

func verifyWorkflowParserSelfChecks(t *testing.T) {
	t.Helper()
	t.Run("ParserNegativeSelfChecks", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			wfName      string
			yaml        string
			wantSubstr  string
			wantNoError bool
		}{
			{
				name:       "sequence_block_run_event_expr",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: |\n          echo \"${{ github.event.pull_request.title }}\"\n        env:\n          SAFE: ok\n      - name: Next\n        run: echo safe\n",
				wantSubstr: "interpolation inside `run:` block",
			},
			{
				name:       "sequence_block_run_head_ref",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: |\n          echo \"${{ github.head_ref }}\"\n",
				wantSubstr: "interpolation inside `run:` block",
			},
			{
				name:       "sequence_block_terminates_before_inline_run",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: |\n          echo safe\n        env:\n          SAFE: ok\n      - run: echo \"${{ github.head_ref }}\"\n",
				wantSubstr: "interpolation inside inline `run:`",
			},
			{
				name:       "sequence_inline_run_event_expr",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: echo \"${{ github.event.pull_request.title }}\"\n",
				wantSubstr: "interpolation inside inline `run:`",
			},
			{
				name:       "sequence_inline_run_head_ref",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: echo \"${{ github.head_ref }}\"\n",
				wantSubstr: "interpolation inside inline `run:`",
			},
			{
				name:       "flow_top_level_contents_write",
				yaml:       "permissions: { contents: write }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n",
				wantSubstr: "top-level `contents: write` is forbidden",
			},
			{
				name:        "clean_sequence_run_and_flow_read",
				yaml:        "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - run: |\n          echo \"${{ env.SAFE_TITLE }}\"\n        env:\n          SAFE_TITLE: ok\n      - run: echo ok\n",
				wantNoError: true,
			},
			{
				name:       "ci_job_if_before_steps",
				wfName:     "ci.yml",
				yaml:       "permissions: { contents: read }\njobs:\n  go-test:\n    if: github.event.action != 'labeled'\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n",
				wantSubstr: "job-level `if:` is forbidden",
			},
			{
				name:       "ci_windows_shard_job_if_before_steps",
				wfName:     "ci.yml",
				yaml:       "permissions: { contents: read }\njobs:\n  go-test-windows-shard:\n    if: github.event.action != 'labeled'\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n",
				wantSubstr: "job-level `if:` is forbidden",
			},
			{
				name:       "ci_job_if_after_steps",
				wfName:     "ci.yml",
				yaml:       "permissions: { contents: read }\njobs:\n  go-test:\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n    if: github.event.action != 'labeled'\n",
				wantSubstr: "job-level `if:` is forbidden",
			},
			{
				name:       "pr_target_job_if_after_steps",
				wfName:     "pr-target-branch.yml",
				yaml:       fmt.Sprintf("permissions: { contents: read }\njobs:\n  check-target-branch:\n    timeout-minutes: 5\n    steps:\n      - uses: %s\n        with:\n          persist-credentials: false\n          ref: ${{ github.event.pull_request.base.sha }}\n    if: github.event.action != 'labeled'\n", scaffoldci.PinnedCheckoutAction),
				wantSubstr: "job-level `if:` is forbidden",
			},
			{
				name:       "ci_labeled_trigger_rejected",
				wfName:     "ci.yml",
				yaml:       "on:\n  pull_request:\n    types: [opened, synchronize, labeled]\npermissions: { contents: read }\njobs:\n  go-test:\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n",
				wantSubstr: "forbidden `labeled`/`unlabeled`",
			},
			{
				name:       "pr_target_cancel_in_progress_true_rejected",
				wfName:     "pr-target-branch.yml",
				yaml:       fmt.Sprintf("concurrency:\n  cancel-in-progress: true\npermissions: { contents: read }\njobs:\n  check-target-branch:\n    timeout-minutes: 5\n    steps:\n      - uses: %s\n        with:\n          persist-credentials: false\n          ref: ${{ github.event.pull_request.base.sha }}\n", scaffoldci.PinnedCheckoutAction),
				wantSubstr: "forbidden `cancel-in-progress: true`",
			},
			{
				name:        "ci_step_level_if_allowed",
				wfName:      "ci.yml",
				yaml:        "permissions: { contents: read }\njobs:\n  go-test:\n    timeout-minutes: 5\n    steps:\n      - name: Conditional step\n        if: runner.os == 'Linux'\n        run: echo ok\n",
				wantNoError: true,
			},
			{
				name:        "valid_local_reusable_caller_job",
				wfName:      "release.yml",
				yaml:        "permissions: { contents: read }\njobs:\n  harness-smoke:\n    needs: [validate]\n    if: ${{ !inputs.skip }}\n    uses: ./.github/workflows/harness-smoke.yml\n    with:\n      ref: main\n",
				wantNoError: true,
			},
			{
				name:       "step_level_local_workflow_uses_rejected",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    steps:\n      - uses: ./.github/workflows/harness-smoke.yml\n",
				wantSubstr: "must be pinned to a 40-hex commit SHA",
			},
			{
				name:       "local_reusable_path_traversal_rejected",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    uses: ./.github/workflows/../evil.yml\n",
				wantSubstr: "must be pinned to a 40-hex commit SHA",
			},
			{
				name:       "unpinned_remote_reusable_rejected",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    timeout-minutes: 5\n    uses: org/repo/.github/workflows/reusable.yml@v1\n",
				wantSubstr: "must be pinned to a 40-hex commit SHA",
			},
			{
				name:       "ordinary_job_missing_timeout_rejected",
				yaml:       "permissions: { contents: read }\njobs:\n  test:\n    steps:\n      - run: echo ok\n",
				wantSubstr: "missing `timeout-minutes:`",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				wfName := tc.wfName
				if wfName == "" {
					wfName = "synthetic.yml"
				}
				got := checkGitHubWorkflowText(wfName, tc.yaml, scaffoldci.PinnedCheckoutAction)
				if tc.wantNoError {
					if len(got) != 0 {
						t.Fatalf("expected 0 violations for clean workflow, got %v", got)
					}
					return
				}
				if len(got) != 1 || !strings.Contains(got[0], tc.wantSubstr) {
					t.Fatalf("expected exactly 1 violation containing %q, got %v", tc.wantSubstr, got)
				}
			})
		}
	})
}

// TestGoModMinimalDependencyContract enforces StewardKit's minimal owner-vetted
// dependency surface: only `github.com/pelletier/go-toml/v2`,
// `github.com/spf13/cobra`, `github.com/spf13/pflag`, `mvdan.cc/sh/v3`,
// `go.yaml.in/yaml/v4` (owner-approved docs/intent.md 1.4: pure-Go YAML v4,
// zero transitive deps, for Hermes comment-preserving config.yaml hook
// management), `github.com/yuin/goldmark` (owner-vetted pure-Go MIT
// zero-transitive-dep CommonMark parser), and
// `github.com/bmatcuk/doublestar/v4` (owner-vetted pure-Go MIT
// zero-transitive-dep doublestar glob matcher) may appear as direct `require`
// entries in `go.mod`.
func TestGoModMinimalDependencyContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}

	allowedDirect := map[string]bool{
		"github.com/pelletier/go-toml/v2":  true,
		"github.com/spf13/cobra":           true,
		"github.com/spf13/pflag":           true,
		"mvdan.cc/sh/v3":                   true,
		"go.yaml.in/yaml/v4":               true, // owner-approved (docs/intent.md 1.4): pure-Go YAML v4, zero transitive deps, for Hermes comment-preserving config.yaml hook management
		"github.com/yuin/goldmark":         true, // owner-vetted: pure-Go MIT, zero transitive deps, CommonMark Markdown AST parser
		"github.com/bmatcuk/doublestar/v4": true, // owner-vetted: pure-Go MIT, zero transitive deps, doublestar glob matcher
	}
	const allowedDirectList = "github.com/pelletier/go-toml/v2, github.com/spf13/cobra, github.com/spf13/pflag, mvdan.cc/sh/v3, go.yaml.in/yaml/v4, github.com/yuin/goldmark, github.com/bmatcuk/doublestar/v4"
	seenDirect := make(map[string]bool)

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inRequireBlock := false
	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if inRequireBlock {
			if trimmed == ")" {
				inRequireBlock = false
				continue
			}
			if strings.Contains(trimmed, "// indirect") {
				continue
			}
			codePart := trimmed
			if cut, _, hasComment := strings.Cut(trimmed, "//"); hasComment {
				codePart = strings.TrimSpace(cut)
			}
			fields := strings.Fields(codePart)
			if len(fields) >= 2 {
				modPath := fields[0]
				seenDirect[modPath] = true
				if !allowedDirect[modPath] {
					t.Errorf("go.mod:%d: unexpected direct dependency %q (allowed direct dependencies: %s)", lineNo, modPath, allowedDirectList)
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "require (") || trimmed == "require(" {
			inRequireBlock = true
			continue
		}
		if strings.HasPrefix(trimmed, "require ") {
			if strings.Contains(trimmed, "// indirect") {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "require "))
			if cut, _, hasComment := strings.Cut(rest, "//"); hasComment {
				rest = strings.TrimSpace(cut)
			}
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				modPath := fields[0]
				seenDirect[modPath] = true
				if !allowedDirect[modPath] {
					t.Errorf("go.mod:%d: unexpected direct dependency %q (allowed direct dependencies: %s)", lineNo, modPath, allowedDirectList)
				}
			}
		}
	}

	for req := range allowedDirect {
		if !seenDirect[req] {
			t.Errorf("go.mod: expected direct dependency %q was not found", req)
		}
	}
}

// TestAllCLISubcommandsErrorEnvelopeAndExitCodes walks the entire Cobra command
// tree recursively and verifies:
//   - Invalid flags return exit code 2 across every concrete subcommand.
//   - Operational errors under `--json` return exit code 1 with a single-line
//     JSON object `{"ok":false,"error":"..."}` across every `--json` subcommand.
func TestAllCLISubcommandsErrorEnvelopeAndExitCodes(t *testing.T) {
	t.Parallel()
	home := filepath.Join(t.TempDir(), "cli-contract-home-sentinel")
	xdgCfg := filepath.Join(home, ".config")
	localData := filepath.Join(home, ".local")
	xdgCache := filepath.Join(home, ".cache")
	xdgState := filepath.Join(home, ".local", "state")
	for _, d := range []string{xdgCfg, localData, xdgCache, xdgState} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": xdgCfg,
		"APPDATA":         xdgCfg,
		"LOCALAPPDATA":    localData,
		"XDG_CACHE_HOME":  xdgCache,
		"XDG_STATE_HOME":  xdgState,
		"MALDREK_ROOT":    "",
	}

	// Fixture paths inside t.TempDir() for triggering deterministic operational
	// errors without ever mutating the live repository.
	workTmp := filepath.Join(t.TempDir(), "cli-contract-work-sentinel")
	if err := os.MkdirAll(workTmp, 0o755); err != nil {
		t.Fatal(err)
	}
	missingRepo := filepath.Join(workTmp, "does-not-exist-repo")
	emptyNonGitDir := filepath.Join(workTmp, "empty-non-git")
	if err := os.MkdirAll(emptyNonGitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Broken .maldrek.toml triggers deterministic config operational error on
	// every repo-scoped subcommand (including ones that default to Global Mode).
	brokenRepo := filepath.Join(workTmp, "broken-toml-repo")
	if err := os.MkdirAll(brokenRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenRepo, ".maldrek.toml"), []byte("[maldrek]\nprofile = \"not-a-real-profile\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	missingSkillFile := filepath.Join(workTmp, "missing-SKILL.md")

	var probeOut, probeErr bytes.Buffer
	rootCmd := cli.NewApp(&probeOut, &probeErr).NewRootCommand()

	var leafCmds []*cobra.Command
	var collectLeaves func(cmd *cobra.Command)
	collectLeaves = func(cmd *cobra.Command) {
		children := cmd.Commands()
		if len(children) == 0 {
			leafCmds = append(leafCmds, cmd)
			return
		}
		for _, ch := range children {
			if ch.Name() == "help" || ch.Name() == "completion" {
				continue
			}
			collectLeaves(ch)
		}
	}
	collectLeaves(rootCmd)
	if len(leafCmds) == 0 {
		t.Fatal("discovered zero CLI leaf subcommands")
	}

	// Operational error args keyed by full subcommand path (without root "stewardkit").
	badNULPath := "invalid\x00path"
	jsonOpErrArgs := map[string][]string{
		"install-global":       {"--mode", "invalid-mode-value", "--json"},
		"init":                 {"--profile", "invalid-profile-value", "--json", emptyNonGitDir},
		"config":               {"--json", brokenRepo},
		"user-config init":     {"--profile", "invalid-profile-value", "--home", home, "--json"},
		"user-config path":     {"--home", badNULPath, "--json"},
		"user-config show":     {"--home", badNULPath, "--json"},
		"user-config backfill": {"--home", home, "--json"},
		"user-config set-tier": {"--harness", "antigravity", "--tier", "flagship", "--model", "Gemini Neon (High)", "--home", home, "--json"},
		"scaffold-ci":          {"--json", emptyNonGitDir},
		"sync":                 {"--json", brokenRepo},
		"uninstall-repo":       {"--json", missingRepo},
		"check-tests":          {"--json", brokenRepo},
		"check-bar":            {"--json", brokenRepo},
		"nits add":             {"--category", "bad/cat", "--location", "a.go:1", "--note", "x", "--json", brokenRepo},
		"nits resolve":         {"NIT-MISSING", "--json", brokenRepo},
		"nits lint":            {"--json", brokenRepo},
		"nits archive":         {"--json", brokenRepo},
		"nits list":            {"--json", brokenRepo},
		"findings record":      {"--id", "F1", "--status", "open", "--summary", "t", "--json", brokenRepo},
		"findings drop":        {"--id", "F1", "--reason", "r", "--json", brokenRepo},
		"findings complete":    {"--summary", "done", "--json", brokenRepo},
		"findings archive":     {"--json", brokenRepo},
		"findings list":        {"--json", brokenRepo},
		"doctor":               {"--kit-root", badNULPath, "--json", emptyNonGitDir},
		"sweep-prep":           {"--json", brokenRepo},
		"sweep-stamp":          {"--pass", "code-review", "--repo", brokenRepo, "--json"},
		"sweep-verify":         {"--repo", brokenRepo, "--json"},
		"skills list":          {"--json", brokenRepo},
		"skills blueprints":    {"--repo", brokenRepo, "--json"},
		"skills match":         {"--repo", brokenRepo, "--json", "backend"},
		"skills tailor-brief":  {"--domain", "backend", "--repo", brokenRepo, "--json"},
		"skills validate":      {"--domain", "backend", "--repo", brokenRepo, "--json", missingSkillFile},
		"skills promote":       {"--repo", brokenRepo, "--json", "backend"},
		"skills sync-metadata": {"--json", brokenRepo},
		"skills cache list":    {"--repo", brokenRepo, "--json"},
		"skills cache prune":   {"--repo", brokenRepo, "--json"},
		"skills cache clear":   {"--repo", brokenRepo, "--json"},
		"spec save":            {"--file", missingSkillFile, "--branch", "feat/x", "--json", brokenRepo},
		"spec validate":        {"--branch", "feat/x", "--json", brokenRepo},
		"spec show":            {"--branch", "feat/x", "--json", brokenRepo},
		"spec clear":           {"--branch", "feat/x", "--json", brokenRepo},
		"audit prep":           {"--rubric", "security", "--branch", "feat/x", "--json", brokenRepo},
		"audit stamp":          {"--rubric", "security", "--lane", "lane-01", "--branch", "feat/x", "--json", brokenRepo},
		"audit status":         {"--branch", "feat/x", "--json", brokenRepo},
		"audit clear":          {"--all", "--branch", "feat/x", "--json", brokenRepo},
		"workflow init":        {"--mode", "detailed", "--branch", "feat/x", "--json", brokenRepo},
		"workflow plan":        {"--mode", "detailed", "--branch", "feat/x", "--json", brokenRepo},
		"workflow confirm":     {"--owner-approved", "--branch", "feat/x", "--json", brokenRepo},
		"workflow status":      {"--branch", "feat/x", "--json", brokenRepo},
		"workflow advance":     {"--to", "S4", "--branch", "feat/x", "--json", brokenRepo},
		"workflow task add":    {"--id", "t1", "--slot", "in_loop", "--title", "Audit", "--branch", "feat/x", "--json", brokenRepo},
		"workflow task record": {"--id", "t1", "--status", "clean", "--branch", "feat/x", "--json", brokenRepo},
		"workflow task remove": {"--id", "t1", "--reason", "cleanup", "--branch", "feat/x", "--json", brokenRepo},
		"workflow reset":       {"--reason", "reset", "--branch", "feat/x", "--json", brokenRepo},
	}

	// Pure in-memory read-only `cobra.NoArgs` commands that inspect only compiled
	// registries (zero filesystem/repo/flag inputs that can fail operationally).
	// They still verify exit 2 on invalid flags above, and verify a single valid
	// JSON object with `"ok": true` below.
	infallibleJSONListCommands := map[string]bool{
		"hooks harness list": true,
	}

	checkedInvalidFlag := 0
	checkedJSONErrors := 0

	for _, cmd := range leafCmds {
		fullPath := strings.TrimSpace(strings.TrimPrefix(cmd.CommandPath(), "maldrek"))
		cmdTokens := strings.Fields(fullPath)
		if len(cmdTokens) == 0 {
			continue
		}

		// 1. Every subcommand MUST return exit code 2 for an unknown flag.
		t.Run("invalid_flag/"+strings.ReplaceAll(fullPath, " ", "_"), func(t *testing.T) {
			t.Parallel()
			var out, errBuf bytes.Buffer
			app := cli.NewApp(&out, &errBuf)
			app.Env = env
			args := append(append([]string(nil), cmdTokens...), "--definitely-invalid-contract-flag")
			code := app.Execute(args)
			if code != 2 {
				t.Errorf("%q with unknown flag returned exit %d, want 2 (stdout=%q stderr=%q)", fullPath, code, out.String(), errBuf.String())
			}
		})
		checkedInvalidFlag++

		// 2. Every subcommand that defines `--json` MUST return exit code 1 with a
		// single-line JSON error envelope `{"ok":false,"error":"..."}` on operational error
		// (except explicitly allowlisted infallible in-memory list commands, which
		// MUST return exit 0 with a single valid `{"ok":true,...}` JSON object).
		if cmd.Flags().Lookup("json") == nil && cmd.InheritedFlags().Lookup("json") == nil {
			continue
		}
		if infallibleJSONListCommands[fullPath] {
			t.Run("json_infallible_ok/"+strings.ReplaceAll(fullPath, " ", "_"), func(t *testing.T) {
				t.Parallel()
				var out, errBuf bytes.Buffer
				app := cli.NewApp(&out, &errBuf)
				app.Env = env
				args := append(append([]string(nil), cmdTokens...), "--json")
				code := app.Execute(args)
				if code != 0 {
					t.Fatalf("%q with --json returned exit %d, want 0 (stdout=%q stderr=%q)", fullPath, code, out.String(), errBuf.String())
				}
				raw := strings.TrimSpace(out.String())
				var env map[string]any
				dec := json.NewDecoder(strings.NewReader(raw))
				if err := dec.Decode(&env); err != nil {
					t.Fatalf("%q with --json emitted invalid JSON: %v (raw=%q)", fullPath, err, raw)
				}
				var trailing any
				if err := dec.Decode(&trailing); err == nil {
					t.Errorf("%q with --json emitted multiple JSON objects (raw=%q)", fullPath, raw)
				}
				if okVal, hasOK := env["ok"].(bool); !hasOK || !okVal {
					t.Errorf("%q JSON payload must have \"ok\":true, got %v (raw=%q)", fullPath, env["ok"], raw)
				}
			})
			continue
		}
		extraArgs, mapped := jsonOpErrArgs[fullPath]
		if !mapped {
			// Default fallback for any newly added --json subcommand: force broken repo.
			extraArgs = []string{"--json", missingRepo}
		}
		t.Run("json_op_error/"+strings.ReplaceAll(fullPath, " ", "_"), func(t *testing.T) {
			t.Parallel()
			var out, errBuf bytes.Buffer
			app := cli.NewApp(&out, &errBuf)
			app.Env = env
			args := append(append([]string(nil), cmdTokens...), extraArgs...)
			code := app.Execute(args)
			if code != 1 {
				t.Fatalf("%q operational error with --json returned exit %d, want 1 (args=%v stdout=%q stderr=%q)", fullPath, code, args, out.String(), errBuf.String())
			}
			raw := strings.TrimSpace(out.String())
			if raw == "" {
				t.Fatalf("%q operational error with --json emitted empty stdout (stderr=%q)", fullPath, errBuf.String())
			}
			var env map[string]any
			dec := json.NewDecoder(strings.NewReader(raw))
			if err := dec.Decode(&env); err != nil {
				t.Fatalf("%q operational error with --json emitted invalid JSON: %v (raw=%q)", fullPath, err, raw)
			}
			var trailing any
			if err := dec.Decode(&trailing); err == nil {
				t.Errorf("%q operational error with --json emitted multiple JSON objects (raw=%q)", fullPath, raw)
			}
			// Verify compact JSON representation is a single object with {"ok":false,"error":"..."}.
			var compact bytes.Buffer
			if err := json.Compact(&compact, []byte(raw)); err != nil {
				t.Fatalf("%q json.Compact failed: %v (raw=%q)", fullPath, err, raw)
			}
			if strings.Contains(compact.String(), "\n") {
				t.Errorf("%q compact JSON error envelope contains newline: %q", fullPath, compact.String())
			}
			okVal, hasOK := env["ok"].(bool)
			if !hasOK || okVal {
				t.Errorf("%q JSON error envelope must have \"ok\":false, got %v (raw=%q)", fullPath, env["ok"], raw)
			}
			errMsg, hasErr := env["error"].(string)
			if !hasErr || strings.TrimSpace(errMsg) == "" {
				t.Errorf("%q JSON error envelope must have non-empty string \"error\", got %v (raw=%q)", fullPath, env["error"], raw)
			}
		})
		checkedJSONErrors++
	}

	if checkedInvalidFlag < 25 {
		t.Errorf("expected at least 25 concrete CLI subcommands checked for invalid-flag exit 2, checked %d", checkedInvalidFlag)
	}
	if checkedJSONErrors < 25 {
		t.Errorf("expected at least 25 --json CLI subcommands checked for exit 1 error envelope, checked %d", checkedJSONErrors)
	}
}

// TestLiveRepoSpecialistsValidAndFresh runs `skills.ValidateTailoredStoreBatch`
// over the repository's committed `.maldrek/specialists` store without any
// direct Markdown doc reading in test code.
func TestLiveRepoSpecialistsValidAndFresh(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	tempHome := filepath.Join(t.TempDir(), "live-spec-home-sentinel")
	if err := os.MkdirAll(tempHome, 0o700); err != nil {
		t.Fatal(err)
	}

	report, err := skills.ValidateTailoredStoreBatch(context.Background(), skills.BatchValidationOptions{
		RepoRoot: root,
		Storage:  skills.TailoredStorageRepo,
		// Keep StrictFingerprint false so the 30-day stale_ttl window never
		// becomes a CI time bomb; explicitly reject stale_version,
		// stale_fingerprint, and invalid freshness states below.
		StrictFingerprint: false,
		HomeDir:           tempHome,
		Env:               map[string]string{},
	})
	if err != nil {
		t.Fatalf("ValidateTailoredStoreBatch(repo) returned error: %v", err)
	}
	if report.CheckedCount == 0 || len(report.Results) == 0 {
		t.Fatalf("expected committed specialists under .maldrek/specialists, got CheckedCount=%d len(Results)=%d", report.CheckedCount, len(report.Results))
	}
	if !report.OK {
		raw, _ := report.MarshalJSON()
		t.Fatalf("committed repo specialists failed batch validation (failed=%d): %s", report.FailedCount, string(raw))
	}
	for _, entry := range report.Results {
		if !entry.OK {
			t.Errorf("committed repo specialist %q (%s) failed validation: errors=%+v", entry.Domain, entry.Path, entry.Errors)
		}
		if entry.Freshness != skills.FreshnessFresh && entry.Freshness != skills.FreshnessStaleTTL {
			t.Errorf("committed repo specialist %q (%s) has unacceptable freshness %q (want %q or %q; warnings=%+v)",
				entry.Domain, entry.Path, entry.Freshness, skills.FreshnessFresh, skills.FreshnessStaleTTL, entry.Warnings)
		}
	}
}

// TestTestHygieneASTContract AST-walks every `*_test.go` file across the
// repository to enforce deterministic, race-free test hygiene:
//   - No test function (or enclosing test + subtest) may combine `t.Parallel()`
//     with `t.Setenv()`, `t.Chdir()`, or `os.Chdir()`.
//   - No `time.Sleep` in unit tests outside an explicitly allowlisted set of
//     real subprocess process-group kill-timeout tests.
func TestTestHygieneASTContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)

	// Explicitly allowlisted real subprocess kill-timeout verification tests ONLY.
	allowedTimeSleep := map[string]bool{
		"internal/gitutil/gitutil_test.go:TestRunGitTimeoutAndWaitDelay": true,
	}

	var testFiles []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), "_test.go") {
			testFiles = append(testFiles, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo for *_test.go: %v", err)
	}
	sort.Strings(testFiles)
	if len(testFiles) == 0 {
		t.Fatal("no *_test.go files found in repository")
	}

	fset := token.NewFileSet()
	for _, file := range testFiles {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		relFile := relSlashPath(root, file)
		imports := importAliasMap(parsed)

		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnKey := relFile + ":" + fn.Name.Name

			// Track direct calls in a block (not descending into nested FuncLits)
			// plus recursive t.Run subtest relationships.
			type scopeStats struct {
				parallelLine int
				setenvLine   int
				chdirLine    int
				chdirKind    string
				subtests     []*scopeStats
			}
			var analyzeScope func(body *ast.BlockStmt) *scopeStats
			analyzeScope = func(body *ast.BlockStmt) *scopeStats {
				st := &scopeStats{}
				var walk func(n ast.Node)
				walk = func(n ast.Node) {
					if n == nil {
						return
					}
					switch x := n.(type) {
					case *ast.FuncLit:
						// Do not attribute arbitrary helper closures' contents directly
						// unless invoked via t.Run(...) handled below.
						return
					case *ast.CallExpr:
						if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
							pos := fset.Position(x.Pos())
							if id, isIdent := sel.X.(*ast.Ident); isIdent {
								if imports[id.Name] == "os" && sel.Sel.Name == "Chdir" {
									if st.chdirLine == 0 {
										st.chdirLine = pos.Line
										st.chdirKind = "os.Chdir"
									}
								}
							}
							switch sel.Sel.Name {
							case "Chdir":
								if len(x.Args) == 1 && st.chdirLine == 0 {
									st.chdirLine = pos.Line
									st.chdirKind = "t.Chdir"
								}
							case "Parallel":
								if len(x.Args) == 0 && st.parallelLine == 0 {
									st.parallelLine = pos.Line
								}
							case "Setenv":
								if len(x.Args) == 2 && st.setenvLine == 0 {
									st.setenvLine = pos.Line
								}
							case "Run":
								// Inspect t.Run("name", func(t *testing.T) { ... }) subtest body.
								if len(x.Args) == 2 {
									if fl, ok := x.Args[1].(*ast.FuncLit); ok && fl.Body != nil {
										st.subtests = append(st.subtests, analyzeScope(fl.Body))
										return
									}
								}
							}
						}
					}
					ast.Inspect(n, func(child ast.Node) bool {
						if child == nil || child == n {
							return true
						}
						walk(child)
						return false
					})
				}
				walk(body)
				return st
			}

			// Also catch time.Sleep inside any nested helper closure in fn.Body.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Sleep" {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && imports[id.Name] == "time" {
					if !allowedTimeSleep[fnKey] {
						pos := fset.Position(call.Pos())
						t.Errorf(
							"%s:%d (%s): time.Sleep is forbidden in unit tests; use injectable clocks or channel synchronization",
							relFile, pos.Line, fn.Name.Name,
						)
					}
				}
				return true
			})

			rootStats := analyzeScope(fn.Body)
			var checkHierarchy func(s *scopeStats, ancestorParallelLine, ancestorGlobalMutLine int, ancestorMutKind string)
			checkHierarchy = func(s *scopeStats, ancestorParallelLine, ancestorGlobalMutLine int, ancestorMutKind string) {
				mutLine := s.setenvLine
				mutKind := "t.Setenv"
				if s.chdirLine != 0 && (mutLine == 0 || s.chdirLine < mutLine) {
					mutLine = s.chdirLine
					mutKind = s.chdirKind
					if mutKind == "" {
						mutKind = "os.Chdir"
					}
				}
				// Conflict within same scope.
				if s.parallelLine != 0 && mutLine != 0 {
					t.Errorf(
						"%s:%d (%s): combines t.Parallel() (line %d) with %s (line %d)",
						relFile, mutLine, fn.Name.Name, s.parallelLine, mutKind, mutLine,
					)
				}
				// Ancestor called t.Parallel(), descendant calls t.Setenv() / os.Chdir().
				if ancestorParallelLine != 0 && mutLine != 0 {
					t.Errorf(
						"%s:%d (%s): subtest calls %s (line %d) under parallel ancestor (line %d)",
						relFile, mutLine, fn.Name.Name, mutKind, mutLine, ancestorParallelLine,
					)
				}
				// Ancestor called t.Setenv() / os.Chdir(), descendant calls t.Parallel().
				if ancestorGlobalMutLine != 0 && s.parallelLine != 0 {
					t.Errorf(
						"%s:%d (%s): subtest calls t.Parallel() (line %d) under ancestor calling %s (line %d)",
						relFile, s.parallelLine, fn.Name.Name, s.parallelLine, ancestorMutKind, ancestorGlobalMutLine,
					)
				}
				nextParallel := ancestorParallelLine
				if nextParallel == 0 {
					nextParallel = s.parallelLine
				}
				nextMut := ancestorGlobalMutLine
				nextKind := ancestorMutKind
				if nextMut == 0 {
					nextMut = mutLine
					nextKind = mutKind
				}
				for _, sub := range s.subtests {
					checkHierarchy(sub, nextParallel, nextMut, nextKind)
				}
			}
			checkHierarchy(rootStats, 0, 0, "")
		}
	}
}

// TestNoMachineSpecificPathsInGoSource scans every non-test Go source file in
// `cmd/`, `internal/`, and `tools/` to ensure no developer workstation paths
// (`/Users/` or `C:\Users\`) are hardcoded in production code.
func TestNoMachineSpecificPathsInGoSource(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	snap := loadRepoNonTestASTSnapshot(t, root)
	if len(snap.files) == 0 {
		t.Fatal("no non-test Go files found under cmd/, internal/, tools/")
	}

	for _, file := range snap.files {
		ast.Inspect(file.parsed, func(n ast.Node) bool {
			bl, ok := n.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(bl.Value)
			if err != nil {
				return true
			}
			if strings.Contains(val, "/Users/") || strings.Contains(val, `C:\Users\`) || strings.Contains(val, `c:\Users\`) {
				pos := snap.fset.Position(bl.Pos())
				t.Errorf(
					"%s:%d: hardcoded machine-specific path literal %q is forbidden in non-test Go source",
					file.relPath, pos.Line, val,
				)
			}
			return true
		})
	}
}

// TestStewardkitValueFlagsParityContract verifies 1:1 parity between the live
// Cobra command tree's non-bool long flags and hooks.IsStewardkitValueFlag /
// hooks.StewardkitValueFlags (plus the normalized alias "--min-free-gb").
func TestStewardkitValueFlagsParityContract(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	rootCmd := cli.NewApp(&out, &errBuf).NewRootCommand()

	liveNonBoolFlags := make(map[string]bool)
	liveBoolFlags := make(map[string]bool)
	allowedAliasFlags := map[string]bool{
		"--min-free-gb": true,
	}

	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		visit := func(f *pflag.Flag) {
			long := "--" + f.Name
			if f.Value.Type() == "bool" {
				liveBoolFlags[long] = true
				return
			}
			liveNonBoolFlags[long] = true
			if !hooks.IsStewardkitValueFlag(long) {
				t.Errorf("command %q non-bool flag %s is missing from hooks.stewardkitValueFlags", cmd.CommandPath(), long)
			}
			if f.Shorthand != "" {
				t.Errorf("command %q non-bool flag %s defines unexpected shorthand -%s (register shorthand handling in guard parser)", cmd.CommandPath(), long, f.Shorthand)
			}
		}
		cmd.LocalFlags().VisitAll(visit)
		cmd.PersistentFlags().VisitAll(visit)
		for _, ch := range cmd.Commands() {
			if ch.Name() == "help" || ch.Name() == "completion" {
				continue
			}
			walk(ch)
		}
	}
	walk(rootCmd)

	for flag := range liveBoolFlags {
		if liveNonBoolFlags[flag] {
			t.Errorf("flag %q is registered as both bool and non-bool across Cobra subcommands; command-agnostic stewardkitValueFlags cannot safely classify both", flag)
			continue
		}
		if hooks.IsStewardkitValueFlag(flag) {
			t.Errorf("pure-bool flag %s must NOT be registered in hooks.stewardkitValueFlags", flag)
		}
	}
	for _, flag := range hooks.StewardkitValueFlags() {
		if !liveNonBoolFlags[flag] && !allowedAliasFlags[flag] {
			t.Errorf("hooks.stewardkitValueFlags contains stale/unknown flag %s not present on any live Cobra command", flag)
		}
	}
}
