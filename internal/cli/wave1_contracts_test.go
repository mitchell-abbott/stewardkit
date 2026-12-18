package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

var (
	workflowUsesPinnedRE      = regexp.MustCompile(`^([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([0-9a-f]{40})\s+#\s+\S+`)
	workflowRunUnsafeExprRE   = regexp.MustCompile(`\$\{\{[^}]*\b(?:github\.event\.|inputs\.)`)
	workflowPermWriteAllRE    = regexp.MustCompile(`(?i)\bwrite-all\b`)
	workflowTopContentsWrite  = regexp.MustCompile(`^  contents:\s*write\b`)
	workflowJobKeyRE          = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$`)
	workflowStepKeyRE         = regexp.MustCompile(`^      -\s+`)
	workflowBlockScalarHeadRE = regexp.MustCompile(`^(\s*)run:\s*([|>][+-]?[0-9]*)\s*(?:#.*)?$`)
	workflowInlineRunRE       = regexp.MustCompile(`^\s*run:\s*(.+)$`)
	workflowUsesLineRE        = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(.+?)\s*$`)
	workflowWithLineRE        = regexp.MustCompile(`^(\s*)with:\s*(?:#.*)?$`)
	workflowSetupGoRefRE      = regexp.MustCompile(`^actions/setup-go@`)
	workflowCheckoutRefRE     = regexp.MustCompile(`^actions/checkout@`)
)

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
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
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml") {
			wfFiles = append(wfFiles, filepath.Join(wfDir, e.Name()))
		}
	}
	sort.Strings(wfFiles)
	if len(wfFiles) < 6 {
		t.Fatalf("expected at least 6 workflow files under .github/workflows, found %d", len(wfFiles))
	}

	requiredWorkflows := map[string]bool{
		"ci.yml":               false,
		"codeql.yml":           false,
		"pr-target-branch.yml": false,
		"release.yml":          false,
		"sync-nits.yml":        false,
		"sync-release.yml":     false,
	}

	for _, wfPath := range wfFiles {
		base := filepath.Base(wfPath)
		if _, tracked := requiredWorkflows[base]; tracked {
			requiredWorkflows[base] = true
		}

		rawBytes, err := os.ReadFile(wfPath)
		if err != nil {
			t.Fatalf("read %s: %v", base, err)
		}
		text := strings.ReplaceAll(string(rawBytes), "\r\n", "\n")
		lines := strings.Split(text, "\n")

		// 1. Top-level permissions check: must declare least-privilege permissions,
		// never write-all, never top-level contents: write.
		hasTopPermissions := false
		inTopPermissions := false
		for i, line := range lines {
			lineNo := i + 1
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if workflowPermWriteAllRE.MatchString(line) {
				t.Errorf("%s:%d: workflow grants forbidden `write-all` permission", base, lineNo)
			}
			if strings.HasPrefix(line, "permissions:") {
				hasTopPermissions = true
				inTopPermissions = true
				rest := strings.TrimSpace(strings.TrimPrefix(line, "permissions:"))
				if rest == "{}" {
					inTopPermissions = false
				}
				continue
			}
			if inTopPermissions {
				if !strings.HasPrefix(line, " ") {
					inTopPermissions = false
				} else if workflowTopContentsWrite.MatchString(line) {
					t.Errorf("%s:%d: top-level `contents: write` is forbidden; restrict write scopes to individual jobs", base, lineNo)
				}
			}
		}
		if !hasTopPermissions {
			t.Errorf("%s: missing top-level least-privilege `permissions:` block", base)
		}

		// 2. Parse jobs, steps, uses:, with:, timeout-minutes:, and run: blocks.
		type jobInfo struct {
			name           string
			startLine      int
			hasTimeout     bool
			checkoutCount  int
			setupGoSteps   []int
			setupGoNoCache []bool
		}
		var jobs []*jobInfo
		var curJob *jobInfo
		inJobs := false

		// Track step-level context for checkout/setup-go `with:` blocks.
		type stepWatch struct {
			kind                string // "checkout" or "setup-go"
			lineNo              int
			indent              int
			hasPersistFalse     bool
			hasCacheFalse       bool
			hasBaseSHARef       bool
			hasHeadSHARef       bool
			inWithBlock         bool
			withIndent          int
			jobName             string
		}
		var activeWatch *stepWatch
		flushWatch := func() {
			if activeWatch == nil {
				return
			}
			switch activeWatch.kind {
			case "checkout":
				if !activeWatch.hasPersistFalse {
					t.Errorf("%s:%d (job %s): actions/checkout step must set `persist-credentials: false`", base, activeWatch.lineNo, activeWatch.jobName)
				}
				if base == "pr-target-branch.yml" {
					if !activeWatch.hasBaseSHARef {
						t.Errorf("%s:%d (job %s): pr-target-branch.yml must explicitly check out `base.sha`", base, activeWatch.lineNo, activeWatch.jobName)
					}
					if activeWatch.hasHeadSHARef {
						t.Errorf("%s:%d (job %s): pr-target-branch.yml must NEVER check out `head.sha`", base, activeWatch.lineNo, activeWatch.jobName)
					}
				}
			case "setup-go":
				if base == "release.yml" && (activeWatch.jobName == "publish-github-release" || activeWatch.jobName == "update-homebrew") {
					if !activeWatch.hasCacheFalse {
						t.Errorf("%s:%d (job %s): privileged release job actions/setup-go must set `cache: false`", base, activeWatch.lineNo, activeWatch.jobName)
					}
				}
			}
			activeWatch = nil
		}

		inRunBlock := false
		runBlockIndent := 0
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
						t.Errorf("%s:%d: direct `${{ github.event.* }}` or `${{ inputs.* }}` interpolation inside `run:` block is forbidden; bind via `env:`", base, lineNo)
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
				curJob = nil
				continue
			}

			if inJobs {
				if m := workflowJobKeyRE.FindStringSubmatch(line); len(m) == 2 {
					flushWatch()
					curJob = &jobInfo{name: m[1], startLine: lineNo}
					jobs = append(jobs, curJob)
					continue
				}
				if curJob != nil {
					if strings.HasPrefix(line, "    timeout-minutes:") {
						curJob.hasTimeout = true
					}
					if workflowStepKeyRE.MatchString(line) {
						flushWatch()
					}
				}
			}

			// Inspect active step's `with:` block properties.
			if activeWatch != nil {
				ind := leadingSpaces(line)
				if ind <= activeWatch.indent && !strings.HasPrefix(trimmed, "-") {
					// Still inside same step mapping if at same indent as `uses:` (or flush on new step).
					if activeWatch.inWithBlock && ind <= activeWatch.withIndent {
						activeWatch.inWithBlock = false
					}
				}
				if m := workflowWithLineRE.FindStringSubmatch(line); len(m) == 2 {
					activeWatch.inWithBlock = true
					activeWatch.withIndent = len(m[1])
					continue
				}
				if activeWatch.inWithBlock {
					if ind <= activeWatch.withIndent {
						activeWatch.inWithBlock = false
					} else {
						switch {
						case trimmed == "persist-credentials: false":
							activeWatch.hasPersistFalse = true
						case trimmed == "cache: false":
							activeWatch.hasCacheFalse = true
						case strings.HasPrefix(trimmed, "ref:"):
							if strings.Contains(trimmed, "base.sha") {
								activeWatch.hasBaseSHARef = true
							}
							if strings.Contains(trimmed, "head.sha") {
								activeWatch.hasHeadSHARef = true
							}
						}
					}
				}
			}

			// Check `uses:` SHA pinning and checkout / setup-go contracts.
			if m := workflowUsesLineRE.FindStringSubmatch(line); len(m) == 2 {
				usesVal := strings.TrimSpace(m[1])
				if !workflowUsesPinnedRE.MatchString(usesVal) {
					t.Errorf("%s:%d: `uses: %s` must be pinned to a 40-hex commit SHA with a version comment (`@<40-hex> # v...`)", base, lineNo, usesVal)
				}
				jobName := ""
				if curJob != nil {
					jobName = curJob.name
				}
				if workflowCheckoutRefRE.MatchString(usesVal) {
					if usesVal != scaffoldci.PinnedCheckoutAction {
						t.Errorf("%s:%d: actions/checkout reference %q does not match scaffoldci.PinnedCheckoutAction (%q)", base, lineNo, usesVal, scaffoldci.PinnedCheckoutAction)
					}
					flushWatch()
					activeWatch = &stepWatch{
						kind:    "checkout",
						lineNo:  lineNo,
						indent:  leadingSpaces(line),
						jobName: jobName,
					}
					if curJob != nil {
						curJob.checkoutCount++
					}
				} else if workflowSetupGoRefRE.MatchString(usesVal) {
					flushWatch()
					activeWatch = &stepWatch{
						kind:    "setup-go",
						lineNo:  lineNo,
						indent:  leadingSpaces(line),
						jobName: jobName,
					}
				}
				continue
			}

			// Check multiline and single-line `run:` blocks for direct event/inputs interpolation.
			if m := workflowBlockScalarHeadRE.FindStringSubmatch(line); len(m) == 3 {
				inRunBlock = true
				runBlockIndent = len(m[1])
				continue
			}
			if m := workflowInlineRunRE.FindStringSubmatch(line); len(m) == 2 {
				if workflowRunUnsafeExprRE.MatchString(m[1]) {
					t.Errorf("%s:%d: direct `${{ github.event.* }}` or `${{ inputs.* }}` interpolation inside inline `run:` is forbidden; bind via `env:`", base, lineNo)
				}
			}
		}
		flushWatch()

		if len(jobs) == 0 {
			t.Errorf("%s: expected at least one job under `jobs:`", base)
		}
		for _, job := range jobs {
			if !job.hasTimeout {
				t.Errorf("%s:%d (job %s): missing `timeout-minutes:`", base, job.startLine, job.name)
			}
		}
		if base == "pr-target-branch.yml" {
			totalCheckouts := 0
			for _, job := range jobs {
				totalCheckouts += job.checkoutCount
			}
			if totalCheckouts == 0 {
				t.Errorf("pr-target-branch.yml: expected an actions/checkout step verifying base.sha")
			}
		}
	}

	for name, seen := range requiredWorkflows {
		if !seen {
			t.Errorf("expected required workflow .github/workflows/%s to exist", name)
		}
	}
}

// TestGoModMinimalDependencyContract enforces StewardKit's locked v1.0.0
// dependency surface: only `github.com/pelletier/go-toml/v2` and
// `github.com/spf13/cobra` may appear as direct `require` entries in `go.mod`.
func TestGoModMinimalDependencyContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}

	allowedDirect := map[string]bool{
		"github.com/pelletier/go-toml/v2": true,
		"github.com/spf13/cobra":          true,
	}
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
					t.Errorf("go.mod:%d: unexpected direct dependency %q (allowed direct dependencies: github.com/pelletier/go-toml/v2, github.com/spf13/cobra)", lineNo, modPath)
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
					t.Errorf("go.mod:%d: unexpected direct dependency %q (allowed direct dependencies: github.com/pelletier/go-toml/v2, github.com/spf13/cobra)", lineNo, modPath)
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
	// Not parallel: isolates process home/XDG/STEWARDKIT_ROOT env vars so
	// operational-error invocations never touch real host config or cache.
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
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("APPDATA", xdgCfg)
	t.Setenv("LOCALAPPDATA", localData)
	t.Setenv("XDG_CACHE_HOME", xdgCache)
	t.Setenv("XDG_STATE_HOME", xdgState)
	t.Setenv("STEWARDKIT_ROOT", "")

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
	// Broken .stewardkit.toml triggers deterministic config operational error on
	// every repo-scoped subcommand (including ones that default to Global Mode).
	brokenRepo := filepath.Join(workTmp, "broken-toml-repo")
	if err := os.MkdirAll(brokenRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenRepo, ".stewardkit.toml"), []byte("[stewardkit]\nprofile = \"not-a-real-profile\"\n"), 0o644); err != nil {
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
		"scaffold-ci":          {"--json", emptyNonGitDir},
		"sync":                 {"--json", brokenRepo},
		"uninstall-repo":       {"--json", missingRepo},
		"check-tests":          {"--json", brokenRepo},
		"check-bar":            {"--json", brokenRepo},
		"nits add":             {"--category", "bad/cat", "--location", "a.go:1", "--note", "x", "--json", brokenRepo},
		"nits archive":         {"--json", brokenRepo},
		"nits list":            {"--json", brokenRepo},
		"nits sync-github":     {"--json", brokenRepo},
		"findings record":      {"--id", "F1", "--status", "open", "--summary", "t", "--json", brokenRepo},
		"findings drop":        {"--id", "F1", "--reason", "r", "--json", brokenRepo},
		"findings complete":    {"--summary", "done", "--json", brokenRepo},
		"findings archive":     {"--json", brokenRepo},
		"findings list":        {"--json", brokenRepo},
		"doctor":               {"--kit-root", badNULPath, "--json", emptyNonGitDir},
		"sweep-prep":           {"--json", brokenRepo},
		"skills list":          {"--json", brokenRepo},
		"skills match":         {"--repo", brokenRepo, "--json", "backend"},
		"skills tailor-brief":  {"--domain", "backend", "--repo", brokenRepo, "--json"},
		"skills validate":      {"--domain", "backend", "--repo", brokenRepo, "--json", missingSkillFile},
		"skills promote":       {"--repo", brokenRepo, "--json", "backend"},
		"skills sync-metadata": {"--json", brokenRepo},
		"skills cache list":    {"--repo", brokenRepo, "--json"},
		"skills cache prune":   {"--repo", brokenRepo, "--json"},
		"skills cache clear":   {"--repo", brokenRepo, "--json"},
		"check-delivery":       {"--json", brokenRepo},
		"cleanup":              {"--json", brokenRepo},
	}

	checkedInvalidFlag := 0
	checkedJSONErrors := 0

	for _, cmd := range leafCmds {
		fullPath := strings.TrimSpace(strings.TrimPrefix(cmd.CommandPath(), "stewardkit"))
		cmdTokens := strings.Fields(fullPath)
		if len(cmdTokens) == 0 {
			continue
		}

		// 1. Every subcommand MUST return exit code 2 for an unknown flag.
		t.Run("invalid_flag/"+strings.ReplaceAll(fullPath, " ", "_"), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := append(append([]string(nil), cmdTokens...), "--definitely-invalid-contract-flag")
			code := cli.NewApp(&out, &errBuf).Execute(args)
			if code != 2 {
				t.Errorf("%q with unknown flag returned exit %d, want 2 (stdout=%q stderr=%q)", fullPath, code, out.String(), errBuf.String())
			}
		})
		checkedInvalidFlag++

		// 2. Every subcommand that defines `--json` MUST return exit code 1 with a
		// single-line JSON error envelope `{"ok":false,"error":"..."}` on operational error.
		if cmd.Flags().Lookup("json") == nil && cmd.InheritedFlags().Lookup("json") == nil {
			continue
		}
		extraArgs, mapped := jsonOpErrArgs[fullPath]
		if !mapped {
			// Default fallback for any newly added --json subcommand: force broken repo.
			extraArgs = []string{"--json", missingRepo}
		}
		t.Run("json_op_error/"+strings.ReplaceAll(fullPath, " ", "_"), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := append(append([]string(nil), cmdTokens...), extraArgs...)
			code := cli.NewApp(&out, &errBuf).Execute(args)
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
// over the repository's committed `.stewardkit/specialists` store without any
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
		HomeDir:  tempHome,
		Env:      map[string]string{},
	})
	if err != nil {
		t.Fatalf("ValidateTailoredStoreBatch(repo) returned error: %v", err)
	}
	if report.CheckedCount == 0 {
		t.Fatalf("expected committed specialists under .stewardkit/specialists, got CheckedCount=0")
	}
	if !report.OK {
		raw, _ := report.MarshalJSON()
		t.Fatalf("committed repo specialists failed batch validation (failed=%d): %s", report.FailedCount, string(raw))
	}
}

// TestTestHygieneASTContract AST-walks every `*_test.go` file across the
// repository to enforce deterministic, race-free test hygiene:
//   - No test function (or enclosing test + subtest) may combine `t.Parallel()`
//     with `t.Setenv()` or `os.Chdir()`.
//   - No `time.Sleep` in unit tests outside an explicitly allowlisted set of
//     real subprocess process-group kill-timeout tests.
func TestTestHygieneASTContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)

	// Explicitly allowlisted real subprocess kill-timeout verification tests ONLY.
	allowedTimeSleep := map[string]bool{
		"internal/delivery/delivery_test.go:TestResolveGhExecutableWithBlocked_MonorepoSubdirAndCheckDelivery": true,
		"internal/gitutil/gitutil_test.go:TestRunGitTimeoutAndWaitDelay":                                       true,
		"internal/nits/nits_test.go:TestDefaultGhRunnerAllowlistSafeResolutionAndGitEnv":                       true,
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
									}
								}
							}
							switch sel.Sel.Name {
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
					mutKind = "os.Chdir"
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
	files := collectNonTestGoFiles(t,
		filepath.Join(root, "cmd"),
		filepath.Join(root, "internal"),
		filepath.Join(root, "tools"),
	)
	if len(files) == 0 {
		t.Fatal("no non-test Go files found under cmd/, internal/, tools/")
	}

	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		relFile := relSlashPath(root, file)
		ast.Inspect(parsed, func(n ast.Node) bool {
			bl, ok := n.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(bl.Value)
			if err != nil {
				return true
			}
			if strings.Contains(val, "/Users/") || strings.Contains(val, `C:\Users\`) || strings.Contains(val, `c:\Users\`) {
				pos := fset.Position(bl.Pos())
				t.Errorf(
					"%s:%d: hardcoded machine-specific path literal %q is forbidden in non-test Go source",
					relFile, pos.Line, val,
				)
			}
			return true
		})
	}
}
