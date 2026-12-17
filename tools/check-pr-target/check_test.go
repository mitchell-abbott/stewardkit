package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestIsNonReleasablePathClassification(t *testing.T) {
	nonReleasableCases := []string{
		".github/workflows/ci.yml",
		".github/workflows/release.yml",
		".github/dependabot.yml",
		".github/ISSUE_TEMPLATE/bug_report.yml",
		".github/ISSUE_TEMPLATE/feature_request.yml",
		".github/ISSUE_TEMPLATE/config.yml",
		".github/PULL_REQUEST_TEMPLATE.md",
		"tools/check-pr-target/check.go",
		"tools/bump-version/bump.go",
		"tools/render-manifests/manifests.go",
		"scripts/bump_version.py",
		"scripts/check_pr_target.py",
		"docs/nits/dx.md",
		"docs/nits/archive/dx.md",
		"docs/findings.md",
		"docs/findings/feat-rolling-release.md",
		"CONTRIBUTING.md",
		"SECURITY.md",
		"CODE_OF_CONDUCT.md",
		"ACCESSIBILITY.md",
		"LICENSE",
		".gitignore",
		".gitattributes",
		`.\tools\bump-version\bump.go`,
		`.\scripts\bump_version.py`,
		"/docs/nits/cli.md",
		"./.github/workflows/ci.yml",
		"tools/..foo",
		"tools/foo..",
	}
	for _, p := range nonReleasableCases {
		if !IsNonReleasablePath(p) {
			t.Errorf("expected non-releasable path %q, got releasable", p)
		}
	}

	releasableCases := []string{
		"README.md",
		"cmd/stewardkit/main.go",
		"internal/cli/root.go",
		"internal/version/version.go",
		"embed.go",
		"embed_test.go",
		"go.mod",
		"go.sum",
		"install.sh",
		"install.ps1",
		"skills/steward-sweep/SKILL.md",
		"rules/AGENTS.md",
		"plugin.json",
		".claude-plugin/plugin.json",
		".claude-plugin/marketplace.json",
		".pre-commit-hooks.yaml",
		".stewardkit.toml",
		"docs/intent.md",
		"docs/how-it-works.md",
		"docs/configuration.md",
		"docs/tests.md",
		"docs/tests/cli.md",
		"CHANGELOG.md",
		"AGENTS.md",
		"CLAUDE.md",
		"GEMINI.md",
		".github/copilot-instructions.md",
		".github/instructions/stewardkit.instructions.md",
		".github/./copilot-instructions.md",
		".github/./instructions/stewardkit.instructions.md",
		".github/copilot-instructions.md/",
		".",
		"",
		"brand_new_top_level.txt",
		"docs/findings_extra.md",
		"subdir/CONTRIBUTING.md",
		"subdir/CODE_OF_CONDUCT.md",
		"subdir/ACCESSIBILITY.md",
		".github/../cmd/stewardkit/main.go",
		"tools/../internal/cli/root.go",
		"..",
		"../tools/a.go",
		"tools/..",
	}
	for _, p := range releasableCases {
		if IsNonReleasablePath(p) {
			t.Errorf("expected releasable path %q, got non-releasable", p)
		}
	}
}

func TestMainUnconditionallyBlocksSameRepoReleaseNextAndForkSpoofing(t *testing.T) {
	// Same-repo release/next -> main (case-insensitive trimmed repos) is unconditionally blocked,
	// even with allow-main or hotfix override labels.
	overrideSets := [][]string{
		nil,
		{"allow-main"},
		{"hotfix"},
		{"Allow-Main", "HOTFIX"},
	}
	for _, labels := range overrideSets {
		blocked := EvaluatePRTarget(EvalRequest{
			BaseRef:  "main",
			HeadRef:  "release/next",
			BaseRepo: "  mitchell-abbott/stewardkit  ",
			HeadRepo: " Mitchell-Abbott/StewardKit ",
			Labels:   labels,
			Files:    []string{"cmd/stewardkit/main.go", "CHANGELOG.md"},
		})
		if blocked.OK {
			t.Fatalf("expected same-repo release/next -> main to be blocked with labels %v", labels)
		}
		if !strings.Contains(blocked.Reason, "preview-only") {
			t.Errorf("expected 'preview-only' in reason, got %q", blocked.Reason)
		}
		joinedRem := strings.Join(blocked.Remediation, " ")
		if !strings.Contains(joinedRem, "compare/main...release/next") {
			t.Errorf("expected compare/main...release/next in remediation, got %q", joinedRem)
		}
		if !strings.Contains(joinedRem, ".github/workflows/release.yml") {
			t.Errorf("expected .github/workflows/release.yml in remediation, got %q", joinedRem)
		}
	}

	// Same-repo release/next -> main is still blocked with zero releasable files or empty file lists.
	for _, files := range [][]string{{}, {".github/workflows/ci.yml"}} {
		blockedEmpty := EvaluatePRTarget(EvalRequest{
			BaseRef:  "main",
			HeadRef:  "release/next",
			BaseRepo: "mitchell-abbott/stewardkit",
			HeadRepo: "Mitchell-Abbott/StewardKit",
			Files:    files,
		})
		if blockedEmpty.OK {
			t.Fatalf("expected same-repo release/next -> main with files %v to be blocked", files)
		}
		if !strings.Contains(blockedEmpty.Reason, "preview-only") {
			t.Errorf("expected 'preview-only' in reason, got %q", blockedEmpty.Reason)
		}
	}

	// Leading/trailing whitespace around base_ref / head_ref is trimmed (case-sensitivity preserved).
	trimmedBlocked := EvaluatePRTarget(EvalRequest{
		BaseRef:  "  main  ",
		HeadRef:  "  release/next  ",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    nil,
	})
	if trimmedBlocked.OK {
		t.Fatal("expected trimmed release/next -> main to be blocked")
	}
	if trimmedBlocked.BaseRef != "main" || trimmedBlocked.HeadRef != "release/next" {
		t.Errorf("unexpected trimmed refs: base=%q head=%q", trimmedBlocked.BaseRef, trimmedBlocked.HeadRef)
	}

	caseSensitiveBranch := EvaluatePRTarget(EvalRequest{
		BaseRef:  "  main  ",
		HeadRef:  "  Release/Next  ",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{".github/workflows/ci.yml"},
	})
	if !caseSensitiveBranch.OK {
		t.Fatalf("expected case-sensitive Release/Next with non-releasable file to pass, got %+v", caseSensitiveBranch)
	}
	if caseSensitiveBranch.BaseRef != "main" || caseSensitiveBranch.HeadRef != "Release/Next" {
		t.Errorf("unexpected refs: base=%q head=%q", caseSensitiveBranch.BaseRef, caseSensitiveBranch.HeadRef)
	}

	// Fork spoofing head_ref == release/next remains blocked on releasable files.
	forkRes := EvaluatePRTarget(EvalRequest{
		BaseRef:  "main",
		HeadRef:  "release/next",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "attacker/stewardkit",
		Files:    []string{"cmd/stewardkit/main.go"},
	})
	if forkRes.OK {
		t.Fatal("expected fork spoofing release/next with releasable file to be blocked")
	}
	if !reflect.DeepEqual(forkRes.ReleasableFiles, []string{"cmd/stewardkit/main.go"}) {
		t.Errorf("unexpected releasable files: %v", forkRes.ReleasableFiles)
	}

	// Deleted fork (empty or whitespace-only head_repo/base_repo) remains blocked on releasable files.
	deletedForkCases := [][2]string{
		{"mitchell-abbott/stewardkit", ""},
		{"mitchell-abbott/stewardkit", "   "},
		{"   ", "   "},
	}
	for _, tc := range deletedForkCases {
		deletedRes := EvaluatePRTarget(EvalRequest{
			BaseRef:  "main",
			HeadRef:  "release/next",
			BaseRepo: tc[0],
			HeadRepo: tc[1],
			Files:    []string{"cmd/stewardkit/main.go"},
		})
		if deletedRes.OK {
			t.Errorf("expected deleted fork (%q, %q) to be blocked", tc[0], tc[1])
		}
	}
}

func TestMainBlocksReleasableFilesIncludingReadmeWithoutOverride(t *testing.T) {
	blockedReadme := EvaluatePRTarget(EvalRequest{
		BaseRef:  "main",
		HeadRef:  "docs/update-readme",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{"README.md", "tools/bump-version/bump.go"},
	})
	if blockedReadme.OK {
		t.Fatal("expected README.md targeting main without override to be blocked")
	}
	if !reflect.DeepEqual(blockedReadme.ReleasableFiles, []string{"README.md"}) {
		t.Errorf("unexpected releasable files: %v", blockedReadme.ReleasableFiles)
	}
	if !reflect.DeepEqual(blockedReadme.NonReleasableFiles, []string{"tools/bump-version/bump.go"}) {
		t.Errorf("unexpected non-releasable files: %v", blockedReadme.NonReleasableFiles)
	}
	joinedRem := strings.Join(blockedReadme.Remediation, " ")
	for _, needle := range []string{"release/next", "allow-main", "hotfix"} {
		if !strings.Contains(joinedRem, needle) {
			t.Errorf("expected %q in remediation, got %q", needle, joinedRem)
		}
	}

	allowedMaint := EvaluatePRTarget(EvalRequest{
		BaseRef:  "main",
		HeadRef:  "chore/ci-tweak",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{".github/workflows/ci.yml", "tools/check-pr-target/check.go", "docs/nits/dx.md"},
	})
	if !allowedMaint.OK {
		t.Fatalf("expected maintenance-only PR to main to pass, got %+v", allowedMaint)
	}
	if len(allowedMaint.ReleasableFiles) != 0 {
		t.Errorf("expected zero releasable files, got %v", allowedMaint.ReleasableFiles)
	}
}

func TestMainAllowsOverrideLabelsCaseInsensitively(t *testing.T) {
	cases := []string{
		`["allow-main"]`,
		`["HOTFIX"]`,
		`[{"name": "Allow-Main"}]`,
	}
	for _, labelsJSON := range cases {
		var stdout, stderr bytes.Buffer
		rc := run([]string{
			"--base-ref", "main",
			"--head-ref", "fix/urgent",
			"--base-repo", "mitchell-abbott/stewardkit",
			"--head-repo", "mitchell-abbott/stewardkit",
			"--labels-json", labelsJSON,
			"--file", "README.md",
			"--json",
		}, &stdout, &stderr)
		if rc != 0 {
			t.Fatalf("expected rc=0 for labels %s, got %d (stderr=%s)", labelsJSON, rc, stderr.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("invalid json output: %v", err)
		}
		if okVal, _ := payload["ok"].(bool); !okVal {
			t.Errorf("expected ok=true for labels %s, got %v", labelsJSON, payload)
		}
	}
}

func TestReleaseNextRequiresReleasableFileOrOverrideOrEmpty(t *testing.T) {
	// Mixed releasable + non-releasable passes on release/next.
	mixed := EvaluatePRTarget(EvalRequest{
		BaseRef:  "release/next",
		HeadRef:  "feat/new-cmd",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{"internal/cli/root.go", ".github/workflows/ci.yml"},
	})
	if !mixed.OK {
		t.Fatalf("expected mixed PR on release/next to pass, got %+v", mixed)
	}

	// Zero files passes on release/next.
	empty := EvaluatePRTarget(EvalRequest{
		BaseRef:  "release/next",
		HeadRef:  "feat/empty",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    nil,
	})
	if !empty.OK {
		t.Fatalf("expected empty PR on release/next to pass, got %+v", empty)
	}

	// Only non-releasable files fails on release/next.
	nonRelOnly := EvaluatePRTarget(EvalRequest{
		BaseRef:  "release/next",
		HeadRef:  "chore/ci-only",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{".github/workflows/ci.yml", "CONTRIBUTING.md"},
	})
	if nonRelOnly.OK {
		t.Fatal("expected non-releasable-only PR on release/next to fail")
	}
	if !reflect.DeepEqual(nonRelOnly.NonReleasableFiles, []string{".github/workflows/ci.yml", "CONTRIBUTING.md"}) {
		t.Errorf("unexpected non-releasable files: %v", nonRelOnly.NonReleasableFiles)
	}
	joinedRem := strings.Join(nonRelOnly.Remediation, " ")
	for _, needle := range []string{"main", "sync-release.yml", "rebases 'release/next' onto 'main'", "allow-release"} {
		if !strings.Contains(joinedRem, needle) {
			t.Errorf("expected %q in remediation, got %q", needle, joinedRem)
		}
	}

	// allow-release override passes case-insensitively.
	overridden := EvaluatePRTarget(EvalRequest{
		BaseRef:  "release/next",
		HeadRef:  "chore/ci-only",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Labels:   []string{"Allow-Release"},
		Files:    []string{".github/workflows/ci.yml"},
	})
	if !overridden.OK {
		t.Fatalf("expected allow-release override to pass, got %+v", overridden)
	}
}

func TestCopilotInstructionsReleasableWhileWorkflowsNonReleasable(t *testing.T) {
	for _, copilotPath := range []string{
		".github/copilot-instructions.md",
		".github/instructions/stewardkit.instructions.md",
	} {
		toMain := EvaluatePRTarget(EvalRequest{
			BaseRef:  "main",
			HeadRef:  "feat/copilot-shim",
			BaseRepo: "mitchell-abbott/stewardkit",
			HeadRepo: "mitchell-abbott/stewardkit",
			Files:    []string{copilotPath},
		})
		if toMain.OK {
			t.Errorf("expected %s targeting main to be blocked", copilotPath)
		}
		if !reflect.DeepEqual(toMain.ReleasableFiles, []string{copilotPath}) {
			t.Errorf("unexpected releasable files for %s: %v", copilotPath, toMain.ReleasableFiles)
		}

		toRelease := EvaluatePRTarget(EvalRequest{
			BaseRef:  "release/next",
			HeadRef:  "feat/copilot-shim",
			BaseRepo: "mitchell-abbott/stewardkit",
			HeadRepo: "mitchell-abbott/stewardkit",
			Files:    []string{copilotPath},
		})
		if !toRelease.OK {
			t.Errorf("expected %s targeting release/next to pass", copilotPath)
		}
	}

	wfToMain := EvaluatePRTarget(EvalRequest{
		BaseRef:  "main",
		HeadRef:  "chore/wf",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{".github/workflows/ci.yml"},
	})
	if !wfToMain.OK {
		t.Errorf("expected workflow targeting main to pass")
	}

	wfToRelease := EvaluatePRTarget(EvalRequest{
		BaseRef:  "release/next",
		HeadRef:  "chore/wf",
		BaseRepo: "mitchell-abbott/stewardkit",
		HeadRepo: "mitchell-abbott/stewardkit",
		Files:    []string{".github/workflows/ci.yml"},
	})
	if wfToRelease.OK {
		t.Errorf("expected workflow targeting release/next to be blocked")
	}
}

func TestRenamedReleasablePreviousFilenameCaught(t *testing.T) {
	tmpDir := t.TempDir()
	filesJSON := filepath.Join(tmpDir, "pr_files.json")
	content := `[{"filename": "tools/moved_helper.go", "previous_filename": "internal/cli/moved_helper.go"}]`
	if err := os.WriteFile(filesJSON, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := run([]string{
		"--base-ref", "main",
		"--head-ref", "refactor/move-helper",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--head-repo", "mitchell-abbott/stewardkit",
		"--files-json-file", filesJSON,
		"--json",
	}, &stdout, &stderr)
	if rc != 1 {
		t.Fatalf("expected rc=1, got %d", rc)
	}
	var payload TargetCheckResult
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if payload.OK {
		t.Fatal("expected ok=false when renaming releasable file into tools/")
	}
	if !reflect.DeepEqual(payload.ReleasableFiles, []string{"internal/cli/moved_helper.go"}) {
		t.Errorf("unexpected releasable_files: %v", payload.ReleasableFiles)
	}
	if !reflect.DeepEqual(payload.NonReleasableFiles, []string{"tools/moved_helper.go"}) {
		t.Errorf("unexpected non_releasable_files: %v", payload.NonReleasableFiles)
	}
}

func TestFilesJSONFileSupportsStringsObjectsAndPaginatedSlurp(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Plain string array + exact JSON schema keys check + non-null empty arrays.
	strFile := filepath.Join(tmpDir, "strings.json")
	if err := os.WriteFile(strFile, []byte(`["tools/bump-version/bump.go"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout1, stderr1 bytes.Buffer
	rc1 := run([]string{
		"--base-ref", "main",
		"--head-ref", "chore/tools",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--files-json-file", strFile,
		"--json",
	}, &stdout1, &stderr1)
	if rc1 != 0 {
		t.Fatalf("expected rc=0, got %d (stderr=%s)", rc1, stderr1.String())
	}
	var rawMap map[string]any
	if err := json.Unmarshal(stdout1.Bytes(), &rawMap); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	expectedKeys := []string{"base_ref", "head_ref", "non_releasable_files", "ok", "reason", "releasable_files", "remediation"}
	if len(rawMap) != len(expectedKeys) {
		t.Fatalf("expected %d keys, got %d: %v", len(expectedKeys), len(rawMap), rawMap)
	}
	for _, k := range expectedKeys {
		if _, ok := rawMap[k]; !ok {
			t.Errorf("missing expected key %q in output %v", k, rawMap)
		}
	}
	if _, isSlice := rawMap["releasable_files"].([]any); !isSlice {
		t.Errorf("expected releasable_files to be JSON array [], got %T", rawMap["releasable_files"])
	}
	if _, isSlice := rawMap["remediation"].([]any); !isSlice {
		t.Errorf("expected remediation to be JSON array [], got %T", rawMap["remediation"])
	}

	// 2. Paginated `gh api --paginate --slurp` nested arrays + repeatable --file.
	slurpFile := filepath.Join(tmpDir, "slurp.json")
	slurpJSON := `[[{"filename": ".github/workflows/ci.yml"}], [{"filename": "brand_new_unknown_file.xyz"}]]`
	if err := os.WriteFile(slurpFile, []byte(slurpJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout2, stderr2 bytes.Buffer
	rc2 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/new",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--files-json-file", slurpFile,
		"--file", "docs/nits/dx.md",
		"--json",
	}, &stdout2, &stderr2)
	if rc2 != 1 {
		t.Fatalf("expected rc=1, got %d", rc2)
	}
	var res2 TargetCheckResult
	if err := json.Unmarshal(stdout2.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if res2.OK {
		t.Fatal("expected ok=false")
	}
	if !reflect.DeepEqual(res2.ReleasableFiles, []string{"brand_new_unknown_file.xyz"}) {
		t.Errorf("unexpected releasable files: %v", res2.ReleasableFiles)
	}
	if !reflect.DeepEqual(res2.NonReleasableFiles, []string{".github/workflows/ci.yml", "docs/nits/dx.md"}) {
		t.Errorf("unexpected non-releasable files: %v", res2.NonReleasableFiles)
	}
}

func TestNonGuardedBaseBranchAlwaysPasses(t *testing.T) {
	for _, files := range [][]string{{"cmd/stewardkit/main.go"}, {".github/workflows/ci.yml"}} {
		res := EvaluatePRTarget(EvalRequest{
			BaseRef:  "feat/epic-branch",
			HeadRef:  "feat/subtask",
			BaseRepo: "mitchell-abbott/stewardkit",
			HeadRepo: "mitchell-abbott/stewardkit",
			Files:    files,
		})
		if !res.OK {
			t.Errorf("expected non-guarded branch to pass for files %v", files)
		}
	}
}

func TestInvalidCLIAndJSONInputsExitCleanly(t *testing.T) {
	tmpDir := t.TempDir()

	// Invalid --labels-json
	var out1, err1 bytes.Buffer
	rc1 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/x",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--labels-json", "{not-an-array}",
		"--json",
	}, &out1, &err1)
	if rc1 != 1 {
		t.Fatalf("expected rc=1 for invalid labels json, got %d", rc1)
	}
	var p1 map[string]any
	if err := json.Unmarshal(out1.Bytes(), &p1); err != nil || p1["ok"] != false {
		t.Errorf("expected ok=false JSON error, got %q (err=%v)", out1.String(), err)
	}

	// Non-array --labels-json
	if _, err := ParseLabelsJSON(`{"name": "allow-main"}`); err == nil {
		t.Error("expected error for object --labels-json")
	}
	if _, err := ParseLabelsJSON(`[123]`); err == nil {
		t.Error("expected error for numeric label entry")
	}
	if _, err := ParseLabelsJSON(`[{"name": 42}]`); err == nil {
		t.Error("expected error for non-string label name")
	}

	// Missing --files-json-file
	var out2, err2 bytes.Buffer
	rc2 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/x",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--files-json-file", filepath.Join(tmpDir, "does_not_exist.json"),
		"--json",
	}, &out2, &err2)
	if rc2 != 1 {
		t.Fatalf("expected rc=1 for missing files-json-file, got %d", rc2)
	}
	var p2 map[string]any
	if err := json.Unmarshal(out2.Bytes(), &p2); err != nil || p2["ok"] != false {
		t.Errorf("expected ok=false JSON error, got %q", out2.String())
	}

	// Malformed JSON in --files-json-file
	badFile := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(badFile, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out3, err3 bytes.Buffer
	rc3 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/x",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--files-json-file", badFile,
		"--json",
	}, &out3, &err3)
	if rc3 != 1 {
		t.Fatalf("expected rc=1 for malformed JSON file, got %d", rc3)
	}
	var p3 map[string]any
	if err := json.Unmarshal(out3.Bytes(), &p3); err != nil || p3["ok"] != false {
		t.Errorf("expected ok=false JSON error, got %q", out3.String())
	}

	// Invalid PR file object variants
	badPayloads := []string{
		`{"filename": "a.go"}`,
		`[{}]`,
		`[{"filename": ""}]`,
		`[{"filename": "a.go", "previous_filename": 123}]`,
		`[42]`,
	}
	for _, raw := range badPayloads {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("unexpected unmarshal failure on %s: %v", raw, err)
		}
		if _, err := ExtractPathsFromFilesPayload(parsed); err == nil {
			t.Errorf("expected ExtractPathsFromFilesPayload error for %s", raw)
		}
	}

	// Missing required flag
	var out4, err4 bytes.Buffer
	rc4 := run([]string{"--base-ref", "main", "--head-ref", "feat/x"}, &out4, &err4)
	if rc4 != 1 || !strings.Contains(err4.String(), "--base-repo") {
		t.Errorf("expected rc=1 mentioning --base-repo, got rc=%d err=%q", rc4, err4.String())
	}

	// Unexpected positional arg
	var out5, err5 bytes.Buffer
	rc5 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/x",
		"--base-repo", "mitchell-abbott/stewardkit",
		"extra-arg",
	}, &out5, &err5)
	if rc5 != 1 {
		t.Errorf("expected rc=1 for positional arg, got %d", rc5)
	}

	// Human-readable output on blocked PR writes to stderr with remediation
	var out6, err6 bytes.Buffer
	rc6 := run([]string{
		"--base-ref", "main",
		"--head-ref", "feat/x",
		"--base-repo", "mitchell-abbott/stewardkit",
		"--file", "cmd/stewardkit/main.go",
	}, &out6, &err6)
	if rc6 != 1 || out6.Len() != 0 {
		t.Errorf("expected rc=1 and empty stdout, got rc=%d stdout=%q", rc6, out6.String())
	}
	if !strings.Contains(err6.String(), "Releasable files:") || !strings.Contains(err6.String(), "How to fix:") {
		t.Errorf("expected human remediation on stderr, got %q", err6.String())
	}

	// Symlinked --files-json-file is rejected on Unix
	if runtime.GOOS != "windows" {
		target := filepath.Join(tmpDir, "real.json")
		if err := os.WriteFile(target, []byte(`["tools/a.go"]`), 0o644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmpDir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFilesJSONFile(link); err == nil {
			t.Error("expected symlinked --files-json-file to be rejected")
		}
	}
}
