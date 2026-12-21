package scaffoldci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/version"
)

var (
	pinnedSHAUsesRE   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}(?:\s+#.*)?$`)
	forbiddenLegacyRE = regexp.MustCompile(`(?i)\b(uv|uvx|setup-uv|python|python3|pip|pip3)\b`)
)

func mustWriteProjectConfig(t *testing.T, repoRoot string, cfg *config.Config) {
	t.Helper()
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", repoRoot, err)
	}
	if _, err := config.WriteConfig(repoRoot, cfg, false); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func mustDefaultConfigForProfile(t *testing.T, profile string) *config.Config {
	t.Helper()
	cfg, err := config.DefaultConfigForProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func assertWorkflowMatchesLines(t *testing.T, label, got string, wantLines []string) {
	t.Helper()
	want := strings.Join(wantLines, "\n") + "\n"
	if got != want {
		t.Fatalf("%s mismatch:\ngot:\n%s\nwant:\n%s", label, got, want)
	}
}

func extractUsesValues(wf string) []string {
	var vals []string
	for _, line := range strings.Split(wf, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "uses:") {
			vals = append(vals, strings.TrimSpace(strings.TrimPrefix(trimmed, "uses:")))
		}
	}
	return vals
}

type runBlock struct {
	multiline bool
	script    string
}

var runLineRE = regexp.MustCompile(`^(\s*)run:\s*(.*)$`)

func extractRunBlocks(wf string) []runBlock {
	var blocks []runBlock
	lines := strings.Split(wf, "\n")
	for i := 0; i < len(lines); {
		m := runLineRE.FindStringSubmatch(lines[i])
		if m == nil {
			i++
			continue
		}
		baseIndent := len(m[1])
		rest := strings.TrimSpace(m[2])
		if rest == "|" || rest == "|-" || rest == "|+" {
			i++
			var body []string
			bodyIndent := -1
			for i < len(lines) {
				nxt := lines[i]
				if strings.TrimSpace(nxt) == "" {
					body = append(body, "")
					i++
					continue
				}
				curIndent := len(nxt) - len(strings.TrimLeft(nxt, " "))
				if curIndent <= baseIndent {
					break
				}
				if bodyIndent < 0 {
					bodyIndent = curIndent
				}
				if len(nxt) >= bodyIndent {
					body = append(body, nxt[bodyIndent:])
				} else {
					body = append(body, strings.TrimLeft(nxt, " "))
				}
				i++
			}
			blocks = append(blocks, runBlock{multiline: true, script: strings.Join(body, "\n") + "\n"})
		} else {
			blocks = append(blocks, runBlock{multiline: false, script: rest})
			i++
		}
	}
	return blocks
}

func assertWorkflowHardened(t *testing.T, wf string) {
	t.Helper()
	usesVals := extractUsesValues(wf)
	if len(usesVals) < 1 {
		t.Fatalf("expected >= 1 uses: entries, got %v", usesVals)
	}
	for _, u := range usesVals {
		if !pinnedSHAUsesRE.MatchString(u) {
			t.Errorf("unpinned uses: %q", u)
		}
	}
	if !strings.Contains(wf, "persist-credentials: false") {
		t.Error("missing persist-credentials: false")
	}
	if m := forbiddenLegacyRE.FindString(wf); m != "" {
		t.Errorf("workflow contains forbidden legacy Python/uv token %q", m)
	}
	for _, want := range []string{
		"curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2",
		"curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2",
		"--connect-timeout 15",
		"--max-time 30",
		"--max-time 120",
		"--retry 3 --retry-delay 2",
		"https://api.github.com/repos/${REPO}/releases/latest",
		"https://github.com/${REPO}/releases/latest",
		`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`,
		"checksums.txt",
		"sha256sum",
		"--no-same-owner --no-same-permissions",
		StewardKitRunnerBin,
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("hardened Go-binary workflow missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"| head",
		"print; exit",
	} {
		if strings.Contains(wf, forbidden) {
			t.Errorf("hardened workflow contains SIGPIPE-prone early-exit pipe %q", forbidden)
		}
	}

	blocks := extractRunBlocks(wf)
	if len(blocks) == 0 {
		t.Fatal("expected at least one run: step")
	}
	bashBin, _ := exec.LookPath("bash")
	for _, b := range blocks {
		if strings.Contains(b.script, "${{") {
			t.Errorf("expression interpolation inside run: %q", b.script)
		}
		if b.multiline && bashBin != "" {
			cmd := exec.Command(bashBin, "-n")
			cmd.Stdin = strings.NewReader(b.script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("bash -n failed: %v\n%s", err, string(out))
			}
		}
	}
}

func strPtr(s string) *string { return &s }

func TestScaffoldCIDefaultWorkflowSecurityAndExactStructure(t *testing.T) {
	tmp := t.TempDir()

	// 1. Strict profile with custom default_branch "release/next"
	strictCfg := mustDefaultConfigForProfile(t, "strict")
	strictCfg.Harnesses = []string{"claude"}
	strictCfg.Git.DefaultBranch = "release/next"

	strictRepo := filepath.Join(tmp, "strict_repo")
	mustWriteProjectConfig(t, strictRepo, strictCfg)

	strictRep, err := ScaffoldCI(context.Background(), strictRepo, Options{})
	if err != nil {
		t.Fatalf("ScaffoldCI(strict) failed: %v", err)
	}
	if !strictRep.OK || strictRep.BaseBranch != "release/next" || len(strictRep.Actions) != 1 {
		t.Fatalf("unexpected strict report: %+v", strictRep)
	}
	if strictRep.Actions[0].RelPath != CIWorkflowRel || strictRep.Actions[0].Status != "created" {
		t.Fatalf("unexpected strict action: %+v", strictRep.Actions[0])
	}
	if _, err := os.Lstat(filepath.Join(strictRepo, SyncNitsWorkflowRel)); err == nil {
		t.Fatal("sync-nits workflow must not be created by default")
	}

	strictBytes, err := os.ReadFile(filepath.Join(strictRepo, CIWorkflowRel))
	if err != nil {
		t.Fatal(err)
	}
	strictText := string(strictBytes)
	assertWorkflowHardened(t, strictText)

	wantStrictLines := []string{
		"name: StewardKit Checks",
		"",
		"on:",
		"  push:",
		`    branches: ["release/next"]`,
		"  pull_request:",
		`    branches: ["release/next"]`,
		"  workflow_dispatch:",
		"",
		"permissions:",
		"  contents: read",
		"",
		"concurrency:",
		"  group: stewardkit-ci-${{ github.event.pull_request.number || github.ref }}",
		"  cancel-in-progress: ${{ github.ref != 'refs/heads/release/next' }}",
		"",
		"jobs:",
		"  stewardkit:",
		"    runs-on: ubuntu-latest",
		"    timeout-minutes: 10",
		"    steps:",
		"      - name: Checkout repository",
		"        uses: " + PinnedCheckoutAction,
		"        with:",
		"          persist-credentials: false",
		"",
	}
	wantStrictLines = append(wantStrictLines, renderInstallStewardKitStep("")...)
	wantStrictLines = append(wantStrictLines,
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
		"",
		"      - name: Check test-doc parity",
		"        shell: bash",
		"        run: |",
		"          "+StewardKitRunnerBin+" check-tests --json",
	)
	assertWorkflowMatchesLines(t, "strict CI workflow", strictText, wantStrictLines)

	// 2. Standard profile: require_tests_doc_parity=false, check_doc_readers=true -> --doc-readers-only
	stdCfg := mustDefaultConfigForProfile(t, "standard")
	stdCfg.Harnesses = []string{"claude"}
	stdRepo := filepath.Join(tmp, "standard_repo")
	mustWriteProjectConfig(t, stdRepo, stdCfg)

	stdRep, err := ScaffoldCI(context.Background(), stdRepo, Options{})
	if err != nil {
		t.Fatalf("ScaffoldCI(standard) failed: %v", err)
	}
	if !stdRep.OK || stdRep.BaseBranch != "main" {
		t.Fatalf("unexpected standard report: %+v", stdRep)
	}
	stdBytes, err := os.ReadFile(filepath.Join(stdRepo, CIWorkflowRel))
	if err != nil {
		t.Fatal(err)
	}
	stdText := string(stdBytes)
	assertWorkflowHardened(t, stdText)
	if !strings.Contains(stdText, StewardKitRunnerBin+" check-tests --doc-readers-only --json") {
		t.Fatalf("expected --doc-readers-only step in standard workflow:\n%s", stdText)
	}
	if strings.Contains(stdText, StewardKitRunnerBin+" check-tests --json") {
		t.Fatalf("unexpected full check-tests step in standard workflow:\n%s", stdText)
	}
}

func TestScaffoldCIWithCheckBarAndSyncNits(t *testing.T) {
	tmp := t.TempDir()
	cfg := mustDefaultConfigForProfile(t, "standard")
	cfg.Harnesses = []string{"claude"}
	cfg.Docs.NitsDir = "custom/nits-log"

	repo := filepath.Join(tmp, "full_opts_repo")
	mustWriteProjectConfig(t, repo, cfg)

	rep, err := ScaffoldCI(context.Background(), repo, Options{
		WithCheckBar: true,
		WithSyncNits: true,
		BaseBranch:   strPtr("release/v2"),
	})
	if err != nil {
		t.Fatalf("ScaffoldCI failed: %v", err)
	}
	if !rep.OK || rep.BaseBranch != "release/v2" || len(rep.Actions) != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Actions[0].RelPath != CIWorkflowRel || rep.Actions[1].RelPath != SyncNitsWorkflowRel {
		t.Fatalf("unexpected action paths: %+v", rep.Actions)
	}

	ciBytes, err := os.ReadFile(filepath.Join(repo, CIWorkflowRel))
	if err != nil {
		t.Fatal(err)
	}
	ciText := string(ciBytes)
	assertWorkflowHardened(t, ciText)
	for _, want := range []string{
		"fetch-depth: 0",
		"PR_BASE_REF: ${{ github.event.pull_request.base.ref }}",
		`DEFAULT_BASE_REF: "release/v2"`,
		`BASE_BRANCH="${PR_BASE_REF:-$DEFAULT_BASE_REF}"`,
		StewardKitRunnerBin + ` check-bar --base "origin/${BASE_BRANCH}" --json`,
	} {
		if !strings.Contains(ciText, want) {
			t.Errorf("CI workflow missing %q", want)
		}
	}
	if strings.Contains(ciText, "--doc-readers-only") {
		t.Error("CI workflow must not duplicate --doc-readers-only when withCheckBar is true and parity is false")
	}

	nitsBytes, err := os.ReadFile(filepath.Join(repo, SyncNitsWorkflowRel))
	if err != nil {
		t.Fatal(err)
	}
	nitsText := string(nitsBytes)
	assertWorkflowHardened(t, nitsText)

	wantNitsLines := []string{
		"name: Sync Nits to Issues",
		"",
		"on:",
		"  pull_request:",
		"    types: [closed]",
		`    branches: ["release/v2"]`,
		`    paths: ["custom/nits-log/**"]`,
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
		"      (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/release/v2') ||",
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
	wantNitsLines = append(wantNitsLines, renderInstallStewardKitStep("")...)
	wantNitsLines = append(wantNitsLines,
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
	assertWorkflowMatchesLines(t, "sync-nits workflow", nitsText, wantNitsLines)

	// Disabled docs.nits_dir ("") fails closed before creating .github/workflows
	noNitsCfg := mustDefaultConfigForProfile(t, "standard")
	noNitsCfg.Docs.NitsDir = ""
	noNitsRepo := filepath.Join(tmp, "no_nits_repo")
	mustWriteProjectConfig(t, noNitsRepo, noNitsCfg)
	var scErr *ScaffoldCIError
	if _, err := ScaffoldCI(context.Background(), noNitsRepo, Options{WithSyncNits: true}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "nits_dir") {
		t.Fatalf("expected ScaffoldCIError(nits_dir), got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(noNitsRepo, ".github", "workflows")); err == nil {
		t.Fatal("disabled nits_dir must fail before creating .github/workflows")
	}
}

func TestScaffoldCIIdempotencyDryRunForceAndJSONSchema(t *testing.T) {
	tmp := t.TempDir()
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "idem_repo")
	mustWriteProjectConfig(t, repo, cfg)

	// 1. Dry-run creates no files or directories
	dry, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true, DryRun: true})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !dry.DryRun || len(dry.Actions) != 2 || dry.Actions[0].Status != "created" || dry.Actions[1].Status != "created" {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".github", "workflows")); err == nil {
		t.Fatal("dry-run must not create .github/workflows")
	}

	// 2. Dry-run on non-existent repo with explicit Config succeeds without creating repo
	nonExistent := filepath.Join(tmp, "brand_new_dry_repo")
	dryNew, err := ScaffoldCI(context.Background(), nonExistent, Options{DryRun: true, Config: cfg})
	if err != nil {
		t.Fatalf("dry-run on non-existent repo with Config failed: %v", err)
	}
	if len(dryNew.Actions) != 1 || dryNew.Actions[0].Status != "created" {
		t.Fatalf("unexpected dry-run new repo report: %+v", dryNew)
	}
	if _, err := os.Lstat(nonExistent); err == nil {
		t.Fatal("dry-run must not create non-existent repo")
	}

	// 3. First real run creates both workflows
	first, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true})
	if err != nil {
		t.Fatalf("first real run failed: %v", err)
	}
	if first.Actions[0].Status != "created" || first.Actions[1].Status != "created" {
		t.Fatalf("unexpected first run actions: %+v", first.Actions)
	}
	ciPath := filepath.Join(repo, CIWorkflowRel)
	origCI, err := os.ReadFile(ciPath)
	if err != nil {
		t.Fatal(err)
	}

	// 4. Second run is idempotent -> unchanged
	second, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true})
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	for _, a := range second.Actions {
		if a.Status != "unchanged" || a.Detail != "up to date" {
			t.Fatalf("expected unchanged/up to date, got %+v", a)
		}
	}

	// 5. Windows CRLF checkout of unmodified workflow is recognized as unchanged (never skipped)
	crlfBytes := bytes.ReplaceAll(origCI, []byte("\n"), []byte("\r\n"))
	if err := os.WriteFile(ciPath, crlfBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	crlfRep, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true})
	if err != nil {
		t.Fatalf("CRLF run failed: %v", err)
	}
	if crlfRep.Actions[0].Status != "unchanged" || crlfRep.Actions[1].Status != "unchanged" {
		t.Fatalf("expected CRLF unchanged, got %+v", crlfRep.Actions)
	}
	afterCRLF, _ := os.ReadFile(ciPath)
	if !bytes.Equal(afterCRLF, crlfBytes) {
		t.Fatal("unchanged CRLF file must not be rewritten")
	}

	// 6. Custom user edit without --force -> skipped without overwriting
	customContent := []byte("# user customized workflow\n")
	if err := os.WriteFile(ciPath, customContent, 0o644); err != nil {
		t.Fatal(err)
	}
	skipped, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true})
	if err != nil {
		t.Fatalf("skip run failed: %v", err)
	}
	if skipped.Actions[0].Status != "skipped" || !strings.Contains(skipped.Actions[0].Detail, "force") || skipped.Actions[1].Status != "unchanged" {
		t.Fatalf("unexpected skip actions: %+v", skipped.Actions)
	}
	if got, _ := os.ReadFile(ciPath); !bytes.Equal(got, customContent) {
		t.Fatal("skipped file must not be modified")
	}

	// 7. Dry-run with --force reports updated without modifying file
	dryForce, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true, Force: true, DryRun: true})
	if err != nil {
		t.Fatalf("dry-force run failed: %v", err)
	}
	if dryForce.Actions[0].Status != "updated" {
		t.Fatalf("expected updated under dry-force, got %+v", dryForce.Actions[0])
	}
	if got, _ := os.ReadFile(ciPath); !bytes.Equal(got, customContent) {
		t.Fatal("dry-run --force must not modify file")
	}

	// 8. Real run with --force overwrites cleanly
	forced, err := ScaffoldCI(context.Background(), repo, Options{WithSyncNits: true, Force: true})
	if err != nil {
		t.Fatalf("forced run failed: %v", err)
	}
	if forced.Actions[0].Status != "updated" || forced.Actions[0].Detail != "overwritten via --force" || forced.Actions[1].Status != "unchanged" {
		t.Fatalf("unexpected forced actions: %+v", forced.Actions)
	}
	if got, _ := os.ReadFile(ciPath); !bytes.Equal(got, origCI) {
		t.Fatal("--force must restore canonical workflow content")
	}

	// 9. Exact JSON schema parity with `stewardkit scaffold-ci --json`
	rawJSON, err := json.Marshal(forced)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	wantTopKeys := []string{"ok", "repo", "base_branch", "dry_run", "force", "check", "drifted", "actions"}
	if len(decoded) != len(wantTopKeys) {
		t.Fatalf("top-level JSON keys mismatch: got %v", decoded)
	}
	for _, k := range wantTopKeys {
		if _, ok := decoded[k]; !ok {
			t.Errorf("missing JSON key %q", k)
		}
	}
	actionsAny, ok := decoded["actions"].([]any)
	if !ok || len(actionsAny) != 2 {
		t.Fatalf("unexpected actions JSON: %v", decoded["actions"])
	}
	firstAct, ok := actionsAny[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected action object: %v", actionsAny[0])
	}
	for _, ak := range []string{"path", "action", "byte_size", "detail"} {
		if _, ok := firstAct[ak]; !ok {
			t.Errorf("missing action JSON key %q", ak)
		}
	}
	if firstAct["path"] != CIWorkflowRel || firstAct["action"] != "updated" {
		t.Fatalf("unexpected first action JSON: %v", firstAct)
	}

	// 10. CMD-09: --pin-version validation, rendering, extraction, and --check drift verification.
	t.Run("pin_version_and_check_drift_mode", func(t *testing.T) {
		ctx := context.Background()
		curWant := "v" + strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
		for _, tc := range []struct {
			raw  string
			want string
		}{
			{"", ""},
			{"current", curWant},
			{"CURRENT", curWant},
			{"v1.2.1", "v1.2.1"},
			{"1.2.1", "v1.2.1"},
			{"v0.9.0", "v0.9.0"},
		} {
			got, verr := ValidatePinVersion(tc.raw)
			if verr != nil || got != tc.want {
				t.Errorf("ValidatePinVersion(%q) = (%q, %v), want (%q, nil)", tc.raw, got, verr, tc.want)
			}
		}

		for _, bad := range []string{
			" v1.2.1",
			"v1.2.1 ",
			"v1.2.1-rc.1",
			"v1.2.1; rm -rf /",
			"$(whoami)",
			"v01.2.3",
			"-v1.2.1",
			"v1.2.1\x00",
			"latest",
		} {
			if got, verr := ValidatePinVersion(bad); verr == nil {
				t.Errorf("ValidatePinVersion(%q) unexpectedly succeeded with %q", bad, got)
			}
		}

		// Fail-closed flag conflicts: --check cannot combine with --force or --dry-run.
		pinRepo := t.TempDir()
		mustWriteProjectConfig(t, pinRepo, cfg)
		if _, cerr := ScaffoldCI(ctx, pinRepo, Options{Check: true, Force: true}); cerr == nil {
			t.Errorf("expected error combining Check with Force")
		}
		if _, cerr := ScaffoldCI(ctx, pinRepo, Options{Check: true, DryRun: true}); cerr == nil {
			t.Errorf("expected error combining Check with DryRun")
		}

		// --check on repo without workflows: strictly read-only (does NOT create .github/), reports missing + OK=false.
		missRep, err := ScaffoldCI(ctx, pinRepo, Options{Check: true, PinVersion: "v1.2.1"})
		if err != nil {
			t.Fatalf("ScaffoldCI --check missing failed: %v", err)
		}
		if missRep.OK || !missRep.Check || missRep.PinnedVersion != "v1.2.1" || len(missRep.Drifted) != 1 || missRep.Drifted[0] != CIWorkflowRel {
			t.Errorf("unexpected missing check report: %+v", missRep)
		}
		if len(missRep.Actions) != 1 || missRep.Actions[0].Status != "missing" {
			t.Errorf("expected missing action, got %+v", missRep.Actions)
		}
		if _, statErr := os.Stat(filepath.Join(pinRepo, ".github")); !os.IsNotExist(statErr) {
			t.Errorf("--check must not create .github directory (err=%v)", statErr)
		}

		// Scaffold pinned workflows (--pin-version current + WithSyncNits), verify pinned TAG & no /releases/latest curl.
		genRep, err := ScaffoldCI(ctx, pinRepo, Options{WithCheckBar: true, WithSyncNits: true, PinVersion: "current"})
		if err != nil {
			t.Fatalf("ScaffoldCI pinned current failed: %v", err)
		}
		if !genRep.OK || genRep.PinnedVersion != curWant {
			t.Fatalf("unexpected pinned report: %+v", genRep)
		}
		ciRaw, err := os.ReadFile(filepath.Join(pinRepo, filepath.FromSlash(CIWorkflowRel)))
		if err != nil {
			t.Fatalf("read generated CI workflow: %v", err)
		}
		ciText := string(ciRaw)
		if !strings.Contains(ciText, `TAG="${STEWARDKIT_VERSION:-`+curWant+`}"`) {
			t.Errorf("pinned workflow missing expected TAG line for %s", curWant)
		}
		if strings.Contains(ciText, "/releases/latest") {
			t.Errorf("pinned workflow should skip /releases/latest curl calls")
		}
		if gotPin := ExtractPinnedVersionFromWorkflow(ciText); gotPin != curWant {
			t.Errorf("ExtractPinnedVersionFromWorkflow(LF CI) = %q, want %q", gotPin, curWant)
		}
		if gotPin := ExtractPinnedVersionFromWorkflow(strings.ReplaceAll(ciText, "\n", "\r\n")); gotPin != curWant {
			t.Errorf("ExtractPinnedVersionFromWorkflow(CRLF CI) = %q, want %q", gotPin, curWant)
		}
		nitsRaw, err := os.ReadFile(filepath.Join(pinRepo, filepath.FromSlash(SyncNitsWorkflowRel)))
		if err != nil {
			t.Fatalf("read generated sync-nits workflow: %v", err)
		}
		nitsText := string(nitsRaw)
		if gotPin := ExtractPinnedVersionFromWorkflow(nitsText); gotPin != curWant {
			t.Errorf("ExtractPinnedVersionFromWorkflow(LF sync-nits) = %q, want %q", gotPin, curWant)
		}
		if gotPin := ExtractPinnedVersionFromWorkflow(strings.ReplaceAll(nitsText, "\n", "\r\n")); gotPin != curWant {
			t.Errorf("ExtractPinnedVersionFromWorkflow(CRLF sync-nits) = %q, want %q", gotPin, curWant)
		}
		for _, negative := range []string{
			"",
			"TAG=\"${STEWARDKIT_VERSION:-latest}\"\r\n",
			"TAG=\"${STEWARDKIT_VERSION:-v01.2.3}\"\r\n",
			"TAG=\"${STEWARDKIT_VERSION:-1.2.3}\"\n",
			"TAG=\"${STEWARDKIT_VERSION:-v1.2.3}\" # trailing comment\r\n",
		} {
			if gotPin := ExtractPinnedVersionFromWorkflow(negative); gotPin != "" {
				t.Errorf("ExtractPinnedVersionFromWorkflow(%q) = %q, want empty", negative, gotPin)
			}
		}

		// --check auto-includes existing sync-nits workflow and returns OK=true when up to date.
		okRep, err := ScaffoldCI(ctx, pinRepo, Options{WithCheckBar: true, PinVersion: "current", Check: true})
		if err != nil {
			t.Fatalf("ScaffoldCI --check up-to-date failed: %v", err)
		}
		if !okRep.OK || len(okRep.Drifted) != 0 || len(okRep.Actions) != 2 {
			t.Errorf("expected OK=true 2 up_to_date actions, got %+v", okRep)
		}

		// CRLF checkout on disk must NOT cause false drift under --check.
		crlfCI := strings.ReplaceAll(ciText, "\n", "\r\n")
		if err := os.WriteFile(filepath.Join(pinRepo, filepath.FromSlash(CIWorkflowRel)), []byte(crlfCI), 0o644); err != nil {
			t.Fatal(err)
		}
		crlfRep, err := ScaffoldCI(ctx, pinRepo, Options{WithCheckBar: true, PinVersion: "current", Check: true})
		if err != nil || !crlfRep.OK {
			t.Errorf("CRLF checkout caused false drift: rep=%+v err=%v", crlfRep, err)
		}

		// Drift detection: mutating workflow flips --check to OK=false with status=drifted
		// and preserves active scaffold-ci flags in the resync remediation command (W5B-R1-8).
		if err := os.WriteFile(filepath.Join(pinRepo, filepath.FromSlash(CIWorkflowRel)), []byte(ciText+"# drift\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		driftRep, err := ScaffoldCI(ctx, pinRepo, Options{WithCheckBar: true, PinVersion: "current", Check: true})
		if err != nil {
			t.Fatalf("ScaffoldCI --check drifted failed: %v", err)
		}
		if driftRep.OK || len(driftRep.Drifted) != 1 || driftRep.Drifted[0] != CIWorkflowRel {
			t.Errorf("expected drift on CIWorkflowRel, got %+v", driftRep)
		}
		wantResync := FormatResyncCommand(true, true, "main", "main", curWant)
		if driftRep.Actions[0].Status != "drifted" || !strings.Contains(driftRep.Actions[0].Detail, wantResync) {
			t.Errorf("expected status=drifted mentioning %q, got %+v", wantResync, driftRep.Actions[0])
		}
		if gotFmt := FormatResyncCommand(true, true, "release/next", "main", "v1.2.1"); gotFmt != "stewardkit scaffold-ci --with-check-bar --with-sync-nits --base-branch release/next --pin-version v1.2.1 --force" {
			t.Errorf("FormatResyncCommand = %q", gotFmt)
		}
		if gotBase := FormatResyncCommand(false, false, "main", "main", ""); gotBase != "stewardkit scaffold-ci --force" {
			t.Errorf("FormatResyncCommand(default) = %q", gotBase)
		}

		// Symlink refusal during --check on POSIX.
		if runtime.GOOS != "windows" {
			symRepo := t.TempDir()
			mustWriteProjectConfig(t, symRepo, cfg)
			wfDir := filepath.Join(symRepo, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "outside.yml")
			if err := os.WriteFile(outside, []byte(ciText), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(wfDir, "stewardkit-ci.yml")); err != nil {
				t.Fatal(err)
			}
			if _, serr := ScaffoldCI(ctx, symRepo, Options{Check: true}); serr == nil {
				t.Errorf("expected --check to fail closed on symlinked workflow file")
			}
		}
	})
}

func TestValidateWorkflowBranchAndNitsDir(t *testing.T) {
	badBranches := []string{
		"",
		"   ",
		"-leading-dash",
		"main branch",
		"main\ninjected: true",
		`main"`,
		"main'",
		"${{ github.ref }}",
		"release/..evil",
		"release//double",
		"/leading-slash",
		"trailing-slash/",
		".hidden",
		"release/.hidden",
		"trailing-dot.",
		"main.lock",
		"a.lock/b",
		"main@{0}",
	}
	var scErr *ScaffoldCIError
	for _, bad := range badBranches {
		if _, err := ValidateWorkflowBranch(bad); !errors.As(err, &scErr) {
			t.Errorf("ValidateWorkflowBranch(%q) should fail with ScaffoldCIError, got %v", bad, err)
		}
	}
	for _, okBranch := range []string{"main", "release/next", "release/v1.2_rc-1"} {
		got, err := ValidateWorkflowBranch(okBranch)
		if err != nil || got != okBranch {
			t.Errorf("ValidateWorkflowBranch(%q) = (%q, %v)", okBranch, got, err)
		}
	}

	// Strict docs.nits_dir validation (anchored, traversal, wildcards, expressions, control/newlines, quotes)
	invalidNitsDirs := []string{
		"",
		"   ",
		"/etc/nits",
		`\\server\share\nits`,
		"C:/nits",
		"C:nits",
		"foo:bar",
		".",
		"..",
		"./docs/nits",
		"docs/./nits",
		"docs/../evil",
		"docs//nits",
		"//",
		"docs/*",
		"docs/?",
		"docs/a+b",
		"!docs/nits",
		"docs/[a]",
		"docs/${{ github.ref }}",
		"docs/nits\ninjected: true",
		"docs/nits\rinjected",
		"\tdocs/nits",
		"docs/nits\x1b",
		"docs/nits\x7f",
		"docs/nits\u0085",
		"docs/nits\x85",
		"docs/nits\u2028",
		"docs/nits\u2029",
		`docs/"nits"`,
		"docs/'nits'",
	}
	baseRepo := filepath.Join(t.TempDir(), "nits_val_repo")
	if err := os.MkdirAll(baseRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, badDir := range invalidNitsDirs {
		badCfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatal(err)
		}
		badCfg.Docs.NitsDir = badDir
		if _, err := ValidateNitsDirForWorkflow(badCfg); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "nits_dir") {
			t.Errorf("ValidateNitsDirForWorkflow(%q) should fail with nits_dir error, got %v", badDir, err)
		}
		if _, err := RenderSyncNitsWorkflow(badCfg, "main"); !errors.As(err, &scErr) {
			t.Errorf("RenderSyncNitsWorkflow(%q) should fail, got %v", badDir, err)
		}
		if _, err := ScaffoldCI(context.Background(), baseRepo, Options{WithSyncNits: true, Config: badCfg}); !errors.As(err, &scErr) {
			t.Errorf("ScaffoldCI(%q) should fail, got %v", badDir, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(baseRepo, ".github")); err == nil {
		t.Fatal("invalid nits_dir must never create .github")
	}

	validCases := []struct {
		raw  string
		want string
	}{
		{"docs/nits", "docs/nits"},
		{"custom/nits-log", "custom/nits-log"},
		{"docs/nits/", "docs/nits"},
		{`docs\nits`, "docs/nits"},
	}
	for _, tc := range validCases {
		okCfg, _ := config.DefaultConfigForProfile("standard")
		okCfg.Docs.NitsDir = tc.raw
		got, err := ValidateNitsDirForWorkflow(okCfg)
		if err != nil || got != tc.want {
			t.Errorf("ValidateNitsDirForWorkflow(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
		rendered, err := RenderSyncNitsWorkflow(okCfg, "main")
		if err != nil {
			t.Fatalf("RenderSyncNitsWorkflow(%q) failed: %v", tc.raw, err)
		}
		if !strings.Contains(rendered, `paths: ["`+tc.want+`/**"]`) {
			t.Errorf("rendered workflow missing paths filter for %q", tc.want)
		}
	}
}

func TestScaffoldCIProjectModeSymlinksNonRegularAndOversized(t *testing.T) {
	tmp := t.TempDir()
	var scErr *ScaffoldCIError

	// 1. Global Mode (no .stewardkit.toml) fails closed without touching disk
	globalRepo := filepath.Join(tmp, "global_only")
	if err := os.MkdirAll(globalRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ScaffoldCI(context.Background(), globalRepo, Options{}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "Project Mode") {
		t.Fatalf("expected Project Mode error, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(globalRepo, ".github")); err == nil {
		t.Fatal("global mode failure must not create .github")
	}

	// 2. Explicit non-project cfg rejected in both dry-run and real mode
	for _, mode := range []string{config.ModeGlobal, config.ModeExcluded} {
		for _, dry := range []bool{false, true} {
			cfg, _ := config.DefaultConfigForProfile("standard")
			cfg.Mode = mode
			if _, err := ScaffoldCI(context.Background(), globalRepo, Options{DryRun: dry, Config: cfg}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "Project Mode") {
				t.Fatalf("mode=%q dry=%v expected Project Mode error, got %v", mode, dry, err)
			}
		}
	}

	// 3. Existing directory at workflow path fails closed
	cfg, _ := config.DefaultConfigForProfile("standard")
	dirLeafRepo := filepath.Join(tmp, "repo_dir_leaf")
	mustWriteProjectConfig(t, dirLeafRepo, cfg)
	if err := os.MkdirAll(filepath.Join(dirLeafRepo, CIWorkflowRel), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ScaffoldCI(context.Background(), dirLeafRepo, Options{Force: true}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected not a regular file error, got %v", err)
	}

	// 4. Oversized existing workflow (> 1 MiB) fails closed under all dryRun x force combos
	bigRepo := filepath.Join(tmp, "oversized_wf_repo")
	mustWriteProjectConfig(t, bigRepo, cfg)
	bigWF := filepath.Join(bigRepo, CIWorkflowRel)
	if err := os.MkdirAll(filepath.Dir(bigWF), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigWF, bytes.Repeat([]byte("a"), int(MaxWorkflowReadBytes)+1), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		for _, force := range []bool{false, true} {
			_, err := ScaffoldCI(context.Background(), bigRepo, Options{DryRun: dry, Force: force})
			if !errors.As(err, &scErr) || !errors.Is(err, fsutil.ErrFileTooLarge) {
				t.Fatalf("oversized dry=%v force=%v expected FileTooLarge ScaffoldCIError, got %v", dry, force, err)
			}
		}
	}

	// 5. Symlink escapes rejected across .github, .github/workflows, and workflow leaf
	outside := filepath.Join(tmp, "outside_target")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel.yml")
	if err := os.WriteFile(sentinel, []byte("UNTOUCHED\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5a. Symlinked .github directory
	repoGHLink := filepath.Join(tmp, "repo_gh_link")
	mustWriteProjectConfig(t, repoGHLink, cfg)
	if err := os.Symlink(outside, filepath.Join(repoGHLink, ".github")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, dry := range []bool{true, false} {
		for _, force := range []bool{false, true} {
			_, err := ScaffoldCI(context.Background(), repoGHLink, Options{DryRun: dry, Force: force})
			if !errors.As(err, &scErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Fatalf("symlink .github dry=%v force=%v expected symlink error, got %v", dry, force, err)
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(outside, "workflows")); err == nil {
		t.Fatal("symlinked .github must never write outside repo")
	}

	// 5b. Symlinked .github/workflows directory
	repoWFLink := filepath.Join(tmp, "repo_wf_link")
	mustWriteProjectConfig(t, repoWFLink, cfg)
	if err := os.MkdirAll(filepath.Join(repoWFLink, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repoWFLink, ".github", "workflows")); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		for _, force := range []bool{false, true} {
			_, err := ScaffoldCI(context.Background(), repoWFLink, Options{DryRun: dry, Force: force})
			if !errors.As(err, &scErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Fatalf("symlink workflows dry=%v force=%v expected symlink error, got %v", dry, force, err)
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(outside, "stewardkit-ci.yml")); err == nil {
		t.Fatal("symlinked .github/workflows must never write outside repo")
	}

	// 5c. Symlinked workflow leaf file
	repoLeafLink := filepath.Join(tmp, "repo_leaf_link")
	mustWriteProjectConfig(t, repoLeafLink, cfg)
	wfDir := filepath.Join(repoLeafLink, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(wfDir, "stewardkit-ci.yml")); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		for _, force := range []bool{false, true} {
			_, err := ScaffoldCI(context.Background(), repoLeafLink, Options{DryRun: dry, Force: force})
			if !errors.As(err, &scErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Fatalf("symlink leaf dry=%v force=%v expected symlink error, got %v", dry, force, err)
			}
		}
	}
	if got, _ := os.ReadFile(sentinel); string(got) != "UNTOUCHED\n" {
		t.Fatalf("sentinel was modified: %q", string(got))
	}
}

func TestRenderWorkflowsDeterministicGoBinaryContract(t *testing.T) {
	ciCases := []struct {
		profile         string
		parity          bool
		docReaders      bool
		withCheckBar    bool
		branch          string
		wantFullTests   bool
		wantDocReaders  bool
		wantCheckBarCmd bool
	}{
		{"strict", true, true, false, "release/next", true, false, false},
		{"standard", false, true, false, "main", false, true, false},
		{"standard", false, true, true, "release/v2", false, false, true},
		{"strict", true, true, true, "main", true, false, true},
		{"light", false, false, false, "main", false, false, false},
	}
	for _, tc := range ciCases {
		cfg, err := config.DefaultConfigForProfile(tc.profile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Bar.RequireTestsDocParity = tc.parity
		cfg.Tests.CheckDocReaders = tc.docReaders
		first, err := RenderCIWorkflow(cfg, tc.branch, tc.withCheckBar)
		if err != nil {
			t.Fatalf("RenderCIWorkflow(%+v) failed: %v", tc, err)
		}
		second, err := RenderCIWorkflow(cfg, tc.branch, tc.withCheckBar)
		if err != nil {
			t.Fatalf("RenderCIWorkflow second render(%+v) failed: %v", tc, err)
		}
		sum1 := sha256.Sum256([]byte(first))
		sum2 := sha256.Sum256([]byte(second))
		if hex.EncodeToString(sum1[:]) != hex.EncodeToString(sum2[:]) {
			t.Errorf("CI(%s,bar=%v,%s) is non-deterministic", tc.profile, tc.withCheckBar, tc.branch)
		}
		assertWorkflowHardened(t, first)

		hasFullTests := strings.Contains(first, StewardKitRunnerBin+" check-tests --json")
		hasDocReaders := strings.Contains(first, StewardKitRunnerBin+" check-tests --doc-readers-only --json")
		hasCheckBar := strings.Contains(first, StewardKitRunnerBin+` check-bar --base "origin/${BASE_BRANCH}" --json`)
		if hasFullTests != tc.wantFullTests {
			t.Errorf("CI(%+v) hasFullTests=%v, want %v", tc, hasFullTests, tc.wantFullTests)
		}
		if hasDocReaders != tc.wantDocReaders {
			t.Errorf("CI(%+v) hasDocReaders=%v, want %v", tc, hasDocReaders, tc.wantDocReaders)
		}
		if hasCheckBar != tc.wantCheckBarCmd {
			t.Errorf("CI(%+v) hasCheckBar=%v, want %v", tc, hasCheckBar, tc.wantCheckBarCmd)
		}
	}

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Docs.NitsDir = "custom/nits-log"
	nits1, err := RenderSyncNitsWorkflow(cfg, "release/v2")
	if err != nil {
		t.Fatalf("RenderSyncNitsWorkflow failed: %v", err)
	}
	nits2, err := RenderSyncNitsWorkflow(cfg, "release/v2")
	if err != nil {
		t.Fatalf("RenderSyncNitsWorkflow second render failed: %v", err)
	}
	nitsSum1 := sha256.Sum256([]byte(nits1))
	nitsSum2 := sha256.Sum256([]byte(nits2))
	if hex.EncodeToString(nitsSum1[:]) != hex.EncodeToString(nitsSum2[:]) {
		t.Fatalf("RenderSyncNitsWorkflow is non-deterministic")
	}
	assertWorkflowHardened(t, nits1)
}

func TestValidateScaffoldCIPathsPropagatesSymlinkCheckErrors(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	wfPath := filepath.Join(repo, CIWorkflowRel)
	if err := os.MkdirAll(filepath.Dir(wfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wfPath, []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolvedRepo, err := fsutil.ResolveDirStrictCycles(repo)
	if err != nil {
		t.Fatal(err)
	}
	githubDir := filepath.Join(resolvedRepo, ".github")
	workflowsDir := filepath.Join(resolvedRepo, ".github", "workflows")
	targetFile := filepath.Join(resolvedRepo, ".github", "workflows", "stewardkit-ci.yml")

	origCheck := isSymlinkOrJunction
	t.Cleanup(func() {
		isSymlinkOrJunction = origCheck
	})

	// 1. Every call site (.github, .github/workflows, and workflow target leaf) MUST
	// propagate non-ErrNotExist errors fail-closed as *ScaffoldCIError.
	cases := []struct {
		name       string
		failTarget string
		wantSubstr string
	}{
		{"github_dir", githubDir, "unable to inspect .github"},
		{"workflows_dir", workflowsDir, "unable to inspect .github/workflows"},
		{"workflow_leaf", targetFile, "unable to inspect workflow target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isSymlinkOrJunction = func(p string) (bool, error) {
				if p == tc.failTarget {
					return false, os.ErrPermission
				}
				return origCheck(p)
			}
			_, err := ValidateScaffoldCIPaths(repo, []string{CIWorkflowRel})
			var scErr *ScaffoldCIError
			if !errors.As(err, &scErr) {
				t.Fatalf("expected *ScaffoldCIError for %s, got %v", tc.name, err)
			}
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("expected wrapped os.ErrPermission for %s, got %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("error %q missing expected substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}

	// 2. Transient os.ErrNotExist from IsSymlinkOrJunction does NOT fail validation.
	isSymlinkOrJunction = func(p string) (bool, error) {
		return false, os.ErrNotExist
	}
	resolved, err := ValidateScaffoldCIPaths(repo, []string{CIWorkflowRel})
	if err != nil {
		t.Fatalf("transient os.ErrNotExist should not fail ValidateScaffoldCIPaths, got %v", err)
	}
	if len(resolved) != 1 || resolved[0] != targetFile {
		t.Fatalf("unexpected resolved paths: %v, want [%s]", resolved, targetFile)
	}

	// Restore real checker and verify non-directory .github / .github/workflows fail closed.
	isSymlinkOrJunction = origCheck

	ghFileRepo := filepath.Join(tmp, "gh_is_file")
	if err := os.MkdirAll(ghFileRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghFileRepo, ".github"), []byte("not a dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	var scErr *ScaffoldCIError
	if _, err := ValidateScaffoldCIPaths(ghFileRepo, []string{CIWorkflowRel}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), ".github exists and is not a directory") {
		t.Fatalf("expected non-dir .github ScaffoldCIError, got %v", err)
	}

	wfFileRepo := filepath.Join(tmp, "wf_is_file")
	if err := os.MkdirAll(filepath.Join(wfFileRepo, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfFileRepo, ".github", "workflows"), []byte("not a dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateScaffoldCIPaths(wfFileRepo, []string{CIWorkflowRel}); !errors.As(err, &scErr) || !strings.Contains(err.Error(), ".github/workflows exists and is not a directory") {
		t.Fatalf("expected non-dir .github/workflows ScaffoldCIError, got %v", err)
	}
}

func writeTestTarGz(t *testing.T, archivePath string, members []string) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatalf("create %s: %v", archivePath, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	for _, name := range members {
		body := []byte("payload:" + name + "\n")
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("tar write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	closed = true
	if err := f.Close(); err != nil {
		t.Fatalf("close archive file: %v", err)
	}
}

func TestInstallStepTarMemberCheckNoSigpipeAndRejectsDuplicates(t *testing.T) {
	stepLines := renderInstallStewardKitStep("")
	stepText := strings.Join(stepLines, "\n")

	// Verify all hardening flags and absence of early-exit pipes on the rendered install step.
	for _, want := range []string{
		"--proto-redir '=https'",
		"--connect-timeout 15",
		"--max-time 30",
		"--max-time 120",
		"--retry 3 --retry-delay 2",
		"curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2",
		"https://github.com/${REPO}/releases/latest",
		"tar --no-same-owner --no-same-permissions -xzf",
	} {
		if !strings.Contains(stepText, want) {
			t.Errorf("install step missing %q", want)
		}
	}
	for _, forbidden := range []string{"| head", "print; exit"} {
		if strings.Contains(stepText, forbidden) {
			t.Errorf("install step must not contain %q", forbidden)
		}
	}

	// Every curl command in the rendered step must enforce --proto-redir '=https'.
	curlCount := 0
	for _, line := range stepLines {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "curl -") {
			curlCount++
			if !strings.Contains(trimmed, "--proto-redir '=https'") {
				t.Errorf("curl invocation missing --proto-redir '=https': %s", trimmed)
			}
		}
	}
	if curlCount != 4 {
		t.Fatalf("expected 4 curl invocations in install step, found %d", curlCount)
	}

	// Extract the exact rendered BIN_MEMBER inspection block from renderInstallStewardKitStep.
	var binCheckLines []string
	capturing := false
	for _, line := range stepLines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, `BIN_MEMBER="`) {
			capturing = true
		}
		if capturing {
			binCheckLines = append(binCheckLines, trimmed)
			if trimmed == "fi" {
				break
			}
		}
	}
	if len(binCheckLines) < 4 {
		t.Fatalf("failed to extract BIN_MEMBER check from renderInstallStewardKitStep: %v", binCheckLines)
	}
	binCheckSnippet := strings.Join(binCheckLines, "\n")

	if runtime.GOOS == "windows" {
		return
	}
	bashBin, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash unavailable: %v", err)
	}
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skipf("tar unavailable: %v", err)
	}

	tmp := t.TempDir()

	// Build a multi-member archive where stewardkit is first before LICENSE, README.md,
	// and hundreds of additional entries so an early-exit awk/head would trigger SIGPIPE-141.
	manyMembers := make([]string, 0, 260)
	manyMembers = append(manyMembers, "stewardkit", "LICENSE", "README.md")
	for i := 0; i < 250; i++ {
		manyMembers = append(manyMembers, fmt.Sprintf("extra/padding_directory_name/member_%03d_long_filename.txt", i))
	}
	validArchive := "valid.tar.gz"
	writeTestTarGz(t, filepath.Join(tmp, validArchive), manyMembers)

	dotSlashArchive := "dotslash.tar.gz"
	writeTestTarGz(t, filepath.Join(tmp, dotSlashArchive), []string{"./stewardkit", "./LICENSE", "./README.md"})

	dupMixedArchive := "dup_mixed.tar.gz"
	writeTestTarGz(t, filepath.Join(tmp, dupMixedArchive), []string{"stewardkit", "LICENSE", "./stewardkit", "README.md"})

	dupExactArchive := "dup_exact.tar.gz"
	writeTestTarGz(t, filepath.Join(tmp, dupExactArchive), []string{"stewardkit", "stewardkit", "LICENSE"})

	missingArchive := "missing.tar.gz"
	writeTestTarGz(t, filepath.Join(tmp, missingArchive), []string{"LICENSE", "README.md"})

	runCheck := func(archiveName string) (string, error) {
		script := fmt.Sprintf("set -euo pipefail\nSTAGE_DIR=%q\nARCHIVE=%q\n%s\nprintf '%%s' \"${BIN_MEMBER}\"\n", tmp, archiveName, binCheckSnippet)
		cmd := exec.Command(bashBin, "-c", script)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	if got, err := runCheck(validArchive); err != nil || got != "stewardkit" {
		t.Fatalf("valid multi-member archive failed under bash -euo pipefail: got=%q err=%v", got, err)
	}
	if got, err := runCheck(dotSlashArchive); err != nil || got != "./stewardkit" {
		t.Fatalf("./stewardkit archive failed under bash -euo pipefail: got=%q err=%v", got, err)
	}
	if got, err := runCheck(dupMixedArchive); err == nil {
		t.Fatalf("expected duplicate (stewardkit + ./stewardkit) archive to fail closed, succeeded with %q", got)
	}
	if got, err := runCheck(dupExactArchive); err == nil {
		t.Fatalf("expected duplicate (stewardkit + stewardkit) archive to fail closed, succeeded with %q", got)
	}
	if got, err := runCheck(missingArchive); err == nil {
		t.Fatalf("expected archive missing stewardkit to fail closed, succeeded with %q", got)
	}
}

func TestScaffoldCIMarshalJSONRedactsSecretsWithoutMutation(t *testing.T) {
	const tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	const htmlMarker = "<script>&>"

	origAction := Action{
		RelPath:  ".github/workflows/ci-" + tok + ".yml",
		Status:   "created-" + tok,
		ByteSize: 128,
		Detail:   "wrote workflow " + htmlMarker + " token=" + tok,
	}
	orig := Report{
		OK:         true,
		RepoRoot:   "/tmp/repo-" + tok + "/" + htmlMarker,
		BaseBranch: "main-" + tok,
		DryRun:     true,
		Force:      false,
		Actions:    []Action{origAction},
	}

	var nilRep *Report
	if rc := nilRep.RedactedCopy(); rc.Actions == nil {
		t.Fatalf("(*Report)(nil).RedactedCopy() returned nil Actions")
	}

	for _, tc := range []struct {
		name string
		val  json.Marshaler
	}{
		{"Action", origAction},
		{"Report", orig},
	} {
		rawDirect, err := tc.val.MarshalJSON()
		if err != nil {
			t.Fatalf("%s: MarshalJSON failed: %v", tc.name, err)
		}
		textDirect := string(rawDirect)
		if strings.Contains(textDirect, tok) {
			t.Errorf("%s: MarshalJSON leaked raw secret token: %s", tc.name, textDirect)
		}
		if !strings.Contains(textDirect, htmlMarker) {
			t.Errorf("%s: MarshalJSON HTML-escaped %q: %s", tc.name, htmlMarker, textDirect)
		}
		if strings.Contains(textDirect, `\u003c`) || strings.Contains(textDirect, `\u003e`) || strings.Contains(textDirect, `\u0026`) {
			t.Errorf("%s: MarshalJSON unexpectedly escaped HTML chars: %s", tc.name, textDirect)
		}

		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("%s: json.Marshal failed: %v", tc.name, err)
		}
		if strings.Contains(string(raw), tok) {
			t.Errorf("%s: json.Marshal leaked raw secret token: %s", tc.name, string(raw))
		}
	}

	// Verify zero-value Report emits [] rather than null for actions and drifted.
	zeroRaw, err := json.Marshal(Report{})
	if err != nil {
		t.Fatalf("json.Marshal(Report{}) failed: %v", err)
	}
	if !strings.Contains(string(zeroRaw), `"actions":[]`) || !strings.Contains(string(zeroRaw), `"drifted":[]`) {
		t.Errorf("zero-value Report did not emit empty actions/drifted arrays: %s", string(zeroRaw))
	}

	// Verify non-mutating semantics on the original Report and Action.
	if !strings.Contains(orig.RepoRoot, tok) ||
		!strings.Contains(orig.BaseBranch, tok) ||
		!strings.Contains(orig.Actions[0].RelPath, tok) ||
		!strings.Contains(orig.Actions[0].Status, tok) ||
		!strings.Contains(orig.Actions[0].Detail, tok) ||
		!strings.Contains(origAction.RelPath, tok) ||
		!strings.Contains(origAction.Status, tok) ||
		!strings.Contains(origAction.Detail, tok) {
		t.Fatalf("RedactedCopy / MarshalJSON mutated original Report or Action: %+v", orig)
	}
}
