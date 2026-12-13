package sweepprep

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

func ampleDisk(_ string) (float64, error) {
	return 100.0, nil
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Test Author",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test Author",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func initProjectRepo(t *testing.T, baseDir string, mutCfg func(*config.Config)) (home, repo string) {
	t.Helper()
	home = filepath.Join(baseDir, "home")
	repo = filepath.Join(baseDir, "repo")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	cfg.Bar.RequireTestsDocParity = false
	cfg.Hygiene.MinFreeDiskGB = 0
	cfg.Git.DefaultBranch = "main"
	if mutCfg != nil {
		mutCfg(cfg)
	}
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := installer.SyncRepo(context.Background(), repo, installer.SyncOptions{Config: cfg}); err != nil {
		t.Fatalf("sync repo: %v", err)
	}

	writeFile(t, filepath.Join(repo, "src", "app.py"), "def greet() -> str:\n    return 'hello'\n")
	writeFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n")
	writeFile(t, filepath.Join(repo, "docs", "nits", "style.md"), "# Style Nits\n")

	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test Author")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "initial commit")
	runGitTest(t, repo, "checkout", "-b", "feat/work")

	return home, repo
}

func installTestSkills(t *testing.T, home string) {
	t.Helper()
	skillDir := filepath.Join(home, ".claude", "skills")
	specs := [][3]string{
		{"backend-architect", "agency-backend-architect", "Backend software architecture python engineering"},
		{"code-reviewer", "agency-code-reviewer", "Code reviewer review correctness quality"},
		{"appsec-engineer", "agency-appsec-engineer", "Application security audit appsec vulnerability"},
		{"performance-benchmarker", "agency-performance-benchmarker", "Expert performance testing and optimization specialist"},
		{"git-workflow-master", "agency-git-workflow-master", "Git workflow branching commits pull request"},
		{"reality-checker", "agency-reality-checker", "Independent triage evidence verification"},
	}
	for _, s := range specs {
		p := filepath.Join(skillDir, s[0], "SKILL.md")
		writeFile(t, p, "---\nname: "+s[1]+"\ndescription: "+s[2]+"\n---\n\n# "+s[1]+"\n")
	}
}

func findCheck(list []checks.CheckResult, name string) (checks.CheckResult, bool) {
	for _, c := range list {
		if c.Name == name {
			return c, true
		}
	}
	return checks.CheckResult{}, false
}

func TestPrepareSweepProjectHappyPathAndExemptFiltering(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	installTestSkills(t, home)

	writeFile(t, filepath.Join(repo, "src", "app.py"), "def greet_customer() -> str:\n    return 'hello world'\n")
	writeFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\n- updated\n")
	writeFile(t, filepath.Join(repo, "docs", "nits", "style.md"), "# Style Nits\n\n- nit\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "update app and exempt docs")

	outPath := filepath.Join(t.TempDir(), "nested", "handoff.md")
	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(outPath),
	})
	if err != nil {
		t.Fatalf("PrepareSweep failed: %v", err)
	}
	if !rep.OK {
		t.Fatalf("expected OK=true, got checks: %+v", rep.Checks)
	}
	if rep.Mode != config.ModeProject {
		t.Errorf("mode = %q, want project", rep.Mode)
	}
	if rep.Branch != "feat/work" {
		t.Errorf("branch = %q, want feat/work", rep.Branch)
	}
	if rep.ZeroChangeExit {
		t.Errorf("expected ZeroChangeExit=false")
	}
	if len(rep.ReviewableFiles) != 1 || rep.ReviewableFiles[0].Path != "src/app.py" {
		t.Errorf("reviewable_files = %+v, want [src/app.py]", rep.ReviewableFiles)
	}
	if len(rep.ExemptFiles) != 2 {
		t.Errorf("exempt_files = %+v, want 2 files", rep.ExemptFiles)
	}
	if strings.Contains(rep.DiffText, "docs/findings.md") || strings.Contains(rep.DiffText, "docs/nits/style.md") {
		t.Errorf("exempt files leaked into diff_text")
	}
	if !strings.Contains(rep.BundleMarkdown, "> Do not attempt to read .git/; the complete frozen diff is provided below.") {
		t.Errorf("missing .git/ guardrail banner in bundle")
	}
	if rep.BundlePath == nil {
		t.Fatalf("expected non-nil bundle_path")
	}
	writtenBytes, err := os.ReadFile(*rep.BundlePath)
	if err != nil {
		t.Fatalf("read written bundle: %v", err)
	}
	if string(writtenBytes) != rep.BundleMarkdown {
		t.Errorf("written bundle content mismatch")
	}

	// Verify auto-extracted symbol interaction ref
	foundAutoSym := false
	for _, ref := range rep.InteractionRefs {
		if ref.Query == "greet_customer" && ref.Source == "auto-symbol" && len(ref.Matches) > 0 {
			foundAutoSym = true
		}
	}
	if !foundAutoSym {
		t.Errorf("expected auto-symbol interaction ref for greet_customer, got %+v", rep.InteractionRefs)
	}

	// Verify exact JSON payload contract (non-null arrays, nullable fields, snake_case)
	payload := rep.ToJSONPayload()
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	for _, key := range []string{
		"ok", "mode", "orchestration_mode", "repo", "git_toplevel", "branch",
		"base_ref", "base_sha", "head_sha", "merge_base", "prev_sha", "dirty",
		"dirty_files", "checks", "reviewable_files", "exempt_files", "diff_stat",
		"diff_bytes", "incremental_diff_stat", "incremental_diff_bytes",
		"security_audit_enabled", "security_audit_required", "security_triggers",
		"performance_audit_enabled", "performance_audit_required", "performance_domains",
		"performance_triggers", "interaction_refs", "specialist_routing",
		"test_result", "prescreen_findings", "zero_change_exit", "bundle_path",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing expected JSON key %q", key)
		}
	}
	if m["prev_sha"] != nil {
		t.Errorf("expected prev_sha=null, got %v", m["prev_sha"])
	}
	if m["test_result"] != nil {
		t.Errorf("expected test_result=null, got %v", m["test_result"])
	}
	if _, ok := m["dirty_files"].([]any); !ok {
		t.Errorf("expected dirty_files JSON array, got %T", m["dirty_files"])
	}
	if _, ok := m["prescreen_findings"].([]any); !ok {
		t.Errorf("expected prescreen_findings JSON array, got %T", m["prescreen_findings"])
	}
}

func TestPrepareSweepZeroChangeExit(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	writeFile(t, filepath.Join(repo, "docs", "findings.md"), "# Findings\n\nOnly exempt change\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "exempt only change")

	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep failed: %v", err)
	}
	if !rep.ZeroChangeExit {
		t.Errorf("expected ZeroChangeExit=true")
	}
	if len(rep.ReviewableFiles) != 0 {
		t.Errorf("expected 0 reviewable files, got %+v", rep.ReviewableFiles)
	}
	if len(rep.ExemptFiles) != 1 || rep.ExemptFiles[0].Path != "docs/findings.md" {
		t.Errorf("expected docs/findings.md in exempt files, got %+v", rep.ExemptFiles)
	}
	if rep.DiffBytes != 0 || rep.DiffText != "" {
		t.Errorf("expected empty diff for zero-change exit")
	}
	if !strings.Contains(rep.BundleMarkdown, "_No non-exempt changes (zero-change exit)._") {
		t.Errorf("missing zero-change exit message in bundle")
	}
	if rep.SpecialistRouting != nil {
		t.Errorf("expected nil specialist_routing on zero-change exit")
	}
}

func TestPrepareSweepDirtyTreeDefaultBranchAndDetachedHead(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	runGitTest(t, repo, "checkout", "main")
	writeFile(t, filepath.Join(repo, "untracked.txt"), "dirty\n")

	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep failed: %v", err)
	}
	if !rep.Dirty || len(rep.DirtyFiles) != 1 || rep.DirtyFiles[0] != "untracked.txt" {
		t.Errorf("expected dirty untracked.txt, got dirty=%v files=%v", rep.Dirty, rep.DirtyFiles)
	}
	wt, ok := findCheck(rep.Checks, "working_tree")
	if !ok || wt.Status != checks.StatusWarn {
		t.Errorf("expected working_tree WARN, got %+v", wt)
	}
	bt, ok := findCheck(rep.Checks, "branch_target")
	if !ok || bt.Status != checks.StatusWarn {
		t.Errorf("expected branch_target WARN on main, got %+v", bt)
	}

	// Detached HEAD should pass branch_target
	_ = os.Remove(filepath.Join(repo, "untracked.txt"))
	headSHA := runGitTest(t, repo, "rev-parse", "HEAD")
	runGitTest(t, repo, "checkout", "--detach", headSHA)
	repDetached, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep detached failed: %v", err)
	}
	bt2, ok := findCheck(repDetached.Checks, "branch_target")
	if !ok || bt2.Status != checks.StatusPass || !strings.Contains(bt2.Detail, "detached HEAD") {
		t.Errorf("expected branch_target PASS detached HEAD, got %+v", bt2)
	}
}

func TestPrepareSweepPrevSHAAndGrepValidation(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)

	writeFile(t, filepath.Join(repo, "src", "app.py"), "def first_step() -> str:\n    return 'v1'\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "checkpoint 1")
	prevSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	writeFile(t, filepath.Join(repo, "src", "app.py"), "def first_step() -> str:\n    return 'v2'\n\ndef second_step() -> str:\n    return 'fix'\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "checkpoint 2")

	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:      home,
		DiskUsageFn:  ampleDisk,
		PrevSHA:      String(prevSHA),
		GrepPatterns: []string{"second_step", "no_such_needle_xyz"},
		AutoRefs:     Bool(false),
	})
	if err != nil {
		t.Fatalf("PrepareSweep with prev_sha failed: %v", err)
	}
	if rep.PrevSHA == nil || *rep.PrevSHA != prevSHA {
		t.Errorf("prev_sha = %v, want %s", rep.PrevSHA, prevSHA)
	}
	if !strings.Contains(rep.IncrementalDiffText, "second_step") {
		t.Errorf("expected second_step in incremental_diff_text")
	}
	if !strings.Contains(rep.BundleMarkdown, "## Incremental Fix Diff") {
		t.Errorf("missing Incremental Fix Diff heading")
	}
	if len(rep.InteractionRefs) != 2 {
		t.Fatalf("expected 2 grep interaction refs, got %+v", rep.InteractionRefs)
	}
	if rep.InteractionRefs[0].Query != "second_step" || len(rep.InteractionRefs[0].Matches) == 0 {
		t.Errorf("expected match for second_step, got %+v", rep.InteractionRefs[0])
	}
	if rep.InteractionRefs[1].Query != "no_such_needle_xyz" || len(rep.InteractionRefs[1].Matches) != 0 {
		t.Errorf("expected 0 matches for missing needle, got %+v", rep.InteractionRefs[1])
	}

	// Invalid refs and grep patterns rejected
	for _, badBase := range []string{"", "--option", "bad ref", "nonexistent-ref-xyz"} {
		_, err := PrepareSweep(context.Background(), repo, SweepOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			BaseRef:     String(badBase),
		})
		var spErr *SweepPrepError
		if !errors.As(err, &spErr) {
			t.Errorf("base=%q: expected SweepPrepError, got %v", badBase, err)
		}
	}
	for _, badGrep := range []string{"   ", "bad\x00pat", "bad\npat"} {
		_, err := PrepareSweep(context.Background(), repo, SweepOptions{
			HomeDir:      home,
			DiskUsageFn:  ampleDisk,
			GrepPatterns: []string{badGrep},
		})
		var spErr *SweepPrepError
		if !errors.As(err, &spErr) {
			t.Errorf("grep=%q: expected SweepPrepError, got %v", badGrep, err)
		}
	}
}

func TestPrepareSweepSecretRedactionAcrossBundleAndJSON(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	// Construct a synthetic high-confidence GitHub token without embedding it as a single literal.
	fakeSecret := "ghp_" + strings.Repeat("A1b2C3d4E", 4)
	writeFile(t, filepath.Join(repo, "src", "creds.py"), "TOKEN_VALUE = '"+fakeSecret+"'\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "commit synthetic secret")

	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:      home,
		DiskUsageFn:  ampleDisk,
		GrepPatterns: []string{"TOKEN_VALUE"},
	})
	if err != nil {
		t.Fatalf("PrepareSweep failed: %v", err)
	}
	if rep.OK {
		t.Errorf("expected OK=false when secret_scan fails")
	}
	secCheck, ok := findCheck(rep.Checks, "secret_scan")
	if !ok || secCheck.Status != checks.StatusFail {
		t.Errorf("expected secret_scan FAIL, got %+v", secCheck)
	}
	if strings.Contains(rep.BundleMarkdown, fakeSecret) {
		t.Fatalf("SECURITY FAILURE: raw secret leaked into BundleMarkdown!")
	}
	if !strings.Contains(rep.BundleMarkdown, "ghp_***REDACTED***") {
		t.Errorf("expected ghp_***REDACTED*** redaction marker in BundleMarkdown")
	}
	payloadBytes, err := json.Marshal(rep.ToJSONPayload())
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	if strings.Contains(string(payloadBytes), fakeSecret) {
		t.Fatalf("SECURITY FAILURE: raw secret leaked into JSON payload!")
	}

	// Even with --no-prescreens, bundle rendering must STILL unconditionally redact secrets!
	repNoPS, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:           home,
		DiskUsageFn:       ampleDisk,
		IncludePrescreens: Bool(false),
	})
	if err != nil {
		t.Fatalf("PrepareSweep no-prescreens failed: %v", err)
	}
	if strings.Contains(repNoPS.BundleMarkdown, fakeSecret) {
		t.Fatalf("SECURITY FAILURE: raw secret leaked into BundleMarkdown when --no-prescreens is set!")
	}
}

func TestPrepareSweepAuditTriggersPrescreenEscalationAndToggles(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	installTestSkills(t, home)

	// 1. Neutral diff: neither security nor performance audit required
	writeFile(t, filepath.Join(repo, "src", "math_util.py"), "def add_numbers(a: int, b: int) -> int:\n    return a + b\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "neutral math util")

	cleanRep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep clean failed: %v", err)
	}
	if !cleanRep.SecurityAuditEnabled || cleanRep.SecurityAuditRequired {
		t.Errorf("unexpected security audit state: enabled=%v required=%v", cleanRep.SecurityAuditEnabled, cleanRep.SecurityAuditRequired)
	}
	if !cleanRep.PerformanceAuditEnabled || cleanRep.PerformanceAuditRequired {
		t.Errorf("unexpected perf audit state: enabled=%v required=%v", cleanRep.PerformanceAuditEnabled, cleanRep.PerformanceAuditRequired)
	}

	// 2. perf_prescreen WARN on a neutral path escalates performance_audit_required=true
	writeFile(t, filepath.Join(repo, "src", "plain_helper.py"),
		"import subprocess\n\ndef run_all(items: list[str]) -> None:\n    for item in items:\n        subprocess.check_output(['echo', item])\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "add hot loop subprocess call")

	escRep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep escalated failed: %v", err)
	}
	if !escRep.PerformanceAuditRequired {
		t.Fatalf("expected perf_prescreen WARN to escalate PerformanceAuditRequired=true; checks=%+v", escRep.Checks)
	}
	foundPrescreenTrig := false
	for _, tr := range escRep.PerformanceTriggers {
		if tr.Category == "perf_prescreen" && tr.Path == "src/plain_helper.py" {
			foundPrescreenTrig = true
		}
	}
	if !foundPrescreenTrig {
		t.Errorf("expected perf_prescreen PerformanceTrigger on src/plain_helper.py, got %+v", escRep.PerformanceTriggers)
	}
	if len(escRep.PerformanceDomains) == 0 {
		t.Errorf("expected non-empty PerformanceDomains")
	}
	if !strings.Contains(escRep.BundleMarkdown, "**Audit Focus Areas:**") {
		t.Errorf("expected Audit Focus Areas checklist in bundle")
	}
	if escRep.SpecialistRouting == nil {
		t.Fatalf("expected specialist routing")
	}
	foundPerfDomain := false
	for _, d := range escRep.SpecialistRouting.Domains {
		if d.Domain == "performance-audit" && d.Matched && len(d.Matches) > 0 && d.Matches[0].Skill.Name == "agency-performance-benchmarker" {
			foundPerfDomain = true
		}
	}
	if !foundPerfDomain {
		t.Errorf("expected performance-audit domain routed to agency-performance-benchmarker, got %+v", escRep.SpecialistRouting.Domains)
	}

	// 3. Disable both bar.security_audit and bar.performance_audit in .stewardkit.toml
	cfg, err := config.Load(context.Background(), repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("load cfg: %v", err)
	}
	cfg.Bar.SecurityAudit = false
	cfg.Bar.PerformanceAudit = false
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "disable audit toggles")

	offRep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep toggles off failed: %v", err)
	}
	if offRep.SecurityAuditEnabled || offRep.SecurityAuditRequired {
		t.Errorf("expected security audit disabled")
	}
	if offRep.PerformanceAuditEnabled || offRep.PerformanceAuditRequired {
		t.Errorf("expected performance audit disabled")
	}
	if !strings.Contains(offRep.BundleMarkdown, "**Security Audit Required:** disabled (`bar.security_audit = false`)") {
		t.Errorf("missing disabled security audit banner")
	}
	if !strings.Contains(offRep.BundleMarkdown, "**Performance Audit Required:** disabled (`bar.performance_audit = false`)") {
		t.Errorf("missing disabled performance audit banner")
	}
}

func TestPrepareSweepOrchestrationModesAndNoSkills(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		wantSubstr string
	}{
		{"single-agent", "Advisory only (`orchestration_mode = single-agent`)"},
		{"subagents", "**Pause Required:** `require_specialist_skills = true`"},
		{"auto", "**Pause Required (when delegating):** `require_specialist_skills = true`"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			home, repo := initProjectRepo(t, t.TempDir(), func(cfg *config.Config) {
				cfg.OrchestrationMode = tc.mode
				cfg.RequireSpecialistSkills = true
			})
			// No skills installed -> unmatched domains trigger mode-aware pause/advisory rendering
			writeFile(t, filepath.Join(repo, "src", "service.py"), "def process_order() -> int:\n    return 42\n")
			runGitTest(t, repo, "add", "-A")
			runGitTest(t, repo, "commit", "-m", "add service")

			rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
			})
			if err != nil {
				t.Fatalf("PrepareSweep (%s) failed: %v", tc.mode, err)
			}
			if rep.OrchestrationMode != tc.mode {
				t.Errorf("orchestration_mode = %q, want %q", rep.OrchestrationMode, tc.mode)
			}
			if !strings.Contains(rep.BundleMarkdown, tc.wantSubstr) {
				t.Errorf("mode %s: bundle missing %q\n---\n%s", tc.mode, tc.wantSubstr, rep.BundleMarkdown)
			}

			// Verify --no-skills omits specialist routing
			repNoSk, err := PrepareSweep(context.Background(), repo, SweepOptions{
				HomeDir:       home,
				DiskUsageFn:   ampleDisk,
				IncludeSkills: Bool(false),
			})
			if err != nil {
				t.Fatalf("PrepareSweep no-skills failed: %v", err)
			}
			if repNoSk.SpecialistRouting != nil {
				t.Errorf("expected nil SpecialistRouting with IncludeSkills=false")
			}
		})
	}
}

func TestPrepareSweepGlobalAndExcludedModes(t *testing.T) {
	// 1. Global mode in a git repo (no .stewardkit.toml)
	base := t.TempDir()
	home := filepath.Join(base, "home")
	repo := filepath.Join(base, "global_repo")
	_ = os.MkdirAll(home, 0o755)
	_ = os.MkdirAll(repo, 0o755)

	writeFile(t, filepath.Join(repo, "app.py"), "x = 1\n")
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test Author")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "init")
	runGitTest(t, repo, "checkout", "-b", "feat/global")
	writeFile(t, filepath.Join(repo, "app.py"), "def compute_sum(a, b):\n    return a + b\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "update app")

	rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep global mode failed: %v", err)
	}
	if rep.Mode != config.ModeGlobal {
		t.Errorf("mode = %q, want global", rep.Mode)
	}
	if _, err := os.Stat(filepath.Join(repo, config.ConfigFilename)); !os.IsNotExist(err) {
		t.Errorf("global mode must stay zero-footprint (no .stewardkit.toml created)")
	}
	rs, ok := findCheck(rep.Checks, "repo_sync")
	if !ok || rs.Status != checks.StatusPass || !strings.Contains(rs.Detail, "global mode") {
		t.Errorf("expected repo_sync skipped in global mode, got %+v", rs)
	}

	// 2. Non-git folder returns SweepPrepError
	nonGit := filepath.Join(base, "non_git")
	_ = os.MkdirAll(nonGit, 0o755)
	_, err = PrepareSweep(context.Background(), nonGit, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	var spErr *SweepPrepError
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "not a git repository") {
		t.Errorf("expected not a git repository SweepPrepError, got %v", err)
	}

	// 3. Excluded mode returns SweepPrepError
	exclDir := filepath.Join(base, "excluded_repo")
	_ = os.MkdirAll(exclDir, 0o755)
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("UserConfigPath failed: %v", err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.ExcludePaths = []string{exclDir}
	ucOpts.Force = true
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig failed: %v", err)
	}
	_, err = PrepareSweep(context.Background(), exclDir, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "excluded") {
		t.Errorf("expected excluded SweepPrepError, got %v", err)
	}
}

func TestPrepareSweepOptInTestsAndSplitTestCmd(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	writeFile(t, filepath.Join(repo, "src", "app.py"), "def greet() -> str:\n    return 'hi'\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "update")

	// Guard: --test-cmd without --run-tests
	_, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		TestCmd:     String("go version"),
	})
	var spErr *SweepPrepError
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "--test-cmd requires --run-tests") {
		t.Errorf("expected --test-cmd guard error, got %v", err)
	}

	// Guard: --run-tests without configured command
	_, err = PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		RunTests:    true,
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "no test command configured") {
		t.Errorf("expected missing test command error, got %v", err)
	}

	// Passing opt-in test command using `go version` (cross-platform!)
	repPass, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		RunTests:    true,
		TestCmd:     String("go version"),
	})
	if err != nil {
		t.Fatalf("PrepareSweep --run-tests pass failed: %v", err)
	}
	if !repPass.OK || repPass.TestResult == nil || !repPass.TestResult.Passed {
		t.Fatalf("expected passing test result, got ok=%v res=%+v", repPass.OK, repPass.TestResult)
	}
	if !strings.Contains(repPass.BundleMarkdown, "## Verification & Test Run") {
		t.Errorf("missing Verification & Test Run section")
	}

	// Failing opt-in test command (`go tool nonexistent_tool_xyz`)
	repFail, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		RunTests:    true,
		TestCmd:     String("go tool nonexistent_tool_xyz"),
	})
	if err != nil {
		t.Fatalf("PrepareSweep --run-tests fail returned err: %v", err)
	}
	if repFail.OK || repFail.TestResult == nil || repFail.TestResult.Passed {
		t.Errorf("expected failing test result, got ok=%v res=%+v", repFail.OK, repFail.TestResult)
	}
	tcCheck, ok := findCheck(repFail.Checks, "test_suite")
	if !ok || tcCheck.Status != checks.StatusFail {
		t.Errorf("expected test_suite FAIL check, got %+v", tcCheck)
	}

	// splitTestCmd POSIX vs Windows tests
	gotPosix, err := splitTestCmd(`pytest -k "foo bar" 'baz\qux'`, true)
	if err != nil || len(gotPosix) != 4 || gotPosix[2] != "foo bar" || gotPosix[3] != `baz\qux` {
		t.Errorf("splitTestCmd posix = %v, err = %v", gotPosix, err)
	}
	gotWin, err := splitTestCmd(`C:\Python311\python.exe -m pytest "tests\unit tests"`, false)
	if err != nil || len(gotWin) != 4 || gotWin[0] != `C:\Python311\python.exe` || gotWin[3] != `tests\unit tests` {
		t.Errorf("splitTestCmd windows = %v, err = %v", gotWin, err)
	}
	if _, err := splitTestCmd(`pytest "unclosed`, true); err == nil {
		t.Errorf("expected error for unclosed quote")
	}
}

func TestPrepareBaselineSweepMultiChunkOutAndJSON(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	installTestSkills(t, home)

	writeFile(t, filepath.Join(repo, "src", "core", "a.py"), strings.Repeat("a", 120)+"\n")
	writeFile(t, filepath.Join(repo, "src", "core", "b.py"), strings.Repeat("b", 120)+"\n")
	writeFile(t, filepath.Join(repo, "src", "core", "big.py"), strings.Repeat("x", 400)+"\n")
	writeFile(t, filepath.Join(repo, "src", "auth", "token_store.py"), "TOKEN_TTL = 60\n")
	writeFile(t, filepath.Join(repo, "src", "cache", "query_cache.py"), "import re\nPAT = re.compile(r'foo')\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "add multi-subsystem files")

	outPath := filepath.Join(t.TempDir(), "baseline.md")
	rep, err := PrepareBaselineSweep(context.Background(), repo, BaselineOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		MaxBytes:    Int(200),
		OutPath:     String(outPath),
	})
	if err != nil {
		t.Fatalf("PrepareBaselineSweep failed: %v", err)
	}
	if !rep.OK {
		t.Fatalf("expected OK=true, checks=%+v", rep.Checks)
	}
	if rep.MaxBytes != 200 {
		t.Errorf("max_bytes = %d, want 200", rep.MaxBytes)
	}
	if rep.ExcludedFilesCount < 2 {
		t.Errorf("expected exempt files excluded (>=2), got %d", rep.ExcludedFilesCount)
	}
	if len(rep.Chunks) < 4 {
		t.Errorf("expected multiple subsystem chunks (>=4), got %d: %+v", len(rep.Chunks), rep.Chunks)
	}

	foundOversized := false
	foundPolicy := false
	for _, ch := range rep.Chunks {
		for _, f := range ch.Files {
			if f == "src/core/big.py" && ch.Oversized && len(ch.Files) == 1 {
				foundOversized = true
			}
			if f == ".stewardkit.toml" {
				foundPolicy = true
			}
			if f == "docs/findings.md" || f == "docs/nits/style.md" {
				t.Errorf("exempt file %s should not appear in baseline chunks", f)
			}
		}
	}
	if !foundOversized {
		t.Errorf("expected oversized single-file chunk for src/core/big.py")
	}
	if !foundPolicy {
		t.Errorf("expected .stewardkit.toml to remain non-exempt in baseline chunks")
	}
	if !rep.SecurityAuditRequired {
		t.Errorf("expected SecurityAuditRequired=true due to src/auth/token_store.py")
	}
	if !rep.PerformanceAuditRequired {
		t.Errorf("expected PerformanceAuditRequired=true due to src/cache/query_cache.py")
	}
	if rep.BundlePath == nil {
		t.Fatalf("expected BundlePath written")
	}
	if _, err := os.Stat(*rep.BundlePath); err != nil {
		t.Fatalf("expected baseline bundle file to exist: %v", err)
	}
	if !strings.Contains(rep.BundleMarkdown, "# Baseline Whole-Repo Sweep Bundle") {
		t.Errorf("missing baseline bundle title")
	}
	if !strings.Contains(rep.BundleMarkdown, "## Chunk Dispatch Plan") {
		t.Errorf("missing Chunk Dispatch Plan section")
	}

	// Verify JSON payload contract
	payload := rep.ToJSONPayload()
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal baseline json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		t.Fatalf("unmarshal baseline json: %v", err)
	}
	if m["baseline"] != true {
		t.Errorf("expected baseline=true in JSON")
	}
	if int(m["chunk_count"].(float64)) != len(rep.Chunks) {
		t.Errorf("chunk_count mismatch")
	}
	if _, hasTestRun := m["test_run"]; !hasTestRun {
		t.Errorf("expected test_run key in baseline JSON")
	}

	// Invalid max_bytes rejected
	_, err = PrepareBaselineSweep(context.Background(), repo, BaselineOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		MaxBytes:    Int(0),
	})
	var spErr *SweepPrepError
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "max_bytes") {
		t.Errorf("expected max_bytes SweepPrepError, got %v", err)
	}
}

func TestWriteBundleSafelySymlinkAndTraversalRejection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	base := t.TempDir()
	home, repo := initProjectRepo(t, base, nil)
	writeFile(t, filepath.Join(repo, "src", "app.py"), "def greet() -> str:\n    return 'safe'\n")
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "safe change")

	outsideDir := filepath.Join(base, "outside_escape")
	_ = os.MkdirAll(outsideDir, 0o755)
	escapeDir := filepath.Join(repo, "escape_dir")
	if err := os.Symlink(outsideDir, escapeDir); err != nil {
		t.Fatalf("symlink escape_dir: %v", err)
	}

	// 1. In-repo symlink followed by .. escaping outside repo (raw path without filepath.Clean collapsing ..)
	outsideTarget := filepath.Join(base, "outside.md")
	_, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(escapeDir + "/../../outside.md"),
	})
	var spErr *SweepPrepError
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "symlink") {
		t.Errorf("case 1: expected symlink SweepPrepError, got %v", err)
	}
	if _, statErr := os.Stat(outsideTarget); !os.IsNotExist(statErr) {
		t.Errorf("case 1: outside target must not be created")
	}

	// 2. External alias to repo traversing in-repo symlink
	repoAlias := filepath.Join(base, "repo_alias")
	if err := os.Symlink(repo, repoAlias); err != nil {
		t.Fatalf("symlink repo_alias: %v", err)
	}
	_, err = PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(filepath.Join(repoAlias, "escape_dir", "bundle.md")),
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "symlink") {
		t.Errorf("case 2: expected symlink SweepPrepError, got %v", err)
	}

	// 3. External alias targeting legitimate subdir inside repo succeeds
	legitAlias := filepath.Join(repoAlias, "artifacts", "bundle.md")
	repAlias, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(legitAlias),
	})
	if err != nil {
		t.Fatalf("case 3: legit via alias failed: %v", err)
	}
	if repAlias.BundlePath == nil {
		t.Fatalf("case 3: expected bundle_path")
	}

	// 4. Symlink cycle rejected
	loopA := filepath.Join(base, "loop_a")
	loopB := filepath.Join(base, "loop_b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	_, err = PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(filepath.Join(loopA, "bundle.md")),
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "symlink loop") {
		t.Errorf("case 4: expected symlink loop error, got %v", err)
	}

	// 5. Leaf symlink and leaf symlink with trailing x/.. rejected without touching victim
	victim := filepath.Join(base, "victim.txt")
	writeFile(t, victim, "untouched")
	leafLink := filepath.Join(base, "leaf_link.md")
	_ = os.Symlink(victim, leafLink)
	for _, p := range []string{leafLink, leafLink + "/x/.."} {
		_, err = PrepareSweep(context.Background(), repo, SweepOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			OutPath:     String(p),
		})
		if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "symlink") {
			t.Errorf("case 5 (%s): expected symlink error, got %v", p, err)
		}
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Errorf("victim file was modified!")
	}

	// 6. Directory target and empty output path rejected
	_, err = PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String(outsideDir),
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "regular file") {
		t.Errorf("case 6a: expected directory rejection, got %v", err)
	}
	_, err = PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
		OutPath:     String("   "),
	})
	if !errors.As(err, &spErr) || !strings.Contains(spErr.Error(), "non-empty") {
		t.Errorf("case 6b: expected empty out path rejection, got %v", err)
	}
}

func TestMarkdownRenderingSafetyAndFences(t *testing.T) {
	// Dynamic backtick fence escaping
	contentWithTicks := "before\n````python\ncode\n````\nafter"
	fenced := renderFencedBlock(contentWithTicks, "diff")
	if !strings.HasPrefix(fenced, "`````diff\n") || !strings.HasSuffix(fenced, "\n`````") {
		t.Errorf("expected 5-backtick fence, got:\n%s", fenced)
	}

	// Inline code with leading/trailing backticks and control chars
	inline := renderInlineCode("`a|b`\n\u202e")
	if !strings.HasPrefix(inline, "`` ") || !strings.HasSuffix(inline, " ``") {
		t.Errorf("expected space-padded double-backtick inline code, got %q", inline)
	}
	if strings.ContainsRune(inline, '\n') || strings.ContainsRune(inline, '\u202e') {
		t.Errorf("control characters leaked into inline code: %q", inline)
	}

	// Pipe escaping with preceding backslashes
	if got := escapeMDCell(`a|b\|c\\|d`); got != `a\|b\\\|c\\\\\|d` {
		t.Errorf("escapeMDCell = %q, want %q", got, `a\|b\\\|c\\\\\|d`)
	}

	// RenderHandoffBundle direct unit test with triggers & prescreens
	lineNo := 12
	rendered := RenderHandoffBundle(HandoffRenderInput{
		Mode:                     "project",
		Branch:                   "feat/test",
		BaseRef:                  "main",
		BaseSHA:                  strings.Repeat("a", 40),
		HeadSHA:                  strings.Repeat("b", 40),
		SecurityAuditEnabled:     true,
		SecurityAuditRequired:    true,
		SecurityTriggers:         []skills.SecurityTrigger{{Category: "auth_crypto", Path: "auth.go", Reasons: []string{"path matches auth"}}},
		PerformanceAuditEnabled:  true,
		PerformanceAuditRequired: true,
		PerformanceTriggers:      []skills.PerformanceTrigger{{Category: "db_query_hotpath", Path: "db.go", Reasons: []string{"SQL query"}}},
		PrescreenFindings: []prescreens.PrescreenFinding{
			{Category: "perf", RuleID: "perf-01", Severity: "WARN", Path: "db.go", Line: &lineNo, Summary: "hot loop", Snippet: "for x:"},
		},
	})
	for _, want := range []string{
		"# Frozen Review Handoff Bundle",
		"> Do not attempt to read .git/; the complete frozen diff is provided below.",
		"## Security Audit Trigger",
		"## Performance Audit Trigger",
		"**Audit Focus Areas:**",
		"## Static Pre-Screens",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered bundle missing %q", want)
		}
	}
}

func TestPrepareSweepFoldedCheckBarProtectedFiles(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), func(cfg *config.Config) {
		cfg.Bar.ProtectedFiles = []string{"LOCKED.txt"}
	})
	writeFile(t, filepath.Join(repo, "LOCKED.txt"), "initial\n")
	runGitTest(t, repo, "checkout", "main")
	writeFile(t, filepath.Join(repo, "LOCKED.txt"), "initial\n")
	runGitTest(t, repo, "add", "LOCKED.txt")
	runGitTest(t, repo, "commit", "-m", "add locked file on main")
	runGitTest(t, repo, "checkout", "feat/work")
	runGitTest(t, repo, "rebase", "main")
	writeFile(t, filepath.Join(repo, "LOCKED.txt"), "modified\n")
	runGitTest(t, repo, "add", "LOCKED.txt")
	runGitTest(t, repo, "commit", "-m", "modify protected file")

	repFail, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep failed: %v", err)
	}
	if repFail.OK {
		t.Errorf("expected OK=false when protected file is modified without AllowProtected")
	}
	pc, ok := findCheck(repFail.Checks, "protected_files")
	if !ok || pc.Status != checks.StatusFail {
		t.Errorf("expected protected_files FAIL, got %+v", pc)
	}

	repAllow, err := PrepareSweep(context.Background(), repo, SweepOptions{
		HomeDir:        home,
		DiskUsageFn:    ampleDisk,
		AllowProtected: true,
	})
	if err != nil {
		t.Fatalf("PrepareSweep AllowProtected failed: %v", err)
	}
	if !repAllow.OK {
		t.Errorf("expected OK=true with AllowProtected=true, checks=%+v", repAllow.Checks)
	}
	pcAllow, ok := findCheck(repAllow.Checks, "protected_files")
	if !ok || pcAllow.Status != checks.StatusWarn {
		t.Errorf("expected protected_files WARN with AllowProtected, got %+v", pcAllow)
	}
}

func TestPrepareSweepMonorepoBracketedSubdir(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	_ = os.MkdirAll(home, 0o755)
	mono := filepath.Join(base, "mono")
	pkgTenant := filepath.Join(mono, "packages", "[tenant]")
	pkgSibling := filepath.Join(mono, "packages", "t")
	_ = os.MkdirAll(pkgTenant, 0o755)
	_ = os.MkdirAll(pkgSibling, 0o755)

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatalf("default cfg: %v", err)
	}
	cfg.Bar.RequireTestsDocParity = false
	cfg.Hygiene.MinFreeDiskGB = 0
	cfg.Git.DefaultBranch = "main"
	if _, err := config.WriteConfig(pkgTenant, cfg, false); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := installer.SyncRepo(context.Background(), pkgTenant, installer.SyncOptions{Config: cfg}); err != nil {
		t.Fatalf("sync repo: %v", err)
	}
	writeFile(t, filepath.Join(pkgTenant, "service.py"), "TENANT = 1\n")
	writeFile(t, filepath.Join(pkgSibling, "unrelated.py"), "OTHER = 1\n")

	runGitTest(t, mono, "init", "-b", "main")
	runGitTest(t, mono, "config", "user.email", "test@example.com")
	runGitTest(t, mono, "config", "user.name", "Test Author")
	runGitTest(t, mono, "add", "-A")
	runGitTest(t, mono, "commit", "-m", "init mono")
	runGitTest(t, mono, "checkout", "-b", "feat/bracket")

	writeFile(t, filepath.Join(pkgTenant, "service.py"), "TENANT = 2\n")
	writeFile(t, filepath.Join(pkgSibling, "unrelated.py"), "OTHER = 2\n")
	runGitTest(t, mono, "add", "-A")
	runGitTest(t, mono, "commit", "-m", "update both")

	rep, err := PrepareSweep(context.Background(), pkgTenant, SweepOptions{
		HomeDir:     home,
		DiskUsageFn: ampleDisk,
	})
	if err != nil {
		t.Fatalf("PrepareSweep monorepo failed: %v", err)
	}
	if len(rep.ReviewableFiles) != 1 || rep.ReviewableFiles[0].Path != "service.py" {
		t.Errorf("expected only service.py in reviewable_files, got %+v", rep.ReviewableFiles)
	}
	if strings.Contains(rep.DiffText, "OTHER = 2") {
		t.Errorf("sibling glob-matching directory leaked into bracketed monorepo diff")
	}
}

func TestPrepareBaselineSweepTrackedSymlinkTrigger(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	linkPath := filepath.Join(repo, "src", "link_app.py")
	if err := os.Symlink("app.py", linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "track symlink")

	rep, err := PrepareBaselineSweep(context.Background(), repo, BaselineOptions{
		HomeDir:       home,
		DiskUsageFn:   ampleDisk,
		IncludeSkills: Bool(false),
	})
	if err != nil {
		t.Fatalf("PrepareBaselineSweep symlink failed: %v", err)
	}
	if !rep.SecurityAuditRequired {
		t.Errorf("expected tracked git symlink to trigger security_audit_required")
	}
	foundLinkTrig := false
	for _, ch := range rep.Chunks {
		for _, trig := range ch.SecurityTriggers {
			if trig.Category == "filesystem_symlink" && trig.Path == "src/link_app.py" {
				foundLinkTrig = true
			}
		}
	}
	if !foundLinkTrig {
		t.Errorf("expected filesystem_symlink trigger for src/link_app.py")
	}
}

func TestWriteBundleSafelyRejectsTrailingPathSeparator(t *testing.T) {
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	outBase := filepath.Join(t.TempDir(), "nonexistent_dir")
	candidates := []string{outBase + "/"}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, outBase+`\`)
	}
	for _, outPath := range candidates {
		_, err := PrepareSweep(context.Background(), repo, SweepOptions{
			HomeDir:     home,
			DiskUsageFn: ampleDisk,
			OutPath:     String(outPath),
		})
		if err == nil {
			t.Fatalf("PrepareSweep(--out %q) unexpectedly succeeded", outPath)
		}
		var spErr *SweepPrepError
		if !errors.As(err, &spErr) {
			t.Errorf("PrepareSweep(--out %q) expected *SweepPrepError, got %T: %v", outPath, err, err)
		}
		if _, statErr := os.Lstat(outBase); !os.IsNotExist(statErr) {
			t.Errorf("PrepareSweep(--out %q) unexpectedly materialized %s (err=%v)", outPath, outBase, statErr)
		}
	}
}

func TestPosixPathMatchRollingDPParity(t *testing.T) {
	cases := []struct {
		normRel string
		pattern string
		want    bool
	}{
		// Basic wildcards (*, ?, bracket classes) and suffix anchoring
		{"src/foo/bar.py", "*.py", true},
		{"src/foo/bar.py", "bar.py", true},
		{"src/foo/bar.py", "foo/bar.py", true},
		{"src/foo/bar.py", "foo/b?r.py", true},
		{"src/foo/bar.py", "foo/b[a-c]r.py", true},
		{"src/foo/bar.py", "foo/b[!a-c]r.py", false},
		{"src/foo/bar.py", "other/bar.py", false},
		{"bar.py", "foo/bar.py", false},

		// Anchored leading slash & empty patterns fail to match relative paths
		{"src/foo/bar.py", "", false},
		{"src/foo/bar.py", "/", false},
		{"src/foo/bar.py", "/src/foo/bar.py", false},
		{"src/foo/bar.py", "/src/**/bar.py", false},

		// Trailing slashes trimmed
		{"src/foo/bar.py", "foo/bar.py/", true},
		{"src/foo/bar.py", "src/**/bar.py/", true},

		// ** matching zero, one, and many segments (leading, middle, trailing, multiple)
		{"a/b", "**", true},
		{"a/b", "**/**", true},
		{"foo", "**/foo", true},
		{"a/b/foo", "**/foo", true},
		{"bar/foo", "foo/**", true},
		{"bar/foo/baz/qux", "foo/**", true},
		{"x/a/b", "a/**/b", true},
		{"x/a/y/z/b", "a/**/b", true},
		{"a/b/c", "a/**/b", false},
		{"p/a/q/b/r/c", "a/**/b/**/c", true},
		{"p/a/b/c", "a/**/b/**/c", true},
		{"p/a/q/b/r/d", "a/**/b/**/c", false},
		{"tests/fixtures/deep/sub/test_x.py", "**/fixtures/**/*.py", true},
		{"tests/fixtures/test_x.py", "**/fixtures/**/*.py", true},
		{"tests/other/test_x.py", "**/fixtures/**/*.py", false},
		{"a/b/c.txt", "a/**/c.?", false},
		{"a/b/c.x", "a/**/c.?", true},
	}

	for _, tc := range cases {
		if got := posixPathMatch(tc.normRel, tc.pattern); got != tc.want {
			t.Errorf("posixPathMatch(%q, %q) = %v, want %v", tc.normRel, tc.pattern, got, tc.want)
		}
		compiled := compileIgnoreGlobs([]string{tc.pattern})
		gotCompiled := compiled[0].matchPosixSegs(splitPathSegRunes(tc.normRel))
		if gotCompiled != tc.want {
			t.Errorf("compiled matchPosixSegs(%q, %q) = %v, want %v", tc.normRel, tc.pattern, gotCompiled, tc.want)
		}
	}
}

func TestBaselineCrossChunkSkillMatchCacheParity(t *testing.T) {
	home := t.TempDir()
	skillDir := filepath.Join(home, ".claude", "skills", "backend-arch")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(skillDir, "SKILL.md"), "---\nname: agency-backend-architect\ndescription: Backend software architecture engineering and code reviewer\n---\n# Backend\n")

	inv, err := skills.DiscoverSkills(context.Background(), skills.DiscoverOptions{
		HomeDir:        home,
		IncludeManaged: false,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills: %v", err)
	}

	cache := make(map[skillMatchCacheKey][]skills.SkillMatch)
	chunkSets := [][]string{
		{"src/alpha.py", "src/alpha_helper.py"},
		{"src/beta.go", "src/beta_helper.go"},
		{"docs/guide.md", "src/gamma.py"},
	}
	for i, files := range chunkSets {
		opts := skills.MatchFromPathsOptions{
			SecuritySensitive:    i == 0,
			SecurityFiles:        []string{"src/alpha.py"},
			PerformanceSensitive: i == 1,
			PerformanceFiles:     []string{"src/beta.go"},
			IncludeCodeReview:    skills.Bool(true),
			Limit:                3,
		}
		want, err := skills.MatchSkillsFromPaths(files, inv, opts)
		if err != nil {
			t.Fatalf("MatchSkillsFromPaths chunk %d: %v", i, err)
		}
		got, err := matchChunkSkillsCached(files, inv, opts, cache)
		if err != nil {
			t.Fatalf("matchChunkSkillsCached chunk %d: %v", i, err)
		}
		if len(got.Domains) != len(want.Domains) || len(got.UnmatchedDomains) != len(want.UnmatchedDomains) || got.PauseRequired != want.PauseRequired {
			t.Fatalf("chunk %d routing mismatch:\ngot:  %+v\nwant: %+v", i, got, want)
		}
		for d := range want.Domains {
			if got.Domains[d].Domain != want.Domains[d].Domain ||
				got.Domains[d].Query != want.Domains[d].Query ||
				got.Domains[d].Matched != want.Domains[d].Matched ||
				len(got.Domains[d].Matches) != len(want.Domains[d].Matches) {
				t.Errorf("chunk %d domain %d mismatch: got=%+v want=%+v", i, d, got.Domains[d], want.Domains[d])
			}
		}
	}
	if len(cache) == 0 {
		t.Errorf("expected cross-chunk skill match cache to be populated")
	}
}

// TestSweepPrepHelperEmitBoundarySecrets is an inert helper re-executed by
// TestRunOptInTestsRedactsSecretsAcross16KiBTailBoundary via os.Args[0] to emit
// deterministic >16 KiB output with secrets straddling the 16 KiB tail boundary.
func TestSweepPrepHelperEmitBoundarySecrets(t *testing.T) {
	mode := os.Getenv("STEWARDKIT_TEST_EMIT_BOUNDARY_MODE")
	if mode == "" {
		return
	}
	pat := "ghp_" + strings.Repeat("Z9y8X7w6V5", 4)
	pemHdr := "-----BEGIN " + "PRIVATE KEY-----"
	pemFtr := "-----END " + "PRIVATE KEY-----"
	pemSecretLine := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" + "SecretKeyBody99"
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"

	var payload string
	switch mode {
	case "pat":
		// Place the PAT so its prefix ("ghp_" + first 8 chars) falls BEFORE the
		// 16 KiB tail boundary and its trailing 32 chars fall AFTER the boundary.
		prefix := strings.Repeat("A", 8192) + "\ntoken="
		suffix := strings.Repeat("B", maxTestOutputBytes-32)
		payload = prefix + pat + "\n" + suffix
	case "pem":
		// Place the PEM header + early body lines BEFORE the 16 KiB tail boundary
		// and remaining body lines + footer AFTER the boundary.
		prefix := strings.Repeat("P", 6000) + "\n"
		pemBlock := pemHdr + "\n" +
			strings.Repeat(pemSecretLine+"\n", 10) +
			pemFtr + "\n"
		suffix := strings.Repeat("Q", maxTestOutputBytes-256)
		payload = prefix + pemBlock + suffix
	case "url":
		// Place email-username and '@'-in-password URLs straddling the 16 KiB tail boundary.
		prefix := strings.Repeat("U", 8192) + "\nremote="
		urls := "https://alice@corp.com:" + emailPass + "@github.com/org/repo.git " +
			"https://user:" + atPass + "@github.com/org/repo.git\n"
		suffix := strings.Repeat("V", maxTestOutputBytes-len(urls)+20)
		payload = prefix + urls + suffix
	}
	_, _ = os.Stdout.WriteString(payload)
}

func TestRunOptInTestsRedactsSecretsAcross16KiBTailBoundary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	home, repo := initProjectRepo(t, t.TempDir(), nil)
	writeFile(t, filepath.Join(repo, "src", "app.py"), "def greet() -> str:\n    return 'boundary'\n")

	cfg, err := config.Load(context.Background(), repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Tests.Command = []string{exe, "-test.run=^TestSweepPrepHelperEmitBoundarySecrets$"}
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	runGitTest(t, repo, "add", "-A")
	runGitTest(t, repo, "commit", "-m", "configure boundary secret test command")

	pat := "ghp_" + strings.Repeat("Z9y8X7w6V5", 4)
	pemSecretFragment := "SecretKeyBody99"
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"

	cases := []struct {
		mode        string
		wantPresent string
		wantAbsent  []string
	}{
		{
			mode:        "pat",
			wantPresent: "ghp_***REDACTED***",
			wantAbsent:  []string{pat, "Z9y8X7w6V5"},
		},
		{
			mode:        "pem",
			wantPresent: "***REDACTED PEM KEY MATERIAL***",
			wantAbsent:  []string{pemSecretFragment, "MIIEvQIBADAN"},
		},
		{
			mode:        "url",
			wantPresent: "***REDACTED***@github.com/org/repo.git",
			wantAbsent:  []string{"alice@corp.com", emailPass, atPass, "user:p@"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("STEWARDKIT_TEST_EMIT_BOUNDARY_MODE", tc.mode)
			rep, err := PrepareSweep(context.Background(), repo, SweepOptions{
				HomeDir:     home,
				DiskUsageFn: ampleDisk,
				RunTests:    true,
			})
			if err != nil {
				t.Fatalf("PrepareSweep(%s) failed: %v", tc.mode, err)
			}
			if rep.TestResult == nil {
				t.Fatalf("expected non-nil TestResult")
			}
			if !rep.TestResult.Truncated {
				t.Fatalf("expected TestResult.Truncated=true for >16 KiB output")
			}
			if len(rep.TestResult.OutputExcerpt) > maxTestOutputBytes {
				t.Fatalf("OutputExcerpt exceeded %d bytes: got %d", maxTestOutputBytes, len(rep.TestResult.OutputExcerpt))
			}
			if !strings.Contains(rep.TestResult.OutputExcerpt, tc.wantPresent) {
				t.Errorf("OutputExcerpt missing expected redaction marker %q in mode %s", tc.wantPresent, tc.mode)
			}

			jsonBytes, err := json.Marshal(rep.ToJSONPayload())
			if err != nil {
				t.Fatalf("json.Marshal(ToJSONPayload): %v", err)
			}
			jsonStr := string(jsonBytes)

			for _, secret := range tc.wantAbsent {
				if strings.Contains(rep.TestResult.OutputExcerpt, secret) {
					t.Errorf("OutputExcerpt leaked secret fragment %q in mode %s", secret, tc.mode)
				}
				if strings.Contains(rep.BundleMarkdown, secret) {
					t.Errorf("BundleMarkdown leaked secret fragment %q in mode %s", secret, tc.mode)
				}
				if strings.Contains(jsonStr, secret) {
					t.Errorf("ToJSONPayload JSON leaked secret fragment %q in mode %s", secret, tc.mode)
				}
			}
		})
	}

	// Verify clean <= 16 KiB output stays byte-identical with truncated=false and
	// tailBuffer retains >= 4 KiB lookback even on 4096+1 chunk boundary drops.
	clean := []byte("all 12 tests passed\n")
	gotClean, gotTrunc := sanitizeAndTruncateTailUTF8(clean, maxTestOutputBytes, false, false)
	if gotTrunc || gotClean != string(clean) {
		t.Fatalf("clean output altered: got=%q trunc=%v", gotClean, gotTrunc)
	}

	tb := &tailBuffer{
		minKeep: maxTestOutputBytes + 4096,
		maxKeep: maxTestOutputBytes + 8192,
	}
	for i := 0; i < 6; i++ {
		tb.writeChunk([]byte(strings.Repeat("x", 4096)))
	}
	tb.writeChunk([]byte("z"))
	snap, streamTrunc, headDropped := tb.snapshot()
	if !streamTrunc || !headDropped {
		t.Fatalf("expected streamTrunc=true and headDropped=true, got %v/%v", streamTrunc, headDropped)
	}
	if len(snap) < maxTestOutputBytes+4096 || len(snap) > maxTestOutputBytes+8192 {
		t.Fatalf("tailBuffer snapshot len=%d outside [%d, %d]", len(snap), maxTestOutputBytes+4096, maxTestOutputBytes+8192)
	}
}

func TestSweepPrepGitErrDetailRedactsSecretsAndURLUserinfo(t *testing.T) {
	pat := "ghp_" + strings.Repeat("K1l2M3n4P5", 4)
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"
	shortPass := "pw12"

	stderrMsg := gitErrDetail(gitutil.RunResult{
		ExitCode: 128,
		Stderr: "fatal: unable to access https://alice@corp.com:" + emailPass + "@github.com/org/repo.git " +
			"or https://user:" + atPass + "@github.com/org/repo.git " +
			"or https://u:" + shortPass + "@gitlab.com/a/b.git with " + pat,
	}, errors.New("exit status 128"))

	for _, secret := range []string{"alice@corp.com", emailPass, atPass, shortPass, pat} {
		if strings.Contains(stderrMsg, secret) {
			t.Fatalf("sweepprep.gitErrDetail leaked secret %q: %q", secret, stderrMsg)
		}
	}
	if strings.Count(stderrMsg, "https://***REDACTED***@github.com/org/repo.git") != 2 ||
		!strings.Contains(stderrMsg, "https://***REDACTED***@gitlab.com/a/b.git") ||
		!strings.Contains(stderrMsg, "ghp_***REDACTED***") {
		t.Fatalf("unexpected redacted sweepprep.gitErrDetail output: %q", stderrMsg)
	}

	errMsg := gitErrDetail(gitutil.RunResult{ExitCode: -1}, errors.Join(
		context.DeadlineExceeded,
		errors.New("https://alice@corp.com:"+emailPass+"@github.com/org/repo.git "+pat),
	))
	for _, secret := range []string{"alice@corp.com", emailPass, pat} {
		if strings.Contains(errMsg, secret) {
			t.Fatalf("sweepprep.gitErrDetail err branch leaked secret %q: %q", secret, errMsg)
		}
	}
}
