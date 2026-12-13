package checkbar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func runGitTest(t *testing.T, cwd string, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-C", cwd}, args...)
	cmd := exec.Command("git", cmdArgs...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test User",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test User",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, cwd, err, string(out))
	}
	return string(out)
}

func initGitRepoTest(t *testing.T, dir, defaultBranch string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, dir, "init", "-b", defaultBranch)
	runGitTest(t, dir, "config", "user.name", "Test User")
	runGitTest(t, dir, "config", "user.email", "test@example.com")
}

func writeFileTest(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

type projectConfigOpts struct {
	defaultBranch         string
	protectedFiles        []string
	exemptReviewFiles     []string
	noTestFiguresInDocs   bool
	requireTestsDocParity bool
	realCasesOnly         bool
	performanceAudit      bool
	checkDocReaders       bool
	docsTests             string
	testRoots             []string
}

func defaultProjectConfigOpts() projectConfigOpts {
	return projectConfigOpts{
		defaultBranch:         "main",
		protectedFiles:        []string{},
		exemptReviewFiles:     []string{"docs/findings.md", "docs/nits"},
		noTestFiguresInDocs:   true,
		requireTestsDocParity: false,
		realCasesOnly:         false,
		performanceAudit:      true,
		checkDocReaders:       true,
		docsTests:             "docs/tests.md",
		testRoots:             []string{"tests"},
	}
}

func writeProjectConfigTest(t *testing.T, repo string, o projectConfigOpts) {
	t.Helper()
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatalf("DefaultConfigForProfile failed: %v", err)
	}
	cfg.Git.DefaultBranch = o.defaultBranch
	cfg.Docs.Tests = o.docsTests
	cfg.Bar.ProtectedFiles = o.protectedFiles
	if cfg.Bar.ProtectedFiles == nil {
		cfg.Bar.ProtectedFiles = []string{}
	}
	cfg.Bar.ExemptReviewFiles = o.exemptReviewFiles
	if cfg.Bar.ExemptReviewFiles == nil {
		cfg.Bar.ExemptReviewFiles = []string{}
	}
	cfg.Bar.NoTestFiguresInDocs = o.noTestFiguresInDocs
	cfg.Bar.RequireTestsDocParity = o.requireTestsDocParity
	cfg.Bar.RealCasesOnly = o.realCasesOnly
	cfg.Bar.PerformanceAudit = o.performanceAudit
	cfg.Tests.Roots = o.testRoots
	if len(cfg.Tests.Roots) == 0 {
		cfg.Tests.Roots = []string{"tests"}
	}
	cfg.Tests.CheckDocReaders = o.checkDocReaders
	if _, err := config.WriteConfig(repo, cfg, true); err != nil {
		t.Fatalf("WriteConfig failed: %v", err)
	}
}

func findCheck(t *testing.T, list []checks.CheckResult, name string) checks.CheckResult {
	t.Helper()
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, list)
	return checks.CheckResult{}
}

func TestCheckBarProtectedFilesCommittedStagedRenameAndAllowOverride(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Committed diff + --allow-protected override
	repo := filepath.Join(tmp, "repo")
	initGitRepoTest(t, repo, "main")
	writeFileTest(t, repo, "config/policy.toml", "v = 1\n")
	writeFileTest(t, repo, "src/app.py", "x = 1\n")
	writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
	cfgOpts := defaultProjectConfigOpts()
	cfgOpts.protectedFiles = []string{"config/policy.toml"}
	writeProjectConfigTest(t, repo, cfgOpts)
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "initial")

	runGitTest(t, repo, "checkout", "-b", "feat/change")

	// Clean branch passes
	cleanRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("clean RunCheckBar failed: %v", err)
	}
	if !cleanRep.OK || len(cleanRep.ProtectedViolations) != 0 {
		t.Fatalf("expected clean PASS, got ok=%v violations=%v", cleanRep.OK, cleanRep.ProtectedViolations)
	}

	// Invalid base refs rejected cleanly with CheckBarError
	for _, badBase := range []string{"", "-n", "--all", "main branch", "main\nHEAD", "nonexistent-ref"} {
		_, err := RunCheckBar(ctx, repo, Options{BaseRef: String(badBase), HomeDir: home})
		var cbe *CheckBarError
		if !errors.As(err, &cbe) {
			t.Errorf("base ref %q: expected CheckBarError, got %T (%v)", badBase, err, err)
		}
	}

	// Unstaged edit to protected file fails
	writeFileTest(t, repo, "config/policy.toml", "v = 2\n")
	wtRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("wt RunCheckBar failed: %v", err)
	}
	if wtRep.OK || len(wtRep.ProtectedViolations) != 1 || wtRep.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("expected unstaged protected FAIL, got ok=%v violations=%v", wtRep.OK, wtRep.ProtectedViolations)
	}
	if wtRep.Checks[0].Status != checks.StatusFail {
		t.Errorf("checks[0].Status = %q, want FAIL", wtRep.Checks[0].Status)
	}

	// Committed edit fails by default, downgrades to WARN with AllowProtected=true
	runGitTest(t, repo, "add", "config/policy.toml")
	runGitTest(t, repo, "commit", "-m", "edit protected")
	commitRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("commit RunCheckBar failed: %v", err)
	}
	if commitRep.OK || len(commitRep.ProtectedViolations) != 1 || commitRep.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("expected committed protected FAIL, got ok=%v violations=%v", commitRep.OK, commitRep.ProtectedViolations)
	}

	allowedRep, err := RunCheckBar(ctx, repo, Options{AllowProtected: true, HomeDir: home})
	if err != nil {
		t.Fatalf("allowed RunCheckBar failed: %v", err)
	}
	if !allowedRep.OK || len(allowedRep.ProtectedViolations) != 1 || allowedRep.Checks[0].Status != checks.StatusWarn {
		t.Fatalf("expected allowed WARN ok=true, got ok=%v status=%q violations=%v", allowedRep.OK, allowedRep.Checks[0].Status, allowedRep.ProtectedViolations)
	}

	// 2. Staged rename AND committed rename away from protected path are both caught
	renameRepo := filepath.Join(tmp, "rename_repo")
	initGitRepoTest(t, renameRepo, "main")
	writeFileTest(t, renameRepo, "config/policy.toml", "rule = 1\n")
	writeFileTest(t, renameRepo, "docs/tests.md", "# Tests\n")
	writeProjectConfigTest(t, renameRepo, cfgOpts)
	runGitTest(t, renameRepo, "add", ".")
	runGitTest(t, renameRepo, "commit", "-m", "init")
	runGitTest(t, renameRepo, "checkout", "-b", "feat/rename")

	runGitTest(t, renameRepo, "mv", "config/policy.toml", "moved_policy.toml")
	stagedRenameRep, err := RunCheckBar(ctx, renameRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("staged rename failed: %v", err)
	}
	if stagedRenameRep.OK || len(stagedRenameRep.ProtectedViolations) != 1 || stagedRenameRep.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("staged rename not caught: ok=%v violations=%v", stagedRenameRep.OK, stagedRenameRep.ProtectedViolations)
	}

	runGitTest(t, renameRepo, "commit", "-m", "rename protected")
	committedRenameRep, err := RunCheckBar(ctx, renameRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("committed rename failed: %v", err)
	}
	if committedRenameRep.OK || len(committedRenameRep.ProtectedViolations) != 1 || committedRenameRep.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("committed rename not caught: ok=%v violations=%v", committedRenameRep.OK, committedRenameRep.ProtectedViolations)
	}

	// 3. Monorepo subdir scoping + POSIX literal backslash safety
	mono := filepath.Join(tmp, "mono")
	initGitRepoTest(t, mono, "main")
	pkgA := filepath.Join(mono, "packages", "pkg_a")
	pkgB := filepath.Join(mono, "packages", "pkg_b")
	for _, pkg := range []string{pkgA, pkgB} {
		writeFileTest(t, pkg, "config/policy.toml", "ok = true\n")
		writeFileTest(t, pkg, "docs/tests.md", "# Tests\n")
		writeProjectConfigTest(t, pkg, cfgOpts)
	}
	runGitTest(t, mono, "add", ".")
	runGitTest(t, mono, "commit", "-m", "init mono")
	runGitTest(t, mono, "checkout", "-b", "feat/pkg-b")

	writeFileTest(t, pkgB, "config/policy.toml", "ok = false\n")
	if runtime.GOOS != "windows" {
		// Literal backslash filename inside pkg_a must NOT falsely match config/policy.toml
		if err := os.WriteFile(filepath.Join(pkgA, `config\policy.toml`), []byte("literal backslash\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pkgARep, err := RunCheckBar(ctx, pkgA, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("pkgA RunCheckBar failed: %v", err)
	}
	if !pkgARep.OK || len(pkgARep.ProtectedViolations) != 0 {
		t.Errorf("pkgA should PASS, got ok=%v violations=%v", pkgARep.OK, pkgARep.ProtectedViolations)
	}

	pkgBRep, err := RunCheckBar(ctx, pkgB, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("pkgB RunCheckBar failed: %v", err)
	}
	if pkgBRep.OK || len(pkgBRep.ProtectedViolations) != 1 || pkgBRep.ProtectedViolations[0] != "config/policy.toml" {
		t.Errorf("pkgB should FAIL on config/policy.toml, got ok=%v violations=%v", pkgBRep.OK, pkgBRep.ProtectedViolations)
	}
}

func TestCheckBarProtectedFilesUntrackedDirsMergeBaseIgnorecaseAndAdvisories(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Untracked protected file inside a newly created untracked dir + status.showUntrackedFiles=no
	untrackedRepo := filepath.Join(tmp, "untracked_dir_repo")
	initGitRepoTest(t, untrackedRepo, "main")
	writeFileTest(t, untrackedRepo, "docs/tests.md", "# Tests\n")
	cfgOpts := defaultProjectConfigOpts()
	cfgOpts.protectedFiles = []string{"config/policy.toml"}
	writeProjectConfigTest(t, untrackedRepo, cfgOpts)
	runGitTest(t, untrackedRepo, "add", ".")
	runGitTest(t, untrackedRepo, "commit", "-m", "initial")
	runGitTest(t, untrackedRepo, "checkout", "-b", "feat/add-untracked")

	writeFileTest(t, untrackedRepo, "config/policy.toml", "secret = 1\n")

	repUntracked, err := RunCheckBar(ctx, untrackedRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if repUntracked.OK || len(repUntracked.ProtectedViolations) != 1 || repUntracked.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("untracked protected file missed: ok=%v violations=%v", repUntracked.OK, repUntracked.ProtectedViolations)
	}

	runGitTest(t, untrackedRepo, "config", "status.showUntrackedFiles", "no")
	repHidden, err := RunCheckBar(ctx, untrackedRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if repHidden.OK || len(repHidden.ProtectedViolations) != 1 || repHidden.ProtectedViolations[0] != "config/policy.toml" {
		t.Fatalf("untracked protected file missed with showUntrackedFiles=no: ok=%v violations=%v", repHidden.OK, repHidden.ProtectedViolations)
	}

	// 2. Diverged branch merge-base
	mbRepo := filepath.Join(tmp, "merge_base_repo")
	initGitRepoTest(t, mbRepo, "main")
	writeFileTest(t, mbRepo, "docs/intent.md", "v1\n")
	writeFileTest(t, mbRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, mbRepo, "src/app.py", "a = 1\n")
	mbOpts := defaultProjectConfigOpts()
	mbOpts.protectedFiles = []string{"docs/intent.md"}
	writeProjectConfigTest(t, mbRepo, mbOpts)
	runGitTest(t, mbRepo, "add", ".")
	runGitTest(t, mbRepo, "commit", "-m", "base commit")

	runGitTest(t, mbRepo, "checkout", "-b", "feat/clean")
	writeFileTest(t, mbRepo, "src/app.py", "a = 2\n")
	runGitTest(t, mbRepo, "add", "src/app.py")
	runGitTest(t, mbRepo, "commit", "-m", "feature work")

	runGitTest(t, mbRepo, "checkout", "main")
	writeFileTest(t, mbRepo, "docs/intent.md", "v2 approved on main\n")
	runGitTest(t, mbRepo, "add", "docs/intent.md")
	runGitTest(t, mbRepo, "commit", "-m", "approved intent update on main")

	runGitTest(t, mbRepo, "checkout", "feat/clean")
	cleanDiverged, err := RunCheckBar(ctx, mbRepo, Options{BaseRef: String("main"), HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !cleanDiverged.OK || len(cleanDiverged.ProtectedViolations) != 0 {
		t.Fatalf("clean diverged branch falsely failed: ok=%v violations=%v", cleanDiverged.OK, cleanDiverged.ProtectedViolations)
	}

	writeFileTest(t, mbRepo, "docs/intent.md", "unapproved branch edit\n")
	runGitTest(t, mbRepo, "add", "docs/intent.md")
	runGitTest(t, mbRepo, "commit", "-m", "unapproved branch edit")
	dirtyDiverged, err := RunCheckBar(ctx, mbRepo, Options{BaseRef: String("main"), HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if dirtyDiverged.OK || len(dirtyDiverged.ProtectedViolations) != 1 || dirtyDiverged.ProtectedViolations[0] != "docs/intent.md" {
		t.Fatalf("dirty diverged branch missed: ok=%v violations=%v", dirtyDiverged.OK, dirtyDiverged.ProtectedViolations)
	}

	// 3. core.ignorecase=true vs false
	caseRepo := filepath.Join(tmp, "ignorecase_repo")
	initGitRepoTest(t, caseRepo, "main")
	writeFileTest(t, caseRepo, "docs/tests.md", "# Tests\n")
	caseOpts := defaultProjectConfigOpts()
	caseOpts.protectedFiles = []string{"policy/intent.md"}
	writeProjectConfigTest(t, caseRepo, caseOpts)
	runGitTest(t, caseRepo, "add", ".")
	runGitTest(t, caseRepo, "commit", "-m", "init")
	runGitTest(t, caseRepo, "checkout", "-b", "feat/case")

	writeFileTest(t, caseRepo, "POLICY/INTENT.MD", "case variant\n")

	runGitTest(t, caseRepo, "config", "core.ignorecase", "true")
	ciRep, err := RunCheckBar(ctx, caseRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if ciRep.OK || len(ciRep.ProtectedViolations) != 1 || ciRep.ProtectedViolations[0] != "POLICY/INTENT.MD" {
		t.Fatalf("core.ignorecase=true missed violation: ok=%v violations=%v", ciRep.OK, ciRep.ProtectedViolations)
	}

	runGitTest(t, caseRepo, "config", "core.ignorecase", "false")
	csRep, err := RunCheckBar(ctx, caseRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !csRep.OK || len(csRep.ProtectedViolations) != 0 {
		t.Fatalf("core.ignorecase=false falsely flagged: ok=%v violations=%v", csRep.OK, csRep.ProtectedViolations)
	}

	// 4. Unborn HEAD emits advisory WARN (ok=true when no protected file touched)
	unbornRepo := filepath.Join(tmp, "unborn_repo")
	initGitRepoTest(t, unbornRepo, "main")
	writeFileTest(t, unbornRepo, "docs/tests.md", "# Tests\n")
	writeProjectConfigTest(t, unbornRepo, cfgOpts)
	unbornRep, err := RunCheckBar(ctx, unbornRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !unbornRep.OK {
		t.Fatalf("unborn HEAD expected ok=true, got checks=%+v", unbornRep.Checks)
	}
	protCheck := findCheck(t, unbornRep.Checks, "protected_files")
	if protCheck.Status != checks.StatusWarn || !strings.Contains(protCheck.Detail, "HEAD has no commits yet") {
		t.Errorf("unborn HEAD protected_files = %+v, want WARN advisory", protCheck)
	}
}

func TestCheckBarNoTestFiguresInDocsCatchesLeaksAndAvoidsFalsePositives(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "fig_repo")

	// Clean technical prose with safe tokens, headings, inline code, and fenced code
	writeFileTest(t, repo, "docs/clean_tests.md",
		"# Tests 2026-03-15\n\n"+
			"### tests/test_2026_03_15.py\n\n"+
			"- `test_discover_skills_64kib_multibyte_utf8_truncation_safety`: Verifies 1:1 parity, "+
			"UTF-8, UTF-16, SHA-256, RFC 3629, PEP 639, HCL2, Python 3.11, Windows 3.12+, v1.2, "+
			"2-level nesting, 3-column tables, 8.3 filenames, and ``nested `$99.00` span``.\n"+
			"- `test_possessive_boundaries`: Tokens like returns 1.2a, 12.34a, and 1,23 items are not figures.\n\n"+
			"```python\n"+
			"assert total == 142.50  # 2026-03-15, 250 ms, 98.5%\n"+
			"```\n\n"+
			"~~~\n"+
			"returns 42\n"+
			"~~~\n",
	)
	cleanViolations, cleanErrors := ScanTestsDocForFigures(repo, "docs/clean_tests.md", false)
	if len(cleanErrors) != 0 || len(cleanViolations) != 0 {
		t.Fatalf("clean doc had unexpected results: violations=%+v errors=%v", cleanViolations, cleanErrors)
	}

	// Directory-mode docs/tests/ with leaked figures + ignored README.md index
	writeFileTest(t, repo, "docs/tests/README.md",
		"Index mentioning $999.99 and 2026-03-15 should be skipped.\n",
	)
	writeFileTest(t, repo, "docs/tests/billing.md",
		"### tests/test_billing.py\n\n"+
			"- `test_invoice`: Checks subtotal $142.50 with 98.5% accuracy on 2026-03-15.\n"+
			"- `test_perf`: Completes within 250 ms across 17 items and 65,536 bytes.\n"+
			"- `test_calc`: Parser expects 42 and returns 3.14 on ratio 0.75.\n",
	)
	violations, errs := ScanTestsDocForFigures(repo, "docs/tests", false)
	if len(errs) != 0 {
		t.Fatalf("unexpected parse errors: %v", errs)
	}
	reasons := make(map[string]bool)
	matches := make(map[string]bool)
	for _, v := range violations {
		reasons[v.Reason] = true
		matches[v.Match] = true
		if v.File != "docs/tests/billing.md" {
			t.Errorf("unexpected violation file %q", v.File)
		}
	}
	for _, wantReason := range []string{"currency", "percentage", "iso_date", "quantity_with_unit", "assertion_figure", "decimal_number"} {
		if !reasons[wantReason] {
			t.Errorf("missing expected reason %q (got %v)", wantReason, reasons)
		}
	}
	for _, wantMatch := range []string{"$142.50", "98.5%", "2026-03-15", "250 ms", "17 items", "65,536 bytes", "expects 42", "returns 3.14", "0.75"} {
		if !matches[wantMatch] {
			t.Errorf("missing expected match %q (got %v)", wantMatch, matches)
		}
	}
	if matches["142.50"] {
		t.Errorf("$142.50 double-fired as decimal_number 142.50")
	}

	// Symlinked docs.tests directory AND symlinked docs/tests.md file rejected fail-closed
	extDir := filepath.Join(tmp, "external_docs")
	writeFileTest(t, extDir, "leak.md", "- `test_x`: returns 42\n")
	linkDir := filepath.Join(repo, "docs", "symlinked_tests")
	if err := os.Symlink(extDir, linkDir); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}
	symViolations, symErrs := ScanTestsDocForFigures(repo, "docs/symlinked_tests", false)
	if len(symViolations) != 0 || len(symErrs) != 1 {
		t.Errorf("symlinked dir expected 0 violations and 1 error, got violations=%v errs=%v", symViolations, symErrs)
	}

	linkFile := filepath.Join(repo, "docs", "symlinked_tests.md")
	if err := os.Symlink(filepath.Join(extDir, "leak.md"), linkFile); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}
	symFileViolations, symFileErrs := ScanTestsDocForFigures(repo, "docs/symlinked_tests.md", false)
	if len(symFileViolations) != 0 || len(symFileErrs) != 1 {
		t.Errorf("symlinked file expected 0 violations and 1 error, got violations=%v errs=%v", symFileViolations, symFileErrs)
	}
}

func TestCheckBarRealCasesOnlyAllowsISODatesInTestsDoc(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(tmp, "real_cases_repo")
	writeFileTest(t, repo, "docs/tests.md",
		"### tests/test_filing.py\n\n"+
			"- `test_filing`: Covers Acme Corp incident on 2026-03-15 (source: SEC filing).\n",
	)

	// real_cases_only = false blocks ISO date
	strictOpts := defaultProjectConfigOpts()
	strictOpts.realCasesOnly = false
	writeProjectConfigTest(t, repo, strictOpts)
	strictRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if strictRep.OK || len(strictRep.FigureViolations) != 1 || strictRep.FigureViolations[0].Reason != "iso_date" {
		t.Fatalf("expected iso_date failure, got ok=%v violations=%+v", strictRep.OK, strictRep.FigureViolations)
	}

	// real_cases_only = true allows ISO date
	realOpts := defaultProjectConfigOpts()
	realOpts.realCasesOnly = true
	writeProjectConfigTest(t, repo, realOpts)
	realRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !realRep.OK || len(realRep.FigureViolations) != 0 {
		t.Fatalf("expected PASS with real_cases_only=true, got ok=%v violations=%+v", realRep.OK, realRep.FigureViolations)
	}

	// Currency, percentage, assertion remain blocked
	writeFileTest(t, repo, "docs/tests.md",
		"### tests/test_filing.py\n\n"+
			"- `test_filing`: Covers 2026-03-15 filing with $142.50, 98.5%, and expects 42.\n",
	)
	mixedRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if mixedRep.OK {
		t.Fatalf("expected mixed figures to fail")
	}
	reasons := make(map[string]bool)
	matches := make(map[string]bool)
	for _, v := range mixedRep.FigureViolations {
		reasons[v.Reason] = true
		matches[v.Match] = true
	}
	if matches["2026-03-15"] {
		t.Errorf("2026-03-15 should not be flagged under real_cases_only=true")
	}
	for _, want := range []string{"currency", "percentage", "assertion_figure"} {
		if !reasons[want] {
			t.Errorf("missing expected reason %q (got %v)", want, reasons)
		}
	}
}

func TestCheckBarGlobalModeExcludedModeAndDisabledGates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Global Mode runs universal doc_readers and stays zero-footprint
	globalRepo := filepath.Join(tmp, "global_repo")
	writeFileTest(t, globalRepo, "tests/svc_test.go",
		"package svc\n"+
			`import ("os"; "testing")`+"\n"+
			`func TestDoc(t *testing.T) { _, _ = os.ReadFile("README.md") }`+"\n",
	)
	gRep, err := RunCheckBar(ctx, globalRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if gRep.Mode != config.ModeGlobal || gRep.OK || gRep.BaseRef != nil {
		t.Fatalf("unexpected global report: mode=%q ok=%v base_ref=%v", gRep.Mode, gRep.OK, gRep.BaseRef)
	}
	if findCheck(t, gRep.Checks, "protected_files").Status != checks.StatusPass {
		t.Errorf("global protected_files should PASS")
	}
	if findCheck(t, gRep.Checks, "no_test_figures_in_docs").Status != checks.StatusPass {
		t.Errorf("global no_test_figures_in_docs should PASS")
	}
	if findCheck(t, gRep.Checks, "doc_readers").Status != checks.StatusFail {
		t.Errorf("global doc_readers should FAIL")
	}
	if len(gRep.DocReaders) != 1 || gRep.DocReaders[0].Language != "Go" {
		t.Errorf("unexpected doc_readers: %+v", gRep.DocReaders)
	}
	if _, err := os.Stat(filepath.Join(globalRepo, config.ConfigFilename)); !os.IsNotExist(err) {
		t.Errorf("global mode created .stewardkit.toml")
	}

	// 2. Excluded Mode returns CheckBarError
	exclRepo := filepath.Join(tmp, "excluded_repo")
	if err := os.MkdirAll(exclRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.ExcludePaths = []string{exclRepo}
	ucOpts.Force = true
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatal(err)
	}
	_, err = RunCheckBar(ctx, exclRepo, Options{HomeDir: home})
	var cbe *CheckBarError
	if !errors.As(err, &cbe) || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected excluded CheckBarError, got %T (%v)", err, err)
	}

	// 3. Disabled config toggles pass even when doc-reader / figures exist
	proj := filepath.Join(tmp, "disabled_proj")
	writeFileTest(t, proj, "tests/test_doc.py",
		"from pathlib import Path\ndef test_x():\n    Path(\"README.md\").read_text()\n",
	)
	writeFileTest(t, proj, "docs/tests.md", "- `test_x`: expects 999\n")
	disOpts := defaultProjectConfigOpts()
	disOpts.checkDocReaders = false
	disOpts.noTestFiguresInDocs = false
	writeProjectConfigTest(t, proj, disOpts)

	disRep, err := RunCheckBar(ctx, proj, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !disRep.OK {
		t.Fatalf("expected disabled gates to PASS, got %+v", disRep.Checks)
	}
	for _, c := range disRep.Checks {
		if c.Status != checks.StatusPass {
			t.Errorf("expected PASS for %s, got %+v", c.Name, c)
		}
	}

	// Missing docs.tests with require_tests_doc_parity=false -> PASS; true -> WARN
	if err := os.Remove(filepath.Join(proj, "docs", "tests.md")); err != nil {
		t.Fatal(err)
	}
	skipOpts := defaultProjectConfigOpts()
	skipOpts.checkDocReaders = false
	skipOpts.noTestFiguresInDocs = true
	skipOpts.requireTestsDocParity = false
	writeProjectConfigTest(t, proj, skipOpts)
	skipRep, err := RunCheckBar(ctx, proj, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !skipRep.OK {
		t.Fatalf("expected skip ok=true")
	}
	figSkip := findCheck(t, skipRep.Checks, "no_test_figures_in_docs")
	if figSkip.Status != checks.StatusPass || !strings.Contains(figSkip.Detail, "require_tests_doc_parity = false") {
		t.Errorf("unexpected skip check: %+v", figSkip)
	}

	warnOpts := skipOpts
	warnOpts.requireTestsDocParity = true
	writeProjectConfigTest(t, proj, warnOpts)
	warnRep, err := RunCheckBar(ctx, proj, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !warnRep.OK || findCheck(t, warnRep.Checks, "no_test_figures_in_docs").Status != checks.StatusWarn {
		t.Errorf("expected WARN when docs.tests missing and parity=true, got %+v", warnRep.Checks)
	}
}

func TestCheckBarPrescreensAndUntrackedAdversarial(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(tmp, "ps_repo")
	initGitRepoTest(t, repo, "main")
	writeFileTest(t, repo, "pyproject.toml", "[project]\nname = \"demo\"\nrequires-python = \">=3.11\"\n")
	writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, repo, "src/app.py", "def ok():\n    return 1\n")
	writeProjectConfigTest(t, repo, defaultProjectConfigOpts())
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "initial")
	runGitTest(t, repo, "checkout", "-b", "feat/prescreens")

	// Construct fake secret via concatenation so repo self-scan never flags the test file.
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	writeFileTest(t, repo, "src/secret.py", "TOKEN = \""+fakeGH+"\"\n")
	// PEP 701 nested same-quote f-string invalid on Python 3.11
	writeFileTest(t, repo, "src/pep701.py", "def render(d):\n    return f\"{d[\"key\"]}\"\n")
	// Untracked perf hotspot (nested quantifier regex)
	writeFileTest(t, repo, "src/untracked_perf.py", "import re\nBAD = re.compile(r\"(a+)+\")\n")
	// Binary untracked file with NUL byte + secret-like text (must be skipped!)
	writeFileTest(t, repo, "src/blob.bin", "\x00"+fakeGH+"\n")
	// Oversized untracked file (> 256 KiB) with secret at start (must be skipped by bounded read!)
	oversized := "TOKEN = \"" + fakeGH + "\"\n" + strings.Repeat("x", maxUntrackedFileBytes+64)
	writeFileTest(t, repo, "src/huge_untracked.py", oversized)

	// Symlinked untracked file pointing outside repo with secret (must be rejected fail-closed!)
	outsideSecret := filepath.Join(tmp, "outside_secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("SECRET = \""+fakeGH+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkCreated := false
	if err := os.Symlink(outsideSecret, filepath.Join(repo, "src", "sym_secret.py")); err == nil {
		symlinkCreated = true
	}

	// Stage secret.py & pep701.py; leave untracked_perf.py, blob.bin, huge_untracked.py, sym_secret.py untracked
	runGitTest(t, repo, "add", "src/secret.py", "src/pep701.py")

	rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("RunCheckBar failed: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected prescreen failure, got ok=true checks=%+v", rep.Checks)
	}

	secCheck := findCheck(t, rep.Checks, "secret_scan")
	if secCheck.Status != checks.StatusFail {
		t.Errorf("secret_scan status = %q, want FAIL", secCheck.Status)
	}
	if strings.Contains(secCheck.Detail, fakeGH) {
		t.Errorf("secret_scan leaked raw token in detail: %s", secCheck.Detail)
	}

	compatCheck := findCheck(t, rep.Checks, "python_compat")
	if compatCheck.Status != checks.StatusFail {
		t.Errorf("python_compat status = %q, want FAIL (detail=%s)", compatCheck.Status, compatCheck.Detail)
	}

	perfCheck := findCheck(t, rep.Checks, "perf_prescreen")
	if perfCheck.Status != checks.StatusWarn {
		t.Errorf("perf_prescreen status = %q, want WARN (detail=%s)", perfCheck.Status, perfCheck.Detail)
	}

	// Verify symlink, binary, and oversized untracked files were NEVER scanned for secrets
	for _, f := range rep.PrescreenFindings {
		if strings.Contains(f.Snippet, fakeGH) {
			t.Errorf("finding leaked raw secret in snippet: %+v", f)
		}
		if f.Path == "src/blob.bin" || f.Path == "src/huge_untracked.py" || (symlinkCreated && f.Path == "src/sym_secret.py") {
			t.Errorf("adversarial untracked file %q should have been skipped, got finding: %+v", f.Path, f)
		}
	}

	// --no-prescreens omits all prescreen checks and passes (since protected/doc_readers/figures are clean)
	noPsRep, err := RunCheckBar(ctx, repo, Options{IncludePrescreens: Bool(false), HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if !noPsRep.OK || len(noPsRep.Checks) != 3 || len(noPsRep.PrescreenFindings) != 0 {
		t.Errorf("--no-prescreens expected 3 clean checks, got ok=%v checks=%+v findings=%+v", noPsRep.OK, noPsRep.Checks, noPsRep.PrescreenFindings)
	}

	// bar.performance_audit = false skips perf_prescreen
	noPerfOpts := defaultProjectConfigOpts()
	noPerfOpts.performanceAudit = false
	writeProjectConfigTest(t, repo, noPerfOpts)
	noPerfRep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	noPerfCheck := findCheck(t, noPerfRep.Checks, "perf_prescreen")
	if noPerfCheck.Status != checks.StatusPass || !strings.Contains(noPerfCheck.Detail, "bar.performance_audit = false") {
		t.Errorf("expected skipped perf_prescreen, got %+v", noPerfCheck)
	}
}

func TestCheckBarLinearPerformanceAndAdversarialInputs(t *testing.T) {
	t.Parallel()

	// 1. 100k unmatched backticks in stripInlineCodeSpans must stay strictly linear O(N)
	t0 := time.Now()
	ticks100k := strings.Repeat("`a", 50_000)
	// Odd number of single ticks + alternating distinct lengths
	unmatched := "`" + strings.Repeat("`` ", 33_333)
	_ = stripInlineCodeSpans(ticks100k)
	_ = stripInlineCodeSpans(unmatched)
	// 100k distinct-ish unmatched single backticks interleaved with increasing runs
	var distinctTicks strings.Builder
	for k := 1; k <= 400; k++ {
		distinctTicks.WriteString(strings.Repeat("`", k))
		distinctTicks.WriteByte(' ')
	}
	gotDistinct := stripInlineCodeSpans(distinctTicks.String())
	if gotDistinct != distinctTicks.String() {
		t.Errorf("unmatched distinct backtick runs should be preserved verbatim")
	}
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Errorf("stripInlineCodeSpans took %v on adversarial backticks (expected < 500ms)", elapsed)
	}

	// 2. Long comma-separated digits, unclosed distinct backticks, and 5,000 dense figures
	figRepo := t.TempDir()
	var unclosedParts []string
	for k := 1; k < 200; k++ {
		unclosedParts = append(unclosedParts, strings.Repeat("`", k))
	}
	writeFileTest(t, figRepo, "docs/tests.md",
		"### tests/test_perf.py\n"+
			"- `test_digits`: 1"+strings.Repeat(",000", 30_000)+"\n"+
			"- `test_digits_with_letters`: alpha 1"+strings.Repeat(",000", 30_000)+" beta\n"+
			"- `test_ticks`: "+strings.Join(unclosedParts, " ")+"\n"+
			"- `test_many`: "+strings.Repeat("$1 ", 5_000)+"\n",
	)
	t1 := time.Now()
	violations, errs := ScanTestsDocForFigures(figRepo, "docs/tests.md", false)
	if elapsed := time.Since(t1); elapsed > 2*time.Second {
		t.Errorf("ScanTestsDocForFigures took %v on pathological doc (expected < 2s)", elapsed)
	}
	if len(errs) != 0 || len(violations) != 5_000 {
		t.Fatalf("expected 5000 violations and 0 errors, got %d violations and %v errors", len(violations), errs)
	}

	// 3. Large 40,000-backtick fence opener stays strictly linear
	fenceRepo := t.TempDir()
	writeFileTest(t, fenceRepo, "docs/tests.md",
		strings.Repeat("`", 40_000)+"\n"+strings.Repeat("x\n", 10_000),
	)
	t2 := time.Now()
	fenceViolations, fenceErrs := ScanTestsDocForFigures(fenceRepo, "docs/tests.md", false)
	if elapsed := time.Since(t2); elapsed > 2*time.Second {
		t.Errorf("large fence scan took %v (expected < 2s)", elapsed)
	}
	if len(fenceViolations) != 0 || len(fenceErrs) != 0 {
		t.Errorf("unexpected fence results: violations=%d errs=%v", len(fenceViolations), fenceErrs)
	}

	// 4. Oversized docs/tests.md (> MaxParserReadBytes) rejected cleanly
	oversizedRepo := t.TempDir()
	bigPath := filepath.Join(oversizedRepo, "docs", "tests.md")
	if err := os.MkdirAll(filepath.Dir(bigPath), 0o755); err != nil {
		t.Fatal(err)
	}
	bigBuf := bytes.Repeat([]byte{'a'}, int(testparsers.MaxParserReadBytes)+1)
	if err := os.WriteFile(bigPath, bigBuf, 0o644); err != nil {
		t.Fatal(err)
	}
	overViolations, overErrs := ScanTestsDocForFigures(oversizedRepo, "docs/tests.md", false)
	if len(overViolations) != 0 || len(overErrs) != 1 || !strings.Contains(overErrs[0], "exceeds maximum allowed size") {
		t.Errorf("oversized docs/tests.md expected 1 size error, got violations=%d errs=%v", len(overViolations), overErrs)
	}
}

func TestCheckBarReportJSONNonNullEmptySlices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "clean_global")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []any{rep, rep.ToDict()} {
		data, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		for _, sliceKey := range []string{
			"checks",
			"protected_violations",
			"doc_readers",
			"figure_violations",
			"prescreen_findings",
			"parse_errors",
		} {
			val, ok := m[sliceKey]
			if !ok {
				t.Errorf("missing key %q in JSON", sliceKey)
				continue
			}
			if _, isSlice := val.([]any); !isSlice {
				t.Errorf("key %q serialized as %T (%v), want [] (never null)", sliceKey, val, val)
			}
		}
		if m["base_ref"] != nil {
			t.Errorf("global mode base_ref = %v, want null", m["base_ref"])
		}
	}
}

func TestCheckBarDivergentIndexWorkingTreeSecretScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 1. Committed repo AD (stage secret, delete working copy) -> secret_scan FAIL
	adRepo := filepath.Join(tmp, "ad_repo")
	initGitRepoTest(t, adRepo, "main")
	writeFileTest(t, adRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, adRepo, "src/app.py", "x = 1\n")
	writeProjectConfigTest(t, adRepo, defaultProjectConfigOpts())
	runGitTest(t, adRepo, "add", ".")
	runGitTest(t, adRepo, "commit", "-m", "initial")
	runGitTest(t, adRepo, "checkout", "-b", "feat/ad")

	writeFileTest(t, adRepo, "src/ad_secret.py", "TOKEN = \""+fakeGH+"\"\n")
	runGitTest(t, adRepo, "add", "src/ad_secret.py")
	if err := os.Remove(filepath.Join(adRepo, "src", "ad_secret.py")); err != nil {
		t.Fatal(err)
	}

	adRep, err := RunCheckBar(ctx, adRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("AD RunCheckBar failed: %v", err)
	}
	if adRep.OK {
		t.Fatalf("AD staged secret bypassed check-bar: checks=%+v", adRep.Checks)
	}
	adSec := findCheck(t, adRep.Checks, "secret_scan")
	if adSec.Status != checks.StatusFail {
		t.Fatalf("AD secret_scan = %+v, want FAIL", adSec)
	}
	if strings.Contains(adSec.Detail, fakeGH) {
		t.Errorf("AD secret_scan leaked raw token in detail")
	}
	foundAD := false
	for _, f := range adRep.PrescreenFindings {
		if f.Category == "secret" && f.Path == "src/ad_secret.py" {
			foundAD = true
		}
		if strings.Contains(f.Snippet, fakeGH) {
			t.Errorf("AD finding leaked raw secret in snippet")
		}
	}
	if !foundAD {
		t.Errorf("expected secret finding for src/ad_secret.py, got %+v", adRep.PrescreenFindings)
	}

	// 2. Committed repo MM (stage secret, overwrite working copy clean) -> secret_scan FAIL
	mmRepo := filepath.Join(tmp, "mm_repo")
	initGitRepoTest(t, mmRepo, "main")
	writeFileTest(t, mmRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, mmRepo, "src/app.py", "x = 1\n")
	writeProjectConfigTest(t, mmRepo, defaultProjectConfigOpts())
	runGitTest(t, mmRepo, "add", ".")
	runGitTest(t, mmRepo, "commit", "-m", "initial")
	runGitTest(t, mmRepo, "checkout", "-b", "feat/mm")

	writeFileTest(t, mmRepo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
	runGitTest(t, mmRepo, "add", "src/app.py")
	writeFileTest(t, mmRepo, "src/app.py", "x = 1\n")

	mmRep, err := RunCheckBar(ctx, mmRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("MM RunCheckBar failed: %v", err)
	}
	if mmRep.OK {
		t.Fatalf("MM staged secret bypassed check-bar: checks=%+v", mmRep.Checks)
	}
	mmSec := findCheck(t, mmRep.Checks, "secret_scan")
	if mmSec.Status != checks.StatusFail {
		t.Fatalf("MM secret_scan = %+v, want FAIL", mmSec)
	}
	foundMM := false
	for _, f := range mmRep.PrescreenFindings {
		if f.Category == "secret" && f.Path == "src/app.py" {
			foundMM = true
		}
	}
	if !foundMM {
		t.Errorf("expected secret finding for src/app.py, got %+v", mmRep.PrescreenFindings)
	}

	// 3. Unborn repo AM (stage clean file, add secret in working copy) -> secret_scan FAIL
	amRepo := filepath.Join(tmp, "unborn_am_repo")
	initGitRepoTest(t, amRepo, "main")
	writeFileTest(t, amRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, amRepo, "src/app.py", "x = 1\n")
	writeProjectConfigTest(t, amRepo, defaultProjectConfigOpts())
	runGitTest(t, amRepo, "add", "src/app.py")
	writeFileTest(t, amRepo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")

	amRep, err := RunCheckBar(ctx, amRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("unborn AM RunCheckBar failed: %v", err)
	}
	if amRep.OK {
		t.Fatalf("unborn AM working-tree secret bypassed check-bar: checks=%+v", amRep.Checks)
	}
	amSec := findCheck(t, amRep.Checks, "secret_scan")
	if amSec.Status != checks.StatusFail {
		t.Fatalf("unborn AM secret_scan = %+v, want FAIL", amSec)
	}
	foundAM := false
	for _, f := range amRep.PrescreenFindings {
		if f.Category == "secret" && f.Path == "src/app.py" {
			foundAM = true
		}
	}
	if !foundAM {
		t.Errorf("expected secret finding for unborn AM src/app.py, got %+v", amRep.PrescreenFindings)
	}

	// 4. Normal staged A  file with 1 secret -> reports EXACTLY 1 finding (no double-counting!)
	normalRepo := filepath.Join(tmp, "normal_a_repo")
	initGitRepoTest(t, normalRepo, "main")
	writeFileTest(t, normalRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, normalRepo, "src/app.py", "x = 1\n")
	writeProjectConfigTest(t, normalRepo, defaultProjectConfigOpts())
	runGitTest(t, normalRepo, "add", ".")
	runGitTest(t, normalRepo, "commit", "-m", "initial")
	runGitTest(t, normalRepo, "checkout", "-b", "feat/normal-a")

	writeFileTest(t, normalRepo, "src/staged_secret.py", "TOKEN = \""+fakeGH+"\"\n")
	runGitTest(t, normalRepo, "add", "src/staged_secret.py")

	normRep, err := RunCheckBar(ctx, normalRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("normal A RunCheckBar failed: %v", err)
	}
	if normRep.OK {
		t.Fatalf("normal staged A secret should fail")
	}
	secretCount := 0
	for _, f := range normRep.PrescreenFindings {
		if f.Category == "secret" {
			secretCount++
		}
	}
	if secretCount != 1 {
		t.Fatalf("normal staged A file reported %d secret findings, want exactly 1 (no double-counting): %+v", secretCount, normRep.PrescreenFindings)
	}
}

func TestCheckBarR2_1DivergentWorktreeRevertDeleteAndIntentToAdd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	t.Run("committed_secret_unstaged_revert_M", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		repo := filepath.Join(tmp, "m_repo")
		initGitRepoTest(t, repo, "main")
		writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		writeProjectConfigTest(t, repo, defaultProjectConfigOpts())
		runGitTest(t, repo, "add", ".")
		runGitTest(t, repo, "commit", "-m", "initial")
		runGitTest(t, repo, "checkout", "-b", "feat/r2-1-m")

		// Commit secret to HEAD, then unstaged-revert working tree back to clean (" M").
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "add secret")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("M RunCheckBar failed: %v", err)
		}
		if rep.OK {
			t.Fatalf("committed secret + unstaged revert ( M) bypassed check-bar: checks=%+v", rep.Checks)
		}
		sec := findCheck(t, rep.Checks, "secret_scan")
		if sec.Status != checks.StatusFail {
			t.Fatalf("M secret_scan = %+v, want FAIL", sec)
		}
		if strings.Contains(sec.Detail, fakeGH) {
			t.Errorf("M secret_scan leaked raw secret in detail")
		}
		found := false
		for _, f := range rep.PrescreenFindings {
			if f.Category == "secret" && f.Path == "src/app.py" {
				found = true
			}
			if strings.Contains(f.Snippet, fakeGH) {
				t.Errorf("M finding leaked raw secret in snippet")
			}
		}
		if !found {
			t.Errorf("expected secret finding for src/app.py, got %+v", rep.PrescreenFindings)
		}
	})

	t.Run("committed_new_secret_file_unstaged_delete_D", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		repo := filepath.Join(tmp, "d_repo")
		initGitRepoTest(t, repo, "main")
		writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		writeProjectConfigTest(t, repo, defaultProjectConfigOpts())
		runGitTest(t, repo, "add", ".")
		runGitTest(t, repo, "commit", "-m", "initial")
		runGitTest(t, repo, "checkout", "-b", "feat/r2-1-d")

		// Commit new secret file to HEAD, then remove from working tree (" D").
		writeFileTest(t, repo, "src/head_secret.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/head_secret.py")
		runGitTest(t, repo, "commit", "-m", "add secret file")
		if err := os.Remove(filepath.Join(repo, "src", "head_secret.py")); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("D RunCheckBar failed: %v", err)
		}
		if rep.OK {
			t.Fatalf("committed new secret file + unstaged delete ( D) bypassed check-bar: checks=%+v", rep.Checks)
		}
		sec := findCheck(t, rep.Checks, "secret_scan")
		if sec.Status != checks.StatusFail {
			t.Fatalf("D secret_scan = %+v, want FAIL", sec)
		}
		if strings.Contains(sec.Detail, fakeGH) {
			t.Errorf("D secret_scan leaked raw secret in detail")
		}
		found := false
		for _, f := range rep.PrescreenFindings {
			if f.Category == "secret" && f.Path == "src/head_secret.py" {
				found = true
			}
			if strings.Contains(f.Snippet, fakeGH) {
				t.Errorf("D finding leaked raw secret in snippet")
			}
		}
		if !found {
			t.Errorf("expected secret finding for src/head_secret.py, got %+v", rep.PrescreenFindings)
		}
	})

	t.Run("unborn_head_intent_to_add_A", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		repo := filepath.Join(tmp, "ita_repo")
		initGitRepoTest(t, repo, "main")
		writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
		writeProjectConfigTest(t, repo, defaultProjectConfigOpts())
		writeFileTest(t, repo, "src/ita_secret.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "-N", "src/ita_secret.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("unborn A RunCheckBar failed: %v", err)
		}
		if rep.OK {
			t.Fatalf("unborn HEAD + intent-to-add ( A) secret bypassed check-bar: checks=%+v", rep.Checks)
		}
		sec := findCheck(t, rep.Checks, "secret_scan")
		if sec.Status != checks.StatusFail {
			t.Fatalf("unborn A secret_scan = %+v, want FAIL", sec)
		}
		if strings.Contains(sec.Detail, fakeGH) {
			t.Errorf("unborn A secret_scan leaked raw secret in detail")
		}
		found := false
		for _, f := range rep.PrescreenFindings {
			if f.Category == "secret" && f.Path == "src/ita_secret.py" {
				found = true
			}
			if strings.Contains(f.Snippet, fakeGH) {
				t.Errorf("unborn A finding leaked raw secret in snippet")
			}
		}
		if !found {
			t.Errorf("expected secret finding for src/ita_secret.py, got %+v", rep.PrescreenFindings)
		}
	})
}

func TestCheckBarCaseInsensitiveMonorepoSubpath(t *testing.T) {
	t.Parallel()

	// 1. Direct prescreens.ToRepoRel case-insensitive vs case-sensitive matching (including Unicode case-folding byte-length differences)
	relIntent, insideIntent := prescreens.ToRepoRel("packages/pkga/docs/intent.md", "Packages/PkgA", true)
	if !insideIntent || relIntent != "docs/intent.md" {
		t.Fatalf("ToRepoRel(ci=true) intent = (%q, %v), want (\"docs/intent.md\", true)", relIntent, insideIntent)
	}
	relSecret, insideSecret := prescreens.ToRepoRel("packages/pkga/src/secret.py", "Packages/PkgA", true)
	if !insideSecret || relSecret != "src/secret.py" {
		t.Fatalf("ToRepoRel(ci=true) secret = (%q, %v), want (\"src/secret.py\", true)", relSecret, insideSecret)
	}
	relExact, insideExact := prescreens.ToRepoRel("packages/pkga", "Packages/PkgA", true)
	if !insideExact || relExact != "." {
		t.Fatalf("ToRepoRel(ci=true) exact = (%q, %v), want (\".\", true)", relExact, insideExact)
	}
	if _, insideSibling := prescreens.ToRepoRel("packages/pkga_other/docs/intent.md", "Packages/PkgA", true); insideSibling {
		t.Errorf("ToRepoRel(ci=true) falsely matched sibling prefix packages/pkga_other")
	}
	if _, insideCS := prescreens.ToRepoRel("packages/pkga/docs/intent.md", "Packages/PkgA", false); insideCS {
		t.Errorf("ToRepoRel(ci=false) should not match mismatched casing")
	}

	// Unicode case-folding byte-length differences (U+212A Kelvin sign 3B <-> 'k' 1B; U+017F long s 2B <-> 's' 1B)
	relKelvin, insideKelvin := prescreens.ToRepoRel("k/docs/intent.md", "\u212a", true)
	if !insideKelvin || relKelvin != "docs/intent.md" {
		t.Fatalf("ToRepoRel(ci=true, U+212A) = (%q, %v), want (\"docs/intent.md\", true)", relKelvin, insideKelvin)
	}
	if _, insideKelvinCS := prescreens.ToRepoRel("k/docs/intent.md", "\u212a", false); insideKelvinCS {
		t.Errorf("ToRepoRel(ci=false, U+212A) should not match")
	}
	relKelvinExact, insideKelvinExact := prescreens.ToRepoRel("k", "\u212a", true)
	if !insideKelvinExact || relKelvinExact != "." {
		t.Fatalf("ToRepoRel(ci=true, U+212A exact) = (%q, %v), want (\".\", true)", relKelvinExact, insideKelvinExact)
	}
	if _, insideKelvinSib := prescreens.ToRepoRel("k_other/docs/intent.md", "\u212a", true); insideKelvinSib {
		t.Errorf("ToRepoRel(ci=true, U+212A) falsely matched sibling prefix k_other")
	}

	relLongS, insideLongS := prescreens.ToRepoRel("s/docs/intent.md", "\u017f", true)
	if !insideLongS || relLongS != "docs/intent.md" {
		t.Fatalf("ToRepoRel(ci=true, U+017F) = (%q, %v), want (\"docs/intent.md\", true)", relLongS, insideLongS)
	}
	if _, insideLongSCS := prescreens.ToRepoRel("s/docs/intent.md", "\u017f", false); insideLongSCS {
		t.Errorf("ToRepoRel(ci=false, U+017F) should not match")
	}
	relLongSExact, insideLongSExact := prescreens.ToRepoRel("s", "\u017f", true)
	if !insideLongSExact || relLongSExact != "." {
		t.Fatalf("ToRepoRel(ci=true, U+017F exact) = (%q, %v), want (\".\", true)", relLongSExact, insideLongSExact)
	}
	uniDiffZ := "M\x00k/docs/intent.md\x00"
	uniChanged := parseDiffChangedPathsZ(uniDiffZ, "\u212a", true)
	if len(uniChanged) != 1 || uniChanged[0] != "docs/intent.md" {
		t.Fatalf("parseDiffChangedPathsZ(ci=true, U+212A) = %v, want [docs/intent.md]", uniChanged)
	}

	// 2. All git -z parsers honor caseInsensitive repoSubpath
	diffZ := "M\x00packages/pkga/docs/intent.md\x00A\x00packages/pkga/src/secret.py\x00M\x00packages/pkgb/other.py\x00"
	changed := parseDiffChangedPathsZ(diffZ, "Packages/PkgA", true)
	if len(changed) != 2 || changed[0] != "docs/intent.md" || changed[1] != "src/secret.py" {
		t.Fatalf("parseDiffChangedPathsZ(ci=true) = %v, want [docs/intent.md src/secret.py]", changed)
	}

	reviewable, exempt := partitionDiffPathsZ(diffZ, "Packages/PkgA", []string{"docs/findings.md"}, true)
	if len(reviewable) != 2 || reviewable[0] != "docs/intent.md" || reviewable[1] != "src/secret.py" || len(exempt) != 0 {
		t.Fatalf("partitionDiffPathsZ(ci=true) = (%v, %v)", reviewable, exempt)
	}

	porcelainZ := "M  packages/pkga/docs/intent.md\x00AD packages/pkga/src/secret.py\x00?? packages/pkga/src/new.py\x00"
	porcChanged := parsePorcelainChangedPathsZ(porcelainZ, "Packages/PkgA", true)
	if len(porcChanged) != 3 || porcChanged[0] != "docs/intent.md" || porcChanged[1] != "src/secret.py" || porcChanged[2] != "src/new.py" {
		t.Fatalf("parsePorcelainChangedPathsZ(ci=true) = %v", porcChanged)
	}

	untracked := parsePorcelainUntrackedZ(porcelainZ, "Packages/PkgA", true)
	if len(untracked) != 1 || untracked[0].rel != "src/new.py" {
		t.Fatalf("parsePorcelainUntrackedZ(ci=true) = %+v", untracked)
	}

	divergent := parsePorcelainDivergentZ(porcelainZ, "Packages/PkgA", nil, true)
	if len(divergent) != 1 || divergent[0].rel != "src/secret.py" {
		t.Fatalf("parsePorcelainDivergentZ(ci=true) = %+v", divergent)
	}
}

func TestCheckBarFigureViolationsBounded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. 15,000 dense "$1 " currency tokens bounded to maxFigureViolations (10,000)
	repo := filepath.Join(tmp, "dense_currency_repo")
	writeFileTest(t, repo, "docs/tests.md",
		"### tests/test_dense.py\n"+
			"- `test_dense`: "+strings.Repeat("$1 ", 15_000)+"\n",
	)
	cfgOpts := defaultProjectConfigOpts()
	cfgOpts.checkDocReaders = false
	writeProjectConfigTest(t, repo, cfgOpts)

	t0 := time.Now()
	rep, err := RunCheckBar(ctx, repo, Options{IncludePrescreens: Bool(false), HomeDir: home})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("RunCheckBar failed: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected OK=false on dense figure doc")
	}
	if len(rep.FigureViolations) != maxFigureViolations {
		t.Fatalf("len(FigureViolations) = %d, want %d", len(rep.FigureViolations), maxFigureViolations)
	}
	if findCheck(t, rep.Checks, "no_test_figures_in_docs").Status != checks.StatusFail {
		t.Errorf("expected no_test_figures_in_docs FAIL")
	}
	if elapsed > 2*time.Second {
		t.Errorf("dense 15,000 currency figure scan took %v (expected < 2s)", elapsed)
	}

	// 2. 15,000 dense "1 ms " quantity_with_unit tokens also bounded cleanly
	qtyRepo := filepath.Join(tmp, "dense_qty_repo")
	writeFileTest(t, qtyRepo, "docs/tests.md",
		"### tests/test_qty.py\n"+
			"- `test_qty`: "+strings.Repeat("1 ms ", 15_000)+"\n",
	)
	t1 := time.Now()
	qtyViolations, qtyErrs := ScanTestsDocForFigures(qtyRepo, "docs/tests.md", false)
	qtyElapsed := time.Since(t1)
	if len(qtyErrs) != 0 {
		t.Fatalf("unexpected parse errors: %v", qtyErrs)
	}
	if len(qtyViolations) != maxFigureViolations {
		t.Fatalf("len(qtyViolations) = %d, want %d", len(qtyViolations), maxFigureViolations)
	}
	if qtyElapsed > 2*time.Second {
		t.Errorf("dense 15,000 quantity figure scan took %v (expected < 2s)", qtyElapsed)
	}

	// 3. 15,000 dense "1% " (percentage) and 15,000 dense "1.5 " (decimal_number) tokens
	// streamed incrementally without FindAllStringIndex(-1) over-allocation.
	for _, tc := range []struct {
		name   string
		token  string
		reason string
	}{
		{"dense_percentage", "1% ", "percentage"},
		{"dense_decimal", "1.5 ", "decimal_number"},
	} {
		tcRepo := filepath.Join(tmp, tc.name+"_repo")
		writeFileTest(t, tcRepo, "docs/tests.md",
			"### tests/test_"+tc.name+".py\n"+
				"- `test_"+tc.name+"`: "+strings.Repeat(tc.token, 15_000)+"\n",
		)
		writeProjectConfigTest(t, tcRepo, cfgOpts)

		tStart := time.Now()
		tcRep, tcErr := RunCheckBar(ctx, tcRepo, Options{IncludePrescreens: Bool(false), HomeDir: home})
		tcElapsed := time.Since(tStart)
		if tcErr != nil {
			t.Fatalf("%s RunCheckBar failed: %v", tc.name, tcErr)
		}
		if tcRep.OK {
			t.Fatalf("%s expected OK=false", tc.name)
		}
		if len(tcRep.FigureViolations) != maxFigureViolations {
			t.Fatalf("%s len(FigureViolations) = %d, want %d", tc.name, len(tcRep.FigureViolations), maxFigureViolations)
		}
		if tcRep.FigureViolations[0].Reason != tc.reason {
			t.Fatalf("%s first violation reason = %q, want %q", tc.name, tcRep.FigureViolations[0].Reason, tc.reason)
		}
		if findCheck(t, tcRep.Checks, "no_test_figures_in_docs").Status != checks.StatusFail {
			t.Errorf("%s expected no_test_figures_in_docs FAIL", tc.name)
		}
		if tcElapsed > 2*time.Second {
			t.Errorf("%s dense 15,000 scan took %v (expected < 2s)", tc.name, tcElapsed)
		}
		t.Logf("%s dense 15,000 scan: %v", tc.name, tcElapsed)
	}

	// 4. Incremental streaming preserves exact \b word-boundary semantics across slice offsets.
	wbRepo := filepath.Join(tmp, "wb_stream_repo")
	writeFileTest(t, wbRepo, "docs/tests.md",
		"### tests/test_wb.py\n"+
			"- `test_wb`: returns 1returns 2 and 2024-01-012024-02-02 and 10%20%\n",
	)
	wbViolations, wbErrs := ScanTestsDocForFigures(wbRepo, "docs/tests.md", false)
	if len(wbErrs) != 0 {
		t.Fatalf("unexpected wb parse errors: %v", wbErrs)
	}
	if len(wbViolations) != 2 || wbViolations[0].Match != "10%" || wbViolations[1].Match != "20%" {
		t.Fatalf("streaming word-boundary mismatch: got %+v, want [10%%, 20%%] only", wbViolations)
	}
}

func TestCheckBarSharedGitContextEdgeCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Non-git project repo with protected_files -> protected_files WARN, no prescreens appended, ok=true
	nonGit := filepath.Join(tmp, "non_git_proj")
	writeFileTest(t, nonGit, "docs/tests.md", "# Tests\n")
	nonGitOpts := defaultProjectConfigOpts()
	nonGitOpts.protectedFiles = []string{"config/policy.toml"}
	writeProjectConfigTest(t, nonGit, nonGitOpts)

	nonGitRep, err := RunCheckBar(ctx, nonGit, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("non-git RunCheckBar failed: %v", err)
	}
	if !nonGitRep.OK {
		t.Fatalf("non-git repo expected ok=true, got checks=%+v", nonGitRep.Checks)
	}
	if len(nonGitRep.Checks) != 3 {
		t.Errorf("non-git repo expected 3 checks (no prescreens), got %d: %+v", len(nonGitRep.Checks), nonGitRep.Checks)
	}
	nonGitProt := findCheck(t, nonGitRep.Checks, "protected_files")
	if nonGitProt.Status != checks.StatusWarn || !strings.Contains(nonGitProt.Detail, "not a git repository") {
		t.Errorf("non-git protected_files = %+v, want WARN not a git repository", nonGitProt)
	}

	// 2. Detached HEAD -> shared gitCheckContext resolves diffBase cleanly for both gates
	detRepo := filepath.Join(tmp, "detached_repo")
	initGitRepoTest(t, detRepo, "main")
	writeFileTest(t, detRepo, "config/policy.toml", "v = 1\n")
	writeFileTest(t, detRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, detRepo, "src/app.py", "x = 1\n")
	detOpts := defaultProjectConfigOpts()
	detOpts.protectedFiles = []string{"config/policy.toml"}
	writeProjectConfigTest(t, detRepo, detOpts)
	runGitTest(t, detRepo, "add", ".")
	runGitTest(t, detRepo, "commit", "-m", "initial")
	runGitTest(t, detRepo, "checkout", "--detach", "HEAD")

	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	writeFileTest(t, detRepo, "config/policy.toml", "v = 2\n")
	writeFileTest(t, detRepo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
	runGitTest(t, detRepo, "add", ".")
	runGitTest(t, detRepo, "commit", "-m", "detached edits")

	detRep, err := RunCheckBar(ctx, detRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("detached HEAD RunCheckBar failed: %v", err)
	}
	if detRep.OK {
		t.Fatalf("detached HEAD expected FAIL")
	}
	if findCheck(t, detRep.Checks, "protected_files").Status != checks.StatusFail {
		t.Errorf("detached HEAD protected_files should FAIL")
	}
	if findCheck(t, detRep.Checks, "secret_scan").Status != checks.StatusFail {
		t.Errorf("detached HEAD secret_scan should FAIL")
	}

	// 3. Missing default branch (no --base) -> protected_files advisory WARN, prescreens still scan uncommitted diff
	missingBaseRepo := filepath.Join(tmp, "missing_base_repo")
	initGitRepoTest(t, missingBaseRepo, "develop")
	writeFileTest(t, missingBaseRepo, "config/policy.toml", "v = 1\n")
	writeFileTest(t, missingBaseRepo, "docs/tests.md", "# Tests\n")
	writeFileTest(t, missingBaseRepo, "src/app.py", "x = 1\n")
	mbOpts := defaultProjectConfigOpts()
	mbOpts.defaultBranch = "main"
	mbOpts.protectedFiles = []string{"config/policy.toml"}
	writeProjectConfigTest(t, missingBaseRepo, mbOpts)
	runGitTest(t, missingBaseRepo, "add", ".")
	runGitTest(t, missingBaseRepo, "commit", "-m", "initial on develop")

	writeFileTest(t, missingBaseRepo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
	mbRep, err := RunCheckBar(ctx, missingBaseRepo, Options{HomeDir: home})
	if err != nil {
		t.Fatalf("missing default branch RunCheckBar failed: %v", err)
	}
	if mbRep.OK {
		t.Fatalf("missing default branch uncommitted secret should fail")
	}
	mbProt := findCheck(t, mbRep.Checks, "protected_files")
	if mbProt.Status != checks.StatusWarn || !strings.Contains(mbProt.Detail, "not found") {
		t.Errorf("missing default branch protected_files = %+v, want WARN advisory", mbProt)
	}
	if findCheck(t, mbRep.Checks, "secret_scan").Status != checks.StatusFail {
		t.Errorf("missing default branch secret_scan should FAIL on uncommitted secret")
	}
}

func TestCheckBarR3_1CommittedHeadSecretMaskedByStagedChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	setupBranchRepo := func(t *testing.T, name string) (repo, home string) {
		t.Helper()
		tmp := t.TempDir()
		home = filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		repo = filepath.Join(tmp, name)
		initGitRepoTest(t, repo, "main")
		writeFileTest(t, repo, "docs/tests.md", "# Tests\n")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		writeProjectConfigTest(t, repo, defaultProjectConfigOpts())
		runGitTest(t, repo, "add", ".")
		runGitTest(t, repo, "commit", "-m", "initial")
		runGitTest(t, repo, "checkout", "-b", "feat/"+name)
		return repo, home
	}

	assertSecretFail := func(t *testing.T, label string, rep *CheckBarReport, wantPath string) int {
		t.Helper()
		if rep.OK {
			t.Fatalf("%s bypassed check-bar: checks=%+v", label, rep.Checks)
		}
		sec := findCheck(t, rep.Checks, "secret_scan")
		if sec.Status != checks.StatusFail {
			t.Fatalf("%s secret_scan = %+v, want FAIL", label, sec)
		}
		if strings.Contains(sec.Detail, fakeGH) {
			t.Errorf("%s secret_scan leaked raw secret in detail", label)
		}
		found := false
		secretCount := 0
		for _, f := range rep.PrescreenFindings {
			if strings.Contains(f.Snippet, fakeGH) {
				t.Errorf("%s finding leaked raw secret in snippet", label)
			}
			if f.Category == "secret" {
				secretCount++
				if f.Path == wantPath {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("%s expected secret finding for %s, got %+v", label, wantPath, rep.PrescreenFindings)
		}
		return secretCount
	}

	// 1. Committed secret + staged revert ("M ") -> secret_scan FAIL
	t.Run("committed_secret_staged_revert_M", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-revert")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit secret")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		runGitTest(t, repo, "add", "src/app.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged revert (M )", rep, "src/app.py")
	})

	// 2. Committed new secret file + staged git rm ("D ") -> secret_scan FAIL
	t.Run("committed_new_secret_staged_rm_D", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-rm")
		writeFileTest(t, repo, "src/head_secret.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/head_secret.py")
		runGitTest(t, repo, "commit", "-m", "commit new secret file")
		runGitTest(t, repo, "rm", "src/head_secret.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged rm (D )", rep, "src/head_secret.py")
	})

	// 3a. Committed new-in-HEAD secret + staged git mv to exempt path docs/nits/moved.md ("R ") -> secret_scan FAIL
	t.Run("committed_new_secret_staged_mv_to_exempt_R", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-mv-new-exempt")
		writeFileTest(t, repo, "src/head_secret.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/head_secret.py")
		runGitTest(t, repo, "commit", "-m", "commit new secret file")
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "mv", "src/head_secret.py", "docs/nits/moved.md")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged mv new-in-HEAD to exempt (R )", rep, "src/head_secret.py")
	})

	// 3b. Committed modified-from-base secret + staged git mv to exempt path docs/nits/moved.md ("R ") -> secret_scan FAIL
	t.Run("committed_modified_secret_staged_mv_to_exempt_R", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-mv-mod-exempt")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit modified secret")
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "mv", "src/app.py", "docs/nits/moved.md")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged mv modified-from-base to exempt (R )", rep, "src/app.py")
	})

	// 4. Committed secret overwritten by staged git mv -f src/clean.py src/head_secret.py ("R " via destGit) -> secret_scan FAIL
	t.Run("committed_secret_overwritten_by_staged_mv_destGit_R", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-mv-overwrite")
		writeFileTest(t, repo, "src/clean.py", "clean = True\n")
		writeFileTest(t, repo, "src/head_secret.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/clean.py", "src/head_secret.py")
		runGitTest(t, repo, "commit", "-m", "commit clean and secret files")
		runGitTest(t, repo, "mv", "-f", "src/clean.py", "src/head_secret.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged mv -f overwrite (R via destGit)", rep, "src/head_secret.py")
	})

	// 5a. Committed secret + staged clean revert + unstaged edit ("MM") -> secret_scan FAIL
	t.Run("committed_secret_staged_revert_unstaged_edit_MM", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-revert-mm")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit secret")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		runGitTest(t, repo, "add", "src/app.py")
		writeFileTest(t, repo, "src/app.py", "x = 2\n")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged revert + unstaged edit (MM)", rep, "src/app.py")
	})

	// 5b. Committed secret + staged clean revert + unstaged delete ("MD") -> secret_scan FAIL
	t.Run("committed_secret_staged_revert_unstaged_delete_MD", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-revert-md")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit secret")
		writeFileTest(t, repo, "src/app.py", "x = 1\n")
		runGitTest(t, repo, "add", "src/app.py")
		if err := os.Remove(filepath.Join(repo, "src", "app.py")); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged revert + unstaged delete (MD)", rep, "src/app.py")
	})

	// 6. Committed secret + staged typechange to symlink ("T ") -> secret_scan FAIL
	t.Run("committed_secret_staged_typechange_symlink_T", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-typechange")
		writeFileTest(t, repo, "src/target.py", "ok = True\n")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/target.py", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit secret")

		appPath := filepath.Join(repo, "src", "app.py")
		if err := os.Remove(appPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("target.py", appPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on Windows without privileges: %v", err)
			}
			t.Fatalf("os.Symlink failed: %v", err)
		}
		runGitTest(t, repo, "add", "src/app.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "staged typechange to symlink (T )", rep, "src/app.py")
	})

	// 7. Unstaged delete + untracked exempt copy (" D" + "?? docs/nits/moved.md") -> secret_scan FAIL
	t.Run("unstaged_delete_plus_untracked_exempt_copy", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "unstaged-del-exempt-copy")
		secretContent := "TOKEN = \"" + fakeGH + "\"\n"
		writeFileTest(t, repo, "src/head_secret.py", secretContent)
		runGitTest(t, repo, "add", "src/head_secret.py")
		runGitTest(t, repo, "commit", "-m", "commit secret file")

		writeFileTest(t, repo, "docs/nits/moved.md", secretContent)
		if err := os.Remove(filepath.Join(repo, "src", "head_secret.py")); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		assertSecretFail(t, "unstaged delete + untracked exempt copy ( D + ??)", rep, "src/head_secret.py")
	})

	// 8. Committed secret + non-masking staged edit ("M " appending clean line) -> secret_scan FAIL with EXACT count == 1
	t.Run("committed_secret_non_masking_staged_edit_no_double_count", func(t *testing.T) {
		repo, home := setupBranchRepo(t, "staged-non-masking")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\n")
		runGitTest(t, repo, "add", "src/app.py")
		runGitTest(t, repo, "commit", "-m", "commit secret")
		writeFileTest(t, repo, "src/app.py", "TOKEN = \""+fakeGH+"\"\ny = 2\n")
		runGitTest(t, repo, "add", "src/app.py")

		rep, err := RunCheckBar(ctx, repo, Options{HomeDir: home})
		if err != nil {
			t.Fatalf("RunCheckBar failed: %v", err)
		}
		count := assertSecretFail(t, "non-masking staged edit (M )", rep, "src/app.py")
		if count != 1 {
			t.Fatalf("non-masking staged edit reported %d secret findings, want exactly 1 (zero double-counting): %+v", count, rep.PrescreenFindings)
		}
	})

	// 9. Unit test for parsePorcelainHeadDivergentZ
	t.Run("parsePorcelainHeadDivergentZ_unit", func(t *testing.T) {
		exempt := prescreens.NormalizeExemptPatterns([]string{"docs/findings.md", "docs/nits"})

		// R/C both-side extraction, A /AM/AD/AT skipping, unmerged AU/AA inclusion,
		// unstaged/untracked/ignored skipping, exempt filtering, and deduplication.
		raw := strings.Join([]string{
			"R  docs/nits/moved.md", "src/from_exempt_dest.py",
			"R  src/overwrite_dest.py", "src/clean_src.py",
			"C  src/copy_dest.py", "src/copy_src.py",
			"A  src/staged_add.py",
			"AM src/staged_add_mod.py",
			"AD src/staged_add_del.py",
			"AT src/staged_add_type.py",
			"AU src/unmerged_au.py",
			"AA src/unmerged_aa.py",
			"UU src/unmerged_uu.py",
			"M  src/mod.py",
			"MM src/mod.py", // duplicate gitPath -> deduplicated
			"D  src/del.py",
			"T  src/typechange.py",
			"M  docs/findings.md",
			"M  docs/nits/note.md",
			" M src/unstaged_only.py",
			" D src/unstaged_del.py",
			"?? src/untracked.py",
			"!! src/ignored.py",
		}, "\x00") + "\x00"

		got := parsePorcelainHeadDivergentZ(raw, "", exempt, false)
		want := []porcelainPathEntry{
			{gitPath: "src/from_exempt_dest.py", rel: "src/from_exempt_dest.py"},
			{gitPath: "src/overwrite_dest.py", rel: "src/overwrite_dest.py"},
			{gitPath: "src/clean_src.py", rel: "src/clean_src.py"},
			{gitPath: "src/copy_dest.py", rel: "src/copy_dest.py"},
			{gitPath: "src/copy_src.py", rel: "src/copy_src.py"},
			{gitPath: "src/unmerged_au.py", rel: "src/unmerged_au.py"},
			{gitPath: "src/unmerged_aa.py", rel: "src/unmerged_aa.py"},
			{gitPath: "src/unmerged_uu.py", rel: "src/unmerged_uu.py"},
			{gitPath: "src/mod.py", rel: "src/mod.py"},
			{gitPath: "src/del.py", rel: "src/del.py"},
			{gitPath: "src/typechange.py", rel: "src/typechange.py"},
		}
		if len(got) != len(want) {
			t.Fatalf("parsePorcelainHeadDivergentZ len = %d (%+v), want %d (%+v)", len(got), got, len(want), want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("parsePorcelainHeadDivergentZ[%d] = %+v, want %+v", i, got[i], want[i])
			}
		}

		// Monorepo core.ignorecase subpath folding + exempt filtering
		monoRaw := strings.Join([]string{
			"R  packages/pkga/docs/nits/moved.md", "packages/pkga/src/secret.py",
			"AU packages/pkga/src/conflict.py",
			"A  packages/pkga/src/new_add.py",
			"M  packages/pkgb/src/outside.py",
		}, "\x00") + "\x00"

		gotCI := parsePorcelainHeadDivergentZ(monoRaw, "Packages/PkgA", exempt, true)
		wantCI := []porcelainPathEntry{
			{gitPath: "packages/pkga/src/secret.py", rel: "src/secret.py"},
			{gitPath: "packages/pkga/src/conflict.py", rel: "src/conflict.py"},
		}
		if len(gotCI) != len(wantCI) {
			t.Fatalf("parsePorcelainHeadDivergentZ(ci=true) = %+v, want %+v", gotCI, wantCI)
		}
		for i := range wantCI {
			if gotCI[i] != wantCI[i] {
				t.Errorf("parsePorcelainHeadDivergentZ(ci=true)[%d] = %+v, want %+v", i, gotCI[i], wantCI[i])
			}
		}

		// Case-sensitive mode rejects mismatched subpath casing
		if gotCS := parsePorcelainHeadDivergentZ(monoRaw, "Packages/PkgA", exempt, false); len(gotCS) != 0 {
			t.Errorf("parsePorcelainHeadDivergentZ(ci=false) = %+v, want empty", gotCS)
		}
	})
}
