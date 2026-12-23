package simplify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

type testSourceFile struct {
	path    string
	content string
}

func writeTestFiles(t *testing.T, root string, files []testSourceFile) {
	t.Helper()
	for _, f := range files {
		writeTestFile(t, root, f.path, f.content)
	}
}

func analyzeBaselineFiles(t *testing.T, label string, files ...testSourceFile) *SimplifyReport {
	t.Helper()
	repo := t.TempDir()
	writeTestFiles(t, repo, files)
	rep, err := Analyze(repo, Options{ScopeKind: ScopeBaseline})
	if err != nil {
		t.Fatalf("Analyze(%s): %v", label, err)
	}
	return rep
}

func passthroughSummaries(rep *SimplifyReport) []string {
	var wrappers []string
	for _, p := range rep.RedundancyPatterns {
		if p.RuleID == RuleEmptyPassthroughWrapper {
			wrappers = append(wrappers, p.Summary)
		}
	}
	return wrappers
}

func passthroughPathSummaries(rep *SimplifyReport) map[string]bool {
	got := make(map[string]bool)
	for _, p := range rep.RedundancyPatterns {
		if p.RuleID == RuleEmptyPassthroughWrapper {
			got[p.Path+":"+p.Summary] = true
		}
	}
	return got
}

func hasPassthroughInPath(got map[string]bool, path, nameSubstr string) (string, bool) {
	prefix := path + ":"
	for k := range got {
		if strings.HasPrefix(k, prefix) && strings.Contains(k, nameSubstr) {
			return k, true
		}
	}
	return "", false
}

func assertNoRedundancyRule(t *testing.T, rep *SimplifyReport, ruleID, msg string) {
	t.Helper()
	for _, p := range rep.RedundancyPatterns {
		if p.RuleID == ruleID {
			t.Errorf("%s: %+v", msg, p)
		}
	}
}

func assertSinglePassthrough(t *testing.T, rep *SimplifyReport, wantName string) {
	t.Helper()
	wrappers := passthroughSummaries(rep)
	if len(wrappers) != 1 || !strings.Contains(wrappers[0], wantName) {
		t.Errorf("expected only %s passthrough wrapper, got %+v", wantName, wrappers)
	}
}

func hasUnusedHelper(rep *SimplifyReport, path, symbol string) bool {
	for _, u := range rep.UnusedHelperCandidates {
		if (path == "" || u.Path == path) && u.Symbol == symbol {
			return true
		}
	}
	return false
}

func assertBaselineStressBounded(t *testing.T, repo, label string) {
	t.Helper()
	t0 := time.Now()
	rep, err := Analyze(repo, Options{ScopeKind: ScopeBaseline})
	dt := time.Since(t0)
	if err != nil {
		t.Fatalf("Analyze(%s): %v", label, err)
	}
	if dt > testutil.LinearBudget(10*time.Second) {
		t.Fatalf("%s stress took %v (want <= %v, possible O(N^2) regression)", label, dt, testutil.LinearBudget(10*time.Second))
	}
	if len(rep.ComplexityHotspots) > maxFindingsPerDetector ||
		len(rep.UnusedHelperCandidates) > maxFindingsPerDetector ||
		len(rep.RedundancyPatterns) > maxFindingsPerDetector {
		t.Errorf("%s exceeded cap %d", label, maxFindingsPerDetector)
	}
}

func makeDeepGoFunc(name string, depth int) string {
	var b strings.Builder
	b.WriteString("func " + name + "(x int) int {\n")
	for i := 0; i < depth; i++ {
		b.WriteString(strings.Repeat("\t", i+1) + "if x > 0 {\n")
	}
	b.WriteString(strings.Repeat("\t", depth+1) + "return x\n")
	for i := depth - 1; i >= 0; i-- {
		b.WriteString(strings.Repeat("\t", i+1) + "}\n")
	}
	b.WriteString("\treturn 0\n}\n")
	return b.String()
}

func makeLongGoFunc(name string, bodyLines int) string {
	var b strings.Builder
	b.WriteString("func " + name + "(v int) int {\n")
	for i := 0; i < bodyLines; i++ {
		b.WriteString("\tv++\n")
	}
	b.WriteString("\treturn v\n}\n")
	return b.String()
}

func makeCloneBlockGo(fnName string) string {
	return `func ` + fnName + `(items []int, limit int) (int, error) {
	total := 0
	for i, v := range items {
		if v < 0 {
			return 0, fmt.Errorf("negative value at %d", i)
		}
		if v > limit {
			total += limit
		} else {
			total += v
		}
		if total > 10000 {
			return total, nil
		}
	}
	return total, nil
}
`
}

func TestSimplifyAllFourDetectorsMultiLanguage(t *testing.T) {
	repo := t.TempDir()

	// 1. Go production file exercising all 4 detectors + exclusions.
	goProd := "package sample\n\nimport \"fmt\"\n\n" +
		makeCloneBlockGo("ProcessAlpha") + "\n" +
		makeDeepGoFunc("deeplyNestedGo", 5) + "\n" +
		makeLongGoFunc("veryLongGo", 82) + "\n" +
		`type Svc struct{}

// Methods with receivers must NOT be flagged as zero-caller free helpers (may satisfy interfaces).
func (s *Svc) unexportedMethod() int { return 1 }

func init() {}
func main() {}

// Used only in prod_test.go — must NOT be flagged!
func calledOnlyInTests(x int) int { return x + 1 }

// Mentioned only in a comment and string — MUST be flagged as zero-caller!
// orphanGoHelper is discussed in docs
func orphanGoHelper(x int) int {
	_ = "orphanGoHelper"
	return x * 2
}

// Trivial redundancy: redundant_bool_return (if/else + if/return)
func isPositive(n int) bool {
	if n > 0 {
		return true
	} else {
		return false
	}
}

func isZero(n int) bool {
	if n == 0 {
		return true
	}
	return false
}

// Trivial redundancy: identical_if_else_branch
func pickSame(flag bool, a int) int {
	if flag {
		return a + 1
	} else {
		return a + 1
	}
}

// Distinct string literals in if/else must NOT be flagged!
func pickDistinctStrings(flag bool) string {
	if flag {
		return "alpha"
	} else {
		return "beta"
	}
}

// Trivial redundancy: empty_passthrough_wrapper (private)
func wrapCompute(a, b int) int {
	return ComputeTarget(a, b)
}

// Exported passthrough must NOT be flagged!
func PublicWrapCompute(a, b int) int {
	return ComputeTarget(a, b)
}

func ComputeTarget(a, b int) int {
	return a + b
}

// Fake braces/ifs inside comments and raw strings must NOT trigger complexity!
func cleanWithStringsAndComments() string {
	/* if a { if b { if c { if d { if e { } } } } } */
	return ` + "`if a { if b { if c { if d { if e { } } } } }`" + `
}
`
	writeTestFile(t, repo, "pkg/sample.go", goProd)

	// Second Go file with identical clone block to form a clone cluster + caller for wrapCompute.
	goPeer := "package sample\n\nimport \"fmt\"\n\n" +
		makeCloneBlockGo("ProcessBeta") + "\n" +
		"func UseHelpers() int { return wrapCompute(1, 2) + deepCaller() }\n" +
		"func deepCaller() int { return deeplyNestedGo(1) + veryLongGo(1) + pickSame(true, 1) }\n"
	writeTestFile(t, repo, "pkg/peer.go", goPeer)

	// Go test file calling calledOnlyInTests.
	goTest := `package sample

import "testing"

func TestCalledOnlyInTests(t *testing.T) {
	if calledOnlyInTests(2) != 3 {
		t.Fatal("mismatch")
	}
	_ = isPositive(1)
	_ = isZero(0)
	_ = pickDistinctStrings(true)
	_ = cleanWithStringsAndComments()
}
`
	writeTestFile(t, repo, "pkg/sample_test.go", goTest)

	// 2. Python file exercising indent complexity, unused private helper, and redundancies.
	pyProd := `def _orphan_py_helper(v):
    return v + 1

def _tested_py_helper(v):
    return v + 2

def __dunder_excluded__(v):
    return v

def _wrap_py(a, b):
    return target_fn(a, b)

def target_fn(a, b):
    return a + b

def py_bool_redundant(flag):
    if flag > 0:
        return True
    else:
        return False

def py_identical_branches(flag, x):
    if flag:
        val = x + 1
        return val
    else:
        val = x + 1
        return val

def py_distinct_string_branches(flag):
    if flag:
        return "yes"
    else:
        return "no"

def py_deep_complexity(a, b, c, d, e):
    """if a: if b: if c: if d: if e: pass"""
    if a:
        if b:
            for i in c:
                if d:
                    if e:
                        return i
    return 0
`
	writeTestFile(t, repo, "py/service.py", pyProd)
	writeTestFile(t, repo, "py/test_service.py", "from service import _tested_py_helper, _wrap_py\nassert _tested_py_helper(1) == 3\nassert _wrap_py(1, 2) == 3\n")

	// 3. TypeScript file exercising unused non-exported helper, passthrough, template interpolation, and branch complexity.
	tsProd := `function orphanTsHelper(x: number): number {
  return x * 3;
}

function usedInTemplate(x: number): string {
  return String(x);
}

export function publicTsEntry(a: number, b: number, c: number, d: number): string {
  if (a > 0 && b > 0 && c > 0 && d > 0) {
    if (a > 1 || b > 1 || c > 1 || d > 1) {
      if (a > 2 && b > 2 && c > 2 && d > 2) {
        return ` + "`val=${usedInTemplate(a)}`" + `;
      }
    }
  }
  return wrapTs(a, b);
}

function wrapTs(a: number, b: number): string {
  return formatPair(a, b);
}

export function formatPair(a: number, b: number): string {
  return String(a + b);
}
`
	writeTestFile(t, repo, "web/app.ts", tsProd)

	// 4. Rust file exercising non-pub helper, pub exclusion, char literal vs lifetime, and passthrough.
	rsProd := `fn orphan_rust_helper<'a>(s: &'a str) -> char {
    let _ = 'x';
    s.chars().next().unwrap_or('a')
}

pub fn exported_rust_fn(x: i32) -> i32 {
    wrap_rust(x)
}

fn wrap_rust(x: i32) -> i32 {
    core_rust(x)
}

fn core_rust(x: i32) -> i32 {
    if x > 0 {
        return x;
    }
    return 0;
}
`
	writeTestFile(t, repo, "rust/lib.rs", rsProd)

	// 5. Keyword-block (Ruby) & GDScript complexity.
	rbProd := `def deep_ruby(a, b, c, d, e)
  if a
    if b
      if c
        if d
          if e
            return 1
          end
        end
      end
    end
  end
  0
end
`
	writeTestFile(t, repo, "rb/worker.rb", rbProd)

	gdProd := `func deep_gd(a, b, c, d, e):
	if a:
		if b:
			if c:
				if d:
					if e:
						return 1
	return 0
`
	writeTestFile(t, repo, "game/player.gd", gdProd)

	// Run Baseline analysis over the full multi-language repo.
	rep, err := Analyze(repo, Options{
		ScopeKind: ScopeBaseline,
		MinLines:  8,
		MinTokens: 40,
	})
	if err != nil {
		t.Fatalf("Analyze(baseline): %v", err)
	}

	// Verify Detector 1: Clone clusters.
	if len(rep.CloneClusters) == 0 {
		t.Fatalf("expected at least 1 clone cluster across pkg/sample.go and pkg/peer.go, got 0")
	}
	foundGoClone := false
	for _, cl := range rep.CloneClusters {
		if len(cl.Occurrences) >= 2 && cl.Occurrences[0].Path == "pkg/peer.go" && cl.Occurrences[1].Path == "pkg/sample.go" {
			foundGoClone = true
		}
	}
	if !foundGoClone {
		t.Errorf("expected Go clone cluster across pkg/peer.go and pkg/sample.go, got %+v", rep.CloneClusters)
	}

	// Verify Detector 2: Structural complexity hotspots across Go, Python, TS, Ruby, GDScript.
	hotBySym := make(map[string]ComplexityHotspot)
	for _, h := range rep.ComplexityHotspots {
		hotBySym[h.Symbol] = h
	}
	for _, wantSym := range []string{"deeplyNestedGo", "veryLongGo", "py_deep_complexity", "publicTsEntry", "deep_ruby", "deep_gd"} {
		if _, ok := hotBySym[wantSym]; !ok {
			t.Errorf("expected complexity hotspot for %q, got hotspots=%+v", wantSym, rep.ComplexityHotspots)
		}
	}
	if _, bad := hotBySym["cleanWithStringsAndComments"]; bad {
		t.Errorf("comments/strings falsely triggered complexity hotspot for cleanWithStringsAndComments")
	}
	if hotBySym["deeplyNestedGo"].MaxNestingDepth < 5 {
		t.Errorf("deeplyNestedGo MaxNestingDepth = %d, want >= 5", hotBySym["deeplyNestedGo"].MaxNestingDepth)
	}
	if hotBySym["veryLongGo"].LineCount < 80 {
		t.Errorf("veryLongGo LineCount = %d, want >= 80", hotBySym["veryLongGo"].LineCount)
	}

	// Verify Detector 3: Zero-caller unexported/private helper candidates.
	unusedBySym := make(map[string]UnusedHelperCandidate)
	for _, u := range rep.UnusedHelperCandidates {
		if !u.VerifyBeforeDeleting || u.Note != UnusedHelperNote {
			t.Errorf("unused candidate %q missing verify flag or note: %+v", u.Symbol, u)
		}
		unusedBySym[u.Symbol] = u
	}
	for _, wantUnused := range []string{"orphanGoHelper", "_orphan_py_helper", "orphanTsHelper", "orphan_rust_helper"} {
		if _, ok := unusedBySym[wantUnused]; !ok {
			t.Errorf("expected zero-caller helper %q, got %+v", wantUnused, rep.UnusedHelperCandidates)
		}
	}
	for _, mustExclude := range []string{"calledOnlyInTests", "unexportedMethod", "main", "init", "_tested_py_helper", "__dunder_excluded__", "usedInTemplate", "exported_rust_fn", "publicTsEntry"} {
		if _, bad := unusedBySym[mustExclude]; bad {
			t.Errorf("symbol %q must NOT be flagged as unused helper", mustExclude)
		}
	}

	// Verify Detector 4: Trivial redundancy patterns.
	type ruleKey struct {
		rule string
		path string
	}
	redCounts := make(map[ruleKey]int)
	for _, p := range rep.RedundancyPatterns {
		redCounts[ruleKey{p.RuleID, p.Path}]++
		if strings.Contains(p.Snippet, "pickDistinctStrings") || strings.Contains(p.Snippet, "py_distinct_string_branches") {
			t.Errorf("distinct string branches falsely flagged as identical_if_else_branch: %+v", p)
		}
		if strings.Contains(p.Summary, "PublicWrapCompute") {
			t.Errorf("exported wrapper falsely flagged as empty_passthrough_wrapper: %+v", p)
		}
	}
	for _, want := range []ruleKey{
		{RuleRedundantBoolReturn, "pkg/sample.go"},
		{RuleIdenticalIfElseBranch, "pkg/sample.go"},
		{RuleEmptyPassthroughWrapper, "pkg/sample.go"},
		{RuleRedundantBoolReturn, "py/service.py"},
		{RuleIdenticalIfElseBranch, "py/service.py"},
		{RuleEmptyPassthroughWrapper, "py/service.py"},
		{RuleEmptyPassthroughWrapper, "web/app.ts"},
		{RuleEmptyPassthroughWrapper, "rust/lib.rs"},
	} {
		if redCounts[want] == 0 {
			t.Errorf("expected redundancy pattern %+v, got patterns=%+v", want, rep.RedundancyPatterns)
		}
	}

	// Verify ScopeDiff filters to only diff-touched files while STILL counting cross-repo test callers!
	diffRep, err := Analyze(repo, Options{
		ScopeKind:  ScopeDiff,
		ScopePaths: []string{"pkg/sample.go"},
		MinLines:   8,
		MinTokens:  40,
	})
	if err != nil {
		t.Fatalf("Analyze(diff): %v", err)
	}
	if diffRep.ScannedFileCount != 1 || diffRep.ScannedFiles[0] != "pkg/sample.go" {
		t.Errorf("unexpected diff scanned files: %+v", diffRep.ScannedFiles)
	}
	for _, u := range diffRep.UnusedHelperCandidates {
		if u.Symbol == "calledOnlyInTests" {
			t.Errorf("diff-scoped analysis must still count test callers across repo; falsely flagged calledOnlyInTests")
		}
	}
	if len(diffRep.CloneClusters) == 0 {
		t.Errorf("diff-scoped analysis should retain clone clusters touching pkg/sample.go")
	}

	// Verify ScopePaths restricts findings to scoped directory only.
	pathsRep, err := Analyze(repo, Options{
		ScopeKind:  ScopePaths,
		ScopePaths: []string{"py"},
		MinLines:   8,
		MinTokens:  40,
	})
	if err != nil {
		t.Fatalf("Analyze(paths): %v", err)
	}
	if len(pathsRep.CloneClusters) != 0 {
		t.Errorf("scoped py/ analysis must filter out pkg/ clone clusters, got %+v", pathsRep.CloneClusters)
	}
	for _, h := range pathsRep.ComplexityHotspots {
		if !strings.HasPrefix(h.Path, "py/") {
			t.Errorf("scoped py/ hotspot leaked outside scope: %+v", h)
		}
	}

	// S3-R1-13: Verify `--scope .` produces identical findings (including .gd) to ScopeBaseline.
	t.Run("scope_dot_matches_baseline_parity_including_gd", func(t *testing.T) {
		dotRep, err := Analyze(repo, Options{
			ScopeKind:  ScopePaths,
			ScopePaths: []string{"."},
			MinLines:   8,
			MinTokens:  40,
		})
		if err != nil {
			t.Fatalf("Analyze(ScopePaths, '.'): %v", err)
		}
		if dotRep.ScannedFileCount != rep.ScannedFileCount || dotRep.TotalRepoFilesScanned != rep.TotalRepoFilesScanned {
			t.Fatalf("scope '.' file counts (%d/%d) != baseline (%d/%d)",
				dotRep.ScannedFileCount, dotRep.TotalRepoFilesScanned, rep.ScannedFileCount, rep.TotalRepoFilesScanned)
		}
		if strings.Join(dotRep.ScannedFiles, ",") != strings.Join(rep.ScannedFiles, ",") {
			t.Fatalf("scope '.' ScannedFiles %v != baseline %v", dotRep.ScannedFiles, rep.ScannedFiles)
		}
		if len(dotRep.CloneClusters) != len(rep.CloneClusters) ||
			len(dotRep.ComplexityHotspots) != len(rep.ComplexityHotspots) ||
			len(dotRep.UnusedHelperCandidates) != len(rep.UnusedHelperCandidates) ||
			len(dotRep.RedundancyPatterns) != len(rep.RedundancyPatterns) {
			t.Fatalf("scope '.' detector counts (%d/%d/%d/%d) != baseline (%d/%d/%d/%d)",
				len(dotRep.CloneClusters), len(dotRep.ComplexityHotspots), len(dotRep.UnusedHelperCandidates), len(dotRep.RedundancyPatterns),
				len(rep.CloneClusters), len(rep.ComplexityHotspots), len(rep.UnusedHelperCandidates), len(rep.RedundancyPatterns))
		}
		foundGD := false
		for _, h := range dotRep.ComplexityHotspots {
			if h.Symbol == "deep_gd" && h.Path == "game/player.gd" {
				foundGD = true
			}
		}
		if !foundGD {
			t.Errorf("scope '.' missing GDScript hotspot deep_gd: %+v", dotRep.ComplexityHotspots)
		}
		for _, u := range dotRep.UnusedHelperCandidates {
			if strings.TrimSpace(u.Snippet) == "" {
				t.Errorf("lazy snippet missing for unused helper %q in scope '.'", u.Symbol)
			}
		}
	})

	// S3-R1-1: Java/C#/PHP malformed empty comma parameter lists never panic, and valid PHP `$a` still works.
	t.Run("malformed_empty_param_chunks_no_panic_and_php_dollar_params", func(t *testing.T) {
		r := t.TempDir()
		writeTestFile(t, r, "src/Bad.java", "class Bad {\n  private void f(,) { return target(); }\n  private int g(int a,, int b) { return real(a, b); }\n}\n")
		writeTestFile(t, r, "src/Bad.cs", "class Bad {\n  private void f(,) { return target(); }\n  private int g(int a,, int b) { return real(a, b); }\n}\n")
		writeTestFile(t, r, "src/Service.php", "<?php\nclass Service {\n  private function bad(,) { return target(); }\n  private function bad2($a,, $b) { return target($a, $b); }\n  private function wrapPhp($a, $b) { return realPhp($a, $b); }\n}\n")

		res, err := Analyze(r, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze failed on malformed param lists: %v", err)
		}
		foundPHPWrap := false
		for _, p := range res.RedundancyPatterns {
			if p.RuleID == RuleEmptyPassthroughWrapper && strings.Contains(p.Summary, "wrapPhp") {
				foundPHPWrap = true
			}
		}
		if !foundPHPWrap {
			t.Errorf("expected valid PHP passthrough wrapper wrapPhp($a, $b) to be detected, got %+v", res.RedundancyPatterns)
		}
	})

	// S3-R1-2: Go control headers with `;` and composite literals, plus C-style `for (;;)` complexity.
	t.Run("go_init_semicolons_composite_literals_and_c_for_complexity", func(t *testing.T) {
		r := t.TempDir()
		goCode := `package ctrl

type cfg struct{ ok bool }

func deepGoInitHeaders(items []int, flag bool) int {
	preamble := len(items)
	_ = preamble
	if err := check(); err != nil {
		for i := 0; i < len(items); i++ {
			switch v := items[i]; v {
			default:
				if x := (cfg{ok: flag}); x.ok {
					if y := (cfg{}); y.ok {
						return v
					}
				}
			}
		}
	} else if err2 := check(); err2 != nil {
		return -1
	}
	return 0
}

func check() error { return nil }
`
		writeTestFile(t, r, "pkg/ctrl.go", goCode)

		cCode := `int deepCFor(int n) {
	for (int i = 0; i < n; i++) {
		for (int j = 0; j < n; j++) {
			for (int k = 0; k < n; k++) {
				for (int l = 0; l < n; l++) {
					for (int m = 0; m < n; m++) {
						if (m > 0) return m;
					}
				}
			}
		}
	}
	return 0;
}

int bracelessIfReset(int c) {
	if (c) foo();
	{
		{
			{
				{
					{
						return 1;
					}
				}
			}
		}
	}
}
`
		writeTestFile(t, r, "native/loop.c", cCode)

		res, err := Analyze(r, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze failed: %v", err)
		}
		bySym := make(map[string]ComplexityHotspot)
		for _, h := range res.ComplexityHotspots {
			bySym[h.Symbol] = h
		}
		if h, ok := bySym["deepGoInitHeaders"]; !ok || h.MaxNestingDepth < 5 {
			t.Errorf("expected deepGoInitHeaders nesting >= 5, got %+v (all=%+v)", h, res.ComplexityHotspots)
		}
		if h, ok := bySym["deepCFor"]; !ok || h.MaxNestingDepth < 5 {
			t.Errorf("expected deepCFor nesting >= 5, got %+v (all=%+v)", h, res.ComplexityHotspots)
		}
		if _, bad := bySym["bracelessIfReset"]; bad {
			t.Errorf("C braceless `if (c) foo();` followed by plain block should reset stmtStart, got %+v", bySym["bracelessIfReset"])
		}
	})

	// S3-R1-3: JS/TS identifiers containing `$` are counted consistently across Pass 1 and Pass 2.
	t.Run("jsts_dollar_identifiers_not_falsely_unused", func(t *testing.T) {
		r := t.TempDir()
		writeTestFile(t, r, "web/fmt.ts", `function $format(v: string): string {
  return v.trim();
}
function render$inner(v: string): string {
  return $format(v);
}
function $orphanDollar(v: string): string {
  return v;
}
export function entry(v: string): string {
  return render$inner(v);
}
`)
		res, err := Analyze(r, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(jsts dollar): %v", err)
		}
		unused := make(map[string]bool)
		for _, u := range res.UnusedHelperCandidates {
			unused[u.Symbol] = true
		}
		if unused["$format"] || unused["render$inner"] {
			t.Errorf("called `$` helpers falsely flagged as unused: %+v", res.UnusedHelperCandidates)
		}
		if !unused["$orphanDollar"] {
			t.Errorf("expected uncalled $orphanDollar to be flagged as unused, got %+v", res.UnusedHelperCandidates)
		}
	})

	// S3-R1-4: Brace `else if` Form B chain is excluded from redundant_bool_return.
	t.Run("brace_else_if_form_b_not_flagged", func(t *testing.T) {
		res := analyzeBaselineFiles(t, "chain", testSourceFile{"pkg/chain.go", `package chain

func checkChain(a, b bool) bool {
	if a {
		return false
	} else if b {
		return true
	}
	return false
}
`})
		assertNoRedundancyRule(t, res, RuleRedundantBoolReturn, "`else if` Form B chain falsely flagged as redundant_bool_return")
	})

	// S3-R1-5: Python triple-quoted string distinctness, column-0 closing docstring, and trailing code indentation.
	t.Run("python_triple_quote_distinctness_and_column0_docstring", func(t *testing.T) {
		r := t.TempDir()
		pySrc := "def pick_doc(flag):\n" +
			"    if flag:\n" +
			"        return \"\"\"alpha\n" +
			"multiline\"\"\"\n" +
			"    else:\n" +
			"        return \"\"\"beta\n" +
			"multiline\"\"\"\n\n" +
			"def deep_with_col0_doc(a, b, c, d, e):\n" +
			"    \"\"\"\n" +
			"Col0 docstring line\n" +
			"\"\"\"\n" +
			"    x = \"\"\"hello\n" +
			"world\n" +
			"\"\"\".strip()\n" +
			"    if a:\n" +
			"        if b:\n" +
			"            if c:\n" +
			"                if d:\n" +
			"                    if e:\n" +
			"                        return x\n" +
			"    return \"\"\n"
		writeTestFile(t, r, "py/triple.py", pySrc)

		res, err := Analyze(r, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(python triple): %v", err)
		}
		for _, p := range res.RedundancyPatterns {
			if p.RuleID == RuleIdenticalIfElseBranch {
				t.Errorf("distinct triple-quoted branches falsely flagged as identical_if_else_branch: %+v", p)
			}
		}
		foundDeep := false
		for _, h := range res.ComplexityHotspots {
			if h.Symbol == "deep_with_col0_doc" && h.MaxNestingDepth >= 5 {
				foundDeep = true
			}
		}
		if !foundDeep {
			t.Errorf("column-0 closing docstring broke nesting detection for deep_with_col0_doc: %+v", res.ComplexityHotspots)
		}
	})
}

func TestSimplifyValidateScopePathsFailClosed(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	writeTestFile(t, repo, "src/ok.go", "package src\n")
	writeTestFile(t, outside, "secret.go", "package outside\n")

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"nul_byte", "src/ok\x00.go"},
		{"newline_control", "src/ok.go\n"},
		{"bidi_override", "src/\u202eok.go"},
		{"line_sep", "src/\u2028ok.go"},
		{"abs_posix", "/etc/passwd"},
		{"unc_path", `\\server\share\file.go`},
		{"drive_abs", `C:\Windows\System32`},
		{"drive_rel", `C:relative.go`},
		{"parent_traversal", "../outside"},
		{"nested_traversal", "src/../../outside"},
		{"backslash_traversal", `src\..\outside`},
		{"nonexistent", "src/does_not_exist.go"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateScopePaths(repo, []string{tc.raw}); err == nil {
				t.Errorf("ValidateScopePaths(%q) succeeded, expected fail-closed error", tc.raw)
			}
			if _, err := Analyze(repo, Options{ScopeKind: ScopePaths, ScopePaths: []string{tc.raw}}); err == nil {
				t.Errorf("Analyze(ScopePaths, %q) succeeded, expected fail-closed error", tc.raw)
			}
		})
	}

	if runtime.GOOS != "windows" {
		t.Run("symlink_leaf_rejected", func(t *testing.T) {
			link := filepath.Join(repo, "src", "escape.go")
			if err := os.Symlink(filepath.Join(outside, "secret.go"), link); err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateScopePaths(repo, []string{"src/escape.go"}); err == nil {
				t.Fatalf("expected symlink leaf to be rejected fail-closed")
			}
		})
		t.Run("symlink_intermediate_dir_rejected", func(t *testing.T) {
			linkDir := filepath.Join(repo, "linked_dir")
			if err := os.Symlink(outside, linkDir); err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateScopePaths(repo, []string{"linked_dir/secret.go"}); err == nil {
				t.Fatalf("expected intermediate symlink dir to be rejected fail-closed")
			}
		})
		// S3-R1-9: POSIX backslash handling — `.\.` and `.\` must fail closed (never collapse to `.`),
		// and literal `src/a\b.go` must remain distinct from `src/a/b.go`.
		t.Run("posix_backslash_dot_fails_closed_and_literal_backslash_filename_distinct", func(t *testing.T) {
			for _, bad := range []string{`.\.`, `.\`} {
				if _, err := ValidateScopePaths(repo, []string{bad}); err == nil {
					t.Errorf("POSIX ValidateScopePaths(%q) unexpectedly collapsed to root; expected fail-closed error", bad)
				}
			}

			bsRepo := t.TempDir()
			writeTestFile(t, bsRepo, "src/a/b.go", "package a\n"+makeDeepGoFunc("nestedDirFile", 5))
			litPath := filepath.Join(bsRepo, "src", `a\b.go`)
			if err := os.WriteFile(litPath, []byte("package lit\n"+makeDeepGoFunc("literalBackslashFile", 5)), 0o644); err != nil {
				t.Fatalf("write literal backslash file: %v", err)
			}

			validated, err := ValidateScopePaths(bsRepo, []string{`src/a\b.go`})
			if err != nil {
				t.Fatalf("ValidateScopePaths literal backslash failed: %v", err)
			}
			if len(validated) != 1 || validated[0] != `src/a\b.go` {
				t.Fatalf("expected literal path src/a\\b.go, got %+v", validated)
			}

			for _, mode := range []string{ScopePaths, ScopeDiff} {
				rep, aerr := Analyze(bsRepo, Options{ScopeKind: mode, ScopePaths: []string{`src/a\b.go`}})
				if aerr != nil {
					t.Fatalf("Analyze(%s, literal backslash) failed: %v", mode, aerr)
				}
				if len(rep.ScannedFiles) != 1 || rep.ScannedFiles[0] != `src/a\b.go` {
					t.Errorf("Analyze(%s) scanned %+v, want [src/a\\b.go]", mode, rep.ScannedFiles)
				}
				if len(rep.ComplexityHotspots) != 1 || rep.ComplexityHotspots[0].Symbol != "literalBackslashFile" {
					t.Errorf("Analyze(%s) conflated src/a\\b.go with src/a/b.go: hotspots=%+v", mode, rep.ComplexityHotspots)
				}
			}
		})
	}

	// Valid path succeeds and normalizes cleanly.
	got, err := ValidateScopePaths(repo, []string{"./src/", "src/ok.go"})
	if err != nil {
		t.Fatalf("ValidateScopePaths valid paths failed: %v", err)
	}
	if len(got) != 2 || got[0] != "src" || got[1] != "src/ok.go" {
		t.Errorf("unexpected normalized scope paths: %+v", got)
	}

	// Nit 1: O(1) intermediate *os.Root handle closing on deep multi-segment paths,
	// preserving symlink rejection at both deep intermediate and leaf segments.
	t.Run("Nit1_deep_nested_scope_O1_root_handles_and_symlink_rejection", func(t *testing.T) {
		deepRepo := t.TempDir()
		deepDir := "d01/d02/d03/d04/d05/d06/d07/d08/d09/d10/d11/d12"
		deepFile := deepDir + "/deep.go"
		writeTestFile(t, deepRepo, deepFile, "package deep\n"+makeDeepGoFunc("deepNestedHotspot", 5))

		validated, verr := ValidateScopePaths(deepRepo, []string{deepDir, deepFile})
		if verr != nil {
			t.Fatalf("ValidateScopePaths on 12-level nested path failed: %v", verr)
		}
		if len(validated) != 2 || validated[0] != deepDir || validated[1] != deepFile {
			t.Fatalf("unexpected validated deep paths: %+v", validated)
		}

		for _, scope := range []string{deepDir, deepFile} {
			rep, aerr := Analyze(deepRepo, Options{ScopeKind: ScopePaths, ScopePaths: []string{scope}})
			if aerr != nil {
				t.Fatalf("Analyze(%q) failed: %v", scope, aerr)
			}
			if len(rep.ScannedFiles) != 1 || rep.ScannedFiles[0] != deepFile {
				t.Errorf("Analyze(%q) scanned %+v, want [%s]", scope, rep.ScannedFiles, deepFile)
			}
			if len(rep.ComplexityHotspots) != 1 || rep.ComplexityHotspots[0].Symbol != "deepNestedHotspot" {
				t.Errorf("Analyze(%q) hotspots = %+v, want deepNestedHotspot", scope, rep.ComplexityHotspots)
			}
		}

		if runtime.GOOS != "windows" {
			// Deep leaf symlink at depth 12 rejected fail-closed.
			deepLeafLink := filepath.Join(deepRepo, filepath.FromSlash(deepDir), "escape.go")
			if err := os.Symlink(filepath.Join(outside, "secret.go"), deepLeafLink); err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateScopePaths(deepRepo, []string{deepDir + "/escape.go"}); err == nil {
				t.Errorf("expected deep leaf symlink to be rejected fail-closed")
			}

			// Deep intermediate symlink at depth 6 rejected fail-closed.
			midParent := filepath.Join(deepRepo, "m01", "m02", "m03", "m04", "m05")
			if err := os.MkdirAll(midParent, 0o755); err != nil {
				t.Fatal(err)
			}
			midLink := filepath.Join(midParent, "m06_link")
			if err := os.Symlink(outside, midLink); err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateScopePaths(deepRepo, []string{"m01/m02/m03/m04/m05/m06_link/secret.go"}); err == nil {
				t.Errorf("expected deep intermediate symlink to be rejected fail-closed")
			}
		}
	})
}

func TestSimplifySecretRedactionAndNonNilJSON(t *testing.T) {
	secret := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)

	// 1. Empty report emits `[]` for all slices, never `null`.
	emptyRepo := t.TempDir()
	emptyRep, err := Analyze(emptyRepo, Options{ScopeKind: ScopeBaseline})
	if err != nil {
		t.Fatalf("Analyze(empty): %v", err)
	}
	rawEmpty, err := json.Marshal(emptyRep)
	if err != nil {
		t.Fatalf("json.Marshal(emptyRep): %v", err)
	}
	if strings.Contains(string(rawEmpty), ":null") {
		t.Errorf("empty SimplifyReport JSON must not contain null slices: %s", string(rawEmpty))
	}

	// 2. Direct MarshalJSON on report and each struct redacts secrets across every field.
	rep := SimplifyReport{
		ScopeKind: ScopeDiff,
		ComplexityHotspots: []ComplexityHotspot{{
			Path:    "a.go",
			Symbol:  "fn",
			Reason:  "token=" + secret,
			Snippet: "const k = \"" + secret + "\"",
		}},
		UnusedHelperCandidates: []UnusedHelperCandidate{{
			Path:                 "a.go",
			Symbol:               "unused",
			Line:                 10,
			Snippet:              "func unused() { _ = \"" + secret + "\" }",
			VerifyBeforeDeleting: true,
			Note:                 "secret=" + secret,
		}},
		RedundancyPatterns: []RedundancyPattern{{
			RuleID:    RuleRedundantBoolReturn,
			Path:      "a.go",
			StartLine: 1,
			EndLine:   5,
			Summary:   "leak=" + secret,
			Snippet:   "if key == \"" + secret + "\" { return true }",
		}},
	}
	assertSimplifyReportJSONRedactsSecret(t, rep, secret, "leaked unredacted secret")

	// 3. S3-R1-6: Snippet extraction redacts secrets straddling byte 197 and 3-line PEM keys.
	t.Run("snippet_straddling_byte_197_and_multiline_pem_redacted", func(t *testing.T) {
		straddle := strings.Repeat("a", 190) + " " + secret + " end"
		got := prescreens.ExtractRedactedSnippet([]string{straddle}, 1, 1)
		if strings.Contains(got, secret) || strings.Contains(got, "A1b2C3d4E5") {
			t.Fatalf("ExtractRedactedSnippet leaked token straddling byte 197: %q", got)
		}
		pem := []string{
			"-----BEGIN " + "RSA PRIVATE KEY-----",
			"MIIEowIBAAKCAQEAt0pS3cr3tP3mK3yB0dyPayload1234567890",
			"-----END " + "RSA PRIVATE KEY-----",
		}
		gotPEM := prescreens.ExtractRedactedSnippet(pem, 1, 3)
		if strings.Contains(gotPEM, "MIIEowIBAAKCAQEA") || strings.Contains(gotPEM, "t0pS3cr3tP3mK3y") {
			t.Fatalf("ExtractRedactedSnippet leaked 3-line PEM material: %q", gotPEM)
		}
	})

	// 4. S3-R1-7: Secret-bearing filenames, symbols, ScopePaths, ScannedFiles, CloneCluster paths, and SimplifyError.
	t.Run("secret_in_paths_symbols_clusters_and_errors_redacted", func(t *testing.T) {
		secPath := "pkg/file_" + secret + ".go"
		secSym := "fn_" + secret
		secRep := SimplifyReport{
			ScopeKind:    ScopePaths,
			ScopePaths:   []string{secPath},
			ScannedFiles: []string{secPath},
			CloneClusters: []prescreens.CloneCluster{{
				CloneType:  prescreens.CloneType1Exact,
				Partition:  prescreens.PartitionProd,
				TokenCount: 60,
				LineCount:  10,
				Occurrences: []prescreens.CloneOccurrence{
					{Path: secPath, StartLine: 1, EndLine: 10, TokenCount: 60},
					{Path: "pkg/peer_" + secret + ".go", StartLine: 1, EndLine: 10, TokenCount: 60},
				},
				Snippet: `k := "` + secret + `"`,
			}},
			ComplexityHotspots: []ComplexityHotspot{{
				Path:   secPath,
				Symbol: secSym,
				Reason: "high nesting",
			}},
			UnusedHelperCandidates: []UnusedHelperCandidate{{
				Path:                 secPath,
				Symbol:               secSym,
				Line:                 4,
				VerifyBeforeDeleting: true,
				Note:                 UnusedHelperNote,
			}},
			RedundancyPatterns: []RedundancyPattern{{
				RuleID:  RuleRedundantBoolReturn,
				Path:    secPath,
				Summary: "redundant",
			}},
		}
		assertSimplifyReportJSONRedactsSecret(t, secRep, secret, "leaked secret in Path/Symbol/ScopePaths/ScannedFiles/Cluster")

		// SimplifyError.Error() sanitizes tokens and URL credentials.
		secErr := &SimplifyError{Msg: "invalid --scope path \"" + secret + "\" " + "https://" + "alice:" + "supersecret" + "@db.internal/x"}
		if errText := secErr.Error(); strings.Contains(errText, secret) || strings.Contains(errText, "supersecret") {
			t.Errorf("SimplifyError.Error() leaked secret or URL userinfo: %q", errText)
		}
	})
}

func assertSimplifyReportJSONRedactsSecret(t *testing.T, rep SimplifyReport, secret, leakContext string) {
	t.Helper()
	for name, val := range map[string]any{
		"report":     rep,
		"hotspot":    rep.ComplexityHotspots[0],
		"unused":     rep.UnusedHelperCandidates[0],
		"redundancy": rep.RedundancyPatterns[0],
	} {
		data, merr := json.Marshal(val)
		if merr != nil {
			t.Fatalf("MarshalJSON(%s): %v", name, merr)
		}
		if strings.Contains(string(data), secret) || strings.Contains(string(data), "A1b2C3d4E5") {
			t.Errorf("MarshalJSON(%s) %s: %s", name, leakContext, string(data))
		}
	}
}

func TestSimplifyBudgetsIgnoreGlobsAndExemptFiles(t *testing.T) {
	repo := t.TempDir()
	writeTestFile(t, repo, "vendor/lib/bad.go", "package lib\n"+makeDeepGoFunc("vendorDeep", 6))
	writeTestFile(t, repo, "node_modules/pkg/bad.js", "function nmDeep(x) { if(x){if(x){if(x){if(x){if(x){return 1;}}}}} }\n")
	writeTestFile(t, repo, "gen/model.pb.go", "package gen\n"+makeDeepGoFunc("pbDeep", 6))
	writeTestFile(t, repo, "ignored/skip.go", "package ignored\n"+makeDeepGoFunc("ignoredDeep", 6))
	writeTestFile(t, repo, "exempt/skip.go", "package exempt\n"+makeDeepGoFunc("exemptDeep", 6))
	writeTestFile(t, repo, "bin/corrupt.go", "package bin\n\x00\xff\xfe binary payload")
	writeTestFile(t, repo, "src/good.go", "package src\n"+makeDeepGoFunc("realDeep", 5))

	rep, err := Analyze(repo, Options{
		ScopeKind:      ScopeBaseline,
		IgnoreGlobs:    []string{"ignored/**"},
		ExemptPatterns: []string{"exempt/"},
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(rep.ComplexityHotspots) != 1 || rep.ComplexityHotspots[0].Symbol != "realDeep" {
		t.Fatalf("expected only realDeep hotspot after skipping vendor/node_modules/pb.go/ignored/exempt/binary, got %+v", rep.ComplexityHotspots)
	}
}

func TestSimplifyAdversarialLinearTimeStress(t *testing.T) {
	repo := t.TempDir()

	// Construct pathological deeply nested braces, long comment/string runs, and 120 files.
	var bigGo strings.Builder
	bigGo.WriteString("package stress\n\n")
	for f := 0; f < 40; f++ {
		bigGo.WriteString("func stressFn" + string(rune('A'+(f%26))) + strings.Repeat("x", f%5+1) + "(a int) bool {\n")
		for i := 0; i < 60; i++ {
			bigGo.WriteString("\tif a > 0 { a-- }\n")
		}
		bigGo.WriteString("\tif a == 0 {\n\t\treturn true\n\t}\n\treturn false\n}\n\n")
	}
	// Pathological unclosed comment/brace-like string runs.
	bigGo.WriteString("var s = \"" + strings.Repeat("if { else { return true } } ", 500) + "\"\n")

	for i := 0; i < 60; i++ {
		name := filepath.Join("pkg", "f_"+string(rune('a'+i/26))+string(rune('a'+i%26))+".go")
		writeTestFile(t, repo, name, bigGo.String())
	}

	start := time.Now()
	rep, err := Analyze(repo, Options{ScopeKind: ScopeBaseline})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Analyze(stress): %v", err)
	}
	if elapsed > testutil.LinearBudget(10*time.Second) {
		t.Fatalf("adversarial linear-time stress test took %v (want <= %v)", elapsed, testutil.LinearBudget(10*time.Second))
	}
	if len(rep.CloneClusters) > maxFindingsPerDetector ||
		len(rep.ComplexityHotspots) > maxFindingsPerDetector ||
		len(rep.UnusedHelperCandidates) > maxFindingsPerDetector ||
		len(rep.RedundancyPatterns) > maxFindingsPerDetector {
		t.Errorf("detector output exceeded cap of %d: clones=%d hotspots=%d unused=%d redundancy=%d",
			maxFindingsPerDetector, len(rep.CloneClusters), len(rep.ComplexityHotspots),
			len(rep.UnusedHelperCandidates), len(rep.RedundancyPatterns))
	}

	// S3-R1-8: Adversarial O(N) linearity across Elixir/Rust/JS single-line, 200k-blank-line Go,
	// unclosed `func a(`, nested `private` Java, and deeply nested Python.
	t.Run("adversarial_r1_8_strict_linear_time_patterns", func(t *testing.T) {
		advRepo := t.TempDir()

		// 1. Single-line Elixir with thousands of `if` tokens followed by a single `do:` at end.
		writeTestFile(t, advRepo, "ex/single.ex", "def f(x) do\n"+strings.Repeat("if x ", 4000)+"do: 1\nend\n")
		// 2. Single-line Rust with thousands of `fn` tokens.
		writeTestFile(t, advRepo, "rs/single.rs", strings.Repeat("fn f() {} ", 2500)+"\n")
		// 3. Single-line JS with thousands of `function` tokens.
		writeTestFile(t, advRepo, "js/single.js", strings.Repeat("function f() {} ", 2500)+"\n")
		// 4. 200k-blank-line Go file followed by many private funcs.
		var blankGo strings.Builder
		blankGo.WriteString("package blanks\n")
		blankGo.WriteString(strings.Repeat("\n", 200000))
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&blankGo, "func h%d() {}\n", i)
		}
		writeTestFile(t, advRepo, "go/blanks.go", blankGo.String())
		// 5. Unclosed `func a(` storm.
		writeTestFile(t, advRepo, "go/unclosed.go", "package u\n"+strings.Repeat("func a(\n", 3000))
		// 6. Nested `private` Java methods with large bodies.
		var javaNest strings.Builder
		javaNest.WriteString("class Deep {\n")
		for i := 0; i < 400; i++ {
			fmt.Fprintf(&javaNest, "private void m%d(int a) {\n", i)
		}
		javaNest.WriteString("int x = 1;\n")
		for i := 0; i < 400; i++ {
			javaNest.WriteString("}\n")
		}
		javaNest.WriteString("}\n")
		writeTestFile(t, advRepo, "java/Deep.java", javaNest.String())
		// 7. Deeply nested Python `if` ladder.
		var pyDeep strings.Builder
		pyDeep.WriteString("def deep_py(x):\n")
		for i := 0; i < 500; i++ {
			pyDeep.WriteString(strings.Repeat("  ", i+1) + "if x:\n")
		}
		pyDeep.WriteString(strings.Repeat("  ", 501) + "return 1\n")
		writeTestFile(t, advRepo, "py/deep.py", pyDeep.String())
		assertBaselineStressBounded(t, advRepo, "adversarial R1-8")
	})

	// S3-R1-12: Top-50 bounded cap across > 250 hotspots/redundancies/unused helpers + lazy snippets populated.
	t.Run("top50_bounded_pruning_and_lazy_unused_snippets", func(t *testing.T) {
		capRepo := t.TempDir()
		var src strings.Builder
		src.WriteString("package captest\n\n")
		for i := 0; i < 240; i++ {
			fmt.Fprintf(&src, "func orphan%03d(x int) bool {\n", i)
			src.WriteString("\tif x > 0 {\n\t\tif x > 1 {\n\t\t\tif x > 2 {\n\t\t\t\tif x > 3 {\n\t\t\t\t\tif x > 4 {\n\t\t\t\t\t\treturn true\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n")
			src.WriteString("\tif x == 0 {\n\t\treturn true\n\t}\n\treturn false\n}\n\n")
		}
		writeTestFile(t, capRepo, "pkg/many.go", src.String())

		capRep, cerr := Analyze(capRepo, Options{ScopeKind: ScopeBaseline})
		if cerr != nil {
			t.Fatalf("Analyze(cap): %v", cerr)
		}
		if len(capRep.ComplexityHotspots) != maxFindingsPerDetector {
			t.Errorf("expected exactly %d capped hotspots, got %d", maxFindingsPerDetector, len(capRep.ComplexityHotspots))
		}
		if len(capRep.RedundancyPatterns) != maxFindingsPerDetector {
			t.Errorf("expected exactly %d capped redundancies, got %d", maxFindingsPerDetector, len(capRep.RedundancyPatterns))
		}
		if len(capRep.UnusedHelperCandidates) != maxFindingsPerDetector {
			t.Errorf("expected exactly %d capped unused helpers, got %d", maxFindingsPerDetector, len(capRep.UnusedHelperCandidates))
		}
		for _, u := range capRep.UnusedHelperCandidates {
			if !strings.Contains(u.Snippet, "func "+u.Symbol) {
				t.Errorf("lazy snippet mismatch for %q: got %q", u.Symbol, u.Snippet)
			}
		}
	})

	// S3-R2-1: stripIndentLangLines must remain strictly O(N) time and space on
	// 512 KiB .py/.gd files with massive leading indentation and repeated multiline triple quotes.
	t.Run("r2_1_strip_indent_multiline_triple_quote_no_oom", func(t *testing.T) {
		const leadSpaces = 256 * 1024
		const tripleUnit = "\"\"\"\n\"\"\" + "
		// Keep total file size just under maxFileBytes (512 KiB) so Analyze loads and scans both files.
		reps := (240 * 1024) / len(tripleUnit)
		payload := strings.Repeat(" ", leadSpaces) + strings.Repeat(tripleUnit, reps) + "\"\"\"\n\"\"\"\n"

		t0 := time.Now()
		stripped := stripIndentLangLines(payload)
		dtStrip := time.Since(t0)
		if dtStrip > testutil.LinearBudget(5*time.Second) {
			t.Fatalf("stripIndentLangLines took %v on 500 KiB adversarial triple-quote input (want <= %v)", dtStrip, testutil.LinearBudget(5*time.Second))
		}
		totalTrimmedBytes := 0
		for _, ln := range stripped {
			totalTrimmedBytes += len(ln.trimmed)
		}
		if totalTrimmedBytes > 4*len(payload) {
			t.Fatalf("stripIndentLangLines output grew super-linearly: trimmedBytes=%d > 4*len(src)=%d", totalTrimmedBytes, 4*len(payload))
		}
		if len(stripped) < reps || stripped[0].indent != leadSpaces {
			t.Fatalf("unexpected indentLine output: len=%d firstIndent=%d (want >=%d, indent=%d)", len(stripped), stripped[0].indent, reps, leadSpaces)
		}

		tqRepo := t.TempDir()
		writeTestFile(t, tqRepo, "py/huge_tq.py", "def f():\n"+payload)
		writeTestFile(t, tqRepo, "gd/huge_tq.gd", "func f():\n"+payload)

		t1 := time.Now()
		tqRep, err := Analyze(tqRepo, Options{ScopeKind: ScopeBaseline})
		dtAnalyze := time.Since(t1)
		if err != nil {
			t.Fatalf("Analyze(r2_1): %v", err)
		}
		if dtAnalyze > testutil.LinearBudget(10*time.Second) {
			t.Fatalf("Analyze took %v on 500 KiB .py/.gd triple-quote inputs (want <= %v)", dtAnalyze, testutil.LinearBudget(10*time.Second))
		}
		if tqRep.ScannedFileCount != 2 {
			t.Fatalf("expected both 500 KiB .py and .gd files to be scanned, got %d", tqRep.ScannedFileCount)
		}
	})

	// S3-R2-2: 512 KiB single-line files with thousands of redundancy hits use lazy top-50
	// streaming snippet extraction and never leak secrets straddling the 8 KiB work window.
	t.Run("r2_2_single_line_512kb_lazy_snippets_and_8kb_straddle", func(t *testing.T) {
		secTok := "ghp_" + strings.Repeat("R2b9K8m7P6", 4)
		const goUnit = "if x { return true } else { return false }; "
		const jsUnit = "if (x) { return true; } else { return false; } "

		var goBuf strings.Builder
		goBuf.WriteString(`package single; func hugeRedundant(x bool) bool { _ = "` + secTok + `"; `)
		for goBuf.Len() < 490*1024 {
			goBuf.WriteString(goUnit)
		}
		goBuf.WriteString("return false }\n")

		var jsBuf strings.Builder
		jsBuf.WriteString(`function hugeRedundantJS(x) { const k = "` + secTok + `"; `)
		for jsBuf.Len() < 490*1024 {
			jsBuf.WriteString(jsUnit)
		}
		jsBuf.WriteString("return false; }\n")

		singleRepo := t.TempDir()
		writeTestFile(t, singleRepo, "pkg/single.go", goBuf.String())
		writeTestFile(t, singleRepo, "web/single.js", jsBuf.String())

		t0 := time.Now()
		sRep, err := Analyze(singleRepo, Options{ScopeKind: ScopeBaseline})
		dt := time.Since(t0)
		if err != nil {
			t.Fatalf("Analyze(r2_2): %v", err)
		}
		if dt > testutil.LinearBudget(10*time.Second) {
			t.Fatalf("Analyze took %v on 500 KiB single-line Go/JS files (want <= %v)", dt, testutil.LinearBudget(10*time.Second))
		}
		if len(sRep.RedundancyPatterns) != maxFindingsPerDetector {
			t.Fatalf("expected %d capped redundancy patterns, got %d", maxFindingsPerDetector, len(sRep.RedundancyPatterns))
		}
		for i, rp := range sRep.RedundancyPatterns {
			if rp.Snippet == "" {
				t.Fatalf("winning RedundancyPatterns[%d] missing lazy snippet", i)
			}
			if strings.Contains(rp.Snippet, secTok) || strings.Contains(rp.Snippet, "R2b9K8m7P6") {
				t.Fatalf("winning RedundancyPatterns[%d] leaked secret in snippet: %q", i, rp.Snippet)
			}
		}
		for i, hs := range sRep.ComplexityHotspots {
			if hs.Snippet == "" {
				t.Fatalf("winning ComplexityHotspots[%d] missing lazy snippet", i)
			}
			if strings.Contains(hs.Snippet, secTok) || strings.Contains(hs.Snippet, "R2b9K8m7P6") {
				t.Fatalf("winning ComplexityHotspots[%d] leaked secret in snippet: %q", i, hs.Snippet)
			}
		}

		// 512 KiB line with ~8180 spaces + secret, plus 8180 non-space prefix + secret straddling 8 KiB cutoff.
		spaced512 := "lead" + strings.Repeat(" ", 8180) + secTok + " " + strings.Repeat("q", 500*1024)
		gotSpaced := prescreens.ExtractRedactedSnippet([]string{spaced512}, 1, 1)
		if gotSpaced == "" || strings.Contains(gotSpaced, secTok) || strings.Contains(gotSpaced, "R2b9K8m7P6") {
			t.Fatalf("ExtractRedactedSnippet leaked secret on 512 KiB spaced line: %q", gotSpaced)
		}
		straddle512 := strings.Repeat("a", 8180) + " " + secTok + " " + strings.Repeat("b", 500*1024)
		gotStraddle := prescreens.ExtractRedactedSnippet([]string{straddle512}, 1, 1)
		if gotStraddle == "" || strings.Contains(gotStraddle, secTok) || strings.Contains(gotStraddle, "R2b9K8m7P6") || strings.Contains(gotStraddle, "ghp_") {
			t.Fatalf("ExtractRedactedSnippet leaked partial secret straddling 8 KiB boundary: %q", gotStraddle)
		}
	})

	// AS-R1-1 (PERF-1): Seeded streaming clone clustering prevents >200 larger untouched
	// early-alphabet clusters from starving diff/scoped files and skips untouched test
	// partitions when only production files (without private helpers) are in scope.
	t.Run("seeded_starvation_immunity_and_partition_skip", func(t *testing.T) {
		repo := t.TempDir()

		// Build 220 distinct larger untouched clone clusters across early-alphabet files
		// (`a_untouched_00_a.go` / `a_untouched_00_b.go` ... `a_untouched_10_a.go` / `a_untouched_10_b.go`),
		// 20 clusters per pair, each structurally distinct and larger than the target clone.
		buildLargeUntouchedFunc := func(idx int) string {
			// Vary control-flow structure across functions via a deterministic bitmask
			// so adjacent clusters never merge and each cluster stays structurally distinct.
			var b strings.Builder
			fmt.Fprintf(&b, "func UntouchedHeavy%03d(items []int, limit int) int {\n", idx)
			b.WriteString("\ttotal := 0\n")
			b.WriteString("\tfor i, v := range items {\n")
			b.WriteString("\t\tif v < 0 {\n")
			b.WriteString("\t\t\tcontinue\n")
			b.WriteString("\t\t}\n")
			for step := 0; step < 8; step++ {
				if (idx>>uint(step%8))&1 == 1 {
					fmt.Fprintf(&b, "\t\tif v > limit+%d && i >= %d {\n\t\t\ttotal += v * %d\n\t\t} else {\n\t\t\ttotal += i + %d\n\t\t}\n", step+1, step, step+2, step+3)
				} else {
					fmt.Fprintf(&b, "\t\tswitch {\n\t\tcase v == limit+%d:\n\t\t\ttotal += v + %d\n\t\tdefault:\n\t\t\ttotal += i*%d + 1\n\t\t}\n", step+1, step+5, step+2)
				}
			}
			b.WriteString("\t}\n")
			b.WriteString("\treturn total\n")
			b.WriteString("}\n")
			return b.String()
		}

		for pair := 0; pair < 11; pair++ {
			var srcA, srcB strings.Builder
			srcA.WriteString("package untouched\n\n")
			srcB.WriteString("package untouched\n\n")
			for k := 0; k < 20; k++ {
				idx := pair*20 + k
				fn := buildLargeUntouchedFunc(idx)
				srcA.WriteString(fn)
				srcB.WriteString(fn)
				// Insert distinct separator blocks so each function forms its own cluster.
				fmt.Fprintf(&srcA, "var sepA_%03d = %d\n\n", idx, idx)
				fmt.Fprintf(&srcB, "var sepB_%03d = []int{%d, %d}\n\n", idx, idx, idx+1)
			}
			writeTestFile(t, repo, fmt.Sprintf("a_untouched_%02d_a.go", pair), srcA.String())
			writeTestFile(t, repo, fmt.Sprintf("a_untouched_%02d_b.go", pair), srcB.String())
		}

		// Untouched test-partition clone that MUST NOT be walked when only prod is in scope.
		testClone := `package tests

func VerifyWorkflowBatch(inputs []int, threshold int) int {
	sum := 0
	for idx, val := range inputs {
		if val <= 0 {
			continue
		}
		if val > threshold {
			sum += val*2 + idx
		} else {
			sum += val + idx
		}
		if sum > 5000 {
			return sum
		}
	}
	return sum
}
`
		writeTestFile(t, repo, "tests/untouched_a_test.go", testClone)
		writeTestFile(t, repo, "tests/untouched_b_test.go", testClone)

		// Smaller target clone shared between early-alphabet untouched peer `a_peer/peer.go`
		// and late-alphabet changed/scoped file `z_changed/dup.go` (exported func -> 0 private helpers).
		targetClone := `package target

func ComputeScoreWindow(values []int, capVal int) int {
	acc := 0
	for idx, item := range values {
		if item < 0 {
			continue
		}
		if item > capVal {
			acc += capVal + idx
		} else {
			acc += item + idx
		}
		if acc > 900 {
			return acc
		}
	}
	return acc
}
`
		writeTestFile(t, repo, "a_peer/peer.go", targetClone)
		writeTestFile(t, repo, "z_changed/dup.go", targetClone)

		// Tiny prod file below thresholds (for O(1) zero-walk fast path verification).
		writeTestFile(t, repo, "z_tiny/tiny.go", "package tiny\n\nfunc Tiny() int { return 1 }\n")

		hasTargetCluster := func(rep *SimplifyReport) bool {
			for _, cl := range rep.CloneClusters {
				hasPeer, hasChanged := false, false
				for _, occ := range cl.Occurrences {
					if occ.Path == "a_peer/peer.go" {
						hasPeer = true
					}
					if occ.Path == "z_changed/dup.go" {
						hasChanged = true
					}
				}
				if hasPeer && hasChanged {
					return true
				}
			}
			return false
		}

		assertSeedScope := func(label string, kind string, scopePaths []string) {
			t.Helper()
			var walkReads []string
			restore := prescreens.ObserveDedupRepoWalkFileReads(repo, func(relPath string) {
				walkReads = append(walkReads, relPath)
			})
			rep, err := Analyze(repo, Options{
				ScopeKind:  kind,
				ScopePaths: scopePaths,
			})
			restore()
			if err != nil {
				t.Fatalf("Analyze(%s): %v", label, err)
			}
			if !hasTargetCluster(rep) {
				t.Fatalf("%s starved target clone (z_changed/dup.go <-> a_peer/peer.go); clusters=%+v", label, rep.CloneClusters)
			}
			for _, p := range walkReads {
				if strings.HasPrefix(p, "tests/") {
					t.Errorf("%s with prod-only seed unexpectedly walked test file %q", label, p)
				}
			}
		}

		// 1. ScopeDiff must detect z_changed/dup.go <-> a_peer/peer.go without starvation
		//    and skip untouched test-partition files completely.
		assertSeedScope("ScopeDiff", ScopeDiff, []string{"z_changed/dup.go"})

		// 2. Subset ScopePaths must likewise detect z_changed/dup.go <-> a_peer/peer.go
		//    without starvation and skip untouched test-partition files.
		assertSeedScope("ScopePaths", ScopePaths, []string{"z_changed"})

		// 3. Tiny diff file with no qualifying tokens/lines and no private helpers performs 0 repo walk reads.
		var tinyWalkReads []string
		restoreTiny := prescreens.ObserveDedupRepoWalkFileReads(repo, func(relPath string) {
			tinyWalkReads = append(tinyWalkReads, relPath)
		})
		tinyRep, err := Analyze(repo, Options{
			ScopeKind:  ScopeDiff,
			ScopePaths: []string{"z_tiny/tiny.go"},
		})
		restoreTiny()
		if err != nil {
			t.Fatalf("Analyze(ScopeDiff tiny): %v", err)
		}
		if len(tinyWalkReads) != 0 {
			t.Errorf("expected 0 repo walk reads for tiny non-qualifying seed, got %d (%v)", len(tinyWalkReads), tinyWalkReads)
		}
		if len(tinyRep.CloneClusters) != 0 {
			t.Errorf("expected 0 clusters for tiny seed, got %+v", tinyRep.CloneClusters)
		}
	})

	// W3B-R2-1: Per-line directive memoization in unused.go prevents O(N^2) rescanning
	// of a large preceding whitespace line across thousands of same-line private decls
	// in Rust, Dart, and Elixir while invalidating cleanly across line advances.
	t.Run("w3b_r2_1_same_line_directive_memo_rust_dart_elixir", func(t *testing.T) {
		const wsBytes = 256 * 1024
		wsLine := strings.Repeat(" ", wsBytes)

		buildSameLine := func(count int, writeDecl func(*strings.Builder, int)) string {
			var b strings.Builder
			b.Grow(count * 20)
			for i := 0; i < count; i++ {
				if i > 0 {
					b.WriteByte(' ')
				}
				writeDecl(&b, i)
			}
			return b.String()
		}

		cases := []struct {
			name        string
			ext         string
			sameLineN   int
			before      string
			directive   string
			sameLine    string
			after       string
			secondDir   string
			secondSkip  string
			afterSecond string
			prefix      string
			suffix      string
			wantPresent []string
		}{
			{
				name:      "rust",
				ext:       ".rs",
				sameLineN: 8000,
				before:    "fn before_dir() {}",
				directive: "#[no_mangle]",
				sameLine: buildSameLine(8000, func(b *strings.Builder, i int) {
					fmt.Fprintf(b, "fn rust_helper_decl_%04d(){}", i)
				}),
				after:       "fn after_dir() {}",
				secondDir:   "#[test]",
				secondSkip:  "fn skipped_second() {}",
				afterSecond: "fn after_second() {}",
				wantPresent: []string{"before_dir", "after_dir", "after_second"},
			},
			{
				name:      "dart",
				ext:       ".dart",
				sameLineN: 7500,
				before:    "void _beforeDir() {}",
				directive: "@override",
				sameLine: buildSameLine(7500, func(b *strings.Builder, i int) {
					fmt.Fprintf(b, "void _dart_helper_decl_%04d(){}", i)
				}),
				after:       "void _afterDir() {}",
				secondDir:   "@override",
				secondSkip:  "void _skippedSecond() {}",
				afterSecond: "void _afterSecond() {}",
				wantPresent: []string{"_beforeDir", "_afterDir", "_afterSecond"},
			},
			{
				name:      "elixir",
				ext:       ".ex",
				sameLineN: 6000,
				prefix:    "defmodule Stress do\n",
				before:    "defp before_dir(), do: 1",
				directive: "@impl true",
				sameLine: buildSameLine(6000, func(b *strings.Builder, i int) {
					fmt.Fprintf(b, "defp elixir_helper_decl_%04d(), do: 1;", i)
				}),
				after:       "defp after_dir(), do: 1",
				secondDir:   "@impl true",
				secondSkip:  "defp skipped_second(), do: 1",
				afterSecond: "defp after_second(), do: 1",
				suffix:      "end\n",
				wantPresent: []string{"before_dir", "after_dir", "after_second"},
			},
		}

		for _, tc := range cases {
			spec := simplifyExtSpecs[tc.ext]
			t.Run(tc.name+"_directive_present_and_line_advance", func(t *testing.T) {
				src := tc.prefix +
					tc.before + "\n" +
					tc.directive + "\n" +
					wsLine + "\n" +
					tc.sameLine + "\n" +
					strings.Repeat("\n", 9) +
					tc.after + "\n" +
					tc.secondDir + "\n" +
					tc.secondSkip + "\n" +
					strings.Repeat("\n", 9) +
					tc.afterSecond + "\n" +
					tc.suffix
				if len(src) < 460*1024 {
					t.Fatalf("%s expected ~500 KiB test input, got %d bytes", tc.name, len(src))
				}

				toks := tokenizeFile(src, spec.style)
				lines := strings.Split(src, "\n")

				t0 := time.Now()
				defs := extractPrivateHelpers("stress/"+tc.name+tc.ext, spec, toks, lines, nil)
				if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
					t.Fatalf("%s directive-present extractPrivateHelpers took %v (want <= %v; possible O(N^2) regression)", tc.name, dt, testutil.LinearBudget(2*time.Second))
				}

				got := make([]string, 0, len(defs))
				for _, d := range defs {
					got = append(got, d.symbol)
				}
				if len(got) != len(tc.wantPresent) || got[0] != tc.wantPresent[0] || got[1] != tc.wantPresent[1] || got[2] != tc.wantPresent[2] {
					t.Fatalf("%s directive-present memo/invalidation mismatch: got %v, want %v", tc.name, got, tc.wantPresent)
				}
			})

			t.Run(tc.name+"_directive_absent_and_line_advance", func(t *testing.T) {
				src := tc.prefix +
					wsLine + "\n" +
					tc.sameLine + "\n" +
					tc.secondDir + "\n" +
					tc.secondSkip + "\n" +
					strings.Repeat("\n", 9) +
					tc.afterSecond + "\n" +
					tc.suffix
				if len(src) < 460*1024 {
					t.Fatalf("%s directive-absent expected ~500 KiB test input, got %d bytes", tc.name, len(src))
				}

				toks := tokenizeFile(src, spec.style)
				lines := strings.Split(src, "\n")

				t0 := time.Now()
				defs := extractPrivateHelpers("stress/"+tc.name+"_absent"+tc.ext, spec, toks, lines, nil)
				if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
					t.Fatalf("%s directive-absent extractPrivateHelpers took %v (want <= %v; possible O(N^2) regression)", tc.name, dt, testutil.LinearBudget(2*time.Second))
				}

				wantCount := tc.sameLineN + 1
				if len(defs) != wantCount {
					t.Fatalf("%s directive-absent extracted %d helpers, want %d (sameLineN=%d + afterSecond)", tc.name, len(defs), wantCount, tc.sameLineN)
				}
				if defs[len(defs)-1].symbol != tc.wantPresent[2] {
					t.Fatalf("%s directive-absent last helper = %q, want %q", tc.name, defs[len(defs)-1].symbol, tc.wantPresent[2])
				}
			})
		}
	})
}

func TestSimplifyLexersAndAdversarialLinearity(t *testing.T) {
	t.Run("comment_and_string_lexers", func(t *testing.T) {
		repo := t.TempDir()

		// PowerShell <# ... #> block comments must not trigger complexity, unused, or redundancy.
		writeTestFile(t, repo, "ps/clean.ps1", `<#
function _FakeOrphanPS($x) {
    if ($x) { if ($x) { if ($x) { if ($x) { if ($x) { return $true } } } } }
}
#>
function Clean-PS($x) {
    return $x + 1
}
`)

		// VB.NET apostrophe comments and trailing-backslash path strings ("C:\").
		writeTestFile(t, repo, "vb/Clean.vb", `' Private Sub FakeOrphanVB()
' If a Then If b Then If c Then If d Then If e Then Return True End If
Public Class CleanVB
    Public Function GetDir() As String
        Dim p As String = "C:\"
        ' If a Then Return True Else Return False End If
        Return p
    End Function
End Class
`)

		// COBOL free-format *> and fixed-format col-7 * and / comments.
		writeTestFile(t, repo, "cob/CLEAN.cbl", `       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLEAN-COB.
       PROCEDURE DIVISION.
       MAIN-PARA.
      *    IF A > 0 IF B > 0 IF C > 0 IF D > 0 IF E > 0
000100/    IF A > 0 IF B > 0 IF C > 0 IF D > 0 IF E > 0
      *>   IF A > 0 IF B > 0 IF C > 0 IF D > 0 IF E > 0
           DISPLAY "OK"
           STOP RUN.
`)

		// Lua arbitrary-level --[===[ ... ]===] comment containing inner `]]`.
		writeTestFile(t, repo, "lua/clean.lua", `--[===[
local function fake_lua_orphan(x)
  local s = [[inner]]
  if x then if x then if x then if x then if x then return true end end end end end
end
]===]
function clean_lua(x)
  return x + 1
end
`)

		// HTML <!-- ... --> comments must not emit identifiers.
		htmlTokens := tokenizeFile("<!-- orphanHtml --><div class=\"x\">ok</div>", simplifyExtSpecs[".html"].style)
		for _, tok := range htmlTokens {
			if tok.text == "orphanHtml" {
				t.Errorf("HTML comment leaked identifier %q into tokens", tok.text)
			}
		}

		// R dot-identifiers and `<-` operator must tokenize identically in tokenizeFile & scanIdentifiers.
		rSrc := "._helper <- function(df) { return(df$col) }\n._helper(tbl)\n"
		rStyle := simplifyExtSpecs[".r"].style
		rToks := tokenizeFile(rSrc, rStyle)
		foundArrow := false
		tokIdentCount := 0
		for _, tk := range rToks {
			if tk.kind == tokPunct && tk.text == "<-" {
				foundArrow = true
			}
			if tk.kind == tokIdent && tk.text == "._helper" {
				tokIdentCount++
			}
		}
		scanIdentCount := 0
		scanIdentifiers(rSrc, rStyle, func(ident string) {
			if ident == "._helper" {
				scanIdentCount++
			}
		})
		if !foundArrow || tokIdentCount != 2 || scanIdentCount != 2 {
			t.Errorf("R lexer parity mismatch: arrow=%v tokCount=%d scanCount=%d", foundArrow, tokIdentCount, scanIdentCount)
		}

		rep, err := Analyze(repo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(lexers): %v", err)
		}
		if len(rep.ComplexityHotspots) != 0 {
			t.Errorf("commented code falsely triggered ComplexityHotspots: %+v", rep.ComplexityHotspots)
		}
		if len(rep.UnusedHelperCandidates) != 0 {
			t.Errorf("commented code falsely triggered UnusedHelperCandidates: %+v", rep.UnusedHelperCandidates)
		}
		if len(rep.RedundancyPatterns) != 0 {
			t.Errorf("commented code falsely triggered RedundancyPatterns: %+v", rep.RedundancyPatterns)
		}
	})

	t.Run("adversarial_64kib_new_lexers_linear", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "adv/lua1.lua", strings.Repeat("--[===\n", 10000))
		writeTestFile(t, repo, "adv/lua2.lua", strings.Repeat("--[===[", 9000))
		writeTestFile(t, repo, "adv/lua3.lua", strings.Repeat("if x then ", 6000))
		writeTestFile(t, repo, "adv/ps1.ps1", strings.Repeat("<#", 32000))
		writeTestFile(t, repo, "adv/ps2.ps1", strings.Repeat("<##>", 16000))
		writeTestFile(t, repo, "adv/vb1.vb", strings.Repeat("' comment\n", 6000)+strings.Repeat("If a Then\n", 4000))
		writeTestFile(t, repo, "adv/cob1.cbl", "       PROCEDURE DIVISION.\n       P1.\n"+strings.Repeat("      *> c\n", 4000)+strings.Repeat("       IF A > 0\n", 3000))
		writeTestFile(t, repo, "adv/sh1.sh", "f() {\n"+strings.Repeat("if true; then\n", 4000)+"}\n")
		writeTestFile(t, repo, "adv/rb1.rb", "class X\nprivate\n"+strings.Repeat("def f\n", 5000)+"end\n")
		writeTestFile(t, repo, "adv/r1.R", strings.Repeat("._h <- function(a) { a }\n", 2500))
		writeTestFile(t, repo, "adv/h1.html", strings.Repeat("<!--", 16000))
		assertBaselineStressBounded(t, repo, "64 KiB adversarial lexer/scanner")
	})

	// LP2-R1-1: 65,536-token Ruby `def` flood and 32,768 `do` + 32,768 `private` flood must stay O(N) (< 2s).
	t.Run("ruby_class_stack_o1_65k", func(t *testing.T) {
		rbStyle := simplifyExtSpecs[".rb"].style
		defFlood := "class X\nprivate\n" + strings.Repeat("def f\n", 32768) + "end\n"
		doPrivFlood := "class X\n" + strings.Repeat("do\n", 32768) + strings.Repeat("private\n", 32768) + "end\n"

		for _, tc := range []struct {
			name string
			src  string
		}{
			{name: "def_flood", src: defFlood},
			{name: "do_private_flood", src: doPrivFlood},
		} {
			toks := tokenizeFile(tc.src, rbStyle)
			if len(toks) < 60000 {
				t.Fatalf("%s: expected >= 60k tokens, got %d", tc.name, len(toks))
			}
			t0 := time.Now()
			_ = extractRubyPrivateHelpers("adv/rb.rb", toks)
			_ = scanRubyRedundancies("adv/rb.rb", toks)
			if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s took %v (want <= %v; possible O(N^2) classStack regression)", tc.name, dt, testutil.LinearBudget(2*time.Second))
			}
		}
	})

	// LP2-R1-2: Nested-header ~65k-token Lua, Elixir, and VB.NET passthrough stress tests (< 2s).
	t.Run("keyword_passthrough_param_cap_65k", func(t *testing.T) {
		luaSrc := strings.Repeat("local function f(", 16000) + strings.Repeat(")\nreturn 1\nend\n", 16000)
		exSrc := strings.Repeat("defp f(", 16000) + strings.Repeat(") do\n1\nend\n", 16000)
		vbSrc := strings.Repeat("Private Function F(", 16000) + strings.Repeat(")\nReturn 1\nEnd Function\n", 16000)

		cases := []struct {
			name string
			ext  string
			src  string
		}{
			{name: "lua", ext: ".lua", src: luaSrc},
			{name: "elixir", ext: ".ex", src: exSrc},
			{name: "vbnet", ext: ".vb", src: vbSrc},
		}
		for _, tc := range cases {
			spec := simplifyExtSpecs[tc.ext]
			toks := tokenizeFile(tc.src, spec.style)
			t0 := time.Now()
			_ = scanKeywordRedundancies("adv/stress"+tc.ext, spec.id, toks)
			if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s nested-header stress took %v (want <= %v; possible O(N^2) param scan)", tc.name, dt, testutil.LinearBudget(2*time.Second))
			}
		}
	})

	// LP2-R1-3: Zero per-identifier heap allocations in Pass 2 counting and low/zero per-token allocations in case-folded scanners.
	t.Run("zero_alloc_folded_hot_loops", func(t *testing.T) {
		vbSrc := "Public Class Bench\n    Public Sub Work(x As Integer)\n" +
			strings.Repeat("        If SomeCondition AndAlso OtherCondition Then\n            DoSomething(x)\n        End If\n", 300) +
			"    End Sub\nEnd Class\n"
		psSrc := "function Invoke-Bench($x) {\n" +
			strings.Repeat("    if ($x -and $y) { Write-Output $x }\n", 300) +
			"}\n"
		cobSrc := "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. BENCH.\n       PROCEDURE DIVISION.\n       MAIN-PARA.\n" +
			strings.Repeat("           IF A > 0 AND B > 0\n               DISPLAY \"OK\"\n           END-IF\n", 300) +
			"           STOP RUN.\n"

		vbStyle := simplifyExtSpecs[".vb"].style
		psStyle := simplifyExtSpecs[".ps1"].style
		cobStyle := simplifyExtSpecs[".cbl"].style

		// Pass 2 identifier counting must do 0 heap allocs per identifier (folded AND non-folded).
		defsFold := []privateHelperDef{{path: "a.vb", symbol: "DoSomething", line: 1, foldCase: true}}
		countsFold, hasFold := initCandidateSymbolCounts(defsFold)
		allocsFold := testing.AllocsPerRun(20, func() {
			*countsFold["dosomething"] = 0
			countCandidateIdentifiers(vbSrc, vbStyle, countsFold, hasFold)
		})
		if allocsFold > 0 {
			t.Errorf("folded Pass 2 countCandidateIdentifiers allocated %.1f allocs/run (want 0)", allocsFold)
		}
		if *countsFold["dosomething"] != 250 {
			t.Errorf("folded Pass 2 count mismatch: got %d, want 250 (capped)", *countsFold["dosomething"])
		}

		defsExact := []privateHelperDef{{path: "a.go", symbol: "DoSomething", line: 1, foldCase: false}}
		countsExact, hasExact := initCandidateSymbolCounts(defsExact)
		allocsExact := testing.AllocsPerRun(20, func() {
			*countsExact["DoSomething"] = 0
			countCandidateIdentifiers(vbSrc, vbStyle, countsExact, hasExact)
		})
		if allocsExact > 0 {
			t.Errorf("non-folded Pass 2 countCandidateIdentifiers allocated %.1f allocs/run (want 0)", allocsExact)
		}

		// Hot-loop scanners on multi-thousand-token VB.NET, COBOL, and PowerShell inputs must NOT allocate per token.
		vbToks := tokenizeFile(vbSrc, vbStyle)
		psToks := tokenizeFile(psSrc, psStyle)
		cobToks := tokenizeFile(cobSrc, cobStyle)

		vbCompAllocs := testing.AllocsPerRun(10, func() {
			_ = scanVBNetComplexity("bench.vb", vbToks)
		})
		if vbCompAllocs > 25 {
			t.Errorf("scanVBNetComplexity allocated %.1f allocs on %d tokens (want <= 25)", vbCompAllocs, len(vbToks))
		}
		vbUnusedAllocs := testing.AllocsPerRun(10, func() {
			_ = extractVBNetPrivateHelpers("bench.vb", vbToks)
		})
		if vbUnusedAllocs > 5 {
			t.Errorf("extractVBNetPrivateHelpers allocated %.1f allocs on %d tokens (want <= 5)", vbUnusedAllocs, len(vbToks))
		}
		cobCompAllocs := testing.AllocsPerRun(10, func() {
			_ = scanCOBOLComplexity("bench.cbl", cobToks)
		})
		if cobCompAllocs > 25 {
			t.Errorf("scanCOBOLComplexity allocated %.1f allocs on %d tokens (want <= 25)", cobCompAllocs, len(cobToks))
		}
		psCompAllocs := testing.AllocsPerRun(10, func() {
			_ = scanBraceComplexity("bench.ps1", langPowerShell, psToks)
		})
		if psCompAllocs > 25 {
			t.Errorf("scanBraceComplexity(PowerShell) allocated %.1f allocs on %d tokens (want <= 25)", psCompAllocs, len(psToks))
		}
		psUnusedAllocs := testing.AllocsPerRun(10, func() {
			_ = extractPowerShellPrivateHelpers("bench.ps1", psToks)
		})
		if psUnusedAllocs > 5 {
			t.Errorf("extractPowerShellPrivateHelpers allocated %.1f allocs on %d tokens (want <= 5)", psUnusedAllocs, len(psToks))
		}
	})

	// LP2-R1-4: PowerShell `"C:\"`, `'C:\'`, and `"say `"hi`" }"` single-line functions must not desync subsequent detectors or scanIdentifiers.
	t.Run("powershell_quote_escape_rules", func(t *testing.T) {
		psRepo := t.TempDir()
		psSrc := "function Get-Root { return \"C:\\\" }\n" +
			"function Get-Single { return 'C:\\' }\n" +
			"function Say-Hi { return \"say `\"hi`\" _InsideQuoted }\" }\n" +
			"function _UsedAfterQuote($x) { return $x + 1 }\n" +
			"function _OrphanAfterQuote($x) { return $x + 2 }\n" +
			"function Deep-AfterQuote($a, $b, $c, $d, $e) {\n" +
			"    _UsedAfterQuote $a\n" +
			"    if ($a) {\n" +
			"        if ($b) {\n" +
			"            if ($c) {\n" +
			"                if ($d) {\n" +
			"                    if ($e) { return 1 }\n" +
			"                }\n" +
			"            }\n" +
			"        }\n" +
			"    }\n" +
			"    if ($a) { return $true } else { return $false }\n" +
			"}\n"
		writeTestFile(t, psRepo, "ps/quotes.ps1", psSrc)

		// Verify scanIdentifiers does not leak `_InsideQuoted` from inside backtick-escaped string.
		psStyle := simplifyExtSpecs[".ps1"].style
		var sawInside, sawUsed int
		scanIdentifiers(psSrc, psStyle, func(ident string) {
			if ident == "_InsideQuoted" {
				sawInside++
			}
			if ident == "_UsedAfterQuote" {
				sawUsed++
			}
		})
		if sawInside != 0 || sawUsed != 2 {
			t.Errorf("PowerShell scanIdentifiers parity mismatch: sawInside=%d (want 0), sawUsed=%d (want 2)", sawInside, sawUsed)
		}

		rep, err := Analyze(psRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(ps quotes): %v", err)
		}
		foundDeep := false
		for _, h := range rep.ComplexityHotspots {
			if h.Symbol == "Deep-AfterQuote" {
				foundDeep = true
			}
		}
		if !foundDeep {
			t.Errorf("expected Deep-AfterQuote hotspot after PowerShell quote strings, got %+v", rep.ComplexityHotspots)
		}
		foundOrphan, foundUsed := false, false
		for _, u := range rep.UnusedHelperCandidates {
			if u.Symbol == "_OrphanAfterQuote" {
				foundOrphan = true
			}
			if u.Symbol == "_UsedAfterQuote" {
				foundUsed = true
			}
		}
		if !foundOrphan || foundUsed {
			t.Errorf("expected _OrphanAfterQuote=true _UsedAfterQuote=false, got %+v", rep.UnusedHelperCandidates)
		}
		foundBoolRed := false
		for _, r := range rep.RedundancyPatterns {
			if r.RuleID == RuleRedundantBoolReturn {
				foundBoolRed = true
			}
		}
		if !foundBoolRed {
			t.Errorf("expected redundant_bool_return after PowerShell quote strings, got %+v", rep.RedundancyPatterns)
		}
	})
}

func TestSimplifyLanguageParityNegativeControls(t *testing.T) {
	repo := t.TempDir()

	// 1. GDScript: Godot engine lifecycle callbacks must NOT be flagged unused or passthrough.
	writeTestFile(t, repo, "gd/player.gd", `func _init():
	pass

func _ready():
	return _used_gd(1)

func _process(delta):
	return real_step(delta)

func _physics_process(delta):
	pass

func _input(event):
	pass

func _unhandled_input(event):
	pass

func _draw():
	pass

func _notification(what):
	pass

func _used_gd(x):
	return x + 1

func _mutated_gd(a, b):
	return real_gd(b, a)

func _orphan_gd_neg(x):
	return x * 2
`)

	// 2. Dart: @override and private constructors (_MyClass) excluded; called _usedDart excluded.
	writeTestFile(t, repo, "dart/svc.dart", `class _MyState {
  _MyState() {}

  @override
  void _onInit() {}

  int _usedDart(int x) => x + 1;

  int _mutatedDart(int a, int b) {
    return realDart(a, b + 1);
  }

  int _orphanDartNeg(int x) {
    return x * 2;
  }

  int run(int x) {
    return _usedDart(x);
  }
}
`)

	// 3. Elixir: @impl skipped; called multi-clause defp skipped; uncalled 2-clause defp flagged ONCE.
	writeTestFile(t, repo, "ex/svc.ex", `defmodule Svc do
  @impl true
  defp handle_info(msg), do: msg

  defp used_multi(0), do: 1
  defp used_multi(n), do: n * used_multi(n - 1)

  defp orphan_multi(0), do: 1
  defp orphan_multi(n), do: n + 1

  defp mutated_ex(a, b) do
    real_ex(b, a)
  end

  def run(n), do: used_multi(n)
end
`)

	// 4. Ruby: public section after private, initialize, def self.foo excluded; inline private def flagged.
	writeTestFile(t, repo, "rb/svc.rb", `class Svc
  def initialize(x)
    @x = x
  end

  def self.class_helper(x)
    x + 1
  end

  private def inline_orphan_rb(x)
    x + 1
  end

  private

  def used_priv_rb(x)
    x + 1
  end

  def mutated_rb(a, b)
    real_rb(b, a)
  end

  public

  def public_after_priv(x)
    used_priv_rb(x)
  end
end
`)

	// 5. R: called ._used_r() not flagged; uncalled ._orphan_r_neg flagged; mutated wrapper not flagged.
	writeTestFile(t, repo, "r/svc.R", `._used_r <- function(x) { return(x + 1) }
._orphan_r_neg <- function(x) { return(x + 2) }
._mutated_r <- function(a, b) { return(real_r(b, a)) }
entry_r <- function(x) { return(._used_r(x)) }
`)

	// 6. VB.NET: case-insensitive call DoWork/dowork, Sub New, Overrides excluded; OrphanVBNeg flagged.
	writeTestFile(t, repo, "vb/Svc.vb", `Public Class Svc
    Private Sub New()
    End Sub

    Private Overrides Sub OnStart()
    End Sub

    Private Sub DoWork(x As Integer)
        Console.WriteLine(x + 1)
    End Sub

    Private Function MutatedVB(a As Integer, b As Integer) As Integer
        Return RealVB(b, a)
    End Function

    Private Sub OrphanVBNeg(x As Integer)
        Console.WriteLine(x + 2)
    End Sub

    Public Sub Run(x As Integer)
        dowork(x)
    End Sub
End Class
`)

	// 7. PowerShell: case-insensitive script:Used-PS / _UsedPS excluded; script:OrphanPS / _OrphanPS2 flagged.
	writeTestFile(t, repo, "ps/Svc.ps1", `function script:Used-PS($x) { return $x + 1 }
function _UsedPS($x) { return $x + 2 }
function script:OrphanPS($x) { return $x + 3 }
function _OrphanPS2($x) { return $x + 4 }
function _MutatedPS($a, $b) { return Real-PS $b $a }
function Invoke-Entry($x) {
    $a = used-ps $x
    return _usedps $a
}
`)

	// 8. C/C++, Zig, Gleam, Perl, Shell negative controls.
	writeTestFile(t, repo, "c/svc.c", `static int proto_only(int x);
extern int extern_fn(int x) { return x; }
int public_c(int x) { return x; }
static int mutated_c(int a, int b) { return real_c(a + 1, b); }
static int orphan_c_neg(int x) { return x; }
`)
	writeTestFile(t, repo, "zig/svc.zig", `pub fn pubZig(x: i32) i32 { return x; }
export fn expZig(x: i32) i32 { return x; }
extern fn extZig(x: i32) i32;
fn mutatedZig(a: i32, b: i32) i32 { return realZig(b, a); }
fn orphanZigNeg(x: i32) i32 { return x; }
`)
	writeTestFile(t, repo, "gleam/svc.gleam", `pub fn pub_gleam(x: Int) -> Int { x }
fn mutated_gleam(a: Int, b: Int) -> Int { real_gleam(b, a) }
fn orphan_gleam_neg(x: Int) -> Int { x }
`)
	writeTestFile(t, repo, "perl/Svc.pm", `package Svc;
sub _proto_perl;
sub public_perl { my ($x) = @_; return $x; }
sub _mutated_perl { my ($a, $b) = @_; return real_perl($b, $a); }
sub _orphan_perl_neg { my ($x) = @_; return $x; }
1;
`)
	writeTestFile(t, repo, "sh/svc.sh", `public_sh() { echo "$1"; }
_mutated_sh() { real_sh --extra "$@"; }
_self_rec_sh() { _self_rec_sh "$@"; }
_orphan_sh_neg() { echo "$1"; }
`)

	// 9. Skip dirs parity: bin/, obj/, deps/, out/ must be skipped.
	for _, skipDir := range []string{"bin", "obj", "deps", "out"} {
		writeTestFile(t, repo, skipDir+"/skip.go", "package skip\n"+makeDeepGoFunc("skip_"+skipDir, 6))
	}

	rep, err := Analyze(repo, Options{ScopeKind: ScopeBaseline})
	if err != nil {
		t.Fatalf("Analyze(negative controls): %v", err)
	}

	unusedCounts := make(map[string]int)
	for _, u := range rep.UnusedHelperCandidates {
		unusedCounts[u.Symbol]++
	}

	mustFlagOnce := []string{
		"_orphan_gd_neg", "_orphanDartNeg", "orphan_multi", "inline_orphan_rb",
		"._orphan_r_neg", "OrphanVBNeg", "OrphanPS", "_OrphanPS2",
		"orphan_c_neg", "orphanZigNeg", "orphan_gleam_neg", "_orphan_perl_neg", "_orphan_sh_neg",
	}
	for _, sym := range mustFlagOnce {
		if unusedCounts[sym] != 1 {
			t.Errorf("expected unused helper %q exactly once, got count=%d (all=%+v)", sym, unusedCounts[sym], rep.UnusedHelperCandidates)
		}
	}

	mustNotFlag := []string{
		"_init", "_ready", "_process", "_physics_process", "_input", "_unhandled_input", "_draw", "_notification", "_used_gd",
		"_MyState", "_onInit", "_usedDart",
		"handle_info", "used_multi",
		"initialize", "class_helper", "used_priv_rb", "public_after_priv",
		"._used_r",
		"New", "OnStart", "DoWork",
		"Used-PS", "_UsedPS",
		"proto_only", "extern_fn", "public_c",
		"pubZig", "expZig", "extZig",
		"pub_gleam",
		"_proto_perl", "public_perl",
		"public_sh",
	}
	for _, sym := range mustNotFlag {
		if unusedCounts[sym] > 0 {
			t.Errorf("negative control symbol %q was falsely flagged as unused", sym)
		}
	}

	for _, p := range rep.RedundancyPatterns {
		if p.RuleID == RuleEmptyPassthroughWrapper {
			t.Errorf("non-passthrough or excluded function falsely flagged as empty_passthrough_wrapper: %+v", p)
		}
	}

	for _, h := range rep.ComplexityHotspots {
		if strings.HasPrefix(h.Symbol, "skip_") {
			t.Errorf("builtInSkipDirs failed to skip %q (%s)", h.Symbol, h.Path)
		}
	}

	// Verify ScopeDiff also resolves cross-file case-insensitive VB.NET & PowerShell callers.
	diffRepo := t.TempDir()
	writeTestFile(t, diffRepo, "src/Def.vb", "Public Class D\n    Private Sub CrossCall()\n    End Sub\nEnd Class\n")
	writeTestFile(t, diffRepo, "src/Use.vb", "Public Class U\n    Public Sub Run()\n        crosscall()\n    End Sub\nEnd Class\n")
	writeTestFile(t, diffRepo, "src/Def.ps1", "function _CrossPS($x) { return $x }\n")
	writeTestFile(t, diffRepo, "src/Use.ps1", "function Run-All { _crossps 1 }\n")
	diffRep, err := Analyze(diffRepo, Options{
		ScopeKind:  ScopeDiff,
		ScopePaths: []string{"src/Def.vb", "src/Def.ps1"},
	})
	if err != nil {
		t.Fatalf("Analyze(ScopeDiff case-insensitive): %v", err)
	}
	if len(diffRep.UnusedHelperCandidates) != 0 {
		t.Errorf("ScopeDiff case-insensitive callers falsely flagged: %+v", diffRep.UnusedHelperCandidates)
	}

	// LP2-R1-5: VB.NET `Do While`, `Loop While`, `Do Until`, and `New T With { ... }` must not leak depth or corrupt enclosing If/Else.
	t.Run("vbnet_do_while_and_object_initializer", func(t *testing.T) {
		vbRepo := t.TempDir()
		writeTestFile(t, vbRepo, "vb/Loops.vb", `Public Class Loops
    Public Sub SequentialLoops(a As Boolean, b As Boolean)
        Do While a
            a = False
        Loop
        Do
            b = False
        Loop While b
        Do Until a
            a = True
        Loop
        Dim item = New Widget With { .X = 1, .Y = 2 }
        Dim other = New Widget With { .X = 3, .Y = 4 }
        If a Then
            Console.WriteLine(item)
        End If
    End Sub

    Public Sub EnclosingIdentical(cond As Boolean, flag As Boolean)
        If cond Then
            Do While flag
                Dim w = New Widget With { .X = 1 }
                flag = False
            Loop
        Else
            Do While flag
                Dim w = New Widget With { .X = 1 }
                flag = False
            Loop
        End If
    End Sub
End Class
`)
		r, err := Analyze(vbRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(vb loops): %v", err)
		}
		if len(r.ComplexityHotspots) != 0 {
			t.Errorf("sequential VB.NET Do While / New With {} falsely triggered hotspot: %+v", r.ComplexityHotspots)
		}
		foundIdentical := false
		for _, p := range r.RedundancyPatterns {
			if p.RuleID == RuleIdenticalIfElseBranch {
				foundIdentical = true
			}
		}
		if !foundIdentical {
			t.Errorf("expected identical_if_else_branch around VB.NET Do While + New With {}, got %+v", r.RedundancyPatterns)
		}
	})

	// LP2-R1-6: PowerShell 0-param `return $true`/`$false`/`$null`/`$val`/`break`/`exit` must NOT trigger passthrough.
	t.Run("powershell_var_and_stmt_not_passthrough", func(t *testing.T) {
		r := analyzeBaselineFiles(t, "ps neg", testSourceFile{"ps/neg.ps1", `function _RetTrue() { return $true }
function _RetFalse() { return $false }
function _RetNull() { return $null }
function _RetVar() { return $val }
function _DoBreak() { break }
function _DoContinue() { continue }
function _DoExit() { exit }
function _RealZero() { return Get-Date }
function Invoke-Use {
    _RetTrue; _RetFalse; _RetNull; _RetVar; _DoBreak; _DoContinue; _DoExit; _RealZero
}
`})
		assertSinglePassthrough(t, r, "_RealZero")
	})

	// LP2-R1-7: Form B bare-literal negative controls, mixed Form A negative control, and Ruby Form B trailing modifier.
	t.Run("redundant_bool_form_b_explicit_and_ruby_modifier", func(t *testing.T) {
		r := analyzeBaselineFiles(t, "bool forms",
			testSourceFile{"r/bool.R", `neg_r <- function(c) {
  if (c) { TRUE }
  return(FALSE)
}
pos_r <- function(c) {
  if (c) { return(TRUE) }
  return(FALSE)
}
`},
			testSourceFile{"rs/bool.rs", `pub fn neg_form_b(c: bool) -> bool {
    if c { true }
    return false;
}
pub fn neg_mixed_a(c: bool) -> bool {
    if c { return true; } else { false }
}
`},
			testSourceFile{"scala/Bool.scala", `object BoolNeg {
  def negFormB(c: Boolean): Boolean = {
    if (c) { true }
    return false
  }
}
`},
			testSourceFile{"rb/bool.rb", `def neg_bare_b(c)
  if c
    true
  end
  return false
end

def neg_mixed_a(c)
  if c
    return true
  else
    false
  end
end

def neg_trailing_mod(c, other)
  if c
    return true
  end
  return false if other
  true
end

def pos_explicit_b(c)
  if c
    return true
  end
  return false
end
`},
		)
		byPath := make(map[string]int)
		for _, p := range r.RedundancyPatterns {
			if p.RuleID == RuleRedundantBoolReturn {
				byPath[p.Path]++
			}
		}
		if byPath["r/bool.R"] != 1 || byPath["rb/bool.rb"] != 1 || byPath["rs/bool.rs"] != 0 || byPath["scala/Bool.scala"] != 0 {
			t.Errorf("unexpected redundant_bool_return counts by path: %+v (all=%+v)", byPath, r.RedundancyPatterns)
		}
	})

	// LP2-R1-8: Dart `if (_check(a, b)) { return realCheck(a, b); }` and `while (_step(a)) { return next(a); }` must NOT trigger passthrough.
	t.Run("dart_control_call_not_passthrough", func(t *testing.T) {
		r := analyzeBaselineFiles(t, "dart ctrl", testSourceFile{"dart/ctrl.dart", `int run(int a, int b) {
  if (_check(a, b)) {
    return realCheck(a, b);
  }
  while (_step(a)) {
    return next(a);
  }
  return 0;
}
`})
		assertNoRedundancyRule(t, r, RuleEmptyPassthroughWrapper, "Dart control-condition call falsely flagged as passthrough")
	})

	// LP2-R1-9: Ruby setter `def foo=(v)` and endless `def self.ping = :ok` / `def valid?(x) = x > 0` across Detectors 2, 3, and 4.
	t.Run("ruby_setter_and_endless_defs_all_detectors", func(t *testing.T) {
		r := analyzeBaselineFiles(t, "ruby modern", testSourceFile{"rb/modern.rb", `class Modern
  def foo=(v)
    @foo = v
  end

  def self.ping = :ok

  def valid?(x) = x > 0

  def deep_after_modern(a, b, c, d, e)
    if a
      if b
        if c
          if d
            if e
              return 1
            end
          end
        end
      end
    end
    0
  end

  private

  def orphan_after_modern(x)
    x + 1
  end

  def wrap_after_modern(a, b)
    real_call(a, b)
  end
end
`})
		foundDeep := false
		for _, h := range r.ComplexityHotspots {
			if h.Symbol == "deep_after_modern" {
				foundDeep = true
			}
			if h.Symbol == "ping" || h.Symbol == "valid" || h.Symbol == "foo" {
				t.Errorf("Ruby setter/endless def falsely reported as hotspot: %+v", h)
			}
		}
		if !foundDeep {
			t.Errorf("expected deep_after_modern hotspot, got %+v", r.ComplexityHotspots)
		}
		if !hasUnusedHelper(r, "", "orphan_after_modern") {
			t.Errorf("expected orphan_after_modern unused helper after setter/endless defs, got %+v", r.UnusedHelperCandidates)
		}
		if _, ok := hasPassthroughInPath(passthroughPathSummaries(r), "rb/modern.rb", "wrap_after_modern"); !ok {
			t.Errorf("expected wrap_after_modern passthrough after setter/endless defs, got %+v", r.RedundancyPatterns)
		}
	})

	// LP2-R1-10: Type containers and annotations must NOT swallow inner methods in `matchBraceFuncHeader`.
	t.Run("brace_func_header_containers_and_annotations", func(t *testing.T) {
		cRepo := t.TempDir()
		deepBody := "if (a) { if (b) { if (c) { if (d) { if (e) { return 1; } } } } } return 0;"
		writeTestFile(t, cRepo, "scala/App.scala", "final class App(x: Int) {\n  def deepScala(a: Boolean, b: Boolean, c: Boolean, d: Boolean, e: Boolean): Int = {\n    "+deepBody+"\n  }\n}\nobject HelperObj {\n  def deepObj(a: Boolean, b: Boolean, c: Boolean, d: Boolean, e: Boolean): Int = {\n    "+deepBody+"\n  }\n}\n")
		writeTestFile(t, cRepo, "kt/Data.kt", "data class Payload(val x: Int) {\n  fun deepKotlin(a: Boolean, b: Boolean, c: Boolean, d: Boolean, e: Boolean): Int {\n    "+deepBody+"\n  }\n}\n")
		writeTestFile(t, cRepo, "java/Svc.java", "@SuppressWarnings(\"all\")\npublic class Svc {\n  public int deepJava(boolean a, boolean b, boolean c, boolean d, boolean e) {\n    "+deepBody+"\n  }\n}\n")
		writeTestFile(t, cRepo, "cs/Api.cs", "[Route(\"api\")]\npublic class Api {\n  public int DeepCSharp(bool a, bool b, bool c, bool d, bool e) {\n    "+deepBody+"\n  }\n}\n")
		writeTestFile(t, cRepo, "c/make.c", "struct Foo* deep_c_maker(int a, int b, int c, int d, int e) {\n  if (a) { if (b) { if (c) { if (d) { if (e) { return 0; } } } } }\n  return 0;\n}\n")

		r, err := Analyze(cRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(containers): %v", err)
		}
		got := make(map[string]bool)
		for _, h := range r.ComplexityHotspots {
			got[h.Symbol] = true
		}
		for _, want := range []string{"deepScala", "deepObj", "deepKotlin", "deepJava", "DeepCSharp", "deep_c_maker"} {
			if !got[want] {
				t.Errorf("expected inner method hotspot %q, got %+v", want, r.ComplexityHotspots)
			}
		}
		for _, bad := range []string{"App", "Payload", "SuppressWarnings", "Route", "Svc", "Api"} {
			if got[bad] {
				t.Errorf("container/annotation %q falsely reported as hotspot: %+v", bad, r.ComplexityHotspots)
			}
		}
	})

	// LP2-R1-11: PowerShell `-Filter` flag arguments must NOT be parsed as `filter` declarations.
	t.Run("powershell_filter_flag_not_decl", func(t *testing.T) {
		psRepo := t.TempDir()
		writeTestFile(t, psRepo, "ps/cmd.ps1", `Get-ChildItem -Filter _temp.txt
Get-ChildItem -Filter src | ForEach-Object {
    if ($_) {
        if ($_) {
            if ($_) {
                if ($_) {
                    if ($_) { Write-Output $_ }
                }
            }
        }
    }
}
`)
		r, err := Analyze(psRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(ps filter flag): %v", err)
		}
		if len(r.UnusedHelperCandidates) != 0 {
			t.Errorf("PowerShell -Filter flag falsely flagged unused helper: %+v", r.UnusedHelperCandidates)
		}
		if len(r.ComplexityHotspots) != 0 {
			t.Errorf("PowerShell -Filter flag falsely matched function hotspot: %+v", r.ComplexityHotspots)
		}
		if len(r.RedundancyPatterns) != 0 {
			t.Errorf("PowerShell -Filter flag falsely matched redundancy: %+v", r.RedundancyPatterns)
		}
	})

	// LP2-R1-12: Scala curried / multi-parameter-list methods must NOT trigger passthrough, while tuple return DOES.
	t.Run("scala_curried_vs_tuple_passthrough", func(t *testing.T) {
		r := analyzeBaselineFiles(t, "scala curried", testSourceFile{"scala/Wrap.scala", `class Wrap {
  private def wrapCurried(a: Int)(b: Int) = { real(a) }
  private def wrapImplicit(a: Int)(implicit ctx: Ctx) = { real(a) }
  private def wrapTuple(a: Int): (Int, Int) = { real(a) }
  def use(x: Int)(implicit ctx: Ctx) = {
    wrapCurried(x)(1)
    wrapImplicit(x)
    wrapTuple(x)
  }
}
`})
		assertSinglePassthrough(t, r, "wrapTuple")
	})

	// Sec Nit 1: Defensive bounds in `hasPrecedingDirective`.
	t.Run("has_preceding_directive_bounds", func(t *testing.T) {
		if hasPrecedingDirective(nil, 5, "@override") {
			t.Errorf("expected false on nil lines")
		}
		if hasPrecedingDirective([]string{"@override"}, 1, "@override") {
			t.Errorf("expected false on declLine <= 1")
		}
		if !hasPrecedingDirective([]string{"@override", "void f() {}"}, 100, "@override") {
			t.Errorf("expected clamped lookback to find directive without panic")
		}
	})

	// LP2-R2-1: Per-language Step 3 container keywords, C#/Swift generic `where` clauses,
	// `object` return types, methods named `record`/`union`, C++ trailing return types, and
	// continued container rejection (`alignas(16) struct Foo`, primary constructors, records).
	t.Run("step3_header_object_where_trailing_and_names", func(t *testing.T) {
		rRepo := t.TempDir()
		deepBody := "if (a) { if (b) { if (c) { if (d) { if (e) { return 1; } } } } } return 0;"
		deepNullBody := "if (a) { if (b) { if (c) { if (d) { if (e) { return default; } } } } } return default;"
		writeTestFile(t, rRepo, "cs/Methods.cs", "public class Svc(ILogger log) {\n"+
			"  public object DeepObj(bool a, bool b, bool c, bool d, bool e) { "+deepBody+" }\n"+
			"  public Task<object> DeepTaskObj(bool a, bool b, bool c, bool d, bool e) { "+deepNullBody+" }\n"+
			"  public T FindClass<T>(bool a, bool b, bool c, bool d, bool e) where T : class { "+deepNullBody+" }\n"+
			"  public T FindStruct<T>(bool a, bool b, bool c, bool d, bool e) where T : struct { "+deepNullBody+" }\n"+
			"  public T FindNew<T>(bool a, bool b, bool c, bool d, bool e) where T : class, new() { "+deepNullBody+" }\n"+
			"}\n"+
			"public record Bar(int x) {\n"+
			"  public int DeepInRec(bool a, bool b, bool c, bool d, bool e) { "+deepBody+" }\n"+
			"}\n")
		writeTestFile(t, rRepo, "ts/Methods.ts", "export class TsSvc {\n"+
			"  deepObj(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean): object { "+deepBody+" }\n"+
			"  deepPromObj(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean): Promise<object> { "+deepBody+" }\n"+
			"  record(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean): number { "+deepBody+" }\n"+
			"  union(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean): number { "+deepBody+" }\n"+
			"}\n")
		writeTestFile(t, rRepo, "java/Names.java", "public record JRec(int x) {\n"+
			"  public int record(boolean a, boolean b, boolean c, boolean d, boolean e) { "+deepBody+" }\n"+
			"  public int union(boolean a, boolean b, boolean c, boolean d, boolean e) { "+deepBody+" }\n"+
			"}\n")
		writeTestFile(t, rRepo, "cpp/Names.cpp", "alignas(16) struct Foo {\n"+
			"  int record(int a, int b, int c, int d, int e) { "+deepBody+" }\n"+
			"  auto make(int a, int b, int c, int d, int e) -> struct Foo* {\n"+
			"    if (a) { if (b) { if (c) { if (d) { if (e) { return nullptr; } } } } }\n"+
			"    return nullptr;\n"+
			"  }\n"+
			"};\n")

		rep, err := Analyze(rRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(step3_header): %v", err)
		}
		got := make(map[string]int)
		for _, h := range rep.ComplexityHotspots {
			got[h.Path+":"+h.Symbol]++
		}
		wants := []string{
			"cs/Methods.cs:DeepObj",
			"cs/Methods.cs:DeepTaskObj",
			"cs/Methods.cs:FindClass",
			"cs/Methods.cs:FindStruct",
			"cs/Methods.cs:FindNew",
			"cs/Methods.cs:DeepInRec",
			"ts/Methods.ts:deepObj",
			"ts/Methods.ts:deepPromObj",
			"ts/Methods.ts:record",
			"ts/Methods.ts:union",
			"java/Names.java:record",
			"java/Names.java:union",
			"cpp/Names.cpp:record",
			"cpp/Names.cpp:make",
		}
		for _, w := range wants {
			if got[w] != 1 {
				t.Errorf("expected hotspot %q once, got %d (all=%+v)", w, got[w], rep.ComplexityHotspots)
			}
		}
		for _, bad := range []string{
			"cs/Methods.cs:Svc",
			"cs/Methods.cs:Bar",
			"cs/Methods.cs:new",
			"java/Names.java:JRec",
			"cpp/Names.cpp:alignas",
			"cpp/Names.cpp:Foo",
		} {
			if got[bad] != 0 {
				t.Errorf("container/constraint %q falsely reported as hotspot: %+v", bad, rep.ComplexityHotspots)
			}
		}
	})

	// LP2-R2-2: Expression-bodied and bodyless declarations must not bleed into a subsequent
	// braced block in Detector 4 (passthrough) or Detector 3 (unused helpers), while valid
	// signatures like Go `func(int) int` return types remain detected.
	t.Run("passthrough_and_unused_brace_boundaries", func(t *testing.T) {
		rep := analyzeBaselineFiles(t, "brace_boundaries",
			testSourceFile{"scala/Expr.scala", `class Expr {
  private def first(a: Int): Int = a + 1
  private def second(a: Int): Int = { real(a) }
  private def third(a: Int) = items.map { real(a) }
  private def fourth(a: Int): Int = { other(a) }
  def use(x: Int) = { first(x); second(x); third(x); fourth(x) }
}
`},
			testSourceFile{"kt/Expr.kt", `class Expr {
  private fun first(a: Int) = a + 1
  private fun second(a: Int): Int { return real(a) }
  private fun third(a: Int) = run { real(a) }
  fun use(x: Int) { first(x); second(x); third(x) }
}
`},
			testSourceFile{"r/expr.R", `._first <- function(a) a + 1
._second <- function(a) { real(a) }
._third <- function(a) if (a > 0) { real(a) }
._fourth <- function(a) { other(a) }
run <- function(x) { ._first(x); ._second(x); ._third(x); ._fourth(x) }
`},
			testSourceFile{"cs/Expr.cs", `public class Expr {
  private Action Wrap(int a) => () => { Real(a); };
  public void Use(int x) { Wrap(x); }
}
`},
			testSourceFile{"go/expr.go", `package p
func helper(a int) int
func other(a int) int { return real(a) }
func wrapFn(a int) func(int) int { return realFn(a) }
func Use(x int) { _ = helper(x); _ = other(x); _ = wrapFn(x) }
`},
			testSourceFile{"ts/expr.ts", `function wrap(a: string): string
function other(a: string): string { return real(a) }
export function use(x: string) { return wrap(x) + other(x) }
`},
			testSourceFile{"perl/fwd.pl", `sub run { sub _fwd }
sub _real { return 1; }
print _real();
`},
		)
		gotWrap := passthroughPathSummaries(rep)
		badSummaries := []struct {
			path string
			name string
		}{
			{"scala/Expr.scala", `"first"`},
			{"scala/Expr.scala", `"third"`},
			{"kt/Expr.kt", `"first"`},
			{"kt/Expr.kt", `"third"`},
			{"r/expr.R", `"._first"`},
			{"r/expr.R", `"._third"`},
			{"cs/Expr.cs", `"Wrap"`},
			{"go/expr.go", `"helper"`},
			{"ts/expr.ts", `"wrap"`},
		}
		for _, bad := range badSummaries {
			if k, ok := hasPassthroughInPath(gotWrap, bad.path, bad.name); ok {
				t.Errorf("false-positive passthrough wrapper %s in %s: %s", bad.name, bad.path, k)
			}
		}
		if _, ok := hasPassthroughInPath(gotWrap, "go/expr.go", `"wrapFn"`); !ok {
			t.Errorf("expected Go positive control wrapFn(a int) func(int) int to be detected, got %+v", rep.RedundancyPatterns)
		}
		if hasUnusedHelper(rep, "perl/fwd.pl", "_fwd") {
			t.Errorf("Perl block-final forward declaration _fwd falsely flagged as unused: %+v", rep.UnusedHelperCandidates)
		}
	})

	// Perf R2 Nit 1: mapHasLowerASCII and lookupLowerASCII return false with 0 allocs on len > 32.
	t.Run("lower_ascii_lookup_long_ident_zero_allocs", func(t *testing.T) {
		longIdent := "VERY_LONG_IDENTIFIER_EXCEEDING_THIRTY_TWO_BYTES_LIMIT"
		if mapHasLowerASCII(nonFuncHeaderKeywords, longIdent) {
			t.Errorf("expected mapHasLowerASCII to return false for len > 32")
		}
		if v, ok := lookupLowerASCII(vbKeywordKinds, longIdent); ok || v != vbTokOther {
			t.Errorf("expected lookupLowerASCII to return (0, false) for len > 32, got (%v, %v)", v, ok)
		}
		a1 := testing.AllocsPerRun(50, func() {
			_ = mapHasLowerASCII(nonFuncHeaderKeywords, longIdent)
		})
		a2 := testing.AllocsPerRun(50, func() {
			_, _ = lookupLowerASCII(vbKeywordKinds, longIdent)
		})
		if a1 != 0 || a2 != 0 {
			t.Errorf("expected 0 allocs for >32-byte identifiers, got mapHas=%v lookup=%v", a1, a2)
		}
	})

	// LP2-R3-1: Scope `<`/`>` angle-depth tracking to top-level outside `(...)`/`[...]` so
	// shift/comparison operators inside parameter defaults, attributes, annotations, or
	// fixed-size array types never poison generic-depth state.
	t.Run("angle_depth_scoped_outside_parens_and_brackets", func(t *testing.T) {
		sRepo := t.TempDir()
		deepBody := "if (a) { if (b) { if (c) { if (d) { if (e) { return 1; } } } } } return 0;"
		deepNullBody := "if (a) { if (b) { if (c) { if (d) { if (e) { return default; } } } } } return default;"
		writeTestFile(t, sRepo, "cs/Shifted.cs", "[Flags(1 << 2)]\n"+
			"public class ShiftedSvc(int x) {\n"+
			"  public T FindShift<T>(int mask = 1 << 4, bool a = false, bool b = false, bool c = false, bool d = false, bool e = false) where T : class, new() { "+deepNullBody+" }\n"+
			"  public int DeepInShiftedSvc(bool a, bool b, bool c, bool d, bool e) { "+deepBody+" }\n"+
			"}\n")
		writeTestFile(t, sRepo, "cpp/Shifted.cpp", "alignas(1 << 4) struct ShiftedFoo {\n"+
			"  int deepInShiftedFoo(int a, int b, int c, int d, int e) { "+deepBody+" }\n"+
			"};\n")
		writeTestFile(t, sRepo, "java/Shifted.java", "@Min(1 << 4)\n"+
			"public record ShiftedRec(int x) {\n"+
			"  public int deepInShiftedRec(boolean a, boolean b, boolean c, boolean d, boolean e) { "+deepBody+" }\n"+
			"}\n")
		writeTestFile(t, sRepo, "rs/arr.rs", `fn wrap_arr(buf: [u8; 1 << 4], x: i32) -> [u8; 1 << 4] { real_arr(buf, x) }
pub fn use_arr(buf: [u8; 1 << 4], x: i32) -> [u8; 1 << 4] { wrap_arr(buf, x) }
`)
		writeTestFile(t, sRepo, "zig/arr.zig", `fn wrap_zarr(buf: [1 << 4]u8, x: i32) [1 << 4]u8 { return real_zarr(buf, x); }
pub fn use_zarr(buf: [1 << 4]u8, x: i32) [1 << 4]u8 { return wrap_zarr(buf, x); }
`)

		rep, err := Analyze(sRepo, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(angle_depth_scoped): %v", err)
		}
		gotHot := make(map[string]int)
		for _, h := range rep.ComplexityHotspots {
			gotHot[h.Path+":"+h.Symbol]++
		}
		for _, want := range []string{
			"cs/Shifted.cs:FindShift",
			"cs/Shifted.cs:DeepInShiftedSvc",
			"cpp/Shifted.cpp:deepInShiftedFoo",
			"java/Shifted.java:deepInShiftedRec",
		} {
			if gotHot[want] != 1 {
				t.Errorf("expected hotspot %q once, got %d (all=%+v)", want, gotHot[want], rep.ComplexityHotspots)
			}
		}
		for _, bad := range []string{
			"cs/Shifted.cs:Flags",
			"cs/Shifted.cs:ShiftedSvc",
			"cs/Shifted.cs:new",
			"cpp/Shifted.cpp:alignas",
			"cpp/Shifted.cpp:ShiftedFoo",
			"java/Shifted.java:Min",
			"java/Shifted.java:ShiftedRec",
		} {
			if gotHot[bad] != 0 {
				t.Errorf("container/attribute %q falsely reported as hotspot: %+v", bad, rep.ComplexityHotspots)
			}
		}
		foundRustArr := false
		foundZigArr := false
		for _, p := range rep.RedundancyPatterns {
			if p.RuleID == RuleEmptyPassthroughWrapper {
				if p.Path == "rs/arr.rs" && strings.Contains(p.Summary, `"wrap_arr"`) {
					foundRustArr = true
				}
				if p.Path == "zig/arr.zig" && strings.Contains(p.Summary, `"wrap_zarr"`) {
					foundZigArr = true
				}
			}
		}
		if !foundRustArr {
			t.Errorf("expected Rust wrap_arr passthrough wrapper, got %+v", rep.RedundancyPatterns)
		}
		if !foundZigArr {
			t.Errorf("expected Zig wrap_zarr passthrough wrapper, got %+v", rep.RedundancyPatterns)
		}
	})

	// LP2-R3-2: Rust/Zig/Gleam function-pointer / function-type return annotations (`fn(...)`)
	// remain detected as passthrough wrappers, while `fn next_fn(` still stops bodyless bleed.
	t.Run("fn_type_return_passthrough_and_bodyless_stop", func(t *testing.T) {
		rep := analyzeBaselineFiles(t, "fn_type_return",
			testSourceFile{"rs/cb.rs", `fn wrap_cb(a: i32) -> fn(i32) -> i32 { real_cb(a) }
pub fn use_cb(x: i32) -> fn(i32) -> i32 { wrap_cb(x) }
`},
			testSourceFile{"zig/cb.zig", `fn wrap_cb(a: i32) *const fn (i32) i32 { return real_cb(a); }
pub fn use_cb(x: i32) *const fn (i32) i32 { return wrap_cb(x); }
`},
			testSourceFile{"gleam/cb.gleam", `@external(erlang, "m", "f")
fn bodyless_ext(a: Int) -> Int
fn next_fn(a: Int) -> Int { real_fn(a) }
fn wrap_cb(a: Int) -> fn(Int) -> Int { real_cb(a) }
pub fn use_all(x: Int) { bodyless_ext(x); next_fn(x); wrap_cb(x) }
`},
		)
		gotWrap := passthroughPathSummaries(rep)
		for _, want := range []struct {
			path string
			name string
		}{
			{"rs/cb.rs", `"wrap_cb"`},
			{"zig/cb.zig", `"wrap_cb"`},
			{"gleam/cb.gleam", `"wrap_cb"`},
			{"gleam/cb.gleam", `"next_fn"`},
		} {
			if _, ok := hasPassthroughInPath(gotWrap, want.path, want.name); !ok {
				t.Errorf("expected passthrough wrapper %s in %s, got %+v", want.name, want.path, rep.RedundancyPatterns)
			}
		}
		if k, ok := hasPassthroughInPath(gotWrap, "gleam/cb.gleam", `"bodyless_ext"`); ok {
			t.Errorf("bodyless Gleam fn bled past `fn next_fn(` into subsequent body: %s", k)
		}
	})

	// Folded Code R3 Nit: Shared `isModifierHeaderStopKeyword` scopes `function` to PHP so Java
	// `throws java.util.function.SomeException` does not prematurely stop unused-helper scanning.
	t.Run("modifier_header_stop_keyword_java_throws_function_pkg", func(t *testing.T) {
		rep := analyzeBaselineFiles(t, "java throws fn pkg", testSourceFile{"java/ThrowsFn.java", `public class ThrowsFn {
  private void _throwsFnPkg() throws java.util.function.SomeException {
    throw new java.util.function.SomeException();
  }
}
`})
		if !hasUnusedHelper(rep, "java/ThrowsFn.java", "_throwsFnPkg") {
			t.Errorf("expected Java unused private helper _throwsFnPkg to be detected, got %+v", rep.UnusedHelperCandidates)
		}
	})
}
