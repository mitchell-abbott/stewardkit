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
				if x := cfg{ok: flag}; x.ok {
					if y := cfg{}; y.ok {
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
		r := t.TempDir()
		writeTestFile(t, r, "pkg/chain.go", `package chain

func checkChain(a, b bool) bool {
	if a {
		return false
	} else if b {
		return true
	}
	return false
}
`)
		res, err := Analyze(r, Options{ScopeKind: ScopeBaseline})
		if err != nil {
			t.Fatalf("Analyze(chain): %v", err)
		}
		for _, p := range res.RedundancyPatterns {
			if p.RuleID == RuleRedundantBoolReturn {
				t.Errorf("`else if` Form B chain falsely flagged as redundant_bool_return: %+v", p)
			}
		}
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
			t.Errorf("MarshalJSON(%s) leaked unredacted secret: %s", name, string(data))
		}
	}

	// 3. S3-R1-6: Snippet extraction redacts secrets straddling byte 197 and 3-line PEM keys.
	t.Run("snippet_straddling_byte_197_and_multiline_pem_redacted", func(t *testing.T) {
		straddle := strings.Repeat("a", 190) + " " + secret + " end"
		got := extractRedactedSnippet([]string{straddle}, 1, 1)
		if strings.Contains(got, secret) || strings.Contains(got, "A1b2C3d4E5") {
			t.Fatalf("extractRedactedSnippet leaked token straddling byte 197: %q", got)
		}
		pem := []string{
			"-----BEGIN " + "RSA PRIVATE KEY-----",
			"MIIEowIBAAKCAQEAt0pS3cr3tP3mK3yB0dyPayload1234567890",
			"-----END " + "RSA PRIVATE KEY-----",
		}
		gotPEM := extractRedactedSnippet(pem, 1, 3)
		if strings.Contains(gotPEM, "MIIEowIBAAKCAQEA") || strings.Contains(gotPEM, "t0pS3cr3tP3mK3y") {
			t.Fatalf("extractRedactedSnippet leaked 3-line PEM material: %q", gotPEM)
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
		for name, val := range map[string]any{
			"report":     secRep,
			"hotspot":    secRep.ComplexityHotspots[0],
			"unused":     secRep.UnusedHelperCandidates[0],
			"redundancy": secRep.RedundancyPatterns[0],
		} {
			data, merr := json.Marshal(val)
			if merr != nil {
				t.Fatalf("MarshalJSON(%s): %v", name, merr)
			}
			if strings.Contains(string(data), secret) || strings.Contains(string(data), "A1b2C3d4E5") {
				t.Errorf("MarshalJSON(%s) leaked secret in Path/Symbol/ScopePaths/ScannedFiles/Cluster: %s", name, string(data))
			}
		}

		// SimplifyError.Error() sanitizes tokens and URL credentials.
		secErr := &SimplifyError{Msg: "invalid --scope path \"" + secret + "\" " + "https://" + "alice:" + "supersecret" + "@db.internal/x"}
		if errText := secErr.Error(); strings.Contains(errText, secret) || strings.Contains(errText, "supersecret") {
			t.Errorf("SimplifyError.Error() leaked secret or URL userinfo: %q", errText)
		}
	})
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
	if elapsed > 10*time.Second {
		t.Fatalf("adversarial linear-time stress test took %v (want < 10s)", elapsed)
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

		t0 := time.Now()
		advRep, aerr := Analyze(advRepo, Options{ScopeKind: ScopeBaseline})
		dt := time.Since(t0)
		if aerr != nil {
			t.Fatalf("Analyze(adversarial R1-8): %v", aerr)
		}
		if dt > 10*time.Second {
			t.Fatalf("adversarial R1-8 stress took %v (want < 10s, possible O(N^2) regression)", dt)
		}
		if len(advRep.ComplexityHotspots) > maxFindingsPerDetector ||
			len(advRep.UnusedHelperCandidates) > maxFindingsPerDetector ||
			len(advRep.RedundancyPatterns) > maxFindingsPerDetector {
			t.Errorf("adversarial R1-8 exceeded cap %d", maxFindingsPerDetector)
		}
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
		if dtStrip > 5*time.Second {
			t.Fatalf("stripIndentLangLines took %v on 500 KiB adversarial triple-quote input (want < 5s)", dtStrip)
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
		if dtAnalyze > 10*time.Second {
			t.Fatalf("Analyze took %v on 500 KiB .py/.gd triple-quote inputs (want < 10s)", dtAnalyze)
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
		if dt > 10*time.Second {
			t.Fatalf("Analyze took %v on 500 KiB single-line Go/JS files (want < 10s)", dt)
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
		gotSpaced := extractRedactedSnippet([]string{spaced512}, 1, 1)
		if gotSpaced == "" || strings.Contains(gotSpaced, secTok) || strings.Contains(gotSpaced, "R2b9K8m7P6") {
			t.Fatalf("extractRedactedSnippet leaked secret on 512 KiB spaced line: %q", gotSpaced)
		}
		straddle512 := strings.Repeat("a", 8180) + " " + secTok + " " + strings.Repeat("b", 500*1024)
		gotStraddle := extractRedactedSnippet([]string{straddle512}, 1, 1)
		if gotStraddle == "" || strings.Contains(gotStraddle, secTok) || strings.Contains(gotStraddle, "R2b9K8m7P6") || strings.Contains(gotStraddle, "ghp_") {
			t.Fatalf("extractRedactedSnippet leaked partial secret straddling 8 KiB boundary: %q", gotStraddle)
		}
	})
}
