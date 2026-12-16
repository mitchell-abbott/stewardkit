package simplify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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
}
