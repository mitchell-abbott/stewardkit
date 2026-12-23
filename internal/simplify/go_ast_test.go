package simplify

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func TestGoASTComplexityAndUnusedHelpers(t *testing.T) {
	t.Run("composite_literals_and_else_if_vs_else_block", func(t *testing.T) {
		src := `package sample

type cfg struct{ ok bool; n int }

func flatElseIfAndLiterals(items []int, flag bool) int {
	{
		f := func() int {
			if c := (cfg{ok: flag}); c.ok {
				return 1
			}
			return 0
		}
		_ = f()
	}
	if x := (cfg{ok: flag}); x.ok {
		return 1
	} else if x := []int{1, 2}; len(x) == 2 {
		return 2
	} else if x := map[string]bool{"ok": flag}; x["ok"] {
		return 3
	} else if len(items) == 4 {
		return 4
	} else if len(items) == 5 {
		return 5
	} else if len(items) == 6 {
		return 6
	} else {
		return 0
	}
}

func nestedElseBlocks(x int) int {
	if x == 1 {
		return 1
	} else {
		if x == 2 {
			return 2
		} else {
			if x == 3 {
				return 3
			} else {
				if x == 4 {
					return 4
				} else {
					if x == 5 {
						return 5
					}
				}
			}
		}
	}
	return 0
}

func deepSwitchCompositeLiteral(items []int) int {
	switch s := (cfg{n: len(items)}); s.n {
	case 1:
		for _, v := range items {
			if c := struct{ ok bool }{ok: v > 0}; c.ok {
				if v > 10 {
					if v > 20 {
						return v
					}
				}
			}
		}
	}
	return 0
}
`
		hotspots, _, _ := analyzeGoFileAST("pkg/nest.go", src, true)
		bySym := make(map[string]ComplexityHotspot, len(hotspots))
		for _, h := range hotspots {
			bySym[h.Symbol] = h
		}
		if h, bad := bySym["flatElseIfAndLiterals"]; bad {
			t.Errorf("flat else-if ladder with composite literals/bare block/FuncLit falsely flagged: %+v", h)
		}
		if h, ok := bySym["nestedElseBlocks"]; !ok || h.MaxNestingDepth != 5 {
			t.Errorf("expected nestedElseBlocks MaxNestingDepth=5, got %+v (all=%+v)", h, hotspots)
		}
		if h, ok := bySym["deepSwitchCompositeLiteral"]; !ok || h.MaxNestingDepth != 5 {
			t.Errorf("expected deepSwitchCompositeLiteral MaxNestingDepth=5, got %+v (all=%+v)", h, hotspots)
		}
	})

	t.Run("default_branch_exclusion_and_var_func_lit", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("package branches\n\n")

		// 11 switch cases + default = 11 branches (below threshold 12)
		b.WriteString("func switchElevenPlusDefault(x int) int {\n\tswitch x {\n")
		for i := 0; i < 11; i++ {
			fmt.Fprintf(&b, "\tcase %d:\n\t\treturn %d\n", i, i)
		}
		b.WriteString("\tdefault:\n\t\treturn -1\n\t}\n}\n\n")

		// 12 switch cases + default = 12 branches (meets threshold 12)
		b.WriteString("func switchTwelvePlusDefault(x int) int {\n\tswitch x {\n")
		for i := 0; i < 12; i++ {
			fmt.Fprintf(&b, "\tcase %d:\n\t\treturn %d\n", i, i)
		}
		b.WriteString("\tdefault:\n\t\treturn -1\n\t}\n}\n\n")

		// 11 select cases + default = 11 branches (below threshold 12)
		b.WriteString("func selectElevenPlusDefault(ch chan int) int {\n\tselect {\n")
		for i := 0; i < 11; i++ {
			fmt.Fprintf(&b, "\tcase v := <-ch:\n\t\treturn v + %d\n", i)
		}
		b.WriteString("\tdefault:\n\t\treturn -1\n\t}\n}\n\n")

		// 12 select cases + default = 12 branches (meets threshold 12)
		b.WriteString("func selectTwelvePlusDefault(ch chan int) int {\n\tselect {\n")
		for i := 0; i < 12; i++ {
			fmt.Fprintf(&b, "\tcase v := <-ch:\n\t\treturn v + %d\n", i)
		}
		b.WriteString("\tdefault:\n\t\treturn -1\n\t}\n}\n\n")

		// Top-level var FuncLit exceeding nesting threshold
		b.WriteString("var deepVarFunc = func(a bool) int {\n")
		b.WriteString("\tif a { if a { if a { if a { if a { return 1 } } } } }\n")
		b.WriteString("\treturn 0\n}\n")

		hotspots, _, _ := analyzeGoFileAST("pkg/branches.go", b.String(), true)
		bySym := make(map[string]ComplexityHotspot, len(hotspots))
		for _, h := range hotspots {
			bySym[h.Symbol] = h
		}
		for _, excluded := range []string{"switchElevenPlusDefault", "selectElevenPlusDefault"} {
			if h, bad := bySym[excluded]; bad {
				t.Errorf("%s should exclude default: (11 branches < 12), got %+v", excluded, h)
			}
		}
		for _, want := range []string{"switchTwelvePlusDefault", "selectTwelvePlusDefault"} {
			if h, ok := bySym[want]; !ok || h.BranchCount != 12 {
				t.Errorf("expected %s with BranchCount=12, got %+v", want, h)
			}
		}
		if h, ok := bySym["deepVarFunc"]; !ok || h.MaxNestingDepth != 5 || h.StartLine <= 0 || h.EndLine < h.StartLine {
			t.Errorf("expected top-level var deepVarFunc hotspot with depth=5, got %+v", h)
		}
	})

	t.Run("directives_and_bodyless_private_helpers", func(t *testing.T) {
		src := `package dirtest

type svc struct{}

//go:linkname linkedNear runtime.linkedNear
// doc 1
// doc 2
func linkedNear()

//export cgoExported


func cgoExported() int { return 1 }

//go:linkname linkedTooManyLines runtime.tooMany
// line 1
// line 2
// line 3
func linkedTooManyLines() {}

//export exportTooFar








func exportTooFar() {}

func bodylessOrphan(a int) int
func bodylessUsed(a int) int
func (s *svc) privMethod() {}
func ExportedFunc() { _ = bodylessUsed(1) }
`
		rep := analyzeBaselineFiles(t, "go directives", testSourceFile{"pkg/dir.go", src})
		for _, mustExclude := range []string{"linkedNear", "cgoExported", "bodylessUsed", "privMethod", "ExportedFunc"} {
			if hasUnusedHelper(rep, "pkg/dir.go", mustExclude) {
				t.Errorf("symbol %q should not be flagged as unused: %+v", mustExclude, rep.UnusedHelperCandidates)
			}
		}
		for _, mustFlag := range []string{"linkedTooManyLines", "exportTooFar", "bodylessOrphan"} {
			if !hasUnusedHelper(rep, "pkg/dir.go", mustFlag) {
				t.Errorf("expected %q to be flagged as unused, got %+v", mustFlag, rep.UnusedHelperCandidates)
			}
		}
	})

	t.Run("same_line_directive_memo_linear_time_and_invalidation", func(t *testing.T) {
		const sameLineDecls = 14500
		const wsBytes = 256 * 1024
		wsLine := strings.Repeat(" ", wsBytes)

		var declLine strings.Builder
		declLine.Grow(sameLineDecls * 18)
		for i := 0; i < sameLineDecls; i++ {
			if i > 0 {
				declLine.WriteString("; ")
			}
			fmt.Fprintf(&declLine, "func h%d(){}", i)
		}

		cases := []struct {
			name   string
			first  string
			second string
		}{
			{
				name:   "export",
				first:  "//export h0",
				second: "//export skippedSecond",
			},
			{
				name:   "linkname",
				first:  "//go:linkname h0 runtime.h0",
				second: "//go:linkname skippedSecond runtime.skippedSecond",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var b strings.Builder
				b.Grow(wsBytes + declLine.Len() + 256)
				b.WriteString("package dirlinear\n")
				b.WriteString("func beforeDirective() {}\n")
				b.WriteString(tc.first + "\n")
				b.WriteString(wsLine + "\n")
				b.WriteString(declLine.String() + "\n")
				b.WriteString(strings.Repeat("\n", 9))
				b.WriteString("func afterDirective() {}\n")
				b.WriteString(tc.second + "\n")
				b.WriteString("func skippedSecond() {}\n")
				b.WriteString(strings.Repeat("\n", 9))
				b.WriteString("func afterSecond() {}\n")
				src := b.String()
				if len(src) < 480*1024 {
					t.Fatalf("expected ~500 KiB test file, got %d bytes", len(src))
				}

				t0 := time.Now()
				_, _, defs := analyzeGoFileAST("pkg/dir_linear_"+tc.name+".go", src, true)
				if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
					t.Fatalf("%s same-line directive scan took %v (want <= %v; possible O(N^2) regression)", tc.name, dt, testutil.LinearBudget(2*time.Second))
				}

				got := make([]string, 0, len(defs))
				for _, d := range defs {
					got = append(got, d.symbol)
				}
				want := []string{"beforeDirective", "afterDirective", "afterSecond"}
				if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
					t.Fatalf("%s directive exclusion / memo invalidation mismatch: got %v, want %v", tc.name, got, want)
				}
			})
		}
	})
}

func TestGoASTRedundancyAndMalformedInput(t *testing.T) {
	t.Run("bool_return_forms_and_else_if_chain", func(t *testing.T) {
		src := `package redbool

func formA(n int) bool {
	if n > 0 {
		return true
	} else {
		return false
	}
}

func formB(n int) bool {
	if n == 0 {
		return false
	}
	return true
}

func formBInSwitch(n int) bool {
	switch n {
	case 1:
		if n > 0 {
			return true
		}
		return false
	}
	return false
}

func elseIfChainNotFlagged(a, b bool) bool {
	if a {
		return false
	} else if b {
		return true
	}
	return false
}
`
		_, patterns, _ := analyzeGoFileAST("pkg/bool.go", src, true)
		var boolHits []RedundancyPattern
		for _, p := range patterns {
			if p.RuleID == RuleRedundantBoolReturn {
				boolHits = append(boolHits, p)
			}
		}
		if len(boolHits) != 3 {
			t.Fatalf("expected 3 redundant_bool_return hits (formA, formB, formBInSwitch), got %d: %+v", len(boolHits), boolHits)
		}
		if boolHits[0].StartLine != 4 || boolHits[0].EndLine != 8 {
			t.Errorf("formA lines = %d..%d, want 4..8", boolHits[0].StartLine, boolHits[0].EndLine)
		}
		if boolHits[1].StartLine != 12 || boolHits[1].EndLine != 15 {
			t.Errorf("formB lines = %d..%d, want 12..15", boolHits[1].StartLine, boolHits[1].EndLine)
		}
		if boolHits[2].StartLine != 21 || boolHits[2].EndLine != 24 {
			t.Errorf("formBInSwitch lines = %d..%d, want 21..24", boolHits[2].StartLine, boolHits[2].EndLine)
		}
	})

	t.Run("identical_if_else_string_literal_fidelity_and_token_bound", func(t *testing.T) {
		var bigBranch strings.Builder
		for i := 0; i < 90; i++ {
			fmt.Fprintf(&bigBranch, "\tx += %d\n", i)
		}
		src := `package redident

func sameIgnoringCommentsAndSemi(flag bool, a int) int {
	if flag {
		/* comment A */
		return a + 1
	} else {
		// comment B
		return a + 1;
	}
}

func distinctStrings(flag bool) string {
	if flag {
		return "alpha"
	} else {
		return "beta"
	}
}

func distinctInts(flag bool) int {
	if flag {
		return 1
	} else {
		return 2
	}
}

func overTokenBound(flag bool, x int) int {
	if flag {
` + bigBranch.String() + `		return x
	} else {
` + bigBranch.String() + `		return x
	}
}
`
		_, patterns, _ := analyzeGoFileAST("pkg/ident.go", src, true)
		var hits []RedundancyPattern
		for _, p := range patterns {
			if p.RuleID == RuleIdenticalIfElseBranch {
				hits = append(hits, p)
			}
		}
		if len(hits) != 1 || hits[0].StartLine != 4 || hits[0].EndLine != 10 {
			t.Fatalf("expected only sameIgnoringCommentsAndSemi (4..10), got %+v", hits)
		}
	})

	t.Run("passthrough_wrappers_variadic_and_rejections", func(t *testing.T) {
		src := `package redwrap

type svc struct{}

func wrapPlain(a, b int) int { return targetTwo(a, b) }
func wrapSelector(a int) int { return pkg.Sub.TargetOne(a) }
func wrapZero() int { return targetZero() }
func wrapVariadic(a int, rest ...any) error { return targetVar(a, rest...) }

// Rejections:
func badVariadicDrop(a int, rest ...any) error { return targetVar(a, rest) }
func badVariadicSpread(a int, rest []any) error { return targetVar(a, rest...) }
func badGeneric[T any](x T) T { return targetGen(x) }
func badUnnamed(int) int { return targetZero() }
func badBlank(_ int) int { return targetZero() }
func badSelfRec(a int) int { return badSelfRec(a) }
func (s *svc) badMethod(a int) int { return targetOne(a) }
func ExportedWrap(a int) int { return targetOne(a) }
func badReordered(a, b int) int { return targetTwo(b, a) }
func badExtraRet(a int) (int, error) { return targetOne(a), nil }
func badBodyless(a int) int
`
		_, patterns, _ := analyzeGoFileAST("pkg/wrap.go", src, true)
		got := make(map[string]bool)
		for _, p := range patterns {
			if p.RuleID == RuleEmptyPassthroughWrapper {
				got[p.Summary] = true
			}
		}
		if len(got) != 4 {
			t.Fatalf("expected exactly 4 passthrough wrappers, got %d: %+v", len(got), patterns)
		}
		for _, want := range []string{`"wrapPlain"`, `"wrapSelector"`, `"wrapZero"`, `"wrapVariadic"`} {
			found := false
			for summary := range got {
				if strings.Contains(summary, want) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("missing expected passthrough wrapper %s in %+v", want, got)
			}
		}
	})

	t.Run("malformed_go_stress_fail_closed", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{"unclosed_func_storm", "package u\n" + strings.Repeat("func a(\n", 3000)},
			{"truncated_package", "package"},
			{"broken_if", "package p\nfunc f() { if { return true } else { return false } }\n"},
		}
		for _, tc := range cases {
			t0 := time.Now()
			h, r, u := analyzeGoFileAST("pkg/"+tc.name+".go", tc.src, true)
			if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s took %v (want <= %v)", tc.name, dt, testutil.LinearBudget(2*time.Second))
			}
			if len(h) != 0 || len(r) != 0 || len(u) != 0 {
				t.Errorf("%s expected fail-closed 0 findings, got hotspots=%d redundancies=%d helpers=%d", tc.name, len(h), len(r), len(u))
			}
		}
	})

	t.Run("deep_nested_if_else_linear_time_and_bounded_allocs", func(t *testing.T) {
		const depth = 4000
		var b strings.Builder
		b.WriteString("package deepnest\n\nfunc deep(c bool, y func()) {\n")
		for i := 0; i < depth; i++ {
			b.WriteString("if c {\n")
		}
		b.WriteString("y()\n")
		for i := 0; i < depth; i++ {
			b.WriteString("} else { y() }\n")
		}
		b.WriteString("}\n")
		src := b.String()

		var mBefore, mAfter runtime.MemStats
		runtime.ReadMemStats(&mBefore)
		t0 := time.Now()
		h, r, _ := analyzeGoFileAST("pkg/deep_nested.go", src, true)
		dt := time.Since(t0)
		runtime.ReadMemStats(&mAfter)

		if dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("deep nested if/else (%d levels) took %v (want <= %v)", depth, dt, testutil.LinearBudget(2*time.Second))
		}
		allocBytes := mAfter.TotalAlloc - mBefore.TotalAlloc
		// O(N^2) byte slicing on 4000 levels allocated >200 MiB; bounded zero-copy scan stays well under 64 MiB even under -race.
		const maxAllocBytes = 64 << 20
		if allocBytes > maxAllocBytes {
			t.Fatalf("deep nested if/else allocated %d bytes (want <= %d bytes)", allocBytes, maxAllocBytes)
		}
		if len(h) != 1 || h[0].MaxNestingDepth < depth {
			t.Fatalf("expected parsed deep function hotspot with depth >= %d, got %+v", depth, h)
		}
		if len(r) != 0 {
			t.Fatalf("expected 0 identical-branch hits on asymmetric deep chain, got %d", len(r))
		}
	})

	t.Run("nested_if_else_large_block_comment_and_raw_string_bounded_scan", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
		}{
			{
				name:    "large_block_comment",
				payload: "/* " + strings.Repeat("c", 12*1024) + " */\ny()\n",
			},
			{
				name:    "large_raw_string_literal",
				payload: "_ = `" + strings.Repeat("s", 12*1024) + "`\ny()\n",
			},
		}
		const depth = 250
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var b strings.Builder
				b.WriteString("package stress\n\nfunc wrapped(c bool, y func()) {\n")
				for i := 0; i < depth; i++ {
					b.WriteString("if c {\n")
				}
				b.WriteString(tc.payload)
				for i := 0; i < depth; i++ {
					b.WriteString("} else { y() }\n")
				}
				b.WriteString("}\n")
				src := b.String()

				var mBefore, mAfter runtime.MemStats
				runtime.ReadMemStats(&mBefore)
				t0 := time.Now()
				h, _, _ := analyzeGoFileAST("pkg/"+tc.name+".go", src, true)
				dt := time.Since(t0)
				runtime.ReadMemStats(&mAfter)

				if dt > testutil.LinearBudget(2*time.Second) {
					t.Fatalf("%s took %v (want <= %v)", tc.name, dt, testutil.LinearBudget(2*time.Second))
				}
				allocBytes := mAfter.TotalAlloc - mBefore.TotalAlloc
				const maxAllocBytes = 32 << 20
				if allocBytes > maxAllocBytes {
					t.Fatalf("%s allocated %d bytes (want <= %d bytes)", tc.name, allocBytes, maxAllocBytes)
				}
				if len(h) != 1 || h[0].MaxNestingDepth < depth {
					t.Fatalf("%s expected parsed hotspot depth >= %d, got %+v", tc.name, depth, h)
				}
			})
		}

		// Per-branch byte cap rejects branches > maxGoIdenticalBranchBytes upfront without panicking,
		// while still preserving semicolon normalization for normal-sized branches.
		oversizeComment := "/* " + strings.Repeat("x", maxGoIdenticalBranchBytes+128) + " */"
		srcCap := "package capcheck\n\nfunc f(c bool, a int) int {\n\tif c {\n\t\t" + oversizeComment + "\n\t\treturn a\n\t} else {\n\t\t" + oversizeComment + "\n\t\treturn a\n\t}\n}\n\nfunc g(c bool, a int) int {\n\tif c {\n\t\ta++; a++\n\t\treturn a\n\t} else {\n\t\ta++\n\t\ta++;\n\t\treturn a;\n\t}\n}\n"
		_, patterns, _ := analyzeGoFileAST("pkg/capcheck.go", srcCap, true)
		if len(patterns) != 1 || patterns[0].RuleID != RuleIdenticalIfElseBranch || patterns[0].StartLine < 12 {
			t.Fatalf("expected only normal-sized semicolon-normalized branch in g() to match, got %+v", patterns)
		}
	})
}
