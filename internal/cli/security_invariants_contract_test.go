package cli_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func repoRootForContractTest(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("failed to locate repository root from %s: %v", thisFile, err)
	}
	return root
}

func collectNonTestGoFiles(t *testing.T, roots ...string) []string {
	t.Helper()
	var files []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return files
}

func evalConstStringExpr(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return v, true
	case *ast.ParenExpr:
		return evalConstStringExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		lhs, lok := evalConstStringExpr(e.X)
		rhs, rok := evalConstStringExpr(e.Y)
		if !lok || !rok {
			return "", false
		}
		return lhs + rhs, true
	default:
		return "", false
	}
}

func isGitRunnerCall(call *ast.CallExpr) (bool, int) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		switch fn.Name {
		case "RunGit", "RunGitWithLimits", "RunGitInDir":
			return true, 0
		}
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "RunGit", "RunGitWithLimits", "RunGitInDir":
			return true, 0
		case "Command":
			if id, ok := fn.X.(*ast.Ident); ok && id.Name == "exec" && len(call.Args) >= 1 {
				if exe, ok := evalConstStringExpr(call.Args[0]); ok && exe == "git" {
					return true, 1
				}
			}
		case "CommandContext":
			if id, ok := fn.X.(*ast.Ident); ok && id.Name == "exec" && len(call.Args) >= 2 {
				if exe, ok := evalConstStringExpr(call.Args[1]); ok && exe == "git" {
					return true, 2
				}
			}
		}
	}
	return false, 0
}

// extractPercentQArgIndices parses a Go fmt format string and returns the
// 0-based argument indices (relative to the args after the format string)
// consumed by every %q verb (e.g. %q, %#q, %+q, %[2]q).
func extractPercentQArgIndices(format string) []int {
	var indices []int
	nextArg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i >= len(format) {
			break
		}
		if format[i] == '%' {
			continue
		}

		// Flags
		for i < len(format) && strings.ContainsRune("+-# 0", rune(format[i])) {
			i++
		}

		explicitIdx := -1
		parseBracketIdx := func() (int, bool) {
			if i >= len(format) || format[i] != '[' {
				return -1, false
			}
			end := strings.IndexByte(format[i+1:], ']')
			if end < 0 {
				return -1, false
			}
			numStr := format[i+1 : i+1+end]
			n, err := strconv.Atoi(numStr)
			if err != nil || n < 1 {
				return -1, false
			}
			i += end + 2
			return n - 1, true
		}

		if idx, ok := parseBracketIdx(); ok {
			explicitIdx = idx
		}
		// Width (digits or *)
		if i < len(format) && format[i] == '*' {
			if explicitIdx >= 0 {
				nextArg = explicitIdx + 1
				explicitIdx = -1
			} else {
				nextArg++
			}
			i++
		} else {
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
		}

		// Precision (.digits or .*)
		if i < len(format) && format[i] == '.' {
			i++
			precIdx := -1
			if idx, ok := parseBracketIdx(); ok {
				precIdx = idx
			}
			if i < len(format) && format[i] == '*' {
				if precIdx >= 0 {
					nextArg = precIdx + 1
				} else {
					nextArg++
				}
				i++
			} else {
				for i < len(format) && format[i] >= '0' && format[i] <= '9' {
					i++
				}
			}
		}

		if idx, ok := parseBracketIdx(); ok {
			explicitIdx = idx
		}
		if i >= len(format) {
			break
		}

		verb := format[i]
		argIdx := nextArg
		if explicitIdx >= 0 {
			argIdx = explicitIdx
		}
		nextArg = argIdx + 1

		if verb == 'q' {
			indices = append(indices, argIdx)
		}
	}
	return indices
}

func isSafeDiagnosticArg(expr ast.Expr) bool {
	if _, ok := evalConstStringExpr(expr); ok {
		return true
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isSafeDiagnosticArg(e.X)
	case *ast.CallExpr:
		var fnName string
		switch fn := e.Fun.(type) {
		case *ast.Ident:
			fnName = fn.Name
		case *ast.SelectorExpr:
			fnName = fn.Sel.Name
		}
		lower := strings.ToLower(fnName)
		if strings.HasPrefix(lower, "redact") ||
			strings.HasPrefix(lower, "sanitize") ||
			strings.HasPrefix(lower, "truncate") ||
			fnName == "PythonReprString" {
			return true
		}
		return false
	case *ast.Ident:
		lower := strings.ToLower(e.Name)
		return strings.HasPrefix(lower, "safe") ||
			strings.HasPrefix(lower, "redacted") ||
			strings.HasPrefix(lower, "sanitized")
	default:
		return false
	}
}

func hasConfigPtrParam(params *ast.FieldList) bool {
	if params == nil {
		return false
	}
	for _, field := range params.List {
		star, ok := field.Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		sel, ok := star.X.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		pkgID, ok := sel.X.(*ast.Ident)
		if ok && pkgID.Name == "config" && sel.Sel.Name == "Config" {
			return true
		}
	}
	return false
}

func bodyCallsConfigLoader(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgID, ok := sel.X.(*ast.Ident)
		if ok && pkgID.Name == "config" && (sel.Sel.Name == "Load" || sel.Sel.Name == "ResolveWithSources") {
			found = true
			return false
		}
		return true
	})
	return found
}

// TestSecurityAndGitInvariantsContract enforces compile-time / AST security
// and git hygiene invariants across internal/ and tools/ so regressions fail
// immediately in CI without relying on prose review checklists.
func TestSecurityAndGitInvariantsContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)

	t.Run("NoPorcelainGitShowWithoutNoTextconv", func(t *testing.T) {
		files := collectNonTestGoFiles(t, filepath.Join(root, "internal"), filepath.Join(root, "tools"))
		if len(files) == 0 {
			t.Fatal("no Go source files found under internal/ and tools/")
		}
		fset := token.NewFileSet()
		for _, file := range files {
			parsed, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				isGit, argOffset := isGitRunnerCall(call)
				if !isGit || argOffset >= len(call.Args) {
					return true
				}
				hasShow := false
				hasNoTextconv := false
				for _, arg := range call.Args[argOffset:] {
					lit, ok := evalConstStringExpr(arg)
					if !ok {
						continue
					}
					if lit == "show" {
						hasShow = true
					}
					if lit == "--no-textconv" {
						hasNoTextconv = true
					}
				}
				if hasShow && !hasNoTextconv {
					pos := fset.Position(call.Pos())
					t.Errorf(
						"%s:%d: porcelain git \"show\" invocation without \"--no-textconv\"; use plumbing \"git cat-file blob\" or pass \"--no-textconv\"",
						pos.Filename,
						pos.Line,
					)
				}
				return true
			})
		}
	})

	t.Run("NoUnredactedPercentQInDiagnostics", func(t *testing.T) {
		pkgDirs := []string{
			filepath.Join(root, "internal", "checkbar"),
			filepath.Join(root, "internal", "delivery"),
			filepath.Join(root, "internal", "sweepprep"),
		}
		files := collectNonTestGoFiles(t, pkgDirs...)
		if len(files) == 0 {
			t.Fatal("no Go source files found in checkbar/delivery/sweepprep")
		}
		fset := token.NewFileSet()
		for _, file := range files {
			parsed, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 1 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Sprintf" {
					return true
				}
				pkgID, ok := sel.X.(*ast.Ident)
				if !ok || pkgID.Name != "fmt" {
					return true
				}
				fmtLit, ok := evalConstStringExpr(call.Args[0])
				if !ok || !strings.Contains(fmtLit, "%") {
					return true
				}
				qIndices := extractPercentQArgIndices(fmtLit)
				if len(qIndices) == 0 {
					return true
				}
				fmtArgs := call.Args[1:]
				for _, idx := range qIndices {
					if idx < 0 || idx >= len(fmtArgs) {
						continue
					}
					if !isSafeDiagnosticArg(fmtArgs[idx]) {
						pos := fset.Position(call.Pos())
						t.Errorf(
							"%s:%d: fmt.Sprintf with %%q uses unredacted argument #%d; wrap with Redact*/Sanitize*/Truncate*/PythonReprString or use a safe*/redacted*/sanitized* identifier",
							pos.Filename,
							pos.Line,
							idx+1,
						)
					}
				}
				return true
			})
		}
	})

	t.Run("ExportedConfigGatesEnforceModeExcluded", func(t *testing.T) {
		pkgDirs := []string{
			filepath.Join(root, "internal", "checkbar"),
			filepath.Join(root, "internal", "delivery"),
			filepath.Join(root, "internal", "sweepprep"),
		}
		checkedFuncs := 0
		for _, dir := range pkgDirs {
			files := collectNonTestGoFiles(t, dir)
			fset := token.NewFileSet()
			funcBodies := make(map[string]*ast.BlockStmt)
			var exportedGates []*ast.FuncDecl

			for _, file := range files {
				parsed, err := parser.ParseFile(fset, file, nil, 0)
				if err != nil {
					t.Fatalf("parse %s: %v", file, err)
				}
				for _, decl := range parsed.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv != nil || fn.Body == nil {
						continue
					}
					funcBodies[fn.Name.Name] = fn.Body
					if !ast.IsExported(fn.Name.Name) {
						continue
					}
					name := fn.Name.Name
					if !strings.HasPrefix(name, "Check") &&
						!strings.HasPrefix(name, "Run") &&
						!strings.HasPrefix(name, "Prepare") {
						continue
					}
					if hasConfigPtrParam(fn.Type.Params) || bodyCallsConfigLoader(fn.Body) {
						exportedGates = append(exportedGates, fn)
					}
				}
			}

			var enforcesModeExcluded func(body *ast.BlockStmt, visited map[string]bool) bool
			enforcesModeExcluded = func(body *ast.BlockStmt, visited map[string]bool) bool {
				if body == nil {
					return false
				}
				found := false
				ast.Inspect(body, func(n ast.Node) bool {
					if found {
						return false
					}
					switch x := n.(type) {
					case *ast.Ident:
						if x.Name == "ModeExcluded" {
							found = true
							return false
						}
					case *ast.SelectorExpr:
						if x.Sel.Name == "ModeExcluded" {
							found = true
							return false
						}
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && !ast.IsExported(id.Name) {
							if helperBody, exists := funcBodies[id.Name]; exists && !visited[id.Name] {
								visited[id.Name] = true
								if enforcesModeExcluded(helperBody, visited) {
									found = true
									return false
								}
							}
						}
					}
					return true
				})
				return found
			}

			for _, fn := range exportedGates {
				checkedFuncs++
				if !enforcesModeExcluded(fn.Body, map[string]bool{fn.Name.Name: true}) {
					pos := fset.Position(fn.Pos())
					t.Errorf(
						"%s:%d: exported config gate %s does not enforce config.ModeExcluded (zero-footprint exclusion contract)",
						pos.Filename,
						pos.Line,
						fn.Name.Name,
					)
				}
			}
		}
		if checkedFuncs == 0 {
			t.Fatal("expected to inspect at least one exported config gate function")
		}
	})

	t.Run("NoUnconditionalBackslashReplaceInCheckbarPathMatchers", func(t *testing.T) {
		allowedNormalizers := map[string]bool{
			"normalizeRepoRelDir":    true,
			"normalizeProtectedPath": true,
		}
		files := collectNonTestGoFiles(t, filepath.Join(root, "internal", "checkbar"))
		if len(files) == 0 {
			t.Fatal("no Go source files found under internal/checkbar")
		}
		fset := token.NewFileSet()
		for _, file := range files {
			parsed, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if allowedNormalizers[fn.Name.Name] {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) != 3 {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "ReplaceAll" {
						return true
					}
					pkgID, ok := sel.X.(*ast.Ident)
					if !ok || pkgID.Name != "strings" {
						return true
					}
					oldLit, oldOK := evalConstStringExpr(call.Args[1])
					newLit, newOK := evalConstStringExpr(call.Args[2])
					if oldOK && newOK && oldLit == `\` && newLit == "/" {
						pos := fset.Position(call.Pos())
						t.Errorf(
							"%s:%d: unconditional strings.ReplaceAll(..., \"\\\\\", \"/\") in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
							pos.Filename,
							pos.Line,
							fn.Name.Name,
						)
					}
					return true
				})
			}
		}
	})
}
