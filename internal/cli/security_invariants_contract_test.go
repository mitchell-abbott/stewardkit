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

func isGitExeArg(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isGitExeArg(e.X)
	case *ast.Ident:
		return strings.Contains(strings.ToLower(e.Name), "git")
	case *ast.SelectorExpr:
		return strings.Contains(strings.ToLower(e.Sel.Name), "git")
	default:
		exe, ok := evalConstStringExpr(expr)
		return ok && exe == "git"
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
				if isGitExeArg(call.Args[0]) {
					return true, 1
				}
			}
		case "CommandContext":
			if id, ok := fn.X.(*ast.Ident); ok && id.Name == "exec" && len(call.Args) >= 2 {
				if isGitExeArg(call.Args[1]) {
					return true, 2
				}
			}
		}
	}
	return false, 0
}

func extractConstStringsFromExpr(expr ast.Expr, localSlices map[string][]string) []string {
	if lit, ok := evalConstStringExpr(expr); ok {
		return []string{lit}
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return extractConstStringsFromExpr(e.X, localSlices)
	case *ast.Ident:
		if vals, ok := localSlices[e.Name]; ok {
			out := make([]string, len(vals))
			copy(out, vals)
			return out
		}
		return nil
	case *ast.CompositeLit:
		var out []string
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			out = append(out, extractConstStringsFromExpr(elt, localSlices)...)
		}
		return out
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "append" {
			var out []string
			for _, arg := range e.Args {
				out = append(out, extractConstStringsFromExpr(arg, localSlices)...)
			}
			return out
		}
		return nil
	default:
		return nil
	}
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
			strings.HasPrefix(lower, "sanitize") {
			return true
		}
		if strings.HasPrefix(lower, "truncate") || fnName == "PythonReprString" {
			return len(e.Args) >= 1 && isSafeDiagnosticArg(e.Args[0])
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

func extractFormatCall(call *ast.CallExpr, inSkillsPkg bool) (fnLabel string, fmtIdx int, ok bool) {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkgID, isIdent := fn.X.(*ast.Ident)
		if !isIdent || pkgID.Name != "fmt" {
			return "", 0, false
		}
		switch fn.Sel.Name {
		case "Sprintf":
			return "fmt.Sprintf", 0, true
		case "Errorf":
			return "fmt.Errorf", 0, true
		case "Fprintf":
			return "fmt.Fprintf", 1, true
		}
	case *ast.Ident:
		if !inSkillsPkg {
			return "", 0, false
		}
		switch fn.Name {
		case "newSkillsError":
			return "newSkillsError", 0, true
		case "wrapSkillsError":
			return "wrapSkillsError", 1, true
		}
	}
	return "", 0, false
}

func isConfigPtrExpr(expr ast.Expr) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	return ok && pkgID.Name == "config" && sel.Sel.Name == "Config"
}

func hasConfigPtrParam(params *ast.FieldList) bool {
	if params == nil {
		return false
	}
	for _, field := range params.List {
		if isConfigPtrExpr(field.Type) {
			return true
		}
	}
	return false
}

func collectConfigStructTypes(files []*ast.File) map[string]bool {
	direct := make(map[string]bool)
	structFields := make(map[string][]string)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				for _, field := range st.Fields.List {
					if isConfigPtrExpr(field.Type) {
						direct[ts.Name.Name] = true
					}
					switch ft := field.Type.(type) {
					case *ast.Ident:
						structFields[ts.Name.Name] = append(structFields[ts.Name.Name], ft.Name)
					case *ast.StarExpr:
						if id, ok := ft.X.(*ast.Ident); ok {
							structFields[ts.Name.Name] = append(structFields[ts.Name.Name], id.Name)
						}
					}
				}
			}
		}
	}
	// Fixed-point closure for embedded/nested option structs carrying *config.Config.
	changed := true
	for changed {
		changed = false
		for name, deps := range structFields {
			if direct[name] {
				continue
			}
			for _, dep := range deps {
				if direct[dep] {
					direct[name] = true
					changed = true
					break
				}
			}
		}
	}
	return direct
}

func hasConfigStructParam(params *ast.FieldList, configStructs map[string]bool) bool {
	if params == nil || len(configStructs) == 0 {
		return false
	}
	for _, field := range params.List {
		switch ft := field.Type.(type) {
		case *ast.Ident:
			if configStructs[ft.Name] {
				return true
			}
		case *ast.StarExpr:
			if id, ok := ft.X.(*ast.Ident); ok && configStructs[id.Name] {
				return true
			}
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
			// Package-level string slice declarations (var gitArgs = []string{...}).
			pkgSlices := make(map[string][]string)
			for _, decl := range parsed.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							if vals := extractConstStringsFromExpr(vs.Values[i], pkgSlices); len(vals) > 0 {
								pkgSlices[name.Name] = vals
							}
						}
					}
				}
			}

			inspectBlock := func(rootNode ast.Node) {
				localSlices := make(map[string][]string, len(pkgSlices))
				for k, v := range pkgSlices {
					localSlices[k] = v
				}
				ast.Inspect(rootNode, func(n ast.Node) bool {
					switch stmt := n.(type) {
					case *ast.ValueSpec:
						for i, name := range stmt.Names {
							if i < len(stmt.Values) {
								vals := extractConstStringsFromExpr(stmt.Values[i], localSlices)
								if len(vals) > 0 {
									localSlices[name.Name] = vals
								} else {
									delete(localSlices, name.Name)
								}
							}
						}
					case *ast.AssignStmt:
						if stmt.Tok == token.DEFINE || stmt.Tok == token.ASSIGN {
							for i, lhs := range stmt.Lhs {
								id, ok := lhs.(*ast.Ident)
								if !ok || i >= len(stmt.Rhs) {
									continue
								}
								vals := extractConstStringsFromExpr(stmt.Rhs[i], localSlices)
								if len(vals) > 0 {
									localSlices[id.Name] = vals
								} else {
									delete(localSlices, id.Name)
								}
							}
						}
					case *ast.CallExpr:
						isGit, argOffset := isGitRunnerCall(stmt)
						if !isGit || argOffset >= len(stmt.Args) {
							return true
						}
						hasShow := false
						hasNoTextconv := false
						for _, arg := range stmt.Args[argOffset:] {
							for _, lit := range extractConstStringsFromExpr(arg, localSlices) {
								if lit == "show" {
									hasShow = true
								}
								if lit == "--no-textconv" {
									hasNoTextconv = true
								}
							}
						}
						if hasShow && !hasNoTextconv {
							pos := fset.Position(stmt.Pos())
							t.Errorf(
								"%s:%d: porcelain git \"show\" invocation without \"--no-textconv\"; use plumbing \"git cat-file blob\" or pass \"--no-textconv\"",
								pos.Filename,
								pos.Line,
							)
						}
					}
					return true
				})
			}

			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				inspectBlock(fn.Body)
			}
		}
	})

	t.Run("NoUnredactedPercentQInDiagnostics", func(t *testing.T) {
		pkgDirs := []struct {
			dir         string
			inSkillsPkg bool
		}{
			{dir: filepath.Join(root, "internal", "checkbar"), inSkillsPkg: false},
			{dir: filepath.Join(root, "internal", "delivery"), inSkillsPkg: false},
			{dir: filepath.Join(root, "internal", "sweepprep"), inSkillsPkg: false},
			{dir: filepath.Join(root, "internal", "skills"), inSkillsPkg: true},
		}
		fset := token.NewFileSet()
		totalFiles := 0
		for _, pkg := range pkgDirs {
			files := collectNonTestGoFiles(t, pkg.dir)
			totalFiles += len(files)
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
					fnLabel, fmtIdx, matched := extractFormatCall(call, pkg.inSkillsPkg)
					if !matched || fmtIdx >= len(call.Args) {
						return true
					}
					fmtLit, ok := evalConstStringExpr(call.Args[fmtIdx])
					if !ok || !strings.Contains(fmtLit, "%") {
						return true
					}
					qIndices := extractPercentQArgIndices(fmtLit)
					if len(qIndices) == 0 {
						return true
					}
					fmtArgs := call.Args[fmtIdx+1:]
					for _, idx := range qIndices {
						if idx < 0 || idx >= len(fmtArgs) {
							continue
						}
						if !isSafeDiagnosticArg(fmtArgs[idx]) {
							pos := fset.Position(call.Pos())
							t.Errorf(
								"%s:%d: %s with %%q uses unredacted argument #%d; wrap with Redact*/Sanitize* (or Truncate*/PythonReprString of a redacted arg) or use a safe*/redacted*/sanitized* identifier",
								pos.Filename,
								pos.Line,
								fnLabel,
								idx+1,
							)
						}
					}
					return true
				})
			}
		}
		if totalFiles == 0 {
			t.Fatal("no Go source files found in checkbar/delivery/sweepprep/skills")
		}
	})

	t.Run("ExportedConfigGatesEnforceModeExcluded", func(t *testing.T) {
		pkgDirs := []string{
			filepath.Join(root, "internal", "checkbar"),
			filepath.Join(root, "internal", "delivery"),
			filepath.Join(root, "internal", "sweepprep"),
			filepath.Join(root, "internal", "skills"),
		}
		checkedFuncs := 0
		for _, dir := range pkgDirs {
			files := collectNonTestGoFiles(t, dir)
			fset := token.NewFileSet()
			parsedFiles := make([]*ast.File, 0, len(files))
			for _, file := range files {
				parsed, err := parser.ParseFile(fset, file, nil, 0)
				if err != nil {
					t.Fatalf("parse %s: %v", file, err)
				}
				parsedFiles = append(parsedFiles, parsed)
			}
			configStructs := collectConfigStructTypes(parsedFiles)
			funcBodies := make(map[string]*ast.BlockStmt)
			var exportedGates []*ast.FuncDecl

			for _, parsed := range parsedFiles {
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
						!strings.HasPrefix(name, "Prepare") &&
						!strings.HasPrefix(name, "Sync") &&
						!strings.HasPrefix(name, "Validate") &&
						!strings.HasPrefix(name, "Inspect") {
						continue
					}
					if hasConfigPtrParam(fn.Type.Params) ||
						hasConfigStructParam(fn.Type.Params, configStructs) ||
						bodyCallsConfigLoader(fn.Body) {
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
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					pkgID, ok := sel.X.(*ast.Ident)
					if !ok || pkgID.Name != "strings" {
						return true
					}
					switch sel.Sel.Name {
					case "ReplaceAll":
						if len(call.Args) == 3 {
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
						}
					case "Replace":
						if len(call.Args) == 4 {
							oldLit, oldOK := evalConstStringExpr(call.Args[1])
							newLit, newOK := evalConstStringExpr(call.Args[2])
							if oldOK && newOK && oldLit == `\` && newLit == "/" {
								pos := fset.Position(call.Pos())
								t.Errorf(
									"%s:%d: unconditional strings.Replace(..., \"\\\\\", \"/\", ...) in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
									pos.Filename,
									pos.Line,
									fn.Name.Name,
								)
							}
						}
					case "NewReplacer":
						for i := 0; i+1 < len(call.Args); i += 2 {
							oldLit, oldOK := evalConstStringExpr(call.Args[i])
							newLit, newOK := evalConstStringExpr(call.Args[i+1])
							if oldOK && newOK && oldLit == `\` && newLit == "/" {
								pos := fset.Position(call.Pos())
								t.Errorf(
									"%s:%d: unconditional strings.NewReplacer(\"\\\\\", \"/\") in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
									pos.Filename,
									pos.Line,
									fn.Name.Name,
								)
								break
							}
						}
					}
					return true
				})
			}
		}
	})

	t.Run("TightenedASTHelpersSelfCheck", func(t *testing.T) {
		src := `package sample
import (
	"context"
	"os/exec"
)
func demo(ctx context.Context, gitBin, raw, safeVal string) {
	_ = TruncateExcerptRunes(raw, 64)
	_ = TruncateExcerptRunes(safeVal, 64)
	_ = PythonReprString(raw)
	_ = PythonReprString(redactText(raw))
	args := []string{"show", "HEAD:foo"}
	_ = exec.CommandContext(ctx, gitBin, args...)
	_ = exec.Command(gitBin, []string{"show", "HEAD:bar"}...)
}
`
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, "sample.go", src, 0)
		if err != nil {
			t.Fatalf("parse sample: %v", err)
		}
		var truncateRaw, truncateSafe, reprRaw, reprRedacted *ast.CallExpr
		var gitCalls []*ast.CallExpr
		localSlices := map[string][]string{}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
					if id, ok := x.Lhs[0].(*ast.Ident); ok && id.Name == "args" {
						localSlices[id.Name] = extractConstStringsFromExpr(x.Rhs[0], localSlices)
					}
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok {
					switch id.Name {
					case "TruncateExcerptRunes":
						if truncateRaw == nil {
							truncateRaw = x
						} else {
							truncateSafe = x
						}
					case "PythonReprString":
						if reprRaw == nil {
							reprRaw = x
						} else {
							reprRedacted = x
						}
					}
				}
				if ok, _ := isGitRunnerCall(x); ok {
					gitCalls = append(gitCalls, x)
				}
			}
			return true
		})
		if isSafeDiagnosticArg(truncateRaw) {
			t.Errorf("TruncateExcerptRunes(raw, 64) must NOT be treated as safe")
		}
		if !isSafeDiagnosticArg(truncateSafe) {
			t.Errorf("TruncateExcerptRunes(safeVal, 64) must be treated as safe")
		}
		if isSafeDiagnosticArg(reprRaw) {
			t.Errorf("PythonReprString(raw) must NOT be treated as safe")
		}
		if !isSafeDiagnosticArg(reprRedacted) {
			t.Errorf("PythonReprString(redactText(raw)) must be treated as safe")
		}
		if len(gitCalls) != 2 {
			t.Fatalf("expected 2 exec.Command* gitBin calls detected, got %d", len(gitCalls))
		}
		for i, c := range gitCalls {
			_, off := isGitRunnerCall(c)
			foundShow := false
			for _, arg := range c.Args[off:] {
				for _, lit := range extractConstStringsFromExpr(arg, localSlices) {
					if lit == "show" {
						foundShow = true
					}
				}
			}
			if !foundShow {
				t.Errorf("git call #%d failed to expand \"show\" from composite literal / local slice variable", i+1)
			}
		}
	})
}
