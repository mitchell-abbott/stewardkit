package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/detect"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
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

type parsedRepoGoFile struct {
	absPath string
	relPath string
	topDir  string
	pkgDir  string
	imports map[string]string
	parsed  *ast.File
}

type repoNonTestASTSnapshot struct {
	root  string
	fset  *token.FileSet
	files []parsedRepoGoFile
	err   error
}

var (
	repoNonTestASTOnce          sync.Once
	repoNonTestASTSnapshotCache *repoNonTestASTSnapshot
)

// loadRepoNonTestASTSnapshot walks and parses all non-test Go files under cmd/,
// internal/, and tools/ once per test binary execution and returns a read-only
// shared snapshot safe for concurrent AST contract subtests.
func loadRepoNonTestASTSnapshot(t *testing.T, root string) *repoNonTestASTSnapshot {
	t.Helper()
	cleanRoot := filepath.Clean(root)
	repoNonTestASTOnce.Do(func() {
		repoNonTestASTSnapshotCache = buildRepoNonTestASTSnapshot(cleanRoot)
	})
	snap := repoNonTestASTSnapshotCache
	if snap.err != nil {
		t.Fatalf("load repo non-test Go AST snapshot (%s): %v", cleanRoot, snap.err)
	}
	if snap.root != cleanRoot {
		t.Fatalf("repo non-test Go AST snapshot cached for %q, requested %q", snap.root, cleanRoot)
	}
	return snap
}

func buildRepoNonTestASTSnapshot(root string) *repoNonTestASTSnapshot {
	topDirs := []string{"cmd", "internal", "tools"}
	var absFiles []string
	for _, top := range topDirs {
		dir := filepath.Join(root, top)
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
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
				absFiles = append(absFiles, p)
			}
			return nil
		})
		if err != nil {
			return &repoNonTestASTSnapshot{root: root, err: fmt.Errorf("walk %s: %w", dir, err)}
		}
	}
	sort.Strings(absFiles)

	fset := token.NewFileSet()
	parsedFiles := make([]parsedRepoGoFile, 0, len(absFiles))
	for _, absPath := range absFiles {
		parsed, err := parser.ParseFile(fset, absPath, nil, 0)
		if err != nil {
			return &repoNonTestASTSnapshot{root: root, err: fmt.Errorf("parse %s: %w", absPath, err)}
		}
		relPath := relSlashPath(root, absPath)
		topDir, _, _ := strings.Cut(relPath, "/")
		parsedFiles = append(parsedFiles, parsedRepoGoFile{
			absPath: absPath,
			relPath: relPath,
			topDir:  topDir,
			pkgDir:  path.Dir(relPath),
			imports: importAliasMap(parsed),
			parsed:  parsed,
		})
	}
	return &repoNonTestASTSnapshot{
		root:  root,
		fset:  fset,
		files: parsedFiles,
	}
}

func (s *repoNonTestASTSnapshot) filesInTopDirs(topDirs ...string) []parsedRepoGoFile {
	want := make(map[string]bool, len(topDirs))
	for _, d := range topDirs {
		want[d] = true
	}
	out := make([]parsedRepoGoFile, 0, len(s.files))
	for _, f := range s.files {
		if want[f.topDir] {
			out = append(out, f)
		}
	}
	return out
}

func (s *repoNonTestASTSnapshot) filesInSubtrees(relPrefixes ...string) []parsedRepoGoFile {
	out := make([]parsedRepoGoFile, 0, len(s.files))
	for _, f := range s.files {
		for _, p := range relPrefixes {
			if f.pkgDir == p || strings.HasPrefix(f.pkgDir, p+"/") {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func (s *repoNonTestASTSnapshot) filesByPkgDir() ([]string, map[string][]parsedRepoGoFile) {
	byDir := make(map[string][]parsedRepoGoFile)
	for _, f := range s.files {
		byDir[f.pkgDir] = append(byDir[f.pkgDir], f)
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return dirs, byDir
}

func relSlashPath(root, file string) string {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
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
			strings.HasPrefix(lower, "sanitize") ||
			fnName == "FormatGitErrDetail" {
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

func extractFormatCall(call *ast.CallExpr) (fnLabel string, fmtIdx int, ok bool) {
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
		name := fn.Name
		if strings.HasPrefix(name, "new") && strings.HasSuffix(name, "Error") && len(call.Args) >= 1 {
			return name, 0, true
		}
		if strings.HasPrefix(name, "wrap") && strings.HasSuffix(name, "Error") && len(call.Args) >= 2 {
			return name, 1, true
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

func collectConfigStructTypes(files []parsedRepoGoFile) map[string]bool {
	direct := make(map[string]bool)
	structFields := make(map[string][]string)
	for _, file := range files {
		for _, decl := range file.parsed.Decls {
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

func bodyCallsConfigLoader(body *ast.BlockStmt, funcBodies map[string]*ast.BlockStmt, visited map[string]bool) bool {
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
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			if pkgID, ok := fn.X.(*ast.Ident); ok && pkgID.Name == "config" &&
				(fn.Sel.Name == "Load" || fn.Sel.Name == "ResolveWithSources") {
				found = true
				return false
			}
		case *ast.Ident:
			if !ast.IsExported(fn.Name) && funcBodies != nil && !visited[fn.Name] {
				if helperBody, ok := funcBodies[fn.Name]; ok {
					visited[fn.Name] = true
					if bodyCallsConfigLoader(helperBody, funcBodies, visited) {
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

// importAliasMap returns local identifier -> import path for a parsed Go file.
func importAliasMap(parsed *ast.File) map[string]string {
	m := make(map[string]string, len(parsed.Imports))
	for _, imp := range parsed.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(pathVal, "/")
			alias = parts[len(parts)-1]
		}
		if alias != "" && alias != "_" && alias != "." {
			m[alias] = pathVal
		}
	}
	return m
}

// isSubprocessStderrSanitizer reports whether fnName is one of the canonical
// subprocess stderr redaction/sanitization helpers or a verified same-package
// wrapper that invokes one of them.
func isSubprocessStderrSanitizer(fnName string, verifiedLocalWrappers map[string]bool) bool {
	switch fnName {
	case "FormatGitErrDetail",
		"SanitizeSubprocessErrorText",
		"SanitizeGitErrText",
		"RedactSecretsInText":
		return true
	}
	return verifiedLocalWrappers[fnName]
}

func exprIsWrappedByStderrSanitizer(expr ast.Expr, verifiedLocalWrappers map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return exprIsWrappedByStderrSanitizer(e.X, verifiedLocalWrappers)
	case *ast.CallExpr:
		var fnName string
		switch fn := e.Fun.(type) {
		case *ast.Ident:
			fnName = fn.Name
		case *ast.SelectorExpr:
			fnName = fn.Sel.Name
		}
		return isSubprocessStderrSanitizer(fnName, verifiedLocalWrappers)
	default:
		return false
	}
}

func exprHasUnredactedStderr(expr ast.Expr, tainted map[string]bool, verifiedLocalWrappers map[string]bool) bool {
	if expr == nil {
		return false
	}
	if exprIsWrappedByStderrSanitizer(expr, verifiedLocalWrappers) {
		return false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return exprHasUnredactedStderr(e.X, tainted, verifiedLocalWrappers)
	case *ast.SelectorExpr:
		if e.Sel.Name == "Stderr" {
			if id, ok := e.X.(*ast.Ident); ok {
				switch id.Name {
				case "os", "a", "app", "cmd":
					return false
				}
			}
			return true
		}
		return exprHasUnredactedStderr(e.X, tainted, verifiedLocalWrappers)
	case *ast.Ident:
		return tainted[e.Name]
	case *ast.CallExpr:
		for _, arg := range e.Args {
			if exprHasUnredactedStderr(arg, tainted, verifiedLocalWrappers) {
				return true
			}
		}
		return false
	case *ast.BinaryExpr:
		return exprHasUnredactedStderr(e.X, tainted, verifiedLocalWrappers) ||
			exprHasUnredactedStderr(e.Y, tainted, verifiedLocalWrappers)
	case *ast.SliceExpr:
		return exprHasUnredactedStderr(e.X, tainted, verifiedLocalWrappers)
	default:
		return false
	}
}

func isErrorBuilderCall(call *ast.CallExpr) (string, bool) {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkgID, ok := fn.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		if pkgID.Name == "fmt" && (fn.Sel.Name == "Errorf" || fn.Sel.Name == "Sprintf" || fn.Sel.Name == "Fprintf") {
			return "fmt." + fn.Sel.Name, true
		}
		if pkgID.Name == "errors" && fn.Sel.Name == "New" {
			return "errors.New", true
		}
	case *ast.Ident:
		name := fn.Name
		if (strings.HasPrefix(name, "new") || strings.HasPrefix(name, "wrap")) &&
			(strings.HasSuffix(name, "Error") || strings.HasSuffix(name, "Err")) {
			return name, true
		}
	}
	return "", false
}

func isWindowsOSGuard(cond ast.Expr) bool {
	if cond == nil {
		return false
	}
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if found {
			return false
		}
		be, ok := n.(*ast.BinaryExpr)
		if !ok || be.Op != token.EQL {
			return true
		}
		checkPair := func(lhs, rhs ast.Expr) bool {
			lit, ok := evalConstStringExpr(rhs)
			if !ok || lit != "windows" {
				return false
			}
			switch x := lhs.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "runtime" && x.Sel.Name == "GOOS" {
					return true
				}
			case *ast.Ident:
				lower := strings.ToLower(x.Name)
				return lower == "goos" || lower == "platform" || lower == "osname"
			}
			return false
		}
		if checkPair(be.X, be.Y) || checkPair(be.Y, be.X) {
			found = true
			return false
		}
		return true
	})
	return found
}

// collectNonPointerSliceJSONFields returns the JSON field names of all
// non-pointer slice fields (without `omitempty`) on a struct type, flattening
// embedded anonymous structs.
func collectNonPointerSliceJSONFields(t reflect.Type) []string {
	var fields []string
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		jsonName := parts[0]
		omitEmpty := false
		for _, opt := range parts[1:] {
			if opt == "omitempty" {
				omitEmpty = true
			}
		}
		if f.Anonymous && jsonName == "" {
			fields = append(fields, collectNonPointerSliceJSONFields(f.Type)...)
			continue
		}
		if f.Type.Kind() == reflect.Slice && !omitEmpty {
			if jsonName == "" {
				jsonName = f.Name
			}
			fields = append(fields, jsonName)
		}
	}
	return fields
}

// populateHTMLSensitiveStrings recursively returns a copy of v with all
// exported string fields and []string fields populated with "<script>&>" so
// JSON marshaling can be verified for SetEscapeHTML(false).
func populateHTMLSensitiveStrings(v reflect.Value, payload string, depth int) {
	if depth > 4 || !v.IsValid() || !v.CanSet() {
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(payload)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() || sf.Tag.Get("json") == "-" {
				continue
			}
			populateHTMLSensitiveStrings(v.Field(i), payload, depth+1)
		}
	case reflect.Slice:
		elemType := v.Type().Elem()
		if elemType.Kind() == reflect.String {
			s := reflect.MakeSlice(v.Type(), 1, 1)
			s.Index(0).SetString(payload)
			v.Set(s)
		} else if elemType.Kind() == reflect.Struct {
			s := reflect.MakeSlice(v.Type(), 1, 1)
			populateHTMLSensitiveStrings(s.Index(0), payload, depth+1)
			v.Set(s)
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String && v.Type().Elem().Kind() == reflect.String {
			m := reflect.MakeMap(v.Type())
			m.SetMapIndex(reflect.ValueOf("k<script>&>"), reflect.ValueOf(payload))
			v.Set(m)
		}
	case reflect.Pointer:
		if v.Type().Elem().Kind() == reflect.String {
			p := reflect.New(v.Type().Elem())
			p.Elem().SetString(payload)
			v.Set(p)
		}
	}
}

// populateSecretStrings recursively populates every exported JSON-serialized
// string-bearing field on v (strings, named string types, *string, []string,
// *[]string, structs, *Struct, []Struct, []*Struct, and map[string]T keys/values)
// with token, avoiding infinite type recursion via the active ancestor set.
// It returns true if at least one string-bearing field or map key was populated.
func populateSecretStrings(v reflect.Value, token string, visiting map[reflect.Type]bool, depth int) bool {
	if depth > 12 || !v.IsValid() || !v.CanSet() {
		return false
	}
	t := v.Type()
	switch v.Kind() {
	case reflect.String:
		v.SetString(token)
		return true
	case reflect.Struct:
		if visiting[t] {
			return false
		}
		visiting[t] = true
		defer delete(visiting, t)
		populated := false
		for i := 0; i < v.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() || sf.Tag.Get("json") == "-" {
				continue
			}
			if populateSecretStrings(v.Field(i), token, visiting, depth+1) {
				populated = true
			}
		}
		return populated
	case reflect.Pointer:
		elemType := t.Elem()
		if visiting[elemType] {
			return false
		}
		p := reflect.New(elemType)
		if populateSecretStrings(p.Elem(), token, visiting, depth+1) {
			v.Set(p)
			return true
		}
		return false
	case reflect.Slice:
		elemType := t.Elem()
		if visiting[elemType] {
			return false
		}
		s := reflect.MakeSlice(t, 1, 1)
		if populateSecretStrings(s.Index(0), token, visiting, depth+1) {
			v.Set(s)
			return true
		}
		return false
	case reflect.Array:
		populated := false
		for i := 0; i < v.Len(); i++ {
			if populateSecretStrings(v.Index(i), token, visiting, depth+1) {
				populated = true
			}
		}
		return populated
	case reflect.Map:
		keyType := t.Key()
		valType := t.Elem()
		k := reflect.New(keyType).Elem()
		keyPopulated := false
		if keyType.Kind() == reflect.String {
			k.SetString("k/" + token)
			keyPopulated = true
		}
		val := reflect.New(valType).Elem()
		valPopulated := false
		if !visiting[valType] {
			valPopulated = populateSecretStrings(val, token, visiting, depth+1)
		}
		if keyPopulated || valPopulated {
			m := reflect.MakeMap(t)
			m.SetMapIndex(k, val)
			v.Set(m)
			return true
		}
		return false
	}
	return false
}

func isPlusOneExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isPlusOneExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return false
		}
		isOne := func(x ast.Expr) bool {
			bl, ok := x.(*ast.BasicLit)
			return ok && bl.Kind == token.INT && bl.Value == "1"
		}
		return isOne(e.Y) || isOne(e.X)
	default:
		return false
	}
}

// TestSecurityAndGitInvariantsContract enforces compile-time / AST security
// and git hygiene invariants across cmd/, internal/, and tools/ so regressions
// fail immediately in CI without relying on prose review checklists.
func TestSecurityAndGitInvariantsContract(t *testing.T) {
	t.Parallel()
	root := repoRootForContractTest(t)
	snap := loadRepoNonTestASTSnapshot(t, root)
	fset := snap.fset

	t.Run("NoPorcelainGitShowWithoutNoTextconv", func(t *testing.T) {
		t.Parallel()
		files := snap.filesInTopDirs("internal", "tools")
		if len(files) == 0 {
			t.Fatal("no Go source files found under internal/ and tools/")
		}
		for _, file := range files {
			parsed := file.parsed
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

	// AST-01: Subprocess stderr must never be interpolated into error builders
	// without FormatGitErrDetail, SanitizeSubprocessErrorText, SanitizeGitErrText,
	// or RedactSecretsInText.
	t.Run("NoUnredactedSubprocessStderr", func(t *testing.T) {
		t.Parallel()
		if len(snap.files) == 0 {
			t.Fatal("no Go source files found under cmd/, internal/, tools/")
		}
		// Group files by directory so we can verify package-local sanitizer wrappers.
		dirs, dirFiles := snap.filesByPkgDir()
		for _, dir := range dirs {
			group := dirFiles[dir]
			// Identify same-package wrappers whose bodies call one of the 4 canonical
			// sanitizers (e.g. wrapGitErr, wrapLsTreeError, compactErrorText).
			verifiedLocalWrappers := make(map[string]bool)
			for _, file := range group {
				for _, decl := range file.parsed.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv != nil || fn.Body == nil {
						continue
					}
					callsCanonical := false
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						if callsCanonical {
							return false
						}
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						var name string
						switch x := call.Fun.(type) {
						case *ast.Ident:
							name = x.Name
						case *ast.SelectorExpr:
							name = x.Sel.Name
						}
						if isSubprocessStderrSanitizer(name, nil) {
							callsCanonical = true
							return false
						}
						return true
					})
					if callsCanonical {
						verifiedLocalWrappers[fn.Name.Name] = true
					}
				}
			}

			for _, file := range group {
				for _, decl := range file.parsed.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil {
						continue
					}
					// Skip the sanitizer implementations themselves.
					if isSubprocessStderrSanitizer(fn.Name.Name, nil) {
						continue
					}
					tainted := make(map[string]bool)
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						switch stmt := n.(type) {
						case *ast.AssignStmt:
							if stmt.Tok == token.DEFINE || stmt.Tok == token.ASSIGN {
								for i, lhs := range stmt.Lhs {
									id, ok := lhs.(*ast.Ident)
									if !ok || i >= len(stmt.Rhs) {
										continue
									}
									rhs := stmt.Rhs[i]
									if exprHasUnredactedStderr(rhs, tainted, verifiedLocalWrappers) {
										tainted[id.Name] = true
									} else if exprIsWrappedByStderrSanitizer(rhs, verifiedLocalWrappers) {
										delete(tainted, id.Name)
									}
								}
							}
						case *ast.CallExpr:
							builderName, ok := isErrorBuilderCall(stmt)
							if !ok {
								return true
							}
							// Verified local wrappers like wrapGitErr/wrapLsTreeError sanitize
							// their stderr parameter internally.
							if verifiedLocalWrappers[builderName] {
								return false
							}
							for argIdx, arg := range stmt.Args {
								if exprHasUnredactedStderr(arg, tainted, verifiedLocalWrappers) {
									pos := fset.Position(stmt.Pos())
									t.Errorf(
										"%s:%d: %s arg #%d passes unredacted subprocess stderr; wrap with FormatGitErrDetail, SanitizeSubprocessErrorText, SanitizeGitErrText, or RedactSecretsInText",
										relSlashPath(root, pos.Filename),
										pos.Line,
										builderName,
										argIdx+1,
									)
								}
							}
						}
						return true
					})
				}
			}
		}
	})

	// AST-02a: Ban json.Marshal / json.MarshalIndent in internal/ and tools/,
	// and require SetEscapeHTML(false) on every json.NewEncoder call.
	t.Run("NoRawJSONMarshalOrEscapingEncoder", func(t *testing.T) {
		t.Parallel()
		files := snap.filesInTopDirs("internal", "tools")
		if len(files) == 0 {
			t.Fatal("no Go source files found under internal/ and tools/")
		}
		for _, file := range files {
			parsed := file.parsed
			imports := file.imports
			jsonAliases := make(map[string]bool)
			for alias, pathVal := range imports {
				if pathVal == "encoding/json" {
					jsonAliases[alias] = true
				}
			}
			if len(jsonAliases) == 0 {
				continue
			}

			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				var encoderCalls []*ast.CallExpr
				hasSetEscapeHTMLFalse := false

				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if pkgID, isIdent := sel.X.(*ast.Ident); isIdent && jsonAliases[pkgID.Name] {
						switch sel.Sel.Name {
						case "Marshal", "MarshalIndent":
							pos := fset.Position(call.Pos())
							t.Errorf(
								"%s:%d: raw %s.%s call is forbidden in internal/ and tools/; use prescreens.MarshalJSONNoEscape or json.NewEncoder with SetEscapeHTML(false)",
								relSlashPath(root, pos.Filename),
								pos.Line,
								pkgID.Name,
								sel.Sel.Name,
							)
						case "NewEncoder":
							encoderCalls = append(encoderCalls, call)
						}
					}
					if sel.Sel.Name == "SetEscapeHTML" && len(call.Args) == 1 {
						if id, ok := call.Args[0].(*ast.Ident); ok && id.Name == "false" {
							hasSetEscapeHTMLFalse = true
						}
					}
					return true
				})

				if len(encoderCalls) > 0 && !hasSetEscapeHTMLFalse {
					pos := fset.Position(encoderCalls[0].Pos())
					t.Errorf(
						"%s:%d: json.NewEncoder in %s does not call SetEscapeHTML(false)",
						relSlashPath(root, pos.Filename),
						pos.Line,
						fn.Name.Name,
					)
				}
			}
		}
	})

	// AST-02b: Reflection/table contract test marshaling zero-value and
	// `<script>&>`-populated instances of every exported JSON *Report, *Payload,
	// *Result, and MarshalJSON struct across internal/.
	t.Run("AllJSONReportStructsEmitNonNilArraysAndNoHTMLEscape", func(t *testing.T) {
		t.Parallel()
		type jsonContractCase struct {
			name string
			zero any
		}
		cases := []jsonContractCase{
			// checkbar
			{"checkbar.FigureViolation", checkbar.FigureViolation{}},
			{"checkbar.SpecialistGeneratedAtViolation", checkbar.SpecialistGeneratedAtViolation{}},
			{"checkbar.RepoSpecialistFreshnessViolation", checkbar.RepoSpecialistFreshnessViolation{}},
			{"checkbar.RatchetNoGrowthViolation", checkbar.RatchetNoGrowthViolation{}},
			{"checkbar.CheckBarReport", checkbar.CheckBarReport{}},
			// checks
			{"checks.CheckResult", checks.CheckResult{}},
			// config
			{"config.ConfigDict", config.ConfigDict{}},
			// detect
			{"detect.ExistingRuleFile", detect.ExistingRuleFile{}},
			{"detect.Report", detect.Report{}},
			{"detect.JSONPayload", detect.JSONPayload{}},
			// doctor
			{"doctor.DoctorReport", doctor.DoctorReport{}},
			{"doctor.DoctorJSONPayload", doctor.DoctorJSONPayload{}},
			// findings
			{"findings.FindingItem", findings.FindingItem{}},
			{"findings.NonConvergenceWarning", findings.NonConvergenceWarning{}},
			{"findings.FindingsListResult", findings.FindingsListResult{}},
			{"findings.FindingsActionResult", findings.FindingsActionResult{}},
			{"findings.HygieneReport", findings.HygieneReport{}},
			// hooks
			{"hooks.GitHookOptions", hooks.GitHookOptions{}},
			{"hooks.HookInstallResult", hooks.HookInstallResult{}},
			{"hooks.HookStatusEntry", hooks.HookStatusEntry{}},
			{"hooks.HookStatusResult", hooks.HookStatusResult{}},
			{"hooks.HookRunResult", hooks.HookRunResult{}},
			{"hooks.GuardOptions", hooks.GuardOptions{}},
			{"hooks.GuardInput", hooks.GuardInput{}},
			{"hooks.ClaudeHookSpecificOutput", hooks.ClaudeHookSpecificOutput{}},
			{"hooks.GuardDecision", hooks.GuardDecision{}},
			{"hooks.CompactReminderOptions", hooks.CompactReminderOptions{}},
			{"hooks.CompactArchitectSpec", hooks.CompactArchitectSpec{}},
			{"hooks.CompactReminderResult", hooks.CompactReminderResult{}},
			{"hooks.HarnessHookOptions", hooks.HarnessHookOptions{}},
			{"hooks.HarnessHookResult", hooks.HarnessHookResult{}},
			{"hooks.HarnessHookCapability", hooks.HarnessHookCapability{}},
			{"hooks.HarnessHookListResult", hooks.HarnessHookListResult{}},
			// installer
			{"installer.InstallAction", installer.InstallAction{}},
			{"installer.SyncAction", installer.SyncAction{}},
			{"installer.FileSyncResult", installer.FileSyncResult{}},
			{"installer.CanonicalRuleViolation", installer.CanonicalRuleViolation{}},
			{"installer.CanonicalRulesResult", installer.CanonicalRulesResult{}},
			// nits
			{"nits.NitListItem", nits.NitListItem{}},
			{"nits.CategoryCount", nits.CategoryCount{}},
			{"nits.NitsListResult", nits.NitsListResult{}},
			{"nits.NitsFile", nits.NitsFile{}},
			{"nits.NitCounts", nits.NitCounts{}},
			{"nits.AddNitResult", nits.AddNitResult{}},
			{"nits.ArchiveResult", nits.ArchiveResult{}},
			{"nits.MalformedNitRow", nits.MalformedNitRow{}},
			{"nits.NitDuplicateGroup", nits.NitDuplicateGroup{}},
			{"nits.NitUnknownRow", nits.NitUnknownRow{}},
			{"nits.NitsScanResult", nits.NitsScanResult{}},
			{"nits.NitLintIssue", nits.NitLintIssue{}},
			{"nits.LintResult", nits.LintResult{}},
			{"nits.ResolveResult", nits.ResolveResult{}},
			// prescreens
			{"prescreens.PrescreenFinding", prescreens.PrescreenFinding{}},
			{"prescreens.PrescreenReport", prescreens.PrescreenReport{}},
			{"prescreens.CloneOccurrence", prescreens.CloneOccurrence{}},
			{"prescreens.CloneCluster", prescreens.CloneCluster{}},
			// scaffoldci
			{"scaffoldci.Action", scaffoldci.Action{}},
			{"scaffoldci.Report", scaffoldci.Report{}},
			// simplify
			{"simplify.ComplexityHotspot", simplify.ComplexityHotspot{}},
			{"simplify.UnusedHelperCandidate", simplify.UnusedHelperCandidate{}},
			{"simplify.RedundancyPattern", simplify.RedundancyPattern{}},
			{"simplify.SimplifyReport", simplify.SimplifyReport{}},
			// skills
			{"skills.DiscoveredSkill", skills.DiscoveredSkill{}},
			{"skills.TailoredSkillBinding", skills.TailoredSkillBinding{}},
			{"skills.TailorRequiredDomain", skills.TailorRequiredDomain{}},
			{"skills.SkillMatchJSON", skills.SkillMatchJSON{}},
			{"skills.DomainSkillMatchJSON", skills.DomainSkillMatchJSON{}},
			{"skills.DiffSkillRoutingJSON", skills.DiffSkillRoutingJSON{}},
			{"skills.ListJSONPayload", skills.ListJSONPayload{}},
			{"skills.MatchJSONPayload", skills.MatchJSONPayload{}},
			{"skills.DiffMatchJSONPayload", skills.DiffMatchJSONPayload{}},
			{"skills.SecurityTrigger", skills.SecurityTrigger{}},
			{"skills.PerformanceTrigger", skills.PerformanceTrigger{}},
			{"skills.VerifierTrigger", skills.VerifierTrigger{}},
			{"skills.ReleaseTrigger", skills.ReleaseTrigger{}},
			{"skills.VerifierSurfaceEvaluation", skills.VerifierSurfaceEvaluation{}},
			{"skills.ReleaseSurfaceEvaluation", skills.ReleaseSurfaceEvaluation{}},
			{"skills.AuditSurfaceEvaluation", skills.AuditSurfaceEvaluation{}},
			{"skills.DomainBlueprint", skills.DomainBlueprint{}},
			{"skills.CoordinatorRecommendation", skills.CoordinatorRecommendation{}},
			{"skills.SwarmPreset", skills.SwarmPreset{}},
			{"skills.BlueprintStatusEntry", skills.BlueprintStatusEntry{}},
			{"skills.BlueprintsListResult", skills.BlueprintsListResult{}},
			{"skills.PresetMatchResult", skills.PresetMatchResult{}},
			{"skills.TailorFingerprint", skills.TailorFingerprint{}},
			{"skills.ManifestSummary", skills.ManifestSummary{}},
			{"skills.RepoPolicyCues", skills.RepoPolicyCues{}},
			{"skills.RepoContextPacket", skills.RepoContextPacket{}},
			{"skills.SyncMetadataResult", skills.SyncMetadataResult{}},
			{"skills.BatchValidationEntry", skills.BatchValidationEntry{}},
			{"skills.BatchValidationReport", skills.BatchValidationReport{}},
			{"skills.TailoredSkillMeta", skills.TailoredSkillMeta{}},
			{"skills.TailoredSkillRecord", skills.TailoredSkillRecord{}},
			{"skills.TailoredSkillValidationRecord", skills.TailoredSkillValidationRecord{}},
			{"skills.TailorCacheCleanResult", skills.TailorCacheCleanResult{}},
			{"skills.PromoteAction", skills.PromoteAction{}},
			{"skills.PromoteTailoredResult", skills.PromoteTailoredResult{}},
			{"skills.ValidationIssue", skills.ValidationIssue{}},
			{"skills.TailoredValidationResult", skills.TailoredValidationResult{}},
			// sweepprep
			{"sweepprep.ArchitectSpecSummary", sweepprep.ArchitectSpecSummary{}},
			{"sweepprep.TestRunResult", sweepprep.TestRunResult{}},
			{"sweepprep.SweepPrepJSONPayload", sweepprep.SweepPrepJSONPayload{}},
			{"sweepprep.BaselineSweepJSONPayload", sweepprep.BaselineSweepJSONPayload{}},
			// sweepreceipt
			{"sweepreceipt.PassStamp", sweepreceipt.PassStamp{}},
			{"sweepreceipt.SweepReceipt", sweepreceipt.SweepReceipt{}},
			{"sweepreceipt.StampOptions", sweepreceipt.StampOptions{}},
			{"sweepreceipt.StampResult", sweepreceipt.StampResult{}},
			{"sweepreceipt.VerifyOptions", sweepreceipt.VerifyOptions{}},
			{"sweepreceipt.VerifyResult", sweepreceipt.VerifyResult{}},
			{"sweepreceipt.FreezeState", sweepreceipt.FreezeState{}},
			{"sweepreceipt.FreezeOptions", sweepreceipt.FreezeOptions{}},
			{"sweepreceipt.FreezeResult", sweepreceipt.FreezeResult{}},
			{"sweepreceipt.AllowOnceToken", sweepreceipt.AllowOnceToken{}},
			{"sweepreceipt.AllowOnceOptions", sweepreceipt.AllowOnceOptions{}},
			{"sweepreceipt.AllowOnceResult", sweepreceipt.AllowOnceResult{}},
			{"sweepreceipt.ObservedSpawnEntry", sweepreceipt.ObservedSpawnEntry{}},
			{"sweepreceipt.CoordinatorAckPending", sweepreceipt.CoordinatorAckPending{}},
			{"sweepreceipt.SpecRevisionEntry", sweepreceipt.SpecRevisionEntry{}},
			{"sweepreceipt.ArchitectSpecMetadata", sweepreceipt.ArchitectSpecMetadata{}},
			{"sweepreceipt.SpecValidationResult", sweepreceipt.SpecValidationResult{}},
			{"sweepreceipt.SaveSpecOptions", sweepreceipt.SaveSpecOptions{}},
			{"sweepreceipt.SaveSpecResult", sweepreceipt.SaveSpecResult{}},
			{"sweepreceipt.ShowSpecResult", sweepreceipt.ShowSpecResult{}},
			{"sweepreceipt.ClearSpecResult", sweepreceipt.ClearSpecResult{}},
			// testparity
			{"testparity.TestParityReport", testparity.TestParityReport{}},
			{"testparity.ScaffoldWriteResult", testparity.ScaffoldWriteResult{}},
		}

		// Cross-check via AST that every exported JSON-tagged *Report/*Payload/*Result
		// or MarshalJSON struct in the 15 internal packages is covered in cases.
		covered := make(map[string]bool, len(cases))
		for _, tc := range cases {
			covered[tc.name] = true
		}
		targetPkgs := []string{
			"checkbar", "config", "detect", "doctor",
			"findings", "hooks", "installer", "nits", "prescreens", "scaffoldci",
			"simplify", "skills", "sweepprep", "sweepreceipt", "testparity",
		}
		for _, pkgName := range targetPkgs {
			files := snap.filesInSubtrees("internal/" + pkgName)
			for _, file := range files {
				parsed := file.parsed
				for _, decl := range parsed.Decls {
					switch d := decl.(type) {
					case *ast.GenDecl:
						if d.Tok != token.TYPE {
							continue
						}
						for _, spec := range d.Specs {
							ts, ok := spec.(*ast.TypeSpec)
							if !ok || !ast.IsExported(ts.Name.Name) {
								continue
							}
							st, ok := ts.Type.(*ast.StructType)
							if !ok || st.Fields == nil {
								continue
							}
							name := ts.Name.Name
							if !strings.HasSuffix(name, "Report") &&
								!strings.HasSuffix(name, "Payload") &&
								!strings.HasSuffix(name, "Result") {
								continue
							}
							hasJSONTag := false
							for _, field := range st.Fields.List {
								if field.Tag != nil && strings.Contains(field.Tag.Value, `json:"`) {
									hasJSONTag = true
									break
								}
							}
							if !hasJSONTag {
								continue
							}
							key := pkgName + "." + name
							if !covered[key] {
								pos := fset.Position(ts.Pos())
								t.Errorf("%s:%d: exported JSON struct %s is missing from AllJSONReportStructsEmitNonNilArraysAndNoHTMLEscape contract table", relSlashPath(root, pos.Filename), pos.Line, key)
							}
						}
					case *ast.FuncDecl:
						if d.Recv == nil || len(d.Recv.List) == 0 || d.Name.Name != "MarshalJSON" {
							continue
						}
						recvType := d.Recv.List[0].Type
						if star, ok := recvType.(*ast.StarExpr); ok {
							recvType = star.X
						}
						if id, ok := recvType.(*ast.Ident); ok && ast.IsExported(id.Name) {
							key := pkgName + "." + id.Name
							if !covered[key] {
								pos := fset.Position(d.Pos())
								t.Errorf("%s:%d: exported MarshalJSON struct %s is missing from AllJSONReportStructsEmitNonNilArraysAndNoHTMLEscape contract table", relSlashPath(root, pos.Filename), pos.Line, key)
							}
						}
					}
				}
			}
		}

		const htmlPayload = "<script>&>"
		// Realistic non-placeholder GitHub token (36 mixed alnum chars after ghp_).
		const secretToken = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		if strings.Contains(prescreens.RedactSecretsInText(secretToken), secretToken) {
			t.Fatalf("contract test bug: secretToken must be redacted by prescreens.RedactSecretsInText")
		}
		// Only checks.CheckResult is allowlisted from implementing json.Marshaler
		// directly because prescreens imports checks (import cycle); all parent
		// report structs redact []checks.CheckResult via prescreens.RedactCheckResults.
		secretRedactionCycleAllowlist := map[string]bool{
			"checks.CheckResult": true,
		}
		secretChecked := 0
		for _, tc := range cases {
			tc := tc
			// 1. Zero-value marshaling via direct json.Marshal (which invokes MarshalJSON
			// when present) must not emit null for non-pointer slice fields without omitempty.
			rawZero, err := json.Marshal(tc.zero)
			if err != nil {
				t.Errorf("%s: json.Marshal(zero) failed: %v", tc.name, err)
				continue
			}
			var decoded map[string]any
			if err := json.Unmarshal(rawZero, &decoded); err != nil {
				t.Errorf("%s: json.Unmarshal(zero) failed: %v (raw=%s)", tc.name, err, string(rawZero))
				continue
			}
			sliceFields := collectNonPointerSliceJSONFields(reflect.TypeOf(tc.zero))
			for _, fieldName := range sliceFields {
				val, exists := decoded[fieldName]
				if !exists {
					continue
				}
				if val == nil {
					t.Errorf("%s: zero-value JSON marshaling emitted null for non-pointer slice field %q (raw=%s)", tc.name, fieldName, string(rawZero))
				}
			}

			// 2. Populated `<script>&>` marshaling must emit zero HTML-escaped sequences
			// (\u003c, \u003e, \u0026) via MarshalJSON / non-escaping encoder.
			ptr := reflect.New(reflect.TypeOf(tc.zero))
			populateHTMLSensitiveStrings(ptr.Elem(), htmlPayload, 0)
			populated := ptr.Elem().Interface()

			var rawPop []byte
			if m, isMarshaler := populated.(json.Marshaler); isMarshaler {
				// Call MarshalJSON directly so Go's json.Marshal wrapper does not
				// re-compact with escapeHTML=true over MarshalJSON's output.
				rawPop, err = m.MarshalJSON()
			} else {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				err = enc.Encode(populated)
				rawPop = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
			}
			if err != nil {
				t.Errorf("%s: marshal(populated) failed: %v", tc.name, err)
				continue
			}
			out := string(rawPop)
			for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
				if strings.Contains(out, esc) {
					t.Errorf("%s: marshaling `<script>&>` HTML-escaped output (%s found in %s); ensure MarshalJSON uses SetEscapeHTML(false)", tc.name, esc, out)
					break
				}
			}

			// 3. Blanket reflection secret-injection check: every string-bearing
			// report/payload/result struct (except cycle-allowlisted checks.CheckResult)
			// must implement json.Marshaler and emit zero occurrences of the raw token.
			secPtr := reflect.New(reflect.TypeOf(tc.zero))
			hasStrings := populateSecretStrings(secPtr.Elem(), secretToken, map[reflect.Type]bool{}, 0)
			if !hasStrings || secretRedactionCycleAllowlist[tc.name] {
				continue
			}
			secretChecked++
			secVal := secPtr.Elem().Interface()
			marshaler, isMarshaler := secVal.(json.Marshaler)
			if !isMarshaler {
				t.Errorf("%s: string-bearing JSON struct must implement json.Marshaler with defense-in-depth secret redaction", tc.name)
				continue
			}
			rawSec, err := marshaler.MarshalJSON()
			if err != nil {
				t.Errorf("%s: MarshalJSON(secret-populated) failed: %v", tc.name, err)
				continue
			}
			if !json.Valid(rawSec) {
				t.Errorf("%s: MarshalJSON(secret-populated) emitted invalid JSON: %s", tc.name, string(rawSec))
				continue
			}
			secOut := string(rawSec)
			if strings.Contains(secOut, secretToken) {
				t.Errorf("%s: MarshalJSON(secret-populated) leaked raw secret token: %s", tc.name, secOut)
			}
			if !strings.Contains(secOut, "REDACTED") {
				t.Errorf("%s: MarshalJSON(secret-populated) did not emit a redaction marker (expected populated string field to be redacted): %s", tc.name, secOut)
			}
		}
		if secretChecked == 0 {
			t.Fatal("expected blanket reflection secret-injection check to exercise string-bearing structs")
		}
	})

	// AST-03a: Broadened NoUnredactedPercentQInDiagnostics across ALL internal/ packages.
	t.Run("NoUnredactedPercentQInDiagnostics", func(t *testing.T) {
		t.Parallel()
		// Minimal explicit allowlist ONLY for proven non-secret constants/enums/delimiters
		// in low-level packages below prescreens.
		allowedSafePercentQ := map[string]bool{
			"internal/fsutil/safe_out.go:WriteFileSafelyForRepo":               true, // lastSeg is proven "." or ".."
			"internal/testparsers/doc_readers.go:StripCommentsPreservingLines": true, // internal comment_style enum
			"internal/testparsers/doc_readers.go:CheckFileForDocReaders":       true, // internal language enum
			"internal/testparsers/doc_readers.go:MakeLexerDocReaderChecker":    true, // internal language enum
			"internal/testparsers/registry.go:makeLexerDocReaderSourceChecker": true, // internal language enum
			"internal/testparsers/terraform.go:tfDiscoverJSON":                 true, // single json.Delim rune
		}

		files := snap.filesInTopDirs("internal")
		if len(files) == 0 {
			t.Fatal("no Go source files found under internal/")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnKey := relFile + ":" + fn.Name.Name
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) < 1 {
						return true
					}
					fnLabel, fmtIdx, matched := extractFormatCall(call)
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
							if allowedSafePercentQ[fnKey] {
								continue
							}
							pos := fset.Position(call.Pos())
							t.Errorf(
								"%s:%d (%s): %s with %%q uses unredacted argument #%d; wrap with Redact*/Sanitize* (or Truncate*/PythonReprString of a redacted arg) or use a safe*/redacted*/sanitized* identifier",
								relFile,
								pos.Line,
								fn.Name.Name,
								fnLabel,
								idx+1,
							)
						}
					}
					return true
				})
			}
		}
	})

	// AST-03b: Broadened ExportedConfigGatesEnforceModeExcluded across
	// checkbar, sweepprep, sweepreceipt, skills, findings, nits, doctor, simplify.
	t.Run("ExportedConfigGatesEnforceModeExcluded", func(t *testing.T) {
		t.Parallel()
		pkgSubtrees := []string{
			"internal/checkbar",
			"internal/sweepprep",
			"internal/sweepreceipt",
			"internal/skills",
			"internal/findings",
			"internal/nits",
			"internal/doctor",
			"internal/simplify",
		}
		prefixes := []string{
			"Check", "Run", "Prepare", "Sync", "Validate", "Inspect",
			"Record", "Drop", "Complete", "Archive", "List", "Add",
			"Promote", "Prune", "Clear", "Render", "Analyze", "Match",
			"Stamp", "Verify", "Compute", "Discover",
		}
		hasGatePrefix := func(name string) bool {
			for _, p := range prefixes {
				if strings.HasPrefix(name, p) {
					return true
				}
			}
			return false
		}

		checkedFuncs := 0
		for _, subtree := range pkgSubtrees {
			files := snap.filesInSubtrees(subtree)
			configStructs := collectConfigStructTypes(files)
			funcBodies := make(map[string]*ast.BlockStmt)
			var exportedGates []*ast.FuncDecl

			for _, file := range files {
				for _, decl := range file.parsed.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv != nil || fn.Body == nil {
						continue
					}
					funcBodies[fn.Name.Name] = fn.Body
				}
			}

			for _, file := range files {
				for _, decl := range file.parsed.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv != nil || fn.Body == nil {
						continue
					}
					if !ast.IsExported(fn.Name.Name) || !hasGatePrefix(fn.Name.Name) {
						continue
					}
					if hasConfigPtrParam(fn.Type.Params) ||
						hasConfigStructParam(fn.Type.Params, configStructs) ||
						bodyCallsConfigLoader(fn.Body, funcBodies, map[string]bool{fn.Name.Name: true}) {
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
						if id, ok := x.Fun.(*ast.Ident); ok {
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
					rel := relSlashPath(root, pos.Filename)
					t.Errorf(
						"%s:%d: exported config gate %s does not enforce config.ModeExcluded (zero-footprint exclusion contract)",
						rel,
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

	// AST-04: Broadened POSIX Backslash Preservation across checkbar,
	// simplify, sweepprep, sweepreceipt, and skills.
	t.Run("NoUnconditionalBackslashReplaceInPathMatchers", func(t *testing.T) {
		t.Parallel()
		// Explicitly allowlisted config-normalization helpers ONLY (never git/FS path matchers).
		allowedNormalizers := map[string]bool{
			"internal/checkbar/checkbar.go:normalizeRepoRelDir":    true,
			"internal/checkbar/checkbar.go:normalizeProtectedPath": true,
			"internal/skills/tailor_store.go:loadPromotionSource":  true,
		}
		files := snap.filesInSubtrees(
			"internal/checkbar",
			"internal/simplify",
			"internal/sweepprep",
			"internal/sweepreceipt",
			"internal/skills",
		)
		if len(files) == 0 {
			t.Fatal("no Go source files found under checkbar/simplify/sweepprep/sweepreceipt/skills")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if allowedNormalizers[relFile+":"+fn.Name.Name] {
					continue
				}
				var walk func(n ast.Node, inWindowsGuard bool)
				walk = func(n ast.Node, inWindowsGuard bool) {
					if n == nil {
						return
					}
					switch x := n.(type) {
					case *ast.IfStmt:
						walk(x.Init, inWindowsGuard)
						walk(x.Cond, inWindowsGuard)
						winGuard := inWindowsGuard || isWindowsOSGuard(x.Cond)
						walk(x.Body, winGuard)
						if x.Else != nil {
							walk(x.Else, inWindowsGuard)
						}
						return
					case *ast.CallExpr:
						if !inWindowsGuard {
							if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
								if pkgID, ok := sel.X.(*ast.Ident); ok && pkgID.Name == "strings" {
									switch sel.Sel.Name {
									case "ReplaceAll":
										if len(x.Args) == 3 {
											oldLit, oldOK := evalConstStringExpr(x.Args[1])
											newLit, newOK := evalConstStringExpr(x.Args[2])
											if oldOK && newOK && oldLit == `\` && newLit == "/" {
												pos := fset.Position(x.Pos())
												t.Errorf(
													"%s:%d: unconditional strings.ReplaceAll(..., \"\\\\\", \"/\") in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
													relFile,
													pos.Line,
													fn.Name.Name,
												)
											}
										}
									case "Replace":
										if len(x.Args) == 4 {
											oldLit, oldOK := evalConstStringExpr(x.Args[1])
											newLit, newOK := evalConstStringExpr(x.Args[2])
											if oldOK && newOK && oldLit == `\` && newLit == "/" {
												pos := fset.Position(x.Pos())
												t.Errorf(
													"%s:%d: unconditional strings.Replace(..., \"\\\\\", \"/\", ...) in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
													relFile,
													pos.Line,
													fn.Name.Name,
												)
											}
										}
									case "NewReplacer":
										for i := 0; i+1 < len(x.Args); i += 2 {
											oldLit, oldOK := evalConstStringExpr(x.Args[i])
											newLit, newOK := evalConstStringExpr(x.Args[i+1])
											if oldOK && newOK && oldLit == `\` && newLit == "/" {
												pos := fset.Position(x.Pos())
												t.Errorf(
													"%s:%d: unconditional strings.NewReplacer(\"\\\\\", \"/\") in %s is forbidden outside config-normalization functions (POSIX git paths may contain literal backslashes)",
													relFile,
													pos.Line,
													fn.Name.Name,
												)
												break
											}
										}
									}
								}
							}
						}
					}
					ast.Inspect(n, func(child ast.Node) bool {
						if child == nil || child == n {
							return true
						}
						walk(child, inWindowsGuard)
						return false
					})
				}
				walk(fn.Body, false)
			}
		}
	})

	// AST-05: Ban os.ReadFile, os.WriteFile, filepath.Walk, filepath.WalkDir,
	// unverified os.RemoveAll, and unbounded io.ReadAll.
	t.Run("NoUnsafeFilesystemOrUnboundedIO", func(t *testing.T) {
		t.Parallel()
		allowedRemoveAll := map[string]bool{
			"internal/installer/install_global.go:removePathNoFollow": true,
		}
		// Tiny allowlist for proven bounded prefix probes / helpers that enforce
		// maxBytes+1 dynamically when rejectOversize is enabled.
		allowedBoundedReadAll := map[string]bool{
			"internal/doctor/disk.go:readBoundedRegularFile": true, // sets limit = maxBytes+1 when rejectOversize
		}

		files := snap.files
		if len(files) == 0 {
			t.Fatal("no Go source files found under cmd/, internal/, tools/")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			inInternalOrTools := file.topDir == "internal" || file.topDir == "tools"
			imports := file.imports

			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnKey := relFile + ":" + fn.Name.Name
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					pkgID, isIdent := sel.X.(*ast.Ident)
					if !isIdent {
						return true
					}
					impPath := imports[pkgID.Name]
					pos := fset.Position(call.Pos())

					switch impPath {
					case "os":
						switch sel.Sel.Name {
						case "ReadFile", "WriteFile":
							t.Errorf(
								"%s:%d (%s): os.%s is forbidden in non-test code; use os.Root / fsutil bounded containment helpers",
								relFile, pos.Line, fn.Name.Name, sel.Sel.Name,
							)
						case "RemoveAll":
							if !allowedRemoveAll[fnKey] {
								t.Errorf(
									"%s:%d (%s): os.RemoveAll is forbidden outside explicitly allowlisted symlink-verified helpers",
									relFile, pos.Line, fn.Name.Name,
								)
							}
						}
					case "path/filepath":
						if sel.Sel.Name == "Walk" || sel.Sel.Name == "WalkDir" {
							t.Errorf(
								"%s:%d (%s): filepath.%s is forbidden in non-test code; use os.Root-confined directory traversal",
								relFile, pos.Line, fn.Name.Name, sel.Sel.Name,
							)
						}
					case "io":
						if inInternalOrTools && sel.Sel.Name == "ReadAll" && len(call.Args) == 1 {
							if allowedBoundedReadAll[fnKey] {
								return true
							}
							limCall, ok := call.Args[0].(*ast.CallExpr)
							validLimit := false
							if ok {
								if lsel, ok := limCall.Fun.(*ast.SelectorExpr); ok {
									if lid, ok := lsel.X.(*ast.Ident); ok &&
										imports[lid.Name] == "io" &&
										lsel.Sel.Name == "LimitReader" &&
										len(limCall.Args) == 2 &&
										isPlusOneExpr(limCall.Args[1]) {
										validLimit = true
									}
								}
							}
							if !validLimit {
								t.Errorf(
									"%s:%d (%s): io.ReadAll must wrap its reader in io.LimitReader(r, limit+1) to prevent unbounded memory reads and silent truncation",
									relFile, pos.Line, fn.Name.Name,
								)
							}
						}
					}
					return true
				})
			}
		}
	})

	// AST-06: Subprocess hardening invariants across cmd/, internal/, tools/.
	t.Run("SubprocessHardeningInvariants", func(t *testing.T) {
		t.Parallel()
		shellBins := map[string]bool{
			"sh": true, "bash": true, "zsh": true,
			"cmd": true, "cmd.exe": true,
			"powershell": true, "pwsh": true,
		}
		shellExecFlags := map[string]bool{
			"-c": true, "/c": true, "/C": true,
		}

		files := snap.files
		if len(files) == 0 {
			t.Fatal("no Go source files found under cmd/, internal/, tools/")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			inInternal := file.topDir == "internal"
			imports := file.imports

			// Pre-collect function bodies in file to allow verifying git runner
			// helpers that pass gitEnv from caller or build args in a helper.
			fileFuncBodies := make(map[string]*ast.BlockStmt)
			for _, decl := range parsed.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					fileFuncBodies[fn.Name.Name] = fn.Body
				}
			}

			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				var cmdCtxCalls []*ast.CallExpr
				hasWaitDelay := false
				hasConfigProcGroup := false
				hasProcTree := false
				hasFSMonitorFalse := false
				hasCleanGitEnv := false

				// Check function body and any directly assigned env/args.
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						if x.Sel.Name == "WaitDelay" {
							hasWaitDelay = true
						}
					case *ast.BasicLit:
						if lit, ok := evalConstStringExpr(x); ok && lit == "core.fsmonitor=false" {
							hasFSMonitorFalse = true
						}
					case *ast.CallExpr:
						switch cf := x.Fun.(type) {
						case *ast.Ident:
							switch cf.Name {
							case "ConfigureProcessGroup":
								hasConfigProcGroup = true
							case "AttachProcessTree", "RunCommandWithProcessTree":
								hasProcTree = true
							case "CleanGitEnv", "cleanGitEnv":
								hasCleanGitEnv = true
							}
						case *ast.SelectorExpr:
							switch cf.Sel.Name {
							case "ConfigureProcessGroup":
								hasConfigProcGroup = true
							case "AttachProcessTree", "RunCommandWithProcessTree":
								hasProcTree = true
							case "CleanGitEnv", "cleanGitEnv":
								hasCleanGitEnv = true
							}
							if pkgID, ok := cf.X.(*ast.Ident); ok && imports[pkgID.Name] == "os/exec" {
								pos := fset.Position(x.Pos())
								switch cf.Sel.Name {
								case "Command":
									t.Errorf(
										"%s:%d (%s): exec.Command is forbidden; use exec.CommandContext with timeout, WaitDelay, and process-group teardown",
										relFile, pos.Line, fn.Name.Name,
									)
								case "LookPath":
									t.Errorf(
										"%s:%d (%s): exec.LookPath is forbidden; use fsutil.ResolveSafeExecutable",
										relFile, pos.Line, fn.Name.Name,
									)
								case "CommandContext":
									cmdCtxCalls = append(cmdCtxCalls, x)
									// Check for shell invocation (sh/bash/zsh/cmd/powershell with -c or /c).
									if len(x.Args) >= 2 {
										if binLit, ok := evalConstStringExpr(x.Args[1]); ok && shellBins[strings.ToLower(binLit)] {
											for _, arg := range x.Args[2:] {
												for _, s := range extractConstStringsFromExpr(arg, nil) {
													if shellExecFlags[s] {
														t.Errorf(
															"%s:%d (%s): shell invocation %q with %q is forbidden",
															relFile, pos.Line, fn.Name.Name, binLit, s,
														)
													}
												}
											}
										}
									}
								}
							}
						}
					}
					return true
				})

				if !inInternal || len(cmdCtxCalls) == 0 {
					continue
				}
				pos := fset.Position(cmdCtxCalls[0].Pos())
				if !hasWaitDelay {
					t.Errorf("%s:%d (%s): exec.CommandContext site missing cmd.WaitDelay", relFile, pos.Line, fn.Name.Name)
				}
				if !hasConfigProcGroup {
					t.Errorf("%s:%d (%s): exec.CommandContext site missing fsutil.ConfigureProcessGroup(cmd)", relFile, pos.Line, fn.Name.Name)
				}
				if !hasProcTree {
					t.Errorf("%s:%d (%s): exec.CommandContext site missing AttachProcessTree or RunCommandWithProcessTree", relFile, pos.Line, fn.Name.Name)
				}

				// If any CommandContext call in this function runs git, enforce
				// -c core.fsmonitor=false and CleanGitEnv.
				runsGit := false
				for _, call := range cmdCtxCalls {
					if len(call.Args) >= 2 && isGitExeArg(call.Args[1]) {
						runsGit = true
						break
					}
				}
				// Also detect runners that conditionally dispatch "git" (e.g. nits/sync_github.go DefaultGhRunner).
				if !runsGit {
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						expr, ok := n.(ast.Expr)
						if !ok {
							return true
						}
						if lit, ok := evalConstStringExpr(expr); ok && lit == "git" {
							runsGit = true
							return false
						}
						return true
					})
				}
				if runsGit {
					if !hasFSMonitorFalse {
						t.Errorf("%s:%d (%s): git exec.CommandContext site missing `-c core.fsmonitor=false`", relFile, pos.Line, fn.Name.Name)
					}
					// CleanGitEnv may be invoked inside this function OR passed in via
					// a parameter named gitEnv whose caller in the same file calls CleanGitEnv.
					if !hasCleanGitEnv {
						// Check if fn receives a gitEnv param and its file calls CleanGitEnv.
						hasGitEnvParam := false
						if fn.Type.Params != nil {
							for _, p := range fn.Type.Params.List {
								for _, nm := range p.Names {
									if strings.Contains(strings.ToLower(nm.Name), "gitenv") {
										hasGitEnvParam = true
									}
								}
							}
						}
						if hasGitEnvParam {
							for _, body := range fileFuncBodies {
								ast.Inspect(body, func(n ast.Node) bool {
									if c, ok := n.(*ast.CallExpr); ok {
										switch cf := c.Fun.(type) {
										case *ast.Ident:
											if cf.Name == "CleanGitEnv" || cf.Name == "cleanGitEnv" {
												hasCleanGitEnv = true
											}
										case *ast.SelectorExpr:
											if cf.Sel.Name == "CleanGitEnv" || cf.Sel.Name == "cleanGitEnv" {
												hasCleanGitEnv = true
											}
										}
									}
									return !hasCleanGitEnv
								})
							}
						}
					}
					if !hasCleanGitEnv {
						t.Errorf("%s:%d (%s): git exec.CommandContext site missing CleanGitEnv()", relFile, pos.Line, fn.Name.Name)
					}
				}
			}
		}
	})

	// AST-07a: Ban regexp.{Compile,MustCompile,CompilePOSIX,MustCompilePOSIX}
	// inside runtime functions (only package-level var initializers, init(),
	// and explicitly allowlisted package-var table constructors may compile regexes).
	t.Run("NoRuntimeRegexpCompileInFunctions", func(t *testing.T) {
		t.Parallel()
		allowedPkgVarConstructors := map[string]bool{
			"internal/perfspecs/types.go:hr":              true,
			"internal/perfspecs/types.go:pr":              true,
			"internal/perfspecs/types.go:prExclude":       true,
			"internal/skills/audit_surfaces.go:secRule":   true,
			"internal/skills/audit_surfaces.go:secRuleCI": true,
		}
		compileFns := map[string]bool{
			"Compile":          true,
			"MustCompile":      true,
			"CompilePOSIX":     true,
			"MustCompilePOSIX": true,
		}
		files := snap.files
		if len(files) == 0 {
			t.Fatal("no Go source files found under cmd/, internal/, tools/")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			imports := file.imports
			regexpAliases := make(map[string]bool)
			for alias, pathVal := range imports {
				if pathVal == "regexp" {
					regexpAliases[alias] = true
				}
			}
			if len(regexpAliases) == 0 {
				continue
			}

			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if fn.Name.Name == "init" {
					continue
				}
				if allowedPkgVarConstructors[relFile+":"+fn.Name.Name] {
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
					if !ok || !regexpAliases[pkgID.Name] {
						return true
					}
					if compileFns[sel.Sel.Name] {
						pos := fset.Position(call.Pos())
						t.Errorf(
							"%s:%d (%s): runtime %s.%s inside function is forbidden; hoist compiled regex to a package-level var",
							relFile, pos.Line, fn.Name.Name, pkgID.Name, sel.Sel.Name,
						)
					}
					return true
				})
			}
		}
	})

	// AST-07b: Ban `defer *.Close()` nested directly inside a for/range loop
	// (not inside an inner func literal).
	t.Run("NoDeferCloseInsideLoops", func(t *testing.T) {
		t.Parallel()
		files := snap.files
		if len(files) == 0 {
			t.Fatal("no Go source files found under cmd/, internal/, tools/")
		}
		for _, file := range files {
			parsed := file.parsed
			relFile := file.relPath
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				var walk func(n ast.Node, loopDepth int)
				walk = func(n ast.Node, loopDepth int) {
					if n == nil {
						return
					}
					switch x := n.(type) {
					case *ast.FuncLit:
						// A closure has its own defer stack; reset loopDepth inside it.
						walk(x.Body, 0)
						return
					case *ast.ForStmt:
						walk(x.Init, loopDepth)
						walk(x.Cond, loopDepth)
						walk(x.Post, loopDepth)
						walk(x.Body, loopDepth+1)
						return
					case *ast.RangeStmt:
						walk(x.Key, loopDepth)
						walk(x.Value, loopDepth)
						walk(x.X, loopDepth)
						walk(x.Body, loopDepth+1)
						return
					case *ast.DeferStmt:
						if loopDepth > 0 && x.Call != nil {
							if sel, ok := x.Call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
								pos := fset.Position(x.Pos())
								t.Errorf(
									"%s:%d (%s): defer *.Close() inside loop leaks file descriptors until function return; close explicitly per iteration or extract an inner helper/closure",
									relFile, pos.Line, fn.Name.Name,
								)
							}
						}
					}
					ast.Inspect(n, func(child ast.Node) bool {
						if child == nil || child == n {
							return true
						}
						walk(child, loopDepth)
						return false
					})
				}
				walk(fn.Body, 0)
			}
		}
	})

	t.Run("TightenedASTHelpersSelfCheck", func(t *testing.T) {
		t.Parallel()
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

	t.Run("HooksGuardStewardkitFlagParity", func(t *testing.T) {
		t.Parallel()
		rootCmd := cli.NewApp(&bytes.Buffer{}, &bytes.Buffer{}).NewRootCommand()
		guardValueFlags := hooks.GuardStewardkitValueFlagsForTest()
		guardMultiFlags := hooks.GuardStewardkitMultiValueFlagsForTest()
		guardDryRunCmds := hooks.GuardStewardkitDryRunSubcommandsForTest()

		// (a) Walk the entire Cobra tree recursively: every non-bool flag (--name and
		// non-empty -shorthand) must be tracked in hooks guard's stewardkitValueFlags.
		cobraValueFlags := make(map[string]string) // flag token -> example command path
		cobraDryRunCmds := make(map[string]bool)
		var walkCmd func(cmd *cobra.Command, prefix string)
		walkCmd = func(cmd *cobra.Command, prefix string) {
			cmdPath := prefix
			if cmd != rootCmd {
				if cmdPath == "" {
					cmdPath = cmd.Name()
				} else {
					cmdPath = cmdPath + " " + cmd.Name()
				}
			}
			collectFlagSet := func(fs *pflag.FlagSet) {
				if fs == nil {
					return
				}
				fs.VisitAll(func(f *pflag.Flag) {
					if f.Name == "dry-run" && cmdPath != "" {
						cobraDryRunCmds[cmdPath] = true
					}
					if f.Value == nil || f.Value.Type() == "bool" || f.NoOptDefVal != "" {
						return
					}
					longTok := "--" + strings.ToLower(f.Name)
					if _, exists := cobraValueFlags[longTok]; !exists {
						cobraValueFlags[longTok] = cmdPath
					}
					if f.Shorthand != "" {
						shortTok := "-" + f.Shorthand
						if _, exists := cobraValueFlags[shortTok]; !exists {
							cobraValueFlags[shortTok] = cmdPath
						}
					}
				})
			}
			collectFlagSet(cmd.Flags())
			collectFlagSet(cmd.PersistentFlags())
			for _, sub := range cmd.Commands() {
				if sub.Name() == "help" || sub.Name() == "completion" {
					continue
				}
				walkCmd(sub, cmdPath)
			}
		}
		walkCmd(rootCmd, "")

		var missingFlags []string
		for tok, where := range cobraValueFlags {
			if !guardValueFlags[tok] {
				missingFlags = append(missingFlags, fmt.Sprintf("%s (on %q)", tok, where))
			}
		}
		sort.Strings(missingFlags)
		if len(missingFlags) > 0 {
			t.Errorf("hooks guard stewardkitValueFlags missing %d Cobra non-bool flag(s): %s", len(missingFlags), strings.Join(missingFlags, ", "))
		}

		allowlistedExtraValueFlags := map[string]bool{
			"-C":            true,
			"--min-free-gb": true,
		}
		var staleFlags []string
		for tok := range guardValueFlags {
			if _, ok := cobraValueFlags[tok]; !ok && !allowlistedExtraValueFlags[tok] {
				staleFlags = append(staleFlags, tok)
			}
		}
		sort.Strings(staleFlags)
		if len(staleFlags) > 0 {
			t.Errorf("hooks guard stewardkitValueFlags contains %d stale non-Cobra flag(s): %s", len(staleFlags), strings.Join(staleFlags, ", "))
		}

		// (b) Extract multiValueFlagsBySubcommand from internal/cli/root.go AST and assert 1:1 parity.
		cliMultiFlags := make(map[string]map[string]bool)
		for _, f := range snap.filesInTopDirs("internal") {
			if f.relPath != "internal/cli/root.go" {
				continue
			}
			for _, decl := range f.parsed.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Names) == 0 || vs.Names[0].Name != "multiValueFlagsBySubcommand" || len(vs.Values) == 0 {
						continue
					}
					cl, ok := vs.Values[0].(*ast.CompositeLit)
					if !ok {
						t.Fatalf("multiValueFlagsBySubcommand is not a composite literal")
					}
					for _, elt := range cl.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						subKey, ok := evalConstStringExpr(kv.Key)
						if !ok {
							continue
						}
						innerLit, ok := kv.Value.(*ast.CompositeLit)
						if !ok {
							continue
						}
						innerMap := make(map[string]bool)
						for _, innerElt := range innerLit.Elts {
							ikv, ok := innerElt.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							flagKey, ok := evalConstStringExpr(ikv.Key)
							if ok {
								innerMap[flagKey] = true
							}
						}
						cliMultiFlags[subKey] = innerMap
					}
				}
			}
		}
		if len(cliMultiFlags) == 0 {
			t.Fatalf("failed to parse multiValueFlagsBySubcommand from internal/cli/root.go")
		}
		if !reflect.DeepEqual(cliMultiFlags, guardMultiFlags) {
			t.Errorf("hooks guard stewardkitMultiValueFlags (%v) != internal/cli/root.go multiValueFlagsBySubcommand (%v)", guardMultiFlags, cliMultiFlags)
		}

		// (c) Every subcommand in guardDryRunCmds must actually register --dry-run in Cobra.
		var bogusDryRun []string
		for cmdPath := range guardDryRunCmds {
			if !cobraDryRunCmds[cmdPath] {
				bogusDryRun = append(bogusDryRun, cmdPath)
			}
		}
		sort.Strings(bogusDryRun)
		if len(bogusDryRun) > 0 {
			t.Errorf("hooks guard stewardkitDryRunSubcommands lists subcommand(s) that do NOT register --dry-run in Cobra: %s", strings.Join(bogusDryRun, ", "))
		}
	})

	// AST-08: Layer 3 architectural ratchet enforcing the locked internal/ package
	// allowlist and banning newly introduced custom lexer/tokenizer/scanner/parser
	// types across cmd/, internal/, and tools/ (AGENTS.md & docs/intent.md 1.30).
	t.Run("ArchitecturalRatchetInvariants", func(t *testing.T) {
		t.Parallel()

		// (a) Locked immediate internal/ package allowlist (exact 28 packages).
		wantInternalPkgs := []string{
			"checkbar",
			"checks",
			"cli",
			"config",
			"detect",
			"doctor",
			"findings",
			"fsutil",
			"gitutil",
			"harnesses",
			"hooks",
			"installer",
			"markers",
			"mdutil",
			"nits",
			"perfspecs",
			"prescreens",
			"scaffoldci",
			"simplify",
			"skills",
			"sweepprep",
			"sweepreceipt",
			"templates",
			"testparity",
			"testparsers",
			"testutil",
			"timeutil",
			"version",
		}
		gotPkgSet := make(map[string]bool)
		for _, file := range snap.filesInTopDirs("internal") {
			relPkg := strings.TrimPrefix(file.pkgDir, "internal/")
			if relPkg == "" || relPkg == "internal" {
				t.Errorf("%s: unexpected non-test Go file directly under internal/ root", file.relPath)
				continue
			}
			gotPkgSet[relPkg] = true
		}
		gotInternalPkgs := make([]string, 0, len(gotPkgSet))
		for pkg := range gotPkgSet {
			gotInternalPkgs = append(gotInternalPkgs, pkg)
		}
		sort.Strings(gotInternalPkgs)
		if !reflect.DeepEqual(gotInternalPkgs, wantInternalPkgs) {
			t.Errorf("internal/ non-test package set drifted from locked architectural allowlist:\n got: %v\nwant: %v", gotInternalPkgs, wantInternalPkgs)
		}

		// (b) Ban any newly introduced custom lexer/tokenizer/scanner/parser type
		// across cmd/, internal/, and tools/ outside the exact legacy allowlist.
		bannedSubstrings := []string{"lexer", "tokenizer", "scanner", "parser"}
		allowedLegacyTypes := map[string]bool{
			"internal/mdutil/mdutil.go:linearCodeSpanParser": true,
			"internal/mdutil/mdutil.go:rawLineBlockParser":   true,
			"internal/testparsers/cfamily.go:LexerConfig":    true,
			"internal/testparsers/cfamily.go:cfLexerState":   true,
			"internal/testparsers/python.go:pyParserState":   true,
		}
		seenAllowed := make(map[string]bool, len(allowedLegacyTypes))
		for _, file := range snap.files {
			ast.Inspect(file.parsed, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok || ts.Name == nil {
					return true
				}
				lowerName := strings.ToLower(ts.Name.Name)
				matched := false
				for _, sub := range bannedSubstrings {
					if strings.Contains(lowerName, sub) {
						matched = true
						break
					}
				}
				if !matched {
					return true
				}
				key := file.relPath + ":" + ts.Name.Name
				if allowedLegacyTypes[key] {
					seenAllowed[key] = true
					return true
				}
				pos := fset.Position(ts.Pos())
				t.Errorf(
					"%s:%d: newly introduced custom lexer/tokenizer/scanner/parser type %q is forbidden by the architectural ratchet (AGENTS.md / docs/intent.md 1.30); use a vetted pure-Go library or obtain explicit owner approval",
					file.relPath,
					pos.Line,
					ts.Name.Name,
				)
				return true
			})
		}
		var staleAllowlist []string
		for key := range allowedLegacyTypes {
			if !seenAllowed[key] {
				staleAllowlist = append(staleAllowlist, key)
			}
		}
		sort.Strings(staleAllowlist)
		if len(staleAllowlist) > 0 {
			t.Errorf("ArchitecturalRatchetInvariants legacy lexer/parser allowlist has stale entry/entries (remove to tighten ratchet): %s", strings.Join(staleAllowlist, ", "))
		}
	})
}
