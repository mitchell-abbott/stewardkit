package testparsers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
)

var goTestPrefixes = [...]string{"Test", "Benchmark", "Fuzz", "Example"}

// IsGoTestFile reports whether path is a Go test file (*_test.go).
func IsGoTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), "_test.go")
}

func goIsTestFuncName(name string) bool {
	if name == "TestMain" {
		return false
	}
	for _, prefix := range goTestPrefixes {
		if name == prefix {
			return true
		}
		if strings.HasPrefix(name, prefix) {
			nxt := name[len(prefix)]
			return !(nxt >= 'a' && nxt <= 'z')
		}
	}
	return false
}

// DiscoverGoTests extracts top-level Go Test*, Benchmark*, Fuzz*, and Example*
// functions from the Go test file at path.
func DiscoverGoTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverGoTestsSource(source), nil
}

// DiscoverGoTestsSource extracts top-level Go Test*, Benchmark*, Fuzz*, and
// Example* functions from Go source text using Go's stdlib go/parser AST.
func DiscoverGoTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, "", source, parser.SkipObjectResolution)
	var parseErrMsg string
	if parseErr != nil {
		parseErrMsg = parseErr.Error()
	}
	if file == nil {
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   parseErrMsg,
		}
	}

	budget := NewTestOutputBudget()
	found := []string{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name == nil || fn.Body == nil || fn.Type == nil {
			continue
		}
		if fn.Type.TypeParams != nil && len(fn.Type.TypeParams.List) > 0 {
			continue
		}
		name := fn.Name.Name
		if !goIsTestFuncName(name) {
			continue
		}
		if strings.HasPrefix(name, "Example") {
			if (fn.Type.Params != nil && len(fn.Type.Params.List) > 0) ||
				(fn.Type.Results != nil && len(fn.Type.Results.List) > 0) {
				continue
			}
		}
		if !budget.Reserve(len(name)) {
			return ExceededOutputBudgetResult()
		}
		found = append(found, name)
	}

	return DiscoveredFileTests{
		LiteralTests: found,
		ParseError:   parseErrMsg,
	}
}
