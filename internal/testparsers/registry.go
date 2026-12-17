package testparsers

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

func checkPythonDocReadersSource(source, relFile string) ([]DocReaderFinding, error) {
	stmts, parseErr := pyParseSource(source)
	if parseErr != "" {
		return nil, fmt.Errorf("Python syntax error: %s", parseErr)
	}
	return pyScanParsedForDocReaders(stmts, relFile)
}

func makeLexerDocReaderSourceChecker(langName string) func(source, relFile string) ([]DocReaderFinding, error) {
	spec, ok := DocReaderSpecs[langName]
	if !ok {
		return func(_, _ string) ([]DocReaderFinding, error) {
			return nil, fmt.Errorf("unsupported doc-reader language: %q", langName)
		}
	}
	return func(source, relFile string) ([]DocReaderFinding, error) {
		return ScanLexerDocReadersSource(source, relFile, spec), nil
	}
}

// AllLanguageAdapters lists all 27 supported language adapters in canonical order.
var AllLanguageAdapters = []LanguageAdapter{
	{
		Name:                             "Python",
		TestExtensions:                   []string{".py"},
		MatchesFile:                      IsPythonTestFile,
		Discover:                         DiscoverPythonTests,
		DiscoverSource:                   DiscoverPythonTestsSource,
		DocReaderMode:                    DocReaderModeAST,
		CheckDocReaders:                  ScanPythonFileForDocReaders,
		CheckDocReadersSource:            checkPythonDocReadersSource,
		DiscoverAndCheckDocReadersSource: DiscoverAndScanPythonSource,
	},
	{
		Name:                  "JS/TS/TSX",
		TestExtensions:        []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"},
		MatchesFile:           IsJSTestFile,
		Discover:              DiscoverJSTests,
		DiscoverSource:        DiscoverJSTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("JS/TS/TSX"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("JS/TS/TSX"),
	},
	{
		Name:                  "Go",
		TestExtensions:        []string{".go"},
		MatchesFile:           IsGoTestFile,
		Discover:              DiscoverGoTests,
		DiscoverSource:        DiscoverGoTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Go"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Go"),
	},
	{
		Name:                  "Rust",
		TestExtensions:        []string{".rs"},
		MatchesFile:           IsRustTestFile,
		MatchesPathOnly:       IsRustTestPathOnly,
		MatchesContent:        IsRustTestContent,
		Discover:              DiscoverRustTests,
		DiscoverSource:        DiscoverRustTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Rust"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Rust"),
	},
	{
		Name:                  "Java",
		TestExtensions:        []string{".java"},
		MatchesFile:           IsJavaTestFile,
		Discover:              DiscoverJavaTests,
		DiscoverSource:        DiscoverJavaTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Java"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Java"),
	},
	{
		Name:                  "Kotlin",
		TestExtensions:        []string{".kt"},
		MatchesFile:           IsKotlinTestFile,
		Discover:              DiscoverKotlinTests,
		DiscoverSource:        DiscoverKotlinTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Kotlin"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Kotlin"),
	},
	{
		Name:                  "C#",
		TestExtensions:        []string{".cs"},
		MatchesFile:           IsCSharpTestFile,
		Discover:              DiscoverCSharpTests,
		DiscoverSource:        DiscoverCSharpTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("C#"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("C#"),
	},
	{
		Name:                  "Swift",
		TestExtensions:        []string{".swift"},
		MatchesFile:           IsSwiftTestFile,
		Discover:              DiscoverSwiftTests,
		DiscoverSource:        DiscoverSwiftTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Swift"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Swift"),
	},
	{
		Name:                  "PHP",
		TestExtensions:        []string{".php"},
		MatchesFile:           IsPHPTestFile,
		Discover:              DiscoverPHPTests,
		DiscoverSource:        DiscoverPHPTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("PHP"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("PHP"),
	},
	{
		Name:                  "Zig",
		TestExtensions:        []string{".zig"},
		MatchesFile:           IsZigTestFile,
		MatchesPathOnly:       IsZigTestPathOnly,
		MatchesContent:        IsZigTestContent,
		Discover:              DiscoverZigTests,
		DiscoverSource:        DiscoverZigTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Zig"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Zig"),
	},
	{
		Name:                  "C/C++",
		TestExtensions:        []string{".c", ".cc", ".cpp", ".cxx"},
		MatchesFile:           IsCppTestFile,
		Discover:              DiscoverCppTests,
		DiscoverSource:        DiscoverCppTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("C/C++"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("C/C++"),
	},
	{
		Name:                  "Dart",
		TestExtensions:        []string{".dart"},
		MatchesFile:           IsDartTestFile,
		Discover:              DiscoverDartTests,
		DiscoverSource:        DiscoverDartTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Dart"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Dart"),
	},
	{
		Name:                  "Gleam",
		TestExtensions:        []string{".gleam"},
		MatchesFile:           IsGleamTestFile,
		Discover:              DiscoverGleamTests,
		DiscoverSource:        DiscoverGleamTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Gleam"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Gleam"),
	},
	{
		Name:                  "Elixir",
		TestExtensions:        []string{".exs"},
		MatchesFile:           IsElixirTestFile,
		Discover:              DiscoverElixirTests,
		DiscoverSource:        DiscoverElixirTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Elixir"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Elixir"),
	},
	{
		Name:                  "Scala",
		TestExtensions:        []string{".scala"},
		MatchesFile:           IsScalaTestFile,
		Discover:              DiscoverScalaTests,
		DiscoverSource:        DiscoverScalaTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Scala"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Scala"),
	},
	{
		Name:                  "Ruby",
		TestExtensions:        []string{".rb"},
		MatchesFile:           IsRubyTestFile,
		Discover:              DiscoverRubyTests,
		DiscoverSource:        DiscoverRubyTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Ruby"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Ruby"),
	},
	{
		Name:                  "Lua",
		TestExtensions:        []string{".lua"},
		MatchesFile:           IsLuaTestFile,
		Discover:              DiscoverLuaTests,
		DiscoverSource:        DiscoverLuaTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Lua"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Lua"),
	},
	{
		Name:                  "Perl",
		TestExtensions:        []string{".t"},
		MatchesFile:           IsPerlTestFile,
		Discover:              DiscoverPerlTests,
		DiscoverSource:        DiscoverPerlTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Perl"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Perl"),
	},
	{
		Name:                  "Bats",
		TestExtensions:        []string{".bats"},
		MatchesFile:           IsBatsTestFile,
		Discover:              DiscoverBatsTests,
		DiscoverSource:        DiscoverBatsTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Bats"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Bats"),
	},
	{
		Name:                  "PowerShell",
		TestExtensions:        []string{".ps1"},
		MatchesFile:           IsPowerShellTestFile,
		Discover:              DiscoverPowerShellTests,
		DiscoverSource:        DiscoverPowerShellTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("PowerShell"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("PowerShell"),
	},
	{
		Name:                  "R",
		TestExtensions:        []string{".r"},
		MatchesFile:           IsRTestFile,
		Discover:              DiscoverRTests,
		DiscoverSource:        DiscoverRTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("R"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("R"),
	},
	{
		Name:                  "VB.NET",
		TestExtensions:        []string{".vb"},
		MatchesFile:           IsVBNetTestFile,
		Discover:              DiscoverVBNetTests,
		DiscoverSource:        DiscoverVBNetTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("VB.NET"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("VB.NET"),
	},
	{
		Name:                  "SQL",
		TestExtensions:        []string{".sql"},
		MatchesFile:           IsSQLTestFile,
		Discover:              DiscoverSQLTests,
		DiscoverSource:        DiscoverSQLTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("SQL"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("SQL"),
	},
	{
		Name:                  "COBOL",
		TestExtensions:        []string{".cbl", ".cob", ".cut"},
		MatchesFile:           IsCOBOLTestFile,
		Discover:              DiscoverCOBOLTests,
		DiscoverSource:        DiscoverCOBOLTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("COBOL"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("COBOL"),
	},
	{
		Name:                  "Terraform/OpenTofu",
		TestExtensions:        []string{".hcl", ".json"},
		MatchesFile:           IsTerraformTestFile,
		Discover:              DiscoverTerraformTests,
		DiscoverSource:        DiscoverTerraformTestsSource,
		DocReaderMode:         DocReaderModeLexer,
		CheckDocReaders:       MakeLexerDocReaderChecker("Terraform/OpenTofu"),
		CheckDocReadersSource: makeLexerDocReaderSourceChecker("Terraform/OpenTofu"),
	},
	{
		Name:                  "OPA/Rego",
		TestExtensions:        []string{".rego"},
		MatchesFile:           IsRegoTestFile,
		Discover:              DiscoverRegoTests,
		DiscoverSource:        DiscoverRegoTestsSource,
		DocReaderMode:         DocReaderModeNonFileIODSL,
		CheckDocReaders:       nil,
		CheckDocReadersSource: nil,
		DocReaderNote:         "OPA/Rego policy evaluation has no runtime filesystem-read builtins",
	},
	{
		Name:                  "Helm",
		TestExtensions:        []string{".yaml", ".yml"},
		MatchesFile:           IsHelmTestFile,
		Discover:              DiscoverHelmTests,
		DiscoverSource:        DiscoverHelmTestsSource,
		DocReaderMode:         DocReaderModeNonFileIODSL,
		CheckDocReaders:       nil,
		CheckDocReadersSource: nil,
		DocReaderNote:         "helm-unittest YAML assertion specs have no runtime filesystem-read API",
	},
}

var (
	extToTestAdapters    map[string][]*LanguageAdapter
	wildcardTestAdapters []*LanguageAdapter
)

func init() {
	extToTestAdapters = make(map[string][]*LanguageAdapter, 64)
	for i := range AllLanguageAdapters {
		a := &AllLanguageAdapters[i]
		if len(a.TestExtensions) == 0 {
			wildcardTestAdapters = append(wildcardTestAdapters, a)
			continue
		}
		seenExt := make(map[string]bool, len(a.TestExtensions))
		for _, rawExt := range a.TestExtensions {
			ext := strings.ToLower(rawExt)
			if ext == "" || seenExt[ext] {
				continue
			}
			seenExt[ext] = true
			extToTestAdapters[ext] = append(extToTestAdapters[ext], a)
		}
	}
}

// UnsupportedTestFileRe matches filenames of well-known test files in languages
// not currently parsed by StewardKit (Haskell, Clojure, F#, Erlang, Julia,
// Groovy, Solidity, GDScript).
var UnsupportedTestFileRe = regexp.MustCompile(
	`(?:` +
		`(?:Test|Spec)\.hs` +
		`|_test\.clj[sc]?` +
		`|Tests?\.fs` +
		`|(?:_SUITE|_tests)\.erl` +
		`|(?:^runtests|_test)\.jl` +
		`|(?:Test|Spec)\.groovy` +
		`|\.t\.sol` +
		`|(?:^test_.*|_test)\.gd` +
		`)$`,
)

// SupportedLanguageNames returns the canonical names of all registered language
// adapters in registry order.
func SupportedLanguageNames() []string {
	names := make([]string, len(AllLanguageAdapters))
	for i, adapter := range AllLanguageAdapters {
		names[i] = adapter.Name
	}
	return names
}

// SupportedLanguageSummary returns a comma-separated summary of all registered
// language names in canonical order.
func SupportedLanguageSummary() string {
	return strings.Join(SupportedLanguageNames(), ", ")
}

// ExtraLanguageAdapters returns all registered language adapters excluding
// Python and JS/TS/TSX, preserving canonical order.
func ExtraLanguageAdapters() []LanguageAdapter {
	out := make([]LanguageAdapter, 0, len(AllLanguageAdapters)-2)
	for _, adapter := range AllLanguageAdapters {
		if adapter.Name == "Python" || adapter.Name == "JS/TS/TSX" {
			continue
		}
		out = append(out, adapter)
	}
	return out
}

// AdapterForFile returns the first registered LanguageAdapter matching path and
// relPosix, or (nil, false) if no adapter matches.
func AdapterForFile(path, relPosix string) (*LanguageAdapter, bool) {
	for i := range AllLanguageAdapters {
		if AllLanguageAdapters[i].MatchesFile(path, relPosix) {
			return &AllLanguageAdapters[i], true
		}
	}
	return nil, false
}

func normalizeTestRelPath(relPosix string) (norm, base string, ok bool) {
	raw := strings.ReplaceAll(strings.TrimSpace(relPosix), `\`, "/")
	for strings.HasPrefix(raw, "./") {
		raw = raw[2:]
	}
	raw = strings.TrimLeft(raw, "/")
	if raw == "" || raw == "." || strings.HasSuffix(raw, "/") {
		return "", "", false
	}
	norm = path.Clean(raw)
	if norm == "" || norm == "." || norm == ".." {
		return "", "", false
	}
	base = path.Base(norm)
	if base == "" || base == "." || base == "/" || base == ".." {
		return "", "", false
	}
	return norm, base, true
}

// AdapterForTestPath returns the first registered LanguageAdapter whose
// path-only test-file convention matches relPosix without performing disk I/O.
// Uses an O(1) extension-indexed lookup table built from LanguageAdapter.TestExtensions
// (zero regex evaluations on non-code files), falling back to wildcardTestAdapters
// for any adapter with empty TestExtensions.
// Adapters with MatchesPathOnly (Rust, Zig) are checked solely via MatchesPathOnly;
// all other 25 adapters are checked via their path-only MatchesFile functions.
func AdapterForTestPath(relPosix string) (*LanguageAdapter, bool) {
	norm, base, ok := normalizeTestRelPath(relPosix)
	if !ok {
		return nil, false
	}
	ext := strings.ToLower(path.Ext(base))
	for _, a := range extToTestAdapters[ext] {
		if a.MatchesPathOnly != nil {
			if matched, _ := a.MatchesPathOnly(base, norm); matched {
				return a, true
			}
			continue
		}
		if a.MatchesFile != nil && a.MatchesFile(base, norm) {
			return a, true
		}
	}
	for _, a := range wildcardTestAdapters {
		if a.MatchesPathOnly != nil {
			if matched, _ := a.MatchesPathOnly(base, norm); matched {
				return a, true
			}
			continue
		}
		if a.MatchesFile != nil && a.MatchesFile(base, norm) {
			return a, true
		}
	}
	return nil, false
}

// MatchesTestPath reports whether relPosix matches any of the 27 registered
// language adapters' path-only test-file conventions without performing disk I/O.
func MatchesTestPath(relPosix string) bool {
	_, ok := AdapterForTestPath(relPosix)
	return ok
}

func matchAdapterWithReader(absPath, relPosix string, readSourceFn func() (string, error)) (adapter *LanguageAdapter, source string, hasSource bool, err error) {
	var (
		readAttempted bool
		readSource    string
		readErr       error
	)
	for i := range AllLanguageAdapters {
		a := &AllLanguageAdapters[i]
		if a.MatchesPathOnly != nil {
			matched, needsContent := a.MatchesPathOnly(absPath, relPosix)
			if matched {
				return a, "", false, nil
			}
			if !needsContent || a.MatchesContent == nil {
				continue
			}
			if !readAttempted {
				readSource, readErr = readSourceFn()
				readAttempted = true
			}
			if readErr != nil {
				continue
			}
			if a.MatchesContent(readSource) {
				return a, readSource, true, nil
			}
			continue
		}
		if a.MatchesFile != nil && a.MatchesFile(absPath, relPosix) {
			return a, "", false, nil
		}
	}
	return nil, "", false, nil
}

// MatchAdapterInRoot returns the first registered LanguageAdapter matching the
// file at relPosix inside root without performing unrooted filesystem reads.
//
// Adapters providing MatchesPathOnly/MatchesContent (Rust and Zig) are checked
// by path first; only when needsContent is true is the file read once via
// ReadTestFileInRoot(root, relPosix) and tested with MatchesContent. When
// content was read to complete the match, hasSource is true and source holds
// the normalized UTF-8 text so callers never re-read the file.
//
// Content-probing read failures (such as unreadable, non-UTF-8, oversized, or
// symlinked .rs/.zig files outside test directories) are treated as
// non-matching to match IsRustTestFile / IsZigTestFile behavior cleanly.
func MatchAdapterInRoot(root, absPath, relPosix string) (adapter *LanguageAdapter, source string, hasSource bool, err error) {
	return matchAdapterWithReader(absPath, relPosix, func() (string, error) {
		return ReadTestFileInRoot(root, relPosix)
	})
}

// MatchAdapterInOpenRoot returns the first registered LanguageAdapter matching
// the file at openRel inside an already-open os.Root handle without reopening
// os.OpenRoot per file. openRel is relative to rootHandle (for example, a
// single filename inside a directory *os.Root or a repo-relative path).
func MatchAdapterInOpenRoot(rootHandle *os.Root, openRel, absPath, relPosix string) (adapter *LanguageAdapter, source string, hasSource bool, err error) {
	return matchAdapterWithReader(absPath, relPosix, func() (string, error) {
		return ReadTestFileInOpenRoot(rootHandle, openRel)
	})
}

// DiscoverTestsSourceWithPath runs static test discovery on already-read
// in-memory source text using adapter, preserving filename-based dispatch
// where required (such as Terraform .tftest.json vs .tftest.hcl).
func DiscoverTestsSourceWithPath(adapter *LanguageAdapter, source, relFile string) DiscoveredFileTests {
	if adapter == nil {
		return DiscoveredFileTests{}
	}
	if adapter.Name == "Terraform/OpenTofu" {
		if strings.EqualFold(filepath.Ext(relFile), ".json") {
			return tfDiscoverJSON(normalizeTestSource(source))
		}
		return tfDiscoverHCL(normalizeTestSource(source))
	}
	if adapter.DiscoverSource != nil {
		return adapter.DiscoverSource(source)
	}
	return DiscoveredFileTests{}
}
