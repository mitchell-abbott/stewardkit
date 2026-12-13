package testparsers

import (
	"regexp"
	"strings"
)

// AllLanguageAdapters lists all 27 supported language adapters in canonical order.
var AllLanguageAdapters = []LanguageAdapter{
	{
		Name:            "Python",
		MatchesFile:     IsPythonTestFile,
		Discover:        DiscoverPythonTests,
		DocReaderMode:   DocReaderModeAST,
		CheckDocReaders: ScanPythonFileForDocReaders,
	},
	{
		Name:            "JS/TS/TSX",
		MatchesFile:     IsJSTestFile,
		Discover:        DiscoverJSTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("JS/TS/TSX"),
	},
	{
		Name:            "Go",
		MatchesFile:     IsGoTestFile,
		Discover:        DiscoverGoTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Go"),
	},
	{
		Name:            "Rust",
		MatchesFile:     IsRustTestFile,
		Discover:        DiscoverRustTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Rust"),
	},
	{
		Name:            "Java",
		MatchesFile:     IsJavaTestFile,
		Discover:        DiscoverJavaTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Java"),
	},
	{
		Name:            "Kotlin",
		MatchesFile:     IsKotlinTestFile,
		Discover:        DiscoverKotlinTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Kotlin"),
	},
	{
		Name:            "C#",
		MatchesFile:     IsCSharpTestFile,
		Discover:        DiscoverCSharpTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("C#"),
	},
	{
		Name:            "Swift",
		MatchesFile:     IsSwiftTestFile,
		Discover:        DiscoverSwiftTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Swift"),
	},
	{
		Name:            "PHP",
		MatchesFile:     IsPHPTestFile,
		Discover:        DiscoverPHPTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("PHP"),
	},
	{
		Name:            "Zig",
		MatchesFile:     IsZigTestFile,
		Discover:        DiscoverZigTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Zig"),
	},
	{
		Name:            "C/C++",
		MatchesFile:     IsCppTestFile,
		Discover:        DiscoverCppTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("C/C++"),
	},
	{
		Name:            "Dart",
		MatchesFile:     IsDartTestFile,
		Discover:        DiscoverDartTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Dart"),
	},
	{
		Name:            "Gleam",
		MatchesFile:     IsGleamTestFile,
		Discover:        DiscoverGleamTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Gleam"),
	},
	{
		Name:            "Elixir",
		MatchesFile:     IsElixirTestFile,
		Discover:        DiscoverElixirTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Elixir"),
	},
	{
		Name:            "Scala",
		MatchesFile:     IsScalaTestFile,
		Discover:        DiscoverScalaTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Scala"),
	},
	{
		Name:            "Ruby",
		MatchesFile:     IsRubyTestFile,
		Discover:        DiscoverRubyTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Ruby"),
	},
	{
		Name:            "Lua",
		MatchesFile:     IsLuaTestFile,
		Discover:        DiscoverLuaTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Lua"),
	},
	{
		Name:            "Perl",
		MatchesFile:     IsPerlTestFile,
		Discover:        DiscoverPerlTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Perl"),
	},
	{
		Name:            "Bats",
		MatchesFile:     IsBatsTestFile,
		Discover:        DiscoverBatsTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Bats"),
	},
	{
		Name:            "PowerShell",
		MatchesFile:     IsPowerShellTestFile,
		Discover:        DiscoverPowerShellTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("PowerShell"),
	},
	{
		Name:            "R",
		MatchesFile:     IsRTestFile,
		Discover:        DiscoverRTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("R"),
	},
	{
		Name:            "VB.NET",
		MatchesFile:     IsVBNetTestFile,
		Discover:        DiscoverVBNetTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("VB.NET"),
	},
	{
		Name:            "SQL",
		MatchesFile:     IsSQLTestFile,
		Discover:        DiscoverSQLTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("SQL"),
	},
	{
		Name:            "COBOL",
		MatchesFile:     IsCOBOLTestFile,
		Discover:        DiscoverCOBOLTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("COBOL"),
	},
	{
		Name:            "Terraform/OpenTofu",
		MatchesFile:     IsTerraformTestFile,
		Discover:        DiscoverTerraformTests,
		DocReaderMode:   DocReaderModeLexer,
		CheckDocReaders: MakeLexerDocReaderChecker("Terraform/OpenTofu"),
	},
	{
		Name:            "OPA/Rego",
		MatchesFile:     IsRegoTestFile,
		Discover:        DiscoverRegoTests,
		DocReaderMode:   DocReaderModeNonFileIODSL,
		CheckDocReaders: nil,
		DocReaderNote:   "OPA/Rego policy evaluation has no runtime filesystem-read builtins",
	},
	{
		Name:            "Helm",
		MatchesFile:     IsHelmTestFile,
		Discover:        DiscoverHelmTests,
		DocReaderMode:   DocReaderModeNonFileIODSL,
		CheckDocReaders: nil,
		DocReaderNote:   "helm-unittest YAML assertion specs have no runtime filesystem-read API",
	},
}

// UnsupportedTestFileRe matches filenames of well-known test files in languages
// not currently parsed by StewardKit (Haskell, Clojure, F#, Erlang, Julia,
// Groovy, Solidity).
var UnsupportedTestFileRe = regexp.MustCompile(
	`(?:` +
		`(?:Test|Spec)\.hs` +
		`|_test\.clj[sc]?` +
		`|Tests?\.fs` +
		`|(?:_SUITE|_tests)\.erl` +
		`|(?:^runtests|_test)\.jl` +
		`|(?:Test|Spec)\.groovy` +
		`|\.t\.sol` +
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
