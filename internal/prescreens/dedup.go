package prescreens

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

// Canonical dedup rule IDs, clone types, partitions, and default thresholds.
const (
	DedupRuleType1Exact      = "dedup_type1_exact"
	DedupRuleType2Normalized = "dedup_type2_normalized"

	CloneType1Exact      = "type1_exact"
	CloneType2Normalized = "type2_normalized"

	PartitionProd = "prod"
	PartitionTest = "test"

	DefaultDedupMinLines     = 8
	DefaultDedupTestMinLines = 15
	DefaultDedupMinTokens    = 50

	minDedupLines  = 3
	maxDedupLines  = 200
	minDedupTokens = 10
	maxDedupTokens = 2000

	// Hard performance & resource bounds to guarantee strictly linear O(N) execution.
	dedupMaxFileBytes             int64 = 512 * 1024       // 512 KiB per source file
	dedupMaxRepoFiles                   = 2000             // max indexed/attempted source files per scan
	dedupMaxRepoTotalBytes        int64 = 32 * 1024 * 1024 // 32 MiB total bytes read per scan
	dedupMaxVisitedDirs                 = 4_000            // max directories visited per walk
	dedupMaxVisitedEntries              = 40_000           // max directory entries inspected per walk
	dedupMaxSyntheticLinesPerFile       = 20_000           // max synthetic added lines per missing diff file
	dedupMaxSyntheticTotalLines         = 100_000          // max synthetic added lines across all missing diff files
	dedupMaxTokensPerFile               = 65536            // max tokens per source file
	dedupMaxHashBucketSize              = 32               // caps bucket fanout against quadratic blowup
	dedupMaxDirDepth                    = 32               // max directory nesting depth
	dedupMaxTokenCmpPerFile             = 2_000_000        // per-file comparison guard for pathological inputs
	dedupMaxTokenCmpPerPeer             = 250_000          // per-(fi, fj) peer comparison guard against starvation
	dedupMaxTotalTokenCmp               = 20_000_000       // scan-wide comparison guard across all files
	dedupMaxClusters                    = 200              // max clusters returned by ScanRepoDedupClusters

	// Rolling polynomial hash odd multiplier (invertible mod 2^64).
	dedupHashBase uint64 = 0x9e3779b97f4a7c15

	// FNV-1a 64-bit constants for zero-allocation raw token hashing (never pins source strings).
	dedupFNVOffset64 uint64 = 14695981039346656037
	dedupFNVPrime64  uint64 = 1099511628211

	// Token flag bits stored inside dedupToken.flags.
	dedupTokFlagStructural uint8 = 1 << 0
	dedupTokFlagImportLead uint8 = 1 << 1

	// Pre-assigned static normalized token IDs (zero heap allocations per token).
	dedupNormIDIdent uint32 = 1
	dedupNormIDStr   uint32 = 2
	dedupNormIDNum   uint32 = 3

	// Single-byte ASCII operators occupy IDs [4 .. 259]: dedupSingleOpBase + uint32(byte).
	dedupSingleOpBase uint32 = 4

	// Multi-character operators occupy fixed IDs starting at 260.
	dedupOpEllipsis     uint32 = 260 + iota // ...
	dedupOpStrictEq                         // ===
	dedupOpStrictNe                         // !==
	dedupOpUShr                             // >>>
	dedupOpShlAssign                        // <<=
	dedupOpShrAssign                        // >>=
	dedupOpDefine                           // :=
	dedupOpEq                               // ==
	dedupOpNe                               // !=
	dedupOpLe                               // <=
	dedupOpGe                               // >=
	dedupOpAnd                              // &&
	dedupOpOr                               // ||
	dedupOpAddAssign                        // +=
	dedupOpSubAssign                        // -=
	dedupOpMulAssign                        // *=
	dedupOpDivAssign                        // /=
	dedupOpModAssign                        // %=
	dedupOpShl                              // <<
	dedupOpShr                              // >>
	dedupOpFatArrow                         // =>
	dedupOpThinArrow                        // ->
	dedupOpChanArrow                        // <-
	dedupOpPipeArrow                        // |>
	dedupOpScope                            // ::
	dedupOpRange                            // ..
	dedupOpPow                              // **
	dedupOpNullCoalesce                     // ??
	dedupOpOptChain                         // ?.
	dedupOpInc                              // ++
	dedupOpDec                              // --

	dedupKeywordIDStart uint32 = 300
	dedupMaxNormID      int    = 512
)

// DedupConfig configures Tier 1 Type-1/Type-2 structural duplication detection.
// Zero threshold fields default to StewardKit's canonical defaults (8 / 15 / 50).
type DedupConfig struct {
	MinLines       int
	TestMinLines   int
	MinTokens      int
	IgnoreGlobs    []string
	ExemptPatterns []string
}

func normalizeDedupConfig(cfg DedupConfig) DedupConfig {
	out := cfg
	if out.MinLines <= 0 {
		out.MinLines = DefaultDedupMinLines
	}
	if out.MinLines < minDedupLines {
		out.MinLines = minDedupLines
	} else if out.MinLines > maxDedupLines {
		out.MinLines = maxDedupLines
	}
	if out.TestMinLines <= 0 {
		out.TestMinLines = DefaultDedupTestMinLines
	}
	if out.TestMinLines < minDedupLines {
		out.TestMinLines = minDedupLines
	} else if out.TestMinLines > maxDedupLines {
		out.TestMinLines = maxDedupLines
	}
	if out.MinTokens <= 0 {
		out.MinTokens = DefaultDedupMinTokens
	}
	if out.MinTokens < minDedupTokens {
		out.MinTokens = minDedupTokens
	} else if out.MinTokens > maxDedupTokens {
		out.MinTokens = maxDedupTokens
	}
	return out
}

// CloneOccurrence identifies one contiguous occurrence of a detected code clone.
type CloneOccurrence struct {
	Path       string `json:"path"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	TokenCount int    `json:"token_count"`
}

// MarshalJSON applies mandatory defense-in-depth secret redaction to Path with
// SetEscapeHTML(false) so direct JSON encoding never leaks secrets or escapes '<', '>', '&'.
func (o CloneOccurrence) MarshalJSON() ([]byte, error) {
	type cloneOccurrenceAlias CloneOccurrence
	out := cloneOccurrenceAlias(o)
	out.Path = RedactSecretsInText(out.Path)
	return MarshalJSONNoEscape(out)
}

// CloneCluster groups two or more occurrences of a detected Type-1 or Type-2 clone.
// Exported for direct reuse by Stage 3 (`internal/simplify`).
type CloneCluster struct {
	CloneType   string            `json:"clone_type"`
	Partition   string            `json:"partition"`
	TokenCount  int               `json:"token_count"`
	LineCount   int               `json:"line_count"`
	Occurrences []CloneOccurrence `json:"occurrences"`
	Snippet     string            `json:"snippet"`
}

// MarshalJSON guarantees a non-nil Occurrences JSON array and applies mandatory
// defense-in-depth secret redaction to CloneType, Partition, every Occurrence
// Path, and Snippet with SetEscapeHTML(false) so direct JSON encoding never
// leaks secrets or emits null.
func (c CloneCluster) MarshalJSON() ([]byte, error) {
	type cloneClusterAlias CloneCluster
	out := cloneClusterAlias(c)
	out.CloneType = RedactSecretsInText(out.CloneType)
	out.Partition = RedactSecretsInText(out.Partition)
	occs := make([]CloneOccurrence, len(c.Occurrences))
	for i, occ := range c.Occurrences {
		occ.Path = RedactSecretsInText(occ.Path)
		occs[i] = occ
	}
	out.Occurrences = occs
	out.Snippet = RedactSecretsInText(out.Snippet)
	return MarshalJSONNoEscape(out)
}

// lexStyle is a bitmask describing comment and string syntax for a source language.
type lexStyle uint16

const (
	lexSlashLine   lexStyle = 1 << iota // // ...
	lexSlashBlock                       // /* ... */
	lexHashLine                         // # ...
	lexDashLine                         // -- ... (plus Lua --[[ ... ]])
	lexQuoteLine                        // ' ... (VB.NET)
	lexCobolLine                        // *> ... (COBOL)
	lexHTMLBlock                        // <!-- ... -->
	lexPSBlock                          // <# ... #> (PowerShell)
	lexDoubleQuote                      // "..."
	lexSingleQuote                      // '...'
	lexRustChar                         // Rust 'c' char literal without eating 'lifetime
	lexBacktickRaw                      // `...` without backslash escapes (Go/Rego)
	lexBacktickEsc                      // `...` with backslash escapes (JS/TS/Shell)
	lexTripleQuote                      // """...""" and '''...'''
	lexFoldKeyword                      // case-insensitive keywords (SQL, VB.NET, COBOL)
)

var dedupExtStyles = map[string]lexStyle{
	// Go
	".go": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickRaw,
	// Python
	".py":  lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".pyi": lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	// JavaScript / TypeScript
	".js":  lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".jsx": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".mjs": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".cjs": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".ts":  lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".tsx": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".mts": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".cts": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	// Rust
	".rs": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexRustChar,
	// JVM / .NET / Apple / Mobile / Systems
	".java":   lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".kt":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".kts":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".scala":  lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".sc":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".groovy": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".cs":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".swift":  lexSlashLine | lexSlashBlock | lexDoubleQuote | lexTripleQuote,
	".dart":   lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".zig":    lexSlashLine | lexDoubleQuote | lexSingleQuote,
	".gleam":  lexSlashLine | lexDoubleQuote,
	".c":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".h":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".cc":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".cpp":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".cxx":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".hh":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".hpp":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".hxx":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".m":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".mm":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	// Web / Scripting / Functional
	".php":     lexSlashLine | lexSlashBlock | lexHashLine | lexDoubleQuote | lexSingleQuote,
	".phtml":   lexSlashLine | lexSlashBlock | lexHashLine | lexDoubleQuote | lexSingleQuote,
	".rb":      lexHashLine | lexDoubleQuote | lexSingleQuote,
	".rake":    lexHashLine | lexDoubleQuote | lexSingleQuote,
	".gemspec": lexHashLine | lexDoubleQuote | lexSingleQuote,
	".ex":      lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".exs":     lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".lua":     lexDashLine | lexDoubleQuote | lexSingleQuote,
	".pl":      lexHashLine | lexDoubleQuote | lexSingleQuote,
	".pm":      lexHashLine | lexDoubleQuote | lexSingleQuote,
	".t":       lexHashLine | lexDoubleQuote | lexSingleQuote,
	".sh":      lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".bash":    lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".zsh":     lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".bats":    lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".ps1":     lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".psm1":    lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".psd1":    lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".r":       lexHashLine | lexDoubleQuote | lexSingleQuote,
	".rmd":     lexHashLine | lexDoubleQuote | lexSingleQuote,
	// Enterprise / Query / IaC / Policy / Helm / Markup / Companion Formats
	".vb":       lexQuoteLine | lexDoubleQuote | lexFoldKeyword,
	".sql":      lexDashLine | lexSlashBlock | lexSingleQuote | lexDoubleQuote | lexFoldKeyword,
	".cob":      lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".cbl":      lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".cpy":      lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".cut":      lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".tf":       lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".tfvars":   lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".tofu":     lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".hcl":      lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".rego":     lexHashLine | lexDoubleQuote | lexBacktickRaw,
	".tpl":      lexHTMLBlock | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".html":     lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".htm":      lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".vue":      lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".svelte":   lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".astro":    lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".css":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".scss":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".sass":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".less":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".gd":       lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".glsl":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".hlsl":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".wgsl":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".shader":   lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".gdshader": lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".compute":  lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".cginc":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".vert":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".frag":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".comp":     lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".usf":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".ush":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".metal":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".qml":      lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
}

// DedupLanguageRegistry declares Tier 1 Type-1/Type-2 structural duplication
// coverage for all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
var DedupLanguageRegistry = []LanguageCapability{
	{Name: "Python", Status: LanguageSupported, Extensions: []string{".py", ".pyi"}},
	{Name: "JS/TS/TSX", Status: LanguageSupported, Extensions: []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}},
	{Name: "Go", Status: LanguageSupported, Extensions: []string{".go"}},
	{Name: "Rust", Status: LanguageSupported, Extensions: []string{".rs"}},
	{Name: "Java", Status: LanguageSupported, Extensions: []string{".java"}},
	{Name: "Kotlin", Status: LanguageSupported, Extensions: []string{".kt", ".kts"}},
	{Name: "C#", Status: LanguageSupported, Extensions: []string{".cs"}},
	{Name: "Swift", Status: LanguageSupported, Extensions: []string{".swift"}},
	{Name: "PHP", Status: LanguageSupported, Extensions: []string{".php", ".phtml"}},
	{Name: "Zig", Status: LanguageSupported, Extensions: []string{".zig"}},
	{Name: "C/C++", Status: LanguageSupported, Extensions: []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}},
	{Name: "Dart", Status: LanguageSupported, Extensions: []string{".dart"}},
	{Name: "Gleam", Status: LanguageSupported, Extensions: []string{".gleam"}},
	{Name: "Elixir", Status: LanguageSupported, Extensions: []string{".ex", ".exs"}},
	{Name: "Scala", Status: LanguageSupported, Extensions: []string{".scala", ".sc"}},
	{Name: "Ruby", Status: LanguageSupported, Extensions: []string{".rb", ".rake", ".gemspec"}},
	{Name: "Lua", Status: LanguageSupported, Extensions: []string{".lua"}},
	{Name: "Perl", Status: LanguageSupported, Extensions: []string{".pl", ".pm", ".t"}},
	{Name: "Bats", Status: LanguageSupported, Extensions: []string{".bats", ".sh", ".bash", ".zsh"}},
	{Name: "PowerShell", Status: LanguageSupported, Extensions: []string{".ps1", ".psm1", ".psd1"}},
	{Name: "R", Status: LanguageSupported, Extensions: []string{".r", ".rmd"}},
	{Name: "VB.NET", Status: LanguageSupported, Extensions: []string{".vb"}},
	{Name: "SQL", Status: LanguageSupported, Extensions: []string{".sql"}},
	{Name: "COBOL", Status: LanguageSupported, Extensions: []string{".cbl", ".cob", ".cpy", ".cut"}},
	{Name: "Terraform/OpenTofu", Status: LanguageSupported, Extensions: []string{".tf", ".tfvars", ".tofu", ".hcl"}},
	{Name: "OPA/Rego", Status: LanguageSupported, Extensions: []string{".rego"}},
	{Name: "Helm", Status: LanguageSupported, Extensions: []string{".tpl"}, Rationale: "Helm .tpl template helpers are tokenized; declarative .yaml/.yml manifests are intentionally skipped"},
}

// DedupCompanionRegistry declares Tier 1 structural duplication coverage for all
// 9 canonical companion formats in exact perfspecs.CompanionFormatNames order.
var DedupCompanionRegistry = []LanguageCapability{
	{Name: "Web Markup & Components", Status: LanguageSupported, Extensions: []string{".html", ".htm", ".vue", ".svelte", ".astro", ".jsx", ".tsx"}},
	{Name: "Web Stylesheets", Status: LanguageSupported, Extensions: []string{".css", ".scss", ".sass", ".less"}},
	{Name: "GDScript", Status: LanguageSupported, Extensions: []string{".gd"}},
	{Name: "Game Engine & Shaders", Status: LanguageSupported, Extensions: []string{".glsl", ".hlsl", ".wgsl", ".shader", ".gdshader", ".compute", ".cginc", ".vert", ".frag", ".comp", ".usf", ".ush", ".metal"}},
	{Name: "Mobile Layout & Apple UI", Status: LanguageNotApplicable, Rationale: "Android XML layouts, Storyboards, and XIBs are tool-generated declarative interface markup"},
	{Name: "Desktop UI", Status: LanguageSupported, Extensions: []string{".qml"}, Rationale: "QML component scripts are tokenized; declarative .xaml/.ui XML files are intentionally skipped"},
	{Name: "Notebooks", Status: LanguageNotApplicable, Rationale: "Jupyter .ipynb files are JSON cell containers with outputs and metadata rather than plain source"},
	{Name: "Web & App Bundlers", Status: LanguageNotApplicable, Rationale: "Bundler configs (webpack/vite/tsconfig) are declarative per-project build configurations"},
	{Name: "Containers & Serverless", Status: LanguageNotApplicable, Rationale: "Dockerfiles and serverless YAML/TOML manifests are declarative infrastructure descriptors"},
}

var dedupBuiltInSkipDirs = map[string]bool{
	".git":          true,
	"vendor":        true,
	"node_modules":  true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".terraform":    true,
	".next":         true,
	".nuxt":         true,
	".dart_tool":    true,
	".gradle":       true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	"coverage":      true,
}

var dedupTestDirSegments = map[string]bool{
	"test":              true,
	"tests":             true,
	"__tests__":         true,
	"spec":              true,
	"specs":             true,
	"testdata":          true,
	"e2e":               true,
	"unit_tests":        true,
	"integration_tests": true,
}

var dedupKeywords = map[string]bool{
	// Core cross-language control flow & execution keywords
	"if": true, "else": true, "elif": true, "elsif": true, "elseif": true,
	"switch": true, "case": true, "default": true, "match": true, "when": true,
	"for": true, "foreach": true, "while": true, "do": true, "loop": true,
	"break": true, "continue": true, "goto": true, "fallthrough": true,
	"return": true, "yield": true, "await": true, "async": true,
	"try": true, "catch": true, "except": true, "finally": true,
	"raise": true, "throw": true, "throws": true, "defer": true, "go": true,
	"select": true, "rescue": true, "ensure": true, "until": true, "unless": true,
	// Core cross-language declarations, modifiers & literal keywords
	"func": true, "function": true, "fn": true, "def": true,
	"class": true, "struct": true, "interface": true, "trait": true, "impl": true,
	"enum": true, "type": true, "typedef": true, "union": true,
	"namespace": true, "package": true, "import": true, "from": true,
	"export": true, "using": true, "use": true, "include": true, "require": true,
	"pub": true, "public": true, "private": true, "protected": true,
	"static": true, "const": true, "let": true, "var": true, "mut": true,
	"final": true, "readonly": true, "abstract": true, "virtual": true,
	"override": true, "extern": true, "unsafe": true,
	"where": true, "with": true, "as": true, "in": true, "is": true,
	"not": true, "and": true, "or": true, "new": true,
	"chan": true, "map": true, "range": true, "lambda": true,
	"self": true, "this": true, "super": true,
	"true": true, "false": true, "nil": true, "null": true, "none": true, "undefined": true,
}

// dedupFoldedLangKeywords contains SQL, VB.NET, and COBOL keywords checked only
// for case-insensitive languages (lexFoldKeyword) so common variable names like
// `out`, `index`, `limit`, `order`, `set`, or `values` still normalize to $ID in
// Go, Rust, Python, TypeScript, etc.
var dedupFoldedLangKeywords = map[string]bool{
	"join": true, "inner": true, "left": true, "right": true, "full": true,
	"outer": true, "cross": true, "on": true, "group": true, "by": true,
	"having": true, "order": true, "limit": true, "offset": true, "insert": true,
	"into": true, "values": true, "update": true, "set": true, "delete": true,
	"create": true, "alter": true, "drop": true, "table": true, "index": true,
	"view": true, "all": true, "distinct": true, "between": true, "like": true,
	"exists": true, "returning": true, "commit": true, "rollback": true,
	"begin": true, "end": true, "then": true,
	"dim": true, "sub": true, "perform": true, "evaluate": true,
}

var dedupStructuralKeywords = map[string]bool{
	"if": true, "else": true, "elif": true, "elsif": true, "elseif": true,
	"for": true, "foreach": true, "while": true, "until": true, "unless": true,
	"switch": true, "case": true, "match": true, "when": true,
	"return": true, "yield": true, "await": true,
	"try": true, "catch": true, "except": true, "throw": true, "raise": true,
	"defer": true, "go": true,
	"select": true, "where": true, "join": true, "insert": true, "update": true, "delete": true,
	"perform": true, "evaluate": true,
}

var dedupImportLeadKeywords = map[string]bool{
	"import": true, "from": true, "using": true, "use": true,
	"include": true, "require": true, "package": true, "namespace": true,
}

type dedupKeywordMeta struct {
	normID      uint32
	flags       uint8
	isDeclGroup bool
}

var (
	dedupKeywordTable       map[string]dedupKeywordMeta
	dedupFoldedKeywordTable map[string]dedupKeywordMeta
)

func init() {
	dedupKeywordTable = make(map[string]dedupKeywordMeta, len(dedupKeywords))
	dedupFoldedKeywordTable = make(map[string]dedupKeywordMeta, len(dedupFoldedLangKeywords))

	nextID := dedupKeywordIDStart

	kwKeys := make([]string, 0, len(dedupKeywords))
	for k := range dedupKeywords {
		kwKeys = append(kwKeys, k)
	}
	sort.Strings(kwKeys)
	for _, k := range kwKeys {
		var flags uint8
		if dedupStructuralKeywords[k] {
			flags |= dedupTokFlagStructural
		}
		if dedupImportLeadKeywords[k] {
			flags |= dedupTokFlagImportLead
		}
		dedupKeywordTable[k] = dedupKeywordMeta{
			normID:      nextID,
			flags:       flags,
			isDeclGroup: k == "import" || k == "const" || k == "var" || k == "type",
		}
		nextID++
	}

	foldedKeys := make([]string, 0, len(dedupFoldedLangKeywords))
	for k := range dedupFoldedLangKeywords {
		foldedKeys = append(foldedKeys, k)
	}
	sort.Strings(foldedKeys)
	for _, k := range foldedKeys {
		if existing, ok := dedupKeywordTable[k]; ok {
			dedupFoldedKeywordTable[k] = existing
			continue
		}
		var flags uint8
		if dedupStructuralKeywords[k] {
			flags |= dedupTokFlagStructural
		}
		if dedupImportLeadKeywords[k] {
			flags |= dedupTokFlagImportLead
		}
		dedupFoldedKeywordTable[k] = dedupKeywordMeta{
			normID: nextID,
			flags:  flags,
		}
		nextID++
	}

	if int(nextID) >= dedupMaxNormID {
		panic(fmt.Sprintf("dedup normID table overflow: %d >= %d", nextID, dedupMaxNormID))
	}
}

// IsDedupSourceFile reports whether relPath has a recognized source code extension
// and is not excluded by built-in generated/vendored/build-output noise rules.
func IsDedupSourceFile(relPath string) bool {
	_, ok := dedupLexStyleForPath(relPath)
	return ok
}

func dedupLexStyleForPath(relPath string) (lexStyle, bool) {
	if relPath == "" {
		return 0, false
	}
	norm := strings.ReplaceAll(relPath, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if dedupBuiltInSkipDirs[strings.ToLower(seg)] {
			return 0, false
		}
	}
	base := path.Base(norm)
	baseLower := strings.ToLower(base)
	if isBuiltInGeneratedFile(baseLower) {
		return 0, false
	}
	ext := strings.ToLower(path.Ext(baseLower))
	style, ok := dedupExtStyles[ext]
	return style, ok
}

var dedupBuiltInGeneratedSuffixes = []string{
	".min.js",
	".min.css",
	".pb.go",
	"_pb2.py",
	"_pb2_grpc.py",
	".g.dart",
	".freezed.dart",
	".d.ts",
}

func isBuiltInGeneratedFile(baseLower string) bool {
	for _, sfx := range dedupBuiltInGeneratedSuffixes {
		if strings.HasSuffix(baseLower, sfx) {
			return true
		}
	}
	return strings.Contains(baseLower, ".generated.") || strings.Contains(baseLower, "_generated.")
}

// ClassifyDedupPartition classifies relPath into PartitionProd ("prod") or
// PartitionTest ("test") by delegating first to testparsers.MatchesTestPath
// (covering all 27 registered languages without disk I/O), followed by companion
// test filename conventions and dedicated test directory segments (never blindly
// treating Go's `tests.roots` like `internal` or `.` as test files).
func ClassifyDedupPartition(relPath string) string {
	norm := strings.ReplaceAll(relPath, `\`, "/")
	if testparsers.MatchesTestPath(norm) {
		return PartitionTest
	}
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		seg := strings.ToLower(parts[i])
		if dedupTestDirSegments[seg] {
			return PartitionTest
		}
	}

	base := parts[len(parts)-1]
	baseLower := strings.ToLower(base)
	if baseLower == "" {
		return PartitionProd
	}
	if baseLower == "conftest.py" || testparsers.UnsupportedTestFileRe.MatchString(base) {
		return PartitionTest
	}

	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	stemLower := strings.ToLower(stem)

	if strings.HasPrefix(stemLower, "test_") ||
		strings.HasPrefix(stemLower, "test-") ||
		strings.HasPrefix(stemLower, "spec_") ||
		strings.HasPrefix(stemLower, "spec-") {
		return PartitionTest
	}

	for _, sfx := range []string{"_test", "-test", ".test", "_tests", "-tests", ".tests", "_spec", "-spec", ".spec"} {
		if strings.HasSuffix(stemLower, sfx) {
			return PartitionTest
		}
	}

	// Case-sensitive CamelCase test suffixes (companion formats & generic fallback).
	for _, sfx := range []string{"Test", "Tests", "Spec", "Specs", "IT"} {
		if len(stem) > len(sfx) && strings.HasSuffix(stem, sfx) {
			return PartitionTest
		}
	}

	return PartitionProd
}

func isDedupEligiblePath(relPath string, normExempt []string, ignoreMatcher *gitutil.BlockedGlobMatcher) bool {
	if _, ok := dedupLexStyleForPath(relPath); !ok {
		return false
	}
	if len(normExempt) > 0 && IsPathExempt(relPath, normExempt) {
		return false
	}
	return !(ignoreMatcher != nil && ignoreMatcher.Match(relPath))
}

// hashRawToken computes a deterministic zero-allocation FNV-1a 64-bit hash over raw token bytes
// tagged with kind so source strings are NEVER pinned in heap maps.
func hashRawToken(kind byte, s string) uint64 {
	h := dedupFNVOffset64
	h ^= uint64(kind)
	h *= dedupFNVPrime64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= dedupFNVPrime64
	}
	return h
}

// dedupToken is a compact, pointer-free token record (GC noscan).
type dedupToken struct {
	rawHash uint64
	normID  uint32
	line    int32
	flags   uint8
}

func (t dedupToken) isStructural() bool {
	return t.flags&dedupTokFlagStructural != 0
}

func (t dedupToken) isImportLead() bool {
	return t.flags&dedupTokFlagImportLead != 0
}

type sparseSourceLine struct {
	line int
	text string
}

type tokenizedFile struct {
	path          string
	partition     string
	lines         []string           // populated ONLY for on-disk diff/seed files
	sparseLines   []sparseSourceLine // populated ONLY for synthetic missing diff files (sorted by line)
	tokens        []dedupToken
	isClusterSeed bool
}

var (
	dedupRepoWalkObserverActive atomic.Bool
	dedupRepoWalkObserversMu    sync.RWMutex
	dedupRepoWalkObservers      = map[string]func(relPath string){}
)

// ObserveDedupRepoWalkFileReads registers a race-safe, root-scoped callback invoked
// whenever walkRepoSourceFilesStreaming reads an untouched file inside repoRoot.
// Scoping by resolved repoRoot prevents cross-talk between parallel tests.
func ObserveDedupRepoWalkFileReads(repoRoot string, fn func(relPath string)) (restore func()) {
	key := repoRoot
	if resolved, err := fsutil.ResolveDirStrictCycles(repoRoot); err == nil {
		key = resolved
	}
	dedupRepoWalkObserversMu.Lock()
	prev, hadPrev := dedupRepoWalkObservers[key]
	if fn != nil {
		dedupRepoWalkObservers[key] = fn
	} else {
		delete(dedupRepoWalkObservers, key)
	}
	dedupRepoWalkObserverActive.Store(len(dedupRepoWalkObservers) > 0)
	dedupRepoWalkObserversMu.Unlock()

	return func() {
		dedupRepoWalkObserversMu.Lock()
		if hadPrev {
			dedupRepoWalkObservers[key] = prev
		} else {
			delete(dedupRepoWalkObservers, key)
		}
		dedupRepoWalkObserverActive.Store(len(dedupRepoWalkObservers) > 0)
		dedupRepoWalkObserversMu.Unlock()
	}
}

func notifyDedupRepoWalkFileRead(resolvedRoot, relPath string) {
	if !dedupRepoWalkObserverActive.Load() || resolvedRoot == "" {
		return
	}
	dedupRepoWalkObserversMu.RLock()
	fn := dedupRepoWalkObservers[resolvedRoot]
	dedupRepoWalkObserversMu.RUnlock()
	if fn != nil {
		fn(relPath)
	}
}

// tokenizeSource performs a single-pass O(N) lexical scan over source according to style,
// stripping comments and whitespace, preserving keywords and operators via static normIDs
// (zero per-token heap allocations), and normalizing identifiers to dedupNormIDIdent,
// string literals to dedupNormIDStr, and numeric literals to dedupNormIDNum while hashing
// raw token bytes with FNV-1a 64-bit (never pinning source strings in heap).
// When lineMap is non-nil, logical 1-based line L maps to lineMap[L-1].
func tokenizeSource(source string, style lexStyle, lineMap []int) []dedupToken {
	n := len(source)
	if n == 0 {
		return nil
	}

	tokens := make([]dedupToken, 0, min(n/4+16, dedupMaxTokensPerFile))
	line := int32(1)
	foldKW := style&lexFoldKeyword != 0
	prevWasDeclGroupKW := false

	resolveLine := func(logical int32) int32 {
		if len(lineMap) == 0 {
			return logical
		}
		idx := int(logical) - 1
		if idx < 0 {
			idx = 0
		} else if idx >= len(lineMap) {
			idx = len(lineMap) - 1
		}
		return int32(lineMap[idx])
	}

	emit := func(normID uint32, rawHash uint64, logicalLine int32, flags uint8) bool {
		tokens = append(tokens, dedupToken{
			rawHash: rawHash,
			normID:  normID,
			line:    resolveLine(logicalLine),
			flags:   flags,
		})
		return len(tokens) < dedupMaxTokensPerFile
	}

	skipToEOL := func(i int) int {
		for i < n && source[i] != '\n' {
			i++
		}
		return i
	}

	skipUntilDelim := func(i int, delim string) int {
		dLen := len(delim)
		for i < n {
			if i+dLen <= n && source[i:i+dLen] == delim {
				return i + dLen
			}
			if source[i] == '\n' {
				line++
			}
			i++
		}
		return n
	}

	scanQuoted := func(start int, quote byte, allowEsc, allowMultiline bool) (int, string) {
		i := start + 1
		for i < n {
			c := source[i]
			if c == '\n' {
				if !allowMultiline {
					return i, source[start:i]
				}
				line++
				i++
				continue
			}
			if allowEsc && c == '\\' {
				i++
				if i < n {
					if source[i] == '\n' {
						line++
					}
					i++
				}
				continue
			}
			if c == quote {
				return i + 1, source[start : i+1]
			}
			i++
		}
		return n, source[start:n]
	}

	scanTripleQuoted := func(start int, quote byte) (int, string) {
		i := start + 3
		for i < n {
			c := source[i]
			if c == '\n' {
				line++
				i++
				continue
			}
			if c == '\\' {
				i++
				if i < n {
					if source[i] == '\n' {
						line++
					}
					i++
				}
				continue
			}
			if c == quote && i+2 < n && source[i+1] == quote && source[i+2] == quote {
				return i + 3, source[start : i+3]
			}
			i++
		}
		return n, source[start:n]
	}

	var kwLowerBuf [16]byte

	for i := 0; i < n && len(tokens) < dedupMaxTokensPerFile; {
		c := source[i]

		// Whitespace
		if c == ' ' || c == '\t' || c == '\f' || c == '\v' || c == '\r' {
			i++
			continue
		}
		if c == '\n' {
			line++
			i++
			continue
		}

		// Comments
		if style&lexSlashLine != 0 && c == '/' && i+1 < n && source[i+1] == '/' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexSlashBlock != 0 && c == '/' && i+1 < n && source[i+1] == '*' {
			i = skipUntilDelim(i+2, "*/")
			continue
		}
		if style&lexHashLine != 0 && c == '#' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexDashLine != 0 && c == '-' && i+1 < n && source[i+1] == '-' {
			if i+3 < n && source[i+2] == '[' && source[i+3] == '[' {
				i = skipUntilDelim(i+4, "]]")
			} else {
				i = skipToEOL(i + 2)
			}
			continue
		}
		if style&lexQuoteLine != 0 && c == '\'' {
			i = skipToEOL(i + 1)
			continue
		}
		if style&lexCobolLine != 0 && c == '*' && i+1 < n && source[i+1] == '>' {
			i = skipToEOL(i + 2)
			continue
		}
		if style&lexHTMLBlock != 0 && c == '<' && i+3 < n && source[i:i+4] == "<!--" {
			i = skipUntilDelim(i+4, "-->")
			continue
		}
		if style&lexPSBlock != 0 && c == '<' && i+1 < n && source[i+1] == '#' {
			i = skipUntilDelim(i+2, "#>")
			continue
		}

		// Triple-quoted strings
		if style&lexTripleQuote != 0 && (c == '"' || c == '\'') && i+2 < n && source[i+1] == c && source[i+2] == c {
			tokLine := line
			nextI, raw := scanTripleQuoted(i, c)
			i = nextI
			if !emit(dedupNormIDStr, hashRawToken('S', raw), tokLine, 0) {
				break
			}
			continue
		}

		// Double-quoted strings
		if style&lexDoubleQuote != 0 && c == '"' {
			tokLine := line
			nextI, raw := scanQuoted(i, '"', true, false)
			i = nextI
			if !emit(dedupNormIDStr, hashRawToken('S', raw), tokLine, 0) {
				break
			}
			continue
		}

		// Single-quoted strings
		if style&lexSingleQuote != 0 && c == '\'' {
			tokLine := line
			nextI, raw := scanQuoted(i, '\'', true, false)
			i = nextI
			if !emit(dedupNormIDStr, hashRawToken('S', raw), tokLine, 0) {
				break
			}
			continue
		}

		// Rust char literals ('a', '\n', '\'', '\\', '\u{10FFFF}') without swallowing lifetimes ('a)
		if style&lexRustChar != 0 && c == '\'' {
			if nextI, ok := scanRustCharLiteral(source, i); ok {
				if !emit(dedupNormIDStr, hashRawToken('S', source[i:nextI]), line, 0) {
					break
				}
				i = nextI
				continue
			}
		}

		// Backtick strings (Go/Rego raw vs JS/TS/Shell escaped)
		if (style&lexBacktickRaw != 0 || style&lexBacktickEsc != 0) && c == '`' {
			tokLine := line
			nextI, raw := scanQuoted(i, '`', style&lexBacktickEsc != 0, true)
			i = nextI
			if !emit(dedupNormIDStr, hashRawToken('S', raw), tokLine, 0) {
				break
			}
			continue
		}

		// Numeric literals
		if c >= '0' && c <= '9' {
			start := i
			i++
			for i < n {
				ch := source[i]
				if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' {
					i++
					continue
				}
				if ch == '.' && i+1 < n && source[i+1] >= '0' && source[i+1] <= '9' {
					i++
					continue
				}
				if (ch == '+' || ch == '-') && i > start && (source[i-1] == 'e' || source[i-1] == 'E') {
					i++
					continue
				}
				break
			}
			raw := source[start:i]
			if !emit(dedupNormIDNum, hashRawToken('N', raw), line, 0) {
				break
			}
			continue
		}

		// Identifiers, keywords, and Python/Rust string prefixes (e.g. r"...", f"...", b"...")
		if isIdentStartByte(c) || c >= utf8.RuneSelf {
			start := i
			if c < utf8.RuneSelf {
				i++
			} else {
				r, sz := utf8.DecodeRuneInString(source[i:])
				if !unicode.IsLetter(r) && r != '_' {
					i += sz
					continue
				}
				i += sz
			}
			for i < n {
				ch := source[i]
				if ch < utf8.RuneSelf {
					if isIdentContinueByte(ch) {
						i++
						continue
					}
					break
				}
				r, sz := utf8.DecodeRuneInString(source[i:])
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
					i += sz
					continue
				}
				break
			}

			word := source[start:i]
			// Handle Python/C#/Rust string literal prefixes like f"...", r'...', b"..."
			if len(word) <= 2 && i < n && (source[i] == '"' || (source[i] == '\'' && style&lexSingleQuote != 0)) && isStringPrefix(word) {
				tokLine := line
				q := source[i]
				var nextI int
				if style&lexTripleQuote != 0 && i+2 < n && source[i+1] == q && source[i+2] == q {
					nextI, _ = scanTripleQuoted(i, q)
				} else {
					nextI, _ = scanQuoted(i, q, true, false)
				}
				raw := source[start:nextI]
				i = nextI
				if !emit(dedupNormIDStr, hashRawToken('S', raw), tokLine, 0) {
					break
				}
				continue
			}

			var kwMeta dedupKeywordMeta
			isKW := false
			if len(word) <= len(kwLowerBuf) {
				if !foldKW {
					kwMeta, isKW = dedupKeywordTable[word]
				} else {
					for k := 0; k < len(word); k++ {
						ch := word[k]
						if ch >= 'A' && ch <= 'Z' {
							ch += 'a' - 'A'
						}
						kwLowerBuf[k] = ch
					}
					kwMeta, isKW = dedupKeywordTable[string(kwLowerBuf[:len(word)])]
					if !isKW {
						kwMeta, isKW = dedupFoldedKeywordTable[string(kwLowerBuf[:len(word)])]
					}
				}
			}

			if isKW {
				rawHash := uint64(kwMeta.normID)
				if foldKW {
					rawHash = hashRawToken('K', word)
				}
				prevWasDeclGroupKW = kwMeta.isDeclGroup
				if !emit(kwMeta.normID, rawHash, line, kwMeta.flags) {
					break
				}
			} else {
				prevWasDeclGroupKW = false
				if !emit(dedupNormIDIdent, hashRawToken('I', word), line, 0) {
					break
				}
			}
			continue
		}

		// Multi-character and single-character operators/punctuation (zero allocation).
		opID, opLen, isStructOp, isOpenParen := scanOperatorNormID(source, i)
		i += opLen
		if isOpenParen && prevWasDeclGroupKW {
			isStructOp = false
		}
		prevWasDeclGroupKW = false
		var flags uint8
		if isStructOp {
			flags = dedupTokFlagStructural
		}
		if !emit(opID, uint64(opID), line, flags) {
			break
		}
	}

	return tokens
}

func isIdentStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

func isIdentContinueByte(b byte) bool {
	return isIdentStartByte(b) || (b >= '0' && b <= '9')
}

func isStringPrefix(word string) bool {
	for i := 0; i < len(word); i++ {
		switch word[i] {
		case 'r', 'R', 'f', 'F', 'b', 'B', 'u', 'U':
		default:
			return false
		}
	}
	return len(word) > 0
}

func scanRustCharLiteral(source string, start int) (int, bool) {
	n := len(source)
	if start+2 >= n || source[start] != '\'' {
		return start, false
	}
	if source[start+1] == '\\' {
		if start+3 >= n || source[start+2] == '\n' {
			return start, false
		}
		limit := min(start+12, n)
		for j := start + 3; j < limit; j++ {
			if source[j] == '\n' {
				return start, false
			}
			if source[j] == '\'' {
				return j + 1, true
			}
		}
		return start, false
	}
	if source[start+1] == '\n' || source[start+1] == '\'' {
		return start, false
	}
	_, sz := utf8.DecodeRuneInString(source[start+1:])
	if start+1+sz < n && source[start+1+sz] == '\'' {
		return start + 1 + sz + 1, true
	}
	return start, false
}

func scanOperatorNormID(source string, i int) (normID uint32, length int, isStruct bool, isOpenParen bool) {
	n := len(source)
	if i+2 < n {
		switch source[i : i+3] {
		case "...":
			return dedupOpEllipsis, 3, false, false
		case "===":
			return dedupOpStrictEq, 3, false, false
		case "!==":
			return dedupOpStrictNe, 3, false, false
		case ">>>":
			return dedupOpUShr, 3, false, false
		case "<<=":
			return dedupOpShlAssign, 3, false, false
		case ">>=":
			return dedupOpShrAssign, 3, false, false
		}
	}
	if i+1 < n {
		switch source[i : i+2] {
		case ":=":
			return dedupOpDefine, 2, true, false
		case "==":
			return dedupOpEq, 2, true, false
		case "!=":
			return dedupOpNe, 2, true, false
		case "<=":
			return dedupOpLe, 2, true, false
		case ">=":
			return dedupOpGe, 2, true, false
		case "&&":
			return dedupOpAnd, 2, true, false
		case "||":
			return dedupOpOr, 2, true, false
		case "+=":
			return dedupOpAddAssign, 2, true, false
		case "-=":
			return dedupOpSubAssign, 2, true, false
		case "*=":
			return dedupOpMulAssign, 2, true, false
		case "/=":
			return dedupOpDivAssign, 2, true, false
		case "%=":
			return dedupOpModAssign, 2, true, false
		case "=>":
			return dedupOpFatArrow, 2, true, false
		case "->":
			return dedupOpThinArrow, 2, true, false
		case "<-":
			return dedupOpChanArrow, 2, true, false
		case "|>":
			return dedupOpPipeArrow, 2, true, false
		case "<<":
			return dedupOpShl, 2, false, false
		case ">>":
			return dedupOpShr, 2, false, false
		case "::":
			return dedupOpScope, 2, false, false
		case "..":
			return dedupOpRange, 2, false, false
		case "**":
			return dedupOpPow, 2, false, false
		case "??":
			return dedupOpNullCoalesce, 2, false, false
		case "?.":
			return dedupOpOptChain, 2, false, false
		case "++":
			return dedupOpInc, 2, false, false
		case "--":
			return dedupOpDec, 2, false, false
		}
	}
	c := source[i]
	return dedupSingleOpBase + uint32(c), 1, c == '=' || c == '(', c == '('
}

func powUint64(base uint64, exp int) uint64 {
	result := uint64(1)
	b := base
	for e := exp; e > 0; e >>= 1 {
		if e&1 == 1 {
			result *= b
		}
		b *= b
	}
	return result
}

// computeRollingHashesInto computes rolling hashes of width W across tokens in O(len(tokens))
// time into reusable scratch slices using a stack-allocated frequency table (zero heap map allocs).
// A window is flagged valid iff it contains >= 4 distinct normalized tokens and >= 1 structural token
// (by the pigeonhole principle, every span passing validateCloneSpan contains at least one such window).
func computeRollingHashesInto(tokens []dedupToken, window int, hashes *[]uint64, valid *[]bool) {
	n := len(tokens)
	if n < window || window <= 0 {
		*hashes = (*hashes)[:0]
		*valid = (*valid)[:0]
		return
	}
	numWin := n - window + 1
	if cap(*hashes) < numWin {
		*hashes = make([]uint64, numWin)
	} else {
		*hashes = (*hashes)[:numWin]
	}
	if cap(*valid) < numWin {
		*valid = make([]bool, numWin)
	} else {
		*valid = (*valid)[:numWin]
	}

	hOut := *hashes
	vOut := *valid
	powTop := powUint64(dedupHashBase, window-1)
	var freq [dedupMaxNormID]int32
	distinct := 0
	structInWin := 0
	var h uint64

	for i := 0; i < window; i++ {
		tok := tokens[i]
		id := tok.normID
		h = h*dedupHashBase + uint64(id)
		if freq[id] == 0 {
			distinct++
		}
		freq[id]++
		if tok.isStructural() {
			structInWin++
		}
	}
	hOut[0] = h
	vOut[0] = distinct >= 4 && structInWin >= 1

	for i := 1; i < numWin; i++ {
		outTok := tokens[i-1]
		inTok := tokens[i+window-1]
		outID := outTok.normID
		inID := inTok.normID

		h = (h-uint64(outID)*powTop)*dedupHashBase + uint64(inID)

		freq[outID]--
		if freq[outID] == 0 {
			distinct--
		}
		if freq[inID] == 0 {
			distinct++
		}
		freq[inID]++

		if outTok.isStructural() {
			structInWin--
		}
		if inTok.isStructural() {
			structInWin++
		}

		hOut[i] = h
		vOut[i] = distinct >= 4 && structInWin >= 1
	}
}

// Pointer-free compact hash index (GC noscan).
type dedupIndexEntry struct {
	fileIdx int32
	tokIdx  int32
	next    int32 // -1 terminates bucket list
}

type dedupIndexHead struct {
	head  int32
	tail  int32
	count uint8
}

type dedupHashIndex struct {
	heads   map[uint64]dedupIndexHead
	entries []dedupIndexEntry
}

func newDedupHashIndex(initCap int) *dedupHashIndex {
	if initCap < 16 {
		initCap = 16
	}
	return &dedupHashIndex{
		heads:   make(map[uint64]dedupIndexHead, initCap),
		entries: make([]dedupIndexEntry, 0, initCap),
	}
}

func (idx *dedupHashIndex) add(h uint64, fileIdx, tokIdx int) {
	head, ok := idx.heads[h]
	if ok {
		if int(head.count) >= dedupMaxHashBucketSize {
			return
		}
		entryIdx := int32(len(idx.entries))
		idx.entries = append(idx.entries, dedupIndexEntry{
			fileIdx: int32(fileIdx),
			tokIdx:  int32(tokIdx),
			next:    -1,
		})
		idx.entries[head.tail].next = entryIdx
		head.tail = entryIdx
		head.count++
		idx.heads[h] = head
		return
	}
	entryIdx := int32(len(idx.entries))
	idx.entries = append(idx.entries, dedupIndexEntry{
		fileIdx: int32(fileIdx),
		tokIdx:  int32(tokIdx),
		next:    -1,
	})
	idx.heads[h] = dedupIndexHead{
		head:  entryIdx,
		tail:  entryIdx,
		count: 1,
	}
}

func (idx *dedupHashIndex) canAcceptSeeded(h uint64) bool {
	head, ok := idx.heads[h]
	return ok && int(head.count) < dedupMaxHashBucketSize
}

func (idx *dedupHashIndex) addIfSeeded(h uint64, fileIdx, tokIdx int) {
	head, ok := idx.heads[h]
	if !ok || int(head.count) >= dedupMaxHashBucketSize {
		return
	}
	entryIdx := int32(len(idx.entries))
	idx.entries = append(idx.entries, dedupIndexEntry{
		fileIdx: int32(fileIdx),
		tokIdx:  int32(tokIdx),
		next:    -1,
	})
	idx.entries[head.tail].next = entryIdx
	head.tail = entryIdx
	head.count++
	idx.heads[h] = head
}

type dedupDiagKey struct {
	peerFileIdx int32
	delta       int32 // posB - posA
}

type rawCloneMatch struct {
	fileA      int
	startTokA  int
	endTokA    int
	startLineA int
	endLineA   int

	fileB      int
	startTokB  int
	endTokB    int
	startLineB int
	endLineB   int

	tokenCount int
	isExact    bool
}

type spanRejectKind uint8

const (
	spanValid spanRejectKind = iota
	spanRejectMonotonic
	spanRejectDensityOrImport
)

// validateCloneSpan evaluates anti-noise structural invariants and exactness on a candidate clone span
// with zero heap allocations.
// Requires:
//   - at least minLines distinct non-empty token lines on both sides
//   - at least 6 distinct normalized token IDs
//   - at least 3 structural tokens across at least 2 distinct structural token kinds
//   - sufficient structural density and NOT predominantly import/package/using/include lines
func validateCloneSpan(toksA, toksB []dedupToken, sA, sB, length, minLines int) (codeLinesA, codeLinesB int, isExact bool, status spanRejectKind) {
	if length <= 0 || sA+length > len(toksA) || sB+length > len(toksB) {
		return 0, 0, false, spanRejectMonotonic
	}

	var distinctNorms [6]uint32
	distinctNormCount := 0
	var firstStructID uint32
	hasFirstStruct := false
	hasSecondStruct := false

	structCount := 0
	structLines := 0
	importLines := 0
	isExact = true

	lastLineA := int32(-1)
	lastLineB := int32(-1)
	lineIsImport := false
	lineHasStruct := false

	for k := 0; k < length; k++ {
		ta := toksA[sA+k]
		tb := toksB[sB+k]
		if ta.rawHash != tb.rawHash {
			isExact = false
		}
		if distinctNormCount < len(distinctNorms) {
			id := ta.normID
			found := false
			for j := 0; j < distinctNormCount; j++ {
				if distinctNorms[j] == id {
					found = true
					break
				}
			}
			if !found {
				distinctNorms[distinctNormCount] = id
				distinctNormCount++
			}
		}
		if ta.line != lastLineA {
			if lastLineA != -1 {
				if lineIsImport {
					importLines++
				}
				if lineHasStruct {
					structLines++
				}
			}
			codeLinesA++
			lastLineA = ta.line
			lineIsImport = ta.isImportLead()
			lineHasStruct = false
		}
		if ta.isStructural() {
			structCount++
			if !hasFirstStruct {
				firstStructID = ta.normID
				hasFirstStruct = true
			} else if !hasSecondStruct && ta.normID != firstStructID {
				hasSecondStruct = true
			}
			lineHasStruct = true
		}
		if tb.line != lastLineB {
			codeLinesB++
			lastLineB = tb.line
		}
	}
	if lastLineA != -1 {
		if lineIsImport {
			importLines++
		}
		if lineHasStruct {
			structLines++
		}
	}

	if codeLinesA < minLines || codeLinesB < minLines {
		return codeLinesA, codeLinesB, isExact, spanRejectMonotonic
	}
	if distinctNormCount < 6 {
		return codeLinesA, codeLinesB, isExact, spanRejectMonotonic
	}
	if structCount < 3 || !hasSecondStruct {
		return codeLinesA, codeLinesB, isExact, spanRejectMonotonic
	}
	// Require meaningful executable/structural density so large data literals or
	// table-driven test slices followed by a short loop header do not false-positive.
	if structCount*14 < length || structLines*4 < codeLinesA {
		return codeLinesA, codeLinesB, isExact, spanRejectDensityOrImport
	}
	// Reject import/declaration-only blocks (>50% lines start with import/from/using/include/package).
	if importLines*2 > codeLinesA {
		return codeLinesA, codeLinesB, isExact, spanRejectDensityOrImport
	}
	return codeLinesA, codeLinesB, isExact, spanValid
}

// trimSpanToStructuralCore locates the highest structural-density contiguous line sub-span
// inside [sA, eA) using single-pass O(eA-sA) zero-allocation Kadane scoring when bidirectional
// extension pulled in a diluting non-structural or import prefix/suffix (e.g. a large literal
// table or import block immediately before a real function clone).
func trimSpanToStructuralCore(toksA []dedupToken, sA, eA, sB, eB int) (int, int, int, int, bool) {
	bestSum := 0
	bestStart := sA
	bestEnd := sA
	curSum := 0
	curStart := sA

	for i := sA; i < eA; {
		ln := toksA[i].line
		lineStart := i
		lineStructs := 0
		isImp := toksA[i].isImportLead()
		for i < eA && toksA[i].line == ln {
			if toksA[i].isStructural() {
				lineStructs++
			}
			i++
		}
		lineEnd := i
		lineToks := lineEnd - lineStart

		var w int
		if isImp {
			w = -14 * lineToks
		} else {
			w = 14*lineStructs - lineToks
			if lineStructs == 0 {
				w -= 3
			}
		}

		if curSum <= 0 {
			curSum = w
			curStart = lineStart
		} else {
			curSum += w
		}
		if curSum > bestSum {
			bestSum = curSum
			bestStart = curStart
			bestEnd = lineEnd
		}
	}

	if bestSum <= 0 || bestEnd <= bestStart {
		return 0, 0, 0, 0, false
	}
	trimFront := bestStart - sA
	trimBack := eA - bestEnd
	if trimFront == 0 && trimBack == 0 {
		return 0, 0, 0, 0, false
	}
	return bestStart, bestEnd, sB + trimFront, eB - trimBack, true
}

// trimSameFileBoundaryOverlap trims boundary-line tokens cleanly when two same-file spans
// share ONLY a single boundary line (endLineLow == startLineHigh), keeping both spans
// token-aligned and verifying trimmedLen >= minTokens.
func trimSameFileBoundaryOverlap(toks []dedupToken, sA, eA, sB, eB, minTokens int) (int, int, int, int, bool) {
	aFirst := sA < sB
	lowS, lowE, highS, highE := sA, eA, sB, eB
	if !aFirst {
		lowS, lowE, highS, highE = sB, eB, sA, eA
	}
	lowEndLine := toks[lowE-1].line
	highStartLine := toks[highS].line
	if lowEndLine < highStartLine {
		return sA, eA, sB, eB, true
	}
	if lowEndLine != highStartLine {
		return 0, 0, 0, 0, false
	}

	boundaryLine := lowEndLine
	origLen := lowE - lowS

	trimEnd := 0
	for i := lowE - 1; i >= lowS && toks[i].line == boundaryLine; i-- {
		trimEnd++
	}
	trimStart := 0
	for i := highS; i < highE && toks[i].line == boundaryLine; i++ {
		trimStart++
	}

	if trimEnd <= trimStart {
		if origLen-trimEnd < minTokens {
			return 0, 0, 0, 0, false
		}
		lowE -= trimEnd
		highE -= trimEnd
	} else {
		if origLen-trimStart < minTokens {
			return 0, 0, 0, 0, false
		}
		lowS += trimStart
		highS += trimStart
	}

	if toks[lowE-1].line >= toks[highS].line {
		return 0, 0, 0, 0, false
	}
	if aFirst {
		return lowS, lowE, highS, highE, true
	}
	return highS, highE, lowS, lowE, true
}

func extractRedactedSnippetFromFile(tf *tokenizedFile, startLine, endLine int) string {
	if len(tf.lines) > 0 {
		return ExtractRedactedSnippet(tf.lines, startLine, endLine)
	}
	if len(tf.sparseLines) == 0 || startLine <= 0 || startLine > endLine {
		return ""
	}
	idx := sort.Search(len(tf.sparseLines), func(i int) bool {
		return tf.sparseLines[i].line >= startLine
	})
	var selected [3]string
	collected := 0
	for idx < len(tf.sparseLines) && tf.sparseLines[idx].line <= endLine && collected < 3 {
		trimmed := strings.TrimSpace(tf.sparseLines[idx].text)
		idx++
		if trimmed == "" {
			continue
		}
		selected[collected] = trimmed
		collected++
	}
	if collected == 0 {
		return ""
	}
	return compactSnippetLines(selected[:collected])
}

// dedupLoadState tracks scan-wide I/O budgets and case-insensitive/same-file duplicate tracking
// shared across priority path loading, repo directory walking, and synthetic missing diff files.
type dedupLoadState struct {
	resolvedRoot    string
	fileCount       int
	totalBytes      int64
	visitedDirs     int
	visitedEntries  int
	truncated       bool
	loadedPaths     map[string]bool
	loadedByLower   map[string][]os.FileInfo
	caseInsensitive bool
}

func newDedupLoadState(caseInsensitive bool) *dedupLoadState {
	return &dedupLoadState{
		loadedPaths:     make(map[string]bool),
		loadedByLower:   make(map[string][]os.FileInfo),
		caseInsensitive: caseInsensitive,
	}
}

func (s *dedupLoadState) budgetExhausted() bool {
	if s.fileCount >= dedupMaxRepoFiles || s.totalBytes >= dedupMaxRepoTotalBytes {
		s.truncated = true
		return true
	}
	return false
}

func (s *dedupLoadState) isLoaded(relPath string, curInfo os.FileInfo) bool {
	if s.loadedPaths[relPath] {
		return true
	}
	lower := strings.ToLower(relPath)
	prevs := s.loadedByLower[lower]
	if len(prevs) == 0 {
		return false
	}
	if s.caseInsensitive {
		return true
	}
	if curInfo != nil {
		for _, prevInfo := range prevs {
			if prevInfo != nil && os.SameFile(prevInfo, curInfo) {
				return true
			}
		}
	}
	return false
}

func (s *dedupLoadState) markLoaded(relPath string, info os.FileInfo) {
	s.loadedPaths[relPath] = true
	lower := strings.ToLower(relPath)
	s.loadedByLower[lower] = append(s.loadedByLower[lower], info)
}

// loadRepoFile opens and tokenizes a single regular UTF-8 source file strictly inside openRoot,
// charging attempted reads against state budgets even when rejected for NUL/invalid-UTF-8/empty.
func loadRepoFile(
	openRoot *os.Root,
	openRel string,
	relPath string,
	knownLinfo os.FileInfo,
	state *dedupLoadState,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
	needProd bool,
	needTest bool,
	keepLines bool,
	extraFileMatcher func(relPath string) bool,
	onRawFile func(relPath, partition, content string),
	fromRepoWalk bool,
) (tokenizedFile, bool) {
	if state.budgetExhausted() {
		return tokenizedFile{}, false
	}
	if state.isLoaded(relPath, knownLinfo) {
		return tokenizedFile{}, false
	}
	style, hasDedupStyle := dedupLexStyleForPath(relPath)
	isExtra := false
	if !hasDedupStyle {
		if extraFileMatcher != nil && extraFileMatcher(relPath) {
			isExtra = true
		} else {
			return tokenizedFile{}, false
		}
	}
	if len(normExempt) > 0 && IsPathExempt(relPath, normExempt) {
		return tokenizedFile{}, false
	}
	if ignoreMatcher != nil && ignoreMatcher.Match(relPath) {
		return tokenizedFile{}, false
	}
	part := ClassifyDedupPartition(relPath)
	wantTokens := hasDedupStyle && ((part == PartitionProd && needProd) || (part == PartitionTest && needTest))
	wantRaw := onRawFile != nil && (hasDedupStyle || isExtra)
	if !wantTokens && !wantRaw {
		return tokenizedFile{}, false
	}

	remainingBytes := dedupMaxRepoTotalBytes - state.totalBytes
	if remainingBytes <= 0 {
		state.truncated = true
		return tokenizedFile{}, false
	}
	limitBytes := min(dedupMaxFileBytes, remainingBytes)

	if knownLinfo != nil {
		if knownLinfo.Size() <= 0 {
			return tokenizedFile{}, false
		}
		if knownLinfo.Size() > limitBytes {
			state.truncated = true
			return tokenizedFile{}, false
		}
	}

	f, finfo, openErr := fsutil.OpenRegularInOpenRoot(openRoot, openRel)
	if openErr != nil {
		return tokenizedFile{}, false
	}
	defer f.Close()

	if state.isLoaded(relPath, finfo) {
		return tokenizedFile{}, false
	}
	state.markLoaded(relPath, finfo)

	if finfo.Size() > limitBytes {
		state.fileCount++
		state.totalBytes += min(finfo.Size(), limitBytes)
		state.truncated = true
		return tokenizedFile{}, false
	}

	data, readErr := io.ReadAll(io.LimitReader(f, limitBytes+1))
	if fromRepoWalk {
		notifyDedupRepoWalkFileRead(state.resolvedRoot, relPath)
	}
	// Always charge attempted reads against scan I/O budgets even when rejected below.
	state.fileCount++
	charged := int64(len(data))
	if charged == 0 && finfo.Size() > 0 {
		charged = min(finfo.Size(), limitBytes)
	}
	state.totalBytes += charged

	if int64(len(data)) > limitBytes {
		state.truncated = true
		return tokenizedFile{}, false
	}
	if readErr != nil || len(data) == 0 ||
		bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return tokenizedFile{}, false
	}

	normContent := normalizeLineEndings(string(data))
	if onRawFile != nil {
		onRawFile(relPath, part, normContent)
	}
	if !wantTokens {
		return tokenizedFile{}, false
	}

	toks := tokenizeSource(normContent, style, nil)
	if len(toks) == 0 {
		return tokenizedFile{}, false
	}

	tf := tokenizedFile{
		path:      relPath,
		partition: part,
		tokens:    toks,
	}
	if keepLines {
		tf.lines = strings.Split(normContent, "\n")
	}
	return tf, true
}

// walkRepoSourceFilesStreaming traverses rootHandle strictly via os.Root, bounding visited
// directories and entries, pruning test directories when !needTest, opening leaf files
// directly on dirRoot (O(1) syscalls), and passing each loaded file to onFile.
func walkRepoSourceFilesStreaming(
	rootHandle *os.Root,
	state *dedupLoadState,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
	needProd bool,
	needTest bool,
	keepLines bool,
	extraFileMatcher func(relPath string) bool,
	onRawFile func(relPath, partition, content string),
	onFile func(tf tokenizedFile),
) {
	if rootHandle == nil || (!needProd && !needTest && extraFileMatcher == nil && onRawFile == nil) || state.budgetExhausted() {
		return
	}

	var walkDir func(dirRoot *os.Root, relDir string, depth int)
	walkDir = func(dirRoot *os.Root, relDir string, depth int) {
		if depth > dedupMaxDirDepth {
			state.truncated = true
			return
		}
		if state.budgetExhausted() {
			return
		}
		if state.visitedDirs >= dedupMaxVisitedDirs || state.visitedEntries >= dedupMaxVisitedEntries {
			state.truncated = true
			return
		}
		state.visitedDirs++

		df, openErr := dirRoot.Open(".")
		if openErr != nil {
			return
		}
		remainingEntries := dedupMaxVisitedEntries - state.visitedEntries
		entries, readErr := df.ReadDir(remainingEntries)
		_ = df.Close()
		state.visitedEntries += len(entries)
		if readErr == nil && len(entries) >= remainingEntries {
			state.truncated = true
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, ent := range entries {
			if state.budgetExhausted() {
				return
			}
			name := ent.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}

			linfo, lerr := dirRoot.Lstat(name)
			if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
				continue
			}

			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}

			if linfo.IsDir() {
				if state.visitedDirs >= dedupMaxVisitedDirs || state.visitedEntries >= dedupMaxVisitedEntries {
					state.truncated = true
					continue
				}
				lowerName := strings.ToLower(name)
				if dedupBuiltInSkipDirs[lowerName] {
					continue
				}
				if !needTest && extraFileMatcher == nil && onRawFile == nil && dedupTestDirSegments[lowerName] {
					continue
				}
				if len(normExempt) > 0 && IsPathExempt(relPath, normExempt) {
					continue
				}
				childRoot, cerr := dirRoot.OpenRoot(name)
				if cerr != nil {
					continue
				}
				cinfo, serr := childRoot.Stat(".")
				if serr != nil || fsutil.IsInfoSymlinkOrJunction(cinfo) || !cinfo.IsDir() || !os.SameFile(linfo, cinfo) {
					_ = childRoot.Close()
					continue
				}
				walkDir(childRoot, relPath, depth+1)
				_ = childRoot.Close()
				continue
			}

			if !linfo.Mode().IsRegular() {
				continue
			}
			if tf, ok := loadRepoFile(dirRoot, name, relPath, linfo, state, normExempt, ignoreMatcher, needProd, needTest, keepLines, extraFileMatcher, onRawFile, true); ok {
				onFile(tf)
			}
		}
	}

	walkDir(rootHandle, "", 0)
}

func buildHashIndex(files []tokenizedFile, window int) *dedupHashIndex {
	totalWins := 0
	for i := range files {
		if len(files[i].tokens) >= window {
			totalWins += len(files[i].tokens) - window + 1
		}
	}
	index := newDedupHashIndex(min(totalWins, 65536))
	var scratchHashes []uint64
	var scratchValid []bool
	for fi := range files {
		computeRollingHashesInto(files[fi].tokens, window, &scratchHashes, &scratchValid)
		for pos, h := range scratchHashes {
			if !scratchValid[pos] {
				continue
			}
			index.add(h, fi, pos)
		}
	}
	return index
}

// verifyAndExtendBidirectional verifies the initial W-token window and extends both
// left and right to true maximal normalized bounds [startA, endA) and [startB, endB).
func verifyAndExtendBidirectional(
	toksA, toksB []dedupToken,
	posA, posB, window int,
	sameFile bool,
) (startA, endA, startB, endB, cmpUsed int, ok bool) {
	if posA+window > len(toksA) || posB+window > len(toksB) {
		return 0, 0, 0, 0, 0, false
	}
	var absDelta int
	if sameFile {
		if posA == posB {
			return 0, 0, 0, 0, 0, false
		}
		if posA < posB {
			absDelta = posB - posA
		} else {
			absDelta = posA - posB
		}
		if absDelta < window {
			return 0, 0, 0, 0, 0, false
		}
	}

	// Verify exact normalized match across the initial W-token window (zero hash-collision FPs).
	for k := 0; k < window; k++ {
		if toksA[posA+k].normID != toksB[posB+k].normID {
			return 0, 0, 0, 0, k + 1, false
		}
	}
	cmpUsed = window
	startA, endA = posA, posA+window
	startB, endB = posB, posB+window

	// Extend left to true maximal start.
	for startA > 0 && startB > 0 {
		if sameFile && endA-startA >= absDelta {
			break
		}
		cmpUsed++
		if toksA[startA-1].normID != toksB[startB-1].normID {
			break
		}
		startA--
		startB--
	}

	// Extend right to true maximal end.
	for endA < len(toksA) && endB < len(toksB) {
		if sameFile && endA-startA >= absDelta {
			break
		}
		cmpUsed++
		if toksA[endA].normID != toksB[endB].normID {
			break
		}
		endA++
		endB++
	}

	return startA, endA, startB, endB, cmpUsed, true
}

func sortedLineNumbers(addedLines map[int]bool) []int {
	if len(addedLines) == 0 {
		return nil
	}
	out := make([]int, 0, len(addedLines))
	for ln := range addedLines {
		out = append(out, ln)
	}
	sort.Ints(out)
	return out
}

func hasAddedLineInRange(sortedAdded []int, startLine, endLine int) bool {
	if len(sortedAdded) == 0 || startLine > endLine {
		return false
	}
	idx := sort.SearchInts(sortedAdded, startLine)
	return idx < len(sortedAdded) && sortedAdded[idx] <= endLine
}

func buildLowerAddedByPath(addedByPath map[string]map[int]bool) map[string]map[int]bool {
	lower := make(map[string]map[int]bool, len(addedByPath))
	for p, lines := range addedByPath {
		k := strings.ToLower(p)
		existing := lower[k]
		if existing == nil {
			copied := make(map[int]bool, len(lines))
			for ln := range lines {
				copied[ln] = true
			}
			lower[k] = copied
		} else {
			for ln := range lines {
				existing[ln] = true
			}
		}
	}
	return lower
}

func lookupAddedLinesForFile(
	relPath string,
	addedByPath map[string]map[int]bool,
	lowerAddedByPath map[string]map[int]bool,
	caseInsensitive bool,
) map[int]bool {
	if caseInsensitive {
		if lowerAddedByPath != nil {
			return lowerAddedByPath[strings.ToLower(relPath)]
		}
	}
	return addedByPath[relPath]
}

type parsedDiffDedupInput struct {
	addedByPath     map[string]map[int]bool
	addedTextByPath map[string]map[int]string
	needProd        bool
	needTest        bool
}

func parseDiffDedupAddedLines(
	diffText string,
	repoSubpath string,
	caseInsensitiveSubpath bool,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
) parsedDiffDedupInput {
	out := parsedDiffDedupInput{
		addedByPath:     make(map[string]map[int]bool),
		addedTextByPath: make(map[string]map[int]string),
	}
	if diffText == "" {
		return out
	}

	totalTrackedTextLines := 0
	var totalTrackedTextBytes int64

	lastPath := ""
	lastEligible := false
	hasLast := false

	walkDiffAddedLines(diffText, repoSubpath, caseInsensitiveSubpath, func(entry DiffAddedLine) bool {
		if !hasLast || entry.Path != lastPath {
			lastPath = entry.Path
			lastEligible = isDedupEligiblePath(entry.Path, normExempt, ignoreMatcher)
			hasLast = true
		}
		if !lastEligible {
			return true
		}
		m := out.addedByPath[entry.Path]
		if m == nil {
			m = make(map[int]bool)
			out.addedByPath[entry.Path] = m
			if ClassifyDedupPartition(entry.Path) == PartitionTest {
				out.needTest = true
			} else {
				out.needProd = true
			}
		}
		m[entry.Line] = true
		if totalTrackedTextLines < dedupMaxSyntheticTotalLines &&
			totalTrackedTextBytes+int64(len(entry.Text)) <= dedupMaxRepoTotalBytes {
			tm := out.addedTextByPath[entry.Path]
			if tm == nil {
				tm = make(map[int]string)
				out.addedTextByPath[entry.Path] = tm
			}
			if _, exists := tm[entry.Line]; !exists {
				totalTrackedTextLines++
			}
			tm[entry.Line] = entry.Text
			totalTrackedTextBytes += int64(len(entry.Text))
		}
		return true
	})

	return out
}

func hasQualifyingSeedFile(files []tokenizedFile, minLines, minTokens int) bool {
	for i := range files {
		toks := files[i].tokens
		if len(toks) < minTokens {
			continue
		}
		if int(toks[len(toks)-1].line-toks[0].line+1) >= minLines {
			return true
		}
	}
	return false
}

// ScanDiffDedup runs diff-scoped Tier 1 Type-1/Type-2 structural duplication detection
// (diff-vs-diff, same-file, and diff-vs-existing-repo) across prod and test partitions.
// Always returns a non-nil slice of advisory WARN PrescreenFindings with redacted snippets.
func ScanDiffDedup(
	repoRoot string,
	diffText string,
	repoSubpath string,
	caseInsensitiveSubpath bool,
	cfg DedupConfig,
) []PrescreenFinding {
	findings := []PrescreenFinding{}
	if diffText == "" {
		return findings
	}

	cfg = normalizeDedupConfig(cfg)
	normExempt := NormalizeExemptPatterns(cfg.ExemptPatterns)
	ignoreMatcher := gitutil.CompileBlockedStagedGlobs(cfg.IgnoreGlobs)

	// 1. Parse added lines per eligible source file in O(len(diffText)).
	diffInput := parseDiffDedupAddedLines(diffText, repoSubpath, caseInsensitiveSubpath, normExempt, ignoreMatcher)

	// O(1) fast path: no eligible source files had added lines -> skip repo walk entirely.
	if len(diffInput.addedByPath) == 0 {
		return findings
	}

	var lowerAddedByPath map[string]map[int]bool
	if caseInsensitiveSubpath {
		lowerAddedByPath = buildLowerAddedByPath(diffInput.addedByPath)
	}

	var rootHandle *os.Root
	var resolvedRoot string
	if repoRoot != "" {
		if rr, err := fsutil.ResolveDirStrictCycles(repoRoot); err == nil {
			if rh, rerr := os.OpenRoot(rr); rerr == nil {
				resolvedRoot = rr
				rootHandle = rh
				defer rootHandle.Close()
			}
		}
	}

	state := newDedupLoadState(caseInsensitiveSubpath)
	state.resolvedRoot = resolvedRoot

	// 2. Phase 1: Load diff-touched priority paths FIRST (retaining lines ONLY for diff-touched files).
	priorityPaths := make([]string, 0, len(diffInput.addedByPath))
	for p := range diffInput.addedByPath {
		priorityPaths = append(priorityPaths, p)
	}
	sort.Strings(priorityPaths)

	var prodFiles []tokenizedFile
	var testFiles []tokenizedFile

	if rootHandle != nil {
		for _, relPath := range priorityPaths {
			if tf, ok := loadRepoFile(rootHandle, relPath, relPath, nil, state, normExempt, ignoreMatcher, diffInput.needProd, diffInput.needTest, true, nil, nil, false); ok {
				if tf.partition == PartitionTest {
					testFiles = append(testFiles, tf)
				} else {
					prodFiles = append(prodFiles, tf)
				}
			}
		}
	}

	// Bounded sparse fallback for synthetic diff-only invocations where a diff path does not exist on disk
	// (strictly skips any path that exists on disk as symlink/junction/non-regular/binary/oversized).
	addSyntheticMissingDiffFiles(
		rootHandle,
		diffInput.addedByPath,
		diffInput.addedTextByPath,
		state,
		cfg,
		&prodFiles,
		&testFiles,
	)

	sort.Slice(prodFiles, func(i, j int) bool { return prodFiles[i].path < prodFiles[j].path })
	sort.Slice(testFiles, func(i, j int) bool { return testFiles[i].path < testFiles[j].path })

	numDiffProd := len(prodFiles)
	numDiffTest := len(testFiles)

	// 3. Phase 2: Seed hash indices from ALL valid windows of diff-touched files.
	var prodSeedIndex *dedupHashIndex
	var testSeedIndex *dedupHashIndex
	if hasQualifyingSeedFile(prodFiles, cfg.MinLines, cfg.MinTokens) {
		prodSeedIndex = buildHashIndex(prodFiles, cfg.MinTokens)
	}
	if hasQualifyingSeedFile(testFiles, cfg.TestMinLines, cfg.MinTokens) {
		testSeedIndex = buildHashIndex(testFiles, cfg.MinTokens)
	}

	streamProd := prodSeedIndex != nil && len(prodSeedIndex.heads) > 0
	streamTest := testSeedIndex != nil && len(testSeedIndex.heads) > 0

	// 4. Phase 3: Diff-guided streaming of untouched repo files one-by-one.
	// Never retains lines, hashes, or hashValid for untouched files; discards non-matching files immediately.
	if rootHandle != nil && (streamProd || streamTest) {
		var scratchHashes []uint64
		var scratchValid []bool
		var matchedPos []int32

		walkRepoSourceFilesStreaming(
			rootHandle,
			state,
			normExempt,
			ignoreMatcher,
			streamProd,
			streamTest,
			false, // never retain lines for untouched files
			nil,
			nil,
			func(tf tokenizedFile) {
				var seedIdx *dedupHashIndex
				var targetFiles *[]tokenizedFile
				if tf.partition == PartitionTest {
					seedIdx = testSeedIndex
					targetFiles = &testFiles
				} else {
					seedIdx = prodSeedIndex
					targetFiles = &prodFiles
				}
				if seedIdx == nil || len(tf.tokens) < cfg.MinTokens {
					return
				}

				computeRollingHashesInto(tf.tokens, cfg.MinTokens, &scratchHashes, &scratchValid)
				matchedPos = matchedPos[:0]
				for pos, h := range scratchHashes {
					if scratchValid[pos] && seedIdx.canAcceptSeeded(h) {
						matchedPos = append(matchedPos, int32(pos))
					}
				}
				if len(matchedPos) == 0 {
					return
				}

				fileIdx := len(*targetFiles)
				*targetFiles = append(*targetFiles, tf)
				for _, pos := range matchedPos {
					seedIdx.addIfSeeded(scratchHashes[pos], fileIdx, int(pos))
				}
			},
		)
	}

	// 5. Phase 4: Scan diff-touched files against seeded index with scan-wide comparison budget.
	totalCmpBudget := dedupMaxTotalTokenCmp
	if streamProd {
		findings = append(findings, scanPartitionDiffDedup(
			prodFiles, numDiffProd, prodSeedIndex, diffInput.addedByPath, lowerAddedByPath,
			caseInsensitiveSubpath, cfg.MinLines, cfg.MinTokens, maxFindingsPerCategory-len(findings), &totalCmpBudget,
		)...)
	}
	if streamTest && len(findings) < maxFindingsPerCategory && totalCmpBudget > 0 {
		findings = append(findings, scanPartitionDiffDedup(
			testFiles, numDiffTest, testSeedIndex, diffInput.addedByPath, lowerAddedByPath,
			caseInsensitiveSubpath, cfg.TestMinLines, cfg.MinTokens, maxFindingsPerCategory-len(findings), &totalCmpBudget,
		)...)
	}

	sortPrescreenFindingsDeterministic(findings)
	if len(findings) > maxFindingsPerCategory {
		findings = findings[:maxFindingsPerCategory]
	}
	return findings
}

func sanitizeSyntheticDiffLine(raw string) string {
	if strings.IndexByte(raw, '\r') < 0 && strings.IndexByte(raw, '\n') < 0 {
		return raw
	}
	b := []byte(raw)
	for i, c := range b {
		if c == '\r' || c == '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

func addSyntheticMissingDiffFiles(
	rootHandle *os.Root,
	addedByPath map[string]map[int]bool,
	addedTextByPath map[string]map[int]string,
	state *dedupLoadState,
	cfg DedupConfig,
	prodFiles *[]tokenizedFile,
	testFiles *[]tokenizedFile,
) {
	if state.budgetExhausted() {
		return
	}

	missingPaths := make([]string, 0)
	for p := range addedByPath {
		if state.isLoaded(p, nil) {
			continue
		}
		// Never synthesize if the path exists on disk (e.g. skipped because symlink, binary, or oversized).
		if rootHandle != nil {
			_, lerr := rootHandle.Lstat(p)
			if lerr == nil || !errors.Is(lerr, os.ErrNotExist) {
				continue
			}
		}
		missingPaths = append(missingPaths, p)
	}
	sort.Strings(missingPaths)

	synthLinesUsed := 0
	for _, p := range missingPaths {
		if state.budgetExhausted() || synthLinesUsed >= dedupMaxSyntheticTotalLines {
			break
		}
		if state.isLoaded(p, nil) {
			continue
		}
		style, ok := dedupLexStyleForPath(p)
		if !ok {
			continue
		}
		textMap := addedTextByPath[p]
		if len(textMap) == 0 {
			continue
		}

		part := ClassifyDedupPartition(p)
		partMinLines := cfg.MinLines
		if part == PartitionTest {
			partMinLines = cfg.TestMinLines
		}
		if len(textMap) < partMinLines {
			continue
		}

		lineNums := make([]int, 0, len(textMap))
		for ln := range textMap {
			if ln >= 1 {
				lineNums = append(lineNums, ln)
			}
		}
		if len(lineNums) < partMinLines {
			continue
		}
		sort.Ints(lineNums)

		maxAllowed := min(dedupMaxSyntheticLinesPerFile, dedupMaxSyntheticTotalLines-synthLinesUsed)
		if len(lineNums) > maxAllowed {
			lineNums = lineNums[:maxAllowed]
		}
		if len(lineNums) < partMinLines {
			continue
		}

		remainingBytes := dedupMaxRepoTotalBytes - state.totalBytes
		limitBytes := min(dedupMaxFileBytes, remainingBytes)
		if limitBytes <= 0 {
			break
		}

		var totalLen int64
		hasNUL := false
		for i, ln := range lineNums {
			txt := textMap[ln]
			if strings.IndexByte(txt, 0) >= 0 {
				hasNUL = true
				break
			}
			totalLen += int64(len(txt))
			if i > 0 {
				totalLen++ // '\n' separator
			}
			if totalLen > limitBytes {
				break
			}
		}
		if hasNUL || totalLen == 0 || totalLen > limitBytes {
			continue
		}

		sparse := make([]sparseSourceLine, len(lineNums))
		var joinedBuilder strings.Builder
		joinedBuilder.Grow(int(totalLen))
		for i, ln := range lineNums {
			clean := sanitizeSyntheticDiffLine(textMap[ln])
			sparse[i] = sparseSourceLine{line: ln, text: clean}
			if i > 0 {
				joinedBuilder.WriteByte('\n')
			}
			joinedBuilder.WriteString(clean)
		}

		joined := joinedBuilder.String()
		state.fileCount++
		state.totalBytes += int64(len(joined))
		synthLinesUsed += len(sparse)
		state.markLoaded(p, nil)

		if !utf8.ValidString(joined) {
			continue
		}
		toks := tokenizeSource(joined, style, lineNums)
		if len(toks) == 0 {
			continue
		}
		tf := tokenizedFile{
			path:        p,
			partition:   part,
			sparseLines: sparse,
			tokens:      toks,
		}
		if part == PartitionTest {
			*testFiles = append(*testFiles, tf)
		} else {
			*prodFiles = append(*prodFiles, tf)
		}
	}
}

func scanPartitionDiffDedup(
	files []tokenizedFile,
	numDiffFiles int,
	index *dedupHashIndex,
	addedByPath map[string]map[int]bool,
	lowerAddedByPath map[string]map[int]bool,
	caseInsensitive bool,
	minLines int,
	minTokens int,
	maxOut int,
	totalCmpBudget *int,
) []PrescreenFinding {
	if numDiffFiles <= 0 || len(files) == 0 || index == nil || len(index.heads) == 0 || maxOut <= 0 || *totalCmpBudget <= 0 {
		return nil
	}

	type acceptedPair struct {
		path1      string
		startLine1 int
		endLine1   int
		path2      string
		startLine2 int
		endLine2   int
	}
	accepted := make([]acceptedPair, 0, 16)

	isRedundantPair := func(pA string, sA, eA int, pB string, sB, eB int) bool {
		// Canonicalize unordered pair so diff-vs-diff mirror pairs coalesce cleanly.
		c1Path, c1Start, c1End := pA, sA, eA
		c2Path, c2Start, c2End := pB, sB, eB
		if c2Path < c1Path || (c2Path == c1Path && c2Start < c1Start) {
			c1Path, c1Start, c1End, c2Path, c2Start, c2End = c2Path, c2Start, c2End, c1Path, c1Start, c1End
		}
		for _, prev := range accepted {
			if prev.path1 == c1Path && prev.path2 == c2Path &&
				rangesOverlapSignificantly(prev.startLine1, prev.endLine1, c1Start, c1End) &&
				rangesOverlapSignificantly(prev.startLine2, prev.endLine2, c2Start, c2End) {
				return true
			}
		}
		return false
	}

	recordPair := func(pA string, sA, eA int, pB string, sB, eB int) {
		c1Path, c1Start, c1End := pA, sA, eA
		c2Path, c2Start, c2End := pB, sB, eB
		if c2Path < c1Path || (c2Path == c1Path && c2Start < c1Start) {
			c1Path, c1Start, c1End, c2Path, c2Start, c2End = c2Path, c2Start, c2End, c1Path, c1Start, c1End
		}
		accepted = append(accepted, acceptedPair{
			path1: c1Path, startLine1: c1Start, endLine1: c1End,
			path2: c2Path, startLine2: c2Start, endLine2: c2End,
		})
	}

	findings := make([]PrescreenFinding, 0)
	var scratchHashes []uint64
	var scratchValid []bool
	visitedDiag := make(map[dedupDiagKey]int, 256)
	peerCmpUsed := make(map[int]int, 32)

	for fi := 0; fi < numDiffFiles && len(findings) < maxOut && *totalCmpBudget > 0; fi++ {
		fA := &files[fi]
		addedLines := lookupAddedLinesForFile(fA.path, addedByPath, lowerAddedByPath, caseInsensitive)
		if len(addedLines) == 0 || len(fA.tokens) < minTokens {
			continue
		}
		sortedAdded := sortedLineNumbers(addedLines)
		computeRollingHashesInto(fA.tokens, minTokens, &scratchHashes, &scratchValid)
		if len(scratchHashes) == 0 {
			continue
		}

		clear(visitedDiag)
		clear(peerCmpUsed)
		cmpBudget := dedupMaxTokenCmpPerFile

		for posA := 0; posA < len(scratchHashes) && len(findings) < maxOut && cmpBudget > 0 && *totalCmpBudget > 0; {
			if !scratchValid[posA] {
				posA++
				continue
			}
			head, ok := index.heads[scratchHashes[posA]]
			if !ok || head.count < 2 {
				posA++
				continue
			}

			var best *rawCloneMatch
			for eIdx := head.head; eIdx != -1; eIdx = index.entries[eIdx].next {
				if cmpBudget <= 0 || *totalCmpBudget <= 0 {
					break
				}
				cand := index.entries[eIdx]
				fj := int(cand.fileIdx)
				posB := int(cand.tokIdx)
				sameFile := fi == fj
				if sameFile && posA == posB {
					continue
				}
				if peerCmpUsed[fj] >= dedupMaxTokenCmpPerPeer {
					continue
				}

				dk := dedupDiagKey{peerFileIdx: int32(fj), delta: int32(posB - posA)}
				if posA < visitedDiag[dk] {
					continue
				}

				fB := &files[fj]
				sA, eA, sB, eB, cmpUsed, matched := verifyAndExtendBidirectional(fA.tokens, fB.tokens, posA, posB, minTokens, sameFile)
				cmpBudget -= cmpUsed
				*totalCmpBudget -= cmpUsed
				peerCmpUsed[fj] += cmpUsed
				if !matched {
					continue
				}
				if eA > visitedDiag[dk] {
					visitedDiag[dk] = eA
				}

				if sameFile {
					var trimOK bool
					sA, eA, sB, eB, trimOK = trimSameFileBoundaryOverlap(fA.tokens, sA, eA, sB, eB, minTokens)
					if !trimOK {
						continue
					}
				}

				matchLen := eA - sA
				if matchLen < minTokens {
					continue
				}

				startLineA := int(fA.tokens[sA].line)
				endLineA := int(fA.tokens[eA-1].line)
				if endLineA-startLineA+1 < minLines {
					continue
				}
				if !hasAddedLineInRange(sortedAdded, startLineA, endLineA) {
					continue
				}

				startLineB := int(fB.tokens[sB].line)
				endLineB := int(fB.tokens[eB-1].line)
				if endLineB-startLineB+1 < minLines {
					continue
				}
				if sameFile && rangesOverlap(startLineA, endLineA, startLineB, endLineB) {
					continue
				}

				_, _, isExact, status := validateCloneSpan(fA.tokens, fB.tokens, sA, sB, matchLen, minLines)
				if status == spanRejectDensityOrImport {
					if tsA, teA, tsB, teB, okTrim := trimSpanToStructuralCore(fA.tokens, sA, eA, sB, eB); okTrim && teA-tsA >= minTokens {
						tStartLineA := int(fA.tokens[tsA].line)
						tEndLineA := int(fA.tokens[teA-1].line)
						tStartLineB := int(fB.tokens[tsB].line)
						tEndLineB := int(fB.tokens[teB-1].line)
						if tEndLineA-tStartLineA+1 >= minLines &&
							tEndLineB-tStartLineB+1 >= minLines &&
							hasAddedLineInRange(sortedAdded, tStartLineA, tEndLineA) &&
							(!sameFile || !rangesOverlap(tStartLineA, tEndLineA, tStartLineB, tEndLineB)) {
							_, _, tExact, tStatus := validateCloneSpan(fA.tokens, fB.tokens, tsA, tsB, teA-tsA, minLines)
							if tStatus == spanValid {
								sA, eA, sB, eB = tsA, teA, tsB, teB
								matchLen = teA - tsA
								startLineA, endLineA = tStartLineA, tEndLineA
								startLineB, endLineB = tStartLineB, tEndLineB
								isExact = tExact
								status = spanValid
							}
						}
					}
				}
				if status != spanValid {
					continue
				}

				if isRedundantPair(fA.path, startLineA, endLineA, fB.path, startLineB, endLineB) {
					continue
				}

				m := &rawCloneMatch{
					fileA:      fi,
					startTokA:  sA,
					endTokA:    eA,
					startLineA: startLineA,
					endLineA:   endLineA,
					fileB:      fj,
					startTokB:  sB,
					endTokB:    eB,
					startLineB: startLineB,
					endLineB:   endLineB,
					tokenCount: matchLen,
					isExact:    isExact,
				}
				if isBetterCloneMatch(m, best, files) {
					best = m
				}
			}

			if best != nil {
				fB := &files[best.fileB]
				recordPair(fA.path, best.startLineA, best.endLineA, fB.path, best.startLineB, best.endLineB)

				ruleID := DedupRuleType2Normalized
				label := "Type-2 normalized duplicate"
				if best.isExact {
					ruleID = DedupRuleType1Exact
					label = "Type-1 exact duplicate"
				}
				lineSpan := best.endLineA - best.startLineA + 1
				summary := RedactSecretsInText(fmt.Sprintf(
					"%s (%d lines, %d tokens) also at %s:%d-%d",
					label, lineSpan, best.tokenCount, fB.path, best.startLineB, best.endLineB,
				))
				snippet := extractRedactedSnippetFromFile(fA, best.startLineA, best.endLineA)
				findings = append(findings, PrescreenFinding{
					Category: CategoryDedup,
					RuleID:   ruleID,
					Severity: SeverityWarn,
					Path:     fA.path,
					Line:     intPtr(best.startLineA),
					Summary:  summary,
					Snippet:  snippet,
				})
				nextPos := best.endTokA
				if nextPos <= posA {
					nextPos = posA + 1
				}
				posA = nextPos
				continue
			}

			posA++
		}
	}

	return findings
}

func isBetterCloneMatch(cand, cur *rawCloneMatch, files []tokenizedFile) bool {
	if cur == nil {
		return true
	}
	if cand.tokenCount != cur.tokenCount {
		return cand.tokenCount > cur.tokenCount
	}
	if cand.isExact != cur.isExact {
		return cand.isExact
	}
	pC := files[cand.fileB].path
	pCur := files[cur.fileB].path
	if pC != pCur {
		return pC < pCur
	}
	return cand.startLineB < cur.startLineB
}

func rangesOverlap(s1, e1, s2, e2 int) bool {
	return s1 <= e2 && s2 <= e1
}

func rangesOverlapSignificantly(s1, e1, s2, e2 int) bool {
	if !rangesOverlap(s1, e1, s2, e2) {
		return false
	}
	ovStart := max(s1, s2)
	ovEnd := min(e1, e2)
	ov := ovEnd - ovStart + 1
	len1 := e1 - s1 + 1
	len2 := e2 - s2 + 1
	minLen := min(len1, len2)
	return ov*2 >= minLen
}

func sortPrescreenFindingsDeterministic(findings []PrescreenFinding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		li, lj := 0, 0
		if findings[i].Line != nil {
			li = *findings[i].Line
		}
		if findings[j].Line != nil {
			lj = *findings[j].Line
		}
		if li != lj {
			return li < lj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Summary < findings[j].Summary
	})
}

// DiffDedupFusionOptions enables fusing diff-scoped `dedup_prescreen` onto the same
// single os.Root repository walk performed by ScanRepoDedupClustersAndDiffWithOptions.
type DiffDedupFusionOptions struct {
	DiffText               string
	RepoSubpath            string
	CaseInsensitiveSubpath bool
}

// RepoDedupScanOptions configures ScanRepoDedupClustersWithOptions and
// ScanRepoDedupClustersAndDiffWithOptions so Stage 3 (`internal/simplify`) can share
// a single bounded os.Root repository walk across clone detection, AST-free detectors,
// and optional diff-scoped dedup_prescreen without re-reading every file from disk.
type RepoDedupScanOptions struct {
	CaseInsensitive  bool
	SeedPaths        []string
	ExtraFileMatcher func(relPath string) bool
	OnFile           func(relPath, partition, content string)
	OnWalkComplete   func()
	DiffPrescreen    *DiffDedupFusionOptions
}

// ScanRepoDedupClusters performs whole-repository Tier 1 Type-1/Type-2 structural
// clone detection grouped into deterministic CloneClusters across prod and test
// partitions. Exported for direct reuse by Stage 3 (`internal/simplify`).
func ScanRepoDedupClusters(repoRoot string, cfg DedupConfig) []CloneCluster {
	clusters, _ := ScanRepoDedupClustersWithOptions(repoRoot, cfg, RepoDedupScanOptions{})
	return clusters
}

// ScanRepoDedupClustersWithOptions performs whole-repository or seed-scoped Tier 1
// Type-1/Type-2 structural clone detection while optionally streaming each loaded source
// file through opts.OnFile during the single os.Root walk and invoking opts.OnWalkComplete
// before clone hash indices are allocated. Returns (clusters, truncated).
func ScanRepoDedupClustersWithOptions(repoRoot string, cfg DedupConfig, opts RepoDedupScanOptions) ([]CloneCluster, bool) {
	clusters, _, truncated := ScanRepoDedupClustersAndDiffWithOptions(repoRoot, cfg, opts)
	return clusters, truncated
}

func normalizeDedupSeedPath(raw string) (string, bool) {
	p := raw
	if runtime.GOOS == "windows" {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	norm := path.Clean(p)
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
		return "", false
	}
	return norm, true
}

// ScanRepoDedupClustersAndDiffWithOptions performs whole-repository or seed-scoped
// Tier 1 Type-1/Type-2 structural clone clustering AND, when opts.DiffPrescreen != nil,
// fused diff-scoped dedup_prescreen on a single bounded os.Root repository walk.
// When len(opts.SeedPaths) > 0, untouched files with zero seed hash hits are discarded
// immediately during streaming and untouched-vs-untouched pairs are never compared.
// Returns (clusters, diffFindings, truncated).
func ScanRepoDedupClustersAndDiffWithOptions(
	repoRoot string,
	cfg DedupConfig,
	opts RepoDedupScanOptions,
) ([]CloneCluster, []PrescreenFinding, bool) {
	clusters := []CloneCluster{}
	var diffFindings []PrescreenFinding
	if opts.DiffPrescreen != nil {
		diffFindings = []PrescreenFinding{}
	}
	if repoRoot == "" {
		return clusters, diffFindings, false
	}

	resolvedRoot, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return clusters, diffFindings, false
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return clusters, diffFindings, false
	}
	defer rootHandle.Close()

	cfg = normalizeDedupConfig(cfg)
	normExempt := NormalizeExemptPatterns(cfg.ExemptPatterns)
	ignoreMatcher := gitutil.CompileBlockedStagedGlobs(cfg.IgnoreGlobs)
	caseInsensitive := opts.CaseInsensitive || runtime.GOOS == "windows"

	wantDiff := false
	var diffInput parsedDiffDedupInput
	if opts.DiffPrescreen != nil && opts.DiffPrescreen.DiffText != "" {
		diffInput = parseDiffDedupAddedLines(
			opts.DiffPrescreen.DiffText,
			opts.DiffPrescreen.RepoSubpath,
			opts.DiffPrescreen.CaseInsensitiveSubpath,
			normExempt,
			ignoreMatcher,
		)
		wantDiff = len(diffInput.addedByPath) > 0
	}

	state := newDedupLoadState(caseInsensitive)
	state.resolvedRoot = resolvedRoot
	var prodFiles []tokenizedFile
	var testFiles []tokenizedFile

	if len(opts.SeedPaths) == 0 {
		// Unseeded whole-repo mode (ScopeBaseline / `--scope .`): preserve exact whole-repo clustering.
		walkRepoSourceFilesStreaming(
			rootHandle,
			state,
			normExempt,
			ignoreMatcher,
			true,
			true,
			false,
			opts.ExtraFileMatcher,
			opts.OnFile,
			func(tf tokenizedFile) {
				if tf.partition == PartitionTest {
					testFiles = append(testFiles, tf)
				} else {
					prodFiles = append(prodFiles, tf)
				}
			},
		)
		if opts.OnWalkComplete != nil {
			opts.OnWalkComplete()
		}

		totalCmpBudget := dedupMaxTotalTokenCmp
		if len(prodFiles) > 0 && totalCmpBudget > 0 {
			clusters = append(clusters, scanPartitionRepoClusters(prodFiles, len(prodFiles), nil, false, PartitionProd, cfg.MinLines, cfg.MinTokens, &totalCmpBudget)...)
		}
		if len(testFiles) > 0 && totalCmpBudget > 0 {
			clusters = append(clusters, scanPartitionRepoClusters(testFiles, len(testFiles), nil, false, PartitionTest, cfg.TestMinLines, cfg.MinTokens, &totalCmpBudget)...)
		}

		if wantDiff {
			diffFindings = ScanDiffDedup(
				resolvedRoot,
				opts.DiffPrescreen.DiffText,
				opts.DiffPrescreen.RepoSubpath,
				opts.DiffPrescreen.CaseInsensitiveSubpath,
				cfg,
			)
		}

		clusters = finalizeRepoCloneClusters(rootHandle, clusters, nil)
		return clusters, diffFindings, state.truncated
	}

	// Seeded mode (ScopeDiff and subset ScopePaths):
	// 1. Collect deduplicated sorted seed + diff-touched priority paths.
	clusterSeedSet := make(map[string]bool, len(opts.SeedPaths))
	var clusterSeedLower map[string]bool
	if caseInsensitive {
		clusterSeedLower = make(map[string]bool, len(opts.SeedPaths))
	}
	prioritySet := make(map[string]bool, len(opts.SeedPaths)+len(diffInput.addedByPath))
	for _, raw := range opts.SeedPaths {
		norm, ok := normalizeDedupSeedPath(raw)
		if !ok {
			continue
		}
		clusterSeedSet[norm] = true
		if caseInsensitive {
			clusterSeedLower[strings.ToLower(norm)] = true
		}
		prioritySet[norm] = true
	}
	if wantDiff {
		for p := range diffInput.addedByPath {
			prioritySet[p] = true
		}
	}
	isClusterSeedPath := func(relPath string) bool {
		if clusterSeedSet[relPath] {
			return true
		}
		return caseInsensitive && clusterSeedLower[strings.ToLower(relPath)]
	}

	priorityPaths := make([]string, 0, len(prioritySet))
	for p := range prioritySet {
		priorityPaths = append(priorityPaths, p)
	}
	sort.Strings(priorityPaths)

	// 2. Phase 1: Load and tokenize seed/diff priority files FIRST inside os.Root
	// (retaining lines ONLY for these bounded seed/diff files).
	for _, relPath := range priorityPaths {
		if tf, ok := loadRepoFile(rootHandle, relPath, relPath, nil, state, normExempt, ignoreMatcher, true, true, true, opts.ExtraFileMatcher, opts.OnFile, false); ok {
			tf.isClusterSeed = isClusterSeedPath(tf.path)
			if tf.partition == PartitionTest {
				testFiles = append(testFiles, tf)
			} else {
				prodFiles = append(prodFiles, tf)
			}
		}
	}

	if wantDiff {
		addSyntheticMissingDiffFiles(
			rootHandle,
			diffInput.addedByPath,
			diffInput.addedTextByPath,
			state,
			cfg,
			&prodFiles,
			&testFiles,
		)
	}

	sortSeedFiles := func(files []tokenizedFile) {
		sort.Slice(files, func(i, j int) bool {
			if files[i].isClusterSeed != files[j].isClusterSeed {
				return files[i].isClusterSeed
			}
			return files[i].path < files[j].path
		})
	}
	sortSeedFiles(prodFiles)
	sortSeedFiles(testFiles)

	numSeedProd := len(prodFiles)
	numSeedTest := len(testFiles)

	// 3. Phase 2: Compute partition activity and build seed-only rolling-hash indices.
	needProd := hasQualifyingSeedFile(prodFiles, cfg.MinLines, cfg.MinTokens)
	needTest := hasQualifyingSeedFile(testFiles, cfg.TestMinLines, cfg.MinTokens)

	var prodSeedIndex *dedupHashIndex
	var testSeedIndex *dedupHashIndex
	if needProd {
		prodSeedIndex = buildHashIndex(prodFiles, cfg.MinTokens)
		if len(prodSeedIndex.heads) == 0 {
			needProd = false
			prodSeedIndex = nil
		}
	}
	if needTest {
		testSeedIndex = buildHashIndex(testFiles, cfg.MinTokens)
		if len(testSeedIndex.heads) == 0 {
			needTest = false
			testSeedIndex = nil
		}
	}

	// O(1) fast path: no seed qualifies for clone clustering or diff dedup and no Detector 3 callback.
	if !needProd && !needTest && opts.OnFile == nil {
		if opts.OnWalkComplete != nil {
			opts.OnWalkComplete()
		}
		return clusters, diffFindings, state.truncated
	}

	// 4. Phase 3: Single streaming os.Root walk over untouched repo files.
	// - Calls opts.OnFile on every walked source file (preserving full Detector 3 coverage).
	// - Tokenizes untouched files in active partitions ONCE, checks against seed index,
	//   and discards zero-hit untouched files immediately (O(diff + matching peers) RAM).
	var scratchHashes []uint64
	var scratchValid []bool
	var matchedPos []int32

	walkRepoSourceFilesStreaming(
		rootHandle,
		state,
		normExempt,
		ignoreMatcher,
		needProd,
		needTest,
		false, // never retain lines for untouched repo files
		opts.ExtraFileMatcher,
		opts.OnFile,
		func(tf tokenizedFile) {
			var seedIdx *dedupHashIndex
			var targetFiles *[]tokenizedFile
			if tf.partition == PartitionTest {
				seedIdx = testSeedIndex
				targetFiles = &testFiles
			} else {
				seedIdx = prodSeedIndex
				targetFiles = &prodFiles
			}
			if seedIdx == nil || len(tf.tokens) < cfg.MinTokens {
				return
			}

			computeRollingHashesInto(tf.tokens, cfg.MinTokens, &scratchHashes, &scratchValid)
			matchedPos = matchedPos[:0]
			for pos, h := range scratchHashes {
				if scratchValid[pos] && seedIdx.canAcceptSeeded(h) {
					matchedPos = append(matchedPos, int32(pos))
				}
			}
			if len(matchedPos) == 0 {
				return
			}

			fileIdx := len(*targetFiles)
			*targetFiles = append(*targetFiles, tf)
			for _, pos := range matchedPos {
				seedIdx.addIfSeeded(scratchHashes[pos], fileIdx, int(pos))
			}
		},
	)
	if opts.OnWalkComplete != nil {
		opts.OnWalkComplete()
	}

	// 5. Phase 4A: Seed-anchored clone clustering (iterating fi ONLY over [0, numSeed)
	// so untouched-vs-untouched pairs are NEVER compared and cannot starve scoped files).
	clusterCmpBudget := dedupMaxTotalTokenCmp
	if needProd && prodSeedIndex != nil && clusterCmpBudget > 0 {
		clusters = append(clusters, scanPartitionRepoClusters(
			prodFiles, numSeedProd, prodSeedIndex, true,
			PartitionProd, cfg.MinLines, cfg.MinTokens, &clusterCmpBudget,
		)...)
	}
	if needTest && testSeedIndex != nil && clusterCmpBudget > 0 {
		clusters = append(clusters, scanPartitionRepoClusters(
			testFiles, numSeedTest, testSeedIndex, true,
			PartitionTest, cfg.TestMinLines, cfg.MinTokens, &clusterCmpBudget,
		)...)
	}

	// 6. Phase 4B: Fused diff-scoped dedup_prescreen on the exact same tokenized files + seed index.
	if wantDiff {
		var lowerAddedByPath map[string]map[int]bool
		if opts.DiffPrescreen.CaseInsensitiveSubpath {
			lowerAddedByPath = buildLowerAddedByPath(diffInput.addedByPath)
		}
		diffCmpBudget := dedupMaxTotalTokenCmp
		if needProd && prodSeedIndex != nil {
			diffFindings = append(diffFindings, scanPartitionDiffDedup(
				prodFiles, numSeedProd, prodSeedIndex, diffInput.addedByPath, lowerAddedByPath,
				opts.DiffPrescreen.CaseInsensitiveSubpath, cfg.MinLines, cfg.MinTokens,
				maxFindingsPerCategory-len(diffFindings), &diffCmpBudget,
			)...)
		}
		if needTest && testSeedIndex != nil && len(diffFindings) < maxFindingsPerCategory && diffCmpBudget > 0 {
			diffFindings = append(diffFindings, scanPartitionDiffDedup(
				testFiles, numSeedTest, testSeedIndex, diffInput.addedByPath, lowerAddedByPath,
				opts.DiffPrescreen.CaseInsensitiveSubpath, cfg.TestMinLines, cfg.MinTokens,
				maxFindingsPerCategory-len(diffFindings), &diffCmpBudget,
			)...)
		}
		sortPrescreenFindingsDeterministic(diffFindings)
		if len(diffFindings) > maxFindingsPerCategory {
			diffFindings = diffFindings[:maxFindingsPerCategory]
		}
	}

	// Pre-seed snippet cache from already-loaded Phase 1 seed files so seed snippets avoid extra disk reads.
	seedLineCache := make(map[string][]string, numSeedProd+numSeedTest)
	for i := 0; i < numSeedProd; i++ {
		if len(prodFiles[i].lines) > 0 {
			seedLineCache[prodFiles[i].path] = prodFiles[i].lines
		}
	}
	for i := 0; i < numSeedTest; i++ {
		if len(testFiles[i].lines) > 0 {
			seedLineCache[testFiles[i].path] = testFiles[i].lines
		}
	}
	clusters = finalizeRepoCloneClusters(rootHandle, clusters, seedLineCache)

	return clusters, diffFindings, state.truncated
}

func finalizeRepoCloneClusters(rootHandle *os.Root, clusters []CloneCluster, seedLineCache map[string][]string) []CloneCluster {
	sort.Slice(clusters, func(i, j int) bool {
		if clusters[i].TokenCount != clusters[j].TokenCount {
			return clusters[i].TokenCount > clusters[j].TokenCount
		}
		if len(clusters[i].Occurrences) != len(clusters[j].Occurrences) {
			return len(clusters[i].Occurrences) > len(clusters[j].Occurrences)
		}
		if clusters[i].Partition != clusters[j].Partition {
			return clusters[i].Partition < clusters[j].Partition
		}
		return clusters[i].Occurrences[0].Path < clusters[j].Occurrences[0].Path ||
			(clusters[i].Occurrences[0].Path == clusters[j].Occurrences[0].Path &&
				clusters[i].Occurrences[0].StartLine < clusters[j].Occurrences[0].StartLine)
	})

	if len(clusters) > dedupMaxClusters {
		clusters = clusters[:dedupMaxClusters]
	}

	// Lazily read redacted snippets strictly via os.Root only for winning <= 200 clusters.
	lineCache := seedLineCache
	if lineCache == nil {
		lineCache = make(map[string][]string, len(clusters))
	}
	for i := range clusters {
		if len(clusters[i].Occurrences) == 0 {
			continue
		}
		occ := clusters[i].Occurrences[0]
		lines, cached := lineCache[occ.Path]
		if !cached {
			if content, rerr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, occ.Path, occ.Path, dedupMaxFileBytes); rerr == nil && strings.IndexByte(content, 0) < 0 {
				lines = strings.Split(normalizeLineEndings(content), "\n")
			}
			lineCache[occ.Path] = lines
		}
		clusters[i].Snippet = ExtractRedactedSnippet(lines, occ.StartLine, occ.EndLine)
	}
	return clusters
}

func scanPartitionRepoClusters(
	files []tokenizedFile,
	numAnchors int,
	prebuiltIndex *dedupHashIndex,
	seededMode bool,
	partition string,
	minLines int,
	minTokens int,
	totalCmpBudget *int,
) []CloneCluster {
	if len(files) == 0 || *totalCmpBudget <= 0 {
		return nil
	}

	var index *dedupHashIndex
	if prebuiltIndex != nil {
		index = prebuiltIndex
		if numAnchors > len(files) {
			numAnchors = len(files)
		}
	} else {
		sort.Slice(files, func(i, j int) bool {
			return files[i].path < files[j].path
		})
		index = buildHashIndex(files, minTokens)
		numAnchors = len(files)
	}
	if index == nil || len(index.heads) == 0 || numAnchors <= 0 {
		return nil
	}

	var clusters []CloneCluster

	// Track covered spans per file to avoid emitting duplicate overlapping sub-clusters.
	type lineRange struct {
		start int
		end   int
	}
	covered := make([][]lineRange, len(files))
	isCovered := func(fi, startLine, endLine int) bool {
		for _, r := range covered[fi] {
			if rangesOverlapSignificantly(r.start, r.end, startLine, endLine) {
				return true
			}
		}
		return false
	}

	var scratchHashes []uint64
	var scratchValid []bool
	visitedDiag := make(map[dedupDiagKey]int, 256)
	peerCmpUsed := make(map[int]int, 32)

	for fi := 0; fi < numAnchors; fi++ {
		if len(clusters) >= dedupMaxClusters || *totalCmpBudget <= 0 {
			break
		}
		fA := &files[fi]
		if seededMode && (!fA.isClusterSeed || len(fA.sparseLines) > 0) {
			continue
		}
		if len(fA.tokens) < minTokens {
			continue
		}
		computeRollingHashesInto(fA.tokens, minTokens, &scratchHashes, &scratchValid)
		if len(scratchHashes) == 0 {
			continue
		}

		clear(visitedDiag)
		clear(peerCmpUsed)
		cmpBudget := dedupMaxTokenCmpPerFile

		for posA := 0; posA < len(scratchHashes) && len(clusters) < dedupMaxClusters && cmpBudget > 0 && *totalCmpBudget > 0; {
			if !scratchValid[posA] {
				posA++
				continue
			}
			head, ok := index.heads[scratchHashes[posA]]
			if !ok || head.count < 2 {
				posA++
				continue
			}

			// Collect all forward (canonically ordered) maximal matches at posA.
			type peerMatch struct {
				fileIdx    int
				startTokA  int
				endTokA    int
				startLineA int
				endLineA   int
				startLineB int
				endLineB   int
				tokenCount int
				isExact    bool
			}
			var peers []peerMatch

			for eIdx := head.head; eIdx != -1; eIdx = index.entries[eIdx].next {
				if cmpBudget <= 0 || *totalCmpBudget <= 0 {
					break
				}
				cand := index.entries[eIdx]
				fj := int(cand.fileIdx)
				posB := int(cand.tokIdx)
				if seededMode && len(files[fj].sparseLines) > 0 {
					continue
				}
				if (fj < fi && (!seededMode || files[fj].isClusterSeed)) || (fj == fi && posB <= posA) {
					continue
				}
				if peerCmpUsed[fj] >= dedupMaxTokenCmpPerPeer {
					continue
				}

				dk := dedupDiagKey{peerFileIdx: int32(fj), delta: int32(posB - posA)}
				if posA < visitedDiag[dk] {
					continue
				}

				sameFile := fi == fj
				fB := &files[fj]
				sA, eA, sB, eB, cmpUsed, matched := verifyAndExtendBidirectional(fA.tokens, fB.tokens, posA, posB, minTokens, sameFile)
				cmpBudget -= cmpUsed
				*totalCmpBudget -= cmpUsed
				peerCmpUsed[fj] += cmpUsed
				if !matched {
					continue
				}
				if eA > visitedDiag[dk] {
					visitedDiag[dk] = eA
				}

				if sameFile {
					var trimOK bool
					sA, eA, sB, eB, trimOK = trimSameFileBoundaryOverlap(fA.tokens, sA, eA, sB, eB, minTokens)
					if !trimOK {
						continue
					}
				}

				matchLen := eA - sA
				if matchLen < minTokens {
					continue
				}

				startLineA := int(fA.tokens[sA].line)
				endLineA := int(fA.tokens[eA-1].line)
				if endLineA-startLineA+1 < minLines {
					continue
				}
				startLineB := int(fB.tokens[sB].line)
				endLineB := int(fB.tokens[eB-1].line)
				if endLineB-startLineB+1 < minLines {
					continue
				}
				if sameFile && rangesOverlap(startLineA, endLineA, startLineB, endLineB) {
					continue
				}
				if isCovered(fi, startLineA, endLineA) && isCovered(fj, startLineB, endLineB) {
					continue
				}

				_, _, isExact, status := validateCloneSpan(fA.tokens, fB.tokens, sA, sB, matchLen, minLines)
				if status == spanRejectDensityOrImport {
					if tsA, teA, tsB, teB, okTrim := trimSpanToStructuralCore(fA.tokens, sA, eA, sB, eB); okTrim && teA-tsA >= minTokens {
						tStartLineA := int(fA.tokens[tsA].line)
						tEndLineA := int(fA.tokens[teA-1].line)
						tStartLineB := int(fB.tokens[tsB].line)
						tEndLineB := int(fB.tokens[teB-1].line)
						if tEndLineA-tStartLineA+1 >= minLines &&
							tEndLineB-tStartLineB+1 >= minLines &&
							(!sameFile || !rangesOverlap(tStartLineA, tEndLineA, tStartLineB, tEndLineB)) &&
							!(isCovered(fi, tStartLineA, tEndLineA) && isCovered(fj, tStartLineB, tEndLineB)) {
							_, _, tExact, tStatus := validateCloneSpan(fA.tokens, fB.tokens, tsA, tsB, teA-tsA, minLines)
							if tStatus == spanValid {
								sA, eA, sB, eB = tsA, teA, tsB, teB
								matchLen = teA - tsA
								startLineA, endLineA = tStartLineA, tEndLineA
								startLineB, endLineB = tStartLineB, tEndLineB
								isExact = tExact
								status = spanValid
							}
						}
					}
				}
				if status != spanValid {
					continue
				}

				peers = append(peers, peerMatch{
					fileIdx:    fj,
					startTokA:  sA,
					endTokA:    eA,
					startLineA: startLineA,
					endLineA:   endLineA,
					startLineB: startLineB,
					endLineB:   endLineB,
					tokenCount: matchLen,
					isExact:    isExact,
				})
			}

			if len(peers) == 0 {
				posA++
				continue
			}

			// Sort peers in canonical priority order (longer -> exact -> canonical path/line)
			// and deduplicate overlapping peers BEFORE computing bestLen and allExact.
			sort.Slice(peers, func(i, j int) bool {
				if peers[i].tokenCount != peers[j].tokenCount {
					return peers[i].tokenCount > peers[j].tokenCount
				}
				if peers[i].isExact != peers[j].isExact {
					return peers[i].isExact
				}
				pi, pj := files[peers[i].fileIdx].path, files[peers[j].fileIdx].path
				if pi != pj {
					return pi < pj
				}
				if peers[i].startLineB != peers[j].startLineB {
					return peers[i].startLineB < peers[j].startLineB
				}
				return peers[i].endLineB < peers[j].endLineB
			})

			anchor := peers[0]
			keptPeers := make([]peerMatch, 0, len(peers))
			for _, peer := range peers {
				if peer.fileIdx == fi && rangesOverlapSignificantly(anchor.startLineA, anchor.endLineA, peer.startLineB, peer.endLineB) {
					continue
				}
				dupOcc := false
				for _, prev := range keptPeers {
					if prev.fileIdx == peer.fileIdx && rangesOverlapSignificantly(prev.startLineB, prev.endLineB, peer.startLineB, peer.endLineB) {
						dupOcc = true
						break
					}
				}
				if dupOcc {
					continue
				}
				keptPeers = append(keptPeers, peer)
			}

			if len(keptPeers) == 0 {
				posA++
				continue
			}

			bestLen := keptPeers[0].tokenCount
			allExact := true
			for _, peer := range keptPeers {
				if peer.tokenCount > bestLen {
					bestLen = peer.tokenCount
				}
				if !peer.isExact {
					allExact = false
				}
			}

			startLineA := anchor.startLineA
			endLineA := anchor.endLineA
			occs := make([]CloneOccurrence, 0, 1+len(keptPeers))
			occs = append(occs, CloneOccurrence{
				Path:       fA.path,
				StartLine:  startLineA,
				EndLine:    endLineA,
				TokenCount: bestLen,
			})
			for _, peer := range keptPeers {
				fB := &files[peer.fileIdx]
				occs = append(occs, CloneOccurrence{
					Path:       fB.path,
					StartLine:  peer.startLineB,
					EndLine:    peer.endLineB,
					TokenCount: peer.tokenCount,
				})
			}

			if len(occs) < 2 {
				posA++
				continue
			}

			covered[fi] = append(covered[fi], lineRange{start: startLineA, end: endLineA})
			for _, peer := range keptPeers {
				covered[peer.fileIdx] = append(covered[peer.fileIdx], lineRange{start: peer.startLineB, end: peer.endLineB})
			}

			sort.Slice(occs, func(i, j int) bool {
				if occs[i].Path != occs[j].Path {
					return occs[i].Path < occs[j].Path
				}
				if occs[i].StartLine != occs[j].StartLine {
					return occs[i].StartLine < occs[j].StartLine
				}
				return occs[i].EndLine < occs[j].EndLine
			})

			cloneType := CloneType2Normalized
			if allExact {
				cloneType = CloneType1Exact
			}
			clusters = append(clusters, CloneCluster{
				CloneType:   cloneType,
				Partition:   partition,
				TokenCount:  bestLen,
				LineCount:   endLineA - startLineA + 1,
				Occurrences: occs,
			})

			nextPos := anchor.endTokA
			if nextPos <= posA {
				nextPos = posA + 1
			}
			posA = nextPos
		}
	}

	return clusters
}
