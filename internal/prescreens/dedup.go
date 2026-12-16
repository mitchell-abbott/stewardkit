package prescreens

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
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
	dedupMaxFileBytes          int64 = 512 * 1024       // 512 KiB per source file
	dedupMaxRepoFiles                = 2000             // max indexed source files per scan
	dedupMaxRepoTotalBytes     int64 = 32 * 1024 * 1024 // 32 MiB total bytes read per scan
	dedupMaxTokensPerFile            = 65536            // max tokens per source file
	dedupMaxHashBucketSize           = 32               // caps bucket fanout against quadratic blowup
	dedupMaxDirDepth                 = 32               // max directory nesting depth
	dedupMaxTokenCmpPerFile          = 2_000_000        // per-file comparison guard for pathological periodic inputs
	dedupMaxClusters                 = 200              // max clusters returned by ScanRepoDedupClusters

	// Rolling polynomial hash odd multiplier (invertible mod 2^64).
	dedupHashBase uint64 = 0x9e3779b97f4a7c15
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
	".php":  lexSlashLine | lexSlashBlock | lexHashLine | lexDoubleQuote | lexSingleQuote,
	".rb":   lexHashLine | lexDoubleQuote | lexSingleQuote,
	".rake": lexHashLine | lexDoubleQuote | lexSingleQuote,
	".ex":   lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".exs":  lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote,
	".lua":  lexDashLine | lexDoubleQuote | lexSingleQuote,
	".pl":   lexHashLine | lexDoubleQuote | lexSingleQuote,
	".pm":   lexHashLine | lexDoubleQuote | lexSingleQuote,
	".t":    lexHashLine | lexDoubleQuote | lexSingleQuote,
	".sh":   lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".bash": lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".zsh":  lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".bats": lexHashLine | lexDoubleQuote | lexSingleQuote | lexBacktickEsc,
	".ps1":  lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".psm1": lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".psd1": lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote,
	".r":    lexHashLine | lexDoubleQuote | lexSingleQuote,
	// Enterprise / Query / IaC / Policy / Markup
	".vb":     lexQuoteLine | lexDoubleQuote | lexFoldKeyword,
	".sql":    lexDashLine | lexSlashBlock | lexSingleQuote | lexDoubleQuote | lexFoldKeyword,
	".cob":    lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".cbl":    lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".cpy":    lexCobolLine | lexDoubleQuote | lexSingleQuote | lexFoldKeyword,
	".tf":     lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".tfvars": lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".hcl":    lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote,
	".rego":   lexHashLine | lexDoubleQuote | lexBacktickRaw,
	".html":   lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".htm":    lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".vue":    lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".svelte": lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".css":    lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".scss":   lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
	".less":   lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote,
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

var dedupStructuralOps = map[string]bool{
	"=": true, ":=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true,
	"==": true, "!=": true, "<=": true, ">=": true, "&&": true, "||": true,
	"=>": true, "->": true, "<-": true, "|>": true, "(": true,
}

var dedupImportLeadKeywords = map[string]bool{
	"import": true, "from": true, "using": true, "use": true,
	"include": true, "require": true, "package": true, "namespace": true,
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
// PartitionTest ("test") using multi-language test filename conventions and
// dedicated test directory segments (never blindly treating Go's `tests.roots`
// like `internal` or `.` as test files).
func ClassifyDedupPartition(relPath string) string {
	norm := strings.ReplaceAll(relPath, `\`, "/")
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
	if baseLower == "conftest.py" || strings.HasSuffix(baseLower, ".bats") || strings.HasSuffix(baseLower, ".t") {
		return PartitionTest
	}
	if strings.HasSuffix(baseLower, ".tftest.hcl") || strings.HasSuffix(baseLower, ".tests.ps1") {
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

	// Case-sensitive CamelCase test suffixes (Java/Kotlin/C#/Scala/Swift/PHP/VB).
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
	if ignoreMatcher != nil && ignoreMatcher.Match(relPath) {
		return false
	}
	return true
}

// tokenInterner interns token strings to compact uint32 IDs for O(1) comparison
// and allocation-free rolling hashing.
type tokenInterner struct {
	ids   map[string]uint32
	idID  uint32
	strID uint32
	numID uint32
}

func newTokenInterner() *tokenInterner {
	ti := &tokenInterner{
		ids: make(map[string]uint32, 256),
	}
	ti.idID = ti.intern("$ID")
	ti.strID = ti.intern("$STR")
	ti.numID = ti.intern("$NUM")
	return ti
}

func (ti *tokenInterner) intern(s string) uint32 {
	if id, ok := ti.ids[s]; ok {
		return id
	}
	id := uint32(len(ti.ids) + 1)
	ti.ids[s] = id
	return id
}

type dedupToken struct {
	normID       uint32
	rawID        uint32
	line         int32
	isStructural bool
	isImportLead bool
}

type tokenizedFile struct {
	path      string
	partition string
	lines     []string
	tokens    []dedupToken
	hashes    []uint64 // rolling hash at each valid window start (0 when degenerate)
	hashValid []bool   // true when window [i : i+W] has >= 4 distinct normIDs
}

// tokenizeSource performs a single-pass O(N) lexical scan over source according to style,
// stripping comments and whitespace, preserving keywords and operators verbatim, and
// normalizing identifiers to $ID, string literals to $STR, and numeric literals to $NUM
// while retaining raw token IDs for exact Type-1 vs. Type-2 classification.
func tokenizeSource(source string, style lexStyle, ti *tokenInterner) []dedupToken {
	n := len(source)
	if n == 0 {
		return nil
	}

	tokens := make([]dedupToken, 0, min(n/4+16, dedupMaxTokensPerFile))
	line := int32(1)
	foldKW := style&lexFoldKeyword != 0
	prevWasDeclGroupKW := false

	emit := func(normID, rawID uint32, ln int32, isStruct, isImport bool) bool {
		tokens = append(tokens, dedupToken{
			normID:       normID,
			rawID:        rawID,
			line:         ln,
			isStructural: isStruct,
			isImportLead: isImport,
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

	for i := 0; i < n && len(tokens) < dedupMaxTokensPerFile; {
		c := source[i]

		// Whitespace
		if c == ' ' || c == '\t' || c == '\f' || c == '\v' {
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
			if !emit(ti.strID, ti.intern(raw), tokLine, false, false) {
				break
			}
			continue
		}

		// Double-quoted strings
		if style&lexDoubleQuote != 0 && c == '"' {
			tokLine := line
			nextI, raw := scanQuoted(i, '"', true, false)
			i = nextI
			if !emit(ti.strID, ti.intern(raw), tokLine, false, false) {
				break
			}
			continue
		}

		// Single-quoted strings
		if style&lexSingleQuote != 0 && c == '\'' {
			tokLine := line
			nextI, raw := scanQuoted(i, '\'', true, false)
			i = nextI
			if !emit(ti.strID, ti.intern(raw), tokLine, false, false) {
				break
			}
			continue
		}

		// Rust char literals ('a', '\n', '\u{1f600}') without swallowing lifetimes ('a)
		if style&lexRustChar != 0 && c == '\'' {
			if nextI, ok := scanRustCharLiteral(source, i); ok {
				if !emit(ti.strID, ti.intern(source[i:nextI]), line, false, false) {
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
			if !emit(ti.strID, ti.intern(raw), tokLine, false, false) {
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
			if !emit(ti.numID, ti.intern(raw), line, false, false) {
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
				if !emit(ti.strID, ti.intern(raw), tokLine, false, false) {
					break
				}
				continue
			}

			lookup := word
			if foldKW {
				lookup = strings.ToLower(word)
			}
			if dedupKeywords[lookup] || (foldKW && dedupFoldedLangKeywords[lookup]) {
				kwID := ti.intern("kw:" + lookup)
				rawID := kwID
				if lookup != word {
					rawID = ti.intern(word)
				}
				prevWasDeclGroupKW = lookup == "import" || lookup == "const" || lookup == "var" || lookup == "type"
				if !emit(kwID, rawID, line, dedupStructuralKeywords[lookup], dedupImportLeadKeywords[lookup]) {
					break
				}
			} else {
				prevWasDeclGroupKW = false
				if !emit(ti.idID, ti.intern(word), line, false, false) {
					break
				}
			}
			continue
		}

		// Multi-character and single-character operators/punctuation
		op := scanOperator(source, i)
		i += len(op)
		opID := ti.intern("op:" + op)
		isStructOp := dedupStructuralOps[op]
		if op == "(" && prevWasDeclGroupKW {
			isStructOp = false
		}
		prevWasDeclGroupKW = false
		if !emit(opID, opID, line, isStructOp, false) {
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
		limit := min(start+12, n)
		for j := start + 2; j < limit; j++ {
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

func scanOperator(source string, i int) string {
	n := len(source)
	c := source[i]
	if i+2 < n {
		tri := source[i : i+3]
		switch tri {
		case "...", "===", "!==", ">>>", "<<=", ">>=":
			return tri
		}
	}
	if i+1 < n {
		two := source[i : i+2]
		switch two {
		case ":=", "==", "!=", "<=", ">=", "&&", "||",
			"+=", "-=", "*=", "/=", "%=", "<<", ">>",
			"=>", "->", "<-", "|>", "::", "..", "**",
			"??", "?.", "++", "--":
			return two
		}
	}
	return string(c)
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

// computeRollingHashes computes rolling hashes of width W across tf.tokens in O(len(tokens))
// time and flags windows with < 4 distinct normalized tokens as degenerate so flat arrays,
// constant tables, and repetitive padding never enter the hash index.
func computeRollingHashes(tf *tokenizedFile, window int) {
	n := len(tf.tokens)
	if n < window || window <= 0 {
		return
	}
	numWin := n - window + 1
	tf.hashes = make([]uint64, numWin)
	tf.hashValid = make([]bool, numWin)

	powTop := powUint64(dedupHashBase, window-1)
	freq := make(map[uint32]int, 64)
	distinct := 0
	var h uint64

	for i := 0; i < window; i++ {
		id := tf.tokens[i].normID
		h = h*dedupHashBase + uint64(id)
		if freq[id] == 0 {
			distinct++
		}
		freq[id]++
	}
	tf.hashes[0] = h
	tf.hashValid[0] = distinct >= 4

	for i := 1; i < numWin; i++ {
		outID := tf.tokens[i-1].normID
		inID := tf.tokens[i+window-1].normID

		h = (h-uint64(outID)*powTop)*dedupHashBase + uint64(inID)

		freq[outID]--
		if freq[outID] == 0 {
			distinct--
		}
		if freq[inID] == 0 {
			distinct++
		}
		freq[inID]++

		tf.hashes[i] = h
		tf.hashValid[i] = distinct >= 4
	}
}

type tokenPos struct {
	fileIdx int
	tokIdx  int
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

// spanStats evaluates anti-noise structural invariants and exactness on a candidate clone span.
// Requires:
//   - at least minLines distinct non-empty token lines on both sides
//   - at least 6 distinct normalized token IDs
//   - at least 3 structural tokens across at least 2 distinct structural token kinds
//   - NOT predominantly import/package/using/include lines
func validateCloneSpan(toksA, toksB []dedupToken, sA, sB, length, minLines int) (codeLinesA, codeLinesB int, isExact bool, ok bool) {
	if length <= 0 || sA+length > len(toksA) || sB+length > len(toksB) {
		return 0, 0, false, false
	}

	normSeen := make(map[uint32]struct{}, 32)
	structSeen := make(map[uint32]struct{}, 8)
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
		if ta.rawID != tb.rawID {
			isExact = false
		}
		normSeen[ta.normID] = struct{}{}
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
			lineIsImport = ta.isImportLead
			lineHasStruct = false
		}
		if ta.isStructural {
			structCount++
			structSeen[ta.normID] = struct{}{}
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
		return codeLinesA, codeLinesB, isExact, false
	}
	if len(normSeen) < 6 {
		return codeLinesA, codeLinesB, isExact, false
	}
	if structCount < 3 || len(structSeen) < 2 {
		return codeLinesA, codeLinesB, isExact, false
	}
	// Require meaningful executable/structural density so large data literals or
	// table-driven test slices followed by a short loop header do not false-positive.
	if structCount*14 < length || structLines*4 < codeLinesA {
		return codeLinesA, codeLinesB, isExact, false
	}
	// Reject import/declaration-only blocks (>50% lines start with import/from/using/include/package).
	if importLines*2 > codeLinesA {
		return codeLinesA, codeLinesB, isExact, false
	}
	return codeLinesA, codeLinesB, isExact, true
}

func extractRedactedSnippet(lines []string, startLine, endLine int) string {
	if len(lines) == 0 || startLine <= 0 {
		return ""
	}
	if startLine > len(lines) {
		return ""
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	var b strings.Builder
	collected := 0
	for ln := startLine; ln <= endLine && collected < 3; ln++ {
		trimmed := strings.TrimSpace(lines[ln-1])
		if trimmed == "" {
			continue
		}
		if collected > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(trimmed)
		collected++
		if b.Len() >= maxSnippetChars*2 {
			break
		}
	}
	return RedactSecretsInText(compactSnippet(b.String()))
}

// walkRepoSourceFiles traverses repoRoot strictly inside an os.Root handle,
// skipping symlinks, NTFS junctions, non-regular files, binaries containing NUL bytes,
// non-UTF-8 files, built-in generated/vendored paths, exempt paths, and ignore globs.
func walkRepoSourceFiles(
	repoRoot string,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
	needProd bool,
	needTest bool,
	priorityPaths []string,
	ti *tokenInterner,
) (prodFiles, testFiles []tokenizedFile, loadedPaths map[string]bool) {
	loadedPaths = make(map[string]bool)
	if repoRoot == "" || (!needProd && !needTest) {
		return nil, nil, loadedPaths
	}

	resolvedRoot, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return nil, nil, loadedPaths
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, nil, loadedPaths
	}
	defer rootHandle.Close()

	fileCount := 0
	var totalBytes int64

	loadFile := func(relPath string) {
		if loadedPaths[relPath] {
			return
		}
		if fileCount >= dedupMaxRepoFiles || totalBytes >= dedupMaxRepoTotalBytes {
			return
		}
		style, ok := dedupLexStyleForPath(relPath)
		if !ok {
			return
		}
		if len(normExempt) > 0 && IsPathExempt(relPath, normExempt) {
			return
		}
		if ignoreMatcher != nil && ignoreMatcher.Match(relPath) {
			return
		}
		part := ClassifyDedupPartition(relPath)
		if (part == PartitionProd && !needProd) || (part == PartitionTest && !needTest) {
			return
		}
		content, rerr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relPath, relPath, dedupMaxFileBytes)
		if rerr != nil || len(content) == 0 || strings.IndexByte(content, 0) >= 0 {
			return
		}

		fileCount++
		totalBytes += int64(len(content))
		loadedPaths[relPath] = true

		normContent := normalizeLineEndings(content)
		toks := tokenizeSource(normContent, style, ti)
		if len(toks) == 0 {
			return
		}
		tf := tokenizedFile{
			path:      relPath,
			partition: part,
			lines:     strings.Split(normContent, "\n"),
			tokens:    toks,
		}
		if part == PartitionTest {
			testFiles = append(testFiles, tf)
		} else {
			prodFiles = append(prodFiles, tf)
		}
	}

	// Load diff-touched priority paths first so large repositories (>2000 files)
	// never crowd out the changed files being audited.
	if len(priorityPaths) > 0 {
		sortedPrio := make([]string, len(priorityPaths))
		copy(sortedPrio, priorityPaths)
		sort.Strings(sortedPrio)
		for _, relPath := range sortedPrio {
			loadFile(relPath)
		}
	}

	var walkDir func(dirRoot *os.Root, relDir string, depth int)
	walkDir = func(dirRoot *os.Root, relDir string, depth int) {
		if depth > dedupMaxDirDepth || fileCount >= dedupMaxRepoFiles || totalBytes >= dedupMaxRepoTotalBytes {
			return
		}
		df, openErr := dirRoot.Open(".")
		if openErr != nil {
			return
		}
		entries, readErr := df.ReadDir(-1)
		_ = df.Close()
		if readErr != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, ent := range entries {
			if fileCount >= dedupMaxRepoFiles || totalBytes >= dedupMaxRepoTotalBytes {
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
				if dedupBuiltInSkipDirs[strings.ToLower(name)] {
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
			if linfo.Size() <= 0 || linfo.Size() > dedupMaxFileBytes {
				continue
			}
			loadFile(relPath)
		}
	}

	walkDir(rootHandle, "", 0)
	return prodFiles, testFiles, loadedPaths
}

func buildHashIndex(files []tokenizedFile, window int) map[uint64][]tokenPos {
	totalWins := 0
	for i := range files {
		computeRollingHashes(&files[i], window)
		totalWins += len(files[i].hashes)
	}
	index := make(map[uint64][]tokenPos, min(totalWins, 65536))
	for fi := range files {
		f := &files[fi]
		for pos, h := range f.hashes {
			if !f.hashValid[pos] {
				continue
			}
			bucket := index[h]
			if len(bucket) < dedupMaxHashBucketSize {
				index[h] = append(bucket, tokenPos{fileIdx: fi, tokIdx: pos})
			}
		}
	}
	return index
}

func verifyAndExtend(toksA, toksB []dedupToken, posA, posB, window int, sameFile bool) (int, int) {
	if posA+window > len(toksA) || posB+window > len(toksB) {
		return 0, 0
	}
	// Verify exact normalized match across the initial W-token window (zero hash-collision FPs).
	for k := 0; k < window; k++ {
		if toksA[posA+k].normID != toksB[posB+k].normID {
			return 0, k + 1
		}
	}
	maxLen := len(toksA) - posA
	if remB := len(toksB) - posB; remB < maxLen {
		maxLen = remB
	}
	if sameFile {
		if posA < posB {
			if gap := posB - posA; gap < maxLen {
				maxLen = gap
			}
		} else {
			if gap := posA - posB; gap < maxLen {
				maxLen = gap
			}
		}
	}
	if maxLen < window {
		return 0, window
	}
	l := window
	for l < maxLen && toksA[posA+l].normID == toksB[posB+l].normID {
		l++
	}
	return l, l
}

// buildAddedLinePrefix builds a 1-based prefix sum array over line numbers [1..numLines]
// so range intersection checks (`hasAddedLineInRange(start, end)`) run in O(1).
func buildAddedLinePrefix(addedLines map[int]bool, numLines int) []int {
	if numLines <= 0 || len(addedLines) == 0 {
		return nil
	}
	prefix := make([]int, numLines+1)
	acc := 0
	for ln := 1; ln <= numLines; ln++ {
		if addedLines[ln] {
			acc++
		}
		prefix[ln] = acc
	}
	return prefix
}

func hasAddedLineInRange(prefix []int, startLine, endLine int) bool {
	if len(prefix) == 0 || startLine > endLine {
		return false
	}
	if startLine < 1 {
		startLine = 1
	}
	if endLine >= len(prefix) {
		endLine = len(prefix) - 1
	}
	if startLine > endLine {
		return false
	}
	return prefix[endLine]-prefix[startLine-1] > 0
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
	addedByPath := make(map[string]map[int]bool)
	addedTextByPath := make(map[string]map[int]string)
	maxLineByPath := make(map[string]int)
	needProd := false
	needTest := false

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
		m := addedByPath[entry.Path]
		if m == nil {
			m = make(map[int]bool)
			addedByPath[entry.Path] = m
			addedTextByPath[entry.Path] = make(map[int]string)
			if ClassifyDedupPartition(entry.Path) == PartitionTest {
				needTest = true
			} else {
				needProd = true
			}
		}
		m[entry.Line] = true
		addedTextByPath[entry.Path][entry.Line] = entry.Text
		if entry.Line > maxLineByPath[entry.Path] {
			maxLineByPath[entry.Path] = entry.Line
		}
		return true
	})

	// O(1) fast path: no eligible source files had added lines -> skip repo walk entirely.
	if len(addedByPath) == 0 {
		return findings
	}

	priorityPaths := make([]string, 0, len(addedByPath))
	for p := range addedByPath {
		priorityPaths = append(priorityPaths, p)
	}

	ti := newTokenInterner()
	prodFiles, testFiles, loadedPaths := walkRepoSourceFiles(
		repoRoot,
		normExempt,
		ignoreMatcher,
		needProd,
		needTest,
		priorityPaths,
		ti,
	)

	// Fallback for synthetic diff-only invocations where a diff path does not exist on disk
	// (strictly skips any path that exists on disk as symlink/junction/non-regular/binary/oversized).
	addSyntheticMissingDiffFiles(
		repoRoot,
		addedByPath,
		addedTextByPath,
		maxLineByPath,
		loadedPaths,
		caseInsensitiveSubpath,
		ti,
		&prodFiles,
		&testFiles,
	)

	if len(prodFiles) > 0 {
		findings = append(findings, scanPartitionDiffDedup(
			prodFiles, addedByPath, caseInsensitiveSubpath, cfg.MinLines, cfg.MinTokens, maxFindingsPerCategory-len(findings),
		)...)
	}
	if len(testFiles) > 0 && len(findings) < maxFindingsPerCategory {
		findings = append(findings, scanPartitionDiffDedup(
			testFiles, addedByPath, caseInsensitiveSubpath, cfg.TestMinLines, cfg.MinTokens, maxFindingsPerCategory-len(findings),
		)...)
	}

	sortPrescreenFindingsDeterministic(findings)
	if len(findings) > maxFindingsPerCategory {
		findings = findings[:maxFindingsPerCategory]
	}
	return findings
}

func addSyntheticMissingDiffFiles(
	repoRoot string,
	addedByPath map[string]map[int]bool,
	addedTextByPath map[string]map[int]string,
	maxLineByPath map[string]int,
	loadedPaths map[string]bool,
	caseInsensitive bool,
	ti *tokenInterner,
	prodFiles *[]tokenizedFile,
	testFiles *[]tokenizedFile,
) {
	var lowerLoaded map[string]bool
	if caseInsensitive {
		lowerLoaded = make(map[string]bool, len(loadedPaths))
		for p := range loadedPaths {
			lowerLoaded[strings.ToLower(p)] = true
		}
	}

	var rootHandle *os.Root
	if repoRoot != "" {
		if resolved, err := fsutil.ResolveDirStrictCycles(repoRoot); err == nil {
			if rh, rerr := os.OpenRoot(resolved); rerr == nil {
				rootHandle = rh
				defer rootHandle.Close()
			}
		}
	}

	missingPaths := make([]string, 0)
	for p := range addedByPath {
		if loadedPaths[p] || (caseInsensitive && lowerLoaded[strings.ToLower(p)]) {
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

	for _, p := range missingPaths {
		style, ok := dedupLexStyleForPath(p)
		if !ok {
			continue
		}
		maxLine := maxLineByPath[p]
		if maxLine <= 0 || maxLine > 20000 {
			continue
		}
		lines := make([]string, maxLine)
		for ln, text := range addedTextByPath[p] {
			if ln >= 1 && ln <= maxLine {
				lines[ln-1] = text
			}
		}
		joined := normalizeLineEndings(strings.Join(lines, "\n"))
		if int64(len(joined)) > dedupMaxFileBytes || strings.IndexByte(joined, 0) >= 0 {
			continue
		}
		toks := tokenizeSource(joined, style, ti)
		if len(toks) == 0 {
			continue
		}
		part := ClassifyDedupPartition(p)
		tf := tokenizedFile{
			path:      p,
			partition: part,
			lines:     lines,
			tokens:    toks,
		}
		if part == PartitionTest {
			*testFiles = append(*testFiles, tf)
		} else {
			*prodFiles = append(*prodFiles, tf)
		}
	}
}

func lookupAddedLinesForFile(relPath string, addedByPath map[string]map[int]bool, caseInsensitive bool) map[int]bool {
	if m, ok := addedByPath[relPath]; ok {
		return m
	}
	if !caseInsensitive {
		return nil
	}
	for p, m := range addedByPath {
		if strings.EqualFold(p, relPath) {
			return m
		}
	}
	return nil
}

func scanPartitionDiffDedup(
	files []tokenizedFile,
	addedByPath map[string]map[int]bool,
	caseInsensitive bool,
	minLines int,
	minTokens int,
	maxOut int,
) []PrescreenFinding {
	if len(files) == 0 || maxOut <= 0 {
		return nil
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].path < files[j].path
	})

	index := buildHashIndex(files, minTokens)
	if len(index) == 0 {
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

	for fi := range files {
		if len(findings) >= maxOut {
			break
		}
		fA := &files[fi]
		addedLines := lookupAddedLinesForFile(fA.path, addedByPath, caseInsensitive)
		if len(addedLines) == 0 || len(fA.hashes) == 0 {
			continue
		}
		addedPrefix := buildAddedLinePrefix(addedLines, len(fA.lines))
		cmpBudget := dedupMaxTokenCmpPerFile

		for posA := 0; posA < len(fA.hashes) && len(findings) < maxOut && cmpBudget > 0; {
			if !fA.hashValid[posA] {
				posA++
				continue
			}
			bucket := index[fA.hashes[posA]]
			if len(bucket) < 2 {
				posA++
				continue
			}

			var best *rawCloneMatch
			for _, cand := range bucket {
				if cmpBudget <= 0 {
					break
				}
				fj := cand.fileIdx
				posB := cand.tokIdx
				sameFile := fi == fj
				if sameFile && posA == posB {
					continue
				}
				fB := &files[fj]
				// O(1) left-maximality check prevents quadratic re-scanning of clone interiors.
				if posA > 0 && posB > 0 && fA.tokens[posA-1].normID == fB.tokens[posB-1].normID {
					continue
				}

				matchLen, cmpUsed := verifyAndExtend(fA.tokens, fB.tokens, posA, posB, minTokens, sameFile)
				cmpBudget -= cmpUsed
				if matchLen < minTokens {
					continue
				}

				startLineA := int(fA.tokens[posA].line)
				endLineA := int(fA.tokens[posA+matchLen-1].line)
				if !hasAddedLineInRange(addedPrefix, startLineA, endLineA) {
					continue
				}

				startLineB := int(fB.tokens[posB].line)
				endLineB := int(fB.tokens[posB+matchLen-1].line)
				if sameFile && rangesOverlap(startLineA, endLineA, startLineB, endLineB) {
					continue
				}

				_, _, isExact, valid := validateCloneSpan(fA.tokens, fB.tokens, posA, posB, matchLen, minLines)
				if !valid {
					continue
				}

				if isRedundantPair(fA.path, startLineA, endLineA, fB.path, startLineB, endLineB) {
					continue
				}

				m := &rawCloneMatch{
					fileA:      fi,
					startTokA:  posA,
					endTokA:    posA + matchLen,
					startLineA: startLineA,
					endLineA:   endLineA,
					fileB:      fj,
					startTokB:  posB,
					endTokB:    posB + matchLen,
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
				summary := fmt.Sprintf(
					"%s (%d lines, %d tokens) also at %s:%d-%d",
					label, lineSpan, best.tokenCount, fB.path, best.startLineB, best.endLineB,
				)
				snippet := extractRedactedSnippet(fA.lines, best.startLineA, best.endLineA)
				findings = append(findings, PrescreenFinding{
					Category: CategoryDedup,
					RuleID:   ruleID,
					Severity: SeverityWarn,
					Path:     fA.path,
					Line:     intPtr(best.startLineA),
					Summary:  summary,
					Snippet:  snippet,
				})
				posA = best.endTokA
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

// ScanRepoDedupClusters performs whole-repository Tier 1 Type-1/Type-2 structural
// clone detection grouped into deterministic CloneClusters across prod and test
// partitions. Exported for direct reuse by Stage 3 (`internal/simplify`).
func ScanRepoDedupClusters(repoRoot string, cfg DedupConfig) []CloneCluster {
	clusters := []CloneCluster{}
	if repoRoot == "" {
		return clusters
	}

	cfg = normalizeDedupConfig(cfg)
	normExempt := NormalizeExemptPatterns(cfg.ExemptPatterns)
	ignoreMatcher := gitutil.CompileBlockedStagedGlobs(cfg.IgnoreGlobs)

	ti := newTokenInterner()
	prodFiles, testFiles, _ := walkRepoSourceFiles(
		repoRoot,
		normExempt,
		ignoreMatcher,
		true,
		true,
		nil,
		ti,
	)

	if len(prodFiles) > 0 {
		clusters = append(clusters, scanPartitionRepoClusters(prodFiles, PartitionProd, cfg.MinLines, cfg.MinTokens)...)
	}
	if len(testFiles) > 0 {
		clusters = append(clusters, scanPartitionRepoClusters(testFiles, PartitionTest, cfg.TestMinLines, cfg.MinTokens)...)
	}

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
	return clusters
}

func scanPartitionRepoClusters(files []tokenizedFile, partition string, minLines, minTokens int) []CloneCluster {
	if len(files) == 0 {
		return nil
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].path < files[j].path
	})

	index := buildHashIndex(files, minTokens)
	if len(index) == 0 {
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

	for fi := range files {
		if len(clusters) >= dedupMaxClusters {
			break
		}
		fA := &files[fi]
		cmpBudget := dedupMaxTokenCmpPerFile

		for posA := 0; posA < len(fA.hashes) && len(clusters) < dedupMaxClusters && cmpBudget > 0; {
			if !fA.hashValid[posA] {
				posA++
				continue
			}
			bucket := index[fA.hashes[posA]]
			if len(bucket) < 2 {
				posA++
				continue
			}

			// Collect all forward (canonically ordered) maximal matches at posA.
			type peerMatch struct {
				fileIdx    int
				startLine  int
				endLine    int
				tokenCount int
				isExact    bool
			}
			var peers []peerMatch
			bestLen := 0
			allExact := true

			for _, cand := range bucket {
				if cmpBudget <= 0 {
					break
				}
				fj := cand.fileIdx
				posB := cand.tokIdx
				if fj < fi || (fj == fi && posB <= posA) {
					continue
				}
				fB := &files[fj]
				if posA > 0 && posB > 0 && fA.tokens[posA-1].normID == fB.tokens[posB-1].normID {
					continue
				}

				matchLen, cmpUsed := verifyAndExtend(fA.tokens, fB.tokens, posA, posB, minTokens, fi == fj)
				cmpBudget -= cmpUsed
				if matchLen < minTokens {
					continue
				}
				startLineA := int(fA.tokens[posA].line)
				endLineA := int(fA.tokens[posA+matchLen-1].line)
				startLineB := int(fB.tokens[posB].line)
				endLineB := int(fB.tokens[posB+matchLen-1].line)
				if fi == fj && rangesOverlap(startLineA, endLineA, startLineB, endLineB) {
					continue
				}
				if isCovered(fi, startLineA, endLineA) && isCovered(fj, startLineB, endLineB) {
					continue
				}
				_, _, isExact, valid := validateCloneSpan(fA.tokens, fB.tokens, posA, posB, matchLen, minLines)
				if !valid {
					continue
				}

				peers = append(peers, peerMatch{
					fileIdx:    fj,
					startLine:  startLineB,
					endLine:    endLineB,
					tokenCount: matchLen,
					isExact:    isExact,
				})
				if matchLen > bestLen {
					bestLen = matchLen
				}
				if !isExact {
					allExact = false
				}
			}

			if len(peers) == 0 {
				posA++
				continue
			}

			startLineA := int(fA.tokens[posA].line)
			endLineA := int(fA.tokens[posA+bestLen-1].line)
			occs := make([]CloneOccurrence, 0, 1+len(peers))
			occs = append(occs, CloneOccurrence{
				Path:       fA.path,
				StartLine:  startLineA,
				EndLine:    endLineA,
				TokenCount: bestLen,
			})
			covered[fi] = append(covered[fi], lineRange{start: startLineA, end: endLineA})

			for _, peer := range peers {
				fB := &files[peer.fileIdx]
				dupOcc := false
				for _, existing := range occs {
					if existing.Path == fB.path && rangesOverlapSignificantly(existing.StartLine, existing.EndLine, peer.startLine, peer.endLine) {
						dupOcc = true
						break
					}
				}
				if dupOcc {
					continue
				}
				occs = append(occs, CloneOccurrence{
					Path:       fB.path,
					StartLine:  peer.startLine,
					EndLine:    peer.endLine,
					TokenCount: peer.tokenCount,
				})
				covered[peer.fileIdx] = append(covered[peer.fileIdx], lineRange{start: peer.startLine, end: peer.endLine})
			}

			if len(occs) >= 2 {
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
					Snippet:     extractRedactedSnippet(fA.lines, startLineA, endLineA),
				})
			}

			posA += bestLen
		}
	}

	return clusters
}
