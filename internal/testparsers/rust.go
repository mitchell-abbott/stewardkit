package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	rustTestFilenameRE = regexp.MustCompile(`(?:^test_.*|_tests?)\.rs$`)
	rustNonTestMods    = map[string]bool{
		"mod.rs":    true,
		"common.rs": true,
	}
	rustTestAttrRE = regexp.MustCompile(
		`#\[\s*(?:` +
			`test\s*\]` +
			`|cfg\(\s*test\s*\)` +
			`|[A-Za-z0-9_:]*(?:::test)\s*(?:\(|\])` +
			`|(?:[A-Za-z0-9_:]*::)?(?:rstest|test_case|wasm_bindgen_test)\s*(?:\(|\])` +
			`)`,
	)
	rustFnModifiers = map[string]bool{
		"default": true,
		"const":   true,
		"async":   true,
		"unsafe":  true,
	}
	rustExactMacroNames = map[string]bool{
		"rstest":            true,
		"test_case":         true,
		"wasm_bindgen_test": true,
	}
)

func rustLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.NestedBlockComments = true
	cfg.SingleQuoteStrings = false
	cfg.RustCharAndLifetimes = true
	cfg.RustRawStrings = true
	return &cfg
}

// IsRustTestPathOnly classifies a .rs file by filename or tests/ parent directory
// without reading file contents. It returns (false, false) for non-.rs files,
// (true, false) when the path alone identifies a Rust test file, and (false, true)
// when content sniffing via IsRustTestContent is required.
func IsRustTestPathOnly(path, relPosix string) (matched bool, needsContent bool) {
	fname := filepath.Base(path)
	if !strings.HasSuffix(fname, ".rs") {
		return false, false
	}
	if rustTestFilenameRE.MatchString(fname) {
		return true, false
	}
	normRel := strings.ReplaceAll(relPosix, `\`, "/")
	rawParts := strings.Split(normRel, "/")
	if len(rawParts) > 1 && !rustNonTestMods[fname] {
		for _, part := range rawParts[:len(rawParts)-1] {
			if part == "tests" {
				return true, false
			}
		}
	}
	return false, true
}

// IsRustTestContent reports whether already-read Rust source text contains Rust
// test attributes.
func IsRustTestContent(source string) bool {
	return rustTestAttrRE.MatchString(source)
}

// IsRustTestFile classifies a contained regular .rs file as a Rust test file by
// filename, tests/ parent directory, or Rust test attributes.
func IsRustTestFile(path, relPosix string) bool {
	matched, needsContent := IsRustTestPathOnly(path, relPosix)
	if matched || !needsContent {
		return matched
	}
	content, err := ReadTestFileUTF8(path)
	if err != nil {
		return false
	}
	return IsRustTestContent(content)
}

func rustIsTestAttribute(tokens []Token, lbracketIdx, closeAfter int) bool {
	pos := lbracketIdx + 1
	end := closeAfter - 1 // index of closing `]`
	if pos >= end {
		return false
	}

	// Allow optional leading `::`
	if pos+1 < end &&
		tokens[pos].Kind == TokPunct && tokens[pos].Value == ":" &&
		tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ":" {
		pos += 2
	}

	if pos >= end || tokens[pos].Kind != TokIdent {
		return false
	}
	segments := []string{tokens[pos].Value}
	pos++

	for pos+2 < end &&
		tokens[pos].Kind == TokPunct && tokens[pos].Value == ":" &&
		tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ":" &&
		tokens[pos+2].Kind == TokIdent {
		segments = append(segments, tokens[pos+2].Value)
		pos += 3
	}

	// Must be followed by `]` or `(` (reject `#[test = "..."]` key-value forms)
	if pos < end && !(tokens[pos].Kind == TokPunct && tokens[pos].Value == "(") {
		return false
	}

	last := segments[len(segments)-1]
	if last == "test" {
		if len(segments) == 1 {
			return pos == end
		}
		return true
	}
	return rustExactMacroNames[last]
}

// DiscoverRustTests extracts Rust test functions decorated with test attributes,
// qualified by enclosing inline mod blocks.
func DiscoverRustTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverRustTestsSource(source), nil
}

// DiscoverRustTestsSource extracts Rust test functions from Rust source text.
func DiscoverRustTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, rustLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	braceDepth := 0
	var modDepths []int
	var modScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	pendingModName := ""
	hasPendingMod := false
	hasTestAttr := false
	attrBraceDepth := -1
	found := []string{}

	i := 0
	for i < total {
		tk := tokens[i]

		// Inner attribute `#![...]` — skip without altering test-attribute state
		if tk.Kind == TokPunct && tk.Value == "#" &&
			i+2 < total &&
			tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "!" &&
			tokens[i+2].Kind == TokPunct && tokens[i+2].Value == "[" {
			if after, ok := dt.SkipBalanced(tokens, i+2, "["); ok {
				i = after
			} else {
				i += 3
			}
			continue
		}

		// Outer attribute `#[...]`
		if tk.Kind == TokPunct && tk.Value == "#" &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "[" {
			if after, ok := dt.SkipBalanced(tokens, i+1, "["); ok {
				if rustIsTestAttribute(tokens, i+1, after) {
					hasTestAttr = true
					attrBraceDepth = braceDepth
				}
				i = after
				continue
			}
			i += 2
			continue
		}

		// Track braces and inline `mod <name> { ... }` scope
		if tk.Kind == TokPunct && tk.Value == "{" {
			braceDepth++
			if hasPendingMod {
				modDepths = append(modDepths, braceDepth)
				modScope = PushScope(modScope, pendingModName)
				pendingModName = ""
				hasPendingMod = false
			}
			hasTestAttr = false
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(modDepths) > 0 && modDepths[len(modDepths)-1] == braceDepth {
				modDepths = modDepths[:len(modDepths)-1]
				if modScope != nil {
					modScope = modScope.Parent
				}
			}
			if braceDepth > 0 {
				braceDepth--
			}
			pendingModName = ""
			hasPendingMod = false
			hasTestAttr = false
			i++
			continue
		}

		// Inline module declaration: `mod <name> {`
		if tk.Kind == TokIdent && tk.Value == "mod" &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == "." || tokens[i-1].Value == ":"))) &&
			i+2 < total &&
			tokens[i+1].Kind == TokIdent {
			hasTestAttr = false
			if tokens[i+2].Kind == TokPunct && tokens[i+2].Value == "{" {
				pendingModName = tokens[i+1].Value
				hasPendingMod = true
			}
			i += 2
			continue
		}

		// Function declaration: `fn <name>[<...>](`
		if tk.Kind == TokIdent && tk.Value == "fn" {
			if i+1 < total && tokens[i+1].Kind == TokIdent {
				fnName := tokens[i+1].Value
				scan := i + 2
				if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "<" {
					if afterGen, ok := SkipAngleWithTable(tokens, scan, dt); ok {
						scan = afterGen
					}
				}
				if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "(" {
					if hasTestAttr && attrBraceDepth == braceDepth {
						if modScope != nil {
							if !budget.ReserveQualified(modScope.JoinedLen(1), 1, len(fnName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, modScope.JoinCached(".", prefixCache)+"."+fnName)
						} else {
							if !budget.Reserve(len(fnName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, fnName)
						}
					}
					hasTestAttr = false
					i = scan + 1
					continue
				}
			}
			hasTestAttr = false
			i++
			continue
		}

		// Modifiers allowed between `#[test]` and `fn`
		if hasTestAttr && attrBraceDepth == braceDepth {
			if tk.Kind == TokIdent && tk.Value == "pub" {
				if i+1 < total && tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "(" {
					if afterVis, ok := dt.SkipBalanced(tokens, i+1, "("); ok {
						i = afterVis
						continue
					}
				}
				i++
				continue
			}
			if tk.Kind == TokIdent && tk.Value == "extern" {
				if i+1 < total && tokens[i+1].Kind == TokString {
					i += 2
					continue
				}
				i++
				continue
			}
			if tk.Kind == TokIdent && rustFnModifiers[tk.Value] {
				i++
				continue
			}
			// Any other token breaks the attribute -> fn attachment
			hasTestAttr = false
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}
