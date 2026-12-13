package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	zigTestFilenameRE = regexp.MustCompile(`(?:^test_.*|_test)\.zig$`)
	zigTestDeclRE     = regexp.MustCompile(`(?m)(?:^|[;{},])\s*test(?:\s+(?:@?"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*))?\s*\{`)
	zigTestDirNames   = map[string]bool{
		"tests": true,
		"test":  true,
	}
)

func zigLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.BlockComments = false
	cfg.SingleQuoteStrings = true
	cfg.ZigMultilineStrings = true
	return &cfg
}

// IsZigTestFile classifies a contained regular .zig file as a Zig test file by
// filename, parent directory segment (tests/test), or top-level/container test blocks.
func IsZigTestFile(path, relPosix string) bool {
	fname := filepath.Base(path)
	if !strings.HasSuffix(fname, ".zig") {
		return false
	}
	if zigTestFilenameRE.MatchString(fname) {
		return true
	}
	parts := strings.Split(strings.TrimSuffix(relPosix, "/"), "/")
	if len(parts) > 1 {
		for _, part := range parts[:len(parts)-1] {
			if zigTestDirNames[part] {
				return true
			}
		}
	}
	content, err := ReadTestFileUTF8(path)
	if err != nil {
		return false
	}
	return zigTestDeclRE.MatchString(content)
}

// DiscoverZigTests extracts Zig named, identifier, and anonymous test blocks at statement boundaries.
func DiscoverZigTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverZigTestsSource(source), nil
}

// DiscoverZigTestsSource extracts Zig named, identifier, and anonymous test blocks from Zig source text.
func DiscoverZigTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := TokenizeCFamily(source, zigLexerConfig())
	total := len(tokens)

	literalTests := []string{}
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]
		if tk.Kind != TokIdent || tk.Value != "test" {
			i++
			continue
		}

		atBoundary := i == 0 || (tokens[i-1].Kind == TokPunct &&
			(tokens[i-1].Value == ";" || tokens[i-1].Value == "}" || tokens[i-1].Value == "{" || tokens[i-1].Value == ","))
		if !atBoundary {
			i++
			continue
		}

		// `test "description" { ... }`
		if i+2 < total &&
			tokens[i+1].Kind == TokString &&
			tokens[i+2].Kind == TokPunct &&
			tokens[i+2].Value == "{" {
			literalTests = append(literalTests, tokens[i+1].Value)
			i += 3
			continue
		}

		// `test @"escaped ident" { ... }`
		if i+3 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "@" &&
			tokens[i+2].Kind == TokString &&
			tokens[i+3].Kind == TokPunct &&
			tokens[i+3].Value == "{" {
			literalTests = append(literalTests, tokens[i+2].Value)
			i += 4
			continue
		}

		// `test Ident { ... }` (decltest)
		if i+2 < total &&
			tokens[i+1].Kind == TokIdent &&
			tokens[i+2].Kind == TokPunct &&
			tokens[i+2].Value == "{" {
			literalTests = append(literalTests, tokens[i+1].Value)
			i += 3
			continue
		}

		// Anonymous `test { ... }`
		if i+1 < total && tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "{" {
			dynamicCount++
			i += 2
			continue
		}

		i++
	}

	return DiscoveredFileTests{
		LiteralTests: literalTests,
		DynamicCount: dynamicCount,
	}
}
