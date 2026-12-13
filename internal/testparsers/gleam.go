package testparsers

import (
	"path/filepath"
	"strings"
)

func gleamLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.BlockComments = false
	cfg.SingleQuoteStrings = false
	return &cfg
}

// IsGleamTestFile reports whether path is a Gleam test file (*_test.gleam).
func IsGleamTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), "_test.gleam")
}

// DiscoverGleamTests extracts top-level zero-arity `pub fn <name>_test()` Gleeunit functions.
func DiscoverGleamTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverGleamTestsSource(source), nil
}

// DiscoverGleamTestsSource extracts top-level zero-arity `pub fn <name>_test()` functions from Gleam source text.
func DiscoverGleamTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := TokenizeCFamily(source, gleamLexerConfig())
	total := len(tokens)

	braceDepth := 0
	found := []string{}

	i := 0
	for i < total {
		tk := tokens[i]
		if tk.Kind == TokPunct {
			if tk.Value == "{" {
				braceDepth++
			} else if tk.Value == "}" {
				if braceDepth > 0 {
					braceDepth--
				}
			}
			i++
			continue
		}

		if braceDepth == 0 &&
			tk.Kind == TokIdent &&
			tk.Value == "pub" &&
			i+4 < total &&
			tokens[i+1].Kind == TokIdent &&
			tokens[i+1].Value == "fn" &&
			tokens[i+2].Kind == TokIdent &&
			strings.HasSuffix(tokens[i+2].Value, "_test") &&
			tokens[i+3].Kind == TokPunct &&
			tokens[i+3].Value == "(" &&
			tokens[i+4].Kind == TokPunct &&
			tokens[i+4].Value == ")" {
			found = append(found, tokens[i+2].Value)
			i += 5
			continue
		}

		i++
	}

	return DiscoveredFileTests{
		LiteralTests: found,
	}
}
