package testparsers

import (
	"path/filepath"
	"strings"
)

var goTestPrefixes = [...]string{"Test", "Benchmark", "Fuzz", "Example"}

func goLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.BacktickRawStrings = true
	return &cfg
}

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
// Example* functions from Go source text.
func DiscoverGoTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, goLexerConfig())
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
			tk.Value == "func" &&
			i+2 < total &&
			tokens[i+1].Kind == TokIdent &&
			tokens[i+2].Kind == TokPunct &&
			tokens[i+2].Value == "(" {
			name := tokens[i+1].Value
			if goIsTestFuncName(name) {
				isValid := true
				if strings.HasPrefix(name, "Example") {
					isValid = i+4 < total &&
						tokens[i+3].Kind == TokPunct &&
						tokens[i+3].Value == ")" &&
						tokens[i+4].Kind == TokPunct &&
						tokens[i+4].Value == "{"
				}
				if isValid {
					found = append(found, name)
				}
			}
			i += 2
			continue
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}
