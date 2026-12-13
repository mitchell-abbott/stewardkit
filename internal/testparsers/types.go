// Package testparsers provides pure-stdlib static test discovery primitives,
// a shared C-family tokenizer, and universal lexer-based doc-reader test scanning
// across all supported languages.
package testparsers

import (
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

// MaxParserReadBytes is the default upper bound (10 MiB) for reading test files
// during static test discovery and doc-reader scanning.
const MaxParserReadBytes int64 = 10 * 1024 * 1024

// Supported LanguageAdapter.DocReaderMode values.
const (
	DocReaderModeAST          = "ast"
	DocReaderModeLexer        = "lexer"
	DocReaderModeNonFileIODSL = "non_file_io_dsl"
)

// ValidDocReaderModes enumerates the valid LanguageAdapter.DocReaderMode values.
var ValidDocReaderModes = map[string]bool{
	DocReaderModeAST:          true,
	DocReaderModeLexer:        true,
	DocReaderModeNonFileIODSL: true,
}

// DiscoveredFileTests holds statically discovered tests from a single test file.
type DiscoveredFileTests struct {
	LiteralTests []string `json:"literal_tests"`
	DynamicCount int      `json:"dynamic_count"`
	ParseError   string   `json:"parse_error,omitempty"`
}

// DocReaderFinding represents a test that reads a repository Markdown doc file
// instead of testing application behavior.
type DocReaderFinding struct {
	File     string `json:"file"`
	TestName string `json:"test_name"`
	Line     int    `json:"line"`
	DocRef   string `json:"doc_ref"`
	Language string `json:"language"`
}

// LanguageAdapter defines the static test-file matcher, parser, and doc-reader
// contract for one supported language.
type LanguageAdapter struct {
	Name            string
	MatchesFile     func(path, relPosix string) bool
	Discover        func(path string) (DiscoveredFileTests, error)
	DocReaderMode   string
	CheckDocReaders func(path, relFile string) ([]DocReaderFinding, error)
	DocReaderNote   string
}

// ReadTestFileUTF8 reads a regular UTF-8 test file up to MaxParserReadBytes
// without following symlinks or junctions, strips an optional leading UTF-8 BOM,
// and normalizes CRLF/CR line endings to LF.
func ReadTestFileUTF8(path string) (string, error) {
	return ReadTestFileUTF8Bounded(path, MaxParserReadBytes)
}

// ReadTestFileUTF8Bounded reads a regular UTF-8 file up to maxBytes without
// following symlinks or junctions, strips an optional leading UTF-8 BOM,
// and normalizes CRLF/CR line endings to LF.
func ReadTestFileUTF8Bounded(path string, maxBytes int64) (string, error) {
	raw, err := fsutil.ReadRegularUTF8Bounded(path, maxBytes)
	if err != nil {
		return "", err
	}
	return normalizeTestSource(raw), nil
}

func normalizeTestSource(raw string) string {
	raw = strings.TrimPrefix(raw, "\ufeff")
	if !strings.ContainsRune(raw, '\r') {
		return raw
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	return strings.ReplaceAll(raw, "\r", "\n")
}
