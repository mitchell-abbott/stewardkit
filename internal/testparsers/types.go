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
	Name                             string
	MatchesFile                      func(path, relPosix string) bool
	MatchesPathOnly                  func(path, relPosix string) (matched bool, needsContent bool)
	MatchesContent                   func(source string) bool
	Discover                         func(path string) (DiscoveredFileTests, error)
	DiscoverSource                   func(source string) DiscoveredFileTests
	DocReaderMode                    string
	CheckDocReaders                  func(path, relFile string) ([]DocReaderFinding, error)
	CheckDocReadersSource            func(source, relFile string) ([]DocReaderFinding, error)
	DiscoverAndCheckDocReadersSource func(source, relFile string) (DiscoveredFileTests, []DocReaderFinding, error)
	DocReaderNote                    string
}

// ScopeNode is an immutable parent-linked scope chain node that records nested
// suite/class/module scopes in O(1) time per push and materializes the full
// scope path only on demand (for example, when disambiguating duplicate test titles).
type ScopeNode struct {
	Parent *ScopeNode
	Name   string
}

// PushScope returns a new ScopeNode chained onto parent with the given name in O(1) time.
func PushScope(parent *ScopeNode, name string) *ScopeNode {
	return &ScopeNode{
		Parent: parent,
		Name:   name,
	}
}

// Path materializes the root-to-leaf scope names on demand.
// Returns nil when s is nil.
func (s *ScopeNode) Path() []string {
	depth := 0
	for cur := s; cur != nil; cur = cur.Parent {
		depth++
	}
	if depth == 0 {
		return nil
	}
	parts := make([]string, depth)
	for cur := s; cur != nil; cur = cur.Parent {
		depth--
		parts[depth] = cur.Name
	}
	return parts
}

// Join materializes the root-to-leaf scope names joined by sep on demand.
// Returns "" when s is nil.
func (s *ScopeNode) Join(sep string) string {
	if s == nil {
		return ""
	}
	if s.Parent == nil {
		return s.Name
	}
	return strings.Join(s.Path(), sep)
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

// ReadTestFileInRoot reads a regular UTF-8 test file strictly inside root up to
// MaxParserReadBytes using os.Root containment (rejecting symlinks, junctions,
// and root-escaping paths), strips an optional leading UTF-8 BOM, and normalizes
// CRLF/CR line endings to LF.
func ReadTestFileInRoot(root, relPath string) (string, error) {
	return ReadTestFileInRootBounded(root, relPath, MaxParserReadBytes)
}

// ReadTestFileInRootBounded reads a regular UTF-8 test file strictly inside root
// up to maxBytes using os.Root containment (rejecting symlinks, junctions, and
// root-escaping paths), strips an optional leading UTF-8 BOM, and normalizes
// CRLF/CR line endings to LF.
func ReadTestFileInRootBounded(root, relPath string, maxBytes int64) (string, error) {
	raw, err := fsutil.ReadRegularUTF8InRoot(root, relPath, maxBytes)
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
