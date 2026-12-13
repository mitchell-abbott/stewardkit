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

// MaxDiscoveredTestBytes bounds total materialized bytes across LiteralTests
// for a single file to prevent O(N^2) qualified-name heap exhaustion.
const MaxDiscoveredTestBytes = 4 * MaxParserReadBytes

// DiscoveredOutputBudgetError is reported in DiscoveredFileTests.ParseError
// when a single test file's materialized test names exceed MaxDiscoveredTestBytes.
const DiscoveredOutputBudgetError = "discovered test names exceed maximum output size"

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
	Parent         *ScopeNode
	Name           string
	Depth          int
	TotalNameBytes int
}

// PushScope returns a new ScopeNode chained onto parent with the given name in O(1) time.
func PushScope(parent *ScopeNode, name string) *ScopeNode {
	if parent == nil {
		return &ScopeNode{
			Name:           name,
			Depth:          1,
			TotalNameBytes: len(name),
		}
	}
	return &ScopeNode{
		Parent:         parent,
		Name:           name,
		Depth:          parent.Depth + 1,
		TotalNameBytes: parent.TotalNameBytes + len(name),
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

// JoinedLen returns the exact byte length of s.Join(sep) in O(1) time without
// allocating, where sepLen is len(sep). Returns 0 when s is nil.
func (s *ScopeNode) JoinedLen(sepLen int) int {
	if s == nil {
		return 0
	}
	if sepLen <= 0 || s.Depth <= 1 {
		return s.TotalNameBytes
	}
	return s.TotalNameBytes + (s.Depth-1)*sepLen
}

// JoinCached returns s.Join(sep), memoizing the joined string in cache when
// cache is non-nil. Returns "" when s is nil.
func (s *ScopeNode) JoinCached(sep string, cache map[*ScopeNode]string) string {
	if s == nil {
		return ""
	}
	if cache != nil {
		if cached, ok := cache[s]; ok {
			return cached
		}
	}
	joined := s.Join(sep)
	if cache != nil {
		cache[s] = joined
	}
	return joined
}

// TestOutputBudget tracks cumulative materialized byte size across LiteralTests
// for a single file so deeply nested duplicate scopes cannot exhaust heap memory.
type TestOutputBudget struct {
	Used  int
	Limit int
}

// NewTestOutputBudget returns a TestOutputBudget initialized with MaxDiscoveredTestBytes.
func NewTestOutputBudget() TestOutputBudget {
	return TestOutputBudget{Limit: int(MaxDiscoveredTestBytes)}
}

// Reserve attempts to account for n additional materialized bytes within the
// budget. It returns false without mutating Used if n is negative or would
// exceed Limit.
func (b *TestOutputBudget) Reserve(n int) bool {
	if n < 0 || b.Limit < b.Used || n > b.Limit-b.Used {
		return false
	}
	b.Used += n
	return true
}

// ReserveQualified attempts to account for prefixLen + sepLen + nameLen
// additional materialized bytes without risking signed-integer addition overflow.
func (b *TestOutputBudget) ReserveQualified(prefixLen, sepLen, nameLen int) bool {
	if prefixLen < 0 || sepLen < 0 || nameLen < 0 || b.Limit < b.Used {
		return false
	}
	rem := b.Limit - b.Used
	if prefixLen > rem {
		return false
	}
	rem -= prefixLen
	if sepLen > rem {
		return false
	}
	rem -= sepLen
	if nameLen > rem {
		return false
	}
	rem -= nameLen
	b.Used = b.Limit - rem
	return true
}

// ExceededOutputBudgetResult returns the standardized DiscoveredFileTests error
// result reported when a file's discovered test names exceed MaxDiscoveredTestBytes.
func ExceededOutputBudgetResult() DiscoveredFileTests {
	return DiscoveredFileTests{
		LiteralTests: []string{},
		ParseError:   DiscoveredOutputBudgetError,
	}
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
