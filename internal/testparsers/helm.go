package testparsers

import (
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	maxHelmVisitedNodes = 262144
	maxHelmRawEntries   = 262144
)

var helmTestFileRE = regexp.MustCompile(`(?i)_test\.ya?ml$`)

type helmRawEntry struct {
	docIdx int
	title  string
}

type helmCachedScalar struct {
	val string
	ok  bool
}

type helmExtractState struct {
	docSuites       map[int]string
	rawEntries      []helmRawEntry
	rawBudget       TestOutputBudget
	visitedNodes    int
	scalarCache     map[*yaml.Node]helmCachedScalar
	itemTitlesCache map[*yaml.Node][]string
}

func newHelmExtractState() *helmExtractState {
	return &helmExtractState{
		docSuites: make(map[int]string),
		rawBudget: NewTestOutputBudget(),
	}
}

// IsHelmTestFile reports whether path matches Helm unittest naming
// (*_test.yaml, *_test.yml, case-insensitive).
func IsHelmTestFile(path, relPosix string) bool {
	_ = relPosix
	return helmTestFileRE.MatchString(filepath.Base(path))
}

func helmDerefAlias(node *yaml.Node) *yaml.Node {
	const maxAliasHops = 8
	for hops := 0; node != nil && node.Kind == yaml.AliasNode && hops < maxAliasHops; hops++ {
		node = node.Alias
	}
	if node != nil && node.Kind == yaml.AliasNode {
		return nil
	}
	return node
}

func (s *helmExtractState) visit() bool {
	s.visitedNodes++
	return s.visitedNodes <= maxHelmVisitedNodes
}

func (s *helmExtractState) scalarString(node *yaml.Node) (string, bool) {
	node = helmDerefAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return "", false
	}
	if cached, seen := s.scalarCache[node]; seen {
		return cached.val, cached.ok
	}
	val := strings.TrimSpace(node.Value)
	res := helmCachedScalar{val: val, ok: val != ""}
	s.scalarCache[node] = res
	return res.val, res.ok
}

func (s *helmExtractState) extractItemTitles(item *yaml.Node) ([]string, bool) {
	item = helmDerefAlias(item)
	if item == nil || item.Kind != yaml.MappingNode {
		return nil, true
	}
	if cached, seen := s.itemTitlesCache[item]; seen {
		return cached, true
	}
	var titles []string
	for j := 0; j+1 < len(item.Content); j += 2 {
		if !s.visit() {
			return nil, false
		}
		ik, ok := s.scalarString(item.Content[j])
		if !ok || ik != "it" {
			continue
		}
		if title, ok := s.scalarString(item.Content[j+1]); ok {
			titles = append(titles, title)
		}
	}
	s.itemTitlesCache[item] = titles
	return titles, true
}

func (s *helmExtractState) extractTests(docIdx int, seq *yaml.Node) bool {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return true
	}
	for _, item := range seq.Content {
		if !s.visit() {
			return false
		}
		titles, ok := s.extractItemTitles(item)
		if !ok {
			return false
		}
		for _, title := range titles {
			if !s.visit() {
				return false
			}
			if len(s.rawEntries) >= maxHelmRawEntries || !s.rawBudget.Reserve(max(1, len(title))) {
				return false
			}
			s.rawEntries = append(s.rawEntries, helmRawEntry{docIdx: docIdx, title: title})
		}
	}
	return true
}

func (s *helmExtractState) extractDoc(doc *yaml.Node, docIdx int) bool {
	if doc == nil {
		return true
	}
	root := doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return true
		}
		root = root.Content[0]
	}
	root = helmDerefAlias(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return true
	}

	s.scalarCache = make(map[*yaml.Node]helmCachedScalar)
	s.itemTitlesCache = make(map[*yaml.Node][]string)

	for i := 0; i+1 < len(root.Content); i += 2 {
		if !s.visit() {
			return false
		}
		key, ok := s.scalarString(root.Content[i])
		if !ok {
			continue
		}
		val := helmDerefAlias(root.Content[i+1])
		if val == nil {
			continue
		}
		switch key {
		case "suite":
			if suite, ok := s.scalarString(val); ok {
				s.docSuites[docIdx] = suite
			}
		case "tests":
			if !s.extractTests(docIdx, val) {
				return false
			}
		}
	}
	return true
}

// DiscoverHelmTestsSource extracts helm-unittest tests[].it names (with multi-doc
// `suite > title` disambiguation) from YAML source text using go.yaml.in/yaml/v4.
func DiscoverHelmTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	dec := yaml.NewDecoder(strings.NewReader(source))

	state := newHelmExtractState()
	var parseErrMsg string

	for docIdx := 0; ; docIdx++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			parseErrMsg = err.Error()
			break
		}
		if !state.extractDoc(&doc, docIdx) {
			return ExceededOutputBudgetResult()
		}
	}

	titleCounts := make(map[string]int, len(state.rawEntries))
	for _, entry := range state.rawEntries {
		titleCounts[entry.title]++
	}

	budget := NewTestOutputBudget()
	literals := make([]string, 0, len(state.rawEntries))
	for _, entry := range state.rawEntries {
		suite := state.docSuites[entry.docIdx]
		if titleCounts[entry.title] > 1 && suite != "" {
			if !budget.ReserveQualified(len(suite), 3, len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, suite+" > "+entry.title)
		} else {
			if !budget.Reserve(len(entry.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, entry.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		ParseError:   parseErrMsg,
	}
}

// DiscoverHelmTests reads a Helm unittest YAML file and extracts tests[].it names.
func DiscoverHelmTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverHelmTestsSource(source), nil
}
