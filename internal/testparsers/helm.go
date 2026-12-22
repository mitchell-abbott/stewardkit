package testparsers

import (
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

var helmTestFileRE = regexp.MustCompile(`(?i)_test\.ya?ml$`)

type helmRawEntry struct {
	docIdx int
	title  string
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

func helmScalarString(node *yaml.Node) (string, bool) {
	node = helmDerefAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return "", false
	}
	val := strings.TrimSpace(node.Value)
	if val == "" {
		return "", false
	}
	return val, true
}

func helmExtractDoc(doc *yaml.Node, docIdx int, docSuites map[int]string, rawEntries *[]helmRawEntry) {
	if doc == nil {
		return
	}
	root := doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return
		}
		root = root.Content[0]
	}
	root = helmDerefAlias(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}

	for i := 0; i+1 < len(root.Content); i += 2 {
		key, ok := helmScalarString(root.Content[i])
		if !ok {
			continue
		}
		val := helmDerefAlias(root.Content[i+1])
		if val == nil {
			continue
		}
		switch key {
		case "suite":
			if suite, ok := helmScalarString(val); ok {
				docSuites[docIdx] = suite
			}
		case "tests":
			if val.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range val.Content {
				item = helmDerefAlias(item)
				if item == nil || item.Kind != yaml.MappingNode {
					continue
				}
				for j := 0; j+1 < len(item.Content); j += 2 {
					ik, ok := helmScalarString(item.Content[j])
					if !ok || ik != "it" {
						continue
					}
					if title, ok := helmScalarString(item.Content[j+1]); ok {
						*rawEntries = append(*rawEntries, helmRawEntry{docIdx: docIdx, title: title})
					}
				}
			}
		}
	}
}

// DiscoverHelmTestsSource extracts helm-unittest tests[].it names (with multi-doc
// `suite > title` disambiguation) from YAML source text using go.yaml.in/yaml/v4.
func DiscoverHelmTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	dec := yaml.NewDecoder(strings.NewReader(source))

	docSuites := make(map[int]string)
	var rawEntries []helmRawEntry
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
		helmExtractDoc(&doc, docIdx, docSuites, &rawEntries)
	}

	titleCounts := make(map[string]int, len(rawEntries))
	for _, entry := range rawEntries {
		titleCounts[entry.title]++
	}

	budget := NewTestOutputBudget()
	literals := make([]string, 0, len(rawEntries))
	for _, entry := range rawEntries {
		suite := docSuites[entry.docIdx]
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
