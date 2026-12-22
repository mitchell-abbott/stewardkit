package testparsers

import (
	"path/filepath"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

var batsANSICEscapes = map[byte]byte{
	'a':  '\a',
	'b':  '\b',
	'e':  0x1b,
	'E':  0x1b,
	'f':  '\f',
	'n':  '\n',
	'r':  '\r',
	't':  '\t',
	'v':  '\v',
	'\\': '\\',
	'\'': '\'',
	'"':  '"',
	'?':  '?',
}

// IsBatsTestFile reports whether path is a Bats test file (*.bats).
func IsBatsTestFile(path, relPosix string) bool {
	_ = relPosix
	return strings.HasSuffix(filepath.Base(path), ".bats")
}

func batsDecodeANSIC(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '\\' && i+1 < len(raw) {
			nxt := raw[i+1]
			if nxt < utf8.RuneSelf {
				if repl, ok := batsANSICEscapes[nxt]; ok {
					out.WriteByte(repl)
				} else {
					out.WriteByte('\\')
					out.WriteByte(nxt)
				}
				i += 2
				continue
			}
			r, sz := utf8.DecodeRuneInString(raw[i+1:])
			out.WriteByte('\\')
			out.WriteRune(r)
			i += 1 + sz
			continue
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String()
}

func batsUnescapeDblQuotedLit(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			switch raw[i+1] {
			case '"', '\\', '$', '`':
				out.WriteByte(raw[i+1])
				i++
				continue
			case '\n':
				i++
				continue
			}
		}
		out.WriteByte(raw[i])
	}
	return out.String()
}

func batsWordIsAtTest(w *syntax.Word) bool {
	return w != nil && w.Lit() == "@test"
}

func batsWordStartsWithOption(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(lit.Value, "--")
}

func batsNormalizeTaggedLine(lineParser *syntax.Parser, line, trimmed string) (string, bool) {
	wordIdx := 0
	sawOption := false
	lastOptEnd := 0
	offset := 0

	for w, err := range lineParser.WordsSeq(strings.NewReader(line)) {
		if err != nil {
			break
		}
		if wordIdx == 0 {
			if !batsWordIsAtTest(w) {
				return "", false
			}
			wordIdx++
			continue
		}
		if batsWordStartsWithOption(w) {
			sawOption = true
			lastOptEnd = int(w.End().Offset())
			wordIdx++
			continue
		}
		if !sawOption {
			return "", false
		}
		offset = int(w.Pos().Offset())
		break
	}

	if !sawOption {
		return "", false
	}
	if offset == 0 && lastOptEnd > 0 && lastOptEnd < len(line) {
		rest := strings.TrimLeft(line[lastOptEnd:], " \t")
		if rest != "" && !strings.HasPrefix(rest, "--") {
			offset = len(line) - len(rest)
		}
	}
	if offset <= 0 || offset >= len(line) {
		return "", false
	}
	indent := line[:len(line)-len(trimmed)]
	return indent + "@test " + line[offset:], true
}

// batsNormalizeTaggedHeaders strips Bats 1.8+ `@test --tags=...` option words
// before the test description so mvdan.cc/sh/v3/syntax's LangBats parser
// recognizes the @test declaration while preserving 1:1 line numbers.
func batsNormalizeTaggedHeaders(source string) string {
	if !strings.Contains(source, "@test") || !strings.Contains(source, "--") {
		return source
	}
	lines := strings.Split(source, "\n")
	changed := false
	lineParser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if !strings.HasPrefix(trimmed, "@test") || len(trimmed) <= 5 {
			continue
		}
		if trimmed[5] != ' ' && trimmed[5] != '\t' {
			continue
		}
		after := strings.TrimLeft(trimmed[5:], " \t")
		if !strings.HasPrefix(after, "--") {
			continue
		}
		if rewritten, ok := batsNormalizeTaggedLine(lineParser, line, trimmed); ok {
			lines[i] = rewritten
			changed = true
		}
	}
	if !changed {
		return source
	}
	return strings.Join(lines, "\n")
}

func batsExtractStaticDescription(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var out strings.Builder
	hasQuoted := false
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted:
			hasQuoted = true
			if p.Dollar {
				out.WriteString(batsDecodeANSIC(p.Value))
			} else {
				out.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			hasQuoted = true
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				out.WriteString(batsUnescapeDblQuotedLit(lit.Value))
			}
		case *syntax.Lit:
			out.WriteString(p.Value)
		default:
			return "", false
		}
	}
	if !hasQuoted {
		return "", false
	}
	return out.String(), true
}

// DiscoverBatsTestsSource extracts top-level @test blocks (including --tags=...
// options) from Bats test source text using mvdan.cc/sh/v3/syntax (LangBats).
func DiscoverBatsTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	normalized := batsNormalizeTaggedHeaders(source)

	parser := syntax.NewParser(syntax.Variant(syntax.LangBats))
	file, parseErr := parser.Parse(strings.NewReader(normalized), "")
	var parseErrMsg string
	if parseErr != nil {
		parseErrMsg = parseErr.Error()
	}
	if file == nil {
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   parseErrMsg,
		}
	}

	budget := NewTestOutputBudget()
	literalTests := []string{}
	dynamicCount := 0

	for _, stmt := range file.Stmts {
		td, ok := stmt.Cmd.(*syntax.TestDecl)
		if !ok || td.Description == nil {
			continue
		}
		if title, isStatic := batsExtractStaticDescription(td.Description); isStatic {
			if !budget.Reserve(len(title)) {
				return ExceededOutputBudgetResult()
			}
			literalTests = append(literalTests, title)
		} else {
			dynamicCount++
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literalTests,
		DynamicCount: dynamicCount,
		ParseError:   parseErrMsg,
	}
}

// DiscoverBatsTests reads a Bats test file and extracts top-level @test blocks.
func DiscoverBatsTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverBatsTestsSource(source), nil
}
