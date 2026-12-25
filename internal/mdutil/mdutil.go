// Package mdutil provides pure-leaf GFM Markdown parsing, AST extraction,
// linear-time inline-code helpers, and strict pipe-table/formatting utilities
// backed by github.com/yuin/goldmark.
package mdutil

import (
	"bytes"
	"sort"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// ParseOptions configures ParseGFM behavior.
type ParseOptions struct {
	// StripFrontmatter removes a valid leading YAML frontmatter block
	// (`---` on line 1 through closing `---`) before passing the body to
	// goldmark so standard CommonMark never misparses `---` delimiters as a
	// ThematicBreak followed by a Setext H2 heading.
	StripFrontmatter bool
}

// Document is a parsed GFM Markdown document backed by goldmark.
type Document struct {
	// Raw is the LF-normalized full input text.
	Raw string
	// Lines is SplitLFLines(Raw); index i corresponds to 1-based line i+1.
	Lines []string
	// Body is the LF-normalized Markdown body parsed by goldmark (with leading
	// YAML frontmatter removed when ParseOptions.StripFrontmatter is set).
	Body string
	// BodyBytes holds []byte(Body) for goldmark AST segment extraction.
	BodyBytes []byte
	// BodyStartLine is the 1-based line number in Raw where Body begins
	// (1 when no frontmatter was stripped).
	BodyStartLine int
	// HasFrontmatter reports whether leading YAML frontmatter was stripped.
	HasFrontmatter bool
	// LineStarts holds the 0-based byte offset in Body of each line in Body.
	LineStarts []int
	// Root is the parsed goldmark AST root (*ast.Document).
	Root ast.Node
}

// CodeBlockSpan describes a fenced or 4-space indented code block's inclusive
// 1-based line range in Document.Raw.
type CodeBlockSpan struct {
	// StartLine is the 1-based line number of the opening fence (when Fenced)
	// or the first code line (when indented).
	StartLine int
	// EndLine is the inclusive 1-based line number of the closing fence (when
	// closed), the last code line (when indented or closed by a parent
	// container), or EOF (when an unclosed fenced block extends to EOF).
	EndLine int
	// Fenced reports whether this span is a CommonMark fenced code block
	// (``` or ~~~) rather than a 4-space indented code block.
	Fenced bool
	// Info is the trimmed info string of a fenced code block (empty for
	// indented code blocks or bare fences).
	Info string
}

// Heading describes an ATX or Setext heading extracted from a Document AST.
type Heading struct {
	// Level is the heading level (1..6).
	Level int
	// Text is the trimmed raw heading text on the heading's lines.
	Text string
	// Line is the 1-based line number in Document.Raw where the heading starts.
	Line int
	// IsATX reports whether this heading was parsed from CommonMark ATX syntax
	// (`#`..`######`) rather than a Setext underline (`===` / `---`).
	IsATX bool
	// TopLevel reports whether this heading is a direct child of Document.Root
	// (not nested inside a blockquote, list item, or other container block).
	TopLevel bool
}

var (
	// gfmBlockParser runs CommonMark block-structure parsing with zero inline
	// parsers so ParseGFM executes in strictly O(N) time with zero throwaway
	// inline AST allocations.
	gfmBlockParser = parser.NewParser(
		parser.WithBlockParsers(parser.DefaultBlockParsers()...),
	)

	// inlineCodeParser parses only inline CommonMark §6.1 code spans over raw
	// lines (ignoring block triggers such as 4-space indentation, headings,
	// lists, blockquotes, and fences) in strictly O(N) time.
	inlineCodeParser = parser.NewParser(
		parser.WithBlockParsers(
			util.Prioritized(&rawLineBlockParser{}, 100),
		),
		parser.WithInlineParsers(
			util.Prioritized(&linearCodeSpanParser{}, 100),
		),
	)

	// inlineCodeAndHTMLParser parses inline CommonMark §6.1 code spans (higher
	// priority) and CommonMark §6.6 HTML comments (via htmlCommentDelegate
	// delegating to goldmark's NewRawHTMLParser) over non-code prose chunks so
	// code spans protect embedded `<!--` text while staying strictly O(N).
	inlineCodeAndHTMLParser = parser.NewParser(
		parser.WithBlockParsers(
			util.Prioritized(&rawLineBlockParser{}, 100),
		),
		parser.WithInlineParsers(
			util.Prioritized(&linearCodeSpanParser{}, 100),
			util.Prioritized(&htmlCommentDelegate{raw: parser.NewRawHTMLParser()}, 200),
		),
	)

	codeSpanIndexKey        = parser.NewContextKey()
	htmlCommentLastCloseKey = parser.NewContextKey()
	codeSpanBoundsKey       = []byte("mdutil_codespan_bounds")
)

// StripYAMLFrontmatter strips a valid leading YAML frontmatter block (`---` on
// line 1 through the first closing `---` line, allowing trailing spaces/tabs
// and an optional UTF-8 BOM before the opening `---`) after normalizing CRLF
// and CR line endings to LF.
//
// It returns the remaining Markdown body, the 1-based line number in the
// normalized input where body starts, and whether frontmatter was stripped.
// Unclosed or non-leading `---` blocks are left intact with bodyStartLine=1
// and hasFrontmatter=false.
func StripYAMLFrontmatter(raw string) (body string, bodyStartLine int, hasFrontmatter bool) {
	norm := normalizeLF(raw)
	if norm == "" {
		return "", 1, false
	}

	firstNL := strings.IndexByte(norm, '\n')
	if firstNL < 0 {
		return norm, 1, false
	}
	firstLine := strings.TrimPrefix(norm[:firstNL], "\ufeff")
	if strings.TrimRight(firstLine, " \t") != "---" {
		return norm, 1, false
	}

	pos := firstNL + 1
	lineNo := 2 // 1-based line number of the line starting at pos
	for pos < len(norm) {
		relNL := strings.IndexByte(norm[pos:], '\n')
		var line string
		var nextPos int
		if relNL < 0 {
			line = norm[pos:]
			nextPos = len(norm)
		} else {
			line = norm[pos : pos+relNL]
			nextPos = pos + relNL + 1
		}
		if strings.TrimRight(line, " \t") == "---" {
			return norm[nextPos:], lineNo + 1, true
		}
		pos = nextPos
		lineNo++
	}
	return norm, 1, false
}

// ParseGFM normalizes line endings to LF, optionally strips leading YAML
// frontmatter, builds O(N) line-start offsets, and parses the body with a
// block-only CommonMark goldmark AST parser (fenced/indented code blocks and
// headings, with zero inline parsers for strictly O(N) parse time).
func ParseGFM(raw string, opts ParseOptions) *Document {
	norm := normalizeLF(raw)
	lines := splitNormalizedLFLines(norm)

	body := norm
	bodyStartLine := 1
	hasFrontmatter := false
	if opts.StripFrontmatter {
		body, bodyStartLine, hasFrontmatter = StripYAMLFrontmatter(norm)
	}

	bodyBytes := []byte(body)
	lineStarts := buildLineStarts(body)
	root := gfmBlockParser.Parse(text.NewReader(bodyBytes))

	return &Document{
		Raw:            norm,
		Lines:          lines,
		Body:           body,
		BodyBytes:      bodyBytes,
		BodyStartLine:  bodyStartLine,
		HasFrontmatter: hasFrontmatter,
		LineStarts:     lineStarts,
		Root:           root,
	}
}

// LineAtBodyOffset maps a 0-based byte offset in d.Body to a 1-based line
// number in d.Raw in O(log N) time.
func (d *Document) LineAtBodyOffset(offset int) int {
	if d == nil || len(d.LineStarts) == 0 {
		if d != nil && d.BodyStartLine > 0 {
			return d.BodyStartLine
		}
		return 0
	}
	if offset < 0 {
		offset = 0
	}
	idx := sort.Search(len(d.LineStarts), func(i int) bool {
		return d.LineStarts[i] > offset
	}) - 1
	if idx < 0 {
		idx = 0
	}
	return d.BodyStartLine + idx
}

// CodeBlockSpans extracts all fenced (*ast.FencedCodeBlock) and 4-space
// indented (*ast.CodeBlock) code blocks in document order.
//
// For fenced blocks, StartLine is the opening fence line (even when the block
// has no content lines or no info string) and EndLine is the closing fence
// line if closed before EOF, the last content line if closed implicitly by a
// parent container, or EOF for an unclosed top-level fence.
func (d *Document) CodeBlockSpans() []CodeBlockSpan {
	if d == nil || d.Root == nil {
		return nil
	}
	var spans []CodeBlockSpan
	_ = ast.Walk(d.Root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := node.(type) {
		case *ast.FencedCodeBlock:
			if span, ok := d.fencedCodeBlockSpan(n); ok {
				spans = append(spans, span)
			}
			return ast.WalkSkipChildren, nil
		case *ast.CodeBlock:
			if n.Lines().Len() == 0 {
				return ast.WalkSkipChildren, nil
			}
			firstSeg := n.Lines().At(0)
			lastSeg := n.Lines().At(n.Lines().Len() - 1)
			spans = append(spans, CodeBlockSpan{
				StartLine: d.LineAtBodyOffset(firstSeg.Start),
				EndLine:   d.LineAtBodyOffset(lastSeg.Start),
				Fenced:    false,
			})
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return spans
}

func (d *Document) fencedCodeBlockSpan(n *ast.FencedCodeBlock) (CodeBlockSpan, bool) {
	openOffset := n.Pos()
	if openOffset < 0 || openOffset >= len(d.Body) {
		return CodeBlockSpan{}, false
	}

	startLine := d.LineAtBodyOffset(openOffset)
	openBodyIdx := startLine - d.BodyStartLine

	info := ""
	if n.Info != nil {
		info = strings.TrimSpace(string(n.Info.Segment.Value(d.BodyBytes)))
	}

	fenceChar := d.Body[openOffset]
	fenceLen := 0
	for openOffset+fenceLen < len(d.Body) && d.Body[openOffset+fenceLen] == fenceChar {
		fenceLen++
	}

	lastBodyIdx := openBodyIdx
	if n.Lines().Len() > 0 {
		lastSeg := n.Lines().At(n.Lines().Len() - 1)
		lastBodyIdx = d.LineAtBodyOffset(lastSeg.Start) - d.BodyStartLine
	}

	endBodyIdx := lastBodyIdx
	candidateBodyIdx := lastBodyIdx + 1
	if candidateBodyIdx < len(d.LineStarts) {
		rawIdx := d.BodyStartLine - 1 + candidateBodyIdx
		if rawIdx >= 0 && rawIdx < len(d.Lines) && isClosingFenceForNode(d.Lines[rawIdx], n, fenceChar, fenceLen) {
			endBodyIdx = candidateBodyIdx
		}
	}

	return CodeBlockSpan{
		StartLine: startLine,
		EndLine:   d.BodyStartLine + endBodyIdx,
		Fenced:    true,
		Info:      info,
	}, true
}

// FencedCodeLineMask returns a 0-based boolean slice aligned with d.Lines
// where true marks every line belonging to a CommonMark fenced code block
// (opening fence, content lines, and closing fence). Indented code blocks and
// stripped frontmatter lines remain false.
func (d *Document) FencedCodeLineMask() []bool {
	return d.codeLineMask(true)
}

// AllCodeLineMask returns a 0-based boolean slice aligned with d.Lines where
// true marks every line belonging to either a fenced code block or a 4-space
// indented code block.
func (d *Document) AllCodeLineMask() []bool {
	return d.codeLineMask(false)
}

func (d *Document) codeLineMask(fencedOnly bool) []bool {
	if d == nil {
		return nil
	}
	mask := make([]bool, len(d.Lines))
	for _, span := range d.CodeBlockSpans() {
		if fencedOnly && !span.Fenced {
			continue
		}
		for ln := span.StartLine; ln <= span.EndLine; ln++ {
			if ln >= 1 && ln <= len(mask) {
				mask[ln-1] = true
			}
		}
	}
	return mask
}

// Headings extracts all ATX and Setext headings (*ast.Heading) from the parsed
// AST in document order. Headings inside fenced or indented code blocks are
// automatically excluded by goldmark.
func (d *Document) Headings() []Heading {
	if d == nil || d.Root == nil {
		return nil
	}
	var headings []Heading
	_ = ast.Walk(d.Root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		h, ok := node.(*ast.Heading)
		if !ok {
			return ast.WalkContinue, nil
		}
		line := d.LineAtBodyOffset(h.Pos())
		var headingText string
		lineCount := h.Lines().Len()
		switch lineCount {
		case 0:
			headingText = ""
		case 1:
			seg := h.Lines().At(0)
			headingText = strings.TrimSpace(string(seg.Value(d.BodyBytes)))
		default:
			parts := make([]string, 0, lineCount)
			for i := 0; i < lineCount; i++ {
				seg := h.Lines().At(i)
				segText := strings.TrimSpace(string(seg.Value(d.BodyBytes)))
				if segText != "" {
					parts = append(parts, segText)
				}
			}
			headingText = strings.Join(parts, " ")
		}
		topLevel := h.Parent() == d.Root
		isATX := false
		if idx := line - 1; idx >= 0 && idx < len(d.Lines) {
			if topLevel {
				isATX = isTopLevelATXHeadingLine(d.Lines[idx], h.Level)
			} else {
				bodyIdx := line - d.BodyStartLine
				lineStart := -1
				if bodyIdx >= 0 && bodyIdx < len(d.LineStarts) {
					lineStart = d.LineStarts[bodyIdx]
				}
				isATX = isNestedATXHeading(h, d.Body, lineStart)
			}
		}
		headings = append(headings, Heading{
			Level:    h.Level,
			Text:     headingText,
			Line:     line,
			IsATX:    isATX,
			TopLevel: topLevel,
		})
		return ast.WalkSkipChildren, nil
	})
	return headings
}

func isTopLevelATXHeadingLine(rawLine string, level int) bool {
	if level < 1 || level > 6 {
		return false
	}
	i := 0
	for i < len(rawLine) && i < 3 && rawLine[i] == ' ' {
		i++
	}
	hashStart := i
	for i < len(rawLine) && rawLine[i] == '#' {
		i++
	}
	if i-hashStart != level {
		return false
	}
	return i == len(rawLine) || rawLine[i] == ' ' || rawLine[i] == '\t'
}

func isNestedATXHeading(h *ast.Heading, body string, lineStart int) bool {
	if h.Level < 1 || h.Level > 6 {
		return false
	}
	switch h.Lines().Len() {
	case 0:
		// CommonMark Setext headings always carry at least one content line.
		return true
	case 1:
		if h.Level >= 3 {
			// CommonMark Setext headings are restricted to levels 1 and 2.
			return true
		}
		seg := h.Lines().At(0)
		if lineStart < 0 || seg.Start < lineStart || seg.Start > len(body) {
			return false
		}
		prefix := body[lineStart:seg.Start]
		end := len(prefix)
		for end > 0 && (prefix[end-1] == ' ' || prefix[end-1] == '\t') {
			end--
		}
		// Non-empty ATX headings require at least one space or tab after `#`.
		if end == len(prefix) {
			return false
		}
		hashes := 0
		for end > 0 && prefix[end-1] == '#' {
			end--
			hashes++
		}
		return hashes == h.Level
	default:
		// ATX headings are always single-line; multi-line headings are Setext.
		return false
	}
}

// StripInlineCodeSpans parses line with goldmark's inline code-span parser and
// replaces every CommonMark §6.1 *ast.CodeSpan (including its backtick fences)
// with a single ASCII space, preserving surrounding prose and unmatched
// backticks verbatim in strictly O(len(line)) time.
func StripInlineCodeSpans(line string) string {
	if strings.IndexByte(line, '`') < 0 {
		return line
	}

	root := inlineCodeParser.Parse(text.NewReader([]byte(line)))
	var spans []byteSpan
	_ = ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if cs, ok := node.(*ast.CodeSpan); ok {
			if raw, exists := cs.Attribute(codeSpanBoundsKey); exists {
				if bounds, ok := raw.(byteSpan); ok {
					spans = append(spans, bounds)
				}
			}
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	if len(spans) == 0 {
		return line
	}

	var b strings.Builder
	b.Grow(len(line))
	pos := 0
	for _, sp := range spans {
		if sp.start < pos || sp.end > len(line) {
			continue
		}
		b.WriteString(line[pos:sp.start])
		b.WriteByte(' ')
		pos = sp.end
	}
	if pos < len(line) {
		b.WriteString(line[pos:])
	}
	return b.String()
}

// UnwrapSingleInlineCode trims surrounding whitespace from raw and, if the
// entire trimmed string parses as a single CommonMark §6.1 *ast.CodeSpan,
// returns its unwrapped code content (inverting FormatInlineCode). Plain text,
// empty backtick pairs (`""`), mismatched backticks, and multi-span strings
// such as "`a.go`, `b.go`" are returned trimmed and unchanged.
func UnwrapSingleInlineCode(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) < 3 || s[0] != '`' || s[len(s)-1] != '`' {
		return s
	}

	src := []byte(s)
	root := inlineCodeParser.Parse(text.NewReader(src))
	if root.ChildCount() != 1 {
		return s
	}
	block := root.FirstChild()
	if block == nil || block.ChildCount() != 1 {
		return s
	}
	cs, ok := block.FirstChild().(*ast.CodeSpan)
	if !ok {
		return s
	}
	boundsRaw, exists := cs.Attribute(codeSpanBoundsKey)
	if !exists {
		return s
	}
	bounds, ok := boundsRaw.(byteSpan)
	if !ok || bounds.start != 0 || bounds.end != len(s) {
		return s
	}

	var b strings.Builder
	for child := cs.FirstChild(); child != nil; child = child.NextSibling() {
		if t, ok := child.(*ast.Text); ok {
			b.Write(t.Segment.Value(src))
		}
	}
	return b.String()
}

// ExtractInlineCodeSpans extracts the unwrapped contents of all CommonMark §6.1
// inline code spans (*ast.CodeSpan) in markdown in document order, skipping all
// fenced (``` / ~~~) and 4-space indented code blocks via ParseGFM and
// Document.AllCodeLineMask(). Runs in strictly O(len(markdown)) time using
// goldmark's inlineCodeParser. Always returns a non-nil slice.
func ExtractInlineCodeSpans(markdown string) []string {
	out := []string{}
	if strings.IndexByte(markdown, '`') < 0 {
		return out
	}

	doc := ParseGFM(markdown, ParseOptions{})
	codeMask := doc.AllCodeLineMask()

	flushChunk := func(chunkLines []string) {
		if len(chunkLines) == 0 {
			return
		}
		chunk := strings.Join(chunkLines, "\n")
		if strings.IndexByte(chunk, '`') < 0 {
			return
		}
		src := []byte(chunk)
		root := inlineCodeParser.Parse(text.NewReader(src))
		_ = ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
			if !entering {
				return ast.WalkContinue, nil
			}
			cs, ok := node.(*ast.CodeSpan)
			if !ok {
				return ast.WalkContinue, nil
			}
			var b strings.Builder
			for child := cs.FirstChild(); child != nil; child = child.NextSibling() {
				if t, ok := child.(*ast.Text); ok {
					b.Write(t.Segment.Value(src))
				}
			}
			val := b.String()
			if strings.IndexByte(val, '\n') >= 0 {
				val = strings.ReplaceAll(val, "\n", " ")
			}
			out = append(out, val)
			return ast.WalkSkipChildren, nil
		})
	}

	var chunk []string
	for i, line := range doc.Lines {
		if (i < len(codeMask) && codeMask[i]) || strings.TrimSpace(line) == "" {
			flushChunk(chunk)
			chunk = chunk[:0]
			continue
		}
		chunk = append(chunk, line)
	}
	flushChunk(chunk)
	return out
}

// StripHTMLCommentsOutsideCode removes CommonMark HTML comments (`<!-- ... -->`)
// outside fenced code blocks, 4-space indented code blocks, and inline code
// spans using goldmark's GFM block AST (*ast.HTMLBlock, AllCodeLineMask) and
// inline AST (*ast.CodeSpan + *ast.RawHTML). Fenced/indented code blocks and
// inline code spans (such as “ `<!-- stewardkit:start` “) are preserved
// verbatim.
func StripHTMLCommentsOutsideCode(markdown string) string {
	if markdown == "" || !strings.Contains(markdown, "<!--") {
		return markdown
	}

	doc := ParseGFM(markdown, ParseOptions{})
	if len(doc.Lines) == 0 {
		return doc.Raw
	}
	codeMask := doc.AllCodeLineMask()
	closedCommentBlockMask := make([]bool, len(doc.Lines))
	unclosedCommentBlockMask := make([]bool, len(doc.Lines))

	_ = ast.Walk(doc.Root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		hb, ok := node.(*ast.HTMLBlock)
		if !ok || hb.HTMLBlockType != ast.HTMLBlockType2 {
			return ast.WalkContinue, nil
		}
		if hb.Lines().Len() == 0 {
			return ast.WalkSkipChildren, nil
		}
		startLine := doc.LineAtBodyOffset(hb.Lines().At(0).Start)
		endLine := doc.LineAtBodyOffset(hb.Lines().At(hb.Lines().Len() - 1).Start)
		if hb.ClosureLine.Len() > 0 {
			if cl := doc.LineAtBodyOffset(hb.ClosureLine.Start); cl > endLine {
				endLine = cl
			}
		}
		hasClose := false
		for ln := startLine; ln <= endLine; ln++ {
			if ln >= 1 && ln <= len(doc.Lines) && strings.Contains(doc.Lines[ln-1], "-->") {
				hasClose = true
				break
			}
		}
		for ln := startLine; ln <= endLine; ln++ {
			if ln >= 1 && ln <= len(doc.Lines) && !codeMask[ln-1] {
				if hasClose {
					closedCommentBlockMask[ln-1] = true
				} else {
					unclosedCommentBlockMask[ln-1] = true
				}
			}
		}
		return ast.WalkSkipChildren, nil
	})

	outLines := make([]string, 0, len(doc.Lines))
	var chunk []string
	flushChunk := func() {
		if len(chunk) == 0 {
			return
		}
		outLines = append(outLines, stripInlineHTMLCommentsInChunk(chunk)...)
		chunk = chunk[:0]
	}

	for i, line := range doc.Lines {
		if i < len(codeMask) && codeMask[i] {
			flushChunk()
			outLines = append(outLines, line)
			continue
		}
		if unclosedCommentBlockMask[i] {
			flushChunk()
			outLines = append(outLines, "")
			continue
		}
		if !closedCommentBlockMask[i] && strings.TrimSpace(line) == "" {
			flushChunk()
			outLines = append(outLines, line)
			continue
		}
		chunk = append(chunk, line)
	}
	flushChunk()

	res := strings.Join(outLines, "\n")
	if strings.HasSuffix(doc.Raw, "\n") && !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}

func stripInlineHTMLCommentsInChunk(chunkLines []string) []string {
	chunk := strings.Join(chunkLines, "\n")
	if !strings.Contains(chunk, "<!--") || !strings.Contains(chunk, "-->") {
		return chunkLines
	}

	src := []byte(chunk)
	root := inlineCodeAndHTMLParser.Parse(text.NewReader(src))
	var removeSpans []byteSpan

	_ = ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := node.(type) {
		case *ast.CodeSpan:
			return ast.WalkSkipChildren, nil
		case *ast.RawHTML:
			segLen := n.Segments.Len()
			if segLen == 0 {
				return ast.WalkSkipChildren, nil
			}
			start := n.Segments.At(0).Start
			end := n.Segments.At(segLen - 1).Stop
			if start >= 0 && end <= len(src) && start < end && bytes.HasPrefix(src[start:end], []byte("<!--")) {
				removeSpans = append(removeSpans, byteSpan{start: start, end: end})
			}
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	if len(removeSpans) == 0 {
		return chunkLines
	}

	var b strings.Builder
	b.Grow(len(chunk))
	pos := 0
	for _, sp := range removeSpans {
		if sp.start < pos || sp.end > len(chunk) {
			continue
		}
		b.WriteString(chunk[pos:sp.start])
		pos = sp.end
	}
	if pos < len(chunk) {
		b.WriteString(chunk[pos:])
	}
	return strings.Split(b.String(), "\n")
}

// --- Internal AST, fence, and linear-time goldmark inline parser helpers ---

func buildLineStarts(body string) []int {
	if body == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(body, "\n")
	starts := make([]int, 1, 1+strings.Count(trimmed, "\n"))
	starts[0] = 0
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func isClosingFenceForNode(rawLine string, node ast.Node, fenceChar byte, fenceLen int) bool {
	if fenceLen < 3 || (fenceChar != '`' && fenceChar != '~') {
		return false
	}

	var ancestors []ast.Node
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.(type) {
		case *ast.Blockquote, *ast.ListItem:
			ancestors = append(ancestors, p)
		}
	}
	for i, j := 0, len(ancestors)-1; i < j; i, j = i+1, j-1 {
		ancestors[i], ancestors[j] = ancestors[j], ancestors[i]
	}

	idx := 0
	col := 0
	padSpaces := 0

	consumeCols := func(maxCols int) (consumed int) {
		for consumed < maxCols {
			if padSpaces > 0 {
				padSpaces--
				col++
				consumed++
				continue
			}
			if idx >= len(rawLine) {
				break
			}
			switch rawLine[idx] {
			case ' ':
				idx++
				col++
				consumed++
			case '\t':
				tabW := 4 - (col % 4)
				idx++
				padSpaces = tabW - 1
				col++
				consumed++
			default:
				return consumed
			}
		}
		return consumed
	}

	for _, anc := range ancestors {
		switch a := anc.(type) {
		case *ast.Blockquote:
			// Up to 3 columns of indentation before '>'.
			consumeCols(3)
			if padSpaces > 0 || idx >= len(rawLine) || rawLine[idx] != '>' {
				return false
			}
			idx++
			col++
			// Optional single space (or 1 column of a tab) after '>'.
			consumeCols(1)
		case *ast.ListItem:
			if a.Offset > 0 {
				if consumeCols(a.Offset) < a.Offset {
					return false
				}
			}
		}
	}

	// Closing fence itself may be indented by 0..3 columns (CommonMark §4.5).
	indent := 0
	for {
		if padSpaces > 0 {
			padSpaces--
			col++
			indent++
			if indent > 3 {
				return false
			}
			continue
		}
		if idx >= len(rawLine) {
			return false
		}
		if rawLine[idx] == ' ' {
			idx++
			col++
			indent++
			if indent > 3 {
				return false
			}
			continue
		}
		if rawLine[idx] == '\t' {
			tabW := 4 - (col % 4)
			idx++
			col += tabW
			indent += tabW
			if indent > 3 {
				return false
			}
			continue
		}
		break
	}

	count := 0
	for idx < len(rawLine) && rawLine[idx] == fenceChar {
		idx++
		count++
	}
	if count < fenceLen {
		return false
	}
	for ; idx < len(rawLine); idx++ {
		if rawLine[idx] != ' ' && rawLine[idx] != '\t' {
			return false
		}
	}
	return true
}

type byteSpan struct {
	start int
	end   int
}

type backtickRun struct {
	start int
	end   int
}

type backtickIndex struct {
	byLen map[int][]backtickRun
}

func buildBacktickIndex(src []byte) *backtickIndex {
	byLen := make(map[int][]backtickRun)
	n := len(src)
	for i := 0; i < n; {
		if src[i] != '`' {
			i++
			continue
		}
		j := i + 1
		for j < n && src[j] == '`' {
			j++
		}
		runLen := j - i
		byLen[runLen] = append(byLen[runLen], backtickRun{start: i, end: j})
		i = j
	}
	return &backtickIndex{byLen: byLen}
}

type rawLineBlockParser struct{}

func (b *rawLineBlockParser) Trigger() []byte { return nil }

func (b *rawLineBlockParser) Open(_ ast.Node, reader text.Reader, _ parser.Context) (ast.Node, parser.State) {
	line, seg := reader.PeekLine()
	if line == nil {
		return nil, parser.NoChildren
	}
	node := ast.NewTextBlock()
	node.Lines().Append(seg)
	return node, parser.NoChildren
}

func (b *rawLineBlockParser) Continue(node ast.Node, reader text.Reader, _ parser.Context) parser.State {
	line, seg := reader.PeekLine()
	if line == nil {
		return parser.Close
	}
	node.Lines().Append(seg)
	reader.AdvanceToEOL()
	return parser.Continue | parser.NoChildren
}

func (b *rawLineBlockParser) Close(_ ast.Node, _ text.Reader, _ parser.Context) {}
func (b *rawLineBlockParser) CanInterruptParagraph() bool                       { return false }
func (b *rawLineBlockParser) CanAcceptIndentedLine() bool                       { return true }

// linearCodeSpanParser implements goldmark's parser.InlineParser for CommonMark
// §6.1 backtick code spans using a per-parse O(N) backtick-run index so
// adversarial unmatched backtick patterns stay strictly linear O(N).
type linearCodeSpanParser struct{}

func (p *linearCodeSpanParser) Trigger() []byte {
	return []byte{'`'}
}

func (p *linearCodeSpanParser) Parse(_ ast.Node, block text.Reader, pc parser.Context) ast.Node {
	line, startSeg := block.PeekLine()
	if len(line) == 0 || line[0] != '`' {
		return nil
	}
	opener := 0
	for opener < len(line) && line[opener] == '`' {
		opener++
	}
	openStart := startSeg.Start
	contentStart := openStart + opener
	block.Advance(opener)

	src := block.Source()
	idx := pc.ComputeIfAbsent(codeSpanIndexKey, func() any {
		return buildBacktickIndex(src)
	}).(*backtickIndex)

	runs := idx.byLen[opener]
	for len(runs) > 0 && runs[0].start < contentStart {
		runs = runs[1:]
	}
	if len(runs) == 0 {
		idx.byLen[opener] = runs
		return ast.NewTextSegment(startSeg.WithStop(contentStart))
	}

	closeRun := runs[0]
	idx.byLen[opener] = runs[1:]

	node := ast.NewCodeSpan()
	node.SetPos(openStart)
	node.SetAttribute(codeSpanBoundsKey, byteSpan{start: openStart, end: closeRun.end})

	contentSeg := text.NewSegment(contentStart, closeRun.start)
	if contentSeg.Len() >= 2 &&
		src[contentSeg.Start] == ' ' &&
		src[contentSeg.Stop-1] == ' ' &&
		!allASCIIByte(src[contentSeg.Start:contentSeg.Stop], ' ') {
		contentSeg = text.NewSegment(contentSeg.Start+1, contentSeg.Stop-1)
	}
	if !contentSeg.IsEmpty() {
		node.AppendChild(node, ast.NewRawTextSegment(contentSeg))
	}

	// Advance reader to closeRun.end (handling single-line and multi-line input).
	for {
		curLine, curSeg := block.PeekLine()
		if curLine == nil {
			break
		}
		if closeRun.end <= curSeg.Stop {
			block.Advance(closeRun.end - curSeg.Start)
			break
		}
		block.AdvanceLine()
	}

	return node
}

func allASCIIByte(b []byte, ch byte) bool {
	for _, c := range b {
		if c != ch {
			return false
		}
	}
	return true
}

// htmlCommentDelegate wraps goldmark's parser.NewRawHTMLParser() so only
// `<!--` openers preceding the chunk's final `-->` invoke goldmark's raw HTML
// inline parsing, avoiding quadratic EOF rescans on unmatched `<` triggers.
type htmlCommentDelegate struct {
	raw parser.InlineParser
}

func (d *htmlCommentDelegate) Trigger() []byte {
	return []byte{'<'}
}

func (d *htmlCommentDelegate) Parse(parent ast.Node, block text.Reader, pc parser.Context) ast.Node {
	line, seg := block.PeekLine()
	if !bytes.HasPrefix(line, []byte("<!--")) {
		return nil
	}
	lastClose := pc.ComputeIfAbsent(htmlCommentLastCloseKey, func() any {
		return bytes.LastIndex(block.Source(), []byte("-->"))
	}).(int)
	if lastClose < 0 || seg.Start >= lastClose {
		return nil
	}
	return d.raw.Parse(parent, block, pc)
}
