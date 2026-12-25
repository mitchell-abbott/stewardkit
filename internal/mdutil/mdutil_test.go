package mdutil

import (
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func TestParseGFMAndFrontmatter(t *testing.T) {
	t.Parallel()

	t.Run("strip_yaml_frontmatter_cases", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			in        string
			wantBody  string
			wantStart int
			wantHasFM bool
		}{
			{
				name:      "empty",
				in:        "",
				wantBody:  "",
				wantStart: 1,
				wantHasFM: false,
			},
			{
				name:      "single_delimiter_no_newline",
				in:        "---",
				wantBody:  "---",
				wantStart: 1,
				wantHasFM: false,
			},
			{
				name:      "standard_frontmatter",
				in:        "---\nname: demo\ndescription: test\n---\n# Title\n",
				wantBody:  "# Title\n",
				wantStart: 5,
				wantHasFM: true,
			},
			{
				name:      "empty_frontmatter_block",
				in:        "---\n---\nbody\n",
				wantBody:  "body\n",
				wantStart: 3,
				wantHasFM: true,
			},
			{
				name:      "frontmatter_only_at_eof_no_trailing_nl",
				in:        "---\nkey: val\n---",
				wantBody:  "",
				wantStart: 4,
				wantHasFM: true,
			},
			{
				name:      "bom_crlf_and_trailing_spaces",
				in:        "\ufeff---  \t\r\nkey: val\r\n--- \r\n## Section\r\n",
				wantBody:  "## Section\n",
				wantStart: 4,
				wantHasFM: true,
			},
			{
				name:      "unclosed_frontmatter_left_intact",
				in:        "---\nkey: val\nstill text\n",
				wantBody:  "---\nkey: val\nstill text\n",
				wantStart: 1,
				wantHasFM: false,
			},
			{
				name:      "leading_space_delimiter_not_frontmatter",
				in:        " ---\nkey: val\n---\n",
				wantBody:  " ---\nkey: val\n---\n",
				wantStart: 1,
				wantHasFM: false,
			},
			{
				name:      "closing_delimiter_with_extra_text_ignored",
				in:        "---\nkey: val\n--- extra\n",
				wantBody:  "---\nkey: val\n--- extra\n",
				wantStart: 1,
				wantHasFM: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				gotBody, gotStart, gotHas := StripYAMLFrontmatter(tc.in)
				if gotBody != tc.wantBody || gotStart != tc.wantStart || gotHas != tc.wantHasFM {
					t.Errorf("StripYAMLFrontmatter(%q) = (%q, %d, %v), want (%q, %d, %v)",
						tc.in, gotBody, gotStart, gotHas, tc.wantBody, tc.wantStart, tc.wantHasFM)
				}
			})
		}
	})

	t.Run("frontmatter_option_avoids_setext_h2_and_maps_lines", func(t *testing.T) {
		t.Parallel()
		src := strings.Join([]string{
			"---",
			"name: specialist",
			"version: 1",
			"---",
			"# Top Heading",
			"",
			"## Sub Heading ##",
			"",
			"```markdown",
			"# Heading Inside Fenced Block",
			"```",
			"",
			"    # Heading Inside Indented Block",
			"",
			"Setext Title",
			"============",
			"",
			"Multi",
			"Line Setext",
			"-----------",
			"",
			"###",
			"",
		}, "\n")

		// Without StripFrontmatter, goldmark treats lines 2-4 as a Setext H2.
		rawDoc := ParseGFM(src, ParseOptions{StripFrontmatter: false})
		if rawDoc.HasFrontmatter || rawDoc.BodyStartLine != 1 {
			t.Fatalf("expected raw parse without frontmatter strip, got has=%v start=%d", rawDoc.HasFrontmatter, rawDoc.BodyStartLine)
		}
		rawHeadings := rawDoc.Headings()
		if len(rawHeadings) == 0 || rawHeadings[0].Level != 2 || rawHeadings[0].Line != 2 {
			t.Fatalf("expected unstripped frontmatter to parse as Setext H2 at line 2, got %+v", rawHeadings)
		}

		// With StripFrontmatter, frontmatter is excluded and all 1-based line numbers align with Raw.
		doc := ParseGFM(src, ParseOptions{StripFrontmatter: true})
		if !doc.HasFrontmatter || doc.BodyStartLine != 5 {
			t.Fatalf("expected HasFrontmatter=true BodyStartLine=5, got has=%v start=%d", doc.HasFrontmatter, doc.BodyStartLine)
		}

		wantHeadings := []Heading{
			{Level: 1, Text: "Top Heading", Line: 5, IsATX: true, TopLevel: true},
			{Level: 2, Text: "Sub Heading", Line: 7, IsATX: true, TopLevel: true},
			{Level: 1, Text: "Setext Title", Line: 15, IsATX: false, TopLevel: true},
			{Level: 2, Text: "Multi Line Setext", Line: 18, IsATX: false, TopLevel: true},
			{Level: 3, Text: "", Line: 22, IsATX: true, TopLevel: true},
		}
		gotHeadings := doc.Headings()
		if !reflect.DeepEqual(gotHeadings, wantHeadings) {
			t.Errorf("Headings() = %+v, want %+v", gotHeadings, wantHeadings)
		}

		// Verify O(log N) LineAtBodyOffset boundaries.
		if got := doc.LineAtBodyOffset(-5); got != 5 {
			t.Errorf("LineAtBodyOffset(-5) = %d, want 5", got)
		}
		if got := doc.LineAtBodyOffset(0); got != 5 {
			t.Errorf("LineAtBodyOffset(0) = %d, want 5", got)
		}
		subOffset := strings.Index(doc.Body, "## Sub Heading")
		if got := doc.LineAtBodyOffset(subOffset); got != 7 {
			t.Errorf("LineAtBodyOffset(subOffset=%d) = %d, want 7", subOffset, got)
		}
		if got := doc.LineAtBodyOffset(len(doc.Body) + 100); got != 22 {
			t.Errorf("LineAtBodyOffset(past EOF) = %d, want 22", got)
		}
	})

	t.Run("concurrent_parse_is_race_free", func(t *testing.T) {
		t.Parallel()
		sample := "---\nk: v\n---\n# Title\n\n```go\nvar x = 1\n```\n\n| a | b |\n| - | - |\n| 1 | 2 |\n"
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				doc := ParseGFM(sample, ParseOptions{StripFrontmatter: true})
				if len(doc.Headings()) != 1 || len(doc.CodeBlockSpans()) != 1 {
					t.Errorf("unexpected concurrent parse result: headings=%+v spans=%+v", doc.Headings(), doc.CodeBlockSpans())
				}
			}()
		}
		wg.Wait()
	})

	t.Run("heading_is_atx_and_top_level", func(t *testing.T) {
		t.Parallel()
		src := strings.Join([]string{
			"# H1",
			" ## H2 with 1 space ##",
			"  ### H3 with 2 spaces",
			"   ####\tH4 with 3 spaces and tab",
			"##### H5",
			"###### H6 ###",
			"",
			"Setext H1",
			"=========",
			"",
			"Setext H2",
			"---------",
			"",
			"##nospace",
			"---",
			"",
			"#nospace",
			"===",
			"",
			"> # quoted",
			">",
			">\t## tab quoted",
			">",
			"> ##nospace",
			"> ---",
			"",
			"- # item",
			"",
			"- ##nospace",
			"  ---",
			"",
			"1. ### ordered",
			"",
		}, "\n")

		doc := ParseGFM(src, ParseOptions{})
		want := []Heading{
			{Level: 1, Text: "H1", Line: 1, IsATX: true, TopLevel: true},
			{Level: 2, Text: "H2 with 1 space", Line: 2, IsATX: true, TopLevel: true},
			{Level: 3, Text: "H3 with 2 spaces", Line: 3, IsATX: true, TopLevel: true},
			{Level: 4, Text: "H4 with 3 spaces and tab", Line: 4, IsATX: true, TopLevel: true},
			{Level: 5, Text: "H5", Line: 5, IsATX: true, TopLevel: true},
			{Level: 6, Text: "H6", Line: 6, IsATX: true, TopLevel: true},
			{Level: 1, Text: "Setext H1", Line: 8, IsATX: false, TopLevel: true},
			{Level: 2, Text: "Setext H2", Line: 11, IsATX: false, TopLevel: true},
			{Level: 2, Text: "##nospace", Line: 14, IsATX: false, TopLevel: true},
			{Level: 1, Text: "#nospace", Line: 17, IsATX: false, TopLevel: true},
			{Level: 1, Text: "quoted", Line: 20, IsATX: true, TopLevel: false},
			{Level: 2, Text: "tab quoted", Line: 22, IsATX: true, TopLevel: false},
			{Level: 2, Text: "##nospace", Line: 24, IsATX: false, TopLevel: false},
			{Level: 1, Text: "item", Line: 27, IsATX: true, TopLevel: false},
			{Level: 2, Text: "##nospace", Line: 29, IsATX: false, TopLevel: false},
			{Level: 3, Text: "ordered", Line: 32, IsATX: true, TopLevel: false},
		}
		got := doc.Headings()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Headings() =\n%+v\nwant:\n%+v", got, want)
		}
	})

	t.Run("parse_gfm_linear_stress", func(t *testing.T) {
		t.Parallel()
		const budget = 2 * time.Second

		var distinct strings.Builder
		for k := 1; k <= 420; k++ {
			distinct.WriteString(strings.Repeat("`", k))
			distinct.WriteByte(' ')
		}
		ticksPayload := distinct.String()

		src := strings.Join([]string{
			"# Stress Title",
			"",
			"Prose with unmatched runs: " + ticksPayload,
			"",
			"| Col A | Col B |",
			"| --- | --- |",
			"| " + ticksPayload + " | " + ticksPayload + " |",
			"",
			"```go",
			"var ok = true",
			"```",
			"",
			"## After Fence",
			"",
		}, "\n")

		t0 := time.Now()
		doc := ParseGFM(src, ParseOptions{})
		spans := doc.CodeBlockSpans()
		headings := doc.Headings()
		elapsed := time.Since(t0)

		if elapsed > budget {
			t.Errorf("ParseGFM took %v on 420+ distinct unmatched backtick runs (budget %v)", elapsed, budget)
		}
		wantSpans := []CodeBlockSpan{
			{StartLine: 9, EndLine: 11, Fenced: true, Info: "go"},
		}
		if !reflect.DeepEqual(spans, wantSpans) {
			t.Errorf("CodeBlockSpans() = %+v, want %+v", spans, wantSpans)
		}
		wantHeadings := []Heading{
			{Level: 1, Text: "Stress Title", Line: 1, IsATX: true, TopLevel: true},
			{Level: 2, Text: "After Fence", Line: 13, IsATX: true, TopLevel: true},
		}
		if !reflect.DeepEqual(headings, wantHeadings) {
			t.Errorf("Headings() = %+v, want %+v", headings, wantHeadings)
		}
	})
}

func TestCodeBlockSpansAndMasks(t *testing.T) {
	t.Parallel()

	t.Run("fenced_vs_indented_empty_nested_and_unclosed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name           string
			src            string
			stripFM        bool
			wantSpans      []CodeBlockSpan
			wantFencedMask []bool
			wantAllMask    []bool
		}{
			{
				name: "closed_backtick_and_tilde_with_indented",
				src: strings.Join([]string{
					"prose",
					"```go",
					"x := 1",
					"```",
					"between",
					"~~~yaml",
					"k: v",
					"~~~",
					"",
					"    indented 1",
					"    indented 2",
					"after",
				}, "\n") + "\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 2, EndLine: 4, Fenced: true, Info: "go"},
					{StartLine: 6, EndLine: 8, Fenced: true, Info: "yaml"},
					{StartLine: 10, EndLine: 11, Fenced: false, Info: ""},
				},
				wantFencedMask: []bool{
					false, true, true, true, false,
					true, true, true, false,
					false, false, false,
				},
				wantAllMask: []bool{
					false, true, true, true, false,
					true, true, true, false,
					true, true, false,
				},
			},
			{
				name: "empty_closed_fenced_blocks_with_and_without_info",
				src: strings.Join([]string{
					"```",
					"```",
					"mid",
					"   ~~~text",
					"   ~~~~~   ",
					"end",
				}, "\n") + "\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 1, EndLine: 2, Fenced: true, Info: ""},
					{StartLine: 4, EndLine: 5, Fenced: true, Info: "text"},
				},
				wantFencedMask: []bool{true, true, false, true, true, false},
				wantAllMask:    []bool{true, true, false, true, true, false},
			},
			{
				name: "empty_unclosed_fenced_at_eof",
				src:  "before\n```go\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 2, EndLine: 2, Fenced: true, Info: "go"},
				},
				wantFencedMask: []bool{false, true},
				wantAllMask:    []bool{false, true},
			},
			{
				name: "unclosed_fenced_extends_to_eof_including_trailing_blank",
				src:  "intro\n```sh\necho hi\n\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 2, EndLine: 4, Fenced: true, Info: "sh"},
				},
				wantFencedMask: []bool{false, true, true, true},
				wantAllMask:    []bool{false, true, true, true},
			},
			{
				name: "nested_outer_4tick_wraps_inner_3tick",
				src: strings.Join([]string{
					"````md",
					"```go",
					"fmt.Println()",
					"```",
					"````",
					"outside",
				}, "\n") + "\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 1, EndLine: 5, Fenced: true, Info: "md"},
				},
				wantFencedMask: []bool{true, true, true, true, true, false},
				wantAllMask:    []bool{true, true, true, true, true, false},
			},
			{
				name: "frontmatter_plus_fenced_aligns_masks_to_raw_lines",
				src: strings.Join([]string{
					"---",
					"title: doc",
					"---",
					"prose",
					"```",
					"code",
					"```",
				}, "\n") + "\n",
				stripFM: true,
				wantSpans: []CodeBlockSpan{
					{StartLine: 5, EndLine: 7, Fenced: true, Info: ""},
				},
				wantFencedMask: []bool{false, false, false, false, true, true, true},
				wantAllMask:    []bool{false, false, false, false, true, true, true},
			},
			{
				name: "blockquote_closed_and_unclosed_fenced_blocks",
				src: strings.Join([]string{
					"> ```go",
					"> a := 1",
					"> ```",
					"outside",
					"> ```py",
					"> x = 2",
					"```",
					"top",
					"```",
				}, "\n") + "\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 1, EndLine: 3, Fenced: true, Info: "go"},
					{StartLine: 5, EndLine: 6, Fenced: true, Info: "py"},
					{StartLine: 7, EndLine: 9, Fenced: true, Info: ""},
				},
				wantFencedMask: []bool{true, true, true, false, true, true, true, true, true},
				wantAllMask:    []bool{true, true, true, false, true, true, true, true, true},
			},
			{
				name: "list_item_fenced_block",
				src: strings.Join([]string{
					"- ```go",
					"  x := 1",
					"  ```",
					"after",
				}, "\n") + "\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 1, EndLine: 3, Fenced: true, Info: "go"},
				},
				wantFencedMask: []bool{true, true, true, false},
				wantAllMask:    []bool{true, true, true, false},
			},
			{
				name: "backtick_in_info_string_is_not_a_fence",
				src:  "```foo`bar\nnot code\n```\n",
				wantSpans: []CodeBlockSpan{
					{StartLine: 3, EndLine: 3, Fenced: true, Info: ""},
				},
				wantFencedMask: []bool{false, false, true},
				wantAllMask:    []bool{false, false, true},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				doc := ParseGFM(tc.src, ParseOptions{StripFrontmatter: tc.stripFM})
				gotSpans := doc.CodeBlockSpans()
				if !reflect.DeepEqual(gotSpans, tc.wantSpans) {
					t.Errorf("CodeBlockSpans() = %+v, want %+v", gotSpans, tc.wantSpans)
				}
				if gotMask := doc.FencedCodeLineMask(); !reflect.DeepEqual(gotMask, tc.wantFencedMask) {
					t.Errorf("FencedCodeLineMask() = %v, want %v", gotMask, tc.wantFencedMask)
				}
				if gotAll := doc.AllCodeLineMask(); !reflect.DeepEqual(gotAll, tc.wantAllMask) {
					t.Errorf("AllCodeLineMask() = %v, want %v", gotAll, tc.wantAllMask)
				}
			})
		}
	})
}

func TestInlineCodeHelpers(t *testing.T) {
	t.Parallel()

	t.Run("strip_inline_code_spans_semantics", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			in   string
			want string
		}{
			{name: "no_backticks", in: "plain text 123", want: "plain text 123"},
			{name: "single_span", in: "run `go test 42` now", want: "run   now"},
			{name: "adjacent_tokens_not_merged", in: "foo`bar`baz", want: "foo baz"},
			{name: "double_backtick_containing_single", in: "see ``a ` 99` b`` here", want: "see   here"},
			{name: "unmatched_backtick_preserved", in: "lone ` backtick 42", want: "lone ` backtick 42"},
			{name: "empty_double_backticks_unmatched", in: "empty `` pair", want: "empty `` pair"},
			{name: "backslash_inside_code_span_is_literal", in: "path `foo\\` ok", want: "path   ok"},
			{name: "escaped_opening_backtick_not_code", in: "literal \\`42` here", want: "literal \\`42` here"},
			{name: "escaped_backslash_before_backtick_is_code", in: "dir \\\\`42` here", want: "dir \\\\  here"},
			{name: "indented_line_still_strips_inline_code", in: "    `secret 42` prose", want: "      prose"},
			{name: "mismatched_inner_ticks_then_match", in: "`foo `` `bar`", want: " bar`"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := StripInlineCodeSpans(tc.in); got != tc.want {
					t.Errorf("StripInlineCodeSpans(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}
	})

	t.Run("strip_inline_code_spans_linear_stress", func(t *testing.T) {
		t.Parallel()
		const budget = 2 * time.Second
		t0 := time.Now()

		ticks100k := strings.Repeat("`a", 50_000)
		unmatched := "`" + strings.Repeat("`` ", 33_333)
		_ = StripInlineCodeSpans(ticks100k)
		_ = StripInlineCodeSpans(unmatched)

		var distinct strings.Builder
		for k := 1; k <= 400; k++ {
			distinct.WriteString(strings.Repeat("`", k))
			distinct.WriteByte(' ')
		}
		if got := StripInlineCodeSpans(distinct.String()); got != distinct.String() {
			t.Errorf("unmatched distinct backtick runs were not preserved verbatim")
		}
		if elapsed := time.Since(t0); elapsed > budget {
			t.Errorf("StripInlineCodeSpans took %v on adversarial backticks (budget %v)", elapsed, budget)
		}
	})

	t.Run("unwrap_single_inline_code_and_roundtrip", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			in   string
			want string
		}{
			{in: "", want: ""},
			{in: "  plain  ", want: "plain"},
			{in: "`foo`", want: "foo"},
			{in: "  `foo`  ", want: "foo"},
			{in: "``foo ` bar``", want: "foo ` bar"},
			{in: "`` `foo` ``", want: "`foo`"},
			{in: "` foo `", want: "foo"},
			{in: "`  foo  `", want: " foo "},
			{in: "`   `", want: "   "},
			{in: "`a.go`, `b.go`", want: "`a.go`, `b.go`"},
			{in: "`a` `b`", want: "`a` `b`"},
			{in: "``foo`", want: "``foo`"},
			{in: "``", want: "``"},
			{in: "`foo\\`", want: "foo\\"},
		}
		for _, tc := range cases {
			if got := UnwrapSingleInlineCode(tc.in); got != tc.want {
				t.Errorf("UnwrapSingleInlineCode(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}

		// Lossless round-trip with FormatInlineCode for all non-empty single-line strings.
		roundTrips := []string{
			"simple",
			"with `tick` inside",
			"`leading_and_trailing`",
			"```triple```",
			" leading space",
			"trailing space ",
			" both spaces ",
			" ",
			"   ",
			" \t ",
			`trailing\backslash\`,
		}
		for _, val := range roundTrips {
			formatted := FormatInlineCode(val)
			if got := UnwrapSingleInlineCode(formatted); got != val {
				t.Errorf("UnwrapSingleInlineCode(FormatInlineCode(%q)) = %q (formatted=%q)", val, got, formatted)
			}
		}
	})

	t.Run("extract_inline_code_spans", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			in   string
			want []string
		}{
			{
				name: "empty_and_no_backticks",
				in:   "plain prose with no code spans\n",
				want: []string{},
			},
			{
				name: "single_and_multi_backtick_and_adjacent",
				in:   "Edit `internal/mdutil/mdutil.go` and ``foo `bar` baz`` plus `a.go`/`b.go` and `x.go``y.go` and `` `wrapped` ``.",
				want: []string{"internal/mdutil/mdutil.go", "foo `bar` baz", "a.go", "b.go", "x.go``y.go", "`wrapped`"},
			},
			{
				name: "skips_backtick_and_tilde_fenced_blocks",
				in: strings.Join([]string{
					"Before `keep/one.go`.",
					"```go",
					"// `ignore/in_backtick_fence.go`",
					"```",
					"Middle `keep/two.go`.",
					"~~~markdown",
					"Use `ignore/in_tilde_fence.go`",
					"~~~",
					"After `keep/three.go`.",
				}, "\n"),
				want: []string{"keep/one.go", "keep/two.go", "keep/three.go"},
			},
			{
				name: "skips_indented_code_blocks_and_preserves_list_items",
				in: strings.Join([]string{
					"- Item `keep/list.go`",
					"    continuation `keep/list_cont.go`",
					"",
					"Paragraph ending the list `keep/para.go`.",
					"",
					"    `ignore/indented_block.go`",
					"    ``ignore/indented_double.go``",
					"",
					"Final `keep/end.go`.",
				}, "\n"),
				want: []string{"keep/list.go", "keep/list_cont.go", "keep/para.go", "keep/end.go"},
			},
			{
				name: "unmatched_backticks_do_not_pair_across_blank_lines_or_fences",
				in: strings.Join([]string{
					"Unmatched ` opener",
					"",
					"Next paragraph `keep/valid.go` and trailing `",
					"```",
					"fenced",
					"```",
					"After fence `keep/after.go`",
				}, "\n"),
				want: []string{"keep/valid.go", "keep/after.go"},
			},
			{
				name: "multiline_inline_span_normalizes_newline_to_space",
				in:   "Span `line1\nline2` end.",
				want: []string{"line1 line2"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := ExtractInlineCodeSpans(tc.in)
				if got == nil {
					t.Fatalf("ExtractInlineCodeSpans returned nil, want non-nil slice")
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("ExtractInlineCodeSpans() = %#v, want %#v", got, tc.want)
				}
			})
		}
	})

	t.Run("strip_html_comments_outside_code", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "preserves_inline_code_span_comment_markers",
				in:   "Marker `<!-- stewardkit:start` stays intact <!-- real comment --> end.",
				want: "Marker `<!-- stewardkit:start` stays intact  end.",
			},
			{
				name: "preserves_fenced_and_indented_code_blocks",
				in: strings.Join([]string{
					"<!-- top comment -->",
					"```html",
					"<!-- keep fenced -->",
					"```",
					"",
					"    <!-- keep indented -->",
					"",
					"<span>keep tag</span> <!-- drop inline -->",
				}, "\n"),
				want: strings.Join([]string{
					"",
					"```html",
					"<!-- keep fenced -->",
					"```",
					"",
					"    <!-- keep indented -->",
					"",
					"<span>keep tag</span> ",
				}, "\n"),
			},
			{
				name: "strips_multiline_and_unclosed_comment_blocks",
				in: strings.Join([]string{
					"<!--",
					"multi line",
					"",
					"with blank line",
					"-->",
					"Keep this line.",
					"<!-- unclosed to eof",
					"still comment",
				}, "\n"),
				want: strings.Join([]string{
					"",
					"Keep this line.",
					"",
					"",
				}, "\n"),
			},
			{
				name: "commonmark_short_and_boundary_comments",
				in:   "a<!-->b<!--->c<!-- normal -->d`<!-- keep -->`e",
				want: "abcd`<!-- keep -->`e",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := StripHTMLCommentsOutsideCode(tc.in); got != tc.want {
					t.Errorf("StripHTMLCommentsOutsideCode() =\n%q\nwant:\n%q", got, tc.want)
				}
			})
		}
	})

	t.Run("strip_html_comments_outside_code_linear_stress", func(t *testing.T) {
		t.Parallel()
		budget := testutil.LinearBudget(2 * time.Second)
		cases := []struct {
			name string
			in   string
		}{
			{
				name: "repeated_unclosed_comment_without_close",
				in:   "lead " + strings.Repeat("<!-- ", 4000),
			},
			{
				name: "valid_comment_then_repeated_unclosed_comments",
				in:   "lead <!-- ok --> " + strings.Repeat("<!-- ", 4000),
			},
			{
				name: "repeated_comment_openers_with_single_trailing_close",
				in:   "lead " + strings.Repeat("<!-- ", 4000) + "-->",
			},
			{
				name: "valid_comment_with_repeated_pi_openers",
				in:   "lead <!-- ok --> " + strings.Repeat("<? ", 4000),
			},
			{
				name: "valid_comment_with_repeated_decl_openers",
				in:   "lead <!-- ok --> " + strings.Repeat("<!A ", 4000),
			},
			{
				name: "valid_comment_with_repeated_cdata_openers",
				in:   "lead <!-- ok --> " + strings.Repeat("<![CDATA[ ", 4000),
			},
			{
				name: "valid_comment_with_repeated_unclosed_tags",
				in:   "lead <!-- ok --> " + strings.Repeat(`<a x="`, 4000),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				t0 := time.Now()
				got := StripHTMLCommentsOutsideCode(tc.in)
				if dt := time.Since(t0); dt > budget {
					t.Fatalf("%s took %v (budget %v; non-linear blowup)", tc.name, dt, budget)
				}
				if strings.Contains(got, "<!-- ok -->") {
					t.Errorf("%s failed to strip valid comment", tc.name)
				}
			})
		}
	})
}

func TestTableAndMarkdownFormatting(t *testing.T) {
	t.Parallel()

	t.Run("split_lf_lines_strict", func(t *testing.T) {
		t.Parallel()
		if got := SplitLFLines(""); len(got) != 0 || got == nil {
			t.Errorf("SplitLFLines(\"\") = %#v, want empty non-nil slice", got)
		}
		got := SplitLFLines("a\r\nb\rc\x1cd\u0085e\u2028f\u2029g\n")
		want := []string{"a", "b", "c\x1cd\u0085e\u2028f\u2029g"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SplitLFLines() = %#v, want %#v", got, want)
		}
		if got2 := SplitLFLines("a\n\n"); !reflect.DeepEqual(got2, []string{"a", ""}) {
			t.Errorf("SplitLFLines(\"a\\n\\n\") = %#v, want [\"a\", \"\"]", got2)
		}
	})

	t.Run("split_table_row_and_separator", func(t *testing.T) {
		t.Parallel()
		cells, ok := SplitTableRow(`  | id | a \| b | c \\| d |  `)
		if !ok || !reflect.DeepEqual(cells, []string{"id", `a \| b`, `c \\`, "d"}) {
			t.Errorf("SplitTableRow escaped = (%#v, %v)", cells, ok)
		}

		for _, bad := range []string{"", "|", "no pipes", "| missing close", `| escaped close \|`, `| a | b \|`} {
			if c, ok := SplitTableRow(bad); ok {
				t.Errorf("SplitTableRow(%q) unexpectedly succeeded: %#v", bad, c)
			}
		}

		if c, ok := SplitTableRow(`| double bs before close \\|`); !ok || !reflect.DeepEqual(c, []string{`double bs before close \\`}) {
			t.Errorf("SplitTableRow double backslash before closing pipe = (%#v, %v)", c, ok)
		}

		if !IsTableSeparatorRow([]string{"---", ":---", "---:", ":---:", " - "}) {
			t.Errorf("expected valid separator row")
		}
		for _, badSep := range [][]string{nil, {}, {""}, {":"}, {"::"}, {"--a--"}, {"---", "text"}} {
			if IsTableSeparatorRow(badSep) {
				t.Errorf("IsTableSeparatorRow(%#v) = true, want false", badSep)
			}
		}
		if got := FormatTableRow([]string{"a", "b"}); got != "| a | b |" {
			t.Errorf("FormatTableRow = %q, want %q", got, "| a | b |")
		}
	})

	t.Run("pipe_and_cell_escaping", func(t *testing.T) {
		t.Parallel()
		if got := EscapeTablePipes(`a | b \| c \\| d`); got != `a \| b \| c \\\| d` {
			t.Errorf("EscapeTablePipes = %q", got)
		}
		// Idempotent on already-escaped text.
		if once := EscapeTablePipes(`a | b`); EscapeTablePipes(once) != once {
			t.Errorf("EscapeTablePipes is not idempotent: %q", EscapeTablePipes(once))
		}
		if got := UnescapeTablePipes(`a \| b \| c`); got != `a | b | c` {
			t.Errorf("UnescapeTablePipes = %q", got)
		}

		// EscapeTableCell sanitizes controls and doubles preceding backslashes before '|'.
		cellIn := "a|b\\|c\\\\|d\r\n\t\x00\x7f\u0085\u202e\\end"
		cellWant := `a\|b\\\|c\\\\\|d\r\n\t\x00\x7f\x85\u202e\end`
		if got := EscapeTableCell(cellIn); got != cellWant {
			t.Errorf("EscapeTableCell(%q) = %q, want %q", cellIn, got, cellWant)
		}
	})

	t.Run("backtick_fences_and_render_fenced_block", func(t *testing.T) {
		t.Parallel()
		if got := MaxBacktickRun("no ticks"); got != 0 {
			t.Errorf("MaxBacktickRun = %d, want 0", got)
		}
		if got := MaxBacktickRun("`a``b````c```"); got != 4 {
			t.Errorf("MaxBacktickRun = %d, want 4", got)
		}
		if got := SafeBacktickFence("hello"); got != "```" {
			t.Errorf("SafeBacktickFence = %q, want ```", got)
		}
		if got := SafeBacktickFence("contains ``` fence"); got != "````" {
			t.Errorf("SafeBacktickFence = %q, want ````", got)
		}
		if got := RenderFencedBlock("fmt.Println(1)", "go"); got != "```go\nfmt.Println(1)\n```" {
			t.Errorf("RenderFencedBlock(no trailing nl) = %q", got)
		}
		if got := RenderFencedBlock("code ``` here\n", "md"); got != "````md\ncode ``` here\n````" {
			t.Errorf("RenderFencedBlock(nested ticks) = %q", got)
		}
	})
}
