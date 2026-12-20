package prescreens

import (
	"path"
	"strings"
)

// CommentSyntax is a bitmask describing the comment delimiters valid for a file's language.
type CommentSyntax uint32

const (
	// CommentSlashSlash enables C-family `//` line comments.
	CommentSlashSlash CommentSyntax = 1 << iota
	// CommentCBlock enables C-family `/* ... */` block comments.
	CommentCBlock
	// CommentHash enables `#` line comments (Python, Shell, Ruby, HCL, YAML, etc.).
	CommentHash
	// CommentDashDash enables Lua `--` line comments.
	CommentDashDash
	// CommentLuaBlock enables Lua `--[[ ... ]]` and level-k `--[=[ ... ]=]` block comments.
	CommentLuaBlock
	// CommentApostrophe enables VB.NET `'` line comments.
	CommentApostrophe
	// CommentCOBOL enables COBOL free-format `*>` and fixed-format column-7 `*`/`/` comments.
	CommentCOBOL
	// CommentPSBlock enables PowerShell `<# ... #>` block comments.
	CommentPSBlock
	// CommentHTMLBlock enables HTML/XML/Vue/Svelte `<!-- ... -->` block comments.
	CommentHTMLBlock
	// CommentCBlockNested enables nested `/* /* ... */ */` block comments (Rust, Kotlin, Swift, Dart, Scala, WGSL).
	CommentCBlockNested
	// CommentSQLCBlock enables SQL `/* ... */` block comments excluding MySQL/MariaDB executable conditional comments `/*! ... */` and `/*M! ... */`.
	CommentSQLCBlock
	// CommentPHPHash enables PHP `#` line comments excluding PHP 8+ `#[Attribute]` (`#[`) and HTML-mode `<`/`?>` checks.
	CommentPHPHash
	// CommentJavaUnicode enables JLS §3.3 Unicode escape fail-closed checks inside Java/Scala comments.
	CommentJavaUnicode
	// CommentSQLDash enables SQL `--` line comments requiring trailing whitespace, line break, or end-of-line (MySQL/MariaDB parity).
	CommentSQLDash
	// CommentTemplateBraces fails closed on `#` line comments containing template
	// directives (`{{`, `{%`, `<%`) and on HTML `<!-- ... -->` comments containing
	// SSI (`<!--#`), IE/MSO conditional (`<!--[`), Thymeleaf prototype-only
	// (`<!--/*/`), or server-side template/PHP delimiters (`{{`, `{%`, `<%`, `<?`).
	CommentTemplateBraces
	// CommentGoDirective fails closed on Go compiler (`//go:`, `//export `, `//export\t`) and cgo (`#cgo`) directives.
	CommentGoDirective
)

// CommentExtRule maps a subset of extensions within a multi-format companion
// family to their exact CommentSyntax bitmask.
type CommentExtRule struct {
	Extensions []string
	Syntax     CommentSyntax
}

// CommentSyntaxCapability declares language-scoped comment-stripping syntax for
// one canonical language or companion format family.
type CommentSyntaxCapability struct {
	Name       string
	Status     LanguageSupportStatus
	Rationale  string
	Extensions []string
	Syntax     CommentSyntax
	ExtRules   []CommentExtRule
}

// AllExtensions returns every extension declared by this capability (preserving order).
func (c CommentSyntaxCapability) AllExtensions() []string {
	if len(c.ExtRules) == 0 {
		return c.Extensions
	}
	var out []string
	for _, r := range c.ExtRules {
		out = append(out, r.Extensions...)
	}
	return out
}

// SyntaxForExtension returns the CommentSyntax declared for ext (case-insensitive)
// within this capability, if present.
func (c CommentSyntaxCapability) SyntaxForExtension(ext string) (CommentSyntax, bool) {
	lower := strings.ToLower(ext)
	if len(c.ExtRules) > 0 {
		for _, r := range c.ExtRules {
			for _, candidate := range r.Extensions {
				if strings.ToLower(candidate) == lower {
					return r.Syntax, true
				}
			}
		}
		return 0, false
	}
	for _, candidate := range c.Extensions {
		if strings.ToLower(candidate) == lower {
			return c.Syntax, true
		}
	}
	return 0, false
}

// CommentSyntaxLanguageRegistry declares language-scoped comment syntax for
// all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
var CommentSyntaxLanguageRegistry = []CommentSyntaxCapability{
	{Name: "Python", Status: LanguageSupported, Extensions: []string{".py", ".pyi"}, Syntax: CommentHash},
	{
		Name:   "JS/TS/TSX",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}, Syntax: CommentSlashSlash | CommentCBlock},
			{Extensions: []string{".jsx", ".tsx"}, Syntax: 0},
		},
	},
	{Name: "Go", Status: LanguageSupported, Extensions: []string{".go"}, Syntax: CommentSlashSlash | CommentCBlock | CommentGoDirective},
	{Name: "Rust", Status: LanguageSupported, Extensions: []string{".rs"}, Syntax: CommentSlashSlash | CommentCBlockNested},
	{Name: "Java", Status: LanguageSupported, Extensions: []string{".java"}, Syntax: CommentSlashSlash | CommentCBlock | CommentJavaUnicode},
	{Name: "Kotlin", Status: LanguageSupported, Extensions: []string{".kt", ".kts"}, Syntax: CommentSlashSlash | CommentCBlockNested},
	{Name: "C#", Status: LanguageSupported, Extensions: []string{".cs"}, Syntax: CommentSlashSlash | CommentCBlock},
	{Name: "Swift", Status: LanguageSupported, Extensions: []string{".swift"}, Syntax: CommentSlashSlash | CommentCBlockNested},
	{Name: "PHP", Status: LanguageSupported, Extensions: []string{".php", ".phtml"}, Syntax: CommentSlashSlash | CommentCBlock | CommentPHPHash},
	{Name: "Zig", Status: LanguageSupported, Extensions: []string{".zig", ".zon"}, Syntax: CommentSlashSlash},
	{Name: "C/C++", Status: LanguageSupported, Extensions: []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}, Syntax: CommentSlashSlash | CommentCBlock},
	{Name: "Dart", Status: LanguageSupported, Extensions: []string{".dart"}, Syntax: CommentSlashSlash | CommentCBlockNested},
	{Name: "Gleam", Status: LanguageSupported, Extensions: []string{".gleam"}, Syntax: CommentSlashSlash},
	{Name: "Elixir", Status: LanguageSupported, Extensions: []string{".ex", ".exs"}, Syntax: CommentHash},
	{Name: "Scala", Status: LanguageSupported, Extensions: []string{".scala", ".sc"}, Syntax: CommentSlashSlash | CommentCBlockNested | CommentJavaUnicode},
	{Name: "Ruby", Status: LanguageSupported, Extensions: []string{".rb", ".rake", ".gemspec"}, Syntax: CommentHash},
	{Name: "Lua", Status: LanguageSupported, Extensions: []string{".lua", ".rockspec"}, Syntax: CommentDashDash | CommentLuaBlock},
	{Name: "Perl", Status: LanguageSupported, Extensions: []string{".pl", ".pm", ".t"}, Syntax: CommentHash},
	{Name: "Bats", Status: LanguageSupported, Extensions: []string{".bats", ".sh", ".bash", ".zsh"}, Syntax: CommentHash},
	{Name: "PowerShell", Status: LanguageSupported, Extensions: []string{".ps1", ".psm1", ".psd1"}, Syntax: CommentHash | CommentPSBlock},
	{
		Name:   "R",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".r", ".R"}, Syntax: CommentHash},
			{Extensions: []string{".Rmd"}, Syntax: 0},
		},
	},
	{Name: "VB.NET", Status: LanguageSupported, Extensions: []string{".vb"}, Syntax: CommentApostrophe},
	{Name: "SQL", Status: LanguageSupported, Extensions: []string{".sql"}, Syntax: CommentSQLDash | CommentSQLCBlock},
	{Name: "COBOL", Status: LanguageSupported, Extensions: []string{".cbl", ".cob", ".cpy", ".cut"}, Syntax: CommentCOBOL},
	{Name: "Terraform/OpenTofu", Status: LanguageSupported, Extensions: []string{".tf", ".tfvars", ".tofu", ".hcl"}, Syntax: CommentHash | CommentSlashSlash | CommentCBlock},
	{Name: "OPA/Rego", Status: LanguageSupported, Extensions: []string{".rego"}, Syntax: CommentHash},
	{
		Name:   "Helm",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".tpl"}, Syntax: 0},
			{Extensions: []string{".yaml", ".yml"}, Syntax: CommentHash | CommentTemplateBraces},
		},
	},
}

// CommentSyntaxCompanionRegistry declares language-scoped comment syntax for
// all 9 canonical companion format families in exact perfspecs.CompanionFormatNames order.
var CommentSyntaxCompanionRegistry = []CommentSyntaxCapability{
	{
		Name:   "Web Markup & Components",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".html", ".htm"}, Syntax: CommentHTMLBlock | CommentTemplateBraces},
			{Extensions: []string{".vue", ".svelte", ".astro"}, Syntax: CommentHTMLBlock},
			{Extensions: []string{".mdx", ".jsx", ".tsx"}, Syntax: 0},
		},
	},
	{
		Name:   "Web Stylesheets",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".css"}, Syntax: CommentCBlock},
			{Extensions: []string{".scss", ".sass", ".less"}, Syntax: CommentSlashSlash | CommentCBlock},
		},
	},
	{
		Name:       "GDScript",
		Status:     LanguageSupported,
		Extensions: []string{".gd"},
		Syntax:     CommentHash,
	},
	{
		Name:   "Game Engine & Shaders",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{
				Extensions: []string{
					".gdshader", ".shader", ".compute", ".cginc", ".hlsl", ".glsl",
					".vert", ".frag", ".comp", ".usf", ".ush", ".metal",
				},
				Syntax: CommentSlashSlash | CommentCBlock,
			},
			{
				Extensions: []string{".wgsl"},
				Syntax:     CommentSlashSlash | CommentCBlockNested,
			},
			{
				Extensions: []string{".tscn", ".tres", ".uproject", ".uplugin"},
				Syntax:     0,
			},
		},
	},
	{
		Name:   "Mobile Layout & Apple UI",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".m", ".mm"}, Syntax: CommentSlashSlash | CommentCBlock},
			{Extensions: []string{".storyboard", ".xib", ".xml"}, Syntax: CommentHTMLBlock},
		},
	},
	{
		Name:   "Desktop UI",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".qml"}, Syntax: CommentSlashSlash | CommentCBlock},
			{Extensions: []string{".xaml", ".ui"}, Syntax: CommentHTMLBlock},
		},
	},
	{
		Name:       "Notebooks",
		Status:     LanguageNotApplicable,
		Rationale:  "Jupyter .ipynb notebooks are strict JSON documents with no native comment syntax",
		Extensions: []string{".ipynb"},
		Syntax:     0,
	},
	{
		Name:   "Web & App Bundlers",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".js", ".cjs", ".mjs", ".ts", ".cts", ".mts"}, Syntax: CommentSlashSlash | CommentCBlock},
			{Extensions: []string{".json"}, Syntax: 0},
			{Extensions: []string{".yaml", ".yml"}, Syntax: CommentHash | CommentTemplateBraces},
			{Extensions: []string{".toml"}, Syntax: CommentHash},
		},
	},
	{
		Name:   "Containers & Serverless",
		Status: LanguageSupported,
		ExtRules: []CommentExtRule{
			{Extensions: []string{".toml"}, Syntax: CommentHash},
			{Extensions: []string{".yaml", ".yml"}, Syntax: CommentHash | CommentTemplateBraces},
		},
	},
}

var extToCommentSyntax map[string]CommentSyntax

func init() {
	extToCommentSyntax = make(map[string]CommentSyntax, 128)
	registerCap := func(cap CommentSyntaxCapability) {
		seenExt := make(map[string]bool)
		if len(cap.ExtRules) > 0 {
			for _, rule := range cap.ExtRules {
				for _, rawExt := range rule.Extensions {
					ext := strings.ToLower(rawExt)
					if seenExt[ext] {
						continue
					}
					seenExt[ext] = true
					extToCommentSyntax[ext] = rule.Syntax
				}
			}
			return
		}
		for _, rawExt := range cap.Extensions {
			ext := strings.ToLower(rawExt)
			if seenExt[ext] {
				continue
			}
			seenExt[ext] = true
			extToCommentSyntax[ext] = cap.Syntax
		}
	}
	for _, cap := range CommentSyntaxLanguageRegistry {
		registerCap(cap)
	}
	for _, cap := range CommentSyntaxCompanionRegistry {
		registerCap(cap)
	}
	// Additional common build/doc companion extensions outside the 27+9 registries.
	extToCommentSyntax[".mk"] = CommentHash
	extToCommentSyntax[".md"] = CommentHTMLBlock | CommentTemplateBraces
	extToCommentSyntax[".markdown"] = CommentHTMLBlock | CommentTemplateBraces
}

// CommentSyntaxForPath returns the language-scoped CommentSyntax for relPath.
// Recognized file extensions take precedence over extensionless filenames, and
// empty, directory, or unrecognized/extensionless paths fail closed with 0 so
// no comment stripping occurs for files with unknown comment syntax.
func CommentSyntaxForPath(relPath string) CommentSyntax {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return 0
	}
	base := strings.ToLower(path.Base(norm))
	if ext := path.Ext(base); ext != "" {
		if syntax, ok := extToCommentSyntax[ext]; ok {
			return syntax
		}
		return 0
	}
	switch base {
	case "dockerfile", "makefile", "gnumakefile", "gemfile", "rakefile", "cpanfile":
		return CommentHash
	}
	return 0
}

// IsCOBOLFixedFormatComment reports whether rawLine begins with a fixed-format
// COBOL comment indicator (`*` or `/` in column 7, columns 1-6 sequence area
// containing only spaces or ASCII digits).
func IsCOBOLFixedFormatComment(rawLine string) bool {
	if len(rawLine) < 7 {
		return false
	}
	if rawLine[6] != '*' && rawLine[6] != '/' {
		return false
	}
	for i := 0; i < 6; i++ {
		c := rawLine[i]
		if c != ' ' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// findLuaLongBracketClose locates the closing Lua long-bracket delimiter
// `]` + eq*'=' + `]` in s in strictly O(len(s)) time and zero heap allocations.
// It returns the byte offset immediately after the closing `]`, or -1 if absent.
func findLuaLongBracketClose(s string, eq int) int {
	n := len(s)
	if eq < 0 || eq >= n-1 {
		return -1
	}
	j := 0
	for j < n {
		rel := strings.IndexByte(s[j:], ']')
		if rel < 0 {
			return -1
		}
		j += rel
		if eq >= n-j-1 {
			return -1
		}
		k := j + 1
		endEq := k + eq
		for k < endEq && s[k] == '=' {
			k++
		}
		if k == endEq && s[k] == ']' {
			return k + 1
		}
		if s[k] == ']' {
			j = k
		} else {
			j = k + 1
		}
	}
	return -1
}

// findNestedCBlockClose locates the closing `*/` matching an already-consumed
// opening `/*` (initial depth 1) across arbitrarily nested `/* ... */` blocks
// in strictly O(len(s)) time and zero heap allocations.
// It returns the byte offset immediately after the matching `*/`, or -1 if unclosed.
func findNestedCBlockClose(s string) int {
	depth := 1
	n := len(s)
	for j := 0; j+1 < n; {
		if s[j] == '/' && s[j+1] == '*' {
			depth++
			j += 2
			continue
		}
		if s[j] == '*' && s[j+1] == '/' {
			depth--
			j += 2
			if depth == 0 {
				return j
			}
			continue
		}
		j++
	}
	return -1
}

// leadingLineBreakWidth reports the byte width (1, 2, or 3) if s starts with
// an ASCII or Unicode line-break sequence (\r, \n, \v, \f, U+0085, U+2028, or
// U+2029), or 0 otherwise.
func leadingLineBreakWidth(s string) int {
	if len(s) == 0 {
		return 0
	}
	switch s[0] {
	case '\r', '\n', '\v', '\f':
		return 1
	case 0xc2:
		if len(s) >= 2 && s[1] == 0x85 {
			return 2
		}
	case 0xe2:
		if len(s) >= 3 && s[1] == 0x80 && (s[2] == 0xa8 || s[2] == 0xa9) {
			return 3
		}
	}
	return 0
}

// indexEmbeddedLineBreak returns the byte index and width of the first embedded
// line-break sequence in s, or (-1, 0) if absent.
func indexEmbeddedLineBreak(s string) (idx, width int) {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b > '\r' && b < 0xc2 {
			continue
		}
		if w := leadingLineBreakWidth(s[i:]); w > 0 {
			return i, w
		}
	}
	return -1, 0
}

// findHTMLCommentCloseOrLineBreak locates the earliest HTML5 comment closer
// (`<!-->`, `<!--->`, `-->`, or `--!>`) or embedded line-break sequence in s
// (the slice immediately after `<!--`) in strictly O(len(s)) time and zero
// heap allocations. It returns the byte offset where the closer or line break
// starts (closeStart), the byte offset immediately after it (afterClose), and
// whether a line break matched (isLineBreak), or (-1, -1, false) if neither is
// present.
func findHTMLCommentCloseOrLineBreak(s string) (closeStart, afterClose int, isLineBreak bool) {
	if strings.HasPrefix(s, ">") {
		return 0, 1, false
	}
	if strings.HasPrefix(s, "->") {
		return 0, 2, false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b > '\r' && b < 0xc2 && b != '-' {
			continue
		}
		if b == '-' {
			if strings.HasPrefix(s[i:], "-->") {
				return i, i + 3, false
			}
			if strings.HasPrefix(s[i:], "--!>") {
				return i, i + 4, false
			}
			continue
		}
		if w := leadingLineBreakWidth(s[i:]); w > 0 {
			return i, i + w, true
		}
	}
	return -1, -1, false
}

func isHTMLTagNameTerminator(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\f', '\r', '/', '>':
		return true
	}
	return false
}

func hasASCIICaseInsensitiveTagPrefix(s, tag string) bool {
	n := len(tag)
	if len(s) <= n || !isHTMLTagNameTerminator(s[n]) {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != tag[i] {
			return false
		}
	}
	return true
}

// matchHTMLRawTextEndTagName reports the byte length of a leading HTML5
// script/RAWTEXT/RCDATA end-tag name (case-insensitive ASCII) in s when
// immediately followed by an HTML tag-name terminator byte, or 0 otherwise.
// Runs in O(1) time with zero heap allocations.
func matchHTMLRawTextEndTagName(s string) int {
	if len(s) < 4 {
		return 0
	}
	first := s[0]
	if first >= 'A' && first <= 'Z' {
		first += 'a' - 'A'
	}
	switch first {
	case 's':
		if hasASCIICaseInsensitiveTagPrefix(s, "script") {
			return 6
		}
		if hasASCIICaseInsensitiveTagPrefix(s, "style") {
			return 5
		}
	case 't':
		if hasASCIICaseInsensitiveTagPrefix(s, "textarea") {
			return 8
		}
		if hasASCIICaseInsensitiveTagPrefix(s, "title") {
			return 5
		}
	case 'x':
		if hasASCIICaseInsensitiveTagPrefix(s, "xmp") {
			return 3
		}
	case 'i':
		if hasASCIICaseInsensitiveTagPrefix(s, "iframe") {
			return 6
		}
	case 'n':
		if hasASCIICaseInsensitiveTagPrefix(s, "noembed") {
			return 7
		}
		if hasASCIICaseInsensitiveTagPrefix(s, "noframes") {
			return 8
		}
		if hasASCIICaseInsensitiveTagPrefix(s, "noscript") {
			return 8
		}
	}
	return 0
}

// hasHTMLRawTextEndTagBreakout reports whether an HTML comment body contains an
// HTML5 script/RAWTEXT/RCDATA end-tag sequence (`</script`, `</style`,
// `</textarea`, `</title`, `</xmp`, `</iframe`, `</noembed`, `</noframes`,
// `</noscript` followed by an HTML tag-name terminator) with additional markup
// or non-whitespace payload following it on the same line. Runs in strictly
// O(len(body)) time with zero heap allocations.
func hasHTMLRawTextEndTagBreakout(body string) bool {
	for i := 0; i < len(body); {
		rel := strings.IndexByte(body[i:], '<')
		if rel < 0 {
			return false
		}
		i += rel
		if i+2 < len(body) && body[i+1] == '/' {
			if tagLen := matchHTMLRawTextEndTagName(body[i+2:]); tagLen > 0 {
				afterName := i + 2 + tagLen
				if strings.IndexByte(body[afterName:], '<') >= 0 {
					return true
				}
				gt := strings.IndexByte(body[afterName:], '>')
				if gt < 0 {
					return false
				}
				for j := afterName + gt + 1; j < len(body); j++ {
					switch body[j] {
					case ' ', '\t', '\r', '\n', '\f':
					default:
						return true
					}
				}
				return false
			}
		}
		i++
	}
	return false
}

// hasHTMLCommentDirective reports whether an HTML comment immediately after
// `<!--` (rest) or its comment body starts an executable directive (`<!--#`
// SSI, `<!--[` IE/MSO conditional, `<!--/*/` Thymeleaf prototype-only) or
// contains server-side template/PHP delimiters (`{{`, `{%`, `<%`, `<?`).
// Runs in strictly O(len(body)) time with zero heap allocations.
func hasHTMLCommentDirective(rest, body string) bool {
	return strings.HasPrefix(rest, "#") ||
		strings.HasPrefix(rest, "[") ||
		strings.HasPrefix(rest, "/*/") ||
		strings.Contains(body, "{{") ||
		strings.Contains(body, "{%") ||
		strings.Contains(body, "<%") ||
		strings.Contains(body, "<?")
}

// hasJavaCommentUnicodeEscape reports whether s contains a JLS §3.3 Unicode
// escape (`\u+XXXX`) that can terminate a line comment (000a/000d when !isBlock)
// or close/alter a block comment (002a/002f when isBlock). Runs in strictly
// O(len(s)) time with zero heap allocations.
func hasJavaCommentUnicodeEscape(s string, isBlock bool) bool {
	n := len(s)
	for i := 0; i < n; {
		rel := strings.IndexByte(s[i:], '\\')
		if rel < 0 {
			return false
		}
		i += rel + 1
		uStart := i
		for i < n && s[i] == 'u' {
			i++
		}
		if i == uStart {
			continue
		}
		if i+4 > n {
			return false
		}
		if s[i] == '0' && s[i+1] == '0' {
			d2, d3 := s[i+2], s[i+3]
			if !isBlock {
				if d2 == '0' && (d3 == 'a' || d3 == 'A' || d3 == 'd' || d3 == 'D') {
					return true
				}
			} else {
				if d2 == '2' && (d3 == 'a' || d3 == 'A' || d3 == 'f' || d3 == 'F') {
					return true
				}
			}
		}
	}
	return false
}

// StripLeadingComments strips leading whitespace and any closed same-line block
// comments valid for syntax in strictly O(len(rawLine)) time.
//
// If the line is blank, starts with a language-valid line comment, starts with
// an unclosed block comment (no closing delimiter on that line), or contains
// nothing after stripping closed same-line block comments, it returns ("", true).
// Otherwise it returns the remaining executable code slice and false.
func StripLeadingComments(rawLine string, syntax CommentSyntax) (code string, isCommentOnly bool) {
	rem := strings.TrimRight(rawLine, " \t\r")
	atLineStart := true

	for {
		if atLineStart && syntax&CommentCOBOL != 0 && IsCOBOLFixedFormatComment(rem) {
			if idx, w := indexEmbeddedLineBreak(rem[7:]); idx >= 0 {
				rem = rem[7+idx+w:]
				atLineStart = true
				continue
			}
			return "", true
		}

		rem = strings.TrimLeft(rem, " \t")
		if rem == "" {
			return "", true
		}
		if w := leadingLineBreakWidth(rem); w > 0 {
			rem = rem[w:]
			atLineStart = true
			continue
		}

		// Lua block comments (`--[[ ... ]]` and arbitrary-level `--[=[ ... ]=]`)
		// must be checked before `--` line comments.
		if syntax&CommentLuaBlock != 0 && strings.HasPrefix(rem, "--[") {
			eq := 0
			for 3+eq < len(rem) && rem[3+eq] == '=' {
				eq++
			}
			if 3+eq < len(rem) && rem[3+eq] == '[' {
				bodyStart := 3 + eq + 1
				end := findLuaLongBracketClose(rem[bodyStart:], eq)
				if end < 0 {
					return "", true
				}
				rem = rem[bodyStart+end:]
				atLineStart = false
				continue
			}
		}

		prefixLen := 0
		switch {
		case syntax&CommentSlashSlash != 0 && strings.HasPrefix(rem, "//"):
			prefixLen = 2
		case syntax&CommentHash != 0 && strings.HasPrefix(rem, "#"):
			prefixLen = 1
		case syntax&CommentPHPHash != 0 && strings.HasPrefix(rem, "#") && !strings.HasPrefix(rem, "#["):
			prefixLen = 1
		case syntax&CommentDashDash != 0 && strings.HasPrefix(rem, "--"):
			prefixLen = 2
		case syntax&CommentSQLDash != 0 && strings.HasPrefix(rem, "--") &&
			(len(rem) == 2 || rem[2] == ' ' || rem[2] == '\t' || leadingLineBreakWidth(rem[2:]) > 0):
			prefixLen = 2
		case syntax&CommentApostrophe != 0 && strings.HasPrefix(rem, "'"):
			prefixLen = 1
		case syntax&CommentCOBOL != 0 && strings.HasPrefix(rem, "*>"):
			prefixLen = 2
		}
		if prefixLen > 0 {
			rest := rem[prefixLen:]
			brIdx, brWidth := indexEmbeddedLineBreak(rest)
			seg := rest
			if brIdx >= 0 {
				seg = rest[:brIdx]
			}
			if syntax&CommentPHPHash != 0 {
				openRel := strings.IndexByte(seg, '<')
				closeRel := strings.Index(seg, "?>")
				if openRel >= 0 && (closeRel < 0 || openRel < closeRel) {
					return rem, false
				}
				if closeRel >= 0 {
					tail := rest[closeRel+2:]
					for len(tail) > 0 {
						if tail[0] == ' ' || tail[0] == '\t' {
							tail = tail[1:]
							continue
						}
						if w := leadingLineBreakWidth(tail); w > 0 {
							tail = tail[w:]
							continue
						}
						break
					}
					if tail == "" {
						return "", true
					}
					return tail, false
				}
			}
			if syntax&CommentTemplateBraces != 0 && (strings.Contains(seg, "{{") || strings.Contains(seg, "{%") || strings.Contains(seg, "<%")) {
				return rem, false
			}
			if syntax&CommentGoDirective != 0 && (strings.HasPrefix(rem, "//go:") || strings.HasPrefix(rem, "//export ") || strings.HasPrefix(rem, "//export\t") || strings.Contains(seg, "#cgo")) {
				return rem, false
			}
			if syntax&CommentJavaUnicode != 0 && hasJavaCommentUnicodeEscape(seg, false) {
				return rem, false
			}
			if brIdx >= 0 {
				rem = rest[brIdx+brWidth:]
				atLineStart = true
				continue
			}
			return "", true
		}

		if syntax&CommentCBlockNested != 0 && strings.HasPrefix(rem, "/*") {
			end := findNestedCBlockClose(rem[2:])
			if syntax&CommentJavaUnicode != 0 {
				body := rem[2:]
				if end >= 2 {
					body = rem[2 : 2+end-2]
				}
				if hasJavaCommentUnicodeEscape(body, true) {
					return rem, false
				}
			}
			if end < 0 {
				return "", true
			}
			rem = rem[2+end:]
			atLineStart = false
			continue
		}
		if syntax&CommentCBlock != 0 && strings.HasPrefix(rem, "/*") {
			endRel := strings.Index(rem[2:], "*/")
			body := rem[2:]
			if endRel >= 0 {
				body = rem[2 : 2+endRel]
			}
			if syntax&CommentPHPHash != 0 && strings.IndexByte(body, '<') >= 0 {
				return rem, false
			}
			if syntax&CommentGoDirective != 0 && strings.Contains(body, "#cgo") {
				return rem, false
			}
			if syntax&CommentJavaUnicode != 0 && hasJavaCommentUnicodeEscape(body, true) {
				return rem, false
			}
			if endRel < 0 {
				return "", true
			}
			rem = rem[2+endRel+2:]
			atLineStart = false
			continue
		}
		if syntax&CommentSQLCBlock != 0 && strings.HasPrefix(rem, "/*") && !strings.HasPrefix(rem, "/*!") && !strings.HasPrefix(rem, "/*M!") {
			endRel := strings.Index(rem[2:], "*/")
			if endRel < 0 {
				return "", true
			}
			if strings.Contains(rem[2:2+endRel], "/*") {
				return rem, false
			}
			rem = rem[2+endRel+2:]
			atLineStart = false
			continue
		}
		if syntax&CommentPSBlock != 0 && strings.HasPrefix(rem, "<#") {
			endRel := strings.Index(rem[2:], "#>")
			if endRel < 0 {
				return "", true
			}
			rem = rem[2+endRel+2:]
			atLineStart = false
			continue
		}
		if syntax&CommentHTMLBlock != 0 && strings.HasPrefix(rem, "<!--") {
			rest := rem[4:]
			closeStart, afterClose, isBreak := findHTMLCommentCloseOrLineBreak(rest)
			body := rest
			if closeStart >= 0 {
				body = rest[:closeStart]
			}
			if hasHTMLRawTextEndTagBreakout(body) || strings.Contains(body, "]]>") ||
				(syntax&CommentTemplateBraces != 0 && hasHTMLCommentDirective(rest, body)) {
				return rem, false
			}
			if afterClose < 0 {
				return "", true
			}
			rem = rest[afterClose:]
			atLineStart = isBreak
			continue
		}

		return rem, false
	}
}

// StripLeadingCommentsForPath strips leading language-scoped comments for relPath.
func StripLeadingCommentsForPath(rawLine, relPath string) (code string, isCommentOnly bool) {
	return StripLeadingComments(rawLine, CommentSyntaxForPath(relPath))
}
