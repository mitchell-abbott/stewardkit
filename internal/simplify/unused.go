package simplify

import (
	"slices"
	"sort"
	"strings"
)

type privateHelperDef struct {
	path        string
	symbol      string
	line        int
	foldCase    bool // true for case-insensitive languages (VB.NET, PowerShell)
	minSelfRefs int  // number of identifier occurrences contributed by its own definition(s); <=1 means 1
}

func (d privateHelperDef) selfRefCap() int {
	if d.minSelfRefs > 1 {
		return d.minSelfRefs
	}
	return 1
}

func (d privateHelperDef) countKey() string {
	if d.foldCase {
		return strings.ToLower(d.symbol)
	}
	return d.symbol
}

var gdscriptLifecycleCallbacks = map[string]bool{
	"_init":                       true,
	"_ready":                      true,
	"_enter_tree":                 true,
	"_exit_tree":                  true,
	"_process":                    true,
	"_physics_process":            true,
	"_input":                      true,
	"_unhandled_input":            true,
	"_unhandled_key_input":        true,
	"_shortcut_input":             true,
	"_draw":                       true,
	"_notification":               true,
	"_gui_input":                  true,
	"_get":                        true,
	"_set":                        true,
	"_get_property_list":          true,
	"_to_string":                  true,
	"_validate_property":          true,
	"_integrate_forces":           true,
	"_get_configuration_warnings": true,
}

func isExcludedHelperName(name string, lang langID) bool {
	if name == "" || name == "_" || name == "main" || name == "init" {
		return true
	}
	if strings.HasPrefix(name, "Test") ||
		strings.HasPrefix(name, "Benchmark") ||
		strings.HasPrefix(name, "Example") ||
		strings.HasPrefix(name, "Fuzz") {
		return true
	}
	switch lang {
	case langPython:
		if strings.HasPrefix(name, "__") && strings.HasSuffix(name, "__") {
			return true
		}
	case langGDScript:
		if gdscriptLifecycleCallbacks[name] {
			return true
		}
	case langRuby:
		if name == "initialize" {
			return true
		}
	case langVBNet:
		if strings.EqualFold(name, "main") || strings.EqualFold(name, "new") {
			return true
		}
	}
	return false
}

// extractPrivateHelpers finds unexported/private free helper function definitions
// inside a single in-scope non-test source file.
func extractPrivateHelpers(
	relPath string,
	spec langSpec,
	tokens []token,
	lines []string,
	strippedIndentLines []indentLine,
) []privateHelperDef {
	switch spec.id {
	case langGo:
		return extractGoPrivateHelpers(relPath, tokens, lines)
	case langPython:
		return extractPythonPrivateHelpers(relPath, strippedIndentLines)
	case langGDScript:
		return extractGDScriptPrivateHelpers(relPath, strippedIndentLines)
	case langJSTS:
		return extractJSTSPrivateHelpers(relPath, tokens)
	case langRust:
		return extractRustPrivateHelpers(relPath, tokens, lines)
	case langJava, langCSharp, langKotlin, langSwift, langPHP:
		return extractModifierPrivateHelpers(relPath, spec.id, tokens)
	case langCCpp:
		return extractCCppPrivateHelpers(relPath, tokens)
	case langZig:
		return extractZigPrivateHelpers(relPath, tokens)
	case langDart:
		return extractDartPrivateHelpers(relPath, tokens, lines)
	case langScala:
		return extractScalaPrivateHelpers(relPath, tokens)
	case langGleam:
		return extractGleamPrivateHelpers(relPath, tokens)
	case langRuby:
		return extractRubyPrivateHelpers(relPath, tokens)
	case langElixir:
		return extractElixirPrivateHelpers(relPath, tokens, lines)
	case langLua:
		return extractLuaPrivateHelpers(relPath, tokens)
	case langPerl:
		return extractPerlPrivateHelpers(relPath, tokens)
	case langShell:
		return extractShellPrivateHelpers(relPath, tokens)
	case langPowerShell:
		return extractPowerShellPrivateHelpers(relPath, tokens)
	case langR:
		return extractRPrivateHelpers(relPath, tokens)
	case langVBNet:
		return extractVBNetPrivateHelpers(relPath, tokens)
	case langRego:
		return extractRegoPrivateHelpers(relPath, tokens)
	default:
		return nil
	}
}

func extractGoPrivateHelpers(relPath string, tokens []token, lines []string) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		// Only top-level free functions: `func name(` or `func name[...](` (NO receiver `func (`).
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "func" {
			continue
		}
		if i+2 >= len(tokens) {
			continue
		}
		nameTok := tokens[i+1]
		if nameTok.kind != tokIdent {
			continue // skips methods with receivers `func (r *T) foo()` and closures `func(`
		}
		after := tokens[i+2].text
		if after != "(" && after != "[" {
			continue
		}
		name := nameTok.text
		// Must be unexported (ASCII lowercase start).
		if name[0] < 'a' || name[0] > 'z' {
			continue
		}
		if isExcludedHelperName(name, langGo) {
			continue
		}
		// Exclude cgo //export or //go:linkname directives immediately above the declaration.
		if hasPrecedingDirective(lines, int(tok.line), "//go:linkname", "//export") {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractPythonPrivateHelpers(relPath string, stripped []indentLine) []privateHelperDef {
	var out []privateHelperDef
	prevNonEmpty := ""
	for idx, sLine := range stripped {
		trimmed := sLine.trimmed
		if trimmed == "" {
			continue
		}
		if sLine.indent == 0 {
			if sym, ok := parseIndentFuncDef(trimmed, langPython); ok {
				if strings.HasPrefix(sym, "_") &&
					!isExcludedHelperName(sym, langPython) &&
					!strings.HasPrefix(prevNonEmpty, "@") {
					lineNum := idx + 1
					out = append(out, privateHelperDef{
						path:   relPath,
						symbol: strings.Clone(sym),
						line:   lineNum,
					})
				}
			}
		}
		prevNonEmpty = trimmed
	}
	return out
}

func extractGDScriptPrivateHelpers(relPath string, stripped []indentLine) []privateHelperDef {
	var out []privateHelperDef
	for idx, sLine := range stripped {
		trimmed := sLine.trimmed
		if trimmed == "" {
			continue
		}
		if sym, ok := parseIndentFuncDef(trimmed, langGDScript); ok {
			if strings.HasPrefix(sym, "_") && !isExcludedHelperName(sym, langGDScript) {
				out = append(out, privateHelperDef{
					path:   relPath,
					symbol: strings.Clone(sym),
					line:   idx + 1,
				})
			}
		}
	}
	return out
}

func extractJSTSPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "function" {
			continue
		}
		// Skip exported functions (`export function`, `export default function`, `export async function`).
		if isPrecededByKeywordsOnLine(tokens, i, "export", "default") {
			continue
		}
		nameIdx := i + 1
		if nameIdx < len(tokens) && tokens[nameIdx].text == "*" {
			nameIdx++
		}
		if nameIdx+1 >= len(tokens) || tokens[nameIdx].kind != tokIdent {
			continue
		}
		after := tokens[nameIdx+1].text
		if after != "(" && after != "<" {
			continue
		}
		name := tokens[nameIdx].text
		if isExcludedHelperName(name, langJSTS) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractRustPrivateHelpers(relPath string, tokens []token, lines []string) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		// Only top-level free functions (braceDepth == 0 excludes `impl` / `trait` methods).
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "fn" {
			continue
		}
		// Skip `pub fn`, `pub(crate) fn`, `pub(super) fn`, `extern fn`.
		if isPrecededByKeywordsOnLine(tokens, i, "pub", "extern") {
			continue
		}
		if i+2 >= len(tokens) || tokens[i+1].kind != tokIdent {
			continue
		}
		after := tokens[i+2].text
		if after != "(" && after != "<" {
			continue
		}
		name := tokens[i+1].text
		if isExcludedHelperName(name, langRust) {
			continue
		}
		if hasPrecedingDirective(lines, int(tok.line), "#[no_mangle]", "#[test]", "#[export_name") {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractModifierPrivateHelpers(relPath string, lang langID, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent || (tok.text != "private" && !(lang == langSwift && tok.text == "fileprivate")) {
			continue
		}
		// Scan forward within a tight bounded window for `name(` followed by matching `)` and `{`.
		limit := min(i+24, n)
		angleDepth := 0
		foundParen := -1
		for k := i + 1; k < limit; k++ {
			t := tokens[k].text
			if t == ";" || t == "{" || t == "}" || t == "=" {
				break
			}
			if t == "<" {
				angleDepth++
				continue
			}
			if t == ">" && angleDepth > 0 {
				angleDepth--
				continue
			}
			if angleDepth == 0 && t == "(" {
				foundParen = k
				break
			}
		}
		if foundParen <= i+1 {
			continue
		}
		nameTok := tokens[foundParen-1]
		if nameTok.kind != tokIdent || nonFuncHeaderKeywords[nameTok.text] {
			continue
		}
		// Skip Swift/Kotlin/PHP keyword if mistakenly matched.
		if nameTok.text == "func" || nameTok.text == "fun" || nameTok.text == "function" || nameTok.text == "class" || nameTok.text == "struct" {
			continue
		}
		// Verify a `{` follows the matching `)` before `;` / `}` / `=` / `=>` / another declaration.
		closeParen := findMatchingParen(tokens, foundParen, min(foundParen+64, n))
		if closeParen < 0 {
			continue
		}
		hasBody := false
		locParen := 0
	modBodyScan:
		for k := closeParen + 1; k < min(closeParen+16, n); k++ {
			t := tokens[k].text
			if t == "(" {
				locParen++
				continue
			}
			if t == ")" {
				if locParen == 0 {
					break
				}
				locParen--
				continue
			}
			if locParen != 0 {
				continue
			}
			if t == "{" {
				hasBody = true
				break
			}
			if t == ";" || t == "}" || t == "=" || t == "=>" {
				break
			}
			if tokens[k].kind == tokIdent {
				switch t {
				case "private", "public", "protected", "internal", "fileprivate",
					"class", "struct", "interface", "enum", "record",
					"fun", "func", "function", "protocol", "actor", "extension":
					break modBodyScan
				case "object":
					if lang != langPHP {
						break modBodyScan
					}
				}
			}
		}
		if !hasBody {
			continue
		}
		name := nameTok.text
		if isExcludedHelperName(name, lang) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractCCppPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "static" {
			continue
		}
		if isPrecededByKeywordsOnLine(tokens, i, "extern", "typedef") {
			continue
		}
		limit := min(i+24, n)
		angleDepth := 0
		foundParen := -1
		for k := i + 1; k < limit; k++ {
			t := tokens[k].text
			if t == ";" || t == "{" || t == "}" || t == "=" {
				break
			}
			if t == "<" {
				angleDepth++
				continue
			}
			if t == ">" && angleDepth > 0 {
				angleDepth--
				continue
			}
			if angleDepth == 0 && t == "(" {
				foundParen = k
				break
			}
		}
		if foundParen <= i+1 {
			continue
		}
		nameTok := tokens[foundParen-1]
		if nameTok.kind != tokIdent || nonFuncHeaderKeywords[nameTok.text] {
			continue
		}
		switch nameTok.text {
		case "static", "inline", "const", "constexpr", "extern", "struct", "enum", "union", "class":
			continue
		}
		closeParen := findMatchingParen(tokens, foundParen, min(foundParen+64, n))
		if closeParen < 0 {
			continue
		}
		hasBody := false
		locParen := 0
		for k := closeParen + 1; k < min(closeParen+16, n); k++ {
			t := tokens[k].text
			if t == "(" {
				locParen++
				continue
			}
			if t == ")" {
				if locParen == 0 {
					break
				}
				locParen--
				continue
			}
			if locParen != 0 {
				continue
			}
			if t == "{" {
				hasBody = true
				break
			}
			if t == ";" || t == "}" || t == "=" {
				break
			}
		}
		if !hasBody {
			continue
		}
		name := nameTok.text
		if isExcludedHelperName(name, langCCpp) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractZigPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "fn" {
			continue
		}
		if isPrecededByKeywordsOnLine(tokens, i, "pub", "export", "extern") {
			continue
		}
		if i+2 >= n || tokens[i+1].kind != tokIdent || tokens[i+2].text != "(" {
			continue
		}
		name := tokens[i+1].text
		if isExcludedHelperName(name, langZig) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractDartPrivateHelpers(relPath string, tokens []token, lines []string) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent || !strings.HasPrefix(tok.text, "_") || len(tok.text) < 2 {
			continue
		}
		// Require lowercase after `_` so private classes/constructors (`_MyWidget`) are skipped.
		if tok.text[1] < 'a' || tok.text[1] > 'z' {
			continue
		}
		if i > 0 {
			prev := tokens[i-1].text
			if prev == "." || prev == "?." || prev == "new" || prev == "const" || prev == "return" || prev == "await" {
				continue
			}
		}
		// Locate `(` immediately after name (or after generic `<...>`).
		openParen := i + 1
		if openParen < n && tokens[openParen].text == "<" {
			depth := 1
			openParen++
			limit := min(openParen+16, n)
			for openParen < limit && depth > 0 {
				if tokens[openParen].text == "<" {
					depth++
				} else if tokens[openParen].text == ">" {
					depth--
				}
				openParen++
			}
			if depth != 0 {
				continue
			}
		}
		if openParen >= n || tokens[openParen].text != "(" {
			continue
		}
		closeParen := findMatchingParen(tokens, openParen, min(openParen+64, n))
		if closeParen < 0 {
			continue
		}
		// Verify definition body (`{`, `=>`, `async {`, `async* {`, `sync* {`, `async =>`).
		hasBody := false
		k := closeParen + 1
		if k < n && (tokens[k].text == "async" || tokens[k].text == "sync") {
			k++
			if k < n && tokens[k].text == "*" {
				k++
			}
		}
		if k < n && (tokens[k].text == "{" || tokens[k].text == "=>") {
			hasBody = true
		}
		if !hasBody {
			continue
		}
		name := tok.text
		if isExcludedHelperName(name, langDart) {
			continue
		}
		if hasPrecedingDirective(lines, int(tok.line), "@override") {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractScalaPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent || tok.text != "private" {
			continue
		}
		k := i + 1
		// Skip optional qualifier `private[this]` / `private[pkg]`.
		if k < n && tokens[k].text == "[" {
			k++
			for k < min(i+8, n) && tokens[k].text != "]" {
				k++
			}
			if k < n && tokens[k].text == "]" {
				k++
			}
		}
		limit := min(k+8, n)
		defIdx := -1
		for ; k < limit; k++ {
			t := tokens[k].text
			if t == "def" {
				defIdx = k
				break
			}
			if t == "{" || t == "}" || t == ";" || t == "=" ||
				t == "class" || t == "object" || t == "trait" || t == "val" || t == "var" || t == "type" {
				break
			}
		}
		if defIdx < 0 || defIdx+1 >= n || tokens[defIdx+1].kind != tokIdent {
			continue
		}
		name := tokens[defIdx+1].text
		if isExcludedHelperName(name, langScala) {
			continue
		}
		if defIdx+2 >= n {
			continue
		}
		after := tokens[defIdx+2].text
		if after != "(" && after != "[" && after != ":" && after != "=" && after != "{" {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func extractGleamPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || tok.text != "fn" {
			continue
		}
		if isPrecededByKeywordsOnLine(tokens, i, "pub") {
			continue
		}
		if i+2 >= n || tokens[i+1].kind != tokIdent || tokens[i+2].text != "(" {
			continue
		}
		name := tokens[i+1].text
		if isExcludedHelperName(name, langGleam) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tok.line),
		})
	}
	return out
}

func isRubyEndlessDef(tokens []token, defIdx int) bool {
	n := len(tokens)
	if defIdx+1 >= n {
		return false
	}
	defLine := tokens[defIdx].line
	p := defIdx + 1
	if tokens[p].line != defLine || tokens[p].kind != tokIdent {
		return false
	}
	// Advance past optional receiver `ident.` (e.g. `def self.ping = :ok`, `def Obj.foo(x) = x`).
	if p+2 < n && tokens[p+1].line == defLine && tokens[p+1].text == "." &&
		tokens[p+2].line == defLine && tokens[p+2].kind == tokIdent {
		p += 2
	}
	// Advance past method name.
	p++
	// Optional `?` or `!` suffix (e.g. `def valid?(x) = x > 0`).
	if p < n && tokens[p].line == defLine && (tokens[p].text == "?" || tokens[p].text == "!") {
		p++
	}
	// Distinguish multi-line setter `def [self.]foo=(v)` from endless setter `def [self.]foo=(v) = expr`:
	// when `=` is immediately followed by `(` on defLine, `=` is part of the setter name.
	if p < n && tokens[p].line == defLine && tokens[p].text == "=" &&
		p+1 < n && tokens[p+1].line == defLine && tokens[p+1].text == "(" {
		cp := findMatchingParen(tokens, p+1, min(p+65, n))
		if cp < 0 || tokens[cp].line != defLine {
			return false
		}
		p = cp + 1
		return p+1 < n && tokens[p].line == defLine && tokens[p].text == "=" && tokens[p+1].line == defLine
	}
	// Skip optional `(...)` parameter list on defLine.
	if p < n && tokens[p].line == defLine && tokens[p].text == "(" {
		cp := findMatchingParen(tokens, p, min(p+64, n))
		if cp < 0 || tokens[cp].line != defLine {
			return false
		}
		p = cp + 1
	}
	return p+1 < n && tokens[p].line == defLine && tokens[p].text == "=" && tokens[p+1].line == defLine
}

func extractRubyPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	type rbScope struct {
		isClass   bool
		isPrivate bool
	}
	var out []privateHelperDef
	var stack []rbScope
	var classIndices []int
	seen := make(map[string]bool)
	n := len(tokens)

	isRubyStmtStart := func(idx int) bool {
		if idx == 0 {
			return true
		}
		prev := tokens[idx-1]
		if prev.line < tokens[idx].line {
			return true
		}
		switch prev.text {
		case ";", "then", "do", "=", "(", "else":
			return true
		}
		return false
	}

	inPrivateSection := func() bool {
		if len(classIndices) == 0 {
			return false
		}
		return stack[classIndices[len(classIndices)-1]].isPrivate
	}

	setClassPrivate := func(priv bool) {
		if len(classIndices) == 0 {
			return
		}
		stack[classIndices[len(classIndices)-1]].isPrivate = priv
	}

	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		switch tok.text {
		case "class", "module":
			classIndices = append(classIndices, len(stack))
			stack = append(stack, rbScope{isClass: true})
		case "private", "public", "protected":
			isStandalone := (i == 0 || tokens[i-1].line < tok.line) &&
				(i+1 >= n || tokens[i+1].line > tok.line || tokens[i+1].text == ";")
			if isStandalone {
				setClassPrivate(tok.text == "private")
			}
		case "def":
			inlinePrivate := isPrecededByKeywordsOnLine(tokens, i, "private")
			endless := isRubyEndlessDef(tokens, i)
			if !endless {
				stack = append(stack, rbScope{})
			}
			if !inlinePrivate && !inPrivateSection() {
				continue
			}
			if i+1 >= n || tokens[i+1].kind != tokIdent {
				continue
			}
			// Skip class methods `def self.foo`.
			if i+2 < n && tokens[i+2].text == "." {
				continue
			}
			name := tokens[i+1].text
			if isExcludedHelperName(name, langRuby) || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, privateHelperDef{
				path:   relPath,
				symbol: strings.Clone(name),
				line:   int(tok.line),
			})
		case "if", "unless", "while", "until":
			if isRubyStmtStart(i) {
				stack = append(stack, rbScope{})
			}
		case "case", "for", "begin", "do":
			stack = append(stack, rbScope{})
		case "end":
			if len(stack) > 0 {
				topIdx := len(stack) - 1
				if stack[topIdx].isClass && len(classIndices) > 0 && classIndices[len(classIndices)-1] == topIdx {
					classIndices = classIndices[:len(classIndices)-1]
				}
				stack = stack[:topIdx]
			}
		}
	}
	return out
}

func extractElixirPrivateHelpers(relPath string, tokens []token, lines []string) []privateHelperDef {
	var out []privateHelperDef
	indexBySym := make(map[string]int)
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent || tok.text != "defp" {
			continue
		}
		if i+1 >= n || tokens[i+1].kind != tokIdent {
			continue
		}
		if i+2 < n {
			after := tokens[i+2].text
			if after != "(" && after != "do" && after != "," && after != "when" {
				continue
			}
		}
		name := tokens[i+1].text
		if isExcludedHelperName(name, langElixir) {
			continue
		}
		if hasPrecedingDirective(lines, int(tok.line), "@impl") {
			continue
		}
		if idx, exists := indexBySym[name]; exists {
			if out[idx].minSelfRefs < 249 {
				out[idx].minSelfRefs++
			}
			continue
		}
		indexBySym[name] = len(out)
		out = append(out, privateHelperDef{
			path:        relPath,
			symbol:      strings.Clone(name),
			line:        int(tok.line),
			minSelfRefs: 1,
		})
	}
	return out
}

func extractLuaPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i+3 < n; i++ {
		if tokens[i].kind == tokIdent && tokens[i].text == "local" &&
			tokens[i+1].kind == tokIdent && tokens[i+1].text == "function" &&
			tokens[i+2].kind == tokIdent && tokens[i+3].text == "(" {
			name := tokens[i+2].text
			if isExcludedHelperName(name, langLua) {
				continue
			}
			out = append(out, privateHelperDef{
				path:   relPath,
				symbol: strings.Clone(name),
				line:   int(tokens[i].line),
			})
		}
	}
	return out
}

func extractPerlPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i+2 < n; i++ {
		if tokens[i].kind != tokIdent || tokens[i].text != "sub" {
			continue
		}
		if tokens[i+1].kind != tokIdent || !strings.HasPrefix(tokens[i+1].text, "_") {
			continue
		}
		// Confirm a `{` follows before `;`, `}`, or another `sub` (skip forward declarations `sub _foo;` or block-final `sub _fwd }`).
		hasBody := false
		for k := i + 2; k < min(i+32, n); k++ {
			t := tokens[k].text
			if t == "{" {
				hasBody = true
				break
			}
			if t == ";" || t == "}" || (tokens[k].kind == tokIdent && t == "sub") {
				break
			}
		}
		if !hasBody {
			continue
		}
		name := tokens[i+1].text
		if isExcludedHelperName(name, langPerl) {
			continue
		}
		out = append(out, privateHelperDef{
			path:   relPath,
			symbol: strings.Clone(name),
			line:   int(tokens[i].line),
		})
	}
	return out
}

func extractShellPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent {
			continue
		}
		// Form A: `function _name [()] {`
		if tok.text == "function" && i+2 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") {
			k := i + 2
			if k+1 < n && tokens[k].text == "(" && tokens[k+1].text == ")" {
				k += 2
			}
			if k < n && tokens[k].text == "{" {
				name := tokens[i+1].text
				if !isExcludedHelperName(name, langShell) {
					out = append(out, privateHelperDef{
						path:   relPath,
						symbol: strings.Clone(name),
						line:   int(tok.line),
					})
				}
			}
			continue
		}
		// Form B: `_name() {`
		if strings.HasPrefix(tok.text, "_") && i+3 < n &&
			tokens[i+1].text == "(" && tokens[i+2].text == ")" && tokens[i+3].text == "{" {
			if isPrecededByKeywordsOnLine(tokens, i, "function") {
				continue
			}
			name := tok.text
			if !isExcludedHelperName(name, langShell) {
				out = append(out, privateHelperDef{
					path:   relPath,
					symbol: strings.Clone(name),
					line:   int(tok.line),
				})
			}
		}
	}
	return out
}

func extractPowerShellPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || !isPowerShellFuncKeywordAt(tokens, i) {
			continue
		}
		nameIdx := -1
		// Form A: `function script:Name [($a)] {`
		if i+3 < n && tokens[i+1].kind == tokIdent && equalFoldASCII(tokens[i+1].text, "script") &&
			tokens[i+2].text == ":" && tokens[i+3].kind == tokIdent {
			nameIdx = i + 3
		} else if i+1 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") {
			// Form B: `function _Name [($a)] {`
			nameIdx = i + 1
		}
		if nameIdx < 0 {
			continue
		}
		// Require a `{` body following the name (after optional `(...)` params).
		afterName := nameIdx + 1
		if afterName < n && tokens[afterName].text == "(" {
			cp := findMatchingParen(tokens, afterName, min(afterName+64, n))
			if cp < 0 {
				continue
			}
			afterName = cp + 1
		}
		if afterName >= n || tokens[afterName].text != "{" {
			continue
		}
		name := tokens[nameIdx].text
		if !isExcludedHelperName(name, langPowerShell) {
			out = append(out, privateHelperDef{
				path:     relPath,
				symbol:   strings.Clone(name),
				line:     int(tok.line),
				foldCase: true,
			})
		}
	}
	return out
}

func extractRPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || !strings.HasPrefix(tok.text, "._") {
			continue
		}
		if i+3 < n && (tokens[i+1].text == "<-" || tokens[i+1].text == "=") &&
			tokens[i+2].kind == tokIdent && tokens[i+2].text == "function" &&
			tokens[i+3].text == "(" {
			name := tok.text
			if !isExcludedHelperName(name, langR) {
				out = append(out, privateHelperDef{
					path:   relPath,
					symbol: strings.Clone(name),
					line:   int(tok.line),
				})
			}
		}
	}
	return out
}

func extractVBNetPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent || !equalFoldASCII(tok.text, "private") {
			continue
		}
		declLine := tok.line
		limit := min(i+8, n)
		isOverride := false
		kindIdx := -1
		for k := i + 1; k < limit && tokens[k].line == declLine; k++ {
			if tokens[k].kind != tokIdent {
				break
			}
			w := tokens[k].text
			if equalFoldASCII(w, "overrides") {
				isOverride = true
				continue
			}
			if equalFoldASCII(w, "sub") || equalFoldASCII(w, "function") {
				kindIdx = k
				break
			}
			if equalFoldASCIIAny(w, "shared", "async", "overloads", "readonly", "shadows", "notoverridable", "partial") {
				continue
			}
			break
		}
		if isOverride || kindIdx < 0 || kindIdx+1 >= n || tokens[kindIdx+1].kind != tokIdent {
			continue
		}
		name := tokens[kindIdx+1].text
		if isExcludedHelperName(name, langVBNet) {
			continue
		}
		out = append(out, privateHelperDef{
			path:     relPath,
			symbol:   strings.Clone(name),
			line:     int(tok.line),
			foldCase: true,
		})
	}
	return out
}

func extractRegoPrivateHelpers(relPath string, tokens []token) []privateHelperDef {
	var out []privateHelperDef
	indexBySym := make(map[string]int)
	braceDepth := 0
	n := len(tokens)
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.text == "{" {
			braceDepth++
			continue
		}
		if tok.text == "}" {
			if braceDepth > 0 {
				braceDepth--
			}
			continue
		}
		if braceDepth != 0 || tok.kind != tokIdent || !strings.HasPrefix(tok.text, "_") {
			continue
		}
		if i > 0 && tokens[i-1].line == tok.line {
			continue
		}
		if i+1 >= n {
			continue
		}
		after := tokens[i+1].text
		if after != "(" && after != "if" && after != ":=" && after != "=" && after != "contains" && after != "{" {
			continue
		}
		name := tok.text
		if isExcludedHelperName(name, langRego) {
			continue
		}
		if idx, exists := indexBySym[name]; exists {
			if out[idx].minSelfRefs < 249 {
				out[idx].minSelfRefs++
			}
			continue
		}
		indexBySym[name] = len(out)
		out = append(out, privateHelperDef{
			path:        relPath,
			symbol:      strings.Clone(name),
			line:        int(tok.line),
			minSelfRefs: 1,
		})
	}
	return out
}

func isPrecededByKeywordsOnLine(tokens []token, idx int, keywords ...string) bool {
	line := tokens[idx].line
	lower := max(0, idx-16)
	for k := idx - 1; k >= lower && tokens[k].line == line; k-- {
		if tokens[k].kind == tokPunct && (tokens[k].text == ";" || tokens[k].text == "{" || tokens[k].text == "}") {
			break
		}
		if tokens[k].kind != tokIdent {
			continue
		}
		for _, kw := range keywords {
			if tokens[k].text == kw {
				return true
			}
		}
	}
	return false
}

func hasPrecedingDirective(lines []string, declLine int, prefixes ...string) bool {
	if len(lines) == 0 || declLine <= 1 {
		return false
	}
	// Check up to 3 non-empty lines within a bounded raw lookback window above declLine.
	const maxLookbackLines = 8
	startLn := min(declLine-1, len(lines))
	minLine := max(1, startLn-maxLookbackLines+1)
	checked := 0
	for ln := startLn; ln >= minLine && checked < 3; ln-- {
		trimmed := strings.TrimSpace(lines[ln-1])
		if trimmed == "" {
			continue
		}
		checked++
		for _, pfx := range prefixes {
			if strings.HasPrefix(trimmed, pfx) {
				return true
			}
		}
	}
	return false
}

func sortAndCapUnusedHelpers(candidates []UnusedHelperCandidate) []UnusedHelperCandidate {
	if len(candidates) == 0 {
		return []UnusedHelperCandidate{}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Path != candidates[j].Path {
			return candidates[i].Path < candidates[j].Path
		}
		if candidates[i].Line != candidates[j].Line {
			return candidates[i].Line < candidates[j].Line
		}
		return candidates[i].Symbol < candidates[j].Symbol
	})
	if len(candidates) > maxFindingsPerDetector {
		candidates = slices.Clone(candidates[:maxFindingsPerDetector])
	}
	return candidates
}
