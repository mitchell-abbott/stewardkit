package simplify

import (
	"sort"
	"strings"
)

type privateHelperDef struct {
	path    string
	symbol  string
	line    int
	snippet string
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
	if lang == langPython && strings.HasPrefix(name, "__") && strings.HasSuffix(name, "__") {
		return true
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
	strippedIndentLines []string,
) []privateHelperDef {
	switch spec.id {
	case langGo:
		return extractGoPrivateHelpers(relPath, tokens, lines)
	case langPython:
		return extractPythonPrivateHelpers(relPath, lines, strippedIndentLines)
	case langJSTS:
		return extractJSTSPrivateHelpers(relPath, tokens, lines)
	case langRust:
		return extractRustPrivateHelpers(relPath, tokens, lines)
	case langJava, langCSharp, langKotlin, langSwift, langPHP:
		return extractModifierPrivateHelpers(relPath, spec.id, tokens, lines)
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
			path:    relPath,
			symbol:  name,
			line:    int(tok.line),
			snippet: extractRedactedSnippet(lines, int(tok.line), int(tok.line)),
		})
	}
	return out
}

func extractPythonPrivateHelpers(relPath string, rawLines, stripped []string) []privateHelperDef {
	var out []privateHelperDef
	prevNonEmpty := ""
	for idx, sLine := range stripped {
		trimmed := strings.TrimSpace(sLine)
		if trimmed == "" {
			continue
		}
		indent := leadingIndentWidth(sLine)
		if indent == 0 {
			if sym, ok := parseIndentFuncDef(trimmed, langPython); ok {
				if strings.HasPrefix(sym, "_") &&
					!isExcludedHelperName(sym, langPython) &&
					!strings.HasPrefix(prevNonEmpty, "@") {
					lineNum := idx + 1
					out = append(out, privateHelperDef{
						path:    relPath,
						symbol:  sym,
						line:    lineNum,
						snippet: extractRedactedSnippet(rawLines, lineNum, lineNum),
					})
				}
			}
		}
		prevNonEmpty = trimmed
	}
	return out
}

func extractJSTSPrivateHelpers(relPath string, tokens []token, lines []string) []privateHelperDef {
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
			path:    relPath,
			symbol:  name,
			line:    int(tok.line),
			snippet: extractRedactedSnippet(lines, int(tok.line), int(tok.line)),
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
		if isPrecededByKeywordsOnLine(tokens, i, "pub", "extern") {
			continue
		}
		// Also skip `pub(crate) fn` / `pub(super) fn`.
		if hasRustPubBefore(tokens, i) {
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
			path:    relPath,
			symbol:  name,
			line:    int(tok.line),
			snippet: extractRedactedSnippet(lines, int(tok.line), int(tok.line)),
		})
	}
	return out
}

func hasRustPubBefore(tokens []token, fnIdx int) bool {
	line := tokens[fnIdx].line
	for k := fnIdx - 1; k >= 0 && tokens[k].line == line; k-- {
		if tokens[k].kind == tokIdent && (tokens[k].text == "pub" || tokens[k].text == "extern") {
			return true
		}
	}
	return false
}

func extractModifierPrivateHelpers(relPath string, lang langID, tokens []token, lines []string) []privateHelperDef {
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
		// Verify a `{` follows the matching `)` before `;` so it's a method definition.
		closeParen := findMatchingParen(tokens, foundParen, min(foundParen+64, n))
		if closeParen < 0 {
			continue
		}
		hasBody := false
		for k := closeParen + 1; k < min(closeParen+16, n); k++ {
			if tokens[k].text == "{" {
				hasBody = true
				break
			}
			if tokens[k].text == ";" {
				break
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
			path:    relPath,
			symbol:  name,
			line:    int(tok.line),
			snippet: extractRedactedSnippet(lines, int(tok.line), int(tok.line)),
		})
	}
	return out
}

func isPrecededByKeywordsOnLine(tokens []token, idx int, keywords ...string) bool {
	line := tokens[idx].line
	for k := idx - 1; k >= 0 && tokens[k].line == line; k-- {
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
	// Check up to 3 non-empty lines immediately preceding declLine.
	checked := 0
	for ln := declLine - 1; ln >= 1 && checked < 3; ln-- {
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
		candidates = candidates[:maxFindingsPerDetector]
	}
	return candidates
}
