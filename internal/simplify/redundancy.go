package simplify

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

func scanRedundancyPatterns(
	relPath string,
	spec langSpec,
	tokens []token,
	strippedIndentLines []indentLine,
) []RedundancyPattern {
	if spec.id == langRego || spec.id == langCOBOL {
		return nil
	}
	var patterns []RedundancyPattern
	switch spec.family {
	case familyBrace:
		braceMatch, parenMatch := buildMatchingDelimMaps(tokens)
		if spec.id == langShell {
			patterns = append(patterns, scanShellIfRedundancies(relPath, tokens)...)
		} else {
			patterns = append(patterns, scanBraceIfRedundancies(relPath, spec.id, tokens, braceMatch)...)
		}
		patterns = append(patterns, scanBracePassthroughWrappers(relPath, spec.id, tokens, braceMatch, parenMatch)...)
	case familyIndent:
		patterns = append(patterns, scanIndentIfRedundancies(relPath, spec.id, strippedIndentLines)...)
		if spec.id == langPython || spec.id == langGDScript {
			patterns = append(patterns, scanIndentPassthroughWrappers(relPath, spec.id, strippedIndentLines)...)
		}
	case familyKeyword:
		patterns = append(patterns, scanKeywordRedundancies(relPath, spec.id, tokens)...)
	}
	return patterns
}

func sortAndCapRedundancyPatterns(patterns []RedundancyPattern) []RedundancyPattern {
	if len(patterns) == 0 {
		return []RedundancyPattern{}
	}
	sort.Slice(patterns, func(i, j int) bool {
		if patterns[i].Path != patterns[j].Path {
			return patterns[i].Path < patterns[j].Path
		}
		if patterns[i].StartLine != patterns[j].StartLine {
			return patterns[i].StartLine < patterns[j].StartLine
		}
		if patterns[i].RuleID != patterns[j].RuleID {
			return patterns[i].RuleID < patterns[j].RuleID
		}
		return patterns[i].Summary < patterns[j].Summary
	})
	if len(patterns) > maxFindingsPerDetector {
		patterns = slices.Clone(patterns[:maxFindingsPerDetector])
	}
	return patterns
}

// buildMatchingBraceMap precomputes matching `{` <-> `}` indices in strictly O(N) time.
func buildMatchingBraceMap(tokens []token) []int {
	match := make([]int, len(tokens))
	for i := range match {
		match[i] = -1
	}
	var stack []int
	for i, tok := range tokens {
		if tok.kind == tokPunct && tok.text == "{" {
			stack = append(stack, i)
		} else if tok.kind == tokPunct && tok.text == "}" && len(stack) > 0 {
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			match[open] = i
			match[i] = open
		}
	}
	return match
}

// buildMatchingDelimMaps precomputes matching `{` <-> `}` and `(` <-> `)` indices in a single O(N) pass.
func buildMatchingDelimMaps(tokens []token) ([]int, []int) {
	braceMatch := make([]int, len(tokens))
	parenMatch := make([]int, len(tokens))
	for i := range tokens {
		braceMatch[i] = -1
		parenMatch[i] = -1
	}
	var braceStack, parenStack []int
	for i, tok := range tokens {
		if tok.kind != tokPunct {
			continue
		}
		switch tok.text {
		case "{":
			braceStack = append(braceStack, i)
		case "}":
			if len(braceStack) > 0 {
				open := braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
				braceMatch[open] = i
				braceMatch[i] = open
			}
		case "(":
			parenStack = append(parenStack, i)
		case ")":
			if len(parenStack) > 0 {
				open := parenStack[len(parenStack)-1]
				parenStack = parenStack[:len(parenStack)-1]
				parenMatch[open] = i
				parenMatch[i] = open
			}
		}
	}
	return braceMatch, parenMatch
}

func trimTrailingSemicolons(toks []token) []token {
	for len(toks) > 0 && toks[len(toks)-1].kind == tokPunct && toks[len(toks)-1].text == ";" {
		toks = toks[:len(toks)-1]
	}
	return toks
}

func matchLiteralBoolReturn(lang langID, toks []token, allowNumericPerl bool) (string, bool) {
	body := trimTrailingSemicolons(toks)
	if len(body) == 0 {
		return "", false
	}
	switch lang {
	case langR:
		if len(body) == 4 && body[0].kind == tokIdent && body[0].text == "return" &&
			body[1].text == "(" && body[3].text == ")" && body[2].kind == tokIdent &&
			(body[2].text == "TRUE" || body[2].text == "FALSE") {
			return body[2].text, true
		}
		if len(body) == 1 && body[0].kind == tokIdent && (body[0].text == "TRUE" || body[0].text == "FALSE") {
			return body[0].text, true
		}
		return "", false
	case langPowerShell:
		if len(body) == 2 && body[0].kind == tokIdent && strings.EqualFold(body[0].text, "return") && body[1].kind == tokIdent {
			if strings.EqualFold(body[1].text, "$true") {
				return "$true", true
			}
			if strings.EqualFold(body[1].text, "$false") {
				return "$false", true
			}
		}
		return "", false
	case langPerl:
		if len(body) == 2 && body[0].kind == tokIdent && body[0].text == "return" {
			if body[1].kind == tokIdent && (body[1].text == "true" || body[1].text == "false") {
				return body[1].text, true
			}
			if allowNumericPerl && body[1].kind == tokNumber && (body[1].text == "1" || body[1].text == "0") {
				return body[1].text, true
			}
		}
		return "", false
	case langRust, langScala, langGleam:
		if len(body) == 1 && body[0].kind == tokIdent && (body[0].text == "true" || body[0].text == "false") {
			return body[0].text, true
		}
	case langVBNet:
		if len(body) == 2 && body[0].kind == tokIdent && strings.EqualFold(body[0].text, "return") && body[1].kind == tokIdent {
			if strings.EqualFold(body[1].text, "true") {
				return "True", true
			}
			if strings.EqualFold(body[1].text, "false") {
				return "False", true
			}
		}
		return "", false
	case langRuby:
		if len(body) == 1 && body[0].kind == tokIdent && (body[0].text == "true" || body[0].text == "false") {
			return body[0].text, true
		}
	case langElixir:
		if len(body) == 1 && body[0].kind == tokIdent && (body[0].text == "true" || body[0].text == "false") {
			return body[0].text, true
		}
		return "", false
	}
	if len(body) != 2 || body[0].kind != tokIdent || body[0].text != "return" {
		return "", false
	}
	if body[1].kind == tokIdent && (body[1].text == "true" || body[1].text == "false") {
		return body[1].text, true
	}
	return "", false
}

func oppositeBool(b string) string {
	switch b {
	case "true":
		return "false"
	case "false":
		return "true"
	case "True":
		return "False"
	case "False":
		return "True"
	case "TRUE":
		return "FALSE"
	case "FALSE":
		return "TRUE"
	case "$true":
		return "$false"
	case "$false":
		return "$true"
	case "1":
		return "0"
	case "0":
		return "1"
	default:
		return ""
	}
}

func tokensEqualExact(a, b []token) bool {
	a = trimTrailingSemicolons(a)
	b = trimTrailingSemicolons(b)
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].kind != b[i].kind || a[i].text != b[i].text {
			return false
		}
	}
	return true
}

func tokensEqualFold(a, b []token) bool {
	a = trimTrailingSemicolons(a)
	b = trimTrailingSemicolons(b)
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].kind != b[i].kind {
			return false
		}
		if a[i].kind == tokIdent {
			if !strings.EqualFold(a[i].text, b[i].text) {
				return false
			}
		} else if a[i].text != b[i].text {
			return false
		}
	}
	return true
}

func scanBraceIfRedundancies(relPath string, lang langID, tokens []token, braceMatch []int) []RedundancyPattern {
	if len(tokens) == 0 {
		return nil
	}
	var out []RedundancyPattern
	n := len(tokens)
	fold := lang == langPowerShell
	isKW := func(tok token, kw string) bool {
		if tok.kind != tokIdent {
			return false
		}
		if fold {
			return strings.EqualFold(tok.text, kw)
		}
		return tok.text == kw
	}

	for i := 0; i < n; i++ {
		if !isKW(tokens[i], "if") {
			continue
		}
		// Exclude `else if` chains (matching Python's `elif` exclusion).
		if i > 0 && isKW(tokens[i-1], "else") {
			continue
		}
		// Find the `{` opening this `if`'s body (skipping parens/brackets and inline struct literals in Go conditions).
		open1 := findIfBodyOpenBrace(tokens, i+1, braceMatch)
		if open1 < 0 {
			continue
		}
		close1 := braceMatch[open1]
		if close1 <= open1 {
			continue
		}
		body1 := tokens[open1+1 : close1]

		hasElseBrace := close1+2 < n && isKW(tokens[close1+1], "else") &&
			tokens[close1+2].kind == tokPunct && tokens[close1+2].text == "{"

		// 1. Check `if <cond> { return true } else { return false }` or `if <cond> { return true } return false`
		if boolVal, ok := matchLiteralBoolReturn(lang, body1, hasElseBrace); ok {
			opp := oppositeBool(boolVal)
			// Form A: `else { return <opp> }`
			if hasElseBrace {
				open2 := close1 + 2
				close2 := braceMatch[open2]
				if close2 > open2 {
					if boolVal2, ok2 := matchLiteralBoolReturn(lang, tokens[open2+1:close2], true); ok2 && boolVal2 == opp {
						startLine := int(tokens[i].line)
						endLine := int(tokens[close2].line)
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: startLine,
							EndLine:   endLine,
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } else { return %s }`): return the condition directly", boolVal, opp),
						})
						i = close2
						continue
					}
				}
			}
			// Form B: `if <cond> { return <boolVal> } return <opp>` (not followed by `else`)
			if lang == langR {
				// R Form B: `if (cond) { return(TRUE) } return(FALSE)`
				if close1+4 < n && tokens[close1+1].kind == tokIdent && tokens[close1+1].text == "return" &&
					tokens[close1+2].text == "(" && tokens[close1+3].kind == tokIdent && tokens[close1+3].text == opp &&
					tokens[close1+4].text == ")" {
					afterOpp := close1 + 5
					endsCleanly := afterOpp >= n ||
						tokens[afterOpp].text == ";" ||
						tokens[afterOpp].text == "}" ||
						tokens[afterOpp].line > tokens[close1+4].line
					if endsCleanly {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tokens[i].line),
							EndLine:   int(tokens[close1+4].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return(%s) } return(%s)`): return the condition directly", boolVal, opp),
						})
						i = close1 + 4
						continue
					}
				}
			} else if boolVal != "1" && boolVal != "0" &&
				close1+2 < n && isKW(tokens[close1+1], "return") && isKW(tokens[close1+2], opp) {
				// Ensure the `return <opp>` statement ends immediately (next token is `;`, `}`, or on a newer line).
				afterOpp := close1 + 3
				endsCleanly := afterOpp >= n ||
					tokens[afterOpp].text == ";" ||
					tokens[afterOpp].text == "}" ||
					tokens[afterOpp].line > tokens[close1+2].line
				if endsCleanly {
					startLine := int(tokens[i].line)
					endLine := int(tokens[close1+2].line)
					out = append(out, RedundancyPattern{
						RuleID:    RuleRedundantBoolReturn,
						Path:      relPath,
						StartLine: startLine,
						EndLine:   endLine,
						Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } return %s`): return the condition directly", boolVal, opp),
					})
					i = close1 + 2
					continue
				}
			}
		}

		// 2. Check `if <cond> { <bodyA> } else { <bodyA> }` (strictly `else {`, never `else if`)
		if hasElseBrace {
			open2 := close1 + 2
			close2 := braceMatch[open2]
			if close2 > open2 && len(body1) <= 256 {
				same := false
				if fold {
					same = tokensEqualFold(body1, tokens[open2+1:close2])
				} else {
					same = tokensEqualExact(body1, tokens[open2+1:close2])
				}
				if same {
					startLine := int(tokens[i].line)
					endLine := int(tokens[close2].line)
					out = append(out, RedundancyPattern{
						RuleID:    RuleIdenticalIfElseBranch,
						Path:      relPath,
						StartLine: startLine,
						EndLine:   endLine,
						Summary:   "Identical if/else branches: both branches execute identical logic",
					})
					i = close2
					continue
				}
			}
		}
	}

	return out
}

func scanShellIfRedundancies(relPath string, tokens []token) []RedundancyPattern {
	if len(tokens) == 0 {
		return nil
	}
	type shIf struct {
		ifIdx   int
		thenIdx int
		elseIdx int
		hasElif bool
	}
	var stack []shIf
	var out []RedundancyPattern

	matchShellReturnCode := func(toks []token) (string, bool) {
		body := trimTrailingSemicolons(toks)
		if len(body) == 2 && body[0].kind == tokIdent && body[0].text == "return" &&
			body[1].kind == tokNumber && (body[1].text == "0" || body[1].text == "1") {
			return body[1].text, true
		}
		return "", false
	}

	for i, tok := range tokens {
		if tok.kind != tokIdent || !isShellStmtStart(tokens, i) {
			continue
		}
		switch tok.text {
		case "if":
			stack = append(stack, shIf{ifIdx: i, thenIdx: -1, elseIdx: -1})
		case "then":
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.thenIdx < 0 && !top.hasElif {
					top.thenIdx = i
				}
			}
		case "elif":
			if len(stack) > 0 {
				stack[len(stack)-1].hasElif = true
			}
		case "else":
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.elseIdx < 0 {
					top.elseIdx = i
				}
			}
		case "fi":
			if len(stack) == 0 {
				continue
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.hasElif || top.thenIdx <= top.ifIdx || top.elseIdx <= top.thenIdx {
				continue
			}
			body1 := trimTrailingSemicolons(tokens[top.thenIdx+1 : top.elseIdx])
			body2 := trimTrailingSemicolons(tokens[top.elseIdx+1 : i])
			if len(body1) == 0 || len(body2) == 0 {
				continue
			}
			if c1, ok1 := matchShellReturnCode(body1); ok1 {
				if c2, ok2 := matchShellReturnCode(body2); ok2 && c2 == oppositeBool(c1) {
					out = append(out, RedundancyPattern{
						RuleID:    RuleRedundantBoolReturn,
						Path:      relPath,
						StartLine: int(tokens[top.ifIdx].line),
						EndLine:   int(tok.line),
						Summary:   fmt.Sprintf("Redundant boolean return (`if ...; then return %s; else return %s; fi`): return condition status directly", c1, c2),
					})
					continue
				}
			}
			if len(body1) <= 256 && tokensEqualExact(body1, body2) {
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: int(tokens[top.ifIdx].line),
					EndLine:   int(tok.line),
					Summary:   "Identical if/else branches: both branches execute identical logic",
				})
			}
		}
	}
	return out
}

func findIfBodyOpenBrace(tokens []token, start int, braceMatch []int) int {
	parenDepth := 0
	bracketDepth := 0
	limit := min(start+128, len(tokens))
	for k := start; k < limit; k++ {
		t := tokens[k]
		switch t.text {
		case "(":
			parenDepth++
		case ")":
			if parenDepth > 0 {
				parenDepth--
			}
		case "[":
			bracketDepth++
		case "]":
			if bracketDepth > 0 {
				bracketDepth--
			}
		case "{":
			if parenDepth == 0 && bracketDepth == 0 {
				// In Go, `if x := T{}; ok {` has `{}` followed by `;` or `,` or `.` before the real body `{`.
				closeB := braceMatch[k]
				if closeB > k && closeB+1 < len(tokens) {
					next := tokens[closeB+1].text
					if next == ";" || next == "," || next == "." || next == "==" || next == "!=" || next == "&&" || next == "||" {
						k = closeB
						continue
					}
				}
				return k
			}
		case "}":
			if parenDepth == 0 && bracketDepth == 0 {
				return -1
			}
		}
	}
	return -1
}

func scanIndentIfRedundancies(relPath string, lang langID, strippedLines []indentLine) []RedundancyPattern {
	type codeLine struct {
		lineNum int
		indent  int
		trimmed string
	}
	code := make([]codeLine, 0, len(strippedLines))
	for idx, s := range strippedLines {
		if s.trimmed == "" {
			continue
		}
		code = append(code, codeLine{lineNum: idx + 1, indent: s.indent, trimmed: s.trimmed})
	}

	trueLit, falseLit := "True", "False"
	if lang == langGDScript {
		trueLit, falseLit = "true", "false"
	}

	// Precompute for every line i the first index j > i with code[j].indent <= code[i].indent
	// (or len(code) if none) in strictly O(L) time via a monotonic stack.
	blockEnd := make([]int, len(code))
	indentStack := make([]int, 0, 32)
	for idx := len(code) - 1; idx >= 0; idx-- {
		ind := code[idx].indent
		for len(indentStack) > 0 && code[indentStack[len(indentStack)-1]].indent > ind {
			indentStack = indentStack[:len(indentStack)-1]
		}
		if len(indentStack) == 0 {
			blockEnd[idx] = len(code)
		} else {
			blockEnd[idx] = indentStack[len(indentStack)-1]
		}
		indentStack = append(indentStack, idx)
	}

	var out []RedundancyPattern
	for i := 0; i < len(code); i++ {
		cl := code[i]
		if !strings.HasPrefix(cl.trimmed, "if ") || !strings.HasSuffix(cl.trimmed, ":") {
			continue
		}
		// Collect body1 lines at indent > cl.indent in O(1).
		j := blockEnd[i]
		body1 := code[i+1 : j]
		if len(body1) == 0 {
			continue
		}

		// 1. Redundant boolean return.
		if len(body1) == 1 {
			bVal := ""
			if body1[0].trimmed == "return "+trueLit {
				bVal = trueLit
			} else if body1[0].trimmed == "return "+falseLit {
				bVal = falseLit
			}
			if bVal != "" && j < len(code) && code[j].indent == cl.indent {
				opp := oppositeBool(bVal)
				if code[j].trimmed == "else:" {
					k := blockEnd[j]
					body2 := code[j+1 : k]
					if len(body2) == 1 && body2[0].trimmed == "return "+opp {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: cl.lineNum,
							EndLine:   body2[0].lineNum,
							Summary:   fmt.Sprintf("Redundant boolean return (`if ...: return %s` / `else: return %s`): return the condition directly", bVal, opp),
						})
						i = k - 1
						continue
					}
				} else if code[j].trimmed == "return "+opp {
					out = append(out, RedundancyPattern{
						RuleID:    RuleRedundantBoolReturn,
						Path:      relPath,
						StartLine: cl.lineNum,
						EndLine:   code[j].lineNum,
						Summary:   fmt.Sprintf("Redundant boolean return (`if ...: return %s` / `return %s`): return the condition directly", bVal, opp),
					})
					i = j
					continue
				}
			}
		}

		// 2. Identical if/else branches (strictly `else:`, not `elif`).
		if j < len(code) && code[j].indent == cl.indent && code[j].trimmed == "else:" {
			k := blockEnd[j]
			body2 := code[j+1 : k]
			if len(body2) == len(body1) && len(body2) > 0 && len(body1) <= 128 {
				same := true
				base1 := body1[0].indent
				base2 := body2[0].indent
				for m := range body1 {
					if (body1[m].indent-base1) != (body2[m].indent-base2) ||
						normalizeSpaces(body1[m].trimmed) != normalizeSpaces(body2[m].trimmed) {
						same = false
						break
					}
				}
				if same {
					endLine := body2[len(body2)-1].lineNum
					out = append(out, RedundancyPattern{
						RuleID:    RuleIdenticalIfElseBranch,
						Path:      relPath,
						StartLine: cl.lineNum,
						EndLine:   endLine,
						Summary:   "Identical if/else branches: both branches execute identical logic",
					})
					i = k - 1
					continue
				}
			}
		}
	}
	return out
}

func normalizeSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type paramSpec struct {
	name     string
	variadic bool
}

func scanBracePassthroughWrappers(relPath string, lang langID, tokens []token, braceMatch, parenMatch []int) []RedundancyPattern {
	if len(tokens) == 0 || lang == langShader {
		return nil
	}
	var out []RedundancyPattern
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

		// Dedicated Shell/Bats passthrough: `_name() { target "$@"; }` or `function _name [()] { target "$@"; }`.
		if lang == langShell && braceDepth == 0 && tok.kind == tokIdent {
			var candName string
			openBrace := -1
			if tok.text == "function" && i+2 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") {
				k := i + 2
				if k+1 < n && tokens[k].text == "(" && tokens[k+1].text == ")" {
					k += 2
				}
				if k < n && tokens[k].text == "{" {
					candName = tokens[i+1].text
					openBrace = k
				}
			} else if strings.HasPrefix(tok.text, "_") && i+3 < n &&
				tokens[i+1].text == "(" && tokens[i+2].text == ")" && tokens[i+3].text == "{" &&
				!isPrecededByKeywordsOnLine(tokens, i, "function") {
				candName = tok.text
				openBrace = i + 3
			}
			if openBrace >= 0 && !isExcludedHelperName(candName, langShell) {
				closeBrace := braceMatch[openBrace]
				if closeBrace > openBrace+1 && closeBrace-openBrace <= 64 {
					body := trimTrailingSemicolons(tokens[openBrace+1 : closeBrace])
					if len(body) == 2 && body[0].kind == tokIdent &&
						!nonFuncHeaderKeywords[body[0].text] && body[0].text != candName &&
						body[1].kind == tokString && body[1].text == `"$@"` {
						out = append(out, RedundancyPattern{
							RuleID:    RuleEmptyPassthroughWrapper,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[closeBrace].line),
							Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", candName, body[0].text),
						})
					}
				}
			}
			continue
		}

		// Dedicated Perl `@_` unpacking passthrough: `sub _name { my ($a, $b) = @_; return callee($a, $b); }`.
		if lang == langPerl && braceDepth == 0 && tok.kind == tokIdent && tok.text == "sub" &&
			i+2 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") &&
			tokens[i+2].text == "{" {
			candName := tokens[i+1].text
			openBrace := i + 2
			closeBrace := braceMatch[openBrace]
			if !isExcludedHelperName(candName, langPerl) && closeBrace > openBrace+1 && closeBrace-openBrace <= 256 {
				body := tokens[openBrace+1 : closeBrace]
				if len(body) >= 10 && body[0].kind == tokIdent && body[0].text == "my" && body[1].text == "(" {
					cp := findMatchingParen(body, 1, len(body))
					if cp > 1 && cp+4 < len(body) && body[cp+1].text == "=" && body[cp+2].text == "@" &&
						body[cp+3].text == "_" && body[cp+4].text == ";" {
						if params, ok := extractBraceParamNames(langPerl, body[2:cp]); ok {
							if callee, ok2 := matchPassthroughBody(langPerl, candName, params, body[cp+5:]); ok2 {
								out = append(out, RedundancyPattern{
									RuleID:    RuleEmptyPassthroughWrapper,
									Path:      relPath,
									StartLine: int(tok.line),
									EndLine:   int(tokens[closeBrace].line),
									Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", candName, callee),
								})
							}
						}
					}
				}
			}
			continue
		}

		var (
			name       string
			openParen  int
			closeParen int
			declLine   int
			matched    bool
		)

		switch lang {
		case langGo:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "func" && i+2 < n && tokens[i+1].kind == tokIdent {
				candName := tokens[i+1].text
				if candName[0] >= 'a' && candName[0] <= 'z' && !isExcludedHelperName(candName, langGo) && tokens[i+2].text == "(" {
					cp := parenMatch[i+2]
					if cp > i+2 {
						name, openParen, closeParen, declLine, matched = candName, i+2, cp, int(tok.line), true
					}
				}
			}
		case langJSTS:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "function" &&
				!isPrecededByKeywordsOnLine(tokens, i, "export", "default") &&
				i+2 < n && tokens[i+1].kind == tokIdent && tokens[i+2].text == "(" {
				candName := tokens[i+1].text
				if !isExcludedHelperName(candName, langJSTS) {
					cp := parenMatch[i+2]
					if cp > i+2 {
						name, openParen, closeParen, declLine, matched = candName, i+2, cp, int(tok.line), true
					}
				}
			}
		case langRust, langZig, langGleam:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "fn" &&
				!isPrecededByKeywordsOnLine(tokens, i, "pub", "export", "extern") &&
				i+2 < n && tokens[i+1].kind == tokIdent && tokens[i+2].text == "(" {
				candName := tokens[i+1].text
				if !isExcludedHelperName(candName, lang) {
					cp := parenMatch[i+2]
					if cp > i+2 {
						name, openParen, closeParen, declLine, matched = candName, i+2, cp, int(tok.line), true
					}
				}
			}
		case langJava, langCSharp, langKotlin, langSwift, langPHP:
			if tok.kind == tokIdent && (tok.text == "private" || (lang == langSwift && tok.text == "fileprivate")) {
				limit := min(i+24, n)
				angleDepth := 0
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
					if angleDepth == 0 && t == "(" && k > i+1 && tokens[k-1].kind == tokIdent {
						candName := tokens[k-1].text
						if !nonFuncHeaderKeywords[candName] && !isExcludedHelperName(candName, lang) {
							cp := parenMatch[k]
							if cp > k {
								name, openParen, closeParen, declLine, matched = candName, k, cp, int(tok.line), true
							}
						}
						break
					}
				}
			}
		case langCCpp:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "static" &&
				!isPrecededByKeywordsOnLine(tokens, i, "extern", "typedef") {
				limit := min(i+24, n)
				angleDepth := 0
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
					if angleDepth == 0 && t == "(" && k > i+1 && tokens[k-1].kind == tokIdent {
						candName := tokens[k-1].text
						if !nonFuncHeaderKeywords[candName] && !isExcludedHelperName(candName, langCCpp) {
							cp := parenMatch[k]
							if cp > k {
								name, openParen, closeParen, declLine, matched = candName, k, cp, int(tok.line), true
							}
						}
						break
					}
				}
			}
		case langDart:
			if tok.kind == tokIdent && strings.HasPrefix(tok.text, "_") && len(tok.text) >= 2 &&
				tok.text[1] >= 'a' && tok.text[1] <= 'z' && !isExcludedHelperName(tok.text, langDart) &&
				i+1 < n && tokens[i+1].text == "(" {
				if i == 0 || (tokens[i-1].text != "." && tokens[i-1].text != "?." && tokens[i-1].text != "new" &&
					tokens[i-1].text != "const" && tokens[i-1].text != "return" && tokens[i-1].text != "await") {
					cp := parenMatch[i+1]
					if cp > i+1 {
						name, openParen, closeParen, declLine, matched = tok.text, i+1, cp, int(tok.line), true
					}
				}
			}
		case langScala:
			if tok.kind == tokIdent && tok.text == "private" {
				k := i + 1
				if k < n && tokens[k].text == "[" {
					k++
					for k < min(i+8, n) && tokens[k].text != "]" {
						k++
					}
					if k < n && tokens[k].text == "]" {
						k++
					}
				}
				if k+2 < n && tokens[k].text == "def" && tokens[k+1].kind == tokIdent && tokens[k+2].text == "(" {
					candName := tokens[k+1].text
					if !isExcludedHelperName(candName, langScala) {
						cp := parenMatch[k+2]
						if cp > k+2 {
							name, openParen, closeParen, declLine, matched = candName, k+2, cp, int(tok.line), true
						}
					}
				}
			}
		case langPerl:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "sub" &&
				i+2 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") &&
				tokens[i+2].text == "(" {
				candName := tokens[i+1].text
				if !isExcludedHelperName(candName, langPerl) {
					cp := parenMatch[i+2]
					if cp > i+2 {
						name, openParen, closeParen, declLine, matched = candName, i+2, cp, int(tok.line), true
					}
				}
			}
		case langPowerShell:
			if braceDepth == 0 && tok.kind == tokIdent &&
				(strings.EqualFold(tok.text, "function") || strings.EqualFold(tok.text, "filter")) {
				var candName string
				parenIdx := -1
				if i+4 < n && tokens[i+1].kind == tokIdent && strings.EqualFold(tokens[i+1].text, "script") &&
					tokens[i+2].text == ":" && tokens[i+3].kind == tokIdent && tokens[i+4].text == "(" {
					candName = tokens[i+3].text
					parenIdx = i + 4
				} else if i+2 < n && tokens[i+1].kind == tokIdent && strings.HasPrefix(tokens[i+1].text, "_") &&
					tokens[i+2].text == "(" {
					candName = tokens[i+1].text
					parenIdx = i + 2
				}
				if parenIdx >= 0 && !isExcludedHelperName(candName, langPowerShell) {
					cp := parenMatch[parenIdx]
					if cp > parenIdx {
						name, openParen, closeParen, declLine, matched = candName, parenIdx, cp, int(tok.line), true
					}
				}
			}
		case langR:
			if braceDepth == 0 && tok.kind == tokIdent && strings.HasPrefix(tok.text, "._") &&
				i+3 < n && (tokens[i+1].text == "<-" || tokens[i+1].text == "=") &&
				tokens[i+2].kind == tokIdent && tokens[i+2].text == "function" && tokens[i+3].text == "(" {
				candName := tok.text
				if !isExcludedHelperName(candName, langR) {
					cp := parenMatch[i+3]
					if cp > i+3 {
						name, openParen, closeParen, declLine, matched = candName, i+3, cp, int(tok.line), true
					}
				}
			}
		}

		if !matched {
			continue
		}

		// Locate function body `{`.
		openBrace := -1
		for k := closeParen + 1; k < min(closeParen+24, n); k++ {
			if tokens[k].text == "{" {
				openBrace = k
				break
			}
			if tokens[k].text == ";" {
				break
			}
		}
		if openBrace < 0 {
			continue
		}
		closeBrace := braceMatch[openBrace]
		if closeBrace <= openBrace+1 {
			continue
		}
		if closeParen-openParen > 128 || closeBrace-openBrace > 256 {
			continue
		}

		params, paramsOK := extractBraceParamNames(lang, tokens[openParen+1:closeParen])
		if !paramsOK {
			continue
		}
		callee, ok := matchPassthroughBody(lang, name, params, tokens[openBrace+1:closeBrace])
		if !ok {
			continue
		}
		endLine := int(tokens[closeBrace].line)
		out = append(out, RedundancyPattern{
			RuleID:    RuleEmptyPassthroughWrapper,
			Path:      relPath,
			StartLine: declLine,
			EndLine:   endLine,
			Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", name, callee),
		})
	}
	return out
}

func splitTokensByTopLevelComma(toks []token) [][]token {
	if len(toks) == 0 {
		return nil
	}
	var chunks [][]token
	start := 0
	pDepth, bDepth, aDepth := 0, 0, 0
	for i, t := range toks {
		switch t.text {
		case "(":
			pDepth++
		case ")":
			if pDepth > 0 {
				pDepth--
			}
		case "[":
			bDepth++
		case "]":
			if bDepth > 0 {
				bDepth--
			}
		case "<":
			aDepth++
		case ">":
			if aDepth > 0 {
				aDepth--
			}
		case ",":
			if pDepth == 0 && bDepth == 0 && aDepth == 0 {
				chunks = append(chunks, toks[start:i])
				start = i + 1
			}
		}
	}
	if start < len(toks) {
		chunks = append(chunks, toks[start:])
	}
	return chunks
}

func extractBraceParamNames(lang langID, paramToks []token) ([]paramSpec, bool) {
	if len(paramToks) == 0 {
		return []paramSpec{}, true
	}
	chunks := splitTokensByTopLevelComma(paramToks)
	for _, ch := range chunks {
		if len(ch) == 0 {
			return nil, false
		}
	}
	params := make([]paramSpec, 0, len(chunks))

	switch lang {
	case langGo:
		for idx, ch := range chunks {
			if len(ch) == 0 || ch[0].kind != tokIdent {
				return nil, false
			}
			// If single token and last chunk, it's an unnamed type (e.g. `func f(int)`).
			if len(ch) == 1 && idx == len(chunks)-1 {
				return nil, false
			}
			variadic := len(ch) >= 2 && ch[1].text == "..."
			params = append(params, paramSpec{name: ch[0].text, variadic: variadic})
		}
	case langJSTS:
		for _, ch := range chunks {
			if len(ch) == 0 {
				return nil, false
			}
			for _, t := range ch {
				if t.text == "=" {
					return nil, false
				}
			}
			idx := 0
			variadic := false
			if ch[idx].text == "..." {
				variadic = true
				idx++
			}
			if idx >= len(ch) || ch[idx].kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[idx].text, variadic: variadic})
		}
	case langRust:
		for _, ch := range chunks {
			if len(ch) < 3 {
				return nil, false
			}
			idx := 0
			if ch[idx].text == "mut" {
				idx++
			}
			if idx+1 >= len(ch) || ch[idx].kind != tokIdent || ch[idx].text == "self" || ch[idx+1].text != ":" {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[idx].text})
		}
	case langKotlin, langSwift, langZig, langScala:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" {
					return nil, false
				}
			}
			colon := -1
			for j, t := range ch {
				if t.text == ":" {
					colon = j
					break
				}
			}
			if colon <= 0 || ch[colon-1].kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[colon-1].text})
		}
	case langGleam:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" {
					return nil, false
				}
			}
			if len(ch) == 1 && ch[0].kind == tokIdent {
				params = append(params, paramSpec{name: ch[0].text})
				continue
			}
			colon := -1
			for j, t := range ch {
				if t.text == ":" {
					colon = j
					break
				}
			}
			if colon <= 0 || ch[colon-1].kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[colon-1].text})
		}
	case langCCpp:
		if len(chunks) == 1 && len(chunks[0]) == 1 && chunks[0][0].kind == tokIdent && chunks[0][0].text == "void" {
			return []paramSpec{}, true
		}
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" || t.text == "..." {
					return nil, false
				}
			}
			last := ch[len(ch)-1]
			if last.kind != tokIdent || len(ch) < 2 {
				return nil, false
			}
			params = append(params, paramSpec{name: last.text})
		}
	case langJava, langCSharp, langPHP, langDart:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" || t.text == "{" || t.text == "[" {
					return nil, false
				}
			}
			last := ch[len(ch)-1]
			if last.kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: last.text})
		}
	case langPerl, langR, langLua, langRuby, langElixir:
		for _, ch := range chunks {
			if len(ch) != 1 || ch[0].kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[0].text})
		}
	case langPowerShell:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" {
					return nil, false
				}
			}
			last := ch[len(ch)-1]
			if last.kind != tokIdent || !strings.HasPrefix(last.text, "$") {
				return nil, false
			}
			params = append(params, paramSpec{name: last.text})
		}
	case langVBNet:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" || (t.kind == tokIdent && (strings.EqualFold(t.text, "optional") || strings.EqualFold(t.text, "paramarray"))) {
					return nil, false
				}
			}
			idx := 0
			for idx < len(ch) && ch[idx].kind == tokIdent &&
				(strings.EqualFold(ch[idx].text, "byval") || strings.EqualFold(ch[idx].text, "byref")) {
				idx++
			}
			if idx >= len(ch) || ch[idx].kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: ch[idx].text})
		}
	default:
		return nil, false
	}

	return params, true
}

func matchPassthroughBody(lang langID, selfName string, params []paramSpec, body []token) (string, bool) {
	body = trimTrailingSemicolons(body)
	if len(body) == 0 {
		return "", false
	}
	// Reject multi-statement bodies containing `;`.
	for _, t := range body {
		if t.kind == tokPunct && t.text == ";" {
			return "", false
		}
	}

	// PowerShell allows space-separated command invocations (`[return] Callee $a $b`) as well as `Callee($a, $b)`.
	if lang == langPowerShell {
		return matchPowerShellPassthroughBody(selfName, params, body)
	}

	// R allows `return(callee(a, b))` in addition to tail expression `callee(a, b)`.
	if lang == langR && len(body) >= 5 && body[0].kind == tokIdent && body[0].text == "return" &&
		body[1].text == "(" && body[len(body)-1].text == ")" {
		if findMatchingParen(body, 1, len(body)) == len(body)-1 {
			body = body[2 : len(body)-1]
		}
	}

	if len(body) < 3 {
		return "", false
	}

	pos := 0
	fold := lang == langVBNet
	hasReturn := body[0].kind == tokIdent && ((fold && strings.EqualFold(body[0].text, "return")) || body[0].text == "return")
	if hasReturn {
		pos = 1
	} else {
		switch lang {
		case langRust, langScala, langGleam, langR, langRuby, langElixir, langVBNet:
			// Tail expressions (or VB.NET Sub calls) may omit `return`.
		default:
			return "", false
		}
	}
	if pos >= len(body) {
		return "", false
	}

	// Parse callee: ident (`.`/`::` ident)*
	if body[pos].kind != tokIdent || nonFuncHeaderKeywords[strings.ToLower(body[pos].text)] {
		return "", false
	}
	var calleeParts []string
	calleeParts = append(calleeParts, body[pos].text)
	pos++
	for pos+1 < len(body) && (body[pos].text == "." || body[pos].text == "::") && body[pos+1].kind == tokIdent {
		calleeParts = append(calleeParts, body[pos].text, body[pos+1].text)
		pos += 2
	}
	callee := strings.Join(calleeParts, "")
	if (fold && strings.EqualFold(callee, selfName)) || callee == selfName {
		return "", false // direct recursion is not a passthrough wrapper
	}

	if pos >= len(body) || body[pos].text != "(" {
		return "", false
	}
	closeIdx := findMatchingParen(body, pos, len(body))
	if closeIdx != len(body)-1 {
		return "", false // trailing tokens (e.g. `+ 1`, `, err`, `?`) -> not an empty passthrough
	}

	argToks := body[pos+1 : closeIdx]
	argChunks := splitTokensByTopLevelComma(argToks)
	if len(argChunks) != len(params) {
		return "", false
	}
	for i, p := range params {
		ch := argChunks[i]
		if p.variadic {
			if lang == langGo {
				if len(ch) != 2 || ch[0].kind != tokIdent || ch[0].text != p.name || ch[1].text != "..." {
					return "", false
				}
				continue
			}
			if lang == langJSTS {
				if len(ch) != 2 || ch[0].text != "..." || ch[1].kind != tokIdent || ch[1].text != p.name {
					return "", false
				}
				continue
			}
		}
		if len(ch) != 1 || ch[0].kind != tokIdent {
			return "", false
		}
		if fold {
			if !strings.EqualFold(ch[0].text, p.name) {
				return "", false
			}
		} else if ch[0].text != p.name {
			return "", false
		}
	}

	return callee, true
}

func matchPowerShellPassthroughBody(selfName string, params []paramSpec, body []token) (string, bool) {
	pos := 0
	if body[0].kind == tokIdent && strings.EqualFold(body[0].text, "return") {
		pos = 1
	}
	if pos >= len(body) || body[pos].kind != tokIdent || nonFuncHeaderKeywords[strings.ToLower(body[pos].text)] {
		return "", false
	}
	callee := body[pos].text
	if strings.EqualFold(callee, selfName) {
		return "", false
	}
	rest := body[pos+1:]
	// Form A: `Callee($a, $b)`
	if len(rest) >= 2 && rest[0].text == "(" && rest[len(rest)-1].text == ")" &&
		findMatchingParen(rest, 0, len(rest)) == len(rest)-1 {
		argChunks := splitTokensByTopLevelComma(rest[1 : len(rest)-1])
		if len(argChunks) != len(params) {
			return "", false
		}
		for i, p := range params {
			if len(argChunks[i]) != 1 || argChunks[i][0].kind != tokIdent || !strings.EqualFold(argChunks[i][0].text, p.name) {
				return "", false
			}
		}
		return callee, true
	}
	// Form B: `Callee $a $b` (idiomatic PowerShell positional call)
	if len(rest) != len(params) {
		return "", false
	}
	for i, p := range params {
		if rest[i].kind != tokIdent || !strings.EqualFold(rest[i].text, p.name) {
			return "", false
		}
	}
	return callee, true
}

func scanIndentPassthroughWrappers(relPath string, lang langID, strippedLines []indentLine) []RedundancyPattern {
	type codeLine struct {
		lineNum int
		indent  int
		trimmed string
	}
	code := make([]codeLine, 0, len(strippedLines))
	for idx, s := range strippedLines {
		if s.trimmed == "" {
			continue
		}
		code = append(code, codeLine{lineNum: idx + 1, indent: s.indent, trimmed: s.trimmed})
	}

	var out []RedundancyPattern
	for i := 0; i < len(code); i++ {
		cl := code[i]
		if cl.indent != 0 {
			continue
		}
		sym, ok := parseIndentFuncDef(cl.trimmed, lang)
		if !ok || !strings.HasPrefix(sym, "_") || isExcludedHelperName(sym, lang) {
			continue
		}
		// Collect body lines.
		j := i + 1
		for j < len(code) && code[j].indent > cl.indent {
			j++
		}
		body := code[i+1 : j]
		if len(body) != 1 || !strings.HasPrefix(body[0].trimmed, "return ") {
			continue
		}

		// Parse parameters between first `(` and its matching `)`.
		openP := strings.IndexByte(cl.trimmed, '(')
		if openP < 0 {
			continue
		}
		closeP := -1
		pDepth := 0
		for k := openP; k < len(cl.trimmed); k++ {
			if cl.trimmed[k] == '(' {
				pDepth++
			} else if cl.trimmed[k] == ')' {
				pDepth--
				if pDepth == 0 {
					closeP = k
					break
				}
			}
		}
		if closeP <= openP {
			continue
		}
		rawParams := strings.TrimSpace(cl.trimmed[openP+1 : closeP])
		var params []string
		paramsValid := true
		if rawParams != "" {
			for _, part := range strings.Split(rawParams, ",") {
				p := strings.TrimSpace(part)
				if p == "" || strings.ContainsAny(p, "=*") {
					paramsValid = false
					break
				}
				if colon := strings.IndexByte(p, ':'); colon >= 0 {
					p = strings.TrimSpace(p[:colon])
				}
				if !isValidIdentWord(p) {
					paramsValid = false
					break
				}
				params = append(params, p)
			}
		}
		if !paramsValid {
			continue
		}

		// Parse `return <callee>(<args>)`.
		expr := strings.TrimSpace(strings.TrimPrefix(body[0].trimmed, "return "))
		cOpen := strings.IndexByte(expr, '(')
		if cOpen <= 0 || !strings.HasSuffix(expr, ")") {
			continue
		}
		callee := strings.TrimSpace(expr[:cOpen])
		if callee == "" || callee == sym || !isValidDottedIdent(callee) {
			continue
		}
		rawArgs := strings.TrimSpace(expr[cOpen+1 : len(expr)-1])
		var args []string
		if rawArgs != "" {
			for _, a := range strings.Split(rawArgs, ",") {
				args = append(args, strings.TrimSpace(a))
			}
		}
		if len(args) != len(params) {
			continue
		}
		exact := true
		for idx := range params {
			if args[idx] != params[idx] {
				exact = false
				break
			}
		}
		if !exact {
			continue
		}
		out = append(out, RedundancyPattern{
			RuleID:    RuleEmptyPassthroughWrapper,
			Path:      relPath,
			StartLine: cl.lineNum,
			EndLine:   body[0].lineNum,
			Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", sym, callee),
		})
	}
	return out
}

func scanKeywordRedundancies(relPath string, lang langID, tokens []token) []RedundancyPattern {
	if len(tokens) == 0 {
		return nil
	}
	switch lang {
	case langLua:
		return scanLuaRedundancies(relPath, tokens)
	case langRuby:
		return scanRubyRedundancies(relPath, tokens)
	case langElixir:
		return scanElixirRedundancies(relPath, tokens)
	case langVBNet:
		return scanVBNetRedundancies(relPath, tokens)
	default:
		return nil
	}
}

func scanLuaRedundancies(relPath string, tokens []token) []RedundancyPattern {
	n := len(tokens)
	_, parenMatch := buildMatchingDelimMaps(tokens)

	type luaFrame struct {
		openIdx  int
		kind     string // "if", "func", "other", "repeat"
		elseIdx  int
		hasElseI bool
	}
	matchEnd := make([]int, n)
	matchElse := make([]int, n)
	hasElseIf := make([]bool, n)
	for i := range matchEnd {
		matchEnd[i] = -1
		matchElse[i] = -1
	}

	var stack []luaFrame
	for i, tok := range tokens {
		if tok.kind != tokIdent {
			continue
		}
		switch tok.text {
		case "if":
			stack = append(stack, luaFrame{openIdx: i, kind: "if", elseIdx: -1})
		case "function":
			stack = append(stack, luaFrame{openIdx: i, kind: "func", elseIdx: -1})
		case "for", "while":
			stack = append(stack, luaFrame{openIdx: i, kind: "other", elseIdx: -1})
		case "repeat":
			stack = append(stack, luaFrame{openIdx: i, kind: "repeat", elseIdx: -1})
		case "until":
			if len(stack) > 0 && stack[len(stack)-1].kind == "repeat" {
				stack = stack[:len(stack)-1]
			}
		case "elseif":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" {
				stack[len(stack)-1].hasElseI = true
			}
		case "else":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" && stack[len(stack)-1].elseIdx < 0 {
				stack[len(stack)-1].elseIdx = i
			}
		case "end":
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				matchEnd[top.openIdx] = i
				matchElse[top.openIdx] = top.elseIdx
				hasElseIf[top.openIdx] = top.hasElseI
			}
		}
	}

	var out []RedundancyPattern
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		// 1. `if ... then ... else ... end` & Form B.
		if tok.text == "if" && matchEnd[i] > i && !hasElseIf[i] {
			endIdx := matchEnd[i]
			elseIdx := matchElse[i]
			thenIdx := -1
			for k := i + 1; k < min(i+64, endIdx); k++ {
				if tokens[k].kind == tokIdent && tokens[k].text == "then" {
					thenIdx = k
					break
				}
			}
			if thenIdx < 0 {
				continue
			}
			body1End := endIdx
			if elseIdx > thenIdx {
				body1End = elseIdx
			}
			body1 := tokens[thenIdx+1 : body1End]
			if boolVal, ok := matchLiteralBoolReturn(langLua, body1, false); ok {
				opp := oppositeBool(boolVal)
				if elseIdx > thenIdx {
					if boolVal2, ok2 := matchLiteralBoolReturn(langLua, tokens[elseIdx+1:endIdx], false); ok2 && boolVal2 == opp {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... then return %s else return %s end`): return the condition directly", boolVal, opp),
						})
						continue
					}
				} else if endIdx+2 < n && tokens[endIdx+1].kind == tokIdent && tokens[endIdx+1].text == "return" &&
					tokens[endIdx+2].kind == tokIdent && tokens[endIdx+2].text == opp {
					after := endIdx + 3
					if after >= n || tokens[after].text == ";" || tokens[after].text == "end" || tokens[after].line > tokens[endIdx+2].line {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx+2].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... then return %s end return %s`): return the condition directly", boolVal, opp),
						})
						continue
					}
				}
			}
			if elseIdx > thenIdx && len(body1) <= 256 && tokensEqualExact(body1, tokens[elseIdx+1:endIdx]) {
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: int(tok.line),
					EndLine:   int(tokens[endIdx].line),
					Summary:   "Identical if/else branches: both branches execute identical logic",
				})
				continue
			}
		}

		// 2. `local function name(a, b) return callee(a, b) end`
		if tok.text == "local" && i+3 < n && tokens[i+1].kind == tokIdent && tokens[i+1].text == "function" &&
			tokens[i+2].kind == tokIdent && tokens[i+3].text == "(" {
			fnIdx := i + 1
			endIdx := matchEnd[fnIdx]
			cp := parenMatch[i+3]
			name := tokens[i+2].text
			if endIdx > cp && cp > i+3 && endIdx-cp <= 256 && !isExcludedHelperName(name, langLua) {
				if params, ok := extractBraceParamNames(langLua, tokens[i+4:cp]); ok {
					if callee, ok2 := matchPassthroughBody(langLua, name, params, tokens[cp+1:endIdx]); ok2 {
						out = append(out, RedundancyPattern{
							RuleID:    RuleEmptyPassthroughWrapper,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx].line),
							Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", name, callee),
						})
					}
				}
			}
		}
	}
	return out
}

func scanRubyRedundancies(relPath string, tokens []token) []RedundancyPattern {
	n := len(tokens)
	_, parenMatch := buildMatchingDelimMaps(tokens)

	type rbFrame struct {
		openIdx   int
		kind      string // "class", "if", "def", "other"
		isPrivate bool
		elseIdx   int
		hasElsif  bool
	}
	matchEnd := make([]int, n)
	matchElse := make([]int, n)
	hasElsif := make([]bool, n)
	privateDef := make([]bool, n)
	for i := range matchEnd {
		matchEnd[i] = -1
		matchElse[i] = -1
	}

	isStmtStart := func(idx int) bool {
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

	var stack []rbFrame
	inPrivateSection := func() bool {
		for s := len(stack) - 1; s >= 0; s-- {
			if stack[s].kind == "class" {
				return stack[s].isPrivate
			}
		}
		return false
	}
	setClassPrivate := func(priv bool) {
		for s := len(stack) - 1; s >= 0; s-- {
			if stack[s].kind == "class" {
				stack[s].isPrivate = priv
				return
			}
		}
	}

	for i, tok := range tokens {
		if tok.kind != tokIdent {
			continue
		}
		switch tok.text {
		case "class", "module":
			stack = append(stack, rbFrame{openIdx: i, kind: "class", elseIdx: -1})
		case "private", "public", "protected":
			isStandalone := (i == 0 || tokens[i-1].line < tok.line) &&
				(i+1 >= n || tokens[i+1].line > tok.line || tokens[i+1].text == ";")
			if isStandalone {
				setClassPrivate(tok.text == "private")
			}
		case "def":
			if !isRubyEndlessDef(tokens, i) {
				if isPrecededByKeywordsOnLine(tokens, i, "private") || inPrivateSection() {
					privateDef[i] = true
				}
				stack = append(stack, rbFrame{openIdx: i, kind: "def", elseIdx: -1})
			}
		case "if":
			if isStmtStart(i) {
				stack = append(stack, rbFrame{openIdx: i, kind: "if", elseIdx: -1})
			}
		case "unless", "while", "until":
			if isStmtStart(i) {
				stack = append(stack, rbFrame{openIdx: i, kind: "other", elseIdx: -1})
			}
		case "case", "for", "begin", "do":
			stack = append(stack, rbFrame{openIdx: i, kind: "other", elseIdx: -1})
		case "elsif":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" {
				stack[len(stack)-1].hasElsif = true
			}
		case "else":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" && stack[len(stack)-1].elseIdx < 0 {
				stack[len(stack)-1].elseIdx = i
			}
		case "end":
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				matchEnd[top.openIdx] = i
				matchElse[top.openIdx] = top.elseIdx
				hasElsif[top.openIdx] = top.hasElsif
			}
		}
	}

	var out []RedundancyPattern
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		if tok.text == "if" && matchEnd[i] > i && !hasElsif[i] {
			endIdx := matchEnd[i]
			elseIdx := matchElse[i]
			// Body1 starts after `then` on the if line or on the next line.
			body1Start := -1
			for k := i + 1; k < min(i+64, endIdx); k++ {
				if tokens[k].line > tok.line {
					body1Start = k
					break
				}
				if tokens[k].kind == tokIdent && tokens[k].text == "then" {
					body1Start = k + 1
					break
				}
			}
			if body1Start < 0 || body1Start >= endIdx {
				continue
			}
			body1End := endIdx
			if elseIdx >= body1Start {
				body1End = elseIdx
			}
			body1 := tokens[body1Start:body1End]
			if boolVal, ok := matchLiteralBoolReturn(langRuby, body1, false); ok {
				opp := oppositeBool(boolVal)
				if elseIdx >= body1Start {
					if boolVal2, ok2 := matchLiteralBoolReturn(langRuby, tokens[elseIdx+1:endIdx], false); ok2 && boolVal2 == opp {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... %s else %s end`): return the condition directly", boolVal, opp),
						})
						continue
					}
				} else if endIdx+2 < n && tokens[endIdx+1].kind == tokIdent && tokens[endIdx+1].text == "return" &&
					tokens[endIdx+2].kind == tokIdent && tokens[endIdx+2].text == opp {
					out = append(out, RedundancyPattern{
						RuleID:    RuleRedundantBoolReturn,
						Path:      relPath,
						StartLine: int(tok.line),
						EndLine:   int(tokens[endIdx+2].line),
						Summary:   fmt.Sprintf("Redundant boolean return (`if ... return %s end; return %s`): return the condition directly", boolVal, opp),
					})
					continue
				}
			}
			if elseIdx >= body1Start && len(body1) <= 256 && tokensEqualExact(body1, tokens[elseIdx+1:endIdx]) {
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: int(tok.line),
					EndLine:   int(tokens[endIdx].line),
					Summary:   "Identical if/else branches: both branches execute identical logic",
				})
				continue
			}
		}

		if tok.text == "def" && privateDef[i] && matchEnd[i] > i && i+1 < n && tokens[i+1].kind == tokIdent {
			if i+2 < n && tokens[i+2].text == "." {
				continue
			}
			name := tokens[i+1].text
			endIdx := matchEnd[i]
			if isExcludedHelperName(name, langRuby) || endIdx-i > 256 {
				continue
			}
			var params []paramSpec
			var paramsOK bool
			bodyStart := -1
			if i+2 < endIdx && tokens[i+2].text == "(" && parenMatch[i+2] > i+2 && parenMatch[i+2] < endIdx {
				cp := parenMatch[i+2]
				params, paramsOK = extractBraceParamNames(langRuby, tokens[i+3:cp])
				bodyStart = cp + 1
			} else if i+2 < endIdx && tokens[i+2].line > tok.line {
				params, paramsOK = []paramSpec{}, true
				bodyStart = i + 2
			}
			if paramsOK && bodyStart > 0 && bodyStart < endIdx {
				if callee, ok := matchPassthroughBody(langRuby, name, params, tokens[bodyStart:endIdx]); ok {
					out = append(out, RedundancyPattern{
						RuleID:    RuleEmptyPassthroughWrapper,
						Path:      relPath,
						StartLine: int(tok.line),
						EndLine:   int(tokens[endIdx].line),
						Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", name, callee),
					})
				}
			}
		}
	}
	return out
}

func scanElixirRedundancies(relPath string, tokens []token) []RedundancyPattern {
	n := len(tokens)
	_, parenMatch := buildMatchingDelimMaps(tokens)

	cachedLine := int32(-1)
	lastInlineDo := -1
	hasInlineDo := func(idx int) bool {
		line := tokens[idx].line
		if line != cachedLine {
			cachedLine = line
			lastInlineDo = -1
			for k := idx + 1; k < n && tokens[k].line == line; k++ {
				if tokens[k].text == "do" && k+1 < n && tokens[k+1].text == ":" {
					lastInlineDo = k
				}
			}
		}
		return lastInlineDo > idx
	}

	type exFrame struct {
		openIdx int
		kind    string // "if", "defp", "other"
		elseIdx int
	}
	matchEnd := make([]int, n)
	matchElse := make([]int, n)
	for i := range matchEnd {
		matchEnd[i] = -1
		matchElse[i] = -1
	}

	var stack []exFrame
	for i, tok := range tokens {
		if tok.kind != tokIdent {
			continue
		}
		switch tok.text {
		case "if":
			if !hasInlineDo(i) {
				stack = append(stack, exFrame{openIdx: i, kind: "if", elseIdx: -1})
			}
		case "defp":
			if !hasInlineDo(i) {
				stack = append(stack, exFrame{openIdx: i, kind: "defp", elseIdx: -1})
			}
		case "def", "unless", "case", "cond", "with", "try", "for", "receive":
			if !hasInlineDo(i) {
				stack = append(stack, exFrame{openIdx: i, kind: "other", elseIdx: -1})
			}
		case "defmodule", "fn":
			stack = append(stack, exFrame{openIdx: i, kind: "other", elseIdx: -1})
		case "else":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" && stack[len(stack)-1].elseIdx < 0 {
				stack[len(stack)-1].elseIdx = i
			}
		case "end":
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				matchEnd[top.openIdx] = i
				matchElse[top.openIdx] = top.elseIdx
			}
		}
	}

	var out []RedundancyPattern
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		if tok.text == "if" && matchEnd[i] > i && matchElse[i] > i {
			endIdx := matchEnd[i]
			elseIdx := matchElse[i]
			doIdx := -1
			for k := i + 1; k < min(i+64, elseIdx); k++ {
				if tokens[k].kind == tokIdent && tokens[k].text == "do" {
					doIdx = k
					break
				}
			}
			if doIdx < 0 {
				continue
			}
			body1 := tokens[doIdx+1 : elseIdx]
			body2 := tokens[elseIdx+1 : endIdx]
			if boolVal, ok := matchLiteralBoolReturn(langElixir, body1, false); ok {
				opp := oppositeBool(boolVal)
				if boolVal2, ok2 := matchLiteralBoolReturn(langElixir, body2, false); ok2 && boolVal2 == opp {
					out = append(out, RedundancyPattern{
						RuleID:    RuleRedundantBoolReturn,
						Path:      relPath,
						StartLine: int(tok.line),
						EndLine:   int(tokens[endIdx].line),
						Summary:   fmt.Sprintf("Redundant boolean return (`if ... do %s else %s end`): return the condition directly", boolVal, opp),
					})
					continue
				}
			}
			if len(body1) <= 256 && tokensEqualExact(body1, body2) {
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: int(tok.line),
					EndLine:   int(tokens[endIdx].line),
					Summary:   "Identical if/else branches: both branches execute identical logic",
				})
				continue
			}
		}

		if tok.text == "defp" && matchEnd[i] > i && i+2 < n && tokens[i+1].kind == tokIdent && tokens[i+2].text == "(" {
			name := tokens[i+1].text
			endIdx := matchEnd[i]
			cp := parenMatch[i+2]
			if isExcludedHelperName(name, langElixir) || cp <= i+2 || cp >= endIdx || endIdx-cp > 256 {
				continue
			}
			doIdx := -1
			if cp+1 < endIdx && tokens[cp+1].kind == tokIdent && tokens[cp+1].text == "do" {
				doIdx = cp + 1
			}
			if doIdx < 0 {
				continue
			}
			if params, ok := extractBraceParamNames(langElixir, tokens[i+3:cp]); ok {
				if callee, ok2 := matchPassthroughBody(langElixir, name, params, tokens[doIdx+1:endIdx]); ok2 {
					out = append(out, RedundancyPattern{
						RuleID:    RuleEmptyPassthroughWrapper,
						Path:      relPath,
						StartLine: int(tok.line),
						EndLine:   int(tokens[endIdx].line),
						Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", name, callee),
					})
				}
			}
		}
	}
	return out
}

func scanVBNetRedundancies(relPath string, tokens []token) []RedundancyPattern {
	n := len(tokens)
	_, parenMatch := buildMatchingDelimMaps(tokens)

	type vbFrame struct {
		openIdx   int
		kind      string // "if", "func", "other"
		elseIdx   int
		hasElseIf bool
	}
	matchEnd := make([]int, n)
	matchElse := make([]int, n)
	hasElseIf := make([]bool, n)
	for i := range matchEnd {
		matchEnd[i] = -1
		matchElse[i] = -1
	}

	var stack []vbFrame
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		lw := strings.ToLower(tok.text)
		if lw == "exit" || lw == "continue" {
			if i+1 < n && tokens[i+1].kind == tokIdent && tokens[i+1].line == tok.line {
				i++
			}
			continue
		}
		if lw == "end" && i+1 < n && tokens[i+1].kind == tokIdent {
			nx := strings.ToLower(tokens[i+1].text)
			switch nx {
			case "if":
				if len(stack) > 0 && stack[len(stack)-1].kind == "if" {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					matchEnd[top.openIdx] = i
					matchElse[top.openIdx] = top.elseIdx
					hasElseIf[top.openIdx] = top.hasElseIf
				}
				i++
			case "sub", "function":
				for len(stack) > 0 && stack[len(stack)-1].kind != "func" {
					stack = stack[:len(stack)-1]
				}
				if len(stack) > 0 && stack[len(stack)-1].kind == "func" {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					matchEnd[top.openIdx] = i
				}
				i++
			case "while", "select", "try", "using", "with":
				if len(stack) > 0 && stack[len(stack)-1].kind == "other" {
					stack = stack[:len(stack)-1]
				}
				i++
			}
			continue
		}
		switch lw {
		case "sub", "function":
			if i > 0 && tokens[i-1].kind == tokIdent {
				plw := strings.ToLower(tokens[i-1].text)
				if plw == "delegate" || plw == "declare" || plw == "end" || plw == "exit" {
					continue
				}
			}
			if i+1 < n && tokens[i+1].kind == tokIdent {
				stack = append(stack, vbFrame{openIdx: i, kind: "func", elseIdx: -1})
			}
		case "if":
			if !isVBNetSingleLineIf(tokens, i) {
				stack = append(stack, vbFrame{openIdx: i, kind: "if", elseIdx: -1})
			}
		case "elseif":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" {
				stack[len(stack)-1].hasElseIf = true
			}
		case "else":
			if len(stack) > 0 && stack[len(stack)-1].kind == "if" && stack[len(stack)-1].elseIdx < 0 {
				stack[len(stack)-1].elseIdx = i
			}
		case "for", "while", "do", "select", "try", "using", "with":
			stack = append(stack, vbFrame{openIdx: i, kind: "other", elseIdx: -1})
		case "next", "loop":
			if len(stack) > 0 && stack[len(stack)-1].kind == "other" {
				stack = stack[:len(stack)-1]
			}
		}
	}

	var out []RedundancyPattern
	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		lw := strings.ToLower(tok.text)

		// 1. Multi-line `If <cond> Then ... [Else ...] End If`
		if lw == "if" && matchEnd[i] > i && !hasElseIf[i] {
			endIdx := matchEnd[i]
			elseIdx := matchElse[i]
			thenIdx := -1
			for k := i + 1; k < min(i+64, endIdx); k++ {
				if tokens[k].kind == tokIdent && strings.EqualFold(tokens[k].text, "then") {
					thenIdx = k
					break
				}
			}
			if thenIdx < 0 {
				continue
			}
			body1End := endIdx
			if elseIdx > thenIdx {
				body1End = elseIdx
			}
			body1 := tokens[thenIdx+1 : body1End]
			if boolVal, ok := matchLiteralBoolReturn(langVBNet, body1, false); ok {
				opp := oppositeBool(boolVal)
				if elseIdx > thenIdx {
					if boolVal2, ok2 := matchLiteralBoolReturn(langVBNet, tokens[elseIdx+1:endIdx], false); ok2 && boolVal2 == opp {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`If ... Then Return %s Else Return %s End If`): return the condition directly", boolVal, opp),
						})
						continue
					}
				} else if endIdx+3 < n && tokens[endIdx+2].kind == tokIdent && strings.EqualFold(tokens[endIdx+2].text, "return") &&
					tokens[endIdx+3].kind == tokIdent && strings.EqualFold(tokens[endIdx+3].text, opp) {
					after := endIdx + 4
					if after >= n || tokens[after].line > tokens[endIdx+3].line {
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: int(tok.line),
							EndLine:   int(tokens[endIdx+3].line),
							Summary:   fmt.Sprintf("Redundant boolean return (`If ... Then Return %s End If / Return %s`): return the condition directly", boolVal, opp),
						})
						continue
					}
				}
			}
			if elseIdx > thenIdx && len(body1) <= 256 && tokensEqualFold(body1, tokens[elseIdx+1:endIdx]) {
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: int(tok.line),
					EndLine:   int(tokens[endIdx].line),
					Summary:   "Identical if/else branches: both branches execute identical logic",
				})
				continue
			}
		}

		// 2. `Private Function/Sub Name(...) ... [Return] Callee(...) ... End Function/Sub`
		if (lw == "function" || lw == "sub") && matchEnd[i] > i && i+2 < n && tokens[i+1].kind == tokIdent && tokens[i+2].text == "(" {
			// Verify preceded by `Private` on same line (not `Overrides`).
			hasPrivate := false
			hasOverride := false
			for k := i - 1; k >= max(0, i-6) && tokens[k].line == tok.line; k-- {
				if tokens[k].kind == tokIdent {
					if strings.EqualFold(tokens[k].text, "private") {
						hasPrivate = true
					}
					if strings.EqualFold(tokens[k].text, "overrides") {
						hasOverride = true
					}
				}
			}
			if !hasPrivate || hasOverride {
				continue
			}
			name := tokens[i+1].text
			endIdx := matchEnd[i]
			cp := parenMatch[i+2]
			if isExcludedHelperName(name, langVBNet) || cp <= i+2 || cp >= endIdx || endIdx-cp > 256 {
				continue
			}
			// Body starts on the first line after the header line.
			bodyStart := cp + 1
			for bodyStart < endIdx && tokens[bodyStart].line == tok.line {
				bodyStart++
			}
			if bodyStart >= endIdx {
				continue
			}
			// For `Function`, require explicit `Return`; for `Sub`, allow direct call.
			body := tokens[bodyStart:endIdx]
			if lw == "function" && (len(body) == 0 || body[0].kind != tokIdent || !strings.EqualFold(body[0].text, "return")) {
				continue
			}
			if params, ok := extractBraceParamNames(langVBNet, tokens[i+3:cp]); ok {
				if callee, ok2 := matchPassthroughBody(langVBNet, name, params, body); ok2 {
					out = append(out, RedundancyPattern{
						RuleID:    RuleEmptyPassthroughWrapper,
						Path:      relPath,
						StartLine: int(tok.line),
						EndLine:   int(tokens[endIdx].line),
						Summary:   fmt.Sprintf("Empty passthrough wrapper %q forwards identical arguments directly to %q", name, callee),
					})
				}
			}
		}
	}
	return out
}

func isValidIdentWord(s string) bool {
	if s == "" || !isASCIIIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isASCIIIdentPart(s[i]) {
			return false
		}
	}
	return true
}

func isValidDottedIdent(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) == 0 {
		return false
	}
	for _, p := range parts {
		if !isValidIdentWord(p) {
			return false
		}
	}
	return true
}
