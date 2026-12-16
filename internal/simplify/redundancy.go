package simplify

import (
	"fmt"
	"sort"
	"strings"
)

func scanRedundancyPatterns(
	relPath string,
	spec langSpec,
	tokens []token,
	lines []string,
	strippedIndentLines []string,
) []RedundancyPattern {
	var patterns []RedundancyPattern
	switch spec.family {
	case familyBrace:
		braceMatch, parenMatch := buildMatchingDelimMaps(tokens)
		patterns = append(patterns, scanBraceIfRedundancies(relPath, tokens, lines, braceMatch)...)
		patterns = append(patterns, scanBracePassthroughWrappers(relPath, spec.id, tokens, lines, braceMatch, parenMatch)...)
	case familyIndent:
		patterns = append(patterns, scanIndentIfRedundancies(relPath, spec.id, lines, strippedIndentLines)...)
		if spec.id == langPython {
			patterns = append(patterns, scanPythonPassthroughWrappers(relPath, lines, strippedIndentLines)...)
		}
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
		patterns = patterns[:maxFindingsPerDetector]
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

func matchLiteralBoolReturn(toks []token) (string, bool) {
	body := trimTrailingSemicolons(toks)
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

func scanBraceIfRedundancies(relPath string, tokens []token, lines []string, braceMatch []int) []RedundancyPattern {
	if len(tokens) == 0 {
		return nil
	}
	var out []RedundancyPattern
	n := len(tokens)

	for i := 0; i < n; i++ {
		if tokens[i].kind != tokIdent || tokens[i].text != "if" {
			continue
		}
		// Exclude `else if` chains (matching Python's `elif` exclusion).
		if i > 0 && tokens[i-1].kind == tokIdent && tokens[i-1].text == "else" {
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

		// 1. Check `if <cond> { return true } else { return false }` or `if <cond> { return true } return false`
		if boolVal, ok := matchLiteralBoolReturn(body1); ok {
			opp := oppositeBool(boolVal)
			// Form A: `else { return <opp> }`
			if close1+2 < n && tokens[close1+1].kind == tokIdent && tokens[close1+1].text == "else" &&
				tokens[close1+2].kind == tokPunct && tokens[close1+2].text == "{" {
				open2 := close1 + 2
				close2 := braceMatch[open2]
				if close2 > open2 {
					if boolVal2, ok2 := matchLiteralBoolReturn(tokens[open2+1 : close2]); ok2 && boolVal2 == opp {
						startLine := int(tokens[i].line)
						endLine := int(tokens[close2].line)
						out = append(out, RedundancyPattern{
							RuleID:    RuleRedundantBoolReturn,
							Path:      relPath,
							StartLine: startLine,
							EndLine:   endLine,
							Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } else { return %s }`): return the condition directly", boolVal, opp),
							Snippet:   extractRedactedSnippet(lines, startLine, min(startLine+2, endLine)),
						})
						i = close2
						continue
					}
				}
			}
			// Form B: `if <cond> { return <boolVal> } return <opp>` (not followed by `else`)
			if close1+2 < n && tokens[close1+1].kind == tokIdent && tokens[close1+1].text == "return" &&
				tokens[close1+2].kind == tokIdent && tokens[close1+2].text == opp {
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
						Snippet:   extractRedactedSnippet(lines, startLine, min(startLine+2, endLine)),
					})
					i = close1 + 2
					continue
				}
			}
		}

		// 2. Check `if <cond> { <bodyA> } else { <bodyA> }` (strictly `else {`, never `else if`)
		if close1+2 < n && tokens[close1+1].kind == tokIdent && tokens[close1+1].text == "else" &&
			tokens[close1+2].kind == tokPunct && tokens[close1+2].text == "{" {
			open2 := close1 + 2
			close2 := braceMatch[open2]
			if close2 > open2 && len(body1) <= 256 && tokensEqualExact(body1, tokens[open2+1:close2]) {
				startLine := int(tokens[i].line)
				endLine := int(tokens[close2].line)
				out = append(out, RedundancyPattern{
					RuleID:    RuleIdenticalIfElseBranch,
					Path:      relPath,
					StartLine: startLine,
					EndLine:   endLine,
					Summary:   "Identical if/else branches: both branches execute identical logic",
					Snippet:   extractRedactedSnippet(lines, startLine, min(startLine+2, endLine)),
				})
				i = close2
				continue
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

func scanIndentIfRedundancies(relPath string, lang langID, rawLines, strippedLines []string) []RedundancyPattern {
	type codeLine struct {
		lineNum int
		indent  int
		trimmed string
	}
	code := make([]codeLine, 0, len(strippedLines))
	for idx, s := range strippedLines {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		code = append(code, codeLine{lineNum: idx + 1, indent: leadingIndentWidth(s), trimmed: t})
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
							Snippet:   extractRedactedSnippet(rawLines, cl.lineNum, min(cl.lineNum+2, body2[0].lineNum)),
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
						Snippet:   extractRedactedSnippet(rawLines, cl.lineNum, min(cl.lineNum+2, code[j].lineNum)),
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
						Snippet:   extractRedactedSnippet(rawLines, cl.lineNum, min(cl.lineNum+2, endLine)),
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

func scanBracePassthroughWrappers(relPath string, lang langID, tokens []token, lines []string, braceMatch, parenMatch []int) []RedundancyPattern {
	if len(tokens) == 0 {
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
		case langRust:
			if braceDepth == 0 && tok.kind == tokIdent && tok.text == "fn" &&
				!isPrecededByKeywordsOnLine(tokens, i, "pub", "extern") &&
				i+2 < n && tokens[i+1].kind == tokIdent && tokens[i+2].text == "(" {
				candName := tokens[i+1].text
				if !isExcludedHelperName(candName, langRust) {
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
			Snippet:   extractRedactedSnippet(lines, declLine, min(declLine+2, endLine)),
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
			// Skip destructuring, defaults, or rest params that transform arguments.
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
	case langKotlin, langSwift:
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
	case langJava, langCSharp, langPHP:
		for _, ch := range chunks {
			for _, t := range ch {
				if t.text == "=" {
					return nil, false
				}
			}
			last := ch[len(ch)-1]
			if last.kind != tokIdent {
				return nil, false
			}
			params = append(params, paramSpec{name: last.text})
		}
	default:
		return nil, false
	}

	return params, true
}

func matchPassthroughBody(lang langID, selfName string, params []paramSpec, body []token) (string, bool) {
	body = trimTrailingSemicolons(body)
	if len(body) < 3 {
		return "", false
	}
	// Reject multi-statement bodies containing `;`.
	for _, t := range body {
		if t.kind == tokPunct && t.text == ";" {
			return "", false
		}
	}

	pos := 0
	if body[0].kind == tokIdent && body[0].text == "return" {
		pos = 1
	} else if lang != langRust {
		// Require explicit `return` outside Rust tail expressions.
		return "", false
	}
	if pos >= len(body) {
		return "", false
	}

	// Parse callee: ident (`.`/`::` ident)*
	if body[pos].kind != tokIdent || nonFuncHeaderKeywords[body[pos].text] {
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
	if callee == selfName {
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
		if len(ch) != 1 || ch[0].kind != tokIdent || ch[0].text != p.name {
			return "", false
		}
	}

	return callee, true
}

func scanPythonPassthroughWrappers(relPath string, rawLines, strippedLines []string) []RedundancyPattern {
	type codeLine struct {
		lineNum int
		indent  int
		trimmed string
	}
	code := make([]codeLine, 0, len(strippedLines))
	for idx, s := range strippedLines {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		code = append(code, codeLine{lineNum: idx + 1, indent: leadingIndentWidth(s), trimmed: t})
	}

	var out []RedundancyPattern
	for i := 0; i < len(code); i++ {
		cl := code[i]
		if cl.indent != 0 || !strings.HasPrefix(cl.trimmed, "def ") {
			continue
		}
		sym, ok := parseIndentFuncDef(cl.trimmed, langPython)
		if !ok || !strings.HasPrefix(sym, "_") || isExcludedHelperName(sym, langPython) {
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

		// Parse parameters between `(` and `)`.
		openP := strings.IndexByte(cl.trimmed, '(')
		closeP := strings.LastIndexByte(cl.trimmed, ')')
		if openP < 0 || closeP <= openP {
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
			Snippet:   extractRedactedSnippet(rawLines, cl.lineNum, body[0].lineNum),
		})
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
