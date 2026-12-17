package simplify

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

var nonFuncHeaderKeywords = map[string]bool{
	"if": true, "else": true, "elif": true, "elsif": true, "elseif": true,
	"for": true, "foreach": true, "while": true, "do": true, "loop": true,
	"switch": true, "match": true, "select": true, "case": true, "when": true,
	"try": true, "catch": true, "except": true, "finally": true, "with": true,
	"synchronized": true, "lock": true, "using": true, "return": true, "yield": true,
	"throw": true, "raise": true, "new": true, "sizeof": true, "typeof": true,
	"delete": true, "defer": true, "go": true, "class": true, "struct": true,
	"interface": true, "enum": true, "trait": true, "impl": true, "namespace": true,
	"package": true, "module": true, "unless": true, "until": true, "await": true,
}

var braceControlKeywords = map[string]bool{
	"if": true, "else": true, "elsif": true, "elseif": true,
	"for": true, "foreach": true, "while": true,
	"do": true, "switch": true, "match": true, "select": true, "try": true,
	"catch": true, "finally": true, "loop": true, "repeat": true, "with": true,
	"synchronized": true, "unless": true, "until": true, "trap": true,
}

var braceBranchTokens = map[string]bool{
	"if": true, "elsif": true, "elseif": true, "elif": true,
	"unless": true, "until": true, "for": true, "foreach": true, "while": true,
	"case": true, "catch": true, "&&": true, "||": true,
}

func isBraceBranchToken(lang langID, tokens []token, idx int) bool {
	tok := tokens[idx]
	if braceBranchTokens[tok.text] {
		return true
	}
	if tok.kind != tokIdent {
		return false
	}
	switch lang {
	case langZig, langPerl:
		return tok.text == "and" || tok.text == "or"
	case langRego:
		return tok.text == "every"
	case langPowerShell:
		if idx > 0 && tokens[idx-1].text == "-" {
			return equalFoldASCII(tok.text, "and") || equalFoldASCII(tok.text, "or")
		}
		return equalFoldASCIIAny(tok.text, "if", "elseif", "for", "foreach", "while", "switch", "catch")
	}
	return false
}

// isPowerShellFuncKeywordAt reports whether tokens[idx] is a PowerShell `function` or `filter`
// declaration keyword (not a parameter like `-Filter`, member `.Filter`, or scoped `:Filter`)
// at a statement boundary.
func isPowerShellFuncKeywordAt(tokens []token, idx int) bool {
	tok := tokens[idx]
	if tok.kind != tokIdent || !(equalFoldASCII(tok.text, "function") || equalFoldASCII(tok.text, "filter")) {
		return false
	}
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.text == "-" || prev.text == "." || prev.text == ":" {
		return false
	}
	if prev.line < tok.line {
		return true
	}
	switch prev.text {
	case ";", "{", "}":
		return true
	}
	return false
}

func isShellStmtStart(tokens []token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.line < tokens[idx].line {
		return true
	}
	switch prev.text {
	case ";", "{", "then", "do", "else", "elif", "&&", "||", "(", "|":
		return true
	}
	return false
}

var indentControlLeadKeywords = map[string]bool{
	"if": true, "elif": true, "else": true, "for": true, "while": true,
	"try": true, "except": true, "finally": true, "with": true,
	"match": true, "case": true,
}

var indentBranchTokens = map[string]bool{
	"if": true, "elif": true, "for": true, "while": true,
	"except": true, "case": true, "and": true, "or": true,
}

var keywordBranchTokens = map[string]bool{
	"if": true, "elsif": true, "elseif": true, "unless": true, "when": true,
	"for": true, "while": true, "until": true, "rescue": true,
	"&&": true, "||": true, "and": true, "or": true,
}

func formatComplexityReason(maxNesting, lineCount, branchCount int) string {
	var reasons []string
	if maxNesting >= complexityNestingThreshold {
		reasons = append(reasons, fmt.Sprintf("nesting depth %d >= %d", maxNesting, complexityNestingThreshold))
	}
	if lineCount >= complexityLineCountThreshold {
		reasons = append(reasons, fmt.Sprintf("long function %d >= %d lines", lineCount, complexityLineCountThreshold))
	}
	if branchCount >= complexityBranchCountThreshold {
		reasons = append(reasons, fmt.Sprintf("high branch count %d >= %d", branchCount, complexityBranchCountThreshold))
	}
	return strings.Join(reasons, "; ")
}

func complexityScore(h ComplexityHotspot) int {
	return h.MaxNestingDepth*20 + h.BranchCount*4 + h.LineCount
}

func sortAndCapComplexityHotspots(hotspots []ComplexityHotspot) []ComplexityHotspot {
	if len(hotspots) == 0 {
		return []ComplexityHotspot{}
	}
	sort.Slice(hotspots, func(i, j int) bool {
		si, sj := complexityScore(hotspots[i]), complexityScore(hotspots[j])
		if si != sj {
			return si > sj
		}
		if hotspots[i].Path != hotspots[j].Path {
			return hotspots[i].Path < hotspots[j].Path
		}
		if hotspots[i].StartLine != hotspots[j].StartLine {
			return hotspots[i].StartLine < hotspots[j].StartLine
		}
		return hotspots[i].Symbol < hotspots[j].Symbol
	})
	if len(hotspots) > maxFindingsPerDetector {
		hotspots = slices.Clone(hotspots[:maxFindingsPerDetector])
	}
	return hotspots
}

func scanComplexityHotspots(
	relPath string,
	spec langSpec,
	tokens []token,
	strippedIndentLines []indentLine,
) []ComplexityHotspot {
	switch spec.family {
	case familyBrace:
		return scanBraceComplexity(relPath, spec.id, tokens)
	case familyIndent:
		return scanIndentComplexity(relPath, spec.id, strippedIndentLines)
	case familyKeyword:
		return scanKeywordComplexity(relPath, spec.id, tokens)
	default:
		return nil
	}
}

func isGoControlHeaderStmt(tokens []token, stmtStart, curIdx int) bool {
	if stmtStart >= curIdx || tokens[stmtStart].kind != tokIdent {
		return false
	}
	switch tokens[stmtStart].text {
	case "if", "for", "switch":
		return true
	case "else":
		return stmtStart+1 < curIdx && tokens[stmtStart+1].kind == tokIdent && tokens[stmtStart+1].text == "if"
	}
	return false
}

func isGoControlHeaderBraceLiteral(tokens []token, stmtStart, openIdx, closeIdx, parenDepth, bracketDepth int) bool {
	if closeIdx <= openIdx || closeIdx+1 >= len(tokens) {
		return false
	}
	if parenDepth > 0 || bracketDepth > 0 {
		return true
	}
	next := tokens[closeIdx+1].text
	switch next {
	case ",", ".", "[", "{", ")", "]", "==", "!=", "&&", "||", "+", "-", "*", "/", "<", "<=", ">", ">=":
		return true
	case ";":
		// Distinguish `if x := T{}; ok {` from `if cond { body() }; nextStmt()`.
		lower := max(stmtStart+1, openIdx-128)
		for k := openIdx - 1; k >= lower; k-- {
			if tokens[k].text == ":=" || tokens[k].text == "=" || tokens[k].text == "==" || tokens[k].text == "!=" {
				semiLine := tokens[closeIdx+1].line
				limit := min(closeIdx+64, len(tokens))
				for m := closeIdx + 2; m < limit && tokens[m].line == semiLine; m++ {
					if tokens[m].text == "{" {
						return true
					}
				}
				break
			}
		}
	}
	return false
}

func scanBraceComplexity(relPath string, lang langID, tokens []token) []ComplexityHotspot {
	if len(tokens) == 0 {
		return nil
	}
	var hotspots []ComplexityHotspot
	var braceMatch []int
	if lang == langGo {
		braceMatch = buildMatchingBraceMap(tokens)
	}

	type funcFrame struct {
		symbol          string
		startLine       int
		baseBraceDepth  int
		curControlDepth int
		maxNestingDepth int
		branchCount     int
	}
	type braceFrame struct {
		isCtrl           bool
		restoreStmtStart int // >= 0 when closing `}` restores stmtStart (Go composite literal in control header)
	}

	var active *funcFrame
	var controlBraceStack []braceFrame
	braceDepth := 0
	parenDepth := 0
	bracketDepth := 0
	stmtStart := 0

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		if active != nil && isBraceBranchToken(lang, tokens, i) {
			active.branchCount++
		}

		// Shell control blocks (`if ... fi`, `for/while/until ... done`, `case ... esac`)
		// are keyword-delimited inside a `{ ... }` function body.
		if lang == langShell && active != nil && parenDepth == 0 && bracketDepth == 0 &&
			tok.kind == tokIdent && isShellStmtStart(tokens, i) {
			switch tok.text {
			case "if", "for", "while", "until", "case":
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			case "fi", "done", "esac":
				if active.curControlDepth > 0 {
					active.curControlDepth--
				}
			}
		}

		// In Go, `if`, `for`, and `switch` are reserved statement-opening keywords and
		// preceding statements do not require semicolons; anchor `stmtStart` directly on
		// the control keyword so init `;` and composite literals work after any prior
		// statement, `case ...:`, `default:`, label, or `else`.
		if lang == langGo && active != nil && parenDepth == 0 && bracketDepth == 0 &&
			tok.kind == tokIdent && (tok.text == "if" || tok.text == "for" || tok.text == "switch") {
			stmtStart = i
			continue
		}

		if tok.kind == tokPunct {
			switch tok.text {
			case "(":
				parenDepth++
				continue
			case ")":
				if parenDepth > 0 {
					parenDepth--
				}
				continue
			case "[":
				bracketDepth++
				continue
			case "]":
				if bracketDepth > 0 {
					bracketDepth--
				}
				continue
			case ":":
				if parenDepth == 0 && bracketDepth == 0 && stmtStart < i && tokens[stmtStart].kind == tokIdent &&
					(tokens[stmtStart].text == "case" || tokens[stmtStart].text == "default" || i == stmtStart+1) {
					stmtStart = i + 1
				}
				continue
			}
		}

		if tok.kind == tokPunct && tok.text == "{" {
			if active == nil {
				if sym, startLine, ok := matchBraceFuncHeader(tokens, stmtStart, i, lang); ok {
					braceDepth++
					active = &funcFrame{
						symbol:         sym,
						startLine:      startLine,
						baseBraceDepth: braceDepth,
					}
					controlBraceStack = controlBraceStack[:0]
					parenDepth = 0
					bracketDepth = 0
					stmtStart = i + 1
					continue
				}
				braceDepth++
				stmtStart = i + 1
				continue
			}

			// Inside an active function body.
			braceDepth++
			if lang == langGo && isGoControlHeaderStmt(tokens, stmtStart, i) &&
				isGoControlHeaderBraceLiteral(tokens, stmtStart, i, braceMatch[i], parenDepth, bracketDepth) {
				controlBraceStack = append(controlBraceStack, braceFrame{
					isCtrl:           false,
					restoreStmtStart: stmtStart,
				})
				stmtStart = i + 1
				continue
			}

			isCtrl := parenDepth == 0 && bracketDepth == 0 && isBraceControlHeader(lang, tokens, stmtStart, i)
			controlBraceStack = append(controlBraceStack, braceFrame{
				isCtrl:           isCtrl,
				restoreStmtStart: -1,
			})
			if isCtrl {
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
			stmtStart = i + 1
			continue
		}

		if tok.kind == tokPunct && tok.text == "}" {
			nextStmtStart := i + 1
			if active != nil {
				if braceDepth == active.baseBraceDepth {
					endLine := int(tok.line)
					lineCount := endLine - active.startLine + 1
					if lineCount < 1 {
						lineCount = 1
					}
					if active.maxNestingDepth >= complexityNestingThreshold ||
						lineCount >= complexityLineCountThreshold ||
						active.branchCount >= complexityBranchCountThreshold {
						hotspots = append(hotspots, ComplexityHotspot{
							Path:            relPath,
							Symbol:          strings.Clone(active.symbol),
							StartLine:       active.startLine,
							EndLine:         endLine,
							LineCount:       lineCount,
							MaxNestingDepth: active.maxNestingDepth,
							BranchCount:     active.branchCount,
							Reason:          formatComplexityReason(active.maxNestingDepth, lineCount, active.branchCount),
						})
					}
					active = nil
					controlBraceStack = controlBraceStack[:0]
					parenDepth = 0
					bracketDepth = 0
				} else if len(controlBraceStack) > 0 {
					frame := controlBraceStack[len(controlBraceStack)-1]
					controlBraceStack = controlBraceStack[:len(controlBraceStack)-1]
					if frame.isCtrl && active.curControlDepth > 0 {
						active.curControlDepth--
					}
					if frame.restoreStmtStart >= 0 {
						nextStmtStart = frame.restoreStmtStart
					}
				}
			}
			if braceDepth > 0 {
				braceDepth--
			}
			stmtStart = nextStmtStart
			continue
		}

		if tok.kind == tokPunct && tok.text == ";" {
			if parenDepth > 0 || bracketDepth > 0 {
				continue
			}
			if lang == langGo && isGoControlHeaderStmt(tokens, stmtStart, i) {
				continue
			}
			stmtStart = i + 1
		}
	}

	return hotspots
}

func isBraceControlHeader(lang langID, tokens []token, stmtStart, braceIdx int) bool {
	if stmtStart >= braceIdx {
		return false
	}
	// Find the first non-label keyword/control opener in the statement leading up to `{`.
	// Ignore nested parens/brackets so e.g. `foo(if_x)` isn't confused.
	parenDepth := 0
	bracketDepth := 0
	for k := stmtStart; k < braceIdx; k++ {
		t := tokens[k]
		switch t.text {
		case "(":
			parenDepth++
			continue
		case ")":
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		case "[":
			bracketDepth++
			continue
		case "]":
			if bracketDepth > 0 {
				bracketDepth--
			}
			continue
		}
		if parenDepth > 0 || bracketDepth > 0 {
			continue
		}
		if t.kind == tokIdent {
			if braceControlKeywords[t.text] {
				return true
			}
			if lang == langGleam && t.text == "case" {
				return true
			}
			if lang == langRego && t.text == "every" {
				return true
			}
			if lang == langPowerShell && mapHasLowerASCII(braceControlKeywords, t.text) {
				return true
			}
		}
		// Go `case ...:` or `default:` inside switch/select starts a sub-statement;
		// reset scan after `:` so a struct literal after `case 1: x := T{}` is not a control block.
		if t.kind == tokPunct && t.text == ":" {
			continue
		}
	}
	return false
}

// matchBraceFuncHeader inspects tokens[stmtStart:braceIdx] to determine whether
// the `{` at braceIdx opens a function/method definition.
func matchBraceFuncHeader(tokens []token, stmtStart, braceIdx int, lang langID) (string, int, bool) {
	if stmtStart >= braceIdx {
		return "", 0, false
	}
	// Trim leading tokens from earlier top-level declarations without semicolons
	// (e.g., Go `package foo\nfunc bar() {` or Rust `#[allow(...)]\nfn bar() {`).
	// Scan backward from braceIdx with a small bounded window to find explicit function keywords first.
	winStart := stmtStart
	if braceIdx-winStart > 128 {
		winStart = braceIdx - 128
	}

	// 1. Explicit function keywords (`func`, `function`, `fn`, `fun`, `def`, `sub`, `filter`) at parenDepth 0.
	// Keep the last match in tokens[winStart:braceIdx] so braceless one-liners
	// (e.g. Scala `def small(x: Int) = x + 1` or R `f <- function(x) x + 1`)
	// preceding a braced function do not steal the symbol name.
	parenDepth := 0
	lastSym := ""
	lastLine := 0
	foundKW := false
	for k := winStart; k < braceIdx; k++ {
		t := tokens[k]
		if t.text == "(" {
			parenDepth++
			continue
		}
		if t.text == ")" {
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		}
		if parenDepth != 0 || t.kind != tokIdent {
			continue
		}
		if lang == langPowerShell && isPowerShellFuncKeywordAt(tokens, k) {
			next := k + 1
			// Handle scoped names like `function script:Helper {` or `function global:Helper {`.
			if next+2 < braceIdx && tokens[next].kind == tokIdent && tokens[next+1].text == ":" && tokens[next+2].kind == tokIdent {
				sym := tokens[next+2].text
				if !mapHasLowerASCII(nonFuncHeaderKeywords, sym) {
					lastSym, lastLine, foundKW = sym, int(t.line), true
				}
				continue
			}
			if next < braceIdx && tokens[next].kind == tokIdent && !mapHasLowerASCII(nonFuncHeaderKeywords, tokens[next].text) {
				lastSym, lastLine, foundKW = tokens[next].text, int(t.line), true
			}
			continue
		}
		if lang == langPerl && t.text == "sub" {
			next := k + 1
			if next < braceIdx && tokens[next].kind == tokIdent && !nonFuncHeaderKeywords[tokens[next].text] {
				lastSym, lastLine, foundKW = tokens[next].text, int(t.line), true
			}
			continue
		}
		switch t.text {
		case "func":
			// Go / Swift: `func Name(...)` or Go method `func (r *T) Name(...)`
			next := k + 1
			if next < braceIdx && tokens[next].text == "(" {
				// Could be Go method receiver `(r *T) Name(...)` or anonymous `func(...)`.
				closeRecv := findMatchingParen(tokens, next, braceIdx)
				if closeRecv > 0 && closeRecv+1 < braceIdx && tokens[closeRecv+1].kind == tokIdent {
					sym := tokens[closeRecv+1].text
					if !nonFuncHeaderKeywords[sym] {
						lastSym, lastLine, foundKW = sym, int(t.line), true
					}
					continue
				}
				// Top-level var assignment: `var f = func(...) {`
				if k >= 2 && (tokens[k-1].text == "=" || tokens[k-1].text == ":=") && tokens[k-2].kind == tokIdent {
					lastSym, lastLine, foundKW = tokens[k-2].text, int(t.line), true
				}
				continue
			}
			if next < braceIdx && tokens[next].kind == tokIdent && !nonFuncHeaderKeywords[tokens[next].text] {
				lastSym, lastLine, foundKW = tokens[next].text, int(t.line), true
			}
		case "function", "fn", "fun", "def":
			next := k + 1
			if next < braceIdx && tokens[next].text == "*" {
				next++
			}
			if next < braceIdx && tokens[next].kind == tokIdent && !nonFuncHeaderKeywords[tokens[next].text] {
				lastSym, lastLine, foundKW = tokens[next].text, int(t.line), true
				continue
			}
			if k >= 2 && (tokens[k-1].text == "=" || tokens[k-1].text == "<-") && tokens[k-2].kind == tokIdent {
				lastSym, lastLine, foundKW = tokens[k-2].text, int(tokens[k-2].line), true
			}
		}
	}
	if foundKW {
		return lastSym, lastLine, true
	}

	// 2. JS/TS arrow function: `const foo = [async] (...) => {`
	if lang == langJSTS && braceIdx >= 2 && tokens[braceIdx-1].text == "=>" {
		for k := braceIdx - 2; k >= winStart; k-- {
			if tokens[k].text == "=" && k > winStart && tokens[k-1].kind == tokIdent {
				sym := tokens[k-1].text
				if !nonFuncHeaderKeywords[sym] {
					return sym, int(tokens[k-1].line), true
				}
				break
			}
		}
		return "", 0, false
	}

	// 2b. Shell/Bats `name() {` (in addition to `function name [()] {` matched in step 1).
	if lang == langShell {
		if braceIdx >= 3 && tokens[braceIdx-1].text == ")" && tokens[braceIdx-2].text == "(" &&
			tokens[braceIdx-3].kind == tokIdent && !nonFuncHeaderKeywords[tokens[braceIdx-3].text] {
			return tokens[braceIdx-3].text, int(tokens[braceIdx-3].line), true
		}
		return "", 0, false
	}

	// 2c. OPA/Rego rule/function headers: `name(...) [if] {` or `name [if] {`
	if lang == langRego {
		hdrLine := tokens[braceIdx].line
		lineStartIdx := braceIdx - 1
		if tokens[lineStartIdx].line < hdrLine {
			hdrLine = tokens[lineStartIdx].line
		}
		for lineStartIdx > winStart && tokens[lineStartIdx-1].line == hdrLine {
			lineStartIdx--
		}
		first := tokens[lineStartIdx]
		if first.kind == tokIdent {
			switch first.text {
			case "package", "import", "default", "else", "some", "every", "if", "not", "with", "as", "in", "contains":
				return "", 0, false
			default:
				return first.text, int(first.line), true
			}
		}
		return "", 0, false
	}

	// 3. Method / C-family / Java / C# / Dart / Shader / JS class method: `[mods/type] name(...) [trailing] {`
	// Skip languages whose functions always use explicit keywords or dedicated matchers above.
	if lang == langGo || lang == langRust || lang == langZig || lang == langGleam ||
		lang == langPerl || lang == langPowerShell || lang == langR ||
		lang == langKotlin || lang == langScala || lang == langPHP {
		return "", 0, false
	}
	// Reject if statement starts with a control/type keyword
	// (defer C/C++ elaborated return types `struct`/`class`/`union`/`enum` to the openParen-aware check below).
	first := tokens[winStart]
	if first.kind == tokIdent && nonFuncHeaderKeywords[first.text] &&
		!(lang == langCCpp && (first.text == "struct" || first.text == "class" || first.text == "union" || first.text == "enum")) {
		return "", 0, false
	}
	// For C# and Swift, cap the backward `)` search before any top-level generic
	// `where <ident> :` constraint clause so `where T : class, new()` does not hijack closeParen.
	searchEnd := braceIdx - 1
	if lang == langCSharp || lang == langSwift {
		wp, wb, wa := 0, 0, 0
	whereScan:
		for k := winStart; k < braceIdx; k++ {
			t := tokens[k]
			switch t.text {
			case "(":
				wp++
			case ")":
				if wp > 0 {
					wp--
				}
			case "[":
				wb++
			case "]":
				if wb > 0 {
					wb--
				}
			case "<":
				if wp == 0 && wb == 0 {
					wa++
				}
			case ">":
				if wp == 0 && wb == 0 && wa > 0 {
					wa--
				}
			default:
				if wp == 0 && wb == 0 && wa == 0 && t.kind == tokIdent && t.text == "where" &&
					k+2 < braceIdx && tokens[k+1].kind == tokIdent && tokens[k+2].text == ":" {
					searchEnd = k - 1
					break whereScan
				}
			}
		}
	}
	// Find the last `)` before searchEnd outside `[...]` attributes/brackets.
	closeParen := -1
	bDepth := 0
	for k := searchEnd; k >= winStart; k-- {
		switch tokens[k].text {
		case "]":
			bDepth++
		case "[":
			if bDepth > 0 {
				bDepth--
			}
		case ")":
			if bDepth == 0 {
				closeParen = k
			}
		}
		if closeParen >= 0 {
			break
		}
	}
	if closeParen <= winStart {
		return "", 0, false
	}
	openParen := findMatchingParenBackward(tokens, closeParen, winStart)
	if openParen <= winStart {
		return "", 0, false
	}
	// Resolve method name before `(`, stepping over a trailing generic parameter list `<...>`
	// (e.g. C# `public T Find<T>(...) where T : class, new()`, TS `find<T>(...)`, Dart `T find<T>(...)`).
	nameIdx := openParen - 1
	if tokens[nameIdx].text == ">" {
		aDepth := 0
		for k := nameIdx; k >= winStart; k-- {
			if tokens[k].text == ">" {
				aDepth++
			} else if tokens[k].text == "<" {
				aDepth--
				if aDepth == 0 {
					nameIdx = k - 1
					break
				}
			}
		}
		if aDepth != 0 || nameIdx < winStart {
			return "", 0, false
		}
	}
	nameTok := tokens[nameIdx]
	if nameTok.kind != tokIdent || nonFuncHeaderKeywords[nameTok.text] {
		return "", 0, false
	}
	// Reject annotations (`@SuppressWarnings("all")`) and calls preceded by control/member tokens.
	if nameIdx >= 1 {
		prev := tokens[nameIdx-1]
		if prev.text == "@" || prev.text == "return" || prev.text == "if" || prev.text == "for" || prev.text == "while" || prev.text == "switch" || prev.text == "." {
			return "", 0, false
		}
	}
	// Reject type-container headers (e.g. `public class Foo`, `public record Bar(int x)`,
	// `@SuppressWarnings("all") public class Svc`, `[Route("api")] public class Api`,
	// `alignas(16) struct Foo`) while allowing C/C++ elaborated return types
	// (`struct Foo* make_foo(...)`, `auto make(...) -> struct Foo*`), generic constraints
	// (`where T : class, new()`), TS return types (`: object`), and methods named `record`/`union`.
	pDepth, brDepth, angleDepth := 0, 0, 0
	for k := winStart; k < braceIdx; k++ {
		t := tokens[k]
		switch t.text {
		case "(":
			pDepth++
			continue
		case ")":
			if pDepth > 0 {
				pDepth--
			}
			continue
		case "[":
			brDepth++
			continue
		case "]":
			if brDepth > 0 {
				brDepth--
			}
			continue
		case "<":
			if pDepth == 0 && brDepth == 0 {
				angleDepth++
			}
			continue
		case ">":
			if pDepth == 0 && brDepth == 0 && angleDepth > 0 {
				angleDepth--
			}
			continue
		}
		if pDepth != 0 || brDepth != 0 || angleDepth != 0 {
			continue
		}
		if k > closeParen {
			if ((lang == langCSharp || lang == langSwift) && t.kind == tokIdent && t.text == "where") ||
				(lang == langJSTS && t.text == ":") ||
				(lang == langCCpp && t.text == "->") {
				break
			}
		}
		if k == nameIdx || t.kind != tokIdent {
			continue
		}
		if isStep3TypeContainerKeyword(lang, t.text) {
			if lang == langCCpp && k < nameIdx-1 &&
				(t.text == "struct" || t.text == "class" || t.text == "union" || t.text == "enum") {
				continue
			}
			return "", 0, false
		}
	}
	return nameTok.text, int(nameTok.line), true
}

// isStep3TypeContainerKeyword reports whether word introduces a type/namespace container
// in one of the 7 languages that reach matchBraceFuncHeader step 3.
func isStep3TypeContainerKeyword(lang langID, word string) bool {
	switch lang {
	case langJSTS:
		switch word {
		case "class", "interface", "enum", "namespace":
			return true
		}
	case langJava:
		switch word {
		case "class", "interface", "enum", "record":
			return true
		}
	case langCSharp:
		switch word {
		case "class", "interface", "struct", "enum", "record", "namespace":
			return true
		}
	case langSwift:
		switch word {
		case "class", "struct", "enum", "protocol", "actor", "extension":
			return true
		}
	case langCCpp:
		switch word {
		case "struct", "class", "union", "enum", "namespace":
			return true
		}
	case langDart:
		switch word {
		case "class", "enum", "extension", "mixin":
			return true
		}
	case langShader:
		switch word {
		case "struct", "class", "interface":
			return true
		}
	}
	return false
}

func findMatchingParen(tokens []token, openIdx, limit int) int {
	depth := 0
	for i := openIdx; i < limit; i++ {
		if tokens[i].text == "(" {
			depth++
		} else if tokens[i].text == ")" {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findMatchingParenBackward(tokens []token, closeIdx, lower int) int {
	depth := 0
	for i := closeIdx; i >= lower; i-- {
		if tokens[i].text == ")" {
			depth++
		} else if tokens[i].text == "(" {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func scanIndentComplexity(relPath string, lang langID, strippedLines []indentLine) []ComplexityHotspot {
	if len(strippedLines) == 0 {
		return nil
	}
	var hotspots []ComplexityHotspot

	type indentFunc struct {
		symbol          string
		startLine       int
		lastCodeLine    int
		defIndent       int
		ctrlStack       []int
		maxNestingDepth int
		branchCount     int
	}

	var stack []*indentFunc
	finalize := func(fn *indentFunc) {
		endLine := fn.lastCodeLine
		if endLine < fn.startLine {
			endLine = fn.startLine
		}
		lineCount := endLine - fn.startLine + 1
		if fn.maxNestingDepth >= complexityNestingThreshold ||
			lineCount >= complexityLineCountThreshold ||
			fn.branchCount >= complexityBranchCountThreshold {
			hotspots = append(hotspots, ComplexityHotspot{
				Path:            relPath,
				Symbol:          strings.Clone(fn.symbol),
				StartLine:       fn.startLine,
				EndLine:         endLine,
				LineCount:       lineCount,
				MaxNestingDepth: fn.maxNestingDepth,
				BranchCount:     fn.branchCount,
				Reason:          formatComplexityReason(fn.maxNestingDepth, lineCount, fn.branchCount),
			})
		}
	}

	for idx, sLine := range strippedLines {
		lineNum := idx + 1
		trimmed := sLine.trimmed
		if trimmed == "" {
			continue
		}
		indent := sLine.indent

		// Close functions whose indentation block has ended.
		for len(stack) > 0 && indent <= stack[len(stack)-1].defIndent {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			finalize(top)
		}

		// Check for function definition (`def`/`async def` in Python, `func`/`static func` in GDScript).
		if sym, ok := parseIndentFuncDef(trimmed, lang); ok {
			// Only track outer/method functions if not nested inside another function (so outer captures total complexity)
			// OR track top-level/class-level functions (when stack is empty).
			if len(stack) == 0 {
				stack = append(stack, &indentFunc{
					symbol:       sym,
					startLine:    lineNum,
					lastCodeLine: lineNum,
					defIndent:    indent,
				})
				continue
			}
		}

		if len(stack) == 0 {
			continue
		}
		cur := stack[len(stack)-1]
		cur.lastCodeLine = lineNum

		// Pop control blocks that ended at or before this indent.
		for len(cur.ctrlStack) > 0 && indent <= cur.ctrlStack[len(cur.ctrlStack)-1] {
			cur.ctrlStack = cur.ctrlStack[:len(cur.ctrlStack)-1]
		}

		// Check if line opens a control block.
		leadKW := firstIndentKeyword(trimmed)
		if indentControlLeadKeywords[leadKW] && strings.HasSuffix(trimmed, ":") {
			cur.ctrlStack = append(cur.ctrlStack, indent)
			if len(cur.ctrlStack) > cur.maxNestingDepth {
				cur.maxNestingDepth = len(cur.ctrlStack)
			}
		}

		// Count branch keywords on this stripped line.
		cur.branchCount += countIndentLineBranches(trimmed)
	}

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		finalize(top)
	}

	return hotspots
}

func parseIndentFuncDef(trimmed string, lang langID) (string, bool) {
	rest := trimmed
	if lang == langGDScript {
		rest = strings.TrimPrefix(rest, "static ")
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "func ") {
			return "", false
		}
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "func "))
	} else {
		rest = strings.TrimPrefix(rest, "async ")
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "def ") {
			return "", false
		}
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "def "))
	}
	end := 0
	for end < len(rest) && isASCIIIdentPart(rest[end]) {
		end++
	}
	if end == 0 || !isASCIIIdentStart(rest[0]) {
		return "", false
	}
	after := strings.TrimSpace(rest[end:])
	if !strings.HasPrefix(after, "(") {
		return "", false
	}
	return rest[:end], true
}

func firstIndentKeyword(trimmed string) string {
	rest := trimmed
	if strings.HasPrefix(rest, "async ") {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "async "))
	}
	end := 0
	for end < len(rest) && isASCIIIdentPart(rest[end]) {
		end++
	}
	if end == 0 {
		return ""
	}
	return rest[:end]
}

func countIndentLineBranches(trimmed string) int {
	count := 0
	n := len(trimmed)
	for i := 0; i < n; {
		if isASCIIIdentStart(trimmed[i]) {
			start := i
			i++
			for i < n && isASCIIIdentPart(trimmed[i]) {
				i++
			}
			if indentBranchTokens[trimmed[start:i]] {
				count++
			}
			continue
		}
		i++
	}
	return count
}

func scanKeywordComplexity(relPath string, lang langID, tokens []token) []ComplexityHotspot {
	if len(tokens) == 0 {
		return nil
	}
	if lang == langVBNet {
		return scanVBNetComplexity(relPath, tokens)
	}
	if lang == langCOBOL {
		return scanCOBOLComplexity(relPath, tokens)
	}
	var hotspots []ComplexityHotspot

	type kwBlock struct {
		isFunc    bool
		isControl bool
		isRepeat  bool // Lua `repeat ... until`
	}
	type kwFunc struct {
		symbol          string
		startLine       int
		blockBaseIdx    int
		curControlDepth int
		maxNestingDepth int
		branchCount     int
	}

	var blocks []kwBlock
	var active *kwFunc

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

	cachedElixirLine := int32(-1)
	lastElixirInlineDoIdx := -1
	hasInlineElixirDo := func(idx int) bool {
		line := tokens[idx].line
		if line != cachedElixirLine {
			cachedElixirLine = line
			lastElixirInlineDoIdx = -1
			for k := idx + 1; k < len(tokens) && tokens[k].line == line; k++ {
				if tokens[k].text == "do" && k+1 < len(tokens) && tokens[k+1].text == ":" {
					lastElixirInlineDoIdx = k
				}
			}
		}
		return lastElixirInlineDoIdx > idx
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		if active != nil && keywordBranchTokens[tok.text] {
			active.branchCount++
		}

		if tok.kind != tokIdent {
			continue
		}

		switch lang {
		case langRuby:
			switch tok.text {
			case "def":
				if isRubyEndlessDef(tokens, i) {
					continue
				}
				if active == nil && i+1 < len(tokens) {
					symIdx := i + 1
					if tokens[symIdx].kind == tokIdent && symIdx+2 < len(tokens) && tokens[symIdx+1].text == "." && tokens[symIdx+2].kind == tokIdent {
						symIdx += 2
					}
					if tokens[symIdx].kind == tokIdent {
						active = &kwFunc{
							symbol:       tokens[symIdx].text,
							startLine:    int(tok.line),
							blockBaseIdx: len(blocks),
						}
						blocks = append(blocks, kwBlock{isFunc: true})
						continue
					}
				}
				blocks = append(blocks, kwBlock{})
			case "if", "unless", "while", "until":
				if !isStmtStart(i) {
					continue // Ruby trailing modifier `return if cond`
				}
				blocks = append(blocks, kwBlock{isControl: true})
				if active != nil {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "case", "for", "begin":
				blocks = append(blocks, kwBlock{isControl: true})
				if active != nil {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "class", "module", "do":
				isCtrl := tok.text == "do"
				blocks = append(blocks, kwBlock{isControl: isCtrl})
				if active != nil && isCtrl {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "end":
				if len(blocks) > 0 {
					popped := blocks[len(blocks)-1]
					blocks = blocks[:len(blocks)-1]
					if active != nil && popped.isFunc && len(blocks) == active.blockBaseIdx {
						endLine := int(tok.line)
						lineCount := max(endLine-active.startLine+1, 1)
						if active.maxNestingDepth >= complexityNestingThreshold ||
							lineCount >= complexityLineCountThreshold ||
							active.branchCount >= complexityBranchCountThreshold {
							hotspots = append(hotspots, ComplexityHotspot{
								Path:            relPath,
								Symbol:          strings.Clone(active.symbol),
								StartLine:       active.startLine,
								EndLine:         endLine,
								LineCount:       lineCount,
								MaxNestingDepth: active.maxNestingDepth,
								BranchCount:     active.branchCount,
								Reason:          formatComplexityReason(active.maxNestingDepth, lineCount, active.branchCount),
							})
						}
						active = nil
					} else if active != nil && popped.isControl && active.curControlDepth > 0 {
						active.curControlDepth--
					}
				}
			}

		case langElixir:
			switch tok.text {
			case "def", "defp":
				if hasInlineElixirDo(i) {
					continue
				}
				if active == nil && i+1 < len(tokens) && tokens[i+1].kind == tokIdent {
					active = &kwFunc{
						symbol:       tokens[i+1].text,
						startLine:    int(tok.line),
						blockBaseIdx: len(blocks),
					}
					blocks = append(blocks, kwBlock{isFunc: true})
					continue
				}
				blocks = append(blocks, kwBlock{})
			case "if", "unless", "case", "cond", "with", "try", "for", "receive":
				if hasInlineElixirDo(i) {
					continue
				}
				blocks = append(blocks, kwBlock{isControl: true})
				if active != nil {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "defmodule", "fn":
				blocks = append(blocks, kwBlock{})
			case "end":
				if len(blocks) > 0 {
					popped := blocks[len(blocks)-1]
					blocks = blocks[:len(blocks)-1]
					if active != nil && popped.isFunc && len(blocks) == active.blockBaseIdx {
						endLine := int(tok.line)
						lineCount := max(endLine-active.startLine+1, 1)
						if active.maxNestingDepth >= complexityNestingThreshold ||
							lineCount >= complexityLineCountThreshold ||
							active.branchCount >= complexityBranchCountThreshold {
							hotspots = append(hotspots, ComplexityHotspot{
								Path:            relPath,
								Symbol:          strings.Clone(active.symbol),
								StartLine:       active.startLine,
								EndLine:         endLine,
								LineCount:       lineCount,
								MaxNestingDepth: active.maxNestingDepth,
								BranchCount:     active.branchCount,
								Reason:          formatComplexityReason(active.maxNestingDepth, lineCount, active.branchCount),
							})
						}
						active = nil
					} else if active != nil && popped.isControl && active.curControlDepth > 0 {
						active.curControlDepth--
					}
				}
			}

		case langLua:
			switch tok.text {
			case "function":
				if active == nil {
					sym := "<anonymous>"
					if i+1 < len(tokens) && tokens[i+1].kind == tokIdent {
						sym = tokens[i+1].text
						for j := i + 1; j+2 < len(tokens) && (tokens[j+1].text == "." || tokens[j+1].text == ":") && tokens[j+2].kind == tokIdent; j += 2 {
							sym = tokens[j+2].text
						}
					}
					active = &kwFunc{
						symbol:       sym,
						startLine:    int(tok.line),
						blockBaseIdx: len(blocks),
					}
					blocks = append(blocks, kwBlock{isFunc: true})
					continue
				}
				blocks = append(blocks, kwBlock{})
			case "if", "for", "while":
				blocks = append(blocks, kwBlock{isControl: true})
				if active != nil {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "repeat":
				blocks = append(blocks, kwBlock{isControl: true, isRepeat: true})
				if active != nil {
					active.curControlDepth++
					if active.curControlDepth > active.maxNestingDepth {
						active.maxNestingDepth = active.curControlDepth
					}
				}
			case "until":
				if len(blocks) > 0 && blocks[len(blocks)-1].isRepeat {
					blocks = blocks[:len(blocks)-1]
					if active != nil && active.curControlDepth > 0 {
						active.curControlDepth--
					}
				}
			case "end":
				if len(blocks) > 0 {
					popped := blocks[len(blocks)-1]
					blocks = blocks[:len(blocks)-1]
					if active != nil && popped.isFunc && len(blocks) == active.blockBaseIdx {
						endLine := int(tok.line)
						lineCount := max(endLine-active.startLine+1, 1)
						if active.maxNestingDepth >= complexityNestingThreshold ||
							lineCount >= complexityLineCountThreshold ||
							active.branchCount >= complexityBranchCountThreshold {
							hotspots = append(hotspots, ComplexityHotspot{
								Path:            relPath,
								Symbol:          strings.Clone(active.symbol),
								StartLine:       active.startLine,
								EndLine:         endLine,
								LineCount:       lineCount,
								MaxNestingDepth: active.maxNestingDepth,
								BranchCount:     active.branchCount,
								Reason:          formatComplexityReason(active.maxNestingDepth, lineCount, active.branchCount),
							})
						}
						active = nil
					} else if active != nil && popped.isControl && active.curControlDepth > 0 {
						active.curControlDepth--
					}
				}
			}
		}
	}

	return hotspots
}

type vbTokKind uint8

const (
	vbTokOther vbTokKind = iota
	vbTokEnd
	vbTokSub
	vbTokFunction
	vbTokIf
	vbTokElseIf
	vbTokElse
	vbTokFor
	vbTokWhile
	vbTokDo
	vbTokSelect
	vbTokTry
	vbTokUsing
	vbTokWith
	vbTokNext
	vbTokLoop
	vbTokExit
	vbTokContinue
	vbTokCatch
	vbTokCase
	vbTokAndAlso
	vbTokOrElse
	vbTokDelegate
	vbTokDeclare
)

var vbKeywordKinds = map[string]vbTokKind{
	"end":      vbTokEnd,
	"sub":      vbTokSub,
	"function": vbTokFunction,
	"if":       vbTokIf,
	"elseif":   vbTokElseIf,
	"else":     vbTokElse,
	"for":      vbTokFor,
	"while":    vbTokWhile,
	"do":       vbTokDo,
	"select":   vbTokSelect,
	"try":      vbTokTry,
	"using":    vbTokUsing,
	"with":     vbTokWith,
	"next":     vbTokNext,
	"loop":     vbTokLoop,
	"exit":     vbTokExit,
	"continue": vbTokContinue,
	"catch":    vbTokCatch,
	"case":     vbTokCase,
	"andalso":  vbTokAndAlso,
	"orelse":   vbTokOrElse,
	"delegate": vbTokDelegate,
	"declare":  vbTokDeclare,
}

func isVBNetSingleLineIf(tokens []token, ifIdx int) bool {
	ifLine := tokens[ifIdx].line
	limit := min(len(tokens), ifIdx+64)
	for k := ifIdx + 1; k < limit && tokens[k].line == ifLine; k++ {
		if tokens[k].kind == tokIdent && equalFoldASCII(tokens[k].text, "then") {
			// Single-line `If cond Then stmt` has another token on the same line after `Then`.
			return k+1 < len(tokens) && tokens[k+1].line == ifLine
		}
	}
	return false
}

func isVBNetDoOrLoopWhile(tokens []token, whileIdx int) bool {
	if whileIdx <= 0 {
		return false
	}
	prev := tokens[whileIdx-1]
	return prev.line == tokens[whileIdx].line && prev.kind == tokIdent &&
		(equalFoldASCII(prev.text, "do") || equalFoldASCII(prev.text, "loop"))
}

func scanVBNetComplexity(relPath string, tokens []token) []ComplexityHotspot {
	type vbBlock struct {
		isFunc    bool
		isControl bool
	}
	type vbFunc struct {
		symbol          string
		startLine       int
		blockBaseIdx    int
		curControlDepth int
		maxNestingDepth int
		branchCount     int
	}

	var hotspots []ComplexityHotspot
	var blocks []vbBlock
	var active *vbFunc
	n := len(tokens)

	for i := 0; i < n; i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		kw, _ := lookupLowerASCII(vbKeywordKinds, tok.text)
		if kw == vbTokOther {
			continue
		}

		// Handle `End Sub` / `End Function` / `End If` / `End While` / `End Select` / `End Try` / `End Using` / `End With`.
		if kw == vbTokEnd && i+1 < n && tokens[i+1].kind == tokIdent {
			nextKW, _ := lookupLowerASCII(vbKeywordKinds, tokens[i+1].text)
			switch nextKW {
			case vbTokSub, vbTokFunction:
				if active != nil {
					for len(blocks) > active.blockBaseIdx+1 {
						blocks = blocks[:len(blocks)-1]
					}
					if len(blocks) > active.blockBaseIdx && blocks[active.blockBaseIdx].isFunc {
						blocks = blocks[:active.blockBaseIdx]
					}
					endLine := int(tokens[i+1].line)
					lineCount := max(endLine-active.startLine+1, 1)
					if active.maxNestingDepth >= complexityNestingThreshold ||
						lineCount >= complexityLineCountThreshold ||
						active.branchCount >= complexityBranchCountThreshold {
						hotspots = append(hotspots, ComplexityHotspot{
							Path:            relPath,
							Symbol:          strings.Clone(active.symbol),
							StartLine:       active.startLine,
							EndLine:         endLine,
							LineCount:       lineCount,
							MaxNestingDepth: active.maxNestingDepth,
							BranchCount:     active.branchCount,
							Reason:          formatComplexityReason(active.maxNestingDepth, lineCount, active.branchCount),
						})
					}
					active = nil
				}
				i++
				continue
			case vbTokIf, vbTokWhile, vbTokSelect, vbTokTry, vbTokUsing, vbTokWith:
				if len(blocks) > 0 && blocks[len(blocks)-1].isControl {
					blocks = blocks[:len(blocks)-1]
					if active != nil && active.curControlDepth > 0 {
						active.curControlDepth--
					}
				}
				i++
				continue
			}
			continue
		}

		// Skip `Exit <kw>` and `Continue <kw>` so they neither count as branches nor open blocks.
		if kw == vbTokExit || kw == vbTokContinue {
			if i+1 < n && tokens[i+1].kind == tokIdent && tokens[i+1].line == tok.line {
				i++
			}
			continue
		}

		if active != nil {
			switch kw {
			case vbTokIf, vbTokElseIf, vbTokCatch, vbTokFor, vbTokWhile, vbTokAndAlso, vbTokOrElse:
				active.branchCount++
			case vbTokCase:
				if i == 0 || !equalFoldASCII(tokens[i-1].text, "select") {
					active.branchCount++
				}
			}
		}

		switch kw {
		case vbTokSub, vbTokFunction:
			if i > 0 && tokens[i-1].kind == tokIdent {
				prevKW, _ := lookupLowerASCII(vbKeywordKinds, tokens[i-1].text)
				if prevKW == vbTokDelegate || prevKW == vbTokDeclare || prevKW == vbTokEnd || prevKW == vbTokExit {
					continue
				}
			}
			if active == nil && i+1 < n && tokens[i+1].kind == tokIdent {
				active = &vbFunc{
					symbol:       tokens[i+1].text,
					startLine:    int(tok.line),
					blockBaseIdx: len(blocks),
				}
				blocks = append(blocks, vbBlock{isFunc: true})
			}
		case vbTokIf:
			if active != nil && !isVBNetSingleLineIf(tokens, i) {
				blocks = append(blocks, vbBlock{isControl: true})
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
		case vbTokWhile:
			if active != nil && !isVBNetDoOrLoopWhile(tokens, i) {
				blocks = append(blocks, vbBlock{isControl: true})
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
		case vbTokWith:
			// Skip object initializer `New Foo With { .X = 1 }` (no matching `End With`).
			if active != nil && !(i+1 < n && tokens[i+1].text == "{") {
				blocks = append(blocks, vbBlock{isControl: true})
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
		case vbTokFor, vbTokDo, vbTokSelect, vbTokTry, vbTokUsing:
			if active != nil {
				blocks = append(blocks, vbBlock{isControl: true})
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
		case vbTokNext, vbTokLoop:
			if len(blocks) > 0 && blocks[len(blocks)-1].isControl {
				blocks = blocks[:len(blocks)-1]
				if active != nil && active.curControlDepth > 0 {
					active.curControlDepth--
				}
			}
		}
	}

	return hotspots
}

type cobolTokKind uint8

const (
	cobolTokOther cobolTokKind = iota
	cobolTokNonPara
	cobolTokIfEval
	cobolTokPerform
	cobolTokEndScope
	cobolTokBranch
)

var cobolKeywordKinds = map[string]cobolTokKind{
	"if": cobolTokIfEval, "else": cobolTokNonPara, "end-if": cobolTokEndScope,
	"evaluate": cobolTokIfEval, "when": cobolTokBranch, "end-evaluate": cobolTokEndScope,
	"perform": cobolTokPerform, "end-perform": cobolTokEndScope,
	"move": cobolTokNonPara, "compute": cobolTokNonPara, "add": cobolTokNonPara,
	"subtract": cobolTokNonPara, "multiply": cobolTokNonPara, "divide": cobolTokNonPara,
	"call": cobolTokNonPara, "display": cobolTokNonPara, "accept": cobolTokNonPara,
	"open": cobolTokNonPara, "close": cobolTokNonPara, "read": cobolTokNonPara,
	"write": cobolTokNonPara, "rewrite": cobolTokNonPara, "delete": cobolTokNonPara,
	"start": cobolTokNonPara, "stop": cobolTokNonPara, "goback": cobolTokNonPara,
	"exit": cobolTokNonPara, "go": cobolTokNonPara, "set": cobolTokNonPara,
	"initialize": cobolTokNonPara, "string": cobolTokNonPara, "unstring": cobolTokNonPara,
	"inspect": cobolTokNonPara, "search": cobolTokNonPara, "sort": cobolTokNonPara,
	"merge": cobolTokNonPara, "return": cobolTokNonPara, "continue": cobolTokNonPara,
	"next": cobolTokNonPara, "not": cobolTokNonPara,
	"and": cobolTokBranch, "or": cobolTokBranch,
	"then": cobolTokNonPara, "until": cobolTokNonPara, "varying": cobolTokNonPara,
	"from": cobolTokNonPara, "by": cobolTokNonPara, "thru": cobolTokNonPara,
	"through": cobolTokNonPara, "using": cobolTokNonPara, "giving": cobolTokNonPara,
	"into": cobolTokNonPara, "to": cobolTokNonPara, "other": cobolTokNonPara,
	"end-read": cobolTokNonPara, "end-write": cobolTokNonPara, "end-call": cobolTokNonPara,
	"end-compute": cobolTokNonPara, "end-search": cobolTokNonPara, "end-string": cobolTokNonPara,
	"end-unstring": cobolTokNonPara, "end-add": cobolTokNonPara, "end-subtract": cobolTokNonPara,
	"end-multiply": cobolTokNonPara, "end-divide": cobolTokNonPara, "end": cobolTokNonPara,
	"procedure": cobolTokNonPara, "division": cobolTokNonPara, "section": cobolTokNonPara,
}

func scanCOBOLComplexity(relPath string, tokens []token) []ComplexityHotspot {
	type cobolPara struct {
		symbol          string
		startLine       int
		lastLine        int
		curControlDepth int
		maxNestingDepth int
		branchCount     int
	}

	var hotspots []ComplexityHotspot
	var active *cobolPara
	finalize := func(p *cobolPara) {
		if p == nil {
			return
		}
		endLine := max(p.lastLine, p.startLine)
		lineCount := endLine - p.startLine + 1
		if p.maxNestingDepth >= complexityNestingThreshold ||
			lineCount >= complexityLineCountThreshold ||
			p.branchCount >= complexityBranchCountThreshold {
			hotspots = append(hotspots, ComplexityHotspot{
				Path:            relPath,
				Symbol:          strings.Clone(p.symbol),
				StartLine:       p.startLine,
				EndLine:         endLine,
				LineCount:       lineCount,
				MaxNestingDepth: p.maxNestingDepth,
				BranchCount:     p.branchCount,
				Reason:          formatComplexityReason(p.maxNestingDepth, lineCount, p.branchCount),
			})
		}
	}

	inProcDiv := false
	programID := ""
	n := len(tokens)

	for i := 0; i < n; i++ {
		tok := tokens[i]
		if !inProcDiv {
			if tok.kind == tokIdent && equalFoldASCII(tok.text, "program-id") {
				j := i + 1
				if j < n && tokens[j].text == "." {
					j++
				}
				if j < n && tokens[j].kind == tokIdent {
					programID = tokens[j].text
				}
				continue
			}
			if tok.kind == tokIdent && equalFoldASCII(tok.text, "procedure") &&
				i+1 < n && tokens[i+1].kind == tokIdent && equalFoldASCII(tokens[i+1].text, "division") {
				inProcDiv = true
				i++
				for i+1 < n && tokens[i+1].text != "." {
					i++
				}
				if i+1 < n && tokens[i+1].text == "." {
					i++
				}
				continue
			}
			continue
		}

		var cobKW cobolTokKind
		if tok.kind == tokIdent {
			cobKW, _ = lookupLowerASCII(cobolKeywordKinds, tok.text)
		}

		// Check for COBOL paragraph (`NAME.`) or section (`NAME SECTION.`) at line start.
		isLineStart := i == 0 || tokens[i-1].line < tok.line
		if isLineStart && tok.kind == tokIdent && cobKW == cobolTokOther {
			if i+1 < n && tokens[i+1].text == "." && tokens[i+1].line == tok.line {
				finalize(active)
				active = &cobolPara{
					symbol:    tok.text,
					startLine: int(tok.line),
					lastLine:  int(tok.line),
				}
				i++
				continue
			}
			if i+2 < n && tokens[i+1].kind == tokIdent && equalFoldASCII(tokens[i+1].text, "section") &&
				tokens[i+2].text == "." && tokens[i+2].line == tok.line {
				finalize(active)
				active = &cobolPara{
					symbol:    tok.text,
					startLine: int(tok.line),
					lastLine:  int(tok.line),
				}
				i += 2
				continue
			}
		}

		// Lazily open a default frame if statements appear directly under PROCEDURE DIVISION.
		if active == nil {
			sym := programID
			if sym == "" {
				sym = "PROCEDURE-DIVISION"
			}
			active = &cobolPara{
				symbol:    sym,
				startLine: int(tok.line),
				lastLine:  int(tok.line),
			}
		}
		active.lastLine = int(tok.line)

		if tok.kind == tokPunct && tok.text == "." {
			active.curControlDepth = 0
			continue
		}
		if tok.kind != tokIdent || cobKW == cobolTokOther || cobKW == cobolTokNonPara {
			continue
		}

		switch cobKW {
		case cobolTokIfEval:
			active.branchCount++
			active.curControlDepth++
			if active.curControlDepth > active.maxNestingDepth {
				active.maxNestingDepth = active.curControlDepth
			}
		case cobolTokPerform:
			// Inline PERFORM (followed by UNTIL/VARYING/WITH or body on next line) opens a scope.
			isInline := false
			if i+1 < n {
				if tokens[i+1].line > tok.line {
					isInline = true
				} else if tokens[i+1].kind == tokIdent {
					if equalFoldASCIIAny(tokens[i+1].text, "until", "varying", "with") {
						isInline = true
					}
				} else if tokens[i+1].kind == tokNumber && i+2 < n && equalFoldASCII(tokens[i+2].text, "times") {
					isInline = true
				}
			}
			if isInline {
				active.branchCount++
				active.curControlDepth++
				if active.curControlDepth > active.maxNestingDepth {
					active.maxNestingDepth = active.curControlDepth
				}
			}
		case cobolTokEndScope:
			if active.curControlDepth > 0 {
				active.curControlDepth--
			}
		case cobolTokBranch:
			active.branchCount++
		}
	}

	finalize(active)
	return hotspots
}
