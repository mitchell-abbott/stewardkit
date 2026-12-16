package simplify

import (
	"fmt"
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
	"if": true, "else": true, "for": true, "foreach": true, "while": true,
	"do": true, "switch": true, "match": true, "select": true, "try": true,
	"catch": true, "finally": true, "loop": true, "with": true,
	"synchronized": true, "unless": true, "until": true,
}

var braceBranchTokens = map[string]bool{
	"if": true, "for": true, "foreach": true, "while": true,
	"case": true, "catch": true, "&&": true, "||": true,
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
		hotspots = hotspots[:maxFindingsPerDetector]
	}
	return hotspots
}

func scanComplexityHotspots(
	relPath string,
	spec langSpec,
	tokens []token,
	lines []string,
	strippedIndentLines []string,
) []ComplexityHotspot {
	switch spec.family {
	case familyBrace:
		return scanBraceComplexity(relPath, spec.id, tokens, lines)
	case familyIndent:
		return scanIndentComplexity(relPath, spec.id, lines, strippedIndentLines)
	case familyKeyword:
		return scanKeywordComplexity(relPath, spec.id, tokens, lines)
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

func scanBraceComplexity(relPath string, lang langID, tokens []token, lines []string) []ComplexityHotspot {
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

		if active != nil && braceBranchTokens[tok.text] {
			active.branchCount++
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

			isCtrl := parenDepth == 0 && bracketDepth == 0 && isBraceControlHeader(tokens, stmtStart, i)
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
							Snippet:         extractRedactedSnippet(lines, active.startLine, min(active.startLine+2, endLine)),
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

func isBraceControlHeader(tokens []token, stmtStart, braceIdx int) bool {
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
		if t.kind == tokIdent && braceControlKeywords[t.text] {
			return true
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

	// 1. Explicit function keywords (`func`, `function`, `fn`, `fun`, `def`) at parenDepth 0.
	parenDepth := 0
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
						return sym, int(t.line), true
					}
				}
				// Top-level var assignment: `var f = func(...) {`
				if k >= 2 && (tokens[k-1].text == "=" || tokens[k-1].text == ":=") && tokens[k-2].kind == tokIdent {
					return tokens[k-2].text, int(t.line), true
				}
				return "", 0, false
			}
			if next < braceIdx && tokens[next].kind == tokIdent && !nonFuncHeaderKeywords[tokens[next].text] {
				return tokens[next].text, int(t.line), true
			}
		case "function", "fn", "fun", "def":
			next := k + 1
			if next < braceIdx && tokens[next].text == "*" {
				next++
			}
			if next < braceIdx && tokens[next].kind == tokIdent && !nonFuncHeaderKeywords[tokens[next].text] {
				return tokens[next].text, int(t.line), true
			}
			if k >= 2 && tokens[k-1].text == "=" && tokens[k-2].kind == tokIdent {
				return tokens[k-2].text, int(t.line), true
			}
		}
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

	// 3. Method / C-family / Java / C# / Dart / JS class method: `[mods/type] name(...) [trailing] {`
	// Skip Go/Rust/Zig/Gleam since they always use explicit keywords (`func`/`fn`).
	if lang == langGo || lang == langRust {
		return "", 0, false
	}
	// Reject if statement starts with a control/type keyword.
	first := tokens[winStart]
	if first.kind == tokIdent && nonFuncHeaderKeywords[first.text] {
		return "", 0, false
	}
	// Find the last `)` before braceIdx at parenDepth 0.
	closeParen := -1
	for k := braceIdx - 1; k >= winStart; k-- {
		if tokens[k].text == ")" {
			closeParen = k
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
	nameTok := tokens[openParen-1]
	if nameTok.kind != tokIdent || nonFuncHeaderKeywords[nameTok.text] {
		return "", 0, false
	}
	// Reject calls followed by `{` only if preceded by assignment/return/control keyword on same line.
	if openParen >= 2 {
		prev := tokens[openParen-2]
		if prev.text == "return" || prev.text == "if" || prev.text == "for" || prev.text == "while" || prev.text == "switch" || prev.text == "." {
			return "", 0, false
		}
	}
	return nameTok.text, int(nameTok.line), true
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

func scanIndentComplexity(relPath string, lang langID, rawLines, strippedLines []string) []ComplexityHotspot {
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
				Snippet:         extractRedactedSnippet(rawLines, fn.startLine, min(fn.startLine+2, endLine)),
			})
		}
	}

	for idx, sLine := range strippedLines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(sLine)
		if trimmed == "" {
			continue
		}
		indent := leadingIndentWidth(sLine)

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

func scanKeywordComplexity(relPath string, lang langID, tokens []token, lines []string) []ComplexityHotspot {
	if len(tokens) == 0 {
		return nil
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
				if active == nil && i+1 < len(tokens) {
					symIdx := i + 1
					if tokens[symIdx].text == "self" && symIdx+2 < len(tokens) && tokens[symIdx+1].text == "." {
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
								Snippet:         extractRedactedSnippet(lines, active.startLine, min(active.startLine+2, endLine)),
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
								Snippet:         extractRedactedSnippet(lines, active.startLine, min(active.startLine+2, endLine)),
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
								Snippet:         extractRedactedSnippet(lines, active.startLine, min(active.startLine+2, endLine)),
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
