package simplify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	gotoken "go/token"
	"slices"
	"strings"
)

const (
	maxGoIdenticalBranchTokens  = 256
	maxGoIdenticalBranchBytes   = 16 * 1024
	maxGoIdenticalFileScanBytes = 256 * 1024
)

type goASTAnalyzer struct {
	relPath              string
	fset                 *gotoken.FileSet
	file                 *ast.File
	content              string
	srcBytes             []byte
	isProd               bool
	dirLines             []int
	dirIdx               int
	lastDirDeclLine      int
	lastDirResult        bool
	remainingBranchBytes int
	hotspots             []ComplexityHotspot
	redundancies         []RedundancyPattern
	helperDefs           []privateHelperDef
}

// analyzeGoFileAST parses a single Go source file once via Go stdlib go/parser
// and executes Detectors 2 (complexity), 3 Pass 1 (unused private helpers), and
// 4 (redundancy) directly on the resulting AST without hand-rolled Go token scanning.
// Malformed Go sources fail closed with zero panics and zero false positives.
func analyzeGoFileAST(relPath, content string, isProd bool) ([]ComplexityHotspot, []RedundancyPattern, []privateHelperDef) {
	fset := gotoken.NewFileSet()
	srcBytes := []byte(content)
	file, parseErr := parser.ParseFile(fset, relPath, srcBytes, parser.ParseComments|parser.SkipObjectResolution)
	if parseErr != nil || file == nil {
		return nil, nil, nil
	}
	a := goASTAnalyzer{
		relPath: relPath, fset: fset, file: file, content: content,
		srcBytes: srcBytes, isProd: isProd, remainingBranchBytes: maxGoIdenticalFileScanBytes,
	}
	if isProd {
		a.dirLines = collectGoDirectiveLines(fset, file, content)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			a.analyzeFuncDecl(d)
		case *ast.GenDecl:
			a.analyzeVarDecl(d)
		}
	}
	return a.hotspots, a.redundancies, a.helperDefs
}

func isUnexportedGoHelperName(name string) bool {
	return len(name) > 0 && name[0] >= 'a' && name[0] <= 'z' && !isExcludedHelperName(name, langGo)
}

func (a *goASTAnalyzer) analyzeFuncDecl(d *ast.FuncDecl) {
	if d.Name == nil {
		return
	}
	name := d.Name.Name
	startLine := goASTLine(a.fset, d.Pos())

	if d.Body != nil {
		// Detector 2: Structural complexity for top-level functions and methods.
		endLine := goASTLine(a.fset, d.Body.Rbrace)
		maxNesting, branches := measureGoBlockComplexity(d.Body)
		a.hotspots = appendComplexityHotspot(a.hotspots, a.relPath, name, startLine, endLine, maxNesting, branches)

		// Detector 4: If/else redundancies inside function body.
		a.walkRedundancyStmts(d.Body.List)

		// Detector 4: Empty passthrough wrapper for unexported free functions.
		if rp, ok := matchGoPassthroughWrapper(a.relPath, a.fset, d); ok {
			a.redundancies = append(a.redundancies, rp)
		}
	}

	// Detector 3 Pass 1: Unexported free helper functions (including bodyless extern decls).
	if a.isProd && d.Recv == nil && isUnexportedGoHelperName(name) {
		if !a.hasPrecedingDirective(startLine) {
			a.helperDefs = append(a.helperDefs, privateHelperDef{
				path:   a.relPath,
				symbol: strings.Clone(name),
				line:   startLine,
			})
		}
	}
}

func (a *goASTAnalyzer) hasPrecedingDirective(declLine int) bool {
	if len(a.dirLines) == 0 || declLine <= 1 {
		return false
	}
	if declLine == a.lastDirDeclLine {
		return a.lastDirResult
	}
	res := hasGoPrecedingDirective(a.fset, a.file, a.content, a.dirLines, &a.dirIdx, declLine)
	a.lastDirDeclLine = declLine
	a.lastDirResult = res
	return res
}

func (a *goASTAnalyzer) analyzeVarDecl(d *ast.GenDecl) {
	if d.Tok != gotoken.VAR {
		return
	}
	for _, spec := range d.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, val := range vs.Values {
			if fl, ok := val.(*ast.FuncLit); ok && fl.Body != nil && i < len(vs.Names) && vs.Names[i] != nil {
				startLine := goASTLine(a.fset, fl.Pos())
				endLine := goASTLine(a.fset, fl.Body.Rbrace)
				maxNesting, branches := measureGoBlockComplexity(fl.Body)
				a.hotspots = appendComplexityHotspot(a.hotspots, a.relPath, vs.Names[i].Name, startLine, endLine, maxNesting, branches)
			}
			a.walkRedundancyNode(val)
		}
	}
}

func goASTLine(fset *gotoken.FileSet, pos gotoken.Pos) int {
	if !pos.IsValid() {
		return 0
	}
	return fset.PositionFor(pos, false).Line
}

func measureGoBlockComplexity(body *ast.BlockStmt) (maxNesting, branches int) {
	walkGoComplexity(body, 0, &maxNesting, &branches)
	return maxNesting, branches
}

func walkGoComplexity(node ast.Node, depth int, maxNesting, branches *int) {
	if node == nil {
		return
	}
	enterChild := func(child ast.Node, nextDepth int) {
		if child == nil {
			return
		}
		if nextDepth > *maxNesting {
			*maxNesting = nextDepth
		}
		walkGoComplexity(child, nextDepth, maxNesting, branches)
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch s := n.(type) {
		case *ast.IfStmt:
			*branches++
			walkGoComplexity(s.Init, depth, maxNesting, branches)
			walkGoComplexity(s.Cond, depth, maxNesting, branches)
			enterChild(s.Body, depth+1)
			if s.Else != nil {
				switch e := s.Else.(type) {
				case *ast.IfStmt:
					// Walk `else if` at the same control depth so flat ladders never inflate nesting.
					walkGoComplexity(e, depth, maxNesting, branches)
				case *ast.BlockStmt:
					enterChild(e, depth+1)
				default:
					walkGoComplexity(e, depth, maxNesting, branches)
				}
			}
			return false
		case *ast.ForStmt:
			*branches++
			walkGoComplexity(s.Init, depth, maxNesting, branches)
			walkGoComplexity(s.Cond, depth, maxNesting, branches)
			walkGoComplexity(s.Post, depth, maxNesting, branches)
			enterChild(s.Body, depth+1)
			return false
		case *ast.RangeStmt:
			*branches++
			walkGoComplexity(s.Key, depth, maxNesting, branches)
			walkGoComplexity(s.Value, depth, maxNesting, branches)
			walkGoComplexity(s.X, depth, maxNesting, branches)
			enterChild(s.Body, depth+1)
			return false
		case *ast.SwitchStmt:
			walkGoComplexity(s.Init, depth, maxNesting, branches)
			walkGoComplexity(s.Tag, depth, maxNesting, branches)
			enterChild(s.Body, depth+1)
			return false
		case *ast.TypeSwitchStmt:
			walkGoComplexity(s.Init, depth, maxNesting, branches)
			walkGoComplexity(s.Assign, depth, maxNesting, branches)
			enterChild(s.Body, depth+1)
			return false
		case *ast.SelectStmt:
			enterChild(s.Body, depth+1)
			return false
		case *ast.CaseClause:
			if s.List != nil {
				*branches++
			}
			return true
		case *ast.CommClause:
			if s.Comm != nil {
				*branches++
			}
			return true
		case *ast.BinaryExpr:
			if s.Op == gotoken.LAND || s.Op == gotoken.LOR {
				*branches++
			}
			return true
		}
		return true
	})
}

func goLineSlice(tf *gotoken.File, content string, line int) (string, bool) {
	if tf == nil || line < 1 || line > tf.LineCount() {
		return "", false
	}
	start := tf.Offset(tf.LineStart(line))
	end := len(content)
	if line < tf.LineCount() {
		end = tf.Offset(tf.LineStart(line + 1))
	}
	if start < 0 || start > end || end > len(content) {
		return "", false
	}
	return content[start:end], true
}

func collectGoDirectiveLines(fset *gotoken.FileSet, file *ast.File, content string) []int {
	if len(file.Comments) == 0 {
		return nil
	}
	tf := fset.File(file.Package)
	if tf == nil {
		return nil
	}
	var lines []int
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if !strings.HasPrefix(c.Text, "//go:linkname") && !strings.HasPrefix(c.Text, "//export") {
				continue
			}
			ln := goASTLine(fset, c.Slash)
			rawLine, ok := goLineSlice(tf, content, ln)
			if !ok {
				continue
			}
			trimmed := strings.TrimSpace(rawLine)
			if strings.HasPrefix(trimmed, "//go:linkname") || strings.HasPrefix(trimmed, "//export") {
				lines = append(lines, ln)
			}
		}
	}
	return lines
}

// hasGoPrecedingDirective mirrors hasPrecedingDirective(lines, declLine, "//go:linkname", "//export"):
// returns true if a standalone directive comment appears within 1..8 lines above declLine with
// fewer than 3 non-empty lines between the directive and declLine.
func hasGoPrecedingDirective(
	fset *gotoken.FileSet,
	file *ast.File,
	content string,
	dirLines []int,
	cursor *int,
	declLine int,
) bool {
	if len(dirLines) == 0 || declLine <= 1 {
		return false
	}
	for *cursor+1 < len(dirLines) && dirLines[*cursor+1] < declLine {
		*cursor++
	}
	cLine := dirLines[*cursor]
	if cLine >= declLine || declLine-cLine > 8 {
		return false
	}
	tf := fset.File(file.Package)
	if tf == nil {
		return false
	}
	nonEmptyBetween := 0
	for ln := declLine - 1; ln > cLine; ln-- {
		rawLine, ok := goLineSlice(tf, content, ln)
		if !ok {
			continue
		}
		if strings.TrimSpace(rawLine) != "" {
			nonEmptyBetween++
			if nonEmptyBetween >= 3 {
				return false
			}
		}
	}
	return true
}

func (a *goASTAnalyzer) walkRedundancyNode(node ast.Node) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.BlockStmt:
			a.walkRedundancyStmts(x.List)
			return false
		case *ast.CaseClause:
			for _, expr := range x.List {
				a.walkRedundancyNode(expr)
			}
			a.walkRedundancyStmts(x.Body)
			return false
		case *ast.CommClause:
			a.walkRedundancyNode(x.Comm)
			a.walkRedundancyStmts(x.Body)
			return false
		case *ast.IfStmt:
			if matched, _ := a.checkIfRedundancy(x, nil); !matched {
				a.walkIfChildren(x)
			}
			return false
		}
		return true
	})
}

func (a *goASTAnalyzer) walkRedundancyStmts(stmts []ast.Stmt) {
	for k := 0; k < len(stmts); k++ {
		if ifStmt, ok := stmts[k].(*ast.IfStmt); ok {
			var nextStmt ast.Stmt
			if k+1 < len(stmts) {
				nextStmt = stmts[k+1]
			}
			if matched, consumedNext := a.checkIfRedundancy(ifStmt, nextStmt); matched {
				if consumedNext {
					k++
				}
				continue
			}
			a.walkIfChildren(ifStmt)
			continue
		}
		a.walkRedundancyNode(stmts[k])
	}
}

func (a *goASTAnalyzer) walkIfChildren(ifStmt *ast.IfStmt) {
	for cur := ifStmt; cur != nil; {
		a.walkRedundancyNode(cur.Init)
		a.walkRedundancyNode(cur.Cond)
		if cur.Body != nil {
			a.walkRedundancyStmts(cur.Body.List)
		}
		switch e := cur.Else.(type) {
		case *ast.IfStmt:
			// Never evaluate chained `else if` as a standalone Form A/B/identical root.
			cur = e
		case *ast.BlockStmt:
			a.walkRedundancyStmts(e.List)
			cur = nil
		default:
			a.walkRedundancyNode(e)
			cur = nil
		}
	}
}

func matchGoBoolReturnStmt(stmt ast.Stmt) (string, bool) {
	ret, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return "", false
	}
	ident, ok := ret.Results[0].(*ast.Ident)
	if !ok {
		return "", false
	}
	if ident.Name == "true" || ident.Name == "false" {
		return ident.Name, true
	}
	return "", false
}

func matchGoBoolReturnBlock(block *ast.BlockStmt) (string, bool) {
	if block == nil || len(block.List) != 1 {
		return "", false
	}
	return matchGoBoolReturnStmt(block.List[0])
}

func (a *goASTAnalyzer) checkIfRedundancy(ifStmt *ast.IfStmt, nextStmt ast.Stmt) (matched bool, consumedNext bool) {
	elseBlock, hasElseBlock := ifStmt.Else.(*ast.BlockStmt)

	if boolVal, ok := matchGoBoolReturnBlock(ifStmt.Body); ok {
		opp := oppositeBool(boolVal)
		if hasElseBlock {
			if boolVal2, ok2 := matchGoBoolReturnBlock(elseBlock); ok2 && boolVal2 == opp {
				a.redundancies = append(a.redundancies, RedundancyPattern{
					RuleID:    RuleRedundantBoolReturn,
					Path:      a.relPath,
					StartLine: goASTLine(a.fset, ifStmt.If),
					EndLine:   goASTLine(a.fset, elseBlock.Rbrace),
					Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } else { return %s }`): return the condition directly", boolVal, opp),
				})
				return true, false
			}
		} else if ifStmt.Else == nil && nextStmt != nil {
			if boolVal2, ok2 := matchGoBoolReturnStmt(nextStmt); ok2 && boolVal2 == opp {
				a.redundancies = append(a.redundancies, RedundancyPattern{
					RuleID:    RuleRedundantBoolReturn,
					Path:      a.relPath,
					StartLine: goASTLine(a.fset, ifStmt.If),
					EndLine:   goASTLine(a.fset, nextStmt.End()),
					Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } return %s`): return the condition directly", boolVal, opp),
				})
				return true, true
			}
		}
	}

	if hasElseBlock && a.blocksIdentical(ifStmt.Body, elseBlock) {
		a.redundancies = append(a.redundancies, RedundancyPattern{
			RuleID:    RuleIdenticalIfElseBranch,
			Path:      a.relPath,
			StartLine: goASTLine(a.fset, ifStmt.If),
			EndLine:   goASTLine(a.fset, elseBlock.Rbrace),
			Summary:   "Identical if/else branches: both branches execute identical logic",
		})
		return true, false
	}
	return false, false
}

type goScanToken struct {
	tok gotoken.Token
	lit string
}

func chargeGoScanBytes(
	remainingBytes *int,
	sfile *gotoken.File,
	pos gotoken.Pos,
	tok gotoken.Token,
	lit string,
	prevOff, srcLen int,
) (int, bool) {
	endOff := srcLen
	if tok != gotoken.EOF && pos.IsValid() {
		tokLen := len(lit)
		if tokLen == 0 {
			tokLen = len(tok.String())
		}
		endOff = min(max(sfile.Offset(pos)+tokLen, prevOff), srcLen)
	}
	*remainingBytes -= endOff - prevOff
	return endOff, *remainingBytes >= 0
}

func appendGoBlockToken(toks []goScanToken, tok gotoken.Token, lit string) ([]goScanToken, bool) {
	if tok == gotoken.SEMICOLON {
		// Normalize implicit ASI newline semicolons and explicit `;` while collapsing consecutive empties.
		if len(toks) == 0 || toks[len(toks)-1].tok == gotoken.SEMICOLON {
			return toks, true
		}
		lit = ""
	}
	toks = append(toks, goScanToken{tok: tok, lit: lit})
	return toks, len(toks) <= maxGoIdenticalBranchTokens+1
}

func finalizeGoBlockTokens(toks []goScanToken) ([]goScanToken, bool) {
	for len(toks) > 0 && toks[len(toks)-1].tok == gotoken.SEMICOLON {
		toks = toks[:len(toks)-1]
	}
	if len(toks) == 0 || len(toks) > maxGoIdenticalBranchTokens {
		return nil, false
	}
	return toks, true
}

func scanGoBlockInteriorTokens(src []byte, remainingBytes *int) ([]goScanToken, bool) {
	if remainingBytes == nil || *remainingBytes <= 0 {
		return nil, false
	}
	sfset := gotoken.NewFileSet()
	sfile := sfset.AddFile("", sfset.Base(), len(src))
	var sc scanner.Scanner
	sc.Init(sfile, src, nil, 0)

	toks := make([]goScanToken, 0, 16)
	prevOff := 0
	for *remainingBytes > 0 {
		pos, tok, lit := sc.Scan()
		var ok bool
		prevOff, ok = chargeGoScanBytes(remainingBytes, sfile, pos, tok, lit, prevOff, len(src))
		if !ok {
			return nil, false
		}
		if tok == gotoken.EOF {
			return finalizeGoBlockTokens(toks)
		}
		if tok == gotoken.ILLEGAL {
			return nil, false
		}
		toks, ok = appendGoBlockToken(toks, tok, lit)
		if !ok {
			return nil, false
		}
	}
	return nil, false
}

func goBlocksNonEmptyAndValid(body1, body2 *ast.BlockStmt) bool {
	return body1 != nil && body2 != nil &&
		len(body1.List) > 0 && len(body2.List) > 0 &&
		body1.Lbrace.IsValid() && body1.Rbrace.IsValid() &&
		body2.Lbrace.IsValid() && body2.Rbrace.IsValid()
}

func (a *goASTAnalyzer) blockInteriorSpan(body *ast.BlockStmt) (int, int, bool) {
	tf := a.fset.File(body.Lbrace)
	if tf == nil {
		return 0, 0, false
	}
	start := tf.Offset(body.Lbrace) + 1
	end := tf.Offset(body.Rbrace)
	if start < 0 || start >= end || end > len(a.srcBytes) || end-start > maxGoIdenticalBranchBytes {
		return 0, 0, false
	}
	return start, end, true
}

func (a *goASTAnalyzer) blocksIdentical(body1, body2 *ast.BlockStmt) bool {
	if a.remainingBranchBytes <= 0 || !goBlocksNonEmptyAndValid(body1, body2) {
		return false
	}
	s1, e1, ok1 := a.blockInteriorSpan(body1)
	s2, e2, ok2 := a.blockInteriorSpan(body2)
	if !ok1 || !ok2 {
		return false
	}
	toks1, ok1 := scanGoBlockInteriorTokens(a.srcBytes[s1:e1:e1], &a.remainingBranchBytes)
	if !ok1 {
		return false
	}
	toks2, ok2 := scanGoBlockInteriorTokens(a.srcBytes[s2:e2:e2], &a.remainingBranchBytes)
	if !ok2 {
		return false
	}
	return slices.Equal(toks1, toks2)
}

func goCalleeName(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name, true
	case *ast.SelectorExpr:
		var parts []string
		for cur := expr; ; {
			switch c := cur.(type) {
			case *ast.SelectorExpr:
				if c.Sel == nil {
					return "", false
				}
				parts = append(parts, c.Sel.Name)
				cur = c.X
			case *ast.Ident:
				parts = append(parts, c.Name)
				slices.Reverse(parts)
				return strings.Join(parts, "."), true
			default:
				return "", false
			}
		}
	default:
		return "", false
	}
}

func matchGoPassthroughWrapper(relPath string, fset *gotoken.FileSet, fn *ast.FuncDecl) (RedundancyPattern, bool) {
	if fn.Recv != nil || fn.Body == nil || fn.Name == nil || fn.Type == nil || fn.Type.TypeParams != nil {
		return RedundancyPattern{}, false
	}
	name := fn.Name.Name
	if len(name) == 0 || name[0] < 'a' || name[0] > 'z' || isExcludedHelperName(name, langGo) {
		return RedundancyPattern{}, false
	}
	if len(fn.Body.List) != 1 {
		return RedundancyPattern{}, false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return RedundancyPattern{}, false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok {
		return RedundancyPattern{}, false
	}
	callee, ok := goCalleeName(call.Fun)
	if !ok || callee == name {
		return RedundancyPattern{}, false
	}

	var params []paramSpec
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if len(field.Names) == 0 {
				return RedundancyPattern{}, false
			}
			_, isVariadic := field.Type.(*ast.Ellipsis)
			for _, ident := range field.Names {
				if ident == nil || ident.Name == "_" {
					return RedundancyPattern{}, false
				}
				params = append(params, paramSpec{name: ident.Name, variadic: isVariadic})
			}
		}
	}

	if len(call.Args) != len(params) {
		return RedundancyPattern{}, false
	}
	hasVariadicParam := len(params) > 0 && params[len(params)-1].variadic
	if call.Ellipsis.IsValid() != hasVariadicParam {
		return RedundancyPattern{}, false
	}
	for i, p := range params {
		argIdent, ok := call.Args[i].(*ast.Ident)
		if !ok || argIdent.Name != p.name {
			return RedundancyPattern{}, false
		}
	}

	return RedundancyPattern{
		RuleID:    RuleEmptyPassthroughWrapper,
		Path:      relPath,
		StartLine: goASTLine(fset, fn.Pos()),
		EndLine:   goASTLine(fset, fn.Body.Rbrace),
		Summary:   formatPassthroughSummary(name, callee),
	}, true
}
