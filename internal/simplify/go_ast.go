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

const maxGoIdenticalBranchTokens = 256

// analyzeGoFileAST parses a single Go source file once via Go stdlib go/parser
// and executes Detectors 2 (complexity), 3 Pass 1 (unused private helpers), and
// 4 (redundancy) directly on the resulting AST without hand-rolled Go token scanning.
// Malformed Go sources fail closed with zero panics and zero false positives.
func analyzeGoFileAST(
	relPath string,
	content string,
	isProd bool,
) ([]ComplexityHotspot, []RedundancyPattern, []privateHelperDef) {
	fset := gotoken.NewFileSet()
	file, parseErr := parser.ParseFile(fset, relPath, content, parser.ParseComments|parser.SkipObjectResolution)
	if parseErr != nil || file == nil {
		return nil, nil, nil
	}

	var (
		hotspots     []ComplexityHotspot
		redundancies []RedundancyPattern
		helperDefs   []privateHelperDef
	)

	var dirLines []int
	if isProd {
		dirLines = collectGoDirectiveLines(fset, file, content)
	}
	dirIdx := 0

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name == nil {
				continue
			}
			name := d.Name.Name
			startLine := goASTLine(fset, d.Pos())

			if d.Body != nil {
				// Detector 2: Structural complexity for top-level functions and methods.
				endLine := goASTLine(fset, d.Body.Rbrace)
				maxNesting, branches := measureGoBlockComplexity(d.Body)
				hotspots = appendComplexityHotspot(hotspots, relPath, name, startLine, endLine, maxNesting, branches)

				// Detector 4: If/else redundancies inside function body.
				walkGoRedundancyStmts(relPath, fset, content, d.Body.List, &redundancies)

				// Detector 4: Empty passthrough wrapper for unexported free functions.
				if rp, ok := matchGoPassthroughWrapper(relPath, fset, d); ok {
					redundancies = append(redundancies, rp)
				}
			}

			// Detector 3 Pass 1: Unexported free helper functions (including bodyless extern decls).
			if isProd && d.Recv == nil && len(name) > 0 && name[0] >= 'a' && name[0] <= 'z' && !isExcludedHelperName(name, langGo) {
				if !hasGoPrecedingDirective(fset, file, content, dirLines, &dirIdx, startLine) {
					helperDefs = append(helperDefs, privateHelperDef{
						path:   relPath,
						symbol: strings.Clone(name),
						line:   startLine,
					})
				}
			}

		case *ast.GenDecl:
			if d.Tok != gotoken.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					if fl, ok := val.(*ast.FuncLit); ok && fl.Body != nil {
						if i < len(vs.Names) && vs.Names[i] != nil {
							startLine := goASTLine(fset, fl.Pos())
							endLine := goASTLine(fset, fl.Body.Rbrace)
							maxNesting, branches := measureGoBlockComplexity(fl.Body)
							hotspots = appendComplexityHotspot(hotspots, relPath, vs.Names[i].Name, startLine, endLine, maxNesting, branches)
						}
					}
					walkGoRedundancyNode(relPath, fset, content, val, &redundancies)
				}
			}
		}
	}

	return hotspots, redundancies, helperDefs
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

func walkGoRedundancyNode(relPath string, fset *gotoken.FileSet, content string, node ast.Node, out *[]RedundancyPattern) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.BlockStmt:
			walkGoRedundancyStmts(relPath, fset, content, x.List, out)
			return false
		case *ast.CaseClause:
			for _, expr := range x.List {
				walkGoRedundancyNode(relPath, fset, content, expr, out)
			}
			walkGoRedundancyStmts(relPath, fset, content, x.Body, out)
			return false
		case *ast.CommClause:
			walkGoRedundancyNode(relPath, fset, content, x.Comm, out)
			walkGoRedundancyStmts(relPath, fset, content, x.Body, out)
			return false
		case *ast.IfStmt:
			if matched, _ := checkGoIfRedundancy(relPath, fset, content, x, nil, out); !matched {
				walkGoIfChildren(relPath, fset, content, x, out)
			}
			return false
		}
		return true
	})
}

func walkGoRedundancyStmts(relPath string, fset *gotoken.FileSet, content string, stmts []ast.Stmt, out *[]RedundancyPattern) {
	for k := 0; k < len(stmts); k++ {
		if ifStmt, ok := stmts[k].(*ast.IfStmt); ok {
			var nextStmt ast.Stmt
			if k+1 < len(stmts) {
				nextStmt = stmts[k+1]
			}
			if matched, consumedNext := checkGoIfRedundancy(relPath, fset, content, ifStmt, nextStmt, out); matched {
				if consumedNext {
					k++
				}
				continue
			}
			walkGoIfChildren(relPath, fset, content, ifStmt, out)
			continue
		}
		walkGoRedundancyNode(relPath, fset, content, stmts[k], out)
	}
}

func walkGoIfChildren(relPath string, fset *gotoken.FileSet, content string, ifStmt *ast.IfStmt, out *[]RedundancyPattern) {
	for cur := ifStmt; cur != nil; {
		walkGoRedundancyNode(relPath, fset, content, cur.Init, out)
		walkGoRedundancyNode(relPath, fset, content, cur.Cond, out)
		if cur.Body != nil {
			walkGoRedundancyStmts(relPath, fset, content, cur.Body.List, out)
		}
		switch e := cur.Else.(type) {
		case *ast.IfStmt:
			// Never evaluate chained `else if` as a standalone Form A/B/identical root.
			cur = e
		case *ast.BlockStmt:
			walkGoRedundancyStmts(relPath, fset, content, e.List, out)
			cur = nil
		default:
			walkGoRedundancyNode(relPath, fset, content, e, out)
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

func checkGoIfRedundancy(
	relPath string,
	fset *gotoken.FileSet,
	content string,
	ifStmt *ast.IfStmt,
	nextStmt ast.Stmt,
	out *[]RedundancyPattern,
) (matched bool, consumedNext bool) {
	elseBlock, hasElseBlock := ifStmt.Else.(*ast.BlockStmt)

	if boolVal, ok := matchGoBoolReturnBlock(ifStmt.Body); ok {
		opp := oppositeBool(boolVal)
		if hasElseBlock {
			if boolVal2, ok2 := matchGoBoolReturnBlock(elseBlock); ok2 && boolVal2 == opp {
				*out = append(*out, RedundancyPattern{
					RuleID:    RuleRedundantBoolReturn,
					Path:      relPath,
					StartLine: goASTLine(fset, ifStmt.If),
					EndLine:   goASTLine(fset, elseBlock.Rbrace),
					Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } else { return %s }`): return the condition directly", boolVal, opp),
				})
				return true, false
			}
		} else if ifStmt.Else == nil && nextStmt != nil {
			if boolVal2, ok2 := matchGoBoolReturnStmt(nextStmt); ok2 && boolVal2 == opp {
				*out = append(*out, RedundancyPattern{
					RuleID:    RuleRedundantBoolReturn,
					Path:      relPath,
					StartLine: goASTLine(fset, ifStmt.If),
					EndLine:   goASTLine(fset, nextStmt.End()),
					Summary:   fmt.Sprintf("Redundant boolean return (`if ... { return %s } return %s`): return the condition directly", boolVal, opp),
				})
				return true, true
			}
		}
	}

	if hasElseBlock && goBlocksIdentical(fset, content, ifStmt.Body, elseBlock) {
		*out = append(*out, RedundancyPattern{
			RuleID:    RuleIdenticalIfElseBranch,
			Path:      relPath,
			StartLine: goASTLine(fset, ifStmt.If),
			EndLine:   goASTLine(fset, elseBlock.Rbrace),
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

func scanGoBlockInteriorTokens(src []byte) ([]goScanToken, bool) {
	sfset := gotoken.NewFileSet()
	sfile := sfset.AddFile("", sfset.Base(), len(src))
	var sc scanner.Scanner
	sc.Init(sfile, src, nil, 0)

	toks := make([]goScanToken, 0, 16)
	for {
		_, tok, lit := sc.Scan()
		if tok == gotoken.EOF {
			break
		}
		if tok == gotoken.ILLEGAL {
			return nil, false
		}
		if tok == gotoken.SEMICOLON {
			// Normalize implicit ASI newline semicolons and explicit `;` while collapsing consecutive empties.
			if len(toks) == 0 || toks[len(toks)-1].tok == gotoken.SEMICOLON {
				continue
			}
			lit = ""
		}
		toks = append(toks, goScanToken{tok: tok, lit: lit})
		if len(toks) > maxGoIdenticalBranchTokens+1 {
			return nil, false
		}
	}
	for len(toks) > 0 && toks[len(toks)-1].tok == gotoken.SEMICOLON {
		toks = toks[:len(toks)-1]
	}
	if len(toks) == 0 || len(toks) > maxGoIdenticalBranchTokens {
		return nil, false
	}
	return toks, true
}

func goBlocksIdentical(fset *gotoken.FileSet, content string, body1, body2 *ast.BlockStmt) bool {
	if body1 == nil || body2 == nil || len(body1.List) == 0 || len(body2.List) == 0 {
		return false
	}
	if !body1.Lbrace.IsValid() || !body1.Rbrace.IsValid() || !body2.Lbrace.IsValid() || !body2.Rbrace.IsValid() {
		return false
	}
	tf := fset.File(body1.Lbrace)
	if tf == nil {
		return false
	}
	s1, e1 := tf.Offset(body1.Lbrace)+1, tf.Offset(body1.Rbrace)
	s2, e2 := tf.Offset(body2.Lbrace)+1, tf.Offset(body2.Rbrace)
	if s1 < 0 || s1 >= e1 || e1 > len(content) || s2 < 0 || s2 >= e2 || e2 > len(content) {
		return false
	}
	toks1, ok1 := scanGoBlockInteriorTokens([]byte(content[s1:e1]))
	if !ok1 {
		return false
	}
	toks2, ok2 := scanGoBlockInteriorTokens([]byte(content[s2:e2]))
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
