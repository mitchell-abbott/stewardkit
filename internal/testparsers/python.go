package testparsers

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// IsPythonTestFile reports whether path matches Python test file naming
// conventions (test_*.py or *_test.py).
func IsPythonTestFile(path, relPosix string) bool {
	_ = relPosix
	name := filepath.Base(path)
	return strings.HasSuffix(name, ".py") &&
		(strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py"))
}

var (
	pyTestCaseBaseNames = map[string]bool{
		"TestCase":                true,
		"IsolatedAsyncioTestCase": true,
	}
	pyDefHeaderRE    = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyClassHeaderRE  = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)`)
	pyOptOutAssignRE = regexp.MustCompile(`^__test__\s*(?::[^=]+)?=\s*(False|True)\b`)
	pyWithAsRE       = regexp.MustCompile(`^\s*with\s+(.+?)\s+as\s+([(\s*]*[A-Za-z_][A-Za-z0-9_,\s()*]*)\s*:\s*$`)
	pyIdentOnlyRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type pyDiscoveredTest struct {
	name          string
	startLine     int
	bodyStartLine int
	endLine       int
	inlineBody    string
	params        []string
}

type pyScanResult struct {
	lines          []string
	inTripleLine   []bool
	topLevelLines  []int
	tests          []pyDiscoveredTest
	parseErr       string
	budgetExceeded bool
}

type pyBlockKind uint8

const (
	pyBlockClass pyBlockKind = iota
	pyBlockFunc
)

type pyBlock struct {
	kind         pyBlockKind
	indent       int
	isTest       bool
	optedOut     bool
	scope        *ScopeNode
	firstTestIdx int
	testIdx      int
}

func pyIndentCol(line string) int {
	col := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			col++
		case '\t':
			col = (col/8 + 1) * 8
		default:
			return col
		}
	}
	return col
}

func pySkipSingleQuoted(line string, start int) int {
	q := line[start]
	for i := start + 1; i < len(line); {
		if line[i] == '\\' && i+1 < len(line) {
			i += 2
			continue
		}
		if line[i] == q {
			return i + 1
		}
		i++
	}
	return len(line)
}

// pyScanPhysicalLine scans one physical Python line, tracking multi-line
// triple-quoted strings, paren/bracket/brace balance, `#` comments, and
// trailing `\` continuations. It returns code-only text with string bodies
// masked to spaces and comments stripped, plus the `#` comment offset (or len).
func pyScanPhysicalLine(line string, tripleQuote byte, parenDepth int) (codeLine string, commentEnd int, nextTriple byte, nextDepth int, lineCont bool, closeErr bool) {
	var b strings.Builder
	b.Grow(len(line))
	n := len(line)
	commentEnd = n
	for i := 0; i < n; {
		if tripleQuote != 0 {
			if line[i] == '\\' && i+1 < n {
				b.WriteString("  ")
				i += 2
				continue
			}
			if i+2 < n && line[i] == tripleQuote && line[i+1] == tripleQuote && line[i+2] == tripleQuote {
				b.WriteString("   ")
				tripleQuote = 0
				i += 3
				continue
			}
			b.WriteByte(' ')
			i++
			continue
		}

		ch := line[i]
		if ch == '#' {
			commentEnd = i
			break
		}
		if ch == '"' || ch == '\'' {
			if i+2 < n && line[i+1] == ch && line[i+2] == ch {
				tripleQuote = ch
				b.WriteString("   ")
				i += 3
				continue
			}
			end := pySkipSingleQuoted(line, i)
			for k := i; k < end; k++ {
				b.WriteByte(' ')
			}
			i = end
			continue
		}

		switch ch {
		case '(', '[', '{':
			parenDepth++
		case ')', ']', '}':
			parenDepth--
			if parenDepth < 0 {
				closeErr = true
			}
		}
		b.WriteByte(ch)
		i++
	}

	code := b.String()
	trimmed := strings.TrimRight(code, " \t")
	if tripleQuote == 0 && strings.HasSuffix(trimmed, `\`) {
		slashes := 0
		for j := len(trimmed) - 1; j >= 0 && trimmed[j] == '\\'; j-- {
			slashes++
		}
		if slashes%2 == 1 {
			lineCont = true
			code = trimmed[:len(trimmed)-1]
		}
	}
	return code, commentEnd, tripleQuote, parenDepth, lineCont, closeErr
}

func pySplitTopLevelCommas(s string) []string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		if matchingCloseParen(s, 0) == len(s)-1 {
			s = strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	tail := strings.TrimSpace(s[start:])
	if tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

func matchingCloseParen(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func pyExtractParamNames(paramsText string) []string {
	var params []string
	for _, raw := range pySplitTopLevelCommas(paramsText) {
		p := strings.TrimSpace(strings.TrimLeft(raw, "*"))
		if p == "" || p == "/" {
			continue
		}
		if idx := strings.IndexAny(p, ":="); idx >= 0 {
			p = strings.TrimSpace(p[:idx])
		}
		if p == "" || p == "self" || p == "cls" || !pyIdentOnlyRE.MatchString(p) {
			continue
		}
		params = append(params, p)
	}
	return params
}

func pyExtractBaseNames(basesText string) []string {
	var names []string
	for _, raw := range pySplitTopLevelCommas(basesText) {
		if strings.ContainsRune(raw, '=') {
			continue
		}
		if idx := strings.IndexByte(raw, '['); idx >= 0 {
			raw = raw[:idx]
		}
		raw = strings.TrimSpace(raw)
		if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
			raw = raw[dot+1:]
		}
		if pyIdentOnlyRE.MatchString(raw) {
			names = append(names, raw)
		}
	}
	return names
}

func pyParseDefHeader(header string) (name string, params []string, colonIdx int, ok bool) {
	m := pyDefHeaderRE.FindStringSubmatchIndex(header)
	if m == nil {
		return "", nil, -1, false
	}
	name = header[m[2]:m[3]]
	openParen := m[1] - 1
	closeParen := matchingCloseParen(header, openParen)
	if closeParen < 0 {
		return "", nil, -1, false
	}
	colonRel := strings.IndexByte(header[closeParen+1:], ':')
	if colonRel < 0 {
		return "", nil, -1, false
	}
	params = pyExtractParamNames(header[openParen+1 : closeParen])
	return name, params, closeParen + 1 + colonRel, true
}

func pyParseClassHeader(header string) (name string, bases []string, inlineBody string, ok bool) {
	m := pyClassHeaderRE.FindStringSubmatchIndex(header)
	if m == nil {
		return "", nil, "", false
	}
	name = header[m[2]:m[3]]
	rest := strings.TrimSpace(header[m[1]:])
	if strings.HasPrefix(rest, "[") {
		if closeBrack := matchingCloseParen(rest, 0); closeBrack >= 0 {
			rest = strings.TrimSpace(rest[closeBrack+1:])
		}
	}
	if strings.HasPrefix(rest, "(") {
		closeParen := matchingCloseParen(rest, 0)
		if closeParen < 0 {
			return "", nil, "", false
		}
		bases = pyExtractBaseNames(rest[1:closeParen])
		rest = strings.TrimSpace(rest[closeParen+1:])
	}
	if !strings.HasPrefix(rest, ":") {
		return "", nil, "", false
	}
	return name, bases, strings.TrimSpace(rest[1:]), true
}

type pyParserState struct {
	blocks         []pyBlock
	indentStack    []int
	knownTestCases map[string]bool
	prefixCache    map[*ScopeNode]string
	budget         TestOutputBudget
	tests          []pyDiscoveredTest
	budgetExceeded bool
}

func newPyParserState() *pyParserState {
	known := make(map[string]bool, len(pyTestCaseBaseNames)+4)
	for k := range pyTestCaseBaseNames {
		known[k] = true
	}
	return &pyParserState{
		indentStack:    []int{0},
		knownTestCases: known,
		prefixCache:    make(map[*ScopeNode]string),
		budget:         NewTestOutputBudget(),
	}
}

func (s *pyParserState) popBlocksTo(indent, prevLine int) {
	for len(s.blocks) > 0 && s.blocks[len(s.blocks)-1].indent >= indent {
		b := s.blocks[len(s.blocks)-1]
		s.blocks = s.blocks[:len(s.blocks)-1]
		if b.kind == pyBlockFunc && b.testIdx >= 0 && b.testIdx < len(s.tests) {
			s.tests[b.testIdx].endLine = prevLine
		}
		if b.kind == pyBlockClass && b.optedOut && b.firstTestIdx < len(s.tests) {
			s.tests = s.tests[:b.firstTestIdx]
		}
	}
}

func (s *pyParserState) updateIndent(indent int) bool {
	top := s.indentStack[len(s.indentStack)-1]
	if indent > top {
		s.indentStack = append(s.indentStack, indent)
		return true
	}
	for len(s.indentStack) > 1 && indent < s.indentStack[len(s.indentStack)-1] {
		s.indentStack = s.indentStack[:len(s.indentStack)-1]
	}
	return indent == s.indentStack[len(s.indentStack)-1]
}

func (s *pyParserState) inFunc() bool {
	for _, b := range s.blocks {
		if b.kind == pyBlockFunc {
			return true
		}
	}
	return false
}

func (s *pyParserState) activeClassBlock() *pyBlock {
	if len(s.blocks) == 0 {
		return nil
	}
	top := &s.blocks[len(s.blocks)-1]
	if top.kind == pyBlockClass {
		return top
	}
	return nil
}

func (s *pyParserState) handleClassHeader(trimmed string, indent, startLine int) string {
	name, bases, inlineBody, ok := pyParseClassHeader(trimmed)
	if !ok {
		return fmt.Sprintf("invalid class definition on line %d", startLine)
	}
	isTC := false
	for _, base := range bases {
		if s.knownTestCases[base] {
			isTC = true
			break
		}
	}
	if isTC {
		s.knownTestCases[name] = true
	}
	if inlineBody != "" {
		return ""
	}
	parent := s.activeClassBlock()
	eligible := !s.inFunc() && (parent == nil || (parent.isTest && !parent.optedOut)) &&
		(strings.HasPrefix(name, "Test") || isTC)
	var scope *ScopeNode
	if eligible {
		var parentScope *ScopeNode
		if parent != nil {
			parentScope = parent.scope
		}
		scope = PushScope(parentScope, name)
	}
	s.blocks = append(s.blocks, pyBlock{
		kind:         pyBlockClass,
		indent:       indent,
		isTest:       eligible,
		scope:        scope,
		firstTestIdx: len(s.tests),
		testIdx:      -1,
	})
	return ""
}

func (s *pyParserState) handleDefHeader(trimmed, rawEndLine string, indent, startLine, endLine int) string {
	name, params, colonIdx, ok := pyParseDefHeader(trimmed)
	if !ok {
		return fmt.Sprintf("invalid function definition on line %d", startLine)
	}
	hasInline := strings.TrimSpace(trimmed[colonIdx+1:]) != ""
	inlineBody := ""
	if hasInline {
		rawTrimmed := strings.TrimSpace(rawEndLine)
		if startLine == endLine && colonIdx < len(rawTrimmed) {
			inlineBody = strings.TrimSpace(rawTrimmed[colonIdx+1:])
		} else if c := strings.IndexByte(rawTrimmed, ':'); c >= 0 {
			inlineBody = strings.TrimSpace(rawTrimmed[c+1:])
		}
	}
	parent := s.activeClassBlock()
	eligible := !s.inFunc() && strings.HasPrefix(name, "test_") &&
		(parent == nil || (parent.isTest && !parent.optedOut))
	testIdx := -1
	if eligible {
		var qual string
		if parent != nil && parent.scope != nil {
			if !s.budget.ReserveQualified(parent.scope.JoinedLen(1), 1, len(name)) {
				s.budgetExceeded = true
				return ""
			}
			qual = parent.scope.JoinCached(".", s.prefixCache) + "." + name
		} else {
			if !s.budget.Reserve(len(name)) {
				s.budgetExceeded = true
				return ""
			}
			qual = name
		}
		testIdx = len(s.tests)
		s.tests = append(s.tests, pyDiscoveredTest{
			name:          qual,
			startLine:     startLine,
			bodyStartLine: endLine + 1,
			endLine:       endLine,
			inlineBody:    inlineBody,
			params:        params,
		})
	}
	if !hasInline {
		s.blocks = append(s.blocks, pyBlock{kind: pyBlockFunc, indent: indent, testIdx: testIdx})
	}
	return ""
}

func (s *pyParserState) handleHeader(header, rawEndLine string, indent, startLine, endLine int) string {
	trimmed := strings.TrimSpace(header)
	if strings.HasPrefix(trimmed, "class ") || strings.HasPrefix(trimmed, "class\t") {
		return s.handleClassHeader(trimmed, indent, startLine)
	}
	return s.handleDefHeader(trimmed, rawEndLine, indent, startLine, endLine)
}

func isPyHeaderLead(trimmed string) bool {
	return strings.HasPrefix(trimmed, "def ") ||
		strings.HasPrefix(trimmed, "def\t") ||
		strings.HasPrefix(trimmed, "async def ") ||
		strings.HasPrefix(trimmed, "async def\t") ||
		strings.HasPrefix(trimmed, "class ") ||
		strings.HasPrefix(trimmed, "class\t")
}

func (s *pyParserState) dispatchHeader(header, rawEndLine string, indent, startLine, endLine int, res *pyScanResult) bool {
	if res.parseErr = s.handleHeader(header, rawEndLine, indent, startLine, endLine); res.parseErr != "" {
		return true
	}
	if s.budgetExceeded {
		res.budgetExceeded = true
		return true
	}
	return false
}

func finalizePyScan(st *pyParserState, res *pyScanResult, tripleQuote byte, parenDepth int, collectingHeader bool, headerStartLine, lineCount int) {
	switch {
	case tripleQuote != 0:
		res.parseErr = "unclosed triple-quoted string"
	case parenDepth != 0:
		res.parseErr = "unclosed delimiter"
	case collectingHeader:
		res.parseErr = fmt.Sprintf("incomplete header starting on line %d", headerStartLine)
	default:
		st.popBlocksTo(0, lineCount)
		res.tests = st.tests
	}
}

func pyParseAndDiscover(source string) pyScanResult {
	lines := strings.Split(normalizeTestSource(source), "\n")
	res := pyScanResult{
		lines:        make([]string, len(lines)),
		inTripleLine: make([]bool, len(lines)),
	}
	st := newPyParserState()

	var tripleQuote byte
	var parenDepth, headerIndent, headerStartLine int
	var lineCont, collectingHeader bool
	var headerBuf strings.Builder

	for i, rawLine := range lines {
		lineno := i + 1
		wasCont := tripleQuote != 0 || parenDepth > 0 || lineCont
		if tripleQuote != 0 {
			res.inTripleLine[i] = true
		}
		codeLine, commentEnd, nextTriple, nextDepth, nextCont, closeErr := pyScanPhysicalLine(rawLine, tripleQuote, parenDepth)
		if closeErr {
			res.parseErr = fmt.Sprintf("unmatched closing delimiter on line %d", lineno)
			return res
		}
		res.lines[i] = rawLine[:commentEnd]
		tripleQuote, parenDepth, lineCont = nextTriple, nextDepth, nextCont
		complete := tripleQuote == 0 && parenDepth == 0 && !lineCont

		if collectingHeader {
			headerBuf.WriteByte(' ')
			headerBuf.WriteString(strings.TrimSpace(codeLine))
			if complete {
				collectingHeader = false
				if st.dispatchHeader(headerBuf.String(), res.lines[i], headerIndent, headerStartLine, lineno, &res) {
					return res
				}
			}
			continue
		}
		trimmed := strings.TrimSpace(codeLine)
		if wasCont || trimmed == "" {
			continue
		}

		indent := pyIndentCol(rawLine)
		if !st.updateIndent(indent) {
			res.parseErr = fmt.Sprintf("unindent does not match any outer indentation level on line %d", lineno)
			return res
		}
		st.popBlocksTo(indent, i)

		if isPyHeaderLead(trimmed) {
			if complete {
				if st.dispatchHeader(trimmed, res.lines[i], indent, lineno, lineno, &res) {
					return res
				}
				continue
			}
			collectingHeader, headerIndent, headerStartLine = true, indent, lineno
			headerBuf.Reset()
			headerBuf.WriteString(trimmed)
			continue
		}

		if cls := st.activeClassBlock(); cls != nil {
			if m := pyOptOutAssignRE.FindStringSubmatch(trimmed); m != nil {
				cls.optedOut = m[1] == "False"
			}
			continue
		}
		if len(st.blocks) == 0 && indent == 0 {
			res.topLevelLines = append(res.topLevelLines, i)
		}
	}

	finalizePyScan(st, &res, tripleQuote, parenDepth, collectingHeader, headerStartLine, len(lines))
	return res
}

type pyTempUndo struct {
	key     string
	prev    bool
	existed bool
}

type pyDocUndo struct {
	key     string
	prev    string
	existed bool
}

type pyScopeJournal struct {
	tempVars map[string]bool
	docVars  map[string]string
	tempLog  []pyTempUndo
	docLog   []pyDocUndo
}

func (j *pyScopeJournal) setTemp(key string) {
	prevT, hadT := j.tempVars[key]
	j.tempLog = append(j.tempLog, pyTempUndo{key: key, prev: prevT, existed: hadT})
	j.tempVars[key] = true
	if prevD, hadD := j.docVars[key]; hadD {
		j.docLog = append(j.docLog, pyDocUndo{key: key, prev: prevD, existed: true})
		delete(j.docVars, key)
	}
}

func (j *pyScopeJournal) apply(key string, val docBindingValue) {
	switch val.kind {
	case docBindingTemp:
		j.setTemp(key)
	case docBindingDoc:
		prevD, hadD := j.docVars[key]
		j.docLog = append(j.docLog, pyDocUndo{key: key, prev: prevD, existed: hadD})
		j.docVars[key] = val.docRef
		if prevT, hadT := j.tempVars[key]; hadT {
			j.tempLog = append(j.tempLog, pyTempUndo{key: key, prev: prevT, existed: true})
			delete(j.tempVars, key)
		}
	default:
		if prevT, hadT := j.tempVars[key]; hadT {
			j.tempLog = append(j.tempLog, pyTempUndo{key: key, prev: prevT, existed: true})
			delete(j.tempVars, key)
		}
		if prevD, hadD := j.docVars[key]; hadD {
			j.docLog = append(j.docLog, pyDocUndo{key: key, prev: prevD, existed: true})
			delete(j.docVars, key)
		}
	}
}

func (j *pyScopeJournal) rollback() {
	for i := len(j.tempLog) - 1; i >= 0; i-- {
		u := j.tempLog[i]
		if u.existed {
			j.tempVars[u.key] = u.prev
		} else {
			delete(j.tempVars, u.key)
		}
	}
	for i := len(j.docLog) - 1; i >= 0; i-- {
		u := j.docLog[i]
		if u.existed {
			j.docVars[u.key] = u.prev
		} else {
			delete(j.docVars, u.key)
		}
	}
	j.tempLog = j.tempLog[:0]
	j.docLog = j.docLog[:0]
}

func pyApplyTargets(targets []string, val docBindingValue, applyFn func(name string, val docBindingValue)) {
	for _, target := range targets {
		name := strings.TrimSpace(strings.TrimLeft(target, "*"))
		if name != "" && name != "_" && pyIdentOnlyRE.MatchString(name) {
			applyFn(name, val)
		}
	}
}

func pyTrackStmtBindings(
	stmt, maskedStmt string,
	opStart, opEnd int,
	hasAssign bool,
	spec DocReaderLangSpec,
	relFile string,
	tempVars map[string]bool,
	docVars map[string]string,
	applyFn func(name string, val docBindingValue),
) {
	if m := pyWithAsRE.FindStringSubmatchIndex(maskedStmt); m != nil {
		val := classifyDocReaderBinding(stmt[m[2]:m[3]], maskedStmt[m[2]:m[3]], spec, relFile, tempVars, docVars)
		pyApplyTargets(pySplitTopLevelCommas(maskedStmt[m[4]:m[5]]), val, applyFn)
		return
	}
	if !hasAssign {
		return
	}
	lhs := strings.TrimSpace(maskedStmt[:opStart])
	rhs := stmt[opEnd:]
	maskedRHS := maskedStmt[opEnd:]
	if strings.ContainsRune(lhs, ',') {
		lhsTargets := pySplitTopLevelCommas(lhs)
		rhsItems := pySplitTopLevelCommas(rhs)
		maskedRHSItems := pySplitTopLevelCommas(maskedRHS)
		if len(lhsTargets) == len(rhsItems) && len(rhsItems) == len(maskedRHSItems) {
			vals := make([]docBindingValue, len(rhsItems))
			for i := range rhsItems {
				vals[i] = classifyDocReaderBinding(rhsItems[i], maskedRHSItems[i], spec, relFile, tempVars, docVars)
			}
			for i, target := range lhsTargets {
				name := strings.TrimSpace(strings.TrimLeft(target, "*"))
				if name != "" && name != "_" && pyIdentOnlyRE.MatchString(name) {
					applyFn(name, vals[i])
				}
			}
			return
		}
		val := classifyDocReaderBinding(rhs, maskedRHS, spec, relFile, tempVars, docVars)
		pyApplyTargets(lhsTargets, val, applyFn)
		return
	}
	if rawVar, rhsVal, maskedRHSVal, ok := extractBinding(stmt, maskedStmt, spec, opStart, opEnd, true); ok {
		val := classifyDocReaderBinding(rhsVal, maskedRHSVal, spec, relFile, tempVars, docVars)
		applyFn(normalizeVar(rawVar, spec.CaseInsensitive), val)
	}
}

func pyScanDocReaders(scan pyScanResult, relFile string) []DocReaderFinding {
	spec := DocReaderSpecs["Python"]
	modTemp := make(map[string]bool)
	modDoc := make(map[string]string)
	modApply := func(name string, val docBindingValue) {
		applyDocReaderBinding(name, val, modTemp, modDoc)
	}

	for _, idx := range scan.topLevelLines {
		line := scan.lines[idx]
		if strings.TrimSpace(line) == "" {
			continue
		}
		masked := maskQuotedStrings(line, spec.CommentStyle, false)
		opStart, opEnd, hasAssign := findAssignmentSplitIndex(masked)
		pyTrackStmtBindings(line, masked, opStart, opEnd, hasAssign, spec, relFile, modTemp, modDoc, modApply)
	}

	findings := []DocReaderFinding{}
	journal := pyScopeJournal{tempVars: modTemp, docVars: modDoc}
	for _, test := range scan.tests {
		for _, p := range test.params {
			journal.setTemp(p)
		}
		sc := docReaderScanCtx{
			lines:    scan.lines,
			spec:     spec,
			relFile:  relFile,
			testName: test.name,
			tempVars: modTemp,
			docVars:  modDoc,
			seen:     make(map[docReaderDedupKey]bool),
			trackCustom: func(stmt, maskedStmt string, opStart, opEnd int, hasAssign bool) {
				pyTrackStmtBindings(stmt, maskedStmt, opStart, opEnd, hasAssign, spec, relFile, modTemp, modDoc, journal.apply)
			},
		}
		if test.inlineBody != "" {
			sc.scanLine(test.inlineBody, test.startLine, test.startLine-1, false)
		} else {
			for i := test.bodyStartLine - 1; i < test.endLine && i < len(scan.lines); i++ {
				if !scan.inTripleLine[i] {
					sc.scanLine(scan.lines[i], i+1, i, true)
				}
			}
		}
		findings = append(findings, sc.findings...)
		journal.rollback()
	}
	return findings
}

// DiscoverPythonTests extracts top-level test_* functions and Test* /
// unittest.TestCase (including nested) methods from the Python file at path.
func DiscoverPythonTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverPythonTestsSource(source), nil
}

// DiscoverPythonTestsSource extracts top-level test_* functions and Test* /
// unittest.TestCase (including nested) methods from Python source text.
func DiscoverPythonTestsSource(source string) DiscoveredFileTests {
	scan := pyParseAndDiscover(source)
	if scan.parseErr != "" {
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   "Python syntax error: " + scan.parseErr,
		}
	}
	if scan.budgetExceeded {
		return ExceededOutputBudgetResult()
	}
	names := make([]string, 0, len(scan.tests))
	for _, item := range scan.tests {
		names = append(names, item.name)
	}
	return DiscoveredFileTests{LiteralTests: names}
}

// DiscoverAndScanPythonSource scans Python source text once and runs both
// static test discovery and doc-reader scanning on the same parsed structure.
func DiscoverAndScanPythonSource(source, relFile string) (DiscoveredFileTests, []DocReaderFinding, error) {
	scan := pyParseAndDiscover(source)
	if scan.parseErr != "" {
		msg := "Python syntax error: " + scan.parseErr
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   msg,
		}, []DocReaderFinding{}, fmt.Errorf("%s", msg)
	}
	if scan.budgetExceeded {
		return ExceededOutputBudgetResult(), []DocReaderFinding{}, nil
	}
	names := make([]string, 0, len(scan.tests))
	for _, item := range scan.tests {
		names = append(names, item.name)
	}
	return DiscoveredFileTests{LiteralTests: names}, pyScanDocReaders(scan, relFile), nil
}

func checkPythonDocReadersSource(source, relFile string) ([]DocReaderFinding, error) {
	scan := pyParseAndDiscover(source)
	if scan.parseErr != "" {
		return nil, fmt.Errorf("Python syntax error: %s", scan.parseErr)
	}
	if scan.budgetExceeded {
		return nil, errors.New(DiscoveredOutputBudgetError)
	}
	return pyScanDocReaders(scan, relFile), nil
}

// ScanPythonFileForDocReaders scans a Python test file for reads of repository
// Markdown docs using a pure-Go Python scanner (zero Python runtime dependency).
func ScanPythonFileForDocReaders(path, relFile string) ([]DocReaderFinding, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return nil, err
	}
	return checkPythonDocReadersSource(source, relFile)
}

// ScanPythonSourceForDocReaders scans Python source text for reads of
// repository Markdown docs. Returns an empty slice if source has syntax errors
// or exceeds the discovered test output budget.
func ScanPythonSourceForDocReaders(source, relFile string) []DocReaderFinding {
	findings, err := checkPythonDocReadersSource(source, relFile)
	if err != nil {
		return []DocReaderFinding{}
	}
	return findings
}
