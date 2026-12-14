package testparsers

import (
	"path/filepath"
	"regexp"
)

var (
	scalaTestFileRE = regexp.MustCompile(`(?:Spec|Tests?|Suite)\.scala$`)

	scalaTypeKeywords = map[string]bool{
		"class":  true,
		"object": true,
		"trait":  true,
	}
	scalaDeclPrevIdents = map[string]bool{
		"def":     true,
		"val":     true,
		"var":     true,
		"class":   true,
		"object":  true,
		"trait":   true,
		"case":    true,
		"type":    true,
		"import":  true,
		"package": true,
	}
	scalaJUnitAnnotations = map[string]bool{
		"Test":              true,
		"ParameterizedTest": true,
		"RepeatedTest":      true,
		"TestFactory":       true,
		"TestTemplate":      true,
	}
	scalaDefModifiers = map[string]bool{
		"override":  true,
		"final":     true,
		"private":   true,
		"protected": true,
		"implicit":  true,
		"inline":    true,
		"lazy":      true,
		"sealed":    true,
		"abstract":  true,
	}
	scalaMUnitNameModifiers = map[string]bool{
		"only":   true,
		"ignore": true,
		"flaky":  true,
		"fail":   true,
		"tag":    true,
	}
	scalaFlatSpecVerbs = map[string]bool{
		"should": true,
		"must":   true,
		"can":    true,
	}
	scalaTypeBodyStopIdents = map[string]bool{
		"class":   true,
		"object":  true,
		"trait":   true,
		"def":     true,
		"val":     true,
		"var":     true,
		"package": true,
		"import":  true,
	}
)

type scalaRawLiteral struct {
	scope          *ScopeNode
	title          string
	budgetReserved bool
}

func scalaLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.NestedBlockComments = true
	cfg.SingleQuoteStrings = false
	cfg.RustCharAndLifetimes = true
	cfg.BacktickIdentifiers = true
	cfg.TripleQuoteStrings = true
	cfg.TripleQuoteRaw = true
	cfg.ScalaStrings = true
	return &cfg
}

// IsScalaTestFile reports whether path matches Scala test file naming conventions.
func IsScalaTestFile(path, relPosix string) bool {
	_ = relPosix
	return scalaTestFileRE.MatchString(filepath.Base(path))
}

func scalaIsMemberOrDecl(tokens []Token, idx int) bool {
	if idx == 0 {
		return false
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct && prev.Value == "." {
		return true
	}
	if prev.Kind == TokIdent && scalaDeclPrevIdents[prev.Value] {
		return true
	}
	return false
}

func scalaReadFirstArg(tokens []Token, openParenIdx int, dt *DelimTable) ([]Token, string, int) {
	var argTokens []Token
	scan := openParenIdx + 1
	total := len(tokens)
	term := ""
	for scan < total {
		tk := tokens[scan]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(", "[", "{":
				argTokens = append(argTokens, tk)
				closeIdx := dt.Match(scan)
				if closeIdx < 0 {
					return argTokens, "", total
				}
				scan = closeIdx + 1
				continue
			case ")":
				return argTokens, ")", scan
			case ",":
				return argTokens, ",", scan
			}
		}
		argTokens = append(argTokens, tk)
		scan++
	}
	return argTokens, term, scan
}

func scalaExtractTestNameArg(argTokens []Token) (string, bool) {
	if len(argTokens) == 0 {
		return "", false
	}
	if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
		return argTokens[0].Value, true
	}
	if len(argTokens) >= 3 &&
		(argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) &&
		argTokens[1].Kind == TokPunct &&
		argTokens[1].Value == "." &&
		argTokens[2].Kind == TokIdent &&
		scalaMUnitNameModifiers[argTokens[2].Value] {
		return argTokens[0].Value, true
	}
	return "", false
}

func scalaFindSuiteScopeEvents(tokens []Token, dt *DelimTable) (map[int][]string, map[int]int) {
	total := len(tokens)
	enters := make(map[int][]string)
	exits := make(map[int]int)

	idx := 0
	for idx < total {
		tk := tokens[idx]
		if tk.Kind == TokIdent &&
			(tk.Value == "describe" || tk.Value == "suite") &&
			!scalaIsMemberOrDecl(tokens, idx) &&
			idx+1 < total &&
			tokens[idx+1].Kind == TokPunct &&
			tokens[idx+1].Value == "(" {
			callIdx := idx + 1
			afterCall, hasAfterCall := dt.SkipBalanced(tokens, callIdx, "(")
			if hasAfterCall && afterCall < total {
				argTokens, _, _ := scalaReadFirstArg(tokens, callIdx, dt)
				suiteTitle, hasSuite := scalaExtractTestNameArg(argTokens)
				bodyTk := tokens[afterCall]
				if hasSuite && bodyTk.Kind == TokPunct && (bodyTk.Value == "{" || bodyTk.Value == "(") {
					if afterBody, ok := dt.SkipBalanced(tokens, afterCall, bodyTk.Value); ok {
						enters[afterCall] = append(enters[afterCall], suiteTitle)
						exits[afterBody-1]++
					}
				}
			}
			idx = callIdx + 1
			continue
		}
		idx++
	}

	return enters, exits
}

func scalaConsumeAnnotation(tokens []Token, atIdx int, dt *DelimTable) (string, bool, int) {
	total := len(tokens)
	pos := atIdx + 1
	if pos >= total || tokens[pos].Kind != TokIdent {
		return "", false, atIdx + 1
	}

	lastSeg := tokens[pos].Value
	pos++
	for pos+1 < total &&
		tokens[pos].Kind == TokPunct &&
		tokens[pos].Value == "." &&
		tokens[pos+1].Kind == TokIdent {
		lastSeg = tokens[pos+1].Value
		pos += 2
	}

	if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
		if afterArgs, ok := dt.SkipBalanced(tokens, pos, "("); ok {
			pos = afterArgs
		}
	}
	return lastSeg, true, pos
}

func scalaFindTypeBodyBrace(tokens []Token, startIdx int, dt *DelimTable) (int, bool) {
	if startIdx > dt.LastOpenBrace() {
		return 0, false
	}
	total := len(tokens)
	pos := startIdx
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "{":
				return pos, true
			case ";", "}", "=":
				return 0, false
			case "(":
				after, ok := dt.SkipBalanced(tokens, pos, "(")
				if !ok {
					return 0, false
				}
				pos = after
				continue
			case "[":
				after, ok := dt.SkipBalanced(tokens, pos, "[")
				if !ok {
					return 0, false
				}
				pos = after
				continue
			case "@":
				if pos > startIdx && tokens[pos-1].Kind == TokPunct && tokens[pos-1].Value == ")" {
					return 0, false
				}
				_, _, pos = scalaConsumeAnnotation(tokens, pos, dt)
				continue
			}
		} else if tk.Kind == TokIdent && scalaTypeBodyStopIdents[tk.Value] {
			return 0, false
		}
		pos++
	}
	return 0, false
}

// DiscoverScalaTests extracts MUnit, ScalaTest (FunSuite/FunSpec/FlatSpec), ZIO Test, and JUnit Scala tests.
func DiscoverScalaTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverScalaTestsSource(source), nil
}

// DiscoverScalaTestsSource extracts Scala tests from Scala source text.
func DiscoverScalaTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	tokens := TokenizeCFamily(source, scalaLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	suiteEnters, suiteExits := scalaFindSuiteScopeEvents(tokens, dt)
	var curSuiteScope *ScopeNode
	scopePos := 0
	advanceSuiteScope := func(target int) {
		for scopePos < target {
			if titles, ok := suiteEnters[scopePos]; ok {
				for _, title := range titles {
					curSuiteScope = PushScope(curSuiteScope, title)
				}
			}
			if popCount := suiteExits[scopePos]; popCount > 0 {
				for k := 0; k < popCount && curSuiteScope != nil; k++ {
					curSuiteScope = curSuiteScope.Parent
				}
			}
			scopePos++
		}
	}

	braceDepth := 0
	var typeDepths []int
	var typeScope *ScopeNode
	typePrefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	typeOpenBraces := make(map[int]string)
	hasJUnitTest := false
	junitDepth := -1

	var rawLiterals []scalaRawLiteral
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct && tk.Value == "{" {
			braceDepth++
			if tname, ok := typeOpenBraces[i]; ok {
				delete(typeOpenBraces, i)
				typeDepths = append(typeDepths, braceDepth)
				typeScope = PushScope(typeScope, tname)
			}
			hasJUnitTest = false
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(typeDepths) > 0 && typeDepths[len(typeDepths)-1] == braceDepth {
				typeDepths = typeDepths[:len(typeDepths)-1]
				if typeScope != nil {
					typeScope = typeScope.Parent
				}
			}
			if braceDepth > 0 {
				braceDepth--
			}
			hasJUnitTest = false
			i++
			continue
		}

		// JUnit annotation `@Test` / `@org.junit...Test`
		if tk.Kind == TokPunct && tk.Value == "@" {
			simpleName, ok, afterAnnot := scalaConsumeAnnotation(tokens, i, dt)
			if ok && scalaJUnitAnnotations[simpleName] {
				hasJUnitTest = true
				junitDepth = braceDepth
			}
			i = afterAnnot
			continue
		}

		// Type declaration `class` / `object` / `trait`
		if tk.Kind == TokIdent &&
			scalaTypeKeywords[tk.Value] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ".")) &&
			i+1 < total &&
			(tokens[i+1].Kind == TokIdent || tokens[i+1].Kind == TokBacktickIdent) {
			hasJUnitTest = false
			tname := tokens[i+1].Value
			if openBrace, ok := scalaFindTypeBodyBrace(tokens, i+2, dt); ok {
				typeOpenBraces[openBrace] = tname
			}
			i += 2
			continue
		}

		// JUnit-annotated `def <name>`
		if tk.Kind == TokIdent && tk.Value == "def" {
			if i+1 < total && (tokens[i+1].Kind == TokIdent || tokens[i+1].Kind == TokBacktickIdent) {
				if hasJUnitTest && junitDepth == braceDepth {
					fnName := tokens[i+1].Value
					if typeScope != nil {
						if !budget.ReserveQualified(typeScope.JoinedLen(1), 1, len(fnName)) {
							return ExceededOutputBudgetResult()
						}
						rawLiterals = append(rawLiterals, scalaRawLiteral{
							title:          typeScope.JoinCached(".", typePrefixCache) + "." + fnName,
							budgetReserved: true,
						})
					} else {
						if !budget.Reserve(len(fnName)) {
							return ExceededOutputBudgetResult()
						}
						rawLiterals = append(rawLiterals, scalaRawLiteral{
							title:          fnName,
							budgetReserved: true,
						})
					}
				}
			}
			hasJUnitTest = false
			if i+1 < total {
				i += 2
			} else {
				i++
			}
			continue
		}

		if hasJUnitTest && junitDepth == braceDepth {
			if tk.Kind == TokIdent && scalaDefModifiers[tk.Value] {
				i++
				continue
			}
			hasJUnitTest = false
		}

		// ScalaTest FlatSpec: `(it | they | "subject") (should | must | can) "desc" in`
		if i+3 < total &&
			((tk.Kind == TokIdent && (tk.Value == "it" || tk.Value == "they") && !scalaIsMemberOrDecl(tokens, i)) ||
				tk.Kind == TokString || tk.Kind == TokRawString) &&
			tokens[i+1].Kind == TokIdent &&
			scalaFlatSpecVerbs[tokens[i+1].Value] &&
			(tokens[i+2].Kind == TokString || tokens[i+2].Kind == TokRawString || tokens[i+2].Kind == TokTemplateDynamic) &&
			tokens[i+3].Kind == TokIdent &&
			tokens[i+3].Value == "in" {
			descTk := tokens[i+2]
			if descTk.Kind == TokString || descTk.Kind == TokRawString {
				if len(suiteEnters) > 0 {
					advanceSuiteScope(i)
				}
				rawLiterals = append(rawLiterals, scalaRawLiteral{
					scope: curSuiteScope,
					title: descTk.Value,
				})
			} else {
				dynamicCount++
			}
			i += 4
			continue
		}

		// MUnit / ScalaTest FunSuite / FunSpec / ZIO Test: `test(...)`, `property(...)`, `it(...)`, `ignore(...)`
		if tk.Kind == TokIdent &&
			(tk.Value == "test" || tk.Value == "property" || tk.Value == "it" || tk.Value == "ignore") &&
			!scalaIsMemberOrDecl(tokens, i) &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct &&
			tokens[i+1].Value == "(" {
			callIdx := i + 1
			afterCall, hasAfterCall := dt.SkipBalanced(tokens, callIdx, "(")
			hasValidContinuation := false
			if hasAfterCall && afterCall < total && tokens[afterCall].Kind == TokPunct {
				cont := tokens[afterCall].Value
				switch cont {
				case "{", "(":
					hasValidContinuation = true
				case ":":
					// Scala 3 indentation block (`test("name"):`), not `::` list cons.
					hasValidContinuation = !(afterCall+1 < total &&
						tokens[afterCall+1].Kind == TokPunct &&
						tokens[afterCall+1].Value == ":")
				case "=":
					if tk.Value == "property" {
						// ScalaCheck `property("name") = forAll { ... }`, not `==` or `=>`.
						hasValidContinuation = !(afterCall+1 < total &&
							tokens[afterCall+1].Kind == TokPunct &&
							(tokens[afterCall+1].Value == "=" || tokens[afterCall+1].Value == ">"))
					}
				}
			}
			if hasValidContinuation {
				argTokens, _, _ := scalaReadFirstArg(tokens, callIdx, dt)
				if len(argTokens) > 0 {
					if literalName, ok := scalaExtractTestNameArg(argTokens); ok {
						if len(suiteEnters) > 0 {
							advanceSuiteScope(i)
						}
						rawLiterals = append(rawLiterals, scalaRawLiteral{
							scope: curSuiteScope,
							title: literalName,
						})
					} else {
						dynamicCount++
					}
				}
			}
			if hasAfterCall {
				i = afterCall
			} else {
				i = callIdx + 1
			}
			continue
		}

		i++
	}

	titleCounts := make(map[string]int, len(rawLiterals))
	for _, item := range rawLiterals {
		titleCounts[item.title]++
	}
	var scopePrefix map[*ScopeNode]string
	literals := make([]string, 0, len(rawLiterals))
	for _, item := range rawLiterals {
		if titleCounts[item.title] > 1 && item.scope != nil {
			if !budget.ReserveQualified(item.scope.JoinedLen(3), 3, len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			if scopePrefix == nil {
				scopePrefix = make(map[*ScopeNode]string)
			}
			prefix := item.scope.JoinCached(" > ", scopePrefix)
			literals = append(literals, prefix+" > "+item.title)
		} else {
			if !item.budgetReserved && !budget.Reserve(len(item.title)) {
				return ExceededOutputBudgetResult()
			}
			literals = append(literals, item.title)
		}
	}

	return DiscoveredFileTests{
		LiteralTests: literals,
		DynamicCount: dynamicCount,
	}
}
