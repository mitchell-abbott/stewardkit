package testparsers

import (
	"path/filepath"
	"regexp"
)

var (
	javaTestFileRE   = regexp.MustCompile(`(?:Tests?|TestCase|IT)\.java$`)
	kotlinTestFileRE = regexp.MustCompile(`(?:Tests?|TestCase|Spec|IT)\.kt$`)

	jvmTestAnnotations = map[string]bool{
		"Test":              true,
		"ParameterizedTest": true,
		"RepeatedTest":      true,
		"TestFactory":       true,
		"TestTemplate":      true,
	}
	javaTypeKeywords = map[string]bool{
		"class":     true,
		"interface": true,
		"record":    true,
	}
	javaMethodModifiers = map[string]bool{
		"public":       true,
		"protected":    true,
		"private":      true,
		"static":       true,
		"final":        true,
		"synchronized": true,
		"abstract":     true,
		"default":      true,
		"strictfp":     true,
		"native":       true,
	}
	ktTypeKeywords = map[string]bool{
		"class":     true,
		"object":    true,
		"interface": true,
	}
	ktFunModifiers = map[string]bool{
		"public":    true,
		"private":   true,
		"protected": true,
		"internal":  true,
		"override":  true,
		"open":      true,
		"final":     true,
		"abstract":  true,
		"suspend":   true,
		"inline":    true,
		"infix":     true,
		"operator":  true,
		"tailrec":   true,
		"external":  true,
		"actual":    true,
		"expect":    true,
	}
	jvmTypeBodyStopKeywords = map[string]bool{
		"class":     true,
		"interface": true,
		"object":    true,
		"record":    true,
		"enum":      true,
		"fun":       true,
		"val":       true,
		"var":       true,
		"package":   true,
		"import":    true,
	}
)

func javaLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.TripleQuoteStrings = true
	cfg.AllowDollarIdent = true
	return &cfg
}

func ktLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.NestedBlockComments = true
	cfg.TripleQuoteStrings = true
	cfg.TripleQuoteRaw = true
	cfg.BacktickIdentifiers = true
	cfg.KotlinInterpolatedStrings = true
	return &cfg
}

// IsJavaTestFile reports whether path matches Java test file naming conventions.
func IsJavaTestFile(path, relPosix string) bool {
	_ = relPosix
	return javaTestFileRE.MatchString(filepath.Base(path))
}

// IsKotlinTestFile reports whether path matches Kotlin test file naming conventions.
func IsKotlinTestFile(path, relPosix string) bool {
	_ = relPosix
	return kotlinTestFileRE.MatchString(filepath.Base(path))
}

func jvmConsumeAnnotation(tokens []Token, atIdx int, allowUseSiteTarget bool, dt *DelimTable) (string, bool, int) {
	total := len(tokens)
	pos := atIdx + 1
	if pos >= total || tokens[pos].Kind != TokIdent {
		return "", false, atIdx + 1
	}

	// Optional Kotlin use-site target (`@file:Suppress`, `@get:Test`)
	if allowUseSiteTarget &&
		pos+2 < total &&
		tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ":" &&
		tokens[pos+2].Kind == TokIdent {
		pos += 2
	}

	lastSeg := tokens[pos].Value
	pos++
	for pos+1 < total &&
		tokens[pos].Kind == TokPunct && tokens[pos].Value == "." &&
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

func jvmFindTypeBodyBrace(tokens []Token, startIdx int, dt *DelimTable) (int, bool) {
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
			case "<":
				after, ok := SkipAngleWithTable(tokens, pos, dt)
				if !ok {
					return 0, false
				}
				pos = after
				continue
			case "@":
				if pos > startIdx && tokens[pos-1].Kind == TokPunct && tokens[pos-1].Value == ")" {
					return 0, false
				}
				_, _, nextPos := jvmConsumeAnnotation(tokens, pos, true, dt)
				pos = nextPos
				continue
			}
		} else if tk.Kind == TokIdent && jvmTypeBodyStopKeywords[tk.Value] {
			return 0, false
		}
		pos++
	}
	return 0, false
}

func javaScanMethodAfterTestAnnotation(tokens []Token, startIdx int, dt *DelimTable) (string, bool, int) {
	total := len(tokens)
	pos := startIdx

	// 1. Consume any stacked annotations and method modifiers
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct && tk.Value == "@" {
			_, _, pos = jvmConsumeAnnotation(tokens, pos, false, dt)
			continue
		}
		if tk.Kind == TokIdent && javaMethodModifiers[tk.Value] {
			pos++
			continue
		}
		break
	}

	// 2. Optional leading method type parameters `<T extends ...>`
	if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "<" {
		if afterGen, ok := SkipAngleWithTable(tokens, pos, dt); ok {
			pos = afterGen
		}
	}

	// 3. Return type + method name before `(`
	lastIdent := ""
	hasLastIdent := false
	identCount := 0
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(":
				if hasLastIdent && identCount >= 2 {
					if afterParams, ok := dt.SkipBalanced(tokens, pos, "("); ok {
						return lastIdent, true, afterParams
					}
					return lastIdent, true, pos + 1
				}
				return "", false, pos
			case "{", "}", ";", "=":
				return "", false, pos
			case "<":
				afterGen, ok := SkipAngleWithTable(tokens, pos, dt)
				if !ok {
					return "", false, pos + 1
				}
				pos = afterGen
				continue
			case "[":
				afterArr, ok := dt.SkipBalanced(tokens, pos, "[")
				if !ok {
					return "", false, pos + 1
				}
				pos = afterArr
				continue
			case "@":
				_, _, pos = jvmConsumeAnnotation(tokens, pos, false, dt)
				continue
			case ".":
				pos++
				continue
			default:
				return "", false, pos
			}
		}
		if tk.Kind == TokIdent {
			if javaTypeKeywords[tk.Value] || tk.Value == "enum" {
				return "", false, pos
			}
			lastIdent = tk.Value
			hasLastIdent = true
			identCount++
			pos++
			continue
		}
		return "", false, pos
	}

	return "", false, pos
}

func jvmAppendQualified(
	found *[]string,
	scope *ScopeNode,
	leaf string,
	prefixCache map[*ScopeNode]string,
	budget *TestOutputBudget,
) bool {
	if scope != nil {
		if !budget.ReserveQualified(scope.JoinedLen(1), 1, len(leaf)) {
			return false
		}
		*found = append(*found, scope.JoinCached(".", prefixCache)+"."+leaf)
		return true
	}
	if !budget.Reserve(len(leaf)) {
		return false
	}
	*found = append(*found, leaf)
	return true
}

// DiscoverJavaTests extracts JUnit 4/5 and TestNG annotated test methods from
// the Java test file at path.
func DiscoverJavaTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverJavaTestsSource(source), nil
}

// DiscoverJavaTestsSource extracts JUnit 4/5 and TestNG annotated test methods
// from Java source text.
func DiscoverJavaTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, javaLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	braceDepth := 0
	var typeDepths []int
	var typeScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	typeOpenBraces := make(map[int]string)
	found := []string{}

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
			i++
			continue
		}

		// Track class / interface / record declarations (ignoring `Foo.class` and `@interface`)
		if tk.Kind == TokIdent && javaTypeKeywords[tk.Value] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == "." || tokens[i-1].Value == "@"))) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent {
			tname := tokens[i+1].Value
			if openBrace, ok := jvmFindTypeBodyBrace(tokens, i+2, dt); ok {
				typeOpenBraces[openBrace] = tname
			}
			i += 2
			continue
		}

		// Annotation `@...`
		if tk.Kind == TokPunct && tk.Value == "@" {
			simpleName, ok, afterAnnot := jvmConsumeAnnotation(tokens, i, false, dt)
			if ok && jvmTestAnnotations[simpleName] {
				methodName, foundMethod, nextPos := javaScanMethodAfterTestAnnotation(tokens, afterAnnot, dt)
				if foundMethod {
					if !jvmAppendQualified(&found, typeScope, methodName, prefixCache, &budget) {
						return ExceededOutputBudgetResult()
					}
					i = nextPos
					continue
				}
				if nextPos > afterAnnot {
					i = nextPos
					continue
				}
			}
			i = afterAnnot
			continue
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}

// DiscoverKotlinTests extracts @Test / JUnit annotated Kotlin functions
// (including backtick names and top-level functions) from the file at path.
func DiscoverKotlinTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverKotlinTestsSource(source), nil
}

// DiscoverKotlinTestsSource extracts @Test / JUnit annotated Kotlin functions
// from Kotlin source text.
func DiscoverKotlinTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, ktLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	braceDepth := 0
	var typeDepths []int
	var typeScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	typeOpenBraces := make(map[int]string)
	hasTestAttr := false
	attrBraceDepth := -1
	found := []string{}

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
			hasTestAttr = false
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
			hasTestAttr = false
			i++
			continue
		}

		// Track class / object / interface declarations (skipping `Foo::class`, anonymous `object : ...`)
		if tk.Kind == TokIdent && ktTypeKeywords[tk.Value] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == ":" || tokens[i-1].Value == "."))) &&
			i+1 < total &&
			(tokens[i+1].Kind == TokIdent || tokens[i+1].Kind == TokBacktickIdent) {
			hasTestAttr = false
			tname := tokens[i+1].Value
			if openBrace, ok := jvmFindTypeBodyBrace(tokens, i+2, dt); ok {
				typeOpenBraces[openBrace] = tname
			}
			i += 2
			continue
		}

		// Annotation `@...`
		if tk.Kind == TokPunct && tk.Value == "@" {
			simpleName, ok, afterAnnot := jvmConsumeAnnotation(tokens, i, true, dt)
			if ok && jvmTestAnnotations[simpleName] {
				hasTestAttr = true
				attrBraceDepth = braceDepth
			}
			i = afterAnnot
			continue
		}

		// Function declaration: `fun [<T>] (ident | `backtick ident`)(`
		if tk.Kind == TokIdent && tk.Value == "fun" {
			scan := i + 1
			if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "<" {
				if afterGen, ok := SkipAngleWithTable(tokens, scan, dt); ok {
					scan = afterGen
				}
			}
			if scan < total && (tokens[scan].Kind == TokIdent || tokens[scan].Kind == TokBacktickIdent) {
				fnName := tokens[scan].Value
				if scan+1 < total && tokens[scan+1].Kind == TokPunct && tokens[scan+1].Value == "(" {
					if hasTestAttr && attrBraceDepth == braceDepth {
						if !jvmAppendQualified(&found, typeScope, fnName, prefixCache, &budget) {
							return ExceededOutputBudgetResult()
						}
					}
					hasTestAttr = false
					i = scan + 2
					continue
				}
			}
			hasTestAttr = false
			i++
			continue
		}

		if hasTestAttr && attrBraceDepth == braceDepth {
			if tk.Kind == TokIdent && ktFunModifiers[tk.Value] {
				i++
				continue
			}
			hasTestAttr = false
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}
