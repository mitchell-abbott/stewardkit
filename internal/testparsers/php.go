package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	phpTestFileRE     = regexp.MustCompile(`Tests?\.php$`)
	phpDocblockTestRE = regexp.MustCompile(`(?m)(?:^|[\s*])@test(?:\s|$)`)

	phpVisibilityModifiers = map[string]bool{
		"public":    true,
		"protected": true,
		"private":   true,
	}
	phpOtherModifiers = map[string]bool{
		"static":   true,
		"final":    true,
		"abstract": true,
	}
	phpPestSkipPrevIdents = map[string]bool{
		"function":   true,
		"class":      true,
		"new":        true,
		"extends":    true,
		"implements": true,
	}
	phpAnonClassContinuations = map[string]bool{
		"extends":    true,
		"implements": true,
	}
)

func phpLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.HashLineComments = true
	cfg.EmitDocblocks = true
	cfg.PHPHeredoc = true
	cfg.AllowDollarIdent = true
	cfg.PHPInterpolatedStrings = true
	cfg.PHPSingleQuoteEscapes = true
	return &cfg
}

// IsPHPTestFile reports whether path matches PHP test file naming conventions (*Test.php, *Tests.php).
func IsPHPTestFile(path, relPosix string) bool {
	_ = relPosix
	return phpTestFileRE.MatchString(filepath.Base(path))
}

func phpAttributeHasTest(tokens []Token, lbracketIdx, closeAfter int, dt *DelimTable) bool {
	pos := lbracketIdx + 1
	end := closeAfter - 1 // index of `]`
	for pos < end {
		// Optional leading `\`
		if tokens[pos].Kind == TokPunct && tokens[pos].Value == `\` {
			pos++
		}
		if pos >= end || tokens[pos].Kind != TokIdent {
			return false
		}

		lastSeg := tokens[pos].Value
		pos++
		for pos+1 < end &&
			tokens[pos].Kind == TokPunct && tokens[pos].Value == `\` &&
			tokens[pos+1].Kind == TokIdent {
			lastSeg = tokens[pos+1].Value
			pos += 2
		}

		if pos < end && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
			afterArgs, ok := dt.SkipBalanced(tokens, pos, "(")
			if !ok || afterArgs > end {
				return false
			}
			pos = afterArgs
		}

		if strings.EqualFold(lastSeg, "test") {
			return true
		}

		if pos < end && tokens[pos].Kind == TokPunct && tokens[pos].Value == "," {
			pos++
			continue
		}
		break
	}
	return false
}

func phpComputeBracketOpens(tokens []Token) []int {
	n := len(tokens)
	opens := make([]int, n)
	for i := range opens {
		opens[i] = -1
	}
	var stack []int
	for i, tk := range tokens {
		if tk.Kind != TokPunct {
			continue
		}
		if tk.Value == "[" {
			stack = append(stack, i)
		} else if tk.Value == "]" && len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			opens[i] = top
		}
	}
	return opens
}

func phpIsPrecededByNew(tokens []Token, classIdx int, bracketOpens *[]int) bool {
	pos := classIdx - 1
	for pos >= 0 {
		tk := tokens[pos]
		if tk.Kind == TokIdent && strings.EqualFold(tk.Value, "readonly") {
			pos--
			continue
		}
		if tk.Kind == TokPunct && tk.Value == "]" {
			if *bracketOpens == nil {
				*bracketOpens = phpComputeBracketOpens(tokens)
			}
			openIdx := (*bracketOpens)[pos]
			if openIdx > 0 && tokens[openIdx-1].Kind == TokPunct && tokens[openIdx-1].Value == "#" {
				pos = openIdx - 2
				continue
			}
			return false
		}
		return tk.Kind == TokIdent && strings.EqualFold(tk.Value, "new")
	}
	return false
}

func phpFindBodyBrace(tokens []Token, startIdx int, dt *DelimTable) (int, bool) {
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
			case ";", "}":
				return 0, false
			case "(":
				after, ok := dt.SkipBalanced(tokens, pos, "(")
				if !ok {
					return 0, false
				}
				pos = after
				continue
			}
		} else if tk.Kind == TokIdent && (strings.EqualFold(tk.Value, "class") || strings.EqualFold(tk.Value, "function")) {
			return 0, false
		}
		pos++
	}
	return 0, false
}

func phpReadFirstCallArg(tokens []Token, openParenIdx int, dt *DelimTable) ([]Token, string, int) {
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

// DiscoverPHPTests extracts PHPUnit test methods (#[Test], @test, test*) and
// Pest test(...)/it(...) calls from the PHP test file at path.
func DiscoverPHPTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverPHPTestsSource(source), nil
}

// DiscoverPHPTestsSource extracts PHPUnit test methods and Pest calls from PHP
// source text.
func DiscoverPHPTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, phpLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)
	var bracketOpens []int

	braceDepth := 0
	var classDepths []int
	var classScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	classOpenBraces := make(map[int]string)
	namedFnDepths := make(map[int]bool)
	namedFnOpenBraces := make(map[int]bool)

	hasTestAttr := false
	attrBraceDepth := -1
	hasTestDocblock := false
	docblockBraceDepth := -1
	visibility := ""

	found := []string{}
	dynamicCount := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct && tk.Value == "{" {
			braceDepth++
			if cname, ok := classOpenBraces[i]; ok {
				delete(classOpenBraces, i)
				classDepths = append(classDepths, braceDepth)
				classScope = PushScope(classScope, cname)
			}
			if namedFnOpenBraces[i] {
				delete(namedFnOpenBraces, i)
				namedFnDepths[braceDepth] = true
			}
			hasTestAttr = false
			hasTestDocblock = false
			visibility = ""
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(classDepths) > 0 && classDepths[len(classDepths)-1] == braceDepth {
				classDepths = classDepths[:len(classDepths)-1]
				if classScope != nil {
					classScope = classScope.Parent
				}
			}
			delete(namedFnDepths, braceDepth)
			if braceDepth > 0 {
				braceDepth--
			}
			hasTestAttr = false
			hasTestDocblock = false
			visibility = ""
			i++
			continue
		}

		// PHPUnit `/** ... @test ... */` docblock
		if tk.Kind == TokDocblock {
			if phpDocblockTestRE.MatchString(tk.Value) {
				hasTestDocblock = true
				docblockBraceDepth = braceDepth
			}
			i++
			continue
		}

		// PHP 8 attribute `#[...]`
		if tk.Kind == TokPunct && tk.Value == "#" &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "[" {
			if afterAttr, ok := dt.SkipBalanced(tokens, i+1, "["); ok {
				if phpAttributeHasTest(tokens, i+1, afterAttr, dt) {
					hasTestAttr = true
					attrBraceDepth = braceDepth
				}
				i = afterAttr
				continue
			}
			i += 2
			continue
		}

		// Class declaration (ignoring `Foo::class` and anonymous `new [#[...]] [readonly] class`)
		if tk.Kind == TokIdent && strings.EqualFold(tk.Value, "class") &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == ":")) &&
			!phpIsPrecededByNew(tokens, i, &bracketOpens) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent &&
			!phpAnonClassContinuations[strings.ToLower(tokens[i+1].Value)] {
			cname := tokens[i+1].Value
			if openBrace, ok := phpFindBodyBrace(tokens, i+2, dt); ok {
				classOpenBraces[openBrace] = cname
			}
			hasTestAttr = false
			hasTestDocblock = false
			visibility = ""
			i += 2
			continue
		}

		// Function / method declaration
		if tk.Kind == TokIdent && tk.Value == "function" {
			nameIdx := i + 1
			if nameIdx < total && tokens[nameIdx].Kind == TokPunct && tokens[nameIdx].Value == "&" {
				nameIdx++
			}
			if nameIdx+1 < total &&
				tokens[nameIdx].Kind == TokIdent &&
				tokens[nameIdx+1].Kind == TokPunct && tokens[nameIdx+1].Value == "(" {
				methodName := tokens[nameIdx].Value
				inClassBody := len(classDepths) > 0 && classDepths[len(classDepths)-1] == braceDepth
				if inClassBody {
					isAccessible := visibility != "private" && visibility != "protected"
					markedByAttr := hasTestAttr && attrBraceDepth == braceDepth
					markedByDoc := hasTestDocblock && docblockBraceDepth == braceDepth
					markedByName := strings.HasPrefix(methodName, "test")
					if isAccessible && (markedByAttr || markedByDoc || markedByName) {
						if classScope != nil {
							if !budget.ReserveQualified(classScope.JoinedLen(1), 1, len(methodName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, classScope.JoinCached(".", prefixCache)+"."+methodName)
						} else {
							if !budget.Reserve(len(methodName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, methodName)
						}
					}
				} else {
					if fnBrace, ok := phpFindBodyBrace(tokens, nameIdx+1, dt); ok {
						namedFnOpenBraces[fnBrace] = true
					}
				}
				hasTestAttr = false
				hasTestDocblock = false
				visibility = ""
				if afterParams, ok := dt.SkipBalanced(tokens, nameIdx+1, "("); ok {
					i = afterParams
				} else {
					i = nameIdx + 2
				}
				continue
			}
			// Anonymous closure `function (...)`
			hasTestAttr = false
			hasTestDocblock = false
			visibility = ""
			i++
			continue
		}

		// Visibility / method modifiers
		if tk.Kind == TokIdent && phpVisibilityModifiers[tk.Value] {
			visibility = tk.Value
			i++
			continue
		}
		if tk.Kind == TokIdent && phpOtherModifiers[tk.Value] {
			i++
			continue
		}

		// Pest PHP: `test("name", ...)` / `it("name", ...)` outside classes and named helper functions
		if len(classDepths) == 0 && len(namedFnDepths) == 0 &&
			tk.Kind == TokIdent && (tk.Value == "test" || tk.Value == "it") &&
			i+1 < total &&
			tokens[i+1].Kind == TokPunct && tokens[i+1].Value == "(" {
			isMemberOrDecl := false
			if i > 0 {
				prev := tokens[i-1]
				if prev.Kind == TokPunct && (prev.Value == ">" || prev.Value == ":") {
					isMemberOrDecl = true
				} else if prev.Kind == TokIdent && phpPestSkipPrevIdents[prev.Value] {
					isMemberOrDecl = true
				}
			}
			if !isMemberOrDecl {
				argTokens, term, endArgIdx := phpReadFirstCallArg(tokens, i+1, dt)
				if len(argTokens) > 0 {
					isChained := term == ")" &&
						endArgIdx+2 < total &&
						tokens[endArgIdx+1].Kind == TokPunct && tokens[endArgIdx+1].Value == "-" &&
						tokens[endArgIdx+2].Kind == TokPunct && tokens[endArgIdx+2].Value == ">"
					if term == "," || isChained {
						if len(argTokens) == 1 && (argTokens[0].Kind == TokString || argTokens[0].Kind == TokRawString) {
							if !budget.Reserve(len(argTokens[0].Value)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, argTokens[0].Value)
						} else {
							dynamicCount++
						}
					}
				}
				hasTestAttr = false
				hasTestDocblock = false
				visibility = ""
				i += 2
				continue
			}
		}

		// Any other token resets pending PHPUnit attributes/docblocks/modifiers
		hasTestAttr = false
		hasTestDocblock = false
		visibility = ""
		i++
	}

	return DiscoveredFileTests{
		LiteralTests: found,
		DynamicCount: dynamicCount,
	}
}
