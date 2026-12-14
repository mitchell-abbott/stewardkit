package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	csTestFileRE = regexp.MustCompile(`Tests?\.cs$`)

	csTestAttrs = map[string]bool{
		"Fact":           true,
		"Theory":         true,
		"Test":           true,
		"TestCase":       true,
		"TestCaseSource": true,
		"TestMethod":     true,
		"DataTestMethod": true,
	}
	csTypeKeywords = map[string]bool{
		"class":  true,
		"record": true,
		"struct": true,
	}
	csTypeModifiers = map[string]bool{
		"public":    true,
		"private":   true,
		"protected": true,
		"internal":  true,
		"file":      true,
		"static":    true,
		"abstract":  true,
		"sealed":    true,
		"partial":   true,
		"readonly":  true,
		"ref":       true,
		"unsafe":    true,
		"new":       true,
	}
	csNonTypeNames = map[string]bool{
		"where":  true,
		"in":     true,
		"is":     true,
		"as":     true,
		"switch": true,
	}
	csMethodModifiers = map[string]bool{
		"public":    true,
		"private":   true,
		"protected": true,
		"internal":  true,
		"static":    true,
		"virtual":   true,
		"override":  true,
		"abstract":  true,
		"sealed":    true,
		"extern":    true,
		"unsafe":    true,
		"async":     true,
		"new":       true,
		"partial":   true,
		"readonly":  true,
	}
)

func csLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.CSharpVerbatimStrings = true
	cfg.CSharpRawStrings = true
	cfg.CSharpInterpolatedStrings = true
	cfg.CPreprocessorDiagnostics = true
	return &cfg
}

// IsCSharpTestFile reports whether path matches C# test file naming conventions (*Test.cs, *Tests.cs).
func IsCSharpTestFile(path, relPosix string) bool {
	_ = relPosix
	return csTestFileRE.MatchString(filepath.Base(path))
}

func csIsTestAttrName(name string) bool {
	if csTestAttrs[name] {
		return true
	}
	if strings.HasSuffix(name, "Attribute") && csTestAttrs[strings.TrimSuffix(name, "Attribute")] {
		return true
	}
	return false
}

func csAttributeListHasTestAttr(tokens []Token, lbracketIdx, closeAfter int, dt *DelimTable) bool {
	pos := lbracketIdx + 1
	end := closeAfter - 1 // index of `]`
	if pos >= end {
		return false
	}

	// Optional target specifier (`[method: Fact]`, `[assembly: ...]`)
	if pos+1 < end &&
		tokens[pos].Kind == TokIdent &&
		tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ":" {
		if tokens[pos].Value != "method" {
			return false
		}
		pos += 2
	}

	for pos < end {
		// Skip optional `global::`
		if pos+2 < end &&
			tokens[pos].Kind == TokIdent && tokens[pos].Value == "global" &&
			tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ":" &&
			tokens[pos+2].Kind == TokPunct && tokens[pos+2].Value == ":" {
			pos += 3
		}

		if pos >= end || tokens[pos].Kind != TokIdent {
			return false
		}

		lastSeg := tokens[pos].Value
		pos++
		for pos+1 < end &&
			tokens[pos].Kind == TokPunct && tokens[pos].Value == "." &&
			tokens[pos+1].Kind == TokIdent {
			lastSeg = tokens[pos+1].Value
			pos += 2
		}

		// Optional generic attribute args `<...>`
		if pos < end && tokens[pos].Kind == TokPunct && tokens[pos].Value == "<" {
			afterGen, ok := SkipAngleWithTable(tokens, pos, dt)
			if !ok || afterGen > end {
				return false
			}
			pos = afterGen
		}

		// Optional constructor/named args `(...)`
		if pos < end && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
			afterArgs, ok := dt.SkipBalanced(tokens, pos, "(")
			if !ok || afterArgs > end {
				return false
			}
			pos = afterArgs
		}

		if csIsTestAttrName(lastSeg) {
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

func csIsTypeDeclContext(tokens []Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.Kind == TokPunct {
		return prev.Value == "{" || prev.Value == "}" || prev.Value == ";" || prev.Value == "]"
	}
	if prev.Kind == TokIdent {
		return csTypeModifiers[prev.Value]
	}
	return false
}

func csFindTypeBodyBrace(tokens []Token, startIdx int, dt *DelimTable) (int, bool) {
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
			case ";", "}", "=", ")", "]":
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
			}
		} else if tk.Kind == TokIdent &&
			(csTypeKeywords[tk.Value] || tk.Value == "interface" || tk.Value == "enum" || tk.Value == "namespace") &&
			pos > startIdx &&
			tokens[pos-1].Kind == TokIdent &&
			csTypeModifiers[tokens[pos-1].Value] {
			return 0, false
		}
		pos++
	}
	return 0, false
}

func csScanMethodAfterTestAttr(tokens []Token, startIdx int, dt *DelimTable) (string, bool, int) {
	total := len(tokens)
	pos := startIdx

	// 1. Consume any stacked `[...]` attribute lists and method modifiers
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct && tk.Value == "[" {
			afterAttr, ok := dt.SkipBalanced(tokens, pos, "[")
			if !ok {
				return "", false, pos + 1
			}
			pos = afterAttr
			continue
		}
		if tk.Kind == TokIdent && csMethodModifiers[tk.Value] {
			pos++
			continue
		}
		break
	}

	// 2. Scan return type + method name up to parameter list `(`
	lastIdent := ""
	hasLastIdent := false
	sawReturnType := false
	afterDotOrColon := false
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "(":
				// Handle C# tuple return types `(int a, string b)[?][[]...] MethodName(...)`
				if !sawReturnType && !hasLastIdent {
					if afterTuple, ok := dt.SkipBalanced(tokens, pos, "("); ok {
						scan := afterTuple
						for scan < total && tokens[scan].Kind == TokPunct {
							if tokens[scan].Value == "?" {
								scan++
								continue
							}
							if tokens[scan].Value == "[" {
								afterArr, okArr := dt.SkipBalanced(tokens, scan, "[")
								if !okArr {
									return "", false, pos + 1
								}
								scan = afterArr
								continue
							}
							break
						}
						if scan < total && tokens[scan].Kind == TokIdent {
							sawReturnType = true
							afterDotOrColon = false
							pos = scan
							continue
						}
					}
					return "", false, pos
				}
				if hasLastIdent && sawReturnType && !afterDotOrColon {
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
				if afterGen < total &&
					tokens[afterGen].Kind == TokPunct && tokens[afterGen].Value == "(" &&
					hasLastIdent && sawReturnType {
					if afterParams, okP := dt.SkipBalanced(tokens, afterGen, "("); okP {
						return lastIdent, true, afterParams
					}
					return lastIdent, true, afterGen + 1
				}
				afterDotOrColon = false
				pos = afterGen
				continue
			case "[":
				afterArr, ok := dt.SkipBalanced(tokens, pos, "[")
				if !ok {
					return "", false, pos + 1
				}
				afterDotOrColon = false
				pos = afterArr
				continue
			case ".", ":":
				if !hasLastIdent {
					return "", false, pos
				}
				afterDotOrColon = true
				pos++
				continue
			case "?":
				if !hasLastIdent {
					return "", false, pos
				}
				afterDotOrColon = false
				pos++
				continue
			default:
				return "", false, pos
			}
		}

		if tk.Kind == TokIdent {
			if csTypeKeywords[tk.Value] || tk.Value == "interface" || tk.Value == "enum" || tk.Value == "namespace" {
				return "", false, pos
			}
			if hasLastIdent && !afterDotOrColon {
				sawReturnType = true
			}
			lastIdent = tk.Value
			hasLastIdent = true
			afterDotOrColon = false
			pos++
			continue
		}

		return "", false, pos
	}

	return "", false, pos
}

// DiscoverCSharpTests extracts xUnit, NUnit, and MSTest attributed test methods
// from the C# test file at path.
func DiscoverCSharpTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverCSharpTestsSource(source), nil
}

// DiscoverCSharpTestsSource extracts xUnit, NUnit, and MSTest attributed test
// methods from C# source text.
func DiscoverCSharpTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, csLexerConfig())
	total := len(tokens)
	dt := PrecomputeDelims(tokens)

	braceDepth := 0
	var typeDepths []int
	var typeScope *ScopeNode
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	typeOpenBraces := make(map[int]string)
	afterAttrList := false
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
			afterAttrList = false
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
			afterAttrList = false
			i++
			continue
		}

		// Track `class` / `record [class|struct]` / `struct` declarations
		if tk.Kind == TokIdent && csTypeKeywords[tk.Value] &&
			(len(typeDepths) == 0 || typeDepths[len(typeDepths)-1] == braceDepth) &&
			csIsTypeDeclContext(tokens, i) {
			nameIdx := i + 1
			if tk.Value == "record" &&
				nameIdx < total &&
				tokens[nameIdx].Kind == TokIdent &&
				(tokens[nameIdx].Value == "class" || tokens[nameIdx].Value == "struct") {
				nameIdx++
			}
			if nameIdx < total &&
				tokens[nameIdx].Kind == TokIdent &&
				!csNonTypeNames[tokens[nameIdx].Value] {
				tname := tokens[nameIdx].Value
				if openBrace, ok := csFindTypeBodyBrace(tokens, nameIdx+1, dt); ok {
					typeOpenBraces[openBrace] = tname
				}
				afterAttrList = false
				i = nameIdx + 1
				continue
			}
		}

		// Attribute list `[...]` (only at member/top-level depth, never array indexing `arr[i]`)
		if tk.Kind == TokPunct && tk.Value == "[" {
			if afterAttr, ok := dt.SkipBalanced(tokens, i, "["); ok {
				atMemberDepth := len(typeDepths) == 0 || typeDepths[len(typeDepths)-1] == braceDepth
				prevIsIndexing := !afterAttrList && i > 0 &&
					(tokens[i-1].Kind == TokIdent ||
						(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == ")" || tokens[i-1].Value == "]")))
				if atMemberDepth && !prevIsIndexing {
					if csAttributeListHasTestAttr(tokens, i, afterAttr, dt) {
						methodName, foundMethod, nextPos := csScanMethodAfterTestAttr(tokens, afterAttr, dt)
						if foundMethod {
							if typeScope != nil {
								if !budget.ReserveQualified(typeScope.JoinedLen(1), 1, len(methodName)) {
									return ExceededOutputBudgetResult()
								}
								found = append(found, typeScope.JoinCached(".", prefixCache)+"."+methodName)
							} else {
								if !budget.Reserve(len(methodName)) {
									return ExceededOutputBudgetResult()
								}
								found = append(found, methodName)
							}
							afterAttrList = false
							i = nextPos
							continue
						}
						if nextPos > afterAttr {
							afterAttrList = false
							i = nextPos
							continue
						}
					}
					afterAttrList = true
					i = afterAttr
					continue
				}
				afterAttrList = false
				i = afterAttr
				continue
			}
		}

		afterAttrList = false
		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}
