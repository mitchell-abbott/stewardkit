package testparsers

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	swiftTestFileRE = regexp.MustCompile(`Tests?\.swift$`)

	swiftTypeKeywords = map[string]bool{
		"class":  true,
		"struct": true,
		"actor":  true,
		"enum":   true,
	}
	swiftDeclStarterKeywords = map[string]bool{
		"struct":    true,
		"actor":     true,
		"enum":      true,
		"extension": true,
		"func":      true,
		"protocol":  true,
		"import":    true,
		"init":      true,
		"deinit":    true,
		"subscript": true,
		"var":       true,
		"let":       true,
		"typealias": true,
	}
	swiftClassMemberKeywords = map[string]bool{
		"func":      true,
		"var":       true,
		"let":       true,
		"subscript": true,
	}
	swiftFuncModifiers = map[string]bool{
		"private":     true,
		"fileprivate": true,
		"internal":    true,
		"public":      true,
		"open":        true,
		"package":     true,
		"static":      true,
		"class":       true,
		"override":    true,
		"final":       true,
		"mutating":    true,
		"nonmutating": true,
		"dynamic":     true,
		"nonisolated": true,
		"distributed": true,
		"consuming":   true,
		"borrowing":   true,
	}
)

func swiftLexerConfig() *LexerConfig {
	cfg := DefaultLexerConfig()
	cfg.NestedBlockComments = true
	cfg.SingleQuoteStrings = false
	cfg.TripleQuoteStrings = true
	cfg.SwiftExtendedStrings = true
	cfg.SwiftInterpolatedStrings = true
	return &cfg
}

// IsSwiftTestFile reports whether path matches Swift test file naming conventions (*Test.swift, *Tests.swift).
func IsSwiftTestFile(path, relPosix string) bool {
	_ = relPosix
	return swiftTestFileRE.MatchString(filepath.Base(path))
}

type swiftAngleFrame struct {
	openIdx      int
	parenDepth   int
	bracketDepth int
}

type swiftDelimTable struct {
	lastOpenBrace int
	parenMatch    map[int]int
	bracketMatch  map[int]int
	angleMatch    map[int]int
}

func swiftPrecomputeDelims(tokens []Token) swiftDelimTable {
	tbl := swiftDelimTable{
		lastOpenBrace: -1,
		parenMatch:    make(map[int]int),
		bracketMatch:  make(map[int]int),
		angleMatch:    make(map[int]int),
	}
	var parenStack []int
	var bracketStack []int
	var angleStack []swiftAngleFrame
	parenDepth := 0
	bracketDepth := 0

	for idx, tk := range tokens {
		if tk.Kind != TokPunct {
			continue
		}
		switch tk.Value {
		case "{":
			tbl.lastOpenBrace = idx
			angleStack = angleStack[:0]
		case "}", ";":
			angleStack = angleStack[:0]
		case "(":
			parenStack = append(parenStack, idx)
			parenDepth++
		case ")":
			if len(parenStack) > 0 {
				top := parenStack[len(parenStack)-1]
				parenStack = parenStack[:len(parenStack)-1]
				tbl.parenMatch[top] = idx + 1
			}
			for len(angleStack) > 0 && angleStack[len(angleStack)-1].parenDepth >= parenDepth {
				angleStack = angleStack[:len(angleStack)-1]
			}
			parenDepth--
		case "[":
			bracketStack = append(bracketStack, idx)
			bracketDepth++
		case "]":
			if len(bracketStack) > 0 {
				top := bracketStack[len(bracketStack)-1]
				bracketStack = bracketStack[:len(bracketStack)-1]
				tbl.bracketMatch[top] = idx + 1
			}
			for len(angleStack) > 0 && angleStack[len(angleStack)-1].bracketDepth >= bracketDepth {
				angleStack = angleStack[:len(angleStack)-1]
			}
			bracketDepth--
		case "<":
			angleStack = append(angleStack, swiftAngleFrame{
				openIdx:      idx,
				parenDepth:   parenDepth,
				bracketDepth: bracketDepth,
			})
		case ">":
			if idx > 0 && tokens[idx-1].Kind == TokPunct && (tokens[idx-1].Value == "=" || tokens[idx-1].Value == "-") {
				continue
			}
			if len(angleStack) > 0 {
				top := angleStack[len(angleStack)-1]
				angleStack = angleStack[:len(angleStack)-1]
				if parenDepth == top.parenDepth && bracketDepth == top.bracketDepth {
					tbl.angleMatch[top.openIdx] = idx + 1
				}
			}
		}
	}

	return tbl
}

func swiftConsumeAttribute(tokens []Token, atIdx int, parenMatch map[int]int) ([]string, int) {
	total := len(tokens)
	pos := atIdx + 1
	if pos >= total || tokens[pos].Kind != TokIdent {
		return nil, atIdx + 1
	}

	parts := []string{tokens[pos].Value}
	pos++
	for pos+1 < total &&
		tokens[pos].Kind == TokPunct && tokens[pos].Value == "." &&
		tokens[pos+1].Kind == TokIdent {
		parts = append(parts, tokens[pos+1].Value)
		pos += 2
	}

	if pos < total && tokens[pos].Kind == TokPunct && tokens[pos].Value == "(" {
		if afterArgs, ok := parenMatch[pos]; ok {
			pos = afterArgs
		}
	}

	return parts, pos
}

func swiftScanTypeHeader(
	tokens []Token,
	startIdx int,
	isClass bool,
	knownXCTestClasses map[string]bool,
	delims swiftDelimTable,
) (int, bool, bool) {
	if startIdx > delims.lastOpenBrace {
		return 0, false, false
	}

	total := len(tokens)
	pos := startIdx
	inInheritance := false
	inheritsXCTest := false

	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			switch tk.Value {
			case "{":
				return pos, inheritsXCTest, true
			case ";", "}", ")", "]":
				return 0, false, false
			case ">":
				if !(pos > 0 && tokens[pos-1].Kind == TokPunct && (tokens[pos-1].Value == "-" || tokens[pos-1].Value == "=")) {
					return 0, false, false
				}
				pos++
				continue
			case "<":
				after, ok := delims.angleMatch[pos]
				if !ok {
					return 0, false, false
				}
				pos = after
				continue
			case "(":
				after, ok := delims.parenMatch[pos]
				if !ok {
					return 0, false, false
				}
				pos = after
				continue
			case "[":
				after, ok := delims.bracketMatch[pos]
				if !ok {
					return 0, false, false
				}
				pos = after
				continue
			case ":":
				inInheritance = true
				pos++
				continue
			}
		} else if tk.Kind == TokIdent {
			if swiftDeclStarterKeywords[tk.Value] {
				return 0, false, false
			}
			if tk.Value == "class" && !(pos > 0 && tokens[pos-1].Kind == TokPunct && tokens[pos-1].Value == ":") {
				return 0, false, false
			}
			if tk.Value == "where" {
				inInheritance = false
			} else if isClass && inInheritance && knownXCTestClasses[tk.Value] {
				inheritsXCTest = true
			}
		}
		pos++
	}

	return 0, false, false
}

func swiftFuncReturnsVoid(tokens []Token, afterParams int, parenMatch map[int]int) bool {
	total := len(tokens)
	pos := afterParams
	for pos < total {
		tk := tokens[pos]
		if tk.Kind == TokPunct {
			if tk.Value == "{" || tk.Value == ";" || tk.Value == "}" {
				return true
			}
			if tk.Value == "-" && pos+1 < total && tokens[pos+1].Kind == TokPunct && tokens[pos+1].Value == ">" {
				retIdx := pos + 2
				var afterRet int
				if retIdx+1 < total &&
					tokens[retIdx].Kind == TokPunct && tokens[retIdx].Value == "(" &&
					tokens[retIdx+1].Kind == TokPunct && tokens[retIdx+1].Value == ")" {
					afterRet = retIdx + 2
				} else if retIdx < total && tokens[retIdx].Kind == TokIdent && tokens[retIdx].Value == "Void" {
					afterRet = retIdx + 1
				} else if retIdx+2 < total &&
					tokens[retIdx].Kind == TokIdent && tokens[retIdx].Value == "Swift" &&
					tokens[retIdx+1].Kind == TokPunct && tokens[retIdx+1].Value == "." &&
					tokens[retIdx+2].Kind == TokIdent && tokens[retIdx+2].Value == "Void" {
					afterRet = retIdx + 3
				} else {
					return false
				}
				if afterRet >= total {
					return true
				}
				nxt := tokens[afterRet]
				return (nxt.Kind == TokPunct && (nxt.Value == "{" || nxt.Value == ";")) ||
					(nxt.Kind == TokIdent && nxt.Value == "where")
			}
			if tk.Value == "(" {
				// Typed throws: `throws(MyError)`
				afterGroup, ok := parenMatch[pos]
				if !ok {
					return false
				}
				pos = afterGroup
				continue
			}
			return false
		}
		if tk.Kind == TokIdent {
			if tk.Value == "async" || tk.Value == "throws" || tk.Value == "rethrows" {
				pos++
				continue
			}
			if tk.Value == "where" {
				return true
			}
			return false
		}
		return false
	}
	return true
}

type swiftTypeEntry struct {
	depth    int
	scope    *ScopeNode
	isXCTest bool
	nodeID   int
}

type swiftOpenBraceEntry struct {
	name     string
	isXCTest bool
	nodeID   int
}

type swiftTrieKey struct {
	parent int
	name   string
}

// DiscoverSwiftTests extracts Swift Testing @Test functions and XCTestCase
// func test*() methods from the Swift test file at path.
func DiscoverSwiftTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	return DiscoverSwiftTestsSource(source), nil
}

// DiscoverSwiftTestsSource extracts Swift Testing @Test functions and
// XCTestCase func test*() methods from Swift source text.
func DiscoverSwiftTestsSource(source string) DiscoveredFileTests {
	tokens := TokenizeCFamily(source, swiftLexerConfig())
	total := len(tokens)
	delims := swiftPrecomputeDelims(tokens)

	braceDepth := 0
	var typeStack []swiftTypeEntry
	prefixCache := make(map[*ScopeNode]string)
	budget := NewTestOutputBudget()
	typeOpenBraces := make(map[int]swiftOpenBraceEntry)
	knownXCTestClasses := map[string]bool{"XCTestCase": true}
	// O(1)-per-node prefix trie for qualified nested XCTestCase class lookup (root = 0)
	xctestTrieChildren := make(map[swiftTrieKey]int)
	xctestTrieValid := make(map[int]bool)

	hasTestAttr := false
	attrBraceDepth := -1
	pendingModifiers := make(map[string]bool)
	found := []string{}

	i := 0
	for i < total {
		tk := tokens[i]

		if tk.Kind == TokPunct && tk.Value == "{" {
			braceDepth++
			if entry, ok := typeOpenBraces[i]; ok {
				delete(typeOpenBraces, i)
				var parentScope *ScopeNode
				if len(typeStack) > 0 {
					parentScope = typeStack[len(typeStack)-1].scope
				}
				typeStack = append(typeStack, swiftTypeEntry{
					depth:    braceDepth,
					scope:    PushScope(parentScope, entry.name),
					isXCTest: entry.isXCTest,
					nodeID:   entry.nodeID,
				})
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i++
			continue
		}

		if tk.Kind == TokPunct && tk.Value == "}" {
			if len(typeStack) > 0 && typeStack[len(typeStack)-1].depth == braceDepth {
				typeStack = typeStack[:len(typeStack)-1]
			}
			if braceDepth > 0 {
				braceDepth--
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i++
			continue
		}

		// Attribute `@Test`, `@Testing.Test(...)`, `@MainActor`, `@available(...)`
		if tk.Kind == TokPunct && tk.Value == "@" {
			parts, afterAnnot := swiftConsumeAttribute(tokens, i, delims.parenMatch)
			if (len(parts) == 1 && parts[0] == "Test") ||
				(len(parts) == 2 && parts[0] == "Testing" && parts[1] == "Test") {
				hasTestAttr = true
				attrBraceDepth = braceDepth
			}
			i = afterAnnot
			continue
		}

		// Type declarations: `class`, `struct`, `actor`, `enum`
		if tk.Kind == TokIdent && swiftTypeKeywords[tk.Value] &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == "." || tokens[i-1].Value == ":"))) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent &&
			!(tk.Value == "class" && (swiftClassMemberKeywords[tokens[i+1].Value] || swiftFuncModifiers[tokens[i+1].Value])) {
			tname := tokens[i+1].Value
			isClass := tk.Value == "class"
			if openBrace, isXCTest, ok := swiftScanTypeHeader(tokens, i+2, isClass, knownXCTestClasses, delims); ok {
				parentID := 0
				if len(typeStack) > 0 {
					parentID = typeStack[len(typeStack)-1].nodeID
				}
				key := swiftTrieKey{parent: parentID, name: tname}
				nodeID, exists := xctestTrieChildren[key]
				if !exists {
					nodeID = len(xctestTrieChildren) + 1
					xctestTrieChildren[key] = nodeID
				}
				if isXCTest {
					knownXCTestClasses[tname] = true
					xctestTrieValid[nodeID] = true
				}
				typeOpenBraces[openBrace] = swiftOpenBraceEntry{
					name:     tname,
					isXCTest: isXCTest,
					nodeID:   nodeID,
				}
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i += 2
			continue
		}

		// Extension scope: `extension Foo[.Bar] [: Proto] [where ...] { ... }`
		if tk.Kind == TokIdent && tk.Value == "extension" &&
			(i == 0 || !(tokens[i-1].Kind == TokPunct && (tokens[i-1].Value == "." || tokens[i-1].Value == ":"))) &&
			i+1 < total &&
			tokens[i+1].Kind == TokIdent {
			parts := []string{tokens[i+1].Value}
			pos := i + 2
			for pos+1 < total &&
				tokens[pos].Kind == TokPunct && tokens[pos].Value == "." &&
				tokens[pos+1].Kind == TokIdent {
				parts = append(parts, tokens[pos+1].Value)
				pos += 2
			}
			tname := strings.Join(parts, ".")
			if openBrace, explicitXCTest, ok := swiftScanTypeHeader(tokens, pos, false, knownXCTestClasses, delims); ok {
				curNode := 0
				foundNode := true
				for _, seg := range parts {
					nxt, okChild := xctestTrieChildren[swiftTrieKey{parent: curNode, name: seg}]
					if !okChild {
						foundNode = false
						break
					}
					curNode = nxt
				}
				if !foundNode && len(typeStack) > 0 {
					curNode = typeStack[len(typeStack)-1].nodeID
					foundNode = true
					for _, seg := range parts {
						nxt, okChild := xctestTrieChildren[swiftTrieKey{parent: curNode, name: seg}]
						if !okChild {
							foundNode = false
							break
						}
						curNode = nxt
					}
				}
				extIsXCTest := tname != "XCTestCase" &&
					((foundNode && xctestTrieValid[curNode]) ||
						(len(parts) == 1 && knownXCTestClasses[tname]) ||
						explicitXCTest)
				var extNodeID int
				if !foundNode {
					allocNode := 0
					for _, seg := range parts {
						key := swiftTrieKey{parent: allocNode, name: seg}
						nxt, okChild := xctestTrieChildren[key]
						if !okChild {
							nxt = len(xctestTrieChildren) + 1
							xctestTrieChildren[key] = nxt
						}
						allocNode = nxt
					}
					extNodeID = allocNode
				} else {
					extNodeID = curNode
				}
				if extIsXCTest {
					xctestTrieValid[extNodeID] = true
				}
				typeOpenBraces[openBrace] = swiftOpenBraceEntry{
					name:     tname,
					isXCTest: extIsXCTest,
					nodeID:   extNodeID,
				}
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i = pos
			continue
		}

		// Function declaration: `func <name>[<...>](...)`
		if tk.Kind == TokIdent && tk.Value == "func" {
			if i+1 < total && tokens[i+1].Kind == TokIdent {
				funcName := tokens[i+1].Value
				scan := i + 2
				if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "<" {
					if afterGen, ok := delims.angleMatch[scan]; ok {
						scan = afterGen
					}
				}
				if scan < total && tokens[scan].Kind == TokPunct && tokens[scan].Value == "(" {
					afterParams, hasAfterParams := delims.parenMatch[scan]
					paramsEmpty := hasAfterParams && afterParams == scan+2
					isSwiftTesting := hasTestAttr && attrBraceDepth == braceDepth
					inXCTestBody := len(typeStack) > 0 &&
						typeStack[len(typeStack)-1].isXCTest &&
						typeStack[len(typeStack)-1].depth == braceDepth
					isPrivate := pendingModifiers["private"] || pendingModifiers["fileprivate"]
					isStatic := pendingModifiers["static"] || pendingModifiers["class"]
					returnsVoid := hasAfterParams && swiftFuncReturnsVoid(tokens, afterParams, delims.parenMatch)
					isXCTest := inXCTestBody &&
						strings.HasPrefix(funcName, "test") &&
						paramsEmpty &&
						returnsVoid &&
						!isPrivate &&
						!isStatic
					if isSwiftTesting || isXCTest {
						if len(typeStack) > 0 {
							scope := typeStack[len(typeStack)-1].scope
							if !budget.ReserveQualified(scope.JoinedLen(1), 1, len(funcName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, scope.JoinCached(".", prefixCache)+"."+funcName)
						} else {
							if !budget.Reserve(len(funcName)) {
								return ExceededOutputBudgetResult()
							}
							found = append(found, funcName)
						}
					}
					hasTestAttr = false
					clear(pendingModifiers)
					if hasAfterParams {
						i = afterParams
					} else {
						i = scan + 1
					}
					continue
				}
			}
			hasTestAttr = false
			clear(pendingModifiers)
			i++
			continue
		}

		if tk.Kind == TokIdent && swiftFuncModifiers[tk.Value] {
			pendingModifiers[tk.Value] = true
			i++
			continue
		}

		// Any other token resets pending modifiers & test attribute
		hasTestAttr = false
		clear(pendingModifiers)
		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}
