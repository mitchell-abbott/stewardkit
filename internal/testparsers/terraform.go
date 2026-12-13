package testparsers

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const tfTokHeredoc = "HEREDOC"

var (
	tfTestFileRE      = regexp.MustCompile(`(?i)\.(?:tf|tofu)test\.(?:hcl|json)$`)
	tfHeredocMarkerRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*`)
)

var tfHCLSimpleEscapes = map[byte]byte{
	'n':  '\n',
	'r':  '\r',
	't':  '\t',
	'"':  '"',
	'\\': '\\',
}

// IsTerraformTestFile reports whether path matches Terraform/OpenTofu test naming
// (*.tftest.{hcl,json}, *.tofutest.{hcl,json}, case-insensitive).
func IsTerraformTestFile(path, relPosix string) bool {
	_ = relPosix
	return tfTestFileRE.MatchString(filepath.Base(path))
}

func tfDecodeUnicodeEscape(source string, start, width int) (rune, int, bool) {
	end := start + width
	if end > len(source) {
		return 0, 0, false
	}
	hexDigits := source[start:end]
	for k := 0; k < len(hexDigits); k++ {
		if !isHexByte(hexDigits[k]) {
			return 0, 0, false
		}
	}
	cp, err := strconv.ParseUint(hexDigits, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	if cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
		return 0, 0, false
	}
	return rune(cp), end, true
}

func tfTryScanHCLHeredoc(source string, start int) (int, int, bool) {
	n := len(source)
	if start+2 >= n || source[start:start+2] != "<<" {
		return 0, 0, false
	}
	p := start + 2
	indented := false
	if p < n && source[p] == '-' {
		indented = true
		p++
	}
	loc := tfHeredocMarkerRE.FindStringIndex(source[p:])
	if loc == nil {
		return 0, 0, false
	}
	marker := source[p : p+loc[1]]
	p += loc[1]
	if p < n && source[p] == '\r' {
		p++
	}
	if p >= n || source[p] != '\n' {
		return 0, 0, false
	}

	newlines := 1
	pos := p + 1
	for pos < n {
		rel := strings.IndexByte(source[pos:], '\n')
		if rel == -1 {
			return n, newlines, true
		}
		nl := pos + rel
		lineBody := strings.TrimRight(source[pos:nl], "\r")
		newlines++
		check := lineBody
		if indented {
			check = strings.TrimLeft(lineBody, " \t")
		}
		if check == marker {
			return nl + 1, newlines, true
		}
		pos = nl + 1
	}
	return n, newlines, true
}

type tfScanFrame struct {
	isExpr bool
	depth  int
}

func tfScanHCLString(source string, start int) (int, string, bool, int) {
	n := len(source)
	j := start + 1
	newlines := 0
	isDynamic := false
	var out strings.Builder

	stack := []tfScanFrame{{isExpr: false}}

	for j < n && len(stack) > 0 {
		topIdx := len(stack) - 1
		if !stack[topIdx].isExpr {
			capture := topIdx == 0
			c := source[j]
			if c == '"' {
				j++
				stack = stack[:topIdx]
				continue
			}
			if c == '\\' {
				if j+1 >= n {
					return n, out.String(), isDynamic, newlines
				}
				nxt := source[j+1]
				if repl, ok := tfHCLSimpleEscapes[nxt]; ok {
					if capture {
						out.WriteByte(repl)
					}
					j += 2
					continue
				}
				if nxt == 'u' {
					if r, nextJ, ok := tfDecodeUnicodeEscape(source, j+2, 4); ok {
						if capture {
							out.WriteRune(r)
						}
						j = nextJ
						continue
					}
				}
				if nxt == 'U' {
					if r, nextJ, ok := tfDecodeUnicodeEscape(source, j+2, 8); ok {
						if capture {
							out.WriteRune(r)
						}
						j = nextJ
						continue
					}
				}
				if nxt == '\n' {
					newlines++
				}
				if nxt < utf8.RuneSelf {
					if capture {
						out.WriteByte(nxt)
					}
					j += 2
				} else {
					r, sz := utf8.DecodeRuneInString(source[j+1:])
					if capture {
						out.WriteRune(r)
					}
					j += 1 + sz
				}
				continue
			}
			// Escaped template sequences `$${` -> `${` and `%%{` -> `%{`
			if (c == '$' || c == '%') && j+2 < n && source[j+1] == c && source[j+2] == '{' {
				if capture {
					out.WriteByte(c)
					out.WriteByte('{')
				}
				j += 3
				continue
			}
			// Template interpolation `${...}` or directive `%{...}`
			if (c == '$' || c == '%') && j+1 < n && source[j+1] == '{' {
				if capture {
					isDynamic = true
				}
				stack = append(stack, tfScanFrame{isExpr: true, depth: 1})
				j += 2
				continue
			}
			if c == '\n' {
				newlines++
			}
			if capture {
				out.WriteByte(c)
			}
			j++
			continue
		}

		// Inside template interpolation/directive expression `${...}` / `%{...}`
		c := source[j]
		if c == '\n' {
			newlines++
			j++
			continue
		}
		if c == '#' {
			rel := strings.IndexByte(source[j+1:], '\n')
			if rel == -1 {
				return n, out.String(), isDynamic, newlines
			}
			newlines++
			j = j + 1 + rel + 1
			continue
		}
		if c == '/' && j+1 < n && source[j+1] == '/' {
			rel := strings.IndexByte(source[j+2:], '\n')
			if rel == -1 {
				return n, out.String(), isDynamic, newlines
			}
			newlines++
			j = j + 2 + rel + 1
			continue
		}
		if c == '/' && j+1 < n && source[j+1] == '*' {
			rel := strings.Index(source[j+2:], "*/")
			if rel == -1 {
				newlines += strings.Count(source[j+2:], "\n")
				return n, out.String(), isDynamic, newlines
			}
			end := j + 2 + rel
			newlines += strings.Count(source[j+2:end], "\n")
			j = end + 2
			continue
		}
		if c == '"' {
			stack = append(stack, tfScanFrame{isExpr: false})
			j++
			continue
		}
		if c == '<' && j+1 < n && source[j+1] == '<' {
			if endPos, added, ok := tfTryScanHCLHeredoc(source, j); ok {
				j = endPos
				newlines += added
				continue
			}
		}
		if c == '{' {
			stack[topIdx].depth++
			j++
			continue
		}
		if c == '}' {
			stack[topIdx].depth--
			j++
			if stack[topIdx].depth == 0 {
				stack = stack[:topIdx]
			}
			continue
		}
		j++
	}

	return j, out.String(), isDynamic, newlines
}

func tfTokenizeHCL(source string) []Token {
	tokens := make([]Token, 0, 64)
	i := 0
	n := len(source)
	line := 1

	for i < n {
		ch := source[i]

		if ch == ' ' || ch == '\t' || ch == '\r' {
			i++
			continue
		}
		if ch == '\n' {
			line++
			i++
			continue
		}

		// `#` line comment
		if ch == '#' {
			rel := strings.IndexByte(source[i+1:], '\n')
			if rel == -1 {
				break
			}
			line++
			i = i + 1 + rel + 1
			continue
		}

		// `//` line comment
		if ch == '/' && i+1 < n && source[i+1] == '/' {
			rel := strings.IndexByte(source[i+2:], '\n')
			if rel == -1 {
				break
			}
			line++
			i = i + 2 + rel + 1
			continue
		}

		// `/* ... */` non-nested block comment
		if ch == '/' && i+1 < n && source[i+1] == '*' {
			rel := strings.Index(source[i+2:], "*/")
			if rel == -1 {
				line += strings.Count(source[i+2:], "\n")
				break
			}
			end := i + 2 + rel
			line += strings.Count(source[i+2:end], "\n")
			i = end + 2
			continue
		}

		// Heredoc `<<MARKER` / `<<-MARKER`
		if ch == '<' && i+1 < n && source[i+1] == '<' {
			if endPos, added, ok := tfTryScanHCLHeredoc(source, i); ok {
				tokens = append(tokens, Token{Kind: tfTokHeredoc, Value: "", Line: line})
				line += added
				i = endPos
				continue
			}
		}

		// Double-quoted string literal (with HCL2 template interpolation support)
		if ch == '"' {
			endPos, val, isDynamic, added := tfScanHCLString(source, i)
			kind := TokString
			if isDynamic {
				kind = TokTemplateDynamic
			}
			tokens = append(tokens, Token{Kind: kind, Value: val, Line: line})
			line += added
			i = endPos
			continue
		}

		// HCL2 identifier
		if alpha, sz := runeAtAlpha(source, i); alpha || ch == '_' {
			j := i + sz
			for j < n {
				if source[j] == '_' || source[j] == '-' {
					j++
					continue
				}
				alnum, step := runeAtAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokIdent, Value: source[i:j], Line: line})
			i = j
			continue
		}

		// Number
		if dig, sz := runeAtDigit(source, i); dig {
			j := i + sz
			for j < n {
				if source[j] == '.' {
					j++
					continue
				}
				alnum, step := runeAtAlnum(source, j)
				if !alnum {
					break
				}
				j += step
			}
			tokens = append(tokens, Token{Kind: TokNumber, Value: source[i:j], Line: line})
			i = j
			continue
		}

		nextI := nextRuneEnd(source, i)
		tokens = append(tokens, Token{Kind: TokPunct, Value: source[i:nextI], Line: line})
		i = nextI
	}

	return tokens
}

func tfExtractOrderedObjectKeys(raw []byte) []string {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return nil
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil
	}
	var keys []string
	seen := make(map[string]bool)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := ktok.(string)
		if !ok {
			break
		}
		var discard json.RawMessage
		if err := dec.Decode(&discard); err != nil {
			break
		}
		if key != "" && !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	return keys
}

func tfDiscoverJSON(source string) DiscoveredFileTests {
	var root any
	if err := json.Unmarshal([]byte(source), &root); err != nil {
		return DiscoveredFileTests{
			LiteralTests: []string{},
			ParseError:   fmt.Sprintf("invalid JSON: %s", err.Error()),
		}
	}
	if _, ok := root.(map[string]any); !ok {
		return DiscoveredFileTests{LiteralTests: []string{}}
	}

	// Walk top-level object preserving exact JSON key order for `run`.
	dec := json.NewDecoder(strings.NewReader(source))
	tok, err := dec.Token()
	if err != nil {
		return DiscoveredFileTests{LiteralTests: []string{}}
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return DiscoveredFileTests{LiteralTests: []string{}}
	}

	var runRaw json.RawMessage
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := ktok.(string)
		if !ok {
			break
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			break
		}
		if key == "run" {
			runRaw = val
		}
	}
	if len(runRaw) == 0 {
		return DiscoveredFileTests{LiteralTests: []string{}}
	}

	found := []string{}
	rdec := json.NewDecoder(strings.NewReader(string(runRaw)))
	rtok, err := rdec.Token()
	if err != nil && err != io.EOF {
		return DiscoveredFileTests{LiteralTests: found}
	}
	switch d := rtok.(type) {
	case json.Delim:
		if d == '{' {
			found = append(found, tfExtractOrderedObjectKeys(runRaw)...)
		} else if d == '[' {
			for rdec.More() {
				var itemRaw json.RawMessage
				if err := rdec.Decode(&itemRaw); err != nil {
					break
				}
				found = append(found, tfExtractOrderedObjectKeys(itemRaw)...)
			}
		}
	}

	return DiscoveredFileTests{LiteralTests: found}
}

func tfDiscoverHCL(source string) DiscoveredFileTests {
	tokens := tfTokenizeHCL(source)
	total := len(tokens)
	found := []string{}

	braceDepth := 0
	bracketDepth := 0
	parenDepth := 0

	i := 0
	for i < total {
		tk := tokens[i]

		if braceDepth == 0 && bracketDepth == 0 && parenDepth == 0 {
			atBlockStart := i == 0 ||
				tokens[i-1].Line < tk.Line ||
				(tokens[i-1].Kind == TokPunct && tokens[i-1].Value == "}")
			if atBlockStart &&
				tk.Kind == TokIdent &&
				tk.Value == "run" &&
				i+2 < total &&
				tokens[i+1].Line == tk.Line &&
				(tokens[i+1].Kind == TokString || tokens[i+1].Kind == TokIdent) &&
				tokens[i+1].Value != "" &&
				tokens[i+2].Line == tk.Line &&
				tokens[i+2].Kind == TokPunct &&
				tokens[i+2].Value == "{" {
				found = append(found, tokens[i+1].Value)
				braceDepth++
				i += 3
				continue
			}
		}

		if tk.Kind == TokPunct {
			switch tk.Value {
			case "{":
				braceDepth++
			case "}":
				if braceDepth > 0 {
					braceDepth--
				}
			case "[":
				bracketDepth++
			case "]":
				if bracketDepth > 0 {
					bracketDepth--
				}
			case "(":
				parenDepth++
			case ")":
				if parenDepth > 0 {
					parenDepth--
				}
			}
		}

		i++
	}

	return DiscoveredFileTests{LiteralTests: found}
}

// DiscoverTerraformTestsSource extracts top-level run blocks from Terraform/OpenTofu
// HCL2 or JSON test source text.
func DiscoverTerraformTestsSource(source string) DiscoveredFileTests {
	source = normalizeTestSource(source)
	if strings.HasPrefix(strings.TrimSpace(source), "{") {
		return tfDiscoverJSON(source)
	}
	return tfDiscoverHCL(source)
}

// DiscoverTerraformTests reads a Terraform/OpenTofu test file (.tftest/.tofutest HCL or JSON)
// and extracts top-level run block names.
func DiscoverTerraformTests(path string) (DiscoveredFileTests, error) {
	source, err := ReadTestFileUTF8(path)
	if err != nil {
		return DiscoveredFileTests{}, err
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return tfDiscoverJSON(source), nil
	}
	return tfDiscoverHCL(source), nil
}
