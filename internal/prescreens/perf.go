package prescreens

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxPyScopeDepth    = 256
	maxPyPerfFStrDepth = 128
	maxRustRawHashes   = 64
)

// PerfPrescreenCapability declares a canonical language's support status for
// unbounded whole-file read scanning and ReDoS nested-quantifier regex scanning.
type PerfPrescreenCapability struct {
	Name                   string
	Extensions             []string
	UnboundedReadStatus    LanguageSupportStatus
	UnboundedReadRationale string
	RedosRegexStatus       LanguageSupportStatus
	RedosRegexRationale    string

	unboundedReadRE  *regexp.Regexp
	regexCallStartRE *regexp.Regexp
	regexSecondArgRE *regexp.Regexp
	perlQR           bool
}

// PerfPrescreenLanguageRegistry declares unbounded-read and ReDoS regex coverage
// for all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
var PerfPrescreenLanguageRegistry = []PerfPrescreenCapability{
	{
		Name:                "Python",
		Extensions:          []string{".py", ".pyi"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\.read_(?:text|bytes)\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bre\.(?:compile|search|match|fullmatch|sub|findall|finditer)\s*\(\s*`),
	},
	{
		Name:                "JS/TS/TSX",
		Extensions:          []string{".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bfs\.readFileSync\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bnew\s+RegExp\s*\(\s*`),
	},
	{
		Name:                "Go",
		Extensions:          []string{".go"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\b(?:os\.ReadFile|ioutil\.ReadFile|io\.ReadAll)\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bregexp\.(?:Must)?Compile(?:POSIX)?\s*\(\s*`),
	},
	{
		Name:                "Rust",
		Extensions:          []string{".rs"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bfs::read(?:_to_string)?\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bRegex(?:Builder)?::new\s*\(\s*`),
	},
	{
		Name:                "Java",
		Extensions:          []string{".java"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bFiles\.read(?:AllBytes|String|AllLines)\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bPattern\.compile\s*\(\s*`),
	},
	{
		Name:                "Kotlin",
		Extensions:          []string{".kt", ".kts"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`(?:\.read(?:Text|Bytes)\s*\(|\bFiles\.read(?:AllBytes|String|AllLines)\s*\()`),
		regexCallStartRE:    regexp.MustCompile(`\bRegex\s*\(\s*`),
	},
	{
		Name:                "C#",
		Extensions:          []string{".cs"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bFile\.ReadAll(?:Text|Bytes|Lines)(?:Async)?\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bnew\s+Regex\s*\(\s*`),
		regexSecondArgRE:    regexp.MustCompile(`\bRegex\.(?:Match|Matches|IsMatch|Replace|Split)\s*\(`),
	},
	{
		Name:                "Swift",
		Extensions:          []string{".swift"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\b(?:String|Data)\s*\(\s*contentsOf:`),
		regexCallStartRE:    regexp.MustCompile(`\bNSRegularExpression\s*\(\s*(?:pattern\s*:\s*)?`),
	},
	{
		Name:                "PHP",
		Extensions:          []string{".php", ".phtml"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bfile_get_contents\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bpreg_(?:match|match_all|replace|split)\s*\(\s*`),
	},
	{
		Name:                "Zig",
		Extensions:          []string{".zig"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageNotApplicable,
		RedosRegexRationale: "Zig standard library intentionally omits a built-in regular expression engine",
		unboundedReadRE:     regexp.MustCompile(`\.readToEndAlloc\s*\(`),
	},
	{
		Name:                "C/C++",
		Extensions:          []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bistreambuf_iterator\b`),
		regexCallStartRE:    regexp.MustCompile(`\bstd::w?regex(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\(\s*`),
	},
	{
		Name:                "Dart",
		Extensions:          []string{".dart"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\.readAs(?:String|Bytes|Lines)Sync\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bRegExp\s*\(\s*`),
	},
	{
		Name:                "Gleam",
		Extensions:          []string{".gleam"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bsimplifile\.read(?:_bits)?\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bregexp?\.from_string\s*\(\s*`),
	},
	{
		Name:                "Elixir",
		Extensions:          []string{".ex", ".exs"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\bFile\.read!?\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\bRegex\.compile!?\s*\(\s*`),
	},
	{
		Name:                "Scala",
		Extensions:          []string{".scala", ".sc"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`(?:\bSource\.fromFile\s*\(|\bFiles\.read(?:AllBytes|String|AllLines)\s*\()`),
		regexCallStartRE:    regexp.MustCompile(`\bnew\s+Regex\s*\(\s*`),
	},
	{
		Name:                "Ruby",
		Extensions:          []string{".rb", ".rake", ".gemspec"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\b(?:File|IO)\.read(?:lines)?(?:\s*\(|\s+)`),
		regexCallStartRE:    regexp.MustCompile(`\bRegexp\.(?:new|compile)\s*\(\s*`),
	},
	{
		Name:                "Lua",
		Extensions:          []string{".lua"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageNotApplicable,
		RedosRegexRationale: "Lua uses non-backtracking Lua string patterns rather than POSIX/PCRE regular expressions",
		unboundedReadRE:     regexp.MustCompile(`:read\s*\(\s*["']\*?a(?:ll)?["']\s*\)`),
	},
	{
		Name:                "Perl",
		Extensions:          []string{".pl", ".pm", ".t"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`(?:\bread_file\s*\(|->slurp(?:_utf8|_raw)?\b)`),
		perlQR:              true,
	},
	{
		Name:                "Bats",
		Extensions:          []string{".bats", ".sh", ".bash", ".zsh"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageNotApplicable,
		RedosRegexRationale: "POSIX/Bash shell scripts rely on external grep/sed or ERE rather than an in-process regex compiler API",
		unboundedReadRE:     regexp.MustCompile(`\$\(\s*cat\s+`),
	},
	{
		Name:                "PowerShell",
		Extensions:          []string{".ps1", ".psm1", ".psd1"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`(?i)\bGet-Content\b.*-Raw\b`),
		regexCallStartRE:    regexp.MustCompile(`(?i)\[regex\]::new\s*\(\s*`),
		regexSecondArgRE:    regexp.MustCompile(`(?i)\[regex\]::(?:match|matches|ismatch|replace)\s*\(`),
	},
	{
		Name:                "R",
		Extensions:          []string{".r", ".R", ".Rmd"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`\b(?:readLines|readChar)\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`\b(?:grepl|gsub|grep|sub|regexpr|gregexpr)\s*\(\s*`),
	},
	{
		Name:                "VB.NET",
		Extensions:          []string{".vb"},
		UnboundedReadStatus: LanguageSupported,
		RedosRegexStatus:    LanguageSupported,
		unboundedReadRE:     regexp.MustCompile(`(?i)\bFile\.ReadAll(?:Text|Bytes|Lines)(?:Async)?\s*\(`),
		regexCallStartRE:    regexp.MustCompile(`(?i)\bNew\s+Regex\s*\(\s*`),
		regexSecondArgRE:    regexp.MustCompile(`(?i)\bRegex\.(?:Match|Matches|IsMatch|Replace|Split)\s*\(`),
	},
	{
		Name:                   "SQL",
		Extensions:             []string{".sql"},
		UnboundedReadStatus:    LanguageNotApplicable,
		UnboundedReadRationale: "Declarative SQL queries and DDL scripts lack a general-purpose host whole-file read API",
		RedosRegexStatus:       LanguageNotApplicable,
		RedosRegexRationale:    "SQL regex operators are engine-specific and evaluated inside database query planners rather than host code",
	},
	{
		Name:                   "COBOL",
		Extensions:             []string{".cbl", ".cob", ".cpy", ".cut"},
		UnboundedReadStatus:    LanguageNotApplicable,
		UnboundedReadRationale: "COBOL file I/O uses fixed-record sequential/indexed READ statements rather than unbounded heap slurp APIs",
		RedosRegexStatus:       LanguageNotApplicable,
		RedosRegexRationale:    "Standard COBOL syntax has no built-in regular expression compilation API",
	},
	{
		Name:                   "Terraform/OpenTofu",
		Extensions:             []string{".tf", ".tfvars", ".tofu", ".hcl"},
		UnboundedReadStatus:    LanguageNotApplicable,
		UnboundedReadRationale: "HCL configurations are declarative infrastructure plans without general-purpose streaming vs. slurp runtime I/O",
		RedosRegexStatus:       LanguageSupported,
		regexCallStartRE:       regexp.MustCompile(`\bregex(?:all)?\s*\(\s*`),
	},
	{
		Name:                   "OPA/Rego",
		Extensions:             []string{".rego"},
		UnboundedReadStatus:    LanguageNotApplicable,
		UnboundedReadRationale: "OPA/Rego policy evaluation has no runtime filesystem-read builtins",
		RedosRegexStatus:       LanguageSupported,
		regexCallStartRE:       regexp.MustCompile(`\bregex\.(?:match|find_n|find_all_string_submatch_n|globs_match|split|replace)\s*\(\s*`),
	},
	{
		Name:                   "Helm",
		Extensions:             []string{".tpl"},
		UnboundedReadStatus:    LanguageNotApplicable,
		UnboundedReadRationale: "Helm templates render static chart bundles at deploy time without runtime streaming filesystem I/O",
		RedosRegexStatus:       LanguageNotApplicable,
		RedosRegexRationale:    "Helm chart templates render deployment YAML without host-side regex compilation APIs",
	},
}

var (
	// Fallback generic patterns for extensions outside the 27-language registry (e.g., notebooks).
	unboundedReadRE = regexp.MustCompile(
		`(?:\.read_text\s*\(|\.read_bytes\s*\(|\bfs\.readFileSync\s*\(|\bos\.ReadFile\s*\(|\bioutil\.ReadFile\s*\(|\bio\.ReadAll\s*\()`,
	)
	regexCallStartRE = regexp.MustCompile(
		`(?:\bre\.(?:compile|search|match|fullmatch|sub|findall|finditer)|\bRegex::new|\bregexp\.MustCompile)\s*\(\s*`,
	)
	perlQRStartRE = regexp.MustCompile(`\bqr\s*/`)

	extPerfLangKnown          map[string]bool
	extToPerfUnboundedReadRE  map[string][]*regexp.Regexp
	extToPerfRegexCallRE      map[string][]*regexp.Regexp
	extToPerfRegexSecondArgRE map[string][]*regexp.Regexp
	extSupportsPerlQR         map[string]bool
)

func init() {
	extPerfLangKnown = make(map[string]bool, 64)
	extToPerfUnboundedReadRE = make(map[string][]*regexp.Regexp, 64)
	extToPerfRegexCallRE = make(map[string][]*regexp.Regexp, 64)
	extToPerfRegexSecondArgRE = make(map[string][]*regexp.Regexp, 16)
	extSupportsPerlQR = make(map[string]bool, 4)

	for _, capSpec := range PerfPrescreenLanguageRegistry {
		seenExt := make(map[string]bool, len(capSpec.Extensions))
		for _, rawExt := range capSpec.Extensions {
			ext := strings.ToLower(rawExt)
			if seenExt[ext] {
				continue
			}
			seenExt[ext] = true
			extPerfLangKnown[ext] = true
			if capSpec.unboundedReadRE != nil {
				extToPerfUnboundedReadRE[ext] = append(extToPerfUnboundedReadRE[ext], capSpec.unboundedReadRE)
			}
			if capSpec.regexCallStartRE != nil {
				extToPerfRegexCallRE[ext] = append(extToPerfRegexCallRE[ext], capSpec.regexCallStartRE)
			}
			if capSpec.regexSecondArgRE != nil {
				extToPerfRegexSecondArgRE[ext] = append(extToPerfRegexSecondArgRE[ext], capSpec.regexSecondArgRE)
			}
			if capSpec.perlQR {
				extSupportsPerlQR[ext] = true
			}
		}
	}
}

var boundedReadGuardMarkers = []string{
	"max_bytes",
	"st_size",
	"read_regular_utf8_bounded",
	"MAX_",
	"limit",
	"LimitReader",
	"max_size",
	"DEFAULT_MAX_SCAN_BYTES",
}

var pyRegexFuncs = map[string]bool{
	"compile":   true,
	"search":    true,
	"match":     true,
	"fullmatch": true,
	"sub":       true,
	"findall":   true,
	"finditer":  true,
}

var hotLoopCalls = map[[2]string]bool{
	{"re", "compile"}:              true,
	{"subprocess", "run"}:          true,
	{"subprocess", "Popen"}:        true,
	{"subprocess", "check_output"}: true,
	{"os", "system"}:               true,
}

var asyncBlockingCalls = map[string]bool{
	"time.sleep":              true,
	"requests.get":            true,
	"requests.post":           true,
	"requests.put":            true,
	"requests.delete":         true,
	"requests.patch":          true,
	"requests.head":           true,
	"requests.options":        true,
	"requests.request":        true,
	"urllib.request.urlopen":  true,
	"subprocess.run":          true,
	"subprocess.Popen":        true,
	"subprocess.check_output": true,
	"subprocess.call":         true,
}

var perfExcludedDirs = map[string]bool{
	"tests":     true,
	"test":      true,
	"__tests__": true,
	"docs":      true,
	"doc":       true,
}

var perfExcludedExts = []string{".md", ".markdown", ".rst", ".txt"}

// posixStem mirrors Python's PurePosixPath.stem (strips final suffix when valid).
func posixStem(name string) string {
	trimmed := strings.TrimLeft(name, ".")
	if trimmed == "" || strings.HasSuffix(name, ".") {
		return name
	}
	dotIdx := strings.LastIndexByte(trimmed, '.')
	if dotIdx < 0 {
		return name
	}
	leadDots := len(name) - len(trimmed)
	return name[:leadDots+dotIdx]
}

// isPerfExcludedPath reports whether relPath should be excluded from
// performance prescreens (all 27 languages' test paths via testparsers.MatchesTestPath,
// companion test paths, test directories, and docs/prose files).
func isPerfExcludedPath(relPath string) bool {
	norm := strings.ReplaceAll(relPath, `\`, "/")
	norm = strings.TrimLeft(norm, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	if norm == "" {
		return true
	}
	if testparsers.MatchesTestPath(norm) {
		return true
	}
	cleaned := path.Clean(strings.ToLower(norm))
	if cleaned == "." || cleaned == "" {
		return true
	}
	parts := strings.Split(cleaned, "/")
	for _, dirPart := range parts[:len(parts)-1] {
		if perfExcludedDirs[dirPart] {
			return true
		}
	}
	name := parts[len(parts)-1]
	for _, ext := range perfExcludedExts {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	if testparsers.UnsupportedTestFileRe.MatchString(path.Base(norm)) {
		return true
	}
	if strings.HasPrefix(name, "test_") {
		return true
	}
	stem := posixStem(name)
	if strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
		return true
	}
	return false
}

// uintStrGt compares two non-negative ASCII decimal strings (a > b) without integer overflow.
func uintStrGt(a, b string) bool {
	na := strings.TrimLeft(a, "0")
	if na == "" {
		na = "0"
	}
	nb := strings.TrimLeft(b, "0")
	if nb == "" {
		nb = "0"
	}
	return len(na) > len(nb) || (len(na) == len(nb) && na > nb)
}

// consumeRegexQuantifier consumes a regex quantifier at pos in strictly linear time
// (zero integer overflow risk on arbitrarily long digit strings).
// Returns (newPos, isVariableRepeating, isPossessive).
func consumeRegexQuantifier(pattern string, pos int) (int, bool, bool) {
	n := len(pattern)
	if pos >= n {
		return pos, false, false
	}

	ch := pattern[pos]
	if ch == '*' || ch == '+' {
		nxt := pos + 1
		if nxt < n && pattern[nxt] == '+' {
			return nxt + 1, true, true
		}
		if nxt < n && pattern[nxt] == '?' {
			return nxt + 1, true, false
		}
		return nxt, true, false
	}

	if ch == '?' {
		nxt := pos + 1
		if nxt < n && (pattern[nxt] == '+' || pattern[nxt] == '?') {
			nxt++
		}
		return nxt, false, true
	}

	if ch == '{' {
		j := pos + 1
		d1Start := j
		for j < n && pattern[j] >= '0' && pattern[j] <= '9' {
			j++
		}
		if j >= n {
			return pos, false, false
		}
		var lowStr string
		var highStr string
		hasHigh := false
		if j == d1Start {
			// Support upper-bound-only `{,n}` quantifiers (requires at least one digit after ',').
			if pattern[j] != ',' {
				return pos, false, false
			}
			lowStr = "0"
			j++
			d2Start := j
			for j < n && pattern[j] >= '0' && pattern[j] <= '9' {
				j++
			}
			if j == d2Start || j >= n || pattern[j] != '}' {
				return pos, false, false
			}
			highStr = pattern[d2Start:j]
			hasHigh = true
		} else {
			lowStr = pattern[d1Start:j]
			if pattern[j] == '}' {
				// Exact fixed repetition `{m}` — not variable-length.
				return j + 1, false, true
			}
			if pattern[j] != ',' {
				return pos, false, false
			}
			j++
			d2Start := j
			for j < n && pattern[j] >= '0' && pattern[j] <= '9' {
				j++
			}
			if j >= n || pattern[j] != '}' {
				return pos, false, false
			}
			if j > d2Start {
				highStr = pattern[d2Start:j]
				hasHigh = true
			}
		}

		endPos := j + 1
		isPoss := false
		if endPos < n && pattern[endPos] == '+' {
			endPos++
			isPoss = true
		} else if endPos < n && pattern[endPos] == '?' {
			endPos++
		}

		isVarRep := true
		if hasHigh {
			normHigh := strings.TrimLeft(highStr, "0")
			if normHigh == "" {
				normHigh = "0"
			}
			isVarRep = normHigh != "0" && normHigh != "1" && uintStrGt(normHigh, lowStr)
		}
		return endPos, isVarRep, isPoss
	}

	return pos, false, false
}

type regexGroupFrame struct {
	hasBacktrackableQuant bool
	isAtomic              bool
}

func isRegexGroupNameChar(s string, i int) (bool, int) {
	b := s[i]
	if b < utf8.RuneSelf {
		return isASCIIAlnum(b) || b == '_', 1
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_', sz
}

// HasNestedQuantifier detects nested variable quantifiers (ReDoS risk) in strictly
// O(len(pattern)) time using a single-pass character/bracket/group-depth scanner
// with an explicit heap slice stack (zero recursion, zero regexes).
func HasNestedQuantifier(pattern string) bool {
	n := len(pattern)
	i := 0
	inCharClass := false
	groupStack := make([]regexGroupFrame, 0, 16)

	for i < n {
		ch := pattern[i]

		if inCharClass {
			if ch == '\\' {
				i += 2
			} else if ch == ']' {
				inCharClass = false
				i++
			} else {
				i++
			}
			continue
		}

		if ch == '\\' {
			i += 2
			continue
		}

		if ch == '[' {
			inCharClass = true
			i++
			if i < n && pattern[i] == '^' {
				i++
			}
			if i < n && pattern[i] == ']' {
				i++
			}
			continue
		}

		if ch == '(' {
			if i+1 < n && pattern[i+1] == '?' {
				rest := pattern[i+1:]
				if strings.HasPrefix(rest, "?#") {
					// Comment group (?#...) — skip until unescaped ')'.
					i += 3
					for i < n {
						if pattern[i] == '\\' {
							i += 2
						} else if pattern[i] == ')' {
							i++
							break
						} else {
							i++
						}
					}
					continue
				}
				isAtomic := strings.HasPrefix(rest, "?>")
				switch {
				case strings.HasPrefix(rest, "?<=") || strings.HasPrefix(rest, "?<!"):
					i += 4
				case strings.HasPrefix(rest, "?:") || strings.HasPrefix(rest, "?=") ||
					strings.HasPrefix(rest, "?!") || strings.HasPrefix(rest, "?>"):
					i += 3
				case strings.HasPrefix(rest, "?P<"):
					j := i + 4
					for j < n {
						ok, sz := isRegexGroupNameChar(pattern, j)
						if !ok {
							break
						}
						j += sz
					}
					if j < n && pattern[j] == '>' {
						i = j + 1
					} else {
						i = j
					}
				case strings.HasPrefix(rest, "?("):
					j := i + 3
					for j < n {
						ok, sz := isRegexGroupNameChar(pattern, j)
						if !ok {
							break
						}
						j += sz
					}
					if j < n && pattern[j] == ')' {
						i = j + 1
					} else {
						i = j
					}
				default:
					// Inline flags (?i) or (?imsx:...) — advance past flag letters/colon.
					j := i + 2
					for j < n && strings.IndexByte("aiLmsux-", pattern[j]) >= 0 {
						j++
					}
					if j < n && pattern[j] == ':' {
						i = j + 1
					} else {
						i = j
					}
				}
				groupStack = append(groupStack, regexGroupFrame{isAtomic: isAtomic})
			} else {
				groupStack = append(groupStack, regexGroupFrame{})
				i++
			}
			continue
		}

		if ch == ')' {
			if len(groupStack) > 0 {
				top := groupStack[len(groupStack)-1]
				groupStack = groupStack[:len(groupStack)-1]
				newI, isRep, isPoss := consumeRegexQuantifier(pattern, i+1)
				if isRep {
					if top.hasBacktrackableQuant && !top.isAtomic {
						return true
					}
					if len(groupStack) > 0 && !isPoss {
						groupStack[len(groupStack)-1].hasBacktrackableQuant = true
					}
					i = newI
					continue
				}
				if len(groupStack) > 0 && top.hasBacktrackableQuant && !top.isAtomic {
					groupStack[len(groupStack)-1].hasBacktrackableQuant = true
				}
				if newI > i+1 {
					i = newI
				} else {
					i++
				}
				continue
			}
			i++
			continue
		}

		if ch == '*' || ch == '+' || ch == '{' {
			newI, isRep, isPoss := consumeRegexQuantifier(pattern, i)
			if newI > i {
				if isRep && !isPoss && len(groupStack) > 0 {
					groupStack[len(groupStack)-1].hasBacktrackableQuant = true
				}
				i = newI
				continue
			}
		}

		i++
	}

	return false
}

// quoteScanMemo memoizes unclosed string delimiters per line so repeated
// unclosed quotes or Rust raw-string openings never rescan to EOL in O(L^2).
type quoteScanMemo struct {
	failedSimple  [256]bool
	failedTriple  [256]bool
	failedRawHash map[int]bool
}

func (m *quoteScanMemo) markFailedRawHash(hashCount int) {
	if m == nil {
		return
	}
	if m.failedRawHash == nil {
		m.failedRawHash = make(map[int]bool)
	}
	m.failedRawHash[hashCount] = true
}

// extractQuotedLiteralAt linearly extracts a string literal starting at pos
// (handles Python raw/prefix quotes, C# verbatim @"...", and Rust raw r#"..."#).
// Returns (decodedLiteral, endPosAfterClosingDelim, ok).
func extractQuotedLiteralAt(line string, pos int, memo *quoteScanMemo) (string, int, bool) {
	n := len(line)
	i := pos
	isRaw := false
	for i < n && strings.IndexByte("rRuUbB@", line[i]) >= 0 {
		if line[i] == 'r' || line[i] == 'R' || line[i] == '@' {
			isRaw = true
		}
		i++
	}
	if i >= n {
		return "", 0, false
	}

	// Rust raw string literal: r#"..."# or r##"..."##
	if isRaw && line[i] == '#' {
		hashStart := i
		for i < n && line[i] == '#' {
			i++
		}
		hashCount := i - hashStart
		if hashCount > maxRustRawHashes || i >= n || line[i] != '"' {
			return "", 0, false
		}
		if memo != nil && memo.failedRawHash[hashCount] {
			return "", 0, false
		}
		start := i + 1
		closing := `"` + strings.Repeat("#", hashCount)
		if endRel := strings.Index(line[start:], closing); endRel >= 0 {
			return line[start : start+endRel], start + endRel + len(closing), true
		}
		memo.markFailedRawHash(hashCount)
		return "", 0, false
	}

	quote := line[i]
	if quote != '"' && quote != '\'' && quote != '`' {
		return "", 0, false
	}

	// Handle triple-quoted Python literals on a single line.
	if (quote == '"' || quote == '\'') && i+2 < n && line[i+1] == quote && line[i+2] == quote {
		if memo != nil && memo.failedTriple[quote] {
			return "", 0, false
		}
		delim := line[i : i+3]
		start := i + 3
		j := start
		for j < n {
			if line[j] == '\\' {
				j += 2
				continue
			}
			if strings.HasPrefix(line[j:], delim) {
				return line[start:j], j + 3, true
			}
			j++
		}
		if memo != nil {
			memo.failedTriple[quote] = true
		}
		return "", 0, false
	}

	if memo != nil && memo.failedSimple[quote] {
		return "", 0, false
	}
	j := i + 1
	var out strings.Builder
	for j < n {
		ch := line[j]
		if quote == '`' {
			if ch == '`' {
				return out.String(), j + 1, true
			}
			out.WriteByte(ch)
			j++
			continue
		}
		if ch == '\\' {
			if j+1 < n {
				nxt := line[j+1]
				if isRaw {
					out.WriteByte(ch)
					out.WriteByte(nxt)
				} else if nxt == '\\' || nxt == '"' || nxt == '\'' {
					out.WriteByte(nxt)
				} else {
					out.WriteByte(ch)
					out.WriteByte(nxt)
				}
				j += 2
				continue
			}
			if memo != nil {
				memo.failedSimple[quote] = true
			}
			return "", 0, false
		}
		if ch == quote {
			return out.String(), j + 1, true
		}
		out.WriteByte(ch)
		j++
	}
	if memo != nil {
		memo.failedSimple[quote] = true
	}
	return "", 0, false
}

// findSecondArgPositions computes the start byte index of the second argument
// (immediately after the first top-level ',') for every matched call opening '('
// in strictly O(len(line)) single-pass time using an explicit delimiter stack.
// Returned positions are guaranteed strictly ascending.
func findSecondArgPositions(line string, matches [][]int) []int {
	if len(matches) == 0 {
		return nil
	}
	n := len(line)
	targetOpenParens := make(map[int]bool, len(matches))
	for _, m := range matches {
		if m[1] > 0 && line[m[1]-1] == '(' {
			targetOpenParens[m[1]-1] = true
		}
	}
	if len(targetOpenParens) == 0 {
		return nil
	}

	type delimFrame struct {
		delim     byte
		isTarget  bool
		seenComma bool
	}
	stack := make([]delimFrame, 0, 16)
	var positions []int
	var inQuote byte
	isVerbatim := false

	// Scan from index 0 so preceding string literals enter/exit inQuote cleanly
	// (preventing quote-state inversion when a fake call appears inside a string).
	for i := 0; i < n; i++ {
		ch := line[i]
		if inQuote != 0 {
			// Handle C# verbatim doubled quotes (`""`) without closing or clearing isVerbatim.
			if isVerbatim && inQuote == '"' && ch == '"' && i+1 < n && line[i+1] == '"' {
				i++
				continue
			}
			if !isVerbatim && ch == '\\' {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
				isVerbatim = false
			}
			continue
		}
		switch ch {
		case '"':
			inQuote = '"'
			isVerbatim = i > 0 && line[i-1] == '@'
		case '\'', '`':
			inQuote = ch
			isVerbatim = ch == '`'
		case '(':
			stack = append(stack, delimFrame{
				delim:    '(',
				isTarget: targetOpenParens[i],
			})
		case '[', '{':
			stack = append(stack, delimFrame{delim: ch})
		case ')', ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ',':
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.delim == '(' && top.isTarget && !top.seenComma {
					top.seenComma = true
					j := i + 1
					for j < n && (line[j] == ' ' || line[j] == '\t') {
						j++
					}
					if j < n {
						positions = append(positions, j)
					}
				}
			}
		}
	}
	return positions
}

// extractPerlQRLiterals extracts Perl qr/.../ regex bodies in strictly O(len(line)).
func extractPerlQRLiterals(line string) []string {
	if !strings.Contains(line, "qr") {
		return nil
	}
	matches := perlQRStartRE.FindAllStringIndex(line, -1)
	if len(matches) == 0 {
		return nil
	}
	var literals []string
	n := len(line)
	scanFloor := 0
	for _, m := range matches {
		start := m[1]
		if start < scanFloor {
			continue
		}
		j := start
		closed := false
		for j < n {
			if line[j] == '\\' {
				j += 2
				continue
			}
			if line[j] == '/' {
				if j > start {
					literals = append(literals, line[start:j])
				}
				scanFloor = j + 1
				closed = true
				break
			}
			j++
		}
		if !closed {
			// No unescaped '/' remains anywhere to EOL.
			break
		}
	}
	return literals
}

// extractRegexLiteralsFromLine extracts regex string literals passed to regex compilation/matching APIs in strictly O(len(line)).
func extractRegexLiteralsFromLine(line string) []string {
	return extractRegexLiteralsFromLineForPath(line, "")
}

func extractRegexLiteralsFromLineForPath(line, relPath string) []string {
	ext := strings.ToLower(path.Ext(relPath))
	var firstArgREs []*regexp.Regexp
	var secondArgREs []*regexp.Regexp
	checkPerlQR := false

	if ext != "" && extPerfLangKnown[ext] {
		firstArgREs = extToPerfRegexCallRE[ext]
		secondArgREs = extToPerfRegexSecondArgRE[ext]
		checkPerlQR = extSupportsPerlQR[ext]
	} else {
		firstArgREs = []*regexp.Regexp{regexCallStartRE}
	}

	var literals []string
	if strings.IndexByte(line, '(') >= 0 {
		var memo quoteScanMemo
		for _, re := range firstArgREs {
			scanFloor := 0
			for _, m := range re.FindAllStringIndex(line, -1) {
				if m[1] < scanFloor {
					continue
				}
				if lit, endPos, ok := extractQuotedLiteralAt(line, m[1], &memo); ok {
					scanFloor = endPos
					if lit != "" {
						literals = append(literals, lit)
					}
				}
			}
		}
		for _, re := range secondArgREs {
			matches := re.FindAllStringIndex(line, -1)
			if len(matches) == 0 {
				continue
			}
			scanFloor := 0
			for _, arg2 := range findSecondArgPositions(line, matches) {
				if arg2 < scanFloor {
					continue
				}
				if lit, endPos, ok := extractQuotedLiteralAt(line, arg2, &memo); ok {
					scanFloor = endPos
					if lit != "" {
						literals = append(literals, lit)
					}
				}
			}
		}
	}
	if checkPerlQR {
		literals = append(literals, extractPerlQRLiterals(line)...)
	}
	return literals
}

func matchesUnboundedReadForPath(line, relPath string) bool {
	ext := strings.ToLower(path.Ext(relPath))
	if ext != "" && extPerfLangKnown[ext] {
		for _, re := range extToPerfUnboundedReadRE[ext] {
			if re.MatchString(line) {
				return true
			}
		}
		return false
	}
	return strings.IndexByte(line, '(') >= 0 && unboundedReadRE.MatchString(line)
}

// --- Pure-Go Python Scope & Call Performance Analyzer ---

type pyPerfTokKind uint8

const (
	ptNewline pyPerfTokKind = iota
	ptIdent
	ptString // plain or raw non-bytes non-fstring string literal
	ptLParen
	ptRParen
	ptLBrack
	ptRBrack
	ptLBrace
	ptRBrace
	ptDot
	ptColon
	ptComma
	ptSemi
	ptAt
	ptOther
)

type pyPerfTok struct {
	kind    pyPerfTokKind
	text    string
	strVal  string
	line    int
	endLine int
	indent  int // physical line indentation column (expanded tabs) for first token on line
}

func decodePyStringBody(raw string, isRaw bool) string {
	if isRaw || !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	n := len(raw)
	for i := 0; i < n; {
		if raw[i] != '\\' || i+1 >= n {
			b.WriteByte(raw[i])
			i++
			continue
		}
		nxt := raw[i+1]
		switch nxt {
		case '\\', '\'', '"':
			b.WriteByte(nxt)
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case '\n':
			// Escaped line continuation inside string literal.
			i += 2
		default:
			b.WriteByte('\\')
			b.WriteByte(nxt)
			i += 2
		}
	}
	return b.String()
}

type pyPerfFStrFrame struct {
	kind        fstrFrameKind
	quote       string
	isTriple    bool
	isRaw       bool
	parenDepth  int
	nestedBrace int
	lambdaDepth int
}

// tokenizePyPerf tokenizes Python source in a single strictly O(N) pass with
// implicit line joining across (), [], {}, tab-expanded indentation tracking,
// and an iterative explicit heap-stack f-string frame machine (zero recursion,
// bounded depth <= maxPyPerfFStrDepth) supporting Python 3.12+ PEP 701 nested
// quotes, format specs, and calls inside f-string expressions.
func tokenizePyPerf(source string) []pyPerfTok {
	n := len(source)
	tokens := make([]pyPerfTok, 0, 128)
	pos := 0
	line := 1
	parenDepth := 0
	atLineStart := true
	lineIndent := 0
	lineHasToken := false
	fstack := make([]pyPerfFStrFrame, 0, 8)
	noCloseBraceUntil := -1

	for pos < n {
		// Branch A: inside f-string literal body.
		if len(fstack) > 0 && fstack[len(fstack)-1].kind == frameFString {
			top := &fstack[len(fstack)-1]
			if strings.HasPrefix(source[pos:], top.quote) {
				pos += len(top.quote)
				fstack = fstack[:len(fstack)-1]
				continue
			}
			ch := source[pos]
			if ch == '\n' {
				if !top.isTriple {
					// Unterminated single-line f-string: unwind this frame and let outer context handle '\n'.
					fstack = fstack[:len(fstack)-1]
					continue
				}
				line++
				pos++
				continue
			}
			if ch == '\\' {
				// Skip Python named unicode escapes `\N{...}` in non-raw f-strings in strictly O(N) time.
				if !top.isRaw && pos+2 < n && source[pos+1] == 'N' && source[pos+2] == '{' {
					if pos+3 >= noCloseBraceUntil {
						k := pos + 3
						for k < n && source[k] != '}' && source[k] != '\n' && source[k] != '\\' && source[k] != '{' && source[k] != top.quote[0] {
							k++
						}
						if k < n && source[k] == '}' {
							pos = k + 1
							continue
						}
						noCloseBraceUntil = k
					}
				}
				if pos+1 < n {
					if source[pos+1] == '{' || source[pos+1] == '}' {
						pos++
						continue
					}
					if source[pos+1] == '\n' {
						line++
					}
					pos += 2
				} else {
					pos++
				}
				continue
			}
			if ch == '{' {
				if pos+1 < n && source[pos+1] == '{' {
					pos += 2
					continue
				}
				if len(fstack) >= maxPyPerfFStrDepth {
					break
				}
				fstack = append(fstack, pyPerfFStrFrame{
					kind:     frameFExpr,
					quote:    top.quote,
					isTriple: top.isTriple,
					isRaw:    top.isRaw,
				})
				tokens = append(tokens, pyPerfTok{kind: ptLBrace, line: line, endLine: line, indent: lineIndent})
				lineHasToken = true
				pos++
				continue
			}
			if ch == '}' {
				if pos+1 < n && source[pos+1] == '}' {
					pos += 2
					continue
				}
				pos++
				continue
			}
			pos++
			continue
		}

		// Branch B: inside f-string format_spec (`#` and quotes are literal; nested `{...}` re-enters expression mode).
		if len(fstack) > 0 && fstack[len(fstack)-1].kind == frameFormatSpec {
			top := &fstack[len(fstack)-1]
			if strings.HasPrefix(source[pos:], top.quote) {
				fstack = fstack[:len(fstack)-1]
				tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
				continue
			}
			ch := source[pos]
			if ch == '\n' {
				if !top.isTriple {
					fstack = fstack[:len(fstack)-1]
					tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
					continue
				}
				line++
				pos++
				continue
			}
			if ch == '\\' {
				if !top.isRaw && pos+2 < n && source[pos+1] == 'N' && source[pos+2] == '{' {
					if pos+3 >= noCloseBraceUntil {
						k := pos + 3
						for k < n && source[k] != '}' && source[k] != '\n' && source[k] != '\\' && source[k] != '{' && source[k] != top.quote[0] {
							k++
						}
						if k < n && source[k] == '}' {
							pos = k + 1
							continue
						}
						noCloseBraceUntil = k
					}
				}
				if pos+1 < n {
					if source[pos+1] == '{' || source[pos+1] == '}' {
						pos++
						continue
					}
					if source[pos+1] == '\n' {
						line++
					}
					pos += 2
				} else {
					pos++
				}
				continue
			}
			if ch == '{' {
				if len(fstack) >= maxPyPerfFStrDepth {
					break
				}
				fstack = append(fstack, pyPerfFStrFrame{
					kind:     frameFExpr,
					quote:    top.quote,
					isTriple: top.isTriple,
					isRaw:    top.isRaw,
				})
				tokens = append(tokens, pyPerfTok{kind: ptLBrace, line: line, endLine: line, indent: lineIndent})
				lineHasToken = true
				pos++
				continue
			}
			if ch == '}' {
				fstack = fstack[:len(fstack)-1]
				tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
				pos++
				continue
			}
			pos++
			continue
		}

		// Branch C: normal Python code (top-level or inside frameFExpr).
		inFExpr := len(fstack) > 0
		ch := source[pos]

		// Measure physical line indentation (only at top-level outside f-strings).
		if !inFExpr && atLineStart {
			col := 0
			for pos < n {
				if source[pos] == ' ' {
					col++
					pos++
				} else if source[pos] == '\t' {
					col = ((col / 8) + 1) * 8
					pos++
				} else {
					break
				}
			}
			atLineStart = false
			if parenDepth == 0 {
				lineIndent = col
			}
			if pos >= n {
				break
			}
			ch = source[pos]
		}

		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\f' {
			pos++
			continue
		}

		// Explicit line continuation
		if ch == '\\' && pos+1 < n && source[pos+1] == '\n' {
			line++
			pos += 2
			continue
		}

		// Comment
		if ch == '#' {
			for pos < n && source[pos] != '\n' {
				pos++
			}
			continue
		}

		// Newline
		if ch == '\n' {
			if !inFExpr {
				if parenDepth == 0 && lineHasToken {
					tokens = append(tokens, pyPerfTok{kind: ptNewline, line: line, endLine: line})
					lineHasToken = false
				}
				atLineStart = true
			}
			line++
			pos++
			continue
		}

		// String / bytes / f-string literal
		if pfxLen, isRaw, isBytes, isFStr, delim, ok := matchPyStringStart(source, pos); ok {
			if isFStr {
				if len(fstack) >= maxPyPerfFStrDepth {
					break
				}
				tokens = append(tokens, pyPerfTok{
					kind:    ptOther,
					line:    line,
					endLine: line,
					indent:  lineIndent,
				})
				lineHasToken = true
				fstack = append(fstack, pyPerfFStrFrame{
					kind:     frameFString,
					quote:    delim,
					isTriple: len(delim) == 3,
					isRaw:    isRaw,
				})
				pos += pfxLen + len(delim)
				continue
			}

			startLine := line
			bodyStart := pos + pfxLen + len(delim)
			pos = bodyStart
			isTriple := len(delim) == 3
			closed := false
			bodyEnd := pos
			for pos < n {
				if source[pos] == '\\' {
					if pos+1 < n {
						if source[pos+1] == '\n' {
							line++
						}
						pos += 2
						continue
					}
					pos++
					break
				}
				if strings.HasPrefix(source[pos:], delim) {
					bodyEnd = pos
					pos += len(delim)
					closed = true
					break
				}
				if source[pos] == '\n' {
					if !isTriple {
						break
					}
					line++
				}
				pos++
			}
			if !closed {
				bodyEnd = pos
			}
			if !isBytes && closed {
				tokens = append(tokens, pyPerfTok{
					kind:    ptString,
					strVal:  decodePyStringBody(source[bodyStart:bodyEnd], isRaw),
					line:    startLine,
					endLine: line,
					indent:  lineIndent,
				})
			} else {
				tokens = append(tokens, pyPerfTok{
					kind:    ptOther,
					line:    startLine,
					endLine: line,
					indent:  lineIndent,
				})
			}
			lineHasToken = true
			continue
		}

		// Identifiers & keywords
		if ok, _ := isPyIdentStart(source, pos); ok {
			ident, nextPos := scanPyIdent(source, pos)
			if inFExpr && ident == "lambda" {
				top := &fstack[len(fstack)-1]
				if top.parenDepth == 0 && top.nestedBrace == 0 {
					top.lambdaDepth++
				}
			}
			tokens = append(tokens, pyPerfTok{
				kind:    ptIdent,
				text:    ident,
				line:    line,
				endLine: line,
				indent:  lineIndent,
			})
			lineHasToken = true
			pos = nextPos
			continue
		}

		// Punctuation inside frameFExpr
		if inFExpr {
			top := &fstack[len(fstack)-1]
			switch ch {
			case '(':
				top.parenDepth++
				tokens = append(tokens, pyPerfTok{kind: ptLParen, line: line, endLine: line, indent: lineIndent})
			case ')':
				if top.parenDepth > 0 {
					top.parenDepth--
				}
				tokens = append(tokens, pyPerfTok{kind: ptRParen, line: line, endLine: line, indent: lineIndent})
			case '[':
				top.parenDepth++
				tokens = append(tokens, pyPerfTok{kind: ptLBrack, line: line, endLine: line, indent: lineIndent})
			case ']':
				if top.parenDepth > 0 {
					top.parenDepth--
				}
				tokens = append(tokens, pyPerfTok{kind: ptRBrack, line: line, endLine: line, indent: lineIndent})
			case '{':
				top.nestedBrace++
				tokens = append(tokens, pyPerfTok{kind: ptLBrace, line: line, endLine: line, indent: lineIndent})
			case '}':
				if top.nestedBrace > 0 {
					top.nestedBrace--
					tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
				} else {
					fstack = fstack[:len(fstack)-1]
					tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
				}
			case ':':
				if pos+1 < n && source[pos+1] == '=' {
					tokens = append(tokens, pyPerfTok{kind: ptOther, line: line, endLine: line, indent: lineIndent})
					pos += 2
					lineHasToken = true
					continue
				}
				if top.parenDepth == 0 && top.nestedBrace == 0 {
					if top.lambdaDepth > 0 {
						top.lambdaDepth--
						tokens = append(tokens, pyPerfTok{kind: ptColon, line: line, endLine: line, indent: lineIndent})
					} else {
						top.kind = frameFormatSpec
						pos++
						continue
					}
				} else {
					tokens = append(tokens, pyPerfTok{kind: ptColon, line: line, endLine: line, indent: lineIndent})
				}
			case '.':
				tokens = append(tokens, pyPerfTok{kind: ptDot, line: line, endLine: line, indent: lineIndent})
			case ',':
				tokens = append(tokens, pyPerfTok{kind: ptComma, line: line, endLine: line, indent: lineIndent})
			case ';':
				tokens = append(tokens, pyPerfTok{kind: ptSemi, line: line, endLine: line, indent: lineIndent})
			case '@':
				tokens = append(tokens, pyPerfTok{kind: ptAt, line: line, endLine: line, indent: lineIndent})
			default:
				tokens = append(tokens, pyPerfTok{kind: ptOther, line: line, endLine: line, indent: lineIndent})
			}
			lineHasToken = true
			pos++
			continue
		}

		// Top-level punctuation
		switch ch {
		case '(':
			parenDepth++
			tokens = append(tokens, pyPerfTok{kind: ptLParen, line: line, endLine: line, indent: lineIndent})
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			tokens = append(tokens, pyPerfTok{kind: ptRParen, line: line, endLine: line, indent: lineIndent})
		case '[':
			parenDepth++
			tokens = append(tokens, pyPerfTok{kind: ptLBrack, line: line, endLine: line, indent: lineIndent})
		case ']':
			if parenDepth > 0 {
				parenDepth--
			}
			tokens = append(tokens, pyPerfTok{kind: ptRBrack, line: line, endLine: line, indent: lineIndent})
		case '{':
			parenDepth++
			tokens = append(tokens, pyPerfTok{kind: ptLBrace, line: line, endLine: line, indent: lineIndent})
		case '}':
			if parenDepth > 0 {
				parenDepth--
			}
			tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
		case '.':
			tokens = append(tokens, pyPerfTok{kind: ptDot, line: line, endLine: line, indent: lineIndent})
		case ':':
			if pos+1 < n && source[pos+1] == '=' {
				tokens = append(tokens, pyPerfTok{kind: ptOther, line: line, endLine: line, indent: lineIndent})
				pos += 2
				lineHasToken = true
				continue
			}
			tokens = append(tokens, pyPerfTok{kind: ptColon, line: line, endLine: line, indent: lineIndent})
		case ',':
			tokens = append(tokens, pyPerfTok{kind: ptComma, line: line, endLine: line, indent: lineIndent})
		case ';':
			tokens = append(tokens, pyPerfTok{kind: ptSemi, line: line, endLine: line, indent: lineIndent})
		case '@':
			tokens = append(tokens, pyPerfTok{kind: ptAt, line: line, endLine: line, indent: lineIndent})
		default:
			tokens = append(tokens, pyPerfTok{kind: ptOther, line: line, endLine: line, indent: lineIndent})
		}
		lineHasToken = true
		pos++
	}

	// Close any synthetic f-string expression braces left open at EOF or depth cap.
	for len(fstack) > 0 {
		top := fstack[len(fstack)-1]
		fstack = fstack[:len(fstack)-1]
		if top.kind == frameFExpr || top.kind == frameFormatSpec {
			tokens = append(tokens, pyPerfTok{kind: ptRBrace, line: line, endLine: line, indent: lineIndent})
		}
	}

	if lineHasToken {
		tokens = append(tokens, pyPerfTok{kind: ptNewline, line: line, endLine: line})
	}
	return tokens
}

// buildMatchingBrackets precomputes matching closing token indices for `(`, `[`, `{`
// in a single O(N) stack pass.
func buildMatchingBrackets(tokens []pyPerfTok) []int {
	match := make([]int, len(tokens))
	for i := range match {
		match[i] = -1
	}
	openStack := make([]int, 0, 32)
	for i, tok := range tokens {
		switch tok.kind {
		case ptLParen, ptLBrack, ptLBrace:
			openStack = append(openStack, i)
		case ptRParen, ptRBrack, ptRBrace:
			if len(openStack) > 0 {
				openIdx := openStack[len(openStack)-1]
				openStack = openStack[:len(openStack)-1]
				match[openIdx] = i
			}
		}
	}
	return match
}

type pyStmtSpan struct {
	start  int
	end    int // exclusive
	indent int
}

// splitPyStatements slices tokens into logical statements separated by ptNewline.
// Semicolons stay within the same logical line so single-line compound suites
// (e.g. `for x in items: a = 1; re.compile(...)`) evaluate under their header scope.
func splitPyStatements(tokens []pyPerfTok) []pyStmtSpan {
	stmts := make([]pyStmtSpan, 0, 64)
	n := len(tokens)
	i := 0
	for i < n {
		if tokens[i].kind == ptNewline {
			i++
			continue
		}
		start := i
		indent := tokens[i].indent
		depth := 0
		for i < n {
			k := tokens[i].kind
			if k == ptLParen || k == ptLBrack || k == ptLBrace {
				depth++
			} else if k == ptRParen || k == ptRBrack || k == ptRBrace {
				if depth > 0 {
					depth--
				}
			} else if depth == 0 && k == ptNewline {
				break
			}
			i++
		}
		if i > start {
			stmts = append(stmts, pyStmtSpan{start: start, end: i, indent: indent})
		}
		if i < n {
			i++
		}
	}
	return stmts
}

// findHeaderColon finds the statement-level `:` separating a compound header from its suite.
// Ignores `:` inside parentheses/brackets/braces and `lambda ... :`.
func findHeaderColon(tokens []pyPerfTok, start, end int) int {
	depth := 0
	inLambda := false
	for i := start; i < end; i++ {
		switch tokens[i].kind {
		case ptLParen, ptLBrack, ptLBrace:
			depth++
		case ptRParen, ptRBrack, ptRBrace:
			if depth > 0 {
				depth--
			}
		case ptIdent:
			if depth == 0 && tokens[i].text == "lambda" {
				inLambda = true
			}
		case ptColon:
			if depth == 0 {
				if inLambda {
					inLambda = false
					continue
				}
				return i
			}
		}
	}
	return -1
}

type pyScopeFrame struct {
	indent     int
	inLoop     bool
	inAsyncFn  bool
	outerLoop  bool
	outerAsync bool
}

func overlapsAddedLines(sortedAdded []int, startLn, endLn int) bool {
	idx := sort.SearchInts(sortedAdded, startLn)
	return idx < len(sortedAdded) && sortedAdded[idx] <= endLn
}

// extractPyASTPerfFindings analyzes Python source in 100% pure Go (strictly linear O(N),
// bounded scope depth <= 256, zero recursion) for:
//   - perf_nested_quantifier_regex (`re.<func>(<string_literal>, ...)`)
//   - perf_hot_loop_call (`re.compile`, `subprocess.run`/`Popen`/`check_output`, `os.system` in loop bodies / while tests)
//   - perf_async_blocking_io (blocking I/O/sleep/subprocess calls inside `async def` bodies)
func extractPyASTPerfFindings(
	source, relPath string,
	addedLines map[int]bool,
	maxRemaining int,
) []PrescreenFinding {
	if maxRemaining <= 0 || len(addedLines) == 0 || strings.ContainsRune(source, 0) {
		return nil
	}
	source = normalizeLineEndings(source)

	var rawLines []string
	sortedAdded := make([]int, 0, len(addedLines))
	for ln := range addedLines {
		sortedAdded = append(sortedAdded, ln)
	}
	sort.Ints(sortedAdded)

	tokens := tokenizePyPerf(source)
	if len(tokens) == 0 {
		return nil
	}
	matchClose := buildMatchingBrackets(tokens)
	stmts := splitPyStatements(tokens)

	findings := make([]PrescreenFinding, 0)
	type seenKey struct {
		line   int
		ruleID string
	}
	seen := make(map[seenKey]bool)

	lineText := func(lineno int) string {
		if rawLines == nil {
			rawLines = strings.Split(source, "\n")
		}
		if lineno >= 1 && lineno <= len(rawLines) {
			return strings.TrimSpace(rawLines[lineno-1])
		}
		return ""
	}
	addFinding := func(lineno int, ruleID, summary, snippet string) {
		key := seenKey{line: lineno, ruleID: ruleID}
		if seen[key] || len(findings) >= maxRemaining {
			return
		}
		seen[key] = true
		findings = append(findings, PrescreenFinding{
			Category: CategoryPerformance,
			RuleID:   ruleID,
			Severity: SeverityWarn,
			Path:     relPath,
			Line:     intPtr(lineno),
			Summary:  summary,
			Snippet:  compactSnippet(snippet),
		})
	}

	// scanRange inspects a contiguous token range for Python AST-equivalent call patterns.
	scanRange := func(start, end int, inLoop, inAsyncFn bool) {
		if start >= end || len(findings) >= maxRemaining {
			return
		}
		// Track active lambda overrides with an explicit stack of {depth, seenColon}
		// so parameter commas (`lambda a, b: ...`) never prematurely exit the lambda,
		// while body-terminating commas (`call(lambda a, b: a + b, re.compile(...))`)
		// and closing brackets restore outer (inLoop, inAsyncFn) state.
		type lambdaFrame struct {
			depth     int
			seenColon bool
		}
		parenDepth := 0
		var lambdaStack []lambdaFrame

		for i := start; i < end && len(findings) < maxRemaining; i++ {
			tok := tokens[i]
			switch tok.kind {
			case ptLParen, ptLBrack, ptLBrace:
				parenDepth++
				continue
			case ptRParen, ptRBrack, ptRBrace:
				if parenDepth > 0 {
					parenDepth--
				}
				for len(lambdaStack) > 0 && lambdaStack[len(lambdaStack)-1].depth > parenDepth {
					lambdaStack = lambdaStack[:len(lambdaStack)-1]
				}
				continue
			case ptColon:
				if len(lambdaStack) > 0 {
					top := &lambdaStack[len(lambdaStack)-1]
					if top.depth == parenDepth && !top.seenColon {
						top.seenColon = true
					}
				}
				continue
			case ptComma:
				for len(lambdaStack) > 0 {
					top := lambdaStack[len(lambdaStack)-1]
					if top.depth == parenDepth && top.seenColon {
						lambdaStack = lambdaStack[:len(lambdaStack)-1]
					} else {
						break
					}
				}
				continue
			case ptSemi:
				if parenDepth == 0 {
					lambdaStack = lambdaStack[:0]
				}
				continue
			case ptIdent:
				if tok.text == "lambda" {
					lambdaStack = append(lambdaStack, lambdaFrame{depth: parenDepth, seenColon: false})
					continue
				}
			default:
				continue
			}

			// Candidate dotted call `<ident> ( '.' <ident> ){1,3} '('` (must not be preceded by '.').
			if i > start && tokens[i-1].kind == ptDot {
				continue
			}
			var parts [4]string
			partCount := 1
			parts[0] = tok.text
			j := i + 1
			for j+1 < end && tokens[j].kind == ptDot && tokens[j+1].kind == ptIdent && partCount < 4 {
				parts[partCount] = tokens[j+1].text
				partCount++
				j += 2
			}
			if partCount < 2 || j >= end || tokens[j].kind != ptLParen {
				continue
			}

			openParenIdx := j
			callStartLine := tok.line
			callEndLine := tokens[openParenIdx].endLine
			closeIdx := matchClose[openParenIdx]
			if closeIdx > openParenIdx {
				callEndLine = tokens[closeIdx].endLine
			}
			if !overlapsAddedLines(sortedAdded, callStartLine, callEndLine) {
				continue
			}

			effLoop := inLoop && len(lambdaStack) == 0
			effAsync := inAsyncFn && len(lambdaStack) == 0

			// Check 3.1: nested-quantifier regex literal in `re.<func>(<str_const>, ...)`
			if partCount == 2 && parts[0] == "re" && pyRegexFuncs[parts[1]] {
				argIdx := openParenIdx + 1
				limit := end
				if closeIdx > openParenIdx {
					limit = closeIdx
				}
				if argIdx < limit && tokens[argIdx].kind == ptString {
					argLine := tokens[argIdx].line
					var patBuilder strings.Builder
					k := argIdx
					for k < limit && tokens[k].kind == ptString {
						patBuilder.WriteString(tokens[k].strVal)
						k++
					}
					if k == limit || tokens[k].kind == ptComma || tokens[k].kind == ptRParen {
						patStr := patBuilder.String()
						if HasNestedQuantifier(patStr) {
							addFinding(
								argLine,
								"perf_nested_quantifier_regex",
								"Nested variable quantifier in regex may cause catastrophic backtracking (ReDoS)",
								patStr,
							)
						}
					}
				}
			}

			// Check 3.3: expensive calls directly inside loop bodies (and while conditions)
			if effLoop && partCount == 2 && hotLoopCalls[[2]string{parts[0], parts[1]}] {
				snip := lineText(callStartLine)
				if snip == "" {
					snip = fmt.Sprintf("%s.%s(...)", parts[0], parts[1])
				}
				addFinding(
					callStartLine,
					"perf_hot_loop_call",
					fmt.Sprintf("Expensive `%s.%s()` call inside loop body", parts[0], parts[1]),
					snip,
				)
			}

			// Check 3.4: synchronous blocking calls inside `async def` event-loop functions
			if effAsync {
				dottedStr := strings.Join(parts[:partCount], ".")
				if asyncBlockingCalls[dottedStr] {
					snip := lineText(callStartLine)
					if snip == "" {
						snip = dottedStr + "(...)"
					}
					addFinding(
						callStartLine,
						"perf_async_blocking_io",
						fmt.Sprintf("Synchronous blocking `%s()` call inside `async def` stalls the event loop", dottedStr),
						snip,
					)
				}
			}
		}
	}

	scopeStack := make([]pyScopeFrame, 0, 16)
	currentScope := func() (bool, bool) {
		if len(scopeStack) == 0 {
			return false, false
		}
		top := scopeStack[len(scopeStack)-1]
		return top.inLoop, top.inAsyncFn
	}
	pushScope := func(frame pyScopeFrame) {
		if len(scopeStack) < maxPyScopeDepth {
			scopeStack = append(scopeStack, frame)
		}
	}

	decRunEnd := -1
	decRunIndent := -1
	decRunResets := false

	for sIdx, stmt := range stmts {
		if len(findings) >= maxRemaining {
			break
		}
		first := tokens[stmt.start]
		firstIdent := ""
		if first.kind == ptIdent {
			firstIdent = first.text
		}

		// Handle `else:` / `elif ...:` inheriting the matching compound statement's outer scope
		// (so `for ...: ... else:` and `while ...: ... else:` do NOT inherit `inLoop = true`).
		if firstIdent == "else" || firstIdent == "elif" {
			for len(scopeStack) > 0 && scopeStack[len(scopeStack)-1].indent > stmt.indent {
				scopeStack = scopeStack[:len(scopeStack)-1]
			}
			outerLoop, outerAsync := currentScope()
			if len(scopeStack) > 0 && scopeStack[len(scopeStack)-1].indent == stmt.indent {
				matched := scopeStack[len(scopeStack)-1]
				outerLoop = matched.outerLoop
				outerAsync = matched.outerAsync
				scopeStack = scopeStack[:len(scopeStack)-1]
			}
			colonIdx := findHeaderColon(tokens, stmt.start, stmt.end)
			if colonIdx >= 0 {
				scanRange(stmt.start, colonIdx, outerLoop, outerAsync)
				if colonIdx+1 < stmt.end {
					scanRange(colonIdx+1, stmt.end, outerLoop, outerAsync)
				} else {
					pushScope(pyScopeFrame{
						indent:     stmt.indent,
						inLoop:     outerLoop,
						inAsyncFn:  outerAsync,
						outerLoop:  outerLoop,
						outerAsync: outerAsync,
					})
				}
			} else {
				scanRange(stmt.start, stmt.end, outerLoop, outerAsync)
			}
			continue
		}

		// Pop any frames at or deeper than current indentation.
		for len(scopeStack) > 0 && scopeStack[len(scopeStack)-1].indent >= stmt.indent {
			scopeStack = scopeStack[:len(scopeStack)-1]
		}
		curLoop, curAsync := currentScope()

		// Decorators attached to `def`/`async def`/`class` run outside the loop/async context in Python AST.
		// Cache active contiguous decorator runs so each `@` statement is visited O(1) times (strictly O(S)).
		if first.kind == ptAt {
			if sIdx >= decRunEnd || stmt.indent != decRunIndent {
				nextIdx := sIdx + 1
				for nextIdx < len(stmts) && stmts[nextIdx].indent == stmt.indent && tokens[stmts[nextIdx].start].kind == ptAt {
					nextIdx++
				}
				decRunEnd = nextIdx
				decRunIndent = stmt.indent
				decRunResets = false
				if nextIdx < len(stmts) && stmts[nextIdx].indent == stmt.indent {
					nt := tokens[stmts[nextIdx].start]
					if nt.kind == ptIdent && (nt.text == "def" || nt.text == "class" || nt.text == "async") {
						decRunResets = true
					}
				}
			}
			decLoop, decAsync := curLoop, curAsync
			if decRunResets {
				decLoop, decAsync = false, false
			}
			scanRange(stmt.start, stmt.end, decLoop, decAsync)
			continue
		}

		secondIdent := ""
		if stmt.start+1 < stmt.end && tokens[stmt.start+1].kind == ptIdent {
			secondIdent = tokens[stmt.start+1].text
		}

		colonIdx := findHeaderColon(tokens, stmt.start, stmt.end)

		switch {
		case firstIdent == "async" && secondIdent == "def" && colonIdx >= 0:
			// `async def`: args/returns get (false, false); body gets (false, true).
			scanRange(stmt.start, colonIdx, false, false)
			if colonIdx+1 < stmt.end {
				scanRange(colonIdx+1, stmt.end, false, true)
			} else {
				pushScope(pyScopeFrame{
					indent:     stmt.indent,
					inLoop:     false,
					inAsyncFn:  true,
					outerLoop:  curLoop,
					outerAsync: curAsync,
				})
			}

		case (firstIdent == "def" || firstIdent == "class") && colonIdx >= 0:
			// `def` / `class`: header and body both reset (false, false).
			scanRange(stmt.start, colonIdx, false, false)
			if colonIdx+1 < stmt.end {
				scanRange(colonIdx+1, stmt.end, false, false)
			} else {
				pushScope(pyScopeFrame{
					indent:     stmt.indent,
					inLoop:     false,
					inAsyncFn:  false,
					outerLoop:  curLoop,
					outerAsync: curAsync,
				})
			}

		case (firstIdent == "for" || (firstIdent == "async" && secondIdent == "for")) && colonIdx >= 0:
			// `for` / `async for`: target and iter stay in outer loop state; body enters loop.
			scanRange(stmt.start, colonIdx, curLoop, curAsync)
			if colonIdx+1 < stmt.end {
				scanRange(colonIdx+1, stmt.end, true, curAsync)
			} else {
				pushScope(pyScopeFrame{
					indent:     stmt.indent,
					inLoop:     true,
					inAsyncFn:  curAsync,
					outerLoop:  curLoop,
					outerAsync: curAsync,
				})
			}

		case firstIdent == "while" && colonIdx >= 0:
			// `while`: condition `test` AND body both run in loop!
			scanRange(stmt.start, colonIdx, true, curAsync)
			if colonIdx+1 < stmt.end {
				scanRange(colonIdx+1, stmt.end, true, curAsync)
			} else {
				pushScope(pyScopeFrame{
					indent:     stmt.indent,
					inLoop:     true,
					inAsyncFn:  curAsync,
					outerLoop:  curLoop,
					outerAsync: curAsync,
				})
			}

		case colonIdx >= 0 && isOtherCompoundHeader(firstIdent, secondIdent):
			scanRange(stmt.start, colonIdx, curLoop, curAsync)
			if colonIdx+1 < stmt.end {
				scanRange(colonIdx+1, stmt.end, curLoop, curAsync)
			} else {
				pushScope(pyScopeFrame{
					indent:     stmt.indent,
					inLoop:     curLoop,
					inAsyncFn:  curAsync,
					outerLoop:  curLoop,
					outerAsync: curAsync,
				})
			}

		default:
			scanRange(stmt.start, stmt.end, curLoop, curAsync)
		}
	}

	return findings
}

func isOtherCompoundHeader(first, second string) bool {
	switch first {
	case "if", "try", "except", "finally", "with", "match", "case":
		return true
	case "async":
		return second == "with"
	}
	return false
}

func hasBoundedReadGuardMarker(line string) bool {
	for _, marker := range boundedReadGuardMarkers {
		if strings.Contains(line, marker) {
			return true
		}
	}
	return false
}

// ScanDiffPerformance runs advisory (WARN-only, never FAIL) static performance pre-screens
// on added diff lines:
//   - Pure-Go Python scope/call analyzer (nested-quantifier regex, hot-loop calls, async blocking I/O)
//   - Non-Python (or absent-on-disk Python) nested-quantifier regex literal check
//   - Unbounded whole-file read check with O(log N) binary-search guard window (±30 lines)
//   - Extension/path-scoped rules across all 27 languages + 9 companion formats via internal/perfspecs
//
// Always returns a non-nil slice.
func ScanDiffPerformance(
	repoRoot, diffText, repoSubpath string,
	changedFiles, exemptPatterns []string,
) []PrescreenFinding {
	return scanDiffPerformance(repoRoot, diffText, repoSubpath, changedFiles, exemptPatterns, false, nil)
}

func scanDiffPerformance(
	repoRoot, diffText, repoSubpath string,
	changedFiles, exemptPatterns []string,
	caseInsensitiveSubpath bool,
	cache *pySourceCache,
) []PrescreenFinding {
	findings := []PrescreenFinding{}
	if diffText == "" {
		return findings
	}

	normExempt := NormalizeExemptPatterns(exemptPatterns)

	type dedupKey struct {
		path   string
		line   int
		hasLn  bool
		ruleID string
	}
	seenKeys := make(map[dedupKey]bool)

	appendFinding := func(f PrescreenFinding) bool {
		k := dedupKey{path: f.Path, ruleID: f.RuleID}
		if f.Line != nil {
			k.line = *f.Line
			k.hasLn = true
		}
		if seenKeys[k] {
			return len(findings) < maxFindingsPerCategory
		}
		seenKeys[k] = true
		findings = append(findings, f)
		return len(findings) < maxFindingsPerCategory
	}

	// Group added lines by eligible file path while preserving deterministic first-seen order.
	type lineEntry struct {
		line int
		text string
	}
	type addedLineDedupKey struct {
		path string
		line int
		text string
	}
	addedOrder := make([]string, 0, 16)
	addedByFile := make(map[string][]lineEntry)
	seenAddedLines := make(map[addedLineDedupKey]bool)
	lastPath := ""
	lastSkip := false
	hasLast := false
	walkDiffAddedLines(diffText, repoSubpath, caseInsensitiveSubpath, func(entry DiffAddedLine) bool {
		if !hasLast || entry.Path != lastPath {
			lastPath = entry.Path
			lastSkip = (len(normExempt) > 0 && IsPathExempt(entry.Path, normExempt)) || isPerfExcludedPath(entry.Path)
			hasLast = true
		}
		if lastSkip {
			return true
		}
		ak := addedLineDedupKey{path: entry.Path, line: entry.Line, text: entry.Text}
		if seenAddedLines[ak] {
			return true
		}
		seenAddedLines[ak] = true
		if _, exists := addedByFile[entry.Path]; !exists {
			addedOrder = append(addedOrder, entry.Path)
		}
		addedByFile[entry.Path] = append(addedByFile[entry.Path], lineEntry{
			line: entry.Line,
			text: entry.Text,
		})
		return true
	})

	// 1. Pure-Go Python AST-equivalent checks on existing regular .py files inside repoRoot.
	astParsedPyFiles := make(map[string]bool)
	pySeen := make(map[string]bool)
	pyCandidates := make([]string, 0)
	for _, p := range addedOrder {
		if strings.HasSuffix(strings.ToLower(p), ".py") && !pySeen[p] {
			pySeen[p] = true
			pyCandidates = append(pyCandidates, p)
		}
	}
	for _, p := range changedFiles {
		if strings.HasSuffix(strings.ToLower(p), ".py") && !pySeen[p] {
			if _, inDiff := addedByFile[p]; inDiff {
				pySeen[p] = true
				pyCandidates = append(pyCandidates, p)
			}
		}
	}

	for _, relPath := range pyCandidates {
		if len(findings) >= maxFindingsPerCategory {
			return findings
		}
		source, err := readPySource(repoRoot, relPath, cache)
		if err != nil {
			continue
		}
		entries := addedByFile[relPath]
		addedLineSet := make(map[int]bool, len(entries))
		for _, e := range entries {
			addedLineSet[e.line] = true
		}
		astHits := extractPyASTPerfFindings(
			source,
			relPath,
			addedLineSet,
			maxFindingsPerCategory-len(findings),
		)
		astParsedPyFiles[relPath] = true
		for _, hit := range astHits {
			if !appendFinding(hit) {
				return findings
			}
		}
	}

	// 2. Diff-line linear checks: non-AST nested-quantifier regex + unbounded reads + perfspecs rules.
	for _, relPath := range addedOrder {
		if len(findings) >= maxFindingsPerCategory {
			return findings
		}
		entries := addedByFile[relPath]

		guardLines := make([]int, 0)
		for _, e := range entries {
			if hasBoundedReadGuardMarker(e.text) {
				guardLines = append(guardLines, e.line)
			}
		}
		sort.Ints(guardLines)
		langPrescreenRules := perfspecs.PrescreenRulesForPath(relPath)
		commentSyntax := CommentSyntaxForPath(relPath)

		for _, e := range entries {
			code, isComment := StripLeadingComments(e.text, commentSyntax)
			if isComment {
				continue
			}

			hasLParen := strings.IndexByte(code, '(') >= 0

			// 2a. Regex literal scan for non-Python files (or Python files absent on disk).
			if (hasLParen || strings.Contains(code, "qr")) && !astParsedPyFiles[relPath] {
				for _, lit := range extractRegexLiteralsFromLineForPath(code, relPath) {
					if HasNestedQuantifier(lit) {
						if !appendFinding(PrescreenFinding{
							Category: CategoryPerformance,
							RuleID:   "perf_nested_quantifier_regex",
							Severity: SeverityWarn,
							Path:     relPath,
							Line:     intPtr(e.line),
							Summary:  "Nested variable quantifier in regex may cause catastrophic backtracking (ReDoS)",
							Snippet:  compactSnippet(lit),
						}) {
							return findings
						}
					}
				}
			}

			// 2b. Unbounded whole-file read check (O(log N) guard lookup via sort.SearchInts).
			if matchesUnboundedReadForPath(code, relPath) {
				guardIdx := sort.SearchInts(guardLines, e.line-maxPerfGuardWindow)
				hasNearbyGuard := guardIdx < len(guardLines) && guardLines[guardIdx] <= e.line+maxPerfGuardWindow
				if !hasNearbyGuard {
					if !appendFinding(PrescreenFinding{
						Category: CategoryPerformance,
						RuleID:   "perf_unbounded_file_read",
						Severity: SeverityWarn,
						Path:     relPath,
						Line:     intPtr(e.line),
						Summary:  "Unbounded whole-file read without an apparent size guard",
						Snippet:  compactSnippet(code),
					}) {
						return findings
					}
				}
			}

			// 2c. Extension/path-scoped advisory performance rules (27 languages + 9 companion formats).
			for _, rule := range langPrescreenRules {
				if !rule.Matches(code) {
					continue
				}
				if !appendFinding(PrescreenFinding{
					Category: CategoryPerformance,
					RuleID:   rule.RuleID,
					Severity: SeverityWarn,
					Path:     relPath,
					Line:     intPtr(e.line),
					Summary:  rule.Summary,
					Snippet:  compactSnippet(code),
				}) {
					return findings
				}
			}
		}
	}

	return findings
}
