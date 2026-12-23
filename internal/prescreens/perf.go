package prescreens

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxPyScopeDepth  = 256
	maxRustRawHashes = 64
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

var (
	pyHotLoopCallRE       = regexp.MustCompile(`\b(re\.compile|subprocess\.(?:run|Popen|check_output)|os\.system)\s*\(`)
	pyAsyncBlockingCallRE = regexp.MustCompile(`\b(time\.sleep|requests\.(?:get|post|put|delete|patch|head|options|request)|urllib\.request\.urlopen|subprocess\.(?:run|Popen|check_output|call))\s*\(`)
)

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
	return strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec")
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
		return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_', 1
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

// extractRegexLiteralsFromLineForPath extracts regex string literals passed to regex compilation/matching APIs in strictly O(len(line)).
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

type pyIndentScope struct {
	indent     int
	inLoop     bool
	inAsync    bool
	outerLoop  bool
	outerAsync bool
}

func pyLineIndent(raw string) int {
	col := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case ' ':
			col++
		case '\t':
			col = ((col / 8) + 1) * 8
		default:
			return col
		}
	}
	return col
}

func stripPyLineStringsAndComments(line string, tripleQuote byte) (string, byte) {
	if tripleQuote == 0 && !strings.ContainsAny(line, "\"'#") {
		return line, 0
	}
	var b strings.Builder
	b.Grow(len(line))
	n := len(line)
	for i := 0; i < n; {
		if tripleQuote != 0 {
			if line[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			if i+2 < n && line[i] == tripleQuote && line[i+1] == tripleQuote && line[i+2] == tripleQuote {
				tripleQuote = 0
				i += 3
				b.WriteByte(' ')
				continue
			}
			i++
			continue
		}
		c := line[i]
		if c == '#' {
			break
		}
		if c == '"' || c == '\'' {
			if i+2 < n && line[i+1] == c && line[i+2] == c {
				tripleQuote = c
				i += 3
				b.WriteByte(' ')
				continue
			}
			i++
			for i < n && line[i] != c {
				if line[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i < n {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), tripleQuote
}

func advanceParenDepth(code string, depth int) int {
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth
}

func trimPyLineContinuation(code string, tripleQuote byte) (string, bool) {
	if tripleQuote != 0 {
		return code, false
	}
	s := strings.TrimRight(code, " \t")
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	if n%2 == 0 {
		return code, false
	}
	return s[:len(s)-1], true
}

func findDepthZeroColon(s string, startDepth int) int {
	depth := startDepth
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if i+1 < len(s) && s[i+1] == '=' {
				i++
				continue
			}
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func hasPyKeyword(s, kw string) bool {
	if !strings.HasPrefix(s, kw) {
		return false
	}
	if len(s) == len(kw) {
		return true
	}
	c := s[len(kw)]
	return c == ' ' || c == '\t' || c == ':' || c == '('
}

func pyHeaderKind(trimmed string) string {
	if hasPyKeyword(trimmed, "async") {
		rest := strings.TrimLeft(trimmed[len("async"):], " \t")
		switch {
		case hasPyKeyword(rest, "def"):
			return "async_def"
		case hasPyKeyword(rest, "for"):
			return "for"
		case hasPyKeyword(rest, "with"):
			return "other"
		}
		return ""
	}
	switch {
	case hasPyKeyword(trimmed, "def"), hasPyKeyword(trimmed, "class"):
		return "def_or_class"
	case hasPyKeyword(trimmed, "for"):
		return "for"
	case hasPyKeyword(trimmed, "while"):
		return "while"
	case hasPyKeyword(trimmed, "else"), hasPyKeyword(trimmed, "elif"):
		return "else_elif"
	case hasPyKeyword(trimmed, "if"), hasPyKeyword(trimmed, "try"),
		hasPyKeyword(trimmed, "except"), hasPyKeyword(trimmed, "finally"),
		hasPyKeyword(trimmed, "with"), hasPyKeyword(trimmed, "match"),
		hasPyKeyword(trimmed, "case"):
		return "other"
	}
	return ""
}

func firstPyCallMatch(code string, re *regexp.Regexp) string {
	for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue
		}
		return code[m[2]:m[3]]
	}
	return ""
}

func pyHeaderScopes(kind string, curLoop, curAsync bool) (headerLoop, bodyLoop, bodyAsync bool) {
	switch kind {
	case "async_def":
		return curLoop, false, true
	case "def_or_class":
		return curLoop, false, false
	case "for":
		return curLoop, true, curAsync
	case "while":
		return true, true, curAsync
	default:
		return curLoop, curLoop, curAsync
	}
}

type pyPendingHeader struct {
	kind     string
	indent   int
	curLoop  bool
	curAsync bool
}

func topPyIndentScope(stack []pyIndentScope) (bool, bool) {
	if len(stack) == 0 {
		return false, false
	}
	top := stack[len(stack)-1]
	return top.inLoop, top.inAsync
}

func popPyIndentScopes(stack []pyIndentScope, indent int, isElseOrElif bool) ([]pyIndentScope, bool, bool) {
	if isElseOrElif {
		for len(stack) > 0 && stack[len(stack)-1].indent > indent {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 && stack[len(stack)-1].indent == indent {
			prev := stack[len(stack)-1]
			return stack[:len(stack)-1], prev.outerLoop, prev.outerAsync
		}
	} else {
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
	}
	curLoop, curAsync := topPyIndentScope(stack)
	return stack, curLoop, curAsync
}

func appendPySegmentFindings(
	findings *[]PrescreenFinding,
	relPath, seg, rawLine string,
	lineno, maxRemaining int,
	inLoop, inAsync bool,
) bool {
	if seg == "" {
		return true
	}
	if inLoop {
		if call := firstPyCallMatch(seg, pyHotLoopCallRE); call != "" {
			*findings = append(*findings, PrescreenFinding{
				Category: CategoryPerformance,
				RuleID:   "perf_hot_loop_call",
				Severity: SeverityWarn,
				Path:     relPath,
				Line:     intPtr(lineno),
				Summary:  fmt.Sprintf("Expensive `%s()` call inside loop body", call),
				Snippet:  compactSnippet(rawLine),
			})
			if len(*findings) >= maxRemaining {
				return false
			}
		}
	}
	if inAsync {
		if call := firstPyCallMatch(seg, pyAsyncBlockingCallRE); call != "" {
			*findings = append(*findings, PrescreenFinding{
				Category: CategoryPerformance,
				RuleID:   "perf_async_blocking_io",
				Severity: SeverityWarn,
				Path:     relPath,
				Line:     intPtr(lineno),
				Summary:  fmt.Sprintf("Synchronous blocking `%s()` call inside `async def` stalls the event loop", call),
				Snippet:  compactSnippet(rawLine),
			})
			if len(*findings) >= maxRemaining {
				return false
			}
		}
	}
	return true
}

func resolvePyLineScope(
	stack []pyIndentScope,
	pending pyPendingHeader,
	rawLine, trimmed string,
	wasCont bool,
) ([]pyIndentScope, pyPendingHeader, int, string, bool, bool) {
	if wasCont {
		if pending.kind != "" {
			return stack, pending, pending.indent, pending.kind, pending.curLoop, pending.curAsync
		}
		curLoop, curAsync := topPyIndentScope(stack)
		return stack, pending, 0, "", curLoop, curAsync
	}
	indent := pyLineIndent(rawLine)
	kind := pyHeaderKind(trimmed)
	stack, curLoop, curAsync := popPyIndentScopes(stack, indent, kind == "else_elif")
	return stack, pyPendingHeader{}, indent, kind, curLoop, curAsync
}

// scanPyIndentPerfFindings scans Python source in strictly linear O(N) time
// using an indentation-based scope stack to detect expensive calls inside loops
// (`perf_hot_loop_call`) and synchronous blocking I/O inside `async def`
// functions (`perf_async_blocking_io`).
func scanPyIndentPerfFindings(
	source, relPath string,
	addedLines map[int]bool,
	maxRemaining int,
) []PrescreenFinding {
	if maxRemaining <= 0 || len(addedLines) == 0 || strings.IndexByte(source, 0) >= 0 {
		return nil
	}
	lines := strings.Split(fsutil.NormalizeLineEndings(source), "\n")
	findings := make([]PrescreenFinding, 0)
	stack := make([]pyIndentScope, 0, 16)
	var tripleQuote byte
	var parenDepth int
	var lineCont bool
	var pending pyPendingHeader

	for idx, rawLine := range lines {
		lineno := idx + 1
		wasCont := tripleQuote != 0 || parenDepth > 0 || lineCont
		prevDepth := parenDepth
		code, nextTriple := stripPyLineStringsAndComments(rawLine, tripleQuote)
		tripleQuote = nextTriple
		parenDepth = advanceParenDepth(code, prevDepth)
		code, lineCont = trimPyLineContinuation(code, tripleQuote)

		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}

		var indent int
		var kind string
		var curLoop, curAsync bool
		stack, pending, indent, kind, curLoop, curAsync = resolvePyLineScope(stack, pending, rawLine, trimmed, wasCont)

		colonIdx := -1
		if kind != "" {
			colonIdx = findDepthZeroColon(trimmed, prevDepth)
		}
		if colonIdx < 0 {
			checkLoop := curLoop
			if kind != "" {
				checkLoop, _, _ = pyHeaderScopes(kind, curLoop, curAsync)
				if tripleQuote != 0 || parenDepth > 0 || lineCont {
					pending = pyPendingHeader{kind: kind, indent: indent, curLoop: curLoop, curAsync: curAsync}
				} else {
					pending = pyPendingHeader{}
				}
			}
			if addedLines[lineno] && !appendPySegmentFindings(&findings, relPath, trimmed, rawLine, lineno, maxRemaining, checkLoop, curAsync) {
				return findings
			}
			continue
		}

		pending = pyPendingHeader{}
		headerLoop, bodyLoop, bodyAsync := pyHeaderScopes(kind, curLoop, curAsync)
		if addedLines[lineno] && !appendPySegmentFindings(&findings, relPath, trimmed[:colonIdx], rawLine, lineno, maxRemaining, headerLoop, curAsync) {
			return findings
		}
		if inlineSuite := strings.TrimSpace(trimmed[colonIdx+1:]); inlineSuite != "" {
			if addedLines[lineno] && !appendPySegmentFindings(&findings, relPath, inlineSuite, rawLine, lineno, maxRemaining, bodyLoop, bodyAsync) {
				return findings
			}
			continue
		}
		if len(stack) < maxPyScopeDepth {
			stack = append(stack, pyIndentScope{
				indent:     indent,
				inLoop:     bodyLoop,
				inAsync:    bodyAsync,
				outerLoop:  curLoop,
				outerAsync: curAsync,
			})
		}
	}

	return findings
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
//   - Indentation-based Python scope check (hot-loop calls, async blocking I/O)
//   - Universal nested-quantifier regex literal check across all 27 languages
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

	// 1. Indentation-based Python loop/async scope checks on existing regular .py files inside repoRoot.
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
		pyHits := scanPyIndentPerfFindings(
			source,
			relPath,
			addedLineSet,
			maxFindingsPerCategory-len(findings),
		)
		for _, hit := range pyHits {
			if !appendFinding(hit) {
				return findings
			}
		}
	}

	// 2. Diff-line linear checks: nested-quantifier regex + unbounded reads + perfspecs rules.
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

			// 2a. Universal nested-quantifier regex literal scan across all 27 languages.
			if hasLParen || strings.Contains(code, "qr") {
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
