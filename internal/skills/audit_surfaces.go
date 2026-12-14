package skills

import (
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// SecurityTrigger represents a deterministic security-sensitive surface trigger
// detected from diff paths or added diff hunks.
type SecurityTrigger struct {
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reasons  []string `json:"reasons"`
}

// PerformanceTrigger represents a deterministic performance-sensitive surface
// trigger detected from diff paths or added diff hunks.
type PerformanceTrigger struct {
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reasons  []string `json:"reasons"`
}

// AuditSurfaceOptions configures DetectAuditSurfaces.
type AuditSurfaceOptions struct {
	RepoSubpath        string
	IncludeSecurity    bool
	IncludePerformance bool
}

type hunkPatternRule struct {
	reason  string
	needle  string
	pattern *regexp.Regexp
}

type hunkCategoryRules struct {
	category string
	rules    []hunkPatternRule
}

var (
	indexSymlinkModeRE = regexp.MustCompile(`^index [0-9a-f]+\.\.[0-9a-f]+ 120000$`)
	loopHeaderRE       = regexp.MustCompile(`^(?:async\s+)?(?:for|while)\b`)
	sortCallRE         = regexp.MustCompile(`(?:\.sort|\bsorted)\s*\(`)

	authCryptoTokens = map[string]bool{
		"auth":         true,
		"authn":        true,
		"authz":        true,
		"oauth":        true,
		"oauth2":       true,
		"security":     true,
		"appsec":       true,
		"crypto":       true,
		"cryptography": true,
		"secret":       true,
		"secrets":      true,
		"token":        true,
		"tokens":       true,
		"session":      true,
		"sessions":     true,
		"permission":   true,
		"permissions":  true,
		"rbac":         true,
		"acl":          true,
		"jwt":          true,
		"key":          true,
		"keys":         true,
		"apikey":       true,
		"cert":         true,
		"certs":        true,
		"certificate":  true,
		"certificates": true,
	}

	dependencyFilenames = map[string]bool{
		"pyproject.toml":    true,
		"uv.lock":           true,
		"package.json":      true,
		"package-lock.json": true,
		"cargo.toml":        true,
		"cargo.lock":        true,
		"go.mod":            true,
		"go.sum":            true,
		"poetry.lock":       true,
	}

	perfSkippedDirs = map[string]bool{
		"tests":     true,
		"test":      true,
		"__tests__": true,
		"docs":      true,
	}

	perfDBQueryTokens = map[string]bool{
		"query":      true,
		"queries":    true,
		"repo":       true,
		"repository": true,
		"store":      true,
		"cache":      true,
		"index":      true,
		"migration":  true,
		"schema":     true,
	}

	perfParserPipelineTokens = map[string]bool{
		"parser":     true,
		"lexer":      true,
		"scanner":    true,
		"tokenizer":  true,
		"worker":     true,
		"pipeline":   true,
		"codec":      true,
		"serializer": true,
		"renderer":   true,
	}

	perfUIShaderExts = map[string]bool{
		".tsx":      true,
		".jsx":      true,
		".vue":      true,
		".svelte":   true,
		".wgsl":     true,
		".glsl":     true,
		".hlsl":     true,
		".gdshader": true,
	}

	hunkSecurityRules = []hunkCategoryRules{
		{
			category: "shell_exec",
			rules: []hunkPatternRule{
				{"added line matches subprocess", "subprocess", regexp.MustCompile(`\bsubprocess\b`)},
				{"added line matches os.system", "os.system", regexp.MustCompile(`\bos\.system\b`)},
				{"added line matches os.popen", "os.popen", regexp.MustCompile(`\bos\.popen\b`)},
				{"added line matches shell=True", "shell", regexp.MustCompile(`\bshell\s*=\s*True\b`)},
				{"added line matches eval(", "eval", regexp.MustCompile(`\beval\s*\(`)},
				{"added line matches exec(", "exec", regexp.MustCompile(`\bexec\s*\(`)},
				{"added line matches shutil.which", "shutil.which", regexp.MustCompile(`\bshutil\.which\b`)},
			},
		},
		{
			category: "filesystem_symlink",
			rules: []hunkPatternRule{
				{"added line matches O_NOFOLLOW", "O_NOFOLLOW", regexp.MustCompile(`\bO_NOFOLLOW\b`)},
				{"added line matches symlink", "symlink", regexp.MustCompile(`\bsymlink(?:_to)?\b`)},
				{"added line matches isjunction", "isjunction", regexp.MustCompile(`\bisjunction\b`)},
				{"added line matches assert_contained_path", "assert_contained_path", regexp.MustCompile(`\bassert_contained_path\b`)},
				{"added line matches chmod", "chmod", regexp.MustCompile(`\bchmod\b`)},
				{"added line matches chown", "chown", regexp.MustCompile(`\bchown\b`)},
				{"added line matches os.open", "os.open", regexp.MustCompile(`\bos\.open\b`)},
				{"added line matches tempfile", "tempfile", regexp.MustCompile(`\btempfile\b`)},
			},
		},
		{
			category: "network_api",
			rules: []hunkPatternRule{
				{"added line matches urllib", "urllib", regexp.MustCompile(`\burllib\b`)},
				{"added line matches http.client", "http.client", regexp.MustCompile(`\bhttp\.client\b`)},
				{"added line matches requests.", "requests.", regexp.MustCompile(`\brequests\.`)},
				{"added line matches httpx.", "httpx.", regexp.MustCompile(`\bhttpx\.`)},
				{"added line matches aiohttp", "aiohttp", regexp.MustCompile(`\baiohttp\b`)},
				{"added line matches fetch(", "fetch", regexp.MustCompile(`\bfetch\s*\(`)},
				{"added line matches gh api", "api", regexp.MustCompile(`\bgh\s+api\b`)},
			},
		},
		{
			category: "ci_permissions_secrets",
			rules: []hunkPatternRule{
				{"added line matches create-github-app-token", "create-github-app-token", regexp.MustCompile(`create-github-app-token`)},
				{"added line matches permissions:", "permissions", regexp.MustCompile(`\bpermissions\s*:`)},
				{"added line matches secrets.", "secrets.", regexp.MustCompile(`\bsecrets\.`)},
				{"added line matches GITHUB_TOKEN", "GITHUB_TOKEN", regexp.MustCompile(`\bGITHUB_TOKEN\b`)},
				{"added line matches id-token:", "id-token", regexp.MustCompile(`\bid-token\s*:`)},
			},
		},
		{
			category: "crypto_deserialization",
			rules: []hunkPatternRule{
				{"added line matches pickle", "pickle", regexp.MustCompile(`\bpickle\b`)},
				{"added line matches yaml.load", "yaml.load", regexp.MustCompile(`\byaml\.load\b`)},
				{"added line matches hashlib", "hashlib", regexp.MustCompile(`\bhashlib\b`)},
				{"added line matches hmac", "hmac", regexp.MustCompile(`\bhmac\b`)},
				{"added line matches ssl.", "ssl.", regexp.MustCompile(`\bssl\.`)},
				{"added line matches jwt", "jwt", regexp.MustCompile(`\bjwt\b`)},
			},
		},
	}

	hunkPerformanceRules = []hunkCategoryRules{
		{
			category: "nested_loops_complexity",
			rules: []hunkPatternRule{
				{"added line matches itertools.product(", "itertools.product", regexp.MustCompile(`\bitertools\.product\s*\(`)},
			},
		},
		{
			category: "regex_scanning",
			rules: []hunkPatternRule{
				{"added line matches re.compile(", "re.compile", regexp.MustCompile(`\bre\.compile\s*\(`)},
				{"added line matches re.search(", "re.search", regexp.MustCompile(`\bre\.search\s*\(`)},
				{"added line matches re.match(", "re.match", regexp.MustCompile(`\bre\.match\s*\(`)},
				{"added line matches re.findall(", "re.findall", regexp.MustCompile(`\bre\.findall\s*\(`)},
				{"added line matches re.finditer(", "re.finditer", regexp.MustCompile(`\bre\.finditer\s*\(`)},
				{"added line matches re.sub(", "re.sub", regexp.MustCompile(`\bre\.sub\s*\(`)},
				{"added line matches Regex::new(", "Regex::new", regexp.MustCompile(`\bRegex::new\s*\(`)},
				{"added line matches regexp.MustCompile(", "regexp.MustCompile", regexp.MustCompile(`\bregexp\.MustCompile\s*\(`)},
			},
		},
		{
			category: "filesystem_io",
			rules: []hunkPatternRule{
				{"added line matches os.walk", "os.walk", regexp.MustCompile(`\bos\.walk\s*\(`)},
				{"added line matches rglob", "rglob", regexp.MustCompile(`\brglob\s*\(`)},
				{"added line matches glob", ".glob", regexp.MustCompile(`\.glob\s*\(`)},
				{"added line matches os.scandir", "os.scandir", regexp.MustCompile(`\bos\.scandir\s*\(`)},
				{"added line matches read_text", ".read_text", regexp.MustCompile(`\.read_text\s*\(`)},
				{"added line matches read_bytes", ".read_bytes", regexp.MustCompile(`\.read_bytes\s*\(`)},
				{"added line matches fs.readFileSync", "fs.readFileSync", regexp.MustCompile(`\bfs\.readFileSync\s*\(`)},
				{"added line matches os.ReadFile", "os.ReadFile", regexp.MustCompile(`\bos\.ReadFile\s*\(`)},
			},
		},
		{
			category: "db_orm_query",
			rules: []hunkPatternRule{
				{"added line matches SELECT ", "SELECT", regexp.MustCompile(`\bSELECT\s+`)},
				{"added line matches JOIN ", "JOIN", regexp.MustCompile(`\bJOIN\s+`)},
				{"added line matches .execute(", ".execute", regexp.MustCompile(`\.execute\s*\(`)},
				{"added line matches .executemany(", ".executemany", regexp.MustCompile(`\.executemany\s*\(`)},
				{"added line matches .fetchall(", ".fetchall", regexp.MustCompile(`\.fetchall\s*\(`)},
				{"added line matches .objects.", ".objects.", regexp.MustCompile(`\.objects\.`)},
				{"added line matches .query(", ".query", regexp.MustCompile(`\.query\s*\(`)},
			},
		},
		{
			category: "network_subprocess",
			rules: []hunkPatternRule{
				{"added line matches subprocess.run(", "subprocess.run", regexp.MustCompile(`\bsubprocess\.run\s*\(`)},
				{"added line matches subprocess.Popen(", "subprocess.Popen", regexp.MustCompile(`\bsubprocess\.Popen\s*\(`)},
				{"added line matches requests.", "requests.", regexp.MustCompile(`\brequests\.`)},
				{"added line matches httpx.", "httpx.", regexp.MustCompile(`\bhttpx\.`)},
				{"added line matches urllib.", "urllib.", regexp.MustCompile(`\burllib\.`)},
				{"added line matches fetch(", "fetch", regexp.MustCompile(`\bfetch\s*\(`)},
			},
		},
		{
			category: "serialization_compression",
			rules: []hunkPatternRule{
				{"added line matches json.loads(", "json.loads", regexp.MustCompile(`\bjson\.loads\s*\(`)},
				{"added line matches json.dumps(", "json.dumps", regexp.MustCompile(`\bjson\.dumps\s*\(`)},
				{"added line matches csv.reader(", "csv.reader", regexp.MustCompile(`\bcsv\.reader\s*\(`)},
				{"added line matches gzip.", "gzip.", regexp.MustCompile(`\bgzip\.`)},
				{"added line matches zlib.", "zlib.", regexp.MustCompile(`\bzlib\.`)},
				{"added line matches tarfile.", "tarfile.", regexp.MustCompile(`\btarfile\.`)},
				{"added line matches zipfile.", "zipfile.", regexp.MustCompile(`\bzipfile\.`)},
			},
		},
		{
			category: "concurrency_locks",
			rules: []hunkPatternRule{
				{"added line matches threading.", "threading.", regexp.MustCompile(`\bthreading\.`)},
				{"added line matches asyncio.", "asyncio.", regexp.MustCompile(`\basyncio\.`)},
				{"added line matches multiprocessing.", "multiprocessing.", regexp.MustCompile(`\bmultiprocessing\.`)},
				{"added line matches Lock(", "Lock", regexp.MustCompile(`\bLock\s*\(`)},
				{"added line matches RLock(", "RLock", regexp.MustCompile(`\bRLock\s*\(`)},
				{"added line matches Semaphore(", "Semaphore", regexp.MustCompile(`\bSemaphore\s*\(`)},
			},
		},
	}
)

func normalizeMatchPath(relPath string) string {
	norm := strings.ReplaceAll(relPath, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	return strings.TrimLeft(norm, "/")
}

func posixParts(norm string) []string {
	raw := strings.Split(norm, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

// posixSuffix mirrors Python's PurePosixPath.suffix.
func posixSuffix(name string) string {
	trimmed := strings.TrimLeft(name, ".")
	if trimmed == "" || strings.HasSuffix(name, ".") {
		return ""
	}
	dotIdx := strings.LastIndexByte(trimmed, '.')
	if dotIdx < 0 {
		return ""
	}
	return trimmed[dotIdx:]
}

func isASCIIUpper(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func isASCIILower(b byte) bool {
	return b >= 'a' && b <= 'z'
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// splitAcronymBoundary inserts '_' between [A-Z] and [A-Z][a-z] in O(N) time.
func splitAcronymBoundary(s string) (string, bool) {
	n := len(s)
	if n < 3 {
		return s, false
	}
	changed := false
	for i := 1; i+1 < n; i++ {
		if isASCIIUpper(s[i-1]) && isASCIIUpper(s[i]) && isASCIILower(s[i+1]) {
			changed = true
			break
		}
	}
	if !changed {
		return s, false
	}
	var b strings.Builder
	b.Grow(n + 4)
	for i := 0; i < n; i++ {
		if i >= 1 && i+1 < n && isASCIIUpper(s[i-1]) && isASCIIUpper(s[i]) && isASCIILower(s[i+1]) {
			b.WriteByte('_')
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

// appendCamelAlnumTokens splits [a-z0-9][A-Z] boundaries, lowercases, and extracts
// deduplicated [a-z0-9]+ tokens in a single O(N) pass.
func appendCamelAlnumTokens(s string, seen map[string]bool, out *[]string) {
	var cur []byte
	flush := func() {
		if len(cur) == 0 {
			return
		}
		tok := string(cur)
		if !seen[tok] {
			seen[tok] = true
			*out = append(*out, tok)
		}
		cur = cur[:0]
	}

	n := len(s)
	for i := 0; i < n; i++ {
		ch := s[i]
		if !isASCIIAlnum(ch) {
			flush()
			continue
		}
		if i > 0 && isASCIIUpper(ch) && (isASCIILower(s[i-1]) || (s[i-1] >= '0' && s[i-1] <= '9')) {
			flush()
		}
		if isASCIIUpper(ch) {
			ch += 'a' - 'A'
		}
		cur = append(cur, ch)
	}
	flush()
}

func extractPathTokens(parts []string) []string {
	var tokens []string
	seen := make(map[string]bool)
	for _, part := range parts {
		if split, changed := splitAcronymBoundary(part); changed {
			appendCamelAlnumTokens(split, seen, &tokens)
		}
		appendCamelAlnumTokens(part, seen, &tokens)
	}
	return tokens
}

func detectPathSecurityCategories(relPath string) [][2]string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return nil
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return nil
	}
	name := parts[len(parts)-1]
	lowerName := strings.ToLower(name)
	lowerNorm := strings.ToLower(norm)

	var hits [][2]string
	if strings.HasPrefix(lowerNorm, ".github/workflows/") || strings.HasPrefix(lowerNorm, ".github/actions/") {
		hits = append(hits, [2]string{"ci_workflow", "path under .github/workflows or .github/actions"})
	}
	if strings.HasPrefix(lowerNorm, "scripts/") ||
		strings.HasPrefix(lowerName, "dockerfile") ||
		strings.HasPrefix(lowerName, "docker-compose") ||
		strings.HasSuffix(lowerName, ".tf") ||
		strings.HasSuffix(lowerName, ".tfvars") ||
		lowerName == "makefile" ||
		strings.HasPrefix(lowerName, "makefile.") {
		hits = append(hits, [2]string{"build_release_script", "build, container, IaC, or release script path"})
	}
	if dependencyFilenames[lowerName] || (strings.HasPrefix(lowerName, "requirements") && strings.HasSuffix(lowerName, ".txt")) {
		hits = append(hits, [2]string{"dependencies_packaging", "dependency or packaging manifest (" + name + ")"})
	}
	if lowerName == ".stewardkit.toml" {
		hits = append(hits, [2]string{"workflow_policy_config", "workflow policy/tests.command config"})
	}

	var matchedTokens []string
	for _, tok := range extractPathTokens(parts) {
		if authCryptoTokens[tok] {
			matchedTokens = append(matchedTokens, tok)
		}
	}
	if len(matchedTokens) > 0 {
		hits = append(hits, [2]string{
			"auth_crypto_secrets",
			"path matches auth/crypto/secrets token(s): " + strings.Join(matchedTokens, ", "),
		})
	}
	return hits
}

func isPerfSkippedParts(partsLower []string, lowerName string) bool {
	if len(partsLower) == 0 {
		return true
	}
	for _, part := range partsLower[:len(partsLower)-1] {
		if perfSkippedDirs[part] {
			return true
		}
	}
	if strings.HasSuffix(lowerName, ".md") ||
		strings.HasSuffix(lowerName, ".markdown") ||
		strings.HasSuffix(lowerName, ".rst") {
		return true
	}
	if strings.HasPrefix(lowerName, "test_") {
		return true
	}
	if strings.Contains(lowerName, "_test.") ||
		strings.Contains(lowerName, ".test.") ||
		strings.Contains(lowerName, ".spec.") {
		return true
	}
	return false
}

func isPerfSkippedPath(relPath string) bool {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return true
	}
	partsLower := posixParts(strings.ToLower(norm))
	if len(partsLower) == 0 {
		return true
	}
	return isPerfSkippedParts(partsLower, partsLower[len(partsLower)-1])
}

func detectPathPerformanceCategories(relPath string) [][2]string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return nil
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return nil
	}
	partsLower := make([]string, len(parts))
	for i, p := range parts {
		partsLower[i] = strings.ToLower(p)
	}
	name := parts[len(parts)-1]
	lowerName := partsLower[len(partsLower)-1]
	if isPerfSkippedParts(partsLower, lowerName) {
		return nil
	}
	lowerNorm := strings.ToLower(norm)
	suffix := strings.ToLower(posixSuffix(name))

	var hits [][2]string
	tokens := extractPathTokens(parts)

	if strings.HasSuffix(lowerName, ".sql") {
		hits = append(hits, [2]string{"database_query", "SQL file (" + name + ")"})
	}
	if strings.HasPrefix(lowerNorm, "migrations/") || slices.Contains(partsLower[:len(partsLower)-1], "migrations") {
		hits = append(hits, [2]string{"database_query", "database migration path"})
	}
	var dbTokens []string
	for _, tok := range tokens {
		if perfDBQueryTokens[tok] {
			dbTokens = append(dbTokens, tok)
		}
	}
	if len(dbTokens) > 0 {
		hits = append(hits, [2]string{
			"database_query",
			"path matches database/cache/query token(s): " + strings.Join(dbTokens, ", "),
		})
	}

	var parserTokens []string
	for _, tok := range tokens {
		if perfParserPipelineTokens[tok] {
			parserTokens = append(parserTokens, tok)
		}
	}
	if len(parserTokens) > 0 {
		hits = append(hits, [2]string{
			"parser_pipeline",
			"path matches parser/pipeline/worker token(s): " + strings.Join(parserTokens, ", "),
		})
	}

	if perfUIShaderExts[suffix] {
		hits = append(hits, [2]string{"ui_shader_render", "UI/shader render file (" + suffix + ")"})
	}

	seenCats := make(map[string]bool, len(hits))
	for _, h := range hits {
		seenCats[h[0]] = true
	}
	for _, item := range perfspecs.PathCategoriesForPath(norm) {
		if !seenCats[item[0]] {
			seenCats[item[0]] = true
			hits = append(hits, item)
		}
	}
	return hits
}

func scanLeadingIndent(line string) (indent int, idx int) {
	n := len(line)
	for idx < n {
		switch line[idx] {
		case ' ':
			indent++
			idx++
		case '\t':
			indent = ((indent / 4) + 1) * 4
			idx++
		default:
			goto afterIndent
		}
	}
afterIndent:
	for idx < n {
		r, size := utf8.DecodeRuneInString(line[idx:])
		if !unicode.IsSpace(r) {
			break
		}
		idx += size
	}
	return indent, idx
}

func parseDiffPlusPath(rawLine, repoSubpath string, caseInsensitive bool) string {
	target := rawLine[4:]
	if tab := strings.IndexByte(target, '\t'); tab >= 0 {
		target = target[:tab]
	}
	if target == "/dev/null" {
		return ""
	}
	if len(target) >= 2 && target[0] == '"' && target[len(target)-1] == '"' {
		target = target[1 : len(target)-1]
	}
	gitPath := strings.TrimPrefix(target, "b/")
	rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
	if inside {
		return rel
	}
	return gitPath
}

func extractDiffHeaderDstPath(rawLine, repoSubpath string, caseInsensitive bool) string {
	rest := strings.TrimPrefix(rawLine, "diff --git ")
	if rest == "" {
		return ""
	}
	gitPath := ""
	if len(rest) >= 5 && len(rest)%2 == 1 && strings.HasPrefix(rest, "a/") {
		mid := len(rest) / 2
		if rest[mid] == ' ' && rest[mid+1:mid+3] == "b/" && rest[2:mid] == rest[mid+3:] {
			gitPath = rest[mid+3:]
		}
	}
	if gitPath == "" {
		if strings.HasSuffix(rest, `"`) {
			if idx := strings.LastIndex(rest, ` "b/`); idx >= 0 {
				gitPath = rest[idx+4 : len(rest)-1]
			}
		}
		if gitPath == "" {
			if idx := strings.LastIndex(rest, " b/"); idx >= 0 {
				gitPath = rest[idx+3:]
			} else if idx := strings.LastIndexByte(rest, ' '); idx >= 0 {
				cand := rest[idx+1:]
				if len(cand) >= 2 && cand[0] == '"' && cand[len(cand)-1] == '"' {
					cand = cand[1 : len(cand)-1]
				}
				gitPath = strings.TrimPrefix(cand, "b/")
			}
		}
	}
	if gitPath == "" {
		return ""
	}
	rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
	if inside {
		return rel
	}
	return gitPath
}

type diffRecordKind uint8

const (
	diffRecSymlink diffRecordKind = iota + 1
	diffRecAdded
	diffRecContext
)

func walkDiffRecords(diffText, repoSubpath string, caseInsensitive bool, fn func(kind diffRecordKind, path string, hunkIdx int, text string)) {
	if diffText == "" {
		return
	}
	currentPath := ""
	headerFallbackPath := ""
	inHunk := false
	hunkIndex := 0
	pendingSymlinkMode := false

	pos := 0
	totalLen := len(diffText)
	for pos <= totalLen {
		nl := strings.IndexByte(diffText[pos:], '\n')
		var end, nextPos int
		if nl < 0 {
			end = totalLen
			nextPos = totalLen + 1
		} else {
			end = pos + nl
			nextPos = end + 1
		}
		rawLine := diffText[pos:end]
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		pos = nextPos

		if strings.HasPrefix(rawLine, "diff --git ") {
			if pendingSymlinkMode {
				target := currentPath
				if target == "" {
					target = headerFallbackPath
				}
				if target != "" {
					fn(diffRecSymlink, target, hunkIndex, "")
				}
				pendingSymlinkMode = false
			}
			inHunk = false
			currentPath = ""
			headerFallbackPath = extractDiffHeaderDstPath(rawLine, repoSubpath, caseInsensitive)
			continue
		}
		if !inHunk && (rawLine == "new file mode 120000" || rawLine == "new mode 120000" || indexSymlinkModeRE.MatchString(rawLine)) {
			pendingSymlinkMode = true
			continue
		}
		if !inHunk {
			if dest, ok := strings.CutPrefix(rawLine, "rename to "); ok {
				if len(dest) >= 2 && dest[0] == '"' && dest[len(dest)-1] == '"' {
					dest = dest[1 : len(dest)-1]
				}
				rel, inside := prescreens.ToRepoRel(dest, repoSubpath, caseInsensitive)
				if inside {
					headerFallbackPath = rel
				} else {
					headerFallbackPath = dest
				}
				continue
			}
			if dest, ok := strings.CutPrefix(rawLine, "copy to "); ok {
				if len(dest) >= 2 && dest[0] == '"' && dest[len(dest)-1] == '"' {
					dest = dest[1 : len(dest)-1]
				}
				rel, inside := prescreens.ToRepoRel(dest, repoSubpath, caseInsensitive)
				if inside {
					headerFallbackPath = rel
				} else {
					headerFallbackPath = dest
				}
				continue
			}
		}
		if !inHunk && strings.HasPrefix(rawLine, "+++ ") {
			currentPath = parseDiffPlusPath(rawLine, repoSubpath, caseInsensitive)
			if pendingSymlinkMode && currentPath != "" {
				fn(diffRecSymlink, currentPath, hunkIndex, "")
				pendingSymlinkMode = false
			}
			continue
		}
		if strings.HasPrefix(rawLine, "@@ ") {
			inHunk = true
			hunkIndex++
			continue
		}
		if !inHunk || currentPath == "" {
			continue
		}
		if strings.HasPrefix(rawLine, "+") {
			fn(diffRecAdded, currentPath, hunkIndex, rawLine[1:])
		} else if strings.HasPrefix(rawLine, " ") {
			fn(diffRecContext, currentPath, hunkIndex, rawLine[1:])
		}
	}

	if pendingSymlinkMode {
		target := currentPath
		if target == "" {
			target = headerFallbackPath
		}
		if target != "" {
			fn(diffRecSymlink, target, hunkIndex, "")
		}
	}
}

func startsWithCommentPrefix(text string, idx int) bool {
	rem := text[idx:]
	return strings.HasPrefix(rem, "#") ||
		strings.HasPrefix(rem, "//") ||
		strings.HasPrefix(rem, "/*") ||
		strings.HasPrefix(rem, "*")
}

// DetectAuditSurfaces deterministically detects security and/or performance
// surfaces from changed file paths and unified diff text in a single linear pass.
func DetectAuditSurfaces(
	paths []string,
	diffText string,
	opts AuditSurfaceOptions,
) ([]SecurityTrigger, []PerformanceTrigger) {
	if !opts.IncludeSecurity && !opts.IncludePerformance {
		return []SecurityTrigger{}, []PerformanceTrigger{}
	}

	type triggerKey struct {
		category string
		path     string
	}

	secGrouped := make(map[triggerKey][]string)
	perfGrouped := make(map[triggerKey][]string)

	addSec := func(category, p, reason string) {
		k := triggerKey{category: category, path: p}
		bucket := secGrouped[k]
		if !slices.Contains(bucket, reason) {
			secGrouped[k] = append(bucket, reason)
		}
	}
	addPerf := func(category, p, reason string) {
		k := triggerKey{category: category, path: p}
		bucket := perfGrouped[k]
		if !slices.Contains(bucket, reason) {
			perfGrouped[k] = append(bucket, reason)
		}
	}

	for _, relPath := range paths {
		if relPath == "" {
			continue
		}
		if opts.IncludeSecurity {
			for _, hit := range detectPathSecurityCategories(relPath) {
				addSec(hit[0], relPath, hit[1])
			}
		}
		if opts.IncludePerformance {
			for _, hit := range detectPathPerformanceCategories(relPath) {
				addPerf(hit[0], relPath, hit[1])
			}
		}
	}

	if diffText != "" {
		caseInsensitive := runtime.GOOS == "windows"
		lastPerfPath := ""
		hasLastPerfPath := false
		skipPerfPath := false
		var activeLangPerfRules []perfspecs.PerfHunkRule

		type hunkKey struct {
			path string
			idx  int
		}
		var lastHunkKey hunkKey
		hasLastHunkKey := false
		var loopIndentStack []int
		const sortInLoopReason = "added line sorts inside loop"

		walkDiffRecords(diffText, opts.RepoSubpath, caseInsensitive, func(kind diffRecordKind, currentPath string, hunkIdx int, text string) {
			switch kind {
			case diffRecSymlink:
				if opts.IncludeSecurity {
					addSec("filesystem_symlink", currentPath, "git diff introduces symlink mode 120000")
				}
				return

			case diffRecContext:
				if opts.IncludePerformance {
					if !hasLastPerfPath || currentPath != lastPerfPath {
						lastPerfPath = currentPath
						hasLastPerfPath = true
						skipPerfPath = isPerfSkippedPath(currentPath)
						if skipPerfPath {
							activeLangPerfRules = nil
						} else {
							activeLangPerfRules = perfspecs.HunkRulesForPath(currentPath)
						}
					}
					if !skipPerfPath && len(loopIndentStack) > 0 {
						hk := hunkKey{path: currentPath, idx: hunkIdx}
						if !hasLastHunkKey || hk != lastHunkKey {
							lastHunkKey = hk
							hasLastHunkKey = true
							loopIndentStack = loopIndentStack[:0]
						} else {
							indent, idx := scanLeadingIndent(text)
							if idx < len(text) && !startsWithCommentPrefix(text, idx) {
								for len(loopIndentStack) > 0 && indent <= loopIndentStack[len(loopIndentStack)-1] {
									loopIndentStack = loopIndentStack[:len(loopIndentStack)-1]
								}
							}
						}
					}
				}
				return

			case diffRecAdded:
				if opts.IncludeSecurity {
					for _, cat := range hunkSecurityRules {
						k := triggerKey{category: cat.category, path: currentPath}
						bucket := secGrouped[k]
						for _, rule := range cat.rules {
							if slices.Contains(bucket, rule.reason) {
								continue
							}
							if !strings.Contains(text, rule.needle) {
								continue
							}
							if rule.pattern.MatchString(text) {
								bucket = append(bucket, rule.reason)
								secGrouped[k] = bucket
							}
						}
					}
				}

				if opts.IncludePerformance {
					if !hasLastPerfPath || currentPath != lastPerfPath {
						lastPerfPath = currentPath
						hasLastPerfPath = true
						skipPerfPath = isPerfSkippedPath(currentPath)
						if skipPerfPath {
							activeLangPerfRules = nil
						} else {
							activeLangPerfRules = perfspecs.HunkRulesForPath(currentPath)
						}
					}
					if skipPerfPath {
						return
					}

					hk := hunkKey{path: currentPath, idx: hunkIdx}
					if !hasLastHunkKey || hk != lastHunkKey {
						lastHunkKey = hk
						hasLastHunkKey = true
						loopIndentStack = loopIndentStack[:0]
					}

					indent, idx := scanLeadingIndent(text)
					if idx < len(text) && !startsWithCommentPrefix(text, idx) {
						for len(loopIndentStack) > 0 && indent <= loopIndentStack[len(loopIndentStack)-1] {
							loopIndentStack = loopIndentStack[:len(loopIndentStack)-1]
						}
						rem := text[idx:]
						if loopHeaderRE.MatchString(rem) {
							if len(loopIndentStack) > 0 {
								addPerf("nested_loops_complexity", currentPath, "added nested loop inside hunk")
							}
							loopIndentStack = append(loopIndentStack, indent)
						} else if len(loopIndentStack) > 0 && strings.Contains(text, "sort") {
							k := triggerKey{category: "nested_loops_complexity", path: currentPath}
							if !slices.Contains(perfGrouped[k], sortInLoopReason) && sortCallRE.MatchString(rem) {
								addPerf("nested_loops_complexity", currentPath, sortInLoopReason)
							}
						}
					}

					for _, cat := range hunkPerformanceRules {
						k := triggerKey{category: cat.category, path: currentPath}
						bucket := perfGrouped[k]
						for _, rule := range cat.rules {
							if slices.Contains(bucket, rule.reason) {
								continue
							}
							if !strings.Contains(text, rule.needle) {
								continue
							}
							if rule.pattern.MatchString(text) {
								bucket = append(bucket, rule.reason)
								perfGrouped[k] = bucket
							}
						}
					}

					for _, rule := range activeLangPerfRules {
						k := triggerKey{category: rule.Category, path: currentPath}
						bucket := perfGrouped[k]
						if slices.Contains(bucket, rule.Reason) {
							continue
						}
						if rule.Matches(text) {
							bucket = append(bucket, rule.Reason)
							perfGrouped[k] = bucket
						}
					}
				}
			}
		})
	}

	secTriggers := make([]SecurityTrigger, 0, len(secGrouped))
	if opts.IncludeSecurity {
		keys := make([]triggerKey, 0, len(secGrouped))
		for k := range secGrouped {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].category != keys[j].category {
				return keys[i].category < keys[j].category
			}
			return keys[i].path < keys[j].path
		})
		for _, k := range keys {
			secTriggers = append(secTriggers, SecurityTrigger{
				Category: k.category,
				Path:     k.path,
				Reasons:  secGrouped[k],
			})
		}
	}

	perfTriggers := make([]PerformanceTrigger, 0, len(perfGrouped))
	if opts.IncludePerformance {
		keys := make([]triggerKey, 0, len(perfGrouped))
		for k := range perfGrouped {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].category != keys[j].category {
				return keys[i].category < keys[j].category
			}
			return keys[i].path < keys[j].path
		})
		for _, k := range keys {
			perfTriggers = append(perfTriggers, PerformanceTrigger{
				Category: k.category,
				Path:     k.path,
				Reasons:  perfGrouped[k],
			})
		}
	}

	return secTriggers, perfTriggers
}

// DetectSecuritySurfaces detects security-sensitive surfaces from paths and unified diff text.
func DetectSecuritySurfaces(paths []string, diffText, repoSubpath string) []SecurityTrigger {
	sec, _ := DetectAuditSurfaces(paths, diffText, AuditSurfaceOptions{
		RepoSubpath:     repoSubpath,
		IncludeSecurity: true,
	})
	return sec
}

// DetectPerformanceSurfaces detects performance-sensitive surfaces from paths and unified diff text.
func DetectPerformanceSurfaces(paths []string, diffText, repoSubpath string) []PerformanceTrigger {
	_, perf := DetectAuditSurfaces(paths, diffText, AuditSurfaceOptions{
		RepoSubpath:        repoSubpath,
		IncludePerformance: true,
	})
	return perf
}
