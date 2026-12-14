package detect

import (
	"path"
	"regexp"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

// All package-level regexes use Go's linear-time RE2 engine and are compiled once.
var (
	jsTestFileRE        = regexp.MustCompile(`\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$`)
	rustTestFilenameRE  = regexp.MustCompile(`(?:^test_.*|_tests?)\.rs$`)
	rustTestAttrRE      = regexp.MustCompile(`#\[\s*(?:test\s*\]|cfg\(\s*test\s*\)|[A-Za-z0-9_:]*(?:::test)\s*(?:\(|\])|(?:[A-Za-z0-9_:]*::)?(?:rstest|test_case|wasm_bindgen_test)\s*(?:\(|\]))`)
	javaTestFileRE      = regexp.MustCompile(`(?:Tests?|TestCase|IT)\.java$`)
	kotlinTestFileRE    = regexp.MustCompile(`(?:Tests?|TestCase|Spec|IT)\.kt$`)
	csharpTestFileRE    = regexp.MustCompile(`Tests?\.cs$`)
	swiftTestFileRE     = regexp.MustCompile(`Tests?\.swift$`)
	phpTestFileRE       = regexp.MustCompile(`Tests?\.php$`)
	zigTestFilenameRE   = regexp.MustCompile(`(?:^test_.*|_test)\.zig$`)
	zigTestDeclRE       = regexp.MustCompile(`(?m)(?:^|[;{},])\s*test(?:\s+(?:@?"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*))?\s*\{`)
	cppTestFileRE       = regexp.MustCompile(`(?:^test_.*|_tests?|Tests?)\.(?:c|cc|cpp|cxx)$`)
	scalaTestFileRE     = regexp.MustCompile(`(?:Spec|Tests?|Suite)\.scala$`)
	rubyTestFileRE      = regexp.MustCompile(`(?:^test_.*|_spec|_test)\.rb$`)
	luaTestFileRE       = regexp.MustCompile(`(?:^test_.*|_spec|_test)\.lua$`)
	rTestFileRE         = regexp.MustCompile(`^test[-_].*\.[Rr]$`)
	vbnetTestFileRE     = regexp.MustCompile(`(?i)Tests?\.vb$`)
	sqlTestFileRE       = regexp.MustCompile(`(?i)(?:^test_.*|_test)\.sql$`)
	cobolTestFileRE     = regexp.MustCompile(`(?i)(?:(?:^test_.*|_test)\.(?:cbl|cob)|\.cut)$`)
	terraformTestFileRE = regexp.MustCompile(`(?i)\.(?:tf|tofu)test\.(?:hcl|json)$`)
	regoTestFileRE      = regexp.MustCompile(`(?i)_test\.rego$`)
	helmTestFileRE      = regexp.MustCompile(`(?i)_test\.ya?ml$`)

	// UnsupportedTestFileRE matches recognized test-file conventions for languages
	// not yet in the 27-language adapter registry (matching Python test_parsers/registry.py).
	UnsupportedTestFileRE = regexp.MustCompile(
		`(?:` +
			`(?:Test|Spec)\.hs` +
			`|_test\.clj[sc]?` +
			`|Tests?\.fs` +
			`|(?:_SUITE|_tests)\.erl` +
			`|(?:^runtests|_test)\.jl` +
			`|(?:Test|Spec)\.groovy` +
			`|\.t\.sol` +
			`|(?:^test_.*|_test)\.gd` +
			`)$`,
	)
)

var (
	rustNonTestModNames = map[string]bool{
		"mod.rs":    true,
		"common.rs": true,
	}
	zigTestDirNames = map[string]bool{
		"tests": true,
		"test":  true,
	}
)

type languageMatcher struct {
	name    string
	matches func(repoRoot, relPosix, baseName string) bool
}

// allLanguageMatchers preserves the exact canonical 27-language registry order
// from Python `stewardkit.test_parsers.registry.ALL_LANGUAGE_ADAPTERS`.
var allLanguageMatchers = []languageMatcher{
	{
		name: "Python",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, ".py") &&
				(strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py"))
		},
	},
	{
		name: "JS/TS/TSX",
		matches: func(_, _, name string) bool {
			return jsTestFileRE.MatchString(name)
		},
	},
	{
		name: "Go",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, "_test.go")
		},
	},
	{
		name:    "Rust",
		matches: isRustTestFileInRoot,
	},
	{
		name: "Java",
		matches: func(_, _, name string) bool {
			return javaTestFileRE.MatchString(name)
		},
	},
	{
		name: "Kotlin",
		matches: func(_, _, name string) bool {
			return kotlinTestFileRE.MatchString(name)
		},
	},
	{
		name: "C#",
		matches: func(_, _, name string) bool {
			return csharpTestFileRE.MatchString(name)
		},
	},
	{
		name: "Swift",
		matches: func(_, _, name string) bool {
			return swiftTestFileRE.MatchString(name)
		},
	},
	{
		name: "PHP",
		matches: func(_, _, name string) bool {
			return phpTestFileRE.MatchString(name)
		},
	},
	{
		name:    "Zig",
		matches: isZigTestFileInRoot,
	},
	{
		name: "C/C++",
		matches: func(_, _, name string) bool {
			return cppTestFileRE.MatchString(name)
		},
	},
	{
		name: "Dart",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, "_test.dart")
		},
	},
	{
		name: "Gleam",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, "_test.gleam")
		},
	},
	{
		name: "Elixir",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, "_test.exs")
		},
	},
	{
		name: "Scala",
		matches: func(_, _, name string) bool {
			return scalaTestFileRE.MatchString(name)
		},
	},
	{
		name: "Ruby",
		matches: func(_, _, name string) bool {
			return rubyTestFileRE.MatchString(name)
		},
	},
	{
		name: "Lua",
		matches: func(_, _, name string) bool {
			return luaTestFileRE.MatchString(name)
		},
	},
	{
		name: "Perl",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, ".t")
		},
	},
	{
		name: "Bats",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(name, ".bats")
		},
	},
	{
		name: "PowerShell",
		matches: func(_, _, name string) bool {
			return strings.HasSuffix(strings.ToLower(name), ".tests.ps1")
		},
	},
	{
		name: "R",
		matches: func(_, _, name string) bool {
			return rTestFileRE.MatchString(name)
		},
	},
	{
		name: "VB.NET",
		matches: func(_, _, name string) bool {
			return vbnetTestFileRE.MatchString(name)
		},
	},
	{
		name: "SQL",
		matches: func(_, _, name string) bool {
			return sqlTestFileRE.MatchString(name)
		},
	},
	{
		name: "COBOL",
		matches: func(_, _, name string) bool {
			return cobolTestFileRE.MatchString(name)
		},
	},
	{
		name: "Terraform/OpenTofu",
		matches: func(_, _, name string) bool {
			return terraformTestFileRE.MatchString(name)
		},
	},
	{
		name: "OPA/Rego",
		matches: func(_, _, name string) bool {
			return regoTestFileRE.MatchString(name)
		},
	},
	{
		name: "Helm",
		matches: func(_, _, name string) bool {
			return helmTestFileRE.MatchString(name)
		},
	},
}

// SupportedLanguageNames returns the canonical 27 supported test language names in registry order.
func SupportedLanguageNames() []string {
	out := make([]string, len(allLanguageMatchers))
	for i, m := range allLanguageMatchers {
		out[i] = m.name
	}
	return out
}

func posixDirParts(relPosix string) []string {
	parts := strings.Split(relPosix, "/")
	if len(parts) <= 1 {
		return nil
	}
	return parts[:len(parts)-1]
}

// isRustTestFileInRoot classifies a contained regular .rs file as a Rust test file
// by filename, tests/ path, or bounded O_NOFOLLOW UTF-8 attribute scan.
func isRustTestFileInRoot(repoRoot, relPosix, fname string) bool {
	if !strings.HasSuffix(fname, ".rs") {
		return false
	}
	if rustTestFilenameRE.MatchString(fname) {
		return true
	}
	if !rustNonTestModNames[fname] {
		for _, part := range posixDirParts(relPosix) {
			if part == "tests" {
				return true
			}
		}
	}
	content, err := fsutil.ReadRegularUTF8InRoot(repoRoot, relPosix, MaxDetectReadBytes)
	if err != nil {
		return false
	}
	return rustTestAttrRE.MatchString(content)
}

// isZigTestFileInRoot classifies a contained regular .zig file as a Zig test file
// by filename, test(s)/ path, or bounded O_NOFOLLOW UTF-8 `test` block scan.
func isZigTestFileInRoot(repoRoot, relPosix, fname string) bool {
	if !strings.HasSuffix(fname, ".zig") {
		return false
	}
	if zigTestFilenameRE.MatchString(fname) {
		return true
	}
	for _, part := range posixDirParts(relPosix) {
		if zigTestDirNames[part] {
			return true
		}
	}
	content, err := fsutil.ReadRegularUTF8InRoot(repoRoot, relPosix, MaxDetectReadBytes)
	if err != nil {
		return false
	}
	return zigTestDeclRE.MatchString(content)
}

// --- Companion Format Specifications (1:1 port of src/stewardkit/_perf_specs.py) ---

type companionSpec struct {
	name           string
	extensions     []string
	pathGlobs      []string
	globExtensions []string
}

var companionSpecs = []companionSpec{
	{
		name:       "Web Markup & Components",
		extensions: []string{".html", ".htm", ".vue", ".svelte", ".astro", ".mdx", ".jsx", ".tsx"},
	},
	{
		name:       "Web Stylesheets",
		extensions: []string{".css", ".scss", ".sass", ".less"},
	},
	{
		name:       "GDScript",
		extensions: []string{".gd"},
	},
	{
		name: "Game Engine & Shaders",
		extensions: []string{
			".gdshader", ".tscn", ".tres", ".shader", ".compute", ".cginc",
			".hlsl", ".glsl", ".wgsl", ".vert", ".frag", ".comp",
			".usf", ".ush", ".metal", ".uproject", ".uplugin",
		},
		pathGlobs: []string{"project.godot"},
	},
	{
		name:       "Mobile Layout & Apple UI",
		extensions: []string{".m", ".mm", ".storyboard", ".xib"},
		pathGlobs: []string{
			"res/layout/**/*.xml",
			"**/res/layout/**/*.xml",
			"res/layout-*/*.xml",
			"**/res/layout-*/*.xml",
		},
	},
	{
		name:       "Desktop UI",
		extensions: []string{".qml", ".xaml", ".ui"},
		pathGlobs:  []string{"tauri.conf.json"},
	},
	{
		name:       "Notebooks",
		extensions: []string{".ipynb"},
	},
	{
		name: "Web & App Bundlers",
		pathGlobs: []string{
			"webpack.config.*",
			"webpack.*",
			"esbuild.config.*",
			"esbuild.*",
			"rspack.config.*",
			"rspack.*",
			"vite.config.*",
			"next.config.*",
			"nuxt.config.*",
			"astro.config.*",
			"svelte.config.*",
			"remix.config.*",
			"rollup.config.*",
			"postcss.config.*",
			"tailwind.config.*",
			"angular.json",
			"metro.config.*",
			"babel.config.*",
			"tsconfig*.json",
		},
		globExtensions: []string{
			".js", ".cjs", ".mjs", ".ts", ".cts", ".mts",
			".json", ".yaml", ".yml", ".toml",
		},
	},
	{
		name: "Containers & Serverless",
		pathGlobs: []string{
			"Dockerfile*",
			"wrangler.toml",
			"serverless.yml",
			"serverless.yaml",
		},
	},
}

// CompanionFormatNames is the canonical ordered list of all 9 companion format names.
var CompanionFormatNames = func() []string {
	out := make([]string, len(companionSpecs))
	for i, s := range companionSpecs {
		out[i] = s.name
	}
	return out
}()

type preparedGlob struct {
	basenameOnly bool
	segments     []string
}

type companionGlobEntry struct {
	globs       []preparedGlob
	allowedExts map[string]bool
	specName    string
}

var (
	extToCompanionFormats map[string][]string
	companionGlobSpecs    []companionGlobEntry
)

func init() {
	extToCompanionFormats = make(map[string][]string)
	for _, spec := range companionSpecs {
		for _, rawExt := range spec.extensions {
			ext := strings.ToLower(rawExt)
			bucket := extToCompanionFormats[ext]
			exists := false
			for _, existing := range bucket {
				if existing == spec.name {
					exists = true
					break
				}
			}
			if !exists {
				extToCompanionFormats[ext] = append(bucket, spec.name)
			}
		}
		if len(spec.pathGlobs) > 0 {
			compiled := make([]preparedGlob, 0, len(spec.pathGlobs))
			for _, g := range spec.pathGlobs {
				compiled = append(compiled, prepareGlobMatcher(g))
			}
			var allowed map[string]bool
			if len(spec.globExtensions) > 0 {
				allowed = make(map[string]bool, len(spec.globExtensions))
				for _, rawExt := range spec.globExtensions {
					allowed[strings.ToLower(rawExt)] = true
				}
			}
			companionGlobSpecs = append(companionGlobSpecs, companionGlobEntry{
				globs:       compiled,
				allowedExts: allowed,
				specName:    spec.name,
			})
		}
	}
}

func prepareGlobMatcher(glob string) preparedGlob {
	lower := strings.Trim(strings.ToLower(glob), "/")
	if !strings.Contains(lower, "/") {
		return preparedGlob{basenameOnly: true, segments: []string{lower}}
	}
	rawParts := strings.Split(lower, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return preparedGlob{basenameOnly: false, segments: parts}
}

// matchSegmentWildcard matches a single path segment against a `*`-wildcard pattern in linear time.
func matchSegmentWildcard(text, pattern string) bool {
	if !strings.Contains(pattern, "*") {
		return text == pattern
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 2 {
		prefix, suffix := parts[0], parts[1]
		return len(text) >= len(prefix)+len(suffix) &&
			strings.HasPrefix(text, prefix) &&
			strings.HasSuffix(text, suffix)
	}
	prefix := parts[0]
	suffix := parts[len(parts)-1]
	if !strings.HasPrefix(text, prefix) || !strings.HasSuffix(text, suffix) {
		return false
	}
	pos := len(prefix)
	limit := len(text) - len(suffix)
	if pos > limit {
		return false
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(text[pos:limit], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}

// matchPathSegments matches POSIX path segments against glob segments (supporting `**` and `*`) linearly.
func matchPathSegments(pathParts, globParts []string) bool {
	pi, gi := 0, 0
	pn, gn := len(pathParts), len(globParts)
	starGI, starPI := -1, -1

	for pi < pn {
		if gi < gn && globParts[gi] == "**" {
			starGI = gi
			starPI = pi
			gi++
		} else if gi < gn && matchSegmentWildcard(pathParts[pi], globParts[gi]) {
			pi++
			gi++
		} else if starGI != -1 {
			starPI++
			pi = starPI
			gi = starGI + 1
		} else {
			return false
		}
	}

	for gi < gn && globParts[gi] == "**" {
		gi++
	}
	return gi == gn
}

// posixSuffix mirrors Python's PurePosixPath.suffix:
//   - ".bashrc" -> "" (leading dot only is not an extension)
//   - "file."   -> "" (trailing dot is not an extension)
//   - "a.b.c"   -> ".c"
//   - "..foo"   -> ".foo" (leading dots followed by dot? In Python PurePosixPath("..foo").suffix == "" because lstrip(".") has no ".")
func posixSuffix(name string) string {
	// Python pathlib._PurePathBase.suffix algorithm:
	// i = name.rfind('.')
	// if 0 < i < len(name) - 1:
	//   Wait: in Python PurePosixPath:
	//   stripped = name.lstrip('.')
	//   if '.' not in stripped or name.endswith('.'): return ''
	//   return name[name.rfind('.'):]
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

func normalizeRelPosix(relPath string) (lowerNorm string, parts []string, lowerName string, ext string) {
	norm := strings.ReplaceAll(relPath, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return "", nil, "", ""
	}
	lowerNorm = strings.ToLower(norm)
	cleaned := path.Clean(lowerNorm)
	if cleaned == "." || cleaned == "" {
		return "", nil, "", ""
	}
	parts = strings.Split(cleaned, "/")
	lowerName = parts[len(parts)-1]
	ext = posixSuffix(lowerName)
	return cleaned, parts, lowerName, ext
}

// CompanionFormatNamesForPath returns canonical companion format names matching relPath.
func CompanionFormatNamesForPath(relPath string) []string {
	lowerNorm, pathParts, lowerName, ext := normalizeRelPosix(relPath)
	if lowerNorm == "" {
		return nil
	}

	extMatches := extToCompanionFormats[ext]
	var globMatches []string
	for _, entry := range companionGlobSpecs {
		if len(entry.allowedExts) > 0 && !entry.allowedExts[ext] {
			continue
		}
		for _, g := range entry.globs {
			if g.basenameOnly {
				if matchSegmentWildcard(lowerName, g.segments[0]) {
					globMatches = append(globMatches, entry.specName)
					break
				}
			} else if matchPathSegments(pathParts, g.segments) {
				globMatches = append(globMatches, entry.specName)
				break
			}
		}
	}

	if len(globMatches) == 0 {
		if len(extMatches) == 0 {
			return nil
		}
		out := make([]string, len(extMatches))
		copy(out, extMatches)
		return out
	}
	if len(extMatches) == 0 {
		return globMatches
	}

	matched := make(map[string]bool, len(extMatches)+len(globMatches))
	for _, m := range extMatches {
		matched[m] = true
	}
	for _, m := range globMatches {
		matched[m] = true
	}
	out := make([]string, 0, len(matched))
	for _, name := range CompanionFormatNames {
		if matched[name] {
			out = append(out, name)
		}
	}
	return out
}
