package simplify

import (
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// SimplifyLanguageCapability declares per-detector Tier 2 simplification support
// for one canonical language or companion format family.
type SimplifyLanguageCapability struct {
	Name                string
	Extensions          []string
	ClonesStatus        prescreens.LanguageSupportStatus
	ClonesRationale     string
	ComplexityStatus    prescreens.LanguageSupportStatus
	ComplexityRationale string
	UnusedStatus        prescreens.LanguageSupportStatus
	UnusedRationale     string
	RedundancyStatus    prescreens.LanguageSupportStatus
	RedundancyRationale string

	spec langSpec
}

// SimplifyLanguageRegistry declares Tier 2 simplification coverage (Detectors 1–4)
// for all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
// Extensions match prescreens.DedupLanguageRegistry 1:1.
var SimplifyLanguageRegistry = []SimplifyLanguageCapability{
	{
		Name:             "Python",
		Extensions:       []string{".py", ".pyi"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langPython, familyIndent, lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "JS/TS/TSX",
		Extensions:       []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langJSTS, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc},
	},
	{
		Name:             "Go",
		Extensions:       []string{".go"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langGo, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickRaw},
	},
	{
		Name:             "Rust",
		Extensions:       []string{".rs"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langRust, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexRustChar},
	},
	{
		Name:             "Java",
		Extensions:       []string{".java"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langJava, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Kotlin",
		Extensions:       []string{".kt", ".kts"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langKotlin, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "C#",
		Extensions:       []string{".cs"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langCSharp, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Swift",
		Extensions:       []string{".swift"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langSwift, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexTripleQuote},
	},
	{
		Name:             "PHP",
		Extensions:       []string{".php", ".phtml"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langPHP, familyBrace, lexSlashLine | lexSlashBlock | lexHashLine | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "Zig",
		Extensions:       []string{".zig"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langZig, familyBrace, lexSlashLine | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "C/C++",
		Extensions:       []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langCCpp, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "Dart",
		Extensions:       []string{".dart"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langDart, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Gleam",
		Extensions:       []string{".gleam"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langGleam, familyBrace, lexSlashLine | lexDoubleQuote},
	},
	{
		Name:             "Elixir",
		Extensions:       []string{".ex", ".exs"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langElixir, familyKeyword, lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Scala",
		Extensions:       []string{".scala", ".sc"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langScala, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Ruby",
		Extensions:       []string{".rb", ".rake", ".gemspec"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langRuby, familyKeyword, lexHashLine | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "Lua",
		Extensions:       []string{".lua"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langLua, familyKeyword, lexDashLine | lexLuaBlock | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "Perl",
		Extensions:       []string{".pl", ".pm", ".t"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langPerl, familyBrace, lexHashLine | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "Bats",
		Extensions:       []string{".bats", ".sh", ".bash", ".zsh"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langShell, familyBrace, lexHashLine | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "PowerShell",
		Extensions:       []string{".ps1", ".psm1", ".psd1"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langPowerShell, familyBrace, lexHashLine | lexPSBlock | lexDoubleQuote | lexSingleQuote | lexFoldCase},
	},
	{
		Name:             "R",
		Extensions:       []string{".r", ".rmd"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langR, familyBrace, lexHashLine | lexDoubleQuote | lexSingleQuote | lexRDotIdent},
	},
	{
		Name:             "VB.NET",
		Extensions:       []string{".vb"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langVBNet, familyKeyword, lexApostropheLine | lexDoubleQuote | lexFoldCase},
	},
	{
		Name:                "SQL",
		Extensions:          []string{".sql"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "SQL files are declarative query and DDL scripts without uniform imperative function nesting",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "SQL has no file-scoped private helper visibility; routines are catalog-exposed database objects",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "SQL is a declarative query language without imperative boolean return or passthrough wrapper syntax",
		spec:                langSpec{langSQL, familyOther, lexDashLine | lexSlashBlock | lexSingleQuote | lexDoubleQuote},
	},
	{
		Name:                "COBOL",
		Extensions:          []string{".cbl", ".cob", ".cpy", ".cut"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageSupported,
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "COBOL paragraphs are performed dynamically across COPYBOOKs and fall-through control flow without private visibility modifiers",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "COBOL uses imperative MOVE/SET paragraph flow without boolean return expressions or function passthrough wrappers",
		spec:                langSpec{langCOBOL, familyKeyword, lexCOBOL | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:                "Terraform/OpenTofu",
		Extensions:          []string{".tf", ".tfvars", ".tofu", ".hcl"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "HCL/Terraform files are declarative infrastructure resource definitions without imperative functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "HCL has no user-defined private helper functions; modules expose outputs declaratively",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "HCL is a declarative configuration DSL without imperative if/else statements or function wrappers",
		spec:                langSpec{langHCL, familyOther, lexHashLine | lexSlashLine | lexSlashBlock | lexDoubleQuote},
	},
	{
		Name:                "OPA/Rego",
		Extensions:          []string{".rego"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageSupported,
		UnusedStatus:        prescreens.LanguageSupported,
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Rego rules are declarative Datalog clauses without imperative boolean return or passthrough wrapper semantics",
		spec:                langSpec{langRego, familyBrace, lexHashLine | lexDoubleQuote | lexBacktickRaw},
	},
	{
		Name:                "Helm",
		Extensions:          []string{".tpl"},
		ClonesStatus:        prescreens.LanguageSupported,
		ClonesRationale:     "Helm .tpl template helpers are tokenized; declarative .yaml/.yml manifests are intentionally skipped",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "Helm .tpl files are Go text/template YAML generators rather than imperative source functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Helm named templates are invoked dynamically across chart templates and subcharts via include/template strings",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Helm templates emit rendered YAML text rather than imperative boolean returns or argument-forwarding wrappers",
		spec:                langSpec{langHelm, familyOther, lexHTMLBlock | lexSlashBlock | lexDoubleQuote | lexSingleQuote},
	},
}

// SimplifyCompanionRegistry declares Tier 2 simplification coverage (Detectors 1–4)
// for all 9 canonical companion format families in exact perfspecs.CompanionFormatNames order.
var SimplifyCompanionRegistry = []SimplifyLanguageCapability{
	{
		Name:                "Web Markup & Components",
		Extensions:          []string{".html", ".htm", ".vue", ".svelte", ".astro", ".jsx", ".tsx"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "HTML/Vue/Svelte/Astro templates are declarative component markup; .jsx/.tsx script modules are analyzed under JS/TS/TSX",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Declarative component markup templates do not define standalone private helper functions; .jsx/.tsx are analyzed under JS/TS/TSX",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Declarative component markup templates do not use imperative boolean returns or passthrough wrappers; .jsx/.tsx are analyzed under JS/TS/TSX",
		spec:                langSpec{langOther, familyOther, lexHTMLBlock | lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:                "Web Stylesheets",
		Extensions:          []string{".css", ".scss", ".sass", ".less"},
		ClonesStatus:        prescreens.LanguageSupported,
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "CSS/SCSS/Sass/Less stylesheets are declarative style rule declarations without imperative functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Stylesheet selectors and mixins are matched against external DOM/markup rather than static call graphs",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Stylesheets are declarative styling rules without imperative boolean returns or passthrough wrappers",
		spec:                langSpec{langOther, familyOther, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:             "GDScript",
		Extensions:       []string{".gd"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageSupported,
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langGDScript, familyIndent, lexHashLine | lexDoubleQuote | lexSingleQuote | lexTripleQuote},
	},
	{
		Name:             "Game Engine & Shaders",
		Extensions:       []string{".glsl", ".hlsl", ".wgsl", ".shader", ".gdshader", ".compute", ".cginc", ".vert", ".frag", ".comp", ".usf", ".ush", ".metal"},
		ClonesStatus:     prescreens.LanguageSupported,
		ComplexityStatus: prescreens.LanguageSupported,
		UnusedStatus:     prescreens.LanguageNotApplicable,
		UnusedRationale:  "Shader entry points and helper routines lack standardized private visibility and are bound by GPU pipeline stages or #include graphs",
		RedundancyStatus: prescreens.LanguageSupported,
		spec:             langSpec{langShader, familyBrace, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote},
	},
	{
		Name:                "Mobile Layout & Apple UI",
		ClonesStatus:        prescreens.LanguageNotApplicable,
		ClonesRationale:     "Android XML layouts, Storyboards, and XIBs are tool-generated declarative interface markup",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "Android XML layouts, Storyboards, and XIBs are declarative interface markup without imperative functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Mobile XML/Storyboard/XIB files do not define private helper functions",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Mobile XML/Storyboard/XIB files are declarative layout markup without imperative control flow",
	},
	{
		Name:                "Desktop UI",
		Extensions:          []string{".qml"},
		ClonesStatus:        prescreens.LanguageSupported,
		ClonesRationale:     "QML component scripts are tokenized; declarative .xaml/.ui XML files are intentionally skipped",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "QML files are declarative UI object trees with bound property expressions rather than standalone imperative modules",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "QML signal handlers and functions are invoked dynamically through Qt meta-object bindings",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "QML component trees use declarative property bindings rather than standalone imperative passthrough modules",
		spec:                langSpec{langQML, familyOther, lexSlashLine | lexSlashBlock | lexDoubleQuote | lexSingleQuote | lexBacktickEsc},
	},
	{
		Name:                "Notebooks",
		ClonesStatus:        prescreens.LanguageNotApplicable,
		ClonesRationale:     "Jupyter .ipynb files are JSON cell containers with outputs and metadata rather than plain source",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "Jupyter .ipynb notebooks are JSON cell envelopes rather than plain source files",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Jupyter .ipynb cells execute interactively across notebook state without static private helper visibility",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Jupyter .ipynb notebooks are JSON cell documents rather than plain source code",
	},
	{
		Name:                "Web & App Bundlers",
		ClonesStatus:        prescreens.LanguageNotApplicable,
		ClonesRationale:     "Bundler configs (webpack/vite/tsconfig) are declarative per-project build configurations",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "Bundler configuration files are declarative build descriptors rather than application functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Bundler configuration exports are consumed dynamically by build tooling",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Bundler configuration objects are declarative settings rather than imperative control flow",
	},
	{
		Name:                "Containers & Serverless",
		ClonesStatus:        prescreens.LanguageNotApplicable,
		ClonesRationale:     "Dockerfiles and serverless YAML/TOML manifests are declarative infrastructure descriptors",
		ComplexityStatus:    prescreens.LanguageNotApplicable,
		ComplexityRationale: "Container and serverless manifests are declarative deployment descriptors without imperative functions",
		UnusedStatus:        prescreens.LanguageNotApplicable,
		UnusedRationale:     "Container and serverless manifests do not define private helper functions",
		RedundancyStatus:    prescreens.LanguageNotApplicable,
		RedundancyRationale: "Container and serverless manifests are declarative infrastructure descriptors without imperative control flow",
	},
}

func init() {
	simplifyExtSpecs = make(map[string]langSpec, 96)
	for _, cap := range SimplifyLanguageRegistry {
		if cap.ClonesStatus != prescreens.LanguageSupported {
			continue
		}
		for _, rawExt := range cap.Extensions {
			ext := strings.ToLower(rawExt)
			simplifyExtSpecs[ext] = cap.spec
		}
	}
	for _, cap := range SimplifyCompanionRegistry {
		if cap.ClonesStatus != prescreens.LanguageSupported {
			continue
		}
		for _, rawExt := range cap.Extensions {
			ext := strings.ToLower(rawExt)
			if _, exists := simplifyExtSpecs[ext]; exists {
				continue // Canonical language entry (e.g., JS/TS/TSX for .jsx/.tsx) takes precedence.
			}
			simplifyExtSpecs[ext] = cap.spec
		}
	}
}
