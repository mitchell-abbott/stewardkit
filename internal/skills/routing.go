package skills

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

var oidHexRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

type domainQuerySpec struct {
	domain string
	query  string
}

var domainQueries = []domainQuerySpec{
	{"devops", "devops ci cd github actions automation terraform helm"},
	{"documentation", "technical writer documentation readme"},
	{"testing", "test automation qa testing"},
	{"systems-cli", "systems cli go rust zig c cpp shell powershell"},
	{"ai-ml", "ai ml machine learning llm notebooks data science"},
	{"api-design", "api design openapi protobuf graphql schema contract sdk"},
	{"desktop", "desktop app tauri electron qml xaml ipc native"},
	{"data-engineering", "data engineering etl pipeline dbt airflow kafka warehouse"},
	{"accessibility", "accessibility wcag a11y aria keyboard screen reader"},
	{"observability", "observability telemetry opentelemetry metrics logging tracing slo"},
	{"frontend", "frontend ui web react css"},
	{"database", "database sql schema optimization"},
	{"mobile", "mobile ios android app"},
	{"game-dev", "game developer shader godot unity unreal"},
	{"prompt-engineering", "prompt engineer skill instructions"},
	{"backend", "backend software architecture engineering"},
}

var roleDomainQueries = map[string]string{
	"coordinator":       "coordinator orchestration workflow lead parallelization playbook",
	"code-review":       "code reviewer review correctness",
	"security-audit":    "application security audit appsec",
	"performance-audit": "performance benchmarker optimization latency complexity",
	"triage":            "reality checker evidence verification qa",
	"git-workflow":      "git workflow branching commits",
	"documentation":     "technical writer documentation readme",
	"refactoring":       "refactoring simplification deduplication complexity reduction",
	"verifier":          "verifier runtime smoke acceptance e2e cli ui testing",
	"release-manager":   "release manager semver changelog packaging deployment rollback",
	"architect":         "software architect system design statechart interface boundaries",
	"specialist-author": "specialist author skill authoring validation frontmatter",
	"debugger":          "debugger root cause diagnostics race condition flaky incident",
	"researcher":        "researcher codebase exploration architecture dependency vetting",
	"auditor":           "auditor holistic conformance intent boundary leak workflow friction governance audit",
}

var sdlcDomainQueries = map[string]string{
	"product-owner":      "product owner prd user stories scope acceptance criteria",
	"business-analyst":   "business analyst domain modeling invariants statechart functional spec",
	"compliance-privacy": "compliance privacy gdpr soc2 pii license audit governance",
	"ux-designer":        "ux designer user journey wireframe interaction design ergonomics",
	"project-manager":    "project manager milestones roadmap dependencies risk rollout",
	"data-analyst":       "data analyst kpi funnel analytics experimentation metrics",
	"devrel-gtm":         "devrel gtm positioning quickstart tutorial migration release notes",
	"support-ops":        "support ops runbooks troubleshooting incident postmortem rollback",
}

// DomainQuery returns the canonical specialist matching query string for domain.
func DomainQuery(domain string) string {
	norm := strings.ToLower(strings.TrimSpace(domain))
	if q, ok := roleDomainQueries[norm]; ok {
		return q
	}
	if q, ok := sdlcDomainQueries[norm]; ok {
		return q
	}
	for _, spec := range domainQueries {
		if spec.domain == norm {
			return spec.query
		}
	}
	return strings.ReplaceAll(norm, "-", " ")
}

// BuildSimplifyDomains constructs the ordered specialist domains (`refactoring`,
// and optionally `triage`) for `stewardkit sweep-prep --simplify`.
func BuildSimplifyDomains(paths []string, includeTriage bool) []InferredDomain {
	return BuildSimplifyDomainsWithCoordinator(paths, includeTriage, false)
}

// BuildSimplifyDomainsWithCoordinator constructs the ordered specialist domains
// (`coordinator` when includeCoordinator is true and paths is non-empty,
// `refactoring`, and optionally `triage`) for `stewardkit sweep-prep --simplify`.
func BuildSimplifyDomainsWithCoordinator(paths []string, includeTriage, includeCoordinator bool) []InferredDomain {
	uniquePaths := dedupeNonEmptyStrings(paths)
	domains := make([]InferredDomain, 0, 3)
	if includeCoordinator && len(uniquePaths) > 0 {
		domains = append(domains, InferredDomain{
			Domain: "coordinator",
			Query:  DomainQuery("coordinator"),
			Files:  slices.Clone(uniquePaths),
		})
	}
	domains = append(domains, InferredDomain{
		Domain: "refactoring",
		Query:  DomainQuery("refactoring"),
		Files:  slices.Clone(uniquePaths),
	})
	if includeTriage {
		domains = append(domains, InferredDomain{
			Domain: "triage",
			Query:  DomainQuery("triage"),
			Files:  slices.Clone(uniquePaths),
		})
	}
	return domains
}

// Registry-derived extension-to-domain lookup tables built once from
// perfspecs.LanguagePerfSpecList and perfspecs.ExtraSurfacePerfSpecs (zero unlinked maps).
var (
	companionExtDomain map[string]string
	languageExtDomain  map[string]string

	docExts = map[string]bool{
		".md":   true,
		".rst":  true,
		".adoc": true,
	}

	devopsExactNames = map[string]bool{
		"makefile":        true,
		"justfile":        true,
		"chart.yaml":      true,
		"wrangler.toml":   true,
		"serverless.yml":  true,
		"serverless.yaml": true,
	}

	gamedevExtraExts = map[string]bool{
		".unity":  true,
		".uasset": true,
	}

	aiMLDirSegments = map[string]bool{
		"ml":        true,
		"ai":        true,
		"models":    true,
		"evals":     true,
		"training":  true,
		"inference": true,
		"rag":       true,
		"llm":       true,
	}

	apiDesignExts = map[string]bool{
		".proto":   true,
		".graphql": true,
		".gql":     true,
	}

	apiDesignDirSegments = map[string]bool{
		"api":       true,
		"contracts": true,
		"schemas":   true,
		"proto":     true,
		"graphql":   true,
	}

	dataEngExts = map[string]bool{
		".parquet": true,
		".avro":    true,
		".orc":     true,
	}

	dataEngDirSegments = map[string]bool{
		"dags":      true,
		"pipelines": true,
		"etl":       true,
		"warehouse": true,
		"dbt":       true,
		"lakehouse": true,
	}

	a11yDirSegments = map[string]bool{
		"a11y":          true,
		"accessibility": true,
	}

	observabilityDirSegments = map[string]bool{
		"telemetry":     true,
		"metrics":       true,
		"monitoring":    true,
		"alerts":        true,
		"observability": true,
		"logging":       true,
		"tracing":       true,
	}

	architectHubNames = map[string]bool{
		".stewardkit.toml": true,
		"schema.prisma":    true,
	}

	architectHubStems = map[string]bool{
		"schema":     true,
		"types":      true,
		"config":     true,
		"interfaces": true,
	}
)

func init() {
	companionExtDomain = make(map[string]string, 48)
	for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
		for _, ext := range spec.Extensions {
			low := strings.ToLower(ext)
			if _, exists := companionExtDomain[low]; !exists {
				companionExtDomain[low] = spec.SkillsDomain
			}
		}
	}
	languageExtDomain = make(map[string]string, 80)
	for _, spec := range perfspecs.LanguagePerfSpecList {
		for _, ext := range spec.Extensions {
			low := strings.ToLower(ext)
			if _, exists := languageExtDomain[low]; !exists {
				languageExtDomain[low] = spec.SkillsDomain
			}
		}
	}
}

// RoutingLanguageSpec declares canonical production and test sample paths and
// expected specialist domains for one language or companion format.
type RoutingLanguageSpec struct {
	Name        string
	IsCompanion bool
	ProdPaths   []string
	ProdDomain  string
	TestPaths   []string
	TestDomain  string
	Rationale   string
}

// RoutingLanguageRegistry lists all 36 canonical specialist-routing entries:
// all 27 languages in exact testparsers.SupportedLanguageNames() order followed
// by all 9 companion formats in exact perfspecs.CompanionFormatNames order.
var RoutingLanguageRegistry = []RoutingLanguageSpec{
	{Name: "Python", ProdPaths: []string{"src/app.py", "src/types.pyi"}, ProdDomain: "backend", TestPaths: []string{"tests/test_app.py", "src/app_test.py"}, TestDomain: "testing"},
	{Name: "JS/TS/TSX", ProdPaths: []string{"src/api.ts", "src/worker.mts"}, ProdDomain: "backend", TestPaths: []string{"src/api.test.ts", "src/app.spec.tsx"}, TestDomain: "testing"},
	{Name: "Go", ProdPaths: []string{"cmd/server.go"}, ProdDomain: "systems-cli", TestPaths: []string{"cmd/server_test.go"}, TestDomain: "testing"},
	{Name: "Rust", ProdPaths: []string{"src/lib.rs"}, ProdDomain: "systems-cli", TestPaths: []string{"tests/integration.rs", "src/math_test.rs"}, TestDomain: "testing"},
	{Name: "Java", ProdPaths: []string{"src/Service.java"}, ProdDomain: "backend", TestPaths: []string{"src/ServiceTest.java"}, TestDomain: "testing"},
	{Name: "Kotlin", ProdPaths: []string{"src/Screen.kt", "build.kts"}, ProdDomain: "mobile", TestPaths: []string{"src/ScreenTest.kt"}, TestDomain: "testing"},
	{Name: "C#", ProdPaths: []string{"src/Service.cs"}, ProdDomain: "backend", TestPaths: []string{"src/ServiceTests.cs"}, TestDomain: "testing"},
	{Name: "Swift", ProdPaths: []string{"Sources/App.swift"}, ProdDomain: "mobile", TestPaths: []string{"Sources/AppTests.swift"}, TestDomain: "testing"},
	{Name: "PHP", ProdPaths: []string{"src/Controller.php", "views/home.phtml"}, ProdDomain: "backend", TestPaths: []string{"src/ControllerTest.php"}, TestDomain: "testing"},
	{Name: "Zig", ProdPaths: []string{"src/main.zig"}, ProdDomain: "systems-cli", TestPaths: []string{"src/math_test.zig", "tests/unit.zig"}, TestDomain: "testing"},
	{Name: "C/C++", ProdPaths: []string{"src/engine.cpp", "include/engine.hpp"}, ProdDomain: "systems-cli", TestPaths: []string{"src/engine_test.cpp"}, TestDomain: "testing"},
	{Name: "Dart", ProdPaths: []string{"lib/main.dart"}, ProdDomain: "mobile", TestPaths: []string{"lib/main_test.dart"}, TestDomain: "testing"},
	{Name: "Gleam", ProdPaths: []string{"src/app.gleam"}, ProdDomain: "backend", TestPaths: []string{"src/app_test.gleam"}, TestDomain: "testing"},
	{Name: "Elixir", ProdPaths: []string{"lib/app.ex"}, ProdDomain: "backend", TestPaths: []string{"lib/app_test.exs"}, TestDomain: "testing"},
	{Name: "Scala", ProdPaths: []string{"src/Main.scala", "script.sc"}, ProdDomain: "backend", TestPaths: []string{"src/MainSuite.scala"}, TestDomain: "testing"},
	{Name: "Ruby", ProdPaths: []string{"lib/app.rb", "pkg.gemspec"}, ProdDomain: "backend", TestPaths: []string{"lib/app_spec.rb"}, TestDomain: "testing"},
	{Name: "Lua", ProdPaths: []string{"src/mod.lua"}, ProdDomain: "backend", TestPaths: []string{"src/mod_spec.lua"}, TestDomain: "testing"},
	{Name: "Perl", ProdPaths: []string{"lib/App.pm", "bin/run.pl"}, ProdDomain: "backend", TestPaths: []string{"t/basic.t"}, TestDomain: "testing"},
	{Name: "Bats", ProdPaths: []string{"lib/helper.sh", "lib/env.zsh"}, ProdDomain: "systems-cli", TestPaths: []string{"cli/smoke.bats"}, TestDomain: "testing"},
	{Name: "PowerShell", ProdPaths: []string{"src/Deploy.ps1", "src/Mod.psm1"}, ProdDomain: "systems-cli", TestPaths: []string{"src/Deploy.Tests.ps1"}, TestDomain: "testing"},
	{Name: "R", ProdPaths: []string{"R/model.R", "reports/eda.Rmd"}, ProdDomain: "ai-ml", TestPaths: []string{"R/test-model.R"}, TestDomain: "testing"},
	{Name: "VB.NET", ProdPaths: []string{"src/Ledger.vb"}, ProdDomain: "backend", TestPaths: []string{"src/LedgerTests.vb"}, TestDomain: "testing"},
	{Name: "SQL", ProdPaths: []string{"db/queries.sql"}, ProdDomain: "database", TestPaths: []string{"db/test_queries.sql"}, TestDomain: "testing"},
	{Name: "COBOL", ProdPaths: []string{"src/PAYROLL.cbl", "copy/REC.cpy"}, ProdDomain: "backend", TestPaths: []string{"src/PAYROLL.cut", "src/test_payroll.cbl"}, TestDomain: "testing"},
	{Name: "Terraform/OpenTofu", ProdPaths: []string{"infra/main.tf", "infra/stack.tofu", "infra/terragrunt.hcl"}, ProdDomain: "devops", TestPaths: []string{"infra/main.tftest.hcl", "infra/stack.tofutest.hcl"}, TestDomain: "testing"},
	{Name: "OPA/Rego", ProdPaths: []string{"policy/authz.rego"}, ProdDomain: "devops", TestPaths: []string{"policy/authz_test.rego"}, TestDomain: "testing"},
	{Name: "Helm", ProdPaths: []string{"charts/app/Chart.yaml", "charts/app/templates/_helpers.tpl", "charts/app/values.yaml"}, ProdDomain: "devops", TestPaths: []string{"charts/app/tests/deploy_test.yaml"}, TestDomain: "testing"},
	// 9 Companion Formats
	{Name: "Web Markup & Components", IsCompanion: true, ProdPaths: []string{"web/index.html", "src/App.tsx", "src/Card.vue", "src/Page.svelte"}, ProdDomain: "frontend", Rationale: "Component tests use JS/TS/TSX test conventions"},
	{Name: "Web Stylesheets", IsCompanion: true, ProdPaths: []string{"styles/app.css", "styles/theme.scss"}, ProdDomain: "frontend", Rationale: "Declarative stylesheet files have no standalone unit test filename convention"},
	{Name: "GDScript", IsCompanion: true, ProdPaths: []string{"scenes/player.gd"}, ProdDomain: "game-dev", TestPaths: []string{"scenes/player_test.gd"}, TestDomain: "testing"},
	{Name: "Game Engine & Shaders", IsCompanion: true, ProdPaths: []string{"shaders/water.gdshader", "shaders/lit.glsl", "project.godot"}, ProdDomain: "game-dev", Rationale: "Shaders and engine project descriptors have no standalone unit test filename convention"},
	{Name: "Mobile Layout & Apple UI", IsCompanion: true, ProdPaths: []string{"ios/ViewController.m", "app/src/main/res/layout/main.xml", "ios/Main.storyboard"}, ProdDomain: "mobile", Rationale: "Layout XML and Interface Builder files are declarative UI resources"},
	{Name: "Desktop UI", IsCompanion: true, ProdPaths: []string{"ui/Main.qml", "ui/Window.xaml", "src-tauri/tauri.conf.json"}, ProdDomain: "desktop", Rationale: "Desktop UI descriptors have no standalone unit test filename convention"},
	{Name: "Notebooks", IsCompanion: true, ProdPaths: []string{"notebooks/train.ipynb"}, ProdDomain: "ai-ml", Rationale: "Jupyter notebooks are exploratory documents without a standalone unit test filename convention"},
	{Name: "Web & App Bundlers", IsCompanion: true, ProdPaths: []string{"vite.config.ts", "webpack.config.js", "tsconfig.json"}, ProdDomain: "frontend", Rationale: "Bundler configuration files are declarative build configs"},
	{Name: "Containers & Serverless", IsCompanion: true, ProdPaths: []string{"Dockerfile", "docker-compose.yml", "wrangler.toml", "serverless.yml"}, ProdDomain: "devops", Rationale: "Container and serverless manifests are declarative infrastructure descriptors"},
}

// Bool returns a pointer to v for optional boolean options fields.
func Bool(v bool) *bool {
	return &v
}

// String returns a pointer to v for optional string options fields.
func String(v string) *string {
	return &v
}

// InferredDomain represents a single domain inferred from changed file paths.
type InferredDomain struct {
	Domain string
	Query  string
	Files  []string
}

// InferDomainsOptions configures InferDomainsFromPaths.
// A nil IncludeCodeReview defaults to true.
type InferDomainsOptions struct {
	SecuritySensitive    bool
	SecurityFiles        []string
	PerformanceSensitive bool
	PerformanceFiles     []string
	SimplifySensitive    bool
	SimplifyFiles        []string
	VerifierSensitive    bool
	VerifierFiles        []string
	ReleaseSensitive     bool
	ReleaseFiles         []string
	IncludeCodeReview    *bool
	IncludeGitWorkflow   bool
	IncludeTriage        bool
	IncludeCoordinator   bool
	IncludeArchitect     bool
	ArchitectFiles       []string
	IncludeResearcher    bool
	ResearcherFiles      []string
	IncludeDebugger      bool
	DebuggerFiles        []string
	// AutoDetectSupporting enables deterministic multi-subsystem (architect+researcher)
	// and dependency-manifest (researcher) supporting-role detection.
	AutoDetectSupporting bool
}

// RoutingCache caches per-query MatchSkills rankings, resolved store directory
// paths/presence, and per-domain tailored store validation records across
// multiple MatchSkillsFromPaths calls (such as chunks in a baseline whole-repo
// sweep). Zero-value &RoutingCache{} is safe to use. Callers must not share a
// single RoutingCache concurrently across goroutines without synchronization.
type RoutingCache struct {
	queries   map[routingQueryCacheKey][]SkillMatch
	stores    map[routingStoreCacheKey]routingStoreCacheEntry
	storeDirs map[string]routingStoreDirEntry
}

type routingQueryCacheKey struct {
	query string
	limit int
}

type routingStoreCacheKey struct {
	storage string
	domain  string
}

type routingStoreCacheEntry struct {
	rec    *TailoredSkillValidationRecord
	exists bool
}

type routingStoreDirEntry struct {
	dir     string
	missing bool
	secErr  error
}

// NewRoutingCache creates an empty RoutingCache for multi-chunk routing reuse.
func NewRoutingCache() *RoutingCache {
	return &RoutingCache{
		queries:   make(map[routingQueryCacheKey][]SkillMatch),
		stores:    make(map[routingStoreCacheKey]routingStoreCacheEntry),
		storeDirs: make(map[string]routingStoreDirEntry),
	}
}

func (c *RoutingCache) ensureInit() {
	if c.queries == nil {
		c.queries = make(map[routingQueryCacheKey][]SkillMatch)
	}
	if c.stores == nil {
		c.stores = make(map[routingStoreCacheKey]routingStoreCacheEntry)
	}
	if c.storeDirs == nil {
		c.storeDirs = make(map[string]routingStoreDirEntry)
	}
}

// MatchFromPathsOptions configures MatchSkillsFromPaths.
// A nil IncludeCodeReview defaults to true; passing Limit <= 0 returns
// SkillsError("limit must be >= 1") matching validation semantics.
type MatchFromPathsOptions struct {
	SecuritySensitive    bool
	SecurityFiles        []string
	PerformanceSensitive bool
	PerformanceFiles     []string
	SimplifySensitive    bool
	SimplifyFiles        []string
	VerifierSensitive    bool
	VerifierFiles        []string
	ReleaseSensitive     bool
	ReleaseFiles         []string
	IncludeCodeReview    *bool
	IncludeGitWorkflow   bool
	IncludeTriage        bool
	IncludeCoordinator   bool
	IncludeArchitect     bool
	ArchitectFiles       []string
	IncludeResearcher    bool
	ResearcherFiles      []string
	IncludeDebugger      bool
	DebuggerFiles        []string
	AutoDetectSupporting bool
	// Coordinator escalation & harness-filtering inputs.
	CoordinatorSignals CoordinatorEscalationSignals
	Harnesses          []string
	Limit              int
	BaseRef            *string
	// Optional v1.1.0 tailored-specialist routing inputs.
	RepoRoot         string
	Config           *config.Config
	ContextPacket    *RepoContextPacket
	CacheDirOverride string
	Now              *time.Time
	HomeDir          string
	Env              map[string]string
	Platform         string
	Cache            *RoutingCache
}

// MatchFromDiffOptions configures MatchSkillsFromDiff.
// A nil IncludeWorkingTree defaults to true.
// Limit defaults to DefaultDiffMatchLimit (3) if Limit == nil; if non-nil and
// *Limit < 1 it returns SkillsError("limit must be >= 1").
type MatchFromDiffOptions struct {
	BaseRef              *string
	Harnesses            []string
	HomeDir              string
	Limit                *int
	IncludeWorkingTree   *bool
	Env                  map[string]string
	Platform             string
	CacheDirOverride     string
	Now                  *time.Time
	PrevSHA              string
	OpenFindings         int
	Round                int
	SameSpotConflict     bool
	KeptSecurityFindings bool
	IsPlanning           bool
	Config               *config.Config
	IsBaseline           bool
	ForceVerifierAudit   bool
	ForceReleaseAudit    bool
}

// Int returns a pointer to v for optional integer options fields.
func Int(v int) *int {
	return &v
}

func primaryDomainForPath(norm, lowerNorm string, dirPartsLower []string, name, lowerName, suffix string) string {
	// 1. Tests (canonical 27-language path-only check + companion test patterns + generic heuristics)
	if testparsers.MatchesTestPath(norm) ||
		testparsers.UnsupportedTestFileRe.MatchString(name) ||
		strings.HasPrefix(lowerNorm, "tests/") ||
		strings.HasPrefix(lowerNorm, "test/") ||
		strings.HasPrefix(lowerName, "test_") ||
		strings.Contains(lowerName, "_test.") ||
		strings.Contains(lowerName, ".spec.") ||
		strings.Contains(lowerName, ".test.") {
		return "testing"
	}

	// 2. CI/CD / DevOps / IaC / Policy / Helm / Release scripts
	if strings.HasPrefix(lowerNorm, ".github/workflows/") ||
		strings.HasPrefix(lowerNorm, ".github/actions/") ||
		strings.HasPrefix(lowerNorm, "scripts/") ||
		strings.HasPrefix(lowerName, "dockerfile") ||
		strings.HasPrefix(lowerName, "docker-compose") ||
		languageExtDomain[suffix] == "devops" ||
		devopsExactNames[lowerName] ||
		strings.HasPrefix(lowerName, "makefile.") ||
		((strings.HasPrefix(lowerNorm, "charts/") ||
			strings.HasPrefix(lowerNorm, "templates/") ||
			slices.Contains(dirPartsLower, "charts") ||
			slices.Contains(dirPartsLower, "templates")) &&
			(suffix == ".yaml" || suffix == ".yml")) {
		return "devops"
	}

	// 3. Skills / Prompts
	if strings.HasPrefix(lowerNorm, "skills/") || strings.HasPrefix(lowerNorm, "prompts/") {
		return "prompt-engineering"
	}

	// 4. Database / SQL
	if languageExtDomain[suffix] == "database" ||
		strings.HasPrefix(lowerNorm, "migrations/") ||
		slices.Contains(dirPartsLower, "migrations") ||
		lowerName == "schema.prisma" {
		return "database"
	}

	// 5. Mobile
	isAndroidLayoutXML := false
	if suffix == ".xml" && slices.Contains(dirPartsLower, "res") {
		for _, p := range dirPartsLower {
			if p == "layout" || strings.HasPrefix(p, "layout-") {
				isAndroidLayoutXML = true
				break
			}
		}
	}
	if languageExtDomain[suffix] == "mobile" ||
		companionExtDomain[suffix] == "mobile" ||
		strings.HasPrefix(lowerNorm, "ios/") ||
		strings.HasPrefix(lowerNorm, "android/") ||
		isAndroidLayoutXML {
		return "mobile"
	}

	// 6. Game Dev
	if companionExtDomain[suffix] == "game-dev" || gamedevExtraExts[suffix] || lowerName == "project.godot" {
		return "game-dev"
	}

	// 7. Desktop UI (from perfspecs Companion: Desktop UI)
	if companionExtDomain[suffix] == "desktop" || lowerName == "tauri.conf.json" {
		return "desktop"
	}

	// 8. Frontend / UI / Web Bundlers (from perfspecs Companions)
	if companionExtDomain[suffix] == "frontend" ||
		slices.Contains(perfspecs.CompanionFormatNamesForPath(norm), "Web & App Bundlers") {
		return "frontend"
	}

	// 9. Documentation / Markdown
	if strings.HasPrefix(lowerNorm, "docs/") || docExts[suffix] {
		return "documentation"
	}

	// 10. Companion Notebooks -> ai-ml
	if dom, ok := companionExtDomain[suffix]; ok && dom != "" {
		return dom
	}

	// 11. Primary Language Registry (systems-cli, ai-ml, backend, etc.)
	if dom, ok := languageExtDomain[suffix]; ok && dom != "" {
		return dom
	}

	return ""
}

func hasAnyDirSegment(dirPartsLower []string, target map[string]bool) bool {
	for _, seg := range dirPartsLower {
		if target[seg] {
			return true
		}
	}
	return false
}

// classifyPathDomains maps relPath to one or more canonical stack/craft domains:
// a primary domain derived directly from perfspecs' canonical 36-entry registry
// plus additive cross-cutting signals (`ai-ml`, `api-design`, `data-engineering`,
// `accessibility`, `observability`, `desktop`). Never emits any DomainKindSDLC domain.
func classifyPathDomains(relPath string) []string {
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
	dirPartsLower := partsLower[:len(partsLower)-1]
	name := parts[len(parts)-1]
	lowerName := partsLower[len(partsLower)-1]
	lowerNorm := strings.ToLower(norm)
	suffix := strings.ToLower(perfspecs.PosixSuffix(name))

	primary := primaryDomainForPath(norm, lowerNorm, dirPartsLower, name, lowerName, suffix)
	if primary == "testing" {
		return []string{"testing"}
	}

	var domains []string
	addDom := func(d string) {
		if d != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	addDom(primary)

	isPureDoc := primary == "documentation"

	// Additive cross-cutting stack signals (strictly technical stack domains; never SDLC).
	// 1. ai-ml
	if !isPureDoc && (hasAnyDirSegment(dirPartsLower, aiMLDirSegments) ||
		strings.HasPrefix(lowerName, "train_") || strings.Contains(lowerName, "_train.") ||
		strings.HasPrefix(lowerName, "eval_") || strings.Contains(lowerName, "_eval.") ||
		strings.HasPrefix(lowerName, "inference.") || strings.HasPrefix(lowerName, "embeddings.")) {
		addDom("ai-ml")
	}

	// 2. api-design
	isOpenAPISwagger := (strings.HasPrefix(lowerName, "openapi") || strings.HasPrefix(lowerName, "swagger")) &&
		(suffix == ".yml" || suffix == ".yaml" || suffix == ".json")
	isMCPSchema := suffix == ".json" && (slices.Contains(dirPartsLower, "mcp") || slices.Contains(dirPartsLower, "schemas")) && strings.Contains(lowerName, "schema")
	if apiDesignExts[suffix] || isOpenAPISwagger || isMCPSchema || (!isPureDoc && hasAnyDirSegment(dirPartsLower, apiDesignDirSegments)) {
		addDom("api-design")
	}

	// 3. data-engineering
	if dataEngExts[suffix] ||
		lowerName == "dbt_project.yml" ||
		lowerName == "airflow.cfg" ||
		lowerName == "flink-conf.yaml" ||
		(strings.HasPrefix(lowerName, "kafka") && (suffix == ".yml" || suffix == ".yaml" || suffix == ".properties")) ||
		(!isPureDoc && hasAnyDirSegment(dirPartsLower, dataEngDirSegments)) {
		addDom("data-engineering")
	}

	// 4. accessibility
	if lowerName == "accessibility.md" ||
		strings.HasPrefix(lowerName, "a11y.") ||
		strings.Contains(lowerName, "a11y") ||
		strings.Contains(lowerName, "accessibility") ||
		(!isPureDoc && strings.Contains(lowerName, "aria") && (primary == "frontend" || primary == "desktop" || primary == "mobile")) ||
		hasAnyDirSegment(dirPartsLower, a11yDirSegments) {
		addDom("accessibility")
	}

	// 5. observability
	if strings.HasPrefix(lowerName, "otel") ||
		((strings.HasPrefix(lowerName, "prometheus") || strings.HasPrefix(lowerName, "grafana") || strings.HasPrefix(lowerName, "alertmanager") || strings.HasPrefix(lowerName, "datadog")) &&
			(suffix == ".yml" || suffix == ".yaml" || suffix == ".json")) ||
		(!isPureDoc && hasAnyDirSegment(dirPartsLower, observabilityDirSegments)) {
		addDom("observability")
	}

	// 6. desktop (Electron main/preload alongside JS/TS)
	if !isPureDoc && (slices.Contains(dirPartsLower, "electron") ||
		lowerName == "preload.js" || lowerName == "preload.ts" || lowerName == "preload.mjs" || lowerName == "preload.cjs" ||
		strings.HasPrefix(lowerName, "electron-main.") || strings.HasPrefix(lowerName, "electron-builder.")) {
		addDom("desktop")
	}

	return domains
}

func isDependencyManifestPath(relPath string) bool {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return false
	}
	parts := posixParts(strings.ToLower(norm))
	if len(parts) == 0 {
		return false
	}
	lowerName := parts[len(parts)-1]
	if dependencyFilenames[lowerName] {
		return true
	}
	suffix := strings.ToLower(perfspecs.PosixSuffix(lowerName))
	return suffix == ".csproj" || suffix == ".vbproj" || suffix == ".rockspec" || suffix == ".psd1"
}

// IsArchitectHubPath reports whether relPath matches an architectural hub file
// (core schemas, types, config, interfaces, API specs, or routers).
func IsArchitectHubPath(relPath string) bool {
	return isArchitectHubPath(relPath)
}

func isArchitectHubPath(relPath string) bool {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return false
	}
	parts := posixParts(strings.ToLower(norm))
	if len(parts) == 0 {
		return false
	}
	lowerName := parts[len(parts)-1]
	if architectHubNames[lowerName] {
		return true
	}
	suffix := strings.ToLower(perfspecs.PosixSuffix(lowerName))
	if suffix != "" {
		stem := strings.TrimSuffix(lowerName, suffix)
		if architectHubStems[stem] && languageExtDomain[suffix] != "" {
			return true
		}
	}
	if apiDesignExts[suffix] {
		return true
	}
	return strings.HasPrefix(lowerName, "router.") || strings.HasPrefix(lowerName, "routes.") ||
		strings.HasPrefix(lowerName, "openapi") || strings.HasPrefix(lowerName, "swagger")
}

func dedupeNonEmptyStrings(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, raw := range items {
		if raw != "" && !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	return out
}

func uniqueTriggerPaths[T any](triggers []T, getPath func(T) string, skipSynthetic bool) []string {
	out := make([]string, 0, len(triggers))
	seen := make(map[string]bool, len(triggers))
	for _, t := range triggers {
		p := getPath(t)
		if skipSynthetic && (p == "" || strings.HasPrefix(p, "(")) {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

var canonicalContainerRoots = map[string]bool{
	"internal": true,
	"pkg":      true,
	"cmd":      true,
	"src":      true,
	"lib":      true,
	"packages": true,
	"crates":   true,
	"apps":     true,
	"services": true,
	"modules":  true,
}

func topLevelPackageSubtree(relPath string) string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return ""
	}
	parts := posixParts(strings.ToLower(norm))
	if len(parts) < 3 {
		return ""
	}
	if canonicalContainerRoots[parts[0]] {
		return parts[0] + "/" + parts[1]
	}
	return ""
}

// InferDomainsFromPaths deterministically maps changed file paths to inferred
// specialist domains, routing queries, and scoped file lists. All 8
// DomainKindSDLC domains are NEVER auto-routed from code diffs.
func InferDomainsFromPaths(paths []string, opts InferDomainsOptions) []InferredDomain {
	uniquePaths := dedupeNonEmptyStrings(paths)

	buckets := make(map[string][]string)
	distinctStackDomains := make(map[string]bool)
	distinctSubtrees := make(map[string]bool)
	var hubFiles []string
	var depFiles []string

	for _, relPath := range uniquePaths {
		for _, dom := range classifyPathDomains(relPath) {
			if IsSDLCOnlyDomain(dom) {
				continue
			}
			buckets[dom] = append(buckets[dom], relPath)
			bp := BlueprintForDomain(dom)
			if bp.Kind == DomainKindStack && dom != "testing" {
				distinctStackDomains[dom] = true
			}
		}
		if subtree := topLevelPackageSubtree(relPath); subtree != "" {
			distinctSubtrees[subtree] = true
		}
		if isArchitectHubPath(relPath) {
			hubFiles = append(hubFiles, relPath)
		}
		if isDependencyManifestPath(relPath) {
			depFiles = append(depFiles, relPath)
		}
	}

	inferred := make([]InferredDomain, 0, len(buckets)+10)
	seenDomain := make(map[string]bool, len(buckets)+10)
	addInferred := func(domain string, files []string) {
		if domain == "" || seenDomain[domain] || IsSDLCOnlyDomain(domain) {
			return
		}
		seenDomain[domain] = true
		inferred = append(inferred, InferredDomain{
			Domain: domain,
			Query:  DomainQuery(domain),
			Files:  files,
		})
	}

	if opts.IncludeCoordinator && len(uniquePaths) > 0 {
		addInferred("coordinator", slices.Clone(uniquePaths))
	}

	for _, spec := range domainQueries {
		if matchedFiles := buckets[spec.domain]; len(matchedFiles) > 0 {
			addInferred(spec.domain, matchedFiles)
		}
	}

	includeCodeReview := opts.IncludeCodeReview == nil || *opts.IncludeCodeReview
	if includeCodeReview && len(uniquePaths) > 0 {
		addInferred("code-review", slices.Clone(uniquePaths))
	}

	if opts.SecuritySensitive {
		secScope := dedupeNonEmptyStrings(opts.SecurityFiles)
		if len(secScope) == 0 {
			secScope = slices.Clone(uniquePaths)
		}
		addInferred("security-audit", secScope)
	}

	if opts.PerformanceSensitive {
		perfScope := dedupeNonEmptyStrings(opts.PerformanceFiles)
		if len(perfScope) == 0 {
			perfScope = slices.Clone(uniquePaths)
		}
		addInferred("performance-audit", perfScope)
	}

	if opts.SimplifySensitive {
		simplifyScope := dedupeNonEmptyStrings(opts.SimplifyFiles)
		if len(simplifyScope) == 0 {
			simplifyScope = slices.Clone(uniquePaths)
		}
		addInferred("refactoring", simplifyScope)
	}

	if opts.VerifierSensitive {
		verScope := dedupeNonEmptyStrings(opts.VerifierFiles)
		if len(verScope) == 0 {
			verScope = slices.Clone(uniquePaths)
		}
		addInferred("verifier", verScope)
	}

	if opts.ReleaseSensitive {
		relScope := dedupeNonEmptyStrings(opts.ReleaseFiles)
		if len(relScope) == 0 {
			relScope = slices.Clone(uniquePaths)
		}
		addInferred("release-manager", relScope)
	}

	autoMultiSubsystem := opts.AutoDetectSupporting && (len(distinctStackDomains) >= 2 || len(hubFiles) > 0 || len(distinctSubtrees) >= 3)
	if opts.IncludeArchitect || autoMultiSubsystem {
		archScope := dedupeNonEmptyStrings(opts.ArchitectFiles)
		if len(archScope) == 0 {
			if len(hubFiles) > 0 {
				archScope = slices.Clone(hubFiles)
			} else {
				archScope = slices.Clone(uniquePaths)
			}
		}
		if len(archScope) > 0 {
			addInferred("architect", archScope)
		}
	}

	autoResearcher := opts.AutoDetectSupporting && (autoMultiSubsystem || len(depFiles) > 0)
	if opts.IncludeResearcher || autoResearcher {
		resScope := dedupeNonEmptyStrings(opts.ResearcherFiles)
		if len(resScope) == 0 {
			if len(depFiles) > 0 && !autoMultiSubsystem {
				resScope = slices.Clone(depFiles)
			} else {
				resScope = slices.Clone(uniquePaths)
			}
		}
		if len(resScope) > 0 {
			addInferred("researcher", resScope)
		}
	}

	if opts.IncludeDebugger {
		dbgScope := dedupeNonEmptyStrings(opts.DebuggerFiles)
		if len(dbgScope) == 0 {
			dbgScope = slices.Clone(uniquePaths)
		}
		if len(dbgScope) > 0 {
			addInferred("debugger", dbgScope)
		}
	}

	if opts.IncludeGitWorkflow && len(uniquePaths) > 0 {
		addInferred("git-workflow", slices.Clone(uniquePaths))
	}

	if opts.IncludeTriage && len(uniquePaths) > 0 {
		addInferred("triage", slices.Clone(uniquePaths))
	}

	return inferred
}

func bindingFromValidationRecord(rec *TailoredSkillValidationRecord) *TailoredSkillBinding {
	if rec == nil {
		return nil
	}
	name := rec.Meta.Name
	if name == "" {
		name = "stewardkit-tailored-" + rec.Domain
	}
	return &TailoredSkillBinding{
		Name:                 name,
		Domain:               rec.Domain,
		Path:                 rec.Path,
		Storage:              string(rec.Storage),
		Freshness:            string(rec.Freshness),
		RecommendedModelTier: rec.Meta.RecommendedModelTier,
		RecommendedEffort:    rec.Meta.RecommendedEffort,
		StewardKitVersion:    rec.Meta.StewardKitVersion,
		StackManifestHash:    rec.Meta.StackManifestHash,
		RulesHash:            rec.Meta.RulesHash,
		GeneratedAt:          rec.Meta.GeneratedAt,
	}
}

func extractValidationErrorMessages(issues []ValidationIssue) []string {
	if len(issues) == 0 {
		return nil
	}
	limit := len(issues)
	if limit > 5 {
		limit = 5
	}
	out := make([]string, 0, limit)
	for _, iss := range issues[:limit] {
		msg := sanitizeFact(iss.Message)
		if iss.Code != "" {
			msg = fmt.Sprintf("[%s] %s", iss.Code, msg)
		}
		out = append(out, msg)
	}
	return out
}

// ShellQuotePOSIXArg returns a POSIX-shell-safe argument string: bare if every
// byte is in [A-Za-z0-9._/@:+-], otherwise single-quoted with embedded single
// quotes escaped as '\” after stripping control characters.
func ShellQuotePOSIXArg(s string) string {
	clean := SanitizeTerminalText(s)
	if clean == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(clean); i++ {
		b := clean[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '/' || b == '@' || b == ':' || b == '+' || b == '-') {
			safe = false
			break
		}
	}
	if safe {
		return clean
	}
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

func buildTailorBriefCommand(domain string, storage TailoredStorageKind, baseRef *string) string {
	cmd := "stewardkit skills tailor-brief --domain " + domain
	if storage == TailoredStorageRepo {
		cmd += " --storage repo"
	}
	if baseRef != nil {
		trimmed := strings.TrimSpace(*baseRef)
		if trimmed != "" && gitutil.ValidateGitRef(trimmed) == nil {
			cmd += " --base " + ShellQuotePOSIXArg(trimmed)
		}
	}
	return cmd
}

// MatchSkillsFromPaths routes inferred domains through StewardKit v1.1.0's
// 4-tier specialist precedence:
//  1. Validated fresh repo-stored team specialist (Project Mode only)
//  2. Strong user-installed global specialist (score >= min_match_score)
//  3. Validated fresh external per-repo cache specialist
//  4. On-demand tailoring / unmatched fallback (per specialists.tailor_missing)
//
// Safe for concurrent calls sharing an immutable *SkillsInventory and *RepoContextPacket.
func MatchSkillsFromPaths(
	paths []string,
	inventory *SkillsInventory,
	opts MatchFromPathsOptions,
) (DiffSkillRouting, error) {
	inferred := InferDomainsFromPaths(paths, InferDomainsOptions{
		SecuritySensitive:    opts.SecuritySensitive,
		SecurityFiles:        opts.SecurityFiles,
		PerformanceSensitive: opts.PerformanceSensitive,
		PerformanceFiles:     opts.PerformanceFiles,
		SimplifySensitive:    opts.SimplifySensitive,
		SimplifyFiles:        opts.SimplifyFiles,
		VerifierSensitive:    opts.VerifierSensitive,
		VerifierFiles:        opts.VerifierFiles,
		ReleaseSensitive:     opts.ReleaseSensitive,
		ReleaseFiles:         opts.ReleaseFiles,
		IncludeCodeReview:    opts.IncludeCodeReview,
		IncludeGitWorkflow:   opts.IncludeGitWorkflow,
		IncludeTriage:        opts.IncludeTriage,
		IncludeCoordinator:   opts.IncludeCoordinator,
		IncludeArchitect:     opts.IncludeArchitect,
		ArchitectFiles:       opts.ArchitectFiles,
		IncludeResearcher:    opts.IncludeResearcher,
		ResearcherFiles:      opts.ResearcherFiles,
		IncludeDebugger:      opts.IncludeDebugger,
		DebuggerFiles:        opts.DebuggerFiles,
		AutoDetectSupporting: opts.AutoDetectSupporting,
	})
	return MatchSkillsForDomains(inferred, inventory, opts)
}

// MatchSimplifySkills routes `refactoring` (and optionally `coordinator` / `triage`
// via opts.IncludeCoordinator / opts.IncludeTriage) through StewardKit's full 4-tier
// specialist precedence (`repo` > `installed` > `cache` > `tailor_required`), honoring
// orchestration_mode, tailor_missing, invalid_repo_skill, and require_specialist_skills.
func MatchSimplifySkills(
	paths []string,
	inventory *SkillsInventory,
	opts MatchFromPathsOptions,
) (DiffSkillRouting, error) {
	domains := BuildSimplifyDomainsWithCoordinator(paths, opts.IncludeTriage, opts.IncludeCoordinator)
	return MatchSkillsForDomains(domains, inventory, opts)
}

type domainRoutingPolicy struct {
	requireSkills    bool
	catalog          string
	mode             string
	repoMode         string
	specCfg          config.SpecialistsConfig
	tailorMissing    string
	effectiveStorage string
	minMatchScore    float64
	effectiveCfg     *config.Config
	nowFn            func() time.Time
}

func resolveDomainRoutingPolicy(inventory *SkillsInventory, opts MatchFromPathsOptions) domainRoutingPolicy {
	p := domainRoutingPolicy{
		catalog: config.DefaultSpecialistCatalog,
		mode:    "auto",
		specCfg: config.DefaultSpecialistsConfig(),
	}

	if inventory != nil {
		p.requireSkills = inventory.RequireSpecialistSkills
		p.catalog = inventory.RecommendedSpecialistCatalog
		if inventory.OrchestrationMode != "" {
			p.mode = inventory.OrchestrationMode
		}
		if inventory.HasSpecialistsConfig {
			if inventory.TailorMissing != "" {
				p.specCfg.TailorMissing = inventory.TailorMissing
			}
			if inventory.RepoMode == config.ModeProject && inventory.Storage != "" {
				p.specCfg.Storage = inventory.Storage
			} else {
				p.specCfg.Storage = config.DefaultSpecialistsStorage
			}
			if inventory.RepoDir != "" {
				p.specCfg.RepoDir = inventory.RepoDir
			}
			p.specCfg.MinMatchScore = inventory.MinMatchScore
			p.specCfg.TTLDays = inventory.TTLDays
			p.specCfg.InstalledStaleDays = inventory.InstalledStaleDays
			p.repoMode = inventory.RepoMode
		} else {
			if inventory.TailorMissing != "" {
				p.specCfg.TailorMissing = inventory.TailorMissing
			}
			if inventory.RepoMode != "" {
				p.repoMode = inventory.RepoMode
			}
			if p.repoMode == config.ModeProject && inventory.Storage != "" {
				p.specCfg.Storage = inventory.Storage
			}
			if inventory.RepoDir != "" {
				p.specCfg.RepoDir = inventory.RepoDir
			}
		}
	}

	if opts.Config != nil {
		p.requireSkills = opts.Config.RequireSpecialistSkills
		p.catalog = opts.Config.RecommendedSpecialistCatalog
		if opts.Config.OrchestrationMode != "" {
			p.mode = opts.Config.OrchestrationMode
		}
		p.repoMode = opts.Config.Mode
		p.specCfg = opts.Config.Specialists
		if p.specCfg.TailorMissing == "" {
			p.specCfg.TailorMissing = config.DefaultSpecialistsTailorMissing
		}
		if p.repoMode != config.ModeProject || p.specCfg.Storage == "" {
			p.specCfg.Storage = config.DefaultSpecialistsStorage
		}
		if p.specCfg.RepoDir == "" {
			p.specCfg.RepoDir = config.DefaultSpecialistsRepoDir
		}
	}

	p.tailorMissing = p.specCfg.TailorMissing
	p.effectiveStorage = p.specCfg.Storage
	if p.repoMode != config.ModeProject {
		p.effectiveStorage = config.DefaultSpecialistsStorage
	}
	p.minMatchScore = p.specCfg.MinMatchScore

	if opts.Now != nil {
		fixed := *opts.Now
		p.nowFn = func() time.Time { return fixed }
	}

	p.effectiveCfg = opts.Config
	if p.effectiveCfg == nil && strings.TrimSpace(opts.RepoRoot) != "" {
		cfgCopy, _ := config.DefaultConfigForProfile("standard")
		if p.repoMode != "" {
			cfgCopy.Mode = p.repoMode
		} else {
			cfgCopy.Mode = config.ModeGlobal
		}
		cfgCopy.Specialists = p.specCfg
		p.effectiveCfg = cfgCopy
	}
	return p
}

type domainRoutingSession struct {
	inventory       *SkillsInventory
	opts            MatchFromPathsOptions
	policy          domainRoutingPolicy
	pkt             *RepoContextPacket
	hasRepoRoot     bool
	checkRepoTier   bool
	checkCacheTier  bool
	repoStoreOpts   TailorStoreOptions
	cacheStoreOpts  TailorStoreOptions
	activeStoreOpts TailorStoreOptions
	localStoreDirs  map[string]routingStoreDirEntry
	openRoots       map[string]*os.Root
	queryCache      map[string][]SkillMatch
}

func newDomainRoutingSession(
	inventory *SkillsInventory,
	opts MatchFromPathsOptions,
	policy domainRoutingPolicy,
	pkt *RepoContextPacket,
	inferredCount int,
) *domainRoutingSession {
	hasRepoRoot := strings.TrimSpace(opts.RepoRoot) != ""
	makeStoreOpts := func(storage TailoredStorageKind) TailorStoreOptions {
		return TailorStoreOptions{
			RepoRoot:         opts.RepoRoot,
			Config:           policy.effectiveCfg,
			CacheDirOverride: opts.CacheDirOverride,
			StorageOverride:  string(storage),
			HomeDir:          opts.HomeDir,
			Env:              opts.Env,
			Platform:         opts.Platform,
			Now:              policy.nowFn,
		}
	}
	repoStoreOpts := makeStoreOpts(TailoredStorageRepo)
	cacheStoreOpts := makeStoreOpts(TailoredStorageCache)
	activeStoreOpts := cacheStoreOpts
	if policy.effectiveStorage == string(TailoredStorageRepo) && policy.repoMode == config.ModeProject {
		activeStoreOpts = repoStoreOpts
	}

	var queryCache map[string][]SkillMatch
	if opts.Cache != nil {
		opts.Cache.ensureInit()
	} else {
		queryCache = make(map[string][]SkillMatch, inferredCount)
	}

	return &domainRoutingSession{
		inventory:       inventory,
		opts:            opts,
		policy:          policy,
		pkt:             pkt,
		hasRepoRoot:     hasRepoRoot,
		checkRepoTier:   hasRepoRoot && policy.repoMode == config.ModeProject,
		checkCacheTier:  hasRepoRoot,
		repoStoreOpts:   repoStoreOpts,
		cacheStoreOpts:  cacheStoreOpts,
		activeStoreOpts: activeStoreOpts,
		localStoreDirs:  make(map[string]routingStoreDirEntry, 2),
		openRoots:       make(map[string]*os.Root, 2),
		queryCache:      queryCache,
	}
}

func (s *domainRoutingSession) close() {
	for _, rh := range s.openRoots {
		if rh != nil {
			_ = rh.Close()
		}
	}
}

func (s *domainRoutingSession) cacheStoreDir(storageKey string, entry routingStoreDirEntry) {
	s.localStoreDirs[storageKey] = entry
	if s.opts.Cache != nil {
		s.opts.Cache.storeDirs[storageKey] = entry
	}
}

func (s *domainRoutingSession) getStoreDirInfo(storeOpts TailorStoreOptions, storageKey string) (routingStoreDirEntry, error) {
	if !s.hasRepoRoot {
		return routingStoreDirEntry{missing: true}, nil
	}
	if s.opts.Cache != nil {
		if cached, ok := s.opts.Cache.storeDirs[storageKey]; ok {
			return cached, nil
		}
	}
	if cached, ok := s.localStoreDirs[storageKey]; ok {
		return cached, nil
	}
	dir, _, derr := ResolveTailoredStoreDir(storeOpts)
	if derr != nil {
		if isStoreContainmentOrSymlinkErr(derr) {
			entry := routingStoreDirEntry{secErr: derr}
			s.cacheStoreDir(storageKey, entry)
			return entry, nil
		}
		return routingStoreDirEntry{}, derr
	}
	entry := routingStoreDirEntry{dir: dir}
	s.cacheStoreDir(storageKey, entry)
	return entry, nil
}

func (s *domainRoutingSession) getOpenStoreRoot(storeOpts TailorStoreOptions, storageKey string) (*os.Root, routingStoreDirEntry, error) {
	entry, err := s.getStoreDirInfo(storeOpts, storageKey)
	if err != nil || entry.secErr != nil || entry.missing {
		return nil, entry, err
	}
	if rh, ok := s.openRoots[storageKey]; ok {
		return rh, entry, nil
	}
	rh, dir, _, oerr := openVerifiedActiveStoreRoot(storeOpts)
	if oerr != nil {
		if errors.Is(oerr, os.ErrNotExist) {
			entry.missing = true
			s.cacheStoreDir(storageKey, entry)
			return nil, entry, nil
		}
		if isStoreContainmentOrSymlinkErr(oerr) {
			entry.secErr = oerr
			s.cacheStoreDir(storageKey, entry)
			return nil, entry, nil
		}
		return nil, entry, oerr
	}
	entry.dir = dir
	s.cacheStoreDir(storageKey, entry)
	s.openRoots[storageKey] = rh
	return rh, entry, nil
}

func (s *domainRoutingSession) resolveTargetPath(storeOpts TailorStoreOptions, storageKey, domain string) string {
	if !s.hasRepoRoot {
		return ""
	}
	slug, serr := ValidateDomainSlug(domain)
	if serr != nil {
		return ""
	}
	entry, derr := s.getStoreDirInfo(storeOpts, storageKey)
	if derr != nil || entry.secErr != nil || entry.dir == "" {
		return ""
	}
	return filepath.Join(entry.dir, slug, "SKILL.md")
}

func (s *domainRoutingSession) lookupStoreDomain(storeOpts TailorStoreOptions, storageKey, domain string) (*TailoredSkillValidationRecord, bool, error) {
	if s.opts.Cache != nil {
		key := routingStoreCacheKey{storage: storageKey, domain: domain}
		if cached, ok := s.opts.Cache.stores[key]; ok {
			return cached.rec, cached.exists, nil
		}
	}
	slug, serr := ValidateDomainSlug(domain)
	if serr != nil {
		return nil, false, serr
	}
	rh, entry, err := s.getOpenStoreRoot(storeOpts, storageKey)
	if err != nil {
		return nil, false, err
	}
	var (
		rec    *TailoredSkillValidationRecord
		exists bool
	)
	switch {
	case entry.secErr != nil:
		rec = makeInvalidValidationRecord(slug, "", TailoredStorageKind(storageKey), "store_security_violation", entry.secErr.Error())
		exists = true
	case entry.missing || rh == nil:
		rec, exists = nil, false
	default:
		rec, exists = validateTailoredSkillInOpenRoot(context.Background(), rh, entry.dir, slug, TailoredStorageKind(storageKey), storeOpts, s.pkt)
	}
	if s.opts.Cache != nil {
		s.opts.Cache.stores[routingStoreCacheKey{storage: storageKey, domain: domain}] = routingStoreCacheEntry{rec: rec, exists: exists}
	}
	return rec, exists, nil
}

func (s *domainRoutingSession) lookupQuery(query string) ([]SkillMatch, error) {
	if s.opts.Cache != nil {
		key := routingQueryCacheKey{query: query, limit: s.opts.Limit}
		if cached, ok := s.opts.Cache.queries[key]; ok {
			return cached, nil
		}
		ranked, err := MatchSkills(query, s.inventory, s.opts.Limit)
		if err != nil {
			return nil, err
		}
		s.opts.Cache.queries[key] = ranked
		return ranked, nil
	}
	if ranked, ok := s.queryCache[query]; ok {
		return ranked, nil
	}
	ranked, err := MatchSkills(query, s.inventory, s.opts.Limit)
	if err != nil {
		return nil, err
	}
	s.queryCache[query] = ranked
	return ranked, nil
}

type domainRouteOutcome struct {
	match            DomainSkillMatch
	unmatched        bool
	tailorRequired   *TailorRequiredDomain
	invalidRepoSkill bool
}

type unmatchedDomainSpec struct {
	reason           string
	storeOpts        TailorStoreOptions
	storage          string
	existingPath     string
	weakName         string
	weakScore        float64
	matches          []SkillMatch
	valErrs          []string
	invalidRepoSkill bool
}

func matchedTailoredDomain(dom InferredDomain, storage TailoredStorageKind, rec *TailoredSkillValidationRecord) DomainSkillMatch {
	return DomainSkillMatch{
		Domain:        dom.Domain,
		Query:         dom.Query,
		Files:         nonNilStrings(dom.Files),
		Matched:       true,
		Matches:       []SkillMatch{},
		Source:        string(storage),
		TailoredSkill: bindingFromValidationRecord(rec),
	}
}

func (s *domainRoutingSession) buildUnmatchedOutcome(dom InferredDomain, spec unmatchedDomainSpec) domainRouteOutcome {
	outcome := domainRouteOutcome{
		unmatched:        true,
		invalidRepoSkill: spec.invalidRepoSkill,
	}
	src := "unmatched"
	tailorReason := ""
	if s.policy.tailorMissing != "off" {
		src = "tailor_required"
		tailorReason = spec.reason
		outcome.tailorRequired = &TailorRequiredDomain{
			Domain:           dom.Domain,
			Reason:           spec.reason,
			Storage:          spec.storage,
			TargetPath:       s.resolveTargetPath(spec.storeOpts, spec.storage, dom.Domain),
			ExistingPath:     spec.existingPath,
			WeakMatchName:    spec.weakName,
			WeakMatchScore:   spec.weakScore,
			BriefCommand:     buildTailorBriefCommand(dom.Domain, TailoredStorageKind(spec.storage), s.opts.BaseRef),
			ValidationErrors: spec.valErrs,
		}
	} else if spec.reason != "unmatched" {
		tailorReason = spec.reason
	}
	outcome.match = DomainSkillMatch{
		Domain:       dom.Domain,
		Query:        dom.Query,
		Files:        nonNilStrings(dom.Files),
		Matched:      false,
		Matches:      spec.matches,
		Source:       src,
		TailorReason: tailorReason,
	}
	return outcome
}

// resolveRepoTier evaluates Tier 1: repo-stored team specialist (Project Mode only).
func (s *domainRoutingSession) resolveRepoTier(dom InferredDomain) (outcome domainRouteOutcome, resolved bool, staleReason, stalePath string, err error) {
	if !s.checkRepoTier {
		return domainRouteOutcome{}, false, "", "", nil
	}
	rec, exists, verr := s.lookupStoreDomain(s.repoStoreOpts, string(TailoredStorageRepo), dom.Domain)
	if verr != nil {
		return domainRouteOutcome{}, false, "", "", verr
	}
	if !exists || rec == nil {
		return domainRouteOutcome{}, false, "", "", nil
	}
	if rec.Valid && rec.Freshness == FreshnessFresh {
		return domainRouteOutcome{
			match: matchedTailoredDomain(dom, TailoredStorageRepo, rec),
		}, true, "", "", nil
	}
	if !rec.Valid {
		// Fail closed: never bind or silently fall back past an invalid/poisoned repo skill.
		return s.buildUnmatchedOutcome(dom, unmatchedDomainSpec{
			reason:           "invalid_repo_skill",
			storeOpts:        s.repoStoreOpts,
			storage:          string(TailoredStorageRepo),
			existingPath:     rec.Path,
			matches:          []SkillMatch{},
			valErrs:          extractValidationErrorMessages(rec.Errors),
			invalidRepoSkill: true,
		}), true, "", "", nil
	}
	// Structurally valid but stale repo skill.
	staleReason = string(rec.Freshness)
	stalePath = rec.Path
	if s.policy.effectiveStorage == string(TailoredStorageRepo) {
		return s.buildUnmatchedOutcome(dom, unmatchedDomainSpec{
			reason:       staleReason,
			storeOpts:    s.repoStoreOpts,
			storage:      string(TailoredStorageRepo),
			existingPath: rec.Path,
			matches:      []SkillMatch{},
		}), true, staleReason, stalePath, nil
	}
	return domainRouteOutcome{}, false, staleReason, stalePath, nil
}

// resolveCacheTier evaluates Tier 3: validated fresh external per-repo cache specialist.
func (s *domainRoutingSession) resolveCacheTier(dom InferredDomain) (outcome domainRouteOutcome, resolved bool, cacheReason, cachePath string, cacheValErrs []string, err error) {
	if !s.checkCacheTier {
		return domainRouteOutcome{}, false, "", "", nil, nil
	}
	rec, exists, cerr := s.lookupStoreDomain(s.cacheStoreOpts, string(TailoredStorageCache), dom.Domain)
	if cerr != nil {
		return domainRouteOutcome{}, false, "", "", nil, cerr
	}
	if !exists || rec == nil {
		return domainRouteOutcome{}, false, "", "", nil, nil
	}
	if rec.Valid && rec.Freshness == FreshnessFresh {
		return domainRouteOutcome{
			match: matchedTailoredDomain(dom, TailoredStorageCache, rec),
		}, true, "", "", nil, nil
	}
	if !rec.Valid {
		return domainRouteOutcome{}, false, "invalid_cache", rec.Path, extractValidationErrorMessages(rec.Errors), nil
	}
	return domainRouteOutcome{}, false, string(rec.Freshness), rec.Path, nil, nil
}

// routeDomain evaluates a single domain through Tiers 1-4 in strict precedence order.
func (s *domainRoutingSession) routeDomain(dom InferredDomain) (domainRouteOutcome, error) {
	// Tier 1: Repo-stored team specialist (Project Mode only).
	repoOutcome, resolved, repoStaleReason, repoStalePath, err := s.resolveRepoTier(dom)
	if err != nil {
		return domainRouteOutcome{}, err
	}
	if resolved {
		return repoOutcome, nil
	}

	// Tier 2: Strong user-installed global specialist (score >= min_match_score).
	ranked, err := s.lookupQuery(dom.Query)
	if err != nil {
		return domainRouteOutcome{}, err
	}
	var (
		weakName  string
		weakScore float64
	)
	if len(ranked) > 0 {
		if s.policy.tailorMissing == "off" || ranked[0].Score >= s.policy.minMatchScore {
			return domainRouteOutcome{
				match: DomainSkillMatch{
					Domain:  dom.Domain,
					Query:   dom.Query,
					Files:   nonNilStrings(dom.Files),
					Matched: true,
					Matches: slices.Clone(ranked),
					Source:  "installed",
				},
			}, nil
		}
		weakName = ranked[0].Skill.Name
		weakScore = ranked[0].Score
	}

	// Tier 3: Validated fresh external per-repo cache specialist.
	cacheOutcome, resolved, cacheReason, cachePath, cacheValErrs, err := s.resolveCacheTier(dom)
	if err != nil {
		return domainRouteOutcome{}, err
	}
	if resolved {
		return cacheOutcome, nil
	}

	// Tier 4: Tailor on demand / unmatched fallback.
	reason := "unmatched"
	existingPath := ""
	var valErrs []string
	switch {
	case repoStaleReason != "":
		reason = repoStaleReason
		existingPath = repoStalePath
	case cacheReason == "invalid_cache":
		reason = "invalid_cache"
		existingPath = cachePath
		valErrs = cacheValErrs
	case cacheReason != "":
		reason = cacheReason
		existingPath = cachePath
	case weakName != "":
		reason = "weak_match"
	}

	return s.buildUnmatchedOutcome(dom, unmatchedDomainSpec{
		reason:       reason,
		storeOpts:    s.activeStoreOpts,
		storage:      s.policy.effectiveStorage,
		existingPath: existingPath,
		weakName:     weakName,
		weakScore:    weakScore,
		matches:      slices.Clone(ranked),
		valErrs:      valErrs,
	}), nil
}

func computeRoutingPauseRequired(
	mode, tailorMissing string,
	hasInvalidRepoSkill, requireSkills bool,
	unmatchedCount, tailorRequiredCount int,
) bool {
	if mode == "single-agent" {
		return false
	}
	if hasInvalidRepoSkill {
		// Fail closed: a poisoned or invalid repo-stored team specialist always pauses
		// non-single-agent workflows regardless of require_specialist_skills or tailor_missing.
		return true
	}
	switch tailorMissing {
	case "off":
		return requireSkills && unmatchedCount > 0
	case "prompt":
		return tailorRequiredCount > 0 || (requireSkills && unmatchedCount > 0)
	default: // "auto"
		return false
	}
}

// MatchSkillsForDomains routes explicit InferredDomain specs through StewardKit's
// 4-tier specialist precedence (`repo` > `installed` > `cache` > `tailor_required`).
func MatchSkillsForDomains(
	inferred []InferredDomain,
	inventory *SkillsInventory,
	opts MatchFromPathsOptions,
) (DiffSkillRouting, error) {
	if opts.Limit < 1 {
		return DiffSkillRouting{}, newSkillsError("limit must be >= 1")
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return DiffSkillRouting{}, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	policy := resolveDomainRoutingPolicy(inventory, opts)

	// Reuse caller's read-only ContextPacket or inspect lazily once if RepoRoot is provided.
	pkt := opts.ContextPacket
	if pkt == nil && strings.TrimSpace(opts.RepoRoot) != "" && len(inferred) > 0 {
		inspected, ierr := InspectRepoContext(context.Background(), opts.RepoRoot, policy.effectiveCfg, TailorContextOptions{})
		if ierr != nil {
			return DiffSkillRouting{}, ierr
		}
		pkt = inspected
	}

	session := newDomainRoutingSession(inventory, opts, policy, pkt, len(inferred))
	defer session.close()

	domainMatches := make([]DomainSkillMatch, 0, len(inferred)+1)
	unmatched := make([]string, 0)
	tailorRequired := make([]TailorRequiredDomain, 0)
	hasInvalidRepoSkill := false

	var filteredTierMap map[string]config.HarnessTierMap
	if policy.effectiveCfg != nil && len(policy.effectiveCfg.Specialists.TierMap) > 0 {
		filteredTierMap = FilterTierMapForHarnesses(policy.effectiveCfg.Specialists.TierMap, opts.Harnesses)
	}

	hasDomain := make(map[string]bool, len(inferred)+1)
	var coordBinding *DomainSkillMatch

	for _, dom := range inferred {
		outcome, err := session.routeDomain(dom)
		if err != nil {
			return DiffSkillRouting{}, err
		}
		enrichDomainMatchMetadata(&outcome.match, filteredTierMap, opts.Harnesses)
		domainMatches = append(domainMatches, outcome.match)
		hasDomain[dom.Domain] = true
		if dom.Domain == "coordinator" {
			cp := outcome.match
			coordBinding = &cp
		}
		if outcome.unmatched {
			unmatched = append(unmatched, dom.Domain)
		}
		if outcome.tailorRequired != nil {
			tailorRequired = append(tailorRequired, *outcome.tailorRequired)
		}
		if outcome.invalidRepoSkill {
			hasInvalidRepoSkill = true
		}
	}

	// Bootstrap termination invariant: when tailor_required_domains is non-empty,
	// route `specialist-author` via Tiers 1-3 if present, and when absent bootstrap
	// directly from the embedded `specialist-author` blueprint (`flagship / high`)
	// WITHOUT adding `specialist-author` to `tailor_required_domains` (zero recursion).
	if len(tailorRequired) > 0 && !hasDomain["specialist-author"] {
		saMatch, saInvalidRepo, saErr := session.resolveSpecialistAuthorBootstrap()
		if saErr != nil {
			return DiffSkillRouting{}, saErr
		}
		enrichDomainMatchMetadata(&saMatch, filteredTierMap, opts.Harnesses)
		domainMatches = append(domainMatches, saMatch)
		if saInvalidRepo {
			hasInvalidRepoSkill = true
		}
	}

	// Compute deterministic coordinator recommendation whenever coordinator was
	// routed or config/signals are available. When not already routed (e.g.,
	// single-agent or light profile), probe existing coordinator skill read-only
	// without adding to tailor_required_domains or triggering a pause.
	var coordRec *CoordinatorRecommendation
	if coordBinding != nil || opts.IncludeCoordinator || opts.Config != nil {
		if coordBinding == nil && session.hasRepoRoot {
			if probed, ok := session.probeExistingDomainReadOnly("coordinator"); ok {
				enrichDomainMatchMetadata(&probed, filteredTierMap, opts.Harnesses)
				coordBinding = &probed
			}
		}
		signals := opts.CoordinatorSignals
		if opts.SecuritySensitive {
			signals.SecurityAuditRequired = true
		}
		if policy.effectiveCfg != nil && policy.effectiveCfg.Profile == "strict" {
			signals.StrictProfile = true
		}
		rec := ComputeCoordinatorRecommendation(coordBinding, signals, filteredTierMap, opts.Harnesses)
		coordRec = &rec
	}

	pauseRequired := computeRoutingPauseRequired(
		policy.mode,
		policy.tailorMissing,
		hasInvalidRepoSkill,
		policy.requireSkills,
		len(unmatched),
		len(tailorRequired),
	)

	coordModelRouting := ""
	if opts.Config != nil {
		coordModelRouting = strings.TrimSpace(opts.Config.Specialists.CoordinatorModelRouting)
	}

	return DiffSkillRouting{
		Domains:                      domainMatches,
		UnmatchedDomains:             unmatched,
		RequireSpecialistSkills:      policy.requireSkills,
		RecommendedSpecialistCatalog: policy.catalog,
		PauseRequired:                pauseRequired,
		BaseRef:                      cloneStringPtr(opts.BaseRef),
		OrchestrationMode:            policy.mode,
		TailorMissing:                policy.tailorMissing,
		Storage:                      policy.effectiveStorage,
		MinMatchScore:                policy.minMatchScore,
		TailorRequiredDomains:        tailorRequired,
		CoordinatorRecommendation:    coordRec,
		CoordinatorModelRouting:      coordModelRouting,
		TierMap:                      filteredTierMap,
	}, nil
}

// ForEachDiffNameStatusZEntry iterates over NUL-delimited `git diff --name-status -z`
// records. For rename/copy records (`R*`/`C*`), fn receives (status, oldPath, newPath, true);
// for all other records, fn receives (status, path, "", false).
func ForEachDiffNameStatusZEntry(raw string, fn func(status, pathA, pathB string, isRenameOrCopy bool)) {
	if raw == "" {
		return
	}
	tokens := strings.Split(raw, "\x00")
	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			fn(status, oldGit, newGit, true)
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			fn(status, gitPath, "", false)
		}
	}
}

// DiffPathPartitioner classifies git diff or porcelain path entries into
// deduplicated non-exempt repo-relative paths and strictly-exempt
// git-root-relative paths.
type DiffPathPartitioner struct {
	repoSubpath        string
	exemptPatterns     []string
	caseInsensitive    bool
	includeRenameOld   bool
	reviewableRel      []string
	seenRel            map[string]bool
	reviewableGitPaths map[string]bool
	exemptCandidates   []string
}

// NewDiffPathPartitioner constructs a DiffPathPartitioner. When includeRenameOld
// is true, non-exempt source paths of renames/copies are also recorded in the
// returned reviewable relative paths.
func NewDiffPathPartitioner(
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
	includeRenameOld bool,
) *DiffPathPartitioner {
	return &DiffPathPartitioner{
		repoSubpath:        repoSubpath,
		exemptPatterns:     exemptPatterns,
		caseInsensitive:    caseInsensitive,
		includeRenameOld:   includeRenameOld,
		reviewableRel:      make([]string, 0),
		seenRel:            make(map[string]bool),
		reviewableGitPaths: make(map[string]bool),
	}
}

// AddEntry classifies a single diff/porcelain entry. When hasOld is true,
// oldGit and newGit represent the source and destination of a rename/copy;
// otherwise newGit is the single path and oldGit is ignored.
func (p *DiffPathPartitioner) AddEntry(oldGit, newGit string, hasOld bool) {
	if hasOld {
		oldRel, oldInside := prescreens.ToRepoRel(oldGit, p.repoSubpath, p.caseInsensitive)
		newRel, newInside := prescreens.ToRepoRel(newGit, p.repoSubpath, p.caseInsensitive)
		if oldInside && newInside &&
			prescreens.IsPathExempt(oldRel, p.exemptPatterns) &&
			prescreens.IsPathExempt(newRel, p.exemptPatterns) {
			p.exemptCandidates = append(p.exemptCandidates, oldGit, newGit)
			return
		}
		p.reviewableGitPaths[oldGit] = true
		p.reviewableGitPaths[newGit] = true
		p.addRel(newRel, newInside)
		if p.includeRenameOld && oldInside && !prescreens.IsPathExempt(oldRel, p.exemptPatterns) {
			p.addRel(oldRel, true)
		}
		return
	}
	rel, inside := prescreens.ToRepoRel(newGit, p.repoSubpath, p.caseInsensitive)
	if inside && prescreens.IsPathExempt(rel, p.exemptPatterns) {
		p.exemptCandidates = append(p.exemptCandidates, newGit)
		return
	}
	p.reviewableGitPaths[newGit] = true
	p.addRel(rel, inside)
}

func (p *DiffPathPartitioner) addRel(rel string, inside bool) {
	if inside && rel != "" && rel != "." && !p.seenRel[rel] {
		p.seenRel[rel] = true
		p.reviewableRel = append(p.reviewableRel, rel)
	}
}

// Results returns the deduplicated reviewable repo-relative paths and
// strictly-exempt git-root-relative paths.
func (p *DiffPathPartitioner) Results() (reviewableRel, exemptGit []string) {
	exemptOut := make([]string, 0)
	seenExempt := make(map[string]bool)
	for _, g := range p.exemptCandidates {
		if !p.reviewableGitPaths[g] && !seenExempt[g] {
			seenExempt[g] = true
			exemptOut = append(exemptOut, g)
		}
	}
	return p.reviewableRel, exemptOut
}

// PartitionDiffNameStatusZ parses `git diff --name-status -z` output and
// partitions entries into non-exempt repo-relative paths and strictly-exempt
// git-root-relative paths.
func PartitionDiffNameStatusZ(
	raw, repoSubpath string,
	exemptPatterns []string,
	caseInsensitive, includeRenameOld bool,
) (reviewableRel, exemptGit []string) {
	p := NewDiffPathPartitioner(repoSubpath, exemptPatterns, caseInsensitive, includeRenameOld)
	ForEachDiffNameStatusZEntry(raw, func(_, pathA, pathB string, isRenameOrCopy bool) {
		if isRenameOrCopy {
			p.AddEntry(pathA, pathB, true)
			return
		}
		p.AddEntry("", pathA, false)
	})
	return p.Results()
}

func extractNonExemptDiffPathsZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
) (changed []string, exemptGitPaths []string) {
	return PartitionDiffNameStatusZ(raw, repoSubpath, exemptPatterns, caseInsensitive, true)
}

func parsePorcelainNonExemptZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
) (changed []string, exemptGitPaths []string) {
	p := NewDiffPathPartitioner(repoSubpath, exemptPatterns, caseInsensitive, true)
	tokens := strings.Split(raw, "\x00")
	idx := 0
	total := len(tokens)
	for idx < total {
		entry := tokens[idx]
		idx++
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		destGit := entry[3:]
		hasSrc := false
		srcGit := ""
		if strings.ContainsRune(xy, 'R') || strings.ContainsRune(xy, 'C') {
			if idx < total {
				srcGit = tokens[idx]
				hasSrc = true
				idx++
			}
		}
		if xy == "!!" {
			continue
		}
		p.AddEntry(srcGit, destGit, hasSrc)
	}
	return p.Results()
}

// MatchSkillsFromDiff resolves non-exempt git diff (and optionally working tree)
// paths in repoRoot, detects security/performance audit surfaces when enabled,
// discovers specialist skills, and routes every inferred domain to matching skills.
func MatchSkillsFromDiff(
	ctx context.Context,
	repoRoot string,
	opts MatchFromDiffOptions,
) ([]string, DiffSkillRouting, *SkillsInventory, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	limit := DefaultDiffMatchLimit
	if opts.Limit != nil {
		limit = *opts.Limit
	}
	if limit < 1 {
		return nil, DiffSkillRouting{}, nil, newSkillsError("limit must be >= 1")
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	info, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, DiffSkillRouting{}, nil, newSkillsError("repository directory does not exist: %s", repoRoot)
		}
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(statErr, "unable to inspect repository directory %s: %v", repoRoot, statErr)
	}
	if !info.IsDir() {
		return nil, DiffSkillRouting{}, nil, newSkillsError("repository path is not a directory: %s", root)
	}

	resolvedHome := ""
	if opts.HomeDir != "" {
		expandedHome, err := config.ExpandUser(opts.HomeDir)
		if err != nil {
			return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "unable to resolve home directory %s: %v", opts.HomeDir, err)
		}
		resolvedHome, err = fsutil.ResolvePathStrictCycles(expandedHome)
		if err != nil {
			return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "unable to resolve home directory %s: %v", opts.HomeDir, err)
		}
	}

	cfg := opts.Config
	if cfg == nil {
		resolvedCfg, rerr := config.ResolveWithSources(ctx, root, config.LoadOptions{
			HomeDir:  resolvedHome,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
		if rerr != nil {
			return nil, DiffSkillRouting{}, nil, rerr
		}
		cfg = resolvedCfg.Config
	}
	if cfg.Mode == config.ModeExcluded {
		return nil, DiffSkillRouting{}, nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	toplevelRes, err := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil || toplevelRes.ExitCode != 0 {
		return nil, DiffSkillRouting{}, nil, newSkillsError("not a git repository")
	}
	toplevelStr := strings.TrimSpace(toplevelRes.Stdout)
	if toplevelStr == "" {
		return nil, DiffSkillRouting{}, nil, newSkillsError("not a git repository")
	}
	gitToplevel, err := fsutil.ResolvePathStrictCycles(toplevelStr)
	if err != nil {
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "unable to resolve git worktree for %s: %v", root, err)
	}
	relSub, err := filepath.Rel(gitToplevel, root)
	if err != nil || relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unable to resolve git worktree for %s", root)
	}
	repoSubpath := ""
	if relSub != "." {
		repoSubpath = filepath.ToSlash(relSub)
	}
	caseInsensitive := gitutil.IsGitIgnorecase(ctx, gitToplevel)
	scope := gitutil.FormatSubpathScope(repoSubpath, caseInsensitive)

	effectiveBase := cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		effectiveBase = *opts.BaseRef
	}
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "invalid base ref %q: %v", prescreens.RedactSecretsInText(effectiveBase), err)
	}

	headRes, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if err != nil || headRes.ExitCode != 0 || headSHA == "" {
		return nil, DiffSkillRouting{}, nil, newSkillsError("HEAD has no commits yet")
	}
	if !oidHexRE.MatchString(headSHA) {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unexpected HEAD commit OID: %q", prescreens.RedactSecretsInText(headSHA))
	}

	baseRes, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
	baseSHA := strings.TrimSpace(baseRes.Stdout)
	if err != nil || baseRes.ExitCode != 0 || baseSHA == "" {
		return nil, DiffSkillRouting{}, nil, newSkillsError("base ref %q could not be resolved; pass --base <ref>", prescreens.RedactSecretsInText(effectiveBase))
	}
	if !oidHexRE.MatchString(baseSHA) {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unexpected base commit OID for %q: %q", prescreens.RedactSecretsInText(effectiveBase), prescreens.RedactSecretsInText(baseSHA))
	}

	diffBaseSHA := baseSHA
	if mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA); mbErr == nil && mbRes.ExitCode == 0 {
		if mb := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mb) {
			diffBaseSHA = mb
		}
	}

	nameStatusRes, err := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		diffBaseSHA+".."+headSHA,
		"--",
		scope,
	)
	if err != nil || nameStatusRes.ExitCode != 0 {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unable to list changed files: %s", prescreens.FormatGitErrDetail(err, nameStatusRes.Stderr))
	}

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	changedPaths, exemptGitPaths := extractNonExemptDiffPathsZ(nameStatusRes.Stdout, repoSubpath, exemptPatterns, caseInsensitive)

	includeWT := opts.IncludeWorkingTree == nil || *opts.IncludeWorkingTree
	var wtExemptGitPaths []string
	if includeWT {
		statusRes, statusErr := gitutil.RunGit(
			ctx,
			gitToplevel,
			"-c", "core.quotepath=false",
			"status",
			"--porcelain",
			"-z",
			"--untracked-files=all",
			"--",
			scope,
		)
		if statusErr != nil || statusRes.ExitCode != 0 {
			return nil, DiffSkillRouting{}, nil, newSkillsError("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr))
		}
		wtPaths, wtEx := parsePorcelainNonExemptZ(statusRes.Stdout, repoSubpath, exemptPatterns, caseInsensitive)
		wtExemptGitPaths = wtEx
		seenPaths := make(map[string]bool, len(changedPaths))
		for _, p := range changedPaths {
			seenPaths[p] = true
		}
		for _, rel := range wtPaths {
			if !seenPaths[rel] {
				seenPaths[rel] = true
				changedPaths = append(changedPaths, rel)
			}
		}
	}

	secAuditEnabled := cfg.Bar.EffectiveSecurityAuditEnabled()
	perfAuditEnabled := cfg.Bar.EffectivePerformanceAuditEnabled()
	verAuditEnabled := cfg.Bar.EffectiveVerifierAuditEnabled()
	relAuditEnabled := cfg.Bar.EffectiveReleaseAuditEnabled()
	diffText := ""
	if len(changedPaths) > 0 && (secAuditEnabled || perfAuditEnabled) {
		var diffParts []string
		committedArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
			diffBaseSHA + ".." + headSHA,
			"--",
			scope,
		}
		for _, p := range exemptGitPaths {
			committedArgs = append(committedArgs, ":(exclude,literal)"+p)
		}
		committedDiffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, committedArgs...)
		if diffErr != nil || committedDiffRes.ExitCode != 0 {
			return nil, DiffSkillRouting{}, nil, newSkillsError("unable to inspect git diff: %s", prescreens.FormatGitErrDetail(diffErr, committedDiffRes.Stderr))
		}
		if committedDiffRes.Stdout != "" {
			diffParts = append(diffParts, committedDiffRes.Stdout)
		}

		if includeWT {
			wtArgs := []string{
				"-c", "core.quotepath=false",
				"diff",
				"--no-ext-diff",
				"--no-textconv",
				"--no-color",
				"--src-prefix=a/",
				"--dst-prefix=b/",
				headSHA,
				"--",
				scope,
			}
			for _, p := range wtExemptGitPaths {
				wtArgs = append(wtArgs, ":(exclude,literal)"+p)
			}
			wtDiffRes, wtDiffErr := gitutil.RunGit(ctx, gitToplevel, wtArgs...)
			if wtDiffErr != nil || wtDiffRes.ExitCode != 0 {
				return nil, DiffSkillRouting{}, nil, newSkillsError("unable to inspect working tree git diff: %s", prescreens.FormatGitErrDetail(wtDiffErr, wtDiffRes.Stderr))
			}
			if wtDiffRes.Stdout != "" {
				diffParts = append(diffParts, wtDiffRes.Stdout)
			}
		}

		diffText = strings.Join(diffParts, "\n")
	}

	var auditEval AuditSurfaceEvaluation
	if len(changedPaths) > 0 && (secAuditEnabled || perfAuditEnabled || verAuditEnabled || relAuditEnabled || opts.ForceVerifierAudit || opts.ForceReleaseAudit) {
		auditEval = EvaluateAuditSurfaces(changedPaths, diffText, AuditSurfaceOptions{
			RepoSubpath:           repoSubpath,
			IncludeSecurity:       secAuditEnabled,
			IncludePerformance:    perfAuditEnabled,
			IncludeVerifier:       verAuditEnabled,
			IncludeRelease:        relAuditEnabled,
			CaseInsensitivePaths:  caseInsensitive,
			SecurityAuditMode:     cfg.Bar.EffectiveSecurityAuditMode(),
			PerformanceAuditMode:  cfg.Bar.EffectivePerformanceAuditMode(),
			VerifierAuditMode:     cfg.Bar.EffectiveVerifierAuditMode(),
			ReleaseAuditMode:      cfg.Bar.EffectiveReleaseAuditMode(),
			SecurityAuditPaths:    cfg.Bar.SecurityAuditPaths,
			PerformanceAuditPaths: cfg.Bar.PerformanceAuditPaths,
			VerifierAuditPaths:    cfg.Bar.VerifierAuditPaths,
			ReleaseAuditPaths:     cfg.Bar.ReleaseAuditPaths,
			ForceVerifierAudit:    opts.ForceVerifierAudit,
			ForceReleaseAudit:     opts.ForceReleaseAudit,
		})
	}
	secTriggers := auditEval.SecurityTriggers
	perfTriggers := auditEval.PerformanceTriggers

	secFiles := uniqueTriggerPaths(secTriggers, func(t SecurityTrigger) string { return t.Path }, false)
	perfFiles := uniqueTriggerPaths(perfTriggers, func(t PerformanceTrigger) string { return t.Path }, false)
	verFiles := uniqueTriggerPaths(auditEval.VerifierTriggers, func(t VerifierTrigger) string { return t.Path }, true)
	relFiles := uniqueTriggerPaths(auditEval.ReleaseTriggers, func(t ReleaseTrigger) string { return t.Path }, true)

	inventory, err := discoverSkillsWithConfig(ctx, DiscoverOptions{
		RepoRoot:       root,
		Harnesses:      opts.Harnesses,
		HomeDir:        resolvedHome,
		IncludeManaged: false,
		Env:            opts.Env,
		Platform:       opts.Platform,
	}, cfg)
	if err != nil {
		return nil, DiffSkillRouting{}, nil, err
	}

	var ctxPkt *RepoContextPacket
	if len(changedPaths) > 0 {
		pkt, perr := InspectRepoContext(ctx, root, cfg, TailorContextOptions{})
		if perr != nil {
			return nil, DiffSkillRouting{}, nil, perr
		}
		ctxPkt = pkt
	}

	includeDebugger := len(changedPaths) > 0 && (strings.TrimSpace(opts.PrevSHA) != "" || opts.OpenFindings > 0 || opts.Round >= 2)
	routing, err := MatchSkillsFromPaths(changedPaths, inventory, MatchFromPathsOptions{
		SecuritySensitive:    auditEval.SecurityAuditRequired,
		SecurityFiles:        secFiles,
		PerformanceSensitive: auditEval.PerformanceAuditRequired,
		PerformanceFiles:     perfFiles,
		VerifierSensitive:    auditEval.VerifierAuditRequired,
		VerifierFiles:        verFiles,
		ReleaseSensitive:     auditEval.ReleaseAuditRequired,
		ReleaseFiles:         relFiles,
		IncludeCodeReview:    Bool(true),
		IncludeGitWorkflow:   cfg.OrchestrationMode != "single-agent",
		IncludeTriage:        cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		IncludeCoordinator:   cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		IncludeDebugger:      includeDebugger,
		AutoDetectSupporting: true,
		CoordinatorSignals: CoordinatorEscalationSignals{
			IsPlanning:            opts.IsPlanning,
			SameSpotConflict:      opts.SameSpotConflict,
			Round:                 opts.Round,
			PrevSHA:               strings.TrimSpace(opts.PrevSHA),
			OpenFindings:          opts.OpenFindings,
			SecurityAuditRequired: auditEval.SecurityAuditRequired,
			KeptSecurityFindings:  opts.KeptSecurityFindings,
			StrictProfile:         cfg.Profile == "strict",
			IsBaseline:            opts.IsBaseline,
		},
		Harnesses:        opts.Harnesses,
		Limit:            limit,
		BaseRef:          String(effectiveBase),
		RepoRoot:         root,
		Config:           cfg,
		ContextPacket:    ctxPkt,
		CacheDirOverride: opts.CacheDirOverride,
		Now:              opts.Now,
		HomeDir:          resolvedHome,
		Env:              opts.Env,
		Platform:         opts.Platform,
	})
	if err != nil {
		return nil, DiffSkillRouting{}, nil, err
	}

	return changedPaths, routing, inventory, nil
}

// CollectTailorChangedFiles collects non-exempt changed file paths from git diff
// (<baseRef>..HEAD) and the working tree for `stewardkit skills tailor-brief`.
// When explicitBase is true, returns an error if repoRoot is not a git repo,
// HEAD has no commits, or baseRef is invalid/unresolvable. When explicitBase is
// false, gracefully falls back to an empty list in non-git or unborn repos.
func CollectTailorChangedFiles(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	baseRef string,
	explicitBase bool,
) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve repository directory %s: %v", repoRoot, err)
	}

	toplevelRes, err := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil || toplevelRes.ExitCode != 0 || strings.TrimSpace(toplevelRes.Stdout) == "" {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if explicitBase {
			return nil, newSkillsError("not a git repository")
		}
		return []string{}, nil
	}
	gitToplevel, err := fsutil.ResolvePathStrictCycles(strings.TrimSpace(toplevelRes.Stdout))
	if err != nil {
		if explicitBase {
			return nil, wrapSkillsError(err, "unable to resolve git worktree for %s: %v", root, err)
		}
		return []string{}, nil
	}
	relSub, err := filepath.Rel(gitToplevel, root)
	if err != nil || relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) {
		if explicitBase {
			return nil, newSkillsError("unable to resolve git worktree for %s", root)
		}
		return []string{}, nil
	}
	repoSubpath := ""
	if relSub != "." {
		repoSubpath = filepath.ToSlash(relSub)
	}
	caseInsensitive := gitutil.IsGitIgnorecase(ctx, gitToplevel)
	scope := gitutil.FormatSubpathScope(repoSubpath, caseInsensitive)

	var exemptPatterns []string
	if cfg != nil {
		exemptPatterns = prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	}

	effectiveBase := baseRef
	if !explicitBase && cfg != nil && cfg.Git.DefaultBranch != "" {
		effectiveBase = cfg.Git.DefaultBranch
	}
	if explicitBase {
		if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
			return nil, wrapSkillsError(err, "invalid base ref %q: %v", prescreens.RedactSecretsInText(effectiveBase), err)
		}
	}

	changedPaths := make([]string, 0)
	seenPaths := make(map[string]bool)
	appendUnique := func(paths []string) {
		for _, p := range paths {
			if p != "" && !seenPaths[p] {
				seenPaths[p] = true
				changedPaths = append(changedPaths, p)
			}
		}
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if headErr != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	headSHA := strings.TrimSpace(headRes.Stdout)
	hasHead := headErr == nil && headRes.ExitCode == 0 && oidHexRE.MatchString(headSHA)
	if !hasHead && explicitBase {
		return nil, newSkillsError("HEAD has no commits yet")
	}

	if hasHead && effectiveBase != "" && gitutil.ValidateGitRef(effectiveBase) == nil {
		baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
		if baseErr != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		baseSHA := strings.TrimSpace(baseRes.Stdout)
		hasBase := baseErr == nil && baseRes.ExitCode == 0 && oidHexRE.MatchString(baseSHA)
		if !hasBase {
			if explicitBase {
				return nil, newSkillsError("base ref %q could not be resolved; pass --base <ref>", prescreens.RedactSecretsInText(effectiveBase))
			}
		} else {
			nameStatusRes, diffErr := gitutil.RunGit(
				ctx,
				gitToplevel,
				"-c", "core.quotepath=false",
				"diff",
				"--no-ext-diff",
				"--no-textconv",
				"--no-color",
				"--name-status",
				"-z",
				baseSHA+".."+headSHA,
				"--",
				scope,
			)
			if diffErr != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if diffErr != nil || nameStatusRes.ExitCode != 0 {
				if explicitBase {
					return nil, newSkillsError("unable to list changed files: %s", prescreens.FormatGitErrDetail(diffErr, nameStatusRes.Stderr))
				}
			} else {
				diffPaths, _ := extractNonExemptDiffPathsZ(nameStatusRes.Stdout, repoSubpath, exemptPatterns, caseInsensitive)
				appendUnique(diffPaths)
			}
		}
	}

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--untracked-files=all",
		"--",
		scope,
	)
	if statusErr != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if statusErr == nil && statusRes.ExitCode == 0 {
		wtPaths, _ := parsePorcelainNonExemptZ(statusRes.Stdout, repoSubpath, exemptPatterns, caseInsensitive)
		appendUnique(wtPaths)
	} else if explicitBase {
		return nil, newSkillsError("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr))
	}

	return changedPaths, nil
}
