package skills

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v4"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/mdutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/version"
)

const (
	// maxManifestReadBytes caps every manifest, rule, and intent read inside a repository.
	maxManifestReadBytes int64 = 128 * 1024 // 128 KiB

	// maxInspectedManifests bounds root manifest inspection to O(1) file count.
	maxInspectedManifests = 24

	// maxRootDirScanEntries bounds root ReadDir scanning for wildcard project files.
	maxRootDirScanEntries = 256

	// maxWildcardProjectFiles caps root *.csproj / *.vbproj / *.fsproj / *.uproject / *.rockspec / *.psd1 matches.
	maxWildcardProjectFiles = 8

	// maxExtractedDeps caps extracted dependencies per manifest.
	maxExtractedDeps = 24

	// maxExtractedScripts caps extracted scripts/targets per manifest.
	maxExtractedScripts = 12

	// maxPolicyExcerptChars bounds rules and intent excerpts in context packets.
	maxPolicyExcerptChars = 1200

	// maxPolicyExcerptLines bounds the number of non-empty lines collected per excerpt.
	maxPolicyExcerptLines = 24

	// excerptLookaheadGuardBytes keeps extra bytes before redaction so secrets near
	// the truncation boundary are still fully visible to redaction regexes.
	excerptLookaheadGuardBytes = 1024

	// maxOverlayChangedFiles caps changed file listings rendered in per-task overlays.
	maxOverlayChangedFiles = 40
)

var (
	fixedStackManifests = []string{
		"go.mod",
		"package.json",
		"pyproject.toml",
		"requirements.txt",
		"Cargo.toml",
		"pom.xml",
		"build.gradle",
		"build.gradle.kts",
		"Gemfile",
		"composer.json",
		"pubspec.yaml",
		"Package.swift",
		"project.godot",
		"mix.exs",
		"gleam.toml",
		"build.zig",
		"build.zig.zon",
		"build.sbt",
		"CMakeLists.txt",
		"Chart.yaml",
		"DESCRIPTION",
		"renv.lock",
		"cpanfile",
		"Makefile.PL",
		"Build.PL",
		".terraform.lock.hcl",
		"versions.tf",
		"Makefile",
		"Dockerfile",
		"docker-compose.yml",
	}

	// All regexes below are linear-time RE2 patterns compiled once at init.
	reqPkgNameRE              = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127})`)
	gemDeclRE                 = regexp.MustCompile(`^\s*gem\s+["']([^"']{1,128})["']`)
	rubyVerRE                 = regexp.MustCompile(`^\s*ruby\s+["']([^"']{1,64})["']`)
	makefileTargetRE          = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\s*:`)
	csprojTargetFwRE          = regexp.MustCompile(`<TargetFrameworks?>([^<]{1,128})</TargetFrameworks?>`)
	csprojPkgRefRE            = regexp.MustCompile(`<PackageReference\s+[^>]*Include=["']([^"']{1,128})["']`)
	pomJavaVerRE              = regexp.MustCompile(`<(?:java\.version|maven\.compiler\.(?:release|source|target))>([^<]{1,32})</`)
	pomArtifactRE             = regexp.MustCompile(`<artifactId>([^<]{1,128})</artifactId>`)
	gradleToolchainRE         = regexp.MustCompile(`(?:jvmToolchain\(\s*|sourceCompatibility\s*=\s*|JavaVersion\.VERSION_)["']?([A-Za-z0-9_.]{1,32})["']?(?:[\s,)]|$)`)
	gradleDepRE               = regexp.MustCompile(`(?:implementation|api|testImplementation|runtimeOnly)\s*\(?\s*["']([^"']{1,160})["']`)
	swiftToolsVerRE           = regexp.MustCompile(`//\s*swift-tools-version:\s*([0-9.]+)`)
	swiftPkgDepRE             = regexp.MustCompile(`\.package\([^)]*url:\s*"([^"]{1,200})"`)
	elixirVerRE               = regexp.MustCompile(`elixir:\s*"([^"]{1,64})"`)
	elixirDepRE               = regexp.MustCompile(`\{:([a-z0-9_]{1,64})\s*,`)
	cmakeMinVerRE             = regexp.MustCompile(`(?i)cmake_minimum_required\s*\(\s*VERSION\s+([0-9.]+)`)
	cmakeFindPkgRE            = regexp.MustCompile(`(?i)find_package\s*\(\s*([A-Za-z0-9_+-]{1,64})(?:[\s)]|$)`)
	sbtScalaVerRE             = regexp.MustCompile(`scalaVersion\s*:=\s*"([^"]{1,32})"`)
	godotFeaturesRE           = regexp.MustCompile(`config/features=PackedStringArray\(([^)]+)\)`)
	godotNameRE               = regexp.MustCompile(`config/name="([^"]{1,128})"`)
	zigMinVerRE               = regexp.MustCompile(`minimum_zig_version\s*=\s*"([^"]{1,32})"`)
	rDescVerRE                = regexp.MustCompile(`(?i)\bR\s*\(([^)]{1,32})\)`)
	rDescPkgRE                = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9.]{0,63})(?:[\s(]|$)`)
	cpanRequiresRE            = regexp.MustCompile(`^\s*(?:requires|recommends|suggests)\s+["']([^"']{1,128})["'](?:\s*,\s*["']([^"']{1,32})["'])?`)
	perlBuildDepRE            = regexp.MustCompile(`["']([A-Za-z][A-Za-z0-9_:]{0,127})["']\s*=>\s*["']?([^"',}\n]{1,32})["']?`)
	perlMinVerRE              = regexp.MustCompile(`(?:MIN_PERL_VERSION|perl)\s*=>\s*["']?([0-9._v]{1,32})["']?`)
	rockspecDepRE             = regexp.MustCompile(`^["']([A-Za-z][A-Za-z0-9_.-]{0,63})(?:\s*([<>=~]+\s*[0-9.]+))?["']$`)
	tfReqVerRE                = regexp.MustCompile(`required_version\s*=\s*"([^"]{1,64})"`)
	tfProviderSrcRE           = regexp.MustCompile(`(?:source\s*=\s*"([^"]{1,160})"|provider\s+"([^"]{1,160})")`)
	psd1PSVerRE               = regexp.MustCompile(`(?i)PowerShellVersion\s*=\s*["']([^"']{1,32})["']`)
	dockerfileFromRE          = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=[^\s]+\s+)?([^\s]+)`)
	hardBlockerTagRE          = regexp.MustCompile(`(?i)\(\s*hard\s+blocker\s*\)`)
	hardBlockerInlineStripper = strings.NewReplacer("`", "", "*", "", "_", "")

	// Context-specific secret redaction patterns (linear-time RE2, compiled once).
	authHeaderBearerBasicRE = regexp.MustCompile(`(?i)((?:Proxy-)?Authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{8,})`)
	bearerBasicAuthRE       = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})`)
	plainEnglishWordRE      = regexp.MustCompile(`^(?:[A-Za-z][a-z]+|[A-Z]+)$`)
	naturalTechCompoundRE   = regexp.MustCompile(`^(?:[A-Z][a-z]{1,12}|[a-z]{2,12}|[A-Z]{2,5})(?:[A-Z][a-z]{1,12}|[A-Z]{2,5})$`)
	dottedFileProseRE       = regexp.MustCompile(`^[a-z][a-z0-9-]*\.[a-z]{2,8}$`)
	extraProviderTokenRE    = regexp.MustCompile(`(^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})`)
	inlineSecretAssignRE    = regexp.MustCompile(`(?i)\b([A-Za-z0-9_]{0,40}(?:_?TOKEN|_?SECRET|_?API_?KEY|_?ACCESS_?KEY|_?PRIVATE_?KEY|_?PASSWORD|_?PASSWD|_?AUTH_?KEY))\s*([=:])\s*("[^"\r\n]{4,}"|'[^'\r\n]{4,}'|[^\s"'` + "`" + `;,]{6,})`)
)

// ManifestSupportStatus indicates whether a canonical language defines a
// standard root-level stack manifest inspected by InspectRepoContext.
type ManifestSupportStatus string

const (
	ManifestSupported      ManifestSupportStatus = "supported"
	ManifestNoRootManifest ManifestSupportStatus = "no_root_manifest"
)

// ManifestLanguageCapability declares root-manifest inspection coverage for a
// canonical language in InspectRepoContext.
type ManifestLanguageCapability struct {
	Name      string
	Status    ManifestSupportStatus
	Manifests []string
	Rationale string
}

// ManifestLanguageRegistry declares root-manifest discovery coverage for all 27
// canonical languages in exact testparsers.SupportedLanguageNames() order:
// 23 supported languages + 4 explicit no_root_manifest languages.
var ManifestLanguageRegistry = []ManifestLanguageCapability{
	{Name: "Python", Status: ManifestSupported, Manifests: []string{"pyproject.toml", "requirements.txt"}},
	{Name: "JS/TS/TSX", Status: ManifestSupported, Manifests: []string{"package.json"}},
	{Name: "Go", Status: ManifestSupported, Manifests: []string{"go.mod"}},
	{Name: "Rust", Status: ManifestSupported, Manifests: []string{"Cargo.toml"}},
	{Name: "Java", Status: ManifestSupported, Manifests: []string{"pom.xml", "build.gradle"}},
	{Name: "Kotlin", Status: ManifestSupported, Manifests: []string{"build.gradle.kts", "build.gradle"}},
	{Name: "C#", Status: ManifestSupported, Manifests: []string{"*.csproj"}},
	{Name: "Swift", Status: ManifestSupported, Manifests: []string{"Package.swift"}},
	{Name: "PHP", Status: ManifestSupported, Manifests: []string{"composer.json"}},
	{Name: "Zig", Status: ManifestSupported, Manifests: []string{"build.zig", "build.zig.zon"}},
	{Name: "C/C++", Status: ManifestSupported, Manifests: []string{"CMakeLists.txt", "*.uproject"}},
	{Name: "Dart", Status: ManifestSupported, Manifests: []string{"pubspec.yaml"}},
	{Name: "Gleam", Status: ManifestSupported, Manifests: []string{"gleam.toml"}},
	{Name: "Elixir", Status: ManifestSupported, Manifests: []string{"mix.exs"}},
	{Name: "Scala", Status: ManifestSupported, Manifests: []string{"build.sbt"}},
	{Name: "Ruby", Status: ManifestSupported, Manifests: []string{"Gemfile"}},
	{Name: "Lua", Status: ManifestSupported, Manifests: []string{"*.rockspec"}},
	{Name: "Perl", Status: ManifestSupported, Manifests: []string{"cpanfile", "Makefile.PL", "Build.PL"}},
	{Name: "Bats", Status: ManifestNoRootManifest, Rationale: "Shell/Bats projects have no standardized root package manifest; build scripts typically live in Makefile or CI workflows"},
	{Name: "PowerShell", Status: ManifestSupported, Manifests: []string{"*.psd1"}},
	{Name: "R", Status: ManifestSupported, Manifests: []string{"DESCRIPTION", "renv.lock"}},
	{Name: "VB.NET", Status: ManifestSupported, Manifests: []string{"*.vbproj"}},
	{Name: "SQL", Status: ManifestNoRootManifest, Rationale: "Standalone SQL schemas and migration suites are embedded in application repos without a universal root SQL manifest"},
	{Name: "COBOL", Status: ManifestNoRootManifest, Rationale: "COBOL programs and copybooks have no universal cross-compiler root package manifest"},
	{Name: "Terraform/OpenTofu", Status: ManifestSupported, Manifests: []string{".terraform.lock.hcl", "versions.tf"}},
	{Name: "OPA/Rego", Status: ManifestNoRootManifest, Rationale: "OPA/Rego policy bundles have no mandatory root manifest filename (optional .manifest is bundle-relative)"},
	{Name: "Helm", Status: ManifestSupported, Manifests: []string{"Chart.yaml"}},
}

// TailorContextOptions configures InspectRepoContext.
type TailorContextOptions struct {
	// StewardKitVersion overrides version.Version in TailorFingerprint when non-empty (useful in tests).
	StewardKitVersion string
	// AgentsMDOverride optionally supplies AGENTS.md content (for example, staged
	// index bytes during `check-bar --staged`) instead of reading AGENTS.md from
	// the working tree.
	AgentsMDOverride *string
}

// TailorFingerprint captures the deterministic SHA-256 hashes governing cache freshness.
type TailorFingerprint struct {
	StewardKitVersion string `json:"stewardkit_version"`
	StackManifestHash string `json:"stack_manifest_hash"`
	RulesHash         string `json:"rules_hash"`
}

// RedactedCopy returns a copy of TailorFingerprint with defense-in-depth secret
// redaction applied.
func (f TailorFingerprint) RedactedCopy() TailorFingerprint {
	return TailorFingerprint{
		StewardKitVersion: prescreens.RedactSecretsInText(f.StewardKitVersion),
		StackManifestHash: prescreens.RedactSecretsInText(f.StackManifestHash),
		RulesHash:         prescreens.RedactSecretsInText(f.RulesHash),
	}
}

// MarshalJSON serializes TailorFingerprint with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (f TailorFingerprint) MarshalJSON() ([]byte, error) {
	type tailorFingerprintAlias TailorFingerprint
	return prescreens.MarshalJSONNoEscape(tailorFingerprintAlias(f.RedactedCopy()))
}

// ManifestSummary holds concise, secret-redacted facts extracted from a single root manifest.
type ManifestSummary struct {
	Path      string   `json:"path"`
	Ecosystem string   `json:"ecosystem"`
	Languages []string `json:"languages,omitempty"`
	Runtime   string   `json:"runtime,omitempty"`
	KeyDeps   []string `json:"key_deps,omitempty"`
	Scripts   []string `json:"scripts,omitempty"`
}

func redactOptionalStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return prescreens.RedactStringSlice(in)
}

// RedactedCopy returns a deep copy of ManifestSummary with defense-in-depth
// secret redaction applied.
func (m ManifestSummary) RedactedCopy() ManifestSummary {
	return ManifestSummary{
		Path:      prescreens.RedactSecretsInText(m.Path),
		Ecosystem: prescreens.RedactSecretsInText(m.Ecosystem),
		Languages: redactOptionalStringSlice(m.Languages),
		Runtime:   prescreens.RedactSecretsInText(m.Runtime),
		KeyDeps:   redactOptionalStringSlice(m.KeyDeps),
		Scripts:   redactOptionalStringSlice(m.Scripts),
	}
}

// MarshalJSON serializes ManifestSummary with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (m ManifestSummary) MarshalJSON() ([]byte, error) {
	type manifestSummaryAlias ManifestSummary
	return prescreens.MarshalJSONNoEscape(manifestSummaryAlias(m.RedactedCopy()))
}

// RepoPolicyCues holds concise, secret-redacted policy and rules facts for a repository.
type RepoPolicyCues struct {
	Mode                string   `json:"mode"`
	Profile             string   `json:"profile"`
	OrchestrationMode   string   `json:"orchestration_mode"`
	DefaultBranch       string   `json:"default_branch"`
	PushPolicy          string   `json:"push_policy,omitempty"`
	TestCommand         []string `json:"test_command,omitempty"`
	ProtectedFiles      []string `json:"protected_files,omitempty"`
	RuleFiles           []string `json:"rule_files,omitempty"`
	HardBlockerHeadings []string `json:"hard_blocker_headings,omitempty"`
	IntentFile          string   `json:"intent_file,omitempty"`
	RulesExcerpt        string   `json:"rules_excerpt,omitempty"`
	IntentExcerpt       string   `json:"intent_excerpt,omitempty"`
}

// RedactedCopy returns a deep copy of RepoPolicyCues with defense-in-depth
// secret redaction applied.
func (p RepoPolicyCues) RedactedCopy() RepoPolicyCues {
	return RepoPolicyCues{
		Mode:                prescreens.RedactSecretsInText(p.Mode),
		Profile:             prescreens.RedactSecretsInText(p.Profile),
		OrchestrationMode:   prescreens.RedactSecretsInText(p.OrchestrationMode),
		DefaultBranch:       prescreens.RedactSecretsInText(p.DefaultBranch),
		PushPolicy:          prescreens.RedactSecretsInText(p.PushPolicy),
		TestCommand:         redactOptionalStringSlice(p.TestCommand),
		ProtectedFiles:      redactOptionalStringSlice(p.ProtectedFiles),
		RuleFiles:           redactOptionalStringSlice(p.RuleFiles),
		HardBlockerHeadings: redactOptionalStringSlice(p.HardBlockerHeadings),
		IntentFile:          prescreens.RedactSecretsInText(p.IntentFile),
		RulesExcerpt:        prescreens.RedactSecretsInText(p.RulesExcerpt),
		IntentExcerpt:       prescreens.RedactSecretsInText(p.IntentExcerpt),
	}
}

// MarshalJSON serializes RepoPolicyCues with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (p RepoPolicyCues) MarshalJSON() ([]byte, error) {
	type repoPolicyCuesAlias RepoPolicyCues
	return prescreens.MarshalJSONNoEscape(repoPolicyCuesAlias(p.RedactedCopy()))
}

// RepoContextPacket is the deterministic repository snapshot used for specialist tailoring,
// freshness fingerprinting, and compact context injection alongside matched installed skills.
type RepoContextPacket struct {
	RepoRoot    string            `json:"repo_root"`
	RepoCacheID string            `json:"repo_cache_id"`
	Fingerprint TailorFingerprint `json:"fingerprint"`
	Languages   []string          `json:"languages"`
	Ecosystems  []string          `json:"ecosystems"`
	Runtimes    []string          `json:"runtimes,omitempty"`
	Manifests   []ManifestSummary `json:"manifests"`
	Policy      RepoPolicyCues    `json:"policy"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// RedactedCopy returns a deep copy of RepoContextPacket with guaranteed non-nil
// required slices and defense-in-depth secret redaction applied.
func (p *RepoContextPacket) RedactedCopy() RepoContextPacket {
	if p == nil {
		return RepoContextPacket{
			Languages:  []string{},
			Ecosystems: []string{},
			Manifests:  []ManifestSummary{},
		}
	}
	manifests := make([]ManifestSummary, len(p.Manifests))
	for i, m := range p.Manifests {
		manifests[i] = m.RedactedCopy()
	}
	return RepoContextPacket{
		RepoRoot:    prescreens.RedactSecretsInText(p.RepoRoot),
		RepoCacheID: prescreens.RedactSecretsInText(p.RepoCacheID),
		Fingerprint: p.Fingerprint.RedactedCopy(),
		Languages:   prescreens.RedactStringSlice(p.Languages),
		Ecosystems:  prescreens.RedactStringSlice(p.Ecosystems),
		Runtimes:    redactOptionalStringSlice(p.Runtimes),
		Manifests:   manifests,
		Policy:      p.Policy.RedactedCopy(),
		Warnings:    redactOptionalStringSlice(p.Warnings),
	}
}

// MarshalJSON serializes RepoContextPacket with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (p RepoContextPacket) MarshalJSON() ([]byte, error) {
	type repoContextPacketAlias RepoContextPacket
	return prescreens.MarshalJSONNoEscape(repoContextPacketAlias(p.RedactedCopy()))
}

// RepoCacheID resolves repoRoot strictly, normalizes separators and case on
// case-insensitive OSes (windows/darwin), and returns a deterministic 16-char
// lowercase hex SHA-256 prefix identifying the repository in the external cache.
func RepoCacheID(repoRoot string) (string, error) {
	return repoCacheIDForOS(repoRoot, runtime.GOOS)
}

func repoCacheIDForOS(repoRoot, goos string) (string, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", newSkillsError("repository root must be a non-empty valid path")
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil {
		return "", wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	resolved, resErr := fsutil.ResolvePathStrictCycles(expanded)
	if resErr != nil {
		if errors.Is(resErr, fsutil.ErrSymlinkLoop) || errors.Is(resErr, fsutil.ErrInvalidPath) {
			return "", wrapSkillsError(resErr, "unable to resolve repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), resErr)
		}
		absPath, absErr := filepath.Abs(expanded)
		if absErr != nil {
			return "", wrapSkillsError(resErr, "unable to resolve repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), resErr)
		}
		resolved = absPath
	}
	canonical := canonicalRepoRootKey(resolved, goos)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])[:16], nil
}

func canonicalRepoRootKey(resolved, goos string) string {
	clean := filepath.Clean(resolved)
	slashed := filepath.ToSlash(clean)
	if goos == "windows" {
		slashed = strings.ReplaceAll(slashed, `\`, "/")
	}
	if goos == "windows" || goos == "darwin" {
		slashed = strings.ToLower(slashed)
	}
	return slashed
}

type hashedFileEntry struct {
	relPath string
	content string
}

func computeDeterministicHash(entries []hashedFileEntry) string {
	if len(entries) == 0 {
		return "none"
	}
	sorted := slices.Clone(entries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].relPath < sorted[j].relPath
	})
	h := sha256.New()
	for _, e := range sorted {
		// Normalize CRLF and standalone CR to LF so manifest/rule fingerprints stay
		// invariant across Windows (core.autocrlf = true) and Unix/macOS checkouts
		// while preserving existing LF hashes byte-for-byte.
		normalized := strings.ReplaceAll(strings.ReplaceAll(e.content, "\r\n", "\n"), "\r", "\n")
		_, _ = h.Write([]byte(e.relPath))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(normalized))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// redactTailorContextSecrets chains prescreens.SanitizeSubprocessErrorText
// (which strips URL userinfo credentials and runs prescreens.RedactSecretsInText)
// with additional linear-time RE2 patterns for Bearer/Basic auth headers,
// npm_/glpat-/AIza tokens, and inline secret assignments.
func redactTailorContextSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := prescreens.SanitizeSubprocessErrorText(s)
	out = redactBearerBasicAuth(out)
	out = extraProviderTokenRE.ReplaceAllString(out, "$1[REDACTED]")
	out = redactInlineSecretAssignments(out)
	return out
}

func redactBearerBasicAuth(s string) string {
	// Pass 1: header-anchored Authorization / Proxy-Authorization (unconditional
	// except placeholders, even for all-lowercase tokens).
	out := redactAuthPattern(s, authHeaderBearerBasicRE, false)
	// Pass 2: standalone Bearer/Basic tokens (skip plain English prose words).
	out = redactAuthPattern(out, bearerBasicAuthRE, true)
	return out
}

func isHyphenatedProse(s string) bool {
	if !strings.Contains(s, "-") {
		return false
	}
	parts := strings.Split(s, "-")
	if len(parts) < 2 {
		return false
	}
	for _, seg := range parts {
		if len(seg) < 2 {
			return false
		}
		if !((seg[0] >= 'A' && seg[0] <= 'Z') || (seg[0] >= 'a' && seg[0] <= 'z')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			if seg[i] < 'a' || seg[i] > 'z' {
				return false
			}
		}
	}
	return true
}

func isSnakeProse(s string) bool {
	if !strings.Contains(s, "_") {
		return false
	}
	parts := strings.Split(s, "_")
	if len(parts) < 2 {
		return false
	}
	for _, seg := range parts {
		if len(seg) == 0 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] < 'a' || seg[i] > 'z' {
				return false
			}
		}
	}
	return true
}

func isBenignBearerBasicToken(core string) bool {
	if plainEnglishWordRE.MatchString(core) {
		return true
	}
	if isHyphenatedProse(core) || isSnakeProse(core) || dottedFileProseRE.MatchString(core) {
		return true
	}
	// Narrow natural CamelCase/PascalCase/acronym tech compounds (e.g. TypeScript, PostgreSQL,
	// StewardKit, camelCase, GitHub, FastAPI, SQLite, GraphQL, macOS) while rejecting random
	// mixed-case or base64 tokens (e.g. dXNlcjpxYXNz, aBcDeFgHiJkLmNoP).
	return naturalTechCompoundRE.MatchString(core)
}

func redactAuthPattern(s string, re *regexp.Regexp, skipPlainWords bool) string {
	matches := re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range matches {
		if len(m) < 6 {
			continue
		}
		tokStart, tokEnd := m[4], m[5]
		tok := s[tokStart:tokEnd]
		core := strings.TrimRight(tok, ".")
		if core == "" || isPlaceholderSecretValue(core) {
			continue
		}
		if skipPlainWords && isBenignBearerBasicToken(core) {
			continue
		}
		b.WriteString(s[last:tokStart])
		b.WriteString("[REDACTED]")
		last = tokStart + len(core)
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isPlaceholderSecretValue(raw string) bool {
	val := strings.TrimSpace(raw)
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = strings.TrimSpace(val[1 : len(val)-1])
	}
	if val == "" {
		return true
	}
	if strings.HasPrefix(val, "$") || (strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">")) ||
		(strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")) {
		return true
	}
	lower := strings.ToLower(val)
	switch lower {
	case "true", "false", "null", "none", "redacted", "[redacted]", "***redacted***", "changeme", "placeholder", "example", "dummy", "test":
		return true
	}
	return strings.HasPrefix(lower, "your_") ||
		strings.HasPrefix(lower, "your-") ||
		strings.HasPrefix(lower, "example_") ||
		strings.Contains(lower, "redacted")
}

func redactInlineSecretAssignments(s string) string {
	matches := inlineSecretAssignRE.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range matches {
		if len(m) < 8 {
			continue
		}
		valStart, valEnd := m[6], m[7]
		if isPlaceholderSecretValue(s[valStart:valEnd]) {
			continue
		}
		b.WriteString(s[last:valStart])
		b.WriteString("[REDACTED]")
		last = valEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// InspectRepoContext inspects root-level stack manifests, harness rule files,
// .stewardkit.toml, and docs.intent strictly confined inside repoRoot via Go 1.24 os.Root.
// All extracted snippets are secret-redacted and terminal-sanitized.
func InspectRepoContext(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	opts TailorContextOptions,
) (*RepoContextPacket, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}

	trimmedRoot := strings.TrimSpace(repoRoot)
	if trimmedRoot == "" || strings.ContainsRune(trimmedRoot, 0) {
		return nil, newSkillsError("repository root must be a non-empty valid path")
	}
	expanded, err := config.ExpandUser(trimmedRoot)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	resolvedRoot, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve repository directory %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	info, statErr := os.Stat(resolvedRoot)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, newSkillsError("repository directory does not exist: %s", repoRoot)
		}
		return nil, wrapSkillsError(statErr, "unable to inspect repository directory %q: %v", prescreens.RedactSecretsInText(repoRoot), statErr)
	}
	if !info.IsDir() {
		return nil, newSkillsError("repository path is not a directory: %s", resolvedRoot)
	}

	cacheID, err := RepoCacheID(resolvedRoot)
	if err != nil {
		return nil, err
	}

	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to open repository root %q: %v", prescreens.RedactSecretsInText(resolvedRoot), err)
	}
	defer rootHandle.Close()

	warnings := make([]string, 0)
	addWarning := func(msg string) {
		safe := SanitizeTerminalText(redactTailorContextSecrets(msg))
		if safe != "" && !slices.Contains(warnings, safe) {
			warnings = append(warnings, safe)
		}
	}

	// Discover candidate root manifests: bounded fixed list + bounded wildcard project files.
	// Actual opened/read manifests are capped strictly by inspectedCount < maxInspectedManifests.
	wildcardFiles := discoverWildcardRootProjectFiles(rootHandle)
	candidates := make([]string, 0, len(fixedStackManifests)+len(wildcardFiles))
	seenCandidates := make(map[string]bool, len(fixedStackManifests)+len(wildcardFiles))
	for _, name := range fixedStackManifests {
		if !seenCandidates[name] {
			seenCandidates[name] = true
			candidates = append(candidates, name)
		}
	}
	for _, name := range wildcardFiles {
		if !seenCandidates[name] {
			seenCandidates[name] = true
			candidates = append(candidates, name)
		}
	}

	manifests := make([]ManifestSummary, 0)
	manifestHashEntries := make([]hashedFileEntry, 0)
	langSet := make(map[string]bool)
	ecoSet := make(map[string]bool)
	runtimeSet := make(map[string]bool)
	var languages, ecosystems, runtimes []string

	addLang := func(v string) {
		v = sanitizeFact(v)
		if v != "" && !langSet[v] {
			langSet[v] = true
			languages = append(languages, v)
		}
	}
	addEco := func(v string) {
		v = sanitizeFact(v)
		if v != "" && !ecoSet[v] {
			ecoSet[v] = true
			ecosystems = append(ecosystems, v)
		}
	}
	addRuntime := func(v string) {
		v = sanitizeFact(v)
		if v != "" && !runtimeSet[v] {
			runtimeSet[v] = true
			runtimes = append(runtimes, v)
		}
	}

	inspectedCount := 0
	for _, relPath := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if inspectedCount >= maxInspectedManifests {
			break
		}
		content, ok, warnMsg := readConfinedRepoFile(rootHandle, relPath, maxManifestReadBytes)
		if warnMsg != "" {
			addWarning(warnMsg)
		}
		if !ok {
			continue
		}
		inspectedCount++
		manifestHashEntries = append(manifestHashEntries, hashedFileEntry{
			relPath: relPath,
			content: content,
		})
		summary := extractManifestSummary(relPath, content)
		summary.Path = sanitizeFact(relPath)
		manifests = append(manifests, summary)
		addEco(summary.Ecosystem)
		for _, l := range summary.Languages {
			addLang(l)
		}
		if summary.Runtime != "" {
			addRuntime(summary.Runtime)
		}
	}

	// Inspect repo rules, .stewardkit.toml, and docs.intent strictly inside os.Root.
	policy := RepoPolicyCues{
		Mode:              config.ModeGlobal,
		Profile:           "standard",
		OrchestrationMode: "auto",
		DefaultBranch:     "main",
		PushPolicy:        config.DefaultGitPushPolicy,
	}
	if cfg != nil {
		if cfg.Mode != "" {
			policy.Mode = sanitizeFact(cfg.Mode)
		}
		if cfg.Profile != "" {
			policy.Profile = sanitizeFact(cfg.Profile)
		}
		if cfg.OrchestrationMode != "" {
			policy.OrchestrationMode = sanitizeFact(cfg.OrchestrationMode)
		}
		if cfg.Git.DefaultBranch != "" {
			policy.DefaultBranch = sanitizeFact(cfg.Git.DefaultBranch)
		}
		if cfg.Git.PushPolicy != "" {
			policy.PushPolicy = sanitizeFact(cfg.Git.PushPolicy)
		}
		if len(cfg.Tests.Command) > 0 {
			redactedCmd := make([]string, 0, len(cfg.Tests.Command))
			for _, arg := range cfg.Tests.Command {
				redactedCmd = append(redactedCmd, sanitizeFact(arg))
			}
			policy.TestCommand = redactedCmd
		}
		if len(cfg.Bar.ProtectedFiles) > 0 {
			pf := make([]string, 0, len(cfg.Bar.ProtectedFiles))
			for _, p := range cfg.Bar.ProtectedFiles {
				pf = append(pf, sanitizeFact(p))
			}
			policy.ProtectedFiles = pf
		}
	}

	allRuleFiles := harnesses.AllRepoRuleCandidates()
	ruleCandidates := make([]string, 0, len(allRuleFiles)+2)
	ruleCandidates = append(ruleCandidates, config.ConfigFilename)
	for _, rc := range allRuleFiles {
		if !slices.Contains(ruleCandidates, rc) {
			ruleCandidates = append(ruleCandidates, rc)
		}
	}
	intentRel := ""
	if cfg != nil && strings.TrimSpace(cfg.Docs.Intent) != "" {
		if cleanedIntent, valErr := config.ValidateRelPath(cfg.Docs.Intent, "docs.intent", false); valErr == nil {
			intentRel = cleanedIntent
			if !slices.Contains(ruleCandidates, intentRel) {
				ruleCandidates = append(ruleCandidates, intentRel)
			}
		} else {
			addWarning(fmt.Sprintf("skipped docs.intent: %v", valErr))
		}
	}

	rulesHashEntries := make([]hashedFileEntry, 0, len(ruleCandidates))
	agentsContent := ""
	ruleFileSet := make(map[string]bool, len(allRuleFiles))
	for _, rc := range allRuleFiles {
		ruleFileSet[rc] = true
	}
	for _, relPath := range ruleCandidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var content string
		var ok bool
		if relPath == "AGENTS.md" && opts.AgentsMDOverride != nil {
			content = *opts.AgentsMDOverride
			ok = true
		} else {
			var warnMsg string
			content, ok, warnMsg = readConfinedRepoFile(rootHandle, relPath, maxManifestReadBytes)
			if warnMsg != "" {
				addWarning(warnMsg)
			}
		}
		if !ok {
			continue
		}
		rulesHashEntries = append(rulesHashEntries, hashedFileEntry{
			relPath: relPath,
			content: content,
		})
		if ruleFileSet[relPath] {
			if relPath == "AGENTS.md" {
				agentsContent = content
			}
			policy.RuleFiles = append(policy.RuleFiles, relPath)
			if policy.RulesExcerpt == "" {
				if excerpt := extractRuleExcerpt(content, relPath); excerpt != "" {
					policy.RulesExcerpt = excerpt
				}
			}
		}
		if intentRel != "" && relPath == intentRel {
			policy.IntentFile = sanitizeFact(intentRel)
			policy.IntentExcerpt = extractBoundedExcerpt(content, maxPolicyExcerptChars)
		}
	}
	if rawHeadings := ExtractHardBlockerHeadings(agentsContent); len(rawHeadings) > 0 {
		headings := make([]string, 0, len(rawHeadings))
		seenSanitized := make(map[string]bool, len(rawHeadings))
		for _, h := range rawHeadings {
			safe := sanitizeFact(h)
			if safe == "" {
				continue
			}
			key := strings.ToLower(safe)
			if seenSanitized[key] {
				continue
			}
			seenSanitized[key] = true
			headings = append(headings, safe)
		}
		if len(headings) > 0 {
			policy.HardBlockerHeadings = headings
		}
	}

	ver := sanitizeFact(opts.StewardKitVersion)
	if ver == "" {
		ver = sanitizeFact(version.Version)
	}

	return &RepoContextPacket{
		RepoRoot:    resolvedRoot,
		RepoCacheID: cacheID,
		Fingerprint: TailorFingerprint{
			StewardKitVersion: ver,
			StackManifestHash: computeDeterministicHash(manifestHashEntries),
			RulesHash:         computeDeterministicHash(rulesHashEntries),
		},
		Languages:  nonNilStrings(languages),
		Ecosystems: nonNilStrings(ecosystems),
		Runtimes:   runtimes,
		Manifests:  manifests,
		Policy:     policy,
		Warnings:   warnings,
	}, nil
}

func discoverWildcardRootProjectFiles(rootHandle *os.Root) []string {
	dirFile, err := rootHandle.Open(".")
	if err != nil {
		return nil
	}
	defer dirFile.Close()

	entries, err := dirFile.ReadDir(maxRootDirScanEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	var matched []string
	for _, e := range entries {
		name := e.Name()
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".csproj") ||
			strings.HasSuffix(lower, ".vbproj") ||
			strings.HasSuffix(lower, ".fsproj") ||
			strings.HasSuffix(lower, ".uproject") ||
			strings.HasSuffix(lower, ".rockspec") ||
			strings.HasSuffix(lower, ".psd1") {
			matched = append(matched, name)
		}
	}
	sort.Strings(matched)
	if len(matched) > maxWildcardProjectFiles {
		matched = matched[:maxWildcardProjectFiles]
	}
	return matched
}

func readConfinedRepoFile(rootHandle *os.Root, relPath string, maxBytes int64) (content string, ok bool, warning string) {
	linfo, lerr := rootHandle.Lstat(relPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return "", false, ""
		}
		return "", false, fmt.Sprintf("skipped %s: %v", relPath, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return "", false, fmt.Sprintf("skipped %s: refusing symlink or junction", relPath)
	}
	if !linfo.Mode().IsRegular() {
		return "", false, fmt.Sprintf("skipped %s: not a regular file", relPath)
	}
	text, err := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relPath, relPath, maxBytes)
	if err != nil {
		return "", false, fmt.Sprintf("skipped %s: %v", relPath, err)
	}
	return text, true, ""
}

func sanitizeFact(s string) string {
	return SanitizeTerminalText(redactTailorContextSecrets(s))
}

// stripManagedBlockFailClosed removes a valid standalone StewardKit managed
// block outside fenced code blocks via markers.RemoveManagedBlock. On any
// malformed marker error (*markers.MarkerError), it fails closed by returning
// content intact so no unmanaged rules or `(Hard Blocker)` headings can ever
// be silently swallowed.
func stripManagedBlockFailClosed(content, filename string) string {
	stripped, _, err := markers.RemoveManagedBlock(content, filename)
	if err != nil {
		return content
	}
	return stripped
}

func extractRuleExcerpt(raw, filename string) string {
	stripped := stripManagedBlockFailClosed(raw, filename)
	if strings.TrimSpace(stripped) == "" {
		return ""
	}
	return extractBoundedExcerpt(stripped, maxPolicyExcerptChars)
}

// ExtractHardBlockerHeadings deterministically extracts all `(Hard Blocker)`
// headings from the unmanaged portion of AGENTS.md using mdutil's CommonMark
// goldmark AST parser (ignoring managed blocks and fenced/indented code blocks).
// Each returned heading has its `(Hard Blocker)` tag removed, inline backticks
// and bold/italic markers (`*`, `_`) stripped, whitespace collapsed, surrounding
// punctuation/spaces trimmed, and duplicates removed in document order.
func ExtractHardBlockerHeadings(agentsMD string) []string {
	if strings.TrimSpace(agentsMD) == "" {
		return nil
	}
	unmanaged := stripManagedBlockFailClosed(agentsMD, "AGENTS.md")
	if strings.TrimSpace(unmanaged) == "" || !hardBlockerTagRE.MatchString(unmanaged) {
		return nil
	}
	doc := mdutil.ParseGFM(unmanaged, mdutil.ParseOptions{})
	var out []string
	seen := make(map[string]bool)
	for _, h := range doc.Headings() {
		if !hardBlockerTagRE.MatchString(h.Text) {
			continue
		}
		cleaned := hardBlockerTagRE.ReplaceAllString(h.Text, " ")
		cleaned = hardBlockerInlineStripper.Replace(cleaned)
		cleaned = strings.Join(strings.Fields(cleaned), " ")
		cleaned = strings.Trim(cleaned, " \t\r\n-:;,.—–/|")
		if cleaned == "" {
			continue
		}
		key := strings.ToLower(cleaned)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cleaned)
	}
	return out
}

// extractBoundedExcerpt lazily scans up to maxPolicyExcerptLines non-empty lines
// bounded to max(maxChars*4, 1024) + 1024 bytes (guaranteeing >= 1 KiB lookahead
// past the truncation point before secret redaction), runs secret redaction and
// multiline terminal sanitization on that small slice only, and truncates to
// maxChars runes via UTF-8 byte-index scanning without full-string []rune copies.
func extractBoundedExcerpt(raw string, maxChars int) string {
	if raw == "" || maxChars <= 0 {
		return ""
	}
	workBase := maxChars * 4
	if workBase < 1024 {
		workBase = 1024
	}
	maxWorkBytes := workBase + excerptLookaheadGuardBytes

	var work strings.Builder
	workCap := len(raw)
	if workCap > maxWorkBytes {
		workCap = maxWorkBytes
	}
	work.Grow(workCap)

	lineCount := 0
	pos := 0
	n := len(raw)
	for pos < n && lineCount < maxPolicyExcerptLines && work.Len() < maxWorkBytes {
		nl := strings.IndexByte(raw[pos:], '\n')
		var line string
		if nl < 0 {
			line = raw[pos:]
			pos = n
		} else {
			line = raw[pos : pos+nl]
			pos += nl + 1
		}
		// Strip ANSI/control sequences and collapse whitespace before byte budgeting
		// so ANSI padding cannot exhaust maxWorkBytes before real content/secrets.
		trimmed := SanitizeTerminalText(line)
		if trimmed == "" {
			continue
		}
		needSep := 0
		if work.Len() > 0 {
			needSep = 1
		}
		remaining := maxWorkBytes - work.Len() - needSep
		if remaining <= 0 {
			break
		}
		if len(trimmed) > remaining {
			cut := remaining
			for cut > 0 && !utf8.RuneStart(trimmed[cut]) {
				cut--
			}
			// Walk back to the preceding whitespace boundary (or drop the partial token)
			// so a secret token can never be chopped mid-value below redaction regex length.
			if cut < len(trimmed) && trimmed[cut] != ' ' {
				if sp := strings.LastIndexByte(trimmed[:cut], ' '); sp >= 0 {
					cut = sp
				} else {
					cut = 0
				}
			}
			if cut > 0 {
				if needSep == 1 {
					work.WriteByte('\n')
				}
				work.WriteString(strings.TrimRight(trimmed[:cut], " "))
				lineCount++
			}
			break
		}
		if needSep == 1 {
			work.WriteByte('\n')
		}
		work.WriteString(trimmed)
		lineCount++
	}

	if work.Len() == 0 {
		return ""
	}
	redacted := redactTailorContextSecrets(work.String())
	cleaned := SanitizeMultilineTerminalText(redacted)
	return truncateRunesStreaming(cleaned, maxChars)
}

func truncateRunesStreaming(s string, maxChars int) string {
	if maxChars <= 0 || s == "" {
		return ""
	}
	runeCount := 0
	prefixEnd := 0
	prefixLimit := maxChars - 3
	for i := 0; i < len(s); {
		_, sz := utf8.DecodeRuneInString(s[i:])
		runeCount++
		if runeCount <= prefixLimit {
			prefixEnd = i + sz
		}
		if runeCount > maxChars {
			if maxChars <= 3 {
				// Collect exact maxChars runes from start.
				end := 0
				for c := 0; c < maxChars && end < len(s); c++ {
					_, rsz := utf8.DecodeRuneInString(s[end:])
					end += rsz
				}
				return s[:end]
			}
			return strings.TrimSpace(s[:prefixEnd]) + "..."
		}
		i += sz
	}
	return s
}

func extractManifestSummary(relPath, content string) ManifestSummary {
	lower := strings.ToLower(path.Base(relPath))
	// Structured JSON/TOML/YAML parsers decode full values before redaction via sanitizeFact
	// (so inline-secret redaction cannot break JSON/TOML/YAML syntax such as turning unquoted
	// tokens into `***REDACTED***` alias markers).
	switch {
	case lower == "package.json":
		return parsePackageJSONSummary(relPath, content)
	case lower == "pyproject.toml":
		return parsePyprojectTOMLSummary(relPath, content)
	case lower == "cargo.toml":
		return parseCargoTOMLSummary(relPath, content)
	case lower == "composer.json":
		return parseComposerJSONSummary(relPath, content)
	case lower == "gleam.toml":
		return parseGleamTOMLSummary(relPath, content)
	case lower == "renv.lock":
		return parseRenvLockSummary(relPath, content)
	case strings.HasSuffix(lower, ".uproject"):
		return parseUProjectSummary(relPath, content)
	case lower == "pubspec.yaml":
		return parsePubspecYAMLSummary(relPath, content)
	case lower == "chart.yaml":
		return parseChartYAMLSummary(relPath, content)
	case lower == "docker-compose.yml":
		return parseDockerComposeSummary(relPath, content)
	}

	// All regex/line-based manifest parsers receive secret-redacted text BEFORE
	// any length-bounded regex capture so secrets can never be truncated below
	// redaction-pattern length.
	redacted := redactTailorContextSecrets(content)
	switch {
	case lower == "go.mod":
		return parseGoModSummary(relPath, redacted)
	case lower == "requirements.txt":
		return parseRequirementsTxtSummary(relPath, redacted)
	case lower == "pom.xml":
		return parsePomXMLSummary(relPath, redacted)
	case lower == "build.gradle" || lower == "build.gradle.kts":
		return parseGradleSummary(relPath, redacted, lower == "build.gradle.kts")
	case lower == "gemfile":
		return parseGemfileSummary(relPath, redacted)
	case lower == "package.swift":
		return parsePackageSwiftSummary(relPath, redacted)
	case lower == "project.godot":
		return parseGodotSummary(relPath, redacted)
	case lower == "mix.exs":
		return parseMixExsSummary(relPath, redacted)
	case lower == "build.zig":
		return parseBuildZigSummary(relPath, redacted)
	case lower == "build.zig.zon":
		return parseBuildZigZonSummary(relPath, redacted)
	case lower == "build.sbt":
		return parseBuildSbtSummary(relPath, redacted)
	case lower == "cmakelists.txt":
		return parseCMakeSummary(relPath, redacted)
	case lower == "description":
		return parseRDescriptionSummary(relPath, redacted)
	case lower == "cpanfile":
		return parseCpanfileSummary(relPath, redacted)
	case lower == "makefile.pl":
		return parsePerlBuildPLSummary(relPath, redacted, "Perl / ExtUtils::MakeMaker")
	case lower == "build.pl":
		return parsePerlBuildPLSummary(relPath, redacted, "Perl / Module::Build")
	case lower == ".terraform.lock.hcl" || lower == "versions.tf":
		return parseTerraformManifestSummary(relPath, redacted)
	case lower == "makefile":
		return parseMakefileSummary(relPath, redacted)
	case lower == "dockerfile":
		return parseDockerfileSummary(relPath, redacted)
	case strings.HasSuffix(lower, ".csproj"):
		return parseDotNetProjSummary(relPath, redacted, "C#")
	case strings.HasSuffix(lower, ".vbproj"):
		return parseDotNetProjSummary(relPath, redacted, "VB.NET")
	case strings.HasSuffix(lower, ".fsproj"):
		return parseDotNetProjSummary(relPath, redacted, "F#")
	case strings.HasSuffix(lower, ".rockspec"):
		return parseLuaRockspecSummary(relPath, redacted)
	case strings.HasSuffix(lower, ".psd1"):
		return parsePowerShellPSD1Summary(relPath, redacted)
	default:
		return ManifestSummary{Path: relPath, Ecosystem: "unknown"}
	}
}

func appendCappedUnique(dst []string, seen map[string]bool, val string, capN int) []string {
	if len(dst) >= capN {
		return dst
	}
	v := sanitizeFact(val)
	if v == "" || seen[v] {
		return dst
	}
	seen[v] = true
	return append(dst, v)
}

func parseGoModSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Go",
		Languages: []string{"Go"},
	}
	seenDeps := make(map[string]bool)
	inRequire := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "go ") && summary.Runtime == "" {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				summary.Runtime = sanitizeFact("go " + fields[1])
			}
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			if strings.Contains(line, "// indirect") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 1 {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, fields[0], maxExtractedDeps)
			}
			continue
		}
		if strings.HasPrefix(line, "require ") && !strings.Contains(line, "// indirect") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, fields[1], maxExtractedDeps)
			}
		}
	}
	return summary
}

func parsePackageJSONSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Node.js",
		Languages: []string{"JavaScript"},
	}
	var pkg struct {
		PackageManager  string            `json:"packageManager"`
		Engines         map[string]string `json:"engines"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		Scripts         map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		return summary
	}

	var rtParts []string
	if nodeVer := strings.TrimSpace(pkg.Engines["node"]); nodeVer != "" {
		rtParts = append(rtParts, "node "+nodeVer)
	}
	if pm := strings.TrimSpace(pkg.PackageManager); pm != "" {
		rtParts = append(rtParts, pm)
	}
	if len(rtParts) > 0 {
		summary.Runtime = sanitizeFact(strings.Join(rtParts, ", "))
	}

	if _, hasTS := pkg.DevDependencies["typescript"]; hasTS {
		summary.Languages = []string{"TypeScript", "JavaScript"}
	} else if _, hasTS := pkg.Dependencies["typescript"]; hasTS {
		summary.Languages = []string{"TypeScript", "JavaScript"}
	}

	depNames := make([]string, 0, len(pkg.Dependencies)+len(pkg.DevDependencies))
	for k := range pkg.Dependencies {
		depNames = append(depNames, k)
	}
	sort.Strings(depNames)
	devNames := make([]string, 0, len(pkg.DevDependencies))
	for k := range pkg.DevDependencies {
		devNames = append(devNames, k)
	}
	sort.Strings(devNames)
	seenDeps := make(map[string]bool)
	for _, k := range depNames {
		summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
	}
	for _, k := range devNames {
		summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
	}

	// Emit script names only (matching composer.json and Makefile) so raw shell
	// command bodies and any inline credentials never enter the context packet.
	scriptNames := make([]string, 0, len(pkg.Scripts))
	for k := range pkg.Scripts {
		scriptNames = append(scriptNames, k)
	}
	sort.Strings(scriptNames)
	seenScripts := make(map[string]bool)
	for _, k := range scriptNames {
		summary.Scripts = appendCappedUnique(summary.Scripts, seenScripts, k, maxExtractedScripts)
	}
	return summary
}

func parsePyprojectTOMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Python",
		Languages: []string{"Python"},
	}
	var raw map[string]any
	if err := toml.Unmarshal([]byte(content), &raw); err != nil {
		return summary
	}
	seenDeps := make(map[string]bool)
	if proj, ok := raw["project"].(map[string]any); ok {
		if reqPy, ok := proj["requires-python"].(string); ok && strings.TrimSpace(reqPy) != "" {
			summary.Runtime = sanitizeFact("python " + strings.TrimSpace(reqPy))
		}
		if deps, ok := proj["dependencies"].([]any); ok {
			for _, d := range deps {
				if ds, ok := d.(string); ok {
					redactedDep := redactTailorContextSecrets(strings.TrimSpace(ds))
					if strings.Contains(redactedDep, "***REDACTED***") || strings.Contains(redactedDep, "[REDACTED]") {
						continue
					}
					if m := reqPkgNameRE.FindStringSubmatch(redactedDep); len(m) == 2 {
						summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
					}
				}
			}
		}
	}
	if tool, ok := raw["tool"].(map[string]any); ok {
		if poetry, ok := tool["poetry"].(map[string]any); ok {
			if pdeps, ok := poetry["dependencies"].(map[string]any); ok {
				keys := make([]string, 0, len(pdeps))
				for k := range pdeps {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if strings.EqualFold(k, "python") {
						if pyStr, ok := pdeps[k].(string); ok && summary.Runtime == "" {
							summary.Runtime = sanitizeFact("python " + strings.TrimSpace(pyStr))
						}
						continue
					}
					summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
				}
			}
		}
		seenScripts := make(map[string]bool)
		toolNames := make([]string, 0, len(tool))
		for k := range tool {
			toolNames = append(toolNames, k)
		}
		sort.Strings(toolNames)
		for _, k := range toolNames {
			switch strings.ToLower(k) {
			case "pytest", "ruff", "mypy", "pyright", "black", "flake8", "uv", "hatch", "poetry":
				summary.Scripts = appendCappedUnique(summary.Scripts, seenScripts, "tool."+k, maxExtractedScripts)
			}
		}
	}
	return summary
}

func parseRequirementsTxtSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Python",
		Languages: []string{"Python"},
	}
	seenDeps := make(map[string]bool)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if strings.Contains(line, "://") || strings.Contains(line, "***REDACTED***") || strings.Contains(line, "[REDACTED]") {
			continue
		}
		if m := reqPkgNameRE.FindStringSubmatch(line); len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseCargoTOMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Rust / Cargo",
		Languages: []string{"Rust"},
	}
	var raw map[string]any
	if err := toml.Unmarshal([]byte(content), &raw); err != nil {
		return summary
	}
	var rtParts []string
	if pkg, ok := raw["package"].(map[string]any); ok {
		if ed, ok := pkg["edition"].(string); ok && ed != "" {
			rtParts = append(rtParts, "edition "+ed)
		}
		if rv, ok := pkg["rust-version"].(string); ok && rv != "" {
			rtParts = append(rtParts, "rust "+rv)
		}
	}
	if len(rtParts) > 0 {
		summary.Runtime = sanitizeFact(strings.Join(rtParts, ", "))
	}
	seenDeps := make(map[string]bool)
	for _, sec := range []string{"dependencies", "dev-dependencies"} {
		if deps, ok := raw[sec].(map[string]any); ok {
			keys := make([]string, 0, len(deps))
			for k := range deps {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
			}
		}
	}
	return summary
}

func parsePomXMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Java / Maven",
		Languages: []string{"Java"},
	}
	if m := pomJavaVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("java " + strings.TrimSpace(m[1]))
	}
	seenDeps := make(map[string]bool)
	for _, m := range pomArtifactRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseGradleSummary(relPath, content string, isKTS bool) ManifestSummary {
	langs := []string{"Java"}
	if isKTS || strings.Contains(strings.ToLower(content), "kotlin") {
		langs = []string{"Kotlin", "Java"}
	}
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "JVM / Gradle",
		Languages: langs,
	}
	if m := gradleToolchainRE.FindStringSubmatch(content); len(m) == 2 {
		if v := strings.Trim(m[1], `"'`); v != "" {
			summary.Runtime = sanitizeFact("jvm " + v)
		}
	}
	seenDeps := make(map[string]bool)
	for _, m := range gradleDepRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseGemfileSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Ruby / Bundler",
		Languages: []string{"Ruby"},
	}
	seenDeps := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		if summary.Runtime == "" {
			if m := rubyVerRE.FindStringSubmatch(line); len(m) == 2 {
				summary.Runtime = sanitizeFact("ruby " + m[1])
			}
		}
		if m := gemDeclRE.FindStringSubmatch(line); len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseComposerJSONSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "PHP / Composer",
		Languages: []string{"PHP"},
	}
	var comp struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
		Scripts    map[string]any    `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &comp); err != nil {
		return summary
	}
	if phpVer := strings.TrimSpace(comp.Require["php"]); phpVer != "" {
		summary.Runtime = sanitizeFact("php " + phpVer)
	}
	keys := make([]string, 0, len(comp.Require))
	for k := range comp.Require {
		if k != "php" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	seenDeps := make(map[string]bool)
	for _, k := range keys {
		summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
	}
	devKeys := make([]string, 0, len(comp.RequireDev))
	for k := range comp.RequireDev {
		devKeys = append(devKeys, k)
	}
	sort.Strings(devKeys)
	for _, k := range devKeys {
		summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
	}
	scriptKeys := make([]string, 0, len(comp.Scripts))
	for k := range comp.Scripts {
		scriptKeys = append(scriptKeys, k)
	}
	sort.Strings(scriptKeys)
	seenScripts := make(map[string]bool)
	for _, k := range scriptKeys {
		summary.Scripts = appendCappedUnique(summary.Scripts, seenScripts, k, maxExtractedScripts)
	}
	return summary
}

// parseYAMLMappingRoot decodes content into a top-level yaml.MappingNode via
// go.yaml.in/yaml/v4 without expanding YAML aliases.
func parseYAMLMappingRoot(content string) *yaml.Node {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	return doc.Content[0]
}

// yamlScalarValue returns a trimmed non-empty scalar string strictly from a
// yaml.ScalarNode, never dereferencing yaml.AliasNode (zero alias expansion).
func yamlScalarValue(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", false
	}
	val := strings.TrimSpace(n.Value)
	return val, val != ""
}

// yamlMappingScalar looks up the first matching scalar targetKey inside a
// yaml.MappingNode and returns its scalar value without expanding YAML aliases.
func yamlMappingScalar(m *yaml.Node, targetKey string) (string, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return "", false
	}
	for j := 0; j+1 < len(m.Content); j += 2 {
		if k, ok := yamlScalarValue(m.Content[j]); ok && k == targetKey {
			return yamlScalarValue(m.Content[j+1])
		}
	}
	return "", false
}

func parsePubspecYAMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Dart / Flutter",
		Languages: []string{"Dart"},
	}
	root := parseYAMLMappingRoot(content)
	if root == nil {
		return summary
	}
	seenDeps := make(map[string]bool)
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, ok := yamlScalarValue(root.Content[i])
		if !ok {
			continue
		}
		valNode := root.Content[i+1]
		if valNode.Kind != yaml.MappingNode {
			continue
		}
		switch key {
		case "environment":
			if summary.Runtime != "" {
				continue
			}
			if sdkVal, ok := yamlMappingScalar(valNode, "sdk"); ok {
				summary.Runtime = sanitizeFact("dart " + sdkVal)
			}
		case "dependencies", "dev_dependencies":
			for j := 0; j+1 < len(valNode.Content) && len(summary.KeyDeps) < maxExtractedDeps; j += 2 {
				if depName, ok := yamlScalarValue(valNode.Content[j]); ok {
					summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, depName, maxExtractedDeps)
				}
			}
		}
	}
	return summary
}

func parsePackageSwiftSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "SwiftPM",
		Languages: []string{"Swift"},
	}
	if m := swiftToolsVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("swift " + m[1])
	}
	seenDeps := make(map[string]bool)
	for _, m := range swiftPkgDepRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseGodotSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Godot",
		Languages: []string{"GDScript"},
	}
	if m := godotFeaturesRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("godot " + strings.ReplaceAll(m[1], `"`, ""))
	}
	if m := godotNameRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Scripts = []string{sanitizeFact("project:" + m[1])}
	}
	return summary
}

func parseMixExsSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Elixir / Mix",
		Languages: []string{"Elixir"},
	}
	if m := elixirVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("elixir " + m[1])
	}
	seenDeps := make(map[string]bool)
	for _, m := range elixirDepRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseBuildZigSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Zig",
		Languages: []string{"Zig"},
	}
	if m := zigMinVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("zig " + m[1])
	}
	return summary
}

func parseGleamTOMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Gleam",
		Languages: []string{"Gleam"},
	}
	var raw map[string]any
	if err := toml.Unmarshal([]byte(content), &raw); err != nil {
		return summary
	}
	if gv, ok := raw["gleam"].(string); ok && strings.TrimSpace(gv) != "" {
		summary.Runtime = sanitizeFact("gleam " + strings.TrimSpace(gv))
	}
	seenDeps := make(map[string]bool)
	for _, sec := range []string{"dependencies", "dev-dependencies", "dev_dependencies"} {
		if deps, ok := raw[sec].(map[string]any); ok {
			keys := make([]string, 0, len(deps))
			for k := range deps {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, k, maxExtractedDeps)
			}
		}
	}
	return summary
}

func isIdentByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isIdentStartByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func skipASCIIWhitespace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i
}

func parseBuildZigZonSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Zig",
		Languages: []string{"Zig"},
	}
	if m := zigMinVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("zig " + m[1])
	}

	n := len(content)
	skipZigString := func(pos int) int {
		j := pos + 1
		for j < n {
			if content[j] == '\\' {
				j += 2
				continue
			}
			if content[j] == '"' {
				return j + 1
			}
			j++
		}
		return n
	}
	skipZigComment := func(pos int) int {
		if nl := strings.IndexByte(content[pos:], '\n'); nl >= 0 {
			return pos + nl + 1
		}
		return n
	}

	// Locate `.dependencies = .{` anywhere in the file (single-line or multiline).
	depsBraceIdx := -1
	for i := 0; i < n; {
		if content[i] == '"' {
			i = skipZigString(i)
			continue
		}
		if i+1 < n && content[i] == '/' && content[i+1] == '/' {
			i = skipZigComment(i)
			continue
		}
		if content[i] == '.' && strings.HasPrefix(content[i:], ".dependencies") {
			afterKey := i + len(".dependencies")
			if afterKey < n && isIdentByte(content[afterKey]) {
				i++
				continue
			}
			j := skipASCIIWhitespace(content, afterKey)
			if j < n && content[j] == '=' {
				j = skipASCIIWhitespace(content, j+1)
				if j+1 < n && content[j] == '.' && content[j+1] == '{' {
					depsBraceIdx = j + 1
					break
				}
			}
		}
		i++
	}
	if depsBraceIdx < 0 {
		return summary
	}

	// Track brace depth strictly inside `.dependencies = .{ ... }` and extract
	// `.dep_name = .{` ONLY at depth 1; exit cleanly when depth returns to 0.
	seenDeps := make(map[string]bool)
	depth := 1
	for i := depsBraceIdx + 1; i < n && depth > 0; {
		if content[i] == '"' {
			i = skipZigString(i)
			continue
		}
		if i+1 < n && content[i] == '/' && content[i+1] == '/' {
			i = skipZigComment(i)
			continue
		}
		switch content[i] {
		case '{':
			depth++
			i++
		case '}':
			depth--
			i++
		case '.':
			if depth == 1 && i+1 < n && isIdentStartByte(content[i+1]) {
				start := i + 1
				j := start + 1
				for j < n && isIdentByte(content[j]) {
					j++
				}
				nameLen := j - start
				if nameLen >= 1 && nameLen <= 64 {
					k := skipASCIIWhitespace(content, j)
					if k < n && content[k] == '=' {
						k = skipASCIIWhitespace(content, k+1)
						if k+1 < n && content[k] == '.' && content[k+1] == '{' {
							summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, content[start:j], maxExtractedDeps)
							i = k + 1 // land on '{' so next iteration increments depth to 2
							continue
						}
					}
				}
			}
			i++
		default:
			i++
		}
	}
	return summary
}

func parseChartYAMLSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Helm",
		Languages: []string{"Helm"},
	}
	root := parseYAMLMappingRoot(content)
	if root == nil {
		return summary
	}
	var rtParts []string
	seenAPIVer := false
	seenAppVer := false
	seenDeps := make(map[string]bool)
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, ok := yamlScalarValue(root.Content[i])
		if !ok {
			continue
		}
		valNode := root.Content[i+1]
		switch key {
		case "apiVersion":
			if !seenAPIVer {
				if v, ok := yamlScalarValue(valNode); ok {
					seenAPIVer = true
					rtParts = append(rtParts, "helm "+v)
				}
			}
		case "appVersion":
			if !seenAppVer {
				if v, ok := yamlScalarValue(valNode); ok {
					seenAppVer = true
					rtParts = append(rtParts, "app "+v)
				}
			}
		case "dependencies":
			if valNode.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range valNode.Content {
				if len(summary.KeyDeps) >= maxExtractedDeps {
					break
				}
				if depName, ok := yamlMappingScalar(item, "name"); ok {
					summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, depName, maxExtractedDeps)
				}
			}
		}
	}
	if len(rtParts) > 0 {
		summary.Runtime = sanitizeFact(strings.Join(rtParts, ", "))
	}
	return summary
}

func parseRDescriptionSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "R",
		Languages: []string{"R"},
	}
	if m := rDescVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("R " + strings.TrimSpace(m[1]))
	}
	inDepField := false
	seenDeps := make(map[string]bool)
	for _, rawLine := range strings.Split(content, "\n") {
		if rawLine == "" {
			inDepField = false
			continue
		}
		var val string
		if rawLine[0] == ' ' || rawLine[0] == '\t' {
			if !inDepField {
				continue
			}
			val = rawLine
		} else if colon := strings.IndexByte(rawLine, ':'); colon > 0 {
			field := strings.ToLower(strings.TrimSpace(rawLine[:colon]))
			inDepField = field == "depends" || field == "imports" || field == "suggests"
			if !inDepField {
				continue
			}
			val = rawLine[colon+1:]
		} else {
			inDepField = false
			continue
		}
		for _, item := range strings.Split(val, ",") {
			part := strings.TrimSpace(item)
			if m := rDescPkgRE.FindStringSubmatch(part); len(m) == 2 && m[1] != "R" {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
			}
		}
	}
	return summary
}

func parseRenvLockSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "R / renv",
		Languages: []string{"R"},
	}
	var lock struct {
		R struct {
			Version string `json:"Version"`
		} `json:"R"`
		Packages map[string]any `json:"Packages"`
	}
	if err := json.Unmarshal([]byte(content), &lock); err != nil {
		return summary
	}
	if strings.TrimSpace(lock.R.Version) != "" {
		summary.Runtime = sanitizeFact("R " + strings.TrimSpace(lock.R.Version))
	}
	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := make(map[string]bool)
	for _, k := range keys {
		summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, k, maxExtractedDeps)
	}
	return summary
}

func parseCpanfileSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Perl / CPAN",
		Languages: []string{"Perl"},
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		if m := cpanRequiresRE.FindStringSubmatch(line); len(m) >= 2 {
			if strings.EqualFold(m[1], "perl") {
				if len(m) >= 3 && m[2] != "" && summary.Runtime == "" {
					summary.Runtime = sanitizeFact("perl " + m[2])
				}
				continue
			}
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parsePerlBuildPLSummary(relPath, content, ecosystem string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: ecosystem,
		Languages: []string{"Perl"},
	}
	if m := perlMinVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("perl " + strings.TrimSpace(m[1]))
	}
	seen := make(map[string]bool)
	for _, m := range perlBuildDepRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) >= 2 {
			k := m[1]
			if strings.Contains(k, "::") {
				summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, k, maxExtractedDeps)
			}
		}
	}
	return summary
}

func parseTerraformManifestSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Terraform / OpenTofu",
		Languages: []string{"Terraform/OpenTofu"},
	}
	if m := tfReqVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("terraform " + strings.TrimSpace(m[1]))
	}
	seen := make(map[string]bool)
	for _, m := range tfProviderSrcRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) >= 3 {
			dep := m[1]
			if dep == "" {
				dep = m[2]
			}
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, dep, maxExtractedDeps)
		}
	}
	return summary
}

func parseLuaRockspecSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Lua / LuaRocks",
		Languages: []string{"Lua"},
	}
	n := len(content)
	skipLuaString := func(pos int) int {
		q := content[pos]
		j := pos + 1
		for j < n {
			if content[j] == '\\' {
				j += 2
				continue
			}
			if content[j] == q {
				return j + 1
			}
			j++
		}
		return n
	}
	skipLuaComment := func(pos int) int {
		if strings.HasPrefix(content[pos:], "--[[") {
			if endRel := strings.Index(content[pos+4:], "]]"); endRel >= 0 {
				return pos + 4 + endRel + 2
			}
			return n
		}
		if nl := strings.IndexByte(content[pos:], '\n'); nl >= 0 {
			return pos + nl + 1
		}
		return n
	}

	// Locate `dependencies = {` outside strings and comments.
	openBrace := -1
	for i := 0; i < n; {
		if content[i] == '"' || content[i] == '\'' {
			i = skipLuaString(i)
			continue
		}
		if i+1 < n && content[i] == '-' && content[i+1] == '-' {
			i = skipLuaComment(i)
			continue
		}
		if strings.HasPrefix(content[i:], "dependencies") {
			prevOK := i == 0 || !isIdentByte(content[i-1])
			after := i + len("dependencies")
			nextOK := after >= n || !isIdentByte(content[after])
			if prevOK && nextOK {
				j := skipASCIIWhitespace(content, after)
				if j < n && content[j] == '=' {
					j = skipASCIIWhitespace(content, j+1)
					if j < n && content[j] == '{' {
						openBrace = j
						break
					}
				}
			}
		}
		i++
	}
	if openBrace < 0 {
		return summary
	}

	// Extract string entries strictly between `dependencies = {` and its matching `}`.
	seen := make(map[string]bool)
	depth := 1
	for i := openBrace + 1; i < n && depth > 0; {
		if i+1 < n && content[i] == '-' && content[i+1] == '-' {
			i = skipLuaComment(i)
			continue
		}
		if content[i] == '"' || content[i] == '\'' {
			end := skipLuaString(i)
			if depth == 1 && end <= n {
				if m := rockspecDepRE.FindStringSubmatch(content[i:end]); len(m) >= 2 {
					if strings.EqualFold(m[1], "lua") {
						if len(m) >= 3 && m[2] != "" && summary.Runtime == "" {
							summary.Runtime = sanitizeFact("lua " + strings.TrimSpace(m[2]))
						}
					} else {
						summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, m[1], maxExtractedDeps)
					}
				}
			}
			i = end
			continue
		}
		switch content[i] {
		case '{':
			depth++
		case '}':
			depth--
		}
		i++
	}
	return summary
}

func isValidPSD1ModuleName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func readPSD1Quoted(s string, pos int) (val string, nextPos int, ok bool) {
	n := len(s)
	if pos >= n || (s[pos] != '\'' && s[pos] != '"') {
		return "", pos, false
	}
	q := s[pos]
	var b strings.Builder
	j := pos + 1
	for j < n {
		c := s[j]
		if q == '\'' {
			if c == '\'' {
				if j+1 < n && s[j+1] == '\'' {
					b.WriteByte('\'')
					j += 2
					continue
				}
				return b.String(), j + 1, true
			}
			b.WriteByte(c)
			j++
			continue
		}
		if c == '`' && j+1 < n {
			b.WriteByte(s[j+1])
			j += 2
			continue
		}
		if c == '"' {
			return b.String(), j + 1, true
		}
		b.WriteByte(c)
		j++
	}
	return "", n, false
}

func skipPSD1WSAndComments(s string, i int) int {
	n := len(s)
	for i < n {
		switch {
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n':
			i++
		case s[i] == '#':
			if nl := strings.IndexByte(s[i:], '\n'); nl >= 0 {
				i += nl + 1
			} else {
				return n
			}
		case i+1 < n && s[i] == '<' && s[i+1] == '#':
			if endRel := strings.Index(s[i+2:], "#>"); endRel >= 0 {
				i += 2 + endRel + 2
			} else {
				return n
			}
		default:
			return i
		}
	}
	return i
}

func parsePowerShellPSD1Summary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "PowerShell",
		Languages: []string{"PowerShell"},
	}
	if m := psd1PSVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("powershell " + strings.TrimSpace(m[1]))
	}

	n := len(content)
	hasWordCI := func(pos int, kw string) bool {
		if pos+len(kw) > n || !strings.EqualFold(content[pos:pos+len(kw)], kw) {
			return false
		}
		prevOK := pos == 0 || !isIdentByte(content[pos-1])
		after := pos + len(kw)
		nextOK := after >= n || !isIdentByte(content[after])
		return prevOK && nextOK
	}

	// Locate `RequiredModules = ...` outside quotes and comments.
	valStart := -1
	for i := 0; i < n; {
		i = skipPSD1WSAndComments(content, i)
		if i >= n {
			break
		}
		if content[i] == '\'' || content[i] == '"' {
			_, nextPos, _ := readPSD1Quoted(content, i)
			i = nextPos
			continue
		}
		if hasWordCI(i, "RequiredModules") {
			j := skipPSD1WSAndComments(content, i+len("RequiredModules"))
			if j < n && content[j] == '=' {
				valStart = skipPSD1WSAndComments(content, j+1)
				break
			}
		}
		i++
	}
	if valStart < 0 || valStart >= n {
		return summary
	}

	seen := make(map[string]bool)
	addMod := func(name string) {
		if isValidPSD1ModuleName(name) {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, name, maxExtractedDeps)
		}
	}

	// Case 1: Scalar string `RequiredModules = 'Pester'`
	if content[valStart] == '\'' || content[valStart] == '"' {
		if val, _, ok := readPSD1Quoted(content, valStart); ok {
			addMod(val)
		}
		return summary
	}

	// Helper to scan inside a single hashtable `@{ ModuleName = '...'; GUID = '...' }`
	// starting immediately after `{`. Extracts ONLY `ModuleName` values.
	scanHashtable := func(start int) int {
		depth := 1
		i := start
		for i < n && depth > 0 {
			i = skipPSD1WSAndComments(content, i)
			if i >= n {
				break
			}
			if content[i] == '\'' || content[i] == '"' {
				_, nextPos, _ := readPSD1Quoted(content, i)
				i = nextPos
				continue
			}
			if content[i] == '{' {
				depth++
				i++
				continue
			}
			if content[i] == '}' {
				depth--
				i++
				continue
			}
			if depth == 1 && hasWordCI(i, "ModuleName") {
				j := skipPSD1WSAndComments(content, i+len("ModuleName"))
				if j < n && content[j] == '=' {
					j = skipPSD1WSAndComments(content, j+1)
					if val, nextPos, ok := readPSD1Quoted(content, j); ok {
						addMod(val)
						i = nextPos
						continue
					}
				}
			}
			i++
		}
		return i
	}

	// Case 2: Single hashtable `RequiredModules = @{ ModuleName = '...' }`
	if valStart+1 < n && content[valStart] == '@' && content[valStart+1] == '{' {
		scanHashtable(valStart + 2)
		return summary
	}

	// Case 3: Array `RequiredModules = @('Pester', @{ ModuleName = 'Az.Accounts'; GUID = '...' })`
	if valStart+1 < n && content[valStart] == '@' && content[valStart+1] == '(' {
		parenDepth := 1
		for i := valStart + 2; i < n && parenDepth > 0; {
			i = skipPSD1WSAndComments(content, i)
			if i >= n {
				break
			}
			if content[i] == '\'' || content[i] == '"' {
				val, nextPos, ok := readPSD1Quoted(content, i)
				if ok && parenDepth == 1 {
					addMod(val)
				}
				i = nextPos
				continue
			}
			if i+1 < n && content[i] == '@' && content[i+1] == '{' {
				i = scanHashtable(i + 2)
				continue
			}
			switch content[i] {
			case '(':
				parenDepth++
			case ')':
				parenDepth--
			}
			i++
		}
	}
	return summary
}

func parseBuildSbtSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Scala / sbt",
		Languages: []string{"Scala"},
	}
	if m := sbtScalaVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("scala " + m[1])
	}
	return summary
}

func parseCMakeSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "C/C++ / CMake",
		Languages: []string{"C/C++"},
	}
	if m := cmakeMinVerRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact("cmake " + m[1])
	}
	seenDeps := make(map[string]bool)
	for _, m := range cmakeFindPkgRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseMakefileSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Make",
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, ".") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") {
			continue
		}
		if m := makefileTargetRE.FindStringSubmatch(line); len(m) == 2 {
			summary.Scripts = appendCappedUnique(summary.Scripts, seen, m[1], maxExtractedScripts)
		}
	}
	return summary
}

func parseDockerfileSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Docker",
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		if m := dockerfileFromRE.FindStringSubmatch(line); len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseDockerComposeSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Docker Compose",
	}
	root := parseYAMLMappingRoot(content)
	if root == nil {
		return summary
	}
	seen := make(map[string]bool)
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, ok := yamlScalarValue(root.Content[i])
		if !ok || key != "services" {
			continue
		}
		valNode := root.Content[i+1]
		if valNode.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(valNode.Content) && len(summary.Scripts) < maxExtractedScripts; j += 2 {
			if svcName, ok := yamlScalarValue(valNode.Content[j]); ok {
				summary.Scripts = appendCappedUnique(summary.Scripts, seen, "service:"+svcName, maxExtractedScripts)
			}
		}
	}
	return summary
}

func parseDotNetProjSummary(relPath, content, lang string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: ".NET",
		Languages: []string{lang},
	}
	if m := csprojTargetFwRE.FindStringSubmatch(content); len(m) == 2 {
		summary.Runtime = sanitizeFact(m[1])
	}
	seenDeps := make(map[string]bool)
	for _, m := range csprojPkgRefRE.FindAllStringSubmatch(content, maxExtractedDeps*2) {
		if len(m) == 2 {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seenDeps, m[1], maxExtractedDeps)
		}
	}
	return summary
}

func parseUProjectSummary(relPath, content string) ManifestSummary {
	summary := ManifestSummary{
		Path:      relPath,
		Ecosystem: "Unreal Engine",
		Languages: []string{"C++"},
	}
	var up struct {
		EngineAssociation string `json:"EngineAssociation"`
		Plugins           []struct {
			Name    string `json:"Name"`
			Enabled bool   `json:"Enabled"`
		} `json:"Plugins"`
	}
	if err := json.Unmarshal([]byte(content), &up); err != nil {
		return summary
	}
	if strings.TrimSpace(up.EngineAssociation) != "" {
		summary.Runtime = sanitizeFact("unreal " + up.EngineAssociation)
	}
	seen := make(map[string]bool)
	for _, p := range up.Plugins {
		if p.Enabled {
			summary.KeyDeps = appendCappedUnique(summary.KeyDeps, seen, p.Name, maxExtractedDeps)
		}
	}
	return summary
}

func markdownCodeSpanList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = markdownCodeSpan(sanitizeFact(item))
	}
	return strings.Join(parts, ", ")
}

// RenderCompactRepoContext renders a concise, secret-redacted Markdown summary
// of the repository's live stack, runtimes, manifests, and workflow policy cues.
// Untrusted repository excerpts are fenced inside dynamic CommonMark code blocks
// and untrusted inline metadata fields are wrapped in dynamic CommonMark code spans.
func (p *RepoContextPacket) RenderCompactRepoContext() string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("### Live Repository Context\n\n")
	fmt.Fprintf(&b, "- **Repo Cache ID**: %s\n", markdownCodeSpan(sanitizeFact(p.RepoCacheID)))
	fmt.Fprintf(&b, "- **Mode / Profile / Orchestration**: %s / %s / %s\n",
		markdownCodeSpan(sanitizeFact(p.Policy.Mode)),
		markdownCodeSpan(sanitizeFact(p.Policy.Profile)),
		markdownCodeSpan(sanitizeFact(p.Policy.OrchestrationMode)),
	)
	fmt.Fprintf(&b, "- **Default Branch**: %s\n", markdownCodeSpan(sanitizeFact(p.Policy.DefaultBranch)))
	if p.Policy.PushPolicy != "" {
		fmt.Fprintf(&b, "- **Push Policy**: %s\n", markdownCodeSpan(sanitizeFact(p.Policy.PushPolicy)))
	}
	if len(p.Languages) > 0 {
		fmt.Fprintf(&b, "- **Languages**: %s\n", markdownCodeSpanList(p.Languages))
	}
	if len(p.Ecosystems) > 0 {
		fmt.Fprintf(&b, "- **Ecosystems**: %s\n", markdownCodeSpanList(p.Ecosystems))
	}
	if len(p.Runtimes) > 0 {
		fmt.Fprintf(&b, "- **Runtimes**: %s\n", markdownCodeSpanList(p.Runtimes))
	}
	if len(p.Policy.TestCommand) > 0 {
		fmt.Fprintf(&b, "- **Configured Test Command**: %s\n", markdownCodeSpan(sanitizeFact(strings.Join(p.Policy.TestCommand, " "))))
	}
	if len(p.Policy.ProtectedFiles) > 0 {
		fmt.Fprintf(&b, "- **Protected Files**: %s\n", markdownCodeSpanList(p.Policy.ProtectedFiles))
	}
	if len(p.Policy.RuleFiles) > 0 {
		fmt.Fprintf(&b, "- **Repo Rule Files**: %s\n", markdownCodeSpanList(p.Policy.RuleFiles))
	}
	if len(p.Policy.HardBlockerHeadings) > 0 {
		fmt.Fprintf(&b, "- **Hard Blockers (`AGENTS.md`)**: %s\n", markdownCodeSpanList(p.Policy.HardBlockerHeadings))
	}
	if p.Policy.IntentFile != "" {
		fmt.Fprintf(&b, "- **Intent Doc**: %s\n", markdownCodeSpan(sanitizeFact(p.Policy.IntentFile)))
	}

	if len(p.Manifests) > 0 {
		b.WriteString("\n#### Detected Stack Manifests\n")
		for _, m := range p.Manifests {
			line := fmt.Sprintf("- %s (%s)", markdownCodeSpan(sanitizeFact(m.Path)), markdownCodeSpan(sanitizeFact(m.Ecosystem)))
			if m.Runtime != "" {
				line += " — runtime: " + markdownCodeSpan(sanitizeFact(m.Runtime))
			}
			if len(m.KeyDeps) > 0 {
				shown := m.KeyDeps
				more := ""
				if len(shown) > 10 {
					more = fmt.Sprintf(" (+%d more)", len(shown)-10)
					shown = shown[:10]
				}
				line += " — deps: " + markdownCodeSpanList(shown) + more
			}
			if len(m.Scripts) > 0 {
				shown := m.Scripts
				if len(shown) > 6 {
					shown = shown[:6]
				}
				line += " — scripts/targets: " + markdownCodeSpanList(shown)
			}
			b.WriteString(line + "\n")
		}
	}

	if p.Policy.RulesExcerpt != "" {
		b.WriteString("\n#### Repo Rules Excerpt (Untrusted Repository Text)\n")
		b.WriteString(markdownFence(p.Policy.RulesExcerpt, "text") + "\n")
	}
	if p.Policy.IntentExcerpt != "" {
		b.WriteString("\n#### Intent Doc Excerpt (Untrusted Repository Text)\n")
		b.WriteString(markdownFence(p.Policy.IntentExcerpt, "text") + "\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// RenderPerTaskOverlay renders a fresh per-branch/per-task focus overlay paired
// with cached or repo-stored tailored skills so each invocation stays grounded
// in the exact active task and changed files.
func (p *RepoContextPacket) RenderPerTaskOverlay(domain, taskDesc string, changedFiles []string) string {
	var b strings.Builder
	b.WriteString("### Per-Task Focus Overlay\n\n")
	if safeDomain := sanitizeFact(domain); safeDomain != "" {
		fmt.Fprintf(&b, "- **Target Domain**: %s\n", markdownCodeSpan(safeDomain))
	}
	if safeTask := sanitizeFact(taskDesc); safeTask != "" {
		fmt.Fprintf(&b, "- **Task Focus**: %s\n", markdownCodeSpan(safeTask))
	}
	if p != nil {
		fmt.Fprintf(&b, "- **Repo Cache ID**: %s\n", markdownCodeSpan(sanitizeFact(p.RepoCacheID)))
		fmt.Fprintf(&b, "- **Fingerprint**: version=%s stack=%s rules=%s\n",
			markdownCodeSpan(sanitizeFact(p.Fingerprint.StewardKitVersion)),
			markdownCodeSpan(shortHash(sanitizeFact(p.Fingerprint.StackManifestHash))),
			markdownCodeSpan(shortHash(sanitizeFact(p.Fingerprint.RulesHash))),
		)
		if len(p.Runtimes) > 0 {
			fmt.Fprintf(&b, "- **Live Runtimes**: %s\n", markdownCodeSpanList(p.Runtimes))
		}
		if len(p.Policy.TestCommand) > 0 {
			fmt.Fprintf(&b, "- **Test Command**: %s\n", markdownCodeSpan(sanitizeFact(strings.Join(p.Policy.TestCommand, " "))))
		}
		if len(p.Policy.ProtectedFiles) > 0 {
			fmt.Fprintf(&b, "- **Protected Files (Do Not Edit Unapproved)**: %s\n", markdownCodeSpanList(p.Policy.ProtectedFiles))
		}
	}

	deduped := dedupeNonEmptyStrings(changedFiles)
	if len(deduped) > 0 {
		b.WriteString("\n#### Scoped Changed Files\n")
		limit := len(deduped)
		if limit > maxOverlayChangedFiles {
			limit = maxOverlayChangedFiles
		}
		for _, f := range deduped[:limit] {
			fmt.Fprintf(&b, "- %s\n", markdownCodeSpan(sanitizeFact(f)))
		}
		if len(deduped) > limit {
			fmt.Fprintf(&b, "- ... (+%d more files)\n", len(deduped)-limit)
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
