package skills

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

var oidHexRE = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

type domainQuerySpec struct {
	domain string
	query  string
}

var domainQueries = []domainQuerySpec{
	{"devops", "devops ci cd github actions automation"},
	{"documentation", "technical writer documentation readme"},
	{"testing", "test automation qa testing"},
	{"frontend", "frontend ui web react css"},
	{"database", "database sql schema optimization"},
	{"mobile", "mobile ios android app"},
	{"game-dev", "game developer shader godot unity unreal"},
	{"prompt-engineering", "prompt engineer skill instructions"},
	{"backend", "backend software architecture engineering"},
}

var (
	frontendExts = map[string]bool{
		".tsx":    true,
		".jsx":    true,
		".vue":    true,
		".svelte": true,
		".css":    true,
		".scss":   true,
		".sass":   true,
		".less":   true,
		".html":   true,
		".htm":    true,
		".astro":  true,
		".mdx":    true,
		".qml":    true,
		".xaml":   true,
		".ui":     true,
	}

	bundlerConfigExts = map[string]bool{
		".js":   true,
		".cjs":  true,
		".mjs":  true,
		".ts":   true,
		".cts":  true,
		".mts":  true,
		".json": true,
		".yaml": true,
		".yml":  true,
		".toml": true,
	}

	mobileExts = map[string]bool{
		".swift":      true,
		".kt":         true,
		".kts":        true,
		".dart":       true,
		".m":          true,
		".mm":         true,
		".storyboard": true,
		".xib":        true,
	}

	gamedevExts = map[string]bool{
		".gd":       true,
		".tscn":     true,
		".tres":     true,
		".shader":   true,
		".gdshader": true,
		".compute":  true,
		".cginc":    true,
		".hlsl":     true,
		".glsl":     true,
		".wgsl":     true,
		".vert":     true,
		".frag":     true,
		".comp":     true,
		".usf":      true,
		".ush":      true,
		".metal":    true,
		".unity":    true,
		".uproject": true,
		".uplugin":  true,
		".uasset":   true,
	}

	docExts = map[string]bool{
		".md":   true,
		".rst":  true,
		".adoc": true,
	}

	backendExts = map[string]bool{
		".py":      true,
		".pyi":     true,
		".ipynb":   true,
		".go":      true,
		".rs":      true,
		".java":    true,
		".rb":      true,
		".rake":    true,
		".gemspec": true,
		".php":     true,
		".phtml":   true,
		".cs":      true,
		".vb":      true,
		".c":       true,
		".cc":      true,
		".cpp":     true,
		".cxx":     true,
		".h":       true,
		".hh":      true,
		".hpp":     true,
		".hxx":     true,
		".zig":     true,
		".ex":      true,
		".exs":     true,
		".gleam":   true,
		".scala":   true,
		".sc":      true,
		".ts":      true,
		".mts":     true,
		".cts":     true,
		".js":      true,
		".mjs":     true,
		".cjs":     true,
		".sh":      true,
		".bash":    true,
		".bats":    true,
		".ps1":     true,
		".psm1":    true,
		".psd1":    true,
		".pl":      true,
		".pm":      true,
		".t":       true,
		".lua":     true,
		".r":       true,
		".rmd":     true,
		".cbl":     true,
		".cob":     true,
		".cpy":     true,
	}

	devopsExts = map[string]bool{
		".tf":     true,
		".tfvars": true,
		".tofu":   true,
		".rego":   true,
		".tpl":    true,
	}

	devopsExactNames = map[string]bool{
		"makefile":        true,
		"justfile":        true,
		"chart.yaml":      true,
		"wrangler.toml":   true,
		"serverless.yml":  true,
		"serverless.yaml": true,
	}
)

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
	IncludeCodeReview    *bool
	IncludeGitWorkflow   bool
	IncludeTriage        bool
}

// MatchFromPathsOptions configures MatchSkillsFromPaths.
// A nil IncludeCodeReview defaults to true; Limit <= 0 when unset? Callers
// should pass explicit Limit (or DefaultDiffMatchLimit = 3); passing Limit <= 0
// returns SkillsError("limit must be >= 1") matching Python validation semantics.
type MatchFromPathsOptions struct {
	SecuritySensitive    bool
	SecurityFiles        []string
	PerformanceSensitive bool
	PerformanceFiles     []string
	IncludeCodeReview    *bool
	IncludeGitWorkflow   bool
	IncludeTriage        bool
	Limit                int
	BaseRef              *string
}

// MatchFromDiffOptions configures MatchSkillsFromDiff.
// A nil IncludeWorkingTree defaults to true.
// Limit defaults to DefaultDiffMatchLimit (3) if Limit == 0? No: to allow testing
// invalid limit <= 0 cleanly, use a *int or validate Limit < 1 when explicit.
// Here, if Limit == nil it defaults to DefaultDiffMatchLimit (3); if non-nil and
// *Limit < 1 it returns SkillsError("limit must be >= 1").
type MatchFromDiffOptions struct {
	BaseRef            *string
	Harnesses          []string
	HomeDir            string
	Limit              *int
	IncludeWorkingTree *bool
	Env                map[string]string
	Platform           string
}

// Int returns a pointer to v for optional integer options fields.
func Int(v int) *int {
	return &v
}

func classifyPathDomain(relPath string) string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return ""
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return ""
	}
	partsLower := make([]string, len(parts))
	for i, p := range parts {
		partsLower[i] = strings.ToLower(p)
	}
	dirPartsLower := partsLower[:len(partsLower)-1]
	name := parts[len(parts)-1]
	lowerName := partsLower[len(partsLower)-1]
	lowerNorm := strings.ToLower(norm)
	suffix := strings.ToLower(posixSuffix(name))

	// 1. Tests
	if strings.HasPrefix(lowerNorm, "tests/") ||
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
		devopsExts[suffix] ||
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
	if suffix == ".sql" ||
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
	if mobileExts[suffix] ||
		strings.HasPrefix(lowerNorm, "ios/") ||
		strings.HasPrefix(lowerNorm, "android/") ||
		isAndroidLayoutXML {
		return "mobile"
	}

	// 6. Game Dev
	if gamedevExts[suffix] || lowerName == "project.godot" {
		return "game-dev"
	}

	// 7. Frontend / UI / Desktop UI
	if frontendExts[suffix] ||
		lowerName == "tauri.conf.json" ||
		(bundlerConfigExts[suffix] && slices.Contains(perfspecs.CompanionFormatNamesForPath(norm), "Web & App Bundlers")) {
		return "frontend"
	}

	// 8. Documentation / Markdown
	if strings.HasPrefix(lowerNorm, "docs/") || docExts[suffix] {
		return "documentation"
	}

	// 9. Backend / Core code
	if backendExts[suffix] {
		return "backend"
	}

	return ""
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

// InferDomainsFromPaths deterministically maps changed file paths to inferred
// specialist domains, routing queries, and scoped file lists.
func InferDomainsFromPaths(paths []string, opts InferDomainsOptions) []InferredDomain {
	uniquePaths := dedupeNonEmptyStrings(paths)

	buckets := make(map[string][]string)
	for _, relPath := range uniquePaths {
		if dom := classifyPathDomain(relPath); dom != "" {
			buckets[dom] = append(buckets[dom], relPath)
		}
	}

	inferred := make([]InferredDomain, 0, len(buckets)+4)
	for _, spec := range domainQueries {
		if matchedFiles := buckets[spec.domain]; len(matchedFiles) > 0 {
			inferred = append(inferred, InferredDomain{
				Domain: spec.domain,
				Query:  spec.query,
				Files:  matchedFiles,
			})
		}
	}

	includeCodeReview := opts.IncludeCodeReview == nil || *opts.IncludeCodeReview
	if includeCodeReview && len(uniquePaths) > 0 {
		inferred = append(inferred, InferredDomain{
			Domain: "code-review",
			Query:  "code reviewer review correctness",
			Files:  slices.Clone(uniquePaths),
		})
	}

	if opts.SecuritySensitive {
		secScope := dedupeNonEmptyStrings(opts.SecurityFiles)
		if len(secScope) == 0 {
			secScope = slices.Clone(uniquePaths)
		}
		inferred = append(inferred, InferredDomain{
			Domain: "security-audit",
			Query:  "application security audit appsec",
			Files:  secScope,
		})
	}

	if opts.PerformanceSensitive {
		perfScope := dedupeNonEmptyStrings(opts.PerformanceFiles)
		if len(perfScope) == 0 {
			perfScope = slices.Clone(uniquePaths)
		}
		inferred = append(inferred, InferredDomain{
			Domain: "performance-audit",
			Query:  "performance benchmarker optimization latency complexity",
			Files:  perfScope,
		})
	}

	if opts.IncludeGitWorkflow && len(uniquePaths) > 0 {
		inferred = append(inferred, InferredDomain{
			Domain: "git-workflow",
			Query:  "git workflow branching commits",
			Files:  slices.Clone(uniquePaths),
		})
	}

	if opts.IncludeTriage && len(uniquePaths) > 0 {
		inferred = append(inferred, InferredDomain{
			Domain: "triage",
			Query:  "reality checker evidence verification qa",
			Files:  slices.Clone(uniquePaths),
		})
	}

	return inferred
}

// MatchSkillsFromPaths matches installed specialist skills against domains inferred from paths.
func MatchSkillsFromPaths(
	paths []string,
	inventory *SkillsInventory,
	opts MatchFromPathsOptions,
) (DiffSkillRouting, error) {
	if opts.Limit < 1 {
		return DiffSkillRouting{}, newSkillsError("limit must be >= 1")
	}

	inferred := InferDomainsFromPaths(paths, InferDomainsOptions{
		SecuritySensitive:    opts.SecuritySensitive,
		SecurityFiles:        opts.SecurityFiles,
		PerformanceSensitive: opts.PerformanceSensitive,
		PerformanceFiles:     opts.PerformanceFiles,
		IncludeCodeReview:    opts.IncludeCodeReview,
		IncludeGitWorkflow:   opts.IncludeGitWorkflow,
		IncludeTriage:        opts.IncludeTriage,
	})

	queryCache := make(map[string][]SkillMatch, len(inferred))
	domainMatches := make([]DomainSkillMatch, 0, len(inferred))
	unmatched := make([]string, 0)

	for _, dom := range inferred {
		ranked, cached := queryCache[dom.Query]
		if !cached {
			var err error
			ranked, err = MatchSkills(dom.Query, inventory, opts.Limit)
			if err != nil {
				return DiffSkillRouting{}, err
			}
			queryCache[dom.Query] = ranked
		}
		matched := len(ranked) > 0
		if !matched {
			unmatched = append(unmatched, dom.Domain)
		}
		domainMatches = append(domainMatches, DomainSkillMatch{
			Domain:  dom.Domain,
			Query:   dom.Query,
			Files:   nonNilStrings(dom.Files),
			Matched: matched,
			Matches: slices.Clone(ranked),
		})
	}

	requireSkills := false
	catalog := config.DefaultSpecialistCatalog
	mode := "auto"
	if inventory != nil {
		requireSkills = inventory.RequireSpecialistSkills
		catalog = inventory.RecommendedSpecialistCatalog
		if inventory.OrchestrationMode != "" {
			mode = inventory.OrchestrationMode
		}
	}

	pauseRequired := requireSkills && mode != "single-agent" && len(unmatched) > 0

	return DiffSkillRouting{
		Domains:                      domainMatches,
		UnmatchedDomains:             unmatched,
		RequireSpecialistSkills:      requireSkills,
		RecommendedSpecialistCatalog: catalog,
		PauseRequired:                pauseRequired,
		BaseRef:                      cloneStringPtr(opts.BaseRef),
		OrchestrationMode:            mode,
	}, nil
}

func extractNonExemptDiffPathsZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
) (changed []string, exemptGitPaths []string) {
	caseInsensitive := runtime.GOOS == "windows"
	tokens := strings.Split(raw, "\x00")
	out := make([]string, 0)
	seen := make(map[string]bool)
	reviewableGitPaths := make(map[string]bool)
	var exemptCandidates []string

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
			oldRel, oldInside := prescreens.ToRepoRel(oldGit, repoSubpath, caseInsensitive)
			newRel, newInside := prescreens.ToRepoRel(newGit, repoSubpath, caseInsensitive)
			isExempt := oldInside && newInside &&
				prescreens.IsPathExempt(oldRel, exemptPatterns) &&
				prescreens.IsPathExempt(newRel, exemptPatterns)
			if isExempt {
				exemptCandidates = append(exemptCandidates, oldGit, newGit)
			} else {
				reviewableGitPaths[oldGit] = true
				reviewableGitPaths[newGit] = true
				if newInside && newRel != "" && newRel != "." && !seen[newRel] {
					seen[newRel] = true
					out = append(out, newRel)
				}
				if oldInside && oldRel != "" && oldRel != "." &&
					!prescreens.IsPathExempt(oldRel, exemptPatterns) && !seen[oldRel] {
					seen[oldRel] = true
					out = append(out, oldRel)
				}
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if inside && prescreens.IsPathExempt(rel, exemptPatterns) {
				exemptCandidates = append(exemptCandidates, gitPath)
			} else {
				reviewableGitPaths[gitPath] = true
				if inside && rel != "" && rel != "." && !seen[rel] {
					seen[rel] = true
					out = append(out, rel)
				}
			}
		}
	}

	exemptOut := make([]string, 0)
	seenExempt := make(map[string]bool)
	for _, p := range exemptCandidates {
		if !reviewableGitPaths[p] && !seenExempt[p] {
			seenExempt[p] = true
			exemptOut = append(exemptOut, p)
		}
	}
	return out, exemptOut
}

func parsePorcelainNonExemptZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
) (changed []string, exemptGitPaths []string) {
	caseInsensitive := runtime.GOOS == "windows"
	tokens := strings.Split(raw, "\x00")
	out := make([]string, 0)
	seen := make(map[string]bool)
	reviewableGitPaths := make(map[string]bool)
	var exemptCandidates []string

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
		destRel, destInside := prescreens.ToRepoRel(destGit, repoSubpath, caseInsensitive)
		if hasSrc {
			srcRel, srcInside := prescreens.ToRepoRel(srcGit, repoSubpath, caseInsensitive)
			isExempt := srcInside && destInside &&
				prescreens.IsPathExempt(srcRel, exemptPatterns) &&
				prescreens.IsPathExempt(destRel, exemptPatterns)
			if isExempt {
				exemptCandidates = append(exemptCandidates, srcGit, destGit)
			} else {
				reviewableGitPaths[srcGit] = true
				reviewableGitPaths[destGit] = true
				if destInside && destRel != "" && destRel != "." && !seen[destRel] {
					seen[destRel] = true
					out = append(out, destRel)
				}
				if srcInside && srcRel != "" && srcRel != "." &&
					!prescreens.IsPathExempt(srcRel, exemptPatterns) && !seen[srcRel] {
					seen[srcRel] = true
					out = append(out, srcRel)
				}
			}
		} else {
			if destInside && prescreens.IsPathExempt(destRel, exemptPatterns) {
				exemptCandidates = append(exemptCandidates, destGit)
			} else {
				reviewableGitPaths[destGit] = true
				if destInside && destRel != "" && destRel != "." && !seen[destRel] {
					seen[destRel] = true
					out = append(out, destRel)
				}
			}
		}
	}

	exemptOut := make([]string, 0)
	seenExempt := make(map[string]bool)
	for _, p := range exemptCandidates {
		if !reviewableGitPaths[p] && !seenExempt[p] {
			seenExempt[p] = true
			exemptOut = append(exemptOut, p)
		}
	}
	return out, exemptOut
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

	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return nil, DiffSkillRouting{}, nil, err
	}
	cfg := resolvedCfg.Config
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
	scope := "."
	if repoSubpath != "" {
		scope = ":(literal)" + repoSubpath
	}

	effectiveBase := cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		effectiveBase = *opts.BaseRef
	}
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return nil, DiffSkillRouting{}, nil, wrapSkillsError(err, "invalid base ref %q: %v", effectiveBase, err)
	}

	headRes, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if err != nil || headRes.ExitCode != 0 || headSHA == "" {
		return nil, DiffSkillRouting{}, nil, newSkillsError("HEAD has no commits yet")
	}
	if !oidHexRE.MatchString(headSHA) {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unexpected HEAD commit OID: %q", headSHA)
	}

	baseRes, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
	baseSHA := strings.TrimSpace(baseRes.Stdout)
	if err != nil || baseRes.ExitCode != 0 || baseSHA == "" {
		return nil, DiffSkillRouting{}, nil, newSkillsError("base ref %q could not be resolved; pass --base <ref>", effectiveBase)
	}
	if !oidHexRE.MatchString(baseSHA) {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unexpected base commit OID for %q: %q", effectiveBase, baseSHA)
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
		baseSHA+".."+headSHA,
		"--",
		scope,
	)
	if err != nil || nameStatusRes.ExitCode != 0 {
		return nil, DiffSkillRouting{}, nil, newSkillsError("unable to list changed files: %s", prescreens.FormatGitErrDetail(err, nameStatusRes.Stderr))
	}

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	changedPaths, exemptGitPaths := extractNonExemptDiffPathsZ(nameStatusRes.Stdout, repoSubpath, exemptPatterns)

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
		wtPaths, wtEx := parsePorcelainNonExemptZ(statusRes.Stdout, repoSubpath, exemptPatterns)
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

	diffText := ""
	if len(changedPaths) > 0 && (cfg.Bar.SecurityAudit || cfg.Bar.PerformanceAudit) {
		var diffParts []string
		committedArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
			baseSHA + ".." + headSHA,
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

	var secTriggers []SecurityTrigger
	var perfTriggers []PerformanceTrigger
	if len(changedPaths) > 0 && (cfg.Bar.SecurityAudit || cfg.Bar.PerformanceAudit) {
		secTriggers, perfTriggers = DetectAuditSurfaces(changedPaths, diffText, AuditSurfaceOptions{
			RepoSubpath:        repoSubpath,
			IncludeSecurity:    cfg.Bar.SecurityAudit,
			IncludePerformance: cfg.Bar.PerformanceAudit,
		})
	}

	secFiles := make([]string, 0, len(secTriggers))
	seenSec := make(map[string]bool, len(secTriggers))
	for _, t := range secTriggers {
		if !seenSec[t.Path] {
			seenSec[t.Path] = true
			secFiles = append(secFiles, t.Path)
		}
	}
	perfFiles := make([]string, 0, len(perfTriggers))
	seenPerf := make(map[string]bool, len(perfTriggers))
	for _, t := range perfTriggers {
		if !seenPerf[t.Path] {
			seenPerf[t.Path] = true
			perfFiles = append(perfFiles, t.Path)
		}
	}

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

	routing, err := MatchSkillsFromPaths(changedPaths, inventory, MatchFromPathsOptions{
		SecuritySensitive:    len(secTriggers) > 0,
		SecurityFiles:        secFiles,
		PerformanceSensitive: len(perfTriggers) > 0,
		PerformanceFiles:     perfFiles,
		IncludeCodeReview:    Bool(true),
		IncludeGitWorkflow:   cfg.OrchestrationMode != "single-agent",
		IncludeTriage:        cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		Limit:                limit,
		BaseRef:              String(effectiveBase),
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
	scope := "."
	if repoSubpath != "" {
		scope = ":(literal)" + repoSubpath
	}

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
			return nil, wrapSkillsError(err, "invalid base ref %q: %v", effectiveBase, err)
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
				return nil, newSkillsError("base ref %q could not be resolved; pass --base <ref>", effectiveBase)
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
				diffPaths, _ := extractNonExemptDiffPathsZ(nameStatusRes.Stdout, repoSubpath, exemptPatterns)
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
		wtPaths, _ := parsePorcelainNonExemptZ(statusRes.Stdout, repoSubpath, exemptPatterns)
		appendUnique(wtPaths)
	} else if explicitBase {
		return nil, newSkillsError("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr))
	}

	return changedPaths, nil
}
