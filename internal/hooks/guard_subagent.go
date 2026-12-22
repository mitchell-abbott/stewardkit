package hooks

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	maxSubagentResponseDepth       = 8
	maxSubagentResponseBytes       = 1 << 20 // 1 MiB
	maxDiscoveredSpecialistDomains = 64
	maxSubagentSkillPathChecks     = 16

	maxSubagentPromptScanBytes        = 256 << 10 // 256 KiB
	maxSubagentBlockedNewCandidates   = 64
	maxSubagentAbsCanonicalizeLookups = 64
	subagentBlockedNewDirProbeFile    = "__stewardkit_probe__.go"

	missingSubagentCitationContext = "Specialist citation missing: subagent reply omitted 'Loaded skill: <name> (<path>)' (or '[tailored]'). Treat uncited replies as incomplete per steward-orchestrate and re-run bound to a matched specialist SKILL.md."
)

var (
	subagentSpawnTools = map[string]bool{
		"agent":           true,
		"task":            true,
		"invoke_subagent": true,
		"swarm":           true,
		"new_task":        true,
		"runsubagent":     true,
		"spawn_agent":     true,
		"delegate":        true,
		"subagent":        true,
		"dispatch_agent":  true,
	}

	subagentSkillPathRE        = regexp.MustCompile("(?i)(?:^|[\\s\"'(\\[`:=,])((?:[^\\s\"'()\\[\\]`<>]*[/\\\\])?SKILL\\.md)\\b")
	subagentBacktickSkillRE    = regexp.MustCompile("(?i)`((?:[^\\r\\n`]*[/\\\\])?SKILL\\.md)`")
	subagentDoubleQuoteSkillRE = regexp.MustCompile(`(?i)"((?:[^\r\n"]*[/\\])?SKILL\.md)"`)
	subagentSingleQuoteSkillRE = regexp.MustCompile(`(?i)'((?:[^\r\n']*[/\\])?SKILL\.md)'`)
	subagentParenSkillRE       = regexp.MustCompile(`(?i)\(((?:[^\r\n()]*[/\\])?SKILL\.md)\)`)
	loadedSkillCitationRE      = regexp.MustCompile(`(?i)loaded skill:\s+\S+`)

	subagentBacktickTokenRE    = regexp.MustCompile("`([^`\\r\\n]{1,512})`")
	subagentDoubleQuoteTokenRE = regexp.MustCompile(`"([^"\r\n]{1,512})"`)
	subagentSingleQuoteTokenRE = regexp.MustCompile(`'([^'\r\n]{1,512})'`)
	subagentParenTokenRE       = regexp.MustCompile(`\(([^()\r\n]{1,512})\)`)
	subagentLineSuffixRE       = regexp.MustCompile(`(?::\d+(?:-\d+)?|#L\d+(?:-L?\d+)?)$`)
	subagentSourceExtRE        = regexp.MustCompile(`(?i)\.(?:go|py|js|jsx|ts|tsx|mjs|cjs|mts|cts|rs|java|kt|kts|rb|php|c|cc|cpp|cxx|h|hh|hpp|hxx|cs|swift|scala|dart|ex|exs|lua|zig|sh|bash|zsh|ps1|sql|html|htm|css|scss|sass|less|json|yaml|yml|toml|xml|md|proto|tf|tfvars|txt|env|pem|key)$`)

	subagentPromptKeys = []string{"prompt", "Prompt", "task", "Task", "message", "Message", "brief", "Brief"}
	subagentTypeKeys   = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "Role", "role", "name", "Name"}
	swarmActionKeys    = []string{"action", "Action"}
)

func extractAllStringFields(toolInput map[string]any, keys []string) []string {
	if len(toolInput) == 0 {
		return nil
	}
	var out []string
	for _, k := range keys {
		if raw, ok := toolInput[k].(string); ok {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func isNonSpawnSwarmCall(toolName string, toolInput map[string]any) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), "swarm") {
		return false
	}
	actions := extractAllStringFields(toolInput, swarmActionKeys)
	if len(actions) == 0 {
		return true
	}
	distinct := make(map[string]bool, len(actions))
	for _, a := range actions {
		low := strings.ToLower(a)
		if low == "add" {
			return false
		}
		distinct[low] = true
	}
	// Fail closed when conflicting action keys exist (e.g., action="status" + Action="kill").
	return len(distinct) == 1
}

func hasRawDotDotSegment(raw string) bool {
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == '/' || raw[i] == '\\' {
			if raw[start:i] == ".." {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func appendUniqueSkillMatches(dst []string, seen map[string]bool, matches [][]string) []string {
	for _, m := range matches {
		if len(dst) >= maxSubagentSkillPathChecks {
			return dst
		}
		if len(m) < 2 {
			continue
		}
		cand := strings.TrimSpace(m[1])
		if cand == "" || seen[cand] {
			continue
		}
		seen[cand] = true
		dst = append(dst, cand)
	}
	return dst
}

func extractSubagentSkillPaths(prompt string) []string {
	if prompt == "" {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 4)
	for _, re := range []*regexp.Regexp{
		subagentBacktickSkillRE,
		subagentDoubleQuoteSkillRE,
		subagentSingleQuoteSkillRE,
		subagentParenSkillRE,
		subagentSkillPathRE,
	} {
		out = appendUniqueSkillMatches(out, seen, re.FindAllStringSubmatch(prompt, maxSubagentSkillPathChecks))
		if len(out) >= maxSubagentSkillPathChecks {
			break
		}
	}
	return out
}

func expandSkillTildePath(raw, homeDir string) (string, bool) {
	if raw == "" || raw == "~" || strings.IndexByte(raw, 0) >= 0 || hasRawDotDotSegment(raw) {
		return "", false
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		base := strings.TrimSpace(homeDir)
		if base == "" {
			expanded, err := config.ExpandUser("~")
			if err != nil || strings.TrimSpace(expanded) == "" {
				return "", false
			}
			base = expanded
		}
		return fsutil.JoinPreservingRaw(base, raw[2:]), true
	}
	return raw, true
}

func normalizeSafeRelSkillPath(rawRel string) (string, bool) {
	if rawRel == "" || strings.IndexByte(rawRel, 0) >= 0 || hasRawDotDotSegment(rawRel) {
		return "", false
	}
	slashed := filepath.ToSlash(rawRel)
	for strings.HasPrefix(slashed, "./") {
		slashed = slashed[2:]
	}
	clean := path.Clean(slashed)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

func isRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) bool {
	if rootHandle == nil {
		return false
	}
	cleanRel, ok := normalizeSafeRelSkillPath(rawRel)
	if !ok {
		return false
	}
	f, _, err := fsutil.OpenRegularInOpenRoot(rootHandle, cleanRel)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func isRegularNonSymlinkAbsSkill(rawAbs, resolvedRoot, platform string, rootHandle *os.Root) bool {
	if rawAbs == "" || strings.IndexByte(rawAbs, 0) >= 0 || hasRawDotDotSegment(rawAbs) || !filepath.IsAbs(rawAbs) {
		return false
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(rawAbs); err != nil {
		return false
	}
	parentDir := fsutil.RawParentDirOS(rawAbs)
	baseName := filepath.Base(rawAbs)
	if parentDir == "" || baseName == "" || baseName == "." || baseName == ".." {
		return false
	}
	validatedParent, err := fsutil.ValidateDirPathNoSymlinkLeaf(parentDir)
	if err != nil {
		return false
	}
	if rootHandle != nil && resolvedRoot != "" {
		joined := fsutil.JoinPreservingRaw(validatedParent, baseName)
		if rel, inside := containmentRelativePath(resolvedRoot, joined, platform); inside {
			return isRegularNonSymlinkRelSkill(rootHandle, rel)
		}
	}
	parentRoot, err := fsutil.OpenVerifiedDirRoot(validatedParent)
	if err != nil {
		return false
	}
	defer parentRoot.Close()

	f, _, err := fsutil.OpenRegularInOpenRoot(parentRoot, baseName)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func hasExistingRegularSkillFile(candidates []string, resolvedRoot string, opts GuardOptions) bool {
	if len(candidates) == 0 {
		return false
	}
	var rootHandle *os.Root
	if resolvedRoot != "" {
		if rh, err := fsutil.OpenVerifiedDirRoot(resolvedRoot); err == nil {
			rootHandle = rh
			defer rootHandle.Close()
		}
	}

	for _, raw := range candidates {
		expanded, ok := expandSkillTildePath(raw, opts.HomeDir)
		if !ok {
			continue
		}
		if filepath.IsAbs(expanded) {
			if isRegularNonSymlinkAbsSkill(expanded, resolvedRoot, opts.Platform, rootHandle) {
				return true
			}
			continue
		}
		if isRegularNonSymlinkRelSkill(rootHandle, expanded) {
			return true
		}
	}
	return false
}

func verifyNoSymlinkAncestorsInRoot(resolvedRoot, relPosix string) bool {
	if resolvedRoot == "" || relPosix == "" || hasRawDotDotSegment(relPosix) {
		return false
	}
	rootHandle, err := fsutil.OpenVerifiedDirRoot(resolvedRoot)
	if err != nil {
		return false
	}
	defer rootHandle.Close()

	parts := strings.Split(relPosix, "/")
	cur := ""
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, lerr := rootHandle.Lstat(cur)
		if lerr != nil {
			return os.IsNotExist(lerr)
		}
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return false
		}
		if i < len(parts)-1 && !info.IsDir() {
			return false
		}
	}
	return true
}

func verifyNoExistingSymlinkChainAbs(rawAbs string) bool {
	if err := fsutil.CheckSymlinksBeforeDotDot(rawAbs); err != nil {
		return false
	}
	if info, err := os.Lstat(rawAbs); err == nil {
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return false
		}
	}
	parent := fsutil.RawParentDirOS(rawAbs)
	for depth := 0; depth < 32 && parent != ""; depth++ {
		if info, err := os.Lstat(parent); err == nil {
			if fsutil.IsInfoSymlinkOrJunction(info) || !info.IsDir() {
				return false
			}
			_, verr := fsutil.ValidateDirPathNoSymlinkLeaf(parent)
			return verr == nil
		}
		next := fsutil.RawParentDirOS(parent)
		if next == parent {
			break
		}
		parent = next
	}
	return false
}

func isValidRepoAuthorTarget(expanded, resolvedRoot string, cfg *config.Config, opts GuardOptions) bool {
	if resolvedRoot == "" {
		return false
	}
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	relPosix := ""
	if filepath.IsAbs(expanded) {
		if !verifyNoExistingSymlinkChainAbs(expanded) {
			return false
		}
		rel, inside := containmentRelativePath(resolvedRoot, expanded, opts.Platform)
		if !inside {
			return false
		}
		relPosix = rel
	} else {
		clean, ok := normalizeSafeRelSkillPath(expanded)
		if !ok {
			return false
		}
		relPosix = clean
	}
	domain, ok := extractRepoSpecialistDomain(relPosix, cfg, caseInsensitive, opts.Platform)
	if !ok {
		return false
	}
	if _, err := skills.ValidateDomainSlug(domain); err != nil {
		return false
	}
	return verifyNoSymlinkAncestorsInRoot(resolvedRoot, relPosix)
}

func canonicalizeStoreDirForMatch(rawDir string) string {
	clean := filepath.Clean(rawDir)
	if resolved, err := fsutil.ResolvePathStrictCycles(clean); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := clean
	for depth := 0; depth < 32 && cur != ""; depth++ {
		parent := fsutil.RawParentDirOS(cur)
		if parent == "" || parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := fsutil.ResolvePathStrictCycles(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return clean
}

func storeDirsEqual(a, b, platform string) bool {
	ca := strings.TrimRight(filepath.ToSlash(canonicalizeStoreDirForMatch(a)), "/")
	cb := strings.TrimRight(filepath.ToSlash(canonicalizeStoreDirForMatch(b)), "/")
	if isCaseInsensitivePlatform(platform) {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isValidCacheAuthorTarget(expanded, resolvedRoot string, cfg *config.Config, opts GuardOptions) bool {
	if resolvedRoot == "" || !filepath.IsAbs(expanded) {
		return false
	}
	if _, inside := containmentRelativePath(resolvedRoot, expanded, opts.Platform); inside {
		return false
	}
	if !verifyNoExistingSymlinkChainAbs(expanded) {
		return false
	}
	if !strings.EqualFold(filepath.Base(expanded), "SKILL.md") {
		return false
	}
	domainDir := fsutil.RawParentDirOS(expanded)
	if domainDir == "" {
		return false
	}
	slug := filepath.Base(domainDir)
	if _, err := skills.ValidateDomainSlug(slug); err != nil {
		return false
	}
	storeDir := fsutil.RawParentDirOS(domainDir)
	if storeDir == "" {
		return false
	}
	if expectedDir, kind, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
		RepoRoot: resolvedRoot,
		Config:   cfg,
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); err == nil && kind == skills.TailoredStorageCache {
		if storeDirsEqual(storeDir, expectedDir, opts.Platform) {
			return true
		}
	}
	repoCacheID, err := skills.RepoCacheID(resolvedRoot)
	if err != nil || strings.TrimSpace(repoCacheID) == "" {
		return false
	}
	storeSlash := strings.ToLower(strings.TrimRight(filepath.ToSlash(canonicalizeStoreDirForMatch(storeDir)), "/"))
	return strings.HasSuffix(storeSlash, "/stewardkit/tailored/"+strings.ToLower(repoCacheID))
}

func isValidSpecialistAuthorPrompt(prompt, resolvedRoot string, cfg *config.Config, opts GuardOptions) bool {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.Specialists.TailorMissing), "off") {
		return false
	}
	lowerPrompt := strings.ToLower(prompt)
	if !strings.Contains(lowerPrompt, "specialist author") {
		return false
	}
	if !strings.Contains(lowerPrompt, "skills tailor-brief") && !strings.Contains(lowerPrompt, "skills validate") {
		return false
	}
	skillPaths := extractSubagentSkillPaths(prompt)
	if len(skillPaths) == 0 {
		return false
	}
	isRepoStorage := cfg.Mode == config.ModeProject && strings.EqualFold(strings.TrimSpace(cfg.Specialists.Storage), "repo")
	for _, raw := range skillPaths {
		expanded, ok := expandSkillTildePath(raw, opts.HomeDir)
		if !ok {
			continue
		}
		if isRepoStorage {
			if isValidRepoAuthorTarget(expanded, resolvedRoot, cfg, opts) {
				return true
			}
			continue
		}
		if isValidCacheAuthorTarget(expanded, resolvedRoot, cfg, opts) {
			return true
		}
	}
	return false
}

func discoverRepoSpecialistDomains(resolvedRoot string, cfg *config.Config) []string {
	if cfg == nil || cfg.Mode != config.ModeProject || resolvedRoot == "" {
		return nil
	}
	repoDir := config.DefaultSpecialistsRepoDir
	if strings.TrimSpace(cfg.Specialists.RepoDir) != "" {
		repoDir = cfg.Specialists.RepoDir
	}
	rel, err := config.ValidateRelPath(repoDir, "specialists.repo_dir", false)
	if err != nil {
		return nil
	}
	rawParts := strings.Split(rel, "/")
	segments := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			segments = append(segments, p)
		}
	}
	if len(segments) == 0 {
		return nil
	}

	specRoot, specAbs, err := fsutil.OpenVerifiedSegmentsInRoot(resolvedRoot, segments)
	if err != nil {
		return nil
	}
	defer specRoot.Close()

	entries, err := os.ReadDir(specAbs)
	if err != nil {
		return nil
	}

	domains := make([]string, 0, min(len(entries), maxDiscoveredSpecialistDomains))
	for _, entry := range entries {
		if len(domains) >= maxDiscoveredSpecialistDomains {
			break
		}
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		if f, _, oerr := fsutil.OpenRegularInOpenRoot(specRoot, name+"/SKILL.md"); oerr == nil {
			_ = f.Close()
			domains = append(domains, name)
		}
	}
	slices.Sort(domains)
	return domains
}

func isSubagentBindingEnforced(resolvedRoot string, cfg *config.Config, nonGitGlobal bool) (bool, []string) {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return false, nil
	}
	if cfg.Mode != config.ModeProject {
		if nonGitGlobal || !cfg.RequireSpecialistSkills {
			return false, nil
		}
		return true, nil
	}
	repoDomains := discoverRepoSpecialistDomains(resolvedRoot, cfg)
	isAutoTailor := strings.EqualFold(strings.TrimSpace(cfg.Specialists.TailorMissing), "auto")
	if !cfg.RequireSpecialistSkills && len(repoDomains) == 0 && !isAutoTailor {
		return false, nil
	}
	return true, repoDomains
}

func formatUnboundSubagentReason(subagentType string, hasSkillRef, hasExistingSkill, hasCitationReq bool, repoDomains []string) string {
	var missing []string
	if !hasSkillRef {
		missing = append(missing, "a concrete specialist SKILL.md path")
	} else if !hasExistingSkill {
		missing = append(missing, "an existing regular file (referenced specialist SKILL.md does not exist on disk as a regular file)")
	}
	if !hasCitationReq {
		missing = append(missing, "a load-on-entry 'Loaded skill: <name> (<path>)' citation requirement")
	}

	subject := "delegated subagent spawn"
	if subagentType != "" {
		subject = fmt.Sprintf("delegated subagent spawn (type %q)", prescreens.RedactSecretsInText(subagentType))
	}

	guidance := "Run 'stewardkit skills match' to select a specialist"
	if len(repoDomains) > 0 {
		guidance = fmt.Sprintf("Available repo specialists: %s (or run 'stewardkit skills match')", strings.Join(repoDomains, ", "))
	}

	return fmt.Sprintf(
		"unbound %s missing %s: ALL delegated subagents — including built-in read-only research/Explore/Plan subagents — must bind a matched specialist SKILL.md and require 'Loaded skill: <name> (<path>)'. %s",
		subject,
		strings.Join(missing, " and "),
		guidance,
	)
}

func validateSingleSubagentPrompt(
	prompt, resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (ok, hasSkillRef, hasExistingSkill, hasCitationReq bool) {
	if isValidSpecialistAuthorPrompt(prompt, resolvedRoot, cfg, opts) {
		return true, true, true, true
	}
	skillPaths := extractSubagentSkillPaths(prompt)
	hasSkillRef = len(skillPaths) > 0
	hasCitationReq = strings.Contains(strings.ToLower(prompt), "loaded skill:")
	hasExistingSkill = hasSkillRef && hasExistingRegularSkillFile(skillPaths, resolvedRoot, opts)
	return hasSkillRef && hasExistingSkill && hasCitationReq, hasSkillRef, hasExistingSkill, hasCitationReq
}

type subagentPathCandidate struct {
	rel     string
	display string
	isDir   bool
}

func extractSubagentTaskStrings(toolInput map[string]any) []string {
	if len(toolInput) == 0 {
		return nil
	}
	var out []string
	for _, key := range []string{"tasks", "Tasks"} {
		raw, ok := toolInput[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case []string:
			for _, s := range v {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						out = append(out, trimmed)
					}
				}
			}
		}
	}
	return out
}

func cleanPromptPathToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for {
		prev := s
		s = strings.TrimLeft(s, "`\"'([{<")
		s = strings.TrimRight(s, "`\"')]}>.,;:!?")
		if len(s) >= 2 && s[0] == '*' && s[len(s)-1] == '*' {
			s = strings.Trim(s, "*")
		}
		if s == prev {
			break
		}
	}
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") || strings.HasPrefix(strings.ToLower(s), "mailto:") {
		return ""
	}
	if eq := strings.IndexByte(s, '='); eq > 0 && eq < len(s)-1 {
		lhs := s[:eq]
		if !strings.ContainsAny(lhs, `/\`) {
			s = strings.TrimLeft(s[eq+1:], "`\"'([{<")
			s = strings.TrimRight(s, "`\"')]}>.,;:!?")
		}
	}
	if s == "" || strings.Contains(s, "://") {
		return ""
	}
	s = subagentLineSuffixRE.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

func normalizeSubagentCandidatePath(
	raw, resolvedRoot string,
	opts GuardOptions,
	absLookups *int,
) (rel string, isDir bool, ok bool) {
	cand := cleanPromptPathToken(raw)
	if cand == "" || strings.HasPrefix(cand, "-") || strings.ContainsAny(cand, "*?\x00") || hasRawDotDotSegment(cand) {
		return "", false, false
	}
	if strings.HasPrefix(cand, "~/") || strings.HasPrefix(cand, `~\`) {
		expanded, expandedOK := expandSkillTildePath(cand, opts.HomeDir)
		if !expandedOK {
			return "", false, false
		}
		cand = expanded
	}
	winPlat := isWinPlatform(opts.Platform)
	isDir = strings.HasSuffix(cand, "/") || (winPlat && strings.HasSuffix(cand, `\`))

	isAbs := filepath.IsAbs(cand) || strings.HasPrefix(cand, "/") || (winPlat && fsutil.IsAnchoredPath(cand))
	if isAbs {
		relPath, inside := containmentRelativePath(resolvedRoot, cand, opts.Platform)
		if !inside && !winPlat && *absLookups < maxSubagentAbsCanonicalizeLookups {
			*absLookups++
			canonical := canonicalizeStoreDirForMatch(cand)
			if canonical != cand {
				relPath, inside = containmentRelativePath(resolvedRoot, canonical, opts.Platform)
			}
		}
		if !inside || relPath == "" {
			return "", false, false
		}
		rel = strings.TrimSuffix(relPath, "/")
	} else {
		hasSep := strings.ContainsRune(cand, '/') || (winPlat && strings.ContainsRune(cand, '\\'))
		if !hasSep && !subagentSourceExtRE.MatchString(cand) {
			return "", false, false
		}
		slashed := cand
		if winPlat {
			slashed = strings.ReplaceAll(slashed, `\`, "/")
		}
		for strings.HasPrefix(slashed, "./") {
			slashed = slashed[2:]
		}
		clean := path.Clean(slashed)
		if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return "", false, false
		}
		rel = strings.TrimSuffix(clean, "/")
	}
	if rel == "" || rel == "." {
		return "", false, false
	}
	if strings.EqualFold(path.Base(rel), "SKILL.md") {
		return "", false, false
	}
	return rel, isDir, true
}

func matchSubagentBlockedNewPaths(prompts []string, resolvedRoot string, patterns []string, opts GuardOptions) []string {
	if resolvedRoot == "" || len(prompts) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(patterns)
	seen := make(map[string]bool)
	var matched []subagentPathCandidate
	absLookups := 0

	consider := func(raw string) bool {
		if len(matched) >= maxSubagentBlockedNewCandidates {
			return false
		}
		rel, isDir, ok := normalizeSubagentCandidatePath(raw, resolvedRoot, opts, &absLookups)
		if !ok {
			return true
		}
		display := rel
		probe := rel
		if isDir {
			display = rel + "/"
			probe = rel + "/" + subagentBlockedNewDirProbeFile
		}
		if seen[display] {
			return true
		}
		if !matcher.Match(probe) {
			return true
		}
		seen[display] = true
		matched = append(matched, subagentPathCandidate{
			rel:     rel,
			display: display,
			isDir:   isDir,
		})
		return len(matched) < maxSubagentBlockedNewCandidates
	}

	remainingBytes := maxSubagentPromptScanBytes
	delimREs := []*regexp.Regexp{
		subagentBacktickTokenRE,
		subagentDoubleQuoteTokenRE,
		subagentSingleQuoteTokenRE,
		subagentParenTokenRE,
	}
	for _, prompt := range prompts {
		if remainingBytes <= 0 || len(matched) >= maxSubagentBlockedNewCandidates {
			break
		}
		text := prompt
		if len(text) > remainingBytes {
			text = text[:remainingBytes]
		}
		remainingBytes -= len(text)

		for _, re := range delimREs {
			for _, m := range re.FindAllStringSubmatch(text, maxSubagentBlockedNewCandidates*4) {
				if len(m) < 2 {
					continue
				}
				if !consider(m[1]) {
					break
				}
			}
			if len(matched) >= maxSubagentBlockedNewCandidates {
				break
			}
		}
		if len(matched) >= maxSubagentBlockedNewCandidates {
			break
		}
		for _, field := range strings.Fields(text) {
			if idx := strings.Index(field, "]("); idx >= 0 && idx+2 < len(field) {
				if !consider(field[idx+2:]) {
					break
				}
			}
			if !consider(field) {
				break
			}
		}
	}

	if len(matched) == 0 {
		return nil
	}

	rootHandle, err := fsutil.OpenVerifiedDirRoot(resolvedRoot)
	if err != nil {
		return nil
	}
	defer rootHandle.Close()

	var hits []string
	for _, cand := range matched {
		if _, lerr := rootHandle.Lstat(cand.rel); os.IsNotExist(lerr) {
			hits = append(hits, cand.display)
		}
	}
	slices.Sort(hits)
	return hits
}

func checkPreToolUseSubagentSpawn(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	nonGitGlobal bool,
) (*GuardDecision, error) {
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	prompts := extractAllStringFields(input.ToolInput, subagentPromptKeys)

	var required []requiredAllowOnce

	enforced, repoDomains := isSubagentBindingEnforced(resolvedRoot, cfg, nonGitGlobal)
	if enforced {
		allValid := len(prompts) > 0
		failHasSkillRef, failHasExisting, failHasCitation := false, false, false
		for _, prompt := range prompts {
			ok, hasRef, hasEx, hasCit := validateSingleSubagentPrompt(prompt, resolvedRoot, cfg, opts)
			if !ok {
				allValid = false
				failHasSkillRef = hasRef
				failHasExisting = hasEx
				failHasCitation = hasCit
				break
			}
		}
		if !allValid {
			subagentType := ""
			if types := extractAllStringFields(input.ToolInput, subagentTypeKeys); len(types) > 0 {
				subagentType = types[0]
			}
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionAll,
				rule:   "unbound_subagent_spawn",
				reason: formatUnboundSubagentReason(subagentType, failHasSkillRef, failHasExisting, failHasCitation, repoDomains),
			})
		}
	}

	if cfg.Mode == config.ModeProject && !nonGitGlobal && resolvedRoot != "" && len(cfg.Bar.BlockedNewGlobs) > 0 {
		scanTexts := append(slices.Clone(prompts), extractSubagentTaskStrings(input.ToolInput)...)
		if blockedHits := matchSubagentBlockedNewPaths(scanTexts, resolvedRoot, cfg.Bar.BlockedNewGlobs, opts); len(blockedHits) > 0 {
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionProtectedFile,
				rule:   "blocked_new_globs",
				reason: fmt.Sprintf(
					"subagent spawn blocked: prompt targets new path(s) matching bar.blocked_new_globs (%s); pause for explicit owner approval before spawning the subagent, then run 'stewardkit hooks allow-once --action protected-file --reason \"...\"'",
					strings.Join(prescreens.RedactStringSlice(blockedHits), ", "),
				),
			})
		}
	}

	if len(required) == 0 {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	if resolvedRoot != "" {
		requestedAction := required[0].action
		if len(required) > 1 {
			requestedAction = sweepreceipt.AllowActionAll
		}
		allowOpts := sweepreceipt.AllowOnceOptions{
			HomeDir:         opts.HomeDir,
			CallFingerprint: computeGuardCallFingerprint(input, effectiveCwd, requestedAction),
			Config:          cfg,
			Env:             opts.Env,
			Platform:        opts.Platform,
			Now:             opts.Now,
		}
		res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, requestedAction, allowOpts)
		if cerr != nil {
			return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
		}
		if res != nil && res.Consumed {
			return allowGuardDecision(cfg.Mode, event, "allowed via single-use stewardkit hooks allow-once token", "", true), nil
		}
	}

	if len(required) == 1 {
		return denyGuardDecision(cfg.Mode, event, required[0].rule, required[0].reason), nil
	}
	ruleNames := make([]string, len(required))
	for i, r := range required {
		ruleNames[i] = r.rule
	}
	return denyGuardDecision(
		cfg.Mode,
		event,
		required[0].rule,
		fmt.Sprintf(
			"multiple guards triggered (%s): %s; grant a single-use '--action all' exception via 'stewardkit hooks allow-once --action all --reason \"...\"'",
			strings.Join(ruleNames, ", "),
			required[0].reason,
		),
	), nil
}

func appendBoundedResponseText(b *strings.Builder, v any, depth int) {
	if v == nil || depth > maxSubagentResponseDepth || b.Len() >= maxSubagentResponseBytes {
		return
	}
	switch val := v.(type) {
	case string:
		appendBoundedString(b, val)
	case []string:
		for _, s := range val {
			appendBoundedString(b, s)
			if b.Len() >= maxSubagentResponseBytes {
				return
			}
		}
	case []any:
		for _, item := range val {
			appendBoundedResponseText(b, item, depth+1)
			if b.Len() >= maxSubagentResponseBytes {
				return
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			appendBoundedResponseText(b, val[k], depth+1)
			if b.Len() >= maxSubagentResponseBytes {
				return
			}
		}
	case map[string]string:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			appendBoundedString(b, val[k])
			if b.Len() >= maxSubagentResponseBytes {
				return
			}
		}
	}
}

func appendBoundedString(b *strings.Builder, s string) {
	if s == "" || b.Len() >= maxSubagentResponseBytes {
		return
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	rem := maxSubagentResponseBytes - b.Len()
	if rem <= 0 {
		return
	}
	if len(s) > rem {
		s = s[:rem]
	}
	b.WriteString(s)
}

func extractBoundedResponseText(v any) string {
	var b strings.Builder
	appendBoundedResponseText(&b, v, 0)
	return b.String()
}

func evaluatePostToolUseSubagent(resolvedRoot string, cfg *config.Config, input GuardInput, opts GuardOptions, nonGitGlobal bool) *GuardDecision {
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	if enforced, _ := isSubagentBindingEnforced(resolvedRoot, cfg, nonGitGlobal); !enforced {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	prompts := extractAllStringFields(input.ToolInput, subagentPromptKeys)
	if len(prompts) > 0 {
		allAuthoring := true
		for _, prompt := range prompts {
			if !isValidSpecialistAuthorPrompt(prompt, resolvedRoot, cfg, opts) {
				allAuthoring = false
				break
			}
		}
		if allAuthoring {
			return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
		}
	}
	respText := extractBoundedResponseText(input.ToolResponse)
	if strings.TrimSpace(respText) != "" && !loadedSkillCitationRE.MatchString(respText) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", missingSubagentCitationContext, false)
	}
	return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
}
