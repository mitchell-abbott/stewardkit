package hooks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/gitutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/perfspecs"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
	"github.com/mitchell-abbott/maldrek/v3/internal/sweepreceipt"
	"github.com/mitchell-abbott/maldrek/v3/internal/testparsers"
	"github.com/mitchell-abbott/maldrek/v3/internal/version"
)

const (
	maxSubagentResponseDepth       = 8
	maxSubagentResponseBytes       = 1 << 20 // 1 MiB
	maxDiscoveredSpecialistDomains = 64
	maxSubagentSkillPathChecks     = 64

	missingSubagentCitationContext = "Specialist citation missing: subagent reply omitted 'Loaded skill: <name> (<path>)' (or '[tailored]'). Treat uncited replies as incomplete per maldrek-orchestrate and re-run bound to a matched specialist SKILL.md."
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
		"use_subagent":    true,
		"delegate_task":   true,
		"run_subagent":    true,
		"call_subagent":   true,
		"create_subagent": true,
	}

	subagentMessageTools = map[string]bool{
		"send_message": true,
		"sendmessage":  true,
	}

	subagentMessageRecipientKeys = []string{"Recipient", "recipient", "to", "target_agent_id", "targetAgentId"}
	subagentMessageBodyKeys      = []string{"Message", "message", "content", "prompt"}

	modelCapableSpawnTools = map[string]bool{
		"invoke_subagent": true,
		"swarm":           true,
		"agent":           true,
		"task":            true,
		"spawn_agent":     true,
	}

	// Single linear RE2 regex for SKILL.md references inside subagent prompts.
	subagentSkillPathRE   = regexp.MustCompile("(?i)((?:[^\\s\"'()\\[\\]`<>=,;]*[/\\\\])?SKILL\\.md)\\b")
	loadedSkillCitationRE = regexp.MustCompile(`(?i)loaded skill:\s+\S+`)

	// Lightweight path-like token scan used only for architect-spec scope heuristics.
	architectScopePathRE = regexp.MustCompile(`[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]*[A-Za-z0-9_.-]`)

	// Canonical code extensions derived from all 27 language adapters and 9 companion format specs (excluding .mdx).
	canonicalCodeExtensions = buildCanonicalCodeExtensions()

	subagentPromptKeys      = []string{"prompt", "Prompt", "task", "Task", "message", "Message", "brief", "Brief"}
	subagentRuntimeTypeKeys = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "SubagentName", "subagent_name"}
	subagentLabelKeys       = []string{"Role", "role", "name", "Name", "AgentName", "agent_name"}
	subagentTypeKeys        = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "Role", "role", "name", "Name", "SubagentName", "subagent_name", "AgentName", "agent_name"}
	subagentModelKeys       = []string{"model", "Model", "model_id", "modelId"}
	swarmActionKeys         = []string{"action", "Action"}
)

func init() {
	stewardkitSubcmdClassifiers["spec"] = classifyStewardkitSpec
}

type labeledPrompt struct {
	key  string
	text string
}

func extractLabeledStringFields(toolInput map[string]any, keys []string) []labeledPrompt {
	if len(toolInput) == 0 {
		return nil
	}
	var out []labeledPrompt
	for _, k := range keys {
		if raw, ok := toolInput[k].(string); ok {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				out = append(out, labeledPrompt{key: k, text: trimmed})
			}
		}
	}
	return out
}

func isCompanionTaskKey(key string) bool {
	return strings.EqualFold(key, "task")
}

func isBenignSpecialistAuthorCompanionTask(text string) bool {
	return len(extractSubagentSkillPaths(text)) == 0 && indexFoldASCII(text, "loaded skill:") < 0
}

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

func extractSubagentSkillPaths(prompt string) []string {
	if prompt == "" || indexFoldASCII(prompt, "skill.md") < 0 {
		return nil
	}
	matches := subagentSkillPathRE.FindAllStringSubmatch(prompt, maxSubagentSkillPathChecks*2)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, min(len(matches), 4))
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		cand := strings.TrimSpace(m[1])
		if cand == "" || seen[cand] {
			continue
		}
		seen[cand] = true
		out = append(out, cand)
		if len(out) >= maxSubagentSkillPathChecks {
			break
		}
	}
	return out
}

func expandSkillTildePath(raw, homeDir string, env map[string]string, platform string) (string, bool) {
	if raw == "" || raw == "~" || strings.IndexByte(raw, 0) >= 0 || hasRawDotDotSegment(raw) {
		return "", false
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		base := strings.TrimSpace(homeDir)
		if base == "" {
			expanded, err := config.ExpandUserWithEnv("~", env, platform)
			if err != nil || strings.TrimSpace(expanded) == "" {
				return "", false
			}
			base = expanded
		}
		return filepath.Join(base, raw[2:]), true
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

func relSkillParentBase(cleanRel string) string {
	if dir := path.Dir(cleanRel); dir != "." && dir != "/" {
		return path.Base(dir)
	}
	return ""
}

func isUnsafeSpecialistFileErr(err error) bool {
	return errors.Is(err, fsutil.ErrSymlinkOrJunction) ||
		errors.Is(err, fsutil.ErrNotRegularFile)
}

// resolveSkillDiskPath resolves raw against resolvedRoot/homeDir using simple
// filepath.Clean + leaf symlink/junction checks.
func resolveSkillDiskPath(raw, resolvedRoot string, opts GuardOptions) (absPath, repoRel, parentBase string, err error) {
	expanded, ok := expandSkillTildePath(raw, opts.HomeDir, opts.Env, opts.Platform)
	if !ok {
		return "", "", "", fsutil.ErrInvalidPath
	}
	if filepath.IsAbs(expanded) {
		cleaned := filepath.Clean(expanded)
		if resolvedRoot != "" {
			if rel, inside := containmentRelativePath(resolvedRoot, cleaned, opts.Platform); inside {
				cleanRel, relOK := normalizeSafeRelSkillPath(rel)
				if !relOK {
					return "", "", "", fsutil.ErrInvalidPath
				}
				return cleaned, cleanRel, relSkillParentBase(cleanRel), nil
			}
		}
		return cleaned, "", filepath.Base(filepath.Dir(cleaned)), nil
	}
	cleanRel, relOK := normalizeSafeRelSkillPath(expanded)
	if !relOK {
		return "", "", "", fsutil.ErrInvalidPath
	}
	if resolvedRoot == "" {
		return "", "", "", fsutil.ErrInvalidPath
	}
	return filepath.Join(resolvedRoot, filepath.FromSlash(cleanRel)), cleanRel, relSkillParentBase(cleanRel), nil
}

func readRegularNonSymlinkSkill(
	raw, resolvedRoot string,
	opts GuardOptions,
	maxBytes int64,
) (data []byte, repoRel, parentBase string, oversize bool, err error) {
	absPath, repoRel, parentBase, rerr := resolveSkillDiskPath(raw, resolvedRoot, opts)
	if rerr != nil {
		return nil, "", "", false, rerr
	}
	if isLink, lerr := fsutil.IsSymlinkOrJunction(absPath); lerr != nil {
		return nil, "", "", false, lerr
	} else if isLink {
		return nil, "", "", false, fsutil.ErrSymlinkOrJunction
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, "", "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "", "", false, err
	}
	if !info.Mode().IsRegular() {
		return nil, "", "", false, fsutil.ErrNotRegularFile
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", "", false, err
	}
	if int64(len(b)) > maxBytes {
		return b[:maxBytes], repoRel, parentBase, true, nil
	}
	return b, repoRel, parentBase, false, nil
}

func isRegularNonSymlinkSkill(raw, resolvedRoot string, opts GuardOptions) bool {
	absPath, _, _, err := resolveSkillDiskPath(raw, resolvedRoot, opts)
	if err != nil {
		return false
	}
	if isLink, lerr := fsutil.IsSymlinkOrJunction(absPath); lerr != nil || isLink {
		return false
	}
	info, err := os.Stat(absPath)
	return err == nil && info.Mode().IsRegular()
}

// indexFoldASCII finds the first ASCII case-insensitive occurrence of
// lowerNeedle (which must be ASCII lowercase) in s.
func indexFoldASCII(s, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if n > len(s) {
		return -1
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	lastStart := len(s) - n
	for i := 0; i <= lastStart; i++ {
		c := s[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			sc := s[i+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 'a' - 'A'
			}
			if sc != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

type boundSkillMeta struct {
	domain             string
	loadedSkill        string
	tier               string
	effort             string
	reservedSteward    bool
	invalidReason      string
	legacyGateDWarning string
	unsafeReason       string
}

var (
	legacyBodySizeThreshold = version.SemVer{Major: 3, Minor: 1, Patch: 0}

	legacyPreV3DowngradableCodes = map[string]bool{
		"missing_hard_blocker":        true,
		"adversarial_mission_framing": true,
		"vendor_model_name":           true,
		"skill_body_too_large":        true,
	}

	legacyPreV3_1DowngradableCodes = map[string]bool{
		"skill_body_too_large": true,
	}
)

func isSemverMajorBelow(raw string, maxMajor int) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexAny(s, ".-+"); idx >= 0 {
		s = s[:idx]
	}
	major, err := strconv.Atoi(s)
	if err != nil {
		return false
	}
	return major >= 0 && major < maxMajor
}

func isLegacyPreV3RepoSpecialist(repoRel string, isRepoSpec bool, fm map[string]string) bool {
	if repoRel == "" {
		return false
	}
	isLegacyPath := strings.HasPrefix(strings.ToLower(repoRel), ".stewardkit/specialists/")
	if !isRepoSpec && !isLegacyPath {
		return false
	}
	if isLegacyPath {
		return true
	}
	if fm == nil {
		return false
	}
	return strings.TrimSpace(fm["stewardkit_version"]) != "" || isSemverMajorBelow(fm["maldrek_version"], 3)
}

func isLegacyPreV3_1RepoSpecialist(repoRel string, isRepoSpec bool, fm map[string]string) bool {
	if repoRel == "" {
		return false
	}
	isLegacyPath := strings.HasPrefix(strings.ToLower(repoRel), ".stewardkit/specialists/")
	if !isRepoSpec && !isLegacyPath {
		return false
	}
	if isLegacyPreV3RepoSpecialist(repoRel, isRepoSpec, fm) {
		return true
	}
	if fm == nil {
		return false
	}
	sv, ok := version.ParseSemVer(fm["maldrek_version"])
	return ok && version.CompareSemVer(sv, legacyBodySizeThreshold) < 0
}

func allSkillErrorsInSet(errs []skills.ValidationIssue, allowed map[string]bool) bool {
	if len(errs) == 0 {
		return false
	}
	for _, iss := range errs {
		if !allowed[iss.Code] {
			return false
		}
	}
	return true
}

func isSwarmMonitorSkill(parentBase string, fm map[string]string) bool {
	if !strings.EqualFold(strings.TrimSpace(parentBase), "swarm_monitor") {
		return false
	}
	if fm == nil {
		return true
	}
	name := strings.TrimSpace(fm["name"])
	return name == "" || strings.EqualFold(name, "swarm_monitor")
}

func isReservedStewardSkillName(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return (strings.HasPrefix(lower, "maldrek-") && !strings.HasPrefix(lower, "maldrek-tailored-")) ||
		strings.HasPrefix(lower, "steward-")
}

func isReservedStewardSkill(parentBase string, fm map[string]string) bool {
	if isReservedStewardSkillName(parentBase) {
		return true
	}
	if fm != nil && isReservedStewardSkillName(fm["name"]) {
		return true
	}
	return false
}

func isCacheTailoredSkillPath(raw, resolvedRoot string, cfg *config.Config, opts GuardOptions) bool {
	expanded, ok := expandSkillTildePath(raw, opts.HomeDir, opts.Env, opts.Platform)
	if !ok || !filepath.IsAbs(expanded) {
		return false
	}
	cleaned := filepath.Clean(expanded)
	rawSlashed := strings.ToLower(filepath.ToSlash(cleaned))
	if strings.Contains(rawSlashed, "/maldrek/tailored/") || strings.Contains(rawSlashed, "/stewardkit/tailored/") {
		return true
	}
	if resolvedRoot != "" {
		if expectedDir, kind, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
			RepoRoot: resolvedRoot,
			Config:   cfg,
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		}); err == nil && kind == skills.TailoredStorageCache && expectedDir != "" {
			if _, inside := containmentRelativePath(filepath.Clean(expectedDir), cleaned, opts.Platform); inside {
				return true
			}
		}
	}
	return false
}

func readProjectHardBlockerHeadings(resolvedRoot string, cfg *config.Config) []string {
	if resolvedRoot == "" || cfg == nil || cfg.Mode != config.ModeProject {
		return nil
	}
	agentsMD, err := fsutil.ReadRegularUTF8InRoot(resolvedRoot, "AGENTS.md", 1<<20)
	if err != nil || agentsMD == "" {
		return nil
	}
	return skills.ExtractHardBlockerHeadings(agentsMD)
}

func resolveSkillMetaFromData(
	ctx context.Context,
	rawPath string,
	data []byte,
	oversize bool,
	repoRel, parentBase, resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
	caseInsensitive bool,
	hardBlockerCache *[]string,
	hardBlockerLoaded *bool,
) boundSkillMeta {
	var meta boundSkillMeta
	if repoRel != "" {
		meta.loadedSkill = repoRel
	} else {
		meta.loadedSkill = strings.TrimSpace(rawPath)
	}
	var fm map[string]string
	if utf8.Valid(data) {
		fm = skills.ParseFrontmatter(string(data))
	}
	if isReservedStewardSkill(parentBase, fm) {
		meta.reservedSteward = true
		return meta
	}
	isRepoSpec := false
	isLegacyStewardkitSpec := false
	repoDomain := ""
	if repoRel != "" {
		isLegacyStewardkitSpec = strings.HasPrefix(strings.ToLower(repoRel), ".stewardkit/specialists/")
		if extracted, ok := extractRepoSpecialistDomain(repoRel, cfg, caseInsensitive, opts.Platform); ok {
			isRepoSpec = true
			repoDomain = extracted
		}
	}
	isCacheSpec := isCacheTailoredSkillPath(rawPath, resolvedRoot, cfg, opts)
	isTailoredFM := fm != nil && strings.EqualFold(strings.TrimSpace(fm["tailored"]), "true")

	if fm != nil {
		if slug, err := skills.ValidateDomainSlug(strings.ToLower(strings.TrimSpace(fm["domain"]))); err == nil {
			meta.domain = slug
		}
		if t := strings.ToLower(strings.TrimSpace(fm["recommended_model_tier"])); config.IsValidModelTier(t) {
			meta.tier = t
		}
		if e := strings.ToLower(strings.TrimSpace(fm["recommended_effort"])); config.IsValidEffortLevel(e) {
			meta.effort = e
		}
	}
	if meta.domain == "" && repoDomain != "" {
		if slug, err := skills.ValidateDomainSlug(strings.ToLower(strings.TrimSpace(repoDomain))); err == nil {
			meta.domain = slug
		}
	}
	if meta.domain == "" && parentBase != "" {
		if slug, err := skills.ValidateDomainSlug(strings.ToLower(strings.TrimSpace(parentBase))); err == nil {
			meta.domain = slug
		} else if !isRepoSpec && !isCacheSpec && !isTailoredFM && isSwarmMonitorSkill(parentBase, fm) {
			meta.domain = "swarm-monitor"
			if meta.tier == "" {
				meta.tier = config.ModelTierLightweight
			}
			if meta.effort == "" {
				meta.effort = config.EffortLow
			}
		}
	}

	if isRepoSpec || isLegacyStewardkitSpec || isCacheSpec || isTailoredFM {
		safePath := prescreens.RedactSecretsInText(rawPath)
		if oversize {
			meta.invalidReason = fmt.Sprintf("referenced specialist skill %q exceeds maximum size of %d bytes", safePath, skills.MaxSkillReadBytes)
			return meta
		}
		if !utf8.Valid(data) {
			meta.invalidReason = fmt.Sprintf("referenced specialist skill %q is not valid UTF-8", safePath)
			return meta
		}
		valOpts := skills.ValidateTailoredOptions{
			Domain: meta.domain,
			Config: cfg,
			Now:    opts.Now,
		}
		if cfg != nil && cfg.Mode == config.ModeProject && skills.HardBlockerRequiredDomains[meta.domain] {
			if hardBlockerLoaded != nil && !*hardBlockerLoaded {
				*hardBlockerLoaded = true
				*hardBlockerCache = readProjectHardBlockerHeadings(resolvedRoot, cfg)
			}
			if hardBlockerCache != nil && len(*hardBlockerCache) > 0 {
				valOpts.Context = &skills.RepoContextPacket{
					Policy: skills.RepoPolicyCues{
						Mode:                cfg.Mode,
						Profile:             cfg.Profile,
						HardBlockerHeadings: *hardBlockerCache,
					},
				}
			}
		}
		valRes, valErr := skills.ValidateTailoredSkillContent(ctx, rawPath, string(data), valOpts)
		if valErr != nil {
			meta.invalidReason = fmt.Sprintf("referenced specialist skill %q failed validation: %s", safePath, prescreens.RedactSecretsInText(valErr.Error()))
			return meta
		}
		if valRes == nil || !valRes.OK {
			var errs []string
			if valRes != nil {
				for _, iss := range valRes.Errors {
					errs = append(errs, fmt.Sprintf("[%s] %s", iss.Code, prescreens.RedactSecretsInText(iss.Message)))
					if len(errs) >= 3 {
						break
					}
				}
			}
			detail := strings.Join(errs, "; ")
			if detail == "" {
				detail = "failed Gate A-E validation"
			}
			if valRes != nil && isLegacyPreV3RepoSpecialist(repoRel, isRepoSpec, fm) &&
				allSkillErrorsInSet(valRes.Errors, legacyPreV3DowngradableCodes) {
				meta.legacyGateDWarning = fmt.Sprintf(
					"Legacy pre-v3 repo specialist %q has Gate D body drift (%s). Allowed during migration; update its Markdown body + generated_at via specialist-author and run 'maldrek skills sync-metadata'.",
					safePath,
					detail,
				)
			} else if valRes != nil && isLegacyPreV3_1RepoSpecialist(repoRel, isRepoSpec, fm) &&
				allSkillErrorsInSet(valRes.Errors, legacyPreV3_1DowngradableCodes) {
				meta.legacyGateDWarning = fmt.Sprintf(
					"Legacy pre-v3.1.0 repo specialist %q exceeds the %d-byte skill body cap (%s). Allowed during migration; tighten its Markdown body losslessly + update generated_at via specialist-author and run 'maldrek skills sync-metadata'.",
					safePath,
					harnesses.AntigravityMaxSkillBodyBytes,
					detail,
				)
			} else {
				meta.invalidReason = fmt.Sprintf("referenced specialist skill %q failed Gate A-E validation: %s", safePath, detail)
				return meta
			}
		}
	}
	return meta
}

type subagentBoundResolution struct {
	loadedDomains              []string
	domainMeta                 map[string]boundSkillMeta
	boundDomain                string
	boundSkill                 string
	boundTier                  string
	boundEffort                string
	reservedStewardRef         bool
	explicitReservedStewardRef bool
	explicitLoadedSkillRef     bool
	invalidSkillReason         string
	legacyWarnings             []string
	unsafeSkillReason          string
}

type subagentSkillResolver struct {
	resolvedRoot      string
	cfg               *config.Config
	opts              GuardOptions
	caseInsensitive   bool
	metaCache         map[string]boundSkillMeta
	existsCache       map[string]bool
	hardBlockerCache  []string
	hardBlockerLoaded bool
}

func newSubagentSkillResolver(resolvedRoot string, cfg *config.Config, opts GuardOptions) *subagentSkillResolver {
	return &subagentSkillResolver{
		resolvedRoot:    resolvedRoot,
		cfg:             cfg,
		opts:            opts,
		caseInsensitive: isCaseInsensitivePlatform(opts.Platform),
		metaCache:       make(map[string]boundSkillMeta, 8),
		existsCache:     make(map[string]bool, 8),
	}
}

func (r *subagentSkillResolver) hasExistingRegularSkillFile(candidates []string) bool {
	for _, raw := range candidates {
		if exists, cached := r.existsCache[raw]; cached {
			if exists {
				return true
			}
			continue
		}
		exists := isRegularNonSymlinkSkill(raw, r.resolvedRoot, r.opts)
		r.existsCache[raw] = exists
		if exists {
			return true
		}
	}
	return false
}

func (r *subagentSkillResolver) isSpecialistStoreOrCachePath(raw string) bool {
	if isSpecialistAuthorSkillPath(raw, r.opts.HomeDir, r.opts.Env, r.opts.Platform) || isCacheTailoredSkillPath(raw, r.resolvedRoot, r.cfg, r.opts) {
		return true
	}
	_, repoRel, _, err := resolveSkillDiskPath(raw, r.resolvedRoot, r.opts)
	if err != nil || repoRel == "" {
		return false
	}
	_, isRepoSpec := extractRepoSpecialistDomain(repoRel, r.cfg, r.caseInsensitive, r.opts.Platform)
	return isRepoSpec
}

func isSpecialistAuthorSkillPath(raw, homeDir string, env map[string]string, platform string) bool {
	expanded, ok := expandSkillTildePath(raw, homeDir, env, platform)
	if !ok {
		return false
	}
	norm := strings.ToLower(filepath.ToSlash(expanded))
	return strings.HasSuffix(norm, "/specialist-author/skill.md") || norm == "specialist-author/skill.md"
}

func isValidSpecialistAuthorPrompt(prompt string, cfg *config.Config, opts GuardOptions) bool {
	if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return false
	}
	if indexFoldASCII(prompt, "loaded skill:") >= 0 {
		for _, p := range extractSubagentSkillPaths(prompt) {
			if isSpecialistAuthorSkillPath(p, opts.HomeDir, opts.Env, opts.Platform) {
				return true
			}
		}
	}
	if idx := indexFoldASCII(prompt, "act as specialist author"); idx == 0 || (idx > 0 && (prompt[idx-1] == '\n' || prompt[idx-1] == ' ')) {
		return indexFoldASCII(prompt, "skills validate") >= 0 || indexFoldASCII(prompt, "tailor-brief") >= 0
	}
	return false
}

func isConcreteSkillPath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	dir := path.Dir(norm)
	if dir == "" || dir == "." || dir == "/" || dir == "~" {
		return false
	}
	if len(dir) == 2 && ((dir[0] >= 'A' && dir[0] <= 'Z') || (dir[0] >= 'a' && dir[0] <= 'z')) && dir[1] == ':' {
		return false
	}
	return true
}

func extractLoadedSkillPaths(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		idx := indexFoldASCII(line, "loaded skill:")
		if idx < 0 {
			continue
		}
		clause := line[idx+len("loaded skill:"):]
		for _, p := range extractSubagentSkillPaths(clause) {
			if !isConcreteSkillPath(p) {
				continue
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func (r *subagentSkillResolver) resolveBoundInfo(
	ctx context.Context,
	prompts, taskTexts []string,
) subagentBoundResolution {
	if len(prompts) == 0 && len(taskTexts) == 0 {
		return subagentBoundResolution{}
	}

	domainMeta := make(map[string]boundSkillMeta, 4)
	reservedStewardRef := false
	explicitReservedStewardRef := false
	explicitLoadedSkillRef := false
	invalidSkillReason := ""
	var legacyWarnings []string
	appendLegacyWarning := func(w string) {
		if w != "" && !slices.Contains(legacyWarnings, w) {
			legacyWarnings = append(legacyWarnings, w)
		}
	}
	unsafeSkillReason := ""

	recordDomainMeta := func(meta boundSkillMeta) {
		if meta.domain != "" {
			if prev, exists := domainMeta[meta.domain]; !exists || (prev.tier == "" && meta.tier != "") || (prev.effort == "" && meta.effort != "") {
				domainMeta[meta.domain] = meta
			}
		}
	}

	resolveOne := func(raw string, explicit bool) (string, bool) {
		if explicit && isConcreteSkillPath(raw) {
			explicitLoadedSkillRef = true
		}
		if meta, cached := r.metaCache[raw]; cached {
			if meta.reservedSteward {
				reservedStewardRef = true
				if explicit {
					explicitReservedStewardRef = true
				}
				return "", false
			}
			if meta.unsafeReason != "" {
				if unsafeSkillReason == "" {
					unsafeSkillReason = meta.unsafeReason
				}
				return "", false
			}
			if meta.invalidReason != "" && invalidSkillReason == "" {
				invalidSkillReason = meta.invalidReason
			}
			if meta.legacyGateDWarning != "" {
				appendLegacyWarning(meta.legacyGateDWarning)
			}
			recordDomainMeta(meta)
			return meta.domain, meta.domain != ""
		}
		data, repoRel, parentBase, oversize, readErr := readRegularNonSymlinkSkill(
			raw, r.resolvedRoot, r.opts, skills.MaxSkillReadBytes,
		)
		r.existsCache[raw] = readErr == nil && !oversize
		if readErr != nil {
			var emptyMeta boundSkillMeta
			if isUnsafeSpecialistFileErr(readErr) && r.isSpecialistStoreOrCachePath(raw) {
				emptyMeta.unsafeReason = fmt.Sprintf(
					"referenced specialist skill %q is a symlink or non-regular file and cannot be bound",
					prescreens.RedactSecretsInText(raw),
				)
				if unsafeSkillReason == "" {
					unsafeSkillReason = emptyMeta.unsafeReason
				}
			}
			r.metaCache[raw] = emptyMeta
			return "", false
		}
		meta := resolveSkillMetaFromData(
			ctx, raw, data, oversize, repoRel, parentBase, r.resolvedRoot, r.cfg, r.opts, r.caseInsensitive,
			&r.hardBlockerCache, &r.hardBlockerLoaded,
		)
		r.metaCache[raw] = meta
		if meta.reservedSteward {
			reservedStewardRef = true
			if explicit {
				explicitReservedStewardRef = true
			}
			return "", false
		}
		if meta.invalidReason != "" && invalidSkillReason == "" {
			invalidSkillReason = meta.invalidReason
		}
		if meta.legacyGateDWarning != "" {
			appendLegacyWarning(meta.legacyGateDWarning)
		}
		recordDomainMeta(meta)
		return meta.domain, meta.domain != ""
	}

	hadExplicitProblem := func() bool {
		return invalidSkillReason != "" || unsafeSkillReason != ""
	}
	loadedSet := make(map[string]bool)
	resolveText := func(text string) {
		explicitPaths := extractLoadedSkillPaths(text)
		resolvedExplicit := false
		for _, p := range explicitPaths {
			if dom, ok := resolveOne(p, true); ok {
				loadedSet[dom] = true
				resolvedExplicit = true
			}
		}
		if !resolvedExplicit && !hadExplicitProblem() {
			for _, p := range extractSubagentSkillPaths(text) {
				if !isConcreteSkillPath(p) {
					continue
				}
				if dom, ok := resolveOne(p, false); ok {
					loadedSet[dom] = true
				}
			}
		}
	}
	for _, prompt := range prompts {
		if isValidSpecialistAuthorPrompt(prompt, r.cfg, r.opts) {
			loadedSet["specialist-author"] = true
			for _, p := range extractLoadedSkillPaths(prompt) {
				if isSpecialistAuthorSkillPath(p, r.opts.HomeDir, r.opts.Env, r.opts.Platform) {
					_, _ = resolveOne(p, true)
				}
			}
			continue
		}
		resolveText(prompt)
	}
	for _, taskText := range taskTexts {
		resolveText(taskText)
	}

	res := subagentBoundResolution{
		reservedStewardRef:         reservedStewardRef,
		explicitReservedStewardRef: explicitReservedStewardRef,
		explicitLoadedSkillRef:     explicitLoadedSkillRef,
		invalidSkillReason:         invalidSkillReason,
		legacyWarnings:             legacyWarnings,
		unsafeSkillReason:          unsafeSkillReason,
	}
	if len(loadedSet) > 0 {
		loadedDomains := make([]string, 0, len(loadedSet))
		for dom := range loadedSet {
			loadedDomains = append(loadedDomains, dom)
		}
		slices.Sort(loadedDomains)
		res.loadedDomains = loadedDomains
		res.domainMeta = domainMeta
		if len(loadedDomains) == 1 {
			m := domainMeta[loadedDomains[0]]
			res.boundDomain = loadedDomains[0]
			res.boundSkill = m.loadedSkill
			res.boundTier = m.tier
			res.boundEffort = m.effort
		}
	}
	return res
}

func modelListContains(models []string, target string) bool {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return false
	}
	for _, m := range models {
		if strings.EqualFold(strings.TrimSpace(m), trimmed) {
			return true
		}
	}
	return false
}

type swarmWorkerSpec struct {
	prompts        []string
	labeledPrompts []labeledPrompt
	taskTexts      []string
	models         []string
	types          []string
	runtimeTypes   []string
}

func extractNestedSwarmWorkers(toolInput map[string]any) []swarmWorkerSpec {
	if len(toolInput) == 0 {
		return nil
	}
	var out []swarmWorkerSpec
	for _, key := range []string{"agents", "Agents", "workers", "Workers", "tasks", "Tasks"} {
		items, ok := toolInput[key].([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			lps := extractLabeledStringFields(m, subagentPromptKeys)
			prompts := make([]string, 0, len(lps))
			for _, lp := range lps {
				prompts = append(prompts, lp.text)
			}
			out = append(out, swarmWorkerSpec{
				prompts:        prompts,
				labeledPrompts: lps,
				taskTexts:      extractSubagentTaskStrings(m),
				models:         extractAllStringFields(m, subagentModelKeys),
				types:          extractAllStringFields(m, subagentTypeKeys),
				runtimeTypes:   extractAllStringFields(m, subagentRuntimeTypeKeys),
			})
		}
	}
	return out
}

func resolveActiveHarnessTierMap(
	effectiveFormat string,
	tierMap map[string]config.HarnessTierMap,
) (config.HarnessTierMap, bool) {
	if len(tierMap) == 0 {
		return config.HarnessTierMap{}, false
	}
	normFmt := strings.ToLower(strings.TrimSpace(effectiveFormat))
	if normFmt != "" {
		if hm, ok := tierMap[normFmt]; ok && !hm.IsEmpty() {
			return hm, true
		}
		return config.HarnessTierMap{}, false
	}
	keys := make([]string, 0, len(tierMap))
	for k := range tierMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if hm := tierMap[k]; !hm.IsEmpty() {
			return hm, true
		}
	}
	return config.HarnessTierMap{}, false
}

func resolveTierMapModelMaxTier(
	reqModel, boundDomain, effectiveFormat string,
	tierMap map[string]config.HarnessTierMap,
) (domainOverride, inAnyTierMap bool, maxTier string) {
	if len(tierMap) == 0 || strings.TrimSpace(reqModel) == "" {
		return false, false, ""
	}
	inspectHM := func(hm config.HarnessTierMap, maxRank *int) {
		if boundDomain != "" && len(hm.Domains) > 0 {
			if modelListContains(hm.Domains[boundDomain], reqModel) {
				domainOverride = true
				inAnyTierMap = true
			}
		}
		if !inAnyTierMap {
			for _, domModels := range hm.Domains {
				if modelListContains(domModels, reqModel) {
					inAnyTierMap = true
					break
				}
			}
		}
		for _, tier := range config.ValidModelTiers {
			if modelListContains(hm.TierModels(tier), reqModel) {
				inAnyTierMap = true
				if rank := config.ModelTierRank(tier); rank > *maxRank {
					*maxRank = rank
					maxTier = tier
				}
			}
		}
	}
	maxRank := 0
	normFmt := strings.ToLower(strings.TrimSpace(effectiveFormat))
	if normFmt != "" {
		if hm, ok := tierMap[normFmt]; ok && !hm.IsEmpty() {
			inspectHM(hm, &maxRank)
			return domainOverride, inAnyTierMap, maxTier
		}
	}
	for _, hm := range tierMap {
		inspectHM(hm, &maxRank)
	}
	return domainOverride, inAnyTierMap, maxTier
}

func formatAllowedTierMapModels(boundDomain, minTier string, hm config.HarnessTierMap) string {
	var allowed []string
	seen := make(map[string]bool)
	addModels := func(models []string) {
		for _, m := range models {
			trimmed := strings.TrimSpace(m)
			if trimmed == "" || seen[strings.ToLower(trimmed)] {
				continue
			}
			seen[strings.ToLower(trimmed)] = true
			allowed = append(allowed, prescreens.RedactSecretsInText(trimmed))
		}
	}
	if boundDomain != "" && len(hm.Domains) > 0 {
		addModels(hm.Domains[boundDomain])
	}
	for _, tier := range config.ValidModelTiers {
		if config.ModelTierMeetsFloor(tier, minTier) {
			addModels(hm.TierModels(tier))
		}
	}
	return strings.Join(allowed, ", ")
}

func quoteShellPathArg(raw string) string {
	s := prescreens.RedactSecretsInText(strings.TrimSpace(raw))
	if s == "" || !utf8.ValidString(s) || strings.HasPrefix(s, "-") {
		return ""
	}
	needsQuote := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return ""
		}
		switch r {
		case '\'', '"', '`', '$', '&', '|', ';', '<', '>', '(', ')', '!', '^', '%':
			return ""
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == '_' || r == '-' || r == ':' || r == '+' || r == '@' {
			continue
		}
		needsQuote = true
	}
	if !needsQuote {
		return s
	}
	return "'" + s + "'"
}

func isAntigravityLeadSession(env map[string]string, conversationID string) bool {
	leadConvID := strings.TrimSpace(lookupEnv(env, "MALDREK_LEAD_CONVERSATION_ID"))
	return leadConvID != "" && strings.TrimSpace(conversationID) == leadConvID
}

func newModelBelowFloorDeny(resolvedRoot, detail string) *requiredAllowOnce {
	return &requiredAllowOnce{
		action: sweepreceipt.AllowActionAll,
		rule:   "model_below_floor",
		reason: fmt.Sprintf(
			"subagent spawn blocked: %s; grant a single-use exception via '%s'",
			detail,
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
		),
	}
}

func formatAllowOnceCmd(resolvedRoot, action string) string {
	safeAction := prescreens.RedactSecretsInText(strings.TrimSpace(action))
	if safeAction == "" {
		safeAction = sweepreceipt.AllowActionAll
	}
	repoArg := ""
	if q := quoteShellPathArg(resolvedRoot); q != "" {
		repoArg = " --repo " + q
	}
	return fmt.Sprintf("maldrek hooks allow-once --action %s%s --reason \"...\"", safeAction, repoArg)
}

type resolvedWorkerModelTelemetry struct {
	domain         string
	loadedSkill    string
	recTier        string
	recEffort      string
	minTier        string
	minEffort      string
	model          string
	resolvedTier   string
	resolvedEffort string
	harness        string
	modelCapable   bool
	source         string
}

func formatVerifiedSpawnBinding(t resolvedWorkerModelTelemetry) string {
	safeDom := prescreens.RedactSecretsInText(t.domain)
	safeModel := prescreens.RedactSecretsInText(strings.TrimSpace(t.model))
	if safeModel == "" {
		safeModel = "inherit"
	}
	resTier := t.resolvedTier
	if resTier == "" {
		resTier = "unmapped"
	}
	resEffort := t.resolvedEffort
	if resEffort == "" {
		resEffort = "unspecified"
	}
	src := t.source
	if src == "" {
		src = "explicit"
	}
	return fmt.Sprintf(
		"Verified spawn binding: domain=%s | baseline=%s/%s (floor=%s/%s) | model=%s (tier=%s, effort=%s, source=%s) — report this exact baseline and launched model in chat.",
		safeDom,
		t.recTier,
		t.recEffort,
		t.minTier,
		t.minEffort,
		safeModel,
		resTier,
		resEffort,
		src,
	)
}

func recordObservedSubagentSpawns(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
	tels []resolvedWorkerModelTelemetry,
) {
	if len(tels) == 0 || cfg == nil || cfg.Mode == config.ModeExcluded || strings.TrimSpace(resolvedRoot) == "" {
		return
	}
	entries := make([]sweepreceipt.ObservedSpawnEntry, 0, len(tels))
	ts := ""
	if opts.Now != nil {
		ts = opts.Now().UTC().Format(time.RFC3339Nano)
	}
	var (
		freezeLoaded bool
		treeHash     string
	)
	for _, tel := range tels {
		dom := strings.ToLower(strings.TrimSpace(tel.domain))
		if dom == "" {
			continue
		}
		if !freezeLoaded {
			freezeLoaded = true
			if freezeRes, ferr := sweepreceipt.ReadFreezeState(ctx, resolvedRoot, sweepreceipt.FreezeOptions{
				HomeDir:  opts.HomeDir,
				Config:   cfg,
				Env:      opts.Env,
				Platform: opts.Platform,
				Now:      opts.Now,
			}); ferr == nil && freezeRes != nil && freezeRes.Active && freezeRes.State != nil {
				treeHash = strings.TrimSpace(freezeRes.State.NonExemptTreeHash)
			}
		}
		modelCapable := tel.modelCapable
		entries = append(entries, sweepreceipt.ObservedSpawnEntry{
			Timestamp:      ts,
			TreeHash:       treeHash,
			Domain:         dom,
			LoadedSkill:    tel.loadedSkill,
			Model:          tel.model,
			ResolvedTier:   tel.resolvedTier,
			ResolvedEffort: tel.resolvedEffort,
			Harness:        tel.harness,
			ModelCapable:   &modelCapable,
			Source:         tel.source,
		})
	}
	if len(entries) == 0 {
		return
	}
	_ = sweepreceipt.RecordObservedSpawns(
		resolvedRoot,
		cfg.Mode,
		entries,
		config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		},
	)
}

func evaluateSingleWorkerModels(
	modelVals []string,
	resolvedRoot, toolLower, effectiveFormat string,
	bound subagentBoundResolution,
	cfg *config.Config,
) (reqAllow *requiredAllowOnce, advisoryContext string, telemetry *resolvedWorkerModelTelemetry) {
	effFloor := skills.ResolveEffectiveDomainFloor(bound.boundDomain, effectiveFormat, cfg)
	minTier, minEffort := effFloor.EffectiveMinTier, effFloor.EffectiveMinEffort
	recTier, recEffort := skills.DefaultModelRecommendation(bound.boundDomain)
	if config.IsValidModelTier(bound.boundTier) &&
		(effFloor.EnforcementMode != "enforce" || config.ModelTierMeetsFloor(bound.boundTier, minTier)) {
		recTier = bound.boundTier
	}
	if config.IsValidEffortLevel(bound.boundEffort) &&
		(effFloor.EnforcementMode != "enforce" || config.EffortMeetsFloor(bound.boundEffort, minEffort)) {
		recEffort = bound.boundEffort
	}

	safeDom := prescreens.RedactSecretsInText(bound.boundDomain)
	advisory := fmt.Sprintf(
		"Model routing advisory (%s): recommended %s / %s (minimum floor: %s / %s).",
		safeDom,
		recTier,
		recEffort,
		minTier,
		minEffort,
	)

	activeHM, hasActiveTM := resolveActiveHarnessTierMap(effectiveFormat, cfg.Specialists.TierMap)
	modelCapable := modelCapableSpawnTools[toolLower]
	routingRecommended := strings.TrimSpace(cfg.Specialists.ModelRouting) == "" ||
		strings.EqualFold(strings.TrimSpace(cfg.Specialists.ModelRouting), config.DefaultSpecialistsModelRouting)
	enforceFloors := effFloor.EnforcementMode == "enforce" && routingRecommended
	emitFloorAdvisories := effFloor.EnforcementMode != "off" && routingRecommended
	reqExplicitMode := cfg.EffectiveRequireExplicitModel()

	hasExplicitNonInherit := false
	hasInheritOrEmpty := len(modelVals) == 0
	var extraAdvisories []string
	addAdvisory := func(msg string) {
		if emitFloorAdvisories && msg != "" && !slices.Contains(extraAdvisories, msg) {
			extraAdvisories = append(extraAdvisories, msg)
		}
	}

	addFloorOrRecAdvisory := func(label string, belowFloor, belowRec bool) {
		if belowFloor {
			addAdvisory(fmt.Sprintf(
				"Model routing advisory (%s): %s is below minimum floor (%s/%s) and recommended %s/%s.",
				safeDom, label, minTier, minEffort, recTier, recEffort,
			))
		} else if belowRec {
			addAdvisory(fmt.Sprintf(
				"Model routing advisory (%s): %s meets minimum floor (%s/%s) but is below recommended %s/%s.",
				safeDom, label, minTier, minEffort, recTier, recEffort,
			))
		}
	}

	tel := resolvedWorkerModelTelemetry{
		domain:       bound.boundDomain,
		loadedSkill:  bound.boundSkill,
		recTier:      recTier,
		recEffort:    recEffort,
		minTier:      minTier,
		minEffort:    minEffort,
		harness:      strings.ToLower(strings.TrimSpace(effectiveFormat)),
		modelCapable: modelCapable,
		source:       "explicit",
	}

	for _, rawModel := range modelVals {
		reqModel := strings.TrimSpace(rawModel)
		if reqModel == "" || strings.EqualFold(reqModel, "inherit") {
			hasInheritOrEmpty = true
			if tel.model == "" {
				tel.model = "inherit"
			}
			continue
		}
		hasExplicitNonInherit = true
		modelEffort := config.ExtractModelEffort(reqModel)
		lowerModel := strings.ToLower(reqModel)

		if config.IsValidModelTier(lowerModel) {
			if tel.model == "" || tel.model == "inherit" {
				tel.model = reqModel
				tel.resolvedTier = lowerModel
				tel.resolvedEffort = modelEffort
				tel.source = "explicit"
			}
			if enforceFloors && !config.ModelTierMeetsFloor(lowerModel, minTier) {
				return newModelBelowFloorDeny(resolvedRoot, fmt.Sprintf(
					"literal model tier %q is below minimum floor %q for bound specialist domain %q (recommended: %s/%s); use a >= %s tier/model",
					prescreens.RedactSecretsInText(reqModel),
					prescreens.RedactSecretsInText(minTier),
					safeDom,
					recTier,
					recEffort,
					prescreens.RedactSecretsInText(minTier),
				)), "", &tel
			}
			addFloorOrRecAdvisory(
				fmt.Sprintf("literal tier %q", prescreens.RedactSecretsInText(reqModel)),
				!config.ModelTierMeetsFloor(lowerModel, minTier),
				!config.ModelTierMeetsFloor(lowerModel, recTier),
			)
			continue
		}

		if !hasActiveTM {
			if tel.model == "" || tel.model == "inherit" {
				tel.model = reqModel
				tel.resolvedTier = ""
				tel.resolvedEffort = modelEffort
				tel.source = "explicit"
			}
			if enforceFloors && modelEffort != "" && !config.EffortMeetsFloor(modelEffort, minEffort) {
				return newModelBelowFloorDeny(resolvedRoot, fmt.Sprintf(
					"model %q specifies effort %q, below minimum effort floor %q for bound specialist domain %q (recommended: %s/%s); use a >= %s effort model",
					prescreens.RedactSecretsInText(reqModel),
					prescreens.RedactSecretsInText(modelEffort),
					prescreens.RedactSecretsInText(minEffort),
					safeDom,
					recTier,
					recEffort,
					prescreens.RedactSecretsInText(minEffort),
				)), "", &tel
			}
			if modelEffort != "" {
				addFloorOrRecAdvisory(
					fmt.Sprintf("model %q effort %q", prescreens.RedactSecretsInText(reqModel), prescreens.RedactSecretsInText(modelEffort)),
					!config.EffortMeetsFloor(modelEffort, minEffort),
					!config.EffortMeetsFloor(modelEffort, recEffort),
				)
			}
			continue
		}

		domainOverride, inTierMap, maxTier := resolveTierMapModelMaxTier(reqModel, bound.boundDomain, effectiveFormat, cfg.Specialists.TierMap)
		src := "explicit"
		if domainOverride {
			src = "domain_override"
		} else if inTierMap && maxTier != "" {
			src = "tier_map"
		}
		resolvedTier := maxTier
		if domainOverride && resolvedTier == "" {
			resolvedTier = recTier
		}
		if tel.model == "" || tel.model == "inherit" {
			tel.model = reqModel
			tel.resolvedTier = resolvedTier
			tel.resolvedEffort = modelEffort
			tel.source = src
		}

		// User-Defined Model/Effort Override Sovereignty.
		userAuthorized := effFloor.IsAuthorizedModel(reqModel)

		if enforceFloors && !userAuthorized && maxTier != "" && !config.ModelTierMeetsFloor(maxTier, minTier) {
			return newModelBelowFloorDeny(resolvedRoot, fmt.Sprintf(
				"model %q resolves to max tier %q in specialists.tier_map, below minimum floor %q for bound specialist domain %q (recommended: %s/%s); use a >= %s model",
				prescreens.RedactSecretsInText(reqModel),
				prescreens.RedactSecretsInText(maxTier),
				prescreens.RedactSecretsInText(minTier),
				safeDom,
				recTier,
				recEffort,
				prescreens.RedactSecretsInText(minTier),
			)), "", &tel
		}

		if enforceFloors && !userAuthorized && modelEffort != "" && !config.EffortMeetsFloor(modelEffort, minEffort) {
			return newModelBelowFloorDeny(resolvedRoot, fmt.Sprintf(
				"model %q specifies effort %q, below minimum effort floor %q for bound specialist domain %q (recommended: %s/%s); use a >= %s effort model",
				prescreens.RedactSecretsInText(reqModel),
				prescreens.RedactSecretsInText(modelEffort),
				prescreens.RedactSecretsInText(minEffort),
				safeDom,
				recTier,
				recEffort,
				prescreens.RedactSecretsInText(minEffort),
			)), "", &tel
		}

		if !inTierMap || maxTier == "" {
			if !domainOverride {
				addAdvisory(fmt.Sprintf(
					"Model routing advisory (%s): model %q is not mapped in specialists.tier_map for harness %q (recommended: %s/%s, minimum floor: %s/%s); verify it meets the domain floor or map it via 'maldrek user-config set-tier'.",
					safeDom,
					prescreens.RedactSecretsInText(reqModel),
					prescreens.RedactSecretsInText(effectiveFormat),
					recTier,
					recEffort,
					minTier,
					minEffort,
				))
			} else if modelEffort != "" {
				addFloorOrRecAdvisory(
					fmt.Sprintf("model %q effort %q", prescreens.RedactSecretsInText(reqModel), prescreens.RedactSecretsInText(modelEffort)),
					!config.EffortMeetsFloor(modelEffort, minEffort),
					!config.EffortMeetsFloor(modelEffort, recEffort),
				)
			}
		} else {
			belowFloorTier := !config.ModelTierMeetsFloor(maxTier, minTier)
			belowFloorEffort := modelEffort != "" && !config.EffortMeetsFloor(modelEffort, minEffort)
			belowRecTier := !config.ModelTierMeetsFloor(maxTier, recTier)
			belowRecEffort := modelEffort != "" && !config.EffortMeetsFloor(modelEffort, recEffort)
			if belowFloorTier || belowFloorEffort || belowRecTier || belowRecEffort {
				effDesc := modelEffort
				if effDesc == "" {
					effDesc = "unspecified"
				}
				addFloorOrRecAdvisory(
					fmt.Sprintf("model %q (%s/%s)", prescreens.RedactSecretsInText(reqModel), maxTier, effDesc),
					belowFloorTier || belowFloorEffort,
					belowRecTier || belowRecEffort,
				)
			}
		}
	}

	if hasInheritOrEmpty {
		if tel.model == "" {
			tel.model = "inherit"
		}
		if !hasExplicitNonInherit {
			if !modelCapable {
				tel.source = "inherit_exempt"
			} else {
				tel.source = "inherit"
			}
		}
		blockInherit := routingRecommended && modelCapable &&
			(reqExplicitMode == "always" || (reqExplicitMode == "with_tier_map" && hasActiveTM))
		if blockInherit {
			hint := fmt.Sprintf("blueprint default %s/%s (minimum floor: %s/%s)", recTier, recEffort, minTier, minEffort)
			if hasActiveTM {
				if allowed := formatAllowedTierMapModels(bound.boundDomain, minTier, activeHM); allowed != "" {
					hint = fmt.Sprintf("configured tier_map models: %s (recommended: %s/%s, minimum floor: %s/%s)", allowed, recTier, recEffort, minTier, minEffort)
				}
			}
			return &requiredAllowOnce{
				action: sweepreceipt.AllowActionModelInherit,
				rule:   "model_inherit_blocked",
				reason: fmt.Sprintf(
					"subagent spawn blocked: explicit model is required for bound specialist domain %q under specialists.require_explicit_model=%q with specialists.model_routing=\"recommended\" (%s); pass an explicit model, set personal/local specialists.model_routing=\"inherit\", or grant a single-use exception via '%s'",
					safeDom,
					prescreens.RedactSecretsInText(reqExplicitMode),
					hint,
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionModelInherit),
				),
			}, "", &tel
		}
		if !hasExplicitNonInherit {
			addAdvisory(advisory)
		}
	}

	if effFloor.EnforcementMode == "off" && routingRecommended {
		// Floor checks disabled by config.
	} else if effFloor.EnforcementMode == "advisory" {
		addAdvisory(advisory)
	}

	var ctxParts []string
	ctxParts = append(ctxParts, formatVerifiedSpawnBinding(tel))
	ctxParts = append(ctxParts, extraAdvisories...)
	return nil, strings.Join(ctxParts, "\n"), &tel
}

func evaluateSubagentModelFloor(
	input GuardInput,
	resolvedRoot string,
	bound subagentBoundResolution,
	models []string,
	effectiveFormat string,
	cfg *config.Config,
) (reqAllow *requiredAllowOnce, advisoryContext string, telemetry *resolvedWorkerModelTelemetry) {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return nil, "", nil
	}
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	if bound.boundDomain != "" {
		return evaluateSingleWorkerModels(models, resolvedRoot, toolLower, effectiveFormat, bound, cfg)
	}
	modelRouting := strings.TrimSpace(cfg.Specialists.ModelRouting)
	if modelRouting != "" && !strings.EqualFold(modelRouting, config.DefaultSpecialistsModelRouting) {
		return nil, "", nil
	}
	if len(bound.loadedDomains) == 0 {
		return nil, "", nil
	}

	domains := make([]string, len(bound.loadedDomains))
	copy(domains, bound.loadedDomains)
	slices.Sort(domains)

	var (
		bestDeny        *requiredAllowOnce
		bestDenyRulePri int
		bestDenyTier    int
		bestDenyEffort  int
		bestDenyDom     string
		bestDenyTel     *resolvedWorkerModelTelemetry

		advisories    []string
		bestAdvTier   int
		bestAdvEffort int
		bestAdvDom    string
		bestTel       *resolvedWorkerModelTelemetry
	)
	rulePriority := func(rule string) int {
		if rule == "model_below_floor" {
			return 2
		}
		return 1
	}
	for _, dom := range domains {
		if dom == "" {
			continue
		}
		m := bound.domainMeta[dom]
		singleBound := subagentBoundResolution{
			loadedDomains: []string{dom},
			boundDomain:   dom,
			boundSkill:    m.loadedSkill,
			boundTier:     m.tier,
			boundEffort:   m.effort,
		}
		req, adv, tel := evaluateSingleWorkerModels(models, resolvedRoot, toolLower, effectiveFormat, singleBound, cfg)
		effFloor := skills.ResolveEffectiveDomainFloor(dom, effectiveFormat, cfg)
		minTier, minEffort := effFloor.EffectiveMinTier, effFloor.EffectiveMinEffort
		tRank := config.ModelTierRank(minTier)
		eRank := config.EffortLevelRank(minEffort)
		if req != nil {
			pri := rulePriority(req.rule)
			if bestDeny == nil ||
				pri > bestDenyRulePri ||
				(pri == bestDenyRulePri && tRank > bestDenyTier) ||
				(pri == bestDenyRulePri && tRank == bestDenyTier && eRank > bestDenyEffort) ||
				(pri == bestDenyRulePri && tRank == bestDenyTier && eRank == bestDenyEffort && dom < bestDenyDom) {
				bestDeny = req
				bestDenyRulePri = pri
				bestDenyTier = tRank
				bestDenyEffort = eRank
				bestDenyDom = dom
				bestDenyTel = tel
			}
			continue
		}
		if adv != "" && !slices.Contains(advisories, adv) {
			advisories = append(advisories, adv)
		}
		if bestTel == nil ||
			tRank > bestAdvTier ||
			(tRank == bestAdvTier && eRank > bestAdvEffort) ||
			(tRank == bestAdvTier && eRank == bestAdvEffort && dom < bestAdvDom) {
			bestAdvTier = tRank
			bestAdvEffort = eRank
			bestAdvDom = dom
			bestTel = tel
		}
	}
	if bestDeny != nil {
		return bestDeny, "", bestDenyTel
	}
	return nil, strings.Join(advisories, "\n"), bestTel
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
	specAbs := filepath.Join(resolvedRoot, filepath.FromSlash(rel))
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
		skillAbs := filepath.Join(specAbs, name, "SKILL.md")
		if isLink, lerr := fsutil.IsSymlinkOrJunction(skillAbs); lerr == nil && !isLink {
			if info, serr := os.Stat(skillAbs); serr == nil && info.Mode().IsRegular() {
				domains = append(domains, name)
			}
		}
	}
	slices.Sort(domains)
	return domains
}

func isSubagentBindingEnforced(cfg *config.Config, nonGitGlobal bool) bool {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return false
	}
	return !nonGitGlobal && cfg.RequireSpecialistSkills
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

	guidance := "Run 'maldrek skills match' to select a specialist"
	if len(repoDomains) > 0 {
		guidance = fmt.Sprintf("Available repo specialists: %s (or run 'maldrek skills match')", strings.Join(repoDomains, ", "))
	}

	return fmt.Sprintf(
		"unbound %s missing %s: ALL delegated subagents — including built-in read-only research/Explore/Plan subagents (bind researcher, architect, or the matching subsystem stack skill) — must bind a matched specialist SKILL.md and require 'Loaded skill: <name> (<path>)'. %s",
		subject,
		strings.Join(missing, " and "),
		guidance,
	)
}

func validateSingleSubagentPrompt(
	prompt string,
	resolver *subagentSkillResolver,
) (ok, hasSkillRef, hasExistingSkill, hasCitationReq bool) {
	if isValidSpecialistAuthorPrompt(prompt, resolver.cfg, resolver.opts) {
		return true, true, true, true
	}
	skillPaths := extractSubagentSkillPaths(prompt)
	filteredPaths := make([]string, 0, len(skillPaths))
	for _, p := range skillPaths {
		slashed := filepath.ToSlash(p)
		parent := path.Base(path.Dir(slashed))
		if isReservedStewardSkillName(parent) {
			continue
		}
		filteredPaths = append(filteredPaths, p)
	}
	hasSkillRef = len(filteredPaths) > 0
	hasCitationReq = indexFoldASCII(prompt, "loaded skill:") >= 0
	hasExistingSkill = hasSkillRef && resolver.hasExistingRegularSkillFile(filteredPaths)
	return hasSkillRef && hasExistingSkill && hasCitationReq, hasSkillRef, hasExistingSkill, hasCitationReq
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
		case string:
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				out = append(out, trimmed)
			}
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

func isDeleteFileTool(toolLower string) bool {
	switch toolLower {
	case "delete_file", "remove_file", "rm_file":
		return true
	default:
		return false
	}
}

func matchBlockedNewFiles(resolvedRoot string, insideRepoPaths, patterns []string, _ string) []string {
	if resolvedRoot == "" || len(insideRepoPaths) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(patterns)
	if matcher == nil {
		return nil
	}
	var hits []string
	seen := make(map[string]bool)
	for _, rel := range insideRepoPaths {
		norm := path.Clean(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./"))
		if norm == "" || norm == "." || seen[norm] || !matcher.Match(norm) {
			continue
		}
		abs := filepath.Join(resolvedRoot, filepath.FromSlash(norm))
		if _, err := os.Lstat(abs); os.IsNotExist(err) {
			seen[norm] = true
			hits = append(hits, norm)
		}
	}
	slices.Sort(hits)
	return hits
}

func resolveRequiredAllowOnce(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	required []requiredAllowOnce,
	multiRuleActionPhrase string,
) (*GuardDecision, error) {
	if len(required) == 0 {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	if len(required) > 1 {
		type allowOnceRuleKey struct {
			action string
			rule   string
		}
		deduped := make([]requiredAllowOnce, 0, len(required))
		seen := make(map[allowOnceRuleKey]bool, len(required))
		for _, r := range required {
			k := allowOnceRuleKey{action: r.action, rule: r.rule}
			if seen[k] {
				continue
			}
			seen[k] = true
			deduped = append(deduped, r)
		}
		required = deduped
	}
	if resolvedRoot != "" {
		requestedAction := required[0].action
		if len(required) > 1 {
			firstAction := required[0].action
			allSameAction := true
			hasOwnerOnly := sweepreceipt.IsOwnerTerminalOnlyAllowAction(firstAction)
			for _, r := range required[1:] {
				if r.action != firstAction {
					allSameAction = false
				}
				if sweepreceipt.IsOwnerTerminalOnlyAllowAction(r.action) {
					hasOwnerOnly = true
				}
			}
			if allSameAction {
				requestedAction = firstAction
			} else if hasOwnerOnly {
				ruleNames := make([]string, len(required))
				for i, r := range required {
					ruleNames[i] = r.rule
				}
				return denyGuardDecision(
					cfg.Mode,
					event,
					required[0].rule,
					fmt.Sprintf(
						"multiple guards triggered (%s) including owner-terminal-only action %q: %s; resolve the owner-terminal-only action separately in the owner's terminal (cannot collapse to '--action all')",
						strings.Join(ruleNames, ", "),
						prescreens.RedactSecretsInText(sweepreceipt.AllowActionWorkflowOverride),
						required[0].reason,
					),
				), nil
			} else {
				requestedAction = sweepreceipt.AllowActionAll
			}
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
			return allowGuardDecision(cfg.Mode, event, "allowed via single-use maldrek hooks allow-once token", "", true), nil
		}
	}
	if len(required) == 1 {
		return denyGuardDecision(cfg.Mode, event, required[0].rule, required[0].reason), nil
	}
	ruleNames := make([]string, len(required))
	firstAction := required[0].action
	allSameAction := true
	for i, r := range required {
		ruleNames[i] = r.rule
		if r.action != firstAction {
			allSameAction = false
		}
	}
	if multiRuleActionPhrase == "" {
		multiRuleActionPhrase = "grant"
	}
	denyAction := sweepreceipt.AllowActionAll
	if allSameAction {
		denyAction = firstAction
	}
	return denyGuardDecision(
		cfg.Mode,
		event,
		required[0].rule,
		fmt.Sprintf(
			"multiple guards triggered (%s): %s; %s a single-use '--action %s' exception via '%s'",
			strings.Join(ruleNames, ", "),
			required[0].reason,
			multiRuleActionPhrase,
			denyAction,
			formatAllowOnceCmd(resolvedRoot, denyAction),
		),
	), nil
}

func attachGuardAdvisory(dec *GuardDecision, adv string) {
	if dec == nil || dec.Decision != GuardDecisionAllow {
		return
	}
	merged := joinWorkflowAdvisories(dec.AdditionalContext, adv)
	if merged == "" {
		return
	}
	dec.AdditionalContext = merged
	if dec.HookSpecificOutput != nil {
		dec.HookSpecificOutput.AdditionalContext = merged
	} else if dec.Event == GuardEventPreToolUse || dec.Event == GuardEventPostToolUse {
		dec.HookSpecificOutput = &ClaudeHookSpecificOutput{
			HookEventName:            dec.Event,
			PermissionDecision:       GuardDecisionAllow,
			PermissionDecisionReason: dec.Reason,
			AdditionalContext:        merged,
		}
	}
}

func finalizePreToolUseGuard(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	gitRoots guardGitControlRoots,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	required []requiredAllowOnce,
	insideRepoPaths []string,
	shellCmds []parsedShellCmd,
	hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR bool,
	caseInsensitive, nonGitGlobal bool,
	giCache *gitignoreEvalCache,
	extraAdvisories ...string,
) (*GuardDecision, error) {
	authReqs, authAdv := checkSubagentExecutionWriteAuthority(insideRepoPaths, shellCmds, hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR, resolvedRoot, cfg, input, opts, caseInsensitive, nonGitGlobal)
	required = append(required, authReqs...)
	wfReqs, wfAdv := checkPreToolUseWorkflowGateCached(insideRepoPaths, shellCmds, hasRepoWriteCmd, resolvedRoot, gitRoots, cfg, opts, caseInsensitive, nonGitGlobal, giCache)
	required = append(required, wfReqs...)
	prReqs, prAdv := checkEveryCommitPRReceiptWithAdvisory(ctx, shellCmds, resolvedRoot, cfg, opts, nonGitGlobal)
	required = append(required, prReqs...)
	dec, err := resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "delegate to a matched specialist or grant")
	if err == nil && dec != nil && dec.Decision == GuardDecisionAllow {
		parts := make([]string, 0, len(extraAdvisories)+3)
		parts = append(parts, extraAdvisories...)
		parts = append(parts, authAdv, wfAdv, prAdv)
		attachGuardAdvisory(dec, joinWorkflowAdvisories(parts...))
	}
	return dec, err
}

func subagentAuthorityOutcome(authMode, rule, reason string) (*requiredAllowOnce, string) {
	if authMode == "advisory" {
		return nil, fmt.Sprintf("Subagent authority advisory (%s): %s", rule, reason)
	}
	if authMode != "enforce" {
		return nil, ""
	}
	return &requiredAllowOnce{
		action: sweepreceipt.AllowActionAll,
		rule:   rule,
		reason: reason,
	}, ""
}

func checkSubagentTypeCompatibility(subagentTypes []string, boundDomain string, cfg *config.Config) (*requiredAllowOnce, string) {
	if cfg == nil || boundDomain == "" || len(subagentTypes) == 0 {
		return nil, ""
	}
	authMode := cfg.EffectiveSubagentAuthorityEnforcement()
	if authMode == "off" {
		return nil, ""
	}
	bp := skills.BlueprintForDomain(boundDomain)
	for _, rawType := range subagentTypes {
		stLower := strings.ToLower(strings.TrimSpace(rawType))
		switch stLower {
		case "plan":
			switch boundDomain {
			case "architect", "coordinator", "product-owner", "business-analyst", "ux-designer", "project-manager":
			default:
				return subagentAuthorityOutcome(
					authMode,
					"subagent_domain_mismatch",
					fmt.Sprintf(
						"subagent type %q is incompatible with bound specialist domain %q; bind architect, coordinator, or a planning SDLC specialist",
						prescreens.RedactSecretsInText(rawType),
						prescreens.RedactSecretsInText(boundDomain),
					),
				)
			}
		case "research", "explore":
			switch boundDomain {
			case "git-workflow", "documentation", "specialist-author", "debugger":
				return subagentAuthorityOutcome(
					authMode,
					"subagent_domain_mismatch",
					fmt.Sprintf(
						"subagent type %q cannot bind mutating workflow role %q; bind researcher, architect, refactoring, a read-only domain, or the matching subsystem stack specialist",
						prescreens.RedactSecretsInText(rawType),
						prescreens.RedactSecretsInText(boundDomain),
					),
				)
			default:
				if boundDomain != "researcher" && boundDomain != "architect" && boundDomain != "refactoring" &&
					bp.WriteAuthority != skills.WriteAuthorityScratchpadPropose &&
					bp.Kind != skills.DomainKindStack &&
					bp.Kind != skills.DomainKindCustom {
					return subagentAuthorityOutcome(
						authMode,
						"subagent_domain_mismatch",
						fmt.Sprintf(
							"subagent type %q is incompatible with bound specialist domain %q",
							prescreens.RedactSecretsInText(rawType),
							prescreens.RedactSecretsInText(boundDomain),
						),
					)
				}
			}
		}
	}
	return nil, ""
}

func checkPreToolUseSubagentSpawn(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event, effectiveFormat string,
	input GuardInput,
	opts GuardOptions,
	nonGitGlobal bool,
) (*GuardDecision, error) {
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) || nonGitGlobal {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	labeledPrompts := extractLabeledStringFields(input.ToolInput, subagentPromptKeys)
	prompts := make([]string, 0, len(labeledPrompts))
	for _, lp := range labeledPrompts {
		prompts = append(prompts, lp.text)
	}
	taskTexts := extractSubagentTaskStrings(input.ToolInput)
	workers := extractNestedSwarmWorkers(input.ToolInput)
	enforced := isSubagentBindingEnforced(cfg, nonGitGlobal)

	var (
		repoDomains       []string
		repoDomainsLoaded bool
		required          []requiredAllowOnce
		archSpecReqs      []requiredAllowOnce
		advisoryLines     []string
		observedSpawns    []resolvedWorkerModelTelemetry

		archSpecChecked bool
		archSpecBranch  string
		archSpecPresent bool
		archSpecErr     error
	)
	appendAdvisory := func(msg string) {
		if msg != "" && !slices.Contains(advisoryLines, msg) {
			advisoryLines = append(advisoryLines, msg)
		}
	}
	maybeCheckArchitectSpec := func(mode architectSpecEvalMode, unitTexts []string) {
		active, archHandoff := isArchitectSpecGateActive(resolvedRoot, cfg, nonGitGlobal)
		if !active {
			return
		}
		if !archSpecChecked {
			archSpecChecked = true
			archSpecBranch, archSpecPresent, archSpecErr = checkArchitectSpecState(resolvedRoot, cfg, opts)
		}
		if archSpecPresent && archSpecErr == nil {
			return
		}
		reqAllow, adv := evaluateArchitectSpecBlockOrAdvisory(
			archSpecBranch, archSpecErr, archHandoff, mode,
			unitTexts, resolvedRoot, cfg, opts,
		)
		if reqAllow != nil {
			archSpecReqs = append(archSpecReqs, *reqAllow)
		} else {
			appendAdvisory(adv)
		}
	}

	type subagentEvalUnit struct {
		prompts        []string
		labeledPrompts []labeledPrompt
		taskTexts      []string
		types          []string
		runtimeTypes   []string
		models         []string
	}
	topTypes := extractAllStringFields(input.ToolInput, subagentTypeKeys)
	topRuntimeTypes := extractAllStringFields(input.ToolInput, subagentRuntimeTypeKeys)
	topModels := extractAllStringFields(input.ToolInput, subagentModelKeys)
	var units []subagentEvalUnit
	if len(workers) == 0 {
		units = []subagentEvalUnit{{
			prompts:        prompts,
			labeledPrompts: labeledPrompts,
			taskTexts:      taskTexts,
			types:          topTypes,
			runtimeTypes:   topRuntimeTypes,
			models:         topModels,
		}}
	} else {
		if len(prompts) > 0 || len(taskTexts) > 0 {
			units = append(units, subagentEvalUnit{
				prompts:        prompts,
				labeledPrompts: labeledPrompts,
				taskTexts:      taskTexts,
				types:          topTypes,
				runtimeTypes:   topRuntimeTypes,
				models:         topModels,
			})
		}
		for _, w := range workers {
			wTypes := w.types
			if len(wTypes) == 0 {
				wTypes = topTypes
			}
			wRuntimeTypes := w.runtimeTypes
			if len(wRuntimeTypes) == 0 {
				wRuntimeTypes = topRuntimeTypes
			}
			wModels := w.models
			if len(wModels) == 0 {
				wModels = topModels
			}
			units = append(units, subagentEvalUnit{
				prompts:        w.prompts,
				labeledPrompts: w.labeledPrompts,
				taskTexts:      w.taskTexts,
				types:          wTypes,
				runtimeTypes:   wRuntimeTypes,
				models:         wModels,
			})
		}
	}

	resolver := newSubagentSkillResolver(resolvedRoot, cfg, opts)
	wfSpawnCache := newWorkflowSpawnGateCache(resolvedRoot, cfg, opts, nonGitGlobal)
	persistUnits := make([]persistedSubagentUnit, 0, len(units))

	for _, u := range units {
		bound := resolver.resolveBoundInfo(ctx, u.prompts, u.taskTexts)
		workerLabel := ""
		if len(u.types) > 0 {
			workerLabel = u.types[0]
		} else if len(u.runtimeTypes) > 0 {
			workerLabel = u.runtimeTypes[0]
		}
		workerModel := ""
		if len(u.models) > 0 {
			workerModel = u.models[0]
		}
		unitPrompt := strings.Join(u.prompts, "\n\n")
		if strings.TrimSpace(unitPrompt) == "" && len(u.taskTexts) > 0 {
			unitPrompt = strings.Join(u.taskTexts, "\n\n")
		}
		unitDomain := bound.boundDomain
		if unitDomain == "" && len(bound.loadedDomains) == 1 {
			unitDomain = bound.loadedDomains[0]
		}
		persistUnits = append(persistUnits, persistedSubagentUnit{
			prompt:          unitPrompt,
			domain:          unitDomain,
			specialistSkill: bound.boundSkill,
			workerRoleLabel: workerLabel,
			model:           workerModel,
		})
		if bound.invalidSkillReason != "" {
			return denyGuardDecision(cfg.Mode, event, "invalid_specialist_skill", bound.invalidSkillReason), nil
		}
		if bound.unsafeSkillReason != "" {
			return denyGuardDecision(cfg.Mode, event, "invalid_specialist_skill", bound.unsafeSkillReason), nil
		}
		for _, lw := range bound.legacyWarnings {
			appendAdvisory(lw)
		}

		if enforced {
			hasValidPrimaryAuthor := false
			if bound.boundDomain == "specialist-author" && len(bound.loadedDomains) == 1 {
				for _, lp := range u.labeledPrompts {
					if !isCompanionTaskKey(lp.key) && isValidSpecialistAuthorPrompt(lp.text, cfg, opts) {
						hasValidPrimaryAuthor = true
						break
					}
				}
			}
			allValid := len(u.prompts) > 0
			failHasSkillRef, failHasExisting, failHasCitation := false, false, false
			for _, lp := range u.labeledPrompts {
				ok, hasRef, hasEx, hasCit := validateSingleSubagentPrompt(lp.text, resolver)
				if !ok {
					if hasValidPrimaryAuthor && bound.boundDomain == "specialist-author" && len(bound.loadedDomains) == 1 &&
						isCompanionTaskKey(lp.key) && isBenignSpecialistAuthorCompanionTask(lp.text) {
						continue
					}
					allValid = false
					failHasSkillRef = hasRef
					failHasExisting = hasEx
					failHasCitation = hasCit
					break
				}
			}
			if !allValid {
				if !repoDomainsLoaded {
					repoDomainsLoaded = true
					repoDomains = discoverRepoSpecialistDomains(resolvedRoot, cfg)
				}
				subagentType := ""
				if len(u.types) > 0 {
					subagentType = u.types[0]
				}
				reason := formatUnboundSubagentReason(subagentType, failHasSkillRef, failHasExisting, failHasCitation, repoDomains)
				if bound.reservedStewardRef {
					reason = "unbound delegated subagent spawn: bundled workflow skills (skills/maldrek-*/SKILL.md or skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'maldrek skills match'"
				}
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "unbound_subagent_spawn",
					reason: reason,
				})
			} else if bound.explicitReservedStewardRef {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "unbound_subagent_spawn",
					reason: "unbound delegated subagent spawn: bundled workflow skills (skills/maldrek-*/SKILL.md or skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'maldrek skills match'",
				})
			} else if len(bound.loadedDomains) >= 2 {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: fmt.Sprintf(
						"subagent domain bundling blocked: prompt binds multiple specialist domains (%s); bind exactly one specialist domain per subagent spawn and delegate other domains separately",
						strings.Join(prescreens.RedactStringSlice(bound.loadedDomains), ", "),
					),
				})
			} else if bound.boundDomain == "" {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: "subagent specialist binding resolved 0 valid specialist domains (reserved maldrek-*/steward-* workflow skills or unresolved paths cannot satisfy specialist binding); bind a matched specialist SKILL.md",
				})
			} else {
				if typeMismatch, typeAdv := checkSubagentTypeCompatibility(u.types, bound.boundDomain, cfg); typeMismatch != nil {
					required = append(required, *typeMismatch)
				} else if typeAdv != "" {
					appendAdvisory(typeAdv)
				}
				floorAllow, floorAdvisory, tel := evaluateSubagentModelFloor(input, resolvedRoot, bound, u.models, effectiveFormat, cfg)
				if tel != nil {
					observedSpawns = append(observedSpawns, *tel)
					if unitIdx := len(persistUnits) - 1; unitIdx >= 0 {
						persistUnits[unitIdx].effort = tel.resolvedEffort
						if persistUnits[unitIdx].model == "" && tel.model != "" {
							persistUnits[unitIdx].model = tel.model
						}
					}
				}
				if floorAllow != nil {
					required = append(required, *floorAllow)
				} else {
					appendAdvisory(floorAdvisory)
				}
				if !isReadOnlyRuntimeSubagentType(u.runtimeTypes) {
					if isWorkflowMutatingDomain(bound.boundDomain, cfg) {
						if wfReq, wfAdv := wfSpawnCache.check([]string{bound.boundDomain}); wfReq != nil {
							required = append(required, *wfReq)
						} else {
							appendAdvisory(wfAdv)
						}
					}
					if isArchitectSpecCodingDomain(bound.boundDomain) {
						unitTexts := append(slices.Clone(u.prompts), u.taskTexts...)
						maybeCheckArchitectSpec(architectSpecEvalCodingSpawn, unitTexts)
					}
				}
			}
		} else {
			authMode := cfg.EffectiveSubagentAuthorityEnforcement()
			projectExplicitActive := cfg.Mode == config.ModeProject && authMode != "off"
			recordProjectExplicit := func(rule, reason string) {
				req, adv := subagentAuthorityOutcome(authMode, rule, reason)
				if req != nil {
					required = append(required, *req)
				} else if adv != "" {
					appendAdvisory(adv)
				}
			}
			shortCircuit := false
			if projectExplicitActive && bound.explicitReservedStewardRef {
				recordProjectExplicit("subagent_domain_mismatch", "subagent domain mismatch blocked: bundled workflow skills (skills/maldrek-*/SKILL.md or skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'maldrek skills match'")
				shortCircuit = authMode == "enforce"
			} else if projectExplicitActive && len(bound.loadedDomains) >= 2 {
				recordProjectExplicit("subagent_domain_mismatch", fmt.Sprintf(
					"subagent domain bundling blocked: prompt binds multiple specialist domains (%s); bind exactly one specialist domain per subagent spawn and delegate other domains separately",
					strings.Join(prescreens.RedactStringSlice(bound.loadedDomains), ", "),
				))
				shortCircuit = authMode == "enforce"
			} else if projectExplicitActive && bound.explicitLoadedSkillRef && bound.boundDomain == "" {
				recordProjectExplicit("subagent_domain_mismatch", "subagent specialist binding resolved 0 valid specialist domains; bind a matched specialist SKILL.md")
				shortCircuit = authMode == "enforce"
			}
			if !shortCircuit {
				for _, dom := range bound.loadedDomains {
					if typeMismatch, typeAdv := checkSubagentTypeCompatibility(u.types, dom, cfg); typeMismatch != nil {
						required = append(required, *typeMismatch)
						break
					} else if typeAdv != "" {
						appendAdvisory(typeAdv)
						break
					}
				}
				floorAllow, floorAdvisory, tel := evaluateSubagentModelFloor(input, resolvedRoot, bound, u.models, effectiveFormat, cfg)
				if tel != nil {
					observedSpawns = append(observedSpawns, *tel)
					if unitIdx := len(persistUnits) - 1; unitIdx >= 0 {
						persistUnits[unitIdx].effort = tel.resolvedEffort
						if persistUnits[unitIdx].model == "" && tel.model != "" {
							persistUnits[unitIdx].model = tel.model
						}
					}
				}
				if floorAllow != nil {
					required = append(required, *floorAllow)
				} else {
					appendAdvisory(floorAdvisory)
				}
				wfCheckedUnbound := false
				if !isReadOnlyRuntimeSubagentType(u.runtimeTypes) {
					if len(bound.loadedDomains) > 0 {
						if wfReq, wfAdv := wfSpawnCache.check(bound.loadedDomains); wfReq != nil {
							required = append(required, *wfReq)
						} else {
							appendAdvisory(wfAdv)
						}
					} else {
						var unboundWFDomains []string
						for _, cand := range u.types {
							if isWorkflowMutatingDomain(cand, cfg) {
								unboundWFDomains = append(unboundWFDomains, cand)
							}
						}
						for _, cand := range u.runtimeTypes {
							if isWorkflowMutatingDomain(cand, cfg) {
								unboundWFDomains = append(unboundWFDomains, cand)
							}
						}
						if len(unboundWFDomains) > 0 {
							wfCheckedUnbound = true
							if wfReq, wfAdv := wfSpawnCache.check(unboundWFDomains); wfReq != nil {
								required = append(required, *wfReq)
							} else {
								appendAdvisory(wfAdv)
							}
						}
					}
				}
				if mode, ok := classifyNonEnforcedSubagentArchitectSpecMode(bound.loadedDomains, u.types, u.runtimeTypes); ok {
					unitTexts := append(slices.Clone(u.prompts), u.taskTexts...)
					maybeCheckArchitectSpec(mode, unitTexts)
					if len(bound.loadedDomains) == 0 && !wfCheckedUnbound {
						shouldCheckWF := mode == architectSpecEvalCodingSpawn
						if !shouldCheckWF {
							_, anyCodeOrConfig, _ := evaluateArchitectSpecScope(unitTexts, resolvedRoot, cfg, opts)
							shouldCheckWF = anyCodeOrConfig
						}
						if shouldCheckWF {
							if wfReq, wfAdv := wfSpawnCache.check([]string{"backend"}); wfReq != nil {
								required = append(required, *wfReq)
							} else {
								appendAdvisory(wfAdv)
							}
						}
					}
				}
			}
		}
	}

	required = append(required, archSpecReqs...)
	if len(required) == 0 {
		recordObservedSubagentSpawns(ctx, resolvedRoot, cfg, opts, observedSpawns)
		persistAllowedSubagentLedgers(resolvedRoot, cfg, input, opts, effectiveFormat, persistUnits, nonGitGlobal)
		if len(advisoryLines) > 0 {
			return allowGuardDecision(cfg.Mode, event, "", strings.Join(advisoryLines, "\n"), false), nil
		}
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	dec, err := resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
	if err == nil && dec != nil && dec.Decision == GuardDecisionAllow {
		recordObservedSubagentSpawns(ctx, resolvedRoot, cfg, opts, observedSpawns)
		persistAllowedSubagentLedgers(resolvedRoot, cfg, input, opts, effectiveFormat, persistUnits, nonGitGlobal)
		for _, tel := range observedSpawns {
			bindingLine := formatVerifiedSpawnBinding(tel)
			if bindingLine != "" && !slices.Contains(advisoryLines, bindingLine) {
				appendAdvisory(bindingLine)
			}
		}
		if len(advisoryLines) > 0 {
			return allowGuardDecision(cfg.Mode, event, dec.Reason, strings.Join(advisoryLines, "\n"), dec.AllowOnceConsumed), nil
		}
	}
	return dec, err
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
	if !isSubagentBindingEnforced(cfg, nonGitGlobal) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	labeledPrompts := extractLabeledStringFields(input.ToolInput, subagentPromptKeys)
	workers := extractNestedSwarmWorkers(input.ToolInput)
	var evalUnits [][]labeledPrompt
	if len(labeledPrompts) > 0 {
		evalUnits = append(evalUnits, labeledPrompts)
	} else {
		var taskUnits []labeledPrompt
		for _, t := range extractSubagentTaskStrings(input.ToolInput) {
			taskUnits = append(taskUnits, labeledPrompt{key: "tasks", text: t})
		}
		if len(taskUnits) > 0 {
			evalUnits = append(evalUnits, taskUnits)
		}
	}
	for _, w := range workers {
		if len(w.labeledPrompts) > 0 {
			evalUnits = append(evalUnits, w.labeledPrompts)
		} else if len(w.taskTexts) > 0 {
			var taskUnits []labeledPrompt
			for _, t := range w.taskTexts {
				taskUnits = append(taskUnits, labeledPrompt{key: "tasks", text: t})
			}
			evalUnits = append(evalUnits, taskUnits)
		}
	}
	if len(evalUnits) > 0 {
		allAuthoring := true
		for _, unit := range evalUnits {
			hasValidPrimaryAuthor := false
			for _, lp := range unit {
				if isValidSpecialistAuthorPrompt(lp.text, cfg, opts) && !isCompanionTaskKey(lp.key) {
					hasValidPrimaryAuthor = true
					break
				}
			}
			for _, lp := range unit {
				if isValidSpecialistAuthorPrompt(lp.text, cfg, opts) {
					continue
				}
				if hasValidPrimaryAuthor && isCompanionTaskKey(lp.key) && isBenignSpecialistAuthorCompanionTask(lp.text) {
					continue
				}
				allAuthoring = false
				break
			}
			if !allAuthoring {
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

func extractStewardkitAllowOnceActions(rawArgs []string) []string {
	var actions []string
	for i := 0; i < len(rawArgs); i++ {
		tok := rawArgs[i]
		if tok == "--" {
			break
		}
		if tok == "--action" {
			if i+1 < len(rawArgs) {
				actions = append(actions, rawArgs[i+1])
				i++
			}
			continue
		}
		if val, ok := strings.CutPrefix(tok, "--action="); ok {
			actions = append(actions, val)
			continue
		}
		if !strings.Contains(tok, "=") && stewardkitValueFlags[strings.ToLower(tok)] && i+1 < len(rawArgs) {
			i++
		}
	}
	return actions
}

func checkStewardkitAgentAllowOnce(args []string, resolvedRoot string, cfg *config.Config, event string) *GuardDecision {
	parsed := parseStewardkitCommand(args)
	if parsed.help || len(parsed.positionals) < 2 {
		return nil
	}
	if !strings.EqualFold(parsed.positionals[0], "hooks") || !strings.EqualFold(parsed.positionals[1], "allow-once") {
		return nil
	}
	mode := config.ModeProject
	if cfg != nil && cfg.Mode != "" {
		mode = cfg.Mode
	}
	if cfg != nil && cfg.Hygiene.AllowAgentAllowOnce {
		for _, act := range extractStewardkitAllowOnceActions(args) {
			norm := strings.ToLower(strings.TrimSpace(act))
			if sweepreceipt.IsOwnerTerminalOnlyAllowAction(norm) {
				return denyGuardDecision(
					mode,
					event,
					"agent_allow_once_blocked",
					fmt.Sprintf(
						"running 'maldrek hooks allow-once --action %s' inside an agent tool call is unconditionally forbidden (owner-terminal-only action); run '%s' directly in the owner's terminal",
						prescreens.RedactSecretsInText(norm),
						formatAllowOnceCmd(resolvedRoot, norm),
					),
				)
			}
		}
		return nil
	}
	return denyGuardDecision(
		mode,
		event,
		"agent_allow_once_blocked",
		fmt.Sprintf(
			"running 'maldrek hooks allow-once' inside an agent tool call is blocked by policy (hygiene.allow_agent_allow_once = false); run '%s' directly in the owner's terminal, or opt in via personal/local [maldrek.hygiene].allow_agent_allow_once = true in ~/.config/maldrek/config.toml or .maldrek.local.toml",
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
		),
	)
}

// checkConfigAntiTamperTargets preserves 3-TOML anti-tamper protection for
// .maldrek.toml, .maldrek.local.toml, and ~/.config/maldrek/config.toml
// using fsutil.ResolveExistingPrefix canonicalization (covering macOS
// /var -> /private/var and Windows 8.3 short paths such as RUNNER~1 -> runneradmin
// even when ~/.config/maldrek does not yet exist).
// Behavior is governed by cfg.EffectiveConfigAntiTamper() ("off", "advisory", or "enforce").
func checkConfigAntiTamperTargets(
	targets []string,
	resolvedRoot, effectiveCwd, tildeHome string,
	allowAncestorMatch bool,
	cfg *config.Config,
	event string,
	opts GuardOptions,
) (*GuardDecision, string) {
	if len(targets) == 0 {
		return nil, ""
	}
	antiTamperMode := evaluateConfigAntiTamperMode(cfg)
	if antiTamperMode == "off" {
		return nil, ""
	}
	var advisories []string
	blockOrWarn := func(msg string) *GuardDecision {
		return applyConfigAntiTamperOutcome(cfg, event, antiTamperMode, msg, &advisories)
	}
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)

	canonForCompare := func(p string) string {
		if resolved, err := fsutil.ResolveExistingPrefix(p); err == nil {
			return filepath.Clean(resolved)
		}
		return filepath.Clean(p)
	}

	userCfgRaw, _ := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	normUserCfg := ""
	if strings.TrimSpace(userCfgRaw) != "" {
		normUserCfg = canonForCompare(userCfgRaw)
	}
	legacyUserCfgRaw, _ := config.LegacyUserConfigPath(config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	normLegacyUserCfg := ""
	if strings.TrimSpace(legacyUserCfgRaw) != "" {
		normLegacyUserCfg = canonForCompare(legacyUserCfgRaw)
	}

	equalPath := func(a, b string) bool {
		if a == "" || b == "" {
			return false
		}
		if caseInsensitive {
			return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
		}
		return filepath.Clean(a) == filepath.Clean(b)
	}

	matchesTarget := func(absTarget, cfgPath string) bool {
		if cfgPath == "" {
			return false
		}
		if equalPath(absTarget, cfgPath) {
			return true
		}
		if allowAncestorMatch {
			_, contains := containmentRelativePath(absTarget, cfgPath, opts.Platform)
			return contains
		}
		return false
	}

	canonRoot := ""
	var repoSharedCfgs, repoLocalCfgs []string
	if resolvedRoot != "" {
		canonRoot = canonForCompare(resolvedRoot)
		if allowAncestorMatch {
			repoSharedCfgs = []string{
				canonForCompare(filepath.Join(canonRoot, config.ConfigFilename)),
				canonForCompare(filepath.Join(canonRoot, config.LegacyConfigFilename)),
			}
			repoLocalCfgs = []string{
				canonForCompare(filepath.Join(canonRoot, config.LocalConfigFilename)),
				canonForCompare(filepath.Join(canonRoot, config.LegacyLocalConfigFilename)),
			}
		}
	}

	for _, rawTarget := range targets {
		trimmed := strings.TrimSpace(rawTarget)
		if trimmed == "" || strings.ContainsRune(trimmed, 0) {
			continue
		}
		expanded, err := expandGuardUserPath(trimmed, tildeHome, opts.Env, opts.Platform)
		if err != nil {
			continue
		}
		absTarget := expanded
		if !filepath.IsAbs(absTarget) {
			base := effectiveCwd
			if base == "" {
				base = resolvedRoot
			}
			if base == "" {
				continue
			}
			absTarget = filepath.Join(base, expanded)
		}
		absTarget = canonForCompare(absTarget)

		if canonRoot != "" {
			if allowAncestorMatch {
				for _, cfgPath := range repoSharedCfgs {
					if matchesTarget(absTarget, cfgPath) {
						if dec := blockOrWarn(`direct agent modification of shared repository config "` + config.ConfigFilename + `" is forbidden by Maldrek config anti-tamper policy`); dec != nil {
							return dec, ""
						}
					}
				}
				for _, cfgPath := range repoLocalCfgs {
					if matchesTarget(absTarget, cfgPath) {
						if dec := blockOrWarn(`direct agent modification of personal/local config "` + config.LocalConfigFilename + `" is forbidden by Maldrek config anti-tamper policy`); dec != nil {
							return dec, ""
						}
					}
				}
			} else if rel, inside := containmentRelativePath(canonRoot, absTarget, opts.Platform); inside {
				if pathMatchesProtectedEntry(rel, config.ConfigFilename, caseInsensitive, opts.Platform) ||
					pathMatchesProtectedEntry(rel, config.LegacyConfigFilename, caseInsensitive, opts.Platform) {
					if dec := blockOrWarn(`direct agent modification of shared repository config "` + config.ConfigFilename + `" is forbidden by Maldrek config anti-tamper policy`); dec != nil {
						return dec, ""
					}
				}
				if pathMatchesProtectedEntry(rel, config.LocalConfigFilename, caseInsensitive, opts.Platform) ||
					pathMatchesProtectedEntry(rel, config.LegacyLocalConfigFilename, caseInsensitive, opts.Platform) {
					if dec := blockOrWarn(`direct agent modification of personal/local config "` + config.LocalConfigFilename + `" is forbidden by Maldrek config anti-tamper policy`); dec != nil {
						return dec, ""
					}
				}
			}
		}
		if matchesTarget(absTarget, normUserCfg) || matchesTarget(absTarget, normLegacyUserCfg) {
			if dec := blockOrWarn("direct agent modification of user-level Maldrek config.toml is forbidden by Maldrek anti-tamper policy"); dec != nil {
				return dec, ""
			}
		}
	}
	return nil, joinWorkflowAdvisories(advisories...)
}

func parseEveryCommitPRDeliveryCommand(args []string) (isDelivery bool, baseRef string) {
	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "-R" || tok == "--repo" {
			i += 2
			continue
		}
		if strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		break
	}
	if i >= len(args) || strings.ToLower(args[i]) != "pr" {
		return false, ""
	}
	i++
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-R" || args[i] == "--repo" {
			i += 2
			continue
		}
		i++
	}
	if i >= len(args) {
		return false, ""
	}
	sub := strings.ToLower(args[i])
	switch sub {
	case "create", "ready", "merge":
	default:
		return false, ""
	}
	if sub == "create" {
		for j := i + 1; j < len(args); j++ {
			tok := args[j]
			if tok == "--" {
				break
			}
			if tok == "--base" || tok == "-B" {
				if j+1 < len(args) {
					baseRef = strings.TrimSpace(args[j+1])
					j++
				}
				continue
			}
			if val, ok := strings.CutPrefix(tok, "--base="); ok {
				baseRef = strings.TrimSpace(val)
				continue
			}
			if val, ok := strings.CutPrefix(tok, "-B="); ok {
				baseRef = strings.TrimSpace(val)
				continue
			}
			if strings.HasPrefix(tok, "-B") && len(tok) > 2 {
				baseRef = strings.TrimSpace(tok[2:])
				continue
			}
		}
	}
	return true, baseRef
}

func checkEveryCommitPRReceiptWithAdvisory(
	ctx context.Context,
	shellCmds []parsedShellCmd,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
	nonGitGlobal bool,
) ([]requiredAllowOnce, string) {
	if nonGitGlobal || resolvedRoot == "" || cfg == nil {
		return nil, ""
	}
	wf := cfg.EffectiveWorkflow()
	if wf.SweepGate == "off" && wf.StateMachine == "off" {
		return nil, ""
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		return nil, ""
	}
	envBase := strings.TrimSpace(lookupEnv(opts.Env, "MALDREK_BASE_REF"))
	_, curBranch := sweepreceipt.ResolveCurrentBranchPureFS(resolvedRoot)
	wfBaseFallbackLoaded := false
	wfBaseFallback := ""
	getWFBaseFallback := func() string {
		if !wfBaseFallbackLoaded {
			wfBaseFallbackLoaded = true
			wfBaseFallback = strings.TrimSpace(resolveWorkflowBaseRefFallback(resolvedRoot, curBranch, cfg, opts))
		}
		return wfBaseFallback
	}
	var baseRefs []string
	seenBases := make(map[string]bool)
	for _, sc := range shellCmds {
		if sc.bin == "gh" {
			if ok, cmdBase := parseEveryCommitPRDeliveryCommand(sc.rawArgs); ok {
				b := strings.TrimSpace(cmdBase)
				if b == "" {
					b = envBase
				}
				if b == "" && wf.StateMachine != "off" {
					b = getWFBaseFallback()
				}
				if !seenBases[b] {
					seenBases[b] = true
					baseRefs = append(baseRefs, b)
				}
			}
		}
	}
	if len(baseRefs) == 0 {
		return nil, ""
	}
	var sweepProblems []string
	var wfProblems []string
	var advisories []string
	type wfDeliveryCheckKey struct {
		treeHash       string
		zeroChangeExit bool
	}
	wfChecked := make(map[wfDeliveryCheckKey]bool)
	for _, baseRef := range baseRefs {
		liveTreeHash := ""
		zeroChangeExit := false
		if wf.SweepGate != "off" {
			baseValid := true
			if strings.TrimSpace(baseRef) != "" {
				if verr := sweepreceipt.ValidateWorkflowBaseRef(baseRef, curBranch, opts.Platform); verr != nil {
					sweepProblems = append(sweepProblems, prescreens.RedactSecretsInText(verr.Error()))
					baseValid = false
				}
			}
			if baseValid {
				vRes, err := sweepreceipt.VerifyReceipt(ctx, resolvedRoot, sweepreceipt.VerifyOptions{
					BaseRef:      baseRef,
					TargetBranch: curBranch,
					HomeDir:      opts.HomeDir,
					Config:       cfg,
					Env:          opts.Env,
					Platform:     opts.Platform,
				})
				if vRes != nil {
					liveTreeHash = vRes.NonExemptTreeHash
				}
				zeroChangeExit = err == nil && vRes != nil && vRes.ZeroChangeExit
				if err != nil {
					sweepProblems = append(sweepProblems, prescreens.RedactSecretsInText(err.Error()))
				} else if vRes == nil || !vRes.OK {
					if vRes != nil && len(vRes.Issues) > 0 {
						sweepProblems = append(sweepProblems, strings.Join(prescreens.RedactStringSlice(vRes.Issues), "; "))
					} else {
						sweepProblems = append(sweepProblems, "sweep receipt is missing or unclean")
					}
				}
			}
		}
		if wf.StateMachine != "off" {
			checkKey := wfDeliveryCheckKey{treeHash: liveTreeHash, zeroChangeExit: zeroChangeExit}
			if !wfChecked[checkKey] {
				wfChecked[checkKey] = true
				delWFProblems, delSweepProblems := checkWorkflowDeliveryGate(resolvedRoot, curBranch, liveTreeHash, zeroChangeExit, cfg, opts)
				wfProblems = append(wfProblems, delWFProblems...)
				sweepProblems = append(sweepProblems, delSweepProblems...)
			}
		}
	}
	var reqs []requiredAllowOnce
	if len(sweepProblems) > 0 {
		sweepDetail := strings.Join(sweepProblems, " | ")
		if wf.SweepGate == "advisory" {
			advisories = append(advisories, "PR delivery sweep advisory (push_policy=every-commit): "+sweepDetail)
		} else {
			reqs = append(reqs, requiredAllowOnce{
				action: sweepreceipt.AllowActionGitMutate,
				rule:   "sweep_receipt_unverified",
				reason: fmt.Sprintf(
					"PR delivery blocked under git.push_policy=\"every-commit\": %s; complete a clean review sweep ('maldrek sweep-prep' + 'maldrek sweep-stamp') or grant a single-use exception via '%s'",
					sweepDetail,
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionGitMutate),
				),
			})
		}
	}
	if len(wfProblems) > 0 {
		wfDetail := strings.Join(wfProblems, " | ")
		if wf.StateMachine == "advisory" {
			advisories = append(advisories, "PR delivery workflow advisory (push_policy=every-commit): "+wfDetail)
		} else {
			reqs = append(reqs, requiredAllowOnce{
				action: sweepreceipt.AllowActionWorkflowOverride,
				rule:   "workflow_delivery_blocked",
				reason: fmt.Sprintf(
					"PR delivery workflow blocked under git.push_policy=\"every-commit\": %s; advance branch workflow to DELIVERABLE (S10) or grant an owner-terminal-only exception via '%s'",
					wfDetail,
					formatWorkflowOverrideHint(resolvedRoot),
				),
			})
		}
	}
	return reqs, joinWorkflowAdvisories(advisories...)
}

func classifyStewardkitSpec(parsed parsedStewardkitCmd, _ *config.Config, _ GuardOptions) stewardkitClassification {
	var cls stewardkitClassification
	cls.addConditionalTarget(parsed.homeFlag)
	return cls
}

func isArchitectSpecCodingDomain(domain string) bool {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" || dom == "testing" || dom == "prompt-engineering" {
		return false
	}
	if !skills.IsCanonicalDomain(dom) {
		return false
	}
	return skills.BlueprintForDomain(dom).Kind == skills.DomainKindStack
}

func sanitizeGuardAdvisoryInline(s string) string {
	return prescreens.RedactSecretsInText(
		skills.SanitizeTerminalText(
			prescreens.RedactSecretsInText(s),
		),
	)
}

func isNonDocCodeOrConfigPath(rel string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(strings.ReplaceAll(rel, `\`, "/")), "/"))
	if norm == "" || norm == "docs" || strings.HasPrefix(norm, "docs/") {
		return false
	}
	ext := path.Ext(norm)
	switch ext {
	case ".md", ".markdown", ".txt", ".rst":
		return false
	case ".toml", ".yaml", ".yml", ".json", ".proto", ".graphql", ".gql", ".sql", ".prisma":
		return true
	}
	if strings.HasPrefix(norm, ".github/workflows/") {
		return true
	}
	switch path.Base(norm) {
	case "go.mod", "go.sum", "package.json", "cargo.toml", "pyproject.toml", "makefile", "dockerfile", ".stewardkit.toml":
		return true
	}
	return ext != "" && testparsers.MatchesTestPath(norm) || canonicalCodeExtensions[ext]
}

func buildCanonicalCodeExtensions() map[string]bool {
	exts := make(map[string]bool, 96)
	for _, adapter := range testparsers.AllLanguageAdapters {
		for _, ext := range adapter.TestExtensions {
			if e := strings.ToLower(strings.TrimSpace(ext)); e != "" {
				exts[e] = true
			}
		}
	}
	for _, spec := range perfspecs.LanguagePerfSpecList {
		for _, ext := range spec.Extensions {
			if e := strings.ToLower(strings.TrimSpace(ext)); e != "" {
				exts[e] = true
			}
		}
	}
	for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
		for _, ext := range spec.Extensions {
			e := strings.ToLower(strings.TrimSpace(ext))
			if e != "" && e != ".mdx" {
				exts[e] = true
			}
		}
	}
	return exts
}

// evaluateArchitectSpecScope is a lightweight heuristic scan for coding spawns
// without a saved branch spec (no EvalSymlinks cache, no NTFS ADS, no ratchet globs).
func evaluateArchitectSpecScope(
	prompts []string,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (multiOrBoundary, anyCodeOrConfig bool, triggers []string) {
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	var (
		blockedMatcher *gitutil.BlockedGlobMatcher
		secMatcher     *gitutil.BlockedGlobMatcher
	)
	if cfg != nil {
		if len(cfg.Bar.BlockedNewGlobs) > 0 {
			blockedMatcher = gitutil.CompileBlockedStagedGlobs(cfg.Bar.BlockedNewGlobs)
		}
		if len(cfg.Bar.SecurityAuditPaths) > 0 {
			secMatcher = gitutil.CompileBlockedStagedGlobs(cfg.Bar.SecurityAuditPaths)
		}
	}
	seenPaths := make(map[string]bool)
	var rels []string
	for _, p := range prompts {
		for _, rawTok := range architectScopePathRE.FindAllString(p, 128) {
			tok := strings.TrimRight(rawTok, ".,;:!?")
			norm := path.Clean(strings.TrimPrefix(filepath.ToSlash(tok), "./"))
			if norm == "" || norm == "." || strings.HasPrefix(norm, "..") || seenPaths[norm] {
				continue
			}
			// Skip specialist SKILL.md paths so binding itself does not trigger multi-file.
			if strings.HasSuffix(strings.ToLower(norm), "skill.md") {
				continue
			}
			seenPaths[norm] = true
			rels = append(rels, norm)
		}
	}
	seenTriggers := make(map[string]bool)
	addTrigger := func(t string) {
		if t != "" && !seenTriggers[t] {
			seenTriggers[t] = true
			triggers = append(triggers, t)
		}
	}
	hasBoundary := false
	codeOrConfigCount := 0
	for _, rel := range rels {
		if isNonDocCodeOrConfigPath(rel) {
			codeOrConfigCount++
		}
		if cfg != nil {
			for _, pf := range cfg.Bar.ProtectedFiles {
				if pathMatchesProtectedEntry(rel, pf, caseInsensitive, opts.Platform) {
					hasBoundary = true
					addTrigger("protected_file:" + sanitizeGuardAdvisoryInline(rel))
					break
				}
			}
			if blockedMatcher != nil && blockedMatcher.Match(rel) {
				hasBoundary = true
				addTrigger("blocked_new_glob:" + sanitizeGuardAdvisoryInline(rel))
			}
			if secMatcher != nil && secMatcher.Match(rel) {
				hasBoundary = true
				addTrigger("security_audit_path:" + sanitizeGuardAdvisoryInline(rel))
			}
		}
		if skills.IsArchitectHubPath(rel) {
			hasBoundary = true
			addTrigger("hub_path:" + sanitizeGuardAdvisoryInline(rel))
		}
	}
	if codeOrConfigCount >= 2 {
		addTrigger("multi_file_change")
	}
	slices.Sort(triggers)
	multiOrBoundary = hasBoundary || codeOrConfigCount >= 2
	anyCodeOrConfig = codeOrConfigCount >= 1 || multiOrBoundary
	return multiOrBoundary, anyCodeOrConfig, triggers
}

func resolveEffectiveArchitectHandoff(cfg *config.Config) string {
	if cfg == nil {
		return "off"
	}
	return cfg.EffectiveArchitectHandoff()
}

func isArchitectSpecGateActive(resolvedRoot string, cfg *config.Config, nonGitGlobal bool) (bool, string) {
	if cfg == nil || cfg.Mode == config.ModeExcluded || nonGitGlobal || resolvedRoot == "" {
		return false, "off"
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return false, "off"
	}
	archHandoff := resolveEffectiveArchitectHandoff(cfg)
	if archHandoff == "off" {
		return false, "off"
	}
	return true, archHandoff
}

func checkArchitectSpecState(
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (branch string, hasSpec bool, specErr error) {
	gitRoot, branch := sweepreceipt.ResolveCurrentBranchPureFS(resolvedRoot)
	if branch == "" {
		return "", false, nil
	}
	storeRepo := resolvedRoot
	if cfg.Mode == config.ModeGlobal && gitRoot != "" {
		storeRepo = gitRoot
	}
	hasSpec, herr := sweepreceipt.HasBranchSpec(storeRepo, cfg.Mode, branch, config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	return branch, hasSpec, herr
}

type architectSpecEvalMode uint8

const (
	architectSpecEvalCodingSpawn architectSpecEvalMode = iota
	architectSpecEvalGenericSpawn
)

func isReadOnlyRuntimeSubagentType(runtimeTypes []string) bool {
	seen := false
	for _, rt := range runtimeTypes {
		norm := strings.ToLower(strings.TrimSpace(rt))
		if norm == "" {
			continue
		}
		seen = true
		if norm != "research" && norm != "explore" {
			return false
		}
	}
	return seen
}

func classifyNonEnforcedSubagentArchitectSpecMode(
	loadedDomains, subagentTypes, runtimeTypes []string,
) (architectSpecEvalMode, bool) {
	if isReadOnlyRuntimeSubagentType(runtimeTypes) {
		return 0, false
	}
	if len(loadedDomains) >= 1 {
		for _, dom := range loadedDomains {
			if isArchitectSpecCodingDomain(dom) {
				return architectSpecEvalCodingSpawn, true
			}
		}
		return 0, false
	}
	for _, st := range subagentTypes {
		if isArchitectSpecCodingDomain(st) {
			return architectSpecEvalCodingSpawn, true
		}
	}
	seenRuntime := false
	allNonCodingRuntime := true
	for _, rt := range runtimeTypes {
		norm := strings.ToLower(strings.TrimSpace(rt))
		if norm == "" {
			continue
		}
		seenRuntime = true
		if norm != "explore" && norm != "plan" && norm != "research" &&
			!(skills.IsCanonicalDomain(norm) && !isArchitectSpecCodingDomain(norm)) {
			allNonCodingRuntime = false
			break
		}
	}
	if seenRuntime && allNonCodingRuntime {
		return 0, false
	}
	return architectSpecEvalGenericSpawn, true
}

func evaluateArchitectSpecBlockOrAdvisory(
	branch string,
	specErr error,
	archHandoff string,
	mode architectSpecEvalMode,
	prompts []string,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (reqAllow *requiredAllowOnce, advisory string) {
	if branch == "" {
		return nil, ""
	}
	provMode := "enforce"
	if cfg != nil {
		provMode = cfg.EffectiveArchitectProvenance()
	}
	if provMode == "off" {
		return nil, ""
	}
	multiOrBoundary, anyCodeOrConfig, triggers := evaluateArchitectSpecScope(prompts, resolvedRoot, cfg, opts)
	reqAllow, advisory = evaluateArchitectSpecBlockOrAdvisoryWithScope(branch, specErr, archHandoff, mode, multiOrBoundary, anyCodeOrConfig, triggers, resolvedRoot)
	if provMode == "advisory" && reqAllow != nil {
		if specErr != nil {
			return nil, fmt.Sprintf(
				"Architect Spec warning: unable to inspect external Architect Spec store (%s); continuing without blocking.",
				sanitizeGuardAdvisoryInline(specErr.Error()),
			)
		}
		safeBranch := sanitizeGuardAdvisoryInline(branch)
		triggerDetail := ""
		if len(triggers) > 0 {
			triggerDetail = fmt.Sprintf(" (triggers: %s)", strings.Join(triggers, ", "))
		}
		return nil, fmt.Sprintf(
			"Architect Spec advisory: no Architect Spec is registered on branch %q%s; engage architect and run 'maldrek spec save --file <scratchpad>' for multi-file/boundary work.",
			safeBranch,
			triggerDetail,
		)
	}
	return reqAllow, advisory
}

func evaluateArchitectSpecBlockOrAdvisoryWithScope(
	branch string,
	specErr error,
	archHandoff string,
	mode architectSpecEvalMode,
	multiOrBoundary, anyCodeOrConfig bool,
	triggers []string,
	resolvedRoot string,
) (reqAllow *requiredAllowOnce, advisory string) {
	if branch == "" {
		return nil, ""
	}
	safeBranch := sanitizeGuardAdvisoryInline(branch)
	isAlways := archHandoff == "always"
	var shouldBlock, emitAdvisory bool
	switch mode {
	case architectSpecEvalCodingSpawn:
		shouldBlock = isAlways || multiOrBoundary
		emitAdvisory = true
	case architectSpecEvalGenericSpawn:
		shouldBlock = (isAlways && anyCodeOrConfig) || (!isAlways && multiOrBoundary)
		emitAdvisory = anyCodeOrConfig
	}
	if specErr != nil {
		safeErr := sanitizeGuardAdvisoryInline(specErr.Error())
		if shouldBlock {
			return &requiredAllowOnce{
				action: sweepreceipt.AllowActionArchitectSpec,
				rule:   "architect_spec_missing",
				reason: fmt.Sprintf(
					"Architect Spec gate blocked on branch %q: unable to inspect external Architect Spec store (%s); repair the store, run 'maldrek spec save --file <scratchpad>', or grant a single-use exception via '%s'",
					safeBranch,
					safeErr,
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionArchitectSpec),
				),
			}, ""
		}
		if !emitAdvisory {
			return nil, ""
		}
		return nil, fmt.Sprintf(
			"Architect Spec warning: unable to inspect external Architect Spec store (%s); continuing without blocking.",
			safeErr,
		)
	}
	if shouldBlock {
		triggerDetail := ""
		if len(triggers) > 0 {
			triggerDetail = fmt.Sprintf(" (triggers: %s)", strings.Join(triggers, ", "))
		}
		return &requiredAllowOnce{
			action: sweepreceipt.AllowActionArchitectSpec,
			rule:   "architect_spec_missing",
			reason: fmt.Sprintf(
				"Architect Spec required on branch %q before delegating this change%s; engage architect and run 'maldrek spec save --file <scratchpad>' first, or grant a single-use exception via '%s'",
				safeBranch,
				triggerDetail,
				formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionArchitectSpec),
			),
		}, ""
	}
	if !emitAdvisory {
		return nil, ""
	}
	return nil, fmt.Sprintf(
		"Architect Spec advisory: no Architect Spec is registered on branch %q; for multi-file/feature work, run 'maldrek spec save --file <scratchpad>' first (ignore for trivial 1-file fixes).",
		safeBranch,
	)
}

func isMutatingStewardkitUserConfigSetTier(sc parsedShellCmd) bool {
	if !isMaldrekBin(sc.bin) {
		return false
	}
	parsed := parseStewardkitCommand(sc.rawArgs)
	return !parsed.help && !parsed.dryRun &&
		len(parsed.positionals) >= 2 &&
		strings.EqualFold(parsed.positionals[0], "user-config") &&
		strings.EqualFold(parsed.positionals[1], "set-tier")
}

func hasMutatingUserConfigSetTier(cmds []parsedShellCmd) bool {
	for _, sc := range cmds {
		if isMutatingStewardkitUserConfigSetTier(sc) {
			return true
		}
	}
	return false
}

func checkSubagentExecutionWriteAuthority(
	insideRepoPaths []string,
	shellCmds []parsedShellCmd,
	hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR bool,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	_ GuardOptions,
	_, nonGitGlobal bool,
) ([]requiredAllowOnce, string) {
	agentType := strings.TrimSpace(input.AgentType)
	if agentType == "" || nonGitGlobal || resolvedRoot == "" || cfg == nil {
		return nil, ""
	}
	authMode := cfg.EffectiveSubagentAuthorityEnforcement()
	if authMode == "off" {
		return nil, ""
	}
	outcome := func(reason string) ([]requiredAllowOnce, string) {
		req, adv := subagentAuthorityOutcome(authMode, "subagent_write_authority", reason)
		if req != nil {
			return []requiredAllowOnce{*req}, ""
		}
		return nil, adv
	}

	agentLower := strings.ToLower(agentType)
	isCanonical := skills.IsCanonicalDomain(agentLower)
	bp := skills.BlueprintForDomain(agentLower)
	safeAgent := prescreens.RedactSecretsInText(agentType)
	hasUserConfigSetTier := hasMutatingUserConfigSetTier(shellCmds)

	// 1. Read-only subagent types and WriteAuthorityScratchpadPropose canonical domains.
	if agentLower == "explore" || agentLower == "plan" || agentLower == "research" ||
		(isCanonical && bp.WriteAuthority == skills.WriteAuthorityScratchpadPropose) {
		if len(insideRepoPaths) > 0 || hasRepoWriteCmd || hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier {
			return outcome(fmt.Sprintf(
				"subagent write authority violation: read-only agent %q cannot edit repository files or run mutating git/PR/user-config commands (use scratchpad/read-only inspection only)",
				safeAgent,
			))
		}
		return nil, ""
	}

	// 2. git-workflow: git/PR lifecycle only, no repo file edits, repo-writing commands, or user-config mutations.
	if agentLower == "git-workflow" {
		if len(insideRepoPaths) > 0 || hasRepoWriteCmd || hasUserConfigSetTier {
			return outcome("subagent write authority violation: git-workflow agent cannot edit repository files or run repo-writing/user-config commands; delegate content edits to a matched domain specialist")
		}
		return nil, ""
	}

	// 3. docs-only and specialist-author: no git/PR/user-config mutations.
	if isCanonical && bp.WriteAuthority == skills.WriteAuthorityDocsOnly {
		if hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier {
			return outcome(fmt.Sprintf(
				"subagent write authority violation: docs-only agent %q cannot run mutating git/PR/user-config commands; delegate git/PR lifecycle work to git-workflow",
				safeAgent,
			))
		}
		return nil, ""
	}
	if agentLower == "specialist-author" {
		if hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier {
			return outcome("subagent write authority violation: specialist-author agent cannot run mutating git/PR/user-config commands")
		}
		if cfg.Mode != config.ModeProject && (len(insideRepoPaths) > 0 || hasRepoWriteCmd) {
			return outcome("subagent write authority violation: specialist-author agent cannot write inside the repository or run repo-writing commands in Global Mode (zero-footprint; write tailored skills to external cache only)")
		}
	}

	return nil, ""
}
