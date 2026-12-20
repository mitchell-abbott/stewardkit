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
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	maxSubagentResponseDepth       = 8
	maxSubagentResponseBytes       = 1 << 20 // 1 MiB
	maxDiscoveredSpecialistDomains = 64
	maxSubagentSkillPathChecks     = 16

	missingSubagentCitationContext = "Specialist citation missing: subagent reply omitted 'Loaded skill: <name> (<path>)' (or '[tailored]'). Treat uncited replies as incomplete per steward-orchestrate and re-run bound to a matched specialist SKILL.md."
)

var (
	subagentSpawnTools = map[string]bool{
		"agent":           true,
		"task":            true,
		"invoke_subagent": true,
		"swarm":           true,
	}

	subagentSkillPathRE   = regexp.MustCompile("(?i)(?:^|[\\s\"'(\\[`:=,])((?:[^\\s\"'()\\[\\]`<>]*[/\\\\])?SKILL\\.md)\\b")
	loadedSkillCitationRE = regexp.MustCompile(`(?i)loaded skill:\s+\S+`)

	subagentPromptKeys = []string{"prompt", "Prompt", "task", "Task", "message", "Message", "brief", "Brief"}
	subagentTypeKeys   = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "Role", "role", "name", "Name"}
	swarmActionKeys    = []string{"action", "Action"}
)

func extractFirstStringField(toolInput map[string]any, keys []string) string {
	if len(toolInput) == 0 {
		return ""
	}
	for _, k := range keys {
		if raw, ok := toolInput[k].(string); ok {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func isSpecialistAuthorPrompt(lowerPrompt string) bool {
	return strings.Contains(lowerPrompt, "specialist author") && strings.Contains(lowerPrompt, "skills validate")
}

func extractSubagentSkillPaths(prompt string) []string {
	matches := subagentSkillPathRE.FindAllStringSubmatch(prompt, maxSubagentSkillPathChecks)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	seen := make(map[string]bool, len(matches))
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
	}
	return out
}

func expandSkillTildePath(raw, homeDir string) (string, bool) {
	if raw == "~" {
		return "", false
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if trimmedHome := strings.TrimSpace(homeDir); trimmedHome != "" {
			return filepath.Join(trimmedHome, filepath.FromSlash(raw[2:])), true
		}
		expanded, err := config.ExpandUser(raw)
		if err != nil {
			return "", false
		}
		return expanded, true
	}
	return raw, true
}

func isRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) bool {
	if rootHandle == nil || rawRel == "" || strings.IndexByte(rawRel, 0) >= 0 {
		return false
	}
	clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(rawRel), "./"))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return false
	}
	info, err := rootHandle.Lstat(clean)
	return err == nil && !fsutil.IsInfoSymlinkOrJunction(info) && info.Mode().IsRegular()
}

func isRegularNonSymlinkAbsSkill(absPath, resolvedRoot, platform string, rootHandle *os.Root) bool {
	if absPath == "" || strings.IndexByte(absPath, 0) >= 0 || !filepath.IsAbs(absPath) {
		return false
	}
	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	if baseName == "" || baseName == "." || baseName == ".." {
		return false
	}
	validatedParent, err := fsutil.ValidateDirPathNoSymlinkLeaf(parentDir)
	if err != nil {
		return false
	}
	if rootHandle != nil && resolvedRoot != "" {
		joined := filepath.Join(validatedParent, baseName)
		if rel, inside := containmentRelativePath(resolvedRoot, joined, platform); inside {
			return isRegularNonSymlinkRelSkill(rootHandle, rel)
		}
	}
	parentRoot, err := fsutil.OpenVerifiedDirRoot(validatedParent)
	if err != nil {
		return false
	}
	defer parentRoot.Close()

	info, err := parentRoot.Lstat(baseName)
	return err == nil && !fsutil.IsInfoSymlinkOrJunction(info) && info.Mode().IsRegular()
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
		if !ok || expanded == "" {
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
		info, lerr := specRoot.Lstat(name + "/SKILL.md")
		if lerr == nil && !fsutil.IsInfoSymlinkOrJunction(info) && info.Mode().IsRegular() {
			domains = append(domains, name)
		}
	}
	slices.Sort(domains)
	return domains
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

func isNonSpawnSwarmCall(toolName string, toolInput map[string]any) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), "swarm") {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(extractFirstStringField(toolInput, swarmActionKeys)))
	return action != "add"
}

func checkPreToolUseSubagentSpawn(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
) (*GuardDecision, error) {
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	repoDomains := discoverRepoSpecialistDomains(resolvedRoot, cfg)
	isAutoTailor := strings.EqualFold(strings.TrimSpace(cfg.Specialists.TailorMissing), "auto")
	if !cfg.RequireSpecialistSkills && len(repoDomains) == 0 && !isAutoTailor {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	prompt := extractFirstStringField(input.ToolInput, subagentPromptKeys)
	lowerPrompt := strings.ToLower(prompt)
	skillPaths := extractSubagentSkillPaths(prompt)
	hasSkillRef := len(skillPaths) > 0
	isAuthoring := isSpecialistAuthorPrompt(lowerPrompt)
	hasCitationReq := strings.Contains(lowerPrompt, "loaded skill:")

	if hasSkillRef && isAuthoring {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	hasExistingSkill := hasSkillRef && hasExistingRegularSkillFile(skillPaths, resolvedRoot, opts)
	if hasSkillRef && hasExistingSkill && hasCitationReq {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	if resolvedRoot != "" {
		allowOpts := sweepreceipt.AllowOnceOptions{
			HomeDir:  opts.HomeDir,
			Config:   cfg,
			Env:      opts.Env,
			Platform: opts.Platform,
			Now:      opts.Now,
		}
		res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, sweepreceipt.AllowActionAll, allowOpts)
		if cerr != nil {
			return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
		}
		if res != nil && res.Consumed {
			return allowGuardDecision(cfg.Mode, event, "allowed via single-use stewardkit hooks allow-once token", "", true), nil
		}
	}

	subagentType := extractFirstStringField(input.ToolInput, subagentTypeKeys)
	reason := formatUnboundSubagentReason(subagentType, hasSkillRef, hasExistingSkill, hasCitationReq, repoDomains)
	return denyGuardDecision(cfg.Mode, event, "unbound_subagent_spawn", reason), nil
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

func evaluatePostToolUseSubagent(cfg *config.Config, input GuardInput) *GuardDecision {
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	lowerPrompt := strings.ToLower(extractFirstStringField(input.ToolInput, subagentPromptKeys))
	if isSpecialistAuthorPrompt(lowerPrompt) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	respText := extractBoundedResponseText(input.ToolResponse)
	if strings.TrimSpace(respText) != "" && !loadedSkillCitationRE.MatchString(respText) {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", missingSubagentCitationContext, false)
	}
	return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
}
