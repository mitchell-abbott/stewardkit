package hooks

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

const (
	maxSubagentResponseDepth       = 8
	maxSubagentResponseBytes       = 1 << 20 // 1 MiB
	maxDiscoveredSpecialistDomains = 64
	maxSubagentSkillPathChecks     = 64

	maxSubagentPromptScanBytes           = 1 << 20 // 1 MiB
	maxSubagentDelimTokenBytes           = 512
	maxSubagentSeenTokens                = 4096
	maxSubagentBlockedNewCandidates      = 64
	maxSubagentBlockedNewInspections     = 512
	maxSubagentAbsCanonicalizeLookups    = 256
	maxSubagentSkillFrontmatterReadBytes = 32 << 10 // 32 KiB
	maxSubagentCommandTokens             = 32
	maxSubagentMatchedMutatingCommands   = 16
	subagentBlockedNewDirProbeFile       = "__stewardkit_probe__.go"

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
	subagentSkillPathAfterRE   = regexp.MustCompile("(?i)[\\s\"'(\\[`:=,]((?:[^\\s\"'()\\[\\]`<>]*[/\\\\])?SKILL\\.md)\\b")
	subagentBacktickSkillRE    = regexp.MustCompile("(?i)`((?:[^\\r\\n`]*[/\\\\])?SKILL\\.md)`")
	subagentDoubleQuoteSkillRE = regexp.MustCompile(`(?i)"((?:[^\r\n"]*[/\\])?SKILL\.md)"`)
	subagentSingleQuoteSkillRE = regexp.MustCompile(`(?i)'((?:[^\r\n']*[/\\])?SKILL\.md)'`)
	subagentParenSkillRE       = regexp.MustCompile(`(?i)\(((?:[^\r\n()]*[/\\])?SKILL\.md)\)`)
	loadedSkillCitationRE      = regexp.MustCompile(`(?i)loaded skill:\s+\S+`)

	subagentBacktickTokenRE    = regexp.MustCompile("`([^`\\r\\n]*[/\\\\.:][^`\\r\\n]*)`")
	subagentDoubleQuoteTokenRE = regexp.MustCompile(`"([^"\r\n]*[/\\.:][^"\r\n]*)"`)
	subagentSingleQuoteTokenRE = regexp.MustCompile(`'([^'\r\n]*[/\\.:][^'\r\n]*)'`)
	subagentParenTokenRE       = regexp.MustCompile(`\(([^()\r\n]*[/\\.:][^()\r\n]*)\)`)
	subagentLineSuffixRE       = regexp.MustCompile(`(?::\d+(?:-\d+)?|#L\d+(?:-L?\d+)?)$`)

	// subagentKnownSourceExts is seeded in init() from all 27 canonical languages
	// and all 9 companion format families plus subagentSupplementConfigExts.
	subagentKnownSourceExts map[string]bool

	subagentSupplementConfigExts = []string{
		".json", ".yaml", ".yml", ".toml", ".xml", ".md", ".markdown",
		".proto", ".graphql", ".gql", ".prisma", ".nix", ".txt",
		".env", ".pem", ".key", ".conf", ".cfg", ".ini", ".lock",
	}

	subagentPromptKeys = []string{"prompt", "Prompt", "task", "Task", "message", "Message", "brief", "Brief"}
	subagentTypeKeys   = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "Role", "role", "name", "Name"}
	subagentModelKeys  = []string{"model", "Model"}
	swarmActionKeys    = []string{"action", "Action"}

	stewardkitValueFlags = map[string]bool{
		"-C":                               true,
		"--action":                         true,
		"--agent-id":                       true,
		"--antigravity-file":               true,
		"--bar":                            true,
		"--base":                           true,
		"--base-branch":                    true,
		"--branch":                         true,
		"--branch-status":                  true,
		"--cache-dir":                      true,
		"--category":                       true,
		"--clock-format":                   true,
		"--coordinator-model-routing":      true,
		"--copilot-apply-to":               true,
		"--default-branch":                 true,
		"--delivery-mode":                  true,
		"--disk-check-path":                true,
		"--docs-findings":                  true,
		"--docs-how-it-works":              true,
		"--docs-intent":                    true,
		"--docs-tests":                     true,
		"--domain":                         true,
		"--effort":                         true,
		"--event":                          true,
		"--exclude-path":                   true,
		"--file":                           true,
		"--findings":                       true,
		"--format":                         true,
		"--grep":                           true,
		"--harness":                        true,
		"--harnesses":                      true,
		"--head":                           true,
		"--home":                           true,
		"--hooks":                          true,
		"--id":                             true,
		"--ignore-globs":                   true,
		"--issue":                          true,
		"--keep-recent":                    true,
		"--kind":                           true,
		"--kit-root":                       true,
		"--limit":                          true,
		"--loaded-skill":                   true,
		"--location":                       true,
		"--max-bytes":                      true,
		"--merge-commit":                   true,
		"--merge-strategy":                 true,
		"--min-free-disk-gb":               true,
		"--min-free-gb":                    true,
		"--mode":                           true,
		"--model":                          true,
		"--model-routing":                  true,
		"--model-tier":                     true,
		"--nits-dir":                       true,
		"--note":                           true,
		"--orchestration-mode":             true,
		"--out":                            true,
		"--pass":                           true,
		"--pin-version":                    true,
		"--preset":                         true,
		"--prev-sha":                       true,
		"--profile":                        true,
		"--push-policy":                    true,
		"--reason":                         true,
		"--recommended-specialist-catalog": true,
		"--repo":                           true,
		"--scope":                          true,
		"--settings":                       true,
		"--severity-tally":                 true,
		"--state-mode":                     true,
		"--status":                         true,
		"--step":                           true,
		"--storage":                        true,
		"--summary":                        true,
		"--tailor-missing":                 true,
		"--task":                           true,
		"--test-cmd":                       true,
		"--test-roots":                     true,
		"--test-timeout":                   true,
		"--tests-doc":                      true,
		"--tier":                           true,
		"--timezone":                       true,
		"--to":                             true,
		"--triage":                         true,
		"--ttl":                            true,
	}

	stewardkitMultiValueFlags = map[string]map[string]bool{
		"init": {
			"--harnesses":  true,
			"--test-roots": true,
		},
		"install-global": {
			"--harnesses": true,
		},
		"check-tests": {
			"--test-roots":   true,
			"--ignore-globs": true,
		},
	}

	stewardkitDryRunSubcommands = map[string]bool{
		"init":                 true,
		"sync":                 true,
		"uninstall-repo":       true,
		"install-global":       true,
		"scaffold-ci":          true,
		"check-tests":          true,
		"findings record":      true,
		"findings drop":        true,
		"findings complete":    true,
		"findings archive":     true,
		"nits add":             true,
		"nits resolve":         true,
		"nits archive":         true,
		"skills promote":       true,
		"skills sync-metadata": true,
		"user-config backfill": true,
		"user-config set-tier": true,
	}
)

// GuardStewardkitValueFlagsForTest returns a copy of the non-bool CLI flag set
// tracked by hooks guard for contract parity tests against Cobra.
func GuardStewardkitValueFlagsForTest() map[string]bool {
	out := make(map[string]bool, len(stewardkitValueFlags))
	for k, v := range stewardkitValueFlags {
		out[k] = v
	}
	return out
}

// GuardStewardkitMultiValueFlagsForTest returns a deep copy of the nargs="+"
// multi-value CLI flag map tracked by hooks guard for contract parity tests.
func GuardStewardkitMultiValueFlagsForTest() map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(stewardkitMultiValueFlags))
	for sub, flags := range stewardkitMultiValueFlags {
		inner := make(map[string]bool, len(flags))
		for k, v := range flags {
			inner[k] = v
		}
		out[sub] = inner
	}
	return out
}

// GuardStewardkitDryRunSubcommandsForTest returns a copy of the subcommand set
// for which hooks guard honors `--dry-run` exemptions, locked against Cobra.
func GuardStewardkitDryRunSubcommandsForTest() map[string]bool {
	out := make(map[string]bool, len(stewardkitDryRunSubcommands))
	for k, v := range stewardkitDryRunSubcommands {
		out[k] = v
	}
	return out
}

func init() {
	exts := make(map[string]bool, 128)
	addExt := func(raw string) {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			return
		}
		if !strings.HasPrefix(lower, ".") {
			lower = "." + lower
		}
		exts[lower] = true
	}
	for _, adapter := range testparsers.AllLanguageAdapters {
		for _, ext := range adapter.TestExtensions {
			addExt(ext)
		}
	}
	for _, spec := range perfspecs.LanguagePerfSpecList {
		for _, ext := range spec.Extensions {
			addExt(ext)
		}
	}
	for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
		for _, ext := range spec.Extensions {
			addExt(ext)
		}
		for _, ext := range spec.GlobExtensions {
			addExt(ext)
		}
	}
	for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
		for _, ext := range cap.AllExtensions() {
			addExt(ext)
		}
	}
	for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
		for _, ext := range cap.AllExtensions() {
			addExt(ext)
		}
	}
	for _, ext := range subagentSupplementConfigExts {
		addExt(ext)
	}
	subagentKnownSourceExts = exts
}

// SubagentKnownSourceExt reports whether ext (case-insensitive, with or without
// a leading '.') is recognized for bare-filename extraction in subagent
// blocked_new_globs guards across all 27 canonical languages, all 9 companion
// format families, and the documented non-language config/secret supplement.
func SubagentKnownSourceExt(ext string) bool {
	lower := strings.ToLower(strings.TrimSpace(ext))
	if lower == "" {
		return false
	}
	if !strings.HasPrefix(lower, ".") {
		lower = "." + lower
	}
	return subagentKnownSourceExts[lower]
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

// lastSkillMDSuffixEnd returns the exclusive byte offset just past the last
// ASCII case-insensitive "ill.md" (plus 1 trailing ASCII byte when present for
// a closing delimiter or \b boundary check) in s, or -1 if none exists. Because
// none of 'i', 'l', '.', 'm', 'd' have non-ASCII Unicode SimpleFold equivalents,
// every (?i)SKILL\.md match in Go RE2 must contain ASCII case-insensitive "ill.md".
func lastSkillMDSuffixEnd(s string) int {
	for searchEnd := len(s); searchEnd >= 6; {
		dot := strings.LastIndexByte(s[:searchEnd], '.')
		if dot < 3 {
			return -1
		}
		if dot+3 <= len(s) {
			a, b, c := s[dot-3]|0x20, s[dot-2]|0x20, s[dot-1]|0x20
			m, d := s[dot+1]|0x20, s[dot+2]|0x20
			if a == 'i' && b == 'l' && c == 'l' && m == 'm' && d == 'd' {
				end := dot + 3
				if end < len(s) && s[end] < 0x80 {
					end++
				}
				return end
			}
		}
		searchEnd = dot
	}
	return -1
}

func extractSubagentSkillPathsCapped(prompt string) ([]string, bool) {
	if prompt == "" {
		return nil, false
	}
	scanEnd := lastSkillMDSuffixEnd(prompt)
	if scanEnd < 0 {
		return nil, false
	}
	scanPrompt := prompt[:scanEnd]
	seen := make(map[string]bool)
	out := make([]string, 0, 4)
	scanRE := func(firstRE, nextRE *regexp.Regexp) bool {
		off := 0
		for off < len(scanPrompt) {
			re := nextRE
			if off == 0 {
				re = firstRE
			}
			loc := re.FindStringSubmatchIndex(scanPrompt[off:])
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return false
			}
			cand := strings.TrimSpace(scanPrompt[off+loc[2] : off+loc[3]])
			if cand != "" && !seen[cand] {
				if len(out) >= maxSubagentSkillPathChecks {
					return true
				}
				seen[cand] = true
				out = append(out, cand)
			}
			advance := loc[1]
			if advance <= 0 {
				advance = 1
			}
			off += advance
		}
		return false
	}
	for _, pair := range [5][2]*regexp.Regexp{
		{subagentBacktickSkillRE, subagentBacktickSkillRE},
		{subagentDoubleQuoteSkillRE, subagentDoubleQuoteSkillRE},
		{subagentSingleQuoteSkillRE, subagentSingleQuoteSkillRE},
		{subagentParenSkillRE, subagentParenSkillRE},
		{subagentSkillPathRE, subagentSkillPathAfterRE},
	} {
		if scanRE(pair[0], pair[1]) {
			return out, true
		}
	}
	return out, false
}

func extractSubagentSkillPaths(prompt string) []string {
	paths, _ := extractSubagentSkillPathsCapped(prompt)
	return paths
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

func relSkillParentBase(cleanRel string) string {
	if dir := path.Dir(cleanRel); dir != "." && dir != "/" {
		return path.Base(dir)
	}
	return ""
}

func openRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) (*os.File, string, bool) {
	if rootHandle == nil {
		return nil, "", false
	}
	cleanRel, ok := normalizeSafeRelSkillPath(rawRel)
	if !ok {
		return nil, "", false
	}
	f, _, err := fsutil.OpenRegularInOpenRoot(rootHandle, cleanRel)
	if err != nil {
		return nil, "", false
	}
	return f, cleanRel, true
}

func openRegularNonSymlinkAbsSkill(
	rootHandle *os.Root,
	rawAbs, resolvedRoot, platform string,
) (f *os.File, repoRel, parentBase string, ok bool) {
	if rawAbs == "" || strings.IndexByte(rawAbs, 0) >= 0 || hasRawDotDotSegment(rawAbs) || !filepath.IsAbs(rawAbs) {
		return nil, "", "", false
	}
	// Check lexical containment within resolvedRoot BEFORE ValidateDirPathNoSymlinkLeaf
	// so in-repo absolute paths traversing an intermediate symlink are opened strictly
	// through rootHandle (which rejects all internal and external symlinks) and fail closed.
	if resolvedRoot != "" {
		if lexRel, inside := lexicalRelWithinResolvedRoot(resolvedRoot, rawAbs, platform); inside {
			if rootHandle == nil {
				return nil, "", "", false
			}
			rf, cleanRel, openOK := openRegularNonSymlinkRelSkill(rootHandle, lexRel)
			if !openOK {
				return nil, "", "", false
			}
			return rf, cleanRel, relSkillParentBase(cleanRel), true
		}
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(rawAbs); err != nil {
		return nil, "", "", false
	}
	parentDir := fsutil.RawParentDirOS(rawAbs)
	baseName := filepath.Base(rawAbs)
	if parentDir == "" || baseName == "" || baseName == "." || baseName == ".." {
		return nil, "", "", false
	}
	validatedParent, err := fsutil.ValidateDirPathNoSymlinkLeaf(parentDir)
	if err != nil {
		return nil, "", "", false
	}
	if resolvedRoot != "" {
		joined := fsutil.JoinPreservingRaw(validatedParent, baseName)
		if rel, inside := containmentRelativePath(resolvedRoot, joined, platform); inside {
			if rootHandle == nil {
				return nil, "", "", false
			}
			rf, cleanRel, openOK := openRegularNonSymlinkRelSkill(rootHandle, rel)
			if !openOK {
				return nil, "", "", false
			}
			return rf, cleanRel, relSkillParentBase(cleanRel), true
		}
	}
	parentRoot, err := fsutil.OpenVerifiedDirRoot(validatedParent)
	if err != nil {
		return nil, "", "", false
	}
	defer parentRoot.Close()

	rf, _, err := fsutil.OpenRegularInOpenRoot(parentRoot, baseName)
	if err != nil {
		return nil, "", "", false
	}
	return rf, "", filepath.Base(validatedParent), true
}

func openRegularNonSymlinkSkill(
	rootHandle *os.Root,
	raw, resolvedRoot string,
	opts GuardOptions,
) (f *os.File, repoRel, parentBase string, ok bool) {
	expanded, expOK := expandSkillTildePath(raw, opts.HomeDir)
	if !expOK {
		return nil, "", "", false
	}
	if filepath.IsAbs(expanded) {
		return openRegularNonSymlinkAbsSkill(rootHandle, expanded, resolvedRoot, opts.Platform)
	}
	rf, cleanRel, openOK := openRegularNonSymlinkRelSkill(rootHandle, expanded)
	if !openOK {
		return nil, "", "", false
	}
	return rf, cleanRel, relSkillParentBase(cleanRel), true
}

func isRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) bool {
	f, _, ok := openRegularNonSymlinkRelSkill(rootHandle, rawRel)
	if !ok {
		return false
	}
	_ = f.Close()
	return true
}

func readSkillPrefixBounded(f *os.File, maxBytes int64) ([]byte, error) {
	// Read maxBytes+1 to satisfy the bounded-read security invariant contract.
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
	}
	return data, nil
}

func readRegularNonSymlinkSkill(
	rootHandle *os.Root,
	raw, resolvedRoot string,
	opts GuardOptions,
	maxBytes int64,
) (data []byte, repoRel, parentBase string, ok bool) {
	f, repoRel, parentBase, openOK := openRegularNonSymlinkSkill(rootHandle, raw, resolvedRoot, opts)
	if !openOK {
		return nil, "", "", false
	}
	defer f.Close()
	b, err := readSkillPrefixBounded(f, maxBytes)
	if err != nil {
		return nil, "", "", false
	}
	return b, repoRel, parentBase, true
}

// indexFoldASCII finds the first ASCII case-insensitive occurrence of
// lowerNeedle (which must be ASCII lowercase) in s. Because ASCII bytes
// (0x00..0x7F) never appear inside multi-byte UTF-8 sequences, the returned
// byte offset is always a valid slice index in s (0 <= idx <= len(s)), even
// when s contains Unicode characters whose strings.ToLower byte length differs.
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
	domain string
	tier   string
	effort string
}

func resolveSkillMetaFromData(
	data []byte,
	repoRel, parentBase string,
	cfg *config.Config,
	caseInsensitive bool,
	platform string,
) boundSkillMeta {
	var meta boundSkillMeta
	if fm := skills.ParseFrontmatter(string(data)); fm != nil {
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
	if meta.domain == "" && repoRel != "" {
		if extracted, ok := extractRepoSpecialistDomain(repoRel, cfg, caseInsensitive, platform); ok {
			if slug, err := skills.ValidateDomainSlug(strings.ToLower(strings.TrimSpace(extracted))); err == nil {
				meta.domain = slug
			}
		}
	}
	if meta.domain == "" && parentBase != "" {
		if slug, err := skills.ValidateDomainSlug(strings.ToLower(strings.TrimSpace(parentBase))); err == nil {
			meta.domain = slug
		}
	}
	return meta
}

type subagentBoundResolution struct {
	loadedDomains    []string
	boundDomain      string
	boundTier        string
	boundEffort      string
	skillCapExceeded bool
}

func resolveSubagentBoundInfo(
	prompts, taskTexts []string,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) subagentBoundResolution {
	if len(prompts) == 0 {
		return subagentBoundResolution{}
	}
	var rootHandle *os.Root
	if resolvedRoot != "" {
		if rh, err := fsutil.OpenVerifiedDirRoot(resolvedRoot); err == nil {
			rootHandle = rh
			defer rootHandle.Close()
		}
	}

	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	metaCache := make(map[string]boundSkillMeta, 8)
	domainMeta := make(map[string]boundSkillMeta, 4)
	loadedChecks := 0
	passiveChecks := 0
	skillCapExceeded := false

	resolveWithBudget := func(raw string, fromLoadedClause bool) (string, bool) {
		if meta, cached := metaCache[raw]; cached {
			return meta.domain, meta.domain != ""
		}
		if fromLoadedClause {
			if loadedChecks >= maxSubagentSkillPathChecks {
				skillCapExceeded = true
				return "", false
			}
			loadedChecks++
		} else {
			if passiveChecks >= maxSubagentSkillPathChecks {
				return "", false
			}
			passiveChecks++
		}
		data, repoRel, parentBase, ok := readRegularNonSymlinkSkill(
			rootHandle, raw, resolvedRoot, opts, maxSubagentSkillFrontmatterReadBytes,
		)
		if !ok {
			metaCache[raw] = boundSkillMeta{}
			return "", false
		}
		meta := resolveSkillMetaFromData(data, repoRel, parentBase, cfg, caseInsensitive, opts.Platform)
		metaCache[raw] = meta
		if meta.domain != "" {
			if prev, exists := domainMeta[meta.domain]; !exists || (prev.tier == "" && meta.tier != "") || (prev.effort == "" && meta.effort != "") {
				domainMeta[meta.domain] = meta
			}
		}
		return meta.domain, meta.domain != ""
	}
	resolveLoaded := func(raw string) (string, bool) {
		return resolveWithBudget(raw, true)
	}
	resolvePassive := func(raw string) (string, bool) {
		return resolveWithBudget(raw, false)
	}

	loadedSet := make(map[string]bool)
	hasNonAuthorPrompt := false
	hasAuthorPrompt := false
	remainingBytes := maxSubagentPromptScanBytes
	for _, prompt := range prompts {
		if isValidSpecialistAuthorPrompt(prompt, resolvedRoot, cfg, opts) {
			hasAuthorPrompt = true
			// If a specialist-author SKILL.md already exists on disk and is referenced,
			// inspect its frontmatter best-effort without failing bootstrap.
			for _, cand := range extractSubagentSkillPaths(prompt) {
				if dom, ok := resolvePassive(cand); ok && dom == "specialist-author" {
					break
				}
			}
			continue
		}
		if remainingBytes <= 0 {
			break
		}
		text := prompt
		if len(text) > remainingBytes {
			text = text[:remainingBytes]
		}
		remainingBytes -= len(text)
		hasNonAuthorPrompt = true

		promptLoaded := make(map[string]bool)
		if extractLoadedSkillDomainsFromText(text, resolveLoaded, promptLoaded) {
			skillCapExceeded = true
		}
		if len(promptLoaded) > 0 {
			for dom := range promptLoaded {
				loadedSet[dom] = true
			}
		} else {
			promptAll := make(map[string]bool, 2)
			for _, cand := range extractSubagentSkillPaths(text) {
				if dom, ok := resolvePassive(cand); ok {
					promptAll[dom] = true
					if len(promptAll) > 1 {
						break
					}
				}
			}
			if len(promptAll) == 1 {
				for dom := range promptAll {
					loadedSet[dom] = true
				}
			}
		}
	}
	if hasNonAuthorPrompt {
		for _, taskText := range taskTexts {
			if remainingBytes <= 0 {
				break
			}
			text := taskText
			if len(text) > remainingBytes {
				text = text[:remainingBytes]
			}
			remainingBytes -= len(text)
			if extractLoadedSkillDomainsFromText(text, resolveLoaded, loadedSet) {
				skillCapExceeded = true
			}
		}
	}

	// Specialist Author bootstrap spawns map directly to boundDomain = "specialist-author"
	// so their minimum floor (standard / high) is enforced even before specialist-author/SKILL.md exists.
	if hasAuthorPrompt && !hasNonAuthorPrompt && len(loadedSet) == 0 {
		m := domainMeta["specialist-author"]
		return subagentBoundResolution{
			loadedDomains:    []string{"specialist-author"},
			boundDomain:      "specialist-author",
			boundTier:        m.tier,
			boundEffort:      m.effort,
			skillCapExceeded: skillCapExceeded,
		}
	}

	if len(loadedSet) > 0 {
		loadedDomains := make([]string, 0, len(loadedSet))
		for dom := range loadedSet {
			loadedDomains = append(loadedDomains, dom)
		}
		slices.Sort(loadedDomains)
		if len(loadedDomains) == 1 {
			m := domainMeta[loadedDomains[0]]
			return subagentBoundResolution{
				loadedDomains:    loadedDomains,
				boundDomain:      loadedDomains[0],
				boundTier:        m.tier,
				boundEffort:      m.effort,
				skillCapExceeded: skillCapExceeded,
			}
		}
		return subagentBoundResolution{
			loadedDomains:    loadedDomains,
			skillCapExceeded: skillCapExceeded,
		}
	}
	return subagentBoundResolution{skillCapExceeded: skillCapExceeded}
}

func resolveSubagentBoundDomains(
	prompts, taskTexts []string,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (loadedDomains []string, boundDomain string, skillCapExceeded bool) {
	res := resolveSubagentBoundInfo(prompts, taskTexts, resolvedRoot, cfg, opts)
	return res.loadedDomains, res.boundDomain, res.skillCapExceeded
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

// resolveTierMapModelMaxTier looks up reqModel across all configured harnesses
// in tierMap:
//   - domainOverride = true if reqModel matches any harness's domains.<boundDomain>
//   - inAnyTierMap = true if reqModel appears in any tier or domain entry in tierMap
//   - maxTier = the highest canonical tier in which reqModel appears across tierMap
//     (preventing false positives for models shared across adjacent tiers).
func resolveTierMapModelMaxTier(
	reqModel, boundDomain string,
	tierMap map[string]config.HarnessTierMap,
) (domainOverride, inAnyTierMap bool, maxTier string) {
	if len(tierMap) == 0 || strings.TrimSpace(reqModel) == "" {
		return false, false, ""
	}
	maxRank := 0
	for _, hm := range tierMap {
		if boundDomain != "" && len(hm.Domains) > 0 {
			if modelListContains(hm.Domains[boundDomain], reqModel) {
				domainOverride = true
				inAnyTierMap = true
			}
		}
		for _, domModels := range hm.Domains {
			if modelListContains(domModels, reqModel) {
				inAnyTierMap = true
			}
		}
		for _, tier := range config.ValidModelTiers {
			if modelListContains(hm.TierModels(tier), reqModel) {
				inAnyTierMap = true
				if rank := config.ModelTierRank(tier); rank > maxRank {
					maxRank = rank
					maxTier = tier
				}
			}
		}
	}
	return domainOverride, inAnyTierMap, maxTier
}

func evaluateSubagentModelFloor(
	input GuardInput,
	bound subagentBoundResolution,
	cfg *config.Config,
) (reqAllow *requiredAllowOnce, advisoryContext string) {
	if cfg == nil || bound.boundDomain == "" {
		return nil, ""
	}
	modelRouting := strings.TrimSpace(cfg.Specialists.ModelRouting)
	if modelRouting != "" && !strings.EqualFold(modelRouting, config.DefaultSpecialistsModelRouting) {
		return nil, ""
	}

	minTier, minEffort := skills.DomainMinFloor(bound.boundDomain)
	recTier, recEffort := skills.DefaultModelRecommendation(bound.boundDomain)
	if config.ModelTierMeetsFloor(bound.boundTier, minTier) {
		recTier = bound.boundTier
	}
	if config.EffortMeetsFloor(bound.boundEffort, minEffort) {
		recEffort = bound.boundEffort
	}

	advisory := fmt.Sprintf(
		"Model routing advisory (%s): recommended %s / %s (minimum floor: %s / %s).",
		prescreens.RedactSecretsInText(bound.boundDomain),
		recTier,
		recEffort,
		minTier,
		minEffort,
	)

	modelVals := extractAllStringFields(input.ToolInput, subagentModelKeys)
	if len(modelVals) == 0 {
		return nil, advisory
	}
	reqModel := strings.TrimSpace(modelVals[0])
	if reqModel == "" || strings.EqualFold(reqModel, "inherit") {
		return nil, advisory
	}

	domainOverride, inAnyTierMap, maxTier := resolveTierMapModelMaxTier(reqModel, bound.boundDomain, cfg.Specialists.TierMap)
	if domainOverride {
		return nil, ""
	}
	if !inAnyTierMap || maxTier == "" {
		return nil, advisory
	}
	if !config.ModelTierMeetsFloor(maxTier, minTier) {
		safeModel := prescreens.RedactSecretsInText(reqModel)
		safeMaxTier := prescreens.RedactSecretsInText(maxTier)
		safeMinTier := prescreens.RedactSecretsInText(minTier)
		safeDom := prescreens.RedactSecretsInText(bound.boundDomain)
		return &requiredAllowOnce{
			action: sweepreceipt.AllowActionAll,
			rule:   "model_below_floor",
			reason: fmt.Sprintf(
				"subagent spawn blocked: model %q resolves to max tier %q in specialists.tier_map, below minimum floor %q for bound specialist domain %q (recommended: %s/%s); use a >= %s model, add a personal tier_map.<harness>.domains.%s override, or grant a single-use exception via 'stewardkit hooks allow-once --action all --reason \"...\"'",
				safeModel,
				safeMaxTier,
				safeMinTier,
				safeDom,
				recTier,
				recEffort,
				safeMinTier,
				safeDom,
			),
		}, ""
	}
	return nil, ""
}

func loadedSkillClauseEnd(after string) int {
	const needle = "loaded skill:"
	start := len(needle)
	if start >= len(after) {
		return len(after)
	}
	end := len(after)
	if nextIdx := indexFoldASCII(after[start:], needle); nextIdx >= 0 {
		if pos := start + nextIdx; pos < end {
			end = pos
		}
	}
	for i := start; i < end; i++ {
		if after[i] == ';' {
			return i
		}
		if after[i] == '.' && i+1 < end && (after[i+1] == ' ' || after[i+1] == '\t') {
			return i
		}
	}
	return end
}

func extractLoadedSkillDomainsFromText(text string, resolveOne func(string) (string, bool), dst map[string]bool) (capExceeded bool) {
	const needle = "loaded skill:"
	for start := 0; start < len(text); {
		end := len(text)
		for i := start; i < len(text); i++ {
			if text[i] == '\n' || text[i] == '\r' {
				end = i
				break
			}
		}
		line := text[start:end]
		start = end + 1
		if line == "" {
			continue
		}
		var prefixDoms map[string]bool
		prefixScanned := 0
		for pos := 0; pos < len(line); {
			relIdx := indexFoldASCII(line[pos:], needle)
			if relIdx < 0 {
				break
			}
			idx := pos + relIdx
			after := line[idx:]
			clauseLen := loadedSkillClauseEnd(after)
			clause := after[:clauseLen]

			foundAfter := false
			clausePaths, truncated := extractSubagentSkillPathsCapped(clause)
			if truncated {
				capExceeded = true
			}
			for _, cand := range clausePaths {
				if dom, ok := resolveOne(cand); ok {
					dst[dom] = true
					foundAfter = true
				}
			}
			if !foundAfter && idx > 0 {
				if len(prefixDoms) <= 1 && idx > prefixScanned {
					if prefixDoms == nil {
						prefixDoms = make(map[string]bool, 2)
					}
					prefixPaths, prefixTruncated := extractSubagentSkillPathsCapped(line[prefixScanned:idx])
					if prefixTruncated {
						capExceeded = true
					}
					for _, cand := range prefixPaths {
						if dom, ok := resolveOne(cand); ok {
							prefixDoms[dom] = true
							if len(prefixDoms) > 1 {
								break
							}
						}
					}
					prefixScanned = idx
				}
				if len(prefixDoms) == 1 {
					for dom := range prefixDoms {
						dst[dom] = true
					}
				}
			}
			pos = idx + clauseLen
		}
	}
	return capExceeded
}

func splitSubagentCommandSegments(text string) []string {
	var segs []string
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\r', '\n', '`', ';', '|':
			if seg := strings.TrimSpace(text[start:i]); seg != "" {
				segs = append(segs, seg)
			}
			if text[i] == '|' && i+1 < len(text) && text[i+1] == '|' {
				i++
			}
			start = i + 1
		case '&':
			if i+1 < len(text) && text[i+1] == '&' {
				if seg := strings.TrimSpace(text[start:i]); seg != "" {
					segs = append(segs, seg)
				}
				i++
				start = i + 1
			}
		}
	}
	if seg := strings.TrimSpace(text[start:]); seg != "" {
		segs = append(segs, seg)
	}
	return segs
}

func isStewardkitBinaryToken(raw string) (bool, byte) {
	if raw == "" || strings.Contains(raw, "://") {
		return false, 0
	}
	var closeDelim byte
	switch raw[0] {
	case '"', '\'':
		if len(raw) == 1 || raw[len(raw)-1] != raw[0] {
			closeDelim = raw[0]
		}
	case '(':
		if len(raw) == 1 || raw[len(raw)-1] != ')' {
			closeDelim = ')'
		}
	}
	tok := strings.TrimLeft(raw, "`\"'([{<")
	tok = strings.TrimRight(tok, "`\"')]}>,:;!?")
	tok = strings.TrimRight(tok, ".")
	if tok == "" {
		return false, 0
	}
	lower := strings.ToLower(tok)
	switch {
	case lower == "stewardkit",
		lower == "stewardkit.exe",
		strings.HasSuffix(lower, "/stewardkit"),
		strings.HasSuffix(lower, `\stewardkit`),
		strings.HasSuffix(lower, "/stewardkit.exe"),
		strings.HasSuffix(lower, `\stewardkit.exe`):
		return true, closeDelim
	default:
		return false, 0
	}
}

func cleanStewardkitArgToken(raw string) string {
	s := strings.TrimLeft(raw, "`\"'([{<")
	for {
		prev := s
		s = strings.TrimRight(s, "`\"')]}>,:;!?")
		if s != "." && s != ".." {
			s = strings.TrimRight(s, ".")
		}
		if s == prev {
			break
		}
	}
	return s
}

func parseStewardkitBoolFlag(tok string) (string, bool, bool) {
	if !strings.HasPrefix(tok, "-") {
		return "", false, false
	}
	rawName, rawVal, hasEq := strings.Cut(tok, "=")
	lowerName := strings.ToLower(rawName)
	var name string
	switch lowerName {
	case "--help", "--version", "--dry-run", "--check", "--detect", "--write", "--prune-extra":
		name = lowerName
	default:
		if rawName != "-h" && rawName != "-v" {
			return "", false, false
		}
		name = rawName
	}
	if !hasEq {
		return name, true, true
	}
	b, err := strconv.ParseBool(strings.TrimSpace(rawVal))
	if err != nil {
		return name, false, true
	}
	return name, b, true
}

func isStewardkitValueFlag(tok string) bool {
	if !strings.HasPrefix(tok, "-") || strings.Contains(tok, "=") {
		return false
	}
	if stewardkitValueFlags[tok] {
		return true
	}
	if strings.HasPrefix(tok, "--") {
		lower := strings.ToLower(tok)
		return stewardkitValueFlags[lower] || lower == "--config"
	}
	return tok == "-c"
}

func tokenEndsWithDelim(raw string, delim byte) bool {
	if delim == 0 {
		return false
	}
	trimmed := strings.TrimRight(raw, ".,;:!?")
	return len(trimmed) > 0 && trimmed[len(trimmed)-1] == delim
}

func consumeSubagentQuotedSpan(fields []string, startIdx, limit int, firstToken string, quote, closeDelim byte) (int, bool) {
	if quote == 0 || quote == closeDelim {
		return startIdx, false
	}
	trimmedEnd := strings.TrimRight(firstToken, ".,;:!?")
	if len(trimmedEnd) > 1 && trimmedEnd[len(trimmedEnd)-1] == quote {
		return startIdx, false
	}
	idx := startIdx
	for idx+1 < limit {
		idx++
		cand := fields[idx]
		if tokenEndsWithDelim(cand, quote) {
			return idx, false
		}
		if tokenEndsWithDelim(cand, closeDelim) {
			return idx, true
		}
	}
	return idx, false
}

func consumeSubagentFlagValue(fields []string, idx, limit int, tok, subcmd string, closeDelim byte) (int, bool) {
	if strings.Contains(tok, "=") {
		raw := fields[idx]
		if tokenEndsWithDelim(raw, closeDelim) {
			return idx, true
		}
		if _, rawVal, hasEq := strings.Cut(raw, "="); hasEq && len(rawVal) > 0 && (rawVal[0] == '"' || rawVal[0] == '\'') {
			return consumeSubagentQuotedSpan(fields, idx, limit, rawVal, rawVal[0], closeDelim)
		}
		return idx, false
	}
	lower := strings.ToLower(tok)
	if multi := stewardkitMultiValueFlags[subcmd]; multi[lower] {
		for idx+1 < limit {
			nextClean := cleanStewardkitArgToken(fields[idx+1])
			if strings.HasPrefix(nextClean, "-") && nextClean != "-" {
				break
			}
			idx++
			if tokenEndsWithDelim(fields[idx], closeDelim) {
				return idx, true
			}
		}
		return idx, false
	}
	if isStewardkitValueFlag(tok) && idx+1 < limit {
		nextRaw := fields[idx+1]
		nextClean := cleanStewardkitArgToken(nextRaw)
		if !strings.HasPrefix(nextClean, "-") || nextClean == "-" || subcmd != "" {
			idx++
			if tokenEndsWithDelim(nextRaw, closeDelim) {
				return idx, true
			}
			if len(nextRaw) > 0 && (nextRaw[0] == '"' || nextRaw[0] == '\'') {
				return consumeSubagentQuotedSpan(fields, idx, limit, nextRaw, nextRaw[0], closeDelim)
			}
		}
	}
	return idx, false
}

func classifyMutatingStewardkitCmd(subcmd, subsub string, dryRun, checkFlag, detectFlag, writeFlag, pruneExtra bool) (string, bool) {
	switch subcmd {
	case "nits":
		switch subsub {
		case "add", "resolve":
			return "stewardkit nits " + subsub, true
		case "archive":
			if !dryRun {
				return "stewardkit nits archive", true
			}
		}
	case "findings":
		switch subsub {
		case "record", "drop", "complete", "archive":
			if !dryRun {
				return "stewardkit findings " + subsub, true
			}
		}
	case "check-tests":
		if (writeFlag || pruneExtra) && !dryRun {
			switch {
			case writeFlag && pruneExtra:
				return "stewardkit check-tests --write --prune-extra", true
			case writeFlag:
				return "stewardkit check-tests --write", true
			default:
				return "stewardkit check-tests --prune-extra", true
			}
		}
	case "sync":
		if !checkFlag && !dryRun {
			return "stewardkit sync", true
		}
	case "skills":
		switch subsub {
		case "sync-metadata", "promote":
			if !dryRun {
				return "stewardkit skills " + subsub, true
			}
		}
	case "init":
		if !dryRun && !detectFlag {
			return "stewardkit init", true
		}
	case "uninstall-repo":
		if !dryRun {
			return "stewardkit uninstall-repo", true
		}
	case "scaffold-ci":
		if !dryRun && !checkFlag {
			return "stewardkit scaffold-ci", true
		}
	}
	return "", false
}

func inspectSubagentStewardkitCmd(fields []string, startIdx int, closeDelim byte) (string, bool) {
	var (
		subcmd        string
		subsub        string
		helpOrVersion bool
		dryRun        bool
		checkFlag     bool
		detectFlag    bool
		writeFlag     bool
		pruneExtra    bool
	)

	limit := min(len(fields), startIdx+1+maxSubagentCommandTokens)
	for j := startIdx + 1; j < limit; j++ {
		raw := fields[j]
		if matched, _ := isStewardkitBinaryToken(raw); matched {
			break
		}
		hitClose := tokenEndsWithDelim(raw, closeDelim)

		tok := cleanStewardkitArgToken(raw)
		if tok == "" {
			if hitClose {
				break
			}
			continue
		}
		if tok == "--" {
			break
		}

		if name, b, ok := parseStewardkitBoolFlag(tok); ok {
			switch name {
			case "-h", "--help", "-v", "--version":
				helpOrVersion = b
			case "--dry-run":
				dryRun = b
			case "--check":
				checkFlag = b
			case "--detect":
				detectFlag = b
			case "--write":
				writeFlag = b
			case "--prune-extra":
				pruneExtra = b
			}
			if hitClose {
				break
			}
			continue
		}

		if strings.HasPrefix(tok, "-") {
			if !hitClose {
				var consumedClose bool
				j, consumedClose = consumeSubagentFlagValue(fields, j, limit, tok, subcmd, closeDelim)
				hitClose = hitClose || consumedClose
			}
			if hitClose {
				break
			}
			continue
		}

		lowerTok := strings.ToLower(tok)
		if subcmd == "" {
			subcmd = lowerTok
		} else if subsub == "" && (subcmd == "nits" || subcmd == "findings" || subcmd == "skills") {
			subsub = lowerTok
		}

		if hitClose {
			break
		}
	}

	if helpOrVersion || subcmd == "" {
		return "", false
	}

	return classifyMutatingStewardkitCmd(subcmd, subsub, dryRun, checkFlag, detectFlag, writeFlag, pruneExtra)
}

func findSubagentMutatingStewardkitCommands(texts []string) []string {
	if len(texts) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var matched []string
	remainingBytes := maxSubagentPromptScanBytes

	for _, rawText := range texts {
		if remainingBytes <= 0 || len(matched) >= maxSubagentMatchedMutatingCommands {
			break
		}
		text := rawText
		if len(text) > remainingBytes {
			text = text[:remainingBytes]
		}
		remainingBytes -= len(text)
		if indexFoldASCII(text, "stewardkit") < 0 {
			continue
		}

		for _, seg := range splitSubagentCommandSegments(text) {
			if len(matched) >= maxSubagentMatchedMutatingCommands {
				break
			}
			if indexFoldASCII(seg, "stewardkit") < 0 {
				continue
			}
			fields := strings.Fields(seg)
			for i, field := range fields {
				if len(matched) >= maxSubagentMatchedMutatingCommands {
					break
				}
				isBin, closeDelim := isStewardkitBinaryToken(field)
				if !isBin {
					continue
				}
				if label, isMut := inspectSubagentStewardkitCmd(fields, i, closeDelim); isMut && !seen[label] {
					seen[label] = true
					matched = append(matched, label)
				}
			}
		}
	}

	slices.Sort(matched)
	return matched
}

func isRegularNonSymlinkAbsSkill(rawAbs, resolvedRoot, platform string, rootHandle *os.Root) bool {
	f, _, _, ok := openRegularNonSymlinkAbsSkill(rootHandle, rawAbs, resolvedRoot, platform)
	if !ok {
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
		"unbound %s missing %s: ALL delegated subagents — including built-in read-only research/Explore/Plan subagents (bind researcher, architect, or the matching subsystem stack skill) — must bind a matched specialist SKILL.md and require 'Loaded skill: <name> (<path>)'. %s",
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
	hasCitationReq = indexFoldASCII(prompt, "loaded skill:") >= 0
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

func isDeleteFileTool(toolLower string) bool {
	switch toolLower {
	case "delete_file", "remove_file", "rm_file":
		return true
	default:
		return false
	}
}

// buildWinTargetCandidate constructs a normalized Windows target candidate path
// for relative, drive-relative (`C:rel`), root-relative (`\repo\rel`), and
// anchored Windows paths. When handled is true, the caller must stop and use
// the returned (inside, unresolvable) decision directly.
func buildWinTargetCandidate(resolvedRoot, base, expanded string) (candidate string, inside, unresolvable, handled bool) {
	if base == "" {
		base = resolvedRoot
	}
	switch {
	case !fsutil.IsAnchoredPath(expanded):
		return fsutil.JoinPreservingRaw(base, expanded), false, false, false
	case len(expanded) >= 2 && isASCIIAlphaByte(expanded[0]) && expanded[1] == ':' &&
		(len(expanded) == 2 || (expanded[2] != '/' && expanded[2] != '\\')):
		// Windows drive-relative path (e.g. `C:docs\intent.md`).
		candVol := expanded[:2]
		baseVol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(base, `\`, "/")))
		rootVol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(resolvedRoot, `\`, "/")))
		if strings.EqualFold(candVol, baseVol) {
			return fsutil.JoinPreservingRaw(base, expanded[2:]), false, false, false
		}
		if runtime.GOOS == "windows" {
			absCand, absErr := filepath.Abs(expanded)
			if absErr != nil {
				return "", true, true, true
			}
			return absCand, false, false, false
		}
		if strings.EqualFold(candVol, rootVol) {
			return "", true, true, true
		}
		return "", false, false, true
	case (strings.HasPrefix(expanded, "/") || strings.HasPrefix(expanded, `\`)) &&
		!strings.HasPrefix(expanded, `\\`) && !strings.HasPrefix(expanded, "//"):
		// Windows root-relative path (e.g. `\repo\docs\intent.md`).
		vol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(base, `\`, "/")))
		if vol == "" {
			vol, _ = splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(resolvedRoot, `\`, "/")))
		}
		return vol + expanded, false, false, false
	default:
		return expanded, false, false, false
	}
}

// canEvalHostSymlinksForPlatform reports whether platform matches the host OS
// family, allowing host filepath.EvalSymlinks lookups (e.g. macOS /var ->
// /private/var or Windows 8.3 short paths) while keeping cross-OS simulated
// platform checks purely lexical.
func canEvalHostSymlinksForPlatform(platform string) bool {
	return isWinPlatform(platform) == (runtime.GOOS == "windows")
}

// lexicalRelWithinResolvedRoot returns the lexical repository-relative POSIX path
// for absCand when absCand resides under resolvedRoot (handling OS-level root
// aliases such as macOS /var -> /private/var and Windows 8.3 short-path
// ancestors without following symlinks inside the repository).
func lexicalRelWithinResolvedRoot(resolvedRoot, absCand, platform string) (string, bool) {
	if resolvedRoot == "" || absCand == "" {
		return "", false
	}
	if rel, inside := containmentRelativePath(resolvedRoot, absCand, platform); inside {
		return rel, true
	}
	if !canEvalHostSymlinksForPlatform(platform) || !filepath.IsAbs(absCand) {
		return "", false
	}
	cleanRoot := filepath.Clean(resolvedRoot)
	cur := filepath.Clean(absCand)
	var tail []string
	for depth := 0; depth < 64; depth++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolvedCur, err := filepath.EvalSymlinks(cur); err == nil {
			if rel, inside := containmentRelativePath(cleanRoot, filepath.Clean(resolvedCur), platform); inside && rel == "" {
				slices.Reverse(tail)
				return strings.Join(tail, "/"), true
			}
		}
	}
	return "", false
}

func lexicalPreToolUseRelPath(resolvedRoot, baseDir, rawTarget, tildeHome, platform string) (string, bool) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || resolvedRoot == "" || strings.ContainsRune(trimmed, 0) {
		return "", false
	}
	expanded, err := expandGuardUserPath(trimmed, tildeHome)
	if err != nil || strings.ContainsRune(expanded, 0) {
		return "", false
	}
	base := baseDir
	if base == "" {
		base = resolvedRoot
	}
	if isWinPlatform(platform) {
		candidate, _, _, handled := buildWinTargetCandidate(resolvedRoot, base, expanded)
		if handled {
			return "", false
		}
		return lexicalRelWithinResolvedRoot(resolvedRoot, candidate, platform)
	}
	var candidate string
	if !filepath.IsAbs(expanded) {
		candidate = fsutil.JoinPreservingRawSegments(base, fsutil.SplitRawSegmentsOS(expanded))
	} else {
		candidate = expanded
	}
	return lexicalRelWithinResolvedRoot(resolvedRoot, candidate, platform)
}

// filterMissingOrUnsafeInRoot inspects each candidate inside resolvedRoot via
// os.Root + fsutil.InspectRelPathInOpenRoot and returns every candidate that
// does not exist as a real non-symlink entry, failing closed on root-open
// failures, symlink/junction ancestors or leaves, non-directory ancestors
// (ENOTDIR), and permission/containment errors.
func filterMissingOrUnsafeInRoot(resolvedRoot string, candidates []subagentPathCandidate) []string {
	if len(candidates) == 0 {
		return nil
	}
	rootHandle, err := fsutil.OpenVerifiedDirRoot(resolvedRoot)
	if err != nil {
		hits := make([]string, len(candidates))
		for i, cand := range candidates {
			hits[i] = cand.display
		}
		slices.Sort(hits)
		return hits
	}
	defer rootHandle.Close()

	var hits []string
	for _, cand := range candidates {
		res, inspectErr := fsutil.InspectRelPathInOpenRoot(rootHandle, cand.rel)
		if inspectErr != nil {
			hits = append(hits, cand.display)
			continue
		}
		if res.Exists {
			_ = res.Close()
		}
		if !res.Exists || res.IsSymlinkOrJunction || (cand.isDir && !res.IsDir) {
			hits = append(hits, cand.display)
		}
	}
	slices.Sort(hits)
	return hits
}

func matchBlockedNewFiles(resolvedRoot string, insideRepoPaths, patterns []string) []string {
	if resolvedRoot == "" || len(insideRepoPaths) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(patterns)
	seen := make(map[string]bool)
	var matched []subagentPathCandidate
	for _, rel := range insideRepoPaths {
		trimmed := strings.TrimSuffix(strings.TrimSpace(rel), "/")
		if trimmed == "" || trimmed == "." || seen[trimmed] {
			continue
		}
		if !matcher.Match(trimmed) {
			continue
		}
		seen[trimmed] = true
		matched = append(matched, subagentPathCandidate{
			rel:     trimmed,
			display: trimmed,
		})
	}
	return filterMissingOrUnsafeInRoot(resolvedRoot, matched)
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
	if multiRuleActionPhrase == "" {
		multiRuleActionPhrase = "grant"
	}
	return denyGuardDecision(
		cfg.Mode,
		event,
		required[0].rule,
		fmt.Sprintf(
			"multiple guards triggered (%s): %s; %s a single-use '--action all' exception via 'stewardkit hooks allow-once --action all --reason \"...\"'",
			strings.Join(ruleNames, ", "),
			required[0].reason,
			multiRuleActionPhrase,
		),
	), nil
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
	if strings.Contains(s, "://") || (len(s) >= 7 && (s[0] == 'm' || s[0] == 'M') && strings.EqualFold(s[:7], "mailto:")) {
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
	if strings.ContainsAny(s, ":#") {
		s = subagentLineSuffixRE.ReplaceAllString(s, "")
	}
	return strings.TrimSpace(s)
}

func resolveAbsToRepoRelCached(
	normCand string,
	isDir bool,
	resolvedRoot, platform string,
	absLookups *int,
	dirCache map[string]string,
) (string, bool) {
	if !canEvalHostSymlinksForPlatform(platform) || !filepath.IsAbs(normCand) {
		return "", false
	}
	cleanCand := filepath.Clean(normCand)
	dirKey := cleanCand
	baseName := ""
	if !isDir {
		dirKey = filepath.Dir(cleanCand)
		baseName = filepath.Base(cleanCand)
	}

	resolvedDir, cached := "", false
	if dirCache != nil {
		resolvedDir, cached = dirCache[dirKey]
	}
	if !cached {
		if *absLookups >= maxSubagentAbsCanonicalizeLookups {
			return "", false
		}
		*absLookups++
		if lexRel, lexOK := lexicalRelWithinResolvedRoot(resolvedRoot, dirKey, platform); lexOK {
			if lexRel == "" {
				resolvedDir = resolvedRoot
			} else {
				resolvedDir = filepath.Join(resolvedRoot, filepath.FromSlash(lexRel))
			}
		} else {
			resolvedDir = canonicalizeStoreDirForMatch(dirKey)
		}
		if dirCache != nil {
			dirCache[dirKey] = resolvedDir
		}
	}

	rebased := resolvedDir
	if !isDir {
		rebased = filepath.Join(resolvedDir, baseName)
	}
	return containmentRelativePath(resolvedRoot, rebased, platform)
}

func normalizeSubagentCandidatePath(
	raw, resolvedRoot, effectiveCwd string,
	opts GuardOptions,
	absLookups *int,
	dirCache map[string]string,
) (rel string, isDir bool, ok bool) {
	cand := cleanPromptPathToken(raw)
	if cand == "" || strings.HasPrefix(cand, "-") || strings.ContainsAny(cand, "*?\x00") {
		return "", false, false
	}
	winPlat := isWinPlatform(opts.Platform)
	isDir = strings.HasSuffix(cand, "/") || (winPlat && strings.HasSuffix(cand, `\`))
	if strings.HasPrefix(cand, "~/") || strings.HasPrefix(cand, `~\`) {
		expanded, err := expandGuardUserPath(cand, resolveFirstTildeHome(opts))
		if err != nil || strings.ContainsRune(expanded, 0) {
			return "", false, false
		}
		cand = expanded
	}

	isAbs := filepath.IsAbs(cand) || strings.HasPrefix(cand, "/") || (winPlat && fsutil.IsAnchoredPath(cand))
	if isAbs {
		normCand := cand
		if winPlat {
			built, _, _, handled := buildWinTargetCandidate(resolvedRoot, effectiveCwd, cand)
			if handled {
				return "", false, false
			}
			normCand = built
		}
		relPath, inside := containmentRelativePath(resolvedRoot, normCand, opts.Platform)
		if !inside {
			relPath, inside = resolveAbsToRepoRelCached(normCand, isDir, resolvedRoot, opts.Platform, absLookups, dirCache)
		}
		if !inside || relPath == "" {
			return "", false, false
		}
		rel = strings.TrimSuffix(relPath, "/")
	} else {
		hasSep := strings.ContainsRune(cand, '/') || (winPlat && strings.ContainsRune(cand, '\\'))
		if !hasSep {
			if strings.IndexByte(cand, '.') < 0 {
				return "", false, false
			}
			ext := strings.ToLower(path.Ext(cand))
			if !subagentKnownSourceExts[ext] {
				return "", false, false
			}
		}
		slashed := cand
		if winPlat {
			slashed = strings.ReplaceAll(slashed, `\`, "/")
		}
		for strings.HasPrefix(slashed, "./") {
			slashed = slashed[2:]
		}
		clean := path.Clean(slashed)
		if clean == ".." || strings.HasPrefix(clean, "../") {
			if effectiveCwd == "" {
				return "", false, false
			}
			var lexRel string
			var lexOK bool
			if !canEvalHostSymlinksForPlatform(opts.Platform) {
				lexRel, lexOK = lexicalPreToolUseRelPath(resolvedRoot, effectiveCwd, cand, resolveFirstTildeHome(opts), opts.Platform)
			} else {
				var joined string
				if winPlat {
					if built, _, _, handled := buildWinTargetCandidate(resolvedRoot, effectiveCwd, cand); !handled {
						joined = built
					}
				} else {
					joined = fsutil.JoinPreservingRawSegments(effectiveCwd, fsutil.SplitRawSegmentsOS(cand))
				}
				if joined != "" {
					lexRel, lexOK = containmentRelativePath(resolvedRoot, joined, opts.Platform)
				}
				if !lexOK && joined != "" {
					lexRel, lexOK = resolveAbsToRepoRelCached(joined, isDir, resolvedRoot, opts.Platform, absLookups, dirCache)
				}
			}
			if !lexOK || lexRel == "" {
				return "", false, false
			}
			rel = strings.TrimSuffix(lexRel, "/")
		} else {
			if clean == "" || clean == "." || strings.HasPrefix(clean, "/") {
				return "", false, false
			}
			rel = strings.TrimSuffix(clean, "/")
		}
	}
	if rel == "" || rel == "." {
		return "", false, false
	}
	if strings.EqualFold(path.Base(rel), "SKILL.md") {
		return "", false, false
	}
	return rel, isDir, true
}

func matchSubagentBlockedNewPaths(prompts []string, resolvedRoot, effectiveCwd string, patterns []string, opts GuardOptions) []string {
	if resolvedRoot == "" || len(prompts) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(patterns)
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	seenRaw := make(map[string]bool)
	seenNorm := make(map[string]bool)
	seenMatched := make(map[string]bool)
	dirCache := make(map[string]string, 16)
	var hits []string
	absLookups := 0
	inspections := 0
	inspectionCapExceeded := false
	scanByteCapExceeded := false

	var (
		rootHandle     *os.Root
		rootOpened     bool
		rootOpenFailed bool
	)
	defer func() {
		if rootHandle != nil {
			_ = rootHandle.Close()
		}
	}()

	stopped := func() bool {
		return len(hits) >= maxSubagentBlockedNewCandidates || inspectionCapExceeded || rootOpenFailed
	}

	consider := func(raw string) bool {
		if stopped() {
			return false
		}
		if raw == "" || !strings.ContainsAny(raw, `/\.:`) {
			return true
		}
		if seenRaw[raw] {
			return true
		}
		if len(seenRaw) < maxSubagentSeenTokens {
			seenRaw[raw] = true
		}
		rel, isDir, ok := normalizeSubagentCandidatePath(raw, resolvedRoot, effectiveCwd, opts, &absLookups, dirCache)
		if !ok {
			return true
		}
		display := rel
		probe := rel
		if isDir {
			display = rel + "/"
			probe = rel + "/" + subagentBlockedNewDirProbeFile
		}
		normKey := display
		if caseInsensitive {
			normKey = strings.ToLower(display)
		}
		if seenNorm[normKey] || seenMatched[normKey] {
			return true
		}
		if len(seenNorm) < maxSubagentSeenTokens {
			seenNorm[normKey] = true
		}
		if !matcher.Match(probe) {
			return true
		}
		if inspections >= maxSubagentBlockedNewInspections {
			inspectionCapExceeded = true
			return false
		}
		seenMatched[normKey] = true
		inspections++

		if !rootOpened {
			rootOpened = true
			rh, err := fsutil.OpenVerifiedDirRoot(resolvedRoot)
			if err != nil {
				rootOpenFailed = true
			} else {
				rootHandle = rh
			}
		}
		if rootOpenFailed {
			hits = append(hits, display)
			return false
		}

		res, inspectErr := fsutil.InspectRelPathInOpenRoot(rootHandle, rel)
		if inspectErr != nil {
			hits = append(hits, display)
			return !stopped()
		}
		if res.Exists {
			_ = res.Close()
		}
		if !res.Exists || res.IsSymlinkOrJunction || (isDir && !res.IsDir) {
			hits = append(hits, display)
		}
		return !stopped()
	}

	remainingBytes := maxSubagentPromptScanBytes
	delimSpecs := [...]struct {
		delim byte
		re    *regexp.Regexp
	}{
		{'`', subagentBacktickTokenRE},
		{'"', subagentDoubleQuoteTokenRE},
		{'\'', subagentSingleQuoteTokenRE},
		{'(', subagentParenTokenRE},
	}
	for _, prompt := range prompts {
		if stopped() {
			break
		}
		if remainingBytes <= 0 {
			if prompt != "" {
				scanByteCapExceeded = true
			}
			break
		}
		text := prompt
		if len(text) > remainingBytes {
			text = text[:remainingBytes]
			scanByteCapExceeded = true
		}
		remainingBytes -= len(text)

		for _, ds := range delimSpecs {
			for off := 0; off < len(text) && !stopped(); {
				rel := strings.IndexByte(text[off:], ds.delim)
				if rel < 0 {
					break
				}
				off += rel
				loc := ds.re.FindStringSubmatchIndex(text[off:])
				if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
					break
				}
				tokLen := loc[3] - loc[2]
				if tokLen <= maxSubagentDelimTokenBytes {
					if !consider(text[off+loc[2] : off+loc[3]]) {
						break
					}
				}
				advance := loc[1]
				if ds.delim != '(' {
					// Symmetric delimiters (`, ", '): keep the closing delimiter eligible to
					// open the next token so prose containing path chars between tokens
					// (e.g., "`a` foo.bar `path`") cannot swallow the next token's opener.
					advance = loc[1] - 1
				}
				if advance <= 0 {
					advance = 1
				}
				off += advance
			}
			if stopped() {
				break
			}
		}
		if stopped() {
			break
		}
		for field := range strings.FieldsSeq(text) {
			if !strings.ContainsAny(field, `/\.:`) {
				continue
			}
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

	if inspectionCapExceeded {
		hits = append(hits, "<blocked_new_globs inspection budget exceeded>")
	}
	if scanByteCapExceeded && len(hits) == 0 {
		hits = append(hits, "<blocked_new_globs scan byte budget exceeded>")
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
	taskTexts := extractSubagentTaskStrings(input.ToolInput)

	enforced, repoDomains := isSubagentBindingEnforced(resolvedRoot, cfg, nonGitGlobal)
	blockedNewActive := cfg.Mode == config.ModeProject && !nonGitGlobal && resolvedRoot != "" && len(cfg.Bar.BlockedNewGlobs) > 0

	if enforced || blockedNewActive {
		totalScanBytes := 0
		for _, p := range prompts {
			totalScanBytes += len(p)
		}
		for _, t := range taskTexts {
			totalScanBytes += len(t)
		}
		if totalScanBytes > maxSubagentPromptScanBytes {
			rule := "subagent_domain_mismatch"
			action := sweepreceipt.AllowActionAll
			if !enforced {
				rule = "blocked_new_globs"
				action = sweepreceipt.AllowActionProtectedFile
			}
			required := []requiredAllowOnce{{
				action: action,
				rule:   rule,
				reason: fmt.Sprintf(
					"subagent spawn blocked: combined prompt and task payload (%d bytes) exceeds the %d-byte (1 MiB) subagent scan limit; shorten the subagent prompt/tasks or grant a single-use '--action %s' exception via 'stewardkit hooks allow-once --action %s --reason \"...\"'",
					totalScanBytes,
					maxSubagentPromptScanBytes,
					action,
					action,
				),
			}}
			return resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
		}
	}

	var (
		required        []requiredAllowOnce
		advisoryContext string
	)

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
		} else {
			bound := resolveSubagentBoundInfo(prompts, taskTexts, resolvedRoot, cfg, opts)
			if len(bound.loadedDomains) >= 2 {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: fmt.Sprintf(
						"subagent domain bundling blocked: prompt binds multiple specialist domains (%s) on 'Loaded skill:' lines; bind exactly one specialist domain per subagent spawn and delegate other domains separately",
						strings.Join(prescreens.RedactStringSlice(bound.loadedDomains), ", "),
					),
				})
			} else if bound.skillCapExceeded {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: fmt.Sprintf(
						"subagent specialist domain check limit exceeded: 'Loaded skill:' lines referenced more than %d unique SKILL.md paths; bind exactly one specialist domain per subagent spawn",
						maxSubagentSkillPathChecks,
					),
				})
			} else {
				if bound.boundDomain == "git-workflow" {
					scanTexts := append(slices.Clone(prompts), taskTexts...)
					if mutatingCmds := findSubagentMutatingStewardkitCommands(scanTexts); len(mutatingCmds) > 0 {
						required = append(required, requiredAllowOnce{
							action: sweepreceipt.AllowActionAll,
							rule:   "subagent_domain_mismatch",
							reason: fmt.Sprintf(
								"subagent domain mismatch blocked: specialist domain %q cannot run content-mutating stewardkit command(s) (%s); delegate repository content, doc, or ledger mutations to the matched domain specialist (e.g. documentation or backend) before delegating git/PR lifecycle work to git-workflow",
								prescreens.RedactSecretsInText(bound.boundDomain),
								strings.Join(prescreens.RedactStringSlice(mutatingCmds), ", "),
							),
						})
					}
				}
				if floorAllow, floorAdvisory := evaluateSubagentModelFloor(input, bound, cfg); floorAllow != nil {
					required = append(required, *floorAllow)
				} else if floorAdvisory != "" {
					advisoryContext = floorAdvisory
				}
			}
		}
	}

	if blockedNewActive {
		scanTexts := append(slices.Clone(prompts), taskTexts...)
		if blockedHits := matchSubagentBlockedNewPaths(scanTexts, resolvedRoot, effectiveCwd, cfg.Bar.BlockedNewGlobs, opts); len(blockedHits) > 0 {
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

	if len(required) == 0 && advisoryContext != "" {
		return allowGuardDecision(cfg.Mode, event, "", advisoryContext, false), nil
	}
	return resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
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
