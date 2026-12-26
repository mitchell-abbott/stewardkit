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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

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
	maxSubagentSwarmWorkers        = 64

	maxSubagentPromptScanBytes           = 1 << 20 // 1 MiB
	maxSubagentDelimTokenBytes           = 512
	maxSubagentSeenTokens                = 4096
	maxSubagentBlockedNewCandidates      = 64
	maxSubagentBlockedNewInspections     = 512
	maxSubagentAbsCanonicalizeLookups    = 256
	maxSubagentSkillFrontmatterReadBytes = 32 << 10 // 32 KiB
	maxSubagentCommandTokens             = 32
	maxSubagentMatchedMutatingCommands   = 16
	subagentDirProbeFile                 = "__stewardkit_probe__"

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

	modelCapableSpawnTools = map[string]bool{
		"invoke_subagent": true,
		"swarm":           true,
		"agent":           true,
		"task":            true,
		"spawn_agent":     true,
	}

	subagentSkillPathRE        = regexp.MustCompile("(?i)(?:^|[\\s\"'(\\[`:=,;])((?:[^\\s\"'()\\[\\]`<>=,;]*[/\\\\])?SKILL\\.md)\\b")
	subagentSkillPathAfterRE   = regexp.MustCompile("(?i)[\\s\"'(\\[`:=,;]((?:[^\\s\"'()\\[\\]`<>=,;]*[/\\\\])?SKILL\\.md)\\b")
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
	// canonicalCodeSourceExts is seeded in init() strictly from the 27 canonical
	// programming language registries (testparsers.AllLanguageAdapters and
	// perfspecs.LanguagePerfSpecList) for WriteAuthorityDocsOnly enforcement.
	canonicalCodeSourceExts map[string]bool

	subagentBareManifestNames = map[string]bool{
		"go.mod":     true,
		"go.sum":     true,
		"makefile":   true,
		"dockerfile": true,
	}

	subagentSupplementConfigExts = []string{
		".json", ".yaml", ".yml", ".toml", ".xml", ".md", ".markdown",
		".proto", ".graphql", ".gql", ".prisma", ".nix", ".txt",
		".env", ".pem", ".key", ".conf", ".cfg", ".ini", ".lock",
	}

	subagentPromptKeys      = []string{"prompt", "Prompt", "task", "Task", "message", "Message", "brief", "Brief"}
	subagentRuntimeTypeKeys = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "SubagentName", "subagent_name"}
	subagentLabelKeys       = []string{"Role", "role", "name", "Name", "AgentName", "agent_name"}
	subagentTypeKeys        = []string{"subagent_type", "SubagentType", "type_name", "TypeName", "Role", "role", "name", "Name", "SubagentName", "subagent_name", "AgentName", "agent_name"}
	subagentModelKeys       = []string{"model", "Model", "model_id", "modelId"}
	swarmActionKeys         = []string{"action", "Action"}

	stewardkitValueFlags = map[string]bool{
		"-C":                               true,
		"--action":                         true,
		"--agent-id":                       true,
		"--antigravity-file":               true,
		"--arch-spec":                      true,
		"--architect-handoff":              true,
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
		"--fallback-reason":                true,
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
		"--round":                          true,
		"--scope":                          true,
		"--settings":                       true,
		"--severity-tally":                 true,
		"--sibling-scope-note":             true,
		"--siblings-checked":               true,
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
		"spec save":            true,
		"spec clear":           true,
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
	codeExts := make(map[string]bool, 64)
	addExtTo := func(dst map[string]bool, raw string) {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			return
		}
		if !strings.HasPrefix(lower, ".") {
			lower = "." + lower
		}
		dst[lower] = true
	}
	for _, adapter := range testparsers.AllLanguageAdapters {
		for _, ext := range adapter.TestExtensions {
			addExtTo(exts, ext)
			addExtTo(codeExts, ext)
		}
	}
	for _, spec := range perfspecs.LanguagePerfSpecList {
		for _, ext := range spec.Extensions {
			addExtTo(exts, ext)
			addExtTo(codeExts, ext)
		}
	}
	for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
		for _, ext := range spec.Extensions {
			addExtTo(exts, ext)
		}
		for _, ext := range spec.GlobExtensions {
			addExtTo(exts, ext)
		}
	}
	for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
		for _, ext := range cap.AllExtensions() {
			addExtTo(exts, ext)
		}
	}
	for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
		for _, ext := range cap.AllExtensions() {
			addExtTo(exts, ext)
		}
	}
	for _, ext := range subagentSupplementConfigExts {
		addExtTo(exts, ext)
	}
	subagentKnownSourceExts = exts
	canonicalCodeSourceExts = codeExts
	stewardkitSubcmdClassifiers["spec"] = classifyStewardkitSpec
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

type subagentDelimSkillSpan struct {
	start int
	text  string
}

type subagentPass4SkillOcc struct {
	enclosing []string // distinct delimited cand texts with d.start < p.start && p.end == d.end
}

type subagentSkillPathSpans struct {
	fromDelim []string                           // deduplicated passes 0..3
	pass4     []string                           // deduplicated pass 4
	pass4Occs map[string][]subagentPass4SkillOcc // all pass-4 occurrences per cand
}

func extractSubagentSkillPathSpansCapped(prompt string) (subagentSkillPathSpans, bool) {
	var res subagentSkillPathSpans
	if prompt == "" {
		return res, false
	}
	scanEnd := lastSkillMDSuffixEnd(prompt)
	if scanEnd < 0 {
		return res, false
	}
	scanPrompt := prompt[:scanEnd]
	maxOccs := maxSubagentSkillPathChecks * 4
	seenDelim := make(map[string]bool)
	seenPass4 := make(map[string]bool)
	var delimByEnd map[int][]subagentDelimSkillSpan
	delimOccs := 0
	pass4OccCount := 0
	scanRE := func(firstRE, nextRE *regexp.Regexp, passIdx int) bool {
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
			dStart := off + loc[2]
			dEnd := off + loc[3]
			rawCand := scanPrompt[dStart:dEnd]
			leadTrim := len(rawCand) - len(strings.TrimLeftFunc(rawCand, unicode.IsSpace))
			trailTrim := len(rawCand) - len(strings.TrimRightFunc(rawCand, unicode.IsSpace))
			tStart := dStart + leadTrim
			tEnd := dEnd - trailTrim
			cand := scanPrompt[tStart:tEnd]
			if passIdx < 4 {
				if cand != "" {
					if delimOccs >= maxOccs {
						return true
					}
					delimOccs++
					if delimByEnd == nil {
						delimByEnd = make(map[int][]subagentDelimSkillSpan)
					}
					delimByEnd[tEnd] = append(delimByEnd[tEnd], subagentDelimSkillSpan{start: tStart, text: cand})
					if !seenDelim[cand] {
						if len(res.fromDelim) >= maxSubagentSkillPathChecks {
							return true
						}
						seenDelim[cand] = true
						res.fromDelim = append(res.fromDelim, cand)
					}
				}
			} else if cand != "" {
				if pass4OccCount >= maxOccs {
					return true
				}
				pass4OccCount++
				var enclosing []string
				if delimByEnd != nil {
					for _, d := range delimByEnd[tEnd] {
						if d.start < tStart && !slices.Contains(enclosing, d.text) {
							enclosing = append(enclosing, d.text)
						}
					}
				}
				if res.pass4Occs == nil {
					res.pass4Occs = make(map[string][]subagentPass4SkillOcc)
				}
				res.pass4Occs[cand] = append(res.pass4Occs[cand], subagentPass4SkillOcc{enclosing: enclosing})
				if !seenPass4[cand] {
					if len(res.pass4) >= maxSubagentSkillPathChecks {
						return true
					}
					seenPass4[cand] = true
					res.pass4 = append(res.pass4, cand)
				}
			}
			advance := loc[1]
			if advance <= 0 {
				advance = 1
			}
			off += advance
		}
		return false
	}
	for passIdx, pair := range [5][2]*regexp.Regexp{
		{subagentBacktickSkillRE, subagentBacktickSkillRE},
		{subagentDoubleQuoteSkillRE, subagentDoubleQuoteSkillRE},
		{subagentSingleQuoteSkillRE, subagentSingleQuoteSkillRE},
		{subagentParenSkillRE, subagentParenSkillRE},
		{subagentSkillPathRE, subagentSkillPathAfterRE},
	} {
		if scanRE(pair[0], pair[1], passIdx) {
			return res, true
		}
	}
	return res, false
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

func isUnsafeSpecialistFileErr(err error) bool {
	return errors.Is(err, fsutil.ErrSymlinkOrJunction) ||
		errors.Is(err, fsutil.ErrSymlinkLoop) ||
		errors.Is(err, fsutil.ErrNotRegularFile)
}

func openRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) (*os.File, string, error) {
	if rootHandle == nil {
		return nil, "", fsutil.ErrInvalidPath
	}
	cleanRel, ok := normalizeSafeRelSkillPath(rawRel)
	if !ok {
		return nil, "", fsutil.ErrInvalidPath
	}
	f, _, err := fsutil.OpenRegularInOpenRoot(rootHandle, cleanRel)
	if err != nil {
		return nil, "", err
	}
	return f, cleanRel, nil
}

func openRegularNonSymlinkAbsSkill(
	rootHandle *os.Root,
	rawAbs, resolvedRoot, platform string,
) (f *os.File, repoRel, parentBase string, err error) {
	if rawAbs == "" || strings.IndexByte(rawAbs, 0) >= 0 || hasRawDotDotSegment(rawAbs) || !filepath.IsAbs(rawAbs) {
		return nil, "", "", fsutil.ErrInvalidPath
	}
	// Check lexical containment within resolvedRoot BEFORE ValidateDirPathNoSymlinkLeaf
	// so in-repo absolute paths traversing an intermediate symlink are opened strictly
	// through rootHandle (which rejects all internal and external symlinks) and fail closed.
	if resolvedRoot != "" {
		if lexRel, inside := lexicalRelWithinResolvedRoot(resolvedRoot, rawAbs, platform); inside {
			if rootHandle == nil {
				return nil, "", "", fsutil.ErrInvalidPath
			}
			rf, cleanRel, openErr := openRegularNonSymlinkRelSkill(rootHandle, lexRel)
			if openErr != nil {
				return nil, "", "", openErr
			}
			return rf, cleanRel, relSkillParentBase(cleanRel), nil
		}
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(rawAbs); err != nil {
		return nil, "", "", err
	}
	parentDir := fsutil.RawParentDirOS(rawAbs)
	baseName := filepath.Base(rawAbs)
	if parentDir == "" || baseName == "" || baseName == "." || baseName == ".." {
		return nil, "", "", fsutil.ErrInvalidPath
	}
	validatedParent, err := fsutil.ValidateDirPathNoSymlinkLeaf(parentDir)
	if err != nil {
		return nil, "", "", err
	}
	if resolvedRoot != "" {
		joined := fsutil.JoinPreservingRaw(validatedParent, baseName)
		if rel, inside := containmentRelativePath(resolvedRoot, joined, platform); inside {
			if rootHandle == nil {
				return nil, "", "", fsutil.ErrInvalidPath
			}
			rf, cleanRel, openErr := openRegularNonSymlinkRelSkill(rootHandle, rel)
			if openErr != nil {
				return nil, "", "", openErr
			}
			return rf, cleanRel, relSkillParentBase(cleanRel), nil
		}
	}
	parentRoot, err := fsutil.OpenVerifiedDirRoot(validatedParent)
	if err != nil {
		return nil, "", "", err
	}
	defer parentRoot.Close()

	rf, _, err := fsutil.OpenRegularInOpenRoot(parentRoot, baseName)
	if err != nil {
		return nil, "", "", err
	}
	return rf, "", filepath.Base(validatedParent), nil
}

func openRegularNonSymlinkSkill(
	rootHandle *os.Root,
	raw, resolvedRoot string,
	opts GuardOptions,
) (f *os.File, repoRel, parentBase string, err error) {
	expanded, expOK := expandSkillTildePath(raw, opts.HomeDir)
	if !expOK {
		return nil, "", "", fsutil.ErrInvalidPath
	}
	if filepath.IsAbs(expanded) {
		return openRegularNonSymlinkAbsSkill(rootHandle, expanded, resolvedRoot, opts.Platform)
	}
	rf, cleanRel, openErr := openRegularNonSymlinkRelSkill(rootHandle, expanded)
	if openErr != nil {
		return nil, "", "", openErr
	}
	return rf, cleanRel, relSkillParentBase(cleanRel), nil
}

func isRegularNonSymlinkRelSkill(rootHandle *os.Root, rawRel string) bool {
	f, _, err := openRegularNonSymlinkRelSkill(rootHandle, rawRel)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func readSkillPrefixBounded(f *os.File, maxBytes int64) ([]byte, bool, error) {
	// Read maxBytes+1 to satisfy the bounded-read security invariant contract and detect oversize files.
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

func readRegularNonSymlinkSkill(
	rootHandle *os.Root,
	raw, resolvedRoot string,
	opts GuardOptions,
	maxBytes int64,
) (data []byte, repoRel, parentBase string, oversize bool, err error) {
	f, repoRel, parentBase, openErr := openRegularNonSymlinkSkill(rootHandle, raw, resolvedRoot, opts)
	if openErr != nil {
		return nil, "", "", false, openErr
	}
	defer f.Close()
	b, over, readErr := readSkillPrefixBounded(f, maxBytes)
	if readErr != nil {
		return nil, "", "", false, readErr
	}
	return b, repoRel, parentBase, over, nil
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
	domain          string
	loadedSkill     string
	tier            string
	effort          string
	reservedSteward bool
	invalidReason   string
	unsafeReason    string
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

func isReservedStewardSkill(parentBase string, fm map[string]string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(parentBase)), "steward-") {
		return true
	}
	if fm != nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(fm["name"])), "steward-") {
			return true
		}
	}
	return false
}

func isCacheTailoredSkillPath(raw, resolvedRoot string, cfg *config.Config, opts GuardOptions) bool {
	expanded, ok := expandSkillTildePath(raw, opts.HomeDir)
	if !ok || !filepath.IsAbs(expanded) {
		return false
	}
	rawSlashed := strings.ToLower(filepath.ToSlash(filepath.Clean(expanded)))
	if strings.Contains(rawSlashed, "/stewardkit/tailored/") {
		return true
	}
	if canEvalHostSymlinksForPlatform(opts.Platform) {
		slashed := strings.ToLower(filepath.ToSlash(canonicalizeStoreDirForMatch(expanded)))
		if strings.Contains(slashed, "/stewardkit/tailored/") {
			return true
		}
	}
	if resolvedRoot != "" {
		if expectedDir, kind, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
			RepoRoot: resolvedRoot,
			Config:   cfg,
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		}); err == nil && kind == skills.TailoredStorageCache && expectedDir != "" {
			canonExpected := canonicalizePathForPlatform(expectedDir, opts.Platform)
			canonExpanded := canonicalizePathForPlatform(expanded, opts.Platform)
			if _, inside := containmentRelativePath(canonExpected, canonExpanded, opts.Platform); inside {
				return true
			}
			if _, inside := lexicalRelWithinResolvedRoot(canonExpected, expanded, opts.Platform); inside {
				return true
			}
		}
	}
	return false
}

func readProjectHardBlockerHeadings(rootHandle *os.Root, cfg *config.Config) []string {
	if rootHandle == nil || cfg == nil || cfg.Mode != config.ModeProject {
		return nil
	}
	agentsMD, err := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, "AGENTS.md", "AGENTS.md", 1<<20)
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
	rootHandle *os.Root,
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
	repoDomain := ""
	if repoRel != "" {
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

	if isRepoSpec || isCacheSpec || isTailoredFM {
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
				*hardBlockerCache = readProjectHardBlockerHeadings(rootHandle, cfg)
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
			meta.invalidReason = fmt.Sprintf("referenced specialist skill %q failed Gate A-E validation: %s", safePath, detail)
			return meta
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
	skillCapExceeded           bool
	reservedStewardRef         bool
	explicitReservedStewardRef bool
	explicitLoadedSkillRef     bool
	invalidSkillReason         string
	unsafeSkillReason          string
}

type subagentSkillResolver struct {
	resolvedRoot      string
	rootHandle        *os.Root
	cfg               *config.Config
	opts              GuardOptions
	caseInsensitive   bool
	metaCache         map[string]boundSkillMeta
	existsCache       map[string]bool
	hardBlockerCache  []string
	hardBlockerLoaded bool
	loadedChecks      int
	passiveChecks     int
}

func newSubagentSkillResolver(resolvedRoot string, cfg *config.Config, opts GuardOptions) *subagentSkillResolver {
	r := &subagentSkillResolver{
		resolvedRoot:    resolvedRoot,
		cfg:             cfg,
		opts:            opts,
		caseInsensitive: isCaseInsensitivePlatform(opts.Platform),
		metaCache:       make(map[string]boundSkillMeta, 8),
		existsCache:     make(map[string]bool, 8),
	}
	if resolvedRoot != "" {
		if rh, err := fsutil.OpenVerifiedDirRoot(resolvedRoot); err == nil {
			r.rootHandle = rh
		}
	}
	return r
}

func (r *subagentSkillResolver) close() {
	if r != nil && r.rootHandle != nil {
		_ = r.rootHandle.Close()
		r.rootHandle = nil
	}
}

func (r *subagentSkillResolver) hasExistingRegularSkillFile(candidates []string) bool {
	if len(candidates) == 0 {
		return false
	}
	for _, raw := range candidates {
		if exists, cached := r.existsCache[raw]; cached {
			if exists {
				return true
			}
			continue
		}
		expanded, ok := expandSkillTildePath(raw, r.opts.HomeDir)
		if !ok {
			r.existsCache[raw] = false
			continue
		}
		var exists bool
		if filepath.IsAbs(expanded) {
			exists = isRegularNonSymlinkAbsSkill(expanded, r.resolvedRoot, r.opts.Platform, r.rootHandle)
		} else {
			exists = isRegularNonSymlinkRelSkill(r.rootHandle, expanded)
		}
		r.existsCache[raw] = exists
		if exists {
			return true
		}
	}
	return false
}

func (r *subagentSkillResolver) isSpecialistStoreOrCachePath(raw string) bool {
	if isSpecialistAuthorSkillPath(raw, r.opts.HomeDir) || isCacheTailoredSkillPath(raw, r.resolvedRoot, r.cfg, r.opts) {
		return true
	}
	expanded, ok := expandSkillTildePath(raw, r.opts.HomeDir)
	if !ok {
		return false
	}
	if filepath.IsAbs(expanded) {
		if r.resolvedRoot == "" {
			return false
		}
		lexRel, inside := lexicalRelWithinResolvedRoot(r.resolvedRoot, expanded, r.opts.Platform)
		if !inside {
			return false
		}
		_, isRepoSpec := extractRepoSpecialistDomain(lexRel, r.cfg, r.caseInsensitive, r.opts.Platform)
		return isRepoSpec
	}
	cleanRel, ok := normalizeSafeRelSkillPath(expanded)
	if !ok {
		return false
	}
	_, isRepoSpec := extractRepoSpecialistDomain(cleanRel, r.cfg, r.caseInsensitive, r.opts.Platform)
	return isRepoSpec
}

func (r *subagentSkillResolver) resolveBoundInfo(
	ctx context.Context,
	prompts, taskTexts []string,
) subagentBoundResolution {
	if len(prompts) == 0 && len(taskTexts) == 0 {
		return subagentBoundResolution{}
	}

	domainMeta := make(map[string]boundSkillMeta, 4)
	skillCapExceeded := false
	reservedStewardRef := false
	explicitReservedStewardRef := false
	explicitLoadedSkillRef := false
	invalidSkillReason := ""
	unsafeSkillReason := ""

	recordDomainMeta := func(meta boundSkillMeta) {
		if meta.domain != "" {
			if prev, exists := domainMeta[meta.domain]; !exists || (prev.tier == "" && meta.tier != "") || (prev.effort == "" && meta.effort != "") {
				domainMeta[meta.domain] = meta
			}
		}
	}

	unsafeMsg := func(raw string) string {
		return fmt.Sprintf("referenced specialist skill %q is a symlink or non-regular file and cannot be bound", prescreens.RedactSecretsInText(raw))
	}

	resolveWithBudget := func(raw string, fromLoadedClause, explicitBinding bool) (string, bool) {
		if fromLoadedClause && explicitBinding && !isBareSkillMDToken(raw) {
			explicitLoadedSkillRef = true
		}
		if meta, cached := r.metaCache[raw]; cached {
			if fromLoadedClause && explicitBinding && r.existsCache[raw] {
				explicitLoadedSkillRef = true
			}
			if meta.reservedSteward {
				reservedStewardRef = true
				if explicitBinding {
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
			recordDomainMeta(meta)
			return meta.domain, meta.domain != ""
		}
		if fromLoadedClause {
			if r.loadedChecks >= maxSubagentSkillPathChecks {
				skillCapExceeded = true
				return "", false
			}
			r.loadedChecks++
		} else {
			if r.passiveChecks >= maxSubagentSkillPathChecks {
				skillCapExceeded = true
				return "", false
			}
			r.passiveChecks++
		}
		data, repoRel, parentBase, oversize, readErr := readRegularNonSymlinkSkill(
			r.rootHandle, raw, r.resolvedRoot, r.opts, skills.MaxSkillReadBytes,
		)
		r.existsCache[raw] = readErr == nil
		if readErr != nil {
			var emptyMeta boundSkillMeta
			if isUnsafeSpecialistFileErr(readErr) && r.isSpecialistStoreOrCachePath(raw) {
				emptyMeta.unsafeReason = unsafeMsg(raw)
				if unsafeSkillReason == "" {
					unsafeSkillReason = emptyMeta.unsafeReason
				}
			}
			r.metaCache[raw] = emptyMeta
			return "", false
		}
		if fromLoadedClause && explicitBinding {
			explicitLoadedSkillRef = true
		}
		meta := resolveSkillMetaFromData(
			ctx, raw, data, oversize, repoRel, parentBase, r.resolvedRoot, r.rootHandle, r.cfg, r.opts, r.caseInsensitive,
			&r.hardBlockerCache, &r.hardBlockerLoaded,
		)
		r.metaCache[raw] = meta
		if meta.reservedSteward {
			reservedStewardRef = true
			if explicitBinding {
				explicitReservedStewardRef = true
			}
			return "", false
		}
		if meta.invalidReason != "" && invalidSkillReason == "" {
			invalidSkillReason = meta.invalidReason
		}
		recordDomainMeta(meta)
		return meta.domain, meta.domain != ""
	}
	resolveLoaded := func(raw string, explicit bool) (string, bool) {
		return resolveWithBudget(raw, true, explicit)
	}
	resolvePassive := func(raw string) (string, bool) {
		return resolveWithBudget(raw, false, false)
	}

	isRepoStorage := r.cfg != nil && r.cfg.Mode == config.ModeProject && strings.EqualFold(strings.TrimSpace(r.cfg.Specialists.Storage), "repo")
	resolveAuthorTargetDomain := func(raw string) (string, bool) {
		expanded, ok := expandSkillTildePath(raw, r.opts.HomeDir)
		if !ok {
			return "", false
		}
		if isRepoStorage {
			return validRepoAuthorTargetDomain(expanded, r.resolvedRoot, r.cfg, r.opts)
		}
		return validCacheAuthorTargetDomain(expanded, r.resolvedRoot, r.cfg, r.opts)
	}

	probeSafeSkill := func(cand string) {
		if f, _, _, openErr := openRegularNonSymlinkSkill(r.rootHandle, cand, r.resolvedRoot, r.opts); openErr != nil {
			if isUnsafeSpecialistFileErr(openErr) && unsafeSkillReason == "" {
				unsafeSkillReason = unsafeMsg(cand)
			}
		} else {
			_ = f.Close()
		}
	}

	loadedSet := make(map[string]bool)
	remainingBytes := maxSubagentPromptScanBytes
	primaryTexts := prompts
	auxTaskTexts := taskTexts
	if len(primaryTexts) == 0 && len(auxTaskTexts) > 0 {
		if len(auxTaskTexts) > maxSubagentSkillPathChecks {
			skillCapExceeded = true
			primaryTexts = auxTaskTexts[:maxSubagentSkillPathChecks]
		} else {
			primaryTexts = auxTaskTexts
		}
		auxTaskTexts = nil
	}
	for _, prompt := range primaryTexts {
		if remainingBytes <= 0 {
			break
		}
		text := prompt
		if len(text) > remainingBytes {
			text = text[:remainingBytes]
		}
		remainingBytes -= len(text)

		if authorPaths, validAuthor, authorCapped := matchSpecialistAuthorPrompt(r.rootHandle, text, r.resolvedRoot, r.cfg, r.opts); validAuthor {
			loadedSet["specialist-author"] = true
			if authorCapped {
				skillCapExceeded = true
			}
			cappedAux := auxTaskTexts
			if len(cappedAux) > maxSubagentSkillPathChecks {
				skillCapExceeded = true
				cappedAux = cappedAux[:maxSubagentSkillPathChecks]
			}
			loadedScanTexts := make([]string, 0, 1+len(cappedAux))
			loadedScanTexts = append(loadedScanTexts, text)
			loadedScanTexts = append(loadedScanTexts, cappedAux...)
			loadedPathSet, loadedCapped := collectLoadedSkillClausePaths(loadedScanTexts, r.opts.HomeDir, r.caseInsensitive)
			if loadedCapped {
				skillCapExceeded = true
			}
			hasOtherTargetDomain := false
			for _, cand := range authorPaths {
				if dom, ok := resolveAuthorTargetDomain(cand); ok && dom != "specialist-author" {
					hasOtherTargetDomain = true
					break
				}
			}
			isExemptSelfRepairTarget := func(cand string) bool {
				if hasOtherTargetDomain {
					return false
				}
				dom, ok := resolveAuthorTargetDomain(cand)
				if !ok || dom != "specialist-author" {
					return false
				}
				return !loadedPathSet[normalizeSubagentSkillPathKey(cand, r.opts.HomeDir, r.caseInsensitive)]
			}
			for _, cand := range authorPaths {
				if isBareSkillMDToken(cand) {
					continue
				}
				if isSpecialistAuthorSkillPath(cand, r.opts.HomeDir) && !isExemptSelfRepairTarget(cand) {
					if dom, ok := resolveLoaded(cand, true); ok && dom != "" {
						loadedSet[dom] = true
					}
					continue
				}
				// Even for target paths (or exempt self-repair targets), fail closed if the
				// target path is a symlink, symlink loop, or non-regular file.
				probeSafeSkill(cand)
			}
			continue
		}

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
			passivePaths, capped := extractSubagentSkillPathsCapped(text)
			if capped {
				skillCapExceeded = true
			}
			for _, cand := range passivePaths {
				if dom, ok := resolvePassive(cand); ok {
					promptAll[dom] = true
				}
			}
			for dom := range promptAll {
				loadedSet[dom] = true
			}
		}
	}
	if len(auxTaskTexts) > maxSubagentSkillPathChecks {
		skillCapExceeded = true
		auxTaskTexts = auxTaskTexts[:maxSubagentSkillPathChecks]
	}
	for _, taskText := range auxTaskTexts {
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

	if len(loadedSet) > 0 {
		loadedDomains := make([]string, 0, len(loadedSet))
		for dom := range loadedSet {
			loadedDomains = append(loadedDomains, dom)
		}
		slices.Sort(loadedDomains)
		if len(loadedDomains) == 1 {
			m := domainMeta[loadedDomains[0]]
			return subagentBoundResolution{
				loadedDomains:              loadedDomains,
				domainMeta:                 domainMeta,
				boundDomain:                loadedDomains[0],
				boundSkill:                 m.loadedSkill,
				boundTier:                  m.tier,
				boundEffort:                m.effort,
				skillCapExceeded:           skillCapExceeded,
				reservedStewardRef:         reservedStewardRef,
				explicitReservedStewardRef: explicitReservedStewardRef,
				explicitLoadedSkillRef:     explicitLoadedSkillRef,
				invalidSkillReason:         invalidSkillReason,
				unsafeSkillReason:          unsafeSkillReason,
			}
		}
		return subagentBoundResolution{
			loadedDomains:              loadedDomains,
			domainMeta:                 domainMeta,
			skillCapExceeded:           skillCapExceeded,
			reservedStewardRef:         reservedStewardRef,
			explicitReservedStewardRef: explicitReservedStewardRef,
			explicitLoadedSkillRef:     explicitLoadedSkillRef,
			invalidSkillReason:         invalidSkillReason,
			unsafeSkillReason:          unsafeSkillReason,
		}
	}
	return subagentBoundResolution{
		skillCapExceeded:           skillCapExceeded,
		reservedStewardRef:         reservedStewardRef,
		explicitReservedStewardRef: explicitReservedStewardRef,
		explicitLoadedSkillRef:     explicitLoadedSkillRef,
		invalidSkillReason:         invalidSkillReason,
		unsafeSkillReason:          unsafeSkillReason,
	}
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

func extractNestedSwarmWorkers(toolInput map[string]any) (workers []swarmWorkerSpec, workerCapExceeded bool, promptCapExceeded bool, rawPromptBytes int) {
	if len(toolInput) == 0 {
		return nil, false, false, 0
	}
	var out []swarmWorkerSpec
	remainingBytes := maxSubagentPromptScanBytes
	for _, key := range []string{"agents", "Agents", "workers", "Workers", "tasks", "Tasks"} {
		raw, ok := toolInput[key]
		if !ok || raw == nil {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if len(out) >= maxSubagentSwarmWorkers {
				return out, true, promptCapExceeded, rawPromptBytes
			}
			var w swarmWorkerSpec
			for _, lp := range extractLabeledStringFields(m, subagentPromptKeys) {
				rawPromptBytes += len(lp.text)
				if rawPromptBytes > maxSubagentPromptScanBytes {
					promptCapExceeded = true
				}
				if remainingBytes > 0 {
					kept := lp.text
					if len(kept) > remainingBytes {
						kept = kept[:remainingBytes]
					}
					remainingBytes -= len(kept)
					w.prompts = append(w.prompts, kept)
					w.labeledPrompts = append(w.labeledPrompts, labeledPrompt{key: lp.key, text: kept})
				}
			}
			for _, t := range extractSubagentTaskStrings(m) {
				rawPromptBytes += len(t)
				if rawPromptBytes > maxSubagentPromptScanBytes {
					promptCapExceeded = true
				}
				if remainingBytes > 0 {
					kept := t
					if len(kept) > remainingBytes {
						kept = kept[:remainingBytes]
					}
					remainingBytes -= len(kept)
					w.taskTexts = append(w.taskTexts, kept)
				}
			}
			w.models = extractAllStringFields(m, subagentModelKeys)
			w.types = extractAllStringFields(m, subagentTypeKeys)
			w.runtimeTypes = extractAllStringFields(m, subagentRuntimeTypeKeys)
			out = append(out, w)
		}
	}
	return out, false, promptCapExceeded, rawPromptBytes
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

// resolveTierMapModelMaxTier looks up reqModel scoped to effectiveFormat's
// tier_map entry when non-empty, falling back to cross-harness lookup only when
// effectiveFormat has no tier_map entry.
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
		if r < 0x20 || r == 0x7f ||
			unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) {
			return ""
		}
		switch r {
		case '\'', '"', '`', '$', '&', '|', ';', '<', '>', '(', ')', '!', '^', '%',
			'\u2018', '\u2019', '\u201a', '\u201b':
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

func isAntigravityNonLeadWorker(env map[string]string, conversationID string, requireConvID bool) bool {
	leadConvID := strings.TrimSpace(lookupEnv(env, "STEWARDKIT_LEAD_CONVERSATION_ID"))
	if leadConvID == "" {
		return false
	}
	convID := strings.TrimSpace(conversationID)
	if requireConvID && convID == "" {
		return false
	}
	return convID != leadConvID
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
	return fmt.Sprintf("stewardkit hooks allow-once --action %s%s --reason \"...\"", safeAction, repoArg)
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

var sweepReviewSpawnDomains = map[string]bool{
	"architect":         true,
	"code-review":       true,
	"security-audit":    true,
	"performance-audit": true,
	"refactoring":       true,
	"verifier":          true,
	"release-manager":   true,
	"triage":            true,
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

// checkCoordinatorAckPending enforces the external coordinator pause-and-verify
// latch (sweepreceipt.ReadCoordinatorAckPending) before allowing subagent/swarm
// spawns when coordinator pause-and-verify is active (advisory mode, lead session).
func checkCoordinatorAckPending(
	_ context.Context,
	resolvedRoot string,
	cfg *config.Config,
	effectiveFormat string,
	input GuardInput,
	opts GuardOptions,
) *requiredAllowOnce {
	if cfg == nil || strings.TrimSpace(resolvedRoot) == "" || cfg.Mode == config.ModeExcluded {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Specialists.CoordinatorModelRouting), "advisory") {
		return nil
	}
	if strings.TrimSpace(input.AgentType) != "" {
		return nil
	}
	normFmt := strings.ToLower(strings.TrimSpace(effectiveFormat))
	if normFmt != "" && !IsLeadStopCapableFormat(normFmt) {
		return nil
	}
	if input.antigravityFormat && isAntigravityNonLeadWorker(opts.Env, input.ConversationID, false) {
		return nil
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	pending, active, err := sweepreceipt.ReadCoordinatorAckPending(
		resolvedRoot,
		cfg.Mode,
		now,
		config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		},
	)
	if err != nil {
		return &requiredAllowOnce{
			action: sweepreceipt.AllowActionAll,
			rule:   "coordinator_pause_required",
			reason: fmt.Sprintf(
				"subagent spawn blocked: unable to verify coordinator pause-and-verify latch (%s); stop and verify your coordinator model/effort with the user first (ending your turn clears the latch), or grant a single-use exception via '%s'",
				prescreens.RedactSecretsInText(err.Error()),
				formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
			),
		}
	}
	if !active || pending == nil {
		return nil
	}
	if pendingFmt := strings.ToLower(strings.TrimSpace(pending.Format)); pendingFmt != "" && normFmt != "" && pendingFmt != normFmt {
		return nil
	}
	inputSessionID := firstNonEmptyString(input.SessionID, input.ConversationID)
	if pendingSID := strings.TrimSpace(pending.SessionID); pendingSID != "" && inputSessionID != "" && pendingSID != inputSessionID {
		return nil
	}
	eventLabel := prescreens.RedactSecretsInText(strings.TrimSpace(pending.Event))
	if eventLabel == "" {
		eventLabel = GuardEventSessionStart
	}
	phaseLabel := prescreens.RedactSecretsInText(strings.TrimSpace(pending.Phase))
	if phaseLabel == "" {
		phaseLabel = "routine"
	}
	tierLabel := prescreens.RedactSecretsInText(strings.TrimSpace(pending.Tier))
	effortLabel := prescreens.RedactSecretsInText(strings.TrimSpace(pending.Effort))
	reasonLabel := prescreens.RedactSecretsInText(strings.TrimSpace(pending.Reason))
	return &requiredAllowOnce{
		action: sweepreceipt.AllowActionAll,
		rule:   "coordinator_pause_required",
		reason: fmt.Sprintf(
			"subagent spawn blocked: coordinator pause-and-verify is required (%s, phase=%s, suggested=%s/%s: %s); stop and pause-and-verify your active model/effort with the user before spawning workers (ending your turn clears this latch automatically), or grant a single-use exception via '%s'",
			eventLabel,
			phaseLabel,
			tierLabel,
			effortLabel,
			reasonLabel,
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
		),
	}
}

// recordObservedSubagentSpawns persists permitted subagent/swarm spawns for
// sweep-review domains in a single batched write via sweepreceipt.RecordObservedSpawns
// (reading active_freeze.json once) so sweep-stamp and spec save can cross-verify
// stamped tier/effort against the actual launched model.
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
		if !sweepReviewSpawnDomains[dom] {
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
	minTier, minEffort := skills.DomainMinFloor(bound.boundDomain)
	recTier, recEffort := skills.DefaultModelRecommendation(bound.boundDomain)
	if config.ModelTierMeetsFloor(bound.boundTier, minTier) {
		recTier = bound.boundTier
	}
	if config.EffortMeetsFloor(bound.boundEffort, minEffort) {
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

	profile := strings.ToLower(strings.TrimSpace(cfg.Profile))
	activeHM, hasActiveTM := resolveActiveHarnessTierMap(effectiveFormat, cfg.Specialists.TierMap)
	modelCapable := modelCapableSpawnTools[toolLower]
	routingRecommended := strings.TrimSpace(cfg.Specialists.ModelRouting) == "" ||
		strings.EqualFold(strings.TrimSpace(cfg.Specialists.ModelRouting), config.DefaultSpecialistsModelRouting)
	enforceFloors := profile != "light" && routingRecommended

	hasExplicitNonInherit := false
	hasInheritOrEmpty := len(modelVals) == 0
	var extraAdvisories []string
	addAdvisory := func(msg string) {
		if routingRecommended && msg != "" && !slices.Contains(extraAdvisories, msg) {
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
			// Optional tier_map: allow explicit concrete model strings without tier blocking
			// when unconfigured, while still enforcing explicit effort tokens against minEffort.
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

		// Enforce minimum tier floor even when domainOverride == true (a .domains.<domain>
		// override must never silently bypass a domain's minimum floor).
		if enforceFloors && maxTier != "" && !config.ModelTierMeetsFloor(maxTier, minTier) {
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

		// Enforce minimum effort floor whenever the concrete model carries an explicit
		// effort token (including .domains.<domain> overrides and unmapped models).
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

		// Unmapped concrete models when tier_map IS configured are allowed
		// with a non-blocking advisory so newly released/local models never break spawns.
		if !inTierMap || maxTier == "" {
			if !domainOverride {
				addAdvisory(fmt.Sprintf(
					"Model routing advisory (%s): model %q is not mapped in specialists.tier_map for harness %q (recommended: %s/%s, minimum floor: %s/%s); verify it meets the domain floor or map it via 'stewardkit user-config set-tier'.",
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
		if enforceFloors && modelCapable && (profile == "strict" || (profile == "standard" && hasActiveTM)) {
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
					"subagent spawn blocked: explicit model is required for bound specialist domain %q under profile=%s with specialists.model_routing=\"recommended\" (%s); pass an explicit model, set personal/local specialists.model_routing=\"inherit\", or grant a single-use exception via '%s'",
					safeDom,
					prescreens.RedactSecretsInText(profile),
					hint,
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionModelInherit),
				),
			}, "", &tel
		}
		if !hasExplicitNonInherit {
			addAdvisory(advisory)
		}
	}

	if profile == "light" {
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

	// Multiple bound domains (e.g., Global Mode or non-enforced multi-reference spawn):
	// evaluate every loaded domain monotonically fail-closed so a sibling .domains.<d>
	// override on one domain never suppresses another domain's floor.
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
		minTier, minEffort := skills.DomainMinFloor(dom)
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

func normalizeSubagentSkillPathKey(raw, homeDir string, caseInsensitive bool) string {
	key := strings.TrimSpace(raw)
	if expanded, ok := expandSkillTildePath(key, homeDir); ok {
		key = expanded
	}
	key = strings.ReplaceAll(key, "\\", "/")
	key = path.Clean(key)
	if caseInsensitive {
		key = strings.ToLower(key)
	}
	return key
}

func forEachLoadedSkillClause(text string, fn func(line string, idx int, clause string, onNewLine bool) bool) {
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
		newLine := true
		for pos := 0; pos < len(line); {
			relIdx := indexFoldASCII(line[pos:], needle)
			if relIdx < 0 {
				break
			}
			idx := pos + relIdx
			after := line[idx:]
			clauseLen := loadedSkillClauseEnd(after)
			clause := after[:clauseLen]
			if !fn(line, idx, clause, newLine) {
				return
			}
			newLine = false
			pos = idx + clauseLen
		}
	}
}

func collectLoadedSkillClausePaths(texts []string, homeDir string, caseInsensitive bool) (map[string]bool, bool) {
	paths := make(map[string]bool)
	capExceeded := false
	for _, text := range texts {
		forEachLoadedSkillClause(text, func(_ string, _ int, clause string, _ bool) bool {
			clausePaths, truncated := extractSubagentSkillPathsCapped(clause)
			if truncated {
				capExceeded = true
			}
			for _, cand := range clausePaths {
				paths[normalizeSubagentSkillPathKey(cand, homeDir, caseInsensitive)] = true
			}
			return true
		})
	}
	return paths, capExceeded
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

func extractLoadedSkillDomainsFromText(text string, resolveOne func(string, bool) (string, bool), dst map[string]bool) (capExceeded bool) {
	var prefixDoms map[string]bool
	prefixScanned := 0
	forEachLoadedSkillClause(text, func(line string, idx int, clause string, onNewLine bool) bool {
		if onNewLine {
			prefixDoms = nil
			prefixScanned = 0
		}
		foundAfter := false
		clausePaths, truncated := extractSubagentSkillPathsCapped(clause)
		if truncated {
			capExceeded = true
		}
		for _, cand := range clausePaths {
			if dom, ok := resolveOne(cand, true); ok {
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
					if dom, ok := resolveOne(cand, false); ok {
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
		return true
	})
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
	case "--help", "--version", "--dry-run", "--check", "--detect", "--write", "--prune-extra", "--user":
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

func classifyMutatingStewardkitCmd(subcmd, subsub, subsub2 string, dryRun, checkFlag, detectFlag, writeFlag, pruneExtra, userFlag bool) (string, bool) {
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
	case "hooks":
		if subsub == "install" && !dryRun {
			return "stewardkit hooks install", true
		}
		if subsub == "harness" && subsub2 == "install" && !userFlag && !dryRun {
			return "stewardkit hooks harness install", true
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
	case "user-config":
		if subsub == "set-tier" && !dryRun {
			return "stewardkit user-config set-tier", true
		}
	}
	return "", false
}

func inspectSubagentStewardkitCmd(fields []string, startIdx int, closeDelim byte) (string, bool) {
	var (
		subcmd        string
		subsub        string
		subsub2       string
		helpOrVersion bool
		dryRun        bool
		checkFlag     bool
		detectFlag    bool
		writeFlag     bool
		pruneExtra    bool
		userFlag      bool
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
			case "--user":
				userFlag = b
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
		} else if subsub == "" && (subcmd == "nits" || subcmd == "findings" || subcmd == "skills" || subcmd == "hooks" || subcmd == "user-config") {
			subsub = lowerTok
		} else if subsub2 == "" && subcmd == "hooks" && subsub == "harness" {
			subsub2 = lowerTok
		}

		if hitClose {
			break
		}
	}

	if helpOrVersion || subcmd == "" {
		return "", false
	}

	return classifyMutatingStewardkitCmd(subcmd, subsub, subsub2, dryRun, checkFlag, detectFlag, writeFlag, pruneExtra, userFlag)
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
	f, _, _, err := openRegularNonSymlinkAbsSkill(rootHandle, rawAbs, resolvedRoot, platform)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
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

func validRepoAuthorTargetDomain(expanded, resolvedRoot string, cfg *config.Config, opts GuardOptions) (string, bool) {
	if resolvedRoot == "" || hasRawDotDotSegment(expanded) {
		return "", false
	}
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	relPosix := ""
	if filepath.IsAbs(expanded) {
		if !verifyNoExistingSymlinkChainAbs(expanded) {
			return "", false
		}
		rel, inside := lexicalRelWithinNonSymlinkRoot(resolvedRoot, expanded, opts.Platform)
		if !inside {
			return "", false
		}
		relPosix = rel
	} else {
		clean, ok := normalizeSafeRelSkillPath(expanded)
		if !ok {
			return "", false
		}
		relPosix = clean
	}
	domain, ok := extractRepoSpecialistDomain(relPosix, cfg, caseInsensitive, opts.Platform)
	if !ok {
		return "", false
	}
	canon, err := skills.ValidateDomainSlug(domain)
	if err != nil {
		return "", false
	}
	if !verifyNoSymlinkAncestorsInRoot(resolvedRoot, relPosix) {
		return "", false
	}
	return canon, true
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

func canonicalizePathForPlatform(raw, platform string) string {
	if canEvalHostSymlinksForPlatform(platform) {
		return canonicalizeStoreDirForMatch(raw)
	}
	return filepath.Clean(raw)
}

const (
	pass4BoundaryChars         = " \t\"'([`:=,;"
	pass4NonSpaceBoundaryChars = "\t\"'([`:=,;"
)

func hasDelimBeforePathAnchor(s string) bool {
	for i := 0; i < len(s)-1; i++ {
		switch s[i] {
		case ' ', '\t', '=', ',', ';', '(', '[', '"', '\'', '`':
		default:
			continue
		}
		next := s[i+1]
		if next == '/' || next == '\\' {
			return true
		}
		if i+2 < len(s) {
			n2 := s[i+2]
			if (next == '~' || next == '.') && (n2 == '/' || n2 == '\\') {
				return true
			}
			if i+3 < len(s) {
				n3 := s[i+3]
				if next == '.' && n2 == '.' && (n3 == '/' || n3 == '\\') {
					return true
				}
				if isASCIIAlphaByte(next) && n2 == ':' && (n3 == '/' || n3 == '\\') {
					return true
				}
			}
		}
	}
	return false
}

func validCacheBaseForSuffixFallback(storeDir, platform string) bool {
	simWin := isWinPlatform(platform) && runtime.GOOS != "windows"
	parentFn := fsutil.RawParentDirOS
	splitFn := fsutil.SplitRawSegmentsOS
	sep := string(os.PathSeparator)
	if simWin {
		parentFn = fsutil.RawParentDir
		splitFn = fsutil.SplitRawSegments
		sep = `\`
	}
	cacheBase := filepath.Clean(storeDir)
	for step := 0; step < 3; step++ {
		cacheBase = parentFn(cacheBase)
		if cacheBase == "" || cacheBase == "." {
			return false
		}
	}
	vol := filepath.VolumeName(cacheBase)
	if vol == "" && simWin && len(cacheBase) >= 2 && isASCIIAlphaByte(cacheBase[0]) && cacheBase[1] == ':' {
		vol = cacheBase[:2]
	}
	rest := cacheBase[len(vol):]
	anchor := vol + sep
	segments := splitFn(rest)
	deepestIdx := -1
	for i, seg := range segments {
		if strings.ContainsAny(seg, pass4BoundaryChars) {
			deepestIdx = i
		}
	}
	if deepestIdx < 0 {
		return true
	}
	if canEvalHostSymlinksForPlatform(platform) {
		prefix := fsutil.JoinPreservingRawSegments(anchor, segments[:deepestIdx+1])
		info, err := os.Lstat(prefix)
		return err == nil && info.IsDir() && !fsutil.IsInfoSymlinkOrJunction(info)
	}
	for _, seg := range segments {
		if strings.ContainsAny(seg, pass4NonSpaceBoundaryChars) {
			return false
		}
	}
	return true
}

func validCacheAuthorTargetDomain(expanded, resolvedRoot string, cfg *config.Config, opts GuardOptions) (string, bool) {
	if resolvedRoot == "" || !filepath.IsAbs(expanded) || hasRawDotDotSegment(expanded) || hasDelimBeforePathAnchor(expanded) {
		return "", false
	}
	if _, inside := lexicalRelWithinResolvedRoot(resolvedRoot, expanded, opts.Platform); inside {
		return "", false
	}
	if !verifyNoExistingSymlinkChainAbs(expanded) {
		return "", false
	}
	if !strings.EqualFold(filepath.Base(expanded), "SKILL.md") {
		return "", false
	}
	domainDir := fsutil.RawParentDirOS(expanded)
	if domainDir == "" {
		return "", false
	}
	slug := filepath.Base(domainDir)
	canon, err := skills.ValidateDomainSlug(slug)
	if err != nil {
		return "", false
	}
	storeDir := fsutil.RawParentDirOS(domainDir)
	if storeDir == "" {
		return "", false
	}
	normStoreDir := filepath.Clean(storeDir)
	if canEvalHostSymlinksForPlatform(opts.Platform) {
		curDir := normStoreDir
		for level := 0; level < 4 && curDir != ""; level++ {
			if err := fsutil.VerifyExistingDirNotSymlink(curDir); err != nil {
				return "", false
			}
			parentDir := fsutil.RawParentDirOS(curDir)
			if parentDir == "" || parentDir == curDir {
				break
			}
			curDir = parentDir
		}
		canonStoreDir := canonicalizeStoreDirForMatch(storeDir)
		if _, inside := containmentRelativePath(resolvedRoot, canonStoreDir, opts.Platform); inside {
			return "", false
		}
		normStoreDir = canonStoreDir
	}
	if expectedDir, kind, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
		RepoRoot: resolvedRoot,
		Config:   cfg,
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); err == nil && kind == skills.TailoredStorageCache {
		ca := strings.TrimRight(filepath.ToSlash(normStoreDir), "/")
		cb := strings.TrimRight(filepath.ToSlash(canonicalizePathForPlatform(expectedDir, opts.Platform)), "/")
		if ca == cb || (isCaseInsensitivePlatform(opts.Platform) && strings.EqualFold(ca, cb)) {
			return canon, true
		}
	}
	repoCacheID, err := skills.RepoCacheID(resolvedRoot)
	if err != nil || strings.TrimSpace(repoCacheID) == "" {
		return "", false
	}
	storeSlash := strings.ToLower(strings.TrimRight(filepath.ToSlash(normStoreDir), "/"))
	if strings.HasSuffix(storeSlash, "/stewardkit/tailored/"+strings.ToLower(repoCacheID)) {
		if !validCacheBaseForSuffixFallback(normStoreDir, opts.Platform) {
			return "", false
		}
		return canon, true
	}
	return "", false
}

func isSpecialistAuthorSkillPath(raw, homeDir string) bool {
	expanded, ok := expandSkillTildePath(raw, homeDir)
	if !ok {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimSpace(expanded), "\\", "/")
	return strings.EqualFold(path.Base(norm), "SKILL.md") &&
		strings.EqualFold(path.Base(path.Dir(norm)), "specialist-author")
}

func isBareSkillMDToken(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "SKILL.md")
}

func loadedSkillClausesAllBindSpecialistAuthor(prompt, homeDir string) bool {
	const needle = "loaded skill:"
	foundAny := false
	allValid := true
	forEachLoadedSkillClause(prompt, func(_ string, _ int, clause string, _ bool) bool {
		foundAny = true
		clausePaths, truncated := extractSubagentSkillPathsCapped(clause)
		if truncated {
			allValid = false
			return false
		}
		qualifiedPaths := make([]string, 0, len(clausePaths))
		for _, cand := range clausePaths {
			if isBareSkillMDToken(cand) {
				continue
			}
			qualifiedPaths = append(qualifiedPaths, cand)
		}
		if len(qualifiedPaths) > 0 {
			for _, cand := range qualifiedPaths {
				if !isSpecialistAuthorSkillPath(cand, homeDir) {
					allValid = false
					return false
				}
			}
		} else {
			afterColon := strings.TrimLeft(clause[len(needle):], " \t")
			if afterColon == "" || afterColon[0] == '<' || strings.IndexByte(",.;)]:", afterColon[0]) >= 0 {
				return true
			}
			if strings.IndexByte("`'\"", afterColon[0]) >= 0 {
				if len(afterColon) == 1 || strings.IndexByte(" \t,.;:)]`'\">", afterColon[1]) >= 0 {
					return true
				}
			}
			rest := strings.TrimLeft(afterColon, "`'\"(")
			lowerRest := strings.ToLower(rest)
			matchesAuthor := false
			for _, prefix := range []string{"specialist-author", "stewardkit-tailored-specialist-author"} {
				if strings.HasPrefix(lowerRest, prefix) {
					if len(lowerRest) == len(prefix) {
						matchesAuthor = true
						break
					}
					next := lowerRest[len(prefix)]
					if next == ' ' || next == '\t' || next == '(' || next == ')' || next == '[' || next == '`' || next == '\'' || next == '"' || next == '.' || next == ',' || next == ';' || next == ':' {
						matchesAuthor = true
						break
					}
				}
			}
			if !matchesAuthor {
				allValid = false
				return false
			}
		}
		return true
	})
	return foundAny && allValid
}

func resolveValidatedSpecialistAuthorPaths(
	rootHandle *os.Root,
	prompt, resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (effectivePaths []string, valid bool, capped bool) {
	spans, capped := extractSubagentSkillPathSpansCapped(prompt)
	if capped || (len(spans.fromDelim) == 0 && len(spans.pass4) == 0) {
		return nil, false, capped
	}
	var (
		lazyRoot      *os.Root
		lazyRootTried bool
	)
	defer func() {
		if lazyRoot != nil {
			_ = lazyRoot.Close()
		}
	}()
	getRootHandle := func() *os.Root {
		if rootHandle != nil {
			return rootHandle
		}
		if !lazyRootTried && resolvedRoot != "" {
			lazyRootTried = true
			if opened, err := fsutil.OpenVerifiedDirRoot(resolvedRoot); err == nil {
				lazyRoot = opened
			}
		}
		return lazyRoot
	}
	isRepoStorage := cfg != nil && cfg.Mode == config.ModeProject && strings.EqualFold(strings.TrimSpace(cfg.Specialists.Storage), "repo")
	hasValidTarget := false
	targetDomain := ""
	validatedDelim := make(map[string]bool, len(spans.fromDelim))
	checkOne := func(raw string) (ok, isAuthorOrTarget bool) {
		expanded, expOK := expandSkillTildePath(raw, opts.HomeDir)
		if !expOK {
			return false, false
		}
		var (
			dom      string
			isTarget bool
		)
		if isRepoStorage {
			dom, isTarget = validRepoAuthorTargetDomain(expanded, resolvedRoot, cfg, opts)
		} else {
			dom, isTarget = validCacheAuthorTargetDomain(expanded, resolvedRoot, cfg, opts)
		}
		isAuthorSkill := isSpecialistAuthorSkillPath(raw, opts.HomeDir)
		if !isTarget && !isAuthorSkill {
			return false, false
		}
		if !isTarget && isAuthorSkill {
			f, _, _, openErr := openRegularNonSymlinkSkill(getRootHandle(), raw, resolvedRoot, opts)
			if openErr != nil {
				return false, false
			}
			_ = f.Close()
		}
		if isTarget {
			hasValidTarget = true
			if dom != "specialist-author" {
				if targetDomain == "" {
					targetDomain = dom
				} else if targetDomain != dom {
					return false, false
				}
			}
		}
		return true, true
	}

	for _, raw := range spans.fromDelim {
		if isBareSkillMDToken(raw) {
			continue
		}
		ok, isAuthorOrTarget := checkOne(raw)
		if !ok {
			return nil, false, false
		}
		if isAuthorOrTarget {
			validatedDelim[raw] = true
			effectivePaths = append(effectivePaths, raw)
		}
	}

	for _, cand := range spans.pass4 {
		if isBareSkillMDToken(cand) || validatedDelim[cand] {
			continue
		}
		occs := spans.pass4Occs[cand]
		allEnclosed := len(occs) > 0
		for _, occ := range occs {
			occEnclosed := false
			for _, dText := range occ.enclosing {
				if validatedDelim[dText] {
					occEnclosed = true
					break
				}
			}
			if !occEnclosed {
				allEnclosed = false
				break
			}
		}
		if allEnclosed {
			canSuppress := !fsutil.IsAnchoredPath(cand) &&
				!strings.HasPrefix(cand, "~/") &&
				!strings.HasPrefix(cand, `~\`) &&
				!hasRawDotDotSegment(cand)
			if canSuppress {
				f, _, openErr := openRegularNonSymlinkRelSkill(getRootHandle(), cand)
				if openErr == nil {
					_ = f.Close()
					canSuppress = false
				} else if isUnsafeSpecialistFileErr(openErr) {
					canSuppress = false
				}
			}
			if canSuppress {
				continue
			}
		}
		ok, isAuthorOrTarget := checkOne(cand)
		if !ok {
			return nil, false, false
		}
		if isAuthorOrTarget {
			effectivePaths = append(effectivePaths, cand)
		}
	}

	if !hasValidTarget {
		return nil, false, false
	}
	return effectivePaths, true, false
}

func matchSpecialistAuthorPrompt(
	rootHandle *os.Root,
	prompt, resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) (effectivePaths []string, valid bool, capped bool) {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.Specialists.TailorMissing), "off") {
		return nil, false, false
	}
	if indexFoldASCII(prompt, "specialist author") < 0 && indexFoldASCII(prompt, "specialist-author") < 0 {
		return nil, false, false
	}
	hasCommandMarker := indexFoldASCII(prompt, "skills tailor-brief") >= 0 ||
		indexFoldASCII(prompt, "skills validate") >= 0 ||
		(indexFoldASCII(prompt, "specialist author brief:") >= 0 &&
			(indexFoldASCII(prompt, "target skill.md path:") >= 0 || indexFoldASCII(prompt, "target skill.md path**:") >= 0))
	if !hasCommandMarker {
		return nil, false, false
	}
	if indexFoldASCII(prompt, "loaded skill:") >= 0 && !loadedSkillClausesAllBindSpecialistAuthor(prompt, opts.HomeDir) {
		return nil, false, false
	}
	return resolveValidatedSpecialistAuthorPaths(rootHandle, prompt, resolvedRoot, cfg, opts)
}

func isValidSpecialistAuthorPrompt(
	rootHandle *os.Root,
	prompt, resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
) bool {
	_, valid, _ := matchSpecialistAuthorPrompt(rootHandle, prompt, resolvedRoot, cfg, opts)
	return valid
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
	prompt string,
	resolver *subagentSkillResolver,
) (ok, hasSkillRef, hasExistingSkill, hasCitationReq bool) {
	if isValidSpecialistAuthorPrompt(resolver.rootHandle, prompt, resolver.resolvedRoot, resolver.cfg, resolver.opts) {
		return true, true, true, true
	}
	skillPaths := extractSubagentSkillPaths(prompt)
	filteredPaths := make([]string, 0, len(skillPaths))
	for _, p := range skillPaths {
		slashed := filepath.ToSlash(p)
		parent := path.Base(path.Dir(slashed))
		if strings.HasPrefix(strings.ToLower(parent), "steward-") {
			continue
		}
		filteredPaths = append(filteredPaths, p)
	}
	hasSkillRef = len(filteredPaths) > 0
	hasCitationReq = indexFoldASCII(prompt, "loaded skill:") >= 0
	hasExistingSkill = hasSkillRef && resolver.hasExistingRegularSkillFile(filteredPaths)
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

func lexicalRelWithinResolvedRootOpt(resolvedRoot, absCand, platform string, rejectLinkAtRoot bool) (string, bool) {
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
		if rejectLinkAtRoot {
			if isLink, err := fsutil.IsSymlinkOrJunction(cur); err != nil || isLink {
				continue
			}
		}
		if resolvedCur, err := filepath.EvalSymlinks(cur); err == nil {
			if rel, inside := containmentRelativePath(cleanRoot, filepath.Clean(resolvedCur), platform); inside && rel == "" {
				slices.Reverse(tail)
				return strings.Join(tail, "/"), true
			}
		}
	}
	return "", false
}

// lexicalRelWithinResolvedRoot returns the lexical repository-relative POSIX path
// for absCand when absCand resides under resolvedRoot (handling OS-level root
// aliases such as macOS /var -> /private/var and Windows 8.3 short-path
// ancestors without following symlinks inside the repository).
func lexicalRelWithinResolvedRoot(resolvedRoot, absCand, platform string) (string, bool) {
	return lexicalRelWithinResolvedRootOpt(resolvedRoot, absCand, platform, false)
}

// lexicalRelWithinNonSymlinkRoot mirrors lexicalRelWithinResolvedRoot for
// allow-side validators, refusing candidate roots whose directory entry at the
// matched repo root is itself a symlink or junction (while still permitting
// OS-level ancestor aliases such as macOS /var -> /private/var above the repo).
func lexicalRelWithinNonSymlinkRoot(resolvedRoot, absCand, platform string) (string, bool) {
	return lexicalRelWithinResolvedRootOpt(resolvedRoot, absCand, platform, true)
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

func matchBlockedNewFiles(resolvedRoot string, insideRepoPaths, patterns []string, platform string) []string {
	if resolvedRoot == "" || len(insideRepoPaths) == 0 || len(patterns) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(patterns)
	winPlat := isWinPlatform(platform)
	seen := make(map[string]bool)
	var matched []subagentPathCandidate
	addCand := func(rel, display string) {
		if rel == "" || rel == "." || seen[rel] {
			return
		}
		if !matcher.Match(rel) {
			return
		}
		seen[rel] = true
		matched = append(matched, subagentPathCandidate{
			rel:     rel,
			display: display,
		})
	}
	for _, rel := range insideRepoPaths {
		trimmed := strings.TrimSuffix(strings.TrimSpace(rel), "/")
		if trimmed == "" || trimmed == "." {
			continue
		}
		addCand(trimmed, trimmed)
		if winPlat {
			if norm := strings.TrimSuffix(normalizeWinNTFSRelSegments(trimmed), "/"); norm != "" && norm != "." && norm != trimmed {
				addCand(norm, trimmed)
			}
		}
	}
	hits := filterMissingOrUnsafeInRoot(resolvedRoot, matched)
	if len(hits) <= 1 {
		return hits
	}
	return slices.Compact(hits)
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
			"multiple guards triggered (%s): %s; %s a single-use '--action all' exception via '%s'",
			strings.Join(ruleNames, ", "),
			required[0].reason,
			multiRuleActionPhrase,
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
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

func isSubagentBareManifestToken(raw string) bool {
	cand := cleanPromptPathToken(raw)
	if cand == "" || strings.ContainsAny(cand, `/\*?`+"\x00") {
		return false
	}
	norm := strings.ToLower(strings.TrimRight(cand, ". "))
	return subagentBareManifestNames[norm]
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
			extCand := cand
			if winPlat {
				extCand = normalizeWinNTFSRelSegments(cand)
			}
			if !subagentBareManifestNames[strings.ToLower(extCand)] {
				if strings.IndexByte(extCand, '.') < 0 {
					return "", false, false
				}
				ext := strings.ToLower(path.Ext(extCand))
				if !subagentKnownSourceExts[ext] {
					return "", false, false
				}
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

func iterSubagentPromptTokens(prompts []string, fn func(raw string) bool) (scanByteCapExceeded bool) {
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
	stopped := false
	for _, prompt := range prompts {
		if stopped {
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
			for off := 0; off < len(text) && !stopped; {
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
					if !fn(text[off+loc[2] : off+loc[3]]) {
						stopped = true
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
			if stopped {
				break
			}
		}
		if stopped {
			break
		}
		for field := range strings.FieldsSeq(text) {
			if !strings.ContainsAny(field, `/\.:`) && !isSubagentBareManifestToken(field) {
				continue
			}
			if idx := strings.Index(field, "]("); idx >= 0 && idx+2 < len(field) {
				if !fn(field[idx+2:]) {
					stopped = true
					break
				}
			}
			if !fn(field) {
				stopped = true
				break
			}
		}
	}
	return scanByteCapExceeded
}

type subagentExtractedRepoPath struct {
	rel   string
	isDir bool
}

func extractSubagentPromptRepoPaths(prompts []string, resolvedRoot, effectiveCwd string, opts GuardOptions) ([]subagentExtractedRepoPath, bool) {
	if resolvedRoot == "" || len(prompts) == 0 {
		return nil, false
	}
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	seenRaw := make(map[string]bool)
	seenIdx := make(map[string]int)
	dirCache := make(map[string]string, 16)
	absLookups := 0
	seenCapExceeded := false
	var paths []subagentExtractedRepoPath
	capped := iterSubagentPromptTokens(prompts, func(raw string) bool {
		if raw == "" || (!strings.ContainsAny(raw, `/\.:`) && !isSubagentBareManifestToken(raw)) {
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
		normKey := rel
		if caseInsensitive {
			normKey = strings.ToLower(rel)
		}
		if idx, exists := seenIdx[normKey]; exists {
			if isDir {
				paths[idx].isDir = true
			}
			return true
		}
		if len(seenIdx) >= maxSubagentSeenTokens {
			seenCapExceeded = true
			return false
		}
		seenIdx[normKey] = len(paths)
		paths = append(paths, subagentExtractedRepoPath{rel: rel, isDir: isDir})
		return true
	})
	slices.SortFunc(paths, func(a, b subagentExtractedRepoPath) int {
		return strings.Compare(a.rel, b.rel)
	})
	return paths, capped || seenCapExceeded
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

	scanByteCapExceeded := iterSubagentPromptTokens(prompts, func(raw string) bool {
		if stopped() {
			return false
		}
		if raw == "" || (!strings.ContainsAny(raw, `/\.:`) && !isSubagentBareManifestToken(raw)) {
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
		if isDir {
			display = rel + "/"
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
		matched := false
		if isDir {
			matched = matchesBlockedGlobDirForPlatform(matcher, rel, opts.Platform)
		} else {
			matched = matchesBlockedGlobForPlatform(matcher, rel, opts.Platform)
		}
		if !matched {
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
	})

	if inspectionCapExceeded {
		hits = append(hits, "<blocked_new_globs inspection budget exceeded>")
	}
	if scanByteCapExceeded && len(hits) == 0 {
		hits = append(hits, "<blocked_new_globs scan byte budget exceeded>")
	}
	slices.Sort(hits)
	return hits
}

func checkSubagentTypeCompatibility(subagentTypes []string, boundDomain string, cfg *config.Config) *requiredAllowOnce {
	if cfg == nil || boundDomain == "" || len(subagentTypes) == 0 {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Profile), "strict") && !cfg.RequireSpecialistSkills {
		return nil
	}
	bp := skills.BlueprintForDomain(boundDomain)
	for _, rawType := range subagentTypes {
		stLower := strings.ToLower(strings.TrimSpace(rawType))
		switch stLower {
		case "plan":
			switch boundDomain {
			case "architect", "coordinator", "product-owner", "business-analyst", "ux-designer", "project-manager":
				// Compatible planning domain.
			default:
				return &requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: fmt.Sprintf(
						"subagent type %q is incompatible with bound specialist domain %q; bind architect, coordinator, or a planning SDLC specialist (product-owner, business-analyst, ux-designer, project-manager)",
						prescreens.RedactSecretsInText(rawType),
						prescreens.RedactSecretsInText(boundDomain),
					),
				}
			}
		case "research", "explore":
			switch boundDomain {
			case "git-workflow", "documentation", "specialist-author", "debugger":
				return &requiredAllowOnce{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_domain_mismatch",
					reason: fmt.Sprintf(
						"subagent type %q cannot bind mutating workflow role %q; bind researcher, architect, refactoring, a read-only domain, or the matching subsystem stack specialist",
						prescreens.RedactSecretsInText(rawType),
						prescreens.RedactSecretsInText(boundDomain),
					),
				}
			default:
				if boundDomain != "researcher" && boundDomain != "architect" && boundDomain != "refactoring" &&
					bp.WriteAuthority != skills.WriteAuthorityScratchpadPropose &&
					bp.Kind != skills.DomainKindStack &&
					bp.Kind != skills.DomainKindCustom {
					return &requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: fmt.Sprintf(
							"subagent type %q is incompatible with bound specialist domain %q; bind researcher, architect, refactoring, a read-only domain, or a stack/custom specialist",
							prescreens.RedactSecretsInText(rawType),
							prescreens.RedactSecretsInText(boundDomain),
						),
					}
				}
			}
		}
	}
	return nil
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
	if subagentMessageTools[strings.ToLower(strings.TrimSpace(input.ToolName))] {
		return checkPreToolUseSubagentMessage(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, nonGitGlobal)
	}
	if isNonSpawnSwarmCall(input.ToolName, input.ToolInput) {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	if nonGitGlobal {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	labeledPrompts := extractLabeledStringFields(input.ToolInput, subagentPromptKeys)
	prompts := make([]string, 0, len(labeledPrompts))
	for _, lp := range labeledPrompts {
		prompts = append(prompts, lp.text)
	}
	taskTexts := extractSubagentTaskStrings(input.ToolInput)
	workers, workerCapExceeded, promptCapExceeded, rawWorkerPromptBytes := extractNestedSwarmWorkers(input.ToolInput)

	enforced := isSubagentBindingEnforced(cfg, nonGitGlobal)
	var repoDomains []string
	repoDomainsLoaded := false
	activeSubagentEval := !strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent")
	blockedNewActive := cfg.Mode == config.ModeProject && !nonGitGlobal && resolvedRoot != "" && len(cfg.Bar.BlockedNewGlobs) > 0

	if activeSubagentEval || blockedNewActive {
		if workerCapExceeded {
			rule := "subagent_domain_mismatch"
			action := sweepreceipt.AllowActionAll
			if !activeSubagentEval && blockedNewActive {
				rule = "blocked_new_globs"
				action = sweepreceipt.AllowActionProtectedFile
			}
			required := []requiredAllowOnce{{
				action: action,
				rule:   rule,
				reason: fmt.Sprintf(
					"subagent spawn blocked: nested swarm worker count exceeds the %d-worker safety limit; split swarm launches into smaller batches or grant a single-use '--action %s' exception via '%s'",
					maxSubagentSwarmWorkers,
					action,
					formatAllowOnceCmd(resolvedRoot, action),
				),
			}}
			return resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
		}
		totalScanBytes := rawWorkerPromptBytes
		for _, p := range prompts {
			totalScanBytes += len(p)
		}
		for _, t := range taskTexts {
			totalScanBytes += len(t)
		}
		if promptCapExceeded || totalScanBytes > maxSubagentPromptScanBytes {
			rule := "subagent_domain_mismatch"
			action := sweepreceipt.AllowActionAll
			if !activeSubagentEval && blockedNewActive {
				rule = "blocked_new_globs"
				action = sweepreceipt.AllowActionProtectedFile
			}
			required := []requiredAllowOnce{{
				action: action,
				rule:   rule,
				reason: fmt.Sprintf(
					"subagent spawn blocked: combined prompt and task payload (%d bytes) exceeds the %d-byte (1 MiB) subagent scan limit; shorten the subagent prompt/tasks or grant a single-use '--action %s' exception via '%s'",
					totalScanBytes,
					maxSubagentPromptScanBytes,
					action,
					formatAllowOnceCmd(resolvedRoot, action),
				),
			}}
			return resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
		}
	}

	var (
		required       []requiredAllowOnce
		archSpecReqs   []requiredAllowOnce
		advisoryLines  []string
		observedSpawns []resolvedWorkerModelTelemetry
		blockedNewReq  *requiredAllowOnce
	)
	if blockedNewActive {
		var scanTexts []string
		scanTexts = append(scanTexts, prompts...)
		scanTexts = append(scanTexts, taskTexts...)
		for _, w := range workers {
			scanTexts = append(scanTexts, w.prompts...)
			scanTexts = append(scanTexts, w.taskTexts...)
		}
		if blockedHits := matchSubagentBlockedNewPaths(scanTexts, resolvedRoot, effectiveCwd, cfg.Bar.BlockedNewGlobs, opts); len(blockedHits) > 0 {
			blockedNewReq = &requiredAllowOnce{
				action: sweepreceipt.AllowActionProtectedFile,
				rule:   "blocked_new_globs",
				reason: fmt.Sprintf(
					"subagent spawn blocked: prompt targets new path(s) matching bar.blocked_new_globs (%s); pause for explicit owner approval before spawning the subagent, then run '%s'",
					strings.Join(prescreens.RedactStringSlice(blockedHits), ", "),
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
				),
			}
		}
	}
	appendAdvisory := func(msg string) {
		if msg != "" && !slices.Contains(advisoryLines, msg) {
			advisoryLines = append(advisoryLines, msg)
		}
	}
	var (
		archSpecChecked bool
		archSpecBranch  string
		archSpecPresent bool
		archSpecErr     error
	)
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
			unitTexts, resolvedRoot, effectiveCwd, cfg, opts,
		)
		if reqAllow != nil {
			archSpecReqs = append(archSpecReqs, *reqAllow)
		} else {
			appendAdvisory(adv)
		}
	}

	if activeSubagentEval {
		if coordAck := checkCoordinatorAckPending(ctx, resolvedRoot, cfg, effectiveFormat, input, opts); coordAck != nil {
			required = append(required, *coordAck)
		}
	}

	// Always resolve bound skill metadata when prompts or nested worker prompts exist
	// (except under orchestration_mode = "single-agent", which disables specialist
	// binding/domain/model-floor guards while still enforcing locked bar.blocked_new_globs)
	// so Gate A-E invalid_specialist_skill runs across ALL profiles and model_routing
	// evaluates in BOTH Project Mode AND Global Mode whenever a single domain is bound.
	if activeSubagentEval {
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
		defer resolver.close()

		for _, u := range units {
			bound := resolver.resolveBoundInfo(ctx, u.prompts, u.taskTexts)
			if bound.invalidSkillReason != "" {
				return denyGuardDecision(cfg.Mode, event, "invalid_specialist_skill", bound.invalidSkillReason), nil
			}
			if bound.unsafeSkillReason != "" {
				return denyGuardDecision(cfg.Mode, event, "invalid_specialist_skill", bound.unsafeSkillReason), nil
			}

			if enforced {
				hasValidPrimaryAuthor := false
				if bound.boundDomain == "specialist-author" && len(bound.loadedDomains) == 1 {
					for _, lp := range u.labeledPrompts {
						if !isCompanionTaskKey(lp.key) && isValidSpecialistAuthorPrompt(resolver.rootHandle, lp.text, resolver.resolvedRoot, resolver.cfg, resolver.opts) {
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
						reason = "unbound delegated subagent spawn: bundled workflow skills (skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'stewardkit skills match'"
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
						reason: "unbound delegated subagent spawn: bundled workflow skills (skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'stewardkit skills match'",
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
				} else if bound.skillCapExceeded {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: fmt.Sprintf(
							"subagent specialist domain check limit exceeded: prompt referenced more than %d unique SKILL.md paths or task entries; bind exactly one specialist domain per subagent spawn",
							maxSubagentSkillPathChecks,
						),
					})
				} else if bound.boundDomain == "" {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: "subagent specialist binding resolved 0 valid specialist domains (reserved steward-* workflow skills or unresolved paths cannot satisfy specialist binding); bind a matched specialist SKILL.md",
					})
				} else {
					if bound.boundDomain == "git-workflow" {
						scanTexts := append(slices.Clone(u.prompts), u.taskTexts...)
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
					if typeMismatch := checkSubagentTypeCompatibility(u.types, bound.boundDomain, cfg); typeMismatch != nil {
						required = append(required, *typeMismatch)
					}
					floorAllow, floorAdvisory, tel := evaluateSubagentModelFloor(input, resolvedRoot, bound, u.models, effectiveFormat, cfg)
					if tel != nil {
						observedSpawns = append(observedSpawns, *tel)
					}
					if floorAllow != nil {
						required = append(required, *floorAllow)
					} else {
						appendAdvisory(floorAdvisory)
					}
					if isArchitectSpecCodingDomain(bound.boundDomain) && !isReadOnlyRuntimeSubagentType(u.runtimeTypes) {
						unitTexts := append(slices.Clone(u.prompts), u.taskTexts...)
						maybeCheckArchitectSpec(architectSpecEvalCodingSpawn, unitTexts)
					}
				}
			} else {
				// Non-enforced binding (require_specialist_skills = false): allow unbound prompts
				// cleanly, fail closed on exceeded skill path inspection budget, preserve Project
				// Mode non-light explicit-skill subagent_domain_mismatch checks, and evaluate
				// model floor/advisory + architect spec gates.
				projectExplicitMismatch := cfg.Mode == config.ModeProject && !strings.EqualFold(strings.TrimSpace(cfg.Profile), "light")
				if bound.skillCapExceeded {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: fmt.Sprintf(
							"subagent specialist domain check limit exceeded: prompt referenced more than %d unique SKILL.md paths or task entries; bind exactly one specialist domain per subagent spawn",
							maxSubagentSkillPathChecks,
						),
					})
				} else if projectExplicitMismatch && bound.explicitReservedStewardRef {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: "subagent domain mismatch blocked: bundled workflow skills (skills/steward-*/SKILL.md) cannot be used as specialist bindings; bind a matched specialist SKILL.md via 'stewardkit skills match'",
					})
				} else if projectExplicitMismatch && len(bound.loadedDomains) >= 2 {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: fmt.Sprintf(
							"subagent domain bundling blocked: prompt binds multiple specialist domains (%s); bind exactly one specialist domain per subagent spawn and delegate other domains separately",
							strings.Join(prescreens.RedactStringSlice(bound.loadedDomains), ", "),
						),
					})
				} else if projectExplicitMismatch && bound.explicitLoadedSkillRef && bound.boundDomain == "" {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionAll,
						rule:   "subagent_domain_mismatch",
						reason: "subagent specialist binding resolved 0 valid specialist domains (reserved steward-* workflow skills or unresolved paths cannot satisfy specialist binding); bind a matched specialist SKILL.md",
					})
				} else {
					if projectExplicitMismatch && bound.boundDomain == "git-workflow" {
						scanTexts := append(slices.Clone(u.prompts), u.taskTexts...)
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
					for _, dom := range bound.loadedDomains {
						if typeMismatch := checkSubagentTypeCompatibility(u.types, dom, cfg); typeMismatch != nil {
							required = append(required, *typeMismatch)
							break
						}
					}
					floorAllow, floorAdvisory, tel := evaluateSubagentModelFloor(input, resolvedRoot, bound, u.models, effectiveFormat, cfg)
					if tel != nil {
						observedSpawns = append(observedSpawns, *tel)
					}
					if floorAllow != nil {
						required = append(required, *floorAllow)
					} else {
						appendAdvisory(floorAdvisory)
					}
					if mode, ok := classifyNonEnforcedSubagentArchitectSpecMode(bound.loadedDomains, u.types, u.runtimeTypes); ok {
						unitTexts := append(slices.Clone(u.prompts), u.taskTexts...)
						maybeCheckArchitectSpec(mode, unitTexts)
					}
				}
			}
		}
	}

	if blockedNewReq != nil {
		required = append(required, *blockedNewReq)
	}
	if len(archSpecReqs) > 0 {
		required = append(required, archSpecReqs...)
	}

	if len(required) == 0 {
		recordObservedSubagentSpawns(ctx, resolvedRoot, cfg, opts, observedSpawns)
		if len(advisoryLines) > 0 {
			return allowGuardDecision(cfg.Mode, event, "", strings.Join(advisoryLines, "\n"), false), nil
		}
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	dec, err := resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
	if err == nil && dec != nil && dec.Decision == GuardDecisionAllow {
		recordObservedSubagentSpawns(ctx, resolvedRoot, cfg, opts, observedSpawns)
		for _, tel := range observedSpawns {
			bindingLine := formatVerifiedSpawnBinding(tel)
			if bindingLine != "" {
				alreadyPresent := false
				for _, existing := range advisoryLines {
					if existing == bindingLine || strings.Contains(existing, bindingLine) {
						alreadyPresent = true
						break
					}
				}
				if !alreadyPresent {
					appendAdvisory(bindingLine)
				}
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
	workers, _, _, _ := extractNestedSwarmWorkers(input.ToolInput)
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
	totalEvalPrompts := 0
	for _, unit := range evalUnits {
		totalEvalPrompts += len(unit)
	}
	if totalEvalPrompts > 0 && totalEvalPrompts <= maxSubagentSkillPathChecks {
		allAuthoring := true
		for _, unit := range evalUnits {
			validAuthor := make([]bool, len(unit))
			hasValidPrimaryAuthor := false
			for i, lp := range unit {
				validAuthor[i] = isValidSpecialistAuthorPrompt(nil, lp.text, resolvedRoot, cfg, opts)
				if validAuthor[i] && !isCompanionTaskKey(lp.key) {
					hasValidPrimaryAuthor = true
				}
			}
			for i, lp := range unit {
				if validAuthor[i] {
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

func collectShellRedirectTarget(n *syntax.Redirect, st *shellParseState) {
	if n == nil || n.Word == nil || st.truncated {
		return
	}
	switch n.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
	default:
		return
	}
	if len(st.configTamperTargets) >= maxGuardResolvedPaths {
		st.markTruncated("shell config tamper target limit exceeded")
		return
	}
	if !chargeWordNodes(n.Word, st) {
		return
	}
	target := strings.TrimSpace(evalStaticWord(n.Word, st))
	if target != "" {
		st.configTamperTargets = append(st.configTamperTargets, target)
	}
}

func collectShellConfigWriteCmdTargets(bin string, args []string, st *shellParseState) {
	switch bin {
	case "tee", "cp", "mv", "sed", "touch", "truncate", "rm":
	default:
		return
	}
	for _, arg := range args {
		if len(st.configTamperTargets) >= maxGuardResolvedPaths {
			st.markTruncated("shell config tamper target limit exceeded")
			return
		}
		if arg == "" || strings.HasPrefix(arg, "-") {
			continue
		}
		lower := strings.ToLower(arg)
		if strings.Contains(lower, ".stewardkit.local.toml") || strings.Contains(lower, "config.toml") {
			st.configTamperTargets = append(st.configTamperTargets, arg)
		}
	}
}

func checkStewardkitAgentAllowOnce(args []string, resolvedRoot string, cfg *config.Config, event string) *GuardDecision {
	parsed := parseStewardkitCommand(args)
	if parsed.help || len(parsed.positionals) < 2 {
		return nil
	}
	if !strings.EqualFold(parsed.positionals[0], "hooks") || !strings.EqualFold(parsed.positionals[1], "allow-once") {
		return nil
	}
	if cfg != nil && cfg.Hygiene.AllowAgentAllowOnce {
		return nil
	}
	mode := config.ModeProject
	if cfg != nil && cfg.Mode != "" {
		mode = cfg.Mode
	}
	return denyGuardDecision(
		mode,
		event,
		"agent_allow_once_blocked",
		fmt.Sprintf(
			"running 'stewardkit hooks allow-once' inside an agent tool call is blocked by policy (hygiene.allow_agent_allow_once = false); run '%s' directly in the owner's terminal, or opt in via personal/local [stewardkit.hygiene].allow_agent_allow_once = true in ~/.config/stewardkit/config.toml or .stewardkit.local.toml",
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionAll),
		),
	)
}

func normalizeTargetForExactMatch(rawTarget, resolvedRoot, effectiveCwd, tildeHome, platform string) string {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return ""
	}
	expanded, err := expandGuardUserPath(trimmed, tildeHome)
	if err != nil || strings.ContainsRune(expanded, 0) {
		return ""
	}
	base := effectiveCwd
	if base == "" {
		base = resolvedRoot
	}
	var candidate string
	if isWinPlatform(platform) {
		built, _, _, handled := buildWinTargetCandidate(resolvedRoot, base, expanded)
		if handled {
			return ""
		}
		candidate = built
	} else if !filepath.IsAbs(expanded) {
		if base == "" {
			return ""
		}
		candidate = fsutil.JoinPreservingRawSegments(base, fsutil.SplitRawSegmentsOS(expanded))
	} else {
		candidate = expanded
	}
	return canonicalizePathForPlatform(candidate, platform)
}

func isSimpleRelativeLeaf(raw string) bool {
	if raw == "" || raw == "." || raw == ".." {
		return false
	}
	if strings.HasSuffix(raw, ".") || strings.HasSuffix(raw, " ") {
		return false
	}
	return !strings.ContainsAny(raw, "/\\:\x00~")
}

func normalizeWinNTFSSegment(seg string) string {
	if seg == "" || seg == "." || seg == ".." {
		return seg
	}
	seg, _, _ = strings.Cut(seg, ":")
	return strings.TrimRight(seg, ". ")
}

func normalizeWinNTFSRelSegments(p string) string {
	segs := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i, seg := range segs {
		segs[i] = normalizeWinNTFSSegment(seg)
	}
	return strings.Join(segs, "/")
}

func normalizeWinNTFSPathForMatch(p string) string {
	s := stripWinExtendedPrefixNorm(strings.ReplaceAll(p, `\`, "/"))
	vol, rest := splitWinVolumeAndRest(s)
	return vol + normalizeWinNTFSRelSegments(rest)
}

func winNTFSSegmentsEqual(a, b string) bool {
	na, nb := normalizeWinNTFSSegment(a), normalizeWinNTFSSegment(b)
	return na != "" && strings.EqualFold(na, nb)
}

func matchesBlockedGlobForPlatform(matcher *gitutil.BlockedGlobMatcher, cand, platform string) bool {
	return matcher.Match(cand) || (isWinPlatform(platform) && matcher.Match(normalizeWinNTFSRelSegments(cand)))
}

func matchesBlockedGlobDirForPlatform(matcher *gitutil.BlockedGlobMatcher, dirRel, platform string) bool {
	return matcher.MatchDir(dirRel) || (isWinPlatform(platform) && matcher.MatchDir(normalizeWinNTFSRelSegments(dirRel)))
}

func checkConfigAntiTamperTargets(
	targets []string,
	resolvedRoot, effectiveCwd, tildeHome string,
	cfg *config.Config,
	event string,
	opts GuardOptions,
) *GuardDecision {
	if len(targets) == 0 {
		return nil
	}
	mode := config.ModeProject
	if cfg != nil && cfg.Mode != "" {
		mode = cfg.Mode
	}
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	winPlat := isWinPlatform(opts.Platform)

	userCfgRaw, _ := config.UserConfigPath(config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	normUserCfg := ""
	if strings.TrimSpace(userCfgRaw) != "" {
		if canEvalHostSymlinksForPlatform(opts.Platform) {
			normUserCfg = canonicalizeStoreDirForMatch(userCfgRaw)
		} else {
			normUserCfg = filepath.Clean(userCfgRaw)
		}
		if winPlat {
			normUserCfg = normalizeWinNTFSPathForMatch(normUserCfg)
		}
	}

	userCfgInsideRoot := false
	if resolvedRoot != "" && normUserCfg != "" {
		_, userCfgInsideRoot = containmentRelativePath(resolvedRoot, normUserCfg, opts.Platform)
	}
	canFastLeafLstat := resolvedRoot != "" &&
		(effectiveCwd == "" || effectiveCwd == resolvedRoot) &&
		canEvalHostSymlinksForPlatform(opts.Platform)

	checkedCount, checkedBytes := 0, 0
	for _, rawTarget := range targets {
		if !chargeResolvedPath(&checkedCount, &checkedBytes, len(effectiveCwd)+1+len(rawTarget)) {
			return denyGuardDecision(mode, event, "invalid_target_path", "target path resolution limit exceeded")
		}
		var normTarget string
		var insideRoot, unres bool
		if resolvedRoot != "" {
			var resolvedTarget, rel string
			trimmed := strings.TrimSpace(rawTarget)
			fastResolved := false
			if canFastLeafLstat && isSimpleRelativeLeaf(trimmed) {
				cand := filepath.Join(resolvedRoot, trimmed)
				if _, err := os.Lstat(cand); os.IsNotExist(err) {
					resolvedTarget = cand
					rel = trimmed
					insideRoot = true
					fastResolved = true
				}
			}
			if !fastResolved {
				resolvedTarget, rel, insideRoot, unres = resolveTargetNormalizedPath(resolvedRoot, effectiveCwd, rawTarget, tildeHome, opts.Platform)
			}
			if !unres && resolvedTarget != "" {
				normTarget = filepath.Clean(resolvedTarget)
			}
			if insideRoot && !unres && pathMatchesProtectedEntry(rel, config.LocalConfigFilename, caseInsensitive, opts.Platform) {
				return denyGuardDecision(
					mode,
					event,
					"git_hook_bypass",
					`direct agent modification of personal/local config "`+config.LocalConfigFilename+`" is forbidden by StewardKit anti-tamper policy`,
				)
			}
			if lexRel, lexInside := lexicalPreToolUseRelPath(resolvedRoot, effectiveCwd, rawTarget, tildeHome, opts.Platform); lexInside &&
				pathMatchesProtectedEntry(lexRel, config.LocalConfigFilename, caseInsensitive, opts.Platform) {
				return denyGuardDecision(
					mode,
					event,
					"git_hook_bypass",
					`direct agent modification of personal/local config "`+config.LocalConfigFilename+`" is forbidden by StewardKit anti-tamper policy`,
				)
			}
		}
		if normUserCfg != "" {
			if insideRoot && !unres && !userCfgInsideRoot {
				continue
			}
			normCand := normTarget
			if normCand == "" {
				normCand = normalizeTargetForExactMatch(rawTarget, resolvedRoot, effectiveCwd, tildeHome, opts.Platform)
			}
			if normCand != "" {
				if winPlat {
					normCand = normalizeWinNTFSPathForMatch(normCand)
				}
				if rel, inside := containmentRelativePath(normUserCfg, normCand, opts.Platform); inside && rel == "" {
					return denyGuardDecision(
						mode,
						event,
						"git_hook_bypass",
						"direct agent modification of user-level StewardKit config.toml is forbidden by StewardKit anti-tamper policy",
					)
				}
			}
		}
	}
	return nil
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

func checkEveryCommitPRReceipt(
	ctx context.Context,
	shellCmds []parsedShellCmd,
	resolvedRoot string,
	cfg *config.Config,
	opts GuardOptions,
	nonGitGlobal bool,
) []requiredAllowOnce {
	if nonGitGlobal || resolvedRoot == "" || cfg == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		return nil
	}
	hasDeliveryPR := false
	baseRef := ""
	for _, sc := range shellCmds {
		if sc.bin == "gh" {
			if ok, cmdBase := parseEveryCommitPRDeliveryCommand(sc.rawArgs); ok {
				hasDeliveryPR = true
				if baseRef == "" && cmdBase != "" {
					baseRef = cmdBase
				}
			}
		}
	}
	if !hasDeliveryPR {
		return nil
	}
	if baseRef == "" {
		if opts.Env != nil {
			baseRef = strings.TrimSpace(opts.Env["STEWARDKIT_BASE_REF"])
		} else {
			baseRef = strings.TrimSpace(os.Getenv("STEWARDKIT_BASE_REF"))
		}
	}
	vRes, err := sweepreceipt.VerifyReceipt(ctx, resolvedRoot, sweepreceipt.VerifyOptions{
		BaseRef:  baseRef,
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err == nil && vRes != nil && vRes.OK {
		return nil
	}
	detail := "sweep receipt is missing or unclean"
	if err != nil {
		detail = prescreens.RedactSecretsInText(err.Error())
	} else if vRes != nil && len(vRes.Issues) > 0 {
		detail = strings.Join(prescreens.RedactStringSlice(vRes.Issues), "; ")
	}
	return []requiredAllowOnce{{
		action: sweepreceipt.AllowActionGitMutate,
		rule:   "sweep_receipt_unverified",
		reason: fmt.Sprintf(
			"PR delivery blocked under git.push_policy=\"every-commit\": %s; complete a clean review sweep ('stewardkit sweep-prep' + 'stewardkit sweep-stamp') or grant a single-use exception via '%s'",
			detail,
			formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionGitMutate),
		),
	}}
}

func isCanonicalCodeFile(rel string) bool {
	if testparsers.MatchesTestPath(rel) {
		return true
	}
	ext := strings.ToLower(path.Ext(rel))
	return ext != "" && canonicalCodeSourceExts[ext]
}

func relMatchesPathOrSubtree(rel, target string, caseInsensitive bool) bool {
	if target == "" {
		return false
	}
	if caseInsensitive {
		return strings.EqualFold(rel, target) ||
			(len(rel) > len(target) && strings.EqualFold(rel[:len(target)], target) && rel[len(target)] == '/')
	}
	return rel == target || strings.HasPrefix(rel, target+"/")
}

func isDocsOnlyForbiddenSingle(rel string, cfg *config.Config, caseInsensitive bool, platform string) bool {
	if isCanonicalCodeFile(rel) {
		return true
	}
	norm := normalizeConfigRelPath(strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/"), platform)
	if norm == "" {
		return false
	}
	lowerNorm := strings.ToLower(norm)
	if strings.EqualFold(path.Base(norm), ".stewardkit.toml") {
		return true
	}
	if lowerNorm == ".github/workflows" || strings.HasPrefix(lowerNorm, ".github/workflows/") {
		return true
	}
	if _, ok := extractRepoSpecialistDomain(norm, cfg, caseInsensitive, platform); ok {
		return true
	}
	if cfg != nil && cfg.Mode != config.ModeProject {
		if lowerNorm == ".stewardkit" || strings.HasPrefix(lowerNorm, ".stewardkit/") {
			return true
		}
		if findings := normalizeConfigRelPath(cfg.Docs.Findings, platform); findings != "" {
			if relMatchesPathOrSubtree(norm, findings, caseInsensitive) {
				return true
			}
		}
		if nitsDir := normalizeConfigRelPath(cfg.Docs.NitsDir, platform); nitsDir != "" {
			if relMatchesPathOrSubtree(norm, nitsDir, caseInsensitive) {
				return true
			}
		}
	}
	return false
}

func isDocsOnlyForbiddenPath(rel string, cfg *config.Config, caseInsensitive bool, platform string) bool {
	if isDocsOnlyForbiddenSingle(rel, cfg, caseInsensitive, platform) {
		return true
	}
	if isWinPlatform(platform) {
		if norm := normalizeWinNTFSRelSegments(rel); norm != rel {
			return isDocsOnlyForbiddenSingle(norm, cfg, caseInsensitive, platform)
		}
	}
	return false
}

func stewardkitSyncBackfillFlag(rawArgs []string) (bool, string) {
	backfillConfig := false
	backfillHarnesses := false
	for i := 0; i < len(rawArgs); i++ {
		tok := rawArgs[i]
		if tok == "--" {
			break
		}
		lower := strings.ToLower(tok)
		switch lower {
		case "--backfill-config":
			backfillConfig = true
			continue
		case "--backfill-harnesses":
			backfillHarnesses = true
			continue
		}
		if rawName, val, hasEq := strings.Cut(tok, "="); hasEq {
			if strings.EqualFold(rawName, "--backfill-config") {
				backfillConfig = parseStewardkitBoolFlagVal(val)
				continue
			}
			if strings.EqualFold(rawName, "--backfill-harnesses") {
				backfillHarnesses = parseStewardkitBoolFlagVal(val)
				continue
			}
		}
		if stewardkitValueFlags[tok] || (strings.HasPrefix(tok, "--") && stewardkitValueFlags[lower]) {
			if i+1 < len(rawArgs) {
				i++
			}
		}
	}
	if backfillHarnesses {
		return true, "stewardkit sync --backfill-harnesses"
	}
	if backfillConfig {
		return true, "stewardkit sync --backfill-config"
	}
	return false, ""
}

func isDocsOnlyBlockedStewardkitCmd(sc parsedShellCmd, cfg *config.Config, opts GuardOptions) (bool, string) {
	if sc.bin != "stewardkit" {
		return false, ""
	}
	cls := classifyStewardkitCommand(sc, cfg, opts)
	if !cls.repoWriting && (cfg == nil || cfg.Mode == config.ModeProject || !classifyStewardkitCommand(sc, nil, opts).repoWriting) {
		return false, ""
	}
	parsed := parseStewardkitCommand(sc.rawArgs)
	if len(parsed.positionals) == 0 {
		return true, "stewardkit"
	}
	sub := strings.ToLower(parsed.positionals[0])
	cmdLabel := "stewardkit " + sub
	if len(parsed.positionals) >= 2 {
		cmdLabel = "stewardkit " + sub + " " + strings.ToLower(parsed.positionals[1])
	}
	if cfg != nil && cfg.Mode != config.ModeProject {
		if (sub == "findings" || sub == "nits") &&
			!cls.repoWriting &&
			strings.EqualFold(strings.TrimSpace(cfg.Projectless.StateMode), "external") &&
			strings.TrimSpace(parsed.nitsDir) == "" {
			return false, ""
		}
		return true, cmdLabel
	}
	switch sub {
	case "findings", "nits", "check-tests":
		return false, ""
	case "sync":
		if blocked, label := stewardkitSyncBackfillFlag(sc.rawArgs); blocked {
			return true, label
		}
		return false, ""
	case "skills":
		if len(parsed.positionals) >= 2 && strings.EqualFold(parsed.positionals[1], "sync-metadata") {
			return false, ""
		}
		return true, cmdLabel
	default:
		return true, cmdLabel
	}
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

func resolveBranchPureFS(resolvedRoot string) (gitRoot, branch string) {
	gitTop := gitutil.FindGitRootPureFS(resolvedRoot)
	if strings.TrimSpace(gitTop) == "" {
		return "", ""
	}
	gitRoots := resolveGuardGitControlRoots(gitTop)
	if strings.TrimSpace(gitRoots.gitRoot) == "" {
		return "", ""
	}
	var (
		headLine string
		ok       bool
	)
	if gitRoots.gitDir == "" {
		raw, err := fsutil.ReadRegularUTF8InRoot(gitRoots.gitRoot, ".git/HEAD", maxGitPointerFileBytes)
		if err != nil {
			return gitRoots.gitRoot, ""
		}
		line, _, _ := strings.Cut(raw, "\n")
		headLine = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		ok = true
	} else {
		headLine, ok = readBoundedGitPointerLine(gitRoots.gitDir, "HEAD")
	}
	if !ok || len(headLine) < 4 || !strings.EqualFold(headLine[:4], "ref:") {
		return gitRoots.gitRoot, ""
	}
	target := strings.TrimLeft(headLine[4:], " \t")
	const headsPrefix = "refs/heads/"
	if !strings.HasPrefix(target, headsPrefix) {
		return gitRoots.gitRoot, ""
	}
	branchName := strings.TrimRight(target[len(headsPrefix):], " \t")
	if branchName == "" || gitutil.ValidateGitRef(branchName) != nil {
		return gitRoots.gitRoot, ""
	}
	return gitRoots.gitRoot, branchName
}

func isNonDocCodeOrConfigPath(rel string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(strings.ReplaceAll(rel, `\`, "/")), "/"))
	if norm == "" {
		return false
	}
	if norm == "docs" || strings.HasPrefix(norm, "docs/") {
		return false
	}
	ext := path.Ext(norm)
	switch ext {
	case ".md", ".markdown", ".txt", ".rst":
		return false
	}
	if isCanonicalCodeFile(norm) {
		return true
	}
	if ext != "" && subagentKnownSourceExts[ext] {
		return true
	}
	if strings.HasPrefix(norm, ".github/workflows/") {
		return true
	}
	switch path.Base(norm) {
	case "go.mod", "go.sum", "package.json", "cargo.toml", "pyproject.toml", "makefile", "dockerfile", ".stewardkit.toml":
		return true
	}
	switch ext {
	case ".toml", ".yaml", ".yml", ".json", ".proto", ".graphql", ".gql", ".sql", ".prisma":
		return true
	}
	return false
}

func evaluateArchitectSpecScope(
	prompts []string,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	opts GuardOptions,
) (multiOrBoundary, anyCodeOrConfig bool, triggers []string) {
	paths, capped := extractSubagentPromptRepoPaths(prompts, resolvedRoot, effectiveCwd, opts)
	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	var (
		blockedMatcher *gitutil.BlockedGlobMatcher
		ratchetMatcher *gitutil.BlockedGlobMatcher
		secMatcher     *gitutil.BlockedGlobMatcher
	)
	if cfg != nil {
		if len(cfg.Bar.BlockedNewGlobs) > 0 {
			blockedMatcher = gitutil.CompileBlockedStagedGlobs(cfg.Bar.BlockedNewGlobs)
		}
		if len(cfg.Bar.RatchetNoGrowthGlobs) > 0 {
			ratchetMatcher = gitutil.CompileBlockedStagedGlobs(cfg.Bar.RatchetNoGrowthGlobs)
		}
		if len(cfg.Bar.SecurityAuditPaths) > 0 {
			secMatcher = gitutil.CompileBlockedStagedGlobs(cfg.Bar.SecurityAuditPaths)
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
	matchesGlob := func(m *gitutil.BlockedGlobMatcher, p subagentExtractedRepoPath) bool {
		if m == nil {
			return false
		}
		if matchesBlockedGlobForPlatform(m, p.rel, opts.Platform) {
			return true
		}
		return p.isDir && matchesBlockedGlobDirForPlatform(m, p.rel, opts.Platform)
	}
	secPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		if p.isDir {
			secPaths = append(secPaths, p.rel+"/"+subagentDirProbeFile)
		} else {
			secPaths = append(secPaths, p.rel)
		}
	}
	secTriggers := skills.DetectSecuritySurfaces(secPaths, "", "")
	secHitPaths := make(map[string]bool, len(secTriggers))
	for _, tr := range secTriggers {
		secHitPaths[tr.Path] = true
	}
	for i, p := range paths {
		display := p.rel
		if p.isDir {
			display = p.rel + "/"
		}
		if !p.isDir && isNonDocCodeOrConfigPath(p.rel) {
			codeOrConfigCount++
		}
		if cfg != nil {
			for _, pf := range cfg.Bar.ProtectedFiles {
				if pathMatchesProtectedEntry(p.rel, pf, caseInsensitive, opts.Platform) {
					hasBoundary = true
					addTrigger("protected_file:" + sanitizeGuardAdvisoryInline(display))
					break
				}
			}
			if matchesGlob(blockedMatcher, p) {
				hasBoundary = true
				addTrigger("blocked_new_glob:" + sanitizeGuardAdvisoryInline(display))
			}
			if matchesGlob(ratchetMatcher, p) {
				hasBoundary = true
				addTrigger("ratchet_no_growth:" + sanitizeGuardAdvisoryInline(display))
			}
			if matchesGlob(secMatcher, p) {
				hasBoundary = true
				addTrigger("security_audit_path:" + sanitizeGuardAdvisoryInline(display))
			}
		}
		if skills.IsArchitectHubPath(p.rel) {
			hasBoundary = true
			addTrigger("hub_path:" + sanitizeGuardAdvisoryInline(display))
		}
		if secHitPaths[secPaths[i]] {
			hasBoundary = true
			addTrigger("security_surface:" + sanitizeGuardAdvisoryInline(display))
		}
	}
	if codeOrConfigCount >= 2 {
		addTrigger("multi_file_change")
	}
	if capped {
		hasBoundary = true
		addTrigger("scan_cap_exceeded")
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
	archHandoff := strings.ToLower(strings.TrimSpace(cfg.Specialists.ArchitectHandoff))
	if archHandoff == "" {
		archHandoff = strings.ToLower(strings.TrimSpace(config.ProfileDefaultsFor(cfg.Profile).SpecialistsArchitectHandoff))
	}
	return archHandoff
}

func isArchitectSpecGateActive(resolvedRoot string, cfg *config.Config, nonGitGlobal bool) (bool, string) {
	if cfg == nil || cfg.Mode == config.ModeExcluded || nonGitGlobal || resolvedRoot == "" {
		return false, "off"
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") ||
		strings.EqualFold(strings.TrimSpace(cfg.OrchestrationMode), "single-agent") {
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
	gitRoot, branch := resolveBranchPureFS(resolvedRoot)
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
	architectSpecEvalMessage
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
	// Pass 1: fail-closed coding-first classification across ALL subagentTypes (runtime + label).
	for _, st := range subagentTypes {
		if isArchitectSpecCodingDomain(st) {
			return architectSpecEvalCodingSpawn, true
		}
	}
	// Pass 2: skip non-coding runtime types ONLY when runtimeTypes has >= 1 non-empty entry
	// AND every non-empty entry is explore/plan/research or a non-coding canonical domain.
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
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	opts GuardOptions,
) (reqAllow *requiredAllowOnce, advisory string) {
	if branch == "" {
		return nil, ""
	}
	safeBranch := sanitizeGuardAdvisoryInline(branch)
	multiOrBoundary, anyCodeOrConfig, triggers := evaluateArchitectSpecScope(prompts, resolvedRoot, effectiveCwd, cfg, opts)
	isAlways := archHandoff == "always"
	var shouldBlock, emitAdvisory bool
	switch mode {
	case architectSpecEvalCodingSpawn:
		shouldBlock = isAlways || multiOrBoundary
		emitAdvisory = true
	case architectSpecEvalGenericSpawn:
		shouldBlock = (isAlways && anyCodeOrConfig) || (!isAlways && multiOrBoundary)
		emitAdvisory = anyCodeOrConfig
	case architectSpecEvalMessage:
		shouldBlock = (isAlways && anyCodeOrConfig) || (!isAlways && multiOrBoundary)
		emitAdvisory = false
	}
	if specErr != nil {
		safeErr := sanitizeGuardAdvisoryInline(specErr.Error())
		if shouldBlock {
			return &requiredAllowOnce{
				action: sweepreceipt.AllowActionArchitectSpec,
				rule:   "architect_spec_missing",
				reason: fmt.Sprintf(
					"Architect Spec gate blocked on branch %q: unable to inspect external Architect Spec store (%s); repair the store, run 'stewardkit spec save --file <scratchpad>', or grant a single-use exception via '%s'",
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
				"Architect Spec required on branch %q before delegating this change%s; engage architect and run 'stewardkit spec save --file <scratchpad>' first, or grant a single-use exception via '%s'",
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
		"Architect Spec advisory: no Architect Spec is registered on branch %q; for multi-file/feature work, run 'stewardkit spec save --file <scratchpad>' first (ignore for trivial 1-file fixes).",
		safeBranch,
	)
}

func checkPreToolUseSubagentMessage(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	nonGitGlobal bool,
) (*GuardDecision, error) {
	if nonGitGlobal {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	labeledPrompts := extractLabeledStringFields(input.ToolInput, subagentPromptKeys)
	prompts := make([]string, 0, len(labeledPrompts))
	for _, lp := range labeledPrompts {
		prompts = append(prompts, lp.text)
	}
	taskTexts := extractSubagentTaskStrings(input.ToolInput)
	scanTexts := make([]string, 0, len(prompts)+len(taskTexts))
	scanTexts = append(scanTexts, prompts...)
	scanTexts = append(scanTexts, taskTexts...)

	isAuthenticatedWorker := strings.TrimSpace(input.AgentType) != "" ||
		(input.antigravityFormat && isAntigravityNonLeadWorker(opts.Env, input.ConversationID, true))

	blockedNewActive := cfg.Mode == config.ModeProject && !nonGitGlobal && resolvedRoot != "" && len(cfg.Bar.BlockedNewGlobs) > 0
	archActive, archHandoff := isArchitectSpecGateActive(resolvedRoot, cfg, nonGitGlobal)

	// R4-3 (OD-1 Option A): strictly separate isWorkerReply (authenticated worker or
	// leading "Loaded skill:" prefix -> immediate allow) from skipSpecForNonCoding
	// (valid/safe non-coding SKILL.md target -> skip ONLY architect_spec_missing,
	// never blocked_new_globs).
	isWorkerReply := isAuthenticatedWorker
	if !isWorkerReply && len(scanTexts) > 0 {
		for _, t := range scanTexts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "loaded skill:") {
				isWorkerReply = true
				break
			}
		}
	}
	if isWorkerReply {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	var required []requiredAllowOnce
	if blockedNewActive {
		if blockedHits := matchSubagentBlockedNewPaths(scanTexts, resolvedRoot, effectiveCwd, cfg.Bar.BlockedNewGlobs, opts); len(blockedHits) > 0 {
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionProtectedFile,
				rule:   "blocked_new_globs",
				reason: fmt.Sprintf(
					"subagent message blocked: message targets new path(s) matching bar.blocked_new_globs (%s); pause for explicit owner approval before delegating, then run '%s'",
					strings.Join(prescreens.RedactStringSlice(blockedHits), ", "),
					formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
				),
			})
		}
	}

	if archActive && len(scanTexts) > 0 {
		archBranch, archHasSpec, archSpecErr := checkArchitectSpecState(resolvedRoot, cfg, opts)
		if !archHasSpec || archSpecErr != nil {
			skipSpecForNonCoding := false
			hasSkillCandidate := false
			for _, t := range scanTexts {
				if lastSkillMDSuffixEnd(t) >= 0 {
					hasSkillCandidate = true
					break
				}
			}
			if hasSkillCandidate {
				resolver := newSubagentSkillResolver(resolvedRoot, cfg, opts)
				bound := resolver.resolveBoundInfo(ctx, prompts, taskTexts)
				resolver.close()
				if bound.invalidSkillReason == "" && bound.unsafeSkillReason == "" && !bound.skillCapExceeded && len(bound.loadedDomains) > 0 {
					hasCodingDomain := false
					for _, dom := range bound.loadedDomains {
						if isArchitectSpecCodingDomain(dom) {
							hasCodingDomain = true
							break
						}
					}
					if !hasCodingDomain {
						skipSpecForNonCoding = true
					}
				}
			}
			if !skipSpecForNonCoding {
				if reqAllow, _ := evaluateArchitectSpecBlockOrAdvisory(
					archBranch, archSpecErr, archHandoff, architectSpecEvalMessage,
					scanTexts, resolvedRoot, effectiveCwd, cfg, opts,
				); reqAllow != nil {
					required = append(required, *reqAllow)
				}
			}
		}
	}

	if len(required) == 0 {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	return resolveRequiredAllowOnce(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, required, "grant")
}

func classifyStewardkitUserConfig(parsed parsedStewardkitCmd, _ *config.Config, opts GuardOptions) stewardkitClassification {
	if len(parsed.positionals) < 2 || !strings.EqualFold(parsed.positionals[1], "set-tier") {
		return stewardkitClassification{}
	}
	var cls stewardkitClassification
	tildeHome := resolveFirstTildeHome(opts)
	baseHome := strings.TrimSpace(parsed.homeFlag)
	if baseHome != "" {
		if expanded, err := expandGuardUserPath(baseHome, tildeHome); err == nil {
			baseHome = expanded
		}
	} else {
		baseHome = tildeHome
		if ucPath, err := config.UserConfigPath(config.ResolveOptions{Env: opts.Env, Platform: opts.Platform}); err == nil && strings.TrimSpace(ucPath) != "" {
			cls.addConditionalTarget(ucPath)
		}
	}
	if baseHome != "" {
		cls.addConditionalTarget(baseHome)
		userRel := ".config/stewardkit/config.toml"
		if isWinPlatform(opts.Platform) {
			userRel = "AppData/Roaming/stewardkit/config.toml"
		}
		cls.addConditionalTarget(fsutil.JoinPreservingRaw(baseHome, userRel))
	}
	return cls
}

func isMutatingStewardkitUserConfigSetTier(sc parsedShellCmd) bool {
	if sc.bin != "stewardkit" {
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
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) []requiredAllowOnce {
	agentType := strings.TrimSpace(input.AgentType)
	if agentType == "" || nonGitGlobal || resolvedRoot == "" || cfg == nil {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Profile), "strict") && !cfg.RequireSpecialistSkills {
		return nil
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
			return []requiredAllowOnce{{
				action: sweepreceipt.AllowActionAll,
				rule:   "subagent_write_authority",
				reason: fmt.Sprintf(
					"subagent write authority violation: read-only agent %q cannot edit repository files or run mutating git/PR/user-config commands (use scratchpad/read-only inspection only)",
					safeAgent,
				),
			}}
		}
		return nil
	}

	// 2. git-workflow: git/PR lifecycle only, no repo file edits, repo-writing commands, or user-config mutations.
	if agentLower == "git-workflow" {
		if len(insideRepoPaths) > 0 || hasRepoWriteCmd || hasUserConfigSetTier {
			return []requiredAllowOnce{{
				action: sweepreceipt.AllowActionAll,
				rule:   "subagent_write_authority",
				reason: "subagent write authority violation: git-workflow agent cannot edit repository files or run repo-writing/user-config commands; delegate content edits to a matched domain specialist",
			}}
		}
		return nil
	}

	// 3. WriteAuthorityDocsOnly canonical domains: no git/PR mutations, no canonical code/test,
	// config/workflow/specialist, or Global Mode kit/ledger writes, and no disallowed repo-writing
	// or user-config stewardkit CLI commands.
	if isCanonical && bp.WriteAuthority == skills.WriteAuthorityDocsOnly {
		if hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier {
			return []requiredAllowOnce{{
				action: sweepreceipt.AllowActionAll,
				rule:   "subagent_write_authority",
				reason: fmt.Sprintf(
					"subagent write authority violation: docs-only agent %q cannot run mutating git/PR/user-config commands; delegate git/PR lifecycle work to git-workflow",
					safeAgent,
				),
			}}
		}
		if len(insideRepoPaths) > 0 {
			var blockedHits []string
			for _, rel := range insideRepoPaths {
				if isDocsOnlyForbiddenPath(rel, cfg, caseInsensitive, opts.Platform) {
					blockedHits = append(blockedHits, prescreens.RedactSecretsInText(rel))
				}
			}
			if len(blockedHits) > 0 {
				slices.Sort(blockedHits)
				return []requiredAllowOnce{{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_write_authority",
					reason: fmt.Sprintf(
						"subagent write authority violation: docs-only agent %q cannot edit restricted file(s) (%s); delegate code, config, workflow, or specialist changes to the matched specialist",
						safeAgent,
						strings.Join(blockedHits, ", "),
					),
				}}
			}
		}
		if len(shellCmds) > 0 {
			var blockedCmds []string
			seenCmds := make(map[string]bool)
			for _, sc := range shellCmds {
				if blocked, label := isDocsOnlyBlockedStewardkitCmd(sc, cfg, opts); blocked {
					safeLabel := prescreens.RedactSecretsInText(label)
					if !seenCmds[safeLabel] {
						seenCmds[safeLabel] = true
						blockedCmds = append(blockedCmds, safeLabel)
					}
				}
			}
			if len(blockedCmds) > 0 {
				slices.Sort(blockedCmds)
				return []requiredAllowOnce{{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_write_authority",
					reason: fmt.Sprintf(
						"subagent write authority violation: docs-only agent %q cannot run repo-writing command(s) (%s); delegate setup, hook, workflow, or specialist lifecycle commands to the matched specialist",
						safeAgent,
						strings.Join(blockedCmds, ", "),
					),
				}}
			}
		}
		return nil
	}

	// 4. specialist-author: no git/PR/user-config mutations, no repo-writing commands, zero-footprint in Global Mode,
	// and in Project Mode in-repo writes restricted strictly to valid non-reserved repo specialist SKILL.md paths.
	if agentLower == "specialist-author" {
		if hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier {
			return []requiredAllowOnce{{
				action: sweepreceipt.AllowActionAll,
				rule:   "subagent_write_authority",
				reason: "subagent write authority violation: specialist-author agent cannot run mutating git/PR/user-config commands",
			}}
		}
		if cfg.Mode != config.ModeProject {
			if len(insideRepoPaths) > 0 || hasRepoWriteCmd {
				return []requiredAllowOnce{{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_write_authority",
					reason: "subagent write authority violation: specialist-author agent cannot write inside the repository or run repo-writing commands in Global Mode (zero-footprint; write tailored skills to external cache only)",
				}}
			}
			return nil
		}
		if hasRepoWriteCmd {
			return []requiredAllowOnce{{
				action: sweepreceipt.AllowActionAll,
				rule:   "subagent_write_authority",
				reason: "subagent write authority violation: specialist-author agent cannot run repo-writing commands; restrict writes to validated specialist SKILL.md files under specialists.repo_dir",
			}}
		}
		if len(insideRepoPaths) > 0 {
			var outsideHits []string
			for _, rel := range insideRepoPaths {
				dom, ok := extractRepoSpecialistDomain(rel, cfg, caseInsensitive, opts.Platform)
				if !ok {
					outsideHits = append(outsideHits, prescreens.RedactSecretsInText(rel))
					continue
				}
				if _, err := skills.ValidateDomainSlug(strings.ToLower(dom)); err != nil {
					outsideHits = append(outsideHits, prescreens.RedactSecretsInText(rel))
				}
			}
			if len(outsideHits) > 0 {
				slices.Sort(outsideHits)
				return []requiredAllowOnce{{
					action: sweepreceipt.AllowActionAll,
					rule:   "subagent_write_authority",
					reason: fmt.Sprintf(
						"subagent write authority violation: specialist-author agent can only write valid specialist SKILL.md files under specialists.repo_dir, not %s",
						strings.Join(outsideHits, ", "),
					),
				}}
			}
		}
	}

	return nil
}
