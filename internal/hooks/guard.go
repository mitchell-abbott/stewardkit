package hooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/mitchell-abbott/maldrek/v3/internal/checkbar"
	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/gitutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/installer"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
	"github.com/mitchell-abbott/maldrek/v3/internal/sweepreceipt"
)

const (
	maxGuardResolvedPaths     = 512
	maxGuardResolvedPathBytes = 2 << 20
)

var (
	patchWriteTools = map[string]bool{
		"apply_patch": true,
		"apply_diff":  true,
		"patch":       true,
	}

	patchPayloadKeys = []string{
		"input",
		"patch",
		"diff",
		"patch_text",
		"patchText",
		"content",
		"raw",
	}

	fileWriteTools = map[string]bool{
		"write":                        true,
		"edit":                         true,
		"multiedit":                    true,
		"notebookedit":                 true,
		"write_file":                   true,
		"write_to_file":                true,
		"edit_file":                    true,
		"replace_file_content":         true,
		"multi_replace_file_content":   true,
		"replace":                      true,
		"str_replace":                  true,
		"apply_patch":                  true,
		"apply_diff":                   true,
		"replace_in_file":              true,
		"create_file":                  true,
		"update_file":                  true,
		"delete_file":                  true,
		"insert_content":               true,
		"search_and_replace":           true,
		"replace_string_in_file":       true,
		"multi_replace_string_in_file": true,
		"insert_edit_into_file":        true,
		"fs_write":                     true,
		"edit_code":                    true,
		"create":                       true,
		"patch":                        true,
		"editor":                       true,
		"pre_write_code":               true,
		"post_write_code":              true,
		"afterfileedit":                true,
	}

	shellExecTools = map[string]bool{
		"bash":                 true,
		"run_command":          true,
		"shell":                true,
		"execute_command":      true,
		"run_shell_command":    true,
		"run_terminal_cmd":     true,
		"run_in_terminal":      true,
		"execute_bash":         true,
		"execute":              true,
		"run_commands":         true,
		"terminal":             true,
		"beforeshellexecution": true,
		"pre_run_command":      true,
	}

	gitGlobalFlagsWithArg = map[string]bool{
		"-c":             true,
		"-C":             true,
		"--git-dir":      true,
		"--work-tree":    true,
		"--namespace":    true,
		"--super-prefix": true,
		"--config-env":   true,
		"--exec-path":    true,
		"--attr-source":  true,
	}

	gitAlwaysMutatingSubcommands = map[string]bool{
		"add":          true,
		"stage":        true,
		"commit":       true,
		"push":         true,
		"pull":         true,
		"switch":       true,
		"checkout":     true,
		"merge":        true,
		"rebase":       true,
		"reset":        true,
		"cherry-pick":  true,
		"rm":           true,
		"mv":           true,
		"restore":      true,
		"clean":        true,
		"revert":       true,
		"am":           true,
		"apply":        true,
		"update-ref":   true,
		"update-index": true,
		"symbolic-ref": true,
	}

	gitNoVerifyBypassSubcmds = map[string]bool{
		"commit":      true,
		"push":        true,
		"merge":       true,
		"cherry-pick": true,
		"am":          true,
		"rebase":      true,
		"pull":        true,
	}

	ghPRMutatingSubcommands = map[string]bool{
		"create":  true,
		"edit":    true,
		"merge":   true,
		"close":   true,
		"reopen":  true,
		"ready":   true,
		"comment": true,
		"review":  true,
	}

	stewardkitSubcmdClassifiers = map[string]stewardkitSubcmdClassifier{}

	// stewardkitValueFlags is the canonical registry of all live Cobra non-bool
	// long flags (plus the normalized alias "--min-free-gb"). Locked 1:1 against
	// the live Cobra tree by TestStewardkitValueFlagsParityContract.
	stewardkitValueFlags = map[string]bool{
		"--action":                    true,
		"--agent-id":                  true,
		"--arch-spec":                 true,
		"--architect-handoff":         true,
		"--bar":                       true,
		"--base":                      true,
		"--base-branch":               true,
		"--bin":                       true,
		"--branch":                    true,
		"--branch-status":             true,
		"--cache-dir":                 true,
		"--category":                  true,
		"--clock-format":              true,
		"--constraint":                true,
		"--context-tokens":            true,
		"--conversation-id":           true,
		"--coordinator-model-routing": true,
		"--copilot-apply-to":          true,
		"--decision":                  true,
		"--default-branch":            true,
		"--delivery-mode":             true,
		"--disk-check-path":           true,
		"--docs-findings":             true,
		"--docs-how-it-works":         true,
		"--docs-intent":               true,
		"--docs-tests":                true,
		"--domain":                    true,
		"--effort":                    true,
		"--event":                     true,
		"--exclude-path":              true,
		"--fallback-reason":           true,
		"--file":                      true,
		"--findings":                  true,
		"--format":                    true,
		"--goal":                      true,
		"--grep":                      true,
		"--guard-invariant":           true,
		"--harness":                   true,
		"--harnesses":                 true,
		"--head":                      true,
		"--home":                      true,
		"--hooks":                     true,
		"--id":                        true,
		"--ignore-globs":              true,
		"--issue":                     true,
		"--keep-recent":               true,
		"--kind":                      true,
		"--kit-root":                  true,
		"--lane":                      true,
		"--limit":                     true,
		"--loaded-skill":              true,
		"--location":                  true,
		"--max-bytes":                 true,
		"--merge-commit":              true,
		"--merge-strategy":            true,
		"--milestone":                 true,
		"--min-free-disk-gb":          true,
		"--min-free-gb":               true,
		"--mode":                      true,
		"--model":                     true,
		"--model-routing":             true,
		"--model-tier":                true,
		"--nits-dir":                  true,
		"--note":                      true,
		"--orchestration-mode":        true,
		"--out":                       true,
		"--pass":                      true,
		"--phase":                     true,
		"--pin-version":               true,
		"--plan":                      true,
		"--plan-file":                 true,
		"--preset":                    true,
		"--prev-sha":                  true,
		"--profile":                   true,
		"--prompt":                    true,
		"--push-policy":               true,
		"--real-case":                 true,
		"--reason":                    true,
		"--repo":                      true,
		"--role":                      true,
		"--round":                     true,
		"--rubric":                    true,
		"--scope":                     true,
		"--settings":                  true,
		"--severity-tally":            true,
		"--sibling-scope-note":        true,
		"--siblings-checked":          true,
		"--skill":                     true,
		"--slot":                      true,
		"--state-mode":                true,
		"--status":                    true,
		"--step":                      true,
		"--storage":                   true,
		"--summary":                   true,
		"--tailor-missing":            true,
		"--task":                      true,
		"--temp-path":                 true,
		"--test-cmd":                  true,
		"--test-roots":                true,
		"--test-timeout":              true,
		"--tests-doc":                 true,
		"--tier":                      true,
		"--timezone":                  true,
		"--title":                     true,
		"--to":                        true,
		"--transcript":                true,
		"--triage":                    true,
		"--ttl":                       true,
		"--worker-role":               true,
	}
)

// IsStewardkitValueFlag reports whether flag (case-insensitive, trimmed) is a
// registered Maldrek CLI value-taking long flag.
func IsStewardkitValueFlag(flag string) bool {
	return stewardkitValueFlags[strings.ToLower(strings.TrimSpace(flag))]
}

// StewardkitValueFlags returns a sorted copy of all registered Maldrek CLI
// value-taking long flags.
func StewardkitValueFlags() []string {
	out := make([]string, 0, len(stewardkitValueFlags))
	for k := range stewardkitValueFlags {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

type parsedGitCmd struct {
	subcmd      string
	subArgs     []string
	configPairs []string
}

type parsedShellCmd struct {
	bin            string
	gitSub         string
	gitArgs        []string
	gitConfigPairs []string
	envVars        []string
	rawArgs        []string
}

type requiredAllowOnce struct {
	action string
	rule   string
	reason string
}

type guardGitControlRoots = gitutil.GitControlDirs

func isCaseInsensitivePlatform(platform string) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = runtime.GOOS
	}
	return p == "darwin" || p == "windows" || p == "win32"
}

func allowGuardDecision(mode, event, reason, additionalContext string, allowOnceConsumed bool) *GuardDecision {
	redReason := prescreens.RedactSecretsInText(reason)
	redAddCtx := prescreens.RedactSecretsInText(additionalContext)
	var hookOut *ClaudeHookSpecificOutput
	switch event {
	case GuardEventPreToolUse:
		hookOut = &ClaudeHookSpecificOutput{
			HookEventName:            event,
			PermissionDecision:       GuardDecisionAllow,
			PermissionDecisionReason: redReason,
			AdditionalContext:        redAddCtx,
		}
	case GuardEventPostToolUse:
		if redAddCtx != "" {
			hookOut = &ClaudeHookSpecificOutput{
				HookEventName:     event,
				AdditionalContext: redAddCtx,
			}
		}
	}
	return &GuardDecision{
		OK:                 true,
		Mode:               mode,
		Event:              event,
		Decision:           GuardDecisionAllow,
		Reason:             redReason,
		AdditionalContext:  redAddCtx,
		AllowOnceConsumed:  allowOnceConsumed,
		HookSpecificOutput: hookOut,
	}
}

func denyGuardDecision(mode, event, rule, reason string) *GuardDecision {
	redReason := prescreens.RedactSecretsInText(reason)
	return &GuardDecision{
		OK:       false,
		Mode:     mode,
		Event:    event,
		Decision: GuardDecisionDeny,
		Rule:     rule,
		Reason:   redReason,
		HookSpecificOutput: &ClaudeHookSpecificOutput{
			HookEventName:            event,
			PermissionDecision:       GuardDecisionDeny,
			PermissionDecisionReason: redReason,
		},
	}
}

// ---------------------------------------------------------------------------
// File-write & patch target extraction
// ---------------------------------------------------------------------------

func addUniqueNonEmptyTarget(dst *[]string, seen map[string]bool, raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/dev/null" || seen[trimmed] {
		return
	}
	seen[trimmed] = true
	*dst = append(*dst, trimmed)
}

func stripPatchDiffPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/dev/null" {
		return ""
	}
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	for _, pref := range []string{"a/", "b/", "i/", "w/", "c/", "o/"} {
		if strings.HasPrefix(s, pref) && len(s) > len(pref) {
			s = s[len(pref):]
			break
		}
	}
	if s == "" || s == "/dev/null" {
		return ""
	}
	return s
}

func extractPatchTargets(patch string, dst *[]string, seen map[string]bool) {
	for _, rawLine := range strings.Split(patch, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		switch {
		case strings.HasPrefix(line, "*** Update File:"):
			addUniqueNonEmptyTarget(dst, seen, strings.TrimPrefix(line, "*** Update File:"))
		case strings.HasPrefix(line, "*** Add File:"):
			addUniqueNonEmptyTarget(dst, seen, strings.TrimPrefix(line, "*** Add File:"))
		case strings.HasPrefix(line, "*** Delete File:"):
			addUniqueNonEmptyTarget(dst, seen, strings.TrimPrefix(line, "*** Delete File:"))
		case strings.HasPrefix(line, "*** Move to:"):
			addUniqueNonEmptyTarget(dst, seen, strings.TrimPrefix(line, "*** Move to:"))
		case strings.HasPrefix(line, "+++ "):
			addUniqueNonEmptyTarget(dst, seen, stripPatchDiffPrefix(strings.TrimPrefix(line, "+++ ")))
		case strings.HasPrefix(line, "--- "):
			addUniqueNonEmptyTarget(dst, seen, stripPatchDiffPrefix(strings.TrimPrefix(line, "--- ")))
		}
	}
}

func collectMapPathTargets(m map[string]any, dst *[]string, seen map[string]bool) {
	for _, key := range []string{
		"file_path", "filePath", "filepath", "path", "Path", "TargetFile", "target_file",
		"target_path", "targetPath", "notebook_path", "notebookPath", "file", "filename",
		"old_path", "new_path", "destination", "dst", "src",
	} {
		if s, ok := m[key].(string); ok {
			addUniqueNonEmptyTarget(dst, seen, s)
		}
	}
	for _, key := range []string{"paths", "files", "edits", "changes", "replacements"} {
		switch arr := m[key].(type) {
		case []string:
			for _, s := range arr {
				addUniqueNonEmptyTarget(dst, seen, s)
			}
		case []any:
			for _, item := range arr {
				switch v := item.(type) {
				case string:
					addUniqueNonEmptyTarget(dst, seen, v)
				case map[string]any:
					collectMapPathTargets(v, dst, seen)
				}
			}
		}
	}
}

func extractFileWriteTargetsForTool(toolLower string, toolInput map[string]any) ([]string, bool, string) {
	if len(toolInput) == 0 {
		return nil, false, ""
	}
	var out []string
	seen := make(map[string]bool)
	collectMapPathTargets(toolInput, &out, seen)
	if patchWriteTools[toolLower] {
		for _, key := range patchPayloadKeys {
			if raw, ok := toolInput[key].(string); ok && raw != "" {
				if strings.ContainsRune(raw, 0) {
					return out, false, "patch payload contains NUL byte"
				}
				extractPatchTargets(raw, &out, seen)
			}
		}
	}
	return out, false, ""
}

func joinShellArgv(parts []string) string {
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

func extractShellCommand(toolInput map[string]any) (string, string) {
	if len(toolInput) == 0 {
		return "", ""
	}
	for _, key := range []string{"command", "CommandLine", "command_line", "commandLine", "shell_command", "cmd", "script"} {
		raw, exists := toolInput[key]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			return v, ""
		case []string:
			return joinShellArgv(v), ""
		case []any:
			parts := make([]string, 0, len(v))
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return "", "non-string command argv element"
				}
				parts = append(parts, s)
			}
			return joinShellArgv(parts), ""
		default:
			return "", fmt.Sprintf("unsupported %s payload type %T", key, raw)
		}
	}
	if rawArgv, ok := toolInput["argv"]; ok {
		switch v := rawArgv.(type) {
		case []string:
			return joinShellArgv(v), ""
		case []any:
			var parts []string
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return "", "non-string argv element"
				}
				parts = append(parts, s)
			}
			return joinShellArgv(parts), ""
		}
	}
	if rawCmds, ok := toolInput["commands"]; ok {
		switch v := rawCmds.(type) {
		case []string:
			return strings.Join(v, "\n"), ""
		case []any:
			var parts []string
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return "", "non-string commands element"
				}
				parts = append(parts, s)
			}
			return strings.Join(parts, "\n"), ""
		}
	}
	return "", ""
}

// ---------------------------------------------------------------------------
// Simple path normalization & containment (~30L)
// ---------------------------------------------------------------------------

func containmentRelativePath(root, target, platform string) (string, bool) {
	cleanRoot := strings.TrimSpace(root)
	cleanTarget := strings.TrimSpace(target)
	if cleanRoot == "" || cleanTarget == "" || strings.ContainsRune(cleanRoot, 0) || strings.ContainsRune(cleanTarget, 0) {
		return "", false
	}
	absRoot, err := filepath.Abs(cleanRoot)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(cleanTarget)
	if err != nil {
		return "", false
	}
	absRoot = filepath.Clean(absRoot)
	absTarget = filepath.Clean(absTarget)

	cmpRoot, cmpTarget := absRoot, absTarget
	if isCaseInsensitivePlatform(platform) {
		cmpRoot = strings.ToLower(cmpRoot)
		cmpTarget = strings.ToLower(cmpTarget)
	}
	rel, err := filepath.Rel(cmpRoot, cmpTarget)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	// Preserve original casing from absTarget for the matched suffix.
	origRel, origErr := filepath.Rel(absRoot, absTarget)
	if origErr == nil && origRel != "." && origRel != ".." && !strings.HasPrefix(origRel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(origRel), true
	}
	return filepath.ToSlash(rel), true
}

func expandGuardUserPath(raw, tildeHome string, env map[string]string, platform string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if tildeHome != "" {
			if trimmed == "~" {
				return tildeHome, nil
			}
			return filepath.Join(tildeHome, trimmed[2:]), nil
		}
		return config.ExpandUserWithEnv(trimmed, env, platform)
	}
	return trimmed, nil
}

func resolveTargetNormalizedPath(resolvedRoot, baseDir, rawTarget, tildeHome string, env map[string]string, platform string) (resolvedTarget, rel string, inside, unresolvable bool) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", false, trimmed != ""
	}
	expanded, err := expandGuardUserPath(trimmed, tildeHome, env, platform)
	if err != nil {
		return "", "", false, true
	}
	candidate := expanded
	if !filepath.IsAbs(candidate) {
		base := baseDir
		if base == "" {
			base = resolvedRoot
		}
		if base != "" {
			candidate = filepath.Join(base, expanded)
		}
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", "", false, true
	}
	absCand = filepath.Clean(absCand)
	resolved := absCand
	if len(absCand) <= 4096 {
		if r, rerr := fsutil.ResolveExistingPrefix(absCand); rerr == nil {
			resolved = r
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return "", "", false, true
		}
	}
	if resolvedRoot != "" {
		cmpRoot := resolvedRoot
		if r, rerr := fsutil.ResolveExistingPrefix(resolvedRoot); rerr == nil {
			cmpRoot = r
		}
		if relPath, ok := containmentRelativePath(cmpRoot, resolved, platform); ok {
			return resolved, relPath, true, false
		}
		if relPath, ok := containmentRelativePath(resolvedRoot, absCand, platform); ok {
			return resolved, relPath, true, false
		}
	}
	return resolved, "", false, false
}

func resolveTargetRelativeToRepo(resolvedRoot, baseDir, rawTarget, tildeHome string, env map[string]string, platform string) (rel string, inside, unresolvable bool) {
	_, rel, inside, unresolvable = resolveTargetNormalizedPath(resolvedRoot, baseDir, rawTarget, tildeHome, env, platform)
	return rel, inside, unresolvable
}

func isDotGitSegment(seg string) bool {
	return strings.EqualFold(strings.TrimSpace(seg), ".git")
}

func isDotGitRelPath(rel string) bool {
	slashed := strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/")
	for _, seg := range strings.Split(slashed, "/") {
		if isDotGitSegment(seg) {
			return true
		}
	}
	return false
}

func targetHitsGitControlRoots(resolvedTarget, rawTarget, baseDir, resolvedRoot, tildeHome string, env map[string]string, platform string, gitRoots guardGitControlRoots) bool {
	if isDotGitRelPath(rawTarget) {
		return true
	}
	check := func(p string) bool {
		if p == "" {
			return false
		}
		if gitRoots.GitDir != "" {
			if _, inside := containmentRelativePath(gitRoots.GitDir, p, platform); inside {
				return true
			}
		}
		if gitRoots.GitCommonDir != "" {
			if _, inside := containmentRelativePath(gitRoots.GitCommonDir, p, platform); inside {
				return true
			}
		}
		return false
	}
	if check(resolvedTarget) {
		return true
	}
	if rawTarget != "" {
		if expanded, err := expandGuardUserPath(rawTarget, tildeHome, env, platform); err == nil {
			cand := expanded
			if !filepath.IsAbs(cand) {
				base := baseDir
				if base == "" {
					base = resolvedRoot
				}
				if base != "" {
					cand = filepath.Join(base, cand)
				}
			}
			if check(cand) {
				return true
			}
		}
	}
	return false
}

func resolveStewardkitBaseDir(resolvedRoot, effectiveCwd, repoArg, tildeHome string, env map[string]string, platform string) string {
	_ = platform
	trimmed := strings.TrimSpace(repoArg)
	if trimmed == "" {
		if effectiveCwd != "" {
			return effectiveCwd
		}
		return resolvedRoot
	}
	expanded, err := expandGuardUserPath(trimmed, tildeHome, env, platform)
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(expanded) {
		base := effectiveCwd
		if base == "" {
			base = resolvedRoot
		}
		if base != "" {
			expanded = filepath.Join(base, expanded)
		}
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return filepath.Clean(expanded)
	}
	return filepath.Clean(abs)
}

func chargeResolvedPath(count, bytes *int, delta int) bool {
	if count != nil {
		if *count >= maxGuardResolvedPaths {
			return false
		}
		*count++
	}
	return chargeResolvedPathBytes(bytes, delta)
}

func chargeResolvedPathBytes(bytes *int, delta int) bool {
	if bytes == nil {
		return true
	}
	if delta < 0 {
		delta = 0
	}
	if *bytes+delta > maxGuardResolvedPathBytes {
		return false
	}
	*bytes += delta
	return true
}

// ---------------------------------------------------------------------------
// Shell AST parsing (mvdan.cc/sh/v3/syntax, LangBash)
// ---------------------------------------------------------------------------

type parsedGuardShell struct {
	cmds                []parsedShellCmd
	configTamperTargets []string
	truncated           bool
	truncateReason      string
}

func extractPlainWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func normalizeBinName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	base := trimmed
	if i := strings.LastIndexAny(trimmed, `/\`); i >= 0 {
		base = trimmed[i+1:]
	}
	base = strings.ToLower(base)
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	base = strings.TrimSuffix(base, ".bat")
	return base
}

func parseGitInvocation(args []string) parsedGitCmd {
	var out parsedGitCmd
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		if name, val, hasEq := strings.Cut(arg, "="); hasEq {
			if name == "-c" && strings.TrimSpace(val) != "" {
				out.configPairs = append(out.configPairs, val)
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
			out.configPairs = append(out.configPairs, arg[2:])
			i++
			continue
		}
		if gitGlobalFlagsWithArg[arg] {
			if arg == "-c" && i+1 < len(args) {
				out.configPairs = append(out.configPairs, args[i+1])
			}
			i += 2
			continue
		}
		i++
	}
	if i < len(args) {
		out.subcmd = strings.ToLower(strings.TrimSpace(args[i]))
		out.subArgs = args[i+1:]
	}
	return out
}

func isWriteLikeRedirectOp(op syntax.RedirOperator) bool {
	switch op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut:
		return true
	default:
		return false
	}
}

func parseGuardShellCommandsWithPlatform(cmd, _ string) parsedGuardShell {
	var out parsedGuardShell
	if strings.TrimSpace(cmd) == "" {
		return out
	}
	if strings.ContainsRune(cmd, 0) {
		out.truncated = true
		out.truncateReason = "shell command contains NUL byte"
		return out
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "guard")
	if err != nil {
		out.truncated = true
		out.truncateReason = fmt.Sprintf("shell syntax parse error: %s", prescreens.RedactSecretsInText(err.Error()))
		return out
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Redirect:
			if isWriteLikeRedirectOp(n.Op) && n.Word != nil {
				target := strings.TrimSpace(extractPlainWord(n.Word))
				if target != "" {
					out.configTamperTargets = append(out.configTamperTargets, target)
				}
			}
		case *syntax.CallExpr:
			var envVars []string
			for _, a := range n.Assigns {
				if a.Name != nil {
					envVars = append(envVars, a.Name.Value+"="+extractPlainWord(a.Value))
				}
			}
			if len(n.Args) == 0 {
				return true
			}
			vals := make([]string, len(n.Args))
			for i, w := range n.Args {
				vals[i] = extractPlainWord(w)
			}
			bin := normalizeBinName(vals[0])
			rawArgs := vals[1:]
			sc := parsedShellCmd{
				bin:     bin,
				envVars: envVars,
				rawArgs: rawArgs,
			}
			if bin == "git" {
				g := parseGitInvocation(rawArgs)
				sc.gitSub = g.subcmd
				sc.gitArgs = g.subArgs
				sc.gitConfigPairs = g.configPairs
			}
			if bin == "tee" {
				for _, arg := range rawArgs {
					if arg == "--" || strings.HasPrefix(arg, "-") {
						continue
					}
					if trimmed := strings.TrimSpace(arg); trimmed != "" {
						out.configTamperTargets = append(out.configTamperTargets, trimmed)
					}
				}
			}
			out.cmds = append(out.cmds, sc)
		}
		return true
	})
	return out
}

// ---------------------------------------------------------------------------
// Git & gh policy checks
// ---------------------------------------------------------------------------

func isForcePushCommand(subcmd string, subArgs []string) bool {
	if subcmd != "push" {
		return false
	}
	afterDD := false
	for _, arg := range subArgs {
		if !afterDD && arg == "--" {
			afterDD = true
			continue
		}
		if strings.HasPrefix(arg, "+") && len(arg) > 1 {
			return true
		}
		if afterDD {
			continue
		}
		low := strings.ToLower(arg)
		if low == "-f" || low == "--force" || low == "--force-with-lease" ||
			strings.HasPrefix(low, "--force-with-lease=") || low == "--force-if-includes" || low == "--mirror" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg[1:], 'f') {
			return true
		}
	}
	return false
}

func isMaldrekBin(bin string) bool {
	return bin == "maldrek" || bin == "stewardkit"
}

func isGitHookBypassCommand(sc parsedShellCmd) (bool, string) {
	if sc.bin != "git" {
		return false, ""
	}
	for _, pair := range sc.gitConfigPairs {
		k, _, _ := strings.Cut(pair, "=")
		if strings.EqualFold(strings.TrimSpace(k), "core.hooksPath") {
			return true, "overriding core.hooksPath via 'git -c' is forbidden by Maldrek workflow rules (never bypass git hooks)"
		}
	}
	if sc.gitSub == "config" {
		readOnly := false
		mutatingFlag := false
		var posArgs []string
		for _, arg := range sc.gitArgs {
			if arg == "--" {
				continue
			}
			switch arg {
			case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "get":
				readOnly = true
			case "--unset", "--unset-all", "unset":
				mutatingFlag = true
			case "--fixed-value", "--all", "--null", "-z", "--show-origin", "--show-scope", "--local", "--global", "--system", "--worktree":
				// non-mutating flags
			default:
				if !strings.HasPrefix(arg, "-") {
					posArgs = append(posArgs, arg)
				}
			}
		}
		if !readOnly && (len(posArgs) >= 2 || mutatingFlag) {
			for _, arg := range posArgs {
				if strings.EqualFold(strings.TrimSpace(arg), "core.hooksPath") {
					return true, "modifying core.hooksPath via 'git config' is forbidden by Maldrek workflow rules (never bypass git hooks)"
				}
			}
		}
	}
	if gitNoVerifyBypassSubcmds[sc.gitSub] {
		for i := 0; i < len(sc.gitArgs); i++ {
			arg := sc.gitArgs[i]
			if arg == "--" {
				break
			}
			if sc.gitSub == "commit" && (arg == "-m" || arg == "-am" || arg == "--message" || arg == "-F" || arg == "--file") {
				i++
				continue
			}
			if arg == "--no-verify" {
				return true, fmt.Sprintf("skipping git hooks with --no-verify on 'git %s' is forbidden by Maldrek workflow rules", sc.gitSub)
			}
			if (sc.gitSub == "commit" || sc.gitSub == "am") && arg == "-n" {
				return true, fmt.Sprintf("skipping git hooks with -n on 'git %s' is forbidden by Maldrek workflow rules", sc.gitSub)
			}
		}
	}
	return false, ""
}

func isMutatingGitSubcommand(subcmd string, subArgs []string) bool {
	if gitAlwaysMutatingSubcommands[subcmd] {
		return true
	}
	firstPos := ""
	for _, arg := range subArgs {
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			firstPos = strings.ToLower(arg)
			break
		}
	}
	switch subcmd {
	case "branch":
		for _, arg := range subArgs {
			if arg == "--" {
				break
			}
			if strings.HasPrefix(arg, "--set-upstream-to=") {
				return true
			}
			switch arg {
			case "-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "--set-upstream-to", "-u", "--unset-upstream", "--edit-description":
				return true
			}
		}
		return firstPos != "" && !slices.ContainsFunc(subArgs, func(a string) bool {
			return a == "-l" || a == "--list" || a == "--show-current" || a == "-a" || a == "--all" || a == "-r" || a == "--remotes"
		})
	case "tag":
		for _, arg := range subArgs {
			if arg == "--" {
				break
			}
			if arg == "-d" || arg == "--delete" || arg == "-a" || arg == "-s" || arg == "-f" || arg == "--force" || arg == "-m" {
				return true
			}
		}
		return firstPos != "" && !slices.ContainsFunc(subArgs, func(a string) bool {
			return a == "-l" || a == "--list" || a == "-v" || a == "--verify"
		})
	case "stash":
		return firstPos == "" || firstPos == "push" || firstPos == "save" || firstPos == "pop" || firstPos == "apply" || firstPos == "drop" || firstPos == "clear" || firstPos == "branch"
	case "worktree":
		return firstPos == "add" || firstPos == "remove" || firstPos == "move" || firstPos == "prune" || firstPos == "repair" || firstPos == "lock" || firstPos == "unlock"
	case "submodule":
		return firstPos == "add" || firstPos == "init" || firstPos == "deinit" || firstPos == "update" || firstPos == "sync" || firstPos == "absorbgitdirs" || firstPos == "set-branch" || firstPos == "set-url"
	case "notes":
		return firstPos == "add" || firstPos == "copy" || firstPos == "append" || firstPos == "edit" || firstPos == "remove" || firstPos == "prune" || firstPos == "merge"
	case "bisect":
		return firstPos != "" && firstPos != "log" && firstPos != "view" && firstPos != "help"
	case "remote":
		return firstPos == "add" || firstPos == "rename" || firstPos == "remove" || firstPos == "rm" || firstPos == "set-head" || firstPos == "set-branches" || firstPos == "set-url" || firstPos == "prune"
	case "config":
		readOnly := false
		mutatingFlag := false
		var posArgs []string
		for _, arg := range subArgs {
			if arg == "--" {
				continue
			}
			switch arg {
			case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "get":
				readOnly = true
			case "--unset", "--unset-all", "--replace-all", "--add", "--remove-section", "--rename-section", "-e", "--edit", "set", "unset":
				mutatingFlag = true
			default:
				if !strings.HasPrefix(arg, "-") {
					posArgs = append(posArgs, arg)
				}
			}
		}
		return !readOnly && (mutatingFlag || len(posArgs) >= 2)
	}
	return false
}

func isMutatingGhPRCommand(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-R" || args[i] == "--repo" {
			i += 2
			continue
		}
		i++
	}
	if i+1 >= len(args) || !strings.EqualFold(args[i], "pr") {
		return false
	}
	i++
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	if i >= len(args) {
		return false
	}
	return ghPRMutatingSubcommands[strings.ToLower(args[i])]
}

// ---------------------------------------------------------------------------
// Slim StewardKit CLI subcommand classifier (~90L)
// ---------------------------------------------------------------------------

type parsedStewardkitCmd struct {
	positionals  []string
	help         bool
	dryRun       bool
	check        bool
	write        bool
	detect       bool
	user         bool
	uninstall    bool
	testsDoc     string
	repoFlag     string
	outFlag      string
	nitsDir      string
	settingsFlag string
	toFlag       string
	homeFlag     string
	cacheDirFlag string
	harnessFlag  string
	tempPaths    []string
}

type stewardkitClassification struct {
	repoWriting        bool
	mutatingClean      bool
	writeTargets       []string
	conditionalTargets []string
	repoArg            string
	useCwdForCond      bool
}

func (c *stewardkitClassification) addConditionalTarget(val string) {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		c.conditionalTargets = append(c.conditionalTargets, trimmed)
		c.useCwdForCond = true
	}
}

type stewardkitSubcmdClassifier func(parsed parsedStewardkitCmd, cfg *config.Config, opts GuardOptions) stewardkitClassification

func parseStewardkitBoolFlagVal(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1", "t", "yes":
		return true
	default:
		return false
	}
}

func parseStewardkitCommand(args []string) parsedStewardkitCmd {
	var res parsedStewardkitCmd
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			res.positionals = append(res.positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasEq := strings.Cut(tok, "=")
			low := strings.ToLower(name)
			switch low {
			case "--help":
				res.help = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--dry-run":
				res.dryRun = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--check":
				res.check = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--write":
				res.write = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--detect":
				res.detect = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--user":
				res.user = !hasEq || parseStewardkitBoolFlagVal(val)
			case "--uninstall":
				res.uninstall = !hasEq || parseStewardkitBoolFlagVal(val)
			default:
				if stewardkitValueFlags[low] {
					v := val
					if !hasEq && i+1 < len(args) {
						i++
						v = args[i]
					}
					switch low {
					case "--repo":
						res.repoFlag = v
					case "--out":
						res.outFlag = v
					case "--nits-dir":
						res.nitsDir = v
					case "--settings":
						res.settingsFlag = v
					case "--to":
						res.toFlag = v
					case "--home":
						res.homeFlag = v
					case "--cache-dir":
						res.cacheDirFlag = v
					case "--harness":
						res.harnessFlag = v
					case "--tests-doc":
						res.testsDoc = v
					case "--temp-path":
						res.tempPaths = append(res.tempPaths, v)
					}
				}
			}
			continue
		}
		if tok == "-h" {
			res.help = true
			continue
		}
		if tok == "-C" && i+1 < len(args) {
			i++
			res.repoFlag = args[i]
			continue
		}
		if !strings.HasPrefix(tok, "-") {
			res.positionals = append(res.positionals, tok)
		}
	}
	return res
}

func resolveFirstTildeHome(opts GuardOptions) string {
	if h := strings.TrimSpace(opts.HomeDir); h != "" {
		return h
	}
	if opts.Env != nil {
		return config.LookupEnvHome(opts.Env, opts.Platform)
	}
	if h := strings.TrimSpace(lookupEnv(opts.Env, "HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(lookupEnv(opts.Env, "USERPROFILE")); h != "" {
		return h
	}
	return ""
}

func stewardkitPositionalRepo(parsed parsedStewardkitCmd, posIdx int) string {
	if strings.TrimSpace(parsed.repoFlag) != "" {
		return strings.TrimSpace(parsed.repoFlag)
	}
	if posIdx >= 0 && posIdx < len(parsed.positionals) {
		return strings.TrimSpace(parsed.positionals[posIdx])
	}
	return ""
}

func isStewardkitUserConfigTamper(parsed parsedStewardkitCmd) (bool, string) {
	if parsed.help || parsed.dryRun || len(parsed.positionals) < 2 {
		return false, ""
	}
	if !strings.EqualFold(parsed.positionals[0], "user-config") {
		return false, ""
	}
	switch strings.ToLower(parsed.positionals[1]) {
	case "init", "backfill", "set-tier":
		return true, fmt.Sprintf("modifying user config via 'maldrek user-config %s' is forbidden for agent sessions (owner-terminal-only policy)", strings.ToLower(parsed.positionals[1]))
	}
	return false, ""
}

func isStewardkitGuardrailTamper(args []string) (bool, string) {
	parsed := parseStewardkitCommand(args)
	if parsed.help || len(parsed.positionals) == 0 {
		return false, ""
	}
	if tamper, reason := isStewardkitUserConfigTamper(parsed); tamper {
		return true, reason
	}
	if tamper, reason := isStewardkitWorkflowTamper(parsed); tamper {
		return true, reason
	}
	sub := strings.ToLower(parsed.positionals[0])
	if sub == "hooks" && len(parsed.positionals) >= 2 && strings.EqualFold(parsed.positionals[1], "uninstall") {
		return true, "uninstalling Maldrek hooks via 'maldrek hooks uninstall' is forbidden for agent sessions (owner-terminal-only policy)"
	}
	if sub == "install-global" && parsed.uninstall && !parsed.dryRun {
		return true, "uninstalling global Maldrek assets via 'maldrek install-global --uninstall' is forbidden for agent sessions (owner-terminal-only policy)"
	}
	return false, ""
}

func classifyStewardkitCommand(sc parsedShellCmd, cfg *config.Config, opts GuardOptions) stewardkitClassification {
	parsed := parseStewardkitCommand(sc.rawArgs)
	var cls stewardkitClassification
	if parsed.help || parsed.dryRun || len(parsed.positionals) == 0 {
		return cls
	}
	sub := strings.ToLower(parsed.positionals[0])
	if fn, ok := stewardkitSubcmdClassifiers[sub]; ok {
		return fn(parsed, cfg, opts)
	}
	if parsed.outFlag != "" {
		cls.addConditionalTarget(parsed.outFlag)
	}
	switch sub {
	case "sync":
		if !parsed.check {
			cls.repoWriting = true
			cls.repoArg = stewardkitPositionalRepo(parsed, 1)
		}
	case "init":
		if !parsed.detect {
			cls.repoWriting = true
			cls.repoArg = stewardkitPositionalRepo(parsed, 1)
		}
	case "uninstall-repo":
		cls.repoWriting = true
		cls.repoArg = stewardkitPositionalRepo(parsed, 1)
	case "scaffold-ci":
		if !parsed.check {
			cls.repoWriting = true
			cls.repoArg = stewardkitPositionalRepo(parsed, 1)
		}
	case "check-tests":
		if parsed.write {
			cls.repoWriting = true
			cls.repoArg = stewardkitPositionalRepo(parsed, 1)
			doc := strings.TrimSpace(parsed.testsDoc)
			if doc == "" && cfg != nil {
				doc = strings.TrimSpace(cfg.Docs.Tests)
			}
			if doc != "" {
				cls.writeTargets = append(cls.writeTargets, doc)
			}
		}
	case "findings":
		if len(parsed.positionals) >= 2 {
			action := strings.ToLower(parsed.positionals[1])
			if action == "record" || action == "drop" || action == "complete" || action == "archive" {
				cls.repoArg = stewardkitPositionalRepo(parsed, 2)
				cls.repoWriting = cfg == nil || cfg.Mode == config.ModeProject || cls.repoArg != ""
				if cfg != nil && cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Docs.Findings) != "" {
					cls.writeTargets = append(cls.writeTargets, strings.TrimSpace(cfg.Docs.Findings))
				}
			}
		}
	case "nits":
		if len(parsed.positionals) >= 2 {
			action := strings.ToLower(parsed.positionals[1])
			if action == "add" || action == "resolve" || action == "archive" {
				posIdx := 2
				if action == "resolve" {
					posIdx = 3
				}
				cls.repoArg = stewardkitPositionalRepo(parsed, posIdx)
				cls.repoWriting = cfg == nil || cfg.Mode == config.ModeProject || cls.repoArg != ""
				dir := strings.TrimSpace(parsed.nitsDir)
				if dir == "" && cfg != nil {
					dir = strings.TrimSpace(cfg.Docs.NitsDir)
				}
				if dir != "" {
					cls.writeTargets = append(cls.writeTargets, dir)
				}
			}
		}
	case "skills":
		if len(parsed.positionals) >= 2 {
			action := strings.ToLower(parsed.positionals[1])
			if action == "sync-metadata" {
				cls.repoWriting = true
				cls.repoArg = stewardkitPositionalRepo(parsed, 2)
				if cfg != nil && cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Specialists.RepoDir) != "" {
					cls.writeTargets = append(cls.writeTargets, strings.TrimSpace(cfg.Specialists.RepoDir))
				}
			} else if action == "promote" {
				to := strings.ToLower(strings.TrimSpace(parsed.toFlag))
				if to == "" || to == "repo" {
					cls.repoWriting = true
					cls.repoArg = strings.TrimSpace(parsed.repoFlag)
					if cfg != nil && cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Specialists.RepoDir) != "" {
						cls.writeTargets = append(cls.writeTargets, strings.TrimSpace(cfg.Specialists.RepoDir))
					}
				}
			}
		}
	case "hooks":
		if len(parsed.positionals) >= 2 && strings.EqualFold(parsed.positionals[1], "install") {
			cls.repoWriting = true
			cls.repoArg = stewardkitPositionalRepo(parsed, 2)
		} else if len(parsed.positionals) >= 2 && (strings.EqualFold(parsed.positionals[1], "persist-task") || strings.EqualFold(parsed.positionals[1], "check-compaction")) {
			cls.addConditionalTarget(parsed.homeFlag)
		} else if len(parsed.positionals) >= 3 && strings.EqualFold(parsed.positionals[1], "harness") && strings.EqualFold(parsed.positionals[2], "install") {
			if !parsed.user {
				cls.repoWriting = true
				cls.repoArg = stewardkitPositionalRepo(parsed, 3)
			}
			if parsed.settingsFlag != "" {
				cls.addConditionalTarget(parsed.settingsFlag)
			}
		}
	case "clean":
		// External state/cache/temp cleanup only (never repo-writing); gated
		// under active_freeze while non-dry-run.
		cls.mutatingClean = true
		cls.addConditionalTarget(parsed.homeFlag)
		cls.addConditionalTarget(parsed.cacheDirFlag)
		for _, tp := range parsed.tempPaths {
			cls.addConditionalTarget(tp)
		}
	case "audit":
		// External-state blind-audit store only (never repo-writing); any
		// --out target is already registered via addConditionalTarget above.
		cls.addConditionalTarget(parsed.homeFlag)
	case "workflow":
		return classifyStewardkitWorkflow(parsed, cfg, opts)
	}
	return cls
}

// ---------------------------------------------------------------------------
// PreToolUse evaluation
// ---------------------------------------------------------------------------

func isSubagentsActive(cfg *config.Config, opts GuardOptions) bool {
	if cfg == nil {
		return opts.AssumeSubagents
	}
	switch strings.ToLower(strings.TrimSpace(cfg.OrchestrationMode)) {
	case "subagents":
		return true
	case "single-agent":
		return false
	default:
		return opts.AssumeSubagents || strings.TrimSpace(lookupEnv(opts.Env, "MALDREK_SUBAGENTS_ACTIVE")) == "1"
	}
}

func extractRepoSpecialistDomain(relPath string, cfg *config.Config, caseInsensitive bool, platform string) (string, bool) {
	if cfg == nil || cfg.Mode != config.ModeProject {
		return "", false
	}
	repoDir := normalizeConfigRelPath(cfg.Specialists.RepoDir, platform)
	if repoDir == "" {
		repoDir = ".maldrek/specialists"
	}
	cand := normalizeCandidateRelPath(relPath, caseInsensitive)
	prefix := repoDir
	if caseInsensitive {
		prefix = strings.ToLower(prefix)
	}
	if !strings.HasPrefix(cand, prefix+"/") {
		return "", false
	}
	rest := strings.TrimPrefix(cand, prefix+"/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || !strings.EqualFold(parts[1], "SKILL.md") {
		return "", false
	}
	domain := strings.ToLower(strings.TrimSpace(parts[0]))
	if _, err := skills.ValidateDomainSlug(domain); err != nil {
		return "", false
	}
	return domain, true
}

func extractMutatingCleanTempPaths(cmds []parsedShellCmd) []string {
	var out []string
	for _, sc := range cmds {
		if !isMaldrekBin(sc.bin) {
			continue
		}
		parsed := parseStewardkitCommand(sc.rawArgs)
		if parsed.help || parsed.dryRun || len(parsed.positionals) == 0 || !strings.EqualFold(parsed.positionals[0], "clean") {
			continue
		}
		out = append(out, parsed.tempPaths...)
	}
	return out
}

func evaluateConfigAntiTamperMode(cfg *config.Config) string {
	if cfg == nil {
		return "enforce"
	}
	return cfg.EffectiveConfigAntiTamper()
}

func applyConfigAntiTamperOutcome(
	cfg *config.Config,
	event, antiTamperMode, msg string,
	advisories *[]string,
) *GuardDecision {
	switch antiTamperMode {
	case "off":
		return nil
	case "advisory":
		*advisories = append(*advisories, "Config anti-tamper advisory: "+msg)
		return nil
	default:
		mode := config.ModeProject
		if cfg != nil && cfg.Mode != "" {
			mode = cfg.Mode
		}
		return denyGuardDecision(mode, event, "git_hook_bypass", msg)
	}
}

func checkPreToolUseShellHardBans(
	shellCmds []parsedShellCmd,
	resolvedRoot string,
	cfg *config.Config,
	event string,
) (*GuardDecision, string) {
	antiTamperMode := evaluateConfigAntiTamperMode(cfg)
	var advisories []string
	for _, sc := range shellCmds {
		if sc.bin == "git" && isForcePushCommand(sc.gitSub, sc.gitArgs) {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"force_push",
				"force-push is forbidden by Maldrek workflow rules (never force-push)",
			), ""
		}
		if bypass, reason := isGitHookBypassCommand(sc); bypass {
			return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", reason), ""
		}
		if isMaldrekBin(sc.bin) {
			if tamper, reason := isStewardkitGuardrailTamper(sc.rawArgs); tamper {
				if dec := applyConfigAntiTamperOutcome(cfg, event, antiTamperMode, reason, &advisories); dec != nil {
					return dec, ""
				}
			}
			if dec := checkStewardkitAgentAllowOnce(sc.rawArgs, resolvedRoot, cfg, event); dec != nil {
				return dec, ""
			}
		}
	}
	return nil, joinWorkflowAdvisories(advisories...)
}

func checkPreToolUseFreeze(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	event string,
	opts GuardOptions,
) (*GuardDecision, error) {
	freezeRes, freezeErr := sweepreceipt.ReadFreezeState(ctx, resolvedRoot, sweepreceipt.FreezeOptions{
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
		Now:      opts.Now,
	})
	if freezeErr != nil {
		return nil, wrapHooksError(freezeErr, "unable to verify sweep freeze state: %s", prescreens.RedactSecretsInText(freezeErr.Error()))
	}
	if freezeRes != nil && freezeRes.Active {
		return denyGuardDecision(
			cfg.Mode,
			event,
			"active_freeze",
			"repository is frozen for an active review sweep; edits and git mutations are blocked until you run 'maldrek sweep-prep --unfreeze'",
		), nil
	}
	return nil, nil
}

func collectRequiredAllowOnceActions(
	insideRepoPaths []string,
	hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR bool,
	resolvedRoot string,
	giCache *gitignoreEvalCache,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) ([]requiredAllowOnce, string) {
	if resolvedRoot == "" || nonGitGlobal {
		return nil, ""
	}
	var required []requiredAllowOnce
	var advisories []string

	protMode := "enforce"
	if cfg != nil {
		protMode = cfg.EffectiveProtectedFilesMode()
	}
	branchChecked := false
	var branchApproved bool
	var branchName string
	var branchApproval *sweepreceipt.BranchProtectedApproval
	var branchApprovalErr error
	checkBranchApproval := func() {
		if branchChecked || protMode != "enforce" {
			return
		}
		branchChecked = true
		gitRoot, br := sweepreceipt.ResolveCurrentBranchPureFS(resolvedRoot)
		branchName = br
		if br == "" {
			return
		}
		storeRepo := resolvedRoot
		if cfg != nil && cfg.Mode == config.ModeGlobal && gitRoot != "" {
			storeRepo = gitRoot
		}
		branchApproval, branchApproved, branchApprovalErr = sweepreceipt.ReadBranchProtectedApproval(storeRepo, cfg.Mode, br, config.ResolveOptions{
			HomeDir:  opts.HomeDir,
			Env:      opts.Env,
			Platform: opts.Platform,
		})
	}

	// Rule 5 (protected_files — ALL sessions): governed by bar.protected_files_mode.
	if protMode != "off" && len(insideRepoPaths) > 0 && len(cfg.Bar.ProtectedFiles) > 0 {
		protectedHits := matchProtectedFiles(insideRepoPaths, cfg.Bar.ProtectedFiles, caseInsensitive, opts.Platform)
		if len(protectedHits) > 0 {
			hitList := strings.Join(prescreens.RedactStringSlice(protectedHits), ", ")
			if protMode == "advisory" {
				advisories = append(advisories, fmt.Sprintf(
					"Protected file advisory (bar.protected_files_mode=advisory): editing bar.protected_files (%s).",
					hitList,
				))
			} else {
				checkBranchApproval()
				if branchApprovalErr == nil && branchApproved && branchApproval != nil {
					advisories = append(advisories, fmt.Sprintf(
						"Protected file edit (%s) allowed by branch-scoped approval on %s (%s).",
						hitList,
						prescreens.RedactSecretsInText(branchName),
						prescreens.RedactSecretsInText(branchApproval.Reason),
					))
				} else if branchApprovalErr != nil {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionProtectedFile,
						rule:   "protected_files",
						reason: fmt.Sprintf(
							"edit to bar.protected_files (%s) blocked: unable to verify branch-scoped protected approval (%s); repair store or re-grant via '%s'",
							hitList,
							sanitizeGuardAdvisoryInline(branchApprovalErr.Error()),
							formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
						),
					})
				} else {
					required = append(required, requiredAllowOnce{
						action: sweepreceipt.AllowActionProtectedFile,
						rule:   "protected_files",
						reason: fmt.Sprintf(
							"unapproved edit to bar.protected_files (%s) blocked; obtain owner approval and run '%s'",
							hitList, formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
						),
					})
				}
			}
		}
	}

	// Rule 5b (blocked_new_globs — ALL sessions, Project Mode): governed by bar.protected_files_mode.
	if protMode != "off" && cfg.Mode == config.ModeProject && len(insideRepoPaths) > 0 && len(cfg.Bar.BlockedNewGlobs) > 0 {
		toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
		if !isDeleteFileTool(toolLower) {
			if blockedHits := matchBlockedNewFiles(resolvedRoot, insideRepoPaths, cfg.Bar.BlockedNewGlobs, opts.Platform); len(blockedHits) > 0 {
				hitList := strings.Join(prescreens.RedactStringSlice(blockedHits), ", ")
				if protMode == "advisory" {
					advisories = append(advisories, fmt.Sprintf(
						"Blocked new glob advisory (bar.protected_files_mode=advisory): creating new file(s) matching bar.blocked_new_globs (%s).",
						hitList,
					))
				} else {
					checkBranchApproval()
					if branchApprovalErr == nil && branchApproved && branchApproval != nil {
						advisories = append(advisories, fmt.Sprintf(
							"New file(s) matching bar.blocked_new_globs (%s) allowed by branch-scoped approval on %s (%s).",
							hitList,
							prescreens.RedactSecretsInText(branchName),
							prescreens.RedactSecretsInText(branchApproval.Reason),
						))
					} else if branchApprovalErr != nil {
						required = append(required, requiredAllowOnce{
							action: sweepreceipt.AllowActionProtectedFile,
							rule:   "blocked_new_globs",
							reason: fmt.Sprintf(
								"creating new file(s) matching bar.blocked_new_globs (%s) blocked: unable to verify branch-scoped protected approval (%s); repair store or re-grant via '%s'",
								hitList,
								sanitizeGuardAdvisoryInline(branchApprovalErr.Error()),
								formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
							),
						})
					} else {
						required = append(required, requiredAllowOnce{
							action: sweepreceipt.AllowActionProtectedFile,
							rule:   "blocked_new_globs",
							reason: fmt.Sprintf(
								"creating new file(s) matching bar.blocked_new_globs (%s) blocked; obtain owner approval and run '%s'",
								hitList, formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionProtectedFile),
							),
						})
					}
				}
			}
		}
	}

	// Rule 6 (Hard Ban #1): Lead never edits repo files or runs mutating git/PR
	// commands when subagents are active (gitignored-only local writes are exempt).
	leadMode := "enforce"
	if cfg != nil {
		leadMode = cfg.EffectiveWorkflow().LeadDelegationMode
	}
	isLeadSession := strings.TrimSpace(input.AgentType) == ""
	if input.antigravityFormat && isLeadSession {
		isLeadSession = isAntigravityLeadSession(opts.Env, input.ConversationID)
	}
	if leadMode != "off" && !nonGitGlobal && isLeadSession && isSubagentsActive(cfg, opts) {
		gitignoredOnly := len(insideRepoPaths) > 0 && !hasRepoWriteCmd &&
			allInsideRepoPathsGitignoredCached(insideRepoPaths, giCache)
		if (len(insideRepoPaths) > 0 || hasRepoWriteCmd) && !gitignoredOnly {
			if leadMode == "advisory" {
				advisories = append(advisories, "Delegation reminder (workflow.lead_delegation_mode=advisory): prefer delegating repository edits to a matched specialist when subagents are active.")
			} else {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionLeadEdit,
					rule:   "hard_ban_1_lead_edit",
					reason: fmt.Sprintf("Hard Ban #1: Lead session cannot edit repository files while subagents are active; delegate to a matched specialist or grant a single-use exception via '%s'", formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionLeadEdit)),
				})
			}
		}
		if hasMutatingGit || hasMutatingGhPR {
			if leadMode == "advisory" {
				advisories = append(advisories, "Delegation reminder (workflow.lead_delegation_mode=advisory): prefer delegating mutating git/PR commands to a git-workflow specialist when subagents are active.")
			} else {
				required = append(required, requiredAllowOnce{
					action: sweepreceipt.AllowActionGitMutate,
					rule:   "hard_ban_1_lead_git",
					reason: fmt.Sprintf("Hard Ban #1: Lead session cannot run mutating git/PR commands while subagents are active; delegate to a git-workflow specialist or grant a single-use exception via '%s'", formatAllowOnceCmd(resolvedRoot, sweepreceipt.AllowActionGitMutate)),
				})
			}
		}
	}

	return required, joinWorkflowAdvisories(advisories...)
}

func resolveSinglePreToolUseTarget(
	rawTarget, resolvedRoot, effectiveCwd, tildeHome string, env map[string]string, platform string,
	gitRoots guardGitControlRoots,
) (rel string, inside, unresolvable, dotGit bool) {
	resolvedTarget, rel, inside, unresolvable := resolveTargetNormalizedPath(resolvedRoot, effectiveCwd, rawTarget, tildeHome, env, platform)
	dotGit = inside && !unresolvable && isDotGitRelPath(rel)
	if !dotGit && !unresolvable {
		dotGit = targetHitsGitControlRoots(resolvedTarget, rawTarget, effectiveCwd, resolvedRoot, tildeHome, env, platform, gitRoots)
	}
	return rel, inside, unresolvable, dotGit
}

func resolvePreToolUseFileTargets(
	targets []string,
	resolvedRoot, effectiveCwd, tildeHome string, env map[string]string, platform string,
	gitRoots guardGitControlRoots,
	resolvedCount, resolvedBytes *int,
) (insideRepoPaths, unresolvableTargets []string, dotGitHit, limitExceeded bool) {
	for _, rawTarget := range targets {
		if !chargeResolvedPath(resolvedCount, resolvedBytes, len(effectiveCwd)+1+len(rawTarget)) {
			limitExceeded = true
			break
		}
		rel, inside, unresolvable, dotGit := resolveSinglePreToolUseTarget(rawTarget, resolvedRoot, effectiveCwd, tildeHome, env, platform, gitRoots)
		if dotGit {
			dotGitHit = true
		}
		if inside {
			insideRepoPaths = append(insideRepoPaths, rel)
		}
		if unresolvable {
			unresolvableTargets = append(unresolvableTargets, prescreens.RedactSecretsInText(rawTarget))
		}
	}
	return insideRepoPaths, unresolvableTargets, dotGitHit, limitExceeded
}

func resolveStewardkitWriteTargets(
	cls stewardkitClassification,
	resolvedRoot, cmdCwd, tildeHome string, env map[string]string, platform string,
	gitRoots guardGitControlRoots,
	resolvedCount, resolvedBytes *int,
) (insidePaths, unresPaths []string, dotGitHit, limitExceeded bool) {
	runBatch := func(targets []string, useCwd bool) bool {
		if len(targets) == 0 {
			return false
		}
		baseDir := cmdCwd
		if !useCwd {
			baseDir = resolveStewardkitBaseDir(resolvedRoot, cmdCwd, cls.repoArg, tildeHome, env, platform)
		}
		inB, unB, dgB, limB := resolvePreToolUseFileTargets(targets, resolvedRoot, baseDir, tildeHome, env, platform, gitRoots, resolvedCount, resolvedBytes)
		unresPaths = append(unresPaths, unB...)
		if dgB {
			dotGitHit = true
			return true
		}
		if limB {
			limitExceeded = true
			return true
		}
		insidePaths = append(insidePaths, inB...)
		return false
	}
	if runBatch(cls.writeTargets, false) {
		return nil, unresPaths, dotGitHit, limitExceeded
	}
	if runBatch(cls.conditionalTargets, cls.useCwdForCond) {
		return nil, unresPaths, dotGitHit, limitExceeded
	}
	return insidePaths, unresPaths, false, false
}

func evaluatePreToolUse(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	gitRoots guardGitControlRoots,
	cfg *config.Config,
	event, effectiveFormat string,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) (*GuardDecision, error) {
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	if subagentSpawnTools[toolLower] {
		return checkPreToolUseSubagentSpawn(ctx, resolvedRoot, effectiveCwd, cfg, event, effectiveFormat, input, opts, nonGitGlobal)
	}
	if subagentMessageTools[toolLower] {
		persistAllowedSubagentMessage(resolvedRoot, cfg, input, opts, effectiveFormat, nonGitGlobal)
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	isFileWrite := fileWriteTools[toolLower]
	isShell := shellExecTools[toolLower]
	if !isFileWrite && !isShell {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	tildeHome := resolveFirstTildeHome(opts)
	resolvedCount, resolvedBytes := 0, 0
	var insideRepoPaths []string
	var unresolvableTargets []string
	var targetLimitExceeded bool
	var guardAdvisories []string
	if isFileWrite {
		writeTargets, patchLim, patchInvalid := extractFileWriteTargetsForTool(toolLower, input.ToolInput)
		if dec, adv := checkConfigAntiTamperTargets(writeTargets, resolvedRoot, effectiveCwd, tildeHome, false, cfg, event, opts); dec != nil {
			return dec, nil
		} else if adv != "" {
			guardAdvisories = append(guardAdvisories, adv)
		}
		if nonGitGlobal {
			return allowGuardDecision(cfg.Mode, event, "", joinWorkflowAdvisories(guardAdvisories...), false), nil
		}
		if patchInvalid != "" && !nonGitGlobal && resolvedRoot != "" {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"invalid_target_path",
				fmt.Sprintf("patch write tool payload contains invalid file target (%s)", patchInvalid),
			), nil
		}
		if !patchLim && patchWriteTools[toolLower] && !nonGitGlobal && resolvedRoot != "" && len(writeTargets) == 0 {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"invalid_target_path",
				"patch write tool payload contains no extractable file targets; provide explicit patch headers",
			), nil
		}
		var dotGitHit, resolveLim bool
		insideRepoPaths, unresolvableTargets, dotGitHit, resolveLim = resolvePreToolUseFileTargets(
			writeTargets,
			resolvedRoot,
			effectiveCwd,
			tildeHome,
			opts.Env,
			opts.Platform,
			gitRoots,
			&resolvedCount,
			&resolvedBytes,
		)
		targetLimitExceeded = resolveLim || (patchLim && !nonGitGlobal && resolvedRoot != "")
		if !nonGitGlobal && dotGitHit {
			return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", "modifying .git/ files is forbidden by Maldrek workflow rules (never bypass git hooks)"), nil
		}
	}

	var parsedShell parsedGuardShell
	if isShell {
		cmdStr, invalidReason := extractShellCommand(input.ToolInput)
		if invalidReason != "" {
			parsedShell.truncated = true
			parsedShell.truncateReason = invalidReason
		} else {
			parsedShell = parseGuardShellCommandsWithPlatform(cmdStr, opts.Platform)
		}
	}

	if dec, adv := checkConfigAntiTamperTargets(parsedShell.configTamperTargets, resolvedRoot, effectiveCwd, tildeHome, false, cfg, event, opts); dec != nil {
		return dec, nil
	} else if adv != "" {
		guardAdvisories = append(guardAdvisories, adv)
	}
	if dec, adv := checkStewardkitInitAntiTamperWithAdvisory(parsedShell.cmds, resolvedRoot, effectiveCwd, tildeHome, cfg, event, opts); dec != nil {
		return dec, nil
	} else if adv != "" {
		guardAdvisories = append(guardAdvisories, adv)
	}
	if cleanTempPaths := extractMutatingCleanTempPaths(parsedShell.cmds); len(cleanTempPaths) > 0 {
		if dec, adv := checkConfigAntiTamperTargets(cleanTempPaths, resolvedRoot, effectiveCwd, tildeHome, true, cfg, event, opts); dec != nil {
			return dec, nil
		} else if adv != "" {
			guardAdvisories = append(guardAdvisories, adv)
		}
	}
	if dec, adv := checkPreToolUseShellHardBans(parsedShell.cmds, resolvedRoot, cfg, event); dec != nil {
		return dec, nil
	} else if adv != "" {
		guardAdvisories = append(guardAdvisories, adv)
	}

	giCache := newGitignoreEvalCache(resolvedRoot, gitRoots, cfg, caseInsensitive, opts.Platform)
	hasRepoWriteCmd := false
	hasMutatingCleanCmd := false
	hasMutatingGit := false
	hasMutatingGhPR := false
	for _, sc := range parsedShell.cmds {
		if sc.bin == "git" && isMutatingGitSubcommand(sc.gitSub, sc.gitArgs) {
			hasMutatingGit = true
		}
		if isMaldrekBin(sc.bin) {
			cls := classifyStewardkitCommand(sc, cfg, opts)
			if len(cls.writeTargets) > 0 {
				writeBaseDir := resolveStewardkitBaseDir(resolvedRoot, effectiveCwd, cls.repoArg, tildeHome, opts.Env, opts.Platform)
				if dec, adv := checkConfigAntiTamperTargets(cls.writeTargets, resolvedRoot, writeBaseDir, tildeHome, false, cfg, event, opts); dec != nil {
					return dec, nil
				} else if adv != "" {
					guardAdvisories = append(guardAdvisories, adv)
				}
			}
			if len(cls.conditionalTargets) > 0 {
				condBaseDir := effectiveCwd
				if !cls.useCwdForCond {
					condBaseDir = resolveStewardkitBaseDir(resolvedRoot, effectiveCwd, cls.repoArg, tildeHome, opts.Env, opts.Platform)
				}
				if dec, adv := checkConfigAntiTamperTargets(cls.conditionalTargets, resolvedRoot, condBaseDir, tildeHome, false, cfg, event, opts); dec != nil {
					return dec, nil
				} else if adv != "" {
					guardAdvisories = append(guardAdvisories, adv)
				}
			}
			if cls.repoWriting {
				hasRepoWriteCmd = true
			}
			if cls.mutatingClean {
				hasMutatingCleanCmd = true
			}
			if (len(cls.writeTargets) > 0 || len(cls.conditionalTargets) > 0) && !targetLimitExceeded {
				swInside, swUnres, dotGit, swLim := resolveStewardkitWriteTargets(
					cls, resolvedRoot, effectiveCwd, tildeHome, opts.Env, opts.Platform, gitRoots, &resolvedCount, &resolvedBytes,
				)
				if dotGit {
					return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", "modifying .git/ files via maldrek write command is forbidden"), nil
				}
				if swLim {
					targetLimitExceeded = true
				}
				unresolvableTargets = append(unresolvableTargets, swUnres...)
				insideRepoPaths = append(insideRepoPaths, swInside...)
			}
		}
		if sc.bin == "gh" && isMutatingGhPRCommand(sc.rawArgs) {
			hasMutatingGhPR = true
		}
	}

	// Active sweep freeze (ALL sessions): block repo writes, mutating git/stewardkit,
	// non-dry-run maldrek clean, user-config set-tier, and mutating gh pr while frozen
	// (gitignored-only local writes are exempt).
	if !nonGitGlobal && resolvedRoot != "" {
		hasUserConfigSetTier := hasMutatingUserConfigSetTier(parsedShell.cmds)
		gitignoredOnly := !hasRepoWriteCmd && !hasMutatingCleanCmd && !hasMutatingGit && !hasMutatingGhPR && !hasUserConfigSetTier &&
			len(insideRepoPaths) > 0 &&
			allInsideRepoPathsGitignoredCached(insideRepoPaths, giCache)
		if (len(insideRepoPaths) > 0 || hasRepoWriteCmd || hasMutatingCleanCmd || hasMutatingGit || hasMutatingGhPR || hasUserConfigSetTier) && !gitignoredOnly {
			if dec, err := checkPreToolUseFreeze(ctx, resolvedRoot, cfg, event, opts); err != nil || dec != nil {
				return dec, err
			}
		}
	}

	if len(unresolvableTargets) > 0 {
		slices.Sort(unresolvableTargets)
		return denyGuardDecision(
			cfg.Mode,
			event,
			"invalid_target_path",
			fmt.Sprintf("file write target cannot be safely resolved (symlink cycle or invalid path): %s", strings.Join(unresolvableTargets, ", ")),
		), nil
	}
	if targetLimitExceeded {
		return denyGuardDecision(
			cfg.Mode,
			event,
			"invalid_target_path",
			fmt.Sprintf("file write path resolution exceeded Maldrek safety limit (%d distinct paths / %d bytes); split edits into smaller batches", maxGuardResolvedPaths, maxGuardResolvedPathBytes),
		), nil
	}
	if parsedShell.truncated {
		reason := "shell command exceeded Maldrek parser safety limits; split the command into smaller invocations"
		if parsedShell.truncateReason != "" {
			reason = fmt.Sprintf("shell command exceeded Maldrek parser safety limits (%s); split the command into smaller invocations", parsedShell.truncateReason)
		}
		return denyGuardDecision(cfg.Mode, event, "shell_parse_limit", reason), nil
	}

	required, reqAdv := collectRequiredAllowOnceActions(
		insideRepoPaths,
		hasRepoWriteCmd,
		hasMutatingGit,
		hasMutatingGhPR,
		resolvedRoot,
		giCache,
		cfg,
		input,
		opts,
		caseInsensitive,
		nonGitGlobal,
	)
	guardAdvisories = append(guardAdvisories, reqAdv)
	return finalizePreToolUseGuard(
		ctx, resolvedRoot, effectiveCwd, gitRoots, cfg, event, input, opts, required,
		insideRepoPaths, parsedShell.cmds, hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR, caseInsensitive, nonGitGlobal, giCache,
		guardAdvisories...,
	)
}

func computeGuardCallFingerprint(input GuardInput, effectiveCwd, requestedAction string) string {
	cleanEffectiveCwd := strings.TrimSpace(effectiveCwd)
	if cleanEffectiveCwd != "" {
		cleanEffectiveCwd = filepath.Clean(cleanEffectiveCwd)
	}
	payload := struct {
		Action         string         `json:"action"`
		ConversationID string         `json:"conversation_id"`
		SessionID      string         `json:"session_id"`
		AgentType      string         `json:"agent_type"`
		Cwd            string         `json:"cwd"`
		EffectiveCwd   string         `json:"effective_cwd"`
		ToolName       string         `json:"tool_name"`
		ToolInput      map[string]any `json:"tool_input"`
	}{
		Action:         strings.TrimSpace(requestedAction),
		ConversationID: strings.TrimSpace(input.ConversationID),
		SessionID:      strings.TrimSpace(input.SessionID),
		AgentType:      strings.TrimSpace(input.AgentType),
		Cwd:            strings.TrimSpace(input.Cwd),
		EffectiveCwd:   cleanEffectiveCwd,
		ToolName:       strings.TrimSpace(input.ToolName),
		ToolInput:      input.ToolInput,
	}
	raw, err := prescreens.MarshalJSONNoEscape(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type postToolUseSpecialistState struct {
	checked       map[string]bool
	repoCtxLoaded bool
	repoCtx       *skills.RepoContextPacket
	repoCtxErr    error
	ctxWarned     bool
}

func (ps *postToolUseSpecialistState) validate(
	ctx context.Context,
	resolvedRoot, relPath string,
	cfg *config.Config,
	opts GuardOptions,
	caseInsensitive bool,
) string {
	domain, ok := extractRepoSpecialistDomain(relPath, cfg, caseInsensitive, opts.Platform)
	if !ok {
		return ""
	}
	key := relPath
	if caseInsensitive {
		key = strings.ToLower(relPath)
	}
	if ps.checked[key] {
		return ""
	}
	ps.checked[key] = true
	if !ps.repoCtxLoaded {
		ps.repoCtxLoaded = true
		ps.repoCtx, ps.repoCtxErr = skills.InspectRepoContext(ctx, resolvedRoot, cfg, skills.TailorContextOptions{
			Env:      opts.Env,
			Platform: opts.Platform,
		})
	}
	if ps.repoCtxErr != nil {
		if ps.ctxWarned {
			return ""
		}
		ps.ctxWarned = true
		return fmt.Sprintf(
			"Specialist validation warning (%s): %s",
			prescreens.RedactSecretsInText(relPath),
			prescreens.RedactSecretsInText(ps.repoCtxErr.Error()),
		)
	}
	fullPath := filepath.Join(resolvedRoot, filepath.FromSlash(relPath))
	valRes, valErr := skills.ValidateTailoredSkillFile(ctx, fullPath, skills.ValidateTailoredOptions{
		Domain:   domain,
		RepoRoot: resolvedRoot,
		Config:   cfg,
		Context:  ps.repoCtx,
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
		Now:      opts.Now,
	})
	if valErr != nil {
		return fmt.Sprintf(
			"Specialist validation warning (%s): %s",
			prescreens.RedactSecretsInText(relPath),
			prescreens.RedactSecretsInText(valErr.Error()),
		)
	}
	if valRes != nil && !valRes.OK {
		errs := make([]string, 0, len(valRes.Errors))
		for _, issue := range valRes.Errors {
			errs = append(errs, fmt.Sprintf("[%s] %s", issue.Code, prescreens.RedactSecretsInText(issue.Message)))
		}
		return fmt.Sprintf(
			"Specialist validation failed (%s): %s",
			prescreens.RedactSecretsInText(relPath),
			strings.Join(errs, "; "),
		)
	}
	return ""
}

func evaluatePostToolUse(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) *GuardDecision {
	if nonGitGlobal {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	if subagentSpawnTools[toolLower] {
		return evaluatePostToolUseSubagent(resolvedRoot, cfg, input, opts, nonGitGlobal)
	}
	if !fileWriteTools[toolLower] || resolvedRoot == "" {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}

	targets, patchLim, patchInvalid := extractFileWriteTargetsForTool(toolLower, input.ToolInput)
	var notes []string
	if patchInvalid != "" {
		notes = append(notes, fmt.Sprintf("PostToolUse patch inspection warning: %s", patchInvalid))
	} else if patchLim {
		notes = append(notes, fmt.Sprintf("PostToolUse path inspection truncated at safety limit (%d distinct targets / %d bytes; split large multi-file edits into smaller batches)", maxGuardResolvedPaths, maxGuardResolvedPathBytes))
	}
	docsTestsNorm := normalizeConfigRelPath(cfg.Docs.Tests, opts.Platform)
	checkedTestsDoc := false
	checkedConfigSync := false
	tildeHome := resolveFirstTildeHome(opts)
	resolvedBytes := 0
	specState := postToolUseSpecialistState{checked: make(map[string]bool)}

	for i, rawTarget := range targets {
		if i >= maxGuardResolvedPaths || !chargeResolvedPathBytes(&resolvedBytes, len(effectiveCwd)+1+len(rawTarget)) {
			notes = append(notes, fmt.Sprintf("PostToolUse path inspection truncated at safety limit (%d distinct targets / %d bytes; split large multi-file edits into smaller batches)", maxGuardResolvedPaths, maxGuardResolvedPathBytes))
			break
		}
		relPath, inside, unresolvable := resolveTargetRelativeToRepo(resolvedRoot, effectiveCwd, rawTarget, tildeHome, opts.Env, opts.Platform)
		if !inside || unresolvable || relPath == "" {
			continue
		}

		// 1. docs.tests figure check
		if !checkedTestsDoc && docsTestsNorm != "" && cfg.Bar.NoTestFiguresInDocs &&
			pathMatchesProtectedEntry(relPath, docsTestsNorm, caseInsensitive, opts.Platform) {
			checkedTestsDoc = true
			viols, parseErrs := checkbar.ScanTestsDocForFigures(resolvedRoot, cfg.Docs.Tests, cfg.Bar.RealCasesOnly)
			if len(viols) > 0 {
				notes = append(notes, fmt.Sprintf(
					"Bar warning (no_test_figures_in_docs): detected %d concrete test figure(s) in %s (e.g., line %d: %s). Keep test figures in test code only.",
					len(viols),
					prescreens.RedactSecretsInText(cfg.Docs.Tests),
					viols[0].Line,
					prescreens.RedactSecretsInText(viols[0].Reason),
				))
			} else if len(parseErrs) > 0 {
				notes = append(notes, fmt.Sprintf(
					"Bar warning (no_test_figures_in_docs): unable to scan %s: %s",
					prescreens.RedactSecretsInText(cfg.Docs.Tests),
					prescreens.RedactSecretsInText(parseErrs[0]),
				))
			}
		}

		// 2. Repo-stored specialist SKILL.md validation
		if note := specState.validate(ctx, resolvedRoot, relPath, cfg, opts, caseInsensitive); note != "" {
			notes = append(notes, note)
		}

		// 3. .maldrek.toml / .stewardkit.toml validation + sync drift check
		isConfigFile := (caseInsensitive && (strings.EqualFold(relPath, config.ConfigFilename) || strings.EqualFold(relPath, config.LegacyConfigFilename))) ||
			relPath == config.ConfigFilename || relPath == config.LegacyConfigFilename
		if !checkedConfigSync && isConfigFile {
			checkedConfigSync = true
			matchedCfg := config.ConfigFilename
			if (caseInsensitive && strings.EqualFold(relPath, config.LegacyConfigFilename)) || relPath == config.LegacyConfigFilename {
				matchedCfg = config.LegacyConfigFilename
			}
			loaded, loadErr := config.Load(ctx, resolvedRoot, config.LoadOptions{
				HomeDir:  opts.HomeDir,
				Env:      opts.Env,
				Platform: opts.Platform,
			})
			if loadErr != nil {
				notes = append(notes, fmt.Sprintf(
					"Config validation failed (%s): %s",
					matchedCfg,
					prescreens.RedactSecretsInText(loadErr.Error()),
				))
			} else {
				drifted, warnings := installer.CheckSyncDrift(ctx, resolvedRoot, loaded)
				if len(drifted) > 0 || len(warnings) > 0 {
					detail := strings.Join(prescreens.RedactStringSlice(warnings), "; ")
					if detail == "" {
						detail = fmt.Sprintf("managed files out of sync: %s — run 'maldrek sync'", strings.Join(prescreens.RedactStringSlice(drifted), ", "))
					}
					notes = append(notes, fmt.Sprintf("Config sync drift after editing %s: %s", matchedCfg, detail))
				}
			}
		}
	}

	return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", strings.Join(notes, "\n"), false)
}

// EvaluateGuard evaluates a Claude Code / harness PreToolUse, PostToolUse, or Stop
// payload in pure Go with zero subprocesses on the PreToolUse fast path.
func EvaluateGuard(
	ctx context.Context,
	repoRoot string,
	rawStdin []byte,
	opts GuardOptions,
) (*GuardDecision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	input, effectiveFormat, err := parseGuardStdinPayload(rawStdin, opts.Format)
	if err != nil {
		return nil, err
	}

	event := normalizeGuardEventName(opts.Event)
	if event == "" {
		event = normalizeGuardEventName(input.HookEventName)
	}
	if event == "" {
		event = GuardEventPreToolUse
	}

	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &GuardDecision{
			OK:              true,
			Mode:            config.ModeExcluded,
			Event:           event,
			Decision:        GuardDecisionAllow,
			EffectiveFormat: effectiveFormat,
		}, nil
	}

	rawBaseDir := strings.TrimSpace(repoRoot)
	if rawBaseDir == "" {
		rawBaseDir = strings.TrimSpace(input.Cwd)
	}
	if rawBaseDir == "" {
		rawBaseDir = strings.TrimSpace(opts.FallbackRepoDir)
	}
	effectiveRoot := rawBaseDir
	simWinDrivePath := isWinPlatform(opts.Platform) && runtime.GOOS != "windows" &&
		fsutil.IsAnchoredPath(effectiveRoot) && !filepath.IsAbs(effectiveRoot)
	if effectiveRoot != "" && !simWinDrivePath {
		if found, ferr := config.FindRepoRootWithEnv(effectiveRoot, opts.Env, opts.Platform); ferr == nil && found != "" {
			effectiveRoot = found
		}
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}

	var cfg *config.Config
	if opts.Config == nil && effectiveRoot == "" {
		cfg = defaultGlobalConfig()
	} else {
		var excluded bool
		ctx, cfg, excluded, err = prepareHookConfig(ctx, effectiveRoot, opts.Config, resolveOpts, true)
		if err != nil {
			if event == GuardEventPostToolUse {
				note := fmt.Sprintf("Config validation failed (%s): %s", config.ConfigFilename, prescreens.RedactSecretsInText(err.Error()))
				dec := allowGuardDecision(config.ModeProject, GuardEventPostToolUse, "", note, false)
				dec.EffectiveFormat = effectiveFormat
				return dec, nil
			}
			return nil, err
		}
		if excluded {
			return &GuardDecision{
				OK:              true,
				Mode:            config.ModeExcluded,
				Event:           event,
				Decision:        GuardDecisionAllow,
				EffectiveFormat: effectiveFormat,
			}, nil
		}
	}

	initialRoot := ""
	if effectiveRoot != "" {
		if simWinDrivePath {
			initialRoot = effectiveRoot
		} else {
			if r, rerr := resolveHookRepoRoot(effectiveRoot, opts.Env, opts.Platform); rerr == nil {
				initialRoot = r
			} else if exp, expErr := config.ExpandUserWithEnv(effectiveRoot, opts.Env, opts.Platform); expErr == nil {
				initialRoot = filepath.Clean(exp)
			} else {
				initialRoot = filepath.Clean(effectiveRoot)
			}
		}
	}

	resolvedRoot := initialRoot
	nonGitGlobal := false
	gitRoot := ""
	if resolvedRoot != "" && !simWinDrivePath {
		gitRoot = gitutil.FindGitRootPureFS(resolvedRoot)
	}
	if cfg.Mode == config.ModeGlobal {
		if resolvedRoot == "" || gitRoot == "" {
			nonGitGlobal = true
		} else {
			resolvedRoot = gitRoot
		}
	}
	gitRoots := gitutil.ResolveGitControlDirsPureFS(gitRoot)

	effectiveCwd := initialRoot
	rawCwd := strings.TrimSpace(input.Cwd)
	if rawCwd == "" {
		rawCwd = rawBaseDir
	}
	if rawCwd != "" {
		simWinCwd := isWinPlatform(opts.Platform) && runtime.GOOS != "windows" &&
			fsutil.IsAnchoredPath(rawCwd) && !filepath.IsAbs(rawCwd)
		if simWinCwd {
			effectiveCwd = rawCwd
		} else {
			expandedCwd, expErr := config.ExpandUserWithEnv(rawCwd, opts.Env, opts.Platform)
			if expErr != nil {
				expandedCwd = rawCwd
			}
			if r, rerr := fsutil.ResolveExistingPrefix(expandedCwd); rerr == nil {
				effectiveCwd = r
			} else {
				effectiveCwd = filepath.Clean(expandedCwd)
			}
		}
	}

	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)
	if event == GuardEventStop {
		return evaluateStopHook(ctx, resolvedRoot, cfg, input, opts, effectiveFormat, nonGitGlobal)
	}
	if event == GuardEventPostToolUse {
		dec := evaluatePostToolUse(ctx, resolvedRoot, effectiveCwd, cfg, input, opts, caseInsensitive, nonGitGlobal)
		dec.EffectiveFormat = effectiveFormat
		return dec, nil
	}
	dec, err := evaluatePreToolUse(ctx, resolvedRoot, effectiveCwd, gitRoots, cfg, event, effectiveFormat, input, opts, caseInsensitive, nonGitGlobal)
	if dec != nil {
		dec.EffectiveFormat = effectiveFormat
	}
	return dec, err
}
