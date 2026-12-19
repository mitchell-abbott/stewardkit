package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

var (
	fileWriteTools = map[string]bool{
		"write":                      true,
		"edit":                       true,
		"multiedit":                  true,
		"notebookedit":               true,
		"write_file":                 true,
		"edit_file":                  true,
		"replace_file_content":       true,
		"multi_replace_file_content": true,
	}

	shellExecTools = map[string]bool{
		"bash":            true,
		"run_command":     true,
		"shell":           true,
		"execute_command": true,
	}

	shellWrapperBins = map[string]bool{
		"command": true,
		"env":     true,
		"sudo":    true,
		"time":    true,
		"noglob":  true,
		"nohup":   true,
		"nice":    true,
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
	}

	gitAlwaysMutatingSubcommands = map[string]bool{
		"add":         true,
		"commit":      true,
		"push":        true,
		"switch":      true,
		"checkout":    true,
		"merge":       true,
		"rebase":      true,
		"reset":       true,
		"cherry-pick": true,
		"rm":          true,
		"mv":          true,
		"restore":     true,
		"clean":       true,
		"revert":      true,
		"am":          true,
		"apply":       true,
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
)

func isCaseInsensitivePlatform(platform string) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = runtime.GOOS
	}
	return p == "darwin" || p == "windows" || p == "win32"
}

func allowGuardDecision(mode, event, reason, additionalContext string, allowOnceConsumed bool) *GuardDecision {
	var hso *ClaudeHookSpecificOutput
	switch event {
	case GuardEventPreToolUse:
		hso = &ClaudeHookSpecificOutput{
			HookEventName:            event,
			PermissionDecision:       GuardDecisionAllow,
			PermissionDecisionReason: reason,
			AdditionalContext:        additionalContext,
		}
	case GuardEventPostToolUse:
		if additionalContext != "" {
			hso = &ClaudeHookSpecificOutput{
				HookEventName:     event,
				AdditionalContext: additionalContext,
			}
		}
	}
	return &GuardDecision{
		OK:                 true,
		Mode:               mode,
		Event:              event,
		Decision:           GuardDecisionAllow,
		Reason:             reason,
		AdditionalContext:  additionalContext,
		AllowOnceConsumed:  allowOnceConsumed,
		HookSpecificOutput: hso,
	}
}

func denyGuardDecision(mode, event, rule, reason string) *GuardDecision {
	return &GuardDecision{
		OK:       false,
		Mode:     mode,
		Event:    event,
		Decision: GuardDecisionDeny,
		Rule:     rule,
		Reason:   reason,
		HookSpecificOutput: &ClaudeHookSpecificOutput{
			HookEventName:            event,
			PermissionDecision:       GuardDecisionDeny,
			PermissionDecisionReason: reason,
		},
	}
}

func extractFileWriteTargets(toolInput map[string]any) []string {
	if len(toolInput) == 0 {
		return nil
	}
	keys := []string{"file_path", "path", "TargetFile", "notebook_path", "AbsolutePath"}
	seen := make(map[string]bool)
	var out []string
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, k := range keys {
		if v, ok := toolInput[k].(string); ok {
			addPath(v)
		}
	}
	if edits, ok := toolInput["edits"].([]any); ok {
		for _, item := range edits {
			if m, ok := item.(map[string]any); ok {
				for _, k := range keys {
					if v, ok := m[k].(string); ok {
						addPath(v)
					}
				}
			}
		}
	}
	return out
}

func extractShellCommand(toolInput map[string]any) string {
	if len(toolInput) == 0 {
		return ""
	}
	for _, k := range []string{"command", "CommandLine", "cmd"} {
		if v, ok := toolInput[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// resolveTargetRelativeToRepo maps rawTarget against resolvedRoot without
// spawning subprocesses, returning (repoRelSlash, insideRepo).
func resolveTargetRelativeToRepo(resolvedRoot, rawTarget, platform string) (string, bool) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || resolvedRoot == "" {
		return "", false
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil {
		expanded = trimmed
	}

	candidate := expanded
	if !filepath.IsAbs(candidate) {
		candidate = fsutil.JoinPreservingRaw(resolvedRoot, candidate)
	}

	resolvedTarget, err := fsutil.ResolvePathStrictCycles(candidate)
	if err != nil {
		resolvedTarget = filepath.Clean(candidate)
	}
	if !fsutil.IsWithinRoot(resolvedRoot, resolvedTarget) {
		return "", false
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	if isWinPlatform(platform) {
		rel = strings.ReplaceAll(rel, `\`, "/")
	}
	return rel, true
}

// splitShellSegments splits a shell command string into individual command
// segments on unquoted &&, ||, ;, |, and newline delimiters.
func splitShellSegments(cmd string) []string {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble {
			switch ch {
			case ';', '\n', '\r':
				flush()
				continue
			case '&':
				if i+1 < len(cmd) && cmd[i+1] == '&' {
					flush()
					i++
					continue
				}
			case '|':
				flush()
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					i++
				}
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return segments
}

// tokenizeShellSegment tokenizes a single shell command segment respecting
// single quotes, double quotes, and backslash escapes.
func tokenizeShellSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}

	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if escaped {
			cur.WriteByte(ch)
			inToken = true
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			inToken = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			inToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			inToken = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t') {
			flush()
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	flush()
	return tokens
}

func isEnvAssignmentToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	key := tok[:eq]
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

func commandBaseName(raw string) string {
	// Support both '/' and '\' separators for cross-platform binary paths.
	idx := strings.LastIndexAny(raw, `/\`)
	base := raw
	if idx >= 0 {
		base = raw[idx+1:]
	}
	lower := strings.ToLower(base)
	return strings.TrimSuffix(lower, ".exe")
}

// unwrapCommandTokens strips leading KEY=VAL env assignments and common shell
// wrapper commands (`env`, `command`, `sudo`, `time`, `noglob`, `nohup`, `nice`).
func unwrapCommandTokens(tokens []string) (bin string, args []string) {
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if isEnvAssignmentToken(tok) {
			i++
			continue
		}
		base := commandBaseName(tok)
		if !shellWrapperBins[base] {
			return base, tokens[i+1:]
		}
		i++
		// Skip flags on wrapper (e.g. `env -i FOO=1`, `sudo -E`, `nice -n 10`).
		for i < len(tokens) {
			if isEnvAssignmentToken(tokens[i]) {
				i++
				continue
			}
			if strings.HasPrefix(tokens[i], "-") {
				flag := tokens[i]
				i++
				if (base == "sudo" && (flag == "-u" || flag == "-g")) ||
					(base == "env" && (flag == "-u" || flag == "-C")) ||
					(base == "nice" && flag == "-n") {
					if i < len(tokens) {
						i++
					}
				}
				continue
			}
			break
		}
	}
	return "", nil
}

// parseGitSubcommand extracts the git subcommand and its arguments while
// skipping git global options (`-C <dir>`, `-c k=v`, `--git-dir=...`, etc.).
func parseGitSubcommand(args []string) (subcmd string, subArgs []string) {
	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "--" {
			return "", nil
		}
		if gitGlobalFlagsWithArg[tok] {
			i += 2
			continue
		}
		if strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		return strings.ToLower(tok), args[i+1:]
	}
	return "", nil
}

func isForcePushCommand(subcmd string, subArgs []string) bool {
	if subcmd != "push" {
		return false
	}
	afterDoubleDash := false
	for _, arg := range subArgs {
		if !afterDoubleDash && arg == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(arg, "-") {
			if arg == "-f" || arg == "--force" || arg == "--force-with-lease" ||
				strings.HasPrefix(arg, "--force-with-lease=") || arg == "--force-if-includes" {
				return true
			}
			// Combined short flags like `-uf` or `-fu`.
			if !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsRune(arg[1:], 'f') {
				return true
			}
			continue
		}
		// Forced refspec (+<src>:<dst> or +<branch>).
		if strings.HasPrefix(arg, "+") {
			return true
		}
	}
	return false
}

func extractGitAddPaths(subcmd string, subArgs []string) []string {
	if subcmd != "add" {
		return nil
	}
	afterDoubleDash := false
	var paths []string
	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if !afterDoubleDash && arg == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(arg, "-") {
			if arg == "--chmod" || arg == "--pathspec-from-file" {
				i++
			}
			continue
		}
		paths = append(paths, arg)
	}
	return paths
}

func isMutatingGitBranch(subArgs []string) bool {
	readOnlyFlags := map[string]bool{
		"-l":             true,
		"--list":         true,
		"-a":             true,
		"--all":          true,
		"-r":             true,
		"--remotes":      true,
		"--show-current": true,
		"-v":             true,
		"-vv":            true,
		"--verbose":      true,
		"--merged":       true,
		"--no-merged":    true,
		"--contains":     true,
		"--no-contains":  true,
		"--points-at":    true,
		"--sort":         true,
		"--format":       true,
	}
	hasReadOnlyFlag := false
	positionalCount := 0
	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if arg == "--" {
			positionalCount += len(subArgs) - i - 1
			break
		}
		if strings.HasPrefix(arg, "-") {
			switch {
			case arg == "-d" || arg == "-D" || arg == "--delete" ||
				arg == "-m" || arg == "-M" || arg == "--move" ||
				arg == "-c" || arg == "-C" || arg == "--copy" ||
				arg == "-u" || arg == "--set-upstream-to" ||
				strings.HasPrefix(arg, "--set-upstream-to=") ||
				arg == "--unset-upstream" || arg == "--edit-description":
				return true
			case !strings.HasPrefix(arg, "--") && strings.ContainsAny(arg[1:], "dDmMcCu"):
				return true
			case readOnlyFlags[arg] || strings.HasPrefix(arg, "--sort=") || strings.HasPrefix(arg, "--format=") ||
				strings.HasPrefix(arg, "--contains=") || strings.HasPrefix(arg, "--merged=") ||
				strings.HasPrefix(arg, "--no-merged=") || strings.HasPrefix(arg, "--points-at="):
				hasReadOnlyFlag = true
				if arg == "--contains" || arg == "--no-contains" || arg == "--points-at" || arg == "--sort" || arg == "--format" {
					i++
				}
			}
			continue
		}
		positionalCount++
	}
	return positionalCount > 0 && !hasReadOnlyFlag
}

func isMutatingGitTag(subArgs []string) bool {
	if len(subArgs) == 0 {
		return false
	}
	for _, arg := range subArgs {
		if arg == "-l" || arg == "--list" || arg == "-v" || arg == "--verify" {
			return false
		}
	}
	return true
}

func isMutatingGitStash(subArgs []string) bool {
	if len(subArgs) == 0 {
		return true
	}
	first := strings.ToLower(subArgs[0])
	return first != "list" && first != "show"
}

func isMutatingGitSubcommand(subcmd string, subArgs []string) bool {
	if gitAlwaysMutatingSubcommands[subcmd] {
		return true
	}
	switch subcmd {
	case "branch":
		return isMutatingGitBranch(subArgs)
	case "tag":
		return isMutatingGitTag(subArgs)
	case "stash":
		return isMutatingGitStash(subArgs)
	default:
		return false
	}
}

func isMutatingGhPRCommand(args []string) bool {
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
		return false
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
		return false
	}
	return ghPRMutatingSubcommands[strings.ToLower(args[i])]
}

func isSubagentsActive(cfg *config.Config, opts GuardOptions) bool {
	if cfg == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(cfg.OrchestrationMode)) {
	case "subagents":
		return true
	case "auto":
		return opts.AssumeSubagents || lookupEnv(opts.Env, "STEWARDKIT_SUBAGENTS_ACTIVE") == "1"
	default:
		return false
	}
}

func extractRepoSpecialistDomain(relPath string, cfg *config.Config, caseInsensitive bool, platform string) (string, bool) {
	repoDir := config.DefaultSpecialistsRepoDir
	if cfg != nil && strings.TrimSpace(cfg.Specialists.RepoDir) != "" {
		repoDir = cfg.Specialists.RepoDir
	}
	prefix := normalizeConfigRelPath(repoDir, platform)
	if prefix == "" {
		return "", false
	}
	prefixSlash := prefix + "/"

	cand := relPath
	var rest string
	if caseInsensitive {
		if !strings.HasPrefix(strings.ToLower(cand), strings.ToLower(prefixSlash)) {
			return "", false
		}
		rest = cand[len(prefixSlash):]
	} else {
		var ok bool
		rest, ok = strings.CutPrefix(cand, prefixSlash)
		if !ok {
			return "", false
		}
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return "", false
	}
	if caseInsensitive {
		if !strings.EqualFold(parts[1], "SKILL.md") {
			return "", false
		}
	} else if parts[1] != "SKILL.md" {
		return "", false
	}
	if parts[0] == "" {
		return "", false
	}
	return parts[0], true
}

func evaluatePostToolUse(
	ctx context.Context,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive bool,
) *GuardDecision {
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	if !fileWriteTools[toolLower] || resolvedRoot == "" {
		return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", "", false)
	}

	targets := extractFileWriteTargets(input.ToolInput)
	var notes []string

	docsTestsNorm := normalizeConfigRelPath(cfg.Docs.Tests, opts.Platform)
	checkedTestsDoc := false
	checkedConfigSync := false

	for _, rawTarget := range targets {
		relPath, inside := resolveTargetRelativeToRepo(resolvedRoot, rawTarget, opts.Platform)
		if !inside || relPath == "" {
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
		if domain, ok := extractRepoSpecialistDomain(relPath, cfg, caseInsensitive, opts.Platform); ok {
			fullPath := fsutil.JoinPreservingRaw(resolvedRoot, relPath)
			valRes, valErr := skills.ValidateTailoredSkillFile(ctx, fullPath, skills.ValidateTailoredOptions{
				Domain:   domain,
				RepoRoot: resolvedRoot,
				Config:   cfg,
				HomeDir:  opts.HomeDir,
				Env:      opts.Env,
				Platform: opts.Platform,
				Now:      opts.Now,
			})
			if valErr != nil {
				notes = append(notes, fmt.Sprintf(
					"Specialist validation warning (%s): %s",
					prescreens.RedactSecretsInText(relPath),
					prescreens.RedactSecretsInText(valErr.Error()),
				))
			} else if valRes != nil && !valRes.OK {
				var errs []string
				for _, issue := range valRes.Errors {
					errs = append(errs, fmt.Sprintf("[%s] %s", issue.Code, prescreens.RedactSecretsInText(issue.Message)))
				}
				notes = append(notes, fmt.Sprintf(
					"Specialist validation failed (%s): %s",
					prescreens.RedactSecretsInText(relPath),
					strings.Join(errs, "; "),
				))
			}
		}

		// 3. .stewardkit.toml validation + sync drift check
		if !checkedConfigSync && ((caseInsensitive && strings.EqualFold(relPath, config.ConfigFilename)) || relPath == config.ConfigFilename) {
			checkedConfigSync = true
			loaded, loadErr := config.Load(ctx, resolvedRoot, config.LoadOptions{
				HomeDir:  opts.HomeDir,
				Env:      opts.Env,
				Platform: opts.Platform,
			})
			if loadErr != nil {
				notes = append(notes, fmt.Sprintf(
					"Config validation failed (%s): %s",
					config.ConfigFilename,
					prescreens.RedactSecretsInText(loadErr.Error()),
				))
			} else {
				drifted, warnings := installer.CheckSyncDrift(ctx, resolvedRoot, loaded)
				if len(drifted) > 0 || len(warnings) > 0 {
					detail := strings.Join(prescreens.RedactStringSlice(warnings), "; ")
					if detail == "" {
						detail = fmt.Sprintf("managed files out of sync: %s — run 'stewardkit sync'", strings.Join(prescreens.RedactStringSlice(drifted), ", "))
					}
					notes = append(notes, fmt.Sprintf("Config sync drift after editing %s: %s", config.ConfigFilename, detail))
				}
			}
		}
	}

	additional := strings.Join(notes, "\n")
	return allowGuardDecision(cfg.Mode, GuardEventPostToolUse, "", additional, false)
}

// EvaluateGuard evaluates a Claude Code / harness PreToolUse or PostToolUse
// payload in pure Go with zero subprocesses on the PreToolUse fast path.
// Enforces force-push blocking, blocked_staged_globs, active sweep freeze,
// protected_files, Hard Ban #1 (Lead edit & git/PR mutation bans), and
// single-use allow-once escape hatches. Honors config.ModeExcluded silently.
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

	var input GuardInput
	if len(bytes.TrimSpace(rawStdin)) > 0 {
		if err := json.Unmarshal(rawStdin, &input); err != nil {
			return nil, wrapHooksError(err, "invalid guard hook stdin JSON: %s", prescreens.RedactSecretsInText(err.Error()))
		}
	}

	event := strings.TrimSpace(opts.Event)
	if event == "" {
		event = strings.TrimSpace(input.HookEventName)
	}
	if event == "" {
		event = GuardEventPreToolUse
	}

	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &GuardDecision{
			OK:       true,
			Mode:     config.ModeExcluded,
			Event:    event,
			Decision: GuardDecisionAllow,
		}, nil
	}

	effectiveRoot := strings.TrimSpace(repoRoot)
	if effectiveRoot == "" {
		effectiveRoot = strings.TrimSpace(input.Cwd)
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}

	var cfg *config.Config
	var err error
	if opts.Config != nil {
		cfg = opts.Config
	} else if effectiveRoot != "" {
		cfg, err = loadEffectiveConfig(ctx, effectiveRoot, nil, resolveOpts)
		if err != nil {
			if event == GuardEventPostToolUse {
				note := fmt.Sprintf("Config validation failed (%s): %s", config.ConfigFilename, prescreens.RedactSecretsInText(err.Error()))
				return allowGuardDecision(config.ModeProject, GuardEventPostToolUse, "", note, false), nil
			}
			return nil, err
		}
	} else {
		cfg = defaultGlobalConfig()
	}

	if cfg.Mode == config.ModeExcluded {
		return &GuardDecision{
			OK:       true,
			Mode:     config.ModeExcluded,
			Event:    event,
			Decision: GuardDecisionAllow,
		}, nil
	}

	resolvedRoot := ""
	if effectiveRoot != "" {
		expanded, expErr := config.ExpandUser(effectiveRoot)
		if expErr != nil {
			expanded = effectiveRoot
		}
		if r, rerr := fsutil.ResolveDirStrictCycles(expanded); rerr == nil {
			resolvedRoot = r
		} else {
			resolvedRoot = filepath.Clean(expanded)
		}
	}

	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)

	if event == GuardEventPostToolUse {
		return evaluatePostToolUse(ctx, resolvedRoot, cfg, input, opts, caseInsensitive), nil
	}

	// PreToolUse pure-Go fast path (zero subprocess spawns).
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	isFileWrite := fileWriteTools[toolLower]
	isShell := shellExecTools[toolLower]
	if !isFileWrite && !isShell {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	var insideRepoPaths []string
	if isFileWrite {
		for _, rawTarget := range extractFileWriteTargets(input.ToolInput) {
			if rel, inside := resolveTargetRelativeToRepo(resolvedRoot, rawTarget, opts.Platform); inside {
				insideRepoPaths = append(insideRepoPaths, rel)
			}
		}
	}

	type parsedShellCmd struct {
		bin     string
		gitSub  string
		gitArgs []string
		rawArgs []string
	}
	var shellCmds []parsedShellCmd
	if isShell {
		cmdStr := extractShellCommand(input.ToolInput)
		for _, seg := range splitShellSegments(cmdStr) {
			toks := tokenizeShellSegment(seg)
			if len(toks) == 0 {
				continue
			}
			bin, args := unwrapCommandTokens(toks)
			if bin == "" {
				continue
			}
			pc := parsedShellCmd{bin: bin, rawArgs: args}
			if bin == "git" {
				pc.gitSub, pc.gitArgs = parseGitSubcommand(args)
			}
			shellCmds = append(shellCmds, pc)
		}
	}

	// Rule 1 (force_push — ALL sessions): block any force-push command.
	for _, sc := range shellCmds {
		if sc.bin == "git" && isForcePushCommand(sc.gitSub, sc.gitArgs) {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"force_push",
				"force-push is forbidden by StewardKit workflow rules (never force-push)",
			), nil
		}
	}

	// Rule 2 (blocked_staged_globs — ALL sessions): block `git add` on blocked globs.
	if len(cfg.Git.BlockedStagedGlobs) > 0 {
		for _, sc := range shellCmds {
			if sc.bin != "git" || sc.gitSub != "add" {
				continue
			}
			addPaths := extractGitAddPaths(sc.gitSub, sc.gitArgs)
			var blocked []string
			for _, rawPath := range addPaths {
				cand := rawPath
				if rel, inside := resolveTargetRelativeToRepo(resolvedRoot, rawPath, opts.Platform); inside && rel != "" {
					cand = rel
				}
				if gitutil.MatchesBlockedStagedGlob(cand, cfg.Git.BlockedStagedGlobs) {
					blocked = append(blocked, prescreens.RedactSecretsInText(rawPath))
				}
			}
			if len(blocked) > 0 {
				slices.Sort(blocked)
				return denyGuardDecision(
					cfg.Mode,
					event,
					"blocked_staged_globs",
					fmt.Sprintf("git add blocked for path(s) matching git.blocked_staged_globs: %s", strings.Join(blocked, ", ")),
				), nil
			}
		}
	}

	hasMutatingGit := false
	hasMutatingGhPR := false
	for _, sc := range shellCmds {
		if sc.bin == "git" && isMutatingGitSubcommand(sc.gitSub, sc.gitArgs) {
			hasMutatingGit = true
		}
		if sc.bin == "gh" && isMutatingGhPRCommand(sc.rawArgs) {
			hasMutatingGhPR = true
		}
	}

	// Rule 3 (active_freeze — ALL sessions): block repo writes and mutating git while frozen.
	if resolvedRoot != "" && (len(insideRepoPaths) > 0 || hasMutatingGit) {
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
				"repository is frozen for an active review sweep; edits and git mutations are blocked until you run 'stewardkit sweep-prep --unfreeze'",
			), nil
		}
	}

	allowOpts := sweepreceipt.AllowOnceOptions{
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
		Now:      opts.Now,
	}
	allowOnceConsumed := false
	consumedAllAction := false

	// Rule 4 (protected_files — ALL sessions): block unapproved edits to bar.protected_files.
	if resolvedRoot != "" && len(insideRepoPaths) > 0 && len(cfg.Bar.ProtectedFiles) > 0 {
		protectedHits := matchProtectedFiles(insideRepoPaths, cfg.Bar.ProtectedFiles, caseInsensitive, opts.Platform)
		if len(protectedHits) > 0 {
			res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, sweepreceipt.AllowActionProtectedFile, allowOpts)
			if cerr != nil {
				return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
			}
			if res != nil && res.Consumed {
				allowOnceConsumed = true
				if res.Token != nil && res.Token.Action == sweepreceipt.AllowActionAll {
					consumedAllAction = true
				}
			} else {
				return denyGuardDecision(
					cfg.Mode,
					event,
					"protected_files",
					fmt.Sprintf(
						"unapproved edit to bar.protected_files (%s) blocked; obtain owner approval and run 'stewardkit hooks allow-once --action protected-file --reason \"...\"'",
						strings.Join(prescreens.RedactStringSlice(protectedHits), ", "),
					),
				), nil
			}
		}
	}

	// Rule 5 (Hard Ban #1): Lead never edits repo files or runs mutating git/PR
	// commands when subagents are active.
	isLeadSession := strings.TrimSpace(input.AgentType) == ""
	if resolvedRoot != "" && isLeadSession && isSubagentsActive(cfg, opts) {
		if len(insideRepoPaths) > 0 && !consumedAllAction {
			res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, sweepreceipt.AllowActionLeadEdit, allowOpts)
			if cerr != nil {
				return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
			}
			if res != nil && res.Consumed {
				allowOnceConsumed = true
			} else {
				return denyGuardDecision(
					cfg.Mode,
					event,
					"hard_ban_1_lead_edit",
					"Hard Ban #1: Lead session cannot edit repository files while subagents are active; delegate to a matched specialist or grant a single-use exception via 'stewardkit hooks allow-once --action lead-edit --reason \"...\"'",
				), nil
			}
		}
		if (hasMutatingGit || hasMutatingGhPR) && !consumedAllAction {
			res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, sweepreceipt.AllowActionGitMutate, allowOpts)
			if cerr != nil {
				return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
			}
			if res != nil && res.Consumed {
				allowOnceConsumed = true
			} else {
				return denyGuardDecision(
					cfg.Mode,
					event,
					"hard_ban_1_lead_git",
					"Hard Ban #1: Lead session cannot run mutating git/PR commands while subagents are active; delegate to a git-workflow specialist or grant a single-use exception via 'stewardkit hooks allow-once --action git-mutate --reason \"...\"'",
				), nil
			}
		}
	}

	reason := ""
	if allowOnceConsumed {
		reason = "allowed via single-use stewardkit hooks allow-once token"
	}
	return allowGuardDecision(cfg.Mode, event, reason, "", allowOnceConsumed), nil
}
