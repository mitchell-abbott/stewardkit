package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/syntax"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	maxShellRecursionDepth       = 4
	maxParsedShellCommands       = 256
	maxASTWalkNodes              = 32768
	maxShellRecursions           = 64
	maxFallbackControlKeywordLen = 6
	maxBraceExpandedArgs         = 64
	maxStaticBraceDepth          = 16
	maxTotalExpandedArgs         = 1024
	maxTotalExpandedBytes        = 2 << 20
	maxNestedPayloadBytes        = 2 << 20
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
		"builtin": true,
		"exec":    true,
		"env":     true,
		"sudo":    true,
		"time":    true,
		"noglob":  true,
		"nohup":   true,
		"nice":    true,
		"timeout": true,
	}

	subshellExecBins = map[string]bool{
		"sh":         true,
		"bash":       true,
		"zsh":        true,
		"dash":       true,
		"ksh":        true,
		"ash":        true,
		"fish":       true,
		"pwsh":       true,
		"powershell": true,
		"cmd":        true,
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

	gitPushFlagsWithArg = map[string]bool{
		"-o":             true,
		"--push-option":  true,
		"--repo":         true,
		"--receive-pack": true,
		"--exec":         true,
	}

	gitAlwaysMutatingSubcommands = map[string]bool{
		"add":          true,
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

	gitPullFlagsWithArg = map[string]bool{
		"-s":                true,
		"--strategy":        true,
		"-X":                true,
		"--strategy-option": true,
		"-o":                true,
		"--server-option":   true,
		"--depth":           true,
		"--shallow-since":   true,
		"--shallow-exclude": true,
		"--negotiation-tip": true,
		"--upload-pack":     true,
		"--cleanup":         true,
	}

	fallbackControlKeywords = map[string]bool{
		"if":     true,
		"then":   true,
		"else":   true,
		"elif":   true,
		"do":     true,
		"while":  true,
		"until":  true,
		"for":    true,
		"done":   true,
		"fi":     true,
		"esac":   true,
		"coproc": true,
		"end":    true,
		"!":      true,
	}

	gitCommitFlagsWithArg = map[string]bool{
		"-m":                   true,
		"--message":            true,
		"-F":                   true,
		"--file":               true,
		"-c":                   true,
		"--reedit-message":     true,
		"-C":                   true,
		"--reuse-message":      true,
		"--fixup":              true,
		"--squash":             true,
		"-t":                   true,
		"--template":           true,
		"--author":             true,
		"--date":               true,
		"--cleanup":            true,
		"--trailer":            true,
		"--pathspec-from-file": true,
	}

	gitMergeFlagsWithArg = map[string]bool{
		"-m":                true,
		"-F":                true,
		"--file":            true,
		"-s":                true,
		"--strategy":        true,
		"-X":                true,
		"--strategy-option": true,
		"--into-name":       true,
		"--cleanup":         true,
	}

	gitCherryPickFlagsWithArg = map[string]bool{
		"-m":                true,
		"--mainline":        true,
		"-s":                true,
		"--strategy":        true,
		"-X":                true,
		"--strategy-option": true,
		"--cleanup":         true,
	}

	gitAmFlagsWithArg = map[string]bool{
		"-p":             true,
		"-C":             true,
		"--directory":    true,
		"--exclude":      true,
		"--include":      true,
		"--whitespace":   true,
		"--patch-format": true,
		"--quoted-cr":    true,
	}

	gitRebaseFlagsWithArg = map[string]bool{
		"--onto":            true,
		"-s":                true,
		"--strategy":        true,
		"-X":                true,
		"--strategy-option": true,
		"-x":                true,
		"--exec":            true,
		"--whitespace":      true,
		"-C":                true,
		"--empty":           true,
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

type parsedGitCmd struct {
	subcmd      string
	subArgs     []string
	workDirs    []string
	configPairs []string
}

type parsedShellCmd struct {
	bin            string
	gitSub         string
	gitArgs        []string
	gitWorkDirs    []string
	gitConfigPairs []string
	envVars        []string
	rawArgs        []string
}

type requiredAllowOnce struct {
	action string
	rule   string
	reason string
}

func isCaseInsensitivePlatform(platform string) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = runtime.GOOS
	}
	return p == "darwin" || p == "windows" || p == "win32"
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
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

func stripWinExtendedPrefixNorm(p string) string {
	if strings.HasPrefix(p, "//?/") || strings.HasPrefix(p, "//./") {
		rest := p[4:]
		if len(rest) > 4 && strings.EqualFold(rest[:3], "unc") && rest[3] == '/' && rest[4] != '/' {
			afterUNC := rest[4:]
			if sep := strings.IndexByte(afterUNC, '/'); sep > 0 && sep+1 < len(afterUNC) && afterUNC[sep+1] != '/' {
				server := afterUNC[:sep]
				if server != "." && server != ".." && server != "?" {
					return "//" + afterUNC
				}
			}
		}
		if len(rest) >= 2 && isASCIIAlphaByte(rest[0]) && rest[1] == ':' && (len(rest) == 2 || rest[2] == '/') {
			return rest
		}
	}
	return p
}

func splitWinVolumeAndRest(slashNorm string) (vol, rest string) {
	if len(slashNorm) >= 2 && isASCIIAlphaByte(slashNorm[0]) && slashNorm[1] == ':' {
		return slashNorm[:2], slashNorm[2:]
	}
	if strings.HasPrefix(slashNorm, "//") {
		trimmed := slashNorm[2:]
		firstSlash := strings.IndexByte(trimmed, '/')
		if firstSlash > 0 {
			afterHost := trimmed[firstSlash+1:]
			secondSlash := strings.IndexByte(afterHost, '/')
			if secondSlash > 0 {
				end := 2 + firstSlash + 1 + secondSlash
				return slashNorm[:end], slashNorm[end:]
			}
			if secondSlash < 0 && len(afterHost) > 0 {
				return slashNorm, ""
			}
		}
	}
	return "", slashNorm
}

func splitSlashNonEmpty(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// containmentRelativePath checks whether target is lexically contained within
// root under platform semantics (case-insensitive segment folding on macOS and
// Windows, case-sensitive on Linux/other POSIX), returning (repoRel, inside).
func containmentRelativePath(root, target, platform string) (string, bool) {
	if root == "" || target == "" {
		return "", false
	}
	if isWinPlatform(platform) {
		rNorm := stripWinExtendedPrefixNorm(strings.ReplaceAll(root, `\`, "/"))
		tNorm := stripWinExtendedPrefixNorm(strings.ReplaceAll(target, `\`, "/"))

		rVol, rRest := splitWinVolumeAndRest(rNorm)
		tVol, tRest := splitWinVolumeAndRest(tNorm)
		if !strings.EqualFold(rVol, tVol) {
			return "", false
		}
		if rRest == "" {
			if strings.HasPrefix(rVol, "//") {
				rRest = "/"
			} else {
				rRest = "."
			}
		}
		if tRest == "" {
			if strings.HasPrefix(tVol, "//") {
				tRest = "/"
			} else {
				tRest = "."
			}
		}
		if strings.HasPrefix(rRest, "/") != strings.HasPrefix(tRest, "/") {
			return "", false
		}
		cr := path.Clean(rRest)
		ct := path.Clean(tRest)
		if cr == "." {
			if ct == "." {
				return "", true
			}
			if ct == ".." || strings.HasPrefix(ct, "../") || strings.HasPrefix(ct, "/") {
				return "", false
			}
			return ct, true
		}
		rSegs := splitSlashNonEmpty(cr)
		tSegs := splitSlashNonEmpty(ct)
		if len(tSegs) < len(rSegs) {
			return "", false
		}
		for i := range rSegs {
			if !strings.EqualFold(rSegs[i], tSegs[i]) {
				return "", false
			}
		}
		return strings.Join(tSegs[len(rSegs):], "/"), true
	}

	cr := filepath.Clean(root)
	ct := filepath.Clean(target)
	if !isCaseInsensitivePlatform(platform) {
		if !fsutil.IsWithinRoot(cr, ct) {
			return "", false
		}
		rel, err := filepath.Rel(cr, ct)
		if err != nil {
			return "", false
		}
		if rel == "." {
			return "", true
		}
		return rel, true
	}

	// Case-insensitive POSIX (macOS APFS/HFS+): fold segments via strings.EqualFold
	// to close prefix-case bypasses while preserving original relative casing.
	rAbs := strings.HasPrefix(cr, "/")
	tAbs := strings.HasPrefix(ct, "/")
	if rAbs != tAbs {
		return "", false
	}
	if !rAbs && cr == "." {
		if ct == "." {
			return "", true
		}
		if ct == ".." || strings.HasPrefix(ct, "../") {
			return "", false
		}
		return ct, true
	}
	rSegs := splitSlashNonEmpty(cr)
	tSegs := splitSlashNonEmpty(ct)
	if len(tSegs) < len(rSegs) {
		return "", false
	}
	for i := range rSegs {
		if !strings.EqualFold(rSegs[i], tSegs[i]) {
			return "", false
		}
	}
	return strings.Join(tSegs[len(rSegs):], "/"), true
}

// resolveTargetRelativeToRepo maps rawTarget against baseDir (falling back to
// resolvedRoot) without spawning subprocesses, returning (repoRel, insideRepo,
// unresolvable). Fails closed as insideRepo=true, unresolvable=true whenever a
// target contains NUL bytes, symlink cycles, or cannot be proven outside root.
func resolveTargetRelativeToRepo(resolvedRoot, baseDir, rawTarget, platform string) (rel string, inside bool, unresolvable bool) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || resolvedRoot == "" {
		return "", false, false
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", true, true
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil || strings.ContainsRune(expanded, 0) {
		return "", true, true
	}

	base := baseDir
	if base == "" {
		base = resolvedRoot
	}

	var candidate string
	if isWinPlatform(platform) {
		switch {
		case !fsutil.IsAnchoredPath(expanded):
			candidate = fsutil.JoinPreservingRaw(base, expanded)
		case len(expanded) >= 2 && isASCIIAlphaByte(expanded[0]) && expanded[1] == ':' &&
			(len(expanded) == 2 || (expanded[2] != '/' && expanded[2] != '\\')):
			// Windows drive-relative path (e.g. `C:docs\intent.md`).
			candVol := expanded[:2]
			baseVol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(base, `\`, "/")))
			rootVol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(resolvedRoot, `\`, "/")))
			if strings.EqualFold(candVol, baseVol) {
				candidate = fsutil.JoinPreservingRaw(base, expanded[2:])
			} else if runtime.GOOS == "windows" {
				absCand, absErr := filepath.Abs(expanded)
				if absErr != nil {
					return "", true, true
				}
				candidate = absCand
			} else if strings.EqualFold(candVol, rootVol) {
				return "", true, true
			} else {
				return "", false, false
			}
		case (strings.HasPrefix(expanded, "/") || strings.HasPrefix(expanded, `\`)) &&
			!strings.HasPrefix(expanded, `\\`) && !strings.HasPrefix(expanded, "//"):
			// Windows root-relative path (e.g. `\repo\docs\intent.md`).
			vol, _ := splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(base, `\`, "/")))
			if vol == "" {
				vol, _ = splitWinVolumeAndRest(stripWinExtendedPrefixNorm(strings.ReplaceAll(resolvedRoot, `\`, "/")))
			}
			candidate = vol + expanded
		default:
			candidate = expanded
		}

		if runtime.GOOS != "windows" {
			relPath, in := containmentRelativePath(resolvedRoot, candidate, platform)
			return relPath, in, false
		}
	} else {
		if !filepath.IsAbs(expanded) {
			candidate = fsutil.JoinPreservingRawSegments(base, fsutil.SplitRawSegmentsOS(expanded))
		} else {
			candidate = expanded
		}
	}

	resolvedTarget, resolveErr := fsutil.ResolvePathStrictCycles(candidate)
	if resolveErr != nil {
		lexRel, _ := containmentRelativePath(resolvedRoot, candidate, platform)
		return lexRel, true, true
	}
	relPath, in := containmentRelativePath(resolvedRoot, resolvedTarget, platform)
	return relPath, in, false
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func skipShellComment(s string, i int) int {
	for i+1 < len(s) && s[i+1] != '\n' {
		i++
	}
	return i
}

func matchAmpRedirOp(cmd string, i1 int) (int, bool) {
	if i1 >= len(cmd) || cmd[i1] != '>' {
		return 0, false
	}
	i2 := skipLineContinuations(cmd, i1+1)
	if i2 < len(cmd) && cmd[i2] == '>' {
		return i2, true
	}
	return i2 - 1, true
}

func matchLessRedirOp(cmd string, i1 int) (endIdx int, isHeredoc bool) {
	if i1 >= len(cmd) {
		return i1 - 1, false
	}
	switch cmd[i1] {
	case '<':
		i2 := skipLineContinuations(cmd, i1+1)
		if i2 < len(cmd) && cmd[i2] == '<' {
			return i2, false
		}
		if i2 < len(cmd) && cmd[i2] == '-' {
			return i2, true
		}
		return i2 - 1, true
	case '>', '&':
		return i1, false
	default:
		return i1 - 1, false
	}
}

// matchUnquotedRedirOp matches a greedy shell redirection operator starting at
// cmd[i], skipping any embedded `\<LF>` / `\<CRLF>` line continuations. Process
// substitutions `<(` and `>(` return matched=false so they are handled separately.
func matchUnquotedRedirOp(cmd string, i int) (endIdx int, isHeredoc bool, matched bool) {
	if i >= len(cmd) {
		return i, false, false
	}
	switch cmd[i] {
	case '&':
		end, ok := matchAmpRedirOp(cmd, skipLineContinuations(cmd, i+1))
		return end, false, ok
	case '<':
		i1 := skipLineContinuations(cmd, i+1)
		if i1 < len(cmd) && cmd[i1] == '(' {
			return i, false, false
		}
		end, heredoc := matchLessRedirOp(cmd, i1)
		return end, heredoc, true
	case '>':
		i1 := skipLineContinuations(cmd, i+1)
		if i1 < len(cmd) && cmd[i1] == '(' {
			return i, false, false
		}
		if i1 < len(cmd) && strings.IndexByte(">|&", cmd[i1]) >= 0 {
			return i1, false, true
		}
		return i1 - 1, false, true
	default:
		return i, false, false
	}
}

type casePatState uint8

const (
	casePatNone casePatState = iota
	casePatExpect
	casePatExpectOpened
)

type casePatternStack struct {
	states []casePatState
}

func (c *casePatternStack) push() {
	c.states = append(c.states, casePatExpect)
}

func (c *casePatternStack) pop() {
	if n := len(c.states); n > 0 {
		c.states = c.states[:n-1]
	}
}

func (c *casePatternStack) expecting() bool {
	return len(c.states) > 0 && c.states[len(c.states)-1] != casePatNone
}

func (c *casePatternStack) markExpecting() {
	if n := len(c.states); n > 0 {
		c.states[n-1] = casePatExpect
	}
}

func (c *casePatternStack) consumeOpen() bool {
	n := len(c.states)
	if n == 0 || c.states[n-1] != casePatExpect {
		return false
	}
	c.states[n-1] = casePatExpectOpened
	return true
}

func (c *casePatternStack) consumeClose() bool {
	if !c.expecting() {
		return false
	}
	c.states[len(c.states)-1] = casePatNone
	return true
}

func popBoolStack(stack *[]bool) bool {
	s := *stack
	if len(s) == 0 {
		return false
	}
	top := s[len(s)-1]
	*stack = s[:len(s)-1]
	return top
}

func advanceCaseTerminator(cmd string, i int) (nextI int, isCaseTerm bool) {
	i1 := skipLineContinuations(cmd, i+1)
	if i1 >= len(cmd) || (cmd[i1] != ';' && cmd[i1] != '&') {
		return i1 - 1, false
	}
	if cmd[i1] == ';' {
		i2 := skipLineContinuations(cmd, i1+1)
		if i2 < len(cmd) && cmd[i2] == '&' {
			return i2, true
		}
		return i2 - 1, true
	}
	return i1, true
}

func parseHexDigit(b byte) (uint32, bool) {
	switch {
	case b >= '0' && b <= '9':
		return uint32(b - '0'), true
	case b >= 'a' && b <= 'f':
		return uint32(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return uint32(b-'A') + 10, true
	default:
		return 0, false
	}
}

func scanAnsiCHex(s string, start, maxDigits int) (val uint32, count int) {
	for count < maxDigits && start+count < len(s) {
		d, ok := parseHexDigit(s[start+count])
		if !ok {
			break
		}
		val = (val << 4) | d
		count++
	}
	return val, count
}

func scanAnsiCOctal(s string, start int) (val byte, count int) {
	var acc uint32
	for count < 3 && start+count < len(s) {
		c := s[start+count]
		if c < '0' || c > '7' {
			break
		}
		acc = (acc << 3) | uint32(c-'0')
		count++
	}
	return byte(acc & 0xff), count
}

func decodeAnsiCSimpleEscape(ch byte) (byte, bool) {
	switch ch {
	case 'a':
		return '\a', true
	case 'b':
		return '\b', true
	case 'e', 'E':
		return 0x1b, true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'v':
		return '\v', true
	case '\\', '\'', '"', '?':
		return ch, true
	default:
		return 0, false
	}
}

func decodeAnsiCControl(s string, i int, b *strings.Builder) (int, bool) {
	if i+1 >= len(s) {
		return i, false
	}
	next := s[i+1]
	if next == '\\' && i+2 < len(s) && s[i+2] == '\\' {
		b.WriteByte('\\' & 0x1f)
		return i + 2, true
	}
	if next == '?' {
		b.WriteByte(0x7f)
	} else {
		b.WriteByte(next & 0x1f)
	}
	return i + 1, true
}

func decodeAnsiCHexOrUnicode(s string, i int, b *strings.Builder) (int, bool) {
	ch := s[i]
	if ch == 'x' {
		val, count := scanAnsiCHex(s, i+1, 2)
		if count == 0 {
			return i, false
		}
		b.WriteByte(byte(val))
		return i + count, true
	}
	maxDigits := 4
	if ch == 'U' {
		maxDigits = 8
	}
	val, count := scanAnsiCHex(s, i+1, maxDigits)
	if count == 0 {
		return i, false
	}
	if val <= unicode.MaxRune {
		b.WriteRune(rune(val))
	}
	return i + count, true
}

func decodeAnsiCEscape(s string, i int, b *strings.Builder) int {
	ch := s[i]
	if simple, ok := decodeAnsiCSimpleEscape(ch); ok {
		b.WriteByte(simple)
		return i
	}
	if ch >= '0' && ch <= '7' {
		val, count := scanAnsiCOctal(s, i)
		b.WriteByte(val)
		return i + count - 1
	}
	if ch == 'x' || ch == 'u' || ch == 'U' {
		if nextI, ok := decodeAnsiCHexOrUnicode(s, i, b); ok {
			return nextI
		}
	}
	if ch == 'c' {
		if nextI, ok := decodeAnsiCControl(s, i, b); ok {
			return nextI
		}
	}
	b.WriteByte('\\')
	b.WriteByte(ch)
	return i
}

func transformBackslashEscapes(s string, onEscape func(s string, i int, b *strings.Builder) int) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i = onEscape(s, i+1, &b)
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeAnsiCEscapes decodes Bash ANSI-C $'...' escape sequences in O(N) time,
// truncating at the first decoded NUL byte to match Bash ansicstr() semantics.
func decodeAnsiCEscapes(s string) string {
	decoded := transformBackslashEscapes(s, decodeAnsiCEscape)
	if nul := strings.IndexByte(decoded, 0); nul >= 0 {
		return decoded[:nul]
	}
	return decoded
}

func unescapeUnquotedLit(s string) string {
	return transformBackslashEscapes(s, func(raw string, i int, b *strings.Builder) int {
		if raw[i] == '\n' {
			return i
		}
		if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			return i + 1
		}
		b.WriteByte(raw[i])
		return i
	})
}

func unescapeDblQuotedLit(s string) string {
	return transformBackslashEscapes(s, func(raw string, i int, b *strings.Builder) int {
		switch raw[i] {
		case '"', '\\', '$', '`':
			b.WriteByte(raw[i])
			return i
		case '\n':
			return i
		case '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				return i + 1
			}
		}
		b.WriteByte('\\')
		b.WriteByte(raw[i])
		return i
	})
}

func writeStaticDblQuoted(dq *syntax.DblQuoted, b *strings.Builder) {
	for _, part := range dq.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeDblQuotedLit(p.Value))
		case *syntax.DblQuoted:
			writeStaticDblQuoted(p, b)
		case *syntax.SglQuoted:
			if p.Dollar {
				b.WriteString(decodeAnsiCEscapes(p.Value))
			} else {
				b.WriteString(p.Value)
			}
		}
	}
}

func writeStaticWordPart(part syntax.WordPart, b *strings.Builder) bool {
	switch p := part.(type) {
	case *syntax.Lit:
		b.WriteString(unescapeUnquotedLit(p.Value))
		return false
	case *syntax.SglQuoted:
		if p.Dollar {
			b.WriteString(decodeAnsiCEscapes(p.Value))
		} else {
			b.WriteString(p.Value)
		}
		return true
	case *syntax.DblQuoted:
		writeStaticDblQuoted(p, b)
		return true
	case *syntax.ExtGlob:
		b.WriteString(p.Op.String())
		if p.Pattern != nil {
			b.WriteString(p.Pattern.Value)
		}
		b.WriteByte(')')
		return false
	default:
		return false
	}
}

// evalStaticWord resolves static literal, single-quoted, ANSI-C $'...',
// double-quoted ("..." and $"..."), and extglob word parts without executing
// runtime expansions (whose nested commands are visited by syntax.Walk).
func evalStaticWord(w *syntax.Word) string {
	if w == nil || len(w.Parts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		writeStaticWordPart(part, &b)
	}
	return b.String()
}

type braceInspectState struct {
	depth              int
	totalOpen          int
	totalCommas        int
	totalDots          int
	closedOpen         int
	closedCommas       int
	hasUnmatchedClosed bool
	hasExpansion       bool
	tooDeep            bool
	commas             [maxStaticBraceDepth + 1]int
	hasDots            [maxStaticBraceDepth + 1]bool
}

func (bs *braceInspectState) openBrace() {
	bs.totalOpen++
	bs.depth++
	if bs.depth <= maxStaticBraceDepth {
		bs.commas[bs.depth] = 0
		bs.hasDots[bs.depth] = false
	}
}

func (bs *braceInspectState) inTrackedBrace() bool {
	return bs.depth <= maxStaticBraceDepth && (bs.depth > 0 || bs.hasUnmatchedClosed)
}

func (bs *braceInspectState) recordClosedSlot(slot int) bool {
	if bs.commas[slot] == 0 && !bs.hasDots[slot] {
		return false
	}
	bs.hasExpansion = true
	bs.closedOpen++
	bs.closedCommas += bs.commas[slot]
	bs.commas[slot] = 0
	bs.hasDots[slot] = false
	if bs.closedOpen > maxBraceExpandedArgs || bs.closedCommas > maxBraceExpandedArgs {
		bs.tooDeep = true
	}
	return true
}

func (bs *braceInspectState) closeBrace() {
	if bs.depth == 0 {
		if bs.hasUnmatchedClosed && bs.recordClosedSlot(0) {
			bs.hasUnmatchedClosed = false
		}
		return
	}
	d := bs.depth
	bs.depth--
	if d > maxStaticBraceDepth {
		bs.tooDeep = true
		return
	}
	if !bs.recordClosedSlot(d) && bs.depth == 0 {
		bs.hasUnmatchedClosed = true
	}
}

func (bs *braceInspectState) scanBraceSep(s string, i int) int {
	if s[i] == ',' {
		bs.totalCommas++
		if bs.inTrackedBrace() {
			bs.commas[bs.depth]++
		}
		return i
	}
	if bs.inTrackedBrace() && i+1 < len(s) && s[i+1] == '.' {
		bs.totalDots++
		bs.hasDots[bs.depth] = true
		return i + 1
	}
	return i
}

func (bs *braceInspectState) scanLit(s string) {
	for i := 0; i < len(s) && !bs.tooDeep; i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			bs.openBrace()
		case '}':
			bs.closeBrace()
		case ',', '.':
			i = bs.scanBraceSep(s, i)
		}
	}
}

func inspectStaticBraces(w *syntax.Word) (hasBrace, tooDeep bool) {
	if w == nil {
		return false, false
	}
	var bs braceInspectState
	for _, part := range w.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			continue
		}
		bs.scanLit(lit.Value)
		if bs.tooDeep {
			return true, true
		}
	}
	if !bs.hasExpansion {
		return false, false
	}
	return true, bs.totalCommas > maxBraceExpandedArgs || bs.totalOpen > maxBraceExpandedArgs || bs.totalDots > maxBraceExpandedArgs
}

type expandedWord struct {
	val    string
	quoted bool
}

type seqBraceBounds struct {
	from         int64
	to           int64
	step         uint64
	upward       bool
	isChar       bool
	width        int
	maxElemBytes int
}

func isSingleASCIILetter(s string) bool {
	return len(s) == 1 && isASCIIAlphaByte(s[0])
}

func hasSeqLeadingZero(s string) bool {
	if len(s) > 0 && (s[0] == '-' || s[0] == '+') {
		s = s[1:]
	}
	return len(s) > 1 && s[0] == '0'
}

func parseSequenceStep(elems []*syntax.Word) (uint64, bool) {
	if len(elems) == 2 {
		return 1, true
	}
	n, err := strconv.ParseInt(evalStaticWord(elems[2]), 10, 64)
	if err != nil {
		return 0, false
	}
	if n == 0 {
		return 1, true
	}
	if n < 0 {
		return -uint64(n), true
	}
	return uint64(n), true
}

func parseSequenceBraceBounds(be *syntax.BraceExp) (seqBraceBounds, bool) {
	if len(be.Elems) < 2 || len(be.Elems) > 3 {
		return seqBraceBounds{}, false
	}
	step, ok := parseSequenceStep(be.Elems)
	if !ok {
		return seqBraceBounds{}, false
	}
	fromLit := evalStaticWord(be.Elems[0])
	toLit := evalStaticWord(be.Elems[1])
	from, err1 := strconv.ParseInt(fromLit, 10, 64)
	to, err2 := strconv.ParseInt(toLit, 10, 64)
	if err1 == nil && err2 == nil {
		maxLen := max(len(fromLit), len(toLit))
		width := 0
		if hasSeqLeadingZero(fromLit) || hasSeqLeadingZero(toLit) {
			width = maxLen
		}
		return seqBraceBounds{
			from:         from,
			to:           to,
			step:         step,
			upward:       from <= to,
			width:        width,
			maxElemBytes: maxLen,
		}, true
	}
	if isSingleASCIILetter(fromLit) && isSingleASCIILetter(toLit) {
		cf, ct := int64(fromLit[0]), int64(toLit[0])
		return seqBraceBounds{
			from:         cf,
			to:           ct,
			step:         step,
			upward:       cf <= ct,
			isChar:       true,
			maxElemBytes: 1,
		}, true
	}
	return seqBraceBounds{}, false
}

func debitBytes(remBytes *int, n int) bool {
	if n < 0 || n > *remBytes {
		return false
	}
	*remBytes -= n
	return true
}

func formatSequenceLiteral(be *syntax.BraceExp, remBytes *int) ([]expandedWord, bool) {
	if !debitBytes(remBytes, 2) {
		return nil, true
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, elem := range be.Elems {
		if i > 0 {
			if !debitBytes(remBytes, 2) {
				return nil, true
			}
			b.WriteString("..")
		}
		s := evalStaticWord(elem)
		if !debitBytes(remBytes, len(s)) {
			return nil, true
		}
		b.WriteString(s)
	}
	b.WriteByte('}')
	return []expandedWord{{val: b.String()}}, false
}

func formatSequenceValue(cur int64, b seqBraceBounds) string {
	if b.isChar {
		return string(byte(cur))
	}
	if b.width > 0 {
		return fmt.Sprintf("%0*d", b.width, cur)
	}
	return strconv.FormatInt(cur, 10)
}

func expandStaticSequenceBrace(be *syntax.BraceExp, limit int, remBytes *int) ([]expandedWord, bool) {
	if limit <= 0 || *remBytes < 0 {
		return nil, true
	}
	b, ok := parseSequenceBraceBounds(be)
	if !ok {
		return formatSequenceLiteral(be, remBytes)
	}
	var diff uint64
	if b.upward {
		diff = uint64(b.to) - uint64(b.from)
	} else {
		diff = uint64(b.from) - uint64(b.to)
	}
	if diff/b.step >= uint64(limit) {
		return nil, true
	}
	count := int(diff/b.step) + 1
	if b.maxElemBytes > 0 && count > *remBytes/b.maxElemBytes {
		return nil, true
	}
	*remBytes -= count * b.maxElemBytes
	out := make([]expandedWord, 0, count)
	cur := b.from
	for i := 0; i < count; i++ {
		out = append(out, expandedWord{val: formatSequenceValue(cur, b)})
		if i+1 == count {
			break
		}
		if b.upward {
			cur = int64(uint64(cur) + b.step)
		} else {
			cur = int64(uint64(cur) - b.step)
		}
	}
	return out, false
}

func sumExpandedBytes(words []expandedWord) int {
	total := 0
	for _, w := range words {
		total += len(w.val)
	}
	return total
}

func debitExpandedSuffix(acc []expandedWord, extraPerElem int, remBytes *int) bool {
	if *remBytes < 0 {
		return false
	}
	if len(acc) == 0 {
		return true
	}
	if extraPerElem > 0 && len(acc) > *remBytes/extraPerElem {
		return false
	}
	total := len(acc) * extraPerElem
	for _, ew := range acc {
		if len(ew.val) > *remBytes-total {
			return false
		}
		total += len(ew.val)
	}
	*remBytes -= total
	return true
}

func debitCartesianBytes(prefixes, suffixes []expandedWord, remBytes *int) bool {
	if *remBytes < 0 {
		return false
	}
	preBytes := sumExpandedBytes(prefixes)
	sufBytes := sumExpandedBytes(suffixes)
	if preBytes > 0 && len(suffixes) > *remBytes/preBytes {
		return false
	}
	left := preBytes * len(suffixes)
	if sufBytes > 0 && len(prefixes) > (*remBytes-left)/sufBytes {
		return false
	}
	*remBytes -= left + sufBytes*len(prefixes)
	return true
}

func cartesianAppend(prefixes, suffixes []expandedWord, limit int, remBytes *int) ([]expandedWord, bool) {
	if len(suffixes) == 0 {
		return prefixes, false
	}
	if len(prefixes) > limit/len(suffixes) {
		return nil, true
	}
	if !debitCartesianBytes(prefixes, suffixes, remBytes) {
		return nil, true
	}
	out := make([]expandedWord, 0, len(prefixes)*len(suffixes))
	for _, pre := range prefixes {
		for _, suf := range suffixes {
			out = append(out, expandedWord{
				val:    pre.val + suf.val,
				quoted: pre.quoted || suf.quoted,
			})
		}
	}
	return out, false
}

func expandStaticBraceElems(elems []*syntax.Word, limit int, remBytes *int) ([]expandedWord, bool) {
	if len(elems) > limit {
		return nil, true
	}
	out := make([]expandedWord, 0, len(elems))
	for _, elem := range elems {
		var parts []syntax.WordPart
		if elem != nil {
			parts = elem.Parts
		}
		expanded, exceeded := expandStaticWordParts(parts, limit-len(out), remBytes)
		if exceeded {
			return nil, true
		}
		out = append(out, expanded...)
		if len(out) > limit {
			return nil, true
		}
	}
	return out, false
}

func flushPendingSuffix(acc []expandedWord, pending *strings.Builder, pendingQuoted bool, remBytes *int) ([]expandedWord, bool) {
	if pending.Len() == 0 && !pendingQuoted {
		return acc, false
	}
	suf := pending.String()
	pending.Reset()
	if len(suf) > 0 && !debitExpandedSuffix(acc, len(suf), remBytes) {
		return nil, true
	}
	for i := range acc {
		if len(suf) > 0 {
			acc[i].val += suf
		}
		if pendingQuoted {
			acc[i].quoted = true
		}
	}
	return acc, false
}

func expandStaticBracePart(acc []expandedWord, be *syntax.BraceExp, limit int, remBytes *int) ([]expandedWord, bool) {
	elemLimit := limit / len(acc)
	var alts []expandedWord
	var exceeded bool
	if be.Sequence {
		alts, exceeded = expandStaticSequenceBrace(be, elemLimit, remBytes)
	} else {
		alts, exceeded = expandStaticBraceElems(be.Elems, elemLimit, remBytes)
	}
	if exceeded {
		return nil, true
	}
	return cartesianAppend(acc, alts, limit, remBytes)
}

func expandStaticWordParts(parts []syntax.WordPart, limit int, remBytes *int) ([]expandedWord, bool) {
	if limit <= 0 || *remBytes < 0 {
		return nil, true
	}
	acc := []expandedWord{{}}
	var pending strings.Builder
	pendingQuoted := false
	for _, part := range parts {
		be, ok := part.(*syntax.BraceExp)
		if !ok {
			if writeStaticWordPart(part, &pending) {
				pendingQuoted = true
			}
			if pending.Len() > *remBytes {
				return nil, true
			}
			continue
		}
		var exceeded bool
		acc, exceeded = flushPendingSuffix(acc, &pending, pendingQuoted, remBytes)
		pendingQuoted = false
		if exceeded {
			return nil, true
		}
		acc, exceeded = expandStaticBracePart(acc, be, limit, remBytes)
		if exceeded {
			return nil, true
		}
	}
	return flushPendingSuffix(acc, &pending, pendingQuoted, remBytes)
}

func appendExpandedWordValues(dst []string, words []expandedWord, elideEmpty bool) []string {
	for _, ew := range words {
		if elideEmpty && ew.val == "" && !ew.quoted {
			continue
		}
		dst = append(dst, ew.val)
	}
	return dst
}

func appendExpandedStaticWord(dst []string, w *syntax.Word, st *shellParseState, elideEmpty bool) []string {
	hasBrace, tooDeep := inspectStaticBraces(w)
	if tooDeep {
		st.markTruncated("static brace expansion limit exceeded")
		return dst
	}
	if !hasBrace || !syntax.SplitBraces(w) {
		return append(dst, evalStaticWord(w))
	}
	wordLimit := min(maxBraceExpandedArgs, maxTotalExpandedArgs-st.expandedArgs)
	workRem := maxTotalExpandedBytes - st.expandedBytes
	if wordLimit <= 0 || workRem < 0 {
		st.markTruncated("static brace expansion limit exceeded")
		return dst
	}
	startRem := workRem
	expanded, exceeded := expandStaticWordParts(w.Parts, wordLimit, &workRem)
	if exceeded {
		st.markTruncated("static brace expansion limit exceeded")
		return dst
	}
	spent := startRem - workRem
	if !st.chargeExpandedWords(len(expanded), spent) {
		return dst
	}
	return appendExpandedWordValues(dst, expanded, elideEmpty)
}

func chargeWordNodes(w *syntax.Word, st *shellParseState) bool {
	if w == nil {
		return st.chargeEvalNodes(1)
	}
	if !st.chargeEvalNodes(1 + len(w.Parts)) {
		return false
	}
	for _, part := range w.Parts {
		if dq, ok := part.(*syntax.DblQuoted); ok && !st.chargeEvalNodes(len(dq.Parts)) {
			return false
		}
	}
	return true
}

func appendPrefixedAssignValues(dst []string, prefix string, vals []string, st *shellParseState) []string {
	if st.truncated || len(vals) == 0 {
		return dst
	}
	if len(prefix) > 0 && len(vals) > (maxTotalExpandedBytes-st.expandedBytes)/len(prefix) {
		st.markTruncated("shell assignment expansion byte limit exceeded")
		return dst
	}
	for _, v := range vals {
		if !st.chargeExpandedBytes(len(prefix)) || !st.chargeExpandedBytes(len(v)) {
			return dst
		}
		dst = append(dst, prefix+v)
	}
	return dst
}

func appendScalarAssignValues(dst []string, prefix string, val *syntax.Word, st *shellParseState, expandScalar bool) []string {
	if !chargeWordNodes(val, st) {
		return dst
	}
	if !expandScalar {
		v := evalStaticWord(val)
		if !st.chargeExpandedBytes(len(prefix)) || !st.chargeExpandedBytes(len(v)) {
			return dst
		}
		return append(dst, prefix+v)
	}
	if val == nil {
		if !st.chargeExpandedBytes(len(prefix)) {
			return dst
		}
		return append(dst, prefix)
	}
	vals := appendExpandedStaticWord(nil, val, st, false)
	return appendPrefixedAssignValues(dst, prefix, vals, st)
}

func appendArrayAssignValues(dst []string, prefix string, arr *syntax.ArrayExpr, st *shellParseState) []string {
	for _, elem := range arr.Elems {
		if !st.chargeEvalNodes(1) {
			break
		}
		if elem == nil || elem.Value == nil {
			continue
		}
		if !chargeWordNodes(elem.Value, st) {
			break
		}
		vals := appendExpandedStaticWord(nil, elem.Value, st, true)
		dst = appendPrefixedAssignValues(dst, prefix, vals, st)
		if st.truncated {
			break
		}
	}
	return dst
}

func appendAssignValues(dst []string, a *syntax.Assign, st *shellParseState, expandScalar bool) []string {
	if a == nil || a.Name == nil || !st.chargeEvalNodes(1) {
		return dst
	}
	op := "="
	if a.Append {
		op = "+="
	}
	prefix := a.Name.Value + op
	if a.Array == nil {
		return appendScalarAssignValues(dst, prefix, a.Value, st, expandScalar)
	}
	return appendArrayAssignValues(dst, prefix, a.Array, st)
}

func extractAssignEnvVars(assigns []*syntax.Assign, st *shellParseState) []string {
	var out []string
	for _, a := range assigns {
		if st.truncated {
			break
		}
		out = appendAssignValues(out, a, st, false)
	}
	return out
}

func appendDeclClauseArg(dst []string, a *syntax.Assign, st *shellParseState) []string {
	if a == nil {
		return dst
	}
	if a.Name == nil {
		if !st.chargeEvalNodes(1) || !chargeWordNodes(a.Value, st) {
			return dst
		}
		return appendExpandedStaticWord(dst, a.Value, st, true)
	}
	if a.Naked {
		if !st.chargeEvalNodes(1) {
			return dst
		}
		return append(dst, a.Name.Value)
	}
	return appendAssignValues(dst, a, st, true)
}

func extractDeclClauseArgs(args []*syntax.Assign, st *shellParseState) []string {
	if len(args) == 0 || st.truncated {
		return nil
	}
	if len(args) > maxASTWalkNodes-st.evalNodes {
		st.markTruncated("shell AST node limit exceeded")
		return nil
	}
	out := make([]string, 0, len(args))
	for _, a := range args {
		if st.truncated {
			break
		}
		out = appendDeclClauseArg(out, a, st)
	}
	return out
}

func hasGuardRelevantEnvVars(vals []string) bool {
	for _, kv := range vals {
		if bypass, _ := checkGitHooksPathEnvAssignment(kv); bypass {
			return true
		}
	}
	return false
}

func isDeclBuiltin(bin string) bool {
	switch bin {
	case "export", "declare", "typeset", "readonly", "local":
		return true
	default:
		return false
	}
}

func isGuardRelevantCmd(bin string, envVars, rawArgs []string) bool {
	if bin == "git" || bin == "gh" || hasGuardRelevantEnvVars(envVars) {
		return true
	}
	return isDeclBuiltin(bin) && hasGuardRelevantEnvVars(rawArgs)
}

func mergeStringSlices(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	return append(out, b...)
}

type shellParseState struct {
	out                []parsedShellCmd
	recursions         int
	astNodes           int
	evalNodes          int
	expandedArgs       int
	expandedBytes      int
	nestedPayloadBytes int
	truncated          bool
	truncateReason     string
}

func (st *shellParseState) markTruncated(reason string) {
	if st.truncated {
		return
	}
	st.truncated = true
	st.truncateReason = reason
}

func (st *shellParseState) chargeBudget(cur *int, delta, limit int, reason string) bool {
	if st.truncated {
		return false
	}
	if delta <= 0 {
		return true
	}
	if delta > limit-*cur {
		st.markTruncated(reason)
		return false
	}
	*cur += delta
	return true
}

func (st *shellParseState) chargeEvalNodes(n int) bool {
	return st.chargeBudget(&st.evalNodes, n, maxASTWalkNodes, "shell AST node limit exceeded")
}

func (st *shellParseState) chargeExpandedBytes(n int) bool {
	return st.chargeBudget(&st.expandedBytes, n, maxTotalExpandedBytes, "static brace expansion byte limit exceeded")
}

func (st *shellParseState) chargeExpandedWords(count, bytes int) bool {
	if st.truncated {
		return false
	}
	if count > maxTotalExpandedArgs-st.expandedArgs {
		st.markTruncated("static brace expansion limit exceeded")
		return false
	}
	if bytes > maxTotalExpandedBytes-st.expandedBytes {
		st.markTruncated("static brace expansion byte limit exceeded")
		return false
	}
	st.expandedArgs += count
	st.expandedBytes += bytes
	return true
}

func (st *shellParseState) chargeNestedPayload(n int) bool {
	return st.chargeBudget(&st.nestedPayloadBytes, n, maxNestedPayloadBytes, "nested shell payload byte limit exceeded")
}

func joinNestedPayload(parts []string, st *shellParseState) (string, bool) {
	if st.truncated || len(parts) == 0 {
		return "", false
	}
	rem := maxNestedPayloadBytes - st.nestedPayloadBytes
	if len(parts)-1 > rem {
		st.markTruncated("nested shell payload byte limit exceeded")
		return "", false
	}
	total := len(parts) - 1
	for _, p := range parts {
		if len(p) > rem-total {
			st.markTruncated("nested shell payload byte limit exceeded")
			return "", false
		}
		total += len(p)
	}
	return strings.Join(parts, " "), true
}

func (st *shellParseState) appendCmd(pc parsedShellCmd) {
	if len(st.out) >= maxParsedShellCommands {
		st.markTruncated("parsed shell command limit exceeded")
		return
	}
	st.out = append(st.out, pc)
}

func extractNestedCommandPayloads(bin string, args []string, st *shellParseState) []string {
	if bin == "eval" {
		evalArgs := args
		if len(evalArgs) > 0 && evalArgs[0] == "--" {
			evalArgs = evalArgs[1:]
		}
		if payload, ok := joinNestedPayload(evalArgs, st); ok {
			return []string{payload}
		}
		return nil
	}
	if subshellExecBins[bin] {
		return extractSubshellPayloads(bin, args, st)
	}
	return nil
}

func parseNestedPayloads(payloads []string, depth int, st *shellParseState) {
	for _, payload := range payloads {
		extractShellCommands(payload, depth+1, st)
		if st.truncated {
			return
		}
	}
}

func emitCallTokens(vals, prefixEnv []string, depth int, st *shellParseState) {
	if st.truncated {
		return
	}
	bin, args, unwrappedEnv := unwrapCommandTokens(vals, st)
	if st.truncated {
		return
	}
	envVars := mergeStringSlices(prefixEnv, unwrappedEnv)
	if bin == "" {
		if hasGuardRelevantEnvVars(envVars) {
			st.appendCmd(parsedShellCmd{envVars: envVars})
		}
		return
	}
	parseNestedPayloads(extractNestedCommandPayloads(bin, args, st), depth, st)
	if st.truncated || !isGuardRelevantCmd(bin, envVars, args) {
		return
	}
	pc := parsedShellCmd{bin: bin, envVars: envVars, rawArgs: args}
	if bin == "git" {
		parsed := parseGitSubcommand(args)
		pc.gitSub = parsed.subcmd
		pc.gitArgs = parsed.subArgs
		pc.gitWorkDirs = parsed.workDirs
		pc.gitConfigPairs = parsed.configPairs
	}
	st.appendCmd(pc)
}

func walkCallExpr(n *syntax.CallExpr, depth int, st *shellParseState) {
	assigns := extractAssignEnvVars(n.Assigns, st)
	if st.truncated {
		return
	}
	if len(n.Args) > maxASTWalkNodes-st.evalNodes {
		st.markTruncated("shell AST node limit exceeded")
		return
	}
	vals := make([]string, 0, len(n.Args))
	for _, arg := range n.Args {
		if !chargeWordNodes(arg, st) {
			return
		}
		vals = appendExpandedStaticWord(vals, arg, st, true)
		if st.truncated {
			return
		}
	}
	emitCallTokens(vals, assigns, depth, st)
}

func walkDeclClause(n *syntax.DeclClause, st *shellParseState) {
	variant := ""
	if n.Variant != nil {
		variant = strings.ToLower(n.Variant.Value)
	}
	assigns := extractAssignEnvVars(n.Assigns, st)
	rawArgs := extractDeclClauseArgs(n.Args, st)
	if !st.truncated && isGuardRelevantCmd(variant, assigns, rawArgs) {
		st.appendCmd(parsedShellCmd{
			bin:     variant,
			envVars: assigns,
			rawArgs: rawArgs,
		})
	}
}

func walkShellAST(file *syntax.File, depth int, st *shellParseState) {
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil || st.truncated {
			return false
		}
		st.astNodes++
		if st.astNodes > maxASTWalkNodes {
			st.markTruncated("shell AST node limit exceeded")
			return false
		}
		switch n := node.(type) {
		case *syntax.CallExpr:
			walkCallExpr(n, depth, st)
		case *syntax.DeclClause:
			walkDeclClause(n, st)
		}
		return !st.truncated
	})
}

func stripFallbackLeadingKeywords(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		if tokens[i] == "case" && i+2 < len(tokens) && tokens[i+2] == "in" {
			i += 3
			continue
		}
		if fallbackControlKeywords[tokens[i]] {
			i++
			continue
		}
		break
	}
	return tokens[i:]
}

type fallbackShellScanner struct {
	depth                 int
	st                    *shellParseState
	cur                   strings.Builder
	parts                 []syntax.WordPart
	partBuf               strings.Builder
	partIsQuoted          bool
	partActive            bool
	tokenHadUnquotedBrace bool
	segTokens             []string
	inToken               bool
	tokenQuoted           bool
	skipNextToken         bool
	parenDepth            int
	braceDepth            int
	inSingle              bool
	inDouble              bool
	unclosedAnsiC         bool
	escaped               bool
	atWordStart           bool
	parenSubWasDouble     []bool
	backtickWasDouble     []bool
	casePat               casePatternStack
	failClosedReason      string
}

func (fs *fallbackShellScanner) markFailClosed(reason string) {
	if fs.failClosedReason == "" {
		fs.failClosedReason = reason
	}
}

func (fs *fallbackShellScanner) flushPart() {
	if !fs.partActive {
		return
	}
	s := fs.partBuf.String()
	fs.partBuf.Reset()
	if fs.partIsQuoted {
		fs.parts = append(fs.parts, &syntax.SglQuoted{Value: s})
	} else {
		fs.parts = append(fs.parts, &syntax.Lit{Value: s})
	}
	fs.partActive = false
}

func (fs *fallbackShellScanner) beginPart(quoted bool) {
	if fs.partActive && fs.partIsQuoted != quoted {
		fs.flushPart()
	}
	fs.partIsQuoted = quoted
	fs.partActive = true
	fs.inToken = true
	if quoted {
		fs.tokenQuoted = true
	}
}

func (fs *fallbackShellScanner) appendTokenByte(b byte, quoted bool) {
	fs.beginPart(quoted)
	fs.cur.WriteByte(b)
	fs.partBuf.WriteByte(b)
	if !quoted && b == '{' {
		fs.tokenHadUnquotedBrace = true
	}
}

func (fs *fallbackShellScanner) appendTokenString(s string, quoted bool) {
	fs.beginPart(quoted)
	fs.cur.WriteString(s)
	fs.partBuf.WriteString(s)
}

func (fs *fallbackShellScanner) resetToken() {
	fs.cur.Reset()
	fs.partBuf.Reset()
	fs.parts = fs.parts[:0]
	fs.partActive = false
	fs.partIsQuoted = false
	fs.tokenHadUnquotedBrace = false
	fs.inToken = false
	fs.tokenQuoted = false
	fs.parenDepth = 0
	fs.braceDepth = 0
}

func (fs *fallbackShellScanner) updateCaseKeyword(val string) {
	if val == "esac" && (len(fs.segTokens) == 0 || fs.casePat.expecting()) {
		fs.casePat.pop()
	} else if val == "in" && len(fs.segTokens) >= 2 && fs.segTokens[len(fs.segTokens)-2] == "case" {
		fs.casePat.push()
	}
}

func (fs *fallbackShellScanner) flushToken() {
	if !fs.inToken {
		return
	}
	fs.flushPart()
	val := fs.cur.String()
	quoted := fs.tokenQuoted
	hadBrace := fs.tokenHadUnquotedBrace
	skip := fs.skipNextToken
	fs.skipNextToken = false
	if skip {
		fs.resetToken()
		return
	}
	if hadBrace && len(fs.parts) > 0 {
		w := &syntax.Word{Parts: fs.parts}
		if chargeWordNodes(w, fs.st) {
			fs.segTokens = appendExpandedStaticWord(fs.segTokens, w, fs.st, true)
		}
		fs.resetToken()
		return
	}
	fs.resetToken()
	if !quoted {
		fs.updateCaseKeyword(val)
	}
	fs.segTokens = append(fs.segTokens, val)
}

func (fs *fallbackShellScanner) flushSegment() {
	fs.flushToken()
	fs.skipNextToken = false
	fs.atWordStart = true
	if len(fs.segTokens) == 0 {
		return
	}
	rest := stripFallbackLeadingKeywords(fs.segTokens)
	if len(rest) > 0 {
		copied := append([]string(nil), rest...)
		fs.segTokens = fs.segTokens[:0]
		emitCallTokens(copied, nil, fs.depth, fs.st)
		return
	}
	fs.segTokens = fs.segTokens[:0]
}

func (fs *fallbackShellScanner) scanAnsiCQuoted(cmd string, start int) int {
	j := start
	for j < len(cmd) {
		if cmd[j] == '\\' && j+1 < len(cmd) {
			j += 2
			continue
		}
		if cmd[j] == '\'' {
			fs.appendTokenString(decodeAnsiCEscapes(cmd[start:j]), true)
			return j
		}
		j++
	}
	fs.unclosedAnsiC = true
	fs.appendTokenString(decodeAnsiCEscapes(cmd[start:]), true)
	return len(cmd) - 1
}

func lineContinuationSkip(cmd string, i int) int {
	if i+1 < len(cmd) && cmd[i+1] == '\n' {
		return 1
	}
	if i+2 < len(cmd) && cmd[i+1] == '\r' && cmd[i+2] == '\n' {
		return 2
	}
	return 0
}

func skipLineContinuations(cmd string, pos int) int {
	for pos < len(cmd) && cmd[pos] == '\\' {
		skip := lineContinuationSkip(cmd, pos)
		if skip == 0 {
			break
		}
		pos += 1 + skip
	}
	return pos
}

func (fs *fallbackShellScanner) stepDoubleQuotedEscape(cmd string, i int) int {
	if lineContinuationSkip(cmd, i) > 0 {
		return skipLineContinuations(cmd, i) - 1
	}
	fs.atWordStart = false
	if i+1 < len(cmd) && strings.IndexByte(`"\$`+"`", cmd[i+1]) >= 0 {
		fs.appendTokenByte(cmd[i+1], true)
		return i + 1
	}
	fs.appendTokenByte('\\', true)
	return i
}

func (fs *fallbackShellScanner) stepDoubleQuotedDollar(cmd string, i int) int {
	next := skipLineContinuations(cmd, i+1)
	if next < len(cmd) && cmd[next] == '(' {
		fs.parenSubWasDouble = append(fs.parenSubWasDouble, true)
		fs.inDouble = false
		fs.flushSegment()
		return next
	}
	if next < len(cmd) && cmd[next] == '{' {
		fs.markFailClosed("double-quoted parameter expansion in fallback shell scan")
	}
	fs.appendTokenByte('$', true)
	fs.atWordStart = false
	return next - 1
}

func (fs *fallbackShellScanner) stepDoubleQuoted(cmd string, i int) int {
	switch cmd[i] {
	case '\\':
		return fs.stepDoubleQuotedEscape(cmd, i)
	case '"':
		fs.inDouble = false
		fs.appendTokenString("", true)
		fs.atWordStart = false
	case '$':
		return fs.stepDoubleQuotedDollar(cmd, i)
	case '`':
		fs.backtickWasDouble = append(fs.backtickWasDouble, true)
		fs.inDouble = false
		fs.flushSegment()
	default:
		fs.appendTokenByte(cmd[i], true)
		fs.atWordStart = false
	}
	return i
}

func (fs *fallbackShellScanner) stepQuoted(cmd string, i int) (int, bool) {
	ch := cmd[i]
	if fs.escaped {
		fs.escaped = false
		fs.appendTokenByte(ch, true)
		fs.atWordStart = false
		return i, true
	}
	if fs.inSingle {
		if ch == '\'' {
			fs.inSingle = false
			fs.appendTokenString("", true)
		} else {
			fs.appendTokenByte(ch, true)
		}
		fs.atWordStart = false
		return i, true
	}
	if fs.inDouble {
		return fs.stepDoubleQuoted(cmd, i), true
	}
	return i, false
}

func (fs *fallbackShellScanner) stepUnquotedDollar(cmd string, i int) (int, bool) {
	next := skipLineContinuations(cmd, i+1)
	if next < len(cmd) {
		switch cmd[next] {
		case '\'':
			fs.atWordStart = false
			return fs.scanAnsiCQuoted(cmd, next+1), true
		case '"':
			fs.inDouble = true
			fs.atWordStart = false
			return next, true
		case '(':
			fs.flushSegment()
			fs.parenSubWasDouble = append(fs.parenSubWasDouble, false)
			return next, true
		}
	}
	fs.appendTokenByte('$', false)
	fs.atWordStart = false
	return next - 1, true
}

func (fs *fallbackShellScanner) stepQuoteStart(cmd string, i int) (int, bool) {
	switch cmd[i] {
	case '\\':
		if lineContinuationSkip(cmd, i) > 0 {
			return skipLineContinuations(cmd, i) - 1, true
		}
		fs.escaped = true
		fs.atWordStart = false
		return i, true
	case '\'':
		fs.inSingle = true
		fs.atWordStart = false
		return i, true
	case '"':
		fs.inDouble = true
		fs.atWordStart = false
		return i, true
	case '$':
		return fs.stepUnquotedDollar(cmd, i)
	}
	return i, false
}

func (fs *fallbackShellScanner) handleRedir(cmd string, i int) (int, bool) {
	endIdx, isHeredoc, ok := matchUnquotedRedirOp(cmd, i)
	if !ok {
		return i, false
	}
	if isHeredoc {
		fs.markFailClosed("heredoc in fallback shell scan")
	}
	if fs.inToken && !fs.tokenQuoted && !fs.skipNextToken && cmd[i] != '&' && isAllASCIIDigits(fs.cur.String()) {
		fs.resetToken()
	} else {
		fs.flushToken()
	}
	fs.skipNextToken = true
	fs.atWordStart = true
	return endIdx, true
}

func (fs *fallbackShellScanner) stepPipeOrAmp(cmd string, i int) (int, bool) {
	ch := cmd[i]
	if ch != '&' && ch != '|' {
		return i, false
	}
	fs.flushSegment()
	next := skipLineContinuations(cmd, i+1)
	if next < len(cmd) && (cmd[next] == ch || (ch == '|' && cmd[next] == '&')) {
		return next, true
	}
	return next - 1, true
}

func (fs *fallbackShellScanner) stepUnquotedDelim(cmd string, i int) (int, bool) {
	ch := cmd[i]
	switch ch {
	case ' ', '\t':
		fs.flushToken()
		fs.atWordStart = true
		return i, true
	case '\n', '\r':
		fs.flushSegment()
		return i, true
	case ';':
		fs.flushSegment()
		nextI, isCaseTerm := advanceCaseTerminator(cmd, i)
		if isCaseTerm {
			fs.casePat.markExpecting()
		}
		return nextI, true
	case '`':
		fs.flushSegment()
		if popBoolStack(&fs.backtickWasDouble) {
			fs.inDouble = true
		}
		return i, true
	case '<', '>':
		next := skipLineContinuations(cmd, i+1)
		if next < len(cmd) && cmd[next] == '(' {
			fs.flushSegment()
			fs.parenSubWasDouble = append(fs.parenSubWasDouble, false)
			return next, true
		}
	}
	if nextI, handled := fs.handleRedir(cmd, i); handled {
		return nextI, true
	}
	return fs.stepPipeOrAmp(cmd, i)
}

func (fs *fallbackShellScanner) isFallbackCurKeyword() bool {
	return !fs.tokenQuoted && fs.cur.Len() <= maxFallbackControlKeywordLen && fallbackControlKeywords[fs.cur.String()]
}

func (fs *fallbackShellScanner) isFallbackCurFuncParens() bool {
	if fs.tokenQuoted || fs.cur.Len() < 2 {
		return false
	}
	s := fs.cur.String()
	return s[len(s)-2] == '(' && s[len(s)-1] == ')'
}

func (fs *fallbackShellScanner) shouldSplitBeforeGroup() bool {
	return !fs.inToken || fs.isFallbackCurKeyword() || fs.isFallbackCurFuncParens()
}

func isFallbackStandaloneBraceOpen(cmd string, i int) (bool, int) {
	next := skipLineContinuations(cmd, i+1)
	if next >= len(cmd) {
		return true, next - 1
	}
	switch cmd[next] {
	case ' ', '\t', '\r', '\n', ';', '&', '|':
		return true, next - 1
	default:
		return false, next - 1
	}
}

func (fs *fallbackShellScanner) stepUnquotedParen(ch byte) bool {
	if ch == '(' {
		if fs.shouldSplitBeforeGroup() {
			wasNoToken := !fs.inToken
			fs.flushSegment()
			if !(wasNoToken && fs.casePat.consumeOpen()) {
				fs.parenSubWasDouble = append(fs.parenSubWasDouble, false)
			}
			return true
		}
		fs.parenDepth++
		return false
	}
	if fs.parenDepth > 0 {
		fs.parenDepth--
		return false
	}
	fs.flushSegment()
	if !fs.casePat.consumeClose() && popBoolStack(&fs.parenSubWasDouble) {
		fs.inDouble = true
	}
	return true
}

func (fs *fallbackShellScanner) stepUnquotedBraceOpen(cmd string, i int) (int, bool) {
	if fs.shouldSplitBeforeGroup() {
		standalone, endI := isFallbackStandaloneBraceOpen(cmd, i)
		if standalone {
			fs.flushSegment()
			return endI, true
		}
		fs.braceDepth++
		fs.appendTokenByte('{', false)
		fs.atWordStart = false
		return endI, true
	}
	fs.braceDepth++
	return i, false
}

func (fs *fallbackShellScanner) stepUnquotedGroup(cmd string, i int) (int, bool) {
	ch := cmd[i]
	switch ch {
	case '(', ')':
		return i, fs.stepUnquotedParen(ch)
	case '{':
		return fs.stepUnquotedBraceOpen(cmd, i)
	case '}':
		if fs.braceDepth > 0 {
			fs.braceDepth--
			return i, false
		}
		if fs.inToken && fs.tokenHadUnquotedBrace {
			return i, false
		}
		fs.flushSegment()
		return i, true
	}
	return i, false
}

func (fs *fallbackShellScanner) hasUnclosedQuote() bool {
	return fs.inSingle || fs.inDouble || fs.unclosedAnsiC ||
		slices.Contains(fs.parenSubWasDouble, true) ||
		slices.Contains(fs.backtickWasDouble, true)
}

func (fs *fallbackShellScanner) finalize() {
	if fs.st.truncated {
		return
	}
	fs.flushSegment()
	if fs.st.truncated {
		return
	}
	if fs.hasUnclosedQuote() {
		fs.st.markTruncated("unclosed shell quote in fallback scan")
		return
	}
	if fs.failClosedReason != "" {
		fs.st.markTruncated(fs.failClosedReason)
	}
}

// extractFallbackShellCommands runs a single-pass, strictly O(N), non-recursive
// fallback scanner ONLY when mvdan.cc/sh/v3/syntax fails to parse (e.g.,
// unquoted git pathspecs like `:(literal).env`, unclosed heredocs, non-POSIX
// fish/cmd/pwsh payloads, or malformed syntax).
func extractFallbackShellCommands(cmd string, depth int, st *shellParseState) {
	fs := fallbackShellScanner{depth: depth, st: st, atWordStart: true}
	for i := 0; i < len(cmd) && !st.truncated; i++ {
		if nextI, handled := fs.stepQuoted(cmd, i); handled {
			i = nextI
			continue
		}
		if fs.atWordStart && cmd[i] == '#' {
			fs.flushToken()
			i = skipShellComment(cmd, i)
			fs.atWordStart = true
			continue
		}
		if nextI, handled := fs.stepQuoteStart(cmd, i); handled {
			i = nextI
			continue
		}
		if nextI, handled := fs.stepUnquotedDelim(cmd, i); handled {
			i = nextI
			continue
		}
		if nextI, handled := fs.stepUnquotedGroup(cmd, i); handled {
			i = nextI
			continue
		}
		fs.appendTokenByte(cmd[i], false)
		fs.atWordStart = false
	}
	fs.finalize()
}

func isNestingLimitParseErr(err error) bool {
	var pe syntax.ParseError
	return errors.As(err, &pe) && strings.Contains(pe.Text, "nesting is deeper than")
}

func parseShellCommandBody(cmd string, depth int, st *shellParseState) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if file != nil {
		walkShellAST(file, depth, st)
	}
	if err == nil || st.truncated {
		return
	}
	extractFallbackShellCommands(cmd, depth, st)
	if isNestingLimitParseErr(err) {
		st.markTruncated("shell syntax nesting limit exceeded")
	}
}

func extractShellCommands(cmd string, depth int, st *shellParseState) {
	if st.truncated {
		return
	}
	if depth > 0 && !st.chargeNestedPayload(len(cmd)) {
		return
	}
	if strings.TrimSpace(cmd) == "" {
		return
	}
	if depth > maxShellRecursionDepth {
		st.markTruncated("nested shell recursion depth limit exceeded")
		return
	}
	if depth > 0 {
		if st.recursions >= maxShellRecursions {
			st.markTruncated("nested shell recursion count limit exceeded")
			return
		}
		st.recursions++
	}
	if nul := strings.IndexByte(cmd, 0); nul >= 0 {
		if strings.TrimSpace(cmd[:nul]) != "" {
			parseShellCommandBody(cmd[:nul], depth, st)
		}
		if !st.truncated {
			extractFallbackShellCommands(cmd, depth, st)
		}
		return
	}
	parseShellCommandBody(cmd, depth, st)
}

func parseGuardShellCommands(cmdStr string) (cmds []parsedShellCmd, truncated bool, truncateReason string) {
	var st shellParseState
	extractShellCommands(cmdStr, 0, &st)
	return st.out, st.truncated, st.truncateReason
}

// scanShortFlagCluster scans a POSIX short-flag cluster (e.g., `-anm`, `-uo`,
// `-uofoo`) in a single linear pass. When any byte in valueFlags is seen,
// option scanning stops because trailing bytes belong to that flag's attached
// argument; if it is the last byte in arg, consumesNext is true. Any byte in
// targetFlags encountered before a value flag sets hitTarget = true.
func scanShortFlagCluster(arg, valueFlags, targetFlags string) (hitTarget bool, consumesNext bool) {
	if len(arg) < 2 || arg[0] != '-' || strings.HasPrefix(arg, "--") {
		return false, false
	}
	for i := 1; i < len(arg); i++ {
		c := arg[i]
		if targetFlags != "" && strings.IndexByte(targetFlags, c) >= 0 {
			hitTarget = true
		}
		if valueFlags != "" && strings.IndexByte(valueFlags, c) >= 0 {
			if i == len(arg)-1 {
				consumesNext = true
			}
			return hitTarget, consumesNext
		}
	}
	return hitTarget, false
}

func isEnvAssignmentToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	key := strings.TrimSuffix(tok[:eq], "+")
	if key == "" {
		return false
	}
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

type wrapperFlagSpec struct {
	longFlagsWithArg map[string]bool
	shortValueFlags  string
	positionalPrefix int
}

var wrapperFlagSpecs = map[string]wrapperFlagSpec{
	"sudo": {
		longFlagsWithArg: map[string]bool{
			"--user":            true,
			"--group":           true,
			"--close-from":      true,
			"--prompt":          true,
			"--host":            true,
			"--role":            true,
			"--type":            true,
			"--other-user":      true,
			"--chdir":           true,
			"--chroot":          true,
			"--command-timeout": true,
		},
		shortValueFlags: "ugCphrtUDRT",
	},
	"nice": {
		longFlagsWithArg: map[string]bool{
			"--adjustment": true,
		},
		shortValueFlags: "n",
	},
	"exec": {
		shortValueFlags: "a",
	},
	"timeout": {
		longFlagsWithArg: map[string]bool{
			"--signal":     true,
			"--kill-after": true,
		},
		shortValueFlags:  "sk",
		positionalPrefix: 1,
	},
	"time": {
		longFlagsWithArg: map[string]bool{
			"--format": true,
			"--output": true,
		},
		shortValueFlags: "fo",
	},
}

func isEnvSplitSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return true
	default:
		return false
	}
}

func decodeEnvSplitControl(c byte) (byte, bool) {
	switch c {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'f':
		return '\f', true
	case 'v':
		return '\v', true
	default:
		return 0, false
	}
}

func scanEnvSplitSingleQuote(s string, i int, cur *strings.Builder) (int, bool) {
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\'' {
			return 0, false
		}
		if s[i] == '\'' {
			return i + 1, true
		}
		cur.WriteByte(s[i])
		i++
	}
	return 0, false
}

func scanEnvSplitDoubleEscape(c byte, cur *strings.Builder) bool {
	if c == 'c' {
		return false
	}
	if c == '_' {
		cur.WriteByte(' ')
		return true
	}
	if ctrl, ok := decodeEnvSplitControl(c); ok {
		cur.WriteByte(ctrl)
		return true
	}
	if c == '"' || c == '\'' || c == '\\' || c == '$' || c == '#' {
		cur.WriteByte(c)
		return true
	}
	cur.WriteByte('\\')
	cur.WriteByte(c)
	return true
}

func scanEnvSplitDoubleQuote(s string, i int, cur *strings.Builder) (int, bool) {
	for i < len(s) {
		if s[i] == '"' {
			return i + 1, true
		}
		if s[i] == '\\' {
			if i+1 >= len(s) || !scanEnvSplitDoubleEscape(s[i+1], cur) {
				return 0, false
			}
			i += 2
			continue
		}
		cur.WriteByte(s[i])
		i++
	}
	return 0, false
}

type envSplitScanner struct {
	words  []string
	cur    strings.Builder
	inWord bool
}

func (es *envSplitScanner) flush() {
	if !es.inWord {
		return
	}
	es.words = append(es.words, es.cur.String())
	es.cur.Reset()
	es.inWord = false
}

func (es *envSplitScanner) stepUnquotedEscape(c byte) bool {
	if c == 'c' {
		return true
	}
	if c == '_' {
		es.flush()
		return false
	}
	es.inWord = true
	if ctrl, ok := decodeEnvSplitControl(c); ok {
		es.cur.WriteByte(ctrl)
	} else {
		es.cur.WriteByte(c)
	}
	return false
}

func (es *envSplitScanner) stepSpecial(s string, i int) (nextIdx int, handled bool, stop bool, ok bool) {
	switch s[i] {
	case '\'':
		es.inWord = true
		next, valid := scanEnvSplitSingleQuote(s, i+1, &es.cur)
		return next, true, false, valid
	case '"':
		es.inWord = true
		next, valid := scanEnvSplitDoubleQuote(s, i+1, &es.cur)
		return next, true, false, valid
	case '\\':
		if i+1 >= len(s) {
			return 0, true, false, false
		}
		return i + 2, true, es.stepUnquotedEscape(s[i+1]), true
	default:
		return i, false, false, true
	}
}

// splitEnvSplitString splits a GNU/FreeBSD `env -S` payload into argv tokens
// in a single O(N) non-recursive pass. Fails closed on unclosed quotes,
// trailing lone backslashes, or `\'` inside single quotes (GNU vs FreeBSD
// divergence).
func splitEnvSplitString(s string) ([]string, bool) {
	var es envSplitScanner
	for i := 0; i < len(s); {
		ch := s[i]
		if isEnvSplitSpace(ch) {
			es.flush()
			i++
			continue
		}
		if ch == '#' && !es.inWord {
			break
		}
		next, handled, stop, ok := es.stepSpecial(s, i)
		if !ok {
			return nil, false
		}
		if stop {
			break
		}
		if handled {
			i = next
			continue
		}
		es.inWord = true
		es.cur.WriteByte(ch)
		i++
	}
	es.flush()
	return es.words, true
}

func consumeEnvShortFlag(tokens []string, idx int, flag string) (nextIdx int, payload string, hasSplit bool) {
	nextIdx = idx + 1
	hitSplit, consumesNext := scanShortFlagCluster(flag, "uCSPa", "S")
	if !hitSplit {
		if consumesNext && nextIdx < len(tokens) {
			return nextIdx + 1, "", false
		}
		return nextIdx, "", false
	}
	if consumesNext {
		if nextIdx < len(tokens) {
			return nextIdx + 1, tokens[nextIdx], true
		}
		return nextIdx, "", false
	}
	if sIdx := strings.IndexByte(flag[1:], 'S'); sIdx >= 0 {
		return nextIdx, flag[1+sIdx+1:], true
	}
	return nextIdx, "", false
}

// consumeEnvWrapperFlag advances past a single `env` flag (and its argument, if
// any) and returns any `-S`/`--split-string` payload extracted from it.
func consumeEnvWrapperFlag(tokens []string, idx int) (nextIdx int, payload string, hasSplit bool) {
	flag := tokens[idx]
	nextIdx = idx + 1
	if flag == "--split-string" {
		if nextIdx < len(tokens) {
			return nextIdx + 1, tokens[nextIdx], true
		}
		return nextIdx, "", false
	}
	if cut, ok := strings.CutPrefix(flag, "--split-string="); ok {
		return nextIdx, cut, true
	}
	if flag == "--unset" || flag == "--chdir" || flag == "--argv0" {
		if nextIdx < len(tokens) {
			return nextIdx + 1, "", false
		}
		return nextIdx, "", false
	}
	if strings.HasPrefix(flag, "--") || len(flag) <= 1 {
		return nextIdx, "", false
	}
	return consumeEnvShortFlag(tokens, idx, flag)
}

func spliceEnvSplitTokens(tokens []string, nextIdx int, payload string, st *shellParseState) ([]string, bool) {
	if st.recursions >= maxShellRecursions {
		st.markTruncated("nested shell recursion count limit exceeded")
		return nil, false
	}
	st.recursions++
	if !st.chargeNestedPayload(len(payload)) {
		return nil, false
	}
	split, ok := splitEnvSplitString(payload)
	if !ok {
		st.markTruncated("invalid quote in env -S payload")
		return nil, false
	}
	tail := tokens[nextIdx:]
	if !st.chargeEvalNodes(len(split) + len(tail)) {
		return nil, false
	}
	out := make([]string, 0, len(split)+len(tail))
	out = append(out, split...)
	out = append(out, tail...)
	return out, true
}

func stepNonEnvWrapperFlag(spec wrapperFlagSpec, tokens []string, i int) int {
	tok := tokens[i]
	i++
	if spec.longFlagsWithArg[tok] {
		if i < len(tokens) {
			return i + 1
		}
		return i
	}
	if _, consumesNext := scanShortFlagCluster(tok, spec.shortValueFlags, ""); consumesNext && i < len(tokens) {
		return i + 1
	}
	return i
}

// consumeWrapperFlags advances past leading env assignments and wrapper flags
// for a single wrapper binary, splicing `env -S` payloads in place into argv
// and returning the remaining tokens along with any captured env assignments.
func consumeWrapperFlags(base string, tokens []string, st *shellParseState) ([]string, []string) {
	spec := wrapperFlagSpecs[base]
	var envVars []string

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if isEnvAssignmentToken(tok) {
			envVars = append(envVars, tok)
			i++
			continue
		}
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") {
			break
		}
		if base != "env" {
			i = stepNonEnvWrapperFlag(spec, tokens, i)
			continue
		}
		nextIdx, payload, hasSplit := consumeEnvWrapperFlag(tokens, i)
		if !hasSplit {
			i = nextIdx
			continue
		}
		spliced, ok := spliceEnvSplitTokens(tokens, nextIdx, payload, st)
		if !ok {
			return nil, envVars
		}
		tokens = spliced
		i = 0
	}
	if spec.positionalPrefix > 0 && i+spec.positionalPrefix < len(tokens) {
		i += spec.positionalPrefix
	}
	return tokens[i:], envVars
}

// unwrapCommandTokens strips leading KEY=VAL env assignments and common shell
// wrapper commands (`env`, `command`, `builtin`, `exec`, `sudo`, `time`,
// `noglob`, `nohup`, `nice`, `timeout`), returning the unwrapped binary, its
// args, and all stripped env assignments.
func unwrapCommandTokens(tokens []string, st *shellParseState) (bin string, args []string, envVars []string) {
	for len(tokens) > 0 && !st.truncated {
		tok := tokens[0]
		if isEnvAssignmentToken(tok) {
			envVars = append(envVars, tok)
			tokens = tokens[1:]
			continue
		}
		base := commandBaseName(tok)
		if !shellWrapperBins[base] {
			return base, tokens[1:], envVars
		}
		rest, wrappedEnv := consumeWrapperFlags(base, tokens[1:], st)
		envVars = append(envVars, wrappedEnv...)
		tokens = rest
	}
	return "", nil, envVars
}

var fishLongValueFlags = map[string]bool{
	"--debug":           true,
	"--debug-output":    true,
	"--profile":         true,
	"--profile-startup": true,
	"--features":        true,
}

func extractCmdSubshellPayload(args []string, st *shellParseState) (string, bool) {
	for i := 0; i < len(args); i++ {
		lower := strings.ToLower(args[i])
		if lower == "/c" || lower == "/k" {
			return joinNestedPayload(args[i+1:], st)
		}
		if (strings.HasPrefix(lower, "/c") || strings.HasPrefix(lower, "/k")) && len(args[i]) > 2 {
			rest := append([]string{args[i][2:]}, args[i+1:]...)
			return joinNestedPayload(rest, st)
		}
	}
	return "", false
}

func extractPwshSubshellPayload(args []string, st *shellParseState) (string, bool) {
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-c", "-cmd", "-command", "/c", "/command":
			return joinNestedPayload(args[i+1:], st)
		case "-file", "-f":
			return "", false
		case "-executionpolicy", "-ep", "-workingdirectory", "-wd", "-inputformat", "-outputformat":
			i++
		}
	}
	return "", false
}

func consumeFishShortFlag(args []string, idx int) (nextIdx int, payload string, hasPayload bool) {
	arg := args[idx]
	for j := 1; j < len(arg); j++ {
		switch arg[j] {
		case 'c', 'C':
			if j+1 < len(arg) {
				return idx + 1, arg[j+1:], true
			}
			if idx+1 < len(args) {
				return idx + 2, args[idx+1], true
			}
			return idx + 1, "", false
		case 'd', 'o', 'p', 'f':
			if j+1 < len(arg) {
				return idx + 1, "", false
			}
			if idx+1 < len(args) {
				return idx + 2, "", false
			}
			return idx + 1, "", false
		}
	}
	return idx + 1, "", false
}

func extractFishPayloads(args []string) []string {
	var payloads []string
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--command" || arg == "--init-command" {
			if i+1 < len(args) {
				payloads = append(payloads, args[i+1])
				i += 2
				continue
			}
			break
		}
		if payload, ok := strings.CutPrefix(arg, "--command="); ok {
			payloads = append(payloads, payload)
			i++
			continue
		}
		if payload, ok := strings.CutPrefix(arg, "--init-command="); ok {
			payloads = append(payloads, payload)
			i++
			continue
		}
		if arg == "+o" || fishLongValueFlags[arg] {
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			nextIdx, payload, hasPayload := consumeFishShortFlag(args, i)
			if hasPayload {
				payloads = append(payloads, payload)
			}
			i = nextIdx
			continue
		}
		i++
	}
	return payloads
}

func extractPOSIXSubshellPayload(args []string) (string, bool) {
	hasC := false
	i := 0
	for ; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-" {
			i++
			break
		}
		if arg == "--rcfile" || arg == "--init-file" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "--") {
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			hitC, consumesNext := scanShortFlagCluster(arg, "oO", "c")
			if hitC {
				hasC = true
			}
			if consumesNext {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "+") && len(arg) > 1 {
			if _, consumesNext := scanShortFlagCluster("-"+arg[1:], "oO", ""); consumesNext {
				i++
			}
			continue
		}
		break
	}
	if hasC && i < len(args) {
		return args[i], true
	}
	return "", false
}

func extractSubshellPayloads(bin string, args []string, st *shellParseState) []string {
	switch bin {
	case "cmd":
		if payload, ok := extractCmdSubshellPayload(args, st); ok {
			return []string{payload}
		}
		return nil
	case "pwsh", "powershell":
		if payload, ok := extractPwshSubshellPayload(args, st); ok {
			return []string{payload}
		}
		return nil
	case "fish":
		return extractFishPayloads(args)
	default:
		if payload, ok := extractPOSIXSubshellPayload(args); ok {
			return []string{payload}
		}
		return nil
	}
}

// parseGitSubcommand extracts the git subcommand, its arguments, sequential
// `-C <dir>` working directory overrides, and `-c` / `--config-env` pairs.
func parseGitSubcommand(args []string) parsedGitCmd {
	var out parsedGitCmd
	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "--" {
			return out
		}
		switch {
		case tok == "-C":
			if i+1 < len(args) {
				out.workDirs = append(out.workDirs, args[i+1])
				i += 2
			} else {
				i++
			}
			continue
		case strings.HasPrefix(tok, "-C") && len(tok) > 2:
			out.workDirs = append(out.workDirs, tok[2:])
			i++
			continue
		case tok == "-c":
			if i+1 < len(args) {
				out.configPairs = append(out.configPairs, args[i+1])
				i += 2
			} else {
				i++
			}
			continue
		case strings.HasPrefix(tok, "-c") && len(tok) > 2:
			out.configPairs = append(out.configPairs, tok[2:])
			i++
			continue
		case tok == "--config-env":
			if i+1 < len(args) {
				out.configPairs = append(out.configPairs, args[i+1])
				i += 2
			} else {
				i++
			}
			continue
		case strings.HasPrefix(tok, "--config-env="):
			out.configPairs = append(out.configPairs, tok[len("--config-env="):])
			i++
			continue
		case gitGlobalFlagsWithArg[tok]:
			i += 2
			continue
		case strings.HasPrefix(tok, "-"):
			i++
			continue
		default:
			out.subcmd = strings.ToLower(tok)
			out.subArgs = args[i+1:]
			return out
		}
	}
	return out
}

func isForcePushCommand(subcmd string, subArgs []string) bool {
	if subcmd != "push" {
		return false
	}
	afterDoubleDash := false
	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if !afterDoubleDash && arg == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(arg, "-") {
			if gitPushFlagsWithArg[arg] {
				i++
				continue
			}
			if arg == "--force" || arg == "--force-with-lease" ||
				strings.HasPrefix(arg, "--force-with-lease=") || arg == "--force-if-includes" {
				return true
			}
			if !strings.HasPrefix(arg, "--") && len(arg) > 1 {
				hitForce, consumesNext := scanShortFlagCluster(arg, "o", "f")
				if hitForce {
					return true
				}
				if consumesNext {
					i++
				}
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

func gitSubcommandFlagTakesArg(subcmd, flag string) bool {
	switch subcmd {
	case "commit":
		return gitCommitFlagsWithArg[flag]
	case "push":
		return gitPushFlagsWithArg[flag]
	case "merge":
		return gitMergeFlagsWithArg[flag]
	case "cherry-pick":
		return gitCherryPickFlagsWithArg[flag]
	case "am":
		return gitAmFlagsWithArg[flag]
	case "rebase":
		return gitRebaseFlagsWithArg[flag]
	case "pull":
		return gitPullFlagsWithArg[flag]
	default:
		return false
	}
}

func gitSubcommandShortFlagSpec(subcmd string) (valueFlags, targetFlags string) {
	switch subcmd {
	case "commit":
		return "mFcCt", "n"
	case "push":
		return "o", ""
	case "merge":
		return "mFsX", ""
	case "cherry-pick":
		return "msX", ""
	case "am":
		return "pC", ""
	case "rebase":
		return "sXxC", ""
	case "pull":
		return "sXo", ""
	default:
		return "", ""
	}
}

func stripQuotesAndBackslashes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', '\\':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isGitConfigKeyEnvName(key string) bool {
	const prefix = "GIT_CONFIG_KEY_"
	if len(key) <= len(prefix) || !strings.EqualFold(key[:len(prefix)], prefix) {
		return false
	}
	return isAllASCIIDigits(key[len(prefix):])
}

func checkGitHooksPathEnvAssignment(tok string) (bool, string) {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false, ""
	}
	key := strings.TrimSuffix(tok[:eq], "+")
	if key == "" || !isEnvAssignmentToken(key+"=") {
		return false, ""
	}
	val := tok[eq+1:]
	if strings.EqualFold(key, "GIT_CONFIG_PARAMETERS") {
		cleaned := strings.ToLower(stripQuotesAndBackslashes(val))
		if strings.Contains(cleaned, "core.hookspath") {
			return true, "overriding core.hooksPath via GIT_CONFIG_PARAMETERS is forbidden by StewardKit workflow rules (never bypass git hooks)"
		}
		return false, ""
	}
	if isGitConfigKeyEnvName(key) {
		cleaned := strings.TrimSpace(stripQuotesAndBackslashes(val))
		if strings.EqualFold(cleaned, "core.hookspath") {
			return true, fmt.Sprintf("overriding core.hooksPath via %s is forbidden by StewardKit workflow rules (never bypass git hooks)", key)
		}
	}
	return false, ""
}

func isMutatingGitConfig(subArgs []string) (mutating bool, targetsHooksPath bool) {
	explicitMutating := false
	isSectionMutation := false
	hasReadOnlyFlag := false
	var positionals []string

	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if arg == "--" {
			positionals = append(positionals, subArgs[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") {
			switch {
			case arg == "--rename-section" || arg == "--remove-section":
				explicitMutating = true
				isSectionMutation = true
			case arg == "--add" || arg == "--replace-all" ||
				arg == "--unset" || arg == "--unset-all" ||
				arg == "-e" || arg == "--edit":
				explicitMutating = true
			case arg == "--get" || arg == "--get-all" ||
				arg == "--get-regexp" || arg == "--get-urlmatch" ||
				arg == "--get-color" || arg == "--get-colorbool" ||
				arg == "--list" || arg == "-l" ||
				arg == "-h" || arg == "--help":
				hasReadOnlyFlag = true
			case arg == "-f" || arg == "--file" ||
				arg == "--blob" || arg == "-t" || arg == "--type" ||
				arg == "--default" || arg == "--comment" ||
				arg == "--value" || arg == "--url":
				i++
			case !strings.HasPrefix(arg, "--") && len(arg) > 1:
				hitEdit, consumesNext := scanShortFlagCluster(arg, "ft", "e")
				if hitEdit {
					explicitMutating = true
				}
				hitReadOnly, _ := scanShortFlagCluster(arg, "ft", "lh")
				if hitReadOnly {
					hasReadOnlyFlag = true
				}
				if consumesNext {
					i++
				}
			}
			continue
		}
		positionals = append(positionals, arg)
	}

	keyPositionals := positionals
	modernMutating := false
	modernReadOnly := false
	if len(positionals) > 0 {
		switch strings.ToLower(positionals[0]) {
		case "rename-section", "remove-section":
			if !explicitMutating && !hasReadOnlyFlag {
				modernMutating = true
			}
			isSectionMutation = true
			keyPositionals = positionals[1:]
		case "set", "unset", "edit":
			if !explicitMutating && !hasReadOnlyFlag {
				modernMutating = true
			}
			keyPositionals = positionals[1:]
		case "get", "list":
			if !explicitMutating && !hasReadOnlyFlag {
				modernReadOnly = true
			}
			keyPositionals = positionals[1:]
		}
	}

	if explicitMutating || modernMutating {
		mutating = true
	} else if !hasReadOnlyFlag && !modernReadOnly && len(positionals) >= 2 {
		mutating = true
	}

	if isSectionMutation {
		for _, pos := range keyPositionals {
			if strings.EqualFold(strings.TrimSpace(pos), "core") {
				targetsHooksPath = true
				break
			}
		}
	} else if len(keyPositionals) > 0 && strings.EqualFold(strings.TrimSpace(keyPositionals[0]), "core.hookspath") {
		targetsHooksPath = true
	}
	return mutating, targetsHooksPath
}

func isGitHookBypassCommand(sc parsedShellCmd) (bool, string) {
	// 1. Env-based Git config overrides captured from leading KEY=VAL or `env`.
	for _, kv := range sc.envVars {
		if bypass, reason := checkGitHooksPathEnvAssignment(kv); bypass {
			return true, reason
		}
	}

	// 2. Shell export/declare/typeset/readonly/local assignments targeting core.hooksPath.
	if isDeclBuiltin(sc.bin) {
		afterDoubleDash := false
		for _, arg := range sc.rawArgs {
			if !afterDoubleDash && arg == "--" {
				afterDoubleDash = true
				continue
			}
			if !afterDoubleDash && strings.HasPrefix(arg, "-") {
				continue
			}
			if bypass, reason := checkGitHooksPathEnvAssignment(arg); bypass {
				return true, reason
			}
		}
		return false, ""
	}

	if sc.bin != "git" {
		return false, ""
	}

	// 3. `-c core.hooksPath=...` and `--config-env=core.hooksPath=...` on ANY git subcommand.
	for _, pair := range sc.gitConfigPairs {
		key, _, _ := strings.Cut(pair, "=")
		if strings.EqualFold(strings.TrimSpace(key), "core.hookspath") {
			if sc.gitSub != "" {
				return true, fmt.Sprintf("overriding core.hooksPath is forbidden on git %s (StewardKit hook bypass ban)", sc.gitSub)
			}
			return true, "overriding core.hooksPath is forbidden on git (StewardKit hook bypass ban)"
		}
	}

	if sc.gitSub == "" {
		return false, ""
	}

	// 4. Mutating `git config` targeting `core.hooksPath`.
	if sc.gitSub == "config" {
		mutating, targetsHooksPath := isMutatingGitConfig(sc.gitArgs)
		if mutating && targetsHooksPath {
			return true, "mutating core.hooksPath via git config is forbidden by StewardKit workflow rules (never bypass git hooks)"
		}
		return false, ""
	}

	if !gitNoVerifyBypassSubcmds[sc.gitSub] {
		return false, ""
	}
	valueFlags, targetFlags := gitSubcommandShortFlagSpec(sc.gitSub)
	for i := 0; i < len(sc.gitArgs); i++ {
		arg := sc.gitArgs[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "--no-verify" {
			return true, fmt.Sprintf("git %s --no-verify is forbidden by StewardKit workflow rules (never bypass git hooks)", sc.gitSub)
		}
		if gitSubcommandFlagTakesArg(sc.gitSub, arg) {
			i++
			continue
		}
		if !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			hitTarget, consumesNext := scanShortFlagCluster(arg, valueFlags, targetFlags)
			if hitTarget {
				return true, "git commit -n (--no-verify) is forbidden by StewardKit workflow rules (never bypass git hooks)"
			}
			if consumesNext {
				i++
			}
		}
	}
	return false, ""
}

func stripGitPathspecMagic(raw string) (cleaned string, anchoredToRoot bool) {
	if !strings.HasPrefix(raw, ":") {
		return raw, false
	}
	if strings.HasPrefix(raw, ":(") {
		if closeIdx := strings.IndexByte(raw[2:], ')'); closeIdx >= 0 {
			magicBody := strings.ToLower(raw[2 : 2+closeIdx])
			for _, part := range strings.Split(magicBody, ",") {
				if strings.TrimSpace(part) == "top" {
					anchoredToRoot = true
				}
			}
			return raw[2+closeIdx+1:], anchoredToRoot
		}
		return raw, false
	}
	i := 1
	matched := false
	for i < len(raw) {
		switch raw[i] {
		case '/':
			anchoredToRoot = true
			matched = true
			i++
		case '!', '^':
			matched = true
			i++
		default:
			goto done
		}
	}
done:
	if !matched {
		return raw, false
	}
	if i < len(raw) && raw[i] == ':' {
		i++
	}
	return raw[i:], anchoredToRoot
}

func resolveGitAddBaseDir(resolvedRoot, effectiveCwd string, workDirs []string, platform string) string {
	base := effectiveCwd
	if base == "" {
		base = resolvedRoot
	}
	for _, rawDir := range workDirs {
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			continue
		}
		expanded, err := config.ExpandUser(dir)
		if err != nil {
			expanded = dir
		}
		if isWinPlatform(platform) {
			if fsutil.IsAnchoredPath(expanded) {
				base = expanded
			} else if base != "" {
				base = fsutil.JoinPreservingRaw(base, expanded)
			} else {
				base = expanded
			}
		} else {
			if filepath.IsAbs(expanded) {
				base = expanded
			} else if base != "" {
				base = fsutil.JoinPreservingRawSegments(base, fsutil.SplitRawSegmentsOS(expanded))
			} else {
				base = expanded
			}
		}
	}
	if base != "" && (!isWinPlatform(platform) || runtime.GOOS == "windows") {
		if r, err := fsutil.ResolvePathStrictCycles(base); err == nil {
			return r
		}
	}
	return base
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
				arg == "-f" || arg == "--force" ||
				arg == "-u" || arg == "--set-upstream-to" ||
				strings.HasPrefix(arg, "--set-upstream-to=") ||
				arg == "--unset-upstream" || arg == "--edit-description":
				return true
			case !strings.HasPrefix(arg, "--") && strings.ContainsAny(arg[1:], "dDmMcCuf"):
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
	tagReadOnlyFlagsWithArg := map[string]bool{
		"--format":      true,
		"--sort":        true,
		"--points-at":   true,
		"--merged":      true,
		"--no-merged":   true,
		"--contains":    true,
		"--no-contains": true,
		"--color":       true,
		"--column":      true,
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
			case arg == "-a" || arg == "--annotate" ||
				arg == "-s" || arg == "--sign" || arg == "--no-sign" ||
				arg == "-u" || arg == "--local-user" || strings.HasPrefix(arg, "--local-user=") ||
				arg == "-d" || arg == "--delete" ||
				arg == "-f" || arg == "--force" ||
				arg == "-m" || arg == "--message" || strings.HasPrefix(arg, "--message=") ||
				arg == "-F" || arg == "--file" || strings.HasPrefix(arg, "--file=") ||
				arg == "-e" || arg == "--edit" || arg == "--create-reflog":
				return true
			case !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsAny(arg[1:], "asudfmFe"):
				return true
			case arg == "-l" || arg == "--list" || arg == "-v" || arg == "--verify":
				hasReadOnlyFlag = true
			case !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsAny(arg[1:], "lv"):
				hasReadOnlyFlag = true
			case tagReadOnlyFlagsWithArg[arg]:
				hasReadOnlyFlag = true
				i++
			case strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "--sort=") ||
				strings.HasPrefix(arg, "--points-at=") || strings.HasPrefix(arg, "--merged=") ||
				strings.HasPrefix(arg, "--no-merged=") || strings.HasPrefix(arg, "--contains=") ||
				strings.HasPrefix(arg, "--no-contains="):
				hasReadOnlyFlag = true
			case arg == "-n":
				hasReadOnlyFlag = true
				if i+1 < len(subArgs) && len(subArgs[i+1]) > 0 && subArgs[i+1][0] >= '0' && subArgs[i+1][0] <= '9' {
					i++
				}
			}
			continue
		}
		positionalCount++
	}
	return positionalCount > 0 && !hasReadOnlyFlag
}

func isMutatingGitStash(subArgs []string) bool {
	if len(subArgs) == 0 {
		return true
	}
	first := strings.ToLower(subArgs[0])
	return first != "list" && first != "show"
}

func isMutatingGitWorktree(subArgs []string) bool {
	for _, arg := range subArgs {
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return strings.ToLower(arg) != "list"
	}
	return false
}

func isMutatingGitSubmodule(subArgs []string) bool {
	for _, arg := range subArgs {
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		action := strings.ToLower(arg)
		return action != "status" && action != "summary"
	}
	return false
}

func isMutatingGitNotes(subArgs []string) bool {
	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if arg == "--" {
			return false
		}
		if arg == "--ref" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		action := strings.ToLower(arg)
		return action != "list" && action != "show"
	}
	return false
}

func isMutatingGitBisect(subArgs []string) bool {
	for _, arg := range subArgs {
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		action := strings.ToLower(arg)
		return action != "log" && action != "view"
	}
	return false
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
	case "worktree":
		return isMutatingGitWorktree(subArgs)
	case "submodule":
		return isMutatingGitSubmodule(subArgs)
	case "notes":
		return isMutatingGitNotes(subArgs)
	case "bisect":
		return isMutatingGitBisect(subArgs)
	case "config":
		mut, _ := isMutatingGitConfig(subArgs)
		return mut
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

func collectBlockedGitAddPaths(
	sc parsedShellCmd,
	resolvedRoot, effectiveCwd, platform string,
	matcher *gitutil.BlockedGlobMatcher,
) []string {
	gitBase := resolveGitAddBaseDir(resolvedRoot, effectiveCwd, sc.gitWorkDirs, platform)
	var blocked []string
	for _, rawPath := range extractGitAddPaths(sc.gitSub, sc.gitArgs) {
		stripped, anchoredToRoot := stripGitPathspecMagic(rawPath)
		if stripped == "" {
			continue
		}
		targetBase := gitBase
		if anchoredToRoot && resolvedRoot != "" {
			targetBase = resolvedRoot
		}
		rel, inside, unresolvable := resolveTargetRelativeToRepo(resolvedRoot, targetBase, stripped, platform)
		if unresolvable || strings.ContainsRune(stripped, 0) {
			blocked = append(blocked, prescreens.RedactSecretsInText(rawPath))
			continue
		}
		cand := stripped
		if inside && rel != "" {
			cand = rel
		}
		if matcher.Match(cand) {
			blocked = append(blocked, prescreens.RedactSecretsInText(rawPath))
		}
	}
	return blocked
}

func checkPreToolUseShellHardBans(
	shellCmds []parsedShellCmd,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event, platform string,
) *GuardDecision {
	// Rule 1 (force_push — ALL sessions): block any force-push command.
	for _, sc := range shellCmds {
		if sc.bin == "git" && isForcePushCommand(sc.gitSub, sc.gitArgs) {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"force_push",
				"force-push is forbidden by StewardKit workflow rules (never force-push)",
			)
		}
	}

	// Rule 2 (git_hook_bypass — ALL sessions): block --no-verify, commit -n, and core.hooksPath overrides.
	for _, sc := range shellCmds {
		if bypass, reason := isGitHookBypassCommand(sc); bypass {
			return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", reason)
		}
	}

	// Rule 3 (blocked_staged_globs — ALL sessions): block `git add` on blocked globs.
	if len(cfg.Git.BlockedStagedGlobs) > 0 {
		matcher := gitutil.CompileBlockedStagedGlobs(cfg.Git.BlockedStagedGlobs)
		for _, sc := range shellCmds {
			if sc.bin != "git" || sc.gitSub != "add" {
				continue
			}
			blocked := collectBlockedGitAddPaths(sc, resolvedRoot, effectiveCwd, platform, matcher)
			if len(blocked) > 0 {
				slices.Sort(blocked)
				return denyGuardDecision(
					cfg.Mode,
					event,
					"blocked_staged_globs",
					fmt.Sprintf("git add blocked for path(s) matching git.blocked_staged_globs: %s", strings.Join(blocked, ", ")),
				)
			}
		}
	}

	return nil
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
			"repository is frozen for an active review sweep; edits and git mutations are blocked until you run 'stewardkit sweep-prep --unfreeze'",
		), nil
	}
	return nil, nil
}

func collectRequiredAllowOnceActions(
	insideRepoPaths []string,
	hasMutatingGit, hasMutatingGhPR bool,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive bool,
) []requiredAllowOnce {
	if resolvedRoot == "" {
		return nil
	}
	var required []requiredAllowOnce

	// Rule 5 (protected_files — ALL sessions): block unapproved edits to bar.protected_files.
	if len(insideRepoPaths) > 0 && len(cfg.Bar.ProtectedFiles) > 0 {
		protectedHits := matchProtectedFiles(insideRepoPaths, cfg.Bar.ProtectedFiles, caseInsensitive, opts.Platform)
		if len(protectedHits) > 0 {
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionProtectedFile,
				rule:   "protected_files",
				reason: fmt.Sprintf(
					"unapproved edit to bar.protected_files (%s) blocked; obtain owner approval and run 'stewardkit hooks allow-once --action protected-file --reason \"...\"'",
					strings.Join(prescreens.RedactStringSlice(protectedHits), ", "),
				),
			})
		}
	}

	// Rule 6 (Hard Ban #1): Lead never edits repo files or runs mutating git/PR
	// commands when subagents are active.
	isLeadSession := strings.TrimSpace(input.AgentType) == ""
	if isLeadSession && isSubagentsActive(cfg, opts) {
		if len(insideRepoPaths) > 0 {
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionLeadEdit,
				rule:   "hard_ban_1_lead_edit",
				reason: "Hard Ban #1: Lead session cannot edit repository files while subagents are active; delegate to a matched specialist or grant a single-use exception via 'stewardkit hooks allow-once --action lead-edit --reason \"...\"'",
			})
		}
		if hasMutatingGit || hasMutatingGhPR {
			required = append(required, requiredAllowOnce{
				action: sweepreceipt.AllowActionGitMutate,
				rule:   "hard_ban_1_lead_git",
				reason: "Hard Ban #1: Lead session cannot run mutating git/PR commands while subagents are active; delegate to a git-workflow specialist or grant a single-use exception via 'stewardkit hooks allow-once --action git-mutate --reason \"...\"'",
			})
		}
	}

	return required
}

func evaluatePreToolUse(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive bool,
) (*GuardDecision, error) {
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	isFileWrite := fileWriteTools[toolLower]
	isShell := shellExecTools[toolLower]
	if !isFileWrite && !isShell {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	var insideRepoPaths []string
	var unresolvableTargets []string
	if isFileWrite {
		for _, rawTarget := range extractFileWriteTargets(input.ToolInput) {
			rel, inside, unresolvable := resolveTargetRelativeToRepo(resolvedRoot, effectiveCwd, rawTarget, opts.Platform)
			if inside {
				insideRepoPaths = append(insideRepoPaths, rel)
			}
			if unresolvable {
				unresolvableTargets = append(unresolvableTargets, prescreens.RedactSecretsInText(rawTarget))
			}
		}
	}

	var shellCmds []parsedShellCmd
	var shellTruncated bool
	var shellTruncateReason string
	if isShell {
		shellCmds, shellTruncated, shellTruncateReason = parseGuardShellCommands(extractShellCommand(input.ToolInput))
	}

	if dec := checkPreToolUseShellHardBans(shellCmds, resolvedRoot, effectiveCwd, cfg, event, opts.Platform); dec != nil {
		return dec, nil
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

	// Active sweep freeze (ALL sessions): block repo writes and mutating git while frozen.
	if resolvedRoot != "" && (len(insideRepoPaths) > 0 || hasMutatingGit) {
		if dec, err := checkPreToolUseFreeze(ctx, resolvedRoot, cfg, event, opts); err != nil || dec != nil {
			return dec, err
		}
	}

	// Fail closed on unresolvable file targets (symlink cycles, NUL bytes) BEFORE
	// consuming any allow-once token so a denied attempt never burns a valid token.
	if len(unresolvableTargets) > 0 {
		slices.Sort(unresolvableTargets)
		return denyGuardDecision(
			cfg.Mode,
			event,
			"invalid_target_path",
			fmt.Sprintf("file write target cannot be safely resolved (symlink cycle or invalid path): %s", strings.Join(unresolvableTargets, ", ")),
		), nil
	}

	// Fail closed when shell parsing hit a resource cap (command count, AST node
	// budget, nested shell recursion cap, or static brace expansion cap) BEFORE
	// consuming any allow-once token so truncated commands neither burn tokens
	// nor bypass hard bans via `--action all`.
	if shellTruncated {
		reason := "shell command exceeded StewardKit parser safety limits; split the command into smaller invocations"
		if shellTruncateReason != "" {
			reason = fmt.Sprintf("shell command exceeded StewardKit parser safety limits (%s); split the command into smaller invocations", shellTruncateReason)
		}
		return denyGuardDecision(cfg.Mode, event, "shell_parse_limit", reason), nil
	}

	// Non-destructive allow-once resolution: collect ALL triggered rules first.
	// When >1 distinct rules trigger simultaneously (e.g., Lead editing a protected
	// file requires BOTH protected-file AND lead-edit), require AllowActionAll so a
	// denied Lead attempt never burns a valid specialist protected-file token.
	required := collectRequiredAllowOnceActions(
		insideRepoPaths,
		hasMutatingGit,
		hasMutatingGhPR,
		resolvedRoot,
		cfg,
		input,
		opts,
		caseInsensitive,
	)

	allowOnceConsumed := false
	if len(required) > 0 {
		allowOpts := sweepreceipt.AllowOnceOptions{
			HomeDir:  opts.HomeDir,
			Config:   cfg,
			Env:      opts.Env,
			Platform: opts.Platform,
			Now:      opts.Now,
		}
		requestedAction := required[0].action
		if len(required) > 1 {
			requestedAction = sweepreceipt.AllowActionAll
		}
		res, cerr := sweepreceipt.ConsumeAllowOnce(ctx, resolvedRoot, requestedAction, allowOpts)
		if cerr != nil {
			return nil, wrapHooksError(cerr, "unable to inspect allow-once token: %s", prescreens.RedactSecretsInText(cerr.Error()))
		}
		if res != nil && res.Consumed {
			allowOnceConsumed = true
		} else {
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
					"multiple guards triggered (%s): %s; delegate to a matched specialist or grant a single-use '--action all' exception via 'stewardkit hooks allow-once --action all --reason \"...\"'",
					strings.Join(ruleNames, ", "),
					required[0].reason,
				),
			), nil
		}
	}

	reason := ""
	if allowOnceConsumed {
		reason = "allowed via single-use stewardkit hooks allow-once token"
	}
	return allowGuardDecision(cfg.Mode, event, reason, "", allowOnceConsumed), nil
}

func evaluatePostToolUse(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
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
		relPath, inside, unresolvable := resolveTargetRelativeToRepo(resolvedRoot, effectiveCwd, rawTarget, opts.Platform)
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
// Enforces force-push blocking, git hook-bypass bans, blocked_staged_globs,
// active sweep freeze, protected_files, Hard Ban #1 (Lead edit & git/PR
// mutation bans), and non-destructive single-use allow-once escape hatches.
// Honors config.ModeExcluded silently with zero subprocesses.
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

	rawBaseDir := strings.TrimSpace(repoRoot)
	if rawBaseDir == "" {
		rawBaseDir = strings.TrimSpace(input.Cwd)
	}
	effectiveRoot := rawBaseDir
	if effectiveRoot != "" {
		if found, ferr := config.FindRepoRoot(effectiveRoot); ferr == nil && found != "" {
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
		var err error
		ctx, cfg, excluded, err = prepareHookConfig(ctx, effectiveRoot, opts.Config, resolveOpts, true)
		if err != nil {
			if event == GuardEventPostToolUse {
				note := fmt.Sprintf("Config validation failed (%s): %s", config.ConfigFilename, prescreens.RedactSecretsInText(err.Error()))
				return allowGuardDecision(config.ModeProject, GuardEventPostToolUse, "", note, false), nil
			}
			return nil, err
		}
		if excluded {
			return &GuardDecision{
				OK:       true,
				Mode:     config.ModeExcluded,
				Event:    event,
				Decision: GuardDecisionAllow,
			}, nil
		}
	}

	initialRoot := ""
	if effectiveRoot != "" {
		if r, rerr := resolveHookRepoRoot(effectiveRoot); rerr == nil {
			initialRoot = r
		} else {
			expanded, expErr := config.ExpandUser(effectiveRoot)
			if expErr != nil {
				expanded = effectiveRoot
			}
			initialRoot = filepath.Clean(expanded)
		}
	}

	resolvedRoot := initialRoot
	if cfg.Mode == config.ModeGlobal && resolvedRoot != "" {
		if gitRoot := gitutil.FindGitRootPureFS(resolvedRoot); gitRoot != "" {
			resolvedRoot = gitRoot
		}
	}

	effectiveCwd := initialRoot
	rawCwd := strings.TrimSpace(input.Cwd)
	if rawCwd == "" {
		rawCwd = rawBaseDir
	}
	if rawCwd != "" {
		expandedCwd, expErr := config.ExpandUser(rawCwd)
		if expErr != nil {
			expandedCwd = rawCwd
		}
		if r, rerr := fsutil.ResolvePathStrictCycles(expandedCwd); rerr == nil {
			effectiveCwd = r
		} else {
			effectiveCwd = filepath.Clean(expandedCwd)
		}
	}

	caseInsensitive := isCaseInsensitivePlatform(opts.Platform)

	if event == GuardEventPostToolUse {
		return evaluatePostToolUse(ctx, resolvedRoot, effectiveCwd, cfg, input, opts, caseInsensitive), nil
	}

	return evaluatePreToolUse(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, caseInsensitive)
}
