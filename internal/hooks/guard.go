package hooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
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
	maxShellRecursionDepth    = 4
	maxParsedShellCommands    = 256
	maxASTWalkNodes           = 32768
	maxShellRecursions        = 64
	maxBraceExpandedArgs      = 64
	maxStaticBraceDepth       = 16
	maxTotalExpandedArgs      = 1024
	maxTotalExpandedBytes     = 2 << 20
	maxNestedPayloadBytes     = 2 << 20
	maxGuardResolvedPaths     = 512
	maxGuardResolvedPathBytes = 2 << 20

	// maxPathEnvCandidatesPerKey bounds the number of distinct conditional
	// candidate values tracked per path-affecting environment variable (HOME,
	// USERPROFILE, HERMES_HOME, XDG_*, APPDATA, LOCALAPPDATA). Exceeding this
	// bound fails closed with shell_parse_limit before allow-once.
	maxPathEnvCandidatesPerKey = 4
	maxTestCmdResolvedBaseDirs = maxPathEnvCandidatesPerKey * 2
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

	shellWrapperBins = map[string]bool{
		"command":   true,
		"builtin":   true,
		"exec":      true,
		"env":       true,
		"sudo":      true,
		"time":      true,
		"noglob":    true,
		"nocorrect": true,
		"nohup":     true,
		"nice":      true,
		"timeout":   true,
		"-":         true,
	}

	// currentShellWrapperBins are prefix keywords/builtins that execute their
	// target inside the current shell environment rather than spawning a child
	// process (unlike env/sudo/nice/nohup/timeout/exec/-).
	currentShellWrapperBins = map[string]bool{
		"command":   true,
		"builtin":   true,
		"time":      true,
		"noglob":    true,
		"nocorrect": true,
	}

	fishCombinatorBins = map[string]bool{
		"and": true,
		"or":  true,
		"not": true,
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

type testCmdRepoHop struct {
	repoArg string
	pathEnv pathEnvMap
}

type parsedShellCmd struct {
	bin             string
	gitSub          string
	gitArgs         []string
	gitWorkDirs     []string
	gitConfigPairs  []string
	envVars         []string
	rawArgs         []string
	scopedPathEnv   pathEnvMap
	testCmdRepoArgs []testCmdRepoHop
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

const maxPatchScanBytes = 4 << 20

var (
	codexPatchHeaderPrefixes = []string{
		"*** Update File:",
		"*** Add File:",
		"*** Delete File:",
		"*** Move to:",
	}
	unifiedPatchHeaderPrefixes = []string{
		"+++ ",
		"--- ",
		"rename from ",
		"rename to ",
		"copy from ",
		"copy to ",
	}
)

type patchTargetCollector struct {
	seen          map[string]bool
	out           []string
	targetBytes   int
	scanBytes     int
	limitExceeded bool
	invalidReason string
}

func newPatchTargetCollector() *patchTargetCollector {
	return &patchTargetCollector{seen: make(map[string]bool)}
}

func (c *patchTargetCollector) stopped() bool {
	return c.limitExceeded || c.invalidReason != ""
}

func (c *patchTargetCollector) failInvalid(reason string) {
	if c.invalidReason == "" {
		c.invalidReason = reason
	}
}

func (c *patchTargetCollector) chargeScanBytes(n int) bool {
	if n < 0 || c.scanBytes > maxPatchScanBytes-n {
		c.limitExceeded = true
		return false
	}
	c.scanBytes += n
	return true
}

func (c *patchTargetCollector) addPath(raw string) {
	if c.stopped() {
		return
	}
	if raw == "" || c.seen[raw] {
		return
	}
	if len(c.out) >= maxGuardResolvedPaths || c.targetBytes > maxGuardResolvedPathBytes-len(raw) {
		c.limitExceeded = true
		return
	}
	c.seen[raw] = true
	c.out = append(c.out, raw)
	c.targetBytes += len(raw)
}

var gitCEscapeMap = map[byte]byte{
	'\\': '\\',
	'"':  '"',
	'a':  '\a',
	'b':  '\b',
	'f':  '\f',
	'n':  '\n',
	'r':  '\r',
	't':  '\t',
	'v':  '\v',
}

func decodeGitCEscape(s string, i int) (byte, int, string) {
	if i >= len(s) {
		return 0, i, "truncated escape sequence in quoted patch path"
	}
	if b, ok := gitCEscapeMap[s[i]]; ok {
		return b, i + 1, ""
	}
	if s[i] >= '0' && s[i] <= '3' && i+2 < len(s) {
		d1, d2 := s[i+1], s[i+2]
		if d1 >= '0' && d1 <= '7' && d2 >= '0' && d2 <= '7' {
			val := int(s[i]-'0')*64 + int(d1-'0')*8 + int(d2-'0')
			if val == 0 || val > 0xff {
				return 0, i + 3, "decoded NUL or out-of-range octal escape in quoted patch path"
			}
			return byte(val), i + 3, ""
		}
	}
	return 0, i + 1, "invalid C-escape sequence in quoted patch path"
}

func unquoteGitCPath(quoted string) (string, string) {
	if len(quoted) < 2 || quoted[len(quoted)-1] != '"' {
		return "", "unterminated quoted patch path"
	}
	inner := quoted[1 : len(quoted)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); {
		ch := inner[i]
		if ch == '"' {
			return "", "unescaped quote inside quoted patch path"
		}
		if ch == 0 {
			return "", "NUL byte in quoted patch path"
		}
		if ch != '\\' {
			b.WriteByte(ch)
			i++
			continue
		}
		dec, next, inv := decodeGitCEscape(inner, i+1)
		if inv != "" {
			return "", inv
		}
		b.WriteByte(dec)
		i = next
	}
	return b.String(), ""
}

func normalizePatchHeaderPath(raw string) (string, string) {
	if tab := strings.IndexByte(raw, '\t'); tab >= 0 {
		raw = raw[:tab]
	}
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", ""
	}
	if p[0] == '"' {
		decoded, inv := unquoteGitCPath(p)
		if inv != "" {
			return "", inv
		}
		p = decoded
	} else if strings.ContainsRune(p, 0) {
		return "", "NUL byte in patch path"
	}
	if p == "" || p == "/dev/null" {
		return "", ""
	}
	if stripped, ok := strings.CutPrefix(p, "a/"); ok {
		p = stripped
	} else if stripped, ok := strings.CutPrefix(p, "b/"); ok {
		p = stripped
	}
	return p, ""
}

func isPatchHeaderSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r'
}

func scanDiffGitToken(s string, pos int) (tok string, next int, invalidReason string) {
	for pos < len(s) && isPatchHeaderSpace(s[pos]) {
		pos++
	}
	if pos >= len(s) {
		return "", pos, ""
	}
	if s[pos] == '"' {
		for i := pos + 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				if i >= len(s) {
					return "", len(s), "truncated escape sequence in diff --git header"
				}
				continue
			}
			if s[i] == '"' {
				return s[pos : i+1], i + 1, ""
			}
		}
		return "", len(s), "unterminated quoted path in diff --git header"
	}
	end := pos
	for end < len(s) && !isPatchHeaderSpace(s[end]) {
		end++
	}
	return s[pos:end], end, ""
}

func extractDiffGitTargets(rest string, col *patchTargetCollector) {
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "a/") && !strings.ContainsRune(rest, '"') {
		if idx := strings.Index(rest, " b/"); idx > 2 {
			col.addPath(rest[2:idx])
			col.addPath(rest[idx+3:])
			return
		}
	}
	for pos := 0; pos < len(rest) && !col.stopped(); {
		tok, next, inv := scanDiffGitToken(rest, pos)
		if inv != "" {
			col.failInvalid(inv)
			return
		}
		if tok == "" {
			break
		}
		pos = next
		clean, normInv := normalizePatchHeaderPath(tok)
		if normInv != "" {
			col.failInvalid(normInv)
			return
		}
		col.addPath(clean)
	}
}

func extractPatchLineTarget(line string, col *patchTargetCollector) {
	for _, prefix := range codexPatchHeaderPrefixes {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			col.addPath(strings.TrimSpace(rest))
			return
		}
	}
	if rest, ok := strings.CutPrefix(line, "diff --git "); ok {
		extractDiffGitTargets(rest, col)
		return
	}
	for _, prefix := range unifiedPatchHeaderPrefixes {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			clean, inv := normalizePatchHeaderPath(rest)
			if inv != "" {
				col.failInvalid(inv)
				return
			}
			col.addPath(clean)
			return
		}
	}
}

func extractPatchTargets(patch string, col *patchTargetCollector) {
	if !col.chargeScanBytes(len(patch)) {
		return
	}
	rem := patch
	for len(rem) > 0 && !col.stopped() {
		var line string
		if nl := strings.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = ""
		}
		line = strings.TrimSuffix(line, "\r")
		extractPatchLineTarget(line, col)
	}
}

var fileWritePathKeys = []string{
	"file_path",
	"filePath",
	"filepath",
	"path",
	"Path",
	"TargetFile",
	"target_file",
	"target_path",
	"targetPath",
	"filename",
	"file",
	"notebook_path",
	"AbsolutePath",
}

func collectMapPathTargets(m map[string]any, col *patchTargetCollector) {
	for _, k := range fileWritePathKeys {
		if v, ok := m[k].(string); ok {
			col.addPath(strings.TrimSpace(v))
		}
	}
}

func collectPatchPayloads(toolInput map[string]any, col *patchTargetCollector) {
	for _, k := range patchPayloadKeys {
		if col.stopped() {
			return
		}
		if v, ok := toolInput[k].(string); ok && v != "" {
			extractPatchTargets(v, col)
		}
	}
}

func extractFileWriteTargetsForTool(toolLower string, toolInput map[string]any) ([]string, bool, string) {
	if len(toolInput) == 0 {
		return nil, false, ""
	}
	col := newPatchTargetCollector()
	collectMapPathTargets(toolInput, col)
	if edits, ok := toolInput["edits"].([]any); ok {
		for _, item := range edits {
			if col.stopped() {
				break
			}
			if m, ok := item.(map[string]any); ok {
				collectMapPathTargets(m, col)
			}
		}
	}
	if patchWriteTools[toolLower] && !col.stopped() {
		collectPatchPayloads(toolInput, col)
	}
	return col.out, col.limitExceeded, col.invalidReason
}

func posixSingleQuoteArgv(tokens []string) (string, string) {
	if len(tokens) == 0 {
		return "", ""
	}
	quoted := make([]string, len(tokens))
	for i, tok := range tokens {
		if strings.IndexByte(tok, 0) >= 0 {
			return "", "raw NUL byte in shell command argv"
		}
		quoted[i] = "'" + strings.ReplaceAll(tok, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " "), ""
}

func decodeShellArgvValue(raw any) (string, string) {
	switch v := raw.(type) {
	case []string:
		return posixSingleQuoteArgv(v)
	case []any:
		if len(v) == 0 {
			return "", ""
		}
		tokens := make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return "", "non-string element in shell command argv"
			}
			tokens[i] = s
		}
		return posixSingleQuoteArgv(tokens)
	default:
		return "", "unsupported shell command field type"
	}
}

func decodeShellCommandsList(raw any) (string, string) {
	var items []string
	switch list := raw.(type) {
	case []string:
		items = list
	case []any:
		items = make([]string, len(list))
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				return "", "non-string element in shell commands list"
			}
			items[i] = s
		}
	default:
		return "", "unsupported shell commands field type"
	}
	parts := make([]string, 0, len(items))
	for _, s := range items {
		if strings.IndexByte(s, 0) >= 0 {
			return "", "raw NUL byte in shell commands list"
		}
		if strings.TrimSpace(s) != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n"), ""
}

func extractShellCommand(toolInput map[string]any) (string, string) {
	if len(toolInput) == 0 {
		return "", ""
	}
	for _, k := range []string{"command", "CommandLine", "command_line", "commandLine", "cmd", "script", "shell_command"} {
		raw, exists := toolInput[k]
		if !exists || raw == nil {
			continue
		}
		if v, ok := raw.(string); ok {
			if strings.TrimSpace(v) != "" {
				return v, ""
			}
			continue
		}
		if k == "command" || k == "cmd" {
			cmdStr, invalid := decodeShellArgvValue(raw)
			if invalid != "" || cmdStr != "" {
				return cmdStr, invalid
			}
			continue
		}
		return "", "unsupported shell command field type"
	}
	if rawList, exists := toolInput["commands"]; exists && rawList != nil {
		return decodeShellCommandsList(rawList)
	}
	return "", ""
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
		// Normalize host OS separators via filepath.ToSlash (a no-op on POSIX, and
		// handles backslash paths when Platform="linux" is evaluated on Windows).
		return filepath.ToSlash(rel), true
	}

	// Case-insensitive POSIX (macOS APFS/HFS+): fold segments via strings.EqualFold
	// to close prefix-case bypasses while preserving original relative casing.
	// Normalize host OS separators via filepath.ToSlash (a no-op on POSIX, and
	// handles backslash paths when Platform="darwin" is evaluated on Windows).
	cr = filepath.ToSlash(cr)
	ct = filepath.ToSlash(ct)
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

func expandGuardUserPath(raw, tildeHome string) (string, error) {
	if tildeHome != "" {
		if exp, usedTilde := expandStewardkitTildePath(raw, tildeHome); usedTilde {
			return exp, nil
		}
		return raw, nil
	}
	return config.ExpandUser(raw)
}

func resolveTargetNormalizedPath(resolvedRoot, baseDir, rawTarget, tildeHome, platform string) (resolvedTarget, rel string, inside, unresolvable bool) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || resolvedRoot == "" {
		return "", "", false, false
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", "", true, true
	}
	expanded, err := expandGuardUserPath(trimmed, tildeHome)
	if err != nil || strings.ContainsRune(expanded, 0) {
		return "", "", true, true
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
					return "", "", true, true
				}
				candidate = absCand
			} else if strings.EqualFold(candVol, rootVol) {
				return "", "", true, true
			} else {
				return "", "", false, false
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
			return candidate, relPath, in, false
		}
	} else {
		if !filepath.IsAbs(expanded) {
			candidate = fsutil.JoinPreservingRawSegments(base, fsutil.SplitRawSegmentsOS(expanded))
		} else {
			candidate = expanded
		}
	}

	resolved, resolveErr := fsutil.ResolvePathStrictCycles(candidate)
	if resolveErr != nil {
		lexRel, _ := containmentRelativePath(resolvedRoot, candidate, platform)
		return "", lexRel, true, true
	}
	relPath, in := containmentRelativePath(resolvedRoot, resolved, platform)
	return resolved, relPath, in, false
}

// resolveTargetRelativeToRepo maps rawTarget against baseDir (falling back to
// resolvedRoot) without spawning subprocesses, returning (repoRel, insideRepo,
// unresolvable). Fails closed as insideRepo=true, unresolvable=true whenever a
// target contains NUL bytes, symlink cycles, or cannot be proven outside root.
func resolveTargetRelativeToRepo(resolvedRoot, baseDir, rawTarget, platform string) (rel string, inside bool, unresolvable bool) {
	_, rel, inside, unresolvable = resolveTargetNormalizedPath(resolvedRoot, baseDir, rawTarget, "", platform)
	return rel, inside, unresolvable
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
	if b.isChar && cur >= 0 && cur <= math.MaxUint8 {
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

var stewardkitPathEnvKeys = []string{
	"HOME",
	"USERPROFILE",
	"HERMES_HOME",
	"XDG_CONFIG_HOME",
	"XDG_STATE_HOME",
	"XDG_CACHE_HOME",
	"APPDATA",
	"LOCALAPPDATA",
}

func isStewardkitPathEnvKey(name string) bool {
	switch strings.ToUpper(name) {
	case "HOME", "USERPROFILE", "HERMES_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA":
		return true
	default:
		return false
	}
}

func hasGuardRelevantEnvVars(vals []string) bool {
	for _, kv := range vals {
		if bypass, _ := checkGitHooksPathEnvAssignment(kv); bypass {
			return true
		}
		if name, _, ok := strings.Cut(kv, "="); ok && isStewardkitPathEnvKey(name) {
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
	if bin == "git" || bin == "gh" || bin == "stewardkit" || hasGuardRelevantEnvVars(envVars) {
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

type pathEnvValueSet struct {
	inheritAmbient bool
	values         []string
}

// pathEnvMap maps canonical uppercase stewardkitPathEnvKeys (<= 8 keys) to
// bounded candidate value sets. An absent key represents {inheritAmbient: true}.
type pathEnvMap map[string]pathEnvValueSet

type evalWriteKind uint8

const (
	evalUnwritten evalWriteKind = iota
	evalMayWritten
	evalMustWritten
)

type pathEnvSnapshot struct {
	env      pathEnvMap
	written  map[string]evalWriteKind
	readonly map[string]bool
}

// forEachStewardkitPathEnv invokes fn for every KEY=VAL entry in vals whose
// key is in stewardkitPathEnvKeys, passing the canonical uppercase key and value.
func forEachStewardkitPathEnv(vals []string, fn func(upperKey, val string)) {
	for _, kv := range vals {
		k, v, ok := strings.Cut(kv, "=")
		if ok && isStewardkitPathEnvKey(k) {
			fn(strings.ToUpper(k), v)
		}
	}
}

func getPathEnvOrDefault(m pathEnvMap, key string) pathEnvValueSet {
	if vs, ok := m[key]; ok {
		return vs
	}
	return pathEnvValueSet{inheritAmbient: true}
}

func clonePathEnvMap(src pathEnvMap) pathEnvMap {
	if len(src) == 0 {
		return nil
	}
	dst := make(pathEnvMap, len(src))
	for k, vs := range src {
		dst[k] = pathEnvValueSet{
			inheritAmbient: vs.inheritAmbient,
			values:         slices.Clone(vs.values),
		}
	}
	return dst
}

func cloneEvalWrittenMap(src map[string]evalWriteKind) map[string]evalWriteKind {
	if src == nil {
		return nil
	}
	dst := make(map[string]evalWriteKind, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func unionBoolMaps(a, b map[string]bool) map[string]bool {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	dst := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		if v {
			dst[k] = true
		}
	}
	for k, v := range b {
		if v {
			dst[k] = true
		}
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
}

func appendUniqueBoundedPathVal(vals []string, v string, st *shellParseState) []string {
	if slices.Contains(vals, v) {
		return vals
	}
	vals = append(vals, v)
	if len(vals) > maxPathEnvCandidatesPerKey {
		st.markTruncated("conditional path environment branching limit exceeded")
		return vals[:maxPathEnvCandidatesPerKey]
	}
	return vals
}

func joinPathEnvValueSet(a, b pathEnvValueSet, st *shellParseState) pathEnvValueSet {
	out := pathEnvValueSet{
		inheritAmbient: a.inheritAmbient || b.inheritAmbient,
		values:         slices.Clone(a.values),
	}
	for _, v := range b.values {
		out.values = appendUniqueBoundedPathVal(out.values, v, st)
	}
	return out
}

func joinPathEnvMaps(a, b pathEnvMap, st *shellParseState) pathEnvMap {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	var out pathEnvMap
	for _, k := range stewardkitPathEnvKeys {
		_, okA := a[k]
		_, okB := b[k]
		if !okA && !okB {
			continue
		}
		joined := joinPathEnvValueSet(getPathEnvOrDefault(a, k), getPathEnvOrDefault(b, k), st)
		if joined.inheritAmbient && len(joined.values) == 0 {
			continue
		}
		if out == nil {
			out = make(pathEnvMap, len(stewardkitPathEnvKeys))
		}
		out[k] = joined
	}
	return out
}

func joinEvalWrittenMaps(a, b map[string]evalWriteKind) map[string]evalWriteKind {
	if a == nil && b == nil {
		return nil
	}
	out := make(map[string]evalWriteKind, len(stewardkitPathEnvKeys))
	for _, k := range stewardkitPathEnvKeys {
		wa, wb := a[k], b[k]
		if wa == evalMustWritten && wb == evalMustWritten {
			out[k] = evalMustWritten
		} else if wa != evalUnwritten || wb != evalUnwritten {
			out[k] = evalMayWritten
		}
	}
	return out
}

func joinPathEnvScope(a, b pathEnvSnapshot, st *shellParseState) pathEnvSnapshot {
	return pathEnvSnapshot{
		env:      joinPathEnvMaps(a.env, b.env, st),
		written:  joinEvalWrittenMaps(a.written, b.written),
		readonly: unionBoolMaps(a.readonly, b.readonly),
	}
}

type shellParseState struct {
	out                []parsedShellCmd
	recursions         int
	astNodes           int
	evalNodes          int
	expandedArgs       int
	expandedBytes      int
	nestedPayloadBytes int
	funcDepth          int
	posixTestCmd       bool
	scopedPathEnv      pathEnvMap
	evalWrittenKeys    map[string]evalWriteKind
	readonlyPathEnv    map[string]bool
	testCmdRepoArgs    []testCmdRepoHop
	truncated          bool
	truncateReason     string
}

func (st *shellParseState) savePathEnvScope() pathEnvSnapshot {
	return pathEnvSnapshot{
		env:      clonePathEnvMap(st.scopedPathEnv),
		written:  cloneEvalWrittenMap(st.evalWrittenKeys),
		readonly: cloneBoolMap(st.readonlyPathEnv),
	}
}

func (st *shellParseState) restorePathEnvScope(snap pathEnvSnapshot) {
	st.scopedPathEnv = clonePathEnvMap(snap.env)
	st.evalWrittenKeys = cloneEvalWrittenMap(snap.written)
	st.readonlyPathEnv = cloneBoolMap(snap.readonly)
}

func (st *shellParseState) markReadonlyPathEnv(upperKey string) {
	if st.readonlyPathEnv == nil {
		st.readonlyPathEnv = make(map[string]bool, len(stewardkitPathEnvKeys))
	}
	st.readonlyPathEnv[upperKey] = true
}

func (st *shellParseState) setPathEnvKey(upperKey, val string, joinOnly bool) {
	if st.readonlyPathEnv[upperKey] {
		joinOnly = true
	}
	if st.scopedPathEnv == nil {
		st.scopedPathEnv = make(pathEnvMap, len(stewardkitPathEnvKeys))
	}
	if joinOnly {
		cur := getPathEnvOrDefault(st.scopedPathEnv, upperKey)
		cur.values = appendUniqueBoundedPathVal(cur.values, val, st)
		st.scopedPathEnv[upperKey] = cur
		if st.evalWrittenKeys != nil && st.evalWrittenKeys[upperKey] == evalUnwritten {
			st.evalWrittenKeys[upperKey] = evalMayWritten
		}
		return
	}
	st.scopedPathEnv[upperKey] = pathEnvValueSet{values: []string{val}}
	if st.evalWrittenKeys != nil {
		st.evalWrittenKeys[upperKey] = evalMustWritten
	}
}

func (st *shellParseState) applyPrefixPathEnv(vals []string, respectReadonly bool) {
	forEachStewardkitPathEnv(vals, func(k, v string) {
		if st.scopedPathEnv == nil {
			st.scopedPathEnv = make(pathEnvMap, len(stewardkitPathEnvKeys))
		}
		if respectReadonly && st.readonlyPathEnv[k] {
			cur := getPathEnvOrDefault(st.scopedPathEnv, k)
			cur.values = appendUniqueBoundedPathVal(cur.values, v, st)
			st.scopedPathEnv[k] = cur
			return
		}
		st.scopedPathEnv[k] = pathEnvValueSet{values: []string{v}}
	})
}

func scanDeclShortFlagCluster(bin, cluster string) (skipAll, hasReadonly, nonClobber bool) {
	isExportOrReadonly := bin == "export" || bin == "readonly"
	for _, r := range cluster {
		if r == 'p' || r == 'f' || (!isExportOrReadonly && r == 'F') {
			return true, false, false
		}
		if isExportOrReadonly {
			nonClobber = true
			continue
		}
		switch r {
		case 'r':
			hasReadonly = true
		case 'g', 'x', 't':
			// Safe scalar assignment flags on declare/typeset/local.
		default:
			nonClobber = true
		}
	}
	return false, hasReadonly, nonClobber
}

func parseDeclBuiltinFlags(bin string, args []string) (posStart int, skipAll, hasReadonly, nonClobber bool) {
	hasReadonly = bin == "readonly"
	for i, arg := range args {
		if arg == "--" {
			return i + 1, false, hasReadonly, nonClobber
		}
		if strings.HasPrefix(arg, "--") {
			nonClobber = true
			continue
		}
		if len(arg) < 2 || (arg[0] != '-' && arg[0] != '+') || strings.ContainsRune(arg, '=') {
			return i, false, hasReadonly, nonClobber
		}
		if arg[0] == '+' {
			nonClobber = true
			continue
		}
		skip, ro, nc := scanDeclShortFlagCluster(bin, arg[1:])
		if skip {
			return 0, true, false, false
		}
		hasReadonly = hasReadonly || ro
		nonClobber = nonClobber || nc
	}
	return len(args), false, hasReadonly, nonClobber
}

func (st *shellParseState) applyDeclBuiltinPathEnv(bin string, args []string) {
	if bin == "local" && st.funcDepth == 0 {
		return
	}
	posStart, skipAll, hasReadonly, nonClobber := parseDeclBuiltinFlags(bin, args)
	if skipAll {
		return
	}
	for _, arg := range args[posStart:] {
		k, v, hasEq := strings.Cut(arg, "=")
		if !isStewardkitPathEnvKey(k) {
			continue
		}
		upper := strings.ToUpper(k)
		if hasEq {
			st.setPathEnvKey(upper, v, nonClobber)
		}
		if hasReadonly {
			st.markReadonlyPathEnv(upper)
		}
	}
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
	if len(st.scopedPathEnv) > 0 {
		pc.scopedPathEnv = clonePathEnvMap(st.scopedPathEnv)
	}
	if len(st.testCmdRepoArgs) > 0 {
		pc.testCmdRepoArgs = slices.Clone(st.testCmdRepoArgs)
	}
	st.out = append(st.out, pc)
}

type shellDialect uint8

const (
	shellDialectPOSIX shellDialect = iota
	shellDialectZsh
	shellDialectCmd
	shellDialectPwsh
	shellDialectFish
)

type nestedPayload struct {
	cmd              string
	dialect          shellDialect
	failClosedReason string
}

func dialectFailClosedReason(dialect shellDialect, cmd string) string {
	switch dialect {
	case shellDialectCmd:
		if strings.ContainsAny(cmd, "'^") || strings.Contains(cmd, `\"`) {
			return "cmd.exe quote or escape syntax cannot be safely validated"
		}
	case shellDialectPwsh:
		if strings.ContainsRune(cmd, '`') || strings.Contains(cmd, `\"`) {
			return "PowerShell escape syntax cannot be safely validated"
		}
	case shellDialectFish:
		if strings.Contains(cmd, `\'`) || strings.Contains(cmd, `\\`) {
			return "fish backslash-quote syntax cannot be safely validated"
		}
	}
	return ""
}

func extractNestedCommandPayloads(bin string, args []string, dialect shellDialect, st *shellParseState) []nestedPayload {
	if bin == "eval" {
		evalArgs := args
		if len(evalArgs) > 0 && evalArgs[0] == "--" {
			evalArgs = evalArgs[1:]
		}
		if payload, ok := joinNestedPayload(evalArgs, st); ok {
			return []nestedPayload{{cmd: payload, dialect: dialect}}
		}
		return nil
	}
	if subshellExecBins[bin] {
		return extractSubshellPayloads(bin, args, st)
	}
	return nil
}

func parseNestedPayloads(payloads []nestedPayload, depth int, st *shellParseState) {
	for _, p := range payloads {
		extractShellCommands(p.cmd, depth+1, p.dialect, st)
		if st.truncated {
			return
		}
		reason := p.failClosedReason
		if reason == "" {
			reason = dialectFailClosedReason(p.dialect, p.cmd)
		}
		if reason != "" {
			st.markTruncated(reason)
			return
		}
	}
}

func mergeEvalWrittenIntoScope(
	savedScope pathEnvSnapshot,
	evalEnv pathEnvMap,
	evalWritten map[string]evalWriteKind,
	evalReadonly map[string]bool,
	st *shellParseState,
) pathEnvSnapshot {
	out := pathEnvSnapshot{
		env:      clonePathEnvMap(savedScope.env),
		written:  cloneEvalWrittenMap(savedScope.written),
		readonly: unionBoolMaps(savedScope.readonly, evalReadonly),
	}
	for _, k := range stewardkitPathEnvKeys {
		wk := evalWritten[k]
		if wk == evalUnwritten {
			continue
		}
		evVal := getPathEnvOrDefault(evalEnv, k)
		if out.env == nil {
			out.env = make(pathEnvMap, len(stewardkitPathEnvKeys))
		}
		if wk == evalMustWritten {
			out.env[k] = pathEnvValueSet{inheritAmbient: evVal.inheritAmbient, values: slices.Clone(evVal.values)}
			if out.written != nil {
				out.written[k] = evalMustWritten
			}
			continue
		}
		out.env[k] = joinPathEnvValueSet(getPathEnvOrDefault(out.env, k), evVal, st)
		if out.written != nil && out.written[k] == evalUnwritten {
			out.written[k] = evalMayWritten
		}
	}
	return out
}

func runNestedPayloads(bin string, crossedChildWrapper bool, envVars []string, payloads []nestedPayload, depth int, st *shellParseState) {
	savedScope := st.savePathEnvScope()
	if bin != "eval" || crossedChildWrapper {
		savedFuncDepth := st.funcDepth
		st.funcDepth = 0
		st.applyPrefixPathEnv(envVars, false)
		parseNestedPayloads(payloads, depth, st)
		st.funcDepth = savedFuncDepth
		st.restorePathEnvScope(savedScope)
		return
	}
	st.applyPrefixPathEnv(envVars, true)
	st.evalWrittenKeys = make(map[string]evalWriteKind, len(stewardkitPathEnvKeys))
	parseNestedPayloads(payloads, depth, st)
	merged := mergeEvalWrittenIntoScope(savedScope, st.scopedPathEnv, st.evalWrittenKeys, st.readonlyPathEnv, st)
	st.restorePathEnvScope(merged)
}

func buildParsedShellCmd(bin string, envVars, args []string) parsedShellCmd {
	pc := parsedShellCmd{bin: bin, envVars: envVars, rawArgs: args}
	if bin == "git" {
		parsed := parseGitSubcommand(args)
		pc.gitSub = parsed.subcmd
		pc.gitArgs = parsed.subArgs
		pc.gitWorkDirs = parsed.workDirs
		pc.gitConfigPairs = parsed.configPairs
	}
	return pc
}

func emitCallTokens(vals, prefixEnv []string, depth int, dialect shellDialect, st *shellParseState) {
	if st.truncated {
		return
	}
	bin, args, unwrappedEnv, crossedChildWrapper := unwrapCommandTokens(vals, dialect, st)
	if st.truncated {
		return
	}
	envVars := mergeStringSlices(prefixEnv, unwrappedEnv)
	if bin == "" {
		if len(vals) == 0 {
			forEachStewardkitPathEnv(envVars, func(k, v string) {
				st.setPathEnvKey(k, v, false)
			})
		}
		if hasGuardRelevantEnvVars(envVars) {
			st.appendCmd(parsedShellCmd{envVars: envVars})
		}
		return
	}
	if isDeclBuiltin(bin) && !crossedChildWrapper {
		st.applyDeclBuiltinPathEnv(bin, args)
	}
	if payloads := extractNestedCommandPayloads(bin, args, dialect, st); len(payloads) > 0 {
		runNestedPayloads(bin, crossedChildWrapper, envVars, payloads, depth, st)
	}
	if bin == "stewardkit" {
		unwrapStewardkitTestCmds(args, envVars, depth, dialect, st)
	}
	if st.truncated || !isGuardRelevantCmd(bin, envVars, args) {
		return
	}
	st.appendCmd(buildParsedShellCmd(bin, envVars, args))
}

func walkCallExpr(n *syntax.CallExpr, depth int, dialect shellDialect, st *shellParseState) {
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
	emitCallTokens(vals, assigns, depth, dialect, st)
}

func walkDeclClause(n *syntax.DeclClause, st *shellParseState) {
	variant := ""
	if n.Variant != nil {
		variant = strings.ToLower(n.Variant.Value)
	}
	assigns := extractAssignEnvVars(n.Assigns, st)
	rawArgs := extractDeclClauseArgs(n.Args, st)
	if st.truncated {
		return
	}
	if isDeclBuiltin(variant) {
		st.applyDeclBuiltinPathEnv(variant, rawArgs)
	}
	if isGuardRelevantCmd(variant, assigns, rawArgs) {
		st.appendCmd(parsedShellCmd{
			bin:     variant,
			envVars: assigns,
			rawArgs: rawArgs,
		})
	}
}

func walkShellStmts(stmts []*syntax.Stmt, depth int, dialect shellDialect, st *shellParseState) {
	for _, s := range stmts {
		if st.truncated {
			return
		}
		walkShellNode(s, depth, dialect, st)
	}
}

func walkIsolatedStmts(stmts []*syntax.Stmt, depth int, dialect shellDialect, st *shellParseState) {
	saved := st.savePathEnvScope()
	walkShellStmts(stmts, depth, dialect, st)
	st.restorePathEnvScope(saved)
}

func walkIsolatedNode(node syntax.Node, depth int, dialect shellDialect, st *shellParseState) {
	if node == nil || st.truncated {
		return
	}
	saved := st.savePathEnvScope()
	walkShellNode(node, depth, dialect, st)
	st.restorePathEnvScope(saved)
}

func walkIsolatedStmtInner(n *syntax.Stmt, depth int, dialect shellDialect, st *shellParseState) {
	saved := st.savePathEnvScope()
	if n.Cmd != nil {
		walkShellNode(n.Cmd, depth, dialect, st)
	}
	for _, r := range n.Redirs {
		if st.truncated {
			break
		}
		walkShellNode(r, depth, dialect, st)
	}
	st.restorePathEnvScope(saved)
}

func walkScopedFuncDecl(n *syntax.FuncDecl, depth int, dialect shellDialect, st *shellParseState) {
	saved := st.savePathEnvScope()
	st.funcDepth++
	walkShellNode(n.Body, depth, dialect, st)
	st.funcDepth--
	st.restorePathEnvScope(saved)
}

func walkScopedIfClause(n *syntax.IfClause, depth int, dialect shellDialect, st *shellParseState) {
	if len(n.Cond) == 0 {
		walkShellStmts(n.Then, depth, dialect, st)
		return
	}
	walkShellStmts(n.Cond, depth, dialect, st)
	afterCond := st.savePathEnvScope()
	walkShellStmts(n.Then, depth, dialect, st)
	afterThen := st.savePathEnvScope()
	if n.Else != nil && !st.truncated {
		st.restorePathEnvScope(afterCond)
		walkShellNode(n.Else, depth, dialect, st)
		st.restorePathEnvScope(joinPathEnvScope(afterThen, st.savePathEnvScope(), st))
		return
	}
	st.restorePathEnvScope(joinPathEnvScope(afterThen, afterCond, st))
}

func advanceCaseNextEntry(op syntax.CaseOperator, fallBase, afterItem pathEnvSnapshot, st *shellParseState) (newFallBase, nextEntry pathEnvSnapshot) {
	switch op {
	case syntax.Fallthrough:
		return fallBase, joinPathEnvScope(fallBase, afterItem, st)
	case syntax.Resume, syntax.ResumeKorn:
		merged := joinPathEnvScope(fallBase, afterItem, st)
		return merged, merged
	default:
		return fallBase, fallBase
	}
}

func walkScopedCaseClause(n *syntax.CaseClause, depth int, dialect shellDialect, st *shellParseState) {
	if n.Word != nil {
		walkShellNode(n.Word, depth, dialect, st)
	}
	beforeArms := st.savePathEnvScope()
	acc := beforeArms
	fallBase := beforeArms
	nextEntry := beforeArms
	for _, item := range n.Items {
		if st.truncated {
			break
		}
		st.restorePathEnvScope(nextEntry)
		for _, pat := range item.Patterns {
			if st.truncated {
				break
			}
			walkShellNode(pat, depth, dialect, st)
		}
		walkShellStmts(item.Stmts, depth, dialect, st)
		afterItem := st.savePathEnvScope()
		acc = joinPathEnvScope(acc, afterItem, st)
		fallBase, nextEntry = advanceCaseNextEntry(item.Op, fallBase, afterItem, st)
	}
	st.restorePathEnvScope(acc)
}

func expandForWordIterPathEnv(wi *syntax.WordIter, st *shellParseState) {
	if wi == nil || wi.Name == nil || !isStewardkitPathEnvKey(wi.Name.Value) {
		return
	}
	upper := strings.ToUpper(wi.Name.Value)
	for _, item := range wi.Items {
		if st.truncated || !chargeWordNodes(item, st) {
			return
		}
		vals := appendExpandedStaticWord(nil, item, st, true)
		for _, v := range vals {
			if st.truncated {
				return
			}
			st.setPathEnvKey(upper, v, true)
		}
	}
}

func joinLoopBackEdgePathEnv(st *shellParseState, startOut, startHopLen int, afterEnv pathEnvMap) {
	if len(afterEnv) == 0 || st.truncated {
		return
	}
	for i := startOut; i < len(st.out) && !st.truncated; i++ {
		st.out[i].scopedPathEnv = joinPathEnvMaps(st.out[i].scopedPathEnv, afterEnv, st)
		for j := startHopLen; j < len(st.out[i].testCmdRepoArgs) && !st.truncated; j++ {
			st.out[i].testCmdRepoArgs[j].pathEnv = joinPathEnvMaps(st.out[i].testCmdRepoArgs[j].pathEnv, afterEnv, st)
		}
	}
}

func walkScopedForClause(n *syntax.ForClause, depth int, dialect shellDialect, st *shellParseState) {
	beforeLoop := st.savePathEnvScope()
	if n.Loop != nil {
		walkShellNode(n.Loop, depth, dialect, st)
		if wi, ok := n.Loop.(*syntax.WordIter); ok {
			expandForWordIterPathEnv(wi, st)
		}
	}
	startOut := len(st.out)
	startHopLen := len(st.testCmdRepoArgs)
	walkShellStmts(n.Do, depth, dialect, st)
	afterBody := st.savePathEnvScope()
	joinLoopBackEdgePathEnv(st, startOut, startHopLen, afterBody.env)
	st.restorePathEnvScope(joinPathEnvScope(beforeLoop, afterBody, st))
}

func walkScopedWhileClause(n *syntax.WhileClause, depth int, dialect shellDialect, st *shellParseState) {
	startOut := len(st.out)
	startHopLen := len(st.testCmdRepoArgs)
	walkShellStmts(n.Cond, depth, dialect, st)
	afterCond := st.savePathEnvScope()
	walkShellStmts(n.Do, depth, dialect, st)
	afterBody := st.savePathEnvScope()
	joinLoopBackEdgePathEnv(st, startOut, startHopLen, afterBody.env)
	st.restorePathEnvScope(joinPathEnvScope(afterCond, afterBody, st))
}

func walkScopedLogicalChain(n *syntax.BinaryCmd, op syntax.BinCmdOperator, depth int, dialect shellDialect, st *shellParseState) {
	var operands []*syntax.Stmt
	cur := n
	for {
		operands = append(operands, cur.Y)
		if cur.X != nil && !cur.X.Background && len(cur.X.Redirs) == 0 {
			if prev, ok := cur.X.Cmd.(*syntax.BinaryCmd); ok && prev.Op == op {
				st.astNodes++
				if st.astNodes > maxASTWalkNodes {
					st.markTruncated("shell AST node limit exceeded")
					return
				}
				cur = prev
				continue
			}
		}
		operands = append(operands, cur.X)
		break
	}
	slices.Reverse(operands)
	walkShellNode(operands[0], depth, dialect, st)
	acc := st.savePathEnvScope()
	for _, operand := range operands[1:] {
		if st.truncated {
			break
		}
		walkShellNode(operand, depth, dialect, st)
		acc = joinPathEnvScope(acc, st.savePathEnvScope(), st)
	}
	st.restorePathEnvScope(acc)
}

func walkScopedBinaryCmd(n *syntax.BinaryCmd, depth int, dialect shellDialect, st *shellParseState) {
	switch n.Op {
	case syntax.Pipe, syntax.PipeAll:
		walkIsolatedNode(n.X, depth, dialect, st)
		walkIsolatedNode(n.Y, depth, dialect, st)
	default:
		walkScopedLogicalChain(n, n.Op, depth, dialect, st)
	}
}

func isolatedChildStmts(node syntax.Node) ([]*syntax.Stmt, bool) {
	switch n := node.(type) {
	case *syntax.Subshell:
		return n.Stmts, true
	case *syntax.CmdSubst:
		return n.Stmts, true
	case *syntax.ProcSubst:
		return n.Stmts, true
	default:
		return nil, false
	}
}

func walkScopedControlNode(node syntax.Node, depth int, dialect shellDialect, st *shellParseState) bool {
	if stmts, ok := isolatedChildStmts(node); ok {
		walkIsolatedStmts(stmts, depth, dialect, st)
		return true
	}
	switch n := node.(type) {
	case *syntax.Stmt:
		if !n.Background {
			return false
		}
		walkIsolatedStmtInner(n, depth, dialect, st)
	case *syntax.FuncDecl:
		walkScopedFuncDecl(n, depth, dialect, st)
	case *syntax.CoprocClause:
		walkIsolatedNode(n.Stmt, depth, dialect, st)
	case *syntax.IfClause:
		walkScopedIfClause(n, depth, dialect, st)
	case *syntax.CaseClause:
		walkScopedCaseClause(n, depth, dialect, st)
	case *syntax.ForClause:
		walkScopedForClause(n, depth, dialect, st)
	case *syntax.WhileClause:
		walkScopedWhileClause(n, depth, dialect, st)
	case *syntax.BinaryCmd:
		walkScopedBinaryCmd(n, depth, dialect, st)
	default:
		return false
	}
	return true
}

func walkShellNode(root syntax.Node, depth int, dialect shellDialect, st *shellParseState) {
	if root == nil || st.truncated {
		return
	}
	syntax.Walk(root, func(node syntax.Node) bool {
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
			walkCallExpr(n, depth, dialect, st)
		case *syntax.DeclClause:
			walkDeclClause(n, st)
		default:
			if walkScopedControlNode(node, depth, dialect, st) {
				return false
			}
		}
		return !st.truncated
	})
}

func walkShellAST(file *syntax.File, depth int, dialect shellDialect, st *shellParseState) {
	walkShellNode(file, depth, dialect, st)
}

func parseShellCommandBody(cmd string, depth int, dialect shellDialect, st *shellParseState) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		st.markTruncated("unsupported or invalid POSIX/Bash shell syntax")
		return
	}
	if file != nil {
		walkShellAST(file, depth, dialect, st)
	}
}

func extractShellCommands(cmd string, depth int, dialect shellDialect, st *shellParseState) {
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
			parseShellCommandBody(cmd[:nul], depth, dialect, st)
		}
		st.markTruncated("raw NUL byte in shell command")
		return
	}
	parseShellCommandBody(cmd, depth, dialect, st)
}

func parseGuardShellCommandsWithPlatform(cmdStr, platform string) (cmds []parsedShellCmd, truncated bool, truncateReason string) {
	st := shellParseState{posixTestCmd: !isWinPlatform(platform)}
	extractShellCommands(cmdStr, 0, shellDialectPOSIX, &st)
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
		if s[i] == '\\' {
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
// trailing lone backslashes, or `\` inside single quotes (GNU vs FreeBSD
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

func consumeEnvLongFlag(tokens []string, idx int, long string) (nextIdx int, payload string, hasSplit bool) {
	nextIdx = idx + 1
	name, eqVal, hasEq := strings.Cut(long, "=")
	if name == "" {
		return nextIdx, "", false
	}
	if strings.HasPrefix("split-string", name) {
		if hasEq {
			return nextIdx, eqVal, true
		}
		if nextIdx < len(tokens) {
			return nextIdx + 1, tokens[nextIdx], true
		}
		return nextIdx, "", false
	}
	if strings.HasPrefix("unset", name) || strings.HasPrefix("chdir", name) || strings.HasPrefix("argv0", name) {
		if !hasEq && nextIdx < len(tokens) {
			return nextIdx + 1, "", false
		}
	}
	return nextIdx, "", false
}

// consumeEnvWrapperFlag advances past a single `env` flag (and its argument, if
// any) and returns any `-S`/`--split-string` payload extracted from it.
func consumeEnvWrapperFlag(tokens []string, idx int) (nextIdx int, payload string, hasSplit bool) {
	flag := tokens[idx]
	if long, ok := strings.CutPrefix(flag, "--"); ok {
		return consumeEnvLongFlag(tokens, idx, long)
	}
	if len(flag) <= 1 {
		return idx + 1, "", false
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
// `noglob`, `nocorrect`, `nohup`, `nice`, `timeout`, Zsh `-`, and Fish
// combinators `and`/`or`/`not`), returning the unwrapped binary, its args, and
// all stripped env assignments.
func unwrapCommandTokens(tokens []string, dialect shellDialect, st *shellParseState) (bin string, args []string, envVars []string, crossedChildWrapper bool) {
	for len(tokens) > 0 && !st.truncated {
		tok := tokens[0]
		if isEnvAssignmentToken(tok) {
			envVars = append(envVars, tok)
			tokens = tokens[1:]
			continue
		}
		base := commandBaseName(tok)
		isFishComb := dialect == shellDialectFish && fishCombinatorBins[base]
		isWrapper := shellWrapperBins[base] || isFishComb
		if !isWrapper || (base == "-" && len(tokens) < 2) {
			return base, tokens[1:], envVars, crossedChildWrapper
		}
		if !currentShellWrapperBins[base] && !isFishComb {
			crossedChildWrapper = true
		}
		rest, wrappedEnv := consumeWrapperFlags(base, tokens[1:], st)
		envVars = append(envVars, wrappedEnv...)
		tokens = rest
	}
	return "", nil, envVars, crossedChildWrapper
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
		arg := args[i]
		if len(arg) < 2 || arg[0] != '/' {
			continue
		}
		if arg[1] != 'c' && arg[1] != 'C' && arg[1] != 'k' && arg[1] != 'K' {
			continue
		}
		if len(arg) == 2 {
			return joinNestedPayload(args[i+1:], st)
		}
		rest := append([]string{arg[2:]}, args[i+1:]...)
		return joinNestedPayload(rest, st)
	}
	return "", false
}

func isPwshCommandFlag(name string) bool {
	return name == "cmd" || name == "cwa" || (len(name) > 0 && strings.HasPrefix("commandwithargs", name))
}

var pwshValueFlagPrefixes = []struct {
	full   string
	minLen int
}{
	{"executionpolicy", 2},
	{"workingdirectory", 2},
	{"windowstyle", 1},
	{"inputformat", 2},
	{"outputformat", 2},
	{"configurationname", 3},
	{"settingsfile", 2},
	{"custompipename", 2},
}

func isPwshValueFlag(name string) bool {
	switch name {
	case "ep", "wd", "if", "of":
		return true
	}
	for _, spec := range pwshValueFlagPrefixes {
		if len(name) >= spec.minLen && strings.HasPrefix(spec.full, name) {
			return true
		}
	}
	return false
}

func extractPwshSubshellPayload(args []string, st *shellParseState) (string, bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", false
		}
		if len(arg) < 2 || (arg[0] != '-' && arg[0] != '/') {
			continue
		}
		name, colonVal, hasColon := strings.Cut(strings.ToLower(arg[1:]), ":")
		if isPwshCommandFlag(name) {
			if hasColon {
				rest := append([]string{colonVal}, args[i+1:]...)
				return joinNestedPayload(rest, st)
			}
			return joinNestedPayload(args[i+1:], st)
		}
		if len(name) > 0 && strings.HasPrefix("file", name) {
			return "", false
		}
		if isPwshValueFlag(name) && !hasColon {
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

func extractFishPayloads(args []string) []nestedPayload {
	var payloads []nestedPayload
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--command" || arg == "--init-command" {
			if i+1 < len(args) {
				payloads = append(payloads, nestedPayload{cmd: args[i+1], dialect: shellDialectFish})
				i += 2
				continue
			}
			break
		}
		if payload, ok := strings.CutPrefix(arg, "--command="); ok {
			payloads = append(payloads, nestedPayload{cmd: payload, dialect: shellDialectFish})
			i++
			continue
		}
		if payload, ok := strings.CutPrefix(arg, "--init-command="); ok {
			payloads = append(payloads, nestedPayload{cmd: payload, dialect: shellDialectFish})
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
				payloads = append(payloads, nestedPayload{cmd: payload, dialect: shellDialectFish})
			}
			i = nextIdx
			continue
		}
		i++
	}
	return payloads
}

func isZshQuoteAlterOption(opt string) bool {
	const maxOptLen = len("cshjunkiequotes")
	var b strings.Builder
	for i := 0; i < len(opt); i++ {
		c := opt[i]
		if c == '_' || c == '-' {
			continue
		}
		if b.Len() >= maxOptLen {
			return false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	norm := b.String()
	return norm == "rcquotes" || norm == "cshjunkiequotes"
}

func checkZshShortQuoteOpt(arg string, args []string, i int) bool {
	for j := 1; j < len(arg); j++ {
		if arg[j] == 'O' {
			return false
		}
		if arg[j] == 'o' {
			if j+1 < len(arg) {
				return isZshQuoteAlterOption(arg[j+1:])
			}
			if i+1 < len(args) {
				return isZshQuoteAlterOption(args[i+1])
			}
			return false
		}
	}
	return false
}

func stepPOSIXShellFlag(arg string, args []string, i int, isZsh bool) (advance int, hitC bool, quoteAlter bool, handled bool) {
	if arg == "--rcfile" || arg == "--init-file" {
		return 2, false, false, true
	}
	if strings.HasPrefix(arg, "--") {
		return 1, false, isZsh && isZshQuoteAlterOption(arg[2:]), true
	}
	if strings.HasPrefix(arg, "-") && len(arg) > 1 {
		qa := isZsh && checkZshShortQuoteOpt(arg, args, i)
		c, consumesNext := scanShortFlagCluster(arg, "oO", "c")
		if consumesNext {
			return 2, c, qa, true
		}
		return 1, c, qa, true
	}
	if strings.HasPrefix(arg, "+") && len(arg) > 1 {
		if _, consumesNext := scanShortFlagCluster("-"+arg[1:], "oO", ""); consumesNext {
			return 2, false, false, true
		}
		return 1, false, false, true
	}
	return 0, false, false, false
}

func extractPOSIXSubshellPayload(bin string, args []string) (nestedPayload, bool) {
	hasC := false
	failClosed := ""
	isZsh := bin == "zsh"
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" || arg == "-" {
			i++
			break
		}
		if strings.ContainsAny(arg, " \t\n\r") {
			break
		}
		adv, c, qa, handled := stepPOSIXShellFlag(arg, args, i, isZsh)
		if !handled {
			break
		}
		if c {
			hasC = true
		}
		if qa {
			failClosed = "zsh quote-altering option cannot be safely validated"
		}
		i += adv
	}
	if !hasC || i >= len(args) {
		return nestedPayload{}, false
	}
	dialect := shellDialectPOSIX
	if isZsh {
		dialect = shellDialectZsh
	}
	return nestedPayload{cmd: args[i], dialect: dialect, failClosedReason: failClosed}, true
}

func extractSubshellPayloads(bin string, args []string, st *shellParseState) []nestedPayload {
	switch bin {
	case "cmd":
		if payload, ok := extractCmdSubshellPayload(args, st); ok {
			return []nestedPayload{{cmd: payload, dialect: shellDialectCmd}}
		}
		return nil
	case "pwsh", "powershell":
		if payload, ok := extractPwshSubshellPayload(args, st); ok {
			return []nestedPayload{{cmd: payload, dialect: shellDialectPwsh}}
		}
		return nil
	case "fish":
		return extractFishPayloads(args)
	default:
		if payload, ok := extractPOSIXSubshellPayload(bin, args); ok {
			return []nestedPayload{payload}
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

type gitLongOptSpec struct {
	full    string
	minLen  int
	allowEq bool
}

var (
	gitPushForceLongOpts = []gitLongOptSpec{
		{"force", 3, false},
		{"force-with-lease", 7, true},
		{"force-if-includes", 7, false},
		{"mirror", 1, false},
	}
	gitPushValueLongOpts = []gitLongOptSpec{
		{"push-option", 2, false},
		{"repo", 3, false},
		{"receive-pack", 4, false},
		{"exec", 1, false},
	}
	gitConfigSectionLongOpts = []gitLongOptSpec{
		{"remove-section", 3, false},
		{"rename-section", 3, false},
	}
	gitConfigMutatingLongOpts = []gitLongOptSpec{
		{"add", 2, false},
		{"replace-all", 3, false},
		{"unset", 5, false},
		{"unset-all", 6, false},
		{"edit", 2, false},
	}
	gitConfigValueLongOpts = []gitLongOptSpec{
		{"file", 3, false},
		{"blob", 2, false},
		{"type", 1, false},
		{"default", 1, false},
		{"comment", 1, false},
		{"value", 1, false},
		{"url", 2, false},
	}
	gitConfigReadOnlyLongOpts = []gitLongOptSpec{
		{"get", 3, false},
		{"get-all", 5, false},
		{"get-regexp", 5, false},
		{"get-urlmatch", 5, false},
		{"get-color", 9, false},
		{"get-colorbool", 10, false},
		{"list", 2, false},
		{"help", 1, false},
	}
	gitAddValueLongOpts = []gitLongOptSpec{
		{"chmod", 1, false},
		{"pathspec-from-file", 11, false},
	}
	gitBranchMutatingLongOpts = []gitLongOptSpec{
		{"delete", 1, false},
		{"move", 2, false},
		{"copy", 3, false},
		{"force", 4, false},
		{"set-upstream-to", 2, true},
		{"unset-upstream", 1, false},
		{"edit-description", 1, false},
	}
	gitBranchReadOnlyBoolLongOpts = []gitLongOptSpec{
		{"list", 1, false},
		{"all", 2, false},
		{"remotes", 3, false},
		{"show-current", 2, false},
		{"verbose", 1, false},
	}
	gitBranchReadOnlyOptArgLongOpts = []gitLongOptSpec{
		{"merged", 2, true},
		{"no-merged", 4, true},
	}
	gitBranchReadOnlyReqArgLongOpts = []gitLongOptSpec{
		{"contains", 3, true},
		{"no-contains", 6, true},
		{"points-at", 1, true},
		{"sort", 2, true},
		{"format", 4, true},
	}
	gitTagMutatingLongOpts = []gitLongOptSpec{
		{"annotate", 1, false},
		{"sign", 2, false},
		{"no-sign", 4, false},
		{"local-user", 2, true},
		{"delete", 1, false},
		{"force", 4, false},
		{"message", 3, true},
		{"file", 2, true},
		{"edit", 1, false},
		{"create-reflog", 2, false},
	}
	gitTagReadOnlyNoConsumeLongOpts = []gitLongOptSpec{
		{"list", 2, false},
		{"verify", 1, false},
		{"merged", 3, true},
		{"no-merged", 4, true},
	}
	gitTagReadOnlyValueLongOpts = []gitLongOptSpec{
		{"format", 4, true},
		{"sort", 2, true},
		{"points-at", 1, true},
		{"contains", 3, true},
		{"no-contains", 6, true},
	}
)

func matchesGitLongOpt(arg, fullName string, minLen int, allowEq bool) bool {
	long, ok := strings.CutPrefix(arg, "--")
	if !ok {
		return false
	}
	name, _, hasEq := strings.Cut(long, "=")
	if hasEq && !allowEq {
		return false
	}
	return len(name) >= minLen && strings.HasPrefix(fullName, name)
}

func matchesAnyGitLongOpt(arg string, specs []gitLongOptSpec) bool {
	for _, s := range specs {
		if matchesGitLongOpt(arg, s.full, s.minLen, s.allowEq) {
			return true
		}
	}
	return false
}

func isGitAddSubcommand(subcmd string) bool {
	return subcmd == "add" || subcmd == "stage"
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
			if arg == "-o" || matchesAnyGitLongOpt(arg, gitPushValueLongOpts) {
				i++
				continue
			}
			if matchesAnyGitLongOpt(arg, gitPushForceLongOpts) {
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
		return flag == "-o" || matchesAnyGitLongOpt(flag, gitPushValueLongOpts)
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

func stepGitConfigFlag(arg string) (mutating, section, readOnly, consumesNext bool) {
	if matchesAnyGitLongOpt(arg, gitConfigSectionLongOpts) {
		return true, true, false, false
	}
	if arg == "-e" || matchesAnyGitLongOpt(arg, gitConfigMutatingLongOpts) {
		return true, false, false, false
	}
	if arg == "-l" || arg == "-h" || matchesAnyGitLongOpt(arg, gitConfigReadOnlyLongOpts) {
		return false, false, true, false
	}
	if arg == "-f" || arg == "-t" || matchesAnyGitLongOpt(arg, gitConfigValueLongOpts) {
		return false, false, false, true
	}
	if !strings.HasPrefix(arg, "--") && len(arg) > 1 {
		hitEdit, takesArg := scanShortFlagCluster(arg, "ft", "e")
		hitRO, _ := scanShortFlagCluster(arg, "ft", "lh")
		return hitEdit, false, hitRO, takesArg
	}
	return false, false, false, false
}

func classifyGitConfigSubcmd(positionals []string) (mutating, readOnly, section bool) {
	if len(positionals) == 0 {
		return false, false, false
	}
	switch strings.ToLower(positionals[0]) {
	case "rename-section", "remove-section":
		return true, false, true
	case "set", "unset", "edit":
		return true, false, false
	case "get", "list":
		return false, true, false
	default:
		return false, false, false
	}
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
			mut, sec, ro, takesArg := stepGitConfigFlag(arg)
			explicitMutating = explicitMutating || mut
			isSectionMutation = isSectionMutation || sec
			hasReadOnlyFlag = hasReadOnlyFlag || ro
			if takesArg {
				i++
			}
			continue
		}
		positionals = append(positionals, arg)
	}

	keyPositionals := positionals
	modernMutating, modernReadOnly, modernSection := classifyGitConfigSubcmd(positionals)
	if modernMutating || modernReadOnly || modernSection {
		keyPositionals = positionals[1:]
		isSectionMutation = isSectionMutation || modernSection
	}
	if explicitMutating || (!hasReadOnlyFlag && modernMutating) {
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
		if matchesGitLongOpt(arg, "no-verify", 4, false) {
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

func isAnchoredWorkDir(expanded string, win bool) bool {
	if win {
		return fsutil.IsAnchoredPath(expanded)
	}
	return filepath.IsAbs(expanded)
}

func splitWorkDirSegments(expanded string, win bool) []string {
	if win {
		return fsutil.SplitRawSegments(expanded)
	}
	return fsutil.SplitRawSegmentsOS(expanded)
}

func chargeResolvedPathBytes(used *int, delta int) bool {
	if delta <= 0 {
		return true
	}
	if delta > maxGuardResolvedPathBytes-*used {
		return false
	}
	*used += delta
	return true
}

func hasNonEmptyWorkDir(workDirs []string) bool {
	for _, rawDir := range workDirs {
		if strings.TrimSpace(rawDir) != "" {
			return true
		}
	}
	return false
}

func expandWorkDir(dir, tildeHome string) string {
	expanded, err := expandGuardUserPath(dir, tildeHome)
	if err != nil {
		return dir
	}
	return expanded
}

func workDirExpandedBytes(dir, tildeHome string) int {
	if (dir == "~" || strings.HasPrefix(dir, "~/") || strings.HasPrefix(dir, `~\`)) && tildeHome != "" {
		return len(tildeHome) + len(dir)
	}
	return len(dir)
}

func finalizeGitAddBaseDir(base string, win bool, budget *guardPathBudget) (string, bool) {
	if base == "" {
		return "", false
	}
	if budget != nil {
		if cached, ok := budget.workDirCache[base]; ok {
			return cached, false
		}
		if budget.resolvedCount >= maxGuardResolvedPaths {
			return "", true
		}
		budget.resolvedCount++
	}
	res := base
	if !win || runtime.GOOS == "windows" {
		if r, err := fsutil.ResolvePathStrictCycles(base); err == nil {
			res = r
		}
	}
	if budget != nil {
		budget.workDirCache[base] = res
	}
	return res, false
}

func resolveGitAddBaseDir(resolvedRoot, effectiveCwd string, workDirs []string, tildeHome, platform string, budget *guardPathBudget) (string, bool) {
	base := effectiveCwd
	if base == "" {
		base = resolvedRoot
	}
	if !hasNonEmptyWorkDir(workDirs) {
		return base, false
	}
	localBytes := 0
	usedBytes := &localBytes
	if budget != nil {
		usedBytes = &budget.resolvedBytes
	}
	if !chargeResolvedPathBytes(usedBytes, len(base)) {
		return "", true
	}
	win := isWinPlatform(platform)
	var relSegs []string
	for _, rawDir := range workDirs {
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			continue
		}
		if !chargeResolvedPathBytes(usedBytes, workDirExpandedBytes(dir, tildeHome)+1) {
			return "", true
		}
		expanded := expandWorkDir(dir, tildeHome)
		if isAnchoredWorkDir(expanded, win) {
			base = expanded
			relSegs = relSegs[:0]
			continue
		}
		relSegs = append(relSegs, splitWorkDirSegments(expanded, win)...)
	}
	if len(relSegs) > 0 {
		base = fsutil.JoinPreservingRawSegments(base, relSegs)
	}
	return finalizeGitAddBaseDir(base, win, budget)
}

func extractGitAddPaths(subcmd string, subArgs []string) []string {
	if !isGitAddSubcommand(subcmd) {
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
			if matchesAnyGitLongOpt(arg, gitAddValueLongOpts) {
				i++
			}
			continue
		}
		paths = append(paths, arg)
	}
	return paths
}

func hasLeadingASCIIDigit(s string) bool {
	return len(s) > 0 && s[0] >= '0' && s[0] <= '9'
}

func evalGitListOrMutateArgs(
	subArgs []string,
	stepFlag func(arg string) (mutating, readOnly, consumesNext bool),
	allowDashN bool,
) bool {
	hasReadOnlyFlag := false
	positionalCount := 0
	for i := 0; i < len(subArgs); i++ {
		arg := subArgs[i]
		if arg == "--" {
			positionalCount += len(subArgs) - i - 1
			break
		}
		if allowDashN && arg == "-n" {
			hasReadOnlyFlag = true
			if i+1 < len(subArgs) && hasLeadingASCIIDigit(subArgs[i+1]) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			mut, ro, takesArg := stepFlag(arg)
			if mut {
				return true
			}
			if ro {
				hasReadOnlyFlag = true
			}
			if takesArg {
				i++
			}
			continue
		}
		positionalCount++
	}
	return positionalCount > 0 && !hasReadOnlyFlag
}

func stepGitBranchFlag(arg string) (mutating, readOnly, consumesNext bool) {
	if matchesAnyGitLongOpt(arg, gitBranchMutatingLongOpts) {
		return true, false, false
	}
	if !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsAny(arg[1:], "dDmMcCuf") {
		return true, false, false
	}
	switch arg {
	case "-l", "-a", "-r", "-v", "-vv":
		return false, true, false
	}
	if matchesAnyGitLongOpt(arg, gitBranchReadOnlyBoolLongOpts) ||
		matchesAnyGitLongOpt(arg, gitBranchReadOnlyOptArgLongOpts) {
		return false, true, false
	}
	if matchesAnyGitLongOpt(arg, gitBranchReadOnlyReqArgLongOpts) {
		return false, true, !strings.Contains(arg, "=")
	}
	return false, false, false
}

func isMutatingGitBranch(subArgs []string) bool {
	return evalGitListOrMutateArgs(subArgs, stepGitBranchFlag, false)
}

func stepGitTagFlag(arg string) (mutating, readOnly, consumesNext bool) {
	if matchesAnyGitLongOpt(arg, gitTagMutatingLongOpts) {
		return true, false, false
	}
	if !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsAny(arg[1:], "asudfmFe") {
		return true, false, false
	}
	if matchesAnyGitLongOpt(arg, gitTagReadOnlyNoConsumeLongOpts) ||
		(!strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsAny(arg[1:], "lv")) {
		return false, true, false
	}
	if matchesAnyGitLongOpt(arg, gitTagReadOnlyValueLongOpts) {
		return false, true, !strings.Contains(arg, "=")
	}
	return false, false, false
}

func isMutatingGitTag(subArgs []string) bool {
	if len(subArgs) == 0 {
		return false
	}
	return evalGitListOrMutateArgs(subArgs, stepGitTagFlag, true)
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
		if matchesGitLongOpt(arg, "ref", 1, false) {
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

func isMutatingGitRemote(subArgs []string) bool {
	for _, arg := range subArgs {
		if arg == "--" {
			return false
		}
		if arg == "-h" || arg == "--help" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		action := strings.ToLower(arg)
		return action != "show" && action != "get-url"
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
	case "remote":
		return isMutatingGitRemote(subArgs)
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

var stewardkitValueFlags = map[string]bool{
	"-C":                               true,
	"-m":                               true,
	"--action":                         true,
	"--agent-id":                       true,
	"--antigravity-file":               true,
	"--bar":                            true,
	"--base":                           true,
	"--base-branch":                    true,
	"--body":                           true,
	"--body-file":                      true,
	"--branch":                         true,
	"--branch-status":                  true,
	"--cache-dir":                      true,
	"--category":                       true,
	"--clock-format":                   true,
	"--copilot-apply-to":               true,
	"--default-branch":                 true,
	"--delivery-mode":                  true,
	"--disk-check-path":                true,
	"--docs-findings":                  true,
	"--docs-how-it-works":              true,
	"--docs-intent":                    true,
	"--docs-nits-dir":                  true,
	"--docs-tests":                     true,
	"--domain":                         true,
	"--event":                          true,
	"--exclude-path":                   true,
	"--exempt-review-files":            true,
	"--file":                           true,
	"--findings":                       true,
	"--findings-storage":               true,
	"--format":                         true,
	"--from":                           true,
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
	"--kit-root":                       true,
	"--label":                          true,
	"--limit":                          true,
	"--loaded-skill":                   true,
	"--location":                       true,
	"--max-bytes":                      true,
	"--max-followups":                  true,
	"--max-tokens":                     true,
	"--merge-commit":                   true,
	"--merge-strategy":                 true,
	"--message":                        true,
	"--min-free-disk-gb":               true,
	"--min-free-gb":                    true,
	"--min-match-score":                true,
	"--mode":                           true,
	"--nits-dir":                       true,
	"--note":                           true,
	"--orchestration-mode":             true,
	"--out":                            true,
	"--pass":                           true,
	"--paths":                          true,
	"--performance-audit-mode":         true,
	"--pin-version":                    true,
	"--prev-sha":                       true,
	"--profile":                        true,
	"--protected-files":                true,
	"--push-policy":                    true,
	"--reason":                         true,
	"--recommended-specialist-catalog": true,
	"--repo":                           true,
	"--scope":                          true,
	"--scratch":                        true,
	"--security-audit-mode":            true,
	"--settings":                       true,
	"--severity-tally":                 true,
	"--skills-mode":                    true,
	"--specialists-storage":            true,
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
	"--timeout":                        true,
	"--timezone":                       true,
	"--title":                          true,
	"--to":                             true,
	"--triage":                         true,
	"--ttl":                            true,
}

var stewardkitMultiValueFlags = map[string]map[string]bool{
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

var stewardkitDryRunSubcommands = map[string]bool{
	"init":                 true,
	"sync":                 true,
	"uninstall-repo":       true,
	"install-global":       true,
	"scaffold-ci":          true,
	"cleanup":              true,
	"check-tests":          true,
	"branch start":         true,
	"checkpoint":           true,
	"deliver":              true,
	"findings record":      true,
	"findings drop":        true,
	"findings complete":    true,
	"findings archive":     true,
	"nits add":             true,
	"nits resolve":         true,
	"nits archive":         true,
	"nits sync-github":     true,
	"skills promote":       true,
	"skills sync-metadata": true,
	"user-config backfill": true,
}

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

type parsedStewardkitCmd struct {
	positionals  []string
	help         bool
	dryRun       bool
	check        bool
	write        bool
	withSyncNits bool
	detect       bool
	user         bool
	noWrite      bool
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
	testCmds     []string
}

func parseStewardkitBoolFlagVal(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1", "t", "yes":
		return true
	default:
		return false
	}
}

func applyStewardkitFlagPair(res *parsedStewardkitCmd, key, val string) {
	switch key {
	case "--tests-doc":
		res.testsDoc = val
	case "--repo", "-C":
		res.repoFlag = val
	case "--out":
		res.outFlag = val
	case "--nits-dir":
		res.nitsDir = val
	case "--settings":
		res.settingsFlag = val
	case "--to":
		res.toFlag = val
	case "--home":
		res.homeFlag = val
	case "--cache-dir":
		res.cacheDirFlag = val
	case "--harness":
		res.harnessFlag = val
	case "--test-cmd":
		res.testCmds = append(res.testCmds, val)
	}
}

func applyStewardkitBoolFlag(res *parsedStewardkitCmd, name string, val bool) bool {
	switch name {
	case "--dry-run":
		res.dryRun = val
	case "--check":
		res.check = val
	case "--write":
		res.write = val
	case "--with-sync-nits":
		res.withSyncNits = val
	case "--detect":
		res.detect = val
	case "--user":
		res.user = val
	case "--no-write":
		res.noWrite = val
	case "--uninstall":
		res.uninstall = val
	default:
		return false
	}
	return true
}

func applyStewardkitInlineFlag(res *parsedStewardkitCmd, tok string) bool {
	if !strings.HasPrefix(tok, "-") {
		return false
	}
	rawName, val, hasEq := strings.Cut(tok, "=")
	if !hasEq || rawName == "" {
		return false
	}
	name := strings.ToLower(rawName)
	if applyStewardkitBoolFlag(res, name, parseStewardkitBoolFlagVal(val)) {
		return true
	}
	if rawName == "-C" {
		applyStewardkitFlagPair(res, "-C", val)
		return true
	}
	applyStewardkitFlagPair(res, name, val)
	return true
}

func applyStewardkitStandaloneBool(res *parsedStewardkitCmd, lower string) bool {
	if lower == "--help" || lower == "-h" {
		res.help = true
		return true
	}
	return applyStewardkitBoolFlag(res, lower, true)
}

func parseStewardkitCommand(args []string) parsedStewardkitCmd {
	var res parsedStewardkitCmd
	subcmd := ""
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			res.positionals = append(res.positionals, args[i+1:]...)
			break
		}
		lower := strings.ToLower(tok)
		if applyStewardkitStandaloneBool(&res, lower) || applyStewardkitInlineFlag(&res, tok) {
			continue
		}
		if multi := stewardkitMultiValueFlags[subcmd]; multi[lower] {
			for i+1 < len(args) && (!strings.HasPrefix(args[i+1], "-") || args[i+1] == "-") {
				i++
			}
			continue
		}
		if stewardkitValueFlags[tok] || (strings.HasPrefix(tok, "--") && stewardkitValueFlags[lower]) {
			if i+1 < len(args) {
				key := lower
				if !strings.HasPrefix(tok, "--") {
					key = tok
				}
				applyStewardkitFlagPair(&res, key, args[i+1])
				i++ // skip flag value so e.g. `--pin-version --dry-run` cannot spoof flags
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if subcmd == "" {
			subcmd = lower
		}
		res.positionals = append(res.positionals, tok)
	}
	return res
}

type stewardkitClassification struct {
	mutatingGit        bool
	repoWriting        bool
	writeTargets       []string
	conditionalTargets []string
	repoArg            string
	tildeHomes         []string
	useCwdForCond      bool
}

type stewardkitEvalCtx struct {
	cfg      *config.Config
	envHomes []string
	effHomes []string
	effEnv   map[string][]string
}

func appendUniqueNonEmpty(dst []string, val string) []string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || slices.Contains(dst, trimmed) {
		return dst
	}
	return append(dst, trimmed)
}

func hasTildePrefix(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`)
}

func sliceHasTildePrefix(vals []string) bool {
	for _, v := range vals {
		if hasTildePrefix(v) {
			return true
		}
	}
	return false
}

func lastEnvValueInSlice(envVars []string, key string) (string, bool) {
	for i := len(envVars) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(envVars[i], "=")
		if ok && strings.EqualFold(k, key) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func resolveEnvKeyCandidates(key string, scEnv []string, opts GuardOptions, ambient pathEnvMap) (values []string, hasEmptyBranch bool) {
	if v, ok := lastEnvValueInSlice(scEnv, key); ok {
		if v == "" {
			return nil, true
		}
		return []string{v}, false
	}
	vs := getPathEnvOrDefault(ambient, key)
	if vs.inheritAmbient {
		if base := strings.TrimSpace(lookupEnv(opts.Env, key)); base == "" {
			hasEmptyBranch = true
		} else {
			values = appendUniqueNonEmpty(values, base)
		}
	}
	for _, raw := range vs.values {
		if trimmed := strings.TrimSpace(raw); trimmed == "" {
			hasEmptyBranch = true
		} else {
			values = appendUniqueNonEmpty(values, trimmed)
		}
	}
	return values, hasEmptyBranch
}

func buildEffectiveStewardkitEnv(scEnv []string, opts GuardOptions, ambient pathEnvMap) map[string][]string {
	effEnv := make(map[string][]string, len(stewardkitPathEnvKeys))
	for _, k := range stewardkitPathEnvKeys {
		if vals, _ := resolveEnvKeyCandidates(k, scEnv, opts, ambient); len(vals) > 0 {
			effEnv[k] = vals
		}
	}
	return effEnv
}

func resolveCommandTildeHomes(scEnv []string, opts GuardOptions, ambient pathEnvMap) []string {
	primary, secondary := "HOME", "USERPROFILE"
	if isWinPlatform(opts.Platform) {
		primary, secondary = "USERPROFILE", "HOME"
	}
	homes, primaryMayEmpty := resolveEnvKeyCandidates(primary, scEnv, opts, ambient)
	if len(homes) == 0 || primaryMayEmpty {
		secHomes, secMayEmpty := resolveEnvKeyCandidates(secondary, scEnv, opts, ambient)
		for _, h := range secHomes {
			homes = appendUniqueNonEmpty(homes, h)
		}
		if len(secHomes) == 0 || secMayEmpty {
			homes = appendUniqueNonEmpty(homes, opts.HomeDir)
		}
	}
	return homes
}

func resolveFirstTildeHome(opts GuardOptions) string {
	if homes := resolveCommandTildeHomes(nil, opts, nil); len(homes) > 0 {
		return homes[0]
	}
	return ""
}

func expandStewardkitTildePaths(rawPath string, homes []string) []string {
	if !hasTildePrefix(rawPath) || len(homes) == 0 {
		exp, _ := expandStewardkitTildePath(rawPath, "")
		if exp == "" {
			return nil
		}
		return []string{exp}
	}
	var out []string
	for _, h := range homes {
		exp, _ := expandStewardkitTildePath(rawPath, h)
		out = appendUniqueNonEmpty(out, exp)
	}
	return out
}

func buildStewardkitEvalCtx(sc parsedShellCmd, parsed parsedStewardkitCmd, cfg *config.Config, opts GuardOptions, ambient pathEnvMap) stewardkitEvalCtx {
	effEnv := buildEffectiveStewardkitEnv(sc.envVars, opts, ambient)
	envHomes := resolveCommandTildeHomes(sc.envVars, opts, ambient)
	effHomes := envHomes
	if rawHome := strings.TrimSpace(parsed.homeFlag); rawHome != "" {
		effHomes = expandStewardkitTildePaths(rawHome, envHomes)
	}
	return stewardkitEvalCtx{cfg: cfg, envHomes: envHomes, effHomes: effHomes, effEnv: effEnv}
}

func expandStewardkitTildePath(rawPath, effHome string) (expanded string, usedTilde bool) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "~" {
		if effHome != "" {
			return effHome, true
		}
		return trimmed, true
	}
	if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if effHome != "" {
			return fsutil.JoinPreservingRaw(effHome, trimmed[2:]), true
		}
		return trimmed, true
	}
	return trimmed, false
}

var (
	homeAliasEnvKeys     = []string{"HOME", "USERPROFILE"}
	externalStateEnvKeys = []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "APPDATA", "LOCALAPPDATA"}
)

func appendExpandedEnvTargets(cls *stewardkitClassification, rawVals, homes, skipVals []string) {
	for _, raw := range rawVals {
		if slices.Contains(skipVals, raw) {
			continue
		}
		for _, exp := range expandStewardkitTildePaths(raw, homes) {
			cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, exp)
			cls.useCwdForCond = true
		}
	}
}

func appendExternalStateTargets(cls *stewardkitClassification, ectx stewardkitEvalCtx, includeCache bool) {
	for _, h := range ectx.effHomes {
		cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, h)
		cls.useCwdForCond = true
	}
	for _, key := range homeAliasEnvKeys {
		appendExpandedEnvTargets(cls, ectx.effEnv[key], ectx.envHomes, ectx.effHomes)
	}
	for _, key := range externalStateEnvKeys {
		appendExpandedEnvTargets(cls, ectx.effEnv[key], ectx.envHomes, nil)
	}
	if includeCache {
		appendExpandedEnvTargets(cls, ectx.effEnv["XDG_CACHE_HOME"], ectx.envHomes, nil)
	}
}

func appendHermesHomeTargets(cls *stewardkitClassification, ectx stewardkitEvalCtx, subRel string) {
	for _, rawHermes := range ectx.effEnv["HERMES_HOME"] {
		for _, hermesDir := range expandStewardkitTildePaths(rawHermes, ectx.effHomes) {
			cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, hermesDir)
			if subRel != "" {
				cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, fsutil.JoinPreservingRaw(hermesDir, subRel))
			}
			cls.useCwdForCond = true
		}
	}
}

func isStewardkitUserConfigTamper(parsed parsedStewardkitCmd) (bool, string) {
	if len(parsed.positionals) < 2 {
		return false, ""
	}
	switch strings.ToLower(parsed.positionals[1]) {
	case "init":
		return true, "modifying user-level StewardKit policy via 'stewardkit user-config init' is forbidden for agent sessions (never weaken global workflow guardrails)"
	case "backfill":
		if !parsed.dryRun {
			return true, "modifying user-level StewardKit policy via 'stewardkit user-config backfill' is forbidden for agent sessions (never weaken global workflow guardrails)"
		}
	}
	return false, ""
}

func isStewardkitGuardrailTamper(args []string) (bool, string) {
	parsed := parseStewardkitCommand(args)
	if parsed.help || len(parsed.positionals) == 0 {
		return false, ""
	}
	switch strings.ToLower(parsed.positionals[0]) {
	case "hooks":
		if len(parsed.positionals) >= 2 && strings.EqualFold(parsed.positionals[1], "uninstall") {
			return true, "uninstalling StewardKit git hooks via 'stewardkit hooks uninstall' is forbidden by StewardKit workflow rules (never bypass git hooks)"
		}
	case "user-config":
		return isStewardkitUserConfigTamper(parsed)
	case "install-global":
		if parsed.uninstall && !parsed.dryRun {
			return true, "uninstalling global StewardKit hooks and workflow rules via 'stewardkit install-global --uninstall' is forbidden for agent sessions (never bypass workflow guardrails)"
		}
	}
	return false, ""
}

func stewardkitPositionalRepo(parsed parsedStewardkitCmd, posIdx int) string {
	if parsed.repoFlag != "" {
		return parsed.repoFlag
	}
	if len(parsed.positionals) > posIdx {
		return parsed.positionals[posIdx]
	}
	return ""
}

func (e stewardkitEvalCtx) tildeHomes() []string {
	if len(e.envHomes) > 0 {
		return e.envHomes
	}
	return e.effHomes
}

func classifyStewardkitSkillsCache(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if len(parsed.positionals) < 3 {
		return stewardkitClassification{}
	}
	act := strings.ToLower(parsed.positionals[2])
	if act != "clear" && act != "prune" {
		return stewardkitClassification{}
	}
	var cls stewardkitClassification
	if cd := strings.TrimSpace(parsed.cacheDirFlag); cd != "" {
		for _, exp := range expandStewardkitTildePaths(cd, ectx.tildeHomes()) {
			cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, exp)
			cls.useCwdForCond = true
		}
	}
	appendExternalStateTargets(&cls, ectx, true)
	return cls
}

func classifyStewardkitSkills(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if len(parsed.positionals) < 2 {
		return stewardkitClassification{}
	}
	switch strings.ToLower(parsed.positionals[1]) {
	case "tailor-brief":
		if out := strings.TrimSpace(parsed.outFlag); out != "" {
			return stewardkitClassification{
				conditionalTargets: expandStewardkitTildePaths(out, ectx.tildeHomes()),
				useCwdForCond:      true,
			}
		}
	case "sync-metadata":
		return stewardkitClassification{repoWriting: true, repoArg: stewardkitPositionalRepo(parsed, 2)}
	case "promote":
		var cls stewardkitClassification
		to := strings.ToLower(strings.TrimSpace(parsed.toFlag))
		if to == "" || to == "repo" {
			cls.repoWriting = true
			cls.repoArg = parsed.repoFlag
		}
		appendExternalStateTargets(&cls, ectx, false)
		if to != "repo" {
			appendHermesHomeTargets(&cls, ectx, "skills")
		}
		return cls
	case "cache":
		return classifyStewardkitSkillsCache(parsed, ectx)
	}
	return stewardkitClassification{}
}

func appendUserHarnessHomeTargets(cls *stewardkitClassification, baseHome, userRel string) {
	if baseHome == "" {
		return
	}
	cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, baseHome)
	if userRel != "" {
		cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, fsutil.JoinPreservingRaw(baseHome, userRel))
	}
}

func appendUserHarnessSettingsTargets(cls *stewardkitClassification, settings string, effHomes []string) {
	if hasTildePrefix(settings) || fsutil.IsAnchoredPath(settings) || len(effHomes) == 0 {
		for _, exp := range expandStewardkitTildePaths(settings, effHomes) {
			cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, exp)
		}
		return
	}
	for _, h := range effHomes {
		cls.conditionalTargets = appendUniqueNonEmpty(cls.conditionalTargets, fsutil.JoinPreservingRaw(h, settings))
	}
}

func classifyStewardkitHarnessInstallUser(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	var cls stewardkitClassification
	cls.useCwdForCond = true
	if settings := strings.TrimSpace(parsed.settingsFlag); settings != "" {
		appendUserHarnessSettingsTargets(&cls, settings, ectx.effHomes)
		return cls
	}
	harnessID := strings.ToLower(strings.TrimSpace(parsed.harnessFlag))
	if harnessID == "" {
		harnessID = "claude"
	}
	if harnessID == "hermes" {
		appendHermesHomeTargets(&cls, ectx, "config.yaml")
	}
	userRel := ""
	if capEntry, ok := LookupHarnessHookCapability(harnessID); ok {
		userRel = capEntry.UserPathRel
	}
	for _, h := range ectx.effHomes {
		appendUserHarnessHomeTargets(&cls, h, userRel)
	}
	for _, key := range homeAliasEnvKeys {
		for _, alt := range ectx.effEnv[key] {
			if slices.Contains(ectx.effHomes, alt) {
				continue
			}
			for _, expAlt := range expandStewardkitTildePaths(alt, ectx.envHomes) {
				appendUserHarnessHomeTargets(&cls, expAlt, userRel)
			}
		}
	}
	appendExpandedEnvTargets(&cls, ectx.effEnv["APPDATA"], ectx.envHomes, nil)
	return cls
}

func classifyStewardkitHooks(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if len(parsed.positionals) < 2 {
		return stewardkitClassification{}
	}
	switch strings.ToLower(parsed.positionals[1]) {
	case "install":
		return stewardkitClassification{repoWriting: true, repoArg: stewardkitPositionalRepo(parsed, 2)}
	case "allow-once":
		var cls stewardkitClassification
		appendExternalStateTargets(&cls, ectx, false)
		return cls
	case "harness":
		if len(parsed.positionals) < 3 || !strings.EqualFold(parsed.positionals[2], "install") {
			return stewardkitClassification{}
		}
		if parsed.user {
			return classifyStewardkitHarnessInstallUser(parsed, ectx)
		}
		cls := stewardkitClassification{repoWriting: true, repoArg: stewardkitPositionalRepo(parsed, 3)}
		if settings := strings.TrimSpace(parsed.settingsFlag); settings != "" {
			if hasTildePrefix(settings) {
				cls.conditionalTargets = append(cls.conditionalTargets, expandStewardkitTildePaths(settings, ectx.effHomes)...)
				cls.useCwdForCond = true
			} else {
				// Non-~ relative --settings anchors to repoArg/resolvedRoot (matching resolveCustomHarnessTarget).
				cls.writeTargets = append(cls.writeTargets, settings)
			}
		}
		return cls
	}
	return stewardkitClassification{}
}

var (
	stewardkitMutatingFindingsActions = map[string]bool{
		"record":   true,
		"drop":     true,
		"complete": true,
		"archive":  true,
	}
	stewardkitMutatingNitsActions = map[string]bool{
		"add":         true,
		"resolve":     true,
		"archive":     true,
		"sync-github": true,
	}
)

func classifyStewardkitFindings(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if len(parsed.positionals) < 2 || !stewardkitMutatingFindingsActions[strings.ToLower(parsed.positionals[1])] {
		return stewardkitClassification{}
	}
	cfg := ectx.cfg
	target := "docs/findings.md"
	if cfg != nil && strings.TrimSpace(cfg.Docs.Findings) != "" {
		target = strings.TrimSpace(cfg.Docs.Findings)
	}
	repoArg := stewardkitPositionalRepo(parsed, 2)
	var cls stewardkitClassification
	if cfg == nil || cfg.Mode == config.ModeProject || repoArg != "" {
		cls = stewardkitClassification{repoWriting: true, writeTargets: []string{target}, repoArg: repoArg}
	}
	appendExternalStateTargets(&cls, ectx, false)
	return cls
}

func resolveNitsTargetDir(parsed parsedStewardkitCmd, cfg *config.Config) string {
	nitsTarget := strings.TrimSpace(parsed.nitsDir)
	if nitsTarget == "" && cfg != nil {
		nitsTarget = strings.TrimSpace(cfg.Docs.NitsDir)
	}
	if nitsTarget == "" {
		return "docs/nits"
	}
	return nitsTarget
}

func classifyStewardkitNits(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if len(parsed.positionals) < 2 {
		return stewardkitClassification{}
	}
	action := strings.ToLower(parsed.positionals[1])
	if !stewardkitMutatingNitsActions[action] {
		return stewardkitClassification{}
	}
	repoIdx := 2
	if action == "resolve" {
		repoIdx = 3
	}
	repoArg := ""
	if len(parsed.positionals) > repoIdx {
		repoArg = parsed.positionals[repoIdx]
	}
	cfg := ectx.cfg
	isProject := cfg == nil || cfg.Mode == config.ModeProject
	nitsTarget := resolveNitsTargetDir(parsed, cfg)
	cls := stewardkitClassification{mutatingGit: action == "sync-github", repoArg: repoArg}
	if action != "sync-github" || !parsed.noWrite {
		if isProject || repoArg != "" {
			cls.repoWriting = true
			cls.writeTargets = []string{nitsTarget}
		} else if strings.TrimSpace(parsed.nitsDir) != "" {
			cls.conditionalTargets = []string{parsed.nitsDir}
			cls.useCwdForCond = true
		}
	}
	appendExternalStateTargets(&cls, ectx, false)
	return cls
}

func classifyStewardkitCheckTests(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
	if !parsed.write {
		return stewardkitClassification{}
	}
	cfg := ectx.cfg
	target := strings.TrimSpace(parsed.testsDoc)
	if target == "" && cfg != nil {
		target = strings.TrimSpace(cfg.Docs.Tests)
	}
	if target == "" {
		target = "docs/tests.md"
	}
	return stewardkitClassification{repoWriting: true, writeTargets: []string{target}, repoArg: stewardkitPositionalRepo(parsed, 1)}
}

func classifyStewardkitScaffoldCI(parsed parsedStewardkitCmd) stewardkitClassification {
	if parsed.check {
		return stewardkitClassification{}
	}
	targets := []string{".github/workflows/stewardkit-ci.yml"}
	if parsed.withSyncNits {
		targets = append(targets, ".github/workflows/stewardkit-sync-nits.yml")
	}
	return stewardkitClassification{repoWriting: true, writeTargets: targets, repoArg: stewardkitPositionalRepo(parsed, 1)}
}

func classifyStewardkitRepoWriteSubcmd(sub string, parsed parsedStewardkitCmd) stewardkitClassification {
	switch sub {
	case "sync":
		if parsed.check {
			return stewardkitClassification{}
		}
	case "init":
		if parsed.detect {
			return stewardkitClassification{}
		}
	case "uninstall-repo", "cleanup":
		// Always mutates repo state when not --dry-run/--help.
	default:
		return stewardkitClassification{}
	}
	return stewardkitClassification{repoWriting: true, repoArg: stewardkitPositionalRepo(parsed, 1)}
}

type stewardkitSubcmdClassifier func(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification

var stewardkitSubcmdClassifiers = map[string]stewardkitSubcmdClassifier{
	"checkpoint": func(parsedStewardkitCmd, stewardkitEvalCtx) stewardkitClassification {
		return stewardkitClassification{mutatingGit: true}
	},
	"deliver": func(parsedStewardkitCmd, stewardkitEvalCtx) stewardkitClassification {
		return stewardkitClassification{mutatingGit: true}
	},
	"branch": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		if len(parsed.positionals) >= 2 && strings.EqualFold(parsed.positionals[1], "start") {
			return stewardkitClassification{mutatingGit: true}
		}
		return stewardkitClassification{}
	},
	"check-tests": classifyStewardkitCheckTests,
	"scaffold-ci": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		return classifyStewardkitScaffoldCI(parsed)
	},
	"sweep-prep": func(parsed parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
		var cls stewardkitClassification
		if out := strings.TrimSpace(parsed.outFlag); out != "" {
			cls.conditionalTargets = append(cls.conditionalTargets, expandStewardkitTildePaths(out, ectx.tildeHomes())...)
			cls.useCwdForCond = true
		}
		appendExternalStateTargets(&cls, ectx, false)
		return cls
	},
	"sweep-stamp": func(_ parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
		var cls stewardkitClassification
		appendExternalStateTargets(&cls, ectx, false)
		return cls
	},
	"simplify-proof": func(_ parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
		var cls stewardkitClassification
		appendExternalStateTargets(&cls, ectx, false)
		return cls
	},
	"install-global": func(_ parsedStewardkitCmd, ectx stewardkitEvalCtx) stewardkitClassification {
		var cls stewardkitClassification
		appendExternalStateTargets(&cls, ectx, false)
		appendHermesHomeTargets(&cls, ectx, "skills")
		return cls
	},
	"sync": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		return classifyStewardkitRepoWriteSubcmd("sync", parsed)
	},
	"init": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		return classifyStewardkitRepoWriteSubcmd("init", parsed)
	},
	"uninstall-repo": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		return classifyStewardkitRepoWriteSubcmd("uninstall-repo", parsed)
	},
	"cleanup": func(parsed parsedStewardkitCmd, _ stewardkitEvalCtx) stewardkitClassification {
		return classifyStewardkitRepoWriteSubcmd("cleanup", parsed)
	},
	"skills":   classifyStewardkitSkills,
	"hooks":    classifyStewardkitHooks,
	"findings": classifyStewardkitFindings,
	"nits":     classifyStewardkitNits,
}

func stewardkitSupportsDryRun(positionals []string) bool {
	if len(positionals) == 0 {
		return false
	}
	sub := strings.ToLower(positionals[0])
	if stewardkitDryRunSubcommands[sub] {
		return true
	}
	if len(positionals) >= 2 {
		return stewardkitDryRunSubcommands[sub+" "+strings.ToLower(positionals[1])]
	}
	return false
}

func classifyStewardkitCommand(sc parsedShellCmd, cfg *config.Config, opts GuardOptions, ambient pathEnvMap) stewardkitClassification {
	parsed := parseStewardkitCommand(sc.rawArgs)
	if parsed.help || len(parsed.positionals) == 0 {
		return stewardkitClassification{}
	}
	if parsed.dryRun && stewardkitSupportsDryRun(parsed.positionals) {
		return stewardkitClassification{}
	}
	fn := stewardkitSubcmdClassifiers[strings.ToLower(parsed.positionals[0])]
	if fn == nil {
		return stewardkitClassification{}
	}
	ectx := buildStewardkitEvalCtx(sc, parsed, cfg, opts, ambient)
	cls := fn(parsed, ectx)
	cls.tildeHomes = ectx.tildeHomes()
	return cls
}

func unwrapStewardkitTestCmds(args, envVars []string, depth int, dialect shellDialect, st *shellParseState) {
	if st.truncated {
		return
	}
	parsed := parseStewardkitCommand(args)
	if parsed.help || len(parsed.positionals) == 0 || len(parsed.testCmds) == 0 {
		return
	}
	sub := strings.ToLower(parsed.positionals[0])
	if sub != "simplify-proof" && sub != "sweep-prep" {
		return
	}
	repoArg := strings.TrimSpace(parsed.repoFlag)
	if repoArg == "" && len(parsed.positionals) > 1 {
		repoArg = strings.TrimSpace(parsed.positionals[1])
	}
	savedScope := st.savePathEnvScope()
	savedFuncDepth := st.funcDepth
	st.funcDepth = 0
	st.applyPrefixPathEnv(envVars, false)
	prevLen := len(st.testCmdRepoArgs)
	if prevLen == 0 || repoArg != "" {
		st.testCmdRepoArgs = append(st.testCmdRepoArgs, testCmdRepoHop{
			repoArg: repoArg,
			pathEnv: clonePathEnvMap(st.scopedPathEnv),
		})
	}
	defer func() {
		st.testCmdRepoArgs = st.testCmdRepoArgs[:prevLen]
		st.funcDepth = savedFuncDepth
		st.restorePathEnvScope(savedScope)
	}()
	for _, rawCmd := range parsed.testCmds {
		if st.truncated {
			return
		}
		if depth+1 > maxShellRecursionDepth {
			st.markTruncated("nested shell recursion depth limit exceeded")
			return
		}
		if st.recursions >= maxShellRecursions {
			st.markTruncated("nested shell recursion count limit exceeded")
			return
		}
		st.recursions++
		if !st.chargeNestedPayload(len(rawCmd)) {
			return
		}
		if strings.TrimSpace(rawCmd) == "" && !strings.ContainsRune(rawCmd, 0) {
			continue
		}
		argv, err := fsutil.SplitCommandLine(rawCmd, st.posixTestCmd)
		if err != nil {
			st.markTruncated("invalid --test-cmd: " + err.Error())
			return
		}
		if !st.chargeEvalNodes(len(argv)) {
			return
		}
		emitCallTokens(argv, nil, depth+1, dialect, st)
	}
}

func isDotGitSegment(seg string) bool {
	if seg == "" {
		return false
	}
	seg, _, _ = strings.Cut(seg, ":")
	seg = strings.TrimRight(seg, ". ")
	if seg == "" {
		return false
	}
	if strings.EqualFold(seg, ".git") {
		return true
	}
	rest := seg
	if rest[0] == '.' {
		rest = rest[1:]
	}
	if len(rest) > 4 && strings.EqualFold(rest[:4], "git~") {
		return isAllASCIIDigits(rest[4:])
	}
	return false
}

func isDotGitRelPath(rel string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if isDotGitSegment(seg) {
			return true
		}
	}
	return false
}

const maxGitPointerFileBytes = 4096

type guardGitControlRoots struct {
	gitRoot      string
	gitDir       string
	gitCommonDir string
}

func readBoundedGitPointerLine(dir, fileName string) (string, bool) {
	if dir == "" || fileName == "" {
		return "", false
	}
	rootHandle, err := os.OpenRoot(dir)
	if err != nil {
		return "", false
	}
	defer rootHandle.Close()

	info, err := rootHandle.Lstat(fileName)
	if err != nil || fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", false
	}
	content, err := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, fileName, filepath.Join(dir, fileName), maxGitPointerFileBytes)
	if err != nil {
		return "", false
	}
	line, _, _ := strings.Cut(content, "\n")
	return strings.TrimSpace(strings.TrimSuffix(line, "\r")), true
}

func resolveGitPointerDir(baseDir, rawTarget string) string {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return ""
	}
	joined := trimmed
	if !filepath.IsAbs(joined) && !fsutil.IsAnchoredPath(joined) {
		joined = fsutil.JoinPreservingRaw(baseDir, joined)
	}
	if resolved, err := fsutil.ResolvePathStrictCycles(joined); err == nil && resolved != "" {
		return resolved
	}
	return filepath.Clean(joined)
}

func resolveGuardGitControlRoots(gitRoot string) guardGitControlRoots {
	if gitRoot == "" {
		return guardGitControlRoots{}
	}
	resolvedGitRoot := filepath.Clean(gitRoot)
	if r, err := fsutil.ResolvePathStrictCycles(gitRoot); err == nil && r != "" {
		resolvedGitRoot = r
	}
	roots := guardGitControlRoots{gitRoot: resolvedGitRoot}
	line, ok := readBoundedGitPointerLine(resolvedGitRoot, ".git")
	if !ok || len(line) < 7 || !strings.EqualFold(line[:7], "gitdir:") {
		return roots
	}
	roots.gitDir = resolveGitPointerDir(resolvedGitRoot, line[7:])
	if roots.gitDir != "" {
		if commonLine, ok := readBoundedGitPointerLine(roots.gitDir, "commondir"); ok && commonLine != "" {
			roots.gitCommonDir = resolveGitPointerDir(roots.gitDir, commonLine)
		}
	}
	return roots
}

func simWinTargetHitsGitControlRoots(rawTarget, baseDir, tildeHome, platform string, gitRoots guardGitControlRoots) bool {
	if !isWinPlatform(platform) || runtime.GOOS == "windows" {
		return false
	}
	for _, root := range []string{gitRoots.gitDir, gitRoots.gitCommonDir} {
		if root == "" {
			continue
		}
		if _, _, inside, unres := resolveTargetNormalizedPath(root, baseDir, rawTarget, tildeHome, platform); inside && !unres {
			return true
		}
	}
	return false
}

func targetHitsGitControlRoots(resolvedTarget, rawTarget, baseDir, resolvedRoot, tildeHome, platform string, gitRoots guardGitControlRoots) bool {
	if resolvedTarget == "" {
		return simWinTargetHitsGitControlRoots(rawTarget, baseDir, tildeHome, platform, gitRoots)
	}
	if gitRoots.gitRoot != "" && gitRoots.gitRoot != resolvedRoot {
		if rel, inside := containmentRelativePath(gitRoots.gitRoot, resolvedTarget, platform); inside && isDotGitRelPath(rel) {
			return true
		}
	}
	for _, root := range []string{gitRoots.gitDir, gitRoots.gitCommonDir} {
		if root == "" {
			continue
		}
		if _, inside := containmentRelativePath(root, resolvedTarget, platform); inside {
			return true
		}
	}
	return false
}

type guardPathResolveKey struct {
	base string
	arg  string
	home string
}

type guardResolvedTarget struct {
	rel          string
	inside       bool
	unresolvable bool
	dotGit       bool
}

type guardPathBudget struct {
	resolvedCount int
	resolvedBytes int
	baseCache     map[guardPathResolveKey]string
	workDirCache  map[string]string
	targetCache   map[guardPathResolveKey]guardResolvedTarget
}

func newGuardPathBudget() *guardPathBudget {
	return &guardPathBudget{
		baseCache:    make(map[guardPathResolveKey]string),
		workDirCache: make(map[string]string),
		targetCache:  make(map[guardPathResolveKey]guardResolvedTarget),
	}
}

func (b *guardPathBudget) charge(delta int) bool {
	if b == nil {
		return true
	}
	if b.resolvedCount >= maxGuardResolvedPaths || !chargeResolvedPathBytes(&b.resolvedBytes, delta) {
		return false
	}
	b.resolvedCount++
	return true
}

func expandStewardkitRepoCandidate(effectiveCwd, trimmed, tildeHome, platform string) (expanded, candidate string) {
	expanded, expErr := expandGuardUserPath(trimmed, tildeHome)
	if expErr != nil {
		expanded = trimmed
	}
	candidate = expanded
	if effectiveCwd != "" && !filepath.IsAbs(expanded) && !fsutil.IsAnchoredPath(expanded) {
		if isWinPlatform(platform) {
			candidate = fsutil.JoinPreservingRaw(effectiveCwd, expanded)
		} else {
			candidate = fsutil.JoinPreservingRawSegments(effectiveCwd, fsutil.SplitRawSegmentsOS(expanded))
		}
	}
	return expanded, candidate
}

func guardPathChargeBytes(base, raw, tildeHome string) int {
	trimmed := strings.TrimSpace(raw)
	if (trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`)) && tildeHome != "" {
		n := len(tildeHome) + len(raw)
		if !filepath.IsAbs(tildeHome) && !fsutil.IsAnchoredPath(tildeHome) {
			n += len(base) + 1
		}
		return n
	}
	return len(base) + 1 + len(raw)
}

func (b *guardPathBudget) resolveStewardkitBaseDir(resolvedRoot, effectiveCwd, repoArg, tildeHome, platform string) (string, bool) {
	trimmed := strings.TrimSpace(repoArg)
	if trimmed == "" {
		if resolvedRoot != "" {
			return resolvedRoot, false
		}
		return effectiveCwd, false
	}
	key := guardPathResolveKey{base: effectiveCwd, arg: trimmed, home: tildeHome}
	if b != nil {
		if cached, ok := b.baseCache[key]; ok {
			return cached, false
		}
	}
	if !b.charge(guardPathChargeBytes(effectiveCwd, trimmed, tildeHome)) {
		return "", true
	}
	expanded, candidate := expandStewardkitRepoCandidate(effectiveCwd, trimmed, tildeHome, platform)
	res := candidate
	simWinCand := isWinPlatform(platform) && runtime.GOOS != "windows" &&
		fsutil.IsAnchoredPath(candidate) && !filepath.IsAbs(candidate)
	if !simWinCand {
		if found, err := config.FindRepoRoot(candidate); err == nil && found != "" {
			res = found
		}
	}
	if res == candidate && resolvedRoot != "" {
		if _, _, inside, unres := resolveTargetNormalizedPath(resolvedRoot, effectiveCwd, expanded, tildeHome, platform); inside && !unres {
			res = resolvedRoot
		}
	}
	if b != nil {
		b.baseCache[key] = res
	}
	return res, false
}

func (b *guardPathBudget) resolveTestCmdHopBaseDirs(
	resolvedRoot string,
	curDirs []string,
	hop testCmdRepoHop,
	opts GuardOptions,
) ([]string, bool) {
	hopHomes := []string{""}
	if hasTildePrefix(hop.repoArg) {
		if homes := resolveCommandTildeHomes(nil, opts, hop.pathEnv); len(homes) > 0 {
			hopHomes = homes
		}
	}
	var nextDirs []string
	for _, cur := range curDirs {
		for _, hopHome := range hopHomes {
			next, exceeded := b.resolveStewardkitBaseDir(resolvedRoot, cur, hop.repoArg, hopHome, opts.Platform)
			if exceeded {
				return nil, true
			}
			if slices.Contains(nextDirs, next) {
				continue
			}
			nextDirs = append(nextDirs, next)
			if len(nextDirs) > maxTestCmdResolvedBaseDirs {
				return nil, true
			}
		}
	}
	return nextDirs, false
}

func (b *guardPathBudget) resolveTestCmdBaseDirs(
	resolvedRoot, effectiveCwd string,
	hops []testCmdRepoHop,
	opts GuardOptions,
) ([]string, bool) {
	curDirs := []string{effectiveCwd}
	for _, hop := range hops {
		var exceeded bool
		curDirs, exceeded = b.resolveTestCmdHopBaseDirs(resolvedRoot, curDirs, hop, opts)
		if exceeded {
			return nil, true
		}
	}
	return curDirs, false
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
	prefixSegs := strings.Split(prefix, "/")
	candSegs := strings.Split(relPath, "/")
	if len(candSegs) != len(prefixSegs)+2 {
		return "", false
	}
	segEq := func(a, b string) bool {
		if caseInsensitive {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	for i, pseg := range prefixSegs {
		if !segEq(candSegs[i], pseg) {
			return "", false
		}
	}
	domain := candSegs[len(prefixSegs)]
	if domain == "" || !segEq(candSegs[len(prefixSegs)+1], "SKILL.md") {
		return "", false
	}
	return domain, true
}

type gitAddResolveKey struct {
	base string
	path string
	home string
}

func checkSingleGitAddPath(
	rawPath, gitBase, resolvedRoot, tildeHome, platform string,
	matcher *gitutil.BlockedGlobMatcher,
	seen map[gitAddResolveKey]bool,
	budget *guardPathBudget,
) (blockedPath string, limitExceeded bool) {
	stripped, anchoredToRoot := stripGitPathspecMagic(rawPath)
	if stripped == "" {
		return "", false
	}
	if strings.ContainsRune(stripped, 0) {
		return prescreens.RedactSecretsInText(rawPath), false
	}
	targetBase := gitBase
	if anchoredToRoot && resolvedRoot != "" {
		targetBase = resolvedRoot
	}
	key := gitAddResolveKey{base: targetBase, path: stripped, home: tildeHome}
	if seen[key] {
		return "", false
	}
	if !budget.charge(guardPathChargeBytes(targetBase, stripped, tildeHome)) {
		return "", true
	}
	seen[key] = true
	_, rel, inside, unresolvable := resolveTargetNormalizedPath(resolvedRoot, targetBase, stripped, tildeHome, platform)
	if unresolvable {
		return prescreens.RedactSecretsInText(rawPath), false
	}
	cand := stripped
	if inside && rel != "" {
		cand = rel
	}
	if matcher.Match(cand) {
		return prescreens.RedactSecretsInText(rawPath), false
	}
	return "", false
}

func collectBlockedGitAddPathsForBase(
	workDirs, addPaths []string,
	resolvedRoot, startBase, tildeHome, platform string,
	matcher *gitutil.BlockedGlobMatcher,
	seen map[gitAddResolveKey]bool,
	budget *guardPathBudget,
) (blocked []string, limitExceeded bool) {
	gitBase, baseExceeded := resolveGitAddBaseDir(resolvedRoot, startBase, workDirs, tildeHome, platform, budget)
	if baseExceeded {
		return nil, true
	}
	for _, rawPath := range addPaths {
		blockedPath, exceeded := checkSingleGitAddPath(rawPath, gitBase, resolvedRoot, tildeHome, platform, matcher, seen, budget)
		if exceeded {
			return blocked, true
		}
		if blockedPath != "" {
			blocked = append(blocked, blockedPath)
		}
	}
	return blocked, false
}

func collectBlockedGitAddPaths(
	sc parsedShellCmd,
	resolvedRoot, effectiveCwd string,
	opts GuardOptions,
	ambient pathEnvMap,
	matcher *gitutil.BlockedGlobMatcher,
	seen map[gitAddResolveKey]bool,
	budget *guardPathBudget,
) (blocked []string, limitExceeded bool) {
	addPaths := extractGitAddPaths(sc.gitSub, sc.gitArgs)
	if len(addPaths) == 0 {
		return nil, false
	}
	startBases := []string{effectiveCwd}
	if len(sc.testCmdRepoArgs) > 0 {
		var exceeded bool
		startBases, exceeded = budget.resolveTestCmdBaseDirs(resolvedRoot, effectiveCwd, sc.testCmdRepoArgs, opts)
		if exceeded {
			return nil, true
		}
	}
	tildeHomes := []string{""}
	if sliceHasTildePrefix(sc.gitWorkDirs) || sliceHasTildePrefix(addPaths) {
		if homes := resolveCommandTildeHomes(sc.envVars, opts, ambient); len(homes) > 0 {
			tildeHomes = homes
		}
	}
	for _, startBase := range startBases {
		for _, tildeHome := range tildeHomes {
			hits, exceeded := collectBlockedGitAddPathsForBase(sc.gitWorkDirs, addPaths, resolvedRoot, startBase, tildeHome, opts.Platform, matcher, seen, budget)
			blocked = append(blocked, hits...)
			if exceeded {
				return blocked, true
			}
		}
	}
	return blocked, false
}

func checkPreToolUseBlockedStagedGlobs(
	shellCmds []parsedShellCmd,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	opts GuardOptions,
	budget *guardPathBudget,
) *GuardDecision {
	if len(cfg.Git.BlockedStagedGlobs) == 0 {
		return nil
	}
	matcher := gitutil.CompileBlockedStagedGlobs(cfg.Git.BlockedStagedGlobs)
	seen := make(map[gitAddResolveKey]bool)
	for _, sc := range shellCmds {
		if sc.bin != "git" || !isGitAddSubcommand(sc.gitSub) {
			continue
		}
		blocked, exceeded := collectBlockedGitAddPaths(sc, resolvedRoot, effectiveCwd, opts, sc.scopedPathEnv, matcher, seen, budget)
		if len(blocked) > 0 {
			slices.Sort(blocked)
			return denyGuardDecision(
				cfg.Mode,
				event,
				"blocked_staged_globs",
				fmt.Sprintf("git %s blocked for path(s) matching git.blocked_staged_globs: %s", sc.gitSub, strings.Join(blocked, ", ")),
			)
		}
		if exceeded {
			return denyGuardDecision(
				cfg.Mode,
				event,
				"shell_parse_limit",
				fmt.Sprintf("git %s path resolution exceeded StewardKit safety limit (%d distinct paths / %d bytes); split the command into smaller invocations", sc.gitSub, maxGuardResolvedPaths, maxGuardResolvedPathBytes),
			)
		}
	}
	return nil
}

func checkPreToolUseShellHardBans(
	shellCmds []parsedShellCmd,
	resolvedRoot, effectiveCwd string,
	cfg *config.Config,
	event string,
	opts GuardOptions,
	budget *guardPathBudget,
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

	// Rule 2 (git_hook_bypass — ALL sessions): block --no-verify, commit -n, core.hooksPath overrides,
	// stewardkit hooks uninstall, user-config init/backfill, and install-global --uninstall.
	for _, sc := range shellCmds {
		if bypass, reason := isGitHookBypassCommand(sc); bypass {
			return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", reason)
		}
		if sc.bin == "stewardkit" {
			if tamper, reason := isStewardkitGuardrailTamper(sc.rawArgs); tamper {
				return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", reason)
			}
		}
	}

	// Rule 3 (blocked_staged_globs — ALL sessions): block `git add` on blocked globs.
	return checkPreToolUseBlockedStagedGlobs(shellCmds, resolvedRoot, effectiveCwd, cfg, event, opts, budget)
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
	hasRepoWriteCmd, hasMutatingGit, hasMutatingGhPR bool,
	resolvedRoot string,
	cfg *config.Config,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) []requiredAllowOnce {
	if resolvedRoot == "" || nonGitGlobal {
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
	// commands when subagents are active. In Antigravity protojson payloads (which
	// omit agent_type), only enforce Lead-only bans when STEWARDKIT_LEAD_CONVERSATION_ID
	// explicitly matches conversationId so legitimate Antigravity subagents are never
	// falsely blocked.
	isLeadSession := strings.TrimSpace(input.AgentType) == ""
	if input.antigravityFormat && isLeadSession {
		leadConvID := strings.TrimSpace(lookupEnv(opts.Env, "STEWARDKIT_LEAD_CONVERSATION_ID"))
		isLeadSession = leadConvID != "" && strings.TrimSpace(input.ConversationID) == leadConvID
	}
	if !nonGitGlobal && isLeadSession && isSubagentsActive(cfg, opts) {
		if len(insideRepoPaths) > 0 || hasRepoWriteCmd {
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

func resolvePreToolUseFileTargets(
	targets []string,
	resolvedRoot, effectiveCwd, tildeHome, platform string,
	gitRoots guardGitControlRoots,
	budget *guardPathBudget,
) (insideRepoPaths, unresolvableTargets []string, dotGitHit, limitExceeded bool) {
	if budget == nil {
		budget = newGuardPathBudget()
	}
	for _, rawTarget := range targets {
		key := guardPathResolveKey{base: effectiveCwd, arg: rawTarget, home: tildeHome}
		cached, ok := budget.targetCache[key]
		if !ok {
			if !budget.charge(guardPathChargeBytes(effectiveCwd, rawTarget, tildeHome)) {
				limitExceeded = true
				break
			}
			resolvedTarget, rel, inside, unresolvable := resolveTargetNormalizedPath(resolvedRoot, effectiveCwd, rawTarget, tildeHome, platform)
			dotGit := inside && !unresolvable && isDotGitRelPath(rel)
			if !dotGit && !unresolvable {
				dotGit = targetHitsGitControlRoots(resolvedTarget, rawTarget, effectiveCwd, resolvedRoot, tildeHome, platform, gitRoots)
			}
			cached = guardResolvedTarget{rel: rel, inside: inside, unresolvable: unresolvable, dotGit: dotGit}
			budget.targetCache[key] = cached
		}
		if cached.dotGit {
			dotGitHit = true
		}
		if cached.inside {
			insideRepoPaths = append(insideRepoPaths, cached.rel)
		}
		if cached.unresolvable {
			unresolvableTargets = append(unresolvableTargets, prescreens.RedactSecretsInText(rawTarget))
		}
	}
	return insideRepoPaths, unresolvableTargets, dotGitHit, limitExceeded
}

func resolveStewardkitTargetBatch(
	targets []string,
	resolvedRoot, baseDir, tildeHome, platform string,
	gitRoots guardGitControlRoots,
	budget *guardPathBudget,
) (insidePaths, unresPaths []string, dotGitHit, limitExceeded bool) {
	resolvedWrite, unresWrite, dg, writeLim := resolvePreToolUseFileTargets(targets, resolvedRoot, baseDir, tildeHome, platform, gitRoots, budget)
	if dg {
		return nil, unresWrite, true, writeLim
	}
	return resolvedWrite, unresWrite, false, writeLim
}

func resolveStewardkitBatchForSingleBase(
	targets []string,
	resolveBase bool,
	repoArg, resolvedRoot, cmdCwd, tildeHome, platform string,
	gitRoots guardGitControlRoots,
	budget *guardPathBudget,
) (insidePaths, unresPaths []string, dotGitHit, limitExceeded bool) {
	baseDir := cmdCwd
	if resolveBase {
		var baseLim bool
		baseDir, baseLim = budget.resolveStewardkitBaseDir(resolvedRoot, cmdCwd, repoArg, tildeHome, platform)
		if baseLim {
			return nil, nil, false, true
		}
	}
	return resolveStewardkitTargetBatch(targets, resolvedRoot, baseDir, tildeHome, platform, gitRoots, budget)
}

func resolveStewardkitBatchWithBase(
	targets []string,
	useCwd bool,
	sc parsedShellCmd,
	repoArg, resolvedRoot string,
	cmdCwds, tildeHomes []string,
	platform string,
	gitRoots guardGitControlRoots,
	budget *guardPathBudget,
) (insidePaths, unresPaths []string, dotGitHit, limitExceeded bool) {
	if len(targets) == 0 {
		return nil, nil, false, false
	}
	homes := []string{""}
	if (hasTildePrefix(repoArg) || sliceHasTildePrefix(targets)) && len(tildeHomes) > 0 {
		homes = tildeHomes
	}
	resolveBase := !useCwd && (repoArg != "" || len(sc.testCmdRepoArgs) == 0)
	for _, cmdCwd := range cmdCwds {
		for _, th := range homes {
			inB, unB, dgB, limB := resolveStewardkitBatchForSingleBase(targets, resolveBase, repoArg, resolvedRoot, cmdCwd, th, platform, gitRoots, budget)
			unresPaths = append(unresPaths, unB...)
			if dgB || limB {
				return nil, unresPaths, dgB, limB
			}
			insidePaths = append(insidePaths, inB...)
		}
	}
	return insidePaths, unresPaths, false, false
}

func resolveStewardkitWriteTargets(
	sc parsedShellCmd,
	cls stewardkitClassification,
	resolvedRoot string,
	cmdCwds []string,
	opts GuardOptions,
	gitRoots guardGitControlRoots,
	budget *guardPathBudget,
) (insidePaths, unresPaths []string, dotGitHit, limitExceeded bool) {
	inW, unW, dgW, limW := resolveStewardkitBatchWithBase(
		cls.writeTargets, false, sc, cls.repoArg, resolvedRoot, cmdCwds, cls.tildeHomes, opts.Platform, gitRoots, budget,
	)
	if dgW || limW {
		return nil, unW, dgW, limW
	}
	inC, unC, dgC, limC := resolveStewardkitBatchWithBase(
		cls.conditionalTargets, cls.useCwdForCond, sc, cls.repoArg, resolvedRoot, cmdCwds, cls.tildeHomes, opts.Platform, gitRoots, budget,
	)
	if dgC {
		return nil, append(unW, unC...), true, limC
	}
	return append(inW, inC...), append(unW, unC...), false, limC
}

func evaluatePreToolUse(
	ctx context.Context,
	resolvedRoot, effectiveCwd string,
	gitRoots guardGitControlRoots,
	cfg *config.Config,
	event string,
	input GuardInput,
	opts GuardOptions,
	caseInsensitive, nonGitGlobal bool,
) (*GuardDecision, error) {
	toolLower := strings.ToLower(strings.TrimSpace(input.ToolName))
	if subagentSpawnTools[toolLower] {
		return checkPreToolUseSubagentSpawn(ctx, resolvedRoot, effectiveCwd, cfg, event, input, opts, nonGitGlobal)
	}
	isFileWrite := fileWriteTools[toolLower]
	isShell := shellExecTools[toolLower]
	if !isFileWrite && !isShell {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}
	if nonGitGlobal && !isShell {
		return allowGuardDecision(cfg.Mode, event, "", "", false), nil
	}

	budget := newGuardPathBudget()
	var insideRepoPaths []string
	var unresolvableTargets []string
	var targetLimitExceeded bool
	if isFileWrite {
		writeTargets, patchLim, patchInvalid := extractFileWriteTargetsForTool(toolLower, input.ToolInput)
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
			resolveFirstTildeHome(opts),
			opts.Platform,
			gitRoots,
			budget,
		)
		if !nonGitGlobal && resolvedRoot != "" {
			targetLimitExceeded = patchLim || resolveLim
		} else {
			targetLimitExceeded = resolveLim
		}
		if !nonGitGlobal && dotGitHit {
			return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", "modifying .git/ files is forbidden by StewardKit workflow rules (never bypass git hooks)"), nil
		}
	}

	var shellCmds []parsedShellCmd
	var shellTruncated bool
	var shellTruncateReason string
	if isShell {
		cmdStr, invalidReason := extractShellCommand(input.ToolInput)
		if invalidReason != "" {
			shellTruncated = true
			shellTruncateReason = invalidReason
		} else {
			shellCmds, shellTruncated, shellTruncateReason = parseGuardShellCommandsWithPlatform(cmdStr, opts.Platform)
		}
	}

	if dec := checkPreToolUseShellHardBans(shellCmds, resolvedRoot, effectiveCwd, cfg, event, opts, budget); dec != nil {
		return dec, nil
	}

	hasRepoWriteCmd := false
	hasMutatingGit := false
	hasMutatingGhPR := false
	for _, sc := range shellCmds {
		if sc.bin == "git" && isMutatingGitSubcommand(sc.gitSub, sc.gitArgs) {
			hasMutatingGit = true
		}
		if sc.bin == "stewardkit" {
			cmdCwds := []string{effectiveCwd}
			if len(sc.testCmdRepoArgs) > 0 {
				if targetLimitExceeded {
					continue
				}
				var testLim bool
				cmdCwds, testLim = budget.resolveTestCmdBaseDirs(resolvedRoot, effectiveCwd, sc.testCmdRepoArgs, opts)
				if testLim {
					targetLimitExceeded = true
					continue
				}
			}
			cls := classifyStewardkitCommand(sc, cfg, opts, sc.scopedPathEnv)
			if cls.mutatingGit {
				hasMutatingGit = true
			}
			if cls.repoWriting {
				hasRepoWriteCmd = true
			}
			if (len(cls.writeTargets) > 0 || len(cls.conditionalTargets) > 0) && !targetLimitExceeded {
				swInside, swUnres, dotGit, swLim := resolveStewardkitWriteTargets(sc, cls, resolvedRoot, cmdCwds, opts, gitRoots, budget)
				if dotGit {
					return denyGuardDecision(cfg.Mode, event, "git_hook_bypass", "modifying .git/ files via stewardkit write command is forbidden"), nil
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

	// Active sweep freeze (ALL sessions): block repo writes, mutating git/stewardkit, and mutating gh pr while frozen.
	if !nonGitGlobal && resolvedRoot != "" && (len(insideRepoPaths) > 0 || hasRepoWriteCmd || hasMutatingGit || hasMutatingGhPR) {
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
	if targetLimitExceeded {
		return denyGuardDecision(
			cfg.Mode,
			event,
			"invalid_target_path",
			fmt.Sprintf("file write path resolution exceeded StewardKit safety limit (%d distinct paths / %d bytes); split edits into smaller batches", maxGuardResolvedPaths, maxGuardResolvedPathBytes),
		), nil
	}

	// Fail closed when shell parsing hit a resource cap (command count, AST node
	// budget, nested shell recursion cap, static brace expansion cap, or path
	// resolution cap), LangBash syntax parse error, raw NUL byte, or non-Bash
	// dialect rejection BEFORE consuming any allow-once token so truncated or
	// rejected commands neither burn tokens nor bypass hard bans via `--action all`.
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
		hasRepoWriteCmd,
		hasMutatingGit,
		hasMutatingGhPR,
		resolvedRoot,
		cfg,
		input,
		opts,
		caseInsensitive,
		nonGitGlobal,
	)

	allowOnceConsumed := false
	if len(required) > 0 {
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

// computeGuardCallFingerprint returns a deterministic SHA-256 fingerprint for a
// PreToolUse guard invocation so duplicate user-level and repo-level hooks firing
// for the exact same tool call within allowOnceDuplicateHookGrace share one
// single-use allow-once grant while any different edit/command/cwd fails closed.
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
		ps.repoCtx, ps.repoCtxErr = skills.InspectRepoContext(ctx, resolvedRoot, cfg, skills.TailorContextOptions{})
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
	fullPath := fsutil.JoinPreservingRaw(resolvedRoot, relPath)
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
	resolvedBytes := 0
	specState := postToolUseSpecialistState{checked: make(map[string]bool)}

	for i, rawTarget := range targets {
		if i >= maxGuardResolvedPaths || !chargeResolvedPathBytes(&resolvedBytes, len(effectiveCwd)+1+len(rawTarget)) {
			notes = append(notes, fmt.Sprintf("PostToolUse path inspection truncated at safety limit (%d distinct targets / %d bytes; split large multi-file edits into smaller batches)", maxGuardResolvedPaths, maxGuardResolvedPathBytes))
			break
		}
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

		// 2. Repo-stored specialist SKILL.md validation (deduplicated & sharing one InspectRepoContext)
		if note := specState.validate(ctx, resolvedRoot, relPath, cfg, opts, caseInsensitive); note != "" {
			notes = append(notes, note)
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
		} else if r, rerr := resolveHookRepoRoot(effectiveRoot); rerr == nil {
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
	gitRoots := resolveGuardGitControlRoots(gitRoot)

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

	dec, err := evaluatePreToolUse(ctx, resolvedRoot, effectiveCwd, gitRoots, cfg, event, input, opts, caseInsensitive, nonGitGlobal)
	if dec != nil {
		dec.EffectiveFormat = effectiveFormat
	}
	return dec, err
}
