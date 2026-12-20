package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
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

const (
	maxShellRecursionDepth = 4
	maxParsedShellCommands = 256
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

	shellControlKeywords = map[string]bool{
		"if":    true,
		"then":  true,
		"else":  true,
		"elif":  true,
		"do":    true,
		"while": true,
		"until": true,
		"!":     true,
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

type shellToken struct {
	val    string
	quoted bool
}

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

func isShellWordStartDelim(ch byte) bool {
	switch ch {
	case ' ', '\t', '\r', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

// extractCommandSubstitutions extracts top-level `$(...)`, `<(...)`, `>(...)`,
// and backtick command substitution payloads outside single quotes, respecting
// nested parentheses, inner quoting, and POSIX `#` comments at word start.
func extractCommandSubstitutions(cmd string) []string {
	var subs []string
	inSingle := false
	inDouble := false
	escaped := false
	atWordStart := true

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			escaped = false
			atWordStart = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			atWordStart = false
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			atWordStart = false
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			atWordStart = false
			continue
		}
		if inSingle {
			continue
		}
		if !inDouble && atWordStart && ch == '#' {
			for i+1 < len(cmd) && cmd[i+1] != '\n' {
				i++
			}
			continue
		}

		isParenSub := (ch == '$' && i+1 < len(cmd) && cmd[i+1] == '(') ||
			(!inDouble && (ch == '<' || ch == '>') && i+1 < len(cmd) && cmd[i+1] == '(')
		if isParenSub {
			start := i + 2
			depth := 1
			subSingle := false
			subDouble := false
			subEsc := false
			subAtWordStart := true
			closed := false
			for j := start; j < len(cmd); j++ {
				c := cmd[j]
				if subEsc {
					subEsc = false
					subAtWordStart = false
					continue
				}
				if c == '\\' && !subSingle {
					subEsc = true
					subAtWordStart = false
					continue
				}
				if c == '\'' && !subDouble {
					subSingle = !subSingle
					subAtWordStart = false
					continue
				}
				if c == '"' && !subSingle {
					subDouble = !subDouble
					subAtWordStart = false
					continue
				}
				if !subSingle && !subDouble {
					if subAtWordStart && c == '#' {
						for j+1 < len(cmd) && cmd[j+1] != '\n' {
							j++
						}
						continue
					}
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
						if depth == 0 {
							subs = append(subs, cmd[start:j])
							i = j
							closed = true
							break
						}
					}
					subAtWordStart = isShellWordStartDelim(c)
				}
			}
			if !closed {
				subs = append(subs, cmd[start:])
				break
			}
			atWordStart = false
			continue
		}

		if ch == '`' {
			var sb strings.Builder
			closed := false
			for j := i + 1; j < len(cmd); j++ {
				c := cmd[j]
				if c == '\\' && j+1 < len(cmd) {
					next := cmd[j+1]
					if next == '`' || next == '\\' || next == '$' || (inDouble && next == '"') {
						sb.WriteByte(next)
						j++
						continue
					}
				}
				if c == '`' {
					subs = append(subs, sb.String())
					i = j
					closed = true
					break
				}
				sb.WriteByte(c)
			}
			if !closed {
				subs = append(subs, sb.String())
				break
			}
			atWordStart = false
			continue
		}

		if !inDouble {
			atWordStart = isShellWordStartDelim(ch)
		} else {
			atWordStart = false
		}
	}
	return subs
}

// splitShellSegments splits a shell command string into individual command
// segments on unquoted &&, ||, |, |&, ;, single &, and newline delimiters,
// preserving `>&`, `<&`, and `&>` redirections, command substitutions, and
// POSIX `#` comments at word start.
func splitShellSegments(cmd string) []string {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inBacktick := false
	subParenDepth := 0
	subSingle := false
	subDouble := false
	subAtWordStart := false
	atWordStart := true
	escaped := false
	var prevUnescaped byte

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, s)
		}
		cur.Reset()
		prevUnescaped = 0
		atWordStart = true
	}

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			prevUnescaped = 0
			if subParenDepth > 0 {
				subAtWordStart = false
			} else {
				atWordStart = false
			}
			continue
		}
		if subParenDepth > 0 {
			if ch == '\\' && !subSingle {
				cur.WriteByte(ch)
				escaped = true
				prevUnescaped = 0
				subAtWordStart = false
				continue
			}
			if ch == '\'' && !subDouble {
				subSingle = !subSingle
				cur.WriteByte(ch)
				prevUnescaped = ch
				subAtWordStart = false
				continue
			}
			if ch == '"' && !subSingle {
				subDouble = !subDouble
				cur.WriteByte(ch)
				prevUnescaped = ch
				subAtWordStart = false
				continue
			}
			if !subSingle && !subDouble {
				if subAtWordStart && ch == '#' {
					for i+1 < len(cmd) && cmd[i+1] != '\n' {
						i++
					}
					continue
				}
				if ch == '(' {
					subParenDepth++
				} else if ch == ')' {
					subParenDepth--
					if subParenDepth == 0 {
						atWordStart = false
					}
				}
				subAtWordStart = isShellWordStartDelim(ch)
			}
			cur.WriteByte(ch)
			prevUnescaped = ch
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			prevUnescaped = 0
			atWordStart = false
			continue
		}
		if ch == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			cur.WriteByte(ch)
			prevUnescaped = ch
			atWordStart = false
			continue
		}
		if ch == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			cur.WriteByte(ch)
			prevUnescaped = ch
			atWordStart = false
			continue
		}
		if !inSingle {
			if ch == '`' {
				inBacktick = !inBacktick
				cur.WriteByte(ch)
				prevUnescaped = ch
				atWordStart = false
				continue
			}
			if !inBacktick &&
				((ch == '$' && i+1 < len(cmd) && cmd[i+1] == '(') ||
					(!inDouble && (ch == '<' || ch == '>') && i+1 < len(cmd) && cmd[i+1] == '(')) {
				subParenDepth = 1
				subSingle = false
				subDouble = false
				subAtWordStart = true
				cur.WriteByte(ch)
				cur.WriteByte('(')
				i++
				prevUnescaped = '('
				continue
			}
		}

		if !inSingle && !inDouble && !inBacktick && subParenDepth == 0 {
			if atWordStart && ch == '#' {
				for i+1 < len(cmd) && cmd[i+1] != '\n' {
					i++
				}
				continue
			}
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
				if i+1 < len(cmd) && cmd[i+1] == '>' {
					cur.WriteByte('&')
					cur.WriteByte('>')
					i++
					prevUnescaped = '>'
					atWordStart = true
					continue
				}
				if prevUnescaped == '>' || prevUnescaped == '<' {
					cur.WriteByte('&')
					prevUnescaped = '&'
					atWordStart = true
					continue
				}
				flush()
				continue
			case '|':
				if prevUnescaped == '>' {
					cur.WriteByte('|')
					prevUnescaped = '|'
					atWordStart = true
					continue
				}
				flush()
				if i+1 < len(cmd) && (cmd[i+1] == '|' || cmd[i+1] == '&') {
					i++
				}
				continue
			}
		}
		cur.WriteByte(ch)
		prevUnescaped = ch
		if !inSingle && !inDouble && !inBacktick {
			atWordStart = isShellWordStartDelim(ch)
		}
	}
	flush()
	return segments
}

// stripTrailingUnmatchedClosers removes unmatched trailing unquoted `)` and `}`
// closers (and optionally intervening/trailing whitespace when trimSpaces is
// true) in a single O(N) quote/escape-aware forward pass plus an O(N) backward
// tail trim using O(1) extra space.
func stripTrailingUnmatchedClosers(s string, trimSpaces bool) string {
	if s == "" {
		return ""
	}
	inSingle := false
	inDouble := false
	escaped := false
	openParen := 0
	closeParen := 0
	openBrace := 0
	closeBrace := 0
	tailStart := 0

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			tailStart = i + 1
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			tailStart = i + 1
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			tailStart = i + 1
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			tailStart = i + 1
			continue
		}
		if inSingle || inDouble {
			tailStart = i + 1
			continue
		}
		switch ch {
		case '(':
			openParen++
			tailStart = i + 1
		case ')':
			closeParen++
		case '{':
			openBrace++
			tailStart = i + 1
		case '}':
			closeBrace++
		case ' ', '\t', '\r', '\n':
			if !trimSpaces {
				tailStart = i + 1
			}
		default:
			tailStart = i + 1
		}
	}

	end := len(s)
	for end > tailStart {
		switch s[end-1] {
		case ')':
			if closeParen > openParen {
				closeParen--
				end--
				continue
			}
		case '}':
			if closeBrace > openBrace {
				closeBrace--
				end--
				continue
			}
		case ' ', '\t', '\r', '\n':
			if trimSpaces {
				end--
				continue
			}
		}
		break
	}
	if trimSpaces {
		return strings.TrimSpace(s[:end])
	}
	return s[:end]
}

// stripSegmentGrouping removes leading unquoted subshell/group/negation tokens
// (`(`, `)`, `{`, `}`, `!`) and unmatched trailing unquoted `)` / `}` closers
// while preserving balanced or quoted parens (such as `:(literal).env` or
// quoted commit messages).
func stripSegmentGrouping(seg string) string {
	s := strings.TrimSpace(seg)
	for len(s) > 0 {
		switch s[0] {
		case '(', ')', '{', '}', '!':
			s = strings.TrimSpace(s[1:])
		default:
			return stripTrailingUnmatchedClosers(s, true)
		}
	}
	return ""
}

// matchUnquotedRedirOp returns the byte length of a greedy shell redirection
// operator starting at s, or 0 if s does not start with one. Process
// substitutions `<(` and `>(` return 0 so they are never split as redirections.
func matchUnquotedRedirOp(s string) int {
	if len(s) == 0 {
		return 0
	}
	if len(s) >= 2 && (s[0] == '<' || s[0] == '>') && s[1] == '(' {
		return 0
	}
	if len(s) >= 3 {
		switch s[:3] {
		case "<<<", "<<-", "&>>":
			return 3
		}
	}
	if len(s) >= 2 {
		switch s[:2] {
		case ">>", "<<", "<>", ">|", ">&", "<&", "&>":
			return 2
		}
	}
	if s[0] == '>' || s[0] == '<' {
		return 1
	}
	return 0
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

// tokenizeShellSegment tokenizes a single shell command segment in O(N) time
// respecting single quotes, double quotes, and backslash escapes, splitting
// unquoted redirection operators (keeping immediately preceding unquoted
// all-digit fds attached only when not already a target of a preceding
// redirection) and emitting/flushing unmatched unquoted `)` / `}` closers at
// depth 0 while preserving balanced pairs such as `:(literal).env` and `HEAD@{1}`.
func tokenizeShellSegment(seg string) []shellToken {
	var tokens []shellToken
	var cur strings.Builder
	inToken := false
	tokenQuoted := false
	inSingle := false
	inDouble := false
	escaped := false
	parenDepth := 0
	braceDepth := 0
	prevWasRedirNeedingTarget := false

	flush := func() {
		if inToken {
			val := cur.String()
			quoted := tokenQuoted
			tokens = append(tokens, shellToken{val: val, quoted: quoted})
			if !quoted {
				_, prevWasRedirNeedingTarget = classifyRedirectionToken(val)
			} else {
				prevWasRedirNeedingTarget = false
			}
			cur.Reset()
			inToken = false
			tokenQuoted = false
		}
		parenDepth = 0
		braceDepth = 0
	}

	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if escaped {
			cur.WriteByte(ch)
			inToken = true
			tokenQuoted = true
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			inToken = true
			tokenQuoted = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			inToken = true
			tokenQuoted = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			inToken = true
			tokenQuoted = true
			continue
		}
		if !inSingle && !inDouble {
			if ch == ' ' || ch == '\t' {
				flush()
				continue
			}
			if opLen := matchUnquotedRedirOp(seg[i:]); opLen > 0 {
				op := seg[i : i+opLen]
				if inToken && !tokenQuoted && !prevWasRedirNeedingTarget && op[0] != '&' && isAllASCIIDigits(cur.String()) {
					cur.WriteString(op)
					flush()
				} else {
					flush()
					tokens = append(tokens, shellToken{val: op, quoted: false})
					_, prevWasRedirNeedingTarget = classifyRedirectionToken(op)
				}
				i += opLen - 1
				continue
			}
			switch ch {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				} else {
					flush()
					if len(tokens) == 0 || tokens[len(tokens)-1].quoted || tokens[len(tokens)-1].val != ")" {
						tokens = append(tokens, shellToken{val: ")", quoted: false})
					}
					prevWasRedirNeedingTarget = false
					continue
				}
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				} else {
					flush()
					continue
				}
			}
		}
		cur.WriteByte(ch)
		inToken = true
	}
	flush()
	return tokens
}

func classifyRedirectionToken(tok string) (isRedir bool, needsTarget bool) {
	if tok == "" {
		return false, false
	}
	j := 0
	for j < len(tok) && tok[j] >= '0' && tok[j] <= '9' {
		j++
	}
	rest := tok[j:]
	if rest == "" {
		return false, false
	}
	switch {
	case strings.HasPrefix(rest, "<<<"), strings.HasPrefix(rest, "<<-"):
		return true, len(rest) == 3
	case j == 0 && strings.HasPrefix(rest, "&>>"):
		return true, len(rest) == 3
	case j == 0 && strings.HasPrefix(rest, "&>"):
		return true, len(rest) == 2
	case strings.HasPrefix(rest, ">>"),
		strings.HasPrefix(rest, "<<"),
		strings.HasPrefix(rest, "<>"),
		strings.HasPrefix(rest, ">|"),
		strings.HasPrefix(rest, ">&"),
		strings.HasPrefix(rest, "<&"):
		return true, len(rest) == 2
	case rest[0] == '>' || rest[0] == '<':
		return true, len(rest) == 1
	default:
		return false, false
	}
}

func stripRedirectionTokens(tokens []shellToken) []shellToken {
	out := make([]shellToken, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if !tok.quoted {
			if isRedir, needsTarget := classifyRedirectionToken(tok.val); isRedir {
				if needsTarget && i+1 < len(tokens) {
					i++
				}
				continue
			}
			if len(out) == 0 {
				v := strings.TrimLeft(tok.val, "(){}! ")
				if v == "" {
					continue
				}
				tok.val = v
			}
		}
		out = append(out, tok)
	}
	for len(out) > 0 && !out[len(out)-1].quoted {
		last := stripTrailingUnmatchedClosers(out[len(out)-1].val, false)
		if last == "" {
			out = out[:len(out)-1]
			continue
		}
		out[len(out)-1].val = last
		break
	}
	return out
}

var coprocCompoundStartKeywords = map[string]bool{
	"if":     true,
	"while":  true,
	"until":  true,
	"for":    true,
	"case":   true,
	"select": true,
	"[[":     true,
}

func isShellFuncNameByte(c byte, idx int) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' {
		return true
	}
	return idx > 0 && ((c >= '0' && c <= '9') || c == '-' || c == '.' || c == ':')
}

func shellFuncNamePrefixLen(s string) int {
	i := 0
	for i < len(s) && isShellFuncNameByte(s[i], i) {
		i++
	}
	return i
}

func isShellFuncName(s string) bool {
	return s != "" && shellFuncNamePrefixLen(s) == len(s)
}

func isCoprocCompoundStart(tok shellToken) bool {
	if tok.quoted || tok.val == "" {
		return false
	}
	if tok.val[0] == '{' || tok.val[0] == '(' {
		return true
	}
	return coprocCompoundStartKeywords[tok.val]
}

// stripLeadingControlKeywords removes leading unquoted POSIX reserved words
// (`if`, `then`, `else`, `elif`, `do`, `while`, `until`, `!`), `case <word> in`
// and case-arm pattern headers (`<pat>)` / `(<pat>)`), function definitions
// (`f() {`, `f () {`, `function f [()] {`), `coproc [NAME]`, and immediately
// following unquoted grouping prefixes (`(`, `)`, `{`, `}`, `!`) at command
// position while leaving quoted tokens and arguments intact.
func stripLeadingControlKeywords(tokens []shellToken) []shellToken {
	for len(tokens) > 0 {
		// Case arm pattern: `<pat> ) <cmd>...` (pattern token may be quoted).
		if len(tokens) > 2 && !tokens[1].quoted && tokens[1].val == ")" {
			tokens = tokens[2:]
			continue
		}
		if tokens[0].quoted {
			break
		}
		v := tokens[0].val
		if v == "case" && len(tokens) >= 3 && !tokens[2].quoted && tokens[2].val == "in" {
			tokens = tokens[3:]
			continue
		}
		if v == "coproc" {
			tokens = tokens[1:]
			if len(tokens) >= 2 && !tokens[0].quoted && isShellFuncName(tokens[0].val) && isCoprocCompoundStart(tokens[1]) {
				tokens = tokens[1:]
			}
			continue
		}
		if v == "function" && len(tokens) >= 2 {
			tokens = tokens[1:]
			if !tokens[0].quoted {
				tv := tokens[0].val
				if nameLen := shellFuncNamePrefixLen(tv); nameLen > 0 {
					if strings.HasPrefix(tv[nameLen:], "()") {
						if rest := tv[nameLen+2:]; rest == "" {
							tokens = tokens[1:]
						} else {
							tokens[0].val = rest
						}
						continue
					}
					if nameLen < len(tv) && (tv[nameLen] == '{' || tv[nameLen] == '(') {
						tokens[0].val = tv[nameLen:]
						continue
					}
				}
			}
			tokens = tokens[1:]
			if len(tokens) > 0 && !tokens[0].quoted && strings.HasPrefix(tokens[0].val, "()") {
				if rest := tokens[0].val[2:]; rest == "" {
					tokens = tokens[1:]
				} else {
					tokens[0].val = rest
				}
			}
			continue
		}
		nameLen := shellFuncNamePrefixLen(v)
		if nameLen > 0 && strings.HasPrefix(v[nameLen:], "()") {
			if rest := v[nameLen+2:]; rest == "" {
				tokens = tokens[1:]
			} else {
				tokens[0].val = rest
			}
			continue
		}
		if nameLen > 0 && nameLen == len(v) && len(tokens) >= 2 && !tokens[1].quoted && strings.HasPrefix(tokens[1].val, "()") {
			if rest := tokens[1].val[2:]; rest == "" {
				tokens = tokens[2:]
			} else {
				tokens = tokens[1:]
				tokens[0].val = rest
			}
			continue
		}
		if strings.HasPrefix(v, "(") {
			if closeIdx := strings.IndexByte(v, ')'); closeIdx > 0 {
				if closeIdx == len(v)-1 {
					if len(tokens) > 1 {
						tokens = tokens[1:]
						continue
					}
				} else {
					tokens[0].val = v[closeIdx+1:]
					continue
				}
			}
		}
		if len(tokens) > 1 && strings.HasSuffix(v, ")") && !strings.ContainsRune(v[:len(v)-1], '(') {
			tokens = tokens[1:]
			continue
		}
		if shellControlKeywords[v] {
			tokens = tokens[1:]
			continue
		}
		trimmed := strings.TrimLeft(v, "(){}! ")
		if trimmed == "" {
			tokens = tokens[1:]
			continue
		}
		if trimmed != v {
			tokens[0].val = trimmed
			continue
		}
		break
	}
	return tokens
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
}

// consumeEnvWrapperFlag advances past a single `env` flag (and its argument, if
// any) and returns any `-S`/`--split-string` payload extracted from it.
func consumeEnvWrapperFlag(tokens []string, idx int) (nextIdx int, payload string) {
	flag := tokens[idx]
	nextIdx = idx + 1
	if flag == "--split-string" {
		if nextIdx < len(tokens) {
			return nextIdx + 1, tokens[nextIdx]
		}
		return nextIdx, ""
	}
	if cut, ok := strings.CutPrefix(flag, "--split-string="); ok {
		return nextIdx, cut
	}
	if flag == "--unset" || flag == "--chdir" {
		if nextIdx < len(tokens) {
			return nextIdx + 1, ""
		}
		return nextIdx, ""
	}
	if strings.HasPrefix(flag, "--") || len(flag) <= 1 {
		return nextIdx, ""
	}
	hitSplit, consumesNext := scanShortFlagCluster(flag, "uCS", "S")
	if !hitSplit {
		if consumesNext && nextIdx < len(tokens) {
			return nextIdx + 1, ""
		}
		return nextIdx, ""
	}
	if consumesNext {
		if nextIdx < len(tokens) {
			return nextIdx + 1, tokens[nextIdx]
		}
		return nextIdx, ""
	}
	if sIdx := strings.IndexByte(flag[1:], 'S'); sIdx >= 0 {
		return nextIdx, flag[1+sIdx+1:]
	}
	return nextIdx, ""
}

// consumeWrapperFlags advances past leading env assignments and wrapper flags
// for a single wrapper binary, returning the next token index along with any
// captured env assignments and `env -S` payloads.
func consumeWrapperFlags(base string, tokens []string, i int) (int, []string, []string) {
	spec := wrapperFlagSpecs[base]
	var envVars []string
	var payloads []string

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
		if base == "env" {
			nextIdx, payload := consumeEnvWrapperFlag(tokens, i)
			if payload != "" {
				payloads = append(payloads, payload)
			}
			i = nextIdx
			continue
		}
		i++
		if spec.longFlagsWithArg[tok] {
			if i < len(tokens) {
				i++
			}
			continue
		}
		if _, consumesNext := scanShortFlagCluster(tok, spec.shortValueFlags, ""); consumesNext && i < len(tokens) {
			i++
		}
	}
	if spec.positionalPrefix > 0 && i+spec.positionalPrefix < len(tokens) {
		i += spec.positionalPrefix
	}
	return i, envVars, payloads
}

// unwrapCommandTokens strips leading KEY=VAL env assignments and common shell
// wrapper commands (`env`, `command`, `builtin`, `exec`, `sudo`, `time`,
// `noglob`, `nohup`, `nice`, `timeout`), returning the unwrapped binary, its
// args, all stripped env assignments, and any `env -S` split-string payloads.
func unwrapCommandTokens(tokens []string) (bin string, args []string, envVars []string, extraPayloads []string) {
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if isEnvAssignmentToken(tok) {
			envVars = append(envVars, tok)
			i++
			continue
		}
		base := commandBaseName(tok)
		if !shellWrapperBins[base] {
			return base, tokens[i+1:], envVars, extraPayloads
		}
		nextIdx, wrappedEnv, wrappedPayloads := consumeWrapperFlags(base, tokens, i+1)
		envVars = append(envVars, wrappedEnv...)
		extraPayloads = append(extraPayloads, wrappedPayloads...)
		i = nextIdx
	}
	return "", nil, envVars, extraPayloads
}

func extractSubshellPayload(bin string, args []string) (string, bool) {
	switch bin {
	case "cmd":
		for i := 0; i < len(args); i++ {
			lower := strings.ToLower(args[i])
			if lower == "/c" || lower == "/k" {
				if i+1 < len(args) {
					return strings.Join(args[i+1:], " "), true
				}
				return "", false
			}
			if (strings.HasPrefix(lower, "/c") || strings.HasPrefix(lower, "/k")) && len(args[i]) > 2 {
				rest := append([]string{args[i][2:]}, args[i+1:]...)
				return strings.Join(rest, " "), true
			}
		}
		return "", false

	case "pwsh", "powershell":
		for i := 0; i < len(args); i++ {
			lower := strings.ToLower(args[i])
			switch lower {
			case "-c", "-cmd", "-command", "/c", "/command":
				if i+1 < len(args) {
					return strings.Join(args[i+1:], " "), true
				}
				return "", false
			case "-file", "-f":
				return "", false
			case "-executionpolicy", "-ep", "-workingdirectory", "-wd", "-inputformat", "-outputformat":
				i++
			}
		}
		return "", false

	case "fish":
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "--" {
				return "", false
			}
			if arg == "-c" || arg == "--command" {
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			}
			if payload, ok := strings.CutPrefix(arg, "--command="); ok {
				return payload, true
			}
			if arg == "-o" || arg == "+o" || arg == "-C" || arg == "--init-command" ||
				arg == "-d" || arg == "--debug" || arg == "--debug-output" ||
				arg == "-p" || arg == "--profile" || arg == "--profile-startup" ||
				arg == "-f" || arg == "--features" {
				i++
				continue
			}
			if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 && strings.ContainsRune(arg[1:], 'c') {
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			}
		}
		return "", false

	default:
		// POSIX / Unix shells: sh, bash, zsh, dash, ksh, ash.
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
				_, consumesNext := scanShortFlagCluster("-"+arg[1:], "oO", "")
				if consumesNext {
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
}

func extractShellCommands(cmd string, depth int, out *[]parsedShellCmd) {
	if depth > maxShellRecursionDepth || len(*out) >= maxParsedShellCommands {
		return
	}
	if strings.TrimSpace(cmd) == "" {
		return
	}

	// 1. Recursively inspect command substitutions `$(...)`, `<(...)`, `>(...)`, and backticks.
	for _, sub := range extractCommandSubstitutions(cmd) {
		extractShellCommands(sub, depth+1, out)
		if len(*out) >= maxParsedShellCommands {
			return
		}
	}

	// 2. Split on unquoted command separators and unwrap each command segment.
	for _, seg := range splitShellSegments(cmd) {
		if len(*out) >= maxParsedShellCommands {
			return
		}
		cleanedSeg := stripSegmentGrouping(seg)
		if cleanedSeg == "" {
			continue
		}
		rawToks := tokenizeShellSegment(cleanedSeg)
		if len(rawToks) == 0 {
			continue
		}
		toks := stripLeadingControlKeywords(stripRedirectionTokens(rawToks))
		if len(toks) == 0 {
			continue
		}
		vals := make([]string, len(toks))
		for i, t := range toks {
			vals[i] = t.val
		}
		bin, args, envVars, extraPayloads := unwrapCommandTokens(vals)
		for _, payload := range extraPayloads {
			extractShellCommands(payload, depth+1, out)
		}
		if bin == "" {
			if len(envVars) > 0 && len(*out) < maxParsedShellCommands {
				*out = append(*out, parsedShellCmd{envVars: envVars})
			}
			continue
		}
		if bin == "eval" {
			evalArgs := args
			if len(evalArgs) > 0 && evalArgs[0] == "--" {
				evalArgs = evalArgs[1:]
			}
			if len(evalArgs) > 0 {
				extractShellCommands(strings.Join(evalArgs, " "), depth+1, out)
			}
		} else if subshellExecBins[bin] {
			if payload, ok := extractSubshellPayload(bin, args); ok {
				extractShellCommands(payload, depth+1, out)
			}
		}
		if len(*out) >= maxParsedShellCommands {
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
		*out = append(*out, pc)
	}
}

func parseGuardShellCommands(cmdStr string) []parsedShellCmd {
	var out []parsedShellCmd
	extractShellCommands(cmdStr, 0, &out)
	return out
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
	if sc.bin == "export" || sc.bin == "declare" || sc.bin == "typeset" || sc.bin == "readonly" || sc.bin == "local" {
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
			gitBase := resolveGitAddBaseDir(resolvedRoot, effectiveCwd, sc.gitWorkDirs, platform)
			addPaths := extractGitAddPaths(sc.gitSub, sc.gitArgs)
			var blocked []string
			for _, rawPath := range addPaths {
				stripped, anchoredToRoot := stripGitPathspecMagic(rawPath)
				if stripped == "" {
					continue
				}
				targetBase := gitBase
				if anchoredToRoot && resolvedRoot != "" {
					targetBase = resolvedRoot
				}
				cand := stripped
				if rel, inside, _ := resolveTargetRelativeToRepo(resolvedRoot, targetBase, stripped, platform); inside && rel != "" {
					cand = rel
				}
				if matcher.Match(cand) {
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

	// Rule 4 (protected_files — ALL sessions): block unapproved edits to bar.protected_files.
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

	// Rule 5 (Hard Ban #1): Lead never edits repo files or runs mutating git/PR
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
	if isShell {
		shellCmds = parseGuardShellCommands(extractShellCommand(input.ToolInput))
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
