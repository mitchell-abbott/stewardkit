package detect

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
)

const maxSkillReadBytes = 65_536

var managedSkillNames = map[string]bool{
	"steward-init":        true,
	"steward-orchestrate": true,
	"steward-sweep":       true,
	"steward-intent-bar":  true,
	"steward-simplify":    true,
}

func splitLinesNoEOL(s string) []string {
	if s == "" {
		return nil
	}
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' {
			lines = append(lines, s[start:i])
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			start = i + 1
		} else if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func dirExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func defaultDetectInstalledHarnesses(opts config.ResolveOptions) ([]string, error) {
	return harnesses.DetectGlobalHarnesses(opts)
}

// defaultCountSpecialistSkills mirrors `skills.discover_skills(include_managed=False)`.
// When `.stewardkit.toml` does not exist in repoRoot, it skips `config.Load` completely
// (avoiding redundant git subprocess probes on uninitialized repos) and scans all canonical
// harnesses. When `.stewardkit.toml` exists, it loads project config only (DisableLocal &
// DisableUser, bounded by GitDetectTimeout) and falls back to all harnesses on config error.
func defaultCountSpecialistSkills(ctx context.Context, repoRoot string, opts config.ResolveOptions) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	allSpecs := harnesses.AllSpecs()
	var harnessesToScan []string

	cfgPath := filepath.Join(repoRoot, config.ConfigFilename)
	if _, lstatErr := os.Lstat(cfgPath); lstatErr == nil {
		loadCtx, cancel := context.WithTimeout(ctx, GitDetectTimeout)
		cfg, err := config.Load(loadCtx, repoRoot, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
			HomeDir:      opts.HomeDir,
			Env:          opts.Env,
			Platform:     opts.Platform,
		})
		cancel()
		if err == nil && cfg != nil && len(cfg.Harnesses) > 0 {
			allowed := make(map[string]bool, len(cfg.Harnesses))
			for _, h := range cfg.Harnesses {
				allowed[h] = true
			}
			for _, spec := range allSpecs {
				if allowed[spec.ID] {
					harnessesToScan = append(harnessesToScan, spec.ID)
				}
			}
		}
	}
	if len(harnessesToScan) == 0 {
		harnessesToScan = make([]string, len(allSpecs))
		for i, spec := range allSpecs {
			harnessesToScan[i] = spec.ID
		}
	}

	seenCanonical := make(map[string]bool)

	validateDirEntry := func(entry string) bool {
		isLink, err := fsutil.IsSymlinkOrJunction(entry)
		if err != nil {
			return false
		}
		if isLink {
			if _, err := fsutil.ResolvePathStrictCycles(entry); err != nil {
				return false
			}
			if _, err := os.Stat(entry); err != nil {
				return false
			}
		}
		return dirExistsSafe(entry)
	}

	inspectSkillMD := func(skillMD, dirName string) {
		canonical, err := fsutil.ResolvePathStrictCycles(skillMD)
		if err != nil {
			return
		}
		info, err := os.Stat(canonical)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		key := canonical
		if runtime.GOOS == "windows" {
			key = strings.ToLower(canonical)
		}
		if seenCanonical[key] {
			return
		}
		text, ok := readSkillTextBounded(canonical)
		if !ok {
			return
		}
		name := dirName
		if fm := parseSkillFrontmatter(text); fm != nil {
			if rawName := strings.TrimSpace(fm["name"]); rawName != "" {
				name = rawName
			}
		}
		if managedSkillNames[dirName] || managedSkillNames[name] {
			return
		}
		seenCanonical[key] = true
	}

	probeSkillMD := func(parent string) string {
		cand := filepath.Join(parent, "SKILL.md")
		if _, err := os.Lstat(cand); err != nil {
			return ""
		}
		return cand
	}

	for _, hid := range harnessesToScan {
		spec, ok := harnesses.Lookup(hid)
		if !ok {
			continue
		}
		dirs, err := harnesses.ResolveSpecPaths(spec, opts)
		if err != nil {
			return 0, err
		}
		for _, sdir := range dirs.SpecialistSkillDirs {
			isLink, err := fsutil.IsSymlinkOrJunction(sdir)
			if err != nil {
				continue
			}
			if isLink {
				if _, err := fsutil.ResolvePathStrictCycles(sdir); err != nil {
					continue
				}
				if _, err := os.Stat(sdir); err != nil {
					continue
				}
			}
			if !dirExistsSafe(sdir) {
				continue
			}
			resolvedSdir, err := fsutil.ResolveDirStrictCycles(sdir)
			if err != nil {
				continue
			}
			children, err := os.ReadDir(resolvedSdir)
			if err != nil {
				continue
			}
			sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
			for _, child := range children {
				cname := child.Name()
				if strings.HasPrefix(cname, ".") || managedSkillNames[cname] {
					continue
				}
				childPath := filepath.Join(resolvedSdir, cname)
				if !validateDirEntry(childPath) {
					continue
				}
				if flatMD := probeSkillMD(childPath); flatMD != "" {
					inspectSkillMD(flatMD, cname)
					continue
				}
				grandchildren, err := os.ReadDir(childPath)
				if err != nil {
					continue
				}
				sort.Slice(grandchildren, func(i, j int) bool { return grandchildren[i].Name() < grandchildren[j].Name() })
				for _, gc := range grandchildren {
					gname := gc.Name()
					if strings.HasPrefix(gname, ".") || managedSkillNames[gname] {
						continue
					}
					gcPath := filepath.Join(childPath, gname)
					if !validateDirEntry(gcPath) {
						continue
					}
					if nestedMD := probeSkillMD(gcPath); nestedMD != "" {
						inspectSkillMD(nestedMD, gname)
					}
				}
			}
		}
	}

	return len(seenCanonical), nil
}

// isTruncatedUTF8Tail reports whether tail (1..3 bytes) is a valid incomplete
// leading RFC 3629 UTF-8 byte sequence (1:1 parity with skills._is_truncated_utf8_tail).
func isTruncatedUTF8Tail(tail []byte) bool {
	n := len(tail)
	if n < 1 || n > 3 {
		return false
	}
	lead := tail[0]
	var expected int
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		expected = 2
	case lead >= 0xE0 && lead <= 0xEF:
		expected = 3
	case lead >= 0xF0 && lead <= 0xF4:
		expected = 4
	default:
		return false
	}
	if n >= expected {
		return false
	}
	for _, b := range tail[1:] {
		if b < 0x80 || b > 0xBF {
			return false
		}
	}
	if n >= 2 {
		b1 := tail[1]
		if lead == 0xE0 && b1 < 0xA0 {
			return false
		}
		if lead == 0xED && b1 > 0x9F {
			return false
		}
		if lead == 0xF0 && b1 < 0x90 {
			return false
		}
		if lead == 0xF4 && b1 > 0x8F {
			return false
		}
	}
	return true
}

// readSkillTextBounded opens a canonical regular file non-blocking in a single open
// via fsutil.OpenInRoot and reads at most maxSkillReadBytes+1 bytes. Only when the
// file exceeds maxSkillReadBytes (genuine boundary truncation) may a trailing 1..3
// byte incomplete RFC 3629 UTF-8 sequence be trimmed; short or corrupted UTF-8 files
// are strictly rejected.
func readSkillTextBounded(canonical string) (string, bool) {
	parent := filepath.Dir(canonical)
	base := filepath.Base(canonical)
	f, err := fsutil.OpenInRoot(parent, base)
	if err != nil {
		return "", false
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSkillReadBytes+1))
	if err != nil {
		return "", false
	}

	truncated := len(raw) > maxSkillReadBytes
	data := raw
	if truncated {
		data = raw[:maxSkillReadBytes]
	}
	if utf8.Valid(data) {
		return string(data), true
	}
	if !truncated {
		return "", false
	}
	for trim := 1; trim <= 3 && trim <= len(data); trim++ {
		prefix := data[:len(data)-trim]
		tail := data[len(data)-trim:]
		if isTruncatedUTF8Tail(tail) && utf8.Valid(prefix) {
			return string(prefix), true
		}
	}
	return "", false
}

func parseSkillFrontmatter(text string) map[string]string {
	cleaned := strings.TrimPrefix(text, "\ufeff")
	lines := splitLinesNoEOL(cleaned)
	if len(lines) == 0 || strings.TrimRight(lines[0], " \t") != "---" {
		return nil
	}
	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t") == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return nil
	}
	data := make(map[string]string)
	var currentKey, blockStyle string
	var blockLines []string
	var contParts []string

	flushBlock := func() {
		if currentKey != "" && blockStyle != "" {
			data[currentKey] = finalizeBlockScalar(blockLines, blockStyle)
		}
		blockStyle = ""
		blockLines = nil
	}

	flushCont := func() {
		if currentKey != "" && len(contParts) > 0 {
			data[currentKey] = strings.TrimSpace(strings.Join(contParts, " "))
		}
		contParts = nil
	}

	for _, raw := range lines[1:endIdx] {
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		if blockStyle != "" {
			if strings.TrimSpace(raw) == "" || isIndented {
				blockLines = append(blockLines, raw)
				continue
			}
			flushBlock()
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isIndented && currentKey != "" {
			if len(contParts) == 0 && data[currentKey] != "" {
				contParts = append(contParts, data[currentKey])
			}
			contParts = append(contParts, trimmed)
			continue
		}
		flushCont()
		colonIdx := strings.IndexByte(raw, ':')
		if colonIdx < 0 {
			return nil
		}
		key := strings.TrimSpace(raw[:colonIdx])
		if key == "" {
			return nil
		}
		val := strings.TrimSpace(raw[colonIdx+1:])
		if val == ">" || val == ">-" || val == ">+" {
			data[key] = ""
			currentKey = key
			blockStyle = "folded"
			blockLines = nil
			continue
		}
		if val == "|" || val == "|-" || val == "|+" {
			data[key] = ""
			currentKey = key
			blockStyle = "literal"
			blockLines = nil
			continue
		}
		data[key] = unquoteYAMLScalar(val)
		currentKey = key
	}
	flushBlock()
	flushCont()
	return data
}

func unquoteYAMLScalar(val string) string {
	if len(val) >= 2 && val[0] == val[len(val)-1] {
		if val[0] == '\'' {
			inner := val[1 : len(val)-1]
			if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
				return val
			}
			return strings.ReplaceAll(inner, "''", "'")
		}
		if val[0] == '"' {
			var decoded string
			if err := json.Unmarshal([]byte(val), &decoded); err == nil {
				return decoded
			}
			return val[1 : len(val)-1]
		}
	}
	return val
}

func finalizeBlockScalar(lines []string, style string) string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	trimmed := lines[:end]
	if len(trimmed) == 0 {
		return ""
	}
	if style == "literal" {
		minIndent := -1
		for _, line := range trimmed {
			if strings.TrimSpace(line) == "" {
				continue
			}
			indent := len(line) - len(strings.TrimLeft(line, " \t"))
			if minIndent < 0 || indent < minIndent {
				minIndent = indent
			}
		}
		if minIndent < 0 {
			return ""
		}
		dedented := make([]string, len(trimmed))
		for i, line := range trimmed {
			if len(line) >= minIndent {
				dedented[i] = line[minIndent:]
			}
		}
		return strings.Trim(strings.Join(dedented, "\n"), "\n")
	}

	var paragraphs []string
	var cur []string
	for _, line := range trimmed {
		s := strings.TrimSpace(line)
		if s == "" {
			if len(cur) > 0 {
				paragraphs = append(paragraphs, strings.Join(cur, " "))
				cur = nil
			}
		} else {
			cur = append(cur, s)
		}
	}
	if len(cur) > 0 {
		paragraphs = append(paragraphs, strings.Join(cur, " "))
	}
	return strings.Join(paragraphs, "\n")
}
