package detect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	startMarker       = "<!-- stewardkit:start -->"
	endMarker         = "<!-- stewardkit:end -->"
	maxSkillReadBytes = 65_536
)

var managedSkillNames = map[string]bool{
	"steward-init":        true,
	"steward-orchestrate": true,
	"steward-sweep":       true,
	"steward-intent-bar":  true,
}

// --- Managed marker scanner (exact 1:1 port of markers._scan_markers) ---

func parseFenceOpen(lineBody string) (byte, int, bool) {
	stripped := strings.TrimLeft(lineBody, " ")
	if len(lineBody)-len(stripped) > 3 || stripped == "" {
		return 0, 0, false
	}
	ch := stripped[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	run := 0
	for run < len(stripped) && stripped[run] == ch {
		run++
	}
	if run < 3 {
		return 0, 0, false
	}
	info := stripped[run:]
	if ch == '`' && strings.IndexByte(info, '`') >= 0 {
		return 0, 0, false
	}
	return ch, run, true
}

func isFenceClose(lineBody string, fenceChar byte, fenceLen int) bool {
	stripped := strings.TrimLeft(lineBody, " ")
	if len(lineBody)-len(stripped) > 3 || stripped == "" || stripped[0] != fenceChar {
		return false
	}
	run := 0
	for run < len(stripped) && stripped[run] == fenceChar {
		run++
	}
	if run < fenceLen {
		return false
	}
	return strings.Trim(stripped[run:], " \t") == ""
}

// scanHasManagedMarkers mirrors `bool(starts and ends)` from `markers._scan_markers(text)`,
// ignoring markers inside CommonMark fenced code blocks.
func scanHasManagedMarkers(text string) bool {
	var hasStart, hasEnd bool
	var inFence bool
	var fenceChar byte
	var fenceLen int

	for _, lineBody := range splitLinesNoEOL(text) {
		if inFence {
			if isFenceClose(lineBody, fenceChar, fenceLen) {
				inFence = false
			}
			continue
		}
		if fc, fl, ok := parseFenceOpen(lineBody); ok {
			inFence = true
			fenceChar = fc
			fenceLen = fl
			continue
		}
		trimmed := strings.Trim(lineBody, " \t")
		if trimmed == startMarker {
			hasStart = true
		} else if trimmed == endMarker {
			hasEnd = true
		}
	}
	return hasStart && hasEnd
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

// --- Harness detection (exact 1:1 port of harnesses.py) ---

type harnessSpec struct {
	id                  string
	globalDirRel        string
	globalAltDirRel     string
	specialistSkillsRel string
}

// orderedHarnessSpecs matches Python HARNESS_SPECS canonical order.
var orderedHarnessSpecs = []harnessSpec{
	{id: "antigravity", globalDirRel: ".gemini/config/plugins/stewardkit", specialistSkillsRel: ".gemini/config/skills"},
	{id: "claude", globalDirRel: ".claude/skills"},
	{id: "codex", globalDirRel: ".agents/skills", globalAltDirRel: ".codex/skills"},
	{id: "copilot", globalDirRel: ".copilot/skills"},
	{id: "junie", globalDirRel: ".junie/skills"},
	{id: "opencode", globalDirRel: ".config/opencode/skills"},
	{id: "pi", globalDirRel: ".pi/agent/skills"},
	{id: "qwen", globalDirRel: ".qwen/skills"},
	{id: "deepseek", globalDirRel: ".dsh/skills"},
	{id: "goose", globalDirRel: ".config/goose/skills"},
	{id: "hermes", globalDirRel: ".hermes/skills"},
	{id: "cursor", globalDirRel: ".cursor/skills"},
	{id: "windsurf", globalDirRel: ".codeium/windsurf/skills", globalAltDirRel: ".windsurf/skills"},
	{id: "gemini", globalDirRel: ".gemini/skills"},
	{id: "cline", globalDirRel: ".cline/skills"},
	{id: "roo", globalDirRel: ".roo/skills"},
	{id: "amp", globalDirRel: ".config/amp/skills"},
	{id: "kiro", globalDirRel: ".kiro/skills"},
	{id: "factory", globalDirRel: ".factory/skills"},
}

var harnessSpecByID = func() map[string]harnessSpec {
	m := make(map[string]harnessSpec, len(orderedHarnessSpecs))
	for _, s := range orderedHarnessSpecs {
		m[s.id] = s
	}
	return m
}()

type resolvedHarnessDirs struct {
	globalDir           string
	globalAltDir        string
	specialistSkillDirs []string
}

func isWindowsPlat(plat string) bool {
	return plat == "windows" || plat == "win32"
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isTrulyAbsoluteEnvPath(val string) bool {
	if val == "" || strings.ContainsRune(val, 0) {
		return false
	}
	if strings.HasPrefix(val, "/") {
		return true
	}
	if len(val) >= 3 && isASCIIAlphaByte(val[0]) && val[1] == ':' && (val[2] == '\\' || val[2] == '/') {
		return true
	}
	if strings.HasPrefix(val, `\\`) {
		rest := val[2:]
		if rest == "" || rest[0] == '\\' || rest[0] == '/' {
			return false
		}
		parts := strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '\\' })
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	}
	return false
}

func isEnvPathContainedInHome(raw, homeResolved string) bool {
	expanded, err := config.ExpandUser(raw)
	if err != nil {
		return false
	}
	resolved, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return false
	}
	return fsutil.IsWithinRoot(homeResolved, resolved)
}

func equalResolvedDir(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveHomeContext(opts config.ResolveOptions) (plat, homePath string, customHome bool, lookupEnv func(string) string) {
	plat = opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}

	var realHome string
	if rawHome, err := os.UserHomeDir(); err == nil && rawHome != "" {
		if resolved, rErr := fsutil.ResolveDirStrictCycles(rawHome); rErr == nil {
			realHome = resolved
		} else {
			realHome = filepath.Clean(rawHome)
		}
	}

	if opts.HomeDir != "" {
		expanded, err := config.ExpandUser(opts.HomeDir)
		if err == nil {
			if resolved, rErr := fsutil.ResolveDirStrictCycles(expanded); rErr == nil {
				homePath = resolved
			} else {
				homePath = filepath.Clean(expanded)
			}
		} else {
			homePath = filepath.Clean(opts.HomeDir)
		}
		customHome = realHome == "" || !equalResolvedDir(homePath, realHome)
	} else {
		homePath = realHome
		customHome = false
	}

	if opts.Env != nil {
		lookupEnv = func(k string) string { return opts.Env[k] }
	} else {
		lookupEnv = os.Getenv
	}
	return plat, homePath, customHome, lookupEnv
}

func resolveHarnessDirs(spec harnessSpec, opts config.ResolveOptions) resolvedHarnessDirs {
	plat, homePath, customHome, lookupEnv := resolveHomeContext(opts)

	if spec.id == "opencode" || spec.id == "goose" || spec.id == "amp" {
		var base string
		if isWindowsPlat(plat) {
			appdata := strings.TrimSpace(lookupEnv("APPDATA"))
			useApp := isTrulyAbsoluteEnvPath(appdata)
			if useApp && opts.Env == nil && customHome && !isEnvPathContainedInHome(appdata, homePath) {
				useApp = false
			}
			if useApp {
				if spec.id == "goose" {
					base = filepath.Join(appdata, "Block", "goose", "config")
				} else {
					base = filepath.Join(appdata, spec.id)
				}
			} else {
				base = filepath.Join(homePath, ".config", spec.id)
			}
		} else {
			xdg := strings.TrimSpace(lookupEnv("XDG_CONFIG_HOME"))
			useXDG := xdg != "" && !strings.ContainsRune(xdg, 0) && filepath.IsAbs(xdg)
			if useXDG && opts.Env == nil && customHome && !isEnvPathContainedInHome(xdg, homePath) {
				useXDG = false
			}
			if useXDG {
				base = filepath.Join(xdg, spec.id)
			} else {
				base = filepath.Join(homePath, ".config", spec.id)
			}
		}
		gdir := filepath.Join(base, "skills")
		return resolvedHarnessDirs{
			globalDir:           gdir,
			specialistSkillDirs: []string{gdir},
		}
	}

	if spec.id == "hermes" {
		hermesHome := strings.TrimSpace(lookupEnv("HERMES_HOME"))
		var useHermes bool
		if isWindowsPlat(plat) {
			useHermes = isTrulyAbsoluteEnvPath(hermesHome)
		} else {
			useHermes = hermesHome != "" && !strings.ContainsRune(hermesHome, 0) && filepath.IsAbs(hermesHome)
		}
		if useHermes && opts.Env == nil && customHome && !isEnvPathContainedInHome(hermesHome, homePath) {
			useHermes = false
		}
		var base string
		if useHermes {
			base = hermesHome
		} else {
			base = filepath.Join(homePath, ".hermes")
		}
		gdir := filepath.Join(base, "skills")
		return resolvedHarnessDirs{
			globalDir:           gdir,
			specialistSkillDirs: []string{gdir},
		}
	}

	gdir := filepath.Join(homePath, filepath.FromSlash(spec.globalDirRel))
	var altDir string
	if spec.globalAltDirRel != "" {
		altDir = filepath.Join(homePath, filepath.FromSlash(spec.globalAltDirRel))
	}
	var specDirs []string
	if spec.specialistSkillsRel != "" {
		specDirs = []string{filepath.Join(homePath, filepath.FromSlash(spec.specialistSkillsRel))}
	} else if altDir != "" {
		specDirs = []string{gdir, altDir}
	} else {
		specDirs = []string{gdir}
	}
	return resolvedHarnessDirs{
		globalDir:           gdir,
		globalAltDir:        altDir,
		specialistSkillDirs: specDirs,
	}
}

func dirExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func fileExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func isHarnessInstalled(spec harnessSpec, dirs resolvedHarnessDirs) bool {
	if spec.id == "gemini" {
		geminiRoot := filepath.Dir(dirs.globalDir)
		return dirExistsSafe(filepath.Join(geminiRoot, "skills")) ||
			dirExistsSafe(filepath.Join(geminiRoot, "extensions")) ||
			fileExistsSafe(filepath.Join(geminiRoot, "settings.json")) ||
			fileExistsSafe(filepath.Join(geminiRoot, "GEMINI.md"))
	}
	if spec.id == "antigravity" {
		// globalDir is <home>/.gemini/config/plugins/stewardkit -> parents[2] is <home>/.gemini
		geminiRoot := filepath.Dir(filepath.Dir(filepath.Dir(dirs.globalDir)))
		return dirExistsSafe(filepath.Join(geminiRoot, "config")) ||
			dirExistsSafe(filepath.Join(geminiRoot, "antigravity"))
	}
	if spec.id == "pi" {
		// globalDir is <home>/.pi/agent/skills -> parents[1] is <home>/.pi
		return dirExistsSafe(filepath.Dir(filepath.Dir(dirs.globalDir)))
	}
	if dirs.globalAltDir != "" {
		return dirExistsSafe(filepath.Dir(dirs.globalAltDir)) ||
			dirExistsSafe(filepath.Dir(dirs.globalDir))
	}
	return dirExistsSafe(filepath.Dir(dirs.globalDir))
}

func defaultDetectInstalledHarnesses(opts config.ResolveOptions) []string {
	detected := []string{}
	for _, spec := range orderedHarnessSpecs {
		dirs := resolveHarnessDirs(spec, opts)
		if isHarnessInstalled(spec, dirs) {
			detected = append(detected, spec.id)
		}
	}
	return detected
}

// --- Specialist skill counting (exact 1:1 port of skills.discover_skills(include_managed=False)) ---

func defaultCountSpecialistSkills(ctx context.Context, repoRoot string, opts config.ResolveOptions) int {
	// Match detect.py lines 519-531: try with repo_root config harnesses; on ConfigError, fall back to all harnesses.
	var harnessesToScan []string
	loadOpts := config.LoadOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	if cfg, err := config.Load(ctx, repoRoot, loadOpts); err == nil && cfg != nil && len(cfg.Harnesses) > 0 {
		allowed := make(map[string]bool, len(cfg.Harnesses))
		for _, h := range cfg.Harnesses {
			allowed[h] = true
		}
		for _, spec := range orderedHarnessSpecs {
			if allowed[spec.id] {
				harnessesToScan = append(harnessesToScan, spec.id)
			}
		}
	}
	if len(harnessesToScan) == 0 {
		harnessesToScan = make([]string, len(orderedHarnessSpecs))
		for i, spec := range orderedHarnessSpecs {
			harnessesToScan[i] = spec.id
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
		spec, ok := harnessSpecByID[hid]
		if !ok {
			continue
		}
		dirs := resolveHarnessDirs(spec, opts)
		for _, sdir := range dirs.specialistSkillDirs {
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
			children, err := os.ReadDir(sdir)
			if err != nil {
				continue
			}
			sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
			for _, child := range children {
				cname := child.Name()
				if strings.HasPrefix(cname, ".") || managedSkillNames[cname] {
					continue
				}
				childPath := filepath.Join(sdir, cname)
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

	return len(seenCanonical)
}

// readSkillTextBounded reads up to maxSkillReadBytes from a canonical regular file
// without blocking on FIFOs, matching skills._read_skill_text_bounded (truncating
// cleanly if a multi-byte UTF-8 sequence is split at the 64 KiB boundary).
func readSkillTextBounded(canonical string) (string, bool) {
	// canonical has already been resolved by ResolvePathStrictCycles; read via fsutil
	// bounded non-blocking helper first if within limit, or read prefix if larger.
	if text, err := fsutil.ReadRegularUTF8Bounded(canonical, maxSkillReadBytes); err == nil {
		return text, true
	}
	// If the skill file is larger than maxSkillReadBytes, read the first maxSkillReadBytes
	// safely (only after verifying regular file via fsutil.OpenInRoot on parent dir).
	parent := filepath.Dir(canonical)
	base := filepath.Base(canonical)
	f, err := fsutil.OpenInRoot(parent, base)
	if err != nil {
		return "", false
	}
	defer f.Close()

	buf := make([]byte, maxSkillReadBytes)
	total := 0
	for total < len(buf) {
		n, rErr := f.Read(buf[total:])
		total += n
		if rErr != nil {
			break
		}
	}
	data := buf[:total]
	if utf8.Valid(data) {
		return string(data), true
	}
	// Trim up to 3 trailing incomplete UTF-8 bytes if split at boundary.
	for trim := 1; trim <= 3 && trim < len(data); trim++ {
		if utf8.Valid(data[:len(data)-trim]) {
			return string(data[:len(data)-trim]), true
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

	flushBlock := func() {
		if currentKey != "" && blockStyle != "" {
			data[currentKey] = finalizeBlockScalar(blockLines, blockStyle)
		}
		blockStyle = ""
		blockLines = nil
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
			if data[currentKey] != "" {
				data[currentKey] = strings.TrimSpace(data[currentKey] + " " + trimmed)
			} else {
				data[currentKey] = trimmed
			}
			continue
		}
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
