// Package harnesses defines declarative specifications, OS-aware global path
// resolution, installation auto-detection, and deduplicated repository target
// computation for all supported AI coding harnesses.
package harnesses

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	// KitPluginName is the global plugin directory name used by Antigravity.
	KitPluginName = "stewardkit"

	// AntigravityMaxRuleBytes is Antigravity's maximum rule file size cap in bytes.
	AntigravityMaxRuleBytes = 24_000

	// AntigravityMaxSuggestedPrompts is the maximum suggested prompts allowed in Antigravity plugin.json.
	AntigravityMaxSuggestedPrompts = 3

	// GlobalKindPlugin identifies harnesses installed as a global plugin directory.
	GlobalKindPlugin = "plugin"
	// GlobalKindSkills identifies harnesses installed as global skill directories.
	GlobalKindSkills = "skills"

	// TargetKindRules identifies standard managed Markdown rule files.
	TargetKindRules = "rules"
	// TargetKindCopilotInstructions identifies Copilot's YAML-frontmatter instructions file.
	TargetKindCopilotInstructions = "copilot_instructions"
)

// AntigravityPluginAllowedKeys is the allowlist of top-level keys in Antigravity plugin.json.
var AntigravityPluginAllowedKeys = map[string]bool{
	"name":             true,
	"description":      true,
	"displayName":      true,
	"version":          true,
	"logo":             true,
	"suggestedPrompts": true,
	"author":           true,
	"homepage":         true,
	"repository":       true,
	"disabled":         true,
}

// ClaudePluginRequiredKeys is the set of required top-level keys in Claude Code .claude-plugin/plugin.json.
var ClaudePluginRequiredKeys = map[string]bool{
	"name": true,
}

// Spec holds declarative global and repository layout metadata for a coding harness.
type Spec struct {
	ID                  string
	DisplayName         string
	GlobalKind          string // GlobalKindPlugin or GlobalKindSkills
	GlobalDirRel        string
	GlobalAltDirRel     string // empty if none
	GlobalRulesRel      string // empty if none
	MaxRuleBytes        int    // 0 means uncapped
	SpecialistSkillsRel string // empty if none
}

// ResolvedPaths holds OS-aware global directories and rule file path for a harness.
type ResolvedPaths struct {
	GlobalDir           string
	GlobalAltDir        string   // empty if none
	GlobalRulesPath     string   // empty if none
	SpecialistSkillDirs []string // non-empty slice of global specialist skill directories
}

// GlobalTarget pairs a harness Spec with its resolved global filesystem paths.
type GlobalTarget struct {
	Spec  Spec
	Paths ResolvedPaths
}

// RepoTarget describes a managed instruction file inside a target repository.
type RepoTarget struct {
	RelPath   string
	Kind      string   // TargetKindRules or TargetKindCopilotInstructions
	Harnesses []string // deduplicated harnesses sharing this file
	MaxBytes  int      // 0 means uncapped
}

var canonicalSpecs = []Spec{
	{
		ID:                  "antigravity",
		DisplayName:         "Antigravity",
		GlobalKind:          GlobalKindPlugin,
		GlobalDirRel:        ".gemini/config/plugins/stewardkit",
		MaxRuleBytes:        AntigravityMaxRuleBytes,
		SpecialistSkillsRel: ".gemini/config/skills",
	},
	{
		ID:             "claude",
		DisplayName:    "Claude Code",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".claude/skills",
		GlobalRulesRel: ".claude/CLAUDE.md",
	},
	{
		ID:              "codex",
		DisplayName:     "OpenAI Codex",
		GlobalKind:      GlobalKindSkills,
		GlobalDirRel:    ".agents/skills",
		GlobalAltDirRel: ".codex/skills",
		GlobalRulesRel:  ".codex/AGENTS.md",
	},
	{
		ID:           "copilot",
		DisplayName:  "GitHub Copilot",
		GlobalKind:   GlobalKindSkills,
		GlobalDirRel: ".copilot/skills",
	},
	{
		ID:             "junie",
		DisplayName:    "JetBrains Junie",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".junie/skills",
		GlobalRulesRel: ".junie/AGENTS.md",
	},
	{
		ID:             "opencode",
		DisplayName:    "OpenCode",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/opencode/skills",
		GlobalRulesRel: ".config/opencode/AGENTS.md",
	},
	{
		ID:             "pi",
		DisplayName:    "Pi Coding Agent",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".pi/agent/skills",
		GlobalRulesRel: ".pi/agent/AGENTS.md",
	},
	{
		ID:             "qwen",
		DisplayName:    "Qwen Code",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".qwen/skills",
		GlobalRulesRel: ".qwen/QWEN.md",
	},
	{
		ID:             "deepseek",
		DisplayName:    "DeepSeek Harness",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".dsh/skills",
		GlobalRulesRel: ".dsh/AGENTS.md",
	},
	{
		ID:             "goose",
		DisplayName:    "Goose",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/goose/skills",
		GlobalRulesRel: ".config/goose/AGENTS.md",
	},
	{
		ID:             "hermes",
		DisplayName:    "Hermes Agent",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".hermes/skills",
		GlobalRulesRel: ".hermes/SOUL.md",
	},
	{
		ID:           "cursor",
		DisplayName:  "Cursor",
		GlobalKind:   GlobalKindSkills,
		GlobalDirRel: ".cursor/skills",
	},
	{
		ID:              "windsurf",
		DisplayName:     "Windsurf",
		GlobalKind:      GlobalKindSkills,
		GlobalDirRel:    ".codeium/windsurf/skills",
		GlobalAltDirRel: ".windsurf/skills",
		GlobalRulesRel:  ".codeium/windsurf/memories/global_rules.md",
	},
	{
		ID:             "gemini",
		DisplayName:    "Gemini CLI",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".gemini/skills",
		GlobalRulesRel: ".gemini/GEMINI.md",
	},
	{
		ID:           "cline",
		DisplayName:  "Cline",
		GlobalKind:   GlobalKindSkills,
		GlobalDirRel: ".cline/skills",
	},
	{
		ID:             "roo",
		DisplayName:    "Roo Code",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".roo/skills",
		GlobalRulesRel: ".roo/rules/stewardkit.md",
	},
	{
		ID:             "amp",
		DisplayName:    "Amp",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/amp/skills",
		GlobalRulesRel: ".config/amp/AGENTS.md",
	},
	{
		ID:             "kiro",
		DisplayName:    "Kiro",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".kiro/skills",
		GlobalRulesRel: ".kiro/steering/stewardkit.md",
	},
	{
		ID:             "factory",
		DisplayName:    "Factory Droid",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".factory/skills",
		GlobalRulesRel: ".factory/AGENTS.md",
	},
}

var specsByID = buildSpecsIndex(canonicalSpecs)

func buildSpecsIndex(specs []Spec) map[string]Spec {
	idx := make(map[string]Spec, len(specs))
	for _, s := range specs {
		idx[s.ID] = s
	}
	return idx
}

// CanonicalIDs returns all supported harness IDs in canonical order.
func CanonicalIDs() []string {
	ids := make([]string, len(canonicalSpecs))
	for i, s := range canonicalSpecs {
		ids[i] = s.ID
	}
	return ids
}

// AllSpecs returns a copy of all supported harness Specs in canonical order.
func AllSpecs() []Spec {
	return slices.Clone(canonicalSpecs)
}

// Lookup returns the declarative Spec for a harness ID.
func Lookup(id string) (Spec, bool) {
	s, ok := specsByID[id]
	return s, ok
}

// ResolvePaths resolves OS-aware global directories and rule file path for a harness ID.
func ResolvePaths(id string, opts config.ResolveOptions) (ResolvedPaths, error) {
	spec, ok := Lookup(id)
	if !ok {
		return ResolvedPaths{}, fmt.Errorf("unknown harness %q", id)
	}
	return ResolveSpecPaths(spec, opts)
}

// ResolveSpecPaths resolves OS-aware global directories and rule file path for a harness Spec.
//
//   - For opencode, goose, and amp:
//     - POSIX (platform != "windows"/"win32"): honors $XDG_CONFIG_HOME when set and absolute,
//       else falls back to <home>/.config/<harness>.
//     - Windows (platform == "windows"/"win32"): honors %APPDATA% (%APPDATA%/opencode for
//       OpenCode, %APPDATA%/Block/goose/config for Goose, %APPDATA%/amp for Amp), falling
//       back to <home>/.config/<harness>.
//     - When a custom HomeDir is passed with ambient env (opts.Env == nil), ambient env
//       values outside HomeDir are ignored so sandboxed --home calls never escape HomeDir.
//   - For hermes:
//     - Honors $HERMES_HOME when set and truly absolute, else falls back to <home>/.hermes,
//       resolving <base>/skills and <base>/SOUL.md.
//     - Enforces the same custom-home ambient containment rule.
//   - All other harnesses resolve relative to HomeDir.
func ResolveSpecPaths(spec Spec, opts config.ResolveOptions) (ResolvedPaths, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return ResolvedPaths{}, err
	}
	return resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env == nil, lookupEnv), nil
}

func resolveSpecPathsWithEnv(
	spec Spec,
	plat string,
	homePath string,
	customHome bool,
	ambientEnv bool,
	lookupEnv func(string) string,
) ResolvedPaths {
	switch spec.ID {
	case "opencode", "goose", "amp":
		var base string
		if isWindowsPlatform(plat) {
			appdata := strings.TrimSpace(lookupEnv("APPDATA"))
			useAppData := isTrulyAbsoluteEnvPath(appdata)
			if useAppData && ambientEnv && customHome && !isContainedInHome(appdata, homePath) {
				useAppData = false
			}
			if useAppData {
				if spec.ID == "goose" {
					base = joinPreservingRawSegments(appdata, []string{"Block", "goose", "config"})
				} else {
					base = joinPreservingRawSegments(appdata, []string{spec.ID})
				}
			} else {
				base = filepath.Join(homePath, ".config", spec.ID)
			}
		} else {
			xdg := strings.TrimSpace(lookupEnv("XDG_CONFIG_HOME"))
			useXDG := xdg != "" && !strings.ContainsRune(xdg, 0) && filepath.IsAbs(xdg)
			if useXDG && ambientEnv && customHome && !isContainedInHome(xdg, homePath) {
				useXDG = false
			}
			if useXDG {
				base = joinPreservingRawSegments(xdg, []string{spec.ID})
			} else {
				base = filepath.Join(homePath, ".config", spec.ID)
			}
		}
		globalDir := joinPreservingRawSegments(base, []string{"skills"})
		globalRules := joinPreservingRawSegments(base, []string{"AGENTS.md"})
		return ResolvedPaths{
			GlobalDir:           globalDir,
			GlobalRulesPath:     globalRules,
			SpecialistSkillDirs: []string{globalDir},
		}

	case "hermes":
		hermesHome := strings.TrimSpace(lookupEnv("HERMES_HOME"))
		var useHermesHome bool
		if isWindowsPlatform(plat) {
			useHermesHome = isTrulyAbsoluteEnvPath(hermesHome)
		} else {
			useHermesHome = hermesHome != "" && !strings.ContainsRune(hermesHome, 0) && filepath.IsAbs(hermesHome)
		}
		if useHermesHome && ambientEnv && customHome && !isContainedInHome(hermesHome, homePath) {
			useHermesHome = false
		}
		var base string
		if useHermesHome {
			base = hermesHome
		} else {
			base = filepath.Join(homePath, ".hermes")
		}
		globalDir := joinPreservingRawSegments(base, []string{"skills"})
		globalRules := joinPreservingRawSegments(base, []string{"SOUL.md"})
		return ResolvedPaths{
			GlobalDir:           globalDir,
			GlobalRulesPath:     globalRules,
			SpecialistSkillDirs: []string{globalDir},
		}
	}

	globalDir := filepath.Join(homePath, filepath.FromSlash(spec.GlobalDirRel))
	var globalAltDir string
	if spec.GlobalAltDirRel != "" {
		globalAltDir = filepath.Join(homePath, filepath.FromSlash(spec.GlobalAltDirRel))
	}
	var globalRulesPath string
	if spec.GlobalRulesRel != "" {
		globalRulesPath = filepath.Join(homePath, filepath.FromSlash(spec.GlobalRulesRel))
	}

	var specialistDirs []string
	switch {
	case spec.SpecialistSkillsRel != "":
		specialistDirs = []string{filepath.Join(homePath, filepath.FromSlash(spec.SpecialistSkillsRel))}
	case globalAltDir != "":
		specialistDirs = []string{globalDir, globalAltDir}
	default:
		specialistDirs = []string{globalDir}
	}

	return ResolvedPaths{
		GlobalDir:           globalDir,
		GlobalAltDir:        globalAltDir,
		GlobalRulesPath:     globalRulesPath,
		SpecialistSkillDirs: specialistDirs,
	}
}

// GlobalTargets resolves global paths for each requested harness ID, preserving
// input order and deduplicating repeated IDs.
func GlobalTargets(harnessIDs []string, opts config.ResolveOptions) ([]GlobalTarget, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return nil, err
	}
	targets := make([]GlobalTarget, 0, len(harnessIDs))
	seen := make(map[string]bool, len(harnessIDs))
	for _, rawID := range harnessIDs {
		id := strings.ToLower(strings.TrimSpace(rawID))
		spec, ok := Lookup(id)
		if !ok {
			return nil, fmt.Errorf("unknown harness %q", rawID)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		paths := resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env == nil, lookupEnv)
		targets = append(targets, GlobalTarget{Spec: spec, Paths: paths})
	}
	return targets, nil
}

// DetectGlobalHarnesses detects harnesses whose on-disk installation markers
// already exist. Never creates any directories and returns harness IDs in
// canonical Spec order.
func DetectGlobalHarnesses(opts config.ResolveOptions) ([]string, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return nil, err
	}
	detected := make([]string, 0)
	for _, spec := range canonicalSpecs {
		paths := resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env == nil, lookupEnv)
		if isHarnessInstalled(spec, paths) {
			detected = append(detected, spec.ID)
		}
	}
	return detected, nil
}

// RepoManagedTargets computes the deduplicated, deterministically ordered
// managed repository targets for cfg.Harnesses.
func RepoManagedTargets(cfg *config.Config) []RepoTarget {
	if cfg == nil || len(cfg.Harnesses) == 0 {
		return []RepoTarget{}
	}

	type targetEntry struct {
		kind      string
		harnesses []string
		maxBytes  int
	}
	entries := make(map[string]*targetEntry)
	order := make([]string, 0, 5)

	register := func(relPath, kind, harness string, maxBytes int) {
		existing, ok := entries[relPath]
		if !ok {
			entries[relPath] = &targetEntry{
				kind:      kind,
				harnesses: []string{harness},
				maxBytes:  maxBytes,
			}
			order = append(order, relPath)
			return
		}
		if !slices.Contains(existing.harnesses, harness) {
			existing.harnesses = append(existing.harnesses, harness)
		}
		if existing.maxBytes == 0 {
			existing.maxBytes = maxBytes
		} else if maxBytes > 0 && maxBytes < existing.maxBytes {
			existing.maxBytes = maxBytes
		}
	}

	for _, harness := range cfg.Harnesses {
		switch harness {
		case "antigravity":
			agFile := cfg.AntigravityFile
			if agFile == "" {
				agFile = "AGENTS.md"
			}
			register(agFile, TargetKindRules, "antigravity", AntigravityMaxRuleBytes)
		case "codex":
			register("AGENTS.md", TargetKindRules, "codex", 0)
		case "junie":
			register("AGENTS.md", TargetKindRules, "junie", 0)
			if cfg.JunieLegacyGuidelines {
				register(".junie/guidelines.md", TargetKindRules, "junie", 0)
			}
		case "claude":
			register("CLAUDE.md", TargetKindRules, "claude", 0)
		case "copilot":
			register(".github/copilot-instructions.md", TargetKindRules, "copilot", 0)
			register(".github/instructions/stewardkit.instructions.md", TargetKindCopilotInstructions, "copilot", 0)
		case "gemini":
			register("GEMINI.md", TargetKindRules, "gemini", 0)
		case "opencode", "pi", "qwen", "deepseek", "goose", "hermes",
			"cursor", "windsurf", "cline", "roo", "amp", "kiro", "factory":
			register("AGENTS.md", TargetKindRules, harness, 0)
		}
	}

	out := make([]RepoTarget, 0, len(order))
	for _, relPath := range order {
		entry := entries[relPath]
		out = append(out, RepoTarget{
			RelPath:   relPath,
			Kind:      entry.kind,
			Harnesses: entry.harnesses,
			MaxBytes:  entry.maxBytes,
		})
	}
	return out
}

func harnessRootDirs(spec Spec, paths ResolvedPaths) []string {
	switch spec.ID {
	case "antigravity":
		// GlobalDir is <home>/.gemini/config/plugins/stewardkit; require Antigravity-specific
		// subdirs so bare ~/.gemini or Gemini-CLI-only files do not trigger Antigravity.
		geminiRoot := fsutil.RawParentDir(fsutil.RawParentDir(fsutil.RawParentDir(paths.GlobalDir)))
		return []string{
			joinPreservingRawSegments(geminiRoot, []string{"config"}),
			joinPreservingRawSegments(geminiRoot, []string{"antigravity"}),
		}
	case "pi":
		// GlobalDir is <home>/.pi/agent/skills.
		return []string{fsutil.RawParentDir(fsutil.RawParentDir(paths.GlobalDir))}
	default:
		if paths.GlobalAltDir != "" {
			return []string{
				fsutil.RawParentDir(paths.GlobalAltDir),
				fsutil.RawParentDir(paths.GlobalDir),
			}
		}
		return []string{fsutil.RawParentDir(paths.GlobalDir)}
	}
}

func isHarnessInstalled(spec Spec, paths ResolvedPaths) bool {
	if spec.ID == "gemini" {
		geminiRoot := fsutil.RawParentDir(paths.GlobalDir)
		return dirExistsSafe(joinPreservingRawSegments(geminiRoot, []string{"skills"})) ||
			dirExistsSafe(joinPreservingRawSegments(geminiRoot, []string{"extensions"})) ||
			fileExistsSafe(joinPreservingRawSegments(geminiRoot, []string{"settings.json"})) ||
			fileExistsSafe(joinPreservingRawSegments(geminiRoot, []string{"GEMINI.md"}))
	}
	for _, rootDir := range harnessRootDirs(spec, paths) {
		if dirExistsSafe(rootDir) {
			return true
		}
	}
	return false
}

func dirExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func fileExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func isWindowsPlatform(plat string) bool {
	return plat == "windows" || plat == "win32"
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func splitPathSeparators(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || s[i] == '\\' {
			if i > start {
				parts = append(parts, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		parts = append(parts, s[start:])
	}
	return parts
}

func isTrulyAbsoluteEnvPath(val string) bool {
	if val == "" || strings.ContainsRune(val, 0) {
		return false
	}
	if strings.HasPrefix(val, "/") {
		return true
	}
	if len(val) >= 3 && isASCIIAlpha(val[0]) && val[1] == ':' && (val[2] == '\\' || val[2] == '/') {
		return true
	}
	if strings.HasPrefix(val, `\\`) {
		rest := val[2:]
		if rest == "" || rest[0] == '\\' || rest[0] == '/' {
			return false
		}
		parts := splitPathSeparators(rest)
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	}
	return false
}

func isContainedInHome(raw, homeResolved string) bool {
	expanded, err := config.ExpandUser(raw)
	if err != nil {
		return false
	}
	resolved, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return false
	}
	return fsutil.IsWithinRoot(homeResolved, resolved)
}

func joinPreservingRawSegments(base string, parts []string) string {
	if len(parts) == 0 {
		return base
	}
	sep := string(os.PathSeparator)
	tail := strings.Join(parts, sep)
	if base == "" {
		return tail
	}
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

func equalResolvedPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveHomeEnv(opts config.ResolveOptions) (plat, homePath string, customHome bool, lookupEnv func(string) string, err error) {
	plat = opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}

	rawRealHome, homeErr := os.UserHomeDir()
	if homeErr != nil && opts.HomeDir == "" {
		return "", "", false, nil, fmt.Errorf("unable to determine user home directory: %w", homeErr)
	}
	var realHome string
	if rawRealHome != "" {
		var resolveErr error
		realHome, resolveErr = fsutil.ResolveDirStrictCycles(rawRealHome)
		if resolveErr != nil {
			if opts.HomeDir == "" {
				return "", "", false, nil, fmt.Errorf("unable to resolve user home directory %s: %w", rawRealHome, resolveErr)
			}
			realHome = filepath.Clean(rawRealHome)
		}
	}

	if opts.HomeDir != "" {
		expanded, expErr := config.ExpandUser(opts.HomeDir)
		if expErr != nil {
			return "", "", false, nil, fmt.Errorf("unable to expand home directory %s: %w", opts.HomeDir, expErr)
		}
		homePath, err = fsutil.ResolveDirStrictCycles(expanded)
		if err != nil {
			return "", "", false, nil, fmt.Errorf("unable to resolve home directory %s: %w", opts.HomeDir, err)
		}
		customHome = realHome == "" || !equalResolvedPath(homePath, realHome)
	} else {
		homePath = realHome
		customHome = false
	}

	if opts.Env != nil {
		lookupEnv = func(k string) string { return opts.Env[k] }
	} else {
		lookupEnv = os.Getenv
	}
	return plat, homePath, customHome, lookupEnv, nil
}
