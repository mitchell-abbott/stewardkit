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

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

const (
	// KitPluginName is the global plugin directory name used by Antigravity.
	KitPluginName = "maldrek"

	// AntigravityMaxRuleBytes is Antigravity's maximum rule file size cap in bytes.
	AntigravityMaxRuleBytes = 24_000

	// AntigravitySkillBodyWarnBytes is the advisory warning threshold in bytes for
	// SKILL.md Markdown bodies (excluding YAML frontmatter), giving 4,000 bytes of
	// headroom before Antigravity's 24,000-byte truncation limit.
	AntigravitySkillBodyWarnBytes = 20_000

	// AntigravityMaxSkillBodyBytes is Antigravity's maximum SKILL.md Markdown body
	// size cap in bytes (excluding YAML frontmatter), matching `agy plugin validate`.
	AntigravityMaxSkillBodyBytes = 24_000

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

// RepoTargetSpec declares a single managed repository instruction file for a harness Spec.
type RepoTargetSpec struct {
	RelPath      string // default repo-relative path (e.g., "AGENTS.md", "CLAUDE.md")
	Kind         string // TargetKindRules or TargetKindCopilotInstructions
	OptionalFlag string // optional config gate (e.g., "junie_legacy_guidelines")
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
	RepoTargets         []RepoTargetSpec
	ExtraRepoRuleRels   []string // additional unmanaged repo rule files recognized for detection & canonical-rules checks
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
		GlobalDirRel:        ".gemini/config/plugins/maldrek",
		MaxRuleBytes:        AntigravityMaxRuleBytes,
		SpecialistSkillsRel: ".gemini/config/skills",
		RepoTargets: []RepoTargetSpec{
			{RelPath: "AGENTS.md", Kind: TargetKindRules},
		},
	},
	{
		ID:             "claude",
		DisplayName:    "Claude Code",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".claude/skills",
		GlobalRulesRel: ".claude/CLAUDE.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "CLAUDE.md", Kind: TargetKindRules}},
	},
	{
		ID:              "codex",
		DisplayName:     "OpenAI Codex",
		GlobalKind:      GlobalKindSkills,
		GlobalDirRel:    ".agents/skills",
		GlobalAltDirRel: ".codex/skills",
		GlobalRulesRel:  ".codex/AGENTS.md",
		RepoTargets:     []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:           "copilot",
		DisplayName:  "GitHub Copilot",
		GlobalKind:   GlobalKindSkills,
		GlobalDirRel: ".copilot/skills",
		RepoTargets: []RepoTargetSpec{
			{RelPath: ".github/copilot-instructions.md", Kind: TargetKindRules},
			{RelPath: ".github/instructions/maldrek.instructions.md", Kind: TargetKindCopilotInstructions},
		},
	},
	{
		ID:             "junie",
		DisplayName:    "JetBrains Junie",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".junie/skills",
		GlobalRulesRel: ".junie/AGENTS.md",
		RepoTargets: []RepoTargetSpec{
			{RelPath: "AGENTS.md", Kind: TargetKindRules},
			{RelPath: ".junie/guidelines.md", Kind: TargetKindRules, OptionalFlag: "junie_legacy_guidelines"},
		},
	},
	{
		ID:             "opencode",
		DisplayName:    "OpenCode",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/opencode/skills",
		GlobalRulesRel: ".config/opencode/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "pi",
		DisplayName:    "Pi Coding Agent",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".pi/agent/skills",
		GlobalRulesRel: ".pi/agent/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "qwen",
		DisplayName:    "Qwen Code",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".qwen/skills",
		GlobalRulesRel: ".qwen/QWEN.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "deepseek",
		DisplayName:    "DeepSeek Harness",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".dsh/skills",
		GlobalRulesRel: ".dsh/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "goose",
		DisplayName:    "Goose",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/goose/skills",
		GlobalRulesRel: ".config/goose/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "hermes",
		DisplayName:    "Hermes Agent",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".hermes/skills",
		GlobalRulesRel: ".hermes/SOUL.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:                "cursor",
		DisplayName:       "Cursor",
		GlobalKind:        GlobalKindSkills,
		GlobalDirRel:      ".cursor/skills",
		RepoTargets:       []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
		ExtraRepoRuleRels: []string{".cursor/rules/maldrek.mdc"},
	},
	{
		ID:             "devin",
		DisplayName:    "Devin Desktop",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/devin/skills",
		GlobalRulesRel: ".config/devin/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:           "cline",
		DisplayName:  "Cline",
		GlobalKind:   GlobalKindSkills,
		GlobalDirRel: ".cline/skills",
		RepoTargets:  []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "amp",
		DisplayName:    "Amp",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".config/amp/skills",
		GlobalRulesRel: ".config/amp/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "kiro",
		DisplayName:    "Kiro",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".kiro/skills",
		GlobalRulesRel: ".kiro/steering/maldrek.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
	},
	{
		ID:             "factory",
		DisplayName:    "Factory Droid",
		GlobalKind:     GlobalKindSkills,
		GlobalDirRel:   ".factory/skills",
		GlobalRulesRel: ".factory/AGENTS.md",
		RepoTargets:    []RepoTargetSpec{{RelPath: "AGENTS.md", Kind: TargetKindRules}},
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

func cloneSpec(s Spec) Spec {
	s.RepoTargets = slices.Clone(s.RepoTargets)
	s.ExtraRepoRuleRels = slices.Clone(s.ExtraRepoRuleRels)
	return s
}

// AllSpecs returns a copy of all supported harness Specs in canonical order.
func AllSpecs() []Spec {
	out := make([]Spec, len(canonicalSpecs))
	for i, s := range canonicalSpecs {
		out[i] = cloneSpec(s)
	}
	return out
}

// Lookup returns the declarative Spec for a harness ID.
func Lookup(id string) (Spec, bool) {
	s, ok := specsByID[id]
	if !ok {
		return Spec{}, false
	}
	return cloneSpec(s), true
}

// ResolvePaths resolves OS-aware global directories and rule file path for a harness ID.
func ResolvePaths(id string, opts config.ResolveOptions) (ResolvedPaths, error) {
	spec, ok := Lookup(id)
	if !ok {
		return ResolvedPaths{}, fmt.Errorf("unknown harness %q", prescreens.RedactSecretsInText(id))
	}
	return ResolveSpecPaths(spec, opts)
}

// ResolveSpecPaths resolves OS-aware global directories and rule file path for a harness Spec.
//
//   - For opencode, goose, amp, and devin:
//   - POSIX (platform != "windows"/"win32"): honors $XDG_CONFIG_HOME when set and absolute,
//     else falls back to <home>/.config/<harness>.
//   - Windows (platform == "windows"/"win32"): honors %APPDATA% (%APPDATA%/opencode for
//     OpenCode, %APPDATA%/Block/goose/config for Goose, %APPDATA%/amp for Amp,
//     %APPDATA%/devin for Devin Desktop), falling back to <home>/.config/<harness>.
//   - When a custom HomeDir is passed with ambient env (opts.Env == nil), ambient env
//     values outside HomeDir are ignored so sandboxed --home calls never escape HomeDir.
//   - For hermes:
//   - Honors $HERMES_HOME when set and truly absolute, else falls back to <home>/.hermes,
//     resolving <base>/skills and <base>/SOUL.md.
//   - Enforces the same custom-home ambient containment rule.
//   - All other harnesses resolve relative to HomeDir.
func ResolveSpecPaths(spec Spec, opts config.ResolveOptions) (ResolvedPaths, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return ResolvedPaths{}, err
	}
	return resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env, lookupEnv), nil
}

func resolveSpecPathsWithEnv(
	spec Spec,
	plat string,
	homePath string,
	customHome bool,
	env map[string]string,
	lookupEnv func(string) string,
) ResolvedPaths {
	switch spec.ID {
	case "opencode", "goose", "amp", "devin":
		var base string
		if fsutil.IsWindowsPlatform(plat) {
			appdata := strings.TrimSpace(lookupEnv("APPDATA"))
			useAppData := isAbsoluteEnvPathForOS(appdata, plat)
			if useAppData && customHome && !isContainedInHomeWithEnv(appdata, homePath, env, plat) {
				useAppData = false
			}
			if useAppData {
				if spec.ID == "goose" {
					base = filepath.Join(appdata, "Block", "goose", "config")
				} else {
					base = filepath.Join(appdata, spec.ID)
				}
			} else {
				base = filepath.Join(homePath, ".config", spec.ID)
			}
		} else {
			xdg := strings.TrimSpace(lookupEnv("XDG_CONFIG_HOME"))
			useXDG := isAbsoluteEnvPathForOS(xdg, plat) ||
				(runtime.GOOS == "windows" && isAbsoluteEnvPathForOS(xdg, "windows"))
			if useXDG && customHome && !isContainedInHomeWithEnv(xdg, homePath, env, plat) {
				useXDG = false
			}
			if useXDG {
				base = filepath.Join(xdg, spec.ID)
			} else {
				base = filepath.Join(homePath, ".config", spec.ID)
			}
		}
		globalDir := filepath.Join(base, "skills")
		globalRules := filepath.Join(base, "AGENTS.md")
		return ResolvedPaths{
			GlobalDir:           globalDir,
			GlobalRulesPath:     globalRules,
			SpecialistSkillDirs: []string{globalDir},
		}

	case "hermes":
		hermesHome := strings.TrimSpace(lookupEnv("HERMES_HOME"))
		useHermesHome := isAbsoluteEnvPathForOS(hermesHome, plat) ||
			(!fsutil.IsWindowsPlatform(plat) && runtime.GOOS == "windows" && isAbsoluteEnvPathForOS(hermesHome, "windows"))
		if useHermesHome && customHome && !isContainedInHomeWithEnv(hermesHome, homePath, env, plat) {
			useHermesHome = false
		}
		var base string
		if useHermesHome {
			base = hermesHome
		} else {
			base = filepath.Join(homePath, ".hermes")
		}
		globalDir := filepath.Join(base, "skills")
		globalRules := filepath.Join(base, "SOUL.md")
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
			return nil, fmt.Errorf("unknown harness %q", prescreens.RedactSecretsInText(rawID))
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		paths := resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env, lookupEnv)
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
		paths := resolveSpecPathsWithEnv(spec, plat, homePath, customHome, opts.Env, lookupEnv)
		if isHarnessInstalled(spec, paths, homePath) {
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
		spec, ok := specsByID[harness]
		if !ok {
			continue
		}
		for _, rt := range spec.RepoTargets {
			if rt.OptionalFlag == "junie_legacy_guidelines" && !cfg.JunieLegacyGuidelines {
				continue
			}
			relPath := rt.RelPath
			register(relPath, rt.Kind, spec.ID, spec.MaxRuleBytes)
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

// AllRepoRuleCandidates returns the deterministic, deduplicated, repo-relative
// list of all managed repository rule files (including optional legacy targets
// such as .junie/guidelines.md) plus all ExtraRepoRuleRels across every
// canonical harness Spec in canonical order.
func AllRepoRuleCandidates() []string {
	allCfg := &config.Config{
		Harnesses:             CanonicalIDs(),
		JunieLegacyGuidelines: true,
	}
	seen := make(map[string]bool, 8)
	out := make([]string, 0, 8)
	add := func(rel string) {
		if rel == "" || seen[rel] {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}
	for _, target := range RepoManagedTargets(allCfg) {
		add(target.RelPath)
	}
	for _, spec := range canonicalSpecs {
		for _, extra := range spec.ExtraRepoRuleRels {
			add(extra)
		}
	}
	return out
}

func harnessRootDirs(spec Spec, paths ResolvedPaths, homePath string) []string {
	switch spec.ID {
	case "antigravity":
		// GlobalDir is <home>/.gemini/config/plugins/maldrek; require Antigravity-specific
		// subdirs so bare ~/.gemini or Gemini-CLI-only files do not trigger Antigravity.
		geminiRoot := filepath.Dir(filepath.Dir(filepath.Dir(paths.GlobalDir)))
		return []string{
			filepath.Join(geminiRoot, "config"),
			filepath.Join(geminiRoot, "antigravity"),
		}
	case "devin":
		return []string{
			filepath.Dir(paths.GlobalDir),
			filepath.Join(homePath, ".devin"),
			filepath.Join(homePath, ".windsurf"),
			filepath.Join(homePath, ".codeium", "windsurf"),
		}
	case "pi":
		// GlobalDir is <home>/.pi/agent/skills.
		return []string{filepath.Dir(filepath.Dir(paths.GlobalDir))}
	default:
		if paths.GlobalAltDir != "" {
			return []string{
				filepath.Dir(paths.GlobalAltDir),
				filepath.Dir(paths.GlobalDir),
			}
		}
		return []string{filepath.Dir(paths.GlobalDir)}
	}
}

func isHarnessInstalled(spec Spec, paths ResolvedPaths, homePath string) bool {
	for _, rootDir := range harnessRootDirs(spec, paths, homePath) {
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

func isAbsoluteEnvPathForOS(raw, plat string) bool {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return false
	}
	if fsutil.IsWindowsPlatform(plat) {
		if len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/') &&
			((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) {
			return true
		}
		if len(raw) >= 5 && (strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//")) {
			rest := strings.ReplaceAll(raw[2:], "/", `\`)
			parts := strings.Split(rest, `\`)
			return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
		}
		return false
	}
	return strings.HasPrefix(raw, "/")
}

func isContainedInHomeWithEnv(raw, homeResolved string, env map[string]string, plat string) bool {
	expanded, err := config.ExpandUserWithEnv(raw, env, plat)
	if err != nil {
		return false
	}
	resolved, err := fsutil.ResolveExistingPrefix(expanded)
	if err != nil {
		return false
	}
	return fsutil.IsWithinRoot(homeResolved, resolved)
}

func equalResolvedPath(a, b, plat string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if fsutil.IsWindowsPlatform(plat) {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveHomeEnv(opts config.ResolveOptions) (plat, homePath string, customHome bool, lookupEnv func(string) string, err error) {
	plat = opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}

	var rawRealHome string
	if opts.Env == nil {
		var homeErr error
		rawRealHome, homeErr = os.UserHomeDir()
		if homeErr != nil && opts.HomeDir == "" {
			return "", "", false, nil, fmt.Errorf("unable to determine user home directory: %w", homeErr)
		}
	} else {
		rawRealHome = config.LookupEnvHome(opts.Env, plat)
		if rawRealHome == "" && opts.HomeDir == "" {
			var homeErr error
			rawRealHome, homeErr = os.UserHomeDir()
			if homeErr != nil {
				return "", "", false, nil, fmt.Errorf("unable to determine user home directory: %w", homeErr)
			}
		}
	}
	var realHome string
	if rawRealHome != "" {
		var resolveErr error
		realHome, resolveErr = fsutil.ResolveExistingPrefix(rawRealHome)
		if resolveErr != nil {
			if opts.HomeDir == "" {
				return "", "", false, nil, fmt.Errorf("unable to resolve user home directory %s: %w", rawRealHome, resolveErr)
			}
			realHome = filepath.Clean(rawRealHome)
		}
	}

	if opts.HomeDir != "" {
		expanded, expErr := config.ExpandUserWithEnv(opts.HomeDir, opts.Env, plat)
		if expErr != nil {
			return "", "", false, nil, fmt.Errorf("unable to expand home directory %s: %w", opts.HomeDir, expErr)
		}
		homePath, err = fsutil.ResolveExistingPrefix(expanded)
		if err != nil {
			return "", "", false, nil, fmt.Errorf("unable to resolve home directory %s: %w", opts.HomeDir, err)
		}
		if opts.Env == nil {
			customHome = realHome == "" || !equalResolvedPath(homePath, realHome, plat)
		} else {
			customHome = realHome != "" && !equalResolvedPath(homePath, realHome, plat)
		}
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
