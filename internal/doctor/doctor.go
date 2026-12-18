// Package doctor implements StewardKit's structured environment, manifest,
// global-install, specialist, config, repo-sync, git-hygiene, test-parity,
// doc-reader, and nits-hygiene diagnostics with 1:1 parity to StewardKit v0.9.0.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
	"github.com/mitchell-abbott/stewardkit/internal/version"
)

const (
	// NitsArchiveWarnThreshold is the resolved/closed nit count at which
	// nits_hygiene emits an advisory WARN suggesting `stewardkit nits archive`.
	NitsArchiveWarnThreshold = 10

	// maxManifestReadBytes bounds manifest, rules/AGENTS.md, and SKILL.md reads (4 MiB).
	maxManifestReadBytes int64 = 4 << 20
)

// DiskUsageFunc returns available free disk space in GiB for path.
type DiskUsageFunc func(path string) (float64, error)

// DoctorOptions configures RunDoctor execution.
type DoctorOptions struct {
	HomeDir                 string
	KitRoot                 string
	MinFreeGB               *float64
	DiskUsageFn             DiskUsageFunc
	AllowMissingSpecialists bool
	CacheDirOverride        string
	Now                     *time.Time
	Env                     map[string]string
	Platform                string
}

// DoctorReport is the structured diagnostic report returned by RunDoctor.
type DoctorReport struct {
	OK                bool                 `json:"ok"`
	Mode              string               `json:"mode"`
	Profile           string               `json:"profile"`
	OrchestrationMode string               `json:"orchestration_mode"`
	RepoRoot          string               `json:"repo"`
	Checks            []checks.CheckResult `json:"checks"`
}

// DoctorJSONPayload is the canonical JSON structure emitted by `stewardkit doctor --json`.
type DoctorJSONPayload struct {
	OK                bool                 `json:"ok"`
	Mode              string               `json:"mode"`
	Profile           string               `json:"profile"`
	OrchestrationMode string               `json:"orchestration_mode"`
	Repo              string               `json:"repo"`
	Checks            []checks.CheckResult `json:"checks"`
}

// ToJSONPayload converts a DoctorReport into its JSON-serializable payload with
// a guaranteed non-nil Checks slice (so empty checks serialize as `[]`, never `null`).
func (r *DoctorReport) ToJSONPayload() DoctorJSONPayload {
	if r == nil {
		return DoctorJSONPayload{
			Checks: []checks.CheckResult{},
		}
	}
	outChecks := make([]checks.CheckResult, len(r.Checks))
	copy(outChecks, r.Checks)
	return DoctorJSONPayload{
		OK:                r.OK,
		Mode:              r.Mode,
		Profile:           r.Profile,
		OrchestrationMode: r.OrchestrationMode,
		Repo:              r.RepoRoot,
		Checks:            outChecks,
	}
}

// HasFailures reports whether any diagnostic check returned StatusFail.
func HasFailures(results []checks.CheckResult) bool {
	return checks.HasFailures(results)
}

// MatchesBlockedStagedGlob reports whether pathStr is blocked by ordered
// gitignore-style patterns (supporting '!' negations with last-match-wins).
func MatchesBlockedStagedGlob(pathStr string, patterns []string) bool {
	return gitutil.MatchesBlockedStagedGlob(pathStr, patterns)
}

func checkRuntime() checks.CheckResult {
	return checks.CheckResult{
		Name:   "runtime",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("stewardkit %s (%s %s/%s)", version.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH),
	}
}

// CheckDiskSpace checks available disk space for repoRoot using cfg.Hygiene settings.
func CheckDiskSpace(repoRoot string, cfg *config.Config) checks.CheckResult {
	return CheckDiskSpaceWithOptions(repoRoot, cfg, nil, nil)
}

// CheckDiskSpaceWithOptions checks available disk space with optional CLI
// threshold override and injectable DiskUsageFunc for deterministic testing.
func CheckDiskSpaceWithOptions(
	repoRoot string,
	cfg *config.Config,
	minFreeGBOverride *float64,
	diskUsageFn DiskUsageFunc,
) checks.CheckResult {
	if cfg == nil {
		defaultCfg, _ := config.DefaultConfigForProfile("standard")
		cfg = defaultCfg
	}

	var threshold float64
	if minFreeGBOverride != nil {
		threshold = *minFreeGBOverride
		if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold < 0 {
			return checks.CheckResult{
				Name:   "disk_space",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"invalid min_free_disk_gb override: %v (must be a finite number >= 0)",
					threshold,
				),
			}
		}
	} else {
		threshold = cfg.Hygiene.MinFreeDiskGB
		if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold < 0 {
			return checks.CheckResult{
				Name:   "disk_space",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"invalid min_free_disk_gb override: %v (must be a finite number >= 0)",
					threshold,
				),
			}
		}
	}

	if threshold == 0 {
		return checks.CheckResult{
			Name:   "disk_space",
			Status: checks.StatusPass,
			Detail: "disk space threshold disabled (min_free_disk_gb = 0)",
		}
	}

	configuredPath := cfg.Hygiene.DiskCheckPath
	var target string
	if configuredPath != "" {
		isTrustedOverride := slices.Contains(cfg.LocalOverrides, "hygiene.disk_check_path") ||
			slices.Contains(cfg.UserOverrides, "hygiene.disk_check_path")
		expandedPath, expErr := config.ExpandUser(configuredPath)
		if !isTrustedOverride {
			if expErr != nil ||
				fsutil.IsAnchoredPath(configuredPath) ||
				fsutil.IsAnchoredPath(expandedPath) ||
				strings.HasPrefix(configuredPath, "~") {
				return checks.CheckResult{
					Name:   "disk_space",
					Status: checks.StatusWarn,
					Detail: fmt.Sprintf(
						"ignoring external hygiene.disk_check_path (%s) from shared %s; set external host paths in %s",
						pythonRepr(configuredPath),
						config.ConfigFilename,
						config.LocalConfigFilename,
					),
				}
			}
			contained, cerr := fsutil.EnsureContained(repoRoot, expandedPath)
			if cerr != nil {
				return checks.CheckResult{
					Name:   "disk_space",
					Status: checks.StatusWarn,
					Detail: fmt.Sprintf(
						"ignoring external hygiene.disk_check_path (%s) from shared %s; set external host paths in %s",
						pythonRepr(configuredPath),
						config.ConfigFilename,
						config.LocalConfigFilename,
					),
				}
			}
			target = contained
		} else {
			if expErr != nil {
				return checks.CheckResult{
					Name:   "disk_space",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("unable to inspect disk space for %s: %v", configuredPath, expErr),
				}
			}
			if fsutil.IsAnchoredPath(expandedPath) {
				target = expandedPath
			} else {
				target = filepath.Join(repoRoot, expandedPath)
			}
		}

		if _, statErr := os.Stat(target); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return checks.CheckResult{
					Name:   "disk_space",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("configured disk_check_path does not exist: %s", target),
				}
			}
			return checks.CheckResult{
				Name:   "disk_space",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to inspect disk space for %s: %v", target, statErr),
			}
		}
	} else {
		if _, statErr := os.Stat(repoRoot); statErr == nil {
			target = repoRoot
		} else if cwd, cwdErr := os.Getwd(); cwdErr == nil {
			target = cwd
		} else {
			target = repoRoot
		}
	}

	usageFn := diskUsageFn
	if usageFn == nil {
		usageFn = freeDiskGB
	}
	freeGB, err := usageFn(target)
	if err != nil {
		return checks.CheckResult{
			Name:   "disk_space",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect disk space for %s: %v", target, err),
		}
	}

	loc := ""
	if configuredPath != "" {
		loc = " on " + target
	}
	threshLabel := formatGeneralFloat(threshold)
	if freeGB >= threshold {
		return checks.CheckResult{
			Name:   "disk_space",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("%.1f GB free%s (threshold %s GB)", freeGB, loc, threshLabel),
		}
	}
	return checks.CheckResult{
		Name:   "disk_space",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("%.1f GB free%s is below required %s GB", freeGB, loc, threshLabel),
	}
}

// ValidateKitManifests validates plugin.json, .claude-plugin/plugin.json,
// rules/AGENTS.md (no YAML frontmatter, <= 24,000 bytes), and every
// skills/<name>/SKILL.md inside kitRoot, returning all schema/read errors.
func ValidateKitManifests(kitRoot string) []string {
	errs := []string{}

	// 1. Antigravity plugin.json
	pluginJSON := filepath.Join(kitRoot, "plugin.json")
	if !isRegularFileFollowingSymlinks(pluginJSON) {
		errs = append(errs, "missing plugin.json")
	} else {
		rawText, readErr := readRegularUTF8FollowingSymlinks(pluginJSON, maxManifestReadBytes)
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("invalid plugin.json: %v", readErr))
		} else {
			var decoded any
			if jerr := json.Unmarshal([]byte(rawText), &decoded); jerr != nil {
				errs = append(errs, fmt.Sprintf("invalid plugin.json: %v", jerr))
			} else if data, ok := decoded.(map[string]any); !ok {
				errs = append(errs, "plugin.json must be a JSON object")
			} else {
				var unknown []string
				for k := range data {
					if !harnesses.AntigravityPluginAllowedKeys[k] {
						unknown = append(unknown, k)
					}
				}
				sort.Strings(unknown)
				if len(unknown) > 0 {
					errs = append(errs, fmt.Sprintf("plugin.json has disallowed key(s): %s", strings.Join(unknown, ", ")))
				}
				if name, ok := data["name"].(string); !ok || strings.TrimSpace(name) == "" {
					errs = append(errs, "plugin.json missing non-empty 'name'")
				}
				if desc, ok := data["description"].(string); !ok || strings.TrimSpace(desc) == "" {
					errs = append(errs, "plugin.json missing non-empty 'description'")
				}
				if rawPrompts, hasPrompts := data["suggestedPrompts"]; hasPrompts {
					prompts, ok := rawPrompts.([]any)
					if !ok {
						errs = append(errs, "plugin.json 'suggestedPrompts' must be a list")
					} else if len(prompts) > harnesses.AntigravityMaxSuggestedPrompts {
						errs = append(errs, fmt.Sprintf(
							"plugin.json has %d suggestedPrompts (max %d)",
							len(prompts),
							harnesses.AntigravityMaxSuggestedPrompts,
						))
					}
				}
			}
		}
	}

	// 2. Claude .claude-plugin/plugin.json
	claudeJSON := filepath.Join(kitRoot, ".claude-plugin", "plugin.json")
	if !isRegularFileFollowingSymlinks(claudeJSON) {
		errs = append(errs, "missing .claude-plugin/plugin.json")
	} else {
		rawText, readErr := readRegularUTF8FollowingSymlinks(claudeJSON, maxManifestReadBytes)
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("invalid .claude-plugin/plugin.json: %v", readErr))
		} else {
			var decoded any
			if jerr := json.Unmarshal([]byte(rawText), &decoded); jerr != nil {
				errs = append(errs, fmt.Sprintf("invalid .claude-plugin/plugin.json: %v", jerr))
			} else if cdata, ok := decoded.(map[string]any); !ok {
				errs = append(errs, ".claude-plugin/plugin.json must be a JSON object")
			} else {
				reqKeys := make([]string, 0, len(harnesses.ClaudePluginRequiredKeys))
				for k := range harnesses.ClaudePluginRequiredKeys {
					reqKeys = append(reqKeys, k)
				}
				sort.Strings(reqKeys)
				for _, key := range reqKeys {
					if val, ok := cdata[key].(string); !ok || strings.TrimSpace(val) == "" {
						errs = append(errs, fmt.Sprintf(".claude-plugin/plugin.json missing non-empty '%s'", key))
					}
				}

				skillsVal, hasSkills := cdata["skills"]
				if !hasSkills || skillsVal == nil {
					errs = append(errs, ".claude-plugin/plugin.json missing 'skills'")
				} else {
					var skillEntries []string
					switch sv := skillsVal.(type) {
					case string:
						if strings.TrimSpace(sv) == "" {
							errs = append(errs, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings")
						} else {
							skillEntries = append(skillEntries, strings.TrimSpace(sv))
						}
					case []any:
						valid := len(sv) > 0
						for _, item := range sv {
							s, ok := item.(string)
							if !ok || strings.TrimSpace(s) == "" {
								valid = false
								break
							}
							skillEntries = append(skillEntries, strings.TrimSpace(s))
						}
						if !valid {
							skillEntries = nil
							errs = append(errs, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings")
						}
					default:
						errs = append(errs, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings")
					}

					resolvedKit, kitErr := fsutil.ResolvePathStrictCycles(kitRoot)
					if kitErr != nil {
						resolvedKit = filepath.Clean(kitRoot)
					}
					for _, entry := range skillEntries {
						if fsutil.IsAnchoredPath(entry) {
							errs = append(errs, fmt.Sprintf(
								".claude-plugin/plugin.json 'skills' path must be relative: %s",
								pythonRepr(entry),
							))
							continue
						}
						candidate := joinPreservingRaw(resolvedKit, entry)
						resolvedEntry, rerr := fsutil.ResolvePathStrictCycles(candidate)
						if rerr != nil {
							errs = append(errs, fmt.Sprintf(
								".claude-plugin/plugin.json 'skills' path cannot be resolved (%s): %v",
								pythonRepr(entry),
								rerr,
							))
							continue
						}
						if !fsutil.IsWithinRoot(resolvedKit, resolvedEntry) {
							errs = append(errs, fmt.Sprintf(
								".claude-plugin/plugin.json 'skills' path escapes kit root: %s",
								pythonRepr(entry),
							))
						} else if _, serr := os.Stat(resolvedEntry); serr != nil {
							errs = append(errs, fmt.Sprintf(
								".claude-plugin/plugin.json 'skills' path does not exist: %s",
								pythonRepr(entry),
							))
						}
					}
				}
			}
		}
	}

	// 3. Bundled rules/AGENTS.md (no YAML frontmatter, <= 24,000 bytes)
	rulesFile := filepath.Join(kitRoot, "rules", "AGENTS.md")
	if !isRegularFileFollowingSymlinks(rulesFile) {
		errs = append(errs, "missing rules/AGENTS.md")
	} else {
		rawBytes, readErr := readRegularBytesFollowingSymlinks(rulesFile, maxManifestReadBytes, true)
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("unreadable rules/AGENTS.md: %v", readErr))
		} else {
			if len(rawBytes) > harnesses.AntigravityMaxRuleBytes {
				errs = append(errs, fmt.Sprintf(
					"rules/AGENTS.md is %s bytes (exceeds max rule size of %s bytes)",
					formatIntWithCommas(len(rawBytes)),
					formatIntWithCommas(harnesses.AntigravityMaxRuleBytes),
				))
			}
			text := string(rawBytes)
			if strings.HasPrefix(strings.TrimLeftFunc(text, unicode.IsSpace), "---") {
				errs = append(errs, "rules/AGENTS.md must not start with YAML frontmatter")
			}
		}
	}

	// 4. Skills under skills/<name>/SKILL.md
	skillsDir := filepath.Join(kitRoot, "skills")
	if !isDirSafe(skillsDir) {
		errs = append(errs, "missing skills/ directory")
	} else {
		entries, rerr := os.ReadDir(skillsDir)
		if rerr != nil {
			errs = append(errs, fmt.Sprintf("unreadable skills/ directory: %v", rerr))
		} else {
			var skillDirNames []string
			for _, ent := range entries {
				full := filepath.Join(skillsDir, ent.Name())
				if isDirSafe(full) {
					skillDirNames = append(skillDirNames, ent.Name())
				}
			}
			sort.Strings(skillDirNames)
			if len(skillDirNames) == 0 {
				errs = append(errs, "skills/ contains no skill directories")
			}
			for _, sname := range skillDirNames {
				skillMD := filepath.Join(skillsDir, sname, "SKILL.md")
				if !isRegularFileFollowingSymlinks(skillMD) {
					errs = append(errs, fmt.Sprintf("skills/%s: missing SKILL.md", sname))
					continue
				}
				skillText, readErr := readRegularUTF8FollowingSymlinks(skillMD, maxManifestReadBytes)
				if readErr != nil {
					errs = append(errs, fmt.Sprintf("skills/%s/SKILL.md: unreadable or invalid UTF-8 (%v)", sname, readErr))
					continue
				}
				fm := skills.ParseFrontmatter(skillText)
				if fm == nil {
					errs = append(errs, fmt.Sprintf("skills/%s/SKILL.md: missing or invalid YAML frontmatter", sname))
					continue
				}
				if fmName, ok := fm["name"]; !ok || fmName != sname {
					nameRepr := "None"
					if ok {
						nameRepr = pythonRepr(fmName)
					}
					errs = append(errs, fmt.Sprintf(
						"skills/%s/SKILL.md: frontmatter name %s != directory name %s",
						sname,
						nameRepr,
						pythonRepr(sname),
					))
				}
				if strings.TrimSpace(fm["description"]) == "" {
					errs = append(errs, fmt.Sprintf("skills/%s/SKILL.md: missing non-empty description", sname))
				}
			}
		}
	}

	return errs
}

func resolveKitRootForDoctor(
	repoRoot string,
	resolveOpts config.ResolveOptions,
	kitRoot string,
) (string, error) {
	if kitRoot != "" {
		expanded, err := config.ExpandUser(kitRoot)
		if err != nil {
			return "", &config.ConfigError{Msg: fmt.Sprintf("unable to resolve kit root %s: %v", kitRoot, err), Err: err}
		}
		resolved, err := fsutil.ResolvePathStrictCycles(expanded)
		if err != nil {
			return "", &config.ConfigError{Msg: fmt.Sprintf("unable to resolve kit root %s: %v", kitRoot, err), Err: err}
		}
		return resolved, nil
	}
	if installer.IsKitRoot(repoRoot) {
		return repoRoot, nil
	}
	if agPaths, err := harnesses.ResolvePaths("antigravity", resolveOpts); err == nil {
		if isDirSafe(agPaths.GlobalDir) {
			if resolved, rerr := fsutil.ResolvePathStrictCycles(agPaths.GlobalDir); rerr == nil {
				return resolved, nil
			}
		}
	}
	var lookupEnv func(string) string
	if resolveOpts.Env != nil {
		lookupEnv = func(k string) string { return resolveOpts.Env[k] }
	}
	found, err := installer.FindKitRoot(repoRoot, lookupEnv)
	if err != nil {
		return "", nil
	}
	return found, nil
}

func checkKitManifests(resolvedKit string) checks.CheckResult {
	if resolvedKit == "" {
		return checks.CheckResult{
			Name:   "kit_manifests",
			Status: checks.StatusWarn,
			Detail: "kit root not found; pass --kit-root or install globally",
		}
	}
	errs := ValidateKitManifests(resolvedKit)
	if len(errs) > 0 {
		return checks.CheckResult{
			Name:   "kit_manifests",
			Status: checks.StatusFail,
			Detail: strings.Join(errs, "; "),
		}
	}
	skillCount := 0
	if entries, err := os.ReadDir(filepath.Join(resolvedKit, "skills")); err == nil {
		for _, ent := range entries {
			if isDirSafe(filepath.Join(resolvedKit, "skills", ent.Name())) {
				skillCount++
			}
		}
	}
	return checks.CheckResult{
		Name:   "kit_manifests",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("valid plugin manifests, rules/AGENTS.md, and %d skill(s) in %s", skillCount, resolvedKit),
	}
}

func managedSkillNameSet(kitRoot string) map[string]bool {
	names := make(map[string]bool, len(installer.ManagedSkillNames)+4)
	for _, n := range installer.ManagedSkillNames {
		names[n] = true
	}
	if kitRoot != "" {
		skillsDir := filepath.Join(kitRoot, "skills")
		if entries, err := os.ReadDir(skillsDir); err == nil {
			for _, ent := range entries {
				child := filepath.Join(skillsDir, ent.Name())
				if isDirSafe(child) && isRegularFileFollowingSymlinks(filepath.Join(child, "SKILL.md")) {
					names[ent.Name()] = true
				}
			}
		}
	}
	return names
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func checkGlobalInstall(resolveOpts config.ResolveOptions, kitRoot string) checks.CheckResult {
	var (
		broken   []string
		complete []string
		partial  []string
	)
	managed := sortedKeys(managedSkillNameSet(kitRoot))

	if agPaths, err := harnesses.ResolvePaths("antigravity", resolveOpts); err == nil {
		pluginPath := agPaths.GlobalDir
		if isBrokenSymlink(pluginPath) {
			broken = append(broken, pluginPath)
		} else if pathExistsSafe(pluginPath) {
			var missingAg []string
			if !isRegularFileFollowingSymlinks(filepath.Join(pluginPath, "plugin.json")) {
				missingAg = append(missingAg, "plugin.json")
			}
			for _, name := range managed {
				skillDir := filepath.Join(pluginPath, "skills", name)
				if isBrokenSymlink(skillDir) {
					broken = append(broken, skillDir)
				} else if !isRegularFileFollowingSymlinks(filepath.Join(skillDir, "SKILL.md")) {
					missingAg = append(missingAg, name)
				}
			}
			if len(missingAg) == 0 {
				complete = append(complete, "antigravity")
			} else {
				partial = append(partial, fmt.Sprintf("antigravity (missing: %s)", strings.Join(missingAg, ", ")))
			}
		}
	}

	for _, spec := range harnesses.AllSpecs() {
		if spec.GlobalKind != harnesses.GlobalKindSkills {
			continue
		}
		paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
		if err != nil {
			continue
		}
		roots := []string{paths.GlobalDir}
		if paths.GlobalAltDir != "" && isDirSafe(filepath.Dir(paths.GlobalAltDir)) {
			roots = append(roots, paths.GlobalAltDir)
		}

		var rootPresentSets []map[string]bool
		anyEntry := false
		for _, sroot := range roots {
			if !pathExistsSafe(sroot) {
				continue
			}
			presentInRoot := make(map[string]bool)
			rootAny := false
			for _, name := range managed {
				sp := filepath.Join(sroot, name)
				if isBrokenSymlink(sp) {
					broken = append(broken, sp)
				} else if isDirSafe(sp) && isRegularFileFollowingSymlinks(filepath.Join(sp, "SKILL.md")) {
					presentInRoot[name] = true
					rootAny = true
				} else if pathExistsSafe(sp) {
					rootAny = true
				}
			}
			if rootAny {
				anyEntry = true
				rootPresentSets = append(rootPresentSets, presentInRoot)
			}
		}

		if !anyEntry {
			continue
		}
		hasCompleteRoot := false
		for _, present := range rootPresentSets {
			allPresent := true
			for _, name := range managed {
				if !present[name] {
					allPresent = false
					break
				}
			}
			if allPresent {
				hasCompleteRoot = true
				break
			}
		}
		if hasCompleteRoot {
			complete = append(complete, spec.ID)
		} else {
			bestPresent := rootPresentSets[0]
			for _, present := range rootPresentSets[1:] {
				if len(present) > len(bestPresent) {
					bestPresent = present
				}
			}
			var missingSkills []string
			for _, name := range managed {
				if !bestPresent[name] {
					missingSkills = append(missingSkills, name)
				}
			}
			partial = append(partial, fmt.Sprintf("%s (missing: %s)", spec.ID, strings.Join(missingSkills, ", ")))
		}
	}

	if len(broken) > 0 {
		return checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("broken symlink(s): %s", strings.Join(broken, ", ")),
		}
	}
	if len(partial) > 0 {
		detail := fmt.Sprintf("partial install for %s", strings.Join(partial, ", "))
		if len(complete) > 0 {
			detail += fmt.Sprintf(" (complete: %s)", strings.Join(complete, ", "))
		}
		return checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusWarn,
			Detail: detail,
		}
	}
	if len(complete) == 0 {
		return checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusWarn,
			Detail: "not installed globally yet (run `stewardkit install-global`)",
		}
	}
	return checks.CheckResult{
		Name:   "global_install",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("installed for %s with zero broken symlinks", strings.Join(complete, ", ")),
	}
}

func checkRepoSyncInternal(
	ctx context.Context,
	repoRoot string,
	loadedCfg *config.Config,
	configError string,
	mode string,
) checks.CheckResult {
	if configError != "" {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusFail,
			Detail: configError,
		}
	}
	if mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
	}
	if loadedCfg == nil || mode == config.ModeGlobal {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode — no %s)", config.ConfigFilename),
		}
	}

	report, err := installer.SyncRepo(ctx, repoRoot, installer.SyncOptions{
		Check:  true,
		Config: loadedCfg,
	})
	if err != nil {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}
	if !report.OK() {
		var details []string
		var drifted []string
		for _, r := range report.Results {
			if r.Status == "drift" {
				drifted = append(drifted, r.RelPath)
			}
		}
		if len(drifted) > 0 {
			details = append(details, "drift in "+strings.Join(drifted, ", "))
		}
		details = append(details, report.Errors...)
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusFail,
			Detail: strings.Join(details, "; "),
		}
	}

	maxUsed := 0
	for _, r := range report.Results {
		if r.BytesSize > maxUsed {
			maxUsed = r.BytesSize
		}
	}
	return checks.CheckResult{
		Name:   "repo_sync",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%d managed file(s) in sync (largest %d bytes)", len(report.Results), maxUsed),
	}
}

// CheckRepoSync verifies that managed harness instruction files in repoRoot
// match cfg without drift, skipping cleanly in Global and Excluded modes.
func CheckRepoSync(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return checkRepoSyncInternal(ctx, repoRoot, nil, "", config.ModeGlobal)
	}
	mode := cfg.Mode
	if mode == "" {
		mode = config.ModeProject
	}
	if mode == config.ModeExcluded || mode == config.ModeGlobal {
		return checkRepoSyncInternal(ctx, repoRoot, nil, "", mode)
	}
	return checkRepoSyncInternal(ctx, repoRoot, cfg, "", mode)
}

// CheckGitHygiene verifies git repository cleanliness, blocked_staged_globs
// (with '!' negations), untracked/ignored .stewardkit.local.toml hygiene, and
// dirty-on-default-branch warnings.
func CheckGitHygiene(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		defaultCfg, _ := config.DefaultConfigForProfile("standard")
		cfg = defaultCfg
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
	}

	topRes, topErr := gitutil.RunGit(ctx, repoRoot, "rev-parse", "--show-toplevel")
	if topErr != nil || strings.TrimSpace(topRes.Stdout) == "" {
		if cfg.Mode == config.ModeGlobal {
			return checks.CheckResult{
				Name:   "git_hygiene",
				Status: checks.StatusPass,
				Detail: "not a git repository (scratch folder; git steps skipped)",
			}
		}
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusWarn,
			Detail: "not a git repository",
		}
	}

	stagedFiles, stagedErr := gitutil.StagedFiles(ctx, repoRoot)
	if stagedErr != nil {
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusWarn,
			Detail: "unable to inspect git state",
		}
	}

	badStaged := gitutil.MatchBlockedStagedGlobs(stagedFiles, cfg.Git.BlockedStagedGlobs)
	if len(badStaged) > 0 {
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("blocked file(s) staged: %s", strings.Join(badStaged, ", ")),
		}
	}

	trackedRes, trackedErr := gitutil.RunGit(
		ctx,
		repoRoot,
		"-c", "core.quotepath=false",
		"ls-files", "--", config.LocalConfigFilename,
	)
	if trackedErr == nil && strings.TrimSpace(trackedRes.Stdout) != "" {
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf(
				"%s is tracked in git — untrack it with `git rm --cached %s` and add it to .gitignore",
				config.LocalConfigFilename,
				config.LocalConfigFilename,
			),
		}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	branch := ""
	if branchErr == nil {
		branch = strings.TrimSpace(branchRes.Stdout)
	}

	var warnings []string
	localFile := filepath.Join(repoRoot, config.LocalConfigFilename)
	if pathExistsSafe(localFile) {
		ignoreRes, _ := gitutil.RunGit(ctx, repoRoot, "check-ignore", "-q", config.LocalConfigFilename)
		if ignoreRes.ExitCode == 1 {
			warnings = append(warnings, fmt.Sprintf(
				"%s is not gitignored — add %s to .gitignore",
				config.LocalConfigFilename,
				config.LocalConfigFilename,
			))
		}
	}
	if branch == cfg.Git.DefaultBranch {
		statusRes, statusErr := gitutil.RunGit(ctx, repoRoot, "status", "--porcelain")
		if statusErr == nil && strings.TrimSpace(statusRes.Stdout) != "" {
			warnings = append(warnings, fmt.Sprintf(
				"working tree is dirty on '%s' — create a feature branch before coding",
				branch,
			))
		}
	}
	if len(warnings) > 0 {
		return checks.CheckResult{
			Name:   "git_hygiene",
			Status: checks.StatusWarn,
			Detail: strings.Join(warnings, "; "),
		}
	}
	branchLabel := branch
	if branchLabel == "" {
		branchLabel = "HEAD"
	}
	return checks.CheckResult{
		Name:   "git_hygiene",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("branch '%s', no blocked files staged", branchLabel),
	}
}

func checkUserConfig(ucPath string, loaded bool, mode, userConfigError string) checks.CheckResult {
	if userConfigError != "" {
		return checks.CheckResult{
			Name:   "user_config",
			Status: checks.StatusFail,
			Detail: userConfigError,
		}
	}
	if loaded {
		return checks.CheckResult{
			Name:   "user_config",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("loaded %s (mode: %s)", ucPath, mode),
		}
	}
	return checks.CheckResult{
		Name:   "user_config",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("no user config (%s)", ucPath),
	}
}

func checkLocalConfig(localOverrides []string, localConfigError string, active bool) checks.CheckResult {
	if localConfigError != "" {
		return checks.CheckResult{
			Name:   "local_config",
			Status: checks.StatusFail,
			Detail: localConfigError,
		}
	}
	if len(localOverrides) > 0 {
		if active {
			return checks.CheckResult{
				Name:   "local_config",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("active overrides in %s: %s", config.LocalConfigFilename, strings.Join(localOverrides, ", ")),
			}
		}
		return checks.CheckResult{
			Name:   "local_config",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf(
				"valid overrides in %s (inactive until %s is valid): %s",
				config.LocalConfigFilename,
				config.ConfigFilename,
				strings.Join(localOverrides, ", "),
			),
		}
	}
	return checks.CheckResult{
		Name:   "local_config",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("no %s overrides", config.LocalConfigFilename),
	}
}

// CheckTestsParity verifies 1:1 parity between statically discovered tests and
// cfg.Docs.Tests when bar.require_tests_doc_parity is enabled in Project Mode.
func CheckTestsParity(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	_ = ctx
	if cfg == nil {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode — no %s)", config.ConfigFilename),
		}
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
	}
	if cfg.Mode == config.ModeGlobal {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode — no %s)", config.ConfigFilename),
		}
	}
	if !cfg.Bar.RequireTestsDocParity {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "disabled by config (bar.require_tests_doc_parity = false)",
		}
	}

	docsTests := cfg.Docs.Tests
	docFile, cerr := fsutil.EnsureContained(repoRoot, docsTests)
	if cerr != nil {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: cerr.Error(),
		}
	}
	docInfo, lerr := os.Lstat(docFile)
	if lerr != nil || (!docInfo.Mode().IsRegular() && !docInfo.IsDir()) {
		unsupported, _ := testparity.FindUnsupportedLanguageTestFiles(repoRoot, cfg.Tests.Roots, cfg.Tests.IgnoreGlobs)
		if len(unsupported) > 0 {
			limit := min(3, len(unsupported))
			sample := strings.Join(unsupported[:limit], ", ")
			return checks.CheckResult{
				Name:   "tests_parity",
				Status: checks.StatusWarn,
				Detail: fmt.Sprintf(
					"%s not found; found %d unsupported test file(s) (%s); check-tests currently parses %s (disable via bar.require_tests_doc_parity = false)",
					docsTests,
					len(unsupported),
					sample,
					testparsers.SupportedLanguageSummary(),
				),
			}
		}
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%s not found", docsTests),
		}
	}

	report, err := testparity.CheckTestsParity(repoRoot, testparity.CheckOptions{
		DocsTestsPath:  docsTests,
		TestRoots:      cfg.Tests.Roots,
		IgnoreGlobs:    cfg.Tests.IgnoreGlobs,
		SkipDocReaders: !cfg.Tests.CheckDocReaders,
	})
	if err != nil {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}

	if !report.OK() {
		var parts []string
		if len(report.Missing) > 0 {
			parts = append(parts, fmt.Sprintf("missing=%d", len(report.Missing)))
		}
		if len(report.Extra) > 0 {
			parts = append(parts, fmt.Sprintf("extra=%d", len(report.Extra)))
		}
		if len(report.WrongSection) > 0 {
			parts = append(parts, fmt.Sprintf("wrong_section=%d", len(report.WrongSection)))
		}
		if len(report.Duplicates) > 0 {
			parts = append(parts, fmt.Sprintf("duplicates=%d", len(report.Duplicates)))
		}
		if len(report.DocReaders) > 0 {
			parts = append(parts, fmt.Sprintf("doc_readers=%d", len(report.DocReaders)))
		}
		if len(report.ParseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("parse_errors=%d", len(report.ParseErrors)))
		}
		detail := strings.Join(parts, ", ")
		if report.DiscoveredCount == 0 && len(report.UnsupportedTestFiles) > 0 {
			limit := min(3, len(report.UnsupportedTestFiles))
			sample := strings.Join(report.UnsupportedTestFiles[:limit], ", ")
			detail += fmt.Sprintf(
				"; 0 supported tests discovered, but %d unsupported test file(s) found (%s); check-tests currently parses %s (disable via bar.require_tests_doc_parity = false)",
				len(report.UnsupportedTestFiles),
				sample,
				testparsers.SupportedLanguageSummary(),
			)
		}
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: detail,
		}
	}

	if report.DiscoveredCount == 0 && len(report.UnsupportedTestFiles) > 0 {
		limit := min(3, len(report.UnsupportedTestFiles))
		sample := strings.Join(report.UnsupportedTestFiles[:limit], ", ")
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf(
				"0 supported tests discovered, but %d unsupported test file(s) found (%s); check-tests currently parses %s (disable via bar.require_tests_doc_parity = false)",
				len(report.UnsupportedTestFiles),
				sample,
				testparsers.SupportedLanguageSummary(),
			),
		}
	}

	return checks.CheckResult{
		Name:   "tests_parity",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%d test(s) match %s 1:1", report.DiscoveredCount, docsTests),
	}
}

// CheckDocReaders runs the universal 27-language doc-reader scan used by
// sweep-prep and check-delivery when full tests.md parity is disabled or in Global Mode.
func CheckDocReaders(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	_ = ctx
	if cfg == nil {
		defaultCfg, _ := config.DefaultConfigForProfile("standard")
		defaultCfg.Mode = config.ModeGlobal
		cfg = defaultCfg
	}
	if !cfg.Tests.CheckDocReaders {
		if cfg.Mode == config.ModeProject {
			return checks.CheckResult{
				Name:   "tests_parity",
				Status: checks.StatusPass,
				Detail: "disabled by config (bar.require_tests_doc_parity = false, tests.check_doc_readers = false)",
			}
		}
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "skipped (tests.check_doc_readers = false)",
		}
	}

	docReaders, parseErrors, err := testparity.FindDocReaderTests(repoRoot, testparity.FindDocReadersOptions{
		TestRoots:          cfg.Tests.Roots,
		IgnoreGlobs:        cfg.Tests.IgnoreGlobs,
		CollectParseErrors: true,
	})
	if err != nil {
		parseErrors = append(parseErrors, err.Error())
	}
	if len(docReaders) > 0 || len(parseErrors) > 0 {
		var parts []string
		if len(docReaders) > 0 {
			parts = append(parts, fmt.Sprintf("doc_readers=%d", len(docReaders)))
		}
		if len(parseErrors) > 0 {
			parts = append(parts, fmt.Sprintf("parse_errors=%d", len(parseErrors)))
		}
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: strings.Join(parts, ", "),
		}
	}
	if cfg.Mode == config.ModeProject {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "0 doc-reader violations (tests parity disabled)",
		}
	}
	return checks.CheckResult{
		Name:   "tests_parity",
		Status: checks.StatusPass,
		Detail: "0 doc-reader violations in global mode",
	}
}

func readRegularBytesAndModTimeFollowingSymlinks(p string, maxBytes int64, rejectOversize bool) ([]byte, time.Time, error) {
	resolved, err := fsutil.ResolvePathStrictCycles(p)
	if err != nil {
		return nil, time.Time{}, err
	}
	return readRegularBytesAndModTimeNoFollow(resolved, maxBytes, rejectOversize)
}

func discoverSpecialistSkillsWithAge(sdir string, managed map[string]bool, needAge bool) map[string]time.Time {
	found := make(map[string]time.Time)
	if !isDirSafe(sdir) {
		return found
	}
	entries, err := os.ReadDir(sdir)
	if err != nil {
		return found
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	inspectCandidate := func(dirPath, dirName string) bool {
		skillMD := filepath.Join(dirPath, "SKILL.md")
		raw, modTime, rerr := readRegularBytesAndModTimeFollowingSymlinks(skillMD, skills.MaxSkillReadBytes, false)
		if rerr != nil {
			return false
		}
		var ts time.Time
		fm := skills.ParseFrontmatter(string(raw))
		if fm != nil {
			if fmName := strings.TrimSpace(fm["name"]); fmName != "" && managed[fmName] {
				return true // valid SKILL.md, but managed — stop descending without counting
			}
			if needAge {
				if gen := strings.TrimSpace(fm["generated_at"]); gen != "" {
					if parsed, perr := time.Parse(time.RFC3339Nano, gen); perr == nil {
						ts = parsed.UTC()
					}
				}
			}
		}
		if needAge && ts.IsZero() {
			ts = modTime
		}
		found[dirName] = ts
		return true
	}

	for _, child := range entries {
		cname := child.Name()
		if managed[cname] || strings.HasPrefix(cname, ".") {
			continue
		}
		childPath := filepath.Join(sdir, cname)
		if !isDirSafe(childPath) {
			continue
		}
		if inspectCandidate(childPath, cname) {
			continue
		}
		grandchildren, gerr := os.ReadDir(childPath)
		if gerr != nil {
			continue
		}
		sort.Slice(grandchildren, func(i, j int) bool { return grandchildren[i].Name() < grandchildren[j].Name() })
		for _, gc := range grandchildren {
			gname := gc.Name()
			if managed[gname] || strings.HasPrefix(gname, ".") {
				continue
			}
			gcPath := filepath.Join(childPath, gname)
			if !isDirSafe(gcPath) {
				continue
			}
			inspectCandidate(gcPath, gname)
		}
	}
	return found
}

func formatTierCounts(label string, total, fresh, stale, invalid int) string {
	if total == 0 && invalid == 0 {
		return fmt.Sprintf("%s=0", label)
	}
	var parts []string
	if fresh > 0 {
		parts = append(parts, fmt.Sprintf("%d fresh", fresh))
	}
	if stale > 0 {
		parts = append(parts, fmt.Sprintf("%d stale", stale))
	}
	if invalid > 0 {
		parts = append(parts, fmt.Sprintf("%d invalid", invalid))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s=%d", label, total)
	}
	return fmt.Sprintf("%s=%d (%s)", label, total, strings.Join(parts, ", "))
}

func checkSpecialists(
	ctx context.Context,
	repoRoot string,
	resolveOpts config.ResolveOptions,
	cfg *config.Config,
	kitRoot string,
	opts DoctorOptions,
	sharedConfigError string,
) checks.CheckResult {
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
	}
	if cfg.OrchestrationMode == "single-agent" {
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusPass,
			Detail: "skipped (orchestration_mode = single-agent)",
		}
	}

	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now.UTC()
	}
	nowFn := func() time.Time { return now }

	tailorMissing := cfg.Specialists.TailorMissing
	if tailorMissing == "" {
		tailorMissing = config.DefaultSpecialistsTailorMissing
	}
	effectiveStorage := cfg.Specialists.Storage
	if cfg.Mode != config.ModeProject || effectiveStorage == "" {
		effectiveStorage = config.DefaultSpecialistsStorage
	}

	needAge := cfg.Specialists.InstalledStaleDays > 0
	managed := managedSkillNameSet(kitRoot)
	foundByHarness := make(map[string]map[string]time.Time)
	var harnessOrder []string
	dirCache := make(map[string]map[string]time.Time)
	lookupDirSkills := func(sdir string) map[string]time.Time {
		key := filepath.Clean(sdir)
		if resolved, rerr := fsutil.ResolvePathStrictCycles(sdir); rerr == nil {
			key = resolved
		}
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if cached, ok := dirCache[key]; ok {
			return cached
		}
		discovered := discoverSpecialistSkillsWithAge(sdir, managed, needAge)
		dirCache[key] = discovered
		return discovered
	}

	for _, harness := range cfg.Harnesses {
		spec, ok := harnesses.Lookup(harness)
		if !ok {
			continue
		}
		paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
		if err != nil {
			continue
		}
		for _, sdir := range paths.SpecialistSkillDirs {
			skillsInDir := lookupDirSkills(sdir)
			if len(skillsInDir) > 0 {
				bucket, exists := foundByHarness[harness]
				if !exists {
					bucket = make(map[string]time.Time)
					foundByHarness[harness] = bucket
					harnessOrder = append(harnessOrder, harness)
				}
				for name, ts := range skillsInDir {
					if prev, ok := bucket[name]; !ok || ts.After(prev) {
						bucket[name] = ts
					}
				}
			}
		}
	}

	uniqueSkills := make(map[string]time.Time)
	for _, names := range foundByHarness {
		for s, ts := range names {
			if prev, ok := uniqueSkills[s]; !ok || ts.After(prev) {
				uniqueSkills[s] = ts
			}
		}
	}

	var agedInstalled []string
	if cfg.Specialists.InstalledStaleDays > 0 {
		for name, ts := range uniqueSkills {
			if !ts.IsZero() && skills.ExceedsAgeDays(now, ts, cfg.Specialists.InstalledStaleDays) {
				agedInstalled = append(agedInstalled, name)
			}
		}
		sort.Strings(agedInstalled)
	}

	// Pass caller's raw opts.HomeDir (not resolveOpts.HomeDir) so default host
	// resolution honors os.UserCacheDir() (e.g. ~/Library/Caches on macOS)
	// identically to skills tailor-brief / cache / match / sweep-prep.
	repoStoreOpts := skills.TailorStoreOptions{
		RepoRoot:        repoRoot,
		Config:          cfg,
		StorageOverride: string(skills.TailoredStorageRepo),
		Now:             nowFn,
		HomeDir:         opts.HomeDir,
		Env:             opts.Env,
		Platform:        opts.Platform,
	}
	cacheStoreOpts := skills.TailorStoreOptions{
		RepoRoot:         repoRoot,
		Config:           cfg,
		StorageOverride:  string(skills.TailoredStorageCache),
		CacheDirOverride: opts.CacheDirOverride,
		Now:              nowFn,
		HomeDir:          opts.HomeDir,
		Env:              opts.Env,
		Platform:         opts.Platform,
	}

	checkRepoStore := cfg.Mode == config.ModeProject && sharedConfigError == ""
	var (
		repoPresent, cachePresent bool
		repoPreErr, cachePreErr   error
	)
	if checkRepoStore {
		repoPresent, repoPreErr = skills.TailoredStoreHasEntries(repoStoreOpts)
	}
	cachePresent, cachePreErr = skills.TailoredStoreHasEntries(cacheStoreOpts)

	// Lazily inspect live repo context ONLY when at least one tailored store has
	// entries (avoiding manifest + rules disk I/O on the common zero-tailored fast path).
	var (
		liveCtx    *skills.RepoContextPacket
		contextErr string
	)
	if (repoPresent && repoPreErr == nil) || (cachePresent && cachePreErr == nil) {
		pkt, perr := skills.InspectRepoContext(ctx, repoRoot, cfg, skills.TailorContextOptions{})
		if perr != nil {
			contextErr = skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(perr.Error()))
		} else {
			liveCtx = pkt
		}
	}

	var (
		repoTotal, repoFresh, repoStale, repoInvalid     int
		repoStaleDomains, repoInvalidDetails             []string
		cacheTotal, cacheFresh, cacheStale, cacheInvalid int
		cacheStaleDomains, cacheInvalidDetails           []string
	)

	// Repo-stored team specialists (Project Mode ONLY — Global Mode is zero-footprint).
	if checkRepoStore && repoPresent {
		if repoPreErr != nil {
			repoInvalid++
			repoInvalidDetails = append(repoInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(repoPreErr.Error())))
		} else {
			repoRecords, repoWarnings, repoErr := skills.ValidateAllTailoredSkillsInStore(ctx, repoStoreOpts, liveCtx)
			if repoErr != nil {
				repoInvalid++
				repoInvalidDetails = append(repoInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(repoErr.Error())))
			} else {
				repoTotal = len(repoRecords)
				for _, rec := range repoRecords {
					switch {
					case !rec.Valid:
						repoInvalid++
						msg := rec.Domain
						if len(rec.Errors) > 0 {
							msg = fmt.Sprintf("%s (%s)", rec.Domain, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(rec.Errors[0].Message)))
						}
						repoInvalidDetails = append(repoInvalidDetails, msg)
					case rec.Freshness != skills.FreshnessFresh:
						repoStale++
						repoStaleDomains = append(repoStaleDomains, fmt.Sprintf("%s (%s)", rec.Domain, rec.Freshness))
					default:
						repoFresh++
					}
				}
				for _, w := range repoWarnings {
					repoInvalid++
					repoInvalidDetails = append(repoInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(w)))
				}
			}
		}
	}

	// External per-repo cached tailored specialists.
	if cachePresent {
		if cachePreErr != nil {
			cacheInvalid++
			cacheInvalidDetails = append(cacheInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(cachePreErr.Error())))
		} else {
			cacheRecords, cacheWarnings, cacheErr := skills.ValidateAllTailoredSkillsInStore(ctx, cacheStoreOpts, liveCtx)
			if cacheErr != nil {
				cacheInvalid++
				cacheInvalidDetails = append(cacheInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(cacheErr.Error())))
			} else {
				cacheTotal = len(cacheRecords)
				for _, rec := range cacheRecords {
					switch {
					case !rec.Valid:
						cacheInvalid++
						msg := rec.Domain
						if len(rec.Errors) > 0 {
							msg = fmt.Sprintf("%s (%s)", rec.Domain, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(rec.Errors[0].Message)))
						}
						cacheInvalidDetails = append(cacheInvalidDetails, msg)
					case rec.Freshness != skills.FreshnessFresh:
						cacheStale++
						cacheStaleDomains = append(cacheStaleDomains, fmt.Sprintf("%s (%s)", rec.Domain, rec.Freshness))
					default:
						cacheFresh++
					}
				}
				for _, w := range cacheWarnings {
					cacheInvalid++
					cacheInvalidDetails = append(cacheInvalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(w)))
				}
			}
		}
	}

	var problems []string
	if contextErr != "" {
		problems = append(problems, fmt.Sprintf("unable to inspect live repo context for tailored freshness: %s", contextErr))
	}
	if repoInvalid > 0 {
		problems = append(problems, fmt.Sprintf("invalid repo specialist(s): %s (fix or refresh via `stewardkit skills tailor-brief`)", strings.Join(repoInvalidDetails, "; ")))
	}
	if repoStale > 0 {
		problems = append(problems, fmt.Sprintf("stale repo specialist(s): %s (refresh via `stewardkit skills tailor-brief` and commit via PR)", strings.Join(repoStaleDomains, ", ")))
	}
	if cacheInvalid > 0 {
		problems = append(problems, fmt.Sprintf("invalid cached specialist(s): %s (run `stewardkit skills cache clear`)", strings.Join(cacheInvalidDetails, "; ")))
	}
	if cacheStale > 0 {
		problems = append(problems, fmt.Sprintf("stale cached specialist(s): %s (auto-refreshes on next sweep or run `stewardkit skills cache prune`)", strings.Join(cacheStaleDomains, ", ")))
	}
	if len(agedInstalled) > 0 {
		problems = append(problems, fmt.Sprintf("aged global specialist(s) (>%dd): %s", cfg.Specialists.InstalledStaleDays, strings.Join(agedInstalled, ", ")))
	}

	buildSummary := func() string {
		var parts []string
		if len(uniqueSkills) > 0 {
			parts = append(parts, fmt.Sprintf("found %d user-level specialist skill(s) across %s", len(uniqueSkills), strings.Join(harnessOrder, ", ")))
		} else {
			parts = append(parts, "installed=0")
		}
		if cfg.Mode == config.ModeProject && sharedConfigError == "" {
			parts = append(parts, formatTierCounts("repo", repoTotal, repoFresh, repoStale, repoInvalid))
		}
		parts = append(parts, formatTierCounts("cache", cacheTotal, cacheFresh, cacheStale, cacheInvalid))
		parts = append(parts, fmt.Sprintf("tailor_missing=%s, storage=%s", tailorMissing, effectiveStorage))
		if len(problems) > 0 {
			parts = append(parts, strings.Join(problems, "; "))
		}
		return skills.SanitizeTerminalText(strings.Join(parts, "; "))
	}

	if tailorMissing != "off" {
		status := checks.StatusPass
		if len(problems) > 0 {
			status = checks.StatusWarn
		}
		return checks.CheckResult{
			Name:   "specialists",
			Status: status,
			Detail: buildSummary(),
		}
	}

	// Legacy tailor_missing = "off" semantics (with repo-stored team skills counted as valid specialists).
	if len(uniqueSkills) > 0 || repoFresh > 0 {
		status := checks.StatusPass
		if len(problems) > 0 {
			status = checks.StatusWarn
		}
		return checks.CheckResult{
			Name:   "specialists",
			Status: status,
			Detail: buildSummary(),
		}
	}

	if cfg.RequireSpecialistSkills {
		detail := "no user-level specialist skills found (required by require_specialist_skills = true; tailor_missing = off)"
		if len(problems) > 0 {
			detail += "; " + strings.Join(problems, "; ")
		}
		if cfg.RecommendedSpecialistCatalog != "" {
			detail += fmt.Sprintf("; optional recommended default: %s", prescreens.SanitizeSubprocessErrorText(cfg.RecommendedSpecialistCatalog))
		}
		if opts.AllowMissingSpecialists {
			return checks.CheckResult{
				Name:   "specialists",
				Status: checks.StatusWarn,
				Detail: skills.SanitizeTerminalText(fmt.Sprintf("%s [allowed via --allow-missing-specialists]", detail)),
			}
		}
		detail += "; enable [stewardkit.specialists] tailor_missing = 'auto', set orchestration_mode = 'single-agent' in .stewardkit.local.toml " +
			"on non-subagent harnesses, or pass --allow-missing-specialists in headless CI"
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusFail,
			Detail: skills.SanitizeTerminalText(detail),
		}
	}

	if cfg.RecommendedSpecialistCatalog != "" {
		detail := fmt.Sprintf(
			"no user-level specialist skills found; optional recommended default: %s",
			prescreens.SanitizeSubprocessErrorText(cfg.RecommendedSpecialistCatalog),
		)
		if len(problems) > 0 {
			detail += "; " + strings.Join(problems, "; ")
		}
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusWarn,
			Detail: skills.SanitizeTerminalText(detail),
		}
	}

	if len(problems) > 0 {
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusWarn,
			Detail: buildSummary(),
		}
	}

	return checks.CheckResult{
		Name:   "specialists",
		Status: checks.StatusPass,
		Detail: "no user-level specialist skills found (specialist catalog recommendation disabled; tailor_missing = off)",
	}
}

func formatOxfordList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	default:
		return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
	}
}

func summarizeMissingBackfillDefaults(changes []string) string {
	var hasGitPushPolicy, hasSpecialists, hasSimplify, hasLegacyCatalog bool
	for _, c := range changes {
		switch {
		case strings.Contains(c, "[stewardkit.git]") || strings.Contains(c, "git.push_policy"):
			hasGitPushPolicy = true
		case strings.Contains(c, "[stewardkit.specialists]") || strings.Contains(c, "specialists."):
			hasSpecialists = true
		case strings.Contains(c, "[stewardkit.simplify]") || strings.Contains(c, "simplify."):
			hasSimplify = true
		case strings.Contains(c, "recommended_specialist_catalog"):
			hasLegacyCatalog = true
		}
	}
	var sections []string
	if hasGitPushPolicy {
		sections = append(sections, "[stewardkit.git].push_policy")
	}
	if hasSpecialists {
		sections = append(sections, "[stewardkit.specialists]")
	}
	if hasSimplify {
		sections = append(sections, "[stewardkit.simplify]")
	}
	switch {
	case len(sections) > 0 && hasLegacyCatalog:
		return fmt.Sprintf("missing %s defaults (and uses legacy recommended_specialist_catalog default)", formatOxfordList(sections))
	case len(sections) > 0:
		return fmt.Sprintf("missing %s defaults", formatOxfordList(sections))
	case hasLegacyCatalog:
		return "uses legacy recommended_specialist_catalog default"
	default:
		return "missing config defaults"
	}
}

func checkConfigBackfill(
	repoRoot string,
	resolveOpts config.ResolveOptions,
	cfg *config.Config,
	sharedConfigError string,
	userConfigLoaded bool,
	userConfigError string,
) (checks.CheckResult, bool) {
	if cfg == nil || cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{}, false
	}
	var hints []string
	if cfg.Mode == config.ModeProject && sharedConfigError == "" {
		if rawText, rerr := fsutil.ReadRegularUTF8InRoot(repoRoot, config.ConfigFilename, config.MaxConfigBytes); rerr == nil {
			if res, berr := config.BackfillProjectConfigTOML(rawText, config.ConfigFilename); berr == nil && res != nil && res.Action == "updated" {
				hints = append(hints, fmt.Sprintf("%s %s — run `stewardkit sync --backfill-config`", config.ConfigFilename, summarizeMissingBackfillDefaults(res.Changes)))
			}
		}
	}
	if userConfigLoaded && userConfigError == "" {
		if res, berr := config.BackfillUserConfig(resolveOpts, true); berr == nil && res != nil && res.Action == "would-update" {
			hints = append(hints, fmt.Sprintf("user config %s — run `stewardkit user-config backfill`", summarizeMissingBackfillDefaults(res.Changes)))
		}
	}
	if len(hints) == 0 {
		return checks.CheckResult{}, false
	}
	return checks.CheckResult{
		Name:   "config_backfill",
		Status: checks.StatusWarn,
		Detail: skills.SanitizeTerminalText(strings.Join(hints, "; ")),
	}, true
}

func checkNitsHygiene(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	nitsDir := cfg.Docs.NitsDir
	absDir, err := fsutil.EnsureContained(repoRoot, nitsDir)
	if err != nil {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}
	if _, lerr := os.Lstat(absDir); errors.Is(lerr, os.ErrNotExist) {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("no nits directory yet (%s)", nitsDir),
		}
	} else if lerr != nil {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: lerr.Error(),
		}
	}

	archiveRaw := filepath.Join(absDir, "archive")
	isArchLink, linkErr := fsutil.IsSymlinkOrJunction(archiveRaw)
	if linkErr != nil {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: linkErr.Error(),
		}
	}
	_, archStatErr := os.Stat(archiveRaw)
	if isArchLink || archStatErr == nil || !errors.Is(archStatErr, os.ErrNotExist) {
		archiveDir, aerr := fsutil.EnsureContained(repoRoot, filepath.Join(nitsDir, "archive"))
		if aerr != nil {
			return checks.CheckResult{
				Name:   "nits_hygiene",
				Status: checks.StatusFail,
				Detail: aerr.Error(),
			}
		}
		archInfo, serr := os.Stat(archiveDir)
		if serr != nil || !archInfo.IsDir() {
			return checks.CheckResult{
				Name:   "nits_hygiene",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("nits archive path is not a directory: %s/archive", nitsDir),
			}
		}
	}

	counts, err := nits.CountNits(ctx, repoRoot, nitsDir)
	if err != nil {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: err.Error(),
		}
	}

	if counts.Archivable >= NitsArchiveWarnThreshold {
		return checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf(
				"%d resolved/closed nit(s) in %s (%d open); run `stewardkit nits archive` to move them to %s/archive/",
				counts.Archivable,
				nitsDir,
				counts.Open,
				nitsDir,
			),
		}
	}
	return checks.CheckResult{
		Name:   "nits_hygiene",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%d open, %d resolved/closed nit(s) in %s", counts.Open, counts.Archivable, nitsDir),
	}
}

// RunDoctor executes all ordered StewardKit diagnostics for repoRoot across
// Project, Global, and Excluded modes and returns a structured DoctorReport.
func RunDoctor(ctx context.Context, repoRoot string, opts DoctorOptions) (*DoctorReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, &config.ConfigError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, &config.ConfigError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	rootInfo, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, &config.ConfigError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: statErr,
			}
		}
		return nil, &config.ConfigError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, statErr),
			Err: statErr,
		}
	}
	if !rootInfo.IsDir() {
		return nil, &config.ConfigError{
			Msg: fmt.Sprintf("repository path is not a directory: %s", root),
		}
	}

	var home string
	if opts.HomeDir != "" {
		expandedHome, herr := config.ExpandUser(opts.HomeDir)
		if herr != nil {
			return nil, &config.ConfigError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, herr),
				Err: herr,
			}
		}
		resolvedHome, rerr := fsutil.ResolvePathStrictCycles(expandedHome)
		if rerr != nil {
			return nil, &config.ConfigError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, rerr),
				Err: rerr,
			}
		}
		home = resolvedHome
	} else {
		rawHome, herr := os.UserHomeDir()
		if herr != nil {
			return nil, &config.ConfigError{
				Msg: fmt.Sprintf("unable to determine user home directory: %v", herr),
				Err: herr,
			}
		}
		resolvedHome, rerr := fsutil.ResolvePathStrictCycles(rawHome)
		if rerr != nil {
			return nil, &config.ConfigError{
				Msg: fmt.Sprintf("unable to resolve user home directory %s: %v", rawHome, rerr),
				Err: rerr,
			}
		}
		home = resolvedHome
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  home,
		Env:      opts.Env,
		Platform: opts.Platform,
	}

	resolvedKit, err := resolveKitRootForDoctor(root, resolveOpts, opts.KitRoot)
	if err != nil {
		return nil, err
	}

	ucPath, err := config.UserConfigPath(resolveOpts)
	if err != nil {
		return nil, err
	}

	var (
		userConfigError  string
		userConfigLoaded bool
		userWarnings     []string
	)
	userData, uerr := config.LoadUserConfig(resolveOpts)
	if uerr != nil {
		userConfigError = uerr.Error()
	} else if userData != nil {
		userConfigLoaded = true
		userWarnings = slices.Clone(userData.Warnings)
	}

	var (
		sharedCfg            *config.Config
		sharedConfigError    string
		loadedCfg            *config.Config
		localConfigError     string
		localOverrides       []string
		localOverridesActive = true
		effectiveCfg         *config.Config
	)

	sharedPath := filepath.Join(root, config.ConfigFilename)
	_, lerr := os.Lstat(sharedPath)
	sharedPresent := lerr == nil
	if sharedPresent {
		scfg, serr := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
			HomeDir:      home,
			Env:          opts.Env,
			Platform:     opts.Platform,
		})
		if serr != nil {
			sharedConfigError = serr.Error()
		} else {
			sharedCfg = scfg
		}
	}

	_, localLerr := os.Lstat(filepath.Join(root, config.LocalConfigFilename))
	localMissing := errors.Is(localLerr, os.ErrNotExist)

	if sharedCfg != nil {
		loadedCfg = sharedCfg
		if !userConfigLoaded && localMissing {
			effectiveCfg = sharedCfg
		} else {
			merged, merr := config.Load(ctx, root, config.LoadOptions{
				DisableLocal: localMissing,
				DisableUser:  !userConfigLoaded,
				HomeDir:      home,
				Env:          opts.Env,
				Platform:     opts.Platform,
			})
			if merr != nil {
				localConfigError = merr.Error()
				baseCfg := sharedCfg
				if userConfigLoaded {
					if uBase, berr := config.Load(ctx, root, config.LoadOptions{
						DisableLocal: true,
						DisableUser:  false,
						HomeDir:      home,
						Env:          opts.Env,
						Platform:     opts.Platform,
					}); berr == nil {
						baseCfg = uBase
					}
				}
				effectiveCfg = baseCfg
			} else {
				effectiveCfg = merged
				localOverrides = slices.Clone(merged.LocalOverrides)
			}
		}
	} else if sharedConfigError == "" {
		// Global / Excluded Mode: .stewardkit.toml is absent.
		merged, merr := config.Load(ctx, root, config.LoadOptions{
			DisableLocal: localMissing,
			DisableUser:  !userConfigLoaded,
			HomeDir:      home,
			Env:          opts.Env,
			Platform:     opts.Platform,
		})
		if merr != nil {
			localConfigError = merr.Error()
			baseCfg, berr := config.Load(ctx, root, config.LoadOptions{
				DisableLocal: true,
				DisableUser:  !userConfigLoaded,
				HomeDir:      home,
				Env:          opts.Env,
				Platform:     opts.Platform,
			})
			if berr != nil {
				fallback, _ := config.DefaultConfigForProfile("standard")
				fallback.Mode = config.ModeGlobal
				baseCfg = fallback
			}
			effectiveCfg = baseCfg
		} else {
			effectiveCfg = merged
			localOverrides = slices.Clone(merged.LocalOverrides)
		}
	} else {
		// Broken .stewardkit.toml: validate local overrides without applying them.
		localOverridesActive = false
		if ovs, verr := config.ValidateLocalConfig(root); verr != nil {
			localConfigError = verr.Error()
		} else {
			localOverrides = ovs
		}
		fallback, _ := config.DefaultConfigForProfile("standard")
		fallback.Mode = config.ModeProject
		fallback.ConfigWarnings = slices.Clone(userWarnings)
		effectiveCfg = fallback
	}

	results := []checks.CheckResult{
		checkRuntime(),
		CheckDiskSpaceWithOptions(root, effectiveCfg, opts.MinFreeGB, opts.DiskUsageFn),
		checkKitManifests(resolvedKit),
		checkGlobalInstall(resolveOpts, resolvedKit),
		checkSpecialists(ctx, root, resolveOpts, effectiveCfg, resolvedKit, opts, sharedConfigError),
		checkUserConfig(ucPath, userConfigLoaded, effectiveCfg.Mode, userConfigError),
		checkLocalConfig(localOverrides, localConfigError, localOverridesActive),
	}
	if len(effectiveCfg.ConfigWarnings) > 0 {
		results = append(results, checks.CheckResult{
			Name:   "schema_version",
			Status: checks.StatusWarn,
			Detail: strings.Join(effectiveCfg.ConfigWarnings, "; "),
		})
	}
	if backfillChk, needed := checkConfigBackfill(root, resolveOpts, effectiveCfg, sharedConfigError, userConfigLoaded, userConfigError); needed {
		results = append(results, backfillChk)
	}
	results = append(results,
		checkRepoSyncInternal(ctx, root, loadedCfg, sharedConfigError, effectiveCfg.Mode),
		CheckGitHygiene(ctx, root, effectiveCfg),
		CheckTestsParity(ctx, root, effectiveCfg),
	)
	if effectiveCfg.Mode == config.ModeProject && sharedConfigError == "" && effectiveCfg.Docs.NitsDir != "" {
		results = append(results, checkNitsHygiene(ctx, root, effectiveCfg))
	}

	return &DoctorReport{
		OK:                !checks.HasFailures(results),
		Mode:              effectiveCfg.Mode,
		Profile:           effectiveCfg.Profile,
		OrchestrationMode: effectiveCfg.OrchestrationMode,
		RepoRoot:          root,
		Checks:            results,
	}, nil
}

// --- Filesystem and formatting helpers ---

func isDirSafe(p string) bool {
	if _, err := fsutil.ResolvePathStrictCycles(p); err != nil {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func isRegularFileFollowingSymlinks(p string) bool {
	resolved, err := fsutil.ResolvePathStrictCycles(p)
	if err != nil {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular()
}

func pathExistsSafe(p string) bool {
	if _, err := fsutil.ResolvePathStrictCycles(p); err != nil {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func isBrokenSymlink(p string) bool {
	isLink, err := fsutil.IsSymlinkOrJunction(p)
	if err != nil || !isLink {
		return false
	}
	_, serr := os.Stat(p)
	return serr != nil
}

func readRegularBytesFollowingSymlinks(p string, maxBytes int64, rejectOversize bool) ([]byte, error) {
	resolved, err := fsutil.ResolvePathStrictCycles(p)
	if err != nil {
		return nil, err
	}
	return readRegularBytesNoFollow(resolved, maxBytes, rejectOversize)
}

func readRegularUTF8FollowingSymlinks(p string, maxBytes int64) (string, error) {
	data, err := readRegularBytesFollowingSymlinks(p, maxBytes, true)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%w: %s", fsutil.ErrInvalidUTF8, p)
	}
	return string(data), nil
}

func joinPreservingRaw(base, rel string) string {
	sep := string(os.PathSeparator)
	var parts []string
	start := 0
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' || rel[i] == '\\' {
			if i > start {
				parts = append(parts, rel[start:i])
			}
			start = i + 1
		}
	}
	if start < len(rel) {
		parts = append(parts, rel[start:])
	}
	if len(parts) == 0 {
		return base
	}
	tail := strings.Join(parts, sep)
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

func formatIntWithCommas(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatGeneralFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func pythonRepr(s string) string {
	useDouble := strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"')
	quote := byte('\'')
	if useDouble {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case rune(quote):
			b.WriteByte('\\')
			b.WriteByte(quote)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte(quote)
	return b.String()
}
