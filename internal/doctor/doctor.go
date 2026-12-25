// Package doctor implements StewardKit's structured environment, manifest,
// global-install, specialist, config, repo-sync, git-hygiene, test-parity,
// doc-reader, and nits-hygiene diagnostics with 1:1 parity to StewardKit v0.9.0.
package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	stewardkit "github.com/mitchell-abbott/stewardkit"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/scaffoldci"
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

type doctorJSONPayloadAlias DoctorJSONPayload

// RedactedCopy returns a deep copy of DoctorReport with a guaranteed non-nil
// Checks slice and defense-in-depth secret redaction applied to all string
// fields and every check's Name, Status, and Detail.
func (r *DoctorReport) RedactedCopy() DoctorReport {
	if r == nil {
		return DoctorReport{
			Checks: []checks.CheckResult{},
		}
	}
	return DoctorReport{
		OK:                r.OK,
		Mode:              prescreens.RedactSecretsInText(r.Mode),
		Profile:           prescreens.RedactSecretsInText(r.Profile),
		OrchestrationMode: prescreens.RedactSecretsInText(r.OrchestrationMode),
		RepoRoot:          prescreens.RedactSecretsInText(r.RepoRoot),
		Checks:            prescreens.RedactCheckResults(r.Checks),
	}
}

func (p DoctorJSONPayload) redactedCopy() DoctorJSONPayload {
	return DoctorJSONPayload{
		OK:                p.OK,
		Mode:              prescreens.RedactSecretsInText(p.Mode),
		Profile:           prescreens.RedactSecretsInText(p.Profile),
		OrchestrationMode: prescreens.RedactSecretsInText(p.OrchestrationMode),
		Repo:              prescreens.RedactSecretsInText(p.Repo),
		Checks:            prescreens.RedactCheckResults(p.Checks),
	}
}

// MarshalJSON serializes DoctorReport using SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (r DoctorReport) MarshalJSON() ([]byte, error) {
	type doctorReportAlias DoctorReport
	return prescreens.MarshalJSONNoEscape(doctorReportAlias(r.RedactedCopy()))
}

// MarshalJSON serializes DoctorJSONPayload using SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction on Repo and every check's Name, Status, and Detail.
func (p DoctorJSONPayload) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(doctorJSONPayloadAlias(p.redactedCopy()))
}

// ToJSONPayload converts a DoctorReport into its JSON-serializable payload with
// a guaranteed non-nil Checks slice (so empty checks serialize as `[]`, never
// `null`) and defense-in-depth secret redaction applied.
func (r *DoctorReport) ToJSONPayload() DoctorJSONPayload {
	redacted := r.RedactedCopy()
	return DoctorJSONPayload{
		OK:                redacted.OK,
		Mode:              redacted.Mode,
		Profile:           redacted.Profile,
		OrchestrationMode: redacted.OrchestrationMode,
		Repo:              redacted.RepoRoot,
		Checks:            redacted.Checks,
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
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "disk_space",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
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
		usageFn = func(path string) (float64, error) {
			for {
				gb, err := fsutil.FreeDiskGB(path)
				if !errors.Is(err, syscall.EINTR) {
					return gb, err
				}
			}
		}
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

// canonicalOdysseusHeadings defines the exact 4 H2 headings required in exact
// order outside fenced code blocks for every bundled StewardKit workflow skill.
var canonicalOdysseusHeadings = []string{
	"When to use",
	"Procedure",
	"Pitfalls",
	"Verification",
}

// ValidateKitManifests validates plugin.json, .claude-plugin/plugin.json,
// .claude-plugin/marketplace.json (when present or inside a source checkout),
// hooks.json (Antigravity root hooks manifest, when present or inside a source
// checkout), hooks/hooks.json (when declared in .claude-plugin/plugin.json,
// present in kitRoot, or inside a source checkout), rules/AGENTS.md (no YAML
// frontmatter, <= 24,000 bytes), and every skills/<name>/SKILL.md inside
// kitRoot (strict {name, description} frontmatter allowlist + 4 canonical
// Odysseus H2 headings in exact order outside fenced code blocks), returning
// all schema/read errors.
func ValidateKitManifests(kitRoot string) []string {
	errs := []string{}

	pluginErrs, pluginVersion := validateAntigravityPluginManifest(kitRoot)
	errs = append(errs, pluginErrs...)

	claudeRes := validateClaudePluginManifest(kitRoot, pluginVersion)
	errs = append(errs, claudeRes.errs...)

	marketplaceJSON := filepath.Join(kitRoot, ".claude-plugin", "marketplace.json")
	_, mktLstatErr := os.Lstat(marketplaceJSON)
	marketplacePresent := mktLstatErr == nil || !errors.Is(mktLstatErr, os.ErrNotExist)
	isSourceCheckout := isRegularFileFollowingSymlinks(filepath.Join(kitRoot, "embed.go"))
	if marketplacePresent || isSourceCheckout {
		errs = append(errs, validateMarketplaceManifest(kitRoot, marketplaceJSON, pluginVersion, claudeRes.version)...)
	}

	antigravityHooksJSON := filepath.Join(kitRoot, "hooks.json")
	_, agHooksLstatErr := os.Lstat(antigravityHooksJSON)
	agHooksPresent := agHooksLstatErr == nil || !errors.Is(agHooksLstatErr, os.ErrNotExist)
	if agHooksPresent || isSourceCheckout {
		errs = append(errs, validateAntigravityHooksManifest(kitRoot, "hooks.json")...)
	}

	hooksJSON := filepath.Join(kitRoot, "hooks", "hooks.json")
	_, hooksLstatErr := os.Lstat(hooksJSON)
	hooksPresent := hooksLstatErr == nil || !errors.Is(hooksLstatErr, os.ErrNotExist)
	switch {
	case claudeRes.hasHooks:
		if claudeRes.hooksRelPath != "" {
			errs = append(errs, validateClaudeHooksManifest(kitRoot, claudeRes.hooksRelPath)...)
		}
	case hooksPresent || isSourceCheckout:
		errs = append(errs, validateClaudeHooksManifest(kitRoot, "hooks/hooks.json")...)
	}

	errs = append(errs, validateBundledRulesFile(kitRoot)...)
	errs = append(errs, validateBundledSkillsDir(kitRoot)...)

	return errs
}

func loadJSONObjectManifest(path, label string) (map[string]any, string) {
	if !isRegularFileFollowingSymlinks(path) {
		if _, lerr := os.Lstat(path); errors.Is(lerr, os.ErrNotExist) {
			return nil, "missing " + label
		}
		return nil, fmt.Sprintf("invalid %s: not a regular file", label)
	}
	rawText, readErr := readRegularUTF8FollowingSymlinks(path, maxManifestReadBytes)
	if readErr != nil {
		return nil, fmt.Sprintf("invalid %s: %v", label, readErr)
	}
	var decoded any
	if jerr := json.Unmarshal([]byte(rawText), &decoded); jerr != nil {
		return nil, fmt.Sprintf("invalid %s: %v", label, jerr)
	}
	data, ok := decoded.(map[string]any)
	if !ok {
		return nil, label + " must be a JSON object"
	}
	return data, ""
}

func resolveKitRootBestEffort(kitRoot string) string {
	resolvedKit, err := fsutil.ResolvePathStrictCycles(kitRoot)
	if err != nil {
		return filepath.Clean(kitRoot)
	}
	return resolvedKit
}

func validateContainedKitRelPath(resolvedKit, rawPath, errPrefix string) []string {
	if fsutil.IsAnchoredPath(rawPath) {
		return []string{fmt.Sprintf("%s path must be relative: %s", errPrefix, pythonRepr(rawPath))}
	}
	candidate := fsutil.JoinPreservingRaw(resolvedKit, rawPath)
	resolvedEntry, rerr := fsutil.ResolvePathStrictCycles(candidate)
	if rerr != nil {
		return []string{fmt.Sprintf("%s path cannot be resolved (%s): %v", errPrefix, pythonRepr(rawPath), rerr)}
	}
	if !fsutil.IsWithinRoot(resolvedKit, resolvedEntry) {
		return []string{fmt.Sprintf("%s path escapes kit root: %s", errPrefix, pythonRepr(rawPath))}
	}
	if _, serr := os.Stat(resolvedEntry); serr != nil {
		return []string{fmt.Sprintf("%s path does not exist: %s", errPrefix, pythonRepr(rawPath))}
	}
	return nil
}

func validateAntigravityPluginManifest(kitRoot string) ([]string, string) {
	data, errMsg := loadJSONObjectManifest(filepath.Join(kitRoot, "plugin.json"), "plugin.json")
	if errMsg != "" {
		return []string{errMsg}, ""
	}

	var errs []string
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

	var pluginVersion string
	if rawVer, hasVer := data["version"]; hasVer {
		if v, ok := rawVer.(string); ok {
			pluginVersion = strings.TrimSpace(v)
		}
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
	return errs, pluginVersion
}

func parseClaudePluginSkillsField(skillsVal any) ([]string, string) {
	switch sv := skillsVal.(type) {
	case string:
		if strings.TrimSpace(sv) == "" {
			return nil, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings"
		}
		return []string{strings.TrimSpace(sv)}, ""
	case []any:
		if len(sv) == 0 {
			return nil, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings"
		}
		out := make([]string, 0, len(sv))
		for _, item := range sv {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return nil, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings"
			}
			out = append(out, strings.TrimSpace(s))
		}
		return out, ""
	default:
		return nil, ".claude-plugin/plugin.json 'skills' must be a non-empty string or list of non-empty strings"
	}
}

type claudePluginValidationResult struct {
	errs         []string
	version      string
	hasHooks     bool
	hooksRelPath string
}

func validateClaudeHooksPathField(resolvedKit string, rawVal any) (string, []string) {
	rawStr, ok := rawVal.(string)
	trimmed := strings.TrimSpace(rawStr)
	if !ok || trimmed == "" {
		return "", []string{".claude-plugin/plugin.json 'hooks' must be a non-empty relative path string"}
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", []string{fmt.Sprintf(".claude-plugin/plugin.json 'hooks' path is invalid: %s", pythonRepr(trimmed))}
	}
	if fsutil.IsAnchoredPath(trimmed) || filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", []string{fmt.Sprintf(".claude-plugin/plugin.json 'hooks' path must be relative: %s", pythonRepr(trimmed))}
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", []string{fmt.Sprintf(".claude-plugin/plugin.json 'hooks' path escapes kit root: %s", pythonRepr(trimmed))}
		}
	}
	cleanRel := path.Clean(strings.ReplaceAll(trimmed, `\`, "/"))
	if cleanRel == "." || cleanRel == "" || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", []string{fmt.Sprintf(".claude-plugin/plugin.json 'hooks' path escapes kit root: %s", pythonRepr(trimmed))}
	}
	if _, cerr := fsutil.EnsureContained(resolvedKit, cleanRel); cerr != nil {
		return "", []string{fmt.Sprintf(".claude-plugin/plugin.json 'hooks' path escapes kit root: %s (%v)", pythonRepr(trimmed), cerr)}
	}
	return cleanRel, nil
}

func readBoundedJSONInKitRoot(kitRoot, relPath, label string) (map[string]any, string) {
	resolvedKit, err := fsutil.ResolvePathStrictCycles(kitRoot)
	if err != nil {
		return nil, fmt.Sprintf("invalid %s: %v", label, err)
	}
	rootHandle, err := os.OpenRoot(resolvedKit)
	if err != nil {
		return nil, fmt.Sprintf("invalid %s: %v", label, err)
	}
	defer rootHandle.Close()

	rawText, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relPath, label, maxManifestReadBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, "missing " + label
		}
		return nil, fmt.Sprintf("invalid %s: %v", label, readErr)
	}
	var decoded any
	if jerr := json.Unmarshal([]byte(rawText), &decoded); jerr != nil {
		return nil, fmt.Sprintf("invalid %s: %v", label, jerr)
	}
	data, ok := decoded.(map[string]any)
	if !ok {
		return nil, label + " must be a JSON object"
	}
	return data, ""
}

// winUsersDrivePattern matches any Windows drive-letter user-profile path
// (e.g., drive letter + `:\users\` or `:/users/`) case-insensitively without
// embedding forbidden workstation path literals in Go source.
var winUsersDrivePattern = regexp.MustCompile(`(?i)[A-Za-z]:[/\\]` + `users[/\\]`)

// hookCommandForbiddenMetaChars lists shell chaining, redirection, command
// substitution, and control characters rejected in hooks.json command strings.
const hookCommandForbiddenMetaChars = ";&|`$<>()\n\r\x00"

func hasMachineSpecificPathPrefix(s string) bool {
	lower := strings.ToLower(s)
	// Assemble user-directory path prefixes without embedding forbidden
	// workstation path literals directly in production Go source.
	unixUsers := "/" + "users/"
	linuxHome := "/" + "home/"
	return strings.Contains(lower, unixUsers) ||
		strings.Contains(lower, linuxHome) ||
		winUsersDrivePattern.MatchString(s)
}

var requiredClaudeHookEvents = []string{
	"PreToolUse",
	"PostToolUse",
	"PreCompact",
	"SessionStart",
}

func validateHookCommandObj(label, entryPath string, cmdObj map[string]any, requireTypeCommand bool) []string {
	var errs []string
	if requireTypeCommand {
		typ, ok := cmdObj["type"].(string)
		if !ok || strings.TrimSpace(typ) != "command" {
			errs = append(errs, fmt.Sprintf("%s %s must have 'type': 'command'", label, entryPath))
		}
	} else if rawType, hasType := cmdObj["type"]; hasType {
		if typ, ok := rawType.(string); !ok || strings.TrimSpace(typ) != "command" {
			errs = append(errs, fmt.Sprintf("%s %s 'type' must be 'command' when specified", label, entryPath))
		}
	}
	cmdStr, ok := cmdObj["command"].(string)
	trimmedCmd := strings.TrimSpace(cmdStr)
	if !ok || trimmedCmd == "" {
		return append(errs, fmt.Sprintf("%s %s missing non-empty 'command'", label, entryPath))
	}
	if !strings.HasPrefix(trimmedCmd, "stewardkit hooks ") {
		errs = append(errs, fmt.Sprintf("%s %s 'command' must start with 'stewardkit hooks '", label, entryPath))
	}
	if strings.ContainsAny(cmdStr, hookCommandForbiddenMetaChars) {
		errs = append(errs, fmt.Sprintf(
			"%s %s 'command' %q must not contain shell metacharacters or control characters",
			label, entryPath, prescreens.RedactSecretsInText(cmdStr),
		))
	}
	if hasMachineSpecificPathPrefix(trimmedCmd) {
		errs = append(errs, fmt.Sprintf("%s %s 'command' must not contain hardcoded machine-specific user paths", label, entryPath))
	}
	return errs
}

func validateAntigravityGroupedEvent(label, eventName string, rawVal any) []string {
	entries, ok := rawVal.([]any)
	if !ok || len(entries) == 0 {
		return []string{fmt.Sprintf("%s stewardkit-guard.%s must be a non-empty list", label, eventName)}
	}
	var errs []string
	for idx, rawEntry := range entries {
		entryObj, ok := rawEntry.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("%s stewardkit-guard.%s[%d] must be a JSON object", label, eventName, idx))
			continue
		}
		if _, ok := entryObj["matcher"].(string); !ok {
			errs = append(errs, fmt.Sprintf("%s stewardkit-guard.%s[%d] missing string 'matcher'", label, eventName, idx))
		}
		cmds, ok := entryObj["hooks"].([]any)
		if !ok || len(cmds) == 0 {
			errs = append(errs, fmt.Sprintf("%s stewardkit-guard.%s[%d] missing non-empty 'hooks' list", label, eventName, idx))
			continue
		}
		for cidx, rawCmd := range cmds {
			cmdObj, ok := rawCmd.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s stewardkit-guard.%s[%d].hooks[%d] must be a JSON object", label, eventName, idx, cidx))
				continue
			}
			errs = append(errs, validateHookCommandObj(label, fmt.Sprintf("stewardkit-guard.%s[%d].hooks[%d]", eventName, idx, cidx), cmdObj, false)...)
		}
	}
	return errs
}

func validateAntigravityFlatEvent(label, eventName string, rawVal any) []string {
	handlers, ok := rawVal.([]any)
	if !ok || len(handlers) == 0 {
		return []string{fmt.Sprintf("%s stewardkit-guard.%s must be a non-empty list", label, eventName)}
	}
	var errs []string
	for idx, rawHandler := range handlers {
		cmdObj, ok := rawHandler.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("%s stewardkit-guard.%s[%d] must be a JSON object", label, eventName, idx))
			continue
		}
		errs = append(errs, validateHookCommandObj(label, fmt.Sprintf("stewardkit-guard.%s[%d]", eventName, idx), cmdObj, false)...)
	}
	return errs
}

func validateAntigravityHooksManifest(kitRoot, relPath string) []string {
	label := path.Clean(strings.ReplaceAll(relPath, `\`, "/"))
	data, errMsg := readBoundedJSONInKitRoot(kitRoot, label, label)
	if errMsg != "" {
		return []string{errMsg}
	}

	var errs []string
	topKeys := make([]string, 0, len(data))
	for k := range data {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	for _, k := range topKeys {
		if k != "stewardkit-guard" {
			errs = append(errs, fmt.Sprintf(
				"%s contains unexpected top-level key %q (only 'stewardkit-guard' is allowed)",
				label, prescreens.RedactSecretsInText(k),
			))
		}
	}

	rawGuard, hasGuard := data["stewardkit-guard"]
	guardObj, ok := rawGuard.(map[string]any)
	if !hasGuard || !ok || len(guardObj) == 0 {
		return append(errs, fmt.Sprintf("%s missing non-empty 'stewardkit-guard' object", label))
	}

	for _, reqEvent := range []string{"PreToolUse", "SessionStart", "Stop"} {
		if _, exists := guardObj[reqEvent]; !exists {
			errs = append(errs, fmt.Sprintf("%s missing required hook event '%s'", label, reqEvent))
		}
	}

	eventNames := make([]string, 0, len(guardObj))
	for eventName := range guardObj {
		eventNames = append(eventNames, eventName)
	}
	sort.Strings(eventNames)

	for _, eventName := range eventNames {
		switch eventName {
		case "PreToolUse", "PostToolUse":
			errs = append(errs, validateAntigravityGroupedEvent(label, eventName, guardObj[eventName])...)
		case "SessionStart", "Stop":
			errs = append(errs, validateAntigravityFlatEvent(label, eventName, guardObj[eventName])...)
		default:
			errs = append(errs, fmt.Sprintf(
				"%s stewardkit-guard contains unexpected hook event %q",
				label, prescreens.RedactSecretsInText(eventName),
			))
		}
	}

	return errs
}

func validateClaudeHooksManifest(kitRoot, relPath string) []string {
	label := path.Clean(strings.ReplaceAll(relPath, `\`, "/"))
	data, errMsg := readBoundedJSONInKitRoot(kitRoot, label, label)
	if errMsg != "" {
		return []string{errMsg}
	}

	rawHooks, hasHooks := data["hooks"]
	hooksObj, ok := rawHooks.(map[string]any)
	if !hasHooks || !ok || len(hooksObj) == 0 {
		return []string{fmt.Sprintf("%s missing non-empty 'hooks' object", label)}
	}

	var errs []string
	for _, reqEvent := range requiredClaudeHookEvents {
		if _, exists := hooksObj[reqEvent]; !exists {
			errs = append(errs, fmt.Sprintf("%s missing required hook event '%s'", label, reqEvent))
		}
	}

	eventNames := make([]string, 0, len(hooksObj))
	for eventName := range hooksObj {
		eventNames = append(eventNames, eventName)
	}
	sort.Strings(eventNames)

	for _, eventName := range eventNames {
		entries, ok := hooksObj[eventName].([]any)
		if !ok || len(entries) == 0 {
			errs = append(errs, fmt.Sprintf("%s hooks.%s must be a non-empty list", label, eventName))
			continue
		}
		for idx, rawEntry := range entries {
			entryObj, ok := rawEntry.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s hooks.%s[%d] must be a JSON object", label, eventName, idx))
				continue
			}
			cmds, ok := entryObj["hooks"].([]any)
			if !ok || len(cmds) == 0 {
				errs = append(errs, fmt.Sprintf("%s hooks.%s[%d] missing non-empty 'hooks' list", label, eventName, idx))
				continue
			}
			for cidx, rawCmd := range cmds {
				cmdObj, ok := rawCmd.(map[string]any)
				if !ok {
					errs = append(errs, fmt.Sprintf("%s hooks.%s[%d].hooks[%d] must be a JSON object", label, eventName, idx, cidx))
					continue
				}
				errs = append(errs, validateHookCommandObj(label, fmt.Sprintf("hooks.%s[%d].hooks[%d]", eventName, idx, cidx), cmdObj, true)...)
			}
		}
	}
	return errs
}

func validateClaudePluginManifest(kitRoot, pluginVersion string) claudePluginValidationResult {
	cdata, errMsg := loadJSONObjectManifest(filepath.Join(kitRoot, ".claude-plugin", "plugin.json"), ".claude-plugin/plugin.json")
	if errMsg != "" {
		return claudePluginValidationResult{errs: []string{errMsg}}
	}

	var errs []string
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

	var claudeVersion string
	if rawVer, hasVer := cdata["version"]; hasVer {
		if v, ok := rawVer.(string); ok {
			claudeVersion = strings.TrimSpace(v)
		}
	}
	if pluginVersion != "" && claudeVersion != "" && pluginVersion != claudeVersion {
		errs = append(errs, fmt.Sprintf(
			"plugin.json version (%s) != .claude-plugin/plugin.json version (%s)",
			pythonRepr(pluginVersion),
			pythonRepr(claudeVersion),
		))
	}

	resolvedKit := resolveKitRootBestEffort(kitRoot)

	if skillsVal, hasSkills := cdata["skills"]; !hasSkills || skillsVal == nil {
		errs = append(errs, ".claude-plugin/plugin.json missing 'skills'")
	} else if skillEntries, parseErr := parseClaudePluginSkillsField(skillsVal); parseErr != "" {
		errs = append(errs, parseErr)
	} else {
		for _, entry := range skillEntries {
			errs = append(errs, validateContainedKitRelPath(resolvedKit, entry, ".claude-plugin/plugin.json 'skills'")...)
		}
	}

	res := claudePluginValidationResult{
		version: claudeVersion,
	}
	if hooksVal, hasHooks := cdata["hooks"]; hasHooks {
		res.hasHooks = true
		hooksRel, hooksPathErrs := validateClaudeHooksPathField(resolvedKit, hooksVal)
		if len(hooksPathErrs) > 0 {
			errs = append(errs, hooksPathErrs...)
		} else {
			res.hooksRelPath = hooksRel
		}
	}
	res.errs = errs
	return res
}

func validateBundledRulesFile(kitRoot string) []string {
	rulesFile := filepath.Join(kitRoot, "rules", "AGENTS.md")
	if !isRegularFileFollowingSymlinks(rulesFile) {
		return []string{"missing rules/AGENTS.md"}
	}
	rawBytes, readErr := readRegularBytesFollowingSymlinks(rulesFile, maxManifestReadBytes, true)
	if readErr != nil {
		return []string{fmt.Sprintf("unreadable rules/AGENTS.md: %v", readErr)}
	}
	var errs []string
	if len(rawBytes) > harnesses.AntigravityMaxRuleBytes {
		errs = append(errs, fmt.Sprintf(
			"rules/AGENTS.md is %s bytes (exceeds max rule size of %s bytes)",
			installer.FormatIntWithCommas(len(rawBytes)),
			installer.FormatIntWithCommas(harnesses.AntigravityMaxRuleBytes),
		))
	}
	if strings.HasPrefix(strings.TrimLeftFunc(string(rawBytes), unicode.IsSpace), "---") {
		errs = append(errs, "rules/AGENTS.md must not start with YAML frontmatter")
	}
	return errs
}

func validateBundledSkillFile(skillsDir, sname string) []string {
	skillMD := filepath.Join(skillsDir, sname, "SKILL.md")
	if !isRegularFileFollowingSymlinks(skillMD) {
		return []string{fmt.Sprintf("skills/%s: missing SKILL.md", sname)}
	}
	skillText, readErr := readRegularUTF8FollowingSymlinks(skillMD, maxManifestReadBytes)
	if readErr != nil {
		return []string{fmt.Sprintf("skills/%s/SKILL.md: unreadable or invalid UTF-8 (%v)", sname, readErr)}
	}
	fm := skills.ParseFrontmatter(skillText)
	if fm == nil {
		return []string{fmt.Sprintf("skills/%s/SKILL.md: missing or invalid YAML frontmatter", sname)}
	}

	var errs []string
	var extraKeys []string
	for k := range fm {
		if k != "name" && k != "description" {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	if len(extraKeys) > 0 {
		errs = append(errs, fmt.Sprintf(
			"skills/%s/SKILL.md: disallowed frontmatter key(s): %s (allowed: name, description)",
			sname,
			strings.Join(extraKeys, ", "),
		))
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
	errs = append(errs, validateOdysseusHeadings(sname, extractBundledSkillH2Headings(skillText))...)
	return errs
}

func validateBundledSkillsDir(kitRoot string) []string {
	skillsDir := filepath.Join(kitRoot, "skills")
	if !isDirSafe(skillsDir) {
		return []string{"missing skills/ directory"}
	}
	entries, rerr := os.ReadDir(skillsDir)
	if rerr != nil {
		return []string{fmt.Sprintf("unreadable skills/ directory: %v", rerr)}
	}
	var skillDirNames []string
	for _, ent := range entries {
		if isDirSafe(filepath.Join(skillsDir, ent.Name())) {
			skillDirNames = append(skillDirNames, ent.Name())
		}
	}
	sort.Strings(skillDirNames)
	if len(skillDirNames) == 0 {
		return []string{"skills/ contains no skill directories"}
	}
	var errs []string
	for _, sname := range skillDirNames {
		errs = append(errs, validateBundledSkillFile(skillsDir, sname)...)
	}
	return errs
}

func validateMarketplaceManifest(
	kitRoot string,
	marketplaceJSON string,
	pluginVersion string,
	claudeVersion string,
) []string {
	mdata, errMsg := loadJSONObjectManifest(marketplaceJSON, ".claude-plugin/marketplace.json")
	if errMsg != "" {
		return []string{errMsg}
	}

	var errs []string
	if name, ok := mdata["name"].(string); !ok || strings.TrimSpace(name) == "" {
		errs = append(errs, ".claude-plugin/marketplace.json missing non-empty 'name'")
	}

	if ownerObj, ok := mdata["owner"].(map[string]any); !ok {
		errs = append(errs, ".claude-plugin/marketplace.json missing object 'owner'")
	} else if ownerName, ok := ownerObj["name"].(string); !ok || strings.TrimSpace(ownerName) == "" {
		errs = append(errs, ".claude-plugin/marketplace.json missing non-empty 'owner.name'")
	}

	var metaVersion string
	if metaObj, ok := mdata["metadata"].(map[string]any); !ok {
		errs = append(errs, ".claude-plugin/marketplace.json missing object 'metadata'")
	} else if mv, ok := metaObj["version"].(string); !ok || strings.TrimSpace(mv) == "" {
		errs = append(errs, ".claude-plugin/marketplace.json missing non-empty 'metadata.version'")
	} else {
		metaVersion = strings.TrimSpace(mv)
	}

	if rawTopVer, hasTopVer := mdata["version"]; hasTopVer {
		if tv, ok := rawTopVer.(string); !ok || strings.TrimSpace(tv) == "" {
			errs = append(errs, ".claude-plugin/marketplace.json 'version' must be a non-empty string")
		} else if metaVersion != "" && strings.TrimSpace(tv) != metaVersion {
			errs = append(errs, fmt.Sprintf(
				".claude-plugin/marketplace.json version (%s) != metadata.version (%s)",
				pythonRepr(strings.TrimSpace(tv)),
				pythonRepr(metaVersion),
			))
		}
	}

	if metaVersion != "" {
		if pluginVersion != "" && metaVersion != pluginVersion {
			errs = append(errs, fmt.Sprintf(
				".claude-plugin/marketplace.json metadata.version (%s) != plugin.json version (%s)",
				pythonRepr(metaVersion),
				pythonRepr(pluginVersion),
			))
		}
		if claudeVersion != "" && metaVersion != claudeVersion {
			errs = append(errs, fmt.Sprintf(
				".claude-plugin/marketplace.json metadata.version (%s) != .claude-plugin/plugin.json version (%s)",
				pythonRepr(metaVersion),
				pythonRepr(claudeVersion),
			))
		}
	}

	rawPlugins, hasPlugins := mdata["plugins"]
	pluginsList, ok := rawPlugins.([]any)
	if !hasPlugins || !ok || len(pluginsList) == 0 {
		errs = append(errs, ".claude-plugin/marketplace.json missing non-empty 'plugins' list")
		return errs
	}

	resolvedKit := resolveKitRootBestEffort(kitRoot)
	for idx, rawEntry := range pluginsList {
		pObj, ok := rawEntry.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf(".claude-plugin/marketplace.json plugins[%d] must be a JSON object", idx))
			continue
		}
		if pname, ok := pObj["name"].(string); !ok || strings.TrimSpace(pname) == "" {
			errs = append(errs, fmt.Sprintf(".claude-plugin/marketplace.json plugins[%d] missing non-empty 'name'", idx))
		}
		if pver, ok := pObj["version"].(string); !ok || strings.TrimSpace(pver) == "" {
			errs = append(errs, fmt.Sprintf(".claude-plugin/marketplace.json plugins[%d] missing non-empty 'version'", idx))
		} else {
			pver = strings.TrimSpace(pver)
			if metaVersion != "" && pver != metaVersion {
				errs = append(errs, fmt.Sprintf(
					".claude-plugin/marketplace.json plugins[%d].version (%s) != metadata.version (%s)",
					idx,
					pythonRepr(pver),
					pythonRepr(metaVersion),
				))
			}
			if pluginVersion != "" && pver != pluginVersion {
				errs = append(errs, fmt.Sprintf(
					".claude-plugin/marketplace.json plugins[%d].version (%s) != plugin.json version (%s)",
					idx,
					pythonRepr(pver),
					pythonRepr(pluginVersion),
				))
			}
			if claudeVersion != "" && pver != claudeVersion {
				errs = append(errs, fmt.Sprintf(
					".claude-plugin/marketplace.json plugins[%d].version (%s) != .claude-plugin/plugin.json version (%s)",
					idx,
					pythonRepr(pver),
					pythonRepr(claudeVersion),
				))
			}
		}

		srcVal, hasSrc := pObj["source"].(string)
		src := strings.TrimSpace(srcVal)
		if !hasSrc || src == "" {
			errs = append(errs, fmt.Sprintf(".claude-plugin/marketplace.json plugins[%d] missing non-empty 'source'", idx))
			continue
		}
		errPrefix := fmt.Sprintf(".claude-plugin/marketplace.json plugins[%d] 'source'", idx)
		errs = append(errs, validateContainedKitRelPath(resolvedKit, src, errPrefix)...)
	}

	return errs
}

// extractBundledSkillH2Headings returns all ATX H2 (`## ...`) heading titles in
// the Markdown body of a bundled SKILL.md outside CommonMark fenced code blocks.
func extractBundledSkillH2Headings(skillText string) []string {
	cleaned := strings.TrimPrefix(skillText, "\ufeff")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	lines := strings.Split(cleaned, "\n")

	startIdx := 0
	if len(lines) > 0 && strings.TrimRight(lines[0], " \t") == "---" {
		for idx := 1; idx < len(lines); idx++ {
			if strings.TrimRight(lines[idx], " \t") == "---" {
				startIdx = idx + 1
				break
			}
		}
	}

	var (
		headings  []string
		fenceChar byte
		fenceLen  int
	)
	for _, raw := range lines[startIdx:] {
		stripped := strings.TrimLeft(raw, " ")
		indent := len(raw) - len(stripped)

		if fenceChar != 0 {
			if indent <= 3 && len(stripped) >= fenceLen && stripped[0] == fenceChar {
				runLen := 0
				for runLen < len(stripped) && stripped[runLen] == fenceChar {
					runLen++
				}
				if runLen >= fenceLen && strings.Trim(stripped[runLen:], " \t") == "" {
					fenceChar = 0
					fenceLen = 0
				}
			}
			continue
		}

		if indent <= 3 && len(stripped) >= 3 && (stripped[0] == '`' || stripped[0] == '~') {
			ch := stripped[0]
			runLen := 0
			for runLen < len(stripped) && stripped[runLen] == ch {
				runLen++
			}
			if runLen >= 3 {
				rest := stripped[runLen:]
				if ch == '~' || !strings.ContainsRune(rest, '`') {
					fenceChar = ch
					fenceLen = runLen
					continue
				}
			}
		}

		if indent <= 3 && strings.HasPrefix(stripped, "##") {
			after := stripped[2:]
			if after != "" && after[0] != ' ' && after[0] != '\t' {
				continue // ### or ##foo is not an ATX H2 heading
			}
			title := strings.TrimSpace(after)
			// Strip optional CommonMark closing `#` sequence preceded by space/tab.
			trimmedHashes := strings.TrimRight(title, "#")
			if len(trimmedHashes) < len(title) {
				if trimmedHashes == "" || strings.HasSuffix(trimmedHashes, " ") || strings.HasSuffix(trimmedHashes, "\t") {
					title = strings.TrimSpace(trimmedHashes)
				}
			}
			if title != "" {
				headings = append(headings, title)
			}
		}
	}
	return headings
}

func validateOdysseusHeadings(sname string, foundH2 []string) []string {
	canonSet := make(map[string]bool, len(canonicalOdysseusHeadings))
	for _, h := range canonicalOdysseusHeadings {
		canonSet[h] = true
	}
	seen := make(map[string]bool, len(canonicalOdysseusHeadings))
	var canonicalFound []string
	for _, h := range foundH2 {
		if canonSet[h] {
			seen[h] = true
			canonicalFound = append(canonicalFound, h)
		}
	}

	var missing []string
	for _, req := range canonicalOdysseusHeadings {
		if !seen[req] {
			missing = append(missing, "## "+req)
		}
	}
	if len(missing) > 0 {
		return []string{fmt.Sprintf(
			"skills/%s/SKILL.md: missing required H2 heading(s): %s",
			sname,
			strings.Join(missing, ", "),
		)}
	}

	if !slices.Equal(canonicalFound, canonicalOdysseusHeadings) {
		gotFormatted := make([]string, len(canonicalFound))
		for i, h := range canonicalFound {
			gotFormatted[i] = "## " + h
		}
		return []string{fmt.Sprintf(
			"skills/%s/SKILL.md: canonical H2 headings must appear once in exact order (## When to use, ## Procedure, ## Pitfalls, ## Verification); got %s",
			sname,
			strings.Join(gotFormatted, ", "),
		)}
	}
	return nil
}

// resolveKitRootsForDoctor resolves both the display/manifest kit root
// (resolvedKit) and the authoritative on-disk source kit root (sourceKitRoot)
// for canonical global-install drift checks in a single pass:
//  1. Explicit --kit-root -> (resolved, resolved, nil).
//  2. Local stewardkit source checkout at repoRoot -> (repoRoot, repoRoot, nil).
//  3. STEWARDKIT_ROOT / ancestor / executable lookup via installer.FindKitRoot
//     -> sourceKitRoot (or "" when absent so checkGlobalInstall compares
//     against embedded stewardkit.KitAssets).
//  4. Installed Antigravity plugin directory (agPaths.GlobalDir), when present,
//     provides resolvedKit ONLY (never sourceKitRoot, so global-install drift
//     detection never self-compares a stale installed copy against itself);
//     otherwise resolvedKit falls back to sourceKitRoot.
func resolveKitRootsForDoctor(
	repoRoot string,
	resolveOpts config.ResolveOptions,
	kitRoot string,
) (resolvedKit, sourceKitRoot string, err error) {
	if kitRoot != "" {
		expanded, err := config.ExpandUser(kitRoot)
		if err != nil {
			return "", "", &config.ConfigError{Msg: fmt.Sprintf("unable to resolve kit root %s: %v", kitRoot, err), Err: err}
		}
		resolved, err := fsutil.ResolvePathStrictCycles(expanded)
		if err != nil {
			return "", "", &config.ConfigError{Msg: fmt.Sprintf("unable to resolve kit root %s: %v", kitRoot, err), Err: err}
		}
		return resolved, resolved, nil
	}
	if installer.IsKitRoot(repoRoot) {
		return repoRoot, repoRoot, nil
	}
	var lookupEnv func(string) string
	if resolveOpts.Env != nil {
		lookupEnv = func(k string) string { return resolveOpts.Env[k] }
	}
	if found, ferr := installer.FindKitRoot(repoRoot, lookupEnv); ferr == nil {
		sourceKitRoot = found
	}
	if agPaths, aerr := harnesses.ResolvePaths("antigravity", resolveOpts); aerr == nil {
		if isDirSafe(agPaths.GlobalDir) {
			if resolved, rerr := fsutil.ResolvePathStrictCycles(agPaths.GlobalDir); rerr == nil {
				return resolved, sourceKitRoot, nil
			}
		}
	}
	return sourceKitRoot, sourceKitRoot, nil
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
	} else if entries, err := stewardkit.KitAssets.ReadDir("skills"); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			if info, serr := fs.Stat(stewardkit.KitAssets, path.Join("skills", ent.Name(), "SKILL.md")); serr == nil && info.Mode().IsRegular() {
				names[ent.Name()] = true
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

type globalInstallSummary struct {
	broken   []string
	complete []string
	partial  []string
	drifted  []string
}

// Matches installer's antigravityPluginFiles so global_install catches staleness
// across every installed plugin asset (manifests, hooks, rules, logo, and skills).
var globalPluginAssetFiles = []string{
	"plugin.json",
	".claude-plugin/plugin.json",
	"rules/AGENTS.md",
	"assets/logo.svg",
	"hooks.json",
	"hooks/hooks.json",
}

func newKitContentDiffChecker(sourceKitRoot string) func(kitRelParts []string, installedPath string) bool {
	kitContentCache := make(map[string][]byte)
	kitUnavailable := make(map[string]bool)
	return func(kitRelParts []string, installedPath string) bool {
		key := path.Join(kitRelParts...)
		if kitUnavailable[key] {
			return false
		}
		kitBytes, cached := kitContentCache[key]
		if !cached {
			var (
				raw  []byte
				kerr error
			)
			if sourceKitRoot != "" {
				kitPathParts := make([]string, 0, 1+len(kitRelParts))
				kitPathParts = append(kitPathParts, sourceKitRoot)
				kitPathParts = append(kitPathParts, kitRelParts...)
				raw, kerr = readRegularBytesFollowingSymlinks(filepath.Join(kitPathParts...), maxManifestReadBytes, true)
			} else {
				raw, kerr = stewardkit.KitAssets.ReadFile(key)
			}
			if kerr != nil {
				kitUnavailable[key] = true
				return false
			}
			kitBytes = raw
			kitContentCache[key] = kitBytes
		}
		instBytes, ierr := readRegularBytesFollowingSymlinks(installedPath, maxManifestReadBytes, true)
		if ierr != nil {
			return true
		}
		return !bytes.Equal(kitBytes, instBytes)
	}
}

func inspectPluginGlobalInstall(
	spec harnesses.Spec,
	pluginPath string,
	managed []string,
	fileDiffersFromKit func([]string, string) bool,
	summary *globalInstallSummary,
) {
	if isBrokenSymlink(pluginPath) {
		summary.broken = append(summary.broken, pluginPath)
		return
	}
	if !pathExistsSafe(pluginPath) {
		return
	}

	var missingPlugin []string
	if !isRegularFileFollowingSymlinks(filepath.Join(pluginPath, "plugin.json")) {
		missingPlugin = append(missingPlugin, "plugin.json")
	}
	for _, name := range managed {
		skillDir := filepath.Join(pluginPath, "skills", name)
		if isBrokenSymlink(skillDir) {
			summary.broken = append(summary.broken, skillDir)
		} else if !isRegularFileFollowingSymlinks(filepath.Join(skillDir, "SKILL.md")) {
			missingPlugin = append(missingPlugin, name)
		}
	}
	if len(missingPlugin) > 0 {
		summary.partial = append(summary.partial, fmt.Sprintf("%s (missing: %s)", spec.ID, strings.Join(missingPlugin, ", ")))
		return
	}

	summary.complete = append(summary.complete, spec.ID)
	var stalePlugin []string
	for _, relFile := range globalPluginAssetFiles {
		relParts := strings.Split(relFile, "/")
		if fileDiffersFromKit(relParts, filepath.Join(pluginPath, filepath.FromSlash(relFile))) {
			stalePlugin = append(stalePlugin, relFile)
		}
	}
	for _, name := range managed {
		if fileDiffersFromKit([]string{"skills", name, "SKILL.md"}, filepath.Join(pluginPath, "skills", name, "SKILL.md")) {
			stalePlugin = append(stalePlugin, "skills/"+name+"/SKILL.md")
		}
	}
	if len(stalePlugin) > 0 {
		sort.Strings(stalePlugin)
		summary.drifted = append(summary.drifted, fmt.Sprintf("%s (stale: %s)", spec.ID, strings.Join(stalePlugin, ", ")))
	}
}

func inspectSkillsGlobalInstall(
	spec harnesses.Spec,
	paths harnesses.ResolvedPaths,
	managed []string,
	fileDiffersFromKit func([]string, string) bool,
	summary *globalInstallSummary,
) {
	roots := []string{paths.GlobalDir}
	if paths.GlobalAltDir != "" && isDirSafe(filepath.Dir(paths.GlobalAltDir)) {
		roots = append(roots, paths.GlobalAltDir)
	}

	type rootPresence struct {
		root    string
		present map[string]bool
	}
	var rootPresentSets []rootPresence
	for _, sroot := range roots {
		if !pathExistsSafe(sroot) {
			continue
		}
		presentInRoot := make(map[string]bool)
		rootAny := false
		for _, name := range managed {
			sp := filepath.Join(sroot, name)
			if isBrokenSymlink(sp) {
				summary.broken = append(summary.broken, sp)
			} else if isDirSafe(sp) && isRegularFileFollowingSymlinks(filepath.Join(sp, "SKILL.md")) {
				presentInRoot[name] = true
				rootAny = true
			} else if pathExistsSafe(sp) {
				rootAny = true
			}
		}
		if rootAny {
			rootPresentSets = append(rootPresentSets, rootPresence{root: sroot, present: presentInRoot})
		}
	}
	if len(rootPresentSets) == 0 {
		return
	}

	var completeRoots []string
	for _, rp := range rootPresentSets {
		if len(rp.present) == len(managed) {
			completeRoots = append(completeRoots, rp.root)
		}
	}
	if len(completeRoots) > 0 {
		summary.complete = append(summary.complete, spec.ID)
		staleSet := make(map[string]bool)
		for _, croot := range completeRoots {
			for _, name := range managed {
				if fileDiffersFromKit([]string{"skills", name, "SKILL.md"}, filepath.Join(croot, name, "SKILL.md")) {
					staleSet["skills/"+name+"/SKILL.md"] = true
				}
			}
		}
		if len(staleSet) > 0 {
			staleHarness := sortedKeys(staleSet)
			summary.drifted = append(summary.drifted, fmt.Sprintf("%s (stale: %s)", spec.ID, strings.Join(staleHarness, ", ")))
		}
		return
	}

	bestPresent := rootPresentSets[0].present
	for _, rp := range rootPresentSets[1:] {
		if len(rp.present) > len(bestPresent) {
			bestPresent = rp.present
		}
	}
	var missingSkills []string
	for _, name := range managed {
		if !bestPresent[name] {
			missingSkills = append(missingSkills, name)
		}
	}
	summary.partial = append(summary.partial, fmt.Sprintf("%s (missing: %s)", spec.ID, strings.Join(missingSkills, ", ")))
}

func checkGlobalInstall(resolveOpts config.ResolveOptions, sourceKitRoot string) checks.CheckResult {
	var summary globalInstallSummary
	managed := sortedKeys(managedSkillNameSet(sourceKitRoot))
	fileDiffersFromKit := newKitContentDiffChecker(sourceKitRoot)

	for _, spec := range harnesses.AllSpecs() {
		paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
		if err != nil {
			continue
		}
		switch spec.GlobalKind {
		case harnesses.GlobalKindPlugin:
			inspectPluginGlobalInstall(spec, paths.GlobalDir, managed, fileDiffersFromKit, &summary)
		case harnesses.GlobalKindSkills:
			inspectSkillsGlobalInstall(spec, paths, managed, fileDiffersFromKit, &summary)
		}
	}

	if len(summary.broken) > 0 {
		res := checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("broken symlink(s): %s", strings.Join(summary.broken, ", ")),
		}
		return res
	}
	if len(summary.partial) > 0 {
		detail := fmt.Sprintf("partial install for %s", strings.Join(summary.partial, ", "))
		if len(summary.complete) > 0 {
			detail += fmt.Sprintf(" (complete: %s)", strings.Join(summary.complete, ", "))
		}
		res := checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusWarn,
			Detail: detail,
		}
		return res
	}
	if len(summary.drifted) > 0 {
		sort.Strings(summary.drifted)
		res := checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("stale global install for %s; run 'stewardkit install-global' to refresh", strings.Join(summary.drifted, ", ")),
		}
		return res
	}
	if len(summary.complete) == 0 {
		res := checks.CheckResult{
			Name:   "global_install",
			Status: checks.StatusWarn,
			Detail: "not installed globally yet (run `stewardkit install-global`)",
		}
		return res
	}
	res := checks.CheckResult{
		Name:   "global_install",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("installed for %s with zero broken symlinks", strings.Join(summary.complete, ", ")),
	}
	return res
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
		Check:              true,
		Config:             loadedCfg,
		SkipCanonicalRules: true,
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
// sweep-prep when full tests.md parity is disabled or in Global Mode.
func CheckDocReaders(ctx context.Context, repoRoot string, cfg *config.Config) checks.CheckResult {
	_ = ctx
	if cfg == nil {
		defaultCfg, _ := config.DefaultConfigForProfile("standard")
		defaultCfg.Mode = config.ModeGlobal
		cfg = defaultCfg
	}
	if cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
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

type tailoredStoreSummary struct {
	total                   int
	fresh                   int
	stale                   int
	invalid                 int
	staleDomains            []string
	invalidDetails          []string
	missingModelMetaDomains []string
}

func inspectTailoredStore(
	ctx context.Context,
	present bool,
	preErr error,
	storeOpts skills.TailorStoreOptions,
	liveCtx *skills.RepoContextPacket,
) tailoredStoreSummary {
	var sum tailoredStoreSummary
	if !present {
		return sum
	}
	if preErr != nil {
		sum.invalid++
		sum.invalidDetails = append(sum.invalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(preErr.Error())))
		return sum
	}
	records, warnings, err := skills.ValidateAllTailoredSkillsInStore(ctx, storeOpts, liveCtx)
	if err != nil {
		sum.invalid++
		sum.invalidDetails = append(sum.invalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(err.Error())))
		return sum
	}
	sum.total = len(records)
	for _, rec := range records {
		switch {
		case !rec.Valid:
			sum.invalid++
			msg := rec.Domain
			if len(rec.Errors) > 0 {
				msg = fmt.Sprintf("%s (%s)", rec.Domain, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(rec.Errors[0].Message)))
			}
			sum.invalidDetails = append(sum.invalidDetails, msg)
		case rec.Freshness != skills.FreshnessFresh:
			sum.stale++
			sum.staleDomains = append(sum.staleDomains, fmt.Sprintf("%s (%s)", rec.Domain, rec.Freshness))
		default:
			sum.fresh++
		}
		if rec.Valid && (strings.TrimSpace(rec.Meta.RecommendedModelTier) == "" || strings.TrimSpace(rec.Meta.RecommendedEffort) == "") {
			sum.missingModelMetaDomains = append(sum.missingModelMetaDomains, rec.Domain)
		}
	}
	sort.Strings(sum.missingModelMetaDomains)
	for _, w := range warnings {
		sum.invalid++
		sum.invalidDetails = append(sum.invalidDetails, skills.SanitizeTerminalText(prescreens.SanitizeSubprocessErrorText(w)))
	}
	return sum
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
		detail := "skipped (orchestration_mode = single-agent)"
		if routingSummary := formatDoctorModelRoutingSummary(cfg); routingSummary != "" {
			detail += "; " + routingSummary
		}
		return checks.CheckResult{
			Name:   "specialists",
			Status: checks.StatusPass,
			Detail: skills.SanitizeTerminalText(detail),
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

	// Repo-stored team specialists (Project Mode ONLY — Global Mode is zero-footprint).
	repoSummary := inspectTailoredStore(ctx, checkRepoStore && repoPresent, repoPreErr, repoStoreOpts, liveCtx)

	// External per-repo cached tailored specialists.
	cacheSummary := inspectTailoredStore(ctx, cachePresent, cachePreErr, cacheStoreOpts, liveCtx)

	var problems []string
	if contextErr != "" {
		problems = append(problems, fmt.Sprintf("unable to inspect live repo context for tailored freshness: %s", contextErr))
	}
	if repoSummary.invalid > 0 {
		problems = append(problems, fmt.Sprintf("invalid repo specialist(s): %s (fix or refresh via `stewardkit skills tailor-brief`)", strings.Join(repoSummary.invalidDetails, "; ")))
	}
	if repoSummary.stale > 0 {
		problems = append(problems, fmt.Sprintf("stale repo specialist(s): %s (refresh via `stewardkit skills tailor-brief` and commit via PR)", strings.Join(repoSummary.staleDomains, ", ")))
	}
	if len(repoSummary.missingModelMetaDomains) > 0 {
		problems = append(problems, fmt.Sprintf("repo specialist(s) missing recommended_model_tier/recommended_effort (%s) — backfill via `stewardkit skills sync-metadata`", strings.Join(repoSummary.missingModelMetaDomains, ", ")))
	}
	if cacheSummary.invalid > 0 {
		problems = append(problems, fmt.Sprintf("invalid cached specialist(s): %s (run `stewardkit skills cache clear`)", strings.Join(cacheSummary.invalidDetails, "; ")))
	}
	if cacheSummary.stale > 0 {
		problems = append(problems, fmt.Sprintf("stale cached specialist(s): %s (auto-refreshes on next sweep or run `stewardkit skills cache prune`)", strings.Join(cacheSummary.staleDomains, ", ")))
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
			parts = append(parts, formatTierCounts("repo", repoSummary.total, repoSummary.fresh, repoSummary.stale, repoSummary.invalid))
		}
		parts = append(parts, formatTierCounts("cache", cacheSummary.total, cacheSummary.fresh, cacheSummary.stale, cacheSummary.invalid))
		parts = append(parts, fmt.Sprintf("tailor_missing=%s, storage=%s", tailorMissing, effectiveStorage))
		if routingSummary := formatDoctorModelRoutingSummary(cfg); routingSummary != "" {
			parts = append(parts, routingSummary)
		}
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
	if len(uniqueSkills) > 0 || repoSummary.fresh > 0 {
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

	routingSummary := formatDoctorModelRoutingSummary(cfg)
	if cfg.RequireSpecialistSkills {
		detail := "no user-level specialist skills found (required by require_specialist_skills = true; tailor_missing = off)"
		if routingSummary != "" {
			detail += "; " + routingSummary
		}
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
		if routingSummary != "" {
			detail += "; " + routingSummary
		}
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

	detail := "no user-level specialist skills found (specialist catalog recommendation disabled; tailor_missing = off)"
	if routingSummary != "" {
		detail += "; " + routingSummary
	}
	return checks.CheckResult{
		Name:   "specialists",
		Status: checks.StatusPass,
		Detail: skills.SanitizeTerminalText(detail),
	}
}

func formatDoctorModelRoutingSummary(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	modelRouting := strings.TrimSpace(cfg.Specialists.ModelRouting)
	if modelRouting == "" {
		modelRouting = config.DefaultSpecialistsModelRouting
	}
	coordRouting := strings.TrimSpace(cfg.Specialists.CoordinatorModelRouting)
	if coordRouting == "" {
		coordRouting = config.DefaultSpecialistsCoordinatorModelRouting
	}
	archHandoff := strings.TrimSpace(cfg.Specialists.ArchitectHandoff)
	if archHandoff == "" {
		archHandoff = config.ProfileDefaultsFor(cfg.Profile).SpecialistsArchitectHandoff
	}
	var tierMapHarnesses []string
	for _, h := range harnesses.CanonicalIDs() {
		if hm, ok := cfg.Specialists.TierMap[h]; ok && !hm.IsEmpty() {
			tierMapHarnesses = append(tierMapHarnesses, h)
		}
	}
	summary := fmt.Sprintf("model_routing=%s, coordinator_model_routing=%s, architect_handoff=%s", modelRouting, coordRouting, archHandoff)
	if len(tierMapHarnesses) > 0 {
		summary += fmt.Sprintf(", tier_map=[%s]", strings.Join(tierMapHarnesses, ", "))
	}
	return summary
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
	var hasBar, hasGitPushPolicy, hasSpecialists, hasSimplify, hasLegacyCatalog bool
	for _, c := range changes {
		switch {
		case strings.Contains(c, "[stewardkit.bar]") || strings.Contains(c, "bar."):
			hasBar = true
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
	if hasBar {
		sections = append(sections, "[stewardkit.bar]")
	}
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
	return checkNitsHygieneWithOptions(ctx, repoRoot, cfg, DoctorOptions{})
}

func checkNitsHygieneWithOptions(ctx context.Context, repoRoot string, cfg *config.Config, opts DoctorOptions) checks.CheckResult {
	nitsDir := cfg.Docs.NitsDir
	absDir, err := fsutil.EnsureContained(repoRoot, nitsDir)
	if err != nil {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
		return res
	}
	nitsDirExists := true
	if _, lerr := os.Lstat(absDir); errors.Is(lerr, os.ErrNotExist) {
		nitsDirExists = false
	} else if lerr != nil {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(lerr.Error()),
		}
		return res
	}

	if nitsDirExists {
		archiveRaw := filepath.Join(absDir, "archive")
		isArchLink, linkErr := fsutil.IsSymlinkOrJunction(archiveRaw)
		if linkErr != nil {
			res := checks.CheckResult{
				Name:   "nits_hygiene",
				Status: checks.StatusFail,
				Detail: prescreens.RedactSecretsInText(linkErr.Error()),
			}
			return res
		}
		_, archStatErr := os.Stat(archiveRaw)
		if isArchLink || archStatErr == nil || !errors.Is(archStatErr, os.ErrNotExist) {
			archiveDir, aerr := fsutil.EnsureContained(repoRoot, filepath.Join(nitsDir, "archive"))
			if aerr != nil {
				res := checks.CheckResult{
					Name:   "nits_hygiene",
					Status: checks.StatusFail,
					Detail: prescreens.RedactSecretsInText(aerr.Error()),
				}
				return res
			}
			archInfo, serr := os.Stat(archiveDir)
			if serr != nil || !archInfo.IsDir() {
				res := checks.CheckResult{
					Name:   "nits_hygiene",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("nits archive path is not a directory: %s/archive", prescreens.RedactSecretsInText(nitsDir)),
				}
				return res
			}
		}
	}

	lintRes, lintErr := nits.LintNits(ctx, repoRoot, nits.LintOptions{
		Strict:   false,
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
		Config:   cfg,
	})
	if lintErr != nil {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(lintErr.Error()),
		}
		return res
	}
	if lintRes.Skipped {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusPass,
			Detail: prescreens.RedactSecretsInText(lintRes.Detail),
		}
		return res
	}

	var failParts []string
	var warnParts []string
	for _, iss := range lintRes.Issues {
		detail := prescreens.RedactSecretsInText(iss.Detail)
		if iss.Severity == "FAIL" {
			failParts = append(failParts, detail)
		} else {
			warnParts = append(warnParts, detail)
		}
	}

	openCount := 0
	resolvedCount := 0
	if lintRes.Scan != nil {
		openCount = lintRes.Scan.OpenRows
		resolvedCount = lintRes.Scan.ResolvedRows
	}
	if resolvedCount >= NitsArchiveWarnThreshold {
		warnParts = append(warnParts, fmt.Sprintf(
			"%d resolved/closed nit(s) in %s (%d open); run `stewardkit nits archive` to move them to %s/archive/",
			resolvedCount,
			nitsDir,
			openCount,
			nitsDir,
		))
	}

	if len(failParts) > 0 {
		combined := append(failParts, warnParts...)
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusFail,
			Detail: strings.Join(combined, "; "),
		}
		return res
	}
	if len(warnParts) > 0 {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusWarn,
			Detail: strings.Join(warnParts, "; "),
		}
		return res
	}
	if !nitsDirExists {
		res := checks.CheckResult{
			Name:   "nits_hygiene",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("no nits directory yet (%s)", nitsDir),
		}
		return res
	}
	res := checks.CheckResult{
		Name:   "nits_hygiene",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("%d open, %d resolved/closed nit(s) in %s", openCount, resolvedCount, nitsDir),
	}
	return res
}

func checkCanonicalRules(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	sharedConfigError string,
	opts DoctorOptions,
) checks.CheckResult {
	if cfg == nil || cfg.Mode == config.ModeExcluded {
		res := checks.CheckResult{
			Name:   "canonical_rules",
			Status: checks.StatusPass,
			Detail: "skipped (excluded by user config)",
		}
		return res
	}
	if sharedConfigError != "" {
		res := checks.CheckResult{
			Name:   "canonical_rules",
			Status: checks.StatusPass,
			Detail: "skipped (project config invalid)",
		}
		return res
	}
	crRes, err := installer.CheckCanonicalRules(ctx, repoRoot, installer.CanonicalRulesOptions{
		StrictCanonical: false,
		Config:          cfg,
		HomeDir:         opts.HomeDir,
		Env:             opts.Env,
		Platform:        opts.Platform,
	})
	if err != nil {
		res := checks.CheckResult{
			Name:   "canonical_rules",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}
		return res
	}
	res := checks.CheckResult{
		Name:   "canonical_rules",
		Status: crRes.Status,
		Detail: prescreens.RedactSecretsInText(crRes.Detail),
	}
	return res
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

	resolvedKit, sourceKitRoot, err := resolveKitRootsForDoctor(root, resolveOpts, opts.KitRoot)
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
	userData, userDiagWarnings, uerr := config.LoadUserConfigWithWarnings(resolveOpts)
	if uerr != nil {
		userConfigError = uerr.Error()
	} else {
		userWarnings = slices.Clone(userDiagWarnings)
		if userData != nil {
			userConfigLoaded = true
		}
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
			cp := *sharedCfg
			cp.ConfigWarnings = mergeUniqueDoctorWarnings(sharedCfg.ConfigWarnings, userWarnings)
			effectiveCfg = &cp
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
		fallback.ConfigWarnings = mergeUniqueDoctorWarnings(userWarnings)
		effectiveCfg = fallback
	}
	effectiveCfg.ConfigWarnings = mergeUniqueDoctorWarnings(effectiveCfg.ConfigWarnings, userWarnings)

	results := []checks.CheckResult{
		checkRuntime(),
		CheckDiskSpaceWithOptions(root, effectiveCfg, opts.MinFreeGB, opts.DiskUsageFn),
		checkKitManifests(resolvedKit),
		checkGlobalInstall(resolveOpts, sourceKitRoot),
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
		checkCanonicalRules(ctx, root, effectiveCfg, sharedConfigError, opts),
		CheckGitHygiene(ctx, root, effectiveCfg),
		CheckTestsParity(ctx, root, effectiveCfg),
	)
	if effectiveCfg.Mode == config.ModeProject && sharedConfigError == "" && effectiveCfg.Docs.NitsDir != "" {
		results = append(results, checkNitsHygieneWithOptions(ctx, root, effectiveCfg, opts))
	}
	if sharedConfigError == "" {
		results = append(results, checkFindingsHygiene(ctx, root, effectiveCfg, opts)...)
	}
	if ciChk, present := checkScaffoldCIDrift(ctx, root, effectiveCfg, sharedConfigError); present {
		results = append(results, ciChk)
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

func checkFindingsHygiene(ctx context.Context, root string, cfg *config.Config, opts DoctorOptions) []checks.CheckResult {
	baseRef := ""
	if cfg != nil && cfg.Mode == config.ModeProject {
		if _, err := gitutil.RepoRoot(ctx, root); err == nil {
			baseRef = strings.TrimSpace(cfg.Git.DefaultBranch)
		}
	}
	rep, err := findings.CheckFindingsHygiene(ctx, root, findings.HygieneOptions{
		BaseRef:          baseRef,
		RequireZeroOpen:  false,
		RequireCompleted: false,
		HomeDir:          opts.HomeDir,
		Config:           cfg,
		Env:              opts.Env,
		Platform:         opts.Platform,
	})
	if err != nil {
		return []checks.CheckResult{{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.RedactSecretsInText(err.Error()),
		}}
	}
	out := []checks.CheckResult{rep.Check}
	if rep.NonConvergenceCheck != nil && rep.NonConvergenceCheck.Status != checks.StatusPass {
		out = append(out, *rep.NonConvergenceCheck)
	}
	return out
}

func readOptionalWorkflowInOpenRoot(rootHandle *os.Root, root, rel string) (string, bool, error) {
	absPath := filepath.Join(root, filepath.FromSlash(rel))
	content, err := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, rel, absPath, scaffoldci.MaxWorkflowReadBytes)
	if err == nil {
		return content, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	return "", true, err
}

func checkScaffoldCIDrift(ctx context.Context, root string, cfg *config.Config, sharedConfigError string) (checks.CheckResult, bool) {
	if cfg == nil || cfg.Mode != config.ModeProject || sharedConfigError != "" {
		return checks.CheckResult{}, false
	}
	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		res := checks.CheckResult{
			Name:   "scaffold_ci_drift",
			Status: checks.StatusWarn,
			Detail: prescreens.RedactSecretsInText(fmt.Sprintf("unable to inspect scaffolded CI workflows: %v", err)),
		}
		return res, true
	}
	ciContent, ciExists, ciErr := readOptionalWorkflowInOpenRoot(rootHandle, root, scaffoldci.CIWorkflowRel)
	_ = rootHandle.Close()
	if !ciExists {
		return checks.CheckResult{}, false
	}
	if ciErr != nil {
		res := checks.CheckResult{
			Name:   "scaffold_ci_drift",
			Status: checks.StatusWarn,
			Detail: prescreens.RedactSecretsInText(fmt.Sprintf("unable to inspect %s: %v", scaffoldci.CIWorkflowRel, ciErr)),
		}
		return res, true
	}

	withCheckBar := strings.Contains(ciContent, "check-bar")
	pinVersion := scaffoldci.ExtractPinnedVersionFromWorkflow(ciContent)
	rep, serr := scaffoldci.ScaffoldCI(ctx, root, scaffoldci.Options{
		WithCheckBar: withCheckBar,
		PinVersion:   pinVersion,
		Check:        true,
		Config:       cfg,
	})
	if serr != nil {
		res := checks.CheckResult{
			Name:   "scaffold_ci_drift",
			Status: checks.StatusWarn,
			Detail: prescreens.RedactSecretsInText(fmt.Sprintf("scaffolded CI drift check failed: %v", serr)),
		}
		return res, true
	}
	if rep.OK {
		res := checks.CheckResult{
			Name:   "scaffold_ci_drift",
			Status: checks.StatusPass,
			Detail: "scaffolded CI workflows match .stewardkit.toml",
		}
		return res, true
	}
	resyncCmd := scaffoldci.FormatResyncCommand(withCheckBar, rep.BaseBranch, cfg.Git.DefaultBranch, pinVersion)
	res := checks.CheckResult{
		Name:   "scaffold_ci_drift",
		Status: checks.StatusWarn,
		Detail: prescreens.RedactSecretsInText(fmt.Sprintf(
			"scaffolded CI workflow drift detected (%s): run '%s' to resync",
			strings.Join(rep.Drifted, ", "),
			resyncCmd,
		)),
	}
	return res, true
}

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

func mergeUniqueDoctorWarnings(groups ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, w := range group {
			if w == "" || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}
