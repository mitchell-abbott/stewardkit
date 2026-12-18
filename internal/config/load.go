package config

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

// LoadOptions configures how configuration layers are resolved.
// Zero value enables both local (.stewardkit.local.toml) and user (~/.config/stewardkit/config.toml) layers.
type LoadOptions struct {
	DisableLocal bool
	DisableUser  bool
	HomeDir      string
	Env          map[string]string
	Platform     string
}

func (o LoadOptions) resolveOpts() ResolveOptions {
	return ResolveOptions{
		HomeDir:  o.HomeDir,
		Env:      o.Env,
		Platform: o.Platform,
	}
}

func sortedUnknownKeys(m map[string]any, allowed map[string]bool) []string {
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	return unknown
}

func sortedMatchingKeys(m map[string]any, target map[string]bool) []string {
	var hits []string
	for k := range m {
		if target[k] {
			hits = append(hits, k)
		}
	}
	sort.Strings(hits)
	return hits
}

func decodeTOMLMap(rawText, label string) (map[string]any, error) {
	var data map[string]any
	if err := toml.Unmarshal([]byte(rawText), &data); err != nil {
		return nil, wrapConfigError(err, "invalid TOML in %s: %v", label, err)
	}
	if data == nil {
		data = make(map[string]any)
	}
	return data, nil
}

func expectTable(
	parent map[string]any,
	key string,
	allowed map[string]bool,
	cfgFile string,
	allowUnknown bool,
	warnings *[]string,
	schemaVersion int,
) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists {
		return map[string]any{}, nil
	}
	tbl, ok := raw.(map[string]any)
	if !ok {
		return nil, newConfigError("[stewardkit.%s] in %s must be a table", key, cfgFile)
	}
	unknown := sortedUnknownKeys(tbl, allowed)
	if len(unknown) > 0 {
		if allowUnknown {
			if warnings != nil {
				*warnings = append(*warnings, fmt.Sprintf(
					"%s: ignoring unknown [stewardkit.%s] key(s) for schema_version %d: %s",
					cfgFile, key, schemaVersion, strings.Join(unknown, ", "),
				))
			}
		} else {
			return nil, newConfigError(
				"unknown [stewardkit.%s] key(s) in %s: %s",
				key, cfgFile, strings.Join(unknown, ", "),
			)
		}
	}
	return tbl, nil
}

func checkUserTableKeys(
	raw map[string]any,
	tableLabel string,
	allowed map[string]bool,
	repoOnly map[string]bool,
	cfgFile string,
	isNewerSchema bool,
	warnings *[]string,
	schemaVersion int,
) error {
	disallowed := sortedUnknownKeys(raw, allowed)
	if len(disallowed) == 0 {
		return nil
	}
	if isNewerSchema {
		if warnings != nil {
			*warnings = append(*warnings, fmt.Sprintf(
				"%s: ignoring unknown %s key(s) for schema_version %d: %s",
				cfgFile, tableLabel, schemaVersion, strings.Join(disallowed, ", "),
			))
		}
		return nil
	}
	var repoOnlyHits []string
	for _, k := range disallowed {
		if repoOnly[k] {
			repoOnlyHits = append(repoOnlyHits, k)
		}
	}
	if len(repoOnlyHits) > 0 {
		return newConfigError(
			"repo-only %s key(s) %s in %s are not allowed in user config (set them in per-repo %s)",
			tableLabel, strings.Join(repoOnlyHits, ", "), cfgFile, ConfigFilename,
		)
	}
	return newConfigError("unknown %s key(s) in %s: %s", tableLabel, cfgFile, strings.Join(disallowed, ", "))
}

func parseIntStrict(raw any, fieldName string) (int, error) {
	switch v := raw.(type) {
	case int64:
		return int(v), nil
	case int:
		return v, nil
	default:
		return 0, newConfigError("%s must be an integer (got %T)", fieldName, raw)
	}
}

func parseSchemaVersion(raw any) (int, error) {
	sv, err := parseIntStrict(raw, "schema_version")
	if err != nil || sv < 1 {
		return 0, newConfigError("schema_version must be an integer >= 1 (got %v)", raw)
	}
	return sv, nil
}

func parseFloatStrict(raw any, fieldName string) (float64, error) {
	switch v := raw.(type) {
	case int64:
		return float64(v), nil
	case int:
		return float64(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, newConfigError("%s must be a finite number >= 0 (got %v)", fieldName, raw)
		}
		return v, nil
	default:
		return 0, newConfigError("%s must be a number >= 0", fieldName)
	}
}

func parseBoolStrict(raw any, fieldName string) (bool, error) {
	b, ok := raw.(bool)
	if !ok {
		return false, newConfigError("%s must be a boolean", fieldName)
	}
	return b, nil
}

func parseStringStrict(raw any, fieldName string) (string, error) {
	s, ok := raw.(string)
	if !ok {
		return "", newConfigError("%s must be a string", fieldName)
	}
	return s, nil
}

func parseStringSliceStrict(raw any, fieldName string) ([]string, error) {
	switch v := raw.(type) {
	case []string:
		return slices.Clone(v), nil
	case []any:
		out := make([]string, 0, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, newConfigError("%s[%d] must be a string", fieldName, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, newConfigError("%s must be a list of strings", fieldName)
	}
}

func parseHarnessesRaw(raw any) ([]string, error) {
	switch v := raw.(type) {
	case string:
		if strings.EqualFold(strings.TrimSpace(v), HarnessesAll) {
			return slices.Clone(ValidHarnesses), nil
		}
		return nil, newConfigError("harnesses must be 'all' or a non-empty list of harness names")
	case []string:
		return normalizeHarnessesSlice(v)
	case []any:
		if len(v) == 0 {
			return nil, newConfigError("harnesses must be 'all' or a non-empty list of harness names")
		}
		items := make([]string, 0, len(v))
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, newConfigError("harness entries must be strings (got %v)", elem)
			}
			items = append(items, s)
		}
		return normalizeHarnessesSlice(items)
	default:
		return nil, newConfigError("harnesses must be 'all' or a non-empty list of harness names")
	}
}

func inspectUserConfigPath(ucFile string) (bool, string, error) {
	rawParent := fsutil.RawParentDir(ucFile)
	resolvedParent, resolveErr := fsutil.ResolveDirStrictCycles(rawParent)
	if resolveErr != nil {
		// Sandboxed macOS environments (Seatbelt) can return EPERM when inspecting
		// a protected ancestor like ~/.config above an absent stewardkit/ dir.
		// Preserve graceful absence only when ucFile and rawParent are absent and
		// the failure is a permission error rather than a broken/cyclic symlink.
		if errors.Is(resolveErr, os.ErrPermission) && !errors.Is(resolveErr, fsutil.ErrSymlinkLoop) {
			if _, lerr := os.Lstat(ucFile); errors.Is(lerr, os.ErrNotExist) {
				if _, perr := os.Lstat(rawParent); errors.Is(perr, os.ErrNotExist) {
					return false, "", nil
				}
			}
		}
		return false, "", wrapConfigError(resolveErr, "unable to inspect user config parent directory %s: %v", rawParent, resolveErr)
	}

	resolvedFile := filepath.Join(resolvedParent, filepath.Base(ucFile))
	if _, err := os.Lstat(resolvedFile); err == nil {
		return true, resolvedFile, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, "", wrapConfigError(err, "unable to inspect user config path %s: %v", ucFile, err)
	}

	immediateParent := resolvedParent
	cur := immediateParent
	for {
		linfo, lerr := os.Lstat(cur)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				parent := filepath.Dir(cur)
				if parent == cur {
					return false, "", nil
				}
				cur = parent
				continue
			}
			// Sandboxed macOS environments (Seatbelt) can return EPERM when walking
			// above an absent stewardkit/ dir onto a protected ancestor like ~/.config.
			if cur != immediateParent && errors.Is(lerr, os.ErrPermission) {
				return false, "", nil
			}
			return false, "", wrapConfigError(lerr, "unable to inspect user config parent directory %s: %v", cur, lerr)
		}

		sinfo, serr := os.Stat(cur)
		if serr != nil {
			kind := "inaccessible path"
			if linfo.Mode()&os.ModeSymlink != 0 {
				kind = "broken symlink"
			}
			return false, "", wrapConfigError(serr, "user config parent directory %s is a %s: %v", cur, kind, serr)
		}
		if !sinfo.IsDir() {
			return false, "", newConfigError("user config parent directory %s is not a directory", cur)
		}
		return false, "", nil
	}
}

// LoadUserConfig loads and validates user-level config.toml if present, returning (nil, nil) when absent.
// Symlinks are allowed for dotfiles users, while broken/cyclic symlinks, directories,
// invalid TOML, and unknown/repo-only keys fail closed with ConfigError.
func LoadUserConfig(opts ResolveOptions) (*UserConfig, error) {
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return nil, err
	}
	exists, resolvedFile, err := inspectUserConfigPath(ucFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}

	if _, err := fsutil.ResolvePathStrictCycles(resolvedFile); err != nil {
		return nil, wrapConfigError(err, "unable to resolve user config %s: %v", ucFile, err)
	}
	resolved, err := filepath.EvalSymlinks(resolvedFile)
	if err != nil {
		return nil, wrapConfigError(err, "unable to resolve user config %s: %v", ucFile, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, wrapConfigError(err, "unable to resolve user config %s: %v", ucFile, err)
	}
	if !info.Mode().IsRegular() {
		return nil, newConfigError("user config path must be a regular file: %s", ucFile)
	}

	rawText, err := fsutil.ReadRegularUTF8Bounded(resolved, MaxConfigBytes)
	if err != nil {
		return nil, wrapConfigError(err, "unable to read %s: %v", ucFile, err)
	}

	return parseUserConfigTOML(rawText, ucFile)
}

func parseUserConfigTOML(rawText, ucFile string) (*UserConfig, error) {
	data, err := decodeTOMLMap(rawText, ucFile)
	if err != nil {
		return nil, err
	}
	return parseUserConfigTOMLMap(data, ucFile)
}

func parseUserConfigTOMLMap(data map[string]any, ucFile string) (*UserConfig, error) {
	var err error

	schemaVersion := CurrentSchemaVersion
	if wkCand, ok := data["stewardkit"].(map[string]any); ok {
		if rawSV, hasSV := wkCand["schema_version"]; hasSV {
			schemaVersion, err = parseSchemaVersion(rawSV)
			if err != nil {
				return nil, err
			}
		}
	}
	isNewerSchema := schemaVersion > CurrentSchemaVersion
	warnings := []string{}
	if isNewerSchema {
		warnings = append(warnings, fmt.Sprintf(
			"%s: schema_version = %d is newer than supported version %d; unknown keys/tables will be ignored (upgrade stewardkit to use newer features)",
			ucFile, schemaVersion, CurrentSchemaVersion,
		))
	}

	unknownRoot := sortedUnknownKeys(data, rootKeys)
	if len(unknownRoot) > 0 {
		if isNewerSchema {
			warnings = append(warnings, fmt.Sprintf(
				"%s: ignoring unknown top-level key(s) for schema_version %d: %s",
				ucFile, schemaVersion, strings.Join(unknownRoot, ", "),
			))
		} else {
			return nil, newConfigError(
				"unknown top-level key(s) in %s: %s (all settings live under [stewardkit])",
				ucFile, strings.Join(unknownRoot, ", "),
			)
		}
	}

	rawWK, hasWK := data["stewardkit"]
	if !hasWK {
		return &UserConfig{
			Path:           ucFile,
			SchemaVersion:  schemaVersion,
			WK:             map[string]any{},
			Git:            map[string]any{},
			Hygiene:        map[string]any{},
			Bar:            map[string]any{},
			Docs:           map[string]any{},
			Specialists:    map[string]any{},
			Simplify:       map[string]any{},
			ProjectlessRaw: map[string]any{},
			Projectless:    DefaultProjectlessConfig(),
			Warnings:       warnings,
		}, nil
	}

	wk, ok := rawWK.(map[string]any)
	if !ok {
		return nil, newConfigError("[stewardkit] in %s must be a table", ucFile)
	}
	if err := checkUserTableKeys(
		wk, "[stewardkit]", UserAllowedStewardkitKeys, userRepoOnlyStewardkitKeys,
		ucFile, isNewerSchema, &warnings, schemaVersion,
	); err != nil {
		return nil, err
	}

	gitRaw := map[string]any{}
	if rawGit, ok := wk["git"]; ok {
		m, isMap := rawGit.(map[string]any)
		if !isMap {
			return nil, newConfigError("[stewardkit.git] in %s must be a table", ucFile)
		}
		if err := checkUserTableKeys(
			m, "[stewardkit.git]", UserAllowedGitKeys, userRepoOnlyGitKeys,
			ucFile, isNewerSchema, &warnings, schemaVersion,
		); err != nil {
			return nil, err
		}
		gitRaw = m
	}

	hygieneRaw, err := expectTable(wk, "hygiene", UserAllowedHygieneKeys, ucFile, isNewerSchema, &warnings, schemaVersion)
	if err != nil {
		return nil, err
	}

	barRaw := map[string]any{}
	if rawBar, ok := wk["bar"]; ok {
		m, isMap := rawBar.(map[string]any)
		if !isMap {
			return nil, newConfigError("[stewardkit.bar] in %s must be a table", ucFile)
		}
		if err := checkUserTableKeys(
			m, "[stewardkit.bar]", UserAllowedBarKeys, userRepoOnlyBarKeys,
			ucFile, isNewerSchema, &warnings, schemaVersion,
		); err != nil {
			return nil, err
		}
		barRaw = m
	}

	docsRaw := map[string]any{}
	if rawDocs, ok := wk["docs"]; ok {
		m, isMap := rawDocs.(map[string]any)
		if !isMap {
			return nil, newConfigError("[stewardkit.docs] in %s must be a table", ucFile)
		}
		if err := checkUserTableKeys(
			m, "[stewardkit.docs]", UserAllowedDocsKeys, userRepoOnlyDocsKeys,
			ucFile, isNewerSchema, &warnings, schemaVersion,
		); err != nil {
			return nil, err
		}
		docsRaw = m
	}

	specialistsRaw := map[string]any{}
	if rawSpec, ok := wk["specialists"]; ok {
		m, isMap := rawSpec.(map[string]any)
		if !isMap {
			return nil, newConfigError("[stewardkit.specialists] in %s must be a table", ucFile)
		}
		if err := checkUserTableKeys(
			m, "[stewardkit.specialists]", UserAllowedSpecialistsKeys, userRepoOnlySpecialistsKeys,
			ucFile, isNewerSchema, &warnings, schemaVersion,
		); err != nil {
			return nil, err
		}
		specialistsRaw = m
	}

	simplifyRaw := map[string]any{}
	if rawSimp, ok := wk["simplify"]; ok {
		m, isMap := rawSimp.(map[string]any)
		if !isMap {
			return nil, newConfigError("[stewardkit.simplify] in %s must be a table", ucFile)
		}
		if err := checkUserTableKeys(
			m, "[stewardkit.simplify]", UserAllowedSimplifyKeys, userRepoOnlySimplifyKeys,
			ucFile, isNewerSchema, &warnings, schemaVersion,
		); err != nil {
			return nil, err
		}
		simplifyRaw = m
	}

	projRaw, err := expectTable(wk, "projectless", UserAllowedProjectlessKeys, ucFile, isNewerSchema, &warnings, schemaVersion)
	if err != nil {
		return nil, err
	}

	// Eagerly validate all present fields so invalid user config fails closed.
	wkValid := make(map[string]any)
	if _, ok := wk["schema_version"]; ok {
		wkValid["schema_version"] = schemaVersion
	}
	if rawProfile, ok := wk["profile"]; ok {
		pStr, err := parseStringStrict(rawProfile, "profile")
		if err != nil {
			return nil, newConfigError("profile must be one of %s (got %v)", strings.Join(ValidProfiles, ", "), rawProfile)
		}
		if _, err := validateProfileValue(pStr); err != nil {
			return nil, err
		}
		wkValid["profile"] = pStr
	}
	if rawOM, ok := wk["orchestration_mode"]; ok {
		om, err := parseStringStrict(rawOM, "orchestration_mode")
		if err != nil || !slices.Contains(ValidOrchestrationModes, om) {
			return nil, newConfigError(
				"orchestration_mode must be one of %s (got %v)",
				strings.Join(ValidOrchestrationModes, ", "), rawOM,
			)
		}
		wkValid["orchestration_mode"] = om
	}
	if rawReq, ok := wk["require_specialist_skills"]; ok {
		b, err := parseBoolStrict(rawReq, "require_specialist_skills")
		if err != nil {
			return nil, err
		}
		wkValid["require_specialist_skills"] = b
	}
	if rawCat, ok := wk["recommended_specialist_catalog"]; ok {
		s, err := parseStringStrict(rawCat, "recommended_specialist_catalog")
		if err != nil {
			return nil, err
		}
		wkValid["recommended_specialist_catalog"] = strings.TrimSpace(s)
	}

	gitChecked := DefaultGitConfig()
	if rawDM, ok := gitRaw["delivery_mode"]; ok {
		s, err := parseStringStrict(rawDM, "git.delivery_mode")
		if err != nil {
			return nil, newConfigError("git.delivery_mode must be one of %s (got %v)", strings.Join(ValidDeliveryModes, ", "), rawDM)
		}
		gitChecked.DeliveryMode = s
	}
	if rawPP, ok := gitRaw["push_policy"]; ok {
		s, err := parseStringStrict(rawPP, "git.push_policy")
		if err != nil {
			return nil, newConfigError("git.push_policy must be one of %s (got %v)", strings.Join(ValidPushPolicies, ", "), rawPP)
		}
		gitChecked.PushPolicy = s
	}
	if rawGlobs, ok := gitRaw["blocked_staged_globs"]; ok {
		sl, err := parseStringSliceStrict(rawGlobs, "git.blocked_staged_globs")
		if err != nil {
			return nil, err
		}
		gitChecked.BlockedStagedGlobs = sl
	}
	if err := gitChecked.Validate(); err != nil {
		return nil, err
	}
	gitValid := make(map[string]any)
	if _, ok := gitRaw["delivery_mode"]; ok {
		gitValid["delivery_mode"] = gitChecked.DeliveryMode
	}
	if _, ok := gitRaw["push_policy"]; ok {
		gitValid["push_policy"] = gitChecked.PushPolicy
	}
	if _, ok := gitRaw["blocked_staged_globs"]; ok {
		gitValid["blocked_staged_globs"] = slices.Clone(gitChecked.BlockedStagedGlobs)
	}

	hygChecked := DefaultHygieneConfig()
	if rawGB, ok := hygieneRaw["min_free_disk_gb"]; ok {
		f, err := parseFloatStrict(rawGB, "hygiene.min_free_disk_gb")
		if err != nil {
			return nil, err
		}
		hygChecked.MinFreeDiskGB = f
	}
	if rawPath, ok := hygieneRaw["disk_check_path"]; ok {
		s, err := parseStringStrict(rawPath, "hygiene.disk_check_path")
		if err != nil {
			return nil, err
		}
		hygChecked.DiskCheckPath = s
	}
	if rawMax, ok := hygieneRaw["max_followups_before_checkin"]; ok {
		n, err := parseIntStrict(rawMax, "hygiene.max_followups_before_checkin")
		if err != nil {
			return nil, newConfigError("hygiene.max_followups_before_checkin must be an integer >= 0")
		}
		hygChecked.MaxFollowupsBeforeCheckin = n
	}
	if rawOvernight, ok := hygieneRaw["allow_overnight_loops"]; ok {
		b, err := parseBoolStrict(rawOvernight, "hygiene.allow_overnight_loops")
		if err != nil {
			return nil, err
		}
		hygChecked.AllowOvernightLoops = b
	}
	if err := hygChecked.Validate(); err != nil {
		return nil, err
	}
	hygValid := make(map[string]any)
	if _, ok := hygieneRaw["min_free_disk_gb"]; ok {
		hygValid["min_free_disk_gb"] = hygChecked.MinFreeDiskGB
	}
	if _, ok := hygieneRaw["disk_check_path"]; ok {
		hygValid["disk_check_path"] = hygChecked.DiskCheckPath
	}
	if _, ok := hygieneRaw["max_followups_before_checkin"]; ok {
		hygValid["max_followups_before_checkin"] = hygChecked.MaxFollowupsBeforeCheckin
	}
	if _, ok := hygieneRaw["allow_overnight_loops"]; ok {
		hygValid["allow_overnight_loops"] = hygChecked.AllowOvernightLoops
	}

	barChecked := DefaultBarConfig()
	if rawSec, ok := barRaw["security_audit"]; ok {
		b, err := parseBoolStrict(rawSec, "bar.security_audit")
		if err != nil {
			return nil, err
		}
		barChecked.SecurityAudit = b
	}
	if rawPerf, ok := barRaw["performance_audit"]; ok {
		b, err := parseBoolStrict(rawPerf, "bar.performance_audit")
		if err != nil {
			return nil, err
		}
		barChecked.PerformanceAudit = b
	}
	if err := barChecked.Validate(); err != nil {
		return nil, err
	}
	barValid := make(map[string]any)
	if _, ok := barRaw["security_audit"]; ok {
		barValid["security_audit"] = barChecked.SecurityAudit
	}
	if _, ok := barRaw["performance_audit"]; ok {
		barValid["performance_audit"] = barChecked.PerformanceAudit
	}

	docsChecked := DefaultDocsConfig()
	if rawTZ, ok := docsRaw["timezone"]; ok {
		s, err := parseStringStrict(rawTZ, "docs.timezone")
		if err != nil {
			return nil, newConfigError("docs.timezone must be a non-empty string")
		}
		docsChecked.Timezone = s
	}
	if rawCF, ok := docsRaw["clock_format"]; ok {
		s, err := parseStringStrict(rawCF, "docs.clock_format")
		if err != nil {
			return nil, newConfigError("docs.clock_format must be one of %s (got %v)", strings.Join(ValidClockFormats, ", "), rawCF)
		}
		docsChecked.ClockFormat = s
	}
	if err := docsChecked.Validate(); err != nil {
		return nil, err
	}
	docsValid := make(map[string]any)
	if _, ok := docsRaw["timezone"]; ok {
		docsValid["timezone"] = docsChecked.Timezone
	}
	if _, ok := docsRaw["clock_format"]; ok {
		docsValid["clock_format"] = docsChecked.ClockFormat
	}

	specChecked := DefaultSpecialistsConfig()
	if rawTM, ok := specialistsRaw["tailor_missing"]; ok {
		s, err := parseStringStrict(rawTM, "specialists.tailor_missing")
		if err != nil {
			return nil, newConfigError("specialists.tailor_missing must be one of %s (got %v)", strings.Join(ValidSpecialistsTailorMissing, ", "), rawTM)
		}
		specChecked.TailorMissing = s
	}
	if rawMin, ok := specialistsRaw["min_match_score"]; ok {
		f, err := parseFloatStrict(rawMin, "specialists.min_match_score")
		if err != nil {
			return nil, err
		}
		specChecked.MinMatchScore = f
	}
	if rawTTL, ok := specialistsRaw["ttl_days"]; ok {
		n, err := parseIntStrict(rawTTL, "specialists.ttl_days")
		if err != nil {
			return nil, newConfigError("specialists.ttl_days must be an integer >= 0")
		}
		specChecked.TTLDays = n
	}
	if rawStale, ok := specialistsRaw["installed_stale_days"]; ok {
		n, err := parseIntStrict(rawStale, "specialists.installed_stale_days")
		if err != nil {
			return nil, newConfigError("specialists.installed_stale_days must be an integer >= 0")
		}
		specChecked.InstalledStaleDays = n
	}
	if err := specChecked.Validate(); err != nil {
		return nil, err
	}
	specValid := make(map[string]any)
	if _, ok := specialistsRaw["tailor_missing"]; ok {
		specValid["tailor_missing"] = specChecked.TailorMissing
	}
	if _, ok := specialistsRaw["min_match_score"]; ok {
		specValid["min_match_score"] = specChecked.MinMatchScore
	}
	if _, ok := specialistsRaw["ttl_days"]; ok {
		specValid["ttl_days"] = specChecked.TTLDays
	}
	if _, ok := specialistsRaw["installed_stale_days"]; ok {
		specValid["installed_stale_days"] = specChecked.InstalledStaleDays
	}

	simpChecked := DefaultSimplifyConfig("standard")
	if rawDP, ok := simplifyRaw["dedup_prescreen"]; ok {
		b, err := parseBoolStrict(rawDP, "simplify.dedup_prescreen")
		if err != nil {
			return nil, err
		}
		simpChecked.DedupPrescreen = b
	}
	if rawML, ok := simplifyRaw["min_lines"]; ok {
		n, err := parseIntStrict(rawML, "simplify.min_lines")
		if err != nil {
			return nil, err
		}
		simpChecked.MinLines = n
	}
	if rawTML, ok := simplifyRaw["test_min_lines"]; ok {
		n, err := parseIntStrict(rawTML, "simplify.test_min_lines")
		if err != nil {
			return nil, err
		}
		simpChecked.TestMinLines = n
	}
	if rawMT, ok := simplifyRaw["min_tokens"]; ok {
		n, err := parseIntStrict(rawMT, "simplify.min_tokens")
		if err != nil {
			return nil, err
		}
		simpChecked.MinTokens = n
	}
	if rawIG, ok := simplifyRaw["ignore_globs"]; ok {
		sl, err := parseStringSliceStrict(rawIG, "simplify.ignore_globs")
		if err != nil {
			return nil, err
		}
		simpChecked.IgnoreGlobs = sl
	}
	if err := simpChecked.Validate(); err != nil {
		return nil, err
	}
	simpValid := make(map[string]any)
	if _, ok := simplifyRaw["dedup_prescreen"]; ok {
		simpValid["dedup_prescreen"] = simpChecked.DedupPrescreen
	}
	if _, ok := simplifyRaw["min_lines"]; ok {
		simpValid["min_lines"] = simpChecked.MinLines
	}
	if _, ok := simplifyRaw["test_min_lines"]; ok {
		simpValid["test_min_lines"] = simpChecked.TestMinLines
	}
	if _, ok := simplifyRaw["min_tokens"]; ok {
		simpValid["min_tokens"] = simpChecked.MinTokens
	}
	if _, ok := simplifyRaw["ignore_globs"]; ok {
		simpValid["ignore_globs"] = slices.Clone(simpChecked.IgnoreGlobs)
	}

	projChecked := DefaultProjectlessConfig()
	if rawSM, ok := projRaw["state_mode"]; ok {
		s, err := parseStringStrict(rawSM, "projectless.state_mode")
		if err != nil {
			return nil, newConfigError("projectless.state_mode must be one of %s (got %v)", strings.Join(ValidStateModes, ", "), rawSM)
		}
		projChecked.StateMode = s
	}
	if rawEP, ok := projRaw["exclude_paths"]; ok {
		sl, err := parseStringSliceStrict(rawEP, "projectless.exclude_paths")
		if err != nil {
			return nil, err
		}
		projChecked.ExcludePaths = sl
	}
	if err := projChecked.Validate(); err != nil {
		return nil, err
	}
	projValid := make(map[string]any)
	if _, ok := projRaw["state_mode"]; ok {
		projValid["state_mode"] = projChecked.StateMode
	}
	if _, ok := projRaw["exclude_paths"]; ok {
		projValid["exclude_paths"] = slices.Clone(projChecked.ExcludePaths)
	}

	return &UserConfig{
		Path:           ucFile,
		SchemaVersion:  schemaVersion,
		WK:             wkValid,
		Git:            gitValid,
		Hygiene:        hygValid,
		Bar:            barValid,
		Docs:           docsValid,
		Specialists:    specValid,
		Simplify:       simpValid,
		ProjectlessRaw: projValid,
		Projectless:    projChecked,
		Warnings:       warnings,
	}, nil
}

func loadLocalOverrideTables(localFile string) (
	wkOv map[string]any,
	gitOv map[string]any,
	docsOv map[string]any,
	hygieneOv map[string]any,
	applied []string,
	err error,
) {
	rawLocal, err := ExpandUser(localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, wrapConfigError(err, "unable to resolve local config path %s: %v", localFile, err)
	}
	rawParent := rawParentDir(rawLocal)
	parentResolved, err := fsutil.ResolveDirStrictCycles(rawParent)
	if err != nil {
		return nil, nil, nil, nil, nil, wrapConfigError(err, "unable to resolve local config directory %s: %v", rawLocal, err)
	}
	parentInfo, statErr := os.Stat(parentResolved)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			if _, lerr := os.Lstat(rawParent); lerr == nil {
				return nil, nil, nil, nil, nil, wrapConfigError(statErr, "unable to resolve local config directory %s: %v", rawParent, statErr)
			}
			return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
		}
		return nil, nil, nil, nil, nil, wrapConfigError(statErr, "unable to resolve local config directory %s: %v", rawParent, statErr)
	}
	if !parentInfo.IsDir() {
		return nil, nil, nil, nil, nil, newConfigError("local config directory is not a directory: %s", rawParent)
	}

	rawText, err := fsutil.ReadRegularUTF8InRoot(parentResolved, filepath.Base(rawLocal), MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, nil, nil, nil, nil, newConfigError("local config path must be a regular file: %s", localFile)
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
			return nil, nil, nil, nil, nil, wrapConfigError(err, "%v", err)
		}
		return nil, nil, nil, nil, nil, wrapConfigError(err, "unable to read %s: %v", localFile, err)
	}

	data, err := decodeTOMLMap(rawText, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}

	unknownRoot := sortedUnknownKeys(data, rootKeys)
	if len(unknownRoot) > 0 {
		return nil, nil, nil, nil, nil, newConfigError(
			"unknown top-level key(s) in %s: %s (all settings live under [stewardkit])",
			localFile, strings.Join(unknownRoot, ", "),
		)
	}
	rawWK, hasWK := data["stewardkit"]
	if !hasWK {
		return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
	}
	wk, ok := rawWK.(map[string]any)
	if !ok {
		return nil, nil, nil, nil, nil, newConfigError("[stewardkit] in %s must be a table", localFile)
	}

	lockedTables := sortedMatchingKeys(wk, localLockedTables)
	if len(lockedTables) > 0 {
		labels := make([]string, len(lockedTables))
		for i, t := range lockedTables {
			labels[i] = fmt.Sprintf("[stewardkit.%s]", t)
		}
		return nil, nil, nil, nil, nil, newConfigError(
			"%s in %s is locked to shared %s and cannot be overridden locally",
			strings.Join(labels, ", "), localFile, ConfigFilename,
		)
	}

	lockedWK := sortedMatchingKeys(wk, localLockedStewardkitKeys)
	if len(lockedWK) > 0 {
		return nil, nil, nil, nil, nil, newConfigError(
			"[stewardkit] key(s) %s in %s are locked to shared %s and cannot be overridden locally",
			strings.Join(lockedWK, ", "), localFile, ConfigFilename,
		)
	}

	unknownWK := sortedUnknownKeys(wk, stewardkitKeys)
	if len(unknownWK) > 0 {
		return nil, nil, nil, nil, nil, newConfigError(
			"unknown [stewardkit] key(s) in %s: %s",
			localFile, strings.Join(unknownWK, ", "),
		)
	}

	gitOv = map[string]any{}
	if rawGit, ok := wk["git"]; ok {
		m, isMap := rawGit.(map[string]any)
		if !isMap {
			return nil, nil, nil, nil, nil, newConfigError("[stewardkit.git] in %s must be a table", localFile)
		}
		lockedGit := sortedMatchingKeys(m, localLockedGitKeys)
		if len(lockedGit) > 0 {
			labels := make([]string, len(lockedGit))
			for i, k := range lockedGit {
				labels[i] = "git." + k
			}
			return nil, nil, nil, nil, nil, newConfigError(
				"key(s) %s in %s are locked to shared %s and cannot be overridden locally",
				strings.Join(labels, ", "), localFile, ConfigFilename,
			)
		}
		unknownGit := sortedUnknownKeys(m, gitKeys)
		if len(unknownGit) > 0 {
			return nil, nil, nil, nil, nil, newConfigError(
				"unknown [stewardkit.git] key(s) in %s: %s",
				localFile, strings.Join(unknownGit, ", "),
			)
		}
		for k, v := range m {
			gitOv[k] = v
		}
	}

	docsOv = map[string]any{}
	if rawDocs, ok := wk["docs"]; ok {
		m, isMap := rawDocs.(map[string]any)
		if !isMap {
			return nil, nil, nil, nil, nil, newConfigError("[stewardkit.docs] in %s must be a table", localFile)
		}
		lockedDocs := sortedMatchingKeys(m, localLockedDocsKeys)
		if len(lockedDocs) > 0 {
			labels := make([]string, len(lockedDocs))
			for i, k := range lockedDocs {
				labels[i] = "docs." + k
			}
			return nil, nil, nil, nil, nil, newConfigError(
				"key(s) %s in %s are locked to shared %s and cannot be overridden locally",
				strings.Join(labels, ", "), localFile, ConfigFilename,
			)
		}
		unknownDocs := sortedUnknownKeys(m, docsKeys)
		if len(unknownDocs) > 0 {
			return nil, nil, nil, nil, nil, newConfigError(
				"unknown [stewardkit.docs] key(s) in %s: %s",
				localFile, strings.Join(unknownDocs, ", "),
			)
		}
		for k, v := range m {
			docsOv[k] = v
		}
	}

	hygieneOv = map[string]any{}
	if rawHyg, ok := wk["hygiene"]; ok {
		m, isMap := rawHyg.(map[string]any)
		if !isMap {
			return nil, nil, nil, nil, nil, newConfigError("[stewardkit.hygiene] in %s must be a table", localFile)
		}
		lockedHyg := sortedMatchingKeys(m, localLockedHygieneKeys)
		if len(lockedHyg) > 0 {
			labels := make([]string, len(lockedHyg))
			for i, k := range lockedHyg {
				labels[i] = "hygiene." + k
			}
			return nil, nil, nil, nil, nil, newConfigError(
				"key(s) %s in %s are locked to shared %s and cannot be overridden locally",
				strings.Join(labels, ", "), localFile, ConfigFilename,
			)
		}
		unknownHyg := sortedUnknownKeys(m, hygieneKeys)
		if len(unknownHyg) > 0 {
			return nil, nil, nil, nil, nil, newConfigError(
				"unknown [stewardkit.hygiene] key(s) in %s: %s",
				localFile, strings.Join(unknownHyg, ", "),
			)
		}
		for k, v := range m {
			hygieneOv[k] = v
		}
	}

	wkOv = map[string]any{}
	for k, v := range wk {
		if LocalAllowedStewardkitKeys[k] {
			wkOv[k] = v
		}
	}

	applied = []string{}
	for _, key := range []string{"orchestration_mode", "recommended_specialist_catalog"} {
		if _, ok := wkOv[key]; ok {
			applied = append(applied, key)
		}
	}
	for _, key := range []string{"push_policy"} {
		if _, ok := gitOv[key]; ok {
			applied = append(applied, "git."+key)
		}
	}
	for _, key := range []string{"timezone", "clock_format"} {
		if _, ok := docsOv[key]; ok {
			applied = append(applied, "docs."+key)
		}
	}
	for _, key := range []string{"min_free_disk_gb", "disk_check_path", "allow_overnight_loops"} {
		if _, ok := hygieneOv[key]; ok {
			applied = append(applied, "hygiene."+key)
		}
	}

	return wkOv, gitOv, docsOv, hygieneOv, applied, nil
}

func applyLocalOverrides(baseCfg *Config, localFile string) (*Config, error) {
	wkOv, gitOv, docsOv, hygOv, applied, err := loadLocalOverrideTables(localFile)
	if err != nil {
		return nil, err
	}
	if len(applied) == 0 {
		return baseCfg, nil
	}

	merged := *baseCfg
	merged.Harnesses = slices.Clone(baseCfg.Harnesses)
	merged.ConfigWarnings = slices.Clone(baseCfg.ConfigWarnings)
	merged.Git.BlockedStagedGlobs = slices.Clone(baseCfg.Git.BlockedStagedGlobs)
	merged.Bar.ProtectedFiles = slices.Clone(baseCfg.Bar.ProtectedFiles)
	merged.Bar.ExemptReviewFiles = slices.Clone(baseCfg.Bar.ExemptReviewFiles)
	merged.Tests.Roots = slices.Clone(baseCfg.Tests.Roots)
	merged.Tests.IgnoreGlobs = slices.Clone(baseCfg.Tests.IgnoreGlobs)
	merged.Tests.Command = slices.Clone(baseCfg.Tests.Command)
	merged.Simplify.IgnoreGlobs = slices.Clone(baseCfg.Simplify.IgnoreGlobs)
	merged.Projectless.ExcludePaths = slices.Clone(baseCfg.Projectless.ExcludePaths)

	if rawOM, ok := wkOv["orchestration_mode"]; ok {
		s, err := parseStringStrict(rawOM, "orchestration_mode")
		if err != nil {
			return nil, newConfigError("orchestration_mode must be one of %s (got %v)", strings.Join(ValidOrchestrationModes, ", "), rawOM)
		}
		merged.OrchestrationMode = s
	}
	if rawCat, ok := wkOv["recommended_specialist_catalog"]; ok {
		s, err := parseStringStrict(rawCat, "recommended_specialist_catalog")
		if err != nil {
			return nil, err
		}
		merged.RecommendedSpecialistCatalog = s
	}
	if rawPP, ok := gitOv["push_policy"]; ok {
		s, err := parseStringStrict(rawPP, "git.push_policy")
		if err != nil {
			return nil, newConfigError("git.push_policy must be one of %s (got %v)", strings.Join(ValidPushPolicies, ", "), rawPP)
		}
		merged.Git.PushPolicy = s
	}
	if rawTZ, ok := docsOv["timezone"]; ok {
		s, err := parseStringStrict(rawTZ, "docs.timezone")
		if err != nil {
			return nil, newConfigError("docs.timezone must be a non-empty string")
		}
		merged.Docs.Timezone = s
	}
	if rawCF, ok := docsOv["clock_format"]; ok {
		s, err := parseStringStrict(rawCF, "docs.clock_format")
		if err != nil {
			return nil, newConfigError("docs.clock_format must be one of %s (got %v)", strings.Join(ValidClockFormats, ", "), rawCF)
		}
		merged.Docs.ClockFormat = s
	}
	if rawGB, ok := hygOv["min_free_disk_gb"]; ok {
		f, err := parseFloatStrict(rawGB, "hygiene.min_free_disk_gb")
		if err != nil {
			return nil, err
		}
		merged.Hygiene.MinFreeDiskGB = f
	}
	if rawPath, ok := hygOv["disk_check_path"]; ok {
		s, err := parseStringStrict(rawPath, "hygiene.disk_check_path")
		if err != nil {
			return nil, err
		}
		merged.Hygiene.DiskCheckPath = s
	}
	if rawOvernight, ok := hygOv["allow_overnight_loops"]; ok {
		b, err := parseBoolStrict(rawOvernight, "hygiene.allow_overnight_loops")
		if err != nil {
			return nil, err
		}
		merged.Hygiene.AllowOvernightLoops = b
	}

	appliedSet := toSet(applied...)
	remainingUser := make([]string, 0, len(baseCfg.UserOverrides))
	for _, k := range baseCfg.UserOverrides {
		if !appliedSet[k] {
			remainingUser = append(remainingUser, k)
		}
	}
	merged.LocalOverrides = applied
	merged.UserOverrides = remainingUser

	if err := merged.Validate(); err != nil {
		return nil, err
	}
	return &merged, nil
}

// ValidateLocalConfig validates .stewardkit.local.toml (if present) and returns active override keys.
func ValidateLocalConfig(pathOrRepo string) ([]string, error) {
	base, err := DefaultConfigForProfile("standard")
	if err != nil {
		return nil, err
	}
	merged, err := applyLocalOverrides(base, LocalConfigPathFor(pathOrRepo))
	if err != nil {
		return nil, err
	}
	return slices.Clone(merged.LocalOverrides), nil
}

func resolveGlobalConfig(ctx context.Context, repoDir string, opts LoadOptions) (*ResolvedConfig, error) {
	var userData *UserConfig
	var err error
	if !opts.DisableUser {
		userData, err = LoadUserConfig(opts.resolveOpts())
		if err != nil {
			return nil, err
		}
	}

	uWK := map[string]any{}
	uGit := map[string]any{}
	uHyg := map[string]any{}
	uBar := map[string]any{}
	uDocs := map[string]any{}
	uSpec := map[string]any{}
	uSimp := map[string]any{}
	uProjRaw := map[string]any{}
	uProj := DefaultProjectlessConfig()
	warnings := []string{}
	ucPathStr := ""
	schemaVersion := CurrentSchemaVersion

	if userData != nil {
		uWK = userData.WK
		uGit = userData.Git
		uHyg = userData.Hygiene
		uBar = userData.Bar
		uDocs = userData.Docs
		uSpec = userData.Specialists
		uSimp = userData.Simplify
		uProjRaw = userData.ProjectlessRaw
		uProj = userData.Projectless
		warnings = slices.Clone(userData.Warnings)
		ucPathStr = userData.Path
		schemaVersion = userData.SchemaVersion
	}

	mode := ModeGlobal
	if IsPathExcluded(repoDir, uProj.ExcludePaths, opts.HomeDir) {
		mode = ModeExcluded
	}
	isGitRepo, inferredBranch := DetectGitContext(ctx, repoDir)
	gitCtx := &GitContext{
		IsGitRepo:             isGitRepo,
		InferredDefaultBranch: inferredBranch,
	}

	profile := "standard"
	if v, ok := uWK["profile"].(string); ok {
		profile = v
	}
	pdef := ProfileDefaults[profile]

	gitCfg := DefaultGitConfig()
	gitCfg.DefaultBranch = inferredBranch
	gitCfg.DeliveryMode = pdef.GitDeliveryMode
	if v, ok := uGit["delivery_mode"].(string); ok {
		gitCfg.DeliveryMode = v
	}
	if v, ok := uGit["push_policy"].(string); ok {
		gitCfg.PushPolicy = v
	}
	if v, ok := uGit["blocked_staged_globs"].([]string); ok {
		gitCfg.BlockedStagedGlobs = slices.Clone(v)
	}

	hygCfg := DefaultHygieneConfig()
	hygCfg.MaxFollowupsBeforeCheckin = pdef.HygieneMaxFollowupsCheckin
	hygCfg.AllowOvernightLoops = pdef.HygieneAllowOvernightLoops
	if v, ok := uHyg["min_free_disk_gb"].(float64); ok {
		hygCfg.MinFreeDiskGB = v
	}
	if v, ok := uHyg["disk_check_path"].(string); ok {
		hygCfg.DiskCheckPath = v
	}
	if v, ok := uHyg["max_followups_before_checkin"].(int); ok {
		hygCfg.MaxFollowupsBeforeCheckin = v
	}
	if v, ok := uHyg["allow_overnight_loops"].(bool); ok {
		hygCfg.AllowOvernightLoops = v
	}

	docsCfg := DefaultDocsConfig()
	if v, ok := uDocs["timezone"].(string); ok {
		docsCfg.Timezone = v
	}
	if v, ok := uDocs["clock_format"].(string); ok {
		docsCfg.ClockFormat = v
	}

	barCfg := DefaultGlobalBarConfig()
	barCfg.RealCasesOnly = pdef.BarRealCasesOnly
	barCfg.NoTestFiguresInDocs = pdef.BarNoTestFiguresInDocs
	barCfg.RequireTestsDocParity = pdef.BarRequireTestsDocParity
	if v, ok := uBar["security_audit"].(bool); ok {
		barCfg.SecurityAudit = v
	}
	if v, ok := uBar["performance_audit"].(bool); ok {
		barCfg.PerformanceAudit = v
	}

	// Global Mode ALWAYS forces storage = "cache" and repo_dir = DefaultSpecialistsRepoDir.
	specCfg := DefaultSpecialistsConfig()
	if v, ok := uSpec["tailor_missing"].(string); ok {
		specCfg.TailorMissing = v
	}
	if v, ok := uSpec["min_match_score"].(float64); ok {
		specCfg.MinMatchScore = v
	}
	if v, ok := uSpec["ttl_days"].(int); ok {
		specCfg.TTLDays = v
	}
	if v, ok := uSpec["installed_stale_days"].(int); ok {
		specCfg.InstalledStaleDays = v
	}

	simpCfg := DefaultSimplifyConfig(profile)
	if v, ok := uSimp["dedup_prescreen"].(bool); ok {
		simpCfg.DedupPrescreen = v
	}
	if v, ok := uSimp["min_lines"].(int); ok {
		simpCfg.MinLines = v
	}
	if v, ok := uSimp["test_min_lines"].(int); ok {
		simpCfg.TestMinLines = v
	}
	if v, ok := uSimp["min_tokens"].(int); ok {
		simpCfg.MinTokens = v
	}
	if v, ok := uSimp["ignore_globs"].([]string); ok {
		simpCfg.IgnoreGlobs = slices.Clone(v)
	}

	userOverrides := []string{}
	for _, key := range []string{"profile", "orchestration_mode", "require_specialist_skills", "recommended_specialist_catalog"} {
		if _, ok := uWK[key]; ok {
			userOverrides = append(userOverrides, key)
		}
	}
	for _, key := range []string{"delivery_mode", "push_policy", "blocked_staged_globs"} {
		if _, ok := uGit[key]; ok {
			userOverrides = append(userOverrides, "git."+key)
		}
	}
	for _, key := range []string{"min_free_disk_gb", "disk_check_path", "max_followups_before_checkin", "allow_overnight_loops"} {
		if _, ok := uHyg[key]; ok {
			userOverrides = append(userOverrides, "hygiene."+key)
		}
	}
	for _, key := range []string{"security_audit", "performance_audit"} {
		if _, ok := uBar[key]; ok {
			userOverrides = append(userOverrides, "bar."+key)
		}
	}
	for _, key := range []string{"timezone", "clock_format"} {
		if _, ok := uDocs[key]; ok {
			userOverrides = append(userOverrides, "docs."+key)
		}
	}
	for _, key := range []string{"tailor_missing", "min_match_score", "ttl_days", "installed_stale_days"} {
		if _, ok := uSpec[key]; ok {
			userOverrides = append(userOverrides, "specialists."+key)
		}
	}
	for _, key := range []string{"dedup_prescreen", "min_lines", "test_min_lines", "min_tokens", "ignore_globs"} {
		if _, ok := uSimp[key]; ok {
			userOverrides = append(userOverrides, "simplify."+key)
		}
	}
	for _, key := range []string{"state_mode", "exclude_paths"} {
		if _, ok := uProjRaw[key]; ok {
			userOverrides = append(userOverrides, "projectless."+key)
		}
	}

	orchMode := pdef.OrchestrationMode
	if v, ok := uWK["orchestration_mode"].(string); ok {
		orchMode = v
	}
	reqSpec := pdef.RequireSpecialistSkills
	if v, ok := uWK["require_specialist_skills"].(bool); ok {
		reqSpec = v
	}
	catalog := DefaultSpecialistCatalog
	if v, ok := uWK["recommended_specialist_catalog"].(string); ok {
		catalog = v
	}

	baseCfg := &Config{
		SchemaVersion:                schemaVersion,
		Profile:                      profile,
		OrchestrationMode:            orchMode,
		RequireSpecialistSkills:      reqSpec,
		Harnesses:                    slices.Clone(ValidHarnesses),
		AntigravityFile:              "AGENTS.md",
		JunieLegacyGuidelines:        false,
		CopilotApplyTo:               "**",
		SkillsMode:                   "global",
		RecommendedSpecialistCatalog: catalog,
		Git:                          gitCfg,
		Hygiene:                      hygCfg,
		Bar:                          barCfg,
		Docs:                         docsCfg,
		Tests:                        DefaultTestsConfig(),
		Specialists:                  specCfg,
		Simplify:                     simpCfg,
		LocalOverrides:               []string{},
		ConfigWarnings:               warnings,
		Mode:                         mode,
		Projectless:                  uProj,
		UserConfigPath:               ucPathStr,
		UserOverrides:                userOverrides,
	}
	if err := baseCfg.Validate(); err != nil {
		return nil, err
	}

	sources := map[string]string{
		"schema_version":                       srcIf(uWK, "schema_version", "user", "default"),
		"profile":                              srcIf(uWK, "profile", "user", "default"),
		"orchestration_mode":                   srcIf(uWK, "orchestration_mode", "user", "profile"),
		"require_specialist_skills":            srcIf(uWK, "require_specialist_skills", "user", "profile"),
		"harnesses":                            "default",
		"antigravity_file":                     "default",
		"junie_legacy_guidelines":              "default",
		"copilot_apply_to":                     "default",
		"skills_mode":                          "default",
		"recommended_specialist_catalog":       srcIf(uWK, "recommended_specialist_catalog", "user", "default"),
		"git.default_branch":                   "default",
		"git.delivery_mode":                    srcIf(uGit, "delivery_mode", "user", "profile"),
		"git.merge_strategy":                   "default",
		"git.push_policy":                      srcIf(uGit, "push_policy", "user", "default"),
		"git.blocked_staged_globs":             srcIf(uGit, "blocked_staged_globs", "user", "default"),
		"hygiene.min_free_disk_gb":             srcIf(uHyg, "min_free_disk_gb", "user", "default"),
		"hygiene.disk_check_path":              srcIf(uHyg, "disk_check_path", "user", "default"),
		"hygiene.max_followups_before_checkin": srcIf(uHyg, "max_followups_before_checkin", "user", "profile"),
		"hygiene.allow_overnight_loops":        srcIf(uHyg, "allow_overnight_loops", "user", "profile"),
		"bar.real_cases_only":                  "profile",
		"bar.no_test_figures_in_docs":          "profile",
		"bar.require_tests_doc_parity":         "profile",
		"bar.security_audit":                   srcIf(uBar, "security_audit", "user", "default"),
		"bar.performance_audit":                srcIf(uBar, "performance_audit", "user", "default"),
		"bar.protected_files":                  "default",
		"bar.exempt_review_files":              "default",
		"docs.intent":                          "default",
		"docs.how_it_works":                    "default",
		"docs.tests":                           "default",
		"docs.findings":                        "default",
		"docs.nits_dir":                        "default",
		"docs.timezone":                        srcIf(uDocs, "timezone", "user", "default"),
		"docs.clock_format":                    srcIf(uDocs, "clock_format", "user", "default"),
		"tests.roots":                          "default",
		"tests.check_doc_readers":              "default",
		"tests.ignore_globs":                   "default",
		"tests.command":                        "default",
		"specialists.tailor_missing":           srcIf(uSpec, "tailor_missing", "user", "default"),
		"specialists.storage":                  "default",
		"specialists.repo_dir":                 "default",
		"specialists.min_match_score":          srcIf(uSpec, "min_match_score", "user", "default"),
		"specialists.ttl_days":                 srcIf(uSpec, "ttl_days", "user", "default"),
		"specialists.installed_stale_days":     srcIf(uSpec, "installed_stale_days", "user", "default"),
		"simplify.dedup_prescreen":             srcIf(uSimp, "dedup_prescreen", "user", "profile"),
		"simplify.min_lines":                   srcIf(uSimp, "min_lines", "user", "default"),
		"simplify.test_min_lines":              srcIf(uSimp, "test_min_lines", "user", "default"),
		"simplify.min_tokens":                  srcIf(uSimp, "min_tokens", "user", "default"),
		"simplify.ignore_globs":                srcIf(uSimp, "ignore_globs", "user", "default"),
		"projectless.state_mode":               srcIf(uProjRaw, "state_mode", "user", "default"),
		"projectless.exclude_paths":            srcIf(uProjRaw, "exclude_paths", "user", "default"),
	}

	if opts.DisableLocal || mode == ModeExcluded {
		return &ResolvedConfig{Config: baseCfg, Sources: sources, GitContext: gitCtx}, nil
	}

	merged, err := applyLocalOverrides(baseCfg, filepath.Join(repoDir, LocalConfigFilename))
	if err != nil {
		return nil, err
	}
	for _, key := range merged.LocalOverrides {
		sources[key] = "local"
	}
	return &ResolvedConfig{Config: merged, Sources: sources, GitContext: gitCtx}, nil
}

// ResolveWithSources resolves effective configuration across Project, Global, and Excluded
// modes with per-key provenance tracking.
func ResolveWithSources(ctx context.Context, pathOrRepo string, opts LoadOptions) (*ResolvedConfig, error) {
	rawIn, err := ExpandUser(pathOrRepo)
	if err != nil {
		return nil, wrapConfigError(err, "unable to resolve path %s: %v", pathOrRepo, err)
	}

	var cfgFile string
	var rawText string
	if isExplicitTOMLPath(rawIn) {
		rawCfg := ConfigPathFor(rawIn)
		rawParent := rawParentDir(rawCfg)
		parentResolved, cycleErr := fsutil.ResolveDirStrictCycles(rawParent)
		if cycleErr != nil {
			return nil, wrapConfigError(cycleErr, "unable to resolve repository root %s: %v", rawCfg, cycleErr)
		}
		parentInfo, statErr := os.Stat(parentResolved)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				if _, lerr := os.Lstat(rawParent); lerr == nil {
					return nil, wrapConfigError(statErr, "unable to resolve repository root %s: %v", rawParent, statErr)
				}
				return nil, newConfigError("config file not found: %s", rawCfg)
			}
			return nil, wrapConfigError(statErr, "unable to resolve repository root %s: %v", rawParent, statErr)
		}
		if !parentInfo.IsDir() {
			return nil, wrapConfigError(os.ErrInvalid, "unable to resolve repository root %s: not a directory", rawParent)
		}
		relName := filepath.Base(rawCfg)
		cfgFile = filepath.Join(parentResolved, relName)
		rawText, err = fsutil.ReadRegularUTF8InRoot(parentResolved, relName, MaxConfigBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, fsutil.ErrNotRegularFile) {
				return nil, newConfigError("config file not found: %s", cfgFile)
			}
			if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
				return nil, wrapConfigError(err, "%v", err)
			}
			return nil, wrapConfigError(err, "unable to read %s: %v", cfgFile, err)
		}
	} else {
		repoDir, cycleErr := fsutil.ResolveDirStrictCycles(rawIn)
		if cycleErr != nil {
			return nil, wrapConfigError(cycleErr, "unable to resolve repository directory %s: %v", pathOrRepo, cycleErr)
		}
		repoInfo, statErr := os.Stat(repoDir)
		if statErr != nil {
			return nil, wrapConfigError(statErr, "unable to resolve repository directory %s: %v", pathOrRepo, statErr)
		}
		if !repoInfo.IsDir() {
			return nil, newConfigError("repository path is not a directory: %s", pathOrRepo)
		}

		cfgFile = filepath.Join(repoDir, ConfigFilename)
		rawText, err = fsutil.ReadRegularUTF8InRoot(repoDir, ConfigFilename, MaxConfigBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return resolveGlobalConfig(ctx, repoDir, opts)
			}
			if errors.Is(err, fsutil.ErrNotRegularFile) {
				return nil, newConfigError("config file not found: %s", cfgFile)
			}
			if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
				return nil, wrapConfigError(err, "%v", err)
			}
			return nil, wrapConfigError(err, "unable to read %s: %v", cfgFile, err)
		}
	}
	// Layer 2 (Project Mode): optional user-level fallbacks for ONLY the 8 personal/machine keys.
	var userData *UserConfig
	if !opts.DisableUser {
		userData, err = LoadUserConfig(opts.resolveOpts())
		if err != nil {
			return nil, err
		}
	}

	sharedCfg, sources, err := parseProjectConfigTOML(rawText, cfgFile, userData)
	if err != nil {
		return nil, err
	}

	if opts.DisableLocal {
		return &ResolvedConfig{Config: sharedCfg, Sources: sources}, nil
	}

	merged, err := applyLocalOverrides(sharedCfg, filepath.Join(filepath.Dir(cfgFile), LocalConfigFilename))
	if err != nil {
		return nil, err
	}
	for _, key := range merged.LocalOverrides {
		sources[key] = "local"
	}
	return &ResolvedConfig{Config: merged, Sources: sources}, nil
}

// ParseProjectConfigTOML decodes and validates a Project Mode .stewardkit.toml
// string in memory without reading local or user override layers.
func ParseProjectConfigTOML(rawText, cfgFile string) (*Config, error) {
	if cfgFile == "" {
		cfgFile = ConfigFilename
	}
	cfg, _, err := parseProjectConfigTOML(rawText, cfgFile, nil)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseProjectConfigTOML(rawText, cfgFile string, userData *UserConfig) (*Config, map[string]string, error) {
	data, err := decodeTOMLMap(rawText, cfgFile)
	if err != nil {
		return nil, nil, err
	}
	return parseProjectConfigTOMLMap(data, cfgFile, userData)
}

func parseProjectConfigTOMLMap(data map[string]any, cfgFile string, userData *UserConfig) (*Config, map[string]string, error) {
	var err error

	schemaVersion := CurrentSchemaVersion
	if wkCand, ok := data["stewardkit"].(map[string]any); ok {
		if rawSV, hasSV := wkCand["schema_version"]; hasSV {
			schemaVersion, err = parseSchemaVersion(rawSV)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	isNewerSchema := schemaVersion > CurrentSchemaVersion
	configWarnings := []string{}
	if isNewerSchema {
		configWarnings = append(configWarnings, fmt.Sprintf(
			"%s: schema_version = %d is newer than supported version %d; unknown keys/tables will be ignored (upgrade stewardkit to use newer features)",
			cfgFile, schemaVersion, CurrentSchemaVersion,
		))
	}

	unknownRoot := sortedUnknownKeys(data, rootKeys)
	if len(unknownRoot) > 0 {
		if isNewerSchema {
			configWarnings = append(configWarnings, fmt.Sprintf(
				"%s: ignoring unknown top-level key(s) for schema_version %d: %s",
				cfgFile, schemaVersion, strings.Join(unknownRoot, ", "),
			))
		} else {
			return nil, nil, newConfigError(
				"unknown top-level key(s) in %s: %s (all settings live under [stewardkit])",
				cfgFile, strings.Join(unknownRoot, ", "),
			)
		}
	}

	rawWK, hasWK := data["stewardkit"]
	if !hasWK {
		return nil, nil, newConfigError("missing required [stewardkit] table in %s", cfgFile)
	}
	wk, ok := rawWK.(map[string]any)
	if !ok {
		return nil, nil, newConfigError("[stewardkit] in %s must be a table", cfgFile)
	}
	unknownWK := sortedUnknownKeys(wk, stewardkitKeys)
	if len(unknownWK) > 0 {
		if isNewerSchema {
			configWarnings = append(configWarnings, fmt.Sprintf(
				"%s: ignoring unknown [stewardkit] key(s) for schema_version %d: %s",
				cfgFile, schemaVersion, strings.Join(unknownWK, ", "),
			))
		} else {
			return nil, nil, newConfigError(
				"unknown [stewardkit] key(s) in %s: %s",
				cfgFile, strings.Join(unknownWK, ", "),
			)
		}
	}

	profile := "standard"
	if rawProfile, hasProf := wk["profile"]; hasProf {
		pStr, pErr := parseStringStrict(rawProfile, "profile")
		if pErr != nil {
			return nil, nil, newConfigError("profile must be one of %s (got %v)", strings.Join(ValidProfiles, ", "), rawProfile)
		}
		profile, err = validateProfileValue(pStr)
		if err != nil {
			return nil, nil, err
		}
	}
	pdef := ProfileDefaults[profile]

	gitRaw, err := expectTable(wk, "git", gitKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	hygieneRaw, err := expectTable(wk, "hygiene", hygieneKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	barRaw, err := expectTable(wk, "bar", barKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	docsRaw, err := expectTable(wk, "docs", docsKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	testsRaw, err := expectTable(wk, "tests", testsKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	specialistsRaw, err := expectTable(wk, "specialists", specialistsKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}
	simplifyRaw, err := expectTable(wk, "simplify", simplifyKeys, cfgFile, isNewerSchema, &configWarnings, schemaVersion)
	if err != nil {
		return nil, nil, err
	}

	uWK := map[string]any{}
	uGit := map[string]any{}
	uHyg := map[string]any{}
	uDocs := map[string]any{}
	uProjRaw := map[string]any{}
	userProj := DefaultProjectlessConfig()
	ucPathStr := ""
	if userData != nil {
		uWK = userData.WK
		uGit = userData.Git
		uHyg = userData.Hygiene
		uDocs = userData.Docs
		uProjRaw = userData.ProjectlessRaw
		userProj = userData.Projectless
		ucPathStr = userData.Path
		if len(userData.Warnings) > 0 {
			configWarnings = append(configWarnings, userData.Warnings...)
		}
	}

	userOverrides := []string{}

	var effOrch, srcOrch string
	if rawOM, ok := wk["orchestration_mode"]; ok {
		s, err := parseStringStrict(rawOM, "orchestration_mode")
		if err != nil {
			return nil, nil, newConfigError("orchestration_mode must be one of %s (got %v)", strings.Join(ValidOrchestrationModes, ", "), rawOM)
		}
		effOrch, srcOrch = s, "shared"
	} else if uOM, ok := uWK["orchestration_mode"].(string); ok {
		effOrch, srcOrch = uOM, "user"
		userOverrides = append(userOverrides, "orchestration_mode")
	} else {
		effOrch, srcOrch = pdef.OrchestrationMode, "profile"
	}

	var effCat, srcCat string
	if rawCat, ok := wk["recommended_specialist_catalog"]; ok {
		s, err := parseStringStrict(rawCat, "recommended_specialist_catalog")
		if err != nil {
			return nil, nil, err
		}
		effCat, srcCat = s, "shared"
	} else if uCat, ok := uWK["recommended_specialist_catalog"].(string); ok {
		effCat, srcCat = uCat, "user"
		userOverrides = append(userOverrides, "recommended_specialist_catalog")
	} else {
		effCat, srcCat = DefaultSpecialistCatalog, "default"
	}

	var effPushPolicy, srcPushPolicy string
	if rawPP, ok := gitRaw["push_policy"]; ok {
		s, err := parseStringStrict(rawPP, "git.push_policy")
		if err != nil {
			return nil, nil, newConfigError("git.push_policy must be one of %s (got %v)", strings.Join(ValidPushPolicies, ", "), rawPP)
		}
		effPushPolicy, srcPushPolicy = s, "shared"
	} else if uPP, ok := uGit["push_policy"].(string); ok {
		effPushPolicy, srcPushPolicy = uPP, "user"
		userOverrides = append(userOverrides, "git.push_policy")
	} else {
		effPushPolicy, srcPushPolicy = DefaultGitPushPolicy, "default"
	}

	var effTZ, srcTZ string
	if rawTZ, ok := docsRaw["timezone"]; ok {
		s, err := parseStringStrict(rawTZ, "docs.timezone")
		if err != nil {
			return nil, nil, newConfigError("docs.timezone must be a non-empty string")
		}
		effTZ, srcTZ = s, "shared"
	} else if uTZ, ok := uDocs["timezone"].(string); ok {
		effTZ, srcTZ = uTZ, "user"
		userOverrides = append(userOverrides, "docs.timezone")
	} else {
		effTZ, srcTZ = "local", "default"
	}

	var effClock, srcClock string
	if rawCF, ok := docsRaw["clock_format"]; ok {
		s, err := parseStringStrict(rawCF, "docs.clock_format")
		if err != nil {
			return nil, nil, newConfigError("docs.clock_format must be one of %s (got %v)", strings.Join(ValidClockFormats, ", "), rawCF)
		}
		effClock, srcClock = s, "shared"
	} else if uCF, ok := uDocs["clock_format"].(string); ok {
		effClock, srcClock = uCF, "user"
		userOverrides = append(userOverrides, "docs.clock_format")
	} else {
		effClock, srcClock = "12h", "default"
	}

	var effDiskGB float64
	var srcDiskGB string
	if rawGB, ok := hygieneRaw["min_free_disk_gb"]; ok {
		f, err := parseFloatStrict(rawGB, "hygiene.min_free_disk_gb")
		if err != nil {
			return nil, nil, err
		}
		effDiskGB, srcDiskGB = f, "shared"
	} else if uGB, ok := uHyg["min_free_disk_gb"].(float64); ok {
		effDiskGB, srcDiskGB = uGB, "user"
		userOverrides = append(userOverrides, "hygiene.min_free_disk_gb")
	} else {
		effDiskGB, srcDiskGB = 5.0, "default"
	}

	var effDiskPath, srcDiskPath string
	if rawDP, ok := hygieneRaw["disk_check_path"]; ok {
		s, err := parseStringStrict(rawDP, "hygiene.disk_check_path")
		if err != nil {
			return nil, nil, err
		}
		effDiskPath, srcDiskPath = s, "shared"
	} else if uDP, ok := uHyg["disk_check_path"].(string); ok {
		effDiskPath, srcDiskPath = uDP, "user"
		userOverrides = append(userOverrides, "hygiene.disk_check_path")
	} else {
		effDiskPath, srcDiskPath = "", "default"
	}

	var effOvernight bool
	var srcOvernight string
	if rawOV, ok := hygieneRaw["allow_overnight_loops"]; ok {
		b, err := parseBoolStrict(rawOV, "hygiene.allow_overnight_loops")
		if err != nil {
			return nil, nil, err
		}
		effOvernight, srcOvernight = b, "shared"
	} else if uOV, ok := uHyg["allow_overnight_loops"].(bool); ok {
		effOvernight, srcOvernight = uOV, "user"
		userOverrides = append(userOverrides, "hygiene.allow_overnight_loops")
	} else {
		effOvernight, srcOvernight = pdef.HygieneAllowOvernightLoops, "profile"
	}

	gitCfg := DefaultGitConfig()
	gitCfg.DeliveryMode = pdef.GitDeliveryMode
	gitCfg.PushPolicy = effPushPolicy
	if rawDB, ok := gitRaw["default_branch"]; ok {
		s, err := parseStringStrict(rawDB, "git.default_branch")
		if err != nil {
			return nil, nil, newConfigError("git.default_branch must be a non-empty string")
		}
		gitCfg.DefaultBranch = s
	}
	if rawDM, ok := gitRaw["delivery_mode"]; ok {
		s, err := parseStringStrict(rawDM, "git.delivery_mode")
		if err != nil {
			return nil, nil, newConfigError("git.delivery_mode must be one of %s (got %v)", strings.Join(ValidDeliveryModes, ", "), rawDM)
		}
		gitCfg.DeliveryMode = s
	}
	if rawMS, ok := gitRaw["merge_strategy"]; ok {
		s, err := parseStringStrict(rawMS, "git.merge_strategy")
		if err != nil {
			return nil, nil, newConfigError("git.merge_strategy must be one of %s (got %v)", strings.Join(ValidMergeStrategies, ", "), rawMS)
		}
		gitCfg.MergeStrategy = s
	}
	if rawGlobs, ok := gitRaw["blocked_staged_globs"]; ok {
		sl, err := parseStringSliceStrict(rawGlobs, "git.blocked_staged_globs")
		if err != nil {
			return nil, nil, err
		}
		gitCfg.BlockedStagedGlobs = sl
	}

	hygCfg := HygieneConfig{
		MinFreeDiskGB:             effDiskGB,
		DiskCheckPath:             effDiskPath,
		MaxFollowupsBeforeCheckin: pdef.HygieneMaxFollowupsCheckin,
		AllowOvernightLoops:       effOvernight,
	}
	if rawMax, ok := hygieneRaw["max_followups_before_checkin"]; ok {
		n, err := parseIntStrict(rawMax, "hygiene.max_followups_before_checkin")
		if err != nil {
			return nil, nil, newConfigError("hygiene.max_followups_before_checkin must be an integer >= 0")
		}
		hygCfg.MaxFollowupsBeforeCheckin = n
	}

	docsCfg := DefaultDocsConfig()
	docsCfg.Timezone = effTZ
	docsCfg.ClockFormat = effClock
	if rawIntent, ok := docsRaw["intent"]; ok {
		s, err := parseStringStrict(rawIntent, "docs.intent")
		if err != nil {
			return nil, nil, newConfigError("docs.intent must be a non-empty relative path string")
		}
		docsCfg.Intent = s
	}
	if rawHow, ok := docsRaw["how_it_works"]; ok {
		s, err := parseStringStrict(rawHow, "docs.how_it_works")
		if err != nil {
			return nil, nil, newConfigError("docs.how_it_works must be a non-empty relative path string")
		}
		docsCfg.HowItWorks = s
	}
	if rawTestsDoc, ok := docsRaw["tests"]; ok {
		s, err := parseStringStrict(rawTestsDoc, "docs.tests")
		if err != nil {
			return nil, nil, newConfigError("docs.tests must be a non-empty relative path string")
		}
		docsCfg.Tests = s
	}
	if rawFindings, ok := docsRaw["findings"]; ok {
		s, err := parseStringStrict(rawFindings, "docs.findings")
		if err != nil {
			return nil, nil, newConfigError("docs.findings must be a relative path string or empty string to disable")
		}
		docsCfg.Findings = s
	}
	if rawNits, ok := docsRaw["nits_dir"]; ok {
		s, err := parseStringStrict(rawNits, "docs.nits_dir")
		if err != nil {
			return nil, nil, newConfigError("docs.nits_dir must be a relative path string or empty string to disable")
		}
		docsCfg.NitsDir = s
	}
	// Validate docsCfg early so normalized docs.intent / findings / nits_dir feed bar defaults.
	if err := docsCfg.Validate(); err != nil {
		return nil, nil, err
	}

	defaultExempt := []string{}
	if docsCfg.Findings != "" {
		defaultExempt = append(defaultExempt, docsCfg.Findings)
	}
	if docsCfg.NitsDir != "" {
		defaultExempt = append(defaultExempt, docsCfg.NitsDir)
	}
	barCfg := BarConfig{
		RealCasesOnly:         pdef.BarRealCasesOnly,
		NoTestFiguresInDocs:   pdef.BarNoTestFiguresInDocs,
		RequireTestsDocParity: pdef.BarRequireTestsDocParity,
		SecurityAudit:         true,
		PerformanceAudit:      true,
		ProtectedFiles:        []string{docsCfg.Intent},
		ExemptReviewFiles:     defaultExempt,
	}
	if rawRC, ok := barRaw["real_cases_only"]; ok {
		b, err := parseBoolStrict(rawRC, "bar.real_cases_only")
		if err != nil {
			return nil, nil, err
		}
		barCfg.RealCasesOnly = b
	}
	if rawNoFig, ok := barRaw["no_test_figures_in_docs"]; ok {
		b, err := parseBoolStrict(rawNoFig, "bar.no_test_figures_in_docs")
		if err != nil {
			return nil, nil, err
		}
		barCfg.NoTestFiguresInDocs = b
	}
	if rawParity, ok := barRaw["require_tests_doc_parity"]; ok {
		b, err := parseBoolStrict(rawParity, "bar.require_tests_doc_parity")
		if err != nil {
			return nil, nil, err
		}
		barCfg.RequireTestsDocParity = b
	}
	if rawSec, ok := barRaw["security_audit"]; ok {
		b, err := parseBoolStrict(rawSec, "bar.security_audit")
		if err != nil {
			return nil, nil, err
		}
		barCfg.SecurityAudit = b
	}
	if rawPerf, ok := barRaw["performance_audit"]; ok {
		b, err := parseBoolStrict(rawPerf, "bar.performance_audit")
		if err != nil {
			return nil, nil, err
		}
		barCfg.PerformanceAudit = b
	}
	if rawProt, ok := barRaw["protected_files"]; ok {
		sl, err := parseStringSliceStrict(rawProt, "bar.protected_files")
		if err != nil {
			return nil, nil, err
		}
		barCfg.ProtectedFiles = sl
	}
	if rawEx, ok := barRaw["exempt_review_files"]; ok {
		sl, err := parseStringSliceStrict(rawEx, "bar.exempt_review_files")
		if err != nil {
			return nil, nil, err
		}
		barCfg.ExemptReviewFiles = sl
	}

	testsCfg := DefaultTestsConfig()
	if rawRoots, ok := testsRaw["roots"]; ok {
		sl, err := parseStringSliceStrict(rawRoots, "tests.roots")
		if err != nil {
			return nil, nil, err
		}
		testsCfg.Roots = sl
	}
	if rawCDR, ok := testsRaw["check_doc_readers"]; ok {
		b, err := parseBoolStrict(rawCDR, "tests.check_doc_readers")
		if err != nil {
			return nil, nil, err
		}
		testsCfg.CheckDocReaders = b
	}
	if rawIG, ok := testsRaw["ignore_globs"]; ok {
		sl, err := parseStringSliceStrict(rawIG, "tests.ignore_globs")
		if err != nil {
			return nil, nil, err
		}
		testsCfg.IgnoreGlobs = sl
	}
	if rawCmd, ok := testsRaw["command"]; ok {
		sl, err := parseStringSliceStrict(rawCmd, "tests.command")
		if err != nil {
			return nil, nil, newConfigError("tests.command must be a list of non-empty strings")
		}
		testsCfg.Command = sl
	}

	// Project Mode owns [stewardkit.specialists] policy; user config never overrides it.
	specCfg := DefaultSpecialistsConfig()
	if rawTM, ok := specialistsRaw["tailor_missing"]; ok {
		s, err := parseStringStrict(rawTM, "specialists.tailor_missing")
		if err != nil {
			return nil, nil, newConfigError("specialists.tailor_missing must be one of %s (got %v)", strings.Join(ValidSpecialistsTailorMissing, ", "), rawTM)
		}
		specCfg.TailorMissing = s
	}
	if rawStorage, ok := specialistsRaw["storage"]; ok {
		s, err := parseStringStrict(rawStorage, "specialists.storage")
		if err != nil {
			return nil, nil, newConfigError("specialists.storage must be one of %s (got %v)", strings.Join(ValidSpecialistsStorages, ", "), rawStorage)
		}
		specCfg.Storage = s
	}
	if rawRepoDir, ok := specialistsRaw["repo_dir"]; ok {
		s, err := parseStringStrict(rawRepoDir, "specialists.repo_dir")
		if err != nil {
			return nil, nil, newConfigError("specialists.repo_dir must be a non-empty relative path string")
		}
		specCfg.RepoDir = s
	}
	if rawMin, ok := specialistsRaw["min_match_score"]; ok {
		f, err := parseFloatStrict(rawMin, "specialists.min_match_score")
		if err != nil {
			return nil, nil, err
		}
		specCfg.MinMatchScore = f
	}
	if rawTTL, ok := specialistsRaw["ttl_days"]; ok {
		n, err := parseIntStrict(rawTTL, "specialists.ttl_days")
		if err != nil {
			return nil, nil, newConfigError("specialists.ttl_days must be an integer >= 0")
		}
		specCfg.TTLDays = n
	}
	if rawStale, ok := specialistsRaw["installed_stale_days"]; ok {
		n, err := parseIntStrict(rawStale, "specialists.installed_stale_days")
		if err != nil {
			return nil, nil, newConfigError("specialists.installed_stale_days must be an integer >= 0")
		}
		specCfg.InstalledStaleDays = n
	}

	// Project Mode owns [stewardkit.simplify] policy; user config never overrides it.
	simpCfg := DefaultSimplifyConfig(profile)
	if rawDP, ok := simplifyRaw["dedup_prescreen"]; ok {
		b, err := parseBoolStrict(rawDP, "simplify.dedup_prescreen")
		if err != nil {
			return nil, nil, err
		}
		simpCfg.DedupPrescreen = b
	}
	if rawML, ok := simplifyRaw["min_lines"]; ok {
		n, err := parseIntStrict(rawML, "simplify.min_lines")
		if err != nil {
			return nil, nil, err
		}
		simpCfg.MinLines = n
	}
	if rawTML, ok := simplifyRaw["test_min_lines"]; ok {
		n, err := parseIntStrict(rawTML, "simplify.test_min_lines")
		if err != nil {
			return nil, nil, err
		}
		simpCfg.TestMinLines = n
	}
	if rawMT, ok := simplifyRaw["min_tokens"]; ok {
		n, err := parseIntStrict(rawMT, "simplify.min_tokens")
		if err != nil {
			return nil, nil, err
		}
		simpCfg.MinTokens = n
	}
	if rawIG, ok := simplifyRaw["ignore_globs"]; ok {
		sl, err := parseStringSliceStrict(rawIG, "simplify.ignore_globs")
		if err != nil {
			return nil, nil, err
		}
		simpCfg.IgnoreGlobs = sl
	}

	reqSpec := pdef.RequireSpecialistSkills
	if rawReq, ok := wk["require_specialist_skills"]; ok {
		b, err := parseBoolStrict(rawReq, "require_specialist_skills")
		if err != nil {
			return nil, nil, err
		}
		reqSpec = b
	}

	harnesses := slices.Clone(ValidHarnesses)
	if rawH, ok := wk["harnesses"]; ok {
		harnesses, err = parseHarnessesRaw(rawH)
		if err != nil {
			return nil, nil, err
		}
	}

	agFile := "AGENTS.md"
	if rawAG, ok := wk["antigravity_file"]; ok {
		s, err := parseStringStrict(rawAG, "antigravity_file")
		if err != nil {
			return nil, nil, newConfigError("antigravity_file must be one of %s (got %v)", strings.Join(ValidAntigravityFiles, ", "), rawAG)
		}
		agFile = s
	}

	junieLegacy := false
	if rawJL, ok := wk["junie_legacy_guidelines"]; ok {
		b, err := parseBoolStrict(rawJL, "junie_legacy_guidelines")
		if err != nil {
			return nil, nil, err
		}
		junieLegacy = b
	}

	copilotApply := "**"
	if rawCA, ok := wk["copilot_apply_to"]; ok {
		s, err := parseStringStrict(rawCA, "copilot_apply_to")
		if err != nil {
			return nil, nil, newConfigError("copilot_apply_to must be a non-empty string")
		}
		copilotApply = s
	}

	skillsMode := "global"
	if rawSM, ok := wk["skills_mode"]; ok {
		s, err := parseStringStrict(rawSM, "skills_mode")
		if err != nil {
			return nil, nil, newConfigError(
				"skills_mode must be 'global' (user specialist skills are never copied into repos; got %v)", rawSM,
			)
		}
		skillsMode = s
	}

	sharedCfg := &Config{
		SchemaVersion:                schemaVersion,
		Profile:                      profile,
		OrchestrationMode:            effOrch,
		RequireSpecialistSkills:      reqSpec,
		Harnesses:                    harnesses,
		AntigravityFile:              agFile,
		JunieLegacyGuidelines:        junieLegacy,
		CopilotApplyTo:               copilotApply,
		SkillsMode:                   skillsMode,
		RecommendedSpecialistCatalog: effCat,
		Git:                          gitCfg,
		Hygiene:                      hygCfg,
		Bar:                          barCfg,
		Docs:                         docsCfg,
		Tests:                        testsCfg,
		Specialists:                  specCfg,
		Simplify:                     simpCfg,
		LocalOverrides:               []string{},
		ConfigWarnings:               configWarnings,
		Mode:                         ModeProject,
		Projectless:                  userProj,
		UserConfigPath:               ucPathStr,
		UserOverrides:                userOverrides,
	}
	if err := sharedCfg.Validate(); err != nil {
		return nil, nil, err
	}

	sources := map[string]string{
		"schema_version":                       srcIf(wk, "schema_version", "shared", "default"),
		"profile":                              srcIf(wk, "profile", "shared", "default"),
		"orchestration_mode":                   srcOrch,
		"require_specialist_skills":            srcIf(wk, "require_specialist_skills", "shared", "profile"),
		"harnesses":                            srcIf(wk, "harnesses", "shared", "default"),
		"antigravity_file":                     srcIf(wk, "antigravity_file", "shared", "default"),
		"junie_legacy_guidelines":              srcIf(wk, "junie_legacy_guidelines", "shared", "default"),
		"copilot_apply_to":                     srcIf(wk, "copilot_apply_to", "shared", "default"),
		"skills_mode":                          srcIf(wk, "skills_mode", "shared", "default"),
		"recommended_specialist_catalog":       srcCat,
		"git.default_branch":                   srcIf(gitRaw, "default_branch", "shared", "default"),
		"git.delivery_mode":                    srcIf(gitRaw, "delivery_mode", "shared", "profile"),
		"git.merge_strategy":                   srcIf(gitRaw, "merge_strategy", "shared", "default"),
		"git.push_policy":                      srcPushPolicy,
		"git.blocked_staged_globs":             srcIf(gitRaw, "blocked_staged_globs", "shared", "default"),
		"hygiene.min_free_disk_gb":             srcDiskGB,
		"hygiene.disk_check_path":              srcDiskPath,
		"hygiene.max_followups_before_checkin": srcIf(hygieneRaw, "max_followups_before_checkin", "shared", "profile"),
		"hygiene.allow_overnight_loops":        srcOvernight,
		"bar.real_cases_only":                  srcIf(barRaw, "real_cases_only", "shared", "profile"),
		"bar.no_test_figures_in_docs":          srcIf(barRaw, "no_test_figures_in_docs", "shared", "profile"),
		"bar.require_tests_doc_parity":         srcIf(barRaw, "require_tests_doc_parity", "shared", "profile"),
		"bar.security_audit":                   srcIf(barRaw, "security_audit", "shared", "default"),
		"bar.performance_audit":                srcIf(barRaw, "performance_audit", "shared", "default"),
		"bar.protected_files":                  srcIf(barRaw, "protected_files", "shared", "default"),
		"bar.exempt_review_files":              srcIf(barRaw, "exempt_review_files", "shared", "default"),
		"docs.intent":                          srcIf(docsRaw, "intent", "shared", "default"),
		"docs.how_it_works":                    srcIf(docsRaw, "how_it_works", "shared", "default"),
		"docs.tests":                           srcIf(docsRaw, "tests", "shared", "default"),
		"docs.findings":                        srcIf(docsRaw, "findings", "shared", "default"),
		"docs.nits_dir":                        srcIf(docsRaw, "nits_dir", "shared", "default"),
		"docs.timezone":                        srcTZ,
		"docs.clock_format":                    srcClock,
		"tests.roots":                          srcIf(testsRaw, "roots", "shared", "default"),
		"tests.check_doc_readers":              srcIf(testsRaw, "check_doc_readers", "shared", "default"),
		"tests.ignore_globs":                   srcIf(testsRaw, "ignore_globs", "shared", "default"),
		"tests.command":                        srcIf(testsRaw, "command", "shared", "default"),
		"specialists.tailor_missing":           srcIf(specialistsRaw, "tailor_missing", "shared", "default"),
		"specialists.storage":                  srcIf(specialistsRaw, "storage", "shared", "default"),
		"specialists.repo_dir":                 srcIf(specialistsRaw, "repo_dir", "shared", "default"),
		"specialists.min_match_score":          srcIf(specialistsRaw, "min_match_score", "shared", "default"),
		"specialists.ttl_days":                 srcIf(specialistsRaw, "ttl_days", "shared", "default"),
		"specialists.installed_stale_days":     srcIf(specialistsRaw, "installed_stale_days", "shared", "default"),
		"simplify.dedup_prescreen":             srcIf(simplifyRaw, "dedup_prescreen", "shared", "profile"),
		"simplify.min_lines":                   srcIf(simplifyRaw, "min_lines", "shared", "default"),
		"simplify.test_min_lines":              srcIf(simplifyRaw, "test_min_lines", "shared", "default"),
		"simplify.min_tokens":                  srcIf(simplifyRaw, "min_tokens", "shared", "default"),
		"simplify.ignore_globs":                srcIf(simplifyRaw, "ignore_globs", "shared", "default"),
		"projectless.state_mode":               srcIf(uProjRaw, "state_mode", "user", "default"),
		"projectless.exclude_paths":            srcIf(uProjRaw, "exclude_paths", "user", "default"),
	}

	return sharedCfg, sources, nil
}

// Load loads and validates effective configuration across Project, Global, and Excluded modes.
func Load(ctx context.Context, pathOrRepo string, opts LoadOptions) (*Config, error) {
	resolved, err := ResolveWithSources(ctx, pathOrRepo, opts)
	if err != nil {
		return nil, err
	}
	return resolved.Config, nil
}

// CollectHarnessesBackfillWarning returns a deprecation/migration warning if a Project Mode
// .stewardkit.toml specifies an explicit historical or full default harnesses list instead of "all".
func CollectHarnessesBackfillWarning(repoRoot string, cfg *Config) []string {
	if cfg == nil || cfg.Mode != ModeProject {
		return nil
	}
	rawText, err := fsutil.ReadRegularUTF8InRoot(repoRoot, ConfigFilename, MaxConfigBytes)
	if err != nil {
		return nil
	}
	data, err := decodeTOMLMap(rawText, ConfigFilename)
	if err != nil {
		return nil
	}
	wk, ok := data["stewardkit"].(map[string]any)
	if !ok {
		return nil
	}
	if IsLegacyDefaultHarnesses(wk["harnesses"]) {
		return []string{
			"harnesses in .stewardkit.toml uses an explicit default list — run " +
				"`stewardkit sync --backfill-harnesses` (or set `harnesses = \"all\"`) " +
				"to pick up newly supported harnesses automatically",
		}
	}
	return nil
}

func srcIf(m map[string]any, key, presentSrc, absentSrc string) string {
	if _, ok := m[key]; ok {
		return presentSrc
	}
	return absentSrc
}
