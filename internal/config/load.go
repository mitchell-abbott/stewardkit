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
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// LoadOptions configures how configuration layers are resolved.
// Zero value enables both local (.stewardkit.local.toml) and user (~/.config/stewardkit/config.toml) layers.
type LoadOptions struct {
	DisableLocal bool
	DisableUser  bool
	// SkipGitContext skips DetectGitContext (spawning git subprocesses to infer
	// the default branch in Global Mode) for latency-sensitive callers like
	// `hooks guard` that do not consume cfg.Git.DefaultBranch. When true (or when
	// the resolved mode is ModeExcluded), IsGitRepo defaults to false and
	// InferredDefaultBranch / Git.DefaultBranch default to "main".
	SkipGitContext bool
	HomeDir        string
	Env            map[string]string
	Platform       string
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

func parseOptionalField[T any](raw map[string]any, key, fieldName string, parse func(any, string) (T, error), dst *T) error {
	v, ok := raw[key]
	if !ok {
		return nil
	}
	parsed, err := parse(v, fieldName)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
}

func parseOptionalEnumStringField(raw map[string]any, key, fieldName string, validValues []string, dst *string) error {
	v, ok := raw[key]
	if !ok {
		return nil
	}
	s, err := parseStringStrict(v, fieldName)
	if err != nil {
		return newConfigError("%s must be one of %s (got %v)", fieldName, strings.Join(validValues, ", "), v)
	}
	*dst = s
	return nil
}

func parseOptionalStrictEnumField(raw map[string]any, key, fieldName string, validValues []string, dst *string) error {
	v, ok := raw[key]
	if !ok {
		return nil
	}
	s, err := parseStringStrict(v, fieldName)
	if err != nil {
		return newConfigError("%s must be one of %s (got %v)", fieldName, strings.Join(validValues, ", "), v)
	}
	if !slices.Contains(validValues, s) {
		return newConfigError(
			"%s must be one of %s (got %q)",
			fieldName,
			strings.Join(validValues, ", "),
			prescreens.RedactSecretsInText(s),
		)
	}
	*dst = s
	return nil
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func parseOptionalFieldWithErr[T any](
	raw map[string]any,
	key, fieldName string,
	parse func(any, string) (T, error),
	errMsg string,
	dst *T,
) error {
	v, ok := raw[key]
	if !ok {
		return nil
	}
	parsed, err := parse(v, fieldName)
	if err != nil {
		return newConfigError("%s", errMsg)
	}
	*dst = parsed
	return nil
}

func parseOptionalStringFieldWithErr(raw map[string]any, key, fieldName, errMsg string, dst *string) error {
	return parseOptionalFieldWithErr(raw, key, fieldName, parseStringStrict, errMsg, dst)
}

func parseProfileValue(raw any) (string, error) {
	pStr, err := parseStringStrict(raw, "profile")
	if err != nil {
		return "", newConfigError("profile must be one of %s (got %v)", strings.Join(ValidProfiles, ", "), raw)
	}
	return validateProfileValue(pStr)
}

func bindFieldParser[T any](fieldName string, parse func(any, string) (T, error)) func(any) (T, error) {
	return func(raw any) (T, error) {
		return parse(raw, fieldName)
	}
}

func parseEnumStringStrict(fieldName string, validValues []string) func(any) (string, error) {
	return func(raw any) (string, error) {
		s, err := parseStringStrict(raw, fieldName)
		if err != nil {
			return "", newConfigError("%s must be one of %s (got %v)", fieldName, strings.Join(validValues, ", "), raw)
		}
		return s, nil
	}
}

func parseStrictEnumString(fieldName string, validValues []string) func(any) (string, error) {
	return func(raw any) (string, error) {
		s, err := parseStringStrict(raw, fieldName)
		if err != nil {
			return "", newConfigError("%s must be one of %s (got %v)", fieldName, strings.Join(validValues, ", "), raw)
		}
		if !slices.Contains(validValues, s) {
			return "", newConfigError(
				"%s must be one of %s (got %q)",
				fieldName,
				strings.Join(validValues, ", "),
				prescreens.RedactSecretsInText(s),
			)
		}
		return s, nil
	}
}

func parseStringStrictWithErr(fieldName, errMsg string) func(any) (string, error) {
	return func(raw any) (string, error) {
		s, err := parseStringStrict(raw, fieldName)
		if err != nil {
			return "", newConfigError("%s", errMsg)
		}
		return s, nil
	}
}

func resolveLayeredInto[T any](
	errp *error,
	sharedMap, userMap map[string]any,
	key, overrideName string,
	parseShared func(any) (T, error),
	fallbackVal T,
	fallbackSrc string,
	userOverrides *[]string,
	dst *T,
	src *string,
) {
	if *errp != nil {
		return
	}
	if raw, ok := sharedMap[key]; ok {
		v, err := parseShared(raw)
		if err != nil {
			*errp = err
			return
		}
		*dst, *src = v, "shared"
		return
	}
	if uVal, ok := userMap[key].(T); ok {
		*userOverrides = append(*userOverrides, overrideName)
		*dst, *src = uVal, "user"
		return
	}
	*dst, *src = fallbackVal, fallbackSrc
}

type validatedField struct {
	key string
	val any
}

func derefValidatedValue(v any) any {
	switch p := v.(type) {
	case *string:
		return *p
	case *bool:
		return *p
	case *int:
		return *p
	case *float64:
		return *p
	case *[]string:
		return slices.Clone(*p)
	case []string:
		return slices.Clone(p)
	case *map[string]HarnessTierMap:
		return CloneTierMap(*p)
	case map[string]HarnessTierMap:
		return CloneTierMap(p)
	default:
		return v
	}
}

func collectPresentFields(raw map[string]any, fields ...validatedField) map[string]any {
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		if _, ok := raw[f.key]; ok {
			out[f.key] = derefValidatedValue(f.val)
		}
	}
	return out
}

func validateAndCollectUserSection(
	raw map[string]any,
	parseErr error,
	validate func() error,
	fields ...validatedField,
) (map[string]any, error) {
	if parseErr != nil {
		return nil, parseErr
	}
	if err := validate(); err != nil {
		return nil, err
	}
	return collectPresentFields(raw, fields...), nil
}

func parseSchemaHeaderAndRootKeys(data map[string]any, cfgFile string) (int, bool, []string, error) {
	var err error
	schemaVersion := CurrentSchemaVersion
	if wkCand, ok := data["stewardkit"].(map[string]any); ok {
		if rawSV, hasSV := wkCand["schema_version"]; hasSV {
			schemaVersion, err = parseSchemaVersion(rawSV)
			if err != nil {
				return 0, false, nil, err
			}
		}
	}
	isNewerSchema := schemaVersion > CurrentSchemaVersion
	warnings := []string{}
	if isNewerSchema {
		warnings = append(warnings, fmt.Sprintf(
			"%s: schema_version = %d is newer than supported version %d; unknown keys/tables will be ignored (upgrade stewardkit to use newer features)",
			cfgFile, schemaVersion, CurrentSchemaVersion,
		))
	}

	unknownRoot := sortedUnknownKeys(data, rootKeys)
	if len(unknownRoot) > 0 {
		if isNewerSchema {
			warnings = append(warnings, fmt.Sprintf(
				"%s: ignoring unknown top-level key(s) for schema_version %d: %s",
				cfgFile, schemaVersion, strings.Join(unknownRoot, ", "),
			))
		} else {
			return 0, false, nil, newConfigError(
				"unknown top-level key(s) in %s: %s (all settings live under [stewardkit])",
				cfgFile, strings.Join(unknownRoot, ", "),
			)
		}
	}
	return schemaVersion, isNewerSchema, warnings, nil
}

func expectUserTable(
	wk map[string]any,
	key string,
	allowed, repoOnly map[string]bool,
	cfgFile string,
	isNewerSchema bool,
	warnings *[]string,
	schemaVersion int,
) (map[string]any, error) {
	raw, ok := wk[key]
	if !ok {
		return map[string]any{}, nil
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return nil, newConfigError("[stewardkit.%s] in %s must be a table", key, cfgFile)
	}
	if err := checkUserTableKeys(
		m, fmt.Sprintf("[stewardkit.%s]", key), allowed, repoOnly,
		cfgFile, isNewerSchema, warnings, schemaVersion,
	); err != nil {
		return nil, err
	}
	return m, nil
}

func extractLocalTableOverrides(
	wk map[string]any,
	tableName string,
	lockedKeys, allKeys map[string]bool,
	localFile string,
) (map[string]any, error) {
	out := map[string]any{}
	raw, ok := wk[tableName]
	if !ok {
		return out, nil
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return nil, newConfigError("[stewardkit.%s] in %s must be a table", tableName, localFile)
	}
	locked := sortedMatchingKeys(m, lockedKeys)
	if len(locked) > 0 {
		labels := make([]string, len(locked))
		for i, k := range locked {
			labels[i] = tableName + "." + k
		}
		return nil, newConfigError(
			"key(s) %s in %s are locked to shared %s and cannot be overridden locally",
			strings.Join(labels, ", "), localFile, ConfigFilename,
		)
	}
	unknown := sortedUnknownKeys(m, allKeys)
	if len(unknown) > 0 {
		return nil, newConfigError(
			"unknown [stewardkit.%s] key(s) in %s: %s",
			tableName, localFile, strings.Join(unknown, ", "),
		)
	}
	for k, v := range m {
		out[k] = v
	}
	return out, nil
}

func parseSharedSpecialistsFields(raw map[string]any, dst *SpecialistsConfig) error {
	return firstError(
		parseOptionalEnumStringField(raw, "tailor_missing", "specialists.tailor_missing", ValidSpecialistsTailorMissing, &dst.TailorMissing),
		parseOptionalField(raw, "min_match_score", "specialists.min_match_score", parseFloatStrict, &dst.MinMatchScore),
		parseOptionalFieldWithErr(raw, "ttl_days", "specialists.ttl_days", parseIntStrict, "specialists.ttl_days must be an integer >= 0", &dst.TTLDays),
		parseOptionalFieldWithErr(raw, "installed_stale_days", "specialists.installed_stale_days", parseIntStrict, "specialists.installed_stale_days must be an integer >= 0", &dst.InstalledStaleDays),
		parseOptionalStrictEnumField(raw, "architect_handoff", "specialists.architect_handoff", ValidArchitectHandoffModes, &dst.ArchitectHandoff),
	)
}

func parseSimplifyFields(raw map[string]any, dst *SimplifyConfig) error {
	return firstError(
		parseOptionalField(raw, "auto_sweep", "simplify.auto_sweep", parseBoolStrict, &dst.AutoSweep),
		parseOptionalField(raw, "dedup_prescreen", "simplify.dedup_prescreen", parseBoolStrict, &dst.DedupPrescreen),
		parseOptionalField(raw, "min_lines", "simplify.min_lines", parseIntStrict, &dst.MinLines),
		parseOptionalField(raw, "test_min_lines", "simplify.test_min_lines", parseIntStrict, &dst.TestMinLines),
		parseOptionalField(raw, "min_tokens", "simplify.min_tokens", parseIntStrict, &dst.MinTokens),
		parseOptionalField(raw, "ignore_globs", "simplify.ignore_globs", parseStringSliceStrict, &dst.IgnoreGlobs),
	)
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
	exists, resolvedFile, _, err := inspectUserConfigPathWithDiagnostic(ucFile)
	return exists, resolvedFile, err
}

func inspectUserConfigPathWithDiagnostic(ucFile string) (bool, string, string, error) {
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
					warn := "user_config_inaccessible: unable to inspect user config path (permission denied); personal settings such as specialists.tier_map may be hidden by sandbox permissions"
					return false, "", warn, nil
				}
			}
		}
		return false, "", "", wrapConfigError(
			resolveErr,
			"unable to inspect user config parent directory %s: %s",
			prescreens.RedactSecretsInText(rawParent),
			prescreens.RedactSecretsInText(resolveErr.Error()),
		)
	}

	resolvedFile := filepath.Join(resolvedParent, filepath.Base(ucFile))
	if _, err := os.Lstat(resolvedFile); err == nil {
		return true, resolvedFile, "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, "", "", wrapConfigError(
			err,
			"unable to inspect user config path %s: %s",
			prescreens.RedactSecretsInText(ucFile),
			prescreens.RedactSecretsInText(err.Error()),
		)
	}

	immediateParent := resolvedParent
	cur := immediateParent
	for {
		linfo, lerr := os.Lstat(cur)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				parent := filepath.Dir(cur)
				if parent == cur {
					return false, "", "", nil
				}
				cur = parent
				continue
			}
			// Sandboxed macOS environments (Seatbelt) can return EPERM when walking
			// above an absent stewardkit/ dir onto a protected ancestor like ~/.config.
			if cur != immediateParent && errors.Is(lerr, os.ErrPermission) {
				warn := "user_config_inaccessible: unable to inspect user config ancestor directory (permission denied); personal settings such as specialists.tier_map may be hidden by sandbox permissions"
				return false, "", warn, nil
			}
			return false, "", "", wrapConfigError(
				lerr,
				"unable to inspect user config parent directory %s: %s",
				prescreens.RedactSecretsInText(cur),
				prescreens.RedactSecretsInText(lerr.Error()),
			)
		}

		sinfo, serr := os.Stat(cur)
		if serr != nil {
			kind := "inaccessible path"
			if linfo.Mode()&os.ModeSymlink != 0 {
				kind = "broken symlink"
			}
			return false, "", "", wrapConfigError(
				serr,
				"user config parent directory %s is a %s: %s",
				prescreens.RedactSecretsInText(cur),
				kind,
				prescreens.RedactSecretsInText(serr.Error()),
			)
		}
		if !sinfo.IsDir() {
			return false, "", "", newConfigError("user config parent directory %s is not a directory", prescreens.RedactSecretsInText(cur))
		}
		return false, "", "", nil
	}
}

func isTempDirPath(p string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" {
		return false
	}
	candidates := []string{filepath.Clean(os.TempDir()), "/tmp", "/private/tmp"}
	pathsToCheck := []string{cleaned}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil && resolved != "" {
		pathsToCheck = append(pathsToCheck, filepath.Clean(resolved))
	}
	for _, cand := range candidates {
		if cand == "" || cand == "." || cand == string(os.PathSeparator) {
			continue
		}
		candClean := filepath.Clean(cand)
		candPaths := []string{candClean}
		if resolved, err := filepath.EvalSymlinks(candClean); err == nil && resolved != "" {
			candPaths = append(candPaths, filepath.Clean(resolved))
		}
		for _, cp := range candPaths {
			for _, tp := range pathsToCheck {
				if tp == cp || strings.HasPrefix(tp, cp+string(os.PathSeparator)) {
					return true
				}
			}
		}
	}
	return false
}

// DetectMaskedUserConfigWarning returns a user_config_masked diagnostic string
// when XDG_CONFIG_HOME points to a temporary directory outside HOME on POSIX
// platforms without a user config file present, or "" when a user config file
// exists, is inaccessible, or no masking is detected.
func DetectMaskedUserConfigWarning(opts ResolveOptions) string {
	warn := detectMaskedUserConfigWarning(opts)
	if warn == "" {
		return ""
	}
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return ""
	}
	exists, _, diagWarn, err := inspectUserConfigPathWithDiagnostic(ucFile)
	if err != nil || exists || diagWarn != "" {
		return ""
	}
	return warn
}

func detectMaskedUserConfigWarning(opts ResolveOptions) string {
	plat, homePath, _, _, err := resolveHomeEnv(opts)
	if err != nil || isWindowsPlatform(plat) || strings.TrimSpace(homePath) == "" {
		return ""
	}
	base, fromEnv, err := resolvePlatformBaseDir(
		opts,
		"APPDATA", []string{"AppData", "Roaming"},
		"XDG_CONFIG_HOME", []string{".config"},
	)
	if err != nil || !fromEnv || strings.TrimSpace(base) == "" {
		return ""
	}
	if !isTempDirPath(base) {
		return ""
	}
	if isContainedInHome(base, homePath) {
		return ""
	}
	return fmt.Sprintf(
		"user_config_masked: XDG_CONFIG_HOME (%s) points to a temporary directory containing no stewardkit/%s while HOME is set; personal settings such as specialists.tier_map may be hidden",
		prescreens.RedactSecretsInText(base),
		UserConfigFilename,
	)
}

func loadUserConfigWithDiagnostics(opts ResolveOptions) (*UserConfig, []string, error) {
	ucFile, err := UserConfigPath(opts)
	if err != nil {
		return nil, nil, err
	}
	exists, resolvedFile, diagWarn, err := inspectUserConfigPathWithDiagnostic(ucFile)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		if diagWarn != "" {
			return nil, []string{diagWarn}, nil
		}
		if maskedWarn := detectMaskedUserConfigWarning(opts); maskedWarn != "" {
			return nil, []string{maskedWarn}, nil
		}
		return nil, nil, nil
	}

	if _, err := fsutil.ResolvePathStrictCycles(resolvedFile); err != nil {
		return nil, nil, wrapConfigError(err, "unable to resolve user config %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}
	resolved, err := filepath.EvalSymlinks(resolvedFile)
	if err != nil {
		return nil, nil, wrapConfigError(err, "unable to resolve user config %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, nil, wrapConfigError(err, "unable to resolve user config %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}
	if !info.Mode().IsRegular() {
		return nil, nil, newConfigError("user config path must be a regular file: %s", prescreens.RedactSecretsInText(ucFile))
	}

	rawText, err := fsutil.ReadRegularUTF8Bounded(resolved, MaxConfigBytes)
	if err != nil {
		return nil, nil, wrapConfigError(err, "unable to read %s: %s", prescreens.RedactSecretsInText(ucFile), prescreens.RedactSecretsInText(err.Error()))
	}

	uc, err := parseUserConfigTOML(rawText, ucFile)
	if err != nil {
		return nil, nil, err
	}
	return uc, nil, nil
}

// LoadUserConfig loads and validates user-level config.toml if present, returning (nil, nil) when absent.
// Symlinks are allowed for dotfiles users, while broken/cyclic symlinks, directories,
// invalid TOML, and unknown/repo-only keys fail closed with ConfigError.
func LoadUserConfig(opts ResolveOptions) (*UserConfig, error) {
	uc, _, err := loadUserConfigWithDiagnostics(opts)
	return uc, err
}

// LoadUserConfigWithWarnings loads and validates user-level config.toml along with
// diagnostic warnings (such as user_config_masked or user_config_inaccessible) even
// when no user config file is loaded. Warnings are deduplicated while preserving order.
func LoadUserConfigWithWarnings(opts ResolveOptions) (*UserConfig, []string, error) {
	uc, diagWarnings, err := loadUserConfigWithDiagnostics(opts)
	if err != nil {
		return nil, nil, err
	}
	var merged []string
	seen := make(map[string]bool)
	add := func(items []string) {
		for _, w := range items {
			if w == "" || seen[w] {
				continue
			}
			seen[w] = true
			merged = append(merged, w)
		}
	}
	if uc != nil {
		add(uc.Warnings)
	}
	add(diagWarnings)
	return uc, merged, nil
}

func parseUserConfigTOML(rawText, ucFile string) (*UserConfig, error) {
	data, err := decodeTOMLMap(rawText, ucFile)
	if err != nil {
		return nil, err
	}
	return parseUserConfigTOMLMap(data, ucFile)
}

type userRawTables struct {
	git         map[string]any
	hygiene     map[string]any
	bar         map[string]any
	docs        map[string]any
	specialists map[string]any
	simplify    map[string]any
	projectless map[string]any
}

func extractUserRawTables(
	wk map[string]any,
	ucFile string,
	isNewerSchema bool,
	warnings *[]string,
	schemaVersion int,
) (userRawTables, error) {
	var tables userRawTables
	specs := []struct {
		key      string
		allowed  map[string]bool
		repoOnly map[string]bool
		dst      *map[string]any
	}{
		{"git", UserAllowedGitKeys, userRepoOnlyGitKeys, &tables.git},
		{"hygiene", UserAllowedHygieneKeys, nil, &tables.hygiene},
		{"bar", UserAllowedBarKeys, userRepoOnlyBarKeys, &tables.bar},
		{"docs", UserAllowedDocsKeys, userRepoOnlyDocsKeys, &tables.docs},
		{"specialists", UserAllowedSpecialistsKeys, userRepoOnlySpecialistsKeys, &tables.specialists},
		{"simplify", UserAllowedSimplifyKeys, userRepoOnlySimplifyKeys, &tables.simplify},
		{"projectless", UserAllowedProjectlessKeys, nil, &tables.projectless},
	}
	for _, spec := range specs {
		tbl, err := expectUserTable(wk, spec.key, spec.allowed, spec.repoOnly, ucFile, isNewerSchema, warnings, schemaVersion)
		if err != nil {
			return userRawTables{}, err
		}
		*spec.dst = tbl
	}
	return tables, nil
}

func parseUserCoreSection(wk map[string]any, schemaVersion int) (map[string]any, error) {
	wkValid := make(map[string]any)
	if _, ok := wk["schema_version"]; ok {
		wkValid["schema_version"] = schemaVersion
	}
	if rawProfile, ok := wk["profile"]; ok {
		pStr, err := parseProfileValue(rawProfile)
		if err != nil {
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
	return wkValid, nil
}

func parseUserGitAndHygiene(gitRaw, hygieneRaw map[string]any) (map[string]any, map[string]any, error) {
	gitChecked := DefaultGitConfig()
	gitValid, err := validateAndCollectUserSection(gitRaw, firstError(
		parseOptionalEnumStringField(gitRaw, "delivery_mode", "git.delivery_mode", ValidDeliveryModes, &gitChecked.DeliveryMode),
		parseOptionalEnumStringField(gitRaw, "push_policy", "git.push_policy", ValidPushPolicies, &gitChecked.PushPolicy),
		parseOptionalField(gitRaw, "blocked_staged_globs", "git.blocked_staged_globs", parseStringSliceStrict, &gitChecked.BlockedStagedGlobs),
	), gitChecked.Validate,
		validatedField{"delivery_mode", &gitChecked.DeliveryMode},
		validatedField{"push_policy", &gitChecked.PushPolicy},
		validatedField{"blocked_staged_globs", &gitChecked.BlockedStagedGlobs},
	)
	if err != nil {
		return nil, nil, err
	}

	hygChecked := DefaultHygieneConfig()
	hygValid, err := validateAndCollectUserSection(hygieneRaw, firstError(
		parseOptionalField(hygieneRaw, "min_free_disk_gb", "hygiene.min_free_disk_gb", parseFloatStrict, &hygChecked.MinFreeDiskGB),
		parseOptionalField(hygieneRaw, "disk_check_path", "hygiene.disk_check_path", parseStringStrict, &hygChecked.DiskCheckPath),
		parseOptionalFieldWithErr(hygieneRaw, "max_followups_before_checkin", "hygiene.max_followups_before_checkin", parseIntStrict, "hygiene.max_followups_before_checkin must be an integer >= 0", &hygChecked.MaxFollowupsBeforeCheckin),
		parseOptionalField(hygieneRaw, "allow_overnight_loops", "hygiene.allow_overnight_loops", parseBoolStrict, &hygChecked.AllowOvernightLoops),
		parseOptionalField(hygieneRaw, "allow_agent_allow_once", "hygiene.allow_agent_allow_once", parseBoolStrict, &hygChecked.AllowAgentAllowOnce),
	), hygChecked.Validate,
		validatedField{"min_free_disk_gb", &hygChecked.MinFreeDiskGB},
		validatedField{"disk_check_path", &hygChecked.DiskCheckPath},
		validatedField{"max_followups_before_checkin", &hygChecked.MaxFollowupsBeforeCheckin},
		validatedField{"allow_overnight_loops", &hygChecked.AllowOvernightLoops},
		validatedField{"allow_agent_allow_once", &hygChecked.AllowAgentAllowOnce},
	)
	if err != nil {
		return nil, nil, err
	}
	return gitValid, hygValid, nil
}

func parseUserBarAndDocs(barRaw, docsRaw map[string]any) (map[string]any, map[string]any, error) {
	barChecked := DefaultBarConfig()
	barValid, err := validateAndCollectUserSection(barRaw, firstError(
		parseOptionalField(barRaw, "security_audit", "bar.security_audit", parseBoolStrict, &barChecked.SecurityAudit),
		parseOptionalStrictEnumField(barRaw, "security_audit_mode", "bar.security_audit_mode", ValidAuditModes, &barChecked.SecurityAuditMode),
		parseOptionalField(barRaw, "security_audit_paths", "bar.security_audit_paths", parseStringSliceStrict, &barChecked.SecurityAuditPaths),
		parseOptionalField(barRaw, "performance_audit", "bar.performance_audit", parseBoolStrict, &barChecked.PerformanceAudit),
		parseOptionalStrictEnumField(barRaw, "performance_audit_mode", "bar.performance_audit_mode", ValidAuditModes, &barChecked.PerformanceAuditMode),
		parseOptionalField(barRaw, "performance_audit_paths", "bar.performance_audit_paths", parseStringSliceStrict, &barChecked.PerformanceAuditPaths),
		parseOptionalStrictEnumField(barRaw, "verifier_audit_mode", "bar.verifier_audit_mode", ValidAuditModes, &barChecked.VerifierAuditMode),
		parseOptionalField(barRaw, "verifier_audit_paths", "bar.verifier_audit_paths", parseStringSliceStrict, &barChecked.VerifierAuditPaths),
		parseOptionalStrictEnumField(barRaw, "release_audit_mode", "bar.release_audit_mode", ValidAuditModes, &barChecked.ReleaseAuditMode),
		parseOptionalField(barRaw, "release_audit_paths", "bar.release_audit_paths", parseStringSliceStrict, &barChecked.ReleaseAuditPaths),
	), barChecked.Validate,
		validatedField{"security_audit", &barChecked.SecurityAudit},
		validatedField{"security_audit_mode", &barChecked.SecurityAuditMode},
		validatedField{"security_audit_paths", &barChecked.SecurityAuditPaths},
		validatedField{"performance_audit", &barChecked.PerformanceAudit},
		validatedField{"performance_audit_mode", &barChecked.PerformanceAuditMode},
		validatedField{"performance_audit_paths", &barChecked.PerformanceAuditPaths},
		validatedField{"verifier_audit_mode", &barChecked.VerifierAuditMode},
		validatedField{"verifier_audit_paths", &barChecked.VerifierAuditPaths},
		validatedField{"release_audit_mode", &barChecked.ReleaseAuditMode},
		validatedField{"release_audit_paths", &barChecked.ReleaseAuditPaths},
	)
	if err != nil {
		return nil, nil, err
	}

	docsChecked := DefaultDocsConfig()
	docsValid, err := validateAndCollectUserSection(docsRaw, firstError(
		parseOptionalStringFieldWithErr(docsRaw, "timezone", "docs.timezone", "docs.timezone must be a non-empty string", &docsChecked.Timezone),
		parseOptionalEnumStringField(docsRaw, "clock_format", "docs.clock_format", ValidClockFormats, &docsChecked.ClockFormat),
	), docsChecked.Validate,
		validatedField{"timezone", &docsChecked.Timezone},
		validatedField{"clock_format", &docsChecked.ClockFormat},
	)
	if err != nil {
		return nil, nil, err
	}
	return barValid, docsValid, nil
}

func parseUserSpecialistsAndSimplify(specialistsRaw, simplifyRaw map[string]any) (map[string]any, map[string]any, error) {
	specChecked := DefaultSpecialistsConfig()
	var tierMapErr error
	if rawTM, ok := specialistsRaw["tier_map"]; ok {
		parsedTM, err := ParseTierMapRaw(rawTM)
		if err != nil {
			tierMapErr = err
		} else {
			specChecked.TierMap = parsedTM
		}
	}
	specValid, err := validateAndCollectUserSection(
		specialistsRaw,
		firstError(
			parseSharedSpecialistsFields(specialistsRaw, &specChecked),
			parseOptionalStrictEnumField(specialistsRaw, "model_routing", "specialists.model_routing", ValidModelRoutingModes, &specChecked.ModelRouting),
			parseOptionalStrictEnumField(specialistsRaw, "coordinator_model_routing", "specialists.coordinator_model_routing", ValidCoordinatorModelRoutingModes, &specChecked.CoordinatorModelRouting),
			tierMapErr,
		),
		specChecked.Validate,
		validatedField{"tailor_missing", &specChecked.TailorMissing},
		validatedField{"min_match_score", &specChecked.MinMatchScore},
		validatedField{"ttl_days", &specChecked.TTLDays},
		validatedField{"installed_stale_days", &specChecked.InstalledStaleDays},
		validatedField{"model_routing", &specChecked.ModelRouting},
		validatedField{"coordinator_model_routing", &specChecked.CoordinatorModelRouting},
		validatedField{"tier_map", &specChecked.TierMap},
		validatedField{"architect_handoff", &specChecked.ArchitectHandoff},
	)
	if err != nil {
		return nil, nil, err
	}
	if tm, ok := specValid["tier_map"].(map[string]HarnessTierMap); ok && len(tm) == 0 {
		delete(specValid, "tier_map")
	}

	simpChecked := DefaultSimplifyConfig("standard")
	simpValid, err := validateAndCollectUserSection(
		simplifyRaw,
		parseSimplifyFields(simplifyRaw, &simpChecked),
		simpChecked.Validate,
		validatedField{"auto_sweep", &simpChecked.AutoSweep},
		validatedField{"dedup_prescreen", &simpChecked.DedupPrescreen},
		validatedField{"min_lines", &simpChecked.MinLines},
		validatedField{"test_min_lines", &simpChecked.TestMinLines},
		validatedField{"min_tokens", &simpChecked.MinTokens},
		validatedField{"ignore_globs", &simpChecked.IgnoreGlobs},
	)
	if err != nil {
		return nil, nil, err
	}
	return specValid, simpValid, nil
}

func parseUserProjectless(projRaw map[string]any) (map[string]any, ProjectlessConfig, error) {
	projChecked := DefaultProjectlessConfig()
	projValid, err := validateAndCollectUserSection(projRaw, firstError(
		parseOptionalEnumStringField(projRaw, "state_mode", "projectless.state_mode", ValidStateModes, &projChecked.StateMode),
		parseOptionalField(projRaw, "exclude_paths", "projectless.exclude_paths", parseStringSliceStrict, &projChecked.ExcludePaths),
	), projChecked.Validate,
		validatedField{"state_mode", &projChecked.StateMode},
		validatedField{"exclude_paths", &projChecked.ExcludePaths},
	)
	if err != nil {
		return nil, ProjectlessConfig{}, err
	}
	return projValid, projChecked, nil
}

func parseUserConfigTOMLMap(data map[string]any, ucFile string) (*UserConfig, error) {
	schemaVersion, isNewerSchema, warnings, err := parseSchemaHeaderAndRootKeys(data, ucFile)
	if err != nil {
		return nil, err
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

	tables, err := extractUserRawTables(wk, ucFile, isNewerSchema, &warnings, schemaVersion)
	if err != nil {
		return nil, err
	}

	// Eagerly validate all present fields so invalid user config fails closed.
	wkValid, err := parseUserCoreSection(wk, schemaVersion)
	if err != nil {
		return nil, err
	}
	gitValid, hygValid, err := parseUserGitAndHygiene(tables.git, tables.hygiene)
	if err != nil {
		return nil, err
	}
	barValid, docsValid, err := parseUserBarAndDocs(tables.bar, tables.docs)
	if err != nil {
		return nil, err
	}
	specValid, simpValid, err := parseUserSpecialistsAndSimplify(tables.specialists, tables.simplify)
	if err != nil {
		return nil, err
	}
	projValid, projChecked, err := parseUserProjectless(tables.projectless)
	if err != nil {
		return nil, err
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
	specialistsOv map[string]any,
	applied []string,
	err error,
) {
	rawLocal, err := ExpandUser(localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, wrapConfigError(err, "unable to resolve local config path %s: %v", localFile, err)
	}
	rawParent := fsutil.RawParentDir(rawLocal)
	parentResolved, err := fsutil.ResolveDirStrictCycles(rawParent)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, wrapConfigError(err, "unable to resolve local config directory %s: %v", rawLocal, err)
	}
	parentInfo, statErr := os.Stat(parentResolved)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			if _, lerr := os.Lstat(rawParent); lerr == nil {
				return nil, nil, nil, nil, nil, nil, wrapConfigError(statErr, "unable to resolve local config directory %s: %v", rawParent, statErr)
			}
			return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
		}
		return nil, nil, nil, nil, nil, nil, wrapConfigError(statErr, "unable to resolve local config directory %s: %v", rawParent, statErr)
	}
	if !parentInfo.IsDir() {
		return nil, nil, nil, nil, nil, nil, newConfigError("local config directory is not a directory: %s", rawParent)
	}

	rawText, err := fsutil.ReadRegularUTF8InRoot(parentResolved, filepath.Base(rawLocal), MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return nil, nil, nil, nil, nil, nil, newConfigError("local config path must be a regular file: %s", localFile)
		}
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
			return nil, nil, nil, nil, nil, nil, wrapConfigError(err, "%v", err)
		}
		return nil, nil, nil, nil, nil, nil, wrapConfigError(err, "unable to read %s: %v", localFile, err)
	}

	data, err := decodeTOMLMap(rawText, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	unknownRoot := sortedUnknownKeys(data, rootKeys)
	if len(unknownRoot) > 0 {
		return nil, nil, nil, nil, nil, nil, newConfigError(
			"unknown top-level key(s) in %s: %s (all settings live under [stewardkit])",
			localFile, strings.Join(unknownRoot, ", "),
		)
	}
	rawWK, hasWK := data["stewardkit"]
	if !hasWK {
		return map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, []string{}, nil
	}
	wk, ok := rawWK.(map[string]any)
	if !ok {
		return nil, nil, nil, nil, nil, nil, newConfigError("[stewardkit] in %s must be a table", localFile)
	}

	lockedTables := sortedMatchingKeys(wk, localLockedTables)
	if len(lockedTables) > 0 {
		labels := make([]string, len(lockedTables))
		for i, t := range lockedTables {
			labels[i] = fmt.Sprintf("[stewardkit.%s]", t)
		}
		return nil, nil, nil, nil, nil, nil, newConfigError(
			"%s in %s is locked to shared %s and cannot be overridden locally",
			strings.Join(labels, ", "), localFile, ConfigFilename,
		)
	}

	lockedWK := sortedMatchingKeys(wk, localLockedStewardkitKeys)
	if len(lockedWK) > 0 {
		return nil, nil, nil, nil, nil, nil, newConfigError(
			"[stewardkit] key(s) %s in %s are locked to shared %s and cannot be overridden locally",
			strings.Join(lockedWK, ", "), localFile, ConfigFilename,
		)
	}

	unknownWK := sortedUnknownKeys(wk, stewardkitKeys)
	if len(unknownWK) > 0 {
		return nil, nil, nil, nil, nil, nil, newConfigError(
			"unknown [stewardkit] key(s) in %s: %s",
			localFile, strings.Join(unknownWK, ", "),
		)
	}

	gitOv, err = extractLocalTableOverrides(wk, "git", localLockedGitKeys, gitKeys, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	docsOv, err = extractLocalTableOverrides(wk, "docs", localLockedDocsKeys, docsKeys, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	hygieneOv, err = extractLocalTableOverrides(wk, "hygiene", localLockedHygieneKeys, localHygieneAllKeys, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	specialistsOv, err = extractLocalTableOverrides(wk, "specialists", localLockedSpecialistsKeys, localSpecialistsAllKeys, localFile)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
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
	for _, key := range []string{"min_free_disk_gb", "disk_check_path", "allow_overnight_loops", "allow_agent_allow_once"} {
		if _, ok := hygieneOv[key]; ok {
			applied = append(applied, "hygiene."+key)
		}
	}
	for _, key := range []string{"model_routing", "coordinator_model_routing", "tier_map"} {
		if _, ok := specialistsOv[key]; ok {
			applied = append(applied, "specialists."+key)
		}
	}

	return wkOv, gitOv, docsOv, hygieneOv, specialistsOv, applied, nil
}

func applyLocalOverrides(baseCfg *Config, localFile string) (*Config, error) {
	wkOv, gitOv, docsOv, hygOv, specOv, applied, err := loadLocalOverrideTables(localFile)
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
	merged.Bar.SecurityAuditPaths = slices.Clone(baseCfg.Bar.SecurityAuditPaths)
	merged.Bar.PerformanceAuditPaths = slices.Clone(baseCfg.Bar.PerformanceAuditPaths)
	merged.Bar.VerifierAuditPaths = slices.Clone(baseCfg.Bar.VerifierAuditPaths)
	merged.Bar.ReleaseAuditPaths = slices.Clone(baseCfg.Bar.ReleaseAuditPaths)
	merged.Bar.ProtectedFiles = slices.Clone(baseCfg.Bar.ProtectedFiles)
	merged.Bar.ExemptReviewFiles = slices.Clone(baseCfg.Bar.ExemptReviewFiles)
	merged.Bar.BlockedNewGlobs = slices.Clone(baseCfg.Bar.BlockedNewGlobs)
	merged.Bar.RatchetNoGrowthGlobs = slices.Clone(baseCfg.Bar.RatchetNoGrowthGlobs)
	merged.Tests.Roots = slices.Clone(baseCfg.Tests.Roots)
	merged.Tests.IgnoreGlobs = slices.Clone(baseCfg.Tests.IgnoreGlobs)
	merged.Tests.Command = slices.Clone(baseCfg.Tests.Command)
	merged.Specialists = baseCfg.Specialists.Clone()
	merged.Simplify.IgnoreGlobs = slices.Clone(baseCfg.Simplify.IgnoreGlobs)
	merged.Projectless.ExcludePaths = slices.Clone(baseCfg.Projectless.ExcludePaths)

	if err := parseOptionalEnumStringField(wkOv, "orchestration_mode", "orchestration_mode", ValidOrchestrationModes, &merged.OrchestrationMode); err != nil {
		return nil, err
	}
	if err := parseOptionalField(wkOv, "recommended_specialist_catalog", "recommended_specialist_catalog", parseStringStrict, &merged.RecommendedSpecialistCatalog); err != nil {
		return nil, err
	}
	if err := parseOptionalEnumStringField(gitOv, "push_policy", "git.push_policy", ValidPushPolicies, &merged.Git.PushPolicy); err != nil {
		return nil, err
	}
	if err := parseOptionalStringFieldWithErr(docsOv, "timezone", "docs.timezone", "docs.timezone must be a non-empty string", &merged.Docs.Timezone); err != nil {
		return nil, err
	}
	if err := parseOptionalEnumStringField(docsOv, "clock_format", "docs.clock_format", ValidClockFormats, &merged.Docs.ClockFormat); err != nil {
		return nil, err
	}
	if err := parseOptionalField(hygOv, "min_free_disk_gb", "hygiene.min_free_disk_gb", parseFloatStrict, &merged.Hygiene.MinFreeDiskGB); err != nil {
		return nil, err
	}
	if err := parseOptionalField(hygOv, "disk_check_path", "hygiene.disk_check_path", parseStringStrict, &merged.Hygiene.DiskCheckPath); err != nil {
		return nil, err
	}
	if err := parseOptionalField(hygOv, "allow_overnight_loops", "hygiene.allow_overnight_loops", parseBoolStrict, &merged.Hygiene.AllowOvernightLoops); err != nil {
		return nil, err
	}
	if err := parseOptionalField(hygOv, "allow_agent_allow_once", "hygiene.allow_agent_allow_once", parseBoolStrict, &merged.Hygiene.AllowAgentAllowOnce); err != nil {
		return nil, err
	}
	if err := parseOptionalStrictEnumField(specOv, "model_routing", "specialists.model_routing", ValidModelRoutingModes, &merged.Specialists.ModelRouting); err != nil {
		return nil, err
	}
	if err := parseOptionalStrictEnumField(specOv, "coordinator_model_routing", "specialists.coordinator_model_routing", ValidCoordinatorModelRoutingModes, &merged.Specialists.CoordinatorModelRouting); err != nil {
		return nil, err
	}
	if rawTM, ok := specOv["tier_map"]; ok {
		localTM, err := ParseTierMapRaw(rawTM)
		if err != nil {
			return nil, err
		}
		if len(localTM) > 0 {
			merged.Specialists.TierMap = MergeTierMaps(merged.Specialists.TierMap, localTM)
		} else {
			filtered := make([]string, 0, len(applied))
			for _, k := range applied {
				if k != "specialists.tier_map" {
					filtered = append(filtered, k)
				}
			}
			applied = filtered
		}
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
	var userDiagWarnings []string
	var err error
	if !opts.DisableUser {
		userData, userDiagWarnings, err = loadUserConfigWithDiagnostics(opts.resolveOpts())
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
	warnings := slices.Clone(userDiagWarnings)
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
		warnings = append(warnings, userData.Warnings...)
		ucPathStr = userData.Path
		schemaVersion = userData.SchemaVersion
	}

	mode := ModeGlobal
	if IsPathExcluded(repoDir, uProj.ExcludePaths, opts.HomeDir) {
		mode = ModeExcluded
	}
	isGitRepo, inferredBranch := false, "main"
	if !opts.SkipGitContext && mode != ModeExcluded {
		isGitRepo, inferredBranch = DetectGitContext(ctx, repoDir)
	}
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
	hygCfg.AllowAgentAllowOnce = pdef.HygieneAllowAgentAllowOnce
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
	if v, ok := uHyg["allow_agent_allow_once"].(bool); ok {
		hygCfg.AllowAgentAllowOnce = v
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
	barCfg.VerifierAuditMode = pdef.BarVerifierAuditMode
	barCfg.ReleaseAuditMode = pdef.BarReleaseAuditMode
	if v, ok := uBar["security_audit"].(bool); ok {
		barCfg.SecurityAudit = v
	}
	if v, ok := uBar["security_audit_mode"].(string); ok {
		barCfg.SecurityAuditMode = v
	}
	if v, ok := uBar["security_audit_paths"].([]string); ok {
		barCfg.SecurityAuditPaths = slices.Clone(v)
	}
	if v, ok := uBar["performance_audit"].(bool); ok {
		barCfg.PerformanceAudit = v
	}
	if v, ok := uBar["performance_audit_mode"].(string); ok {
		barCfg.PerformanceAuditMode = v
	}
	if v, ok := uBar["performance_audit_paths"].([]string); ok {
		barCfg.PerformanceAuditPaths = slices.Clone(v)
	}
	if v, ok := uBar["verifier_audit_mode"].(string); ok {
		barCfg.VerifierAuditMode = v
	}
	if v, ok := uBar["verifier_audit_paths"].([]string); ok {
		barCfg.VerifierAuditPaths = slices.Clone(v)
	}
	if v, ok := uBar["release_audit_mode"].(string); ok {
		barCfg.ReleaseAuditMode = v
	}
	if v, ok := uBar["release_audit_paths"].([]string); ok {
		barCfg.ReleaseAuditPaths = slices.Clone(v)
	}

	// Global Mode ALWAYS forces storage = "cache" and repo_dir = DefaultSpecialistsRepoDir.
	specCfg := DefaultSpecialistsConfigForProfile(profile)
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
	if v, ok := uSpec["model_routing"].(string); ok {
		specCfg.ModelRouting = v
	}
	if v, ok := uSpec["coordinator_model_routing"].(string); ok {
		specCfg.CoordinatorModelRouting = v
	}
	if v, ok := uSpec["architect_handoff"].(string); ok {
		specCfg.ArchitectHandoff = v
	}
	if v, ok := uSpec["tier_map"].(map[string]HarnessTierMap); ok && len(v) > 0 {
		specCfg.TierMap = CloneTierMap(v)
	}

	simpCfg := DefaultSimplifyConfig(profile)
	if v, ok := uSimp["auto_sweep"].(bool); ok {
		simpCfg.AutoSweep = v
	}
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
	for _, key := range []string{"min_free_disk_gb", "disk_check_path", "max_followups_before_checkin", "allow_overnight_loops", "allow_agent_allow_once"} {
		if _, ok := uHyg[key]; ok {
			userOverrides = append(userOverrides, "hygiene."+key)
		}
	}
	for _, key := range []string{
		"security_audit",
		"security_audit_mode",
		"security_audit_paths",
		"performance_audit",
		"performance_audit_mode",
		"performance_audit_paths",
		"verifier_audit_mode",
		"verifier_audit_paths",
		"release_audit_mode",
		"release_audit_paths",
	} {
		if _, ok := uBar[key]; ok {
			userOverrides = append(userOverrides, "bar."+key)
		}
	}
	for _, key := range []string{"timezone", "clock_format"} {
		if _, ok := uDocs[key]; ok {
			userOverrides = append(userOverrides, "docs."+key)
		}
	}
	for _, key := range []string{
		"tailor_missing",
		"min_match_score",
		"ttl_days",
		"installed_stale_days",
		"model_routing",
		"coordinator_model_routing",
		"tier_map",
		"architect_handoff",
	} {
		if _, ok := uSpec[key]; ok {
			userOverrides = append(userOverrides, "specialists."+key)
		}
	}
	for _, key := range []string{"auto_sweep", "dedup_prescreen", "min_lines", "test_min_lines", "min_tokens", "ignore_globs"} {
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
		"schema_version":                        srcIf(uWK, "schema_version", "user", "default"),
		"profile":                               srcIf(uWK, "profile", "user", "default"),
		"orchestration_mode":                    srcIf(uWK, "orchestration_mode", "user", "profile"),
		"require_specialist_skills":             srcIf(uWK, "require_specialist_skills", "user", "profile"),
		"harnesses":                             "default",
		"antigravity_file":                      "default",
		"junie_legacy_guidelines":               "default",
		"copilot_apply_to":                      "default",
		"skills_mode":                           "default",
		"recommended_specialist_catalog":        srcIf(uWK, "recommended_specialist_catalog", "user", "default"),
		"git.default_branch":                    "default",
		"git.delivery_mode":                     srcIf(uGit, "delivery_mode", "user", "profile"),
		"git.merge_strategy":                    "default",
		"git.push_policy":                       srcIf(uGit, "push_policy", "user", "default"),
		"git.blocked_staged_globs":              srcIf(uGit, "blocked_staged_globs", "user", "default"),
		"hygiene.min_free_disk_gb":              srcIf(uHyg, "min_free_disk_gb", "user", "default"),
		"hygiene.disk_check_path":               srcIf(uHyg, "disk_check_path", "user", "default"),
		"hygiene.max_followups_before_checkin":  srcIf(uHyg, "max_followups_before_checkin", "user", "profile"),
		"hygiene.allow_overnight_loops":         srcIf(uHyg, "allow_overnight_loops", "user", "profile"),
		"hygiene.allow_agent_allow_once":        srcIf(uHyg, "allow_agent_allow_once", "user", "profile"),
		"bar.real_cases_only":                   "profile",
		"bar.no_test_figures_in_docs":           "profile",
		"bar.require_tests_doc_parity":          "profile",
		"bar.security_audit":                    srcIf(uBar, "security_audit", "user", "default"),
		"bar.security_audit_mode":               srcIf(uBar, "security_audit_mode", "user", "default"),
		"bar.security_audit_paths":              srcIf(uBar, "security_audit_paths", "user", "default"),
		"bar.performance_audit":                 srcIf(uBar, "performance_audit", "user", "default"),
		"bar.performance_audit_mode":            srcIf(uBar, "performance_audit_mode", "user", "default"),
		"bar.performance_audit_paths":           srcIf(uBar, "performance_audit_paths", "user", "default"),
		"bar.verifier_audit_mode":               srcIf(uBar, "verifier_audit_mode", "user", "profile"),
		"bar.verifier_audit_paths":              srcIf(uBar, "verifier_audit_paths", "user", "default"),
		"bar.release_audit_mode":                srcIf(uBar, "release_audit_mode", "user", "profile"),
		"bar.release_audit_paths":               srcIf(uBar, "release_audit_paths", "user", "default"),
		"bar.protected_files":                   "default",
		"bar.exempt_review_files":               "default",
		"bar.blocked_new_globs":                 "default",
		"bar.ratchet_no_growth_globs":           "default",
		"docs.intent":                           "default",
		"docs.how_it_works":                     "default",
		"docs.tests":                            "default",
		"docs.findings":                         "default",
		"docs.nits_dir":                         "default",
		"docs.timezone":                         srcIf(uDocs, "timezone", "user", "default"),
		"docs.clock_format":                     srcIf(uDocs, "clock_format", "user", "default"),
		"tests.roots":                           "default",
		"tests.check_doc_readers":               "default",
		"tests.ignore_globs":                    "default",
		"tests.command":                         "default",
		"specialists.tailor_missing":            srcIf(uSpec, "tailor_missing", "user", "default"),
		"specialists.storage":                   "default",
		"specialists.repo_dir":                  "default",
		"specialists.min_match_score":           srcIf(uSpec, "min_match_score", "user", "default"),
		"specialists.ttl_days":                  srcIf(uSpec, "ttl_days", "user", "default"),
		"specialists.installed_stale_days":      srcIf(uSpec, "installed_stale_days", "user", "default"),
		"specialists.model_routing":             srcIf(uSpec, "model_routing", "user", "default"),
		"specialists.coordinator_model_routing": srcIf(uSpec, "coordinator_model_routing", "user", "default"),
		"specialists.tier_map":                  srcIf(uSpec, "tier_map", "user", "default"),
		"specialists.architect_handoff":         srcIf(uSpec, "architect_handoff", "user", "profile"),
		"simplify.auto_sweep":                   srcIf(uSimp, "auto_sweep", "user", "profile"),
		"simplify.dedup_prescreen":              srcIf(uSimp, "dedup_prescreen", "user", "profile"),
		"simplify.min_lines":                    srcIf(uSimp, "min_lines", "user", "default"),
		"simplify.test_min_lines":               srcIf(uSimp, "test_min_lines", "user", "default"),
		"simplify.min_tokens":                   srcIf(uSimp, "min_tokens", "user", "default"),
		"simplify.ignore_globs":                 srcIf(uSimp, "ignore_globs", "user", "default"),
		"projectless.state_mode":                srcIf(uProjRaw, "state_mode", "user", "default"),
		"projectless.exclude_paths":             srcIf(uProjRaw, "exclude_paths", "user", "default"),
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
		rawParent := fsutil.RawParentDir(rawCfg)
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
	// Layer 2 (Project Mode): optional user-level fallbacks for ONLY the 12 personal/machine keys.
	var userData *UserConfig
	var userDiagWarnings []string
	if !opts.DisableUser {
		userData, userDiagWarnings, err = loadUserConfigWithDiagnostics(opts.resolveOpts())
		if err != nil {
			return nil, err
		}
	}

	sharedCfg, sources, err := parseProjectConfigTOML(rawText, cfgFile, userData)
	if err != nil {
		return nil, err
	}
	if len(userDiagWarnings) > 0 {
		sharedCfg.ConfigWarnings = append(sharedCfg.ConfigWarnings, userDiagWarnings...)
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

type projectRawTables struct {
	wk          map[string]any
	git         map[string]any
	hygiene     map[string]any
	bar         map[string]any
	docs        map[string]any
	tests       map[string]any
	specialists map[string]any
	simplify    map[string]any
}

type projectLayeredValues struct {
	orchMode                string
	srcOrch                 string
	catalog                 string
	srcCat                  string
	pushPolicy              string
	srcPush                 string
	timezone                string
	srcTZ                   string
	clockFormat             string
	srcClock                string
	diskGB                  float64
	srcDiskGB               string
	diskPath                string
	srcDiskPath             string
	overnight               bool
	srcOvernight            string
	allowAgentAllowOnce     bool
	srcAllowAgentAllowOnce  string
	modelRouting            string
	srcModelRouting         string
	coordinatorModelRouting string
	srcCoordinatorRouting   string
	tierMap                 map[string]HarnessTierMap
	srcTierMap              string
	overrides               []string
}

type projectCoreFields struct {
	requireSpecialistSkills bool
	harnesses               []string
	antigravityFile         string
	junieLegacyGuidelines   bool
	copilotApplyTo          string
	skillsMode              string
}

func extractProjectRawTables(
	data map[string]any,
	cfgFile string,
	schemaVersion int,
	isNewerSchema bool,
	warnings *[]string,
) (projectRawTables, string, error) {
	rawWK, hasWK := data["stewardkit"]
	if !hasWK {
		return projectRawTables{}, "", newConfigError("missing required [stewardkit] table in %s", cfgFile)
	}
	wk, ok := rawWK.(map[string]any)
	if !ok {
		return projectRawTables{}, "", newConfigError("[stewardkit] in %s must be a table", cfgFile)
	}
	unknownWK := sortedUnknownKeys(wk, stewardkitKeys)
	if len(unknownWK) > 0 {
		if isNewerSchema {
			*warnings = append(*warnings, fmt.Sprintf(
				"%s: ignoring unknown [stewardkit] key(s) for schema_version %d: %s",
				cfgFile, schemaVersion, strings.Join(unknownWK, ", "),
			))
		} else {
			return projectRawTables{}, "", newConfigError(
				"unknown [stewardkit] key(s) in %s: %s",
				cfgFile, strings.Join(unknownWK, ", "),
			)
		}
	}

	profile := "standard"
	if rawProfile, hasProf := wk["profile"]; hasProf {
		var err error
		profile, err = parseProfileValue(rawProfile)
		if err != nil {
			return projectRawTables{}, "", err
		}
	}

	// Fail closed unconditionally if personal/local-only tier_map or allow_agent_allow_once is placed in shared .stewardkit.toml.
	if rawSpec, hasSpec := wk["specialists"]; hasSpec {
		if specTbl, ok := rawSpec.(map[string]any); ok {
			if _, hasTierMap := specTbl["tier_map"]; hasTierMap {
				return projectRawTables{}, "", newConfigError(
					"specialists.tier_map in %s is personal/local-only and cannot be set in shared %s (configure it in ~/.config/stewardkit/config.toml or gitignored %s)",
					cfgFile, ConfigFilename, LocalConfigFilename,
				)
			}
		}
	}
	if rawHyg, hasHyg := wk["hygiene"]; hasHyg {
		if hygTbl, ok := rawHyg.(map[string]any); ok {
			if _, hasAllowOnce := hygTbl["allow_agent_allow_once"]; hasAllowOnce {
				return projectRawTables{}, "", newConfigError(
					"hygiene.allow_agent_allow_once in %s is personal/local-only and cannot be set in shared %s (configure it in ~/.config/stewardkit/config.toml or gitignored %s)",
					cfgFile, ConfigFilename, LocalConfigFilename,
				)
			}
		}
	}

	tables := projectRawTables{wk: wk}
	specs := []struct {
		key     string
		allowed map[string]bool
		dst     *map[string]any
	}{
		{"git", gitKeys, &tables.git},
		{"hygiene", hygieneKeys, &tables.hygiene},
		{"bar", barKeys, &tables.bar},
		{"docs", docsKeys, &tables.docs},
		{"tests", testsKeys, &tables.tests},
		{"specialists", specialistsKeys, &tables.specialists},
		{"simplify", simplifyKeys, &tables.simplify},
	}
	for _, spec := range specs {
		tbl, err := expectTable(wk, spec.key, spec.allowed, cfgFile, isNewerSchema, warnings, schemaVersion)
		if err != nil {
			return projectRawTables{}, "", err
		}
		*spec.dst = tbl
	}
	return tables, profile, nil
}

func resolveProjectLayeredFields(
	tables projectRawTables,
	pdef ProfilePreset,
	userData *UserConfig,
) (projectLayeredValues, error) {
	uWK, uGit, uHyg, uDocs, uSpec := map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	if userData != nil {
		uWK, uGit, uHyg, uDocs, uSpec = userData.WK, userData.Git, userData.Hygiene, userData.Docs, userData.Specialists
	}

	vals := projectLayeredValues{overrides: []string{}}
	var err error
	resolveLayeredInto(&err, tables.wk, uWK, "orchestration_mode", "orchestration_mode", parseEnumStringStrict("orchestration_mode", ValidOrchestrationModes), pdef.OrchestrationMode, "profile", &vals.overrides, &vals.orchMode, &vals.srcOrch)
	resolveLayeredInto(&err, tables.wk, uWK, "recommended_specialist_catalog", "recommended_specialist_catalog", bindFieldParser("recommended_specialist_catalog", parseStringStrict), DefaultSpecialistCatalog, "default", &vals.overrides, &vals.catalog, &vals.srcCat)
	resolveLayeredInto(&err, tables.git, uGit, "push_policy", "git.push_policy", parseEnumStringStrict("git.push_policy", ValidPushPolicies), DefaultGitPushPolicy, "default", &vals.overrides, &vals.pushPolicy, &vals.srcPush)
	resolveLayeredInto(&err, tables.docs, uDocs, "timezone", "docs.timezone", parseStringStrictWithErr("docs.timezone", "docs.timezone must be a non-empty string"), "local", "default", &vals.overrides, &vals.timezone, &vals.srcTZ)
	resolveLayeredInto(&err, tables.docs, uDocs, "clock_format", "docs.clock_format", parseEnumStringStrict("docs.clock_format", ValidClockFormats), "12h", "default", &vals.overrides, &vals.clockFormat, &vals.srcClock)
	resolveLayeredInto(&err, tables.hygiene, uHyg, "min_free_disk_gb", "hygiene.min_free_disk_gb", bindFieldParser("hygiene.min_free_disk_gb", parseFloatStrict), 5.0, "default", &vals.overrides, &vals.diskGB, &vals.srcDiskGB)
	resolveLayeredInto(&err, tables.hygiene, uHyg, "disk_check_path", "hygiene.disk_check_path", bindFieldParser("hygiene.disk_check_path", parseStringStrict), "", "default", &vals.overrides, &vals.diskPath, &vals.srcDiskPath)
	resolveLayeredInto(&err, tables.hygiene, uHyg, "allow_overnight_loops", "hygiene.allow_overnight_loops", bindFieldParser("hygiene.allow_overnight_loops", parseBoolStrict), pdef.HygieneAllowOvernightLoops, "profile", &vals.overrides, &vals.overnight, &vals.srcOvernight)
	resolveLayeredInto(&err, tables.specialists, uSpec, "model_routing", "specialists.model_routing", parseStrictEnumString("specialists.model_routing", ValidModelRoutingModes), DefaultSpecialistsModelRouting, "default", &vals.overrides, &vals.modelRouting, &vals.srcModelRouting)
	resolveLayeredInto(&err, tables.specialists, uSpec, "coordinator_model_routing", "specialists.coordinator_model_routing", parseStrictEnumString("specialists.coordinator_model_routing", ValidCoordinatorModelRoutingModes), DefaultSpecialistsCoordinatorModelRouting, "default", &vals.overrides, &vals.coordinatorModelRouting, &vals.srcCoordinatorRouting)
	if err != nil {
		return projectLayeredValues{}, err
	}
	vals.allowAgentAllowOnce = pdef.HygieneAllowAgentAllowOnce
	vals.srcAllowAgentAllowOnce = "profile"
	if uVal, ok := uHyg["allow_agent_allow_once"].(bool); ok {
		vals.allowAgentAllowOnce = uVal
		vals.srcAllowAgentAllowOnce = "user"
		vals.overrides = append(vals.overrides, "hygiene.allow_agent_allow_once")
	}
	vals.srcTierMap = "default"
	if uTM, ok := uSpec["tier_map"].(map[string]HarnessTierMap); ok && len(uTM) > 0 {
		vals.tierMap = CloneTierMap(uTM)
		vals.srcTierMap = "user"
		vals.overrides = append(vals.overrides, "specialists.tier_map")
	}
	return vals, nil
}

func parseProjectGitAndHygiene(
	gitRaw, hygieneRaw map[string]any,
	pdef ProfilePreset,
	layered projectLayeredValues,
) (GitConfig, HygieneConfig, error) {
	gitCfg := DefaultGitConfig()
	gitCfg.DeliveryMode = pdef.GitDeliveryMode
	gitCfg.PushPolicy = layered.pushPolicy
	hygCfg := HygieneConfig{
		MinFreeDiskGB:             layered.diskGB,
		DiskCheckPath:             layered.diskPath,
		MaxFollowupsBeforeCheckin: pdef.HygieneMaxFollowupsCheckin,
		AllowOvernightLoops:       layered.overnight,
		AllowAgentAllowOnce:       layered.allowAgentAllowOnce,
	}
	if err := firstError(
		parseOptionalStringFieldWithErr(gitRaw, "default_branch", "git.default_branch", "git.default_branch must be a non-empty string", &gitCfg.DefaultBranch),
		parseOptionalEnumStringField(gitRaw, "delivery_mode", "git.delivery_mode", ValidDeliveryModes, &gitCfg.DeliveryMode),
		parseOptionalEnumStringField(gitRaw, "merge_strategy", "git.merge_strategy", ValidMergeStrategies, &gitCfg.MergeStrategy),
		parseOptionalField(gitRaw, "blocked_staged_globs", "git.blocked_staged_globs", parseStringSliceStrict, &gitCfg.BlockedStagedGlobs),
		parseOptionalFieldWithErr(hygieneRaw, "max_followups_before_checkin", "hygiene.max_followups_before_checkin", parseIntStrict, "hygiene.max_followups_before_checkin must be an integer >= 0", &hygCfg.MaxFollowupsBeforeCheckin),
	); err != nil {
		return GitConfig{}, HygieneConfig{}, err
	}
	return gitCfg, hygCfg, nil
}

func parseProjectDocsAndBar(
	docsRaw, barRaw map[string]any,
	pdef ProfilePreset,
	layered projectLayeredValues,
) (DocsConfig, BarConfig, error) {
	docsCfg := DefaultDocsConfig()
	docsCfg.Timezone = layered.timezone
	docsCfg.ClockFormat = layered.clockFormat
	if err := firstError(
		parseOptionalStringFieldWithErr(docsRaw, "intent", "docs.intent", "docs.intent must be a non-empty relative path string", &docsCfg.Intent),
		parseOptionalStringFieldWithErr(docsRaw, "how_it_works", "docs.how_it_works", "docs.how_it_works must be a non-empty relative path string", &docsCfg.HowItWorks),
		parseOptionalStringFieldWithErr(docsRaw, "tests", "docs.tests", "docs.tests must be a non-empty relative path string", &docsCfg.Tests),
		parseOptionalStringFieldWithErr(docsRaw, "findings", "docs.findings", "docs.findings must be a relative path string or empty string to disable", &docsCfg.Findings),
		parseOptionalStringFieldWithErr(docsRaw, "nits_dir", "docs.nits_dir", "docs.nits_dir must be a relative path string or empty string to disable", &docsCfg.NitsDir),
	); err != nil {
		return DocsConfig{}, BarConfig{}, err
	}
	// Validate docsCfg early so normalized docs.intent / findings / nits_dir feed bar defaults.
	if err := docsCfg.Validate(); err != nil {
		return DocsConfig{}, BarConfig{}, err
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
		SecurityAuditMode:     DefaultAuditMode,
		SecurityAuditPaths:    []string{},
		PerformanceAudit:      true,
		PerformanceAuditMode:  DefaultAuditMode,
		PerformanceAuditPaths: []string{},
		VerifierAuditMode:     pdef.BarVerifierAuditMode,
		VerifierAuditPaths:    []string{},
		ReleaseAuditMode:      pdef.BarReleaseAuditMode,
		ReleaseAuditPaths:     []string{},
		ProtectedFiles:        []string{docsCfg.Intent},
		ExemptReviewFiles:     defaultExempt,
		BlockedNewGlobs:       []string{},
		RatchetNoGrowthGlobs:  []string{},
	}
	if err := firstError(
		parseOptionalField(barRaw, "real_cases_only", "bar.real_cases_only", parseBoolStrict, &barCfg.RealCasesOnly),
		parseOptionalField(barRaw, "no_test_figures_in_docs", "bar.no_test_figures_in_docs", parseBoolStrict, &barCfg.NoTestFiguresInDocs),
		parseOptionalField(barRaw, "require_tests_doc_parity", "bar.require_tests_doc_parity", parseBoolStrict, &barCfg.RequireTestsDocParity),
		parseOptionalField(barRaw, "security_audit", "bar.security_audit", parseBoolStrict, &barCfg.SecurityAudit),
		parseOptionalStrictEnumField(barRaw, "security_audit_mode", "bar.security_audit_mode", ValidAuditModes, &barCfg.SecurityAuditMode),
		parseOptionalField(barRaw, "security_audit_paths", "bar.security_audit_paths", parseStringSliceStrict, &barCfg.SecurityAuditPaths),
		parseOptionalField(barRaw, "performance_audit", "bar.performance_audit", parseBoolStrict, &barCfg.PerformanceAudit),
		parseOptionalStrictEnumField(barRaw, "performance_audit_mode", "bar.performance_audit_mode", ValidAuditModes, &barCfg.PerformanceAuditMode),
		parseOptionalField(barRaw, "performance_audit_paths", "bar.performance_audit_paths", parseStringSliceStrict, &barCfg.PerformanceAuditPaths),
		parseOptionalStrictEnumField(barRaw, "verifier_audit_mode", "bar.verifier_audit_mode", ValidAuditModes, &barCfg.VerifierAuditMode),
		parseOptionalField(barRaw, "verifier_audit_paths", "bar.verifier_audit_paths", parseStringSliceStrict, &barCfg.VerifierAuditPaths),
		parseOptionalStrictEnumField(barRaw, "release_audit_mode", "bar.release_audit_mode", ValidAuditModes, &barCfg.ReleaseAuditMode),
		parseOptionalField(barRaw, "release_audit_paths", "bar.release_audit_paths", parseStringSliceStrict, &barCfg.ReleaseAuditPaths),
		parseOptionalField(barRaw, "protected_files", "bar.protected_files", parseStringSliceStrict, &barCfg.ProtectedFiles),
		parseOptionalField(barRaw, "exempt_review_files", "bar.exempt_review_files", parseStringSliceStrict, &barCfg.ExemptReviewFiles),
		parseOptionalField(barRaw, "blocked_new_globs", "bar.blocked_new_globs", parseStringSliceStrict, &barCfg.BlockedNewGlobs),
		parseOptionalField(barRaw, "ratchet_no_growth_globs", "bar.ratchet_no_growth_globs", parseStringSliceStrict, &barCfg.RatchetNoGrowthGlobs),
	); err != nil {
		return DocsConfig{}, BarConfig{}, err
	}
	return docsCfg, barCfg, nil
}

func parseProjectTestsAndSpecialists(
	testsRaw, specialistsRaw, simplifyRaw map[string]any,
	profile string,
	layered projectLayeredValues,
) (TestsConfig, SpecialistsConfig, SimplifyConfig, error) {
	testsCfg := DefaultTestsConfig()
	// Project Mode owns core [stewardkit.specialists] and [stewardkit.simplify] policy;
	// only model_routing, coordinator_model_routing, and tier_map flow from user/local layers.
	specCfg := DefaultSpecialistsConfigForProfile(profile)
	specCfg.ModelRouting = layered.modelRouting
	specCfg.CoordinatorModelRouting = layered.coordinatorModelRouting
	specCfg.TierMap = CloneTierMap(layered.tierMap)
	simpCfg := DefaultSimplifyConfig(profile)
	if err := firstError(
		parseOptionalField(testsRaw, "roots", "tests.roots", parseStringSliceStrict, &testsCfg.Roots),
		parseOptionalField(testsRaw, "check_doc_readers", "tests.check_doc_readers", parseBoolStrict, &testsCfg.CheckDocReaders),
		parseOptionalField(testsRaw, "ignore_globs", "tests.ignore_globs", parseStringSliceStrict, &testsCfg.IgnoreGlobs),
		parseOptionalFieldWithErr(testsRaw, "command", "tests.command", parseStringSliceStrict, "tests.command must be a list of non-empty strings", &testsCfg.Command),
		parseSharedSpecialistsFields(specialistsRaw, &specCfg),
		parseOptionalEnumStringField(specialistsRaw, "storage", "specialists.storage", ValidSpecialistsStorages, &specCfg.Storage),
		parseOptionalStringFieldWithErr(specialistsRaw, "repo_dir", "specialists.repo_dir", "specialists.repo_dir must be a non-empty relative path string", &specCfg.RepoDir),
		parseSimplifyFields(simplifyRaw, &simpCfg),
	); err != nil {
		return TestsConfig{}, SpecialistsConfig{}, SimplifyConfig{}, err
	}
	return testsCfg, specCfg, simpCfg, nil
}

func parseProjectCoreSection(wk map[string]any, pdef ProfilePreset) (projectCoreFields, error) {
	core := projectCoreFields{
		requireSpecialistSkills: pdef.RequireSpecialistSkills,
		harnesses:               slices.Clone(ValidHarnesses),
		antigravityFile:         "AGENTS.md",
		junieLegacyGuidelines:   false,
		copilotApplyTo:          "**",
		skillsMode:              "global",
	}
	if err := parseOptionalField(wk, "require_specialist_skills", "require_specialist_skills", parseBoolStrict, &core.requireSpecialistSkills); err != nil {
		return projectCoreFields{}, err
	}
	if rawH, ok := wk["harnesses"]; ok {
		harnesses, err := parseHarnessesRaw(rawH)
		if err != nil {
			return projectCoreFields{}, err
		}
		core.harnesses = harnesses
	}
	if err := firstError(
		parseOptionalEnumStringField(wk, "antigravity_file", "antigravity_file", ValidAntigravityFiles, &core.antigravityFile),
		parseOptionalField(wk, "junie_legacy_guidelines", "junie_legacy_guidelines", parseBoolStrict, &core.junieLegacyGuidelines),
		parseOptionalStringFieldWithErr(wk, "copilot_apply_to", "copilot_apply_to", "copilot_apply_to must be a non-empty string", &core.copilotApplyTo),
	); err != nil {
		return projectCoreFields{}, err
	}
	if rawSM, ok := wk["skills_mode"]; ok {
		s, err := parseStringStrict(rawSM, "skills_mode")
		if err != nil {
			return projectCoreFields{}, newConfigError(
				"skills_mode must be 'global' (user specialist skills are never copied into repos; got %v)", rawSM,
			)
		}
		core.skillsMode = s
	}
	return core, nil
}

func buildProjectConfigSources(
	tables projectRawTables,
	layered projectLayeredValues,
	uProjRaw map[string]any,
) map[string]string {
	return map[string]string{
		"schema_version":                        srcIf(tables.wk, "schema_version", "shared", "default"),
		"profile":                               srcIf(tables.wk, "profile", "shared", "default"),
		"orchestration_mode":                    layered.srcOrch,
		"require_specialist_skills":             srcIf(tables.wk, "require_specialist_skills", "shared", "profile"),
		"harnesses":                             srcIf(tables.wk, "harnesses", "shared", "default"),
		"antigravity_file":                      srcIf(tables.wk, "antigravity_file", "shared", "default"),
		"junie_legacy_guidelines":               srcIf(tables.wk, "junie_legacy_guidelines", "shared", "default"),
		"copilot_apply_to":                      srcIf(tables.wk, "copilot_apply_to", "shared", "default"),
		"skills_mode":                           srcIf(tables.wk, "skills_mode", "shared", "default"),
		"recommended_specialist_catalog":        layered.srcCat,
		"git.default_branch":                    srcIf(tables.git, "default_branch", "shared", "default"),
		"git.delivery_mode":                     srcIf(tables.git, "delivery_mode", "shared", "profile"),
		"git.merge_strategy":                    srcIf(tables.git, "merge_strategy", "shared", "default"),
		"git.push_policy":                       layered.srcPush,
		"git.blocked_staged_globs":              srcIf(tables.git, "blocked_staged_globs", "shared", "default"),
		"hygiene.min_free_disk_gb":              layered.srcDiskGB,
		"hygiene.disk_check_path":               layered.srcDiskPath,
		"hygiene.max_followups_before_checkin":  srcIf(tables.hygiene, "max_followups_before_checkin", "shared", "profile"),
		"hygiene.allow_overnight_loops":         layered.srcOvernight,
		"hygiene.allow_agent_allow_once":        layered.srcAllowAgentAllowOnce,
		"bar.real_cases_only":                   srcIf(tables.bar, "real_cases_only", "shared", "profile"),
		"bar.no_test_figures_in_docs":           srcIf(tables.bar, "no_test_figures_in_docs", "shared", "profile"),
		"bar.require_tests_doc_parity":          srcIf(tables.bar, "require_tests_doc_parity", "shared", "profile"),
		"bar.security_audit":                    srcIf(tables.bar, "security_audit", "shared", "default"),
		"bar.security_audit_mode":               srcIf(tables.bar, "security_audit_mode", "shared", "default"),
		"bar.security_audit_paths":              srcIf(tables.bar, "security_audit_paths", "shared", "default"),
		"bar.performance_audit":                 srcIf(tables.bar, "performance_audit", "shared", "default"),
		"bar.performance_audit_mode":            srcIf(tables.bar, "performance_audit_mode", "shared", "default"),
		"bar.performance_audit_paths":           srcIf(tables.bar, "performance_audit_paths", "shared", "default"),
		"bar.verifier_audit_mode":               srcIf(tables.bar, "verifier_audit_mode", "shared", "profile"),
		"bar.verifier_audit_paths":              srcIf(tables.bar, "verifier_audit_paths", "shared", "default"),
		"bar.release_audit_mode":                srcIf(tables.bar, "release_audit_mode", "shared", "profile"),
		"bar.release_audit_paths":               srcIf(tables.bar, "release_audit_paths", "shared", "default"),
		"bar.protected_files":                   srcIf(tables.bar, "protected_files", "shared", "default"),
		"bar.exempt_review_files":               srcIf(tables.bar, "exempt_review_files", "shared", "default"),
		"bar.blocked_new_globs":                 srcIf(tables.bar, "blocked_new_globs", "shared", "default"),
		"bar.ratchet_no_growth_globs":           srcIf(tables.bar, "ratchet_no_growth_globs", "shared", "default"),
		"docs.intent":                           srcIf(tables.docs, "intent", "shared", "default"),
		"docs.how_it_works":                     srcIf(tables.docs, "how_it_works", "shared", "default"),
		"docs.tests":                            srcIf(tables.docs, "tests", "shared", "default"),
		"docs.findings":                         srcIf(tables.docs, "findings", "shared", "default"),
		"docs.nits_dir":                         srcIf(tables.docs, "nits_dir", "shared", "default"),
		"docs.timezone":                         layered.srcTZ,
		"docs.clock_format":                     layered.srcClock,
		"tests.roots":                           srcIf(tables.tests, "roots", "shared", "default"),
		"tests.check_doc_readers":               srcIf(tables.tests, "check_doc_readers", "shared", "default"),
		"tests.ignore_globs":                    srcIf(tables.tests, "ignore_globs", "shared", "default"),
		"tests.command":                         srcIf(tables.tests, "command", "shared", "default"),
		"specialists.tailor_missing":            srcIf(tables.specialists, "tailor_missing", "shared", "default"),
		"specialists.storage":                   srcIf(tables.specialists, "storage", "shared", "default"),
		"specialists.repo_dir":                  srcIf(tables.specialists, "repo_dir", "shared", "default"),
		"specialists.min_match_score":           srcIf(tables.specialists, "min_match_score", "shared", "default"),
		"specialists.ttl_days":                  srcIf(tables.specialists, "ttl_days", "shared", "default"),
		"specialists.installed_stale_days":      srcIf(tables.specialists, "installed_stale_days", "shared", "default"),
		"specialists.model_routing":             layered.srcModelRouting,
		"specialists.coordinator_model_routing": layered.srcCoordinatorRouting,
		"specialists.tier_map":                  layered.srcTierMap,
		"specialists.architect_handoff":         srcIf(tables.specialists, "architect_handoff", "shared", "profile"),
		"simplify.auto_sweep":                   srcIf(tables.simplify, "auto_sweep", "shared", "profile"),
		"simplify.dedup_prescreen":              srcIf(tables.simplify, "dedup_prescreen", "shared", "profile"),
		"simplify.min_lines":                    srcIf(tables.simplify, "min_lines", "shared", "default"),
		"simplify.test_min_lines":               srcIf(tables.simplify, "test_min_lines", "shared", "default"),
		"simplify.min_tokens":                   srcIf(tables.simplify, "min_tokens", "shared", "default"),
		"simplify.ignore_globs":                 srcIf(tables.simplify, "ignore_globs", "shared", "default"),
		"projectless.state_mode":                srcIf(uProjRaw, "state_mode", "user", "default"),
		"projectless.exclude_paths":             srcIf(uProjRaw, "exclude_paths", "user", "default"),
	}
}

func parseProjectConfigTOMLMap(data map[string]any, cfgFile string, userData *UserConfig) (*Config, map[string]string, error) {
	schemaVersion, isNewerSchema, configWarnings, err := parseSchemaHeaderAndRootKeys(data, cfgFile)
	if err != nil {
		return nil, nil, err
	}

	tables, profile, err := extractProjectRawTables(data, cfgFile, schemaVersion, isNewerSchema, &configWarnings)
	if err != nil {
		return nil, nil, err
	}
	pdef := ProfileDefaults[profile]

	uProjRaw := map[string]any{}
	userProj := DefaultProjectlessConfig()
	ucPathStr := ""
	if userData != nil {
		uProjRaw = userData.ProjectlessRaw
		userProj = userData.Projectless
		ucPathStr = userData.Path
		if len(userData.Warnings) > 0 {
			configWarnings = append(configWarnings, userData.Warnings...)
		}
	}

	layered, err := resolveProjectLayeredFields(tables, pdef, userData)
	if err != nil {
		return nil, nil, err
	}
	gitCfg, hygCfg, err := parseProjectGitAndHygiene(tables.git, tables.hygiene, pdef, layered)
	if err != nil {
		return nil, nil, err
	}
	docsCfg, barCfg, err := parseProjectDocsAndBar(tables.docs, tables.bar, pdef, layered)
	if err != nil {
		return nil, nil, err
	}
	testsCfg, specCfg, simpCfg, err := parseProjectTestsAndSpecialists(tables.tests, tables.specialists, tables.simplify, profile, layered)
	if err != nil {
		return nil, nil, err
	}
	core, err := parseProjectCoreSection(tables.wk, pdef)
	if err != nil {
		return nil, nil, err
	}

	sharedCfg := &Config{
		SchemaVersion:                schemaVersion,
		Profile:                      profile,
		OrchestrationMode:            layered.orchMode,
		RequireSpecialistSkills:      core.requireSpecialistSkills,
		Harnesses:                    core.harnesses,
		AntigravityFile:              core.antigravityFile,
		JunieLegacyGuidelines:        core.junieLegacyGuidelines,
		CopilotApplyTo:               core.copilotApplyTo,
		SkillsMode:                   core.skillsMode,
		RecommendedSpecialistCatalog: layered.catalog,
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
		UserOverrides:                layered.overrides,
	}
	if err := sharedCfg.Validate(); err != nil {
		return nil, nil, err
	}

	sources := buildProjectConfigSources(tables, layered, uProjRaw)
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
