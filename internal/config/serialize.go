package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// tomlStr encodes s as a TOML basic string with safe escaping (preserving valid UTF-8
// and avoiding HTML-entity escaping of '<', '>', '&').
func tomlStr(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func tomlBool(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// FormatFloat formats a float64 identically to Python's _toml_float / str(float):
// integer-valued floats render with ".0" (e.g. "5.0"), others with shortest precision.
func FormatFloat(v float64) string {
	if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Trunc(v) == v {
		return fmt.Sprintf("%.1f", v)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func tomlStrList(values []string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = tomlStr(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func normalizeLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// DumpConfig serializes a validated Config to canonical commented TOML under [stewardkit].
//
// When full is false, profile-governed keys matching ProfileDefaults[cfg.Profile] are omitted
// so editing profile switches them automatically. Pass full=true to emit every key explicitly.
func DumpConfig(cfg *Config, full bool) (string, error) {
	if cfg == nil {
		return "", newConfigError("config must not be nil")
	}
	copyCfg := *cfg
	if err := copyCfg.Validate(); err != nil {
		return "", err
	}
	cfg = &copyCfg
	pdef := ProfileDefaults[cfg.Profile]

	lines := []string{
		"# Managed by stewardkit. Edit settings here and run `stewardkit sync`.",
		"",
		"[stewardkit]",
		fmt.Sprintf("schema_version = %d", cfg.SchemaVersion),
		fmt.Sprintf("profile = %s", tomlStr(cfg.Profile)),
	}
	if full || cfg.OrchestrationMode != pdef.OrchestrationMode {
		lines = append(lines, fmt.Sprintf("orchestration_mode = %s", tomlStr(cfg.OrchestrationMode)))
	}
	if full || cfg.RequireSpecialistSkills != pdef.RequireSpecialistSkills {
		lines = append(lines, fmt.Sprintf("require_specialist_skills = %s", tomlBool(cfg.RequireSpecialistSkills)))
	}

	harnessSet := toSet(cfg.Harnesses...)
	var harnessesTOML string
	if setsEqual(harnessSet, ValidHarnesses) {
		harnessesTOML = tomlStr(HarnessesAll)
	} else {
		harnessesTOML = tomlStrList(cfg.Harnesses)
	}
	lines = append(lines,
		fmt.Sprintf("harnesses = %s", harnessesTOML),
		fmt.Sprintf("antigravity_file = %s", tomlStr(cfg.AntigravityFile)),
		fmt.Sprintf("junie_legacy_guidelines = %s", tomlBool(cfg.JunieLegacyGuidelines)),
		fmt.Sprintf("copilot_apply_to = %s", tomlStr(cfg.CopilotApplyTo)),
		fmt.Sprintf("skills_mode = %s", tomlStr(cfg.SkillsMode)),
		fmt.Sprintf("recommended_specialist_catalog = %s", tomlStr(cfg.RecommendedSpecialistCatalog)),
		"",
		"[stewardkit.git]",
		fmt.Sprintf("default_branch = %s", tomlStr(cfg.Git.DefaultBranch)),
	)
	if full || cfg.Git.DeliveryMode != pdef.GitDeliveryMode {
		lines = append(lines, fmt.Sprintf("delivery_mode = %s", tomlStr(cfg.Git.DeliveryMode)))
	}
	lines = append(lines,
		fmt.Sprintf("merge_strategy = %s", tomlStr(cfg.Git.MergeStrategy)),
	)
	if full || cfg.Git.PushPolicy != DefaultGitPushPolicy {
		lines = append(lines, fmt.Sprintf("push_policy = %s", tomlStr(cfg.Git.PushPolicy)))
	}
	lines = append(lines,
		fmt.Sprintf("blocked_staged_globs = %s", tomlStrList(cfg.Git.BlockedStagedGlobs)),
		"",
		"[stewardkit.hygiene]",
		fmt.Sprintf("min_free_disk_gb = %s", FormatFloat(cfg.Hygiene.MinFreeDiskGB)),
		fmt.Sprintf("disk_check_path = %s", tomlStr(cfg.Hygiene.DiskCheckPath)),
	)
	if full || cfg.Hygiene.MaxFollowupsBeforeCheckin != pdef.HygieneMaxFollowupsCheckin {
		lines = append(lines, fmt.Sprintf("max_followups_before_checkin = %d", cfg.Hygiene.MaxFollowupsBeforeCheckin))
	}
	if full || cfg.Hygiene.AllowOvernightLoops != pdef.HygieneAllowOvernightLoops {
		lines = append(lines, fmt.Sprintf("allow_overnight_loops = %s", tomlBool(cfg.Hygiene.AllowOvernightLoops)))
	}

	lines = append(lines, "", "[stewardkit.bar]")
	if full || cfg.Bar.RealCasesOnly != pdef.BarRealCasesOnly {
		lines = append(lines, fmt.Sprintf("real_cases_only = %s", tomlBool(cfg.Bar.RealCasesOnly)))
	}
	if full || cfg.Bar.NoTestFiguresInDocs != pdef.BarNoTestFiguresInDocs {
		lines = append(lines, fmt.Sprintf("no_test_figures_in_docs = %s", tomlBool(cfg.Bar.NoTestFiguresInDocs)))
	}
	if full || cfg.Bar.RequireTestsDocParity != pdef.BarRequireTestsDocParity {
		lines = append(lines, fmt.Sprintf("require_tests_doc_parity = %s", tomlBool(cfg.Bar.RequireTestsDocParity)))
	}
	if full || !cfg.Bar.SecurityAudit {
		lines = append(lines, fmt.Sprintf("security_audit = %s", tomlBool(cfg.Bar.SecurityAudit)))
	}
	lines = append(lines,
		fmt.Sprintf("security_audit_mode = %s", tomlStr(cfg.Bar.SecurityAuditMode)),
		fmt.Sprintf("security_audit_paths = %s", tomlStrList(cfg.Bar.SecurityAuditPaths)),
	)
	if full || !cfg.Bar.PerformanceAudit {
		lines = append(lines, fmt.Sprintf("performance_audit = %s", tomlBool(cfg.Bar.PerformanceAudit)))
	}
	lines = append(lines,
		fmt.Sprintf("performance_audit_mode = %s", tomlStr(cfg.Bar.PerformanceAuditMode)),
		fmt.Sprintf("performance_audit_paths = %s", tomlStrList(cfg.Bar.PerformanceAuditPaths)),
		fmt.Sprintf("verifier_audit_mode = %s", tomlStr(cfg.Bar.VerifierAuditMode)),
		fmt.Sprintf("verifier_audit_paths = %s", tomlStrList(cfg.Bar.VerifierAuditPaths)),
		fmt.Sprintf("release_audit_mode = %s", tomlStr(cfg.Bar.ReleaseAuditMode)),
		fmt.Sprintf("release_audit_paths = %s", tomlStrList(cfg.Bar.ReleaseAuditPaths)),
	)
	lines = append(lines,
		fmt.Sprintf("protected_files = %s", tomlStrList(cfg.Bar.ProtectedFiles)),
		fmt.Sprintf("exempt_review_files = %s", tomlStrList(cfg.Bar.ExemptReviewFiles)),
	)
	if full || len(cfg.Bar.BlockedNewGlobs) > 0 {
		lines = append(lines, fmt.Sprintf("blocked_new_globs = %s", tomlStrList(cfg.Bar.BlockedNewGlobs)))
	}
	if full || len(cfg.Bar.RatchetNoGrowthGlobs) > 0 {
		lines = append(lines, fmt.Sprintf("ratchet_no_growth_globs = %s", tomlStrList(cfg.Bar.RatchetNoGrowthGlobs)))
	}
	lines = append(lines,
		"",
		"[stewardkit.docs]",
		fmt.Sprintf("intent = %s", tomlStr(cfg.Docs.Intent)),
		fmt.Sprintf("how_it_works = %s", tomlStr(cfg.Docs.HowItWorks)),
		fmt.Sprintf("tests = %s", tomlStr(cfg.Docs.Tests)),
		fmt.Sprintf("findings = %s", tomlStr(cfg.Docs.Findings)),
		fmt.Sprintf("nits_dir = %s", tomlStr(cfg.Docs.NitsDir)),
		fmt.Sprintf("timezone = %s", tomlStr(cfg.Docs.Timezone)),
		fmt.Sprintf("clock_format = %s", tomlStr(cfg.Docs.ClockFormat)),
		"",
		"[stewardkit.tests]",
		fmt.Sprintf("roots = %s", tomlStrList(cfg.Tests.Roots)),
		fmt.Sprintf("check_doc_readers = %s", tomlBool(cfg.Tests.CheckDocReaders)),
		fmt.Sprintf("ignore_globs = %s", tomlStrList(cfg.Tests.IgnoreGlobs)),
	)
	if len(cfg.Tests.Command) > 0 {
		lines = append(lines, fmt.Sprintf("command = %s", tomlStrList(cfg.Tests.Command)))
	}
	lines = append(lines,
		"",
		"[stewardkit.specialists]",
		fmt.Sprintf("tailor_missing = %s", tomlStr(cfg.Specialists.TailorMissing)),
		fmt.Sprintf("storage = %s", tomlStr(cfg.Specialists.Storage)),
		fmt.Sprintf("repo_dir = %s", tomlStr(cfg.Specialists.RepoDir)),
		fmt.Sprintf("min_match_score = %s", FormatFloat(cfg.Specialists.MinMatchScore)),
		fmt.Sprintf("ttl_days = %d", cfg.Specialists.TTLDays),
		fmt.Sprintf("installed_stale_days = %d", cfg.Specialists.InstalledStaleDays),
		fmt.Sprintf("architect_handoff = %s", tomlStr(cfg.Specialists.ArchitectHandoff)),
	)
	// Emit model_routing / coordinator_model_routing only when full or explicitly
	// non-default (mirroring git.push_policy so shared defaults never shadow user
	// preferences). Personal/local tier_map is NEVER emitted in shared .stewardkit.toml.
	if full || cfg.Specialists.ModelRouting != DefaultSpecialistsModelRouting {
		lines = append(lines, fmt.Sprintf("model_routing = %s", tomlStr(cfg.Specialists.ModelRouting)))
	}
	if full || cfg.Specialists.CoordinatorModelRouting != DefaultSpecialistsCoordinatorModelRouting {
		lines = append(lines, fmt.Sprintf("coordinator_model_routing = %s", tomlStr(cfg.Specialists.CoordinatorModelRouting)))
	}
	lines = append(lines,
		"",
		"[stewardkit.simplify]",
		fmt.Sprintf("auto_sweep = %s", tomlBool(cfg.Simplify.AutoSweep)),
		fmt.Sprintf("dedup_prescreen = %s", tomlBool(cfg.Simplify.DedupPrescreen)),
		fmt.Sprintf("min_lines = %d", cfg.Simplify.MinLines),
		fmt.Sprintf("test_min_lines = %d", cfg.Simplify.TestMinLines),
		fmt.Sprintf("min_tokens = %d", cfg.Simplify.MinTokens),
		fmt.Sprintf("ignore_globs = %s", tomlStrList(cfg.Simplify.IgnoreGlobs)),
		"",
	)
	return strings.Join(lines, "\n"), nil
}

// WriteConfig atomically writes .stewardkit.toml inside repoRoot (rejecting in-root symlinks/junctions)
// and returns the written path.
func WriteConfig(repoRoot string, cfg *Config, full bool) (string, error) {
	content, err := DumpConfig(cfg, full)
	if err != nil {
		return "", err
	}
	rawRoot, err := ExpandUser(repoRoot)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	resolvedRoot, err := fsutil.ResolveDirStrictCycles(rawRoot)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	if err := os.MkdirAll(resolvedRoot, 0o755); err != nil {
		return "", wrapConfigError(err, "unable to create repository root %s: %v", repoRoot, err)
	}
	info, err := os.Stat(resolvedRoot)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	if !info.IsDir() {
		return "", newConfigError("repository root is not a directory: %s", repoRoot)
	}
	target := filepath.Join(resolvedRoot, ConfigFilename)
	if err := fsutil.WriteFileAtomicInRoot(resolvedRoot, ConfigFilename, []byte(normalizeLF(content)), 0); err != nil {
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return "", wrapConfigError(err, "config path must be a regular file, not a directory: %s", target)
		}
		return "", wrapConfigError(err, "unable to write config %s: %v", target, err)
	}
	return target, nil
}

// UserConfigInitOptions defines inputs for DumpUserConfig and WriteUserConfig.
type UserConfigInitOptions struct {
	Profile                            string
	OrchestrationMode                  *string
	RequireSpecialistSkills            *bool
	RecommendedSpecialistCatalog       *string
	DeliveryMode                       *string
	PushPolicy                         *string
	BlockedStagedGlobs                 []string
	HasBlockedStagedGlobs              bool
	MinFreeDiskGB                      float64
	HasMinFreeDiskGB                   bool
	DiskCheckPath                      string
	MaxFollowupsBeforeCheckin          *int
	AllowOvernightLoops                *bool
	AllowAgentAllowOnce                *bool
	SecurityAudit                      *bool
	SecurityAuditMode                  *string
	SecurityAuditPaths                 []string
	HasSecurityAuditPaths              bool
	PerformanceAudit                   *bool
	PerformanceAuditMode               *string
	PerformanceAuditPaths              []string
	HasPerformanceAuditPaths           bool
	VerifierAuditMode                  *string
	VerifierAuditPaths                 []string
	HasVerifierAuditPaths              bool
	ReleaseAuditMode                   *string
	ReleaseAuditPaths                  []string
	HasReleaseAuditPaths               bool
	HasBarAuditDefaults                bool
	Timezone                           string
	ClockFormat                        string
	SpecialistsTailorMissing           *string
	SpecialistsMinMatchScore           *float64
	SpecialistsTTLDays                 *int
	SpecialistsInstalledStaleDays      *int
	SpecialistsModelRouting            *string
	SpecialistsCoordinatorModelRouting *string
	SpecialistsArchitectHandoff        *string
	SpecialistsTierMap                 map[string]HarnessTierMap
	HasSpecialistsDefaults             bool
	SimplifyAutoSweep                  *bool
	SimplifyDedupPrescreen             *bool
	SimplifyMinLines                   *int
	SimplifyTestMinLines               *int
	SimplifyMinTokens                  *int
	SimplifyIgnoreGlobs                []string
	HasSimplifyIgnoreGlobs             bool
	HasSimplifyDefaults                bool
	StateMode                          string
	ExcludePaths                       []string
	SchemaVersion                      int
	Force                              bool
}

// DefaultUserConfigInitOptions returns UserConfigInitOptions with StewardKit's standard defaults.
func DefaultUserConfigInitOptions() UserConfigInitOptions {
	defaultCatalog := DefaultSpecialistCatalog
	defaultPushPolicy := DefaultGitPushPolicy
	defaultTailorMissing := DefaultSpecialistsTailorMissing
	defaultMinMatchScore := DefaultSpecialistsMinMatchScore
	defaultTTLDays := DefaultSpecialistsTTLDays
	defaultInstalledStaleDays := DefaultSpecialistsInstalledStaleDays
	defaultSimplifyMinLines := DefaultSimplifyMinLines
	defaultSimplifyTestMinLines := DefaultSimplifyTestMinLines
	defaultSimplifyMinTokens := DefaultSimplifyMinTokens
	defaultAuditMode := DefaultAuditMode
	defaultModelRouting := DefaultSpecialistsModelRouting
	defaultCoordinatorRouting := DefaultSpecialistsCoordinatorModelRouting
	return UserConfigInitOptions{
		Profile:                            "standard",
		RecommendedSpecialistCatalog:       &defaultCatalog,
		PushPolicy:                         &defaultPushPolicy,
		MinFreeDiskGB:                      5.0,
		HasMinFreeDiskGB:                   true,
		DiskCheckPath:                      "",
		SecurityAuditMode:                  &defaultAuditMode,
		SecurityAuditPaths:                 []string{},
		HasSecurityAuditPaths:              true,
		PerformanceAuditMode:               &defaultAuditMode,
		PerformanceAuditPaths:              []string{},
		HasPerformanceAuditPaths:           true,
		VerifierAuditPaths:                 []string{},
		HasVerifierAuditPaths:              true,
		ReleaseAuditPaths:                  []string{},
		HasReleaseAuditPaths:               true,
		HasBarAuditDefaults:                true,
		Timezone:                           "local",
		ClockFormat:                        "12h",
		SpecialistsTailorMissing:           &defaultTailorMissing,
		SpecialistsMinMatchScore:           &defaultMinMatchScore,
		SpecialistsTTLDays:                 &defaultTTLDays,
		SpecialistsInstalledStaleDays:      &defaultInstalledStaleDays,
		SpecialistsModelRouting:            &defaultModelRouting,
		SpecialistsCoordinatorModelRouting: &defaultCoordinatorRouting,
		HasSpecialistsDefaults:             true,
		SimplifyMinLines:                   &defaultSimplifyMinLines,
		SimplifyTestMinLines:               &defaultSimplifyTestMinLines,
		SimplifyMinTokens:                  &defaultSimplifyMinTokens,
		SimplifyIgnoreGlobs:                []string{},
		HasSimplifyIgnoreGlobs:             true,
		HasSimplifyDefaults:                true,
		StateMode:                          "chat",
		ExcludePaths:                       []string{},
		SchemaVersion:                      CurrentSchemaVersion,
	}
}

// DumpUserConfig validates and serializes user-level defaults to canonical commented TOML.
func DumpUserConfig(opts UserConfigInitOptions) (string, error) {
	sv := opts.SchemaVersion
	if sv < 1 {
		return "", newConfigError("schema_version must be an integer >= 1 (got %d)", sv)
	}
	profile, err := validateProfileValue(opts.Profile)
	if err != nil {
		return "", err
	}

	if opts.OrchestrationMode != nil {
		if !slices.Contains(ValidOrchestrationModes, *opts.OrchestrationMode) {
			return "", newConfigError(
				"orchestration_mode must be one of %s (got %q)",
				strings.Join(ValidOrchestrationModes, ", "),
				prescreens.RedactSecretsInText(*opts.OrchestrationMode),
			)
		}
	}

	var catalog string
	if opts.RecommendedSpecialistCatalog != nil {
		catalog = strings.TrimSpace(*opts.RecommendedSpecialistCatalog)
	}

	gitChecked := DefaultGitConfig()
	if opts.DeliveryMode != nil {
		gitChecked.DeliveryMode = *opts.DeliveryMode
	}
	if opts.PushPolicy != nil {
		gitChecked.PushPolicy = *opts.PushPolicy
	}
	if opts.HasBlockedStagedGlobs {
		gitChecked.BlockedStagedGlobs = slices.Clone(opts.BlockedStagedGlobs)
	}
	if err := gitChecked.Validate(); err != nil {
		return "", err
	}

	hygChecked := DefaultHygieneConfig()
	if opts.HasMinFreeDiskGB {
		hygChecked.MinFreeDiskGB = opts.MinFreeDiskGB
	}
	hygChecked.DiskCheckPath = opts.DiskCheckPath
	if opts.MaxFollowupsBeforeCheckin != nil {
		hygChecked.MaxFollowupsBeforeCheckin = *opts.MaxFollowupsBeforeCheckin
	}
	if opts.AllowOvernightLoops != nil {
		hygChecked.AllowOvernightLoops = *opts.AllowOvernightLoops
	}
	if opts.AllowAgentAllowOnce != nil {
		hygChecked.AllowAgentAllowOnce = *opts.AllowAgentAllowOnce
	}
	if err := hygChecked.Validate(); err != nil {
		return "", err
	}

	pdef := ProfileDefaults[profile]
	barChecked := DefaultBarConfig()
	barChecked.VerifierAuditMode = pdef.BarVerifierAuditMode
	barChecked.ReleaseAuditMode = pdef.BarReleaseAuditMode
	if opts.SecurityAudit != nil {
		barChecked.SecurityAudit = *opts.SecurityAudit
	}
	if opts.SecurityAuditMode != nil {
		if !slices.Contains(ValidAuditModes, *opts.SecurityAuditMode) {
			return "", newConfigError(
				"bar.security_audit_mode must be one of %s (got %q)",
				strings.Join(ValidAuditModes, ", "),
				prescreens.RedactSecretsInText(*opts.SecurityAuditMode),
			)
		}
		barChecked.SecurityAuditMode = *opts.SecurityAuditMode
	}
	if opts.HasSecurityAuditPaths {
		barChecked.SecurityAuditPaths = nonNilStrings(opts.SecurityAuditPaths)
	}
	if opts.PerformanceAudit != nil {
		barChecked.PerformanceAudit = *opts.PerformanceAudit
	}
	if opts.PerformanceAuditMode != nil {
		if !slices.Contains(ValidAuditModes, *opts.PerformanceAuditMode) {
			return "", newConfigError(
				"bar.performance_audit_mode must be one of %s (got %q)",
				strings.Join(ValidAuditModes, ", "),
				prescreens.RedactSecretsInText(*opts.PerformanceAuditMode),
			)
		}
		barChecked.PerformanceAuditMode = *opts.PerformanceAuditMode
	}
	if opts.HasPerformanceAuditPaths {
		barChecked.PerformanceAuditPaths = nonNilStrings(opts.PerformanceAuditPaths)
	}
	if opts.VerifierAuditMode != nil {
		if !slices.Contains(ValidAuditModes, *opts.VerifierAuditMode) {
			return "", newConfigError(
				"bar.verifier_audit_mode must be one of %s (got %q)",
				strings.Join(ValidAuditModes, ", "),
				prescreens.RedactSecretsInText(*opts.VerifierAuditMode),
			)
		}
		barChecked.VerifierAuditMode = *opts.VerifierAuditMode
	}
	if opts.HasVerifierAuditPaths {
		barChecked.VerifierAuditPaths = nonNilStrings(opts.VerifierAuditPaths)
	}
	if opts.ReleaseAuditMode != nil {
		if !slices.Contains(ValidAuditModes, *opts.ReleaseAuditMode) {
			return "", newConfigError(
				"bar.release_audit_mode must be one of %s (got %q)",
				strings.Join(ValidAuditModes, ", "),
				prescreens.RedactSecretsInText(*opts.ReleaseAuditMode),
			)
		}
		barChecked.ReleaseAuditMode = *opts.ReleaseAuditMode
	}
	if opts.HasReleaseAuditPaths {
		barChecked.ReleaseAuditPaths = nonNilStrings(opts.ReleaseAuditPaths)
	}
	if err := barChecked.Validate(); err != nil {
		return "", err
	}

	docsChecked := DefaultDocsConfig()
	docsChecked.Timezone = opts.Timezone
	docsChecked.ClockFormat = opts.ClockFormat
	if err := docsChecked.Validate(); err != nil {
		return "", err
	}

	specChecked := DefaultSpecialistsConfigForProfile(profile)
	if opts.SpecialistsTailorMissing != nil {
		specChecked.TailorMissing = *opts.SpecialistsTailorMissing
	}
	if opts.SpecialistsMinMatchScore != nil {
		specChecked.MinMatchScore = *opts.SpecialistsMinMatchScore
	}
	if opts.SpecialistsTTLDays != nil {
		specChecked.TTLDays = *opts.SpecialistsTTLDays
	}
	if opts.SpecialistsInstalledStaleDays != nil {
		specChecked.InstalledStaleDays = *opts.SpecialistsInstalledStaleDays
	}
	if opts.SpecialistsModelRouting != nil {
		if !slices.Contains(ValidModelRoutingModes, *opts.SpecialistsModelRouting) {
			return "", newConfigError(
				"specialists.model_routing must be one of %s (got %q)",
				strings.Join(ValidModelRoutingModes, ", "),
				prescreens.RedactSecretsInText(*opts.SpecialistsModelRouting),
			)
		}
		specChecked.ModelRouting = *opts.SpecialistsModelRouting
	}
	if opts.SpecialistsCoordinatorModelRouting != nil {
		if !slices.Contains(ValidCoordinatorModelRoutingModes, *opts.SpecialistsCoordinatorModelRouting) {
			return "", newConfigError(
				"specialists.coordinator_model_routing must be one of %s (got %q)",
				strings.Join(ValidCoordinatorModelRoutingModes, ", "),
				prescreens.RedactSecretsInText(*opts.SpecialistsCoordinatorModelRouting),
			)
		}
		specChecked.CoordinatorModelRouting = *opts.SpecialistsCoordinatorModelRouting
	}
	if opts.SpecialistsArchitectHandoff != nil {
		if !slices.Contains(ValidArchitectHandoffModes, *opts.SpecialistsArchitectHandoff) {
			return "", newConfigError(
				"specialists.architect_handoff must be one of %s (got %q)",
				strings.Join(ValidArchitectHandoffModes, ", "),
				prescreens.RedactSecretsInText(*opts.SpecialistsArchitectHandoff),
			)
		}
		specChecked.ArchitectHandoff = *opts.SpecialistsArchitectHandoff
	}
	if opts.SpecialistsTierMap != nil {
		specChecked.TierMap = CloneTierMap(opts.SpecialistsTierMap)
	}
	if err := specChecked.Validate(); err != nil {
		return "", err
	}

	simpChecked := DefaultSimplifyConfig(profile)
	if opts.SimplifyAutoSweep != nil {
		simpChecked.AutoSweep = *opts.SimplifyAutoSweep
	}
	if opts.SimplifyDedupPrescreen != nil {
		simpChecked.DedupPrescreen = *opts.SimplifyDedupPrescreen
	}
	if opts.SimplifyMinLines != nil {
		simpChecked.MinLines = *opts.SimplifyMinLines
	}
	if opts.SimplifyTestMinLines != nil {
		simpChecked.TestMinLines = *opts.SimplifyTestMinLines
	}
	if opts.SimplifyMinTokens != nil {
		simpChecked.MinTokens = *opts.SimplifyMinTokens
	}
	if opts.HasSimplifyIgnoreGlobs {
		simpChecked.IgnoreGlobs = nonNilStrings(opts.SimplifyIgnoreGlobs)
	}
	if err := simpChecked.Validate(); err != nil {
		return "", err
	}

	projChecked := ProjectlessConfig{
		StateMode:    opts.StateMode,
		ExcludePaths: nonNilStrings(opts.ExcludePaths),
	}
	if err := projChecked.Validate(); err != nil {
		return "", err
	}

	lines := []string{
		"# User-level defaults for stewardkit.",
		"# Applies automatically in repos without .stewardkit.toml (Global Mode),",
		"# and provides personal/machine fallbacks in repos with .stewardkit.toml.",
		"",
		"[stewardkit]",
		fmt.Sprintf("schema_version = %d", sv),
		fmt.Sprintf("profile = %s", tomlStr(profile)),
	}
	if opts.OrchestrationMode != nil {
		lines = append(lines, fmt.Sprintf("orchestration_mode = %s", tomlStr(*opts.OrchestrationMode)))
	}
	if opts.RequireSpecialistSkills != nil {
		lines = append(lines, fmt.Sprintf("require_specialist_skills = %s", tomlBool(*opts.RequireSpecialistSkills)))
	}
	if opts.RecommendedSpecialistCatalog != nil {
		lines = append(lines, fmt.Sprintf("recommended_specialist_catalog = %s", tomlStr(catalog)))
	}

	lines = append(lines, "", "[stewardkit.git]")
	if opts.DeliveryMode != nil {
		lines = append(lines, fmt.Sprintf("delivery_mode = %s", tomlStr(gitChecked.DeliveryMode)))
	}
	lines = append(lines, fmt.Sprintf("push_policy = %s", tomlStr(gitChecked.PushPolicy)))
	if opts.HasBlockedStagedGlobs {
		lines = append(lines, fmt.Sprintf("blocked_staged_globs = %s", tomlStrList(gitChecked.BlockedStagedGlobs)))
	}

	lines = append(lines,
		"",
		"[stewardkit.hygiene]",
		fmt.Sprintf("min_free_disk_gb = %s", FormatFloat(hygChecked.MinFreeDiskGB)),
	)
	if hygChecked.DiskCheckPath != "" {
		lines = append(lines, fmt.Sprintf("disk_check_path = %s", tomlStr(hygChecked.DiskCheckPath)))
	}
	if opts.MaxFollowupsBeforeCheckin != nil {
		lines = append(lines, fmt.Sprintf("max_followups_before_checkin = %d", hygChecked.MaxFollowupsBeforeCheckin))
	}
	if opts.AllowOvernightLoops != nil {
		lines = append(lines, fmt.Sprintf("allow_overnight_loops = %s", tomlBool(hygChecked.AllowOvernightLoops)))
	}
	if opts.AllowAgentAllowOnce != nil {
		lines = append(lines, fmt.Sprintf("allow_agent_allow_once = %s", tomlBool(hygChecked.AllowAgentAllowOnce)))
	}

	emitSecAuditMode := opts.SecurityAuditMode != nil || opts.HasBarAuditDefaults
	emitPerfAuditMode := opts.PerformanceAuditMode != nil || opts.HasBarAuditDefaults
	emitVerAuditMode := opts.VerifierAuditMode != nil || opts.HasBarAuditDefaults
	emitRelAuditMode := opts.ReleaseAuditMode != nil || opts.HasBarAuditDefaults
	if opts.SecurityAudit != nil ||
		emitSecAuditMode ||
		opts.HasSecurityAuditPaths ||
		opts.PerformanceAudit != nil ||
		emitPerfAuditMode ||
		opts.HasPerformanceAuditPaths ||
		emitVerAuditMode ||
		opts.HasVerifierAuditPaths ||
		emitRelAuditMode ||
		opts.HasReleaseAuditPaths {
		lines = append(lines, "", "[stewardkit.bar]")
		if opts.SecurityAudit != nil {
			lines = append(lines, fmt.Sprintf("security_audit = %s", tomlBool(barChecked.SecurityAudit)))
		}
		if emitSecAuditMode {
			lines = append(lines, fmt.Sprintf("security_audit_mode = %s", tomlStr(barChecked.SecurityAuditMode)))
		}
		if opts.HasSecurityAuditPaths {
			lines = append(lines, fmt.Sprintf("security_audit_paths = %s", tomlStrList(barChecked.SecurityAuditPaths)))
		}
		if opts.PerformanceAudit != nil {
			lines = append(lines, fmt.Sprintf("performance_audit = %s", tomlBool(barChecked.PerformanceAudit)))
		}
		if emitPerfAuditMode {
			lines = append(lines, fmt.Sprintf("performance_audit_mode = %s", tomlStr(barChecked.PerformanceAuditMode)))
		}
		if opts.HasPerformanceAuditPaths {
			lines = append(lines, fmt.Sprintf("performance_audit_paths = %s", tomlStrList(barChecked.PerformanceAuditPaths)))
		}
		if emitVerAuditMode {
			lines = append(lines, fmt.Sprintf("verifier_audit_mode = %s", tomlStr(barChecked.VerifierAuditMode)))
		}
		if opts.HasVerifierAuditPaths {
			lines = append(lines, fmt.Sprintf("verifier_audit_paths = %s", tomlStrList(barChecked.VerifierAuditPaths)))
		}
		if emitRelAuditMode {
			lines = append(lines, fmt.Sprintf("release_audit_mode = %s", tomlStr(barChecked.ReleaseAuditMode)))
		}
		if opts.HasReleaseAuditPaths {
			lines = append(lines, fmt.Sprintf("release_audit_paths = %s", tomlStrList(barChecked.ReleaseAuditPaths)))
		}
	}

	lines = append(lines,
		"",
		"[stewardkit.docs]",
		fmt.Sprintf("timezone = %s", tomlStr(docsChecked.Timezone)),
		fmt.Sprintf("clock_format = %s", tomlStr(docsChecked.ClockFormat)),
	)

	emitArchitectHandoff := opts.SpecialistsArchitectHandoff != nil || opts.HasSpecialistsDefaults
	if opts.SpecialistsTailorMissing != nil ||
		opts.SpecialistsMinMatchScore != nil ||
		opts.SpecialistsTTLDays != nil ||
		opts.SpecialistsInstalledStaleDays != nil ||
		opts.SpecialistsModelRouting != nil ||
		opts.SpecialistsCoordinatorModelRouting != nil ||
		emitArchitectHandoff {
		lines = append(lines, "", "[stewardkit.specialists]")
		if opts.SpecialistsTailorMissing != nil {
			lines = append(lines, fmt.Sprintf("tailor_missing = %s", tomlStr(specChecked.TailorMissing)))
		}
		if opts.SpecialistsMinMatchScore != nil {
			lines = append(lines, fmt.Sprintf("min_match_score = %s", FormatFloat(specChecked.MinMatchScore)))
		}
		if opts.SpecialistsTTLDays != nil {
			lines = append(lines, fmt.Sprintf("ttl_days = %d", specChecked.TTLDays))
		}
		if opts.SpecialistsInstalledStaleDays != nil {
			lines = append(lines, fmt.Sprintf("installed_stale_days = %d", specChecked.InstalledStaleDays))
		}
		if opts.SpecialistsModelRouting != nil {
			lines = append(lines, fmt.Sprintf("model_routing = %s", tomlStr(specChecked.ModelRouting)))
		}
		if opts.SpecialistsCoordinatorModelRouting != nil {
			lines = append(lines, fmt.Sprintf("coordinator_model_routing = %s", tomlStr(specChecked.CoordinatorModelRouting)))
		}
		if emitArchitectHandoff {
			lines = append(lines, fmt.Sprintf("architect_handoff = %s", tomlStr(specChecked.ArchitectHandoff)))
		}
	}

	if len(specChecked.TierMap) > 0 {
		harnesses := make([]string, 0, len(specChecked.TierMap))
		for h := range specChecked.TierMap {
			harnesses = append(harnesses, h)
		}
		slices.Sort(harnesses)
		for _, h := range harnesses {
			hm := specChecked.TierMap[h]
			if hm.IsEmpty() {
				continue
			}
			hasTierKeys := len(hm.Lightweight) > 0 || len(hm.Standard) > 0 || len(hm.Flagship) > 0 || len(hm.Frontier) > 0
			if hasTierKeys {
				lines = append(lines, "", fmt.Sprintf("[stewardkit.specialists.tier_map.%s]", h))
				for _, tier := range ValidModelTiers {
					if models := hm.TierModels(tier); len(models) > 0 {
						lines = append(lines, fmt.Sprintf("%s = %s", tier, formatTierMapTOMLValue(models)))
					}
				}
			}
			if len(hm.Domains) > 0 {
				domKeys := make([]string, 0, len(hm.Domains))
				for dk := range hm.Domains {
					domKeys = append(domKeys, dk)
				}
				slices.Sort(domKeys)
				lines = append(lines, "", fmt.Sprintf("[stewardkit.specialists.tier_map.%s.domains]", h))
				for _, dk := range domKeys {
					lines = append(lines, fmt.Sprintf("%s = %s", dk, formatTierMapTOMLValue(hm.Domains[dk])))
				}
			}
		}
	}

	emitSimplifyAutoSweep := opts.SimplifyAutoSweep != nil || opts.HasSimplifyDefaults
	emitSimplifyDedup := opts.SimplifyDedupPrescreen != nil || opts.HasSimplifyDefaults
	if emitSimplifyAutoSweep ||
		emitSimplifyDedup ||
		opts.SimplifyMinLines != nil ||
		opts.SimplifyTestMinLines != nil ||
		opts.SimplifyMinTokens != nil ||
		opts.HasSimplifyIgnoreGlobs {
		lines = append(lines, "", "[stewardkit.simplify]")
		if emitSimplifyAutoSweep {
			lines = append(lines, fmt.Sprintf("auto_sweep = %s", tomlBool(simpChecked.AutoSweep)))
		}
		if emitSimplifyDedup {
			lines = append(lines, fmt.Sprintf("dedup_prescreen = %s", tomlBool(simpChecked.DedupPrescreen)))
		}
		if opts.SimplifyMinLines != nil {
			lines = append(lines, fmt.Sprintf("min_lines = %d", simpChecked.MinLines))
		}
		if opts.SimplifyTestMinLines != nil {
			lines = append(lines, fmt.Sprintf("test_min_lines = %d", simpChecked.TestMinLines))
		}
		if opts.SimplifyMinTokens != nil {
			lines = append(lines, fmt.Sprintf("min_tokens = %d", simpChecked.MinTokens))
		}
		if opts.HasSimplifyIgnoreGlobs {
			lines = append(lines, fmt.Sprintf("ignore_globs = %s", tomlStrList(simpChecked.IgnoreGlobs)))
		}
	}

	lines = append(lines,
		"",
		"[stewardkit.projectless]",
		fmt.Sprintf("state_mode = %s", tomlStr(projChecked.StateMode)),
		fmt.Sprintf("exclude_paths = %s", tomlStrList(projChecked.ExcludePaths)),
		"",
	)
	return strings.Join(lines, "\n"), nil
}

// WriteUserConfig atomically writes user-level config.toml, refusing symlinked targets,
// directories, and existing files unless opts.Force is true.
func WriteUserConfig(path string, opts UserConfigInitOptions) (string, error) {
	content, err := DumpUserConfig(opts)
	if err != nil {
		return "", err
	}
	target, err := ExpandUser(path)
	if err != nil {
		return "", wrapConfigError(err, "unable to inspect user config path %s: %v", path, err)
	}

	resolvedParent, err := fsutil.ResolveDirStrictCycles(fsutil.RawParentDir(target))
	if err != nil {
		return "", wrapConfigError(err, "unable to inspect user config path %s: %v", target, err)
	}
	base := filepath.Base(target)
	resolvedTarget := filepath.Join(resolvedParent, base)

	isLink, err := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if err != nil {
		return "", wrapConfigError(err, "unable to inspect user config path %s: %v", target, err)
	}
	if isLink {
		return "", newConfigError("refusing to overwrite symlinked user config: %s", target)
	}

	info, statErr := os.Stat(resolvedTarget)
	if statErr == nil {
		if info.IsDir() {
			return "", newConfigError("user config path must be a regular file, not a directory: %s", target)
		}
		if !opts.Force {
			return "", newConfigError("user config already exists: %s (pass --force to overwrite)", target)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", wrapConfigError(statErr, "unable to inspect user config path %s: %v", target, statErr)
	}

	if parentInfo, pErr := os.Stat(resolvedParent); pErr != nil {
		if !errors.Is(pErr, os.ErrNotExist) {
			return "", wrapConfigError(pErr, "unable to inspect user config directory %s: %v", resolvedParent, pErr)
		}
		if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
			return "", wrapConfigError(err, "unable to write user config %s: %v", target, err)
		}
	} else if !parentInfo.IsDir() {
		return "", newConfigError("user config parent directory %s is not a directory", resolvedParent)
	}

	if err := fsutil.WriteFileAtomicInRoot(resolvedParent, base, []byte(normalizeLF(content)), 0); err != nil {
		if errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			return "", newConfigError("refusing to overwrite symlinked user config: %s", target)
		}
		if errors.Is(err, fsutil.ErrNotRegularFile) {
			return "", newConfigError("user config path must be a regular file, not a directory: %s", target)
		}
		return "", wrapConfigError(err, "unable to write user config %s: %v", target, err)
	}
	return target, nil
}
