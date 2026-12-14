package skills

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
)

const (
	tailoredCacheDirPerm  os.FileMode = 0o700
	tailoredCacheFilePerm os.FileMode = 0o600
	tailoredRepoDirPerm   os.FileMode = 0o755
	tailoredRepoFilePerm  os.FileMode = 0o644
)

var (
	domainSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

	windowsReservedDomainSlugs = map[string]bool{
		"con": true, "prn": true, "aux": true, "nul": true,
		"com0": true, "com1": true, "com2": true, "com3": true, "com4": true,
		"com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
		"lpt0": true, "lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true,
		"lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
	}
)

// TailoredFreshness classifies the cache/store freshness state of a tailored skill.
type TailoredFreshness string

const (
	FreshnessFresh            TailoredFreshness = "fresh"
	FreshnessStaleVersion     TailoredFreshness = "stale_version"
	FreshnessStaleFingerprint TailoredFreshness = "stale_fingerprint"
	FreshnessStaleTTL         TailoredFreshness = "stale_ttl"
	FreshnessInvalid          TailoredFreshness = "invalid"
)

// TailoredStorageKind identifies where a tailored skill is stored.
type TailoredStorageKind string

const (
	TailoredStorageCache TailoredStorageKind = "cache"
	TailoredStorageRepo  TailoredStorageKind = "repo"
)

// TailoredSkillMeta captures the structured YAML frontmatter metadata of a tailored SKILL.md.
type TailoredSkillMeta struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	Tailored          bool   `json:"tailored"`
	Domain            string `json:"domain"`
	StewardKitVersion string `json:"stewardkit_version"`
	StackManifestHash string `json:"stack_manifest_hash"`
	RulesHash         string `json:"rules_hash"`
	GeneratedAt       string `json:"generated_at"`
	PromotedFrom      string `json:"promoted_from,omitempty"`
	PromotedAt        string `json:"promoted_at,omitempty"`
}

// TailoredSkillRecord represents a single inspected tailored skill and its freshness evaluation.
type TailoredSkillRecord struct {
	Domain    string              `json:"domain"`
	Path      string              `json:"path"`
	Storage   TailoredStorageKind `json:"storage"`
	Meta      TailoredSkillMeta   `json:"meta"`
	Freshness TailoredFreshness   `json:"freshness"`
	Reason    string              `json:"reason,omitempty"`
	Content   string              `json:"-"`
}

// TailorStoreOptions configures cache/repo tailored skill store resolution and operations.
type TailorStoreOptions struct {
	RepoRoot         string
	Config           *config.Config
	CacheDirOverride string
	// StorageOverride optionally selects "cache" or "repo". In Global Mode,
	// storage always resolves to "cache" and requesting "repo" fails closed.
	StorageOverride string
	// Now overrides time.Now for deterministic TTL tests.
	Now func() time.Time
}

// TailorCacheCleanResult reports outcomes of PruneTailoredCache and ClearTailoredCache.
type TailorCacheCleanResult struct {
	CacheDir       string   `json:"cache_dir"`
	RemovedDomains []string `json:"removed_domains"`
	KeptDomains    []string `json:"kept_domains"`
	Skipped        []string `json:"skipped,omitempty"`
}

// PromoteTailoredOptions configures PromoteTailoredSkill.
type PromoteTailoredOptions struct {
	Store     TailorStoreOptions
	Domain    string
	Target    string   // "global" or "repo"
	Harnesses []string // for Target == "global"; defaults to cfg.Harnesses or detected global harnesses
	HomeDir   string
	Env       map[string]string
	Platform  string
	Force     bool
	DryRun    bool
}

// PromoteAction records a single destination action taken (or planned under DryRun).
type PromoteAction struct {
	Harness    string `json:"harness,omitempty"`
	TargetPath string `json:"target_path"`
	Status     string `json:"status"` // "promoted", "would_promote", "overwritten", "would_overwrite"
}

// PromoteTailoredResult summarizes PromoteTailoredSkill results.
type PromoteTailoredResult struct {
	Domain       string          `json:"domain"`
	SourcePath   string          `json:"source_path"`
	PromotedFrom string          `json:"promoted_from"`
	Target       string          `json:"target"`
	DryRun       bool            `json:"dry_run"`
	PromotedAt   string          `json:"promoted_at"`
	Actions      []PromoteAction `json:"actions"`
}

// ValidateDomainSlug validates and trims a specialist domain slug.
// Requires lowercase `^[a-z0-9][a-z0-9-]{0,63}$` and rejects traversal,
// separators, uppercase, whitespace, control chars, and Windows DOS device names.
func ValidateDomainSlug(domain string) (string, error) {
	trimmed := strings.TrimSpace(domain)
	if !domainSlugRE.MatchString(trimmed) {
		return "", newSkillsError(
			"invalid domain slug %q: must match ^[a-z0-9][a-z0-9-]{0,63}$ (lowercase alphanumeric and hyphens only)",
			domain,
		)
	}
	if windowsReservedDomainSlugs[trimmed] {
		return "", newSkillsError("invalid domain slug %q: reserved Windows device name", domain)
	}
	return trimmed, nil
}

// ResolveTailorCacheRoot resolves the base tailored specialist cache directory
// (`<base>/stewardkit/tailored`), honoring overrideCacheDir, then XDG_CACHE_HOME,
// then os.UserCacheDir(), with `~/.cache` fallback. Rejects symlinked leaves and
// dangling/cyclic symlink ancestors cleanly.
func ResolveTailorCacheRoot(overrideCacheDir string) (string, error) {
	return resolveTailorCacheRootWithEnv(overrideCacheDir, os.Getenv)
}

func resolveTailorCacheBaseWithEnv(overrideCacheDir string, lookupEnv func(string) string) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	if rawOverride := strings.TrimSpace(overrideCacheDir); rawOverride != "" {
		return validateCacheBaseDir(rawOverride, "cache directory override")
	}
	if xdg := strings.TrimSpace(lookupEnv("XDG_CACHE_HOME")); xdg != "" {
		if !strings.ContainsRune(xdg, 0) && isAbsCachePath(xdg) {
			return validateCacheBaseDir(xdg, "XDG_CACHE_HOME")
		}
	}
	if userCache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(userCache) != "" {
		return validateCacheBaseDir(userCache, "user cache directory")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", wrapSkillsError(err, "unable to determine user cache directory")
	}
	return validateCacheBaseDir(filepath.Join(home, ".cache"), "fallback ~/.cache directory")
}

func resolveTailorCacheRootWithEnv(overrideCacheDir string, lookupEnv func(string) string) (string, error) {
	base, err := resolveTailorCacheBaseWithEnv(overrideCacheDir, lookupEnv)
	if err != nil {
		return "", err
	}
	skDir := filepath.Join(base, "stewardkit")
	if err := rejectSymlinkOrNonDirIfExists(skDir); err != nil {
		return "", err
	}
	tailoredDir := filepath.Join(skDir, "tailored")
	if err := rejectSymlinkOrNonDirIfExists(tailoredDir); err != nil {
		return "", err
	}
	return tailoredDir, nil
}

func isAbsCachePath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
		p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func validateCacheBaseDir(raw, label string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", newSkillsError("invalid %s: contains NUL byte", label)
	}
	expanded, err := config.ExpandUser(raw)
	if err != nil {
		return "", wrapSkillsError(err, "unable to expand %s %q: %v", label, raw, err)
	}
	// Reject symlinked leaf directly before resolution.
	if linfo, lerr := os.Lstat(expanded); lerr == nil {
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "%s must not be a symlink or junction: %s", label, raw)
		}
		if !linfo.IsDir() {
			return "", newSkillsError("%s is not a directory: %s", label, raw)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", wrapSkillsError(lerr, "unable to inspect %s %q: %v", label, raw, lerr)
	}

	resolved, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return "", wrapSkillsError(err, "invalid %s %q: %v", label, raw, err)
	}
	return filepath.Clean(resolved), nil
}

func rejectSymlinkOrNonDirIfExists(p string) error {
	linfo, lerr := os.Lstat(p)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return wrapSkillsError(lerr, "unable to inspect directory %s: %v", p, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", p)
	}
	if !linfo.IsDir() {
		return newSkillsError("path is not a directory: %s", p)
	}
	return nil
}

// ResolveRepoSpecialistsDir resolves and validates `<repo>/<specialists.repo_dir>`.
// Fails closed outside Project Mode (Global Mode always uses external cache only)
// and rejects path escapes or symlink/junction segments inside repoRoot.
func ResolveRepoSpecialistsDir(repoRoot string, cfg *config.Config) (string, error) {
	if cfg == nil || cfg.Mode != config.ModeProject {
		return "", newSkillsError("repo specialists storage requires Project Mode (.stewardkit.toml); Global Mode uses external cache only")
	}
	repoDir := cfg.Specialists.RepoDir
	if strings.TrimSpace(repoDir) == "" {
		repoDir = config.DefaultSpecialistsRepoDir
	}
	specCheck := config.DefaultSpecialistsConfig()
	specCheck.RepoDir = repoDir
	if err := specCheck.Validate(); err != nil {
		return "", wrapSkillsError(err, "invalid specialists.repo_dir: %v", err)
	}
	cleanedRepoDir := specCheck.RepoDir

	expandedRepo, err := config.ExpandUser(strings.TrimSpace(repoRoot))
	if err != nil {
		return "", wrapSkillsError(err, "unable to expand repository root %q: %v", repoRoot, err)
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", wrapSkillsError(err, "unable to resolve repository directory %q: %v", repoRoot, err)
	}
	info, statErr := os.Stat(resolvedRepo)
	if statErr != nil || !info.IsDir() {
		return "", newSkillsError("repository path is not an accessible directory: %s", repoRoot)
	}

	contained, err := fsutil.EnsureContained(resolvedRepo, cleanedRepoDir)
	if err != nil {
		return "", wrapSkillsError(err, "specialists.repo_dir containment check failed: %v", err)
	}
	if err := rejectSymlinkOrNonDirIfExists(contained); err != nil {
		return "", err
	}
	return contained, nil
}

func resolveEffectiveStorage(opts TailorStoreOptions) (TailoredStorageKind, error) {
	isProject := opts.Config != nil && opts.Config.Mode == config.ModeProject
	requested := strings.ToLower(strings.TrimSpace(opts.StorageOverride))
	if requested == "" {
		if isProject && opts.Config.Specialists.Storage != "" {
			requested = strings.ToLower(strings.TrimSpace(opts.Config.Specialists.Storage))
		} else {
			requested = string(TailoredStorageCache)
		}
	}
	switch TailoredStorageKind(requested) {
	case TailoredStorageCache:
		return TailoredStorageCache, nil
	case TailoredStorageRepo:
		if !isProject {
			return "", newSkillsError("specialists storage 'repo' is forbidden outside Project Mode; Global Mode always uses external 'cache'")
		}
		return TailoredStorageRepo, nil
	default:
		return "", newSkillsError("invalid specialists storage %q: must be 'cache' or 'repo'", requested)
	}
}

// ResolveTailoredStoreDir returns the repository's active tailored specialist directory
// (`<cacheRoot>/<repoCacheID>` for cache or `<repo>/<repo_dir>` for Project Mode repo storage)
// without creating any directories on disk.
func ResolveTailoredStoreDir(opts TailorStoreOptions) (string, TailoredStorageKind, error) {
	kind, err := resolveEffectiveStorage(opts)
	if err != nil {
		return "", "", err
	}
	if kind == TailoredStorageRepo {
		dir, err := ResolveRepoSpecialistsDir(opts.RepoRoot, opts.Config)
		if err != nil {
			return "", "", err
		}
		return dir, TailoredStorageRepo, nil
	}
	cacheRoot, err := ResolveTailorCacheRoot(opts.CacheDirOverride)
	if err != nil {
		return "", "", err
	}
	cacheID, err := RepoCacheID(opts.RepoRoot)
	if err != nil {
		return "", "", err
	}
	repoCacheDir := filepath.Join(cacheRoot, cacheID)
	if err := rejectSymlinkOrNonDirIfExists(repoCacheDir); err != nil {
		return "", "", err
	}
	return repoCacheDir, TailoredStorageCache, nil
}

// TailoredSkillPath computes the canonical SKILL.md path for domain in the active store.
func TailoredSkillPath(opts TailorStoreOptions, domain string) (string, TailoredStorageKind, error) {
	slug, err := ValidateDomainSlug(domain)
	if err != nil {
		return "", "", err
	}
	storeDir, kind, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		return "", "", err
	}
	return filepath.Join(storeDir, slug, "SKILL.md"), kind, nil
}

func effectiveTTLDays(cfg *config.Config) int {
	if cfg == nil {
		return config.DefaultSpecialistsTTLDays
	}
	return cfg.Specialists.TTLDays
}

func resolveClock(now func() time.Time) time.Time {
	if now != nil {
		return now().UTC()
	}
	return time.Now().UTC()
}

// evaluateTailoredContent parses tailored YAML frontmatter and evaluates freshness
// against live fingerprint and ttlDays.
func evaluateTailoredContent(
	text string,
	expectedDomain string,
	live TailorFingerprint,
	ttlDays int,
	now func() time.Time,
) (TailoredSkillMeta, TailoredFreshness, string) {
	fm := ParseFrontmatter(text)
	if fm == nil {
		return TailoredSkillMeta{}, FreshnessInvalid, "missing or malformed YAML frontmatter"
	}

	name := strings.TrimSpace(fm["name"])
	desc := strings.TrimSpace(fm["description"])
	tailoredRaw := strings.ToLower(strings.TrimSpace(fm["tailored"]))
	domainRaw := strings.TrimSpace(fm["domain"])
	ver := strings.TrimSpace(fm["stewardkit_version"])
	stackHash := strings.TrimSpace(fm["stack_manifest_hash"])
	rulesHash := strings.TrimSpace(fm["rules_hash"])
	genRaw := strings.TrimSpace(fm["generated_at"])
	promotedFrom := strings.TrimSpace(fm["promoted_from"])
	promotedAt := strings.TrimSpace(fm["promoted_at"])

	meta := TailoredSkillMeta{
		Name:              name,
		Description:       desc,
		Tailored:          tailoredRaw == "true",
		Domain:            domainRaw,
		StewardKitVersion: ver,
		StackManifestHash: stackHash,
		RulesHash:         rulesHash,
		GeneratedAt:       genRaw,
		PromotedFrom:      promotedFrom,
		PromotedAt:        promotedAt,
	}

	if name == "" {
		return meta, FreshnessInvalid, "missing required frontmatter field 'name'"
	}
	if !meta.Tailored {
		return meta, FreshnessInvalid, "frontmatter 'tailored' must be true"
	}
	slug, slugErr := ValidateDomainSlug(domainRaw)
	if slugErr != nil {
		return meta, FreshnessInvalid, fmt.Sprintf("invalid frontmatter 'domain': %v", slugErr)
	}
	meta.Domain = slug
	if expectedDomain != "" && slug != expectedDomain {
		return meta, FreshnessInvalid, fmt.Sprintf("frontmatter domain %q does not match expected domain %q", slug, expectedDomain)
	}
	if ver == "" {
		return meta, FreshnessInvalid, "missing required frontmatter field 'stewardkit_version'"
	}
	if stackHash == "" {
		return meta, FreshnessInvalid, "missing required frontmatter field 'stack_manifest_hash'"
	}
	if rulesHash == "" {
		return meta, FreshnessInvalid, "missing required frontmatter field 'rules_hash'"
	}
	if genRaw == "" {
		return meta, FreshnessInvalid, "missing required frontmatter field 'generated_at'"
	}
	genTime, err := time.Parse(time.RFC3339Nano, genRaw)
	if err != nil {
		return meta, FreshnessInvalid, fmt.Sprintf("invalid RFC3339 'generated_at' timestamp %q", genRaw)
	}

	if live.StewardKitVersion != "" && meta.StewardKitVersion != live.StewardKitVersion {
		return meta, FreshnessStaleVersion, fmt.Sprintf(
			"stewardkit_version mismatch (skill=%s, live=%s)",
			meta.StewardKitVersion,
			live.StewardKitVersion,
		)
	}
	if live.StackManifestHash != "" && meta.StackManifestHash != live.StackManifestHash {
		return meta, FreshnessStaleFingerprint, "stack_manifest_hash changed"
	}
	if live.RulesHash != "" && meta.RulesHash != live.RulesHash {
		return meta, FreshnessStaleFingerprint, "rules_hash changed"
	}
	if ttlDays > 0 {
		nowTime := resolveClock(now)
		maxAge := time.Duration(ttlDays) * 24 * time.Hour
		if nowTime.Sub(genTime) > maxAge {
			return meta, FreshnessStaleTTL, fmt.Sprintf("exceeded ttl_days (%d)", ttlDays)
		}
	}

	return meta, FreshnessFresh, ""
}

// InspectTailoredSkill reads a tailored SKILL.md safely (rejecting symlinks,
// junctions, FIFOs, non-regular files, and files exceeding MaxSkillReadBytes)
// and evaluates its frontmatter metadata and freshness against live.
func InspectTailoredSkill(
	skillPath string,
	expectedDomain string,
	live TailorFingerprint,
	ttlDays int,
	storage TailoredStorageKind,
	now func() time.Time,
) TailoredSkillRecord {
	rec := TailoredSkillRecord{
		Domain:  expectedDomain,
		Path:    skillPath,
		Storage: storage,
	}
	linfo, lerr := os.Lstat(skillPath)
	if lerr != nil {
		rec.Freshness = FreshnessInvalid
		rec.Reason = fmt.Sprintf("unable to inspect file: %v", lerr)
		return rec
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		rec.Freshness = FreshnessInvalid
		rec.Reason = "refusing symlink or junction SKILL.md"
		return rec
	}
	if !linfo.Mode().IsRegular() {
		rec.Freshness = FreshnessInvalid
		rec.Reason = "refusing non-regular SKILL.md"
		return rec
	}

	text, readErr := fsutil.ReadRegularUTF8Bounded(skillPath, MaxSkillReadBytes)
	if readErr != nil {
		rec.Freshness = FreshnessInvalid
		rec.Reason = fmt.Sprintf("unable to read regular UTF-8 SKILL.md: %v", readErr)
		return rec
	}
	meta, freshness, reason := evaluateTailoredContent(text, expectedDomain, live, ttlDays, now)
	rec.Meta = meta
	if rec.Domain == "" {
		rec.Domain = meta.Domain
	}
	rec.Freshness = freshness
	rec.Reason = reason
	rec.Content = text
	return rec
}

func inspectTailoredSkillInOpenRoot(
	rootHandle *os.Root,
	storeDir string,
	domain string,
	live TailorFingerprint,
	ttlDays int,
	storage TailoredStorageKind,
	now func() time.Time,
) (TailoredSkillRecord, bool) {
	skillPath := filepath.Join(storeDir, domain, "SKILL.md")
	rec := TailoredSkillRecord{
		Domain:  domain,
		Path:    skillPath,
		Storage: storage,
	}
	dirInfo, dirErr := rootHandle.Lstat(domain)
	if dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			return rec, false
		}
		rec.Freshness = FreshnessInvalid
		rec.Reason = fmt.Sprintf("unable to inspect domain directory: %v", dirErr)
		return rec, true
	}
	if fsutil.IsInfoSymlinkOrJunction(dirInfo) {
		rec.Freshness = FreshnessInvalid
		rec.Reason = "refusing symlink or junction domain directory"
		return rec, true
	}
	if !dirInfo.IsDir() {
		return rec, false
	}

	relSkill := path.Join(domain, "SKILL.md")
	fileInfo, fileErr := rootHandle.Lstat(relSkill)
	if fileErr != nil {
		if errors.Is(fileErr, os.ErrNotExist) {
			return rec, false
		}
		rec.Freshness = FreshnessInvalid
		rec.Reason = fmt.Sprintf("unable to inspect SKILL.md: %v", fileErr)
		return rec, true
	}
	if fsutil.IsInfoSymlinkOrJunction(fileInfo) {
		rec.Freshness = FreshnessInvalid
		rec.Reason = "refusing symlink or junction SKILL.md"
		return rec, true
	}
	if !fileInfo.Mode().IsRegular() {
		rec.Freshness = FreshnessInvalid
		rec.Reason = "refusing non-regular SKILL.md"
		return rec, true
	}

	text, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relSkill, skillPath, MaxSkillReadBytes)
	if readErr != nil {
		rec.Freshness = FreshnessInvalid
		rec.Reason = fmt.Sprintf("unable to read SKILL.md: %v", readErr)
		return rec, true
	}
	meta, freshness, reason := evaluateTailoredContent(text, domain, live, ttlDays, now)
	rec.Meta = meta
	rec.Freshness = freshness
	rec.Reason = reason
	rec.Content = text
	return rec, true
}

// InspectTailoredSkillInStore inspects a single domain's tailored skill in the active store.
// Returns (record, exists, err). Does not create any directories on disk.
func InspectTailoredSkillInStore(
	opts TailorStoreOptions,
	domain string,
	live TailorFingerprint,
) (TailoredSkillRecord, bool, error) {
	slug, err := ValidateDomainSlug(domain)
	if err != nil {
		return TailoredSkillRecord{}, false, err
	}
	storeDir, kind, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		return TailoredSkillRecord{}, false, err
	}
	if _, statErr := os.Lstat(storeDir); errors.Is(statErr, os.ErrNotExist) {
		return TailoredSkillRecord{}, false, nil
	} else if statErr != nil {
		return TailoredSkillRecord{}, false, wrapSkillsError(statErr, "unable to inspect store directory %s: %v", storeDir, statErr)
	}
	rootHandle, err := os.OpenRoot(storeDir)
	if err != nil {
		return TailoredSkillRecord{}, false, wrapSkillsError(err, "unable to open store directory %s: %v", storeDir, err)
	}
	defer rootHandle.Close()

	rec, exists := inspectTailoredSkillInOpenRoot(
		rootHandle,
		storeDir,
		slug,
		live,
		effectiveTTLDays(opts.Config),
		kind,
		opts.Now,
	)
	return rec, exists, nil
}

// ListTailoredSkills lists and evaluates all tailored skills in the repository's active store.
// Never creates directories on read and never follows symlinks/junctions.
func ListTailoredSkills(opts TailorStoreOptions, live TailorFingerprint) ([]TailoredSkillRecord, error) {
	storeDir, kind, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		return nil, err
	}
	linfo, lerr := os.Lstat(storeDir)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return []TailoredSkillRecord{}, nil
		}
		return nil, wrapSkillsError(lerr, "unable to inspect store directory %s: %v", storeDir, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction store directory: %s", storeDir)
	}
	if !linfo.IsDir() {
		return nil, newSkillsError("store path is not a directory: %s", storeDir)
	}

	rootHandle, err := os.OpenRoot(storeDir)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to open store directory %s: %v", storeDir, err)
	}
	defer rootHandle.Close()

	entries, err := os.ReadDir(storeDir)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to list store directory %s: %v", storeDir, err)
	}

	ttlDays := effectiveTTLDays(opts.Config)
	records := make([]TailoredSkillRecord, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if _, err := ValidateDomainSlug(name); err != nil {
			continue
		}
		if rec, exists := inspectTailoredSkillInOpenRoot(rootHandle, storeDir, name, live, ttlDays, kind, opts.Now); exists {
			records = append(records, rec)
		}
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].Domain < records[j].Domain
	})
	return records, nil
}

// ensureDirSegmentsInRoot creates each path segment inside baseDir one segment
// at a time using os.Root, rejecting any symlink, junction, or non-directory component.
func ensureDirSegmentsInRoot(baseDir string, segments []string, perm os.FileMode) (string, error) {
	if linfo, lerr := os.Lstat(baseDir); lerr == nil {
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction base directory: %s", baseDir)
		}
		if !linfo.IsDir() {
			return "", newSkillsError("base path is not a directory: %s", baseDir)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if err := os.MkdirAll(baseDir, perm); err != nil {
			return "", wrapSkillsError(err, "unable to create base directory %s: %v", baseDir, err)
		}
	} else {
		return "", wrapSkillsError(lerr, "unable to inspect base directory %s: %v", baseDir, lerr)
	}

	rootHandle, err := os.OpenRoot(baseDir)
	if err != nil {
		return "", wrapSkillsError(err, "unable to open base directory %s: %v", baseDir, err)
	}
	defer rootHandle.Close()

	curParts := make([]string, 0, len(segments))
	for _, seg := range segments {
		curParts = append(curParts, seg)
		relSlash := strings.Join(curParts, "/")
		fullPath := filepath.Join(baseDir, filepath.FromSlash(relSlash))

		info, lstatErr := rootHandle.Lstat(relSlash)
		switch {
		case lstatErr == nil:
			if fsutil.IsInfoSymlinkOrJunction(info) {
				return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", fullPath)
			}
			if !info.IsDir() {
				return "", newSkillsError("path is not a directory: %s", fullPath)
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			if mkErr := rootHandle.Mkdir(relSlash, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return "", wrapSkillsError(mkErr, "unable to create directory %s: %v", fullPath, mkErr)
			}
			reInfo, reErr := rootHandle.Lstat(relSlash)
			if reErr != nil {
				return "", wrapSkillsError(reErr, "unable to verify created directory %s: %v", fullPath, reErr)
			}
			if fsutil.IsInfoSymlinkOrJunction(reInfo) || !reInfo.IsDir() {
				return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing non-directory or symlink path: %s", fullPath)
			}
		default:
			return "", wrapSkillsError(lstatErr, "unable to inspect directory %s: %v", fullPath, lstatErr)
		}
	}
	return filepath.Join(append([]string{baseDir}, segments...)...), nil
}

// WriteTailoredSkill atomically writes a tailored SKILL.md into the active store
// (external cache with 0700/0600 permissions, or Project Mode repo_dir with 0755/0644),
// rejecting symlink/junction ancestors and leaves via os.Root + WriteFileAtomicInRoot.
func WriteTailoredSkill(opts TailorStoreOptions, domain, content string) (string, error) {
	slug, err := ValidateDomainSlug(domain)
	if err != nil {
		return "", err
	}
	kind, err := resolveEffectiveStorage(opts)
	if err != nil {
		return "", err
	}

	if kind == TailoredStorageRepo {
		repoDirPath, err := ResolveRepoSpecialistsDir(opts.RepoRoot, opts.Config)
		if err != nil {
			return "", err
		}
		expandedRepo, err := config.ExpandUser(strings.TrimSpace(opts.RepoRoot))
		if err != nil {
			return "", wrapSkillsError(err, "unable to expand repository root %q: %v", opts.RepoRoot, err)
		}
		resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
		if err != nil {
			return "", wrapSkillsError(err, "unable to resolve repository root %q: %v", opts.RepoRoot, err)
		}
		relRepoDir, err := filepath.Rel(resolvedRepo, repoDirPath)
		if err != nil {
			return "", wrapSkillsError(err, "unable to compute relative specialists dir: %v", err)
		}
		relTarget := path.Join(filepath.ToSlash(relRepoDir), slug, "SKILL.md")
		if err := fsutil.WriteFileAtomicInRoot(resolvedRepo, relTarget, []byte(content), tailoredRepoFilePerm); err != nil {
			return "", wrapSkillsError(err, "unable to write repo tailored skill %s: %v", slug, err)
		}
		return filepath.Join(repoDirPath, slug, "SKILL.md"), nil
	}

	// External cache store: enforce 0700 dir chain + 0600 file atomically inside os.Root.
	cacheBase, err := resolveTailorCacheBaseWithEnv(opts.CacheDirOverride, os.Getenv)
	if err != nil {
		return "", err
	}
	cacheID, err := RepoCacheID(opts.RepoRoot)
	if err != nil {
		return "", err
	}
	// Validate existing intermediate dirs first so ResolveTailorCacheRoot semantics apply.
	if _, err := ResolveTailorCacheRoot(opts.CacheDirOverride); err != nil {
		return "", err
	}
	storeDir, err := ensureDirSegmentsInRoot(cacheBase, []string{"stewardkit", "tailored", cacheID}, tailoredCacheDirPerm)
	if err != nil {
		return "", err
	}
	if _, err := ensureDirSegmentsInRoot(storeDir, []string{slug}, tailoredCacheDirPerm); err != nil {
		return "", err
	}
	relTarget := path.Join(slug, "SKILL.md")
	if err := fsutil.WriteFileAtomicInRoot(storeDir, relTarget, []byte(content), tailoredCacheFilePerm); err != nil {
		return "", wrapSkillsError(err, "unable to write cached tailored skill %s: %v", slug, err)
	}
	return filepath.Join(storeDir, slug, "SKILL.md"), nil
}

// PruneTailoredCache removes stale or invalid cached tailored skills for opts.RepoRoot
// while keeping fresh ones. Never follows symlinks/junctions and never touches repo files.
func PruneTailoredCache(opts TailorStoreOptions, live TailorFingerprint) (*TailorCacheCleanResult, error) {
	return cleanTailoredCache(opts, &live, false)
}

// ClearTailoredCache removes all verified regular cached tailored skills for opts.RepoRoot.
// Never follows symlinks/junctions and never touches repo files.
func ClearTailoredCache(opts TailorStoreOptions) (*TailorCacheCleanResult, error) {
	return cleanTailoredCache(opts, nil, true)
}

func cleanTailoredCache(opts TailorStoreOptions, live *TailorFingerprint, clearAll bool) (*TailorCacheCleanResult, error) {
	cacheOpts := opts
	cacheOpts.StorageOverride = string(TailoredStorageCache)
	cacheDir, _, err := ResolveTailoredStoreDir(cacheOpts)
	if err != nil {
		return nil, err
	}
	res := &TailorCacheCleanResult{
		CacheDir:       cacheDir,
		RemovedDomains: []string{},
		KeptDomains:    []string{},
		Skipped:        []string{},
	}

	linfo, lerr := os.Lstat(cacheDir)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return res, nil
		}
		return nil, wrapSkillsError(lerr, "unable to inspect cache directory %s: %v", cacheDir, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction cache directory: %s", cacheDir)
	}
	if !linfo.IsDir() {
		return nil, newSkillsError("cache path is not a directory: %s", cacheDir)
	}

	rootHandle, err := os.OpenRoot(cacheDir)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to open cache directory %s: %v", cacheDir, err)
	}
	defer rootHandle.Close()

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to list cache directory %s: %v", cacheDir, err)
	}

	ttlDays := effectiveTTLDays(opts.Config)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		dinfo, derr := rootHandle.Lstat(name)
		if derr != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: %v", name, derr))
			continue
		}
		if fsutil.IsInfoSymlinkOrJunction(dinfo) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: refusing symlink or junction", name))
			continue
		}
		if !dinfo.IsDir() {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: not a directory", name))
			continue
		}
		if _, err := ValidateDomainSlug(name); err != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: invalid domain directory", name))
			continue
		}

		relSkill := path.Join(name, "SKILL.md")
		finfo, ferr := rootHandle.Lstat(relSkill)
		if ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				// Empty or stale domain dir without SKILL.md: try removing empty dir only.
				if rmErr := rootHandle.Remove(name); rmErr == nil {
					res.RemovedDomains = append(res.RemovedDomains, name)
				}
				continue
			}
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: %v", name, ferr))
			continue
		}
		if fsutil.IsInfoSymlinkOrJunction(finfo) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: refusing symlink or junction SKILL.md", name))
			continue
		}
		if !finfo.Mode().IsRegular() {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: refusing non-regular SKILL.md", name))
			continue
		}

		if !clearAll && live != nil {
			rec, _ := inspectTailoredSkillInOpenRoot(rootHandle, cacheDir, name, *live, ttlDays, TailoredStorageCache, opts.Now)
			if rec.Freshness == FreshnessFresh {
				res.KeptDomains = append(res.KeptDomains, name)
				continue
			}
		}

		if rmErr := rootHandle.Remove(relSkill); rmErr != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: remove SKILL.md failed: %v", name, rmErr))
			continue
		}
		// Remove domain directory only if empty (non-recursive).
		_ = rootHandle.Remove(name)
		res.RemovedDomains = append(res.RemovedDomains, name)
	}

	sort.Strings(res.RemovedDomains)
	sort.Strings(res.KeptDomains)
	sort.Strings(res.Skipped)

	// Remove empty repo cache directory cleanly (fails harmlessly if non-empty).
	_ = rootHandle.Close()
	_ = os.Remove(cacheDir)
	return res, nil
}

// PromoteTailoredSkill promotes a tailored skill to either:
//   - "global": user-level harness skills directories (stamping promoted_from & promoted_at)
//   - "repo":   Project Mode `<repo>/<specialists.repo_dir>/<domain>/SKILL.md` (fails closed in Global Mode)
//
// Refuses to overwrite existing destinations unless Force is true.
// When DryRun is true, performs all validations and returns planned actions with zero mutations.
func PromoteTailoredSkill(opts PromoteTailoredOptions) (*PromoteTailoredResult, error) {
	slug, err := ValidateDomainSlug(opts.Domain)
	if err != nil {
		return nil, err
	}
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	if target != "global" && target != "repo" {
		return nil, newSkillsError("promote target must be 'global' or 'repo' (got %q)", opts.Target)
	}

	if target == "repo" {
		if opts.Store.Config == nil || opts.Store.Config.Mode != config.ModeProject {
			return nil, newSkillsError("cannot promote tailored skill to 'repo' outside Project Mode (.stewardkit.toml)")
		}
	}

	// Locate source tailored skill safely.
	srcStoreOpts := opts.Store
	if target == "repo" {
		srcStoreOpts.StorageOverride = string(TailoredStorageCache)
	}
	srcPath, srcKind, srcContent, promotedFrom, err := loadPromotionSource(srcStoreOpts, slug, target)
	if err != nil {
		return nil, err
	}

	nowStr := resolveClock(opts.Store.Now).Format(time.RFC3339)
	stamped, err := stampPromotedFrontmatter(srcContent, promotedFrom, nowStr)
	if err != nil {
		return nil, err
	}

	result := &PromoteTailoredResult{
		Domain:       slug,
		SourcePath:   srcPath,
		PromotedFrom: promotedFrom,
		Target:       target,
		DryRun:       opts.DryRun,
		PromotedAt:   nowStr,
		Actions:      make([]PromoteAction, 0),
	}

	if target == "repo" {
		repoDirPath, err := ResolveRepoSpecialistsDir(opts.Store.RepoRoot, opts.Store.Config)
		if err != nil {
			return nil, err
		}
		expandedRepo, err := config.ExpandUser(strings.TrimSpace(opts.Store.RepoRoot))
		if err != nil {
			return nil, wrapSkillsError(err, "unable to expand repository root %q: %v", opts.Store.RepoRoot, err)
		}
		resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
		if err != nil {
			return nil, wrapSkillsError(err, "unable to resolve repository root %q: %v", opts.Store.RepoRoot, err)
		}
		destPath := filepath.Join(repoDirPath, slug, "SKILL.md")
		exists, err := preflightPromoteDest(destPath, opts.Force)
		if err != nil {
			return nil, err
		}
		action := PromoteAction{
			TargetPath: destPath,
			Status:     promoteStatus(exists, opts.DryRun),
		}
		if !opts.DryRun {
			relRepoDir, err := filepath.Rel(resolvedRepo, repoDirPath)
			if err != nil {
				return nil, wrapSkillsError(err, "unable to compute relative repo specialists dir: %v", err)
			}
			relTarget := path.Join(filepath.ToSlash(relRepoDir), slug, "SKILL.md")
			if err := fsutil.WriteFileAtomicInRoot(resolvedRepo, relTarget, []byte(stamped), tailoredRepoFilePerm); err != nil {
				return nil, wrapSkillsError(err, "unable to write promoted repo skill %s: %v", destPath, err)
			}
		}
		result.Actions = append(result.Actions, action)
		return result, nil
	}

	// Target == "global": resolve harness global specialist skill directories.
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	selectedHarnesses, err := selectPromoteHarnesses(opts, resolveOpts)
	if err != nil {
		return nil, err
	}
	globalTargets, err := harnesses.GlobalTargets(selectedHarnesses, resolveOpts)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to resolve global harness targets: %v", err)
	}

	type globalDest struct {
		harness  string
		skillDir string
		destPath string
		exists   bool
	}
	dests := make([]globalDest, 0, len(globalTargets))
	seenDirs := make(map[string]bool, len(globalTargets))
	for _, gt := range globalTargets {
		if len(gt.Paths.SpecialistSkillDirs) == 0 {
			continue
		}
		sdir := gt.Paths.SpecialistSkillDirs[0]
		key := canonicalPathKey(sdir)
		if seenDirs[key] {
			continue
		}
		seenDirs[key] = true

		// Validate sdir safety before preflighting leaf.
		if linfo, lerr := os.Lstat(sdir); lerr == nil {
			if fsutil.IsInfoSymlinkOrJunction(linfo) {
				return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction harness skills dir: %s", sdir)
			}
			if !linfo.IsDir() {
				return nil, newSkillsError("harness skills path is not a directory: %s", sdir)
			}
		}
		resolvedSdir, resErr := fsutil.ResolveDirStrictCycles(sdir)
		if resErr != nil {
			return nil, wrapSkillsError(resErr, "invalid harness skills directory %s: %v", sdir, resErr)
		}
		domainDir := filepath.Join(resolvedSdir, slug)
		if err := rejectSymlinkOrNonDirIfExists(domainDir); err != nil {
			return nil, err
		}
		destPath := filepath.Join(domainDir, "SKILL.md")
		exists, preErr := preflightPromoteDest(destPath, opts.Force)
		if preErr != nil {
			return nil, preErr
		}
		dests = append(dests, globalDest{
			harness:  gt.Spec.ID,
			skillDir: resolvedSdir,
			destPath: destPath,
			exists:   exists,
		})
	}
	if len(dests) == 0 {
		return nil, newSkillsError("no global harness skills directories resolved for promotion")
	}

	// Write (or report dry-run) after all destinations pass preflight.
	_ = srcKind
	for _, d := range dests {
		if !opts.DryRun {
			if err := os.MkdirAll(d.skillDir, tailoredRepoDirPerm); err != nil {
				return nil, wrapSkillsError(err, "unable to create harness skills directory %s: %v", d.skillDir, err)
			}
			if err := fsutil.WriteFileAtomicInRoot(d.skillDir, path.Join(slug, "SKILL.md"), []byte(stamped), tailoredRepoFilePerm); err != nil {
				return nil, wrapSkillsError(err, "unable to write promoted global skill %s: %v", d.destPath, err)
			}
		}
		result.Actions = append(result.Actions, PromoteAction{
			Harness:    d.harness,
			TargetPath: d.destPath,
			Status:     promoteStatus(d.exists, opts.DryRun),
		})
	}
	return result, nil
}

func loadPromotionSource(
	storeOpts TailorStoreOptions,
	slug string,
	target string,
) (srcPath string, srcKind TailoredStorageKind, content string, promotedFrom string, err error) {
	tryLoad := func(o TailorStoreOptions) (string, TailoredStorageKind, string, bool, error) {
		storeDir, kind, rerr := ResolveTailoredStoreDir(o)
		if rerr != nil {
			return "", "", "", false, rerr
		}
		if _, statErr := os.Lstat(storeDir); errors.Is(statErr, os.ErrNotExist) {
			return "", kind, "", false, nil
		} else if statErr != nil {
			return "", kind, "", false, wrapSkillsError(statErr, "unable to inspect store directory %s: %v", storeDir, statErr)
		}
		rootHandle, oerr := os.OpenRoot(storeDir)
		if oerr != nil {
			return "", kind, "", false, wrapSkillsError(oerr, "unable to open store directory %s: %v", storeDir, oerr)
		}
		defer rootHandle.Close()

		relSkill := path.Join(slug, "SKILL.md")
		fullPath := filepath.Join(storeDir, slug, "SKILL.md")
		if dinfo, derr := rootHandle.Lstat(slug); derr != nil {
			if errors.Is(derr, os.ErrNotExist) {
				return "", kind, "", false, nil
			}
			return "", kind, "", false, wrapSkillsError(derr, "unable to inspect source domain dir %s: %v", slug, derr)
		} else if fsutil.IsInfoSymlinkOrJunction(dinfo) {
			return "", kind, "", false, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction source domain dir: %s", filepath.Join(storeDir, slug))
		}
		if finfo, ferr := rootHandle.Lstat(relSkill); ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				return "", kind, "", false, nil
			}
			return "", kind, "", false, wrapSkillsError(ferr, "unable to inspect source SKILL.md: %v", ferr)
		} else if fsutil.IsInfoSymlinkOrJunction(finfo) {
			return "", kind, "", false, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction source SKILL.md: %s", fullPath)
		}

		text, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relSkill, fullPath, MaxSkillReadBytes)
		if readErr != nil {
			return "", kind, "", false, wrapSkillsError(readErr, "unable to read source tailored skill %s: %v", fullPath, readErr)
		}
		return fullPath, kind, text, true, nil
	}

	p, kind, text, found, lerr := tryLoad(storeOpts)
	if lerr != nil {
		return "", "", "", "", lerr
	}
	if !found && target == "global" && storeOpts.StorageOverride == "" && kind == TailoredStorageRepo {
		// Fallback to external cache if Project Mode repo store doesn't have the domain yet.
		fallback := storeOpts
		fallback.StorageOverride = string(TailoredStorageCache)
		p, kind, text, found, lerr = tryLoad(fallback)
		if lerr != nil {
			return "", "", "", "", lerr
		}
	}
	if !found {
		return "", "", "", "", newSkillsError("tailored skill for domain %q not found in %s store", slug, kind)
	}
	if ParseFrontmatter(text) == nil {
		return "", "", "", "", newSkillsError("source tailored skill %s has missing or malformed YAML frontmatter", p)
	}

	if kind == TailoredStorageCache {
		cacheID, cidErr := RepoCacheID(storeOpts.RepoRoot)
		if cidErr != nil {
			return "", "", "", "", cidErr
		}
		promotedFrom = fmt.Sprintf("cache:%s/%s", cacheID, slug)
	} else {
		repoDir := config.DefaultSpecialistsRepoDir
		if storeOpts.Config != nil && strings.TrimSpace(storeOpts.Config.Specialists.RepoDir) != "" {
			repoDir = storeOpts.Config.Specialists.RepoDir
		}
		promotedFrom = fmt.Sprintf("repo:%s/%s", path.Clean(strings.ReplaceAll(repoDir, `\`, "/")), slug)
	}
	return p, kind, text, promotedFrom, nil
}

func selectPromoteHarnesses(opts PromoteTailoredOptions, resolveOpts config.ResolveOptions) ([]string, error) {
	if len(opts.Harnesses) > 0 {
		return normalizeSelectedHarnesses(opts.Harnesses)
	}
	if opts.Store.Config != nil && len(opts.Store.Config.Harnesses) > 0 {
		return normalizeSelectedHarnesses(opts.Store.Config.Harnesses)
	}
	detected, err := harnesses.DetectGlobalHarnesses(resolveOpts)
	if err != nil {
		return nil, wrapSkillsError(err, "unable to detect global harnesses: %v", err)
	}
	if len(detected) == 0 {
		return nil, newSkillsError("no installed global harnesses detected; specify --harness explicitly")
	}
	return detected, nil
}

func preflightPromoteDest(destPath string, force bool) (exists bool, err error) {
	linfo, lerr := os.Lstat(destPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return false, nil
		}
		return false, wrapSkillsError(lerr, "unable to inspect promotion target %s: %v", destPath, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return true, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing to overwrite symlink or junction target: %s", destPath)
	}
	if !linfo.Mode().IsRegular() {
		return true, wrapSkillsError(fsutil.ErrNotRegularFile, "refusing to overwrite non-regular target: %s", destPath)
	}
	if !force {
		return true, newSkillsError("promotion target already exists: %s (pass --force to overwrite)", destPath)
	}
	return true, nil
}

func promoteStatus(exists, dryRun bool) string {
	switch {
	case dryRun && exists:
		return "would_overwrite"
	case dryRun:
		return "would_promote"
	case exists:
		return "overwritten"
	default:
		return "promoted"
	}
}

// stampPromotedFrontmatter updates or inserts promoted_from and promoted_at keys
// inside a valid YAML frontmatter block while preserving all other fields and body.
func stampPromotedFrontmatter(content, promotedFrom, promotedAt string) (string, error) {
	hasBOM := strings.HasPrefix(content, "\ufeff")
	body := strings.TrimPrefix(content, "\ufeff")

	lineEnding := "\n"
	if strings.Contains(body, "\r\n") {
		lineEnding = "\r\n"
	}
	norm := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) < 3 || strings.TrimRight(lines[0], " \t") != "---" {
		return "", newSkillsError("cannot stamp promoted metadata: missing YAML frontmatter")
	}
	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t") == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return "", newSkillsError("cannot stamp promoted metadata: unclosed YAML frontmatter")
	}

	fromLine := "promoted_from: " + strconv.Quote(promotedFrom)
	atLine := "promoted_at: " + strconv.Quote(promotedAt)

	fmLines := make([]string, 0, endIdx+2)
	replacedFrom := false
	replacedAt := false
	for i := 1; i < endIdx; i++ {
		raw := lines[i]
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			if colon := strings.IndexByte(raw, ':'); colon > 0 {
				key := strings.TrimSpace(raw[:colon])
				if key == "promoted_from" {
					fmLines = append(fmLines, fromLine)
					replacedFrom = true
					continue
				}
				if key == "promoted_at" {
					fmLines = append(fmLines, atLine)
					replacedAt = true
					continue
				}
			}
		}
		fmLines = append(fmLines, raw)
	}
	if !replacedFrom {
		fmLines = append(fmLines, fromLine)
	}
	if !replacedAt {
		fmLines = append(fmLines, atLine)
	}

	rebuilt := make([]string, 0, 1+len(fmLines)+len(lines)-endIdx)
	rebuilt = append(rebuilt, lines[0])
	rebuilt = append(rebuilt, fmLines...)
	rebuilt = append(rebuilt, lines[endIdx:]...)

	out := strings.Join(rebuilt, lineEnding)
	if hasBOM {
		out = "\ufeff" + out
	}
	return out, nil
}

// Keep runtime import used consistently if platform helpers expand.
var _ = runtime.GOOS
