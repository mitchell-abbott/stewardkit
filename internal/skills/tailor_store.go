package skills

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	tailoredCacheDirPerm  os.FileMode = 0o700
	tailoredCacheFilePerm os.FileMode = 0o600
	tailoredRepoDirPerm   os.FileMode = 0o755
	tailoredRepoFilePerm  os.FileMode = 0o644

	maxStoreDirEntries = 512
)

var (
	domainSlugRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	strictFMKeyRE     = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	strictFMNameValRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

	windowsReservedDomainSlugs = map[string]bool{
		"con": true, "prn": true, "aux": true, "nul": true,
		"com0": true, "com1": true, "com2": true, "com3": true, "com4": true,
		"com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
		"lpt0": true, "lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true,
		"lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
	}

	managedSkillNameSet = func() map[string]bool {
		m := make(map[string]bool, len(installer.ManagedSkillNames))
		for _, n := range installer.ManagedSkillNames {
			m[strings.ToLower(strings.TrimSpace(n))] = true
		}
		return m
	}()
)

func isReservedManagedSkillName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	return strings.HasPrefix(lower, "steward-") || managedSkillNameSet[lower]
}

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

// RedactedCopy returns a copy of TailoredSkillMeta with defense-in-depth secret
// redaction applied to all string metadata fields.
func (m TailoredSkillMeta) RedactedCopy() TailoredSkillMeta {
	return TailoredSkillMeta{
		Name:              prescreens.RedactSecretsInText(m.Name),
		Description:       prescreens.RedactSecretsInText(m.Description),
		Tailored:          m.Tailored,
		Domain:            prescreens.RedactSecretsInText(m.Domain),
		StewardKitVersion: prescreens.RedactSecretsInText(m.StewardKitVersion),
		StackManifestHash: prescreens.RedactSecretsInText(m.StackManifestHash),
		RulesHash:         prescreens.RedactSecretsInText(m.RulesHash),
		GeneratedAt:       prescreens.RedactSecretsInText(m.GeneratedAt),
		PromotedFrom:      prescreens.RedactSecretsInText(m.PromotedFrom),
		PromotedAt:        prescreens.RedactSecretsInText(m.PromotedAt),
	}
}

// MarshalJSON serializes TailoredSkillMeta with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (m TailoredSkillMeta) MarshalJSON() ([]byte, error) {
	type tailoredSkillMetaAlias TailoredSkillMeta
	return prescreens.MarshalJSONNoEscape(tailoredSkillMetaAlias(m.RedactedCopy()))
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

// RedactedCopy returns a copy of TailoredSkillRecord with defense-in-depth
// secret redaction applied across all serialized string fields.
func (r TailoredSkillRecord) RedactedCopy() TailoredSkillRecord {
	return TailoredSkillRecord{
		Domain:    prescreens.RedactSecretsInText(r.Domain),
		Path:      prescreens.RedactSecretsInText(r.Path),
		Storage:   TailoredStorageKind(prescreens.RedactSecretsInText(string(r.Storage))),
		Meta:      r.Meta.RedactedCopy(),
		Freshness: TailoredFreshness(prescreens.RedactSecretsInText(string(r.Freshness))),
		Reason:    prescreens.RedactSecretsInText(r.Reason),
	}
}

// MarshalJSON serializes TailoredSkillRecord with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (r TailoredSkillRecord) MarshalJSON() ([]byte, error) {
	type tailoredSkillRecordAlias TailoredSkillRecord
	return prescreens.MarshalJSONNoEscape(tailoredSkillRecordAlias(r.RedactedCopy()))
}

// TailorStoreOptions configures cache/repo tailored skill store resolution and operations.
type TailorStoreOptions struct {
	RepoRoot         string
	Config           *config.Config
	CacheDirOverride string
	// StorageOverride optionally selects "cache" or "repo". In Global Mode,
	// storage always resolves to "cache" and requesting "repo" fails closed.
	StorageOverride string
	// HomeDir, Env, and Platform optionally override host environment resolution
	// when CacheDirOverride is empty, keeping callers passing HomeDir hermetic.
	HomeDir  string
	Env      map[string]string
	Platform string
	// Now overrides time.Now for deterministic TTL tests.
	Now func() time.Time
}

// TailoredSkillValidationRecord captures a root-confined, Gate A-E validated
// tailored specialist skill loaded from either repo or cache storage.
type TailoredSkillValidationRecord struct {
	Domain    string              `json:"domain"`
	Path      string              `json:"path"`
	Storage   TailoredStorageKind `json:"storage"`
	Meta      TailoredSkillMeta   `json:"meta"`
	Valid     bool                `json:"valid"`
	Freshness TailoredFreshness   `json:"freshness"`
	Reason    string              `json:"reason,omitempty"`
	Errors    []ValidationIssue   `json:"errors"`
	Warnings  []ValidationIssue   `json:"warnings"`
}

// RedactedCopy returns a deep copy of TailoredSkillValidationRecord with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r TailoredSkillValidationRecord) RedactedCopy() TailoredSkillValidationRecord {
	return TailoredSkillValidationRecord{
		Domain:    prescreens.RedactSecretsInText(r.Domain),
		Path:      prescreens.RedactSecretsInText(r.Path),
		Storage:   TailoredStorageKind(prescreens.RedactSecretsInText(string(r.Storage))),
		Meta:      r.Meta.RedactedCopy(),
		Valid:     r.Valid,
		Freshness: TailoredFreshness(prescreens.RedactSecretsInText(string(r.Freshness))),
		Reason:    prescreens.RedactSecretsInText(r.Reason),
		Errors:    redactValidationIssues(r.Errors),
		Warnings:  redactValidationIssues(r.Warnings),
	}
}

// MarshalJSON serializes TailoredSkillValidationRecord with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r TailoredSkillValidationRecord) MarshalJSON() ([]byte, error) {
	type tailoredSkillValidationRecordAlias TailoredSkillValidationRecord
	return prescreens.MarshalJSONNoEscape(tailoredSkillValidationRecordAlias(r.RedactedCopy()))
}

// TailorCacheCleanResult reports outcomes of PruneTailoredCache and ClearTailoredCache.
type TailorCacheCleanResult struct {
	CacheDir       string   `json:"cache_dir"`
	RemovedDomains []string `json:"removed_domains"`
	KeptDomains    []string `json:"kept_domains"`
	Skipped        []string `json:"skipped,omitempty"`
}

// RedactedCopy returns a deep copy of TailorCacheCleanResult with guaranteed
// non-nil RemovedDomains/KeptDomains slices and defense-in-depth secret redaction.
func (r *TailorCacheCleanResult) RedactedCopy() TailorCacheCleanResult {
	if r == nil {
		return TailorCacheCleanResult{
			RemovedDomains: []string{},
			KeptDomains:    []string{},
		}
	}
	return TailorCacheCleanResult{
		CacheDir:       prescreens.RedactSecretsInText(r.CacheDir),
		RemovedDomains: prescreens.RedactStringSlice(r.RemovedDomains),
		KeptDomains:    prescreens.RedactStringSlice(r.KeptDomains),
		Skipped:        redactOptionalStringSlice(r.Skipped),
	}
}

// MarshalJSON serializes TailorCacheCleanResult with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r TailorCacheCleanResult) MarshalJSON() ([]byte, error) {
	type tailorCacheCleanResultAlias TailorCacheCleanResult
	return prescreens.MarshalJSONNoEscape(tailorCacheCleanResultAlias(r.RedactedCopy()))
}

// PromoteTailoredOptions configures PromoteTailoredSkill.
type PromoteTailoredOptions struct {
	Store      TailorStoreOptions
	Domain     string
	SourcePath string   // optional explicit SKILL.md path; when set, validates and derives domain from frontmatter
	Target     string   // "global" or "repo"
	Harnesses  []string // for Target == "global"; defaults to cfg.Harnesses or detected global harnesses
	HomeDir    string
	Env        map[string]string
	Platform   string
	Force      bool
	DryRun     bool
}

// PromoteAction records a single destination action taken (or planned under DryRun).
type PromoteAction struct {
	Harness    string `json:"harness,omitempty"`
	TargetPath string `json:"target_path"`
	Status     string `json:"status"` // "promoted", "would_promote", "overwritten", "would_overwrite"
}

// RedactedCopy returns a copy of PromoteAction with defense-in-depth secret
// redaction applied.
func (a PromoteAction) RedactedCopy() PromoteAction {
	return PromoteAction{
		Harness:    prescreens.RedactSecretsInText(a.Harness),
		TargetPath: prescreens.RedactSecretsInText(a.TargetPath),
		Status:     prescreens.RedactSecretsInText(a.Status),
	}
}

// MarshalJSON serializes PromoteAction with SetEscapeHTML(false) and
// defense-in-depth secret redaction.
func (a PromoteAction) MarshalJSON() ([]byte, error) {
	type promoteActionAlias PromoteAction
	return prescreens.MarshalJSONNoEscape(promoteActionAlias(a.RedactedCopy()))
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

// RedactedCopy returns a deep copy of PromoteTailoredResult with a guaranteed
// non-nil Actions slice and defense-in-depth secret redaction.
func (r *PromoteTailoredResult) RedactedCopy() PromoteTailoredResult {
	if r == nil {
		return PromoteTailoredResult{
			Actions: []PromoteAction{},
		}
	}
	actions := make([]PromoteAction, len(r.Actions))
	for i, a := range r.Actions {
		actions[i] = a.RedactedCopy()
	}
	return PromoteTailoredResult{
		Domain:       prescreens.RedactSecretsInText(r.Domain),
		SourcePath:   prescreens.RedactSecretsInText(r.SourcePath),
		PromotedFrom: prescreens.RedactSecretsInText(r.PromotedFrom),
		Target:       prescreens.RedactSecretsInText(r.Target),
		DryRun:       r.DryRun,
		PromotedAt:   prescreens.RedactSecretsInText(r.PromotedAt),
		Actions:      actions,
	}
}

// MarshalJSON serializes PromoteTailoredResult with SetEscapeHTML(false),
// guaranteed non-nil Actions (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (r PromoteTailoredResult) MarshalJSON() ([]byte, error) {
	type promoteTailoredResultAlias PromoteTailoredResult
	return prescreens.MarshalJSONNoEscape(promoteTailoredResultAlias(r.RedactedCopy()))
}

// ValidateDomainSlug validates and trims a specialist domain slug.
// Requires lowercase `^[a-z0-9][a-z0-9-]{0,63}$` and rejects traversal,
// separators, uppercase, whitespace, control chars, Windows DOS device names,
// and reserved StewardKit managed skill names (`steward-*`).
func ValidateDomainSlug(domain string) (string, error) {
	trimmed := strings.TrimSpace(domain)
	if !domainSlugRE.MatchString(trimmed) {
		return "", newSkillsError(
			"invalid domain slug %q: must match ^[a-z0-9][a-z0-9-]{0,63}$ (lowercase alphanumeric and hyphens only)",
			prescreens.RedactSecretsInText(domain),
		)
	}
	if windowsReservedDomainSlugs[trimmed] {
		return "", newSkillsError("invalid domain slug %q: reserved Windows device name", prescreens.RedactSecretsInText(domain))
	}
	if isReservedManagedSkillName(trimmed) {
		return "", newSkillsError("invalid domain slug %q: reserved StewardKit managed skill name", prescreens.RedactSecretsInText(domain))
	}
	return trimmed, nil
}

func volumeNameForOS(p, goos string) string {
	if goos != "windows" {
		return ""
	}
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return p[:2]
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		rest := p[2:]
		if rest == "" || rest[0] == '\\' || rest[0] == '/' {
			return ""
		}
		i := strings.IndexAny(rest, `/\`)
		if i <= 0 {
			return ""
		}
		afterHost := rest[i+1:]
		if afterHost == "" || afterHost[0] == '\\' || afterHost[0] == '/' {
			return ""
		}
		j := strings.IndexAny(afterHost, `/\`)
		seg1 := rest[:i]
		seg2 := afterHost
		if j >= 0 {
			seg2 = afterHost[:j]
		}
		if (seg1 == "?" || seg1 == ".") && strings.EqualFold(seg2, "UNC") {
			if j < 0 {
				return p
			}
			afterUNC := afterHost[j+1:]
			if afterUNC == "" || afterUNC[0] == '\\' || afterUNC[0] == '/' {
				return p[:2+i+1+j]
			}
			k := strings.IndexAny(afterUNC, `/\`)
			if k <= 0 {
				return p
			}
			afterSrv := afterUNC[k+1:]
			if afterSrv == "" || afterSrv[0] == '\\' || afterSrv[0] == '/' {
				return p[:2+i+1+j+1+k]
			}
			m := strings.IndexAny(afterSrv, `/\`)
			if m < 0 {
				return p
			}
			return p[:2+i+1+j+1+k+1+m]
		}
		if j < 0 {
			return p
		}
		return p[:2+i+1+j]
	}
	return ""
}

// stripTrailingDirMarkers removes trailing path separators and trailing `/.`
// (and `\.` on Windows) components without mutating filesystem roots,
// preventing `os.Lstat("link/")` or `os.Lstat("link/.")` from dereferencing a symlink leaf.
func stripTrailingDirMarkers(raw string) string {
	return stripTrailingDirMarkersForOS(raw, runtime.GOOS)
}

func stripTrailingDirMarkersForOS(raw, goos string) string {
	if raw == "" {
		return raw
	}
	isWin := goos == "windows"
	vol := volumeNameForOS(raw, goos)
	rest := raw[len(vol):]

	isRoot := strings.HasPrefix(rest, "/") || (isWin && strings.HasPrefix(rest, `\`))
	trimCutset := "/"
	if isWin {
		trimCutset = `/\`
	}

	cur := rest
	for {
		trimmed := strings.TrimRight(cur, trimCutset)
		if trimmed == "" {
			if isRoot {
				sep := "/"
				if isWin {
					sep = `\`
				}
				if len(rest) > 0 && (rest[0] == '/' || (isWin && rest[0] == '\\')) {
					sep = rest[:1]
				}
				return vol + sep
			}
			return vol
		}
		if strings.HasSuffix(trimmed, "/.") || (isWin && strings.HasSuffix(trimmed, `\.`)) {
			next := trimmed[:len(trimmed)-2]
			if next == "" {
				if isRoot {
					return vol + trimmed[:1]
				}
				return vol + "."
			}
			cur = next
			continue
		}
		cur = trimmed
		break
	}
	return vol + cur
}

func pathHasDotDotSegment(p string) bool {
	return pathHasDotDotSegmentForOS(p, runtime.GOOS)
}

func pathHasDotDotSegmentForOS(p, goos string) bool {
	isWin := goos == "windows"
	parts := strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || (isWin && r == '\\')
	})
	for _, seg := range parts {
		if seg == ".." {
			return true
		}
	}
	return false
}

func checkSymlinksBeforeDotDot(raw string, label string) error {
	return checkSymlinksBeforeDotDotForOS(raw, label, runtime.GOOS)
}

func checkSymlinksBeforeDotDotForOS(raw, label, goos string) error {
	// Walk raw separators preserving original segments; whenever a ".." segment
	// appears, Lstat the immediately preceding path prefix and pop it so
	// "real/link_to_sub/.." and "real/link_to_sub/sub/../.." fail closed even
	// when link_to_sub points inside the same parent directory.
	isWin := goos == "windows"
	vol := volumeNameForOS(raw, goos)
	rest := raw[len(vol):]
	anchored := ""
	if len(rest) > 0 && (rest[0] == '/' || (isWin && rest[0] == '\\')) {
		anchored = rest[:1]
		if isWin {
			rest = strings.TrimLeft(rest, `/\`)
		} else {
			rest = strings.TrimLeft(rest, "/")
		}
	}
	prefix := vol + anchored
	sepStr := "/"
	if isWin {
		sepStr = `\`
	}
	var built []string
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == '/' || (isWin && r == '\\')
	})
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(built) > 0 && built[len(built)-1] != ".." {
				cand := prefix + strings.Join(built, sepStr)
				if linfo, lerr := os.Lstat(cand); lerr == nil && fsutil.IsInfoSymlinkOrJunction(linfo) {
					return wrapSkillsError(fsutil.ErrSymlinkOrJunction, "%s traverses symlink or junction before '..': %s", label, raw)
				}
				built = built[:len(built)-1]
			} else {
				built = append(built, seg)
			}
			continue
		}
		built = append(built, seg)
	}
	return nil
}

func lstatNonSymlinkDir(path, rawPath, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return wrapSkillsError(err, "unable to inspect %s %q: %v", label, prescreens.RedactSecretsInText(rawPath), err)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) {
		return wrapSkillsError(fsutil.ErrSymlinkOrJunction, "%s must not be a symlink or junction: %s", label, rawPath)
	}
	if !info.IsDir() {
		return newSkillsError("%s is not a directory: %s", label, rawPath)
	}
	return nil
}

// validateDirPathNoSymlinkLeaf checks that rawPath does not resolve through a
// symlink/junction leaf (including `link/`, `link/.`, and `real/link/..` forms)
// and returns the strictly resolved directory path.
func validateDirPathNoSymlinkLeaf(rawPath, label string) (string, error) {
	stripped := stripTrailingDirMarkers(rawPath)
	if err := lstatNonSymlinkDir(stripped, rawPath, label); err != nil {
		return "", err
	}

	resolvedRaw, err := fsutil.ResolveDirStrictCycles(rawPath)
	if err != nil {
		return "", wrapSkillsError(err, "invalid %s %q: %v", label, prescreens.RedactSecretsInText(rawPath), err)
	}

	if pathHasDotDotSegment(rawPath) {
		if err := checkSymlinksBeforeDotDot(rawPath, label); err != nil {
			return "", err
		}
		cleaned := filepath.Clean(stripped)
		if err := lstatNonSymlinkDir(cleaned, rawPath, label); err != nil {
			return "", err
		}
		resolvedClean, cerr := fsutil.ResolveDirStrictCycles(cleaned)
		if cerr != nil {
			return "", wrapSkillsError(cerr, "invalid %s %q: %v", label, prescreens.RedactSecretsInText(rawPath), cerr)
		}
		if canonicalPathKey(resolvedRaw) != canonicalPathKey(resolvedClean) {
			return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "%s traverses symlink or junction via '..': %s", label, rawPath)
		}
	}
	return filepath.Clean(resolvedRaw), nil
}

// openVerifiedDirRoot opens dir via os.OpenRoot after verifying with Lstat that
// dir is a real directory (not a symlink or junction) and confirming via Stat(".")
// + os.SameFile that the opened root matches the Lstat'd directory.
func openVerifiedDirRoot(dir string) (*os.Root, error) {
	stripped := stripTrailingDirMarkers(dir)
	linfo, lerr := os.Lstat(stripped)
	if lerr != nil {
		return nil, lerr
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", dir)
	}
	if !linfo.IsDir() {
		return nil, newSkillsError("path is not a directory: %s", dir)
	}
	rootHandle, err := os.OpenRoot(stripped)
	if err != nil {
		return nil, err
	}
	rootStat, statErr := rootHandle.Stat(".")
	if statErr != nil {
		_ = rootHandle.Close()
		return nil, statErr
	}
	if fsutil.IsInfoSymlinkOrJunction(rootStat) || !rootStat.IsDir() || !os.SameFile(linfo, rootStat) {
		_ = rootHandle.Close()
		return nil, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "directory resolved through symlink or changed during open: %s", dir)
	}
	return rootHandle, nil
}

// openVerifiedSegmentsInRoot opens baseDir via openVerifiedDirRoot and descends
// each path segment one at a time via Lstat + OpenRoot + Stat(".") + os.SameFile,
// rejecting any symlink, junction, or non-directory intermediate or leaf component
// without TOCTOU races. Returns os.ErrNotExist if baseDir or any segment is absent.
func openVerifiedSegmentsInRoot(baseDir string, segments []string) (*os.Root, string, error) {
	strippedBase := stripTrailingDirMarkers(baseDir)
	cur, err := openVerifiedDirRoot(strippedBase)
	if err != nil {
		return nil, "", err
	}
	curPath := strippedBase
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			_ = cur.Close()
			return nil, "", newSkillsError("invalid store path segment %q under %s", prescreens.RedactSecretsInText(seg), prescreens.RedactSecretsInText(baseDir))
		}
		nextPath := filepath.Join(curPath, seg)
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil {
			_ = cur.Close()
			if errors.Is(lerr, os.ErrNotExist) {
				return nil, "", lerr
			}
			return nil, "", wrapSkillsError(lerr, "unable to inspect directory %s: %v", nextPath, lerr)
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			_ = cur.Close()
			return nil, "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory: %s", nextPath)
		}
		if !linfo.IsDir() {
			_ = cur.Close()
			return nil, "", newSkillsError("path is not a directory: %s", nextPath)
		}
		next, oerr := cur.OpenRoot(seg)
		if oerr != nil {
			_ = cur.Close()
			if errors.Is(oerr, os.ErrNotExist) {
				return nil, "", oerr
			}
			return nil, "", wrapSkillsError(oerr, "unable to open directory %s: %v", nextPath, oerr)
		}
		nstat, serr := next.Stat(".")
		if serr != nil {
			_ = next.Close()
			_ = cur.Close()
			return nil, "", wrapSkillsError(serr, "unable to stat directory %s: %v", nextPath, serr)
		}
		if fsutil.IsInfoSymlinkOrJunction(nstat) || !nstat.IsDir() || !os.SameFile(linfo, nstat) {
			_ = next.Close()
			_ = cur.Close()
			return nil, "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "directory resolved through symlink or changed during open: %s", nextPath)
		}
		_ = cur.Close()
		cur = next
		curPath = nextPath
	}
	return cur, curPath, nil
}

func isWindowsPlatformName(plat string) bool {
	return strings.EqualFold(strings.TrimSpace(plat), "windows")
}

func isTrulyAbsoluteEnvPathForOS(raw, plat string) bool {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return false
	}
	if isWindowsPlatformName(plat) {
		if len(raw) >= 3 && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/') {
			return true
		}
		if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") {
			rest := raw[2:]
			if rest == "" || rest[0] == '\\' || rest[0] == '/' {
				return false
			}
			idx := strings.IndexAny(rest, `/\`)
			return idx > 0 && idx+1 < len(rest) && rest[idx+1] != '\\' && rest[idx+1] != '/'
		}
		return false
	}
	return strings.HasPrefix(raw, "/")
}

func equalResolvedPathForOS(a, b, plat string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if isWindowsPlatformName(plat) {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isContainedInResolvedHome(candidate, resolvedHome string) bool {
	if strings.TrimSpace(candidate) == "" || strings.TrimSpace(resolvedHome) == "" {
		return false
	}
	expanded, err := config.ExpandUser(candidate)
	if err != nil {
		return false
	}
	resolvedCand, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		resolvedCand = filepath.Clean(expanded)
	}
	return fsutil.IsWithinRoot(resolvedHome, resolvedCand)
}

func osNativeCacheSubdir(homeDir, plat string) string {
	switch strings.ToLower(strings.TrimSpace(plat)) {
	case "darwin":
		return filepath.Join(homeDir, "Library", "Caches")
	case "windows":
		return filepath.Join(homeDir, "AppData", "Local")
	default:
		return filepath.Join(homeDir, ".cache")
	}
}

// resolveTailorCacheBaseForStore is the single canonical resolver for the external
// tailored-specialist cache base directory across all store operations (read, write,
// validate, list, prune, clear). Mirrors internal/config/paths.go isolation rules:
//   - CacheDirOverride wins when non-empty.
//   - When opts.Env != nil, never consults ambient os.Getenv, os.UserCacheDir, or os.UserHomeDir.
//   - When opts.Env == nil and a custom HomeDir != os.UserHomeDir() is provided, ambient
//     XDG_CACHE_HOME/LOCALAPPDATA pointing outside HomeDir are ignored so --home stays hermetic.
//   - Default host resolution matches os.UserCacheDir() (~/Library/Caches on macOS,
//     %LOCALAPPDATA% on Windows, ~/.cache on Linux) while honoring XDG_CACHE_HOME on non-Windows.
func resolveTailorCacheBaseForStore(opts TailorStoreOptions) (string, error) {
	if rawOverride := strings.TrimSpace(opts.CacheDirOverride); rawOverride != "" {
		return validateCacheBaseDir(rawOverride, "cache directory override")
	}
	plat := strings.ToLower(strings.TrimSpace(opts.Platform))
	if plat == "" {
		plat = runtime.GOOS
	}

	if opts.Env != nil {
		if isWindowsPlatformName(plat) {
			if localApp := strings.TrimSpace(opts.Env["LOCALAPPDATA"]); isTrulyAbsoluteEnvPathForOS(localApp, plat) {
				return validateCacheBaseDir(localApp, "LOCALAPPDATA")
			}
		} else {
			if xdg := strings.TrimSpace(opts.Env["XDG_CACHE_HOME"]); isTrulyAbsoluteEnvPathForOS(xdg, plat) {
				return validateCacheBaseDir(xdg, "XDG_CACHE_HOME")
			}
		}
		homeRaw := strings.TrimSpace(opts.HomeDir)
		if homeRaw == "" {
			if isWindowsPlatformName(plat) {
				homeRaw = strings.TrimSpace(opts.Env["USERPROFILE"])
			}
			if homeRaw == "" {
				homeRaw = strings.TrimSpace(opts.Env["HOME"])
			}
		}
		if homeRaw == "" {
			return "", newSkillsError("unable to determine user cache directory from explicit environment")
		}
		if strings.ContainsRune(homeRaw, 0) {
			return "", newSkillsError("invalid home directory: contains NUL byte")
		}
		if strings.HasPrefix(homeRaw, "~") {
			if homeRaw == "~" || strings.HasPrefix(homeRaw, "~/") || strings.HasPrefix(homeRaw, `~\`) {
				var envHome string
				if isWindowsPlatformName(plat) {
					envHome = strings.TrimSpace(opts.Env["USERPROFILE"])
				}
				if envHome == "" {
					envHome = strings.TrimSpace(opts.Env["HOME"])
				}
				if envHome == "" {
					return "", newSkillsError("unable to expand '~' in home directory %q from explicit environment (HOME/USERPROFILE not set)", prescreens.RedactSecretsInText(homeRaw))
				}
				if homeRaw == "~" {
					homeRaw = envHome
				} else {
					homeRaw = filepath.Join(envHome, homeRaw[2:])
				}
			} else {
				return "", newSkillsError("unsupported tilde user expansion in home directory %q under explicit environment", prescreens.RedactSecretsInText(homeRaw))
			}
		}
		return validateCacheBaseDir(osNativeCacheSubdir(homeRaw, plat), "home cache directory")
	}

	rawRealHome, realHomeErr := os.UserHomeDir()
	var realHome string
	if realHomeErr == nil && strings.TrimSpace(rawRealHome) != "" {
		if resolved, rerr := fsutil.ResolveDirStrictCycles(rawRealHome); rerr == nil {
			realHome = resolved
		} else {
			realHome = filepath.Clean(rawRealHome)
		}
	}

	var (
		homePath   string
		customHome bool
	)
	if rawHome := strings.TrimSpace(opts.HomeDir); rawHome != "" {
		expanded, expErr := config.ExpandUser(rawHome)
		if expErr != nil {
			return "", wrapSkillsError(expErr, "unable to expand home directory %q: %v", prescreens.RedactSecretsInText(rawHome), expErr)
		}
		resolved, rerr := fsutil.ResolveDirStrictCycles(expanded)
		if rerr != nil {
			return "", wrapSkillsError(rerr, "unable to resolve home directory %q: %v", prescreens.RedactSecretsInText(rawHome), rerr)
		}
		homePath = resolved
		customHome = realHome == "" || !equalResolvedPathForOS(homePath, realHome, plat)
	} else {
		homePath = realHome
		customHome = false
	}

	if !customHome {
		if isWindowsPlatformName(plat) {
			if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); isTrulyAbsoluteEnvPathForOS(localApp, plat) {
				return validateCacheBaseDir(localApp, "LOCALAPPDATA")
			}
		} else {
			if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); isTrulyAbsoluteEnvPathForOS(xdg, plat) {
				return validateCacheBaseDir(xdg, "XDG_CACHE_HOME")
			}
		}
		if plat == runtime.GOOS {
			if userCache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(userCache) != "" {
				return validateCacheBaseDir(userCache, "user cache directory")
			}
		}
		if homePath != "" {
			return validateCacheBaseDir(osNativeCacheSubdir(homePath, plat), "home cache directory")
		}
		return "", newSkillsError("unable to determine user cache directory")
	}

	// Custom HomeDir with ambient env: only honor ambient cache env if contained within homePath.
	if isWindowsPlatformName(plat) {
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); isTrulyAbsoluteEnvPathForOS(localApp, plat) && isContainedInResolvedHome(localApp, homePath) {
			return validateCacheBaseDir(localApp, "LOCALAPPDATA")
		}
	} else {
		if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); isTrulyAbsoluteEnvPathForOS(xdg, plat) && isContainedInResolvedHome(xdg, homePath) {
			return validateCacheBaseDir(xdg, "XDG_CACHE_HOME")
		}
	}
	return validateCacheBaseDir(osNativeCacheSubdir(homePath, plat), "home cache directory")
}

// ResolveTailorCacheRoot resolves the base tailored specialist cache directory
// (`<base>/stewardkit/tailored`), honoring overrideCacheDir, then XDG_CACHE_HOME,
// then os.UserCacheDir(), with OS-native home cache fallback. Rejects symlinked
// leaves and dangling/cyclic symlink ancestors cleanly.
func ResolveTailorCacheRoot(overrideCacheDir string) (string, error) {
	return resolveTailorCacheRootForStore(TailorStoreOptions{CacheDirOverride: overrideCacheDir})
}

func resolveTailorCacheBaseWithEnv(overrideCacheDir string, lookupEnv func(string) string) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	if rawOverride := strings.TrimSpace(overrideCacheDir); rawOverride != "" {
		return validateCacheBaseDir(rawOverride, "cache directory override")
	}
	if !isWindowsPlatformName(runtime.GOOS) {
		if xdg := strings.TrimSpace(lookupEnv("XDG_CACHE_HOME")); isTrulyAbsoluteEnvPathForOS(xdg, runtime.GOOS) {
			return validateCacheBaseDir(xdg, "XDG_CACHE_HOME")
		}
	} else {
		if localApp := strings.TrimSpace(lookupEnv("LOCALAPPDATA")); isTrulyAbsoluteEnvPathForOS(localApp, runtime.GOOS) {
			return validateCacheBaseDir(localApp, "LOCALAPPDATA")
		}
	}
	if userCache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(userCache) != "" {
		return validateCacheBaseDir(userCache, "user cache directory")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", wrapSkillsError(err, "unable to determine user cache directory")
	}
	return validateCacheBaseDir(osNativeCacheSubdir(home, runtime.GOOS), "fallback home cache directory")
}

func resolveTailorCacheRootWithEnv(overrideCacheDir string, lookupEnv func(string) string) (string, error) {
	base, err := resolveTailorCacheBaseWithEnv(overrideCacheDir, lookupEnv)
	if err != nil {
		return "", err
	}
	return finishTailoredCacheRoot(base)
}

func validateCacheBaseDir(raw, label string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", newSkillsError("invalid %s: contains NUL byte", label)
	}
	expanded, err := config.ExpandUser(raw)
	if err != nil {
		return "", wrapSkillsError(err, "unable to expand %s %q: %v", label, prescreens.RedactSecretsInText(raw), err)
	}
	return validateDirPathNoSymlinkLeaf(expanded, label)
}

func rejectSymlinkOrNonDirIfExists(p string) error {
	stripped := stripTrailingDirMarkers(p)
	linfo, lerr := os.Lstat(stripped)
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

func validateRepoSpecialistsRelDir(rawRepoDir string) (string, error) {
	repoDir := rawRepoDir
	if strings.TrimSpace(repoDir) == "" {
		repoDir = config.DefaultSpecialistsRepoDir
	}
	specCheck := config.DefaultSpecialistsConfig()
	specCheck.RepoDir = repoDir
	if err := specCheck.Validate(); err != nil {
		return "", wrapSkillsError(err, "invalid specialists.repo_dir: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	return specCheck.RepoDir, nil
}

func splitCleanRelSegments(cleanedRelDir string) []string {
	segs := make([]string, 0, 4)
	for _, seg := range strings.Split(cleanedRelDir, "/") {
		if seg != "" && seg != "." {
			segs = append(segs, seg)
		}
	}
	return segs
}

func resolveRepoSpecialistsComponents(repoRoot string, cfg *config.Config) (resolvedRepo, cleanedRepoDir, contained string, err error) {
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", "", "", newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if cfg == nil || cfg.Mode != config.ModeProject {
		return "", "", "", newSkillsError("repo specialists storage requires Project Mode (.stewardkit.toml); Global Mode uses external cache only")
	}
	cleanedRepoDir, err = validateRepoSpecialistsRelDir(cfg.Specialists.RepoDir)
	if err != nil {
		return "", "", "", err
	}

	expandedRepo, err := config.ExpandUser(strings.TrimSpace(repoRoot))
	if err != nil {
		return "", "", "", wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	resolvedRepo, err = fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", "", "", wrapSkillsError(err, "unable to resolve repository directory %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	info, statErr := os.Stat(resolvedRepo)
	if statErr != nil || !info.IsDir() {
		return "", "", "", newSkillsError("repository path is not an accessible directory: %s", repoRoot)
	}

	contained, err = fsutil.EnsureContained(resolvedRepo, cleanedRepoDir)
	if err != nil {
		return "", "", "", wrapSkillsError(err, "specialists.repo_dir containment check failed: %v", err)
	}
	return resolvedRepo, cleanedRepoDir, contained, nil
}

// ResolveRepoSpecialistsDir resolves and validates `<repo>/<specialists.repo_dir>`.
// Fails closed outside Project Mode (Global Mode always uses external cache only;
// Excluded Mode fails closed) and rejects path escapes or symlink/junction segments inside repoRoot.
func ResolveRepoSpecialistsDir(repoRoot string, cfg *config.Config) (string, error) {
	resolvedRepo, cleanedRepoDir, contained, err := resolveRepoSpecialistsComponents(repoRoot, cfg)
	if err != nil {
		return "", err
	}
	// Verify every existing segment from resolvedRepo through cleanedRepoDir is a real dir (no symlinks/junctions).
	cur := resolvedRepo
	for _, seg := range strings.Split(cleanedRepoDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := rejectSymlinkOrNonDirIfExists(cur); err != nil {
			return "", err
		}
	}
	return contained, nil
}

func openVerifiedRepoStoreRoot(repoRoot string, cfg *config.Config) (*os.Root, string, error) {
	resolvedRepo, cleanedRepoDir, _, err := resolveRepoSpecialistsComponents(repoRoot, cfg)
	if err != nil {
		return nil, "", err
	}
	return openVerifiedSegmentsInRoot(resolvedRepo, splitCleanRelSegments(cleanedRepoDir))
}

func openVerifiedCacheStoreRoot(opts TailorStoreOptions) (*os.Root, string, error) {
	cacheBase, err := resolveTailorCacheBaseForStore(opts)
	if err != nil {
		return nil, "", err
	}
	cacheID, err := RepoCacheID(opts.RepoRoot)
	if err != nil {
		return nil, "", err
	}
	return openVerifiedSegmentsInRoot(cacheBase, []string{"stewardkit", "tailored", cacheID})
}

func openVerifiedActiveStoreRoot(opts TailorStoreOptions) (*os.Root, string, TailoredStorageKind, error) {
	kind, err := resolveEffectiveStorage(opts)
	if err != nil {
		return nil, "", "", err
	}
	if kind == TailoredStorageRepo {
		rootHandle, dir, oerr := openVerifiedRepoStoreRoot(opts.RepoRoot, opts.Config)
		return rootHandle, dir, TailoredStorageRepo, oerr
	}
	rootHandle, dir, oerr := openVerifiedCacheStoreRoot(opts)
	return rootHandle, dir, TailoredStorageCache, oerr
}

// TailoredStoreHasEntries reports whether the repository's active tailored store
// directory exists and contains at least one entry, without inspecting manifests
// or reading SKILL.md files. Returns (true, err) on symlink/containment errors so
// callers can surface fail-closed diagnostics.
func TailoredStoreHasEntries(opts TailorStoreOptions) (bool, error) {
	rootHandle, _, _, err := openVerifiedActiveStoreRoot(opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	defer rootHandle.Close()

	dirFile, err := rootHandle.Open(".")
	if err != nil {
		return true, err
	}
	defer dirFile.Close()
	entries, rerr := dirFile.ReadDir(1)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return true, rerr
	}
	return len(entries) > 0, nil
}

func resolveEffectiveStorage(opts TailorStoreOptions) (TailoredStorageKind, error) {
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return "", newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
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
		return "", newSkillsError("invalid specialists storage %q: must be 'cache' or 'repo'", prescreens.RedactSecretsInText(requested))
	}
}

func resolveTailorCacheRootForStore(opts TailorStoreOptions) (string, error) {
	base, err := resolveTailorCacheBaseForStore(opts)
	if err != nil {
		return "", err
	}
	return finishTailoredCacheRoot(base)
}

func finishTailoredCacheRoot(base string) (string, error) {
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
	cacheRoot, err := resolveTailorCacheRootForStore(opts)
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

// ExceedsAgeDays reports whether now is strictly more than maxDays*24h after gen,
// using int64 Unix seconds + nanosecond borrow to avoid time.Duration (~292y) overflow.
func ExceedsAgeDays(now, gen time.Time, maxDays int) bool {
	if maxDays <= 0 || !now.After(gen) {
		return false
	}
	dSec := now.Unix() - gen.Unix()
	dNsec := now.Nanosecond() - gen.Nanosecond()
	if dNsec < 0 {
		dSec--
		dNsec += 1_000_000_000
	}
	days := dSec / 86400
	remSec := dSec % 86400
	if days > int64(maxDays) {
		return true
	}
	return days == int64(maxDays) && (remSec > 0 || dNsec > 0)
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
	finish := func(m TailoredSkillMeta, freshness TailoredFreshness, reason string) (TailoredSkillMeta, TailoredFreshness, string) {
		return sanitizeTailoredMeta(m), freshness, sanitizeFact(reason)
	}

	fm := ParseFrontmatter(text)
	if fm == nil {
		return finish(TailoredSkillMeta{}, FreshnessInvalid, "missing or malformed YAML frontmatter")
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
		return finish(meta, FreshnessInvalid, "missing required frontmatter field 'name'")
	}
	if !meta.Tailored {
		return finish(meta, FreshnessInvalid, "frontmatter 'tailored' must be true")
	}
	slug, slugErr := ValidateDomainSlug(domainRaw)
	if slugErr != nil {
		return finish(meta, FreshnessInvalid, fmt.Sprintf("invalid frontmatter 'domain': %v", slugErr))
	}
	meta.Domain = slug
	if expectedDomain != "" && slug != expectedDomain {
		return finish(meta, FreshnessInvalid, fmt.Sprintf("frontmatter domain %q does not match expected domain %q", prescreens.RedactSecretsInText(slug), prescreens.RedactSecretsInText(expectedDomain)))
	}
	if ver == "" {
		return finish(meta, FreshnessInvalid, "missing required frontmatter field 'stewardkit_version'")
	}
	if stackHash == "" {
		return finish(meta, FreshnessInvalid, "missing required frontmatter field 'stack_manifest_hash'")
	}
	if rulesHash == "" {
		return finish(meta, FreshnessInvalid, "missing required frontmatter field 'rules_hash'")
	}
	if genRaw == "" {
		return finish(meta, FreshnessInvalid, "missing required frontmatter field 'generated_at'")
	}
	genTime, err := time.Parse(time.RFC3339Nano, genRaw)
	if err != nil {
		return finish(meta, FreshnessInvalid, fmt.Sprintf("invalid RFC3339 'generated_at' timestamp %q", prescreens.RedactSecretsInText(genRaw)))
	}

	if live.StewardKitVersion != "" && meta.StewardKitVersion != live.StewardKitVersion {
		return finish(meta, FreshnessStaleVersion, fmt.Sprintf(
			"stewardkit_version mismatch (skill=%s, live=%s)",
			meta.StewardKitVersion,
			live.StewardKitVersion,
		))
	}
	if live.StackManifestHash != "" && meta.StackManifestHash != live.StackManifestHash {
		return finish(meta, FreshnessStaleFingerprint, "stack_manifest_hash changed")
	}
	if live.RulesHash != "" && meta.RulesHash != live.RulesHash {
		return finish(meta, FreshnessStaleFingerprint, "rules_hash changed")
	}
	if ttlDays > 0 && ExceedsAgeDays(resolveClock(now), genTime, ttlDays) {
		return finish(meta, FreshnessStaleTTL, fmt.Sprintf("exceeded ttl_days (%d)", ttlDays))
	}

	return finish(meta, FreshnessFresh, "")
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
	keepContent bool,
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
	if keepContent {
		rec.Content = text
	}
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
	rootHandle, storeDir, kind, err := openVerifiedActiveStoreRoot(opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TailoredSkillRecord{}, false, nil
		}
		return TailoredSkillRecord{}, false, wrapSkillsError(err, "unable to open store directory: %v", err)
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
		true,
	)
	return rec, exists, nil
}

func makeInvalidValidationRecord(domain, skillPath string, storage TailoredStorageKind, code, msg string) *TailoredSkillValidationRecord {
	safeMsg := sanitizeFact(msg)
	return &TailoredSkillValidationRecord{
		Domain:    domain,
		Path:      skillPath,
		Storage:   storage,
		Valid:     false,
		Freshness: FreshnessInvalid,
		Reason:    safeMsg,
		Errors: []ValidationIssue{
			{Code: code, Message: safeMsg},
		},
		Warnings: []ValidationIssue{},
	}
}

func validateTailoredSkillInOpenRoot(
	ctx context.Context,
	rootHandle *os.Root,
	storeDir string,
	domain string,
	kind TailoredStorageKind,
	opts TailorStoreOptions,
	pkt *RepoContextPacket,
) (*TailoredSkillValidationRecord, bool) {
	skillPath := filepath.Join(storeDir, domain, "SKILL.md")
	dirInfo, dirErr := rootHandle.Lstat(domain)
	if dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			return nil, false
		}
		return makeInvalidValidationRecord(domain, skillPath, kind, "store_read_error", fmt.Sprintf("unable to inspect domain directory: %v", dirErr)), true
	}
	if fsutil.IsInfoSymlinkOrJunction(dirInfo) {
		return makeInvalidValidationRecord(domain, skillPath, kind, "symlink_rejected", "refusing symlink or junction domain directory"), true
	}
	if !dirInfo.IsDir() {
		return nil, false
	}

	relSkill := path.Join(domain, "SKILL.md")
	fileInfo, fileErr := rootHandle.Lstat(relSkill)
	if fileErr != nil {
		if errors.Is(fileErr, os.ErrNotExist) {
			return nil, false
		}
		return makeInvalidValidationRecord(domain, skillPath, kind, "store_read_error", fmt.Sprintf("unable to inspect SKILL.md: %v", fileErr)), true
	}
	if fsutil.IsInfoSymlinkOrJunction(fileInfo) {
		return makeInvalidValidationRecord(domain, skillPath, kind, "symlink_rejected", "refusing symlink or junction SKILL.md"), true
	}
	if !fileInfo.Mode().IsRegular() {
		return makeInvalidValidationRecord(domain, skillPath, kind, "non_regular_file", "refusing non-regular SKILL.md"), true
	}
	if fileInfo.Size() > MaxSkillReadBytes {
		return makeInvalidValidationRecord(domain, skillPath, kind, "file_too_large", fmt.Sprintf("SKILL.md exceeds maximum size of %d bytes", MaxSkillReadBytes)), true
	}

	text, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, relSkill, skillPath, MaxSkillReadBytes)
	if readErr != nil {
		return makeInvalidValidationRecord(domain, skillPath, kind, "store_read_error", fmt.Sprintf("unable to read SKILL.md: %v", readErr)), true
	}

	valRes, valErr := ValidateTailoredSkillContent(ctx, skillPath, text, ValidateTailoredOptions{
		Domain:  domain,
		Config:  opts.Config,
		Context: pkt,
		Now:     opts.Now,
	})
	if valErr != nil {
		return makeInvalidValidationRecord(domain, skillPath, kind, "validation_error", valErr.Error()), true
	}

	rec := &TailoredSkillValidationRecord{
		Domain:    domain,
		Path:      skillPath,
		Storage:   kind,
		Meta:      valRes.Meta,
		Valid:     valRes.OK,
		Freshness: valRes.Freshness,
		Errors:    valRes.Errors,
		Warnings:  valRes.Warnings,
	}
	if !valRes.OK {
		rec.Freshness = FreshnessInvalid
		if len(valRes.Errors) > 0 {
			rec.Reason = valRes.Errors[0].Message
		} else {
			rec.Reason = "tailored skill failed validation"
		}
	} else {
		if rec.Freshness == "" {
			rec.Freshness = FreshnessFresh
		}
		if rec.Freshness != FreshnessFresh {
			for _, w := range valRes.Warnings {
				if w.Code == "stale_tailored_skill" || strings.HasPrefix(w.Code, "stale_") {
					rec.Reason = w.Message
					break
				}
			}
			if rec.Reason == "" {
				rec.Reason = string(rec.Freshness)
			}
		}
	}
	return rec, true
}

func isStoreContainmentOrSymlinkErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "symlink") ||
		strings.Contains(msg, "junction") ||
		strings.Contains(msg, "containment") ||
		strings.Contains(msg, "not a directory")
}

// ValidateTailoredSkillInStore loads a single domain's tailored SKILL.md via
// root-confined os.Root inspection (never following symlinks/junctions) and
// runs full Gate A-E validation against pkt.
// Returns (nil, false, nil) when the store or domain skill does not exist.
// Fails closed with an invalid record (exists=true, Valid=false) if the store
// directory, domain directory, or SKILL.md is a symlink/junction, oversized,
// unreadable, or fails any Gate A-E validation check.
func ValidateTailoredSkillInStore(
	ctx context.Context,
	opts TailorStoreOptions,
	domain string,
	pkt *RepoContextPacket,
) (*TailoredSkillValidationRecord, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, false, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	slug, err := ValidateDomainSlug(domain)
	if err != nil {
		return nil, false, err
	}
	kind, err := resolveEffectiveStorage(opts)
	if err != nil {
		return nil, false, err
	}
	rootHandle, storeDir, _, err := openVerifiedActiveStoreRoot(opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if isStoreContainmentOrSymlinkErr(err) {
			return makeInvalidValidationRecord(slug, "", kind, "store_security_violation", err.Error()), true, nil
		}
		return nil, false, err
	}
	defer rootHandle.Close()

	rec, exists := validateTailoredSkillInOpenRoot(ctx, rootHandle, storeDir, slug, kind, opts, pkt)
	return rec, exists, nil
}

// ValidateAllTailoredSkillsInStore validates all tailored skills in the
// repository's active store via os.Root confinement + Gate A-E validation.
// Never creates directories on read and never follows symlinks/junctions.
func ValidateAllTailoredSkillsInStore(
	ctx context.Context,
	opts TailorStoreOptions,
	pkt *RepoContextPacket,
) ([]TailoredSkillValidationRecord, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	kind, err := resolveEffectiveStorage(opts)
	if err != nil {
		return nil, nil, err
	}
	rootHandle, storeDir, _, err := openVerifiedActiveStoreRoot(opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []TailoredSkillValidationRecord{}, []string{}, nil
		}
		if isStoreContainmentOrSymlinkErr(err) {
			rec := makeInvalidValidationRecord("(store)", "", kind, "store_security_violation", err.Error())
			return []TailoredSkillValidationRecord{*rec}, []string{}, nil
		}
		return nil, nil, err
	}
	defer rootHandle.Close()

	slugs, warnings, err := readStoreDomainSlugsInOpenRoot(rootHandle, storeDir)
	if err != nil {
		return nil, nil, err
	}

	records := make([]TailoredSkillValidationRecord, 0, len(slugs))
	for _, name := range slugs {
		if rec, exists := validateTailoredSkillInOpenRoot(ctx, rootHandle, storeDir, name, kind, opts, pkt); exists && rec != nil {
			records = append(records, *rec)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].Domain < records[j].Domain
	})
	return records, warnings, nil
}

func readStoreDomainSlugsInOpenRoot(rootHandle *os.Root, storeDir string) ([]string, []string, error) {
	dirFile, err := rootHandle.Open(".")
	if err != nil {
		return nil, nil, wrapSkillsError(err, "unable to list store directory %s: %v", storeDir, err)
	}
	defer dirFile.Close()

	entries, readErr := dirFile.ReadDir(maxStoreDirEntries + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, nil, wrapSkillsError(readErr, "unable to list store directory %s: %v", storeDir, readErr)
	}

	warnings := make([]string, 0)
	if len(entries) > maxStoreDirEntries {
		entries = entries[:maxStoreDirEntries]
		warnings = append(warnings, fmt.Sprintf("store directory %s exceeds %d entries; listing truncated", storeDir, maxStoreDirEntries))
	}

	slugs := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if slug, err := ValidateDomainSlug(name); err != nil || slug != name {
			continue
		}
		slugs = append(slugs, name)
	}
	sort.Strings(slugs)
	return slugs, warnings, nil
}

// ListTailoredSkills lists and evaluates all tailored skills in the repository's active store.
// Never creates directories on read and never follows symlinks/junctions.
func ListTailoredSkills(opts TailorStoreOptions, live TailorFingerprint) ([]TailoredSkillRecord, error) {
	records, _, err := ListTailoredSkillsWithWarnings(opts, live)
	return records, err
}

// ListTailoredSkillsWithWarnings lists and evaluates tailored skills in the active store
// bounded to maxStoreDirEntries, returning any truncation warnings alongside records.
// Does not retain raw file Content on listed records to bound heap memory.
func ListTailoredSkillsWithWarnings(opts TailorStoreOptions, live TailorFingerprint) ([]TailoredSkillRecord, []string, error) {
	rootHandle, storeDir, kind, err := openVerifiedActiveStoreRoot(opts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []TailoredSkillRecord{}, []string{}, nil
		}
		return nil, nil, wrapSkillsError(err, "unable to open store directory: %v", err)
	}
	defer rootHandle.Close()

	slugs, warnings, err := readStoreDomainSlugsInOpenRoot(rootHandle, storeDir)
	if err != nil {
		return nil, nil, err
	}

	ttlDays := effectiveTTLDays(opts.Config)
	records := make([]TailoredSkillRecord, 0, len(slugs))
	for _, name := range slugs {
		if rec, exists := inspectTailoredSkillInOpenRoot(rootHandle, storeDir, name, live, ttlDays, kind, opts.Now, false); exists {
			records = append(records, rec)
		}
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].Domain < records[j].Domain
	})
	return records, warnings, nil
}

// ensureDirSegmentsInRoot creates each path segment inside baseDir one segment
// at a time using verified os.Root, rejecting any symlink, junction, or non-directory component.
func ensureDirSegmentsInRoot(baseDir string, segments []string, perm os.FileMode) (string, error) {
	strippedBase := stripTrailingDirMarkers(baseDir)
	if linfo, lerr := os.Lstat(strippedBase); lerr == nil {
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return "", wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction base directory: %s", baseDir)
		}
		if !linfo.IsDir() {
			return "", newSkillsError("base path is not a directory: %s", baseDir)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if err := os.MkdirAll(strippedBase, perm); err != nil {
			return "", wrapSkillsError(err, "unable to create base directory %s: %v", baseDir, err)
		}
	} else {
		return "", wrapSkillsError(lerr, "unable to inspect base directory %s: %v", baseDir, lerr)
	}

	rootHandle, err := openVerifiedDirRoot(strippedBase)
	if err != nil {
		return "", wrapSkillsError(err, "unable to open base directory %s: %v", baseDir, err)
	}
	defer rootHandle.Close()

	curParts := make([]string, 0, len(segments))
	for _, seg := range segments {
		curParts = append(curParts, seg)
		relSlash := strings.Join(curParts, "/")
		fullPath := filepath.Join(strippedBase, filepath.FromSlash(relSlash))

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
	return filepath.Join(append([]string{strippedBase}, segments...)...), nil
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
			return "", wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(opts.RepoRoot), err)
		}
		resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
		if err != nil {
			return "", wrapSkillsError(err, "unable to resolve repository root %q: %v", prescreens.RedactSecretsInText(opts.RepoRoot), err)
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
	cacheBase, err := resolveTailorCacheBaseForStore(opts)
	if err != nil {
		return "", err
	}
	cacheID, err := RepoCacheID(opts.RepoRoot)
	if err != nil {
		return "", err
	}
	if _, err := finishTailoredCacheRoot(cacheBase); err != nil {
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

func verifyExistingRepoDir(repoRoot string) error {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return newSkillsError("repository root must be a non-empty valid path")
	}
	expanded, err := config.ExpandUser(trimmed)
	if err != nil {
		return wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	resolved, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return wrapSkillsError(err, "unable to resolve repository directory %q: %v", prescreens.RedactSecretsInText(repoRoot), err)
	}
	info, statErr := os.Stat(resolved)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return newSkillsError("repository directory does not exist: %s", repoRoot)
		}
		return wrapSkillsError(statErr, "unable to inspect repository directory %q: %v", prescreens.RedactSecretsInText(repoRoot), statErr)
	}
	if !info.IsDir() {
		return newSkillsError("repository path is not a directory: %s", resolved)
	}
	return nil
}

func cleanTailoredCache(opts TailorStoreOptions, live *TailorFingerprint, clearAll bool) (*TailorCacheCleanResult, error) {
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := verifyExistingRepoDir(opts.RepoRoot); err != nil {
		return nil, err
	}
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

	rootHandle, _, err := openVerifiedCacheStoreRoot(cacheOpts)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return nil, wrapSkillsError(err, "unable to open cache directory %s: %v", cacheDir, err)
	}
	defer rootHandle.Close()

	dirFile, err := rootHandle.Open(".")
	if err != nil {
		return nil, wrapSkillsError(err, "unable to list cache directory %s: %v", cacheDir, err)
	}
	entries, readErr := dirFile.ReadDir(maxStoreDirEntries + 1)
	_ = dirFile.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, wrapSkillsError(readErr, "unable to list cache directory %s: %v", cacheDir, readErr)
	}
	if len(entries) > maxStoreDirEntries {
		entries = entries[:maxStoreDirEntries]
		res.Skipped = append(res.Skipped, fmt.Sprintf("cache directory %s exceeds %d entries; cleanup truncated", cacheDir, maxStoreDirEntries))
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
		if slug, err := ValidateDomainSlug(name); err != nil || slug != name {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: invalid domain directory", name))
			continue
		}

		relSkill := path.Join(name, "SKILL.md")
		finfo, ferr := rootHandle.Lstat(relSkill)
		if ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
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
			rec, _ := inspectTailoredSkillInOpenRoot(rootHandle, cacheDir, name, *live, ttlDays, TailoredStorageCache, opts.Now, false)
			if rec.Freshness == FreshnessFresh {
				res.KeptDomains = append(res.KeptDomains, name)
				continue
			}
		}

		if rmErr := rootHandle.Remove(relSkill); rmErr != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: remove SKILL.md failed: %v", name, rmErr))
			continue
		}
		_ = rootHandle.Remove(name)
		res.RemovedDomains = append(res.RemovedDomains, name)
	}

	sort.Strings(res.RemovedDomains)
	sort.Strings(res.KeptDomains)
	sort.Strings(res.Skipped)

	// Close root handle before attempting safe parent-rooted removal of empty cacheDir (Windows-safe).
	_ = rootHandle.Close()
	if cacheBase, bErr := resolveTailorCacheBaseForStore(cacheOpts); bErr == nil {
		if parentRoot, _, pErr := openVerifiedSegmentsInRoot(cacheBase, []string{"stewardkit", "tailored"}); pErr == nil {
			base := filepath.Base(cacheDir)
			if info, lErr := parentRoot.Lstat(base); lErr == nil && !fsutil.IsInfoSymlinkOrJunction(info) && info.IsDir() {
				_ = parentRoot.Remove(base)
			}
			_ = parentRoot.Close()
		}
	}
	return res, nil
}

// PromoteTailoredSkill promotes a tailored skill to either:
//   - "global": user-level harness skills directories (stamping promoted_from & promoted_at)
//   - "repo":   Project Mode `<repo>/<specialists.repo_dir>/<domain>/SKILL.md` (fails closed in Global Mode)
//
// Refuses to overwrite existing destinations unless Force is true.
// When DryRun is true, performs all validations and returns planned actions with zero mutations.
func PromoteTailoredSkill(opts PromoteTailoredOptions) (*PromoteTailoredResult, error) {
	if opts.Store.Config != nil && opts.Store.Config.Mode == config.ModeExcluded {
		return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if strings.TrimSpace(opts.Store.RepoRoot) != "" {
		if err := verifyExistingRepoDir(opts.Store.RepoRoot); err != nil {
			return nil, err
		}
		if opts.Store.Config == nil {
			loaded, loadErr := config.Load(context.Background(), opts.Store.RepoRoot, config.LoadOptions{
				HomeDir:  opts.HomeDir,
				Env:      opts.Env,
				Platform: opts.Platform,
			})
			if loadErr != nil {
				return nil, loadErr
			}
			opts.Store.Config = loaded
		}
		if opts.Store.Config != nil && opts.Store.Config.Mode == config.ModeExcluded {
			return nil, newSkillsError("directory is excluded by user config (projectless.exclude_paths)")
		}
	}
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	if target != "global" && target != "repo" {
		return nil, newSkillsError("promote target must be 'global' or 'repo' (got %q)", prescreens.RedactSecretsInText(opts.Target))
	}

	if target == "repo" {
		if opts.Store.Config == nil || opts.Store.Config.Mode != config.ModeProject {
			return nil, newSkillsError("cannot promote tailored skill to 'repo' outside Project Mode (.stewardkit.toml)")
		}
	}

	var (
		slug         string
		srcPath      string
		srcContent   string
		promotedFrom string
	)

	if strings.TrimSpace(opts.SourcePath) != "" {
		expectedSlug := ""
		if strings.TrimSpace(opts.Domain) != "" {
			var err error
			expectedSlug, err = ValidateDomainSlug(opts.Domain)
			if err != nil {
				return nil, err
			}
		}
		var readErr error
		srcPath, srcContent, readErr = readVerifiedRegularSkillFile(opts.SourcePath)
		if readErr != nil {
			return nil, readErr
		}
		valRes, valErr := ValidateTailoredSkillContent(context.Background(), srcPath, srcContent, ValidateTailoredOptions{
			Domain: expectedSlug,
			Now:    opts.Store.Now,
		})
		if valErr != nil {
			return nil, valErr
		}
		if !valRes.OK {
			return nil, formatPromotionValidationError(srcPath, valRes)
		}
		slug = valRes.Meta.Domain
		promotedFrom = deriveFilePromotedFrom(srcPath, opts.Store.RepoRoot, slug)
	} else {
		var err error
		slug, err = ValidateDomainSlug(opts.Domain)
		if err != nil {
			return nil, err
		}

		// Locate source tailored skill safely, propagating hermetic home/env/platform settings.
		srcStoreOpts := opts.Store
		if srcStoreOpts.HomeDir == "" {
			srcStoreOpts.HomeDir = opts.HomeDir
		}
		if srcStoreOpts.Env == nil {
			srcStoreOpts.Env = opts.Env
		}
		if srcStoreOpts.Platform == "" {
			srcStoreOpts.Platform = opts.Platform
		}
		if target == "repo" {
			srcStoreOpts.StorageOverride = string(TailoredStorageCache)
		}
		srcPath, _, srcContent, promotedFrom, err = loadPromotionSource(srcStoreOpts, slug, target)
		if err != nil {
			return nil, err
		}

		// Mandatory fail-closed validation before promotion (structural, depth, reserved-name, secret, anti-poisoning).
		valRes, valErr := ValidateTailoredSkillContent(context.Background(), srcPath, srcContent, ValidateTailoredOptions{
			Domain: slug,
			Now:    opts.Store.Now,
		})
		if valErr != nil {
			return nil, valErr
		}
		if !valRes.OK {
			return nil, formatPromotionValidationError(srcPath, valRes)
		}
	}

	if target == "global" {
		if err := validatePromotedGlobalFrontmatterName(srcContent); err != nil {
			return nil, err
		}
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
			return nil, wrapSkillsError(err, "unable to expand repository root %q: %v", prescreens.RedactSecretsInText(opts.Store.RepoRoot), err)
		}
		resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
		if err != nil {
			return nil, wrapSkillsError(err, "unable to resolve repository root %q: %v", prescreens.RedactSecretsInText(opts.Store.RepoRoot), err)
		}
		relRepoDir, err := filepath.Rel(resolvedRepo, repoDirPath)
		if err != nil {
			return nil, wrapSkillsError(err, "unable to compute relative repo specialists dir: %v", err)
		}
		relRepoSlash := filepath.ToSlash(relRepoDir)

		// Preflight <relRepoDir>, <relRepoDir>/<slug>, and <relRepoDir>/<slug>/SKILL.md
		// strictly inside a verified os.Root handle in BOTH DryRun and live modes.
		repoRootHandle, err := openVerifiedDirRoot(resolvedRepo)
		if err != nil {
			return nil, wrapSkillsError(err, "unable to open verified repository root %s: %v", resolvedRepo, err)
		}
		exists, preErr := preflightRepoPromoteInRoot(repoRootHandle, resolvedRepo, relRepoSlash, slug, opts.Force)
		_ = repoRootHandle.Close()
		if preErr != nil {
			return nil, preErr
		}

		destPath := filepath.Join(repoDirPath, slug, "SKILL.md")
		action := PromoteAction{
			TargetPath: destPath,
			Status:     promoteStatus(exists, opts.DryRun),
		}
		if !opts.DryRun {
			relTarget := path.Join(relRepoSlash, slug, "SKILL.md")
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
		resolvedSdir, resErr := validateDirPathNoSymlinkLeaf(sdir, "harness skills directory")
		if resErr != nil {
			return nil, resErr
		}
		key := canonicalPathKey(resolvedSdir)
		if seenDirs[key] {
			continue
		}
		seenDirs[key] = true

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
	for _, d := range dests {
		if !opts.DryRun {
			if err := os.MkdirAll(d.skillDir, tailoredRepoDirPerm); err != nil {
				return nil, wrapSkillsError(err, "unable to create harness skills directory %s: %v", d.skillDir, err)
			}
			// Re-verify opened harness root after MkdirAll before atomic write.
			verifiedRoot, vErr := openVerifiedDirRoot(d.skillDir)
			if vErr != nil {
				return nil, wrapSkillsError(vErr, "unable to verify harness skills directory %s: %v", d.skillDir, vErr)
			}
			_ = verifiedRoot.Close()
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

func preflightRepoPromoteInRoot(
	repoRoot *os.Root,
	resolvedRepo string,
	relRepoSlash string,
	slug string,
	force bool,
) (bool, error) {
	// Walk every existing segment of relRepoSlash inside repoRoot first.
	parts := strings.Split(relRepoSlash, "/")
	cur := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		cur = append(cur, seg)
		relSeg := strings.Join(cur, "/")
		fullSeg := filepath.Join(resolvedRepo, filepath.FromSlash(relSeg))
		info, lerr := repoRoot.Lstat(relSeg)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return false, nil
			}
			return false, wrapSkillsError(lerr, "unable to inspect repo specialists path %s: %v", fullSeg, lerr)
		}
		if fsutil.IsInfoSymlinkOrJunction(info) {
			return false, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction directory in repo store: %s", fullSeg)
		}
		if !info.IsDir() {
			return false, newSkillsError("repo specialists path is not a directory: %s", fullSeg)
		}
	}

	// Inspect <relRepoDir>/<slug> BEFORE touching SKILL.md.
	relDomain := path.Join(relRepoSlash, slug)
	fullDomain := filepath.Join(resolvedRepo, filepath.FromSlash(relDomain))
	domInfo, domErr := repoRoot.Lstat(relDomain)
	if domErr != nil {
		if errors.Is(domErr, os.ErrNotExist) {
			return false, nil
		}
		return false, wrapSkillsError(domErr, "unable to inspect repo specialist domain %s: %v", fullDomain, domErr)
	}
	if fsutil.IsInfoSymlinkOrJunction(domInfo) {
		return false, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing symlink or junction domain directory in repo store: %s", fullDomain)
	}
	if !domInfo.IsDir() {
		return false, newSkillsError("repo specialist domain path is not a directory: %s", fullDomain)
	}

	// Inspect <relRepoDir>/<slug>/SKILL.md inside repoRoot.
	relSkill := path.Join(relDomain, "SKILL.md")
	fullSkill := filepath.Join(resolvedRepo, filepath.FromSlash(relSkill))
	skillInfo, skillErr := repoRoot.Lstat(relSkill)
	if skillErr != nil {
		if errors.Is(skillErr, os.ErrNotExist) {
			return false, nil
		}
		return false, wrapSkillsError(skillErr, "unable to inspect promotion target %s: %v", fullSkill, skillErr)
	}
	if fsutil.IsInfoSymlinkOrJunction(skillInfo) {
		return true, wrapSkillsError(fsutil.ErrSymlinkOrJunction, "refusing to overwrite symlink or junction target: %s", fullSkill)
	}
	if !skillInfo.Mode().IsRegular() {
		return true, wrapSkillsError(fsutil.ErrNotRegularFile, "refusing to overwrite non-regular target: %s", fullSkill)
	}
	if !force {
		return true, newSkillsError("promotion target already exists: %s (pass --force to overwrite)", fullSkill)
	}
	return true, nil
}

func loadPromotionSource(
	storeOpts TailorStoreOptions,
	slug string,
	target string,
) (srcPath string, srcKind TailoredStorageKind, content string, promotedFrom string, err error) {
	tryLoad := func(o TailorStoreOptions) (string, TailoredStorageKind, string, bool, error) {
		rootHandle, storeDir, kind, oerr := openVerifiedActiveStoreRoot(o)
		if oerr != nil {
			if errors.Is(oerr, os.ErrNotExist) {
				return "", kind, "", false, nil
			}
			return "", kind, "", false, wrapSkillsError(oerr, "unable to open store directory: %v", oerr)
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
		fallback := storeOpts
		fallback.StorageOverride = string(TailoredStorageCache)
		p, kind, text, found, lerr = tryLoad(fallback)
		if lerr != nil {
			return "", "", "", "", lerr
		}
	}
	if !found {
		return "", "", "", "", newSkillsError("tailored skill for domain %q not found in %s store", prescreens.RedactSecretsInText(slug), kind)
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
	if opts.Harnesses != nil {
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
// inside a valid YAML frontmatter block using YAML-1.2/JSON-safe quoting, cleanly
// skipping multiline/block-scalar continuation lines and deduplicating repeated keys.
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

	fromLine := "promoted_from: " + quoteYAMLString(promotedFrom)
	atLine := "promoted_at: " + quoteYAMLString(promotedAt)

	fmLines := make([]string, 0, endIdx+2)
	replacedFrom := false
	replacedAt := false
	skipContinuation := false

	for i := 1; i < endIdx; i++ {
		raw := lines[i]
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		if skipContinuation {
			if isIndented || strings.TrimSpace(raw) == "" {
				continue
			}
			skipContinuation = false
		}
		if !isIndented {
			if colon := strings.IndexByte(raw, ':'); colon > 0 {
				key := strings.TrimSpace(raw[:colon])
				if strings.EqualFold(key, "promoted_from") {
					if !replacedFrom {
						fmLines = append(fmLines, fromLine)
						replacedFrom = true
					}
					skipContinuation = true
					continue
				}
				if strings.EqualFold(key, "promoted_at") {
					if !replacedAt {
						fmLines = append(fmLines, atLine)
						replacedAt = true
					}
					skipContinuation = true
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

// validatePromotedGlobalFrontmatterName strictly validates YAML frontmatter keys
// and the `name:` scalar before global promotion so YAML-parser differentials
// (escaped quotes, trailing comments, tags/anchors, quoted/flow/merge keys,
// multiline continuations, duplicate `name:` keys, or `...` document markers)
// can never smuggle a reserved StewardKit managed skill name (`steward-*`) into
// global harness skill directories.
func validatePromotedGlobalFrontmatterName(srcContent string) error {
	cleaned := strings.TrimPrefix(srcContent, "\ufeff")
	lines := splitFrontmatterLines(cleaned)
	if len(lines) == 0 || strings.TrimRight(lines[0], " \t") != "---" {
		return newSkillsError("cannot promote skill globally: missing YAML frontmatter")
	}
	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t") == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return newSkillsError("cannot promote skill globally: unclosed YAML frontmatter")
	}

	sawTopLevelKey := false
	sawName := false
	afterName := false
	for _, raw := range lines[1:endIdx] {
		if strings.ContainsAny(raw, "\u0085\u2028\u2029") {
			return newSkillsError("refusing Unicode line-break character inside frontmatter during global promotion")
		}
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			// Preserve afterName across blank and comment lines.
			continue
		}
		if isIndented {
			if !sawTopLevelKey || afterName {
				return newSkillsError("refusing indented root mapping or multiline continuation for frontmatter 'name' during global promotion")
			}
			continue
		}
		if strings.TrimRight(raw, " \t") == "..." {
			return newSkillsError("refusing YAML document-end marker '...' inside frontmatter during global promotion")
		}
		afterName = false

		colonIdx := strings.IndexByte(raw, ':')
		if colonIdx <= 0 {
			return newSkillsError("malformed frontmatter key line during global promotion")
		}
		rawKey := strings.TrimRight(raw[:colonIdx], " \t")
		if !strictFMKeyRE.MatchString(rawKey) {
			return newSkillsError("refusing non-plain frontmatter key %q during global promotion", sanitizeFact(rawKey))
		}
		sawTopLevelKey = true
		if !strings.EqualFold(rawKey, "name") {
			continue
		}
		if sawName {
			return newSkillsError("refusing duplicate frontmatter 'name' key during global promotion")
		}
		sawName = true
		afterName = true

		val := strings.Trim(raw[colonIdx+1:], " \t")
		if val == "" {
			return newSkillsError("refusing empty frontmatter 'name' value during global promotion")
		}
		if val[0] == '"' || val[0] == '\'' {
			q := val[0]
			if len(val) < 2 || val[len(val)-1] != q {
				return newSkillsError("refusing unclosed or trailing-annotated quoted frontmatter 'name' during global promotion")
			}
			inner := val[1 : len(val)-1]
			if strings.IndexByte(inner, q) >= 0 {
				return newSkillsError("refusing internal quotes in frontmatter 'name' during global promotion")
			}
			if q == '"' && strings.IndexByte(inner, '\\') >= 0 {
				return newSkillsError("refusing backslash escapes in double-quoted frontmatter 'name' during global promotion")
			}
			val = inner
		}
		if !strictFMNameValRE.MatchString(val) {
			return newSkillsError("refusing invalid frontmatter 'name' %q during global promotion", sanitizeFact(val))
		}
		if isReservedManagedSkillName(val) {
			return newSkillsError("refusing to promote skill with reserved StewardKit managed name %q", sanitizeFact(val))
		}
	}
	if fm := ParseFrontmatter(srcContent); fm != nil && isReservedManagedSkillName(fm["name"]) {
		return newSkillsError("refusing to promote skill with reserved StewardKit managed name %q", sanitizeFact(fm["name"]))
	}
	return nil
}

func formatPromotionValidationError(srcPath string, res *TailoredValidationResult) error {
	if res == nil || len(res.Errors) == 0 {
		return newSkillsError("tailored skill %s failed validation before promotion", srcPath)
	}
	limit := len(res.Errors)
	if limit > 3 {
		limit = 3
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		e := res.Errors[i]
		parts = append(parts, fmt.Sprintf("[%s] %s", e.Code, e.Message))
	}
	suffix := ""
	if len(res.Errors) > limit {
		suffix = fmt.Sprintf(" (+%d more)", len(res.Errors)-limit)
	}
	return newSkillsError("refusing to promote invalid tailored skill %s: %s%s", srcPath, strings.Join(parts, "; "), suffix)
}

func deriveFilePromotedFrom(resolvedSrcPath, repoRoot, slug string) string {
	trimmedRepo := strings.TrimSpace(repoRoot)
	if trimmedRepo != "" {
		if expandedRepo, err := config.ExpandUser(trimmedRepo); err == nil {
			if resolvedRepo, rerr := fsutil.ResolveDirStrictCycles(expandedRepo); rerr == nil {
				if fsutil.IsWithinRoot(resolvedRepo, resolvedSrcPath) {
					if rel, relErr := filepath.Rel(resolvedRepo, resolvedSrcPath); relErr == nil &&
						rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
						return "file:" + filepath.ToSlash(rel)
					}
				}
			}
		}
	}
	return "file:" + slug
}
