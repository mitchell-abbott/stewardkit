package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

var sanitizeRepoNameRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// ResolveOptions controls home directory, environment, and platform resolution
// for user config paths, external state directories, and path exclusions.
type ResolveOptions struct {
	HomeDir  string
	Env      map[string]string
	Platform string
}

// ExpandUser expands a leading "~" or "~/" / "~\" against the current user's home directory,
// preserving raw ".." segments so downstream cycle-strict path resolution sees them intact.
func ExpandUser(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if p == "~" {
		return os.UserHomeDir()
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		rest := p[2:]
		parts := fsutil.SplitRawSegments(rest)
		if len(parts) == 0 {
			return home, nil
		}
		return fsutil.JoinPreservingRawSegments(home, parts), nil
	}
	return p, nil
}

// ResolveOptionalHomeDir expands a leading "~" and resolves symlink cycles in
// an optional home directory override. When homeDir is empty it returns "", nil.
func ResolveOptionalHomeDir(homeDir string) (string, error) {
	if homeDir == "" {
		return "", nil
	}
	expanded, err := ExpandUser(homeDir)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve home directory %s: %v", homeDir, err)
	}
	resolved, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve home directory %s: %v", homeDir, err)
	}
	return resolved, nil
}

// RawParentDir returns the parent directory of raw without lexically collapsing
// ".." segments, preserving POSIX roots ("/"), Windows drive roots ("C:\"), and
// Windows drive-relative prefixes ("C:file.toml" -> "C:").
func RawParentDir(raw string) string {
	return fsutil.RawParentDir(raw)
}

// IsValidExcludePath reports whether entry is "~", "~/...", "~\\...", or a truly
// absolute POSIX or Windows path.
func IsValidExcludePath(entry string) bool {
	if entry == "" || strings.ContainsRune(entry, 0) {
		return false
	}
	if entry == "~" || strings.HasPrefix(entry, "~/") || strings.HasPrefix(entry, `~\`) {
		return true
	}
	return fsutil.IsTrulyAbsoluteEnvPath(entry)
}

func isWindowsPlatform(plat string) bool {
	return plat == "windows" || plat == "win32"
}

func isContainedInHome(raw, homeResolved string) bool {
	expanded, err := ExpandUser(raw)
	if err != nil {
		return false
	}
	resolved, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return false
	}
	return fsutil.IsWithinRoot(homeResolved, resolved)
}

func equalResolvedPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveHomeEnv(opts ResolveOptions) (plat string, homePath string, customHome bool, lookupEnv func(string) string, err error) {
	plat = opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}

	rawRealHome, err := os.UserHomeDir()
	if err != nil && opts.HomeDir == "" {
		return "", "", false, nil, wrapConfigError(err, "unable to determine user home directory: %v", err)
	}
	var realHome string
	if rawRealHome != "" {
		realHome, err = fsutil.ResolveDirStrictCycles(rawRealHome)
		if err != nil {
			if opts.HomeDir == "" {
				return "", "", false, nil, wrapConfigError(err, "unable to resolve user home directory %s: %v", rawRealHome, err)
			}
			realHome = filepath.Clean(rawRealHome)
		}
	}

	if opts.HomeDir != "" {
		expanded, expErr := ExpandUser(opts.HomeDir)
		if expErr != nil {
			return "", "", false, nil, wrapConfigError(expErr, "unable to expand home directory %s: %v", opts.HomeDir, expErr)
		}
		homePath, err = fsutil.ResolveDirStrictCycles(expanded)
		if err != nil {
			return "", "", false, nil, wrapConfigError(err, "unable to resolve home directory %s: %v", opts.HomeDir, err)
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

func resolvePlatformBaseDir(opts ResolveOptions, winEnvVar string, winFallback []string, posixEnvVar string, posixFallback []string) (string, bool, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return "", false, err
	}
	var raw string
	var useEnv bool
	var fallback []string
	if isWindowsPlatform(plat) {
		raw = strings.TrimSpace(lookupEnv(winEnvVar))
		useEnv = fsutil.IsTrulyAbsoluteEnvPath(raw)
		fallback = winFallback
	} else {
		raw = strings.TrimSpace(lookupEnv(posixEnvVar))
		useEnv = raw != "" && !strings.ContainsRune(raw, 0) && filepath.IsAbs(raw)
		fallback = posixFallback
	}
	if useEnv && opts.Env == nil && customHome && !isContainedInHome(raw, homePath) {
		useEnv = false
	}
	if useEnv {
		return raw, true, nil
	}
	parts := make([]string, 0, 1+len(fallback))
	parts = append(parts, homePath)
	parts = append(parts, fallback...)
	return filepath.Join(parts...), false, nil
}

// UserConfigPath resolves the cross-OS path to the user-level stewardkit config.toml.
//
//   - Windows: %APPDATA%/stewardkit/config.toml when APPDATA is set and truly absolute,
//     else <home>/AppData/Roaming/stewardkit/config.toml.
//   - POSIX: $XDG_CONFIG_HOME/stewardkit/config.toml when XDG_CONFIG_HOME is set and
//     absolute, else <home>/.config/stewardkit/config.toml.
//   - When a custom HomeDir is passed with ambient env (opts.Env == nil), env vars
//     pointing outside HomeDir are ignored so sandboxed --home calls stay isolated.
func UserConfigPath(opts ResolveOptions) (string, error) {
	base, fromEnv, err := resolvePlatformBaseDir(
		opts,
		"APPDATA", []string{"AppData", "Roaming"},
		"XDG_CONFIG_HOME", []string{".config"},
	)
	if err != nil {
		return "", err
	}
	if fromEnv {
		return fsutil.JoinPreservingRawSegments(base, []string{"stewardkit", UserConfigFilename}), nil
	}
	return filepath.Join(base, "stewardkit", UserConfigFilename), nil
}

// ExternalStateBase returns the trusted state-base directory above
// stewardkit/repos/<slug> for Global Mode. Never creates directories on read.
func ExternalStateBase(opts ResolveOptions) (string, error) {
	base, _, err := resolvePlatformBaseDir(
		opts,
		"LOCALAPPDATA", []string{"AppData", "Local"},
		"XDG_STATE_HOME", []string{".local", "state"},
	)
	if err != nil {
		return "", err
	}
	return base, nil
}

// ExternalStateDir computes the deterministic external state directory for a repo
// in Global Mode. Never creates directories on read.
func ExternalStateDir(repoRoot string, opts ResolveOptions) (string, error) {
	stateBase, err := ExternalStateBase(opts)
	if err != nil {
		return "", err
	}
	expanded, err := ExpandUser(repoRoot)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository root %s: %v", repoRoot, err)
	}
	sum := sha256.Sum256([]byte(filepath.ToSlash(resolvedRepo)))
	digest := hex.EncodeToString(sum[:])[:12]

	base := filepath.Base(resolvedRepo)
	if base == string(os.PathSeparator) || base == "." {
		base = ""
	}
	sanitized := strings.Trim(sanitizeRepoNameRE.ReplaceAllString(base, "-"), "-")
	if sanitized == "" {
		sanitized = "repo"
	}
	return fsutil.JoinPreservingRawSegments(stateBase, []string{"stewardkit", "repos", sanitized + "-" + digest}), nil
}

func expandExcludeEntry(entry, homeDir string) (string, bool) {
	if entry == "" || strings.ContainsRune(entry, 0) {
		return "", false
	}
	if entry == "~" {
		if homeDir != "" {
			exp, err := ExpandUser(homeDir)
			if err != nil {
				return "", false
			}
			return exp, true
		}
		h, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		return h, true
	}
	if strings.HasPrefix(entry, "~/") || strings.HasPrefix(entry, `~\`) {
		var base string
		if homeDir != "" {
			exp, err := ExpandUser(homeDir)
			if err != nil {
				return "", false
			}
			base = exp
		} else {
			h, err := os.UserHomeDir()
			if err != nil {
				return "", false
			}
			base = h
		}
		parts := fsutil.SplitRawSegments(entry[2:])
		if len(parts) == 0 {
			return base, true
		}
		return fsutil.JoinPreservingRawSegments(base, parts), true
	}
	if fsutil.IsTrulyAbsoluteEnvPath(entry) {
		return entry, true
	}
	return "", false
}

// IsPathExcluded reports whether resolved target falls under any expanded entry in excludePaths.
func IsPathExcluded(target string, excludePaths []string, homeDir string) bool {
	if len(excludePaths) == 0 {
		return false
	}
	var expandedTarget string
	if target == "~" || strings.HasPrefix(target, "~/") || strings.HasPrefix(target, `~\`) {
		var ok bool
		expandedTarget, ok = expandExcludeEntry(target, homeDir)
		if !ok {
			return false
		}
	} else {
		var err error
		expandedTarget, err = ExpandUser(target)
		if err != nil {
			return false
		}
	}
	targetResolved, err := fsutil.ResolvePathStrictCycles(expandedTarget)
	if err != nil {
		return false
	}
	for _, raw := range excludePaths {
		entry := strings.TrimSpace(raw)
		expandedExcl, ok := expandExcludeEntry(entry, homeDir)
		if !ok {
			continue
		}
		exclResolved, err := fsutil.ResolveDirStrictCycles(expandedExcl)
		if err != nil {
			continue
		}
		if fsutil.IsWithinRoot(exclResolved, targetResolved) {
			return true
		}
	}
	return false
}

// FindRepoRoot walks upward from start to locate the nearest .stewardkit.toml,
// stopping at a .git boundary or filesystem root.
//
// If start does not exist (or is a dangling non-config symlink), returns the
// resolved path immediately without walking upward so typo paths fail closed.
func FindRepoRoot(start string) (string, error) {
	raw, err := ExpandUser(start)
	if err != nil {
		return "", wrapConfigError(err, "unable to resolve repository path %s: %v", start, err)
	}

	var startDir string
	linfo, lerr := os.Lstat(raw)
	switch {
	case lerr == nil && linfo.Mode()&os.ModeSymlink != 0:
		base := filepath.Base(raw)
		if base == ConfigFilename || base == LocalConfigFilename {
			return fsutil.ResolveDirStrictCycles(fsutil.RawParentDir(raw))
		}
		sinfo, serr := os.Stat(raw)
		if serr != nil {
			// Dangling symlink: fail closed via directory-strict resolution.
			return fsutil.ResolveDirStrictCycles(raw)
		}
		if sinfo.IsDir() {
			startDir, err = fsutil.ResolveDirStrictCycles(raw)
		} else {
			startDir, err = fsutil.ResolveDirStrictCycles(fsutil.RawParentDir(raw))
		}
		if err != nil {
			return "", err
		}
	case lerr != nil:
		if errors.Is(lerr, os.ErrNotExist) {
			return fsutil.ResolveDirStrictCycles(raw)
		}
		return "", wrapConfigError(lerr, "unable to inspect path %s: %v", start, lerr)
	case !linfo.IsDir():
		startDir, err = fsutil.ResolveDirStrictCycles(fsutil.RawParentDir(raw))
		if err != nil {
			return "", err
		}
	default:
		startDir, err = fsutil.ResolveDirStrictCycles(raw)
		if err != nil {
			return "", err
		}
	}

	cur := startDir
	for {
		cfgCandidate := filepath.Join(cur, ConfigFilename)
		if _, err := os.Lstat(cfgCandidate); err == nil {
			return cur, nil
		}

		gitMarker := filepath.Join(cur, ".git")
		if _, err := os.Lstat(gitMarker); err == nil {
			return startDir, nil
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return startDir, nil
		}
		cur = parent
	}
}

func isExplicitTOMLPath(p string) bool {
	base := filepath.Base(p)
	if base == ConfigFilename || base == LocalConfigFilename {
		return true
	}
	if strings.EqualFold(filepath.Ext(p), ".toml") {
		linfo, lerr := os.Lstat(p)
		if lerr != nil {
			return true
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return true
		}
		if !linfo.IsDir() {
			return true
		}
	}
	return false
}

// ConfigPathFor resolves a repo directory or explicit file path to the .stewardkit.toml file.
func ConfigPathFor(pathOrRepo string) string {
	expanded, err := ExpandUser(pathOrRepo)
	if err != nil {
		expanded = pathOrRepo
	}
	if isExplicitTOMLPath(expanded) {
		return expanded
	}
	return fsutil.JoinPreservingRawSegments(expanded, []string{ConfigFilename})
}

// LocalConfigPathFor resolves a repo directory or explicit config path to its sibling .stewardkit.local.toml.
func LocalConfigPathFor(pathOrRepo string) string {
	expanded, err := ExpandUser(pathOrRepo)
	if err != nil {
		expanded = pathOrRepo
	}
	if filepath.Base(expanded) == LocalConfigFilename {
		return expanded
	}
	if isExplicitTOMLPath(expanded) {
		return fsutil.JoinPreservingRawSegments(fsutil.RawParentDir(expanded), []string{LocalConfigFilename})
	}
	return fsutil.JoinPreservingRawSegments(expanded, []string{LocalConfigFilename})
}

// DetectGitContext checks whether repoRoot is inside a git work tree and infers its default branch.
func DetectGitContext(ctx context.Context, repoRoot string) (bool, string) {
	expanded, err := ExpandUser(repoRoot)
	if err != nil {
		return false, "main"
	}
	resolved, err := fsutil.ResolveDirStrictCycles(expanded)
	if err != nil {
		return false, "main"
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return false, "main"
	}
	branch, err := gitutil.InferDefaultBranch(ctx, resolved)
	if err != nil {
		return false, "main"
	}
	return true, branch
}
