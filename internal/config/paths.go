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
		parts := splitPathSeparators(rest)
		if len(parts) == 0 {
			return home, nil
		}
		return joinPreservingRawSegments(home, parts), nil
	}
	return p, nil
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

// RawParentDir returns the parent directory of raw without lexically collapsing
// ".." segments, preserving POSIX roots ("/"), Windows drive roots ("C:\"), and
// Windows drive-relative prefixes ("C:file.toml" -> "C:").
func RawParentDir(raw string) string {
	return fsutil.RawParentDir(raw)
}

func rawParentDir(raw string) string {
	return fsutil.RawParentDir(raw)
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

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// isTrulyAbsoluteEnvPath reports whether val is a truly absolute POSIX or Windows path.
// Rejects relative paths, Windows drive-relative paths ("C:rel"), and root-relative ("\rel").
func isTrulyAbsoluteEnvPath(val string) bool {
	if val == "" || strings.ContainsRune(val, 0) {
		return false
	}
	// POSIX absolute path.
	if strings.HasPrefix(val, "/") {
		return true
	}
	// Windows drive-letter absolute path: C:\... or C:/...
	if len(val) >= 3 && isASCIIAlpha(val[0]) && val[1] == ':' && (val[2] == '\\' || val[2] == '/') {
		return true
	}
	// Windows UNC path: \\server\share...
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

// IsValidExcludePath reports whether entry is "~", "~/...", "~\\...", or a truly
// absolute POSIX or Windows path.
func IsValidExcludePath(entry string) bool {
	if entry == "" || strings.ContainsRune(entry, 0) {
		return false
	}
	if entry == "~" || strings.HasPrefix(entry, "~/") || strings.HasPrefix(entry, `~\`) {
		return true
	}
	return isTrulyAbsoluteEnvPath(entry)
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

// UserConfigPath resolves the cross-OS path to the user-level stewardkit config.toml.
//
//   - Windows: %APPDATA%/stewardkit/config.toml when APPDATA is set and truly absolute,
//     else <home>/AppData/Roaming/stewardkit/config.toml.
//   - POSIX: $XDG_CONFIG_HOME/stewardkit/config.toml when XDG_CONFIG_HOME is set and
//     absolute, else <home>/.config/stewardkit/config.toml.
//   - When a custom HomeDir is passed with ambient env (opts.Env == nil), env vars
//     pointing outside HomeDir are ignored so sandboxed --home calls stay isolated.
func UserConfigPath(opts ResolveOptions) (string, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return "", err
	}
	if isWindowsPlatform(plat) {
		appdata := strings.TrimSpace(lookupEnv("APPDATA"))
		useAppData := isTrulyAbsoluteEnvPath(appdata)
		if useAppData && opts.Env == nil && customHome && !isContainedInHome(appdata, homePath) {
			useAppData = false
		}
		if useAppData {
			return joinPreservingRawSegments(appdata, []string{"stewardkit", UserConfigFilename}), nil
		}
		return filepath.Join(homePath, "AppData", "Roaming", "stewardkit", UserConfigFilename), nil
	}

	xdg := strings.TrimSpace(lookupEnv("XDG_CONFIG_HOME"))
	useXDG := xdg != "" && !strings.ContainsRune(xdg, 0) && filepath.IsAbs(xdg)
	if useXDG && opts.Env == nil && customHome && !isContainedInHome(xdg, homePath) {
		useXDG = false
	}
	if useXDG {
		return joinPreservingRawSegments(xdg, []string{"stewardkit", UserConfigFilename}), nil
	}
	return filepath.Join(homePath, ".config", "stewardkit", UserConfigFilename), nil
}

// ExternalStateBase returns the trusted state-base directory above
// stewardkit/repos/<slug> for Global Mode. Never creates directories on read.
func ExternalStateBase(opts ResolveOptions) (string, error) {
	plat, homePath, customHome, lookupEnv, err := resolveHomeEnv(opts)
	if err != nil {
		return "", err
	}
	if isWindowsPlatform(plat) {
		localAppData := strings.TrimSpace(lookupEnv("LOCALAPPDATA"))
		useLocal := isTrulyAbsoluteEnvPath(localAppData)
		if useLocal && opts.Env == nil && customHome && !isContainedInHome(localAppData, homePath) {
			useLocal = false
		}
		if useLocal {
			return localAppData, nil
		}
		return filepath.Join(homePath, "AppData", "Local"), nil
	}

	xdgState := strings.TrimSpace(lookupEnv("XDG_STATE_HOME"))
	useXDG := xdgState != "" && !strings.ContainsRune(xdgState, 0) && filepath.IsAbs(xdgState)
	if useXDG && opts.Env == nil && customHome && !isContainedInHome(xdgState, homePath) {
		useXDG = false
	}
	if useXDG {
		return xdgState, nil
	}
	return filepath.Join(homePath, ".local", "state"), nil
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
	return joinPreservingRawSegments(stateBase, []string{"stewardkit", "repos", sanitized + "-" + digest}), nil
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
		parts := splitPathSeparators(entry[2:])
		if len(parts) == 0 {
			return base, true
		}
		return joinPreservingRawSegments(base, parts), true
	}
	if isTrulyAbsoluteEnvPath(entry) {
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
			return fsutil.ResolveDirStrictCycles(rawParentDir(raw))
		}
		sinfo, serr := os.Stat(raw)
		if serr != nil {
			// Dangling symlink: fail closed via directory-strict resolution.
			return fsutil.ResolveDirStrictCycles(raw)
		}
		if sinfo.IsDir() {
			startDir, err = fsutil.ResolveDirStrictCycles(raw)
		} else {
			startDir, err = fsutil.ResolveDirStrictCycles(rawParentDir(raw))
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
		startDir, err = fsutil.ResolveDirStrictCycles(rawParentDir(raw))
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
	return joinPreservingRawSegments(expanded, []string{ConfigFilename})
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
		return joinPreservingRawSegments(rawParentDir(expanded), []string{LocalConfigFilename})
	}
	return joinPreservingRawSegments(expanded, []string{LocalConfigFilename})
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
