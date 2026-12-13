package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

func currentEnvMap() map[string]string {
	raw := os.Environ()
	out := make(map[string]string, len(raw))
	for _, entry := range raw {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		}
	}
	return out
}

func lookupEnvValue(env map[string]string, key string, caseInsensitive bool) (string, bool) {
	if v, ok := env[key]; ok {
		return v, true
	}
	if !caseInsensitive {
		return "", false
	}
	var matches []string
	for k := range env {
		if strings.EqualFold(k, key) {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return "", false
	}
	sort.Strings(matches)
	return env[matches[0]], true
}

func isAbsPathEntry(cleaned, effectivePlatform string) bool {
	if cleaned == "" {
		return false
	}
	if effectivePlatform == "nt" {
		if runtime.GOOS == "windows" {
			return filepath.IsAbs(cleaned)
		}
		// Allow both POSIX absolute paths (used when simulating Windows on POSIX hosts)
		// and Windows drive-rooted / UNC paths, while rejecting relative & drive-relative entries.
		if filepath.IsAbs(cleaned) {
			return true
		}
		if len(cleaned) >= 3 && isASCIIAlpha(cleaned[0]) && cleaned[1] == ':' && (cleaned[2] == '\\' || cleaned[2] == '/') {
			return true
		}
		return strings.HasPrefix(cleaned, `\\`)
	}
	return filepath.IsAbs(cleaned)
}

func isWithinBlockedDir(blockedDir, target, effectivePlatform string) bool {
	if blockedDir == "" || target == "" {
		return false
	}
	if effectivePlatform == "nt" || runtime.GOOS == "windows" {
		return isWithinRootForOS(blockedDir, target, "windows")
	}
	if runtime.GOOS == "darwin" {
		if isWithinRootForOS(blockedDir, target, "darwin") {
			return true
		}
		// Default macOS filesystems (APFS/HFS+) are case-insensitive; fold case
		// while preserving exact path-separator boundaries so /repo never blocks /repo2.
		return isWithinRootForOS(strings.ToLower(blockedDir), strings.ToLower(target), "darwin")
	}
	return isWithinRootForOS(blockedDir, target, runtime.GOOS)
}

// ResolveSafeExecutable resolves binaryName from PATH while defending against
// untrusted working-tree/repository executable hijacking (CWD/repo-local decoys,
// relative PATH entries, and symlinks pointing into blocked directories).
//
// Security invariants preserved across POSIX and Windows (PATHEXT):
//   - Rejects empty binaryName, ".", "..", or any binaryName containing '/', '\', or NUL.
//   - Skips empty, ".", "./", ".\"", and all relative PATH entries.
//   - Builds blocked directories from cwd, os.Getwd(), and every non-empty path
//     in extraBlockedDirs (e.g. git toplevel), canonicalizing symlinks on each.
//   - Refuses any candidate whose directory, lexical path, or resolved symlink
//     target resides inside any blocked directory (with case-insensitive boundary
//     containment on Windows/Darwin so /repo never falsely blocks /repo2).
//   - Honors Windows PATHEXT when platformName is "nt"/"windows" (or runtime.GOOS
//     is "windows" when platformName is "") and requires regular executable files
//     on POSIX.
//
// Returns the canonical resolved path to the executable, or "" if no safe
// binary is found.
func ResolveSafeExecutable(
	binaryName, cwd string,
	extraBlockedDirs []string,
	platformName string,
	env map[string]string,
) string {
	if binaryName == "" || binaryName == "." || binaryName == ".." || strings.ContainsAny(binaryName, "/\\\x00") {
		return ""
	}

	effectivePlatform := platformName
	if effectivePlatform == "" {
		if runtime.GOOS == "windows" {
			effectivePlatform = "nt"
		} else {
			effectivePlatform = "posix"
		}
	} else if strings.EqualFold(effectivePlatform, "windows") || strings.EqualFold(effectivePlatform, "nt") {
		effectivePlatform = "nt"
	}

	effectiveEnv := env
	if effectiveEnv == nil {
		effectiveEnv = currentEnvMap()
	}

	rawPath, hasPath := lookupEnvValue(effectiveEnv, "PATH", effectivePlatform == "nt")
	if !hasPath || rawPath == "" {
		return ""
	}

	blockedCandidates := make([]string, 0, 2+len(extraBlockedDirs))
	if cwd != "" {
		blockedCandidates = append(blockedCandidates, cwd)
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		blockedCandidates = append(blockedCandidates, wd)
	}
	for _, extra := range extraBlockedDirs {
		if extra != "" {
			blockedCandidates = append(blockedCandidates, extra)
		}
	}

	seenBlocked := make(map[string]bool, len(blockedCandidates)*2)
	blockedDirs := make([]string, 0, len(blockedCandidates)*2)
	addBlocked := func(p string) {
		clean := filepath.Clean(p)
		if clean == "" {
			return
		}
		key := clean
		if effectivePlatform == "nt" || runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			key = strings.ToLower(clean)
		}
		if !seenBlocked[key] {
			seenBlocked[key] = true
			blockedDirs = append(blockedDirs, clean)
		}
	}
	for _, candDir := range blockedCandidates {
		if resolved, err := ResolvePathStrictCycles(candDir); err == nil {
			addBlocked(resolved)
		}
		if abs, absErr := filepath.Abs(candDir); absErr == nil {
			addBlocked(abs)
		}
	}

	sep := string(os.PathListSeparator)
	if runtime.GOOS == "windows" {
		sep = ";"
	} else if effectivePlatform == "nt" && strings.Contains(rawPath, ";") && !strings.Contains(rawPath, sep) {
		sep = ";"
	}

	var candidateNames []string
	if effectivePlatform == "nt" {
		rawPathext, hasPathext := lookupEnvValue(effectiveEnv, "PATHEXT", true)
		pathextStr := ".COM;.EXE;.BAT;.CMD"
		if hasPathext {
			pathextStr = rawPathext
		}
		var exts []string
		for _, rawExt := range strings.Split(pathextStr, ";") {
			ext := strings.TrimSpace(rawExt)
			if ext == "" {
				continue
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			exts = append(exts, ext)
		}
		if len(exts) == 0 {
			exts = []string{".COM", ".EXE", ".BAT", ".CMD"}
		}
		seenNames := make(map[string]bool, len(exts)*2+1)
		addName := func(n string) {
			if !seenNames[n] {
				seenNames[n] = true
				candidateNames = append(candidateNames, n)
			}
		}
		lowerBin := strings.ToLower(binaryName)
		for _, ext := range exts {
			if strings.HasSuffix(lowerBin, strings.ToLower(ext)) {
				addName(binaryName)
				break
			}
		}
		for _, ext := range exts {
			addName(binaryName + strings.ToLower(ext))
			addName(binaryName + ext)
		}
	} else {
		candidateNames = []string{binaryName}
	}

	isBlocked := func(target string) bool {
		for _, b := range blockedDirs {
			if isWithinBlockedDir(b, target, effectivePlatform) {
				return true
			}
		}
		return false
	}

	for _, rawEntry := range strings.Split(rawPath, sep) {
		cleaned := strings.TrimSpace(strings.Trim(strings.TrimSpace(rawEntry), `"`))
		if cleaned == "" || cleaned == "." || cleaned == "./" || cleaned == `.\` {
			continue
		}
		if !isAbsPathEntry(cleaned, effectivePlatform) {
			continue
		}

		resolvedDir, err := ResolvePathStrictCycles(cleaned)
		if err != nil {
			continue
		}
		resolvedDirParent, err := ResolvePathStrictCycles(filepath.Dir(cleaned))
		if err != nil {
			continue
		}
		if isBlocked(cleaned) || isBlocked(resolvedDir) || isBlocked(resolvedDirParent) {
			continue
		}
		dirInfo, statErr := os.Stat(resolvedDir)
		if statErr != nil || !dirInfo.IsDir() {
			continue
		}

		for _, name := range candidateNames {
			cand := filepath.Join(cleaned, name)
			st, stErr := os.Stat(cand)
			if stErr != nil || !st.Mode().IsRegular() {
				continue
			}
			if effectivePlatform != "nt" && st.Mode().Perm()&0o111 == 0 {
				continue
			}
			resolvedCand, rcErr := ResolvePathStrictCycles(cand)
			if rcErr != nil {
				continue
			}
			resolvedParent, rpErr := ResolvePathStrictCycles(filepath.Dir(cand))
			if rpErr != nil {
				continue
			}
			if isBlocked(cand) || isBlocked(resolvedCand) || isBlocked(resolvedParent) {
				continue
			}
			return resolvedCand
		}
	}

	return ""
}
