package fsutil

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func lookupEnvValue(env map[string]string, key string, caseInsensitive bool) (string, bool) {
	if env == nil {
		if v, ok := os.LookupEnv(key); ok {
			return v, true
		}
		if !caseInsensitive || runtime.GOOS == "windows" {
			return "", false
		}
		bestKey := ""
		bestVal := ""
		found := false
		for _, entry := range os.Environ() {
			k, v, ok := strings.Cut(entry, "=")
			if !ok || !strings.EqualFold(k, key) {
				continue
			}
			if !found || k < bestKey {
				bestKey = k
				bestVal = v
				found = true
			}
		}
		return bestVal, found
	}
	if v, ok := env[key]; ok {
		return v, true
	}
	if !caseInsensitive {
		return "", false
	}
	bestKey := ""
	found := false
	for k := range env {
		if strings.EqualFold(k, key) {
			if !found || k < bestKey {
				bestKey = k
				found = true
			}
		}
	}
	if !found {
		return "", false
	}
	return env[bestKey], true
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

type preparedWinPath struct {
	vol       string
	rooted    bool
	cleanRest string
	prefix    string
}

func prepareWinPath(p string) preparedWinPath {
	norm := strings.ToLower(strings.ReplaceAll(stripWinExtendedPrefixAlways(p), `\`, "/"))
	vol, rest := winVolumeNameNormalized(norm)
	if rest == "" {
		if strings.HasPrefix(vol, "//") {
			rest = "/"
		} else {
			rest = "."
		}
	}
	rooted := strings.HasPrefix(rest, "/")
	cleaned := path.Clean(rest)
	prefix := ""
	if cleaned != "/" && cleaned != "." {
		prefix = cleaned + "/"
	}
	return preparedWinPath{
		vol:       vol,
		rooted:    rooted,
		cleanRest: cleaned,
		prefix:    prefix,
	}
}

func (r preparedWinPath) contains(t preparedWinPath) bool {
	if r.vol != t.vol || r.rooted != t.rooted {
		return false
	}
	if r.cleanRest == t.cleanRest {
		return true
	}
	if r.cleanRest == "/" {
		return strings.HasPrefix(t.cleanRest, "/")
	}
	if r.cleanRest == "." {
		return t.cleanRest != ".." && !strings.HasPrefix(t.cleanRest, "../") && !strings.HasPrefix(t.cleanRest, "/")
	}
	return strings.HasPrefix(t.cleanRest, r.prefix)
}

func isWithinBlockedDir(blockedDir, target, effectivePlatform string) bool {
	if blockedDir == "" || target == "" {
		return false
	}
	if effectivePlatform == "nt" || runtime.GOOS == "windows" {
		return isWithinRootForOS(blockedDir, target, "windows")
	}
	if runtime.GOOS == "darwin" {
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

	rawPath, hasPath := lookupEnvValue(env, "PATH", effectivePlatform == "nt")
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

	isWinMode := effectivePlatform == "nt" || runtime.GOOS == "windows"
	isDarwinFold := !isWinMode && runtime.GOOS == "darwin"

	seenBlocked := make(map[string]bool, len(blockedCandidates)*2)
	var blockedDirs []string
	var blockedWinDirs []preparedWinPath
	if isWinMode {
		blockedWinDirs = make([]preparedWinPath, 0, len(blockedCandidates)*2)
	} else {
		blockedDirs = make([]string, 0, len(blockedCandidates)*2)
	}
	addBlocked := func(p string) {
		clean := filepath.Clean(p)
		if clean == "" {
			return
		}
		key := clean
		if isWinMode || isDarwinFold {
			key = strings.ToLower(clean)
		}
		if !seenBlocked[key] {
			seenBlocked[key] = true
			if isWinMode {
				blockedWinDirs = append(blockedWinDirs, prepareWinPath(clean))
			} else if isDarwinFold {
				// Pre-compute lowercased cleaned blocked dir once on darwin.
				blockedDirs = append(blockedDirs, key)
			} else {
				blockedDirs = append(blockedDirs, clean)
			}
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
		rawPathext, hasPathext := lookupEnvValue(env, "PATHEXT", true)
		pathextStr := ".COM;.EXE;.BAT;.CMD"
		if hasPathext {
			pathextStr = rawPathext
		}
		var exts []string
		for _, rawExt := range strings.Split(pathextStr, ";") {
			ext := strings.TrimSpace(rawExt)
			if ext == "" || strings.ContainsAny(ext, "/\\\x00") {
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
		if target == "" {
			return false
		}
		if isWinMode {
			t := prepareWinPath(target)
			for _, b := range blockedWinDirs {
				if b.contains(t) {
					return true
				}
			}
			return false
		}
		if isDarwinFold {
			t := strings.ToLower(filepath.Clean(target))
			for _, b := range blockedDirs {
				if isWithinRootForOS(b, t, "darwin") {
					return true
				}
			}
			return false
		}
		t := filepath.Clean(target)
		for _, b := range blockedDirs {
			if isWithinRootForOS(b, t, runtime.GOOS) {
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
		resolvedDirParent, err := ResolvePathStrictCycles(filepath.Dir(filepath.Clean(cleaned)))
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
			// filepath.Dir(cand) resolves to resolvedDir (already verified unblocked above).
			if isBlocked(cand) || isBlocked(resolvedCand) {
				continue
			}
			return resolvedCand
		}
	}

	return ""
}
