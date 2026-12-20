// Package fsutil provides cross-platform, security-hardened filesystem helpers:
// symlink/NTFS-junction detection, os.Root-backed containment enforcement,
// bounded non-blocking regular-file UTF-8 reads, atomic file writes, and disk space checks.
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const maxSymlinkHops = 40

// Sentinel errors returned by fsutil helpers.
var (
	ErrInvalidPath       = errors.New("invalid filesystem path")
	ErrSymlinkOrJunction = errors.New("refusing to traverse or modify symlink or junction")
	ErrPathEscapesRoot   = errors.New("path escapes root directory")
	ErrNotRegularFile    = errors.New("not a regular file")
	ErrFileTooLarge      = errors.New("file exceeds maximum allowed size")
	ErrInvalidUTF8       = errors.New("file is not valid UTF-8")
	ErrSymlinkLoop       = errors.New("symlink loop detected")
)

// FileTooLargeError is returned when a file exceeds the configured byte limit.
type FileTooLargeError struct {
	Path     string
	MaxBytes int64
}

func (e *FileTooLargeError) Error() string {
	return fmt.Sprintf("%s: %s (limit %d bytes)", ErrFileTooLarge.Error(), e.Path, e.MaxBytes)
}

func (e *FileTooLargeError) Unwrap() error {
	return ErrFileTooLarge
}

func validateRawPath(rawPath string) error {
	if rawPath == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if strings.ContainsRune(rawPath, 0) {
		return fmt.Errorf("%w: path contains NUL byte", ErrInvalidPath)
	}
	return nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// IsAnchoredPath reports whether raw is absolute, rooted, drive-relative, or UNC
// on POSIX or Windows.
func IsAnchoredPath(raw string) bool {
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return true
	}
	if filepath.IsAbs(raw) || filepath.VolumeName(raw) != "" {
		return true
	}
	// Detect Windows drive letters (e.g. "C:foo" or "C:\foo") even on POSIX hosts.
	return len(raw) >= 2 && raw[1] == ':' && isASCIIAlpha(raw[0])
}

// IsTrulyAbsoluteEnvPath reports whether val is a truly absolute POSIX or Windows path.
// Rejects relative paths, Windows drive-relative paths ("C:rel"), and root-relative ("\rel").
func IsTrulyAbsoluteEnvPath(val string) bool {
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
		parts := SplitRawSegments(rest)
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	}
	return false
}

func splitRawSegments(p string, splitBackslash bool) []string {
	var parts []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' || (splitBackslash && p[i] == '\\') {
			if i > start {
				parts = append(parts, p[start:i])
			}
			start = i + 1
		}
	}
	if start < len(p) {
		parts = append(parts, p[start:])
	}
	return parts
}

// SplitRawSegments splits p on both '/' and '\' separators without cleaning
// or collapsing "." or ".." segments, discarding empty segments.
func SplitRawSegments(p string) []string {
	return splitRawSegments(p, true)
}

// SplitRawSegmentsOS splits p on '/' and (on Windows) '\' separators without
// cleaning or collapsing "." or ".." segments, discarding empty segments.
// On POSIX, literal '\' characters are preserved inside path segments.
func SplitRawSegmentsOS(p string) []string {
	return splitRawSegments(p, runtime.GOOS == "windows")
}

// JoinPreservingRaw joins base and rel using os.PathSeparator after splitting
// rel on both '/' and '\', without cleaning or collapsing "." or ".." segments.
func JoinPreservingRaw(base, rel string) string {
	sep := string(os.PathSeparator)
	parts := SplitRawSegments(rel)
	if len(parts) == 0 {
		return base
	}
	tail := strings.Join(parts, sep)
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, `\`) {
		trimmed := strings.TrimRight(base, `/\`)
		if trimmed == "" {
			return sep + tail
		}
		return trimmed + sep + tail
	}
	return base + sep + tail
}

// JoinPreservingRawSegments joins base and pre-split segments using
// os.PathSeparator without cleaning or collapsing "." or ".." segments.
// Unlike JoinPreservingRaw, an empty base returns the joined segments without
// a leading separator.
func JoinPreservingRawSegments(base string, parts []string) string {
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

func splitAnchorAndPartsMode(p string, splitBackslash bool) (string, []string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	hasRoot := false
	for len(rest) > 0 && (rest[0] == '/' || (splitBackslash && rest[0] == '\\')) {
		hasRoot = true
		rest = rest[1:]
	}
	var anchor string
	if vol != "" {
		if hasRoot {
			anchor = vol + string(os.PathSeparator)
		} else {
			anchor = vol
		}
	} else if hasRoot {
		anchor = string(os.PathSeparator)
	}
	return anchor, splitRawSegments(rest, splitBackslash)
}

func splitAnchorAndPartsOS(p string) (string, []string) {
	return splitAnchorAndPartsMode(p, runtime.GOOS == "windows")
}

func splitAnchorAndParts(p string) (string, []string) {
	return splitAnchorAndPartsMode(p, true)
}

func equalPathPart(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func normalizePathKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func equalCleanPath(a, b string) bool {
	return normalizePathKey(a) == normalizePathKey(b)
}

func isWinExtendedPrefix(p string) bool {
	if len(p) < 4 {
		return false
	}
	return (p[0] == '\\' || p[0] == '/') &&
		(p[1] == '\\' || p[1] == '/') &&
		(p[2] == '?' || p[2] == '.') &&
		(p[3] == '\\' || p[3] == '/')
}

func stripWinExtendedPrefixAlways(p string) string {
	if isWinExtendedPrefix(p) {
		rest := p[4:]
		if len(rest) > 4 && strings.EqualFold(rest[:3], "UNC") && (rest[3] == '\\' || rest[3] == '/') && rest[4] != '\\' && rest[4] != '/' {
			afterUNC := rest[4:]
			if sep := strings.IndexAny(afterUNC, `\/`); sep > 0 && sep+1 < len(afterUNC) && afterUNC[sep+1] != '\\' && afterUNC[sep+1] != '/' {
				server := afterUNC[:sep]
				if server != "." && server != ".." && server != "?" {
					if p[0] == '/' && p[1] == '/' {
						return "//" + afterUNC
					}
					return `\\` + afterUNC
				}
			}
		}
		if len(rest) >= 2 && isASCIIAlpha(rest[0]) && rest[1] == ':' && (len(rest) == 2 || rest[2] == '\\' || rest[2] == '/') {
			return rest
		}
	}
	return p
}

func stripWinExtendedPrefixSlashNormalized(norm string) string {
	if strings.HasPrefix(norm, "//?/") || strings.HasPrefix(norm, "//./") {
		rest := norm[4:]
		if len(rest) > 4 && strings.HasPrefix(rest, "unc/") && rest[4] != '/' {
			afterUNC := rest[4:]
			if sep := strings.IndexByte(afterUNC, '/'); sep > 0 && sep+1 < len(afterUNC) && afterUNC[sep+1] != '/' {
				server := afterUNC[:sep]
				if server != "." && server != ".." && server != "?" {
					return "//" + afterUNC
				}
			}
		}
		if len(rest) >= 2 && isASCIIAlpha(rest[0]) && rest[1] == ':' && (len(rest) == 2 || rest[2] == '/') {
			return rest
		}
	}
	return norm
}

func stripWinExtendedPrefix(target string) string {
	if runtime.GOOS != "windows" {
		return target
	}
	return stripWinExtendedPrefixAlways(target)
}

func winVolumeNameNormalized(p string) (vol, rest string) {
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z' {
		return p[:2], p[2:]
	}
	if strings.HasPrefix(p, "//") {
		trimmed := p[2:]
		firstSlash := strings.IndexByte(trimmed, '/')
		if firstSlash > 0 {
			afterHost := trimmed[firstSlash+1:]
			secondSlash := strings.IndexByte(afterHost, '/')
			if secondSlash > 0 {
				end := 2 + firstSlash + 1 + secondSlash
				return p[:end], p[end:]
			}
			if secondSlash < 0 && len(afterHost) > 0 {
				return p, ""
			}
		}
	}
	return "", p
}

func isWithinRootForOS(root, target, goos string) bool {
	if root == "" || target == "" {
		return false
	}
	if goos == "windows" {
		rNorm := stripWinExtendedPrefixSlashNormalized(strings.ToLower(strings.ReplaceAll(root, `\`, "/")))
		tNorm := stripWinExtendedPrefixSlashNormalized(strings.ToLower(strings.ReplaceAll(target, `\`, "/")))

		rVol, rRest := winVolumeNameNormalized(rNorm)
		tVol, tRest := winVolumeNameNormalized(tNorm)
		if rVol != tVol {
			return false
		}
		if rRest == "" {
			if strings.HasPrefix(rVol, "//") {
				rRest = "/"
			} else {
				rRest = "."
			}
		}
		if tRest == "" {
			if strings.HasPrefix(tVol, "//") {
				tRest = "/"
			} else {
				tRest = "."
			}
		}
		rRooted := strings.HasPrefix(rRest, "/")
		tRooted := strings.HasPrefix(tRest, "/")
		if rRooted != tRooted {
			return false
		}

		cr := path.Clean(rRest)
		ct := path.Clean(tRest)
		if cr == ct {
			return true
		}
		if cr == "/" {
			return strings.HasPrefix(ct, "/")
		}
		if cr == "." {
			return ct != ".." && !strings.HasPrefix(ct, "../") && !strings.HasPrefix(ct, "/")
		}
		return strings.HasPrefix(ct, cr+"/")
	}

	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

// IsWithinRoot reports whether target is equal to or lexically contained within
// root. On Windows, path comparisons fold ASCII case and normalize separators.
func IsWithinRoot(root, target string) bool {
	return isWithinRootForOS(root, target, runtime.GOOS)
}

func hasDotDotSegmentMode(p string, splitBackslash bool) bool {
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' || (splitBackslash && p[i] == '\\') {
			if i-start == 2 && p[start] == '.' && p[start+1] == '.' {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func hasDotDotSegmentOS(p string) bool {
	return hasDotDotSegmentMode(p, runtime.GOOS == "windows")
}

func hasDotDotSegment(p string) bool {
	return hasDotDotSegmentMode(p, true)
}

func splitAnchorForWalkWithResolver(raw, defaultBase string, resolveDrive func(string) string) (string, []string) {
	if filepath.IsAbs(raw) {
		return splitAnchorAndPartsOS(raw)
	}
	if runtime.GOOS == "windows" {
		vol := filepath.VolumeName(raw)
		rest := raw[len(vol):]
		hasRoot := len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\')
		if vol != "" {
			driveCwd, err := filepath.Abs(vol)
			if err != nil {
				driveCwd = vol + string(os.PathSeparator)
			} else {
				driveCwd = resolveDrive(driveCwd)
			}
			return driveCwd, SplitRawSegmentsOS(rest)
		}
		if hasRoot {
			baseVol := filepath.VolumeName(defaultBase)
			return baseVol + string(os.PathSeparator), SplitRawSegmentsOS(rest)
		}
	}
	return defaultBase, SplitRawSegmentsOS(raw)
}

func splitAnchorForWalk(raw, defaultBase string) (string, []string) {
	return splitAnchorForWalkWithResolver(raw, defaultBase, func(driveCwd string) string {
		if resolved, evalErr := filepath.EvalSymlinks(driveCwd); evalErr == nil {
			return filepath.Clean(resolved)
		}
		return filepath.Clean(driveCwd)
	})
}

// ResolvePathStrictCycles canonicalizes targetPath while reliably returning
// ErrSymlinkLoop on direct, mutual, relative, or trailing-segment symlink cycles
// (even when the leaf does not exist or when ".." follows a symlink).
func ResolvePathStrictCycles(targetPath string) (string, error) {
	return resolvePathStrictCycles(targetPath, false)
}

// ResolveDirStrictCycles canonicalizes a directory path while failing closed on
// symlink cycles, dangling symlink ancestors, non-directory ancestors, and
// non-existent intermediate segments traversed before "..", preserving raw ".."
// segments before symlink traversal.
func ResolveDirStrictCycles(path string) (string, error) {
	return resolvePathStrictCycles(path, true)
}

func resolvePathStrictCycles(targetPath string, failOnDanglingSymlink bool) (string, error) {
	if err := validateRawPath(targetPath); err != nil {
		return "", err
	}

	if !hasDotDotSegmentOS(targetPath) {
		if absPath, err := filepath.Abs(targetPath); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(absPath)
			if evalErr == nil {
				if failOnDanglingSymlink {
					info, statErr := os.Stat(resolved)
					if statErr != nil {
						if isSymlinkLoopErr(statErr) {
							return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
						}
						return "", statErr
					}
					if !info.IsDir() {
						return "", fmt.Errorf("parent path is not a directory: %s", resolved)
					}
				}
				return filepath.Clean(resolved), nil
			}
			if isSymlinkLoopErr(evalErr) {
				return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
			}
		}
	}

	type walkResult struct {
		base    string
		missing []string
	}
	seen := make(map[string]*walkResult)
	hops := 0

	var walk func(base string, parts []string) (walkResult, error)
	walk = func(base string, parts []string) (walkResult, error) {
		current := base
		var missingTail []string
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(missingTail) > 0 {
					if failOnDanglingSymlink {
						missingPath := joinCleanBaseAndTail(current, missingTail)
						return walkResult{}, fmt.Errorf("resolve parent %s: %w", missingPath, os.ErrNotExist)
					}
					missingTail = missingTail[:len(missingTail)-1]
					continue
				}
				if failOnDanglingSymlink {
					info, statErr := os.Stat(current)
					if statErr != nil {
						if isSymlinkLoopErr(statErr) {
							return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
						}
						return walkResult{}, fmt.Errorf("resolve parent %s: %w", current, statErr)
					}
					if !info.IsDir() {
						return walkResult{}, fmt.Errorf("parent path is not a directory: %s", current)
					}
				}
				current = filepath.Dir(current)
				continue
			}
			if len(missingTail) > 0 {
				missingTail = append(missingTail, part)
				continue
			}
			cand := filepath.Join(current, part)
			info, statErr := os.Lstat(cand)
			if statErr != nil {
				if isSymlinkLoopErr(statErr) {
					return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
				}
				if failOnDanglingSymlink && !errors.Is(statErr, os.ErrNotExist) {
					return walkResult{}, fmt.Errorf("inspect %s: %w", cand, statErr)
				}
				missingTail = append(missingTail, part)
				continue
			}
			if !isInfoSymlinkOrJunction(info) {
				if failOnDanglingSymlink && !info.IsDir() {
					return walkResult{}, fmt.Errorf("parent path is not a directory: %s", cand)
				}
				current = cand
				continue
			}

			key := normalizePathKey(cand)
			if cached, exists := seen[key]; exists {
				if cached == nil {
					return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
				}
				current = cached.base
				if len(cached.missing) > 0 {
					missingTail = append(missingTail[:0], cached.missing...)
				} else {
					missingTail = nil
				}
				continue
			}

			hops++
			if hops > maxSymlinkHops {
				return walkResult{}, fmt.Errorf("%w: too many levels of symbolic links while resolving %s", ErrSymlinkLoop, targetPath)
			}

			seen[key] = nil
			linkTarget, readErr := os.Readlink(cand)
			if readErr != nil {
				if isSymlinkLoopErr(readErr) {
					return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
				}
				if failOnDanglingSymlink {
					candInfo, candErr := os.Stat(cand)
					if candErr != nil {
						return walkResult{}, fmt.Errorf("symlink ancestor %s cannot be resolved: %w", cand, candErr)
					}
					if !candInfo.IsDir() {
						return walkResult{}, fmt.Errorf("parent path is not a directory: %s", cand)
					}
				}
				resolvedCand := walkResult{base: cand}
				seen[key] = &resolvedCand
				current = cand
				continue
			}

			linkTarget = stripWinExtendedPrefix(linkTarget)
			nextBase, nextParts := splitAnchorForWalk(linkTarget, current)

			resolvedTarget, walkErr := walk(nextBase, nextParts)
			if walkErr != nil {
				return walkResult{}, walkErr
			}
			if failOnDanglingSymlink {
				candInfo, candErr := os.Stat(cand)
				if candErr != nil {
					if isSymlinkLoopErr(candErr) {
						return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
					}
					return walkResult{}, fmt.Errorf("symlink ancestor %s cannot be resolved: %w", cand, candErr)
				}
				if !candInfo.IsDir() {
					return walkResult{}, fmt.Errorf("parent path is not a directory: %s", cand)
				}
				if len(resolvedTarget.missing) > 0 {
					missingPath := joinCleanBaseAndTail(resolvedTarget.base, resolvedTarget.missing)
					return walkResult{}, fmt.Errorf("symlink ancestor %s cannot be resolved: %w", cand, &os.PathError{Op: "stat", Path: missingPath, Err: os.ErrNotExist})
				}
				targetInfo, targetErr := os.Stat(resolvedTarget.base)
				if targetErr != nil {
					if isSymlinkLoopErr(targetErr) {
						return walkResult{}, fmt.Errorf("%w: %s", ErrSymlinkLoop, targetPath)
					}
					return walkResult{}, fmt.Errorf("symlink ancestor %s cannot be resolved: %w", cand, targetErr)
				}
				if !targetInfo.IsDir() {
					return walkResult{}, fmt.Errorf("parent path is not a directory: %s", resolvedTarget.base)
				}
			}
			cachedTarget := walkResult{
				base:    resolvedTarget.base,
				missing: append([]string(nil), resolvedTarget.missing...),
			}
			seen[key] = &cachedTarget
			current = resolvedTarget.base
			missingTail = resolvedTarget.missing
		}
		return walkResult{base: current, missing: missingTail}, nil
	}

	var startBase string
	var startParts []string
	if filepath.IsAbs(targetPath) {
		startBase, startParts = splitAnchorAndPartsOS(targetPath)
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		if resolvedCwd, evalErr := filepath.EvalSymlinks(cwd); evalErr == nil {
			cwd = filepath.Clean(resolvedCwd)
		} else {
			cwd = filepath.Clean(cwd)
		}
		startBase, startParts = splitAnchorForWalk(targetPath, cwd)
	}

	resolved, err := walk(startBase, startParts)
	if err != nil {
		return "", err
	}
	canonicalBase := canonicalizeExistingPrefix(resolved.base)
	return joinCleanBaseAndTail(canonicalBase, resolved.missing), nil
}

// joinCleanBaseAndTail materializes base + clean non-empty path segments in a
// single linear pass, delegating only the base+first boundary to filepath.Join
// so POSIX roots and Windows drive/UNC/extended prefixes keep exact semantics.
func joinCleanBaseAndTail(base string, tail []string) string {
	if len(tail) == 0 {
		if base == "" {
			return ""
		}
		return filepath.Clean(base)
	}
	var first string
	if base == "" {
		first = tail[0]
	} else {
		first = filepath.Join(base, tail[0])
	}
	if len(tail) == 1 {
		return first
	}
	totalLen := len(first)
	for _, seg := range tail[1:] {
		totalLen += 1 + len(seg)
	}
	var b strings.Builder
	b.Grow(totalLen)
	b.WriteString(first)
	for _, seg := range tail[1:] {
		b.WriteByte(os.PathSeparator)
		b.WriteString(seg)
	}
	return b.String()
}

// canonicalizeExistingPrefix expands OS-level path aliases (such as Windows 8.3
// short names like RUNNER~1 -> runneradmin and filename casing) on the longest
// existing prefix of p while preserving any trailing non-existent components.
// Must only be called after walk() has resolved symlinks and validated cycles
// and dangling/non-directory ancestors.
func canonicalizeExistingPrefix(p string) string {
	clean := filepath.Clean(p)
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(real)
	}
	anchor, segs := splitAnchorAndPartsOS(clean)
	if len(segs) == 0 {
		return clean
	}

	lo := 0
	if anchor == "" {
		lo = 1
	}
	hi := len(segs) - 1
	bestK := -1
	var bestReal string
	for lo <= hi {
		mid := lo + (hi-lo)/2
		prefix := joinCleanBaseAndTail(anchor, segs[:mid])
		if real, err := filepath.EvalSymlinks(prefix); err == nil {
			bestK = mid
			bestReal = filepath.Clean(real)
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestK < 0 {
		return clean
	}
	return joinCleanBaseAndTail(bestReal, segs[bestK:])
}

func extractRelPartsAgainstBase(rawTarget, base string) ([]string, bool) {
	baseAnchor, baseParts := splitAnchorAndParts(filepath.Clean(base))
	targetAnchor, targetParts := splitAnchorAndParts(rawTarget)
	if !equalPathPart(baseAnchor, targetAnchor) {
		return nil, false
	}
	if len(targetParts) < len(baseParts) {
		return nil, false
	}
	for i := range baseParts {
		if !equalPathPart(targetParts[i], baseParts[i]) {
			return nil, false
		}
	}
	return targetParts[len(baseParts):], true
}

func resolveContainedRelParts(root, rootAbs, rootResolved, target string) ([]string, error) {
	if !IsAnchoredPath(target) {
		relParts := SplitRawSegments(target)
		if !IsAnchoredPath(root) {
			rootParts := filterNonDot(SplitRawSegments(root))
			pathParts := filterNonDot(relParts)
			if len(rootParts) > 0 && len(pathParts) >= len(rootParts) {
				match := true
				for i := range rootParts {
					if !equalPathPart(pathParts[i], rootParts[i]) {
						match = false
						break
					}
				}
				if match {
					relParts = pathParts[len(rootParts):]
				}
			}
		}
		return relParts, nil
	}

	if !filepath.IsAbs(target) {
		return nil, fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, target, rootResolved)
	}

	if rel, ok := extractRelPartsAgainstBase(target, rootResolved); ok {
		return rel, nil
	}
	if rootAbs != "" {
		if rel, ok := extractRelPartsAgainstBase(target, rootAbs); ok {
			return rel, nil
		}
	}

	// Fallback: inspect ancestors of target (before any ".." segment) to match
	// canonical rootResolved when an OS-level prefix alias (e.g. macOS /var -> /private/var)
	// sits above root.
	targetAnchor, targetParts := splitAnchorAndParts(target)
	limit := len(targetParts)
	for i, part := range targetParts {
		if part == ".." {
			limit = i
			break
		}
	}
	for k := limit; k >= 0; k-- {
		prefix := targetAnchor
		if k > 0 {
			prefix = filepath.Join(append([]string{targetAnchor}, targetParts[:k]...)...)
		}
		isLink, err := IsSymlinkOrJunction(prefix)
		if err != nil || isLink {
			continue
		}
		resolvedPrefix, err := filepath.EvalSymlinks(prefix)
		if err == nil && equalCleanPath(resolvedPrefix, rootResolved) {
			return targetParts[k:], nil
		}
	}

	return nil, fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, target, rootResolved)
}

func filterNonDot(parts []string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func prepareRootAndRelParts(root, target string) (string, []string, error) {
	if err := validateRawPath(root); err != nil {
		return "", nil, fmt.Errorf("invalid root: %w", err)
	}
	if err := validateRawPath(target); err != nil {
		return "", nil, fmt.Errorf("invalid target: %w", err)
	}

	rootResolved, err := resolvePathStrictCycles(root, true)
	if err != nil {
		return "", nil, fmt.Errorf("resolve root %s: %w", root, err)
	}
	rootResolved = filepath.Clean(rootResolved)

	rootInfo, err := os.Stat(rootResolved)
	if err != nil {
		return "", nil, fmt.Errorf("stat root %s: %w", rootResolved, err)
	}
	if !rootInfo.IsDir() {
		return "", nil, fmt.Errorf("root path is not a directory: %s", rootResolved)
	}

	var rootAbs string
	if !hasDotDotSegment(root) {
		var absErr error
		rootAbs, absErr = filepath.Abs(root)
		if absErr != nil {
			return "", nil, fmt.Errorf("resolve root %s: %w", root, absErr)
		}
	}

	relParts, err := resolveContainedRelParts(root, rootAbs, rootResolved, target)
	if err != nil {
		return "", nil, err
	}
	return rootResolved, relParts, nil
}

func joinRootSegments(rootResolved string, segs []string) string {
	parts := make([]string, 0, 1+len(segs))
	parts = append(parts, rootResolved)
	parts = append(parts, segs...)
	return filepath.Join(parts...)
}

func walkRelPartsInRoot(rootHandle *os.Root, rootResolved, displayPath string, relParts []string) ([]string, string, error) {
	stack := make([]string, 0, len(relParts))
	lastNonDot := ""
	for _, part := range relParts {
		if part == "" || part == "." {
			continue
		}
		lastNonDot = part
		if part == ".." {
			if len(stack) == 0 {
				if displayPath != "" {
					return nil, "", fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, displayPath, rootResolved)
				}
				return nil, "", fmt.Errorf("%w: path escapes root %s", ErrPathEscapesRoot, rootResolved)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, part)
		relSlash := strings.Join(stack, "/")
		fullComponent := joinRootSegments(rootResolved, stack)

		info, lstatErr := rootHandle.Lstat(relSlash)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) || isNotDirErr(lstatErr) {
				continue
			}
			return nil, "", fmt.Errorf("inspect path component %s: %w", fullComponent, lstatErr)
		}
		if isInfoSymlinkOrJunction(info) {
			return nil, "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullComponent)
		}
	}
	return stack, lastNonDot, nil
}

// EnsureContained verifies that target stays strictly inside root and that no
// existing intermediate component or leaf inside root is a symlink or NTFS junction.
//
// Uses Go 1.24 os.Root for TOCTOU-hardened per-component inspection and supports
// non-existent target files (e.g. before creating a new file inside root).
// Returns the canonical resolved target path inside canonical root.
func EnsureContained(root, target string) (string, error) {
	rootResolved, relParts, err := prepareRootAndRelParts(root, target)
	if err != nil {
		return "", err
	}

	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", rootResolved, err)
	}
	defer rootHandle.Close()

	stack, _, err := walkRelPartsInRoot(rootHandle, rootResolved, target, relParts)
	if err != nil {
		return "", err
	}

	candidate := rootResolved
	if len(stack) > 0 {
		candidate = joinRootSegments(rootResolved, stack)
	}
	resolved, err := ResolvePathStrictCycles(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve target %s: %w", target, err)
	}
	if !IsWithinRoot(rootResolved, resolved) {
		return "", fmt.Errorf("%w: %s resolves outside %s", ErrPathEscapesRoot, target, rootResolved)
	}
	return resolved, nil
}

// VerifyContainedNoSymlinks verifies that target is contained within containmentRoot
// and that neither target nor the canonical contained path is a symlink or NTFS junction.
// When checkLink is nil, IsSymlinkOrJunction is used.
func VerifyContainedNoSymlinks(containmentRoot, target string, checkLink func(string) (bool, error)) (string, error) {
	if checkLink == nil {
		checkLink = IsSymlinkOrJunction
	}
	isLink, err := checkLink(target)
	if err != nil {
		return "", fmt.Errorf("unable to inspect path %s: %w", target, err)
	}
	if isLink {
		return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, target)
	}
	contained, err := EnsureContained(containmentRoot, target)
	if err != nil {
		return "", err
	}
	isLinkAfter, err := checkLink(contained)
	if err != nil {
		return "", fmt.Errorf("unable to inspect path %s: %w", contained, err)
	}
	if isLinkAfter {
		return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, contained)
	}
	return contained, nil
}

// OpenInRoot atomically opens a regular file strictly inside root without
// following any internal or external symlinks/junctions and without blocking on
// FIFOs or special device files.
func OpenInRoot(root, relPath string) (*os.File, error) {
	rootResolved, relParts, err := prepareRootAndRelParts(root, relPath)
	if err != nil {
		return nil, err
	}
	f, _, err := openRegularInRoot(rootResolved, relParts)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// OpenRegularInOpenRoot atomically opens a regular file strictly inside an
// already-open os.Root handle without following any internal or external
// symlinks/junctions and without blocking on FIFOs or special device files.
// Caller retains ownership of rootHandle (it is never closed) and is
// responsible for closing the returned *os.File.
func OpenRegularInOpenRoot(rootHandle *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	return openRegularInOpenRoot(rootHandle, relPath, relPath)
}

func openRegularInOpenRoot(rootHandle *os.Root, relPath, displayPath string) (*os.File, os.FileInfo, error) {
	if rootHandle == nil {
		return nil, nil, fmt.Errorf("%w: nil root handle", ErrInvalidPath)
	}
	if displayPath == "" {
		displayPath = relPath
	}
	if relPath == "" || strings.ContainsRune(relPath, 0) {
		return nil, nil, fmt.Errorf("%w: %s", ErrInvalidPath, displayPath)
	}
	if strings.HasSuffix(relPath, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(relPath, `\`)) {
		return nil, nil, fmt.Errorf("%w: %s", ErrInvalidPath, displayPath)
	}
	if IsAnchoredPath(relPath) {
		return nil, nil, fmt.Errorf("%w: %s", ErrPathEscapesRoot, displayPath)
	}

	var parts []string
	start := 0
	for i := 0; i < len(relPath); i++ {
		if relPath[i] == '/' || (runtime.GOOS == "windows" && relPath[i] == '\\') {
			if i > start {
				seg := relPath[start:i]
				if seg != "." {
					parts = append(parts, seg)
				}
			}
			start = i + 1
		}
	}
	if start < len(relPath) {
		seg := relPath[start:]
		if seg != "." {
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
	}

	lastDotDot := -1
	for i, part := range parts {
		if part == ".." {
			lastDotDot = i
		}
	}

	rootStack := []*os.Root{rootHandle}
	ownsStack := []bool{false}
	closeOwned := func() {
		for i := len(rootStack) - 1; i >= 0; i-- {
			if ownsStack[i] {
				_ = rootStack[i].Close()
			}
		}
		rootStack = nil
		ownsStack = nil
	}
	defer closeOwned()

	for i, part := range parts {
		isLast := i == len(parts)-1
		if part == ".." {
			if len(rootStack) <= 1 {
				return nil, nil, fmt.Errorf("%w: %s", ErrPathEscapesRoot, displayPath)
			}
			top := len(rootStack) - 1
			if ownsStack[top] {
				_ = rootStack[top].Close()
			}
			rootStack = rootStack[:top]
			ownsStack = ownsStack[:top]
			if isLast {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
			}
			continue
		}

		curRoot := rootStack[len(rootStack)-1]
		linfo, lstatErr := curRoot.Lstat(part)
		if lstatErr != nil {
			if isSymlinkOpenErr(lstatErr) {
				return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
			}
			return nil, nil, lstatErr
		}
		if isInfoSymlinkOrJunction(linfo) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
		}

		if !isLast {
			if !linfo.IsDir() {
				return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
			}
			nextRoot, openErr := curRoot.OpenRoot(part)
			if openErr != nil {
				if isSymlinkOpenErr(openErr) {
					return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
				}
				return nil, nil, openErr
			}
			nextInfo, statErr := nextRoot.Stat(".")
			if statErr != nil {
				_ = nextRoot.Close()
				return nil, nil, statErr
			}
			if isInfoSymlinkOrJunction(nextInfo) || !nextInfo.IsDir() || !os.SameFile(linfo, nextInfo) {
				_ = nextRoot.Close()
				return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
			}
			if i < lastDotDot {
				rootStack = append(rootStack, nextRoot)
				ownsStack = append(ownsStack, true)
			} else {
				closeOwned()
				rootStack = []*os.Root{nextRoot}
				ownsStack = []bool{true}
			}
			continue
		}

		if !linfo.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
		}
		f, openErr := openLeafInOpenRoot(curRoot, part, displayPath)
		if openErr != nil {
			return nil, nil, openErr
		}
		finfo, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, nil, statErr
		}
		if isInfoSymlinkOrJunction(finfo) || !os.SameFile(linfo, finfo) {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, displayPath)
		}
		if !finfo.Mode().IsRegular() {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
		}
		return f, finfo, nil
	}

	return nil, nil, fmt.Errorf("%w: %s", ErrNotRegularFile, displayPath)
}

// ReadRegularUTF8InOpenRoot atomically opens a regular file strictly inside an
// already-open os.Root handle without following symlinks/junctions or blocking
// on FIFOs, reads at most maxBytes bytes, and validates strict UTF-8.
func ReadRegularUTF8InOpenRoot(rootHandle *os.Root, relPath, displayPath string, maxBytes int64) (string, error) {
	if maxBytes < 0 {
		return "", fmt.Errorf("maxBytes must be non-negative (got %d)", maxBytes)
	}
	if displayPath == "" {
		displayPath = relPath
	}
	f, finfo, err := openRegularInOpenRoot(rootHandle, relPath, displayPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readRegularUTF8FromFile(f, finfo, displayPath, maxBytes)
}

func readRegularUTF8FromFile(f *os.File, info os.FileInfo, displayPath string, maxBytes int64) (string, error) {
	if info.Size() > maxBytes {
		return "", &FileTooLargeError{Path: displayPath, MaxBytes: maxBytes}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", &FileTooLargeError{Path: displayPath, MaxBytes: maxBytes}
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%w: %s", ErrInvalidUTF8, displayPath)
	}
	return string(data), nil
}

// ReadRegularUTF8Bounded opens path non-blocking without following symlinks or
// junctions, verifies via fstat that it is a regular file, reads at most maxBytes
// bytes, validates strict UTF-8, and returns the decoded text.
func ReadRegularUTF8Bounded(targetPath string, maxBytes int64) (string, error) {
	if err := validateRawPath(targetPath); err != nil {
		return "", err
	}
	if maxBytes < 0 {
		return "", fmt.Errorf("maxBytes must be non-negative (got %d)", maxBytes)
	}

	f, info, err := openRegularReadOnly(targetPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return readRegularUTF8FromFile(f, info, targetPath, maxBytes)
}

// ReadRegularUTF8InRoot atomically opens a regular file inside root without
// following symlinks/junctions or blocking on FIFOs, reads at most maxBytes
// bytes, and validates strict UTF-8 in one TOCTOU-hardened operation.
func ReadRegularUTF8InRoot(root, relPath string, maxBytes int64) (string, error) {
	if maxBytes < 0 {
		return "", fmt.Errorf("maxBytes must be non-negative (got %d)", maxBytes)
	}
	rootResolved, relParts, err := prepareRootAndRelParts(root, relPath)
	if err != nil {
		return "", err
	}
	f, info, err := openRegularInRoot(rootResolved, relParts)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return readRegularUTF8FromFile(f, info, relPath, maxBytes)
}

// RawParentDir returns the parent directory of raw without lexically collapsing
// ".." segments, preserving POSIX roots ("/"), Windows drive roots ("C:\"), and
// Windows drive-relative prefixes ("C:file.toml" -> "C:").
func RawParentDir(raw string) string {
	idx := strings.LastIndexAny(raw, `/\`)
	if idx < 0 {
		if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
			return raw[:2]
		}
		return "."
	}
	if idx == 0 {
		return raw[:1]
	}
	if idx == 2 && len(raw) >= 3 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		return raw[:3]
	}
	return raw[:idx]
}

// RawParentDirOS returns the parent directory of raw using OS-native path
// separators (splitting on '\' ONLY on Windows so POSIX literal '\' filenames
// are never misparsed as subdirectories) without lexically collapsing "..".
func RawParentDirOS(raw string) string {
	if runtime.GOOS == "windows" {
		return RawParentDir(raw)
	}
	idx := strings.LastIndexByte(raw, '/')
	if idx < 0 {
		return "."
	}
	if idx == 0 {
		return "/"
	}
	return raw[:idx]
}

func rawBaseNameOS(raw string) string {
	if runtime.GOOS == "windows" {
		return rawBaseName(raw)
	}
	idx := strings.LastIndexByte(raw, '/')
	if idx < 0 {
		return raw
	}
	return raw[idx+1:]
}

func rawBaseName(raw string) string {
	idx := strings.LastIndexAny(raw, `/\`)
	if idx < 0 {
		if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
			return raw[2:]
		}
		return raw
	}
	return raw[idx+1:]
}

// WriteFileAtomic atomically writes data to targetPath via a sibling temporary
// file, setting permissions on the open descriptor before syncing and renaming.
//
// Designed for unrooted user-space writes (e.g. ~/.config/stewardkit/config.toml):
// permits valid OS-level symlink ancestors (/tmp, /var on macOS) and legitimate
// dotfiles-symlinked parent directories while still failing closed on broken or
// cyclic symlink ancestors, non-directory ancestors, symlink/junction leaf
// targets, and non-regular existing targets.
//
// For repository-scoped writes that must reject all symlinks/junctions inside
// a root boundary, use WriteFileAtomicInRoot.
func WriteFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	if err := validateRawPath(targetPath); err != nil {
		return err
	}
	if strings.HasSuffix(targetPath, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(targetPath, `\`)) {
		return fmt.Errorf("%w: %s", ErrInvalidPath, targetPath)
	}
	if vol := filepath.VolumeName(targetPath); vol != "" && strings.TrimRight(targetPath[len(vol):], `/\`) == "" {
		return fmt.Errorf("%w: %s", ErrInvalidPath, targetPath)
	}
	rawParent := RawParentDirOS(targetPath)
	base := rawBaseNameOS(targetPath)
	if base == "" || base == "." || base == ".." || base == string(os.PathSeparator) {
		return fmt.Errorf("%w: %s", ErrInvalidPath, targetPath)
	}

	// Resolve raw parent (before Clean would collapse "..") while failing closed
	// on cyclic, dangling, or non-directory symlink ancestors.
	resolvedParent, err := ResolveDirStrictCycles(rawParent)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
		return err
	}
	dirInfo, err := os.Stat(resolvedParent)
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("parent path is not a directory: %s", resolvedParent)
	}

	resolvedTarget := filepath.Join(resolvedParent, base)

	existingInfo, statErr := os.Lstat(resolvedTarget)
	targetPerm, err := resolveAtomicTargetPerm(existingInfo, statErr, resolvedTarget, perm)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(resolvedParent, "."+base+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	if err := writeChmodSyncClose(tmp, data, targetPerm); err != nil {
		return err
	}

	// Narrow TOCTOU window: re-check target is not a symlink/junction right before rename.
	isTargetLink, err := IsSymlinkOrJunction(resolvedTarget)
	if err != nil {
		return err
	}
	if isTargetLink {
		return fmt.Errorf("%w: %s", ErrSymlinkOrJunction, resolvedTarget)
	}

	if err := os.Rename(tmpName, resolvedTarget); err != nil {
		return err
	}
	renamed = true
	return nil
}

func randomTempSuffix() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func verifyParentDirInfo(info os.FileInfo, fullSeg string) error {
	if isInfoSymlinkOrJunction(info) {
		return fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullSeg)
	}
	if !info.IsDir() {
		return fmt.Errorf("parent path is not a directory: %s", fullSeg)
	}
	return nil
}

func resolveAtomicTargetPerm(existingInfo os.FileInfo, statErr error, targetPath string, perm os.FileMode) (os.FileMode, error) {
	targetPerm := perm.Perm()
	switch {
	case statErr == nil:
		if isInfoSymlinkOrJunction(existingInfo) {
			return 0, fmt.Errorf("%w: %s", ErrSymlinkOrJunction, targetPath)
		}
		if !existingInfo.Mode().IsRegular() {
			return 0, fmt.Errorf("%w: %s", ErrNotRegularFile, targetPath)
		}
		if targetPerm == 0 {
			targetPerm = existingInfo.Mode().Perm()
		}
	case errors.Is(statErr, os.ErrNotExist):
		if targetPerm == 0 {
			targetPerm = 0o644
		}
	default:
		return 0, statErr
	}
	return targetPerm, nil
}

func writeChmodSyncClose(tmp *os.File, data []byte, targetPerm os.FileMode) error {
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(targetPerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	return tmp.Close()
}

// WriteFileAtomicInRoot atomically writes data to relPath strictly inside root
// using Go 1.24 os.Root containment.
//
// Canonicalizes root first (so OS-level symlink ancestors above root, such as
// macOS /tmp and /var, work cleanly), then rejects any intermediate or leaf
// symlink/junction inside root, creates missing intermediate directories one
// segment at a time via os.Root.Mkdir, creates a unique sibling temp file via
// os.Root.OpenFile(O_WRONLY|O_CREATE|O_EXCL, 0o600), sets permissions on the
// open descriptor before Sync/Close, re-verifies parent/leaf inside root, and
// atomically renames into place.
func WriteFileAtomicInRoot(root, relPath string, data []byte, perm os.FileMode) error {
	if strings.HasSuffix(relPath, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(relPath, `\`)) {
		return fmt.Errorf("%w: %s", ErrInvalidPath, relPath)
	}

	rootResolved, relParts, err := prepareRootAndRelParts(root, relPath)
	if err != nil {
		return err
	}

	_, err = writeFileAtomicInResolvedRoot(rootResolved, relPath, relParts, true, data, perm)
	return err
}

func writeFileAtomicInResolvedRoot(
	rootResolved, displayPath string,
	relParts []string,
	rejectTrailingDotDot bool,
	data []byte,
	perm os.FileMode,
) (string, error) {
	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", rootResolved, err)
	}
	defer rootHandle.Close()

	// Pass 1: walk every segment (including any popped by "..") to reject
	// root escapes and any existing symlink/junction traversed along relParts.
	stack, lastNonDot, err := walkRelPartsInRoot(rootHandle, rootResolved, displayPath, relParts)
	if err != nil {
		return "", err
	}

	if len(stack) == 0 || (rejectTrailingDotDot && lastNonDot == "..") {
		if displayPath != "" {
			return "", fmt.Errorf("%w: %s", ErrInvalidPath, displayPath)
		}
		return "", fmt.Errorf("%w: empty relative path", ErrInvalidPath)
	}

	// Pass 2: verify and create intermediate parent directories inside rootHandle
	// one segment at a time, strictly rejecting symlinks/junctions.
	for i := 0; i < len(stack)-1; i++ {
		segSlash := strings.Join(stack[:i+1], "/")
		fullSeg := joinRootSegments(rootResolved, stack[:i+1])

		info, lstatErr := rootHandle.Lstat(segSlash)
		switch {
		case lstatErr == nil:
			if err := verifyParentDirInfo(info, fullSeg); err != nil {
				return "", err
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			mkdirErr := rootHandle.Mkdir(segSlash, 0o755)
			if mkdirErr != nil {
				if errors.Is(mkdirErr, os.ErrExist) {
					reInfo, reErr := rootHandle.Lstat(segSlash)
					if reErr != nil {
						return "", reErr
					}
					if err := verifyParentDirInfo(reInfo, fullSeg); err != nil {
						return "", err
					}
				} else {
					return "", mkdirErr
				}
			}
		default:
			return "", lstatErr
		}
	}

	// Pass 3: inspect leaf target inside rootHandle.
	leafRel := strings.Join(stack, "/")
	fullTarget := joinRootSegments(rootResolved, stack)
	if !IsWithinRoot(rootResolved, fullTarget) {
		shown := displayPath
		if shown == "" {
			shown = fullTarget
		}
		return "", fmt.Errorf("%w: %s resolves outside %s", ErrPathEscapesRoot, shown, rootResolved)
	}

	existingInfo, statErr := rootHandle.Lstat(leafRel)
	targetPerm, err := resolveAtomicTargetPerm(existingInfo, statErr, fullTarget, perm)
	if err != nil {
		return "", err
	}

	// Pass 4: create unique sibling temp file strictly inside rootHandle.
	parentRel := strings.Join(stack[:len(stack)-1], "/")
	base := stack[len(stack)-1]
	var (
		tmp     *os.File
		tmpRel  string
		tmpBase string
	)
	const maxTmpAttempts = 16
	for attempt := 0; attempt < maxTmpAttempts; attempt++ {
		suffix, randErr := randomTempSuffix()
		if randErr != nil {
			return "", fmt.Errorf("generate temp filename: %w", randErr)
		}
		tmpBase = fmt.Sprintf(".%s.%s.tmp", base, suffix)
		if parentRel == "" {
			tmpRel = tmpBase
		} else {
			tmpRel = parentRel + "/" + tmpBase
		}
		f, openErr := rootHandle.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr == nil {
			tmp = f
			break
		}
		if errors.Is(openErr, os.ErrExist) {
			continue
		}
		return "", openErr
	}
	if tmp == nil {
		return "", fmt.Errorf("failed to create unique temporary file for %s", fullTarget)
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = rootHandle.Remove(tmpRel)
		}
	}()

	if err := writeChmodSyncClose(tmp, data, targetPerm); err != nil {
		return "", err
	}

	// Pass 5: narrow TOCTOU re-check of parent segments and leaf inside rootHandle
	// immediately before atomic rename.
	for i := 0; i < len(stack)-1; i++ {
		segSlash := strings.Join(stack[:i+1], "/")
		fullSeg := joinRootSegments(rootResolved, stack[:i+1])
		info, reErr := rootHandle.Lstat(segSlash)
		if reErr != nil {
			return "", reErr
		}
		if err := verifyParentDirInfo(info, fullSeg); err != nil {
			return "", err
		}
	}
	reLeafInfo, reLeafErr := rootHandle.Lstat(leafRel)
	switch {
	case reLeafErr == nil:
		if isInfoSymlinkOrJunction(reLeafInfo) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullTarget)
		}
		if !reLeafInfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrNotRegularFile, fullTarget)
		}
	case errors.Is(reLeafErr, os.ErrNotExist):
		// OK: leaf does not exist yet.
	default:
		return "", reLeafErr
	}

	tmpParts := make([]string, 0, len(stack)+1)
	tmpParts = append(tmpParts, rootResolved)
	tmpParts = append(tmpParts, stack[:len(stack)-1]...)
	tmpParts = append(tmpParts, tmpBase)
	fullTmp := filepath.Join(tmpParts...)
	if err := os.Rename(fullTmp, fullTarget); err != nil {
		return "", err
	}
	renamed = true
	return fullTarget, nil
}

// WriteContainedFileNoSymlinks verifies that targetPath is contained inside
// containmentRoot without symlinks or NTFS junctions and atomically writes data.
// When checkLink is nil, IsSymlinkOrJunction is used.
func WriteContainedFileNoSymlinks(
	containmentRoot, targetPath string,
	data []byte,
	perm os.FileMode,
	checkLink func(string) (bool, error),
) error {
	if checkLink == nil {
		checkLink = IsSymlinkOrJunction
	}
	verified, err := VerifyContainedNoSymlinks(containmentRoot, targetPath, checkLink)
	if err != nil {
		return err
	}
	isLink, linkErr := checkLink(verified)
	if linkErr != nil {
		return linkErr
	}
	if isLink {
		return fmt.Errorf("%w: refusing to write symlink or junction: %s", ErrSymlinkOrJunction, verified)
	}
	return WriteFileAtomicInRoot(containmentRoot, verified, data, perm)
}
