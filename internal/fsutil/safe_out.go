package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func splitAnchorForSafeWalk(raw, defaultBase string) (string, []string) {
	return splitAnchorForWalkWithResolver(raw, defaultBase, func(driveCwd string) string {
		if resolved, rerr := ResolvePathStrictCycles(driveCwd); rerr == nil {
			return stripWinExtendedPrefix(resolved)
		}
		return driveCwd
	})
}

// isWinGitShortname matches Windows NTFS 8.3 shortname aliases for `.git` (e.g., GIT~1).
func isWinGitShortname(seg string) bool {
	if len(seg) < 5 || !strings.EqualFold(seg[:4], "git~") {
		return false
	}
	for i := 4; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

// pathContainsDotGitSegment reports whether any path segment in p is `.git`
// (case-insensitively, plus Windows NTFS ADS, trailing-dot/space, and
// GIT~N / .GIT~N shortname aliases on Windows). Normal files such as
// `.gitignore`, `.gitattributes`, `.gitkeep`, and `.github/...` return false.
func pathContainsDotGitSegment(p string) bool {
	return pathContainsDotGitSegmentForOS(p, runtime.GOOS == "windows")
}

func pathContainsDotGitSegmentForOS(p string, isWin bool) bool {
	trimmed := p
	if isWin {
		trimmed = stripWinExtendedPrefixAlways(trimmed)
	}
	if vol := filepath.VolumeName(trimmed); vol != "" {
		trimmed = trimmed[len(vol):]
	} else if isWin && len(trimmed) >= 2 && trimmed[1] == ':' &&
		((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) {
		trimmed = trimmed[2:]
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if strings.EqualFold(seg, ".git") {
			return true
		}
		if isWin {
			segNoADS, _, _ := strings.Cut(seg, ":")
			clean := strings.TrimRight(segNoADS, ". ")
			if strings.EqualFold(clean, ".git") || isWinGitShortname(clean) ||
				(strings.HasPrefix(clean, ".") && isWinGitShortname(clean[1:])) {
				return true
			}
		}
	}
	return false
}

func findRepoAncestor(p, resolvedRepo string, repoInfo os.FileInfo) string {
	if resolvedRepo == "" {
		return ""
	}
	if IsWithinRoot(resolvedRepo, p) {
		return resolvedRepo
	}
	if repoInfo == nil {
		return ""
	}
	cur := filepath.Clean(p)
	for {
		if linfo, err := os.Lstat(cur); err == nil && !isInfoSymlinkOrJunction(linfo) && os.SameFile(linfo, repoInfo) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

// WriteFileSafelyForRepo atomically writes data to outPath while enforcing the
// same containment and symlink-safety guarantees as sweep-prep's bundle writer:
//   - Rejects empty/whitespace paths, NUL bytes, trailing path separators, and
//     paths ending in `.` or `..`.
//   - Walks path segments OS-awarely (preserving literal `\` on POSIX) from the
//     resolved anchor in O(D) syscalls, rejecting symlinks/junctions inside
//     repoRoot, symlink/junction final leaf targets, dangling or non-directory
//     intermediate symlinks, symlink loops, and non-regular targets.
//   - Uses WriteFileAtomicInRoot (0644) when the resolved target falls inside
//     repoRoot, and WriteFileAtomic (0600) when writing outside repoRoot.
//
// Callers should expand leading `~` (e.g. via config.ExpandUser) before calling.
func WriteFileSafelyForRepo(outPath, repoRoot string, data []byte) (string, error) {
	if strings.TrimSpace(outPath) == "" {
		return "", fmt.Errorf("%w: output path must be non-empty", ErrInvalidPath)
	}
	if strings.ContainsRune(outPath, 0) {
		return "", fmt.Errorf("%w: output path must not contain NUL bytes", ErrInvalidPath)
	}

	isWin := runtime.GOOS == "windows"
	rawOut := stripWinExtendedPrefix(outPath)
	if strings.HasSuffix(outPath, "/") || strings.HasSuffix(rawOut, "/") ||
		(isWin && (strings.HasSuffix(outPath, `\`) || strings.HasSuffix(rawOut, `\`))) {
		return "", fmt.Errorf("%w: output path must not end with a path separator: %s", ErrInvalidPath, outPath)
	}
	if vol := filepath.VolumeName(rawOut); vol != "" && strings.TrimRight(rawOut[len(vol):], `/\`) == "" {
		return "", fmt.Errorf("%w: output path must reference a regular file: %s", ErrInvalidPath, outPath)
	}

	// Reject bare root paths upfront; defer "." / ".." leaf rejection until after
	// segment walking so symlink/non-directory traversals (e.g. symlink/x/..) report
	// the underlying symlink/traversal error first while still failing closed before any write.
	rawParts := SplitRawSegmentsOS(rawOut[len(filepath.VolumeName(rawOut)):])
	if len(rawParts) == 0 {
		return "", fmt.Errorf("%w: output path must reference a regular file: %s", ErrInvalidPath, outPath)
	}
	lastSeg := rawParts[len(rawParts)-1]

	resolvedRepo := ""
	var repoInfo os.FileInfo
	if strings.TrimSpace(repoRoot) != "" {
		r, err := ResolvePathStrictCycles(repoRoot)
		if err != nil {
			return "", fmt.Errorf("unable to resolve repository root %s: %w", repoRoot, err)
		}
		resolvedRepo = stripWinExtendedPrefix(r)
		repoInfo, _ = os.Stat(resolvedRepo)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("unable to resolve output path %s: %w", rawOut, err)
	}
	cwdResolved, err := ResolvePathStrictCycles(cwd)
	if err != nil {
		return "", fmt.Errorf("unable to resolve output path %s: %w", rawOut, err)
	}
	cwdResolved = stripWinExtendedPrefix(cwdResolved)

	current, initialParts := splitAnchorForSafeWalk(rawOut, cwdResolved)
	pending := make([]string, len(initialParts))
	copy(pending, initialParts)
	symlinkHops := 0

	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			curSt, statErr := os.Stat(current)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) || isNotDirErr(statErr) {
					return "", fmt.Errorf("cannot traverse parent '..' from non-directory path: %s: %w", current, statErr)
				}
				return "", fmt.Errorf("unable to inspect output path %s: %w", current, statErr)
			}
			if !curSt.IsDir() {
				return "", fmt.Errorf("cannot traverse parent '..' from non-directory path: %s", current)
			}
			current = filepath.Dir(current)
			continue
		}

		curSt, statErr := os.Stat(current)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			if isNotDirErr(statErr) {
				return "", fmt.Errorf("path component is not a directory: %s: %w", current, statErr)
			}
			return "", fmt.Errorf("unable to inspect output path %s: %w", current, statErr)
		}
		if statErr == nil && !curSt.IsDir() {
			return "", fmt.Errorf("path component is not a directory: %s", current)
		}

		candidate := filepath.Join(current, part)
		isLink, linkErr := IsSymlinkOrJunction(candidate)
		if linkErr != nil {
			return "", fmt.Errorf("unable to inspect output path %s: %w", candidate, linkErr)
		}

		if isLink {
			insideRepo := findRepoAncestor(current, resolvedRepo, repoInfo) != ""
			if insideRepo {
				return "", fmt.Errorf("%w: refusing to traverse or write through symlink inside repository: %s", ErrSymlinkOrJunction, candidate)
			}
			isFinalLeaf := true
			for _, rem := range pending {
				if rem != "" && rem != "." {
					isFinalLeaf = false
					break
				}
			}
			if isFinalLeaf {
				return "", fmt.Errorf("%w: refusing to write output through symlink: %s", ErrSymlinkOrJunction, candidate)
			}

			linkSt, lerr := os.Stat(candidate)
			if lerr != nil {
				if isSymlinkLoopErr(lerr) {
					return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, outPath)
				}
				if errors.Is(lerr, os.ErrNotExist) || isNotDirErr(lerr) {
					return "", fmt.Errorf("%w: refusing to traverse dangling or non-directory symlink: %s", ErrSymlinkOrJunction, candidate)
				}
				return "", fmt.Errorf("unable to inspect symlink %s: %w", candidate, lerr)
			}
			if !linkSt.IsDir() {
				return "", fmt.Errorf("%w: refusing to traverse dangling or non-directory symlink: %s", ErrSymlinkOrJunction, candidate)
			}

			symlinkHops++
			if symlinkHops > maxSymlinkHops {
				return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, outPath)
			}

			rawTarget, rerr := os.Readlink(candidate)
			if rerr != nil {
				return "", fmt.Errorf("unable to resolve symlink %s: %w", candidate, rerr)
			}
			rawTarget = stripWinExtendedPrefix(rawTarget)
			targetBase, targetParts := splitAnchorForSafeWalk(rawTarget, current)
			current = targetBase
			nextPending := make([]string, 0, len(targetParts)+len(pending))
			nextPending = append(nextPending, targetParts...)
			nextPending = append(nextPending, pending...)
			pending = nextPending
			continue
		}

		current = candidate
	}

	if lastSeg == "." || lastSeg == ".." {
		return "", fmt.Errorf("%w: output path must reference a regular file, not %q: %s", ErrInvalidPath, lastSeg, outPath)
	}

	if info, lerr := os.Lstat(current); lerr == nil {
		if isInfoSymlinkOrJunction(info) {
			return "", fmt.Errorf("%w: refusing to write output through symlink: %s", ErrSymlinkOrJunction, current)
		}
		if info.IsDir() {
			return "", fmt.Errorf("%w: output path must be a regular file, not a directory: %s", ErrNotRegularFile, current)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: output path must be a regular file: %s", ErrNotRegularFile, current)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("unable to inspect output path %s: %w", current, lerr)
	}

	if pathContainsDotGitSegment(rawOut) || pathContainsDotGitSegment(current) {
		return "", fmt.Errorf("%w: refusing to write inside .git control directory: %s", ErrInvalidPath, outPath)
	}

	if matchedAnc := findRepoAncestor(current, resolvedRepo, repoInfo); matchedAnc != "" {
		rel, rerr := filepath.Rel(matchedAnc, current)
		if rerr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", current, rerr)
		}
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return "", fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, outPath, resolvedRepo)
		}
		relParts := SplitRawSegmentsOS(rel)
		writtenPath, werr := writeFileAtomicInRootSegments(resolvedRepo, relParts, data, 0o644)
		if werr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", filepath.Join(resolvedRepo, rel), werr)
		}
		return writtenPath, nil
	}

	if werr := WriteFileAtomic(current, data, 0o600); werr != nil {
		return "", fmt.Errorf("unable to write output to %s: %w", current, werr)
	}
	return current, nil
}

// writeFileAtomicInRootSegments atomically writes data to relParts strictly
// inside rootResolved via Go 1.24 os.Root using already OS-awarely split path
// segments (preserving literal '\' filenames on POSIX while splitting on '\' on Windows).
func writeFileAtomicInRootSegments(rootResolved string, relParts []string, data []byte, perm os.FileMode) (string, error) {
	if len(relParts) == 0 {
		return "", fmt.Errorf("%w: empty relative path", ErrInvalidPath)
	}
	return writeFileAtomicInResolvedRoot(rootResolved, "", relParts, false, data, perm)
}
