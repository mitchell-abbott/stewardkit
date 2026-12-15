package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func splitRawPathPartsOS(p string, isWin bool) []string {
	var parts []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' || (isWin && p[i] == '\\') {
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

func splitAnchorForSafeWalk(raw, defaultBase string) (string, []string) {
	isWin := runtime.GOOS == "windows"
	if filepath.IsAbs(raw) {
		vol := filepath.VolumeName(raw)
		rest := raw[len(vol):]
		for len(rest) > 0 && (rest[0] == '/' || (isWin && rest[0] == '\\')) {
			rest = rest[1:]
		}
		return vol + string(os.PathSeparator), splitRawPathPartsOS(rest, isWin)
	}
	if isWin {
		vol := filepath.VolumeName(raw)
		rest := raw[len(vol):]
		hasRoot := len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\')
		if vol != "" {
			driveCwd, err := filepath.Abs(vol)
			if err != nil {
				driveCwd = vol + string(os.PathSeparator)
			} else if resolved, rerr := ResolvePathStrictCycles(driveCwd); rerr == nil {
				driveCwd = stripWinExtendedPrefix(resolved)
			}
			for len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\') {
				rest = rest[1:]
			}
			return driveCwd, splitRawPathPartsOS(rest, true)
		}
		if hasRoot {
			baseVol := filepath.VolumeName(defaultBase)
			for len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\') {
				rest = rest[1:]
			}
			return baseVol + string(os.PathSeparator), splitRawPathPartsOS(rest, true)
		}
	}
	return defaultBase, splitRawPathPartsOS(raw, isWin)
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

	// Reject paths whose final non-empty segment is "." or ".." upfront.
	rawParts := splitRawPathPartsOS(rawOut[len(filepath.VolumeName(rawOut)):], isWin)
	if len(rawParts) == 0 {
		return "", fmt.Errorf("%w: output path must reference a regular file: %s", ErrInvalidPath, outPath)
	}
	if lastSeg := rawParts[len(rawParts)-1]; lastSeg == "." || lastSeg == ".." {
		return "", fmt.Errorf("%w: output path must reference a regular file, not %q: %s", ErrInvalidPath, lastSeg, outPath)
	}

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

	if matchedAnc := findRepoAncestor(current, resolvedRepo, repoInfo); matchedAnc != "" {
		rel, rerr := filepath.Rel(matchedAnc, current)
		if rerr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", current, rerr)
		}
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return "", fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, outPath, resolvedRepo)
		}
		relParts := splitRawPathPartsOS(rel, isWin)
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
	rootHandle, err := os.OpenRoot(rootResolved)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", rootResolved, err)
	}
	defer rootHandle.Close()

	stack := make([]string, 0, len(relParts))
	for _, part := range relParts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("%w: path escapes root %s", ErrPathEscapesRoot, rootResolved)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, part)
		relSlash := strings.Join(stack, "/")
		fullComp := filepath.Join(append([]string{rootResolved}, stack...)...)
		info, lstatErr := rootHandle.Lstat(relSlash)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) || isNotDirErr(lstatErr) {
				continue
			}
			return "", fmt.Errorf("inspect path component %s: %w", fullComp, lstatErr)
		}
		if isInfoSymlinkOrJunction(info) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullComp)
		}
	}
	if len(stack) == 0 {
		return "", fmt.Errorf("%w: empty relative path", ErrInvalidPath)
	}

	// Create missing parent directories inside rootHandle one segment at a time.
	for i := 0; i < len(stack)-1; i++ {
		segSlash := strings.Join(stack[:i+1], "/")
		fullSeg := filepath.Join(append([]string{rootResolved}, stack[:i+1]...)...)
		info, lstatErr := rootHandle.Lstat(segSlash)
		switch {
		case lstatErr == nil:
			if isInfoSymlinkOrJunction(info) {
				return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullSeg)
			}
			if !info.IsDir() {
				return "", fmt.Errorf("parent path is not a directory: %s", fullSeg)
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			if mkErr := rootHandle.Mkdir(segSlash, 0o755); mkErr != nil {
				if errors.Is(mkErr, os.ErrExist) {
					reInfo, reErr := rootHandle.Lstat(segSlash)
					if reErr != nil {
						return "", reErr
					}
					if isInfoSymlinkOrJunction(reInfo) {
						return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullSeg)
					}
					if !reInfo.IsDir() {
						return "", fmt.Errorf("parent path is not a directory: %s", fullSeg)
					}
				} else {
					return "", mkErr
				}
			}
		default:
			return "", lstatErr
		}
	}

	leafRel := strings.Join(stack, "/")
	fullTarget := filepath.Join(append([]string{rootResolved}, stack...)...)
	if !IsWithinRoot(rootResolved, fullTarget) {
		return "", fmt.Errorf("%w: %s resolves outside %s", ErrPathEscapesRoot, fullTarget, rootResolved)
	}

	targetPerm := perm.Perm()
	existingInfo, statErr := rootHandle.Lstat(leafRel)
	switch {
	case statErr == nil:
		if isInfoSymlinkOrJunction(existingInfo) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullTarget)
		}
		if !existingInfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrNotRegularFile, fullTarget)
		}
		if targetPerm == 0 {
			targetPerm = existingInfo.Mode().Perm()
		}
	case errors.Is(statErr, os.ErrNotExist):
		if targetPerm == 0 {
			targetPerm = 0o644
		}
	default:
		return "", statErr
	}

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

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(targetPerm); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	// Narrow TOCTOU re-check before atomic rename.
	for i := 0; i < len(stack)-1; i++ {
		segSlash := strings.Join(stack[:i+1], "/")
		fullSeg := filepath.Join(append([]string{rootResolved}, stack[:i+1]...)...)
		info, reErr := rootHandle.Lstat(segSlash)
		if reErr != nil {
			return "", reErr
		}
		if isInfoSymlinkOrJunction(info) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullSeg)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("parent path is not a directory: %s", fullSeg)
		}
	}
	if reLeafInfo, reLeafErr := rootHandle.Lstat(leafRel); reLeafErr == nil {
		if isInfoSymlinkOrJunction(reLeafInfo) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullTarget)
		}
		if !reLeafInfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrNotRegularFile, fullTarget)
		}
	} else if !errors.Is(reLeafErr, os.ErrNotExist) {
		return "", reLeafErr
	}

	tmpParts := append([]string{rootResolved}, stack[:len(stack)-1]...)
	tmpParts = append(tmpParts, tmpBase)
	fullTmp := filepath.Join(tmpParts...)
	if err := os.Rename(fullTmp, fullTarget); err != nil {
		return "", err
	}
	renamed = true
	return fullTarget, nil
}
