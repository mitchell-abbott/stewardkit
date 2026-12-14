package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func findRepoAncestor(p, resolvedRepo string) string {
	if resolvedRepo == "" {
		return ""
	}
	if IsWithinRoot(resolvedRepo, p) {
		return resolvedRepo
	}
	repoInfo, repoErr := os.Stat(resolvedRepo)
	if repoErr != nil {
		return ""
	}
	cur := filepath.Clean(p)
	for {
		isLink, linkErr := IsSymlinkOrJunction(cur)
		if linkErr == nil && !isLink {
			if info, err := os.Stat(cur); err == nil && os.SameFile(info, repoInfo) {
				return cur
			}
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
//   - Rejects empty/whitespace paths, NUL bytes, and trailing path separators.
//   - Walks path segments from the resolved anchor, rejecting symlinks/junctions
//     inside repoRoot, symlink/junction final leaf targets, dangling or
//     non-directory intermediate symlinks, symlink loops, and non-regular targets.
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

	rawOut := stripWinExtendedPrefix(outPath)
	if strings.HasSuffix(outPath, "/") || strings.HasSuffix(rawOut, "/") ||
		(runtime.GOOS == "windows" && (strings.HasSuffix(outPath, `\`) || strings.HasSuffix(rawOut, `\`))) {
		return "", fmt.Errorf("%w: output path must not end with a path separator: %s", ErrInvalidPath, outPath)
	}

	resolvedRepo := ""
	if strings.TrimSpace(repoRoot) != "" {
		r, err := ResolvePathStrictCycles(repoRoot)
		if err != nil {
			return "", fmt.Errorf("unable to resolve repository root %s: %w", repoRoot, err)
		}
		resolvedRepo = stripWinExtendedPrefix(r)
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

	current, initialParts := splitAnchorForWalk(rawOut, cwdResolved)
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

		insideRepo := findRepoAncestor(current, resolvedRepo) != ""
		isFinalLeaf := true
		for _, rem := range pending {
			if rem != "" && rem != "." {
				isFinalLeaf = false
				break
			}
		}

		if isLink {
			if insideRepo {
				return "", fmt.Errorf("%w: refusing to traverse or write through symlink inside repository: %s", ErrSymlinkOrJunction, candidate)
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
			targetBase, targetParts := splitAnchorForWalk(rawTarget, current)
			current = targetBase
			nextPending := make([]string, 0, len(targetParts)+len(pending))
			nextPending = append(nextPending, targetParts...)
			nextPending = append(nextPending, pending...)
			pending = nextPending
			continue
		}

		if resolved, rerr := filepath.EvalSymlinks(candidate); rerr == nil {
			current = stripWinExtendedPrefix(resolved)
		} else {
			current = candidate
		}
	}

	isLink, linkErr := IsSymlinkOrJunction(current)
	if linkErr != nil {
		return "", fmt.Errorf("unable to inspect output path %s: %w", current, linkErr)
	}
	if isLink {
		return "", fmt.Errorf("%w: refusing to write output through symlink: %s", ErrSymlinkOrJunction, current)
	}
	if info, lerr := os.Lstat(current); lerr == nil {
		if info.IsDir() {
			return "", fmt.Errorf("%w: output path must be a regular file, not a directory: %s", ErrNotRegularFile, current)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: output path must be a regular file: %s", ErrNotRegularFile, current)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("unable to inspect output path %s: %w", current, lerr)
	}

	if matchedAnc := findRepoAncestor(current, resolvedRepo); matchedAnc != "" {
		rel, rerr := filepath.Rel(matchedAnc, current)
		if rerr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", current, rerr)
		}
		current = filepath.Join(resolvedRepo, rel)
		contained, cerr := EnsureContained(resolvedRepo, current)
		if cerr != nil {
			return "", cerr
		}
		current = contained
		relInRoot, rerr := filepath.Rel(resolvedRepo, current)
		if rerr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", current, rerr)
		}
		if werr := WriteFileAtomicInRoot(resolvedRepo, relInRoot, data, 0o644); werr != nil {
			return "", fmt.Errorf("unable to write output to %s: %w", current, werr)
		}
		return current, nil
	}

	if werr := WriteFileAtomic(current, data, 0o600); werr != nil {
		return "", fmt.Errorf("unable to write output to %s: %w", current, werr)
	}
	return current, nil
}
