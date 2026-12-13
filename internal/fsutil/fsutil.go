// Package fsutil provides cross-platform, security-hardened filesystem helpers:
// symlink/NTFS-junction detection, os.Root-backed containment enforcement,
// bounded non-blocking regular-file UTF-8 reads, atomic file writes, and disk space checks.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const maxSymlinkHops = 40

// Sentinel errors returned by fsutil helpers.
var (
	ErrInvalidPath      = errors.New("invalid filesystem path")
	ErrSymlinkOrJunction = errors.New("refusing to traverse or modify symlink or junction")
	ErrPathEscapesRoot  = errors.New("path escapes root directory")
	ErrNotRegularFile   = errors.New("not a regular file")
	ErrFileTooLarge     = errors.New("file exceeds maximum allowed size")
	ErrInvalidUTF8      = errors.New("file is not valid UTF-8")
	ErrSymlinkLoop      = errors.New("symlink loop detected")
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

func validateRawPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: path contains NUL byte", ErrInvalidPath)
	}
	return nil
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
	if len(raw) >= 2 && raw[1] == ':' && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) {
		return true
	}
	return false
}

func splitRawSegments(p string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' || p[i] == '\\' {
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

func splitAnchorAndParts(p string) (string, []string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	hasRoot := false
	if len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\') {
		hasRoot = true
		for len(rest) > 0 && (rest[0] == '/' || rest[0] == '\\') {
			rest = rest[1:]
		}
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
	return anchor, splitRawSegments(rest)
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

func isWithinRoot(candidate, root string) bool {
	rel, err := filepath.Rel(root, candidate)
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

func stripWinExtendedPrefix(target string) string {
	if runtime.GOOS != "windows" {
		return target
	}
	if strings.HasPrefix(target, `\\?\UNC\`) {
		return `\\` + target[8:]
	}
	if strings.HasPrefix(target, `\\?\`) && len(target) >= 6 && target[5] == ':' {
		return target[4:]
	}
	return target
}

func hasDotDotSegment(p string) bool {
	for _, seg := range splitRawSegments(p) {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ResolvePathStrictCycles canonicalizes path while reliably returning
// ErrSymlinkLoop on direct, mutual, relative, or trailing-segment symlink cycles
// (even when the leaf does not exist).
func ResolvePathStrictCycles(path string) (string, error) {
	if err := validateRawPath(path); err != nil {
		return "", err
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	if !hasDotDotSegment(path) {
		resolved, evalErr := filepath.EvalSymlinks(absPath)
		if evalErr == nil {
			return filepath.Clean(resolved), nil
		}
		if isSymlinkLoopErr(evalErr) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, path)
		}
	}

	seen := make(map[string]*string)
	hops := 0

	var walk func(base string, parts []string) (string, error)
	walk = func(base string, parts []string) (string, error) {
		current := base
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				current = filepath.Dir(current)
				continue
			}
			cand := filepath.Join(current, part)
			info, statErr := os.Lstat(cand)
			if statErr != nil {
				if isSymlinkLoopErr(statErr) {
					return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, path)
				}
				current = cand
				continue
			}
			if !isInfoSymlinkOrJunction(info) {
				current = cand
				continue
			}

			key := normalizePathKey(cand)
			if cached, exists := seen[key]; exists {
				if cached == nil {
					return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, path)
				}
				current = *cached
				continue
			}

			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("%w: too many levels of symbolic links while resolving %s", ErrSymlinkLoop, path)
			}

			seen[key] = nil
			linkTarget, readErr := os.Readlink(cand)
			if readErr != nil {
				if isSymlinkLoopErr(readErr) {
					return "", fmt.Errorf("%w: %s", ErrSymlinkLoop, path)
				}
				resolvedCand := cand
				seen[key] = &resolvedCand
				current = cand
				continue
			}

			linkTarget = stripWinExtendedPrefix(linkTarget)
			var nextBase string
			var nextParts []string
			if filepath.IsAbs(linkTarget) {
				nextBase, nextParts = splitAnchorAndParts(linkTarget)
			} else {
				nextBase = current
				nextParts = splitRawSegments(linkTarget)
			}

			resolvedTarget, walkErr := walk(nextBase, nextParts)
			if walkErr != nil {
				return "", walkErr
			}
			seen[key] = &resolvedTarget
			current = resolvedTarget
		}
		return current, nil
	}

	anchor, parts := splitAnchorAndParts(absPath)
	resolved, err := walk(anchor, parts)
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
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
		relParts := splitRawSegments(target)
		if !IsAnchoredPath(root) {
			rootParts := filterNonDot(splitRawSegments(root))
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
	if rel, ok := extractRelPartsAgainstBase(target, rootAbs); ok {
		return rel, nil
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

// EnsureContained verifies that target stays strictly inside root and that no
// existing intermediate component or leaf inside root is a symlink or NTFS junction.
//
// Uses Go 1.24 os.Root for TOCTOU-hardened per-component inspection and supports
// non-existent target files (e.g. before creating a new file inside root).
// Returns the canonical resolved target path inside canonical root.
func EnsureContained(root, target string) (string, error) {
	if err := validateRawPath(root); err != nil {
		return "", fmt.Errorf("invalid root: %w", err)
	}
	if err := validateRawPath(target); err != nil {
		return "", fmt.Errorf("invalid target: %w", err)
	}

	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root %s: %w", root, err)
	}
	rootResolved, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", fmt.Errorf("resolve root %s: %w", root, err)
	}
	rootResolved = filepath.Clean(rootResolved)

	rootInfo, err := os.Stat(rootResolved)
	if err != nil {
		return "", fmt.Errorf("stat root %s: %w", rootResolved, err)
	}
	if !rootInfo.IsDir() {
		return "", fmt.Errorf("root path is not a directory: %s", rootResolved)
	}

	relParts, err := resolveContainedRelParts(root, rootAbs, rootResolved, target)
	if err != nil {
		return "", err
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
				return "", fmt.Errorf("%w: %s (root %s)", ErrPathEscapesRoot, target, rootResolved)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, part)
		relSlash := strings.Join(stack, "/")
		fullComponent := filepath.Join(rootResolved, filepath.FromSlash(relSlash))

		info, lstatErr := rootHandle.Lstat(relSlash)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) || isNotDirErr(lstatErr) {
				continue
			}
			return "", fmt.Errorf("inspect path component %s: %w", fullComponent, lstatErr)
		}
		if isInfoSymlinkOrJunction(info) {
			return "", fmt.Errorf("%w: %s", ErrSymlinkOrJunction, fullComponent)
		}
	}

	candidate := rootResolved
	if len(stack) > 0 {
		candidate = filepath.Join(rootResolved, filepath.FromSlash(strings.Join(stack, "/")))
	}
	resolved, err := ResolvePathStrictCycles(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve target %s: %w", target, err)
	}
	if !isWithinRoot(resolved, rootResolved) {
		return "", fmt.Errorf("%w: %s resolves outside %s", ErrPathEscapesRoot, target, rootResolved)
	}
	return resolved, nil
}

// OpenInRoot verifies relPath stays strictly inside root with no symlinks or
// junctions, and opens the file via Go 1.24 os.Root for kernel-enforced containment.
func OpenInRoot(root, relPath string) (*os.File, error) {
	resolved, err := EnsureContained(root, relPath)
	if err != nil {
		return nil, err
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	rootResolved, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(rootResolved, resolved)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(rootResolved)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	return r.Open(filepath.ToSlash(rel))
}

// ReadRegularUTF8Bounded opens path non-blocking without following symlinks or
// junctions, verifies via fstat that it is a regular file, reads at most maxBytes
// bytes, validates strict UTF-8, and returns the decoded text.
func ReadRegularUTF8Bounded(path string, maxBytes int64) (string, error) {
	if err := validateRawPath(path); err != nil {
		return "", err
	}
	if maxBytes < 0 {
		return "", fmt.Errorf("maxBytes must be non-negative (got %d)", maxBytes)
	}

	f, info, err := openRegularReadOnly(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if info.Size() > maxBytes {
		return "", &FileTooLargeError{Path: path, MaxBytes: maxBytes}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", &FileTooLargeError{Path: path, MaxBytes: maxBytes}
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%w: %s", ErrInvalidUTF8, path)
	}
	return string(data), nil
}

// ReadRegularUTF8InRoot combines EnsureContained with ReadRegularUTF8Bounded so
// callers reading repo-relative files get containment, symlink/junction rejection,
// non-blocking FIFO protection, size capping, and strict UTF-8 validation in one call.
func ReadRegularUTF8InRoot(root, relPath string, maxBytes int64) (string, error) {
	resolved, err := EnsureContained(root, relPath)
	if err != nil {
		return "", err
	}
	return ReadRegularUTF8Bounded(resolved, maxBytes)
}

// checkNearestExistingParentNotSymlink ensures dir (or the closest existing
// ancestor if dir does not yet exist) is not a symlink or NTFS junction.
func checkNearestExistingParentNotSymlink(dir string) error {
	cur := filepath.Clean(dir)
	for {
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				parent := filepath.Dir(cur)
				if parent == cur {
					return nil
				}
				cur = parent
				continue
			}
			return err
		}
		if isInfoSymlinkOrJunction(info) {
			return fmt.Errorf("%w: parent directory %s", ErrSymlinkOrJunction, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("parent path is not a directory: %s", cur)
		}
		return nil
	}
}

// WriteFileAtomic atomically writes data to path via a sibling temporary file,
// syncing to disk before renaming.
//
// Rejects symlinked/junction targets and symlinked/junction parent directories.
// If path already exists and perm is 0, preserves the existing file's permissions;
// if path does not exist and perm is 0, defaults to 0o644. Explicit non-zero perm
// always overrides the file mode.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := validateRawPath(path); err != nil {
		return err
	}
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." || base == string(os.PathSeparator) {
		return fmt.Errorf("%w: %s", ErrInvalidPath, path)
	}

	if err := checkNearestExistingParentNotSymlink(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	isDirLink, err := IsSymlinkOrJunction(dir)
	if err != nil {
		return err
	}
	if isDirLink {
		return fmt.Errorf("%w: parent directory %s", ErrSymlinkOrJunction, dir)
	}

	isTargetLink, err := IsSymlinkOrJunction(cleanPath)
	if err != nil {
		return err
	}
	if isTargetLink {
		return fmt.Errorf("%w: %s", ErrSymlinkOrJunction, cleanPath)
	}

	targetPerm := perm.Perm()
	existingInfo, statErr := os.Lstat(cleanPath)
	switch {
	case statErr == nil:
		if isInfoSymlinkOrJunction(existingInfo) {
			return fmt.Errorf("%w: %s", ErrSymlinkOrJunction, cleanPath)
		}
		if !existingInfo.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotRegularFile, cleanPath)
		}
		if targetPerm == 0 {
			targetPerm = existingInfo.Mode().Perm()
		}
	case errors.Is(statErr, os.ErrNotExist):
		if targetPerm == 0 {
			targetPerm = 0o644
		}
	default:
		return statErr
	}

	tmp, err := os.CreateTemp(dir, "."+base+".*.tmp")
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

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, targetPerm); err != nil {
		return err
	}

	// Narrow TOCTOU window: re-check target is not a symlink right before rename.
	isTargetLink, err = IsSymlinkOrJunction(cleanPath)
	if err != nil {
		return err
	}
	if isTargetLink {
		return fmt.Errorf("%w: %s", ErrSymlinkOrJunction, cleanPath)
	}

	if err := os.Rename(tmpName, cleanPath); err != nil {
		return err
	}
	renamed = true
	return nil
}
