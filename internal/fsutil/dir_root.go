package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrNotDirectory is returned when a required directory path component exists
// as a non-directory entry (such as a regular file or FIFO).
var ErrNotDirectory = errors.New("path component is not a directory")

func volumeNameForOS(p, goos string) string {
	if goos != "windows" {
		return ""
	}
	if len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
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

// StripTrailingDirMarkers removes trailing path separators and trailing `/.`
// (and `\.` on Windows) components without mutating filesystem roots,
// preventing `os.Lstat("link/")` or `os.Lstat("link/.")` from dereferencing a
// symlink leaf.
func StripTrailingDirMarkers(raw string) string {
	return StripTrailingDirMarkersForOS(raw, runtime.GOOS)
}

// StripTrailingDirMarkersForOS is the OS-parameterized variant of
// StripTrailingDirMarkers. On POSIX, literal backslash characters are preserved;
// on Windows, both `/` and `\` are treated as separators while preserving drive,
// UNC, and extended-length (`\\?\`, `\\?\UNC\`, `\\.\UNC\`) roots.
func StripTrailingDirMarkersForOS(raw, goos string) string {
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

// PathHasDotDotSegment reports whether p contains any raw `..` path segment
// using the current OS separator rules (preserving literal `\` on POSIX).
func PathHasDotDotSegment(p string) bool {
	return PathHasDotDotSegmentForOS(p, runtime.GOOS)
}

// PathHasDotDotSegmentForOS reports whether p contains any raw `..` path
// segment for the specified target GOOS.
func PathHasDotDotSegmentForOS(p, goos string) bool {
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

// CheckSymlinksBeforeDotDot walks raw path segments without lexically cleaning
// `..` first; whenever a `..` segment appears, it Lstats the immediately
// preceding path prefix and fails closed with ErrSymlinkOrJunction if that
// prefix is a symlink or junction (blocking `real/link/..` and
// `real/link/sub/../..`).
func CheckSymlinksBeforeDotDot(raw string) error {
	return checkSymlinksBeforeDotDotForOS(raw, runtime.GOOS)
}

func checkSymlinksBeforeDotDotForOS(raw, goos string) error {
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
				if linfo, lerr := os.Lstat(cand); lerr == nil && IsInfoSymlinkOrJunction(linfo) {
					return fmt.Errorf("%w: path traverses symlink or junction before '..': %s", ErrSymlinkOrJunction, raw)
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

// VerifyExistingDirNotSymlink inspects path via os.Lstat after stripping
// trailing directory markers (`/` and `/.`). Missing paths return nil; existing
// symlinks or junctions return an error wrapping ErrSymlinkOrJunction; existing
// non-directory entries return an error.
func VerifyExistingDirNotSymlink(path string) error {
	if err := validateRawPath(path); err != nil {
		return err
	}
	stripped := StripTrailingDirMarkers(path)
	info, err := os.Lstat(stripped)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("unable to inspect directory %s: %w", path, err)
	}
	if IsInfoSymlinkOrJunction(info) {
		return fmt.Errorf("%w: refusing symlink or junction directory: %s", ErrSymlinkOrJunction, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotDirectory, path)
	}
	return nil
}

// ValidateDirPathNoSymlinkLeaf checks that rawDir does not resolve through a
// symlink or junction leaf (including `link/`, `link/.`, and `real/link/..`
// forms) and returns the verified, strictly resolved directory path.
func ValidateDirPathNoSymlinkLeaf(rawDir string) (string, error) {
	if err := validateRawPath(rawDir); err != nil {
		return "", err
	}
	stripped := StripTrailingDirMarkers(rawDir)
	if err := VerifyExistingDirNotSymlink(stripped); err != nil {
		return "", err
	}

	resolvedRaw, err := ResolveDirStrictCycles(rawDir)
	if err != nil {
		return "", err
	}

	if PathHasDotDotSegment(rawDir) {
		if err := CheckSymlinksBeforeDotDot(rawDir); err != nil {
			return "", err
		}
		cleaned := filepath.Clean(stripped)
		if err := VerifyExistingDirNotSymlink(cleaned); err != nil {
			return "", err
		}
		resolvedClean, cerr := ResolveDirStrictCycles(cleaned)
		if cerr != nil {
			return "", cerr
		}
		if !equalCleanPath(resolvedRaw, resolvedClean) {
			return "", fmt.Errorf("%w: directory traverses symlink or junction via '..': %s", ErrSymlinkOrJunction, rawDir)
		}
	}

	resolved := filepath.Clean(resolvedRaw)
	if err := VerifyExistingDirNotSymlink(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// OpenVerifiedDirRoot opens dir via os.OpenRoot after stripping trailing
// directory markers, verifying via os.Lstat that dir is a real directory (not a
// symlink or junction), and confirming via Stat(".") + os.SameFile that the
// opened root matches the Lstat'd directory.
func OpenVerifiedDirRoot(dir string) (*os.Root, error) {
	if err := validateRawPath(dir); err != nil {
		return nil, err
	}
	stripped := StripTrailingDirMarkers(dir)
	linfo, lerr := os.Lstat(stripped)
	if lerr != nil {
		return nil, lerr
	}
	if IsInfoSymlinkOrJunction(linfo) {
		return nil, fmt.Errorf("%w: refusing symlink or junction directory: %s", ErrSymlinkOrJunction, dir)
	}
	if !linfo.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNotDirectory, dir)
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
	if IsInfoSymlinkOrJunction(rootStat) || !rootStat.IsDir() || !os.SameFile(linfo, rootStat) {
		_ = rootHandle.Close()
		return nil, fmt.Errorf("%w: directory resolved through symlink or changed during open: %s", ErrSymlinkOrJunction, dir)
	}
	return rootHandle, nil
}

func validateDirSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) || strings.ContainsRune(seg, 0) {
		return fmt.Errorf("%w: invalid directory segment: %s", ErrInvalidPath, seg)
	}
	return nil
}

func isRootPathEscapeErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "path escapes from parent")
}

func classifyChildRootErr(op, path string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	if isSymlinkOpenErr(err) || isSymlinkLoopErr(err) || isRootPathEscapeErr(err) {
		return fmt.Errorf("%w: %s %s: %w", ErrSymlinkOrJunction, op, path, err)
	}
	if isNotDirErr(err) {
		return fmt.Errorf("%w: %s %s: %w", ErrNotDirectory, op, path, err)
	}
	return fmt.Errorf("unable to %s %s: %w", op, path, err)
}

func openVerifiedChildFromLstat(cur *os.Root, nextPath, seg string, linfo os.FileInfo) (*os.Root, string, error) {
	if IsInfoSymlinkOrJunction(linfo) {
		return nil, "", fmt.Errorf("%w: refusing symlink or junction directory: %s", ErrSymlinkOrJunction, nextPath)
	}
	if !linfo.IsDir() {
		return nil, "", fmt.Errorf("%w: %s", ErrNotDirectory, nextPath)
	}
	next, oerr := cur.OpenRoot(seg)
	if oerr != nil {
		return nil, "", classifyChildRootErr("open directory", nextPath, oerr)
	}
	nstat, serr := next.Stat(".")
	if serr != nil {
		_ = next.Close()
		return nil, "", classifyChildRootErr("stat directory", nextPath, serr)
	}
	if IsInfoSymlinkOrJunction(nstat) || !nstat.IsDir() || !os.SameFile(linfo, nstat) {
		_ = next.Close()
		return nil, "", fmt.Errorf("%w: directory resolved through symlink or changed during open: %s", ErrSymlinkOrJunction, nextPath)
	}
	return next, nextPath, nil
}

func stepVerifiedChildRoot(cur *os.Root, curPath, seg string) (*os.Root, string, error) {
	nextPath := filepath.Join(curPath, seg)
	linfo, lerr := cur.Lstat(seg)
	if lerr != nil {
		return nil, "", classifyChildRootErr("inspect directory", nextPath, lerr)
	}
	return openVerifiedChildFromLstat(cur, nextPath, seg, linfo)
}

func ensureAndStepVerifiedChildRoot(cur *os.Root, curPath, seg string, dirPerm os.FileMode) (*os.Root, string, error) {
	nextPath := filepath.Join(curPath, seg)
	linfo, lerr := cur.Lstat(seg)
	if lerr != nil {
		if !errors.Is(lerr, os.ErrNotExist) {
			return nil, "", classifyChildRootErr("inspect directory", nextPath, lerr)
		}
		if mkErr := cur.Mkdir(seg, dirPerm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, "", classifyChildRootErr("create directory", nextPath, mkErr)
		}
		linfo, lerr = cur.Lstat(seg)
		if lerr != nil {
			return nil, "", classifyChildRootErr("verify created directory", nextPath, lerr)
		}
	}
	return openVerifiedChildFromLstat(cur, nextPath, seg, linfo)
}

// OpenVerifiedSegmentsInRoot performs a read-only, anti-TOCTOU traversal from
// baseDir through each path segment using Lstat + OpenRoot + Stat(".") +
// os.SameFile at every level, rejecting any symlink, junction, non-directory,
// or invalid segment. Returns os.ErrNotExist when baseDir or any segment is
// absent, and closes all intermediate *os.Root handles before returning.
func OpenVerifiedSegmentsInRoot(baseDir string, segments []string) (*os.Root, string, error) {
	if err := validateRawPath(baseDir); err != nil {
		return nil, "", err
	}
	for _, seg := range segments {
		if err := validateDirSegment(seg); err != nil {
			return nil, "", err
		}
	}
	resolvedBase, err := ValidateDirPathNoSymlinkLeaf(baseDir)
	if err != nil {
		return nil, "", err
	}
	cur, err := OpenVerifiedDirRoot(resolvedBase)
	if err != nil {
		return nil, "", err
	}
	curPath := resolvedBase
	for _, seg := range segments {
		next, nextPath, stepErr := stepVerifiedChildRoot(cur, curPath, seg)
		if stepErr != nil {
			_ = cur.Close()
			return nil, "", stepErr
		}
		_ = cur.Close()
		cur = next
		curPath = nextPath
	}
	return cur, curPath, nil
}

// EnsureVerifiedSegmentsInRoot validates baseDir (rejecting symlink/junction
// leaves and symlink-before-`..` traversal), creates baseDir if missing, opens
// it via OpenVerifiedDirRoot, and descends/creates each segment one at a time
// via cur.Mkdir(seg, dirPerm) + Lstat + OpenRoot + Stat(".") + os.SameFile.
// Returns the verified leaf *os.Root handle and its full path, closing all
// intermediate handles before returning.
func EnsureVerifiedSegmentsInRoot(baseDir string, segments []string, dirPerm os.FileMode) (*os.Root, string, error) {
	if err := validateRawPath(baseDir); err != nil {
		return nil, "", err
	}
	for _, seg := range segments {
		if err := validateDirSegment(seg); err != nil {
			return nil, "", err
		}
	}
	if dirPerm == 0 {
		dirPerm = 0o700
	}
	resolvedBase, err := ValidateDirPathNoSymlinkLeaf(baseDir)
	if err != nil {
		return nil, "", err
	}
	if linfo, lerr := os.Lstat(resolvedBase); lerr == nil {
		if IsInfoSymlinkOrJunction(linfo) {
			return nil, "", fmt.Errorf("%w: refusing symlink or junction base directory: %s", ErrSymlinkOrJunction, baseDir)
		}
		if !linfo.IsDir() {
			return nil, "", fmt.Errorf("%w: base %s", ErrNotDirectory, baseDir)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(resolvedBase, dirPerm); mkErr != nil {
			return nil, "", fmt.Errorf("unable to create base directory %s: %w", resolvedBase, mkErr)
		}
	} else {
		return nil, "", fmt.Errorf("unable to inspect base directory %s: %w", baseDir, lerr)
	}

	cur, err := OpenVerifiedDirRoot(resolvedBase)
	if err != nil {
		return nil, "", err
	}
	curPath := resolvedBase
	for _, seg := range segments {
		next, nextPath, stepErr := ensureAndStepVerifiedChildRoot(cur, curPath, seg, dirPerm)
		if stepErr != nil {
			_ = cur.Close()
			return nil, "", stepErr
		}
		_ = cur.Close()
		cur = next
		curPath = nextPath
	}
	return cur, curPath, nil
}

func validateOpenRootSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." ||
		strings.ContainsRune(seg, '/') ||
		strings.ContainsRune(seg, 0) ||
		(runtime.GOOS == "windows" && strings.ContainsRune(seg, '\\')) {
		return fmt.Errorf("%w: invalid directory segment: %s", ErrInvalidPath, seg)
	}
	return nil
}

func splitOpenRootRelSegments(relPath string) ([]string, error) {
	if strings.ContainsRune(relPath, 0) {
		return nil, fmt.Errorf("%w: path contains NUL byte", ErrInvalidPath)
	}
	if IsAnchoredPath(relPath) {
		return nil, fmt.Errorf("%w: path must be relative: %s", ErrInvalidPath, relPath)
	}
	raw := splitRawSegments(relPath, runtime.GOOS == "windows")
	parts := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, fmt.Errorf("%w: parent traversal ('..') is not allowed: %s", ErrInvalidPath, relPath)
		}
		parts = append(parts, seg)
	}
	return parts, nil
}

// OpenVerifiedChildRoot opens direct child directory name inside parent as a
// confined *os.Root handle, enforcing Lstat -> reject symlink/junction ->
// verify directory -> parent.OpenRoot(name) -> Stat(".") -> os.SameFile.
// Missing children return os.ErrNotExist; symlinks/junctions wrap
// ErrSymlinkOrJunction; non-directory entries wrap ErrNotDirectory; invalid
// segment names wrap ErrInvalidPath.
func OpenVerifiedChildRoot(parent *os.Root, name string) (*os.Root, error) {
	if parent == nil {
		return nil, fmt.Errorf("%w: nil parent root", ErrInvalidPath)
	}
	if err := validateOpenRootSegment(name); err != nil {
		return nil, err
	}
	linfo, lerr := parent.Lstat(name)
	if lerr != nil {
		return nil, classifyChildRootErr("inspect directory", name, lerr)
	}
	next, _, err := openVerifiedChildFromLstat(parent, name, name, linfo)
	if err != nil {
		return nil, err
	}
	return next, nil
}

// OpenVerifiedSegmentsInOpenRoot descends zero or more directory segments from
// an already-open rootHandle via OpenVerifiedChildRoot. When len(segments) == 0,
// it returns (rootHandle, false, nil) so callers do not close the shared handle.
// Intermediate *os.Root handles are closed explicitly on every iteration
// (never via defer inside the loop).
func OpenVerifiedSegmentsInOpenRoot(rootHandle *os.Root, segments []string) (dirRoot *os.Root, owned bool, err error) {
	if rootHandle == nil {
		return nil, false, fmt.Errorf("%w: nil root handle", ErrInvalidPath)
	}
	if len(segments) == 0 {
		return rootHandle, false, nil
	}
	for _, seg := range segments {
		if err := validateOpenRootSegment(seg); err != nil {
			return nil, false, err
		}
	}
	cur := rootHandle
	curOwned := false
	for _, seg := range segments {
		next, stepErr := OpenVerifiedChildRoot(cur, seg)
		if stepErr != nil {
			if curOwned {
				_ = cur.Close()
			}
			return nil, false, stepErr
		}
		if curOwned {
			_ = cur.Close()
		}
		cur = next
		curOwned = true
	}
	return cur, curOwned, nil
}

// ValidateExistingAncestorsInOpenRoot walks every existing parent directory
// component of relPath inside rootHandle via OpenVerifiedChildRoot, stopping
// cleanly on the first os.ErrNotExist. It fails closed with
// ErrSymlinkOrJunction if any existing ancestor is a symlink/junction (or
// swaps concurrently), ErrNotDirectory if any existing ancestor is not a
// directory, or ErrInvalidPath if rootHandle is nil or relPath is invalid.
// Intermediate *os.Root handles are closed explicitly on every iteration.
func ValidateExistingAncestorsInOpenRoot(rootHandle *os.Root, relPath string) error {
	if rootHandle == nil {
		return fmt.Errorf("%w: nil root handle", ErrInvalidPath)
	}
	parts, err := splitOpenRootRelSegments(relPath)
	if err != nil {
		return err
	}
	if len(parts) <= 1 {
		return nil
	}
	cur := rootHandle
	curOwned := false
	walked := make([]string, 0, len(parts)-1)
	for _, seg := range parts[:len(parts)-1] {
		walked = append(walked, seg)
		next, stepErr := OpenVerifiedChildRoot(cur, seg)
		if curOwned {
			_ = cur.Close()
			curOwned = false
		}
		if stepErr != nil {
			if errors.Is(stepErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("parent path %s: %w", strings.Join(walked, "/"), stepErr)
		}
		cur = next
		curOwned = true
	}
	if curOwned {
		_ = cur.Close()
	}
	return nil
}

// RelPathInOpenRootResult holds the verified parent *os.Root handle and Lstat
// metadata for a relative path inspected inside an open *os.Root.
// Callers MUST call Close() (or close ParentRoot when ParentOwned is true)
// when InspectRelPathInOpenRoot returns Exists == true.
type RelPathInOpenRootResult struct {
	ParentRoot          *os.Root
	ParentOwned         bool
	LeafName            string
	Info                os.FileInfo
	Exists              bool
	IsSymlinkOrJunction bool
	IsDir               bool
	IsRegular           bool
}

// Close closes ParentRoot when ParentOwned is true.
func (r *RelPathInOpenRootResult) Close() error {
	if r == nil || !r.ParentOwned || r.ParentRoot == nil {
		return nil
	}
	err := r.ParentRoot.Close()
	r.ParentRoot = nil
	r.ParentOwned = false
	return err
}

// InspectRelPathInOpenRoot walks the parent segments of relPath inside
// rootHandle via OpenVerifiedSegmentsInOpenRoot and Lstats the final leaf
// segment. Missing parents or leaves return Exists: false with a nil error (and
// no owned ParentRoot handle to close). Symlink/junction or non-directory
// parent components fail closed with ErrSymlinkOrJunction or ErrNotDirectory.
// When Exists is true, ParentRoot is the verified parent *os.Root for LeafName
// and must be closed via Close() when ParentOwned is true.
func InspectRelPathInOpenRoot(rootHandle *os.Root, relPath string) (RelPathInOpenRootResult, error) {
	if rootHandle == nil {
		return RelPathInOpenRootResult{}, fmt.Errorf("%w: nil root handle", ErrInvalidPath)
	}
	parts, err := splitOpenRootRelSegments(relPath)
	if err != nil {
		return RelPathInOpenRootResult{}, err
	}
	if len(parts) == 0 {
		return RelPathInOpenRootResult{}, fmt.Errorf("%w: path must identify an entry inside root: %s", ErrInvalidPath, relPath)
	}
	parentSegs := parts[:len(parts)-1]
	leaf := parts[len(parts)-1]
	if err := validateOpenRootSegment(leaf); err != nil {
		return RelPathInOpenRootResult{}, err
	}

	parentRoot, parentOwned, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, parentSegs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RelPathInOpenRootResult{LeafName: leaf, Exists: false}, nil
		}
		return RelPathInOpenRootResult{}, err
	}

	linfo, lerr := parentRoot.Lstat(leaf)
	if lerr != nil {
		if parentOwned {
			_ = parentRoot.Close()
		}
		if errors.Is(lerr, os.ErrNotExist) {
			return RelPathInOpenRootResult{LeafName: leaf, Exists: false}, nil
		}
		return RelPathInOpenRootResult{}, lerr
	}

	isSym := IsInfoSymlinkOrJunction(linfo)
	return RelPathInOpenRootResult{
		ParentRoot:          parentRoot,
		ParentOwned:         parentOwned,
		LeafName:            leaf,
		Info:                linfo,
		Exists:              true,
		IsSymlinkOrJunction: isSym,
		IsDir:               !isSym && linfo.IsDir(),
		IsRegular:           !isSym && linfo.Mode().IsRegular(),
	}, nil
}
