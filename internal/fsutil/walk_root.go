package fsutil

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

// RootWalkBudget defines hard resource ceilings for bounded os.Root directory
// walks and regular-file reads. Zero or negative caps fail closed.
type RootWalkBudget struct {
	MaxFiles      int
	MaxDirs       int
	MaxEntries    int
	MaxDirDepth   int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

// RootWalkState tracks scan-wide I/O budgets, directory/entry visit counts,
// truncation status, and case-insensitive/same-file duplicate load tracking
// shared across priority path loading and bounded repository directory walks.
type RootWalkState struct {
	Budget          RootWalkBudget
	FileCount       int
	TotalBytes      int64
	VisitedDirs     int
	VisitedEntries  int
	Truncated       bool
	loadedPaths     map[string]os.FileInfo
	loadedByLower   map[string][]os.FileInfo
	caseInsensitive bool
}

// NewRootWalkState allocates a RootWalkState initialized with budget and
// filesystem case-sensitivity mode.
func NewRootWalkState(budget RootWalkBudget, caseInsensitive bool) *RootWalkState {
	return &RootWalkState{
		Budget:          budget,
		loadedPaths:     make(map[string]os.FileInfo),
		loadedByLower:   make(map[string][]os.FileInfo),
		caseInsensitive: caseInsensitive,
	}
}

// BudgetExhausted reports whether file-count or total-byte scan budgets have
// been reached, marking Truncated = true when exhausted.
func (s *RootWalkState) BudgetExhausted() bool {
	if s == nil {
		return true
	}
	if s.FileCount >= s.Budget.MaxFiles || s.TotalBytes >= s.Budget.MaxTotalBytes {
		s.Truncated = true
		return true
	}
	return false
}

// IsLoaded reports whether relPath (or an alias resolving to the same file on
// case-insensitive filesystems / hardlinks) has already been marked loaded.
func (s *RootWalkState) IsLoaded(relPath string, curInfo os.FileInfo) bool {
	if s == nil {
		return false
	}
	if _, ok := s.loadedPaths[relPath]; ok {
		return true
	}
	lower := strings.ToLower(relPath)
	prevs := s.loadedByLower[lower]
	if len(prevs) == 0 {
		return false
	}
	if s.caseInsensitive {
		return true
	}
	if curInfo != nil {
		for _, prevInfo := range prevs {
			if prevInfo != nil && os.SameFile(prevInfo, curInfo) {
				return true
			}
		}
	}
	return false
}

// MarkLoaded records relPath and its optional FileInfo (may be nil for
// synthetic paths) in both exact-path and lowercase alias tables.
func (s *RootWalkState) MarkLoaded(relPath string, info os.FileInfo) {
	if s == nil {
		return
	}
	if s.loadedPaths == nil {
		s.loadedPaths = make(map[string]os.FileInfo)
	}
	if s.loadedByLower == nil {
		s.loadedByLower = make(map[string][]os.FileInfo)
	}
	s.loadedPaths[relPath] = info
	lower := strings.ToLower(relPath)
	s.loadedByLower[lower] = append(s.loadedByLower[lower], info)
}

// BoundedWalkOptions configures WalkRootBounded traversal behavior.
type BoundedWalkOptions struct {
	// StartRelDir is the optional slash-separated relative directory prefix
	// corresponding to startRoot (empty string or "." for the root directory).
	StartRelDir string
	// State holds budgets, counters, truncation flag, and loaded-file tracking.
	State *RootWalkState
	// SkipDir is invoked before descending into each verified directory entry.
	// Returning true prunes that directory without opening it or counting it
	// toward MaxDirs.
	SkipDir func(name, relPath string) bool
	// VisitFile is invoked for each verified non-symlink regular file entry in
	// deterministic lexicographical name order within each directory.
	VisitFile func(dirRoot *os.Root, name, relPath string, linfo os.FileInfo)
}

// WalkRootBounded traverses startRoot strictly via confined *os.Root handles,
// enforcing depth, directory-count, entry-count, file-count, and byte budgets.
//
// Security and resource invariants:
//   - Directory FDs are closed immediately after bounded df.ReadDir(remaining)
//     and child *os.Root handles are closed immediately after recursion (never
//     deferred inside loops), keeping open FDs <= depth + 2.
//   - Symlinks, NTFS junctions, non-directory swaps (via Lstat + OpenRoot +
//     Stat(".") + os.SameFile), and non-regular files (FIFOs/sockets/devices)
//     are skipped without following or blocking.
//   - Entries within each directory are sorted lexicographically by Name() for
//     deterministic traversal order.
func WalkRootBounded(startRoot *os.Root, opts BoundedWalkOptions) {
	state := opts.State
	if startRoot == nil || state == nil || state.BudgetExhausted() {
		return
	}

	startRel := strings.TrimRight(opts.StartRelDir, "/")
	if startRel == "." {
		startRel = ""
	}

	var walkDir func(dirRoot *os.Root, relDir string, depth int)
	walkDir = func(dirRoot *os.Root, relDir string, depth int) {
		if depth > state.Budget.MaxDirDepth {
			state.Truncated = true
			return
		}
		if state.BudgetExhausted() {
			return
		}
		if state.VisitedDirs >= state.Budget.MaxDirs || state.VisitedEntries >= state.Budget.MaxEntries {
			state.Truncated = true
			return
		}
		state.VisitedDirs++

		df, openErr := dirRoot.Open(".")
		if openErr != nil {
			return
		}
		remainingEntries := state.Budget.MaxEntries - state.VisitedEntries
		entries, readErr := df.ReadDir(remainingEntries)
		_ = df.Close()
		state.VisitedEntries += len(entries)
		if readErr == nil && len(entries) >= remainingEntries {
			state.Truncated = true
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, ent := range entries {
			if state.BudgetExhausted() {
				return
			}
			name := ent.Name()
			if validateOpenRootSegment(name) != nil {
				continue
			}

			linfo, lerr := dirRoot.Lstat(name)
			if lerr != nil || IsInfoSymlinkOrJunction(linfo) {
				continue
			}

			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}

			if linfo.IsDir() {
				if opts.SkipDir != nil && opts.SkipDir(name, relPath) {
					continue
				}
				if depth >= state.Budget.MaxDirDepth ||
					state.VisitedDirs >= state.Budget.MaxDirs ||
					state.VisitedEntries >= state.Budget.MaxEntries {
					state.Truncated = true
					continue
				}
				childRoot, _, cerr := openVerifiedChildFromLstat(dirRoot, relPath, name, linfo)
				if cerr != nil {
					continue
				}
				walkDir(childRoot, relPath, depth+1)
				_ = childRoot.Close()
				continue
			}

			if !linfo.Mode().IsRegular() {
				continue
			}
			if opts.VisitFile != nil {
				opts.VisitFile(dirRoot, name, relPath, linfo)
			}
		}
	}

	walkDir(startRoot, startRel, 0)
}

// ReadBudgetedRegularUTF8InOpenRoot atomically opens and reads a non-empty,
// NUL-free, valid UTF-8 regular file strictly inside openRoot while enforcing
// RootWalkState file-count, per-file byte, and total-byte budgets.
//
// Attempted reads are always charged against state.FileCount and
// state.TotalBytes even when rejected for oversize, read errors, emptiness,
// embedded NUL bytes, or invalid UTF-8. If non-nil, onRead is invoked
// immediately after io.ReadAll returns.
func ReadBudgetedRegularUTF8InOpenRoot(
	openRoot *os.Root,
	openRel string,
	relPath string,
	knownLinfo os.FileInfo,
	state *RootWalkState,
	onRead func(),
) ([]byte, bool) {
	if openRoot == nil || state == nil {
		return nil, false
	}
	if state.BudgetExhausted() {
		return nil, false
	}
	if state.IsLoaded(relPath, knownLinfo) {
		return nil, false
	}

	remainingBytes := state.Budget.MaxTotalBytes - state.TotalBytes
	if remainingBytes <= 0 {
		state.Truncated = true
		return nil, false
	}
	limitBytes := min(state.Budget.MaxFileBytes, remainingBytes)
	if limitBytes <= 0 {
		state.Truncated = true
		return nil, false
	}

	if knownLinfo != nil {
		if IsInfoSymlinkOrJunction(knownLinfo) || !knownLinfo.Mode().IsRegular() {
			return nil, false
		}
		if knownLinfo.Size() <= 0 {
			return nil, false
		}
		if knownLinfo.Size() > limitBytes {
			state.Truncated = true
			return nil, false
		}
	}

	f, finfo, openErr := OpenRegularInOpenRoot(openRoot, openRel)
	if openErr != nil {
		return nil, false
	}
	defer f.Close()

	if state.IsLoaded(relPath, finfo) {
		return nil, false
	}
	state.MarkLoaded(relPath, finfo)

	if finfo.Size() > limitBytes {
		state.FileCount++
		state.TotalBytes += min(finfo.Size(), limitBytes)
		state.Truncated = true
		return nil, false
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, limitBytes+1))
	if onRead != nil {
		onRead()
	}

	// Always charge attempted reads against scan budgets even when rejected below.
	state.FileCount++
	charged := int64(len(raw))
	if charged == 0 && finfo.Size() > 0 {
		charged = min(finfo.Size(), limitBytes)
	}
	state.TotalBytes += charged

	if int64(len(raw)) > limitBytes {
		state.Truncated = true
		return nil, false
	}
	if readErr != nil || len(raw) == 0 || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return nil, false
	}
	return raw, true
}

// defaultSkipDirs is the canonical 23-entry set of build, dependency, cache,
// and VCS directories pruned during repository scans.
var defaultSkipDirs = map[string]bool{
	".git":          true,
	"vendor":        true,
	"node_modules":  true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".terraform":    true,
	".next":         true,
	".nuxt":         true,
	".dart_tool":    true,
	".gradle":       true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	"coverage":      true,
}

// IsDefaultSkipDir reports whether directory basename name matches the
// canonical 23-entry default skip-directory set case-insensitively.
func IsDefaultSkipDir(name string) bool {
	return defaultSkipDirs[strings.ToLower(name)]
}

// IsDefaultSkipDirExact reports whether directory basename name matches the
// canonical 23-entry default skip-directory set using exact case matching.
func IsDefaultSkipDirExact(name string) bool {
	return defaultSkipDirs[name]
}

// NormalizeLineEndings lazily converts CRLF ("\r\n") and lone CR ("\r") to LF
// ("\n"), performing zero allocations when s contains no '\r'.
func NormalizeLineEndings(s string) string {
	if strings.IndexByte(s, '\r') < 0 {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if strings.IndexByte(s, '\r') >= 0 {
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	return s
}
