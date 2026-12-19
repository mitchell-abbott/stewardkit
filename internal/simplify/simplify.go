package simplify

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type validatedScopeTarget struct {
	relPath string // "." for repo root, or clean slash-separated repo-relative path
	isDir   bool
}

// ValidateScopePaths validates user-supplied `--scope` paths fail-closed inside repoRoot.
// Rejects empty paths, control/invisible Unicode characters, anchored/UNC/drive-relative
// paths, `..` traversal, symlinks/NTFS junctions (intermediate or leaf), non-regular/non-dir
// targets, and nonexistent paths with actionable *SimplifyError messages.
func ValidateScopePaths(repoRoot string, rawPaths []string) ([]string, error) {
	resolvedRoot, err := resolveSimplifyRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, &SimplifyError{
			Msg: fmt.Sprintf("unable to open repository root %s: %v", resolvedRoot, err),
			Err: err,
		}
	}
	defer rootHandle.Close()

	targets, err := validateScopeTargetsInRoot(rootHandle, rawPaths)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = t.relPath
	}
	return out, nil
}

func resolveSimplifyRepoRoot(repoRoot string) (string, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", &SimplifyError{Msg: "repository root path must be non-empty"}
	}
	resolved, err := fsutil.ResolveDirStrictCycles(repoRoot)
	if err != nil {
		return "", &SimplifyError{
			Msg: fmt.Sprintf("unable to resolve repository root %q: %v", prescreens.RedactSecretsInText(repoRoot), err),
			Err: err,
		}
	}
	return resolved, nil
}

func hasInvalidScopeRune(raw string) bool {
	for _, r := range raw {
		if r == 0 ||
			unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) {
			return true
		}
	}
	return false
}

func validateScopeTargetsInRoot(rootHandle *os.Root, rawPaths []string) ([]validatedScopeTarget, error) {
	if len(rawPaths) == 0 {
		return nil, &SimplifyError{Msg: "--scope requires at least one repository-relative path"}
	}

	seen := make(map[string]bool, len(rawPaths))
	targets := make([]validatedScopeTarget, 0, len(rawPaths))

	for _, raw := range rawPaths {
		if raw == "" || strings.TrimSpace(raw) == "" {
			return nil, &SimplifyError{Msg: "invalid --scope path: path must be non-empty"}
		}
		safeRaw := prescreens.RedactSecretsInText(raw)
		if hasInvalidScopeRune(raw) {
			return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: contains control or invisible characters", safeRaw)}
		}
		if fsutil.IsAnchoredPath(raw) {
			return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: path must be relative to repository root", safeRaw)}
		}

		// Reject `..` across both POSIX and Windows separators before any cleaning.
		for _, seg := range fsutil.SplitRawSegments(raw) {
			if seg == ".." {
				return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: parent traversal ('..') is not allowed", safeRaw)}
			}
		}

		// Compute OS-aware clean segments BEFORE checking for repo root (`.`) so
		// POSIX `.\.` and `.\` (where `\` is a literal filename character) never collapse to `.`.
		var cleanParts []string
		if runtime.GOOS == "windows" {
			for _, seg := range fsutil.SplitRawSegments(raw) {
				if seg == "" || seg == "." {
					continue
				}
				cleanParts = append(cleanParts, seg)
			}
		} else {
			cleanParts = splitPOSIXScopeSegments(raw)
		}

		var relPath string
		var isDir bool
		if len(cleanParts) == 0 {
			// Refers to repository root (e.g. `.` or `./` on POSIX, or `.\` on Windows).
			relPath = "."
			isDir = true
		} else {
			var verr error
			isDir, verr = verifyTargetInOpenRoot(rootHandle, cleanParts, raw)
			if verr != nil {
				return nil, verr
			}
			relPath = path.Clean(strings.Join(cleanParts, "/"))
		}

		if !seen[relPath] {
			seen[relPath] = true
			targets = append(targets, validatedScopeTarget{relPath: relPath, isDir: isDir})
		}
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].relPath < targets[j].relPath
	})
	return targets, nil
}

func splitPOSIXScopeSegments(raw string) []string {
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	return parts
}

// verifyTargetInOpenRoot traverses cleanParts segment-by-segment inside rootHandle,
// enforcing Lstat + IsInfoSymlinkOrJunction + OpenRoot/OpenRegular + os.SameFile
// and closing every intermediate handle immediately.
func verifyTargetInOpenRoot(rootHandle *os.Root, cleanParts []string, rawLabel string) (bool, error) {
	safeLabel := prescreens.RedactSecretsInText(rawLabel)
	cur := rootHandle
	defer func() {
		if cur != nil && cur != rootHandle {
			_ = cur.Close()
		}
	}()

	for idx, seg := range cleanParts {
		safeSeg := prescreens.RedactSecretsInText(seg)
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: path does not exist inside repository", safeLabel),
					Err: lerr,
				}
			}
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: unable to inspect path: %v", safeLabel, lerr),
				Err: lerr,
			}
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: refusing to traverse symlink or junction", safeLabel),
				Err: fsutil.ErrSymlinkOrJunction,
			}
		}

		isLeaf := idx == len(cleanParts)-1
		if !isLeaf {
			if !linfo.IsDir() {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: intermediate segment %q is not a directory", safeLabel, safeSeg),
				}
			}
			nextRoot, oerr := cur.OpenRoot(seg)
			if oerr != nil {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: unable to open directory %q: %v", safeLabel, safeSeg, oerr),
					Err: oerr,
				}
			}
			sinfo, serr := nextRoot.Stat(".")
			if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
				_ = nextRoot.Close()
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: directory identity verification failed (possible symlink or junction)", safeLabel),
					Err: fsutil.ErrSymlinkOrJunction,
				}
			}
			if cur != rootHandle {
				_ = cur.Close()
			}
			cur = nextRoot
			continue
		}

		// Leaf verification.
		if linfo.IsDir() {
			leafRoot, oerr := cur.OpenRoot(seg)
			if oerr != nil {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: unable to open directory: %v", safeLabel, oerr),
					Err: oerr,
				}
			}
			sinfo, serr := leafRoot.Stat(".")
			_ = leafRoot.Close()
			if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: directory identity verification failed (possible symlink or junction)", safeLabel),
					Err: fsutil.ErrSymlinkOrJunction,
				}
			}
			return true, nil
		}

		if !linfo.Mode().IsRegular() {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: target is neither a regular file nor a directory", safeLabel),
				Err: fsutil.ErrNotRegularFile,
			}
		}
		f, finfo, oerr := fsutil.OpenRegularInOpenRoot(cur, seg)
		if oerr != nil {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: unable to open regular file: %v", safeLabel, oerr),
				Err: oerr,
			}
		}
		_ = f.Close()
		if !os.SameFile(linfo, finfo) {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: file identity verification failed (possible symlink swap)", safeLabel),
				Err: fsutil.ErrSymlinkOrJunction,
			}
		}
		return false, nil
	}

	return false, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q", safeLabel)}
}

type walkBudgetState struct {
	fileCount       int
	totalBytes      int64
	visitedDirs     int
	visitedEntries  int
	truncated       bool
	loadedPaths     map[string]bool
	loadedByLower   map[string][]os.FileInfo
	caseInsensitive bool
}

func newWalkBudgetState(caseInsensitive bool) *walkBudgetState {
	return &walkBudgetState{
		loadedPaths:     make(map[string]bool),
		loadedByLower:   make(map[string][]os.FileInfo),
		caseInsensitive: caseInsensitive,
	}
}

func (s *walkBudgetState) budgetExhausted() bool {
	if s.fileCount >= maxFiles || s.totalBytes >= maxTotalBytes {
		s.truncated = true
		return true
	}
	return false
}

func (s *walkBudgetState) isLoaded(relPath string, curInfo os.FileInfo) bool {
	if s.loadedPaths[relPath] {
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

func (s *walkBudgetState) markLoaded(relPath string, info os.FileInfo) {
	s.loadedPaths[relPath] = true
	lower := strings.ToLower(relPath)
	s.loadedByLower[lower] = append(s.loadedByLower[lower], info)
}

type loadedSourceFile struct {
	relPath   string
	partition string
	spec      langSpec
	content   string
}

// loadSourceFileInRoot opens and reads a single regular UTF-8 source file strictly inside openRoot,
// charging attempted reads (including rejected binary/invalid-UTF-8/empty/oversized reads) against state budgets.
func loadSourceFileInRoot(
	openRoot *os.Root,
	openRel string,
	relPath string,
	knownLinfo os.FileInfo,
	state *walkBudgetState,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
) (loadedSourceFile, bool) {
	if state.budgetExhausted() {
		return loadedSourceFile{}, false
	}
	if state.isLoaded(relPath, knownLinfo) {
		return loadedSourceFile{}, false
	}
	spec, ok := langSpecForPath(relPath)
	if !ok {
		return loadedSourceFile{}, false
	}
	if len(normExempt) > 0 && prescreens.IsPathExempt(relPath, normExempt) {
		return loadedSourceFile{}, false
	}
	if ignoreMatcher != nil && ignoreMatcher.Match(relPath) {
		return loadedSourceFile{}, false
	}

	remainingBytes := maxTotalBytes - state.totalBytes
	if remainingBytes <= 0 {
		state.truncated = true
		return loadedSourceFile{}, false
	}
	limitBytes := min(maxFileBytes, remainingBytes)

	if knownLinfo != nil && (knownLinfo.Size() <= 0 || knownLinfo.Size() > limitBytes) {
		if knownLinfo.Size() > limitBytes {
			state.truncated = true
		}
		return loadedSourceFile{}, false
	}

	f, finfo, openErr := fsutil.OpenRegularInOpenRoot(openRoot, openRel)
	if openErr != nil {
		return loadedSourceFile{}, false
	}
	defer f.Close()

	if state.isLoaded(relPath, finfo) {
		return loadedSourceFile{}, false
	}
	state.markLoaded(relPath, finfo)

	if finfo.Size() > limitBytes {
		state.fileCount++
		state.totalBytes += min(finfo.Size(), limitBytes)
		state.truncated = true
		return loadedSourceFile{}, false
	}

	data, readErr := io.ReadAll(io.LimitReader(f, limitBytes+1))
	// Always charge attempted reads against scan budgets even when rejected below.
	state.fileCount++
	charged := int64(len(data))
	if charged == 0 && finfo.Size() > 0 {
		charged = min(finfo.Size(), limitBytes)
	}
	state.totalBytes += charged
	if int64(len(data)) > limitBytes {
		state.truncated = true
		return loadedSourceFile{}, false
	}
	if readErr != nil || len(data) == 0 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return loadedSourceFile{}, false
	}

	return loadedSourceFile{
		relPath:   relPath,
		partition: prescreens.ClassifyDedupPartition(relPath),
		spec:      spec,
		content:   normalizeLineEndings(string(data)),
	}, true
}

// walkSubtreeStreaming traverses dirRoot strictly via os.Root, closing directory FDs immediately
// after bounded ReadDir and closing each child os.Root immediately after recursion (<= depth+2 FDs).
func walkSubtreeStreaming(
	startRoot *os.Root,
	startRelDir string,
	state *walkBudgetState,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
	onFile func(loadedSourceFile),
) {
	if startRoot == nil || state.budgetExhausted() {
		return
	}

	var walkDir func(dirRoot *os.Root, relDir string, depth int)
	walkDir = func(dirRoot *os.Root, relDir string, depth int) {
		if depth > maxDirDepth {
			state.truncated = true
			return
		}
		if state.budgetExhausted() {
			return
		}
		if state.visitedDirs >= maxWalkDirs || state.visitedEntries >= maxWalkEntries {
			state.truncated = true
			return
		}
		state.visitedDirs++

		df, openErr := dirRoot.Open(".")
		if openErr != nil {
			return
		}
		remainingEntries := maxWalkEntries - state.visitedEntries
		entries, readErr := df.ReadDir(remainingEntries)
		_ = df.Close()
		state.visitedEntries += len(entries)
		if readErr == nil && len(entries) >= remainingEntries {
			state.truncated = true
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, ent := range entries {
			if state.budgetExhausted() {
				return
			}
			name := ent.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			linfo, lerr := dirRoot.Lstat(name)
			if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
				continue
			}

			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}

			if linfo.IsDir() {
				if state.visitedDirs >= maxWalkDirs || state.visitedEntries >= maxWalkEntries {
					state.truncated = true
					continue
				}
				if builtInSkipDirs[strings.ToLower(name)] {
					continue
				}
				if len(normExempt) > 0 && prescreens.IsPathExempt(relPath, normExempt) {
					continue
				}
				childRoot, cerr := dirRoot.OpenRoot(name)
				if cerr != nil {
					continue
				}
				cinfo, serr := childRoot.Stat(".")
				if serr != nil || fsutil.IsInfoSymlinkOrJunction(cinfo) || !cinfo.IsDir() || !os.SameFile(linfo, cinfo) {
					_ = childRoot.Close()
					continue
				}
				walkDir(childRoot, relPath, depth+1)
				_ = childRoot.Close()
				continue
			}

			if !linfo.Mode().IsRegular() {
				continue
			}
			if sf, ok := loadSourceFileInRoot(dirRoot, name, relPath, linfo, state, normExempt, ignoreMatcher); ok {
				onFile(sf)
			}
		}
	}

	walkDir(startRoot, startRelDir, 0)
}

// openVerifiedSubdirRoot walks relDir segments inside rootHandle verifying Lstat + SameFile at each step,
// closing every intermediate handle immediately so open descriptor usage stays O(1).
func openVerifiedSubdirRoot(rootHandle *os.Root, relDir string) (*os.Root, error) {
	if relDir == "" || relDir == "." {
		return nil, nil
	}
	parts := strings.Split(relDir, "/")
	cur := rootHandle
	defer func() {
		if cur != nil && cur != rootHandle {
			_ = cur.Close()
		}
	}()
	for i, seg := range parts {
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) || !linfo.IsDir() {
			return nil, fmt.Errorf("cannot open verified directory %q", prescreens.RedactSecretsInText(relDir))
		}
		next, oerr := cur.OpenRoot(seg)
		if oerr != nil {
			return nil, oerr
		}
		sinfo, serr := next.Stat(".")
		if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = next.Close()
			return nil, fsutil.ErrSymlinkOrJunction
		}
		if cur != rootHandle {
			_ = cur.Close()
		}
		if i == len(parts)-1 {
			cur = nil
			return next, nil
		}
		cur = next
	}
	return nil, nil
}

// loadVerifiedFilePathInRoot opens a repo-relative file path segment-by-segment inside rootHandle.
func loadVerifiedFilePathInRoot(
	rootHandle *os.Root,
	relPath string,
	state *walkBudgetState,
	normExempt []string,
	ignoreMatcher *gitutil.BlockedGlobMatcher,
) (loadedSourceFile, bool) {
	norm := path.Clean(normalizeRelPathForOS(relPath))
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
		return loadedSourceFile{}, false
	}
	parts := strings.Split(norm, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return loadedSourceFile{}, false
		}
	}
	dirPart := ""
	baseName := parts[len(parts)-1]
	dirRoot := rootHandle
	if len(parts) > 1 {
		dirPart = strings.Join(parts[:len(parts)-1], "/")
		subRoot, err := openVerifiedSubdirRoot(rootHandle, dirPart)
		if err != nil || subRoot == nil {
			return loadedSourceFile{}, false
		}
		defer subRoot.Close()
		dirRoot = subRoot
	}
	linfo, lerr := dirRoot.Lstat(baseName)
	if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) || !linfo.Mode().IsRegular() {
		return loadedSourceFile{}, false
	}
	return loadSourceFileInRoot(dirRoot, baseName, norm, linfo, state, normExempt, ignoreMatcher)
}

func readVerifiedFileLinesInRoot(rootHandle *os.Root, relPath string) ([]string, bool) {
	norm := path.Clean(normalizeRelPathForOS(relPath))
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
		return nil, false
	}
	parts := strings.Split(norm, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false
		}
	}
	dirRoot := rootHandle
	baseName := parts[len(parts)-1]
	if len(parts) > 1 {
		subRoot, err := openVerifiedSubdirRoot(rootHandle, strings.Join(parts[:len(parts)-1], "/"))
		if err != nil || subRoot == nil {
			return nil, false
		}
		defer subRoot.Close()
		dirRoot = subRoot
	}
	content, err := fsutil.ReadRegularUTF8InOpenRoot(dirRoot, baseName, norm, maxFileBytes)
	if err != nil || strings.IndexByte(content, 0) >= 0 {
		return nil, false
	}
	return strings.Split(normalizeLineEndings(content), "\n"), true
}

func populateWinningSnippets(
	rootHandle *os.Root,
	hotspots []ComplexityHotspot,
	candidates []UnusedHelperCandidate,
	redundancies []RedundancyPattern,
) {
	if rootHandle == nil || (len(hotspots) == 0 && len(candidates) == 0 && len(redundancies) == 0) {
		return
	}
	lineCache := make(map[string][]string, len(hotspots)+len(candidates)+len(redundancies))
	getLines := func(p string) []string {
		lines, cached := lineCache[p]
		if !cached {
			if loaded, ok := readVerifiedFileLinesInRoot(rootHandle, p); ok {
				lines = loaded
			}
			lineCache[p] = lines
		}
		return lines
	}
	for i := range hotspots {
		if lines := getLines(hotspots[i].Path); len(lines) > 0 {
			hotspots[i].Snippet = prescreens.ExtractRedactedSnippet(lines, hotspots[i].StartLine, min(hotspots[i].StartLine+2, hotspots[i].EndLine))
		}
	}
	for i := range candidates {
		if lines := getLines(candidates[i].Path); len(lines) > 0 {
			candidates[i].Snippet = prescreens.ExtractRedactedSnippet(lines, candidates[i].Line, candidates[i].Line)
		}
	}
	for i := range redundancies {
		if lines := getLines(redundancies[i].Path); len(lines) > 0 {
			redundancies[i].Snippet = prescreens.ExtractRedactedSnippet(lines, redundancies[i].StartLine, min(redundancies[i].StartLine+2, redundancies[i].EndLine))
		}
	}
}

func hasRootScopeTarget(targets []validatedScopeTarget) bool {
	for _, t := range targets {
		if t.relPath == "." {
			return true
		}
	}
	return false
}

// Analyze executes all 4 deterministic Tier 2 simplification detectors over repoRoot
// within the requested scope (ScopeDiff, ScopePaths, or ScopeBaseline).
func Analyze(repoRoot string, opts Options) (*SimplifyReport, error) {
	rep, _, err := AnalyzeWithDiffPrescreen(repoRoot, opts, nil)
	return rep, err
}

type resolvedSimplifyScope struct {
	scopeKind        string
	validatedTargets []validatedScopeTarget
	cleanScopePaths  []string
	diffTargetPaths  []string
	coversWholeRepo  bool
}

func normalizeSimplifyScopeKind(raw string) (string, error) {
	scopeKind := strings.TrimSpace(raw)
	if scopeKind == "" {
		return ScopeDiff, nil
	}
	switch scopeKind {
	case ScopeDiff, ScopePaths, ScopeBaseline:
		return scopeKind, nil
	default:
		return "", &SimplifyError{Msg: fmt.Sprintf("invalid simplify scope kind %q", prescreens.RedactSecretsInText(scopeKind))}
	}
}

func resolveSimplifyScope(
	rootHandle *os.Root,
	scopeKind string,
	rawScopePaths []string,
) (resolvedSimplifyScope, error) {
	scope := resolvedSimplifyScope{
		scopeKind:       scopeKind,
		cleanScopePaths: []string{},
	}
	switch scopeKind {
	case ScopePaths:
		targets, err := validateScopeTargetsInRoot(rootHandle, rawScopePaths)
		if err != nil {
			return resolvedSimplifyScope{}, err
		}
		scope.validatedTargets = targets
		scope.cleanScopePaths = make([]string, len(targets))
		for i, t := range targets {
			scope.cleanScopePaths[i] = t.relPath
		}
		scope.coversWholeRepo = hasRootScopeTarget(targets)
	case ScopeDiff:
		seen := make(map[string]bool, len(rawScopePaths))
		for _, p := range rawScopePaths {
			norm := path.Clean(normalizeRelPathForOS(p))
			if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
				continue
			}
			if !seen[norm] {
				seen[norm] = true
				scope.diffTargetPaths = append(scope.diffTargetPaths, norm)
			}
		}
		sort.Strings(scope.diffTargetPaths)
	case ScopeBaseline:
		scope.coversWholeRepo = true
	}
	return scope, nil
}

func matchesSimplifyLangSpec(relPath string) bool {
	_, ok := langSpecForPath(relPath)
	return ok
}

func newUnusedHelperCandidate(def privateHelperDef) UnusedHelperCandidate {
	return UnusedHelperCandidate{
		Path:                 def.path,
		Symbol:               def.symbol,
		Line:                 def.line,
		VerifyBeforeDeleting: true,
		Note:                 UnusedHelperNote,
	}
}

func collectUnusedFromHashes(helperDefs []privateHelperDef, hashes map[uint64]uint8) []UnusedHelperCandidate {
	var out []UnusedHelperCandidate
	for _, def := range helperDefs {
		if int(hashes[hashIdentFNV1aFold(def.symbol, def.foldCase)]) <= def.selfRefCap() {
			out = append(out, newUnusedHelperCandidate(def))
		}
	}
	return out
}

func collectUnusedFromCounts(helperDefs []privateHelperDef, counts map[string]*int) []UnusedHelperCandidate {
	var out []UnusedHelperCandidate
	for _, def := range helperDefs {
		if ptr := counts[def.countKey()]; ptr != nil && *ptr <= def.selfRefCap() {
			out = append(out, newUnusedHelperCandidate(def))
		}
	}
	return out
}

// simplifyAnalysisState holds streaming accumulator state across Pass 1 and Pass 2
// for a single AnalyzeWithDiffPrescreen invocation.
type simplifyAnalysisState struct {
	rootHandle      *os.Root
	resolvedRoot    string
	scope           resolvedSimplifyScope
	dedupCfg        prescreens.DedupConfig
	diffOpts        *prescreens.DiffDedupFusionOptions
	normExempt      []string
	ignoreMatcher   *gitutil.BlockedGlobMatcher
	caseInsensitive bool
	walkState       *walkBudgetState

	hotspots              []ComplexityHotspot
	redundancies          []RedundancyPattern
	helperDefs            []privateHelperDef
	scannedFiles          []string
	inScopeFileSet        map[string]bool
	baselineIdentHashes   map[uint64]uint8
	baselineHashOverflow  bool
	candidateSymbolCounts map[string]*int
	hasFoldedCandidate    bool
	totalRepoFilesScanned int
	unusedCandidates      []UnusedHelperCandidate
}

func newSimplifyAnalysisState(
	rootHandle *os.Root,
	resolvedRoot string,
	scope resolvedSimplifyScope,
	dedupCfg prescreens.DedupConfig,
	diffOpts *prescreens.DiffDedupFusionOptions,
	opts Options,
) *simplifyAnalysisState {
	caseInsensitive := opts.CaseInsensitive || runtime.GOOS == "windows"
	s := &simplifyAnalysisState{
		rootHandle:      rootHandle,
		resolvedRoot:    resolvedRoot,
		scope:           scope,
		dedupCfg:        dedupCfg,
		diffOpts:        diffOpts,
		normExempt:      prescreens.NormalizeExemptPatterns(opts.ExemptPatterns),
		ignoreMatcher:   gitutil.CompileBlockedStagedGlobs(opts.IgnoreGlobs),
		caseInsensitive: caseInsensitive,
		walkState:       newWalkBudgetState(caseInsensitive),
		inScopeFileSet:  make(map[string]bool),
	}
	// Identifier counting state for Detector 3 Pass 2.
	// For ScopeBaseline and `--scope .` (coversWholeRepo): stream FNV-1a hashes during the
	// single unified repo walk; fall back to a targeted counting walk only if the 250k unique-hash
	// cap is reached. For ScopeDiff/subset ScopePaths: count only candidate symbols during the
	// unified repo dedup walk.
	if scope.coversWholeRepo {
		s.baselineIdentHashes = make(map[uint64]uint8, 4096)
	}
	return s
}

func (s *simplifyAnalysisState) analyzeInScopeFile(sf loadedSourceFile) {
	s.totalRepoFilesScanned++
	s.scannedFiles = append(s.scannedFiles, sf.relPath)
	s.inScopeFileSet[sf.relPath] = true

	var lines []string
	if sf.partition == prescreens.PartitionProd &&
		(sf.spec.id == langGo || sf.spec.id == langRust || sf.spec.id == langDart || sf.spec.id == langElixir) {
		lines = strings.Split(sf.content, "\n")
	}
	var tokens []token
	var strippedIndent []indentLine
	if sf.spec.family == familyIndent {
		strippedIndent = stripIndentLangLines(sf.content)
	} else if sf.spec.family == familyBrace || sf.spec.family == familyKeyword {
		tokens = tokenizeFile(sf.content, sf.spec.style)
	}

	// Detector 2: Structural Complexity Hotspots (periodically pruned to bound memory).
	if h := scanComplexityHotspots(sf.relPath, sf.spec, tokens, strippedIndent); len(h) > 0 {
		s.hotspots = append(s.hotspots, h...)
		if len(s.hotspots) >= 4*maxFindingsPerDetector {
			s.hotspots = sortAndCapComplexityHotspots(s.hotspots)
		}
	}

	// Detector 4: Trivial Redundancy Patterns (periodically pruned to bound memory).
	if r := scanRedundancyPatterns(sf.relPath, sf.spec, tokens, strippedIndent); len(r) > 0 {
		s.redundancies = append(s.redundancies, r...)
		if len(s.redundancies) >= 4*maxFindingsPerDetector {
			s.redundancies = sortAndCapRedundancyPatterns(s.redundancies)
		}
	}

	// Detector 3 Pass 1: Private helper definitions in non-test source files.
	if sf.partition == prescreens.PartitionProd {
		if defs := extractPrivateHelpers(sf.relPath, sf.spec, tokens, lines, strippedIndent); len(defs) > 0 {
			s.helperDefs = append(s.helperDefs, defs...)
		}
	}

	if s.scope.coversWholeRepo && !s.baselineHashOverflow {
		fold := sf.spec.style&lexFoldCase != 0
		scanIdentifiers(sf.content, sf.spec.style, func(ident string) {
			if s.baselineHashOverflow {
				return
			}
			h := hashIdentFNV1aFold(ident, fold)
			cur, exists := s.baselineIdentHashes[h]
			if !exists {
				if len(s.baselineIdentHashes) >= maxIdentMapEntries {
					s.baselineHashOverflow = true
					return
				}
				s.baselineIdentHashes[h] = 1
			} else if cur < 250 {
				s.baselineIdentHashes[h] = cur + 1
			}
		})
	}
}

// runWholeRepoWalk executes a single unified os.Root repository walk feeding Detectors 2, 3, 4
// and Tier 1 clone clustering (+ fused diff-scoped dedup_prescreen when requested).
func (s *simplifyAnalysisState) runWholeRepoWalk() ([]prescreens.CloneCluster, []prescreens.PrescreenFinding, bool) {
	return prescreens.ScanRepoDedupClustersAndDiffWithOptions(
		s.resolvedRoot,
		s.dedupCfg,
		prescreens.RepoDedupScanOptions{
			CaseInsensitive:  s.caseInsensitive,
			ExtraFileMatcher: matchesSimplifyLangSpec,
			DiffPrescreen:    s.diffOpts,
			OnFile: func(relPath, partition, content string) {
				spec, ok := langSpecForPath(relPath)
				if !ok {
					return
				}
				s.analyzeInScopeFile(loadedSourceFile{
					relPath:   relPath,
					partition: partition,
					spec:      spec,
					content:   content,
				})
			},
			OnWalkComplete: s.finalizeWholeRepoWalk,
		},
	)
}

func (s *simplifyAnalysisState) finalizeWholeRepoWalk() {
	if len(s.helperDefs) > 0 {
		if !s.baselineHashOverflow {
			s.unusedCandidates = collectUnusedFromHashes(s.helperDefs, s.baselineIdentHashes)
		} else {
			s.candidateSymbolCounts, s.hasFoldedCandidate = initCandidateSymbolCounts(s.helperDefs)
			pass2State := newWalkBudgetState(s.caseInsensitive)
			walkSubtreeStreaming(s.rootHandle, "", pass2State, s.normExempt, s.ignoreMatcher, func(sf loadedSourceFile) {
				countCandidateIdentifiers(sf.content, sf.spec.style, s.candidateSymbolCounts, s.hasFoldedCandidate)
			})
			if pass2State.truncated {
				s.walkState.truncated = true
			}
			s.unusedCandidates = collectUnusedFromCounts(s.helperDefs, s.candidateSymbolCounts)
		}
		s.unusedCandidates = sortAndCapUnusedHelpers(s.unusedCandidates)
	}
	s.hotspots = sortAndCapComplexityHotspots(s.hotspots)
	s.redundancies = sortAndCapRedundancyPatterns(s.redundancies)
	// Release identifier maps and helper definitions before clone hash index allocation.
	s.baselineIdentHashes = nil
	s.helperDefs = nil
	s.candidateSymbolCounts = nil
}

// analyzeScopedPass1 loads and analyzes only in-scope files strictly via os.Root
// for ScopeDiff and non-root ScopePaths requests.
func (s *simplifyAnalysisState) analyzeScopedPass1() {
	switch s.scope.scopeKind {
	case ScopeDiff:
		for _, relPath := range s.scope.diffTargetPaths {
			if sf, ok := loadVerifiedFilePathInRoot(s.rootHandle, relPath, s.walkState, s.normExempt, s.ignoreMatcher); ok {
				s.analyzeInScopeFile(sf)
			}
		}
	case ScopePaths:
		for _, target := range s.scope.validatedTargets {
			if target.isDir {
				subRoot, serr := openVerifiedSubdirRoot(s.rootHandle, target.relPath)
				if serr == nil && subRoot != nil {
					walkSubtreeStreaming(subRoot, target.relPath, s.walkState, s.normExempt, s.ignoreMatcher, s.analyzeInScopeFile)
					_ = subRoot.Close()
				}
			} else {
				if sf, ok := loadVerifiedFilePathInRoot(s.rootHandle, target.relPath, s.walkState, s.normExempt, s.ignoreMatcher); ok {
					s.analyzeInScopeFile(sf)
				}
			}
		}
	}
}

// runSeededRepoWalk executes a unified single seed-scoped repo walk for Detector 3 Pass 2
// caller counting + Detector 1 clone clustering (+ fused diff-scoped dedup_prescreen when requested).
func (s *simplifyAnalysisState) runSeededRepoWalk() ([]prescreens.CloneCluster, []prescreens.PrescreenFinding, bool) {
	if len(s.inScopeFileSet) == 0 {
		if s.diffOpts != nil {
			// No in-scope source files exist on disk (e.g., deletion-only or non-source diff);
			// run standalone ScanDiffDedup (O(1) fast path when diff has 0 eligible added lines).
			diffFindings := prescreens.ScanDiffDedup(
				s.resolvedRoot,
				s.diffOpts.DiffText,
				s.diffOpts.RepoSubpath,
				s.diffOpts.CaseInsensitiveSubpath,
				s.dedupCfg,
			)
			return nil, diffFindings, false
		}
		return nil, nil, false
	}

	seedPaths := make([]string, 0, len(s.inScopeFileSet))
	for p := range s.inScopeFileSet {
		seedPaths = append(seedPaths, p)
	}
	sort.Strings(seedPaths)

	var (
		visitedInScope      map[string]bool
		inScopeLower        map[string]bool
		visitedInScopeLower map[string]bool
		walkOpts            = prescreens.RepoDedupScanOptions{
			CaseInsensitive: s.caseInsensitive,
			SeedPaths:       seedPaths,
			DiffPrescreen:   s.diffOpts,
		}
	)
	if len(s.helperDefs) > 0 {
		s.candidateSymbolCounts, s.hasFoldedCandidate = initCandidateSymbolCounts(s.helperDefs)
		visitedInScope = make(map[string]bool, len(s.inScopeFileSet))
		if s.caseInsensitive {
			inScopeLower = make(map[string]bool, len(s.inScopeFileSet))
			visitedInScopeLower = make(map[string]bool, len(s.inScopeFileSet))
			for p := range s.inScopeFileSet {
				inScopeLower[strings.ToLower(p)] = true
			}
		}
		walkOpts.ExtraFileMatcher = matchesSimplifyLangSpec
		walkOpts.OnFile = func(relPath, partition, content string) {
			spec, ok := langSpecForPath(relPath)
			if !ok {
				return
			}
			if s.inScopeFileSet[relPath] {
				visitedInScope[relPath] = true
				if s.caseInsensitive {
					visitedInScopeLower[strings.ToLower(relPath)] = true
				}
			} else if s.caseInsensitive && inScopeLower[strings.ToLower(relPath)] {
				visitedInScope[relPath] = true
				visitedInScopeLower[strings.ToLower(relPath)] = true
			} else {
				s.totalRepoFilesScanned++
			}
			countCandidateIdentifiers(content, spec.style, s.candidateSymbolCounts, s.hasFoldedCandidate)
		}
	}
	walkOpts.OnWalkComplete = func() {
		if len(s.helperDefs) > 0 {
			// Tiny bounded fallback only for in-scope files not visited if repo walk truncated early.
			if len(visitedInScope) < len(s.scannedFiles) {
				fallbackState := newWalkBudgetState(s.caseInsensitive)
				for _, relPath := range s.scannedFiles {
					if visitedInScope[relPath] || (s.caseInsensitive && visitedInScopeLower[strings.ToLower(relPath)]) {
						continue
					}
					if sf, ok := loadVerifiedFilePathInRoot(s.rootHandle, relPath, fallbackState, s.normExempt, s.ignoreMatcher); ok {
						countCandidateIdentifiers(sf.content, sf.spec.style, s.candidateSymbolCounts, s.hasFoldedCandidate)
					}
				}
			}
			s.unusedCandidates = sortAndCapUnusedHelpers(collectUnusedFromCounts(s.helperDefs, s.candidateSymbolCounts))
		}
		s.hotspots = sortAndCapComplexityHotspots(s.hotspots)
		s.redundancies = sortAndCapRedundancyPatterns(s.redundancies)
		// Release temporary maps before clone hash index allocation.
		s.helperDefs = nil
		s.candidateSymbolCounts = nil
		visitedInScope = nil
		inScopeLower = nil
		visitedInScopeLower = nil
	}
	return prescreens.ScanRepoDedupClustersAndDiffWithOptions(s.resolvedRoot, s.dedupCfg, walkOpts)
}

func (s *simplifyAnalysisState) populateReport(
	report *SimplifyReport,
	rawClusters []prescreens.CloneCluster,
	dedupTruncated bool,
) {
	if dedupTruncated {
		s.walkState.truncated = true
	}

	filteredClusters := filterAndRankCloneClusters(
		rawClusters,
		s.scope.scopeKind,
		s.inScopeFileSet,
		s.scope.validatedTargets,
		s.caseInsensitive,
	)

	// Lazily extract redacted snippets only for the <= 150 winning findings.
	s.hotspots = sortAndCapComplexityHotspots(s.hotspots)
	s.unusedCandidates = sortAndCapUnusedHelpers(s.unusedCandidates)
	s.redundancies = sortAndCapRedundancyPatterns(s.redundancies)
	populateWinningSnippets(s.rootHandle, s.hotspots, s.unusedCandidates, s.redundancies)

	sort.Strings(s.scannedFiles)

	report.ScannedFiles = nonNilStrings(s.scannedFiles)
	report.ScannedFileCount = len(s.scannedFiles)
	report.TotalRepoFilesScanned = s.totalRepoFilesScanned
	report.Truncated = s.walkState.truncated
	report.CloneClusters = filteredClusters
	report.ComplexityHotspots = s.hotspots
	report.UnusedHelperCandidates = s.unusedCandidates
	report.RedundancyPatterns = s.redundancies
}

// AnalyzeWithDiffPrescreen executes all 4 deterministic Tier 2 simplification detectors
// over repoRoot and, when diffOpts != nil, fuses diff-scoped Tier 1 dedup_prescreen onto
// the same single os.Root repository walk without changing SimplifyReport's JSON schema.
func AnalyzeWithDiffPrescreen(
	repoRoot string,
	opts Options,
	diffOpts *prescreens.DiffDedupFusionOptions,
) (*SimplifyReport, []prescreens.PrescreenFinding, error) {
	scopeKind, err := normalizeSimplifyScopeKind(opts.ScopeKind)
	if err != nil {
		return nil, nil, err
	}

	resolvedRoot, err := resolveSimplifyRepoRoot(repoRoot)
	if err != nil {
		return nil, nil, err
	}
	rootHandle, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, nil, &SimplifyError{
			Msg: fmt.Sprintf("unable to open repository root %s: %v", resolvedRoot, err),
			Err: err,
		}
	}
	defer rootHandle.Close()

	scope, err := resolveSimplifyScope(rootHandle, scopeKind, opts.ScopePaths)
	if err != nil {
		return nil, nil, err
	}

	report := &SimplifyReport{
		ScopeKind:              scope.scopeKind,
		ScopePaths:             scope.cleanScopePaths,
		ScannedFiles:           []string{},
		CloneClusters:          []prescreens.CloneCluster{},
		ComplexityHotspots:     []ComplexityHotspot{},
		UnusedHelperCandidates: []UnusedHelperCandidate{},
		RedundancyPatterns:     []RedundancyPattern{},
	}

	dedupCfg := prescreens.DedupConfig{
		MinLines:       opts.MinLines,
		TestMinLines:   opts.TestMinLines,
		MinTokens:      opts.MinTokens,
		IgnoreGlobs:    opts.IgnoreGlobs,
		ExemptPatterns: opts.ExemptPatterns,
	}

	if scope.scopeKind == ScopeDiff && len(scope.diffTargetPaths) == 0 {
		var diffFindings []prescreens.PrescreenFinding
		if diffOpts != nil {
			diffFindings = prescreens.ScanDiffDedup(
				resolvedRoot,
				diffOpts.DiffText,
				diffOpts.RepoSubpath,
				diffOpts.CaseInsensitiveSubpath,
				dedupCfg,
			)
		}
		return report, diffFindings, nil
	}

	analysis := newSimplifyAnalysisState(rootHandle, resolvedRoot, scope, dedupCfg, diffOpts, opts)

	var (
		rawClusters    []prescreens.CloneCluster
		diffFindings   []prescreens.PrescreenFinding
		dedupTruncated bool
	)
	if scope.coversWholeRepo {
		rawClusters, diffFindings, dedupTruncated = analysis.runWholeRepoWalk()
	} else {
		analysis.analyzeScopedPass1()
		rawClusters, diffFindings, dedupTruncated = analysis.runSeededRepoWalk()
	}

	if diffOpts != nil && diffFindings == nil {
		diffFindings = []prescreens.PrescreenFinding{}
	}

	analysis.populateReport(report, rawClusters, dedupTruncated)
	return report, diffFindings, nil
}

func initCandidateSymbolCounts(helperDefs []privateHelperDef) (map[string]*int, bool) {
	counts := make([]int, len(helperDefs))
	m := make(map[string]*int, len(helperDefs))
	hasFoldedCandidate := false
	for idx, def := range helperDefs {
		if def.foldCase {
			hasFoldedCandidate = true
		}
		key := def.countKey()
		if _, exists := m[key]; !exists {
			m[key] = &counts[idx]
		}
	}
	return m, hasFoldedCandidate
}

func countCandidateIdentifiers(
	content string,
	style lexStyle,
	candidateSymbolCounts map[string]*int,
	hasFoldedCandidate bool,
) {
	fold := hasFoldedCandidate && (style&lexFoldCase != 0)
	scanIdentifiers(content, style, func(ident string) {
		if !fold {
			if ptr, tracked := candidateSymbolCounts[ident]; tracked && *ptr < 250 {
				*ptr++
			}
			return
		}
		var lowBuf [128]byte
		if n := asciiLowerInto(ident, lowBuf[:]); n >= 0 {
			if ptr, tracked := candidateSymbolCounts[string(lowBuf[:n])]; tracked && *ptr < 250 {
				*ptr++
			}
			return
		}
		if ptr, tracked := candidateSymbolCounts[strings.ToLower(ident)]; tracked && *ptr < 250 {
			*ptr++
		}
	})
}

func filterAndRankCloneClusters(
	raw []prescreens.CloneCluster,
	scopeKind string,
	inScopeFiles map[string]bool,
	targets []validatedScopeTarget,
	caseInsensitive bool,
) []prescreens.CloneCluster {
	if len(raw) == 0 {
		return []prescreens.CloneCluster{}
	}

	var inScopeLower map[string]bool
	if caseInsensitive && len(inScopeFiles) > 0 {
		inScopeLower = make(map[string]bool, len(inScopeFiles))
		for p := range inScopeFiles {
			inScopeLower[strings.ToLower(p)] = true
		}
	}

	pathInScope := func(p string) bool {
		if scopeKind == ScopeBaseline {
			return true
		}
		norm := path.Clean(normalizeRelPathForOS(p))
		if inScopeFiles[norm] {
			return true
		}
		if caseInsensitive && inScopeLower[strings.ToLower(norm)] {
			return true
		}
		if scopeKind == ScopePaths {
			for _, t := range targets {
				if t.relPath == "." {
					return true
				}
				if matchScopeTarget(norm, t, caseInsensitive) {
					return true
				}
			}
		}
		return false
	}

	filtered := make([]prescreens.CloneCluster, 0, len(raw))
	for _, c := range raw {
		inScope := scopeKind == ScopeBaseline
		if !inScope {
			for _, occ := range c.Occurrences {
				if pathInScope(occ.Path) {
					inScope = true
					break
				}
			}
		}
		if !inScope {
			continue
		}
		c.Snippet = prescreens.RedactSecretsInText(c.Snippet)
		filtered = append(filtered, c)
	}

	sort.Slice(filtered, func(i, j int) bool {
		wi := filtered[i].LineCount * len(filtered[i].Occurrences)
		wj := filtered[j].LineCount * len(filtered[j].Occurrences)
		if wi != wj {
			return wi > wj
		}
		if filtered[i].TokenCount != filtered[j].TokenCount {
			return filtered[i].TokenCount > filtered[j].TokenCount
		}
		if filtered[i].Partition != filtered[j].Partition {
			return filtered[i].Partition < filtered[j].Partition
		}
		if len(filtered[i].Occurrences) > 0 && len(filtered[j].Occurrences) > 0 {
			oi, oj := filtered[i].Occurrences[0], filtered[j].Occurrences[0]
			if oi.Path != oj.Path {
				return oi.Path < oj.Path
			}
			return oi.StartLine < oj.StartLine
		}
		return len(filtered[i].Occurrences) > len(filtered[j].Occurrences)
	})

	if len(filtered) > maxFindingsPerDetector {
		filtered = slices.Clone(filtered[:maxFindingsPerDetector])
	}
	return filtered
}

func matchScopeTarget(normPath string, t validatedScopeTarget, caseInsensitive bool) bool {
	p := normPath
	tp := t.relPath
	if caseInsensitive {
		p = strings.ToLower(p)
		tp = strings.ToLower(tp)
	}
	if p == tp {
		return true
	}
	return t.isDir && strings.HasPrefix(p, tp+"/")
}
