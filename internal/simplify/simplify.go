package simplify

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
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
			Msg: fmt.Sprintf("unable to resolve repository root %q: %v", repoRoot, err),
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
		if hasInvalidScopeRune(raw) {
			return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: contains control or invisible characters", raw)}
		}
		if fsutil.IsAnchoredPath(raw) {
			return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: path must be relative to repository root", raw)}
		}

		// Reject `..` across both POSIX and Windows separators before any cleaning.
		rawParts := splitScopeSegments(raw)
		var cleanParts []string
		for _, seg := range rawParts {
			if seg == ".." {
				return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: parent traversal ('..') is not allowed", raw)}
			}
			if seg == "" || seg == "." {
				continue
			}
			cleanParts = append(cleanParts, seg)
		}

		var relPath string
		var isDir bool
		if len(cleanParts) == 0 {
			// Refers to repository root (e.g. `.` or `./`).
			relPath = "."
			isDir = true
		} else {
			if runtime.GOOS != "windows" && strings.ContainsRune(raw, '\\') {
				// On POSIX, backslashes are literal filename chars, not path separators;
				// verify exact segments without turning backslashes into `/` traversal.
				cleanParts = splitPOSIXScopeSegments(raw)
				for _, seg := range cleanParts {
					if seg == ".." {
						return nil, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q: parent traversal ('..') is not allowed", raw)}
					}
				}
			}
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

func splitScopeSegments(raw string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '/' || raw[i] == '\\' {
			if i > start {
				parts = append(parts, raw[start:i])
			}
			start = i + 1
		}
	}
	if start < len(raw) {
		parts = append(parts, raw[start:])
	}
	return parts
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
	cur := rootHandle
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()

	for idx, seg := range cleanParts {
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: path does not exist inside repository", rawLabel),
					Err: lerr,
				}
			}
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: unable to inspect path: %v", rawLabel, lerr),
				Err: lerr,
			}
		}
		if fsutil.IsInfoSymlinkOrJunction(linfo) {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: refusing to traverse symlink or junction", rawLabel),
				Err: fsutil.ErrSymlinkOrJunction,
			}
		}

		isLeaf := idx == len(cleanParts)-1
		if !isLeaf {
			if !linfo.IsDir() {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: intermediate segment %q is not a directory", rawLabel, seg),
				}
			}
			nextRoot, oerr := cur.OpenRoot(seg)
			if oerr != nil {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: unable to open directory %q: %v", rawLabel, seg, oerr),
					Err: oerr,
				}
			}
			sinfo, serr := nextRoot.Stat(".")
			if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
				_ = nextRoot.Close()
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: directory identity verification failed (possible symlink or junction)", rawLabel),
					Err: fsutil.ErrSymlinkOrJunction,
				}
			}
			opened = append(opened, nextRoot)
			cur = nextRoot
			continue
		}

		// Leaf verification.
		if linfo.IsDir() {
			leafRoot, oerr := cur.OpenRoot(seg)
			if oerr != nil {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: unable to open directory: %v", rawLabel, oerr),
					Err: oerr,
				}
			}
			sinfo, serr := leafRoot.Stat(".")
			_ = leafRoot.Close()
			if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
				return false, &SimplifyError{
					Msg: fmt.Sprintf("invalid --scope path %q: directory identity verification failed (possible symlink or junction)", rawLabel),
					Err: fsutil.ErrSymlinkOrJunction,
				}
			}
			return true, nil
		}

		if !linfo.Mode().IsRegular() {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: target is neither a regular file nor a directory", rawLabel),
				Err: fsutil.ErrNotRegularFile,
			}
		}
		f, finfo, oerr := fsutil.OpenRegularInOpenRoot(cur, seg)
		if oerr != nil {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: unable to open regular file: %v", rawLabel, oerr),
				Err: oerr,
			}
		}
		_ = f.Close()
		if !os.SameFile(linfo, finfo) {
			return false, &SimplifyError{
				Msg: fmt.Sprintf("invalid --scope path %q: file identity verification failed (possible symlink swap)", rawLabel),
				Err: fsutil.ErrSymlinkOrJunction,
			}
		}
		return false, nil
	}

	return false, &SimplifyError{Msg: fmt.Sprintf("invalid --scope path %q", rawLabel)}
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

// openVerifiedSubdirRoot walks relDir segments inside rootHandle verifying Lstat + SameFile at each step.
func openVerifiedSubdirRoot(rootHandle *os.Root, relDir string) (*os.Root, error) {
	if relDir == "" || relDir == "." {
		return nil, nil
	}
	parts := strings.Split(relDir, "/")
	cur := rootHandle
	var opened []*os.Root
	for i, seg := range parts {
		linfo, lerr := cur.Lstat(seg)
		if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) || !linfo.IsDir() {
			for j := len(opened) - 1; j >= 0; j-- {
				_ = opened[j].Close()
			}
			return nil, fmt.Errorf("cannot open verified directory %q", relDir)
		}
		next, oerr := cur.OpenRoot(seg)
		if oerr != nil {
			for j := len(opened) - 1; j >= 0; j-- {
				_ = opened[j].Close()
			}
			return nil, oerr
		}
		sinfo, serr := next.Stat(".")
		if serr != nil || fsutil.IsInfoSymlinkOrJunction(sinfo) || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
			_ = next.Close()
			for j := len(opened) - 1; j >= 0; j-- {
				_ = opened[j].Close()
			}
			return nil, fsutil.ErrSymlinkOrJunction
		}
		if i == len(parts)-1 {
			for j := len(opened) - 1; j >= 0; j-- {
				_ = opened[j].Close()
			}
			return next, nil
		}
		opened = append(opened, next)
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
	norm := path.Clean(strings.ReplaceAll(relPath, `\`, "/"))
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

// Analyze executes all 4 deterministic Tier 2 simplification detectors over repoRoot
// within the requested scope (ScopeDiff, ScopePaths, or ScopeBaseline).
func Analyze(repoRoot string, opts Options) (*SimplifyReport, error) {
	scopeKind := strings.TrimSpace(opts.ScopeKind)
	if scopeKind == "" {
		scopeKind = ScopeDiff
	}
	switch scopeKind {
	case ScopeDiff, ScopePaths, ScopeBaseline:
	default:
		return nil, &SimplifyError{Msg: fmt.Sprintf("invalid simplify scope kind %q", scopeKind)}
	}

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

	normExempt := prescreens.NormalizeExemptPatterns(opts.ExemptPatterns)
	ignoreMatcher := gitutil.CompileBlockedStagedGlobs(opts.IgnoreGlobs)

	var (
		validatedTargets []validatedScopeTarget
		cleanScopePaths  []string
		diffTargetPaths  []string
	)

	switch scopeKind {
	case ScopePaths:
		validatedTargets, err = validateScopeTargetsInRoot(rootHandle, opts.ScopePaths)
		if err != nil {
			return nil, err
		}
		cleanScopePaths = make([]string, len(validatedTargets))
		for i, t := range validatedTargets {
			cleanScopePaths[i] = t.relPath
		}
	case ScopeDiff:
		seen := make(map[string]bool, len(opts.ScopePaths))
		for _, p := range opts.ScopePaths {
			norm := path.Clean(strings.ReplaceAll(p, `\`, "/"))
			if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
				continue
			}
			if !seen[norm] {
				seen[norm] = true
				diffTargetPaths = append(diffTargetPaths, norm)
			}
		}
		sort.Strings(diffTargetPaths)
		cleanScopePaths = []string{}
	case ScopeBaseline:
		cleanScopePaths = []string{}
	}

	report := &SimplifyReport{
		ScopeKind:              scopeKind,
		ScopePaths:             cleanScopePaths,
		ScannedFiles:           []string{},
		CloneClusters:          []prescreens.CloneCluster{},
		ComplexityHotspots:     []ComplexityHotspot{},
		UnusedHelperCandidates: []UnusedHelperCandidate{},
		RedundancyPatterns:     []RedundancyPattern{},
	}

	if scopeKind == ScopeDiff && len(diffTargetPaths) == 0 {
		return report, nil
	}

	state := newWalkBudgetState(opts.CaseInsensitive || runtime.GOOS == "windows")

	var (
		hotspots       []ComplexityHotspot
		redundancies   []RedundancyPattern
		helperDefs     []privateHelperDef
		scannedFiles   []string
		inScopeFileSet = make(map[string]bool)
	)

	// Identifier counting state for Detector 3 Pass 2.
	// For ScopeDiff/ScopePaths: count only candidate symbols after Pass 1 finishes.
	// For ScopeBaseline: stream FNV-1a hashes during Pass 1 to avoid re-reading all repo files;
	// fall back to a targeted second streaming walk only if the 250k unique-hash cap is reached.
	var (
		baselineIdentHashes   map[uint64]uint8
		baselineHashOverflow  bool
		candidateSymbolCounts map[string]int
		totalRepoFilesScanned int
	)
	if scopeKind == ScopeBaseline {
		baselineIdentHashes = make(map[uint64]uint8, 4096)
	}

	analyzeInScopeFile := func(sf loadedSourceFile) {
		totalRepoFilesScanned++
		scannedFiles = append(scannedFiles, sf.relPath)
		inScopeFileSet[sf.relPath] = true

		lines := strings.Split(sf.content, "\n")
		var tokens []token
		var strippedIndent []string
		if sf.spec.family == familyIndent {
			strippedIndent = stripIndentLangLines(sf.content)
		} else if sf.spec.family == familyBrace || sf.spec.family == familyKeyword {
			tokens = tokenizeFile(sf.content, sf.spec.style)
		}

		// Detector 2: Structural Complexity Hotspots
		if h := scanComplexityHotspots(sf.relPath, sf.spec, tokens, lines, strippedIndent); len(h) > 0 {
			hotspots = append(hotspots, h...)
		}

		// Detector 4: Trivial Redundancy Patterns
		if r := scanRedundancyPatterns(sf.relPath, sf.spec, tokens, lines, strippedIndent); len(r) > 0 {
			redundancies = append(redundancies, r...)
		}

		// Detector 3 Pass 1: Private helper definitions in non-test source files
		if sf.partition == prescreens.PartitionProd {
			if defs := extractPrivateHelpers(sf.relPath, sf.spec, tokens, lines, strippedIndent); len(defs) > 0 {
				helperDefs = append(helperDefs, defs...)
			}
		}

		if scopeKind == ScopeBaseline && !baselineHashOverflow {
			scanIdentifiers(sf.content, sf.spec.style, func(ident string) {
				if baselineHashOverflow {
					return
				}
				h := hashIdentFNV1a(ident)
				cur, exists := baselineIdentHashes[h]
				if !exists {
					if len(baselineIdentHashes) >= maxIdentMapEntries {
						baselineHashOverflow = true
						return
					}
					baselineIdentHashes[h] = 1
				} else if cur < 2 {
					baselineIdentHashes[h] = cur + 1
				}
			})
		}
	}

	// Pass 1: Load and analyze all in-scope files strictly via os.Root.
	switch scopeKind {
	case ScopeDiff:
		for _, relPath := range diffTargetPaths {
			if sf, ok := loadVerifiedFilePathInRoot(rootHandle, relPath, state, normExempt, ignoreMatcher); ok {
				analyzeInScopeFile(sf)
			}
		}
	case ScopePaths:
		for _, target := range validatedTargets {
			if target.relPath == "." {
				walkSubtreeStreaming(rootHandle, "", state, normExempt, ignoreMatcher, analyzeInScopeFile)
			} else if target.isDir {
				subRoot, serr := openVerifiedSubdirRoot(rootHandle, target.relPath)
				if serr == nil && subRoot != nil {
					walkSubtreeStreaming(subRoot, target.relPath, state, normExempt, ignoreMatcher, analyzeInScopeFile)
					_ = subRoot.Close()
				}
			} else {
				if sf, ok := loadVerifiedFilePathInRoot(rootHandle, target.relPath, state, normExempt, ignoreMatcher); ok {
					analyzeInScopeFile(sf)
				}
			}
		}
	case ScopeBaseline:
		walkSubtreeStreaming(rootHandle, "", state, normExempt, ignoreMatcher, analyzeInScopeFile)
	}

	// Detector 3 Pass 2: Count exact identifier occurrences across ALL bounded repo source files (prod + test).
	var unusedCandidates []UnusedHelperCandidate
	if len(helperDefs) > 0 {
		if scopeKind == ScopeBaseline && !baselineHashOverflow {
			for _, def := range helperDefs {
				h := hashIdentFNV1a(def.symbol)
				if baselineIdentHashes[h] <= 1 {
					unusedCandidates = append(unusedCandidates, UnusedHelperCandidate{
						Path:                 def.path,
						Symbol:               def.symbol,
						Line:                 def.line,
						Snippet:              def.snippet,
						VerifyBeforeDeleting: true,
						Note:                 UnusedHelperNote,
					})
				}
			}
		} else {
			candidateSymbolCounts = make(map[string]int, len(helperDefs))
			for _, def := range helperDefs {
				candidateSymbolCounts[def.symbol] = 0
			}
			// Fresh walk budget for repo-wide Pass 2 caller counting (prod + test),
			// starting with in-scope files first so every candidate's own definition is counted.
			pass2State := newWalkBudgetState(opts.CaseInsensitive || runtime.GOOS == "windows")
			countInFile := func(sf loadedSourceFile) {
				if !inScopeFileSet[sf.relPath] {
					totalRepoFilesScanned++
				}
				scanIdentifiers(sf.content, sf.spec.style, func(ident string) {
					if cnt, tracked := candidateSymbolCounts[ident]; tracked && cnt < 2 {
						candidateSymbolCounts[ident] = cnt + 1
					}
				})
			}
			for _, relPath := range scannedFiles {
				if sf, ok := loadVerifiedFilePathInRoot(rootHandle, relPath, pass2State, normExempt, ignoreMatcher); ok {
					countInFile(sf)
				}
			}
			walkSubtreeStreaming(rootHandle, "", pass2State, normExempt, ignoreMatcher, countInFile)
			if pass2State.truncated {
				state.truncated = true
			}

			for _, def := range helperDefs {
				if candidateSymbolCounts[def.symbol] <= 1 {
					unusedCandidates = append(unusedCandidates, UnusedHelperCandidate{
						Path:                 def.path,
						Symbol:               def.symbol,
						Line:                 def.line,
						Snippet:              def.snippet,
						VerifyBeforeDeleting: true,
						Note:                 UnusedHelperNote,
					})
				}
			}
		}
	}

	// Detector 1: Ranked Clone Clusters directly reusing prescreens.ScanRepoDedupClusters.
	rawClusters := prescreens.ScanRepoDedupClusters(resolvedRoot, prescreens.DedupConfig{
		MinLines:       opts.MinLines,
		TestMinLines:   opts.TestMinLines,
		MinTokens:      opts.MinTokens,
		IgnoreGlobs:    opts.IgnoreGlobs,
		ExemptPatterns: opts.ExemptPatterns,
	})
	filteredClusters := filterAndRankCloneClusters(rawClusters, scopeKind, inScopeFileSet, validatedTargets, opts.CaseInsensitive || runtime.GOOS == "windows")

	sort.Strings(scannedFiles)

	report.ScannedFiles = nonNilStrings(scannedFiles)
	report.ScannedFileCount = len(scannedFiles)
	report.TotalRepoFilesScanned = totalRepoFilesScanned
	report.Truncated = state.truncated
	report.CloneClusters = filteredClusters
	report.ComplexityHotspots = sortAndCapComplexityHotspots(hotspots)
	report.UnusedHelperCandidates = sortAndCapUnusedHelpers(unusedCandidates)
	report.RedundancyPatterns = sortAndCapRedundancyPatterns(redundancies)

	return report, nil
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
		norm := path.Clean(strings.ReplaceAll(p, `\`, "/"))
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
		filtered = filtered[:maxFindingsPerDetector]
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
	if t.isDir && strings.HasPrefix(p, tp+"/") {
		return true
	}
	return false
}
