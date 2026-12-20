// Package testparity implements static multi-language test discovery,
// docs/tests.md 1:1 parity checking, universal doc-reader scanning, and
// source-ordered Markdown stub scaffolding.
package testparity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

var skipDirs = map[string]bool{
	".git":          true,
	".venv":         true,
	"venv":          true,
	"node_modules":  true,
	"__pycache__":   true,
	".pytest_cache": true,
	"dist":          true,
	"build":         true,
	"target":        true,
	"vendor":        true,
	".zig-cache":    true,
	"zig-out":       true,
	"_build":        true,
	".dart_tool":    true,
	".gradle":       true,
	"bin":           true,
	"obj":           true,
	"deps":          true,
	"out":           true,
	".next":         true,
	".nuxt":         true,
	".terraform":    true,
	"coverage":      true,
}

// Heading & bullet patterns for docs/tests.md (all linear-time RE2).
var (
	h12RE           = regexp.MustCompile(`^#{1,2}[ \t]+`)
	h3RE            = regexp.MustCompile(`^###[ \t]+(.+)$`)
	bulletRE        = regexp.MustCompile(`^- (.+)$`)
	backtickQuoteRE = regexp.MustCompile(`^` + "`" + `("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')` + "`" + `(?:\s*\([^)]*\))?\s*:`)
	doubleQuoteRE   = regexp.MustCompile(`^"((?:[^"\\]|\\.)*)"(?:\s*\([^)]*\))?\s*:`)
	singleQuoteRE   = regexp.MustCompile(`^'((?:[^'\\]|\\.)*)'(?:\s*\([^)]*\))?\s*:`)
	backtickIdentRE = regexp.MustCompile("^`([^`]+)`" + `(?:\s*\([^)]*\))?\s*:`)
	bareTestIdentRE = regexp.MustCompile(
		`^(` +
			`[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)+` +
			`|test_[A-Za-z0-9_]+` +
			`|(?:Test|Benchmark|Fuzz|Example)(?:[A-Z0-9_][A-Za-z0-9_]*)?` +
			`)(?:\s*\([^)]*\))?\s*:`,
	)
)

// DocTestEntry represents one test bullet parsed from docs/tests.md (or a file
// inside a tests-doc directory).
type DocTestEntry struct {
	File          string
	Name          string
	Line          int
	IsDescriptive bool
	SourceDoc     string
}

// WrongSectionEntry represents a test found in code under ActualFile but
// documented under DocumentedFile.
type WrongSectionEntry struct {
	Name           string `json:"name"`
	ActualFile     string `json:"actual_file"`
	DocumentedFile string `json:"documented_file"`
	DocLine        int    `json:"doc_line"`
}

// TestParityReport holds the full comparison between statically discovered test
// files and the configured tests documentation.
type TestParityReport struct {
	DiscoveredCount      int                            `json:"discovered"`
	DocumentedCount      int                            `json:"documented"`
	Missing              []string                       `json:"missing"`
	Extra                []string                       `json:"extra"`
	WrongSection         []WrongSectionEntry            `json:"wrong_section"`
	Duplicates           []string                       `json:"duplicates"`
	DocReaders           []testparsers.DocReaderFinding `json:"doc_readers"`
	ParseErrors          []string                       `json:"parse_errors"`
	UnsupportedTestFiles []string                       `json:"unsupported_test_files"`
	DiscoveredByFile     map[string][]string            `json:"-"`
}

// NewTestParityReport constructs an initialized TestParityReport with non-nil
// empty slices and maps for deterministic JSON serialization.
func NewTestParityReport() *TestParityReport {
	return &TestParityReport{
		Missing:              []string{},
		Extra:                []string{},
		WrongSection:         []WrongSectionEntry{},
		Duplicates:           []string{},
		DocReaders:           []testparsers.DocReaderFinding{},
		ParseErrors:          []string{},
		UnsupportedTestFiles: []string{},
		DiscoveredByFile:     make(map[string][]string),
	}
}

// RedactedCopy returns a deep-copied TestParityReport with guaranteed non-nil
// slices (`[]`, never `null`) and defense-in-depth secret redaction across
// Missing, Extra, WrongSection, Duplicates, DocReaders, ParseErrors, and
// UnsupportedTestFiles without mutating the receiver.
func (r *TestParityReport) RedactedCopy() TestParityReport {
	if r == nil {
		return TestParityReport{
			Missing:              []string{},
			Extra:                []string{},
			WrongSection:         []WrongSectionEntry{},
			Duplicates:           []string{},
			DocReaders:           []testparsers.DocReaderFinding{},
			ParseErrors:          []string{},
			UnsupportedTestFiles: []string{},
			DiscoveredByFile:     make(map[string][]string),
		}
	}

	wrongOut := make([]WrongSectionEntry, len(r.WrongSection))
	for i, ws := range r.WrongSection {
		ws.Name = prescreens.RedactSecretsInText(ws.Name)
		ws.ActualFile = prescreens.RedactSecretsInText(ws.ActualFile)
		ws.DocumentedFile = prescreens.RedactSecretsInText(ws.DocumentedFile)
		wrongOut[i] = ws
	}

	docReadersOut := make([]testparsers.DocReaderFinding, len(r.DocReaders))
	for i, dr := range r.DocReaders {
		dr.File = prescreens.RedactSecretsInText(dr.File)
		dr.TestName = prescreens.RedactSecretsInText(dr.TestName)
		dr.DocRef = prescreens.RedactSecretsInText(dr.DocRef)
		dr.Language = prescreens.RedactSecretsInText(dr.Language)
		docReadersOut[i] = dr
	}

	byFileOut := make(map[string][]string, len(r.DiscoveredByFile))
	for k, tests := range r.DiscoveredByFile {
		rk := prescreens.RedactSecretsInText(k)
		byFileOut[rk] = append(byFileOut[rk], prescreens.RedactStringSlice(tests)...)
	}

	return TestParityReport{
		DiscoveredCount:      r.DiscoveredCount,
		DocumentedCount:      r.DocumentedCount,
		Missing:              prescreens.RedactStringSlice(r.Missing),
		Extra:                prescreens.RedactStringSlice(r.Extra),
		WrongSection:         wrongOut,
		Duplicates:           prescreens.RedactStringSlice(r.Duplicates),
		DocReaders:           docReadersOut,
		ParseErrors:          prescreens.RedactStringSlice(r.ParseErrors),
		UnsupportedTestFiles: prescreens.RedactStringSlice(r.UnsupportedTestFiles),
		DiscoveredByFile:     byFileOut,
	}
}

// MarshalJSON serializes TestParityReport with SetEscapeHTML(false), guaranteed
// non-nil slices (`[]`, never `null`), and defense-in-depth secret redaction.
func (r TestParityReport) MarshalJSON() ([]byte, error) {
	type testParityReportAlias TestParityReport
	return prescreens.MarshalJSONNoEscape(testParityReportAlias(r.RedactedCopy()))
}

// OK reports whether parity passed with zero missing, extra, wrong-section,
// duplicate, doc-reader, or parse-error findings.
func (r *TestParityReport) OK() bool {
	return len(r.Missing) == 0 &&
		len(r.Extra) == 0 &&
		len(r.WrongSection) == 0 &&
		len(r.Duplicates) == 0 &&
		len(r.DocReaders) == 0 &&
		len(r.ParseErrors) == 0
}

// CheckOptions configures CheckTestsParity.
type CheckOptions struct {
	DocsTestsPath  string
	TestRoots      []string
	IgnoreGlobs    []string
	SkipDocReaders bool
}

// FindDocReadersOptions configures FindDocReaderTests.
type FindDocReadersOptions struct {
	TestRoots          []string
	IgnoreGlobs        []string
	CollectParseErrors bool
}

func relPosixPath(root, target string) (string, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}

func resolveContainedTestRoot(repoRoot, testRoot string) (string, string) {
	raw := strings.TrimSpace(testRoot)
	if raw == "" {
		return "", fmt.Sprintf("invalid test root '%s': must be a non-empty relative path inside %s", testRoot, repoRoot)
	}
	if fsutil.IsAnchoredPath(raw) {
		return "", fmt.Sprintf("test root '%s' must be a relative path inside %s", testRoot, repoRoot)
	}
	candidate := fsutil.JoinPreservingRaw(repoRoot, raw)
	resolved, err := fsutil.ResolvePathStrictCycles(candidate)
	if err != nil {
		return "", fmt.Sprintf("test root '%s' cannot be resolved: %v", testRoot, err)
	}
	if !fsutil.IsWithinRoot(repoRoot, resolved) {
		return "", fmt.Sprintf("test root '%s' resolves outside repository root %s", testRoot, repoRoot)
	}
	return resolved, ""
}

const maxWalkDepth = 256

func normalizeRelPosix(rel string) string {
	rel = strings.Trim(strings.ReplaceAll(rel, `\`, "/"), "/")
	if rel == "" || rel == "." {
		return "."
	}
	return rel
}

func openSubdirRootErr(parent *os.Root, name string) (*os.Root, error) {
	linfo, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, fsutil.ErrSymlinkOrJunction
	}
	if !linfo.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", prescreens.RedactSecretsInText(name))
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	cinfo, err := child.Stat(".")
	if err != nil {
		_ = child.Close()
		return nil, err
	}
	if !cinfo.IsDir() || !os.SameFile(linfo, cinfo) {
		_ = child.Close()
		return nil, fmt.Errorf("%q changed concurrently while opening", prescreens.RedactSecretsInText(name))
	}
	return child, nil
}

// OpenSubdirRoot opens direct child directory name inside parent as a confined
// *os.Root handle, rejecting symlinks, Windows NTFS directory junctions,
// non-directories, and concurrent directory-swap races via Lstat + OpenRoot +
// os.SameFile.
func OpenSubdirRoot(parent *os.Root, name string) (*os.Root, bool) {
	child, err := openSubdirRootErr(parent, name)
	if err != nil {
		return nil, false
	}
	return child, true
}

// openRelSubdirRoot opens startRelPosix inside repoRootHandle one verified
// segment at a time. When startRelPosix refers to the root itself ("." or ""),
// it returns (repoRootHandle, false) so callers do not close the shared handle.
func openRelSubdirRoot(repoRootHandle *os.Root, startRelPosix string) (*os.Root, bool) {
	norm := normalizeRelPosix(startRelPosix)
	if norm == "." {
		return repoRootHandle, false
	}
	cur := repoRootHandle
	ownsCur := false
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if ownsCur {
				_ = cur.Close()
			}
			return nil, false
		}
		next, ok := OpenSubdirRoot(cur, seg)
		if ownsCur {
			_ = cur.Close()
		}
		if !ok {
			return nil, false
		}
		cur = next
		ownsCur = true
	}
	return cur, ownsCur
}

// RootWalkOptions configures confined pre-order directory traversal over an
// already-open *os.Root handle.
type RootWalkOptions struct {
	// MaxDepth limits recursion depth (0 = startRoot only). Values <= 0 default
	// to maxWalkDepth (256).
	MaxDepth int
	// StartRelPosix is the repo-relative POSIX prefix for startRoot ("" or "."
	// for the repository root).
	StartRelPosix string
	// StartAbs is the optional absolute directory path corresponding to
	// startRoot; when non-empty, VisitFile receives filepath.Join(curAbs, fname).
	StartAbs string
	// RejectPathSepInName skips directory entries whose base name contains '/' or '\'.
	RejectPathSepInName bool
	// VerifyEntryLstat runs curRoot.Lstat(name) + fsutil.IsInfoSymlinkOrJunction
	// on candidate entries before classifying them (handles DT_UNKNOWN
	// filesystems and Windows junctions/reparse points on files and dirs).
	VerifyEntryLstat bool
	// SkipDir returns true to prune a subdirectory before descending.
	SkipDir func(name, childRelPosix string) bool
	// MatchFile returns false to skip a regular file before sorting/visiting.
	MatchFile func(name string) bool
	// VisitFile is invoked in sorted pre-order for each matched regular file.
	VisitFile func(dirRoot *os.Root, relFilePosix, absPath, fname string)
	// OnError is optionally invoked whenever opening or reading a directory
	// fails during traversal (existing callers leave OnError nil).
	OnError func(relPosix string, err error)
}

// WalkOpenRootPreOrder walks startRoot in deterministic pre-order (sorted
// regular files first, then sorted subdirectories), descending exclusively via
// verified OpenSubdirRoot handles.
func WalkOpenRootPreOrder(startRoot *os.Root, opts RootWalkOptions) {
	if startRoot == nil {
		return
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = maxWalkDepth
	}
	startRel := opts.StartRelPosix
	if startRel == "." {
		startRel = ""
	}
	joinRel := func(prefix, name string) string {
		if prefix == "" {
			return name
		}
		return prefix + "/" + name
	}

	var walk func(curRoot *os.Root, curRelPosix, curAbs string, depth int)
	walk = func(curRoot *os.Root, curRelPosix, curAbs string, depth int) {
		if depth > maxDepth {
			return
		}
		dirFile, err := curRoot.Open(".")
		if err != nil {
			if opts.OnError != nil {
				opts.OnError(curRelPosix, err)
			}
			return
		}
		entries, readErr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if readErr != nil {
			if opts.OnError != nil {
				opts.OnError(curRelPosix, readErr)
			}
			return
		}

		var files []string
		var dirs []string
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			if opts.RejectPathSepInName && strings.ContainsAny(name, `/\`) {
				continue
			}
			typ := entry.Type()
			if typ&os.ModeSymlink != 0 {
				continue
			}
			if opts.VerifyEntryLstat {
				if typ.IsDir() {
					if depth >= maxDepth || (opts.SkipDir != nil && opts.SkipDir(name, joinRel(curRelPosix, name))) {
						continue
					}
				} else if typ.IsRegular() {
					if opts.MatchFile != nil && !opts.MatchFile(name) {
						continue
					}
				} else if typ != 0 {
					continue
				}
				linfo, lerr := curRoot.Lstat(name)
				if lerr != nil || fsutil.IsInfoSymlinkOrJunction(linfo) {
					continue
				}
				if linfo.IsDir() {
					if depth >= maxDepth || (opts.SkipDir != nil && opts.SkipDir(name, joinRel(curRelPosix, name))) {
						continue
					}
					dirs = append(dirs, name)
					continue
				}
				if linfo.Mode().IsRegular() {
					if opts.MatchFile != nil && !opts.MatchFile(name) {
						continue
					}
					files = append(files, name)
				}
				continue
			}
			if typ.IsDir() {
				if depth >= maxDepth || (opts.SkipDir != nil && opts.SkipDir(name, joinRel(curRelPosix, name))) {
					continue
				}
				dirs = append(dirs, name)
				continue
			}
			if typ.IsRegular() {
				if opts.MatchFile == nil || opts.MatchFile(name) {
					files = append(files, name)
				}
			}
		}

		sort.Strings(files)
		sort.Strings(dirs)
		if opts.VisitFile != nil {
			for _, fname := range files {
				absPath := ""
				if curAbs != "" {
					absPath = filepath.Join(curAbs, fname)
				}
				opts.VisitFile(curRoot, joinRel(curRelPosix, fname), absPath, fname)
			}
		}
		if depth >= maxDepth {
			return
		}
		for _, dname := range dirs {
			childRel := joinRel(curRelPosix, dname)
			childRoot, subErr := openSubdirRootErr(curRoot, dname)
			if subErr != nil {
				if opts.OnError != nil && !errors.Is(subErr, os.ErrNotExist) && !errors.Is(subErr, fsutil.ErrSymlinkOrJunction) {
					opts.OnError(childRel, subErr)
				}
				continue
			}
			childAbs := ""
			if curAbs != "" {
				childAbs = filepath.Join(curAbs, dname)
			}
			walk(childRoot, childRel, childAbs, depth+1)
			_ = childRoot.Close()
		}
	}

	walk(startRoot, startRel, opts.StartAbs, 0)
}

// walkRootPreOrder walks startRelPosix inside repoRootHandle in pre-order:
// sorted regular files in the current directory first, then recursing into
// sorted non-skipped, non-pruned, non-symlink/junction subdirectories.
//
// Directory enumeration and subdirectory descent occur exclusively through
// dirfd/handle-backed *os.Root handles (closing filename-only directory-swap
// TOCTOU windows), and visitFile receives the already-open directory *os.Root
// so file reads reuse the open handle without reopening os.OpenRoot per file.
func walkRootPreOrder(
	repoRootHandle *os.Root,
	repoRootAbs string,
	startRelPosix string,
	shouldPruneDir func(relDirPosix string) bool,
	visitFile func(dirRoot *os.Root, relFilePosix, absPath, fname string),
) {
	if repoRootHandle == nil {
		return
	}
	normStartRel := normalizeRelPosix(startRelPosix)
	startRoot, ownsStart := openRelSubdirRoot(repoRootHandle, normStartRel)
	if startRoot == nil {
		return
	}
	if ownsStart {
		defer startRoot.Close()
	}

	startAbs := repoRootAbs
	if normStartRel != "." {
		startAbs = filepath.Join(repoRootAbs, filepath.FromSlash(normStartRel))
	}

	WalkOpenRootPreOrder(startRoot, RootWalkOptions{
		MaxDepth:      maxWalkDepth,
		StartRelPosix: normStartRel,
		StartAbs:      startAbs,
		SkipDir: func(name, childRel string) bool {
			return skipDirs[name] || (shouldPruneDir != nil && shouldPruneDir(childRel))
		},
		VisitFile: visitFile,
	})
}

func fnmatchMatch(name, pattern string) bool {
	if runtime.GOOS == "windows" {
		name = strings.ToLower(name)
		pattern = strings.ToLower(pattern)
	}
	return fnmatchCase([]rune(name), []rune(pattern))
}

// fnmatchCase implements Python fnmatch.fnmatchcase semantics (*, ?, [seq], [!seq])
// where '*' matches across '/' separators, in bounded non-exponential time.
func fnmatchCase(name, pat []rune) bool {
	ni, pi := 0, 0
	starIdx := -1
	matchIdx := 0

	for ni < len(name) {
		if pi < len(pat) {
			switch pat[pi] {
			case '*':
				starIdx = pi
				matchIdx = ni
				pi++
				continue
			case '?':
				ni++
				pi++
				continue
			case '[':
				if matched, nextPi, valid := matchCharClass(name[ni], pat, pi); valid {
					if matched {
						ni++
						pi = nextPi
						continue
					}
				} else if name[ni] == '[' {
					// Unclosed '[' matches literal '[' in Python fnmatch.
					ni++
					pi++
					continue
				}
			default:
				if pat[pi] == name[ni] {
					ni++
					pi++
					continue
				}
			}
		}
		if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ni = matchIdx
			continue
		}
		return false
	}

	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

func matchCharClass(ch rune, pat []rune, start int) (matched bool, nextPi int, valid bool) {
	j := start + 1
	n := len(pat)
	if j >= n {
		return false, start, false
	}
	negate := false
	if pat[j] == '!' {
		negate = true
		j++
	}
	if j < n && pat[j] == ']' {
		j++
	}
	for j < n && pat[j] != ']' {
		j++
	}
	if j >= n {
		return false, start, false
	}

	// Pattern class spans pat[contentStart:j].
	contentStart := start + 1
	if negate {
		contentStart++
	}
	hit := false
	for k := contentStart; k < j; k++ {
		if k+2 < j && pat[k+1] == '-' {
			lo, hi := pat[k], pat[k+2]
			if lo <= hi && ch >= lo && ch <= hi {
				hit = true
			}
			k += 2
			continue
		}
		if pat[k] == ch {
			hit = true
		}
	}
	if negate {
		hit = !hit
	}
	return hit, j + 1, true
}

func posixPathMatch(normRel, pattern string) bool {
	if pattern == "" {
		return false
	}
	pattern = strings.TrimRight(pattern, "/")
	if pattern == "" || strings.HasPrefix(pattern, "/") {
		return false
	}
	pathSegs := strings.Split(normRel, "/")
	patSegs := strings.Split(pattern, "/")

	// Match pattern against any suffix of pathSegs (matching PurePosixPath.match).
	// Use memoized DP over (pathIdx, patIdx) to support '**' in O(len(pathSegs)*len(patSegs)).
	hasDoubleStar := false
	for _, s := range patSegs {
		if s == "**" {
			hasDoubleStar = true
			break
		}
	}
	if !hasDoubleStar {
		if len(patSegs) > len(pathSegs) {
			return false
		}
		offset := len(pathSegs) - len(patSegs)
		for i := range patSegs {
			if !fnmatchCase([]rune(pathSegs[offset+i]), []rune(patSegs[i])) {
				return false
			}
		}
		return true
	}

	pn := len(pathSegs)
	qn := len(patSegs)
	patRunes := make([][]rune, qn)
	for j, seg := range patSegs {
		if seg != "**" {
			patRunes[j] = []rune(seg)
		}
	}

	// Single-pass O(pn*qn) rolling-row DP: allowing a match to start at any
	// segment boundary (curr[0] = true for every i in 0..pn) matches patSegs
	// against any suffix of pathSegs in one pass with a single flat allocation.
	buf := make([]bool, 2*(qn+1))
	prev := buf[:qn+1]
	curr := buf[qn+1:]

	prev[0] = true
	for j := 1; j <= qn; j++ {
		if patSegs[j-1] == "**" {
			prev[j] = prev[j-1]
		}
	}
	for i := 1; i <= pn; i++ {
		segRunes := []rune(pathSegs[i-1])
		curr[0] = true
		for j := 1; j <= qn; j++ {
			if patSegs[j-1] == "**" {
				curr[j] = curr[j-1] || prev[j]
			} else {
				curr[j] = prev[j-1] && fnmatchCase(segRunes, patRunes[j-1])
			}
		}
		prev, curr = curr, prev
	}
	return prev[qn]
}

func normalizeIgnoreGlobs(ignoreGlobs []string) []string {
	if len(ignoreGlobs) == 0 {
		return nil
	}
	norm := make([]string, len(ignoreGlobs))
	for i, raw := range ignoreGlobs {
		norm[i] = strings.ReplaceAll(raw, `\`, "/")
	}
	return norm
}

func isIgnored(relFile, fname string, normIgnoreGlobs []string) bool {
	if len(normIgnoreGlobs) == 0 {
		return false
	}
	normRel := strings.ReplaceAll(relFile, `\`, "/")
	for _, pattern := range normIgnoreGlobs {
		if fnmatchMatch(normRel, pattern) || fnmatchMatch(fname, pattern) {
			return true
		}
		if posixPathMatch(normRel, pattern) {
			return true
		}
	}
	return false
}

// shouldPruneIgnoredDir reports whether an ignore glob unambiguously matches
// EVERY possible descendant file inside relDirPosix (at any depth), allowing
// directory traversal to skip the entire subtree safely.
//
// File-only patterns (e.g. "tests/fixtures/*.py", "*.snap", "tests/fixtures/foo.py")
// and single-level relative patterns (e.g. "fixtures/*" against "tests/fixtures")
// never prune the directory so non-ignored sibling or nested files are still visited.
func shouldPruneIgnoredDir(relDirPosix string, normIgnoreGlobs []string) bool {
	if len(normIgnoreGlobs) == 0 || relDirPosix == "" || relDirPosix == "." {
		return false
	}
	normDir := strings.Trim(strings.ReplaceAll(relDirPosix, `\`, "/"), "/")
	if normDir == "" {
		return false
	}
	for _, pattern := range normIgnoreGlobs {
		if pattern == "" || strings.HasPrefix(pattern, "/") {
			continue
		}
		trimmed := strings.TrimRight(pattern, "/")
		// Consecutive slashes in a pattern (e.g. "tests//**", "tests///**",
		// "a/**//**") split into empty segments in posixPathMatch and require
		// literal "//" in fnmatchMatch, which never match normalized relative
		// paths — never prune directories on such globs.
		if trimmed == "" || strings.Contains(trimmed, "//") {
			continue
		}
		// 1. fnmatchMatch with a trailing '*' matches normDir -> also matches
		//    normDir + "/" + anyDescendant because fnmatch '*' crosses '/'.
		if strings.HasSuffix(pattern, "*") && fnmatchMatch(normDir, pattern) {
			return true
		}
		// 2. Pattern ending in "/*" matches normDir + "/" + anyDescendant via
		//    fnmatchMatch whenever its prefix matches normDir.
		if strings.HasSuffix(pattern, "/*") {
			prefix := strings.TrimSuffix(pattern, "/*")
			if prefix != "" && fnmatchMatch(normDir, prefix) {
				return true
			}
		}
		// 3. Pattern ending in a single "/**" (no trailing slash) matches
		//    normDir + "/" + anyDescendant via fnmatchMatch whenever its prefix
		//    matches normDir.
		if strings.HasSuffix(pattern, "/**") {
			prefix := strings.TrimSuffix(pattern, "/**")
			if prefix != "" && fnmatchMatch(normDir, prefix) {
				return true
			}
		}
		// 4. PurePosixPath.match with trailing "/**" (ignoring trailing slashes,
		//    matching posixPathMatch) matches normDir + "/" + anyDescendant
		//    whenever prefix matches normDir via posixPathMatch.
		if trimmed == "**" {
			return true
		}
		if strings.HasSuffix(trimmed, "/**") {
			prefix := trimmed
			for strings.HasSuffix(prefix, "/**") {
				prefix = strings.TrimSuffix(prefix, "/**")
			}
			if strings.HasSuffix(prefix, "/") {
				continue
			}
			if prefix == "" || prefix == "**" {
				return true
			}
			if posixPathMatch(normDir, prefix) {
				return true
			}
		}
	}
	return false
}

func makeDirPruner(normIgnoreGlobs []string) func(string) bool {
	if len(normIgnoreGlobs) == 0 {
		return nil
	}
	return func(relDirPosix string) bool {
		return shouldPruneIgnoredDir(relDirPosix, normIgnoreGlobs)
	}
}

func unescapeQuoted(text string) string {
	text = strings.ReplaceAll(text, `\"`, `"`)
	text = strings.ReplaceAll(text, `\'`, `'`)
	text = strings.ReplaceAll(text, `\\`, `\`)
	return text
}

func splitLFLines(text string) []string {
	if text == "" {
		return nil
	}
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	return strings.Split(normalized, "\n")
}

// ParseTestsDocEntries parses docs/tests.md Markdown text into per-file test
// entries, resetting file context on `#` and `##` headings.
func ParseTestsDocEntries(text, sourceDoc string) []DocTestEntry {
	var entries []DocTestEntry
	currentFile := ""
	hasCurrentFile := false

	for idx, rawLine := range splitLFLines(text) {
		lineNo := idx + 1
		if h3 := h3RE.FindStringSubmatch(rawLine); h3 != nil {
			heading := strings.ReplaceAll(strings.Trim(strings.TrimSpace(h3[1]), "`"), `\`, "/")
			if heading != "" {
				currentFile = heading
				hasCurrentFile = true
				continue
			}
		}
		if h12RE.MatchString(rawLine) {
			currentFile = ""
			hasCurrentFile = false
			continue
		}
		if !hasCurrentFile {
			continue
		}

		bullet := bulletRE.FindStringSubmatch(rawLine)
		if bullet == nil {
			continue
		}
		body := strings.TrimSpace(bullet[1])

		if m := backtickQuoteRE.FindStringSubmatch(body); m != nil {
			quoted := m[1]
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          unescapeQuoted(quoted[1 : len(quoted)-1]),
				Line:          lineNo,
				IsDescriptive: false,
				SourceDoc:     sourceDoc,
			})
			continue
		}

		if m := doubleQuoteRE.FindStringSubmatch(body); m != nil {
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          unescapeQuoted(m[1]),
				Line:          lineNo,
				IsDescriptive: false,
				SourceDoc:     sourceDoc,
			})
			continue
		}

		if m := singleQuoteRE.FindStringSubmatch(body); m != nil {
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          unescapeQuoted(m[1]),
				Line:          lineNo,
				IsDescriptive: false,
				SourceDoc:     sourceDoc,
			})
			continue
		}

		if m := backtickIdentRE.FindStringSubmatch(body); m != nil {
			name := strings.ReplaceAll(strings.TrimSpace(m[1]), "::", ".")
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          name,
				Line:          lineNo,
				IsDescriptive: false,
				SourceDoc:     sourceDoc,
			})
			continue
		}

		if m := bareTestIdentRE.FindStringSubmatch(body); m != nil {
			name := strings.ReplaceAll(strings.TrimSpace(m[1]), "::", ".")
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          name,
				Line:          lineNo,
				IsDescriptive: false,
				SourceDoc:     sourceDoc,
			})
			continue
		}

		if colonIdx := strings.IndexByte(body, ':'); colonIdx >= 0 {
			label := strings.TrimSpace(body[:colonIdx])
			entries = append(entries, DocTestEntry{
				File:          currentFile,
				Name:          label,
				Line:          lineNo,
				IsDescriptive: true,
				SourceDoc:     sourceDoc,
			})
		}
	}

	return entries
}

// ParseTestsDoc reads a regular UTF-8 tests doc file and parses its entries.
func ParseTestsDoc(docPath, sourceDoc string) ([]DocTestEntry, error) {
	raw, err := fsutil.ReadRegularUTF8Bounded(docPath, testparsers.MaxParserReadBytes)
	if err != nil {
		return nil, err
	}
	return ParseTestsDocEntries(raw, sourceDoc), nil
}

type testsDocFile struct {
	rel string
	abs string
}

func collectTestsDocFilesInRoot(repoRootHandle *os.Root, repoRoot, docPath string, docIsDir bool) []testsDocFile {
	relDoc, err := relPosixPath(repoRoot, docPath)
	if err != nil {
		return nil
	}
	if !docIsDir {
		return []testsDocFile{{rel: relDoc, abs: docPath}}
	}

	var collected []testsDocFile
	walkRootPreOrder(repoRootHandle, repoRoot, relDoc, nil, func(_ *os.Root, relFile, absPath, fname string) {
		lower := strings.ToLower(fname)
		if !strings.HasSuffix(lower, ".md") || lower == "readme.md" {
			return
		}
		collected = append(collected, testsDocFile{rel: relFile, abs: absPath})
	})

	sort.Slice(collected, func(i, j int) bool {
		return collected[i].rel < collected[j].rel
	})
	return collected
}

func defaultTestRoots(roots []string) []string {
	if len(roots) == 0 {
		return []string{"tests"}
	}
	return roots
}

// FindDocReaderTests scans test files across all supported file-I/O languages
// for reads of repository Markdown docs.
func FindDocReaderTests(repoRoot string, opts FindDocReadersOptions) ([]testparsers.DocReaderFinding, []string, error) {
	expanded, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, nil, err
	}
	root, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return nil, nil, err
	}
	repoRootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer repoRootHandle.Close()

	findings := []testparsers.DocReaderFinding{}
	parseErrors := []string{}
	visited := make(map[string]bool)
	normIgnoreGlobs := normalizeIgnoreGlobs(opts.IgnoreGlobs)
	pruneDir := makeDirPruner(normIgnoreGlobs)

	for _, testRoot := range defaultTestRoots(opts.TestRoots) {
		absRoot, errMsg := resolveContainedTestRoot(root, testRoot)
		if errMsg != "" {
			if opts.CollectParseErrors {
				parseErrors = append(parseErrors, errMsg)
				continue
			}
			return nil, nil, errors.New(errMsg)
		}
		relStart, rerr := relPosixPath(root, absRoot)
		if rerr != nil {
			continue
		}
		if pruneDir != nil && pruneDir(relStart) {
			continue
		}

		walkRootPreOrder(repoRootHandle, root, relStart, pruneDir, func(dirRoot *os.Root, relFile, fpath, fname string) {
			if visited[relFile] {
				return
			}
			visited[relFile] = true
			if isIgnored(relFile, fname, normIgnoreGlobs) {
				return
			}
			adapter, source, hasSource, merr := testparsers.MatchAdapterInOpenRoot(dirRoot, fname, fpath, relFile)
			if merr != nil || adapter == nil || adapter.DocReaderMode == testparsers.DocReaderModeNonFileIODSL || adapter.CheckDocReadersSource == nil {
				return
			}
			if !hasSource {
				var readErr error
				source, readErr = testparsers.ReadTestFileInOpenRoot(dirRoot, fname)
				if readErr != nil {
					if opts.CollectParseErrors {
						parseErrors = append(parseErrors, formatParserError(relFile, adapter.Name, readErr))
					}
					return
				}
			}
			fileFindings, ferr := adapter.CheckDocReadersSource(source, relFile)
			if ferr != nil {
				if opts.CollectParseErrors {
					parseErrors = append(parseErrors, formatParserError(relFile, adapter.Name, ferr))
				}
				return
			}
			findings = append(findings, fileFindings...)
		})
	}

	return findings, parseErrors, nil
}

func formatParserError(relFile, langName string, err error) string {
	if errors.Is(err, fsutil.ErrInvalidUTF8) {
		return fmt.Sprintf("%s: unable to decode UTF-8: %v", relFile, err)
	}
	msg := err.Error()
	if msg == testparsers.DiscoveredOutputBudgetError || strings.HasPrefix(msg, langName+" syntax error:") {
		return fmt.Sprintf("%s: %s", relFile, msg)
	}
	return fmt.Sprintf("%s: unable to read file: %v", relFile, err)
}

// FindUnsupportedLanguageTestFiles returns sorted repo-relative paths of
// unsupported-language test files under testRoots.
func FindUnsupportedLanguageTestFiles(repoRoot string, testRoots, ignoreGlobs []string) ([]string, error) {
	expanded, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, err
	}
	root, err := fsutil.ResolvePathStrictCycles(expanded)
	if err != nil {
		return nil, err
	}
	repoRootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer repoRootHandle.Close()

	found := []string{}
	visited := make(map[string]bool)
	normIgnoreGlobs := normalizeIgnoreGlobs(ignoreGlobs)
	pruneDir := makeDirPruner(normIgnoreGlobs)

	for _, testRoot := range defaultTestRoots(testRoots) {
		absRoot, errMsg := resolveContainedTestRoot(root, testRoot)
		if errMsg != "" {
			continue
		}
		relStart, rerr := relPosixPath(root, absRoot)
		if rerr != nil {
			continue
		}
		if pruneDir != nil && pruneDir(relStart) {
			continue
		}

		walkRootPreOrder(repoRootHandle, root, relStart, pruneDir, func(dirRoot *os.Root, relFile, fpath, fname string) {
			if testparsers.IsPythonTestFile(fpath, "") || testparsers.IsJSTestFile(fpath, "") {
				return
			}
			if visited[relFile] {
				return
			}
			visited[relFile] = true
			if isIgnored(relFile, fname, normIgnoreGlobs) {
				return
			}
			if !testparsers.UnsupportedTestFileRe.MatchString(fname) {
				return
			}
			if adapter, _, _, merr := testparsers.MatchAdapterInOpenRoot(dirRoot, fname, fpath, relFile); merr != nil || adapter != nil {
				return
			}
			found = append(found, relFile)
		})
	}

	sort.Strings(found)
	return found, nil
}

type docEntryLoc struct {
	line      int
	sourceDoc string
}

type codeEntryKey struct {
	file string
	name string
}

type docUnmatchedEntry struct {
	file string
	name string
	line int
}

// CheckTestsParity compares statically discovered tests across all 27 supported
// languages against docs/tests.md (or a tests-doc directory).
func CheckTestsParity(repoRoot string, opts CheckOptions) (*TestParityReport, error) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, err
	}
	root, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, err
	}
	repoRootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer repoRootHandle.Close()

	docsTestsPath := opts.DocsTestsPath
	if docsTestsPath == "" {
		docsTestsPath = "docs/tests.md"
	}
	expandedDoc, err := config.ExpandUser(docsTestsPath)
	if err != nil {
		return nil, err
	}

	docCandidate := expandedDoc
	if !fsutil.IsAnchoredPath(docsTestsPath) && !fsutil.IsAnchoredPath(expandedDoc) {
		docCandidate = fsutil.JoinPreservingRaw(root, expandedDoc)
	}

	report := NewTestParityReport()

	docPath, cerr := fsutil.EnsureContained(root, docCandidate)
	docExists := false
	docIsDir := false
	if cerr != nil {
		if errors.Is(cerr, fsutil.ErrPathEscapesRoot) {
			report.ParseErrors = append(report.ParseErrors, fmt.Sprintf("path %s escapes repository root %s", docCandidate, root))
		} else {
			report.ParseErrors = append(report.ParseErrors, cerr.Error())
		}
	} else {
		info, serr := os.Lstat(docPath)
		if serr == nil && (info.Mode().IsRegular() || info.IsDir()) {
			docExists = true
			docIsDir = info.IsDir()
		} else {
			report.ParseErrors = append(report.ParseErrors, fmt.Sprintf("tests doc not found: %s", docPath))
		}
	}

	// 1. Validate test_roots and discover tests (plus doc-reader findings when
	// enabled) in a single os.Root-backed pass across all contained test_roots.
	var resolvedRoots []string
	for _, testRoot := range defaultTestRoots(opts.TestRoots) {
		absRoot, errMsg := resolveContainedTestRoot(root, testRoot)
		if errMsg != "" {
			report.ParseErrors = append(report.ParseErrors, errMsg)
			continue
		}
		resolvedRoots = append(resolvedRoots, absRoot)
	}

	codeNamedByFile := make(map[string][]string)
	dynamicCountsByFile := make(map[string]int)
	var unsupportedFiles []string
	visitedFiles := make(map[string]bool)
	normIgnoreGlobs := normalizeIgnoreGlobs(opts.IgnoreGlobs)
	pruneDir := makeDirPruner(normIgnoreGlobs)

	for _, absRoot := range resolvedRoots {
		relStart, rerr := relPosixPath(root, absRoot)
		if rerr != nil {
			continue
		}
		if pruneDir != nil && pruneDir(relStart) {
			continue
		}
		walkRootPreOrder(repoRootHandle, root, relStart, pruneDir, func(dirRoot *os.Root, relFile, fpath, fname string) {
			if visitedFiles[relFile] {
				return
			}
			visitedFiles[relFile] = true
			if isIgnored(relFile, fname, normIgnoreGlobs) {
				return
			}

			adapter, source, hasSource, merr := testparsers.MatchAdapterInOpenRoot(dirRoot, fname, fpath, relFile)
			if merr != nil {
				return
			}
			if adapter != nil {
				if !hasSource {
					var readErr error
					source, readErr = testparsers.ReadTestFileInOpenRoot(dirRoot, fname)
					if readErr != nil {
						report.ParseErrors = append(report.ParseErrors, formatParserError(relFile, adapter.Name, readErr))
						return
					}
				}

				var discovered testparsers.DiscoveredFileTests
				var docFindings []testparsers.DocReaderFinding
				if !opts.SkipDocReaders && adapter.DiscoverAndCheckDocReadersSource != nil {
					var derr error
					discovered, docFindings, derr = adapter.DiscoverAndCheckDocReadersSource(source, relFile)
					if derr != nil && discovered.ParseError == "" {
						report.ParseErrors = append(report.ParseErrors, formatParserError(relFile, adapter.Name, derr))
						return
					}
				} else {
					discovered = testparsers.DiscoverTestsSourceWithPath(adapter, source, relFile)
					if !opts.SkipDocReaders && adapter.DocReaderMode != testparsers.DocReaderModeNonFileIODSL && adapter.CheckDocReadersSource != nil {
						if found, ferr := adapter.CheckDocReadersSource(source, relFile); ferr == nil {
							docFindings = found
						}
					}
				}

				if len(docFindings) > 0 {
					report.DocReaders = append(report.DocReaders, docFindings...)
				}
				if discovered.ParseError != "" {
					report.ParseErrors = append(report.ParseErrors, fmt.Sprintf("%s: %s", relFile, discovered.ParseError))
					return
				}
				if len(discovered.LiteralTests) > 0 {
					copied := make([]string, len(discovered.LiteralTests))
					copy(copied, discovered.LiteralTests)
					codeNamedByFile[relFile] = copied
				}
				if discovered.DynamicCount > 0 {
					dynamicCountsByFile[relFile] = discovered.DynamicCount
				}
			} else if testparsers.UnsupportedTestFileRe.MatchString(fname) {
				unsupportedFiles = append(unsupportedFiles, relFile)
			}
		})
	}

	sort.Strings(unsupportedFiles)
	if len(unsupportedFiles) > 0 {
		report.UnsupportedTestFiles = unsupportedFiles
	}

	// 2. Parse docs/tests.md or all *.md files inside a docs/tests/ directory.
	var docEntries []DocTestEntry
	if docExists {
		for _, df := range collectTestsDocFilesInRoot(repoRootHandle, root, docPath, docIsDir) {
			relDoc := ""
			if docIsDir {
				relDoc = df.rel
			}
			raw, readErr := testparsers.ReadRegularUTF8InOpenRoot(repoRootHandle, df.rel, df.abs, testparsers.MaxParserReadBytes)
			if readErr != nil {
				if errors.Is(readErr, fsutil.ErrInvalidUTF8) {
					report.ParseErrors = append(report.ParseErrors, fmt.Sprintf("%s: unable to decode UTF-8: %v", df.abs, readErr))
				} else {
					report.ParseErrors = append(report.ParseErrors, fmt.Sprintf("%s: unable to read file: %v", df.abs, readErr))
				}
				continue
			}
			docEntries = append(docEntries, ParseTestsDocEntries(raw, relDoc)...)
		}
	}
	report.DocumentedCount = len(docEntries)

	docNamedByFile := make(map[string]map[string]docEntryLoc)
	docNamedOrderByFile := make(map[string][]string)
	docDescriptiveByFile := make(map[string][]DocTestEntry)

	for _, entry := range docEntries {
		if entry.IsDescriptive {
			docDescriptiveByFile[entry.File] = append(docDescriptiveByFile[entry.File], entry)
			continue
		}
		fileMap := docNamedByFile[entry.File]
		if fileMap == nil {
			fileMap = make(map[string]docEntryLoc)
			docNamedByFile[entry.File] = fileMap
		}
		if existing, dup := fileMap[entry.Name]; dup {
			if existing.sourceDoc != "" && entry.SourceDoc != "" && existing.sourceDoc != entry.SourceDoc {
				report.Duplicates = append(
					report.Duplicates,
					fmt.Sprintf("%s::%s (%s:%d and %s:%d)", entry.File, entry.Name, existing.sourceDoc, existing.line, entry.SourceDoc, entry.Line),
				)
			} else {
				report.Duplicates = append(
					report.Duplicates,
					fmt.Sprintf("%s::%s (lines %d and %d)", entry.File, entry.Name, existing.line, entry.Line),
				)
			}
		} else {
			fileMap[entry.Name] = docEntryLoc{line: entry.Line, sourceDoc: entry.SourceDoc}
			docNamedOrderByFile[entry.File] = append(docNamedOrderByFile[entry.File], entry.Name)
		}
	}

	// 3. Compare named and dynamic tests per file.
	discoveredCount := 0
	for k, v := range codeNamedByFile {
		copied := make([]string, len(v))
		copy(copied, v)
		report.DiscoveredByFile[k] = copied
		discoveredCount += len(v)
	}
	for _, n := range dynamicCountsByFile {
		discoveredCount += n
	}
	report.DiscoveredCount = discoveredCount

	allFilesSet := make(map[string]bool)
	for f := range codeNamedByFile {
		allFilesSet[f] = true
	}
	for f := range docNamedByFile {
		allFilesSet[f] = true
	}
	for f := range dynamicCountsByFile {
		allFilesSet[f] = true
	}
	for f := range docDescriptiveByFile {
		allFilesSet[f] = true
	}
	allFiles := make([]string, 0, len(allFilesSet))
	for f := range allFilesSet {
		allFiles = append(allFiles, f)
	}
	sort.Strings(allFiles)

	var unmatchedCode []codeEntryKey
	var unmatchedDoc []docUnmatchedEntry

	for _, relFile := range allFiles {
		codeNames := codeNamedByFile[relFile]
		docMap := docNamedByFile[relFile]

		codeSet := make(map[string]bool, len(codeNames))
		for _, name := range codeNames {
			codeSet[name] = true
			if _, ok := docMap[name]; !ok {
				unmatchedCode = append(unmatchedCode, codeEntryKey{file: relFile, name: name})
			}
		}
		for _, name := range docNamedOrderByFile[relFile] {
			if !codeSet[name] {
				loc := docMap[name]
				unmatchedDoc = append(unmatchedDoc, docUnmatchedEntry{file: relFile, name: name, line: loc.line})
			}
		}

		// Dynamic test registrations vs descriptive bullets
		dynCount := dynamicCountsByFile[relFile]
		descEntries := docDescriptiveByFile[relFile]
		if dynCount > len(descEntries) {
			deficit := dynCount - len(descEntries)
			for idx := 0; idx < deficit; idx++ {
				suffix := ""
				if deficit > 1 {
					suffix = fmt.Sprintf(" #%d", idx+1)
				}
				report.Missing = append(report.Missing, fmt.Sprintf("%s::<dynamic test registration%s>", relFile, suffix))
			}
		} else if len(descEntries) > dynCount {
			for _, extraEntry := range descEntries[dynCount:] {
				report.Extra = append(report.Extra, fmt.Sprintf("%s::%s (line %d)", relFile, extraEntry.Name, extraEntry.Line))
			}
		}
	}

	// 4. Pair unmatched code vs unmatched doc entries into wrong_section.
	type docFileLine struct {
		file string
		line int
	}
	unmatchedDocByName := make(map[string][]docFileLine)
	for _, d := range unmatchedDoc {
		unmatchedDocByName[d.name] = append(unmatchedDocByName[d.name], docFileLine{file: d.file, line: d.line})
	}

	matchedDocKeys := make(map[docUnmatchedEntry]bool)
	for _, c := range unmatchedCode {
		candidates := unmatchedDocByName[c.name]
		if len(candidates) > 0 {
			cand := candidates[0]
			unmatchedDocByName[c.name] = candidates[1:]
			matchedDocKeys[docUnmatchedEntry{file: cand.file, name: c.name, line: cand.line}] = true
			report.WrongSection = append(report.WrongSection, WrongSectionEntry{
				Name:           c.name,
				ActualFile:     c.file,
				DocumentedFile: cand.file,
				DocLine:        cand.line,
			})
		} else {
			report.Missing = append(report.Missing, fmt.Sprintf("%s::%s", c.file, c.name))
		}
	}

	for _, d := range unmatchedDoc {
		if !matchedDocKeys[d] {
			report.Extra = append(report.Extra, fmt.Sprintf("%s::%s (line %d)", d.file, d.name, d.line))
		}
	}

	return report, nil
}
