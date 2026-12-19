// Package detect implements purely read-only repository discovery for
// `stewardkit init --detect`, providing 1:1 behavioral and JSON parity with v0.9.0.
package detect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	// MaxDetectReadBytes caps file reads during repository discovery (1 MiB).
	MaxDetectReadBytes int64 = 1_048_576
	// MaxWalkFiles caps the number of regular files inspected in one discovery walk.
	MaxWalkFiles = 5_000
	// MaxWalkDirs caps the number of directories visited in one discovery walk.
	MaxWalkDirs = 2_000
	// MaxWalkEntries caps the total directory entries inspected in one discovery walk.
	MaxWalkEntries = 10_000
	// MaxWalkDepth caps BFS recursion depth relative to repo root.
	MaxWalkDepth = 8
	// GitDetectTimeout bounds each read-only git probe during discovery.
	GitDetectTimeout = 10 * time.Second

	gitDetectMaxOutputBytes int64 = 1 << 20 // 1 MiB
)

var (
	shlexSafeRE = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

	detectSkipDirs = map[string]bool{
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
		".tox":          true,
		".mypy_cache":   true,
		".ruff_cache":   true,
		".cache":        true,
		".hg":           true,
		".svn":          true,
		".idea":         true,
		".vscode":       true,
	}

	ruleFileCandidates = []string{
		"AGENTS.md",
		"CLAUDE.md",
		"GEMINI.md",
		".github/copilot-instructions.md",
		".github/instructions/stewardkit.instructions.md",
		".junie/guidelines.md",
	}

	codeownersCandidates = []string{
		".github/CODEOWNERS",
		"CODEOWNERS",
		"docs/CODEOWNERS",
	}

	standardTestDirNames = map[string]bool{
		"tests":       true,
		"test":        true,
		"spec":        true,
		"specs":       true,
		"__tests__":   true,
		"e2e":         true,
		"integration": true,
		"unit":        true,
	}
)

// DetectError indicates that repository onboarding discovery could not inspect the target.
type DetectError struct {
	Msg string
	Err error
}

func (e *DetectError) Error() string {
	return e.Msg
}

func (e *DetectError) Unwrap() error {
	return e.Err
}

// ExistingRuleFile captures metadata for an existing harness rule/instruction file in the repo.
type ExistingRuleFile struct {
	Path              string `json:"path"`
	Bytes             int64  `json:"bytes"`
	HasManagedMarkers bool   `json:"has_managed_markers"`
}

// MarshalJSON serializes ExistingRuleFile with SetEscapeHTML(false) and
// defense-in-depth secret redaction on Path.
func (f ExistingRuleFile) MarshalJSON() ([]byte, error) {
	type existingRuleFileAlias ExistingRuleFile
	out := existingRuleFileAlias(f)
	out.Path = prescreens.RedactSecretsInText(out.Path)
	return prescreens.MarshalJSONNoEscape(out)
}

// Report is the purely read-only discovery report returned by DetectRepoOnboarding.
type Report struct {
	RepoRoot                   string             `json:"repo"`
	IsGitRepo                  bool               `json:"is_git_repo"`
	DefaultBranch              string             `json:"default_branch"`
	CommitCount                int                `json:"commit_count"`
	AuthorCount                int                `json:"author_count"`
	HasCodeowners              bool               `json:"has_codeowners"`
	HasWorkflows               bool               `json:"has_workflows"`
	HasGitattributes           bool               `json:"has_gitattributes"`
	TeamDetected               bool               `json:"team_detected"`
	HasStewardkitConfig        bool               `json:"has_stewardkit_config"`
	HasLocalConfig             bool               `json:"has_local_config"`
	ExistingRuleFiles          []ExistingRuleFile `json:"existing_rule_files"`
	HasReadme                  bool               `json:"has_readme"`
	ExistingDocs               map[string]bool    `json:"existing_docs"`
	GitignoreHasLocalConfig    bool               `json:"gitignore_has_local_config"`
	InstalledHarnesses         []string           `json:"installed_harnesses"`
	SpecialistSkillCount       int                `json:"specialist_skill_count"`
	DetectedTestRoots          []string           `json:"detected_test_roots"`
	DetectedLanguages          []string           `json:"detected_languages"`
	DetectedCompanionFormats   []string           `json:"detected_companion_formats"`
	DetectedTestFiles          int                `json:"detected_test_files"`
	UnsupportedTestFiles       []string           `json:"unsupported_test_files"`
	ScanTruncated              bool               `json:"scan_truncated"`
	RecommendedProfile         string             `json:"recommended_profile"`
	RecommendedTeam            bool               `json:"recommended_team"`
	RecommendedAntigravityFile string             `json:"recommended_antigravity_file"`
	RecommendedDefaultBranch   string             `json:"recommended_default_branch"`
	RecommendedTestRoots       []string           `json:"recommended_test_roots"`
	RecommendedFlags           []string           `json:"recommended_flags"`
	RecommendedCommand         string             `json:"recommended_command"`
}

// JSONPayload is the exact CLI JSON envelope emitted by `stewardkit init --detect --json`.
type JSONPayload struct {
	OK     bool `json:"ok"`
	Detect bool `json:"detect"`
	Report
}

// RedactedCopy returns a deep-copied Report with guaranteed non-nil slices and
// maps (`[]` / `{}`, never `null`) and mandatory defense-in-depth secret
// redaction across every string, slice element, nested ExistingRuleFile path,
// and ExistingDocs map key without mutating the receiver.
func (r *Report) RedactedCopy() Report {
	if r == nil {
		return Report{
			ExistingRuleFiles:        []ExistingRuleFile{},
			ExistingDocs:             map[string]bool{},
			InstalledHarnesses:       []string{},
			DetectedTestRoots:        []string{},
			DetectedLanguages:        []string{},
			DetectedCompanionFormats: []string{},
			UnsupportedTestFiles:     []string{},
			RecommendedTestRoots:     []string{},
			RecommendedFlags:         []string{},
		}
	}

	ruleFiles := make([]ExistingRuleFile, len(r.ExistingRuleFiles))
	for i, rf := range r.ExistingRuleFiles {
		rf.Path = prescreens.RedactSecretsInText(rf.Path)
		ruleFiles[i] = rf
	}

	existingDocs := make(map[string]bool, len(r.ExistingDocs))
	for k, v := range r.ExistingDocs {
		rk := prescreens.RedactSecretsInText(k)
		existingDocs[rk] = existingDocs[rk] || v
	}

	return Report{
		RepoRoot:                   prescreens.RedactSecretsInText(r.RepoRoot),
		IsGitRepo:                  r.IsGitRepo,
		DefaultBranch:              prescreens.RedactSecretsInText(r.DefaultBranch),
		CommitCount:                r.CommitCount,
		AuthorCount:                r.AuthorCount,
		HasCodeowners:              r.HasCodeowners,
		HasWorkflows:               r.HasWorkflows,
		HasGitattributes:           r.HasGitattributes,
		TeamDetected:               r.TeamDetected,
		HasStewardkitConfig:        r.HasStewardkitConfig,
		HasLocalConfig:             r.HasLocalConfig,
		ExistingRuleFiles:          ruleFiles,
		HasReadme:                  r.HasReadme,
		ExistingDocs:               existingDocs,
		GitignoreHasLocalConfig:    r.GitignoreHasLocalConfig,
		InstalledHarnesses:         prescreens.RedactStringSlice(r.InstalledHarnesses),
		SpecialistSkillCount:       r.SpecialistSkillCount,
		DetectedTestRoots:          prescreens.RedactStringSlice(r.DetectedTestRoots),
		DetectedLanguages:          prescreens.RedactStringSlice(r.DetectedLanguages),
		DetectedCompanionFormats:   prescreens.RedactStringSlice(r.DetectedCompanionFormats),
		DetectedTestFiles:          r.DetectedTestFiles,
		UnsupportedTestFiles:       prescreens.RedactStringSlice(r.UnsupportedTestFiles),
		ScanTruncated:              r.ScanTruncated,
		RecommendedProfile:         prescreens.RedactSecretsInText(r.RecommendedProfile),
		RecommendedTeam:            r.RecommendedTeam,
		RecommendedAntigravityFile: prescreens.RedactSecretsInText(r.RecommendedAntigravityFile),
		RecommendedDefaultBranch:   prescreens.RedactSecretsInText(r.RecommendedDefaultBranch),
		RecommendedTestRoots:       prescreens.RedactStringSlice(r.RecommendedTestRoots),
		RecommendedFlags:           prescreens.RedactStringSlice(r.RecommendedFlags),
		RecommendedCommand:         prescreens.RedactSecretsInText(r.RecommendedCommand),
	}
}

// MarshalJSON serializes Report with SetEscapeHTML(false), guaranteed non-nil
// slices and maps (`[]` / `{}`, never `null`), and non-mutating defense-in-depth
// secret redaction.
func (r Report) MarshalJSON() ([]byte, error) {
	type reportAlias Report
	return prescreens.MarshalJSONNoEscape(reportAlias(r.RedactedCopy()))
}

// MarshalJSON serializes JSONPayload with SetEscapeHTML(false), guaranteed
// non-nil slices and maps (`[]` / `{}`, never `null`), and non-mutating
// defense-in-depth secret redaction.
func (p JSONPayload) MarshalJSON() ([]byte, error) {
	type reportAlias Report
	type payloadAlias struct {
		OK     bool `json:"ok"`
		Detect bool `json:"detect"`
		reportAlias
	}
	return prescreens.MarshalJSONNoEscape(payloadAlias{
		OK:          p.OK,
		Detect:      p.Detect,
		reportAlias: reportAlias(p.Report.RedactedCopy()),
	})
}

// ToJSONPayload converts r into the exact `stewardkit init --detect --json` payload
// with all slice/map fields guaranteed non-nil and defense-in-depth secret redaction.
func (r *Report) ToJSONPayload() JSONPayload {
	return JSONPayload{
		OK:     true,
		Detect: true,
		Report: r.RedactedCopy(),
	}
}

// WalkLimits overrides the bounded traversal limits for DiscoverTestsUniversal.
// Zero values fall back to the package defaults.
type WalkLimits struct {
	MaxFiles   int
	MaxDepth   int
	MaxDirs    int
	MaxEntries int
}

// Options configures optional environment/home isolation and discovery overrides.
type Options struct {
	HomeDir  string
	Env      map[string]string
	Platform string
	Limits   WalkLimits

	// Optional hooks for callers supplying external harness/skill detectors.
	DetectHarnesses       func(opts config.ResolveOptions) []string
	CountSpecialistSkills func(ctx context.Context, repoRoot string, opts config.ResolveOptions) int
}

// WalkResult captures the output of DiscoverTestsUniversal.
type WalkResult struct {
	DetectedTestRoots        []string
	DetectedLanguages        []string
	DetectedTestFiles        int
	UnsupportedTestFiles     []string
	ScanTruncated            bool
	DetectedCompanionFormats []string
}

func pathExistsNoFollow(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func isContainedRegularNonSymlink(root, relPath string) bool {
	contained, err := fsutil.EnsureContained(root, relPath)
	if err != nil {
		return false
	}
	isLink, err := fsutil.IsSymlinkOrJunction(contained)
	if err != nil || isLink {
		return false
	}
	info, err := os.Lstat(contained)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func isContainedDirNonSymlink(root, relPath string) bool {
	contained, err := fsutil.EnsureContained(root, relPath)
	if err != nil {
		return false
	}
	isLink, err := fsutil.IsSymlinkOrJunction(contained)
	if err != nil || isLink {
		return false
	}
	info, err := os.Lstat(contained)
	if err != nil {
		return false
	}
	return info.IsDir()
}

func hasReadme(root string) bool {
	if isContainedRegularNonSymlink(root, "README.md") {
		return true
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Name(), "readme.md") {
			if isContainedRegularNonSymlink(root, entry.Name()) {
				return true
			}
		}
	}
	return false
}

func hasGitHubWorkflows(root string) bool {
	if !isContainedDirNonSymlink(root, ".github/workflows") {
		return false
	}
	wfDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		lower := strings.ToLower(entry.Name())
		if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
			continue
		}
		entryPath := filepath.Join(wfDir, entry.Name())
		isLink, err := fsutil.IsSymlinkOrJunction(entryPath)
		if err != nil || isLink {
			continue
		}
		info, err := os.Lstat(entryPath)
		if err != nil {
			continue
		}
		if info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func inspectRuleFiles(root string) []ExistingRuleFile {
	found := []ExistingRuleFile{}
	for _, rel := range ruleFileCandidates {
		contained, err := fsutil.EnsureContained(root, rel)
		if err != nil {
			continue
		}
		isLink, err := fsutil.IsSymlinkOrJunction(contained)
		if err != nil || isLink {
			continue
		}
		info, err := os.Lstat(contained)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		hasMarkers := false
		if text, readErr := fsutil.ReadRegularUTF8InRoot(root, rel, MaxDetectReadBytes); readErr == nil {
			hasMarkers = markers.HasMarkers(text)
		}
		found = append(found, ExistingRuleFile{
			Path:              rel,
			Bytes:             info.Size(),
			HasManagedMarkers: hasMarkers,
		})
	}
	return found
}

func gitignoreHasLocalConfig(root string) bool {
	text, err := fsutil.ReadRegularUTF8InRoot(root, ".gitignore", MaxDetectReadBytes)
	if err != nil {
		return false
	}
	targets := map[string]bool{
		config.LocalConfigFilename:         true,
		"/" + config.LocalConfigFilename:   true,
		"./" + config.LocalConfigFilename:  true,
	}
	for _, rawLine := range splitLinesNoEOL(text) {
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		if targets[stripped] {
			return true
		}
	}
	return false
}

func inferTestRoot(relPosix string) string {
	parts := strings.Split(relPosix, "/")
	if len(parts) <= 1 {
		return "."
	}
	dirParts := parts[:len(parts)-1]
	for idx, seg := range dirParts {
		if standardTestDirNames[strings.ToLower(seg)] {
			return strings.Join(dirParts[:idx+1], "/")
		}
	}
	return dirParts[0]
}

// CollapseTestRoots collapses nested test roots into their minimal non-overlapping
// sorted set (or ["."] if root-level tests exist), matching Python `_collapse_test_roots`.
func CollapseTestRoots(rawRoots []string) []string {
	if len(rawRoots) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(rawRoots))
	for _, r := range rawRoots {
		if r == "." {
			return []string{"."}
		}
		seen[r] = true
	}
	kept := make([]string, 0, len(seen))
	for cand := range seen {
		covered := false
		for i := 0; i < len(cand); i++ {
			if cand[i] == '/' && seen[cand[:i]] {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, cand)
		}
	}
	sort.Strings(kept)
	return kept
}

func sanitizeCLITestRoots(roots []string) []string {
	safe := make([]string, 0, len(roots))
	for _, rootEntry := range roots {
		if strings.ContainsRune(rootEntry, ',') {
			continue
		}
		hasCtrl := false
		for _, r := range rootEntry {
			if r < 0x20 || r == 0x7F {
				hasCtrl = true
				break
			}
		}
		if hasCtrl {
			continue
		}
		if strings.HasPrefix(rootEntry, "-") {
			safe = append(safe, "./"+rootEntry)
		} else {
			safe = append(safe, rootEntry)
		}
	}
	return safe
}

func shlexQuote(s string) string {
	if s == "" {
		return "''"
	}
	if shlexSafeRE.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func readDirCapped(dirPath string, maxToRead int) ([]os.DirEntry, bool, error) {
	f, err := os.Open(dirPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	var entries []os.DirEntry
	hitCap := false
	const batchSize = 256
	for {
		remaining := maxToRead - len(entries)
		n := batchSize
		if remaining+1 < n {
			n = remaining + 1
		}
		if n <= 0 {
			hitCap = true
			break
		}
		batch, readErr := f.ReadDir(n)
		if len(batch) > 0 {
			if len(entries)+len(batch) > maxToRead {
				entries = append(entries, batch[:maxToRead-len(entries)+1]...)
				hitCap = true
				break
			}
			entries = append(entries, batch...)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return entries, hitCap, readErr
		}
	}
	return entries, hitCap, nil
}

// DiscoverTestsUniversal walks root safely (zero symlink/junction following, bounded
// depth, dirs, files, and entries) for all 27 test language adapters and all 9 companion formats.
func DiscoverTestsUniversal(root string, limits WalkLimits) WalkResult {
	maxFiles := limits.MaxFiles
	if maxFiles <= 0 {
		maxFiles = MaxWalkFiles
	}
	maxDepth := limits.MaxDepth
	if maxDepth <= 0 {
		maxDepth = MaxWalkDepth
	}
	maxDirs := limits.MaxDirs
	if maxDirs <= 0 {
		maxDirs = MaxWalkDirs
	}
	maxEntries := limits.MaxEntries
	if maxEntries <= 0 {
		maxEntries = MaxWalkEntries
	}

	detectedRootsSet := make(map[string]bool)
	detectedLangsSet := make(map[string]bool)
	detectedCompanionsSet := make(map[string]bool)
	detectedTestFiles := 0
	unsupportedFiles := []string{}
	inspectedFiles := 0
	inspectedDirs := 0
	inspectedEntries := 0
	truncated := false

	type queueItem struct {
		absDir string
		relDir string
		depth  int
	}
	queue := []queueItem{{absDir: root, relDir: "", depth: 0}}

	for len(queue) > 0 && !truncated {
		cur := queue[0]
		queue = queue[1:]

		inspectedDirs++
		if inspectedDirs > maxDirs {
			truncated = true
			break
		}

		remainingEntries := maxEntries - inspectedEntries
		rawEntries, hitEntryCap, err := readDirCapped(cur.absDir, remainingEntries)
		if err != nil {
			continue
		}
		if hitEntryCap {
			truncated = true
		}
		sort.Slice(rawEntries, func(i, j int) bool {
			return rawEntries[i].Name() < rawEntries[j].Name()
		})

		var subdirs []queueItem
		for _, entry := range rawEntries {
			inspectedEntries++
			if inspectedEntries > maxEntries {
				truncated = true
				break
			}

			name := entry.Name()
			entryPath := filepath.Join(cur.absDir, name)
			isLink, linkErr := fsutil.IsSymlinkOrJunction(entryPath)
			if linkErr != nil || isLink {
				continue
			}
			info, lstatErr := os.Lstat(entryPath)
			if lstatErr != nil {
				continue
			}

			var relPosix string
			if cur.relDir == "" {
				relPosix = name
			} else {
				relPosix = cur.relDir + "/" + name
			}

			if info.IsDir() {
				if detectSkipDirs[name] {
					continue
				}
				if cur.depth+1 <= maxDepth {
					subdirs = append(subdirs, queueItem{
						absDir: entryPath,
						relDir: relPosix,
						depth:  cur.depth + 1,
					})
				}
				continue
			}

			if !info.Mode().IsRegular() {
				continue
			}

			inspectedFiles++
			if inspectedFiles > maxFiles {
				truncated = true
				break
			}

			// Companion-format matching runs purely on relPosix BEFORE the byte-size cap
			// so oversized assets (e.g., large .ipynb notebooks) are still detected without reading.
			for _, compName := range CompanionFormatNamesForPath(relPosix) {
				detectedCompanionsSet[compName] = true
			}

			if info.Size() > MaxDetectReadBytes {
				continue
			}

			matchedLang := matchLanguageInRoot(root, relPosix, name)
			if matchedLang != "" {
				detectedTestFiles++
				detectedLangsSet[matchedLang] = true
				detectedRootsSet[inferTestRoot(relPosix)] = true
			} else if UnsupportedTestFileRE.MatchString(name) {
				unsupportedFiles = append(unsupportedFiles, relPosix)
			}
		}

		if !truncated {
			queue = append(queue, subdirs...)
		}
	}

	rawRoots := make([]string, 0, len(detectedRootsSet))
	for r := range detectedRootsSet {
		rawRoots = append(rawRoots, r)
	}
	canonicalLanguages := make([]string, 0, len(detectedLangsSet))
	for _, langName := range SupportedLanguageNames() {
		if detectedLangsSet[langName] {
			canonicalLanguages = append(canonicalLanguages, langName)
		}
	}
	canonicalCompanions := make([]string, 0, len(detectedCompanionsSet))
	for _, name := range CompanionFormatNames {
		if detectedCompanionsSet[name] {
			canonicalCompanions = append(canonicalCompanions, name)
		}
	}
	sort.Strings(unsupportedFiles)

	return WalkResult{
		DetectedTestRoots:        CollapseTestRoots(rawRoots),
		DetectedLanguages:        canonicalLanguages,
		DetectedTestFiles:        detectedTestFiles,
		UnsupportedTestFiles:     unsupportedFiles,
		ScanTruncated:            truncated,
		DetectedCompanionFormats: canonicalCompanions,
	}
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// DetectRepoOnboarding inspects repoRoot purely read-only and emits deterministic
// `stewardkit init` recommendations with 100% v0.9.0 parity.
func DetectRepoOnboarding(ctx context.Context, repoRoot string, opts Options) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, &DetectError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	root, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return nil, &DetectError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	rootInfo, statErr := os.Stat(root)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, &DetectError{
				Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot),
				Err: statErr,
			}
		}
		return nil, &DetectError{
			Msg: fmt.Sprintf("unable to inspect repository directory %s: %v", repoRoot, statErr),
			Err: statErr,
		}
	}
	if !rootInfo.IsDir() {
		return nil, &DetectError{
			Msg: fmt.Sprintf("repository path is not a directory: %s", root),
		}
	}

	resolvedHome := ""
	if opts.HomeDir != "" {
		expandedHome, hErr := config.ExpandUser(opts.HomeDir)
		if hErr != nil {
			return nil, &DetectError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, hErr),
				Err: hErr,
			}
		}
		rh, hErr := fsutil.ResolveDirStrictCycles(expandedHome)
		if hErr != nil {
			return nil, &DetectError{
				Msg: fmt.Sprintf("unable to resolve home directory %s: %v", opts.HomeDir, hErr),
				Err: hErr,
			}
		}
		resolvedHome = rh
	}

	// 1. Git context (read-only)
	gitCtx, gitCancel := context.WithTimeout(ctx, GitDetectTimeout)
	defer gitCancel()

	isGitRepo, defaultBranch := config.DetectGitContext(gitCtx, root)
	commitCount := 0
	authorCount := 0
	if isGitRepo {
		countCtx, countCancel := context.WithTimeout(ctx, GitDetectTimeout)
		countRes, countErr := gitutil.RunGitWithLimits(
			countCtx, root, gitDetectMaxOutputBytes, gitDetectMaxOutputBytes,
			"rev-list", "--count", "--max-count=100", "HEAD",
		)
		countCancel()
		if countErr == nil {
			rawCount := strings.TrimSpace(countRes.Stdout)
			if isAllASCIIDigits(rawCount) {
				if parsed, pErr := strconv.Atoi(rawCount); pErr == nil {
					commitCount = parsed
				}
			}
		}

		authorsCtx, authorsCancel := context.WithTimeout(ctx, GitDetectTimeout)
		authorsRes, authorsErr := gitutil.RunGitWithLimits(
			authorsCtx, root, gitDetectMaxOutputBytes, gitDetectMaxOutputBytes,
			"log", "-n", "100", "--format=%ae",
		)
		authorsCancel()
		if authorsErr == nil {
			emails := make(map[string]bool)
			for _, line := range splitLinesNoEOL(authorsRes.Stdout) {
				if trimmed := strings.ToLower(strings.TrimSpace(line)); trimmed != "" {
					emails[trimmed] = true
				}
			}
			authorCount = len(emails)
		}
	}

	hasCodeowners := false
	for _, cand := range codeownersCandidates {
		if isContainedRegularNonSymlink(root, cand) {
			hasCodeowners = true
			break
		}
	}
	hasWorkflows := hasGitHubWorkflows(root)
	hasGitattributes := isContainedRegularNonSymlink(root, ".gitattributes")
	teamDetected := authorCount >= 2 || hasCodeowners

	// 2. Existing config & harness rule files (read-only, no-follow)
	hasStewardkitConfig := pathExistsNoFollow(filepath.Join(root, config.ConfigFilename))
	hasLocalConfig := pathExistsNoFollow(filepath.Join(root, config.LocalConfigFilename))
	existingRuleFiles := inspectRuleFiles(root)

	// 3. Existing docs & .gitignore
	hasReadmeFile := hasReadme(root)
	existingDocs := map[string]bool{
		"intent": isContainedRegularNonSymlink(root, "docs/intent.md") ||
			isContainedDirNonSymlink(root, "docs/decisions"),
		"how_it_works": isContainedRegularNonSymlink(root, "docs/how-it-works.md") ||
			isContainedDirNonSymlink(root, "docs/architecture"),
		"tests": isContainedRegularNonSymlink(root, "docs/tests.md") ||
			isContainedDirNonSymlink(root, "docs/tests"),
		"findings": isContainedRegularNonSymlink(root, "docs/findings.md") ||
			isContainedDirNonSymlink(root, "docs/findings"),
		"nits_dir": isContainedDirNonSymlink(root, "docs/nits"),
	}
	gitignoreHasLocal := gitignoreHasLocalConfig(root)

	// 4. Installed harnesses & specialist skills
	resolveOpts := config.ResolveOptions{
		HomeDir:  resolvedHome,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	var installedHarnesses []string
	if opts.DetectHarnesses != nil {
		installedHarnesses = opts.DetectHarnesses(resolveOpts)
	} else {
		var hErr error
		installedHarnesses, hErr = harnesses.DetectGlobalHarnesses(resolveOpts)
		if hErr != nil {
			return nil, &DetectError{
				Msg: fmt.Sprintf("unable to detect installed harnesses: %v", hErr),
				Err: hErr,
			}
		}
	}
	if installedHarnesses == nil {
		installedHarnesses = []string{}
	}

	var specialistSkillCount int
	if opts.CountSpecialistSkills != nil {
		specialistSkillCount = opts.CountSpecialistSkills(ctx, root, resolveOpts)
	} else {
		var sErr error
		specialistSkillCount, sErr = defaultCountSpecialistSkills(ctx, root, resolveOpts)
		if sErr != nil {
			return nil, &DetectError{
				Msg: fmt.Sprintf("unable to count specialist skills: %v", sErr),
				Err: sErr,
			}
		}
	}

	// 5. Universal 27-language test & 9-companion-format discovery
	walk := DiscoverTestsUniversal(root, opts.Limits)

	// 6. Deterministic recommendations
	recommendedProfile := "standard"
	recommendedTeam := teamDetected
	recommendedAntigravityFile := "AGENTS.md"
	for _, rf := range existingRuleFiles {
		if rf.Path == "GEMINI.md" {
			recommendedAntigravityFile = "GEMINI.md"
			break
		}
	}
	recommendedDefaultBranch := defaultBranch
	if gitutil.ValidateGitRef(defaultBranch) != nil {
		recommendedDefaultBranch = "main"
	}

	safeCLITestRoots := sanitizeCLITestRoots(walk.DetectedTestRoots)
	var recommendedTestRoots []string
	if len(safeCLITestRoots) > 0 {
		recommendedTestRoots = make([]string, len(safeCLITestRoots))
		copy(recommendedTestRoots, safeCLITestRoots)
	} else {
		recommendedTestRoots = []string{"tests"}
	}

	recommendedFlags := []string{}
	if recommendedTeam {
		recommendedFlags = append(recommendedFlags, "--team", "--update-gitattributes")
	}
	if recommendedAntigravityFile != "AGENTS.md" {
		recommendedFlags = append(recommendedFlags, "--antigravity-file", recommendedAntigravityFile)
	}
	if recommendedDefaultBranch != "main" {
		recommendedFlags = append(recommendedFlags, "--default-branch", recommendedDefaultBranch)
	}
	if len(safeCLITestRoots) > 0 && !(len(safeCLITestRoots) == 1 && safeCLITestRoots[0] == "tests") {
		recommendedFlags = append(recommendedFlags, "--test-roots")
		recommendedFlags = append(recommendedFlags, safeCLITestRoots...)
	}
	if !gitignoreHasLocal {
		recommendedFlags = append(recommendedFlags, "--update-gitignore")
	}
	if !(existingDocs["intent"] && existingDocs["how_it_works"]) {
		recommendedFlags = append(recommendedFlags, "--scaffold-docs")
	}

	recommendedCommand := "stewardkit init"
	if len(recommendedFlags) > 0 {
		quoted := make([]string, len(recommendedFlags))
		for i, flag := range recommendedFlags {
			quoted[i] = shlexQuote(flag)
		}
		recommendedCommand = "stewardkit init " + strings.Join(quoted, " ")
	}

	return &Report{
		RepoRoot:                   root,
		IsGitRepo:                  isGitRepo,
		DefaultBranch:              defaultBranch,
		CommitCount:                commitCount,
		AuthorCount:                authorCount,
		HasCodeowners:              hasCodeowners,
		HasWorkflows:               hasWorkflows,
		HasGitattributes:           hasGitattributes,
		TeamDetected:               teamDetected,
		HasStewardkitConfig:        hasStewardkitConfig,
		HasLocalConfig:             hasLocalConfig,
		ExistingRuleFiles:          existingRuleFiles,
		HasReadme:                  hasReadmeFile,
		ExistingDocs:               existingDocs,
		GitignoreHasLocalConfig:    gitignoreHasLocal,
		InstalledHarnesses:         installedHarnesses,
		SpecialistSkillCount:       specialistSkillCount,
		DetectedTestRoots:          walk.DetectedTestRoots,
		DetectedLanguages:          walk.DetectedLanguages,
		DetectedCompanionFormats:   walk.DetectedCompanionFormats,
		DetectedTestFiles:          walk.DetectedTestFiles,
		UnsupportedTestFiles:       walk.UnsupportedTestFiles,
		ScanTruncated:              walk.ScanTruncated,
		RecommendedProfile:         recommendedProfile,
		RecommendedTeam:            recommendedTeam,
		RecommendedAntigravityFile: recommendedAntigravityFile,
		RecommendedDefaultBranch:   recommendedDefaultBranch,
		RecommendedTestRoots:       recommendedTestRoots,
		RecommendedFlags:           recommendedFlags,
		RecommendedCommand:         recommendedCommand,
	}, nil
}
