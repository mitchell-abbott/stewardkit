package sweepprep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

// BaselineChunk represents one deterministic subsystem-grouped chunk for a
// baseline whole-repo sweep.
type BaselineChunk struct {
	Index                    int
	Subsystem                string
	Files                    []string
	TotalBytes               int
	Oversized                bool
	SecurityAuditRequired    bool
	SecurityTriggers         []skills.SecurityTrigger
	SpecialistRouting        *skills.DiffSkillRouting
	PerformanceAuditRequired bool
	PerformanceTriggers      []skills.PerformanceTrigger
}

// BaselineChunkJSON is the exact snake_case JSON schema for each chunk in
// `stewardkit sweep-prep --baseline --json`.
type BaselineChunkJSON struct {
	Index                    int                          `json:"index"`
	Subsystem                string                       `json:"subsystem"`
	Files                    []string                     `json:"files"`
	TotalBytes               int                          `json:"total_bytes"`
	Oversized                bool                         `json:"oversized"`
	SecurityAuditRequired    bool                         `json:"security_audit_required"`
	SecurityTriggers         []skills.SecurityTrigger     `json:"security_triggers"`
	PerformanceAuditRequired bool                         `json:"performance_audit_required"`
	PerformanceTriggers      []skills.PerformanceTrigger  `json:"performance_triggers"`
	SpecialistRouting        *skills.DiffSkillRoutingJSON `json:"specialist_routing"`
}

// BaselineOptions configures PrepareBaselineSweep.
// Nil MaxBytes defaults to 100,000; nil IncludeSkills defaults to true;
// nil TestTimeout defaults to 300 seconds.
type BaselineOptions struct {
	BaseRef        *string
	MaxBytes       *int
	OutPath        *string
	SkipChecks     bool
	AllowProtected bool
	IncludeSkills  *bool
	RunTests       bool
	TestCmd        *string
	TestTimeout    *int
	HomeDir        string
	SkillsHome     string
	DiskUsageFn    doctor.DiskUsageFunc
}

// BaselineSweepReport is the structured result returned by PrepareBaselineSweep.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type BaselineSweepReport struct {
	OK                       bool
	Mode                     string
	RepoRoot                 string
	GitToplevel              string
	Branch                   string
	HeadSHA                  string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	TotalTrackedFiles        int
	ExcludedFilesCount       int
	TotalBytes               int
	MaxBytes                 int
	Chunks                   []BaselineChunk
	SecurityAuditRequired    bool
	BundleMarkdown           string
	BundlePath               *string
	TestRun                  *TestRunResult
	SecurityAuditEnabled     bool
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	PerformanceDomains       []string
	OrchestrationMode        string
}

// BaselineSweepJSONPayload is the exact snake_case JSON schema emitted by
// `stewardkit sweep-prep --baseline --json`.
type BaselineSweepJSONPayload struct {
	OK                       bool                 `json:"ok"`
	Baseline                 bool                 `json:"baseline"`
	Mode                     string               `json:"mode"`
	OrchestrationMode        string               `json:"orchestration_mode"`
	Repo                     string               `json:"repo"`
	GitToplevel              string               `json:"git_toplevel"`
	Branch                   string               `json:"branch"`
	HeadSHA                  string               `json:"head_sha"`
	Dirty                    bool                 `json:"dirty"`
	DirtyFiles               []string             `json:"dirty_files"`
	Checks                   []checks.CheckResult `json:"checks"`
	TotalTrackedFiles        int                  `json:"total_tracked_files"`
	ExcludedFilesCount       int                  `json:"excluded_files_count"`
	TotalBytes               int                  `json:"total_bytes"`
	MaxBytes                 int                  `json:"max_bytes"`
	ChunkCount               int                  `json:"chunk_count"`
	SecurityAuditEnabled     bool                 `json:"security_audit_enabled"`
	SecurityAuditRequired    bool                 `json:"security_audit_required"`
	PerformanceAuditEnabled  bool                 `json:"performance_audit_enabled"`
	PerformanceAuditRequired bool                 `json:"performance_audit_required"`
	PerformanceDomains       []string             `json:"performance_domains"`
	Chunks                   []BaselineChunkJSON  `json:"chunks"`
	TestRun                  *TestRunResult       `json:"test_run"`
	BundlePath               *string              `json:"bundle_path"`
}

// ToJSONPayload returns the exact JSON payload matching Python
// `stewardkit sweep-prep --baseline --json`.
func (r *BaselineSweepReport) ToJSONPayload() BaselineSweepJSONPayload {
	checksOut := make([]checks.CheckResult, len(r.Checks))
	copy(checksOut, r.Checks)

	chunksOut := make([]BaselineChunkJSON, len(r.Chunks))
	for i, ch := range r.Chunks {
		var srOut *skills.DiffSkillRoutingJSON
		if ch.SpecialistRouting != nil {
			j := ch.SpecialistRouting.ToRoutingJSON()
			srOut = &j
		}
		chunksOut[i] = BaselineChunkJSON{
			Index:                    ch.Index,
			Subsystem:                ch.Subsystem,
			Files:                    nonNilStrings(ch.Files),
			TotalBytes:               ch.TotalBytes,
			Oversized:                ch.Oversized,
			SecurityAuditRequired:    ch.SecurityAuditRequired,
			SecurityTriggers:         cloneSecurityTriggers(ch.SecurityTriggers),
			PerformanceAuditRequired: ch.PerformanceAuditRequired,
			PerformanceTriggers:      clonePerformanceTriggers(ch.PerformanceTriggers),
			SpecialistRouting:        srOut,
		}
	}

	var testRunOut *TestRunResult
	if r.TestRun != nil {
		testRunOut = redactTestRunResult(r.TestRun)
	}

	return BaselineSweepJSONPayload{
		OK:                       r.OK,
		Baseline:                 true,
		Mode:                     r.Mode,
		OrchestrationMode:        r.OrchestrationMode,
		Repo:                     r.RepoRoot,
		GitToplevel:              r.GitToplevel,
		Branch:                   r.Branch,
		HeadSHA:                  r.HeadSHA,
		Dirty:                    r.Dirty,
		DirtyFiles:               nonNilStrings(r.DirtyFiles),
		Checks:                   checksOut,
		TotalTrackedFiles:        r.TotalTrackedFiles,
		ExcludedFilesCount:       r.ExcludedFilesCount,
		TotalBytes:               r.TotalBytes,
		MaxBytes:                 r.MaxBytes,
		ChunkCount:               len(r.Chunks),
		SecurityAuditEnabled:     r.SecurityAuditEnabled,
		SecurityAuditRequired:    r.SecurityAuditRequired,
		PerformanceAuditEnabled:  r.PerformanceAuditEnabled,
		PerformanceAuditRequired: r.PerformanceAuditRequired,
		PerformanceDomains:       nonNilStrings(r.PerformanceDomains),
		Chunks:                   chunksOut,
		TestRun:                  testRunOut,
		BundlePath:               cloneStrPtr(r.BundlePath),
	}
}

func baselineSubsystemKey(relPath string) string {
	cleaned := path.Clean(relPath)
	trimmed := strings.Trim(cleaned, "/")
	if trimmed == "" || trimmed == "." {
		return "(root)"
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) <= 1 {
		return "(root)"
	}
	if (parts[0] == "src" || parts[0] == "packages" || parts[0] == "apps") && len(parts) >= 3 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

type lsFileEntry struct {
	relPath string
	gitMode string
}

func parseLsFilesStageZ(raw, repoSubpath string, caseInsensitive bool) []lsFileEntry {
	byPath := make(map[string]string)
	var order []string
	for _, entry := range strings.Split(raw, "\x00") {
		if entry == "" {
			continue
		}
		header, gitPath, ok := strings.Cut(entry, "\t")
		if !ok || gitPath == "" {
			continue
		}
		modeField, _, _ := strings.Cut(header, " ")
		mode := strings.TrimSpace(modeField)
		if mode == "" {
			continue
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || rel == "" || rel == "." {
			continue
		}
		existingMode, exists := byPath[rel]
		if !exists {
			byPath[rel] = mode
			order = append(order, rel)
		} else if mode == "120000" && existingMode != "120000" {
			// Prefer symlink mode if any unmerged stage is a symlink.
			byPath[rel] = mode
		}
	}
	out := make([]lsFileEntry, len(order))
	for i, rel := range order {
		out[i] = lsFileEntry{relPath: rel, gitMode: byPath[rel]}
	}
	return out
}

func mergeSecurityTriggers(base, extra []skills.SecurityTrigger) []skills.SecurityTrigger {
	type key struct {
		cat  string
		path string
	}
	grouped := make(map[key][]string)
	addAll := func(list []skills.SecurityTrigger) {
		for _, trig := range list {
			k := key{cat: trig.Category, path: trig.Path}
			bucket := grouped[k]
			for _, r := range trig.Reasons {
				if !containsString(bucket, r) {
					bucket = append(bucket, r)
				}
			}
			grouped[k] = bucket
		}
	}
	addAll(base)
	addAll(extra)

	keys := make([]key, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].cat != keys[j].cat {
			return keys[i].cat < keys[j].cat
		}
		return keys[i].path < keys[j].path
	})
	out := make([]skills.SecurityTrigger, len(keys))
	for i, k := range keys {
		out[i] = skills.SecurityTrigger{
			Category: k.cat,
			Path:     k.path,
			Reasons:  grouped[k],
		}
	}
	return out
}

func mergePerformanceTriggers(base, extra []skills.PerformanceTrigger) []skills.PerformanceTrigger {
	type key struct {
		cat  string
		path string
	}
	grouped := make(map[key][]string)
	addAll := func(list []skills.PerformanceTrigger) {
		for _, trig := range list {
			k := key{cat: trig.Category, path: trig.Path}
			bucket := grouped[k]
			for _, r := range trig.Reasons {
				if !containsString(bucket, r) {
					bucket = append(bucket, r)
				}
			}
			grouped[k] = bucket
		}
	}
	addAll(base)
	addAll(extra)

	keys := make([]key, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].cat != keys[j].cat {
			return keys[i].cat < keys[j].cat
		}
		return keys[i].path < keys[j].path
	})
	out := make([]skills.PerformanceTrigger, len(keys))
	for i, k := range keys {
		out[i] = skills.PerformanceTrigger{
			Category: k.cat,
			Path:     k.path,
			Reasons:  grouped[k],
		}
	}
	return out
}

// fnmatchCase matches name against a single fnmatch pattern (case-sensitive,
// supporting '*', '?', '[...]', '[!...]'). Strictly O(len(name)*len(pattern))
// with zero exponential backtracking.
func fnmatchCase(name, pat []rune) bool {
	ni, pi := 0, 0
	starIdx := -1
	matchIdx := 0
	nLen, pLen := len(name), len(pat)

	for ni < nLen {
		if pi < pLen && pat[pi] == '*' {
			starIdx = pi
			matchIdx = ni
			pi++
			continue
		}
		if pi < pLen && pat[pi] == '?' {
			ni++
			pi++
			continue
		}
		if pi < pLen && pat[pi] == '[' {
			matched, nextPi, ok := matchBracketClass(name[ni], pat, pi)
			if ok {
				if matched {
					ni++
					pi = nextPi
					continue
				}
			} else if name[ni] == '[' {
				ni++
				pi++
				continue
			}
		} else if pi < pLen && pat[pi] == name[ni] {
			ni++
			pi++
			continue
		}
		if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ni = matchIdx
			continue
		}
		return false
	}
	for pi < pLen && pat[pi] == '*' {
		pi++
	}
	return pi == pLen
}

func matchBracketClass(ch rune, pat []rune, start int) (bool, int, bool) {
	n := len(pat)
	j := start + 1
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
	for start := 0; start <= pn; start++ {
		dp := make([][]bool, pn-start+1)
		for i := range dp {
			dp[i] = make([]bool, qn+1)
		}
		dp[0][0] = true
		for j := 1; j <= qn; j++ {
			if patSegs[j-1] == "**" {
				dp[0][j] = dp[0][j-1]
			}
		}
		for i := 1; i <= pn-start; i++ {
			for j := 1; j <= qn; j++ {
				if patSegs[j-1] == "**" {
					dp[i][j] = dp[i][j-1] || dp[i-1][j]
				} else if dp[i-1][j-1] && fnmatchCase([]rune(pathSegs[start+i-1]), []rune(patSegs[j-1])) {
					dp[i][j] = true
				}
			}
		}
		if dp[pn-start][qn] {
			return true
		}
	}
	return false
}

func isIgnoredByGlobs(relFile, fname string, ignoreGlobs []string) bool {
	if len(ignoreGlobs) == 0 {
		return false
	}
	normRel := strings.ReplaceAll(relFile, `\`, "/")
	nameRunes := []rune(normRel)
	fnameRunes := []rune(fname)
	for _, rawPattern := range ignoreGlobs {
		pattern := strings.ReplaceAll(rawPattern, `\`, "/")
		patRunes := []rune(pattern)
		if fnmatchCase(nameRunes, patRunes) || fnmatchCase(fnameRunes, patRunes) {
			return true
		}
		if posixPathMatch(normRel, pattern) {
			return true
		}
	}
	return false
}

// PrepareBaselineSweep deterministically partitions tracked non-exempt files
// into subsystem baseline sweep chunks respecting max_bytes, runs pre-sweep
// checks, audit surface detection, specialist skill routing, optional tests,
// and renders (and optionally writes) the Baseline Whole-Repo Sweep Bundle.
func PrepareBaselineSweep(ctx context.Context, repoRoot string, opts BaselineOptions) (*BaselineSweepReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxBytes := defaultBaselineMaxByte
	if opts.MaxBytes != nil {
		maxBytes = *opts.MaxBytes
	}
	if maxBytes <= 0 {
		return nil, &SweepPrepError{Msg: "max_bytes must be a positive integer"}
	}
	if opts.TestCmd != nil && !opts.RunTests {
		return nil, &SweepPrepError{Msg: "--test-cmd requires --run-tests"}
	}
	testTimeout := defaultTestTimeoutSec
	if opts.TestTimeout != nil {
		testTimeout = *opts.TestTimeout
	}
	if testTimeout <= 0 {
		return nil, &SweepPrepError{Msg: "test_timeout must be a positive integer"}
	}

	includeSkills := opts.IncludeSkills == nil || *opts.IncludeSkills

	resolvedHome, err := resolveOptionalHomeDir(opts.HomeDir)
	if err != nil {
		return nil, err
	}
	skillsHome := resolvedHome
	if opts.SkillsHome != "" {
		skillsHome, err = resolveOptionalHomeDir(opts.SkillsHome)
		if err != nil {
			return nil, err
		}
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	rootPre, err := fsutil.ResolvePathStrictCycles(expandedRepo)
	if err != nil {
		return nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, err),
			Err: err,
		}
	}
	info, statErr := os.Stat(rootPre)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, &SweepPrepError{Msg: fmt.Sprintf("repository directory does not exist: %s", repoRoot), Err: statErr}
		}
		return nil, &SweepPrepError{Msg: fmt.Sprintf("unable to resolve repository directory %s: %v", repoRoot, statErr), Err: statErr}
	}
	if !info.IsDir() {
		return nil, &SweepPrepError{Msg: fmt.Sprintf("repository path is not a directory: %s", rootPre)}
	}

	resolvedCfg, err := config.ResolveWithSources(ctx, rootPre, config.LoadOptions{
		HomeDir: resolvedHome,
	})
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, &SweepPrepError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}

	var validatedBaseRef *string
	if opts.BaseRef != nil {
		vb, berr := validateBaseRef(*opts.BaseRef, "base ref")
		if berr != nil {
			return nil, berr
		}
		validatedBaseRef = &vb
	}
	effectiveBase := cfg.Git.DefaultBranch
	if validatedBaseRef != nil {
		effectiveBase = *validatedBaseRef
	}

	root, gitToplevel, repoSubpath, scope, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}
	caseInsensitive := isGitIgnorecase(ctx, gitToplevel)

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || headSHA == "" {
		return nil, &SweepPrepError{Msg: "HEAD has no commits yet", Err: headErr}
	}
	if !oidHexRE.MatchString(headSHA) {
		return nil, &SweepPrepError{Msg: fmt.Sprintf("unexpected HEAD commit OID: %s", checkbar.PythonReprString(headSHA))}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
		"--",
		scope,
	)
	if statusErr != nil {
		return nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", gitErrDetail(statusRes, statusErr)),
			Err: statusErr,
		}
	}
	dirtyFiles := parsePorcelainZ(statusRes.Stdout, repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0

	var checkList []checks.CheckResult
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreSweepChecks(
			ctx,
			root,
			cfg,
			resolvedHome,
			branch,
			effectiveBase,
			dirty,
			dirtyFiles,
			opts.AllowProtected,
			opts.DiskUsageFn,
			true,
			validatedBaseRef,
		)
		if err != nil {
			return nil, err
		}
	}

	var testRun *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testRun, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return nil, err
		}
		checkList = append(checkList, testCheck)
	}

	ok := !checks.HasFailures(checkList)

	lsRes, lsErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"ls-files",
		"--stage",
		"-z",
		"--",
		scope,
	)
	if lsErr != nil {
		return nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to list tracked files: %s", gitErrDetail(lsRes, lsErr)),
			Err: lsErr,
		}
	}

	tracked := parseLsFilesStageZ(lsRes.Stdout, repoSubpath, caseInsensitive)
	totalTrackedFiles := len(tracked)
	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)

	type fileWithSize struct {
		relPath string
		size    int
	}
	excludedFilesCount := 0
	bySubsystem := make(map[string][]fileWithSize)
	symlinkTriggersByPath := make(map[string][]string)
	totalBytes := 0

	for _, item := range tracked {
		relPath := item.relPath
		gitMode := item.gitMode
		posixName := path.Base(relPath)
		isPolicyFile := nonExemptPolicyFilenames[strings.ToLower(posixName)]
		if prescreens.IsPathExempt(relPath, exemptPatterns) || (!isPolicyFile && isIgnoredByGlobs(relPath, posixName, cfg.Tests.IgnoreGlobs)) {
			excludedFilesCount++
			continue
		}

		if gitMode == "160000" {
			// Git submodule gitlink — skip non-regular entry safely.
			continue
		}

		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		var size int
		if gitMode == "120000" {
			symlinkTriggersByPath[relPath] = append(symlinkTriggersByPath[relPath], "tracked git symlink (mode 120000)")
			size = 0
		} else {
			contained, cerr := fsutil.EnsureContained(root, fullPath)
			if cerr != nil {
				symlinkTriggersByPath[relPath] = append(symlinkTriggersByPath[relPath], "working tree path traverses or is a symlink/junction")
				size = 0
			} else {
				isLink, linkErr := fsutil.IsSymlinkOrJunction(contained)
				if linkErr != nil {
					continue
				}
				if isLink {
					symlinkTriggersByPath[relPath] = append(symlinkTriggersByPath[relPath], "working tree path is a symlink or junction")
					size = 0
				} else {
					st, lerr := os.Lstat(contained)
					if lerr != nil {
						continue
					}
					if st.Mode()&os.ModeSymlink != 0 {
						symlinkTriggersByPath[relPath] = append(symlinkTriggersByPath[relPath], "working tree path is a symlink or junction")
						size = 0
					} else if !st.Mode().IsRegular() {
						continue
					} else {
						size = int(st.Size())
					}
				}
			}
		}

		subsystem := baselineSubsystemKey(relPath)
		bySubsystem[subsystem] = append(bySubsystem[subsystem], fileWithSize{relPath: relPath, size: size})
		totalBytes += size
	}

	var inventory *skills.SkillsInventory
	if includeSkills {
		inventory, err = skills.DiscoverSkills(ctx, skills.DiscoverOptions{
			RepoRoot:       root,
			HomeDir:        skillsHome,
			IncludeManaged: false,
		})
		if err != nil {
			return nil, err
		}
	}

	type rawChunk struct {
		subsystem  string
		files      []string
		totalBytes int
		oversized  bool
	}
	var rawChunks []rawChunk

	subsystems := make([]string, 0, len(bySubsystem))
	for sub := range bySubsystem {
		subsystems = append(subsystems, sub)
	}
	sort.Strings(subsystems)

	for _, subsystem := range subsystems {
		entries := bySubsystem[subsystem]
		sort.Slice(entries, func(i, j int) bool { return entries[i].relPath < entries[j].relPath })

		var curFiles []string
		curBytes := 0
		for _, entry := range entries {
			if entry.size > maxBytes {
				if len(curFiles) > 0 {
					rawChunks = append(rawChunks, rawChunk{
						subsystem:  subsystem,
						files:      curFiles,
						totalBytes: curBytes,
						oversized:  false,
					})
					curFiles = nil
					curBytes = 0
				}
				rawChunks = append(rawChunks, rawChunk{
					subsystem:  subsystem,
					files:      []string{entry.relPath},
					totalBytes: entry.size,
					oversized:  true,
				})
				continue
			}
			if len(curFiles) > 0 && curBytes+entry.size > maxBytes {
				rawChunks = append(rawChunks, rawChunk{
					subsystem:  subsystem,
					files:      curFiles,
					totalBytes: curBytes,
					oversized:  false,
				})
				curFiles = []string{entry.relPath}
				curBytes = entry.size
			} else {
				curFiles = append(curFiles, entry.relPath)
				curBytes += entry.size
			}
		}
		if len(curFiles) > 0 {
			rawChunks = append(rawChunks, rawChunk{
				subsystem:  subsystem,
				files:      curFiles,
				totalBytes: curBytes,
				oversized:  false,
			})
		}
	}

	securityAuditEnabled := cfg.Bar.SecurityAudit
	performanceAuditEnabled := cfg.Bar.PerformanceAudit

	chunks := make([]BaselineChunk, 0, len(rawChunks))
	for idx, rc := range rawChunks {
		var pathTriggers []skills.SecurityTrigger
		var perfTriggers []skills.PerformanceTrigger
		if securityAuditEnabled || performanceAuditEnabled {
			pathTriggers, perfTriggers = skills.DetectAuditSurfaces(rc.files, "", skills.AuditSurfaceOptions{
				IncludeSecurity:    securityAuditEnabled,
				IncludePerformance: performanceAuditEnabled,
			})
		}

		mergedTriggers := []skills.SecurityTrigger{}
		if securityAuditEnabled {
			var extraSymlinkTriggers []skills.SecurityTrigger
			for _, p := range rc.files {
				if reasons, ok := symlinkTriggersByPath[p]; ok {
					extraSymlinkTriggers = append(extraSymlinkTriggers, skills.SecurityTrigger{
						Category: "filesystem_symlink",
						Path:     p,
						Reasons:  reasons,
					})
				}
			}
			mergedTriggers = mergeSecurityTriggers(pathTriggers, extraSymlinkTriggers)
		}
		chunkSecRequired := len(mergedTriggers) > 0

		if !performanceAuditEnabled {
			perfTriggers = []skills.PerformanceTrigger{}
		}
		chunkPerfRequired := len(perfTriggers) > 0

		var chunkRouting *skills.DiffSkillRouting
		if inventory != nil {
			secFiles := uniqueSecurityTriggerPaths(mergedTriggers)
			perfFiles := sortedUniquePerfTriggerPaths(perfTriggers)
			routing, merr := skills.MatchSkillsFromPaths(rc.files, inventory, skills.MatchFromPathsOptions{
				SecuritySensitive:    chunkSecRequired,
				SecurityFiles:        secFiles,
				PerformanceSensitive: chunkPerfRequired,
				PerformanceFiles:     perfFiles,
				IncludeCodeReview:    skills.Bool(true),
				IncludeGitWorkflow:   false,
				IncludeTriage:        false,
				Limit:                3,
			})
			if merr != nil {
				return nil, merr
			}
			chunkRouting = &routing
		}

		chunks = append(chunks, BaselineChunk{
			Index:                    idx + 1,
			Subsystem:                rc.subsystem,
			Files:                    rc.files,
			TotalBytes:               rc.totalBytes,
			Oversized:                rc.oversized,
			SecurityAuditRequired:    chunkSecRequired,
			SecurityTriggers:         mergedTriggers,
			SpecialistRouting:        chunkRouting,
			PerformanceAuditRequired: chunkPerfRequired,
			PerformanceTriggers:      perfTriggers,
		})
	}

	overallSecurityRequired := false
	overallPerformanceRequired := false
	var allBaselinePerfTriggers []skills.PerformanceTrigger
	for _, c := range chunks {
		if c.SecurityAuditRequired {
			overallSecurityRequired = true
		}
		if c.PerformanceAuditRequired {
			overallPerformanceRequired = true
		}
		allBaselinePerfTriggers = append(allBaselinePerfTriggers, c.PerformanceTriggers...)
	}

	baselinePerfDomains := []string{}
	if overallPerformanceRequired {
		for _, fd := range perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(allBaselinePerfTriggers)) {
			baselinePerfDomains = append(baselinePerfDomains, fd[0])
		}
	}

	bundleMarkdown := RenderBaselineBundle(BaselineRenderInput{
		Mode:                     cfg.Mode,
		Branch:                   branch,
		HeadSHA:                  headSHA,
		Dirty:                    dirty,
		DirtyFiles:               dirtyFiles,
		Checks:                   checkList,
		SkipChecks:               opts.SkipChecks,
		TotalTrackedFiles:        totalTrackedFiles,
		ExcludedFilesCount:       excludedFilesCount,
		TotalBytes:               totalBytes,
		MaxBytes:                 maxBytes,
		Chunks:                   chunks,
		SecurityAuditRequired:    overallSecurityRequired,
		TestRun:                  testRun,
		SecurityAuditEnabled:     securityAuditEnabled,
		PerformanceAuditEnabled:  performanceAuditEnabled,
		PerformanceAuditRequired: overallPerformanceRequired,
		OrchestrationMode:        cfg.OrchestrationMode,
	})

	var bundlePath *string
	if opts.OutPath != nil {
		written, werr := writeBundleSafely(*opts.OutPath, root, bundleMarkdown)
		if werr != nil {
			return nil, werr
		}
		bundlePath = &written
	}

	return &BaselineSweepReport{
		OK:                       ok,
		Mode:                     cfg.Mode,
		RepoRoot:                 root,
		GitToplevel:              gitToplevel,
		Branch:                   branch,
		HeadSHA:                  headSHA,
		Dirty:                    dirty,
		DirtyFiles:               dirtyFiles,
		Checks:                   checkList,
		TotalTrackedFiles:        totalTrackedFiles,
		ExcludedFilesCount:       excludedFilesCount,
		TotalBytes:               totalBytes,
		MaxBytes:                 maxBytes,
		Chunks:                   chunks,
		SecurityAuditRequired:    overallSecurityRequired,
		BundleMarkdown:           bundleMarkdown,
		BundlePath:               bundlePath,
		TestRun:                  testRun,
		SecurityAuditEnabled:     securityAuditEnabled,
		PerformanceAuditEnabled:  performanceAuditEnabled,
		PerformanceAuditRequired: overallPerformanceRequired,
		PerformanceDomains:       baselinePerfDomains,
		OrchestrationMode:        cfg.OrchestrationMode,
	}, nil
}
