package sweepprep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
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
	BaseRef               *string
	MaxBytes              *int
	OutPath               *string
	SkipChecks            bool
	AllowProtected        bool
	AckNonConvergence     bool
	IncludeSkills         *bool
	RunTests              bool
	TestCmd               *string
	TestTimeout           *int
	HomeDir               string
	SkillsHome            string
	DiskUsageFn           doctor.DiskUsageFunc
	CacheDirOverride      string
	Now                   *time.Time
	Simplify              bool
	ScopePaths            []string
	ForceSecurityAudit    bool
	ForcePerformanceAudit bool
	Harnesses             []string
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
	LiveRepoContext          *skills.RepoContextPacket
	SimplifyMode             bool
	SimplifyScope            string
	SimplifyScopePaths       []string
	OwnerCheckinRequired     bool
	SimplifyReport           *simplify.SimplifyReport
	SpecialistRouting        *skills.DiffSkillRouting
}

// BaselineSweepJSONPayload is the exact snake_case JSON schema emitted by
// `stewardkit sweep-prep --baseline --json`.
type BaselineSweepJSONPayload struct {
	OK                       bool                         `json:"ok"`
	Baseline                 bool                         `json:"baseline"`
	Mode                     string                       `json:"mode"`
	OrchestrationMode        string                       `json:"orchestration_mode"`
	Repo                     string                       `json:"repo"`
	GitToplevel              string                       `json:"git_toplevel"`
	Branch                   string                       `json:"branch"`
	HeadSHA                  string                       `json:"head_sha"`
	Dirty                    bool                         `json:"dirty"`
	DirtyFiles               []string                     `json:"dirty_files"`
	Checks                   []checks.CheckResult         `json:"checks"`
	TotalTrackedFiles        int                          `json:"total_tracked_files"`
	ExcludedFilesCount       int                          `json:"excluded_files_count"`
	TotalBytes               int                          `json:"total_bytes"`
	MaxBytes                 int                          `json:"max_bytes"`
	ChunkCount               int                          `json:"chunk_count"`
	SecurityAuditEnabled     bool                         `json:"security_audit_enabled"`
	SecurityAuditRequired    bool                         `json:"security_audit_required"`
	PerformanceAuditEnabled  bool                         `json:"performance_audit_enabled"`
	PerformanceAuditRequired bool                         `json:"performance_audit_required"`
	PerformanceDomains       []string                     `json:"performance_domains"`
	Chunks                   []BaselineChunkJSON          `json:"chunks"`
	LiveRepoContext          *skills.RepoContextPacket    `json:"live_repo_context,omitempty"`
	TestRun                  *TestRunResult               `json:"test_run"`
	BundlePath               *string                      `json:"bundle_path"`
	SimplifyMode             bool                         `json:"simplify_mode,omitempty"`
	SimplifyScope            string                       `json:"simplify_scope,omitempty"`
	SimplifyScopePaths       *[]string                    `json:"simplify_scope_paths,omitempty"`
	OwnerCheckinRequired     *bool                        `json:"owner_checkin_required,omitempty"`
	SimplifyReport           *simplify.SimplifyReport     `json:"simplify_report,omitempty"`
	SpecialistRouting        *skills.DiffSkillRoutingJSON `json:"specialist_routing,omitempty"`
}

type baselineSweepJSONPayloadAlias BaselineSweepJSONPayload

func (p BaselineSweepJSONPayload) redactedCopy() BaselineSweepJSONPayload {
	chunksOut := make([]BaselineChunkJSON, len(p.Chunks))
	for i, ch := range p.Chunks {
		var chunkRoutingOut *skills.DiffSkillRoutingJSON
		if ch.SpecialistRouting != nil {
			rc := ch.SpecialistRouting.RedactedCopy()
			chunkRoutingOut = &rc
		}
		chunksOut[i] = BaselineChunkJSON{
			Index:                    ch.Index,
			Subsystem:                prescreens.RedactSecretsInText(ch.Subsystem),
			Files:                    prescreens.RedactStringSlice(ch.Files),
			TotalBytes:               ch.TotalBytes,
			Oversized:                ch.Oversized,
			SecurityAuditRequired:    ch.SecurityAuditRequired,
			SecurityTriggers:         cloneSecurityTriggers(ch.SecurityTriggers),
			PerformanceAuditRequired: ch.PerformanceAuditRequired,
			PerformanceTriggers:      clonePerformanceTriggers(ch.PerformanceTriggers),
			SpecialistRouting:        chunkRoutingOut,
		}
	}

	var liveCtxOut *skills.RepoContextPacket
	if p.LiveRepoContext != nil {
		lc := p.LiveRepoContext.RedactedCopy()
		liveCtxOut = &lc
	}
	var routingOut *skills.DiffSkillRoutingJSON
	if p.SpecialistRouting != nil {
		rc := p.SpecialistRouting.RedactedCopy()
		routingOut = &rc
	}
	var simplifyScopePathsOut *[]string
	if p.SimplifyScopePaths != nil {
		sp := prescreens.RedactStringSlice(*p.SimplifyScopePaths)
		simplifyScopePathsOut = &sp
	}
	var ownerCheckinOut *bool
	if p.OwnerCheckinRequired != nil {
		oc := *p.OwnerCheckinRequired
		ownerCheckinOut = &oc
	}
	var simplifyReportOut *simplify.SimplifyReport
	if p.SimplifyReport != nil {
		rc := p.SimplifyReport.RedactedCopy()
		simplifyReportOut = &rc
	}

	return BaselineSweepJSONPayload{
		OK:                       p.OK,
		Baseline:                 p.Baseline,
		Mode:                     prescreens.RedactSecretsInText(p.Mode),
		OrchestrationMode:        prescreens.RedactSecretsInText(p.OrchestrationMode),
		Repo:                     prescreens.RedactSecretsInText(p.Repo),
		GitToplevel:              prescreens.RedactSecretsInText(p.GitToplevel),
		Branch:                   prescreens.RedactSecretsInText(p.Branch),
		HeadSHA:                  prescreens.RedactSecretsInText(p.HeadSHA),
		Dirty:                    p.Dirty,
		DirtyFiles:               prescreens.RedactStringSlice(p.DirtyFiles),
		Checks:                   prescreens.RedactCheckResults(p.Checks),
		TotalTrackedFiles:        p.TotalTrackedFiles,
		ExcludedFilesCount:       p.ExcludedFilesCount,
		TotalBytes:               p.TotalBytes,
		MaxBytes:                 p.MaxBytes,
		ChunkCount:               p.ChunkCount,
		SecurityAuditEnabled:     p.SecurityAuditEnabled,
		SecurityAuditRequired:    p.SecurityAuditRequired,
		PerformanceAuditEnabled:  p.PerformanceAuditEnabled,
		PerformanceAuditRequired: p.PerformanceAuditRequired,
		PerformanceDomains:       prescreens.RedactStringSlice(p.PerformanceDomains),
		Chunks:                   chunksOut,
		LiveRepoContext:          liveCtxOut,
		TestRun:                  redactTestRunResult(p.TestRun),
		BundlePath:               prescreens.RedactStringPtr(p.BundlePath),
		SimplifyMode:             p.SimplifyMode,
		SimplifyScope:            prescreens.RedactSecretsInText(p.SimplifyScope),
		SimplifyScopePaths:       simplifyScopePathsOut,
		OwnerCheckinRequired:     ownerCheckinOut,
		SimplifyReport:           simplifyReportOut,
		SpecialistRouting:        routingOut,
	}
}

// MarshalJSON serializes BaselineSweepJSONPayload with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and non-mutating defense-in-depth
// secret redaction.
func (p BaselineSweepJSONPayload) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(baselineSweepJSONPayloadAlias(p.redactedCopy()))
}

// ToJSONPayload returns the exact JSON payload matching Python
// `stewardkit sweep-prep --baseline --json` with defense-in-depth secret redaction.
func (r *BaselineSweepReport) ToJSONPayload() BaselineSweepJSONPayload {
	if r == nil {
		return BaselineSweepJSONPayload{Baseline: true}.redactedCopy()
	}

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
			Files:                    ch.Files,
			TotalBytes:               ch.TotalBytes,
			Oversized:                ch.Oversized,
			SecurityAuditRequired:    ch.SecurityAuditRequired,
			SecurityTriggers:         ch.SecurityTriggers,
			PerformanceAuditRequired: ch.PerformanceAuditRequired,
			PerformanceTriggers:      ch.PerformanceTriggers,
			SpecialistRouting:        srOut,
		}
	}

	var (
		simplifyScopePathsOut *[]string
		ownerCheckinOut       *bool
		simplifyReportOut     *simplify.SimplifyReport
		simplifyRoutingOut    *skills.DiffSkillRoutingJSON
	)
	if r.SimplifyMode {
		sp := r.SimplifyScopePaths
		simplifyScopePathsOut = &sp
		oc := r.OwnerCheckinRequired
		ownerCheckinOut = &oc
		simplifyReportOut = r.SimplifyReport
		if r.SpecialistRouting != nil {
			j := r.SpecialistRouting.ToRoutingJSON()
			simplifyRoutingOut = &j
		}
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
		DirtyFiles:               r.DirtyFiles,
		Checks:                   r.Checks,
		TotalTrackedFiles:        r.TotalTrackedFiles,
		ExcludedFilesCount:       r.ExcludedFilesCount,
		TotalBytes:               r.TotalBytes,
		MaxBytes:                 r.MaxBytes,
		ChunkCount:               len(r.Chunks),
		SecurityAuditEnabled:     r.SecurityAuditEnabled,
		SecurityAuditRequired:    r.SecurityAuditRequired,
		PerformanceAuditEnabled:  r.PerformanceAuditEnabled,
		PerformanceAuditRequired: r.PerformanceAuditRequired,
		PerformanceDomains:       r.PerformanceDomains,
		Chunks:                   chunksOut,
		LiveRepoContext:          r.LiveRepoContext,
		TestRun:                  r.TestRun,
		BundlePath:               r.BundlePath,
		SimplifyMode:             r.SimplifyMode,
		SimplifyScope:            r.SimplifyScope,
		SimplifyScopePaths:       simplifyScopePathsOut,
		OwnerCheckinRequired:     ownerCheckinOut,
		SimplifyReport:           simplifyReportOut,
		SpecialistRouting:        simplifyRoutingOut,
	}.redactedCopy()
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

type baselineGitAndChecks struct {
	headSHA    string
	branch     string
	dirtyFiles []string
	dirty      bool
	checkList  []checks.CheckResult
	testRun    *TestRunResult
	ok         bool
}

type baselineFileWithSize struct {
	relPath string
	size    int
}

type baselineFileInventory struct {
	totalTrackedFiles     int
	excludedFilesCount    int
	totalBytes            int
	bySubsystem           map[string][]baselineFileWithSize
	symlinkTriggersByPath map[string][]string
}

type rawBaselineChunk struct {
	subsystem  string
	files      []string
	totalBytes int
	oversized  bool
}

type baselineEnrichedChunks struct {
	chunks                     []BaselineChunk
	securityAuditEnabled       bool
	performanceAuditEnabled    bool
	overallSecurityRequired    bool
	overallPerformanceRequired bool
	baselinePerfDomains        []string
	routingCache               *skills.RoutingCache
}

type baselineSimplifyResult struct {
	report       *simplify.SimplifyReport
	routing      *skills.DiffSkillRouting
	scope        string
	ownerCheckin bool
}

func resolveBaselineGitAndChecks(
	ctx context.Context,
	root string,
	gitToplevel string,
	scope string,
	repoSubpath string,
	caseInsensitive bool,
	cfg *config.Config,
	effectiveBase string,
	validatedBaseRef *string,
	resolvedHome string,
	opts BaselineOptions,
	testTimeout int,
) (baselineGitAndChecks, error) {
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || headSHA == "" {
		return baselineGitAndChecks{}, &SweepPrepError{Msg: "HEAD has no commits yet", Err: headErr}
	}
	if !oidHexRE.MatchString(headSHA) {
		return baselineGitAndChecks{}, &SweepPrepError{Msg: fmt.Sprintf("unexpected HEAD commit OID: %s", checkbar.PythonReprString(headSHA))}
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}

	statusOut, statusErr := gitutil.RunPorcelainStatusZ(ctx, gitToplevel, scope, "")
	if statusErr != nil {
		return baselineGitAndChecks{}, &SweepPrepError{Msg: statusErr.Error(), Err: statusErr}
	}
	dirtyFiles := gitutil.PorcelainDirtyFiles(gitutil.ParsePorcelainZ(statusOut), repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0

	var (
		checkList []checks.CheckResult
		err       error
	)
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreSweepChecks(
			ctx,
			root,
			cfg,
			branch,
			effectiveBase,
			dirty,
			dirtyFiles,
			opts.AllowProtected,
			opts.AckNonConvergence,
			resolvedHome,
			opts.DiskUsageFn,
			true,
			validatedBaseRef,
		)
		if err != nil {
			return baselineGitAndChecks{}, err
		}
	}

	var testRun *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testRun, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return baselineGitAndChecks{}, err
		}
		checkList = append(checkList, testCheck)
	}

	return baselineGitAndChecks{
		headSHA:    headSHA,
		branch:     branch,
		dirtyFiles: dirtyFiles,
		dirty:      dirty,
		checkList:  checkList,
		testRun:    testRun,
		ok:         !checks.HasFailures(checkList),
	}, nil
}

func collectBaselineTrackedFiles(
	ctx context.Context,
	root string,
	gitToplevel string,
	scope string,
	repoSubpath string,
	caseInsensitive bool,
	cfg *config.Config,
) (baselineFileInventory, error) {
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
		return baselineFileInventory{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to list tracked files: %s", prescreens.FormatGitErrDetail(lsErr, lsRes.Stderr)),
			Err: lsErr,
		}
	}

	tracked := parseLsFilesStageZ(lsRes.Stdout, repoSubpath, caseInsensitive)
	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	caseInsensitiveFnmatch := false
	compiledIgnoreGlobs := gitutil.CompileIgnoreGlobsWithOptions(cfg.Tests.IgnoreGlobs, gitutil.IgnoreGlobOptions{
		CaseInsensitiveFnmatch: &caseInsensitiveFnmatch,
	})

	inv := baselineFileInventory{
		totalTrackedFiles:     len(tracked),
		bySubsystem:           make(map[string][]baselineFileWithSize),
		symlinkTriggersByPath: make(map[string][]string),
	}

	dirCache, openErr := newVerifiedDirRootCache(root, defaultMaxBaselineDirRoots)
	if openErr != nil {
		return baselineFileInventory{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to open repository root %s: %v", root, openErr),
			Err: openErr,
		}
	}
	defer dirCache.close()

	for _, item := range tracked {
		relPath := item.relPath
		gitMode := item.gitMode
		posixName := path.Base(relPath)
		isPolicyFile := nonExemptPolicyFilenames[strings.ToLower(posixName)]
		if prescreens.IsPathExempt(relPath, exemptPatterns) || (!isPolicyFile && compiledIgnoreGlobs.Match(relPath)) {
			inv.excludedFilesCount++
			continue
		}

		if gitMode == "160000" {
			// Git submodule gitlink — skip non-regular entry safely.
			continue
		}

		var size int
		if gitMode == "120000" {
			inv.symlinkTriggersByPath[relPath] = append(inv.symlinkTriggersByPath[relPath], "tracked git symlink (mode 120000)")
			size = 0
		} else {
			fileSize, status := dirCache.inspectFile(relPath)
			switch status {
			case baselineInspectRegular:
				size = fileSize
			case baselineInspectIntermediateSymlink:
				inv.symlinkTriggersByPath[relPath] = append(inv.symlinkTriggersByPath[relPath], "working tree path traverses or is a symlink/junction")
				size = 0
			case baselineInspectLeafSymlink:
				inv.symlinkTriggersByPath[relPath] = append(inv.symlinkTriggersByPath[relPath], "working tree path is a symlink or junction")
				size = 0
			default:
				continue
			}
		}

		subsystem := baselineSubsystemKey(relPath)
		inv.bySubsystem[subsystem] = append(inv.bySubsystem[subsystem], baselineFileWithSize{relPath: relPath, size: size})
		inv.totalBytes += size
	}
	return inv, nil
}

func partitionBaselineChunks(bySubsystem map[string][]baselineFileWithSize, maxBytes int) []rawBaselineChunk {
	var rawChunks []rawBaselineChunk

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
					rawChunks = append(rawChunks, rawBaselineChunk{
						subsystem:  subsystem,
						files:      curFiles,
						totalBytes: curBytes,
						oversized:  false,
					})
					curFiles = nil
					curBytes = 0
				}
				rawChunks = append(rawChunks, rawBaselineChunk{
					subsystem:  subsystem,
					files:      []string{entry.relPath},
					totalBytes: entry.size,
					oversized:  true,
				})
				continue
			}
			if len(curFiles) > 0 && curBytes+entry.size > maxBytes {
				rawChunks = append(rawChunks, rawBaselineChunk{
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
			rawChunks = append(rawChunks, rawBaselineChunk{
				subsystem:  subsystem,
				files:      curFiles,
				totalBytes: curBytes,
				oversized:  false,
			})
		}
	}
	return rawChunks
}

func enrichBaselineChunksAndAudits(
	root string,
	cfg *config.Config,
	caseInsensitive bool,
	skillsHome string,
	filterHarnesses []string,
	rawChunks []rawBaselineChunk,
	symlinkTriggersByPath map[string][]string,
	inventory *skills.SkillsInventory,
	liveCtx *skills.RepoContextPacket,
	opts BaselineOptions,
) (baselineEnrichedChunks, error) {
	hasChunks := len(rawChunks) > 0
	securityAuditEnabled := cfg.Bar.EffectiveSecurityAuditEnabled() || (opts.ForceSecurityAudit && hasChunks)
	performanceAuditEnabled := cfg.Bar.EffectivePerformanceAuditEnabled() || (opts.ForcePerformanceAudit && hasChunks)

	chunks := make([]BaselineChunk, 0, len(rawChunks))
	routingCache := skills.NewRoutingCache()
	for idx, rc := range rawChunks {
		eval := skills.EvaluateAuditSurfaces(rc.files, "", skills.AuditSurfaceOptions{
			IncludeSecurity:       cfg.Bar.EffectiveSecurityAuditEnabled(),
			IncludePerformance:    cfg.Bar.EffectivePerformanceAuditEnabled(),
			CaseInsensitivePaths:  caseInsensitive,
			SecurityAuditMode:     cfg.Bar.EffectiveSecurityAuditMode(),
			PerformanceAuditMode:  cfg.Bar.EffectivePerformanceAuditMode(),
			SecurityAuditPaths:    cfg.Bar.SecurityAuditPaths,
			PerformanceAuditPaths: cfg.Bar.PerformanceAuditPaths,
			ForceSecurityAudit:    opts.ForceSecurityAudit,
			ForcePerformanceAudit: opts.ForcePerformanceAudit,
		})
		pathTriggers := eval.SecurityTriggers
		perfTriggers := eval.PerformanceTriggers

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
		chunkSecRequired := eval.SecurityAuditRequired || len(mergedTriggers) > 0

		if !performanceAuditEnabled {
			perfTriggers = []skills.PerformanceTrigger{}
		}
		chunkPerfRequired := eval.PerformanceAuditRequired || len(perfTriggers) > 0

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
				IncludeCoordinator:   cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
				CoordinatorSignals: skills.CoordinatorEscalationSignals{
					IsBaseline:            len(rawChunks) > 1,
					SecurityAuditRequired: chunkSecRequired,
					StrictProfile:         cfg.Profile == "strict",
				},
				Harnesses:        filterHarnesses,
				Limit:            3,
				RepoRoot:         root,
				Config:           cfg,
				ContextPacket:    liveCtx,
				CacheDirOverride: opts.CacheDirOverride,
				Now:              opts.Now,
				HomeDir:          skillsHome,
				Cache:            routingCache,
			})
			if merr != nil {
				return baselineEnrichedChunks{}, merr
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

	return baselineEnrichedChunks{
		chunks:                     chunks,
		securityAuditEnabled:       securityAuditEnabled,
		performanceAuditEnabled:    performanceAuditEnabled,
		overallSecurityRequired:    overallSecurityRequired,
		overallPerformanceRequired: overallPerformanceRequired,
		baselinePerfDomains:        baselinePerfDomains,
		routingCache:               routingCache,
	}, nil
}

func runBaselineSimplifyPhase(
	root string,
	cfg *config.Config,
	caseInsensitive bool,
	validatedBaseRef *string,
	skillsHome string,
	filterHarnesses []string,
	inventory *skills.SkillsInventory,
	liveCtx *skills.RepoContextPacket,
	routingCache *skills.RoutingCache,
	opts BaselineOptions,
	isMultiChunk bool,
	overallSecurityRequired bool,
) (baselineSimplifyResult, error) {
	if !opts.Simplify {
		return baselineSimplifyResult{}, nil
	}

	res := baselineSimplifyResult{
		scope:        simplify.ScopeBaseline,
		ownerCheckin: true,
	}
	var err error
	res.report, err = runSimplifyAnalysis(root, simplify.ScopeBaseline, nil, cfg, caseInsensitive)
	if err != nil {
		return baselineSimplifyResult{}, err
	}
	if inventory != nil {
		var baseForBrief *string
		if validatedBaseRef != nil {
			baseForBrief = skills.String(*validatedBaseRef)
		}
		res.routing, err = routeSimplifySpecialists(
			res.report.ScannedFiles,
			inventory,
			root,
			cfg,
			liveCtx,
			baseForBrief,
			skillsHome,
			opts.CacheDirOverride,
			opts.Now,
			routingCache,
			filterHarnesses,
			skills.CoordinatorEscalationSignals{
				IsBaseline:            isMultiChunk,
				SecurityAuditRequired: overallSecurityRequired,
				StrictProfile:         cfg.Profile == "strict",
			},
		)
		if err != nil {
			return baselineSimplifyResult{}, err
		}
	}
	return res, nil
}

// PrepareBaselineSweep deterministically partitions tracked non-exempt files
// into subsystem baseline sweep chunks respecting max_bytes, runs pre-sweep
// checks, audit surface detection, specialist skill routing, optional tests,
// and renders (and optionally writes) the Baseline Whole-Repo Sweep Bundle.
func PrepareBaselineSweep(ctx context.Context, repoRoot string, opts BaselineOptions) (*BaselineSweepReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.ScopePaths) > 0 {
		return nil, &SweepPrepError{Msg: "cannot combine --baseline with --scope"}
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

	resolvedHome, skillsHome, err := resolveSweepHomeDirs(opts.HomeDir, opts.SkillsHome)
	if err != nil {
		return nil, err
	}

	rootPre, err := resolveSweepRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg, err := loadSweepConfig(ctx, rootPre, resolvedHome)
	if err != nil {
		return nil, err
	}

	filterHarnesses, err := skills.ResolveHarnessFilter(opts.Harnesses, len(opts.Harnesses) > 0, nil)
	if err != nil {
		return nil, &SweepPrepError{Msg: err.Error(), Err: err}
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

	root, gitToplevel, repoSubpath, scope, caseInsensitive, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}

	gitChecks, err := resolveBaselineGitAndChecks(ctx, root, gitToplevel, scope, repoSubpath, caseInsensitive, cfg, effectiveBase, validatedBaseRef, resolvedHome, opts, testTimeout)
	if err != nil {
		return nil, err
	}

	fileInv, err := collectBaselineTrackedFiles(ctx, root, gitToplevel, scope, repoSubpath, caseInsensitive, cfg)
	if err != nil {
		return nil, err
	}

	var (
		inventory *skills.SkillsInventory
		liveCtx   *skills.RepoContextPacket
	)
	if includeSkills {
		liveCtx, err = skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
		if err != nil {
			return nil, err
		}
		inventory, err = skills.DiscoverSkills(ctx, skills.DiscoverOptions{
			RepoRoot:       root,
			Harnesses:      filterHarnesses,
			HomeDir:        skillsHome,
			IncludeManaged: false,
		})
		if err != nil {
			return nil, err
		}
	}

	rawChunks := partitionBaselineChunks(fileInv.bySubsystem, maxBytes)
	enriched, err := enrichBaselineChunksAndAudits(root, cfg, caseInsensitive, skillsHome, filterHarnesses, rawChunks, fileInv.symlinkTriggersByPath, inventory, liveCtx, opts)
	if err != nil {
		return nil, err
	}

	simp, err := runBaselineSimplifyPhase(
		root, cfg, caseInsensitive, validatedBaseRef, skillsHome, filterHarnesses,
		inventory, liveCtx, enriched.routingCache, opts,
		len(rawChunks) > 1, enriched.overallSecurityRequired,
	)
	if err != nil {
		return nil, err
	}

	bundleMarkdown := RenderBaselineBundle(BaselineRenderInput{
		Mode:                     cfg.Mode,
		Profile:                  cfg.Profile,
		Branch:                   gitChecks.branch,
		HeadSHA:                  gitChecks.headSHA,
		Dirty:                    gitChecks.dirty,
		DirtyFiles:               gitChecks.dirtyFiles,
		Checks:                   gitChecks.checkList,
		SkipChecks:               opts.SkipChecks,
		TotalTrackedFiles:        fileInv.totalTrackedFiles,
		ExcludedFilesCount:       fileInv.excludedFilesCount,
		TotalBytes:               fileInv.totalBytes,
		MaxBytes:                 maxBytes,
		Chunks:                   enriched.chunks,
		SecurityAuditRequired:    enriched.overallSecurityRequired,
		TestRun:                  gitChecks.testRun,
		SecurityAuditEnabled:     enriched.securityAuditEnabled,
		PerformanceAuditEnabled:  enriched.performanceAuditEnabled,
		PerformanceAuditRequired: enriched.overallPerformanceRequired,
		OrchestrationMode:        cfg.OrchestrationMode,
		LiveRepoContext:          liveCtx,
		SimplifyMode:             opts.Simplify,
		SimplifyScope:            simp.scope,
		OwnerCheckinRequired:     simp.ownerCheckin,
		SimplifyReport:           simp.report,
		SpecialistRouting:        simp.routing,
		ConfigWarnings:           cfg.ConfigWarnings,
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
		OK:                       gitChecks.ok,
		Mode:                     cfg.Mode,
		RepoRoot:                 root,
		GitToplevel:              gitToplevel,
		Branch:                   gitChecks.branch,
		HeadSHA:                  gitChecks.headSHA,
		Dirty:                    gitChecks.dirty,
		DirtyFiles:               gitChecks.dirtyFiles,
		Checks:                   gitChecks.checkList,
		TotalTrackedFiles:        fileInv.totalTrackedFiles,
		ExcludedFilesCount:       fileInv.excludedFilesCount,
		TotalBytes:               fileInv.totalBytes,
		MaxBytes:                 maxBytes,
		Chunks:                   enriched.chunks,
		SecurityAuditRequired:    enriched.overallSecurityRequired,
		BundleMarkdown:           bundleMarkdown,
		BundlePath:               bundlePath,
		TestRun:                  gitChecks.testRun,
		SecurityAuditEnabled:     enriched.securityAuditEnabled,
		PerformanceAuditEnabled:  enriched.performanceAuditEnabled,
		PerformanceAuditRequired: enriched.overallPerformanceRequired,
		PerformanceDomains:       enriched.baselinePerfDomains,
		OrchestrationMode:        cfg.OrchestrationMode,
		LiveRepoContext:          liveCtx,
		SimplifyMode:             opts.Simplify,
		SimplifyScope:            simp.scope,
		SimplifyScopePaths:       []string{},
		OwnerCheckinRequired:     simp.ownerCheckin,
		SimplifyReport:           simp.report,
		SpecialistRouting:        simp.routing,
	}, nil
}

const defaultMaxBaselineDirRoots = 128

type baselineInspectStatus int

const (
	baselineInspectRegular baselineInspectStatus = iota
	baselineInspectIntermediateSymlink
	baselineInspectLeafSymlink
	baselineInspectSkip
)

// verifiedDirRootCache caches verified *os.Root handles for repository
// subdirectories using segment-by-segment Lstat + OpenRoot + Stat(".") +
// os.SameFile verification, preventing in-root symlink traversal and TOCTOU
// swaps while keeping open file descriptors bounded.
type verifiedDirRootCache struct {
	root          *os.Root
	dirs          map[string]*os.Root
	ring          []string
	ringPos       int
	maxCachedDirs int
	evictions     int
}

func newVerifiedDirRootCache(rootPath string, maxCachedDirs int) (*verifiedDirRootCache, error) {
	r, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, err
	}
	if maxCachedDirs < 0 {
		maxCachedDirs = 0
	}
	return &verifiedDirRootCache{
		root:          r,
		dirs:          make(map[string]*os.Root),
		maxCachedDirs: maxCachedDirs,
	}, nil
}

func (c *verifiedDirRootCache) close() {
	if c == nil {
		return
	}
	for k, r := range c.dirs {
		if r != nil && r != c.root {
			_ = r.Close()
		}
		delete(c.dirs, k)
	}
	c.ring = nil
	c.ringPos = 0
	if c.root != nil {
		_ = c.root.Close()
		c.root = nil
	}
}

func (c *verifiedDirRootCache) put(prefix string, nextRoot *os.Root) {
	if old, exists := c.dirs[prefix]; exists {
		if old != nil && old != c.root && old != nextRoot {
			_ = old.Close()
		}
		c.dirs[prefix] = nextRoot
		return
	}
	if len(c.dirs) >= c.maxCachedDirs {
		evictKey := c.ring[c.ringPos]
		if old := c.dirs[evictKey]; old != nil && old != c.root {
			_ = old.Close()
		}
		delete(c.dirs, evictKey)
		c.evictions++
		c.ring[c.ringPos] = prefix
		c.ringPos = (c.ringPos + 1) % c.maxCachedDirs
	} else {
		c.ring = append(c.ring, prefix)
	}
	c.dirs[prefix] = nextRoot
}

func (c *verifiedDirRootCache) inspectFile(relPath string) (int, baselineInspectStatus) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.ContainsRune(relPath, '\\') || strings.ContainsRune(relPath, 0) {
		return 0, baselineInspectIntermediateSymlink
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return 0, baselineInspectIntermediateSymlink
		}
	}

	baseName := parts[len(parts)-1]
	dirParts := parts[:len(parts)-1]

	var (
		dirRoot   *os.Root
		transient []*os.Root
	)
	defer func() {
		for _, r := range transient {
			_ = r.Close()
		}
	}()

	if len(dirParts) == 0 {
		dirRoot = c.root
	} else {
		parentKey := strings.Join(dirParts, "/")
		if cached, ok := c.dirs[parentKey]; ok {
			dirRoot = cached
		} else {
			curRoot := c.root
			prefix := ""
			for _, seg := range dirParts {
				if prefix == "" {
					prefix = seg
				} else {
					prefix = prefix + "/" + seg
				}
				if cached, ok := c.dirs[prefix]; ok {
					curRoot = cached
					continue
				}

				nextRoot, oerr := fsutil.OpenVerifiedChildRoot(curRoot, seg)
				if oerr != nil {
					if !errors.Is(oerr, fsutil.ErrSymlinkOrJunction) &&
						(errors.Is(oerr, os.ErrNotExist) || errors.Is(oerr, fsutil.ErrNotDirectory) || errors.Is(oerr, os.ErrPermission)) {
						return 0, baselineInspectSkip
					}
					return 0, baselineInspectIntermediateSymlink
				}

				if c.maxCachedDirs > 0 {
					c.put(prefix, nextRoot)
				} else {
					transient = append(transient, nextRoot)
				}
				curRoot = nextRoot
			}
			dirRoot = curRoot
		}
	}

	st, lerr := dirRoot.Lstat(baseName)
	if lerr != nil {
		return 0, baselineInspectSkip
	}
	if fsutil.IsInfoSymlinkOrJunction(st) {
		return 0, baselineInspectLeafSymlink
	}
	if !st.Mode().IsRegular() {
		return 0, baselineInspectSkip
	}
	return int(st.Size()), baselineInspectRegular
}
