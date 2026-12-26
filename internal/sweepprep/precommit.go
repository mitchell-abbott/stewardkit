package sweepprep

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	preCommitMaxUntrackedFiles      = 100
	preCommitMaxUntrackedFileBytes  = 256 * 1024
	preCommitMaxUntrackedTotalBytes = 1024 * 1024
	maxSiblingFilesPerDir           = 32
	maxSiblingFilesTotal            = 128
)

var binarySiblingExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".bz2": true, ".xz": true, ".7z": true,
	".wasm": true, ".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true,
	".o": true, ".a": true, ".class": true, ".jar": true, ".pyc": true, ".pyo": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".sqlite": true, ".db": true,
}

func isBinarySiblingExt(relPath string) bool {
	return binarySiblingExts[strings.ToLower(path.Ext(relPath))]
}

type specContractMatcher struct {
	caseInsensitive bool
	intentRel       string
	ruleCandidates  []string
	protectedGlobs  []string
}

func newSpecContractMatcher(cfg *config.Config, caseInsensitive bool) specContractMatcher {
	ci := caseInsensitive || runtime.GOOS == "windows"
	rawRules := harnesses.AllRepoRuleCandidates()
	rules := make([]string, 0, len(rawRules))
	for _, cand := range rawRules {
		normCand := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(cand))), "./")
		if normCand != "" && normCand != "." {
			if ci {
				normCand = strings.ToLower(normCand)
			}
			rules = append(rules, normCand)
		}
	}
	m := specContractMatcher{
		caseInsensitive: ci,
		ruleCandidates:  rules,
	}
	if cfg != nil {
		if cfg.Mode != config.ModeGlobal {
			if intent := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(cfg.Docs.Intent))), "./"); intent != "" && intent != "." {
				if ci {
					intent = strings.ToLower(intent)
				}
				m.intentRel = intent
			}
		}
		rawProt := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
		prots := make([]string, 0, len(rawProt))
		for _, prot := range rawProt {
			if ci {
				prot = strings.ToLower(prot)
			}
			prots = append(prots, prot)
		}
		m.protectedGlobs = prots
	}
	return m
}

func (m specContractMatcher) matches(relPath string) bool {
	p := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(relPath))), "./")
	if p == "" || p == "." {
		return false
	}
	if m.caseInsensitive {
		p = strings.ToLower(p)
	}
	if p == ".stewardkit.toml" {
		return true
	}
	// Any SKILL.md file (covering cfg.Specialists.RepoDir, skills/*/SKILL.md, .stewardkit/specialists/*/SKILL.md).
	if strings.EqualFold(path.Base(p), "SKILL.md") {
		return true
	}
	for _, normCand := range m.ruleCandidates {
		if p == normCand {
			return true
		}
	}
	if m.intentRel != "" && (p == m.intentRel || strings.HasPrefix(p, m.intentRel+"/")) {
		return true
	}
	for _, prot := range m.protectedGlobs {
		if p == prot || strings.HasPrefix(p, prot+"/") {
			return true
		}
	}
	return false
}

func isSpecOrSkillContractPath(relPath string, cfg *config.Config, caseInsensitive bool) bool {
	return newSpecContractMatcher(cfg, caseInsensitive).matches(relPath)
}

func collectSpecContractDriftPaths(files []ChangedFile, cfg *config.Config, caseInsensitive bool) []string {
	matcher := newSpecContractMatcher(cfg, caseInsensitive)
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, cf := range files {
		if matcher.matches(cf.Path) && !seen[cf.Path] {
			seen[cf.Path] = true
			out = append(out, cf.Path)
		}
		if cf.OldPath != nil && matcher.matches(*cf.OldPath) && !seen[*cf.OldPath] {
			seen[*cf.OldPath] = true
			out = append(out, *cf.OldPath)
		}
	}
	sort.Strings(out)
	return out
}

func collectPreCommitSiblingSurface(
	ctx context.Context,
	repoRoot, gitToplevel, scope, repoSubpath string,
	reviewableFiles []ChangedFile,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
) []SiblingSurfaceDir {
	if len(reviewableFiles) == 0 {
		return []SiblingSurfaceDir{}
	}

	touchedByDir := make(map[string][]string)
	touchedSet := make(map[string]bool, len(reviewableFiles))
	for _, cf := range reviewableFiles {
		p := strings.TrimPrefix(path.Clean(cf.Path), "./")
		if p == "" || p == "." {
			continue
		}
		dir := path.Dir(p)
		if dir == "" {
			dir = "."
		}
		if !touchedSet[p] {
			touchedSet[p] = true
			touchedByDir[dir] = append(touchedByDir[dir], p)
		}
	}
	if len(touchedByDir) == 0 {
		return []SiblingSurfaceDir{}
	}

	dirs := make([]string, 0, len(touchedByDir))
	for dir := range touchedByDir {
		sort.Strings(touchedByDir[dir])
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	siblingsByDir := make(map[string][]string, len(dirs))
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
	if lsErr == nil && lsRes.Stdout != "" {
		tracked := parseLsFilesStageZ(lsRes.Stdout, repoSubpath, caseInsensitive)
		if rootHandle, openErr := fsutil.OpenVerifiedDirRoot(repoRoot); openErr == nil {
			defer rootHandle.Close()
			for _, item := range tracked {
				if item.gitMode == "160000" || item.gitMode == "120000" {
					continue
				}
				relPath := strings.TrimPrefix(path.Clean(item.relPath), "./")
				if relPath == "" || relPath == "." || touchedSet[relPath] {
					continue
				}
				if relPath == ".git" || strings.HasPrefix(relPath, ".git/") || strings.Contains(relPath, "/.git/") {
					continue
				}
				dir := path.Dir(relPath)
				if dir == "" {
					dir = "."
				}
				if _, ok := touchedByDir[dir]; !ok {
					continue
				}
				if prescreens.IsPathExempt(relPath, exemptPatterns) {
					continue
				}
				gitPath := relPath
				if repoSubpath != "" {
					gitPath = path.Join(repoSubpath, relPath)
				}
				if isPathBlocked(relPath, gitPath, blockedMatcher) {
					continue
				}
				if isBinarySiblingExt(relPath) {
					continue
				}
				info, lerr := rootHandle.Lstat(relPath)
				if lerr != nil || fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
					continue
				}
				siblingsByDir[dir] = append(siblingsByDir[dir], relPath)
			}
		}
	}

	out := make([]SiblingSurfaceDir, 0, len(dirs))
	totalCount := 0
	for _, dir := range dirs {
		sibs := siblingsByDir[dir]
		sort.Strings(sibs)
		truncated := false
		limit := maxSiblingFilesPerDir
		if rem := maxSiblingFilesTotal - totalCount; rem < limit {
			limit = rem
		}
		if limit < 0 {
			limit = 0
		}
		if len(sibs) > limit {
			sibs = sibs[:limit]
			truncated = true
		}
		totalCount += len(sibs)
		if sibs == nil {
			sibs = []string{}
		}
		out = append(out, SiblingSurfaceDir{
			Directory:    dir,
			TouchedFiles: touchedByDir[dir],
			SiblingFiles: sibs,
			Truncated:    truncated,
		})
	}
	return out
}

func isPathBlocked(rel, gitPath string, matcher *gitutil.BlockedGlobMatcher) bool {
	if matcher == nil {
		return false
	}
	if rel != "" && matcher.Match(rel) {
		return true
	}
	return gitPath != "" && gitPath != rel && matcher.Match(gitPath)
}

func parsePreCommitTrackedNameStatusZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
) (reviewable, exempt []ChangedFile, blockedRel []string, excludedGitPaths []string, trackedReviewableGitPaths map[string]bool) {
	tokens := strings.Split(raw, "\x00")
	reviewable = make([]ChangedFile, 0)
	exempt = make([]ChangedFile, 0)
	blockedRel = make([]string, 0)
	trackedReviewableGitPaths = make(map[string]bool)
	var exemptGitCandidates []string
	var blockedGitPaths []string
	seenBlockedRel := make(map[string]bool)

	checkBlocked := func(rel string, inside bool, gitPath string) bool {
		relArg := ""
		if inside {
			relArg = rel
		}
		return isPathBlocked(relArg, gitPath, blockedMatcher)
	}

	recordBlocked := func(rel string, inside bool, gitPath string) {
		display := rel
		if !inside || display == "" {
			display = gitPath
		}
		if display != "" && !seenBlockedRel[display] {
			seenBlockedRel[display] = true
			blockedRel = append(blockedRel, display)
		}
		if gitPath != "" {
			blockedGitPaths = append(blockedGitPaths, gitPath)
		}
	}

	idx := 0
	total := len(tokens)
	for idx < total {
		status := tokens[idx]
		idx++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if idx+1 >= total {
				break
			}
			oldGit := tokens[idx]
			newGit := tokens[idx+1]
			idx += 2
			oldRel, oldInside := prescreens.ToRepoRel(oldGit, repoSubpath, caseInsensitive)
			newRel, newInside := prescreens.ToRepoRel(newGit, repoSubpath, caseInsensitive)

			oldBlocked := checkBlocked(oldRel, oldInside, oldGit)
			newBlocked := checkBlocked(newRel, newInside, newGit)
			switch {
			case oldBlocked && newBlocked:
				recordBlocked(oldRel, oldInside, oldGit)
				recordBlocked(newRel, newInside, newGit)
				continue
			case oldBlocked && !newBlocked:
				recordBlocked(oldRel, oldInside, oldGit)
				if newInside {
					if prescreens.IsPathExempt(newRel, exemptPatterns) {
						exempt = append(exempt, ChangedFile{Status: "A", Path: newRel, OldPath: nil, Exempt: true})
						exemptGitCandidates = append(exemptGitCandidates, newGit)
					} else {
						reviewable = append(reviewable, ChangedFile{Status: "A", Path: newRel, OldPath: nil, Exempt: false})
						trackedReviewableGitPaths[newGit] = true
					}
				}
				continue
			case !oldBlocked && newBlocked:
				recordBlocked(newRel, newInside, newGit)
				if status[0] == 'R' && oldInside {
					if prescreens.IsPathExempt(oldRel, exemptPatterns) {
						exempt = append(exempt, ChangedFile{Status: "D", Path: oldRel, OldPath: nil, Exempt: true})
						exemptGitCandidates = append(exemptGitCandidates, oldGit)
					} else {
						reviewable = append(reviewable, ChangedFile{Status: "D", Path: oldRel, OldPath: nil, Exempt: false})
						trackedReviewableGitPaths[oldGit] = true
					}
				}
				continue
			}

			isExempt := oldInside && newInside &&
				prescreens.IsPathExempt(oldRel, exemptPatterns) &&
				prescreens.IsPathExempt(newRel, exemptPatterns)
			oldCopy := oldRel
			cf := ChangedFile{Status: status, Path: newRel, OldPath: &oldCopy, Exempt: isExempt}
			if isExempt {
				exempt = append(exempt, cf)
				exemptGitCandidates = append(exemptGitCandidates, oldGit, newGit)
			} else {
				reviewable = append(reviewable, cf)
				trackedReviewableGitPaths[oldGit] = true
				trackedReviewableGitPaths[newGit] = true
			}
		} else {
			if idx >= total {
				break
			}
			gitPath := tokens[idx]
			idx++
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			if checkBlocked(rel, inside, gitPath) {
				recordBlocked(rel, inside, gitPath)
				continue
			}
			isExempt := inside && prescreens.IsPathExempt(rel, exemptPatterns)
			cf := ChangedFile{Status: status, Path: rel, OldPath: nil, Exempt: isExempt}
			if isExempt {
				exempt = append(exempt, cf)
				exemptGitCandidates = append(exemptGitCandidates, gitPath)
			} else {
				reviewable = append(reviewable, cf)
				trackedReviewableGitPaths[gitPath] = true
			}
		}
	}

	seenExcl := make(map[string]bool)
	for _, p := range blockedGitPaths {
		if p != "" && !seenExcl[p] {
			seenExcl[p] = true
			excludedGitPaths = append(excludedGitPaths, p)
		}
	}
	for _, p := range exemptGitCandidates {
		if p != "" && !trackedReviewableGitPaths[p] && !seenExcl[p] {
			seenExcl[p] = true
			excludedGitPaths = append(excludedGitPaths, p)
		}
	}
	return reviewable, exempt, blockedRel, excludedGitPaths, trackedReviewableGitPaths
}

// synthesizePreCommitUntrackedDiff safely reads untracked non-exempt, non-blocked
// regular text files inside a single os.Root handle (refusing symlinks, junctions,
// FIFOs, binary files containing NUL bytes, and oversized files) and emits bounded
// unified diffs and stat lines.
func synthesizePreCommitUntrackedDiff(root string, untracked []gitutil.PorcelainPath) ([]string, string) {
	if len(untracked) == 0 {
		return nil, ""
	}
	rootHandle, rootErr := os.OpenRoot(root)
	if rootErr != nil {
		return nil, ""
	}
	defer rootHandle.Close()

	relPaths := make([]string, len(untracked))
	gitPaths := make([]string, len(untracked))
	for i, item := range untracked {
		relPaths[i] = item.Rel
		gitPaths[i] = item.GitPath
	}
	res := gitutil.SynthesizeUntrackedDiff(rootHandle, relPaths, gitutil.UntrackedDiffOptions{
		MaxFiles:        preCommitMaxUntrackedFiles,
		MaxFileBytes:    preCommitMaxUntrackedFileBytes,
		MaxTotalBytes:   preCommitMaxUntrackedTotalBytes,
		GitPaths:        gitPaths,
		RequireUTF8:     false,
		EmitDiagnostics: true,
	})
	return res.StatLines, res.Diff
}

func runPreCommitChecks(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	branch string,
	effectiveBase string,
	baseResolved bool,
	dirty bool,
	dirtyFiles []string,
	allowProtected bool,
	diskUsageFn doctor.DiskUsageFunc,
) ([]checks.CheckResult, error) {
	results := make([]checks.CheckResult, 0, 12)
	results = append(results, doctor.CheckDiskSpaceWithOptions(repoRoot, cfg, nil, diskUsageFn))

	syncDocChecks, err := checkbar.RunRepoSyncAndDocChecks(ctx, repoRoot, cfg, config.LoadOptions{})
	if err != nil {
		return nil, err
	}
	results = append(results, syncDocChecks...)

	results = append(results, doctor.CheckGitHygiene(ctx, repoRoot, cfg))

	var protBaseRef *string
	if baseResolved {
		b := effectiveBase
		protBaseRef = &b
	}
	barChecks, err := runFoldedBarGateChecks(ctx, repoRoot, cfg, allowProtected, protBaseRef)
	if err != nil {
		return nil, err
	}
	results = append(results, barChecks...)

	if dirty {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("pre-commit mode: %d uncommitted file(s)", len(dirtyFiles)),
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusPass,
			Detail: "working tree is clean (no uncommitted changes)",
		})
	}

	normalizedBase, normErr := gitutil.NormalizeBaseBranchName(ctx, repoRoot, effectiveBase)
	if normErr != nil || normalizedBase == "" {
		normalizedBase = effectiveBase
	}
	if branch != "HEAD" && (branch == normalizedBase || branch == cfg.Git.DefaultBranch) {
		results = append(results, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("currently on base/default branch '%s' \u2014 work on a feature branch", branch),
		})
	} else {
		branchLabel := fmt.Sprintf("feature branch '%s'", branch)
		if branch == "HEAD" {
			branchLabel = "detached HEAD"
		}
		results = append(results, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("%s against '%s'", branchLabel, effectiveBase),
		})
	}

	return results, nil
}

func buildPreCommitNonConvergenceCheck(warnings []findings.NonConvergenceWarning, ack bool) *checks.CheckResult {
	if len(warnings) == 0 {
		return nil
	}
	parts := make([]string, 0, len(warnings))
	for _, w := range warnings {
		safeFile := prescreens.RedactSecretsInText(w.File)
		if len(w.Rounds) > 0 {
			parts = append(parts, fmt.Sprintf("%s (R%d-R%d)", safeFile, w.Rounds[0], w.Rounds[len(w.Rounds)-1]))
		} else {
			parts = append(parts, safeFile)
		}
	}
	nc := resolveSweepNonConvergenceCheck(checks.CheckResult{
		Name:   "non_convergence",
		Status: checks.StatusWarn,
		Detail: fmt.Sprintf("2+ consecutive rounds on same file: %s — pause for owner design check-in", strings.Join(parts, ", ")),
	}, ack)
	return &nc
}

func loadPriorFindingsForPreCommit(
	ctx context.Context,
	root string,
	cfg *config.Config,
	resolvedHome string,
	branch string,
	ackNonConvergence bool,
) (*PreCommitPriorFindings, string, checks.CheckResult, *checks.CheckResult) {
	listOpts := findings.ListOptions{
		StatusFilter: "all",
		HomeDir:      resolvedHome,
	}
	if branch != "" && branch != "HEAD" {
		b := branch
		listOpts.Branch = &b
	}
	listRes, err := findings.ListFindings(ctx, root, listOpts)
	if err != nil {
		safeErr := prescreens.SanitizeSubprocessErrorText(err.Error())
		prior := &PreCommitPriorFindings{
			Exists:                  false,
			StorageMode:             "error",
			FollowupCheckinRequired: false,
			MissingDropReasons:      []string{},
			Items:                   []findings.FindingItem{},
		}
		check := checks.CheckResult{
			Name:   "prior_findings",
			Status: checks.StatusFail,
			Detail: safeErr,
		}
		return prior, safeErr, check, nil
	}

	items := make([]findings.FindingItem, len(listRes.Items))
	for i, item := range listRes.Items {
		items[i] = redactFindingItem(item)
	}
	pf := &PreCommitPriorFindings{
		Exists:                  listRes.Exists,
		StorageMode:             listRes.StorageMode,
		File:                    listRes.File,
		OpenCount:               listRes.OpenCount,
		ClosedCount:             listRes.ClosedCount,
		OpenFollowupCount:       listRes.OpenFollowupCount,
		DroppedCount:            listRes.DroppedCount,
		FollowupCheckinRequired: listRes.FollowupCheckinRequired,
		MissingDropReasons:      prescreens.RedactStringSlice(listRes.MissingDropReasons),
		Items:                   items,
	}

	var nonConvCheck *checks.CheckResult
	isLight := cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Profile), "light")
	if !isLight && listRes.NonConvergenceWarning && len(listRes.NonConvergenceWarnings) > 0 {
		nonConvCheck = buildPreCommitNonConvergenceCheck(listRes.NonConvergenceWarnings, ackNonConvergence)
	}

	if pf.FollowupCheckinRequired || len(pf.MissingDropReasons) > 0 {
		var alerts []string
		if pf.FollowupCheckinRequired {
			alerts = append(alerts, fmt.Sprintf("%d open follow-up(s) exceed check-in limit", pf.OpenFollowupCount))
		}
		if len(pf.MissingDropReasons) > 0 {
			alerts = append(alerts, fmt.Sprintf("missing drop reason(s): %s", strings.Join(pf.MissingDropReasons, ", ")))
		}
		return pf, "", checks.CheckResult{
			Name:   "prior_findings",
			Status: checks.StatusWarn,
			Detail: strings.Join(alerts, "; "),
		}, nonConvCheck
	}

	if !pf.Exists {
		return pf, "", checks.CheckResult{
			Name:   "prior_findings",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("no prior findings ledger (%s)", pf.StorageMode),
		}, nonConvCheck
	}

	return pf, "", checks.CheckResult{
		Name:   "prior_findings",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf(
			"%d prior finding(s) loaded (%d open, %d follow-up, %d closed, %d dropped)",
			len(pf.Items),
			pf.OpenCount,
			pf.OpenFollowupCount,
			pf.ClosedCount,
			pf.DroppedCount,
		),
	}, nonConvCheck
}

func prioritizeTriageDomain(routing *skills.DiffSkillRouting) {
	if routing == nil || len(routing.Domains) < 2 {
		return
	}
	for i, dom := range routing.Domains {
		if dom.Domain == "triage" {
			if i > 0 {
				triageDom := routing.Domains[i]
				copy(routing.Domains[1:i+1], routing.Domains[0:i])
				routing.Domains[0] = triageDom
			}
			return
		}
	}
}

type preCommitGitState struct {
	hasHead          bool
	headSHA          string
	baseSHA          string
	branch           string
	mergeBase        *string
	porcelainEntries []gitutil.PorcelainEntry
	dirtyFiles       []string
	dirty            bool
}

type preCommitFileSet struct {
	reviewableFiles      []ChangedFile
	exemptFiles          []ChangedFile
	blockedFiles         []string
	excludedGitPaths     []string
	hasTrackedReviewable bool
	stagedDiffGitPaths   []string
	untrackedReviewable  []gitutil.PorcelainPath
}

type preCommitDiffBundle struct {
	rawDiffStat    string
	rawDiffText    string
	zeroChangeExit bool
}

type preCommitAuditResult struct {
	reviewablePaths          []string
	securityAuditEnabled     bool
	performanceAuditEnabled  bool
	securityTriggers         []skills.SecurityTrigger
	securityAuditRequired    bool
	performanceTriggers      []skills.PerformanceTrigger
	performanceAuditRequired bool
	performanceDomains       []string
	verifierAuditEnabled     bool
	verifierAuditRequired    bool
	verifierTriggers         []skills.VerifierTrigger
	releaseAuditEnabled      bool
	releaseAuditRequired     bool
	releaseTriggers          []skills.ReleaseTrigger
	prescreenFindings        []prescreens.PrescreenFinding
	checkList                []checks.CheckResult
	ok                       bool
	redactedDiffStat         string
	redactedDiffText         string
	diffBytes                int
}

func resolvePreCommitGitState(
	ctx context.Context,
	gitToplevel string,
	scope string,
	repoSubpath string,
	caseInsensitive bool,
	effectiveBase string,
	explicitBaseRef bool,
) (preCommitGitState, error) {
	hasHead := false
	headSHA := ""
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if headErr == nil {
		candidate := strings.TrimSpace(headRes.Stdout)
		if oidHexRE.MatchString(candidate) {
			hasHead = true
			headSHA = candidate
		}
	}

	baseSHA := ""
	baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
	if baseErr == nil {
		candidate := strings.TrimSpace(baseRes.Stdout)
		if oidHexRE.MatchString(candidate) {
			baseSHA = candidate
		}
	}
	if baseSHA == "" && explicitBaseRef {
		return preCommitGitState{}, &SweepPrepError{
			Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", checkbar.PythonReprString(effectiveBase)),
			Err: baseErr,
		}
	}

	branch := "HEAD"
	if branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD"); branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	} else if symRes, symErr := gitutil.RunGit(ctx, gitToplevel, "symbolic-ref", "--short", "HEAD"); symErr == nil {
		if b := strings.TrimSpace(symRes.Stdout); b != "" {
			branch = b
		}
	}

	var mergeBase *string
	if baseSHA != "" && headSHA != "" {
		if mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA); mbErr == nil {
			mbText := strings.TrimSpace(mbRes.Stdout)
			if oidHexRE.MatchString(mbText) {
				mergeBase = &mbText
			}
		}
	}

	statusOut, statusErr := gitutil.RunPorcelainStatusZ(ctx, gitToplevel, scope, "all")
	if statusErr != nil {
		return preCommitGitState{}, &SweepPrepError{Msg: statusErr.Error(), Err: statusErr}
	}
	porcelainEntries := gitutil.ParsePorcelainZ(statusOut)
	dirtyFiles := gitutil.PorcelainDirtyFiles(porcelainEntries, repoSubpath, caseInsensitive)

	return preCommitGitState{
		hasHead:          hasHead,
		headSHA:          headSHA,
		baseSHA:          baseSHA,
		branch:           branch,
		mergeBase:        mergeBase,
		porcelainEntries: porcelainEntries,
		dirtyFiles:       dirtyFiles,
		dirty:            len(dirtyFiles) > 0,
	}, nil
}

func runPreCommitChecksPhase(
	ctx context.Context,
	root string,
	cfg *config.Config,
	resolvedHome string,
	gitState preCommitGitState,
	effectiveBase string,
	opts SweepOptions,
	testTimeout int,
) ([]checks.CheckResult, *PreCommitPriorFindings, string, *TestRunResult, error) {
	var (
		checkList []checks.CheckResult
		err       error
	)
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreCommitChecks(
			ctx,
			root,
			cfg,
			gitState.branch,
			effectiveBase,
			gitState.baseSHA != "",
			gitState.dirty,
			gitState.dirtyFiles,
			opts.AllowProtected,
			opts.DiskUsageFn,
		)
		if err != nil {
			return nil, nil, "", nil, err
		}
	}

	priorFindings, priorFindingsErrNote, priorCheck, nonConvCheck := loadPriorFindingsForPreCommit(
		ctx, root, cfg, resolvedHome, gitState.branch, opts.AckNonConvergence,
	)
	if !opts.SkipChecks || priorCheck.Status == checks.StatusFail {
		checkList = append(checkList, priorCheck)
	}
	if !opts.SkipChecks && nonConvCheck != nil {
		checkList = append(checkList, *nonConvCheck)
	}

	var testResult *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testResult, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return nil, nil, "", nil, err
		}
		checkList = append(checkList, testCheck)
	}

	return checkList, priorFindings, priorFindingsErrNote, testResult, nil
}

func collectPreCommitChangedFiles(
	ctx context.Context,
	gitToplevel string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
	gitState preCommitGitState,
) (preCommitFileSet, error) {
	// 1. Collect tracked uncommitted changes (HEAD -> working tree, or --cached on unborn HEAD).
	trackedNSArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
	}
	if gitState.hasHead {
		trackedNSArgs = append(trackedNSArgs, "HEAD")
	} else {
		trackedNSArgs = append(trackedNSArgs, "--cached")
	}
	trackedNSArgs = append(trackedNSArgs, "--", scope)
	nsRes, nsErr := gitutil.RunGit(ctx, gitToplevel, trackedNSArgs...)
	if nsErr != nil {
		return preCommitFileSet{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to list uncommitted changed files: %s", prescreens.FormatGitErrDetail(nsErr, nsRes.Stderr)),
			Err: nsErr,
		}
	}

	reviewableFiles, exemptFiles, blockedFiles, excludedGitPaths, trackedReviewableGitPaths := parsePreCommitTrackedNameStatusZ(
		nsRes.Stdout,
		repoSubpath,
		exemptPatterns,
		blockedMatcher,
		caseInsensitive,
	)
	seenBlocked := make(map[string]bool, len(blockedFiles))
	for _, bp := range blockedFiles {
		seenBlocked[bp] = true
	}
	hasTrackedReviewable := len(reviewableFiles) > 0

	// Check for staged-only changes reverted in working tree (index != HEAD, worktree == HEAD)
	// and partially staged divergent entries (MM/AM/RM/CM/MD where index != worktree).
	var stagedDiffGitPaths []string
	if gitState.hasHead {
		cachedNSRes, cachedNSErr := gitutil.RunGit(
			ctx,
			gitToplevel,
			"-c", "core.quotepath=false",
			"diff",
			"--cached",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--name-status",
			"-z",
			"HEAD",
			"--",
			scope,
		)
		if cachedNSErr != nil {
			return preCommitFileSet{}, &SweepPrepError{
				Msg: fmt.Sprintf("unable to list staged uncommitted changed files: %s", prescreens.FormatGitErrDetail(cachedNSErr, cachedNSRes.Stderr)),
				Err: cachedNSErr,
			}
		}
		if cachedNSRes.Stdout != "" {
			cRev, cEx, cBlocked, _, cRevGit := parsePreCommitTrackedNameStatusZ(
				cachedNSRes.Stdout,
				repoSubpath,
				exemptPatterns,
				blockedMatcher,
				caseInsensitive,
			)
			divergentEntries := gitutil.PorcelainDivergentPaths(
				gitState.porcelainEntries,
				repoSubpath,
				caseInsensitive,
				gitutil.PorcelainDivergentStagedAndWorktree,
				func(rel, gitPath string, inside bool) bool {
					relArg := ""
					if inside {
						relArg = rel
					}
					return !isPathBlocked(relArg, gitPath, blockedMatcher)
				},
			)
			divergentGit := make(map[string]bool, len(divergentEntries))
			for _, d := range divergentEntries {
				divergentGit[d.GitPath] = true
			}
			seenRevPath := make(map[string]bool, len(reviewableFiles))
			for _, cf := range reviewableFiles {
				seenRevPath[cf.Path] = true
			}
			for _, cf := range cRev {
				if !seenRevPath[cf.Path] {
					seenRevPath[cf.Path] = true
					reviewableFiles = append(reviewableFiles, cf)
				}
			}
			for gp := range cRevGit {
				if !trackedReviewableGitPaths[gp] || divergentGit[gp] {
					stagedDiffGitPaths = append(stagedDiffGitPaths, gp)
				}
			}
			sort.Strings(stagedDiffGitPaths)

			seenExPath := make(map[string]bool, len(exemptFiles))
			for _, cf := range exemptFiles {
				seenExPath[cf.Path] = true
			}
			for _, cf := range cEx {
				if !seenExPath[cf.Path] {
					seenExPath[cf.Path] = true
					exemptFiles = append(exemptFiles, cf)
				}
			}
			for _, bp := range cBlocked {
				if !seenBlocked[bp] {
					seenBlocked[bp] = true
					blockedFiles = append(blockedFiles, bp)
				}
			}
		}
	}

	// 2. Collect untracked files and classify into blocked / exempt / reviewable.
	untrackedAll := gitutil.PorcelainUntrackedPaths(gitState.porcelainEntries, repoSubpath, caseInsensitive)
	untrackedReviewable := make([]gitutil.PorcelainPath, 0, len(untrackedAll))
	for _, item := range untrackedAll {
		if isPathBlocked(item.Rel, item.GitPath, blockedMatcher) {
			if !seenBlocked[item.Rel] {
				seenBlocked[item.Rel] = true
				blockedFiles = append(blockedFiles, item.Rel)
			}
			continue
		}
		if prescreens.IsPathExempt(item.Rel, exemptPatterns) {
			exemptFiles = append(exemptFiles, ChangedFile{
				Status:  "??",
				Path:    item.Rel,
				OldPath: nil,
				Exempt:  true,
			})
			continue
		}
		reviewableFiles = append(reviewableFiles, ChangedFile{
			Status:  "??",
			Path:    item.Rel,
			OldPath: nil,
			Exempt:  false,
		})
		untrackedReviewable = append(untrackedReviewable, item)
	}
	sort.Strings(blockedFiles)

	return preCommitFileSet{
		reviewableFiles:      reviewableFiles,
		exemptFiles:          exemptFiles,
		blockedFiles:         blockedFiles,
		excludedGitPaths:     excludedGitPaths,
		hasTrackedReviewable: hasTrackedReviewable,
		stagedDiffGitPaths:   stagedDiffGitPaths,
		untrackedReviewable:  untrackedReviewable,
	}, nil
}

func appendPreCommitDiffText(diffBuilder *strings.Builder, header, body string) {
	if body == "" {
		return
	}
	if diffBuilder.Len() > 0 && !strings.HasSuffix(diffBuilder.String(), "\n") {
		diffBuilder.WriteByte('\n')
	}
	if header != "" {
		diffBuilder.WriteString(header)
	}
	diffBuilder.WriteString(body)
}

func assemblePreCommitDiff(
	ctx context.Context,
	root string,
	gitToplevel string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
	gitState preCommitGitState,
	files preCommitFileSet,
) (preCommitDiffBundle, error) {
	if len(files.reviewableFiles) == 0 {
		return preCommitDiffBundle{zeroChangeExit: true}, nil
	}

	var statParts []string
	var diffBuilder strings.Builder

	if files.hasTrackedReviewable {
		pathspecs := make([]string, 0, 2+len(files.excludedGitPaths))
		pathspecs = append(pathspecs, "--", scope)
		for _, p := range files.excludedGitPaths {
			pathspecs = append(pathspecs, ":(exclude,literal)"+p)
		}

		statArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--stat",
		}
		diffArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
		}
		if gitState.hasHead {
			statArgs = append(statArgs, "HEAD")
			diffArgs = append(diffArgs, "HEAD")
		} else {
			statArgs = append(statArgs, "--cached")
			diffArgs = append(diffArgs, "--cached")
		}
		statArgs = append(statArgs, pathspecs...)
		diffArgs = append(diffArgs, pathspecs...)

		statRes, statErr := gitutil.RunGit(ctx, gitToplevel, statArgs...)
		if statErr != nil {
			return preCommitDiffBundle{}, &SweepPrepError{
				Msg: fmt.Sprintf("unable to generate pre-commit diff stat: %s", prescreens.FormatGitErrDetail(statErr, statRes.Stderr)),
				Err: statErr,
			}
		}
		if trimmed := strings.TrimRight(statRes.Stdout, "\r\n"); trimmed != "" {
			statParts = append(statParts, trimmed)
		}

		diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
		if diffErr != nil {
			return preCommitDiffBundle{}, &SweepPrepError{
				Msg: fmt.Sprintf("unable to generate pre-commit diff: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
				Err: diffErr,
			}
		}
		if diffRes.Stdout != "" {
			diffBuilder.WriteString(diffRes.Stdout)
		}

		// On unborn HEAD, also include unstaged edits on top of staged files.
		if !gitState.hasHead {
			divergent := gitutil.PorcelainDivergentPaths(
				gitState.porcelainEntries,
				repoSubpath,
				caseInsensitive,
				gitutil.PorcelainDivergentStagedAndWorktree,
				func(rel, gitPath string, inside bool) bool {
					if !inside || rel == "" || rel == "." {
						return false
					}
					if isPathBlocked(rel, gitPath, blockedMatcher) {
						return false
					}
					return !prescreens.IsPathExempt(rel, exemptPatterns)
				},
			)
			if len(divergent) > 0 {
				divStatArgs := []string{
					"-c", "core.quotepath=false",
					"diff",
					"--no-ext-diff",
					"--no-textconv",
					"--no-color",
					"--stat",
					"--",
				}
				divArgs := []string{
					"-c", "core.quotepath=false",
					"diff",
					"--no-ext-diff",
					"--no-textconv",
					"--no-color",
					"--src-prefix=a/",
					"--dst-prefix=b/",
					"--",
				}
				for _, d := range divergent {
					divStatArgs = append(divStatArgs, ":(literal)"+d.GitPath)
					divArgs = append(divArgs, ":(literal)"+d.GitPath)
				}
				divStatRes, divStatErr := gitutil.RunGit(ctx, gitToplevel, divStatArgs...)
				if divStatErr != nil {
					return preCommitDiffBundle{}, &SweepPrepError{
						Msg: fmt.Sprintf("unable to generate pre-commit unstaged diff stat on unborn HEAD: %s", prescreens.FormatGitErrDetail(divStatErr, divStatRes.Stderr)),
						Err: divStatErr,
					}
				}
				if trimmed := strings.TrimRight(divStatRes.Stdout, "\r\n"); trimmed != "" {
					statParts = append(statParts, "# Unstaged Working-Tree Diff (index -> worktree)\n"+trimmed)
				}
				divRes, divErr := gitutil.RunGit(ctx, gitToplevel, divArgs...)
				if divErr != nil {
					return preCommitDiffBundle{}, &SweepPrepError{
						Msg: fmt.Sprintf("unable to generate pre-commit unstaged diff on unborn HEAD: %s", prescreens.FormatGitErrDetail(divErr, divRes.Stderr)),
						Err: divErr,
					}
				}
				appendPreCommitDiffText(&diffBuilder, "", divRes.Stdout)
			}
		}
	}

	if len(files.stagedDiffGitPaths) > 0 {
		stStatArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--cached",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--stat",
			"HEAD",
			"--",
		}
		stDiffArgs := []string{
			"-c", "core.quotepath=false",
			"diff",
			"--cached",
			"--no-ext-diff",
			"--no-textconv",
			"--no-color",
			"--src-prefix=a/",
			"--dst-prefix=b/",
			"HEAD",
			"--",
		}
		for _, gp := range files.stagedDiffGitPaths {
			stStatArgs = append(stStatArgs, ":(literal)"+gp)
			stDiffArgs = append(stDiffArgs, ":(literal)"+gp)
		}
		stStatRes, stStatErr := gitutil.RunGit(ctx, gitToplevel, stStatArgs...)
		if stStatErr != nil {
			return preCommitDiffBundle{}, &SweepPrepError{
				Msg: fmt.Sprintf("unable to generate staged pre-commit diff stat: %s", prescreens.FormatGitErrDetail(stStatErr, stStatRes.Stderr)),
				Err: stStatErr,
			}
		}
		if trimmed := strings.TrimRight(stStatRes.Stdout, "\r\n"); trimmed != "" {
			statParts = append(statParts, "# Staged Index Diff (HEAD -> index)\n"+trimmed)
		}
		stDiffRes, stDiffErr := gitutil.RunGit(ctx, gitToplevel, stDiffArgs...)
		if stDiffErr != nil {
			return preCommitDiffBundle{}, &SweepPrepError{
				Msg: fmt.Sprintf("unable to generate staged pre-commit diff: %s", prescreens.FormatGitErrDetail(stDiffErr, stDiffRes.Stderr)),
				Err: stDiffErr,
			}
		}
		appendPreCommitDiffText(&diffBuilder, "# Staged Index Diff (HEAD -> index)\n", stDiffRes.Stdout)
	}

	if len(files.untrackedReviewable) > 0 {
		untrackedStatLines, untrackedDiff := synthesizePreCommitUntrackedDiff(root, files.untrackedReviewable)
		if len(untrackedStatLines) > 0 {
			statParts = append(statParts, strings.Join(untrackedStatLines, "\n"))
		}
		appendPreCommitDiffText(&diffBuilder, "", untrackedDiff)
	}

	return preCommitDiffBundle{
		rawDiffStat: strings.Join(statParts, "\n"),
		rawDiffText: diffBuilder.String(),
	}, nil
}

func runPreCommitPrescreensAndRedaction(
	root string,
	cfg *config.Config,
	repoSubpath string,
	caseInsensitive bool,
	exemptPatterns []string,
	files preCommitFileSet,
	diffBundle preCommitDiffBundle,
	checkList []checks.CheckResult,
	opts SweepOptions,
	includePrescreens bool,
) preCommitAuditResult {
	reviewablePaths := collectReviewablePaths(files.reviewableFiles, exemptPatterns)

	hasReviewable := len(files.reviewableFiles) > 0 && !diffBundle.zeroChangeExit
	auditPaths := reviewablePaths
	auditDiff := diffBundle.rawDiffText
	if !hasReviewable {
		auditPaths = nil
		auditDiff = ""
	}
	auditEval := skills.EvaluateAuditSurfaces(
		auditPaths,
		auditDiff,
		skills.AuditSurfaceOptions{
			RepoSubpath:           repoSubpath,
			IncludeSecurity:       cfg.Bar.EffectiveSecurityAuditEnabled(),
			IncludePerformance:    cfg.Bar.EffectivePerformanceAuditEnabled(),
			IncludeVerifier:       cfg.Bar.EffectiveVerifierAuditEnabled(),
			IncludeRelease:        cfg.Bar.EffectiveReleaseAuditEnabled(),
			CaseInsensitivePaths:  caseInsensitive,
			SecurityAuditMode:     cfg.Bar.EffectiveSecurityAuditMode(),
			PerformanceAuditMode:  cfg.Bar.EffectivePerformanceAuditMode(),
			VerifierAuditMode:     cfg.Bar.EffectiveVerifierAuditMode(),
			ReleaseAuditMode:      cfg.Bar.EffectiveReleaseAuditMode(),
			SecurityAuditPaths:    cfg.Bar.SecurityAuditPaths,
			PerformanceAuditPaths: cfg.Bar.PerformanceAuditPaths,
			VerifierAuditPaths:    cfg.Bar.VerifierAuditPaths,
			ReleaseAuditPaths:     cfg.Bar.ReleaseAuditPaths,
			ForceSecurityAudit:    opts.ForceSecurityAudit && hasReviewable,
			ForcePerformanceAudit: opts.ForcePerformanceAudit && hasReviewable,
			ForceVerifierAudit:    opts.ForceVerifierAudit && hasReviewable,
			ForceReleaseAudit:     opts.ForceReleaseAudit && hasReviewable,
		},
	)
	securityAuditEnabled := auditEval.SecurityAuditEnabled
	performanceAuditEnabled := auditEval.PerformanceAuditEnabled
	securityTriggers := auditEval.SecurityTriggers
	surfacePerfTriggers := auditEval.PerformanceTriggers
	securityAuditRequired := auditEval.SecurityAuditRequired
	verifierAuditEnabled := auditEval.VerifierAuditEnabled
	verifierAuditRequired := auditEval.VerifierAuditRequired
	verifierTriggers := auditEval.VerifierTriggers
	releaseAuditEnabled := auditEval.ReleaseAuditEnabled
	releaseAuditRequired := auditEval.ReleaseAuditRequired
	releaseTriggers := auditEval.ReleaseTriggers

	// Run static pre-screens on the unredacted diff so secret_scan catches secrets.
	prescreenFindings := []prescreens.PrescreenFinding{}
	perfPrescreenFindings := []prescreens.PrescreenFinding{}
	if !opts.SkipChecks && includePrescreens && !diffBundle.zeroChangeExit {
		psReport := runSweepPrescreens(root, diffBundle.rawDiffText, files.reviewableFiles, repoSubpath, caseInsensitive, exemptPatterns, cfg, performanceAuditEnabled)
		prescreenFindings = psReport.Findings
		perfPrescreenFindings = psReport.PerfFindings
		checkList = append(checkList, psReport.Checks...)
	}

	ok := !checks.HasFailures(checkList)
	performanceTriggers, performanceAuditRequired, performanceDomains := resolvePerformanceTriggersAndDomains(
		performanceAuditEnabled,
		len(files.reviewableFiles) > 0,
		surfacePerfTriggers,
		perfPrescreenFindings,
	)

	// Unconditionally redact matched secrets across stat and diff before symbol extraction & rendering.
	redactedDiffStat := prescreens.RedactSecretsInText(diffBundle.rawDiffStat)
	redactedDiffText := prescreens.RedactSecretsInText(diffBundle.rawDiffText)

	return preCommitAuditResult{
		reviewablePaths:          reviewablePaths,
		securityAuditEnabled:     securityAuditEnabled,
		performanceAuditEnabled:  performanceAuditEnabled,
		securityTriggers:         securityTriggers,
		securityAuditRequired:    securityAuditRequired,
		performanceTriggers:      performanceTriggers,
		performanceAuditRequired: performanceAuditRequired,
		performanceDomains:       performanceDomains,
		verifierAuditEnabled:     verifierAuditEnabled,
		verifierAuditRequired:    verifierAuditRequired,
		verifierTriggers:         verifierTriggers,
		releaseAuditEnabled:      releaseAuditEnabled,
		releaseAuditRequired:     releaseAuditRequired,
		releaseTriggers:          releaseTriggers,
		prescreenFindings:        prescreenFindings,
		checkList:                checkList,
		ok:                       ok,
		redactedDiffStat:         redactedDiffStat,
		redactedDiffText:         redactedDiffText,
		diffBytes:                len(redactedDiffText),
	}
}

func routePreCommitSpecialists(
	ctx context.Context,
	root string,
	cfg *config.Config,
	skillsHome string,
	effectiveBase string,
	filterHarnesses []string,
	priorFindings *PreCommitPriorFindings,
	audit preCommitAuditResult,
	opts SweepOptions,
) (*skills.DiffSkillRouting, *skills.RepoContextPacket, error) {
	liveCtx, ctxErr := skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
	if ctxErr != nil {
		return nil, nil, ctxErr
	}
	inventory, serr := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
		RepoRoot:       root,
		Harnesses:      filterHarnesses,
		HomeDir:        skillsHome,
		IncludeManaged: false,
	})
	if serr != nil {
		return nil, nil, serr
	}
	secFiles := uniqueSecurityTriggerPaths(audit.securityTriggers)
	perfFiles := sortedUniquePerfTriggerPaths(audit.performanceTriggers)
	verFiles := uniqueVerifierTriggerPaths(audit.verifierTriggers)
	relFiles := uniqueReleaseTriggerPaths(audit.releaseTriggers)
	openFindings := 0
	keptSecurityFindings := false
	round := 0
	if priorFindings != nil {
		openFindings = priorFindings.OpenCount
		keptSecurityFindings = findings.HasOpenSecurityFinding(priorFindings.Items)
		if openFindings > 0 {
			round = 2
		}
	}
	routing, merr := skills.MatchSkillsFromPaths(audit.reviewablePaths, inventory, skills.MatchFromPathsOptions{
		SecuritySensitive:    audit.securityAuditRequired,
		SecurityFiles:        secFiles,
		PerformanceSensitive: audit.performanceAuditRequired,
		PerformanceFiles:     perfFiles,
		VerifierSensitive:    audit.verifierAuditRequired,
		VerifierFiles:        verFiles,
		ReleaseSensitive:     audit.releaseAuditRequired,
		ReleaseFiles:         relFiles,
		IncludeCodeReview:    skills.Bool(true),
		IncludeGitWorkflow:   cfg.OrchestrationMode != "single-agent",
		IncludeTriage:        cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		IncludeCoordinator:   cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		IncludeDebugger:      openFindings > 0 || !findings.HasActiveLedger(cfg),
		AutoDetectSupporting: true,
		CoordinatorSignals: skills.CoordinatorEscalationSignals{
			SameSpotConflict:      opts.SameSpotConflict,
			Round:                 round,
			OpenFindings:          openFindings,
			SecurityAuditRequired: audit.securityAuditRequired,
			StrictProfile:         cfg.Profile == "strict",
			KeptSecurityFindings:  keptSecurityFindings,
		},
		Harnesses:        filterHarnesses,
		Limit:            3,
		BaseRef:          skills.String(effectiveBase),
		RepoRoot:         root,
		Config:           cfg,
		ContextPacket:    liveCtx,
		CacheDirOverride: opts.CacheDirOverride,
		Now:              opts.Now,
		HomeDir:          skillsHome,
	})
	if merr != nil {
		return nil, nil, merr
	}
	prioritizeTriageDomain(&routing)
	return &routing, liveCtx, nil
}

func preparePreCommitSweep(ctx context.Context, repoRoot string, opts SweepOptions) (*SweepPrepReport, error) {
	if opts.PrevSHA != nil {
		return nil, &SweepPrepError{Msg: "cannot combine --pre-commit with --prev-sha"}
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

	autoRefs := opts.AutoRefs == nil || *opts.AutoRefs
	includeSkills := opts.IncludeSkills == nil || *opts.IncludeSkills
	includePrescreens := opts.IncludePrescreens == nil || *opts.IncludePrescreens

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

	root, gitToplevel, repoSubpath, scope, caseInsensitive, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeGlobal && repoSubpath != "" {
		root = gitToplevel
		repoSubpath = ""
		scope = "."
	}

	rawBase := cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		rawBase = *opts.BaseRef
	}
	effectiveBase, err := validateBaseRef(rawBase, "base ref")
	if err != nil {
		return nil, err
	}

	gitState, err := resolvePreCommitGitState(ctx, gitToplevel, scope, repoSubpath, caseInsensitive, effectiveBase, opts.BaseRef != nil)
	if err != nil {
		return nil, err
	}

	checkList, priorFindings, priorFindingsErrNote, testResult, err := runPreCommitChecksPhase(
		ctx,
		root,
		cfg,
		resolvedHome,
		gitState,
		effectiveBase,
		opts,
		testTimeout,
	)
	if err != nil {
		return nil, err
	}

	// Enforce zero exemptions in Global Mode; honor bar.exempt_review_files in Project Mode.
	var exemptPatterns []string
	if cfg.Mode == config.ModeProject {
		exemptPatterns = prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	}
	blockedMatcher := gitutil.CompileBlockedStagedGlobs(cfg.Git.BlockedStagedGlobs)

	files, err := collectPreCommitChangedFiles(ctx, gitToplevel, scope, repoSubpath, exemptPatterns, blockedMatcher, caseInsensitive, gitState)
	if err != nil {
		return nil, err
	}

	diffBundle, err := assemblePreCommitDiff(ctx, root, gitToplevel, scope, repoSubpath, exemptPatterns, blockedMatcher, caseInsensitive, gitState, files)
	if err != nil {
		return nil, err
	}

	audit := runPreCommitPrescreensAndRedaction(root, cfg, repoSubpath, caseInsensitive, exemptPatterns, files, diffBundle, checkList, opts, includePrescreens)
	diffBundle.rawDiffStat = ""
	diffBundle.rawDiffText = ""

	// Collect bounded working-tree interaction refs (skipping blocked globs and redacting secrets).
	interactionRefs, err := collectInteractionRefsWithFilter(
		ctx,
		gitToplevel,
		"",
		scope,
		repoSubpath,
		exemptPatterns,
		blockedMatcher,
		caseInsensitive,
		audit.redactedDiffText,
		opts.GrepPatterns,
		autoRefs,
	)
	if err != nil {
		return nil, err
	}

	var (
		specialistRouting *skills.DiffSkillRouting
		liveCtx           *skills.RepoContextPacket
	)
	if includeSkills && !diffBundle.zeroChangeExit {
		specialistRouting, liveCtx, err = routePreCommitSpecialists(ctx, root, cfg, skillsHome, effectiveBase, filterHarnesses, priorFindings, audit, opts)
		if err != nil {
			return nil, err
		}
	}

	siblingSurface := collectPreCommitSiblingSurface(
		ctx,
		root,
		gitToplevel,
		scope,
		repoSubpath,
		files.reviewableFiles,
		exemptPatterns,
		blockedMatcher,
		caseInsensitive,
	)

	archSpec, err := resolveArchitectSpecForSweep(root, cfg.Mode, gitState.branch, resolvedHome, diffBundle.zeroChangeExit, opts)
	if err != nil {
		return nil, err
	}

	bundleMarkdown := renderPreCommitBundle(PreCommitRenderInput{
		Mode:                     cfg.Mode,
		Profile:                  cfg.Profile,
		Branch:                   gitState.branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  gitState.baseSHA,
		HeadSHA:                  gitState.headSHA,
		MergeBase:                gitState.mergeBase,
		Dirty:                    gitState.dirty,
		DirtyFiles:               gitState.dirtyFiles,
		Checks:                   audit.checkList,
		SkipChecks:               opts.SkipChecks,
		ReviewableFiles:          files.reviewableFiles,
		ExemptFiles:              files.exemptFiles,
		BlockedFiles:             files.blockedFiles,
		DiffStat:                 audit.redactedDiffStat,
		DiffText:                 audit.redactedDiffText,
		ZeroChangeExit:           diffBundle.zeroChangeExit,
		SecurityAuditEnabled:     audit.securityAuditEnabled,
		SecurityAuditRequired:    audit.securityAuditRequired,
		SecurityTriggers:         audit.securityTriggers,
		PerformanceAuditEnabled:  audit.performanceAuditEnabled,
		PerformanceAuditRequired: audit.performanceAuditRequired,
		PerformanceTriggers:      audit.performanceTriggers,
		VerifierAuditEnabled:     audit.verifierAuditEnabled,
		VerifierAuditRequired:    audit.verifierAuditRequired,
		VerifierTriggers:         audit.verifierTriggers,
		ReleaseAuditEnabled:      audit.releaseAuditEnabled,
		ReleaseAuditRequired:     audit.releaseAuditRequired,
		ReleaseTriggers:          audit.releaseTriggers,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		LiveRepoContext:          liveCtx,
		TestResult:               testResult,
		PrescreenFindings:        audit.prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		PriorFindings:            priorFindings,
		PriorFindingsError:       priorFindingsErrNote,
		SiblingSurface:           siblingSurface,
		ContractDriftPaths:       collectSpecContractDriftPaths(files.reviewableFiles, cfg, caseInsensitive),
		ArchitectSpec:            archSpec,
		ConfigWarnings:           cfg.ConfigWarnings,
	}, true)

	var bundlePath *string
	if opts.OutPath != nil {
		written, werr := writeBundleSafely(*opts.OutPath, root, bundleMarkdown)
		if werr != nil {
			return nil, werr
		}
		bundlePath = &written
	}

	return &SweepPrepReport{
		OK:                       audit.ok,
		Mode:                     cfg.Mode,
		RepoRoot:                 root,
		GitToplevel:              gitToplevel,
		Branch:                   gitState.branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  gitState.baseSHA,
		HeadSHA:                  gitState.headSHA,
		MergeBase:                gitState.mergeBase,
		RequiredReviewPasses:     []string{},
		Dirty:                    gitState.dirty,
		DirtyFiles:               gitState.dirtyFiles,
		Checks:                   audit.checkList,
		ReviewableFiles:          files.reviewableFiles,
		ExemptFiles:              files.exemptFiles,
		DiffStat:                 audit.redactedDiffStat,
		DiffText:                 audit.redactedDiffText,
		DiffBytes:                audit.diffBytes,
		ZeroChangeExit:           diffBundle.zeroChangeExit,
		BundleMarkdown:           bundleMarkdown,
		BundlePath:               bundlePath,
		PrevSHA:                  nil,
		IncrementalDiffStat:      "",
		IncrementalDiffText:      "",
		IncrementalDiffBytes:     0,
		SecurityAuditEnabled:     audit.securityAuditEnabled,
		SecurityAuditRequired:    audit.securityAuditRequired,
		SecurityTriggers:         audit.securityTriggers,
		PerformanceAuditEnabled:  audit.performanceAuditEnabled,
		PerformanceAuditRequired: audit.performanceAuditRequired,
		PerformanceTriggers:      audit.performanceTriggers,
		PerformanceDomains:       audit.performanceDomains,
		VerifierAuditEnabled:     audit.verifierAuditEnabled,
		VerifierAuditRequired:    audit.verifierAuditRequired,
		VerifierTriggers:         audit.verifierTriggers,
		ReleaseAuditEnabled:      audit.releaseAuditEnabled,
		ReleaseAuditRequired:     audit.releaseAuditRequired,
		ReleaseTriggers:          audit.releaseTriggers,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		LiveRepoContext:          liveCtx,
		TestResult:               testResult,
		PrescreenFindings:        audit.prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		PreCommit:                true,
		PriorFindings:            priorFindings,
		SiblingSurface:           siblingSurface,
		SimplifyTriggers:         []string{},
		SimplifyScopePaths:       []string{},
		ArchitectSpec:            archSpec,
	}, nil
}
