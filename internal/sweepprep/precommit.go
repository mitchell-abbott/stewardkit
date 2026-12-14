package sweepprep

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	preCommitMaxUntrackedFiles      = 100
	preCommitMaxUntrackedFileBytes  = 256 * 1024
	preCommitMaxUntrackedTotalBytes = 1024 * 1024
)

type preCommitPathEntry struct {
	rel     string
	gitPath string
}

func isPathBlocked(rel, gitPath string, matcher *gitutil.BlockedGlobMatcher) bool {
	if matcher == nil {
		return false
	}
	if rel != "" && matcher.Match(rel) {
		return true
	}
	if gitPath != "" && gitPath != rel && matcher.Match(gitPath) {
		return true
	}
	return false
}

func untrackedEntriesFromPorcelain(entries []porcelainEntry, repoSubpath string, caseInsensitive bool) []preCommitPathEntry {
	out := make([]preCommitPathEntry, 0)
	seen := make(map[string]bool)
	for _, e := range entries {
		if e.isRenameOrCopy {
			continue
		}
		if e.xy == "??" {
			rel, inside := prescreens.ToRepoRel(e.gitPath, repoSubpath, caseInsensitive)
			if inside && rel != "" && rel != "." && !seen[rel] {
				seen[rel] = true
				out = append(out, preCommitPathEntry{rel: rel, gitPath: e.gitPath})
			}
		}
	}
	return out
}

func divergentEntriesFromPorcelain(
	entries []porcelainEntry,
	repoSubpath string,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
) []preCommitPathEntry {
	out := make([]preCommitPathEntry, 0)
	seenGit := make(map[string]bool)
	addIfReviewable := func(gitPath string) {
		if gitPath == "" || seenGit[gitPath] {
			return
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		relArg := ""
		if inside {
			relArg = rel
		}
		if isPathBlocked(relArg, gitPath, blockedMatcher) {
			return
		}
		if !inside || rel == "" || rel == "." {
			return
		}
		if prescreens.IsPathExempt(rel, exemptPatterns) {
			return
		}
		seenGit[gitPath] = true
		out = append(out, preCommitPathEntry{rel: rel, gitPath: gitPath})
	}

	for _, e := range entries {
		x, y := e.xy[0], e.xy[1]
		if x == ' ' || x == '?' || x == '!' || y == ' ' {
			continue
		}
		addIfReviewable(e.gitPath)
		if e.isRenameOrCopy && e.oldGitPath != "" {
			addIfReviewable(e.oldGitPath)
		}
	}
	return out
}

func divergentGitPathsFromPorcelain(
	entries []porcelainEntry,
	repoSubpath string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
) map[string]bool {
	divergent := make(map[string]bool)
	recordIfNotBlocked := func(gitPath string) {
		if gitPath == "" || divergent[gitPath] {
			return
		}
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		relArg := ""
		if inside {
			relArg = rel
		}
		if isPathBlocked(relArg, gitPath, blockedMatcher) {
			return
		}
		divergent[gitPath] = true
	}

	for _, e := range entries {
		x, y := e.xy[0], e.xy[1]
		if x == ' ' || x == '?' || x == '!' || y == ' ' {
			continue
		}
		recordIfNotBlocked(e.gitPath)
		if e.isRenameOrCopy && e.oldGitPath != "" {
			recordIfNotBlocked(e.oldGitPath)
		}
	}
	return divergent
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

func escapePreCommitDiffPath(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	p = strings.ReplaceAll(p, "\n", `\n`)
	p = strings.ReplaceAll(p, "\r", `\r`)
	p = strings.ReplaceAll(p, "\t", `\t`)
	return p
}

// openRegularFileInOpenRoot safely opens rel inside an already-opened os.Root
// handle without following symlinks/junctions (intermediate or leaf) or opening
// FIFOs/non-regular files, and verifies identity with os.SameFile.
func openRegularFileInOpenRoot(rootHandle *os.Root, rel string, checkedDirs map[string]bool) (*os.File, os.FileInfo, error) {
	if rel == "" || strings.ContainsRune(rel, 0) || fsutil.IsAnchoredPath(rel) {
		return nil, nil, fsutil.ErrPathEscapesRoot
	}
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, nil, fsutil.ErrPathEscapesRoot
		}
		if i < len(parts)-1 {
			dir := strings.Join(parts[:i+1], "/")
			if checkedDirs[dir] {
				continue
			}
			dinfo, derr := rootHandle.Lstat(dir)
			if derr != nil {
				if errors.Is(derr, os.ErrNotExist) {
					return nil, nil, derr
				}
				return nil, nil, fsutil.ErrSymlinkOrJunction
			}
			if fsutil.IsInfoSymlinkOrJunction(dinfo) {
				return nil, nil, fsutil.ErrSymlinkOrJunction
			}
			if !dinfo.IsDir() {
				return nil, nil, fsutil.ErrNotRegularFile
			}
			checkedDirs[dir] = true
		}
	}

	linfo, lerr := rootHandle.Lstat(rel)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, nil, lerr
		}
		return nil, nil, fsutil.ErrSymlinkOrJunction
	}
	if fsutil.IsInfoSymlinkOrJunction(linfo) {
		return nil, nil, fsutil.ErrSymlinkOrJunction
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fsutil.ErrNotRegularFile
	}

	f, err := rootHandle.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		return nil, nil, fsutil.ErrSymlinkOrJunction
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		_ = f.Close()
		return nil, nil, fsutil.ErrNotRegularFile
	}
	return f, info, nil
}

// synthesizePreCommitUntrackedDiff safely reads untracked non-exempt, non-blocked
// regular text files inside a single os.Root handle (refusing symlinks, junctions,
// FIFOs, binary files containing NUL bytes, and oversized files) and emits bounded
// unified diffs and stat lines.
func synthesizePreCommitUntrackedDiff(root string, untracked []preCommitPathEntry) ([]string, string) {
	if len(untracked) == 0 {
		return nil, ""
	}
	rootHandle, rootErr := os.OpenRoot(root)
	if rootErr != nil {
		return nil, ""
	}
	defer rootHandle.Close()

	var (
		statLines   []string
		chunks      strings.Builder
		totalBytes  int64
		checkedDirs = make(map[string]bool)
	)

	for idx, item := range untracked {
		safeGitPath := escapePreCommitDiffPath(item.gitPath)
		safeRelPath := escapePreCommitDiffPath(item.rel)

		if idx >= preCommitMaxUntrackedFiles {
			remainingCount := len(untracked) - idx
			statLines = append(statLines, fmt.Sprintf(" ... %d additional untracked file(s) omitted (max %d files)", remainingCount, preCommitMaxUntrackedFiles))
			fmt.Fprintf(&chunks, "# [%d additional untracked file(s) omitted: exceeds %d-file pre-commit diff cap]\n", remainingCount, preCommitMaxUntrackedFiles)
			break
		}

		f, info, err := openRegularFileInOpenRoot(rootHandle, item.rel, checkedDirs)
		if err != nil {
			if errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrNotRegularFile) || errors.Is(err, fsutil.ErrPathEscapesRoot) {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | skipped (symlink or non-regular file)", safeRelPath))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\n# [untracked symlink or non-regular file skipped for safety]\n",
					safeGitPath, safeGitPath,
				)
			}
			continue
		}

		remaining := preCommitMaxUntrackedTotalBytes - totalBytes
		if remaining <= 0 {
			_ = f.Close()
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds total cap, %d bytes)", safeRelPath, info.Size()))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: exceeds total %d-byte pre-commit diff cap]\n",
				safeGitPath, safeGitPath, safeGitPath, preCommitMaxUntrackedTotalBytes,
			)
			continue
		}

		readCap := int64(preCommitMaxUntrackedFileBytes)
		if remaining < readCap {
			readCap = remaining
		}

		if info.Size() > readCap {
			// Still probe the first 8 KiB for NUL bytes so binary files report cleanly.
			probe, _ := io.ReadAll(io.LimitReader(f, 8192))
			_ = f.Close()
			if bytes.IndexByte(probe, 0) >= 0 {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | Bin 0 -> %d bytes", safeRelPath, info.Size()))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\nnew file mode 100644\nBinary files /dev/null and b/%s differ\n",
					safeGitPath, safeGitPath, safeGitPath,
				)
			} else {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds cap, %d bytes)", safeRelPath, info.Size()))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: %d bytes exceeds pre-commit diff byte cap]\n",
					safeGitPath, safeGitPath, safeGitPath, info.Size(),
				)
			}
			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(f, readCap+1))
		_ = f.Close()
		if readErr != nil {
			continue
		}
		if bytes.IndexByte(data, 0) >= 0 {
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | Bin 0 -> %d bytes", safeRelPath, info.Size()))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\nnew file mode 100644\nBinary files /dev/null and b/%s differ\n",
				safeGitPath, safeGitPath, safeGitPath,
			)
			continue
		}
		if int64(len(data)) > readCap {
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds cap)", safeRelPath))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: exceeds pre-commit diff byte cap]\n",
				safeGitPath, safeGitPath, safeGitPath,
			)
			continue
		}

		totalBytes += int64(len(data))
		text := decodeUTF8Replace(data)
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}

		if len(lines) == 0 {
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | 0", safeRelPath))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n",
				safeGitPath, safeGitPath, safeGitPath,
			)
			continue
		}

		statLines = append(statLines, fmt.Sprintf(" %s (untracked) | %d +", safeRelPath, len(lines)))
		fmt.Fprintf(
			&chunks,
			"diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
			safeGitPath, safeGitPath, safeGitPath, len(lines),
		)
		for _, ln := range lines {
			chunks.WriteByte('+')
			chunks.WriteString(ln)
			chunks.WriteByte('\n')
		}
	}

	return statLines, chunks.String()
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
	results := make([]checks.CheckResult, 0, 9)
	results = append(results, doctor.CheckDiskSpaceWithOptions(repoRoot, cfg, nil, diskUsageFn))

	if cfg.Mode == config.ModeProject {
		sharedCfg, err := config.Load(ctx, repoRoot, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
		})
		if err != nil {
			return nil, err
		}
		results = append(results, doctor.CheckRepoSync(ctx, repoRoot, sharedCfg))
		if cfg.Bar.RequireTestsDocParity {
			results = append(results, doctor.CheckTestsParity(ctx, repoRoot, cfg))
		} else {
			results = append(results, doctor.CheckDocReaders(ctx, repoRoot, cfg))
		}
	} else {
		results = append(results, checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("skipped (global mode \u2014 no %s)", config.ConfigFilename),
		})
		results = append(results, doctor.CheckDocReaders(ctx, repoRoot, cfg))
	}

	results = append(results, doctor.CheckGitHygiene(ctx, repoRoot, cfg))

	var protBaseRef *string
	if baseResolved {
		b := effectiveBase
		protBaseRef = &b
	}
	protCheck, err := checkbar.CheckProtectedFilesGate(ctx, repoRoot, cfg, allowProtected, protBaseRef)
	if err != nil {
		var cbErr *checkbar.CheckBarError
		if errors.As(err, &cbErr) {
			return nil, &SweepPrepError{Msg: cbErr.Error(), Err: cbErr}
		}
		return nil, &SweepPrepError{Msg: err.Error(), Err: err}
	}
	figCheck := checkbar.CheckNoTestFiguresGate(repoRoot, cfg)
	results = append(results, protCheck, figCheck)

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

func loadPriorFindingsForPreCommit(
	ctx context.Context,
	root string,
	resolvedHome string,
	branch string,
) (*PreCommitPriorFindings, string, checks.CheckResult) {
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
		return &PreCommitPriorFindings{
				Exists:                  false,
				StorageMode:             "error",
				FollowupCheckinRequired: false,
				MissingDropReasons:      []string{},
				Items:                   []findings.FindingItem{},
			}, safeErr, checks.CheckResult{
				Name:   "prior_findings",
				Status: checks.StatusFail,
				Detail: safeErr,
			}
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
		MissingDropReasons:      redactStringSlice(listRes.MissingDropReasons),
		Items:                   items,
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
		}
	}

	if !pf.Exists {
		return pf, "", checks.CheckResult{
			Name:   "prior_findings",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("no prior findings ledger (%s)", pf.StorageMode),
		}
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
	}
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

	root, gitToplevel, repoSubpath, scope, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}
	caseInsensitive := isGitIgnorecase(ctx, gitToplevel)

	rawBase := cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		rawBase = *opts.BaseRef
	}
	effectiveBase, err := validateBaseRef(rawBase, "base ref")
	if err != nil {
		return nil, err
	}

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
	if baseSHA == "" && opts.BaseRef != nil {
		return nil, &SweepPrepError{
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

	statusRes, statusErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"status",
		"--porcelain=v1",
		"-z",
		"--untracked-files=all",
		"--",
		scope,
	)
	if statusErr != nil {
		return nil, &SweepPrepError{
			Msg: fmt.Sprintf("unable to inspect git working tree status: %s", prescreens.FormatGitErrDetail(statusErr, statusRes.Stderr)),
			Err: statusErr,
		}
	}
	porcelainEntries := parsePorcelainEntries(statusRes.Stdout)
	dirtyFiles := dirtyFilesFromPorcelain(porcelainEntries, repoSubpath, caseInsensitive)
	dirty := len(dirtyFiles) > 0

	var checkList []checks.CheckResult
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreCommitChecks(
			ctx,
			root,
			cfg,
			branch,
			effectiveBase,
			baseSHA != "",
			dirty,
			dirtyFiles,
			opts.AllowProtected,
			opts.DiskUsageFn,
		)
		if err != nil {
			return nil, err
		}
	}

	priorFindings, priorFindingsErrNote, priorCheck := loadPriorFindingsForPreCommit(ctx, root, resolvedHome, branch)
	if !opts.SkipChecks || priorCheck.Status == checks.StatusFail {
		checkList = append(checkList, priorCheck)
	}

	var testResult *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testResult, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return nil, err
		}
		checkList = append(checkList, testCheck)
	}

	// Enforce zero exemptions in Global Mode; honor bar.exempt_review_files in Project Mode.
	var exemptPatterns []string
	if cfg.Mode == config.ModeProject {
		exemptPatterns = prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	}
	blockedGlobs := cfg.Git.BlockedStagedGlobs
	blockedMatcher := gitutil.CompileBlockedStagedGlobs(blockedGlobs)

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
	if hasHead {
		trackedNSArgs = append(trackedNSArgs, "HEAD")
	} else {
		trackedNSArgs = append(trackedNSArgs, "--cached")
	}
	trackedNSArgs = append(trackedNSArgs, "--", scope)
	nsRes, nsErr := gitutil.RunGit(ctx, gitToplevel, trackedNSArgs...)
	if nsErr != nil {
		return nil, &SweepPrepError{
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
	if hasHead {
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
			return nil, &SweepPrepError{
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
			divergentGit := divergentGitPathsFromPorcelain(
				porcelainEntries,
				repoSubpath,
				blockedMatcher,
				caseInsensitive,
			)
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
	untrackedAll := untrackedEntriesFromPorcelain(porcelainEntries, repoSubpath, caseInsensitive)
	untrackedReviewable := make([]preCommitPathEntry, 0, len(untrackedAll))
	for _, item := range untrackedAll {
		if isPathBlocked(item.rel, item.gitPath, blockedMatcher) {
			if !seenBlocked[item.rel] {
				seenBlocked[item.rel] = true
				blockedFiles = append(blockedFiles, item.rel)
			}
			continue
		}
		if prescreens.IsPathExempt(item.rel, exemptPatterns) {
			exemptFiles = append(exemptFiles, ChangedFile{
				Status:  "??",
				Path:    item.rel,
				OldPath: nil,
				Exempt:  true,
			})
			continue
		}
		reviewableFiles = append(reviewableFiles, ChangedFile{
			Status:  "??",
			Path:    item.rel,
			OldPath: nil,
			Exempt:  false,
		})
		untrackedReviewable = append(untrackedReviewable, item)
	}
	sort.Strings(blockedFiles)

	// 3. Assemble raw uncommitted diff stat + unified diff (tracked + synthetic untracked).
	var (
		rawDiffStat    string
		rawDiffText    string
		zeroChangeExit bool
	)
	if len(reviewableFiles) == 0 {
		zeroChangeExit = true
	} else {
		var statParts []string
		var diffBuilder strings.Builder

		if hasTrackedReviewable {
			pathspecs := make([]string, 0, 2+len(excludedGitPaths))
			pathspecs = append(pathspecs, "--", scope)
			for _, p := range excludedGitPaths {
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
			if hasHead {
				statArgs = append(statArgs, "HEAD")
			} else {
				statArgs = append(statArgs, "--cached")
			}
			statArgs = append(statArgs, pathspecs...)
			statRes, statErr := gitutil.RunGit(ctx, gitToplevel, statArgs...)
			if statErr != nil {
				return nil, &SweepPrepError{
					Msg: fmt.Sprintf("unable to generate pre-commit diff stat: %s", prescreens.FormatGitErrDetail(statErr, statRes.Stderr)),
					Err: statErr,
				}
			}
			if trimmed := strings.TrimRight(statRes.Stdout, "\r\n"); trimmed != "" {
				statParts = append(statParts, trimmed)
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
			if hasHead {
				diffArgs = append(diffArgs, "HEAD")
			} else {
				diffArgs = append(diffArgs, "--cached")
			}
			diffArgs = append(diffArgs, pathspecs...)
			diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
			if diffErr != nil {
				return nil, &SweepPrepError{
					Msg: fmt.Sprintf("unable to generate pre-commit diff: %s", prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
					Err: diffErr,
				}
			}
			if diffRes.Stdout != "" {
				diffBuilder.WriteString(diffRes.Stdout)
			}

			// On unborn HEAD, also include unstaged edits on top of staged files.
			if !hasHead {
				divergent := divergentEntriesFromPorcelain(porcelainEntries, repoSubpath, exemptPatterns, blockedMatcher, caseInsensitive)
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
						divStatArgs = append(divStatArgs, ":(literal)"+d.gitPath)
						divArgs = append(divArgs, ":(literal)"+d.gitPath)
					}
					divStatRes, divStatErr := gitutil.RunGit(ctx, gitToplevel, divStatArgs...)
					if divStatErr != nil {
						return nil, &SweepPrepError{
							Msg: fmt.Sprintf("unable to generate pre-commit unstaged diff stat on unborn HEAD: %s", prescreens.FormatGitErrDetail(divStatErr, divStatRes.Stderr)),
							Err: divStatErr,
						}
					}
					if trimmed := strings.TrimRight(divStatRes.Stdout, "\r\n"); trimmed != "" {
						statParts = append(statParts, "# Unstaged Working-Tree Diff (index -> worktree)\n"+trimmed)
					}
					divRes, divErr := gitutil.RunGit(ctx, gitToplevel, divArgs...)
					if divErr != nil {
						return nil, &SweepPrepError{
							Msg: fmt.Sprintf("unable to generate pre-commit unstaged diff on unborn HEAD: %s", prescreens.FormatGitErrDetail(divErr, divRes.Stderr)),
							Err: divErr,
						}
					}
					if divRes.Stdout != "" {
						if diffBuilder.Len() > 0 && !strings.HasSuffix(diffBuilder.String(), "\n") {
							diffBuilder.WriteByte('\n')
						}
						diffBuilder.WriteString(divRes.Stdout)
					}
				}
			}
		}

		if len(stagedDiffGitPaths) > 0 {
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
			for _, gp := range stagedDiffGitPaths {
				stStatArgs = append(stStatArgs, ":(literal)"+gp)
				stDiffArgs = append(stDiffArgs, ":(literal)"+gp)
			}
			stStatRes, stStatErr := gitutil.RunGit(ctx, gitToplevel, stStatArgs...)
			if stStatErr != nil {
				return nil, &SweepPrepError{
					Msg: fmt.Sprintf("unable to generate staged pre-commit diff stat: %s", prescreens.FormatGitErrDetail(stStatErr, stStatRes.Stderr)),
					Err: stStatErr,
				}
			}
			if trimmed := strings.TrimRight(stStatRes.Stdout, "\r\n"); trimmed != "" {
				statParts = append(statParts, "# Staged Index Diff (HEAD -> index)\n"+trimmed)
			}
			stDiffRes, stDiffErr := gitutil.RunGit(ctx, gitToplevel, stDiffArgs...)
			if stDiffErr != nil {
				return nil, &SweepPrepError{
					Msg: fmt.Sprintf("unable to generate staged pre-commit diff: %s", prescreens.FormatGitErrDetail(stDiffErr, stDiffRes.Stderr)),
					Err: stDiffErr,
				}
			}
			if stDiffRes.Stdout != "" {
				if diffBuilder.Len() > 0 && !strings.HasSuffix(diffBuilder.String(), "\n") {
					diffBuilder.WriteByte('\n')
				}
				diffBuilder.WriteString("# Staged Index Diff (HEAD -> index)\n")
				diffBuilder.WriteString(stDiffRes.Stdout)
			}
		}

		if len(untrackedReviewable) > 0 {
			untrackedStatLines, untrackedDiff := synthesizePreCommitUntrackedDiff(root, untrackedReviewable)
			if len(untrackedStatLines) > 0 {
				statParts = append(statParts, strings.Join(untrackedStatLines, "\n"))
			}
			if untrackedDiff != "" {
				if diffBuilder.Len() > 0 && !strings.HasSuffix(diffBuilder.String(), "\n") {
					diffBuilder.WriteByte('\n')
				}
				diffBuilder.WriteString(untrackedDiff)
			}
		}

		rawDiffStat = strings.Join(statParts, "\n")
		rawDiffText = diffBuilder.String()
	}

	reviewablePaths := make([]string, 0, len(reviewableFiles))
	seenReviewable := make(map[string]bool)
	for _, cf := range reviewableFiles {
		if cf.Path != "" && !seenReviewable[cf.Path] {
			seenReviewable[cf.Path] = true
			reviewablePaths = append(reviewablePaths, cf.Path)
		}
		if cf.OldPath != nil && *cf.OldPath != "" &&
			!prescreens.IsPathExempt(*cf.OldPath, exemptPatterns) &&
			!seenReviewable[*cf.OldPath] {
			seenReviewable[*cf.OldPath] = true
			reviewablePaths = append(reviewablePaths, *cf.OldPath)
		}
	}

	securityAuditEnabled := cfg.Bar.SecurityAudit
	performanceAuditEnabled := cfg.Bar.PerformanceAudit

	securityTriggers := []skills.SecurityTrigger{}
	surfacePerfTriggers := []skills.PerformanceTrigger{}
	if len(reviewableFiles) > 0 && (securityAuditEnabled || performanceAuditEnabled) {
		securityTriggers, surfacePerfTriggers = skills.DetectAuditSurfaces(
			reviewablePaths,
			rawDiffText,
			skills.AuditSurfaceOptions{
				RepoSubpath:        repoSubpath,
				IncludeSecurity:    securityAuditEnabled,
				IncludePerformance: performanceAuditEnabled,
			},
		)
	}
	securityAuditRequired := len(securityTriggers) > 0

	// Run static pre-screens on the unredacted diff so secret_scan catches secrets.
	prescreenFindings := []prescreens.PrescreenFinding{}
	perfPrescreenFindings := []prescreens.PrescreenFinding{}
	if !opts.SkipChecks && includePrescreens && !zeroChangeExit {
		changedPaths := make([]string, 0, len(reviewableFiles))
		for _, cf := range reviewableFiles {
			if cf.Path != "" {
				changedPaths = append(changedPaths, cf.Path)
			}
		}
		psReport := prescreens.RunStaticPrescreens(root, prescreens.Options{
			DiffText:               rawDiffText,
			ChangedPaths:           changedPaths,
			RepoSubpath:            repoSubpath,
			CaseInsensitiveSubpath: caseInsensitive,
			ExemptPatterns:         exemptPatterns,
			EnablePerfPrescreen:    prescreens.Bool(performanceAuditEnabled),
		})
		prescreenFindings = psReport.Findings
		perfPrescreenFindings = psReport.PerfFindings
		checkList = append(checkList, psReport.Checks...)
	}

	ok := !checks.HasFailures(checkList)

	performanceTriggers := []skills.PerformanceTrigger{}
	if performanceAuditEnabled && len(reviewableFiles) > 0 {
		var prescreenPerfTriggers []skills.PerformanceTrigger
		if len(perfPrescreenFindings) > 0 {
			perfByPath := make(map[string][]string)
			for _, pf := range perfPrescreenFindings {
				loc := pf.Path
				if pf.Line != nil {
					loc = fmt.Sprintf("%s:%d", pf.Path, *pf.Line)
				}
				reason := fmt.Sprintf("perf_prescreen [%s] at %s: %s", pf.RuleID, loc, pf.Summary)
				bucket := perfByPath[pf.Path]
				if !containsString(bucket, reason) {
					perfByPath[pf.Path] = append(bucket, reason)
				}
			}
			paths := make([]string, 0, len(perfByPath))
			for p := range perfByPath {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				prescreenPerfTriggers = append(prescreenPerfTriggers, skills.PerformanceTrigger{
					Category: "perf_prescreen",
					Path:     p,
					Reasons:  perfByPath[p],
				})
			}
		}
		performanceTriggers = mergePerformanceTriggers(surfacePerfTriggers, prescreenPerfTriggers)
	}
	performanceAuditRequired := len(performanceTriggers) > 0

	performanceDomains := []string{}
	if performanceAuditRequired {
		for _, fd := range perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(performanceTriggers)) {
			performanceDomains = append(performanceDomains, fd[0])
		}
	}

	// Unconditionally redact matched secrets across stat and diff before symbol extraction & rendering.
	redactedDiffStat := prescreens.RedactSecretsInText(rawDiffStat)
	redactedDiffText := prescreens.RedactSecretsInText(rawDiffText)
	diffBytes := len(redactedDiffText)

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
		redactedDiffText,
		opts.GrepPatterns,
		autoRefs,
	)
	if err != nil {
		return nil, err
	}

	var specialistRouting *skills.DiffSkillRouting
	if includeSkills && !zeroChangeExit {
		inventory, serr := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
			RepoRoot:       root,
			HomeDir:        skillsHome,
			IncludeManaged: false,
		})
		if serr != nil {
			return nil, serr
		}
		secFiles := uniqueSecurityTriggerPaths(securityTriggers)
		perfFiles := sortedUniquePerfTriggerPaths(performanceTriggers)
		routing, merr := skills.MatchSkillsFromPaths(reviewablePaths, inventory, skills.MatchFromPathsOptions{
			SecuritySensitive:    securityAuditRequired,
			SecurityFiles:        secFiles,
			PerformanceSensitive: performanceAuditRequired,
			PerformanceFiles:     perfFiles,
			IncludeCodeReview:    skills.Bool(true),
			IncludeGitWorkflow:   cfg.OrchestrationMode != "single-agent",
			IncludeTriage:        cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
			Limit:                3,
			BaseRef:              skills.String(effectiveBase),
		})
		if merr != nil {
			return nil, merr
		}
		prioritizeTriageDomain(&routing)
		specialistRouting = &routing
	}

	bundleMarkdown := renderPreCommitBundle(PreCommitRenderInput{
		Mode:                     cfg.Mode,
		Profile:                  cfg.Profile,
		Branch:                   branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  baseSHA,
		HeadSHA:                  headSHA,
		MergeBase:                mergeBase,
		Dirty:                    dirty,
		DirtyFiles:               dirtyFiles,
		Checks:                   checkList,
		SkipChecks:               opts.SkipChecks,
		ReviewableFiles:          reviewableFiles,
		ExemptFiles:              exemptFiles,
		BlockedFiles:             blockedFiles,
		DiffStat:                 redactedDiffStat,
		DiffText:                 redactedDiffText,
		ZeroChangeExit:           zeroChangeExit,
		SecurityAuditEnabled:     securityAuditEnabled,
		SecurityAuditRequired:    securityAuditRequired,
		SecurityTriggers:         securityTriggers,
		PerformanceAuditEnabled:  performanceAuditEnabled,
		PerformanceAuditRequired: performanceAuditRequired,
		PerformanceTriggers:      performanceTriggers,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		TestResult:               testResult,
		PrescreenFindings:        prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		PriorFindings:            priorFindings,
		PriorFindingsError:       priorFindingsErrNote,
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
		OK:                       ok,
		Mode:                     cfg.Mode,
		RepoRoot:                 root,
		GitToplevel:              gitToplevel,
		Branch:                   branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  baseSHA,
		HeadSHA:                  headSHA,
		MergeBase:                mergeBase,
		Dirty:                    dirty,
		DirtyFiles:               dirtyFiles,
		Checks:                   checkList,
		ReviewableFiles:          reviewableFiles,
		ExemptFiles:              exemptFiles,
		DiffStat:                 redactedDiffStat,
		DiffText:                 redactedDiffText,
		DiffBytes:                diffBytes,
		ZeroChangeExit:           zeroChangeExit,
		BundleMarkdown:           bundleMarkdown,
		BundlePath:               bundlePath,
		PrevSHA:                  nil,
		IncrementalDiffStat:      "",
		IncrementalDiffText:      "",
		IncrementalDiffBytes:     0,
		SecurityAuditEnabled:     securityAuditEnabled,
		SecurityAuditRequired:    securityAuditRequired,
		SecurityTriggers:         securityTriggers,
		PerformanceAuditEnabled:  performanceAuditEnabled,
		PerformanceAuditRequired: performanceAuditRequired,
		PerformanceTriggers:      performanceTriggers,
		PerformanceDomains:       performanceDomains,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		TestResult:               testResult,
		PrescreenFindings:        prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		PreCommit:                true,
		PriorFindings:            priorFindings,
	}, nil
}
