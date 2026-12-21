package delivery

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxCheckpointUntrackedScanBytes int64 = 4 << 20

// CheckpointOptions configures RunCheckpoint (`stewardkit checkpoint`).
type CheckpointOptions struct {
	Message        string
	Paths          []string
	WIP            bool
	AllowProtected bool
	DryRun         bool
	HomeDir        string
	Env            map[string]string
	Platform       string
}

// CheckpointReport is the structured result returned by RunCheckpoint.
type CheckpointReport struct {
	OK                bool                          `json:"ok"`
	Mode              string                        `json:"mode"`
	Repo              string                        `json:"repo"`
	GitToplevel       string                        `json:"git_toplevel"`
	Branch            string                        `json:"branch"`
	CommitSHA         string                        `json:"commit_sha"`
	StagedFiles       []string                      `json:"staged_files"`
	PushPolicy        string                        `json:"push_policy"`
	Pushed            bool                          `json:"pushed"`
	PushTarget        string                        `json:"push_target"`
	PushDetail        string                        `json:"push_detail"`
	DryRun            bool                          `json:"dry_run"`
	Action            string                        `json:"action"`
	Checks            []checks.CheckResult          `json:"checks"`
	PrescreenFindings []prescreens.PrescreenFinding `json:"prescreen_findings"`
}

// RedactedCopy returns a deep, non-mutating copy of CheckpointReport with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r CheckpointReport) RedactedCopy() CheckpointReport {
	return CheckpointReport{
		OK:                r.OK,
		Mode:              prescreens.RedactSecretsInText(r.Mode),
		Repo:              prescreens.RedactSecretsInText(r.Repo),
		GitToplevel:       prescreens.RedactSecretsInText(r.GitToplevel),
		Branch:            prescreens.RedactSecretsInText(r.Branch),
		CommitSHA:         prescreens.RedactSecretsInText(r.CommitSHA),
		StagedFiles:       prescreens.RedactStringSlice(r.StagedFiles),
		PushPolicy:        prescreens.RedactSecretsInText(r.PushPolicy),
		Pushed:            r.Pushed,
		PushTarget:        prescreens.RedactSecretsInText(r.PushTarget),
		PushDetail:        prescreens.RedactSecretsInText(r.PushDetail),
		DryRun:            r.DryRun,
		Action:            prescreens.RedactSecretsInText(r.Action),
		Checks:            prescreens.RedactCheckResults(r.Checks),
		PrescreenFindings: prescreens.RedactPrescreenFindings(r.PrescreenFindings),
	}
}

// MarshalJSON serializes CheckpointReport with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r CheckpointReport) MarshalJSON() ([]byte, error) {
	type checkpointReportAlias CheckpointReport
	return prescreens.MarshalJSONNoEscape(checkpointReportAlias(r.RedactedCopy()))
}

func checkCheckpointCommitMessage(msg string) checks.CheckResult {
	if strings.IndexByte(msg, 0) >= 0 {
		return checks.CheckResult{
			Name:   "commit_message",
			Status: checks.StatusFail,
			Detail: "commit message must not contain NUL bytes",
		}
	}
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return checks.CheckResult{
			Name:   "commit_message",
			Status: checks.StatusFail,
			Detail: "commit message must be non-empty",
		}
	}
	for _, rawLine := range strings.Split(msg, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.HasPrefix(line, "<<<<<<<") || strings.HasPrefix(line, ">>>>>>>") || line == "=======" {
			return checks.CheckResult{
				Name:   "commit_message",
				Status: checks.StatusFail,
				Detail: "commit message contains merge-conflict markers",
			}
		}
	}
	if strings.Contains(msg, ".gemini/antigravity/brain/") || strings.Contains(msg, "--basetemp") {
		return checks.CheckResult{
			Name:   "commit_message",
			Status: checks.StatusFail,
			Detail: "commit message references ephemeral scratchpad or --basetemp paths",
		}
	}
	return checks.CheckResult{
		Name:   "commit_message",
		Status: checks.StatusPass,
		Detail: "commit message valid",
	}
}

func normalizeCheckpointPaths(
	root, gitToplevel, repoSubpath string,
	rawPaths []string,
) (repoRels, gitRels []string, err error) {
	seenRepo := make(map[string]bool, len(rawPaths))
	seenGit := make(map[string]bool, len(rawPaths))
	for _, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, nil, &DeliveryError{Msg: "checkpoint path must be non-empty"}
		}
		if strings.IndexByte(trimmed, 0) >= 0 {
			return nil, nil, &DeliveryError{Msg: "checkpoint path must not contain NUL bytes"}
		}
		if strings.HasPrefix(trimmed, "-") {
			return nil, nil, &DeliveryError{
				Msg: fmt.Sprintf("checkpoint path %q must not start with '-'", prescreens.RedactSecretsInText(trimmed)),
			}
		}
		contained, cerr := fsutil.EnsureContained(root, trimmed)
		if cerr != nil {
			return nil, nil, wrapDeliveryPathErr("invalid checkpoint path", trimmed, cerr)
		}
		relRepo, ok, rerr := relPathWithinBase(root, contained)
		if !ok {
			return nil, nil, &DeliveryError{
				Msg: fmt.Sprintf("checkpoint path %q escapes repository root", prescreens.RedactSecretsInText(trimmed)),
				Err: rerr,
			}
		}
		repoPOSIX := filepath.ToSlash(relRepo)
		if repoPOSIX != "." && !seenRepo[repoPOSIX] {
			seenRepo[repoPOSIX] = true
			repoRels = append(repoRels, repoPOSIX)
		}
		gitPOSIX := repoPOSIX
		if repoSubpath != "" {
			if repoPOSIX == "." {
				gitPOSIX = repoSubpath
			} else {
				gitPOSIX = repoSubpath + "/" + repoPOSIX
			}
		}
		if !seenGit[gitPOSIX] {
			seenGit[gitPOSIX] = true
			gitRels = append(gitRels, gitPOSIX)
		}
	}
	sort.Strings(repoRels)
	sort.Strings(gitRels)
	return repoRels, gitRels, nil
}

func listStagedPaths(ctx context.Context, gitToplevel, repoSubpath string, caseInsensitive bool) (repoRels, gitRels []string, err error) {
	res, gerr := gitutil.RunGit(ctx, gitToplevel, "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z", "--")
	if gerr != nil {
		return nil, nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to list staged files: %s", gitutil.FormatGitErrDetail(gerr, res.Stderr)),
			Err: gerr,
		}
	}
	if res.Stdout == "" {
		return []string{}, []string{}, nil
	}
	seenRepo := make(map[string]bool)
	seenGit := make(map[string]bool)
	for _, tok := range strings.Split(res.Stdout, "\x00") {
		if tok == "" {
			continue
		}
		if !seenGit[tok] {
			seenGit[tok] = true
			gitRels = append(gitRels, tok)
		}
		rel, inside := prescreens.ToRepoRel(tok, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." && !seenRepo[rel] {
			seenRepo[rel] = true
			repoRels = append(repoRels, rel)
		}
	}
	sort.Strings(repoRels)
	sort.Strings(gitRels)
	return repoRels, gitRels, nil
}

func collectUntrackedFromPorcelainZ(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	tokens := strings.Split(raw, "\x00")
	for i := 0; i < len(tokens); i++ {
		entry := tokens[i]
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		p := entry[3:]
		if xy == "??" && p != "" {
			out = append(out, p)
		}
		if strings.ContainsAny(xy, "RC") && i+1 < len(tokens) {
			i++
		}
	}
	sort.Strings(out)
	return out
}

func checkCheckpointBlockedGlobs(candidates []string, cfg *config.Config) checks.CheckResult {
	var hits []string
	seen := make(map[string]bool)
	addHit := func(p string) {
		if !seen[p] {
			seen[p] = true
			hits = append(hits, prescreens.RedactSecretsInText(p))
		}
	}
	for _, b := range gitutil.MatchBlockedStagedGlobs(candidates, cfg.Git.BlockedStagedGlobs) {
		addHit(b)
	}
	for _, p := range candidates {
		if strings.EqualFold(path.Base(p), config.LocalConfigFilename) {
			addHit(p)
		}
	}
	if len(hits) == 0 {
		return checks.CheckResult{
			Name:   "blocked_staged_globs",
			Status: checks.StatusPass,
			Detail: "no candidate files match git.blocked_staged_globs",
		}
	}
	sort.Strings(hits)
	return checks.CheckResult{
		Name:   "blocked_staged_globs",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("blocked file(s) cannot be staged: %s", strings.Join(hits, ", ")),
	}
}

func collectRedactedHits(candidates []string, match func(string) bool) []string {
	var hits []string
	for _, p := range candidates {
		if match(p) {
			hits = append(hits, prescreens.RedactSecretsInText(p))
		}
	}
	sort.Strings(hits)
	return hits
}

func checkCheckpointProtectedFiles(candidates []string, cfg *config.Config, caseInsensitive, allowProtected bool) checks.CheckResult {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "skipped (global mode)",
		}
	}
	protectedPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files configured",
		}
	}
	hits := collectRedactedHits(candidates, func(p string) bool {
		return isPathProtected(p, protectedPatterns, caseInsensitive)
	})
	if len(hits) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no protected files in checkpoint candidates",
		}
	}
	if allowProtected {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("protected file(s) allowed via --allow-protected: %s", strings.Join(hits, ", ")),
		}
	}
	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("protected file(s) cannot be committed without approval (%s) — obtain owner approval or pass --allow-protected", strings.Join(hits, ", ")),
	}
}

func isGlobalFootprintPath(relPath string) bool {
	norm := strings.TrimPrefix(path.Clean(relPath), "./")
	lower := strings.ToLower(norm)
	if lower == strings.ToLower(config.ConfigFilename) || lower == strings.ToLower(config.LocalConfigFilename) {
		return true
	}
	if lower == "docs/findings.md" || strings.HasPrefix(lower, "docs/nits/") || lower == "docs/nits" {
		return true
	}
	if lower == ".stewardkit/specialists" || strings.HasPrefix(lower, ".stewardkit/specialists/") {
		return true
	}
	return false
}

func checkCheckpointGlobalFootprint(candidates []string, cfg *config.Config) checks.CheckResult {
	if cfg.Mode != config.ModeGlobal {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusPass,
			Detail: "not applicable (project mode)",
		}
	}
	hits := collectRedactedHits(candidates, isGlobalFootprintPath)
	if len(hits) == 0 {
		return checks.CheckResult{
			Name:   "global_zero_footprint",
			Status: checks.StatusPass,
			Detail: "zero StewardKit project files in global-mode checkpoint",
		}
	}
	return checks.CheckResult{
		Name:   "global_zero_footprint",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("global mode refuses staging StewardKit project files: %s", strings.Join(hits, ", ")),
	}
}

func formatSyntheticAddedDiff(gitPath, content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n", gitPath, gitPath, gitPath, len(lines))
	for _, line := range lines {
		b.WriteByte('+')
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func scanCheckpointCandidateSecrets(
	ctx context.Context,
	gitToplevel, repoSubpath string,
	gitPaths, untrackedGitPaths []string,
) (checks.CheckResult, []prescreens.PrescreenFinding, error) {
	stagedDiff, err := gitutil.RunGit(
		ctx, gitToplevel,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/", "--",
	)
	if err != nil {
		return checks.CheckResult{}, nil, &DeliveryError{
			Msg: fmt.Sprintf("unable to generate staged diff for secret scan: %s", gitutil.FormatGitErrDetail(err, stagedDiff.Stderr)),
			Err: err,
		}
	}

	var diffBuf strings.Builder
	diffBuf.WriteString(stagedDiff.Stdout)

	if len(gitPaths) > 0 {
		args := append(
			[]string{
				"-c", "core.quotepath=false",
				"diff", "--no-ext-diff", "--no-textconv", "--no-color",
				"--src-prefix=a/", "--dst-prefix=b/", "--",
			},
			gitPaths...,
		)
		wtDiff, wtErr := gitutil.RunGit(ctx, gitToplevel, args...)
		if wtErr != nil {
			return checks.CheckResult{}, nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to generate working-tree diff for secret scan: %s", gitutil.FormatGitErrDetail(wtErr, wtDiff.Stderr)),
				Err: wtErr,
			}
		}
		if wtDiff.Stdout != "" {
			if diffBuf.Len() > 0 && !strings.HasSuffix(diffBuf.String(), "\n") {
				diffBuf.WriteByte('\n')
			}
			diffBuf.WriteString(wtDiff.Stdout)
		}
	}

	if len(untrackedGitPaths) > 0 {
		rootHandle, rerr := os.OpenRoot(gitToplevel)
		if rerr != nil {
			return checks.CheckResult{}, nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to open git root for untracked secret scan: %s", prescreens.RedactSecretsInText(rerr.Error())),
				Err: rerr,
			}
		}
		defer rootHandle.Close()

		for _, uPath := range untrackedGitPaths {
			info, lerr := rootHandle.Lstat(uPath)
			if lerr != nil || fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
				continue
			}
			text, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, uPath, uPath, maxCheckpointUntrackedScanBytes)
			if readErr != nil {
				continue
			}
			if diffBuf.Len() > 0 && !strings.HasSuffix(diffBuf.String(), "\n") {
				diffBuf.WriteByte('\n')
			}
			diffBuf.WriteString(formatSyntheticAddedDiff(uPath, text))
		}
	}

	findings := prescreens.ScanDiffSecrets(diffBuf.String(), repoSubpath, nil)
	if len(findings) == 0 {
		return checks.CheckResult{
			Name:   "secret_scan",
			Status: checks.StatusPass,
			Detail: "0 secret/credential patterns in checkpoint diff",
		}, []prescreens.PrescreenFinding{}, nil
	}
	return checks.CheckResult{
		Name:   "secret_scan",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("%d potential secret(s) detected in checkpoint diff (first: %s)", len(findings), prescreens.RedactSecretsInText(findings[0].Path)),
	}, findings, nil
}

func mergeUniqueSorted(slicesIn ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range slicesIn {
		for _, item := range s {
			if item != "" && !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	sort.Strings(out)
	if out == nil {
		return []string{}
	}
	return out
}

func planCheckpointPush(ctx context.Context, gitToplevel, branch, pushPolicy string, wip bool) (hasOrigin bool, target, detail string) {
	if pushPolicy != "every-commit" {
		return false, "", "skipped (git.push_policy = on-delivery)"
	}
	hasOrigin = gitRemoteExists(ctx, gitToplevel, "origin")
	if !hasOrigin {
		return false, "", "skipped (no origin remote configured)"
	}
	if wip {
		return true, "wip/" + branch, "origin/wip/" + branch
	}
	return true, branch, "origin/" + branch
}

// RunCheckpoint validates staging safety, commits on a feature branch without
// bypassing hooks, and pushes only when git.push_policy == "every-commit".
func RunCheckpoint(ctx context.Context, repoDir string, opts CheckpointOptions) (CheckpointReport, error) {
	wf, err := resolveWorkflowGitContext(ctx, repoDir, opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return CheckpointReport{}, err
	}
	ctx, root, cfg := wf.ctx, wf.root, wf.cfg
	gitToplevel, repoSubpath, caseInsensitive := wf.gitToplevel, wf.repoSubpath, wf.caseInsensitive

	symRes, symErr := gitutil.RunGit(ctx, gitToplevel, "symbolic-ref", "--quiet", "--short", "HEAD")
	branch := strings.TrimSpace(symRes.Stdout)
	if symErr != nil || branch == "" {
		return CheckpointReport{}, &DeliveryError{
			Msg: "detached HEAD — checkout a feature branch before creating a checkpoint",
			Err: symErr,
		}
	}

	checkList := make([]checks.CheckResult, 0, 7)
	if branch == cfg.Git.DefaultBranch {
		checkList = append(checkList, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("currently on default branch '%s' — checkpoint from a feature branch", prescreens.RedactSecretsInText(branch)),
		})
	} else {
		checkList = append(checkList, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("feature branch '%s'", prescreens.RedactSecretsInText(branch)),
		})
	}

	checkList = append(checkList, checkCheckpointCommitMessage(opts.Message))

	stagedRepo, _, err := listStagedPaths(ctx, gitToplevel, repoSubpath, caseInsensitive)
	if err != nil {
		return CheckpointReport{}, err
	}

	var pathRepoRels, pathGitRels, untrackedGitPaths []string
	hasPathChanges := false
	if len(opts.Paths) > 0 {
		pathRepoRels, pathGitRels, err = normalizeCheckpointPaths(root, gitToplevel, repoSubpath, opts.Paths)
		if err != nil {
			return CheckpointReport{}, err
		}
		statusArgs := append([]string{"-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall", "--"}, pathGitRels...)
		stRes, stErr := gitutil.RunGit(ctx, gitToplevel, statusArgs...)
		if stErr != nil {
			return CheckpointReport{}, &DeliveryError{
				Msg: fmt.Sprintf("unable to inspect checkpoint paths: %s", gitutil.FormatGitErrDetail(stErr, stRes.Stderr)),
				Err: stErr,
			}
		}
		hasPathChanges = stRes.Stdout != ""
		untrackedGitPaths = collectUntrackedFromPorcelainZ(stRes.Stdout)
	}

	candidateFiles := mergeUniqueSorted(stagedRepo, pathRepoRels)
	if len(stagedRepo) == 0 && !hasPathChanges {
		checkList = append(checkList, checks.CheckResult{
			Name:   "staged_changes",
			Status: checks.StatusFail,
			Detail: "nothing staged to commit",
		})
	} else {
		checkList = append(checkList, checks.CheckResult{
			Name:   "staged_changes",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("%d candidate file(s) ready to commit", len(candidateFiles)),
		})
	}

	checkList = append(checkList, checkCheckpointBlockedGlobs(candidateFiles, cfg))
	checkList = append(checkList, checkCheckpointProtectedFiles(candidateFiles, cfg, caseInsensitive, opts.AllowProtected))
	checkList = append(checkList, checkCheckpointGlobalFootprint(candidateFiles, cfg))

	secCheck, secFindings, err := scanCheckpointCandidateSecrets(ctx, gitToplevel, repoSubpath, pathGitRels, untrackedGitPaths)
	if err != nil {
		return CheckpointReport{}, err
	}
	checkList = append(checkList, secCheck)

	hasOrigin, pushTarget, pushDetail := planCheckpointPush(ctx, gitToplevel, branch, cfg.Git.PushPolicy, opts.WIP)

	report := CheckpointReport{
		Mode:              cfg.Mode,
		Repo:              root,
		GitToplevel:       gitToplevel,
		Branch:            branch,
		StagedFiles:       candidateFiles,
		PushPolicy:        cfg.Git.PushPolicy,
		PushTarget:        pushTarget,
		PushDetail:        pushDetail,
		DryRun:            opts.DryRun,
		Checks:            checkList,
		PrescreenFindings: secFindings,
	}

	if checks.HasFailures(checkList) {
		report.OK = false
		report.Action = "blocked"
		return report, nil
	}
	if opts.DryRun {
		report.OK = true
		report.Action = "would-commit"
		return report, nil
	}

	if len(pathGitRels) > 0 {
		addArgs := append([]string{"add", "--"}, pathGitRels...)
		if addRes, addErr := gitutil.RunGit(ctx, gitToplevel, addArgs...); addErr != nil {
			return CheckpointReport{}, &DeliveryError{
				Msg: fmt.Sprintf("git add failed: %s", gitutil.FormatGitErrDetail(addErr, addRes.Stderr)),
				Err: addErr,
			}
		}
		// Post-stage defense-in-depth secret scan before committing.
		postSec, postFindings, serr := scanCheckpointCandidateSecrets(ctx, gitToplevel, repoSubpath, nil, nil)
		if serr != nil {
			return CheckpointReport{}, serr
		}
		if postSec.Status == checks.StatusFail {
			report.Checks = append(report.Checks, postSec)
			report.PrescreenFindings = postFindings
			report.OK = false
			report.Action = "blocked"
			return report, nil
		}
		refreshed, _, lerr := listStagedPaths(ctx, gitToplevel, repoSubpath, caseInsensitive)
		if lerr != nil {
			return CheckpointReport{}, lerr
		}
		report.StagedFiles = refreshed
	}

	var commitRes gitutil.RunResult
	var commitErr error
	if opts.AllowProtected {
		commitRes, commitErr = gitutil.RunGitWithEnv(ctx, gitToplevel, []string{"STEWARDKIT_ALLOW_PROTECTED=1"}, "commit", "-m", opts.Message)
	} else {
		commitRes, commitErr = gitutil.RunGit(ctx, gitToplevel, "commit", "-m", opts.Message)
	}
	if commitErr != nil {
		return CheckpointReport{}, &DeliveryError{
			Msg: fmt.Sprintf("git commit failed: %s", gitutil.FormatGitErrDetail(commitErr, commitRes.Stderr)),
			Err: commitErr,
		}
	}

	commitSHA, err := resolveHeadCommitSHA(ctx, gitToplevel, "unable to resolve committed HEAD")
	if err != nil {
		return CheckpointReport{}, err
	}
	report.CommitSHA = commitSHA

	if cfg.Git.PushPolicy == "every-commit" && hasOrigin {
		var pushRes gitutil.RunResult
		var pushErr error
		if opts.WIP {
			pushRes, pushErr = gitutil.RunGit(ctx, gitToplevel, "push", "origin", "HEAD:refs/heads/wip/"+branch)
		} else {
			pushRes, pushErr = gitutil.RunGit(ctx, gitToplevel, "push", "-u", "origin", branch)
		}
		if pushErr != nil {
			return CheckpointReport{}, &DeliveryError{
				Msg: fmt.Sprintf("git push failed: %s", gitutil.FormatGitErrDetail(pushErr, pushRes.Stderr)),
				Err: pushErr,
			}
		}
		report.Pushed = true
	}

	report.OK = true
	report.Action = "committed"
	return report, nil
}
