package delivery

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

// BranchStartOptions configures StartBranch (`stewardkit branch start`).
type BranchStartOptions struct {
	Name        string
	BaseRef     *string
	DryRun      bool
	HomeDir     string
	Env         map[string]string
	Platform    string
	DiskUsageFn doctor.DiskUsageFunc
}

// BranchStartReport is the structured result returned by StartBranch.
type BranchStartReport struct {
	OK          bool                 `json:"ok"`
	Mode        string               `json:"mode"`
	Repo        string               `json:"repo"`
	GitToplevel string               `json:"git_toplevel"`
	Branch      string               `json:"branch"`
	BaseRef     string               `json:"base_ref"`
	BaseSHA     string               `json:"base_sha"`
	HeadSHA     string               `json:"head_sha"`
	DryRun      bool                 `json:"dry_run"`
	Action      string               `json:"action"`
	Checks      []checks.CheckResult `json:"checks"`
}

// RedactedCopy returns a deep, non-mutating copy of BranchStartReport with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r BranchStartReport) RedactedCopy() BranchStartReport {
	return BranchStartReport{
		OK:          r.OK,
		Mode:        prescreens.RedactSecretsInText(r.Mode),
		Repo:        prescreens.RedactSecretsInText(r.Repo),
		GitToplevel: prescreens.RedactSecretsInText(r.GitToplevel),
		Branch:      prescreens.RedactSecretsInText(r.Branch),
		BaseRef:     prescreens.RedactSecretsInText(r.BaseRef),
		BaseSHA:     prescreens.RedactSecretsInText(r.BaseSHA),
		HeadSHA:     prescreens.RedactSecretsInText(r.HeadSHA),
		DryRun:      r.DryRun,
		Action:      prescreens.RedactSecretsInText(r.Action),
		Checks:      prescreens.RedactCheckResults(r.Checks),
	}
}

// MarshalJSON serializes BranchStartReport with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r BranchStartReport) MarshalJSON() ([]byte, error) {
	type branchStartReportAlias BranchStartReport
	return prescreens.MarshalJSONNoEscape(branchStartReportAlias(r.RedactedCopy()))
}

type workflowGitContext struct {
	ctx             context.Context
	root            string
	cfg             *config.Config
	gitToplevel     string
	repoSubpath     string
	caseInsensitive bool
}

func wrapDeliveryPathErr(prefix, rawPath string, err error) error {
	return &DeliveryError{
		Msg: fmt.Sprintf("%s %q: %s", prefix, prescreens.RedactSecretsInText(rawPath), prescreens.RedactSecretsInText(err.Error())),
		Err: err,
	}
}

func relPathWithinBase(base, target string) (string, bool, error) {
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false, err
	}
	return rel, true, nil
}

func loadWorkflowRepoConfig(
	ctx context.Context,
	repoDir, homeDir string,
	env map[string]string,
	platform string,
) (context.Context, string, *config.Config, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := resolveDeliveryRepoRoot(repoDir)
	if err != nil {
		return ctx, "", nil, err
	}
	resolvedHome, err := resolveDeliveryHomeDir(homeDir)
	if err != nil {
		return ctx, "", nil, err
	}
	resolvedCfg, err := config.ResolveWithSources(ctx, root, config.LoadOptions{
		HomeDir:  resolvedHome,
		Env:      env,
		Platform: platform,
	})
	if err != nil {
		return ctx, "", nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return ctx, "", nil, &DeliveryError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	return ctx, root, cfg, nil
}

func resolveWorkflowGitToplevel(ctx context.Context, root string) (gitToplevel, repoSubpath string, caseInsensitive bool, err error) {
	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil || strings.TrimSpace(topRes.Stdout) == "" {
		return "", "", false, &DeliveryError{Msg: "not a git repository", Err: topErr}
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	gitToplevel, err = fsutil.ResolvePathStrictCycles(toplevelStr)
	if err != nil {
		return "", "", false, wrapDeliveryPathErr("unable to resolve git toplevel", toplevelStr, err)
	}
	relSub, ok, relErr := relPathWithinBase(gitToplevel, root)
	if !ok {
		return "", "", false, &DeliveryError{
			Msg: fmt.Sprintf("repository path %q is outside git worktree %q", prescreens.RedactSecretsInText(root), prescreens.RedactSecretsInText(gitToplevel)),
			Err: relErr,
		}
	}
	if relSub != "." {
		repoSubpath = filepath.ToSlash(relSub)
	}
	caseInsensitive = checkbar.IsGitIgnorecase(ctx, gitToplevel)
	return gitToplevel, repoSubpath, caseInsensitive, nil
}

func resolveWorkflowGitContext(
	ctx context.Context,
	repoDir, homeDir string,
	env map[string]string,
	platform string,
) (workflowGitContext, error) {
	ctx, root, cfg, err := loadWorkflowRepoConfig(ctx, repoDir, homeDir, env, platform)
	if err != nil {
		return workflowGitContext{}, err
	}
	gitToplevel, repoSubpath, caseInsensitive, err := resolveWorkflowGitToplevel(ctx, root)
	if err != nil {
		return workflowGitContext{}, err
	}
	return workflowGitContext{
		ctx:             ctx,
		root:            root,
		cfg:             cfg,
		gitToplevel:     gitToplevel,
		repoSubpath:     repoSubpath,
		caseInsensitive: caseInsensitive,
	}, nil
}

func resolveHeadCommitSHA(ctx context.Context, gitToplevel, errPrefix string) (string, error) {
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || !oidHexRE.MatchString(headSHA) {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("%s: %s", errPrefix, gitutil.FormatGitErrDetail(headErr, headRes.Stderr)),
			Err: headErr,
		}
	}
	return headSHA, nil
}

func gitScopeForSubpath(repoSubpath string, caseInsensitive bool) string {
	if repoSubpath == "" {
		return "."
	}
	if caseInsensitive {
		return ":(icase,literal)" + repoSubpath
	}
	return ":(literal)" + repoSubpath
}

func gitRemoteExists(ctx context.Context, gitToplevel, remote string) bool {
	_, err := gitutil.RunGit(ctx, gitToplevel, "remote", "get-url", remote)
	return err == nil
}

func gitLocalRefExists(ctx context.Context, gitToplevel, fullRef string) bool {
	_, err := gitutil.RunGit(ctx, gitToplevel, "show-ref", "--verify", "--quiet", fullRef)
	return err == nil
}

func gitRemoteHeadExists(ctx context.Context, gitToplevel, remote, branch string) bool {
	res, err := gitutil.RunGit(ctx, gitToplevel, "ls-remote", "--heads", remote, "refs/heads/"+branch)
	return err == nil && strings.TrimSpace(res.Stdout) != ""
}

func branchNamesEqual(a, b string, caseInsensitive bool) bool {
	if a == "" || b == "" {
		return false
	}
	if caseInsensitive {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func normalizeValidatedBranchRef(ctx context.Context, gitToplevel, ref, label string) (string, error) {
	norm, err := gitutil.NormalizeBaseBranchName(ctx, gitToplevel, ref)
	if err != nil || norm == "" {
		detail := "empty normalized branch name"
		if err != nil {
			detail = compactErrorText(err.Error(), 160)
		}
		return "", &DeliveryError{
			Msg: fmt.Sprintf("invalid %s %q: %s", label, prescreens.RedactSecretsInText(ref), detail),
			Err: err,
		}
	}
	if verr := gitutil.ValidateGitRef(norm); verr != nil {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("invalid normalized %s %q: %s", label, prescreens.RedactSecretsInText(norm), compactErrorText(verr.Error(), 160)),
			Err: verr,
		}
	}
	return norm, nil
}

func isReservedStartBranchName(name, defaultBranch, normalizedDefault, baseRef, normalizedBase string, caseInsensitive bool) bool {
	if strings.EqualFold(name, "HEAD") {
		return true
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "refs/") || strings.HasPrefix(lower, "origin/") {
		return true
	}
	for _, reserved := range []string{"main", "master", "release/next", defaultBranch, normalizedDefault, baseRef, normalizedBase} {
		if branchNamesEqual(name, reserved, caseInsensitive) {
			return true
		}
	}
	return false
}

func checkStartBranchName(
	ctx context.Context,
	gitToplevel, rawName, defaultBranch, normalizedDefault, baseRef, normalizedBase string,
	caseInsensitive bool,
) (string, checks.CheckResult) {
	name := strings.TrimSpace(rawName)
	if name == "" {
		return "", checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: "branch name must be non-empty",
		}
	}
	if name == "@" || strings.Contains(name, "@{") {
		return name, checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("invalid branch name %q: reflog/revision syntax is not allowed", prescreens.RedactSecretsInText(name)),
		}
	}
	if err := gitutil.ValidateGitRef(name); err != nil {
		return name, checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("invalid branch name: %s", compactErrorText(err.Error(), 160)),
		}
	}
	if isReservedStartBranchName(name, defaultBranch, normalizedDefault, baseRef, normalizedBase, caseInsensitive) {
		return name, checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("branch name %q is reserved; choose a feature branch name", prescreens.RedactSecretsInText(name)),
		}
	}
	if fmtRes, fmtErr := gitutil.RunGit(ctx, gitToplevel, "check-ref-format", "refs/heads/"+name); fmtErr != nil {
		return name, checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("git rejected branch name %q: %s", prescreens.RedactSecretsInText(name), gitutil.FormatGitErrDetail(fmtErr, fmtRes.Stderr)),
		}
	}
	if gitLocalRefExists(ctx, gitToplevel, "refs/heads/"+name) {
		return name, checks.CheckResult{
			Name:   "branch_name",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("local branch %q already exists", prescreens.RedactSecretsInText(name)),
		}
	}
	return name, checks.CheckResult{
		Name:   "branch_name",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("branch name '%s' is valid and available", prescreens.RedactSecretsInText(name)),
	}
}

func checkStartBaseRef(ctx context.Context, gitToplevel, baseRef string) (string, checks.CheckResult) {
	baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", baseRef+"^{commit}")
	baseSHA := strings.TrimSpace(baseRes.Stdout)
	if baseErr != nil || !oidHexRE.MatchString(baseSHA) {
		return "", checks.CheckResult{
			Name:   "base_ref",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("base ref %q could not be resolved to a commit", prescreens.RedactSecretsInText(baseRef)),
		}
	}
	return baseSHA, checks.CheckResult{
		Name:   "base_ref",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("resolved '%s' (%s)", prescreens.RedactSecretsInText(baseRef), shortOID(baseSHA)),
	}
}

func checkStartRepoSync(ctx context.Context, root string, cfg *config.Config) checks.CheckResult {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "not applicable (global mode)",
		}
	}
	drifted, warnings := installer.CheckSyncDrift(ctx, root, cfg)
	if len(drifted) == 0 && len(warnings) == 0 {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "managed instruction files are in sync",
		}
	}
	if len(drifted) > 0 {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("managed instruction file(s) drifted (%s) — run 'stewardkit sync'", strings.Join(prescreens.RedactStringSlice(drifted), ", ")),
		}
	}
	return checks.CheckResult{
		Name:   "repo_sync",
		Status: checks.StatusFail,
		Detail: strings.Join(prescreens.RedactStringSlice(warnings), "; "),
	}
}

func collectStartBranchChecks(
	wf workflowGitContext,
	opts BranchStartOptions,
	baseRef, normalizedBase, normalizedDefault string,
) (branchName, baseSHA string, checkList []checks.CheckResult, err error) {
	checkList = make([]checks.CheckResult, 0, 6)
	var nameCheck, baseCheck checks.CheckResult
	branchName, nameCheck = checkStartBranchName(wf.ctx, wf.gitToplevel, opts.Name, wf.cfg.Git.DefaultBranch, normalizedDefault, baseRef, normalizedBase, wf.caseInsensitive)
	baseSHA, baseCheck = checkStartBaseRef(wf.ctx, wf.gitToplevel, baseRef)
	checkList = append(checkList, nameCheck, baseCheck)

	scope := gitScopeForSubpath(wf.repoSubpath, wf.caseInsensitive)
	statusOut, statusErr := checkbar.RunPorcelainStatusZ(wf.ctx, wf.gitToplevel, scope, "normal")
	if statusErr != nil {
		return "", "", nil, &DeliveryError{Msg: statusErr.Error(), Err: statusErr}
	}
	dirtyFiles := parsePorcelainZ(statusOut, wf.repoSubpath, wf.caseInsensitive)
	checkList = append(checkList,
		checkDeliveryWorkingTree(len(dirtyFiles) > 0, dirtyFiles),
		doctor.CheckGitHygiene(wf.ctx, wf.root, wf.cfg),
		checkStartRepoSync(wf.ctx, wf.root, wf.cfg),
		doctor.CheckDiskSpaceWithOptions(wf.root, wf.cfg, nil, opts.DiskUsageFn),
	)
	return branchName, baseSHA, checkList, nil
}

// StartBranch runs preflight checks and creates a clean feature branch off the
// configured default branch (or explicit BaseRef) without tracking upstream.
func StartBranch(ctx context.Context, repoDir string, opts BranchStartOptions) (BranchStartReport, error) {
	wf, err := resolveWorkflowGitContext(ctx, repoDir, opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return BranchStartReport{}, err
	}
	rawBase := wf.cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		rawBase = *opts.BaseRef
	}
	baseRef, err := validateDeliveryGitRef(rawBase, "base ref")
	if err != nil {
		return BranchStartReport{}, err
	}
	normalizedBase, err := normalizeValidatedBranchRef(wf.ctx, wf.gitToplevel, baseRef, "base ref")
	if err != nil {
		return BranchStartReport{}, err
	}
	normalizedDefault := wf.cfg.Git.DefaultBranch
	if wf.cfg.Git.DefaultBranch != "" {
		if normDef, defErr := normalizeValidatedBranchRef(wf.ctx, wf.gitToplevel, wf.cfg.Git.DefaultBranch, "default branch"); defErr == nil {
			normalizedDefault = normDef
		}
	}

	branchName, baseSHA, checkList, err := collectStartBranchChecks(wf, opts, baseRef, normalizedBase, normalizedDefault)
	if err != nil {
		return BranchStartReport{}, err
	}
	report := BranchStartReport{
		Mode: wf.cfg.Mode, Repo: wf.root, GitToplevel: wf.gitToplevel,
		Branch: branchName, BaseRef: baseRef, BaseSHA: baseSHA,
		DryRun: opts.DryRun, Checks: checkList,
	}
	if checks.HasFailures(checkList) {
		report.OK = false
		report.Action = "blocked"
		return report, nil
	}
	if opts.DryRun {
		report.OK = true
		report.Action = "would-create"
		return report, nil
	}
	if swRes, swErr := gitutil.RunGit(wf.ctx, wf.gitToplevel, "switch", "--no-track", "-c", branchName, baseRef); swErr != nil {
		return BranchStartReport{}, &DeliveryError{
			Msg: fmt.Sprintf("unable to create branch %q from %q: %s", prescreens.RedactSecretsInText(branchName), prescreens.RedactSecretsInText(baseRef), gitutil.FormatGitErrDetail(swErr, swRes.Stderr)),
			Err: swErr,
		}
	}
	headSHA, err := resolveHeadCommitSHA(wf.ctx, wf.gitToplevel, "unable to verify new HEAD after branch creation")
	if err != nil {
		return BranchStartReport{}, err
	}
	report.OK = true
	report.HeadSHA = headSHA
	report.Action = "created"
	return report, nil
}
