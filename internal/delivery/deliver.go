package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const maxDeliverBodyFileBytes int64 = 1 << 20 // 1 MiB

// DeliverOptions configures RunDeliver (`stewardkit deliver`).
type DeliverOptions struct {
	BaseRef        *string
	Title          string
	BodyFile       string
	Draft          bool
	Labels         []string
	Merge          bool
	AllowProtected bool
	SkipCleanup    bool
	DryRun         bool
	HomeDir        string
	Env            map[string]string
	Platform       string
	DiskUsageFn    doctor.DiskUsageFunc
	GhRunner       GhRunner
}

// DeliverReport is the structured result returned by RunDeliver.
type DeliverReport struct {
	OK            bool                 `json:"ok"`
	Mode          string               `json:"mode"`
	Repo          string               `json:"repo"`
	GitToplevel   string               `json:"git_toplevel"`
	Branch        string               `json:"branch"`
	BaseRef       string               `json:"base_ref"`
	DeliveryMode  string               `json:"delivery_mode"`
	MergeStrategy string               `json:"merge_strategy"`
	PushPolicy    string               `json:"push_policy"`
	HeadSHA       string               `json:"head_sha"`
	DryRun        bool                 `json:"dry_run"`
	Action        string               `json:"action"`
	PRNumber      *int                 `json:"pr_number"`
	PRURL         string               `json:"pr_url"`
	PRState       *string              `json:"pr_state"`
	Pushed        bool                 `json:"pushed"`
	CleanedUp     bool                 `json:"cleaned_up"`
	PlannedSteps  []string             `json:"planned_steps"`
	ExecutedSteps []string             `json:"executed_steps"`
	Checks        []checks.CheckResult `json:"checks"`
	Warnings      []string             `json:"warnings"`
}

// RedactedCopy returns a deep, non-mutating copy of DeliverReport with
// guaranteed non-nil slices and defense-in-depth secret redaction.
func (r DeliverReport) RedactedCopy() DeliverReport {
	return DeliverReport{
		OK:            r.OK,
		Mode:          prescreens.RedactSecretsInText(r.Mode),
		Repo:          prescreens.RedactSecretsInText(r.Repo),
		GitToplevel:   prescreens.RedactSecretsInText(r.GitToplevel),
		Branch:        prescreens.RedactSecretsInText(r.Branch),
		BaseRef:       prescreens.RedactSecretsInText(r.BaseRef),
		DeliveryMode:  prescreens.RedactSecretsInText(r.DeliveryMode),
		MergeStrategy: prescreens.RedactSecretsInText(r.MergeStrategy),
		PushPolicy:    prescreens.RedactSecretsInText(r.PushPolicy),
		HeadSHA:       prescreens.RedactSecretsInText(r.HeadSHA),
		DryRun:        r.DryRun,
		Action:        prescreens.RedactSecretsInText(r.Action),
		PRNumber:      cloneIntPtr(r.PRNumber),
		PRURL:         prescreens.RedactSecretsInText(r.PRURL),
		PRState:       prescreens.RedactStringPtr(r.PRState),
		Pushed:        r.Pushed,
		CleanedUp:     r.CleanedUp,
		PlannedSteps:  prescreens.RedactStringSlice(r.PlannedSteps),
		ExecutedSteps: prescreens.RedactStringSlice(r.ExecutedSteps),
		Checks:        prescreens.RedactCheckResults(r.Checks),
		Warnings:      prescreens.RedactStringSlice(r.Warnings),
	}
}

// MarshalJSON serializes DeliverReport with SetEscapeHTML(false),
// guaranteed non-nil slices, and defense-in-depth secret redaction.
func (r DeliverReport) MarshalJSON() ([]byte, error) {
	type deliverReportAlias DeliverReport
	return prescreens.MarshalJSONNoEscape(deliverReportAlias(r.RedactedCopy()))
}

func validateDeliverInputs(opts DeliverOptions, root string) (cleanLabels []string, cleanTitle, resolvedBodyFile string, err error) {
	if strings.IndexByte(opts.Title, 0) >= 0 {
		return nil, "", "", &DeliveryError{Msg: "PR title must not contain NUL bytes"}
	}
	for _, r := range opts.Title {
		if unicode.IsControl(r) {
			return nil, "", "", &DeliveryError{Msg: "PR title must not contain control characters"}
		}
	}
	cleanTitle = strings.TrimSpace(opts.Title)

	cleanLabels = make([]string, 0, len(opts.Labels))
	for _, raw := range opts.Labels {
		lbl := strings.TrimSpace(raw)
		if lbl == "" {
			return nil, "", "", &DeliveryError{Msg: "PR label must be non-empty"}
		}
		if strings.HasPrefix(lbl, "-") {
			return nil, "", "", &DeliveryError{
				Msg: fmt.Sprintf("PR label %q must not start with '-'", prescreens.RedactSecretsInText(lbl)),
			}
		}
		for _, r := range lbl {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return nil, "", "", &DeliveryError{
					Msg: fmt.Sprintf("PR label %q must not contain whitespace or control characters", prescreens.RedactSecretsInText(lbl)),
				}
			}
		}
		cleanLabels = append(cleanLabels, lbl)
	}

	if rawBody := strings.TrimSpace(opts.BodyFile); rawBody != "" {
		resolvedBodyFile, err = validateDeliverBodyFile(rawBody, root)
		if err != nil {
			return nil, "", "", err
		}
	}
	return cleanLabels, cleanTitle, resolvedBodyFile, nil
}

func validateDeliverBodyFile(rawBody, root string) (string, error) {
	if strings.IndexByte(rawBody, 0) >= 0 {
		return "", &DeliveryError{Msg: "body file path must not contain NUL bytes"}
	}
	expanded, err := config.ExpandUser(rawBody)
	if err != nil {
		return "", wrapDeliveryPathErr("invalid body file path", rawBody, err)
	}
	candidate := expanded
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(candidate); err != nil {
		return "", wrapDeliveryPathErr("invalid body file path", rawBody, err)
	}
	info, lerr := os.Lstat(candidate)
	if lerr != nil {
		return "", wrapDeliveryPathErr("unable to inspect body file", rawBody, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("body file %q must be a regular non-symlink file", prescreens.RedactSecretsInText(rawBody)),
		}
	}
	parentDir := filepath.Dir(candidate)
	leaf := filepath.Base(candidate)
	resolvedParent, perr := fsutil.ResolveDirStrictCycles(parentDir)
	if perr != nil {
		return "", wrapDeliveryPathErr("unable to resolve body file directory", rawBody, perr)
	}
	rootHandle, oerr := os.OpenRoot(resolvedParent)
	if oerr != nil {
		return "", wrapDeliveryPathErr("unable to open body file directory", rawBody, oerr)
	}
	defer rootHandle.Close()
	if _, rerr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, leaf, rawBody, maxDeliverBodyFileBytes); rerr != nil {
		return "", wrapDeliveryPathErr("unable to read body file", rawBody, rerr)
	}
	return filepath.Join(resolvedParent, leaf), nil
}

func runGhChecked(ctx context.Context, runner GhRunner, cmd []string, cwd, actionLabel string) (*GhResult, error) {
	proc, err := runner(ctx, cmd, cwd)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, &DeliveryError{Msg: fmt.Sprintf("%s timed out after %ds", actionLabel, int(GhTimeout.Seconds())), Err: err}
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
			return nil, &DeliveryError{Msg: fmt.Sprintf("gh CLI not installed — cannot run %s", actionLabel), Err: err}
		}
		return nil, &DeliveryError{Msg: fmt.Sprintf("unable to run %s: %s", actionLabel, compactErrorText(err.Error(), 180)), Err: err}
	}
	if proc == nil {
		return nil, &DeliveryError{Msg: fmt.Sprintf("gh CLI not installed — cannot run %s", actionLabel)}
	}
	return proc, nil
}

func runGhExpectSuccess(ctx context.Context, runner GhRunner, cmd []string, cwd, actionLabel string) (*GhResult, error) {
	proc, err := runGhChecked(ctx, runner, cmd, cwd, actionLabel)
	if err != nil {
		return nil, err
	}
	if proc.ExitCode != 0 {
		combined := strings.TrimSpace(proc.Stderr + "\n" + proc.Stdout)
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("%s failed (exit %d): %s", actionLabel, proc.ExitCode, compactErrorText(combined, 180)),
		}
	}
	return proc, nil
}

func appendWIPCleanupPlannedSteps(planned *[]string, branch string, hasRemoteWIP, hasLocalWIP, skipCleanup bool) {
	if hasRemoteWIP {
		*planned = append(*planned, "git push origin --delete wip/"+branch)
	}
	if hasLocalWIP {
		*planned = append(*planned, "git branch -D wip/"+branch)
	}
	if !skipCleanup {
		*planned = append(*planned, "stewardkit cleanup")
	}
}

type viewedPRInfo struct {
	open    bool
	number  *int
	url     string
	state   *string
	baseRef string
}

func inspectExistingOpenPR(ctx context.Context, runner GhRunner, cwd string) (viewedPRInfo, error) {
	cmd := []string{"gh", "pr", "view", "--json", "number,url,state,baseRefName,headRefOid"}
	proc, err := runGhChecked(ctx, runner, cmd, cwd, "gh pr view")
	if err != nil {
		return viewedPRInfo{}, err
	}
	if proc.ExitCode != 0 {
		combined := strings.TrimSpace(proc.Stderr + "\n" + proc.Stdout)
		if combined == "" || strings.Contains(strings.ToLower(combined), "no pull requests found") {
			return viewedPRInfo{}, nil
		}
		return viewedPRInfo{}, &DeliveryError{
			Msg: fmt.Sprintf("gh pr view failed (exit %d): %s", proc.ExitCode, compactErrorText(combined, 180)),
		}
	}
	if strings.TrimSpace(proc.Stdout) == "" {
		return viewedPRInfo{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(proc.Stdout))
	dec.UseNumber()
	var payload map[string]any
	if jerr := dec.Decode(&payload); jerr != nil {
		return viewedPRInfo{}, &DeliveryError{
			Msg: fmt.Sprintf("gh pr view returned invalid JSON: %s", compactErrorText(jerr.Error(), 180)),
			Err: jerr,
		}
	}
	state := parseJSONNonEmptyString(payload["state"])
	if state == nil || !strings.EqualFold(*state, "OPEN") {
		return viewedPRInfo{}, nil
	}
	return viewedPRInfo{
		open:    true,
		number:  parseJSONExactInt(payload["number"]),
		url:     strings.TrimSpace(jsonAnyToString(payload["url"])),
		state:   state,
		baseRef: strings.TrimSpace(jsonAnyToString(payload["baseRefName"])),
	}, nil
}

func parsePRURLAndNumber(stdout string) (url string, num *int) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://") {
			url = line
			break
		}
	}
	if url == "" && len(lines) > 0 {
		url = strings.TrimSpace(lines[len(lines)-1])
	}
	if idx := strings.LastIndex(url, "/pull/"); idx >= 0 {
		tail := strings.Trim(url[idx+len("/pull/"):], "/")
		if slash := strings.IndexByte(tail, '/'); slash >= 0 {
			tail = tail[:slash]
		}
		if n, err := strconv.Atoi(tail); err == nil && n > 0 {
			num = &n
		}
	}
	return url, num
}

func deleteWIPBranchIfPresent(
	ctx context.Context,
	gitToplevel, branch string,
	hasRemoteWIP, hasLocalWIP bool,
	executed *[]string,
	warnings *[]string,
) {
	wipBranch := "wip/" + branch
	if hasRemoteWIP {
		res, err := gitutil.RunGit(ctx, gitToplevel, "push", "origin", "--delete", wipBranch)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("unable to delete remote %s: %s", prescreens.RedactSecretsInText(wipBranch), gitutil.FormatGitErrDetail(err, res.Stderr)))
		} else {
			*executed = append(*executed, "git push origin --delete "+wipBranch)
		}
	}
	if hasLocalWIP {
		res, err := gitutil.RunGit(ctx, gitToplevel, "branch", "-D", wipBranch)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("unable to delete local %s: %s", prescreens.RedactSecretsInText(wipBranch), gitutil.FormatGitErrDetail(err, res.Stderr)))
		} else {
			*executed = append(*executed, "git branch -D "+wipBranch)
		}
	}
}

func runPostDeliverCleanup(ctx context.Context, root string, opts DeliverOptions, executed, warnings *[]string) bool {
	if opts.SkipCleanup {
		return false
	}
	if _, err := RunCleanup(ctx, root, CleanupOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}); err != nil {
		*warnings = append(*warnings, fmt.Sprintf("post-delivery cleanup warning: %s", compactErrorText(err.Error(), 180)))
		return false
	}
	*executed = append(*executed, "stewardkit cleanup")
	return true
}

func deliverPullRequestMerge(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	runner GhRunner,
	opts DeliverOptions,
) (DeliverReport, error) {
	if delRep.PRNumber == nil {
		return DeliverReport{}, &DeliveryError{Msg: "no open PR number found to merge"}
	}
	var mergeFlag string
	switch delRep.MergeStrategy {
	case "squash":
		mergeFlag = "--squash"
	case "no-ff":
		mergeFlag = "--merge"
	case "ff-only":
		return DeliverReport{}, &DeliveryError{
			Msg: "GitHub PR merge does not support strict --ff-only; set git.merge_strategy to 'squash' or 'no-ff', or merge locally under delivery_mode = 'direct-merge'",
		}
	default:
		return DeliverReport{}, &DeliveryError{
			Msg: fmt.Sprintf("unsupported merge_strategy %q for pull-request merge", prescreens.RedactSecretsInText(delRep.MergeStrategy)),
		}
	}

	prNumStr := strconv.Itoa(*delRep.PRNumber)
	mergeStep := fmt.Sprintf("gh pr merge #%d %s --delete-branch", *delRep.PRNumber, mergeFlag)
	report.PlannedSteps = append(report.PlannedSteps, mergeStep)
	if !opts.SkipCleanup {
		report.PlannedSteps = append(report.PlannedSteps, "stewardkit cleanup")
	}
	if opts.DryRun {
		report.OK = true
		report.Action = "would-merge-pr"
		return report, nil
	}

	if _, err := runGhExpectSuccess(ctx, runner, []string{"gh", "pr", "merge", prNumStr, mergeFlag, "--delete-branch"}, delRep.RepoRoot, "gh pr merge"); err != nil {
		return DeliverReport{}, err
	}
	report.ExecutedSteps = append(report.ExecutedSteps, mergeStep)
	mergedState := "MERGED"
	report.PRState = &mergedState
	report.CleanedUp = runPostDeliverCleanup(ctx, delRep.RepoRoot, opts, &report.ExecutedSteps, &report.Warnings)
	report.OK = true
	report.Action = "pr-merged"
	return report, nil
}

func deliverPullRequestCreateOrUpdate(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	normalizedBase, headSHA, cleanTitle, resolvedBodyFile string,
	cleanLabels []string,
	runner GhRunner,
	opts DeliverOptions,
) (DeliverReport, error) {
	remRes, remErr := gitutil.RunGit(ctx, delRep.GitToplevel, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/"+delRep.Branch+"^{commit}")
	needPush := remErr != nil || !strings.EqualFold(strings.TrimSpace(remRes.Stdout), headSHA)

	title := cleanTitle
	if title == "" {
		logRes, logErr := gitutil.RunGit(ctx, delRep.GitToplevel, "log", "-1", "--format=%s", "HEAD")
		if logErr == nil {
			title = strings.TrimSpace(logRes.Stdout)
		}
		if title == "" {
			title = delRep.Branch
		}
	}

	existingPR, err := inspectExistingOpenPR(ctx, runner, delRep.RepoRoot)
	if err != nil {
		return DeliverReport{}, err
	}
	if existingPR.open && existingPR.baseRef != "" && existingPR.baseRef != normalizedBase {
		return DeliverReport{}, &DeliveryError{
			Msg: fmt.Sprintf("existing open PR targets base branch '%s' instead of '%s'", prescreens.RedactSecretsInText(existingPR.baseRef), prescreens.RedactSecretsInText(normalizedBase)),
		}
	}
	if existingPR.open {
		report.PRNumber = existingPR.number
		report.PRURL = existingPR.url
		report.PRState = existingPR.state
	}

	hasRemoteWIP := gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", "wip/"+delRep.Branch)
	hasLocalWIP := gitLocalRefExists(ctx, delRep.GitToplevel, "refs/heads/wip/"+delRep.Branch)

	if needPush {
		report.PlannedSteps = append(report.PlannedSteps, "git push -u origin "+delRep.Branch)
	}
	var createArgs []string
	if !existingPR.open {
		createArgs = []string{"gh", "pr", "create", "--base", normalizedBase, "--head", delRep.Branch, "--title", title}
		if resolvedBodyFile != "" {
			createArgs = append(createArgs, "--body-file", resolvedBodyFile)
		} else {
			createArgs = append(createArgs, "--body", fmt.Sprintf("Automated delivery from `%s` targeting `%s`.", delRep.Branch, normalizedBase))
		}
		if opts.Draft {
			createArgs = append(createArgs, "--draft")
		}
		for _, lbl := range cleanLabels {
			createArgs = append(createArgs, "--label", lbl)
		}
		report.PlannedSteps = append(report.PlannedSteps, fmt.Sprintf("gh pr create --base %s --head %s", normalizedBase, delRep.Branch))
	}
	appendWIPCleanupPlannedSteps(&report.PlannedSteps, delRep.Branch, hasRemoteWIP, hasLocalWIP, opts.SkipCleanup)

	if opts.DryRun {
		report.OK = true
		if existingPR.open {
			report.Action = "would-update-pr"
		} else {
			report.Action = "would-create-pr"
		}
		return report, nil
	}

	if needPush {
		pushRes, pushErr := gitutil.RunGit(ctx, delRep.GitToplevel, "push", "-u", "origin", delRep.Branch)
		if pushErr != nil {
			return DeliverReport{}, &DeliveryError{
				Msg: fmt.Sprintf("git push failed: %s", gitutil.FormatGitErrDetail(pushErr, pushRes.Stderr)),
				Err: pushErr,
			}
		}
		report.Pushed = true
		report.ExecutedSteps = append(report.ExecutedSteps, "git push -u origin "+delRep.Branch)
	}

	if !existingPR.open {
		proc, cerr := runGhExpectSuccess(ctx, runner, createArgs, delRep.RepoRoot, "gh pr create")
		if cerr != nil {
			return DeliverReport{}, cerr
		}
		report.ExecutedSteps = append(report.ExecutedSteps, fmt.Sprintf("gh pr create --base %s --head %s", normalizedBase, delRep.Branch))
		prURL, prNum := parsePRURLAndNumber(proc.Stdout)
		report.PRURL = prURL
		report.PRNumber = prNum
		if report.PRNumber == nil || report.PRURL == "" {
			if viewed, verr := inspectExistingOpenPR(ctx, runner, delRep.RepoRoot); verr == nil && viewed.open {
				if report.PRNumber == nil {
					report.PRNumber = viewed.number
				}
				if report.PRURL == "" {
					report.PRURL = viewed.url
				}
			}
		}
		openState := "OPEN"
		report.PRState = &openState
	}

	deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, hasRemoteWIP, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
	report.CleanedUp = runPostDeliverCleanup(ctx, delRep.RepoRoot, opts, &report.ExecutedSteps, &report.Warnings)
	report.OK = true
	if existingPR.open {
		report.Action = "pr-updated"
	} else {
		report.Action = "pr-created"
	}
	return report, nil
}

func deliverDirectMerge(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	normalizedBase, cleanTitle string,
	hasOrigin bool,
	opts DeliverOptions,
) (DeliverReport, error) {
	if !gitLocalRefExists(ctx, delRep.GitToplevel, "refs/heads/"+normalizedBase) {
		return DeliverReport{}, &DeliveryError{
			Msg: fmt.Sprintf("local base branch '%s' does not exist — fetch or create it before direct-merge", prescreens.RedactSecretsInText(normalizedBase)),
		}
	}

	squashMsg := cleanTitle
	if squashMsg == "" {
		if logRes, logErr := gitutil.RunGit(ctx, delRep.GitToplevel, "log", "-1", "--format=%s", "HEAD"); logErr == nil {
			squashMsg = strings.TrimSpace(logRes.Stdout)
		}
		if squashMsg == "" {
			squashMsg = fmt.Sprintf("Merge branch '%s'", delRep.Branch)
		}
	}

	hasOriginBase := hasOrigin && gitLocalRefExists(ctx, delRep.GitToplevel, "refs/remotes/origin/"+normalizedBase)
	hasRemoteBranch := hasOrigin && gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", delRep.Branch)
	hasRemoteWIP := hasOrigin && gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", "wip/"+delRep.Branch)
	hasLocalWIP := gitLocalRefExists(ctx, delRep.GitToplevel, "refs/heads/wip/"+delRep.Branch)

	report.PlannedSteps = append(report.PlannedSteps, "git switch "+normalizedBase)
	if hasOriginBase {
		report.PlannedSteps = append(report.PlannedSteps, "git pull --ff-only origin "+normalizedBase)
	}
	switch delRep.MergeStrategy {
	case "no-ff":
		report.PlannedSteps = append(report.PlannedSteps, "git merge --no-ff "+delRep.Branch, "git branch -d "+delRep.Branch)
	case "ff-only":
		report.PlannedSteps = append(report.PlannedSteps, "git merge --ff-only "+delRep.Branch, "git branch -d "+delRep.Branch)
	case "squash":
		report.PlannedSteps = append(report.PlannedSteps, "git merge --squash "+delRep.Branch, "git commit -m "+squashMsg, "git branch -D "+delRep.Branch)
	default:
		return DeliverReport{}, &DeliveryError{
			Msg: fmt.Sprintf("unsupported merge_strategy %q for direct-merge", prescreens.RedactSecretsInText(delRep.MergeStrategy)),
		}
	}
	if hasOrigin {
		report.PlannedSteps = append(report.PlannedSteps, "git push origin "+normalizedBase)
		if hasRemoteBranch {
			report.PlannedSteps = append(report.PlannedSteps, "git push origin --delete "+delRep.Branch)
		}
	}
	appendWIPCleanupPlannedSteps(&report.PlannedSteps, delRep.Branch, hasRemoteWIP, hasLocalWIP, opts.SkipCleanup)

	if opts.DryRun {
		report.OK = true
		report.Action = "would-direct-merge"
		return report, nil
	}

	runStep := func(label string, args ...string) error {
		res, err := gitutil.RunGit(ctx, delRep.GitToplevel, args...)
		if err != nil {
			return &DeliveryError{
				Msg: fmt.Sprintf("%s failed: %s", label, gitutil.FormatGitErrDetail(err, res.Stderr)),
				Err: err,
			}
		}
		report.ExecutedSteps = append(report.ExecutedSteps, label)
		return nil
	}

	if err := runStep("git switch "+normalizedBase, "switch", normalizedBase); err != nil {
		return DeliverReport{}, err
	}
	if hasOriginBase {
		if err := runStep("git pull --ff-only origin "+normalizedBase, "pull", "--ff-only", "origin", normalizedBase); err != nil {
			return DeliverReport{}, err
		}
	}
	switch delRep.MergeStrategy {
	case "no-ff":
		if err := runStep("git merge --no-ff "+delRep.Branch, "merge", "--no-ff", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
		if err := runStep("git branch -d "+delRep.Branch, "branch", "-d", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
	case "ff-only":
		if err := runStep("git merge --ff-only "+delRep.Branch, "merge", "--ff-only", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
		if err := runStep("git branch -d "+delRep.Branch, "branch", "-d", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
	case "squash":
		if err := runStep("git merge --squash "+delRep.Branch, "merge", "--squash", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
		commitEnv := []string{"STEWARDKIT_ALLOW_DEFAULT_BRANCH=1"}
		if opts.AllowProtected {
			commitEnv = append(commitEnv, "STEWARDKIT_ALLOW_PROTECTED=1")
		}
		cRes, cErr := gitutil.RunGitWithEnv(ctx, delRep.GitToplevel, commitEnv, "commit", "-m", squashMsg)
		if cErr != nil {
			return DeliverReport{}, &DeliveryError{
				Msg: fmt.Sprintf("squash commit failed: %s", gitutil.FormatGitErrDetail(cErr, cRes.Stderr)),
				Err: cErr,
			}
		}
		report.ExecutedSteps = append(report.ExecutedSteps, "git commit -m "+squashMsg)
		if err := runStep("git branch -D "+delRep.Branch, "branch", "-D", delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
	}

	if hasOrigin {
		pushRes, pushErr := gitutil.RunGitWithEnv(ctx, delRep.GitToplevel, []string{"STEWARDKIT_ALLOW_DEFAULT_BRANCH=1"}, "push", "origin", normalizedBase)
		if pushErr != nil {
			return DeliverReport{}, &DeliveryError{
				Msg: fmt.Sprintf("git push origin %s failed: %s", normalizedBase, gitutil.FormatGitErrDetail(pushErr, pushRes.Stderr)),
				Err: pushErr,
			}
		}
		report.ExecutedSteps = append(report.ExecutedSteps, "git push origin "+normalizedBase)
		report.Pushed = true
		if hasRemoteBranch {
			res, err := gitutil.RunGit(ctx, delRep.GitToplevel, "push", "origin", "--delete", delRep.Branch)
			if err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("unable to delete remote branch %s: %s", prescreens.RedactSecretsInText(delRep.Branch), gitutil.FormatGitErrDetail(err, res.Stderr)))
			} else {
				report.ExecutedSteps = append(report.ExecutedSteps, "git push origin --delete "+delRep.Branch)
			}
		}
		deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, hasRemoteWIP, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
	} else {
		deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, false, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
	}

	report.CleanedUp = runPostDeliverCleanup(ctx, delRep.RepoRoot, opts, &report.ExecutedSteps, &report.Warnings)
	report.OK = true
	report.Action = "direct-merged"
	return report, nil
}

// RunDeliver executes guarded delivery (`pull-request` create/update/merge or
// `direct-merge` squash/no-ff/ff-only) strictly after CheckDelivery clears.
func RunDeliver(ctx context.Context, repoDir string, opts DeliverOptions) (DeliverReport, error) {
	ctx, root, cfg, err := loadWorkflowRepoConfig(ctx, repoDir, opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return DeliverReport{}, err
	}

	cleanLabels, cleanTitle, resolvedBodyFile, err := validateDeliverInputs(opts, root)
	if err != nil {
		return DeliverReport{}, err
	}

	skipCI := !(cfg.Git.DeliveryMode == "pull-request" && opts.Merge)
	delRep, err := CheckDelivery(ctx, root, DeliveryOptions{
		BaseRef:        opts.BaseRef,
		SkipCI:         skipCI,
		AllowProtected: opts.AllowProtected,
		HomeDir:        opts.HomeDir,
		Env:            opts.Env,
		Platform:       opts.Platform,
		DiskUsageFn:    opts.DiskUsageFn,
		GhRunner:       opts.GhRunner,
	})
	if err != nil {
		return DeliverReport{}, err
	}

	headSHA, err := resolveHeadCommitSHA(ctx, delRep.GitToplevel, "unable to resolve HEAD commit")
	if err != nil {
		return DeliverReport{}, err
	}

	report := DeliverReport{
		Mode:          delRep.Mode,
		Repo:          delRep.RepoRoot,
		GitToplevel:   delRep.GitToplevel,
		Branch:        delRep.Branch,
		BaseRef:       delRep.BaseRef,
		DeliveryMode:  delRep.DeliveryMode,
		MergeStrategy: delRep.MergeStrategy,
		PushPolicy:    delRep.PushPolicy,
		HeadSHA:       headSHA,
		DryRun:        opts.DryRun,
		PRNumber:      delRep.PRNumber,
		PRState:       delRep.PRState,
		PlannedSteps:  []string{},
		ExecutedSteps: []string{},
		Checks:        delRep.Checks,
		Warnings:      []string{},
	}

	if !delRep.OK {
		report.OK = false
		report.Action = "blocked"
		return report, nil
	}

	normalizedBase, normErr := gitutil.NormalizeBaseBranchName(ctx, delRep.GitToplevel, delRep.BaseRef)
	if normErr != nil || normalizedBase == "" {
		normalizedBase = strings.TrimPrefix(delRep.BaseRef, "refs/heads/")
	}
	hasOrigin := gitRemoteExists(ctx, delRep.GitToplevel, "origin")

	runner := opts.GhRunner
	if runner == nil {
		runner = defaultGhRunnerWithBlocked([]string{delRep.GitToplevel})
	}

	if delRep.DeliveryMode == "pull-request" {
		if !hasOrigin {
			return DeliverReport{}, &DeliveryError{Msg: "cannot deliver via pull-request without an 'origin' git remote"}
		}
		if opts.Merge {
			return deliverPullRequestMerge(ctx, report, delRep, runner, opts)
		}
		return deliverPullRequestCreateOrUpdate(ctx, report, delRep, normalizedBase, headSHA, cleanTitle, resolvedBodyFile, cleanLabels, runner, opts)
	}
	return deliverDirectMerge(ctx, report, delRep, normalizedBase, cleanTitle, hasOrigin, opts)
}
