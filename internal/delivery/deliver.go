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

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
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

type validatedDeliverInputs struct {
	labels      []string
	title       string
	hasBodyFile bool
	bodyContent string
}

func validateDeliverLabel(raw string) (string, error) {
	lbl := strings.TrimSpace(raw)
	if lbl == "" {
		return "", &DeliveryError{Msg: "PR label must be non-empty"}
	}
	if strings.HasPrefix(lbl, "-") {
		return "", &DeliveryError{
			Msg: fmt.Sprintf("PR label %q must not start with '-'", prescreens.RedactSecretsInText(lbl)),
		}
	}
	for _, r := range lbl {
		if unicode.IsControl(r) || (r != ' ' && unicode.IsSpace(r)) {
			return "", &DeliveryError{
				Msg: fmt.Sprintf("PR label %q must not contain control characters or non-space whitespace", prescreens.RedactSecretsInText(lbl)),
			}
		}
	}
	return lbl, nil
}

func validateDeliverInputs(opts DeliverOptions, root string) (validatedDeliverInputs, error) {
	if strings.IndexByte(opts.Title, 0) >= 0 {
		return validatedDeliverInputs{}, &DeliveryError{Msg: "PR title must not contain NUL bytes"}
	}
	for _, r := range opts.Title {
		if unicode.IsControl(r) {
			return validatedDeliverInputs{}, &DeliveryError{Msg: "PR title must not contain control characters"}
		}
	}
	out := validatedDeliverInputs{
		title:  strings.TrimSpace(opts.Title),
		labels: make([]string, 0, len(opts.Labels)),
	}
	for _, raw := range opts.Labels {
		lbl, err := validateDeliverLabel(raw)
		if err != nil {
			return validatedDeliverInputs{}, err
		}
		out.labels = append(out.labels, lbl)
	}
	if rawBody := strings.TrimSpace(opts.BodyFile); rawBody != "" {
		_, content, err := validateDeliverBodyFile(rawBody, root)
		if err != nil {
			return validatedDeliverInputs{}, err
		}
		out.hasBodyFile = true
		out.bodyContent = content
	}
	return out, nil
}

func validateDeliverBodyFile(rawBody, root string) (resolvedPath, bodyContent string, err error) {
	if strings.IndexByte(rawBody, 0) >= 0 {
		return "", "", &DeliveryError{Msg: "body file path must not contain NUL bytes"}
	}
	expanded, err := config.ExpandUser(rawBody)
	if err != nil {
		return "", "", wrapDeliveryPathErr("invalid body file path", rawBody, err)
	}
	candidate := expanded
	if !fsutil.IsAnchoredPath(rawBody) && !fsutil.IsAnchoredPath(expanded) {
		candidate = fsutil.JoinPreservingRaw(root, expanded)
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(candidate); err != nil {
		return "", "", wrapDeliveryPathErr("invalid body file path", rawBody, err)
	}
	info, lerr := os.Lstat(candidate)
	if lerr != nil {
		return "", "", wrapDeliveryPathErr("unable to inspect body file", rawBody, lerr)
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", "", &DeliveryError{
			Msg: fmt.Sprintf("body file %q must be a regular non-symlink file", prescreens.RedactSecretsInText(rawBody)),
		}
	}
	resolvedParent, perr := fsutil.ResolveDirStrictCycles(filepath.Dir(candidate))
	if perr != nil {
		return "", "", wrapDeliveryPathErr("unable to resolve body file directory", rawBody, perr)
	}
	rootHandle, oerr := os.OpenRoot(resolvedParent)
	if oerr != nil {
		return "", "", wrapDeliveryPathErr("unable to open body file directory", rawBody, oerr)
	}
	defer rootHandle.Close()
	leaf := filepath.Base(candidate)
	content, rerr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, leaf, rawBody, maxDeliverBodyFileBytes)
	if rerr != nil {
		return "", "", wrapDeliveryPathErr("unable to read body file", rawBody, rerr)
	}
	return filepath.Join(resolvedParent, leaf), content, nil
}

func withDeliverBodyTempFile(bodyContent string, fn func(tmpPath string) error) error {
	f, err := os.CreateTemp("", "stewardkit-pr-body-*.md")
	if err != nil {
		return &DeliveryError{
			Msg: fmt.Sprintf("unable to create temporary PR body file: %s", prescreens.RedactSecretsInText(err.Error())),
			Err: err,
		}
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	if _, werr := f.WriteString(bodyContent); werr != nil {
		_ = f.Close()
		return &DeliveryError{
			Msg: fmt.Sprintf("unable to write temporary PR body file: %s", prescreens.RedactSecretsInText(werr.Error())),
			Err: werr,
		}
	}
	if cerr := f.Close(); cerr != nil {
		return &DeliveryError{
			Msg: fmt.Sprintf("unable to close temporary PR body file: %s", prescreens.RedactSecretsInText(cerr.Error())),
			Err: cerr,
		}
	}
	return fn(tmpPath)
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
		*planned = append(*planned, "git push origin --delete refs/heads/wip/"+branch)
	}
	if hasLocalWIP {
		*planned = append(*planned, "git branch -D -- wip/"+branch)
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
	prNum := parseJSONExactInt(payload["number"])
	if prNum == nil || *prNum <= 0 {
		return viewedPRInfo{}, &DeliveryError{Msg: "gh pr view returned malformed or non-positive PR number"}
	}
	baseRef := parseJSONNonEmptyString(payload["baseRefName"])
	if baseRef == nil {
		return viewedPRInfo{}, &DeliveryError{
			Msg: fmt.Sprintf("PR #%d returned missing/empty baseRefName payload", *prNum),
		}
	}
	return viewedPRInfo{
		open:    true,
		number:  prNum,
		url:     strings.TrimSpace(jsonAnyToString(payload["url"])),
		state:   state,
		baseRef: *baseRef,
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
	pushEnv []string,
	hasRemoteWIP, hasLocalWIP bool,
	executed *[]string,
	warnings *[]string,
) {
	wipBranch := "wip/" + branch
	if hasRemoteWIP {
		res, err := gitutil.RunGitWithEnv(ctx, gitToplevel, pushEnv, "push", "origin", "--delete", "refs/heads/"+wipBranch)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("unable to delete remote %s: %s", prescreens.RedactSecretsInText(wipBranch), gitutil.FormatGitErrDetail(err, res.Stderr)))
		} else {
			*executed = append(*executed, "git push origin --delete refs/heads/"+wipBranch)
		}
	}
	if hasLocalWIP {
		res, err := gitutil.RunGit(ctx, gitToplevel, "branch", "-D", "--", wipBranch)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("unable to delete local %s: %s", prescreens.RedactSecretsInText(wipBranch), gitutil.FormatGitErrDetail(err, res.Stderr)))
		} else {
			*executed = append(*executed, "git branch -D -- "+wipBranch)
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

func deliverPRPushEnv(baseRef, defaultBranch string, explicitBase, allowProtected bool) []string {
	env := checkpointHookEnv(allowProtected)
	if explicitBase || baseRef != defaultBranch {
		return append(env, "STEWARDKIT_BASE_REF="+baseRef)
	}
	return append(env, "STEWARDKIT_BASE_REF=")
}

func deliverDirectMergeHookEnv(allowProtected bool) []string {
	return append([]string{"STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", "STEWARDKIT_BASE_REF="}, checkpointHookEnv(allowProtected)...)
}

func resolveDeliverDefaultTitle(ctx context.Context, gitToplevel, cleanTitle, fallback string) string {
	if cleanTitle != "" {
		return cleanTitle
	}
	if logRes, logErr := gitutil.RunGit(ctx, gitToplevel, "log", "-1", "--format=%s", "HEAD"); logErr == nil {
		if s := strings.TrimSpace(logRes.Stdout); s != "" {
			return s
		}
	}
	return fallback
}

func deliverPullRequestMerge(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	runner GhRunner,
	opts DeliverOptions,
) (DeliverReport, error) {
	if delRep.PRNumber == nil || *delRep.PRNumber <= 0 {
		return DeliverReport{}, &DeliveryError{Msg: "no valid open PR number found to merge"}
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

func runGhPRCreate(
	ctx context.Context,
	runner GhRunner,
	delRep *DeliveryCheckReport,
	normalizedBase, title string,
	inputs validatedDeliverInputs,
	draft bool,
) (*GhResult, error) {
	baseArgs := []string{"gh", "pr", "create", "--base", normalizedBase, "--head", delRep.Branch, "--title", title}
	if draft {
		baseArgs = append(baseArgs, "--draft")
	}
	for _, lbl := range inputs.labels {
		baseArgs = append(baseArgs, "--label", lbl)
	}
	if !inputs.hasBodyFile {
		args := append(baseArgs, "--body", fmt.Sprintf("Automated delivery from `%s` targeting `%s`.", delRep.Branch, normalizedBase))
		return runGhExpectSuccess(ctx, runner, args, delRep.RepoRoot, "gh pr create")
	}
	var proc *GhResult
	err := withDeliverBodyTempFile(inputs.bodyContent, func(tmpPath string) error {
		args := append(baseArgs, "--body-file", tmpPath)
		var cerr error
		proc, cerr = runGhExpectSuccess(ctx, runner, args, delRep.RepoRoot, "gh pr create")
		return cerr
	})
	return proc, err
}

func runGhPREdit(
	ctx context.Context,
	runner GhRunner,
	repoRoot string,
	prNumber int,
	inputs validatedDeliverInputs,
) error {
	baseArgs := []string{"gh", "pr", "edit", strconv.Itoa(prNumber)}
	if inputs.title != "" {
		baseArgs = append(baseArgs, "--title", inputs.title)
	}
	for _, lbl := range inputs.labels {
		baseArgs = append(baseArgs, "--add-label", lbl)
	}
	if !inputs.hasBodyFile {
		_, err := runGhExpectSuccess(ctx, runner, baseArgs, repoRoot, "gh pr edit")
		return err
	}
	return withDeliverBodyTempFile(inputs.bodyContent, func(tmpPath string) error {
		args := append(baseArgs, "--body-file", tmpPath)
		_, err := runGhExpectSuccess(ctx, runner, args, repoRoot, "gh pr edit")
		return err
	})
}

func planPullRequestSteps(
	delRep *DeliveryCheckReport,
	normalizedBase string,
	existingPR viewedPRInfo,
	needPush, needsEdit, hasRemoteWIP, hasLocalWIP, skipCleanup bool,
) []string {
	planned := make([]string, 0, 6)
	if needPush {
		planned = append(planned, "git push -u origin HEAD:refs/heads/"+delRep.Branch)
	}
	if !existingPR.open {
		planned = append(planned, fmt.Sprintf("gh pr create --base %s --head %s", normalizedBase, delRep.Branch))
	} else if needsEdit && existingPR.number != nil {
		planned = append(planned, fmt.Sprintf("gh pr edit #%d", *existingPR.number))
	}
	appendWIPCleanupPlannedSteps(&planned, delRep.Branch, hasRemoteWIP, hasLocalWIP, skipCleanup)
	return planned
}

func populateCreatedPRMetadata(ctx context.Context, runner GhRunner, repoRoot, stdout string, report *DeliverReport) {
	prURL, prNum := parsePRURLAndNumber(stdout)
	report.PRURL = prURL
	report.PRNumber = prNum
	if report.PRNumber == nil || report.PRURL == "" {
		if viewed, verr := inspectExistingOpenPR(ctx, runner, repoRoot); verr == nil && viewed.open {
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

func prDeliveryAction(existingOpen, dryRun bool) string {
	if dryRun {
		if existingOpen {
			return "would-update-pr"
		}
		return "would-create-pr"
	}
	if existingOpen {
		return "pr-updated"
	}
	return "pr-created"
}

func executePullRequestCreateOrEdit(
	ctx context.Context,
	runner GhRunner,
	delRep *DeliveryCheckReport,
	normalizedBase string,
	existingPR viewedPRInfo,
	needsEdit bool,
	inputs validatedDeliverInputs,
	draft bool,
	report *DeliverReport,
) error {
	if !existingPR.open {
		title := resolveDeliverDefaultTitle(ctx, delRep.GitToplevel, inputs.title, delRep.Branch)
		proc, cerr := runGhPRCreate(ctx, runner, delRep, normalizedBase, title, inputs, draft)
		if cerr != nil {
			return cerr
		}
		report.ExecutedSteps = append(report.ExecutedSteps, fmt.Sprintf("gh pr create --base %s --head %s", normalizedBase, delRep.Branch))
		populateCreatedPRMetadata(ctx, runner, delRep.RepoRoot, proc.Stdout, report)
		return nil
	}
	if !needsEdit {
		return nil
	}
	if err := runGhPREdit(ctx, runner, delRep.RepoRoot, *existingPR.number, inputs); err != nil {
		return err
	}
	report.ExecutedSteps = append(report.ExecutedSteps, fmt.Sprintf("gh pr edit #%d", *existingPR.number))
	return nil
}

func (v validatedDeliverInputs) hasEditInputs() bool {
	return v.title != "" || v.hasBodyFile || len(v.labels) > 0
}

func loadExistingPRForDeliver(
	ctx context.Context,
	runner GhRunner,
	delRep *DeliveryCheckReport,
	normalizedBase string,
	caseInsensitive bool,
	report *DeliverReport,
) (viewedPRInfo, error) {
	existingPR, err := inspectExistingOpenPR(ctx, runner, delRep.RepoRoot)
	if err != nil {
		return viewedPRInfo{}, err
	}
	if existingPR.open && existingPR.baseRef == "" {
		return viewedPRInfo{}, &DeliveryError{
			Msg: "existing open PR returned missing/empty baseRefName payload",
		}
	}
	if existingPR.open && !branchNamesEqual(existingPR.baseRef, normalizedBase, caseInsensitive) {
		return viewedPRInfo{}, &DeliveryError{
			Msg: fmt.Sprintf("existing open PR targets base branch '%s' instead of '%s'", prescreens.RedactSecretsInText(existingPR.baseRef), prescreens.RedactSecretsInText(normalizedBase)),
		}
	}
	if existingPR.open {
		report.PRNumber, report.PRURL, report.PRState = existingPR.number, existingPR.url, existingPR.state
	}
	return existingPR, nil
}

func deliverPullRequestCreateOrUpdate(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	normalizedBase, defaultBranch, headSHA string,
	caseInsensitive bool,
	inputs validatedDeliverInputs,
	runner GhRunner,
	opts DeliverOptions,
) (DeliverReport, error) {
	remRes, remErr := gitutil.RunGit(ctx, delRep.GitToplevel, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/"+delRep.Branch+"^{commit}")
	needPush := remErr != nil || !strings.EqualFold(strings.TrimSpace(remRes.Stdout), headSHA)

	existingPR, err := loadExistingPRForDeliver(ctx, runner, delRep, normalizedBase, caseInsensitive, &report)
	if err != nil {
		return DeliverReport{}, err
	}
	needsEdit := existingPR.open && inputs.hasEditInputs()
	hasRemoteWIP := gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", "wip/"+delRep.Branch)
	hasLocalWIP := gitLocalRefExists(ctx, delRep.GitToplevel, "refs/heads/wip/"+delRep.Branch)
	report.PlannedSteps = planPullRequestSteps(delRep, normalizedBase, existingPR, needPush, needsEdit, hasRemoteWIP, hasLocalWIP, opts.SkipCleanup)

	if opts.DryRun {
		report.OK = true
		report.Action = prDeliveryAction(existingPR.open, true)
		return report, nil
	}
	pushEnv := deliverPRPushEnv(delRep.BaseRef, defaultBranch, opts.BaseRef != nil, opts.AllowProtected)
	if needPush {
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, pushEnv, "git push -u origin HEAD:refs/heads/"+delRep.Branch, &report.ExecutedSteps, "push", "-u", "origin", "HEAD:refs/heads/"+delRep.Branch); err != nil {
			return DeliverReport{}, err
		}
		report.Pushed = true
	}
	if err := executePullRequestCreateOrEdit(ctx, runner, delRep, normalizedBase, existingPR, needsEdit, inputs, opts.Draft, &report); err != nil {
		return DeliverReport{}, err
	}
	deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, pushEnv, hasRemoteWIP, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
	report.CleanedUp = runPostDeliverCleanup(ctx, delRep.RepoRoot, opts, &report.ExecutedSteps, &report.Warnings)
	report.OK = true
	report.Action = prDeliveryAction(existingPR.open, false)
	return report, nil
}

func runDeliverGitStep(ctx context.Context, gitToplevel string, env []string, label string, executed *[]string, args ...string) error {
	var res gitutil.RunResult
	var err error
	if len(env) > 0 {
		res, err = gitutil.RunGitWithEnv(ctx, gitToplevel, env, args...)
	} else {
		res, err = gitutil.RunGit(ctx, gitToplevel, args...)
	}
	if err != nil {
		return &DeliveryError{
			Msg: fmt.Sprintf("%s failed: %s", prescreens.RedactSecretsInText(label), gitutil.FormatGitErrDetail(err, res.Stderr)),
			Err: err,
		}
	}
	*executed = append(*executed, label)
	return nil
}

func planDirectMergeSteps(
	delRep *DeliveryCheckReport,
	normalizedBase, squashMsg string,
	hasOrigin, hasOriginBase, hasRemoteBranch, hasRemoteWIP, hasLocalWIP, skipCleanup bool,
) ([]string, error) {
	planned := []string{"git switch " + normalizedBase}
	if hasOriginBase {
		planned = append(planned, "git pull --ff-only origin "+normalizedBase)
	}
	switch delRep.MergeStrategy {
	case "no-ff":
		planned = append(planned, "git merge --no-ff --no-edit "+delRep.Branch, "git branch -d -- "+delRep.Branch)
	case "ff-only":
		planned = append(planned, "git merge --ff-only "+delRep.Branch, "git branch -d -- "+delRep.Branch)
	case "squash":
		planned = append(planned, "git merge --squash "+delRep.Branch, "git commit -m "+squashMsg, "git branch -D -- "+delRep.Branch)
	default:
		return nil, &DeliveryError{
			Msg: fmt.Sprintf("unsupported merge_strategy %q for direct-merge", prescreens.RedactSecretsInText(delRep.MergeStrategy)),
		}
	}
	if hasOrigin {
		planned = append(planned, "git push origin HEAD:refs/heads/"+normalizedBase)
		if hasRemoteBranch {
			planned = append(planned, "git push origin --delete refs/heads/"+delRep.Branch)
		}
	}
	appendWIPCleanupPlannedSteps(&planned, delRep.Branch, hasRemoteWIP, hasLocalWIP, skipCleanup)
	return planned, nil
}

func executeDirectMergeStrategy(
	ctx context.Context,
	delRep *DeliveryCheckReport,
	squashMsg string,
	hookEnv []string,
	executed *[]string,
) error {
	switch delRep.MergeStrategy {
	case "no-ff":
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, hookEnv, "git merge --no-ff --no-edit "+delRep.Branch, executed, "merge", "--no-ff", "--no-edit", delRep.Branch); err != nil {
			return err
		}
		return runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git branch -d -- "+delRep.Branch, executed, "branch", "-d", "--", delRep.Branch)
	case "ff-only":
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git merge --ff-only "+delRep.Branch, executed, "merge", "--ff-only", delRep.Branch); err != nil {
			return err
		}
		return runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git branch -d -- "+delRep.Branch, executed, "branch", "-d", "--", delRep.Branch)
	case "squash":
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git merge --squash "+delRep.Branch, executed, "merge", "--squash", delRep.Branch); err != nil {
			return err
		}
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, hookEnv, "git commit -m "+squashMsg, executed, "commit", "-m", squashMsg); err != nil {
			return err
		}
		return runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git branch -D -- "+delRep.Branch, executed, "branch", "-D", "--", delRep.Branch)
	}
	return nil
}

func pushAndCleanupDirectMerge(
	ctx context.Context,
	delRep *DeliveryCheckReport,
	normalizedBase string,
	hookEnv []string,
	hasOrigin, hasRemoteBranch, hasRemoteWIP, hasLocalWIP bool,
	report *DeliverReport,
) error {
	if !hasOrigin {
		deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, hookEnv, false, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
		return nil
	}
	pushLabel := "git push origin HEAD:refs/heads/" + normalizedBase
	if err := runDeliverGitStep(ctx, delRep.GitToplevel, hookEnv, pushLabel, &report.ExecutedSteps, "push", "origin", "HEAD:refs/heads/"+normalizedBase); err != nil {
		return err
	}
	report.Pushed = true
	if hasRemoteBranch {
		res, err := gitutil.RunGitWithEnv(ctx, delRep.GitToplevel, hookEnv, "push", "origin", "--delete", "refs/heads/"+delRep.Branch)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("unable to delete remote branch %s: %s", prescreens.RedactSecretsInText(delRep.Branch), gitutil.FormatGitErrDetail(err, res.Stderr)))
		} else {
			report.ExecutedSteps = append(report.ExecutedSteps, "git push origin --delete refs/heads/"+delRep.Branch)
		}
	}
	deleteWIPBranchIfPresent(ctx, delRep.GitToplevel, delRep.Branch, hookEnv, hasRemoteWIP, hasLocalWIP, &report.ExecutedSteps, &report.Warnings)
	return nil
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
	squashMsg := resolveDeliverDefaultTitle(ctx, delRep.GitToplevel, cleanTitle, fmt.Sprintf("Merge branch '%s'", delRep.Branch))
	hasOriginBase := hasOrigin && gitLocalRefExists(ctx, delRep.GitToplevel, "refs/remotes/origin/"+normalizedBase)
	hasRemoteBranch := hasOrigin && gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", delRep.Branch)
	hasRemoteWIP := hasOrigin && gitRemoteHeadExists(ctx, delRep.GitToplevel, "origin", "wip/"+delRep.Branch)
	hasLocalWIP := gitLocalRefExists(ctx, delRep.GitToplevel, "refs/heads/wip/"+delRep.Branch)

	planned, err := planDirectMergeSteps(delRep, normalizedBase, squashMsg, hasOrigin, hasOriginBase, hasRemoteBranch, hasRemoteWIP, hasLocalWIP, opts.SkipCleanup)
	if err != nil {
		return DeliverReport{}, err
	}
	report.PlannedSteps = planned
	if opts.DryRun {
		report.OK = true
		report.Action = "would-direct-merge"
		return report, nil
	}

	if err := runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git switch "+normalizedBase, &report.ExecutedSteps, "switch", normalizedBase); err != nil {
		return DeliverReport{}, err
	}
	if hasOriginBase {
		if err := runDeliverGitStep(ctx, delRep.GitToplevel, nil, "git pull --ff-only origin "+normalizedBase, &report.ExecutedSteps, "pull", "--ff-only", "origin", normalizedBase); err != nil {
			return DeliverReport{}, err
		}
	}
	hookEnv := deliverDirectMergeHookEnv(opts.AllowProtected)
	if err := executeDirectMergeStrategy(ctx, delRep, squashMsg, hookEnv, &report.ExecutedSteps); err != nil {
		return DeliverReport{}, err
	}
	if err := pushAndCleanupDirectMerge(ctx, delRep, normalizedBase, hookEnv, hasOrigin, hasRemoteBranch, hasRemoteWIP, hasLocalWIP, &report); err != nil {
		return DeliverReport{}, err
	}
	report.CleanedUp = runPostDeliverCleanup(ctx, delRep.RepoRoot, opts, &report.ExecutedSteps, &report.Warnings)
	report.OK = true
	report.Action = "direct-merged"
	return report, nil
}

func dispatchDeliverMode(
	ctx context.Context,
	report DeliverReport,
	delRep *DeliveryCheckReport,
	defaultBranch, headSHA string,
	inputs validatedDeliverInputs,
	opts DeliverOptions,
) (DeliverReport, error) {
	if verr := gitutil.ValidateGitRef(delRep.Branch); verr != nil {
		return DeliverReport{}, &DeliveryError{
			Msg: fmt.Sprintf("invalid feature branch name %q: %s", prescreens.RedactSecretsInText(delRep.Branch), compactErrorText(verr.Error(), 160)),
			Err: verr,
		}
	}
	normalizedBase, err := normalizeValidatedBranchRef(ctx, delRep.GitToplevel, delRep.BaseRef, "base ref")
	if err != nil {
		return DeliverReport{}, err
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
		caseInsensitive := checkbar.IsGitIgnorecase(ctx, delRep.GitToplevel)
		return deliverPullRequestCreateOrUpdate(ctx, report, delRep, normalizedBase, defaultBranch, headSHA, caseInsensitive, inputs, runner, opts)
	}
	return deliverDirectMerge(ctx, report, delRep, normalizedBase, inputs.title, hasOrigin, opts)
}

// RunDeliver executes guarded delivery (`pull-request` create/update/merge or
// `direct-merge` squash/no-ff/ff-only) strictly after CheckDelivery clears.
func RunDeliver(ctx context.Context, repoDir string, opts DeliverOptions) (DeliverReport, error) {
	ctx, root, cfg, err := loadWorkflowRepoConfig(ctx, repoDir, opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return DeliverReport{}, err
	}
	inputs, err := validateDeliverInputs(opts, root)
	if err != nil {
		return DeliverReport{}, err
	}
	skipCI := !(cfg.Git.DeliveryMode == "pull-request" && opts.Merge)
	delRep, err := CheckDelivery(ctx, root, DeliveryOptions{
		BaseRef: opts.BaseRef, SkipCI: skipCI, AllowProtected: opts.AllowProtected,
		HomeDir: opts.HomeDir, Env: opts.Env, Platform: opts.Platform,
		DiskUsageFn: opts.DiskUsageFn, GhRunner: opts.GhRunner,
	})
	if err != nil {
		return DeliverReport{}, err
	}
	headSHA, err := resolveHeadCommitSHA(ctx, delRep.GitToplevel, "unable to resolve HEAD commit")
	if err != nil {
		return DeliverReport{}, err
	}
	report := DeliverReport{
		Mode: delRep.Mode, Repo: delRep.RepoRoot, GitToplevel: delRep.GitToplevel,
		Branch: delRep.Branch, BaseRef: delRep.BaseRef, DeliveryMode: delRep.DeliveryMode,
		MergeStrategy: delRep.MergeStrategy, PushPolicy: delRep.PushPolicy, HeadSHA: headSHA,
		DryRun: opts.DryRun, PRNumber: delRep.PRNumber, PRState: delRep.PRState,
		PlannedSteps: []string{}, ExecutedSteps: []string{}, Checks: delRep.Checks, Warnings: []string{},
	}
	if !delRep.OK {
		report.OK = false
		report.Action = "blocked"
		return report, nil
	}
	return dispatchDeliverMode(ctx, report, delRep, cfg.Git.DefaultBranch, headSHA, inputs, opts)
}
