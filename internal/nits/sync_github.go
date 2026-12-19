package nits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const (
	// DefaultGHIssueListLimit matches Python `_GH_ISSUE_LIST_LIMIT` (1000).
	DefaultGHIssueListLimit = 1000

	// DefaultCommandTimeout bounds external `gh`/`git` subprocess execution when ctx has no deadline.
	DefaultCommandTimeout = 60 * time.Second

	// DefaultCommandWaitDelay bounds how long exec.Cmd waits for child pipes after cancellation/exit.
	DefaultCommandWaitDelay = 2 * time.Second

	// DefaultMaxCommandStdoutBytes caps buffered stdout from `gh`/`git` (32 MiB).
	DefaultMaxCommandStdoutBytes int64 = 32 * 1024 * 1024

	// DefaultMaxCommandStderrBytes caps buffered stderr from `gh`/`git` (4 MiB).
	DefaultMaxCommandStderrBytes int64 = 4 * 1024 * 1024
)

var (
	githubOwnerRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`)
	githubNameRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	githubHTTPSRE = regexp.MustCompile(`(?i)^https?://(?:[^/@]+@)?github\.com/([^/\s]+/[^/\s]+?)(?:\.git)?/?$`)
	githubSSHRE   = regexp.MustCompile(`(?i)^(?:ssh://)?git@github\.com(?::\d+)?[:/]([^/\s]+/[^/\s]+?)(?:\.git)?/?$`)

	errCommandOutputTooLarge = errors.New("command output exceeds maximum allowed size")
)

// CommandResult captures stdout, stderr, and exit code from an external CLI command (`gh` or `git`).
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// GhRunner executes an external CLI command in dir with direct argument passing (never a shell).
// Injectable for deterministic unit testing without shelling out to real `gh`.
type GhRunner func(ctx context.Context, args []string, dir string) (CommandResult, error)

// SyncGitHubOptions configures SyncNitsGitHub.
type SyncGitHubOptions struct {
	GitHubRepo     *string  // nil -> detect via `git remote get-url origin`
	NitsDir        *string  // nil -> cfg.Docs.NitsDir (disallowed in Global Mode)
	IncludeArchive bool
	BackfillClosed bool
	NoWrite        bool
	DryRun         bool
	Runner         GhRunner // nil -> DefaultGhRunner
	HomeDir        string
	IssueListLimit int // <= 0 -> DefaultGHIssueListLimit
}

// SyncGitHubResult is the structured result returned by SyncNitsGitHub.
type SyncGitHubResult struct {
	GitHubRepo            string   `json:"github_repo"`
	NitsDir               string   `json:"nits_dir"`
	DryRun                bool     `json:"dry_run"`
	NoWrite               bool     `json:"no_write"`
	LabelsEnsured         []string `json:"labels_ensured"`
	Created               []string `json:"created"`
	Linked                []string `json:"linked"`
	Closed                []string `json:"closed"`
	Unchanged             int      `json:"unchanged"`
	SkippedUnlinkedClosed int      `json:"skipped_unlinked_closed"`
	StateMismatches       []string `json:"state_mismatches"`
	FilesUpdated          []string `json:"files_updated"`
}

// RedactedCopy returns a deep, non-mutating copy of SyncGitHubResult with
// guaranteed non-nil slices ([] rather than null) and defense-in-depth secret
// redaction across every string field and slice element.
func (r *SyncGitHubResult) RedactedCopy() SyncGitHubResult {
	if r == nil {
		return SyncGitHubResult{
			LabelsEnsured:   []string{},
			Created:         []string{},
			Linked:          []string{},
			Closed:          []string{},
			StateMismatches: []string{},
			FilesUpdated:    []string{},
		}
	}
	return SyncGitHubResult{
		GitHubRepo:            prescreens.RedactSecretsInText(r.GitHubRepo),
		NitsDir:               prescreens.RedactSecretsInText(r.NitsDir),
		DryRun:                r.DryRun,
		NoWrite:               r.NoWrite,
		LabelsEnsured:         prescreens.RedactStringSlice(r.LabelsEnsured),
		Created:               prescreens.RedactStringSlice(r.Created),
		Linked:                prescreens.RedactStringSlice(r.Linked),
		Closed:                prescreens.RedactStringSlice(r.Closed),
		Unchanged:             r.Unchanged,
		SkippedUnlinkedClosed: r.SkippedUnlinkedClosed,
		StateMismatches:       prescreens.RedactStringSlice(r.StateMismatches),
		FilesUpdated:          prescreens.RedactStringSlice(r.FilesUpdated),
	}
}

// MarshalJSON guarantees non-nil slice serialization, defense-in-depth secret
// redaction, and SetEscapeHTML(false).
func (r SyncGitHubResult) MarshalJSON() ([]byte, error) {
	type alias SyncGitHubResult
	return prescreens.MarshalJSONNoEscape(alias(r.RedactedCopy()))
}

// DefaultGhRunner executes allowlisted `gh` or `git` commands directly via os/exec
// without a shell, resolving the executable safely outside repo/CWD/git-toplevel
// directories and enforcing DefaultCommandTimeout, DefaultCommandWaitDelay,
// GIT_TERMINAL_PROMPT=0 for git, and bounded stdout/stderr buffers.
func DefaultGhRunner(ctx context.Context, args []string, dir string) (CommandResult, error) {
	if len(args) == 0 {
		return CommandResult{ExitCode: -1}, newNitsError("empty command")
	}
	exe := args[0]
	if exe != "gh" && exe != "git" {
		return CommandResult{ExitCode: -1}, newNitsError("disallowed command %q (only `gh` and `git` are permitted)", prescreens.RedactSecretsInText(exe))
	}

	extraBlocked := fsutil.GitExtraBlockedDirs(dir)
	resolvedExe := fsutil.ResolveSafeExecutable(exe, dir, extraBlocked, "", nil)
	if resolvedExe == "" {
		hint := ""
		if exe == "gh" {
			hint = "; install https://cli.github.com/ and run `gh auth login`"
		}
		return CommandResult{ExitCode: -1}, wrapNitsError(exec.ErrNotFound, "required CLI `%s` was not found on PATH%s", exe, hint)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultCommandTimeout)
		defer cancel()
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	cmdArgs := args[1:]
	if exe == "git" {
		gitArgs := make([]string, 0, len(args)+1)
		gitArgs = append(gitArgs, "-c", "core.fsmonitor=false")
		gitArgs = append(gitArgs, args[1:]...)
		cmdArgs = gitArgs
	}
	cmd := exec.CommandContext(runCtx, resolvedExe, cmdArgs...)
	cmd.Dir = dir
	cmd.WaitDelay = DefaultCommandWaitDelay
	fsutil.ConfigureProcessGroup(cmd)
	if exe == "git" {
		cmd.Env = gitutil.CleanGitEnv()
	}

	stdout := gitutil.NewLimitedBuffer(DefaultMaxCommandStdoutBytes, errCommandOutputTooLarge, cancelRun)
	stderr := gitutil.NewLimitedBuffer(DefaultMaxCommandStderrBytes, errCommandOutputTooLarge, cancelRun)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := gitutil.RunCommandWithProcessTree(runCtx, cmd)
	res := CommandResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}

	if stdout.Exceeded() {
		res.ExitCode = -1
		return res, newNitsError("command stdout exceeded %d bytes (%s)", DefaultMaxCommandStdoutBytes, exe)
	}
	if stderr.Exceeded() {
		res.ExitCode = -1
		return res, newNitsError("command stderr exceeded %d bytes (%s)", DefaultMaxCommandStderrBytes, exe)
	}

	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			hint := ""
			if exe == "gh" {
				hint = "; install https://cli.github.com/ and run `gh auth login`"
			}
			return CommandResult{ExitCode: -1}, wrapNitsError(err, "required CLI `%s` was not found on PATH%s", exe, hint)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return res, wrapNitsError(ctxErr, "command aborted (%s): %v", exe, ctxErr)
			}
			return res, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			res.ExitCode = -1
			return res, wrapNitsError(ctxErr, "command aborted (%s): %v", exe, ctxErr)
		}
		res.ExitCode = -1
		return res, wrapNitsError(err, "failed to run `%s`: %s", exe, prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	return res, nil
}

func runChecked(ctx context.Context, runner GhRunner, args []string, dir string) (string, error) {
	res, err := runner(ctx, args, dir)
	if err != nil {
		var ne *NitsError
		if errors.As(err, &ne) {
			return "", err
		}
		return "", wrapNitsError(err, "%s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	if res.ExitCode != 0 {
		errText := strings.TrimSpace(res.Stderr)
		if errText == "" {
			errText = strings.TrimSpace(res.Stdout)
		}
		if errText == "" {
			errText = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		prefixLen := len(args)
		if prefixLen > 4 {
			prefixLen = 4
		}
		return "", newNitsError("command failed (%s): %s", strings.Join(args[:prefixLen], " "), prescreens.SanitizeSubprocessErrorText(errText))
	}
	return res.Stdout, nil
}

func isValidGitHubRepo(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) != 2 {
		return false
	}
	owner, repo := parts[0], parts[1]
	if !githubOwnerRE.MatchString(owner) {
		return false
	}
	if !githubNameRE.MatchString(repo) {
		return false
	}
	return repo != "." && repo != ".." && !strings.HasPrefix(repo, "-")
}

// ParseGitHubRemoteURL parses `owner/repo` from HTTPS or SSH GitHub remote URLs,
// returning "" if url is not a recognized valid GitHub repository URL.
func ParseGitHubRemoteURL(rawURL string) string {
	cleaned := strings.TrimSpace(rawURL)
	if cleaned == "" {
		return ""
	}
	for _, re := range []*regexp.Regexp{githubHTTPSRE, githubSSHRE} {
		m := re.FindStringSubmatch(cleaned)
		if len(m) == 2 {
			candidate := m[1]
			if isValidGitHubRepo(candidate) {
				return candidate
			}
		}
	}
	return ""
}

// ResolveGitHubRepo resolves and validates `owner/repo` from an explicit githubRepo
// override or `git remote get-url origin`.
func ResolveGitHubRepo(ctx context.Context, repoRoot string, githubRepo *string, runner GhRunner) (string, error) {
	if githubRepo != nil {
		candidate := strings.TrimSpace(*githubRepo)
		if !isValidGitHubRepo(candidate) {
			return "", newConfigError("invalid GitHub repository %q (expected OWNER/REPO)", prescreens.SanitizeSubprocessErrorText(*githubRepo))
		}
		return candidate, nil
	}

	if runner == nil {
		runner = DefaultGhRunner
	}
	res, err := runner(ctx, []string{"git", "remote", "get-url", "origin"}, repoRoot)
	if err != nil {
		var ne *NitsError
		if errors.As(err, &ne) {
			return "", err
		}
		return "", wrapNitsError(err, "unable to detect GitHub repo from `git remote get-url origin`: %s; pass --repo OWNER/REPO explicitly", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	if res.ExitCode != 0 {
		errText := strings.TrimSpace(res.Stderr)
		if errText == "" {
			errText = strings.TrimSpace(res.Stdout)
		}
		if errText == "" {
			errText = "no origin remote"
		}
		return "", newNitsError(
			"unable to detect GitHub repo from `git remote get-url origin`: %s; pass --repo OWNER/REPO explicitly",
			prescreens.SanitizeSubprocessErrorText(errText),
		)
	}
	parsed := ParseGitHubRemoteURL(res.Stdout)
	if parsed == "" {
		return "", newNitsError(
			"origin remote URL is not a recognized GitHub repository (%q); pass --repo OWNER/REPO explicitly",
			prescreens.SanitizeSubprocessErrorText(strings.TrimSpace(res.Stdout)),
		)
	}
	return parsed, nil
}

// BuildIssueTitle renders the GitHub Issue title for a nit row, unescaping table pipes
// and truncating cleanly at 120 Unicode runes.
func BuildIssueTitle(category string, row NitRow) string {
	unescLoc := UnescapeMDTablePipes(row.Location)
	cleanLoc := strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(unescLoc), "`")), " ")
	cleanNote := strings.Join(strings.Fields(strings.TrimSpace(UnescapeMDTablePipes(row.Note))), " ")

	prefix := fmt.Sprintf("[nit/%s] ", category)
	var body string
	switch {
	case cleanLoc != "" && cleanNote != "":
		body = cleanLoc + ": " + cleanNote
	case cleanLoc != "":
		body = cleanLoc
	case cleanNote != "":
		body = cleanNote
	default:
		body = "nit"
	}

	full := prefix + body
	runes := []rune(full)
	if len(runes) <= 120 {
		return full
	}
	return strings.TrimRightFunc(string(runes[:117]), unicode.IsSpace) + "..."
}

// BuildIssueBody renders the GitHub Issue body for a nit row with unescaped pipes
// and the embedded fingerprint marker comment.
func BuildIssueBody(nf *NitsFile, row NitRow) string {
	renderedLocation := UnescapeMDTablePipes(row.Location)
	renderedNote := UnescapeMDTablePipes(row.Note)
	return fmt.Sprintf(
		"**Category:** %s\n"+
			"**File:** %s\n"+
			"**Location:** %s\n"+
			"**Status:** %s\n\n"+
			"%s\n\n"+
			"%s\n",
		FormatMDInlineCode(nf.Category),
		FormatMDInlineCode(nf.RelPosix),
		renderedLocation,
		row.Status,
		renderedNote,
		FormatNitMarker(row.Fingerprint),
	)
}

func labelMeta(label string) (color, desc string) {
	if label == "nit" {
		return "d4c5f9", "Out-of-bar nit tracked by stewardkit"
	}
	cat := label
	if _, after, ok := strings.Cut(label, ":"); ok {
		cat = after
	}
	return "bfdadc", fmt.Sprintf("Out-of-bar %s nit tracked by stewardkit", cat)
}

type ghIssue struct {
	Number      *int   `json:"number"`
	State       string `json:"state"`
	StateReason string `json:"stateReason"`
	Title       string `json:"title"`
	Body        string `json:"body"`
}

func parseJSONArrayRaw(raw, cmdLabel string) ([]json.RawMessage, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []json.RawMessage{}, nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, wrapNitsError(err, "failed to parse `%s` JSON: %v", cmdLabel, err)
		}
		if items == nil {
			items = []json.RawMessage{}
		}
		return items, nil
	}
	if !json.Valid([]byte(trimmed)) {
		var syntaxCheck json.RawMessage
		err := json.Unmarshal([]byte(trimmed), &syntaxCheck)
		return nil, wrapNitsError(err, "failed to parse `%s` JSON: %v", cmdLabel, err)
	}
	return nil, newNitsError("unexpected non-list JSON returned by `%s`", cmdLabel)
}

type githubSyncState struct {
	ctx         context.Context
	opts        SyncGitHubOptions
	target      *nitsTarget
	root        string
	ownerRepo   string
	runner      GhRunner
	issuesByNum map[int]*ghIssue
	issuesByFP  map[string]*ghIssue
	updatedSet  map[string]bool
	result      *SyncGitHubResult
}

func loadParsedNitsFiles(target *nitsTarget, includeArchive bool) ([]*NitsFile, bool, error) {
	paths, err := DiscoverNitsFiles(target.containmentRoot, target.absDir, includeArchive)
	if err != nil {
		return nil, false, err
	}

	parsedFiles := make([]*NitsFile, 0, len(paths))
	hasAnyRows := false
	for _, p := range paths {
		nf, parseErr := parseNitsFileContained(p, target.containmentRoot, target.labelRoot)
		if parseErr != nil {
			return nil, false, parseErr
		}
		if len(nf.Rows) > 0 {
			hasAnyRows = true
		}
		parsedFiles = append(parsedFiles, nf)
	}
	return parsedFiles, hasAnyRows, nil
}

func needsNewGitHubIssue(row NitRow, issuesByFP map[string]*ghIssue, backfillClosed bool) bool {
	if row.IssueNumber != 0 || issuesByFP[row.Fingerprint] != nil {
		return false
	}
	return row.StatusBucket == "open" || (backfillClosed && (row.StatusBucket == "resolved" || row.StatusBucket == "closed"))
}

func closeReasonAndComment(relPosix, statusBucket string) (reason, comment string) {
	if statusBucket == "resolved" {
		return "completed", fmt.Sprintf("Resolved in %s.", relPosix)
	}
	return "not planned", fmt.Sprintf("Closed in %s.", relPosix)
}

func (s *githubSyncState) loadExistingIssues(parsedFiles []*NitsFile, issueListLimit int) error {
	issuesRaw, err := runChecked(
		s.ctx,
		s.runner,
		[]string{
			"gh", "issue", "list",
			"--repo", s.ownerRepo,
			"--label", "nit",
			"--state", "all",
			"--limit", strconv.Itoa(issueListLimit),
			"--json", "number,state,stateReason,title,body",
		},
		s.root,
	)
	if err != nil {
		return err
	}

	rawIssueItems, err := parseJSONArrayRaw(issuesRaw, "gh issue list")
	if err != nil {
		return err
	}

	s.issuesByNum = make(map[int]*ghIssue, len(rawIssueItems))
	s.issuesByFP = make(map[string]*ghIssue, len(rawIssueItems))
	for _, rawItem := range rawIssueItems {
		var item ghIssue
		if unmarshalErr := json.Unmarshal(rawItem, &item); unmarshalErr != nil {
			continue
		}
		if item.Number == nil {
			continue
		}
		num := *item.Number
		copyItem := item
		s.issuesByNum[num] = &copyItem

		if m := NitMarkerRE.FindStringSubmatch(copyItem.Body); len(m) == 2 {
			fp := strings.ToLower(m[1])
			prev := s.issuesByFP[fp]
			if prev == nil {
				s.issuesByFP[fp] = &copyItem
			} else {
				prevOpen := strings.EqualFold(prev.State, "OPEN")
				curOpen := strings.EqualFold(copyItem.State, "OPEN")
				if (curOpen && !prevOpen) || (curOpen == prevOpen && num < *prev.Number) {
					s.issuesByFP[fp] = &copyItem
				}
			}
		}
	}

	// Fail closed if the issue list hit issueListLimit and any unmatched nit would be created.
	if len(rawIssueItems) >= issueListLimit {
		for _, nf := range parsedFiles {
			for _, row := range nf.Rows {
				if needsNewGitHubIssue(row, s.issuesByFP, s.opts.BackfillClosed) {
					return newNitsError(
						"`gh issue list` returned %d issues (limit %d), "+
							"so unmatched nits cannot be safely deduplicated without risking duplicate GitHub issues; "+
							"link existing issue numbers explicitly or reduce nit-labeled issues below the limit",
						len(rawIssueItems),
						issueListLimit,
					)
				}
			}
		}
	}
	return nil
}

func (s *githubSyncState) ensureRequiredLabels(parsedFiles []*NitsFile) error {
	labelsRaw, err := runChecked(
		s.ctx,
		s.runner,
		[]string{
			"gh", "label", "list",
			"--repo", s.ownerRepo,
			"--limit", "200",
			"--json", "name",
		},
		s.root,
	)
	if err != nil {
		return err
	}

	rawLabelItems, err := parseJSONArrayRaw(labelsRaw, "gh label list")
	if err != nil {
		return err
	}

	existingLabels := make(map[string]bool, len(rawLabelItems))
	for _, rawItem := range rawLabelItems {
		var lbl struct {
			Name *string `json:"name"`
		}
		if unmarshalErr := json.Unmarshal(rawItem, &lbl); unmarshalErr == nil && lbl.Name != nil {
			existingLabels[strings.ToLower(*lbl.Name)] = true
		}
	}

	neededLabels := make([]string, 0)
	seenNeeded := make(map[string]bool)
	for _, nf := range parsedFiles {
		fileNeedsCreate := false
		for _, row := range nf.Rows {
			if needsNewGitHubIssue(row, s.issuesByFP, s.opts.BackfillClosed) {
				fileNeedsCreate = true
				break
			}
		}
		if fileNeedsCreate {
			for _, lbl := range []string{"nit", "nit:" + nf.Category} {
				low := strings.ToLower(lbl)
				if !existingLabels[low] && !seenNeeded[low] {
					seenNeeded[low] = true
					neededLabels = append(neededLabels, lbl)
				}
			}
		}
	}

	for _, lbl := range neededLabels {
		s.result.LabelsEnsured = append(s.result.LabelsEnsured, lbl)
		if !s.opts.DryRun {
			color, desc := labelMeta(lbl)
			if _, err := runChecked(
				s.ctx,
				s.runner,
				[]string{
					"gh", "label", "create", lbl,
					"--repo", s.ownerRepo,
					"--color", color,
					"--description", desc,
					"--force",
				},
				s.root,
			); err != nil {
				return err
			}
			existingLabels[strings.ToLower(lbl)] = true
		}
	}
	return nil
}

func (s *githubSyncState) flushFile(nf *NitsFile) error {
	if s.opts.NoWrite || s.opts.DryRun {
		return nil
	}
	if err := writeContainedNitsFile(
		nf.Path,
		s.target.containmentRoot,
		RenderNitsFile(nf, false),
		false,
		s.target.useNitsErr,
	); err != nil {
		return err
	}
	if !s.updatedSet[nf.RelPosix] {
		s.updatedSet[nf.RelPosix] = true
		s.result.FilesUpdated = append(s.result.FilesUpdated, nf.RelPosix)
	}
	return nil
}

func (s *githubSyncState) resolveIssueByNumber(num int) (*ghIssue, error) {
	if cached, ok := s.issuesByNum[num]; ok {
		return cached, nil
	}
	viewRaw, err := runChecked(
		s.ctx,
		s.runner,
		[]string{
			"gh", "issue", "view", strconv.Itoa(num),
			"--repo", s.ownerRepo,
			"--json", "number,state,stateReason,title,body",
		},
		s.root,
	)
	if err != nil {
		return nil, err
	}
	trimmedView := strings.TrimSpace(viewRaw)
	if trimmedView == "" {
		var syntaxCheck json.RawMessage
		err := json.Unmarshal([]byte(viewRaw), &syntaxCheck)
		return nil, wrapNitsError(err, "failed to parse `gh issue view %d` JSON: %v", num, err)
	}
	if trimmedView[0] != '{' {
		if !json.Valid([]byte(trimmedView)) {
			var syntaxCheck json.RawMessage
			err := json.Unmarshal([]byte(trimmedView), &syntaxCheck)
			return nil, wrapNitsError(err, "failed to parse `gh issue view %d` JSON: %v", num, err)
		}
		return nil, newNitsError("unexpected JSON returned by `gh issue view %d`", num)
	}
	var viewed ghIssue
	if err := json.Unmarshal([]byte(trimmedView), &viewed); err != nil {
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) {
			return nil, wrapNitsError(err, "failed to parse `gh issue view %d` JSON: %v", num, err)
		}
		return nil, newNitsError("unexpected JSON returned by `gh issue view %d`", num)
	}
	if viewed.Number == nil {
		return nil, newNitsError("unexpected JSON returned by `gh issue view %d`", num)
	}
	s.issuesByNum[num] = &viewed
	return &viewed, nil
}

func (s *githubSyncState) closeIssue(num int, reason, comment string) error {
	_, err := runChecked(
		s.ctx,
		s.runner,
		[]string{
			"gh", "issue", "close", strconv.Itoa(num),
			"--repo", s.ownerRepo,
			"--reason", reason,
			"--comment", comment,
		},
		s.root,
	)
	return err
}

func (s *githubSyncState) createAndLinkIssue(nf *NitsFile, row *NitRow, title string, fileDirty *bool) (*ghIssue, error) {
	body := BuildIssueBody(nf, *row)
	out, err := runChecked(
		s.ctx,
		s.runner,
		[]string{
			"gh", "issue", "create",
			"--repo", s.ownerRepo,
			"--title", title,
			"--body", body,
			"--label", "nit",
			"--label", "nit:" + nf.Category,
		},
		s.root,
	)
	if err != nil {
		return nil, err
	}
	createdNum := ExtractIssueNumber(out)
	if createdNum == 0 {
		return nil, newNitsError("unable to parse issue number from `gh issue create` output: %q", prescreens.SanitizeSubprocessErrorText(strings.TrimSpace(out)))
	}
	numCopy := createdNum
	createdObj := &ghIssue{
		Number: &numCopy,
		State:  "OPEN",
		Title:  title,
		Body:   body,
	}
	s.issuesByNum[createdNum] = createdObj
	s.issuesByFP[row.Fingerprint] = createdObj
	row.IssueNumber = createdNum
	row.Issue = fmt.Sprintf("#%d", createdNum)
	s.result.Created = append(s.result.Created, fmt.Sprintf("%s: #%d %s", nf.RelPosix, createdNum, title))
	if err := s.flushFile(nf); err != nil {
		return nil, err
	}
	*fileDirty = false
	return createdObj, nil
}

func (s *githubSyncState) reconcileMatchedRow(nf *NitsFile, row *NitRow, matched *ghIssue) error {
	numLabel := "(new)"
	if matched.Number != nil {
		numLabel = fmt.Sprintf("#%d", *matched.Number)
	}
	ghState := strings.ToUpper(matched.State)
	switch row.StatusBucket {
	case "open":
		if ghState == "CLOSED" {
			s.result.StateMismatches = append(
				s.result.StateMismatches,
				fmt.Sprintf(
					"%s: %s is CLOSED on GitHub but Open in markdown (not auto-reopened)",
					nf.RelPosix, numLabel,
				),
			)
		} else {
			s.result.Unchanged++
		}
	case "resolved", "closed":
		if ghState == "OPEN" {
			reason, comment := closeReasonAndComment(nf.RelPosix, row.StatusBucket)
			if !s.opts.DryRun && matched.Number != nil {
				if err := s.closeIssue(*matched.Number, reason, comment); err != nil {
					return err
				}
			}
			matched.State = "CLOSED"
			s.result.Closed = append(s.result.Closed, fmt.Sprintf("%s: %s (%s)", nf.RelPosix, numLabel, reason))
		} else {
			s.result.Unchanged++
		}
	default:
		s.result.Unchanged++
	}
	return nil
}

func (s *githubSyncState) reconcileUnmatchedRow(nf *NitsFile, row *NitRow, fileDirty *bool) error {
	if row.StatusBucket == "open" {
		title := BuildIssueTitle(nf.Category, *row)
		if s.opts.DryRun {
			s.issuesByFP[row.Fingerprint] = &ghIssue{
				Number: nil,
				State:  "OPEN",
				Title:  title,
			}
			s.result.Created = append(s.result.Created, fmt.Sprintf("%s: %s", nf.RelPosix, title))
			return nil
		}
		_, err := s.createAndLinkIssue(nf, row, title, fileDirty)
		return err
	}

	if row.StatusBucket == "resolved" || row.StatusBucket == "closed" {
		if !s.opts.BackfillClosed {
			s.result.SkippedUnlinkedClosed++
			return nil
		}
		title := BuildIssueTitle(nf.Category, *row)
		reason, comment := closeReasonAndComment(nf.RelPosix, row.StatusBucket)
		if s.opts.DryRun {
			s.issuesByFP[row.Fingerprint] = &ghIssue{
				Number:      nil,
				State:       "CLOSED",
				StateReason: strings.ReplaceAll(strings.ToUpper(reason), " ", "_"),
				Title:       title,
			}
			s.result.Created = append(s.result.Created, fmt.Sprintf("%s: %s", nf.RelPosix, title))
			s.result.Closed = append(s.result.Closed, fmt.Sprintf("%s: (new) (%s)", nf.RelPosix, reason))
			return nil
		}
		// Persist link incrementally before closing so mid-run close failures never orphan the link.
		createdObj, err := s.createAndLinkIssue(nf, row, title, fileDirty)
		if err != nil {
			return err
		}
		if err := s.closeIssue(*createdObj.Number, reason, comment); err != nil {
			return err
		}
		createdObj.State = "CLOSED"
		s.result.Closed = append(s.result.Closed, fmt.Sprintf("%s: #%d (%s)", nf.RelPosix, *createdObj.Number, reason))
		return nil
	}

	s.result.Unchanged++
	return nil
}

func (s *githubSyncState) reconcileRow(nf *NitsFile, row *NitRow, fileDirty *bool) error {
	var matched *ghIssue
	if row.IssueNumber > 0 {
		var err error
		matched, err = s.resolveIssueByNumber(row.IssueNumber)
		if err != nil {
			return err
		}
	} else if fpMatch, ok := s.issuesByFP[row.Fingerprint]; ok {
		matched = fpMatch
		if matched.Number != nil {
			matchedNum := *matched.Number
			row.IssueNumber = matchedNum
			row.Issue = fmt.Sprintf("#%d", matchedNum)
			*fileDirty = true
			s.result.Linked = append(s.result.Linked, fmt.Sprintf("%s: #%d (%s)", nf.RelPosix, matchedNum, row.Fingerprint))
		} else {
			s.result.Linked = append(s.result.Linked, fmt.Sprintf("%s: (new) (%s)", nf.RelPosix, row.Fingerprint))
		}
	}

	if matched != nil {
		return s.reconcileMatchedRow(nf, row, matched)
	}
	return s.reconcileUnmatchedRow(nf, row, fileDirty)
}

func (s *githubSyncState) reconcileFile(nf *NitsFile) error {
	fileDirty := false
	for i := range nf.Rows {
		if err := s.reconcileRow(nf, &nf.Rows[i], &fileDirty); err != nil {
			return err
		}
	}
	if fileDirty {
		return s.flushFile(nf)
	}
	return nil
}

// SyncNitsGitHub performs one-way synchronization of categorized nits Markdown tables
// to GitHub Issues via `gh`, linking issues by `#NN` or embedded fingerprint markers,
// closing resolved/closed issues, and persisting `#NN` links incrementally.
func SyncNitsGitHub(ctx context.Context, repoRoot string, opts SyncGitHubOptions) (*SyncGitHubResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := resolveNitsTargetForCommand(ctx, repoRoot, opts.NitsDir, opts.HomeDir)
	if err != nil {
		return nil, err
	}

	runner := opts.Runner
	if runner == nil {
		runner = DefaultGhRunner
	}

	ownerRepo, err := ResolveGitHubRepo(ctx, target.repoRoot, opts.GitHubRepo, runner)
	if err != nil {
		return nil, err
	}

	issueListLimit := opts.IssueListLimit
	if issueListLimit <= 0 {
		issueListLimit = DefaultGHIssueListLimit
	}

	state := &githubSyncState{
		ctx:        ctx,
		opts:       opts,
		target:     target,
		root:       target.repoRoot,
		ownerRepo:  ownerRepo,
		runner:     runner,
		updatedSet: make(map[string]bool),
		result: &SyncGitHubResult{
			GitHubRepo:      ownerRepo,
			NitsDir:         target.nitsDirLabel,
			DryRun:          opts.DryRun,
			NoWrite:         opts.NoWrite,
			LabelsEnsured:   []string{},
			Created:         []string{},
			Linked:          []string{},
			Closed:          []string{},
			StateMismatches: []string{},
			FilesUpdated:    []string{},
		},
	}

	parsedFiles, hasAnyRows, err := loadParsedNitsFiles(target, opts.IncludeArchive)
	if err != nil {
		return nil, err
	}
	if !hasAnyRows {
		return state.result, nil
	}

	// 1. Bulk-fetch existing `nit`-labeled issues.
	if err := state.loadExistingIssues(parsedFiles, issueListLimit); err != nil {
		return nil, err
	}

	// 2. Bulk-fetch labels and ensure `nit` + needed `nit:<category>` labels exist.
	if err := state.ensureRequiredLabels(parsedFiles); err != nil {
		return nil, err
	}

	// 3. Reconcile each nit row and persist markdown issue links.
	for _, nf := range parsedFiles {
		if err := state.reconcileFile(nf); err != nil {
			return nil, err
		}
	}

	return state.result, nil
}
