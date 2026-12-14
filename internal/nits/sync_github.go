package nits

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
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

type limitedOutputBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	onExceed func()
}

func (b *limitedOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.exceeded {
		b.mu.Unlock()
		return 0, errors.New("command output exceeds maximum allowed size")
	}
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.exceeded = true
		cb := b.onExceed
		b.mu.Unlock()
		if cb != nil {
			cb()
		}
		return 0, errors.New("command output exceeds maximum allowed size")
	}
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	return n, err
}

func (b *limitedOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *limitedOutputBuffer) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

func cleanGitEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+1)
	for _, entry := range raw {
		if key, _, ok := strings.Cut(entry, "="); ok && strings.EqualFold(key, "GIT_TERMINAL_PROMPT") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "GIT_TERMINAL_PROMPT=0")
}

// gitExtraBlockedDirs locates the nearest enclosing git worktree root for dir
// without spawning an untrusted git subprocess, so ResolveSafeExecutable blocks
// repo-root decoys even when invoked from a nested monorepo subdirectory.
func gitExtraBlockedDirs(dir string) []string {
	start := dir
	if start == "" {
		if wd, err := os.Getwd(); err == nil {
			start = wd
		}
	}
	if start == "" {
		return nil
	}

	var extra []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			extra = append(extra, clean)
		}
	}
	walkForGitRoot := func(base string) {
		cur := filepath.Clean(base)
		for {
			if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
				add(cur)
				return
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				return
			}
			cur = parent
		}
	}

	var resolvedClean string
	if resolved, err := fsutil.ResolvePathStrictCycles(start); err == nil {
		resolvedClean = filepath.Clean(resolved)
		walkForGitRoot(resolvedClean)
	}
	if abs, err := filepath.Abs(start); err == nil {
		absClean := filepath.Clean(abs)
		if absClean != resolvedClean {
			walkForGitRoot(absClean)
		}
	}
	if wt := strings.TrimSpace(os.Getenv("GIT_WORK_TREE")); wt != "" {
		add(wt)
	}
	return extra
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
		return CommandResult{ExitCode: -1}, newNitsError("disallowed command %q (only `gh` and `git` are permitted)", exe)
	}

	extraBlocked := gitExtraBlockedDirs(dir)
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
	configureCommandProcessGroup(cmd)
	if exe == "git" {
		cmd.Env = cleanGitEnv()
	}

	stdout := &limitedOutputBuffer{limit: DefaultMaxCommandStdoutBytes, onExceed: cancelRun}
	stderr := &limitedOutputBuffer{limit: DefaultMaxCommandStderrBytes, onExceed: cancelRun}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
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
	if repo == "." || repo == ".." || strings.HasPrefix(repo, "-") {
		return false
	}
	return true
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
			return "", newConfigError("invalid GitHub repository %q (expected OWNER/REPO)", *githubRepo)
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
	root := target.repoRoot

	runner := opts.Runner
	if runner == nil {
		runner = DefaultGhRunner
	}

	ownerRepo, err := ResolveGitHubRepo(ctx, root, opts.GitHubRepo, runner)
	if err != nil {
		return nil, err
	}

	issueListLimit := opts.IssueListLimit
	if issueListLimit <= 0 {
		issueListLimit = DefaultGHIssueListLimit
	}

	result := &SyncGitHubResult{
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
	}

	paths, err := DiscoverNitsFiles(target.containmentRoot, target.absDir, opts.IncludeArchive)
	if err != nil {
		return nil, err
	}

	parsedFiles := make([]*NitsFile, 0, len(paths))
	hasAnyRows := false
	for _, p := range paths {
		nf, parseErr := parseNitsFileContained(p, target.containmentRoot, target.labelRoot)
		if parseErr != nil {
			return nil, parseErr
		}
		if len(nf.Rows) > 0 {
			hasAnyRows = true
		}
		parsedFiles = append(parsedFiles, nf)
	}
	if !hasAnyRows {
		return result, nil
	}

	// 1. Bulk-fetch existing `nit`-labeled issues.
	issuesRaw, err := runChecked(
		ctx,
		runner,
		[]string{
			"gh", "issue", "list",
			"--repo", ownerRepo,
			"--label", "nit",
			"--state", "all",
			"--limit", strconv.Itoa(issueListLimit),
			"--json", "number,state,stateReason,title,body",
		},
		root,
	)
	if err != nil {
		return nil, err
	}

	rawIssueItems, err := parseJSONArrayRaw(issuesRaw, "gh issue list")
	if err != nil {
		return nil, err
	}

	issuesByNum := make(map[int]*ghIssue, len(rawIssueItems))
	issuesByFP := make(map[string]*ghIssue, len(rawIssueItems))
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
		issuesByNum[num] = &copyItem

		if m := NitMarkerRE.FindStringSubmatch(copyItem.Body); len(m) == 2 {
			fp := strings.ToLower(m[1])
			prev := issuesByFP[fp]
			if prev == nil {
				issuesByFP[fp] = &copyItem
			} else {
				prevOpen := strings.EqualFold(prev.State, "OPEN")
				curOpen := strings.EqualFold(copyItem.State, "OPEN")
				if (curOpen && !prevOpen) || (curOpen == prevOpen && num < *prev.Number) {
					issuesByFP[fp] = &copyItem
				}
			}
		}
	}

	// Fail closed if the issue list hit issueListLimit and any unmatched nit would be created.
	if len(rawIssueItems) >= issueListLimit {
		hasUnmatchedToCreate := false
		for _, nf := range parsedFiles {
			for _, row := range nf.Rows {
				if row.IssueNumber == 0 && issuesByFP[row.Fingerprint] == nil &&
					(row.StatusBucket == "open" || (opts.BackfillClosed && (row.StatusBucket == "resolved" || row.StatusBucket == "closed"))) {
					hasUnmatchedToCreate = true
					break
				}
			}
			if hasUnmatchedToCreate {
				break
			}
		}
		if hasUnmatchedToCreate {
			return nil, newNitsError(
				"`gh issue list` returned %d issues (limit %d), "+
					"so unmatched nits cannot be safely deduplicated without risking duplicate GitHub issues; "+
					"link existing issue numbers explicitly or reduce nit-labeled issues below the limit",
				len(rawIssueItems),
				issueListLimit,
			)
		}
	}

	// 2. Bulk-fetch labels and ensure `nit` + needed `nit:<category>` labels exist.
	labelsRaw, err := runChecked(
		ctx,
		runner,
		[]string{
			"gh", "label", "list",
			"--repo", ownerRepo,
			"--limit", "200",
			"--json", "name",
		},
		root,
	)
	if err != nil {
		return nil, err
	}

	rawLabelItems, err := parseJSONArrayRaw(labelsRaw, "gh label list")
	if err != nil {
		return nil, err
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
			if row.IssueNumber == 0 && issuesByFP[row.Fingerprint] == nil &&
				(row.StatusBucket == "open" || (opts.BackfillClosed && (row.StatusBucket == "resolved" || row.StatusBucket == "closed"))) {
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
		result.LabelsEnsured = append(result.LabelsEnsured, lbl)
		if !opts.DryRun {
			color, desc := labelMeta(lbl)
			if _, err := runChecked(
				ctx,
				runner,
				[]string{
					"gh", "label", "create", lbl,
					"--repo", ownerRepo,
					"--color", color,
					"--description", desc,
					"--force",
				},
				root,
			); err != nil {
				return nil, err
			}
			existingLabels[strings.ToLower(lbl)] = true
		}
	}

	updatedSet := make(map[string]bool)
	flushFile := func(nf *NitsFile) error {
		if opts.NoWrite || opts.DryRun {
			return nil
		}
		if err := writeContainedNitsFile(
			nf.Path,
			target.containmentRoot,
			RenderNitsFile(nf, false),
			false,
			target.useNitsErr,
		); err != nil {
			return err
		}
		if !updatedSet[nf.RelPosix] {
			updatedSet[nf.RelPosix] = true
			result.FilesUpdated = append(result.FilesUpdated, nf.RelPosix)
		}
		return nil
	}

	resolveIssueByNumber := func(num int) (*ghIssue, error) {
		if cached, ok := issuesByNum[num]; ok {
			return cached, nil
		}
		viewRaw, err := runChecked(
			ctx,
			runner,
			[]string{
				"gh", "issue", "view", strconv.Itoa(num),
				"--repo", ownerRepo,
				"--json", "number,state,stateReason,title,body",
			},
			root,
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
		issuesByNum[num] = &viewed
		return &viewed, nil
	}

	// 3. Reconcile each nit row.
	for _, nf := range parsedFiles {
		fileDirty := false
		for i := range nf.Rows {
			row := &nf.Rows[i]
			var matched *ghIssue

			if row.IssueNumber > 0 {
				var resolveErr error
				matched, resolveErr = resolveIssueByNumber(row.IssueNumber)
				if resolveErr != nil {
					return nil, resolveErr
				}
			} else if fpMatch, ok := issuesByFP[row.Fingerprint]; ok {
				matched = fpMatch
				if matched.Number != nil {
					matchedNum := *matched.Number
					row.IssueNumber = matchedNum
					row.Issue = fmt.Sprintf("#%d", matchedNum)
					fileDirty = true
					result.Linked = append(result.Linked, fmt.Sprintf("%s: #%d (%s)", nf.RelPosix, matchedNum, row.Fingerprint))
				} else {
					result.Linked = append(result.Linked, fmt.Sprintf("%s: (new) (%s)", nf.RelPosix, row.Fingerprint))
				}
			}

			if matched != nil {
				numLabel := "(new)"
				if matched.Number != nil {
					numLabel = fmt.Sprintf("#%d", *matched.Number)
				}
				ghState := strings.ToUpper(matched.State)
				switch row.StatusBucket {
				case "open":
					if ghState == "CLOSED" {
						result.StateMismatches = append(
							result.StateMismatches,
							fmt.Sprintf(
								"%s: %s is CLOSED on GitHub but Open in markdown (not auto-reopened)",
								nf.RelPosix, numLabel,
							),
						)
					} else {
						result.Unchanged++
					}
				case "resolved", "closed":
					if ghState == "OPEN" {
						reason := "not planned"
						comment := fmt.Sprintf("Closed in %s.", nf.RelPosix)
						if row.StatusBucket == "resolved" {
							reason = "completed"
							comment = fmt.Sprintf("Resolved in %s.", nf.RelPosix)
						}
						if !opts.DryRun && matched.Number != nil {
							if _, err := runChecked(
								ctx,
								runner,
								[]string{
									"gh", "issue", "close", strconv.Itoa(*matched.Number),
									"--repo", ownerRepo,
									"--reason", reason,
									"--comment", comment,
								},
								root,
							); err != nil {
								return nil, err
							}
						}
						matched.State = "CLOSED"
						result.Closed = append(result.Closed, fmt.Sprintf("%s: %s (%s)", nf.RelPosix, numLabel, reason))
					} else {
						result.Unchanged++
					}
				default:
					result.Unchanged++
				}
				continue
			}

			// Unmatched row.
			if row.StatusBucket == "open" {
				title := BuildIssueTitle(nf.Category, *row)
				if opts.DryRun {
					issuesByFP[row.Fingerprint] = &ghIssue{
						Number: nil,
						State:  "OPEN",
						Title:  title,
					}
					result.Created = append(result.Created, fmt.Sprintf("%s: %s", nf.RelPosix, title))
					continue
				}
				body := BuildIssueBody(nf, *row)
				out, err := runChecked(
					ctx,
					runner,
					[]string{
						"gh", "issue", "create",
						"--repo", ownerRepo,
						"--title", title,
						"--body", body,
						"--label", "nit",
						"--label", "nit:" + nf.Category,
					},
					root,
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
				issuesByNum[createdNum] = createdObj
				issuesByFP[row.Fingerprint] = createdObj
				row.IssueNumber = createdNum
				row.Issue = fmt.Sprintf("#%d", createdNum)
				result.Created = append(result.Created, fmt.Sprintf("%s: #%d %s", nf.RelPosix, createdNum, title))
				if err := flushFile(nf); err != nil {
					return nil, err
				}
				fileDirty = false
				continue
			}

			if row.StatusBucket == "resolved" || row.StatusBucket == "closed" {
				if !opts.BackfillClosed {
					result.SkippedUnlinkedClosed++
					continue
				}
				title := BuildIssueTitle(nf.Category, *row)
				reason := "not planned"
				comment := fmt.Sprintf("Closed in %s.", nf.RelPosix)
				if row.StatusBucket == "resolved" {
					reason = "completed"
					comment = fmt.Sprintf("Resolved in %s.", nf.RelPosix)
				}
				if opts.DryRun {
					issuesByFP[row.Fingerprint] = &ghIssue{
						Number:      nil,
						State:       "CLOSED",
						StateReason: strings.ReplaceAll(strings.ToUpper(reason), " ", "_"),
						Title:       title,
					}
					result.Created = append(result.Created, fmt.Sprintf("%s: %s", nf.RelPosix, title))
					result.Closed = append(result.Closed, fmt.Sprintf("%s: (new) (%s)", nf.RelPosix, reason))
					continue
				}
				body := BuildIssueBody(nf, *row)
				out, err := runChecked(
					ctx,
					runner,
					[]string{
						"gh", "issue", "create",
						"--repo", ownerRepo,
						"--title", title,
						"--body", body,
						"--label", "nit",
						"--label", "nit:" + nf.Category,
					},
					root,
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
				issuesByNum[createdNum] = createdObj
				issuesByFP[row.Fingerprint] = createdObj
				row.IssueNumber = createdNum
				row.Issue = fmt.Sprintf("#%d", createdNum)
				result.Created = append(result.Created, fmt.Sprintf("%s: #%d %s", nf.RelPosix, createdNum, title))
				// Persist link incrementally before closing so mid-run close failures never orphan the link.
				if err := flushFile(nf); err != nil {
					return nil, err
				}
				fileDirty = false

				if _, err := runChecked(
					ctx,
					runner,
					[]string{
						"gh", "issue", "close", strconv.Itoa(createdNum),
						"--repo", ownerRepo,
						"--reason", reason,
						"--comment", comment,
					},
					root,
				); err != nil {
					return nil, err
				}
				createdObj.State = "CLOSED"
				result.Closed = append(result.Closed, fmt.Sprintf("%s: #%d (%s)", nf.RelPosix, createdNum, reason))
				continue
			}

			result.Unchanged++
		}

		if fileDirty {
			if err := flushFile(nf); err != nil {
				return nil, err
			}
		}
	}

	return result, nil
}
