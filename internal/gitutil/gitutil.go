// Package gitutil provides bounded-timeout, bounded-memory, shell-free git
// execution helpers and segment-aware blocked-staged-glob matching for StewardKit.
package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
)

const (
	// DefaultTimeout bounds git subprocess execution when callers provide a
	// context without a deadline.
	DefaultTimeout = 30 * time.Second

	// DefaultWaitDelay bounds how long exec.Cmd waits for child-inherited I/O
	// pipes to close after context cancellation or process exit.
	DefaultWaitDelay = 2 * time.Second

	// DefaultMaxStdoutBytes caps buffered git stdout in RunGit (64 MiB).
	DefaultMaxStdoutBytes int64 = 64 * 1024 * 1024

	// DefaultMaxStderrBytes caps buffered git stderr in RunGit and DiffToWriter (4 MiB).
	DefaultMaxStderrBytes int64 = 4 * 1024 * 1024

	maxSymrefHops = 5
)

var (
	// ErrInvalidRef indicates a malformed or option-like git ref or remote name.
	ErrInvalidRef = errors.New("invalid git ref")
	// ErrNotGitRepo indicates the target directory is not inside a git work tree.
	ErrNotGitRepo = errors.New("not a git repository")
	// ErrOutputTooLarge indicates a git subprocess exceeded its configured stdout or stderr byte limit.
	ErrOutputTooLarge = errors.New("git command output exceeds maximum allowed size")

	commitOIDHexRE = regexp.MustCompile(`^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$`)
)

// RunResult captures the raw output and exit status of a git command.
type RunResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// LimitedBuffer is a concurrency-safe byte buffer that caps buffered output at
// a fixed byte limit, invokes an optional callback once outside the buffer
// mutex on the first overflow, and returns overflowErr (defaulting to
// ErrOutputTooLarge) once exceeded.
type LimitedBuffer struct {
	mu          sync.Mutex
	buf         bytes.Buffer
	limit       int64
	exceeded    bool
	overflowErr error
	onExceed    func()
}

// NewLimitedBuffer creates a LimitedBuffer capped at limit bytes. If
// overflowErr is nil, ErrOutputTooLarge is returned on overflow. If non-nil,
// onExceed is invoked once outside the buffer mutex when the limit is first
// exceeded.
func NewLimitedBuffer(limit int64, overflowErr error, onExceed func()) *LimitedBuffer {
	if overflowErr == nil {
		overflowErr = ErrOutputTooLarge
	}
	return &LimitedBuffer{
		limit:       limit,
		overflowErr: overflowErr,
		onExceed:    onExceed,
	}
}

// Write appends p up to the remaining byte limit. When writing p would exceed
// the limit, Write buffers up to the remaining capacity, marks the buffer as
// exceeded, invokes onExceed outside the mutex on the first overflow, and
// returns the configured overflow error.
func (b *LimitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	overflowErr := b.overflowErr
	if overflowErr == nil {
		overflowErr = ErrOutputTooLarge
	}
	if b.exceeded {
		b.mu.Unlock()
		return 0, overflowErr
	}
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.exceeded = true
		onExceed := b.onExceed
		b.mu.Unlock()
		if onExceed != nil {
			onExceed()
		}
		return 0, overflowErr
	}
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	return n, err
}

// String returns the buffered bytes as a string.
func (b *LimitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Exceeded reports whether any write attempted to exceed the configured limit.
func (b *LimitedBuffer) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

// ValidateGitRef rejects empty, option-like ('-'), whitespace, or control-character refs.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: must be non-empty", ErrInvalidRef)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%w: %q must not start with '-'", ErrInvalidRef, SanitizeGitErrText(ref))
	}
	for _, r := range ref {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%w: %q must not contain whitespace or control characters", ErrInvalidRef, SanitizeGitErrText(ref))
		}
	}
	return nil
}

// CleanGitEnv returns a copy of the current process environment with any
// existing GIT_TERMINAL_PROMPT entries (case-insensitive) replaced by
// GIT_TERMINAL_PROMPT=0 so headless git invocations never block on prompts.
func CleanGitEnv() []string {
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

// RunCommandWithProcessTree starts cmd, attaches its process tree (for
// cross-OS Job-Object / process-group teardown on cancellation), wires
// runCtx cancellation to terminate the tree, waits for cmd to exit, and
// closes the process-tree handle before returning.
func RunCommandWithProcessTree(runCtx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	pt, _ := fsutil.AttachProcessTree(cmd)
	if pt == nil {
		return cmd.Wait()
	}
	defer pt.Close()
	stopKill := context.AfterFunc(runCtx, pt.Kill)
	err := cmd.Wait()
	stopKill()
	return err
}

// ResolveSafeGit locates a safe git executable outside dir and blocked
// repository-controlled paths.
func ResolveSafeGit(dir string) (string, error) {
	blockedDir := dir
	if blockedDir != "" {
		if fsutil.IsFilesystemRoot(blockedDir) {
			blockedDir = ""
		} else if resolved, err := fsutil.ResolvePathStrictCycles(blockedDir); err == nil && fsutil.IsFilesystemRoot(resolved) {
			blockedDir = ""
		} else if abs, err := filepath.Abs(blockedDir); err == nil && fsutil.IsFilesystemRoot(abs) {
			blockedDir = ""
		}
	}
	gitExe := fsutil.ResolveSafeExecutable("git", blockedDir, fsutil.GitExtraBlockedDirs(dir), "", nil)
	if gitExe == "" {
		return "", fmt.Errorf("resolve git executable: %w", exec.ErrNotFound)
	}
	return gitExe, nil
}

func mergeGitEnv(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	lastIdx := make(map[string]int, len(extra))
	for i, entry := range extra {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		upper := strings.ToUpper(key)
		if upper == "GIT_TERMINAL_PROMPT" {
			continue
		}
		lastIdx[upper] = i
	}
	if len(lastIdx) == 0 {
		return base
	}
	validExtra := make([]string, 0, len(lastIdx))
	for i, entry := range extra {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		if idx, exists := lastIdx[strings.ToUpper(key)]; exists && idx == i {
			validExtra = append(validExtra, entry)
		}
	}
	out := make([]string, 0, len(base)+len(validExtra))
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok {
			if _, overridden := lastIdx[strings.ToUpper(key)]; overridden {
				continue
			}
		}
		out = append(out, entry)
	}
	return append(out, validExtra...)
}

func runGitWithOptions(ctx context.Context, dir string, maxStdout, maxStderr int64, extraEnv []string, args ...string) (RunResult, error) {
	if maxStdout < 0 {
		return RunResult{ExitCode: -1}, fmt.Errorf("maxStdout must be non-negative (got %d)", maxStdout)
	}
	if maxStderr < 0 {
		return RunResult{ExitCode: -1}, fmt.Errorf("maxStderr must be non-negative (got %d)", maxStderr)
	}
	gitExe, err := ResolveSafeGit(dir)
	if err != nil {
		return RunResult{ExitCode: -1}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, DefaultTimeout)
		defer timeoutCancel()
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	gitArgs := make([]string, 0, len(args)+4)
	gitArgs = append(gitArgs, "-C", dir, "-c", "core.fsmonitor=false")
	gitArgs = append(gitArgs, args...)

	cmd := exec.CommandContext(runCtx, gitExe, gitArgs...)
	cmd.Env = mergeGitEnv(CleanGitEnv(), extraEnv)
	cmd.WaitDelay = DefaultWaitDelay
	fsutil.ConfigureProcessGroup(cmd)

	stdout := NewLimitedBuffer(maxStdout, nil, cancelRun)
	stderr := NewLimitedBuffer(maxStderr, nil, cancelRun)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err = RunCommandWithProcessTree(runCtx, cmd)
	res := RunResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}

	if stdout.Exceeded() {
		res.ExitCode = -1
		return res, fmt.Errorf("git stdout exceeded %d bytes: %w", maxStdout, ErrOutputTooLarge)
	}
	if stderr.Exceeded() {
		res.ExitCode = -1
		return res, fmt.Errorf("git stderr exceeded %d bytes: %w", maxStderr, ErrOutputTooLarge)
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return res, fmt.Errorf("git command aborted: %w", ctxErr)
		}
		return res, err
	}
	return res, nil
}

// RunGitWithLimits runs git in dir with direct argument passing (never invokes
// a shell), GIT_TERMINAL_PROMPT=0, a default timeout of DefaultTimeout if ctx
// has no deadline, cmd.WaitDelay = DefaultWaitDelay, and strict stdout/stderr
// byte limits. If output exceeds maxStdout or maxStderr, the child process is
// immediately cancelled and ErrOutputTooLarge is returned.
func RunGitWithLimits(ctx context.Context, dir string, maxStdout, maxStderr int64, args ...string) (RunResult, error) {
	return runGitWithOptions(ctx, dir, maxStdout, maxStderr, nil, args...)
}

// RunGitWithEnv runs git in dir like RunGit while merging extraEnv (KEY=VALUE)
// overrides case-insensitively on top of CleanGitEnv().
func RunGitWithEnv(ctx context.Context, dir string, extraEnv []string, args ...string) (RunResult, error) {
	return runGitWithOptions(ctx, dir, DefaultMaxStdoutBytes, DefaultMaxStderrBytes, extraEnv, args...)
}

// RunGit runs git in dir with direct argument passing (never invokes a shell),
// GIT_TERMINAL_PROMPT=0, DefaultTimeout if ctx has no deadline,
// DefaultWaitDelay, and DefaultMaxStdoutBytes / DefaultMaxStderrBytes output caps.
func RunGit(ctx context.Context, dir string, args ...string) (RunResult, error) {
	return RunGitWithLimits(ctx, dir, DefaultMaxStdoutBytes, DefaultMaxStderrBytes, args...)
}

func wrapGitErr(prefix string, err error, stderr string) error {
	if detail := FormatGitErrDetail(nil, stderr); detail != "" {
		return fmt.Errorf("%s: %w (%s)", prefix, err, detail)
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

// FindGitRootPureFS walks upward from startDir using filesystem metadata only
// (zero subprocesses) to locate the nearest enclosing directory containing a
// ".git" entry (directory or worktree/submodule file). Returns "" if startDir
// is empty, does not exist, is not a directory, or has no enclosing ".git".
func FindGitRootPureFS(startDir string) string {
	trimmed := strings.TrimSpace(startDir)
	if trimmed == "" {
		return ""
	}
	info, err := os.Stat(trimmed)
	if err != nil || !info.IsDir() {
		return ""
	}
	cur := filepath.Clean(trimmed)
	if !filepath.IsAbs(cur) {
		if abs, absErr := filepath.Abs(cur); absErr == nil {
			cur = abs
		}
	}
	for {
		if _, statErr := os.Lstat(filepath.Join(cur, ".git")); statErr == nil {
			return cur
		}
		if fsutil.IsFilesystemRoot(cur) {
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

// RepoRoot returns the git work-tree top-level directory for dir.
func RepoRoot(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("%w (%s): %s", ErrNotGitRepo, SanitizeGitErrText(dir), FormatGitErrDetail(err, res.Stderr))
	}
	top := strings.TrimRight(res.Stdout, "\r\n")
	if top == "" {
		return "", fmt.Errorf("%w: empty toplevel for %s", ErrNotGitRepo, SanitizeGitErrText(dir))
	}
	return top, nil
}

// ResolveRepoSubpath resolves gitToplevel strictly without following symlink
// cycles (falling back to filepath.Clean when gitToplevel cannot be resolved)
// and computes the slash-normalized subpath of resolvedRepo relative to
// resolvedTop. Returns ("", "") when gitToplevel is empty, and an empty
// repoSubpath when resolvedRepo equals or lies outside resolvedTop.
func ResolveRepoSubpath(gitToplevel, resolvedRepo string) (resolvedTop, repoSubpath string) {
	if strings.TrimSpace(gitToplevel) == "" {
		return "", ""
	}
	var err error
	resolvedTop, err = fsutil.ResolveDirStrictCycles(gitToplevel)
	if err != nil {
		resolvedTop = filepath.Clean(gitToplevel)
	}
	if strings.TrimSpace(resolvedRepo) == "" {
		return resolvedTop, ""
	}
	if rel, relErr := filepath.Rel(resolvedTop, resolvedRepo); relErr == nil &&
		rel != "" && rel != "." && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return resolvedTop, filepath.ToSlash(rel)
	}
	return resolvedTop, ""
}

// CurrentBranch returns the current branch name (or "HEAD" when detached).
func CurrentBranch(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", wrapGitErr("determine current branch", err, res.Stderr)
	}
	branch := strings.TrimSpace(res.Stdout)
	if err := ValidateGitRef(branch); err != nil {
		return "", fmt.Errorf("determine current branch: %w", err)
	}
	return branch, nil
}

// InferDefaultBranch infers the default branch name for dir using the standard
// StewardKit precedence: refs/remotes/origin/HEAD (validated via ValidateGitRef)
// -> local main -> local master -> "main".
func InferDefaultBranch(ctx context.Context, dir string) (string, error) {
	inside, err := RunGit(ctx, dir, "rev-parse", "--is-inside-work-tree")
	if err != nil || !strings.EqualFold(strings.TrimSpace(inside.Stdout), "true") {
		return "", fmt.Errorf("%w: %s", ErrNotGitRepo, SanitizeGitErrText(dir))
	}

	originHead, err := RunGit(ctx, dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
	if err == nil {
		refName := strings.TrimSpace(originHead.Stdout)
		refName = strings.TrimPrefix(refName, "origin/")
		if refName != "" && ValidateGitRef(refName) == nil {
			return refName, nil
		}
	}

	if refsRes, err := RunGit(
		ctx, dir,
		"for-each-ref", "--format=%(refname)", "refs/heads/main", "refs/heads/master",
	); err == nil {
		hasMain := false
		hasMaster := false
		for _, line := range strings.Split(refsRes.Stdout, "\n") {
			switch strings.TrimSpace(line) {
			case "refs/heads/main":
				hasMain = true
			case "refs/heads/master":
				hasMaster = true
			}
		}
		if hasMain {
			return "main", nil
		}
		if hasMaster {
			return "master", nil
		}
	}

	return "main", nil
}

// NormalizeBaseBranchName resolves baseRef to its bare branch name across local,
// remote-tracking, and symbolic refs using bounded symbolic-ref resolution.
func NormalizeBaseBranchName(ctx context.Context, dir, baseRef string) (string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return "", err
	}

	fullName := ""
	res, err := RunGit(ctx, dir, "rev-parse", "--symbolic-full-name", baseRef)
	if err == nil {
		fullName = strings.TrimSpace(res.Stdout)
	} else {
		// Handle dangling symbolic refs (e.g. origin/HEAD -> refs/remotes/origin/-evil)
		// where rev-parse --symbolic-full-name fails but symbolic-ref -q resolves the target.
		candidates := []string{baseRef}
		if !strings.HasPrefix(baseRef, "refs/") {
			candidates = append(candidates, "refs/remotes/"+baseRef, "refs/heads/"+baseRef)
		}
		for _, cand := range candidates {
			symRes, symErr := RunGit(ctx, dir, "symbolic-ref", "-q", cand)
			if symErr == nil {
				if target := strings.TrimSpace(symRes.Stdout); target != "" {
					fullName = target
					break
				}
			}
		}
	}

	if fullName != "" {
		if err := ValidateGitRef(fullName); err != nil {
			return "", err
		}
		seen := map[string]bool{fullName: true}
		for range maxSymrefHops {
			symRes, symErr := RunGit(ctx, dir, "symbolic-ref", "-q", fullName)
			if symErr != nil {
				break
			}
			target := strings.TrimSpace(symRes.Stdout)
			if target == "" {
				break
			}
			if err := ValidateGitRef(target); err != nil {
				return "", err
			}
			if seen[target] {
				break
			}
			seen[target] = true
			fullName = target
		}
		if branch, ok := strings.CutPrefix(fullName, "refs/heads/"); ok {
			if err := ValidateGitRef(branch); err != nil {
				return "", err
			}
			return branch, nil
		}
		if remainder, ok := strings.CutPrefix(fullName, "refs/remotes/"); ok {
			if remote, branchName, hasSlash := strings.Cut(remainder, "/"); hasSlash {
				if err := ValidateGitRef(remote); err != nil {
					return "", err
				}
				if err := ValidateGitRef(branchName); err != nil {
					return "", err
				}
				return branchName, nil
			}
		}
	}

	if remainder, ok := strings.CutPrefix(baseRef, "refs/remotes/"); ok {
		if remote, branchName, hasSlash := strings.Cut(remainder, "/"); hasSlash {
			if err := ValidateGitRef(remote); err != nil {
				return "", err
			}
			if err := ValidateGitRef(branchName); err != nil {
				return "", err
			}
			return branchName, nil
		}
	}

	fallback := strings.TrimPrefix(baseRef, "refs/heads/")
	if err := ValidateGitRef(fallback); err != nil {
		return "", err
	}
	return fallback, nil
}

// HeadSHA returns the full commit OID of HEAD.
func HeadSHA(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil {
		return "", wrapGitErr("resolve HEAD commit", err, res.Stderr)
	}
	sha := strings.TrimSpace(res.Stdout)
	if sha == "" {
		return "", errors.New("resolve HEAD commit: empty OID")
	}
	return sha, nil
}

// ResolveCommitRef resolves ref to its full commit OID (40-hex SHA-1 or 64-hex
// SHA-256). When ref contains no '/' and local resolution fails, it falls back
// to refs/remotes/origin/<ref>.
func ResolveCommitRef(ctx context.Context, dir, ref string) (string, error) {
	if err := ValidateGitRef(ref); err != nil {
		return "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	res, err := RunGit(ctx, dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err == nil {
		sha := strings.TrimSpace(res.Stdout)
		if commitOIDHexRE.MatchString(sha) {
			return sha, nil
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}

	if !strings.Contains(ref, "/") {
		remoteRef := "refs/remotes/origin/" + ref
		if ValidateGitRef(remoteRef) == nil {
			rRes, rErr := RunGit(ctx, dir, "rev-parse", "--verify", "--quiet", remoteRef+"^{commit}")
			if rErr == nil {
				sha := strings.TrimSpace(rRes.Stdout)
				if commitOIDHexRE.MatchString(sha) {
					return sha, nil
				}
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
		}
	}

	safeRef := SanitizeGitErrText(ref)
	if err != nil {
		return "", wrapGitErr(fmt.Sprintf("resolve commit ref %q", safeRef), err, res.Stderr)
	}
	return "", fmt.Errorf("resolve commit ref %q: unexpected commit OID", safeRef)
}

// HasRemote reports whether a git remote with the exact name exists in dir.
func HasRemote(ctx context.Context, dir, name string) (bool, error) {
	if err := ValidateGitRef(name); err != nil {
		return false, err
	}
	res, err := RunGit(ctx, dir, "remote")
	if err != nil {
		return false, wrapGitErr("list git remotes", err, res.Stderr)
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimRight(line, "\r") == name {
			return true, nil
		}
	}
	return false, nil
}

func parseNULPaths(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// StagedFiles returns the repo-relative paths of added, copied, modified, or
// renamed files currently staged in the git index.
func StagedFiles(ctx context.Context, dir string) ([]string, error) {
	res, err := RunGit(
		ctx,
		dir,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z",
	)
	if err != nil {
		return nil, wrapGitErr("list staged files", err, res.Stderr)
	}
	return parseNULPaths(res.Stdout), nil
}

// ChangedFiles returns the paths changed between baseRef and HEAD (baseRef..HEAD).
func ChangedFiles(ctx context.Context, dir, baseRef string) ([]string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return nil, err
	}
	diffRange := baseRef + "..HEAD"
	res, err := RunGit(
		ctx,
		dir,
		"-c", "core.quotepath=false",
		"diff", "--no-ext-diff", "--no-textconv", "--no-color", "--name-only", "-z",
		diffRange, "--",
	)
	if err != nil {
		return nil, wrapGitErr("list changed files for "+SanitizeGitErrText(diffRange), err, res.Stderr)
	}
	return parseNULPaths(res.Stdout), nil
}

// DiffStat returns the `git diff --stat` summary for baseRef..HEAD.
func DiffStat(ctx context.Context, dir, baseRef string) (string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return "", err
	}
	diffRange := baseRef + "..HEAD"
	res, err := RunGit(
		ctx,
		dir,
		"-c", "core.quotepath=false",
		"diff", "--no-ext-diff", "--no-textconv", "--no-color", "--stat",
		diffRange, "--",
	)
	if err != nil {
		return "", wrapGitErr("generate diff stat for "+SanitizeGitErrText(diffRange), err, res.Stderr)
	}
	return strings.TrimRight(res.Stdout, "\r\n"), nil
}

func normalizeExcludePath(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	return strings.Trim(norm, "/")
}

func buildDiffArgs(baseRef string, excludePaths []string) []string {
	diffRange := baseRef + "..HEAD"
	args := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--src-prefix=a/",
		"--dst-prefix=b/",
		diffRange,
		"--",
		".",
	}
	for _, raw := range excludePaths {
		norm := normalizeExcludePath(raw)
		if norm == "" {
			continue
		}
		args = append(args, ":(exclude,literal)"+norm)
	}
	return args
}

// Diff returns the unified diff for baseRef..HEAD, optionally excluding literal
// repo-relative file or directory paths via git `:(exclude,literal)` pathspecs.
func Diff(ctx context.Context, dir, baseRef string, excludePaths ...string) (string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return "", err
	}
	diffRange := baseRef + "..HEAD"
	args := buildDiffArgs(baseRef, excludePaths)
	res, err := RunGit(ctx, dir, args...)
	if err != nil {
		return "", wrapGitErr("generate diff for "+SanitizeGitErrText(diffRange), err, res.Stderr)
	}
	return res.Stdout, nil
}

// DiffToWriter streams the unified diff for baseRef..HEAD directly to w without
// buffering the full diff in memory, while enforcing DefaultTimeout (if ctx has
// no deadline), DefaultWaitDelay, ValidateGitRef(baseRef), and bounded stderr.
func DiffToWriter(ctx context.Context, dir, baseRef string, w io.Writer, excludePaths ...string) error {
	if w == nil {
		return errors.New("DiffToWriter: output writer must not be nil")
	}
	if err := ValidateGitRef(baseRef); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, DefaultTimeout)
		defer timeoutCancel()
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	diffRange := baseRef + "..HEAD"
	safeDiffRange := SanitizeGitErrText(diffRange)
	gitExe, err := ResolveSafeGit(dir)
	if err != nil {
		return fmt.Errorf("generate diff for %s: %w", safeDiffRange, err)
	}
	diffArgs := buildDiffArgs(baseRef, excludePaths)
	gitArgs := make([]string, 0, len(diffArgs)+4)
	gitArgs = append(gitArgs, "-C", dir, "-c", "core.fsmonitor=false")
	gitArgs = append(gitArgs, diffArgs...)

	cmd := exec.CommandContext(runCtx, gitExe, gitArgs...)
	cmd.Env = CleanGitEnv()
	cmd.WaitDelay = DefaultWaitDelay
	fsutil.ConfigureProcessGroup(cmd)
	cmd.Stdout = w

	stderr := NewLimitedBuffer(DefaultMaxStderrBytes, nil, cancelRun)
	cmd.Stderr = stderr

	err = RunCommandWithProcessTree(runCtx, cmd)
	if stderr.Exceeded() {
		return fmt.Errorf("generate diff for %s: git stderr exceeded %d bytes: %w", safeDiffRange, DefaultMaxStderrBytes, ErrOutputTooLarge)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("generate diff for %s: git command aborted: %w", safeDiffRange, ctxErr)
		}
		return wrapGitErr("generate diff for "+safeDiffRange, err, stderr.String())
	}
	return nil
}

// DiffNumstatEntry represents one file record from `git diff --numstat -z --no-renames`.
type DiffNumstatEntry struct {
	Path    string
	Added   int
	Deleted int
	Binary  bool
}

// ParseDiffNumstatZ parses NUL-delimited `git diff --numstat -z --no-renames`
// output into DiffNumstatEntry records (`<added>\t<deleted>\t<path>\0`, or
// `-\t-\t<path>\0` for binary files). Literal backslashes, spaces, tabs, and
// newlines in file paths are preserved verbatim; empty or malformed chunks are
// safely ignored.
func ParseDiffNumstatZ(raw string) []DiffNumstatEntry {
	if raw == "" {
		return []DiffNumstatEntry{}
	}
	chunks := strings.Split(raw, "\x00")
	entries := make([]DiffNumstatEntry, 0, len(chunks))
	for _, rec := range chunks {
		if rec == "" {
			continue
		}
		addedStr, rest, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		deletedStr, filePath, ok := strings.Cut(rest, "\t")
		if !ok || filePath == "" {
			continue
		}
		if addedStr == "-" && deletedStr == "-" {
			entries = append(entries, DiffNumstatEntry{
				Path:   filePath,
				Binary: true,
			})
			continue
		}
		added, errA := strconv.Atoi(addedStr)
		deleted, errD := strconv.Atoi(deletedStr)
		if errA != nil || errD != nil || added < 0 || deleted < 0 {
			continue
		}
		entries = append(entries, DiffNumstatEntry{
			Path:    filePath,
			Added:   added,
			Deleted: deleted,
		})
	}
	return entries
}

func wrapDiffNumstatErr(diffRange string, err error, stderr string) error {
	label := "generate diff numstat"
	if diffRange != "" {
		label += " for " + SanitizeGitErrText(diffRange)
	}
	return wrapGitErr(label, err, stderr)
}

// DiffNumstat executes `git diff --numstat -z --no-renames` in dir and returns
// per-file addition, deletion, and binary stats.
//
// When stagedOnly is true, `--cached` is passed (comparing the index against
// HEAD, or against diffRange if non-empty). When stagedOnly is false and
// diffRange is non-empty, diffRange (e.g. "main..HEAD", "main...HEAD", or
// "main") is validated via ValidateGitRef and passed to git diff. When paths is
// non-empty, paths are formatted as literal pathspecs (`:(literal)` or
// `:(icase,literal)` when caseInsensitive is true) and chunked within
// GitCmdBudgetBytes so pathspec magic/globs cannot expand and command-line
// length stays bounded.
func DiffNumstat(ctx context.Context, dir string, diffRange string, stagedOnly bool, paths []string, caseInsensitive bool) ([]DiffNumstatEntry, error) {
	if diffRange != "" {
		if err := ValidateGitRef(diffRange); err != nil {
			return nil, err
		}
	}
	for _, p := range paths {
		if p == "" || strings.ContainsRune(p, 0) {
			return nil, errors.New("DiffNumstat path must be non-empty and contain no NUL bytes")
		}
	}
	baseArgs := make([]string, 0, 12)
	baseArgs = append(baseArgs,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--no-renames",
		"--numstat",
		"-z",
	)
	if stagedOnly {
		baseArgs = append(baseArgs, "--cached")
	}
	if diffRange != "" {
		baseArgs = append(baseArgs, diffRange)
	}
	baseArgs = append(baseArgs, "--")

	if len(paths) == 0 {
		res, err := RunGit(ctx, dir, baseArgs...)
		if err != nil {
			return nil, wrapDiffNumstatErr(diffRange, err, res.Stderr)
		}
		return ParseDiffNumstatZ(res.Stdout), nil
	}

	batches := ChunkLiteralPathspecs(dir, baseArgs, paths, caseInsensitive, GitCmdBudgetBytes())
	entries := make([]DiffNumstatEntry, 0, len(paths))
	var seen map[string]bool
	if len(batches) > 1 {
		seen = make(map[string]bool, len(paths))
	}
	for _, batch := range batches {
		args := make([]string, 0, len(baseArgs)+len(batch))
		args = append(args, baseArgs...)
		args = append(args, batch...)
		res, err := RunGit(ctx, dir, args...)
		if err != nil {
			return nil, wrapDiffNumstatErr(diffRange, err, res.Stderr)
		}
		for _, ent := range ParseDiffNumstatZ(res.Stdout) {
			if seen != nil {
				if seen[ent.Path] {
					continue
				}
				seen[ent.Path] = true
			}
			entries = append(entries, ent)
		}
	}
	return entries, nil
}

// IsWorkingTreeClean reports whether dir has no staged, unstaged, or untracked changes.
func IsWorkingTreeClean(ctx context.Context, dir string) (bool, error) {
	res, err := RunGit(ctx, dir, "-c", "core.quotepath=false", "status", "--porcelain", "-z")
	if err != nil {
		return false, wrapGitErr("inspect working tree status", err, res.Stderr)
	}
	return len(res.Stdout) == 0, nil
}
