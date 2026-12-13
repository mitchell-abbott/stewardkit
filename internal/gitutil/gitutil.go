// Package gitutil provides bounded-timeout, shell-free git execution helpers
// and segment-aware blocked-staged-glob matching for StewardKit.
package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultTimeout bounds git subprocess execution when callers provide a
	// context without a deadline.
	DefaultTimeout = 30 * time.Second

	maxSymrefHops = 5
)

var (
	// ErrInvalidRef indicates a malformed or option-like git ref or remote name.
	ErrInvalidRef = errors.New("invalid git ref")
	// ErrNotGitRepo indicates the target directory is not inside a git work tree.
	ErrNotGitRepo = errors.New("not a git repository")
)

// RunResult captures the raw output and exit status of a git command.
type RunResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// ValidateGitRef rejects empty, option-like ('-'), whitespace, or control-character refs.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: must be non-empty", ErrInvalidRef)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%w: %q must not start with '-'", ErrInvalidRef, ref)
	}
	for _, r := range ref {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %q must not contain whitespace or control characters", ErrInvalidRef, ref)
		}
	}
	return nil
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

// RunGit runs git in dir with direct argument passing (never invokes a shell),
// GIT_TERMINAL_PROMPT=0, and a default timeout of DefaultTimeout if ctx has no deadline.
func RunGit(ctx context.Context, dir string, args ...string) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	gitArgs := make([]string, 0, len(args)+2)
	gitArgs = append(gitArgs, "-C", dir)
	gitArgs = append(gitArgs, args...)

	cmd := exec.CommandContext(ctx, "git", gitArgs...)
	cmd.Env = cleanGitEnv()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := RunResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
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

// RepoRoot returns the git work-tree top-level directory for dir.
func RepoRoot(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("%w (%s): %s", ErrNotGitRepo, dir, strings.TrimSpace(res.Stderr))
	}
	top := strings.TrimRight(res.Stdout, "\r\n")
	if top == "" {
		return "", fmt.Errorf("%w: empty toplevel for %s", ErrNotGitRepo, dir)
	}
	return top, nil
}

// CurrentBranch returns the current branch name (or "HEAD" when detached).
func CurrentBranch(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", fmt.Errorf("determine current branch: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout), nil
}

// InferDefaultBranch infers the default branch name for dir using the standard
// StewardKit precedence: refs/remotes/origin/HEAD -> local main -> local master -> "main".
func InferDefaultBranch(ctx context.Context, dir string) (string, error) {
	inside, err := RunGit(ctx, dir, "rev-parse", "--is-inside-work-tree")
	if err != nil || !strings.EqualFold(strings.TrimSpace(inside.Stdout), "true") {
		return "", fmt.Errorf("%w: %s", ErrNotGitRepo, dir)
	}

	originHead, err := RunGit(ctx, dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
	if err == nil {
		refName := strings.TrimSpace(originHead.Stdout)
		refName = strings.TrimPrefix(refName, "origin/")
		if refName != "" {
			return refName, nil
		}
	}

	for _, candidate := range []string{"main", "master"} {
		if _, err := RunGit(ctx, dir, "show-ref", "--verify", "--quiet", "refs/heads/"+candidate); err == nil {
			return candidate, nil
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

	res, err := RunGit(ctx, dir, "rev-parse", "--symbolic-full-name", baseRef)
	if err == nil {
		fullName := strings.TrimSpace(res.Stdout)
		if fullName != "" {
			seen := map[string]bool{fullName: true}
			for range maxSymrefHops {
				if strings.HasPrefix(fullName, "-") {
					break
				}
				symRes, symErr := RunGit(ctx, dir, "symbolic-ref", "-q", fullName)
				if symErr != nil {
					break
				}
				target := strings.TrimSpace(symRes.Stdout)
				if target == "" || seen[target] {
					break
				}
				seen[target] = true
				fullName = target
			}
			if branch, ok := strings.CutPrefix(fullName, "refs/heads/"); ok {
				return branch, nil
			}
			if remainder, ok := strings.CutPrefix(fullName, "refs/remotes/"); ok {
				if _, branchName, hasSlash := strings.Cut(remainder, "/"); hasSlash && branchName != "" {
					return branchName, nil
				}
			}
		}
	}

	return strings.TrimPrefix(baseRef, "refs/heads/"), nil
}

// HeadSHA returns the full commit OID of HEAD.
func HeadSHA(ctx context.Context, dir string) (string, error) {
	res, err := RunGit(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve HEAD commit: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	sha := strings.TrimSpace(res.Stdout)
	if sha == "" {
		return "", errors.New("resolve HEAD commit: empty OID")
	}
	return sha, nil
}

// HasRemote reports whether a git remote with the exact name exists in dir.
func HasRemote(ctx context.Context, dir, name string) (bool, error) {
	if err := ValidateGitRef(name); err != nil {
		return false, err
	}
	res, err := RunGit(ctx, dir, "remote")
	if err != nil {
		return false, fmt.Errorf("list git remotes: %w (%s)", err, strings.TrimSpace(res.Stderr))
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
		return nil, fmt.Errorf("list staged files: %w (%s)", err, strings.TrimSpace(res.Stderr))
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
		return nil, fmt.Errorf("list changed files for %s: %w (%s)", diffRange, err, strings.TrimSpace(res.Stderr))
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
		return "", fmt.Errorf("generate diff stat for %s: %w (%s)", diffRange, err, strings.TrimSpace(res.Stderr))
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

// Diff returns the unified diff for baseRef..HEAD, optionally excluding literal
// repo-relative file or directory paths via git `:(exclude,literal)` pathspecs.
func Diff(ctx context.Context, dir, baseRef string, excludePaths ...string) (string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return "", err
	}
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
	res, err := RunGit(ctx, dir, args...)
	if err != nil {
		return "", fmt.Errorf("generate diff for %s: %w (%s)", diffRange, err, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

// IsWorkingTreeClean reports whether dir has no staged, unstaged, or untracked changes.
func IsWorkingTreeClean(ctx context.Context, dir string) (bool, error) {
	res, err := RunGit(ctx, dir, "-c", "core.quotepath=false", "status", "--porcelain", "-z")
	if err != nil {
		return false, fmt.Errorf("inspect working tree status: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	return len(res.Stdout) == 0, nil
}
