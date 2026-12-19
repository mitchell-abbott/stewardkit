package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
	"github.com/mitchell-abbott/stewardkit/internal/testparity"
)

var (
	oidHexRE = regexp.MustCompile(`^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$`)
	// Linear-time RE2 patterns matching machine-specific workstation paths and
	// Antigravity scratchpad paths without embedding workstation path literals.
	machineUserPathRE = regexp.MustCompile(`(?i)(?:^|[\s"'(\[=:,])(?:/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+)`)
	scratchpadPathRE  = regexp.MustCompile(`(?i)\.gemini[/\\]antigravity[/\\]brain[/\\]`)
	gitScissorsLine   = "# ------------------------ >8 ------------------------"
)

func lookupEnv(env map[string]string, key string) string {
	if env != nil {
		return env[key]
	}
	return os.Getenv(key)
}

func isWinPlatform(platform string) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = runtime.GOOS
	}
	return p == "windows" || p == "win32"
}

func isZeroOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	return strings.Trim(oid, "0") == ""
}

func parseNULList(raw string) []string {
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

func resolveEffectiveDefaultBranch(ctx context.Context, gitTop string, cfg *config.Config, explicitBase string) string {
	if b := strings.TrimSpace(explicitBase); b != "" {
		return b
	}
	if cfg != nil {
		if b := strings.TrimSpace(cfg.Git.DefaultBranch); b != "" {
			return b
		}
	}
	if inferred, err := gitutil.InferDefaultBranch(ctx, gitTop); err == nil && strings.TrimSpace(inferred) != "" {
		return strings.TrimSpace(inferred)
	}
	return "main"
}

func currentBranchOrUnborn(ctx context.Context, gitTop string) string {
	if branch, err := gitutil.CurrentBranch(ctx, gitTop); err == nil && branch != "" {
		return branch
	}
	// Unborn HEAD (before initial commit): read symbolic HEAD directly.
	res, err := gitutil.RunGit(ctx, gitTop, "symbolic-ref", "--short", "HEAD")
	if err == nil {
		return strings.TrimSpace(res.Stdout)
	}
	return ""
}

func normalizeConfigRelPath(raw string, platform string) string {
	s := strings.TrimSpace(raw)
	if isWinPlatform(platform) {
		s = strings.ReplaceAll(s, `\`, "/")
	}
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	return strings.Trim(s, "/")
}

func pathMatchesProtectedEntry(relPath, protectedEntry string, caseInsensitive bool, platform string) bool {
	pat := normalizeConfigRelPath(protectedEntry, platform)
	if pat == "" {
		return false
	}
	cand := relPath
	for strings.HasPrefix(cand, "./") {
		cand = cand[2:]
	}
	cand = strings.TrimRight(cand, "/")
	if caseInsensitive {
		candLower := strings.ToLower(cand)
		patLower := strings.ToLower(pat)
		return candLower == patLower || strings.HasPrefix(candLower, patLower+"/")
	}
	return cand == pat || strings.HasPrefix(cand, pat+"/")
}

func matchProtectedFiles(paths []string, protected []string, caseInsensitive bool, platform string) []string {
	if len(paths) == 0 || len(protected) == 0 {
		return nil
	}
	var hits []string
	seen := make(map[string]bool)
	for _, p := range paths {
		for _, prot := range protected {
			if pathMatchesProtectedEntry(p, prot, caseInsensitive, platform) {
				if !seen[p] {
					seen[p] = true
					hits = append(hits, p)
				}
				break
			}
		}
	}
	slices.Sort(hits)
	return hits
}

func toRepoRelativePaths(gitPaths []string, repoSubpath string, caseInsensitive bool) []string {
	if repoSubpath == "" {
		return gitPaths
	}
	prefix := strings.Trim(repoSubpath, "/") + "/"
	prefixLower := strings.ToLower(prefix)
	out := make([]string, 0, len(gitPaths))
	for _, p := range gitPaths {
		if caseInsensitive {
			if strings.HasPrefix(strings.ToLower(p), prefixLower) {
				out = append(out, p[len(prefix):])
			}
		} else if rel, ok := strings.CutPrefix(p, prefix); ok {
			out = append(out, rel)
		}
	}
	return out
}

func runCheckBarHookCheck(
	ctx context.Context,
	resolvedRepo, gitTop string,
	effectiveBase string,
	hasHead bool,
	allowProtected bool,
	homeDir string,
) checks.CheckResult {
	if !hasHead {
		return checks.CheckResult{
			Name:   "check_bar",
			Status: checks.StatusPass,
			Detail: "unborn HEAD: check-bar deferred until initial commit exists",
		}
	}

	var basePtr *string
	if effectiveBase != "" && gitutil.ValidateGitRef(effectiveBase) == nil {
		if _, err := gitutil.RunGit(ctx, gitTop, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}"); err == nil {
			b := effectiveBase
			basePtr = &b
		}
	}

	barRep, err := checkbar.RunCheckBar(ctx, resolvedRepo, checkbar.Options{
		BaseRef:        basePtr,
		AllowProtected: allowProtected,
		HomeDir:        homeDir,
	})
	if err != nil {
		return checks.CheckResult{
			Name:   "check_bar",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("check-bar failed: %s", prescreens.SanitizeSubprocessErrorText(err.Error())),
		}
	}
	if !barRep.OK {
		var failed []string
		for _, c := range barRep.Checks {
			if c.Status == checks.StatusFail {
				failed = append(failed, fmt.Sprintf("%s (%s)", c.Name, prescreens.RedactSecretsInText(c.Detail)))
			}
		}
		detail := "one or more Bar checks failed"
		if len(failed) > 0 {
			detail = strings.Join(failed, "; ")
		}
		return checks.CheckResult{
			Name:   "check_bar",
			Status: checks.StatusFail,
			Detail: detail,
		}
	}
	return checks.CheckResult{
		Name:   "check_bar",
		Status: checks.StatusPass,
		Detail: "all automated Bar checks passed",
	}
}

func runTestsParityHookCheck(resolvedRepo string, cfg *config.Config) checks.CheckResult {
	if cfg == nil || (!cfg.Bar.RequireTestsDocParity && !cfg.Tests.CheckDocReaders) {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "tests parity and doc-reader checks disabled by config",
		}
	}

	if cfg.Bar.RequireTestsDocParity {
		rep, err := testparity.CheckTestsParity(resolvedRepo, testparity.CheckOptions{
			DocsTestsPath:  cfg.Docs.Tests,
			TestRoots:      cfg.Tests.Roots,
			IgnoreGlobs:    cfg.Tests.IgnoreGlobs,
			SkipDocReaders: !cfg.Tests.CheckDocReaders,
		})
		if err != nil {
			return checks.CheckResult{
				Name:   "tests_parity",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("check-tests error: %s", prescreens.RedactSecretsInText(err.Error())),
			}
		}
		if !rep.OK() {
			return checks.CheckResult{
				Name:   "tests_parity",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf(
					"tests parity failed (missing=%d, extra=%d, wrong_section=%d, duplicates=%d, doc_readers=%d, parse_errors=%d)",
					len(rep.Missing),
					len(rep.Extra),
					len(rep.WrongSection),
					len(rep.Duplicates),
					len(rep.DocReaders),
					len(rep.ParseErrors),
				),
			}
		}
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusPass,
			Detail: "docs/tests parity and doc-reader checks passed",
		}
	}

	docReaders, parseErrs, err := testparity.FindDocReaderTests(resolvedRepo, testparity.FindDocReadersOptions{
		TestRoots:          cfg.Tests.Roots,
		IgnoreGlobs:        cfg.Tests.IgnoreGlobs,
		CollectParseErrors: true,
	})
	if err != nil {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("doc-reader check error: %s", prescreens.RedactSecretsInText(err.Error())),
		}
	}
	if len(docReaders) > 0 || len(parseErrs) > 0 {
		return checks.CheckResult{
			Name:   "tests_parity",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("doc-reader check failed (doc_readers=%d, parse_errors=%d)", len(docReaders), len(parseErrs)),
		}
	}
	return checks.CheckResult{
		Name:   "tests_parity",
		Status: checks.StatusPass,
		Detail: "zero doc-reading tests detected",
	}
}

func summarizeHookChecks(hookName string, list []checks.CheckResult) (blocked bool, summary string) {
	var failedNames []string
	for _, c := range list {
		if c.Status == checks.StatusFail {
			failedNames = append(failedNames, c.Name)
		}
	}
	if len(failedNames) > 0 {
		return true, fmt.Sprintf("%s blocked by %d check(s): %s", hookName, len(failedNames), strings.Join(failedNames, ", "))
	}
	return false, fmt.Sprintf("%s passed (%d checks)", hookName, len(list))
}

func runPreCommitHook(
	ctx context.Context,
	resolvedRepo, gitTop, repoSubpath string,
	cfg *config.Config,
	effectiveBase string,
	caseInsensitive, hasHead bool,
	opts GitHookOptions,
) []checks.CheckResult {
	results := make([]checks.CheckResult, 0, 7)

	allowDefaultBranch := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_DEFAULT_BRANCH") == "1"
	allowProtected := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_PROTECTED") == "1"

	// 1. default_branch
	branch := currentBranchOrUnborn(ctx, gitTop)
	if branch != "" && branch != "HEAD" && branch == effectiveBase {
		if allowDefaultBranch {
			results = append(results, checks.CheckResult{
				Name:   "default_branch",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("direct commit on default branch %s allowed via STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", branch),
			})
		} else {
			results = append(results, checks.CheckResult{
				Name:   "default_branch",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("direct commit on default branch %s is blocked; switch to a feature branch or set STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", branch),
			})
		}
	} else {
		detail := "not on default branch"
		if branch != "" {
			detail = fmt.Sprintf("branch %s != default branch %s", branch, effectiveBase)
		}
		results = append(results, checks.CheckResult{
			Name:   "default_branch",
			Status: checks.StatusPass,
			Detail: detail,
		})
	}

	// Collect staged files (ACMR for blocked globs; ACMRD for protected files & sync).
	stagedACMR, stagedErr := gitutil.StagedFiles(ctx, gitTop)
	stagedAllRes, stagedAllErr := gitutil.RunGit(
		ctx, gitTop,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--name-only", "--diff-filter=ACMRD", "-z",
	)
	stagedAll := parseNULList(stagedAllRes.Stdout)

	// 2. blocked_staged_globs
	if stagedErr != nil {
		results = append(results, checks.CheckResult{
			Name:   "blocked_staged_globs",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to list staged files: %s", prescreens.SanitizeSubprocessErrorText(stagedErr.Error())),
		})
	} else {
		candidates := stagedACMR
		if repoSubpath != "" {
			candidates = append(slices.Clone(stagedACMR), toRepoRelativePaths(stagedACMR, repoSubpath, caseInsensitive)...)
		}
		blocked := gitutil.MatchBlockedStagedGlobs(candidates, cfg.Git.BlockedStagedGlobs)
		if len(blocked) > 0 {
			seen := make(map[string]bool, len(blocked))
			uniq := make([]string, 0, len(blocked))
			for _, b := range blocked {
				if !seen[b] {
					seen[b] = true
					uniq = append(uniq, prescreens.RedactSecretsInText(b))
				}
			}
			slices.Sort(uniq)
			results = append(results, checks.CheckResult{
				Name:   "blocked_staged_globs",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("staged file(s) match git.blocked_staged_globs: %s", strings.Join(uniq, ", ")),
			})
		} else {
			results = append(results, checks.CheckResult{
				Name:   "blocked_staged_globs",
				Status: checks.StatusPass,
				Detail: "no staged files match git.blocked_staged_globs",
			})
		}
	}

	// 3. protected_files
	if stagedAllErr != nil {
		results = append(results, checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect staged files for protected_files: %s", gitutil.FormatGitErrDetail(stagedAllErr, stagedAllRes.Stderr)),
		})
	} else {
		relStaged := toRepoRelativePaths(stagedAll, repoSubpath, caseInsensitive)
		hits := matchProtectedFiles(relStaged, cfg.Bar.ProtectedFiles, caseInsensitive, opts.Platform)
		if len(hits) > 0 {
			redHits := prescreens.RedactStringSlice(hits)
			if allowProtected {
				results = append(results, checks.CheckResult{
					Name:   "protected_files",
					Status: checks.StatusPass,
					Detail: fmt.Sprintf("staged protected file(s) allowed via STEWARDKIT_ALLOW_PROTECTED=1: %s", strings.Join(redHits, ", ")),
				})
			} else {
				results = append(results, checks.CheckResult{
					Name:   "protected_files",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("unapproved staged edit to bar.protected_files: %s (set STEWARDKIT_ALLOW_PROTECTED=1 after owner approval)", strings.Join(redHits, ", ")),
				})
			}
		} else {
			results = append(results, checks.CheckResult{
				Name:   "protected_files",
				Status: checks.StatusPass,
				Detail: "no staged modifications to bar.protected_files",
			})
		}
	}

	// 4. secret_scan
	diffRes, diffErr := gitutil.RunGit(
		ctx, gitTop,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-U0", "--",
	)
	if diffErr != nil {
		results = append(results, checks.CheckResult{
			Name:   "secret_scan",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect staged diff for secrets: %s", gitutil.FormatGitErrDetail(diffErr, diffRes.Stderr)),
		})
	} else {
		findings := prescreens.ScanDiffSecrets(diffRes.Stdout, repoSubpath, nil)
		if len(findings) > 0 {
			var parts []string
			for _, f := range findings {
				ln := 0
				if f.Line != nil {
					ln = *f.Line
				}
				parts = append(parts, fmt.Sprintf("%s:%d (%s)", prescreens.RedactSecretsInText(f.Path), ln, f.RuleID))
			}
			results = append(results, checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("secret(s) detected in staged diff: %s", strings.Join(parts, ", ")),
			})
		} else {
			results = append(results, checks.CheckResult{
				Name:   "secret_scan",
				Status: checks.StatusPass,
				Detail: "no secrets detected in staged diff",
			})
		}
	}

	// 5. repo_sync
	if cfg.Mode == config.ModeProject {
		managedSet := make(map[string]bool)
		managedSet[strings.ToLower(config.ConfigFilename)] = true
		for _, t := range harnesses.RepoManagedTargets(cfg) {
			managedSet[strings.ToLower(normalizeConfigRelPath(t.RelPath, opts.Platform))] = true
		}
		relStaged := toRepoRelativePaths(stagedAll, repoSubpath, caseInsensitive)
		syncTouched := false
		for _, p := range relStaged {
			if managedSet[strings.ToLower(normalizeConfigRelPath(p, opts.Platform))] {
				syncTouched = true
				break
			}
		}
		if syncTouched {
			drifted, warnings := installer.CheckSyncDrift(ctx, resolvedRepo, cfg)
			if len(drifted) > 0 || len(warnings) > 0 {
				detail := strings.Join(prescreens.RedactStringSlice(warnings), "; ")
				if detail == "" {
					detail = fmt.Sprintf("managed instruction file(s) out of sync: %s — run 'stewardkit sync'", strings.Join(prescreens.RedactStringSlice(drifted), ", "))
				}
				results = append(results, checks.CheckResult{
					Name:   "repo_sync",
					Status: checks.StatusFail,
					Detail: detail,
				})
			} else {
				results = append(results, checks.CheckResult{
					Name:   "repo_sync",
					Status: checks.StatusPass,
					Detail: "managed harness instruction files are in sync",
				})
			}
		} else {
			results = append(results, checks.CheckResult{
				Name:   "repo_sync",
				Status: checks.StatusPass,
				Detail: "no managed harness instruction files staged",
			})
		}
	} else {
		results = append(results, checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "global mode: repo sync check not applicable",
		})
	}

	// 6. check_bar
	results = append(results, runCheckBarHookCheck(ctx, resolvedRepo, gitTop, effectiveBase, hasHead, allowProtected, opts.HomeDir))

	// 7. tests_parity
	results = append(results, runTestsParityHookCheck(resolvedRepo, cfg))

	return results
}

type prePushUpdate struct {
	LocalRef  string
	LocalSHA  string
	RemoteRef string
	RemoteSHA string
}

func parsePrePushStdin(stdin io.Reader) ([]prePushUpdate, error) {
	if stdin == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxPrePushStdinBytes+1))
	if err != nil {
		return nil, wrapHooksError(err, "unable to read pre-push stdin: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	if int64(len(raw)) > maxPrePushStdinBytes {
		return nil, newHooksError("pre-push stdin exceeds maximum size (%d bytes)", maxPrePushStdinBytes)
	}

	var updates []prePushUpdate
	for lineNo, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, newHooksError("malformed pre-push refspec on line %d (expected 4 whitespace-separated fields)", lineNo+1)
		}
		localRef, localSHA, remoteRef, remoteSHA := fields[0], fields[1], fields[2], fields[3]
		if !isZeroOID(localSHA) && !oidHexRE.MatchString(localSHA) {
			return nil, newHooksError("invalid local OID %q on pre-push line %d", prescreens.RedactSecretsInText(localSHA), lineNo+1)
		}
		if !isZeroOID(remoteSHA) && !oidHexRE.MatchString(remoteSHA) {
			return nil, newHooksError("invalid remote OID %q on pre-push line %d", prescreens.RedactSecretsInText(remoteSHA), lineNo+1)
		}
		updates = append(updates, prePushUpdate{
			LocalRef:  localRef,
			LocalSHA:  localSHA,
			RemoteRef: remoteRef,
			RemoteSHA: remoteSHA,
		})
	}
	return updates, nil
}

func runPrePushHook(
	ctx context.Context,
	resolvedRepo, gitTop string,
	cfg *config.Config,
	effectiveBase string,
	hasHead bool,
	stdin io.Reader,
	opts GitHookOptions,
) ([]checks.CheckResult, error) {
	updates, err := parsePrePushStdin(stdin)
	if err != nil {
		return nil, err
	}

	allowDefaultBranch := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_DEFAULT_BRANCH") == "1"
	allowProtected := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_PROTECTED") == "1"

	results := make([]checks.CheckResult, 0, 5)

	// 1. no_force_push
	var nonFFRefs []string
	for _, u := range updates {
		if isZeroOID(u.LocalSHA) || isZeroOID(u.RemoteSHA) {
			continue
		}
		if _, ancErr := gitutil.RunGit(ctx, gitTop, "merge-base", "--is-ancestor", u.RemoteSHA, u.LocalSHA); ancErr != nil {
			nonFFRefs = append(nonFFRefs, prescreens.RedactSecretsInText(u.RemoteRef))
		}
	}
	if len(nonFFRefs) > 0 {
		results = append(results, checks.CheckResult{
			Name:   "no_force_push",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("force-push / non-fast-forward update blocked for: %s", strings.Join(nonFFRefs, ", ")),
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "no_force_push",
			Status: checks.StatusPass,
			Detail: "no force-push or non-fast-forward ref updates detected",
		})
	}

	// 2. default_branch_push
	defaultBranchRef := "refs/heads/" + effectiveBase
	pushesDefault := false
	for _, u := range updates {
		if u.RemoteRef == defaultBranchRef {
			pushesDefault = true
			break
		}
	}
	if cfg.Git.DeliveryMode == "pull-request" && pushesDefault {
		if allowDefaultBranch {
			results = append(results, checks.CheckResult{
				Name:   "default_branch_push",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("push to default branch %s allowed via STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", effectiveBase),
			})
		} else {
			results = append(results, checks.CheckResult{
				Name:   "default_branch_push",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("direct push to default branch %s is blocked under git.delivery_mode=pull-request; open a PR or set STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", effectiveBase),
			})
		}
	} else {
		results = append(results, checks.CheckResult{
			Name:   "default_branch_push",
			Status: checks.StatusPass,
			Detail: "no blocked direct push to default branch",
		})
	}

	// 3. sweep_receipt
	if strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		results = append(results, checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusPass,
			Detail: "push_policy=every-commit: sweep receipt verification deferred until delivery",
		})
	} else {
		var branchUpdates []prePushUpdate
		for _, u := range updates {
			if strings.HasPrefix(u.RemoteRef, "refs/heads/") && !isZeroOID(u.LocalSHA) {
				branchUpdates = append(branchUpdates, u)
			}
		}
		if len(branchUpdates) == 0 {
			results = append(results, checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusPass,
				Detail: "no non-delete branch commits being pushed",
			})
		} else {
			var receiptProblems []string
			for _, u := range branchUpdates {
				vRes, vErr := sweepreceipt.VerifyReceipt(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
					BaseRef:  effectiveBase,
					HeadRef:  u.LocalSHA,
					HomeDir:  opts.HomeDir,
					Config:   cfg,
					Env:      opts.Env,
					Platform: opts.Platform,
				})
				if vErr != nil {
					receiptProblems = append(receiptProblems, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(u.RemoteRef), prescreens.SanitizeSubprocessErrorText(vErr.Error())))
					continue
				}
				if !vRes.OK {
					detail := strings.Join(prescreens.RedactStringSlice(vRes.Issues), "; ")
					if detail == "" {
						detail = fmt.Sprintf("missing=%v failed=%v", vRes.MissingPasses, vRes.FailedPasses)
					}
					receiptProblems = append(receiptProblems, fmt.Sprintf("%s: %s", prescreens.RedactSecretsInText(u.RemoteRef), detail))
				}
			}
			if len(receiptProblems) > 0 {
				results = append(results, checks.CheckResult{
					Name:   "sweep_receipt",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("Hard Ban #2 (un-swept push blocked): %s", strings.Join(receiptProblems, " | ")),
				})
			} else {
				results = append(results, checks.CheckResult{
					Name:   "sweep_receipt",
					Status: checks.StatusPass,
					Detail: fmt.Sprintf("verified sweep receipt for %d pushed branch ref(s)", len(branchUpdates)),
				})
			}
		}
	}

	// 4. check_bar
	results = append(results, runCheckBarHookCheck(ctx, resolvedRepo, gitTop, effectiveBase, hasHead, allowProtected, opts.HomeDir))

	// 5. tests_parity
	results = append(results, runTestsParityHookCheck(resolvedRepo, cfg))

	return results, nil
}

func readCommitMsgFileSafe(resolvedRepo, rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", newHooksError("commit-msg requires a commit message file path argument")
	}
	candidate := trimmed
	if !filepath.IsAbs(candidate) {
		candidate = fsutil.JoinPreservingRaw(resolvedRepo, candidate)
	}
	parentDir := filepath.Dir(candidate)
	baseName := filepath.Base(candidate)
	if baseName == "" || baseName == "." || baseName == ".." {
		return "", newHooksError("invalid commit message file path %q", prescreens.RedactSecretsInText(rawPath))
	}
	validatedParent, err := fsutil.ValidateDirPathNoSymlinkLeaf(parentDir)
	if err != nil {
		return "", wrapHooksError(err, "unable to validate commit message directory for %q: %s", prescreens.RedactSecretsInText(rawPath), prescreens.RedactSecretsInText(err.Error()))
	}
	parentRoot, err := fsutil.OpenVerifiedDirRoot(validatedParent)
	if err != nil {
		return "", wrapHooksError(err, "unable to open commit message directory for %q: %s", prescreens.RedactSecretsInText(rawPath), prescreens.RedactSecretsInText(err.Error()))
	}
	defer parentRoot.Close()

	fullPath := filepath.Join(validatedParent, baseName)
	content, err := fsutil.ReadRegularUTF8InOpenRoot(parentRoot, baseName, fullPath, maxCommitMsgBytes)
	if err != nil {
		return "", wrapHooksError(err, "unable to read commit message file %q: %s", prescreens.RedactSecretsInText(rawPath), prescreens.RedactSecretsInText(err.Error()))
	}
	return content, nil
}

func verifyPreCommitFixVerifyStamp(
	ctx context.Context,
	resolvedRepo, effectiveBase string,
	cfg *config.Config,
	resolveOpts config.ResolveOptions,
) (bool, string) {
	treeHash, _, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, resolvedRepo, effectiveBase, "", cfg)
	if err != nil {
		return false, fmt.Sprintf("unable to compute non-exempt tree hash for fix-verify check: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}

	stateBase, err := config.ExternalStateBase(resolveOpts)
	if err != nil {
		return false, fmt.Sprintf("unable to resolve external state directory: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	extDir, err := config.ExternalStateDir(resolvedRepo, resolveOpts)
	if err != nil {
		return false, fmt.Sprintf("unable to resolve external repo state directory: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	repoID := filepath.Base(extDir)

	sweepsRoot, sweepsAbs, err := fsutil.OpenVerifiedSegmentsInRoot(
		stateBase,
		[]string{"stewardkit", "repos", repoID, "sweeps"},
	)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "missing --pre-commit fix-verify stamp; run 'stewardkit sweep-stamp --pass fix-verify --pre-commit'"
		}
		return false, fmt.Sprintf("unable to open sweep receipt store: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	defer sweepsRoot.Close()

	fileName := treeHash + ".json"
	fullPath := filepath.Join(sweepsAbs, fileName)
	raw, readErr := fsutil.ReadRegularUTF8InOpenRoot(sweepsRoot, fileName, fullPath, maxReceiptReadBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return false, fmt.Sprintf("no --pre-commit fix-verify stamp found for current tree (%s); run 'stewardkit sweep-stamp --pass fix-verify --pre-commit'", treeHash[:12])
		}
		return false, fmt.Sprintf("unable to read sweep receipt: %s", prescreens.RedactSecretsInText(readErr.Error()))
	}

	var rec sweepreceipt.SweepReceipt
	if jerr := json.Unmarshal([]byte(raw), &rec); jerr != nil {
		return false, fmt.Sprintf("corrupt sweep receipt JSON: %s", prescreens.RedactSecretsInText(jerr.Error()))
	}
	for _, st := range rec.Stamps {
		if st.Pass == sweepreceipt.PassFixVerify && st.PreCommit {
			if st.Findings != 0 {
				return false, fmt.Sprintf("pre-commit fix-verify stamp recorded %d finding(s); resolve before committing", st.Findings)
			}
			if st.SeverityTally != "" && st.SeverityTally != "0/0/0/0" {
				return false, fmt.Sprintf("pre-commit fix-verify stamp recorded non-zero severity_tally %q", prescreens.RedactSecretsInText(st.SeverityTally))
			}
			return true, fmt.Sprintf("verified clean --pre-commit fix-verify stamp (%s)", treeHash[:12])
		}
	}
	return false, fmt.Sprintf("sweep receipt (%s) is missing a --pre-commit fix-verify stamp; run 'stewardkit sweep-stamp --pass fix-verify --pre-commit'", treeHash[:12])
}

func runCommitMsgHook(
	ctx context.Context,
	resolvedRepo string,
	cfg *config.Config,
	effectiveBase string,
	hookArgs []string,
	opts GitHookOptions,
	resolveOpts config.ResolveOptions,
) ([]checks.CheckResult, error) {
	if len(hookArgs) < 1 || strings.TrimSpace(hookArgs[0]) == "" {
		return nil, newHooksError("commit-msg requires commit message file path as first argument")
	}

	rawMsg, err := readCommitMsgFileSafe(resolvedRepo, hookArgs[0])
	if err != nil {
		return nil, err
	}

	// Extract non-comment lines (stopping at git scissors line).
	var contentLines []string
	for _, rawLine := range strings.Split(rawMsg, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == gitScissorsLine {
			break
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		contentLines = append(contentLines, line)
	}

	results := make([]checks.CheckResult, 0, 3)

	// 1. no_conflict_markers
	conflictFound := false
	for _, line := range contentLines {
		if strings.HasPrefix(line, "<<<<<<<") || strings.HasPrefix(line, "=======") || strings.HasPrefix(line, ">>>>>>>") {
			conflictFound = true
			break
		}
	}
	if conflictFound {
		results = append(results, checks.CheckResult{
			Name:   "no_conflict_markers",
			Status: checks.StatusFail,
			Detail: "commit message contains unresolved merge conflict markers (<<<<<<<, =======, or >>>>>>>)",
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "no_conflict_markers",
			Status: checks.StatusPass,
			Detail: "no merge conflict markers in commit message",
		})
	}

	// 2. no_machine_paths
	machinePathFound := false
	for _, line := range contentLines {
		if machineUserPathRE.MatchString(line) || scratchpadPathRE.MatchString(line) {
			machinePathFound = true
			break
		}
	}
	if machinePathFound {
		results = append(results, checks.CheckResult{
			Name:   "no_machine_paths",
			Status: checks.StatusFail,
			Detail: "commit message contains a hardcoded machine-specific or scratchpad path; use repo-relative paths instead",
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "no_machine_paths",
			Status: checks.StatusPass,
			Detail: "no machine-specific or scratchpad paths in commit message",
		})
	}

	// 3. fix_verify_receipt
	if lookupEnv(opts.Env, "STEWARDKIT_REQUIRE_FIX_VERIFY") == "1" && strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" {
		ok, detail := verifyPreCommitFixVerifyStamp(ctx, resolvedRepo, effectiveBase, cfg, resolveOpts)
		status := checks.StatusPass
		if !ok {
			status = checks.StatusFail
		}
		results = append(results, checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: status,
			Detail: detail,
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: checks.StatusPass,
			Detail: "pre-commit fix-verify gate not required for this commit",
		})
	}

	return results, nil
}

// RunGitHook executes a StewardKit-managed Git hook (`pre-commit`, `pre-push`,
// or `commit-msg`) deterministically. Honors config.ModeExcluded as a clean
// zero-footprint no-op.
func RunGitHook(
	ctx context.Context,
	repoRoot string,
	hookName string,
	hookArgs []string,
	stdin io.Reader,
	opts GitHookOptions,
) (*HookRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanHook := strings.TrimSpace(hookName)
	if !isManagedGitHook(cleanHook) {
		return nil, newHooksError(
			"unsupported git hook %q (expected one of %s)",
			prescreens.RedactSecretsInText(hookName),
			strings.Join(ManagedGitHooks, ", "),
		)
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &HookRunResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Hook:    cleanHook,
			Blocked: false,
			Checks:  []checks.CheckResult{},
			Summary: "excluded by user config",
		}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	cfg, err := loadEffectiveConfig(ctx, repoRoot, opts.Config, resolveOpts)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeExcluded {
		return &HookRunResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Hook:    cleanHook,
			Blocked: false,
			Checks:  []checks.CheckResult{},
			Summary: "excluded by user config",
		}, nil
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return nil, wrapHooksError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return nil, wrapHooksError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	gitTop, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return nil, wrapHooksError(err, "unable to locate git repository root: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	resolvedTop, err := fsutil.ResolveDirStrictCycles(gitTop)
	if err != nil {
		resolvedTop = filepath.Clean(gitTop)
	}

	repoSubpath := ""
	if rel, relErr := filepath.Rel(resolvedTop, resolvedRepo); relErr == nil && rel != "" && rel != "." &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		repoSubpath = filepath.ToSlash(rel)
	}

	effectiveBase := resolveEffectiveDefaultBranch(ctx, resolvedTop, cfg, opts.BaseRef)
	caseInsensitive := checkbar.IsGitIgnorecase(ctx, resolvedTop)
	_, headErr := gitutil.HeadSHA(ctx, resolvedTop)
	hasHead := headErr == nil

	var checkResults []checks.CheckResult
	switch cleanHook {
	case "pre-commit":
		checkResults = runPreCommitHook(ctx, resolvedRepo, resolvedTop, repoSubpath, cfg, effectiveBase, caseInsensitive, hasHead, opts)
	case "pre-push":
		checkResults, err = runPrePushHook(ctx, resolvedRepo, resolvedTop, cfg, effectiveBase, hasHead, stdin, opts)
		if err != nil {
			return nil, err
		}
	case "commit-msg":
		checkResults, err = runCommitMsgHook(ctx, resolvedRepo, cfg, effectiveBase, hookArgs, opts, resolveOpts)
		if err != nil {
			return nil, err
		}
	}

	blocked, summary := summarizeHookChecks(cleanHook, checkResults)
	return &HookRunResult{
		OK:      !blocked,
		Mode:    cfg.Mode,
		Hook:    cleanHook,
		Blocked: blocked,
		Checks:  checkResults,
		Summary: summary,
	}, nil
}
