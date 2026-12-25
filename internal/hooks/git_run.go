package hooks

import (
	"context"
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
	"github.com/mitchell-abbott/stewardkit/internal/findings"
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

// parseStagedNameStatusZ parses NUL-delimited `git diff --cached --no-renames
// --name-status --diff-filter=ACMRD -z` output into:
//   - acmr: added, copied, modified, or renamed destination paths (excludes D)
//   - acmrd: all affected paths including deletions and rename source+dest paths
func parseStagedNameStatusZ(raw string) (acmr []string, acmrd []string) {
	if raw == "" {
		return nil, nil
	}
	tokens := strings.Split(raw, "\x00")
	for i := 0; i < len(tokens); {
		status := tokens[i]
		i++
		if status == "" {
			continue
		}
		if i >= len(tokens) {
			break
		}
		p1 := tokens[i]
		i++
		// Defensive handling if a rename/copy status ever appears despite --no-renames:
		// git diff --name-status -z emits <Rxxx>\0<src>\0<dst>\0.
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if p1 != "" {
				acmrd = append(acmrd, p1)
			}
			if i < len(tokens) {
				p2 := tokens[i]
				i++
				if p2 != "" {
					acmr = append(acmr, p2)
					acmrd = append(acmrd, p2)
				}
			}
			continue
		}
		if p1 == "" {
			continue
		}
		acmrd = append(acmrd, p1)
		if status != "D" {
			acmr = append(acmr, p1)
		}
	}
	return acmr, acmrd
}

func resolveExplicitBaseRef(opts GitHookOptions) (string, error) {
	raw := strings.TrimSpace(opts.BaseRef)
	if raw == "" {
		raw = strings.TrimSpace(lookupEnv(opts.Env, "STEWARDKIT_BASE_REF"))
	}
	if raw == "" {
		return "", nil
	}
	if err := gitutil.ValidateGitRef(raw); err != nil {
		return "", wrapHooksError(err, "invalid base ref %q: %s", prescreens.RedactSecretsInText(raw), prescreens.RedactSecretsInText(err.Error()))
	}
	if strings.EqualFold(raw, "HEAD") || strings.HasPrefix(raw, "@") ||
		strings.ContainsAny(raw, "~^:") || strings.Contains(raw, "@{") || strings.Contains(raw, "..") {
		return "", newHooksError("base ref %q must be a branch ref (revspecs and HEAD/@ aliases are not allowed)", prescreens.RedactSecretsInText(raw))
	}
	if oidHexRE.MatchString(raw) {
		return "", newHooksError("base ref %q must be a branch ref, not a raw commit OID", prescreens.RedactSecretsInText(raw))
	}
	return raw, nil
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

func cutRefPrefix(ref, prefix string, caseInsensitive bool) (string, bool) {
	if !caseInsensitive {
		return strings.CutPrefix(ref, prefix)
	}
	if len(ref) < len(prefix) {
		return ref, false
	}
	for i := 0; i < len(prefix); i++ {
		a, b := ref[i], prefix[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return ref, false
		}
	}
	return ref[len(prefix):], true
}

func hasRefPrefix(ref, prefix string, caseInsensitive bool) bool {
	_, ok := cutRefPrefix(ref, prefix, caseInsensitive)
	return ok
}

func isPrePushBranchUpdate(u prePushUpdate, caseInsensitive bool) bool {
	return hasRefPrefix(u.RemoteRef, "refs/heads/", caseInsensitive) && u.LocalSHA != "" && !isZeroOID(u.LocalSHA)
}

func bareBranchNameFromRef(ref string, caseInsensitive bool) string {
	if b, ok := cutRefPrefix(ref, "refs/heads/", caseInsensitive); ok {
		return b
	}
	if rem, ok := cutRefPrefix(ref, "refs/remotes/", caseInsensitive); ok {
		if _, b, hasSlash := strings.Cut(rem, "/"); hasSlash {
			return b
		}
	}
	return ref
}

func validateExplicitBaseBranch(ctx context.Context, gitTop, explicitBase string, caseInsensitive bool) (string, error) {
	symRes, symErr := gitutil.RunGit(ctx, gitTop, "rev-parse", "--symbolic-full-name", "--verify", "--quiet", explicitBase)
	symFull := strings.TrimSpace(symRes.Stdout)
	if symErr != nil || symFull == "" {
		return "", newHooksError("unable to resolve base ref %q to a branch ref", prescreens.RedactSecretsInText(explicitBase))
	}
	if !strings.HasPrefix(symFull, "refs/heads/") && !strings.HasPrefix(symFull, "refs/remotes/") {
		return "", newHooksError(
			"base ref %q resolved to non-branch ref %q (expected refs/heads/* or refs/remotes/*)",
			prescreens.RedactSecretsInText(explicitBase),
			prescreens.RedactSecretsInText(symFull),
		)
	}
	if commitRes, commitErr := gitutil.RunGit(ctx, gitTop, "rev-parse", "--verify", "--quiet", explicitBase+"^{commit}"); commitErr != nil {
		return "", wrapHooksError(
			commitErr,
			"unable to resolve base ref %q: %s",
			prescreens.RedactSecretsInText(explicitBase),
			gitutil.FormatGitErrDetail(commitErr, commitRes.Stderr),
		)
	}
	normBranch, normErr := gitutil.NormalizeBaseBranchName(ctx, gitTop, explicitBase)
	if normErr != nil || normBranch == "" || strings.EqualFold(normBranch, "HEAD") {
		return "", newHooksError("unable to normalize base branch ref %q", prescreens.RedactSecretsInText(explicitBase))
	}
	curBranch := currentBranchOrUnborn(ctx, gitTop)
	if curBranch != "" && curBranch != "HEAD" && branchNamesEqual(normBranch, curBranch, caseInsensitive) {
		return "", newHooksError(
			"base ref %q resolves to current branch %q (self-referential base ref is not allowed)",
			prescreens.RedactSecretsInText(explicitBase),
			prescreens.RedactSecretsInText(curBranch),
		)
	}
	return normBranch, nil
}

func resolveEffectiveDefaultBranch(ctx context.Context, gitTop string, cfg *config.Config) string {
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

func normalizeCandidateRelPath(relPath string, caseInsensitive bool) string {
	cand := relPath
	for strings.HasPrefix(cand, "./") {
		cand = cand[2:]
	}
	cand = strings.TrimRight(cand, "/")
	if caseInsensitive {
		return strings.ToLower(cand)
	}
	return cand
}

func pathMatchesProtectedEntry(relPath, protectedEntry string, caseInsensitive bool, platform string) bool {
	pat := normalizeConfigRelPath(protectedEntry, platform)
	if pat == "" {
		return false
	}
	if caseInsensitive {
		pat = strings.ToLower(pat)
	}
	cand := normalizeCandidateRelPath(relPath, caseInsensitive)
	if cand == pat || strings.HasPrefix(cand, pat+"/") {
		return true
	}
	if isWinPlatform(platform) {
		normCand := normalizeCandidateRelPath(normalizeWinNTFSRelSegments(relPath), caseInsensitive)
		return normCand == pat || strings.HasPrefix(normCand, pat+"/")
	}
	return false
}

func matchProtectedFiles(paths []string, protected []string, caseInsensitive bool, platform string) []string {
	if len(paths) == 0 || len(protected) == 0 {
		return nil
	}
	type normProtected struct {
		exact  string
		prefix string
	}
	normProt := make([]normProtected, 0, len(protected))
	seenProt := make(map[string]bool, len(protected))
	for _, prot := range protected {
		pat := normalizeConfigRelPath(prot, platform)
		if pat == "" {
			continue
		}
		if caseInsensitive {
			pat = strings.ToLower(pat)
		}
		if seenProt[pat] {
			continue
		}
		seenProt[pat] = true
		normProt = append(normProt, normProtected{exact: pat, prefix: pat + "/"})
	}
	if len(normProt) == 0 {
		return nil
	}

	var hits []string
	winPlat := isWinPlatform(platform)
	seenPath := make(map[string]bool, len(paths))
	for _, p := range paths {
		if seenPath[p] {
			continue
		}
		seenPath[p] = true
		cand := normalizeCandidateRelPath(p, caseInsensitive)
		normCand := ""
		if winPlat {
			normCand = normalizeCandidateRelPath(normalizeWinNTFSRelSegments(p), caseInsensitive)
		}
		for _, np := range normProt {
			if cand == np.exact || strings.HasPrefix(cand, np.prefix) ||
				(winPlat && (normCand == np.exact || strings.HasPrefix(normCand, np.prefix))) {
				hits = append(hits, p)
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
	out := make([]string, 0, len(gitPaths))
	for _, p := range gitPaths {
		rel, ok := prescreens.ToRepoRel(p, repoSubpath, caseInsensitive)
		if ok && rel != "" && rel != "." {
			out = append(out, rel)
		}
	}
	return out
}

func isTrulyUnbornInitialRepo(ctx context.Context, gitTop string) bool {
	if ctx.Err() != nil {
		return false
	}
	symRes, symErr := gitutil.RunGit(ctx, gitTop, "symbolic-ref", "-q", "HEAD")
	if symErr != nil || !strings.HasPrefix(strings.TrimSpace(symRes.Stdout), "refs/heads/") {
		return false
	}
	revRes, revErr := gitutil.RunGit(ctx, gitTop, "rev-list", "--all", "--max-count=1")
	if revErr != nil {
		return false
	}
	return strings.TrimSpace(revRes.Stdout) == ""
}

func runCheckBarHookCheck(
	ctx context.Context,
	resolvedRepo, gitTop string,
	cfg *config.Config,
	diffBase string,
	explicitBaseSet bool,
	hasHead, isInitialRepoCommit bool,
	allowProtected bool,
	stagedOnly bool,
	skipFindingsHygiene bool,
	homeDir string,
) checks.CheckResult {
	if !hasHead {
		if isInitialRepoCommit {
			return checks.CheckResult{
				Name:   "check_bar",
				Status: checks.StatusPass,
				Detail: "unborn HEAD: check-bar deferred until initial commit exists",
			}
		}
		return checks.CheckResult{
			Name:   "check_bar",
			Status: checks.StatusFail,
			Detail: "HEAD is unborn or unresolvable in a repository with existing commits (orphan branch or corrupt HEAD)",
		}
	}

	var basePtr *string
	if diffBase != "" && gitutil.ValidateGitRef(diffBase) == nil {
		res, err := gitutil.RunGit(ctx, gitTop, "rev-parse", "--verify", "--quiet", diffBase+"^{commit}")
		if err == nil {
			b := diffBase
			basePtr = &b
		} else if explicitBaseSet {
			return checks.CheckResult{
				Name:   "check_bar",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("unable to resolve base ref %q: %s", prescreens.RedactSecretsInText(diffBase), gitutil.FormatGitErrDetail(err, res.Stderr)),
			}
		}
	}

	barRep, err := checkbar.RunCheckBar(ctx, resolvedRepo, checkbar.Options{
		BaseRef:                basePtr,
		AllowProtected:         allowProtected,
		StagedOnly:             stagedOnly,
		CheckCommittedHead:     !stagedOnly,
		IncludePrescreens:      checkbar.Bool(true),
		SkipAdvisoryPrescreens: true,
		SkipDocReaders:         true,
		SkipFindingsHygiene:    skipFindingsHygiene,
		HomeDir:                homeDir,
		Config:                 cfg,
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

func checkPreCommitDefaultBranch(ctx context.Context, gitTop, effectiveBase string, caseInsensitive, allowDefaultBranch, isInitialRepoCommit bool) checks.CheckResult {
	if isInitialRepoCommit {
		return checks.CheckResult{
			Name:   "default_branch",
			Status: checks.StatusPass,
			Detail: "initial commit on unborn HEAD",
		}
	}
	branch := currentBranchOrUnborn(ctx, gitTop)
	if branch != "" && branch != "HEAD" && branchNamesEqual(branch, effectiveBase, caseInsensitive) {
		if allowDefaultBranch {
			return checks.CheckResult{
				Name:   "default_branch",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("direct commit on default branch %s allowed via STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", branch),
			}
		}
		return checks.CheckResult{
			Name:   "default_branch",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("direct commit on default branch %s is blocked; switch to a feature branch or set STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", branch),
		}
	}
	detail := "not on default branch"
	if branch != "" {
		detail = fmt.Sprintf("branch %s != default branch %s", branch, effectiveBase)
	}
	return checks.CheckResult{
		Name:   "default_branch",
		Status: checks.StatusPass,
		Detail: detail,
	}
}

func checkPreCommitBlockedGlobs(
	stagedACMR []string,
	stagedErr error,
	stagedStderr string,
	repoSubpath string,
	caseInsensitive bool,
	cfg *config.Config,
) checks.CheckResult {
	if stagedErr != nil {
		return checks.CheckResult{
			Name:   "blocked_staged_globs",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to list staged files: %s", gitutil.FormatGitErrDetail(stagedErr, stagedStderr)),
		}
	}
	candidates := stagedACMR
	if repoSubpath != "" {
		candidates = append(slices.Clone(stagedACMR), toRepoRelativePaths(stagedACMR, repoSubpath, caseInsensitive)...)
	}
	blocked := gitutil.MatchBlockedStagedGlobs(candidates, cfg.Git.BlockedStagedGlobs)
	if len(blocked) == 0 {
		return checks.CheckResult{
			Name:   "blocked_staged_globs",
			Status: checks.StatusPass,
			Detail: "no staged files match git.blocked_staged_globs",
		}
	}
	seen := make(map[string]bool, len(blocked))
	uniq := make([]string, 0, len(blocked))
	for _, b := range blocked {
		if !seen[b] {
			seen[b] = true
			uniq = append(uniq, prescreens.RedactSecretsInText(b))
		}
	}
	slices.Sort(uniq)
	return checks.CheckResult{
		Name:   "blocked_staged_globs",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("staged file(s) match git.blocked_staged_globs: %s", strings.Join(uniq, ", ")),
	}
}

func checkPreCommitProtectedFiles(
	stagedAll []string,
	stagedErr error,
	stagedStderr string,
	repoSubpath string,
	caseInsensitive bool,
	allowProtected bool,
	isInitialRepoCommit bool,
	platform string,
	cfg *config.Config,
) checks.CheckResult {
	if isInitialRepoCommit {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "initial commit on unborn HEAD",
		}
	}
	if stagedErr != nil {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect staged files for protected_files: %s", gitutil.FormatGitErrDetail(stagedErr, stagedStderr)),
		}
	}
	relStaged := toRepoRelativePaths(stagedAll, repoSubpath, caseInsensitive)
	hits := matchProtectedFiles(relStaged, cfg.Bar.ProtectedFiles, caseInsensitive, platform)
	if len(hits) == 0 {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: "no staged modifications to bar.protected_files",
		}
	}
	redHits := prescreens.RedactStringSlice(hits)
	if allowProtected {
		return checks.CheckResult{
			Name:   "protected_files",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("staged protected file(s) allowed via STEWARDKIT_ALLOW_PROTECTED=1: %s", strings.Join(redHits, ", ")),
		}
	}
	return checks.CheckResult{
		Name:   "protected_files",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("unapproved staged edit to bar.protected_files: %s (set STEWARDKIT_ALLOW_PROTECTED=1 after owner approval)", strings.Join(redHits, ", ")),
	}
}

func checkPreCommitSecretScan(ctx context.Context, gitTop, repoSubpath string, caseInsensitive bool) checks.CheckResult {
	diffRes, diffErr := gitutil.RunGit(
		ctx, gitTop,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/", "-U0", "--",
	)
	if diffErr != nil {
		return checks.CheckResult{
			Name:   "secret_scan",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect staged diff for secrets: %s", gitutil.FormatGitErrDetail(diffErr, diffRes.Stderr)),
		}
	}
	findings := prescreens.ScanDiffSecretsWithOptions(diffRes.Stdout, "", nil, false)
	if len(findings) == 0 {
		return checks.CheckResult{
			Name:   "secret_scan",
			Status: checks.StatusPass,
			Detail: "no secrets detected in staged diff",
		}
	}
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		ln := 0
		if f.Line != nil {
			ln = *f.Line
		}
		displayPath := f.Path
		if repoSubpath != "" {
			if rel, ok := prescreens.ToRepoRel(f.Path, repoSubpath, caseInsensitive); ok && rel != "" && rel != "." {
				displayPath = rel
			}
		}
		parts = append(parts, fmt.Sprintf("%s:%d (%s)", prescreens.RedactSecretsInText(displayPath), ln, f.RuleID))
	}
	return checks.CheckResult{
		Name:   "secret_scan",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("secret(s) detected in staged diff: %s", strings.Join(parts, ", ")),
	}
}

func checkPreCommitRepoSync(
	ctx context.Context,
	resolvedRepo string,
	stagedAll []string,
	stagedErr error,
	stagedStderr string,
	repoSubpath string,
	caseInsensitive bool,
	platform string,
	cfg *config.Config,
) checks.CheckResult {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "global mode: repo sync check not applicable",
		}
	}
	if stagedErr != nil {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("unable to inspect staged files for repo_sync: %s", gitutil.FormatGitErrDetail(stagedErr, stagedStderr)),
		}
	}
	managedSet := make(map[string]bool)
	managedSet[strings.ToLower(config.ConfigFilename)] = true
	for _, t := range harnesses.RepoManagedTargets(cfg) {
		managedSet[strings.ToLower(normalizeConfigRelPath(t.RelPath, platform))] = true
	}
	relStaged := toRepoRelativePaths(stagedAll, repoSubpath, caseInsensitive)
	syncTouched := false
	for _, p := range relStaged {
		if managedSet[strings.ToLower(normalizeConfigRelPath(p, platform))] {
			syncTouched = true
			break
		}
	}
	if !syncTouched {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "no managed harness instruction files staged",
		}
	}
	drifted, warnings := installer.CheckSyncDrift(ctx, resolvedRepo, cfg)
	if len(drifted) == 0 && len(warnings) == 0 {
		return checks.CheckResult{
			Name:   "repo_sync",
			Status: checks.StatusPass,
			Detail: "managed harness instruction files are in sync",
		}
	}
	detail := strings.Join(prescreens.RedactStringSlice(warnings), "; ")
	if detail == "" {
		detail = fmt.Sprintf("managed instruction file(s) out of sync: %s — run 'stewardkit sync'", strings.Join(prescreens.RedactStringSlice(drifted), ", "))
	}
	return checks.CheckResult{
		Name:   "repo_sync",
		Status: checks.StatusFail,
		Detail: detail,
	}
}

func hasNonZeroSeverityTallyForHook(raw string) bool {
	s := strings.TrimSpace(raw)
	return s != "" && s != "0/0/0/0"
}

func hasNonExemptStagedFiles(stagedAll []string, repoSubpath string, caseInsensitive bool, cfg *config.Config) bool {
	if len(stagedAll) == 0 || cfg == nil {
		return false
	}
	relStaged := toRepoRelativePaths(stagedAll, repoSubpath, caseInsensitive)
	normExempt := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	for _, p := range relStaged {
		if !prescreens.IsPathExempt(p, normExempt) {
			return true
		}
	}
	return false
}

func buildPreCommitPreResolvedGit(
	ctx context.Context,
	gitTop, repoSubpath, diffBase, headSHA string,
	caseInsensitive bool,
) *sweepreceipt.PreResolvedGit {
	trimmedHead := strings.TrimSpace(headSHA)
	if gitTop == "" || diffBase == "" || !oidHexRE.MatchString(trimmedHead) {
		return nil
	}
	baseSHA, err := gitutil.ResolveCommitRef(ctx, gitTop, diffBase)
	if err != nil {
		return nil
	}
	effectiveDiffBase := baseSHA
	if mbRes, mbErr := gitutil.RunGit(ctx, gitTop, "merge-base", baseSHA, trimmedHead); mbErr == nil {
		if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
			effectiveDiffBase = mbSHA
		}
	} else if ctx.Err() != nil {
		return nil
	}
	return &sweepreceipt.PreResolvedGit{
		GitToplevel:     gitTop,
		RepoSubpath:     repoSubpath,
		BaseRef:         diffBase,
		DiffBase:        effectiveDiffBase,
		HeadSHA:         trimmedHead,
		CaseInsensitive: caseInsensitive,
	}
}

func headReceiptHasFindingsOrTally(
	ctx context.Context,
	resolvedRepo, diffBase string,
	preGit *sweepreceipt.PreResolvedGit,
	cfg *config.Config,
	opts GitHookOptions,
) (bool, error) {
	vRes, err := sweepreceipt.VerifyReceipt(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
		BaseRef:        diffBase,
		HomeDir:        opts.HomeDir,
		Config:         cfg,
		Env:            opts.Env,
		Platform:       opts.Platform,
		PreResolvedGit: preGit,
	})
	if err != nil {
		return false, err
	}
	if vRes == nil || vRes.ZeroChangeExit || strings.TrimSpace(vRes.NonExemptTreeHash) == "" {
		return false, nil
	}
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	rec, found, rerr := sweepreceipt.ReadReceipt(resolvedRepo, cfg.Mode, vRes.NonExemptTreeHash, resolveOpts)
	if rerr != nil {
		return false, rerr
	}
	if !found || rec == nil {
		return false, nil
	}
	for _, st := range rec.Stamps {
		if st.Findings != 0 || hasNonZeroSeverityTallyForHook(st.SeverityTally) {
			return true, nil
		}
	}
	return false, nil
}

func checkPreCommitFixVerifyReceipt(
	ctx context.Context,
	resolvedRepo, gitTop, repoSubpath, diffBase, headSHA string,
	stagedAll []string,
	stagedErr error,
	caseInsensitive, hasHead, isInitialRepoCommit bool,
	cfg *config.Config,
	opts GitHookOptions,
) *checks.CheckResult {
	if !hasHead || isInitialRepoCommit || stagedErr != nil || cfg == nil {
		return nil
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if profile == "light" {
		return nil
	}
	if !hasNonExemptStagedFiles(stagedAll, repoSubpath, caseInsensitive, cfg) {
		return nil
	}
	preGit := buildPreCommitPreResolvedGit(ctx, gitTop, repoSubpath, diffBase, headSHA, caseInsensitive)
	hasFindings, headErr := headReceiptHasFindingsOrTally(ctx, resolvedRepo, diffBase, preGit, cfg, opts)
	if headErr == nil && !hasFindings {
		return nil
	}
	if profile == "strict" && lookupEnv(opts.Env, "STEWARDKIT_SKIP_FIX_VERIFY") == "1" {
		return &checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: checks.StatusPass,
			Detail: "Round 2+ pre-commit fix-verify skipped via STEWARDKIT_SKIP_FIX_VERIFY=1",
		}
	}
	if headErr != nil {
		detail := fmt.Sprintf("unable to inspect HEAD sweep receipt for pre-commit fix-verify: %s", prescreens.RedactSecretsInText(headErr.Error()))
		if profile == "strict" || lookupEnv(opts.Env, "STEWARDKIT_REQUIRE_FIX_VERIFY") == "1" {
			return &checks.CheckResult{
				Name:   "fix_verify_receipt",
				Status: checks.StatusFail,
				Detail: detail,
			}
		}
		return &checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: checks.StatusWarn,
			Detail: detail + " (advisory in standard profile; set STEWARDKIT_REQUIRE_FIX_VERIFY=1 to fail closed)",
		}
	}
	verified, detail, err := sweepreceipt.VerifyPreCommitFixVerify(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
		BaseRef:        diffBase,
		HomeDir:        opts.HomeDir,
		Config:         cfg,
		Env:            opts.Env,
		Platform:       opts.Platform,
		PreResolvedGit: preGit,
	})
	if err != nil {
		detail = fmt.Sprintf("unable to verify pre-commit fix-verify receipt: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	if err == nil && verified {
		return &checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: checks.StatusPass,
			Detail: detail,
		}
	}
	if profile == "strict" || lookupEnv(opts.Env, "STEWARDKIT_REQUIRE_FIX_VERIFY") == "1" {
		return &checks.CheckResult{
			Name:   "fix_verify_receipt",
			Status: checks.StatusFail,
			Detail: detail,
		}
	}
	return &checks.CheckResult{
		Name:   "fix_verify_receipt",
		Status: checks.StatusWarn,
		Detail: detail + " (advisory in standard profile; set STEWARDKIT_REQUIRE_FIX_VERIFY=1 to fail closed)",
	}
}

func runPreCommitHook(
	ctx context.Context,
	resolvedRepo, gitTop, repoSubpath string,
	cfg *config.Config,
	defaultBranch, diffBase string,
	explicitBaseSet, caseInsensitive, hasHead, isInitialRepoCommit bool,
	headSHA string,
	opts GitHookOptions,
) []checks.CheckResult {
	allowDefaultBranch := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_DEFAULT_BRANCH") == "1"
	allowProtected := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_PROTECTED") == "1"

	// Single-pass staged file inspection with --no-renames so renames emit both
	// D <src> and A <dst>, catching renamed/deleted protected & managed files.
	stagedRes, stagedErr := gitutil.RunGit(
		ctx, gitTop,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color",
		"--no-renames", "--name-status", "--diff-filter=ACMRD", "-z", "--",
	)
	stagedACMR, stagedAll := parseStagedNameStatusZ(stagedRes.Stdout)

	results := make([]checks.CheckResult, 0, 8)
	results = append(results, checkPreCommitDefaultBranch(ctx, gitTop, defaultBranch, caseInsensitive, allowDefaultBranch, isInitialRepoCommit))
	results = append(results, checkPreCommitBlockedGlobs(stagedACMR, stagedErr, stagedRes.Stderr, repoSubpath, caseInsensitive, cfg))
	results = append(results, checkPreCommitProtectedFiles(stagedAll, stagedErr, stagedRes.Stderr, repoSubpath, caseInsensitive, allowProtected, isInitialRepoCommit, opts.Platform, cfg))
	results = append(results, checkPreCommitSecretScan(ctx, gitTop, repoSubpath, caseInsensitive))
	results = append(results, checkPreCommitRepoSync(ctx, resolvedRepo, stagedAll, stagedErr, stagedRes.Stderr, repoSubpath, caseInsensitive, opts.Platform, cfg))
	results = append(results, runCheckBarHookCheck(ctx, resolvedRepo, gitTop, cfg, diffBase, explicitBaseSet, hasHead, isInitialRepoCommit, allowProtected, true, false, opts.HomeDir))
	results = append(results, runTestsParityHookCheck(resolvedRepo, cfg))
	if fv := checkPreCommitFixVerifyReceipt(ctx, resolvedRepo, gitTop, repoSubpath, diffBase, headSHA, stagedAll, stagedErr, caseInsensitive, hasHead, isInitialRepoCommit, cfg, opts); fv != nil {
		results = append(results, *fv)
	}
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

func normalizePreCommitBranchRef(raw string, caseInsensitive bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if hasRefPrefix(s, "refs/", caseInsensitive) {
		return s
	}
	return "refs/heads/" + s
}

func resolvePreCommitOID(ctx context.Context, gitTop, raw, envName string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", nil
	}
	if isZeroOID(ref) || oidHexRE.MatchString(ref) {
		return ref, nil
	}
	if err := gitutil.ValidateGitRef(ref); err != nil {
		return "", wrapHooksError(err, "invalid %s %q: %s", envName, prescreens.RedactSecretsInText(ref), prescreens.RedactSecretsInText(err.Error()))
	}
	res, err := gitutil.RunGit(ctx, gitTop, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", wrapHooksError(err, "unable to resolve %s %q: %s", envName, prescreens.RedactSecretsInText(ref), gitutil.FormatGitErrDetail(err, res.Stderr))
	}
	oid := strings.TrimSpace(res.Stdout)
	if !oidHexRE.MatchString(oid) {
		return "", newHooksError("unexpected commit OID for %s %q", envName, prescreens.RedactSecretsInText(ref))
	}
	return oid, nil
}

func resolvePrePushUpdates(
	ctx context.Context,
	gitTop string,
	caseInsensitive, hasHead bool,
	headSHA string,
	stdin io.Reader,
	opts GitHookOptions,
) ([]prePushUpdate, error) {
	updates, err := parsePrePushStdin(stdin)
	if err != nil {
		return nil, err
	}
	if len(updates) > 0 {
		return updates, nil
	}

	// Support Python pre-commit framework pre-push environment variables when
	// stdin is empty (e.g., `stewardkit-pre-push-guard`).
	toRef := strings.TrimSpace(lookupEnv(opts.Env, "PRE_COMMIT_TO_REF"))
	fromRef := strings.TrimSpace(lookupEnv(opts.Env, "PRE_COMMIT_FROM_REF"))
	remoteBranch := strings.TrimSpace(lookupEnv(opts.Env, "PRE_COMMIT_REMOTE_BRANCH"))
	localBranch := strings.TrimSpace(lookupEnv(opts.Env, "PRE_COMMIT_LOCAL_BRANCH"))

	if toRef != "" || remoteBranch != "" {
		localSHA := ""
		if toRef != "" {
			localSHA, err = resolvePreCommitOID(ctx, gitTop, toRef, "PRE_COMMIT_TO_REF")
			if err != nil {
				return nil, err
			}
		} else if hasHead {
			localSHA = headSHA
		}

		remoteSHA := ""
		if fromRef != "" {
			remoteSHA, err = resolvePreCommitOID(ctx, gitTop, fromRef, "PRE_COMMIT_FROM_REF")
			if err != nil {
				return nil, err
			}
		}

		remoteRef := normalizePreCommitBranchRef(remoteBranch, caseInsensitive)
		if remoteRef == "" {
			remoteRef = normalizePreCommitBranchRef(localBranch, caseInsensitive)
		}
		if remoteRef == "" {
			if branch := currentBranchOrUnborn(ctx, gitTop); branch != "" {
				remoteRef = "refs/heads/" + branch
			} else {
				remoteRef = "refs/heads/HEAD"
			}
		}

		localRef := normalizePreCommitBranchRef(localBranch, caseInsensitive)
		if localRef == "" {
			localRef = remoteRef
		}

		return []prePushUpdate{{
			LocalRef:  localRef,
			LocalSHA:  localSHA,
			RemoteRef: remoteRef,
			RemoteSHA: remoteSHA,
		}}, nil
	}

	// Fail closed on empty stdin without PRE_COMMIT_* by synthesizing the
	// current branch HEAD update so default_branch_push and sweep_receipt verify HEAD.
	if hasHead {
		branch := currentBranchOrUnborn(ctx, gitTop)
		ref := "refs/heads/HEAD"
		if branch != "" && branch != "HEAD" {
			ref = "refs/heads/" + branch
		}
		return []prePushUpdate{{
			LocalRef:  ref,
			LocalSHA:  headSHA,
			RemoteRef: ref,
			RemoteSHA: "",
		}}, nil
	}

	return nil, nil
}

func checkPrePushNoForcePush(ctx context.Context, gitTop string, updates []prePushUpdate) checks.CheckResult {
	var nonFFRefs []string
	for _, u := range updates {
		if u.LocalSHA == "" || u.RemoteSHA == "" || isZeroOID(u.LocalSHA) || isZeroOID(u.RemoteSHA) {
			continue
		}
		if strings.EqualFold(u.LocalSHA, u.RemoteSHA) {
			continue
		}
		if _, ancErr := gitutil.RunGit(ctx, gitTop, "merge-base", "--is-ancestor", u.RemoteSHA, u.LocalSHA); ancErr != nil {
			nonFFRefs = append(nonFFRefs, prescreens.RedactSecretsInText(u.RemoteRef))
		}
	}
	if len(nonFFRefs) > 0 {
		return checks.CheckResult{
			Name:   "no_force_push",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("force-push / non-fast-forward update blocked for: %s", strings.Join(nonFFRefs, ", ")),
		}
	}
	return checks.CheckResult{
		Name:   "no_force_push",
		Status: checks.StatusPass,
		Detail: "no force-push or non-fast-forward ref updates detected",
	}
}

func checkPrePushDefaultBranch(cfg *config.Config, effectiveBase string, caseInsensitive, allowDefaultBranch bool, updates []prePushUpdate) checks.CheckResult {
	defaultBranchRef := "refs/heads/" + effectiveBase
	pushesDefault := false
	for _, u := range updates {
		if branchNamesEqual(u.RemoteRef, defaultBranchRef, caseInsensitive) {
			pushesDefault = true
			break
		}
	}
	if cfg.Git.DeliveryMode != "pull-request" || !pushesDefault {
		return checks.CheckResult{
			Name:   "default_branch_push",
			Status: checks.StatusPass,
			Detail: "no blocked direct push to default branch",
		}
	}
	if allowDefaultBranch {
		return checks.CheckResult{
			Name:   "default_branch_push",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("push to default branch %s allowed via STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", effectiveBase),
		}
	}
	return checks.CheckResult{
		Name:   "default_branch_push",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("direct push to default branch %s is blocked under git.delivery_mode=pull-request; open a PR or set STEWARDKIT_ALLOW_DEFAULT_BRANCH=1", effectiveBase),
	}
}

func resolveBaseCommitSHA(ctx context.Context, gitTop, effectiveBase string) (string, error) {
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return "", wrapHooksError(err, "invalid base ref %q: %s", prescreens.RedactSecretsInText(effectiveBase), prescreens.RedactSecretsInText(err.Error()))
	}
	sha, err := gitutil.ResolveCommitRef(ctx, gitTop, effectiveBase)
	if err != nil {
		if ctx != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
		}
		return "", wrapHooksError(
			err,
			"unable to resolve base ref %q: %s",
			prescreens.RedactSecretsInText(effectiveBase),
			prescreens.SanitizeSubprocessErrorText(err.Error()),
		)
	}
	return sha, nil
}

func formatReceiptVerifyProblem(remoteRef string, vRes *sweepreceipt.VerifyResult, vErr error) string {
	redRef := prescreens.RedactSecretsInText(remoteRef)
	if vErr != nil {
		return fmt.Sprintf("%s: %s", redRef, prescreens.SanitizeSubprocessErrorText(vErr.Error()))
	}
	if vRes == nil || vRes.OK {
		return ""
	}
	detail := strings.Join(prescreens.RedactStringSlice(vRes.Issues), "; ")
	if detail == "" {
		detail = fmt.Sprintf("missing=%v failed=%v", vRes.MissingPasses, vRes.FailedPasses)
	}
	return fmt.Sprintf("%s: %s", redRef, detail)
}

func isSelfReferentialPrePushBase(normalizedBase, rawBase string, u prePushUpdate, caseInsensitive bool) bool {
	if normalizedBase == "" && rawBase == "" {
		return false
	}
	localBare := bareBranchNameFromRef(u.LocalRef, caseInsensitive)
	remoteBare := bareBranchNameFromRef(u.RemoteRef, caseInsensitive)
	rawBare := bareBranchNameFromRef(rawBase, caseInsensitive)
	for _, base := range []string{normalizedBase, rawBare} {
		if branchNamesEqual(base, localBare, caseInsensitive) || branchNamesEqual(base, remoteBare, caseInsensitive) {
			return true
		}
	}
	return branchNamesEqual(rawBase, u.LocalRef, caseInsensitive) || branchNamesEqual(rawBase, u.RemoteRef, caseInsensitive)
}

type prePushBranchMeta struct {
	zeroChangeExit   bool
	resolvedDiffBase string
}

func checkPrePushSweepReceipt(
	ctx context.Context,
	resolvedRepo, gitTop, repoSubpath string,
	cfg *config.Config,
	diffBase, normalizedBase string,
	explicitBaseSet, caseInsensitive, hasHead bool,
	updates []prePushUpdate,
	opts GitHookOptions,
) (checks.CheckResult, map[string]prePushBranchMeta) {
	if strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusPass,
			Detail: "push_policy=every-commit: sweep receipt verification deferred until delivery",
		}, nil
	}

	var branchUpdates []prePushUpdate
	for _, u := range updates {
		if isPrePushBranchUpdate(u, caseInsensitive) {
			branchUpdates = append(branchUpdates, u)
		}
	}
	if len(branchUpdates) == 0 {
		if len(updates) == 0 && hasHead {
			return checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusFail,
				Detail: "Hard Ban #2 (fail-closed): no pre-push ref updates could be determined for HEAD",
			}, nil
		}
		if len(updates) == 0 {
			return checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusPass,
				Detail: "unborn HEAD: no branch commits to verify",
			}, nil
		}
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusPass,
			Detail: "no non-delete branch commits being pushed",
		}, nil
	}

	baseSHA, baseErr := resolveBaseCommitSHA(ctx, gitTop, diffBase)
	if baseErr != nil {
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("Hard Ban #2 (un-swept push blocked): %s", prescreens.SanitizeSubprocessErrorText(baseErr.Error())),
		}, nil
	}

	type verifyOutcome struct {
		res *sweepreceipt.VerifyResult
		err error
	}
	verifiedBySHA := make(map[string]verifyOutcome, len(branchUpdates))
	metaBySHA := make(map[string]prePushBranchMeta, len(branchUpdates))
	var receiptProblems []string

	for _, u := range branchUpdates {
		if explicitBaseSet && isSelfReferentialPrePushBase(normalizedBase, diffBase, u, caseInsensitive) {
			receiptProblems = append(receiptProblems, fmt.Sprintf(
				"%s: base ref %q cannot match pushed branch ref",
				prescreens.RedactSecretsInText(u.RemoteRef),
				prescreens.RedactSecretsInText(diffBase),
			))
			continue
		}
		shaKey := strings.ToLower(u.LocalSHA)
		outcome, cached := verifiedBySHA[shaKey]
		if !cached {
			resolvedDiffBase := baseSHA
			mbRes, mbErr := gitutil.RunGit(ctx, gitTop, "merge-base", baseSHA, u.LocalSHA)
			if mbErr == nil {
				if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
					resolvedDiffBase = mbSHA
				}
			} else if ctxErr := ctx.Err(); ctxErr != nil {
				return checks.CheckResult{
					Name:   "sweep_receipt",
					Status: checks.StatusFail,
					Detail: fmt.Sprintf("Hard Ban #2 (un-swept push blocked): %s", prescreens.SanitizeSubprocessErrorText(ctxErr.Error())),
				}, metaBySHA
			}

			vRes, vErr := sweepreceipt.VerifyReceipt(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
				BaseRef:  diffBase,
				HeadRef:  u.LocalSHA,
				HomeDir:  opts.HomeDir,
				Config:   cfg,
				Env:      opts.Env,
				Platform: opts.Platform,
				PreResolvedGit: &sweepreceipt.PreResolvedGit{
					GitToplevel:     gitTop,
					RepoSubpath:     repoSubpath,
					BaseRef:         diffBase,
					DiffBase:        resolvedDiffBase,
					HeadSHA:         u.LocalSHA,
					CaseInsensitive: caseInsensitive,
				},
			})
			outcome = verifyOutcome{res: vRes, err: vErr}
			verifiedBySHA[shaKey] = outcome
			metaBySHA[shaKey] = prePushBranchMeta{
				zeroChangeExit:   vErr == nil && vRes != nil && vRes.ZeroChangeExit,
				resolvedDiffBase: resolvedDiffBase,
			}
		}
		if problem := formatReceiptVerifyProblem(u.RemoteRef, outcome.res, outcome.err); problem != "" {
			receiptProblems = append(receiptProblems, problem)
		}
	}

	if len(receiptProblems) > 0 {
		return checks.CheckResult{
			Name:   "sweep_receipt",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("Hard Ban #2 (un-swept push blocked): %s", strings.Join(receiptProblems, " | ")),
		}, metaBySHA
	}
	return checks.CheckResult{
		Name:   "sweep_receipt",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("verified sweep receipt for %d pushed branch ref(s)", len(branchUpdates)),
	}, metaBySHA
}

func prePushFindingsHygieneActive(
	cfg *config.Config,
	selfRefPush, caseInsensitive bool,
	updates []prePushUpdate,
) bool {
	if cfg == nil || cfg.Mode == config.ModeExcluded {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		return false
	}
	if selfRefPush {
		return false
	}
	if cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Docs.Findings) == "" {
		return false
	}
	if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode != "external" {
		return false
	}
	for _, u := range updates {
		if isPrePushBranchUpdate(u, caseInsensitive) {
			return true
		}
	}
	return false
}

func checkPrePushFindingsHygiene(
	ctx context.Context,
	resolvedRepo string,
	cfg *config.Config,
	diffBase string,
	caseInsensitive, selfRefPush bool,
	metaBySHA map[string]prePushBranchMeta,
	updates []prePushUpdate,
	opts GitHookOptions,
) checks.CheckResult {
	if cfg == nil || cfg.Mode == config.ModeExcluded {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "excluded by user config",
		}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Profile), "light") {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "skipped in light profile",
		}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Git.PushPolicy), "every-commit") {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "push_policy=every-commit: findings completion check deferred until delivery",
		}
	}
	if selfRefPush {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "skipped due to self-referential base ref",
		}
	}
	var branchUpdates []prePushUpdate
	for _, u := range updates {
		if isPrePushBranchUpdate(u, caseInsensitive) {
			branchUpdates = append(branchUpdates, u)
		}
	}
	if len(branchUpdates) == 0 {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "no non-delete branch commits being pushed",
		}
	}
	if cfg.Mode == config.ModeProject && strings.TrimSpace(cfg.Docs.Findings) == "" {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "findings disabled",
		}
	}
	if cfg.Mode == config.ModeGlobal && cfg.Projectless.StateMode != "external" {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusPass,
			Detail: "global chat mode",
		}
	}

	type hygieneKey struct {
		branch    string
		commitRef string
		strict    bool
	}
	type hygieneOutcome struct {
		check checks.CheckResult
		err   error
	}
	checked := make(map[hygieneKey]hygieneOutcome, len(branchUpdates))
	var problems []string
	var warnings []string
	var lastPassCheck checks.CheckResult

	for _, u := range branchUpdates {
		branch := bareBranchNameFromRef(u.RemoteRef, caseInsensitive)
		if strings.EqualFold(branch, "HEAD") {
			branch = "HEAD"
		}
		meta := metaBySHA[strings.ToLower(u.LocalSHA)]
		strict := !meta.zeroChangeExit
		commitRef := ""
		if cfg.Mode == config.ModeProject {
			commitRef = u.LocalSHA
		}
		key := hygieneKey{
			branch:    branch,
			commitRef: strings.ToLower(commitRef),
			strict:    strict,
		}
		outcome, cached := checked[key]
		if !cached {
			rep, err := findings.CheckFindingsHygiene(ctx, resolvedRepo, findings.HygieneOptions{
				BaseRef:              diffBase,
				DiffBase:             meta.resolvedDiffBase,
				CommitRef:            commitRef,
				Branch:               branch,
				RequireZeroOpen:      strict,
				RequireCompleted:     strict,
				RequireClearedActive: strict,
				HomeDir:              opts.HomeDir,
				Config:               cfg,
				Env:                  opts.Env,
				Platform:             opts.Platform,
			})
			if err != nil {
				outcome = hygieneOutcome{err: err}
			} else {
				outcome = hygieneOutcome{check: rep.Check}
			}
			checked[key] = outcome
		}

		redRef := prescreens.RedactSecretsInText(u.RemoteRef)
		if outcome.err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", redRef, prescreens.SanitizeSubprocessErrorText(outcome.err.Error())))
			continue
		}
		switch outcome.check.Status {
		case checks.StatusFail:
			problems = append(problems, fmt.Sprintf("%s: %s", redRef, prescreens.RedactSecretsInText(outcome.check.Detail)))
		case checks.StatusWarn:
			warnings = append(warnings, fmt.Sprintf("%s: %s", redRef, prescreens.RedactSecretsInText(outcome.check.Detail)))
		default:
			lastPassCheck = outcome.check
		}
	}

	if len(problems) > 0 {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: strings.Join(problems, " | "),
		}
	}
	if len(warnings) > 0 {
		return checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusWarn,
			Detail: strings.Join(warnings, " | "),
		}
	}
	if len(branchUpdates) == 1 {
		return lastPassCheck
	}
	return checks.CheckResult{
		Name:   "findings_hygiene",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("verified findings hygiene for %d pushed branch ref(s)", len(branchUpdates)),
	}
}

func runPrePushHook(
	ctx context.Context,
	resolvedRepo, gitTop, repoSubpath string,
	cfg *config.Config,
	defaultBranch, diffBase, normalizedBase string,
	explicitBaseSet, caseInsensitive, hasHead, isInitialRepoCommit bool,
	headSHA string,
	stdin io.Reader,
	opts GitHookOptions,
) ([]checks.CheckResult, error) {
	updates, err := resolvePrePushUpdates(ctx, gitTop, caseInsensitive, hasHead, headSHA, stdin, opts)
	if err != nil {
		return nil, err
	}

	allowDefaultBranch := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_DEFAULT_BRANCH") == "1"
	allowProtected := lookupEnv(opts.Env, "STEWARDKIT_ALLOW_PROTECTED") == "1"

	selfRefPush := false
	if explicitBaseSet {
		for _, u := range updates {
			if isPrePushBranchUpdate(u, caseInsensitive) &&
				isSelfReferentialPrePushBase(normalizedBase, diffBase, u, caseInsensitive) {
				selfRefPush = true
				break
			}
		}
	}

	sweepCheck, metaBySHA := checkPrePushSweepReceipt(ctx, resolvedRepo, gitTop, repoSubpath, cfg, diffBase, normalizedBase, explicitBaseSet, caseInsensitive, hasHead, updates, opts)
	willRunFindingsHygiene := prePushFindingsHygieneActive(cfg, selfRefPush, caseInsensitive, updates)

	var barCheck checks.CheckResult
	if selfRefPush {
		barCheck = checks.CheckResult{
			Name:   "check_bar",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("base ref %q cannot match pushed branch ref", prescreens.RedactSecretsInText(diffBase)),
		}
	} else {
		barCheck = runCheckBarHookCheck(ctx, resolvedRepo, gitTop, cfg, diffBase, explicitBaseSet, hasHead, isInitialRepoCommit, allowProtected, false, willRunFindingsHygiene, opts.HomeDir)
	}

	results := make([]checks.CheckResult, 0, 6)
	results = append(results, checkPrePushNoForcePush(ctx, gitTop, updates))
	results = append(results, checkPrePushDefaultBranch(cfg, defaultBranch, caseInsensitive, allowDefaultBranch, updates))
	results = append(results, sweepCheck)
	results = append(results, barCheck)
	results = append(results, runTestsParityHookCheck(resolvedRepo, cfg))
	results = append(results, checkPrePushFindingsHygiene(ctx, resolvedRepo, cfg, diffBase, caseInsensitive, selfRefPush, metaBySHA, updates, opts))
	return results, nil
}

func validateCommitMsgCandidate(resolvedRepo, rawPath string) (candidate, baseName string, err error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", "", newHooksError("commit-msg requires a commit message file path argument")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", "", newHooksError("invalid commit message file path %q: contains NUL byte", prescreens.RedactSecretsInText(rawPath))
	}
	if strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, `\`) {
		return "", "", newHooksError("invalid commit message file path %q: trailing path separator", prescreens.RedactSecretsInText(rawPath))
	}
	candidate = trimmed
	if !filepath.IsAbs(candidate) {
		candidate = fsutil.JoinPreservingRawSegments(resolvedRepo, fsutil.SplitRawSegmentsOS(candidate))
	}
	if err := fsutil.CheckSymlinksBeforeDotDot(candidate); err != nil {
		return "", "", wrapHooksError(err, "invalid commit message file path %q: %s", prescreens.RedactSecretsInText(rawPath), prescreens.RedactSecretsInText(err.Error()))
	}
	rawSegs := fsutil.SplitRawSegmentsOS(candidate)
	if len(rawSegs) == 0 {
		return "", "", newHooksError("invalid commit message file path %q", prescreens.RedactSecretsInText(rawPath))
	}
	baseName = rawSegs[len(rawSegs)-1]
	if baseName == "" || baseName == "." || baseName == ".." {
		return "", "", newHooksError("invalid commit message file path %q", prescreens.RedactSecretsInText(rawPath))
	}
	return candidate, baseName, nil
}

func readCommitMsgFileSafe(resolvedRepo, rawPath string) (string, error) {
	candidate, baseName, err := validateCommitMsgCandidate(resolvedRepo, rawPath)
	if err != nil {
		return "", err
	}
	parentDir := fsutil.RawParentDirOS(candidate)
	if parentDir == "" {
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
	opts GitHookOptions,
) (bool, string) {
	verified, detail, err := sweepreceipt.VerifyPreCommitFixVerify(ctx, resolvedRepo, sweepreceipt.VerifyOptions{
		BaseRef:  effectiveBase,
		HomeDir:  opts.HomeDir,
		Config:   cfg,
		Env:      opts.Env,
		Platform: opts.Platform,
	})
	if err != nil {
		return false, fmt.Sprintf("pre-commit fix-verify verification failed: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	return verified, detail
}

func runCommitMsgHook(
	ctx context.Context,
	resolvedRepo string,
	cfg *config.Config,
	effectiveBase string,
	requireFixVerify bool,
	hookArgs []string,
	opts GitHookOptions,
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
	if requireFixVerify && strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" {
		ok, detail := verifyPreCommitFixVerifyStamp(ctx, resolvedRepo, effectiveBase, cfg, opts)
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
	cleanHook := strings.TrimSpace(hookName)
	if !isManagedGitHook(cleanHook) {
		return nil, newHooksError(
			"unsupported git hook %q (expected one of %s)",
			prescreens.RedactSecretsInText(hookName),
			strings.Join(ManagedGitHooks, ", "),
		)
	}

	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	requireFixVerify := lookupEnv(opts.Env, "STEWARDKIT_REQUIRE_FIX_VERIFY") == "1"
	skipGitContext := cleanHook == "commit-msg" && !requireFixVerify
	ctx, cfg, excluded, err := prepareHookConfig(ctx, repoRoot, opts.Config, resolveOpts, skipGitContext)
	if err != nil {
		return nil, err
	}
	if excluded {
		return &HookRunResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Hook:    cleanHook,
			Blocked: false,
			Checks:  []checks.CheckResult{},
			Summary: "excluded by user config",
		}, nil
	}

	resolvedRepo, err := resolveHookRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	var checkResults []checks.CheckResult
	if cleanHook == "commit-msg" {
		diffBase := ""
		if requireFixVerify && strings.ToLower(strings.TrimSpace(cfg.Profile)) != "light" {
			explicitBase, baseErr := resolveExplicitBaseRef(opts)
			if baseErr != nil {
				return nil, baseErr
			}
			if explicitBase != "" {
				gitTop, repoErr := gitutil.RepoRoot(ctx, resolvedRepo)
				if repoErr != nil {
					return nil, wrapHooksError(repoErr, "unable to locate git repository root: %s", prescreens.SanitizeSubprocessErrorText(repoErr.Error()))
				}
				resolvedTop, _ := gitutil.ResolveRepoSubpath(gitTop, resolvedRepo)
				caseInsensitive := checkbar.IsGitIgnorecase(ctx, resolvedTop)
				if _, valErr := validateExplicitBaseBranch(ctx, resolvedTop, explicitBase, caseInsensitive); valErr != nil {
					return nil, valErr
				}
				diffBase = explicitBase
			}
		}
		if diffBase == "" && cfg != nil {
			diffBase = strings.TrimSpace(cfg.Git.DefaultBranch)
		}
		checkResults, err = runCommitMsgHook(ctx, resolvedRepo, cfg, diffBase, requireFixVerify, hookArgs, opts)
		if err != nil {
			return nil, err
		}
	} else {
		explicitBase, baseErr := resolveExplicitBaseRef(opts)
		if baseErr != nil {
			return nil, baseErr
		}
		gitTop, repoErr := gitutil.RepoRoot(ctx, resolvedRepo)
		if repoErr != nil {
			return nil, wrapHooksError(repoErr, "unable to locate git repository root: %s", prescreens.SanitizeSubprocessErrorText(repoErr.Error()))
		}
		resolvedTop, repoSubpath := gitutil.ResolveRepoSubpath(gitTop, resolvedRepo)
		if cfg.Mode == config.ModeGlobal && repoSubpath != "" {
			resolvedRepo = resolvedTop
			repoSubpath = ""
		}

		defaultBranch := resolveEffectiveDefaultBranch(ctx, resolvedTop, cfg)
		caseInsensitive := checkbar.IsGitIgnorecase(ctx, resolvedTop)
		diffBase := defaultBranch
		normalizedBase := ""
		if explicitBase != "" {
			normBranch, valErr := validateExplicitBaseBranch(ctx, resolvedTop, explicitBase, caseInsensitive)
			if valErr != nil {
				return nil, valErr
			}
			diffBase = explicitBase
			normalizedBase = normBranch
		}
		headSHA, headErr := gitutil.HeadSHA(ctx, resolvedTop)
		if headErr != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hasHead := headErr == nil
		isInitialRepoCommit := !hasHead && isTrulyUnbornInitialRepo(ctx, resolvedTop)

		switch cleanHook {
		case "pre-commit":
			checkResults = runPreCommitHook(ctx, resolvedRepo, resolvedTop, repoSubpath, cfg, defaultBranch, diffBase, explicitBase != "", caseInsensitive, hasHead, isInitialRepoCommit, headSHA, opts)
		case "pre-push":
			checkResults, err = runPrePushHook(ctx, resolvedRepo, resolvedTop, repoSubpath, cfg, defaultBranch, diffBase, normalizedBase, explicitBase != "", caseInsensitive, hasHead, isInitialRepoCommit, headSHA, stdin, opts)
			if err != nil {
				return nil, err
			}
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
