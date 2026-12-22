package delivery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

const (
	maxCheckpointUntrackedFileBytes  int64 = 4 << 20  // 4 MiB per file
	maxCheckpointUntrackedTotalBytes int64 = 16 << 20 // 16 MiB cumulative
	maxCheckpointUntrackedFiles            = 200
	maxCheckpointSecretFindings            = 50
)

var (
	checkpointMachineUserPathRE = regexp.MustCompile(`(?i)(?:^|[\s"'(\[=:,])(?:/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+)`)
	checkpointScratchpadPathRE  = regexp.MustCompile(`(?i)\.gemini[/\\]antigravity[/\\]brain[/\\]`)
)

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
		return checks.CheckResult{Name: "commit_message", Status: checks.StatusFail, Detail: "commit message must not contain NUL bytes"}
	}
	if strings.TrimSpace(msg) == "" {
		return checks.CheckResult{Name: "commit_message", Status: checks.StatusFail, Detail: "commit message must be non-empty"}
	}
	for _, rawLine := range strings.Split(msg, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.HasPrefix(line, "<<<<<<<") || strings.HasPrefix(line, "=======") || strings.HasPrefix(line, ">>>>>>>") {
			return checks.CheckResult{Name: "commit_message", Status: checks.StatusFail, Detail: "commit message contains merge-conflict markers"}
		}
		if checkpointMachineUserPathRE.MatchString(line) || checkpointScratchpadPathRE.MatchString(line) {
			return checks.CheckResult{Name: "commit_message", Status: checks.StatusFail, Detail: "commit message contains a hardcoded machine-specific or scratchpad path"}
		}
	}
	if strings.Contains(msg, "--basetemp") {
		return checks.CheckResult{Name: "commit_message", Status: checks.StatusFail, Detail: "commit message references ephemeral --basetemp paths"}
	}
	return checks.CheckResult{Name: "commit_message", Status: checks.StatusPass, Detail: "commit message valid"}
}

func normalizeCheckpointPaths(root, repoSubpath string, rawPaths []string, caseInsensitive bool) ([]string, error) {
	seen := make(map[string]bool, len(rawPaths))
	specs := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, &DeliveryError{Msg: "checkpoint path must be non-empty"}
		}
		if strings.IndexByte(trimmed, 0) >= 0 {
			return nil, &DeliveryError{Msg: "checkpoint path must not contain NUL bytes"}
		}
		if strings.HasPrefix(trimmed, "-") {
			return nil, &DeliveryError{Msg: fmt.Sprintf("checkpoint path %q must not start with '-'", prescreens.RedactSecretsInText(trimmed))}
		}
		contained, cerr := fsutil.EnsureContained(root, trimmed)
		if cerr != nil {
			return nil, wrapDeliveryPathErr("invalid checkpoint path", trimmed, cerr)
		}
		relRepo, ok, rerr := relPathWithinBase(root, contained)
		if !ok {
			return nil, &DeliveryError{Msg: fmt.Sprintf("checkpoint path %q escapes repository root", prescreens.RedactSecretsInText(trimmed)), Err: rerr}
		}
		gitPOSIX := filepath.ToSlash(relRepo)
		if repoSubpath != "" {
			if gitPOSIX == "." {
				gitPOSIX = repoSubpath
			} else {
				gitPOSIX = repoSubpath + "/" + gitPOSIX
			}
		}
		spec := gitutil.FormatSubpathScope(gitPOSIX, caseInsensitive)
		if !seen[spec] {
			seen[spec] = true
			specs = append(specs, spec)
		}
	}
	sort.Strings(specs)
	return specs, nil
}

type stagedPathSet struct {
	acmrRepo []string
	acmrGit  []string
	allRepo  []string
	allGit   []string
}

func addTrackedPath(gitPath, repoSubpath string, caseInsensitive, isACMR bool, set *stagedPathSet) {
	if gitPath == "" {
		return
	}
	set.allGit = append(set.allGit, gitPath)
	if isACMR {
		set.acmrGit = append(set.acmrGit, gitPath)
	}
	rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
	if inside && rel != "" && rel != "." {
		set.allRepo = append(set.allRepo, rel)
		if isACMR {
			set.acmrRepo = append(set.acmrRepo, rel)
		}
	}
}

func finalizePathSet(set *stagedPathSet) {
	set.acmrRepo = mergeUniqueSorted(set.acmrRepo)
	set.acmrGit = mergeUniqueSorted(set.acmrGit)
	set.allRepo = mergeUniqueSorted(set.allRepo)
	set.allGit = mergeUniqueSorted(set.allGit)
}

func listStagedPaths(ctx context.Context, gitToplevel, repoSubpath string, caseInsensitive bool) (stagedPathSet, error) {
	res, gerr := gitutil.RunGit(
		ctx, gitToplevel,
		"-c", "core.quotepath=false",
		"diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color",
		"--no-renames", "--name-status", "--diff-filter=ACMRD", "-z", "--",
	)
	if gerr != nil {
		return stagedPathSet{}, &DeliveryError{
			Msg: fmt.Sprintf("unable to list staged files: %s", gitutil.FormatGitErrDetail(gerr, res.Stderr)),
			Err: gerr,
		}
	}
	var set stagedPathSet
	skills.ForEachDiffNameStatusZEntry(res.Stdout, func(status, pathA, pathB string, isRenameOrCopy bool) {
		if isRenameOrCopy {
			addTrackedPath(pathA, repoSubpath, caseInsensitive, false, &set)
			addTrackedPath(pathB, repoSubpath, caseInsensitive, true, &set)
			return
		}
		addTrackedPath(pathA, repoSubpath, caseInsensitive, status != "D", &set)
	})
	finalizePathSet(&set)
	return set, nil
}

func parseCheckpointPorcelainZ(raw, repoSubpath string, caseInsensitive bool) (stagedPathSet, []string) {
	var set stagedPathSet
	var untracked []string
	if raw == "" {
		finalizePathSet(&set)
		return set, nil
	}
	tokens := strings.Split(raw, "\x00")
	for i := 0; i < len(tokens); i++ {
		entry := tokens[i]
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		if xy == "!!" {
			continue
		}
		dest := entry[3:]
		if xy == "??" {
			addTrackedPath(dest, repoSubpath, caseInsensitive, true, &set)
			untracked = append(untracked, dest)
			continue
		}
		isPureDelete := xy[1] == 'D' || (xy[0] == 'D' && xy[1] == ' ')
		addTrackedPath(dest, repoSubpath, caseInsensitive, !isPureDelete, &set)
		if strings.ContainsAny(xy, "RC") && i+1 < len(tokens) {
			i++
			addTrackedPath(tokens[i], repoSubpath, caseInsensitive, false, &set)
		}
	}
	finalizePathSet(&set)
	untracked = mergeUniqueSorted(untracked)
	return set, untracked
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

func checkCheckpointBlockedGlobs(candidatesRepo, candidatesGit []string, cfg *config.Config) checks.CheckResult {
	combined := mergeUniqueSorted(candidatesRepo, candidatesGit)
	var hits []string
	seen := make(map[string]bool)
	addHit := func(p string) {
		if !seen[p] {
			seen[p] = true
			hits = append(hits, prescreens.RedactSecretsInText(p))
		}
	}
	for _, b := range gitutil.MatchBlockedStagedGlobs(combined, cfg.Git.BlockedStagedGlobs) {
		addHit(b)
	}
	for _, p := range combined {
		if strings.EqualFold(path.Base(p), config.LocalConfigFilename) {
			addHit(p)
		}
	}
	if len(hits) == 0 {
		return checks.CheckResult{Name: "blocked_staged_globs", Status: checks.StatusPass, Detail: "no candidate files match git.blocked_staged_globs"}
	}
	sort.Strings(hits)
	return checks.CheckResult{
		Name:   "blocked_staged_globs",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("blocked file(s) cannot be staged: %s", strings.Join(hits, ", ")),
	}
}

func checkCheckpointProtectedFiles(candidatesAllRepo []string, cfg *config.Config, caseInsensitive, allowProtected bool) checks.CheckResult {
	if cfg.Mode != config.ModeProject {
		return checks.CheckResult{Name: "protected_files", Status: checks.StatusPass, Detail: "skipped (global mode)"}
	}
	protectedPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ProtectedFiles)
	if len(protectedPatterns) == 0 {
		return checks.CheckResult{Name: "protected_files", Status: checks.StatusPass, Detail: "no protected files configured"}
	}
	hits := collectRedactedHits(candidatesAllRepo, func(p string) bool {
		return isPathProtected(p, protectedPatterns, caseInsensitive)
	})
	if len(hits) == 0 {
		return checks.CheckResult{Name: "protected_files", Status: checks.StatusPass, Detail: "no protected files in checkpoint candidates"}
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
	lower := strings.ToLower(strings.TrimPrefix(path.Clean(relPath), "./"))
	return lower == strings.ToLower(config.ConfigFilename) ||
		lower == strings.ToLower(config.LocalConfigFilename) ||
		lower == "docs/findings.md" ||
		lower == "docs/nits" ||
		strings.HasPrefix(lower, "docs/nits/") ||
		lower == ".stewardkit/specialists" ||
		strings.HasPrefix(lower, ".stewardkit/specialists/")
}

func checkCheckpointGlobalFootprint(candidatesRepo, candidatesGit []string, cfg *config.Config) checks.CheckResult {
	if cfg.Mode != config.ModeGlobal {
		return checks.CheckResult{Name: "global_zero_footprint", Status: checks.StatusPass, Detail: "not applicable (project mode)"}
	}
	hits := collectRedactedHits(mergeUniqueSorted(candidatesRepo, candidatesGit), isGlobalFootprintPath)
	if len(hits) == 0 {
		return checks.CheckResult{Name: "global_zero_footprint", Status: checks.StatusPass, Detail: "zero StewardKit project files in global-mode checkpoint"}
	}
	return checks.CheckResult{
		Name:   "global_zero_footprint",
		Status: checks.StatusFail,
		Detail: fmt.Sprintf("global mode refuses staging StewardKit project files: %s", strings.Join(hits, ", ")),
	}
}

func needsGitDiffPathQuoting(p string) bool {
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b < 0x20 || b == 0x7f || b == '"' || b == '\\' {
			return true
		}
	}
	return false
}

func formatGitDiffHeaderPath(prefix, gitPath string) string {
	full := prefix + gitPath
	if !needsGitDiffPathQuoting(full) {
		return full
	}
	var b strings.Builder
	b.Grow(len(full) + 8)
	b.WriteByte('"')
	for i := 0; i < len(full); i++ {
		c := full[i]
		switch c {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\a':
			b.WriteString(`\a`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\v':
			b.WriteString(`\v`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\%03o`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatSyntheticAddedDiff(gitPath, content string) string {
	hdrA := formatGitDiffHeaderPath("a/", gitPath)
	hdrB := formatGitDiffHeaderPath("b/", gitPath)
	lineCount := strings.Count(content, "\n") + 1
	var b strings.Builder
	b.Grow(len(content) + len(hdrA) + 2*len(hdrB) + 2*lineCount + 64)
	fmt.Fprintf(&b, "diff --git %s %s\n--- /dev/null\n+++ %s\n@@ -0,0 +1,%d @@\n", hdrA, hdrB, hdrB, lineCount)
	rem := content
	for {
		idx := strings.IndexByte(rem, '\n')
		var line string
		if idx < 0 {
			line = rem
		} else {
			line = rem[:idx]
		}
		line = strings.TrimSuffix(line, "\r")
		b.WriteByte('+')
		b.WriteString(line)
		b.WriteByte('\n')
		if idx < 0 {
			break
		}
		rem = rem[idx+1:]
	}
	return b.String()
}

func appendCappedFindings(dst, extra []prescreens.PrescreenFinding) []prescreens.PrescreenFinding {
	for _, f := range extra {
		if len(dst) >= maxCheckpointSecretFindings {
			break
		}
		dst = append(dst, f)
	}
	return dst
}

func scanSingleUntrackedFile(
	rootHandle *os.Root,
	uPath, repoSubpath string,
	caseInsensitive bool,
	totalBytes *int64,
	findings []prescreens.PrescreenFinding,
) ([]prescreens.PrescreenFinding, string) {
	info, lerr := rootHandle.Lstat(uPath)
	if lerr != nil {
		return findings, fmt.Sprintf("unable to inspect untracked file %q for secret scan: %s", prescreens.RedactSecretsInText(uPath), prescreens.RedactSecretsInText(lerr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return findings, ""
	}
	if info.Size() > maxCheckpointUntrackedFileBytes {
		return findings, fmt.Sprintf("untracked file %q exceeds secret-scan size limit (%d bytes)", prescreens.RedactSecretsInText(uPath), maxCheckpointUntrackedFileBytes)
	}
	*totalBytes += info.Size()
	if *totalBytes > maxCheckpointUntrackedTotalBytes {
		return findings, fmt.Sprintf("cumulative untracked file size exceeds secret-scan limit (%d bytes); stage smaller batches", maxCheckpointUntrackedTotalBytes)
	}
	if len(findings) >= maxCheckpointSecretFindings {
		return findings, ""
	}
	text, readErr := fsutil.ReadRegularUTF8InOpenRoot(rootHandle, uPath, uPath, maxCheckpointUntrackedFileBytes)
	if readErr != nil {
		if errors.Is(readErr, fsutil.ErrInvalidUTF8) {
			return findings, ""
		}
		return findings, fmt.Sprintf("unable to read untracked file %q for secret scan: %s", prescreens.RedactSecretsInText(uPath), prescreens.RedactSecretsInText(readErr.Error()))
	}
	return appendCappedFindings(findings, prescreens.ScanDiffSecretsWithOptions(formatSyntheticAddedDiff(uPath, text), repoSubpath, nil, caseInsensitive)), ""
}

func scanUntrackedCheckpointSecrets(
	gitToplevel, repoSubpath string,
	caseInsensitive bool,
	untrackedGitPaths []string,
	findings []prescreens.PrescreenFinding,
) ([]prescreens.PrescreenFinding, string, error) {
	if len(untrackedGitPaths) == 0 {
		return findings, "", nil
	}
	if len(untrackedGitPaths) > maxCheckpointUntrackedFiles {
		return findings, fmt.Sprintf("untracked file count (%d) exceeds secret-scan limit (%d); stage smaller batches", len(untrackedGitPaths), maxCheckpointUntrackedFiles), nil
	}
	rootHandle, rerr := os.OpenRoot(gitToplevel)
	if rerr != nil {
		return nil, "", &DeliveryError{
			Msg: fmt.Sprintf("unable to open git root for untracked secret scan: %s", prescreens.RedactSecretsInText(rerr.Error())),
			Err: rerr,
		}
	}
	defer rootHandle.Close()

	var totalBytes int64
	for _, uPath := range untrackedGitPaths {
		var failDetail string
		findings, failDetail = scanSingleUntrackedFile(rootHandle, uPath, repoSubpath, caseInsensitive, &totalBytes, findings)
		if failDetail != "" {
			return findings, failDetail, nil
		}
	}
	return findings, "", nil
}

func scanCheckpointCandidateSecrets(
	ctx context.Context,
	gitToplevel, repoSubpath string,
	caseInsensitive bool,
	literalPathspecs, untrackedGitPaths []string,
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
	stagedFindings := prescreens.ScanDiffSecretsWithOptions(stagedDiff.Stdout, "", nil, false)
	if repoSubpath != "" {
		for i := range stagedFindings {
			if rel, inside := prescreens.ToRepoRel(stagedFindings[i].Path, repoSubpath, caseInsensitive); inside && rel != "" && rel != "." {
				stagedFindings[i].Path = rel
			}
		}
	}
	findings := appendCappedFindings([]prescreens.PrescreenFinding{}, stagedFindings)

	if len(literalPathspecs) > 0 && len(findings) < maxCheckpointSecretFindings {
		args := append(
			[]string{
				"-c", "core.quotepath=false",
				"diff", "--no-ext-diff", "--no-textconv", "--no-color",
				"--src-prefix=a/", "--dst-prefix=b/", "--",
			},
			literalPathspecs...,
		)
		wtDiff, wtErr := gitutil.RunGit(ctx, gitToplevel, args...)
		if wtErr != nil {
			return checks.CheckResult{}, nil, &DeliveryError{
				Msg: fmt.Sprintf("unable to generate working-tree diff for secret scan: %s", gitutil.FormatGitErrDetail(wtErr, wtDiff.Stderr)),
				Err: wtErr,
			}
		}
		findings = appendCappedFindings(findings, prescreens.ScanDiffSecretsWithOptions(wtDiff.Stdout, repoSubpath, nil, caseInsensitive))
	}

	findings, failDetail, err := scanUntrackedCheckpointSecrets(gitToplevel, repoSubpath, caseInsensitive, untrackedGitPaths, findings)
	if err != nil {
		return checks.CheckResult{}, nil, err
	}
	if failDetail != "" {
		return checks.CheckResult{Name: "secret_scan", Status: checks.StatusFail, Detail: failDetail}, findings, nil
	}
	if len(findings) == 0 {
		return checks.CheckResult{Name: "secret_scan", Status: checks.StatusPass, Detail: "0 secret/credential patterns in checkpoint diff"}, []prescreens.PrescreenFinding{}, nil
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

func checkpointHookEnv(allowProtected bool) []string {
	if allowProtected {
		return []string{"STEWARDKIT_ALLOW_PROTECTED=1"}
	}
	return []string{"STEWARDKIT_ALLOW_PROTECTED=0"}
}

func resolveCheckpointBranch(wf workflowGitContext) (string, checks.CheckResult, error) {
	symRes, symErr := gitutil.RunGit(wf.ctx, wf.gitToplevel, "symbolic-ref", "--quiet", "--short", "HEAD")
	branch := strings.TrimSpace(symRes.Stdout)
	if symErr != nil || branch == "" {
		return "", checks.CheckResult{}, &DeliveryError{
			Msg: "detached HEAD — checkout a feature branch before creating a checkpoint",
			Err: symErr,
		}
	}
	if verr := gitutil.ValidateGitRef(branch); verr != nil {
		return "", checks.CheckResult{}, &DeliveryError{
			Msg: fmt.Sprintf("invalid current branch name %q: %s", prescreens.RedactSecretsInText(branch), compactErrorText(verr.Error(), 160)),
			Err: verr,
		}
	}
	normDefault, err := normalizeValidatedBranchRef(wf.ctx, wf.gitToplevel, wf.cfg.Git.DefaultBranch, "default branch")
	if err != nil {
		return "", checks.CheckResult{}, err
	}
	if branchNamesEqual(branch, normDefault, wf.caseInsensitive) || branchNamesEqual(branch, wf.cfg.Git.DefaultBranch, wf.caseInsensitive) {
		return branch, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("currently on default branch '%s' — checkpoint from a feature branch", prescreens.RedactSecretsInText(branch)),
		}, nil
	}
	return branch, checks.CheckResult{
		Name:   "branch_target",
		Status: checks.StatusPass,
		Detail: fmt.Sprintf("feature branch '%s'", prescreens.RedactSecretsInText(branch)),
	}, nil
}

type checkpointCandidates struct {
	literalSpecs []string
	untrackedGit []string
	acmrRepo     []string
	acmrGit      []string
	allRepo      []string
	allGit       []string
	hasChanges   bool
}

func collectCheckpointCandidates(wf workflowGitContext, rawPaths []string) (checkpointCandidates, error) {
	staged, err := listStagedPaths(wf.ctx, wf.gitToplevel, wf.repoSubpath, wf.caseInsensitive)
	if err != nil {
		return checkpointCandidates{}, err
	}
	out := checkpointCandidates{
		acmrRepo:   staged.acmrRepo,
		acmrGit:    staged.acmrGit,
		allRepo:    staged.allRepo,
		allGit:     staged.allGit,
		hasChanges: len(staged.allGit) > 0,
	}
	if len(rawPaths) == 0 {
		return out, nil
	}
	specs, err := normalizeCheckpointPaths(wf.root, wf.repoSubpath, rawPaths, wf.caseInsensitive)
	if err != nil {
		return checkpointCandidates{}, err
	}
	statusArgs := append([]string{"-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall", "--"}, specs...)
	stRes, stErr := gitutil.RunGit(wf.ctx, wf.gitToplevel, statusArgs...)
	if stErr != nil {
		return checkpointCandidates{}, &DeliveryError{
			Msg: fmt.Sprintf("unable to inspect checkpoint paths: %s", gitutil.FormatGitErrDetail(stErr, stRes.Stderr)),
			Err: stErr,
		}
	}
	pathSet, untracked := parseCheckpointPorcelainZ(stRes.Stdout, wf.repoSubpath, wf.caseInsensitive)
	out.literalSpecs = specs
	out.untrackedGit = untracked
	out.acmrRepo = mergeUniqueSorted(out.acmrRepo, pathSet.acmrRepo)
	out.acmrGit = mergeUniqueSorted(out.acmrGit, pathSet.acmrGit)
	out.allRepo = mergeUniqueSorted(out.allRepo, pathSet.allRepo)
	out.allGit = mergeUniqueSorted(out.allGit, pathSet.allGit)
	out.hasChanges = out.hasChanges || len(pathSet.allGit) > 0
	return out, nil
}

func evaluateCheckpointPathGates(
	wf workflowGitContext,
	acmrRepo, acmrGit, allRepo []string,
	allowProtected bool,
) []checks.CheckResult {
	return []checks.CheckResult{
		checkCheckpointBlockedGlobs(acmrRepo, acmrGit, wf.cfg),
		checkCheckpointProtectedFiles(allRepo, wf.cfg, wf.caseInsensitive, allowProtected),
		checkCheckpointGlobalFootprint(acmrRepo, acmrGit, wf.cfg),
	}
}

func stageAndVerifyCheckpoint(
	wf workflowGitContext,
	literalSpecs []string,
	allowProtected bool,
	report *CheckpointReport,
) (bool, error) {
	if len(literalSpecs) == 0 {
		return true, nil
	}
	addArgs := append([]string{"add", "--"}, literalSpecs...)
	if addRes, addErr := gitutil.RunGit(wf.ctx, wf.gitToplevel, addArgs...); addErr != nil {
		return false, &DeliveryError{
			Msg: fmt.Sprintf("git add failed: %s", gitutil.FormatGitErrDetail(addErr, addRes.Stderr)),
			Err: addErr,
		}
	}
	refreshed, lerr := listStagedPaths(wf.ctx, wf.gitToplevel, wf.repoSubpath, wf.caseInsensitive)
	if lerr != nil {
		return false, lerr
	}
	report.StagedFiles = refreshed.allRepo
	postChecks := evaluateCheckpointPathGates(wf, refreshed.acmrRepo, refreshed.acmrGit, refreshed.allRepo, allowProtected)
	postSec, postFindings, serr := scanCheckpointCandidateSecrets(wf.ctx, wf.gitToplevel, wf.repoSubpath, wf.caseInsensitive, nil, nil)
	if serr != nil {
		return false, serr
	}
	postChecks = append(postChecks, postSec)
	if checks.HasFailures(postChecks) {
		report.Checks = append(report.Checks, postChecks...)
		report.PrescreenFindings = postFindings
		report.OK = false
		report.Action = "blocked"
		return false, nil
	}
	return true, nil
}

func commitAndPushCheckpoint(
	wf workflowGitContext,
	branch string,
	hasOrigin bool,
	opts CheckpointOptions,
	report *CheckpointReport,
) error {
	hookEnv := checkpointHookEnv(opts.AllowProtected)
	commitRes, commitErr := gitutil.RunGitWithEnv(wf.ctx, wf.gitToplevel, hookEnv, "commit", "-m", opts.Message)
	if commitErr != nil {
		return &DeliveryError{
			Msg: fmt.Sprintf("git commit failed: %s", gitutil.FormatGitErrDetail(commitErr, commitRes.Stderr)),
			Err: commitErr,
		}
	}
	commitSHA, err := resolveHeadCommitSHA(wf.ctx, wf.gitToplevel, "unable to resolve committed HEAD")
	if err != nil {
		return err
	}
	report.CommitSHA = commitSHA

	if wf.cfg.Git.PushPolicy == "every-commit" && hasOrigin {
		pushArgs := []string{"push", "-u", "origin", "HEAD:refs/heads/" + branch}
		if opts.WIP {
			pushArgs = []string{"push", "origin", "HEAD:refs/heads/wip/" + branch}
		}
		if pushRes, pushErr := gitutil.RunGitWithEnv(wf.ctx, wf.gitToplevel, hookEnv, pushArgs...); pushErr != nil {
			return &DeliveryError{
				Msg: fmt.Sprintf("git push failed: %s", gitutil.FormatGitErrDetail(pushErr, pushRes.Stderr)),
				Err: pushErr,
			}
		}
		report.Pushed = true
	}
	return nil
}

// RunCheckpoint validates staging safety, commits on a feature branch without
// bypassing hooks, and pushes only when git.push_policy == "every-commit".
func RunCheckpoint(ctx context.Context, repoDir string, opts CheckpointOptions) (CheckpointReport, error) {
	wf, err := resolveWorkflowGitContext(ctx, repoDir, opts.HomeDir, opts.Env, opts.Platform)
	if err != nil {
		return CheckpointReport{}, err
	}
	branch, branchCheck, err := resolveCheckpointBranch(wf)
	if err != nil {
		return CheckpointReport{}, err
	}
	cands, err := collectCheckpointCandidates(wf, opts.Paths)
	if err != nil {
		return CheckpointReport{}, err
	}

	checkList := make([]checks.CheckResult, 0, 7)
	checkList = append(checkList, branchCheck, checkCheckpointCommitMessage(opts.Message))
	if !cands.hasChanges {
		checkList = append(checkList, checks.CheckResult{Name: "staged_changes", Status: checks.StatusFail, Detail: "nothing staged to commit"})
	} else {
		checkList = append(checkList, checks.CheckResult{Name: "staged_changes", Status: checks.StatusPass, Detail: fmt.Sprintf("%d candidate file(s) ready to commit", len(cands.allGit))})
	}
	checkList = append(checkList, evaluateCheckpointPathGates(wf, cands.acmrRepo, cands.acmrGit, cands.allRepo, opts.AllowProtected)...)

	secCheck, secFindings, err := scanCheckpointCandidateSecrets(wf.ctx, wf.gitToplevel, wf.repoSubpath, wf.caseInsensitive, cands.literalSpecs, cands.untrackedGit)
	if err != nil {
		return CheckpointReport{}, err
	}
	checkList = append(checkList, secCheck)

	hasOrigin, pushTarget, pushDetail := planCheckpointPush(wf.ctx, wf.gitToplevel, branch, wf.cfg.Git.PushPolicy, opts.WIP)
	report := CheckpointReport{
		Mode: wf.cfg.Mode, Repo: wf.root, GitToplevel: wf.gitToplevel, Branch: branch,
		StagedFiles: cands.allRepo, PushPolicy: wf.cfg.Git.PushPolicy, PushTarget: pushTarget,
		PushDetail: pushDetail, DryRun: opts.DryRun, Checks: checkList, PrescreenFindings: secFindings,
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
	okToCommit, err := stageAndVerifyCheckpoint(wf, cands.literalSpecs, opts.AllowProtected, &report)
	if err != nil || !okToCommit {
		return report, err
	}
	if err := commitAndPushCheckpoint(wf, branch, hasOrigin, opts, &report); err != nil {
		return CheckpointReport{}, err
	}
	report.OK = true
	report.Action = "committed"
	return report, nil
}
