package sweepreceipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

const emptyGitTreeOID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

type diffRawEntry struct {
	path   string
	status string
	mode   string
	oid    string
}

// ComputeStagedNonExemptTreeHash computes a deterministic 64-hex SHA-256 digest
// of all non-exempt staged changes (`git diff --cached --raw --no-abbrev --no-renames -z`)
// relative to HEAD (or git's empty tree OID when HEAD is unborn), filtering out
// cfg.Bar.ExemptReviewFiles and respecting monorepo repoSubpath.
func ComputeStagedNonExemptTreeHash(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
) (treeHash string, zeroChangeExit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", false, wrapReceiptError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", false, wrapReceiptError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	gitToplevel, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return "", false, err
	}
	_, repoSubpath := gitutil.ResolveRepoSubpath(gitToplevel, resolvedRepo)
	if cfg != nil && cfg.Mode == config.ModeGlobal {
		repoSubpath = ""
	}
	caseInsensitive := checkbar.IsGitIgnorecase(ctx, gitToplevel)

	return computeStagedNonExemptTreeHashFromGit(ctx, gitToplevel, repoSubpath, caseInsensitive, cfg)
}

func computeStagedNonExemptTreeHashFromGit(
	ctx context.Context,
	gitToplevel, repoSubpath string,
	caseInsensitive bool,
	cfg *config.Config,
) (treeHash string, zeroChangeExit bool, err error) {
	baseTarget := "HEAD"
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if headErr != nil || !oidHexRE.MatchString(strings.TrimSpace(headRes.Stdout)) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", false, ctxErr
		}
		baseTarget = emptyGitTreeOID
	}

	diffArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--cached",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--raw",
		"--no-abbrev",
		"--no-renames",
		"-z",
		baseTarget,
	}
	if repoSubpath != "" {
		if caseInsensitive {
			diffArgs = append(diffArgs, "--", ":(icase,literal)"+repoSubpath)
		} else {
			diffArgs = append(diffArgs, "--", ":(literal)"+repoSubpath)
		}
	}
	diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
	if diffErr != nil {
		return "", false, wrapReceiptError(
			diffErr,
			"unable to list staged files against %q: %s",
			prescreens.RedactSecretsInText(baseTarget),
			gitutil.FormatGitErrDetail(diffErr, diffRes.Stderr),
		)
	}

	hash, zero := hashNonExemptDiffRaw(diffRes.Stdout, repoSubpath, caseInsensitive, cfg)
	return hash, zero, nil
}

// ComputeNonExemptTreeHash computes a deterministic 64-hex SHA-256 digest of
// all non-exempt changed files between merge-base(baseRef, headSHA) (falling
// back to baseSHA when histories have no common ancestor) and headSHA using a
// single `git diff --raw --no-abbrev --no-renames -z` invocation. Exempt files
// matching cfg.Bar.ExemptReviewFiles are excluded while preserving POSIX
// literal backslashes and never exempting .stewardkit.toml or
// .stewardkit.local.toml.
//
// When zero non-exempt files changed, returns the canonical empty SHA-256
// digest and zeroChangeExit=true.
func ComputeNonExemptTreeHash(
	ctx context.Context,
	repoRoot, baseRef, headSHA string,
	cfg *config.Config,
) (treeHash string, zeroChangeExit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	_, _, hash, zero, err := computeLiveGitHash(ctx, repoRoot, baseRef, headSHA, cfg)
	if err != nil {
		return "", false, err
	}
	return hash, zero, nil
}

// ComputeNonExemptTreeHashWithGit computes the deterministic non-exempt tree
// hash using caller-supplied PreResolvedGit metadata to avoid redundant git
// rev-parse, merge-base, and core.ignorecase subprocess spawns. When pre is
// nil, it delegates to ComputeNonExemptTreeHash(ctx, repoRoot, "", "", cfg).
func ComputeNonExemptTreeHashWithGit(
	ctx context.Context,
	repoRoot string,
	pre *PreResolvedGit,
	cfg *config.Config,
) (treeHash string, zeroChangeExit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if pre == nil {
		return ComputeNonExemptTreeHash(ctx, repoRoot, "", "", cfg)
	}
	_, _, hash, zero, err := computePreResolvedGitHash(ctx, pre, "", cfg)
	if err != nil {
		return "", false, err
	}
	return hash, zero, nil
}

func validatePreResolvedRepoSubpath(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, 0) {
		return "", newReceiptError("invalid pre-resolved repo_subpath: contains NUL byte")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) || filepath.IsAbs(raw) {
		return "", newReceiptError("invalid pre-resolved repo_subpath %q: must be relative", prescreens.RedactSecretsInText(raw))
	}
	if len(raw) >= 2 && raw[1] == ':' && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) {
		return "", newReceiptError("invalid pre-resolved repo_subpath %q: must not include drive prefix", prescreens.RedactSecretsInText(raw))
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", newReceiptError("invalid pre-resolved repo_subpath %q: must not contain '..'", prescreens.RedactSecretsInText(raw))
		}
		for _, sub := range strings.Split(seg, `\`) {
			if sub == ".." {
				return "", newReceiptError("invalid pre-resolved repo_subpath %q: must not contain '..'", prescreens.RedactSecretsInText(raw))
			}
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", newReceiptError("invalid pre-resolved repo_subpath %q: escapes repository root", prescreens.RedactSecretsInText(raw))
	}
	return cleaned, nil
}

func validatePreResolvedGit(pre *PreResolvedGit, fallbackBaseRef string) (gitToplevel, repoSubpath, baseRef, diffBase, headSHA string, caseInsensitive bool, err error) {
	if pre == nil {
		return "", "", "", "", "", false, newReceiptError("pre-resolved git metadata must not be nil")
	}
	gitToplevel = strings.TrimSpace(pre.GitToplevel)
	if gitToplevel == "" {
		return "", "", "", "", "", false, newReceiptError("pre-resolved git_toplevel must be non-empty")
	}
	if strings.ContainsRune(gitToplevel, 0) {
		return "", "", "", "", "", false, newReceiptError("pre-resolved git_toplevel must not contain NUL bytes")
	}

	baseRef = strings.TrimSpace(pre.BaseRef)
	if baseRef == "" {
		baseRef = strings.TrimSpace(fallbackBaseRef)
	}
	if err := gitutil.ValidateGitRef(baseRef); err != nil {
		return "", "", "", "", "", false, wrapReceiptError(err, "invalid pre-resolved base ref: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	diffBase = strings.TrimSpace(pre.DiffBase)
	if !oidHexRE.MatchString(diffBase) {
		return "", "", "", "", "", false, newReceiptError("invalid pre-resolved diff_base OID %q", prescreens.RedactSecretsInText(diffBase))
	}

	headSHA = strings.TrimSpace(pre.HeadSHA)
	if !oidHexRE.MatchString(headSHA) {
		return "", "", "", "", "", false, newReceiptError("invalid pre-resolved head_sha OID %q", prescreens.RedactSecretsInText(headSHA))
	}

	repoSubpath, err = validatePreResolvedRepoSubpath(pre.RepoSubpath)
	if err != nil {
		return "", "", "", "", "", false, err
	}

	return gitToplevel, repoSubpath, baseRef, diffBase, headSHA, pre.CaseInsensitive, nil
}

func computePreResolvedGitHash(
	ctx context.Context,
	pre *PreResolvedGit,
	fallbackBaseRef string,
	cfg *config.Config,
) (resolvedBaseRef, resolvedHeadSHA, treeHash string, zeroChangeExit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", "", "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return "", "", "", false, err
	}

	gitToplevel, repoSubpath, effectiveBase, diffBase, headSHA, caseInsensitive, err := validatePreResolvedGit(pre, fallbackBaseRef)
	if err != nil {
		return "", "", "", false, err
	}
	if cfg != nil && cfg.Mode == config.ModeGlobal {
		repoSubpath = ""
	}

	return computeNonExemptTreeHashFromGit(ctx, gitToplevel, repoSubpath, effectiveBase, diffBase, headSHA, caseInsensitive, cfg)
}

func computeLiveGitHash(
	ctx context.Context,
	repoRoot, baseRef, headSHA string,
	cfg *config.Config,
) (resolvedBaseRef, resolvedHeadSHA, treeHash string, zeroChangeExit bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", "", "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	if err := ctx.Err(); err != nil {
		return "", "", "", false, err
	}

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", "", "", false, wrapReceiptError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", "", "", false, wrapReceiptError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	gitToplevel, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return "", "", "", false, err
	}
	_, repoSubpath := gitutil.ResolveRepoSubpath(gitToplevel, resolvedRepo)
	if cfg != nil && cfg.Mode == config.ModeGlobal {
		repoSubpath = ""
	}
	caseInsensitive := checkbar.IsGitIgnorecase(ctx, gitToplevel)

	effectiveBase := strings.TrimSpace(baseRef)
	if effectiveBase == "" && cfg != nil {
		effectiveBase = strings.TrimSpace(cfg.Git.DefaultBranch)
	}
	if effectiveBase == "" {
		inferred, inferErr := gitutil.InferDefaultBranch(ctx, gitToplevel)
		if inferErr != nil {
			return "", "", "", false, wrapReceiptError(inferErr, "unable to infer default branch: %s", prescreens.RedactSecretsInText(inferErr.Error()))
		}
		effectiveBase = inferred
	}
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return "", "", "", false, wrapReceiptError(err, "invalid base ref: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	headRef := strings.TrimSpace(headSHA)
	if headRef == "" {
		headRef = "HEAD"
	} else if err := gitutil.ValidateGitRef(headRef); err != nil {
		return "", "", "", false, wrapReceiptError(err, "invalid head ref: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", headRef+"^{commit}")
	if headErr != nil {
		return "", "", "", false, wrapReceiptError(
			headErr,
			"unable to resolve head commit %q: %s",
			prescreens.RedactSecretsInText(headRef),
			gitutil.FormatGitErrDetail(headErr, headRes.Stderr),
		)
	}
	resolvedHeadSHA = strings.TrimSpace(headRes.Stdout)
	if !oidHexRE.MatchString(resolvedHeadSHA) {
		return "", "", "", false, newReceiptError("unexpected head commit OID for %q", prescreens.RedactSecretsInText(headRef))
	}

	baseSHA, err := resolveCommitRef(ctx, gitToplevel, effectiveBase)
	if err != nil {
		return "", "", "", false, err
	}

	diffBase := baseSHA
	mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, resolvedHeadSHA)
	if mbErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", "", "", false, ctxErr
		}
		// If base and HEAD share no common ancestor (e.g. orphan branch or
		// unrelated histories), fall back to baseSHA identically to checkbar,
		// delivery, and sweepprep.
	} else if mbSHA := strings.TrimSpace(mbRes.Stdout); oidHexRE.MatchString(mbSHA) {
		diffBase = mbSHA
	}

	return computeNonExemptTreeHashFromGit(ctx, gitToplevel, repoSubpath, effectiveBase, diffBase, resolvedHeadSHA, caseInsensitive, cfg)
}

func computeNonExemptTreeHashFromGit(
	ctx context.Context,
	gitToplevel, repoSubpath, effectiveBase, diffBase, resolvedHeadSHA string,
	caseInsensitive bool,
	cfg *config.Config,
) (resolvedBaseRef, headSHAOut, treeHash string, zeroChangeExit bool, err error) {
	diffArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--raw",
		"--no-abbrev",
		"--no-renames",
		"-z",
		diffBase + ".." + resolvedHeadSHA,
	}
	if repoSubpath != "" {
		if caseInsensitive {
			diffArgs = append(diffArgs, "--", ":(icase,literal)"+repoSubpath)
		} else {
			diffArgs = append(diffArgs, "--", ":(literal)"+repoSubpath)
		}
	}
	diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
	if diffErr != nil {
		return "", "", "", false, wrapReceiptError(
			diffErr,
			"unable to list changed files for %q..%q: %s",
			prescreens.RedactSecretsInText(diffBase),
			prescreens.RedactSecretsInText(resolvedHeadSHA),
			gitutil.FormatGitErrDetail(diffErr, diffRes.Stderr),
		)
	}

	hash, zero := hashNonExemptDiffRaw(diffRes.Stdout, repoSubpath, caseInsensitive, cfg)
	return effectiveBase, resolvedHeadSHA, hash, zero, nil
}

func hashNonExemptDiffRaw(rawStdout, repoSubpath string, caseInsensitive bool, cfg *config.Config) (treeHash string, zeroChangeExit bool) {
	normExempt := buildExemptPatterns(cfg)
	rawEntries := parseDiffRawZ(rawStdout)
	nonExempt := make([]diffRawEntry, 0, len(rawEntries))
	for _, ent := range rawEntries {
		relPath, inside := prescreens.ToRepoRel(ent.path, repoSubpath, caseInsensitive)
		if !inside || relPath == "" || relPath == "." {
			continue
		}
		if len(normExempt) > 0 && prescreens.IsPathExempt(relPath, normExempt) {
			continue
		}
		nonExempt = append(nonExempt, diffRawEntry{
			path:   relPath,
			status: ent.status,
			mode:   ent.mode,
			oid:    ent.oid,
		})
	}

	if len(nonExempt) == 0 {
		return emptySHA256Hex, true
	}

	sort.Slice(nonExempt, func(i, j int) bool {
		if nonExempt[i].path != nonExempt[j].path {
			return nonExempt[i].path < nonExempt[j].path
		}
		if nonExempt[i].status != nonExempt[j].status {
			return nonExempt[i].status < nonExempt[j].status
		}
		if nonExempt[i].mode != nonExempt[j].mode {
			return nonExempt[i].mode < nonExempt[j].mode
		}
		return nonExempt[i].oid < nonExempt[j].oid
	})

	h := sha256.New()
	for _, ch := range nonExempt {
		_, _ = h.Write([]byte(ch.path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(ch.status))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(ch.mode))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(ch.oid))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), false
}

func resolveCommitRef(ctx context.Context, gitToplevel, ref string) (string, error) {
	sha, err := gitutil.ResolveCommitRef(ctx, gitToplevel, ref)
	if err != nil {
		if ctx != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
		}
		return "", wrapReceiptError(
			err,
			"unable to resolve base ref %q: %s",
			prescreens.RedactSecretsInText(ref),
			prescreens.SanitizeSubprocessErrorText(err.Error()),
		)
	}
	return sha, nil
}

func buildExemptPatterns(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
}

// parseDiffRawZ parses NUL-delimited `git diff --raw --no-abbrev --no-renames -z`
// records (`:<src-mode> <dst-mode> <src-oid> <dst-oid> <status>\x00<path>\x00`)
// in strictly O(N) linear time, supporting 40-hex SHA-1 and 64-hex SHA-256 OIDs,
// A/M/D/T statuses, mode changes, symlinks (120000), submodules (160000), and
// arbitrary filenames containing spaces, newlines, or literal backslashes.
// Deletions (`status == "D"` or `dstMode == "000000"`) emit empty mode and oid
// so the hashed representation `path\0status\0mode\0oid\n` stays canonical.
func parseDiffRawZ(raw string) []diffRawEntry {
	if raw == "" {
		return nil
	}
	var out []diffRawEntry
	pos := 0
	n := len(raw)
	for pos < n {
		if raw[pos] == 0 {
			pos++
			continue
		}
		nul1 := strings.IndexByte(raw[pos:], 0)
		if nul1 < 0 {
			break
		}
		header := raw[pos : pos+nul1]
		pos += nul1 + 1

		if pos >= n {
			break
		}
		nul2 := strings.IndexByte(raw[pos:], 0)
		var filePath string
		if nul2 < 0 {
			filePath = raw[pos:]
			pos = n
		} else {
			filePath = raw[pos : pos+nul2]
			pos += nul2 + 1
		}

		if !strings.HasPrefix(header, ":") {
			continue
		}
		fields := strings.Fields(header[1:])
		if len(fields) < 5 {
			continue
		}
		dstMode := fields[1]
		dstOID := fields[3]
		status := fields[4]

		// Defensive handling if a rename/copy status ever appears despite --no-renames:
		// git diff --raw -z emits <src-path>\x00<dst-path>\x00.
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if pos >= n {
				break
			}
			nul3 := strings.IndexByte(raw[pos:], 0)
			if nul3 < 0 {
				filePath = raw[pos:]
				pos = n
			} else {
				filePath = raw[pos : pos+nul3]
				pos += nul3 + 1
			}
		}

		if filePath == "" {
			continue
		}
		mode := dstMode
		oid := dstOID
		if status == "D" || dstMode == "000000" {
			mode = ""
			oid = ""
		} else {
			if !oidHexRE.MatchString(oid) {
				continue
			}
			oid = strings.ToLower(oid)
		}

		out = append(out, diffRawEntry{
			path:   filePath,
			status: status,
			mode:   mode,
			oid:    oid,
		})
	}
	return out
}
