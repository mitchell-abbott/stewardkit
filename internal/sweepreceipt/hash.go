package sweepreceipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type changedFileEntry struct {
	path   string
	status string
}

type treeBlobEntry struct {
	mode string
	oid  string
}

// ComputeNonExemptTreeHash computes a deterministic 64-hex SHA-256 digest of
// all non-exempt changed files between merge-base(baseRef, headSHA) and headSHA
// using O(1) git invocations (a single diff --name-status --no-renames -z and
// at most one ls-tree -r -z). Exempt files matching cfg.Bar.ExemptReviewFiles
// are excluded while preserving POSIX literal backslashes and never exempting
// .stewardkit.toml or .stewardkit.local.toml.
//
// When zero non-exempt files changed, returns the canonical empty SHA-256
// digest and zeroChangeExit=true.
func ComputeNonExemptTreeHash(
	repoRoot, baseRef, headSHA string,
	cfg *config.Config,
) (treeHash string, zeroChangeExit bool, err error) {
	if cfg != nil && cfg.Mode == config.ModeExcluded {
		return "", false, newReceiptError("directory is excluded by user config (projectless.exclude_paths)")
	}
	_, _, hash, zero, err := computeLiveGitHash(context.Background(), repoRoot, baseRef, headSHA, cfg)
	if err != nil {
		return "", false, err
	}
	return hash, zero, nil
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

	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", "", "", false, wrapReceiptError(err, "unable to expand repository root: %v", err)
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", "", "", false, wrapReceiptError(err, "unable to resolve repository root: %v", err)
	}

	gitToplevel, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return "", "", "", false, err
	}
	resolvedTop, topErr := fsutil.ResolveDirStrictCycles(gitToplevel)
	if topErr != nil {
		resolvedTop = filepath.Clean(gitToplevel)
	}

	repoSubpath := ""
	if rel, relErr := filepath.Rel(resolvedTop, resolvedRepo); relErr == nil && rel != "" && rel != "." &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		repoSubpath = filepath.ToSlash(rel)
	}
	caseInsensitive := checkbar.IsGitIgnorecase(ctx, gitToplevel)

	effectiveBase := strings.TrimSpace(baseRef)
	if effectiveBase == "" && cfg != nil {
		effectiveBase = strings.TrimSpace(cfg.Git.DefaultBranch)
	}
	if effectiveBase == "" {
		inferred, inferErr := gitutil.InferDefaultBranch(ctx, gitToplevel)
		if inferErr != nil {
			return "", "", "", false, wrapReceiptError(inferErr, "unable to infer default branch: %v", inferErr)
		}
		effectiveBase = inferred
	}
	if err := gitutil.ValidateGitRef(effectiveBase); err != nil {
		return "", "", "", false, wrapReceiptError(err, "invalid base ref: %v", err)
	}

	headRef := strings.TrimSpace(headSHA)
	if headRef == "" {
		headRef = "HEAD"
	} else if err := gitutil.ValidateGitRef(headRef); err != nil {
		return "", "", "", false, wrapReceiptError(err, "invalid head ref: %v", err)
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

	mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, resolvedHeadSHA)
	if mbErr != nil {
		return "", "", "", false, wrapReceiptError(
			mbErr,
			"unable to determine merge-base for %q and %q: %s",
			prescreens.RedactSecretsInText(effectiveBase),
			prescreens.RedactSecretsInText(resolvedHeadSHA),
			gitutil.FormatGitErrDetail(mbErr, mbRes.Stderr),
		)
	}
	mergeBase := strings.TrimSpace(mbRes.Stdout)
	if !oidHexRE.MatchString(mergeBase) {
		return "", "", "", false, newReceiptError("unexpected merge-base OID for %q", prescreens.RedactSecretsInText(effectiveBase))
	}

	diffArgs := []string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"--no-renames",
		"-z",
		mergeBase + ".." + resolvedHeadSHA,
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
			prescreens.RedactSecretsInText(mergeBase),
			prescreens.RedactSecretsInText(resolvedHeadSHA),
			gitutil.FormatGitErrDetail(diffErr, diffRes.Stderr),
		)
	}

	normExempt := buildExemptPatterns(cfg)
	rawEntries := parseNameStatusZ(diffRes.Stdout)
	nonExempt := make([]changedFileEntry, 0, len(rawEntries))
	for _, ent := range rawEntries {
		relPath, inside := prescreens.ToRepoRel(ent.path, repoSubpath, caseInsensitive)
		if !inside || relPath == "" || relPath == "." {
			continue
		}
		if len(normExempt) > 0 && prescreens.IsPathExempt(relPath, normExempt) {
			continue
		}
		nonExempt = append(nonExempt, changedFileEntry{
			path:   relPath,
			status: ent.status,
		})
	}

	if len(nonExempt) == 0 {
		return effectiveBase, resolvedHeadSHA, emptySHA256Hex, true, nil
	}

	lsArgs := []string{
		"-c", "core.quotepath=false",
		"ls-tree",
		"-r",
		"-z",
		resolvedHeadSHA,
	}
	// git ls-tree does not support :(icase) pathspec magic; when caseInsensitive
	// is true for a monorepo subpath, list the full tree once and filter via
	// prescreens.ToRepoRel(..., true) inside parseLsTreeZ.
	if repoSubpath != "" && !caseInsensitive {
		lsArgs = append(lsArgs, "--", ":(literal)"+repoSubpath)
	}
	lsRes, lsErr := gitutil.RunGit(ctx, gitToplevel, lsArgs...)
	if lsErr != nil {
		return "", "", "", false, wrapReceiptError(
			lsErr,
			"unable to inspect tree blobs at %q: %s",
			prescreens.RedactSecretsInText(resolvedHeadSHA),
			gitutil.FormatGitErrDetail(lsErr, lsRes.Stderr),
		)
	}
	blobsByRelPath := parseLsTreeZ(lsRes.Stdout, repoSubpath, caseInsensitive)

	sort.Slice(nonExempt, func(i, j int) bool {
		if nonExempt[i].path != nonExempt[j].path {
			return nonExempt[i].path < nonExempt[j].path
		}
		return nonExempt[i].status < nonExempt[j].status
	})

	h := sha256.New()
	for _, ch := range nonExempt {
		blob := blobsByRelPath[ch.path]
		_, _ = h.Write([]byte(ch.path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(ch.status))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(blob.mode))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(blob.oid))
		_, _ = h.Write([]byte{'\n'})
	}
	return effectiveBase, resolvedHeadSHA, hex.EncodeToString(h.Sum(nil)), false, nil
}

func resolveCommitRef(ctx context.Context, gitToplevel, ref string) (string, error) {
	res, err := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err == nil {
		sha := strings.TrimSpace(res.Stdout)
		if oidHexRE.MatchString(sha) {
			return sha, nil
		}
	}
	if !strings.Contains(ref, "/") {
		remoteRef := "refs/remotes/origin/" + ref
		if gitutil.ValidateGitRef(remoteRef) == nil {
			rRes, rErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", remoteRef+"^{commit}")
			if rErr == nil {
				sha := strings.TrimSpace(rRes.Stdout)
				if oidHexRE.MatchString(sha) {
					return sha, nil
				}
			}
		}
	}
	return "", wrapReceiptError(
		err,
		"unable to resolve base ref %q: %s",
		prescreens.RedactSecretsInText(ref),
		gitutil.FormatGitErrDetail(err, res.Stderr),
	)
}

func buildExemptPatterns(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
}

func parseNameStatusZ(raw string) []changedFileEntry {
	if raw == "" {
		return nil
	}
	tokens := strings.Split(raw, "\x00")
	out := make([]changedFileEntry, 0, len(tokens)/2)
	for i := 0; i < len(tokens); {
		status := tokens[i]
		i++
		if status == "" {
			continue
		}
		if i >= len(tokens) {
			break
		}
		p := tokens[i]
		i++
		// Defensive handling if a rename/copy status ever appears despite --no-renames.
		if (strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C")) && i < len(tokens) {
			p = tokens[i]
			i++
		}
		if p != "" {
			out = append(out, changedFileEntry{path: p, status: status})
		}
	}
	return out
}

func parseLsTreeZ(raw, repoSubpath string, caseInsensitive bool) map[string]treeBlobEntry {
	blobs := make(map[string]treeBlobEntry)
	if raw == "" {
		return blobs
	}
	for _, record := range strings.Split(raw, "\x00") {
		if record == "" {
			continue
		}
		meta, gitPath, ok := strings.Cut(record, "\t")
		if !ok || gitPath == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		mode := fields[0]
		oid := fields[2]
		relPath, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if !inside || relPath == "" || relPath == "." {
			continue
		}
		blobs[relPath] = treeBlobEntry{mode: mode, oid: oid}
	}
	return blobs
}
