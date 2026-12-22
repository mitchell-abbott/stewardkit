package gitutil

import (
	"context"
	"strings"
)

// PorcelainEntry represents one parsed record from `git status --porcelain -z`.
type PorcelainEntry struct {
	XY             string // 2-byte status code (X = index, Y = worktree)
	X              byte   // index status byte (XY[0])
	Y              byte   // worktree status byte (XY[1])
	GitPath        string // primary (destination) git-toplevel-relative path
	OrigGitPath    string // original (source) path for rename/copy entries
	IsRenameOrCopy bool   // true when X or Y is 'R' or 'C'
}

// PorcelainPath pairs a repo-relative POSIX path with its git-toplevel-relative path.
type PorcelainPath struct {
	Rel     string
	GitPath string
}

// PorcelainDivergentMode selects which status-code class PorcelainDivergentPaths
// extracts from parsed `git status --porcelain -z` entries.
type PorcelainDivergentMode int

const (
	// PorcelainDivergentWorktree selects tracked entries where the working tree
	// diverges from the index (Y != ' ', excluding "??" and "!!"), emitting
	// GitPath only.
	PorcelainDivergentWorktree PorcelainDivergentMode = iota
	// PorcelainDivergentHead selects entries where the index diverges from HEAD
	// (X != ' ', excluding "??", "!!", and non-unmerged staged adds "A "/"AM"/
	// "AD"/"AT"), emitting both GitPath and OrigGitPath for renames/copies.
	PorcelainDivergentHead
	// PorcelainDivergentStagedAndWorktree selects entries that are both staged
	// and further modified in the working tree (X != ' ' && Y != ' ', excluding
	// "??" and "!!"), emitting both GitPath and OrigGitPath for renames/copies.
	PorcelainDivergentStagedAndWorktree
)

// RunPorcelainStatusZ runs `git -c core.quotepath=false status --porcelain -z`
// scoped to scope inside gitToplevel. When untrackedMode is non-empty (e.g.
// "normal" or "all"), `--untracked-files=<untrackedMode>` is passed.
func RunPorcelainStatusZ(ctx context.Context, gitToplevel, scope, untrackedMode string) (string, error) {
	args := []string{
		"-c", "core.quotepath=false",
		"status",
		"--porcelain",
		"-z",
	}
	if untrackedMode != "" {
		args = append(args, "--untracked-files="+untrackedMode)
	}
	if scope == "" {
		scope = "."
	}
	args = append(args, "--", scope)
	res, err := RunGit(ctx, gitToplevel, args...)
	if err != nil {
		return "", wrapGitErr("unable to inspect git working tree status", err, res.Stderr)
	}
	return res.Stdout, nil
}

// ForEachPorcelainZEntry streams parsed entries from `git status --porcelain -z`
// output in O(N) time without splitting the entire output into a slice.
// Whenever X or Y is 'R' or 'C', it consumes the subsequent NUL-terminated
// original path into PorcelainEntry.OrigGitPath.
func ForEachPorcelainZEntry(raw string, fn func(PorcelainEntry)) {
	if raw == "" || fn == nil {
		return
	}
	rest := raw
	nextToken := func() (string, bool) {
		if len(rest) == 0 {
			return "", false
		}
		if nul := strings.IndexByte(rest, 0); nul >= 0 {
			tok := rest[:nul]
			rest = rest[nul+1:]
			return tok, true
		}
		tok := rest
		rest = ""
		return tok, true
	}
	for {
		entry, ok := nextToken()
		if !ok {
			break
		}
		if len(entry) < 4 {
			continue
		}
		x, y := entry[0], entry[1]
		xy := entry[:2]
		gitPath := entry[3:]
		isRC := x == 'R' || x == 'C' || y == 'R' || y == 'C'
		var origGitPath string
		if isRC {
			if origTok, hasOrig := nextToken(); hasOrig {
				origGitPath = origTok
			}
		}
		fn(PorcelainEntry{
			XY:             xy,
			X:              x,
			Y:              y,
			GitPath:        gitPath,
			OrigGitPath:    origGitPath,
			IsRenameOrCopy: isRC,
		})
	}
}

// ParsePorcelainZ parses `git status --porcelain -z` output into a slice of
// PorcelainEntry records, consuming secondary NUL-terminated source paths on
// rename/copy entries.
func ParsePorcelainZ(raw string) []PorcelainEntry {
	if raw == "" {
		return nil
	}
	var entries []PorcelainEntry
	ForEachPorcelainZEntry(raw, func(ent PorcelainEntry) {
		entries = append(entries, ent)
	})
	return entries
}

// PorcelainDirtyFiles extracts deduplicated repo-relative dirty file paths from
// parsed porcelain entries, preserving input order and returning a non-nil slice.
func PorcelainDirtyFiles(entries []PorcelainEntry, repoSubpath string, caseInsensitive bool) []string {
	dirty := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		rel, _ := ToRepoRel(e.GitPath, repoSubpath, caseInsensitive)
		if rel != "" && !seen[rel] {
			seen[rel] = true
			dirty = append(dirty, rel)
		}
	}
	return dirty
}

// PorcelainChangedPaths extracts repo-relative changed paths from parsed
// porcelain entries, skipping ignored ("!!") entries and including both
// destination and source paths for renames/copies inside repoSubpath.
func PorcelainChangedPaths(entries []PorcelainEntry, repoSubpath string, caseInsensitive bool) []string {
	var out []string
	for _, e := range entries {
		if e.XY == "!!" {
			continue
		}
		destRel, destInside := ToRepoRel(e.GitPath, repoSubpath, caseInsensitive)
		if destInside && destRel != "" && destRel != "." {
			out = append(out, destRel)
		}
		if e.IsRenameOrCopy && e.OrigGitPath != "" {
			srcRel, srcInside := ToRepoRel(e.OrigGitPath, repoSubpath, caseInsensitive)
			if srcInside && srcRel != "" && srcRel != "." {
				out = append(out, srcRel)
			}
		}
	}
	return out
}

// PorcelainUntrackedPaths extracts deduplicated untracked ("??") entries inside
// repoSubpath, pairing each repo-relative path with its git-toplevel-relative path.
func PorcelainUntrackedPaths(entries []PorcelainEntry, repoSubpath string, caseInsensitive bool) []PorcelainPath {
	out := make([]PorcelainPath, 0)
	seen := make(map[string]bool)
	for _, e := range entries {
		if e.IsRenameOrCopy || e.XY != "??" {
			continue
		}
		rel, inside := ToRepoRel(e.GitPath, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." && !seen[rel] {
			seen[rel] = true
			out = append(out, PorcelainPath{Rel: rel, GitPath: e.GitPath})
		}
	}
	return out
}

// PorcelainDivergentPaths filters parsed porcelain entries by mode, resolving
// each candidate git path via ToRepoRel and passing (rel, gitPath, inside) to
// the optional allow predicate (nil accepts all non-empty paths strictly inside
// repoSubpath). Results are deduplicated by GitPath in input order.
func PorcelainDivergentPaths(
	entries []PorcelainEntry,
	repoSubpath string,
	caseInsensitive bool,
	mode PorcelainDivergentMode,
	allow func(rel, gitPath string, inside bool) bool,
) []PorcelainPath {
	out := make([]PorcelainPath, 0)
	seenGit := make(map[string]bool)
	emit := func(gitPath string) {
		if gitPath == "" || seenGit[gitPath] {
			return
		}
		rel, inside := ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if allow != nil {
			if !allow(rel, gitPath, inside) {
				return
			}
		} else if !inside || rel == "" || rel == "." {
			return
		}
		seenGit[gitPath] = true
		out = append(out, PorcelainPath{Rel: rel, GitPath: gitPath})
	}

	for _, e := range entries {
		x, y := e.X, e.Y
		switch mode {
		case PorcelainDivergentWorktree:
			if x == '?' || x == '!' || y == ' ' {
				continue
			}
			emit(e.GitPath)
		case PorcelainDivergentHead:
			if x == ' ' || x == '?' || x == '!' {
				continue
			}
			if x == 'A' && y != 'U' && y != 'A' {
				continue
			}
			emit(e.GitPath)
			if e.IsRenameOrCopy && e.OrigGitPath != "" {
				emit(e.OrigGitPath)
			}
		case PorcelainDivergentStagedAndWorktree:
			if x == ' ' || x == '?' || x == '!' || y == ' ' {
				continue
			}
			emit(e.GitPath)
			if e.IsRenameOrCopy && e.OrigGitPath != "" {
				emit(e.OrigGitPath)
			}
		}
	}
	return out
}
