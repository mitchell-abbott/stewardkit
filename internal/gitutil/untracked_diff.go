package gitutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const (
	// DefaultMaxUntrackedDiffFiles caps how many untracked files are processed
	// when UntrackedDiffOptions.MaxFiles <= 0.
	DefaultMaxUntrackedDiffFiles = 100
	// DefaultMaxUntrackedFileBytes caps bytes read per untracked file when
	// UntrackedDiffOptions.MaxFileBytes <= 0 (256 KiB).
	DefaultMaxUntrackedFileBytes int64 = 256 * 1024
	// DefaultMaxUntrackedTotalBytes caps aggregate bytes synthesized across all
	// untracked files when UntrackedDiffOptions.MaxTotalBytes <= 0 (1 MiB).
	DefaultMaxUntrackedTotalBytes int64 = 1024 * 1024

	untrackedBinaryProbeBytes = 8192
)

// UntrackedDiffOptions configures SynthesizeUntrackedDiff.
type UntrackedDiffOptions struct {
	// MaxFiles caps how many untracked files are processed (defaults to 100 if <= 0).
	MaxFiles int
	// MaxFileBytes caps bytes read per untracked file (defaults to 256 KiB if <= 0).
	MaxFileBytes int64
	// MaxTotalBytes caps aggregate bytes across all synthesized files (defaults to 1 MiB if <= 0).
	MaxTotalBytes int64
	// GitPaths optionally provides parallel git-toplevel-relative paths matching
	// relPaths (must be empty or the same length as relPaths). When empty,
	// relPaths[i] is used for synthetic diff headers.
	GitPaths []string
	// RequireUTF8 skips files containing invalid UTF-8 bytes. When false,
	// invalid UTF-8 bytes are replaced with U+FFFD.
	RequireUTF8 bool
	// EmitDiagnostics emits StatLines, `new file mode 100644`, empty-file
	// headers, binary notices, symlink/non-regular notices, and cap-omission
	// notices (matching `sweep-prep --pre-commit`). When false, non-regular,
	// binary, oversize, and empty files are silently skipped (matching `check-bar`).
	EmitDiagnostics bool
	// TransformHeaderPath optionally rewrites the already-escaped diff header
	// git path given (safeRelPath, safeGitPath) — for example to append
	// "#untracked" when an escaped path collides with an exempt pattern.
	TransformHeaderPath func(safeRelPath, safeGitPath string) string
}

// UntrackedDiffResult holds the synthesized unified diff, optional stat lines,
// processed repo-relative paths, and total synthesized bytes returned by
// SynthesizeUntrackedDiff.
type UntrackedDiffResult struct {
	Diff          string
	StatLines     []string
	AddedRelPaths []string
	TotalBytes    int64
}

// EscapeSyntheticDiffPath escapes backslashes, newlines, carriage returns, and
// tabs in synthetic unified-diff headers so crafted filenames cannot forge diff
// headers or hunk lines.
func EscapeSyntheticDiffPath(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	p = strings.ReplaceAll(p, "\n", `\n`)
	p = strings.ReplaceAll(p, "\r", `\r`)
	p = strings.ReplaceAll(p, "\t", `\t`)
	return p
}

func decodeUTF8OrReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// SynthesizeUntrackedDiff safely reads untracked regular text files inside
// rootHandle (refusing symlinks, Windows junctions, FIFOs, devices, escaping
// paths, binary files containing NUL bytes, and oversized files) using bounded
// `io.LimitReader(f, readCap+1)` reads and explicit per-iteration file closes,
// emitting a synthetic unified diff and optional stat/diagnostic lines.
func SynthesizeUntrackedDiff(rootHandle *os.Root, relPaths []string, opts UntrackedDiffOptions) UntrackedDiffResult {
	if rootHandle == nil || len(relPaths) == 0 {
		return UntrackedDiffResult{}
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxUntrackedDiffFiles
	}
	maxFileBytes := opts.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMaxUntrackedFileBytes
	}
	maxTotalBytes := opts.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = DefaultMaxUntrackedTotalBytes
	}
	useGitPaths := len(opts.GitPaths) == len(relPaths)

	var (
		chunks        strings.Builder
		statLines     []string
		addedRelPaths []string
		totalBytes    int64
	)

	for idx, rel := range relPaths {
		gitPath := rel
		if useGitPaths && opts.GitPaths[idx] != "" {
			gitPath = opts.GitPaths[idx]
		}
		safeGitPath := EscapeSyntheticDiffPath(gitPath)
		safeRelPath := EscapeSyntheticDiffPath(rel)
		if opts.TransformHeaderPath != nil {
			safeGitPath = opts.TransformHeaderPath(safeRelPath, safeGitPath)
		}

		if idx >= maxFiles {
			if opts.EmitDiagnostics {
				remainingCount := len(relPaths) - idx
				statLines = append(statLines, fmt.Sprintf(" ... %d additional untracked file(s) omitted (max %d files)", remainingCount, maxFiles))
				fmt.Fprintf(&chunks, "# [%d additional untracked file(s) omitted: exceeds %d-file pre-commit diff cap]\n", remainingCount, maxFiles)
			}
			break
		}
		addedRelPaths = append(addedRelPaths, rel)

		remaining := maxTotalBytes - totalBytes
		if remaining <= 0 {
			if !opts.EmitDiagnostics {
				continue
			}
		}

		f, info, err := fsutil.OpenRegularInOpenRoot(rootHandle, rel)
		if err != nil {
			if opts.EmitDiagnostics &&
				(errors.Is(err, fsutil.ErrSymlinkOrJunction) || errors.Is(err, fsutil.ErrNotRegularFile) || errors.Is(err, fsutil.ErrPathEscapesRoot)) {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | skipped (symlink or non-regular file)", safeRelPath))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\n# [untracked symlink or non-regular file skipped for safety]\n",
					safeGitPath, safeGitPath,
				)
			}
			continue
		}

		if remaining <= 0 {
			_ = f.Close()
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds total cap, %d bytes)", safeRelPath, info.Size()))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: exceeds total %d-byte pre-commit diff cap]\n",
				safeGitPath, safeGitPath, safeGitPath, maxTotalBytes,
			)
			continue
		}

		readCap := maxFileBytes
		if remaining < readCap {
			readCap = remaining
		}

		if info.Size() > readCap {
			if opts.EmitDiagnostics {
				var probeBuf [untrackedBinaryProbeBytes]byte
				n, _ := io.ReadFull(f, probeBuf[:])
				_ = f.Close()
				if bytes.IndexByte(probeBuf[:n], 0) >= 0 {
					statLines = append(statLines, fmt.Sprintf(" %s (untracked) | Bin 0 -> %d bytes", safeRelPath, info.Size()))
					fmt.Fprintf(
						&chunks,
						"diff --git a/%s b/%s\nnew file mode 100644\nBinary files /dev/null and b/%s differ\n",
						safeGitPath, safeGitPath, safeGitPath,
					)
				} else {
					statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds cap, %d bytes)", safeRelPath, info.Size()))
					fmt.Fprintf(
						&chunks,
						"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: %d bytes exceeds pre-commit diff byte cap]\n",
						safeGitPath, safeGitPath, safeGitPath, info.Size(),
					)
				}
			} else {
				_ = f.Close()
			}
			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(f, readCap+1))
		_ = f.Close()
		if readErr != nil {
			continue
		}
		if bytes.IndexByte(data, 0) >= 0 {
			if opts.EmitDiagnostics {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | Bin 0 -> %d bytes", safeRelPath, info.Size()))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\nnew file mode 100644\nBinary files /dev/null and b/%s differ\n",
					safeGitPath, safeGitPath, safeGitPath,
				)
			}
			continue
		}
		if int64(len(data)) > readCap {
			if opts.EmitDiagnostics {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | omitted (exceeds cap)", safeRelPath))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n# [untracked file omitted: exceeds pre-commit diff byte cap]\n",
					safeGitPath, safeGitPath, safeGitPath,
				)
			}
			continue
		}

		var text string
		if opts.RequireUTF8 {
			if !utf8.Valid(data) {
				continue
			}
			text = string(data)
		} else {
			text = decodeUTF8OrReplace(data)
		}

		totalBytes += int64(len(data))
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}

		if len(lines) == 0 {
			if opts.EmitDiagnostics {
				statLines = append(statLines, fmt.Sprintf(" %s (untracked) | 0", safeRelPath))
				fmt.Fprintf(
					&chunks,
					"diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n",
					safeGitPath, safeGitPath, safeGitPath,
				)
			}
			continue
		}

		if opts.EmitDiagnostics {
			statLines = append(statLines, fmt.Sprintf(" %s (untracked) | %d +", safeRelPath, len(lines)))
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
				safeGitPath, safeGitPath, safeGitPath, len(lines),
			)
		} else {
			fmt.Fprintf(
				&chunks,
				"diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
				safeGitPath, safeGitPath, safeGitPath, len(lines),
			)
		}
		for _, ln := range lines {
			chunks.WriteByte('+')
			chunks.WriteString(ln)
			chunks.WriteByte('\n')
		}
	}

	return UntrackedDiffResult{
		Diff:          chunks.String(),
		StatLines:     statLines,
		AddedRelPaths: addedRelPaths,
		TotalBytes:    totalBytes,
	}
}
