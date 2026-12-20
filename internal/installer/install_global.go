package installer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"

	stewardkit "github.com/mitchell-abbott/stewardkit"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
)

const (
	// MaxSnapshotDepth bounds directory nesting when snapshotting a kit subtree from disk.
	MaxSnapshotDepth = 16
	// MaxSnapshotFiles bounds the total number of files read when snapshotting a kit subtree from disk.
	MaxSnapshotFiles = 256
	// MaxSnapshotTotalBytes bounds the aggregate byte size of a disk subtree snapshot (32 MiB).
	MaxSnapshotTotalBytes int64 = 32 << 20
)

// InstallGlobalOptions configures InstallGlobal behavior.
type InstallGlobalOptions struct {
	KitRoot         string
	HomeDir         string
	Harnesses       []string // nil -> auto-detect (or all if InstallAll)
	Mode            string   // "auto", "symlink", "copy" (default "auto")
	WithGlobalRules bool
	Uninstall       bool
	DryRun          bool
	InstallAll      bool
	Env             map[string]string // optional env override (nil -> os.Getenv)
	Platform        string            // optional platform override (empty -> runtime.GOOS)
}

func randomStageHex() (string, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func stageUniqueSibling(target, tag string) (string, error) {
	suffix, err := randomStageHex()
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(target)
	base := filepath.Base(target)
	return filepath.Join(parent, fmt.Sprintf(".%s.%s.%s", base, tag, suffix)), nil
}

func removePathNoFollow(target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return os.Remove(target)
	}
	isLink, err := fsutil.IsSymlinkOrJunction(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if isLink {
		return os.Remove(target)
	}
	return os.RemoveAll(target)
}

func swapStagedIntoTarget(staged, target string, allowDirectReplace bool) (retErr error) {
	var backup string
	stagedPending := staged

	defer func() {
		if retErr != nil {
			if stagedPending != "" {
				_ = removePathNoFollow(stagedPending)
			}
			if backup != "" {
				if _, lerr := os.Lstat(target); errors.Is(lerr, os.ErrNotExist) {
					if rerr := os.Rename(backup, target); rerr == nil {
						backup = ""
					}
				}
			}
		}
		if backup != "" {
			_ = removePathNoFollow(backup)
		}
	}()

	if info, lerr := os.Lstat(target); lerr == nil {
		isLink, serr := fsutil.IsSymlinkOrJunction(target)
		if serr != nil {
			return serr
		}
		if allowDirectReplace && (isLink || !info.IsDir()) {
			if err := os.Rename(stagedPending, target); err == nil {
				stagedPending = ""
				return nil
			}
		}
		b, err := stageUniqueSibling(target, "backup")
		if err != nil {
			return err
		}
		if err := os.Rename(target, b); err != nil {
			return err
		}
		backup = b
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}

	if err := os.Rename(stagedPending, target); err != nil {
		return err
	}
	stagedPending = ""
	return nil
}

func equalCleanPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isWindowsPlat(plat string) bool {
	if plat == "" {
		plat = runtime.GOOS
	}
	return plat == "windows" || plat == "win32"
}

// discoverEmbeddedKitSkills returns sorted skill directory names inside kitFS/skills
// that contain a regular SKILL.md file.
func discoverEmbeddedKitSkills(kitFS fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(kitFS, "skills")
	if err != nil {
		return nil, err
	}
	var found []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		skillMD := path.Join("skills", entry.Name(), "SKILL.md")
		if info, serr := fs.Stat(kitFS, skillMD); serr == nil && info.Mode().IsRegular() {
			found = append(found, entry.Name())
		}
	}
	sort.Strings(found)
	return found, nil
}

// discoverDiskKitSkills returns sorted skill directory names inside kitRoot/skills
// that contain a regular non-symlink SKILL.md file inside kitRoot.
func discoverDiskKitSkills(kitRoot string) ([]string, error) {
	skillsPath, err := fsutil.EnsureContained(kitRoot, "skills")
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(skillsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}
	entries, err := os.ReadDir(skillsPath)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, entry := range entries {
		name := entry.Name()
		if shouldIgnoreCopyName(name) {
			continue
		}
		childRel := path.Join("skills", name)
		childPath, cerr := fsutil.EnsureContained(kitRoot, childRel)
		if cerr != nil {
			return nil, cerr
		}
		cinfo, lerr := os.Lstat(childPath)
		if lerr != nil || !cinfo.IsDir() {
			continue
		}
		skillMDRel := path.Join(childRel, "SKILL.md")
		skillMDPath, merr := fsutil.EnsureContained(kitRoot, skillMDRel)
		if merr != nil {
			return nil, merr
		}
		if minfo, mlerr := os.Lstat(skillMDPath); mlerr == nil && minfo.Mode().IsRegular() {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	return found, nil
}

// snapshotEmbeddedSubtree reads all regular files from kitFS under subRoot (or allowlisted
// plugin paths when allowlist != nil) into a normalized POSIX-relative-path -> bytes map.
func snapshotEmbeddedSubtree(kitFS fs.FS, subRoot string, allowlist []string) (map[string][]byte, error) {
	snap := make(map[string][]byte)
	walkDir := func(start string) error {
		return fs.WalkDir(kitFS, start, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			base := path.Base(p)
			if p != start && shouldIgnoreCopyName(base) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			data, rerr := fs.ReadFile(kitFS, p)
			if rerr != nil {
				return rerr
			}
			rel := p
			if subRoot != "" && subRoot != "." {
				rel = strings.TrimPrefix(p, subRoot+"/")
			}
			snap[rel] = data
			return nil
		})
	}

	if allowlist == nil {
		if err := walkDir(subRoot); err != nil {
			return nil, err
		}
		return snap, nil
	}

	allowSet := make(map[string]bool, len(allowlist))
	for _, item := range allowlist {
		allowSet[item] = true
	}
	for _, relFile := range antigravityPluginFiles {
		top, _, _ := strings.Cut(relFile, "/")
		if !allowSet[top] {
			continue
		}
		data, err := fs.ReadFile(kitFS, relFile)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		snap[relFile] = data
	}
	for _, relDir := range antigravityPluginDirs {
		if !allowSet[relDir] {
			continue
		}
		if err := walkDir(relDir); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
	}
	return snap, nil
}

// snapshotDiskSubtree reads all regular files strictly inside srcRoot (rejecting
// symlinks/junctions and escaping paths!) into a normalized POSIX-relative-path -> bytes map,
// enforcing MaxSnapshotDepth, MaxSnapshotFiles, and MaxSnapshotTotalBytes bounds.
func snapshotDiskSubtree(srcRoot string, allowlist []string) (map[string][]byte, error) {
	snap := make(map[string][]byte)
	fileCount := 0
	var totalBytes int64

	recordFile := func(relPath string) error {
		if fileCount >= MaxSnapshotFiles {
			return fmt.Errorf("snapshot of %s exceeds maximum file count (%d)", srcRoot, MaxSnapshotFiles)
		}
		f, oerr := fsutil.OpenInRoot(srcRoot, relPath)
		if oerr != nil {
			return oerr
		}
		defer f.Close()

		info, serr := f.Stat()
		if serr != nil {
			return serr
		}
		if info.Size() > MaxManagedFileBytes {
			return &fsutil.FileTooLargeError{Path: relPath, MaxBytes: MaxManagedFileBytes}
		}
		remaining := MaxSnapshotTotalBytes - totalBytes
		if info.Size() > remaining {
			return fmt.Errorf("snapshot of %s exceeds maximum total size (%d bytes)", srcRoot, MaxSnapshotTotalBytes)
		}

		readLimit := MaxManagedFileBytes
		if remaining < readLimit {
			readLimit = remaining
		}
		data, rerr := readAllBoundedFile(f, relPath, readLimit)
		if rerr != nil {
			var tooLarge *fsutil.FileTooLargeError
			if errors.As(rerr, &tooLarge) && readLimit < MaxManagedFileBytes {
				return fmt.Errorf("snapshot of %s exceeds maximum total size (%d bytes)", srcRoot, MaxSnapshotTotalBytes)
			}
			return rerr
		}
		if int64(len(data)) > remaining {
			return fmt.Errorf("snapshot of %s exceeds maximum total size (%d bytes)", srcRoot, MaxSnapshotTotalBytes)
		}
		fileCount++
		totalBytes += int64(len(data))
		snap[relPath] = data
		return nil
	}

	var walkContained func(relDir string, depth int) error
	walkContained = func(relDir string, depth int) error {
		if depth > MaxSnapshotDepth {
			return fmt.Errorf("snapshot of %s exceeds maximum directory depth (%d)", srcRoot, MaxSnapshotDepth)
		}
		dirPath, err := fsutil.EnsureContained(srcRoot, relDir)
		if err != nil {
			return err
		}
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			return err
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			name := entry.Name()
			if shouldIgnoreCopyName(name) {
				continue
			}
			childRel := name
			if relDir != "." && relDir != "" {
				childRel = relDir + "/" + name
			}
			childPath, cerr := fsutil.EnsureContained(srcRoot, childRel)
			if cerr != nil {
				return cerr
			}
			info, lerr := os.Lstat(childPath)
			if lerr != nil {
				return lerr
			}
			if info.IsDir() {
				if err := walkContained(childRel, depth+1); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, childPath)
			}
			if err := recordFile(childRel); err != nil {
				return err
			}
		}
		return nil
	}

	if allowlist == nil {
		if err := walkContained(".", 0); err != nil {
			return nil, err
		}
		return snap, nil
	}

	allowSet := make(map[string]bool, len(allowlist))
	for _, item := range allowlist {
		allowSet[item] = true
	}
	for _, relFile := range antigravityPluginFiles {
		top, _, _ := strings.Cut(relFile, "/")
		if !allowSet[top] {
			continue
		}
		absPath, err := fsutil.EnsureContained(srcRoot, relFile)
		if err != nil {
			return nil, err
		}
		info, lerr := os.Lstat(absPath)
		if errors.Is(lerr, os.ErrNotExist) {
			continue
		}
		if lerr != nil {
			return nil, lerr
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, absPath)
		}
		if err := recordFile(relFile); err != nil {
			return nil, err
		}
	}
	for _, relDir := range antigravityPluginDirs {
		if !allowSet[relDir] {
			continue
		}
		absDir, err := fsutil.EnsureContained(srcRoot, relDir)
		if err != nil {
			return nil, err
		}
		info, lerr := os.Lstat(absDir)
		if errors.Is(lerr, os.ErrNotExist) {
			continue
		}
		if lerr != nil {
			return nil, lerr
		}
		if info.IsDir() {
			if err := walkContained(relDir, 1); err != nil {
				return nil, err
			}
		}
	}
	return snap, nil
}

func readAllBoundedFile(f *os.File, displayPath string, maxBytes int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, &fsutil.FileTooLargeError{Path: displayPath, MaxBytes: maxBytes}
	}
	buf := make([]byte, 0, info.Size())
	tmp := make([]byte, 32*1024)
	for {
		n, rerr := f.Read(tmp)
		if n > 0 {
			if int64(len(buf)+n) > maxBytes {
				return nil, &fsutil.FileTooLargeError{Path: displayPath, MaxBytes: maxBytes}
			}
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, rerr
		}
	}
	return buf, nil
}

// targetMatchesSnapshot reports whether resolvedTarget is an existing non-symlink
// directory whose non-ignored files match expected byte-for-byte with zero symlinks inside.
//
// Uses a bounded, streaming fail-fast walk via os.OpenRoot so extra, oversized, or
// mismatched files are rejected immediately without buffering the target tree in memory.
func targetMatchesSnapshot(resolvedTarget string, expected map[string][]byte) bool {
	isLink, err := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if err != nil || isLink {
		return false
	}
	info, err := os.Lstat(resolvedTarget)
	if err != nil || !info.IsDir() {
		return false
	}

	rootHandle, err := os.OpenRoot(resolvedTarget)
	if err != nil {
		return false
	}
	defer rootHandle.Close()

	expectedDirs := make(map[string]bool)
	for rel := range expected {
		dir := path.Dir(rel)
		for dir != "." && dir != "" && dir != "/" {
			expectedDirs[dir] = true
			dir = path.Dir(dir)
		}
	}

	maxWalkEntries := len(expected)*4 + 1024
	seenEntries := 0
	matchedCount := 0

	var walk func(relDir string, depth int) bool
	walk = func(relDir string, depth int) bool {
		if depth > MaxSnapshotDepth {
			return false
		}
		dirFile, err := rootHandle.Open(relDir)
		if err != nil {
			return false
		}
		defer dirFile.Close()

		for {
			entries, rerr := dirFile.ReadDir(64)
			for _, entry := range entries {
				seenEntries++
				if seenEntries > maxWalkEntries {
					return false
				}
				name := entry.Name()
				if shouldIgnoreCopyName(name) {
					continue
				}
				childRel := name
				if relDir != "." && relDir != "" {
					childRel = relDir + "/" + name
				}
				fullChild := filepath.Join(resolvedTarget, filepath.FromSlash(childRel))
				childLink, lerr := fsutil.IsSymlinkOrJunction(fullChild)
				if lerr != nil || childLink {
					return false
				}
				cinfo, serr := rootHandle.Lstat(childRel)
				if serr != nil || cinfo.Mode()&os.ModeSymlink != 0 {
					return false
				}
				if cinfo.IsDir() {
					if !expectedDirs[childRel] {
						return false
					}
					if !walk(childRel, depth+1) {
						return false
					}
					continue
				}
				if !cinfo.Mode().IsRegular() {
					return false
				}
				want, ok := expected[childRel]
				if !ok {
					return false
				}
				if cinfo.Size() != int64(len(want)) {
					return false
				}
				f, oerr := fsutil.OpenInRoot(resolvedTarget, childRel)
				if oerr != nil {
					return false
				}
				got, readErr := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
				_ = f.Close()
				if readErr != nil || !bytes.Equal(got, want) {
					return false
				}
				matchedCount++
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				return false
			}
		}
		return true
	}

	if !walk(".", 0) {
		return false
	}
	return matchedCount == len(expected)
}

func writeSnapshotToDir(stagedDir string, files map[string][]byte) error {
	if err := os.MkdirAll(stagedDir, 0o755); err != nil {
		return err
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		dstFile := filepath.Join(stagedDir, filepath.FromSlash(rel))
		if err := fsutil.WriteFileAtomic(dstFile, files[rel], 0o644); err != nil {
			return err
		}
	}
	return nil
}

func resolveGlobalTargetParent(target string) (string, string, error) {
	rawParent := fsutil.RawParentDir(target)
	resolvedParent, err := fsutil.ResolveDirStrictCycles(rawParent)
	if err != nil {
		return "", "", err
	}
	return resolvedParent, filepath.Join(resolvedParent, filepath.Base(target)), nil
}

func installSnapshotCopy(
	harness string,
	files map[string][]byte,
	target string,
	sourceLabel string,
	detailSuffix string,
	dryRun bool,
) (InstallAction, error) {
	resolvedParent, resolvedTarget, err := resolveGlobalTargetParent(target)
	if err != nil {
		return InstallAction{}, err
	}
	if targetMatchesSnapshot(resolvedTarget, files) {
		return InstallAction{
			Harness: harness,
			Action:  "unchanged",
			Target:  target,
			Source:  sourceLabel,
			Detail:  "copied directory already up to date",
		}, nil
	}
	if !dryRun {
		if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
			return InstallAction{}, err
		}
		staged, err := stageUniqueSibling(resolvedTarget, "stage")
		if err != nil {
			return InstallAction{}, err
		}
		if err := writeSnapshotToDir(staged, files); err != nil {
			_ = removePathNoFollow(staged)
			return InstallAction{}, err
		}
		if err := swapStagedIntoTarget(staged, resolvedTarget, false); err != nil {
			return InstallAction{}, err
		}
	}
	return InstallAction{
		Harness: harness,
		Action:  "copy",
		Target:  target,
		Source:  sourceLabel,
		Detail:  fmt.Sprintf("copied from %s%s", sourceLabel, detailSuffix),
	}, nil
}

func installDiskDirEntry(
	harness string,
	source string,
	target string,
	mode string,
	plat string,
	dryRun bool,
	allowlist []string,
) (InstallAction, error) {
	resolvedSrc, err := fsutil.ResolveDirStrictCycles(source)
	if err != nil {
		return InstallAction{}, err
	}
	resolvedParent, resolvedTarget, err := resolveGlobalTargetParent(target)
	if err != nil {
		return InstallAction{}, err
	}

	isTargetLink, err := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if err != nil {
		return InstallAction{}, err
	}
	if !isTargetLink {
		targetResolved, rerr := fsutil.ResolvePathStrictCycles(resolvedTarget)
		if rerr != nil {
			return InstallAction{}, rerr
		}
		if equalCleanPath(targetResolved, resolvedSrc) ||
			fsutil.IsWithinRoot(resolvedSrc, targetResolved) ||
			fsutil.IsWithinRoot(targetResolved, resolvedSrc) {
			return InstallAction{}, fmt.Errorf(
				"refusing to install %s onto overlapping path %s; "+
					"move the checkout out of the target directory first",
				resolvedSrc,
				target,
			)
		}
	}

	copyFallback := func(detailSuffix string) (InstallAction, error) {
		files, serr := snapshotDiskSubtree(resolvedSrc, allowlist)
		if serr != nil {
			return InstallAction{}, serr
		}
		return installSnapshotCopy(harness, files, target, resolvedSrc, detailSuffix, dryRun)
	}

	if mode == "auto" && isWindowsPlat(plat) {
		return copyFallback("")
	}

	if mode == "symlink" || mode == "auto" {
		if isTargetLink {
			if eval, eerr := filepath.EvalSymlinks(resolvedTarget); eerr == nil && equalCleanPath(eval, resolvedSrc) {
				return InstallAction{
					Harness: harness,
					Action:  "unchanged",
					Target:  target,
					Source:  resolvedSrc,
					Detail:  "symlink already up to date",
				}, nil
			}
		}
		if dryRun {
			return InstallAction{
				Harness: harness,
				Action:  "symlink",
				Target:  target,
				Source:  resolvedSrc,
				Detail:  "-> " + resolvedSrc,
			}, nil
		}

		if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
			return InstallAction{}, err
		}
		staged, err := stageUniqueSibling(resolvedTarget, "stage")
		if err != nil {
			return InstallAction{}, err
		}
		if serr := os.Symlink(resolvedSrc, staged); serr != nil {
			_ = removePathNoFollow(staged)
			if mode == "auto" {
				return copyFallback(" (symlink fallback)")
			}
			if isWindowsPlat(plat) {
				return InstallAction{}, fmt.Errorf(
					"Cannot create symlink %s -> %s on Windows (%v). "+
						"Enable Windows Developer Mode (or run elevated) to allow symlinks, "+
						"or pass `--mode copy`",
					target,
					resolvedSrc,
					serr,
				)
			}
			return InstallAction{}, serr
		}
		if err := swapStagedIntoTarget(staged, resolvedTarget, true); err != nil {
			return InstallAction{}, err
		}
		return InstallAction{
			Harness: harness,
			Action:  "symlink",
			Target:  target,
			Source:  resolvedSrc,
			Detail:  "-> " + resolvedSrc,
		}, nil
	}

	return copyFallback("")
}

func uninstallEntry(harness, target string, dryRun bool) (InstallAction, error) {
	_, resolvedTarget, err := resolveGlobalTargetParent(target)
	if err != nil {
		return InstallAction{}, err
	}
	if _, lerr := os.Lstat(resolvedTarget); errors.Is(lerr, os.ErrNotExist) {
		return InstallAction{
			Harness: harness,
			Action:  "skip",
			Target:  target,
			Detail:  "not present",
		}, nil
	} else if lerr != nil {
		return InstallAction{}, lerr
	}
	if !dryRun {
		if err := removePathNoFollow(resolvedTarget); err != nil {
			return InstallAction{}, err
		}
	}
	return InstallAction{
		Harness: harness,
		Action:  "remove",
		Target:  target,
		Detail:  "removed",
	}, nil
}

func upsertGlobalRuleFile(harness, target string, dryRun bool) (InstallAction, error) {
	resolvedParent, resolvedTarget, err := resolveGlobalTargetParent(target)
	if err != nil {
		return InstallAction{}, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	isLink, lerr := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if lerr != nil {
		return InstallAction{}, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
	}
	if isLink {
		return InstallAction{}, &config.ConfigError{
			Msg: fmt.Sprintf("refusing to modify symlinked global rules file: %s", target),
		}
	}

	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		return InstallAction{}, err
	}
	block := templates.RenderRulesBlock(cfg)

	var existing string
	existed := false
	if info, serr := os.Lstat(resolvedTarget); serr == nil {
		if !info.Mode().IsRegular() {
			return InstallAction{}, &config.ConfigError{
				Msg: fmt.Sprintf("global rules target is not a regular file: %s", target),
			}
		}
		text, rerr := fsutil.ReadRegularUTF8Bounded(resolvedTarget, MaxManagedFileBytes)
		if rerr != nil {
			return InstallAction{}, &config.ConfigError{Msg: rerr.Error(), Err: rerr}
		}
		existing = text
		existed = true
	} else if !errors.Is(serr, os.ErrNotExist) {
		return InstallAction{}, &config.ConfigError{Msg: serr.Error(), Err: serr}
	}

	desired, err := markers.UpsertManagedBlock(existing, block, target)
	if err != nil {
		return InstallAction{}, err
	}
	if existed && existing == desired {
		return InstallAction{
			Harness: harness,
			Action:  "unchanged",
			Target:  target,
			Detail:  "global rules already up to date",
		}, nil
	}
	if !dryRun {
		if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
			return InstallAction{}, &config.ConfigError{Msg: err.Error(), Err: err}
		}
		if err := fsutil.WriteFileAtomic(resolvedTarget, []byte(desired), 0); err != nil {
			return InstallAction{}, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return InstallAction{
		Harness: harness,
		Action:  "update",
		Target:  target,
		Detail:  "upserted managed global rules block",
	}, nil
}

func uninstallGlobalRuleFile(harness, target string, dryRun bool) (InstallAction, error) {
	_, resolvedTarget, err := resolveGlobalTargetParent(target)
	if err != nil {
		return InstallAction{}, &config.ConfigError{Msg: err.Error(), Err: err}
	}
	isLink, lerr := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if lerr != nil {
		return InstallAction{}, &config.ConfigError{Msg: lerr.Error(), Err: lerr}
	}
	if isLink {
		return InstallAction{
			Harness: harness,
			Action:  "skip",
			Target:  target,
			Detail:  "refusing to modify symlinked global rules file",
		}, nil
	}
	info, serr := os.Lstat(resolvedTarget)
	if errors.Is(serr, os.ErrNotExist) || (serr == nil && !info.Mode().IsRegular()) {
		return InstallAction{
			Harness: harness,
			Action:  "skip",
			Target:  target,
			Detail:  "not present",
		}, nil
	}
	if serr != nil {
		return InstallAction{}, &config.ConfigError{Msg: serr.Error(), Err: serr}
	}

	existing, rerr := fsutil.ReadRegularUTF8Bounded(resolvedTarget, MaxManagedFileBytes)
	if rerr != nil {
		return InstallAction{}, &config.ConfigError{Msg: rerr.Error(), Err: rerr}
	}
	updated, removed, err := markers.RemoveManagedBlock(existing, target)
	if err != nil {
		return InstallAction{}, err
	}
	if !removed {
		return InstallAction{
			Harness: harness,
			Action:  "skip",
			Target:  target,
			Detail:  "no managed global rules block present",
		}, nil
	}
	if updated == "" {
		if !dryRun {
			if err := os.Remove(resolvedTarget); err != nil {
				return InstallAction{}, err
			}
		}
		return InstallAction{
			Harness: harness,
			Action:  "removed",
			Target:  target,
			Detail:  "removed empty global rules file",
		}, nil
	}
	if !dryRun {
		if err := fsutil.WriteFileAtomic(resolvedTarget, []byte(updated), 0); err != nil {
			return InstallAction{}, &config.ConfigError{Msg: err.Error(), Err: err}
		}
	}
	return InstallAction{
		Harness: harness,
		Action:  "updated",
		Target:  target,
		Detail:  "removed managed global rules block",
	}, nil
}

func pathExistsAny(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func pathIsExistingDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func pathIsRegularOrSymlink(p string) (bool, error) {
	isLink, err := fsutil.IsSymlinkOrJunction(p)
	if err != nil {
		return false, err
	}
	if isLink {
		return true, nil
	}
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func harnessHasInstalledArtifacts(
	spec harnesses.Spec,
	paths harnesses.ResolvedPaths,
	managedNames []string,
) (bool, error) {
	if spec.GlobalKind == harnesses.GlobalKindPlugin {
		if pathExistsAny(paths.GlobalDir) {
			return true, nil
		}
	} else {
		skillRoots := []string{paths.GlobalDir}
		if paths.GlobalAltDir != "" && pathIsExistingDir(paths.GlobalAltDir) {
			skillRoots = append(skillRoots, paths.GlobalAltDir)
		}
		for _, sroot := range skillRoots {
			for _, skillName := range managedNames {
				if pathExistsAny(filepath.Join(sroot, skillName)) {
					return true, nil
				}
			}
		}
	}
	if paths.GlobalRulesPath != "" {
		hasRules, err := pathIsRegularOrSymlink(paths.GlobalRulesPath)
		if err != nil {
			return false, err
		}
		if hasRules {
			return true, nil
		}
	}
	return false, nil
}

type globalInstallEnv struct {
	mode            string
	plat            string
	home            string
	lookupEnv       func(string) string
	resolveOpts     config.ResolveOptions
	explicitKitRoot string
}

type globalKitSource struct {
	useEmbedded        bool
	diskKitRoot        string
	skillNames         []string
	effectiveMode      string
	embeddedPluginSnap map[string][]byte
	embeddedSkillSnaps map[string]map[string][]byte
}

func resolveGlobalInstallEnv(opts InstallGlobalOptions) (*globalInstallEnv, error) {
	mode := opts.Mode
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "symlink" && mode != "copy" {
		return nil, fmt.Errorf("mode must be 'auto', 'symlink', or 'copy' (got %q)", prescreens.RedactSecretsInText(mode))
	}
	if opts.Harnesses != nil && opts.InstallAll {
		return nil, fmt.Errorf("cannot combine harnesses with install_all=True")
	}

	lookupEnv := os.Getenv
	if opts.Env != nil {
		lookupEnv = func(k string) string { return opts.Env[k] }
	}
	plat := opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}

	var home string
	if opts.HomeDir != "" {
		expanded, err := config.ExpandUser(opts.HomeDir)
		if err != nil {
			return nil, err
		}
		resolved, err := fsutil.ResolveDirStrictCycles(expanded)
		if err != nil {
			return nil, err
		}
		home = resolved
	} else {
		rawHome, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		resolved, err := fsutil.ResolveDirStrictCycles(rawHome)
		if err != nil {
			return nil, err
		}
		home = resolved
	}

	explicitKitRoot := strings.TrimSpace(opts.KitRoot)
	if explicitKitRoot == "" {
		explicitKitRoot = strings.TrimSpace(lookupEnv("STEWARDKIT_ROOT"))
	}

	return &globalInstallEnv{
		mode:      mode,
		plat:      plat,
		home:      home,
		lookupEnv: lookupEnv,
		resolveOpts: config.ResolveOptions{
			HomeDir:  home,
			Env:      opts.Env,
			Platform: plat,
		},
		explicitKitRoot: explicitKitRoot,
	}, nil
}

func collectManagedUninstallSkills(env *globalInstallEnv) ([]string, error) {
	managedSet := make(map[string]bool, len(ManagedSkillNames)+4)
	for _, name := range ManagedSkillNames {
		managedSet[name] = true
	}
	if embSkills, err := discoverEmbeddedKitSkills(stewardkit.KitAssets); err == nil {
		for _, name := range embSkills {
			managedSet[name] = true
		}
	}
	if env.explicitKitRoot != "" {
		expanded, err := config.ExpandUser(env.explicitKitRoot)
		if err != nil {
			return nil, err
		}
		resolvedKit, err := fsutil.ResolveDirStrictCycles(expanded)
		if err != nil {
			return nil, err
		}
		if !IsKitRoot(resolvedKit) {
			return nil, fmt.Errorf(
				"%w: kit_root %s is not a valid stewardkit root (expected plugin.json, .claude-plugin/plugin.json, rules/AGENTS.md, and skills/ directory)",
				fs.ErrNotExist,
				resolvedKit,
			)
		}
		diskSkills, err := discoverDiskKitSkills(resolvedKit)
		if err != nil {
			return nil, err
		}
		for _, name := range diskSkills {
			managedSet[name] = true
		}
	} else {
		collectInstalledPluginSkills(env, managedSet)
	}

	managedNames := make([]string, 0, len(managedSet))
	for name := range managedSet {
		managedNames = append(managedNames, name)
	}
	sort.Strings(managedNames)
	return managedNames, nil
}

func collectInstalledPluginSkills(env *globalInstallEnv, managedSet map[string]bool) {
	for _, spec := range harnesses.AllSpecs() {
		if spec.GlobalKind != harnesses.GlobalKindPlugin {
			continue
		}
		pluginPaths, err := harnesses.ResolveSpecPaths(spec, env.resolveOpts)
		if err != nil || !pathIsExistingDir(pluginPaths.GlobalDir) {
			continue
		}
		resolvedPlugin, err := fsutil.ResolveDirStrictCycles(pluginPaths.GlobalDir)
		if err != nil || !IsKitRoot(resolvedPlugin) {
			continue
		}
		installedSkills, err := discoverDiskKitSkills(resolvedPlugin)
		if err != nil {
			continue
		}
		for _, name := range installedSkills {
			managedSet[name] = true
		}
	}
}

func resolveUninstallHarnesses(env *globalInstallEnv, opts InstallGlobalOptions, managedNames []string) ([]string, bool, error) {
	if opts.Harnesses != nil {
		selected, err := NormalizeHarnesses(opts.Harnesses)
		return selected, false, err
	}
	if opts.InstallAll {
		return slices.Clone(config.ValidHarnesses), false, nil
	}

	var selected []string
	for _, h := range config.ValidHarnesses {
		spec, ok := harnesses.Lookup(h)
		if !ok {
			continue
		}
		paths, perr := harnesses.ResolveSpecPaths(spec, env.resolveOpts)
		if perr != nil {
			return nil, false, perr
		}
		hasArtifacts, herr := harnessHasInstalledArtifacts(spec, paths, managedNames)
		if herr != nil {
			return nil, false, herr
		}
		if hasArtifacts {
			selected = append(selected, h)
		}
	}
	return selected, len(selected) == 0, nil
}

func uninstallHarnessArtifacts(h string, env *globalInstallEnv, managedNames []string, dryRun bool) ([]InstallAction, error) {
	spec, ok := harnesses.Lookup(h)
	if !ok {
		return nil, nil
	}
	paths, err := harnesses.ResolveSpecPaths(spec, env.resolveOpts)
	if err != nil {
		return nil, err
	}

	var actions []InstallAction
	if spec.GlobalKind == harnesses.GlobalKindPlugin {
		act, err := uninstallEntry(h, paths.GlobalDir, dryRun)
		if err != nil {
			return nil, err
		}
		actions = append(actions, act)
	} else {
		skillRoots := []string{paths.GlobalDir}
		if paths.GlobalAltDir != "" && pathIsExistingDir(paths.GlobalAltDir) {
			skillRoots = append(skillRoots, paths.GlobalAltDir)
		}
		for _, sroot := range skillRoots {
			for _, skillName := range managedNames {
				act, err := uninstallEntry(h, filepath.Join(sroot, skillName), dryRun)
				if err != nil {
					return nil, err
				}
				actions = append(actions, act)
			}
		}
	}

	if paths.GlobalRulesPath != "" {
		hasRules, rerr := pathIsRegularOrSymlink(paths.GlobalRulesPath)
		if rerr != nil {
			return nil, rerr
		}
		if hasRules {
			act, err := uninstallGlobalRuleFile(h, paths.GlobalRulesPath, dryRun)
			if err != nil {
				return nil, err
			}
			actions = append(actions, act)
		}
	}
	return actions, nil
}

func runGlobalUninstall(env *globalInstallEnv, opts InstallGlobalOptions) ([]InstallAction, error) {
	managedNames, err := collectManagedUninstallSkills(env)
	if err != nil {
		return nil, err
	}

	selected, noInstallFound, err := resolveUninstallHarnesses(env, opts, managedNames)
	if err != nil {
		return nil, err
	}
	if noInstallFound {
		return []InstallAction{{
			Harness: "auto",
			Action:  "skip",
			Target:  env.home,
			Detail:  "no stewardkit global installation found",
		}}, nil
	}

	actions := make([]InstallAction, 0, len(selected)*len(managedNames))
	for _, h := range selected {
		hActions, err := uninstallHarnessArtifacts(h, env, managedNames, opts.DryRun)
		if err != nil {
			return nil, err
		}
		actions = append(actions, hActions...)
	}
	return actions, nil
}

func resolveGlobalKitSource(env *globalInstallEnv) (*globalKitSource, error) {
	switch {
	case env.explicitKitRoot != "":
		expanded, err := config.ExpandUser(env.explicitKitRoot)
		if err != nil {
			return nil, err
		}
		kitPath, err := fsutil.ResolveDirStrictCycles(expanded)
		if err != nil {
			return nil, err
		}
		if !IsKitRoot(kitPath) {
			return nil, fmt.Errorf("%w: kit_root %s is missing plugin.json or skills/ directory", fs.ErrNotExist, kitPath)
		}
		skills, err := discoverDiskKitSkills(kitPath)
		if err != nil {
			return nil, err
		}
		if len(skills) == 0 {
			return nil, fmt.Errorf("%w: no skills with SKILL.md found under %s", fs.ErrNotExist, filepath.Join(kitPath, "skills"))
		}
		return &globalKitSource{
			useEmbedded:   false,
			diskKitRoot:   kitPath,
			skillNames:    skills,
			effectiveMode: env.mode,
		}, nil

	case env.mode == "symlink":
		kitPath, err := FindKitRoot("", env.lookupEnv)
		if err != nil {
			return nil, fmt.Errorf(
				"%w: --mode symlink requires a real on-disk stewardkit root "+
					"(pass --kit-root, set STEWARDKIT_ROOT, or use --mode copy)",
				fs.ErrNotExist,
			)
		}
		skills, err := discoverDiskKitSkills(kitPath)
		if err != nil {
			return nil, err
		}
		if len(skills) == 0 {
			return nil, fmt.Errorf("%w: no skills with SKILL.md found under %s", fs.ErrNotExist, filepath.Join(kitPath, "skills"))
		}
		return &globalKitSource{
			useEmbedded:   false,
			diskKitRoot:   kitPath,
			skillNames:    skills,
			effectiveMode: "symlink",
		}, nil

	default:
		// --mode copy or --mode auto without explicit on-disk kit root: use embedded KitAssets.
		skills, err := discoverEmbeddedKitSkills(stewardkit.KitAssets)
		if err != nil {
			return nil, fmt.Errorf("failed reading embedded stewardkit skills: %w", err)
		}
		if len(skills) == 0 {
			return nil, fmt.Errorf("%w: no skills with SKILL.md found in embedded assets", fs.ErrNotExist)
		}
		return &globalKitSource{
			useEmbedded:   true,
			skillNames:    skills,
			effectiveMode: "copy",
		}, nil
	}
}

func (src *globalKitSource) loadEmbeddedSnapshots() error {
	if !src.useEmbedded {
		return nil
	}
	pluginSnap, err := snapshotEmbeddedSubtree(stewardkit.KitAssets, "", antigravityPluginAssets)
	if err != nil {
		return err
	}
	skillSnaps := make(map[string]map[string][]byte, len(src.skillNames))
	for _, skillName := range src.skillNames {
		snap, serr := snapshotEmbeddedSubtree(stewardkit.KitAssets, path.Join("skills", skillName), nil)
		if serr != nil {
			return serr
		}
		skillSnaps[skillName] = snap
	}
	src.embeddedPluginSnap = pluginSnap
	src.embeddedSkillSnaps = skillSnaps
	return nil
}

func resolveInstallHarnesses(env *globalInstallEnv, opts InstallGlobalOptions) ([]string, bool, error) {
	if opts.Harnesses != nil {
		selected, err := NormalizeHarnesses(opts.Harnesses)
		return selected, false, err
	}
	if opts.InstallAll {
		return slices.Clone(config.ValidHarnesses), false, nil
	}
	selected, err := harnesses.DetectGlobalHarnesses(env.resolveOpts)
	if err != nil {
		return nil, false, err
	}
	return selected, len(selected) == 0, nil
}

func installHarnessArtifacts(
	h string,
	env *globalInstallEnv,
	src *globalKitSource,
	opts InstallGlobalOptions,
) ([]InstallAction, error) {
	spec, ok := harnesses.Lookup(h)
	if !ok {
		return nil, nil
	}
	paths, err := harnesses.ResolveSpecPaths(spec, env.resolveOpts)
	if err != nil {
		return nil, err
	}

	if spec.GlobalKind == harnesses.GlobalKindPlugin {
		var act InstallAction
		if src.useEmbedded {
			act, err = installSnapshotCopy(
				h,
				src.embeddedPluginSnap,
				paths.GlobalDir,
				"embedded assets",
				"",
				opts.DryRun,
			)
		} else {
			act, err = installDiskDirEntry(
				h,
				src.diskKitRoot,
				paths.GlobalDir,
				src.effectiveMode,
				env.plat,
				opts.DryRun,
				antigravityPluginAssets,
			)
		}
		if err != nil {
			return nil, err
		}
		return []InstallAction{act}, nil
	}

	skillRoots := []string{paths.GlobalDir}
	if paths.GlobalAltDir != "" && pathIsExistingDir(fsutil.RawParentDir(paths.GlobalAltDir)) {
		skillRoots = append(skillRoots, paths.GlobalAltDir)
	}

	actions := make([]InstallAction, 0, len(skillRoots)*len(src.skillNames)+1)
	for _, sroot := range skillRoots {
		for _, skillName := range src.skillNames {
			targetDir := filepath.Join(sroot, skillName)
			var act InstallAction
			if src.useEmbedded {
				act, err = installSnapshotCopy(
					h,
					src.embeddedSkillSnaps[skillName],
					targetDir,
					"embedded assets/skills/"+skillName,
					"",
					opts.DryRun,
				)
			} else {
				act, err = installDiskDirEntry(
					h,
					filepath.Join(src.diskKitRoot, "skills", skillName),
					targetDir,
					src.effectiveMode,
					env.plat,
					opts.DryRun,
					nil,
				)
			}
			if err != nil {
				return nil, err
			}
			actions = append(actions, act)
		}
	}

	if opts.WithGlobalRules && paths.GlobalRulesPath != "" {
		act, err := upsertGlobalRuleFile(h, paths.GlobalRulesPath, opts.DryRun)
		if err != nil {
			return nil, err
		}
		actions = append(actions, act)
	}
	return actions, nil
}

// InstallGlobal installs (or cleanly uninstalls) StewardKit globally across selected harnesses.
//
//   - In `--mode copy` (or `--mode auto` without `--kit-root` / `STEWARDKIT_ROOT`): copies directly
//     from the binary's embedded `stewardkit.KitAssets` (or from the validated on-disk `KitRoot`
//     when explicitly provided).
//   - In `--mode symlink`: requires a real on-disk kit root (via `--kit-root`, `STEWARDKIT_ROOT`,
//     or checkout discovery) and fails cleanly if none is found rather than silently falling back.
//   - Preserves dotfiles-symlinked parent directories while refusing leaf symlinks on global rules
//     files and broken/cyclic symlink ancestors.
//   - Never touches `~/.gemini/config/config.json` or any non-stewardkit user skills.
func InstallGlobal(_ context.Context, opts InstallGlobalOptions) ([]InstallAction, error) {
	env, err := resolveGlobalInstallEnv(opts)
	if err != nil {
		return nil, err
	}
	if opts.Uninstall {
		return runGlobalUninstall(env, opts)
	}

	src, err := resolveGlobalKitSource(env)
	if err != nil {
		return nil, err
	}

	selected, noDetected, err := resolveInstallHarnesses(env, opts)
	if err != nil {
		return nil, err
	}
	if noDetected {
		return []InstallAction{{
			Harness: "auto",
			Action:  "skip",
			Target:  env.home,
			Detail:  "no supported harness directories detected; pass --harnesses <names> or --all",
		}}, nil
	}

	if err := src.loadEmbeddedSnapshots(); err != nil {
		return nil, err
	}

	actions := make([]InstallAction, 0, len(selected)*len(src.skillNames))
	for _, h := range selected {
		hActions, err := installHarnessArtifacts(h, env, src, opts)
		if err != nil {
			return nil, err
		}
		actions = append(actions, hActions...)
	}
	return actions, nil
}
