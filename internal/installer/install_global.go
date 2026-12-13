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

	stewardkit "github.com/mitchell-abbott/stewardkit"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/markers"
	"github.com/mitchell-abbott/stewardkit/internal/templates"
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
	if isLink, _ := fsutil.IsSymlinkOrJunction(target); isLink {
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
		isLink, _ := fsutil.IsSymlinkOrJunction(target)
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
// symlinks/junctions and escaping paths!) into a normalized POSIX-relative-path -> bytes map.
func snapshotDiskSubtree(srcRoot string, allowlist []string) (map[string][]byte, error) {
	snap := make(map[string][]byte)

	var walkContained func(relDir string) error
	walkContained = func(relDir string) error {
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
				if err := walkContained(childRel); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", fsutil.ErrNotRegularFile, childPath)
			}
			f, oerr := fsutil.OpenInRoot(srcRoot, childRel)
			if oerr != nil {
				return oerr
			}
			data, rerr := readAllBoundedFile(f, childRel, MaxManagedFileBytes)
			_ = f.Close()
			if rerr != nil {
				return rerr
			}
			snap[childRel] = data
		}
		return nil
	}

	if allowlist == nil {
		if err := walkContained("."); err != nil {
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
		f, oerr := fsutil.OpenInRoot(srcRoot, relFile)
		if oerr != nil {
			return nil, oerr
		}
		data, rerr := readAllBoundedFile(f, relFile, MaxManagedFileBytes)
		_ = f.Close()
		if rerr != nil {
			return nil, rerr
		}
		snap[relFile] = data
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
			if err := walkContained(relDir); err != nil {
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
func targetMatchesSnapshot(resolvedTarget string, expected map[string][]byte) bool {
	isLink, err := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if err != nil || isLink {
		return false
	}
	info, err := os.Lstat(resolvedTarget)
	if err != nil || !info.IsDir() {
		return false
	}
	actual, err := snapshotDiskSubtree(resolvedTarget, nil)
	if err != nil {
		return false
	}
	if len(actual) != len(expected) {
		return false
	}
	for k, want := range expected {
		got, ok := actual[k]
		if !ok || !bytes.Equal(got, want) {
			return false
		}
	}
	return true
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

	isTargetLink, _ := fsutil.IsSymlinkOrJunction(resolvedTarget)
	if !isTargetLink {
		if targetResolved, rerr := fsutil.ResolvePathStrictCycles(resolvedTarget); rerr == nil {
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

func pathIsRegularOrSymlink(p string) bool {
	info, err := os.Lstat(p)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if isLink, _ := fsutil.IsSymlinkOrJunction(p); isLink {
		return true
	}
	return info.Mode().IsRegular()
}

func harnessHasInstalledArtifacts(
	spec harnesses.Spec,
	paths harnesses.ResolvedPaths,
	managedNames []string,
) bool {
	if spec.GlobalKind == harnesses.GlobalKindPlugin {
		if pathExistsAny(paths.GlobalDir) {
			return true
		}
	} else {
		skillRoots := []string{paths.GlobalDir}
		if paths.GlobalAltDir != "" && pathIsExistingDir(paths.GlobalAltDir) {
			skillRoots = append(skillRoots, paths.GlobalAltDir)
		}
		for _, sroot := range skillRoots {
			for _, skillName := range managedNames {
				if pathExistsAny(filepath.Join(sroot, skillName)) {
					return true
				}
			}
		}
	}
	if paths.GlobalRulesPath != "" && pathIsRegularOrSymlink(paths.GlobalRulesPath) {
		return true
	}
	return false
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
	mode := opts.Mode
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "symlink" && mode != "copy" {
		return nil, fmt.Errorf("mode must be 'auto', 'symlink', or 'copy' (got %q)", mode)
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

	resolveOpts := config.ResolveOptions{
		HomeDir:  home,
		Env:      opts.Env,
		Platform: plat,
	}

	explicitKitRoot := strings.TrimSpace(opts.KitRoot)
	if explicitKitRoot == "" {
		explicitKitRoot = strings.TrimSpace(lookupEnv("STEWARDKIT_ROOT"))
	}

	if opts.Uninstall {
		managedSet := make(map[string]bool, len(ManagedSkillNames)+4)
		for _, name := range ManagedSkillNames {
			managedSet[name] = true
		}
		if embSkills, err := discoverEmbeddedKitSkills(stewardkit.KitAssets); err == nil {
			for _, name := range embSkills {
				managedSet[name] = true
			}
		}
		if explicitKitRoot != "" {
			if expanded, err := config.ExpandUser(explicitKitRoot); err == nil {
				if resolvedKit, rerr := fsutil.ResolveDirStrictCycles(expanded); rerr == nil {
					if diskSkills, derr := discoverDiskKitSkills(resolvedKit); derr == nil {
						for _, name := range diskSkills {
							managedSet[name] = true
						}
					}
				}
			}
		} else {
			if agSpec, ok := harnesses.Lookup("antigravity"); ok {
				if agPaths, perr := harnesses.ResolveSpecPaths(agSpec, resolveOpts); perr == nil {
					if pathIsExistingDir(agPaths.GlobalDir) {
						if resolvedPlugin, rerr := fsutil.ResolveDirStrictCycles(agPaths.GlobalDir); rerr == nil {
							if installedSkills, derr := discoverDiskKitSkills(resolvedPlugin); derr == nil {
								for _, name := range installedSkills {
									managedSet[name] = true
								}
							}
						}
					}
				}
			}
		}

		managedNames := make([]string, 0, len(managedSet))
		for name := range managedSet {
			managedNames = append(managedNames, name)
		}
		sort.Strings(managedNames)

		var selected []string
		var err error
		if opts.Harnesses != nil {
			selected, err = NormalizeHarnesses(opts.Harnesses)
			if err != nil {
				return nil, err
			}
		} else if opts.InstallAll {
			selected = slices.Clone(config.ValidHarnesses)
		} else {
			for _, h := range config.ValidHarnesses {
				spec, ok := harnesses.Lookup(h)
				if !ok {
					continue
				}
				paths, perr := harnesses.ResolveSpecPaths(spec, resolveOpts)
				if perr != nil {
					return nil, perr
				}
				if harnessHasInstalledArtifacts(spec, paths, managedNames) {
					selected = append(selected, h)
				}
			}
			if len(selected) == 0 {
				return []InstallAction{{
					Harness: "auto",
					Action:  "skip",
					Target:  home,
					Detail:  "no stewardkit global installation found",
				}}, nil
			}
		}

		actions := make([]InstallAction, 0, len(selected)*len(managedNames))
		for _, h := range selected {
			spec, ok := harnesses.Lookup(h)
			if !ok {
				continue
			}
			paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
			if err != nil {
				return nil, err
			}
			if spec.GlobalKind == harnesses.GlobalKindPlugin {
				act, err := uninstallEntry(h, paths.GlobalDir, opts.DryRun)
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
						act, err := uninstallEntry(h, filepath.Join(sroot, skillName), opts.DryRun)
						if err != nil {
							return nil, err
						}
						actions = append(actions, act)
					}
				}
			}
			if paths.GlobalRulesPath != "" && pathIsRegularOrSymlink(paths.GlobalRulesPath) {
				act, err := uninstallGlobalRuleFile(h, paths.GlobalRulesPath, opts.DryRun)
				if err != nil {
					return nil, err
				}
				actions = append(actions, act)
			}
		}
		return actions, nil
	}

	// Non-uninstall path: resolve kit source (on-disk vs embedded KitAssets).
	var (
		useEmbedded   bool
		diskKitRoot   string
		skillNames    []string
		effectiveMode string
	)

	switch {
	case explicitKitRoot != "":
		expanded, err := config.ExpandUser(explicitKitRoot)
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
		useEmbedded = false
		diskKitRoot = kitPath
		skillNames = skills
		effectiveMode = mode

	case mode == "symlink":
		kitPath, err := FindKitRoot("", lookupEnv)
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
		useEmbedded = false
		diskKitRoot = kitPath
		skillNames = skills
		effectiveMode = "symlink"

	default:
		// --mode copy or --mode auto without explicit on-disk kit root: use embedded KitAssets.
		skills, err := discoverEmbeddedKitSkills(stewardkit.KitAssets)
		if err != nil {
			return nil, fmt.Errorf("failed reading embedded stewardkit skills: %w", err)
		}
		if len(skills) == 0 {
			return nil, fmt.Errorf("%w: no skills with SKILL.md found in embedded assets", fs.ErrNotExist)
		}
		useEmbedded = true
		skillNames = skills
		effectiveMode = "copy"
	}

	var selected []string
	if opts.Harnesses != nil {
		var err error
		selected, err = NormalizeHarnesses(opts.Harnesses)
		if err != nil {
			return nil, err
		}
	} else if opts.InstallAll {
		selected = slices.Clone(config.ValidHarnesses)
	} else {
		var err error
		selected, err = harnesses.DetectGlobalHarnesses(resolveOpts)
		if err != nil {
			return nil, err
		}
		if len(selected) == 0 {
			return []InstallAction{{
				Harness: "auto",
				Action:  "skip",
				Target:  home,
				Detail:  "no supported harness directories detected; pass --harnesses <names> or --all",
			}}, nil
		}
	}

	// Pre-load embedded snapshots once when copying from embedded KitAssets.
	var (
		embeddedPluginSnap map[string][]byte
		embeddedSkillSnaps map[string]map[string][]byte
	)
	if useEmbedded {
		var err error
		embeddedPluginSnap, err = snapshotEmbeddedSubtree(stewardkit.KitAssets, "", antigravityPluginAssets)
		if err != nil {
			return nil, err
		}
		embeddedSkillSnaps = make(map[string]map[string][]byte, len(skillNames))
		for _, skillName := range skillNames {
			snap, serr := snapshotEmbeddedSubtree(stewardkit.KitAssets, path.Join("skills", skillName), nil)
			if serr != nil {
				return nil, serr
			}
			embeddedSkillSnaps[skillName] = snap
		}
	}

	actions := make([]InstallAction, 0, len(selected)*len(skillNames))
	for _, h := range selected {
		spec, ok := harnesses.Lookup(h)
		if !ok {
			continue
		}
		paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
		if err != nil {
			return nil, err
		}

		if spec.GlobalKind == harnesses.GlobalKindPlugin {
			var act InstallAction
			if useEmbedded {
				act, err = installSnapshotCopy(
					h,
					embeddedPluginSnap,
					paths.GlobalDir,
					"embedded assets",
					"",
					opts.DryRun,
				)
			} else {
				act, err = installDiskDirEntry(
					h,
					diskKitRoot,
					paths.GlobalDir,
					effectiveMode,
					plat,
					opts.DryRun,
					antigravityPluginAssets,
				)
			}
			if err != nil {
				return nil, err
			}
			actions = append(actions, act)
			continue
		}

		skillRoots := []string{paths.GlobalDir}
		if paths.GlobalAltDir != "" && pathIsExistingDir(fsutil.RawParentDir(paths.GlobalAltDir)) {
			skillRoots = append(skillRoots, paths.GlobalAltDir)
		}

		for _, sroot := range skillRoots {
			for _, skillName := range skillNames {
				targetDir := filepath.Join(sroot, skillName)
				var act InstallAction
				if useEmbedded {
					act, err = installSnapshotCopy(
						h,
						embeddedSkillSnaps[skillName],
						targetDir,
						"embedded assets/skills/"+skillName,
						"",
						opts.DryRun,
					)
				} else {
					act, err = installDiskDirEntry(
						h,
						filepath.Join(diskKitRoot, "skills", skillName),
						targetDir,
						effectiveMode,
						plat,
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
	}

	return actions, nil
}
