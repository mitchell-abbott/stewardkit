package hooks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func defaultGlobalConfig() *config.Config {
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		return &config.Config{Mode: config.ModeGlobal}
	}
	cfg.Mode = config.ModeGlobal
	return cfg
}

func loadEffectiveConfig(
	ctx context.Context,
	repoRoot string,
	provided *config.Config,
	resolveOpts config.ResolveOptions,
) (*config.Config, error) {
	if provided != nil {
		return provided, nil
	}
	cfg, err := config.Load(ctx, repoRoot, config.LoadOptions{
		HomeDir:  resolveOpts.HomeDir,
		Env:      resolveOpts.Env,
		Platform: resolveOpts.Platform,
	})
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func resolveTargetHooks(requested []string) ([]string, error) {
	if len(requested) == 0 {
		return slices.Clone(ManagedGitHooks), nil
	}
	seen := make(map[string]bool, len(requested))
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		h := strings.TrimSpace(raw)
		if !isManagedGitHook(h) {
			return nil, newHooksError(
				"unsupported git hook %q (expected one of %s)",
				prescreens.RedactSecretsInText(raw),
				strings.Join(ManagedGitHooks, ", "),
			)
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

func renderManagedHookScript(hookName string) string {
	return fmt.Sprintf("#!/bin/sh\n%s v1 (%s)\nexec stewardkit hooks run %s \"$@\"\n", ManagedHookMarker, hookName, hookName)
}

func resolveGitHooksDir(ctx context.Context, repoRoot string) (gitToplevel, hooksDir string, err error) {
	expandedRepo, err := config.ExpandUser(repoRoot)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveDirStrictCycles(expandedRepo)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	topRaw, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to locate git repository root: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	resolvedTop, err := fsutil.ResolveDirStrictCycles(topRaw)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to resolve git repository toplevel: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	// Respect git config core.hooksPath when configured.
	cfgRes, cfgErr := gitutil.RunGit(ctx, resolvedTop, "config", "--get", "core.hooksPath")
	if cfgErr == nil {
		rawHooksPath := strings.TrimSpace(cfgRes.Stdout)
		if rawHooksPath != "" {
			expandedHooks, expErr := config.ExpandUser(rawHooksPath)
			if expErr != nil {
				return "", "", wrapHooksError(expErr, "unable to expand core.hooksPath: %s", prescreens.RedactSecretsInText(expErr.Error()))
			}
			if !fsutil.IsAnchoredPath(rawHooksPath) && !fsutil.IsAnchoredPath(expandedHooks) {
				candidate := fsutil.JoinPreservingRaw(resolvedTop, expandedHooks)
				contained, cerr := fsutil.EnsureContained(resolvedTop, candidate)
				if cerr != nil {
					return "", "", wrapHooksError(
						cerr,
						"relative core.hooksPath %q must stay contained inside git root without symlinks: %s",
						prescreens.RedactSecretsInText(rawHooksPath),
						prescreens.RedactSecretsInText(cerr.Error()),
					)
				}
				return resolvedTop, contained, nil
			}
			validated, verr := fsutil.ValidateDirPathNoSymlinkLeaf(expandedHooks)
			if verr != nil {
				return "", "", wrapHooksError(
					verr,
					"invalid core.hooksPath %q: %s",
					prescreens.RedactSecretsInText(rawHooksPath),
					prescreens.RedactSecretsInText(verr.Error()),
				)
			}
			return resolvedTop, validated, nil
		}
	}

	// Default: resolve git's native hooks directory (supports normal repos, worktrees, and submodules).
	pathRes, pathErr := gitutil.RunGit(ctx, resolvedTop, "rev-parse", "--git-path", "hooks")
	if pathErr != nil {
		return "", "", wrapHooksError(
			pathErr,
			"unable to resolve git hooks directory: %s",
			gitutil.FormatGitErrDetail(pathErr, pathRes.Stderr),
		)
	}
	rawGitHooks := strings.TrimRight(pathRes.Stdout, "\r\n")
	if rawGitHooks == "" {
		return "", "", newHooksError("git rev-parse --git-path hooks returned empty path")
	}
	candidate := rawGitHooks
	if !filepath.IsAbs(candidate) {
		candidate = fsutil.JoinPreservingRaw(resolvedTop, candidate)
	}
	validated, verr := fsutil.ValidateDirPathNoSymlinkLeaf(candidate)
	if verr != nil {
		return "", "", wrapHooksError(
			verr,
			"invalid git hooks directory %q: %s",
			prescreens.RedactSecretsInText(candidate),
			prescreens.RedactSecretsInText(verr.Error()),
		)
	}
	return resolvedTop, validated, nil
}

func splitDirCreationAnchor(targetDir string) (string, []string, error) {
	cleaned := filepath.Clean(targetDir)
	var missing []string
	cur := cleaned
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if fsutil.IsInfoSymlinkOrJunction(info) {
				return "", nil, newHooksError("refusing symlink or junction directory %q", prescreens.RedactSecretsInText(cur))
			}
			if !info.IsDir() {
				return "", nil, newHooksError("path %q is not a directory", prescreens.RedactSecretsInText(cur))
			}
			slices.Reverse(missing)
			return cur, missing, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", nil, wrapHooksError(err, "unable to inspect directory %q: %s", prescreens.RedactSecretsInText(cur), prescreens.RedactSecretsInText(err.Error()))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil, newHooksError("unable to locate existing ancestor directory for %q", prescreens.RedactSecretsInText(targetDir))
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

func ensureHooksDirRoot(gitToplevel, hooksDir string) (*os.Root, string, error) {
	if fsutil.IsWithinRoot(gitToplevel, hooksDir) {
		rel, err := filepath.Rel(gitToplevel, hooksDir)
		if err != nil {
			return nil, "", wrapHooksError(err, "unable to compute relative hooks path: %s", prescreens.RedactSecretsInText(err.Error()))
		}
		var segs []string
		if rel != "." && rel != "" {
			if runtime.GOOS == "windows" {
				segs = fsutil.SplitRawSegments(rel)
			} else {
				segs = fsutil.SplitRawSegmentsOS(rel)
			}
		}
		rootHandle, resolvedDir, err := fsutil.EnsureVerifiedSegmentsInRoot(gitToplevel, segs, 0o755)
		if err != nil {
			return nil, "", wrapHooksError(err, "unable to prepare git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(err.Error()))
		}
		return rootHandle, resolvedDir, nil
	}

	anchor, segs, err := splitDirCreationAnchor(hooksDir)
	if err != nil {
		return nil, "", err
	}
	rootHandle, resolvedDir, err := fsutil.EnsureVerifiedSegmentsInRoot(anchor, segs, 0o755)
	if err != nil {
		return nil, "", wrapHooksError(err, "unable to prepare git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(err.Error()))
	}
	return rootHandle, resolvedDir, nil
}

func inspectHookInRoot(hooksRoot *os.Root, hooksDir, hookName string) (status string, err error) {
	fullPath := filepath.Join(hooksDir, hookName)
	info, statErr := hooksRoot.Lstat(hookName)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return HookStatusMissing, nil
		}
		return "", wrapHooksError(statErr, "unable to inspect hook %q: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(statErr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", newHooksError("refusing symlink or non-regular git hook file %q", prescreens.RedactSecretsInText(fullPath))
	}
	raw, readErr := fsutil.ReadRegularUTF8InOpenRoot(hooksRoot, hookName, fullPath, maxHookFileBytes)
	if readErr != nil {
		if errors.Is(readErr, fsutil.ErrInvalidUTF8) || errors.Is(readErr, fsutil.ErrFileTooLarge) {
			return HookStatusCustomExisting, nil
		}
		return "", wrapHooksError(readErr, "unable to read hook %q: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(readErr.Error()))
	}
	if strings.Contains(raw, ManagedHookMarker) {
		return HookStatusInstalled, nil
	}
	return HookStatusCustomExisting, nil
}

// InstallGitHooks installs StewardKit-managed Git hooks (pre-commit, pre-push,
// commit-msg or a validated subset) into the repository's resolved hooks
// directory using verified os.Root containment and atomic writes. Rejects
// config.ModeExcluded fail-closed and refuses to overwrite custom hooks unless
// opts.Force is true.
func InstallGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookInstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newHooksError("directory is excluded by user config (projectless.exclude_paths)")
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
		return nil, newHooksError("directory is excluded by user config (projectless.exclude_paths)")
	}

	targets, err := resolveTargetHooks(opts.Hooks)
	if err != nil {
		return nil, err
	}

	gitTop, hooksDir, err := resolveGitHooksDir(ctx, repoRoot)
	if err != nil {
		return nil, err
	}

	hooksRoot, resolvedHooksDir, err := ensureHooksDirRoot(gitTop, hooksDir)
	if err != nil {
		return nil, err
	}
	defer hooksRoot.Close()

	// Pre-validate all target hooks before mutating any file so a conflict never
	// leaves the hooks directory partially installed.
	warnings := []string{}
	for _, hookName := range targets {
		status, ierr := inspectHookInRoot(hooksRoot, resolvedHooksDir, hookName)
		if ierr != nil {
			return nil, ierr
		}
		if status == HookStatusCustomExisting {
			if !opts.Force {
				return nil, newHooksError(
					"existing custom git hook %q at %s would be overwritten; re-run with --force to replace it",
					prescreens.RedactSecretsInText(hookName),
					prescreens.RedactSecretsInText(filepath.Join(resolvedHooksDir, hookName)),
				)
			}
			warnings = append(warnings, fmt.Sprintf("overwrote existing custom git hook %s (--force)", hookName))
		}
	}

	installed := make([]string, 0, len(targets))
	for _, hookName := range targets {
		script := renderManagedHookScript(hookName)
		if werr := fsutil.WriteFileAtomicInRoot(resolvedHooksDir, hookName, []byte(script), 0o755); werr != nil {
			return nil, wrapHooksError(
				werr,
				"unable to write git hook %q: %s",
				prescreens.RedactSecretsInText(hookName),
				prescreens.RedactSecretsInText(werr.Error()),
			)
		}
		installed = append(installed, hookName)
	}

	return &HookInstallResult{
		OK:          true,
		Mode:        cfg.Mode,
		HooksDir:    resolvedHooksDir,
		Installed:   installed,
		Skipped:     []string{},
		Uninstalled: []string{},
		Warnings:    warnings,
	}, nil
}

// UninstallGitHooks removes ONLY StewardKit-managed Git hooks (identified by
// ManagedHookMarker) from the repository's hooks directory via os.Root.Remove.
// Custom user hooks are preserved intact and recorded in Skipped with warnings.
// Rejects config.ModeExcluded fail-closed.
func UninstallGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookInstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return nil, newHooksError("directory is excluded by user config (projectless.exclude_paths)")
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
		return nil, newHooksError("directory is excluded by user config (projectless.exclude_paths)")
	}

	targets, err := resolveTargetHooks(opts.Hooks)
	if err != nil {
		return nil, err
	}

	_, hooksDir, err := resolveGitHooksDir(ctx, repoRoot)
	if err != nil {
		return nil, err
	}

	hooksRoot, openErr := fsutil.OpenVerifiedDirRoot(hooksDir)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return &HookInstallResult{
				OK:          true,
				Mode:        cfg.Mode,
				HooksDir:    hooksDir,
				Installed:   []string{},
				Skipped:     []string{},
				Uninstalled: []string{},
				Warnings:    []string{},
			}, nil
		}
		return nil, wrapHooksError(openErr, "unable to open git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(openErr.Error()))
	}
	defer hooksRoot.Close()

	uninstalled := []string{}
	skipped := []string{}
	warnings := []string{}

	for _, hookName := range targets {
		status, ierr := inspectHookInRoot(hooksRoot, hooksDir, hookName)
		if ierr != nil {
			return nil, ierr
		}
		switch status {
		case HookStatusMissing:
			continue
		case HookStatusCustomExisting:
			skipped = append(skipped, hookName)
			warnings = append(warnings, fmt.Sprintf("preserved custom non-StewardKit git hook %s", hookName))
		case HookStatusInstalled:
			if rmErr := hooksRoot.Remove(hookName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return nil, wrapHooksError(
					rmErr,
					"unable to remove git hook %q: %s",
					prescreens.RedactSecretsInText(hookName),
					prescreens.RedactSecretsInText(rmErr.Error()),
				)
			}
			uninstalled = append(uninstalled, hookName)
		}
	}

	return &HookInstallResult{
		OK:          true,
		Mode:        cfg.Mode,
		HooksDir:    hooksDir,
		Installed:   []string{},
		Skipped:     skipped,
		Uninstalled: uninstalled,
		Warnings:    warnings,
	}, nil
}

// StatusGitHooks inspects each managed Git hook in the repository's hooks
// directory and classifies it as installed, custom_existing, or missing.
// Honors config.ModeExcluded zero-footprint exclusion without touching disk.
func StatusGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookStatusResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Config != nil && opts.Config.Mode == config.ModeExcluded {
		return &HookStatusResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Entries: []HookStatusEntry{},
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
		return &HookStatusResult{
			OK:      true,
			Mode:    config.ModeExcluded,
			Entries: []HookStatusEntry{},
		}, nil
	}

	targets, err := resolveTargetHooks(opts.Hooks)
	if err != nil {
		return nil, err
	}

	_, hooksDir, err := resolveGitHooksDir(ctx, repoRoot)
	if err != nil {
		return nil, err
	}

	entries := make([]HookStatusEntry, 0, len(targets))
	hooksRoot, openErr := fsutil.OpenVerifiedDirRoot(hooksDir)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			for _, hookName := range targets {
				entries = append(entries, HookStatusEntry{
					Name:   hookName,
					Status: HookStatusMissing,
					Path:   filepath.Join(hooksDir, hookName),
				})
			}
			return &HookStatusResult{
				OK:       true,
				Mode:     cfg.Mode,
				HooksDir: hooksDir,
				Entries:  entries,
			}, nil
		}
		return nil, wrapHooksError(openErr, "unable to open git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(openErr.Error()))
	}
	defer hooksRoot.Close()

	for _, hookName := range targets {
		status, ierr := inspectHookInRoot(hooksRoot, hooksDir, hookName)
		if ierr != nil {
			return nil, ierr
		}
		entries = append(entries, HookStatusEntry{
			Name:   hookName,
			Status: status,
			Path:   filepath.Join(hooksDir, hookName),
		})
	}

	return &HookStatusResult{
		OK:       true,
		Mode:     cfg.Mode,
		HooksDir: hooksDir,
		Entries:  entries,
	}, nil
}
