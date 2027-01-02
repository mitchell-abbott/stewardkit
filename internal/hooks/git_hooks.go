package hooks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/gitutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/prescreens"
)

func defaultGlobalConfig() *config.Config {
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		return &config.Config{Mode: config.ModeGlobal}
	}
	cfg.Mode = config.ModeGlobal
	return cfg
}

func prepareHookConfig(
	ctx context.Context,
	repoRoot string,
	provided *config.Config,
	resolveOpts config.ResolveOptions,
	skipGitContext bool,
) (context.Context, *config.Config, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if provided != nil && provided.Mode == config.ModeExcluded {
		return ctx, provided, true, nil
	}
	if err := ctx.Err(); err != nil {
		return ctx, nil, false, err
	}
	if provided != nil {
		return ctx, provided, false, nil
	}
	cfg, err := config.Load(ctx, repoRoot, config.LoadOptions{
		SkipGitContext: skipGitContext,
		HomeDir:        resolveOpts.HomeDir,
		Env:            resolveOpts.Env,
		Platform:       resolveOpts.Platform,
	})
	if err != nil {
		return ctx, nil, false, err
	}
	if cfg.Mode == config.ModeExcluded {
		return ctx, cfg, true, nil
	}
	return ctx, cfg, false, nil
}

func prepareMutatingHookConfig(
	ctx context.Context,
	repoRoot string,
	provided *config.Config,
	resolveOpts config.ResolveOptions,
	skipGitContext bool,
) (context.Context, *config.Config, error) {
	ctx, cfg, excluded, err := prepareHookConfig(ctx, repoRoot, provided, resolveOpts, skipGitContext)
	if err != nil {
		return ctx, nil, err
	}
	if excluded {
		return ctx, nil, newHooksError("directory is excluded by user config (projectless.exclude_paths)")
	}
	return ctx, cfg, nil
}

func resolveHookRepoRoot(repoRoot string, env map[string]string, platform string) (string, error) {
	expandedRepo, err := config.ExpandUserWithEnv(repoRoot, env, platform)
	if err != nil {
		return "", wrapHooksError(err, "unable to expand repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	absRepo, err := filepath.Abs(expandedRepo)
	if err != nil {
		return "", wrapHooksError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	resolvedRepo, err := fsutil.ResolveExistingPrefix(absRepo)
	if err != nil {
		return "", wrapHooksError(err, "unable to resolve repository root: %s", prescreens.RedactSecretsInText(err.Error()))
	}
	return resolvedRepo, nil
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

func normalizeAndValidateHookBinPath(raw, platform string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxHookBinPathBytes {
		return "", newHooksError("invalid --bin path: exceeds %d bytes", maxHookBinPathBytes)
	}
	for _, b := range []byte(trimmed) {
		if b == 0 || b == '\r' || b == '\n' || b < 0x20 || b == 0x7f {
			return "", newHooksError(
				"invalid --bin path %q: control characters and newlines are not permitted",
				prescreens.RedactSecretsInText(trimmed),
			)
		}
	}
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = runtime.GOOS
	}
	if p == "windows" || p == "win32" {
		trimmed = strings.ReplaceAll(trimmed, "\\", "/")
	}
	return trimmed, nil
}

func escapePOSIXSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func renderManagedHookScript(hookName string) string {
	return renderManagedHookScriptWithBin(hookName, "")
}

func renderManagedHookScriptWithBin(hookName, binPath string) string {
	if binPath == "" {
		return fmt.Sprintf("#!/bin/sh\n%s v1 (%s)\nexec maldrek hooks run %s -- \"$@\"\n", ManagedHookMarker, hookName, hookName)
	}
	escaped := escapePOSIXSingleQuoted(binPath)
	return fmt.Sprintf(
		"#!/bin/sh\n%s v1 (%s)\nif [ -x %s ]; then\n  exec %s hooks run %s -- \"$@\"\nfi\nexec maldrek hooks run %s -- \"$@\"\n",
		ManagedHookMarker,
		hookName,
		escaped,
		escaped,
		hookName,
		hookName,
	)
}

func resolveGitHooksDir(ctx context.Context, repoRoot string, env map[string]string, platform string) (gitToplevel, hooksDir string, err error) {
	resolvedRepo, err := resolveHookRepoRoot(repoRoot, env, platform)
	if err != nil {
		return "", "", err
	}

	topRaw, err := gitutil.RepoRoot(ctx, resolvedRepo)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to locate git repository root: %s", prescreens.SanitizeSubprocessErrorText(err.Error()))
	}
	resolvedTop, err := fsutil.ResolveExistingPrefix(topRaw)
	if err != nil {
		return "", "", wrapHooksError(err, "unable to resolve git repository toplevel: %s", prescreens.RedactSecretsInText(err.Error()))
	}

	// Respect git config core.hooksPath when configured (including relative paths like ../shared-hooks).
	cfgRes, cfgErr := gitutil.RunGit(ctx, resolvedTop, "config", "--get", "core.hooksPath")
	if cfgErr != nil {
		if ctx.Err() != nil || cfgRes.ExitCode < 0 || errors.Is(cfgErr, exec.ErrNotFound) || errors.Is(cfgErr, gitutil.ErrOutputTooLarge) {
			return "", "", wrapHooksError(
				cfgErr,
				"unable to read git core.hooksPath: %s",
				gitutil.FormatGitErrDetail(cfgErr, cfgRes.Stderr),
			)
		}
	} else {
		rawHooksPath := strings.TrimSpace(cfgRes.Stdout)
		if rawHooksPath != "" {
			expandedHooks, expErr := config.ExpandUserWithEnv(rawHooksPath, env, platform)
			if expErr != nil {
				return "", "", wrapHooksError(expErr, "unable to expand core.hooksPath: %s", prescreens.RedactSecretsInText(expErr.Error()))
			}
			var candidate string
			if !fsutil.IsAnchoredPath(rawHooksPath) && !fsutil.IsAnchoredPath(expandedHooks) {
				candidate = filepath.Clean(filepath.Join(resolvedTop, expandedHooks))
			} else {
				absHooks, aerr := filepath.Abs(expandedHooks)
				if aerr != nil {
					return "", "", wrapHooksError(aerr, "invalid core.hooksPath %q: %s", prescreens.RedactSecretsInText(rawHooksPath), prescreens.RedactSecretsInText(aerr.Error()))
				}
				candidate = filepath.Clean(absHooks)
			}
			return resolvedTop, candidate, nil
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
		candidate = filepath.Join(resolvedTop, candidate)
	}
	return resolvedTop, filepath.Clean(candidate), nil
}

func inspectHookFile(hooksDir, hookName string) (status string, err error) {
	fullPath := filepath.Join(hooksDir, hookName)
	info, statErr := os.Lstat(fullPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return HookStatusMissing, nil
		}
		return "", wrapHooksError(statErr, "unable to inspect hook %q: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(statErr.Error()))
	}
	if fsutil.IsInfoSymlinkOrJunction(info) || !info.Mode().IsRegular() {
		return "", newHooksError("refusing symlink or non-regular git hook file %q", prescreens.RedactSecretsInText(fullPath))
	}
	raw, readErr := fsutil.ReadRegularUTF8Bounded(fullPath, maxHookFileBytes)
	if readErr != nil {
		if errors.Is(readErr, fsutil.ErrInvalidUTF8) || errors.Is(readErr, fsutil.ErrFileTooLarge) {
			return HookStatusCustomExisting, nil
		}
		return "", wrapHooksError(readErr, "unable to read hook %q: %s", prescreens.RedactSecretsInText(fullPath), prescreens.RedactSecretsInText(readErr.Error()))
	}
	if strings.Contains(raw, ManagedHookMarker) {
		return HookStatusInstalled, nil
	}
	if strings.Contains(raw, LegacyManagedHookMarker) {
		return HookStatusLegacy, nil
	}
	return HookStatusCustomExisting, nil
}

// InstallGitHooks installs Maldrek-managed Git hooks (pre-commit, pre-push,
// commit-msg or a validated subset) into the repository's resolved hooks
// directory using atomic writes. Rejects config.ModeExcluded fail-closed and
// refuses to overwrite custom hooks unless opts.Force is true.
func InstallGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookInstallResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, err := prepareMutatingHookConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}

	targets, err := resolveTargetHooks(opts.Hooks)
	if err != nil {
		return nil, err
	}

	binPath, err := normalizeAndValidateHookBinPath(opts.BinPath, opts.Platform)
	if err != nil {
		return nil, err
	}

	_, hooksDir, err := resolveGitHooksDir(ctx, repoRoot, opts.Env, opts.Platform)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return nil, wrapHooksError(err, "unable to prepare git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(err.Error()))
	}

	// Pre-validate all target hooks before mutating any file so a conflict never
	// leaves the hooks directory partially installed.
	warnings := []string{}
	for _, hookName := range targets {
		status, ierr := inspectHookFile(hooksDir, hookName)
		if ierr != nil {
			return nil, ierr
		}
		if status == HookStatusCustomExisting {
			if !opts.Force {
				return nil, newHooksError(
					"existing custom git hook %q at %s would be overwritten; re-run with --force to replace it",
					prescreens.RedactSecretsInText(hookName),
					prescreens.RedactSecretsInText(filepath.Join(hooksDir, hookName)),
				)
			}
			warnings = append(warnings, fmt.Sprintf("overwrote existing custom git hook %s (--force)", hookName))
		}
	}

	installed := make([]string, 0, len(targets))
	for _, hookName := range targets {
		script := renderManagedHookScriptWithBin(hookName, binPath)
		fullPath := filepath.Join(hooksDir, hookName)
		if werr := fsutil.WriteFileAtomic(fullPath, []byte(script), 0o755); werr != nil {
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
		HooksDir:    hooksDir,
		BinPath:     binPath,
		Installed:   installed,
		Skipped:     []string{},
		Uninstalled: []string{},
		Warnings:    warnings,
	}, nil
}

// UninstallGitHooks removes ONLY Maldrek-managed Git hooks (identified by
// ManagedHookMarker or LegacyManagedHookMarker) from the repository's hooks directory. Custom user hooks
// are preserved intact and recorded in Skipped with warnings. Rejects
// config.ModeExcluded fail-closed.
func UninstallGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookInstallResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, err := prepareMutatingHookConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}

	targets, err := resolveTargetHooks(opts.Hooks)
	if err != nil {
		return nil, err
	}

	_, hooksDir, err := resolveGitHooksDir(ctx, repoRoot, opts.Env, opts.Platform)
	if err != nil {
		return nil, err
	}

	if _, statErr := os.Stat(hooksDir); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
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
		return nil, wrapHooksError(statErr, "unable to inspect git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(statErr.Error()))
	}

	uninstalled := []string{}
	skipped := []string{}
	warnings := []string{}

	for _, hookName := range targets {
		status, ierr := inspectHookFile(hooksDir, hookName)
		if ierr != nil {
			return nil, ierr
		}
		switch status {
		case HookStatusMissing:
			continue
		case HookStatusCustomExisting:
			skipped = append(skipped, hookName)
			warnings = append(warnings, fmt.Sprintf("preserved custom non-Maldrek git hook %s", hookName))
		case HookStatusInstalled, HookStatusLegacy:
			if rmErr := os.Remove(filepath.Join(hooksDir, hookName)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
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
// directory and classifies it as installed, legacy, custom_existing, or missing.
// Honors config.ModeExcluded zero-footprint exclusion without touching disk.
func StatusGitHooks(ctx context.Context, repoRoot string, opts GitHookOptions) (*HookStatusResult, error) {
	resolveOpts := config.ResolveOptions{
		HomeDir:  opts.HomeDir,
		Env:      opts.Env,
		Platform: opts.Platform,
	}
	ctx, cfg, excluded, err := prepareHookConfig(ctx, repoRoot, opts.Config, resolveOpts, true)
	if err != nil {
		return nil, err
	}
	if excluded {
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

	_, hooksDir, err := resolveGitHooksDir(ctx, repoRoot, opts.Env, opts.Platform)
	if err != nil {
		return nil, err
	}

	entries := make([]HookStatusEntry, 0, len(targets))
	if _, statErr := os.Stat(hooksDir); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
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
		return nil, wrapHooksError(statErr, "unable to inspect git hooks directory %q: %s", prescreens.RedactSecretsInText(hooksDir), prescreens.RedactSecretsInText(statErr.Error()))
	}

	for _, hookName := range targets {
		status, ierr := inspectHookFile(hooksDir, hookName)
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
