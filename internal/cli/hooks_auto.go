package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

type initHookActionJSON struct {
	Scope   string `json:"scope"` // "git" or "harness"
	Harness string `json:"harness,omitempty"`
	Target  string `json:"target"`
	Action  string `json:"action"`
	Detail  string `json:"detail"`
}

func newInitHookAction(scope, harness, target, action, detail string) initHookActionJSON {
	return initHookActionJSON{
		Scope:   prescreens.RedactSecretsInText(scope),
		Harness: prescreens.RedactSecretsInText(harness),
		Target:  prescreens.RedactSecretsInText(target),
		Action:  prescreens.RedactSecretsInText(action),
		Detail:  prescreens.RedactSecretsInText(detail),
	}
}

// applyHarnessHooks evaluates or installs lifecycle hooks for a single canonical
// harness, driven strictly from the canonical hooks capability registry.
func applyHarnessHooks(
	ctx context.Context,
	harnessID string,
	userLevel bool,
	repoRoot string,
	homeDir string,
	cfg *config.Config,
	dryRun bool,
) (action, target, detail string, err error) {
	capEntry, ok := hooks.LookupHarnessHookCapability(harnessID)
	if !ok || capEntry.Status != hooks.HarnessHookSupported {
		rationale := strings.TrimSpace(capEntry.Rationale)
		if rationale == "" {
			rationale = "no declarative lifecycle hook support"
		}
		return "skip", harnessID, "not applicable: " + prescreens.RedactSecretsInText(rationale), nil
	}

	if userLevel && strings.TrimSpace(capEntry.UserPathRel) == "" {
		return "skip", harnessID, "repo-level hooks only (configured by 'stewardkit init')", nil
	}
	if !userLevel && strings.TrimSpace(capEntry.RepoPathRel) == "" {
		return "skip", harnessID, "user-level hooks only (configured by 'stewardkit install-global')", nil
	}

	opts := hooks.HarnessHookOptions{
		Harness:   harnessID,
		UserLevel: userLevel,
		HomeDir:   homeDir,
		Config:    cfg,
	}

	if dryRun {
		res, cerr := hooks.CheckHarnessHooks(ctx, repoRoot, opts)
		if cerr != nil {
			return "", "", "", cerr
		}
		targetPath := prescreens.RedactSecretsInText(res.SettingsPath)
		switch res.Action {
		case hooks.HarnessActionUpToDate:
			return "unchanged", targetPath, "hooks up to date", nil
		case hooks.HarnessActionExcluded:
			return "skip", targetPath, "excluded by user config", nil
		default:
			return "install", targetPath, "events: " + prescreens.RedactSecretsInText(strings.Join(capEntry.Events, ", ")), nil
		}
	}

	res, ierr := hooks.InstallHarnessHooks(ctx, repoRoot, opts)
	if ierr != nil {
		return "", "", "", ierr
	}
	targetPath := prescreens.RedactSecretsInText(res.SettingsPath)
	act := prescreens.RedactSecretsInText(res.Action)
	if act == hooks.HarnessActionExcluded {
		return "skip", targetPath, "excluded by user config", nil
	}
	events := res.Events
	if len(events) == 0 {
		events = capEntry.Events
	}
	return act, targetPath, "events: " + prescreens.RedactSecretsInText(strings.Join(events, ", ")), nil
}

// installGlobalUserHooks installs (or previews under dryRun) user-level harness
// lifecycle hooks for every unique harness targeted by `stewardkit install-global`.
func installGlobalUserHooks(
	ctx context.Context,
	actions []installer.InstallAction,
	homeDir string,
	dryRun bool,
) ([]installer.InstallAction, error) {
	seen := make(map[string]bool, len(actions))
	ordered := make([]string, 0, len(actions))
	for _, act := range actions {
		h := strings.ToLower(strings.TrimSpace(act.Harness))
		if h == "" || h == "auto" || seen[h] {
			continue
		}
		seen[h] = true
		ordered = append(ordered, h)
	}
	if len(ordered) == 0 {
		return nil, nil
	}

	out := make([]installer.InstallAction, 0, len(ordered))
	for _, h := range ordered {
		act, target, detail, err := applyHarnessHooks(ctx, h, true, "", homeDir, nil, dryRun)
		if err != nil {
			return nil, err
		}
		out = append(out, installer.InstallAction{
			Harness: prescreens.RedactSecretsInText(h),
			Action:  "hooks:" + prescreens.RedactSecretsInText(act),
			Target:  prescreens.RedactSecretsInText(target),
			Detail:  prescreens.RedactSecretsInText(detail),
		})
	}
	return out, nil
}

// installInitRepoHooks installs (or previews under dryRun) native Git hooks and
// repo-level harness lifecycle hooks during `stewardkit init`.
func installInitRepoHooks(
	ctx context.Context,
	repo string,
	explicitHarnesses []string,
	hasExplicitHarnesses bool,
	dryRun bool,
) (hookActions []initHookActionJSON, warnings []string, errs []string) {
	hookActions = []initHookActionJSON{}

	// Load project config without ambient local/user config so `stewardkit init`
	// stays deterministic and sandbox-safe (matching installer.InitRepo/SyncRepo).
	var projCfg *config.Config
	if loaded, lerr := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true}); lerr == nil && loaded != nil {
		projCfg = loaded
	} else {
		projCfg = &config.Config{Mode: config.ModeProject, Profile: "standard"}
	}
	if projCfg.Mode != config.ModeProject {
		projCfg.Mode = config.ModeProject
	}

	// A. Native Git hooks (pre-commit, pre-push, commit-msg).
	if gitutil.FindGitRootPureFS(repo) == "" {
		hookActions = append(hookActions, newInitHookAction("git", "", "git-hooks", "skipped", "not a git repository"))
	} else {
		st, err := hooks.StatusGitHooks(ctx, repo, hooks.GitHookOptions{Config: projCfg})
		if err != nil {
			errs = append(errs, prescreens.RedactSecretsInText(fmt.Sprintf("git hooks: %v", err)))
		} else if st.Mode == config.ModeExcluded {
			hookActions = append(hookActions, newInitHookAction("git", "", "git-hooks", "skipped", "excluded by user config"))
		} else {
			var upToDate []string
			var missing []string
			for _, entry := range st.Entries {
				switch entry.Status {
				case hooks.HookStatusCustomExisting:
					detail := "custom hook exists (run 'stewardkit hooks install --force' to overwrite)"
					hookActions = append(hookActions, newInitHookAction("git", "", entry.Name, "skipped", detail))
					warnings = append(warnings, prescreens.RedactSecretsInText(fmt.Sprintf("git hook %s: %s", entry.Name, detail)))
				case hooks.HookStatusInstalled:
					upToDate = append(upToDate, entry.Name)
				case hooks.HookStatusMissing:
					missing = append(missing, entry.Name)
				}
			}
			if len(upToDate) > 0 {
				hookActions = append(hookActions, newInitHookAction("git", "", "git-hooks", "up_to_date", strings.Join(upToDate, ", ")))
			}
			if len(missing) > 0 {
				if dryRun {
					hookActions = append(hookActions, newInitHookAction("git", "", "git-hooks", "install", strings.Join(missing, ", ")))
				} else {
					res, ierr := hooks.InstallGitHooks(ctx, repo, hooks.GitHookOptions{
						Hooks:  missing,
						Force:  false,
						Config: projCfg,
					})
					if ierr != nil {
						errs = append(errs, prescreens.RedactSecretsInText(fmt.Sprintf("git hooks: %v", ierr)))
					} else if len(res.Installed) > 0 {
						hookActions = append(hookActions, newInitHookAction("git", "", "git-hooks", "installed", strings.Join(res.Installed, ", ")))
					}
				}
			}
		}
	}

	// B. Repo-level harness lifecycle hooks (explicit subset or detected global harnesses).
	var targetHarnesses []string
	useExplicit := hasExplicitHarnesses && !slices.ContainsFunc(explicitHarnesses, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), config.HarnessesAll)
	})
	if useExplicit {
		norm, nerr := installer.NormalizeHarnesses(explicitHarnesses)
		if nerr != nil {
			errs = append(errs, prescreens.RedactSecretsInText(fmt.Sprintf("harness hooks: %v", nerr)))
		} else {
			targetHarnesses = norm
		}
	} else {
		detected, derr := harnesses.DetectGlobalHarnesses(config.ResolveOptions{})
		if derr != nil {
			warnings = append(warnings, prescreens.RedactSecretsInText(fmt.Sprintf("unable to auto-detect global harnesses for repo hooks: %v", derr)))
		} else {
			targetHarnesses = detected
		}
	}

	for _, h := range targetHarnesses {
		act, target, detail, err := applyHarnessHooks(ctx, h, false, repo, "", projCfg, dryRun)
		if err != nil {
			errs = append(errs, prescreens.RedactSecretsInText(fmt.Sprintf("harness hooks (%s): %v", h, err)))
			continue
		}
		if act == "skip" {
			act = "skipped"
		}
		hookActions = append(hookActions, newInitHookAction("harness", h, target, act, detail))
	}

	return hookActions, warnings, errs
}
