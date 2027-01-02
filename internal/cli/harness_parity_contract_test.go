package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/mitchell-abbott/maldrek/v3/internal/checks"
	"github.com/mitchell-abbott/maldrek/v3/internal/config"
	"github.com/mitchell-abbott/maldrek/v3/internal/detect"
	"github.com/mitchell-abbott/maldrek/v3/internal/doctor"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/hooks"
	"github.com/mitchell-abbott/maldrek/v3/internal/installer"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
)

// TestUniversalHarnessParityContract is the permanent CI-blocking repo-wide
// contract pinning 1:1 parity across all 17 canonical coding harnesses in every
// StewardKit subsystem (registry, global paths, detection, global install/doctor,
// repo sync/canonical rules, skills discovery, runtime hooks, CLI help/flags,
// and an AST lock banning unlinked hardcoded harness lists in production code).
func TestUniversalHarnessParityContract(t *testing.T) {
	t.Parallel()

	specs := harnesses.AllSpecs()
	canonIDs := harnesses.CanonicalIDs()
	if len(specs) != 17 {
		t.Fatalf("harnesses.AllSpecs() = %d, want 17", len(specs))
	}
	if len(canonIDs) != 17 {
		t.Fatalf("harnesses.CanonicalIDs() = %d, want 17", len(canonIDs))
	}

	assertExactOrder := func(t *testing.T, label string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s mismatch:\ngot:  %v\nwant: %v", label, got, want)
		}
	}

	t.Run("registry_parity", func(t *testing.T) {
		t.Parallel()
		assertExactOrder(t, "config.ValidHarnesses", config.ValidHarnesses, canonIDs)

		candidates := harnesses.AllRepoRuleCandidates()
		seen := make(map[string]bool, len(specs))
		for i, spec := range specs {
			if spec.ID != canonIDs[i] {
				t.Errorf("specs[%d].ID = %q, want %q", i, spec.ID, canonIDs[i])
			}
			if seen[spec.ID] {
				t.Errorf("duplicate canonical harness ID %q", spec.ID)
			}
			seen[spec.ID] = true

			if strings.TrimSpace(spec.DisplayName) == "" {
				t.Errorf("harness %q has empty DisplayName", spec.ID)
			}
			if spec.GlobalKind != harnesses.GlobalKindPlugin && spec.GlobalKind != harnesses.GlobalKindSkills {
				t.Errorf("harness %q has invalid GlobalKind %q", spec.ID, spec.GlobalKind)
			}
			if strings.TrimSpace(spec.GlobalDirRel) == "" {
				t.Errorf("harness %q has empty GlobalDirRel", spec.ID)
			}
			if len(spec.RepoTargets) == 0 {
				t.Errorf("harness %q has empty RepoTargets", spec.ID)
			}
			for _, rt := range spec.RepoTargets {
				if !slices.Contains(candidates, rt.RelPath) {
					t.Errorf("harness %q RepoTarget %q missing from AllRepoRuleCandidates()", spec.ID, rt.RelPath)
				}
			}
			for _, extra := range spec.ExtraRepoRuleRels {
				if !slices.Contains(candidates, extra) {
					t.Errorf("harness %q ExtraRepoRuleRels %q missing from AllRepoRuleCandidates()", spec.ID, extra)
				}
			}
			looked, ok := harnesses.Lookup(spec.ID)
			if !ok {
				t.Errorf("harnesses.Lookup(%q) returned ok=false", spec.ID)
			} else if looked.ID != spec.ID || looked.DisplayName != spec.DisplayName {
				t.Errorf("harnesses.Lookup(%q) = %+v, want %+v", spec.ID, looked, spec)
			}
		}
	})

	t.Run("global_paths_and_detection", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		pathHome := t.TempDir()
		for _, plat := range []string{"darwin", "linux", "windows"} {
			for _, spec := range specs {
				paths, err := harnesses.ResolveSpecPaths(spec, config.ResolveOptions{
					HomeDir:  pathHome,
					Platform: plat,
					Env:      map[string]string{},
				})
				if err != nil {
					t.Errorf("ResolveSpecPaths(%q, %q) error: %v", spec.ID, plat, err)
					continue
				}
				if strings.TrimSpace(paths.GlobalDir) == "" {
					t.Errorf("ResolveSpecPaths(%q, %q) returned empty GlobalDir", spec.ID, plat)
				}
				if len(paths.SpecialistSkillDirs) == 0 {
					t.Errorf("ResolveSpecPaths(%q, %q) returned empty SpecialistSkillDirs", spec.ID, plat)
				}
			}
		}

		// Verify live global & repo detection across every one of the 17 harnesses.
		for _, spec := range specs {
			spec := spec
			t.Run(spec.ID, func(t *testing.T) {
				t.Parallel()
				home := t.TempDir()
				repo := t.TempDir()
				resolveOpts := config.ResolveOptions{
					HomeDir:  home,
					Platform: runtime.GOOS,
					Env:      map[string]string{},
				}
				paths, err := harnesses.ResolveSpecPaths(spec, resolveOpts)
				if err != nil {
					t.Fatalf("ResolveSpecPaths(%q) failed: %v", spec.ID, err)
				}
				if err := os.MkdirAll(paths.GlobalDir, 0o755); err != nil {
					t.Fatalf("mkdir %s for %q: %v", paths.GlobalDir, spec.ID, err)
				}

				detectedGlobal, err := harnesses.DetectGlobalHarnesses(resolveOpts)
				if err != nil {
					t.Fatalf("DetectGlobalHarnesses(%q) failed: %v", spec.ID, err)
				}
				if !slices.Contains(detectedGlobal, spec.ID) {
					t.Errorf("DetectGlobalHarnesses did not detect %q (got %v)", spec.ID, detectedGlobal)
				}

				// Seed repo rule files (primary + extra) and verify DetectRepoOnboarding sees both global & repo signals.
				for _, rt := range spec.RepoTargets {
					full := filepath.Join(repo, filepath.FromSlash(rt.RelPath))
					if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
						t.Fatalf("mkdir repo target %q: %v", rt.RelPath, err)
					}
					if err := os.WriteFile(full, []byte("# rules\n"), 0o644); err != nil {
						t.Fatalf("write repo target %q: %v", rt.RelPath, err)
					}
				}
				for _, extra := range spec.ExtraRepoRuleRels {
					full := filepath.Join(repo, filepath.FromSlash(extra))
					if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
						t.Fatalf("mkdir extra rule %q: %v", extra, err)
					}
					if err := os.WriteFile(full, []byte("# extra rules\n"), 0o644); err != nil {
						t.Fatalf("write extra rule %q: %v", extra, err)
					}
				}

				rep, err := detect.DetectRepoOnboarding(ctx, repo, detect.Options{
					HomeDir:  home,
					Platform: runtime.GOOS,
					Env:      map[string]string{},
				})
				if err != nil {
					t.Fatalf("DetectRepoOnboarding(%q) failed: %v", spec.ID, err)
				}
				if !slices.Contains(rep.InstalledHarnesses, spec.ID) {
					t.Errorf("DetectRepoOnboarding(%q) InstalledHarnesses = %v, missing %q", spec.ID, rep.InstalledHarnesses, spec.ID)
				}
				foundRulePaths := make(map[string]bool, len(rep.ExistingRuleFiles))
				for _, rf := range rep.ExistingRuleFiles {
					foundRulePaths[rf.Path] = true
				}
				for _, rt := range spec.RepoTargets {
					if !foundRulePaths[rt.RelPath] {
						t.Errorf("DetectRepoOnboarding(%q) missed repo rule %q", spec.ID, rt.RelPath)
					}
				}
				for _, extra := range spec.ExtraRepoRuleRels {
					if !foundRulePaths[extra] {
						t.Errorf("DetectRepoOnboarding(%q) missed extra repo rule %q", spec.ID, extra)
					}
				}
			})
		}
	})

	t.Run("global_install_uninstall_and_doctor", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		findGlobalInstallCheck := func(rep *doctor.DoctorReport) (checks.CheckResult, bool) {
			for _, c := range rep.Checks {
				if c.Name == "global_install" {
					return c, true
				}
			}
			return checks.CheckResult{}, false
		}

		for _, spec := range specs {
			spec := spec
			t.Run(spec.ID, func(t *testing.T) {
				t.Parallel()
				home := t.TempDir()
				repo := t.TempDir()
				env := map[string]string{}

				actions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
					HomeDir:   home,
					Harnesses: []string{spec.ID},
					Mode:      "copy",
					Env:       env,
					Platform:  runtime.GOOS,
				})
				if err != nil {
					t.Fatalf("InstallGlobal(%q) failed: %v", spec.ID, err)
				}
				if len(actions) == 0 {
					t.Fatalf("InstallGlobal(%q) returned 0 actions", spec.ID)
				}

				docRep, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
					HomeDir:                 home,
					AllowMissingSpecialists: true,
					Env:                     env,
					Platform:                runtime.GOOS,
				})
				if err != nil {
					t.Fatalf("RunDoctor after InstallGlobal(%q) failed: %v", spec.ID, err)
				}
				giCheck, ok := findGlobalInstallCheck(docRep)
				if !ok {
					t.Fatalf("RunDoctor(%q) missing global_install check", spec.ID)
				}
				if giCheck.Status != checks.StatusPass {
					t.Errorf("RunDoctor(%q) global_install after fresh install = %s (%s), want PASS", spec.ID, giCheck.Status, giCheck.Detail)
				}

				// Mutate a managed file to verify doctor detects staleness for BOTH GlobalKindPlugin & GlobalKindSkills.
				paths, err := harnesses.ResolveSpecPaths(spec, config.ResolveOptions{
					HomeDir:  home,
					Platform: runtime.GOOS,
					Env:      env,
				})
				if err != nil {
					t.Fatalf("ResolveSpecPaths(%q) failed: %v", spec.ID, err)
				}
				var mutatePath string
				if spec.GlobalKind == harnesses.GlobalKindPlugin {
					mutatePath = filepath.Join(paths.GlobalDir, "hooks.json")
				} else {
					mutatePath = filepath.Join(paths.GlobalDir, "maldrek-init", "SKILL.md")
				}
				if err := os.WriteFile(mutatePath, []byte("drifted content\n"), 0o644); err != nil {
					t.Fatalf("mutate %s for %q: %v", mutatePath, spec.ID, err)
				}

				staleRep, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
					HomeDir:                 home,
					AllowMissingSpecialists: true,
					Env:                     env,
					Platform:                runtime.GOOS,
				})
				if err != nil {
					t.Fatalf("RunDoctor after mutate(%q) failed: %v", spec.ID, err)
				}
				staleCheck, ok := findGlobalInstallCheck(staleRep)
				if !ok {
					t.Fatalf("RunDoctor(%q) missing global_install check after mutate", spec.ID)
				}
				if staleCheck.Status != checks.StatusWarn {
					t.Errorf("RunDoctor(%q) global_install after mutate = %s (%s), want WARN", spec.ID, staleCheck.Status, staleCheck.Detail)
				}

				// Uninstall and confirm managed target is cleaned up.
				unActions, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
					HomeDir:   home,
					Harnesses: []string{spec.ID},
					Uninstall: true,
					Env:       env,
					Platform:  runtime.GOOS,
				})
				if err != nil {
					t.Fatalf("InstallGlobal uninstall(%q) failed: %v", spec.ID, err)
				}
				if len(unActions) == 0 {
					t.Errorf("InstallGlobal uninstall(%q) returned 0 actions", spec.ID)
				}
				if _, statErr := os.Stat(mutatePath); !os.IsNotExist(statErr) {
					t.Errorf("uninstall(%q) left managed file %s behind (err=%v)", spec.ID, mutatePath, statErr)
				}

				// Verify references/*.md copy, doctor drift detection, and clean uninstall via synthetic KitRoot.
				synthKit := t.TempDir()
				writeSynth := func(rel, data string) {
					t.Helper()
					full := filepath.Join(synthKit, filepath.FromSlash(rel))
					if mkErr := os.MkdirAll(filepath.Dir(full), 0o755); mkErr != nil {
						t.Fatalf("mkdir %s: %v", full, mkErr)
					}
					if wrErr := os.WriteFile(full, []byte(data), 0o644); wrErr != nil {
						t.Fatalf("write %s: %v", full, wrErr)
					}
				}
				writeSynth("plugin.json", `{"name":"maldrek","description":"Test kit"}`)
				writeSynth(".claude-plugin/plugin.json", `{"name":"maldrek","skills":"./skills"}`)
				writeSynth("rules/AGENTS.md", "# Rules\n")
				for _, sname := range installer.ManagedSkillNames {
					writeSynth("skills/"+sname+"/SKILL.md", "---\nname: "+sname+"\ndescription: Test skill\n---\n\n## When to use\nA.\n\n## Procedure\nB.\n\n## Pitfalls\nC.\n\n## Verification\nD.\n")
				}
				const refRelSub = "skills/maldrek-init/references/contract.md"
				writeSynth(refRelSub, "# Contract\nCanonical.\n")

				refHome := t.TempDir()
				if _, rErr := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
					KitRoot:   synthKit,
					HomeDir:   refHome,
					Harnesses: []string{spec.ID},
					Mode:      "copy",
					Env:       env,
					Platform:  runtime.GOOS,
				}); rErr != nil {
					t.Fatalf("InstallGlobal synthetic refs(%q): %v", spec.ID, rErr)
				}
				refPaths, rErr := harnesses.ResolveSpecPaths(spec, config.ResolveOptions{HomeDir: refHome, Platform: runtime.GOOS, Env: env})
				if rErr != nil {
					t.Fatalf("ResolveSpecPaths synthetic(%q): %v", spec.ID, rErr)
				}
				installedRef := filepath.Join(refPaths.GlobalDir, "maldrek-init", "references", "contract.md")
				if spec.GlobalKind == harnesses.GlobalKindPlugin {
					installedRef = filepath.Join(refPaths.GlobalDir, "skills", "maldrek-init", "references", "contract.md")
				}
				refBytes, readErr := os.ReadFile(installedRef)
				if readErr != nil || string(refBytes) != "# Contract\nCanonical.\n" {
					t.Fatalf("synthetic ref mismatch for %q (%s): bytes=%q err=%v", spec.ID, installedRef, refBytes, readErr)
				}
				if wErr := os.WriteFile(installedRef, []byte("# Contract\nMutated.\n"), 0o644); wErr != nil {
					t.Fatalf("mutate synthetic ref for %q: %v", spec.ID, wErr)
				}
				refStaleRep, dErr := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
					KitRoot:                 synthKit,
					HomeDir:                 refHome,
					AllowMissingSpecialists: true,
					Env:                     env,
					Platform:                runtime.GOOS,
				})
				if dErr != nil {
					t.Fatalf("RunDoctor synthetic refs(%q): %v", spec.ID, dErr)
				}
				refStaleCheck, ok := findGlobalInstallCheck(refStaleRep)
				if !ok || refStaleCheck.Status != checks.StatusWarn || !strings.Contains(refStaleCheck.Detail, "references/contract.md") {
					t.Errorf("synthetic ref drift for %q = %+v, want WARN mentioning references/contract.md", spec.ID, refStaleCheck)
				}
				if _, uErr := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
					KitRoot:   synthKit,
					HomeDir:   refHome,
					Harnesses: []string{spec.ID},
					Uninstall: true,
					Env:       env,
					Platform:  runtime.GOOS,
				}); uErr != nil {
					t.Fatalf("uninstall synthetic refs(%q): %v", spec.ID, uErr)
				}
				if _, statErr := os.Stat(installedRef); !os.IsNotExist(statErr) {
					t.Errorf("uninstall synthetic refs(%q) left %s behind (err=%v)", spec.ID, installedRef, statErr)
				}
			})
		}
	})

	t.Run("repo_sync_and_canonical_rules", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		for _, spec := range specs {
			spec := spec
			t.Run(spec.ID, func(t *testing.T) {
				t.Parallel()
				repo := t.TempDir()
				junieLegacy := ""
				if spec.ID == "junie" {
					junieLegacy = "junie_legacy_guidelines = true\n"
				}
				cfgTOML := fmt.Sprintf("[maldrek]\nschema_version = 1\nprofile = \"standard\"\nharnesses = [%q]\n%s", spec.ID, junieLegacy)
				if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(cfgTOML), 0o644); err != nil {
					t.Fatalf("write .maldrek.toml for %q: %v", spec.ID, err)
				}

				syncRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{})
				if err != nil {
					t.Fatalf("SyncRepo(%q) failed: %v", spec.ID, err)
				}
				if !syncRep.OK() {
					t.Fatalf("SyncRepo(%q) not OK: errors=%v results=%+v", spec.ID, syncRep.Errors, syncRep.Results)
				}
				for _, rt := range spec.RepoTargets {
					targetPath := filepath.Join(repo, filepath.FromSlash(rt.RelPath))
					if _, statErr := os.Stat(targetPath); statErr != nil {
						t.Errorf("SyncRepo(%q) did not create expected target %q: %v", spec.ID, rt.RelPath, statErr)
					}
				}

				checkRep, err := installer.SyncRepo(ctx, repo, installer.SyncOptions{Check: true})
				if err != nil {
					t.Fatalf("SyncRepo --check(%q) failed: %v", spec.ID, err)
				}
				if !checkRep.OK() || checkRep.HasDrift() {
					t.Errorf("SyncRepo --check(%q) unexpectedly drifted: %+v", spec.ID, checkRep.Results)
				}

				cfg, err := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
				if err != nil {
					t.Fatalf("config.Load(%q) failed: %v", spec.ID, err)
				}
				canonRes, err := installer.CheckCanonicalRules(ctx, repo, installer.CanonicalRulesOptions{Config: cfg})
				if err != nil {
					t.Fatalf("CheckCanonicalRules(%q) failed: %v", spec.ID, err)
				}
				if !canonRes.OK {
					t.Errorf("CheckCanonicalRules(%q) not OK: %+v", spec.ID, canonRes)
				}
			})
		}
	})

	t.Run("skills_discovery_and_promotion", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		for _, spec := range specs {
			spec := spec
			t.Run(spec.ID, func(t *testing.T) {
				t.Parallel()
				home := t.TempDir()
				env := map[string]string{}
				paths, err := harnesses.ResolveSpecPaths(spec, config.ResolveOptions{
					HomeDir:  home,
					Platform: runtime.GOOS,
					Env:      env,
				})
				if err != nil {
					t.Fatalf("ResolveSpecPaths(%q) failed: %v", spec.ID, err)
				}
				skillDir := filepath.Join(paths.SpecialistSkillDirs[0], "harness-parity-specialist")
				if err := os.MkdirAll(skillDir, 0o755); err != nil {
					t.Fatalf("mkdir skill dir for %q: %v", spec.ID, err)
				}
				skillBody := "---\nname: harness-parity-specialist\ndescription: \"Backend specialist for harness parity verification.\"\n---\n\n# Specialist\n"
				if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillBody), 0o644); err != nil {
					t.Fatalf("write SKILL.md for %q: %v", spec.ID, err)
				}

				inv, err := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
					HomeDir:   home,
					Harnesses: []string{spec.ID},
					Env:       env,
					Platform:  runtime.GOOS,
				})
				if err != nil {
					t.Fatalf("DiscoverSkills(%q) failed: %v", spec.ID, err)
				}
				if !slices.Contains(inv.HarnessesScanned, spec.ID) {
					t.Errorf("DiscoverSkills(%q) HarnessesScanned = %v, missing %q", spec.ID, inv.HarnessesScanned, spec.ID)
				}
				found := false
				for _, sk := range inv.Skills {
					if sk.Name == "harness-parity-specialist" && slices.Contains(sk.Harnesses, spec.ID) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("DiscoverSkills(%q) did not discover skill in %s (got %+v)", spec.ID, paths.SpecialistSkillDirs[0], inv.Skills)
				}
			})
		}

		// Verify nil Harnesses scans all 17 canonical harnesses in order.
		allInv, err := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
			HomeDir:  t.TempDir(),
			Env:      map[string]string{},
			Platform: runtime.GOOS,
		})
		if err != nil {
			t.Fatalf("DiscoverSkills(all) failed: %v", err)
		}
		assertExactOrder(t, "DiscoverSkills(all).HarnessesScanned", allInv.HarnessesScanned, canonIDs)

		// Verify PromoteTailoredSkill (Target: "global", DryRun: true) supports all 17 harnesses.
		promRepo := t.TempDir()
		promHome := t.TempDir()
		srcSkillPath := filepath.Join(promRepo, "SKILL.md")
		validTailored := strings.Join([]string{
			"---",
			"name: maldrek-tailored-backend",
			"description: \"Tailored backend specialist for harness promotion parity check across all canonical harnesses.\"",
			"tailored: true",
			"domain: backend",
			"maldrek_version: \"1.0.0\"",
			"stack_manifest_hash: \"0000000000000000000000000000000000000000000000000000000000000000\"",
			"rules_hash: \"0000000000000000000000000000000000000000000000000000000000000000\"",
			"generated_at: \"2026-01-01T00:00:00Z\"",
			"---",
			"",
			"# Backend Specialist",
			"",
			"## Scope & Stack Context",
			"- Go static binary built with zero external runtime dependencies and strict standard library idioms across supported platforms.",
			"- Covers CLI subcommands, repository configuration loading, harness path resolution, and deterministic validation helpers.",
			"",
			"## Core Invariants & Architecture Rules",
			"- Maintain explicit error propagation, deterministic output ordering, and root-contained filesystem operations with zero path escapes.",
			"- Keep configuration schemas synchronized across shared project settings, local overrides, and global user fallback layers.",
			"",
			"## Domain Failure Modes & Anti-Patterns",
			"- Reject unvalidated relative paths, symbolic links escaping repository boundaries, and partial multi-file state mutations on failure.",
			"- Never silently ignore parse errors, swallow IO failures, or rely on nondeterministic Go map iteration order in user-facing output.",
			"",
			"## Security & Performance Pitfalls",
			"- Avoid unbounded file or subprocess reads, enforce strict byte caps, and compile regular expressions once at package initialization.",
			"- Redact secrets before serializing structured JSON payloads or writing diagnostic error text to stdout or stderr streams.",
			"",
			"## Testing & Verification Idioms",
			"- Write table-driven unit tests using isolated temporary directories and deterministic options rather than host environment state.",
			"- Run go vet and race-enabled go test across all modified packages before delivery to guarantee cross-platform correctness.",
			"",
			"## Workflow & Bar Guardrails",
			"- Honor repository intent documents as the source of truth, keep test inventories synchronized, and respect protected file locks.",
			"- Never weaken safety checks, bypass verification gates, or omit required specialist review passes prior to delivering changes.",
			"",
		}, "\n")
		if err := os.WriteFile(srcSkillPath, []byte(validTailored), 0o644); err != nil {
			t.Fatalf("write tailored source skill: %v", err)
		}
		promRes, err := skills.PromoteTailoredSkill(skills.PromoteTailoredOptions{
			Store:      skills.TailorStoreOptions{RepoRoot: promRepo, HomeDir: promHome},
			SourcePath: srcSkillPath,
			Target:     "global",
			Harnesses:  canonIDs,
			HomeDir:    promHome,
			Env:        map[string]string{},
			Platform:   runtime.GOOS,
			DryRun:     true,
		})
		if err != nil {
			t.Fatalf("PromoteTailoredSkill(all 17 harnesses) failed: %v", err)
		}
		promotedHarnesses := make(map[string]bool, len(promRes.Actions))
		for _, act := range promRes.Actions {
			if act.Harness != "" {
				promotedHarnesses[act.Harness] = true
			}
		}
		for _, id := range canonIDs {
			if !promotedHarnesses[id] {
				t.Errorf("PromoteTailoredSkill(all) missing promotion action for harness %q (actions=%+v)", id, promRes.Actions)
			}
		}
	})

	t.Run("hooks_parity", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		reg := hooks.HarnessHookRegistry()
		regIDs := make([]string, len(reg))
		var wantSupportedHarnesses []string
		var wantSupportedFormats []string
		for i, capEntry := range reg {
			regIDs[i] = capEntry.ID
			switch capEntry.Status {
			case hooks.HarnessHookSupported:
				wantSupportedHarnesses = append(wantSupportedHarnesses, capEntry.ID)
				if !slices.Contains(wantSupportedFormats, capEntry.WireFormat) {
					wantSupportedFormats = append(wantSupportedFormats, capEntry.WireFormat)
				}
				if strings.TrimSpace(capEntry.WireFormat) == "" {
					t.Errorf("supported harness %q has empty WireFormat", capEntry.ID)
				}
				if len(capEntry.Events) == 0 {
					t.Errorf("supported harness %q has empty Events", capEntry.ID)
				}
				if strings.TrimSpace(capEntry.RepoPathRel) == "" && strings.TrimSpace(capEntry.UserPathRel) == "" {
					t.Errorf("supported harness %q has neither RepoPathRel nor UserPathRel", capEntry.ID)
				}

				// Live install -> check round-trip for every supported harness.
				repo := t.TempDir()
				home := t.TempDir()
				useUser := strings.TrimSpace(capEntry.RepoPathRel) == ""
				opts := hooks.HarnessHookOptions{
					Harness:   capEntry.ID,
					UserLevel: useUser,
					HomeDir:   home,
					Env:       map[string]string{},
				}
				instRes, err := hooks.InstallHarnessHooks(ctx, repo, opts)
				if err != nil {
					t.Errorf("InstallHarnessHooks(%q) failed: %v", capEntry.ID, err)
					continue
				}
				if !instRes.OK {
					t.Errorf("InstallHarnessHooks(%q) OK=false: %+v", capEntry.ID, instRes)
				}
				chkRes, err := hooks.CheckHarnessHooks(ctx, repo, opts)
				if err != nil {
					t.Errorf("CheckHarnessHooks(%q) failed: %v", capEntry.ID, err)
					continue
				}
				if !chkRes.OK || len(chkRes.Issues) != 0 {
					t.Errorf("CheckHarnessHooks(%q) OK=%v issues=%v after install", capEntry.ID, chkRes.OK, chkRes.Issues)
				}
				if strings.TrimSpace(chkRes.SettingsPath) == "" {
					t.Errorf("CheckHarnessHooks(%q) returned empty SettingsPath", capEntry.ID)
				}

			case hooks.HarnessHookNotApplicable:
				if strings.TrimSpace(capEntry.Rationale) == "" {
					t.Errorf("not_applicable harness %q has empty Rationale", capEntry.ID)
				}
				repo := t.TempDir()
				home := t.TempDir()
				if _, err := hooks.InstallHarnessHooks(ctx, repo, hooks.HarnessHookOptions{Harness: capEntry.ID, HomeDir: home, Env: map[string]string{}}); err == nil {
					t.Errorf("InstallHarnessHooks(%q) succeeded for not_applicable harness; want fail-closed error", capEntry.ID)
				}
				if _, err := hooks.CheckHarnessHooks(ctx, repo, hooks.HarnessHookOptions{Harness: capEntry.ID, HomeDir: home, Env: map[string]string{}}); err == nil {
					t.Errorf("CheckHarnessHooks(%q) succeeded for not_applicable harness; want fail-closed error", capEntry.ID)
				}

			default:
				t.Errorf("harness %q has unknown hook status %q", capEntry.ID, capEntry.Status)
			}
		}
		assertExactOrder(t, "hooks.HarnessHookRegistry", regIDs, canonIDs)
		assertExactOrder(t, "hooks.SupportedHookHarnesses", hooks.SupportedHookHarnesses(), wantSupportedHarnesses)
		assertExactOrder(t, "hooks.SupportedHookFormats", hooks.SupportedHookFormats(), wantSupportedFormats)
		// Item 10.2: verify exact 15 hooked + 2 hookless harness split (native Git hooks enforce workflow state on hookless harnesses).
		wantHookless := []string{"deepseek", "goose"}
		var gotHookless []string
		for _, capEntry := range reg {
			if capEntry.Status == hooks.HarnessHookNotApplicable {
				gotHookless = append(gotHookless, capEntry.ID)
			}
		}
		sort.Strings(gotHookless)
		if len(wantSupportedHarnesses) != 15 {
			t.Errorf("supported hooked harness count = %d, want 15", len(wantSupportedHarnesses))
		}
		assertExactOrder(t, "hookless_harnesses_item_10_2", gotHookless, wantHookless)

		// Item 10.2: verify exact 17-harness CompactionStrategy & SubagentLedgerPersist parity.
		compCounts := make(map[hooks.CompactionStrategy]int)
		subagentPersist := 0
		for _, capEntry := range reg {
			compCounts[capEntry.CompactionStrategy]++
			if capEntry.SubagentLedgerPersist {
				subagentPersist++
			}
		}
		if compCounts[hooks.CompactionPreInvocationDetector] != 1 ||
			compCounts[hooks.CompactionNativePreCompact] != 6 ||
			compCounts[hooks.CompactionSubagentLedgerOnly] != 7 ||
			compCounts[hooks.CompactionRuleOnly] != 1 ||
			compCounts[hooks.CompactionNotApplicable] != 2 {
			t.Errorf("compaction strategy counts = %+v, want 1/6/7/1/2", compCounts)
		}
		if subagentPersist != 14 || len(hooks.SubagentLedgerHarnesses()) != 14 || len(hooks.NativeCompactionHarnesses()) != 6 {
			t.Errorf("subagentPersist=%d SubagentLedgerHarnesses=%d NativeCompactionHarnesses=%d, want 14/14/6",
				subagentPersist, len(hooks.SubagentLedgerHarnesses()), len(hooks.NativeCompactionHarnesses()))
		}
	})

	t.Run("cli_flags_and_help_parity", func(t *testing.T) {
		t.Parallel()
		code, out, errOut := runCLI(t, nil, "hooks", "harness", "list", "--json")
		if code != 0 {
			t.Fatalf("hooks harness list --json failed (code=%d): %s %s", code, out, errOut)
		}
		var listRes hooks.HarnessHookListResult
		if err := json.Unmarshal([]byte(out), &listRes); err != nil {
			t.Fatalf("hooks harness list --json invalid JSON: %v\n%s", err, out)
		}
		if !listRes.OK {
			t.Errorf("hooks harness list OK=false")
		}
		if len(listRes.Harnesses) != len(canonIDs) {
			t.Fatalf("hooks harness list count = %d, want %d", len(listRes.Harnesses), len(canonIDs))
		}
		if listRes.SupportedCount+listRes.NotApplicableCount != len(canonIDs) {
			t.Errorf("supported (%d) + not_applicable (%d) != %d", listRes.SupportedCount, listRes.NotApplicableCount, len(canonIDs))
		}
		gotListIDs := make([]string, len(listRes.Harnesses))
		for i, h := range listRes.Harnesses {
			gotListIDs[i] = h.ID
		}
		assertExactOrder(t, "hooks harness list --json", gotListIDs, canonIDs)

		// Verify --help outputs dynamically include all supported hook formats/harnesses and zero stale 2-harness text.
		for _, subArgs := range [][]string{
			{"hooks", "guard", "--help"},
			{"hooks", "compact-reminder", "--help"},
			{"hooks", "persist-task", "--help"},
			{"hooks", "check-compaction", "--help"},
		} {
			c, hOut, hErr := runCLI(t, nil, subArgs...)
			if c != 0 {
				t.Fatalf("%v failed (code=%d): %s", subArgs, c, hErr)
			}
			if strings.Contains(hOut, "claude or antigravity") {
				t.Errorf("%v help still contains stale 2-harness text:\n%s", subArgs, hOut)
			}
			if subArgs[1] == "guard" || subArgs[1] == "compact-reminder" {
				for _, f := range hooks.SupportedHookFormats() {
					if !strings.Contains(hOut, f) {
						t.Errorf("%v help missing supported format %q", subArgs, f)
					}
				}
			}
		}

		for _, subArgs := range [][]string{
			{"hooks", "harness", "install", "--help"},
			{"hooks", "harness", "check", "--help"},
		} {
			c, hOut, hErr := runCLI(t, nil, subArgs...)
			if c != 0 {
				t.Fatalf("%v failed (code=%d): %s", subArgs, c, hErr)
			}
			if strings.Contains(hOut, "claude or antigravity") {
				t.Errorf("%v help still contains stale 2-harness text:\n%s", subArgs, hOut)
			}
			if !strings.Contains(hOut, "--settings") {
				t.Errorf("%v help missing --settings flag", subArgs)
			}
			for _, h := range hooks.SupportedHookHarnesses() {
				if !strings.Contains(hOut, h) {
					t.Errorf("%v help missing supported harness %q", subArgs, h)
				}
			}
		}

		for _, subArgs := range [][]string{
			{"skills", "list", "--help"},
			{"skills", "match", "--help"},
		} {
			c, hOut, hErr := runCLI(t, nil, subArgs...)
			if c != 0 {
				t.Fatalf("%v failed (code=%d): %s", subArgs, c, hErr)
			}
			for _, h := range canonIDs {
				if !strings.Contains(hOut, h) {
					t.Errorf("%v help missing canonical harness %q", subArgs, h)
				}
			}
		}

		// I7B-18: Lock tailor_context.go rule candidate derivation to harnesses.AllRepoRuleCandidates().
		tcBytes, err := os.ReadFile(filepath.Join("..", "..", "internal", "skills", "tailor_context.go"))
		if err != nil {
			t.Fatalf("read tailor_context.go: %v", err)
		}
		if !strings.Contains(string(tcBytes), "harnesses.AllRepoRuleCandidates()") {
			t.Errorf("internal/skills/tailor_context.go must derive ruleCandidates from harnesses.AllRepoRuleCandidates()")
		}
	})

	t.Run("no_unlinked_hardcoded_harness_lists_ast", func(t *testing.T) {
		t.Parallel()
		canonicalSet := make(map[string]bool, len(canonIDs))
		for _, id := range canonIDs {
			canonicalSet[id] = true
		}

		// Self-test: prove our AST scanner catches slice literals, struct-slice literals, and switch statements enumerating >= 3 harness IDs.
		syntheticSrc := `package synthetic
type row struct { id string }
var badSlice = []string{"claude", "cursor", "devin"}
var badStructSlice = []row{{id: "claude"}, {id: "cursor"}, {id: "devin"}}
func badSwitch(h string) int {
	switch h {
	case "claude":
		return 1
	case "cursor":
		return 2
	case "devin":
		return 3
	default:
		return 0
	}
}
`
		synthFset := token.NewFileSet()
		synthFile, err := parser.ParseFile(synthFset, "synthetic.go", syntheticSrc, 0)
		if err != nil {
			t.Fatalf("parse synthetic Go snippet: %v", err)
		}
		synthHits := findHardcodedHarnessCollections(synthFset, synthFile, canonicalSet)
		if len(synthHits) != 3 {
			t.Fatalf("AST detector self-test expected 3 hits (slice + struct-slice + switch), got %d: %v", len(synthHits), synthHits)
		}

		// Minimal, explicitly audited allowlist of canonical registries and
		// 1:1 registry-tested dispatchers. Every other production Go file under
		// cmd/, internal/, and tools/ MUST derive harness lists from these registries.
		allowlistedFiles := map[string]string{
			"internal/harnesses/harnesses.go":     "canonical 17-harness Spec registry and OS-specific path switches",
			"internal/config/schema.go":           "config.ValidHarnesses (locked 1:1 to harnesses.CanonicalIDs) and HistoricalDefaultHarnessSets migration table",
			"internal/hooks/harness_registry.go":  "canonical 17-harness runtime hook capability registry (locked 1:1 to harnesses.AllSpecs)",
			"internal/hooks/harness_install.go":   "per-harness hook settings dispatcher tested 1:1 across all 15 supported harnesses",
			"internal/hooks/harness_plugins.go":   "TypeScript/JS sentinel-guarded hook plugin generator for opencode, pi, and amp",
			"internal/hooks/guard_antigravity.go": "wire-format payload normalizer and output formatter tested 1:1 across all 15 supported formats",
			"internal/hooks/compact.go":           "compact-reminder wire-format formatter tested 1:1 across all 15 supported formats",
		}

		root := repoRootForContractTest(t)
		snap := loadRepoNonTestASTSnapshot(t, root)
		var violations []string
		for _, pf := range snap.files {
			if _, allowed := allowlistedFiles[pf.relPath]; allowed {
				continue
			}
			hits := findHardcodedHarnessCollections(snap.fset, pf.parsed, canonicalSet)
			for _, hit := range hits {
				violations = append(violations, fmt.Sprintf("%s: %s", pf.relPath, hit))
			}
		}
		sort.Strings(violations)
		if len(violations) > 0 {
			t.Fatalf("found unlinked hardcoded harness list(s) outside canonical registries:\n  %s", strings.Join(violations, "\n  "))
		}
	})
}

func findHardcodedHarnessCollections(fset *token.FileSet, f *ast.File, canonicalSet map[string]bool) []string {
	var hits []string

	collectStringLits := func(expr ast.Expr, matched map[string]bool) {
		bl, ok := expr.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return
		}
		unq, err := strconv.Unquote(bl.Value)
		if err != nil {
			return
		}
		low := strings.ToLower(strings.TrimSpace(unq))
		if canonicalSet[low] {
			matched[low] = true
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			matched := make(map[string]bool)
			for _, elt := range node.Elts {
				switch e := elt.(type) {
				case *ast.KeyValueExpr:
					collectStringLits(e.Key, matched)
					collectStringLits(e.Value, matched)
				case *ast.CompositeLit:
					for _, sub := range e.Elts {
						if kv, ok := sub.(*ast.KeyValueExpr); ok {
							collectStringLits(kv.Key, matched)
							collectStringLits(kv.Value, matched)
						} else {
							collectStringLits(sub, matched)
						}
					}
				default:
					collectStringLits(elt, matched)
				}
			}
			if len(matched) >= 3 {
				keys := make([]string, 0, len(matched))
				for k := range matched {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				pos := fset.Position(node.Pos())
				hits = append(hits, fmt.Sprintf("line %d: composite literal hardcodes %d harness IDs (%s)", pos.Line, len(keys), strings.Join(keys, ", ")))
			}
		case *ast.SwitchStmt:
			if node.Body == nil {
				return true
			}
			matched := make(map[string]bool)
			for _, stmt := range node.Body.List {
				cc, ok := stmt.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, expr := range cc.List {
					collectStringLits(expr, matched)
				}
			}
			if len(matched) >= 3 {
				keys := make([]string, 0, len(matched))
				for k := range matched {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				pos := fset.Position(node.Pos())
				hits = append(hits, fmt.Sprintf("line %d: switch statement hardcodes %d harness IDs (%s)", pos.Line, len(keys), strings.Join(keys, ", ")))
			}
		}
		return true
	})

	return hits
}
