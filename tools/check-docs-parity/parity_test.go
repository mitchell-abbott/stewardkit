package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

// syntheticRepoFiles generates a complete, valid synthetic repository layout
// from compiled Go truth (never reading live repository Markdown files).
func buildSyntheticRepoFiles(t *testing.T) map[string]string {
	t.Helper()

	topGroups, allPaths := collectCLICommands()
	schemaKeys := collectAllConfigSchemaKeys()
	localKeys, err := collectLocalAllowlistKeys()
	if err != nil {
		t.Fatalf("collectLocalAllowlistKeys: %v", err)
	}
	specs := harnesses.AllSpecs()
	domains := slices.Clone(skills.CanonicalDomains)

	// 1. docs/configuration.md
	var cfgDoc strings.Builder
	cfgDoc.WriteString("# Configuration & CLI Reference\n\n")
	cfgDoc.WriteString("## 2. Shared Repo Config\n\n")

	// Group schema keys by section.
	bySection := make(map[string][]string)
	for _, k := range schemaKeys {
		if sec, leaf, hasDot := strings.Cut(k, "."); hasDot {
			bySection[sec] = append(bySection[sec], leaf)
		} else {
			bySection[""] = append(bySection[""], k)
		}
	}
	cfgDoc.WriteString("#### `[stewardkit]`\n\n| Key | Type |\n| --- | --- |\n")
	for _, leaf := range bySection[""] {
		fmt.Fprintf(&cfgDoc, "| `%s` | `val` |\n", leaf)
	}
	cfgDoc.WriteString("\n")
	for _, sec := range []string{"git", "hygiene", "bar", "docs", "tests", "specialists", "simplify", "projectless"} {
		fmt.Fprintf(&cfgDoc, "#### `[stewardkit.%s]`\n\n| Key | Type |\n| --- | --- |\n", sec)
		for _, leaf := range bySection[sec] {
			fmt.Fprintf(&cfgDoc, "| `%s` | `val` |\n", leaf)
		}
		cfgDoc.WriteString("\n")
	}

	cfgDoc.WriteString("## 3. Local Repo Overrides\n\n")
	cfgDoc.WriteString("### The Allowlisted Local Keys\n\n| Table | Allowed Key |\n| --- | --- |\n")
	for _, lk := range localKeys {
		if sec, leaf, hasDot := strings.Cut(lk, "."); hasDot {
			fmt.Fprintf(&cfgDoc, "| `[stewardkit.%s]` | `%s` |\n", sec, leaf)
		} else {
			fmt.Fprintf(&cfgDoc, "| `[stewardkit]` | `%s` |\n", lk)
		}
	}
	cfgDoc.WriteString("\n## Canonical Blueprints\n\n")
	for _, dom := range domains {
		fmt.Fprintf(&cfgDoc, "- `%s`\n", dom)
	}
	cfgDoc.WriteString("\n## 6. Complete CLI Reference\n\n")
	for _, cmdPath := range allPaths {
		// Exercise brace and bracket group notation for nested subcommands too.
		switch cmdPath {
		case "skills cache list", "skills cache prune", "skills cache clear":
			continue
		case "hooks harness install", "hooks harness check":
			continue
		default:
			fmt.Fprintf(&cfgDoc, "### `stewardkit %s`\n\n", cmdPath)
		}
	}
	cfgDoc.WriteString("#### `stewardkit skills cache [list | prune | clear]`\n\n")
	cfgDoc.WriteString("#### `stewardkit hooks harness {install, check} [repo]`\n\n")
	cfgDoc.WriteString("## Supported Harnesses\n\n")
	for _, spec := range specs {
		fmt.Fprintf(&cfgDoc, "| `%s` | %s |\n", spec.ID, spec.DisplayName)
	}
	cfgDoc.WriteString("\n")

	// 2. skills/steward-init/SKILL.md
	var initSkill strings.Builder
	initSkill.WriteString("---\nname: steward-init\ndescription: Onboarding skill.\n---\n\n")
	initSkill.WriteString("## Procedure\n\nCommands: ")
	for i, grp := range topGroups {
		if i > 0 {
			initSkill.WriteString(", ")
		}
		fmt.Fprintf(&initSkill, "`%s`", grp)
	}
	initSkill.WriteString("\n\nLocal allowlist: ")
	initSkill.WriteString("`orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, ")
	initSkill.WriteString("`docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,allow_overnight_loops,allow_agent_allow_once}`, ")
	initSkill.WriteString("`specialists.{model_routing,coordinator_model_routing,tier_map}`.\n")

	// 3. README.md
	var readme strings.Builder
	readme.WriteString("# Synthetic StewardKit\n\n## Supported Harnesses\n\n")
	for _, spec := range specs {
		fmt.Fprintf(&readme, "| `%s` | %s |\n", spec.ID, spec.DisplayName)
	}

	// 4. docs/how-it-works.md
	var how strings.Builder
	how.WriteString("# How It Works\n\n## Harnesses\n\n")
	for _, spec := range specs {
		fmt.Fprintf(&how, "| `%s` | %s |\n", spec.ID, spec.DisplayName)
	}
	how.WriteString("\n## Canonical Blueprints\n\n")
	for _, dom := range domains {
		fmt.Fprintf(&how, "- `%s`\n", dom)
	}

	// 5. tools/check-pr-target/check.go
	prTargetGo := `package main

var (
	nonReleasableRootFiles = map[string]struct{}{
		"CONTRIBUTING.md":    {},
		"SECURITY.md":        {},
		"CODE_OF_CONDUCT.md": {},
		"ACCESSIBILITY.md":   {},
		"LICENSE":            {},
		".gitignore":         {},
		".gitattributes":     {},
	}
	releasableGitHubExact = map[string]struct{}{
		".github/copilot-instructions.md": {},
	}
	releasableGitHubPrefixes = []string{
		".github/instructions/",
	}
	nonReleasablePrefixes = []string{
		"tools/",
		"scripts/",
		"docs/nits/",
		"docs/findings/",
	}
	nonReleasableExact = map[string]struct{}{
		"docs/findings.md": {},
	}
)
`

	// 6. AGENTS.md
	agentsMD := `# StewardKit

## Rolling Release Branch Rules

- Target **main** for non-releasable maintenance PRs (` + "`.github/**`" + ` except Copilot instructions, ` +
		"`tools/`" + `, ` + "`scripts/`" + `, ` + "`docs/nits/`" + `, ` + "`docs/findings.md`" + `, ` + "`docs/findings/`" + `, ` +
		"`CONTRIBUTING.md`" + `, ` + "`SECURITY.md`" + `, ` + "`CODE_OF_CONDUCT.md`" + `, ` + "`ACCESSIBILITY.md`" + `, ` +
		"`LICENSE`" + `, ` + "`.gitignore`" + `, ` + "`.gitattributes`" + `).

## Other Section

Notes here.
`

	return map[string]string{
		fileConfigDoc:                   cfgDoc.String(),
		fileStewardInitSkill:            initSkill.String(),
		"skills/steward-sweep/SKILL.md": "---\nname: steward-sweep\ndescription: Sweep skill.\n---\n\nClean skill.\n",
		fileREADME:                      readme.String(),
		fileHowItWorksDoc:               how.String(),
		fileIntentDoc:                   "# Owner Intent\n\nSingle static Go binary.\n",
		fileAgentsMD:                    agentsMD,
		fileRulesAgentsMD:               "# Standing Rules\n\nUse stewardkit CLI.\n",
		fileCheckPRTargetGo:             prTargetGo,
	}
}

func materializeSyntheticRepo(t *testing.T, baseDir string, files map[string]string) string {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	return baseDir
}

func findCheck(t *testing.T, report ParityReport, name string) CheckSummary {
	t.Helper()
	for _, chk := range report.Checks {
		if chk.Name == name {
			return chk
		}
	}
	t.Fatalf("check %q not found in report: %+v", name, report.Checks)
	return CheckSummary{}
}

func TestCheckDocsParity_PassingSyntheticRepo(t *testing.T) {
	t.Parallel()
	dir := materializeSyntheticRepo(t, t.TempDir(), buildSyntheticRepoFiles(t))

	report, err := CheckDocsParity(dir)
	if err != nil {
		t.Fatalf("CheckDocsParity returned unexpected error: %v", err)
	}
	if !report.OK {
		t.Fatalf("expected report.OK == true, got false; violations=%+v", report.Violations)
	}
	if len(report.Checks) != 5 {
		t.Fatalf("expected 5 checks, got %d", len(report.Checks))
	}
	if len(report.Violations) != 0 {
		t.Fatalf("expected 0 violations, got %+v", report.Violations)
	}
	if len(report.CheckedFiles) == 0 {
		t.Fatalf("expected non-empty CheckedFiles")
	}
	for _, chk := range report.Checks {
		if !chk.OK {
			t.Errorf("check %q failed unexpectedly: %+v", chk.Name, chk.Violations)
		}
		if chk.Checked == 0 {
			t.Errorf("check %q checked 0 items", chk.Name)
		}
	}
}

type parityDriftCase struct {
	name       string
	mutate     func(t *testing.T, files map[string]string)
	wantFile   string
	wantSymbol string
}

func runParityDriftCases(t *testing.T, checkName string, cases []parityDriftCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := buildSyntheticRepoFiles(t)
			tc.mutate(t, files)
			dir := materializeSyntheticRepo(t, t.TempDir(), files)

			report, err := CheckDocsParity(dir)
			if err != nil {
				t.Fatalf("CheckDocsParity error: %v", err)
			}
			if report.OK {
				t.Fatalf("expected report.OK == false")
			}
			chk := findCheck(t, report, checkName)
			if chk.OK {
				t.Fatalf("expected %s check to fail", checkName)
			}
			matched := false
			for _, v := range chk.Violations {
				if v.File == tc.wantFile && v.Symbol == tc.wantSymbol {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("expected violation for file=%q symbol=%q, got %+v", tc.wantFile, tc.wantSymbol, chk.Violations)
			}
		})
	}
}

func TestCheckDocsParity_CLICommandsDrift(t *testing.T) {
	t.Parallel()
	runParityDriftCases(t, checkCLICommands, []parityDriftCase{
		{
			name: "missing_leaf_command_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "stewardkit findings record", "stewardkit findings omitted")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "findings record",
		},
		{
			name: "missing_grouped_subcommand_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "[list | prune | clear]", "[list | clear]")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "skills cache prune",
		},
		{
			name: "missing_brace_grouped_subcommand_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "{install, check}", "{install}")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "hooks harness check",
		},
		{
			name: "missing_top_level_group_in_steward_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileStewardInitSkill] = strings.ReplaceAll(files[fileStewardInitSkill], "`scaffold-ci`", "`other`")
			},
			wantFile:   fileStewardInitSkill,
			wantSymbol: "scaffold-ci",
		},
		{
			name: "missing_skills_blueprints_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "stewardkit skills blueprints", "stewardkit skills omitted")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "skills blueprints",
		},
		{
			name: "missing_user_config_set_tier_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "stewardkit user-config set-tier", "stewardkit user-config omitted")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "user-config set-tier",
		},
		{
			name: "missing_spec_save_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "stewardkit spec save", "stewardkit spec omitted")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "spec save",
		},
		{
			name: "missing_spec_group_in_steward_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileStewardInitSkill] = strings.ReplaceAll(files[fileStewardInitSkill], "`spec`", "`other`")
			},
			wantFile:   fileStewardInitSkill,
			wantSymbol: "spec",
		},
	})
}

func TestCheckDocsParity_ConfigSchemaAndAllowlistDrift(t *testing.T) {
	t.Parallel()
	runParityDriftCases(t, checkConfigSchema, []parityDriftCase{
		{
			name: "missing_sectioned_key_even_when_duplicate_leaf_exists_in_other_section",
			mutate: func(t *testing.T, files map[string]string) {
				// Remove `ignore_globs` ONLY from `[stewardkit.simplify]`, leaving `tests.ignore_globs` intact.
				idx := strings.Index(files[fileConfigDoc], "#### `[stewardkit.simplify]`")
				if idx < 0 {
					t.Fatal("missing simplify section in fixture")
				}
				head := files[fileConfigDoc][:idx]
				tail := strings.Replace(files[fileConfigDoc][idx:], "| `ignore_globs` | `val` |\n", "", 1)
				files[fileConfigDoc] = head + tail
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "simplify.ignore_globs",
		},
		{
			name: "missing_local_allowlist_key_in_configuration_local_section",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.Replace(files[fileConfigDoc], "| `[stewardkit.git]` | `push_policy` |\n", "", 1)
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "git.push_policy",
		},
		{
			name: "missing_local_allowlist_key_in_steward_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileStewardInitSkill] = strings.ReplaceAll(files[fileStewardInitSkill], "docs.{timezone,clock_format}", "docs.{timezone}")
			},
			wantFile:   fileStewardInitSkill,
			wantSymbol: "docs.clock_format",
		},
		{
			name: "missing_specialists_tier_map_in_configuration_local_section",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.Replace(files[fileConfigDoc], "| `[stewardkit.specialists]` | `tier_map` |\n", "", 1)
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "specialists.tier_map",
		},
		{
			name: "missing_specialists_model_routing_in_steward_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileStewardInitSkill] = strings.ReplaceAll(
					files[fileStewardInitSkill],
					"specialists.{model_routing,coordinator_model_routing,tier_map}",
					"specialists.{coordinator_model_routing,tier_map}",
				)
			},
			wantFile:   fileStewardInitSkill,
			wantSymbol: "specialists.model_routing",
		},
		{
			name: "missing_bar_verifier_audit_mode_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.Replace(files[fileConfigDoc], "| `verifier_audit_mode` | `val` |\n", "", 1)
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "bar.verifier_audit_mode",
		},
		{
			name: "missing_bar_release_audit_paths_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.Replace(files[fileConfigDoc], "| `release_audit_paths` | `val` |\n", "", 1)
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "bar.release_audit_paths",
		},
		{
			name: "missing_specialists_architect_handoff_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.Replace(files[fileConfigDoc], "| `architect_handoff` | `val` |\n", "", 1)
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "specialists.architect_handoff",
		},
	})
}

func TestExtractDocumentedConfigKeys_NestedTierMapSubtables(t *testing.T) {
	t.Parallel()

	doc := "# Config\n\n" +
		"Configure `[stewardkit.specialists.tier_map.<harness>]` in user or local config.\n\n" +
		"```toml\n" +
		"[stewardkit.specialists.tier_map.antigravity]\n" +
		"lightweight = \"fast\"\n" +
		"[stewardkit.specialists.tier_map.antigravity.domains]\n" +
		"security-audit = \"frontier\"\n" +
		"```\n"

	secKeys, _ := extractDocumentedConfigKeys(doc)
	if !secKeys["specialists.tier_map"] {
		t.Fatalf("expected specialists.tier_map to be extracted, got %v", secKeys)
	}
	if secKeys["specialists.lightweight"] {
		t.Fatalf("nested tier_map value key must not pollute specialists.* namespace: %v", secKeys)
	}

	// Verify TOML-only documentation also registers specialists.tier_map.
	tomlOnly := "```toml\n[stewardkit.specialists.tier_map.claude]\nflagship = \"opus\"\n```\n"
	tomlSecKeys, _ := extractDocumentedConfigKeys(tomlOnly)
	if !tomlSecKeys["specialists.tier_map"] {
		t.Fatalf("expected specialists.tier_map from fenced TOML subtable, got %v", tomlSecKeys)
	}
	if tomlSecKeys["specialists.flagship"] {
		t.Fatalf("nested tier_map key must not pollute specialists.* namespace: %v", tomlSecKeys)
	}
}

func TestCheckDocsParity_SpecialistRoutingInventoryCounts(t *testing.T) {
	t.Parallel()

	localKeys, err := collectLocalAllowlistKeys()
	if err != nil {
		t.Fatalf("collectLocalAllowlistKeys: %v", err)
	}
	if len(localKeys) != 12 {
		t.Errorf("collectLocalAllowlistKeys() len = %d, want 12: %v", len(localKeys), localKeys)
	}
	for _, want := range []string{
		"hygiene.allow_agent_allow_once",
		"specialists.model_routing",
		"specialists.coordinator_model_routing",
		"specialists.tier_map",
	} {
		if !slices.Contains(localKeys, want) {
			t.Errorf("collectLocalAllowlistKeys() missing %q", want)
		}
	}

	schemaKeys := collectAllConfigSchemaKeys()
	if len(schemaKeys) != 66 {
		t.Errorf("collectAllConfigSchemaKeys() len = %d, want 66: %v", len(schemaKeys), schemaKeys)
	}
	for _, want := range []string{
		"specialists.model_routing",
		"specialists.coordinator_model_routing",
		"specialists.tier_map",
		"specialists.architect_handoff",
		"bar.verifier_audit_mode",
		"bar.verifier_audit_paths",
		"bar.release_audit_mode",
		"bar.release_audit_paths",
	} {
		if !slices.Contains(schemaKeys, want) {
			t.Errorf("collectAllConfigSchemaKeys() missing %q", want)
		}
	}

	if len(skills.CanonicalDomains) != 38 {
		t.Errorf("skills.CanonicalDomains len = %d, want 38", len(skills.CanonicalDomains))
	}

	topGroups, allPaths := collectCLICommands()
	if len(topGroups) != 18 {
		t.Errorf("collectCLICommands() topGroups len = %d, want 18: %v", len(topGroups), topGroups)
	}
	if !slices.Contains(topGroups, "spec") {
		t.Errorf("collectCLICommands() topGroups missing \"spec\": %v", topGroups)
	}
	for _, want := range []string{
		"skills blueprints",
		"user-config set-tier",
		"spec",
		"spec save",
		"spec validate",
		"spec show",
		"spec clear",
	} {
		if !slices.Contains(allPaths, want) {
			t.Errorf("collectCLICommands() missing %q", want)
		}
	}
}

func TestCheckDocsParity_HarnessesAndBlueprintsDrift(t *testing.T) {
	t.Parallel()
	runParityDriftCases(t, checkHarnessesBlueprints, []parityDriftCase{
		{
			name: "missing_harness_in_readme",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileREADME] = strings.ReplaceAll(files[fileREADME], "| `factory` | Factory Droid |\n", "")
			},
			wantFile:   fileREADME,
			wantSymbol: "factory",
		},
		{
			name: "missing_harness_in_how_it_works",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileHowItWorksDoc] = strings.ReplaceAll(files[fileHowItWorksDoc], "| `kiro` | Kiro |\n", "")
			},
			wantFile:   fileHowItWorksDoc,
			wantSymbol: "kiro",
		},
		{
			name: "missing_harness_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "| `amp` | Amp |\n", "")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "amp",
		},
		{
			name: "missing_blueprint_in_how_it_works",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileHowItWorksDoc] = strings.ReplaceAll(files[fileHowItWorksDoc], "- `prompt-engineering`\n", "")
			},
			wantFile:   fileHowItWorksDoc,
			wantSymbol: "prompt-engineering",
		},
		{
			name: "missing_blueprint_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "- `game-dev`\n", "")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "game-dev",
		},
		{
			name: "missing_coordinator_blueprint_in_how_it_works",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileHowItWorksDoc] = strings.ReplaceAll(files[fileHowItWorksDoc], "- `coordinator`\n", "")
			},
			wantFile:   fileHowItWorksDoc,
			wantSymbol: "coordinator",
		},
		{
			name: "missing_verifier_blueprint_in_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileConfigDoc] = strings.ReplaceAll(files[fileConfigDoc], "- `verifier`\n", "")
			},
			wantFile:   fileConfigDoc,
			wantSymbol: "verifier",
		},
	})
}

func TestCheckDocsParity_PRTargetRulesDrift(t *testing.T) {
	t.Parallel()
	runParityDriftCases(t, checkPRTargetRules, []parityDriftCase{
		{
			name: "missing_non_releasable_path_in_agents_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileAgentsMD] = strings.ReplaceAll(files[fileAgentsMD], "`docs/findings.md`, ", "")
			},
			wantFile:   fileAgentsMD,
			wantSymbol: "docs/findings.md",
		},
		{
			name: "missing_rolling_release_section_in_agents_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileAgentsMD] = "# StewardKit\n\n## Unrelated Rules\n\nNothing here.\n"
			},
			wantFile:   fileAgentsMD,
			wantSymbol: "Rolling Release Branch Rules",
		},
		{
			name: "undocumented_non_copilot_github_exception",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileCheckPRTargetGo] = strings.Replace(
					files[fileCheckPRTargetGo],
					`".github/copilot-instructions.md": {},`,
					`".github/copilot-instructions.md": {},`+"\n\t\t"+`".github/custom-release.yml": {},`,
					1,
				)
			},
			wantFile:   fileAgentsMD,
			wantSymbol: ".github/custom-release.yml",
		},
		{
			name: "missing_ast_var_in_check_pr_target_go",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileCheckPRTargetGo] = strings.Replace(files[fileCheckPRTargetGo], "nonReleasableExact", "renamedExact", 1)
			},
			wantFile:   fileCheckPRTargetGo,
			wantSymbol: "nonReleasableExact",
		},
	})
}

func TestCheckDocsParity_LegacyPythonDriftAndChangelogExclusion(t *testing.T) {
	t.Parallel()

	t.Run("historical_changelog_excluded", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files["CHANGELOG.md"] = "# Changelog\n\n## v0.9.0\n- Used `uvx stewardkit`, `pipx install stewardkit`, `pip install stewardkit`, and `src/stewardkit/`.\n"
		dir := materializeSyntheticRepo(t, t.TempDir(), files)

		report, err := CheckDocsParity(dir)
		if err != nil {
			t.Fatalf("CheckDocsParity error: %v", err)
		}
		if !report.OK {
			t.Fatalf("expected CHANGELOG.md to be excluded from legacy drift scan; got violations=%+v", report.Violations)
		}
	})

	driftCases := []struct {
		name     string
		target   string
		payload  string
		wantLine int
	}{
		{"uvx_in_readme", fileREADME, "\nInstall with uvx stewardkit today.\n", 0},
		{"pipx_in_intent", fileIntentDoc, "Line 2\nRun pipx install stewardkit.\n", 0},
		{"pip_in_rules", fileRulesAgentsMD, "\nTry pip install stewardkit.\n", 0},
		{"src_path_in_skill", "skills/steward-sweep/SKILL.md", "\nEdit src/stewardkit/cli.py.\n", 0},
	}

	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := buildSyntheticRepoFiles(t)
			files[tc.target] += tc.payload
			dir := materializeSyntheticRepo(t, t.TempDir(), files)

			report, err := CheckDocsParity(dir)
			if err != nil {
				t.Fatalf("CheckDocsParity error: %v", err)
			}
			if report.OK {
				t.Fatalf("expected report.OK == false for %s", tc.name)
			}
			chk := findCheck(t, report, checkNoLegacyPythonDrift)
			if chk.OK || len(chk.Violations) == 0 {
				t.Fatalf("expected %s check violation, got %+v", checkNoLegacyPythonDrift, chk)
			}
			v := chk.Violations[0]
			if v.File != tc.target || v.Line <= 0 {
				t.Errorf("unexpected violation metadata: %+v (want file=%q line>0)", v, tc.target)
			}
		})
	}
}

func TestRunCLI_ExitCodesAndJSONEnvelopeContract(t *testing.T) {
	t.Parallel()

	t.Run("exit_0_pass_json_non_nil_slices_and_no_html_escape", func(t *testing.T) {
		t.Parallel()
		// Use directory name containing HTML-sensitive characters (`&` and `<` are valid on POSIX,
		// use `&` which is valid across POSIX + Windows).
		subDir := filepath.Join(t.TempDir(), "repo&check")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		materializeSyntheticRepo(t, subDir, buildSyntheticRepoFiles(t))

		var stdout, stderr bytes.Buffer
		code := run([]string{"--repo", subDir, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		raw := stdout.String()
		for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
			if strings.Contains(raw, esc) {
				t.Errorf("JSON output must not HTML-escape characters (%s found in %s)", esc, raw)
			}
		}

		var decoded map[string]any
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v (raw=%s)", err, raw)
		}
		if okVal, _ := decoded["ok"].(bool); !okVal {
			t.Errorf("expected ok=true, got %v", decoded["ok"])
		}
		for _, sliceField := range []string{"checks", "violations", "checked_files"} {
			val, exists := decoded[sliceField]
			if !exists || val == nil {
				t.Errorf("expected non-nil JSON array for %q, got %v", sliceField, val)
			}
		}
		checksRaw, _ := decoded["checks"].([]any)
		if len(checksRaw) != 5 {
			t.Fatalf("expected 5 checks in JSON, got %d", len(checksRaw))
		}
		for _, item := range checksRaw {
			obj, _ := item.(map[string]any)
			if obj["violations"] == nil {
				t.Errorf("check %v emitted null violations instead of []", obj["name"])
			}
		}
	})

	t.Run("exit_0_pass_human_output", func(t *testing.T) {
		t.Parallel()
		dir := materializeSyntheticRepo(t, t.TempDir(), buildSyntheticRepoFiles(t))
		var stdout, stderr bytes.Buffer
		code := run([]string{"--repo", dir}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "PASS") {
			t.Errorf("expected PASS summary in stdout, got %q", stdout.String())
		}
	})

	t.Run("exit_1_on_parity_drift_with_no_html_escape", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files[fileREADME] += "\nLegacy `uvx stewardkit` & <tag>\n"
		dir := materializeSyntheticRepo(t, t.TempDir(), files)

		var stdout, stderr bytes.Buffer
		code := run([]string{"--repo", dir, "--json"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 on drift, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		raw := stdout.String()
		for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
			if strings.Contains(raw, esc) {
				t.Errorf("JSON output must not HTML-escape (%s found)", esc)
			}
		}
		var rep ParityReport
		if err := json.Unmarshal([]byte(raw), &rep); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if rep.OK || len(rep.Violations) == 0 {
			t.Fatalf("expected ok=false with violations, got %+v", rep)
		}
	})

	t.Run("exit_1_on_missing_repo_json_error_envelope", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "does-not-exist&<dir>")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--repo", missing, "--json"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 on missing repo, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		raw := stdout.String()
		for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
			if strings.Contains(raw, esc) {
				t.Errorf("error JSON must not HTML-escape (%s found in %s)", esc, raw)
			}
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			t.Fatalf("invalid error JSON: %v (raw=%q)", err, raw)
		}
		if okVal, hasOK := env["ok"].(bool); !hasOK || okVal {
			t.Errorf("expected ok=false, got %v", env["ok"])
		}
		if errStr, _ := env["error"].(string); strings.TrimSpace(errStr) == "" {
			t.Errorf("expected non-empty error string, got %q", errStr)
		}
	})

	t.Run("exit_2_on_unknown_flag_and_positional_args", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--definitely-not-a-flag"}, &stdout, &stderr); code != 2 {
			t.Errorf("unknown flag: got exit %d, want 2", code)
		}
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"unexpected-positional"}, &stdout, &stderr); code != 2 {
			t.Errorf("positional arg: got exit %d, want 2", code)
		}
	})

	t.Run("exit_0_on_help", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
			t.Errorf("--help: got exit %d, want 0", code)
		}
	})
}
