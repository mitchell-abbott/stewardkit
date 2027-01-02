package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/maldrek/v3/internal/fsutil"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/skills"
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

	// 1. site/src/content/docs/reference/configuration.md
	var cfgDoc strings.Builder
	cfgDoc.WriteString("# Configuration Reference\n\n")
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
	cfgDoc.WriteString("#### `[maldrek]`\n\n| Key | Type |\n| --- | --- |\n")
	for _, leaf := range bySection[""] {
		fmt.Fprintf(&cfgDoc, "| `%s` | `val` |\n", leaf)
	}
	cfgDoc.WriteString("\n")
	for _, sec := range []string{"git", "hygiene", "bar", "docs", "tests", "workflow", "specialists", "simplify", "projectless"} {
		fmt.Fprintf(&cfgDoc, "#### `[maldrek.%s]`\n\n| Key | Type |\n| --- | --- |\n", sec)
		for _, leaf := range bySection[sec] {
			fmt.Fprintf(&cfgDoc, "| `%s` | `val` |\n", leaf)
		}
		cfgDoc.WriteString("\n")
	}

	cfgDoc.WriteString("## 3. Local Repo Overrides\n\n")
	cfgDoc.WriteString("### The Allowlisted Local Keys\n\n| Table | Allowed Key |\n| --- | --- |\n")
	for _, lk := range localKeys {
		if sec, leaf, hasDot := strings.Cut(lk, "."); hasDot {
			fmt.Fprintf(&cfgDoc, "| `[maldrek.%s]` | `%s` |\n", sec, leaf)
		} else {
			fmt.Fprintf(&cfgDoc, "| `[maldrek]` | `%s` |\n", lk)
		}
	}
	cfgDoc.WriteString("\n")

	// 1b. site/src/content/docs/reference/skill-blueprints.md
	var blueprintsDoc strings.Builder
	blueprintsDoc.WriteString("# Canonical Blueprints\n\n")
	for _, dom := range domains {
		fmt.Fprintf(&blueprintsDoc, "- `%s`\n", dom)
	}

	// 1c. site/src/content/docs/reference/cli.md
	var cliDoc strings.Builder
	cliDoc.WriteString("# Complete CLI Reference\n\n")
	for _, cmdPath := range allPaths {
		// Exercise brace and bracket group notation for nested subcommands too.
		switch cmdPath {
		case "skills cache list", "skills cache prune", "skills cache clear":
			continue
		case "hooks harness install", "hooks harness check":
			continue
		default:
			fmt.Fprintf(&cliDoc, "### `maldrek %s`\n\n", cmdPath)
		}
	}
	cliDoc.WriteString("#### `maldrek skills cache [list | prune | clear]`\n\n")
	cliDoc.WriteString("#### `maldrek hooks harness {install, check} [repo]`\n\n")

	// 1d. site/src/content/docs/reference/ai-coding-tools.md
	var harnessesDoc strings.Builder
	harnessesDoc.WriteString("# Supported Harnesses\n\n")
	for _, spec := range specs {
		fmt.Fprintf(&harnessesDoc, "| `%s` | %s |\n", spec.ID, spec.DisplayName)
	}
	harnessesDoc.WriteString("\n")

	// 2. skills/maldrek-init/SKILL.md
	var initSkill strings.Builder
	initSkill.WriteString("---\nname: maldrek-init\ndescription: Onboarding skill.\n---\n\n")
	initSkill.WriteString("## Procedure\n\nCommands: ")
	for i, grp := range topGroups {
		if i > 0 {
			initSkill.WriteString(", ")
		}
		fmt.Fprintf(&initSkill, "`%s`", grp)
	}
	initSkill.WriteString("\n\nLocal allowlist: ")
	initSkill.WriteString("`orchestration_mode`, `require_specialist_skills`, `git.push_policy`, ")
	initSkill.WriteString("`docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,max_followups_before_checkin,allow_agent_allow_once,auto_clean_on_delivery,receipt_ttl_days,update_check,update_check_ttl_hours}`, ")
	initSkill.WriteString("`workflow.{state_machine,plan_confirmation,sweep_gate,independent_triage,fix_verify_mode,siblings_checked_mode,findings_hygiene_mode,non_convergence_mode,lead_delegation_mode,triage_architect_trigger,multi_lane_partition,context_window_tokens}`, ")
	initSkill.WriteString("`specialists.{tailor_missing,min_match_score,ttl_days,installed_stale_days,model_routing,coordinator_model_routing,tier_map}`, ")
	initSkill.WriteString("`specialists.{architect_handoff,require_explicit_model,model_floor_enforcement,architect_provenance,coordinator_ack_pause,subagent_authority_enforcement}`, ")
	initSkill.WriteString("`simplify.{auto_sweep,dedup_prescreen,min_lines,test_min_lines,min_tokens,ignore_globs}`, ")
	initSkill.WriteString("`bar.{security_audit_mode,performance_audit_mode,docs_clarity_audit_mode,verifier_audit_mode,release_audit_mode,protected_files_mode}`.\n")

	// 3. README.md
	var readme strings.Builder
	readme.WriteString("# Synthetic Maldrek\n\n## Supported Harnesses\n\n")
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
	agentsMD := `# Maldrek

## Rolling Release Branch Rules

- Target **main** for non-releasable maintenance PRs (` + "`.github/**`" + ` except Copilot instructions, ` +
		"`tools/`" + `, ` + "`scripts/`" + `, ` + "`docs/nits/`" + `, ` + "`docs/findings.md`" + `, ` + "`docs/findings/`" + `, ` +
		"`CONTRIBUTING.md`" + `, ` + "`SECURITY.md`" + `, ` + "`CODE_OF_CONDUCT.md`" + `, ` + "`ACCESSIBILITY.md`" + `, ` +
		"`LICENSE`" + `, ` + "`.gitignore`" + `, ` + "`.gitattributes`" + `).

## Other Section

Notes here.
`

	return map[string]string{
		fileSiteCLIRef:        cliDoc.String(),
		fileSiteConfigRef:     cfgDoc.String(),
		fileSiteHarnessesRef:  harnessesDoc.String(),
		fileSiteBlueprintsRef: blueprintsDoc.String(),
		fileSiteConfigBuilder: "---\n---\n<div>Clean Config Builder UI</div>\n",
		"site/src/content/docs/guides/introduction.mdx": "---\ntitle: Introduction\n---\n\nClean Starlight MDX guide.\n",
		fileMaldrekInitSkill:                            initSkill.String(),
		"skills/maldrek-sweep/SKILL.md":                 "---\nname: maldrek-sweep\ndescription: Sweep skill.\n---\n\nClean skill.\n",
		fileREADME:                                      readme.String(),
		fileRoadmapMD:                                   "# Roadmap\n\n- Upcoming milestone.\n",
		fileHowItWorksDoc:                               how.String(),
		fileIntentDoc:                                   "# Owner Intent\n\nSingle static Go binary.\n",
		fileAgentsMD:                                    agentsMD,
		fileRulesAgentsMD:                               "# Standing Rules\n\nUse maldrek CLI.\n",
		fileCheckPRTargetGo:                             prTargetGo,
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
	if len(report.Checks) != 6 {
		t.Fatalf("expected 6 checks, got %d", len(report.Checks))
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
			name: "missing_leaf_command_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "maldrek findings record", "maldrek findings omitted")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "findings record",
		},
		{
			name: "missing_grouped_subcommand_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "[list | prune | clear]", "[list | clear]")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "skills cache prune",
		},
		{
			name: "missing_brace_grouped_subcommand_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "{install, check}", "{install}")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "hooks harness check",
		},
		{
			name: "missing_top_level_group_in_maldrek_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileMaldrekInitSkill] = strings.ReplaceAll(files[fileMaldrekInitSkill], "`scaffold-ci`", "`other`")
			},
			wantFile:   fileMaldrekInitSkill,
			wantSymbol: "scaffold-ci",
		},
		{
			name: "missing_skills_blueprints_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "maldrek skills blueprints", "maldrek skills omitted")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "skills blueprints",
		},
		{
			name: "missing_user_config_set_tier_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "maldrek user-config set-tier", "maldrek user-config omitted")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "user-config set-tier",
		},
		{
			name: "missing_spec_save_in_site_cli_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteCLIRef] = strings.ReplaceAll(files[fileSiteCLIRef], "maldrek spec save", "maldrek spec omitted")
			},
			wantFile:   fileSiteCLIRef,
			wantSymbol: "spec save",
		},
		{
			name: "missing_spec_group_in_maldrek_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileMaldrekInitSkill] = strings.ReplaceAll(files[fileMaldrekInitSkill], "`spec`", "`other`")
			},
			wantFile:   fileMaldrekInitSkill,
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
				// Remove `ignore_globs` from `[maldrek.simplify]` and its local allowlist row, leaving `tests.ignore_globs` intact.
				idx := strings.Index(files[fileSiteConfigRef], "#### `[maldrek.simplify]`")
				if idx < 0 {
					t.Fatal("missing simplify section in fixture")
				}
				head := files[fileSiteConfigRef][:idx]
				tail := strings.Replace(files[fileSiteConfigRef][idx:], "| `ignore_globs` | `val` |\n", "", 1)
				tail = strings.Replace(tail, "| `[maldrek.simplify]` | `ignore_globs` |\n", "", 1)
				files[fileSiteConfigRef] = head + tail
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "simplify.ignore_globs",
		},
		{
			name: "missing_local_allowlist_key_in_configuration_local_section",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `[maldrek.git]` | `push_policy` |\n", "", 1)
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "git.push_policy",
		},
		{
			name: "missing_local_allowlist_key_in_maldrek_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileMaldrekInitSkill] = strings.ReplaceAll(files[fileMaldrekInitSkill], "docs.{timezone,clock_format}", "docs.{timezone}")
			},
			wantFile:   fileMaldrekInitSkill,
			wantSymbol: "docs.clock_format",
		},
		{
			name: "missing_specialists_tier_map_in_configuration_local_section",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `[maldrek.specialists]` | `tier_map` |\n", "", 1)
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "specialists.tier_map",
		},
		{
			name: "missing_specialists_model_routing_in_maldrek_init_skill",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileMaldrekInitSkill] = strings.ReplaceAll(
					files[fileMaldrekInitSkill],
					"model_routing,coordinator_model_routing,tier_map",
					"coordinator_model_routing,tier_map",
				)
			},
			wantFile:   fileMaldrekInitSkill,
			wantSymbol: "specialists.model_routing",
		},
		{
			name: "missing_bar_verifier_audit_mode_in_site_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `verifier_audit_mode` | `val` |\n", "", 1)
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `[maldrek.bar]` | `verifier_audit_mode` |\n", "", 1)
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "bar.verifier_audit_mode",
		},
		{
			name: "missing_bar_release_audit_paths_in_site_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `release_audit_paths` | `val` |\n", "", 1)
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "bar.release_audit_paths",
		},
		{
			name: "missing_specialists_architect_handoff_in_site_configuration_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `architect_handoff` | `val` |\n", "", 1)
				files[fileSiteConfigRef] = strings.Replace(files[fileSiteConfigRef], "| `[maldrek.specialists]` | `architect_handoff` |\n", "", 1)
			},
			wantFile:   fileSiteConfigRef,
			wantSymbol: "specialists.architect_handoff",
		},
	})
}

func TestExtractDocumentedConfigKeys_NestedTierMapSubtables(t *testing.T) {
	t.Parallel()

	doc := "# Config\n\n" +
		"Configure `[maldrek.specialists.tier_map.<harness>]` in user or local config.\n\n" +
		"```toml\n" +
		"[maldrek.specialists.tier_map.antigravity]\n" +
		"lightweight = \"fast\"\n" +
		"[maldrek.specialists.tier_map.antigravity.domains]\n" +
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
	tomlOnly := "```toml\n[maldrek.specialists.tier_map.claude]\nflagship = \"opus\"\n```\n"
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
	if len(localKeys) != 50 {
		t.Errorf("collectLocalAllowlistKeys() len = %d, want 50: %v", len(localKeys), localKeys)
	}
	for _, want := range []string{
		"hygiene.allow_agent_allow_once",
		"hygiene.auto_clean_on_delivery",
		"hygiene.receipt_ttl_days",
		"hygiene.update_check",
		"hygiene.update_check_ttl_hours",
		"workflow.state_machine",
		"workflow.plan_confirmation",
		"workflow.sweep_gate",
		"workflow.independent_triage",
		"workflow.fix_verify_mode",
		"workflow.siblings_checked_mode",
		"workflow.findings_hygiene_mode",
		"workflow.non_convergence_mode",
		"workflow.lead_delegation_mode",
		"workflow.triage_architect_trigger",
		"specialists.model_routing",
		"specialists.coordinator_model_routing",
		"specialists.tier_map",
		"specialists.require_explicit_model",
		"specialists.model_floor_enforcement",
		"specialists.architect_provenance",
		"specialists.coordinator_ack_pause",
		"specialists.subagent_authority_enforcement",
		"simplify.auto_sweep",
		"bar.docs_clarity_audit_mode",
		"bar.protected_files_mode",
		"bar.verifier_audit_mode",
	} {
		if !slices.Contains(localKeys, want) {
			t.Errorf("collectLocalAllowlistKeys() missing %q", want)
		}
	}

	schemaKeys := collectAllConfigSchemaKeys()
	if len(schemaKeys) != 83 {
		t.Errorf("collectAllConfigSchemaKeys() len = %d, want 83: %v", len(schemaKeys), schemaKeys)
	}
	for _, want := range []string{
		"hygiene.auto_clean_on_delivery",
		"hygiene.receipt_ttl_days",
		"hygiene.update_check",
		"hygiene.update_check_ttl_hours",
		"hygiene.config_anti_tamper",
		"bar.protected_files_mode",
		"workflow.state_machine",
		"workflow.plan_confirmation",
		"workflow.sweep_gate",
		"workflow.independent_triage",
		"workflow.fix_verify_mode",
		"workflow.siblings_checked_mode",
		"workflow.findings_hygiene_mode",
		"workflow.non_convergence_mode",
		"workflow.lead_delegation_mode",
		"workflow.triage_architect_trigger",
		"specialists.model_routing",
		"specialists.coordinator_model_routing",
		"specialists.tier_map",
		"specialists.architect_handoff",
		"specialists.require_explicit_model",
		"specialists.model_floor_enforcement",
		"specialists.architect_provenance",
		"specialists.coordinator_ack_pause",
		"specialists.subagent_authority_enforcement",
		"bar.docs_clarity_audit_mode",
		"bar.docs_clarity_audit_paths",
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
	if len(topGroups) != 21 {
		t.Errorf("collectCLICommands() topGroups len = %d, want 21: %v", len(topGroups), topGroups)
	}
	for _, grp := range []string{"audit", "clean", "spec", "workflow"} {
		if !slices.Contains(topGroups, grp) {
			t.Errorf("collectCLICommands() topGroups missing %q: %v", grp, topGroups)
		}
	}
	for _, want := range []string{
		"audit",
		"audit prep",
		"audit stamp",
		"audit status",
		"audit clear",
		"clean",
		"skills blueprints",
		"user-config set-tier",
		"spec",
		"spec save",
		"spec validate",
		"spec show",
		"spec clear",
		"workflow",
		"workflow init",
		"workflow plan",
		"workflow confirm",
		"workflow status",
		"workflow advance",
		"workflow task add",
		"workflow task record",
		"workflow task remove",
		"workflow reset",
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
			name: "missing_harness_in_site_ai_coding_tools_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteHarnessesRef] = strings.ReplaceAll(files[fileSiteHarnessesRef], "| `amp` | Amp |\n", "")
			},
			wantFile:   fileSiteHarnessesRef,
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
			name: "missing_blueprint_in_site_skill_blueprints_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteBlueprintsRef] = strings.ReplaceAll(files[fileSiteBlueprintsRef], "- `game-dev`\n", "")
			},
			wantFile:   fileSiteBlueprintsRef,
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
			name: "missing_verifier_blueprint_in_site_skill_blueprints_md",
			mutate: func(_ *testing.T, files map[string]string) {
				files[fileSiteBlueprintsRef] = strings.ReplaceAll(files[fileSiteBlueprintsRef], "- `verifier`\n", "")
			},
			wantFile:   fileSiteBlueprintsRef,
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
				files[fileAgentsMD] = "# Maldrek\n\n## Unrelated Rules\n\nNothing here.\n"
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
		{"src_path_in_skill", "skills/maldrek-sweep/SKILL.md", "\nEdit src/stewardkit/cli.py.\n", 0},
		{"uvx_in_site_md", fileSiteConfigRef, "\nInstall with uvx stewardkit.\n", 0},
		{"pip_in_site_mdx", "site/src/content/docs/guides/introduction.mdx", "\nRun pip install maldrek.\n", 0},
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
		if len(checksRaw) != 6 {
			t.Fatalf("expected 6 checks in JSON, got %d", len(checksRaw))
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

func TestListSiteDocFiles_RejectsSymlink(t *testing.T) {
	t.Parallel()
	dir := materializeSyntheticRepo(t, t.TempDir(), buildSyntheticRepoFiles(t))

	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	linkPath := filepath.Join(dir, filepath.FromSlash(siteContentDocsDir), "linked.md")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlinks unavailable in test environment: %v", err)
	}

	rootHandle, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer rootHandle.Close()

	if _, err := listSiteDocFiles(rootHandle); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("listSiteDocFiles() error = %v, want ErrSymlinkOrJunction", err)
	}

	report, err := CheckDocsParity(dir)
	if err != nil {
		t.Fatalf("CheckDocsParity error: %v", err)
	}
	if report.OK {
		t.Fatalf("expected report.OK == false when site docs contain a symlink")
	}
	chk := findCheck(t, report, checkNoLegacyPythonDrift)
	if chk.OK || len(chk.Violations) == 0 {
		t.Fatalf("expected %s violation for symlinked site doc, got %+v", checkNoLegacyPythonDrift, chk)
	}
}

func TestCheckDocsParity_NoInternalLeaks(t *testing.T) {
	t.Parallel()

	t.Run("negative_non_leaks_and_excluded_files", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files[fileREADME] += "\nWe call applyProfileDefaults and store backups in AWS S3.\n"
		files[fileRoadmapMD] += "\nFuture S3 artifact caching support.\n"
		files[fileSiteConfigBuilder] += "<p>Uses applyProfileDefaults with S3 storage.</p>\n"
		files["site/src/content/docs/guides/introduction.mdx"] += "\nAWS S3 and applyProfileDefaults are safe.\n"

		// Excluded internal, skill, rule, and historical files may mention internal symbols.
		leakSample := "\ninternal/config/schema.go TestUniversal TestUniversalFoo ProfileDefaults Turn-0 scratchpad-propose pre_invocation_detector not_applicable api_network_realtime Cobra sibling-sink red-hat theater S0 S1 S2 S4 S5 S6 S7 S7A S7B S8 S8B S9 S10\n"
		files[fileHowItWorksDoc] += leakSample
		files[fileIntentDoc] += leakSample
		files["docs/tests.md"] = "# Tests\n" + leakSample
		files[fileAgentsMD] += leakSample
		files["CLAUDE.md"] = "# Claude\n" + leakSample
		files[fileRulesAgentsMD] += leakSample
		files["skills/maldrek-sweep/SKILL.md"] += leakSample
		files["CHANGELOG.md"] = "# Changelog\n" + leakSample

		dir := materializeSyntheticRepo(t, t.TempDir(), files)
		report, err := CheckDocsParity(dir)
		if err != nil {
			t.Fatalf("CheckDocsParity error: %v", err)
		}
		if !report.OK {
			t.Fatalf("expected no false positives, got violations=%+v", report.Violations)
		}
		chk := findCheck(t, report, checkNoInternalLeaks)
		if !chk.OK || len(chk.Violations) != 0 {
			t.Fatalf("expected %s to pass with 0 violations, got %+v", checkNoInternalLeaks, chk)
		}
	})

	t.Run("prose_owner_allowlisted_and_historical_changelog", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files[fileREADME] += "\nUse `--owner-approved`, `product-owner`, CODEOWNERS, owner/repo, <owner>/<repo>, owner-only, `owner_confirmed`, ownership, and https://github.com/owner/repo.\n"
		files[fileChangelogMD] = "# Changelog\n\n## [Unreleased]\n\n- Improved clarity for your workflow.\n\n## [3.0.2] - 2026-12-31\n\n- Historical entry noting owner approval.\n"
		files[fileHowItWorksDoc] += "\nOnce the owner approves in chat.\n"

		dir := materializeSyntheticRepo(t, t.TempDir(), files)
		report, err := CheckDocsParity(dir)
		if err != nil {
			t.Fatalf("CheckDocsParity error: %v", err)
		}
		if !report.OK {
			t.Fatalf("expected no prose owner false positives, got violations=%+v", report.Violations)
		}
		chk := findCheck(t, report, checkNoInternalLeaks)
		if !chk.OK || len(chk.Violations) != 0 {
			t.Fatalf("expected %s to pass with 0 violations, got %+v", checkNoInternalLeaks, chk)
		}
	})

	leakCases := []struct {
		name       string
		target     string
		payload    string
		wantSymbol string
	}{
		{"internal_path_in_site_mdx", "site/src/content/docs/guides/introduction.mdx", "\nSee internal/config/schema.go.\n", "internal/"},
		{"cobra_in_site_md", fileSiteCLIRef, "\nPowered by Cobra flags.\n", "Cobra"},
		{"profile_defaults_in_config_builder", fileSiteConfigBuilder, "\n// ProfileDefaults fallback\n", "ProfileDefaults"},
		{"turn_zero_in_readme", fileREADME, "\nOn Turn-0 run init.\n", "Turn-0"},
		{"test_universal_in_readme", fileREADME, "\nSee TestUniversalLanguageParityContract.\n", "TestUniversal"},
		{"scratchpad_propose_in_readme", fileREADME, "\nUses scratchpad-propose mode.\n", "scratchpad-propose"},
		{"pre_invocation_detector_in_readme", fileREADME, "\nRuns pre_invocation_detector.\n", "pre_invocation_detector"},
		{"not_applicable_in_readme", fileREADME, "\nMarked not_applicable.\n", "not_applicable"},
		{"api_network_realtime_in_readme", fileREADME, "\nPreset api_network_realtime.\n", "api_network_realtime"},
		{"sibling_sink_in_readme", fileREADME, "\nCheck each sibling-sink.\n", "sibling-sink"},
		{"red_hat_theater_in_readme", fileREADME, "\nDrop red-hat theater.\n", "red-hat theater"},
		{"phase_s4_in_roadmap", fileRoadmapMD, "\nPhase S4 completed.\n", "S4"},
		{"phase_s7a_in_roadmap", fileRoadmapMD, "\nPhase S7A gate.\n", "S7A"},
		{"phase_s8b_in_roadmap", fileRoadmapMD, "\nPhase S8B audit.\n", "S8B"},
		{"phase_s10_in_roadmap", fileRoadmapMD, "\nPhase S10 delivery.\n", "S10"},
		{"prose_owner_in_site_cli_md", fileSiteCLIRef, "\nOnce the owner approves in chat.\n", "owner"},
		{"prose_owner_in_readme", fileREADME, "\nAsk the owner before running.\n", "owner"},
		{"prose_owner_in_config_builder", fileSiteConfigBuilder, "\n<p>Requires owner sign-off.</p>\n", "owner"},
		{"prose_owner_possessive_and_backtick_phrase", fileREADME, "\nCheck `the owner's plan` first.\n", "owner's"},
	}

	t.Run("prose_owner_in_changelog_unreleased", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files[fileChangelogMD] = "# Changelog\n\n## [Unreleased]\n\n- Wait until the owner approves.\n\n## [3.0.2] - 2026-12-31\n\n- Historical owner entry should be ignored.\n"
		dir := materializeSyntheticRepo(t, t.TempDir(), files)

		report, err := CheckDocsParity(dir)
		if err != nil {
			t.Fatalf("CheckDocsParity error: %v", err)
		}
		if report.OK {
			t.Fatalf("expected report.OK == false for prose owner in CHANGELOG.md [Unreleased]")
		}
		chk := findCheck(t, report, checkNoInternalLeaks)
		if len(chk.Violations) != 1 {
			t.Fatalf("expected exactly 1 violation (only [Unreleased], not [3.0.2]), got %+v", chk.Violations)
		}
		v := chk.Violations[0]
		if v.File != fileChangelogMD || v.Line != 5 || v.Symbol != "owner" {
			t.Errorf("unexpected violation: %+v (want file=%q line=5 symbol=%q)", v, fileChangelogMD, "owner")
		}
	})

	for _, tc := range leakCases {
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
			chk := findCheck(t, report, checkNoInternalLeaks)
			if chk.OK || len(chk.Violations) == 0 {
				t.Fatalf("expected %s violation, got %+v", checkNoInternalLeaks, chk)
			}
			matched := false
			for _, v := range chk.Violations {
				if v.File == tc.target && v.Line > 0 && v.Symbol == tc.wantSymbol {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("expected violation file=%q line>0 symbol=%q, got %+v", tc.target, tc.wantSymbol, chk.Violations)
			}
		})
	}
}

func TestLegacyPythonDriftScansSkillReferences(t *testing.T) {
	t.Parallel()

	t.Run("catches_legacy_drift_in_reference_md", func(t *testing.T) {
		t.Parallel()
		files := buildSyntheticRepoFiles(t)
		files["skills/maldrek-init/references/details.md"] = "# Details\nRun `pip install maldrek` to install.\n"
		dir := materializeSyntheticRepo(t, t.TempDir(), files)

		report, err := CheckDocsParity(dir)
		if err != nil {
			t.Fatalf("CheckDocsParity error: %v", err)
		}
		chk := findCheck(t, report, checkNoLegacyPythonDrift)
		if chk.OK || len(chk.Violations) == 0 {
			t.Fatalf("expected %s violation for legacy drift in references/details.md, got %+v", checkNoLegacyPythonDrift, chk)
		}
		found := false
		for _, v := range chk.Violations {
			if v.File == "skills/maldrek-init/references/details.md" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected violation on skills/maldrek-init/references/details.md, got %+v", chk.Violations)
		}
	})

	t.Run("rejects_symlink_in_references_dir", func(t *testing.T) {
		t.Parallel()
		dir := materializeSyntheticRepo(t, t.TempDir(), buildSyntheticRepoFiles(t))
		refsDir := filepath.Join(dir, "skills", "maldrek-init", "references")
		if err := os.MkdirAll(refsDir, 0o755); err != nil {
			t.Fatalf("mkdir references: %v", err)
		}
		outside := filepath.Join(t.TempDir(), "outside.md")
		if err := os.WriteFile(outside, []byte("# Outside\n"), 0o644); err != nil {
			t.Fatalf("write outside: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(refsDir, "linked.md")); err != nil {
			t.Skipf("symlinks unavailable in test environment: %v", err)
		}

		rootHandle, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer rootHandle.Close()

		if _, err := listMaldrekSkillDocs(rootHandle); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("listMaldrekSkillDocs() error = %v, want ErrSymlinkOrJunction", err)
		}
	})
}
