package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

func omcAmpleDisk(_ string) (float64, error) {
	return 50.0, nil
}

func omcStrPtr(s string) *string     { return &s }
func omcBoolPtr(b bool) *bool        { return &b }
func omcFloatPtr(f float64) *float64 { return &f }

func omcMakeKit(t *testing.T, root string) string {
	t.Helper()
	kit := filepath.Join(root, "kit")
	writeFixtureFile(t, kit, "plugin.json", `{
  "name": "stewardkit",
  "version": "1.0.0",
  "description": "Workflow kit plugin",
  "suggestedPrompts": ["Prompt 1", "Prompt 2", "Prompt 3"]
}
`)
	writeFixtureFile(t, kit, ".claude-plugin/plugin.json", `{
  "name": "stewardkit",
  "version": "1.0.0",
  "skills": "./skills"
}
`)
	writeFixtureFile(t, kit, "rules/AGENTS.md", "# Standing Workflow Rules\n")
	for _, skill := range installer.ManagedSkillNames {
		writeFixtureFile(
			t,
			kit,
			filepath.ToSlash(filepath.Join("skills", skill, "SKILL.md")),
			fmt.Sprintf(
				"---\nname: %s\ndescription: Description for %s\n---\n\n# %s\n\n## When to use\n\nUse %s.\n\n## Procedure\n\nFollow steps.\n\n## Pitfalls\n\nAvoid mistakes.\n\n## Verification\n\nVerify results.\n",
				skill, skill, skill, skill,
			),
		)
	}
	return kit
}

func omcInitGitWithFeatureCommit(t *testing.T, repo, branch string) {
	t.Helper()
	writeFixtureFile(t, repo, "src/service.py", "VALUE = 1\n")
	initGitFixture(t, repo, "main")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "initial")
	runGitFixture(t, repo, "checkout", "-b", branch)
	writeFixtureFile(t, repo, "src/service.py", "VALUE = 2\n")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "update service")
}

func omcFindCheck(t *testing.T, list []checks.CheckResult, name string) checks.CheckResult {
	t.Helper()
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, list)
	return checks.CheckResult{}
}

func omcDomainSet(domains []skills.DomainSkillMatch) map[string]bool {
	out := make(map[string]bool, len(domains))
	for _, d := range domains {
		out[d.Domain] = true
	}
	return out
}

func omcInstallMode() string {
	if runtime.GOOS == "windows" {
		return "copy"
	}
	return "symlink"
}

func omcInstallGlobalAll(t *testing.T, ctx context.Context, kit, home string) {
	t.Helper()
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		KitRoot:    kit,
		HomeDir:    home,
		Mode:       omcInstallMode(),
		InstallAll: true,
	}); err != nil {
		t.Fatalf("InstallGlobal(%s) failed: %v", filepath.Base(home), err)
	}
}

func omcInitStrictTailorOffRepo(t *testing.T, ctx context.Context, repo, mode, branch string) {
	t.Helper()
	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		Profile:                 omcStrPtr("strict"),
		OrchestrationMode:       omcStrPtr(mode),
		Harnesses:               []string{"claude"},
		RequireSpecialistSkills: omcBoolPtr(true),
		RequireTestsDocParity:   omcBoolPtr(false),
		MinFreeDiskGB:           omcFloatPtr(0.0),
	}); err != nil {
		t.Fatalf("InitRepo(%s) failed: %v", mode, err)
	}
	repoCfg, err := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", mode, err)
	}
	repoCfg.Specialists.TailorMissing = "off"
	if _, err := config.WriteConfig(repo, repoCfg, false); err != nil {
		t.Fatalf("WriteConfig(%s off) failed: %v", mode, err)
	}
	omcInitGitWithFeatureCommit(t, repo, branch)
}

func omcAssertModeHumanPhrases(t *testing.T, mode, label, output, singleAbsent, autoPresent, subagentsPresent string) {
	t.Helper()
	switch mode {
	case "single-agent":
		if !strings.Contains(output, "advisory in single-agent mode; specialist skills not required") ||
			strings.Contains(output, singleAbsent) {
			t.Errorf("[%s] unexpected %s:\n%s", mode, label, output)
		}
	case "auto":
		if !strings.Contains(output, autoPresent) ||
			!strings.Contains(output, "Phased Single-Agent Fallback") {
			t.Errorf("[%s] unexpected %s:\n%s", mode, label, output)
		}
	default:
		if !strings.Contains(output, subagentsPresent) ||
			strings.Contains(output, "Phased Single-Agent Fallback") {
			t.Errorf("[%s] unexpected %s:\n%s", mode, label, output)
		}
	}
}

func TestOrchestrationModeMatrixDoctorSkillsSweepPrepConfigAndSync(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := makeTempDirResolved(t)
	kit := omcMakeKit(t, tmp)
	home := filepath.Join(tmp, "home")
	omcInstallGlobalAll(t, ctx, kit, home)

	for _, mode := range []string{"subagents", "auto", "single-agent"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			repo := filepath.Join(tmp, "repo_"+strings.ReplaceAll(mode, "-", "_"))
			// Explicitly test legacy tailor_missing = "off" pause/fail contract across all orchestration modes.
			omcInitStrictTailorOffRepo(t, ctx, repo, mode, "feat/mode-contract")

			// 0. config & sync honor orchestration_mode cleanly
			code, cfgJSON, errOut := runCLI(t, nil, "config", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("[%s] config --json failed (%d): out=%s err=%s", mode, code, cfgJSON, errOut)
			}
			var cfgPayload map[string]any
			if err := json.Unmarshal([]byte(cfgJSON), &cfgPayload); err != nil {
				t.Fatalf("[%s] invalid config JSON: %v\n%s", mode, err, cfgJSON)
			}
			cfgInner, _ := cfgPayload["config"].(map[string]any)
			if cfgInner["orchestration_mode"] != mode || cfgPayload["mode"] != "project" || cfgPayload["profile"] != "strict" {
				t.Errorf("[%s] unexpected config payload: mode=%v profile=%v orch=%v",
					mode, cfgPayload["mode"], cfgPayload["profile"], cfgInner["orchestration_mode"])
			}

			code, syncJSON, errOut := runCLI(t, nil, "sync", repo, "--check", "--json")
			if code != 0 {
				t.Fatalf("[%s] sync --check --json failed (%d): out=%s err=%s", mode, code, syncJSON, errOut)
			}
			var syncPayload map[string]any
			if err := json.Unmarshal([]byte(syncJSON), &syncPayload); err != nil {
				t.Fatalf("[%s] invalid sync JSON: %v", mode, err)
			}
			if syncPayload["ok"] != true {
				t.Errorf("[%s] sync --check ok=%v, want true", mode, syncPayload["ok"])
			}

			// 1. doctor: single-agent skips specialists with PASS; auto/subagents FAIL with remediation hint,
			//    and --allow-missing-specialists downgrades FAIL -> WARN.
			docRep, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
				HomeDir:     home,
				KitRoot:     kit,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] RunDoctor failed: %v", mode, err)
			}
			specChk := omcFindCheck(t, docRep.Checks, "specialists")
			syncChk := omcFindCheck(t, docRep.Checks, "repo_sync")
			if syncChk.Status != checks.StatusPass {
				t.Errorf("[%s] doctor repo_sync = %+v, want PASS", mode, syncChk)
			}
			if mode == "single-agent" {
				if doctor.HasFailures(docRep.Checks) {
					t.Errorf("[%s] doctor expected 0 failures, got checks=%+v", mode, docRep.Checks)
				}
				if specChk.Status != checks.StatusPass || !strings.Contains(specChk.Detail, "skipped (orchestration_mode = single-agent)") {
					t.Errorf("[%s] unexpected specialists check: %+v", mode, specChk)
				}
			} else {
				if !doctor.HasFailures(docRep.Checks) {
					t.Errorf("[%s] doctor expected failures when specialists missing", mode)
				}
				if specChk.Status != checks.StatusFail {
					t.Errorf("[%s] specialists status = %q, want FAIL", mode, specChk.Status)
				}
				if !strings.Contains(specChk.Detail, "orchestration_mode = 'single-agent'") ||
					!strings.Contains(specChk.Detail, "--allow-missing-specialists") {
					t.Errorf("[%s] specialists detail missing remediation hint: %q", mode, specChk.Detail)
				}

				// --allow-missing-specialists downgrades FAIL -> WARN and exits 0
				code, docAllowJSON, errOut := runCLI(t, nil,
					"doctor", repo,
					"--home", home,
					"--kit-root", kit,
					"--min-free-disk-gb", "0",
					"--allow-missing-specialists",
					"--json",
				)
				if code != 0 {
					t.Fatalf("[%s] doctor --allow-missing-specialists expected exit 0, got %d (out=%s err=%s)",
						mode, code, docAllowJSON, errOut)
				}
				var docAllowPayload struct {
					OK     bool                 `json:"ok"`
					Checks []checks.CheckResult `json:"checks"`
				}
				if err := json.Unmarshal([]byte(docAllowJSON), &docAllowPayload); err != nil {
					t.Fatalf("[%s] invalid doctor JSON: %v", mode, err)
				}
				if !docAllowPayload.OK {
					t.Errorf("[%s] doctor --allow-missing-specialists ok=false, want true", mode)
				}
				allowSpec := omcFindCheck(t, docAllowPayload.Checks, "specialists")
				if allowSpec.Status != checks.StatusWarn || !strings.Contains(allowSpec.Detail, "--allow-missing-specialists") {
					t.Errorf("[%s] --allow-missing-specialists specialists = %+v, want WARN with flag hint", mode, allowSpec)
				}
			}

			// 1b. doctor with require_specialist_skills = false: never FAILs across any orchestration_mode
			//     - Empty default catalog -> PASS across all modes
			//     - Explicit custom catalog -> PASS in single-agent, WARN with catalog in subagents/auto
			repoNoReq := filepath.Join(tmp, "repo_noreq_"+strings.ReplaceAll(mode, "-", "_"))
			if _, err := installer.InitRepo(ctx, repoNoReq, installer.InitOptions{
				Profile:                 omcStrPtr("standard"),
				OrchestrationMode:       omcStrPtr(mode),
				Harnesses:               []string{"claude"},
				RequireSpecialistSkills: omcBoolPtr(false),
				RequireTestsDocParity:   omcBoolPtr(false),
				MinFreeDiskGB:           omcFloatPtr(0.0),
			}); err != nil {
				t.Fatalf("[%s] InitRepo(noreq) failed: %v", mode, err)
			}
			noReqDoc, err := doctor.RunDoctor(ctx, repoNoReq, doctor.DoctorOptions{
				HomeDir:     home,
				KitRoot:     kit,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] RunDoctor(noreq) failed: %v", mode, err)
			}
			if doctor.HasFailures(noReqDoc.Checks) {
				t.Errorf("[%s] require_specialist_skills=false should not fail doctor: %+v", mode, noReqDoc.Checks)
			}
			noReqSpec := omcFindCheck(t, noReqDoc.Checks, "specialists")
			if noReqSpec.Status != checks.StatusPass {
				t.Errorf("[%s] noreq default empty catalog specialists = %+v, want PASS", mode, noReqSpec)
			}

			const customCatalog = "https://example.com/custom-catalog"
			noReqCfg, err := config.Load(ctx, repoNoReq, config.LoadOptions{DisableLocal: true, DisableUser: true})
			if err != nil {
				t.Fatalf("[%s] Load(noreq) failed: %v", mode, err)
			}
			noReqCfg.RecommendedSpecialistCatalog = customCatalog
			noReqCfg.Specialists.TailorMissing = "off"
			if _, err := config.WriteConfig(repoNoReq, noReqCfg, false); err != nil {
				t.Fatalf("[%s] WriteConfig(noreq custom catalog) failed: %v", mode, err)
			}
			noReqCatDoc, err := doctor.RunDoctor(ctx, repoNoReq, doctor.DoctorOptions{
				HomeDir:     home,
				KitRoot:     kit,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] RunDoctor(noreq custom catalog) failed: %v", mode, err)
			}
			noReqCatSpec := omcFindCheck(t, noReqCatDoc.Checks, "specialists")
			if mode == "single-agent" {
				if noReqCatSpec.Status != checks.StatusPass {
					t.Errorf("[%s] noreq custom catalog specialists = %+v, want PASS", mode, noReqCatSpec)
				}
			} else if noReqCatSpec.Status != checks.StatusWarn || !strings.Contains(noReqCatSpec.Detail, customCatalog) {
				t.Errorf("[%s] noreq custom catalog specialists = %+v, want WARN with custom catalog", mode, noReqCatSpec)
			}

			// 2. skills list (API + CLI JSON & human)
			inv, err := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
				RepoRoot: repo,
				HomeDir:  home,
			})
			if err != nil {
				t.Fatalf("[%s] DiscoverSkills failed: %v", mode, err)
			}
			if inv.OrchestrationMode != mode {
				t.Errorf("[%s] inventory.OrchestrationMode = %q, want %q", mode, inv.OrchestrationMode, mode)
			}

			code, listOut, errOut := runCLI(t, nil, "skills", "list", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("[%s] skills list --json failed (%d): %s %s", mode, code, listOut, errOut)
			}
			var listJSON map[string]any
			if err := json.Unmarshal([]byte(listOut), &listJSON); err != nil {
				t.Fatalf("[%s] invalid skills list JSON: %v", mode, err)
			}
			if listJSON["orchestration_mode"] != mode {
				t.Errorf("[%s] skills list JSON orchestration_mode = %v, want %q", mode, listJSON["orchestration_mode"], mode)
			}

			code, listHuman, errOut := runCLI(t, nil, "skills", "list", repo, "--home", home)
			if code != 0 {
				t.Fatalf("[%s] skills list human failed (%d): %s %s", mode, code, listHuman, errOut)
			}
			omcAssertModeHumanPhrases(t, mode, "skills list human", listHuman,
				"require_specialist_skills = true", "when delegating", "require_specialist_skills = true")

			// 3. skills match <query> (CLI JSON & human)
			code, queryOut, errOut := runCLI(t, nil, "skills", "match", "backend", "--repo", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("[%s] skills match --json failed (%d): %s %s", mode, code, queryOut, errOut)
			}
			var queryJSON map[string]any
			if err := json.Unmarshal([]byte(queryOut), &queryJSON); err != nil {
				t.Fatalf("[%s] invalid skills match JSON: %v", mode, err)
			}
			if queryJSON["orchestration_mode"] != mode {
				t.Errorf("[%s] skills match JSON orchestration_mode = %v, want %q", mode, queryJSON["orchestration_mode"], mode)
			}

			code, queryHuman, errOut := runCLI(t, nil, "skills", "match", "backend", "--repo", repo, "--home", home)
			if code != 0 {
				t.Fatalf("[%s] skills match human failed (%d): %s %s", mode, code, queryHuman, errOut)
			}
			omcAssertModeHumanPhrases(t, mode, "skills match human", queryHuman,
				"pause for owner approval", "pause for owner approval when delegating", "pause for owner approval)")

			// 4. skills match --from-diff (API + CLI JSON & human)
			_, routing, _, err := skills.MatchSkillsFromDiff(ctx, repo, skills.MatchFromDiffOptions{
				HomeDir: home,
			})
			if err != nil {
				t.Fatalf("[%s] MatchSkillsFromDiff failed: %v", mode, err)
			}
			if routing.OrchestrationMode != mode {
				t.Errorf("[%s] routing.OrchestrationMode = %q, want %q", mode, routing.OrchestrationMode, mode)
			}
			domNames := omcDomainSet(routing.Domains)
			if mode == "single-agent" {
				if routing.PauseRequired || domNames["git-workflow"] || domNames["triage"] {
					t.Errorf("[%s] single-agent routing should not pause or include git-workflow/triage: %+v", mode, routing)
				}
			} else {
				if !routing.PauseRequired || !domNames["git-workflow"] || !domNames["triage"] {
					t.Errorf("[%s] routing expected PauseRequired + git-workflow + triage: %+v", mode, routing)
				}
			}

			wantPauseCode := 0
			if mode != "single-agent" {
				wantPauseCode = cli.ExitCodePauseRequired
			}
			code, diffOut, errOut := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home, "--json")
			if code != wantPauseCode {
				t.Fatalf("[%s] skills match --from-diff --json exit=%d, want %d: %s %s", mode, code, wantPauseCode, diffOut, errOut)
			}
			var diffJSON map[string]any
			if err := json.Unmarshal([]byte(diffOut), &diffJSON); err != nil {
				t.Fatalf("[%s] invalid diff JSON: %v", mode, err)
			}
			if diffJSON["orchestration_mode"] != mode || diffJSON["pause_required"] != (mode != "single-agent") {
				t.Errorf("[%s] unexpected diff JSON: orch=%v pause=%v", mode, diffJSON["orchestration_mode"], diffJSON["pause_required"])
			}

			code, diffHuman, errOut := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home)
			if code != wantPauseCode {
				t.Fatalf("[%s] skills match --from-diff human exit=%d, want %d: %s %s", mode, code, wantPauseCode, diffHuman, errOut)
			}
			switch mode {
			case "single-agent":
				if !strings.Contains(diffHuman, "advisory in single-agent mode; specialist skills not required") ||
					strings.Contains(diffHuman, "WARN") ||
					strings.Contains(diffHuman, "require_specialist_skills") {
					t.Errorf("[%s] unexpected diff human:\n%s", mode, diffHuman)
				}
			case "auto":
				if !strings.Contains(diffHuman, "WARN") ||
					!strings.Contains(diffHuman, "when delegating") ||
					!strings.Contains(diffHuman, "Phased Single-Agent Fallback") {
					t.Errorf("[%s] unexpected diff human:\n%s", mode, diffHuman)
				}
			default:
				if !strings.Contains(diffHuman, "WARN") ||
					!strings.Contains(diffHuman, "pause") ||
					strings.Contains(diffHuman, "Phased Single-Agent Fallback") {
					t.Errorf("[%s] unexpected diff human:\n%s", mode, diffHuman)
				}
			}

			// 5. sweep-prep (API + CLI JSON & human + bundle Markdown)
			spRep, err := sweepprep.PrepareSweep(ctx, repo, sweepprep.SweepOptions{
				HomeDir:     home,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] PrepareSweep failed: %v", mode, err)
			}
			if !spRep.OK || spRep.OrchestrationMode != mode || spRep.SpecialistRouting == nil || spRep.SpecialistRouting.OrchestrationMode != mode {
				t.Fatalf("[%s] unexpected sweep-prep report: ok=%v mode=%q routing=%+v",
					mode, spRep.OK, spRep.OrchestrationMode, spRep.SpecialistRouting)
			}
			wantModeBullet := fmt.Sprintf("- **Orchestration Mode:** `%s`", mode)
			if !strings.Contains(spRep.BundleMarkdown, wantModeBullet) {
				t.Errorf("[%s] bundle missing %q", mode, wantModeBullet)
			}
			spDomains := omcDomainSet(spRep.SpecialistRouting.Domains)
			switch mode {
			case "single-agent":
				if spRep.SpecialistRouting.PauseRequired || spDomains["git-workflow"] || spDomains["triage"] {
					t.Errorf("[%s] sweep-prep single-agent routing mismatch: %+v", mode, spRep.SpecialistRouting)
				}
				wantAdvisory := "_Advisory only (`orchestration_mode = single-agent`): subagent delegation is inactive; specialist binding and pause checks are not required._"
				if !strings.Contains(spRep.BundleMarkdown, wantAdvisory) || strings.Contains(spRep.BundleMarkdown, "**Pause Required") {
					t.Errorf("[%s] unexpected single-agent bundle markdown", mode)
				}
			case "auto":
				if !spRep.SpecialistRouting.PauseRequired || !spDomains["git-workflow"] || !spDomains["triage"] {
					t.Errorf("[%s] sweep-prep auto routing mismatch: %+v", mode, spRep.SpecialistRouting)
				}
				if !strings.Contains(spRep.BundleMarkdown, "**Pause Required (when delegating):**") ||
					!strings.Contains(spRep.BundleMarkdown, "Phased Single-Agent Fallback") {
					t.Errorf("[%s] unexpected auto bundle markdown", mode)
				}
			default:
				if !spRep.SpecialistRouting.PauseRequired || !spDomains["git-workflow"] || !spDomains["triage"] {
					t.Errorf("[%s] sweep-prep subagents routing mismatch: %+v", mode, spRep.SpecialistRouting)
				}
				if !strings.Contains(spRep.BundleMarkdown, "**Pause Required:**") ||
					strings.Contains(spRep.BundleMarkdown, "**Pause Required (when delegating):**") {
					t.Errorf("[%s] unexpected subagents bundle markdown", mode)
				}
			}

			code, spOut, errOut := runCLI(t, nil, "sweep-prep", repo, "--home", home, "--json")
			if code != wantPauseCode {
				t.Fatalf("[%s] sweep-prep --json exit=%d, want %d: %s %s", mode, code, wantPauseCode, spOut, errOut)
			}
			var spJSON map[string]any
			if err := json.Unmarshal([]byte(spOut), &spJSON); err != nil {
				t.Fatalf("[%s] invalid sweep-prep JSON: %v", mode, err)
			}
			srMap := spJSON["specialist_routing"].(map[string]any)
			if spJSON["orchestration_mode"] != mode ||
				srMap["orchestration_mode"] != mode ||
				srMap["pause_required"] != (mode != "single-agent") {
				t.Errorf("[%s] sweep-prep JSON mismatch: orch=%v sr=%v", mode, spJSON["orchestration_mode"], srMap)
			}

			code, spHuman, errOut := runCLI(t, nil, "sweep-prep", repo, "--home", home)
			if code != wantPauseCode {
				t.Fatalf("[%s] sweep-prep human exit=%d, want %d: %s %s", mode, code, wantPauseCode, spHuman, errOut)
			}
			switch mode {
			case "single-agent":
				if !strings.Contains(spHuman, "INFO") ||
					!strings.Contains(spHuman, "advisory in single-agent mode; specialist skills not required") ||
					strings.Contains(spHuman, "WARN  specialists") {
					t.Errorf("[%s] unexpected sweep-prep human:\n%s", mode, spHuman)
				}
			case "auto":
				if !strings.Contains(spHuman, "pause required when delegating") ||
					!strings.Contains(spHuman, "Phased Single-Agent Fallback") {
					t.Errorf("[%s] unexpected sweep-prep human:\n%s", mode, spHuman)
				}
			default:
				if !strings.Contains(spHuman, "(pause required: require_specialist_skills = true)") ||
					strings.Contains(spHuman, "Phased Single-Agent Fallback") {
					t.Errorf("[%s] unexpected sweep-prep human:\n%s", mode, spHuman)
				}
			}

			// 6. sweep-prep --baseline (API + CLI JSON + bundle Markdown)
			baseRep, err := sweepprep.PrepareBaselineSweep(ctx, repo, sweepprep.BaselineOptions{
				HomeDir:     home,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] PrepareBaselineSweep failed: %v", mode, err)
			}
			if !baseRep.OK || baseRep.OrchestrationMode != mode || !strings.Contains(baseRep.BundleMarkdown, wantModeBullet) || len(baseRep.Chunks) == 0 {
				t.Fatalf("[%s] unexpected baseline report: ok=%v mode=%q chunks=%d",
					mode, baseRep.OK, baseRep.OrchestrationMode, len(baseRep.Chunks))
			}
			for _, ch := range baseRep.Chunks {
				if ch.SpecialistRouting == nil || ch.SpecialistRouting.OrchestrationMode != mode {
					t.Fatalf("[%s] chunk %d missing/mismatched specialist routing: %+v", mode, ch.Index, ch.SpecialistRouting)
				}
				chDoms := omcDomainSet(ch.SpecialistRouting.Domains)
				if chDoms["git-workflow"] || chDoms["triage"] {
					t.Errorf("[%s] baseline chunk %d must never repeat git-workflow/triage: %+v", mode, ch.Index, chDoms)
				}
				if ch.SpecialistRouting.PauseRequired != (mode != "single-agent") {
					t.Errorf("[%s] baseline chunk %d pause_required=%v, want %v", mode, ch.Index, ch.SpecialistRouting.PauseRequired, mode != "single-agent")
				}
			}
			switch mode {
			case "single-agent":
				if !strings.Contains(baseRep.BundleMarkdown, "_Advisory only (`orchestration_mode = single-agent`):") ||
					strings.Contains(baseRep.BundleMarkdown, "**Pause Required") {
					t.Errorf("[%s] unexpected baseline single-agent bundle", mode)
				}
			case "auto":
				if !strings.Contains(baseRep.BundleMarkdown, "**Pause Required (when delegating):**") {
					t.Errorf("[%s] unexpected baseline auto bundle", mode)
				}
			default:
				if !strings.Contains(baseRep.BundleMarkdown, "**Pause Required:**") ||
					strings.Contains(baseRep.BundleMarkdown, "**Pause Required (when delegating):**") {
					t.Errorf("[%s] unexpected baseline subagents bundle", mode)
				}
			}

			code, baseOut, errOut := runCLI(t, nil, "sweep-prep", "--baseline", repo, "--home", home, "--json")
			if code != wantPauseCode {
				t.Fatalf("[%s] sweep-prep --baseline --json exit=%d, want %d: %s %s", mode, code, wantPauseCode, baseOut, errOut)
			}
			var baseJSON map[string]any
			if err := json.Unmarshal([]byte(baseOut), &baseJSON); err != nil {
				t.Fatalf("[%s] invalid baseline JSON: %v", mode, err)
			}
			chunks := baseJSON["chunks"].([]any)
			ch0SR := chunks[0].(map[string]any)["specialist_routing"].(map[string]any)
			if baseJSON["orchestration_mode"] != mode ||
				ch0SR["orchestration_mode"] != mode ||
				ch0SR["pause_required"] != (mode != "single-agent") {
				t.Errorf("[%s] baseline JSON mismatch: orch=%v ch0=%v", mode, baseJSON["orchestration_mode"], ch0SR)
			}
		})
	}

	// 7. Light profile in auto and subagents emits git-workflow while skipping triage
	for _, lightMode := range []string{"auto", "subagents"} {
		lightMode := lightMode
		t.Run("light_"+lightMode, func(t *testing.T) {
			t.Parallel()
			lightRepo := filepath.Join(tmp, "repo_light_"+lightMode)
			if _, err := installer.InitRepo(ctx, lightRepo, installer.InitOptions{
				Profile:               omcStrPtr("light"),
				OrchestrationMode:     omcStrPtr(lightMode),
				Harnesses:             []string{"claude"},
				RequireTestsDocParity: omcBoolPtr(false),
				MinFreeDiskGB:         omcFloatPtr(0.0),
			}); err != nil {
				t.Fatalf("InitRepo(light/%s) failed: %v", lightMode, err)
			}
			omcInitGitWithFeatureCommit(t, lightRepo, "feat/light-"+lightMode)

			_, lightRouting, _, err := skills.MatchSkillsFromDiff(ctx, lightRepo, skills.MatchFromDiffOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("MatchSkillsFromDiff(light/%s) failed: %v", lightMode, err)
			}
			lightDoms := omcDomainSet(lightRouting.Domains)
			if !lightDoms["git-workflow"] || lightDoms["triage"] {
				t.Errorf("light/%s diff domains = %+v, want git-workflow without triage", lightMode, lightDoms)
			}

			lightSP, err := sweepprep.PrepareSweep(ctx, lightRepo, sweepprep.SweepOptions{
				HomeDir:     home,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("PrepareSweep(light/%s) failed: %v", lightMode, err)
			}
			if lightSP.SpecialistRouting == nil {
				t.Fatalf("light/%s sweep-prep missing specialist_routing", lightMode)
			}
			lightSPDoms := omcDomainSet(lightSP.SpecialistRouting.Domains)
			if !lightSPDoms["git-workflow"] || lightSPDoms["triage"] {
				t.Errorf("light/%s sweep-prep domains = %+v, want git-workflow without triage", lightMode, lightSPDoms)
			}
		})
	}
}

func TestOrchestrationModeLocalAndUserOverridesOnStrictRepo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := makeTempDirResolved(t)
	kit := omcMakeKit(t, tmp)
	home := filepath.Join(tmp, "home")
	omcInstallGlobalAll(t, ctx, kit, home)

	repo := filepath.Join(tmp, "strict_team_repo")
	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		Profile:               omcStrPtr("strict"),
		OrchestrationMode:     omcStrPtr("auto"),
		Harnesses:             []string{"claude"},
		RequireTestsDocParity: omcBoolPtr(false),
		MinFreeDiskGB:         omcFloatPtr(0.0),
	}); err != nil {
		t.Fatalf("InitRepo failed: %v", err)
	}
	teamCfg, err := config.Load(ctx, repo, config.LoadOptions{DisableLocal: true, DisableUser: true})
	if err != nil {
		t.Fatalf("Load(strict_team_repo) failed: %v", err)
	}
	teamCfg.Specialists.TailorMissing = "off"
	if _, err := config.WriteConfig(repo, teamCfg, false); err != nil {
		t.Fatalf("WriteConfig(strict_team_repo off) failed: %v", err)
	}
	omcInitGitWithFeatureCommit(t, repo, "feat/local-single-agent")

	// Developer on non-subagent harness adds gitignored .stewardkit.local.toml override
	writeFixtureFile(t, repo, config.LocalConfigFilename, "[stewardkit]\norchestration_mode = \"single-agent\"\n")
	writeFixtureFile(t, repo, ".git/info/exclude", config.LocalConfigFilename+"\n")

	// 0. config resolves orchestration_mode from local override
	resolved, err := config.ResolveWithSources(ctx, repo, config.LoadOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ResolveWithSources failed: %v", err)
	}
	if resolved.Config.OrchestrationMode != "single-agent" || resolved.Sources["orchestration_mode"] != "local" {
		t.Errorf("resolved orchestration_mode=%q source=%q, want single-agent/local",
			resolved.Config.OrchestrationMode, resolved.Sources["orchestration_mode"])
	}

	// 1-3. Run doctor, skills match, sweep-prep, and baseline checks in parallel while .stewardkit.local.toml is in place.
	// Outer subtest is non-parallel so all read-only checks finish before section 4 removes .stewardkit.local.toml.
	t.Run("local_override_checks", func(t *testing.T) {
		// 1. doctor exits 0 with specialists PASS (skipped) despite profile=strict + 0 skills
		t.Run("doctor", func(t *testing.T) {
			t.Parallel()
			docRep, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
				HomeDir:     home,
				KitRoot:     kit,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("RunDoctor failed: %v", err)
			}
			if doctor.HasFailures(docRep.Checks) {
				t.Errorf("doctor expected 0 failures with local single-agent override: %+v", docRep.Checks)
			}
			specRes := omcFindCheck(t, docRep.Checks, "specialists")
			if specRes.Status != checks.StatusPass || !strings.Contains(specRes.Detail, "skipped (orchestration_mode = single-agent)") {
				t.Errorf("unexpected specialists check: %+v", specRes)
			}

			code, docOut, errOut := runCLI(t, nil,
				"doctor", repo,
				"--home", home,
				"--kit-root", kit,
				"--min-free-disk-gb", "0",
				"--json",
			)
			if code != 0 {
				t.Fatalf("doctor --json expected exit 0, got %d (out=%s err=%s)", code, docOut, errOut)
			}
			var docJSON struct {
				OK     bool                 `json:"ok"`
				Checks []checks.CheckResult `json:"checks"`
			}
			if err := json.Unmarshal([]byte(docOut), &docJSON); err != nil {
				t.Fatalf("invalid doctor JSON: %v", err)
			}
			if !docJSON.OK || omcFindCheck(t, docJSON.Checks, "specialists").Status != checks.StatusPass {
				t.Errorf("doctor JSON mismatch: %+v", docJSON)
			}
		})

		// 2. skills match --from-diff reports single-agent, pause_required=false, no WARN
		t.Run("skills_match", func(t *testing.T) {
			t.Parallel()
			_, routing, _, err := skills.MatchSkillsFromDiff(ctx, repo, skills.MatchFromDiffOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("MatchSkillsFromDiff failed: %v", err)
			}
			doms := omcDomainSet(routing.Domains)
			if routing.OrchestrationMode != "single-agent" ||
				!routing.RequireSpecialistSkills ||
				routing.PauseRequired ||
				doms["git-workflow"] ||
				doms["triage"] {
				t.Errorf("unexpected routing with local single-agent override: %+v", routing)
			}

			code, diffOut, errOut := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("skills match --from-diff --json failed (%d): %s %s", code, diffOut, errOut)
			}
			var diffJSON map[string]any
			if err := json.Unmarshal([]byte(diffOut), &diffJSON); err != nil {
				t.Fatal(err)
			}
			if diffJSON["orchestration_mode"] != "single-agent" || diffJSON["pause_required"] != false {
				t.Errorf("unexpected diff JSON: %v", diffJSON)
			}

			code, diffHuman, errOut := runCLI(t, nil, "skills", "match", "--from-diff", "--repo", repo, "--home", home)
			if code != 0 {
				t.Fatalf("skills match --from-diff human failed (%d): %s %s", code, diffHuman, errOut)
			}
			if strings.Contains(diffHuman, "WARN") || !strings.Contains(diffHuman, "advisory in single-agent mode; specialist skills not required") {
				t.Errorf("unexpected diff human:\n%s", diffHuman)
			}
		})

		// 3a. sweep-prep succeeds with pause_required=false and no Pause Required banner
		t.Run("sweep_prep", func(t *testing.T) {
			t.Parallel()
			sp, err := sweepprep.PrepareSweep(ctx, repo, sweepprep.SweepOptions{HomeDir: home, DiskUsageFn: omcAmpleDisk})
			if err != nil {
				t.Fatalf("PrepareSweep failed: %v", err)
			}
			if !sp.OK || sp.OrchestrationMode != "single-agent" || sp.SpecialistRouting == nil || sp.SpecialistRouting.PauseRequired || strings.Contains(sp.BundleMarkdown, "**Pause Required") {
				t.Errorf("unexpected sweep-prep report with local single-agent override: ok=%v mode=%q sr=%+v",
					sp.OK, sp.OrchestrationMode, sp.SpecialistRouting)
			}

			code, spOut, errOut := runCLI(t, nil, "sweep-prep", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("sweep-prep --json failed (%d): %s %s", code, spOut, errOut)
			}
			var spJSON map[string]any
			if err := json.Unmarshal([]byte(spOut), &spJSON); err != nil {
				t.Fatal(err)
			}
			if spJSON["ok"] != true ||
				spJSON["orchestration_mode"] != "single-agent" ||
				spJSON["specialist_routing"].(map[string]any)["pause_required"] != false {
				t.Errorf("unexpected sweep-prep JSON: %v", spJSON)
			}
		})

		// 3b. sweep-prep --baseline succeeds with pause_required=false and no Pause Required banner
		t.Run("sweep_prep_baseline", func(t *testing.T) {
			t.Parallel()
			base, err := sweepprep.PrepareBaselineSweep(ctx, repo, sweepprep.BaselineOptions{HomeDir: home, DiskUsageFn: omcAmpleDisk})
			if err != nil {
				t.Fatalf("PrepareBaselineSweep failed: %v", err)
			}
			if !base.OK || base.OrchestrationMode != "single-agent" || strings.Contains(base.BundleMarkdown, "**Pause Required") {
				t.Errorf("unexpected baseline report: ok=%v mode=%q", base.OK, base.OrchestrationMode)
			}
			for _, ch := range base.Chunks {
				if ch.SpecialistRouting == nil || ch.SpecialistRouting.PauseRequired {
					t.Errorf("baseline chunk %d expected pause_required=false: %+v", ch.Index, ch.SpecialistRouting)
				}
			}

			code, baseOut, errOut := runCLI(t, nil, "sweep-prep", "--baseline", repo, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("sweep-prep --baseline --json failed (%d): %s %s", code, baseOut, errOut)
			}
			var baseJSON map[string]any
			if err := json.Unmarshal([]byte(baseOut), &baseJSON); err != nil {
				t.Fatal(err)
			}
			if baseJSON["ok"] != true || baseJSON["orchestration_mode"] != "single-agent" {
				t.Errorf("unexpected baseline JSON: %v", baseJSON)
			}
			for i, rawCh := range baseJSON["chunks"].([]any) {
				chSR := rawCh.(map[string]any)["specialist_routing"].(map[string]any)
				if chSR["pause_required"] != false {
					t.Errorf("baseline JSON chunk %d pause_required=%v, want false", i, chSR["pause_required"])
				}
			}
		})
	})

	// 4. Headless CI without local override (DisableLocal=true, DisableUser=true) still enforces strict policy
	ciCfg, err := config.Load(ctx, repo, config.LoadOptions{
		DisableLocal: true,
		DisableUser:  true,
		HomeDir:      home,
	})
	if err != nil {
		t.Fatalf("config.Load(CI) failed: %v", err)
	}
	if ciCfg.Profile != "strict" || ciCfg.OrchestrationMode != "auto" || !ciCfg.RequireSpecialistSkills {
		t.Errorf("CI config mismatch: profile=%q mode=%q req=%v",
			ciCfg.Profile, ciCfg.OrchestrationMode, ciCfg.RequireSpecialistSkills)
	}

	// Remove .stewardkit.local.toml (simulating clean CI checkout) and verify strict FAIL + --allow-missing-specialists WARN
	if err := os.Remove(filepath.Join(repo, config.LocalConfigFilename)); err != nil {
		t.Fatalf("remove local config: %v", err)
	}
	ciDocFail, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
		HomeDir:     home,
		KitRoot:     kit,
		DiskUsageFn: omcAmpleDisk,
	})
	if err != nil {
		t.Fatalf("RunDoctor(CI fail) failed: %v", err)
	}
	ciSpecFail := omcFindCheck(t, ciDocFail.Checks, "specialists")
	if ciSpecFail.Status != checks.StatusFail || !strings.Contains(ciSpecFail.Detail, "require_specialist_skills = true") {
		t.Errorf("CI specialists check expected FAIL, got %+v", ciSpecFail)
	}

	ciDocWarn, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
		HomeDir:                 home,
		KitRoot:                 kit,
		DiskUsageFn:             omcAmpleDisk,
		AllowMissingSpecialists: true,
	})
	if err != nil {
		t.Fatalf("RunDoctor(CI warn) failed: %v", err)
	}
	ciSpecWarn := omcFindCheck(t, ciDocWarn.Checks, "specialists")
	if ciSpecWarn.Status != checks.StatusWarn || !strings.Contains(ciSpecWarn.Detail, "--allow-missing-specialists") {
		t.Errorf("CI specialists check with allow-missing-specialists expected WARN, got %+v", ciSpecWarn)
	}

	// 5. User-config (~/.config/stewardkit/config.toml) orchestration_mode fallback & precedence
	t.Run("user_config_fallback_and_precedence", func(t *testing.T) {
		t.Parallel()
		userHome := filepath.Join(tmp, "user_home")
		omcInstallGlobalAll(t, ctx, kit, userHome)
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: userHome})
		if err != nil {
			t.Fatalf("UserConfigPath failed: %v", err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.OrchestrationMode = omcStrPtr("single-agent")
		ucOpts.Force = true
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatalf("WriteUserConfig failed: %v", err)
		}

		// 5a. Project repo omitting orchestration_mode inherits user-config single-agent
		inheritRepo := filepath.Join(tmp, "inherit_repo")
		writeFixtureFile(t, inheritRepo, config.ConfigFilename, "[stewardkit]\nprofile = \"strict\"\n")
		resInherit, err := config.ResolveWithSources(ctx, inheritRepo, config.LoadOptions{HomeDir: userHome})
		if err != nil {
			t.Fatalf("ResolveWithSources(inherit) failed: %v", err)
		}
		if resInherit.Config.OrchestrationMode != "single-agent" || resInherit.Sources["orchestration_mode"] != "user" {
			t.Errorf("inherit repo orchestration_mode=%q source=%q, want single-agent/user",
				resInherit.Config.OrchestrationMode, resInherit.Sources["orchestration_mode"])
		}

		// 5b. Project repo explicitly setting orchestration_mode = "subagents" beats user config,
		//     but .stewardkit.local.toml beats both.
		explicitRepo := filepath.Join(tmp, "explicit_repo")
		writeFixtureFile(t, explicitRepo, config.ConfigFilename, "[stewardkit]\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n")
		resExplicit, err := config.ResolveWithSources(ctx, explicitRepo, config.LoadOptions{HomeDir: userHome})
		if err != nil {
			t.Fatalf("ResolveWithSources(explicit) failed: %v", err)
		}
		if resExplicit.Config.OrchestrationMode != "subagents" || resExplicit.Sources["orchestration_mode"] != "shared" {
			t.Errorf("explicit repo orchestration_mode=%q source=%q, want subagents/shared",
				resExplicit.Config.OrchestrationMode, resExplicit.Sources["orchestration_mode"])
		}

		writeFixtureFile(t, explicitRepo, config.LocalConfigFilename, "[stewardkit]\norchestration_mode = \"single-agent\"\n")
		resLocalWins, err := config.ResolveWithSources(ctx, explicitRepo, config.LoadOptions{HomeDir: userHome})
		if err != nil {
			t.Fatalf("ResolveWithSources(localWins) failed: %v", err)
		}
		if resLocalWins.Config.OrchestrationMode != "single-agent" || resLocalWins.Sources["orchestration_mode"] != "local" {
			t.Errorf("local override orchestration_mode=%q source=%q, want single-agent/local",
				resLocalWins.Config.OrchestrationMode, resLocalWins.Sources["orchestration_mode"])
		}

		// 5c. Global Mode repo (no .stewardkit.toml) honors user-config orchestration_mode across doctor & sweep-prep
		globalRepo := filepath.Join(tmp, "global_mode_repo")
		omcInitGitWithFeatureCommit(t, globalRepo, "feat/global-single-agent")
		gDoc, err := doctor.RunDoctor(ctx, globalRepo, doctor.DoctorOptions{
			HomeDir:     userHome,
			KitRoot:     kit,
			DiskUsageFn: omcAmpleDisk,
		})
		if err != nil {
			t.Fatalf("RunDoctor(global) failed: %v", err)
		}
		if gDoc.Mode != config.ModeGlobal || gDoc.OrchestrationMode != "single-agent" {
			t.Errorf("global doctor mode=%q orch=%q, want global/single-agent", gDoc.Mode, gDoc.OrchestrationMode)
		}
		if omcFindCheck(t, gDoc.Checks, "specialists").Status != checks.StatusPass {
			t.Errorf("global doctor specialists = %+v, want PASS", omcFindCheck(t, gDoc.Checks, "specialists"))
		}
		gSP, err := sweepprep.PrepareSweep(ctx, globalRepo, sweepprep.SweepOptions{
			HomeDir:     userHome,
			DiskUsageFn: omcAmpleDisk,
		})
		if err != nil {
			t.Fatalf("PrepareSweep(global) failed: %v", err)
		}
		if gSP.Mode != config.ModeGlobal || gSP.OrchestrationMode != "single-agent" || gSP.SpecialistRouting == nil || gSP.SpecialistRouting.PauseRequired {
			t.Errorf("global sweep-prep mismatch: mode=%q orch=%q sr=%+v", gSP.Mode, gSP.OrchestrationMode, gSP.SpecialistRouting)
		}
	})
}

func TestOrchestrationModeSweepPrepPreCommitContract(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := makeTempDirResolved(t)
	kit := omcMakeKit(t, tmp)

	// Home with 0 third-party specialist skills (only managed stewardkit skills).
	emptyHome := filepath.Join(tmp, "empty_home")
	omcInstallGlobalAll(t, ctx, kit, emptyHome)

	// Home with installed third-party specialists (including triage, git-workflow, code-review, backend).
	skilledHome := filepath.Join(tmp, "skilled_home")
	omcInstallGlobalAll(t, ctx, kit, skilledHome)
	writeFixtureFile(t, skilledHome, ".claude/skills/agency-reality-checker/SKILL.md",
		"---\nname: agency-reality-checker\ndescription: Reality checker evidence verification QA specialist for independent triage.\n---\n# Reality Checker\n",
	)
	writeFixtureFile(t, skilledHome, ".claude/skills/agency-git-workflow-master/SKILL.md",
		"---\nname: agency-git-workflow-master\ndescription: Expert in git workflow branching commits rebasing and PR delivery.\n---\n# Git Workflow Master\n",
	)
	writeFixtureFile(t, skilledHome, ".claude/skills/agency-code-reviewer/SKILL.md",
		"---\nname: agency-code-reviewer\ndescription: Expert code reviewer for correctness maintainability security and performance reviews.\n---\n# Code Reviewer\n",
	)
	writeFixtureFile(t, skilledHome, ".claude/skills/agency-backend-architect/SKILL.md",
		"---\nname: agency-backend-architect\ndescription: Senior backend architect for Python and Go services APIs and databases.\n---\n# Backend Architect\n",
	)

	for _, mode := range []string{"subagents", "auto", "single-agent"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			repo := filepath.Join(tmp, "precommit_repo_"+strings.ReplaceAll(mode, "-", "_"))
			omcInitStrictTailorOffRepo(t, ctx, repo, mode, "feat/precommit-"+mode)
			// Create uncommitted working-tree fix for --pre-commit bundling.
			writeFixtureFile(t, repo, "src/service.py", "VALUE = 3\n")

			// A. Without installed specialist skills (require_specialist_skills = true):
			//    subagents & auto require pause and prioritize triage; single-agent never pauses and renders Single-Agent Triage Hat.
			repEmpty, err := sweepprep.PrepareSweep(ctx, repo, sweepprep.SweepOptions{
				PreCommit:   true,
				HomeDir:     emptyHome,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] PrepareSweep(pre-commit, emptyHome) failed: %v", mode, err)
			}
			if !repEmpty.OK || !repEmpty.PreCommit || repEmpty.OrchestrationMode != mode || repEmpty.SpecialistRouting == nil {
				t.Fatalf("[%s] unexpected pre-commit report: ok=%v preCommit=%v orch=%q sr=%+v",
					mode, repEmpty.OK, repEmpty.PreCommit, repEmpty.OrchestrationMode, repEmpty.SpecialistRouting)
			}
			domsEmpty := omcDomainSet(repEmpty.SpecialistRouting.Domains)
			switch mode {
			case "single-agent":
				if repEmpty.SpecialistRouting.PauseRequired || domsEmpty["triage"] || domsEmpty["git-workflow"] {
					t.Errorf("[%s] single-agent pre-commit must not pause or emit triage/git-workflow: %+v", mode, repEmpty.SpecialistRouting)
				}
				if !strings.Contains(repEmpty.BundleMarkdown, "Single-Agent Triage Hat") ||
					!strings.Contains(repEmpty.BundleMarkdown, "_Advisory only (`orchestration_mode = single-agent`):") ||
					strings.Contains(repEmpty.BundleMarkdown, "**Pause Required") {
					t.Errorf("[%s] single-agent pre-commit bundle missing Single-Agent Triage Hat or leaked Pause Required", mode)
				}
			case "auto":
				if !repEmpty.SpecialistRouting.PauseRequired || !domsEmpty["triage"] || !domsEmpty["git-workflow"] {
					t.Errorf("[%s] auto pre-commit expected pause_required + triage + git-workflow: %+v", mode, repEmpty.SpecialistRouting)
				}
				if len(repEmpty.SpecialistRouting.Domains) == 0 || repEmpty.SpecialistRouting.Domains[0].Domain != "triage" {
					t.Errorf("[%s] expected triage prioritized first, got %+v", mode, repEmpty.SpecialistRouting.Domains)
				}
				if !strings.Contains(repEmpty.BundleMarkdown, "**Pause Required (when delegating):**") ||
					!strings.Contains(repEmpty.BundleMarkdown, "Phased Single-Agent Fallback") ||
					strings.Contains(repEmpty.BundleMarkdown, "Single-Agent Triage Hat") {
					t.Errorf("[%s] unexpected auto pre-commit bundle markdown", mode)
				}
			default: // subagents
				if !repEmpty.SpecialistRouting.PauseRequired || !domsEmpty["triage"] || !domsEmpty["git-workflow"] {
					t.Errorf("[%s] subagents pre-commit expected pause_required + triage + git-workflow: %+v", mode, repEmpty.SpecialistRouting)
				}
				if len(repEmpty.SpecialistRouting.Domains) == 0 || repEmpty.SpecialistRouting.Domains[0].Domain != "triage" {
					t.Errorf("[%s] expected triage prioritized first, got %+v", mode, repEmpty.SpecialistRouting.Domains)
				}
				if !strings.Contains(repEmpty.BundleMarkdown, "**Pause Required:**") ||
					strings.Contains(repEmpty.BundleMarkdown, "**Pause Required (when delegating):**") ||
					strings.Contains(repEmpty.BundleMarkdown, "Single-Agent Triage Hat") {
					t.Errorf("[%s] unexpected subagents pre-commit bundle markdown", mode)
				}
			}

			// CLI JSON & human verification without third-party skills.
			wantPauseCode := 0
			if mode != "single-agent" {
				wantPauseCode = cli.ExitCodePauseRequired
			}
			bundleFile := filepath.Join(tmp, "bundle_"+strings.ReplaceAll(mode, "-", "_")+".md")
			code, emptyJSONOut, errOut := runCLI(t, nil,
				"sweep-prep", repo,
				"--pre-commit",
				"--out", bundleFile,
				"--home", emptyHome,
				"--json",
			)
			if code != wantPauseCode {
				t.Fatalf("[%s] CLI sweep-prep --pre-commit --json exit=%d, want %d: %s %s", mode, code, wantPauseCode, emptyJSONOut, errOut)
			}
			var emptyJSON map[string]any
			if err := json.Unmarshal([]byte(emptyJSONOut), &emptyJSON); err != nil {
				t.Fatalf("[%s] invalid pre-commit JSON: %v", mode, err)
			}
			srEmpty := emptyJSON["specialist_routing"].(map[string]any)
			if emptyJSON["pre_commit"] != true ||
				emptyJSON["orchestration_mode"] != mode ||
				srEmpty["orchestration_mode"] != mode ||
				srEmpty["pause_required"] != (mode != "single-agent") {
				t.Errorf("[%s] CLI pre-commit JSON mismatch: pre_commit=%v orch=%v sr=%v",
					mode, emptyJSON["pre_commit"], emptyJSON["orchestration_mode"], srEmpty)
			}
			if mode == "single-agent" {
				rawBundle, err := os.ReadFile(bundleFile)
				if err != nil || !strings.Contains(string(rawBundle), "Single-Agent Triage Hat") {
					t.Errorf("[%s] CLI written bundle missing Single-Agent Triage Hat (err=%v)", mode, err)
				}
			}

			code, emptyHuman, errOut := runCLI(t, nil, "sweep-prep", repo, "--pre-commit", "--home", emptyHome)
			if code != wantPauseCode {
				t.Fatalf("[%s] CLI sweep-prep --pre-commit human exit=%d, want %d: %s %s", mode, code, wantPauseCode, emptyHuman, errOut)
			}
			if !strings.Contains(emptyHuman, "pre-commit") {
				t.Errorf("[%s] CLI human output missing pre-commit indicator:\n%s", mode, emptyHuman)
			}
			omcAssertModeHumanPhrases(t, mode, "pre-commit human", emptyHuman,
				"WARN  specialists", "pause required when delegating", "(pause required: require_specialist_skills = true)")

			// B. With installed specialist skills: subagents & auto bind `triage` specialist cleanly (pause_required=false).
			code, skilledJSONOut, errOut := runCLI(t, nil,
				"sweep-prep", repo,
				"--pre-commit",
				"--home", skilledHome,
				"--json",
			)
			if code != 0 {
				t.Fatalf("[%s] CLI sweep-prep --pre-commit (skilledHome) failed (%d): %s %s", mode, code, skilledJSONOut, errOut)
			}
			var skilledJSON map[string]any
			if err := json.Unmarshal([]byte(skilledJSONOut), &skilledJSON); err != nil {
				t.Fatalf("[%s] invalid skilled pre-commit JSON: %v", mode, err)
			}
			srSkilled := skilledJSON["specialist_routing"].(map[string]any)
			if srSkilled["pause_required"] != false {
				t.Errorf("[%s] expected pause_required=false when specialists installed, got %v", mode, srSkilled)
			}
			domainsList := srSkilled["domains"].([]any)
			if mode == "single-agent" {
				for _, rawDom := range domainsList {
					dom := rawDom.(map[string]any)
					if dom["domain"] == "triage" || dom["domain"] == "git-workflow" {
						t.Errorf("[%s] single-agent must not emit %v domain even when skills installed", mode, dom["domain"])
					}
				}
			} else {
				if len(domainsList) == 0 {
					t.Fatalf("[%s] expected non-empty domains with skilledHome", mode)
				}
				firstDom := domainsList[0].(map[string]any)
				if firstDom["domain"] != "triage" || firstDom["matched"] != true {
					t.Errorf("[%s] expected domains[0] to be matched triage specialist, got %v", mode, firstDom)
				}
				matches := firstDom["matches"].([]any)
				if len(matches) == 0 || matches[0].(map[string]any)["name"] != "agency-reality-checker" {
					t.Errorf("[%s] expected triage specialist bound to agency-reality-checker, got %v", mode, matches)
				}
			}
		})
	}
}

func TestOrchestrationModeMatrixSweepPrepSimplify(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := makeTempDirResolved(t)

	// Build one shared git repo + installed kit once; each orchestration mode only rewrites
	// .stewardkit.toml (under --skip-checks) before running its 3 read-only scope subtests in parallel.
	kit := omcMakeKit(t, tmp)
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if _, err := installer.InstallGlobal(ctx, installer.InstallGlobalOptions{
		KitRoot:   kit,
		HomeDir:   home,
		Harnesses: []string{"claude"},
		Mode:      omcInstallMode(),
	}); err != nil {
		t.Fatalf("InstallGlobal failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "steward-simplify", "SKILL.md")); err != nil {
		t.Fatalf("expected steward-simplify bundled by install-global: %v", err)
	}

	cfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}
	cfg.OrchestrationMode = "subagents"
	cfg.Specialists.TailorMissing = "off"
	cfg.RequireSpecialistSkills = true
	cfg.Harnesses = []string{"claude"}
	cfg.Bar.RequireTestsDocParity = false
	cfg.Hygiene.MinFreeDiskGB = 0

	writeFixtureFile(t, repo, "AGENTS.md", "# Rules\n")
	writeFixtureFile(t, repo, "docs/intent.md", "# Intent\n")
	writeFixtureFile(t, repo, "src/svc.go", "package svc\nfunc check(x int) bool {\n\tif x > 0 {\n\t\treturn true\n\t}\n\treturn false\n}\n")
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatal(err)
	}
	initGitFixture(t, repo, "main")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "initial")
	runGitFixture(t, repo, "checkout", "-b", "feat/orch-simplify")
	writeFixtureFile(t, repo, "src/svc.go", "package svc\nfunc check(x int) bool {\n\tif x > 1 {\n\t\treturn true\n\t}\n\treturn false\n}\n")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "update svc")

	// Verify doctor validates all 5 bundled skills (incl. steward-simplify) and skills list excludes it.
	docRep, err := doctor.RunDoctor(ctx, repo, doctor.DoctorOptions{
		HomeDir:                 home,
		KitRoot:                 kit,
		DiskUsageFn:             omcAmpleDisk,
		AllowMissingSpecialists: true,
	})
	if err != nil {
		t.Fatalf("RunDoctor failed: %v", err)
	}
	if km := omcFindCheck(t, docRep.Checks, "kit_manifests"); km.Status != checks.StatusPass || !strings.Contains(km.Detail, "5 skill(s)") {
		t.Errorf("expected kit_manifests PASS with 5 skill(s), got %+v", km)
	}
	if gi := omcFindCheck(t, docRep.Checks, "global_install"); gi.Status != checks.StatusPass || !strings.Contains(gi.Detail, "claude") {
		t.Errorf("expected global_install PASS for claude with steward-simplify, got %+v", gi)
	}
	code, listOut, listErr := runCLI(t, nil, "skills", "list", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("skills list --json failed (%d): %s %s", code, listOut, listErr)
	}
	var listPayload struct {
		Skills []map[string]any `json:"skills"`
	}
	if err := json.Unmarshal([]byte(listOut), &listPayload); err != nil {
		t.Fatalf("invalid skills list JSON: %v", err)
	}
	if len(listPayload.Skills) != 0 {
		t.Errorf("expected managed skills (incl. steward-simplify) excluded from skills list, got %+v", listPayload.Skills)
	}

	for i, mode := range []string{"subagents", "auto", "single-agent"} {
		if i > 0 {
			cfg.OrchestrationMode = mode
			if _, err := config.WriteConfig(repo, cfg, true); err != nil {
				t.Fatal(err)
			}
		}

		// Non-parallel outer subtest ensures all 3 parallel read-only scope checks finish before next mode rewrites .stewardkit.toml.
		t.Run("mode_"+mode, func(t *testing.T) {
			diffBundle := filepath.Join(tmp, "simplify_"+strings.ReplaceAll(mode, "-", "_")+".md")
			for _, scopeCase := range []struct {
				label      string
				args       []string
				bundlePath string
			}{
				{"diff", []string{"sweep-prep", repo, "--simplify", "--skip-checks", "--out", diffBundle, "--home", home, "--json"}, diffBundle},
				{"scope", []string{"sweep-prep", repo, "--simplify", "--scope", "src", "--skip-checks", "--home", home, "--json"}, ""},
				{"baseline", []string{"sweep-prep", repo, "--simplify", "--baseline", "--skip-checks", "--home", home, "--json"}, ""},
			} {
				t.Run(scopeCase.label, func(t *testing.T) {
					t.Parallel()
					wantCode := 0
					if mode != "single-agent" {
						wantCode = cli.ExitCodePauseRequired
					}
					code, out, errOut := runCLI(t, nil, scopeCase.args...)
					if code != wantCode {
						t.Fatalf("[%s/%s] exit=%d, want %d: out=%s err=%s", mode, scopeCase.label, code, wantCode, out, errOut)
					}
					var payload map[string]any
					if err := json.Unmarshal([]byte(out), &payload); err != nil {
						t.Fatalf("[%s/%s] invalid JSON: %v", mode, scopeCase.label, err)
					}
					if payload["orchestration_mode"] != mode {
						t.Errorf("[%s/%s] orchestration_mode = %v, want %s", mode, scopeCase.label, payload["orchestration_mode"], mode)
					}
					sr := payload["specialist_routing"].(map[string]any)
					doms := sr["domains"].([]any)
					domNames := make(map[string]bool)
					for _, d := range doms {
						domNames[d.(map[string]any)["domain"].(string)] = true
					}
					if !domNames["refactoring"] {
						t.Errorf("[%s/%s] expected refactoring domain in routing: %v", mode, scopeCase.label, doms)
					}
					if mode == "single-agent" {
						if sr["pause_required"] != false {
							t.Errorf("[%s/%s] single-agent must never pause: %v", mode, scopeCase.label, sr)
						}
						if domNames["triage"] {
							t.Errorf("[%s/%s] single-agent must omit triage domain: %v", mode, scopeCase.label, doms)
						}
					} else {
						if sr["pause_required"] != true {
							t.Errorf("[%s/%s] expected pause_required=true with tailor_missing=off & unmatched specialists: %v", mode, scopeCase.label, sr)
						}
						if !domNames["triage"] {
							t.Errorf("[%s/%s] expected triage domain in routing: %v", mode, scopeCase.label, doms)
						}
					}
					if scopeCase.bundlePath != "" {
						rawMD, rerr := os.ReadFile(scopeCase.bundlePath)
						if rerr != nil {
							t.Fatalf("[%s/%s] read bundle failed: %v", mode, scopeCase.label, rerr)
						}
						md := string(rawMD)
						switch mode {
						case "single-agent":
							if !strings.Contains(md, "_Advisory only (`orchestration_mode = single-agent`):") || strings.Contains(md, "**Pause Required") {
								t.Errorf("[%s/%s] single-agent bundle unexpected advisory/pause wording:\n%s", mode, scopeCase.label, md)
							}
						case "auto":
							if !strings.Contains(md, "**Pause Required (when delegating):**") || !strings.Contains(md, "Phased Single-Agent Fallback") {
								t.Errorf("[%s/%s] auto bundle missing delegating pause / fallback note:\n%s", mode, scopeCase.label, md)
							}
						default:
							if !strings.Contains(md, "**Pause Required:**") || strings.Contains(md, "**Pause Required (when delegating):**") {
								t.Errorf("[%s/%s] subagents bundle unexpected pause wording:\n%s", mode, scopeCase.label, md)
							}
						}
					}
				})
			}
		})
	}
}

func TestOrchestrationModeMatrixArchitectSpecAndHooksGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	validSpec := strings.Join([]string{
		"## Component & File Map",
		"- Edit `src/service.py`",
		"- New internal/ packages: None",
		"",
		"## Interface & Invariant Contracts",
		"- Keep `VALUE` exported.",
		"",
		"## Statechart & Failure Modes",
		"- Stateless — N/A; invalid values return error.",
		"",
		"## Sibling-Sink Inventory",
		"- `src/service.py` is the only service module.",
		"",
		"## Hard-Blocker & Trust-Boundary Check",
		"- All Hard Blockers pass.",
		"- Open Decisions / Unvetted Dependencies: None",
		"",
		"## Work Slices & Test Matrix",
		"- Slice 1: update `src/service.py` and run unit tests.",
		"",
	}, "\n")
	specFile := filepath.Join(tmp, "arch_spec.md")
	if err := os.WriteFile(specFile, []byte(validSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(home, ".claude", "skills", "backend-dev", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte("---\nname: backend-dev\ndescription: Backend specialist\ndomain: backend\nrecommended_model_tier: standard\nrecommended_effort: medium\n---\n# Backend\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"subagents", "auto", "single-agent"} {
		mode := mode
		t.Run("mode_"+mode, func(t *testing.T) {
			t.Parallel()
			repo := filepath.Join(tmp, "repo_"+strings.ReplaceAll(mode, "-", "_"))
			if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
				Profile:                 omcStrPtr("strict"),
				OrchestrationMode:       omcStrPtr(mode),
				Harnesses:               []string{"claude"},
				RequireSpecialistSkills: omcBoolPtr(false),
				RequireTestsDocParity:   omcBoolPtr(false),
				MinFreeDiskGB:           omcFloatPtr(0.0),
			}); err != nil {
				t.Fatalf("[%s] InitRepo failed: %v", mode, err)
			}
			omcInitGitWithFeatureCommit(t, repo, "feat/spec-"+mode)

			// 1. Before saving spec: hooks guard on coding stack spawn emits non-blocking advisory
			//    in subagents/auto and stays silent in single-agent.
			guardIn := hooks.GuardInput{
				HookEventName: hooks.GuardEventPreToolUse,
				ToolName:      "Agent",
				ToolInput: map[string]any{
					"subagent_type": "backend",
					"model":         "sonnet",
					"prompt":        "Loaded skill: backend-dev (" + skillPath + ")",
				},
			}
			guardPayload, err := json.Marshal(guardIn)
			if err != nil {
				t.Fatalf("[%s] marshal guardIn: %v", mode, err)
			}
			guardOpts := hooks.GuardOptions{HomeDir: home, Format: hooks.HookFormatClaude}
			resBefore, err := hooks.EvaluateGuard(ctx, repo, guardPayload, guardOpts)
			if err != nil {
				t.Fatalf("[%s] EvaluateGuard before spec failed: %v", mode, err)
			}
			if resBefore.Decision != hooks.GuardDecisionAllow {
				t.Errorf("[%s] EvaluateGuard before spec must never block: got %q (%s)", mode, resBefore.Decision, resBefore.Reason)
			}
			hasSpecAdvisory := strings.Contains(strings.ToLower(resBefore.AdditionalContext), "architect spec")
			if mode == "single-agent" && hasSpecAdvisory {
				t.Errorf("[%s] single-agent must not emit missing Architect Spec advisory: %q", mode, resBefore.AdditionalContext)
			}
			if mode != "single-agent" && !hasSpecAdvisory {
				t.Errorf("[%s] expected non-blocking missing Architect Spec advisory, got %q", mode, resBefore.AdditionalContext)
			}

			// 2. Save spec via CLI and verify zero repo footprint + sweep-prep attachment.
			if mode != "single-agent" {
				if err := sweepreceipt.RecordObservedSpawn(repo, config.ModeProject, sweepreceipt.ObservedSpawnEntry{
					Domain:         "architect",
					LoadedSkill:    "architect",
					Model:          "opus",
					ResolvedTier:   "flagship",
					ResolvedEffort: "high",
				}, config.ResolveOptions{HomeDir: home}); err != nil {
					t.Fatalf("[%s] RecordObservedSpawn(architect): %v", mode, err)
				}
			}
			code, out, errOut := runCLI(t, nil, "spec", "save", repo, "--file", specFile, "--home", home, "--json")
			if code != 0 {
				t.Fatalf("[%s] spec save failed (%d): out=%s err=%s", mode, code, out, errOut)
			}
			if st := strings.TrimSpace(runGitOutput(t, repo, "status", "--porcelain")); st != "" {
				t.Errorf("[%s] spec save must leave git status clean, got:\n%s", mode, st)
			}

			// 3. After saving spec: hooks guard no longer emits missing-spec advisory.
			resAfter, err := hooks.EvaluateGuard(ctx, repo, guardPayload, guardOpts)
			if err != nil {
				t.Fatalf("[%s] EvaluateGuard after spec failed: %v", mode, err)
			}
			if strings.Contains(strings.ToLower(resAfter.AdditionalContext), "no architect spec") {
				t.Errorf("[%s] expected no missing-spec advisory after save, got %q", mode, resAfter.AdditionalContext)
			}

			// 4. sweep-prep attaches architect_spec across all 3 orchestration modes.
			spRep, err := sweepprep.PrepareSweep(ctx, repo, sweepprep.SweepOptions{
				SkipChecks:  true,
				HomeDir:     home,
				DiskUsageFn: omcAmpleDisk,
			})
			if err != nil {
				t.Fatalf("[%s] PrepareSweep failed: %v", mode, err)
			}
			if spRep.ArchitectSpec == nil || !spRep.ArchitectSpec.Present || spRep.ArchitectSpec.Revision != 1 {
				t.Errorf("[%s] expected sweep-prep to attach v1 ArchitectSpec, got %+v", mode, spRep.ArchitectSpec)
			}
		})
	}
}
