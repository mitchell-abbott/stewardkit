package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
)

func TestHarnessHookRegistryAndInstallCheckAll19Harnesses(t *testing.T) {
	ctx := context.Background()

	t.Run("AmbientHermesHomeFailClosedWhenHomeUnsetOrUnresolvable", func(t *testing.T) {
		repo, home, _ := initTestGitRepo(t, minimalProjectTOML)
		outsideHermes := filepath.Join(t.TempDir(), "outside-hermes")
		if err := os.MkdirAll(outsideHermes, 0o755); err != nil {
			t.Fatalf("mkdir outsideHermes: %v", err)
		}
		t.Setenv("HERMES_HOME", outsideHermes)

		for _, tc := range []struct {
			name    string
			homeEnv string
		}{
			{"unset_HOME", ""},
			{"unresolvable_HOME", filepath.Join(t.TempDir(), "does-not-exist-home")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("HOME", tc.homeEnv)
				if runtime.GOOS == "windows" {
					t.Setenv("USERPROFILE", tc.homeEnv)
				}
				// opts.Env == nil triggers ambient env lookup; custom opts.HomeDir MUST
				// fail closed and ignore outside HERMES_HOME.
				inst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
					Harness:   "hermes",
					UserLevel: true,
					HomeDir:   home,
				})
				if err != nil || !inst.OK {
					t.Fatalf("InstallHarnessHooks(hermes, %s) = (%+v, %v)", tc.name, inst, err)
				}
				if !strings.HasSuffix(filepath.ToSlash(inst.SettingsPath), "/.hermes/config.yaml") {
					t.Fatalf("expected fallback under custom HomeDir/.hermes/config.yaml, got %q", inst.SettingsPath)
				}
				if _, serr := os.Stat(filepath.Join(outsideHermes, "config.yaml")); !os.IsNotExist(serr) {
					t.Fatalf("ambient outside HERMES_HOME must NEVER be written when HOME is %s", tc.name)
				}
			})
		}
	})

	t.Run("RegistryMatchesCanonicalHarnesses19OrderAndCounts", func(t *testing.T) {
		t.Parallel()
		canonIDs := harnesses.CanonicalIDs()
		reg := HarnessHookRegistry()
		if len(reg) != 19 || len(reg) != len(canonIDs) {
			t.Fatalf("HarnessHookRegistry len = %d, canonical len = %d, want 19", len(reg), len(canonIDs))
		}
		for i, id := range canonIDs {
			if reg[i].ID != id {
				t.Fatalf("registry[%d].ID = %q, want %q (exact CanonicalIDs order)", i, reg[i].ID, id)
			}
			spec, ok := harnesses.Lookup(id)
			if !ok || reg[i].DisplayName != spec.DisplayName {
				t.Errorf("registry[%d].DisplayName = %q, want %q", i, reg[i].DisplayName, spec.DisplayName)
			}
			if reg[i].Events == nil {
				t.Errorf("registry[%d] (%s) has nil Events slice", i, id)
			}
			switch reg[i].Status {
			case HarnessHookSupported:
				if reg[i].WireFormat == "" || reg[i].ConfigKind == "" || reg[i].RepoPathRel == "" || len(reg[i].Events) == 0 {
					t.Errorf("supported harness %q missing metadata: %+v", id, reg[i])
				}
			case HarnessHookNotApplicable:
				if strings.TrimSpace(reg[i].Rationale) == "" {
					t.Errorf("not_applicable harness %q missing non-empty Rationale", id)
				}
				if len(reg[i].Events) != 0 {
					t.Errorf("not_applicable harness %q should have empty Events, got %v", id, reg[i].Events)
				}
			default:
				t.Errorf("harness %q has unexpected status %q", id, reg[i].Status)
			}
		}

		listed := ListHarnessHooks()
		if !listed.OK || listed.Total != 19 || listed.SupportedCount != 13 || listed.NotApplicableCount != 6 || len(listed.Harnesses) != 19 {
			t.Fatalf("ListHarnessHooks = %+v, want OK/19/13/6", listed)
		}
		supIDs := SupportedHookHarnesses()
		supFmts := SupportedHookFormats()
		if len(supIDs) != 13 || len(supFmts) != 13 {
			t.Fatalf("SupportedHookHarnesses=%d, SupportedHookFormats=%d, want 13/13", len(supIDs), len(supFmts))
		}

		// Defensive copy check: mutating returned slices must not alter registry state.
		reg[0].Events[0] = "MUTATED"
		supIDs[0] = "MUTATED"
		capAgy, ok := LookupHarnessHookCapability("  ANTIGRAVITY ")
		if !ok || capAgy.ID != "antigravity" || capAgy.Events[0] == "MUTATED" {
			t.Fatalf("LookupHarnessHookCapability defensive copy failed: %+v (ok=%v)", capAgy, ok)
		}
		if _, ok := LookupHarnessHookCapability("nonexistent-harness"); ok {
			t.Errorf("LookupHarnessHookCapability should return false for unknown harness")
		}
	})

	t.Run("All13SupportedHarnessesInstallIdempotencyCheckDriftAndUserLevel", func(t *testing.T) {
		t.Parallel()
		for _, id := range SupportedHookHarnesses() {
			capEntry, ok := LookupHarnessHookCapability(id)
			if !ok {
				t.Fatalf("missing capability for %q", id)
			}
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				repo, home, env := initTestGitRepo(t, minimalProjectTOML)
				opts := HarnessHookOptions{Harness: id, HomeDir: home, Env: env}

				// 1. Fresh repo -> CheckHarnessHooks returns missing.
				chkMissing, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || chkMissing.OK || chkMissing.Action != HarnessActionMissing {
					t.Fatalf("[%s] CheckHarnessHooks before install = (%+v, %v), want missing", id, chkMissing, err)
				}

				// 2. First install -> installed with exact canonical events.
				inst1, err := InstallHarnessHooks(ctx, repo, opts)
				if err != nil || !inst1.OK || inst1.Action != HarnessActionInstalled || inst1.Harness != id {
					t.Fatalf("[%s] InstallHarnessHooks(1) = (%+v, %v), want installed", id, inst1, err)
				}
				if !slices.Equal(inst1.Events, capEntry.Events) {
					t.Errorf("[%s] installed events = %v, want %v", id, inst1.Events, capEntry.Events)
				}
				if !strings.HasSuffix(filepath.ToSlash(inst1.SettingsPath), "/"+capEntry.RepoPathRel) {
					t.Errorf("[%s] SettingsPath = %q, want suffix %q", id, inst1.SettingsPath, "/"+capEntry.RepoPathRel)
				}

				// 3. Second install -> idempotent up_to_date.
				inst2, err := InstallHarnessHooks(ctx, repo, opts)
				if err != nil || !inst2.OK || inst2.Action != HarnessActionUpToDate {
					t.Fatalf("[%s] InstallHarnessHooks(2) = (%+v, %v), want up_to_date", id, inst2, err)
				}

				// 4. Check right after install -> OK + up_to_date.
				chkOK, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || !chkOK.OK || chkOK.Action != HarnessActionUpToDate || !slices.Equal(chkOK.Events, capEntry.Events) {
					t.Fatalf("[%s] CheckHarnessHooks after install = (%+v, %v), want up_to_date", id, chkOK, err)
				}

				// 5. Tamper config -> CheckHarnessHooks detects drift.
				switch capEntry.ConfigKind {
				case "json":
					writeTestFile(t, inst1.SettingsPath, "{\"hooks\":{}}\n", 0o644)
				case "yaml":
					writeTestFile(t, inst1.SettingsPath, "hooks: {}\n", 0o644)
				case "script":
					writeTestFile(t, filepath.Join(inst1.SettingsPath, GuardEventPreToolUse), "#!/usr/bin/env bash\n# stewardkit:managed-hook\necho tampered\n", 0o755)
				}
				chkDrift, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || chkDrift.OK || chkDrift.Action != HarnessActionDrifted || len(chkDrift.Issues) == 0 {
					t.Fatalf("[%s] CheckHarnessHooks after tamper = (%+v, %v), want drifted", id, chkDrift, err)
				}

				// 6. Re-install repairs drift cleanly.
				instRepair, err := InstallHarnessHooks(ctx, repo, opts)
				if err != nil || !instRepair.OK || instRepair.Action != HarnessActionInstalled {
					t.Fatalf("[%s] InstallHarnessHooks repair = (%+v, %v), want installed", id, instRepair, err)
				}
				chkRepaired, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || !chkRepaired.OK || chkRepaired.Action != HarnessActionUpToDate {
					t.Fatalf("[%s] CheckHarnessHooks after repair = (%+v, %v), want up_to_date", id, chkRepaired, err)
				}

				// 7. User-level behavior.
				userOpts := HarnessHookOptions{Harness: id, UserLevel: true, HomeDir: home, Env: env}
				if id == "copilot" {
					if _, err := InstallHarnessHooks(ctx, repo, userOpts); err == nil || !strings.Contains(err.Error(), ".github/hooks") || !strings.Contains(err.Error(), "--settings") {
						t.Fatalf("[copilot] expected clear repo-scoped error mentioning --settings for --user, got %v", err)
					}
					if _, err := CheckHarnessHooks(ctx, repo, userOpts); err == nil || !strings.Contains(err.Error(), ".github/hooks") || !strings.Contains(err.Error(), "--settings") {
						t.Fatalf("[copilot] expected clear repo-scoped check error mentioning --settings for --user, got %v", err)
					}
					customFile := filepath.Join(home, "custom-copilot-hooks.json")
					customOpts := HarnessHookOptions{Harness: id, UserLevel: true, SettingsPath: customFile, HomeDir: home, Env: env}
					cInst, err := InstallHarnessHooks(ctx, repo, customOpts)
					if err != nil || !cInst.OK || cInst.Action != HarnessActionInstalled {
						t.Fatalf("[copilot] custom SettingsPath install = (%+v, %v)", cInst, err)
					}
					cChk, err := CheckHarnessHooks(ctx, repo, customOpts)
					if err != nil || !cChk.OK || cChk.Action != HarnessActionUpToDate {
						t.Fatalf("[copilot] custom SettingsPath check = (%+v, %v)", cChk, err)
					}
				} else {
					uInst, err := InstallHarnessHooks(ctx, repo, userOpts)
					if err != nil || !uInst.OK || uInst.Action != HarnessActionInstalled {
						t.Fatalf("[%s] user-level install = (%+v, %v)", id, uInst, err)
					}
					if !strings.HasSuffix(filepath.ToSlash(uInst.SettingsPath), "/"+capEntry.UserPathRel) {
						t.Errorf("[%s] user SettingsPath = %q, want suffix %q", id, uInst.SettingsPath, "/"+capEntry.UserPathRel)
					}
					uInst2, err := InstallHarnessHooks(ctx, repo, userOpts)
					if err != nil || !uInst2.OK || uInst2.Action != HarnessActionUpToDate {
						t.Fatalf("[%s] user-level second install = (%+v, %v), want up_to_date", id, uInst2, err)
					}
					uChk, err := CheckHarnessHooks(ctx, repo, userOpts)
					if err != nil || !uChk.OK || uChk.Action != HarnessActionUpToDate {
						t.Fatalf("[%s] user-level check = (%+v, %v), want up_to_date", id, uChk, err)
					}
				}
			})
		}
	})

	t.Run("HermesYAMLCommentPreservationMalformedFailClosedAndHermesHome", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		initialYAML := `# Top-level Hermes configuration comment
model: claude-sonnet-4 # keep inline comment
hooks:
  # Existing user pre_tool_call hook
  pre_tool_call:
    - command: "echo user-hermes-guard"
      fail_closed: false
`
		yamlPath := filepath.Join(repo, ".hermes", "config.yaml")
		writeTestFile(t, yamlPath, initialYAML, 0o644)

		inst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env})
		if err != nil || !inst.OK || inst.Action != HarnessActionInstalled {
			t.Fatalf("InstallHarnessHooks(hermes) = (%+v, %v)", inst, err)
		}
		mergedBytes, err := os.ReadFile(yamlPath)
		if err != nil {
			t.Fatalf("read merged hermes config.yaml: %v", err)
		}
		merged := string(mergedBytes)
		for _, want := range []string{
			"# Top-level Hermes configuration comment",
			"# keep inline comment",
			"# Existing user pre_tool_call hook",
			"model: claude-sonnet-4",
			"echo user-hermes-guard",
			"stewardkit hooks guard --event PreToolUse --format hermes",
			"fail_closed: true",
			"post_tool_call:",
			"on_session_start:",
			"subagent_stop:",
		} {
			if !strings.Contains(merged, want) {
				t.Errorf("merged Hermes config.yaml missing %q:\n%s", want, merged)
			}
		}

		// Tampering fail_closed: true -> false must be caught as drift!
		tampered := strings.Replace(merged, "fail_closed: true", "fail_closed: false", 1)
		writeTestFile(t, yamlPath, tampered, 0o644)
		chkFailOpen, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env})
		if err != nil || chkFailOpen.OK || chkFailOpen.Action != HarnessActionDrifted {
			t.Fatalf("Hermes fail_closed=false check = (%+v, %v), want drifted", chkFailOpen, err)
		}

		// Malformed YAML fails closed on install and reports drift on check.
		writeTestFile(t, yamlPath, "hooks: [unclosed\n", 0o644)
		if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env}); err == nil {
			t.Fatal("expected malformed Hermes YAML to fail closed on install")
		}
		chkBad, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env})
		if err != nil || chkBad.OK || chkBad.Action != HarnessActionDrifted {
			t.Fatalf("CheckHarnessHooks(malformed YAML) = (%+v, %v), want drifted", chkBad, err)
		}

		// W4C-R1-7: Quoted string fail_closed: "true" MUST fail drift check.
		quotedBool := strings.Replace(merged, "fail_closed: true", `fail_closed: "true"`, 1)
		writeTestFile(t, yamlPath, quotedBool, 0o644)
		chkQuoted, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env})
		if err != nil || chkQuoted.OK || chkQuoted.Action != HarnessActionDrifted {
			t.Fatalf("CheckHarnessHooks(quoted fail_closed) = (%+v, %v), want drifted", chkQuoted, err)
		}

		// W4C-R1-7: Duplicate mapping keys (fail_closed and hooks) and multi-doc YAML
		// MUST fail closed on both InstallHarnessHooks and CheckHarnessHooks.
		diffYAMLPayloads := []struct {
			name string
			body string
		}{
			{
				name: "duplicate_fail_closed",
				body: "hooks:\n  pre_tool_call:\n    - command: \"stewardkit hooks guard --event PreToolUse --format hermes\"\n      fail_closed: true\n      fail_closed: false\n  post_tool_call:\n    - command: \"stewardkit hooks guard --event PostToolUse --format hermes\"\n  on_session_start:\n    - command: \"stewardkit hooks compact-reminder --event SessionStart --format hermes\"\n  subagent_stop:\n    - command: \"stewardkit hooks guard --event Stop --format hermes\"\n",
			},
			{
				name: "duplicate_hooks_top_key",
				body: "hooks:\n  pre_tool_call:\n    - command: \"stewardkit hooks guard --event PreToolUse --format hermes\"\n      fail_closed: true\nhooks:\n  pre_tool_call: []\n",
			},
			{
				name: "multi_document_yaml",
				body: "---\nhooks:\n  pre_tool_call:\n    - command: \"stewardkit hooks guard --event PreToolUse --format hermes\"\n      fail_closed: true\n---\nhooks: {}\n",
			},
		}
		for _, tc := range diffYAMLPayloads {
			writeTestFile(t, yamlPath, tc.body, 0o644)
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env}); err == nil {
				t.Errorf("InstallHarnessHooks(hermes, %s) should fail closed", tc.name)
			}
			chkDiff, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "hermes", HomeDir: home, Env: env})
			if err != nil || chkDiff.OK || chkDiff.Action != HarnessActionDrifted {
				t.Errorf("CheckHarnessHooks(hermes, %s) = (%+v, %v), want drifted", tc.name, chkDiff, err)
			}
		}

		// $HERMES_HOME override under --user.
		hermesHomeDir := filepath.Join(home, "custom-hermes-home")
		hermesEnv := make(map[string]string, len(env)+1)
		for k, v := range env {
			hermesEnv[k] = v
		}
		hermesEnv["HERMES_HOME"] = hermesHomeDir
		hInst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   home,
			Env:       hermesEnv,
		})
		if err != nil || !hInst.OK || !strings.HasSuffix(filepath.ToSlash(hInst.SettingsPath), "/custom-hermes-home/config.yaml") {
			t.Fatalf("HERMES_HOME install = (%+v, %v)", hInst, err)
		}
		hChk, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   home,
			Env:       hermesEnv,
		})
		if err != nil || !hChk.OK || hChk.Action != HarnessActionUpToDate {
			t.Fatalf("HERMES_HOME check = (%+v, %v), want up_to_date", hChk, err)
		}
	})

	t.Run("ClineUnmanagedScriptRefusalAndExecutableBitCheck", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := HarnessHookOptions{Harness: "cline", HomeDir: home, Env: env}

		// Pre-existing unmanaged script MUST fail closed without writing PostToolUse.
		prePath := filepath.Join(repo, ".clinerules", "hooks", "PreToolUse")
		postPath := filepath.Join(repo, ".clinerules", "hooks", "PostToolUse")
		writeTestFile(t, prePath, "#!/usr/bin/env bash\necho custom-user-cline-hook\n", 0o755)

		if _, err := InstallHarnessHooks(ctx, repo, opts); err == nil || !strings.Contains(err.Error(), "unmanaged") {
			t.Fatalf("expected Cline install to refuse clobbering unmanaged script, got %v", err)
		}
		if _, err := os.Stat(postPath); !os.IsNotExist(err) {
			t.Fatalf("expected zero partial mutation (PostToolUse should not be created), stat err=%v", err)
		}

		// Fresh Cline install creates executable wrapper scripts.
		freshRepo, freshHome, freshEnv := initTestGitRepo(t, minimalProjectTOML)
		freshOpts := HarnessHookOptions{Harness: "cline", HomeDir: freshHome, Env: freshEnv}
		inst, err := InstallHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || !inst.OK || inst.Action != HarnessActionInstalled {
			t.Fatalf("Cline install = (%+v, %v)", inst, err)
		}
		freshPre := filepath.Join(inst.SettingsPath, "PreToolUse")
		rawPre, err := os.ReadFile(freshPre)
		if err != nil || !strings.Contains(string(rawPre), clineManagedHookSentinel) || !strings.Contains(string(rawPre), "exec stewardkit hooks guard --event PreToolUse --format cline") {
			t.Fatalf("Cline PreToolUse script invalid: err=%v body=%q", err, string(rawPre))
		}
		if runtime.GOOS != "windows" {
			info, serr := os.Stat(freshPre)
			if serr != nil || info.Mode().Perm() != 0o755 {
				t.Fatalf("Cline PreToolUse perm = %o, want 0755 (err=%v)", info.Mode().Perm(), serr)
			}
			// Stripping executable bit must trigger drift on CheckHarnessHooks and be repaired on re-install.
			if err := os.Chmod(freshPre, 0o644); err != nil {
				t.Fatalf("chmod 0644: %v", err)
			}
			chkNoExec, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
			if err != nil || chkNoExec.OK || chkNoExec.Action != HarnessActionDrifted {
				t.Fatalf("Cline non-executable check = (%+v, %v), want drifted", chkNoExec, err)
			}
			reInst, err := InstallHarnessHooks(ctx, freshRepo, freshOpts)
			if err != nil || !reInst.OK || reInst.Action != HarnessActionInstalled {
				t.Fatalf("Cline re-install after chmod 0644 = (%+v, %v)", reInst, err)
			}
			chkFixed, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
			if err != nil || !chkFixed.OK || chkFixed.Action != HarnessActionUpToDate {
				t.Fatalf("Cline check after chmod repair = (%+v, %v), want up_to_date", chkFixed, err)
			}
		}

		// W4C-R1-9: Injecting extra lines (e.g. `exit 0` before `exec stewardkit ...`)
		// while retaining sentinel + canonical command MUST be caught as drifted and repaired.
		injected := "#!/usr/bin/env bash\n" + clineManagedHookSentinel + "\nexit 0\nexec stewardkit hooks guard --event PreToolUse --format cline\n"
		writeTestFile(t, freshPre, injected, 0o755)
		chkInjected, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || chkInjected.OK || chkInjected.Action != HarnessActionDrifted {
			t.Fatalf("Cline injected exit 0 check = (%+v, %v), want drifted", chkInjected, err)
		}
		repaired, err := InstallHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || !repaired.OK || repaired.Action != HarnessActionInstalled {
			t.Fatalf("Cline repair after injected exit 0 = (%+v, %v), want installed", repaired, err)
		}
		chkAfterRepair, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || !chkAfterRepair.OK || chkAfterRepair.Action != HarnessActionUpToDate {
			t.Fatalf("Cline check after exit 0 repair = (%+v, %v), want up_to_date", chkAfterRepair, err)
		}

		// W4C-R2-2: CRLF-converted managed Cline script MUST report drifted on check,
		// then be recognized as StewardKit-managed and repaired back to LF on install.
		crlfBody := strings.ReplaceAll(clineCanonicalScript(GuardEventPreToolUse), "\n", "\r\n")
		writeTestFile(t, freshPre, crlfBody, 0o755)
		chkCRLF, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || chkCRLF.OK || chkCRLF.Action != HarnessActionDrifted {
			t.Fatalf("Cline CRLF check = (%+v, %v), want drifted", chkCRLF, err)
		}
		repCRLF, err := InstallHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || !repCRLF.OK || repCRLF.Action != HarnessActionInstalled {
			t.Fatalf("Cline CRLF repair install = (%+v, %v), want installed", repCRLF, err)
		}
		repairedBytes, rerr := os.ReadFile(freshPre)
		if rerr != nil || string(repairedBytes) != clineCanonicalScript(GuardEventPreToolUse) || strings.Contains(string(repairedBytes), "\r") {
			t.Fatalf("Cline CRLF repair bytes = (%q, %v), want exact LF canonical script", string(repairedBytes), rerr)
		}
		chkAfterCRLF, err := CheckHarnessHooks(ctx, freshRepo, freshOpts)
		if err != nil || !chkAfterCRLF.OK || chkAfterCRLF.Action != HarnessActionUpToDate {
			t.Fatalf("Cline check after CRLF repair = (%+v, %v), want up_to_date", chkAfterCRLF, err)
		}
	})

	t.Run("CustomSettingsPathContainmentSymlinksTildeAndTrailingSep", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)

		// 1. Repo-relative ../ escape fails closed on install & check.
		escapeOpts := HarnessHookOptions{Harness: "claude", SettingsPath: "../escape.json", HomeDir: home, Env: env}
		if _, err := InstallHarnessHooks(ctx, repo, escapeOpts); err == nil {
			t.Errorf("InstallHarnessHooks with ../escape.json should fail closed")
		}
		if _, err := CheckHarnessHooks(ctx, repo, escapeOpts); err == nil {
			t.Errorf("CheckHarnessHooks with ../escape.json should fail closed")
		}

		// 2. Trailing separator and . / .. leaf segments rejected for file-based harnesses.
		for _, badPath := range []string{"custom/settings.json/", "custom/.", "custom/..", "~"} {
			badOpts := HarnessHookOptions{Harness: "claude", SettingsPath: badPath, HomeDir: home, Env: env}
			if _, err := InstallHarnessHooks(ctx, repo, badOpts); err == nil {
				t.Errorf("InstallHarnessHooks(%q) should reject malformed file target", badPath)
			}
			if _, err := CheckHarnessHooks(ctx, repo, badOpts); err == nil {
				t.Errorf("CheckHarnessHooks(%q) should reject malformed file target", badPath)
			}
		}

		// 3. Leading ~/ expands against opts.HomeDir (not host $HOME).
		tildeInst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:      "claude",
			SettingsPath: "~/custom-tilde.json",
			HomeDir:      home,
			Env:          env,
		})
		if err != nil || !tildeInst.OK || tildeInst.Action != HarnessActionInstalled {
			t.Fatalf("InstallHarnessHooks(~/custom-tilde.json) = (%+v, %v)", tildeInst, err)
		}
		resolvedHome := home
		if evalHome, eerr := filepath.EvalSymlinks(home); eerr == nil {
			resolvedHome = evalHome
		}
		if !strings.HasPrefix(tildeInst.SettingsPath, resolvedHome) || !strings.HasSuffix(filepath.ToSlash(tildeInst.SettingsPath), "/custom-tilde.json") {
			t.Errorf("~/custom-tilde.json resolved to %q, want under %q", tildeInst.SettingsPath, resolvedHome)
		}
		tildeChk, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
			Harness:      "claude",
			SettingsPath: "~/custom-tilde.json",
			HomeDir:      home,
			Env:          env,
		})
		if err != nil || !tildeChk.OK || tildeChk.Action != HarnessActionUpToDate {
			t.Fatalf("CheckHarnessHooks(~/custom-tilde.json) = (%+v, %v), want up_to_date", tildeChk, err)
		}

		// 4. Intermediate symlinks (repo-relative, repo-absolute, and link/../) rejected on Unix.
		if runtime.GOOS != "windows" {
			outside := t.TempDir()
			if err := os.MkdirAll(filepath.Join(outside, "existing_sub"), 0o755); err != nil {
				t.Fatalf("mkdir outside/existing_sub: %v", err)
			}
			if err := os.Symlink(outside, filepath.Join(repo, "link")); err != nil {
				t.Fatalf("symlink repo/link: %v", err)
			}
			for _, tc := range []struct {
				harness string
				path    string
			}{
				{"claude", "link/existing_sub/settings.json"},
				{"claude", filepath.Join(repo, "link", "existing_sub", "settings.json")},
				{"claude", "link/../settings.json"},
				{"hermes", "link/existing_sub/config.yaml"},
				{"cline", "link/existing_sub"},
				{"cline", filepath.Join(repo, "link", "existing_sub")},
			} {
				symOpts := HarnessHookOptions{Harness: tc.harness, SettingsPath: tc.path, HomeDir: home, Env: env}
				if _, err := InstallHarnessHooks(ctx, repo, symOpts); err == nil {
					t.Errorf("InstallHarnessHooks(%s, %q) should fail closed on intermediate symlink", tc.harness, tc.path)
				}
				if _, err := CheckHarnessHooks(ctx, repo, symOpts); err == nil {
					t.Errorf("CheckHarnessHooks(%s, %q) should fail closed on intermediate symlink", tc.harness, tc.path)
				}
			}
			if _, serr := os.Stat(filepath.Join(outside, "existing_sub", "settings.json")); !os.IsNotExist(serr) {
				t.Errorf("intermediate symlink write leaked into outside directory")
			}
		}

		// 5. W4C-R2-1 Vector A: drive-relative and root-relative paths rejected fail-closed
		// for both file and script harnesses with zero writes outside repo/home/CWD.
		vectorACases := []struct {
			harness string
			path    string
		}{
			{"claude", "a:../../../escape.json"},
			{"claude", `C:..\escape.json`},
			{"claude", `\../../../escape.json`},
			{"claude", `\..\escape.json`},
			{"cline", "a:../../../escape-hooks"},
			{"cline", `\../../../escape-hooks`},
		}
		for _, tc := range vectorACases {
			for _, userLevel := range []bool{false, true} {
				vOpts := HarnessHookOptions{Harness: tc.harness, UserLevel: userLevel, SettingsPath: tc.path, HomeDir: home, Env: env}
				if _, err := InstallHarnessHooks(ctx, repo, vOpts); err == nil {
					t.Errorf("W4C-R2-1 Vector A InstallHarnessHooks(%s, user=%v, %q) should fail closed", tc.harness, userLevel, tc.path)
				}
				if _, err := CheckHarnessHooks(ctx, repo, vOpts); err == nil {
					t.Errorf("W4C-R2-1 Vector A CheckHarnessHooks(%s, user=%v, %q) should fail closed", tc.harness, userLevel, tc.path)
				}
			}
		}

		// 6. W4C-R2-1 Vector B: tilde-escape paths fail closed unconditionally (no fallthrough)
		// for both file and Cline script targets, across --user=false and --user=true.
		vectorBCases := []struct {
			harness string
			path    string
		}{
			{"claude", "~/../escape.json"},
			{"claude", "~/sub/../../escape.json"},
			{"claude", `~\..\escape.json`},
			{"cline", "~/../escape-hooks"},
			{"cline", "~/.."},
			{"cline", "~/sub/../../escape-hooks"},
		}
		for _, tc := range vectorBCases {
			for _, userLevel := range []bool{false, true} {
				vOpts := HarnessHookOptions{Harness: tc.harness, UserLevel: userLevel, SettingsPath: tc.path, HomeDir: home, Env: env}
				if _, err := InstallHarnessHooks(ctx, repo, vOpts); err == nil {
					t.Errorf("W4C-R2-1 Vector B InstallHarnessHooks(%s, user=%v, %q) should fail closed", tc.harness, userLevel, tc.path)
				}
				if _, err := CheckHarnessHooks(ctx, repo, vOpts); err == nil {
					t.Errorf("W4C-R2-1 Vector B CheckHarnessHooks(%s, user=%v, %q) should fail closed", tc.harness, userLevel, tc.path)
				}
			}
		}
		parentOfHome := filepath.Dir(home)
		for _, escapedName := range []string{"escape.json", "escape-hooks"} {
			if _, serr := os.Stat(filepath.Join(parentOfHome, escapedName)); !os.IsNotExist(serr) {
				t.Errorf("W4C-R2-1 Vector B wrote escaped path %q outside --home", filepath.Join(parentOfHome, escapedName))
			}
		}

		// 7. W4C-R2-1 Sibling: resolveHermesHomeOverride rejects drive-root-relative "/outside" under Windows.
		winHermesEnv := map[string]string{"HERMES_HOME": "/outside"}
		if got := resolveHermesHomeOverride(resolvedHome, HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   home,
			Env:       winHermesEnv,
			Platform:  "windows",
		}); got != "" {
			t.Errorf("resolveHermesHomeOverride('/outside', Platform='windows') = %q, want empty (rejected)", got)
		}
	})

	t.Run("All6NotApplicableHarnessesFailClosedWithRationale", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		notApplicable := []string{"opencode", "pi", "deepseek", "goose", "roo", "amp"}
		for _, id := range notApplicable {
			capEntry, ok := LookupHarnessHookCapability(id)
			if !ok || capEntry.Status != HarnessHookNotApplicable {
				t.Fatalf("expected %q to be not_applicable, got %+v (ok=%v)", id, capEntry, ok)
			}
			opts := HarnessHookOptions{Harness: id, HomeDir: home, Env: env}
			if _, err := InstallHarnessHooks(ctx, repo, opts); err == nil || !strings.Contains(err.Error(), capEntry.Rationale) {
				t.Errorf("InstallHarnessHooks(%q) err = %v, want error containing rationale %q", id, err, capEntry.Rationale)
			}
			if _, err := CheckHarnessHooks(ctx, repo, opts); err == nil || !strings.Contains(err.Error(), capEntry.Rationale) {
				t.Errorf("CheckHarnessHooks(%q) err = %v, want error containing rationale %q", id, err, capEntry.Rationale)
			}
		}
		if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.json")); !os.IsNotExist(err) {
			t.Errorf("not_applicable harness calls must NEVER fall through and create .claude/settings.json")
		}
	})

	t.Run("SymlinkRefusalAcrossJSONYAMLAndScriptHarnesses", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink refusal test")
		}
		cases := []struct {
			harness string
			linkRel string
		}{
			{"codex", ".codex"},
			{"cursor", ".cursor"},
			{"copilot", ".github"},
			{"gemini", ".gemini"},
			{"hermes", ".hermes"},
			{"cline", ".clinerules"},
		}
		for _, tc := range cases {
			symRepo, symHome, symEnv := initTestGitRepo(t, minimalProjectTOML)
			if err := os.Symlink(t.TempDir(), filepath.Join(symRepo, tc.linkRel)); err != nil {
				t.Fatalf("symlink %s: %v", tc.linkRel, err)
			}
			if _, err := InstallHarnessHooks(ctx, symRepo, HarnessHookOptions{Harness: tc.harness, HomeDir: symHome, Env: symEnv}); err == nil {
				t.Errorf("InstallHarnessHooks(%q) should fail closed on symlinked %s", tc.harness, tc.linkRel)
			}
		}
	})

	t.Run("DryRunPreflightAll4EnginesNoWritesAndFailClosed", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)

		engines := []struct {
			harness    string
			createdRel string
		}{
			{"claude", ".claude"},
			{"antigravity", ".agents"},
			{"hermes", ".hermes"},
			{"cline", ".clinerules"},
		}
		// 1. DryRun on fresh repo returns Installed with zero files/dirs created on disk.
		for _, tc := range engines {
			res, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness: tc.harness,
				DryRun:  true,
				HomeDir: home,
				Env:     env,
			})
			if err != nil || !res.OK || res.Action != HarnessActionInstalled || res.SettingsPath == "" || len(res.Events) == 0 {
				t.Fatalf("DryRun fresh (%s) = (%+v, %v), want OK/installed with SettingsPath and Events", tc.harness, res, err)
			}
			if _, serr := os.Lstat(filepath.Join(repo, tc.createdRel)); !os.IsNotExist(serr) {
				t.Errorf("DryRun (%s) created %s on disk (stat err=%v)", tc.harness, tc.createdRel, serr)
			}
		}

		// 2. After real install, DryRun returns UpToDate across all 4 engines.
		for _, tc := range engines {
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness: tc.harness,
				HomeDir: home,
				Env:     env,
			}); err != nil {
				t.Fatalf("real install (%s): %v", tc.harness, err)
			}
			res, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness: tc.harness,
				DryRun:  true,
				HomeDir: home,
				Env:     env,
			})
			if err != nil || !res.OK || res.Action != HarnessActionUpToDate {
				t.Fatalf("DryRun up-to-date (%s) = (%+v, %v), want OK/up_to_date", tc.harness, res, err)
			}
		}

		// 3. DryRun fails closed on malformed JSON, malformed/duplicate-key Hermes YAML, and unmanaged Cline script.
		badRepo, badHome, badEnv := initTestGitRepo(t, minimalProjectTOML)
		writeTestFile(t, filepath.Join(badRepo, ".claude", "settings.json"), "{broken json\n", 0o644)
		if _, err := InstallHarnessHooks(ctx, badRepo, HarnessHookOptions{Harness: "claude", DryRun: true, HomeDir: badHome, Env: badEnv}); err == nil {
			t.Error("DryRun(claude) should fail closed on malformed JSON")
		}
		writeTestFile(t, filepath.Join(badRepo, ".agents", "hooks.json"), "{broken json\n", 0o644)
		if _, err := InstallHarnessHooks(ctx, badRepo, HarnessHookOptions{Harness: "antigravity", DryRun: true, HomeDir: badHome, Env: badEnv}); err == nil {
			t.Error("DryRun(antigravity) should fail closed on malformed JSON")
		}
		writeTestFile(t, filepath.Join(badRepo, ".hermes", "config.yaml"), "hooks: [unclosed\n", 0o644)
		if _, err := InstallHarnessHooks(ctx, badRepo, HarnessHookOptions{Harness: "hermes", DryRun: true, HomeDir: badHome, Env: badEnv}); err == nil {
			t.Error("DryRun(hermes) should fail closed on malformed YAML")
		}
		writeTestFile(t, filepath.Join(badRepo, ".hermes", "config.yaml"), "hooks:\n  pre_tool_call: []\nhooks:\n  pre_tool_call: []\n", 0o644)
		if _, err := InstallHarnessHooks(ctx, badRepo, HarnessHookOptions{Harness: "hermes", DryRun: true, HomeDir: badHome, Env: badEnv}); err == nil {
			t.Error("DryRun(hermes) should fail closed on duplicate YAML keys")
		}
		writeTestFile(t, filepath.Join(badRepo, ".clinerules", "hooks", "PreToolUse"), "#!/usr/bin/env bash\necho custom\n", 0o755)
		if _, err := InstallHarnessHooks(ctx, badRepo, HarnessHookOptions{Harness: "cline", DryRun: true, HomeDir: badHome, Env: badEnv}); err == nil {
			t.Error("DryRun(cline) should fail closed on unmanaged Cline script missing sentinel")
		}
	})

	t.Run("UserLevelDotfilesSymlinkParentDirPreservedWhileLeafAndBrokenSymlinksRefused", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("POSIX dotfiles symlink test")
		}

		assertFailClosed := func(label string, opts HarnessHookOptions) {
			t.Helper()
			dry := opts
			dry.DryRun = true
			if _, err := InstallHarnessHooks(ctx, "", dry); err == nil {
				t.Errorf("%s DryRun expected fail-closed error, got nil", label)
			}
			if _, err := InstallHarnessHooks(ctx, "", opts); err == nil {
				t.Errorf("%s Install expected fail-closed error, got nil", label)
			}
			if _, err := CheckHarnessHooks(ctx, "", opts); err == nil {
				t.Errorf("%s Check expected fail-closed error, got nil", label)
			}
		}

		assertLeafSymlinkFailClosed := func(label string, opts HarnessHookOptions, linkPath, targetPath, targetContent string) {
			t.Helper()
			writeTestFile(t, targetPath, targetContent, 0o600)
			_ = os.Remove(linkPath)
			if err := os.Symlink(targetPath, linkPath); err != nil {
				t.Fatal(err)
			}
			assertFailClosed(label, opts)
			if got, rerr := os.ReadFile(targetPath); rerr != nil || string(got) != targetContent {
				t.Errorf("%s target %s was modified: (%q, %v)", label, targetPath, string(got), rerr)
			}
		}

		assertDryRunInstallRerunCheck := func(label string, opts HarnessHookOptions, absentBeforePath, expectedAfterPath string, checkMissingBefore bool) {
			t.Helper()
			dry := opts
			dry.DryRun = true
			if dryRes, err := InstallHarnessHooks(ctx, "", dry); err != nil || !dryRes.OK || dryRes.Action != HarnessActionInstalled {
				t.Fatalf("%s DryRun = (%+v, %v), want OK/installed", label, dryRes, err)
			}
			if _, serr := os.Lstat(absentBeforePath); !os.IsNotExist(serr) {
				t.Fatalf("%s DryRun unexpectedly created %s (stat err=%v)", label, absentBeforePath, serr)
			}
			if checkMissingBefore {
				if chkBefore, err := CheckHarnessHooks(ctx, "", opts); err != nil || chkBefore.OK || chkBefore.Action != HarnessActionMissing {
					t.Fatalf("%s Check before install = (%+v, %v), want missing", label, chkBefore, err)
				}
				if _, serr := os.Lstat(absentBeforePath); !os.IsNotExist(serr) {
					t.Fatalf("%s Check unexpectedly created %s (stat err=%v)", label, absentBeforePath, serr)
				}
			}
			if instRes, err := InstallHarnessHooks(ctx, "", opts); err != nil || !instRes.OK || instRes.Action != HarnessActionInstalled {
				t.Fatalf("%s Install = (%+v, %v), want OK/installed", label, instRes, err)
			}
			if _, serr := os.Stat(expectedAfterPath); serr != nil {
				t.Fatalf("%s expected %s created: %v", label, expectedAfterPath, serr)
			}
			if rerunRes, err := InstallHarnessHooks(ctx, "", opts); err != nil || !rerunRes.OK || rerunRes.Action != HarnessActionUpToDate {
				t.Fatalf("%s rerun = (%+v, %v), want OK/up_to_date", label, rerunRes, err)
			}
			if chkRes, err := CheckHarnessHooks(ctx, "", opts); err != nil || !chkRes.OK || chkRes.Action != HarnessActionUpToDate {
				t.Fatalf("%s Check = (%+v, %v), want OK/up_to_date", label, chkRes, err)
			}
		}

		home := t.TempDir()
		extVol := t.TempDir()
		dotfiles := t.TempDir()
		env := map[string]string{"HOME": home, "USERPROFILE": home}

		// Positive 1: antigravity ~/.gemini -> <extVol>/.gemini with missing config/ subdir.
		extGemini := filepath.Join(extVol, ".gemini")
		if err := os.MkdirAll(extGemini, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extGemini, filepath.Join(home, ".gemini")); err != nil {
			t.Fatal(err)
		}
		agOpts := HarnessHookOptions{Harness: "antigravity", UserLevel: true, HomeDir: home, Env: env}
		assertDryRunInstallRerunCheck(
			"antigravity dotfiles",
			agOpts,
			filepath.Join(extGemini, "config"),
			filepath.Join(extGemini, "config", "hooks.json"),
			false,
		)

		// Positive 2: claude ~/.claude -> <dotfiles>/claude, hermes ~/.hermes -> <dotfiles>/hermes,
		// cline ~/Documents/Cline/Hooks -> <dotfiles>/cline-hooks.
		for _, tc := range []struct {
			harness   string
			targetDir string
			linkPath  string
		}{
			{"claude", filepath.Join(dotfiles, "claude"), filepath.Join(home, ".claude")},
			{"hermes", filepath.Join(dotfiles, "hermes"), filepath.Join(home, ".hermes")},
			{"cline", filepath.Join(dotfiles, "cline-hooks"), filepath.Join(home, "Documents", "Cline", "Hooks")},
		} {
			if err := os.MkdirAll(tc.targetDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(tc.linkPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.targetDir, tc.linkPath); err != nil {
				t.Fatal(err)
			}
			uOpts := HarnessHookOptions{Harness: tc.harness, UserLevel: true, HomeDir: home, Env: env}
			if inst, err := InstallHarnessHooks(ctx, "", uOpts); err != nil || !inst.OK || inst.Action != HarnessActionInstalled {
				t.Fatalf("%s dotfiles Install = (%+v, %v), want OK/installed", tc.harness, inst, err)
			}
			if chk, err := CheckHarnessHooks(ctx, "", uOpts); err != nil || !chk.OK || chk.Action != HarnessActionUpToDate {
				t.Fatalf("%s dotfiles Check = (%+v, %v), want OK/up_to_date", tc.harness, chk, err)
			}
		}

		// Negative 1-2: leaf file/script symlinks inside resolved dotfiles dirs must fail closed without touching targets.
		outside := t.TempDir()
		assertLeafSymlinkFailClosed(
			"antigravity leaf symlink",
			agOpts,
			filepath.Join(extGemini, "config", "hooks.json"),
			filepath.Join(outside, "evil.json"),
			`{"untouched":true}`,
		)
		assertLeafSymlinkFailClosed(
			"cline leaf script symlink",
			HarnessHookOptions{Harness: "cline", UserLevel: true, HomeDir: home, Env: env},
			filepath.Join(dotfiles, "cline-hooks", "PreToolUse"),
			filepath.Join(outside, "evil.sh"),
			"#!/usr/bin/env bash\necho untouched\n",
		)

		// Negative 3-6: broken symlink, cyclic symlink, regular-file symlink target, and blocking regular file parent.
		negHome := t.TempDir()
		negEnv := map[string]string{"HOME": negHome, "USERPROFILE": negHome}
		regTarget := filepath.Join(outside, "regular-file")
		writeTestFile(t, regTarget, "not a dir", 0o600)
		for _, link := range []struct{ target, path string }{
			{filepath.Join(outside, "nonexistent"), filepath.Join(negHome, ".gemini")},
			{filepath.Join(negHome, ".claude"), filepath.Join(negHome, ".claude")},
			{regTarget, filepath.Join(negHome, ".hermes")},
		} {
			if err := os.Symlink(link.target, link.path); err != nil {
				t.Fatal(err)
			}
		}
		writeTestFile(t, filepath.Join(negHome, ".codex"), "blocking file", 0o600)
		for _, h := range []string{"antigravity", "claude", "hermes", "codex"} {
			assertFailClosed("negative parent ("+h+")", HarnessHookOptions{Harness: h, UserLevel: true, HomeDir: negHome, Env: negEnv})
		}

		// DS-R1-1: HERMES_HOME dotfiles symlink parity (direct symlink + symlinked ancestor with missing child + fail-closed cases).
		hHome := t.TempDir()
		hExtVol := t.TempDir()
		hExtHermes := filepath.Join(hExtVol, "hermes")
		if err := os.MkdirAll(hExtHermes, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(hExtHermes, filepath.Join(hHome, ".hermes")); err != nil {
			t.Fatal(err)
		}
		directHermesOpts := HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   hHome,
			Env:       map[string]string{"HOME": hHome, "USERPROFILE": hHome, "HERMES_HOME": filepath.Join(hHome, ".hermes")},
		}
		assertDryRunInstallRerunCheck(
			"DS-R1-1 direct HERMES_HOME",
			directHermesOpts,
			filepath.Join(hExtHermes, "config.yaml"),
			filepath.Join(hExtHermes, "config.yaml"),
			false,
		)

		hExtConfig := filepath.Join(hExtVol, ".config")
		if err := os.MkdirAll(hExtConfig, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(hExtConfig, filepath.Join(hHome, ".config")); err != nil {
			t.Fatal(err)
		}
		nestedHermesOpts := HarnessHookOptions{
			Harness:   "hermes",
			UserLevel: true,
			HomeDir:   hHome,
			Env:       map[string]string{"HOME": hHome, "USERPROFILE": hHome, "HERMES_HOME": filepath.Join(hHome, ".config", "hermes")},
		}
		assertDryRunInstallRerunCheck(
			"DS-R1-1 ancestor HERMES_HOME",
			nestedHermesOpts,
			filepath.Join(hExtConfig, "hermes"),
			filepath.Join(hExtConfig, "hermes", "config.yaml"),
			true,
		)

		otherYAML := filepath.Join(hExtVol, "other.yaml")
		assertLeafSymlinkFailClosed(
			"DS-R1-1 HERMES_HOME leaf config.yaml symlink",
			directHermesOpts,
			filepath.Join(hExtHermes, "config.yaml"),
			otherYAML,
			"untouched: true\n",
		)

		brokenHermesLink := filepath.Join(hHome, "broken-hermes")
		cyclicHermesLink := filepath.Join(hHome, "cyclic-hermes")
		regHermesLink := filepath.Join(hHome, "reg-hermes")
		for _, link := range []struct{ target, path string }{
			{filepath.Join(hExtVol, "nonexistent"), brokenHermesLink},
			{cyclicHermesLink, cyclicHermesLink},
			{otherYAML, regHermesLink},
		} {
			if err := os.Symlink(link.target, link.path); err != nil {
				t.Fatal(err)
			}
		}
		for _, badCase := range []struct{ name, path string }{
			{"broken_symlink", brokenHermesLink},
			{"missing_child_under_broken_symlink", filepath.Join(brokenHermesLink, "sub")},
			{"cyclic_symlink", cyclicHermesLink},
			{"regular_file_target", regHermesLink},
			{"symlink_dotdot_traversal", hHome + "/.hermes/../escaped"},
		} {
			assertFailClosed(
				"DS-R1-1 HERMES_HOME "+badCase.name,
				HarnessHookOptions{
					Harness:   "hermes",
					UserLevel: true,
					HomeDir:   hHome,
					Env:       map[string]string{"HOME": hHome, "USERPROFILE": hHome, "HERMES_HOME": badCase.path},
				},
			)
		}

		// Security boundary: UserLevel=true + explicit SettingsPath traversing a dotfiles-symlinked parent STILL fails closed.
		customHome := t.TempDir()
		customExtGemini := filepath.Join(t.TempDir(), ".gemini")
		if err := os.MkdirAll(filepath.Join(customExtGemini, "config"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(customExtGemini, filepath.Join(customHome, ".gemini")); err != nil {
			t.Fatal(err)
		}
		customEnv := map[string]string{"HOME": customHome, "USERPROFILE": customHome}
		for _, settingsPath := range []string{
			"~/.gemini/config/hooks.json",
			filepath.Join(customHome, ".gemini", "config", "hooks.json"),
		} {
			assertFailClosed(
				"explicit SettingsPath ("+settingsPath+") with UserLevel=true",
				HarnessHookOptions{
					Harness:      "antigravity",
					UserLevel:    true,
					SettingsPath: settingsPath,
					HomeDir:      customHome,
					Env:          customEnv,
				},
			)
		}

		// Coverage: nested multi-segment dotfiles symlinks (~/.gemini -> <ext1>/.gemini and <ext1>/.gemini/config -> <ext2>/antigravity-config).
		multiHome := t.TempDir()
		multiExt1 := filepath.Join(t.TempDir(), ".gemini")
		multiExt2 := filepath.Join(t.TempDir(), "antigravity-config")
		for _, dir := range []string{multiExt1, multiExt2} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(multiExt1, filepath.Join(multiHome, ".gemini")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(multiExt2, filepath.Join(multiExt1, "config")); err != nil {
			t.Fatal(err)
		}
		assertDryRunInstallRerunCheck(
			"nested multi-segment dotfiles",
			HarnessHookOptions{
				Harness:   "antigravity",
				UserLevel: true,
				HomeDir:   multiHome,
				Env:       map[string]string{"HOME": multiHome, "USERPROFILE": multiHome},
			},
			filepath.Join(multiExt2, "hooks.json"),
			filepath.Join(multiExt2, "hooks.json"),
			false,
		)
	})
}

func TestHarnessWireFormatsGuardAndCompactReminderParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	t.Run("NormalizeHookFormatAndDetectHookPayloadFormatAll13", func(t *testing.T) {
		t.Parallel()
		if got, err := NormalizeHookFormat(""); err != nil || got != "" {
			t.Fatalf("NormalizeHookFormat('') = (%q, %v)", got, err)
		}
		for _, fmtName := range SupportedHookFormats() {
			got, err := NormalizeHookFormat("  " + strings.ToUpper(fmtName) + "  ")
			if err != nil || got != fmtName {
				t.Errorf("NormalizeHookFormat(%q) = (%q, %v), want %q", fmtName, got, err, fmtName)
			}
			det, err := DetectHookPayloadFormat([]byte(`{}`), fmtName)
			if err != nil || det != fmtName {
				t.Errorf("DetectHookPayloadFormat(explicit=%q) = (%q, %v)", fmtName, det, err)
			}
		}
		if _, err := NormalizeHookFormat("bogus-format"); err == nil {
			t.Errorf("NormalizeHookFormat should reject unknown format")
		}

		autoCases := []struct {
			name    string
			payload map[string]any
			want    string
		}{
			{"claude", map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git status"}}, HookFormatClaude},
			{"antigravity", map[string]any{"hookEventName": "PreToolUse", "toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git status"}}}, HookFormatAntigravity},
			{"cursor", map[string]any{"hook_event_name": "beforeShellExecution", "command": "git status", "cwd": "/repo"}, HookFormatCursor},
			{"windsurf", map[string]any{"agent_action_name": "pre_run_command", "tool_info": map[string]any{"command_line": "git status"}}, HookFormatWindsurf},
			{"copilot", map[string]any{"toolName": "bash", "toolArgs": `{"command":"git status"}`, "cwd": "/repo"}, HookFormatCopilot},
			{"cline", map[string]any{"hookName": "PreToolUse", "preToolUse": map[string]any{"toolName": "execute_command", "parameters": map[string]any{"command": "git status"}}}, HookFormatCline},
			{"gemini", map[string]any{"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "tool_input": map[string]any{"command": "git status"}}, HookFormatGemini},
			{"hermes", map[string]any{"event": "pre_tool_call", "tool_name": "terminal", "tool_args": map[string]any{"command": "git status"}}, HookFormatHermes},
		}
		for _, tc := range autoCases {
			got, err := DetectHookPayloadFormat(mustJSON(t, tc.payload), "")
			if err != nil || got != tc.want {
				t.Errorf("DetectHookPayloadFormat(%s) = (%q, %v), want %q", tc.name, got, err, tc.want)
			}
		}
	})

	t.Run("NormalizeHarnessPayloadAndEvaluateGuardAcrossAll13FormatsAndTools", func(t *testing.T) {
		t.Parallel()
		strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
		repo, home, env := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)

		// 1. Force-push denied across native stdin payloads of ALL 13 formats.
		formatPayloads := []struct {
			format  string
			payload map[string]any
		}{
			{HookFormatAntigravity, map[string]any{"hookEventName": "PreToolUse", "workspacePaths": []string{repo}, "toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --force origin feat"}}}},
			{HookFormatClaude, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "Bash", "tool_input": map[string]any{"command": "git push --force origin feat"}}},
			{HookFormatCodex, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "shell", "tool_input": map[string]any{"command": "git push --force origin feat"}}},
			{HookFormatCopilot, map[string]any{"hookEventName": "preToolUse", "cwd": repo, "toolName": "run_in_terminal", "toolArgs": `{"command":"git push --force origin feat"}`}},
			{HookFormatJunie, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "execute", "tool_input": map[string]any{"command": "git push --force origin feat"}}},
			{HookFormatQwen, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "run_shell_command", "tool_input": map[string]any{"command": "git push --force origin feat"}}},
			{HookFormatHermes, map[string]any{"event": "pre_tool_call", "cwd": repo, "tool_name": "terminal", "tool_args": map[string]any{"shell_command": "git push --force origin feat"}}},
			{HookFormatCursor, map[string]any{"hook_event_name": "beforeShellExecution", "workspace_roots": []string{repo}, "command": "git push --force origin feat"}},
			{HookFormatWindsurf, map[string]any{"agent_action_name": "pre_run_command", "tool_info": map[string]any{"command_line": "git push --force origin feat", "cwd": repo}}},
			{HookFormatGemini, map[string]any{"hook_event_name": "BeforeTool", "cwd": repo, "tool_name": "run_shell_command", "tool_input": map[string]any{"command": "git push --force origin feat"}}},
			{HookFormatCline, map[string]any{"hookName": "PreToolUse", "workspaceRoots": []string{repo}, "preToolUse": map[string]any{"toolName": "execute_command", "parameters": map[string]any{"command": "git push --force origin feat"}}}},
			{HookFormatKiro, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "execute_bash", "tool_input": map[string]any{"script": "git push --force origin feat"}}},
			{HookFormatFactory, map[string]any{"hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "Execute", "tool_input": map[string]any{"commandLine": "git push --force origin feat"}}},
		}
		for _, tc := range formatPayloads {
			raw := mustJSON(t, tc.payload)
			normJSON, err := NormalizeHarnessPayload(raw, tc.format)
			if err != nil {
				t.Fatalf("[%s] NormalizeHarnessPayload failed: %v", tc.format, err)
			}
			var normInput GuardInput
			if err := json.Unmarshal(normJSON, &normInput); err != nil {
				t.Fatalf("[%s] unmarshal normalized GuardInput: %v", tc.format, err)
			}
			if normInput.HookEventName != GuardEventPreToolUse || normInput.ToolName == "" || len(normInput.ToolInput) == 0 {
				t.Errorf("[%s] incomplete normalized payload: %+v", tc.format, normInput)
			}

			dec, err := EvaluateGuard(ctx, "", raw, GuardOptions{Format: tc.format, HomeDir: home, Env: env})
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" || dec.EffectiveFormat != tc.format {
				t.Errorf("[%s] EvaluateGuard(force_push) = (%+v, %v), want deny/force_push/%s", tc.format, dec, err, tc.format)
			}
		}

		// 2. Cross-harness file write tool names & arg keys deny protected docs/intent.md.
		protPath := filepath.Join(repo, "docs", "intent.md")
		writeCases := []struct {
			tool string
			key  string
		}{
			{"replace", "file_path"},
			{"str_replace", "filePath"},
			{"apply_patch", "filepath"},
			{"apply_diff", "path"},
			{"replace_in_file", "filename"},
			{"create_file", "file"},
			{"update_file", "target_path"},
			{"delete_file", "targetPath"},
			{"insert_content", "file_path"},
			{"search_and_replace", "file_path"},
			{"replace_string_in_file", "filePath"},
			{"multi_replace_string_in_file", "filePath"},
			{"insert_edit_into_file", "filePath"},
			{"fs_write", "path"},
			{"edit_code", "file_path"},
			{"create", "file_path"},
			{"patch", "file_path"},
			{"editor", "path"},
			{"pre_write_code", "file_path"},
		}
		for _, tc := range writeCases {
			raw := mustJSON(t, GuardInput{
				ToolName:  tc.tool,
				AgentType: "technical-writer",
				Cwd:       repo,
				ToolInput: map[string]any{tc.key: protPath},
			})
			dec, err := EvaluateGuard(ctx, repo, raw, GuardOptions{HomeDir: home, Env: env})
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "protected_files" {
				t.Errorf("write tool %s[%s] = (%+v, %v), want deny/protected_files", tc.tool, tc.key, dec, err)
			}
		}

		// 3. Cross-harness shell tools including run_commands array.
		for _, tc := range []struct {
			tool  string
			input map[string]any
		}{
			{"run_terminal_cmd", map[string]any{"command_line": "git push --force"}},
			{"run_commands", map[string]any{"commands": []string{"echo ok", "git push --force"}}},
		} {
			raw := mustJSON(t, GuardInput{ToolName: tc.tool, AgentType: "git-workflow", ToolInput: tc.input})
			dec, err := EvaluateGuard(ctx, repo, raw, GuardOptions{HomeDir: home, Env: env})
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
				t.Errorf("shell tool %s = (%+v, %v), want deny/force_push", tc.tool, dec, err)
			}
		}

		// 4. Cross-harness subagent spawn tools enforce specialist binding.
		for _, tool := range []string{"new_task", "runSubagent", "spawn_agent", "delegate", "subagent", "dispatch_agent"} {
			raw := mustJSON(t, GuardInput{
				ToolName:  tool,
				ToolInput: map[string]any{"prompt": "Inspect guard.go without specialist."},
			})
			dec, err := EvaluateGuard(ctx, repo, raw, GuardOptions{HomeDir: home, Env: env})
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
				t.Errorf("subagent tool %s = (%+v, %v), want deny/unbound_subagent_spawn", tool, dec, err)
			}
		}

		// 5. Cross-harness PostToolUse (Cursor afterFileEdit, Windsurf post_write_code, Cline postToolUse, Gemini AfterTool, Hermes post_tool_call).
		writeTestFile(t, filepath.Join(repo, "docs", "tests.md"), "# Tests\n\n### a_test.go\n- `TestX` asserts total equals $99.50 across 12 items.\n", 0o644)
		testsDocPath := filepath.Join(repo, "docs", "tests.md")
		postCases := []struct {
			format  string
			payload map[string]any
		}{
			{HookFormatCursor, map[string]any{"hook_event_name": "afterFileEdit", "file_path": testsDocPath, "cwd": repo}},
			{HookFormatWindsurf, map[string]any{"agent_action_name": "post_write_code", "tool_info": map[string]any{"file_path": testsDocPath, "cwd": repo}}},
			{HookFormatCline, map[string]any{"hookName": "PostToolUse", "workspaceRoots": []string{repo}, "postToolUse": map[string]any{"toolName": "write_to_file", "parameters": map[string]any{"path": testsDocPath}}}},
			{HookFormatGemini, map[string]any{"hook_event_name": "AfterTool", "cwd": repo, "tool_name": "write_file", "tool_input": map[string]any{"file_path": testsDocPath}}},
			{HookFormatHermes, map[string]any{"event": "post_tool_call", "cwd": repo, "tool_name": "write_file", "tool_args": map[string]any{"file_path": testsDocPath}}},
		}
		for _, tc := range postCases {
			dec, err := EvaluateGuard(ctx, "", mustJSON(t, tc.payload), GuardOptions{Format: tc.format, HomeDir: home, Env: env})
			if err != nil || dec.Decision != GuardDecisionAllow || !strings.Contains(dec.AdditionalContext, "no_test_figures_in_docs") {
				t.Errorf("[%s] PostToolUse feedback = (%+v, %v), want allow + no_test_figures_in_docs", tc.format, dec, err)
			}
		}
	})

	t.Run("FormatGuardOutputAndFormatCompactReminderOutputAll13Formats", func(t *testing.T) {
		t.Parallel()
		secretToken := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		denyDec := GuardDecision{
			OK:       false,
			Mode:     config.ModeProject,
			Event:    GuardEventPreToolUse,
			Decision: GuardDecisionDeny,
			Rule:     "force_push",
			Reason:   "blocked <tag>& " + secretToken,
		}
		allowPostDec := GuardDecision{
			OK:                true,
			Mode:              config.ModeProject,
			Event:             GuardEventPostToolUse,
			Decision:          GuardDecisionAllow,
			AdditionalContext: "note <ctx>& " + secretToken,
		}
		stopContDec := GuardDecision{
			OK:       true,
			Mode:     config.ModeProject,
			Event:    GuardEventStop,
			Decision: GuardDecisionContinue,
			Rule:     "active_freeze",
			Reason:   "unfreeze <now>& " + secretToken,
		}
		compactOut := CompactReminderOutput{
			OK:                true,
			Mode:              config.ModeProject,
			Event:             GuardEventSessionStart,
			ReminderMarkdown:  "## Reminder <tag>& " + secretToken,
			AdditionalContext: "## Reminder <tag>& " + secretToken,
			RequiredReads:     []string{"steward-orchestrate"},
		}
		excludedOut := CompactReminderOutput{
			OK:            true,
			Mode:          config.ModeExcluded,
			Event:         GuardEventSessionStart,
			RequiredReads: []string{},
		}

		exit2DenyFormats := map[string]bool{
			HookFormatClaude:   true,
			HookFormatCodex:    true,
			HookFormatJunie:    true,
			HookFormatQwen:     true,
			HookFormatKiro:     true,
			HookFormatFactory:  true,
			HookFormatWindsurf: true,
			HookFormatHermes:   true,
		}

		for _, fmtName := range SupportedHookFormats() {
			// Deny output
			stdout, stderr, code, err := FormatGuardOutput(denyDec, fmtName)
			if err != nil {
				t.Fatalf("FormatGuardOutput(deny, %s) err = %v", fmtName, err)
			}
			wantCode := 0
			if exit2DenyFormats[fmtName] {
				wantCode = 2
			}
			if code != wantCode {
				t.Errorf("FormatGuardOutput(deny, %s) exitCode = %d, want %d", fmtName, code, wantCode)
			}
			var parsed map[string]any
			if jerr := json.Unmarshal(stdout, &parsed); jerr != nil {
				t.Errorf("FormatGuardOutput(deny, %s) invalid JSON: %v (%s)", fmtName, jerr, string(stdout))
			}
			outStr := string(stdout) + "\n" + stderr
			if strings.Contains(outStr, secretToken) {
				t.Errorf("FormatGuardOutput(deny, %s) leaked raw secret token", fmtName)
			}
			if !strings.Contains(outStr, "REDACTED") {
				t.Errorf("FormatGuardOutput(deny, %s) missing REDACTED marker: %s", fmtName, outStr)
			}
			if strings.Contains(string(stdout), `\u003c`) || strings.Contains(string(stdout), `\u0026`) {
				t.Errorf("FormatGuardOutput(deny, %s) HTML-escaped output: %s", fmtName, string(stdout))
			}

			// PostToolUse allow output
			postOut, _, postCode, err := FormatGuardOutput(allowPostDec, fmtName)
			if err != nil || postCode != 0 {
				t.Errorf("FormatGuardOutput(post, %s) = (%s, code=%d, err=%v)", fmtName, string(postOut), postCode, err)
			}
			if err := json.Unmarshal(postOut, &parsed); err != nil {
				t.Errorf("FormatGuardOutput(post, %s) invalid JSON: %v", fmtName, err)
			}
			if strings.Contains(string(postOut), secretToken) {
				t.Errorf("FormatGuardOutput(post, %s) leaked raw secret", fmtName)
			}

			// Stop continue output
			stopOut, stopStderr, stopCode, err := FormatGuardOutput(stopContDec, fmtName)
			if err != nil {
				t.Errorf("FormatGuardOutput(stop, %s) err = %v", fmtName, err)
			}
			wantStopCode := 0
			if exit2DenyFormats[fmtName] {
				wantStopCode = 2
			}
			if stopCode != wantStopCode {
				t.Errorf("FormatGuardOutput(stop, %s) exitCode = %d, want %d", fmtName, stopCode, wantStopCode)
			}
			if wantStopCode == 2 {
				if strings.TrimSpace(stopStderr) == "" || strings.Contains(stopStderr, secretToken) || !strings.Contains(stopStderr, "REDACTED") {
					t.Errorf("FormatGuardOutput(stop, %s) stderr = %q, want non-empty redacted stderr", fmtName, stopStderr)
				}
			}
			if err := json.Unmarshal(stopOut, &parsed); err != nil {
				t.Errorf("FormatGuardOutput(stop, %s) invalid JSON: %v", fmtName, err)
			}
			if strings.Contains(string(stopOut), secretToken) {
				t.Errorf("FormatGuardOutput(stop, %s) leaked raw secret", fmtName)
			}

			// Compact reminder output
			remBytes, err := FormatCompactReminderOutput(compactOut, fmtName)
			if err != nil {
				t.Fatalf("FormatCompactReminderOutput(%s) err = %v", fmtName, err)
			}
			if err := json.Unmarshal(remBytes, &parsed); err != nil {
				t.Errorf("FormatCompactReminderOutput(%s) invalid JSON: %v (%s)", fmtName, err, string(remBytes))
			}
			remStr := string(remBytes)
			if strings.Contains(remStr, secretToken) || !strings.Contains(remStr, "REDACTED") || !strings.Contains(remStr, "## Reminder <tag>&") {
				t.Errorf("FormatCompactReminderOutput(%s) redaction/no-escape check failed: %s", fmtName, remStr)
			}

			// Excluded mode compact reminder output
			exclBytes, err := FormatCompactReminderOutput(excludedOut, fmtName)
			if err != nil {
				t.Errorf("FormatCompactReminderOutput(excluded, %s) err = %v", fmtName, err)
			}
			if err := json.Unmarshal(exclBytes, &parsed); err != nil {
				t.Errorf("FormatCompactReminderOutput(excluded, %s) invalid JSON: %v", fmtName, err)
			}
		}

		// Invalid format rejected fail-closed.
		if _, _, _, err := FormatGuardOutput(denyDec, "invalid-fmt"); err == nil {
			t.Errorf("FormatGuardOutput should fail on invalid format")
		}
		if _, err := FormatCompactReminderOutput(compactOut, "invalid-fmt"); err == nil {
			t.Errorf("FormatCompactReminderOutput should fail on invalid format")
		}
	})
}
