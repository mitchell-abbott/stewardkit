package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/maldrek/v3/internal/checks"
	"github.com/mitchell-abbott/maldrek/v3/internal/doctor"
	"github.com/mitchell-abbott/maldrek/v3/internal/harnesses"
	"github.com/mitchell-abbott/maldrek/v3/internal/hooks"
	"github.com/mitchell-abbott/maldrek/v3/internal/testutil"
)

// TestMultiHarnessTier1Smoke exercises Tier 1 deterministic end-to-end smoke
// coverage across all 17 canonical harnesses, all 15 hook wire formats, live
// Node 26 TypeScript plugin execution, and live POSIX Cline hook scripts
// against the real maldrek CLI (compiled MALDREK_TEST_SMOKE_BIN or the
// os.Executable() TestCLIHelperMain shim).
func TestMultiHarnessTier1Smoke(t *testing.T) {
	t.Parallel()

	t.Run("All17HarnessesGlobalRepoLifecycleAndDoctor", func(t *testing.T) {
		t.Parallel()
		for _, spec := range harnesses.AllSpecs() {
			spec := spec
			t.Run(spec.ID, func(t *testing.T) {
				t.Parallel()
				base := t.TempDir()
				home := filepath.Join(base, "smoke-home-sentinel")
				env := isolatedCLIEnv(t, home)
				repo := filepath.Join(base, "smoke-repo-sentinel")
				testutil.CloneSeededGitRepo(t, repo, "harness-smoke-readme-main", "main", func(t testing.TB, dir string) {
					if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Smoke Repo\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					testutil.RunGit(t, dir, "add", "README.md")
					testutil.RunGit(t, dir, "commit", "-m", "seed readme")
				})
				testutil.SetBranchPureFS(t, repo, "feat")

				// 1. Global install twice (idempotency).
				for attempt := 1; attempt <= 2; attempt++ {
					code, out, errOut := runCLIWithEnv(t, nil, env,
						"install-global",
						"--harnesses", spec.ID,
						"--home", home,
						"--mode", "copy",
						"--json",
					)
					if code != 0 {
						t.Fatalf("[%s] install-global attempt %d failed (code=%d): stdout=%s stderr=%s", spec.ID, attempt, code, out, errOut)
					}
					var ig map[string]any
					if err := json.Unmarshal([]byte(out), &ig); err != nil {
						t.Fatalf("[%s] install-global attempt %d invalid JSON: %v\n%s", spec.ID, attempt, err, out)
					}
					if okVal, _ := ig["ok"].(bool); !okVal {
						t.Fatalf("[%s] install-global attempt %d ok=false: %s", spec.ID, attempt, out)
					}
				}

				// 2. Repo init with strict profile + harness.
				code, out, errOut := runCLIWithEnv(t, nil, env,
					"init", repo,
					"--profile", "strict",
					"--harnesses", spec.ID,
					"--json",
				)
				if code != 0 {
					t.Fatalf("[%s] init failed (code=%d): stdout=%s stderr=%s", spec.ID, code, out, errOut)
				}
				var initRes map[string]any
				if err := json.Unmarshal([]byte(out), &initRes); err != nil {
					t.Fatalf("[%s] init invalid JSON: %v\n%s", spec.ID, err, out)
				}
				if okVal, _ := initRes["ok"].(bool); !okVal {
					t.Fatalf("[%s] init ok=false: %s", spec.ID, out)
				}

				// 3. sync --check reports zero drift and all RepoTargets exist.
				code, out, errOut = runCLIWithEnv(t, nil, env, "sync", repo, "--check", "--json")
				if code != 0 {
					t.Fatalf("[%s] sync --check failed (code=%d): stdout=%s stderr=%s", spec.ID, code, out, errOut)
				}
				var syncRes map[string]any
				if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
					t.Fatalf("[%s] sync --check invalid JSON: %v\n%s", spec.ID, err, out)
				}
				if okVal, _ := syncRes["ok"].(bool); !okVal {
					t.Fatalf("[%s] sync --check ok=false: %s", spec.ID, out)
				}
				for _, rt := range spec.RepoTargets {
					if spec.ID == "junie" && rt.RelPath == ".junie/guidelines.md" {
						// Optional legacy guidelines file; created only when junie_legacy_guidelines = true.
						continue
					}
					targetPath := filepath.Join(repo, filepath.FromSlash(rt.RelPath))
					if _, err := os.Stat(targetPath); err != nil {
						t.Errorf("[%s] expected repo target %q missing after init: %v", spec.ID, rt.RelPath, err)
					}
				}

				// 4. doctor passes with zero FAIL checks.
				code, out, errOut = runCLIWithEnv(t, nil, env,
					"doctor", repo,
					"--home", home,
					"--allow-missing-specialists",
					"--json",
				)
				if code != 0 {
					t.Fatalf("[%s] doctor failed (code=%d): stdout=%s stderr=%s", spec.ID, code, out, errOut)
				}
				var docRep doctor.DoctorReport
				if err := json.Unmarshal([]byte(out), &docRep); err != nil {
					t.Fatalf("[%s] doctor invalid JSON: %v\n%s", spec.ID, err, out)
				}
				for _, chk := range docRep.Checks {
					if chk.Status == checks.StatusFail {
						t.Errorf("[%s] doctor check %q returned FAIL: %s", spec.ID, chk.Name, chk.Detail)
					}
				}

				// 5. Harness hooks lifecycle (15 supported vs 2 not_applicable).
				capEntry, ok := hooks.LookupHarnessHookCapability(spec.ID)
				if !ok {
					t.Fatalf("[%s] missing hook capability registry entry", spec.ID)
				}
				if capEntry.Status == hooks.HarnessHookNotApplicable {
					for _, sub := range []string{"install", "check"} {
						c, o, eo := runCLIWithEnv(t, nil, env,
							"hooks", "harness", sub,
							"--harness", spec.ID,
							"--repo", repo,
							"--home", home,
							"--json",
						)
						if c != 1 {
							t.Errorf("[%s] hooks harness %s exit = %d, want 1 (stdout=%s stderr=%s)", spec.ID, sub, c, o, eo)
						}
					}
					claudeSettings := filepath.Join(repo, ".claude", "settings.json")
					if _, err := os.Lstat(claudeSettings); !os.IsNotExist(err) {
						t.Errorf("[%s] not_applicable harness unexpectedly created %s (err=%v)", spec.ID, claudeSettings, err)
					}
					return
				}

				// Supported harness: install -> up_to_date -> check -> tamper -> drifted (exit 1) -> repair -> up_to_date.
				c, o, eo := runCLIWithEnv(t, nil, env,
					"hooks", "harness", "install",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 0 {
					t.Fatalf("[%s] hooks harness install failed (code=%d): stdout=%s stderr=%s", spec.ID, c, o, eo)
				}
				var inst1 hooks.HarnessHookResult
				if err := json.Unmarshal([]byte(o), &inst1); err != nil {
					t.Fatalf("[%s] hooks harness install invalid JSON: %v\n%s", spec.ID, err, o)
				}
				if !inst1.OK || (inst1.Action != hooks.HarnessActionInstalled && inst1.Action != hooks.HarnessActionUpToDate) {
					t.Fatalf("[%s] hooks harness install = (%+v), want ok=true action=installed|up_to_date", spec.ID, inst1)
				}

				c, o, eo = runCLIWithEnv(t, nil, env,
					"hooks", "harness", "install",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 0 {
					t.Fatalf("[%s] hooks harness second install failed (code=%d): stdout=%s stderr=%s", spec.ID, c, o, eo)
				}
				var inst2 hooks.HarnessHookResult
				if err := json.Unmarshal([]byte(o), &inst2); err != nil {
					t.Fatalf("[%s] hooks harness second install invalid JSON: %v\n%s", spec.ID, err, o)
				}
				if !inst2.OK || inst2.Action != hooks.HarnessActionUpToDate {
					t.Fatalf("[%s] hooks harness second install = (%+v), want ok=true action=up_to_date", spec.ID, inst2)
				}

				c, o, eo = runCLIWithEnv(t, nil, env,
					"hooks", "harness", "check",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 0 {
					t.Fatalf("[%s] hooks harness check failed (code=%d): stdout=%s stderr=%s", spec.ID, c, o, eo)
				}
				var chk1 hooks.HarnessHookResult
				if err := json.Unmarshal([]byte(o), &chk1); err != nil {
					t.Fatalf("[%s] hooks harness check invalid JSON: %v\n%s", spec.ID, err, o)
				}
				if !chk1.OK || chk1.Action != hooks.HarnessActionUpToDate {
					t.Fatalf("[%s] hooks harness check = (%+v), want ok=true action=up_to_date", spec.ID, chk1)
				}

				// Tamper target file(s) deterministically to verify drift detection and repair.
				tamperPath := inst1.SettingsPath
				switch capEntry.ConfigKind {
				case "script":
					tamperPath = filepath.Join(inst1.SettingsPath, "PreToolUse")
					if err := os.WriteFile(tamperPath, []byte("#!/usr/bin/env sh\n# maldrek:managed-hook\n# drifted\n"), 0o755); err != nil {
						t.Fatalf("[%s] tamper %s: %v", spec.ID, tamperPath, err)
					}
				case "plugin":
					if err := os.WriteFile(tamperPath, []byte("// maldrek:managed-hook\n// drifted\n"), 0o644); err != nil {
						t.Fatalf("[%s] tamper %s: %v", spec.ID, tamperPath, err)
					}
				case "yaml":
					if err := os.WriteFile(tamperPath, []byte("hooks:\n  pre_tool_call: []\n"), 0o644); err != nil {
						t.Fatalf("[%s] tamper %s: %v", spec.ID, tamperPath, err)
					}
				default:
					if err := os.WriteFile(tamperPath, []byte("{}\n"), 0o644); err != nil {
						t.Fatalf("[%s] tamper %s: %v", spec.ID, tamperPath, err)
					}
				}

				c, o, eo = runCLIWithEnv(t, nil, env,
					"hooks", "harness", "check",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 1 {
					t.Fatalf("[%s] hooks harness check after tamper exit = %d, want 1 (stdout=%s stderr=%s)", spec.ID, c, o, eo)
				}
				var chkDrift hooks.HarnessHookResult
				if err := json.Unmarshal([]byte(o), &chkDrift); err != nil {
					t.Fatalf("[%s] hooks harness drifted check invalid JSON: %v\n%s", spec.ID, err, o)
				}
				if chkDrift.OK || chkDrift.Action != hooks.HarnessActionDrifted {
					t.Fatalf("[%s] hooks harness check after tamper = (%+v), want ok=false action=drifted", spec.ID, chkDrift)
				}

				// Repair via re-install and confirm up_to_date.
				c, o, eo = runCLIWithEnv(t, nil, env,
					"hooks", "harness", "install",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 0 {
					t.Fatalf("[%s] hooks harness repair failed (code=%d): stdout=%s stderr=%s", spec.ID, c, o, eo)
				}
				c, o, eo = runCLIWithEnv(t, nil, env,
					"hooks", "harness", "check",
					"--harness", spec.ID,
					"--repo", repo,
					"--home", home,
					"--json",
				)
				if c != 0 {
					t.Fatalf("[%s] hooks harness check after repair failed (code=%d): stdout=%s stderr=%s", spec.ID, c, o, eo)
				}
			})
		}
	})

	t.Run("All15HookFormatsWireProtocolRoundTrip", func(t *testing.T) {
		t.Parallel()
		exitZeroDenyFormats := map[string]struct {
			key   string
			value any
		}{
			hooks.HookFormatAntigravity: {key: "decision", value: "deny"},
			hooks.HookFormatCopilot:     {key: "permissionDecision", value: "deny"},
			hooks.HookFormatCursor:      {key: "permission", value: "deny"},
			hooks.HookFormatCline:       {key: "cancel", value: true},
		}

		for _, format := range hooks.SupportedHookFormats() {
			format := format
			t.Run(format, func(t *testing.T) {
				t.Parallel()
				base := t.TempDir()
				home := filepath.Join(base, "wire-home-sentinel")
				env := isolatedCLIEnv(t, home)
				repo := filepath.Join(base, "wire-repo-sentinel")
				if err := os.MkdirAll(repo, 0o755); err != nil {
					t.Fatal(err)
				}
				testutil.WriteMinimalGitDirPureFS(t, repo, "feat")
				writeFixtureFile(t, repo, ".maldrek.toml", makeHooksProjectTOML("strict", "auto", "on-delivery"))

				allowPayload := buildGuardWirePayload(format, repo, "git status")
				denyPayload := buildGuardWirePayload(format, repo, "git push --force origin feat")

				// 1. Allow (`git status`, exit 0).
				code, out, errOut := runCLIWithEnv(t, strings.NewReader(allowPayload), env,
					"hooks", "guard",
					"--event", "PreToolUse",
					"--format", format,
					"--repo", repo,
				)
				if code != 0 {
					t.Fatalf("[%s] allow exit = %d, want 0 (stdout=%s stderr=%s)", format, code, out, errOut)
				}
				var allowObj map[string]any
				if err := json.Unmarshal([]byte(out), &allowObj); err != nil {
					t.Fatalf("[%s] allow stdout invalid JSON: %v\n%s", format, err, out)
				}

				// 2. Deny (`git push --force origin feat`, exact exit-0 JSON vs exit-2 convention).
				code, out, errOut = runCLIWithEnv(t, strings.NewReader(denyPayload), env,
					"hooks", "guard",
					"--event", "PreToolUse",
					"--format", format,
					"--repo", repo,
				)
				var denyObj map[string]any
				if err := json.Unmarshal([]byte(out), &denyObj); err != nil {
					t.Fatalf("[%s] deny stdout invalid JSON: %v\n%s", format, err, out)
				}
				if spec, isExitZero := exitZeroDenyFormats[format]; isExitZero {
					if code != 0 {
						t.Fatalf("[%s] deny exit = %d, want 0 (stdout=%s stderr=%s)", format, code, out, errOut)
					}
					if denyObj[spec.key] != spec.value {
						t.Fatalf("[%s] deny JSON[%q] = %#v, want %#v (raw=%s)", format, spec.key, denyObj[spec.key], spec.value, out)
					}
				} else {
					if code != 2 {
						t.Fatalf("[%s] deny exit = %d, want 2 (stdout=%s stderr=%s)", format, code, out, errOut)
					}
				}

				// 3. Malformed JSON fails with non-deny error (exit 1, never exit 2 block).
				code, out, errOut = runCLIWithEnv(t, strings.NewReader("{not valid json"), env,
					"hooks", "guard",
					"--event", "PreToolUse",
					"--format", format,
					"--repo", repo,
				)
				if code != 1 {
					t.Fatalf("[%s] malformed JSON exit = %d, want 1 (stdout=%s stderr=%s)", format, code, out, errOut)
				}
				if !strings.Contains(errOut, "invalid") {
					t.Errorf("[%s] malformed JSON stderr missing error detail: %s", format, errOut)
				}

				// 4. Compact-reminder round-trip (exit 0 + valid JSON).
				compactPayload := fmt.Sprintf(`{"hook_event_name":"SessionStart","session_id":"smoke-sess","cwd":%q}`, repo)
				code, out, errOut = runCLIWithEnv(t, strings.NewReader(compactPayload), env,
					"hooks", "compact-reminder",
					"--event", "SessionStart",
					"--harness", format,
					"--format", format,
					"--repo", repo,
				)
				if code != 0 {
					t.Fatalf("[%s] compact-reminder exit = %d, want 0 (stdout=%s stderr=%s)", format, code, out, errOut)
				}
				var compactObj map[string]any
				if err := json.Unmarshal([]byte(out), &compactObj); err != nil {
					t.Fatalf("[%s] compact-reminder stdout invalid JSON: %v\n%s", format, err, out)
				}
			})
		}
	})

	t.Run("LiveTSPluginsAgainstMaldrekCLI", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("skipping POSIX live TS plugin smoke wrapper on Windows")
		}
		requireTSSmoke := os.Getenv("MALDREK_CI_REQUIRE_TS_SMOKE") == "1"
		nodeBin, lookErr := exec.LookPath("node")
		if lookErr != nil {
			if requireTSSmoke {
				t.Fatalf("MALDREK_CI_REQUIRE_TS_SMOKE=1 but node is not installed: %v", lookErr)
			}
			t.Skip("node not installed; skipping live TS plugin smoke test")
		}

		base := t.TempDir()
		home := filepath.Join(base, "ts-home-sentinel")
		env := isolatedCLIEnv(t, home)
		repo := filepath.Join(base, "ts-repo-sentinel")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteMinimalGitDirPureFS(t, repo, "feat")
		writeFixtureFile(t, repo, ".maldrek.toml", makeHooksProjectTOML("strict", "auto", "on-delivery"))

		for _, id := range []string{"opencode", "pi", "amp"} {
			c, o, eo := runCLIWithEnv(t, nil, env,
				"hooks", "harness", "install",
				"--harness", id,
				"--repo", repo,
				"--home", home,
				"--json",
			)
			if c != 0 {
				t.Fatalf("[%s] install plugin failed (code=%d): stdout=%s stderr=%s", id, c, o, eo)
			}
		}

		shimDir := createMaldrekCLIWrapper(t, base)
		driverSrc := fmt.Sprintf(`
import { MaldrekPlugin } from "./.opencode/plugins/maldrek.ts";
import piPlugin from "./.pi/extensions/maldrek.ts";
import ampPlugin from "./.amp/plugins/maldrek.ts";

const cwd = process.cwd();
const assert = (cond: boolean, msg: string) => { if (!cond) throw new Error(msg); };

// Circular object helper for fail-open checks.
const circular: Record<string, any> = { command: "git status" };
circular.self = circular;

// 1. OpenCode plugin: allow, throw-Error deny, circular fail-open, compaction context.
const oc = await MaldrekPlugin({ directory: cwd });
await oc["tool.execute.before"]({ tool: "bash", callID: "oc-1", sessionID: "s1" }, { args: { command: "git status" } });
let ocDenied = false;
try {
  await oc["tool.execute.before"]({ tool: "bash", callID: "oc-2", sessionID: "s1" }, { args: { command: "git push --force origin feat" } });
} catch (err: any) {
  ocDenied = String(err?.message || "").length > 0;
}
assert(ocDenied, "opencode deny should throw Error with reason");
await oc["tool.execute.before"]({ tool: "bash", callID: "oc-3", sessionID: "s1" }, { args: circular });
const ocOut = { context: [] as string[] };
await oc["experimental.session.compacting"]({ sessionID: "s1" }, ocOut);
assert(ocOut.context.length > 0, "opencode compaction hook should append reminder context");

// 2. Pi extension: allow, {block:true,reason} deny, circular fail-open, session_start -> before_agent_start.
const piHandlers: Record<string, any> = {};
piPlugin({ on: (ev: string, fn: any) => { piHandlers[ev] = fn; } });
const piCtx = { cwd, sessionManager: { getSessionId: () => "s2" } };
const piAllow = piHandlers["tool_call"]({ toolName: "bash", toolCallId: "pi-1", input: { command: "git status" } }, piCtx);
assert(piAllow === undefined, "pi allow should return undefined");
const piDeny = piHandlers["tool_call"]({ toolName: "bash", toolCallId: "pi-2", input: { command: "git push --force origin feat" } }, piCtx);
assert(piDeny && piDeny.block === true && typeof piDeny.reason === "string" && piDeny.reason.length > 0, "pi deny should return {block:true,reason}");
const piCirc = piHandlers["tool_call"]({ toolName: "bash", toolCallId: "pi-3", input: circular }, piCtx);
assert(piCirc === undefined, "pi circular input should fail open");
piHandlers["session_start"]({}, piCtx);
const piStartEv: Record<string, any> = {};
piHandlers["before_agent_start"](piStartEv);
assert(Boolean(piStartEv.systemPromptOptions?.additionalContext), "pi before_agent_start should inject reminder context");

// 3. Amp plugin: allow, reject-and-continue deny, circular fail-open, session.start.
const ampHandlers: Record<string, any> = {};
ampPlugin({ on: (ev: string, fn: any) => { ampHandlers[ev] = fn; } });
const ampAllow = ampHandlers["tool.call"]({ tool: "bash", callId: "amp-1", input: { command: "git status" } }, { cwd });
assert(ampAllow?.action === "allow", "amp allow should return {action:'allow'}");
const ampDeny = ampHandlers["tool.call"]({ tool: "bash", callId: "amp-2", input: { command: "git push --force origin feat" } }, { cwd });
assert(ampDeny?.action === "reject-and-continue" && typeof ampDeny.message === "string" && ampDeny.message.length > 0, "amp deny should return reject-and-continue");
const ampCirc = ampHandlers["tool.call"]({ tool: "bash", callId: "amp-3", input: circular }, { cwd });
assert(ampCirc?.action === "allow", "amp circular input should fail open");
const ampStart = ampHandlers["session.start"]({ sessionId: "s3" }, { cwd });
assert(typeof ampStart?.message === "string" && ampStart.message.length > 0, "amp session.start should return reminder message");

console.log("LIVE_TS_SMOKE_OK");
`)
		driverPath := filepath.Join(repo, "ts_smoke_driver.ts")
		if err := os.WriteFile(driverPath, []byte(driverSrc), 0o600); err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(context.Background(), nodeBin, driverPath)
		cmd.Dir = repo
		cmd.Env = buildSubprocessEnv(env, shimDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			outStr := string(out)
			if strings.Contains(outStr, "ERR_UNKNOWN_FILE_EXTENSION") || strings.Contains(outStr, "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING") {
				if requireTSSmoke {
					t.Fatalf("MALDREK_CI_REQUIRE_TS_SMOKE=1 but node %s lacks native TS execution: %s", nodeBin, outStr)
				}
				t.Skipf("node %s does not support native TS execution: %s", nodeBin, outStr)
			}
			t.Fatalf("live TS plugin smoke driver failed: %v\noutput: %s", err, outStr)
		}
		if !strings.Contains(string(out), "LIVE_TS_SMOKE_OK") {
			t.Fatalf("live TS plugin smoke driver missing sentinel output: %s", string(out))
		}
	})

	t.Run("LiveClineScriptsAgainstMaldrekCLI", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("skipping POSIX Cline hook script smoke test on Windows")
		}
		base := t.TempDir()
		home := filepath.Join(base, "cline-home-sentinel")
		env := isolatedCLIEnv(t, home)
		repo := filepath.Join(base, "cline-repo-sentinel")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteMinimalGitDirPureFS(t, repo, "feat")
		writeFixtureFile(t, repo, ".maldrek.toml", makeHooksProjectTOML("strict", "auto", "on-delivery"))

		c, o, eo := runCLIWithEnv(t, nil, env,
			"hooks", "harness", "install",
			"--harness", "cline",
			"--repo", repo,
			"--home", home,
			"--json",
		)
		if c != 0 {
			t.Fatalf("cline hooks install failed (code=%d): stdout=%s stderr=%s", c, o, eo)
		}

		shimDir := createMaldrekCLIWrapper(t, base)
		preScript := filepath.Join(repo, ".clinerules", "hooks", "PreToolUse")
		postScript := filepath.Join(repo, ".clinerules", "hooks", "PostToolUse")
		subEnv := buildSubprocessEnv(env, shimDir)

		runScript := func(script, stdin string) (string, error) {
			t.Helper()
			cmd := exec.CommandContext(context.Background(), "/bin/sh", script)
			cmd.Dir = repo
			cmd.Env = subEnv
			cmd.Stdin = strings.NewReader(stdin)
			out, err := cmd.CombinedOutput()
			return string(out), err
		}

		// 1. PreToolUse allow.
		allowOut, err := runScript(preScript, buildGuardWirePayload(hooks.HookFormatCline, repo, "git status"))
		if err != nil {
			t.Fatalf("cline PreToolUse allow failed: %v\noutput: %s", err, allowOut)
		}
		var allowObj map[string]any
		if jerr := json.Unmarshal([]byte(allowOut), &allowObj); jerr != nil {
			t.Fatalf("cline PreToolUse allow invalid JSON: %v\n%s", jerr, allowOut)
		}
		if allowObj["cancel"] != false {
			t.Errorf("cline PreToolUse allow cancel = %#v, want false (raw=%s)", allowObj["cancel"], allowOut)
		}

		// 2. PreToolUse deny (exit 0 with cancel:true).
		denyOut, err := runScript(preScript, buildGuardWirePayload(hooks.HookFormatCline, repo, "git push --force origin feat"))
		if err != nil {
			t.Fatalf("cline PreToolUse deny failed (want exit 0): %v\noutput: %s", err, denyOut)
		}
		var denyObj map[string]any
		if jerr := json.Unmarshal([]byte(denyOut), &denyObj); jerr != nil {
			t.Fatalf("cline PreToolUse deny invalid JSON: %v\n%s", jerr, denyOut)
		}
		if denyObj["cancel"] != true {
			t.Errorf("cline PreToolUse deny cancel = %#v, want true (raw=%s)", denyObj["cancel"], denyOut)
		}

		// 3. PreToolUse malformed JSON exits with non-deny error (exit 1) without cancel:true.
		badOut, err := runScript(preScript, "{malformed")
		if err == nil {
			t.Fatalf("cline PreToolUse malformed JSON unexpectedly succeeded: %s", badOut)
		}
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("cline PreToolUse malformed JSON exit = %v, want exit 1 (output: %s)", err, badOut)
		}
		if strings.Contains(badOut, `"cancel":true`) || strings.Contains(badOut, `"cancel": true`) {
			t.Errorf("cline PreToolUse malformed JSON must not emit cancel:true: %s", badOut)
		}

		// 4. PostToolUse round-trip (exit 0).
		postPayload := fmt.Sprintf(`{"hookName":"PostToolUse","taskId":"cline-smoke","workspaceRoots":[%q],"postToolUse":{"toolName":"write_to_file","parameters":{"path":"README.md"},"result":"ok"}}`, repo)
		postOut, err := runScript(postScript, postPayload)
		if err != nil {
			t.Fatalf("cline PostToolUse failed: %v\noutput: %s", err, postOut)
		}
		var postObj map[string]any
		if jerr := json.Unmarshal([]byte(postOut), &postObj); jerr != nil {
			t.Fatalf("cline PostToolUse invalid JSON: %v\n%s", jerr, postOut)
		}
	})
}

func buildGuardWirePayload(format, repo, command string) string {
	switch format {
	case hooks.HookFormatAntigravity:
		return fmt.Sprintf(`{"hookEventName":"PreToolUse","conversationId":"smoke-conv","cwd":%q,"toolCall":{"id":"tc-1","name":"run_command","args":{"CommandLine":%q}}}`, repo, command)
	case hooks.HookFormatCopilot:
		toolArgs, _ := json.Marshal(map[string]any{"command": command})
		return fmt.Sprintf(`{"hookEventName":"preToolUse","sessionId":"smoke-sess","cwd":%q,"toolName":"bash","toolArgs":%q}`, repo, string(toolArgs))
	case hooks.HookFormatCursor:
		return fmt.Sprintf(`{"hook_event_name":"beforeShellExecution","conversation_id":"smoke-conv","cwd":%q,"command":%q}`, repo, command)
	case hooks.HookFormatCline:
		return fmt.Sprintf(`{"hookName":"PreToolUse","taskId":"smoke-task","workspaceRoots":[%q],"preToolUse":{"toolName":"execute_command","parameters":{"command":%q}}}`, repo, command)
	case hooks.HookFormatHermes:
		return fmt.Sprintf(`{"event":"pre_tool_call","session_id":"smoke-sess","cwd":%q,"tool_name":"execute_command","tool_args":{"command":%q}}`, repo, command)
	default:
		return fmt.Sprintf(`{"hook_event_name":"PreToolUse","session_id":"smoke-sess","cwd":%q,"tool_name":"Bash","tool_input":{"command":%q}}`, repo, command)
	}
}

func createMaldrekCLIWrapper(t *testing.T, baseDir string) string {
	t.Helper()
	binDir := filepath.Join(baseDir, "smoke-bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrapperPath := filepath.Join(binDir, "maldrek")
	var script string
	if smokeBin := strings.TrimSpace(os.Getenv("MALDREK_TEST_SMOKE_BIN")); smokeBin != "" {
		if _, err := os.Stat(smokeBin); err != nil {
			t.Fatalf("MALDREK_TEST_SMOKE_BIN %q not accessible: %v", smokeBin, err)
		}
		script = fmt.Sprintf("#!/bin/sh\nexec %s \"$@\"\n", shellSingleQuote(smokeBin))
	} else {
		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable(): %v", err)
		}
		script = fmt.Sprintf("#!/bin/sh\nMALDREK_TEST_CLI_HELPER=1 exec %s -test.run='^TestCLIHelperMain$' -- \"$@\"\n", shellSingleQuote(exePath))
	}
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binDir
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func buildSubprocessEnv(env map[string]string, prependPath string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys)+2)
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	out = append(out, "PATH="+prependPath+string(os.PathListSeparator)+os.Getenv("PATH"))
	return out
}
