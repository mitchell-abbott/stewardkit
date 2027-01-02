package hooks

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestTSHookPluginsLifecycleAndGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	pluginHarnesses := []string{"opencode", "pi", "amp"}

	t.Run("InstallIdempotencyCheckDriftRepairAndSubagentProbe", func(t *testing.T) {
		t.Parallel()
		for _, id := range pluginHarnesses {
			id := id
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				repo, home, env := initTestGitRepo(t, minimalProjectTOML)
				capEntry, ok := LookupHarnessHookCapability(id)
				if !ok || capEntry.ConfigKind != "plugin" {
					t.Fatalf("expected plugin capability for %q, got %+v", id, capEntry)
				}
				opts := HarnessHookOptions{Harness: id, HomeDir: home, Env: env}

				// Dry-run does not write files.
				dry, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, DryRun: true, HomeDir: home, Env: env})
				if err != nil || !dry.OK || dry.Action != HarnessActionInstalled {
					t.Fatalf("[%s] dry-run install = (%+v, %v)", id, dry, err)
				}
				if _, serr := os.Lstat(dry.SettingsPath); !os.IsNotExist(serr) {
					t.Fatalf("[%s] dry-run created %s", id, dry.SettingsPath)
				}

				// Check before install -> missing.
				chkMissing, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || chkMissing.OK || chkMissing.Action != HarnessActionMissing {
					t.Fatalf("[%s] check missing = (%+v, %v)", id, chkMissing, err)
				}

				// Install -> installed with sentinel and exact canonical source.
				inst, err := InstallHarnessHooks(ctx, repo, opts)
				if err != nil || !inst.OK || inst.Action != HarnessActionInstalled {
					t.Fatalf("[%s] install = (%+v, %v)", id, inst, err)
				}
				raw, rerr := os.ReadFile(inst.SettingsPath)
				if rerr != nil {
					t.Fatalf("[%s] read plugin: %v", id, rerr)
				}
				if !strings.HasPrefix(string(raw), tsPluginManagedHookSentinel+"\n") {
					t.Fatalf("[%s] plugin missing leading sentinel", id)
				}
				if !HasInstalledSubagentSpawnHook(repo, home, env, "") {
					t.Fatalf("[%s] HasInstalledSubagentSpawnHook returned false after plugin install", id)
				}

				// Second install -> up_to_date.
				inst2, err := InstallHarnessHooks(ctx, repo, opts)
				if err != nil || !inst2.OK || inst2.Action != HarnessActionUpToDate {
					t.Fatalf("[%s] second install = (%+v, %v)", id, inst2, err)
				}

				// Check -> up_to_date.
				chkOK, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || !chkOK.OK || chkOK.Action != HarnessActionUpToDate {
					t.Fatalf("[%s] check up_to_date = (%+v, %v)", id, chkOK, err)
				}

				// Drift detected & repaired.
				writeTestFile(t, inst.SettingsPath, tsPluginManagedHookSentinel+"\n// drifted\n", 0o644)
				chkDrift, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || chkDrift.OK || chkDrift.Action != HarnessActionDrifted {
					t.Fatalf("[%s] check drifted = (%+v, %v)", id, chkDrift, err)
				}
				// MigrateAndRefreshRepoHarnessHooks detects drift on check and repairs on apply.
				chkActions, chkWarns := MigrateAndRefreshRepoHarnessHooks(ctx, repo, defaultGlobalConfig(), true, false)
				if len(chkWarns) != 0 || len(chkActions) != 1 || chkActions[0].Action != "drift" || chkActions[0].Harness != id {
					t.Fatalf("[%s] MigrateAndRefresh check = (%+v, %+v)", id, chkActions, chkWarns)
				}
				fixActions, fixWarns := MigrateAndRefreshRepoHarnessHooks(ctx, repo, defaultGlobalConfig(), false, false)
				if len(fixWarns) != 0 || len(fixActions) != 1 || fixActions[0].Action != "refreshed" || fixActions[0].Harness != id {
					t.Fatalf("[%s] MigrateAndRefresh apply = (%+v, %+v)", id, fixActions, fixWarns)
				}
				chkFixed, err := CheckHarnessHooks(ctx, repo, opts)
				if err != nil || !chkFixed.OK || chkFixed.Action != HarnessActionUpToDate {
					t.Fatalf("[%s] check after refresh = (%+v, %v)", id, chkFixed, err)
				}
			})
		}
	})

	t.Run("UnmanagedRefusalSymlinkRejectionAndCustomSettings", func(t *testing.T) {
		t.Parallel()
		for _, id := range pluginHarnesses {
			repo, home, env := initTestGitRepo(t, minimalProjectTOML)
			capEntry, _ := LookupHarnessHookCapability(id)
			pluginPath := filepath.Join(repo, filepath.FromSlash(capEntry.RepoPathRel))

			// Unmanaged file (missing sentinel) refused on install, dry-run, and skipped by refresh.
			writeTestFile(t, pluginPath, "export default function custom() {}\n", 0o644)
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, HomeDir: home, Env: env}); err == nil || !strings.Contains(err.Error(), "unmanaged") {
				t.Errorf("[%s] expected unmanaged refusal on install, got %v", id, err)
			}
			if _, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, DryRun: true, HomeDir: home, Env: env}); err == nil || !strings.Contains(err.Error(), "unmanaged") {
				t.Errorf("[%s] expected unmanaged refusal on dry-run, got %v", id, err)
			}
			chkUnmanaged, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, HomeDir: home, Env: env})
			if err != nil || chkUnmanaged.OK || chkUnmanaged.Action != HarnessActionDrifted {
				t.Errorf("[%s] check unmanaged = (%+v, %v), want drifted", id, chkUnmanaged, err)
			}
			actions, warns := MigrateAndRefreshRepoHarnessHooks(ctx, repo, defaultGlobalConfig(), false, false)
			if len(actions) != 0 || len(warns) != 0 {
				t.Errorf("[%s] MigrateAndRefresh should skip unmanaged plugin, got (%+v, %+v)", id, actions, warns)
			}

			// Custom --settings path works.
			customPath := filepath.Join(home, "custom-"+id+"-plugin.ts")
			cInst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, SettingsPath: customPath, HomeDir: home, Env: env})
			if err != nil || !cInst.OK || cInst.SettingsPath != customPath {
				t.Errorf("[%s] custom settings install = (%+v, %v)", id, cInst, err)
			}
			cChk, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: id, SettingsPath: customPath, HomeDir: home, Env: env})
			if err != nil || !cChk.OK || cChk.Action != HarnessActionUpToDate {
				t.Errorf("[%s] custom settings check = (%+v, %v)", id, cChk, err)
			}

			// Symlink rejection.
			if runtime.GOOS != "windows" {
				symRepo, symHome, symEnv := initTestGitRepo(t, minimalProjectTOML)
				symPath := filepath.Join(symRepo, filepath.FromSlash(capEntry.RepoPathRel))
				if err := os.MkdirAll(filepath.Dir(symPath), 0o755); err != nil {
					t.Fatal(err)
				}
				realTarget := filepath.Join(symHome, "real-"+id+".ts")
				writeTestFile(t, realTarget, tsPluginManagedHookSentinel+"\n", 0o644)
				if err := os.Symlink(realTarget, symPath); err != nil {
					t.Fatal(err)
				}
				if _, err := InstallHarnessHooks(ctx, symRepo, HarnessHookOptions{Harness: id, HomeDir: symHome, Env: symEnv}); err == nil || !strings.Contains(err.Error(), "symlink") {
					t.Errorf("[%s] expected symlink rejection on install, got %v", id, err)
				}
				if _, err := CheckHarnessHooks(ctx, symRepo, HarnessHookOptions{Harness: id, HomeDir: symHome, Env: symEnv}); err == nil || !strings.Contains(err.Error(), "symlink") {
					t.Errorf("[%s] expected symlink rejection on check, got %v", id, err)
				}
			}
		}
	})

	t.Run("UserLevelXDGRoutingForOpenCodeAmpAndDevin", func(t *testing.T) {
		t.Parallel()
		repo, home, baseEnv := initTestGitRepo(t, minimalProjectTOML)
		xdgConfig := filepath.Join(home, "custom-xdg-config")
		env := make(map[string]string, len(baseEnv)+1)
		for k, v := range baseEnv {
			env[k] = v
		}
		env["XDG_CONFIG_HOME"] = xdgConfig

		cases := []struct {
			harness    string
			wantSuffix string
		}{
			{"opencode", "/custom-xdg-config/opencode/plugins/maldrek.ts"},
			{"amp", "/custom-xdg-config/amp/plugins/maldrek.ts"},
			{"devin", "/custom-xdg-config/devin/hooks.v1.json"},
		}
		for _, tc := range cases {
			inst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   tc.harness,
				UserLevel: true,
				HomeDir:   home,
				Env:       env,
				Platform:  "linux",
			})
			if err != nil || !inst.OK {
				t.Fatalf("[%s] XDG user install = (%+v, %v)", tc.harness, inst, err)
			}
			if !strings.HasSuffix(filepath.ToSlash(inst.SettingsPath), tc.wantSuffix) {
				t.Errorf("[%s] XDG SettingsPath = %q, want suffix %q", tc.harness, inst.SettingsPath, tc.wantSuffix)
			}
			chk, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{
				Harness:   tc.harness,
				UserLevel: true,
				HomeDir:   home,
				Env:       env,
				Platform:  "linux",
			})
			if err != nil || !chk.OK || chk.Action != HarnessActionUpToDate {
				t.Fatalf("[%s] XDG user check = (%+v, %v)", tc.harness, chk, err)
			}
		}
	})

	t.Run("WindsurfAliasResolvesToDevinAndRetiredHarnessesFailClosed", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		inst, err := InstallHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "windsurf", HomeDir: home, Env: env})
		if err != nil || !inst.OK || inst.Harness != "devin" || !strings.HasSuffix(filepath.ToSlash(inst.SettingsPath), "/.devin/hooks.v1.json") {
			t.Fatalf("InstallHarnessHooks(windsurf alias) = (%+v, %v), want devin/.devin/hooks.v1.json", inst, err)
		}
		chk, err := CheckHarnessHooks(ctx, repo, HarnessHookOptions{Harness: "windsurf", HomeDir: home, Env: env})
		if err != nil || !chk.OK || chk.Harness != "devin" || chk.Action != HarnessActionUpToDate {
			t.Fatalf("CheckHarnessHooks(windsurf alias) = (%+v, %v), want devin/up_to_date", chk, err)
		}
		for _, retired := range []string{"roo", "gemini"} {
			if _, err := validateHarnessCapability(retired); err == nil || !strings.Contains(strings.ToLower(err.Error()), "removed") {
				t.Errorf("validateHarnessCapability(%q) = %v, want retired error", retired, err)
			}
			if _, err := NormalizeHookFormat(retired); err == nil || !strings.Contains(strings.ToLower(err.Error()), "removed") {
				t.Errorf("NormalizeHookFormat(%q) = %v, want retired error", retired, err)
			}
		}
	})
}

func parseTSGeneratedSet(t *testing.T, src, constName string) []string {
	t.Helper()
	re := regexp.MustCompile(`const ` + regexp.QuoteMeta(constName) + ` = new Set<string>\(\[([\s\S]*?)\]\);`)
	match := re.FindStringSubmatch(src)
	if len(match) != 2 {
		t.Fatalf("missing %s set literal in generated plugin source", constName)
	}
	itemRE := regexp.MustCompile(`"([^"]+)"`)
	var got []string
	for _, m := range itemRE.FindAllStringSubmatch(match[1], -1) {
		got = append(got, m[1])
	}
	return got
}

func TestTSHookPluginsToolAllowlistParityAndBoundedPayloads(t *testing.T) {
	t.Parallel()

	wantPre := sortedToolSetKeys(fileWriteTools, shellExecTools, subagentSpawnTools, subagentMessageTools)
	wantPost := sortedToolSetKeys(fileWriteTools, subagentSpawnTools)
	wantSpawn := sortedToolSetKeys(subagentSpawnTools)

	for _, harnessID := range []string{"opencode", "pi", "amp"} {
		src, err := canonicalTSPluginSource(harnessID)
		if err != nil {
			t.Fatalf("canonicalTSPluginSource(%q): %v", harnessID, err)
		}
		gotPre := parseTSGeneratedSet(t, src, "PRE_TOOL_GUARDED")
		if !slices.Equal(gotPre, wantPre) {
			t.Errorf("[%s] PRE_TOOL_GUARDED mismatch:\n got: %v\nwant: %v", harnessID, gotPre, wantPre)
		}
		for _, token := range []string{
			`import { Buffer } from "node:buffer";`,
			`JSON.stringify(payload)`,
			`try {`,
			`} catch {`,
			`Buffer.byteLength(input, "utf8") > MAX_BUFFER`,
			`input.length > MAX_BUFFER`,
			`PRE_TOOL_GUARDED.has(toolLower)`,
		} {
			if !strings.Contains(src, token) {
				t.Errorf("[%s] missing required safety/allowlist token %q", harnessID, token)
			}
		}

		if harnessID == "pi" {
			for _, omitted := range []string{"POST_TOOL_GUARDED", "SUBAGENT_SPAWN_TOOLS", "boundToolResponse", "MAX_TOOL_RESPONSE_CHARS", "MAX_TOOL_RESPONSE_DEPTH"} {
				if strings.Contains(src, omitted) {
					t.Errorf("[pi] unexpectedly contains post-tool symbol %q", omitted)
				}
			}
			continue
		}

		gotPost := parseTSGeneratedSet(t, src, "POST_TOOL_GUARDED")
		if !slices.Equal(gotPost, wantPost) {
			t.Errorf("[%s] POST_TOOL_GUARDED mismatch:\n got: %v\nwant: %v", harnessID, gotPost, wantPost)
		}
		gotSpawn := parseTSGeneratedSet(t, src, "SUBAGENT_SPAWN_TOOLS")
		if !slices.Equal(gotSpawn, wantSpawn) {
			t.Errorf("[%s] SUBAGENT_SPAWN_TOOLS mismatch:\n got: %v\nwant: %v", harnessID, gotSpawn, wantSpawn)
		}
		for _, token := range []string{
			`POST_TOOL_GUARDED.has(toolLower)`,
			`SUBAGENT_SPAWN_TOOLS.has(toolLower) ? boundToolResponse(`,
			`: null`,
			`new WeakSet<object>()`,
			`MAX_TOOL_RESPONSE_CHARS = 256 * 1024`,
			`MAX_TOOL_RESPONSE_DEPTH = 8`,
		} {
			if !strings.Contains(src, token) {
				t.Errorf("[%s] missing required post-tool bounding token %q", harnessID, token)
			}
		}
	}

	// Optional runtime verification when Node natively supports TypeScript execution.
	requireTSSmoke := runtime.GOOS != "windows" && os.Getenv("MALDREK_CI_REQUIRE_TS_SMOKE") == "1"
	nodeBin, lookErr := exec.LookPath("node")
	if lookErr != nil {
		if requireTSSmoke {
			t.Fatalf("MALDREK_CI_REQUIRE_TS_SMOKE=1 but node is not installed: %v", lookErr)
		}
		t.Skip("node not installed; skipping TS runtime smoke test")
	}
	probeDir := t.TempDir()
	opencodeSrc, _ := canonicalTSPluginSource("opencode")
	piSrc, _ := canonicalTSPluginSource("pi")
	ampSrc, _ := canonicalTSPluginSource("amp")
	writeTestFile(t, filepath.Join(probeDir, "opencode.ts"), opencodeSrc, 0o600)
	writeTestFile(t, filepath.Join(probeDir, "pi.ts"), piSrc, 0o600)
	writeTestFile(t, filepath.Join(probeDir, "amp.ts"), ampSrc, 0o600)

	// Fake maldrek binary that records invocations & stdin payloads into a JSONL log.
	logFile := filepath.Join(probeDir, "calls.jsonl")
	fakeBinDir := filepath.Join(probeDir, "bin")
	if err := os.MkdirAll(fakeBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX fake maldrek script on Windows")
	}
	fakeScript := "#!/usr/bin/env bash\npayload=$(cat)\nprintf '%s\\n' \"$payload\" >> \"" + logFile + "\"\nexit 0\n"
	writeTestFile(t, filepath.Join(fakeBinDir, "maldrek"), fakeScript, 0o755)

	driver := `
import { MaldrekPlugin } from "./opencode.ts";
import piPlugin from "./pi.ts";
import ampPlugin from "./amp.ts";

const oc = await MaldrekPlugin({ directory: process.cwd() });
await oc["tool.execute.before"]({ tool: "read_file", callID: "1", sessionID: "s" }, { args: { path: "README.md" } });
await oc["tool.execute.after"]({ tool: "read_file", callID: "1", sessionID: "s" }, { output: "huge" });

const circular: Record<string, any> = { msg: "ok" };
circular.self = circular;
await oc["tool.execute.after"]({ tool: "invoke_subagent", callID: "2", sessionID: "s" }, { output: circular });

const big = "x".repeat(400_000);
await oc["tool.execute.after"]({ tool: "invoke_subagent", callID: "3", sessionID: "s" }, { output: big });
await oc["tool.execute.after"]({ tool: "write_file", callID: "4", sessionID: "s" }, { output: "should-be-null" });

const piHandlers: Record<string, any> = {};
piPlugin({ on: (ev: string, fn: any) => { piHandlers[ev] = fn; } });
const piRes = piHandlers["tool_call"]({ toolName: "read_file", toolCallId: "5", input: {} }, { cwd: process.cwd() });
if (piRes !== undefined) throw new Error("pi read_file should return undefined");

const ampHandlers: Record<string, any> = {};
ampPlugin({ on: (ev: string, fn: any) => { ampHandlers[ev] = fn; } });
const ampRes = ampHandlers["tool.call"]({ tool: "read_file", callId: "6", input: {} }, { cwd: process.cwd() });
if (ampRes?.action !== "allow") throw new Error("amp read_file should allow");
ampHandlers["tool.result"]({ tool: "read_file", callId: "6", output: "ignored" }, { cwd: process.cwd() });

// Circular tool_input should fail open in runMaldrek JSON.stringify try/catch.
await oc["tool.execute.before"]({ tool: "bash", callID: "7", sessionID: "s" }, { args: circular });
`
	driverPath := filepath.Join(probeDir, "driver.ts")
	writeTestFile(t, driverPath, driver, 0o600)

	cmd := exec.CommandContext(context.Background(), nodeBin, driverPath)
	cmd.Dir = probeDir
	cmd.Env = append(os.Environ(), "PATH="+fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		if strings.Contains(string(out), "ERR_UNKNOWN_FILE_EXTENSION") || strings.Contains(string(out), "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING") {
			if requireTSSmoke {
				t.Fatalf("MALDREK_CI_REQUIRE_TS_SMOKE=1 but node %s does not support native TS execution: %s", nodeBin, string(out))
			}
			t.Skipf("node %s does not support native TS execution: %s", nodeBin, string(out))
		}
		t.Fatalf("node TS driver failed: %v\noutput: %s", runErr, string(out))
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read fake maldrek call log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected exactly 3 spawned maldrek calls (zero read_file/circular spawns), got %d:\n%s", len(lines), string(rawLog))
	}
	var payloads []map[string]any
	for _, line := range lines {
		var p map[string]any
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			t.Fatalf("invalid logged JSON %q: %v", line, err)
		}
		payloads = append(payloads, p)
	}
	if payloads[0]["tool_call_id"] != "2" || payloads[0]["tool_response"] != "ok" {
		t.Errorf("call 0 (circular invoke_subagent) = %+v, want tool_call_id=2 tool_response=ok", payloads[0])
	}
	bigResp, _ := payloads[1]["tool_response"].(string)
	if payloads[1]["tool_call_id"] != "3" || len(bigResp) != 256*1024 {
		t.Errorf("call 1 (oversized invoke_subagent) = callID %v len(tool_response)=%d, want callID=3 len=262144", payloads[1]["tool_call_id"], len(bigResp))
	}
	if payloads[2]["tool_call_id"] != "4" || payloads[2]["tool_response"] != nil {
		t.Errorf("call 2 (write_file post-tool) = %+v, want tool_call_id=4 tool_response=nil", payloads[2])
	}
}
