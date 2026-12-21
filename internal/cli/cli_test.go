package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
	"github.com/mitchell-abbott/stewardkit/internal/version"
)

func runCLI(t *testing.T, app *cli.App, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if app == nil {
		app = cli.NewApp(&stdout, &stderr)
	} else {
		app.Stdout = &stdout
		app.Stderr = &stderr
	}
	code := app.Execute(args)
	return code, stdout.String(), stderr.String()
}

func runCLIJSONOK(t *testing.T, label string, args ...string) map[string]any {
	t.Helper()
	code, out, errOut := runCLI(t, nil, args...)
	if code != 0 {
		t.Fatalf("[%s] failed (code=%d): stdout=%s stderr=%s", label, code, out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("[%s] invalid JSON: %v\n%s", label, err, out)
	}
	if payload["ok"] != true {
		t.Errorf("[%s] ok = %v, want true", label, payload["ok"])
	}
	return payload
}

func TestVersionFlag(t *testing.T) {
	t.Parallel()
	code, out, errOut := runCLI(t, nil, "--version")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, errOut)
	}
	want := "stewardkit " + version.Version + "\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestCompletionSubcommands(t *testing.T) {
	t.Parallel()
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		shell := shell
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := runCLI(t, nil, "completion", shell)
			if code != 0 {
				t.Fatalf("completion %s failed (code=%d): %s", shell, code, errOut)
			}
			if len(strings.TrimSpace(out)) == 0 {
				t.Errorf("completion %s returned empty script", shell)
			}
		})
	}
}

func TestConfigCommandModesAndHooks(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	globalDir := t.TempDir()
	projectDir := t.TempDir()
	excludedDir := filepath.Join(home, "excluded-area")
	if err := os.MkdirAll(excludedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Global Mode without user config (JSON & human)
	code, out, errOut := runCLI(t, nil, "config", globalDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("global config --json failed: %s %s", out, errOut)
	}
	var gPayload map[string]any
	if err := json.Unmarshal([]byte(out), &gPayload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if gPayload["mode"] != "global" {
		t.Errorf("mode = %v, want global", gPayload["mode"])
	}
	if gPayload["user_config"] != nil {
		t.Errorf("user_config = %v, want nil", gPayload["user_config"])
	}

	code, humanOut, errOut := runCLI(t, nil, "config", globalDir, "--home", home)
	if code != 0 {
		t.Fatalf("global config human failed: %s", errOut)
	}
	if !strings.Contains(humanOut, "KEY") || !strings.Contains(humanOut, "mode") || !strings.Contains(humanOut, "global") {
		t.Errorf("unexpected human output:\n%s", humanOut)
	}

	// Create user config with exclude_paths + external state_mode
	code, out, errOut = runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--state-mode", "external",
		"--exclude-path", "~/excluded-area",
		"--json",
	)
	if code != 0 {
		t.Fatalf("user-config init failed: %s %s", out, errOut)
	}

	// Global Mode now computes external_state_dir
	code, out, errOut = runCLI(t, nil, "config", globalDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("global external config failed: %s %s", out, errOut)
	}
	var extPayload map[string]any
	if err := json.Unmarshal([]byte(out), &extPayload); err != nil {
		t.Fatal(err)
	}
	projObj := extPayload["projectless"].(map[string]any)
	if projObj["external_state_dir"] == nil || projObj["external_state_dir"] == "" {
		t.Errorf("expected non-empty external_state_dir in Global external mode, got %v", projObj["external_state_dir"])
	}

	// Excluded Mode
	code, out, errOut = runCLI(t, nil, "config", excludedDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("excluded config failed: %s %s", out, errOut)
	}
	var ePayload map[string]any
	if err := json.Unmarshal([]byte(out), &ePayload); err != nil {
		t.Fatal(err)
	}
	if ePayload["mode"] != "excluded" {
		t.Errorf("mode = %v, want excluded", ePayload["mode"])
	}

	// Project Mode + SyncDriftChecker hook + legacy harnesses warning
	legacyTOML := `
[stewardkit]
profile = "strict"
harnesses = ["antigravity", "claude", "codex", "copilot", "junie"]
`
	if err := os.WriteFile(filepath.Join(projectDir, config.ConfigFilename), []byte(legacyTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	app := &cli.App{
		SyncDriftChecker: func(_ string, _ *config.Config) ([]string, []string) {
			return []string{"AGENTS.md"}, []string{"managed instruction file(s) out of sync (AGENTS.md) — run `stewardkit sync`"}
		},
	}
	code, out, errOut = runCLI(t, app, "config", projectDir, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("project config failed: %s %s", out, errOut)
	}
	var pPayload map[string]any
	if err := json.Unmarshal([]byte(out), &pPayload); err != nil {
		t.Fatal(err)
	}
	if pPayload["mode"] != "project" {
		t.Errorf("mode = %v, want project", pPayload["mode"])
	}
	drift := pPayload["sync_drift"].([]any)
	if len(drift) != 1 || drift[0] != "AGENTS.md" {
		t.Errorf("sync_drift = %v, want [AGENTS.md]", drift)
	}
	warnings := pPayload["warnings"].([]any)
	if len(warnings) != 2 {
		t.Errorf("expected 2 warnings (sync drift + legacy harnesses backfill), got %v", warnings)
	}

	// Non-existent repo error in JSON and human modes
	missingDir := filepath.Join(home, "does-not-exist")
	code, out, _ = runCLI(t, nil, "config", missingDir, "--home", home, "--json")
	if code != 1 {
		t.Errorf("missing repo JSON exit code = %d, want 1", code)
	}
	var errPayload map[string]any
	if err := json.Unmarshal([]byte(out), &errPayload); err != nil || errPayload["ok"] != false {
		t.Errorf("expected JSON error payload, got %q", out)
	}

	code, _, errOut = runCLI(t, nil, "config", missingDir, "--home", home)
	if code != 1 || !strings.HasPrefix(errOut, "FAIL  config  ") {
		t.Errorf("expected human FAIL line, got code=%d stderr=%q", code, errOut)
	}

	t.Run("hooks_harness_list_table_and_json", func(t *testing.T) {
		t.Parallel()
		c, tableOut, eOut := runCLI(t, nil, "hooks", "harness", "list")
		if c != 0 {
			t.Fatalf("hooks harness list table failed (code=%d): %s %s", c, tableOut, eOut)
		}
		if !strings.Contains(tableOut, "PASS") || !strings.Contains(tableOut, "INFO") {
			t.Errorf("expected PASS and INFO rows in hooks harness list table:\n%s", tableOut)
		}
		for _, id := range harnesses.CanonicalIDs() {
			if !strings.Contains(tableOut, id) {
				t.Errorf("hooks harness list table missing harness %q", id)
			}
		}

		c, jsonOut, eOut := runCLI(t, nil, "hooks", "harness", "list", "--json")
		if c != 0 {
			t.Fatalf("hooks harness list --json failed (code=%d): %s %s", c, jsonOut, eOut)
		}
		var listRes hooks.HarnessHookListResult
		if err := json.Unmarshal([]byte(jsonOut), &listRes); err != nil {
			t.Fatalf("invalid hooks harness list JSON: %v\n%s", err, jsonOut)
		}
		if !listRes.OK || len(listRes.Harnesses) != 19 || listRes.SupportedCount != 13 || listRes.NotApplicableCount != 6 {
			t.Errorf("unexpected hooks harness list summary: ok=%v total=%d supported=%d not_applicable=%d",
				listRes.OK, len(listRes.Harnesses), listRes.SupportedCount, listRes.NotApplicableCount)
		}
	})

	t.Run("hooks_harness_install_check_settings_override", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		customHome := t.TempDir()
		customSettings := filepath.Join(repo, "custom-hooks", "cursor-hooks.json")

		instPayload := runCLIJSONOK(t, "hooks harness install --settings",
			"hooks", "harness", "install",
			"--repo", repo,
			"--home", customHome,
			"--harness", "cursor",
			"--settings", customSettings,
			"--json",
		)
		if instPayload["harness"] != "cursor" {
			t.Errorf("install harness = %v, want cursor", instPayload["harness"])
		}
		if _, err := os.Stat(customSettings); err != nil {
			t.Fatalf("expected custom settings file at %s: %v", customSettings, err)
		}

		chkPayload := runCLIJSONOK(t, "hooks harness check --settings",
			"hooks", "harness", "check",
			"--repo", repo,
			"--home", customHome,
			"--harness", "cursor",
			"--settings", customSettings,
			"--json",
		)
		if chkPayload["harness"] != "cursor" || chkPayload["ok"] != true {
			t.Errorf("check payload = %+v, want harness=cursor ok=true", chkPayload)
		}

		// not_applicable harness fails closed with JSON error envelope.
		c, naOut, _ := runCLI(t, nil,
			"hooks", "harness", "install",
			"--repo", repo,
			"--home", customHome,
			"--harness", "opencode",
			"--json",
		)
		if c != 1 {
			t.Errorf("not_applicable harness install exit = %d, want 1 (out=%s)", c, naOut)
		}
		var naErr map[string]any
		if err := json.Unmarshal([]byte(naOut), &naErr); err != nil || naErr["ok"] != false {
			t.Errorf("expected ok:false JSON error for opencode, got %q", naOut)
		}
	})

	t.Run("hooks_guard_and_compact_reminder_multi_format", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		customHome := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		guardCases := []struct {
			format    string
			stdinJSON string
			wantCode  int
			wantKey   string
			wantVal   any
		}{
			{
				format:    "cursor",
				stdinJSON: `{"hook_event_name":"beforeShellExecution","command":"git push --force origin main"}`,
				wantCode:  0,
				wantKey:   "permission",
				wantVal:   "deny",
			},
			{
				format:    "windsurf",
				stdinJSON: `{"agent_action_name":"pre_run_command","tool_info":{"command_line":"git push --force origin main"}}`,
				wantCode:  2,
				wantKey:   "decision",
				wantVal:   "deny",
			},
			{
				format:    "cline",
				stdinJSON: `{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":{"command":"git push --force origin main"}}}`,
				wantCode:  0,
				wantKey:   "cancel",
				wantVal:   true,
			},
			{
				format:    "copilot",
				stdinJSON: `{"hookEventName":"preToolUse","toolName":"bash","toolArgs":"{\"command\":\"git push --force origin main\"}"}`,
				wantCode:  0,
				wantKey:   "permissionDecision",
				wantVal:   "deny",
			},
			{
				format:    "gemini",
				stdinJSON: `{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"git push --force origin main"}}`,
				wantCode:  0,
				wantKey:   "decision",
				wantVal:   "deny",
			},
			{
				format:    "hermes",
				stdinJSON: `{"event":"pre_tool_call","tool_name":"terminal","args":{"command":"git push --force origin main"}}`,
				wantCode:  2,
				wantKey:   "decision",
				wantVal:   "deny",
			},
		}

		for _, tc := range guardCases {
			gApp := &cli.App{Stdin: strings.NewReader(tc.stdinJSON)}
			c, gOut, gErr := runCLI(t, gApp, "hooks", "guard", repo, "--home", customHome, "--format", tc.format, "--json")
			if c != tc.wantCode {
				t.Errorf("hooks guard --format %s exit = %d, want %d (out=%s err=%s)", tc.format, c, tc.wantCode, gOut, gErr)
				continue
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(gOut), &decoded); err != nil {
				t.Errorf("hooks guard --format %s invalid JSON: %v\n%s", tc.format, err, gOut)
				continue
			}
			if decoded[tc.wantKey] != tc.wantVal {
				t.Errorf("hooks guard --format %s [%q] = %#v, want %#v (out=%s)", tc.format, tc.wantKey, decoded[tc.wantKey], tc.wantVal, gOut)
			}
		}

		for _, fmtName := range []string{"gemini", "copilot", "cline", "codex", "cursor"} {
			cApp := &cli.App{Stdin: strings.NewReader(`{}`)}
			c, cOut, cErr := runCLI(t, cApp, "hooks", "compact-reminder", repo, "--home", customHome, "--event", "SessionStart", "--format", fmtName, "--json")
			if c != 0 {
				t.Errorf("hooks compact-reminder --format %s exit = %d (out=%s err=%s)", fmtName, c, cOut, cErr)
				continue
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(cOut), &decoded); err != nil {
				t.Errorf("hooks compact-reminder --format %s invalid JSON: %v\n%s", fmtName, err, cOut)
			}
		}
	})

	t.Run("w4c_r1_2_windsurf_tool_info_cwd_guard_and_compact", func(t *testing.T) {
		t.Parallel()
		wsTmp := makeTempDirResolved(t)
		wsHome := filepath.Join(wsTmp, "home")
		wsRepo := filepath.Join(wsTmp, "windsurf-project-repo")
		if err := os.MkdirAll(wsHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, wsRepo, config.ConfigFilename, `[stewardkit]
schema_version = 1
profile = "standard"
orchestration_mode = "single-agent"

[stewardkit.bar]
protected_files = ["docs/intent.md", "windsurf_custom_protected.txt"]
`)
		writeFixtureFile(t, wsRepo, "docs/intent.md", "# Intent\n")
		writeFixtureFile(t, wsRepo, "windsurf_custom_protected.txt", "locked\n")
		initGitFixture(t, wsRepo, "main")
		runGitFixture(t, wsRepo, "add", "-A")
		runGitFixture(t, wsRepo, "commit", "-m", "initial")
		runGitFixture(t, wsRepo, "checkout", "-b", "feat/windsurf-tool-info-cwd-pin")

		// No --repo or positional repo arg: CLI must resolve wsRepo from Windsurf tool_info.cwd,
		// not shadow it with "." (internal/cli).
		for _, targetFile := range []string{"docs/intent.md", "windsurf_custom_protected.txt"} {
			payloadBytes, err := json.Marshal(map[string]any{
				"agent_action_name": "pre_write_code",
				"tool_info": map[string]any{
					"cwd":       wsRepo,
					"file_path": targetFile,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			gApp := &cli.App{Stdin: bytes.NewReader(payloadBytes)}
			c, gOut, gErr := runCLI(t, gApp, "hooks", "guard", "--event", "PreToolUse", "--format", "windsurf", "--home", wsHome)
			if c != 2 {
				t.Fatalf("windsurf guard(%s) via tool_info.cwd exit = %d, want 2 (out=%s err=%s)", targetFile, c, gOut, gErr)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(gOut), &decoded); err != nil {
				t.Fatalf("windsurf guard(%s) invalid JSON: %v\n%s", targetFile, err, gOut)
			}
			if decoded["decision"] != "deny" {
				t.Errorf("windsurf guard(%s) decision = %v, want deny (out=%s)", targetFile, decoded["decision"], gOut)
			}
			if !strings.Contains(gOut, targetFile) {
				t.Errorf("windsurf guard(%s) expected target path in reason, got %s", targetFile, gOut)
			}
		}

		// compact-reminder without --repo must also resolve wsRepo via Windsurf tool_info.cwd.
		compactStdin, err := json.Marshal(map[string]any{
			"agent_action_name": "pre_compact",
			"tool_info": map[string]any{
				"cwd": wsRepo,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		cApp := &cli.App{Stdin: bytes.NewReader(compactStdin)}
		c, cOut, cErr := runCLI(t, cApp, "hooks", "compact-reminder", "--event", "PreCompact", "--format", "windsurf", "--home", wsHome)
		if c != 0 {
			t.Fatalf("windsurf compact-reminder via tool_info.cwd exit = %d, want 0 (out=%s err=%s)", c, cOut, cErr)
		}
		var cDecoded map[string]any
		if err := json.Unmarshal([]byte(cOut), &cDecoded); err != nil {
			t.Fatalf("windsurf compact-reminder invalid JSON: %v\n%s", err, cOut)
		}
		addCtx, _ := cDecoded["additionalContext"].(string)
		if !strings.Contains(addCtx, "feat/windsurf-tool-info-cwd-pin") || !strings.Contains(addCtx, "standard") {
			t.Errorf("windsurf compact-reminder did not resolve project repo via tool_info.cwd; additionalContext=%q", addCtx)
		}
	})

	t.Run("w4c_r1_3_active_freeze_stop_exit_2_claude", func(t *testing.T) {
		t.Parallel()
		fTmp := makeTempDirResolved(t)
		fHome := filepath.Join(fTmp, "home")
		fRepo := filepath.Join(fTmp, "freeze-stop-repo")
		if err := os.MkdirAll(fHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, fRepo, config.ConfigFilename, `[stewardkit]
schema_version = 1
profile = "strict"
`)
		writeFixtureFile(t, fRepo, "main.go", "package main\n")
		initGitFixture(t, fRepo, "main")
		runGitFixture(t, fRepo, "add", "-A")
		runGitFixture(t, fRepo, "commit", "-m", "initial")
		runGitFixture(t, fRepo, "checkout", "-b", "feat/freeze-stop-pin")

		if _, err := sweepreceipt.AcquireFreeze(context.Background(), fRepo, sweepreceipt.FreezeOptions{
			HomeDir: fHome,
			Reason:  "frozen review pass in progress",
		}); err != nil {
			t.Fatalf("AcquireFreeze failed: %v", err)
		}

		// Non-JSON & --json modes across claude and codex: exit 2 + decision=continue + active_freeze.
		for _, fmtName := range []string{"claude", "codex"} {
			gApp := &cli.App{Stdin: strings.NewReader(`{"hook_event_name":"Stop"}`)}
			c, gOut, gErr := runCLI(t, gApp, "hooks", "guard", fRepo, "--event", "Stop", "--format", fmtName, "--home", fHome)
			if c != 2 {
				t.Fatalf("%s Stop guard during active freeze exit = %d, want 2 (out=%s err=%s)", fmtName, c, gOut, gErr)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(gOut), &decoded); err != nil {
				t.Fatalf("%s Stop guard invalid JSON: %v\n%s", fmtName, err, gOut)
			}
			if decoded["decision"] != "continue" || decoded["rule"] != "active_freeze" {
				t.Errorf("%s Stop guard payload = %+v, want decision=continue rule=active_freeze", fmtName, decoded)
			}
			if strings.TrimSpace(gErr) == "" || !strings.Contains(gErr, "CONTINUE") || !strings.Contains(gErr, "active_freeze") {
				t.Errorf("%s Stop guard stderr = %q, want non-empty CONTINUE active_freeze line", fmtName, gErr)
			}

			gJSONApp := &cli.App{Stdin: strings.NewReader(`{"hook_event_name":"Stop"}`)}
			c, gJSONOut, gJSONErr := runCLI(t, gJSONApp, "hooks", "guard", fRepo, "--event", "Stop", "--format", fmtName, "--home", fHome, "--json")
			if c != 2 {
				t.Fatalf("%s Stop guard --json exit = %d, want 2 (out=%s err=%s)", fmtName, c, gJSONOut, gJSONErr)
			}
			if strings.TrimSpace(gJSONErr) != "" {
				t.Errorf("%s Stop guard --json expected empty stderr, got %q", fmtName, gJSONErr)
			}
		}
	})

	t.Run("w4c_r1_2_guard_cwd_fallback_without_repo_or_stdin_cwd", func(t *testing.T) {
		t.Parallel()
		cTmp := makeTempDirResolved(t)
		cHome := filepath.Join(cTmp, "home")
		cRepo := filepath.Join(cTmp, "cwd-fallback-repo")
		if err := os.MkdirAll(cHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, cRepo, config.ConfigFilename, `[stewardkit]
schema_version = 1
profile = "strict"

[stewardkit.bar]
protected_files = ["docs/intent.md", "cwd_fallback_locked.txt"]
`)
		writeFixtureFile(t, cRepo, "docs/intent.md", "# Intent\n")
		writeFixtureFile(t, cRepo, "cwd_fallback_locked.txt", "locked\n")
		initGitFixture(t, cRepo, "main")
		runGitFixture(t, cRepo, "add", "-A")
		runGitFixture(t, cRepo, "commit", "-m", "initial")
		runGitFixture(t, cRepo, "checkout", "-b", "feat/cwd-fallback-pin")

		// Build the real binary into cTmp so we can execute with cmd.Dir = cRepo
		// without mutating the test process's global working directory (t.Parallel-safe).
		binName := "stewardkit-cwd-test"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(cTmp, binName)
		buildCtx, buildCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer buildCancel()
		buildCmd := exec.CommandContext(buildCtx, "go", "build", "-o", binPath, "../../cmd/stewardkit")
		if buildOut, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build stewardkit failed: %v\n%s", err, string(buildOut))
		}

		runInCwd := func(stdin string, args ...string) (int, string, string) {
			t.Helper()
			runCtx, runCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer runCancel()
			cmd := exec.CommandContext(runCtx, binPath, args...)
			cmd.Dir = cRepo
			cmd.Stdin = strings.NewReader(stdin)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			err := cmd.Run()
			code := 0
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					code = exitErr.ExitCode()
				} else {
					t.Fatalf("exec stewardkit %v failed: %v", args, err)
				}
			}
			return code, outBuf.String(), errBuf.String()
		}

		// 1. PreToolUse without --repo and without cwd in stdin must fall back to "." (cRepo) and deny protected files.
		for _, protectedTarget := range []string{"docs/intent.md", "cwd_fallback_locked.txt"} {
			stdinJSON := `{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"` + protectedTarget + `"}}`
			code, outStr, errStr := runInCwd(stdinJSON, "hooks", "guard", "--event", "PreToolUse", "--format", "claude", "--home", cHome)
			if code != 2 {
				t.Fatalf("cwd fallback PreToolUse(%s) exit = %d, want 2 (out=%s err=%s)", protectedTarget, code, outStr, errStr)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(outStr), &decoded); err != nil {
				t.Fatalf("cwd fallback PreToolUse(%s) invalid JSON: %v\n%s", protectedTarget, err, outStr)
			}
			if decoded["decision"] != "deny" || decoded["rule"] != "protected_files" {
				t.Errorf("cwd fallback PreToolUse(%s) payload = %+v, want decision=deny rule=protected_files", protectedTarget, decoded)
			}
		}

		// 2. Acquire active freeze, then run Stop without --repo and without cwd in stdin:
		// must fall back to "." (cRepo), detect active_freeze, and exit 2.
		if _, err := sweepreceipt.AcquireFreeze(context.Background(), cRepo, sweepreceipt.FreezeOptions{
			HomeDir: cHome,
			Reason:  "cwd fallback active freeze check",
		}); err != nil {
			t.Fatalf("AcquireFreeze failed: %v", err)
		}

		code, stopOut, stopErr := runInCwd(`{"hook_event_name":"Stop"}`, "hooks", "guard", "--event", "Stop", "--format", "claude", "--home", cHome)
		if code != 2 {
			t.Fatalf("cwd fallback Stop exit = %d, want 2 (out=%s err=%s)", code, stopOut, stopErr)
		}
		var stopDecoded map[string]any
		if err := json.Unmarshal([]byte(stopOut), &stopDecoded); err != nil {
			t.Fatalf("cwd fallback Stop invalid JSON: %v\n%s", err, stopOut)
		}
		if stopDecoded["decision"] != "continue" || stopDecoded["rule"] != "active_freeze" {
			t.Errorf("cwd fallback Stop payload = %+v, want decision=continue rule=active_freeze", stopDecoded)
		}
		if strings.TrimSpace(stopErr) == "" || !strings.HasPrefix(stopErr, "CONTINUE  active_freeze") {
			t.Errorf("cwd fallback Stop stderr = %q, want non-empty CONTINUE active_freeze line", stopErr)
		}
	})

	t.Run("install_global_default_hooks_dry_run_no_hooks_and_skips", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		findAction := func(actions []any, harness, action string) (map[string]any, bool) {
			for _, raw := range actions {
				m, ok := raw.(map[string]any)
				if ok && m["harness"] == harness && m["action"] == action {
					return m, true
				}
			}
			return nil, false
		}

		// 1. Default install-global installs user-level hooks for claude, skips copilot (repo-only) and opencode (not applicable).
		igHome := t.TempDir()
		payload := runCLIJSONOK(t, "install-global default hooks",
			"install-global", "--mode", "copy",
			"--harnesses", "claude,copilot,opencode",
			"--home", igHome, "--json",
		)
		actions, _ := payload["actions"].([]any)
		if _, ok := findAction(actions, "claude", "hooks:installed"); !ok {
			t.Errorf("expected claude hooks:installed action, got %+v", actions)
		}
		if copAct, ok := findAction(actions, "copilot", "hooks:skip"); !ok || !strings.Contains(copAct["detail"].(string), "repo-level hooks only") {
			t.Errorf("expected copilot hooks:skip (repo-level hooks only), got %+v", copAct)
		}
		if ocAct, ok := findAction(actions, "opencode", "hooks:skip"); !ok || !strings.Contains(ocAct["detail"].(string), "not applicable") {
			t.Errorf("expected opencode hooks:skip (not applicable), got %+v", ocAct)
		}
		claudeSettings := filepath.Join(igHome, ".claude", "settings.json")
		if _, err := os.Stat(claudeSettings); err != nil {
			t.Fatalf("expected user-level claude settings at %s: %v", claudeSettings, err)
		}
		chk, err := hooks.CheckHarnessHooks(ctx, "", hooks.HarnessHookOptions{
			Harness:   "claude",
			UserLevel: true,
			HomeDir:   igHome,
			Env:       map[string]string{},
		})
		if err != nil || !chk.OK || chk.Action != hooks.HarnessActionUpToDate {
			t.Errorf("CheckHarnessHooks(claude, user) = %+v (err=%v), want OK=true Action=up_to_date", chk, err)
		}

		// Re-running reports hooks:up_to_date for claude.
		rerun := runCLIJSONOK(t, "install-global default hooks rerun",
			"install-global", "--mode", "copy",
			"--harnesses", "claude,copilot,opencode",
			"--home", igHome, "--json",
		)
		rerunActions, _ := rerun["actions"].([]any)
		if _, ok := findAction(rerunActions, "claude", "hooks:up_to_date"); !ok {
			t.Errorf("expected claude hooks:up_to_date on rerun, got %+v", rerunActions)
		}

		// 2. --dry-run writes ZERO hook files and reports hooks:install.
		dryHome := t.TempDir()
		dryPayload := runCLIJSONOK(t, "install-global dry-run hooks",
			"install-global", "--mode", "copy",
			"--harnesses", "claude,copilot,opencode",
			"--home", dryHome, "--dry-run", "--json",
		)
		dryActions, _ := dryPayload["actions"].([]any)
		if _, ok := findAction(dryActions, "claude", "hooks:install"); !ok {
			t.Errorf("expected claude hooks:install in --dry-run, got %+v", dryActions)
		}
		if _, err := os.Stat(filepath.Join(dryHome, ".claude", "settings.json")); !os.IsNotExist(err) {
			t.Errorf("--dry-run must not write ~/.claude/settings.json (err=%v)", err)
		}

		// 3. --no-hooks writes skills only and ZERO hook files.
		noHookHome := t.TempDir()
		noHookPayload := runCLIJSONOK(t, "install-global --no-hooks",
			"install-global", "--mode", "copy",
			"--harnesses", "claude",
			"--home", noHookHome, "--no-hooks", "--json",
		)
		noHookActions, _ := noHookPayload["actions"].([]any)
		for _, raw := range noHookActions {
			if m, ok := raw.(map[string]any); ok {
				if actStr, _ := m["action"].(string); strings.HasPrefix(actStr, "hooks:") {
					t.Errorf("--no-hooks emitted unexpected hook action: %+v", m)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(noHookHome, ".claude", "settings.json")); !os.IsNotExist(err) {
			t.Errorf("--no-hooks must not write ~/.claude/settings.json (err=%v)", err)
		}

		// 4. DH-R1-2: --dry-run fails closed on malformed ~/.claude/settings.json and unmanaged Cline scripts with zero writes.
		badClaudeHome := t.TempDir()
		badClaudeSettings := filepath.Join(badClaudeHome, ".claude", "settings.json")
		if err := os.MkdirAll(filepath.Dir(badClaudeSettings), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badClaudeSettings, []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, badClaudeOut, _ := runCLI(t, nil,
			"install-global", "--mode", "copy",
			"--harnesses", "claude",
			"--home", badClaudeHome, "--dry-run", "--json",
		)
		if code != 1 {
			t.Errorf("install-global --dry-run on malformed claude settings exit = %d, want 1 (out=%s)", code, badClaudeOut)
		}
		if got, err := os.ReadFile(badClaudeSettings); err != nil || string(got) != "{broken" {
			t.Errorf("malformed claude settings mutated during --dry-run: got %q (err=%v)", string(got), err)
		}

		badClineHome := t.TempDir()
		badClineScript := filepath.Join(badClineHome, "Documents", "Cline", "Hooks", "PreToolUse")
		if err := os.MkdirAll(filepath.Dir(badClineScript), 0o755); err != nil {
			t.Fatal(err)
		}
		unmanagedBody := "#!/bin/sh\necho unmanaged-cline\n"
		if err := os.WriteFile(badClineScript, []byte(unmanagedBody), 0o755); err != nil {
			t.Fatal(err)
		}
		code, badClineOut, _ := runCLI(t, nil,
			"install-global", "--mode", "copy",
			"--harnesses", "cline",
			"--home", badClineHome, "--dry-run", "--json",
		)
		if code != 1 {
			t.Errorf("install-global --dry-run on unmanaged cline script exit = %d, want 1 (out=%s)", code, badClineOut)
		}
		if got, err := os.ReadFile(badClineScript); err != nil || string(got) != unmanagedBody {
			t.Errorf("unmanaged cline script mutated during --dry-run: got %q (err=%v)", string(got), err)
		}
		if _, err := os.Stat(filepath.Join(badClineHome, "Documents", "Cline", "Hooks", "PostToolUse")); !os.IsNotExist(err) {
			t.Errorf("install-global --dry-run must not write PostToolUse on unmanaged PreToolUse (err=%v)", err)
		}
	})

	t.Run("init_default_hooks_git_harness_custom_hook_dry_run_and_no_hooks", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		findHookAction := func(list []any, scope, harness, target, action string) (map[string]any, bool) {
			for _, raw := range list {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if scope != "" && m["scope"] != scope {
					continue
				}
				if harness != "" && m["harness"] != harness {
					continue
				}
				if target != "" && m["target"] != target {
					continue
				}
				if action != "" && m["action"] != action {
					continue
				}
				return m, true
			}
			return nil, false
		}

		// 1. Git repo: installs native Git hooks + claude + copilot repo hooks, skips opencode.
		gitRepo := makeTempDirResolved(t)
		initGitFixture(t, gitRepo, "main")
		payload := runCLIJSONOK(t, "init default hooks git repo",
			"init", gitRepo, "--harnesses", "claude,copilot,opencode", "--json",
		)
		haList, _ := payload["hook_actions"].([]any)
		if gitAct, ok := findHookAction(haList, "git", "", "git-hooks", "installed"); !ok {
			t.Errorf("expected git-hooks installed action, got %+v", haList)
		} else {
			detail, _ := gitAct["detail"].(string)
			for _, hk := range hooks.ManagedGitHooks {
				if !strings.Contains(detail, hk) {
					t.Errorf("git-hooks installed detail %q missing %q", detail, hk)
				}
			}
		}
		for _, hk := range hooks.ManagedGitHooks {
			if _, err := os.Stat(filepath.Join(gitRepo, ".git", "hooks", hk)); err != nil {
				t.Errorf("expected native git hook %s installed: %v", hk, err)
			}
		}
		checkHome := t.TempDir()
		for _, h := range []string{"claude", "copilot"} {
			if _, ok := findHookAction(haList, "harness", h, "", "installed"); !ok {
				t.Errorf("expected harness %s installed action, got %+v", h, haList)
			}
			chk, err := hooks.CheckHarnessHooks(ctx, gitRepo, hooks.HarnessHookOptions{
				Harness: h,
				HomeDir: checkHome,
				Env:     map[string]string{},
			})
			if err != nil || !chk.OK || chk.Action != hooks.HarnessActionUpToDate {
				t.Errorf("CheckHarnessHooks(%s, repo) = %+v (err=%v), want OK=true Action=up_to_date", h, chk, err)
			}
		}
		if ocAct, ok := findHookAction(haList, "harness", "opencode", "", "skipped"); !ok || !strings.Contains(ocAct["detail"].(string), "not applicable") {
			t.Errorf("expected opencode skipped (not applicable), got %+v", ocAct)
		}
		// DH-R1-4: clean init --json always emits non-nil empty warnings array [].
		if cleanWarnings, ok := payload["warnings"].([]any); !ok || len(cleanWarnings) != 0 {
			t.Errorf("clean init --json warnings = %#v, want non-nil empty []", payload["warnings"])
		}

		// 2. Existing custom .git/hooks/pre-commit: preserved verbatim, pre-push + commit-msg installed, exit 0.
		customRepo := makeTempDirResolved(t)
		initGitFixture(t, customRepo, "main")
		customHookPath := filepath.Join(customRepo, ".git", "hooks", "pre-commit")
		customBody := "#!/bin/sh\necho custom-owner-hook\n"
		if err := os.MkdirAll(filepath.Dir(customHookPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(customHookPath, []byte(customBody), 0o755); err != nil {
			t.Fatal(err)
		}
		customPayload := runCLIJSONOK(t, "init preserves custom pre-commit hook",
			"init", customRepo, "--harnesses", "claude", "--json",
		)
		customHA, _ := customPayload["hook_actions"].([]any)
		if _, ok := findHookAction(customHA, "git", "", "pre-commit", "skipped"); !ok {
			t.Errorf("expected pre-commit skipped action, got %+v", customHA)
		}
		// DH-R1-4: custom hook warning must be exposed in init --json warnings.
		if customWarnings, ok := customPayload["warnings"].([]any); !ok || len(customWarnings) == 0 {
			t.Errorf("custom pre-commit init --json warnings = %#v, want non-empty warning list", customPayload["warnings"])
		} else if w0, _ := customWarnings[0].(string); !strings.Contains(w0, "pre-commit") || !strings.Contains(w0, "custom hook exists") {
			t.Errorf("custom pre-commit warning[0] = %q, want pre-commit custom hook exists message", w0)
		}
		if gotBytes, err := os.ReadFile(customHookPath); err != nil || string(gotBytes) != customBody {
			t.Errorf("custom pre-commit hook was modified: got %q (err=%v), want %q", string(gotBytes), err, customBody)
		}
		for _, hk := range []string{"pre-push", "commit-msg"} {
			if _, err := os.Stat(filepath.Join(customRepo, ".git", "hooks", hk)); err != nil {
				t.Errorf("expected %s installed alongside custom pre-commit: %v", hk, err)
			}
		}

		// 3. Non-git dir: skips native Git hooks, still installs .claude/settings.json, exits 0.
		nonGitDir := makeTempDirResolved(t)
		nonGitPayload := runCLIJSONOK(t, "init non-git dir hooks",
			"init", nonGitDir, "--harnesses", "claude", "--json",
		)
		nonGitHA, _ := nonGitPayload["hook_actions"].([]any)
		if ngAct, ok := findHookAction(nonGitHA, "git", "", "git-hooks", "skipped"); !ok || !strings.Contains(ngAct["detail"].(string), "not a git repository") {
			t.Errorf("expected git-hooks skipped (not a git repository), got %+v", ngAct)
		}
		if _, err := os.Stat(filepath.Join(nonGitDir, ".claude", "settings.json")); err != nil {
			t.Errorf("expected .claude/settings.json in non-git dir: %v", err)
		}

		// 4. --dry-run: writes ZERO git hooks and ZERO harness hook files.
		dryRepo := makeTempDirResolved(t)
		initGitFixture(t, dryRepo, "main")
		dryPayload := runCLIJSONOK(t, "init --dry-run hooks",
			"init", dryRepo, "--harnesses", "claude", "--dry-run", "--json",
		)
		dryHA, _ := dryPayload["hook_actions"].([]any)
		if _, ok := findHookAction(dryHA, "git", "", "git-hooks", "install"); !ok {
			t.Errorf("expected git-hooks install preview in --dry-run, got %+v", dryHA)
		}
		if _, ok := findHookAction(dryHA, "harness", "claude", "", "install"); !ok {
			t.Errorf("expected claude harness install preview in --dry-run, got %+v", dryHA)
		}
		for _, hk := range hooks.ManagedGitHooks {
			if _, err := os.Stat(filepath.Join(dryRepo, ".git", "hooks", hk)); !os.IsNotExist(err) {
				t.Errorf("--dry-run must not write git hook %s (err=%v)", hk, err)
			}
		}
		if _, err := os.Stat(filepath.Join(dryRepo, ".claude", "settings.json")); !os.IsNotExist(err) {
			t.Errorf("--dry-run must not write .claude/settings.json (err=%v)", err)
		}

		// 5. --no-hooks: installs ZERO git hooks and ZERO harness hook files.
		noHookRepo := makeTempDirResolved(t)
		initGitFixture(t, noHookRepo, "main")
		noHookPayload := runCLIJSONOK(t, "init --no-hooks",
			"init", noHookRepo, "--harnesses", "claude", "--no-hooks", "--json",
		)
		noHookHA, _ := noHookPayload["hook_actions"].([]any)
		if len(noHookHA) != 0 {
			t.Errorf("--no-hooks expected empty hook_actions, got %+v", noHookHA)
		}
		for _, hk := range hooks.ManagedGitHooks {
			if _, err := os.Stat(filepath.Join(noHookRepo, ".git", "hooks", hk)); !os.IsNotExist(err) {
				t.Errorf("--no-hooks must not write git hook %s (err=%v)", hk, err)
			}
		}
		if _, err := os.Stat(filepath.Join(noHookRepo, ".claude", "settings.json")); !os.IsNotExist(err) {
			t.Errorf("--no-hooks must not write .claude/settings.json (err=%v)", err)
		}

		// 6. --detect --no-hooks fails closed with conflict error.
		code, detOut, _ := runCLI(t, nil, "init", noHookRepo, "--detect", "--no-hooks", "--json")
		if code != 1 || !strings.Contains(detOut, "cannot combine --detect") || !strings.Contains(detOut, "--no-hooks") {
			t.Errorf("init --detect --no-hooks expected exit 1 conflict error, got code=%d out=%q", code, detOut)
		}

		// 7. DH-R1-2: init --dry-run fails closed on malformed .claude/settings.json and unmanaged .clinerules/hooks/PreToolUse.
		badClaudeRepo := makeTempDirResolved(t)
		writeFixtureFile(t, badClaudeRepo, ".claude/settings.json", "{broken")
		code, badClaudeRepoOut, _ := runCLI(t, nil, "init", badClaudeRepo, "--harnesses", "claude", "--dry-run", "--json")
		if code != 1 {
			t.Errorf("init --dry-run on malformed .claude/settings.json exit = %d, want 1 (out=%s)", code, badClaudeRepoOut)
		}
		if got, err := os.ReadFile(filepath.Join(badClaudeRepo, ".claude", "settings.json")); err != nil || string(got) != "{broken" {
			t.Errorf("malformed .claude/settings.json mutated during init --dry-run: got %q (err=%v)", string(got), err)
		}

		badClineRepo := makeTempDirResolved(t)
		unmanagedRepoScript := "#!/bin/sh\necho unmanaged-repo-cline\n"
		writeFixtureFile(t, badClineRepo, ".clinerules/hooks/PreToolUse", unmanagedRepoScript)
		code, badClineRepoOut, _ := runCLI(t, nil, "init", badClineRepo, "--harnesses", "cline", "--dry-run", "--json")
		if code != 1 {
			t.Errorf("init --dry-run on unmanaged .clinerules/hooks/PreToolUse exit = %d, want 1 (out=%s)", code, badClineRepoOut)
		}
		if got, err := os.ReadFile(filepath.Join(badClineRepo, ".clinerules", "hooks", "PreToolUse")); err != nil || string(got) != unmanagedRepoScript {
			t.Errorf("unmanaged .clinerules/hooks/PreToolUse mutated during init --dry-run: got %q (err=%v)", string(got), err)
		}
		if _, err := os.Stat(filepath.Join(badClineRepo, ".clinerules", "hooks", "PostToolUse")); !os.IsNotExist(err) {
			t.Errorf("init --dry-run must not write PostToolUse on unmanaged PreToolUse (err=%v)", err)
		}
	})
}

func TestUserConfigSubcommands(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	// Missing subcommand fails
	code, _, _ := runCLI(t, nil, "user-config")
	if code == 0 {
		t.Fatal("expected user-config with no subcommand to fail")
	}

	// path (absent)
	code, out, errOut := runCLI(t, nil, "user-config", "path", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("path --json failed: %s %s", out, errOut)
	}
	var pathResp map[string]any
	if err := json.Unmarshal([]byte(out), &pathResp); err != nil {
		t.Fatal(err)
	}
	if pathResp["ok"] != true || pathResp["exists"] != false {
		t.Errorf("unexpected path response: %v", pathResp)
	}

	// show (absent)
	code, out, _ = runCLI(t, nil, "user-config", "show", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("show absent --json failed: %s", out)
	}
	var showAbsent map[string]any
	if err := json.Unmarshal([]byte(out), &showAbsent); err != nil {
		t.Fatal(err)
	}
	if showAbsent["exists"] != false || showAbsent["config"] != nil {
		t.Errorf("unexpected show absent response: %v", showAbsent)
	}

	// init with comma-containing --exclude-path to verify StringArrayVar (never StringSliceVar!)
	commaPath := filepath.Join(home, "dir,with,commas")
	code, out, errOut = runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--profile", "strict",
		"--orchestration-mode", "single-agent",
		"--no-require-specialist-skills",
		"--delivery-mode", "direct-merge",
		"--push-policy", "every-commit",
		"--timezone", "UTC",
		"--clock-format", "24h",
		"--min-free-disk-gb", "3.5",
		"--state-mode", "external",
		"--exclude-path", commaPath,
		"--exclude-path", "~/another",
		"--json",
	)
	if code != 0 {
		t.Fatalf("init failed: %s %s", out, errOut)
	}
	var initResp map[string]any
	if err := json.Unmarshal([]byte(out), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["ok"] != true || initResp["action"] != "created" {
		t.Errorf("unexpected init response: %v", initResp)
	}

	// Second init without --force fails closed
	code, out, _ = runCLI(t, nil, "user-config", "init", "--home", home, "--json")
	if code != 1 {
		t.Fatalf("expected second init without --force to fail with code 1, got %d (%s)", code, out)
	}

	// Second init with --force succeeds with action=overwritten
	code, out, errOut = runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--exclude-path", commaPath,
		"--force",
		"--json",
	)
	if code != 0 {
		t.Fatalf("init --force failed: %s %s", out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["action"] != "overwritten" {
		t.Errorf("action = %v, want overwritten", initResp["action"])
	}

	// show confirms comma-containing path was NOT split on commas!
	code, out, errOut = runCLI(t, nil, "user-config", "show", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("show present failed: %s %s", out, errOut)
	}
	var showResp map[string]any
	if err := json.Unmarshal([]byte(out), &showResp); err != nil {
		t.Fatal(err)
	}
	cfgMap := showResp["config"].(map[string]any)
	projMap := cfgMap["projectless"].(map[string]any)
	excl := projMap["exclude_paths"].([]any)
	if len(excl) != 1 || excl[0] != commaPath {
		t.Errorf("StringArrayVar regression: exclude_paths = %v, want [%q]", excl, commaPath)
	}

	// Conflicting --require-specialist-skills and --no-require-specialist-skills fails
	code, _, _ = runCLI(t, nil,
		"user-config", "init",
		"--home", home,
		"--require-specialist-skills",
		"--no-require-specialist-skills",
		"--force",
		"--json",
	)
	if code != 1 {
		t.Errorf("expected conflict error code 1, got %d", code)
	}

	// Human output smoke checks
	code, pathHuman, _ := runCLI(t, nil, "user-config", "path", "--home", home)
	if code != 0 || !strings.HasSuffix(strings.TrimSpace(pathHuman), "config.toml") {
		t.Errorf("unexpected path human output: code=%d out=%q", code, pathHuman)
	}
	code, showHuman, _ := runCLI(t, nil, "user-config", "show", "--home", home)
	if code != 0 || !strings.Contains(showHuman, "KEY") || !strings.Contains(showHuman, "projectless.exclude_paths") {
		t.Errorf("unexpected show human output: code=%d out=%q", code, showHuman)
	}
}

func TestUserConfigInitRejectsEmptyFlags(t *testing.T) {
	t.Parallel()

	emptyFlags := []string{
		"--profile",
		"--push-policy",
		"--timezone",
		"--clock-format",
		"--state-mode",
	}
	for _, flag := range emptyFlags {
		flag := flag
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()

			code, out, _ := runCLI(t, nil, "user-config", "init", "--home", home, flag, "", "--json")
			if code != 1 {
				t.Fatalf("user-config init %s \"\" --json: exit code = %d, want 1 (out=%q)", flag, code, out)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(out), &payload); err != nil || payload["ok"] != false {
				t.Errorf("expected ok=false JSON error for %s \"\", got %q", flag, out)
			}

			code, _, errOut := runCLI(t, nil, "user-config", "init", "--home", home, flag, "")
			if code != 1 || !strings.HasPrefix(errOut, "FAIL  user-config  ") {
				t.Errorf("user-config init %s \"\" human: code=%d stderr=%q", flag, code, errOut)
			}
		})
	}
}

func TestCLITerminalSanitizationAndUTF8TableAlignment(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	home := t.TempDir()

	// Inject ANSI CSI, OSC (BEL-terminated), C1 CSI, CR, bidi override, and multi-byte UTF-8
	// into .stewardkit.toml values and an unknown key (emitted as warning under schema_version = 2).
	evilCatalog := "café \x1b[31mRED\x1b[0m \x1b]52;c;YWJj\x07 \u009b2J\r\u202eevil"
	evilDiskPath := "/tmp/\x1b[32mgreen\x1b[0m/\u202ebox"
	evilUnknownKey := "future_\x1b[33mwarn\x1b[0m_\x1b]0;title\x07_\u009bK_\r_\u202ekey"

	tomlEscape := func(s string) string {
		return strings.NewReplacer(
			`\`, `\\`,
			`"`, `\"`,
			"\x1b", `\u001b`,
			"\x07", `\u0007`,
			"\r", `\r`,
		).Replace(s)
	}

	cfgTOML := "[stewardkit]\n" +
		"schema_version = 2\n" +
		"recommended_specialist_catalog = \"" + tomlEscape(evilCatalog) + "\"\n" +
		"\"" + tomlEscape(evilUnknownKey) + "\" = \"ok\"\n\n" +
		"[stewardkit.hygiene]\n" +
		"disk_check_path = \"" + tomlEscape(evilDiskPath) + "\"\n"

	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(cfgTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	assertNoTerminalControls := func(t *testing.T, label, s string) {
		t.Helper()
		for _, forbidden := range []string{"\x1b", "\x07", "\u009b", "\r", "\u202e"} {
			if strings.Contains(s, forbidden) {
				t.Errorf("%s leaked forbidden sequence %q in output:\n%q", label, forbidden, s)
			}
		}
	}

	// 1. `config` human output strips all escapes/control/bidi and aligns columns by rune count.
	code, humanOut, errOut := runCLI(t, nil, "config", repo, "--home", home)
	if code != 0 {
		t.Fatalf("config human failed (code=%d): %s", code, errOut)
	}
	assertNoTerminalControls(t, "config human", humanOut)
	if !strings.Contains(humanOut, "café") {
		t.Errorf("expected sanitized UTF-8 value 'café' in human output:\n%s", humanOut)
	}

	// Verify UTF-8 column alignment: every row's SOURCE column must start at the exact same rune index.
	lines := strings.Split(strings.TrimRight(humanOut, "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected multi-row table, got %q", humanOut)
	}
	headerRunes := []rune(lines[0])
	sourceColRune := -1
	for i := len(headerRunes) - len("SOURCE"); i >= 0; i-- {
		if string(headerRunes[i:i+len("SOURCE")]) == "SOURCE" {
			sourceColRune = i
			break
		}
	}
	if sourceColRune <= 0 {
		t.Fatalf("could not find SOURCE column in header %q", lines[0])
	}
	for _, line := range lines[1:] {
		if utf8.RuneCountInString(line) <= sourceColRune {
			t.Errorf("table row shorter than SOURCE column offset %d: %q", sourceColRune, line)
			continue
		}
		runes := []rune(line)
		if runes[sourceColRune-1] != ' ' || runes[sourceColRune-2] != ' ' || runes[sourceColRune] == ' ' {
			t.Errorf("misaligned SOURCE column at rune %d in row %q", sourceColRune, line)
		}
	}

	// 2. `config --json` preserves raw structured values and warnings verbatim.
	code, jsonOut, errOut := runCLI(t, nil, "config", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("config --json failed (code=%d): %s", code, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("invalid config --json output: %v\n%s", err, jsonOut)
	}
	cfgObj := payload["config"].(map[string]any)
	if cfgObj["recommended_specialist_catalog"] != evilCatalog {
		t.Errorf("JSON recommended_specialist_catalog = %q, want raw %q", cfgObj["recommended_specialist_catalog"], evilCatalog)
	}
	hygObj := cfgObj["hygiene"].(map[string]any)
	if hygObj["disk_check_path"] != evilDiskPath {
		t.Errorf("JSON hygiene.disk_check_path = %q, want raw %q", hygObj["disk_check_path"], evilDiskPath)
	}
	rawWarnings := payload["warnings"].([]any)
	foundRawWarn := false
	for _, w := range rawWarnings {
		if s, ok := w.(string); ok && strings.Contains(s, evilUnknownKey) {
			foundRawWarn = true
		}
	}
	if !foundRawWarn {
		t.Errorf("expected raw unknown-key warning containing %q in JSON warnings: %v", evilUnknownKey, rawWarnings)
	}

	// 3. `user-config path` sanitizes human output (preserving ordinary spaces) while keeping --json raw.
	// NTFS forbids ASCII control chars 0x00-0x1F (\x1b, \x07, \r) in path names, so use
	// C1 CSI + BiDi override on Windows while testing the full escape set on POSIX.
	evilHomeName := "my dir \x1b[31mred\x1b[0m\x1b]52;c;YWJj\x07\u009b2J\r\u202eend"
	wantRawTokens := []string{"\x1b[31m", "\u202e"}
	if runtime.GOOS == "windows" {
		evilHomeName = "my dir \u009b2J\u202eend"
		wantRawTokens = []string{"\u009b2J", "\u202e"}
	}
	evilHome := filepath.Join(t.TempDir(), evilHomeName)
	code, pathHuman, errOut := runCLI(t, nil, "user-config", "path", "--home", evilHome)
	if code != 0 {
		t.Fatalf("user-config path human failed (code=%d): %s", code, errOut)
	}
	assertNoTerminalControls(t, "user-config path human", pathHuman)
	if !strings.Contains(pathHuman, "my dir ") {
		t.Errorf("user-config path human did not preserve ordinary space in path: %q", pathHuman)
	}

	code, pathJSON, errOut := runCLI(t, nil, "user-config", "path", "--home", evilHome, "--json")
	if code != 0 {
		t.Fatalf("user-config path --json failed (code=%d): %s", code, errOut)
	}
	var pathPayload map[string]any
	if err := json.Unmarshal([]byte(pathJSON), &pathPayload); err != nil {
		t.Fatalf("invalid user-config path --json: %v\n%s", err, pathJSON)
	}
	gotRawPath, _ := pathPayload["path"].(string)
	for _, tok := range wantRawTokens {
		if !strings.Contains(gotRawPath, tok) {
			t.Errorf("user-config path --json did not preserve raw token %q in path: %q", tok, gotRawPath)
		}
	}

	// Verify --no-prescreens help lists all 4 pre-screens on check-bar and sweep-prep.
	t.Run("no_prescreens_help_lists_all_four_prescreens", func(t *testing.T) {
		t.Parallel()
		wantHelp := "(secret_scan, python_compat, perf_prescreen, dedup_prescreen)"
		for _, sub := range []string{"check-bar", "sweep-prep"} {
			code, out, errOut := runCLI(t, nil, sub, "--help")
			if code != 0 {
				t.Fatalf("%s --help failed (code=%d): %s", sub, code, errOut)
			}
			if !strings.Contains(out, wantHelp) {
				t.Errorf("%s --help missing %q:\n%s", sub, wantHelp, out)
			}
		}
	})

	// Verify check-bar and check-delivery CLI JSON and table outputs redact secrets embedded in filenames.
	t.Run("secret_filename_cli_redaction", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		homeDir := filepath.Join(tmp, "home")
		repoDir := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		initGitFixture(t, repoDir, "main")

		tok := "ghp_" + strings.Repeat("C1iS3cR", 5) + "XYZ9"
		helperSrc := `package calc

func ComputeInvoiceTotal(prices []int, discountPct int, taxRate int) int {
	subtotal := 0
	for _, price := range prices {
		if price > 0 {
			subtotal += price
		}
	}
	if discountPct > 0 && discountPct < 100 {
		subtotal = subtotal - (subtotal*discountPct)/100
	}
	tax := (subtotal * taxRate) / 100
	return subtotal + tax
}
`
		peerFile := filepath.Join(repoDir, "pkg", "peer_"+tok+".go")
		if err := os.MkdirAll(filepath.Dir(peerFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(peerFile, []byte(helperSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repoDir, "add", "-A")
		runGitFixture(t, repoDir, "commit", "-m", "add peer")

		runGitFixture(t, repoDir, "checkout", "-b", "feat/sec-file")
		addedFile := filepath.Join(repoDir, "pkg", "added_"+tok+".go")
		if err := os.WriteFile(addedFile, []byte(helperSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, repoDir, "add", "-A")
		runGitFixture(t, repoDir, "commit", "-m", "add clone")

		// 1. check-bar table output must redact secret from check detail, location, and summary.
		t.Run("check_bar_table", func(t *testing.T) {
			t.Parallel()
			code, cbTable, errOut := runCLI(t, nil, "check-bar", repoDir, "--home", homeDir)
			if code != 0 {
				t.Fatalf("check-bar table failed (code=%d): %s\n%s", code, errOut, cbTable)
			}
			if strings.Contains(cbTable, tok) {
				t.Fatalf("check-bar table leaked secret-in-filename:\n%s", cbTable)
			}
			if !strings.Contains(cbTable, "dedup_prescreen") {
				t.Fatalf("expected dedup_prescreen row in check-bar table:\n%s", cbTable)
			}
		})

		// 2. check-bar --json must redact secret from checks[].detail and prescreen_findings[].summary.
		t.Run("check_bar_json", func(t *testing.T) {
			t.Parallel()
			code, cbJSON, errOut := runCLI(t, nil, "check-bar", repoDir, "--home", homeDir, "--json")
			if code != 0 {
				t.Fatalf("check-bar --json failed (code=%d): %s\n%s", code, errOut, cbJSON)
			}
			var cbPayload struct {
				Checks []struct {
					Name   string `json:"name"`
					Detail string `json:"detail"`
				} `json:"checks"`
				PrescreenFindings []struct {
					Category string `json:"category"`
					Summary  string `json:"summary"`
					Snippet  string `json:"snippet"`
				} `json:"prescreen_findings"`
			}
			if err := json.Unmarshal([]byte(cbJSON), &cbPayload); err != nil {
				t.Fatalf("unmarshal check-bar --json: %v\n%s", err, cbJSON)
			}
			for _, c := range cbPayload.Checks {
				if strings.Contains(c.Detail, tok) {
					t.Fatalf("check-bar --json leaked secret in check %q detail: %q", c.Name, c.Detail)
				}
			}
			for _, pf := range cbPayload.PrescreenFindings {
				if strings.Contains(pf.Summary, tok) || strings.Contains(pf.Snippet, tok) {
					t.Fatalf("check-bar --json leaked secret in finding summary/snippet: %+v", pf)
				}
			}
		})

		// 3. check-delivery table output must redact secret from check detail.
		t.Run("check_delivery_table", func(t *testing.T) {
			t.Parallel()
			_, cdTable, _ := runCLI(t, nil, "check-delivery", repoDir, "--skip-ci", "--home", homeDir)
			if strings.Contains(cdTable, tok) {
				t.Fatalf("check-delivery table leaked secret-in-filename:\n%s", cdTable)
			}
			if !strings.Contains(cdTable, "dedup_prescreen") {
				t.Fatalf("expected dedup_prescreen row in check-delivery table:\n%s", cdTable)
			}
		})
	})
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cur := wd
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			t.Fatal("unable to locate go.mod repo root")
		}
		cur = parent
	}
}

func TestDogfoodRepoConfigJSON(t *testing.T) {
	t.Parallel()
	repoRoot := findRepoRoot(t)
	cleanHome := t.TempDir()

	code, out, errOut := runCLI(t, nil, "config", repoRoot, "--home", cleanHome, "--json")
	if code != 0 {
		t.Fatalf("dogfood repo config --json failed (code=%d): stdout=%s stderr=%s", code, out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid dogfood config JSON: %v\n%s", err, out)
	}
	if payload["mode"] != "project" {
		t.Errorf("dogfood mode = %v, want project", payload["mode"])
	}
	cfgObj, ok := payload["config"].(map[string]any)
	if !ok || cfgObj["profile"] != "strict" {
		t.Errorf("unexpected dogfood config profile: %v", payload["config"])
	}
}

func TestUserConfigCLIWithXDGDirLinkDotDotAndDangling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}

	tmp := t.TempDir()
	otherDir := filepath.Join(tmp, "other")
	nestedDir := filepath.Join(otherDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(nestedDir, dirLink); err != nil {
		t.Fatal(err)
	}

	// Decoy user config at <tmp>/stewardkit/config.toml (what lexical collapse would wrongly inspect).
	decoyPath := filepath.Join(tmp, "stewardkit", config.UserConfigFilename)
	if err := os.MkdirAll(filepath.Dir(decoyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoyPath, []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	xdgDirDotDot := dirLink + string(os.PathSeparator) + ".."
	t.Setenv("XDG_CONFIG_HOME", xdgDirDotDot)

	// 1. user-config path must report exists=false (not seeing decoy) and preserve raw dir_link/.. path.
	code, out, errOut := runCLI(t, nil, "user-config", "path", "--home", tmp, "--json")
	if code != 0 {
		t.Fatalf("user-config path failed (code=%d): %s %s", code, out, errOut)
	}
	var pathResp map[string]any
	if err := json.Unmarshal([]byte(out), &pathResp); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if pathResp["ok"] != true || pathResp["exists"] != false {
		t.Errorf("user-config path (absent real, present decoy) = %v, want ok=true exists=false", pathResp)
	}
	gotPath, _ := pathResp["path"].(string)
	if !strings.Contains(gotPath, "dir_link"+string(os.PathSeparator)+"..") {
		t.Errorf("user-config path collapsed raw dir_link/..: %q", gotPath)
	}

	// 2. user-config init creates <tmp>/other/stewardkit/config.toml with action=created.
	code, out, errOut = runCLI(t, nil, "user-config", "init", "--home", tmp, "--profile", "strict", "--json")
	if code != 0 {
		t.Fatalf("user-config init failed (code=%d): %s %s", code, out, errOut)
	}
	var initResp map[string]any
	if err := json.Unmarshal([]byte(out), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["ok"] != true || initResp["action"] != "created" {
		t.Errorf("unexpected init response: %v", initResp)
	}
	realConfigPath := filepath.Join(otherDir, "stewardkit", config.UserConfigFilename)
	if _, err := os.Stat(realConfigPath); err != nil {
		t.Fatalf("expected user config written to %q: %v", realConfigPath, err)
	}

	// 3. user-config path now reports exists=true.
	code, out, errOut = runCLI(t, nil, "user-config", "path", "--home", tmp, "--json")
	if code != 0 {
		t.Fatalf("user-config path (present) failed: %s %s", out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &pathResp); err != nil {
		t.Fatal(err)
	}
	if pathResp["exists"] != true {
		t.Errorf("user-config path (present) exists = %v, want true", pathResp["exists"])
	}

	// 4. Second user-config init without --force fails closed.
	code, out, _ = runCLI(t, nil, "user-config", "init", "--home", tmp, "--json")
	if code != 1 {
		t.Fatalf("expected second user-config init without --force to fail with code 1, got %d (%s)", code, out)
	}

	// 5. Second user-config init with --force succeeds with action=overwritten.
	code, out, errOut = runCLI(t, nil, "user-config", "init", "--home", tmp, "--force", "--json")
	if code != 0 {
		t.Fatalf("user-config init --force failed: %s %s", out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["action"] != "overwritten" {
		t.Errorf("init --force action = %v, want overwritten", initResp["action"])
	}

	// 6. Broken/dangling XDG_CONFIG_HOME: `path` gracefully reports exists=false while `init` fails closed.
	missingTarget := filepath.Join(tmp, "missing_target")
	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(missingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", danglingLink+string(os.PathSeparator)+"..")

	code, out, errOut = runCLI(t, nil, "user-config", "path", "--json")
	if code != 0 {
		t.Fatalf("user-config path with dangling XDG failed: %s %s", out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &pathResp); err != nil {
		t.Fatal(err)
	}
	if pathResp["ok"] != true || pathResp["exists"] != false {
		t.Errorf("user-config path (dangling) = %v, want ok=true exists=false", pathResp)
	}

	code, out, _ = runCLI(t, nil, "user-config", "init", "--json")
	if code != 1 {
		t.Fatalf("expected user-config init with dangling XDG to fail closed, got code=%d out=%s", code, out)
	}
	if _, err := os.Lstat(missingTarget); !os.IsNotExist(err) {
		t.Errorf("dangling target %q was materialized by user-config init (err=%v)", missingTarget, err)
	}
}

func TestConfigAndUserConfigCLIFailClosedOnDanglingAndNonexistentDotDot(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink traversal tests require POSIX symlinks")
	}

	tmp := t.TempDir()
	home := t.TempDir()
	repo := t.TempDir()

	// Decoy repo config in <tmp>/.stewardkit.toml.
	if err := os.WriteFile(filepath.Join(tmp, config.ConfigFilename), []byte("[stewardkit]\nprofile = \"light\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Decoy user config under <tmp> so any lexical collapse of --home <tmp>/dangling_link/..
	// would wrongly read or overwrite <tmp>/.config/stewardkit/config.toml.
	decoyHomeUC, err := config.UserConfigPath(config.ResolveOptions{HomeDir: tmp})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(decoyHomeUC), 0o755); err != nil {
		t.Fatal(err)
	}
	decoyContent := "[stewardkit]\nprofile = \"light\"\n"
	if err := os.WriteFile(decoyHomeUC, []byte(decoyContent), 0o644); err != nil {
		t.Fatal(err)
	}

	missingTarget := filepath.Join(tmp, "missing_target")
	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(missingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	danglingDotDot := danglingLink + sep + ".."
	nonexistentDotDot := filepath.Join(tmp, "nonexistent") + sep + ".."

	// 1. `stewardkit config <tmp>/dangling_link/..` and `<tmp>/nonexistent/..` fail closed (exit 1)
	//    and do NOT load decoy <tmp>/.stewardkit.toml.
	for _, badRepo := range []string{danglingDotDot, nonexistentDotDot} {
		code, out, errOut := runCLI(t, nil, "config", badRepo, "--home", home, "--json")
		if code != 1 {
			t.Fatalf("config %q --json: exit code = %d, want 1 (stdout=%q stderr=%q)", badRepo, code, out, errOut)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil || payload["ok"] != false {
			t.Errorf("config %q --json: expected ok=false JSON error, got %q", badRepo, out)
		}

		code, _, errOut = runCLI(t, nil, "config", badRepo, "--home", home)
		if code != 1 || !strings.HasPrefix(errOut, "FAIL  config  ") {
			t.Errorf("config %q human: expected exit 1 FAIL line, got code=%d stderr=%q", badRepo, code, errOut)
		}
	}

	// 2. `--home <tmp>/dangling_link/..` and `--home <tmp>/nonexistent/..` fail closed across
	//    `config`, `user-config show`, `user-config init`, and `user-config path`.
	for _, badHome := range []string{danglingDotDot, nonexistentDotDot} {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"config", []string{"config", repo, "--home", badHome, "--json"}},
			{"user-config show", []string{"user-config", "show", "--home", badHome, "--json"}},
			{"user-config init", []string{"user-config", "init", "--home", badHome, "--force", "--json"}},
			{"user-config path", []string{"user-config", "path", "--home", badHome, "--json"}},
		} {
			code, out, errOut := runCLI(t, nil, tc.args...)
			if code != 1 {
				t.Fatalf("%s (--home %q): exit code = %d, want 1 (stdout=%q stderr=%q)", tc.name, badHome, code, out, errOut)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(out), &payload); err != nil || payload["ok"] != false {
				t.Errorf("%s (--home %q): expected ok=false JSON error, got %q", tc.name, badHome, out)
			}
		}
	}

	// Verify decoy user config was untouched and dangling target was never materialized.
	gotDecoy, err := os.ReadFile(decoyHomeUC)
	if err != nil || string(gotDecoy) != decoyContent {
		t.Errorf("decoy user config was unexpectedly modified: %q (err=%v)", string(gotDecoy), err)
	}
	if _, err := os.Lstat(missingTarget); !os.IsNotExist(err) {
		t.Errorf("dangling target %q was materialized (err=%v)", missingTarget, err)
	}
}

func TestSyncBackfillConfigAndUserConfigBackfillCLI(t *testing.T) {
	t.Parallel()

	// 1. Missing subcommand on user-config mentions backfill.
	code, _, errOut := runCLI(t, nil, "user-config")
	if code == 0 || !strings.Contains(errOut, "backfill") {
		t.Errorf("user-config missing subcommand: code=%d stderr=%q, want backfill listed", code, errOut)
	}

	// 2. user-config backfill fails cleanly when no user config exists.
	home := t.TempDir()
	code, out, _ := runCLI(t, nil, "user-config", "backfill", "--home", home, "--json")
	if code != 1 || !strings.Contains(out, "user-config init") {
		t.Errorf("user-config backfill (absent): code=%d out=%q", code, out)
	}

	// 3. user-config init emits [stewardkit.specialists] and honors --tailor-missing.
	initHome := t.TempDir()
	code, out, errOut = runCLI(t, nil, "user-config", "init", "--home", initHome, "--tailor-missing", "prompt", "--json")
	if code != 0 {
		t.Fatalf("user-config init --tailor-missing prompt failed (%d): %s %s", code, out, errOut)
	}
	code, showOut, errOut := runCLI(t, nil, "user-config", "show", "--home", initHome, "--json")
	if code != 0 {
		t.Fatalf("user-config show failed (%d): %s %s", code, showOut, errOut)
	}
	var showPayload map[string]any
	if err := json.Unmarshal([]byte(showOut), &showPayload); err != nil {
		t.Fatal(err)
	}
	ucMap := showPayload["config"].(map[string]any)
	gitMap, hasGit := ucMap["git"].(map[string]any)
	if !hasGit || gitMap["push_policy"] != config.DefaultGitPushPolicy {
		t.Errorf("unexpected user-config show git (fresh init must emit default push_policy): %+v", ucMap["git"])
	}
	specMap := ucMap["specialists"].(map[string]any)
	if specMap["tailor_missing"] != "prompt" || specMap["min_match_score"] != 5.0 || specMap["ttl_days"] != 30.0 || specMap["installed_stale_days"] != 90.0 {
		t.Errorf("unexpected user-config show specialists: %+v", specMap)
	}
	if _, hasStorage := specMap["storage"]; hasStorage {
		t.Errorf("user-config must never contain storage: %+v", specMap)
	}
	simpMap, hasSimp := ucMap["simplify"].(map[string]any)
	if !hasSimp || simpMap["auto_sweep"] != true || simpMap["dedup_prescreen"] != true || simpMap["min_lines"] != 8.0 || simpMap["test_min_lines"] != 15.0 || simpMap["min_tokens"] != 50.0 {
		t.Errorf("unexpected user-config show simplify: %+v", ucMap["simplify"])
	}
	// Fresh user-config init immediately passes user-config backfill as unchanged.
	code, freshBFOut, errOut := runCLI(t, nil, "user-config", "backfill", "--home", initHome, "--json")
	if code != 0 {
		t.Fatalf("user-config backfill on fresh init failed (%d): %s %s", code, freshBFOut, errOut)
	}
	var freshBFResp map[string]any
	if err := json.Unmarshal([]byte(freshBFOut), &freshBFResp); err != nil {
		t.Fatal(err)
	}
	if freshBFResp["ok"] != true || freshBFResp["action"] != "unchanged" {
		t.Errorf("fresh user-config init expected backfill action=unchanged, got %+v", freshBFResp)
	}

	// 4. user-config backfill --dry-run, real run, idempotent run, and human output.
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatal(err)
	}
	legacyUserTOML := "# user comment\n[stewardkit]\nprofile = \"standard\"\nrecommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n"
	if err := os.WriteFile(ucPath, []byte(legacyUserTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	code, dryOut, errOut := runCLI(t, nil, "user-config", "backfill", "--home", home, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("user-config backfill --dry-run failed (%d): %s %s", code, dryOut, errOut)
	}
	var bfResp map[string]any
	if err := json.Unmarshal([]byte(dryOut), &bfResp); err != nil {
		t.Fatal(err)
	}
	if bfResp["ok"] != true || bfResp["action"] != "would-update" || bfResp["dry_run"] != true {
		t.Errorf("unexpected dry-run JSON: %+v", bfResp)
	}
	if changes, ok := bfResp["changes"].([]any); !ok || len(changes) != 5 {
		t.Errorf("unexpected dry-run changes (want 5: catalog, git, bar, specialists, simplify): %+v", bfResp["changes"])
	}

	code, realOut, errOut := runCLI(t, nil, "user-config", "backfill", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config backfill failed (%d): %s %s", code, realOut, errOut)
	}
	if err := json.Unmarshal([]byte(realOut), &bfResp); err != nil {
		t.Fatal(err)
	}
	if bfResp["ok"] != true || bfResp["action"] != "updated" || bfResp["dry_run"] != false {
		t.Errorf("unexpected real backfill JSON: %+v", bfResp)
	}

	code, idemOut, errOut := runCLI(t, nil, "user-config", "backfill", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("user-config backfill (second) failed (%d): %s %s", code, idemOut, errOut)
	}
	if err := json.Unmarshal([]byte(idemOut), &bfResp); err != nil {
		t.Fatal(err)
	}
	if bfResp["action"] != "unchanged" {
		t.Errorf("second user-config backfill action = %v, want unchanged", bfResp["action"])
	}

	code, humanOut, errOut := runCLI(t, nil, "user-config", "backfill", "--home", home)
	if code != 0 || !strings.Contains(humanOut, "PASS") || !strings.Contains(humanOut, "unchanged") {
		t.Errorf("user-config backfill human output unexpected: code=%d out=%q err=%q", code, humanOut, errOut)
	}

	// 5. sync --backfill-config + --backfill-harnesses CLI + --check rejection + config --json provenance.
	repo := t.TempDir()
	legacyRepoTOML := "[stewardkit]\nprofile = \"standard\"\nharnesses = [\"antigravity\", \"claude\", \"codex\", \"copilot\", \"junie\"]\nrecommended_specialist_catalog = \"https://github.com/msitarzewski/agency-agents\"\n"
	if err := os.WriteFile(filepath.Join(repo, config.ConfigFilename), []byte(legacyRepoTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	code, _, _ = runCLI(t, nil, "sync", repo, "--check", "--backfill-config", "--json")
	if code != 1 {
		t.Errorf("sync --check --backfill-config: exit code = %d, want 1", code)
	}

	code, syncOut, errOut := runCLI(t, nil, "sync", repo, "--backfill-config", "--backfill-harnesses", "--json")
	if code != 0 {
		t.Fatalf("sync --backfill-config --backfill-harnesses failed (%d): %s %s", code, syncOut, errOut)
	}
	var syncResp map[string]any
	if err := json.Unmarshal([]byte(syncOut), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp["ok"] != true || syncResp["harnesses_backfill"] != "updated" || syncResp["config_backfill"] != "updated" {
		t.Errorf("unexpected sync backfill JSON: %+v", syncResp)
	}

	t.Run("CODE-1 config_backfill_changes JSON presence contract", func(t *testing.T) {
		// Second run with --backfill-config ("unchanged") MUST include "config_backfill_changes": [].
		code, unchangedOut, errOut := runCLI(t, nil, "sync", repo, "--backfill-config", "--json")
		if code != 0 {
			t.Fatalf("sync --backfill-config (unchanged) failed (%d): %s %s", code, unchangedOut, errOut)
		}
		var unchangedResp map[string]any
		if err := json.Unmarshal([]byte(unchangedOut), &unchangedResp); err != nil {
			t.Fatal(err)
		}
		if unchangedResp["config_backfill"] != "unchanged" {
			t.Errorf("config_backfill = %v, want unchanged", unchangedResp["config_backfill"])
		}
		rawChanges, hasChanges := unchangedResp["config_backfill_changes"]
		if !hasChanges {
			t.Fatalf("expected config_backfill_changes key present when config_backfill is unchanged: %s", unchangedOut)
		}
		changesSlice, isSlice := rawChanges.([]any)
		if !isSlice || len(changesSlice) != 0 {
			t.Errorf("config_backfill_changes = %#v, want empty JSON array []", rawChanges)
		}

		// Normal sync --json without --backfill-config MUST omit config_backfill_changes.
		code, plainOut, errOut := runCLI(t, nil, "sync", repo, "--json")
		if code != 0 {
			t.Fatalf("sync --json (no backfill) failed (%d): %s %s", code, plainOut, errOut)
		}
		var plainResp map[string]any
		if err := json.Unmarshal([]byte(plainOut), &plainResp); err != nil {
			t.Fatal(err)
		}
		if _, exists := plainResp["config_backfill_changes"]; exists {
			t.Errorf("normal sync --json must omit config_backfill_changes, got: %s", plainOut)
		}
		if _, exists := plainResp["config_backfill"]; exists {
			t.Errorf("normal sync --json must omit config_backfill, got: %s", plainOut)
		}
	})

	code, cfgOut, errOut := runCLI(t, nil, "config", repo, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("config --json failed (%d): %s %s", code, cfgOut, errOut)
	}
	var cfgResp struct {
		Config  config.ConfigDict `json:"config"`
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal([]byte(cfgOut), &cfgResp); err != nil {
		t.Fatal(err)
	}
	if cfgResp.Config.Specialists != config.DefaultSpecialistsConfig() {
		t.Errorf("config --json Specialists = %+v, want defaults", cfgResp.Config.Specialists)
	}
	if cfgResp.Config.Git.PushPolicy != config.DefaultGitPushPolicy || cfgResp.Sources["git.push_policy"] != "user" {
		t.Errorf("sync --backfill-config must not shadow user git.push_policy: got %q (%q), want %q (user)",
			cfgResp.Config.Git.PushPolicy, cfgResp.Sources["git.push_policy"], config.DefaultGitPushPolicy)
	}
	for _, key := range []string{
		"specialists.tailor_missing",
		"specialists.storage",
		"specialists.repo_dir",
		"specialists.min_match_score",
		"specialists.ttl_days",
		"specialists.installed_stale_days",
	} {
		if cfgResp.Sources[key] != "shared" {
			t.Errorf("config --json Sources[%q] = %q, want shared", key, cfgResp.Sources[key])
		}
	}

	// 6. Dangling --home fails closed on user-config backfill.
	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		dangling := filepath.Join(tmp, "dangling")
		if err := os.Symlink(filepath.Join(tmp, "missing"), dangling); err != nil {
			t.Fatal(err)
		}
		badHome := dangling + string(os.PathSeparator) + ".."
		code, badOut, _ := runCLI(t, nil, "user-config", "backfill", "--home", badHome, "--json")
		if code != 1 || !strings.Contains(badOut, `"ok": false`) {
			t.Errorf("user-config backfill --home dangling/..: code=%d out=%q", code, badOut)
		}
	}

	t.Run("wave4b_sync_strict_canonical", func(t *testing.T) {
		canonRepo := t.TempDir()
		writeFixtureFile(t, canonRepo, config.ConfigFilename, "[stewardkit]\nprofile = \"standard\"\nharnesses = [\"claude\", \"codex\"]\n")
		writeFixtureFile(t, canonRepo, "AGENTS.md", "# Repo Rules\n\n## Architecture Contract\n\nCanonical rules live here.\n")
		writeFixtureFile(t, canonRepo, "CLAUDE.md", "# Secondary Rules\n\n## Architecture Contract\n\nDuplicated canonical section.\n")

		// First sync writes managed blocks into both AGENTS.md and CLAUDE.md.
		code, initSyncOut, errOut := runCLI(t, nil, "sync", canonRepo, "--json")
		if code != 0 {
			t.Fatalf("initial sync failed (%d): %s %s", code, initSyncOut, errOut)
		}

		// Default sync --check surfaces canonical_rules WARN but exits 0.
		code, warnJSON, errOut := runCLI(t, nil, "sync", canonRepo, "--check", "--json")
		if code != 0 {
			t.Fatalf("sync --check default should exit 0 on canonical_rules WARN: code=%d out=%s err=%s", code, warnJSON, errOut)
		}
		var warnResp map[string]any
		if err := json.Unmarshal([]byte(warnJSON), &warnResp); err != nil {
			t.Fatal(err)
		}
		crWarn, ok := warnResp["canonical_rules"].(map[string]any)
		if !ok || crWarn["status"] != "WARN" || crWarn["ok"] != true {
			t.Errorf("sync --check canonical_rules = %+v, want status=WARN ok=true", warnResp["canonical_rules"])
		}

		// sync --check --strict-canonical fails closed with exit 1 and canonical_rules FAIL in JSON and text.
		code, failJSON, _ := runCLI(t, nil, "sync", canonRepo, "--check", "--strict-canonical", "--json")
		if code != 1 {
			t.Fatalf("sync --check --strict-canonical expected exit 1, got %d (%s)", code, failJSON)
		}
		var failResp map[string]any
		if err := json.Unmarshal([]byte(failJSON), &failResp); err != nil {
			t.Fatal(err)
		}
		crFail, ok := failResp["canonical_rules"].(map[string]any)
		if failResp["ok"] != false || !ok || crFail["status"] != "FAIL" || crFail["ok"] != false {
			t.Errorf("sync --check --strict-canonical JSON = %+v, want ok=false canonical_rules FAIL", failResp)
		}

		code, failHuman, _ := runCLI(t, nil, "sync", canonRepo, "--check", "--strict-canonical")
		if code != 1 || !strings.Contains(failHuman, "FAIL") || !strings.Contains(failHuman, "canonical_rules") || !strings.Contains(failHuman, "CLAUDE.md") {
			t.Errorf("sync --check --strict-canonical human output unexpected: code=%d out=%q", code, failHuman)
		}
	})
}

func TestCLISweepPrepSimplifyFlagsAndValidation(t *testing.T) {
	t.Parallel()
	tmp := makeTempDirResolved(t)
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, repo, "src/app.go", `package app

func orphanFunc(x int) int { return x + 1 }

func isEven(n int) bool {
	if n%2 == 0 {
		return true
	}
	return false
}
`)
	initGitFixture(t, repo, "main")
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "initial")
	runGitFixture(t, repo, "checkout", "-b", "feat/simplify-cli")
	writeFixtureFile(t, repo, "src/extra.go", `package app

func redundantCheck(x int) bool {
	if x > 10 {
		return true
	} else {
		return false
	}
}
`)
	runGitFixture(t, repo, "add", "-A")
	runGitFixture(t, repo, "commit", "-m", "add extra")

	// 1. Fail-closed flag combinations (read-only on shared repo; --no-skills avoids unnecessary routing work).
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"scope_without_simplify", []string{"sweep-prep", repo, "--scope", "src", "--no-skills", "--home", home, "--json"}, "--scope requires --simplify"},
		{"simplify_with_pre_commit", []string{"sweep-prep", repo, "--simplify", "--pre-commit", "--no-skills", "--home", home, "--json"}, "cannot combine --simplify with --pre-commit"},
		{"simplify_baseline_and_scope", []string{"sweep-prep", repo, "--simplify", "--baseline", "--scope", "src", "--no-skills", "--home", home, "--json"}, "cannot combine --baseline with --scope"},
		{"scope_with_prev_sha", []string{"sweep-prep", repo, "--simplify", "--scope", "src", "--prev-sha", "HEAD", "--no-skills", "--home", home, "--json"}, "cannot combine --scope with --prev-sha"},
		{"freeze_with_scope", []string{"sweep-prep", "--freeze", "--scope", "internal/cli", "--json"}, "cannot combine --freeze with --scope"},
		{"freeze_with_simplify_and_scope", []string{"sweep-prep", repo, "--freeze", "--simplify", "--scope", "src", "--no-skills", "--home", home, "--json"}, "cannot combine --freeze with --scope"},
		{"scope_traversal", []string{"sweep-prep", repo, "--simplify", "--scope", "../escape", "--skip-checks", "--no-skills", "--home", home, "--json"}, "parent traversal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, _ := runCLI(t, nil, tc.args...)
			if code != 1 || !strings.Contains(strings.ToLower(out), strings.ToLower(tc.wantErr)) {
				t.Errorf("%s: code=%d out=%q, want code=1 containing %q", tc.name, code, out, tc.wantErr)
			}
		})
	}

	// 2. All 3 valid --simplify modes succeed with --json and expected simplify_* keys (read-only parallel subtests).
	for _, tc := range []struct {
		name        string
		args        []string
		wantScope   string
		wantCheckin bool
	}{
		{"diff", []string{"sweep-prep", repo, "--simplify", "--skip-checks", "--no-skills", "--home", home, "--json"}, "diff", false},
		{"scope", []string{"sweep-prep", repo, "--simplify", "--scope", "src", "--skip-checks", "--no-skills", "--home", home, "--json"}, "paths", true},
		{"baseline", []string{"sweep-prep", repo, "--simplify", "--baseline", "--skip-checks", "--no-skills", "--home", home, "--json"}, "baseline", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := runCLI(t, nil, tc.args...)
			if code != 0 {
				t.Fatalf("%s failed (%d): out=%s err=%s", tc.name, code, out, errOut)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatalf("%s invalid JSON: %v\n%s", tc.name, err, out)
			}
			if payload["simplify_mode"] != true || payload["simplify_scope"] != tc.wantScope || payload["owner_checkin_required"] != tc.wantCheckin {
				t.Errorf("%s simplify metadata mismatch: mode=%v scope=%v checkin=%v", tc.name, payload["simplify_mode"], payload["simplify_scope"], payload["owner_checkin_required"])
			}
			if _, ok := payload["simplify_report"].(map[string]any); !ok {
				t.Errorf("%s missing simplify_report object: %s", tc.name, out)
			}
		})
	}

	// 3. Round 2 S3-R1-7: Rejected --scope containing secrets or URL userinfo never leaks raw credentials in JSON or text CLI errors.
	t.Run("rejected_scope_error_redacts_secrets_json_and_text", func(t *testing.T) {
		t.Parallel()
		secret := "ghp_" + strings.Repeat("Q1w2E3r4T5", 4)
		secretURL := "https://" + "alice:" + "mysecretpass" + "@db.internal/x"
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"json_token", []string{"sweep-prep", repo, "--simplify", "--scope", "missing_" + secret, "--skip-checks", "--no-skills", "--home", home, "--json"}},
			{"text_token", []string{"sweep-prep", repo, "--simplify", "--scope", "missing_" + secret, "--skip-checks", "--no-skills", "--home", home}},
			{"json_url_creds", []string{"sweep-prep", repo, "--simplify", "--scope", secretURL, "--skip-checks", "--no-skills", "--home", home, "--json"}},
			{"text_url_creds", []string{"sweep-prep", repo, "--simplify", "--scope", secretURL, "--skip-checks", "--no-skills", "--home", home}},
		} {
			code, out, errOut := runCLI(t, nil, tc.args...)
			if code == 0 {
				t.Fatalf("%s unexpectedly succeeded", tc.name)
			}
			combined := out + "\n" + errOut
			if strings.Contains(combined, secret) || strings.Contains(combined, "Q1w2E3r4T5") || strings.Contains(combined, "mysecretpass") {
				t.Errorf("%s leaked raw secret/credential in CLI error output: %q", tc.name, combined)
			}
		}
	})

	// 4. Wave 4B: --force-security-audit and --force-performance-audit work in both diff and baseline modes even when configured "off".
	t.Run("wave4b_force_security_and_performance_audit", func(t *testing.T) {
		t.Parallel()
		fTmp := makeTempDirResolved(t)
		fHome := filepath.Join(fTmp, "home")
		fRepo := filepath.Join(fTmp, "repo")
		if err := os.MkdirAll(fHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, fRepo, config.ConfigFilename, `[stewardkit]
profile = "light"

[stewardkit.bar]
security_audit_mode = "off"
performance_audit_mode = "off"
`)
		writeFixtureFile(t, fRepo, "notes.txt", "hello world\n")
		initGitFixture(t, fRepo, "main")
		runGitFixture(t, fRepo, "add", "-A")
		runGitFixture(t, fRepo, "commit", "-m", "initial")
		runGitFixture(t, fRepo, "checkout", "-b", "feat/force-audit-cli")
		writeFixtureFile(t, fRepo, "notes.txt", "hello world updated\n")
		runGitFixture(t, fRepo, "add", "-A")
		runGitFixture(t, fRepo, "commit", "-m", "update notes")

		// Without force flags, both audits stay disabled and not required.
		code, offOut, errOut := runCLI(t, nil, "sweep-prep", fRepo, "--skip-checks", "--no-skills", "--home", fHome, "--json")
		if code != 0 {
			t.Fatalf("sweep-prep off failed (%d): %s %s", code, offOut, errOut)
		}
		var offPayload map[string]any
		if err := json.Unmarshal([]byte(offOut), &offPayload); err != nil {
			t.Fatal(err)
		}
		if offPayload["security_audit_required"] != false || offPayload["performance_audit_required"] != false {
			t.Errorf("without force flags expected both audits not required, got sec=%v perf=%v",
				offPayload["security_audit_required"], offPayload["performance_audit_required"])
		}

		// With --force-security-audit and --force-performance-audit in diff mode, both become required.
		code, forceDiffOut, errOut := runCLI(t, nil,
			"sweep-prep", fRepo,
			"--skip-checks", "--no-skills",
			"--force-security-audit", "--force-performance-audit",
			"--home", fHome, "--json",
		)
		if code != 0 {
			t.Fatalf("sweep-prep force diff failed (%d): %s %s", code, forceDiffOut, errOut)
		}
		var forceDiff map[string]any
		if err := json.Unmarshal([]byte(forceDiffOut), &forceDiff); err != nil {
			t.Fatal(err)
		}
		if forceDiff["security_audit_required"] != true || forceDiff["performance_audit_required"] != true {
			t.Errorf("diff sweep-prep with force flags expected both required=true, got sec=%v perf=%v",
				forceDiff["security_audit_required"], forceDiff["performance_audit_required"])
		}

		// With --baseline + force flags, both baseline report and chunks require both audits.
		code, forceBaseOut, errOut := runCLI(t, nil,
			"sweep-prep", fRepo,
			"--baseline", "--skip-checks", "--no-skills",
			"--force-security-audit", "--force-performance-audit",
			"--home", fHome, "--json",
		)
		if code != 0 {
			t.Fatalf("sweep-prep force baseline failed (%d): %s %s", code, forceBaseOut, errOut)
		}
		var forceBase map[string]any
		if err := json.Unmarshal([]byte(forceBaseOut), &forceBase); err != nil {
			t.Fatal(err)
		}
		if forceBase["security_audit_required"] != true || forceBase["performance_audit_required"] != true {
			t.Errorf("baseline sweep-prep with force flags expected both required=true, got sec=%v perf=%v",
				forceBase["security_audit_required"], forceBase["performance_audit_required"])
		}
	})
}
