package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/cli"
	"github.com/mitchell-abbott/stewardkit/internal/config"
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

func findRepoRootForParity(t *testing.T) string {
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

func runPythonCLI(t *testing.T, pyBin string, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(pyBin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("failed executing %s %v: %v", pyBin, args, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

func sanitizedEnvWithoutXDG(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch key {
		case "XDG_CONFIG_HOME", "XDG_STATE_HOME", "APPDATA", "LOCALAPPDATA":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func assertJSONParity(t *testing.T, label, goJSON, pyJSON string) {
	t.Helper()
	var goVal, pyVal any
	if err := json.Unmarshal([]byte(goJSON), &goVal); err != nil {
		t.Fatalf("[%s] invalid Go JSON: %v\n%s", label, err, goJSON)
	}
	if err := json.Unmarshal([]byte(pyJSON), &pyVal); err != nil {
		t.Fatalf("[%s] invalid Python JSON: %v\n%s", label, err, pyJSON)
	}
	if !reflect.DeepEqual(goVal, pyVal) {
		t.Errorf("[%s] JSON parity mismatch!\n--- Go ---\n%s\n--- Python ---\n%s", label, goJSON, pyJSON)
	}
}

func TestGoVsPythonGoldenParity(t *testing.T) {
	repoRoot := findRepoRootForParity(t)
	pyBin := filepath.Join(repoRoot, ".venv", "bin", "stewardkit")
	if _, err := os.Stat(pyBin); err != nil {
		t.Skipf("skipping Go-vs-Python golden parity test: %s not found", pyBin)
	}

	// Isolate XDG/APPDATA env vars for both Go and Python subprocesses.
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	pyEnv := sanitizedEnvWithoutXDG(t)

	// 1. --version exact stdout parity
	goCode, goVer, _ := runCLI(t, nil, "--version")
	pyCode, pyVer, _ := runPythonCLI(t, pyBin, pyEnv, "--version")
	if goCode != pyCode || goVer != pyVer {
		t.Errorf("--version mismatch: Go=(%d, %q) Python=(%d, %q)", goCode, goVer, pyCode, pyVer)
	}

	// Shared sandbox fixtures
	homeGo := t.TempDir()
	homePy := t.TempDir()
	globalDir := t.TempDir()
	excludedDir := t.TempDir()
	projectDir := t.TempDir()

	// 2. user-config path & show (before init)
	goCode, goOut, _ := runCLI(t, nil, "user-config", "path", "--home", homeGo, "--json")
	pyCode, pyOut, _ := runPythonCLI(t, pyBin, pyEnv, "user-config", "path", "--home", homeGo, "--json")
	if goCode != pyCode {
		t.Fatalf("user-config path absent exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "user-config path (absent)", goOut, pyOut)

	goCode, goOut, _ = runCLI(t, nil, "user-config", "show", "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "user-config", "show", "--home", homeGo, "--json")
	if goCode != pyCode {
		t.Fatalf("user-config show absent exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "user-config show (absent)", goOut, pyOut)

	// 3. user-config init via Go in homeGo, via Python in homePy -> compare generated TOML & show JSON!
	initArgs := func(h string) []string {
		return []string{
			"user-config", "init",
			"--home", h,
			"--profile", "light",
			"--orchestration-mode", "single-agent",
			"--require-specialist-skills",
			"--delivery-mode", "direct-merge",
			"--timezone", "America/New_York",
			"--clock-format", "24h",
			"--min-free-disk-gb", "7.5",
			"--state-mode", "external",
			"--exclude-path", excludedDir,
			"--exclude-path", "~/ignored-scratch",
			"--json",
		}
	}
	goCode, goInitOut, goErr := runCLI(t, nil, initArgs(homeGo)...)
	pyCode, pyInitOut, pyErr := runPythonCLI(t, pyBin, pyEnv, initArgs(homePy)...)
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("user-config init failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goInitOut, goErr, pyCode, pyInitOut, pyErr)
	}

	// Verify TOML files emitted by Go and Python are byte-for-byte identical!
	goTOMLPath, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: homeGo})
	pyTOMLPath, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: homePy})
	goTOML, err := os.ReadFile(goTOMLPath)
	if err != nil {
		t.Fatal(err)
	}
	pyTOML, err := os.ReadFile(pyTOMLPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(goTOML) != string(pyTOML) {
		t.Errorf("user-config init TOML mismatch!\n--- Go ---\n%s\n--- Python ---\n%s", string(goTOML), string(pyTOML))
	}

	// Verify user-config show & path JSON parity on the SAME homeGo directory
	goCode, goOut, _ = runCLI(t, nil, "user-config", "path", "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "user-config", "path", "--home", homeGo, "--json")
	if goCode != pyCode {
		t.Fatalf("user-config path present exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "user-config path (present)", goOut, pyOut)

	goCode, goOut, _ = runCLI(t, nil, "user-config", "show", "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "user-config", "show", "--home", homeGo, "--json")
	if goCode != pyCode {
		t.Fatalf("user-config show present exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "user-config show (present)", goOut, pyOut)

	// 4. Global Mode config --json parity (with external state dir)
	goCode, goOut, _ = runCLI(t, nil, "config", globalDir, "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "config", globalDir, "--home", homeGo, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("global mode config exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "config Global Mode", goOut, pyOut)

	// 5. Excluded Mode config --json parity
	goCode, goOut, _ = runCLI(t, nil, "config", excludedDir, "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "config", excludedDir, "--home", homeGo, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("excluded mode config exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "config Excluded Mode", goOut, pyOut)

	// 6. Project Mode config --json parity (shared + user fallback + local override)
	projTOML := `
[stewardkit]
profile = "strict"
harnesses = ["claude", "codex"]

[stewardkit.git]
default_branch = "develop"
merge_strategy = "squash"

[stewardkit.docs]
intent = "docs/decisions"
findings = ""
`
	localTOML := `
[stewardkit.docs]
timezone = "UTC"

[stewardkit.hygiene]
allow_overnight_loops = true
`
	if err := os.WriteFile(filepath.Join(projectDir, config.ConfigFilename), []byte(projTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, config.LocalConfigFilename), []byte(localTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	goCode, goOut, _ = runCLI(t, nil, "config", projectDir, "--home", homeGo, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "config", projectDir, "--home", homeGo, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("project mode config exit mismatch: Go=%d Python=%d\nGo=%s\nPy=%s", goCode, pyCode, goOut, pyOut)
	}
	// Note: projectDir has no synced harness files yet, so Python's sync_drift may report missing
	// files if harnesses exist; in Python `sync_repo(check=True)` checks configured harnesses.
	// Normalize sync_drift/warnings only when comparing synthetic repo without harness files,
	// and assert exact parity on the real dogfooded stewardkit repo right below!
	var goProj, pyProj map[string]any
	if err := json.Unmarshal([]byte(goOut), &goProj); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(pyOut), &pyProj); err != nil {
		t.Fatal(err)
	}
	delete(goProj, "sync_drift")
	delete(pyProj, "sync_drift")
	delete(goProj, "warnings")
	delete(pyProj, "warnings")
	if !reflect.DeepEqual(goProj, pyProj) {
		t.Errorf("[config Project Mode] JSON parity mismatch!\n--- Go ---\n%s\n--- Python ---\n%s", goOut, pyOut)
	}

	// 7. Full exact parity (including sync_drift and warnings!) on the real stewardkit repository
	cleanHome := t.TempDir()
	goCode, goOut, _ = runCLI(t, nil, "config", repoRoot, "--home", cleanHome, "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "config", repoRoot, "--home", cleanHome, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("dogfood repo config exit mismatch: Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "config Project Mode (dogfood repo)", goOut, pyOut)
}
