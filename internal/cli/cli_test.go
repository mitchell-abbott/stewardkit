package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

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

func TestUserConfigInitRejectsEmptyFlags(t *testing.T) {
	t.Parallel()

	emptyFlags := []string{
		"--profile",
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
