package cli_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func collectFileTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	tree := make(map[string][]byte)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		data, ferr := os.ReadFile(p)
		if ferr != nil {
			return ferr
		}
		tree[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("collectFileTree(%q) failed: %v", root, err)
	}
	return tree
}

func assertFileTreesEqual(t *testing.T, label, goDir, pyDir string) {
	t.Helper()
	goTree := collectFileTree(t, goDir)
	pyTree := collectFileTree(t, pyDir)

	var goKeys, pyKeys []string
	for k := range goTree {
		goKeys = append(goKeys, k)
	}
	for k := range pyTree {
		pyKeys = append(pyKeys, k)
	}
	sort.Strings(goKeys)
	sort.Strings(pyKeys)

	if !reflect.DeepEqual(goKeys, pyKeys) {
		t.Fatalf("[%s] file list mismatch!\nGo:     %v\nPython: %v", label, goKeys, pyKeys)
	}
	for _, k := range goKeys {
		if !bytes.Equal(goTree[k], pyTree[k]) {
			t.Errorf("[%s] file %q byte mismatch!\n--- Go ---\n%s\n--- Python ---\n%s", label, k, string(goTree[k]), string(pyTree[k]))
		}
	}
}

func normalizeJSONPaths(raw string, from, to string) string {
	// Normalize both raw and JSON-escaped backslash paths (for Windows parity).
	out := strings.ReplaceAll(raw, from, to)
	escapedFrom := strings.ReplaceAll(from, `\`, `\\`)
	escapedTo := strings.ReplaceAll(to, `\`, `\\`)
	return strings.ReplaceAll(out, escapedFrom, escapedTo)
}

func TestPR2CLICommandsHumanJSONErrorsAndSanitization(t *testing.T) {
	t.Parallel()

	// 1. init (human + JSON + --detect + conflicts + errors)
	repo := t.TempDir()
	code, out, errOut := runCLI(t, nil,
		"init", repo,
		"--profile", "standard",
		"--harnesses", "antigravity,claude",
		"--harnesses", "copilot",
		"--scaffold-docs",
		"--update-gitignore",
		"--update-gitattributes",
		"--scaffold-ci",
		"--no-security-audit",
		"--no-performance-audit",
		"--json",
	)
	if code != 0 {
		t.Fatalf("init --json failed (code=%d): stdout=%s stderr=%s", code, out, errOut)
	}
	var initResp map[string]any
	if err := json.Unmarshal([]byte(out), &initResp); err != nil {
		t.Fatalf("invalid init JSON: %v\n%s", err, out)
	}
	if initResp["ok"] != true || initResp["profile"] != "standard" {
		t.Errorf("unexpected init JSON: %v", initResp)
	}
	if initResp["gitignore_status"] != "created" || initResp["gitattributes_status"] != "created" {
		t.Errorf("unexpected gitignore/gitattributes status: %v", initResp)
	}

	// Second init without --force fails with exit code 1
	code, out, _ = runCLI(t, nil, "init", repo, "--json")
	if code != 1 {
		t.Fatalf("second init without --force expected exit code 1, got %d (%s)", code, out)
	}
	var errResp map[string]any
	if err := json.Unmarshal([]byte(out), &errResp); err != nil || errResp["ok"] != false {
		t.Errorf("expected JSON ok=false error, got %q", out)
	}

	// --detect conflicts with mutating flags
	code, _, errOut = runCLI(t, nil, "init", repo, "--detect", "--team", "--force")
	if code != 1 || !strings.Contains(errOut, "cannot combine --detect") {
		t.Errorf("expected --detect conflict error, got code=%d stderr=%q", code, errOut)
	}

	// --home requires --detect
	code, _, errOut = runCLI(t, nil, "init", repo, "--home", t.TempDir())
	if code != 1 || !strings.Contains(errOut, "--home requires --detect") {
		t.Errorf("expected --home requires --detect error, got code=%d stderr=%q", code, errOut)
	}

	// --detect human & JSON output
	home := t.TempDir()
	code, detHuman, errOut := runCLI(t, nil, "init", repo, "--detect", "--home", home)
	if code != 0 || !strings.Contains(detHuman, "recommended") {
		t.Errorf("init --detect human failed: code=%d out=%q err=%q", code, detHuman, errOut)
	}

	// 2. sync (human + JSON + --check drift exit 1 + --backfill-harnesses)
	code, syncOut, errOut := runCLI(t, nil, "sync", repo, "--check", "--json")
	if code != 0 {
		t.Fatalf("sync --check on clean repo failed (code=%d): %s %s", code, syncOut, errOut)
	}
	// Drift AGENTS.md -> sync --check exits 1
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("# Drifted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, driftHuman, _ := runCLI(t, nil, "sync", repo, "--check")
	if code != 1 || !strings.Contains(driftHuman, "FAIL") || !strings.Contains(driftHuman, "drift") {
		t.Errorf("sync --check human on drifted repo: code=%d out=%q", code, driftHuman)
	}
	// Fix drift
	code, fixHuman, errOut := runCLI(t, nil, "sync", repo)
	if code != 0 || !strings.Contains(fixHuman, "PASS") || !strings.Contains(fixHuman, "updated") {
		t.Errorf("sync fix human: code=%d out=%q err=%q", code, fixHuman, errOut)
	}

	// 3. scaffold-ci (human + JSON + --with-check-bar --with-sync-nits --force)
	code, sciOut, errOut := runCLI(t, nil, "scaffold-ci", repo, "--with-check-bar", "--with-sync-nits", "--force")
	if code != 0 || !strings.Contains(sciOut, "stewardkit-ci.yml") || !strings.Contains(sciOut, "stewardkit-sync-nits.yml") {
		t.Errorf("scaffold-ci human failed: code=%d out=%q err=%q", code, sciOut, errOut)
	}
	// Invalid base branch fails with exit code 1
	code, _, errOut = runCLI(t, nil, "scaffold-ci", repo, "--base-branch", "bad branch;rm")
	if code != 1 || !strings.HasPrefix(errOut, "FAIL  scaffold-ci  ") {
		t.Errorf("expected FAIL scaffold-ci for invalid branch, got code=%d stderr=%q", code, errOut)
	}

	// 4. install-global (human + JSON + embedded copy + uninstall + conflict error)
	igHome := t.TempDir()
	code, igOut, errOut := runCLI(t, nil, "install-global", "--mode", "copy", "--harnesses", "antigravity,claude", "--home", igHome)
	if code != 0 || !strings.Contains(igOut, "antigravity:copy") || !strings.Contains(igOut, "claude:copy") {
		t.Errorf("install-global human failed: code=%d out=%q err=%q", code, igOut, errOut)
	}
	code, igUnOut, errOut := runCLI(t, nil, "install-global", "--uninstall", "--home", igHome, "--json")
	if code != 0 {
		t.Fatalf("install-global --uninstall failed (code=%d): %s %s", code, igUnOut, errOut)
	}
	code, _, errOut = runCLI(t, nil, "install-global", "--all", "--harnesses", "claude", "--home", igHome)
	if code != 1 || !strings.Contains(errOut, "cannot combine --all with --harnesses") {
		t.Errorf("expected conflict error, got code=%d stderr=%q", code, errOut)
	}

	// 5. Terminal sanitization on human output (ANSI/OSC/BiDi stripped) while --json stays raw
	evilDirName := "proj \x1b[31mRED\x1b[0m \u202ebox"
	wantRaw := "\x1b[31m"
	if runtime.GOOS == "windows" {
		evilDirName = "proj \u009b2J\u202ebox"
		wantRaw = "\u009b2J"
	}
	evilRepo := filepath.Join(t.TempDir(), evilDirName)
	if err := os.MkdirAll(evilRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	code, detSanHuman, errOut := runCLI(t, nil, "init", evilRepo, "--detect", "--home", home)
	if code != 0 {
		t.Fatalf("init --detect on evil repo human failed (code=%d): %s", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(detSanHuman, forbidden) {
			t.Errorf("init --detect human leaked forbidden control sequence %q: %q", forbidden, detSanHuman)
		}
	}
	code, detRawJSON, errOut := runCLI(t, nil, "init", evilRepo, "--detect", "--home", home, "--json")
	if code != 0 {
		t.Fatalf("init --detect on evil repo JSON failed (code=%d): %s", code, errOut)
	}
	var detPayload map[string]any
	if err := json.Unmarshal([]byte(detRawJSON), &detPayload); err != nil {
		t.Fatal(err)
	}
	if repoStr, _ := detPayload["repo"].(string); !strings.Contains(repoStr, wantRaw) {
		t.Errorf("init --detect --json should preserve raw path token %q, got %q", wantRaw, repoStr)
	}
}

func TestPR2GoVsPythonGoldenParity(t *testing.T) {
	repoRoot := findRepoRootForParity(t)
	pyBin := filepath.Join(repoRoot, ".venv", "bin", "stewardkit")
	if _, err := os.Stat(pyBin); err != nil {
		t.Skipf("skipping PR 2 Go-vs-Python golden parity test: %s not found", pyBin)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HERMES_HOME", "")
	t.Setenv("STEWARDKIT_ROOT", "")
	pyEnv := sanitizedEnvWithoutXDG(t)

	// -------------------------------------------------------------------------
	// 1. `sync --check --json` on real dogfooded stewardkit repo AND drifted repo
	// -------------------------------------------------------------------------
	goCode, goOut, goErr := runCLI(t, nil, "sync", repoRoot, "--check", "--json")
	pyCode, pyOut, pyErr := runPythonCLI(t, pyBin, pyEnv, "sync", repoRoot, "--check", "--json")
	if goCode != pyCode {
		t.Fatalf("[sync --check dogfood] exit code mismatch: Go=%d (%s %s) Python=%d (%s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	assertJSONParity(t, "sync --check --json (dogfood repo)", goOut, pyOut)

	driftedRepo := t.TempDir()
	if _, err := os.Stat(driftedRepo); err != nil {
		t.Fatal(err)
	}
	// Initialize cleanly with Go first, then drift AGENTS.md and remove CLAUDE.md
	initCode, _, initErr := runCLI(t, nil, "init", driftedRepo, "--harnesses", "antigravity,claude,copilot", "--json")
	if initCode != 0 {
		t.Fatalf("failed setting up driftedRepo: %s", initErr)
	}
	if err := os.WriteFile(filepath.Join(driftedRepo, "AGENTS.md"), []byte("# Modified manually\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(driftedRepo, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	goCode, goOut, _ = runCLI(t, nil, "sync", driftedRepo, "--check", "--json")
	pyCode, pyOut, _ = runPythonCLI(t, pyBin, pyEnv, "sync", driftedRepo, "--check", "--json")
	if goCode != 1 || pyCode != 1 {
		t.Fatalf("[sync --check drifted] expected both exit 1, got Go=%d Python=%d", goCode, pyCode)
	}
	assertJSONParity(t, "sync --check --json (drifted synthetic repo)", goOut, pyOut)

	// -------------------------------------------------------------------------
	// 2. `init --detect --json` on a synthetic polyglot repo
	// -------------------------------------------------------------------------
	polyRepo := t.TempDir()
	detectHome := t.TempDir()
	for _, f := range []struct {
		rel  string
		body string
	}{
		{"README.md", "# Polyglot App\n"},
		{"AGENTS.md", "# Existing Rules\n"},
		{".github/CODEOWNERS", "* @alice @bob\n"},
		{".github/workflows/ci.yml", "name: CI\n"},
		{"tests/test_app.py", "def test_ok():\n    assert True\n"},
		{"pkg/math_test.go", "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n"},
		{"web/app.test.ts", "test('works', () => {});\n"},
		{"infra/main.tf", "resource \"null_resource\" \"x\" {}\n"},
	} {
		full := filepath.Join(polyRepo, filepath.FromSlash(f.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(f.body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Put one installed harness marker in detectHome
	if err := os.MkdirAll(filepath.Join(detectHome, ".claude", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	goCode, goOut, goErr = runCLI(t, nil, "init", polyRepo, "--detect", "--home", detectHome, "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "init", polyRepo, "--detect", "--home", detectHome, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("[init --detect] failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	assertJSONParity(t, "init --detect --json (polyglot repo)", goOut, pyOut)

	// -------------------------------------------------------------------------
	// 3. `init --profile standard --team --update-gitattributes --scaffold-ci --json`
	// -------------------------------------------------------------------------
	initGoDir := t.TempDir()
	initPyDir := t.TempDir()
	goCode, goOut, goErr = runCLI(t, nil,
		"init", initGoDir,
		"--profile", "standard",
		"--team",
		"--scaffold-docs",
		"--update-gitignore",
		"--update-gitattributes",
		"--scaffold-ci",
		"--json",
	)
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv,
		"init", initPyDir,
		"--profile", "standard",
		"--team",
		"--scaffold-docs",
		"--update-gitignore",
		"--update-gitattributes",
		"--scaffold-ci",
		"--json",
	)
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("[init --team] failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	// Resolve real paths for normalization (e.g. /var -> /private/var on macOS)
	realInitGo, _ := filepath.EvalSymlinks(initGoDir)
	realInitPy, _ := filepath.EvalSymlinks(initPyDir)
	assertJSONParity(
		t,
		"init --profile standard --team --update-gitattributes --scaffold-ci --json",
		normalizeJSONPaths(goOut, realInitGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realInitPy, "<REPO>"),
	)
	assertFileTreesEqual(t, "init --team generated file tree", initGoDir, initPyDir)

	// -------------------------------------------------------------------------
	// 4. `scaffold-ci --json` (default + --with-check-bar --with-sync-nits --force)
	// -------------------------------------------------------------------------
	sciGoDir := t.TempDir()
	sciPyDir := t.TempDir()
	cfgTOML := "[stewardkit]\nprofile = \"strict\"\n\n[stewardkit.git]\ndefault_branch = \"main\"\n\n[stewardkit.docs]\nnits_dir = \"docs/nits\"\n"
	for _, d := range []string{sciGoDir, sciPyDir} {
		if err := os.WriteFile(filepath.Join(d, config.ConfigFilename), []byte(cfgTOML), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	goCode, goOut, goErr = runCLI(t, nil, "scaffold-ci", sciGoDir, "--with-check-bar", "--with-sync-nits", "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "scaffold-ci", sciPyDir, "--with-check-bar", "--with-sync-nits", "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("[scaffold-ci] failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	realSciGo, _ := filepath.EvalSymlinks(sciGoDir)
	realSciPy, _ := filepath.EvalSymlinks(sciPyDir)
	assertJSONParity(
		t,
		"scaffold-ci --json",
		normalizeJSONPaths(goOut, realSciGo, "<REPO>"),
		normalizeJSONPaths(pyOut, realSciPy, "<REPO>"),
	)
	assertFileTreesEqual(t, "scaffold-ci workflow files", sciGoDir, sciPyDir)

	// -------------------------------------------------------------------------
	// 5. `install-global --mode copy --harnesses antigravity,claude,copilot --home <tmp> --json`
	// -------------------------------------------------------------------------
	igGoDiskHome := t.TempDir()
	igGoEmbHome := t.TempDir()
	igPyHome := t.TempDir()

	// 5a. With explicit --kit-root <repoRoot>: 100% exact JSON AND byte-for-byte file-tree parity!
	goCode, goDiskOut, goErr := runCLI(t, nil,
		"install-global", "--mode", "copy",
		"--kit-root", repoRoot,
		"--harnesses", "antigravity,claude,copilot",
		"--home", igGoDiskHome,
		"--json",
	)
	pyCode, pyIGOut, pyErr := runPythonCLI(t, pyBin, pyEnv,
		"install-global", "--mode", "copy",
		"--kit-root", repoRoot,
		"--harnesses", "antigravity,claude,copilot",
		"--home", igPyHome,
		"--json",
	)
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("[install-global disk] failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goDiskOut, goErr, pyCode, pyIGOut, pyErr)
	}
	realIGGoDisk, _ := filepath.EvalSymlinks(igGoDiskHome)
	realIGPy, _ := filepath.EvalSymlinks(igPyHome)
	assertJSONParity(
		t,
		"install-global --mode copy --kit-root --json",
		normalizeJSONPaths(goDiskOut, realIGGoDisk, "<HOME>"),
		normalizeJSONPaths(pyIGOut, realIGPy, "<HOME>"),
	)
	assertFileTreesEqual(t, "install-global --mode copy (--kit-root) file tree", igGoDiskHome, igPyHome)

	// 5b. Without --kit-root (Go embedded stewardkit.KitAssets!): exact byte-for-byte file-tree parity
	//     and exact harness/action/path JSON parity!
	goCode, goEmbOut, goErr := runCLI(t, nil,
		"install-global", "--mode", "copy",
		"--harnesses", "antigravity,claude,copilot",
		"--home", igGoEmbHome,
		"--json",
	)
	if goCode != 0 {
		t.Fatalf("[install-global embedded] failed: Go=(%d %s %s)", goCode, goEmbOut, goErr)
	}
	assertFileTreesEqual(t, "install-global --mode copy (embedded KitAssets) file tree", igGoEmbHome, igPyHome)

	// Verify embedded JSON envelope matches Python on ok, mode, dry_run, uninstall, harness, action, path
	var goEmbJSON, pyIGJSON map[string]any
	if err := json.Unmarshal([]byte(normalizeJSONPaths(goEmbOut, func() string { p, _ := filepath.EvalSymlinks(igGoEmbHome); return p }(), "<HOME>")), &goEmbJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(normalizeJSONPaths(pyIGOut, realIGPy, "<HOME>")), &pyIGJSON); err != nil {
		t.Fatal(err)
	}
	for _, acts := range [][]any{goEmbJSON["actions"].([]any), pyIGJSON["actions"].([]any)} {
		for _, item := range acts {
			delete(item.(map[string]any), "detail")
		}
	}
	if !reflect.DeepEqual(goEmbJSON, pyIGJSON) {
		t.Errorf("[install-global embedded] JSON structure mismatch:\nGo: %v\nPy: %v", goEmbJSON, pyIGJSON)
	}

	// -------------------------------------------------------------------------
	// 6. `config --json` on a drifted repo (live sync_drift & warnings exact parity!)
	// -------------------------------------------------------------------------
	cleanHome := t.TempDir()
	goCode, goOut, goErr = runCLI(t, nil, "config", driftedRepo, "--home", cleanHome, "--json")
	pyCode, pyOut, pyErr = runPythonCLI(t, pyBin, pyEnv, "config", driftedRepo, "--home", cleanHome, "--json")
	if goCode != 0 || pyCode != 0 {
		t.Fatalf("[config drifted] failed: Go=(%d %s %s) Py=(%d %s %s)", goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	assertJSONParity(t, "config --json (drifted repo with live sync_drift)", goOut, pyOut)
}
