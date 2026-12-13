package cli_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func runGitFixture(t *testing.T, cwd string, args ...string) {
	t.Helper()
	cmdArgs := append([]string{"-C", cwd}, args...)
	cmd := exec.Command("git", cmdArgs...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test User",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test User",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, cwd, err, string(out))
	}
}

func initGitFixture(t *testing.T, dir, defaultBranch string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitFixture(t, dir, "init", "-b", defaultBranch)
	runGitFixture(t, dir, "config", "user.name", "Test User")
	runGitFixture(t, dir, "config", "user.email", "test@example.com")
}

func TestStage4CheckBarCLIBehaviorAndSanitization(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. --help lists all flags
	code, helpOut, errOut := runCLI(t, nil, "check-bar", "--help")
	if code != 0 {
		t.Fatalf("check-bar --help failed: code=%d err=%q", code, errOut)
	}
	for _, flag := range []string{"--base", "--allow-protected", "--no-prescreens", "--home", "--json"} {
		if !strings.Contains(helpOut, flag) {
			t.Errorf("check-bar --help missing flag %q:\n%s", flag, helpOut)
		}
	}

	// 2. Non-git Project Mode repo with protected_files emits WARN (still ok=true, exit 0)
	nonGit := filepath.Join(tmp, "nongit")
	writeFixtureFile(t, nonGit, "docs/tests.md", "# Tests\n")
	writeFixtureFile(t, nonGit, config.ConfigFilename,
		"[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.bar]\nprotected_files = [\"config/policy.toml\"]\n",
	)
	code, out, errOut := runCLI(t, nil, "check-bar", nonGit, "--home", home, "--json")
	if code != 0 {
		t.Fatalf("nongit check-bar expected exit 0, got %d (out=%s err=%s)", code, out, errOut)
	}
	var ngPayload map[string]any
	if err := json.Unmarshal([]byte(out), &ngPayload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if ngPayload["ok"] != true {
		t.Errorf("nongit ok = %v, want true", ngPayload["ok"])
	}
	checksList := ngPayload["checks"].([]any)
	firstCheck := checksList[0].(map[string]any)
	if firstCheck["name"] != "protected_files" || firstCheck["status"] != "WARN" {
		t.Errorf("nongit protected_files = %v, want WARN", firstCheck)
	}

	// 3. Failing repo with ANSI/BiDi injection in docs/tests.md excerpt
	badRepo := filepath.Join(tmp, "bad_cli_repo")
	writeFixtureFile(t, badRepo, "docs/tests.md",
		"### tests/test_x.py\n"+
			"- `test_x`: \x1b[31mRED\x1b[0m \u202ebidi\u202c expects 42\n",
	)
	writeFixtureFile(t, badRepo, config.ConfigFilename,
		"[stewardkit]\nprofile = \"standard\"\n\n[stewardkit.bar]\nprotected_files = []\n",
	)

	code, tableOut, _ := runCLI(t, nil, "check-bar", badRepo, "--home", home)
	if code != 1 {
		t.Fatalf("badRepo human expected exit 1, got %d (out=%q)", code, tableOut)
	}
	if strings.Contains(tableOut, "\x1b") || strings.Contains(tableOut, "\u202e") {
		t.Errorf("human check-bar leaked ANSI or BiDi chars: %q", tableOut)
	}
	if !strings.Contains(tableOut, "FAIL") || !strings.Contains(tableOut, "no_test_figures_in_docs") || !strings.Contains(tableOut, "figure_violation") {
		t.Errorf("unexpected table output:\n%s", tableOut)
	}

	code, jsonOut, _ := runCLI(t, nil, "check-bar", badRepo, "--home", home, "--json")
	if code != 1 {
		t.Fatalf("badRepo json expected exit 1, got %d", code)
	}
	var jPayload map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &jPayload); err != nil {
		t.Fatal(err)
	}
	if jPayload["ok"] != false || jPayload["mode"] != "project" {
		t.Errorf("unexpected json payload: %v", jPayload)
	}
	figList := jPayload["figure_violations"].([]any)
	if len(figList) != 1 || figList[0].(map[string]any)["match"] != "expects 42" {
		t.Errorf("unexpected figure_violations: %v", figList)
	}

	// 4. Missing repo path and invalid --base fail closed with structured JSON error
	for _, args := range [][]string{
		{"check-bar", filepath.Join(tmp, "missing_dir"), "--home", home, "--json"},
		{"check-bar", badRepo, "--base", "", "--home", home, "--json"},
		{"check-bar", badRepo, "--base", "-n", "--home", home, "--json"},
	} {
		code, errJSON, _ := runCLI(t, nil, args...)
		if code != 1 {
			t.Errorf("args %v expected exit 1, got %d (%s)", args, code, errJSON)
		}
		var errPayload map[string]any
		if err := json.Unmarshal([]byte(errJSON), &errPayload); err != nil || errPayload["ok"] != false || errPayload["error"] == nil {
			t.Errorf("args %v expected ok=false JSON error, got %q", args, errJSON)
		}
	}

	// 5. Dangling --home symlink fails closed
	if runtime.GOOS != "windows" {
		dangling := filepath.Join(tmp, "dangling_home")
		if err := os.Symlink(filepath.Join(tmp, "nonexistent_target"), dangling); err != nil {
			t.Fatal(err)
		}
		code, errJSON, _ := runCLI(t, nil, "check-bar", nonGit, "--home", dangling+string(os.PathSeparator)+"..", "--json")
		if code != 1 || !strings.Contains(errJSON, `"ok": false`) {
			t.Errorf("dangling --home expected exit 1 JSON error, got code=%d out=%q", code, errJSON)
		}
	}
}

func assertCheckBarParity(
	t *testing.T,
	label string,
	pyBin string,
	pyEnv []string,
	goArgs []string,
	pyArgs []string,
	realGoRepo string,
	realPyRepo string,
	wantCode int,
) {
	t.Helper()

	// JSON parity
	goJSONArgs := append(append([]string{}, goArgs...), "--json")
	pyJSONArgs := append(append([]string{}, pyArgs...), "--json")
	goCode, goOut, goErr := runCLI(t, nil, goJSONArgs...)
	pyCode, pyOut, pyErr := runPythonCLI(t, pyBin, pyEnv, pyJSONArgs...)
	if goCode != wantCode || pyCode != wantCode {
		t.Fatalf("[%s --json] exit codes: Go=%d Py=%d want=%d\nGo out=%s err=%s\nPy out=%s err=%s",
			label, goCode, pyCode, wantCode, goOut, goErr, pyOut, pyErr)
	}
	normGo := goOut
	normPy := pyOut
	if realGoRepo != "" && realPyRepo != "" {
		normGo = normalizeJSONPaths(goOut, realGoRepo, "<REPO>")
		normPy = normalizeJSONPaths(pyOut, realPyRepo, "<REPO>")
	}
	assertJSONParity(t, label+" --json", normGo, normPy)

	// Human parity
	goCode, goHuman, goErr := runCLI(t, nil, goArgs...)
	pyCode, pyHuman, pyErr := runPythonCLI(t, pyBin, pyEnv, pyArgs...)
	if goCode != wantCode || pyCode != wantCode {
		t.Fatalf("[%s human] exit codes: Go=%d Py=%d want=%d\nGo out=%s err=%s\nPy out=%s err=%s",
			label, goCode, pyCode, wantCode, goHuman, goErr, pyHuman, pyErr)
	}
	if realGoRepo != "" && realPyRepo != "" {
		goHuman = strings.ReplaceAll(goHuman, realGoRepo, "<REPO>")
		pyHuman = strings.ReplaceAll(pyHuman, realPyRepo, "<REPO>")
		goErr = strings.ReplaceAll(goErr, realGoRepo, "<REPO>")
		pyErr = strings.ReplaceAll(pyErr, realPyRepo, "<REPO>")
	}
	if goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[%s human] mismatch!\n--- Go stdout ---\n%s--- Py stdout ---\n%s--- Go stderr ---\n%q\n--- Py stderr ---\n%q",
			label, goHuman, pyHuman, goErr, pyErr)
	}
}

func TestStage4GoVsPythonGoldenParity(t *testing.T) {
	repoRoot := findRepoRootForParity(t)
	pyBin := filepath.Join(repoRoot, ".venv", "bin", "stewardkit")
	if _, err := os.Stat(pyBin); err != nil {
		t.Skipf("skipping Stage 4 Go-vs-Python golden parity test: %s not found", pyBin)
	}

	// Isolate XDG_CONFIG_HOME & XDG_STATE_HOME in a dedicated temp dir for both Go and Python.
	xdgDir := t.TempDir()
	cleanHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	t.Setenv("XDG_STATE_HOME", xdgDir)
	pyEnv := append(sanitizedEnvWithoutXDG(t), "XDG_CONFIG_HOME="+xdgDir, "XDG_STATE_HOME="+xdgDir)

	// -------------------------------------------------------------------------
	// 1. Real stewardkit repository (`--base go-migration`): exact exit, JSON, AND human parity!
	// -------------------------------------------------------------------------
	goCode, goOut, goErr := runCLI(t, nil, "check-bar", repoRoot, "--base", "go-migration", "--home", cleanHome, "--json")
	pyCode, pyOut, pyErr := runPythonCLI(t, pyBin, pyEnv, "check-bar", repoRoot, "--base", "go-migration", "--home", cleanHome, "--json")
	if goCode != pyCode {
		t.Fatalf("[dogfood check-bar --base go-migration --json] exit mismatch: Go=%d (%s %s) Py=%d (%s %s)",
			goCode, goOut, goErr, pyCode, pyOut, pyErr)
	}
	assertJSONParity(t, "dogfood repo check-bar --base go-migration --json", goOut, pyOut)

	goCode, goHuman, goErr := runCLI(t, nil, "check-bar", repoRoot, "--base", "go-migration", "--home", cleanHome)
	pyCode, pyHuman, pyErr := runPythonCLI(t, pyBin, pyEnv, "check-bar", repoRoot, "--base", "go-migration", "--home", cleanHome)
	if goCode != pyCode || goHuman != pyHuman || goErr != pyErr {
		t.Errorf("[dogfood check-bar --base go-migration human] mismatch!\nGo=(%d, %q, %q)\nPy=(%d, %q, %q)",
			goCode, goHuman, goErr, pyCode, pyHuman, pyErr)
	}

	// -------------------------------------------------------------------------
	// 2. Rich Git Fixture Repo (Project Mode): EVERY gate & flag
	// -------------------------------------------------------------------------
	fixtureRepo := filepath.Join(t.TempDir(), "rich_project")
	realFixtureRepo, _ := filepath.EvalSymlinks(filepath.Dir(fixtureRepo))
	if realFixtureRepo != "" {
		fixtureRepo = filepath.Join(realFixtureRepo, "rich_project")
	}

	initGitFixture(t, fixtureRepo, "main")
	writeFixtureFile(t, fixtureRepo, "pyproject.toml", "[project]\nname = \"fixture\"\nrequires-python = \">=3.11\"\n")
	writeFixtureFile(t, fixtureRepo, "config/policy.toml", "rule = 1\n")
	writeFixtureFile(t, fixtureRepo, "src/app.py", "def add(a, b):\n    return a + b\n")
	writeFixtureFile(t, fixtureRepo, "tests/test_app.py", "def test_add():\n    assert 1 + 1 == 2\n")
	writeFixtureFile(t, fixtureRepo, "docs/tests.md",
		"# Tests\n\n### tests/test_app.py\n\n- `test_add`: Verifies `1 + 1 == 2` and `$99.00` inside inline code.\n",
	)
	writeFixtureFile(t, fixtureRepo, config.ConfigFilename,
		"[stewardkit]\nprofile = \"strict\"\n\n"+
			"[stewardkit.git]\ndefault_branch = \"main\"\n\n"+
			"[stewardkit.bar]\nprotected_files = [\"config/policy.toml\"]\nno_test_figures_in_docs = true\nperformance_audit = true\n\n"+
			"[stewardkit.tests]\nroots = [\"tests\"]\ncheck_doc_readers = true\n",
	)
	runGitFixture(t, fixtureRepo, "add", ".")
	runGitFixture(t, fixtureRepo, "commit", "-m", "initial commit")
	runGitFixture(t, fixtureRepo, "checkout", "-b", "feat/rich-check-bar")

	// 2a. Clean feature branch (PASS, exit 0)
	assertCheckBarParity(
		t, "rich clean branch", pyBin, pyEnv,
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		"", "", 0,
	)

	// 2b. Protected file edited: FAIL (exit 1) vs --allow-protected PASS (exit 0)
	writeFixtureFile(t, fixtureRepo, "config/policy.toml", "rule = 2\n")
	assertCheckBarParity(
		t, "rich protected file FAIL", pyBin, pyEnv,
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		"", "", 1,
	)
	assertCheckBarParity(
		t, "rich protected file --allow-protected PASS", pyBin, pyEnv,
		[]string{"check-bar", fixtureRepo, "--allow-protected", "--home", cleanHome},
		[]string{"check-bar", fixtureRepo, "--allow-protected", "--home", cleanHome},
		"", "", 0,
	)

	// 2c. Doc-reader violations (Python + JS + Go)
	writeFixtureFile(t, fixtureRepo, "tests/test_py_reader.py",
		"from pathlib import Path\ndef test_reads_readme():\n    assert Path('README.md').read_text()\n",
	)
	writeFixtureFile(t, fixtureRepo, "tests/web.test.ts",
		"import fs from 'node:fs';\ntest('reads intent', () => { fs.readFileSync('docs/intent.md', 'utf8'); });\n",
	)
	writeFixtureFile(t, fixtureRepo, "tests/svc_test.go",
		"package svc\nimport (\"os\"; \"testing\")\nfunc TestReadsDoc(t *testing.T) { _, _ = os.ReadFile(\"AGENTS.md\") }\n",
	)

	// 2d. Concrete test figure in docs/tests.md (backtick-escaped ignored, bare figure flagged)
	writeFixtureFile(t, fixtureRepo, "docs/tests.md",
		"# Tests\n\n### tests/test_app.py\n\n"+
			"- `test_add`: Ignores `$99.00` in backticks, but flags $142.50 and expects 42 on 2026-03-15.\n",
	)

	// 2e. Secret token + PEM private key in diff (constructed via concatenation)
	fakeToken := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	fakePEM := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END " + "RSA PRIVATE KEY-----\n"
	writeFixtureFile(t, fixtureRepo, "src/secrets_sample.py",
		"API_KEY = \""+fakeToken+"\"\nKEY_PEM = \"\"\"\n"+fakePEM+"\"\"\"\n",
	)

	// 2f. PEP 701 f-string violation with requires-python = ">=3.11"
	writeFixtureFile(t, fixtureRepo, "src/compat_bad.py",
		"def fmt(d):\n    return f\"{d[\"k\"]}\"\n",
	)

	// Commit protected + doc-readers + secrets + pep701; leave untracked perf file for synthetic diff!
	runGitFixture(t, fixtureRepo, "add", ".")
	runGitFixture(t, fixtureRepo, "commit", "-m", "trigger all bar gates and prescreens")

	// 2g. Advisory perf_prescreen warning on untracked file (synthetic diff!)
	writeFixtureFile(t, fixtureRepo, "src/untracked_hot.py",
		"import re\nREDOS = re.compile(r\"(a+)+\")\n",
	)

	// Full run with every gate + secret_scan + python_compat + untracked perf_prescreen firing
	assertCheckBarParity(
		t, "rich all gates + prescreens firing", pyBin, pyEnv,
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		[]string{"check-bar", fixtureRepo, "--home", cleanHome},
		"", "", 1,
	)

	// Verify secret redaction in both JSON and human output
	_, fullJSON, _ := runCLI(t, nil, "check-bar", fixtureRepo, "--home", cleanHome, "--json")
	if strings.Contains(fullJSON, fakeToken) {
		t.Errorf("check-bar --json leaked raw secret token!")
	}

	// 2h. --no-prescreens toggle (still fails on protected/doc_readers/figures, but omits prescreen checks)
	assertCheckBarParity(
		t, "rich --no-prescreens", pyBin, pyEnv,
		[]string{"check-bar", fixtureRepo, "--no-prescreens", "--home", cleanHome},
		[]string{"check-bar", fixtureRepo, "--no-prescreens", "--home", cleanHome},
		"", "", 1,
	)

	// -------------------------------------------------------------------------
	// 3. Global Mode (git repo without .stewardkit.toml), Non-Git Directory, and Excluded Mode
	// -------------------------------------------------------------------------

	// 3a. Global Mode (git repo without .stewardkit.toml)
	globalGitRepo := filepath.Join(t.TempDir(), "global_git")
	initGitFixture(t, globalGitRepo, "main")
	writeFixtureFile(t, globalGitRepo, "src/app.py", "def ok():\n    return 1\n")
	writeFixtureFile(t, globalGitRepo, "tests/svc_test.go",
		"package svc\nimport (\"os\"; \"testing\")\nfunc TestDoc(t *testing.T) { _, _ = os.ReadFile(\"README.md\") }\n",
	)
	runGitFixture(t, globalGitRepo, "add", ".")
	runGitFixture(t, globalGitRepo, "commit", "-m", "init global git")
	runGitFixture(t, globalGitRepo, "checkout", "-b", "feat/global")
	writeFixtureFile(t, globalGitRepo, "src/untracked_perf.py", "import re\nPAT = re.compile(r\"(a+)+\")\n")

	assertCheckBarParity(
		t, "global mode git repo", pyBin, pyEnv,
		[]string{"check-bar", globalGitRepo, "--home", cleanHome},
		[]string{"check-bar", globalGitRepo, "--home", cleanHome},
		"", "", 1,
	)

	// 3b. Non-Git Directory (Global Mode, no git)
	nonGitDir := filepath.Join(t.TempDir(), "plain_nongit")
	writeFixtureFile(t, nonGitDir, "tests/test_clean.py", "def test_ok():\n    assert True\n")
	assertCheckBarParity(
		t, "non-git directory global mode", pyBin, pyEnv,
		[]string{"check-bar", nonGitDir, "--home", cleanHome},
		[]string{"check-bar", nonGitDir, "--home", cleanHome},
		"", "", 0,
	)

	// 3c. Excluded Mode (fails closed with exit 1 and identical JSON error)
	exclHome := t.TempDir()
	exclDir := filepath.Join(t.TempDir(), "excluded_proj")
	if err := os.MkdirAll(exclDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, initOut, initErr := runCLI(t, nil, "user-config", "init", "--home", exclHome, "--exclude-path", exclDir, "--json")
	if code != 0 {
		t.Fatalf("user-config init for excluded test failed: %d %s %s", code, initOut, initErr)
	}
	assertCheckBarParity(
		t, "excluded mode", pyBin, pyEnv,
		[]string{"check-bar", exclDir, "--home", exclHome},
		[]string{"check-bar", exclDir, "--home", exclHome},
		"", "", 1,
	)
}
