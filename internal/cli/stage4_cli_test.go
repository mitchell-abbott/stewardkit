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
	runGitFixture(t, dir, "init", "--quiet", "-b", defaultBranch)
	// Write test identity & disable commit signing directly in .git/config to avoid
	// spawning 2-3 extra git.exe processes per repo init on Windows CI.
	cfgPath := filepath.Join(dir, ".git", "config")
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open %s: %v", cfgPath, err)
	}
	_, writeErr := f.WriteString("\n[user]\n\tname = Test User\n\temail = test@example.com\n[commit]\n\tgpgsign = false\n")
	closeErr := f.Close()
	if writeErr != nil {
		t.Fatalf("write %s: %v", cfgPath, writeErr)
	}
	if closeErr != nil {
		t.Fatalf("close %s: %v", cfgPath, closeErr)
	}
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

	// 6. PRE120-SEC-1: End-to-end check-bar (human table + --json) redacts secrets across
	//    docs/tests.md figure excerpts (including rune-120 straddling token and multiline PEM body)
	//    and secret-bearing filenames / parse errors.
	t.Run("PRE120_SEC_1_cli_redacts_figure_excerpts_and_secret_filenames", func(t *testing.T) {
		secRepo := filepath.Join(tmp, "sec_cli_repo")
		pat := "ghp_" + strings.Repeat("R4t5Y6u7I8", 4)
		straddlePAT := "ghp_" + strings.Repeat("P1o2I3u4Y5", 4)
		filePAT := "ghp_" + strings.Repeat("W2e3R4t5Y6", 4)
		urlPw := "Sup3rS3cretPw!"
		credURL := "https://deploy:" + urlPw + "@internal.corp/api"
		figCredURL := "https://deploy:" + "$987654321.99" + "@internal.corp/api"
		slackFigTok := "xoxb-" + "123456-9876543210ms-abcdef1234"
		pemHdr := "-----BEGIN " + "RSA PRIVATE KEY-----"
		pemFtr := "-----END " + "RSA PRIVATE KEY-----"
		pemBodySecret := "MIIEpAIBAAKCAQEA_CLI_PEM_BODY"

		writeFixtureFile(t, secRepo, config.ConfigFilename,
			"[stewardkit]\nprofile = \"standard\"\n\n"+
				"[stewardkit.docs]\ntests = \"docs/tests\"\n\n"+
				"[stewardkit.bar]\nprotected_files = []\nno_test_figures_in_docs = true\n\n"+
				"[stewardkit.tests]\nroots = [\"tests\"]\ncheck_doc_readers = true\n",
		)
		writeFixtureFile(t, secRepo, "docs/tests/suite_"+filePAT+".md",
			strings.Join([]string{
				"# Suite",
				"- PAT expects 42 with " + pat,
				"- URL took 15ms calling " + credURL,
				"- URL figure password " + figCredURL,
				"- Slack figure token " + slackFigTok,
				strings.Repeat("a", 108) + " " + straddlePAT + " expects 99",
				pemHdr,
				"+9876543210ms/tail",
				pemBodySecret + "+12ms/tail",
				"tail+77777ms " + pemFtr + " expects 7",
				"",
			}, "\n"),
		)
		// Invalid UTF-8 file with secret-bearing filename to exercise ParseErrors redaction.
		badUTF8Path := filepath.Join(secRepo, "docs", "tests", "bad_"+filePAT+".md")
		if err := os.WriteFile(badUTF8Path, []byte{0xff, 0xfe, 0xfd}, 0o644); err != nil {
			t.Fatal(err)
		}
		// Doc-reader test with secret-bearing filename to exercise DocReaders redaction.
		writeFixtureFile(t, secRepo, "tests/test_"+filePAT+".py",
			"from pathlib import Path\ndef test_reads_doc():\n    assert Path('README.md').read_text()\n",
		)

		forbidden := []string{
			pat, pat[4:12],
			straddlePAT, straddlePAT[4:12],
			filePAT, filePAT[4:12],
			urlPw,
			"$987654321.99", "987654321.99",
			slackFigTok, "9876543210ms",
			pemBodySecret, "12ms",
			"tail+77777ms", "77777ms",
		}

		codeHuman, humanOut, _ := runCLI(t, nil, "check-bar", secRepo, "--no-prescreens", "--home", home)
		if codeHuman != 1 {
			t.Fatalf("secRepo human check-bar expected exit 1, got %d:\n%s", codeHuman, humanOut)
		}
		for _, bad := range forbidden {
			if strings.Contains(humanOut, bad) {
				t.Errorf("check-bar human output leaked secret %q:\n%s", bad, humanOut)
			}
		}
		if !strings.Contains(humanOut, "***REDACTED***") || !strings.Contains(humanOut, "***REDACTED PEM KEY MATERIAL***") {
			t.Errorf("expected redaction markers in human output:\n%s", humanOut)
		}

		codeJSON, jsonOut, _ := runCLI(t, nil, "check-bar", secRepo, "--no-prescreens", "--home", home, "--json")
		if codeJSON != 1 {
			t.Fatalf("secRepo --json check-bar expected exit 1, got %d:\n%s", codeJSON, jsonOut)
		}
		for _, bad := range forbidden {
			if strings.Contains(jsonOut, bad) {
				t.Errorf("check-bar --json output leaked secret %q:\n%s", bad, jsonOut)
			}
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
			t.Fatalf("invalid JSON from check-bar: %v\n%s", err, jsonOut)
		}
		if len(parsed["figure_violations"].([]any)) != 4 {
			t.Errorf("expected exactly 4 figure violations (PAT, URL, straddle, PEM footer prose), got %v", parsed["figure_violations"])
		}
		if len(parsed["parse_errors"].([]any)) < 1 {
			t.Errorf("expected >=1 parse_error, got %v", parsed["parse_errors"])
		}
		if len(parsed["doc_readers"].([]any)) < 1 {
			t.Errorf("expected >=1 doc_reader, got %v", parsed["doc_readers"])
		}
	})
}

func TestStage4RichCheckBarGatesAndModes(t *testing.T) {
	t.Parallel()
	cleanHome := t.TempDir()

	// -------------------------------------------------------------------------
	// 1. Rich Git Fixture Repo (Project Mode): EVERY gate & flag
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

	// 1a. Clean feature branch (PASS, exit 0)
	code, out, errOut := runCLI(t, nil, "check-bar", fixtureRepo, "--home", cleanHome, "--json")
	if code != 0 {
		t.Fatalf("clean branch check-bar failed (code=%d): out=%s err=%s", code, out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil || payload["ok"] != true {
		t.Fatalf("expected ok=true clean branch payload, got %s", out)
	}

	// 1b. Protected file edited: FAIL (exit 1) vs --allow-protected PASS (exit 0)
	writeFixtureFile(t, fixtureRepo, "config/policy.toml", "rule = 2\n")
	code, out, _ = runCLI(t, nil, "check-bar", fixtureRepo, "--home", cleanHome, "--json")
	if code != 1 {
		t.Fatalf("protected file edit expected exit 1, got %d (%s)", code, out)
	}
	code, out, errOut = runCLI(t, nil, "check-bar", fixtureRepo, "--allow-protected", "--home", cleanHome, "--json")
	if code != 0 {
		t.Fatalf("--allow-protected expected exit 0, got %d (out=%s err=%s)", code, out, errOut)
	}

	// 1c. Doc-reader violations (Python + JS + Go)
	writeFixtureFile(t, fixtureRepo, "tests/test_py_reader.py",
		"from pathlib import Path\ndef test_reads_readme():\n    assert Path('README.md').read_text()\n",
	)
	writeFixtureFile(t, fixtureRepo, "tests/web.test.ts",
		"import fs from 'node:fs';\ntest('reads intent', () => { fs.readFileSync('docs/intent.md', 'utf8'); });\n",
	)
	writeFixtureFile(t, fixtureRepo, "tests/svc_test.go",
		"package svc\nimport (\"os\"; \"testing\")\nfunc TestReadsDoc(t *testing.T) { _, _ = os.ReadFile(\"AGENTS.md\") }\n",
	)

	// 1d. Concrete test figure in docs/tests.md (backtick-escaped ignored, bare figure flagged)
	writeFixtureFile(t, fixtureRepo, "docs/tests.md",
		"# Tests\n\n### tests/test_app.py\n\n"+
			"- `test_add`: Ignores `$99.00` in backticks, but flags $142.50 and expects 42 on 2026-03-15.\n",
	)

	// 1e. Secret token + PEM private key in diff (constructed via concatenation)
	fakeToken := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	fakePEM := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END " + "RSA PRIVATE KEY-----\n"
	writeFixtureFile(t, fixtureRepo, "src/secrets_sample.py",
		"API_KEY = \""+fakeToken+"\"\nKEY_PEM = \"\"\"\n"+fakePEM+"\"\"\"\n",
	)

	// 1f. PEP 701 f-string violation with requires-python = ">=3.11"
	writeFixtureFile(t, fixtureRepo, "src/compat_bad.py",
		"def fmt(d):\n    return f\"{d[\"k\"]}\"\n",
	)

	// Commit protected + doc-readers + secrets + pep701; leave untracked perf file for synthetic diff
	runGitFixture(t, fixtureRepo, "add", ".")
	runGitFixture(t, fixtureRepo, "commit", "-m", "trigger all bar gates and prescreens")

	// 1g. Advisory perf_prescreen warning on untracked file (synthetic diff)
	writeFixtureFile(t, fixtureRepo, "src/untracked_hot.py",
		"import re\nREDOS = re.compile(r\"(a+)+\")\n",
	)

	// Full run with every gate + secret_scan + python_compat + untracked perf_prescreen firing
	code, fullJSON, _ := runCLI(t, nil, "check-bar", fixtureRepo, "--home", cleanHome, "--json")
	if code != 1 {
		t.Fatalf("all gates firing expected exit 1, got %d (%s)", code, fullJSON)
	}
	if strings.Contains(fullJSON, fakeToken) {
		t.Errorf("check-bar --json leaked raw secret token!")
	}
	var fullPayload map[string]any
	if err := json.Unmarshal([]byte(fullJSON), &fullPayload); err != nil {
		t.Fatalf("invalid full check-bar JSON: %v\n%s", err, fullJSON)
	}
	if fullPayload["ok"] != false {
		t.Errorf("expected ok=false when gates fail")
	}
	for _, listKey := range []string{"protected_violations", "doc_readers", "figure_violations", "prescreen_findings"} {
		if items, ok := fullPayload[listKey].([]any); !ok || len(items) == 0 {
			t.Errorf("expected non-empty %s in full check-bar JSON, got %v", listKey, fullPayload[listKey])
		}
	}
	seenChecks := make(map[string]bool)
	for _, raw := range fullPayload["checks"].([]any) {
		if m, ok := raw.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				seenChecks[name] = true
			}
		}
	}
	for _, wantCheck := range []string{"secret_scan", "python_compat", "perf_prescreen"} {
		if !seenChecks[wantCheck] {
			t.Errorf("expected %q in full check-bar checks, got %v", wantCheck, seenChecks)
		}
	}

	// Verify human output also redacts secret token
	code, fullHuman, _ := runCLI(t, nil, "check-bar", fixtureRepo, "--home", cleanHome)
	if code != 1 {
		t.Fatalf("all gates human expected exit 1, got %d", code)
	}
	if strings.Contains(fullHuman, fakeToken) {
		t.Errorf("check-bar human output leaked raw secret token!")
	}

	// 1h. --no-prescreens toggle omits prescreen checks while still failing Bar gates
	code, noPreJSON, _ := runCLI(t, nil, "check-bar", fixtureRepo, "--no-prescreens", "--home", cleanHome, "--json")
	if code != 1 {
		t.Fatalf("--no-prescreens expected exit 1, got %d (%s)", code, noPreJSON)
	}
	var noPrePayload map[string]any
	if err := json.Unmarshal([]byte(noPreJSON), &noPrePayload); err != nil {
		t.Fatal(err)
	}
	if items, ok := noPrePayload["prescreen_findings"].([]any); ok && len(items) != 0 {
		t.Errorf("--no-prescreens should omit prescreen_findings, got %v", items)
	}
	for _, raw := range noPrePayload["checks"].([]any) {
		if m, ok := raw.(map[string]any); ok {
			if name, _ := m["name"].(string); name == "secret_scan" || name == "python_compat" || name == "perf_prescreen" {
				t.Errorf("--no-prescreens should omit check %q", name)
			}
		}
	}

	// -------------------------------------------------------------------------
	// 2. Global Mode (git repo without .stewardkit.toml), Non-Git Directory, and Excluded Mode
	// -------------------------------------------------------------------------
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

	code, gGitOut, _ := runCLI(t, nil, "check-bar", globalGitRepo, "--home", cleanHome, "--json")
	if code != 1 {
		t.Fatalf("global mode git repo with doc_reader expected exit 1, got %d (%s)", code, gGitOut)
	}
	var gGitPayload map[string]any
	if err := json.Unmarshal([]byte(gGitOut), &gGitPayload); err != nil || gGitPayload["mode"] != "global" {
		t.Errorf("unexpected global git payload: %s", gGitOut)
	}

	// 2b. Non-Git Directory (Global Mode, no git)
	nonGitDir := filepath.Join(t.TempDir(), "plain_nongit")
	writeFixtureFile(t, nonGitDir, "tests/test_clean.py", "def test_ok():\n    assert True\n")
	code, ngOut, ngErr := runCLI(t, nil, "check-bar", nonGitDir, "--home", cleanHome, "--json")
	if code != 0 {
		t.Fatalf("non-git global mode expected exit 0, got %d (out=%s err=%s)", code, ngOut, ngErr)
	}

	// 2c. Excluded Mode fails closed with exit 1
	exclHome := t.TempDir()
	exclDir := filepath.Join(t.TempDir(), "excluded_proj")
	if err := os.MkdirAll(exclDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, initOut, initErr := runCLI(t, nil, "user-config", "init", "--home", exclHome, "--exclude-path", exclDir, "--json")
	if code != 0 {
		t.Fatalf("user-config init for excluded test failed: %d %s %s", code, initOut, initErr)
	}
	code, exclOut, _ := runCLI(t, nil, "check-bar", exclDir, "--home", exclHome, "--json")
	if code != 1 || !strings.Contains(exclOut, `"ok": false`) {
		t.Errorf("excluded mode check-bar expected exit 1 ok=false JSON, got code=%d out=%q", code, exclOut)
	}
}
