package nits

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func strPtr(s string) *string { return &s }

func writeProjectConfig(t *testing.T, repo string, timezone, clockFormat, nitsDir string) {
	t.Helper()
	if timezone == "" {
		timezone = "UTC"
	}
	if clockFormat == "" {
		clockFormat = "24h"
	}
	if nitsDir == "" {
		nitsDir = "docs/nits"
	}
	cfg, err := config.DefaultConfigForProfile("standard")
	if err != nil {
		t.Fatalf("DefaultConfigForProfile: %v", err)
	}
	cfg.Docs.Timezone = timezone
	cfg.Docs.ClockFormat = clockFormat
	cfg.Docs.NitsDir = nitsDir
	if _, err := config.WriteConfig(repo, cfg, false); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
}

func initGitRepo(t *testing.T, repo, branch string) {
	t.Helper()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Test\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	run("add", ".")
	run("commit", "-m", "init")
	if branch != "" && branch != "main" {
		run("checkout", "-b", branch)
	}
}

func createSymlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require elevated privileges on Windows: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
}

func TestMarkdownTableParsingStatusesFingerprintsAndLinearPerformance(t *testing.T) {
	tmp := t.TempDir()

	// 1. Status classification across all documented variants + punctuation delimiters + unknown preservation.
	if got := ClassifyNitStatus("`Open`"); got != "open" {
		t.Fatalf("got %q, want open", got)
	}
	if got := ClassifyNitStatus(" open "); got != "open" {
		t.Fatalf("got %q, want open", got)
	}
	for _, raw := range []string{
		"`Done`", "Done: Dec 6", "`Resolved`", "Resolved: PR #12",
		"Fixed (PR #12)", "completed", "Done\u2014PR #5", "Done\u2013PR #5",
	} {
		if got := ClassifyNitStatus(raw); got != "resolved" {
			t.Fatalf("ClassifyNitStatus(%q) = %q, want resolved", raw, got)
		}
	}
	for _, raw := range []string{
		"`Wontfix`", "Wontfix: out of scope", "Won't fix (out of scope)",
		"Won\u2019t fix", "`Closed (by design)`", "Closed: by design", "Dropped",
	} {
		if got := ClassifyNitStatus(raw); got != "closed" {
			t.Fatalf("ClassifyNitStatus(%q) = %q, want closed", raw, got)
		}
	}
	for _, raw := range []string{"`In Progress`", "Deferred", "", "Open-ended"} {
		if got := ClassifyNitStatus(raw); got != "unknown" {
			t.Fatalf("ClassifyNitStatus(%q) = %q, want unknown", raw, got)
		}
	}

	// 2. Issue number extraction across #NN, markdown link, and full URL (URL takes precedence).
	issueCases := []struct {
		in   string
		want int
	}{
		{"#42", 42},
		{"`#7`", 7},
		{"[#123](https://github.com/acme/demo/issues/123)", 123},
		{"https://github.com/acme/demo/issues/456", 456},
		{"Notice: #123 is referenced in release notes\nhttps://github.com/acme/demo/issues/456\n", 456},
		{"—", 0},
		{"foo#99", 0},
		{"[#42](https://github.com/o/r/issues/42)", 42},
		{"`https://github.com/o/r/issues/42`", 42},
		{"#0", 0},
	}
	for _, tc := range issueCases {
		if got := ExtractIssueNumber(tc.in); got != tc.want {
			t.Fatalf("ExtractIssueNumber(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	// 2b. Linear-time performance on repeated delimiter + scheme prefixes (zero ReDoS).
	for _, payload := range []string{
		strings.Repeat("`https://x", 10_000),
		strings.Repeat("(https://x", 10_000),
		strings.Repeat("[https://x", 10_000),
	} {
		start := time.Now()
		if got := ExtractIssueNumber(payload); got != 0 {
			t.Fatalf("expected 0, got %d", got)
		}
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ExtractIssueNumber took %v (expected <= %v)", elapsed, testutil.LinearBudget(2*time.Second))
		}
	}

	// 2c. Large backtick fence in ParseNitsText stays strictly linear.
	start := time.Now()
	bigFenceText := strings.Repeat("`", 40_000) + "\n" + strings.Repeat("x\n", 10_000)
	parsedBig := ParseNitsText(bigFenceText, filepath.Join(tmp, "big.md"), "docs/nits/big.md", "coverage")
	if elapsed := time.Since(start); elapsed > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("ParseNitsText on 40k fence took %v (expected <= %v)", elapsed, testutil.LinearBudget(2*time.Second))
	}
	if parsedBig.HasTable {
		t.Fatalf("expected HasTable=false for unclosed fence")
	}

	// 3. 3-column table with escaped `\|`, prose prefix, and trailing suffix preserved byte-faithfully.
	threeColMD := "# Coverage Nits\n\n" +
		"Intro paragraph.\n\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/ruby.py` | Handle `_is_ruby_cond_opener` after `\\|` (logged Dec 5). |\n" +
		"| `Resolved` | `src/cli.py` | Add summary count (logged Dec 5; resolved in PR #9, Dec 6). |\n" +
		"| `Closed (by design)` | `src/sql.py` | Intentional prefix (closed by design). |\n" +
		"| `In Progress` | `src/wip.py` | Keep unknown status untouched. |\n\n" +
		"Trailing notes stay intact.\n"

	parsed3 := ParseNitsText(threeColMD, filepath.Join(tmp, "coverage.md"), "docs/nits/coverage.md", "coverage")
	if !parsed3.HasTable || len(parsed3.Rows) != 4 {
		t.Fatalf("parsed3 HasTable=%v rows=%d, want true/4", parsed3.HasTable, len(parsed3.Rows))
	}
	if !strings.Contains(parsed3.Rows[0].Note, `after `+"`\\|`") {
		t.Fatalf("escaped pipe lost in note: %q", parsed3.Rows[0].Note)
	}
	wantBuckets := []string{"open", "resolved", "closed", "unknown"}
	for i, wb := range wantBuckets {
		if parsed3.Rows[i].StatusBucket != wb {
			t.Fatalf("row %d bucket = %q, want %q", i, parsed3.Rows[i].StatusBucket, wb)
		}
	}
	if got := RenderNitsFile(parsed3, false); got != threeColMD {
		t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", got, threeColMD)
	}

	// 3b. Escaped pipes unescape cleanly in GitHub Issue title and body.
	body := BuildIssueBody(parsed3, parsed3.Rows[0])
	if !strings.Contains(body, "after `|`") || strings.Contains(body, `after `+"`\\|`") {
		t.Fatalf("unexpected issue body pipe handling: %s", body)
	}
	title := BuildIssueTitle("coverage", parsed3.Rows[0])
	if !strings.Contains(title, "after `|`") || strings.Contains(title, `after `+"`\\|`") {
		t.Fatalf("unexpected issue title pipe handling: %s", title)
	}

	// 3c. Triple-backtick and ~~~ fenced example tables before the real table are skipped.
	fencedMD := "# Coverage Nits\n\n" +
		"Example backtick table:\n\n" +
		"```markdown\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/fake1.py` | Ignore backtick example. |\n" +
		"```\n\n" +
		"Example tilde table:\n\n" +
		"~~~\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/fake2.py` | Ignore tilde example. |\n" +
		"~~~\n\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/real.py` | Real nit after fences. |\n"
	parsedFenced := ParseNitsText(fencedMD, filepath.Join(tmp, "fenced.md"), "docs/nits/fenced.md", "coverage")
	if !parsedFenced.HasTable || len(parsedFenced.Rows) != 1 || parsedFenced.Rows[0].Location != "`src/real.py`" {
		t.Fatalf("fenced table parse mismatch: %+v", parsedFenced.Rows)
	}
	if got := RenderNitsFile(parsedFenced, false); got != fencedMD {
		t.Fatalf("fenced round-trip mismatch")
	}

	onlyFenced := "# Docs Only\n\n```\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `src/fake.py` | Only in fence. |\n```\n"
	parsedOnlyFenced := ParseNitsText(onlyFenced, filepath.Join(tmp, "only.md"), "docs/nits/only.md", "coverage")
	if parsedOnlyFenced.HasTable || len(parsedOnlyFenced.Rows) != 0 {
		t.Fatalf("expected no table when only inside fence")
	}

	// 4. 4-column table in non-standard column order.
	fourColMD := "# DX Nits\n\n" +
		"| Location | Issue | Status | Note |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `src/cli.py` | [#15](https://github.com/acme/demo/issues/15) | `Open` | Add flag. |\n"
	parsed4 := ParseNitsText(fourColMD, filepath.Join(tmp, "dx.md"), "docs/nits/dx.md", "dx")
	if !parsed4.HasTable || parsed4.IssueCol != 1 || parsed4.Rows[0].IssueNumber != 15 || parsed4.Rows[0].StatusBucket != "open" {
		t.Fatalf("4-col parse mismatch: %+v", parsed4)
	}
	if got := RenderNitsFile(parsed4, false); got != fourColMD {
		t.Fatalf("4-col round-trip mismatch")
	}

	// 5. Fingerprints stay stable across lifecycle clauses while preserving hyphenated descriptors.
	fpOpen := ComputeNitFingerprint("coverage", "`src/cli.py`", "Add summary count (logged Dec 5, 2026).")
	if len(fpOpen) != 16 {
		t.Fatalf("fingerprint len = %d, want 16", len(fpOpen))
	}
	for _, variant := range []struct {
		cat, loc, note string
	}{
		{"COVERAGE", "src/cli.py", "Add summary count (logged Dec 5, 2026; resolved in PR #9, Dec 6, 2026)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026; fixed via `foo(x)` in PR #12)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026) (resolved via `foo(x)` in PR #9) (verified Dec 6)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026) (completed in PR #9)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026; dropped in triage)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026) (closed (by design), Dec 6)."},
		{"coverage", "src/cli.py", "Add summary count (logged Dec 5, 2026; closed by design per owner approval, Dec 6)."},
	} {
		got := ComputeNitFingerprint(variant.cat, variant.loc, variant.note)
		if got != fpOpen {
			t.Fatalf("fingerprint drift for %q: got %s, want %s", variant.note, got, fpOpen)
		}
	}
	if ComputeNitFingerprint("coverage", "src/a.py", "Control loop (closed-loop).") ==
		ComputeNitFingerprint("coverage", "src/a.py", "Control loop.") {
		t.Fatalf("hyphenated descriptor (closed-loop) must not be stripped")
	}
	if ComputeNitFingerprint("coverage", "src/a.py", "Format table (fixed-width).") ==
		ComputeNitFingerprint("coverage", "src/a.py", "Format table.") {
		t.Fatalf("hyphenated descriptor (fixed-width) must not be stripped")
	}

	// 6. Exported shared helpers sanity checks.
	if got := EscapeMDTablePipes(`a|b c\|d e\\|f g\\\|h`); got != `a\|b c\|d e\\\|f g\\\|h` {
		t.Fatalf("EscapeMDTablePipes = %q", got)
	}
	if got := UnescapeMDTablePipes(`a\|b`); got != "a|b" {
		t.Fatalf("UnescapeMDTablePipes = %q", got)
	}
	if got := FormatMDInlineCode("`backticked`"); got != "`` `backticked` ``" {
		t.Fatalf("FormatMDInlineCode = %q", got)
	}
	if got := FormatMDInlineCode("a`b"); got != "``a`b``" {
		t.Fatalf("FormatMDInlineCode = %q", got)
	}
	if got := FormatMDInlineCode(" padded "); got != "`  padded  `" {
		t.Fatalf("FormatMDInlineCode padded = %q", got)
	}
	if !IsSeparatorRow([]string{"---", ":---", "---:", ":---:"}) {
		t.Fatalf("IsSeparatorRow returned false for valid separators")
	}
	if IsSeparatorRow([]string{":", "---"}) || IsSeparatorRow(nil) {
		t.Fatalf("IsSeparatorRow returned true for invalid separators")
	}
	if !WindowsReservedStems["con"] || !WindowsReservedStems["com9"] || !WindowsReservedStems["lpt1"] {
		t.Fatalf("WindowsReservedStems missing expected entries")
	}
	if seq, info, ok := MatchFenceOpen("  ```go"); !ok || seq != "```" || info != "go" {
		t.Fatalf("MatchFenceOpen failed: %q %q %v", seq, info, ok)
	}
	if _, _, ok := MatchFenceOpen("```a`b"); ok {
		t.Fatalf("MatchFenceOpen should reject backtick inside backtick info string")
	}
	if !FenceOpenRE.MatchString("~~~") {
		t.Fatalf("FenceOpenRE should match ~~~")
	}
	// SplitLFLines must split strictly on LF/CR, never on U+001C / U+001E / U+2028.
	rawTable := "# Sec Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `a.py` | Keep\x1c\x1e\u2028on one line |\n"
	parsedRaw := ParseNitsText(rawTable, filepath.Join(tmp, "sec.md"), "docs/nits/sec.md", "security")
	if len(parsedRaw.Rows) != 1 {
		t.Fatalf("expected 1 row with raw Unicode separators, got %d", len(parsedRaw.Rows))
	}
}

func TestAddNitProjectGlobalExcludedValidationAndSymlinks(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, repo, "America/Chicago", "12h", "docs/nits")
	initGitRepo(t, repo, "feat/nits-add-demo")

	// 1. Dry-run creates nothing on disk.
	dry, err := AddNit(ctx, repo, AddNitOptions{
		Category: "Style",
		Location: "src/a`b|c.py:10",
		Note:     "Replace a|b\r\nwith c\\|d and e\\\\|f",
		DryRun:   true,
		HomeDir:  home,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit dry-run: %v", err)
	}
	if !dry.DryRun || dry.Written || !dry.CreatedFile || dry.Category != "style" {
		t.Fatalf("unexpected dry result: %+v", dry)
	}
	if dry.Timestamp != "Dec 11, 2026, 11:13 PM CST" {
		t.Fatalf("dry timestamp = %q, want Dec 11, 2026, 11:13 PM CST", dry.Timestamp)
	}
	if _, err := os.Stat(filepath.Join(repo, "docs", "nits", "style.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not create file")
	}

	// 2. Real write creates canonical 4-column file and parses back with 1 row.
	created, err := AddNit(ctx, repo, AddNitOptions{
		Category: "Style",
		Location: "src/a`b|c.py:10",
		Note:     "Replace a|b\r\nwith c\\|d and e\\\\|f",
		HomeDir:  home,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit create: %v", err)
	}
	if !created.CreatedFile || !created.Written || created.File != "docs/nits/style.md" || created.Mode != "project" {
		t.Fatalf("unexpected created result: %+v", created)
	}
	stylePath := filepath.Join(repo, "docs", "nits", "style.md")
	styleBytes, err := os.ReadFile(stylePath)
	if err != nil {
		t.Fatalf("read style.md: %v", err)
	}
	styleText := string(styleBytes)
	if !strings.Contains(styleText, "# Style Nits") || !strings.Contains(styleText, "| Status | Issue | Location | Note |") {
		t.Fatalf("missing header in style.md:\n%s", styleText)
	}
	if !strings.Contains(created.RenderedRow, "``src/a`b\\|c.py:10``") {
		t.Fatalf("rendered row location mismatch: %s", created.RenderedRow)
	}
	wantNoteSub := "Replace a\\|b with c\\|d and e\\\\\\|f (feat/nits-add-demo, logged Dec 11, 2026, 11:13 PM CST)"
	if !strings.Contains(created.RenderedRow, wantNoteSub) {
		t.Fatalf("rendered row note mismatch:\ngot:  %s\nwant: %s", created.RenderedRow, wantNoteSub)
	}
	parsedStyle := ParseNitsText(styleText, stylePath, "docs/nits/style.md", "style")
	if len(parsedStyle.Rows) != 1 || parsedStyle.Rows[0].StatusBucket != "open" {
		t.Fatalf("parsed style rows mismatch: %+v", parsedStyle.Rows)
	}

	// Verify JSON marshaling fields match Python CLI contract.
	rawJSON, err := json.Marshal(created)
	if err != nil {
		t.Fatalf("json.Marshal(created): %v", err)
	}
	var jsonMap map[string]any
	if err := json.Unmarshal(rawJSON, &jsonMap); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{
		"category", "file", "status", "issue", "location", "note",
		"timestamp", "rendered_row", "created_file", "written", "dry_run", "mode", "state_mode",
	} {
		if _, ok := jsonMap[key]; !ok {
			t.Fatalf("missing JSON key %q in AddNitResult", key)
		}
	}

	// 3. Append to existing 3-column table (keeps 3-col, preserves footer, avoids double provenance),
	//    then append with Issue to upgrade cleanly to 4-col.
	dxPath := filepath.Join(repo, "docs", "nits", "dx.md")
	dxInit := "# DX Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `src/cli.py` | Existing item. |\n\nFooter note.\n"
	if err := os.WriteFile(dxPath, []byte(dxInit), 0o644); err != nil {
		t.Fatal(err)
	}
	app3, err := AddNit(ctx, repo, AddNitOptions{
		Category: "dx",
		Location: "`backticked`",
		Note:     "Already has provenance (feat/x, logged Dec 11, 2026, 10:00 PM CST).",
		HomeDir:  home,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit append 3col: %v", err)
	}
	if app3.CreatedFile {
		t.Fatalf("expected CreatedFile=false on append")
	}
	dxText1Bytes, _ := os.ReadFile(dxPath)
	dxText1 := string(dxText1Bytes)
	if !strings.Contains(dxText1, "| Status | Location | Note |") || !strings.Contains(dxText1, "Footer note.") {
		t.Fatalf("3-col layout or footer lost:\n%s", dxText1)
	}
	if !strings.Contains(dxText1, "`` `backticked` ``") {
		t.Fatalf("backtick padding missing:\n%s", dxText1)
	}
	if strings.Count(dxText1, "logged ") != 1 {
		t.Fatalf("provenance suffix duplicated:\n%s", dxText1)
	}

	app4, err := AddNit(ctx, repo, AddNitOptions{
		Category: "dx",
		Location: "src/cli.py:99",
		Note:     "Track via issue",
		Issue:    "#77",
		HomeDir:  home,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit append 4col: %v", err)
	}
	if app4.Issue != "#77" {
		t.Fatalf("Issue = %q, want #77", app4.Issue)
	}
	dxText2Bytes, _ := os.ReadFile(dxPath)
	dxText2 := string(dxText2Bytes)
	if !strings.Contains(dxText2, "| Status | Issue | Location | Note |") {
		t.Fatalf("expected upgrade to 4-col:\n%s", dxText2)
	}
	parsedDX := ParseNitsText(dxText2, dxPath, "docs/nits/dx.md", "dx")
	if len(parsedDX.Rows) != 3 || parsedDX.Rows[2].IssueNumber != 77 {
		t.Fatalf("parsed DX rows mismatch: %+v", parsedDX.Rows)
	}

	// 4. --no-new-nits guard, invalid/reserved categories, unknown status, NUL bytes.
	if _, err := AddNit(ctx, repo, AddNitOptions{
		Category:  "style",
		Location:  "x",
		Note:      "y",
		NoNewNits: true,
		HomeDir:   home,
	}); err == nil || !strings.Contains(err.Error(), "--no-new-nits") {
		t.Fatalf("expected --no-new-nits error, got %v", err)
	}
	for _, badCat := range []string{
		"readme", "README", "archive", "nits", "con", "CON", "nul", "prn", "aux",
		"com1", "lpt9", "../evil", "a/b", "", "-bad", "style\x00x",
	} {
		var ne *NitsError
		_, err := AddNit(ctx, repo, AddNitOptions{
			Category: badCat,
			Location: "x",
			Note:     "y",
			HomeDir:  home,
		})
		if !errors.As(err, &ne) {
			t.Fatalf("category %q: expected NitsError, got %v", badCat, err)
		}
	}
	if _, err := AddNit(ctx, repo, AddNitOptions{
		Category: "style",
		Location: "x",
		Note:     "y",
		Status:   strPtr("In Progress"),
		HomeDir:  home,
	}); err == nil || !strings.Contains(err.Error(), "status") {
		t.Fatalf("expected invalid status error, got %v", err)
	}
	if _, err := AddNit(ctx, repo, AddNitOptions{
		Category: "style",
		Location: "x\x00y",
		Note:     "z",
		HomeDir:  home,
	}); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("expected NUL error, got %v", err)
	}

	// 5. Control / Unicode line-break / BiDi sanitization in note, location, and auto-detected branch.
	prevHook := detectGitBranchHook
	detectGitBranchHook = func(context.Context, string) string {
		return "feat/auto\u2028branch\u202ename"
	}
	ctrlRes, err := AddNit(ctx, repo, AddNitOptions{
		Category: "security",
		Location: "src/a\x1cb\u2029c\u202e.py",
		Note:     "Line1\x1cLine2\x1dLine3\x1eLine4\u2028Line5\u2029End\u202e\x07",
		HomeDir:  home,
		Now:      &fixedNow,
	})
	detectGitBranchHook = prevHook
	if err != nil {
		t.Fatalf("AddNit control chars: %v", err)
	}
	for _, forbidden := range []string{"\x1c", "\x1d", "\x1e", "\u2028", "\u2029", "\u202e", "\x07", "\n"} {
		if strings.Contains(ctrlRes.RenderedRow, forbidden) {
			t.Fatalf("rendered row still contains %q: %q", forbidden, ctrlRes.RenderedRow)
		}
	}
	if !strings.Contains(ctrlRes.RenderedRow, "feat/auto branchname") {
		t.Fatalf("sanitized branch missing: %q", ctrlRes.RenderedRow)
	}
	secBytes, _ := os.ReadFile(filepath.Join(repo, "docs", "nits", "security.md"))
	parsedSec := ParseNitsText(string(secBytes), filepath.Join(repo, "docs", "nits", "security.md"), "docs/nits/security.md", "security")
	if len(parsedSec.Rows) != 1 || !strings.Contains(parsedSec.Rows[0].Note, "Line1 Line2 Line3 Line4 Line5 End") {
		t.Fatalf("unexpected sanitized note: %+v", parsedSec.Rows)
	}

	// 6. Symlink rejection on target category file.
	outside := filepath.Join(tmp, "outside.md")
	if err := os.WriteFile(outside, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symCat := filepath.Join(repo, "docs", "nits", "coverage.md")
	createSymlinkOrSkip(t, outside, symCat)
	var cfgErr *config.ConfigError
	if _, err := AddNit(ctx, repo, AddNitOptions{
		Category: "coverage",
		Location: "src/x.py",
		Note:     "No escape",
		HomeDir:  home,
	}); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected ConfigError mentioning symlink, got %v", err)
	}

	// 7. Global Mode: chat (zero writes), external (writes only in external state dir), excluded (error).
	globalRepo := filepath.Join(tmp, "unconfigured_repo")
	if err := os.MkdirAll(globalRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	chatRes, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "refactor",
		Location: "app.py:4",
		Note:     "Split helper",
		Branch:   strPtr("feat/global"),
		HomeDir:  home,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit global chat: %v", err)
	}
	if chatRes.Mode != "global" || chatRes.StateMode != "chat" || chatRes.Written || chatRes.File != "" {
		t.Fatalf("unexpected global chat result: %+v", chatRes)
	}
	if !strings.Contains(chatRes.RenderedRow, "Split helper (feat/global, logged ") {
		t.Fatalf("unexpected global chat rendered row: %s", chatRes.RenderedRow)
	}
	entries, _ := os.ReadDir(globalRepo)
	if len(entries) != 0 {
		t.Fatalf("global chat mode touched repo directory: %v", entries)
	}
	// Passing --nits-dir in Global Mode is rejected.
	if _, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "refactor",
		Location: "app.py:4",
		Note:     "Nope",
		NitsDir:  strPtr("docs/nits"),
		HomeDir:  home,
	}); err == nil || !strings.Contains(err.Error(), "--nits-dir") {
		t.Fatalf("expected --nits-dir rejection in Global Mode, got %v", err)
	}

	// Global external mode.
	extHome := filepath.Join(tmp, "ext_home")
	if err := os.MkdirAll(extHome, 0o755); err != nil {
		t.Fatal(err)
	}
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: extHome})
	if err != nil {
		t.Fatal(err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.StateMode = "external"
	ucOpts.Timezone = "UTC"
	ucOpts.ClockFormat = "24h"
	ucOpts.Force = true
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}
	extRes, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "refactor",
		Location: "app.py:4",
		Note:     "External nit",
		HomeDir:  extHome,
		Now:      &fixedNow,
	})
	if err != nil {
		t.Fatalf("AddNit global external: %v", err)
	}
	if extRes.Mode != "global" || extRes.StateMode != "external" || !extRes.Written {
		t.Fatalf("unexpected global external result: %+v", extRes)
	}
	extDir, err := config.ExternalStateDir(globalRepo, config.ResolveOptions{HomeDir: extHome})
	if err != nil {
		t.Fatal(err)
	}
	expectedExt := filepath.Join(extDir, "nits", "refactor.md")
	resolvedExpected, _ := fsutil.ResolvePathStrictCycles(expectedExt)
	resolvedActual, _ := fsutil.ResolvePathStrictCycles(extRes.File)
	if resolvedActual != resolvedExpected {
		t.Fatalf("ext file = %q, want %q", resolvedActual, resolvedExpected)
	}
	if info, err := os.Stat(expectedExt); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected external nit file at %s", expectedExt)
	}
	entries, _ = os.ReadDir(globalRepo)
	if len(entries) != 0 {
		t.Fatalf("global external mode touched repo directory")
	}

	// Global excluded mode.
	exclHome := writeExcludedUserHome(t, tmp, globalRepo)
	var ne *NitsError
	if _, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "refactor",
		Location: "app.py",
		Note:     "Nope",
		HomeDir:  exclHome,
	}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected NitsError for excluded repo, got %v", err)
	}

	// 8. Symlinked intermediate ancestors in Global external state (<state_base>/stewardkit and .../repos) fail closed.
	outsideExt := filepath.Join(tmp, "outside_ext_nits")
	if err := os.MkdirAll(outsideExt, 0o755); err != nil {
		t.Fatal(err)
	}

	symHome1 := filepath.Join(tmp, "sym_ext_home_1")
	_ = os.MkdirAll(symHome1, 0o755)
	uc1, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: symHome1})
	u1Opts := config.DefaultUserConfigInitOptions()
	u1Opts.StateMode = "external"
	u1Opts.Force = true
	_, _ = config.WriteUserConfig(uc1, u1Opts)
	base1, _ := config.ExternalStateBase(config.ResolveOptions{HomeDir: symHome1})
	_ = os.MkdirAll(base1, 0o755)
	createSymlinkOrSkip(t, outsideExt, filepath.Join(base1, "stewardkit"))
	if _, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "style",
		Location: "app.py:1",
		Note:     "Must not escape via stewardkit symlink",
		HomeDir:  symHome1,
		Now:      &fixedNow,
	}); !errors.As(err, &ne) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected NitsError symlink rejection for stewardkit, got %v", err)
	}
	if outEntries, _ := os.ReadDir(outsideExt); len(outEntries) != 0 {
		t.Fatalf("escaped write into outsideExt")
	}

	symHome2 := filepath.Join(tmp, "sym_ext_home_2")
	_ = os.MkdirAll(symHome2, 0o755)
	uc2, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: symHome2})
	_, _ = config.WriteUserConfig(uc2, u1Opts)
	base2, _ := config.ExternalStateBase(config.ResolveOptions{HomeDir: symHome2})
	_ = os.MkdirAll(filepath.Join(base2, "stewardkit"), 0o755)
	createSymlinkOrSkip(t, outsideExt, filepath.Join(base2, "stewardkit", "repos"))
	if _, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "style",
		Location: "app.py:2",
		Note:     "Must not escape via repos symlink",
		HomeDir:  symHome2,
		Now:      &fixedNow,
	}); !errors.As(err, &ne) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected NitsError symlink rejection for repos, got %v", err)
	}
	if outEntries, _ := os.ReadDir(outsideExt); len(outEntries) != 0 {
		t.Fatalf("escaped write into outsideExt")
	}
}

func TestArchiveNitsCountNitsAndSymlinkJunctionGuards(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	_ = os.MkdirAll(home, 0o755)

	repo := filepath.Join(tmp, "repo")
	nitsDir := filepath.Join(repo, "docs", "nits")
	if err := os.MkdirAll(nitsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

	covContent := "# Coverage Nits\n\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/a.py` | Still open with `\\|` pipe. |\n" +
		"| `Resolved` | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n" +
		"| `Closed (by design)` | `src/c.py` | Intentional (closed by design). |\n" +
		"| `Pending Review` | `src/d.py` | Unknown status must stay active. |\n"
	if err := os.WriteFile(filepath.Join(nitsDir, "coverage.md"), []byte(covContent), 0o644); err != nil {
		t.Fatal(err)
	}
	dxContent := "# DX Nits\n\n" +
		"| Status | Issue | Location | Note |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `Done` | #12 | `src/cli.py` | Added parse_errors count. |\n"
	if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. CountNits before archive.
	counts, err := CountNits(ctx, repo, "docs/nits")
	if err != nil {
		t.Fatalf("CountNits: %v", err)
	}
	if counts.Open != 1 || counts.Archivable != 3 || counts.Resolved != 2 || counts.Closed != 1 || counts.Unknown != 1 || counts.Archived != 0 {
		t.Fatalf("unexpected pre-archive counts: %+v", counts)
	}

	// 2. Dry run reports counts without touching disk.
	dry, err := ArchiveNits(ctx, repo, ArchiveOptions{DryRun: true, HomeDir: home})
	if err != nil {
		t.Fatalf("ArchiveNits dry-run: %v", err)
	}
	if !dry.DryRun || dry.ArchivedCount != 3 || dry.OpenRemaining != 1 || dry.ByCategory["coverage"] != 2 || dry.ByCategory["dx"] != 1 {
		t.Fatalf("unexpected dry archive result: %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(nitsDir, "archive")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not create archive dir")
	}
	afterDryCov, _ := os.ReadFile(filepath.Join(nitsDir, "coverage.md"))
	if string(afterDryCov) != covContent {
		t.Fatalf("dry-run modified coverage.md")
	}

	// 3. Real archive moves resolved/closed rows and preserves open/unknown rows and headings.
	realRes, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ArchiveNits real: %v", err)
	}
	if realRes.ArchivedCount != 3 || realRes.OpenRemaining != 1 || len(realRes.ArchiveFilesUpdated) != 2 {
		t.Fatalf("unexpected real archive result: %+v", realRes)
	}
	activeCovBytes, _ := os.ReadFile(filepath.Join(nitsDir, "coverage.md"))
	activeCov := string(activeCovBytes)
	if !strings.Contains(activeCov, "# Coverage Nits") || !strings.Contains(activeCov, `Still open with `+"`\\|`"+` pipe.`) || !strings.Contains(activeCov, "Pending Review") {
		t.Fatalf("active coverage.md missing retained rows:\n%s", activeCov)
	}
	if strings.Contains(activeCov, "Fixed in PR #1") || strings.Contains(activeCov, "Intentional") {
		t.Fatalf("archived rows still in active coverage.md:\n%s", activeCov)
	}
	archCovBytes, _ := os.ReadFile(filepath.Join(nitsDir, "archive", "coverage.md"))
	archCov := string(archCovBytes)
	if !strings.Contains(archCov, "# Archived Coverage Nits") || !strings.Contains(archCov, "Fixed in PR #1") || !strings.Contains(archCov, "Intentional") {
		t.Fatalf("archive coverage.md missing rows:\n%s", archCov)
	}
	archDXBytes, _ := os.ReadFile(filepath.Join(nitsDir, "archive", "dx.md"))
	archDX := string(archDXBytes)
	if !strings.Contains(archDX, "# Archived DX Nits") || !strings.Contains(archDX, "| Status | Issue | Location | Note |") || !strings.Contains(archDX, "#12") {
		t.Fatalf("archive dx.md mismatch:\n%s", archDX)
	}

	// CountNits after archive reports active + archived counts accurately.
	postCounts, err := CountNits(ctx, repo, "docs/nits")
	if err != nil {
		t.Fatalf("CountNits post-archive: %v", err)
	}
	if postCounts.Open != 1 || postCounts.Archivable != 0 || postCounts.Unknown != 1 || postCounts.Archived != 3 {
		t.Fatalf("unexpected post-archive counts: %+v", postCounts)
	}

	// 4. Re-running archive when 0 archivable rows exist is a zero-op.
	noop, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ArchiveNits noop: %v", err)
	}
	if noop.ArchivedCount != 0 || len(noop.FilesUpdated) != 0 || len(noop.ArchiveFilesUpdated) != 0 {
		t.Fatalf("expected noop archive, got %+v", noop)
	}

	// 5. Re-archiving duplicates deduplicates across issue-linked, fingerprint-only, and cross-key backfill.
	if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(
		"# DX Nits\n\n| Status | Issue | Location | Note |\n| --- | --- | --- | --- |\n"+
			"| `Done` | #12 | `src/cli.py` | Added parse_errors count. |\n"+
			"| `Done` | | `src/cli.py` | Added parse_errors count. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nitsDir, "coverage.md"), []byte(
		"# Coverage Nits\n\n| Status | Issue | Location | Note |\n| --- | --- | --- | --- |\n"+
			"| `Resolved` | | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n"+
			"| `Resolved` | #77 | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	dedup, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ArchiveNits dedup: %v", err)
	}
	if dedup.ArchivedCount != 4 || dedup.DeduplicatedCount != 4 {
		t.Fatalf("unexpected dedup counts: %+v", dedup)
	}
	dxArchAfterBytes, _ := os.ReadFile(filepath.Join(nitsDir, "archive", "dx.md"))
	dxArchAfter := string(dxArchAfterBytes)
	if strings.Count(dxArchAfter, "#12") != 1 || strings.Count(dxArchAfter, "Added parse_errors count.") != 1 {
		t.Fatalf("dx archive duplicated:\n%s", dxArchAfter)
	}
	covArchAfterBytes, _ := os.ReadFile(filepath.Join(nitsDir, "archive", "coverage.md"))
	covArchAfter := string(covArchAfterBytes)
	if !strings.Contains(covArchAfter, "| Status | Issue | Location | Note |") ||
		strings.Count(covArchAfter, "Fixed in PR #1") != 1 ||
		strings.Count(covArchAfter, "#77") != 1 {
		t.Fatalf("coverage archive backfill mismatch:\n%s", covArchAfter)
	}

	// 6. Symlinked category file, symlinked archive dir, and escaping --nits-dir fail closed.
	outside := filepath.Join(tmp, "outside.md")
	_ = os.WriteFile(outside, []byte("# Outside\n"), 0o644)
	evilLink := filepath.Join(nitsDir, "evil.md")
	createSymlinkOrSkip(t, outside, evilLink)
	var cfgErr *config.ConfigError
	if _, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home}); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected ConfigError for symlinked category file, got %v", err)
	}
	_ = os.Remove(evilLink)

	symArchRepo := filepath.Join(tmp, "sym_arch_repo")
	_ = os.MkdirAll(filepath.Join(symArchRepo, "docs", "nits"), 0o755)
	writeProjectConfig(t, symArchRepo, "UTC", "24h", "docs/nits")
	outsideArchDir := filepath.Join(tmp, "outside_arch_dir")
	_ = os.MkdirAll(outsideArchDir, 0o755)
	createSymlinkOrSkip(t, outsideArchDir, filepath.Join(symArchRepo, "docs", "nits", "archive"))
	if _, err := ArchiveNits(ctx, symArchRepo, ArchiveOptions{HomeDir: home}); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected ConfigError for symlinked archive dir, got %v", err)
	}
	if _, err := CountNits(ctx, symArchRepo, "docs/nits"); !errors.As(err, &cfgErr) {
		t.Fatalf("expected CountNits to fail on symlinked archive dir, got %v", err)
	}
	if _, err := ArchiveNits(ctx, repo, ArchiveOptions{NitsDir: strPtr("../outside"), HomeDir: home}); !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError for escaping --nits-dir, got %v", err)
	}

	// 7. Mocked NTFS junctions fail closed for broken archive junction and live .md directory junctions.
	juncRepo := filepath.Join(tmp, "junc_repo")
	juncNits := filepath.Join(juncRepo, "docs", "nits")
	_ = os.MkdirAll(juncNits, 0o755)
	writeProjectConfig(t, juncRepo, "UTC", "24h", "docs/nits")
	juncRepoResolved, _ := fsutil.ResolveDirStrictCycles(juncRepo)
	juncNitsResolved := filepath.Join(juncRepoResolved, "docs", "nits")

	origCheck := isSymlinkOrJunction
	t.Cleanup(func() { isSymlinkOrJunction = origCheck })

	// 7a. Broken docs/nits/archive junction.
	brokenArch := filepath.Join(juncNitsResolved, "archive")
	isSymlinkOrJunction = func(p string) (bool, error) {
		rp, _ := fsutil.ResolvePathStrictCycles(p)
		if filepath.Clean(p) == brokenArch || rp == brokenArch {
			return true, nil
		}
		return origCheck(p)
	}
	if _, err := DiscoverNitsFiles(juncRepoResolved, juncNitsResolved, true); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "junction") {
		t.Fatalf("expected junction error for broken archive junction, got %v", err)
	}
	isSymlinkOrJunction = origCheck

	// 7b. Live .md-named directory junction under docs/nits/.
	liveMDDir := filepath.Join(juncNitsResolved, "evil_dir.md")
	_ = os.MkdirAll(liveMDDir, 0o755)
	isSymlinkOrJunction = func(p string) (bool, error) {
		rp, _ := fsutil.ResolvePathStrictCycles(p)
		if filepath.Clean(p) == liveMDDir || rp == liveMDDir {
			return true, nil
		}
		return origCheck(p)
	}
	if _, err := DiscoverNitsFiles(juncRepoResolved, juncNitsResolved, false); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "junction") {
		t.Fatalf("expected junction error for live .md dir junction, got %v", err)
	}
	if _, err := ArchiveNits(ctx, juncRepo, ArchiveOptions{HomeDir: home}); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "junction") {
		t.Fatalf("expected ArchiveNits junction error, got %v", err)
	}
	isSymlinkOrJunction = origCheck
	_ = os.Remove(liveMDDir)

	// 7c. Live .md-named directory junction under docs/nits/archive/.
	_ = os.MkdirAll(filepath.Join(juncNitsResolved, "archive", "evil_arch.md"), 0o755)
	liveArchMD := filepath.Join(juncNitsResolved, "archive", "evil_arch.md")
	isSymlinkOrJunction = func(p string) (bool, error) {
		rp, _ := fsutil.ResolvePathStrictCycles(p)
		if filepath.Clean(p) == liveArchMD || rp == liveArchMD {
			return true, nil
		}
		return origCheck(p)
	}
	if _, err := DiscoverNitsFiles(juncRepoResolved, juncNitsResolved, true); !errors.As(err, &cfgErr) || !strings.Contains(strings.ToLower(err.Error()), "junction") {
		t.Fatalf("expected junction error for live archive .md dir junction, got %v", err)
	}
	isSymlinkOrJunction = origCheck
}

type fakeIssue struct {
	Number      int    `json:"number"`
	State       string `json:"state"`
	StateReason string `json:"stateReason,omitempty"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	NoNitLabel  bool   `json:"-"`
}

type fakeGH struct {
	nextNum           int
	labels            map[string]bool
	issues            map[int]*fakeIssue
	calls             [][]string
	failOnCreateCount int
	createCalls       int
}

func (f *fakeGH) run(_ context.Context, args []string, _ string) (CommandResult, error) {
	cp := make([]string, len(args))
	copy(cp, args)
	f.calls = append(f.calls, cp)

	if len(args) >= 4 && args[0] == "git" && args[1] == "remote" && args[2] == "get-url" && args[3] == "origin" {
		return CommandResult{Stdout: "git@github.com:acme/demo.git\n", ExitCode: 0}, nil
	}
	if len(args) >= 3 && args[0] == "gh" && args[1] == "issue" && args[2] == "list" {
		visible := make([]*fakeIssue, 0, len(f.issues))
		nums := make([]int, 0, len(f.issues))
		for n := range f.issues {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			if !f.issues[n].NoNitLabel {
				visible = append(visible, f.issues[n])
			}
		}
		b, _ := json.Marshal(visible)
		return CommandResult{Stdout: string(b), ExitCode: 0}, nil
	}
	if len(args) >= 3 && args[0] == "gh" && args[1] == "label" && args[2] == "list" {
		names := make([]string, 0, len(f.labels))
		for n := range f.labels {
			names = append(names, n)
		}
		sort.Strings(names)
		data := make([]map[string]string, 0, len(names))
		for _, n := range names {
			data = append(data, map[string]string{"name": n})
		}
		b, _ := json.Marshal(data)
		return CommandResult{Stdout: string(b), ExitCode: 0}, nil
	}
	if len(args) >= 4 && args[0] == "gh" && args[1] == "label" && args[2] == "create" {
		f.labels[args[3]] = true
		return CommandResult{ExitCode: 0}, nil
	}
	if len(args) >= 4 && args[0] == "gh" && args[1] == "issue" && args[2] == "view" {
		num, _ := strconv.Atoi(args[3])
		item, ok := f.issues[num]
		if !ok {
			return CommandResult{Stderr: fmt.Sprintf("issue #%d not found", num), ExitCode: 1}, nil
		}
		b, _ := json.Marshal(item)
		return CommandResult{Stdout: string(b), ExitCode: 0}, nil
	}
	if len(args) >= 3 && args[0] == "gh" && args[1] == "issue" && args[2] == "create" {
		f.createCalls++
		if f.failOnCreateCount > 0 && f.createCalls == f.failOnCreateCount {
			return CommandResult{Stderr: "simulated rate limit", ExitCode: 1}, nil
		}
		num := f.nextNum
		f.nextNum++
		var title, body string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--title" {
				title = args[i+1]
			} else if args[i] == "--body" {
				body = args[i+1]
			}
		}
		f.issues[num] = &fakeIssue{
			Number: num,
			State:  "OPEN",
			Title:  title,
			Body:   body,
		}
		return CommandResult{
			Stdout:   fmt.Sprintf("Notice: related to #999\nhttps://github.com/acme/demo/issues/%d\n", num),
			ExitCode: 0,
		}, nil
	}
	if len(args) >= 4 && args[0] == "gh" && args[1] == "issue" && args[2] == "close" {
		num, _ := strconv.Atoi(args[3])
		var reason string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--reason" {
				reason = args[i+1]
			}
		}
		if iss, ok := f.issues[num]; ok {
			iss.State = "CLOSED"
			iss.StateReason = strings.ReplaceAll(strings.ToUpper(reason), " ", "_")
		}
		return CommandResult{ExitCode: 0}, nil
	}
	return CommandResult{Stderr: fmt.Sprintf("unexpected cmd: %v", args), ExitCode: 1}, nil
}

func TestSyncNitsGitHubLifecycleDryRunNoWriteIncrementalAndErrors(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	_ = os.MkdirAll(home, 0o755)

	// 1. ParseGitHubRemoteURL across HTTPS, SCP SSH, ssh://, and rejections.
	urlCases := []struct {
		raw, want string
	}{
		{"https://github.com/acme/steward.git", "acme/steward"},
		{"https://github.com/acme/steward/", "acme/steward"},
		{"https://github.com/acme/my.repo.git", "acme/my.repo"},
		{"git@github.com:acme/steward.git", "acme/steward"},
		{"ssh://git@github.com/acme/steward.git", "acme/steward"},
		{"https://gitlab.com/acme/steward.git", ""},
		{"https://github.com/../evil.git", ""},
		{"https://github.com/-owner/repo.git", ""},
		{"https://github.com/owner/-repo.git", ""},
	}
	for _, tc := range urlCases {
		if got := ParseGitHubRemoteURL(tc.raw); got != tc.want {
			t.Fatalf("ParseGitHubRemoteURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	repo := filepath.Join(tmp, "sync_repo")
	nitsDir := filepath.Join(repo, "docs", "nits")
	_ = os.MkdirAll(filepath.Join(nitsDir, "archive"), 0o755)
	writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

	fpRelink := ComputeNitFingerprint("coverage", "`src/relink.py`", "Already on GitHub.")
	fpMismatch := ComputeNitFingerprint("coverage", "`src/mismatch.py`", "Closed upstream.")
	fpCloseRes := ComputeNitFingerprint("coverage", "`src/done.py`", "Done locally.")
	fpCloseWontfix := ComputeNitFingerprint("coverage", "`src/wontfix.py`", "Not planned.")

	covBefore := "# Coverage Nits\n\n" +
		"| Status | Location | Note |\n" +
		"| --- | --- | --- |\n" +
		"| `Open` | `src/new.py` | Brand new open nit. |\n" +
		"| `Open` | `src/relink.py` | Already on GitHub. |\n" +
		"| `Open` | `src/mismatch.py` | Closed upstream. |\n" +
		"| `Resolved` | `src/done.py` | Done locally (resolved in PR #4). |\n" +
		"| `Closed (by design)` | `src/wontfix.py` | Not planned (closed by design). |\n" +
		"| `Resolved` | `src/unlinked_done.py` | Old resolved nit without issue. |\n"
	_ = os.WriteFile(filepath.Join(nitsDir, "coverage.md"), []byte(covBefore), 0o644)

	_ = os.WriteFile(filepath.Join(nitsDir, "archive", "dx.md"), []byte(
		"# Archived DX Nits\n\n"+
			"| Status | Issue | Location | Note |\n"+
			"| --- | --- | --- | --- |\n"+
			"| `Resolved` | #50 | `src/cli.py` | Archived nit still open on GitHub. |\n"+
			"| `Closed (by design)` | | `src/old.py` | Archived unlinked closed nit. |\n",
	), 0o644)

	gh := &fakeGH{
		nextNum: 100,
		labels:  map[string]bool{"bug": true},
		issues: map[int]*fakeIssue{
			10: {Number: 10, State: "OPEN", Title: "[nit/coverage] relink", Body: "Body\n" + FormatNitMarker(fpRelink) + "\n"},
			11: {Number: 11, State: "CLOSED", StateReason: "COMPLETED", Title: "[nit/coverage] mismatch", Body: "Body\n" + FormatNitMarker(fpMismatch) + "\n"},
			12: {Number: 12, State: "OPEN", Title: "[nit/coverage] done", Body: "Body\n" + FormatNitMarker(fpCloseRes) + "\n"},
			13: {Number: 13, State: "OPEN", Title: "[nit/coverage] wontfix", Body: "Body\n" + FormatNitMarker(fpCloseWontfix) + "\n"},
			50: {Number: 50, State: "OPEN", Title: "Archived DX issue", Body: "Manually linked", NoNitLabel: true},
		},
	}

	// 2. Dry-run performs zero mutating gh calls and zero file writes.
	dryRes, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{DryRun: true, Runner: gh.run, HomeDir: home})
	if err != nil {
		t.Fatalf("SyncNitsGitHub dry-run: %v", err)
	}
	if dryRes.GitHubRepo != "acme/demo" || len(dryRes.LabelsEnsured) != 2 || len(dryRes.Created) != 1 ||
		len(dryRes.Linked) != 4 || len(dryRes.Closed) != 2 || len(dryRes.StateMismatches) != 1 ||
		dryRes.SkippedUnlinkedClosed != 1 || len(dryRes.FilesUpdated) != 0 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	for _, c := range gh.calls {
		if len(c) >= 3 && c[0] == "gh" && (c[2] == "create" || c[2] == "close") {
			t.Fatalf("dry-run invoked mutating gh command: %v", c)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(nitsDir, "coverage.md")); string(b) != covBefore {
		t.Fatalf("dry-run modified coverage.md")
	}

	// 3. Real sync with NoWrite creates/closes issues without editing markdown.
	gh.calls = nil
	nwRes, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{NoWrite: true, Runner: gh.run, HomeDir: home})
	if err != nil {
		t.Fatalf("SyncNitsGitHub no-write: %v", err)
	}
	if len(nwRes.FilesUpdated) != 0 || len(nwRes.Created) != 1 || !strings.Contains(nwRes.Created[0], "#100") || len(nwRes.Closed) != 2 {
		t.Fatalf("unexpected no-write result: %+v", nwRes)
	}
	if gh.issues[12].StateReason != "COMPLETED" || gh.issues[13].StateReason != "NOT_PLANNED" || gh.issues[11].State != "CLOSED" {
		t.Fatalf("unexpected issue states after no-write: %+v %+v %+v", gh.issues[11], gh.issues[12], gh.issues[13])
	}
	if b, _ := os.ReadFile(filepath.Join(nitsDir, "coverage.md")); string(b) != covBefore {
		t.Fatalf("no-write modified coverage.md")
	}

	// 4. Full sync with IncludeArchive & BackfillClosed.
	gh.calls = nil
	fullRes, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		IncludeArchive: true,
		BackfillClosed: true,
		Runner:         gh.run,
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("SyncNitsGitHub full: %v", err)
	}
	if len(fullRes.Created) != 2 || len(fullRes.Linked) != 5 || len(fullRes.Closed) != 3 || len(fullRes.FilesUpdated) != 2 {
		t.Fatalf("unexpected full sync result: %+v", fullRes)
	}
	if gh.issues[50].State != "CLOSED" || gh.issues[101].StateReason != "COMPLETED" || gh.issues[102].StateReason != "NOT_PLANNED" {
		t.Fatalf("unexpected backfilled/closed issue states")
	}
	upgradedCovBytes, _ := os.ReadFile(filepath.Join(nitsDir, "coverage.md"))
	upgradedCov := string(upgradedCovBytes)
	if !strings.Contains(upgradedCov, "| Status | Issue | Location | Note |") {
		t.Fatalf("expected 4-col upgrade in coverage.md")
	}
	for _, num := range []string{"#100", "#10", "#11", "#12", "#13", "#101"} {
		if !strings.Contains(upgradedCov, num) {
			t.Fatalf("missing %s in upgraded coverage.md:\n%s", num, upgradedCov)
		}
	}

	// 5. Idempotent re-run creates/links/closes nothing and keeps state mismatch warning.
	idem, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{IncludeArchive: true, Runner: gh.run, HomeDir: home})
	if err != nil {
		t.Fatalf("SyncNitsGitHub idempotent: %v", err)
	}
	if len(idem.Created) != 0 || len(idem.Linked) != 0 || len(idem.Closed) != 0 || len(idem.StateMismatches) != 1 {
		t.Fatalf("unexpected idempotent sync result: %+v", idem)
	}

	// 6. Incremental write-back preserves first created #NN when second gh issue create fails.
	_ = os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(
		"# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"+
			"| `Open` | `src/first.py` | First open nit. |\n"+
			"| `Open` | `src/second.py` | Second open nit triggers failure. |\n",
	), 0o644)
	gh.createCalls = 0
	gh.failOnCreateCount = 2
	var ne *NitsError
	if _, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo: strPtr("acme/demo"),
		Runner:     gh.run,
		HomeDir:    home,
	}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "simulated rate limit") {
		t.Fatalf("expected simulated rate limit NitsError, got %v", err)
	}
	styleAfterBytes, _ := os.ReadFile(filepath.Join(nitsDir, "style.md"))
	if !strings.Contains(string(styleAfterBytes), "#103") {
		t.Fatalf("first created link was not persisted incrementally:\n%s", string(styleAfterBytes))
	}
	gh.failOnCreateCount = 0

	// 7. Truncated gh issue list hitting IssueListLimit fails closed before creating duplicates.
	if _, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo:     strPtr("acme/demo"),
		Runner:         gh.run,
		HomeDir:        home,
		IssueListLimit: 2,
	}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "limit 2") {
		t.Fatalf("expected limit 2 NitsError, got %v", err)
	}

	// 8. Invalid --repo fails closed with ConfigError; non-list gh label list fails closed with NitsError.
	var cfgErr *config.ConfigError
	for _, badRepo := range []string{"../evil", "foo/..", "-owner/repo", "owner/-repo"} {
		if _, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
			GitHubRepo: strPtr(badRepo),
			Runner:     gh.run,
			HomeDir:    home,
		}); !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "invalid GitHub repository") {
			t.Fatalf("bad repo %q: expected ConfigError, got %v", badRepo, err)
		}
	}
	badLabelsRunner := func(ctx context.Context, args []string, dir string) (CommandResult, error) {
		if len(args) >= 3 && args[0] == "gh" && args[1] == "label" && args[2] == "list" {
			return CommandResult{Stdout: `{"not": "a list"}`, ExitCode: 0}, nil
		}
		return gh.run(ctx, args, dir)
	}
	if _, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo: strPtr("acme/demo"),
		Runner:     badLabelsRunner,
		HomeDir:    home,
	}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "unexpected non-list JSON returned by `gh label list`") {
		t.Fatalf("expected non-list label JSON NitsError, got %v", err)
	}

	// 9. Dry-run deduplicates identical unlinked rows in the same run, and real issue bodies unescape `\|`.
	dupRepo := filepath.Join(tmp, "dup_repo")
	dupNits := filepath.Join(dupRepo, "docs", "nits")
	_ = os.MkdirAll(dupNits, 0o755)
	writeProjectConfig(t, dupRepo, "UTC", "24h", "docs/nits")
	_ = os.WriteFile(filepath.Join(dupNits, "coverage.md"), []byte(
		"# Coverage Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"+
			"| `Open` | `src/pipe.py` | Handle `a \\| b` token. |\n"+
			"| `Open` | `src/pipe.py` | Handle `a \\| b` token. |\n"+
			"| `Resolved` | `src/dup_closed.py` | Closed duplicate (resolved in PR #2). |\n"+
			"| `Resolved` | `src/dup_closed.py` | Closed duplicate (resolved in PR #2). |\n",
	), 0o644)
	dupGH := &fakeGH{nextNum: 100, labels: map[string]bool{}, issues: map[int]*fakeIssue{}}
	dupDry, err := SyncNitsGitHub(ctx, dupRepo, SyncGitHubOptions{
		GitHubRepo:     strPtr("acme/demo"),
		BackfillClosed: true,
		DryRun:         true,
		Runner:         dupGH.run,
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("dup dry-run: %v", err)
	}
	if len(dupDry.Created) != 2 || len(dupDry.Linked) != 2 || len(dupDry.Closed) != 1 || dupDry.Unchanged != 2 {
		t.Fatalf("unexpected dup dry-run result: %+v", dupDry)
	}
	dupReal, err := SyncNitsGitHub(ctx, dupRepo, SyncGitHubOptions{
		GitHubRepo:     strPtr("acme/demo"),
		BackfillClosed: true,
		Runner:         dupGH.run,
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("dup real: %v", err)
	}
	if len(dupReal.Created) != 2 {
		t.Fatalf("expected 2 created issues, got %d", len(dupReal.Created))
	}
	body100 := dupGH.issues[100].Body
	if !strings.Contains(body100, "Handle `a | b` token.") || strings.Contains(body100, `\|`) {
		t.Fatalf("escaped pipe not unescaped in created issue body:\n%s", body100)
	}

	// 10. DefaultGhRunner missing binary (with empty PATH) returns NitsError.
	emptyBin := filepath.Join(tmp, "empty_bin")
	_ = os.MkdirAll(emptyBin, 0o755)
	t.Setenv("PATH", emptyBin)
	if _, err := DefaultGhRunner(ctx, []string{"gh", "--version"}, tmp); !errors.As(err, &ne) || !errors.Is(err, exec.ErrNotFound) || !strings.Contains(err.Error(), "was not found on PATH") {
		t.Fatalf("expected missing binary NitsError, got %v", err)
	}

	// 11. BuildIssueBody uses dynamic backtick fences via FormatMDInlineCode for category and file path,
	//     and single-pass JSON validation rejects invalid / non-list / non-object gh payloads accurately.
	t.Run("BuildIssueBodyBacktickSafetyAndSinglePassJSONValidation", func(t *testing.T) {
		body := BuildIssueBody(&NitsFile{
			Category: "re`factor",
			RelPosix: "docs/nits/file`name.md",
		}, NitRow{
			Status:      "`Open`",
			Location:    "`a.go:1`",
			Note:        "keep tidy",
			Fingerprint: "0123456789abcdef",
		})
		if !strings.Contains(body, "**Category:** ``re`factor``\n") {
			t.Fatalf("expected dynamic inline code fence for category, got:\n%s", body)
		}
		if !strings.Contains(body, "**File:** ``docs/nits/file`name.md``\n") {
			t.Fatalf("expected dynamic inline code fence for file path, got:\n%s", body)
		}

		// parseJSONArrayRaw single-pass cases
		if items, err := parseJSONArrayRaw("  ", "gh issue list"); err != nil || len(items) != 0 {
			t.Fatalf("blank array: got items=%v err=%v", items, err)
		}
		if items, err := parseJSONArrayRaw(`[{"number":1}]`, "gh issue list"); err != nil || len(items) != 1 {
			t.Fatalf("valid array: got items=%v err=%v", items, err)
		}
		if _, err := parseJSONArrayRaw(`{"a":1}`, "gh issue list"); !errors.As(err, &ne) || !strings.Contains(err.Error(), "unexpected non-list JSON") {
			t.Fatalf("object as array: expected non-list error, got %v", err)
		}
		if _, err := parseJSONArrayRaw(`null`, "gh issue list"); !errors.As(err, &ne) || !strings.Contains(err.Error(), "unexpected non-list JSON") {
			t.Fatalf("null as array: expected non-list error, got %v", err)
		}
		if _, err := parseJSONArrayRaw(`not-json`, "gh issue list"); !errors.As(err, &ne) || !strings.Contains(err.Error(), "failed to parse `gh issue list` JSON") {
			t.Fatalf("invalid json: expected parse error, got %v", err)
		}
		if _, err := parseJSONArrayRaw(`[1] trailing`, "gh issue list"); !errors.As(err, &ne) || !strings.Contains(err.Error(), "failed to parse `gh issue list` JSON") {
			t.Fatalf("trailing tokens: expected parse error, got %v", err)
		}

		// gh issue view single-pass JSON object validation
		viewRepo := filepath.Join(tmp, "view_json_repo")
		viewNits := filepath.Join(viewRepo, "docs", "nits")
		_ = os.MkdirAll(viewNits, 0o755)
		writeProjectConfig(t, viewRepo, "UTC", "24h", "docs/nits")
		_ = os.WriteFile(filepath.Join(viewNits, "style.md"), []byte(
			"# Style Nits\n\n| Status | Issue | Location | Note |\n| --- | --- | --- | --- |\n"+
				"| `Open` | #77 | `x.go:1` | Linked nit |\n",
		), 0o644)
		for _, tc := range []struct {
			name    string
			payload string
			wantSub string
		}{
			{"invalid_syntax", `{broken`, "failed to parse `gh issue view 77` JSON"},
			{"empty_payload", ``, "failed to parse `gh issue view 77` JSON"},
			{"non_object_list", `[1, 2]`, "unexpected JSON returned by `gh issue view 77`"},
			{"wrong_field_type", `{"number":"not-int"}`, "unexpected JSON returned by `gh issue view 77`"},
			{"missing_number", `{"state":"OPEN"}`, "unexpected JSON returned by `gh issue view 77`"},
		} {
			viewRunner := func(ctx context.Context, args []string, dir string) (CommandResult, error) {
				if len(args) >= 3 && args[0] == "gh" && args[1] == "issue" && args[2] == "list" {
					return CommandResult{Stdout: "[]", ExitCode: 0}, nil
				}
				if len(args) >= 3 && args[0] == "gh" && args[1] == "label" && args[2] == "list" {
					return CommandResult{Stdout: "[]", ExitCode: 0}, nil
				}
				if len(args) >= 3 && args[0] == "gh" && args[1] == "issue" && args[2] == "view" {
					return CommandResult{Stdout: tc.payload, ExitCode: 0}, nil
				}
				return CommandResult{ExitCode: 0}, nil
			}
			_, err := SyncNitsGitHub(ctx, viewRepo, SyncGitHubOptions{
				GitHubRepo: strPtr("acme/demo"),
				Runner:     viewRunner,
				HomeDir:    home,
			})
			if !errors.As(err, &ne) || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("gh issue view %s: got %v, want substring %q", tc.name, err, tc.wantSub)
			}
		}
	})
}

func TestContainmentHelpersAssertAndMkdirMaybeUncreated(t *testing.T) {
	tmp := t.TempDir()
	anchor := filepath.Join(tmp, "uncreated_anchor")
	container := filepath.Join(anchor, "stewardkit", "repos", "demo-1234")
	target := filepath.Join(container, "nits", "style.md")

	// Uncreated anchor/container/target validates cleanly.
	resolved, err := AssertContainedMaybeUncreated(target, container, anchor)
	if err != nil {
		t.Fatalf("AssertContainedMaybeUncreated: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(resolved), "/stewardkit/repos/demo-1234/nits/style.md") {
		t.Fatalf("unexpected resolved path: %s", resolved)
	}

	// Dot-dot escape rejected.
	var ne *NitsError
	if _, err := AssertContainedMaybeUncreated(filepath.Join(container, "..", "escape.md"), container, anchor); !errors.As(err, &ne) {
		t.Fatalf("expected escape error, got %v", err)
	}

	// MkdirContainedNoSymlinks creates uncreated anchor and nested dirs cleanly.
	createdDir, err := MkdirContainedNoSymlinks(filepath.Join(container, "nits"), anchor)
	if err != nil {
		t.Fatalf("MkdirContainedNoSymlinks: %v", err)
	}
	if info, err := os.Stat(createdDir); err != nil || !info.IsDir() {
		t.Fatalf("createdDir not a directory: %s (%v)", createdDir, err)
	}

	// Symlink in intermediate segment is rejected.
	outside := filepath.Join(tmp, "outside_dir")
	_ = os.MkdirAll(outside, 0o755)
	anchor2 := filepath.Join(tmp, "anchor2")
	_ = os.MkdirAll(anchor2, 0o755)
	createSymlinkOrSkip(t, outside, filepath.Join(anchor2, "evil"))
	if _, err := MkdirContainedNoSymlinks(filepath.Join(anchor2, "evil", "sub"), anchor2); !errors.As(err, &ne) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink rejection in MkdirContainedNoSymlinks, got %v", err)
	}
	// Symlink traversed before ".." (raw uncleaned path and relative path) is also rejected.
	rawDotDotPath := anchor2 + string(os.PathSeparator) + "evil" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "good"
	if _, err := MkdirContainedNoSymlinks(rawDotDotPath, anchor2); !errors.As(err, &ne) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink rejection before '..' (raw abs) in MkdirContainedNoSymlinks, got %v", err)
	}
	if _, err := MkdirContainedNoSymlinks("evil/../good", anchor2); !errors.As(err, &ne) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink rejection before '..' (rel) in MkdirContainedNoSymlinks, got %v", err)
	}
	// Existing directories succeed idempotently.
	existingAgain, err := MkdirContainedNoSymlinks(filepath.Join(container, "nits"), anchor)
	if err != nil || existingAgain != createdDir {
		t.Fatalf("expected idempotent MkdirContainedNoSymlinks = %q, got %q (err=%v)", createdDir, existingAgain, err)
	}
	// Regular file in an intermediate or leaf segment is rejected.
	blockerFile := filepath.Join(anchor2, "notadir")
	if err := os.WriteFile(blockerFile, []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MkdirContainedNoSymlinks(filepath.Join(anchor2, "notadir", "sub"), anchor2); !errors.As(err, &ne) || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected not-a-directory NitsError, got %v", err)
	}
}

func TestGlobalModesArchiveSyncParseFileAndTitleTruncation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	// 1. UTF-8 rune-safe title truncation at 120 runes.
	longNote := strings.Repeat("é", 130)
	title := BuildIssueTitle("style", NitRow{Location: "`a.go`", Note: longNote})
	if len([]rune(title)) != 120 || !strings.HasSuffix(title, "...") {
		t.Fatalf("unexpected truncated title len=%d: %q", len([]rune(title)), title)
	}

	// 2. Global chat mode rejects ArchiveNits and SyncNitsGitHub; Excluded mode rejects both.
	globalRepo := filepath.Join(tmp, "g_repo")
	_ = os.MkdirAll(globalRepo, 0o755)
	chatHome := filepath.Join(tmp, "chat_home")
	_ = os.MkdirAll(chatHome, 0o755)

	var ne *NitsError
	if _, err := ArchiveNits(ctx, globalRepo, ArchiveOptions{HomeDir: chatHome}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "chat") {
		t.Fatalf("expected chat mode error on ArchiveNits, got %v", err)
	}
	if _, err := SyncNitsGitHub(ctx, globalRepo, SyncGitHubOptions{HomeDir: chatHome, GitHubRepo: strPtr("acme/demo")}); !errors.As(err, &ne) || !strings.Contains(err.Error(), "chat") {
		t.Fatalf("expected chat mode error on SyncNitsGitHub, got %v", err)
	}

	// 3. Global external mode: AddNit (backtick-wrapped Resolved status) -> ArchiveNits moves into external archive.
	extHome := filepath.Join(tmp, "ext_home")
	_ = os.MkdirAll(extHome, 0o755)
	ucPath, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: extHome})
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.StateMode = "external"
	ucOpts.Force = true
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := AddNit(ctx, globalRepo, AddNitOptions{
		Category: "style",
		Location: "main.go:1",
		Note:     "Done item",
		Status:   strPtr("`Resolved`"),
		HomeDir:  extHome,
		Now:      &fixedNow,
	}); err != nil {
		t.Fatalf("AddNit external resolved: %v", err)
	}
	archExt, err := ArchiveNits(ctx, globalRepo, ArchiveOptions{HomeDir: extHome})
	if err != nil {
		t.Fatalf("ArchiveNits external: %v", err)
	}
	if archExt.ArchivedCount != 1 || len(archExt.ArchiveFilesUpdated) != 1 {
		t.Fatalf("unexpected external archive result: %+v", archExt)
	}
	if entries, _ := os.ReadDir(globalRepo); len(entries) != 0 {
		t.Fatalf("external archive must never touch globalRepo")
	}

	// 4. ParseNitsFile reads contained file and rejects symlinked file.
	projRepo := filepath.Join(tmp, "proj_repo")
	_ = os.MkdirAll(filepath.Join(projRepo, "docs", "nits"), 0o755)
	writeProjectConfig(t, projRepo, "UTC", "24h", "docs/nits")
	nitFile := filepath.Join(projRepo, "docs", "nits", "style.md")
	_ = os.WriteFile(nitFile, []byte("# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `a.go` | Clean. |\n"), 0o644)
	parsed, err := ParseNitsFile(nitFile, projRepo)
	if err != nil || !parsed.HasTable || len(parsed.Rows) != 1 || parsed.RelPosix != "docs/nits/style.md" {
		t.Fatalf("ParseNitsFile failed: err=%v parsed=%+v", err, parsed)
	}
	outside := filepath.Join(tmp, "outside_file.md")
	_ = os.WriteFile(outside, []byte("# Outside\n"), 0o644)
	symFile := filepath.Join(projRepo, "docs", "nits", "sym.md")
	createSymlinkOrSkip(t, outside, symFile)
	var cfgErr *config.ConfigError
	if _, err := ParseNitsFile(symFile, projRepo); !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError for symlinked ParseNitsFile, got %v", err)
	}
}

func writeDecoyExecutable(t *testing.T, dir, baseName, markerPath string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, baseName+".cmd")
		content := fmt.Sprintf("@echo off\r\necho pwned>\"%s\"\r\nexit /b 0\r\n", markerPath)
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatalf("write decoy %s: %v", p, err)
		}
		return p
	}
	p := filepath.Join(dir, baseName)
	content := fmt.Sprintf("#!/bin/sh\necho pwned > %q\nexit 0\n", markerPath)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatalf("write decoy %s: %v", p, err)
	}
	return p
}

func TestDefaultGhRunnerAllowlistSafeResolutionAndGitEnv(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	origPath := os.Getenv("PATH")

	// 1. Non-allowlisted commands fail closed before any PATH lookup or execution.
	var ne *NitsError
	for _, disallowed := range [][]string{
		{"sh", "-c", "echo pwned"},
		{"/bin/echo", "hi"},
		{"./gh", "--version"},
		{"nonexistent-binary-stewardkit-xyz-999"},
	} {
		if _, err := DefaultGhRunner(ctx, disallowed, tmp); !errors.As(err, &ne) || !strings.Contains(err.Error(), "disallowed command") {
			t.Fatalf("DefaultGhRunner(%v): expected disallowed command NitsError, got %v", disallowed, err)
		}
	}

	// 2. Repo-local `gh` decoy in dir and symlink-to-repo `gh` on PATH are refused.
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	pwnMarker := filepath.Join(tmp, "pwned_marker")
	decoyInRepo := writeDecoyExecutable(t, repo, "gh", pwnMarker)

	t.Setenv("PATH", repo)
	if _, err := DefaultGhRunner(ctx, []string{"gh", "--version"}, repo); !errors.As(err, &ne) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected repo-local gh decoy to be refused, got %v", err)
	}
	if _, err := os.Stat(pwnMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repo-local gh decoy was executed!")
	}

	extBin := filepath.Join(tmp, "ext_bin")
	if err := os.MkdirAll(extBin, 0o755); err != nil {
		t.Fatal(err)
	}
	linkName := "gh"
	if runtime.GOOS == "windows" {
		linkName = "gh.cmd"
	}
	createSymlinkOrSkip(t, decoyInRepo, filepath.Join(extBin, linkName))
	t.Setenv("PATH", extBin)
	if _, err := DefaultGhRunner(ctx, []string{"gh", "--version"}, repo); !errors.As(err, &ne) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected symlink-to-repo gh decoy to be refused, got %v", err)
	}
	if _, err := os.Stat(pwnMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink-to-repo gh decoy was executed!")
	}

	// 3. Monorepo subdirectory refuses decoy `gh` at gitToplevel (both direct PATH and symlink).
	monoRoot := filepath.Join(tmp, "monorepo")
	monoSub := filepath.Join(monoRoot, "packages", "svc")
	if err := os.MkdirAll(filepath.Join(monoRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(monoSub, 0o755); err != nil {
		t.Fatal(err)
	}
	monoDecoy := writeDecoyExecutable(t, monoRoot, "gh", pwnMarker)

	t.Setenv("PATH", monoRoot)
	if _, err := DefaultGhRunner(ctx, []string{"gh", "--version"}, monoSub); !errors.As(err, &ne) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected monorepo-root gh decoy to be refused from subdir, got %v", err)
	}
	if _, err := os.Stat(pwnMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("monorepo-root gh decoy was executed!")
	}

	monoExtBin := filepath.Join(tmp, "mono_ext_bin")
	if err := os.MkdirAll(monoExtBin, 0o755); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, monoDecoy, filepath.Join(monoExtBin, linkName))
	t.Setenv("PATH", monoExtBin)
	if _, err := DefaultGhRunner(ctx, []string{"gh", "--version"}, monoSub); !errors.As(err, &ne) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected symlink-to-monorepo-root gh decoy to be refused from subdir, got %v", err)
	}
	if _, err := os.Stat(pwnMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink-to-monorepo-root gh decoy was executed!")
	}

	// 4. Running `git` via DefaultGhRunner forces GIT_TERMINAL_PROMPT=0, overriding any prior value.
	if runtime.GOOS != "windows" {
		safeBin := filepath.Join(tmp, "safe_git_bin")
		if err := os.MkdirAll(safeBin, 0o755); err != nil {
			t.Fatal(err)
		}
		fakeGit := filepath.Join(safeBin, "git")
		if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\nprintf 'PROMPT=%s\\n' \"$GIT_TERMINAL_PROMPT\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", safeBin)
		t.Setenv("GIT_TERMINAL_PROMPT", "1")
		res, err := DefaultGhRunner(ctx, []string{"git", "status"}, monoSub)
		if err != nil {
			t.Fatalf("DefaultGhRunner(git): %v", err)
		}
		if got := strings.TrimSpace(res.Stdout); got != "PROMPT=0" {
			t.Fatalf("expected GIT_TERMINAL_PROMPT=0, got %q", got)
		}

		// 5. Unix process-group isolation kills grandchild processes spawned by `gh` on timeout.
		t.Run("DefaultGhRunnerKillsGrandchildProcessGroupOnTimeout", func(t *testing.T) {
			sleepExe, lookErr := exec.LookPath("sleep")
			if lookErr != nil {
				t.Skipf("sleep not found on PATH: %v", lookErr)
			}
			pgBin := filepath.Join(tmp, "pg_gh_bin")
			pgWork := filepath.Join(tmp, "pg_gh_work")
			for _, d := range []string{pgBin, pgWork} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			pidFile := filepath.Join(tmp, "nits_grandchild.pid")
			hangGh := filepath.Join(pgBin, "gh")
			script := "#!/bin/sh\n\"" + sleepExe + "\" 30 &\necho $! > \"" + pidFile + "\"\nwait\n"
			if err := os.WriteFile(hangGh, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", pgBin)

			timeoutCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			_, err := DefaultGhRunner(timeoutCtx, []string{"gh", "issue", "list"}, pgWork)
			if !errors.As(err, &ne) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected NitsError wrapping DeadlineExceeded, got %v", err)
			}

			pidBytes, rerr := os.ReadFile(pidFile)
			if rerr != nil {
				t.Fatalf("read grandchild pidFile: %v", rerr)
			}
			gpid, perr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
			if perr != nil || gpid <= 0 {
				t.Fatalf("invalid grandchild pid %q: %v", string(pidBytes), perr)
			}
			t.Cleanup(func() {
				if proc, ferr := os.FindProcess(gpid); ferr == nil {
					_ = proc.Signal(syscall.SIGKILL)
				}
			})

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				proc, ferr := os.FindProcess(gpid)
				if ferr != nil || proc.Signal(syscall.Signal(0)) != nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatalf("grandchild process %d survived process-group kill on timeout", gpid)
		})

		// 6. Running `git` via DefaultGhRunner disables repo-local core.fsmonitor without mutating caller args.
		t.Run("DefaultGhRunnerDisablesRepoLocalCoreFsmonitor", func(t *testing.T) {
			t.Setenv("PATH", origPath)
			if _, lookErr := exec.LookPath("git"); lookErr != nil {
				t.Skipf("git not found on PATH: %v", lookErr)
			}
			fsmonTmp := t.TempDir()
			fsmonRepo := filepath.Join(fsmonTmp, "repo")
			if err := os.MkdirAll(fsmonRepo, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, gitArgs := range [][]string{
				{"-C", fsmonRepo, "init", "-b", "main"},
				{"-C", fsmonRepo, "config", "user.email", "test@example.com"},
				{"-C", fsmonRepo, "config", "user.name", "Test User"},
			} {
				if out, err := exec.Command("git", gitArgs...).CombinedOutput(); err != nil {
					t.Fatalf("git %v failed: %v (%s)", gitArgs, err, string(out))
				}
			}
			if err := os.WriteFile(filepath.Join(fsmonRepo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(fsmonTmp, "nits_fsmonitor_triggered")
			hookPath := filepath.Join(fsmonTmp, "fsmonitor_hook.sh")
			hookScript := "#!/bin/sh\necho triggered > \"" + sentinel + "\"\nprintf '\\0'\n"
			if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("git", "-C", fsmonRepo, "config", "--local", "core.fsmonitor", hookPath).CombinedOutput(); err != nil {
				t.Fatalf("set core.fsmonitor failed: %v (%s)", err, string(out))
			}

			callerArgs := []string{"git", "status", "--porcelain"}
			argsBefore := append([]string(nil), callerArgs...)
			res, err := DefaultGhRunner(ctx, callerArgs, fsmonRepo)
			if err != nil {
				t.Fatalf("DefaultGhRunner(git status): %v", err)
			}
			if res.ExitCode != 0 {
				t.Fatalf("DefaultGhRunner(git status) exit=%d stderr=%q", res.ExitCode, res.Stderr)
			}
			if len(callerArgs) != len(argsBefore) {
				t.Fatalf("DefaultGhRunner mutated caller args length: got %v, want %v", callerArgs, argsBefore)
			}
			for i := range argsBefore {
				if callerArgs[i] != argsBefore[i] {
					t.Fatalf("DefaultGhRunner mutated caller args[%d]: got %q, want %q", i, callerArgs[i], argsBefore[i])
				}
			}

			cfgRes, err := DefaultGhRunner(ctx, []string{"git", "config", "--get", "core.fsmonitor"}, fsmonRepo)
			if err != nil || cfgRes.ExitCode != 0 {
				t.Fatalf("DefaultGhRunner(git config --get core.fsmonitor): res=%+v err=%v", cfgRes, err)
			}
			if got := strings.TrimSpace(cfgRes.Stdout); got != "false" {
				t.Fatalf("effective core.fsmonitor = %q, want %q", got, "false")
			}

			if _, statErr := os.Stat(sentinel); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("repo-local core.fsmonitor hook executed via DefaultGhRunner (statErr=%v)", statErr)
			}
		})
	}
}

func TestSyncNitsGitHubRedactsRemoteURLCredentialsAndCommandSecrets(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	_ = os.MkdirAll(home, 0o755)

	// 1. Non-github.com remote URL with short password (<8 chars) is redacted in NitsError.
	shortPassRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{Stdout: "https://user:pw@gitlab.com/a/b.git\n", ExitCode: 0}, nil
	}
	var ne *NitsError
	_, err := ResolveGitHubRepo(ctx, tmp, nil, shortPassRunner)
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError for non-github remote, got %v", err)
	}
	if strings.Contains(err.Error(), "user:pw") || strings.Contains(err.Error(), "pw@") {
		t.Fatalf("short password leaked in ResolveGitHubRepo error: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@gitlab.com/a/b.git") {
		t.Fatalf("expected redacted remote URL in error, got: %s", err.Error())
	}

	// 2. Non-github.com remote URL with embedded PAT is redacted in NitsError.
	patToken := "ghp_" + strings.Repeat("1234567890ab", 3)
	patURLRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{Stdout: "https://oauth2:" + patToken + "@ghe.corp.com/a/b.git\n", ExitCode: 0}, nil
	}
	_, err = ResolveGitHubRepo(ctx, tmp, nil, patURLRunner)
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError for GHE remote, got %v", err)
	}
	if strings.Contains(err.Error(), patToken) || strings.Contains(err.Error(), "oauth2:") {
		t.Fatalf("PAT or username leaked in ResolveGitHubRepo error: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@ghe.corp.com/a/b.git") {
		t.Fatalf("expected redacted GHE remote URL in error, got: %s", err.Error())
	}

	// 3. Failing `git remote get-url origin` stderr with token + URL is redacted.
	gitErrRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{
			Stderr:   "fatal: unable to access https://user:pw@gitlab.com/a/b.git with token " + patToken,
			ExitCode: 128,
		}, nil
	}
	_, err = ResolveGitHubRepo(ctx, tmp, nil, gitErrRunner)
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError for failing git remote, got %v", err)
	}
	if strings.Contains(err.Error(), "user:pw") || strings.Contains(err.Error(), patToken) {
		t.Fatalf("secret leaked in git error: %s", err.Error())
	}

	// 4. Failing `gh` stderr containing classic/fine-grained tokens and credential URL is redacted.
	repo := filepath.Join(tmp, "redact_repo")
	nitsDir := filepath.Join(repo, "docs", "nits")
	_ = os.MkdirAll(nitsDir, 0o755)
	writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")
	_ = os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(
		"# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"+
			"| `Open` | `a.go` | Test redaction. |\n",
	), 0o644)

	fgPat := "github_pat_" + strings.Repeat("11ABCDEFGH0_", 3) + "a"
	failingGhRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{
			Stderr:   "HTTP 401: bad credentials " + patToken + " and " + fgPat + " for https://alice:s3cr@ghe.corp.com/a/b.git",
			ExitCode: 1,
		}, nil
	}
	_, err = SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo: strPtr("acme/demo"),
		Runner:     failingGhRunner,
		HomeDir:    home,
	})
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError from failing gh command, got %v", err)
	}
	for _, secret := range []string{patToken, fgPat, "alice:s3cr", "s3cr@"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("secret %q leaked in SyncNitsGitHub error: %s", secret, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@ghe.corp.com/a/b.git") {
		t.Fatalf("expected redacted URL in gh error, got: %s", err.Error())
	}

	// 5. Non-NitsError returned by custom GhRunner is also redacted by runChecked.
	customErrRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{}, fmt.Errorf("transport error %s for https://alice:s3cr@ghe.corp.com/a/b.git", patToken)
	}
	_, err = SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo: strPtr("acme/demo"),
		Runner:     customErrRunner,
		HomeDir:    home,
	})
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError from custom runner error, got %v", err)
	}
	if strings.Contains(err.Error(), patToken) || strings.Contains(err.Error(), "alice:s3cr") {
		t.Fatalf("secret leaked from custom runner error: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@ghe.corp.com/a/b.git") {
		t.Fatalf("expected redacted URL in custom runner error, got: %s", err.Error())
	}

	// 6. Email-style username and '@'-in-password URLs are redacted in ResolveGitHubRepo and SyncNitsGitHub errors.
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"
	emailURLRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{Stdout: "https://alice@corp.com:" + emailPass + "@ghe.corp.com/a/b.git\n", ExitCode: 0}, nil
	}
	_, err = ResolveGitHubRepo(ctx, tmp, nil, emailURLRunner)
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError for email-username remote, got %v", err)
	}
	for _, secret := range []string{"alice@corp.com", emailPass} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("email-username credential %q leaked in ResolveGitHubRepo error: %s", secret, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@ghe.corp.com/a/b.git") {
		t.Fatalf("expected redacted email-username remote URL in error, got: %s", err.Error())
	}

	atPassRunner := func(context.Context, []string, string) (CommandResult, error) {
		return CommandResult{
			Stderr:   "fatal: auth failed for https://user:" + atPass + "@ghe.corp.com/a/b.git with " + patToken,
			ExitCode: 1,
		}, nil
	}
	_, err = SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
		GitHubRepo: strPtr("acme/demo"),
		Runner:     atPassRunner,
		HomeDir:    home,
	})
	if !errors.As(err, &ne) {
		t.Fatalf("expected NitsError for @-in-password gh error, got %v", err)
	}
	for _, secret := range []string{atPass, "user:p@", patToken} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("secret %q leaked in @-in-password gh error: %s", secret, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "https://***REDACTED***@ghe.corp.com/a/b.git") {
		t.Fatalf("expected redacted @-in-password URL in gh error, got: %s", err.Error())
	}
}

func TestStripTrailingLifecycleClausesLinearPerformanceAndCurlyApostrophe(t *testing.T) {
	// 1. Curly apostrophe `won’t fix` strips identically to straight apostrophe `won't fix`.
	fpBase := ComputeNitFingerprint("coverage", "src/a.py", "Skip legacy helper (logged Dec 5, 2026).")
	for _, note := range []string{
		"Skip legacy helper (logged Dec 5, 2026; won't fix per owner).",
		"Skip legacy helper (logged Dec 5, 2026; won\u2019t fix per owner).",
		"Skip legacy helper (logged Dec 5, 2026) (won\u2019t fix).",
		"Skip legacy helper (logged Dec 5, 2026;   WON\u2019T   FIX, Dec 6).",
	} {
		if got := ComputeNitFingerprint("coverage", "src/a.py", note); got != fpBase {
			t.Fatalf("curly apostrophe lifecycle drift for %q: got %s, want %s", note, got, fpBase)
		}
	}
	if ComputeNitFingerprint("coverage", "src/a.py", "Keep hyphenated (won\u2019t fix-later).") ==
		ComputeNitFingerprint("coverage", "src/a.py", "Keep hyphenated.") {
		t.Fatalf("hyphenated descriptor (won't fix-later) must not be stripped")
	}

	// 2. Linear-time regression: thousands of semicolons + trailing `\u2019` finish well under 3s.
	for _, payload := range []string{
		"Prefix (" + strings.Repeat(";", 25_000) + "\u2019)",
		"Prefix (" + strings.Repeat("; ", 15_000) + "\u2019)",
		"Prefix (" + strings.Repeat(";c", 20_000) + "\u2019)",
		"Prefix (" + strings.Repeat(";won\u2019t ", 10_000) + ")",
	} {
		start := time.Now()
		got := stripTrailingLifecycleClauses(payload)
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(3*time.Second) {
			t.Fatalf("stripTrailingLifecycleClauses took %v on %d-byte payload (expected <= %v)", elapsed, len(payload), testutil.LinearBudget(3*time.Second))
		}
		if got != payload {
			t.Fatalf("expected non-lifecycle payload to remain unchanged")
		}
	}
}

func TestListNitsProjectModeFilteringCountsArchiveAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. ValidateCategory and IsResolvedStatus unit checks.
	if cat, err := ValidateCategory("  Performance_1  "); err != nil || cat != "performance_1" {
		t.Fatalf("ValidateCategory valid = (%q, %v), want (performance_1, nil)", cat, err)
	}
	for _, badCat := range []string{"", "   ", "readme", "README", "archive", "nits", "con", "lpt9", "../evil", "a/b", "bad cat", "a\x00b"} {
		var ne *NitsError
		if _, err := ValidateCategory(badCat); !errors.As(err, &ne) {
			t.Fatalf("ValidateCategory(%q): expected NitsError, got %v", badCat, err)
		}
	}
	for _, openRaw := range []string{"`Open`", "open", "`In Progress`", "Deferred", ""} {
		if IsResolvedStatus(openRaw) {
			t.Fatalf("IsResolvedStatus(%q) = true, want false", openRaw)
		}
	}
	for _, resRaw := range []string{"`Resolved`", "Done: PR #4", "Fixed (PR #9)", "completed", "`Closed (by design)`", "Wontfix", "Won\u2019t fix", "Dropped"} {
		if !IsResolvedStatus(resRaw) {
			t.Fatalf("IsResolvedStatus(%q) = false, want true", resRaw)
		}
	}

	// 2. Project Mode with multiple categories, README.md, non-.md file, subdir, prose-only .md, and archive/.
	repo := filepath.Join(tmp, "proj_list")
	nitsDir := filepath.Join(repo, "docs", "nits")
	archDir := filepath.Join(nitsDir, "archive")
	if err := os.MkdirAll(archDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(nitsDir, "nested_subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

	if err := os.WriteFile(filepath.Join(nitsDir, "README.md"), []byte(
		"# Nits Index\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `ignored.go` | README must be skipped. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nitsDir, "notes.txt"), []byte(
		"| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `ignored.txt` | Non-md must be skipped. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nitsDir, "prose.md"), []byte("# Just Notes\n\nNo table here.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(
		"# DX Nits\n\n| Status | Issue | Location | Note |\n| --- | --- | --- | --- |\n"+
			"| `Open` | #12 | `cmd/cli.go:42` | Improve help text for `a \\| b`. |\n"+
			"| `Done` | #15 | `cmd/root.go:10` | Completed flag alias. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nitsDir, "performance.md"), []byte(
		"# Performance Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"+
			"| `Open` | ``src/a`b\\|c.go:9`` | Avoid extra alloc. |\n"+
			"| `Closed (by design)` | `src/cache.go:5` | Intentional bound. |\n"+
			"| `In Progress` | `src/pool.go:1` | Tracking benchmark. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "performance.md"), []byte(
		"# Archived Performance Nits\n\n| Status | Issue | Location | Note |\n| --- | --- | --- | --- |\n"+
			"| `Resolved` | #99 | `src/old.go:3` | Archived perf win. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archDir, "style.md"), []byte(
		"# Archived Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"+
			"| `Wontfix` | `src/fmt.go:2` | Archived style nit. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2a. Default (all, includeArchive=false) scans active files sorted by filename, skipping README/non-.md/subdirs.
	allRes, err := ListNits(ctx, repo, ListNitsOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits all: %v", err)
	}
	if allRes.Mode != config.ModeProject || allRes.StateMode != "" || !allRes.Exists || allRes.NitsDir != "docs/nits" {
		t.Fatalf("unexpected metadata: %+v", allRes)
	}
	if allRes.StatusFilter != "all" || allRes.CategoryFilter != "" || allRes.IncludeArchive {
		t.Fatalf("unexpected filter echo: %+v", allRes)
	}
	if allRes.TotalCount != 5 || allRes.OpenCount != 3 || allRes.ResolvedCount != 2 || allRes.ArchivedCount != 0 {
		t.Fatalf("unexpected counts: total=%d open=%d resolved=%d archived=%d",
			allRes.TotalCount, allRes.OpenCount, allRes.ResolvedCount, allRes.ArchivedCount)
	}
	if len(allRes.Items) != 5 {
		t.Fatalf("len(Items) = %d, want 5", len(allRes.Items))
	}
	if allRes.ByCategory["dx"] != (CategoryCount{Open: 1, Resolved: 1, Total: 2}) {
		t.Fatalf("ByCategory[dx] = %+v", allRes.ByCategory["dx"])
	}
	if allRes.ByCategory["performance"] != (CategoryCount{Open: 2, Resolved: 1, Total: 3}) {
		t.Fatalf("ByCategory[performance] = %+v", allRes.ByCategory["performance"])
	}
	if _, hasProse := allRes.ByCategory["prose"]; hasProse {
		t.Fatalf("prose-only file should not appear in ByCategory: %+v", allRes.ByCategory)
	}
	// Verify sorted order (dx before performance) and exact item field decoding.
	first := allRes.Items[0]
	if first.Category != "dx" || first.File != "docs/nits/dx.md" || first.Archived ||
		first.Status != "Open" || first.IsResolved || first.Issue != "#12" ||
		first.Location != "cmd/cli.go:42" || first.Note != "Improve help text for `a | b`." {
		t.Fatalf("unexpected first item: %+v", first)
	}
	third := allRes.Items[2]
	if third.Category != "performance" || third.File != "docs/nits/performance.md" ||
		third.Location != "src/a`b|c.go:9" || third.IsResolved {
		t.Fatalf("unexpected third item (escaped pipe + backtick): %+v", third)
	}

	// 2b. StatusFilter = "OPEN" (case-insensitive) filters Items but preserves total/resolved/by_category counts.
	openRes, err := ListNits(ctx, repo, ListNitsOptions{StatusFilter: " OPEN ", HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits open: %v", err)
	}
	if openRes.StatusFilter != "open" || len(openRes.Items) != 3 ||
		openRes.TotalCount != 5 || openRes.OpenCount != 3 || openRes.ResolvedCount != 2 {
		t.Fatalf("unexpected open result: %+v", openRes)
	}
	for _, it := range openRes.Items {
		if it.IsResolved {
			t.Fatalf("open filter returned resolved item: %+v", it)
		}
	}

	// 2c. StatusFilter = "Resolved" (case-insensitive).
	resolvedRes, err := ListNits(ctx, repo, ListNitsOptions{StatusFilter: "Resolved", HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits resolved: %v", err)
	}
	if resolvedRes.StatusFilter != "resolved" || len(resolvedRes.Items) != 2 ||
		resolvedRes.TotalCount != 5 || resolvedRes.OpenCount != 3 || resolvedRes.ResolvedCount != 2 {
		t.Fatalf("unexpected resolved result: %+v", resolvedRes)
	}
	for _, it := range resolvedRes.Items {
		if !it.IsResolved {
			t.Fatalf("resolved filter returned open item: %+v", it)
		}
	}

	// 2d. Invalid StatusFilter rejected with *NitsError.
	var ne *NitsError
	for _, badStatus := range []string{"closed", "unknown", "bogus"} {
		if _, err := ListNits(ctx, repo, ListNitsOptions{StatusFilter: badStatus, HomeDir: home}); !errors.As(err, &ne) {
			t.Fatalf("StatusFilter=%q: expected NitsError, got %v", badStatus, err)
		}
	}

	// 2e. Category filter (valid, unmatched category, and invalid category).
	catRes, err := ListNits(ctx, repo, ListNitsOptions{Category: "Performance", HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits category=Performance: %v", err)
	}
	if catRes.CategoryFilter != "performance" || catRes.TotalCount != 3 || catRes.OpenCount != 2 ||
		catRes.ResolvedCount != 1 || len(catRes.Items) != 3 || len(catRes.ByCategory) != 1 {
		t.Fatalf("unexpected category result: %+v", catRes)
	}
	unmatchedRes, err := ListNits(ctx, repo, ListNitsOptions{Category: "coverage", HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits unmatched category: %v", err)
	}
	if !unmatchedRes.Exists || unmatchedRes.TotalCount != 0 || unmatchedRes.Items == nil || len(unmatchedRes.Items) != 0 {
		t.Fatalf("unexpected unmatched category result: %+v", unmatchedRes)
	}
	for _, badCat := range []string{"readme", "archive", "../evil", "con", "   "} {
		if _, err := ListNits(ctx, repo, ListNitsOptions{Category: badCat, HomeDir: home}); !errors.As(err, &ne) {
			t.Fatalf("Category=%q: expected NitsError, got %v", badCat, err)
		}
	}

	// 2f. IncludeArchive = true scans archive/*.md with Archived=true and updates counts & ByCategory.
	withArch, err := ListNits(ctx, repo, ListNitsOptions{IncludeArchive: true, HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits includeArchive: %v", err)
	}
	if withArch.TotalCount != 7 || withArch.OpenCount != 3 || withArch.ResolvedCount != 4 || withArch.ArchivedCount != 2 {
		t.Fatalf("unexpected includeArchive counts: %+v", withArch)
	}
	if withArch.ByCategory["performance"] != (CategoryCount{Open: 2, Resolved: 2, Total: 4}) {
		t.Fatalf("ByCategory[performance] with archive = %+v", withArch.ByCategory["performance"])
	}
	if withArch.ByCategory["style"] != (CategoryCount{Open: 0, Resolved: 1, Total: 1}) {
		t.Fatalf("ByCategory[style] with archive = %+v", withArch.ByCategory["style"])
	}
	archPerf := withArch.Items[5]
	if !archPerf.Archived || archPerf.Category != "performance" || archPerf.File != "docs/nits/archive/performance.md" ||
		archPerf.Issue != "#99" || !archPerf.IsResolved {
		t.Fatalf("unexpected archived item: %+v", archPerf)
	}

	// Category + IncludeArchive + StatusFilter="resolved" combined.
	catArch, err := ListNits(ctx, repo, ListNitsOptions{
		Category:       "performance",
		IncludeArchive: true,
		StatusFilter:   "resolved",
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("ListNits category+archive+resolved: %v", err)
	}
	if catArch.TotalCount != 4 || catArch.OpenCount != 2 || catArch.ResolvedCount != 2 ||
		catArch.ArchivedCount != 1 || len(catArch.Items) != 2 {
		t.Fatalf("unexpected combined filter result: %+v", catArch)
	}

	// 3. Project Mode with empty docs.nits_dir returns disabled/empty cleanly (Exists=false).
	disabledRepo := filepath.Join(tmp, "disabled_nits")
	if err := os.MkdirAll(disabledRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgDisabled, err := config.DefaultConfigForProfile("light")
	if err != nil {
		t.Fatal(err)
	}
	cfgDisabled.Docs.NitsDir = ""
	if _, err := config.WriteConfig(disabledRepo, cfgDisabled, false); err != nil {
		t.Fatal(err)
	}
	disRes, err := ListNits(ctx, disabledRepo, ListNitsOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits disabled docs.nits_dir: %v", err)
	}
	if disRes.Mode != config.ModeProject || disRes.Exists || disRes.NitsDir != "" ||
		disRes.TotalCount != 0 || disRes.Items == nil || disRes.ByCategory == nil {
		t.Fatalf("unexpected disabled nits_dir result: %+v", disRes)
	}
	rawJSON, err := json.Marshal(disRes)
	if err != nil {
		t.Fatalf("json.Marshal(disRes): %v", err)
	}
	if !strings.Contains(string(rawJSON), `"items":[]`) || !strings.Contains(string(rawJSON), `"by_category":{}`) {
		t.Fatalf("empty slices/maps should serialize as [] / {}, got: %s", string(rawJSON))
	}

	// 4. Project Mode with missing nits_dir on disk returns Exists=false and zero counts (not an error).
	missingRepo := filepath.Join(tmp, "missing_nits")
	if err := os.MkdirAll(missingRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, missingRepo, "UTC", "24h", "docs/nits")
	missRes, err := ListNits(ctx, missingRepo, ListNitsOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListNits missing nits_dir: %v", err)
	}
	if missRes.Mode != config.ModeProject || missRes.Exists || missRes.NitsDir != "docs/nits" ||
		missRes.TotalCount != 0 || missRes.Items == nil || len(missRes.Items) != 0 {
		t.Fatalf("unexpected missing nits_dir result: %+v", missRes)
	}
}

func writeExcludedUserHome(t *testing.T, baseDir string, excludePaths ...string) string {
	t.Helper()
	exclHome := filepath.Join(baseDir, "excl_home")
	if err := os.MkdirAll(exclHome, 0o755); err != nil {
		t.Fatal(err)
	}
	exclUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
	if err != nil {
		t.Fatal(err)
	}
	exclOpts := config.DefaultUserConfigInitOptions()
	exclOpts.ExcludePaths = excludePaths
	exclOpts.Force = true
	if _, err := config.WriteUserConfig(exclUCPath, exclOpts); err != nil {
		t.Fatal(err)
	}
	return exclHome
}

func TestListNitsGlobalModesExcludedOverrideAndSymlinkRefusal(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	// 1. Excluded Mode: returns Mode="excluded", StateMode="excluded", zero counts, never touches repo.
	exclRepo := filepath.Join(tmp, "excl_repo")
	if err := os.MkdirAll(filepath.Join(exclRepo, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exclRepo, "docs", "nits", "style.md"), []byte(
		"# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `a.go` | Should not be read. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	exclHome := writeExcludedUserHome(t, tmp, exclRepo)
	exclRes, err := ListNits(ctx, exclRepo, ListNitsOptions{HomeDir: exclHome})
	if err != nil {
		t.Fatalf("ListNits excluded: %v", err)
	}
	if exclRes.Mode != config.ModeExcluded || exclRes.StateMode != "excluded" || exclRes.Exists ||
		exclRes.TotalCount != 0 || exclRes.Items == nil || len(exclRes.Items) != 0 {
		t.Fatalf("unexpected excluded result: %+v", exclRes)
	}

	// 2. Global + chat Mode (NitsDir == nil): zero-footprint, ignores repo files, returns empty slices.
	chatHome := filepath.Join(tmp, "chat_home")
	if err := os.MkdirAll(chatHome, 0o755); err != nil {
		t.Fatal(err)
	}
	chatRepo := filepath.Join(tmp, "chat_repo")
	if err := os.MkdirAll(filepath.Join(chatRepo, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chatRepo, "docs", "nits", "style.md"), []byte(
		"# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `chat.go` | Repo nit. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	chatRes, err := ListNits(ctx, chatRepo, ListNitsOptions{HomeDir: chatHome})
	if err != nil {
		t.Fatalf("ListNits global chat: %v", err)
	}
	if chatRes.Mode != config.ModeGlobal || chatRes.StateMode != "chat" || chatRes.Exists ||
		chatRes.TotalCount != 0 || chatRes.Items == nil || len(chatRes.Items) != 0 {
		t.Fatalf("unexpected global chat result: %+v", chatRes)
	}

	// Explicit NitsDir override in Global Mode reads the requested repo-relative dir safely.
	chatOverrideRes, err := ListNits(ctx, chatRepo, ListNitsOptions{
		NitsDir: strPtr("docs/nits"),
		HomeDir: chatHome,
	})
	if err != nil {
		t.Fatalf("ListNits global chat explicit NitsDir: %v", err)
	}
	if chatOverrideRes.Mode != config.ModeGlobal || chatOverrideRes.StateMode != "chat" ||
		!chatOverrideRes.Exists || chatOverrideRes.TotalCount != 1 || chatOverrideRes.Items[0].File != "docs/nits/style.md" {
		t.Fatalf("unexpected global override result: %+v", chatOverrideRes)
	}

	// 3. Global + external Mode: missing external dir => Exists=false; populated => reads external active & archive.
	extHome := filepath.Join(tmp, "ext_home")
	if err := os.MkdirAll(extHome, 0o755); err != nil {
		t.Fatal(err)
	}
	extUCPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: extHome})
	if err != nil {
		t.Fatal(err)
	}
	extOpts := config.DefaultUserConfigInitOptions()
	extOpts.StateMode = "external"
	extOpts.Force = true
	if _, err := config.WriteUserConfig(extUCPath, extOpts); err != nil {
		t.Fatal(err)
	}
	extRepo := filepath.Join(tmp, "ext_repo")
	if err := os.MkdirAll(extRepo, 0o755); err != nil {
		t.Fatal(err)
	}

	missingExtRes, err := ListNits(ctx, extRepo, ListNitsOptions{HomeDir: extHome})
	if err != nil {
		t.Fatalf("ListNits global external missing: %v", err)
	}
	if missingExtRes.Mode != config.ModeGlobal || missingExtRes.StateMode != "external" ||
		missingExtRes.Exists || missingExtRes.TotalCount != 0 || missingExtRes.Items == nil {
		t.Fatalf("unexpected missing external result: %+v", missingExtRes)
	}

	if _, err := AddNit(ctx, extRepo, AddNitOptions{
		Category: "refactor",
		Location: "svc.go:10",
		Note:     "Keep open external nit",
		Status:   strPtr("Open"),
		HomeDir:  extHome,
		Now:      &fixedNow,
	}); err != nil {
		t.Fatalf("AddNit external open: %v", err)
	}
	if _, err := AddNit(ctx, extRepo, AddNitOptions{
		Category: "refactor",
		Location: "svc.go:20",
		Note:     "Resolved external nit",
		Status:   strPtr("Resolved"),
		HomeDir:  extHome,
		Now:      &fixedNow,
	}); err != nil {
		t.Fatalf("AddNit external resolved: %v", err)
	}
	if _, err := ArchiveNits(ctx, extRepo, ArchiveOptions{HomeDir: extHome}); err != nil {
		t.Fatalf("ArchiveNits external: %v", err)
	}

	extActiveOnly, err := ListNits(ctx, extRepo, ListNitsOptions{HomeDir: extHome})
	if err != nil {
		t.Fatalf("ListNits global external active: %v", err)
	}
	if extActiveOnly.Mode != config.ModeGlobal || extActiveOnly.StateMode != "external" || !extActiveOnly.Exists ||
		extActiveOnly.TotalCount != 1 || extActiveOnly.OpenCount != 1 || extActiveOnly.ArchivedCount != 0 {
		t.Fatalf("unexpected external active result: %+v", extActiveOnly)
	}
	extWithArch, err := ListNits(ctx, extRepo, ListNitsOptions{IncludeArchive: true, HomeDir: extHome})
	if err != nil {
		t.Fatalf("ListNits global external with archive: %v", err)
	}
	if extWithArch.TotalCount != 2 || extWithArch.OpenCount != 1 || extWithArch.ResolvedCount != 1 || extWithArch.ArchivedCount != 1 {
		t.Fatalf("unexpected external archive result: %+v", extWithArch)
	}
	if entries, _ := os.ReadDir(extRepo); len(entries) != 0 {
		t.Fatalf("global external ListNits touched repo directory: %v", entries)
	}

	// 4. Project Mode explicit NitsDir override (even when docs.nits_dir == "") and escaping override rejection.
	ovrRepo := filepath.Join(tmp, "ovr_repo")
	if err := os.MkdirAll(filepath.Join(ovrRepo, "custom", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgOvr, err := config.DefaultConfigForProfile("light")
	if err != nil {
		t.Fatal(err)
	}
	cfgOvr.Docs.NitsDir = ""
	if _, err := config.WriteConfig(ovrRepo, cfgOvr, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovrRepo, "custom", "nits", "dx.md"), []byte(
		"# DX Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `cli.go` | Override nit. |\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	ovrRes, err := ListNits(ctx, ovrRepo, ListNitsOptions{NitsDir: strPtr("custom/nits"), HomeDir: chatHome})
	if err != nil {
		t.Fatalf("ListNits explicit override: %v", err)
	}
	if !ovrRes.Exists || ovrRes.NitsDir != "custom/nits" || ovrRes.TotalCount != 1 || ovrRes.Items[0].File != "custom/nits/dx.md" {
		t.Fatalf("unexpected explicit override result: %+v", ovrRes)
	}
	var cfgErr *config.ConfigError
	if _, err := ListNits(ctx, ovrRepo, ListNitsOptions{NitsDir: strPtr("../outside"), HomeDir: chatHome}); !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError for escaping NitsDir, got %v", err)
	}

	// 5. Symlink refusal: symlinked nits dir, symlinked file, symlinked archive dir, symlinked archive file,
	//    and symlinked external state ancestor.
	outsideDir := filepath.Join(tmp, "outside_dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.md")
	if err := os.WriteFile(outsideFile, []byte("# Secret\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Open` | `x.go` | Secret. |\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5a. Symlinked nits directory.
	symDirRepo := filepath.Join(tmp, "sym_dir_repo")
	if err := os.MkdirAll(filepath.Join(symDirRepo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, symDirRepo, "UTC", "24h", "docs/nits")
	createSymlinkOrSkip(t, outsideDir, filepath.Join(symDirRepo, "docs", "nits"))
	if _, err := ListNits(ctx, symDirRepo, ListNitsOptions{HomeDir: chatHome}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected symlink refusal for symlinked nits dir, got %v", err)
	}

	// 5b. Symlinked category file.
	symFileRepo := filepath.Join(tmp, "sym_file_repo")
	if err := os.MkdirAll(filepath.Join(symFileRepo, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, symFileRepo, "UTC", "24h", "docs/nits")
	createSymlinkOrSkip(t, outsideFile, filepath.Join(symFileRepo, "docs", "nits", "evil.md"))
	if _, err := ListNits(ctx, symFileRepo, ListNitsOptions{HomeDir: chatHome}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected symlink refusal for symlinked category file, got %v", err)
	}

	// 5c. Symlinked archive directory (when IncludeArchive == true).
	symArchRepo := filepath.Join(tmp, "sym_arch_list_repo")
	if err := os.MkdirAll(filepath.Join(symArchRepo, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, symArchRepo, "UTC", "24h", "docs/nits")
	createSymlinkOrSkip(t, outsideDir, filepath.Join(symArchRepo, "docs", "nits", "archive"))
	if _, err := ListNits(ctx, symArchRepo, ListNitsOptions{IncludeArchive: true, HomeDir: chatHome}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected symlink refusal for symlinked archive dir, got %v", err)
	}

	// 5d. Symlinked archive file (when IncludeArchive == true).
	symArchFileRepo := filepath.Join(tmp, "sym_arch_file_repo")
	if err := os.MkdirAll(filepath.Join(symArchFileRepo, "docs", "nits", "archive"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProjectConfig(t, symArchFileRepo, "UTC", "24h", "docs/nits")
	createSymlinkOrSkip(t, outsideFile, filepath.Join(symArchFileRepo, "docs", "nits", "archive", "evil.md"))
	if _, err := ListNits(ctx, symArchFileRepo, ListNitsOptions{IncludeArchive: true, HomeDir: chatHome}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected symlink refusal for symlinked archive file, got %v", err)
	}

	// 5e. Symlinked external state ancestor in Global external mode.
	symExtHome := filepath.Join(tmp, "sym_ext_list_home")
	if err := os.MkdirAll(symExtHome, 0o755); err != nil {
		t.Fatal(err)
	}
	symUC, err := config.UserConfigPath(config.ResolveOptions{HomeDir: symExtHome})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.WriteUserConfig(symUC, extOpts); err != nil {
		t.Fatal(err)
	}
	symBase, err := config.ExternalStateBase(config.ResolveOptions{HomeDir: symExtHome})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(symBase, 0o755); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, outsideDir, filepath.Join(symBase, "stewardkit"))
	if _, err := ListNits(ctx, extRepo, ListNitsOptions{HomeDir: symExtHome}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected symlink refusal for symlinked external state dir, got %v", err)
	}
}

func TestDetectCurrentGitBranchUnbornHead(t *testing.T) {
	ctx := context.Background()

	// 1. Unborn HEAD (initialized repo with no commits yet) resolves via symbolic-ref fallback.
	unbornDir := t.TempDir()
	cmd := exec.Command("git", "init", "-b", "feat/unborn-branch")
	cmd.Dir = unbornDir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init -b feat/unborn-branch failed: %v\n%s", err, string(out))
	}
	if got := DetectCurrentGitBranch(ctx, unbornDir); got != "feat/unborn-branch" {
		t.Fatalf("DetectCurrentGitBranch(unborn HEAD) = %q, want %q", got, "feat/unborn-branch")
	}

	// 2. Detached HEAD still returns "".
	detachedDir := t.TempDir()
	initGitRepo(t, detachedDir, "main")
	detachCmd := exec.Command("git", "checkout", "--detach", "HEAD")
	detachCmd.Dir = detachedDir
	detachCmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := detachCmd.CombinedOutput(); err != nil {
		t.Fatalf("git checkout --detach HEAD failed: %v\n%s", err, string(out))
	}
	if got := DetectCurrentGitBranch(ctx, detachedDir); got != "" {
		t.Fatalf("DetectCurrentGitBranch(detached HEAD) = %q, want empty string", got)
	}

	// 3. Non-git directory still returns "".
	nonGitDir := t.TempDir()
	if got := DetectCurrentGitBranch(ctx, nonGitDir); got != "" {
		t.Fatalf("DetectCurrentGitBranch(non-git) = %q, want empty string", got)
	}
}

func TestParseNitsTextMalformedRowsDetection(t *testing.T) {
	t.Run("extra_unescaped_pipe_row_recorded_and_remaining_rows_parsed", func(t *testing.T) {
		md := strings.Join([]string{
			"# Style Nits",                          // line 1
			"",                                      // line 2
			"| Status | Location | Note |",          // line 3
			"| --- | --- | --- |",                   // line 4
			"| `Open` | `a.go:1` | First row |",     // line 5
			"| `Open` | `b.go:2` | bad | extra |",   // line 6 (malformed: 4 cells != 3)
			"| `Open` | `c.go:3` | Third row |",     // line 7
			"",                                      // line 8
			"Trailing footer | with pipe stays OK.", // line 9
		}, "\n") + "\n"

		nf := ParseNitsText(md, "/tmp/style.md", "docs/nits/style.md", "style")
		if !nf.HasTable {
			t.Fatal("expected HasTable=true")
		}
		if len(nf.Rows) != 2 {
			t.Fatalf("expected 2 valid rows (remaining row after malformed must NOT be dropped), got %d: %+v", len(nf.Rows), nf.Rows)
		}
		if nf.Rows[0].Location != "`a.go:1`" || nf.Rows[1].Location != "`c.go:3`" {
			t.Fatalf("unexpected parsed rows: %+v", nf.Rows)
		}
		if len(nf.MalformedRows) != 1 || nf.MalformedRows[0] != 6 {
			t.Fatalf("MalformedRows = %v, want [6]", nf.MalformedRows)
		}
		if len(nf.SuffixLines) != 2 || nf.SuffixLines[1] != "Trailing footer | with pipe stays OK." {
			t.Fatalf("unexpected SuffixLines: %#v", nf.SuffixLines)
		}
	})

	t.Run("truncated_missing_trailing_pipe_and_non_pipe_stray_line", func(t *testing.T) {
		md := strings.Join([]string{
			"# DX Nits",                                  // line 1
			"| Status | Location | Note |",               // line 2
			"| --- | --- | --- |",                        // line 3
			"| `Open` | `a.go:1` | First valid |",        // line 4
			"| `Open` | `b.go:2` | missing closing pipe", // line 5 (malformed)
			"stray unwrapped text inside table",          // line 6 (malformed non-pipe inside table)
			"| `Open` | `c.go:3` | Second valid |",       // line 7
			"| `Open` | `d.go:4` |",                      // line 8 (malformed: 2 cells != 3, truncated at end)
		}, "\n") + "\n"

		nf := ParseNitsText(md, "/tmp/dx.md", "docs/nits/dx.md", "dx")
		if len(nf.Rows) != 2 || nf.Rows[0].Location != "`a.go:1`" || nf.Rows[1].Location != "`c.go:3`" {
			t.Fatalf("unexpected valid rows: %+v", nf.Rows)
		}
		wantMalformed := []int{5, 6, 8}
		if len(nf.MalformedRows) != len(wantMalformed) {
			t.Fatalf("MalformedRows = %v, want %v", nf.MalformedRows, wantMalformed)
		}
		for i, want := range wantMalformed {
			if nf.MalformedRows[i] != want {
				t.Fatalf("MalformedRows[%d] = %d, want %d (all=%v)", i, nf.MalformedRows[i], want, nf.MalformedRows)
			}
		}
	})

	t.Run("clean_table_followed_by_heading_or_fence_has_empty_non_nil_malformed_rows", func(t *testing.T) {
		md := strings.Join([]string{
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `a.go:1` | Valid |",
			"## Notes",
			"Pipe | inside next section.",
		}, "\n") + "\n"

		nf := ParseNitsText(md, "/tmp/clean.md", "docs/nits/clean.md", "clean")
		if len(nf.Rows) != 1 || nf.MalformedRows == nil || len(nf.MalformedRows) != 0 {
			t.Fatalf("expected 1 valid row and non-nil empty MalformedRows, got rows=%d malformed=%#v", len(nf.Rows), nf.MalformedRows)
		}
		if got := RenderNitsFile(nf, false); got != md {
			t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", got, md)
		}

		noTable := ParseNitsText("# Empty\n\nNo table here.\n", "/tmp/empty.md", "docs/nits/empty.md", "empty")
		if noTable.HasTable || noTable.MalformedRows == nil || len(noTable.MalformedRows) != 0 {
			t.Fatalf("expected non-nil empty MalformedRows when HasTable=false, got %#v", noTable.MalformedRows)
		}
	})

	t.Run("setext_and_nested_headings_do_not_terminate_table", func(t *testing.T) {
		setextMD := strings.Join([]string{
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `a.go:1` | First row |",
			"> quote",
			"##nospace",
			"---",
			"| `Open` | `b.go:2` | Second row after setext |",
		}, "\n") + "\n"

		nfSetext := ParseNitsText(setextMD, "/tmp/setext.md", "docs/nits/setext.md", "setext")
		if !nfSetext.HasTable || len(nfSetext.Rows) != 2 {
			t.Fatalf("Setext ##nospace\\n--- must not terminate nits table: HasTable=%v rows=%+v", nfSetext.HasTable, nfSetext.Rows)
		}
		if nfSetext.Rows[0].Location != "`a.go:1`" || nfSetext.Rows[1].Location != "`b.go:2`" {
			t.Fatalf("unexpected rows across setext heading: %+v", nfSetext.Rows)
		}
		if got := RenderNitsFile(nfSetext, false); got != setextMD {
			t.Fatalf("setext round-trip mismatch:\ngot:\n%s\nwant:\n%s", got, setextMD)
		}

		nestedMD := strings.Join([]string{
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `a.go:1` | First row |",
			"- list item",
			"  ## Nested Heading",
			"| `Open` | `b.go:2` | Second row after nested heading |",
		}, "\n") + "\n"

		nfNested := ParseNitsText(nestedMD, "/tmp/nested.md", "docs/nits/nested.md", "nested")
		if !nfNested.HasTable || len(nfNested.Rows) != 2 {
			t.Fatalf("nested list ATX heading must not terminate nits table: HasTable=%v rows=%+v", nfNested.HasTable, nfNested.Rows)
		}
		if nfNested.Rows[0].Location != "`a.go:1`" || nfNested.Rows[1].Location != "`b.go:2`" {
			t.Fatalf("unexpected rows across nested heading: %+v", nfNested.Rows)
		}
		if got := RenderNitsFile(nfNested, false); got != nestedMD {
			t.Fatalf("nested round-trip mismatch:\ngot:\n%s\nwant:\n%s", got, nestedMD)
		}
	})
}

func TestNitsJSONMarshalingNoEscapeAndNonNilSlices(t *testing.T) {
	tok := "ghp_" + strings.Repeat("N1t5s3Cr", 4) + "WXYZ"

	// Zero values must serialize slices as [] and maps as {} (never null).
	rawArchiveZero, err := json.Marshal(ArchiveResult{})
	if err != nil {
		t.Fatalf("Marshal(ArchiveResult{}): %v", err)
	}
	sAZ := string(rawArchiveZero)
	if !strings.Contains(sAZ, `"files_updated":[]`) ||
		!strings.Contains(sAZ, `"archive_files_updated":[]`) ||
		!strings.Contains(sAZ, `"by_category":{}`) {
		t.Fatalf("ArchiveResult{} serialized nil slice/map as null: %s", sAZ)
	}

	rawListZero, err := json.Marshal(NitsListResult{})
	if err != nil {
		t.Fatalf("Marshal(NitsListResult{}): %v", err)
	}
	sLZ := string(rawListZero)
	if !strings.Contains(sLZ, `"items":[]`) || !strings.Contains(sLZ, `"by_category":{}`) {
		t.Fatalf("NitsListResult{} serialized nil slice/map as null: %s", sLZ)
	}

	rawSyncZero, err := json.Marshal(SyncGitHubResult{})
	if err != nil {
		t.Fatalf("Marshal(SyncGitHubResult{}): %v", err)
	}
	sSZ := string(rawSyncZero)
	for _, key := range []string{
		`"labels_ensured":[]`, `"created":[]`, `"linked":[]`,
		`"closed":[]`, `"state_mismatches":[]`, `"files_updated":[]`,
	} {
		if !strings.Contains(sSZ, key) {
			t.Fatalf("SyncGitHubResult{} missing %s: %s", key, sSZ)
		}
	}

	rawNFZero, err := json.Marshal(NitsFile{})
	if err != nil {
		t.Fatalf("Marshal(NitsFile{}): %v", err)
	}
	if !strings.Contains(string(rawNFZero), `"MalformedRows":[]`) || !strings.Contains(string(rawNFZero), `"Rows":[]`) {
		t.Fatalf("NitsFile{} serialized nil slices as null: %s", string(rawNFZero))
	}

	// Secret redaction & SetEscapeHTML(false) on populated structs.
	popList := NitsListResult{
		NitsDir: "docs/nits/<dir>&" + tok,
		Items: []NitListItem{{
			Category: "style",
			File:     "docs/nits/style.md",
			Location: "a<b&c>",
			Note:     "Check a < b && token=" + tok,
		}},
	}
	rawPop, err := popList.MarshalJSON()
	if err != nil {
		t.Fatalf("popList.MarshalJSON(): %v", err)
	}
	sPop := string(rawPop)
	if strings.Contains(sPop, `\u003c`) || strings.Contains(sPop, `\u003e`) || strings.Contains(sPop, `\u0026`) {
		t.Fatalf("NitsListResult.MarshalJSON HTML-escaped output: %s", sPop)
	}
	if strings.Contains(sPop, tok) {
		t.Fatalf("NitsListResult.MarshalJSON leaked secret: %s", sPop)
	}

	addRes := AddNitResult{
		Category:    "style",
		Location:    "a<b&c>",
		Note:        "note=" + tok,
		RenderedRow: "| `Open` | `a<b` | " + tok + " |",
	}
	rawAdd, err := addRes.MarshalJSON()
	if err != nil {
		t.Fatalf("addRes.MarshalJSON(): %v", err)
	}
	sAdd := string(rawAdd)
	if strings.Contains(sAdd, `\u003c`) || strings.Contains(sAdd, `\u0026`) || strings.Contains(sAdd, tok) {
		t.Fatalf("AddNitResult.MarshalJSON escaped or leaked secret: %s", sAdd)
	}

	// Nil-receiver RedactedCopy safety, map-key collision aggregation, and non-mutation.
	var nilAdd *AddNitResult
	if rc := nilAdd.RedactedCopy(); rc != (AddNitResult{}) {
		t.Fatalf("(*AddNitResult)(nil).RedactedCopy() = %+v, want zero value", rc)
	}
	var nilArchive *ArchiveResult
	nilArchiveCopy := nilArchive.RedactedCopy()
	if nilArchiveCopy.FilesUpdated == nil || nilArchiveCopy.ArchiveFilesUpdated == nil || nilArchiveCopy.ByCategory == nil {
		t.Fatalf("(*ArchiveResult)(nil).RedactedCopy() returned nil slice/map: %+v", nilArchiveCopy)
	}
	var nilSync *SyncGitHubResult
	nilSyncCopy := nilSync.RedactedCopy()
	if nilSyncCopy.LabelsEnsured == nil || nilSyncCopy.Created == nil || nilSyncCopy.Linked == nil ||
		nilSyncCopy.Closed == nil || nilSyncCopy.StateMismatches == nil || nilSyncCopy.FilesUpdated == nil {
		t.Fatalf("(*SyncGitHubResult)(nil).RedactedCopy() returned nil slice: %+v", nilSyncCopy)
	}
	var nilList *NitsListResult
	nilListCopy := nilList.RedactedCopy()
	if nilListCopy.ByCategory == nil || nilListCopy.Items == nil {
		t.Fatalf("(*NitsListResult)(nil).RedactedCopy() returned nil map/slice: %+v", nilListCopy)
	}

	tok2 := "ghp_" + strings.Repeat("N2t5s3Cr", 4) + "QRST"
	archOrig := ArchiveResult{
		NitsDir: "docs/nits/" + tok,
		ByCategory: map[string]int{
			"cat-" + tok:  2,
			"cat-" + tok2: 3,
		},
	}
	archCopy := archOrig.RedactedCopy()
	if got := archCopy.ByCategory["cat-ghp_***REDACTED***"]; got != 5 {
		t.Fatalf("ArchiveResult.RedactedCopy() failed to aggregate colliding redacted keys: %+v", archCopy.ByCategory)
	}
	if _, ok := archOrig.ByCategory["cat-"+tok]; !ok {
		t.Fatalf("ArchiveResult.RedactedCopy() mutated original map")
	}

	listOrig := NitsListResult{
		NitsDir: "docs/nits/" + tok,
		ByCategory: map[string]CategoryCount{
			"cat-" + tok:  {Open: 1, Resolved: 2, Total: 3},
			"cat-" + tok2: {Open: 4, Resolved: 1, Total: 5},
		},
		Items: []NitListItem{{
			Category: "style",
			Note:     "secret=" + tok,
		}},
	}
	listCopy := listOrig.RedactedCopy()
	if got := listCopy.ByCategory["cat-ghp_***REDACTED***"]; got != (CategoryCount{Open: 5, Resolved: 3, Total: 8}) {
		t.Fatalf("NitsListResult.RedactedCopy() failed to aggregate colliding redacted keys: %+v", listCopy.ByCategory)
	}
	if strings.Contains(listCopy.Items[0].Note, tok) {
		t.Fatalf("NitsListResult.RedactedCopy() failed to redact Items[0].Note: %q", listCopy.Items[0].Note)
	}
	if listOrig.Items[0].Note != "secret="+tok {
		t.Fatalf("NitsListResult.RedactedCopy() mutated original Items slice")
	}
}

func TestMalformedNitsRowsPreservedLosslesslyAcrossMutations(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("render_nits_file_round_trips_all_malformed_positions_losslessly", func(t *testing.T) {
		md := strings.Join([]string{
			"# Style Nits",                 // line 1
			"",                             // line 2
			"| Status | Location | Note |", // line 3
			"| --- | --- | --- |",          // line 4
			"| `Open` | `leading.go:1` | broken | extra |",   // line 5 (before first valid row)
			"| `Open` | `a.go:1` | First valid row. |",       // line 6
			"| `Open` | `b.go:2` | missing closing pipe",     // line 7 (truncated row)
			"interleaved non-pipe commentary inside table",   // line 8 (interleaved non-pipe)
			"| `Open` | `c.go:3` | bad | unescaped | pipe |", // line 9 (extra unescaped pipes)
			"| `Open` | `d.go:4` | Second valid row. |",      // line 10
			"| `Open` | `trailing.go:5` |",                   // line 11 (truncated row at end)
			"",                                               // line 12
			"Footer paragraph stays intact.",                 // line 13
		}, "\n") + "\n"

		nf := ParseNitsText(md, "/tmp/style.md", "docs/nits/style.md", "style")
		if !nf.HasTable || len(nf.Rows) != 2 {
			t.Fatalf("expected HasTable=true and 2 valid rows, got hasTable=%v rows=%d", nf.HasTable, len(nf.Rows))
		}
		wantMalformed := []int{5, 7, 8, 9, 11}
		if len(nf.MalformedRows) != len(wantMalformed) {
			t.Fatalf("MalformedRows = %v, want %v", nf.MalformedRows, wantMalformed)
		}
		for i, want := range wantMalformed {
			if nf.MalformedRows[i] != want {
				t.Fatalf("MalformedRows[%d] = %d, want %d", i, nf.MalformedRows[i], want)
			}
		}
		if len(nf.RawTableLines) != len(wantMalformed) {
			t.Fatalf("RawTableLines len = %d, want %d", len(nf.RawTableLines), len(wantMalformed))
		}
		if got := RenderNitsFile(nf, false); got != md {
			t.Fatalf("RenderNitsFile round-trip dropped or reordered lines:\ngot:\n%s\nwant:\n%s", got, md)
		}

		// Upgrading 3-column to 4-column still preserves every malformed/interleaved line in relative order.
		upgraded := RenderNitsFile(nf, true)
		wantUpgraded := strings.Join([]string{
			"# Style Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Open` | `leading.go:1` | broken | extra |",
			"| `Open` |  | `a.go:1` | First valid row. |",
			"| `Open` | `b.go:2` | missing closing pipe",
			"interleaved non-pipe commentary inside table",
			"| `Open` | `c.go:3` | bad | unescaped | pipe |",
			"| `Open` |  | `d.go:4` | Second valid row. |",
			"| `Open` | `trailing.go:5` |",
			"",
			"Footer paragraph stays intact.",
		}, "\n") + "\n"
		if upgraded != wantUpgraded {
			t.Fatalf("RenderNitsFile 3->4 upgrade mismatch:\ngot:\n%s\nwant:\n%s", upgraded, wantUpgraded)
		}

		// Table containing ONLY malformed rows (0 valid rows) must also round-trip losslessly.
		onlyMalformed := strings.Join([]string{
			"# Only Malformed",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `only.go:1` | truncated",
			"interleaved prose",
			"| `Open` | `only.go:2` | extra | pipe |",
		}, "\n") + "\n"
		nfOnly := ParseNitsText(onlyMalformed, "/tmp/only.md", "docs/nits/only.md", "style")
		if !nfOnly.HasTable || len(nfOnly.Rows) != 0 || len(nfOnly.MalformedRows) != 3 {
			t.Fatalf("unexpected only-malformed parse: hasTable=%v rows=%d malformed=%v", nfOnly.HasTable, len(nfOnly.Rows), nfOnly.MalformedRows)
		}
		if got := RenderNitsFile(nfOnly, false); got != onlyMalformed {
			t.Fatalf("only-malformed round-trip mismatch:\ngot:\n%s\nwant:\n%s", got, onlyMalformed)
		}
	})

	t.Run("add_nit_preserves_malformed_and_interleaved_lines", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		initial := strings.Join([]string{
			"# Style Nits",                         // 1
			"",                                     // 2
			"| Status | Location | Note |",         // 3
			"| --- | --- | --- |",                  // 4
			"| `Open` | `a.go:1` | Valid first. |", // 5
			"| `Open` | `b.go:2` | bad | unescaped |",      // 6
			"interleaved non-pipe line",                    // 7
			"| `Open` | `c.go:3` | truncated missing pipe", // 8
			"| `Open` | `d.go:4` | Valid second. |",        // 9
			"| `Open` | `e.go:5` |",                        // 10
			"",                                             // 11
			"Trailing footer.",                             // 12
		}, "\n") + "\n"
		stylePath := filepath.Join(nitsDir, "style.md")
		if err := os.WriteFile(stylePath, []byte(initial), 0o644); err != nil {
			t.Fatal(err)
		}

		// 3-column append without issue.
		if _, err := AddNit(ctx, repo, AddNitOptions{
			Category: "style",
			Location: "f.go:6",
			Note:     "Newly appended nit.",
			Branch:   strPtr("feat/lossless"),
			HomeDir:  home,
			Now:      &fixedNow,
		}); err != nil {
			t.Fatalf("AddNit 3-col: %v", err)
		}
		afterAdd1Bytes, err := os.ReadFile(stylePath)
		if err != nil {
			t.Fatal(err)
		}
		afterAdd1 := string(afterAdd1Bytes)
		wantAfterAdd1 := strings.Join([]string{
			"# Style Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `a.go:1` | Valid first. |",
			"| `Open` | `b.go:2` | bad | unescaped |",
			"interleaved non-pipe line",
			"| `Open` | `c.go:3` | truncated missing pipe",
			"| `Open` | `d.go:4` | Valid second. |",
			"| `Open` | `e.go:5` |",
			"| `Open` | `f.go:6` | Newly appended nit. (feat/lossless, logged Dec 18, 2026, 12:00 UTC) |",
			"",
			"Trailing footer.",
		}, "\n") + "\n"
		if afterAdd1 != wantAfterAdd1 {
			t.Fatalf("AddNit 3-col corrupted malformed lines:\ngot:\n%s\nwant:\n%s", afterAdd1, wantAfterAdd1)
		}

		// Re-parse verifies MalformedRows still report exact 1-based line numbers.
		reparsed := ParseNitsText(afterAdd1, stylePath, "docs/nits/style.md", "style")
		wantMalformed := []int{6, 7, 8, 10}
		if len(reparsed.Rows) != 3 || len(reparsed.MalformedRows) != len(wantMalformed) {
			t.Fatalf("reparsed rows=%d malformed=%v, want 3 / %v", len(reparsed.Rows), reparsed.MalformedRows, wantMalformed)
		}
		for i, want := range wantMalformed {
			if reparsed.MalformedRows[i] != want {
				t.Fatalf("reparsed MalformedRows[%d] = %d, want %d", i, reparsed.MalformedRows[i], want)
			}
		}

		// Append with Issue upgrades 3-col -> 4-col and still preserves every malformed line verbatim.
		if _, err := AddNit(ctx, repo, AddNitOptions{
			Category: "style",
			Location: "g.go:7",
			Note:     "Issue-linked nit.",
			Issue:    "#99",
			Branch:   strPtr("feat/lossless"),
			HomeDir:  home,
			Now:      &fixedNow,
		}); err != nil {
			t.Fatalf("AddNit 4-col upgrade: %v", err)
		}
		afterAdd2Bytes, err := os.ReadFile(stylePath)
		if err != nil {
			t.Fatal(err)
		}
		afterAdd2 := string(afterAdd2Bytes)
		for _, mustKeep := range []string{
			"| Status | Issue | Location | Note |",
			"| `Open` | `b.go:2` | bad | unescaped |",
			"interleaved non-pipe line",
			"| `Open` | `c.go:3` | truncated missing pipe",
			"| `Open` | `e.go:5` |",
			"| `Open` | #99 | `g.go:7` | Issue-linked nit. (feat/lossless, logged Dec 18, 2026, 12:00 UTC) |",
			"Trailing footer.",
		} {
			if !strings.Contains(afterAdd2, mustKeep) {
				t.Fatalf("AddNit 4-col upgrade lost %q:\n%s", mustKeep, afterAdd2)
			}
		}
	})

	t.Run("archive_nits_preserves_malformed_lines_in_relative_order_even_when_rows_archived", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(filepath.Join(nitsDir, "archive"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		activeMD := strings.Join([]string{
			"# Coverage Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `m0.go:0` | malformed before resolved | extra |",
			"| `Resolved` | `r1.go:1` | Resolved before open. |",
			"interleaved non-pipe between resolved and open",
			"| `Open` | `keep.go:2` | Surviving open row. |",
			"| `Open` | `m2.go:3` | truncated between open and closed",
			"| `Closed (by design)` | `c1.go:4` | Closed at bottom. |",
			"| `Open` | `m3.go:5` |",
			"",
			"Active footer.",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "coverage.md"), []byte(activeMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// Also seed an existing archive file with a malformed line to verify append preserves it too.
		existingArchiveMD := strings.Join([]string{
			"# Archived Coverage Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Resolved` | `old.go:1` | Older archived nit. |",
			"| `Resolved` | `old_bad.go:2` | extra | pipe |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "archive", "coverage.md"), []byte(existingArchiveMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// Second category where ALL valid rows are archived out, leaving only malformed lines.
		allArchivedMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Resolved` | `done.go:1` | Only valid row is resolved. |",
			"stray non-pipe kept after all rows archived",
			"| `Open` | `bad.go:2` | unescaped | pipe |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(allArchivedMD), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ArchiveNits: %v", err)
		}
		if res.ArchivedCount != 3 || res.OpenRemaining != 1 {
			t.Fatalf("unexpected archive counts: %+v", res)
		}

		gotActiveBytes, err := os.ReadFile(filepath.Join(nitsDir, "coverage.md"))
		if err != nil {
			t.Fatal(err)
		}
		wantActive := strings.Join([]string{
			"# Coverage Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `m0.go:0` | malformed before resolved | extra |",
			"interleaved non-pipe between resolved and open",
			"| `Open` | `keep.go:2` | Surviving open row. |",
			"| `Open` | `m2.go:3` | truncated between open and closed",
			"| `Open` | `m3.go:5` |",
			"",
			"Active footer.",
		}, "\n") + "\n"
		if string(gotActiveBytes) != wantActive {
			t.Fatalf("ArchiveNits active file mismatch:\ngot:\n%s\nwant:\n%s", string(gotActiveBytes), wantActive)
		}

		gotArchBytes, err := os.ReadFile(filepath.Join(nitsDir, "archive", "coverage.md"))
		if err != nil {
			t.Fatal(err)
		}
		wantArch := strings.Join([]string{
			"# Archived Coverage Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Resolved` | `old.go:1` | Older archived nit. |",
			"| `Resolved` | `old_bad.go:2` | extra | pipe |",
			"| `Resolved` | `r1.go:1` | Resolved before open. |",
			"| `Closed (by design)` | `c1.go:4` | Closed at bottom. |",
		}, "\n") + "\n"
		if string(gotArchBytes) != wantArch {
			t.Fatalf("ArchiveNits archive file lost malformed line:\ngot:\n%s\nwant:\n%s", string(gotArchBytes), wantArch)
		}

		gotDXBytes, err := os.ReadFile(filepath.Join(nitsDir, "dx.md"))
		if err != nil {
			t.Fatal(err)
		}
		wantDX := strings.Join([]string{
			"# DX Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"stray non-pipe kept after all rows archived",
			"| `Open` | `bad.go:2` | unescaped | pipe |",
		}, "\n") + "\n"
		if string(gotDXBytes) != wantDX {
			t.Fatalf("ArchiveNits all-archived file dropped malformed lines:\ngot:\n%s\nwant:\n%s", string(gotDXBytes), wantDX)
		}
	})

	t.Run("sync_nits_github_flush_preserves_malformed_and_interleaved_lines", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		syncMD := strings.Join([]string{
			"# Style Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `a.go:1` | First sync row. |",
			"| `Open` | `bad1.go:2` | unescaped | pipe |",
			"interleaved non-pipe text",
			"| `Open` | `bad2.go:3` | truncated missing closing pipe",
			"| `Open` | `b.go:4` | Second sync row. |",
			"| `Open` | `bad3.go:5` |",
			"",
			"Sync footer.",
		}, "\n") + "\n"
		stylePath := filepath.Join(nitsDir, "style.md")
		if err := os.WriteFile(stylePath, []byte(syncMD), 0o644); err != nil {
			t.Fatal(err)
		}

		gh := &fakeGH{
			nextNum: 200,
			labels:  map[string]bool{"nit": true, "nit:style": true},
			issues:  map[int]*fakeIssue{},
		}
		res, err := SyncNitsGitHub(ctx, repo, SyncGitHubOptions{
			Runner:  gh.run,
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("SyncNitsGitHub: %v", err)
		}
		if len(res.Created) != 2 || len(res.FilesUpdated) != 1 {
			t.Fatalf("unexpected sync result: %+v", res)
		}

		gotBytes, err := os.ReadFile(stylePath)
		if err != nil {
			t.Fatal(err)
		}
		wantSynced := strings.Join([]string{
			"# Style Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Open` | #200 | `a.go:1` | First sync row. |",
			"| `Open` | `bad1.go:2` | unescaped | pipe |",
			"interleaved non-pipe text",
			"| `Open` | `bad2.go:3` | truncated missing closing pipe",
			"| `Open` | #201 | `b.go:4` | Second sync row. |",
			"| `Open` | `bad3.go:5` |",
			"",
			"Sync footer.",
		}, "\n") + "\n"
		if string(gotBytes) != wantSynced {
			t.Fatalf("SyncNitsGitHub flushFile dropped or reordered malformed lines:\ngot:\n%s\nwant:\n%s", string(gotBytes), wantSynced)
		}
	})

	t.Run("nits_file_json_marshals_non_nil_raw_table_lines_redacted_and_unescaped", func(t *testing.T) {
		rawZero, err := json.Marshal(NitsFile{})
		if err != nil {
			t.Fatalf("json.Marshal(NitsFile{}): %v", err)
		}
		if !strings.Contains(string(rawZero), `"RawTableLines":[]`) {
			t.Fatalf("NitsFile{} did not serialize RawTableLines as []: %s", string(rawZero))
		}

		tok := "ghp_" + strings.Repeat("R4wL1n3S", 4) + "9876"
		nf := NitsFile{
			RawTableLines: []RawTableLine{
				{AfterRowIndex: 1, Line: "| <script>&> | token=" + tok + " |"},
			},
		}
		rawPop, err := nf.MarshalJSON()
		if err != nil {
			t.Fatalf("nf.MarshalJSON(): %v", err)
		}
		sPop := string(rawPop)
		if strings.Contains(sPop, tok) {
			t.Fatalf("NitsFile.MarshalJSON leaked secret in RawTableLines: %s", sPop)
		}
		if strings.Contains(sPop, `\u003c`) || strings.Contains(sPop, `\u003e`) || strings.Contains(sPop, `\u0026`) {
			t.Fatalf("NitsFile.MarshalJSON HTML-escaped RawTableLines: %s", sPop)
		}
	})
}

func writeTestUserConfig(t *testing.T, homeDir, stateMode string, excludePaths []string) {
	t.Helper()
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatalf("mkdir homeDir: %v", err)
	}
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: homeDir})
	if err != nil {
		t.Fatalf("UserConfigPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(ucPath), 0o755); err != nil {
		t.Fatalf("mkdir ucPath parent: %v", err)
	}
	opts := config.DefaultUserConfigInitOptions()
	if stateMode != "" {
		opts.StateMode = stateMode
	}
	opts.ExcludePaths = excludePaths
	opts.Force = true
	if _, err := config.WriteUserConfig(ucPath, opts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}
}

func TestLintNitsHygieneAndConfigMatrix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("malformed_missing_table_unknown_status_duplicate_ids_and_fingerprints", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		// 1. Style file with malformed row, valid rows after it, unknown status, and duplicate open fingerprint.
		styleMD := strings.Join([]string{
			"# Style Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Open` | | `a.go:10` | Duplicate polish note. |",
			"| `Open` | | `broken.go:12` | missing closing pipe",
			"| `Open` | | `a.go:10` | Duplicate polish note. |",
			"| `Mystery` | | `b.go:20` | Unrecognized status row. |",
			"| `Resolved` | | `c.go:30` | Already done. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(styleMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// 2. DX file with explicit ID column and duplicate ID.
		dxMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `NIT-1` | `Open` | `cli.go:1` | First item. |",
			"| `nit-1` | `Open` | `cli.go:2` | Duplicate ID item. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// 3. Non-empty file lacking a valid Markdown table.
		if err := os.WriteFile(filepath.Join(nitsDir, "notes.md"), []byte("# Notes\n\nJust prose, no table here.\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := LintNits(ctx, repo, LintOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits: %v", err)
		}
		if rep.OK {
			t.Fatalf("expected LintNits OK=false on structural errors, got %+v", rep)
		}
		if rep.Scan == nil {
			t.Fatal("expected non-nil Scan")
		}
		if rep.Scan.FilesScanned != 3 || rep.Scan.TotalRows != 6 || rep.Scan.OpenRows != 4 || rep.Scan.ResolvedRows != 1 || rep.Scan.UnknownStatusCount != 1 {
			t.Fatalf("unexpected scan counts: %+v", rep.Scan)
		}
		if len(rep.Scan.MalformedRows) != 1 || rep.Scan.MalformedRows[0].Line != 6 {
			t.Fatalf("expected 1 malformed row at line 6, got %+v", rep.Scan.MalformedRows)
		}
		if len(rep.Scan.MissingTableFiles) != 1 || rep.Scan.MissingTableFiles[0] != "docs/nits/notes.md" {
			t.Fatalf("expected missing table docs/nits/notes.md, got %v", rep.Scan.MissingTableFiles)
		}
		if len(rep.Scan.DuplicateIDs) != 1 || !strings.EqualFold(rep.Scan.DuplicateIDs[0], "NIT-1") {
			t.Fatalf("expected duplicate ID NIT-1, got %v", rep.Scan.DuplicateIDs)
		}
		if len(rep.Scan.DuplicateOpenFingerprints) != 1 {
			t.Fatalf("expected 1 duplicate open fingerprint group, got %+v", rep.Scan.DuplicateOpenFingerprints)
		}

		severitiesByCode := map[string]string{}
		for _, iss := range rep.Issues {
			severitiesByCode[iss.Code] = iss.Severity
		}
		for _, code := range []string{"malformed_row", "missing_table", "unknown_status", "duplicate_id"} {
			if severitiesByCode[code] != "FAIL" {
				t.Errorf("expected %s severity FAIL, got %q (issues=%+v)", code, severitiesByCode[code], rep.Issues)
			}
		}
		if severitiesByCode["duplicate_open_fingerprint"] != "WARN" {
			t.Errorf("expected duplicate_open_fingerprint severity WARN by default, got %q", severitiesByCode["duplicate_open_fingerprint"])
		}

		// Under Strict=true, duplicate_open_fingerprint is promoted to FAIL.
		strictRep, err := LintNits(ctx, repo, LintOptions{Strict: true, HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(Strict): %v", err)
		}
		foundStrictDup := false
		for _, iss := range strictRep.Issues {
			if iss.Code == "duplicate_open_fingerprint" && iss.Severity == "FAIL" {
				foundStrictDup = true
			}
		}
		if !foundStrictDup {
			t.Fatalf("expected duplicate_open_fingerprint promoted to FAIL under Strict=true, got %+v", strictRep.Issues)
		}
	})

	t.Run("monolithic_nits_md_and_symlink_fail_closed", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		if err := os.WriteFile(filepath.Join(repo, "nits.md"), []byte("# Monolithic\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "docs", "nits.md"), []byte("# Monolithic docs\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := LintNits(ctx, repo, LintOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(monolithic): %v", err)
		}
		if rep.OK {
			t.Fatalf("expected LintNits OK=false for monolithic nits.md files, got %+v", rep)
		}
		monoFiles := map[string]bool{}
		for _, iss := range rep.Issues {
			if iss.Code == "monolithic_nits_file" && iss.Severity == "FAIL" {
				monoFiles[iss.File] = true
			}
		}
		if !monoFiles["nits.md"] || !monoFiles["docs/nits.md"] {
			t.Fatalf("expected monolithic_nits_file FAIL for both nits.md and docs/nits.md, got %+v", rep.Issues)
		}

		// Symlinked docs/nits.md fails closed on Unix.
		if runtime.GOOS != "windows" {
			symRepo := filepath.Join(tmp, "symrepo")
			if err := os.MkdirAll(filepath.Join(symRepo, "docs", "nits"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeProjectConfig(t, symRepo, "UTC", "24h", "docs/nits")
			outside := filepath.Join(tmp, "outside.md")
			_ = os.WriteFile(outside, []byte("# Outside\n"), 0o644)
			if err := os.Symlink(outside, filepath.Join(symRepo, "docs", "nits.md")); err != nil {
				t.Fatal(err)
			}
			if _, err := LintNits(ctx, symRepo, LintOptions{HomeDir: home}); err == nil {
				t.Fatal("expected symlinked docs/nits.md to fail closed")
			}
		}
	})

	t.Run("exempt_review_files_drift_default_vs_strict", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.DefaultConfigForProfile("standard")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(standard): %v", err)
		}
		cfg.Docs.NitsDir = "docs/nits"
		cfg.Docs.Findings = "docs/findings.md"
		cfg.Bar.ExemptReviewFiles = []string{}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("WriteConfig: %v", err)
		}

		repWarn, err := LintNits(ctx, repo, LintOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(drift default): %v", err)
		}
		if !repWarn.OK {
			t.Fatalf("expected advisory drift WARN to keep OK=true in non-strict mode, got %+v", repWarn)
		}
		driftCount := 0
		for _, iss := range repWarn.Issues {
			if iss.Code == "exempt_review_files_drift" && iss.Severity == "WARN" {
				driftCount++
			}
		}
		if driftCount != 2 {
			t.Fatalf("expected 2 exempt_review_files_drift WARNs (nits_dir + findings), got %+v", repWarn.Issues)
		}

		repStrict, err := LintNits(ctx, repo, LintOptions{Strict: true, HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(drift strict): %v", err)
		}
		if repStrict.OK {
			t.Fatalf("expected Strict=true to promote exempt_review_files_drift to FAIL, got %+v", repStrict)
		}
	})

	t.Run("modes_excluded_light_global_chat_and_external", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()

		// 1. Light profile skips cleanly.
		lightRepo := filepath.Join(tmp, "light")
		_ = os.MkdirAll(filepath.Join(lightRepo, "docs", "nits"), 0o755)
		lightCfg, err := config.DefaultConfigForProfile("light")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(light): %v", err)
		}
		lightCfg.Docs.NitsDir = "docs/nits"
		if _, err := config.WriteConfig(lightRepo, lightCfg, false); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(lightRepo, "docs", "nits", "bad.md"), []byte("no table\n"), 0o644)
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		lightRep, err := LintNits(ctx, lightRepo, LintOptions{HomeDir: home})
		if err != nil || !lightRep.OK || !lightRep.Skipped {
			t.Fatalf("light profile expected OK=true Skipped=true, got err=%v rep=%+v", err, lightRep)
		}

		// 2. Excluded mode fails closed.
		globalRepo := filepath.Join(tmp, "global")
		_ = os.MkdirAll(globalRepo, 0o755)
		exclHome := filepath.Join(tmp, "excl_home")
		writeTestUserConfig(t, exclHome, "chat", []string{globalRepo})
		if _, err := LintNits(ctx, globalRepo, LintOptions{HomeDir: exclHome}); err == nil {
			t.Fatal("expected ModeExcluded to fail closed in LintNits")
		}

		// 3. Global chat mode skips cleanly.
		chatHome := filepath.Join(tmp, "chat_home")
		writeTestUserConfig(t, chatHome, "chat", nil)
		chatRep, err := LintNits(ctx, globalRepo, LintOptions{HomeDir: chatHome})
		if err != nil || !chatRep.OK || !chatRep.Skipped || chatRep.StateMode != "chat" {
			t.Fatalf("global chat expected skip OK=true, got err=%v rep=%+v", err, chatRep)
		}

		// 4. Global external mode actively scans external nits dir.
		extHome := filepath.Join(tmp, "ext_home")
		writeTestUserConfig(t, extHome, "external", nil)
		now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		addRes, err := AddNit(ctx, globalRepo, AddNitOptions{
			Category: "dx",
			Location: "app.go:1",
			Note:     "External nit.",
			HomeDir:  extHome,
			Now:      &now,
		})
		if err != nil {
			t.Fatalf("AddNit(external): %v", err)
		}
		// Corrupt external file with a malformed line.
		rawExt, err := os.ReadFile(addRes.File)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(addRes.File, append(rawExt, []byte("| broken_row\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		extRep, err := LintNits(ctx, globalRepo, LintOptions{HomeDir: extHome})
		if err != nil || extRep.OK || extRep.StateMode != "external" {
			t.Fatalf("global external expected FAIL on malformed row, got err=%v rep=%+v", err, extRep)
		}
	})

	t.Run("json_contracts_non_nil_no_html_escape_and_secret_redaction", func(t *testing.T) {
		t.Parallel()
		tok := "ghp_" + strings.Repeat("N1tL1nT9", 4) + "abcd"
		checkMarshal := func(name string, m json.Marshaler, wantSubstrs ...string) {
			t.Helper()
			raw, err := m.MarshalJSON()
			if err != nil {
				t.Fatalf("%s MarshalJSON: %v", name, err)
			}
			s := string(raw)
			if strings.Contains(s, tok) {
				t.Errorf("%s leaked secret token: %s", name, s)
			}
			if strings.Contains(s, `\u003c`) || strings.Contains(s, `\u003e`) || strings.Contains(s, `\u0026`) {
				t.Errorf("%s HTML-escaped output: %s", name, s)
			}
			for _, sub := range wantSubstrs {
				if !strings.Contains(s, sub) {
					t.Errorf("%s missing %q in %s", name, sub, s)
				}
			}
		}

		checkMarshal("zero NitsScanResult", NitsScanResult{}, `"unknown_rows":[]`, `"malformed_rows":[]`, `"missing_table_files":[]`, `"duplicate_ids":[]`, `"duplicate_open_fingerprints":[]`)
		checkMarshal("zero LintResult", LintResult{}, `"issues":[]`)
		checkMarshal("zero NitDuplicateGroup", NitDuplicateGroup{}, `"files":[]`, `"lines":[]`)
		checkMarshal("populated MalformedNitRow", MalformedNitRow{File: "a<b.md", Line: 3, Raw: "tok=" + tok}, "REDACTED")
		checkMarshal("populated NitUnknownRow", NitUnknownRow{Category: "dx", File: "a&b.md", Line: 4, Status: tok}, "REDACTED")
		checkMarshal("populated NitLintIssue", NitLintIssue{Severity: "FAIL", Code: "c", File: "x>y.md", Detail: tok}, "REDACTED")
		checkMarshal("populated ResolveResult", ResolveResult{ID: "id<1>", Note: tok}, "REDACTED")
	})

	t.Run("c3_duplicate_open_fingerprint_ignores_logged_provenance", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		dxMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Open` | | `internal/app.go:42` | Clarify error wording (feat/a, logged 2026-12-20 10:00 UTC) |",
			"| `Open` | | `internal/app.go:42` | Clarify error wording (feat/b, logged 2026-12-20 11:30 UTC) |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644); err != nil {
			t.Fatal(err)
		}

		scanRes, err := ScanNitsDir(repo, repo, nitsDir)
		if err != nil {
			t.Fatalf("ScanNitsDir: %v", err)
		}
		wantFP := computeDedupFingerprint("dx", "`internal/app.go:42`", "Clarify error wording (feat/a, logged 2026-12-20 10:00 UTC)")
		if len(scanRes.DuplicateOpenFingerprints) != 1 ||
			scanRes.DuplicateOpenFingerprints[0].Fingerprint != wantFP ||
			len(scanRes.DuplicateOpenFingerprints[0].Lines) != 2 {
			t.Fatalf("expected 1 provenance-stripped duplicate group with fp %s, got %+v", wantFP, scanRes.DuplicateOpenFingerprints)
		}

		strictRep, err := LintNits(ctx, repo, LintOptions{Strict: true, HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(Strict): %v", err)
		}
		if strictRep.OK {
			t.Fatalf("expected LintNits(Strict) OK=false on provenance-differing duplicates, got %+v", strictRep)
		}
		foundDup := false
		for _, iss := range strictRep.Issues {
			if iss.Code == "duplicate_open_fingerprint" && iss.Severity == "FAIL" {
				foundDup = true
			}
		}
		if !foundDup {
			t.Fatalf("expected duplicate_open_fingerprint FAIL issue, got %+v", strictRep.Issues)
		}
	})

	t.Run("sec2_lint_and_nits_errors_redact_secret_paths_and_os_errors", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		tok := "ghp_" + strings.Repeat("Sec2RedAct", 3) + "123456"

		assertRedactedErr := func(label string, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("%s: expected non-nil error", label)
			}
			msg := err.Error()
			if strings.Contains(msg, tok) {
				t.Fatalf("%s leaked secret token in error: %s", label, msg)
			}
			if !strings.Contains(msg, "REDACTED") {
				t.Fatalf("%s expected REDACTED marker in error: %s", label, msg)
			}
		}

		// 1. Nonexistent repo root containing a secret token.
		missingRepo := filepath.Join(tmp, "repo-"+tok)
		_, err := LintNits(ctx, missingRepo, LintOptions{HomeDir: home})
		assertRedactedErr("LintNits(missing secret repo)", err)

		// 2. checkMonolithicNitsFiles os.OpenRoot OS error containing a secret path.
		_, err = checkMonolithicNitsFiles(missingRepo, &config.Config{}, "")
		assertRedactedErr("checkMonolithicNitsFiles(missing secret root)", err)

		// 3. Regular file passed as --nits-dir whose relative path contains a secret token.
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")
		secretRelDir := "docs/nits-" + tok
		if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(secretRelDir)), []byte("not a dir\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = LintNits(ctx, repo, LintOptions{NitsDir: &secretRelDir, HomeDir: home})
		assertRedactedErr("LintNits(secret non-dir nits_dir)", err)

		// 4. Symlinked monolithic candidate path containing a secret token on Unix.
		if runtime.GOOS != "windows" {
			outside := filepath.Join(tmp, "outside.md")
			_ = os.WriteFile(outside, []byte("# Outside\n"), 0o644)
			symRelDir := "docs/sym-" + tok
			if err := os.Symlink(outside, filepath.Join(repo, "docs", "sym-"+tok+".md")); err != nil {
				t.Fatal(err)
			}
			_, err = LintNits(ctx, repo, LintOptions{NitsDir: &symRelDir, HomeDir: home})
			assertRedactedErr("LintNits(secret symlink monolithic candidate)", err)
		}
	})

	t.Run("PRE130B_SEC11_LintNitsStagedOnlyAndIgnorecaseParity", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}

		runGit := func(args ...string) string {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_TERMINAL_PROMPT=0",
				"GIT_AUTHOR_NAME=Test",
				"GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test",
				"GIT_COMMITTER_EMAIL=test@example.com",
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		hashBlob := func(content string) string {
			t.Helper()
			f := filepath.Join(tmp, "nit_blob")
			if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			return runGit("-c", "core.autocrlf=false", "hash-object", "-w", "--no-filters", f)
		}

		runGit("init", "-b", "main")
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")
		cleanNit := "# Code Nits\n\n| ID | Status | Location | Note |\n| --- | --- | --- | --- |\n| N1 | Open | `a.go:1` | Clean note |\n"
		badNit := "# Code Nits\n\n| ID | Status | Location | Note |\n| --- | --- | --- | --- |\n| N1 | UnknownBogus | `a.go:1` | Bad status |\n"
		if err := os.WriteFile(filepath.Join(repo, "docs", "nits", "code.md"), []byte(cleanNit), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", ".")
		runGit("commit", "-m", "init")

		// 4. Unstaged broken working-tree nit does NOT fail StagedOnly when staged copy is valid.
		if err := os.WriteFile(filepath.Join(repo, "docs", "nits", "code.md"), []byte(badNit), 0o644); err != nil {
			t.Fatal(err)
		}
		repCleanStaged, err := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home})
		if err != nil || !repCleanStaged.OK {
			t.Fatalf("StagedOnly with unstaged broken worktree = (%+v, %v), want OK=true", repCleanStaged, err)
		}

		// 3. Staged malformed/unknown-status docs/nits/code.md fails even when working tree is clean.
		runGit("add", "docs/nits/code.md")
		if err := os.WriteFile(filepath.Join(repo, "docs", "nits", "code.md"), []byte(cleanNit), 0o644); err != nil {
			t.Fatal(err)
		}
		repBadStaged, err := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home})
		if err != nil || repBadStaged.OK {
			t.Fatalf("StagedOnly with staged unknown-status nit = (%+v, %v), want OK=false", repBadStaged, err)
		}

		// Reset code.md back to clean in index.
		runGit("add", "docs/nits/code.md")

		// 2. Staged monolithic docs/nits.md fails even when removed from working tree.
		monoOID := hashBlob("# Monolithic\n")
		runGit("update-index", "--add", "--cacheinfo", "100644,"+monoOID+",docs/nits.md")
		repMono, err := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home})
		if err != nil || repMono.OK {
			t.Fatalf("StagedOnly with staged monolithic docs/nits.md = (%+v, %v), want OK=false", repMono, err)
		}
		foundMono := false
		for _, iss := range repMono.Issues {
			if iss.Code == "monolithic_nits_file" {
				foundMono = true
			}
		}
		if !foundMono {
			t.Errorf("expected monolithic_nits_file issue, got %+v", repMono.Issues)
		}
		runGit("rm", "--cached", "docs/nits.md")

		// 1. Staged 120000 symlink under docs/nits/ fails closed even when absent from working tree.
		symOID := hashBlob("../../etc/passwd")
		runGit("update-index", "--add", "--cacheinfo", "120000,"+symOID+",docs/nits/sym.md")
		if _, symErr := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home}); !errors.Is(symErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("StagedOnly with staged 120000 docs/nits/sym.md err = %v, want ErrSymlinkOrJunction", symErr)
		}
		runGit("rm", "--cached", "docs/nits/sym.md")

		// 5. core.ignorecase=true with case-mismatched staged DOCS/nits/code.md catches unknown_status.
		runGit("config", "core.ignorecase", "true")
		runGit("rm", "--cached", "docs/nits/code.md")
		badOID := hashBlob(badNit)
		runGit("update-index", "--add", "--cacheinfo", "100644,"+badOID+",DOCS/nits/code.md")
		repIcase, err := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home})
		if err != nil || repIcase.OK {
			t.Fatalf("StagedOnly core.ignorecase=true DOCS/nits/code.md = (%+v, %v), want OK=false", repIcase, err)
		}
		foundUnknown := false
		for _, iss := range repIcase.Issues {
			if iss.Code == "unknown_status" {
				foundUnknown = true
			}
		}
		if !foundUnknown {
			t.Errorf("expected unknown_status issue under core.ignorecase=true, got %+v", repIcase.Issues)
		}
	})

	t.Run("PRE130B_R1_4_5_9_StreamingBatchDedupCapAndUTF8Fold", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}

		runGit := func(stdin string, args ...string) string {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_TERMINAL_PROMPT=0",
				"GIT_AUTHOR_NAME=Test",
				"GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test",
				"GIT_COMMITTER_EMAIL=test@example.com",
			)
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		hashBlob := func(name, content string) string {
			t.Helper()
			f := filepath.Join(tmp, name)
			if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			return runGit("", "-c", "core.autocrlf=false", "hash-object", "-w", "--no-filters", f)
		}

		runGit("", "init", "-b", "main")
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")
		runGit("", "add", ".stewardkit.toml")
		runGit("", "commit", "-m", "init")

		// 1. PRE130B-R1-5 & PRE130B-R2-2: 64 staged docs/nits/cat_XXXX.md files pointing to ONE shared blob OID.
		sharedNit := "# Shared Nits\n\n| ID | Status | Location | Note |\n| --- | --- | --- | --- |\n| N1 | Open | `a.go:1` | Shared nit note |\n"
		sharedOID := hashBlob("shared_nit.md", sharedNit)
		var idxBuf strings.Builder
		for i := 0; i < 64; i++ {
			fmt.Fprintf(&idxBuf, "100644 %s\tdocs/nits/cat_%04d.md\n", sharedOID, i)
		}
		runGit(idxBuf.String(), "update-index", "--index-info")

		repDedup, err := LintNits(ctx, repo, LintOptions{StagedOnly: true, HomeDir: home})
		if err != nil {
			t.Fatalf("LintNits(StagedOnly 64 shared-OID files): %v", err)
		}
		if repDedup.Scan == nil || repDedup.Scan.FilesScanned != 64 || repDedup.Scan.OpenRows != 64 {
			t.Fatalf("64 shared-OID scan = %+v, want FilesScanned=64 OpenRows=64", repDedup.Scan)
		}
		if len(repDedup.Scan.DuplicateIDs) != 1 || repDedup.Scan.DuplicateIDs[0] != "N1" {
			t.Errorf("64 shared-OID DuplicateIDs = %v, want [N1]", repDedup.Scan.DuplicateIDs)
		}

		// PRE130B-R2-2: 64 files sharing 1 small OID (~120 bytes -> ~7.6 KiB expanded) MUST fail
		// closed with ErrBatchTotalBytesExceeded when expanded logical bytes exceed maxTotalBytes (512).
		resolvedTop, err := gitutil.RepoRoot(ctx, repo)
		if err != nil {
			t.Fatalf("gitutil.RepoRoot: %v", err)
		}
		fanoutSnap, err := gitutil.NewStagedSnapshot(resolvedTop, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot: %v", err)
		}
		_, fanoutCapErr := scanStagedNitsDirWithLimits(ctx, fanoutSnap, "docs/nits", 512, 512)
		if !errors.Is(fanoutCapErr, gitutil.ErrBatchTotalBytesExceeded) {
			t.Errorf("scanStagedNitsDirWithLimits(shared-OID fan-out exceeded) err = %v, want ErrBatchTotalBytesExceeded", fanoutCapErr)
		}

		// PRE130B-R2-2: parse-once parity across multiple categories sharing 1 OID with malformed row,
		// unknown status, and duplicate open fingerprints preserves per-target file/category accurately.
		runGit("", "rm", "--cached", "-r", "docs/nits")
		richShared := strings.Join([]string{
			"# Shared Rich Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| R1 | Open | `x.go:10` | Same open nit |",
			"| R2 | Open | `x.go:10` | Same open nit |",
			"| R3 | Mystery | `x.go:20` | Unknown status row |",
			"| broken-malformed-row",
			"",
		}, "\n")
		richOID := hashBlob("rich_shared.md", richShared)
		runGit(
			fmt.Sprintf("100644 %s\tdocs/nits/alpha.md\n100644 %s\tdocs/nits/beta.md\n", richOID, richOID),
			"update-index", "--index-info",
		)
		richSnap, _ := gitutil.NewStagedSnapshot(resolvedTop, "", false)
		richScan, richErr := scanStagedNitsDirWithLimits(ctx, richSnap, "docs/nits", 4096, 16384)
		if richErr != nil {
			t.Fatalf("scanStagedNitsDirWithLimits(rich shared OID): %v", richErr)
		}
		if richScan.FilesScanned != 2 || richScan.OpenRows != 4 || richScan.UnknownStatusCount != 2 {
			t.Errorf("rich shared-OID counts = %+v, want FilesScanned=2 OpenRows=4 UnknownStatusCount=2", richScan)
		}
		if len(richScan.MalformedRows) != 2 || richScan.MalformedRows[0].File != "docs/nits/alpha.md" || richScan.MalformedRows[1].File != "docs/nits/beta.md" {
			t.Errorf("rich shared-OID MalformedRows = %+v, want alpha.md & beta.md", richScan.MalformedRows)
		}
		if len(richScan.UnknownRows) != 2 ||
			richScan.UnknownRows[0].File != "docs/nits/alpha.md" || richScan.UnknownRows[0].Category != "alpha" ||
			richScan.UnknownRows[1].File != "docs/nits/beta.md" || richScan.UnknownRows[1].Category != "beta" {
			t.Errorf("rich shared-OID UnknownRows = %+v, want alpha & beta targets", richScan.UnknownRows)
		}
		if len(richScan.DuplicateOpenFingerprints) != 2 ||
			richScan.DuplicateOpenFingerprints[0].Category != "alpha" ||
			richScan.DuplicateOpenFingerprints[1].Category != "beta" {
			t.Errorf("rich shared-OID DuplicateOpenFingerprints = %+v, want distinct alpha & beta groups", richScan.DuplicateOpenFingerprints)
		}

		// 2. PRE130B-R1-5: aggregate byte cap exceeded across distinct staged blobs fails closed with ErrBatchTotalBytesExceeded.
		runGit("", "rm", "--cached", "-r", "docs/nits")
		pad := strings.Repeat("x", 180)
		var capBuf strings.Builder
		for i := 0; i < 3; i++ {
			body := fmt.Sprintf("# Cat %d\n\n| ID | Status | Location | Note |\n| --- | --- | --- | --- |\n| N%d | Open | `f%d.go:1` | %s |\n", i, i, i, pad)
			oid := hashBlob(fmt.Sprintf("cap_%d.md", i), body)
			fmt.Fprintf(&capBuf, "100644 %s\tdocs/nits/cap_%d.md\n", oid, i)
		}
		runGit(capBuf.String(), "update-index", "--index-info")

		capSnap, _ := gitutil.NewStagedSnapshot(resolvedTop, "", false)
		_, capErr := scanStagedNitsDirWithLimits(ctx, capSnap, "docs/nits", 512, 512)
		if !errors.Is(capErr, gitutil.ErrBatchTotalBytesExceeded) {
			t.Errorf("scanStagedNitsDirWithLimits(aggregate exceeded) err = %v, want ErrBatchTotalBytesExceeded", capErr)
		}
		singleSnap, _ := gitutil.NewStagedSnapshot(resolvedTop, "", false)
		_, singleErr := scanStagedNitsDirWithLimits(ctx, singleSnap, "docs/nits", 64, 4096)
		if !errors.Is(singleErr, gitutil.ErrOutputTooLarge) {
			t.Errorf("scanStagedNitsDirWithLimits(single blob oversize) err = %v, want ErrOutputTooLarge", singleErr)
		}

		// 3. PRE130B-R1-4: UTF-8 multi-byte case-folding (Kelvin K U+212A & dotted İ U+0130)
		// via gitutil.ToRepoRel never panics or mis-slices, and nested 160000 gitlinks fail closed.
		if relK, okK := gitutil.ToRepoRel("docs/\u212a/style.md", "docs/k", true); !okK || relK != "style.md" {
			t.Errorf("gitutil.ToRepoRel(Kelvin U+212A) = (%q, %v), want (style.md, true)", relK, okK)
		}
		if _, okI := gitutil.ToRepoRel("docs/\u0130/perf.md", "docs/i", true); okI {
			t.Errorf("gitutil.ToRepoRel(dotted İ U+0130) = true, want false")
		}
		runGit("", "rm", "--cached", "-r", "docs/nits")
		headOID := strings.TrimSpace(runGit("", "rev-parse", "HEAD"))
		runGit(fmt.Sprintf("160000 %s\tdocs/nits/sub/mod\n", headOID), "update-index", "--index-info")
		gitlinkSnap, _ := gitutil.NewStagedSnapshot(resolvedTop, "", false)
		if _, glErr := scanStagedNitsDirWithLimits(ctx, gitlinkSnap, "docs/nits", 4096, 16384); !errors.Is(glErr, gitutil.ErrStagedNonRegular) {
			t.Errorf("scanStagedNitsDirWithLimits(nested 160000 gitlink) err = %v, want ErrStagedNonRegular", glErr)
		}
	})
}

func TestNitsCMD07ResolveAddDedupArchiveCategoryAndListUnlinked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("resolve_nit_by_category_auto_search_ambiguity_and_validation", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		styleMD := strings.Join([]string{
			"# Style Nits",
			"",
			"Intro prose kept verbatim.",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Open` | `pkg/a.go:10` | Rename local var. |",
			"| `Open` | `pkg/b.go:20` | Align comments. |",
			"",
			"Footer prose kept verbatim.",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(styleMD), 0o644); err != nil {
			t.Fatal(err)
		}

		dxMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `DX-1` | `Open` | `cli/cmd.go:5` | Clarify help text. |",
			"| `SHARED-ID` | `Open` | `cli/cmd.go:9` | Shared ID in dx. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644); err != nil {
			t.Fatal(err)
		}

		wordingMD := strings.Join([]string{
			"# Wording Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `SHARED-ID` | `Open` | `README.md:3` | Shared ID in wording. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "wording.md"), []byte(wordingMD), 0o644); err != nil {
			t.Fatal(err)
		}

		fpStyleA := ComputeNitFingerprint("style", "`pkg/a.go:10`", "Rename local var.")

		// 1. Resolve by explicit Category + fingerprint with Issue + Note -> upgrades 3-col to 4-col and preserves prose.
		res1, err := ResolveNit(ctx, repo, ResolveOptions{
			ID:       fpStyleA,
			Category: "style",
			Issue:    "#77",
			Note:     "cleaned up in PR",
			HomeDir:  home,
		})
		if err != nil {
			t.Fatalf("ResolveNit(by category): %v", err)
		}
		if !res1.OK || !res1.Written || res1.OldStatus != "Open" || res1.Status != "Resolved" || res1.Issue != "#77" || !strings.Contains(res1.Note, "cleaned up in PR") {
			t.Fatalf("unexpected ResolveNit result: %+v", res1)
		}
		gotStyle, err := os.ReadFile(filepath.Join(nitsDir, "style.md"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(gotStyle), "Intro prose kept verbatim.") ||
			!strings.Contains(string(gotStyle), "Footer prose kept verbatim.") ||
			!strings.Contains(string(gotStyle), "| `Resolved` | #77 | `pkg/a.go:10` |") ||
			!strings.Contains(string(gotStyle), "| `Open` |  | `pkg/b.go:20` |") {
			t.Fatalf("style.md did not preserve surrounding markdown or update row properly:\n%s", string(gotStyle))
		}

		// 2. Auto-search across categories using explicit ID + Status="Closed".
		res2, err := ResolveNit(ctx, repo, ResolveOptions{
			ID:      "dx-1",
			Status:  "Closed",
			HomeDir: home,
		})
		if err != nil {
			t.Fatalf("ResolveNit(auto-search ID): %v", err)
		}
		if !res2.OK || res2.Category != "dx" || res2.Status != "Closed" || res2.ID != "DX-1" {
			t.Fatalf("unexpected auto-search result: %+v", res2)
		}

		// 3. Auto-search using unambiguous 8-char hex fingerprint prefix.
		fpStyleB := ComputeNitFingerprint("style", "`pkg/b.go:20`", "Align comments.")
		res3, err := ResolveNit(ctx, repo, ResolveOptions{
			ID:      fpStyleB[:8],
			HomeDir: home,
		})
		if err != nil || !res3.OK || res3.Category != "style" {
			t.Fatalf("expected fingerprint prefix resolve to succeed, got err=%v res=%+v", err, res3)
		}

		// 4. Ambiguous ID across multiple categories fails closed.
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "SHARED-ID", HomeDir: home}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguity error for SHARED-ID, got: %v", err)
		}
		// Disambiguating with --category succeeds.
		resDisambig, err := ResolveNit(ctx, repo, ResolveOptions{ID: "SHARED-ID", Category: "wording", HomeDir: home})
		if err != nil || !resDisambig.OK || resDisambig.Category != "wording" {
			t.Fatalf("expected disambiguated resolve to succeed, got err=%v res=%+v", err, resDisambig)
		}

		// 5. Not found, invalid status, invalid issue, ModeExcluded, and Global chat all fail closed.
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "does-not-exist", HomeDir: home}); err == nil {
			t.Fatal("expected not-found error")
		}
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "DX-1", Status: "Open", HomeDir: home}); err == nil {
			t.Fatal("expected invalid status 'Open' to fail closed")
		}
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "DX-1", Status: "Bogus", HomeDir: home}); err == nil {
			t.Fatal("expected invalid status 'Bogus' to fail closed")
		}
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "DX-1", Issue: "not-an-issue", HomeDir: home}); err == nil {
			t.Fatal("expected invalid issue ref to fail closed")
		}

		globalRepo := filepath.Join(tmp, "global_res")
		_ = os.MkdirAll(globalRepo, 0o755)
		exclHome := filepath.Join(tmp, "excl_res_home")
		writeTestUserConfig(t, exclHome, "chat", []string{globalRepo})
		if _, err := ResolveNit(ctx, globalRepo, ResolveOptions{ID: "DX-1", HomeDir: exclHome}); err == nil {
			t.Fatal("expected ModeExcluded ResolveNit to fail closed")
		}
		chatHome := filepath.Join(tmp, "chat_res_home")
		writeTestUserConfig(t, chatHome, "chat", nil)
		if _, err := ResolveNit(ctx, globalRepo, ResolveOptions{ID: "DX-1", HomeDir: chatHome}); err == nil || !strings.Contains(err.Error(), "chat") {
			t.Fatalf("expected Global chat ResolveNit to fail closed, got: %v", err)
		}

		// Global external resolves cleanly.
		extHome := filepath.Join(tmp, "ext_res_home")
		writeTestUserConfig(t, extHome, "external", nil)
		now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		if _, err := AddNit(ctx, globalRepo, AddNitOptions{
			Category: "dx",
			Location: "main.go:1",
			Note:     "External resolve target.",
			HomeDir:  extHome,
			Now:      &now,
		}); err != nil {
			t.Fatalf("AddNit external: %v", err)
		}
		extList, err := ListNits(ctx, globalRepo, ListNitsOptions{HomeDir: extHome})
		if err != nil || len(extList.Items) != 1 {
			t.Fatalf("ListNits external: err=%v items=%+v", err, extList)
		}
		extResolved, err := ResolveNit(ctx, globalRepo, ResolveOptions{
			ID:      extList.Items[0].ID,
			HomeDir: extHome,
		})
		if err != nil || !extResolved.OK || !extResolved.Written || extResolved.StateMode != "external" {
			t.Fatalf("ResolveNit external failed: err=%v res=%+v", err, extResolved)
		}
	})

	t.Run("add_nit_fingerprint_dedup_and_allow_duplicate", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		_ = os.MkdirAll(repo, 0o755)
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		t1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		t2 := time.Date(2026, 12, 20, 11, 30, 0, 0, time.UTC)
		branchA := "feat/a"
		branchB := "feat/b"

		first, err := AddNit(ctx, repo, AddNitOptions{
			Category: "dx",
			Location: "internal/app.go:42",
			Note:     "Simplify helper name.",
			Branch:   &branchA,
			HomeDir:  home,
			Now:      &t1,
		})
		if err != nil || !first.Written || first.Deduplicated {
			t.Fatalf("first AddNit failed: err=%v res=%+v", err, first)
		}

		// Second identical AddNit (even on different branch/timestamp) deduplicates without writing.
		dup, err := AddNit(ctx, repo, AddNitOptions{
			Category: "dx",
			Location: "internal/app.go:42",
			Note:     "Simplify helper name.",
			Branch:   &branchB,
			HomeDir:  home,
			Now:      &t2,
		})
		if err != nil {
			t.Fatalf("second AddNit failed: %v", err)
		}
		if !dup.Deduplicated || dup.Written || dup.ExistingID == "" {
			t.Fatalf("expected Deduplicated=true, Written=false, non-empty ExistingID, got %+v", dup)
		}
		listAfterDup, err := ListNits(ctx, repo, ListNitsOptions{HomeDir: home})
		if err != nil || listAfterDup.TotalCount != 1 {
			t.Fatalf("expected exactly 1 row after dedup, got err=%v count=%d", err, listAfterDup.TotalCount)
		}

		// AllowDuplicate=true bypasses dedup and writes a second row.
		forced, err := AddNit(ctx, repo, AddNitOptions{
			Category:       "dx",
			Location:       "internal/app.go:42",
			Note:           "Simplify helper name.",
			Branch:         &branchB,
			AllowDuplicate: true,
			HomeDir:        home,
			Now:            &t2,
		})
		if err != nil || forced.Deduplicated || !forced.Written {
			t.Fatalf("expected AllowDuplicate=true to write row, got err=%v res=%+v", err, forced)
		}
		listAfterForce, err := ListNits(ctx, repo, ListNitsOptions{HomeDir: home})
		if err != nil || listAfterForce.TotalCount != 2 {
			t.Fatalf("expected 2 rows after AllowDuplicate=true, got err=%v count=%d", err, listAfterForce.TotalCount)
		}
	})

	t.Run("archive_nits_category_filter", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		dxMD := "# DX Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Resolved` | `dx.go:1` | Done dx. |\n| `Open` | `dx.go:2` | Still open. |\n"
		styleMD := "# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n| `Resolved` | `style.go:1` | Done style. |\n"
		_ = os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644)
		_ = os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(styleMD), 0o644)

		archRes, err := ArchiveNits(ctx, repo, ArchiveOptions{
			Category: "dx",
			HomeDir:  home,
		})
		if err != nil {
			t.Fatalf("ArchiveNits(Category=dx): %v", err)
		}
		if archRes.ArchivedCount != 1 || archRes.ByCategory["dx"] != 1 || archRes.ByCategory["style"] != 0 {
			t.Fatalf("expected only dx archived, got %+v", archRes)
		}
		// style.md must remain completely untouched with its Resolved row still active.
		styleAfter, err := os.ReadFile(filepath.Join(nitsDir, "style.md"))
		if err != nil || string(styleAfter) != styleMD {
			t.Fatalf("style.md should be untouched:\ngot:\n%s\nwant:\n%s", string(styleAfter), styleMD)
		}
		// Invalid category fails closed.
		if _, err := ArchiveNits(ctx, repo, ArchiveOptions{Category: "README", HomeDir: home}); err == nil {
			t.Fatal("expected reserved category README to fail closed")
		}
	})

	t.Run("list_nits_unlinked_filter", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		dxMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Open` | | `a.go:1` | Unlinked open nit. |",
			"| `Open` | #42 | `b.go:2` | Linked open nit. |",
			"| `Resolved` | | `c.go:3` | Unlinked resolved nit. |",
			"| `Resolved` | #99 | `d.go:4` | Linked resolved nit. |",
		}, "\n") + "\n"
		_ = os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644)

		unlinked, err := ListNits(ctx, repo, ListNitsOptions{
			UnlinkedOnly: true,
			HomeDir:      home,
		})
		if err != nil {
			t.Fatalf("ListNits(UnlinkedOnly): %v", err)
		}
		if !unlinked.UnlinkedOnly || len(unlinked.Items) != 1 || unlinked.Items[0].Location != "a.go:1" || unlinked.Items[0].ID == "" {
			t.Fatalf("expected only unlinked open row a.go:1, got %+v", unlinked.Items)
		}
	})

	t.Run("c4_archive_nits_preserves_explicit_id_column_new_and_existing", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		_ = os.MkdirAll(home, 0o755)
		repo := filepath.Join(tmp, "repo")
		nitsDir := filepath.Join(repo, "docs", "nits")
		if err := os.MkdirAll(nitsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeProjectConfig(t, repo, "UTC", "24h", "docs/nits")

		// 1. 5-column active file (ID | Status | Issue | Location | Note) -> brand-new archive preserves ID col + value.
		dxMD := strings.Join([]string{
			"# DX Nits",
			"",
			"| ID | Status | Issue | Location | Note |",
			"| --- | --- | --- | --- | --- |",
			"| `NIT-42` | `Resolved` | #42 | `internal/cli.go:10` | Done five-col item. |",
			"| `NIT-43` | `Open` | #43 | `internal/cli.go:20` | Open five-col item. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "dx.md"), []byte(dxMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// 2. 4-column active file (ID | Status | Location | Note) -> brand-new archive preserves ID col + value.
		styleMD := strings.Join([]string{
			"# Style Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `NIT-42` | `Resolved` | `internal/style.go:5` | Done four-col item. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "style.md"), []byte(styleMD), 0o644); err != nil {
			t.Fatal(err)
		}

		archRes, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ArchiveNits(initial): %v", err)
		}
		if archRes.ArchivedCount != 2 {
			t.Fatalf("expected 2 archived rows, got %+v", archRes)
		}

		dxArch, err := ParseNitsFile(filepath.Join(nitsDir, "archive", "dx.md"), repo)
		if err != nil {
			t.Fatalf("ParseNitsFile(archive/dx.md): %v", err)
		}
		if dxArch.IDCol != 0 || dxArch.StatusCol != 1 || dxArch.IssueCol != 2 || dxArch.LocationCol != 3 || dxArch.NoteCol != 4 {
			t.Fatalf("unexpected 5-col archive column indices: ID=%d Status=%d Issue=%d Loc=%d Note=%d hdr=%v",
				dxArch.IDCol, dxArch.StatusCol, dxArch.IssueCol, dxArch.LocationCol, dxArch.NoteCol, dxArch.HeaderCells)
		}
		if len(dxArch.Rows) != 1 || dxArch.Rows[0].EffectiveID() != "NIT-42" || dxArch.Rows[0].Issue != "#42" {
			t.Fatalf("expected archived 5-col row NIT-42/#42, got %+v", dxArch.Rows)
		}

		styleArch, err := ParseNitsFile(filepath.Join(nitsDir, "archive", "style.md"), repo)
		if err != nil {
			t.Fatalf("ParseNitsFile(archive/style.md): %v", err)
		}
		if styleArch.IDCol != 0 || styleArch.StatusCol != 1 || styleArch.IssueCol != -1 || styleArch.LocationCol != 2 || styleArch.NoteCol != 3 {
			t.Fatalf("unexpected 4-col archive column indices: ID=%d Status=%d Issue=%d Loc=%d Note=%d hdr=%v",
				styleArch.IDCol, styleArch.StatusCol, styleArch.IssueCol, styleArch.LocationCol, styleArch.NoteCol, styleArch.HeaderCells)
		}
		if len(styleArch.Rows) != 1 || styleArch.Rows[0].EffectiveID() != "NIT-42" {
			t.Fatalf("expected archived 4-col row NIT-42, got %+v", styleArch.Rows)
		}

		// 3. Resolve NIT-43 and archive into existing archive/dx.md (with IDCol >= 0) -> preserves both IDs.
		if _, err := ResolveNit(ctx, repo, ResolveOptions{ID: "NIT-43", Category: "dx", HomeDir: home}); err != nil {
			t.Fatalf("ResolveNit(NIT-43): %v", err)
		}
		if _, err := ArchiveNits(ctx, repo, ArchiveOptions{Category: "dx", HomeDir: home}); err != nil {
			t.Fatalf("ArchiveNits(append existing): %v", err)
		}
		dxArchAfter, err := ParseNitsFile(filepath.Join(nitsDir, "archive", "dx.md"), repo)
		if err != nil {
			t.Fatalf("ParseNitsFile(archive/dx.md after append): %v", err)
		}
		if len(dxArchAfter.Rows) != 2 || dxArchAfter.Rows[0].EffectiveID() != "NIT-42" || dxArchAfter.Rows[1].EffectiveID() != "NIT-43" {
			t.Fatalf("expected both NIT-42 and NIT-43 preserved in existing archive, got %+v", dxArchAfter.Rows)
		}

		// 4. Existing legacy 3-column archive (Status | Location | Note) upgraded to include ID column.
		archDir := filepath.Join(nitsDir, "archive")
		legacy3ArchMD := strings.Join([]string{
			"# Archived Wording Nits",
			"",
			"| Status | Location | Note |",
			"| --- | --- | --- |",
			"| `Resolved` | `README.md:10` | Old legacy 3-col entry. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(archDir, "wording.md"), []byte(legacy3ArchMD), 0o644); err != nil {
			t.Fatal(err)
		}
		wordingActiveMD := strings.Join([]string{
			"# Wording Nits",
			"",
			"| ID | Status | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `NIT-99` | `Resolved` | `README.md:99` | New explicit-ID 4-col entry. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "wording.md"), []byte(wordingActiveMD), 0o644); err != nil {
			t.Fatal(err)
		}

		// 5. Existing legacy 4-column archive (Status | Issue | Location | Note) upgraded to 5-col with ID column.
		legacy4ArchMD := strings.Join([]string{
			"# Archived Cleanup Nits",
			"",
			"| Status | Issue | Location | Note |",
			"| --- | --- | --- | --- |",
			"| `Resolved` | #10 | `internal/old.go:10` | Old legacy 4-col entry. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(archDir, "cleanup.md"), []byte(legacy4ArchMD), 0o644); err != nil {
			t.Fatal(err)
		}
		cleanupActiveMD := strings.Join([]string{
			"# Cleanup Nits",
			"",
			"| ID | Status | Issue | Location | Note |",
			"| --- | --- | --- | --- | --- |",
			"| `NIT-99` | `Resolved` | #99 | `internal/new.go:99` | New explicit-ID 5-col entry. |",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(nitsDir, "cleanup.md"), []byte(cleanupActiveMD), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := ArchiveNits(ctx, repo, ArchiveOptions{HomeDir: home}); err != nil {
			t.Fatalf("ArchiveNits(upgrade legacy archives): %v", err)
		}

		wordingArch, err := ParseNitsFile(filepath.Join(archDir, "wording.md"), repo)
		if err != nil {
			t.Fatalf("ParseNitsFile(archive/wording.md): %v", err)
		}
		if wordingArch.IDCol != 0 || wordingArch.StatusCol != 1 || wordingArch.IssueCol != -1 || wordingArch.LocationCol != 2 || wordingArch.NoteCol != 3 {
			t.Fatalf("expected upgraded 4-col archive (ID|Status|Location|Note), got ID=%d Status=%d Issue=%d Loc=%d Note=%d hdr=%v",
				wordingArch.IDCol, wordingArch.StatusCol, wordingArch.IssueCol, wordingArch.LocationCol, wordingArch.NoteCol, wordingArch.HeaderCells)
		}
		if len(wordingArch.Rows) != 2 ||
			wordingArch.Rows[0].Status != "`Resolved`" ||
			wordingArch.Rows[0].Location != "`README.md:10`" ||
			wordingArch.Rows[0].Note != "Old legacy 3-col entry." ||
			wordingArch.Rows[1].EffectiveID() != "NIT-99" ||
			wordingArch.Rows[1].Location != "`README.md:99`" ||
			wordingArch.Rows[1].Note != "New explicit-ID 4-col entry." {
			t.Fatalf("legacy 3-col archive upgrade did not preserve existing row + NIT-99: %+v", wordingArch.Rows)
		}

		cleanupArch, err := ParseNitsFile(filepath.Join(archDir, "cleanup.md"), repo)
		if err != nil {
			t.Fatalf("ParseNitsFile(archive/cleanup.md): %v", err)
		}
		if cleanupArch.IDCol != 0 || cleanupArch.StatusCol != 1 || cleanupArch.IssueCol != 2 || cleanupArch.LocationCol != 3 || cleanupArch.NoteCol != 4 {
			t.Fatalf("expected upgraded 5-col archive (ID|Status|Issue|Location|Note), got ID=%d Status=%d Issue=%d Loc=%d Note=%d hdr=%v",
				cleanupArch.IDCol, cleanupArch.StatusCol, cleanupArch.IssueCol, cleanupArch.LocationCol, cleanupArch.NoteCol, cleanupArch.HeaderCells)
		}
		if len(cleanupArch.Rows) != 2 ||
			cleanupArch.Rows[0].Status != "`Resolved`" ||
			cleanupArch.Rows[0].Issue != "#10" ||
			cleanupArch.Rows[0].Location != "`internal/old.go:10`" ||
			cleanupArch.Rows[0].Note != "Old legacy 4-col entry." ||
			cleanupArch.Rows[1].EffectiveID() != "NIT-99" ||
			cleanupArch.Rows[1].Issue != "#99" ||
			cleanupArch.Rows[1].Location != "`internal/new.go:99`" ||
			cleanupArch.Rows[1].Note != "New explicit-ID 5-col entry." {
			t.Fatalf("legacy 4-col archive upgrade did not preserve existing row + NIT-99: %+v", cleanupArch.Rows)
		}
	})
}
